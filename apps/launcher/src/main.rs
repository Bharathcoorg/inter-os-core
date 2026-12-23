// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]
#![no_main]

#[cfg(not(test))]
use core::panic::PanicInfo;
use interos_std as std;

// The bottom navigation bar's one geometry: this binary answers taps from it and
// `screens/home.rs` paints from it, so the two cannot disagree.
use launcher::nav::{self, NavTarget};
use launcher::theme::*;
// Wallpaper catalogue shared with the Settings app that writes it.
use std::design::walls;
// The rung the person's "Text size" setting names, and the publish that hands it to
// this process's renderer. See [`publish_text_scale`].
use std::design::accessibility::{DynamicType, UserTextScale};
// The box a home tap is answered in, and the mark that says so. The shell paints
// it on four of its own surfaces and every application is told to copy that one;
// the tap rules in the input loop below ask the same box, so the ink and the
// answer are one geometry. See `launcher::nav` for the home screen's separate
// three-control bar, which is not this mark and did not move.
use std::design::home_band;

// Visual baseline theme: InterOS Stock
// WHY one file per screen: every renderer was a function in this file, so two
// people editing different screens collided on every save. Submodules can reach
// the crate root's private items, so no visibility change was needed.
mod screens;
use screens::*;

const W: usize = SCREEN_WIDTH;
const H: usize = SCREEN_HEIGHT;
const POWER_TRANSITION_TICKS: u64 = 220;
/// How long the volume HUD stays up after a level change.
///
/// The kernel's system tick is 1 kHz (`kernel/src/interrupts.rs`,
/// `SYSTEM_TICK_HZ`), so this is a wall-clock budget in milliseconds: 1.5 s of
/// dwell, long enough to read the bar and the number together. The value it
/// replaces was 180 -- 180 ms -- which is under eleven frames at 60 Hz, so a
/// person who stepped the volume and looked at the HUD saw it blink out before
/// their eyes reached it.
const VOLUME_HUD_TICKS: u64 = 1_500;
const CHUNK: usize = 32768;
const CHUNK_ROWS: usize = CHUNK / W;
static mut CHUNK_BUF: [u32; CHUNK] = [0; CHUNK];

/// Target frame interval during active animations/transitions (60 FPS -> ~16 ms).
const ANIM_FRAME_TICKS: u64 = 16;
/// Poll timeout while a child app, volume HUD deadline, or pending search retrieval is active.
const INTERACTIVE_POLL_TICKS: u32 = 50;
/// Power-efficient idle poll timeout when no animation/HUD/child/search work is pending.
/// Remains well under `HEARTBEAT_TIMEOUT_TICKS` (500 ticks) so watchdog heartbeats stay fresh.
const IDLE_POLL_TICKS: u32 = 100;
/// Periodic refresh intervals in kernel ticks (1 kHz).
const FAST_REFRESH_INTERVAL_TICKS: u64 = 250;
const FOREGROUND_CAPTURE_INTERVAL_TICKS: u64 = 1_000;
const RECENTS_REFRESH_INTERVAL_TICKS: u64 = 2_000;

const _: () = {
    assert!(W > 0 && H > 0);
    assert!(CHUNK_ROWS > 0 && CHUNK_ROWS * W <= CHUNK);
    assert!(ANIM_FRAME_TICKS == 16);
    assert!(INTERACTIVE_POLL_TICKS > 0 && INTERACTIVE_POLL_TICKS < 500);
    assert!(IDLE_POLL_TICKS >= INTERACTIVE_POLL_TICKS && IDLE_POLL_TICKS < 500);
};

// The two decisions a frame is made of, in one place so they cannot be made
// twice. See `launcher::present` for why they are library types.
use launcher::present::{PaintedView, PresentGate};

/// Whether the beat now running has earned a present, and what it wrote.
///
/// WHY a `static` and not a field on `LauncherState`: the functions that would
/// have to reach it -- `surface_write_display`, `surface_flip_display`,
/// `render_band` -- are called with `&LauncherState`, and turning the shell's
/// whole paint path mutable to carry one counter would be a larger change than
/// the invariant is worth. The shell is single-threaded bare metal, and this is
/// the same idiom `CHUNK_BUF` above already uses.
static mut PRESENT_GATE: PresentGate = PresentGate::new();

/// Which view the surface is holding, written only by the code that drew it.
///
/// WHY it starts on the boot screen: `LauncherState::default` names the same view
/// as its first frame, and the record is consulted before the first paint only by
/// band paths, which a full paint has already been through by then.
static mut PAINTED_VIEW: PaintedView<ViewMode> = PaintedView::new(ViewMode::BootScreen);

/// Fast 64-bit FNV-1a / splitmix row digest over a 720-pixel scanline.
///
/// Computed in userspace with zero heap allocations so `render_band` can skip
/// `surface_write_display` for unchanged rows inside a dirty band.
#[inline]
fn hash_row(pixels: &[u32]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &px in pixels {
        h ^= px as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h ^ (h >> 32)
}

/// Per-row damage cache for the primary shell surface.
///
/// WHY a row hash table instead of a second 4.1 MB shadow framebuffer: 1,440
/// `u64` digests + `bool` flags fit in ~13 KB of static `.bss`, require zero
/// heap, and let `render_band` coalesce only genuinely modified row runs into
/// `surface_write_display` while preserving a full first-frame write so the
/// kernel latches `frame_complete = true`.
struct RowDamageCache {
    hashes: [u64; H],
    valid: [bool; H],
    has_full_frame: bool,
}

impl RowDamageCache {
    const fn new() -> Self {
        Self {
            hashes: [0; H],
            valid: [false; H],
            has_full_frame: false,
        }
    }

    #[inline]
    fn is_row_clean(&self, y: usize, hash: u64) -> bool {
        self.has_full_frame && y < H && self.valid[y] && self.hashes[y] == hash
    }

    fn mark_rows_written(&mut self, start_y: usize, hashes: &[u64]) {
        for (idx, &h) in hashes.iter().enumerate() {
            let y = start_y + idx;
            if y < H {
                self.hashes[y] = h;
                self.valid[y] = true;
            }
        }
    }

    fn note_full_frame_if_complete(&mut self) {
        if !self.has_full_frame && self.valid.iter().all(|&v| v) {
            self.has_full_frame = true;
        }
    }

    #[allow(dead_code)]
    fn invalidate_all(&mut self) {
        self.valid.fill(false);
        self.has_full_frame = false;
    }
}

static mut ROW_DAMAGE_CACHE: RowDamageCache = RowDamageCache::new();
static mut PANEL_OBSCURED: bool = false;

/// Adaptive frame-pacing and poll-timeout controller for the shell event loop.
///
/// Targets smooth 60 FPS (~16 ms) cadence during active animations/transitions,
/// responsive 50 ms polling when a foreground child, volume HUD deadline, or
/// search retrieval is active, and 100 ms idle polling otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FramePacer {
    next_frame_tick: u64,
    armed: bool,
    last_power_progress: Option<u16>,
    last_hud_volume: Option<u8>,
    last_fast_refresh_tick: Option<u64>,
    last_capture_tick: Option<u64>,
    last_recents_tick: Option<u64>,
}

impl FramePacer {
    const fn new() -> Self {
        Self {
            next_frame_tick: 0,
            armed: false,
            last_power_progress: None,
            last_hud_volume: None,
            last_fast_refresh_tick: None,
            last_capture_tick: None,
            last_recents_tick: None,
        }
    }

    #[inline]
    fn is_animating_view(view: ViewMode) -> bool {
        matches!(view, ViewMode::BootScreen | ViewMode::PowerTransition)
    }

    fn next_poll_timeout_ticks(
        &self,
        view: ViewMode,
        has_active_child: bool,
        volume_hud_until: u64,
        search_busy: bool,
        now: Option<u64>,
    ) -> u32 {
        if Self::is_animating_view(view) {
            if let (true, Some(now_t)) = (self.armed, now) {
                let rem = self.next_frame_tick.saturating_sub(now_t);
                return rem.clamp(1, ANIM_FRAME_TICKS) as u32;
            }
            return ANIM_FRAME_TICKS as u32;
        }
        if volume_hud_until != 0 {
            if let Some(now_t) = now {
                let rem = volume_hud_until.saturating_sub(now_t);
                return rem.clamp(1, INTERACTIVE_POLL_TICKS as u64) as u32;
            }
            return INTERACTIVE_POLL_TICKS;
        }
        if has_active_child || search_busy {
            return INTERACTIVE_POLL_TICKS;
        }
        IDLE_POLL_TICKS
    }

    fn on_animation_frame_presented(&mut self, now: Option<u64>) {
        if let Some(now_t) = now {
            if self.armed && now_t >= self.next_frame_tick {
                // Keep phase aligned unless we fell more than one frame behind.
                let next = self.next_frame_tick.saturating_add(ANIM_FRAME_TICKS);
                self.next_frame_tick = if next > now_t {
                    next
                } else {
                    now_t.saturating_add(ANIM_FRAME_TICKS)
                };
            } else {
                self.next_frame_tick = now_t.saturating_add(ANIM_FRAME_TICKS);
            }
            self.armed = true;
        }
    }

    fn reset_animation(&mut self) {
        self.armed = false;
        self.last_power_progress = None;
    }

    fn interval_elapsed(
        slot: &mut Option<u64>,
        now: Option<u64>,
        interval_ticks: u64,
        fallback_match: bool,
    ) -> bool {
        match (now, *slot) {
            (Some(now_t), Some(prev)) => {
                if now_t.saturating_sub(prev) >= interval_ticks {
                    *slot = Some(now_t);
                    true
                } else {
                    false
                }
            }
            (Some(now_t), None) => {
                *slot = Some(now_t);
                true
            }
            (None, _) => fallback_match,
        }
    }
}

/// The present gate for the beat now running.
///
/// WHY a raw pointer instead of borrowing the static directly: Rust 2024 rejects
/// `&mut STATIC` (`static_mut_refs`), because two borrows of one shell-wide
/// static is undefined behaviour. This tree's answer is `addr_of_mut!` -- see
/// `apps/browser/src/main.rs` -- and taking it here in one named helper keeps
/// every call site a plain method call whose borrow dies with the statement.
#[inline(always)]
fn present_gate() -> &'static mut PresentGate {
    unsafe { &mut *core::ptr::addr_of_mut!(PRESENT_GATE) }
}

/// The view the surface actually holds.
///
/// WHY the same idiom: see [`present_gate`].
#[inline(always)]
fn painted_view() -> &'static mut PaintedView<ViewMode> {
    unsafe { &mut *core::ptr::addr_of_mut!(PAINTED_VIEW) }
}

#[inline(always)]
fn row_damage_cache() -> &'static mut RowDamageCache {
    unsafe { &mut *core::ptr::addr_of_mut!(ROW_DAMAGE_CACHE) }
}

#[inline(always)]
fn set_panel_obscured(obscured: bool) {
    unsafe {
        *core::ptr::addr_of_mut!(PANEL_OBSCURED) = obscured;
    }
}

#[inline(always)]
fn is_panel_obscured() -> bool {
    unsafe { *core::ptr::addr_of_mut!(PANEL_OBSCURED) }
}

// -----------------------------------------------------------------------------
// Embedded 8x8 ASCII Font (Characters 32 ' ' through 126 '~')
// -----------------------------------------------------------------------------
/// Rasterises a run of text at `(x, y)` against an origin, returning the ink
/// colour if this pixel is covered.
///
/// WHY this does its own pen walk rather than delegating to
/// `launcher::text::rasterize_pixel`: a screen calls this several times *per
/// pixel*, so this is one of the hottest paths in the shell. Delegating put three
/// call frames (`test_text` -> `rasterize_pixel` -> `font::run_pixel`) between the
/// pixel and the glyph bitmap, and the shell is compiled at `opt-level = 0`, where
/// nothing is inlined and every one of those frames is a real call. Walking the
/// pen here keeps the output bit-identical -- `font::run_pixel` is this same
/// algorithm with no edge trimming -- and removes two calls from the inner loop.
///
/// WHY the face is proportional: a glyph's width depends on its character, so
/// `char_w = GLYPH_W * scale` does not hold and the pen has to be walked. The old
/// body computed the character index as `(x - x0) / char_w`, which silently
/// mis-renders every string once advances differ per glyph.
#[allow(dead_code)]
#[inline(always)]
fn test_text(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    text: &[u8],
    color: u32,
) -> Option<u32> {
    if scale >= 1 && text.len() <= launcher::outline_text::KEY_MAX {
        let em = launcher::outline_text::em_for_scale(scale);
        let (ascent, _) = interos_std::design::typeface::line_metrics(em);
        let baseline = (y0 + launcher::font::ascent_for_scale(scale)).max(ascent as usize);
        if let Some(run) = launcher::outline_text::OutlineRun::place(x0, baseline, em, text) {
            let (bx, by, bw, bh) = run.bounds();
            if x >= bx && x < bx + bw && y >= by && y < by + bh {
                return run.pixel_binary(x, y, color);
            }
            return None;
        }
    }
    if scale == 0 || text.is_empty() {
        return None;
    }
    // WHY these two rejects come first, in this order: the row band is a single
    // reject row band and pen walk
    let dy = y.checked_sub(y0)?;
    let row = dy / scale;
    if row >= launcher::font::GLYPH_H {
        return None;
    }
    let dx = x.checked_sub(x0)?;
    let mut pen = 0usize;
    for &c in text {
        let adv = launcher::font::advance_of(c, false) * scale;
        if dx < pen + adv {
            let col = (dx - pen) / scale;
            return if launcher::font::pixel(c, col, row, false) {
                Some(color)
            } else {
                None
            };
        }
        pen += adv;
    }
    None
}

/// Cached presence of `TIMER_TICK_READ` capability (`0` = unprobed, `1` = present,
/// `2` = absent), avoiding a `cap_lookup` syscall on every `current_ticks` call.
static TIMER_CAP_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[inline]
fn has_timer_tick_cap() -> bool {
    let state = TIMER_CAP_STATE.load(core::sync::atomic::Ordering::Relaxed);
    if state != 0 {
        return state == 1;
    }
    let ok = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).is_ok();
    TIMER_CAP_STATE.store(if ok { 1 } else { 2 }, core::sync::atomic::Ordering::Relaxed);
    ok
}

#[inline]
fn current_ticks() -> u64 {
    if has_timer_tick_cap() {
        std::get_ticks().unwrap_or(0)
    } else {
        0
    }
}

#[inline]
fn current_ticks_opt() -> Option<u64> {
    if has_timer_tick_cap() {
        std::get_ticks().ok()
    } else {
        None
    }
}

#[inline]
fn surface_flip_display() {
    // WHY the gate comes first: `sys_surface_flip` composites every surface and
    // pushes the changed scanout rows, so a flip is a claim about the whole panel
    // -- not about the caller. On the device a launched music app had presented
    // its own frame and the shell flipped anyway on a beat that had drawn
    // nothing, which is how an app that had the screen lost it. `render_view`
    // presents, and the shell's call sites used to flip again on the next line;
    // the gate spends the beat's permission on the first one and refuses the
    // rest, so a present cannot outrun the pixels behind it.
    //
    // WHY there is no capability argument: the kernel authorises the flip by
    // the capability's *type*, so the app names the authority it wants and
    // the kernel finds it. A slot number here would be a position in this
    // shell's capability table, and the position depends on the order the
    // kernel inserted the capabilities in.
    let earned = present_gate().take_permission();
    if !earned {
        return;
    }
    let _ = std::surface_flip();
}

/// Presents for a beat that changed the panel without touching this surface.
///
/// WHY this is a named call and not a hole in the rule: the volume HUD is its own
/// window, and showing or retiring it changes the composited panel while writing
/// not one pixel of the shell's surface. Those beats genuinely must present, so
/// the exception is stated rather than assumed.
#[inline]
fn surface_recompose_display() {
    present_gate().force_next();
    surface_flip_display();
}

#[inline]
fn surface_write_display(surface: u32, offset: usize, buf: &[u32]) {
    // WHY the result is inspected: the gate counts what the kernel accepted. A
    // refused write moved nothing, and a beat of refused writes has no present in
    // it -- which is the case that used to look like a repaint from the log.
    if std::surface_write(surface, offset, buf).is_ok() {
        present_gate().note_write(buf.len());
    }
}


#[inline(always)]
pub fn test_text_aa(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    text: &[u8],
    color: u32,
    bg: u32,
) -> Option<u32> {
    if scale >= 2 && text.len() <= launcher::outline_text::KEY_MAX {
        let em = launcher::outline_text::em_for_scale(scale);
        let (ascent, _) = interos_std::design::typeface::line_metrics(em);
        let baseline = (y0 + launcher::font::ascent_for_scale(scale)).max(ascent as usize);
        if let Some(run) = launcher::outline_text::OutlineRun::place(x0, baseline, em, text) {
            let (bx, by, bw, bh) = run.bounds();
            if x >= bx && x < bx + bw && y >= by && y < by + bh {
                return run.pixel(x, y, color, bg);
            }
            return None;
        }
    }
    interos_std::design::font::test_text_aa(x, y, x0, y0, scale, text, color, bg, false)
}

/// [`test_text_aa`] at a text-size rung named in the call rather than taken from
/// the ladder.
///
/// WHY the rung is an argument and not a read of `font::user_text_scale()`: a plan
/// resolves its runs once, when the frame is built, and then asks each of them about
/// every pixel of the surface. A painter that re-read the published cell per pixel
/// would let a frame that started at one rung finish at another, and the plate the
/// layout derived would be sized by a different answer than the ink inside it.
///
/// WHY the identity branch comes first: at the platform's own rung this must be the
/// function it replaced, byte for byte, so a reader who never raised "Text size"
/// cannot see a moved pixel here.
#[inline(always)]
pub fn test_text_aa_level(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    text: &[u8],
    color: u32,
    bg: u32,
    level: u8,
) -> Option<u32> {
    if level == launcher::scale::PLATFORM_LEVEL {
        return test_text_aa(x, y, x0, y0, scale, text, color, bg);
    }
    if scale >= 2 && text.len() <= launcher::outline_text::KEY_MAX {
        let em = launcher::scale::em_at(scale, level);
        let (ascent, _) = interos_std::design::typeface::line_metrics(em);
        let baseline = (y0 + launcher::scale::ascent_at(scale, level)).max(ascent as usize);
        if let Some(run) = launcher::outline_text::OutlineRun::place(x0, baseline, em, text) {
            let (bx, by, bw, bh) = run.bounds();
            if x >= bx && x < bx + bw && y >= by && y < by + bh {
                return run.pixel(x, y, color, bg);
            }
            return None;
        }
    }
    // The bitmap face, at the cap this rung's ladder answers for. WHY not
    // `font::test_text_aa_user`: that face reads the published cell, and the cell
    // holds the rung the person *asked* for, not the one this shell's clamp carried.
    interos_std::design::monochrome::text_px(
        x,
        y,
        x0,
        y0,
        launcher::scale::cap_at(scale, level),
        text,
        color,
        bg,
        false,
    )
}

// -----------------------------------------------------------------------------
// Interactive Launcher View Modes & Application State Engine
// -----------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    BootScreen,
    PowerTransition,
    HomeScreen,
    ActivitySpace,
    QuickControls,
    LockScreen,
    PowerMenu,
    PinEntry,
    AppDrawer,
    Notifications,
    LiveWidgets,
    /// The global search: one list over apps, settings surfaces and files.
    ///
    /// WHY this is a view of its own and not a mode of the app drawer: the
    /// drawer's field filters the installed apps and nothing else, and the
    /// surface it opens has to answer a question about the whole platform.
    Search,
}

#[derive(Clone, Copy)]
pub struct NotificationRecord {
    pub id: u64,
    pub package_id: [u8; 24],
    pub pkg_len: u8,
    pub channel: [u8; 16],
    pub chan_len: u8,
    pub title: [u8; 32],
    pub title_len: u8,
    pub body: [u8; 64],
    pub body_len: u8,
    pub timestamp_ticks: u64,
    pub priority: u8,
}

impl NotificationRecord {
    pub const EMPTY: Self = Self {
        id: 0,
        package_id: [0; 24],
        pkg_len: 0,
        channel: [0; 16],
        chan_len: 0,
        title: [0; 32],
        title_len: 0,
        body: [0; 64],
        body_len: 0,
        timestamp_ticks: 0,
        priority: 0,
    };
}

pub struct LauncherState {
    pub current_view: ViewMode,
    pub boot_progress: u16,
    pub boot_started_ticks: u64,
    /// Boot animation frame phase, advanced once per timer tick while the boot
    /// screen is up.
    ///
    /// WHY it exists alongside `boot_progress`: progress is a step function of
    /// elapsed time and can sit still between whole-number steps, and a frozen
    /// input cannot produce motion. The ring comet reads this counter, so the
    /// mark of "the device is working" never stalls even when progress does.
    /// It carries no meaning about completion - the bar alone says that.
    pub boot_frame: u32,
    pub power_transition_action: u8,
    pub power_transition_started_ticks: u64,
    pub power_transition_progress: u16,
    pub display_was_powered: bool,
    pub display_power_state_valid: bool,
    pub last_volume_percent: u8,
    pub volume_state_valid: bool,
    pub volume_hud_until: u64,
    /// Physical RAM counters as the kernel last reported them.
    ///
    /// WHY they are read rather than written: the widgets dashboard used to print
    /// a literal "13.2 GB" while the guest was booted with 1 GiB, and a size the
    /// device never reported is fabricated telemetry on the one surface the user
    /// reads as their own hardware. `memory_state_valid` is the only thing that
    /// distinguishes "the kernel answered 0" from "the kernel never answered".
    pub memory_total_bytes: u64,
    pub memory_used_bytes: u64,
    pub memory_state_valid: bool,
    /// Capacity of the block device backing persistent storage, as the kernel
    /// last reported it. WHY it can be invalid: `sys_storage_query` answers with
    /// an error when neither ATA slot bound a drive, and the card must then say
    /// there is no reading instead of repeating a guessed figure.
    pub storage_total_bytes: u64,
    pub storage_state_valid: bool,
    pub clock_time: [u8; 5],
    /// True only while `clock_time` and `date_line` hold a reading the kernel
    /// actually returned. WHY it exists: with no RTC authority granted to this
    /// shell the read can be refused, and a refused read must leave the clock
    /// and the date line empty rather than show a plausible-looking value.
    pub clock_source_ok: bool,
    /// Guards the one-shot console report of an unavailable clock source, so the
    /// per-second refresh does not flood the log.
    pub clock_source_reported: bool,
    /// Lock-screen date line, formatted `Www, DD Mmm` from the kernel RTC.
    /// WHY this is populated and never a literal: the lock screen shows the real
    /// calendar, and a hardcoded date would be fabricated data on a surface the
    /// user reads as the state of their device.
    pub date_line: [u8; LOCK_DATE_TEXT_LEN],
    pub notifications: [NotificationRecord; 8],
    /// How many records the store holds for this account, as the store itself says.
    ///
    /// WHY this is not the length of the cache above: the cache keeps eight rows and
    /// the buffer they are parsed from keeps what fit in 2048 bytes, so a device
    /// holding thirty notices would be reported as a device holding eight -- and the
    /// surfaces that state a number (the home subtitle, the Today card, the dashboard
    /// card) draw no record at all and so have no reason to state the cache's size.
    pub notification_count: usize,
    /// How many rows the cache above actually holds from the answer just read.
    ///
    /// WHY the feed needs this separate figure: it can only draw rows it has records
    /// for, and the store's total says nothing about that. A refused record read
    /// leaves this at zero while the total may say thirty, which is the difference
    /// between a feed that is empty and a feed that could not be filled -- and
    /// drawing the previous answer as though it were the current one is what the
    /// single old figure let the shade do.
    pub notification_records_held: usize,
    /// Fingerprint of the store answer the cache was last filled from.
    ///
    /// WHY the shell carries one: an open shade is painted from the records read
    /// when it opened, and a notice posted after that -- a retirement, a message
    /// arriving while the owner reads the feed -- changes the store without
    /// changing any pixel on the screen. Comparing fingerprints is how the poll
    /// finds out that it has something to say.
    pub notification_store_fingerprint: u64,
    /// Set by the poll when that fingerprint moved, so the paint path can tell a
    /// real change from the same answer arriving again.
    pub notification_store_changed: bool,
    /// Which Events filter pill is active: 0 All, 1 Messages, 2 System, 3 Apps.
    ///
    /// WHY this lives on the state rather than in the painter: the Events feed's
    /// pills were a legend with real counts but no tap reached them, so the
    /// surface reported "Filter reads All" while drawing no way to change it.
    /// A filter is a choice the user made, and a choice has to outlive the frame
    /// it was made in.
    pub feed_filter: usize,
    pub app_drawer_tab: usize,
    pub recent_apps: [[u8; 32]; 3],
    pub recent_app_lens: [u8; 3],
    pub recent_task_ids: [u64; 3],
    pub app_ids: [[u8; 32]; 32],
    pub app_id_lens: [u8; 32],
    pub app_labels: [[u8; 16]; 32],
    pub app_label_lens: [u8; 32],
    pub app_icons: [[u8; 4]; 32],
    pub app_categories: [[u8; 8]; 32],
    pub app_category_lens: [u8; 32],
    pub app_count: usize,
    pub app_drawer_page: usize,
    pub search_query: [u8; 32],
    pub search_query_len: usize,
    pub command_mode: launcher::search::CommandMode,
    pub command_mode_explicit: bool,
    pub ai_answer_text: [u8; launcher::search::GENERATE_ANSWER_MAX],
    pub ai_answer_len: usize,
    pub ai_answer_unavailable: bool,
    /// A generation request is outstanding and the platform has not answered it.
    ///
    /// WHY the shell says it is waiting: the question was asked and the device's
    /// model pass is running; a card that stood blank over an in-flight request
    /// read as a card the platform had nothing to say about.
    pub ai_waiting: bool,
    /// The query the outstanding generation request was asked for.
    pub ai_asked_query: [u8; 32],
    pub ai_asked_query_len: usize,
    /// The tick the outstanding generation request went out at, for the wait bound.
    pub ai_ask_sent_tick: u64,
    /// The query the person has typed for Ask, and the tick it last changed at.
    ///
    /// WHY the Ask path carries its own typed-query tracker: the retrieval path
    /// above has one of its own, and the two run on different wakes -- a request
    /// for one must not read the other's settle time as its own.
    pub ai_ask_typed_query: [u8; 32],
    pub ai_ask_typed_query_len: usize,
    pub ai_ask_typed_tick: u64,
    /// The query the answer in hand answered.
    ///
    /// WHY the answer travels with the question: a generation answer carries no
    /// identity of its own, and an answer to one question read as the answer to
    /// another is how a shell attributes the model's words to the wrong words.
    pub ai_answer_query: [u8; 32],
    pub ai_answer_query_len: usize,
    pub planned_tool_id: u32,
    pub planned_args: [u8; 64],
    pub planned_args_len: usize,
    pub planned_status: u32,
    /// The agent service refused the plan: the platform said no before a plan
    /// ever existed.
    ///
    /// WHY the refusal is kept apart from the plan status: a refusal travels in
    /// the reply header's status, not in the plan's status byte, and reading one
    /// as the other is how an unauthorised caller used to paint as "Action
    /// completed successfully". The reason text is the service's own, from the
    /// reply payload.
    pub planned_refusal: bool,
    pub planned_refusal_status: u32,
    pub planned_refusal_reason: [u8; launcher::search::PLAN_REFUSAL_REASON_MAX],
    pub planned_refusal_len: usize,
    /// The one index the search runs against.
    ///
    /// WHY the index is in the state and not rebuilt per keystroke: the index
    /// is built from the platform -- the package registry, the settings
    /// catalogue and the file listing -- and rebuilding it on every keypress
    /// would ask the platform the same three questions sixty times a second.
    /// The index is refreshed when the search opens and when the platform's
    /// answer changes; the *ranking* runs on every keystroke.
    pub search_index: launcher::search::Index,
    /// What the last ranking found.
    pub search_results: launcher::search::Results,
    /// The retrieval frame the service last answered, and the query it answered.
    ///
    /// WHY the query travels with the frame: a frame carries the scores the
    /// service computed for one question. A frame answered for another question
    /// would attribute that question's score to this one's results, so the
    /// frame is used only for the exact query it was fetched for.
    pub ai_frame: [u8; launcher::search::SEARCH_FRAME_MAX],
    pub ai_frame_len: usize,
    pub ai_frame_query: [u8; 32],
    pub ai_frame_query_len: usize,
    /// The query a retrieval was asked and has not answered yet.
    pub ai_pending_query: [u8; 32],
    pub ai_pending_query_len: usize,
    pub ai_pending: bool,
    /// The registry says the search service is not there to answer.
    ///
    /// WHY this is kept as state and not re-checked per frame: the verdict the
    /// surface gives has to survive the wake that set it, and the check that
    /// sets it costs a registry read -- the send decision makes that read once,
    /// when a request would otherwise go out.
    pub ai_search_down: bool,
    /// The search service answered this query with a refusal.
    pub ai_search_refused: bool,
    /// The service's own status code for that refusal.
    pub ai_search_refused_status: u32,
    /// The query is longer than the search request frame can carry.
    ///
    /// WHY this is kept as state: the verdict the surface gives has to survive
    /// the wake that set it, and "the query did not go" is a different fact
    /// from "the service answered with nothing" -- a surface that conflated
    /// them would show hits for a query's first bytes as if the search had run
    /// on the whole query the person typed.
    pub ai_search_too_long: bool,
    /// The transport refused the search request: it did not go.
    pub ai_search_send_failed: bool,
    /// The query the person has typed, and the tick it last changed at.
    ///
    /// WHY the shell remembers the typed query: a request costs one model pass
    /// on the device, and a shell that asked on every keystroke would spend a
    /// pass on every prefix of the question. The typed query is what says the
    /// person has stopped typing.
    pub ai_typed_query: [u8; 32],
    pub ai_typed_query_len: usize,
    pub ai_typed_tick: u64,
    /// The running tasks the switcher shows.
    pub recents_cards: [launcher::recents::Card; launcher::recents::MAX_CARDS],
    /// How many of those cards there are.
    pub recents_count: usize,
    /// The card the task switcher shows as its large preview.
    ///
    /// WHY the switcher focuses one card instead of stacking three: a 720x1440
    /// app preview keeps its 1:2 shape, and three of those stacked fit only
    /// 150 px wide each. One card at a time shows the app's real screen at a
    /// size where it can be read.
    pub activity_focus: usize,
    /// The display surface each running task draws into.
    ///
    /// WHY the surface is kept beside the card: the card is what the switcher
    /// shows, and the surface is where the picture of what the task is showing
    /// comes from. They are the same thing seen from two sides, and keeping
    /// them apart let the old screen draw a preview that no task ever sent.
    pub recents_surfaces: [u32; launcher::recents::MAX_CARDS],
    pub active_child: Option<u64>,
    pub lock_state: std::UserLockState,
    /// The wallpaper the home surface renders.
    ///
    /// WHY a resolved scene and not a stored key: every surface reads this field
    /// per pixel, so a per-pixel lookup of a byte string would put a scan on the
    /// hot path. The key is resolved once, when the settings store answers.
    pub home_wallpaper: &'static walls::Scene,
    /// The document the user chose as the wallpaper, when the wallpaper slot
    /// names one the platform can paint.
    ///
    /// WHY a document and not only a scene: the gallery and the file manager
    /// hand the platform a document when the user asks for it as a
    /// wallpaper, and the shell has to be able to paint what the user chose.
    /// A `None` here means the slot names no document, or names one the
    /// platform cannot read, and the surface paints its scene.
    pub home_wallpaper_document: Option<std::image::Bitmap<'static>>,
    /// The document the user chose as the lock surface's wallpaper, when the
    /// slot names one the platform can paint.
    pub lock_wallpaper_document: Option<std::image::Bitmap<'static>>,
    /// The wallpaper the lock surface renders, independently of the home one.
    pub lock_wallpaper: &'static walls::Scene,
    /// Whether the settings store has answered a wallpaper read at all.
    pub wallpaper_store_answered: bool,
    pub pin_pad_visible: bool,
    pub pin_buffer: [u8; 8],
    pub pin_len: u8,
    pub pin_confirm_buffer: [u8; 8],
    pub pin_confirm_len: usize,
    pub pin_setup_step: u8,
    pub auth_error: bool,
    pub pin_error: u8,
    pub pin_setup_mode: bool,
    /// Dynamic user status phrase read from the settings store ("user.status" / "owner.status").
    pub user_status: [u8; 48],
    pub user_status_len: usize,
    pub schedule_detail: [u8; 48],
    pub schedule_detail_len: usize,
    pub schedule_has_event: bool,
    pub schedule_state: interos_std::calendar::StoreState,
    /// Contextual task 0 on the HomeScreen Today card. WHY carried as state: the
    /// tap handler used to log "toggled" without flipping anything, so the log
    /// described a change that never happened. The log below fires only because
    /// this bit actually moved.
    pub task0_done: bool,
    pub wifi_enabled: bool,
    pub bluetooth_enabled: bool,
    pub cellular_enabled: bool,
    pub airplane_mode: bool,
    pub brightness_percent: u8,
    pub torch_enabled: bool,
    pub dnd_enabled: bool,
    pub rotation_lock: bool,
}

impl LauncherState {
    pub const fn new() -> Self {
        Self {
            current_view: ViewMode::BootScreen,
            boot_progress: 0,
            boot_started_ticks: 0,
            boot_frame: 0,
            power_transition_action: 0,
            power_transition_started_ticks: 0,
            power_transition_progress: 0,
            display_was_powered: false,
            display_power_state_valid: false,
            last_volume_percent: 0,
            volume_state_valid: false,
            volume_hud_until: 0,
            memory_total_bytes: 0,
            memory_used_bytes: 0,
            memory_state_valid: false,
            storage_total_bytes: 0,
            storage_state_valid: false,
            clock_time: [b' '; 5],
            clock_source_ok: false,
            clock_source_reported: false,
            date_line: [b' '; LOCK_DATE_TEXT_LEN],
            notifications: [NotificationRecord::EMPTY; 8],
            notification_count: 0,
            notification_records_held: 0,
            notification_store_fingerprint: 0,
            notification_store_changed: false,
        feed_filter: 0,
            app_drawer_tab: 0,
            recent_apps: [[0u8; 32]; 3],
            recent_app_lens: [0; 3],
            recent_task_ids: [0; 3],
            app_ids: [[0u8; 32]; 32],
            app_id_lens: [0u8; 32],
            app_labels: [[0u8; 16]; 32],
            app_label_lens: [0u8; 32],
            app_icons: [[0u8; 4]; 32],
            app_categories: [[0u8; 8]; 32],
            app_category_lens: [0u8; 32],
            app_count: 0,
            app_drawer_page: 0,
            search_query: [0u8; 32],
            search_query_len: 0,
            command_mode: launcher::search::CommandMode::Find,
            command_mode_explicit: false,
            ai_answer_text: [0u8; launcher::search::GENERATE_ANSWER_MAX],
            ai_answer_len: 0,
            ai_answer_unavailable: false,
            ai_waiting: false,
            ai_asked_query: [0u8; 32],
            ai_asked_query_len: 0,
            ai_ask_sent_tick: 0,
            ai_ask_typed_query: [0u8; 32],
            ai_ask_typed_query_len: 0,
            ai_ask_typed_tick: 0,
            ai_answer_query: [0u8; 32],
            ai_answer_query_len: 0,
            planned_tool_id: 0,
            planned_args: [0u8; 64],
            planned_args_len: 0,
            planned_status: 0,
            planned_refusal: false,
            planned_refusal_status: 0,
            planned_refusal_reason: [0u8; launcher::search::PLAN_REFUSAL_REASON_MAX],
            planned_refusal_len: 0,
            search_index: launcher::search::Index::new(),
            search_results: launcher::search::Results::new(),
            ai_frame: [0u8; launcher::search::SEARCH_FRAME_MAX],
            ai_frame_len: 0,
            ai_frame_query: [0u8; 32],
            ai_frame_query_len: 0,
            ai_pending_query: [0u8; 32],
            ai_pending_query_len: 0,
            ai_pending: false,
            ai_search_down: false,
            ai_search_refused: false,
            ai_search_refused_status: 0,
            ai_search_too_long: false,
            ai_search_send_failed: false,
            ai_typed_query: [0u8; 32],
            ai_typed_query_len: 0,
            ai_typed_tick: 0,
            recents_cards: [launcher::recents::Card::EMPTY; launcher::recents::MAX_CARDS],
            recents_count: 0,
            activity_focus: 0,
            recents_surfaces: [0; launcher::recents::MAX_CARDS],
            active_child: None,
            lock_state: std::UserLockState::Uninitialized,
            // WHY the stock scene rather than the theme's own ramp: the home and
            // lock wallpapers are read from the settings store, and until that
            // read answers the shell must draw the wallpaper it shipped with.
            home_wallpaper: &walls::SCENES[1],
            home_wallpaper_document: None,
            lock_wallpaper_document: None,
            lock_wallpaper: &walls::SCENES[1],
            wallpaper_store_answered: false,
            pin_pad_visible: false,
            pin_buffer: [0u8; 8],
            pin_len: 0,
            pin_confirm_buffer: [0u8; 8],
            pin_confirm_len: 0,
            pin_setup_step: 0,
            auth_error: false,
            pin_error: 0,
            pin_setup_mode: false,
            user_status: [0u8; 48],
            user_status_len: 0,
            schedule_detail: [0u8; 48],
            schedule_detail_len: 0,
            schedule_has_event: false,
            schedule_state: interos_std::calendar::StoreState::Untouched,
            task0_done: false,
            wifi_enabled: true,
            bluetooth_enabled: true,
            cellular_enabled: true,
            airplane_mode: false,
            brightness_percent: 85,
            torch_enabled: false,
            dnd_enabled: false,
            rotation_lock: false,
        }
    }

    pub fn push_recent(&mut self, app: &str, task_id: u64) {
        if app.is_empty() || app.len() > 32 {
            return;
        }
        if self.recent_app_lens[0] > 0
            && core::str::from_utf8(&self.recent_apps[0][..self.recent_app_lens[0] as usize]).ok()
                == Some(app)
        {
            if task_id != 0 {
                self.recent_task_ids[0] = task_id;
            }
            return;
        }

        let mut next = [[0u8; 32]; 3];
        let mut lens = [0u8; 3];
        next[0][..app.len()].copy_from_slice(app.as_bytes());
        lens[0] = app.len() as u8;

        for src in 0..3 {
            let src_len = self.recent_app_lens[src] as usize;
            if src_len == 0 || src >= 2 {
                continue;
            }
            let value = &self.recent_apps[src][..src_len];
            if value == app.as_bytes() {
                continue;
            }
            let dst = if src == 0 { 1 } else { 2 };
            next[dst][..src_len].copy_from_slice(value);
            lens[dst] = src_len as u8;
        }
        self.recent_apps = next;
        self.recent_app_lens = lens;
        self.recent_task_ids[2] = self.recent_task_ids[1];
        self.recent_task_ids[1] = self.recent_task_ids[0];
        self.recent_task_ids[0] = task_id;
    }

    #[allow(dead_code)]
    fn recent_id(&self, index: usize) -> Option<&str> {
        if index >= 3 {
            return None;
        }
        let len = self.recent_app_lens[index] as usize;
        if len == 0 {
            return None;
        }
        core::str::from_utf8(&self.recent_apps[index][..len]).ok()
    }

    #[allow(dead_code)]
    fn recent_label(&self, index: usize) -> Option<&[u8]> {
        let id = self.recent_id(index)?;
        for i in 0..self.app_count {
            let len = self.app_id_lens[i] as usize;
            if len > 0 && &self.app_ids[i][..len] == id.as_bytes() {
                let label_len = self.app_label_lens[i] as usize;
                if label_len > 0 {
                    return Some(&self.app_labels[i][..label_len]);
                }
            }
        }
        None
    }

    pub fn dismiss_recent(&mut self, index: usize) {
        if index >= 3 {
            return;
        }
        for i in index..2 {
            self.recent_apps[i] = self.recent_apps[i + 1];
            self.recent_app_lens[i] = self.recent_app_lens[i + 1];
            self.recent_task_ids[i] = self.recent_task_ids[i + 1];
        }
        self.recent_apps[2] = [0u8; 32];
        self.recent_app_lens[2] = 0;
        self.recent_task_ids[2] = 0;
    }
}

/// Reads one wallpaper key out of the persistent settings store.
///
/// Reads a settings value through the shell's own filesystem capability.
///
/// WHY the slot is resolved by type: a slot number is a position in the
/// launcher's capability table, and the position depends on the order the
/// kernel inserted the capabilities in. `sys_settings_get` verifies the
/// capability's *type* at the slot it is given, so a slot that holds the
/// wrong type is refused before the key is even looked at.
///
/// WHY the write capability is accepted as a fallback: the shell holds
/// both, and the kernel accepts either for a read.
fn read_setting(key: &str, buf: &mut [u8]) -> Option<usize> {
    match std::settings_get(key, buf) {
        Ok(n) => Some(n),
        Err(_) => None,
    }
}

/// Hands the person's "Text size" setting to this process's renderer.
///
/// Reads the platform's text-size setting and publishes the rung it names, returning
/// whether the rung actually moved -- the caller's signal that the whole screen has to
/// be repainted rather than only the band something else dirtied.
///
/// WHY here and not in the library: publishing is a settings read, and the read needs
/// this shell's capability table. [`launcher::scale`] is the geometry that follows the
/// published cell, so the two halves stay one contract with one writer.
///
/// WHY the rung the process already holds when the store does not answer: a frame that
/// fell back to one hundred per cent because the store was busy would resize the shell
/// under a person who never touched the setting.
///
/// WHY the shared parser and not this shell's own chain of compares: the store accepts
/// both the digit and the word for a level, and a reader that understood fewer spellings
/// than the writer produces would read an existing preference as unset.
fn publish_text_scale() -> bool {
    let mut buf = [0u8; 32];
    let mut want = None;
    if let Some(n) = read_setting("display.text_scale", &mut buf) {
        want = UserTextScale::from_settings_value(&buf[..n]);
    }
    let before = DynamicType::current().scale;
    let next = want.unwrap_or(before);
    // WHY the answer is the rung actually stored and not the one asked for: a level
    // above the ladder's largest setting is clamped on the way in, and a caller that
    // repaints because "the level changed" should be wrong about that only when the
    // pixels really did move.
    DynamicType::new(next).publish() != before
}

/// Drops every shell plan whose geometry was solved at the rung that just moved.
///
/// WHY all of them and not one: each screen caches a frame plan built by centring,
/// trimming and stacking runs at the rung the shell held when the plan was made. A
/// plan that survives a rung change keeps inking the previous rung's boxes inside the
/// plates the new rung asked for -- the exact split between a painted box and the
/// band that taps it that this shell has already been made to pay for twice.
///
/// WHY this is not just `render_view`'s own list: `render_view` repaints the whole
/// surface, so its caches fall by rebuilding on the `(0, 0)` pixel of that frame.
/// A rung change can also arrive on a wake that only dirties one band, and a banded
/// repaint never passes through `(0, 0)` -- so the caches have to be dropped here,
/// independently of the repaint that follows.
fn invalidate_rung_caches() {
    screens::home::invalidate_paint_cache();
    screens::app_drawer::invalidate_app_drawer_frame();
    screens::live_widgets::invalidate_widgets_cache();
    screens::search::invalidate_search_frame();
    screens::activity::invalidate_activity_frame();
    screens::recents::invalidate_recents_frame();
    screens::notifications::invalidate_events_frame();
    screens::quick_controls::invalidate_frame_cache();
    screens::lock::invalidate_lock_frame();
    screens::boot::invalidate_boot_frame();
}

/// WHY the slot is resolved by type and not written down: the kernel
/// resolves settings capabilities by slot index, and the slot that holds
/// `FileSystemRead` in this shell's grant table is decided by the order
/// the kernel inserted the capabilities in. No new capability is needed to
/// read a preference the Settings app already writes.
fn stored_wallpaper_key(key: &[u8]) -> Option<([u8; 16], usize)> {
    // WHY the key is checked for a `&str` here rather than at the call site: the
    // toolkit takes a Rust string, and a byte-slice key that is not valid UTF-8
    // is a programming error, not a runtime condition. The two keys this reads
    // are ASCII literals.
    let key = core::str::from_utf8(key).ok()?;
    let mut buf = [0u8; 16];
    // WHY the length comes back with the value: the store fills only `len` bytes
    // of this buffer, and the catalogue's keys are matched byte-exactly, so the
    // trailing zero padding must not be allowed to reach the comparison.
    match read_setting(key, &mut buf) {
        Some(n) if n > 0 && n <= buf.len() => Some((buf, n)),
        _ => None,
    }
}

/// Resolves the stored home and lock wallpaper choices into scenes.
///
/// WHY this is called at boot and again when a foreground application exits:
/// a wallpaper chosen in Settings is written to the disk-backed store by a
/// different process, and the kernel has no channel that would tell this shell
/// about it. Re-reading when the shell regains the foreground is the only point
/// at which the store can have changed, and it costs nothing in the steady
/// state.
fn refresh_wallpapers(state: &mut LauncherState) {
    let mut answered = false;
    let mut home = None;
    let mut lock = None;
    for (key, slot) in [
        (b"ui.wallpaper.home" as &[u8], 0usize),
        (b"ui.wallpaper.lock", 1usize),
    ] {
        if let Some((raw, n)) = stored_wallpaper_key(key) {
            answered = true;
            // WHY the value is trimmed of padding as well as whitespace: the
            // store is a newline-delimited text file, so a value written by an
            // older build can carry a trailing newline, and the catalogue looks
            // keys up byte-exactly. Only the `n` bytes the store filled count;
            // the zero padding after them is not part of the value.
            let raw = &raw[..n];
            let start = raw
                .iter()
                .position(|b| *b != b' ' && *b != b'\n' && *b != b'\r');
            let Some(start) = start else { continue };
            let end = raw[start..]
                .iter()
                .position(|b| *b == b' ' || *b == b'\n' || *b == b'\r')
                .map(|e| start + e)
                .unwrap_or(raw.len());
            if end <= start {
                continue;
            }
            let value = &raw[start..end];
            // WHY a key the catalogue does not hold is reported rather than
            // defaulted silently: it means the store and this binary disagree,
            // and showing the stock wallpaper without saying so would make a
            // stored choice look applied.
            match walls::Scene::by_key(value) {
                Some(scene) => {
                    if slot == 0 {
                        home = Some(scene);
                    } else {
                        lock = Some(scene);
                    }
                }
                None => {
                    std::log("[LAUNCHER] Stored wallpaper key is not in this build's catalogue; keeping the stock wallpaper.",
                    )
                    .ok();
                }
            }
        }
    }
    state.wallpaper_store_answered = answered;
    if let Some(scene) = home {
        state.home_wallpaper = scene;
        std::log("[LAUNCHER] Home wallpaper applied from store.").ok();
    }
    if let Some(scene) = lock {
        state.lock_wallpaper = scene;
        std::log("[LAUNCHER] Lock wallpaper applied from store.").ok();
    }
    refresh_wallpaper_document(state);
    if !answered {
        std::log("[LAUNCHER] Wallpaper preferences unread: the settings store did not answer, so both surfaces use the stock wallpaper.",
        )
        .ok();
    } else {
        std::log("[LAUNCHER] Wallpaper preferences read from the settings store for both surfaces.",
        )
        .ok();
    }
}

/// The widest document wallpaper the shell will paint, in pixels.
///
/// WHY a bound: the shell has no heap, so the pixels live in a fixed buffer,
/// and a document larger than the buffer is refused rather than half-painted.
pub const WALLPAPER_MAX_W: usize = 64;
/// The tallest document wallpaper the shell will paint, in pixels.
pub const WALLPAPER_MAX_H: usize = 128;
/// The size of the document wallpaper's pixel buffer, in bytes.
pub const WALLPAPER_PIXEL_CAP: usize = WALLPAPER_MAX_W * WALLPAPER_MAX_H * 4;

/// The pixels of the document wallpaper.
///
/// WHY a `static` and not a local: the shell's paint plan is built once per
/// frame and read by every pixel, and a plan that borrowed a stack buffer
/// could not be held in the plan's own slot.
struct WallpaperPixels(core::cell::UnsafeCell<[u8; WALLPAPER_PIXEL_CAP]>);

// SAFETY: the shell renders one surface in one task and the guest runs no
// second thread, so the pixels are written and read from the same context.
unsafe impl Sync for WallpaperPixels {}

static WALLPAPER_PIXELS: WallpaperPixels = WallpaperPixels(core::cell::UnsafeCell::new(
    [0u8; WALLPAPER_PIXEL_CAP],
));

/// The pixels of the lock surface's document wallpaper.
static LOCK_WALLPAPER_PIXELS: WallpaperPixels = WallpaperPixels(core::cell::UnsafeCell::new(
    [0u8; WALLPAPER_PIXEL_CAP],
));

/// Reads the document a wallpaper slot names and paints it.
///
/// WHY the document is read from the slot and not from the index: the slot is
/// what the user chose, and the index is where the platform describes the
/// documents. The shell reads the bytes the slot names and paints them if
/// the platform's decoders can read them; a document it cannot read is
/// reported and the surface keeps its scene wallpaper.
fn load_wallpaper_document(key: &str, pixels: &WallpaperPixels) -> Option<std::image::Bitmap<'static>> {
    let mut buf = [0u8; 160];
    let n = read_setting(key, &mut buf)?;
    if n == 0 || n > buf.len() {
        return None;
    }
    let path = core::str::from_utf8(&buf[..n]).ok()?.trim_end_matches('\0').trim();
    if path.is_empty() {
        return None;
    }
    let Ok(fd) = std::fs_open(path, std::FS_READ) else {
        std::log("[LAUNCHER] The wallpaper document could not be opened; the stock wallpaper is kept.").ok();
        return None;
    };
    let mut file = [0u8; 8192];
    let read = match std::fs_read(fd, &mut file) {
        Ok(n) => n,
        Err(_) => {
            let _ = std::fs_close(fd);
            std::log("[LAUNCHER] The wallpaper document could not be read; the stock wallpaper is kept.").ok();
            return None;
        }
    };
    let _ = std::fs_close(fd);
    // WHY a document that filled the buffer is refused: the read is capped,
    // so a file that filled it is longer than the shell could read, and
    // what came back is the top of the picture. Painting that as if it
    // were the whole wallpaper put a black block under the top of the
    // image, and the screen showed a torn photograph rather than a
    // wallpaper.
    if read == file.len() {
        std::log("[LAUNCHER] The wallpaper document is larger than the shell can read; the stock wallpaper is kept.").ok();
        return None;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    let decoded = {
        let buffer = unsafe { &mut *pixels.0.get() };
        std::image::decode_image(&file[..read], name.as_bytes(), buffer)
    };
    let Ok((w, h, len)) = decoded else {
        std::log("[LAUNCHER] The wallpaper document is not an image the platform can read, or it is larger than the shell can paint; the stock wallpaper is kept.").ok();
        return None;
    };
    // WHY the decoded length has to account for every pixel: an image whose
    // data is shorter than its own header describes is a torn file, and
    // drawing the rows that arrived leaves the rest of the panel black.
    if len as usize != w as usize * h as usize * 4 {
        std::log("[LAUNCHER] The wallpaper document is incomplete; the stock wallpaper is kept.").ok();
        return None;
    }
    if w as usize > WALLPAPER_MAX_W || h as usize > WALLPAPER_MAX_H {
        std::log("[LAUNCHER] The wallpaper document is larger than the shell can paint; the stock wallpaper is kept.").ok();
        return None;
    }
    let rgba: &'static [u8] = unsafe { &(&(*pixels.0.get()))[..len] };
    Some(std::image::Bitmap { w, h, rgba })
}

/// Reads the documents the wallpaper slots name, for both surfaces.
fn refresh_wallpaper_document(state: &mut LauncherState) {
    state.home_wallpaper_document = None;
    state.lock_wallpaper_document = None;
    if let Some(bitmap) = load_wallpaper_document("ui.wallpaper.home.document", &WALLPAPER_PIXELS) {
        state.home_wallpaper_document = Some(bitmap);
        std::log("[LAUNCHER] The wallpaper document was read and is now painted behind the home surface.").ok();
    }
    if let Some(bitmap) = load_wallpaper_document("ui.wallpaper.lock.document", &LOCK_WALLPAPER_PIXELS) {
        state.lock_wallpaper_document = Some(bitmap);
        std::log("[LAUNCHER] The wallpaper document was read and is now painted behind the lock surface.").ok();
    }
}

/// Reads the owner's status line dynamically from the settings store.
///
/// WHY: The Platform Truth Contract. Zero hardcoding or faking of identity.
/// When "user.status" is unset, `user_status_len` stays 0 and the home
/// subtitle falls back to a fact the platform actually measured.
fn refresh_user_profile(state: &mut LauncherState) {
    let mut status_buf = [0u8; 48];
    state.user_status_len = 0;
    for key in ["user.status", "owner.status"] {
        if let Some(n) = read_setting(key, &mut status_buf) {
            if n > 0 && n <= status_buf.len() {
                let raw = &status_buf[..n];
                let start = raw.iter().position(|b| *b != b' ' && *b != b'\n' && *b != b'\r');
                if let Some(start) = start {
                    let end = raw[start..]
                        .iter()
                        .rposition(|b| *b != b' ' && *b != b'\n' && *b != b'\r')
                        .map(|p| start + p + 1)
                        .unwrap_or(start);
                    let trimmed = &raw[start..end];
                    if !trimmed.is_empty() {
                        let copy_len = trimmed.len().min(48);
                        state.user_status[..copy_len].copy_from_slice(&trimmed[..copy_len]);
                        state.user_status_len = copy_len;
                        break;
                    }
                }
            }
        }
    }
}

fn refresh_schedule(state: &mut LauncherState) {
    let store = interos_std::calendar::load();
    match store.state {
        interos_std::calendar::StoreState::ReadRefused => {
            state.schedule_state = interos_std::calendar::StoreState::ReadRefused;
            state.schedule_has_event = false;
            state.schedule_detail_len = 0;
            return;
        }
        interos_std::calendar::StoreState::Invalid => {
            state.schedule_state = interos_std::calendar::StoreState::Invalid;
            state.schedule_has_event = false;
            state.schedule_detail_len = 0;
            return;
        }
        _ => {}
    }

    if store.len() == 0 {
        state.schedule_state = interos_std::calendar::StoreState::Empty;
        state.schedule_has_event = false;
        state.schedule_detail_len = 0;
        return;
    }

    let mut events = [interos_std::calendar::EventRecord::EMPTY; interos_std::calendar::MAX_EVENTS];
    let count = store.all_events_sorted(&mut events);
    if count == 0 {
        state.schedule_state = interos_std::calendar::StoreState::Empty;
        state.schedule_has_event = false;
        state.schedule_detail_len = 0;
        return;
    }

    let now_opt = std::rtc::Reading::now();
    let mut selected_idx = None;

    if let Some(now) = now_opt {
        // Find upcoming event for today:
        for i in 0..count {
            let ev = &events[i];
            if ev.year == now.year as u16 && ev.month == now.month as u8 && ev.day == now.day as u8 {
                if (ev.hour, ev.minute) >= (now.hour as u8, now.minute as u8) {
                    selected_idx = Some(i);
                    break;
                }
            }
        }
        // Next upcoming event:
        if selected_idx.is_none() {
            let now_tuple = (
                now.year as u16,
                now.month as u8,
                now.day as u8,
                now.hour as u8,
                now.minute as u8,
            );
            for i in 0..count {
                let ev = &events[i];
                let ev_tuple = (ev.year, ev.month, ev.day, ev.hour, ev.minute);
                if ev_tuple >= now_tuple {
                    selected_idx = Some(i);
                    break;
                }
            }
        }
    }

    let ev = match selected_idx {
        Some(idx) => &events[idx],
        None => &events[0],
    };

    let mut buf = [0u8; 48];
    buf[0] = b'0' + ev.hour / 10;
    buf[1] = b'0' + ev.hour % 10;
    buf[2] = b':';
    buf[3] = b'0' + ev.minute / 10;
    buf[4] = b'0' + ev.minute % 10;
    buf[5] = b' ';

    let title = ev.title_bytes();
    let max_title = 48 - 6;
    let title_len = title.len().min(max_title);
    buf[6..6 + title_len].copy_from_slice(&title[..title_len]);
    let total_len = 6 + title_len;

    state.schedule_detail[..total_len].copy_from_slice(&buf[..total_len]);
    state.schedule_detail_len = total_len;
    state.schedule_has_event = true;
    state.schedule_state = interos_std::calendar::StoreState::Loaded;
}

fn refresh_clock(state: &mut LauncherState) {
    // WHY the refusal is reported once and the clock is left blank: every
    // surface in this shell draws `clock_time`, so a placeholder such as
    // "00:00" would present an unmeasured value as a reading. The lock screen
    // omits the clock and the date entirely when no source answered.
    //
    // WHY the parse moved into the SDK: this function used to scan the kernel's
    // JSON itself, and so did Notes, Calendar and the Agent tool -- four
    // readers with three different rules, which is how one hardware reading came
    // to print three different times. `rtc::Reading` is the one definition.
    let Some(now) = std::rtc::Reading::now() else {
        state.clock_source_ok = false;
        if !state.clock_source_reported {
            state.clock_source_reported = true;
            std::log("[LAUNCHER] Clock source unavailable: the kernel gave no wall-clock reading, so no time is displayed.",
            )
            .ok();
        }
        return;
    };
    state.clock_time = now.clock_text();
    // The lock screen also shows the calendar date. The kernel RTC publishes
    // year/month/day alongside the clock, so the date line is read from the
    // same source rather than being written into the source as a literal.
    // WHY the clock survives on its own if the month has no name: the two come
    // from one reading, and a time the RTC answered is worth printing even when
    // the date line cannot be built. The blank line is the same all-spaces
    // sentinel the field is initialised to, so a screen asks nothing of it.
    match LOCK_MONTH_ABBR.get(now.month as usize - 1) {
        Some(month_name) => {
            let weekday = LOCK_WEEKDAY_ABBR[weekday_from_civil(now.year, now.month, now.day)];
            let day = now.day as u8;
            state.date_line = [
                weekday[0],
                weekday[1],
                weekday[2],
                b',',
                b' ',
                b'0' + day / 10,
                b'0' + day % 10,
                b' ',
                month_name[0],
                month_name[1],
                month_name[2],
            ];
        }
        None => state.date_line = [b' '; LOCK_DATE_TEXT_LEN],
    }
    state.clock_source_ok = true;
}

/// Reads the two device figures the widgets dashboard prints as numbers.
///
/// Returns whether any reading moved, so the caller can repaint only when the
/// screen would actually show something different.
///
/// WHY these are queried and not written into the painter: RAM size and disk
/// capacity are properties of the machine the guest is running on, and the same
/// image boots with 1 GiB in Device Studio and with whatever a developer's QEMU
/// line says. A literal in the source can only ever be right by luck, and the
/// dashboard printed "13.2 GB" and "6.00 GB" while the kernel was reporting
/// neither.
///
/// WHY a refused query clears the validity flag instead of leaving the last
/// number up: the card claims to show what the device has. A number that might
/// belong to a query that no longer answers is not a reading, so the card falls
/// back to saying it has none.
fn refresh_system_readings(state: &mut LauncherState) -> bool {
    let mut moved = false;
    match std::memory_telemetry() {
        Ok(telem) => {
            if state.memory_total_bytes != telem.total_bytes
                || state.memory_used_bytes != telem.used_bytes
                || !state.memory_state_valid
            {
                state.memory_total_bytes = telem.total_bytes;
                state.memory_used_bytes = telem.used_bytes;
                state.memory_state_valid = true;
                moved = true;
            }
        }
        Err(_) => {
            if state.memory_state_valid {
                state.memory_state_valid = false;
                moved = true;
            }
        }
    }
    match std::storage_query() {
        Ok(bytes) => {
            if state.storage_total_bytes != bytes || !state.storage_state_valid {
                state.storage_total_bytes = bytes;
                state.storage_state_valid = true;
                moved = true;
            }
        }
        Err(_) => {
            if state.storage_state_valid {
                state.storage_state_valid = false;
                moved = true;
            }
        }
    }
    moved
}

/// Days-from-civil (Howard Hinnant's `days_from_civil`), re-expressed here so the
/// lock screen can name the weekday without pulling in a date library.
///
/// WHY compute it at all: the RTC reports a civil date but no weekday, and the
/// design's date line leads with the abbreviated weekday. Deriving it from the
/// reported date keeps every character on the line backed by hardware state.
fn weekday_from_civil(year: u32, month: u32, day: u32) -> usize {
    let y = year as i64;
    let m = month as i64;
    let d = day as i64;
    // Shift the year so that March starts the year, which removes the leap-day
    // special case from the month-length arithmetic.
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    // 1970-01-01 (days == 0) was a Thursday, index 4 in a Sunday-first week.
    (((days + 4) % 7 + 7) % 7) as usize
}
/// The uid the shell is running as.
///
/// WHY this is asked for and not written down: the account the launcher
/// unlocks is its own, and a literal uid is right only for the one account
/// the launcher was ever run as. The lock screen's swipe called it with a
/// literal, so the unlock was refused for every account but that one and
/// the swipe did nothing.
fn shell_uid() -> u32 {
    std::user_get_current()
}

fn parse_dec_u64(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for &b in bytes {
        if b.is_ascii_digit() {
            val = val.saturating_mul(10).saturating_add((b - b'0') as u64);
        }
    }
    val
}

/// Repaints nothing: it only refills the shell's cache.
///
/// Returns how many bytes the store actually wrote, so a caller that opens the
/// shade can state what it read without asking a second time. Zero means the
/// record query was refused and only a count came back.
///
/// It also records whether that answer differs from the one the cache held
/// before, in `notification_store_changed`, which is how a shade that is already
/// on screen learns that the store moved.
fn refresh_notifications(state: &mut LauncherState) -> usize {
    let uid = std::user_get_current();
    let locked = std::user_get_lock_state(uid).map(|s| s != std::UserLockState::Unlocked).unwrap_or(true);
    let mut buf = [0u8; 2048];
    let mut written = 0usize;
    let mut held = 0usize;
    if let Ok(n) = std::notification_query_records(uid, locked, &mut buf) {
        written = n;
        state.notifications = [NotificationRecord::EMPTY; 8];
        for line in buf[..n].split(|b| *b == b'\n') {
            if line.is_empty() || held >= state.notifications.len() {
                continue;
            }
            let mut parts = line.split(|b| *b == b'|');
            let Some(id_bytes) = parts.next() else { continue; };
            let Some(pkg_bytes) = parts.next() else { continue; };
            let Some(chan_bytes) = parts.next() else { continue; };
            let Some(prio_bytes) = parts.next() else { continue; };
            let Some(ticks_bytes) = parts.next() else { continue; };
            let Some(title_bytes) = parts.next() else { continue; };
            let body_bytes = parts.next().unwrap_or(b"");

            let id = parse_dec_u64(id_bytes);
            let prio = parse_dec_u64(prio_bytes) as u8;
            let ticks = parse_dec_u64(ticks_bytes);

            let mut rec = NotificationRecord::EMPTY;
            rec.id = id;
            rec.priority = prio;
            rec.timestamp_ticks = ticks;

            rec.pkg_len = pkg_bytes.len().min(24) as u8;
            rec.package_id[..rec.pkg_len as usize].copy_from_slice(&pkg_bytes[..rec.pkg_len as usize]);

            rec.chan_len = chan_bytes.len().min(16) as u8;
            rec.channel[..rec.chan_len as usize].copy_from_slice(&chan_bytes[..rec.chan_len as usize]);

            rec.title_len = title_bytes.len().min(32) as u8;
            rec.title[..rec.title_len as usize].copy_from_slice(&title_bytes[..rec.title_len as usize]);

            rec.body_len = body_bytes.len().min(64) as u8;
            rec.body[..rec.body_len as usize].copy_from_slice(&body_bytes[..rec.body_len as usize]);

            state.notifications[held] = rec;
            held += 1;
        }
    }
    // WHY a refused record read leaves this at zero and the old rows undrawn: the
    // cache then holds an answer the store has not just given, and a feed that
    // paints it says the device still has those notices.
    state.notification_records_held = held;
    // WHY the count is asked for beside the records rather than read off them: the
    // records are bounded by this shell's eight-row cache and by the bytes that fit
    // the buffer, so their length is a figure about the cache, not about the device.
    // The two arms are two reads, and a notice can be cancelled between them, so the
    // count is never allowed to fall below the rows this poll is about to draw --
    // a feed of eight cards under a "0 notifications" headline is the same lie the
    // cache length used to tell in the other direction.
    state.notification_count = std::notification_query(uid, locked).unwrap_or(0).max(held);
    let seen = store_fingerprint(&buf[..written], state.notification_count);
    state.notification_store_changed = seen != state.notification_store_fingerprint;
    state.notification_store_fingerprint = seen;
    written
}

/// A fingerprint of the store's answer, so a poll can tell "nothing happened"
/// from a notice that arrived while the shade was on screen.
///
/// FNV-1a over the record bytes the store wrote plus the count, because the feed
/// paints from those bytes alone: a store that would paint differently always
/// fingerprints differently. The count rides along so the fallback branch, where
/// only a count came back, still moves when the device has more to show.
fn store_fingerprint(answer: &[u8], count: usize) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let tail = count.to_le_bytes();
    for byte in answer.iter().chain(tail.iter()) {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

/// Repaints an already-open shade, and only when the store moved.
///
/// WHY the gesture path is not enough: opening the shade re-reads the store, but
/// a retirement notice, a message or a reminder posted after that reads nothing
/// on screen -- the poll had already refilled the cache, and the paint stayed
/// where the last gesture left it. The device then shows a feed that is behind
/// its own store, on the one screen whose job is to be current.
fn refresh_open_shade(surface: u32, state: &mut LauncherState) {
    if state.current_view != ViewMode::Notifications || !state.notification_store_changed {
        return;
    }
    let mut line = LineBuf::<128>::new();
    {
        use core::fmt::Write;
        let _ = write!(
            line,
            "[LAUNCHER] Notifications shade repainted: the store moved to {} records",
            state.notification_count
        );
    }
    std::log(line.as_str()).ok();
    render_view(surface, &state);
}

/// Opens the notifications shade from a gesture: re-reads the store, then paints.
///
/// WHY the shade asks again instead of painting the cache the last poll left
/// behind: a notice posted after that poll -- which is exactly what a memory
/// retirement does, because the launch that pays for it is what opens the shade
/// in the person's mind -- would otherwise sit in the store and never be shown,
/// and the shell would report "All 1" over a device holding two. The count it
/// read goes into the same log line the gesture already wrote, so the claim and
/// the measurement that supports it leave the guest together.
fn open_notifications_shade(surface: u32, state: &mut LauncherState, origin: &str) {
    state.current_view = ViewMode::Notifications;
    let uid = std::user_get_current();
    let bytes = refresh_notifications(state);
    let mut line = LineBuf::<160>::new();
    {
        use core::fmt::Write;
        let _ = write!(
            line,
            "[LAUNCHER] Notifications shade opened via {} (uid={} read {} bytes into {} records)",
            origin, uid, bytes, state.notification_records_held
        );
    }
    std::log(line.as_str()).ok();
    render_view(surface, &state);
}

/// Small stack buffer for formatting a log line without an allocator.
///
/// WHY this exists rather than a `heapless::String`: the shell is `#![no_std]`
/// with no heap, and `std::log` takes a `&str`. Formatting the app count into a
/// fixed buffer is the only way to report it.
struct LineBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LineBuf<N> {
    const fn new() -> Self {
        LineBuf { buf: [0u8; N], len: 0 }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> core::fmt::Write for LineBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for ch in s.bytes() {
            if self.len >= N {
                return Err(core::fmt::Error);
            }
            self.buf[self.len] = ch;
            self.len += 1;
        }
        Ok(())
    }
}

fn refresh_package_catalog(state: &mut LauncherState) {
    let mut buf = [0u8; 4096];
    let Ok(n) = std::package_registry(&mut buf) else {
        state.app_count = 0;
        return;
    };

    state.app_count = 0;
    for line in buf[..n].split(|b| *b == b'\n') {
        if state.app_count >= state.app_ids.len() {
            break;
        }
        let mut fields = line.split(|b| *b == b'|');
        let Some(id) = fields.next() else {
            continue;
        };
        let Some(_process) = fields.next() else {
            continue;
        };
        let Some(_version) = fields.next() else {
            continue;
        };
        let Some(status) = fields.next() else {
            continue;
        };
        let _path = fields.next();
        let Some(display_name) = fields.next() else {
            continue;
        };
        let Some(icon) = fields.next() else {
            continue;
        };
        let category = fields.next().unwrap_or(b"Tools");
        if status != b"active" || id.is_empty() || id.len() > 32 || display_name.is_empty() {
            continue;
        }
        if id == b"org.interos.launcher" || id == b"launcher"
            || id == b"org.interos.compositor" || id == b"compositor"
            || id == b"org.interos.init" || id == b"init" || id == b"user_init"
            || id == b"org.interos.card_demo" || id == b"card_demo" || id == b"app_card_demo"
            // webview_demo is no longer a package the launcher lists.
        {
            continue;
        }

        let idx = state.app_count;
        state.app_ids[idx][..id.len()].copy_from_slice(id);
        state.app_id_lens[idx] = id.len() as u8;

        let label_len = display_name.len().min(16);
        state.app_labels[idx][..label_len].copy_from_slice(&display_name[..label_len]);
        state.app_label_lens[idx] = label_len as u8;

        let icon_len = icon.len().min(4);
        state.app_icons[idx][..icon_len].copy_from_slice(&icon[..icon_len]);
        state.app_icons[idx][icon_len..].fill(b' ');

        let cat_len = category.len().min(8);
        state.app_categories[idx][..cat_len].copy_from_slice(&category[..cat_len]);
        state.app_category_lens[idx] = cat_len as u8;

        state.app_count += 1;
    }

    // WHY the clamp asks the drawer how many pages it paints: this divided by an
    // authored twelve while the grid laid out `drawer_columns * DRAWER_ROWS` tiles a
    // page, so a catalogue of thirteen had a second page the swipe rule would not turn
    // to and a dot row that insisted existed. One accessor -- the same one the painter
    // builds the grid through -- is what keeps the tiles, the dots and the swipe
    // answering the same question.
    let pages = screens::app_drawer::app_drawer_page_count(state);
    if state.app_drawer_page >= pages {
        state.app_drawer_page = pages.saturating_sub(1);
    }
}

// -----------------------------------------------------------------------------
// The search index
// -----------------------------------------------------------------------------

/// Probes the system AI embedding service and model weights via IPC and VFS.
///
/// Respects the Platform Truth Contract: never fabricates runtime or vector
/// capabilities. If the service is not in the system registry or physical
/// model weights are absent in `/system/models`, reports unavailable honestly
/// and activates deterministic token prefix matching fallback.
fn probe_system_ai_status() -> launcher::search::AiEmbeddingStatus {
    // 1. Probe the system service registry via IPC.
    let mut has_service = false;
    let mut abi_version = 0u16;

    let mut service_buf = [0u8; 1024];
    if let Ok(n) = std::service_list(&mut service_buf) {
        let payload = &service_buf[..n.min(service_buf.len())];
        for line in payload.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split(|&b| b == b'|');
            let Some(id_bytes) = parts.next() else { continue };
            let Some(abi_bytes) = parts.next() else { continue };
            let Some(state_bytes) = parts.next() else { continue };

            let Ok(id_str) = core::str::from_utf8(id_bytes) else { continue };
            let Ok(id) = id_str.trim().parse::<u8>() else { continue };

            if id == interos_std::ai::SERVICE_INFERENCE {
                let Ok(abi_str) = core::str::from_utf8(abi_bytes) else { continue };
                abi_version = abi_str.trim().parse::<u16>().unwrap_or(0);
                if state_bytes == b"Running" || state_bytes == b"running" {
                    has_service = true;
                }
                break;
            }
        }
    }

    if !has_service {
        return launcher::search::AiEmbeddingStatus::Unavailable("token prefix matching");
    }

    if abi_version != interos_std::ai::INFERENCE_ABI_VERSION {
        return launcher::search::AiEmbeddingStatus::Unavailable("wrong service ABI; token prefix matching");
    }

    // 2. Probe physical model weights via VFS across both system and user models.
    if std::cap_lookup(std::cap_type::FILE_SYSTEM_READ, 0).is_err() {
        return launcher::search::AiEmbeddingStatus::Unavailable("no VFS read authority; token prefix matching");
    }

    // WHY any file counts and not only a file whose name says "embed": the
    // install flow writes an offered file into the platform's own model slot,
    // and the service reads the file's own declaration to decide what it is.
    // A shell that looked for a name would call a device with a model in it
    // weightless, and the person would see a search that cannot answer for a
    // reason the device does not have.
    let mut model_buf = [0u8; 1024];
    let mut has_weights = false;
    for &dir in &["/system/models", "/data/models"] {
        if let Ok(n) = std::fs_list(dir, &mut model_buf) {
            let payload = &model_buf[..n.min(model_buf.len())];
            for line in payload.split(|&b| b == b'\n') {
                if line.is_empty() {
                    continue;
                }
                let end = line.iter().position(|&b| b == b'|').unwrap_or(line.len());
                let name = &line[..end];
                if name.is_empty() {
                    continue;
                }
                has_weights = true;
                break;
            }
            if has_weights {
                break;
            }
        }
    }

    if !has_weights {
        return launcher::search::AiEmbeddingStatus::Unavailable("token prefix matching");
    }

    launcher::search::AiEmbeddingStatus::Available { abi_version }
}

/// The staleness bound on the cached AI answer, in kernel ticks (1 ms each).
///
/// WHY a bound at all: an answer is a claim about a service that can go away, and
/// the platform contract forbids reporting a capability the runtime has not shown.
/// Past the bound the keystroke path ranks without AI and says so, until the next
/// search open re-probes and re-answers the cache.
const AI_PROBE_STALE_TICKS: u64 = 30_000;

/// The last answered AI probe and the tick it was answered at.
///
/// WHY statics and not state: the cache is a property of the service, not of a
/// screen, it is one `Copy` word plus a timestamp, and the shell has no heap.
static mut AI_PROBE_STATUS: Option<launcher::search::AiEmbeddingStatus> = None;
static mut AI_PROBE_TICKS: u64 = 0;

/// Records an answered probe. Only [`probe_system_ai_status`]'s caller -- the
/// search-opening path, which may pay the round trip once -- writes through here.
fn note_ai_probe(status: launcher::search::AiEmbeddingStatus) {
    unsafe {
        AI_PROBE_STATUS = Some(status);
        AI_PROBE_TICKS = current_ticks();
    }
}

/// The AI answer the keystroke path is allowed to use, without touching IPC.
///
/// WHY this exists: `probe_system_ai_status` ends in a blocking `receive_any`, and
/// `rank_search_results` used to call it (twice) on every keystroke -- typing
/// waited on a service that may never answer. A keystroke may only ever consume a
/// probe that was already answered and is still inside the staleness bound; with
/// no such answer this reports Unavailable, so the screen never claims semantic AI
/// the service did not confirm.
fn cached_ai_status() -> launcher::search::AiEmbeddingStatus {
    unsafe {
        match AI_PROBE_STATUS {
            Some(status)
                if current_ticks().saturating_sub(AI_PROBE_TICKS) <= AI_PROBE_STALE_TICKS =>
            {
                status
            }
            _ => launcher::search::AiEmbeddingStatus::Unavailable(
                "no answered AI probe within the staleness bound; token prefix matching",
            ),
        }
    }
}

/// The ranker the search runs with.
///
/// WHY this is a function and not a constant: this is the seam a model-backed
/// ranker plugs into. A semantic ranker asks the model manager's embedding
/// service for a vector for the query and for each candidate and scores the
/// candidate by the similarity of the two, so it is a different *source* for
/// the score rather than a different kind of entry -- the index, the result
/// list and the surface all stay as they are, and only the implementation of
/// `launcher::search::Ranker` changes. The exact-match ranker stays the
/// fallback, because a model that is not running has to leave the search
/// working: a search that silently stops answering is worse than one that
/// answers exactly.
///
/// WHY the status is a parameter: the factory used to probe for itself, so a
/// caller that had just probed paid the blocking round trip twice per keystroke.
/// The answer travels with the call instead.
fn search_ranker(ai_status: launcher::search::AiEmbeddingStatus) -> launcher::search::SemanticRanker {
    launcher::search::SemanticRanker::new(ai_status)
}

/// Rebuilds the search index from the platform, then ranks the query.
///
/// WHY the three sources are asked separately: the platform keeps the things a
/// person can search for in three places -- the package registry, the settings
/// catalogue and the shared storage -- and each has to be asked directly. A
/// hand-written list of app names would be a list of destinations that might
/// not be installed, and the old search offered exactly that: a "System Space"
/// entry that was a second copy of the Settings app's own page, under a name
/// that app does not have.
fn refresh_search_index(state: &mut LauncherState) {
    use launcher::search::{Entry, SearchKind, SourceState};

    state.search_index.clear();

    // 1. The installed packages.
    let mut registry = [0u8; 4096];
    match std::package_registry(&mut registry) {
        Ok(n) => {
            for line in registry[..n].split(|b| *b == b'\n') {
                let mut fields = line.split(|b| *b == b'|');
                let Some(id) = fields.next() else {
                    continue;
                };
                let Some(_process) = fields.next() else {
                    continue;
                };
                let Some(_version) = fields.next() else {
                    continue;
                };
                let Some(status) = fields.next() else {
                    continue;
                };
                let _path = fields.next();
                let Some(display_name) = fields.next() else {
                    continue;
                };
                let _icon = fields.next();
                let category = fields.next().unwrap_or(b"Tools");
                if status != b"active" || id.is_empty() || id.len() > 32 {
                    continue;
                }
                if is_shell_component(id) {
                    continue;
                }
                let title = if display_name.is_empty() { id } else { display_name };
                state
                    .search_index
                    .push(Entry::new(SearchKind::App, title, category, id));
            }
            state.search_index.set_apps_state(SourceState::Ready);
        }
        Err(_) => {
            state.search_index.set_apps_state(SourceState::Unavailable(
                "the package registry refused the query",
            ));
        }
    }

    // 2. The platform's settings surfaces.
    //
    // WHY the SDK's catalogue and not a list written here: the Settings app
    // renders these sections and the shell searches them, and two lists would
    // drift. One definition in the platform is the only arrangement that
    // cannot offer a section the Settings app does not have.
    let mut keyword_buf = [0u8; 96];
    for section in interos_std::settings::Section::ALL {
        let keywords = section_keywords(section, &mut keyword_buf);
        let entry = Entry::new(
            SearchKind::Settings,
            section.short_title(),
            b"Settings",
            section.short_title(),
        )
        .with_keywords(&keyword_buf[..keywords]);
        state.search_index.push(entry);
    }
    state
        .search_index
        .set_settings_state(launcher::search::SourceState::Ready);

    // 3. The shared storage.
    match list_storage_files(state) {
        Ok(()) => state
            .search_index
            .set_files_state(launcher::search::SourceState::Ready),
        Err(reason) => state.search_index.set_files_state(SourceState::Unavailable(reason)),
    }

    // 4. System AI & embedding service status (probed via registry/VFS).
    //
    // WHY the probe lives here and not in `rank_search_results`: opening the
    // search is the one moment a round trip is affordable -- there is no key
    // stream waiting on it -- and its answer is written through to the cache the
    // keystroke path reads, so typing never pays for IPC again.
    let ai_status = probe_system_ai_status();
    note_ai_probe(ai_status);
    match ai_status {
        launcher::search::AiEmbeddingStatus::Available { .. } => {
            state.search_index.set_ai_state(launcher::search::SourceState::Ready);
        }
        launcher::search::AiEmbeddingStatus::Unavailable(reason) => {
            state.search_index.set_ai_state(launcher::search::SourceState::Unavailable(reason));
        }
    }

    rank_search_results(state);
}

/// Runs the query across the index.
fn rank_search_results(state: &mut LauncherState) {
    let raw_query = &state.search_query[..state.search_query_len];
    let (mode, query) = launcher::search::classify_intent(
        raw_query,
        if state.command_mode_explicit {
            Some(state.command_mode)
        } else {
            None
        },
    );
    state.command_mode = mode;
    // The query is copied out of the state so that the retrieval step can take
    // the state mutably while the query is still in hand.
    let mut owned_query = [0u8; 32];
    let owned_len = query.len().min(owned_query.len());
    owned_query[..owned_len].copy_from_slice(&query[..owned_len]);
    let query = &owned_query[..owned_len];
    let ai_status = cached_ai_status();
    match ai_status {
        launcher::search::AiEmbeddingStatus::Available { .. } => {
            state.search_index.set_ai_state(launcher::search::SourceState::Ready);
        }
        launcher::search::AiEmbeddingStatus::Unavailable(reason) => {
            state.search_index.set_ai_state(launcher::search::SourceState::Unavailable(reason));
        }
    }
    let ranker = if ai_status.is_available()
        && !query.is_empty()
        && state.command_mode == launcher::search::CommandMode::Find
    {
        update_semantic_retrieval(state);
        search_ranker(ai_status)
    } else {
        search_ranker(ai_status)
    };
    // WHY the retrieval verdict can override the probe's: the probe answers
    // "is the embedding service there", and the retrieval flags answer "could
    // the corpus actually be asked" -- a search service that is not answering,
    // or that refused this query, leaves the ranking on names, and a surface
    // that said only "embedding service online" over a ranking that never ran
    // would be claiming a retrieval the platform did not give. WHY it sits
    // after the ranking step: the retrieval step above is what sets the flags,
    // and the verdict has to describe the state this ranking ran in.
    if state.ai_search_refused {
        state.search_index.set_ai_state(launcher::search::SourceState::Unavailable(
            launcher::search::retrieval_refusal_reason(state.ai_search_refused_status),
        ));
    } else if state.ai_search_down {
        state.search_index.set_ai_state(launcher::search::SourceState::Unavailable(
            launcher::search::RETRIEVAL_SERVICE_DOWN,
        ));
    } else if state.ai_search_too_long {
        // WHY the query that did not go gets the source's verdict: the AI
        // source is the service the query would have gone to, and a query the
        // frame could not carry never went -- the line says so, instead of
        // staying silently lexical or reading as "nothing matched".
        state.search_index.set_ai_state(launcher::search::SourceState::Unavailable(
            launcher::search::RETRIEVAL_QUERY_TOO_LONG,
        ));
    } else if state.ai_search_send_failed {
        // WHY a refused send gets the same shape of verdict: the request never
        // reached the service, which is a fact about the request, not about
        // the corpus -- and it is not "nothing matched".
        state.search_index.set_ai_state(launcher::search::SourceState::Unavailable(
            launcher::search::RETRIEVAL_SEND_FAILED,
        ));
    }
    // WHY the frame is consulted after the retrieval step and not through the
    // probe's availability: the frame in hand is the service's own answer for
    // this question, and the device's own model pass takes longer than the
    // probe's staleness bound. A shell that ranked on the probe alone would
    // throw away every answer it received -- the answer arrives, the probe has
    // expired, and the rows stay empty.
    let raw_len = state.search_query_len;
    let frame_answers = state.ai_frame_len > 0
        && frame_answers_query(state, &state.search_query[..raw_len]);
    let ranker = if frame_answers {
        // WHY the AI source is ready here: the service answered this question
        // with this frame. The source is the service, and it is here.
        state
            .search_index
            .set_ai_state(launcher::search::SourceState::Ready);
        launcher::search::SemanticRanker::with_cached_frame(
            ai_status,
            &state.ai_frame[..state.ai_frame_len],
        )
    } else {
        ranker
    };
    state.search_results = state.search_index.search(query, &ranker);

    // Command Space dispatch for Ask and Do modes
    if state.command_mode == launcher::search::CommandMode::Ask && !query.is_empty() {
        // WHY the question is asked for and the answer collected across wakes,
        // and not waited for here: this runs on every keystroke, and a real
        // generation takes far longer than the shell's poll window. The old
        // code sent a fresh request per keystroke, waited fifty ticks once, and
        // answered every outcome -- including "the answer has not arrived yet"
        // -- with the same invented sentence about weights. The request goes
        // out at most one at a time, after the typing settles, and the answer
        // is collected when it lands.
        update_ask_generation(state);
    } else if state.command_mode == launcher::search::CommandMode::Do && !query.is_empty() {
        if let Some((tool_id, args)) = launcher::search::parse_action_query(query) {
            state.planned_tool_id = tool_id;
            state.planned_args_len = args.len().min(state.planned_args.len());
            state.planned_args[..state.planned_args_len].copy_from_slice(&args[..state.planned_args_len]);
            if let Ok(st) = launcher::search::query_agent_propose_plan(tool_id, args) {
                match st {
                    launcher::search::AgentPlanReply::Plan { status, .. } => {
                        state.planned_refusal = false;
                        state.planned_status = status as u32;
                    }
                    launcher::search::AgentPlanReply::Refused { status, reason, reason_len } => {
                        // WHY the refusal is kept apart from the plan status: the
                        // service said no before a plan ever existed, and the
                        // refusal code rides in the reply header -- reading it
                        // as a plan status is how an unauthorised caller (3)
                        // used to paint as "Action completed successfully". The
                        // plan status underneath is Failed: the proposal failed,
                        // and the consent gate stays closed on it.
                        state.planned_refusal = true;
                        state.planned_refusal_status = status;
                        state.planned_refusal_len =
                            reason_len.min(state.planned_refusal_reason.len());
                        state.planned_refusal_reason[..state.planned_refusal_len]
                            .copy_from_slice(&reason[..state.planned_refusal_len]);
                        state.planned_status = 4;
                    }
                    launcher::search::AgentPlanReply::Truncated => {
                        state.planned_refusal = false;
                        // Failed: the agent service's reply carried no readable plan status
                        state.planned_status = 4;
                    }
                }
            } else {
                state.planned_refusal = false;
                state.planned_status = 4; // Failed: agent unavailable or unauthenticated
            }
        } else {
            state.planned_tool_id = 0;
            state.planned_args_len = 0;
            state.planned_status = 0;
            state.planned_refusal = false;
        }
    } else {
        state.ai_answer_len = 0;
        state.ai_answer_unavailable = false;
        state.planned_tool_id = 0;
        state.planned_args_len = 0;
        state.planned_status = 0;
        state.planned_refusal = false;
    }
}

/// Whether the retrieval frame in hand answers the query in hand.
///
/// WHY the question is asked of the frame and not of the service: the frame
/// carries the scores for one question, and a frame from another question
/// would put this question's name on that question's numbers.
fn frame_answers_query(state: &LauncherState, query: &[u8]) -> bool {
    state.ai_frame_query_len == query.len()
        && state.ai_frame_query[..state.ai_frame_query_len] == *query
}

/// The quiet period between the last keystroke and a retrieval request, in
/// kernel ticks (1 ms each).
///
/// WHY a quiet period at all: the service embeds the query with the device's
/// own engine, and every retrieval costs one model pass. Asking again while
/// the person is still typing would spend a pass on every prefix of the
/// question -- a question of eighteen letters would cost eighteen passes, and
/// every one of them but the last would answer a question nobody asked.
const AI_RETRIEVAL_QUIET_TICKS: u64 = 1500;

/// Collects the retrieval answer, if it has landed, and says whether the
/// ranking has to be run again.
///
/// WHY the answer is collected and not waited for: the service embeds the
/// query with the device's own engine, which reads the whole model file again,
/// and a shell that blocked on that would stop answering taps for the length
/// of a model pass.
fn poll_semantic_retrieval(state: &mut LauncherState) -> bool {
    if !state.ai_pending {
        return false;
    }
    let mut frame = [0u8; launcher::search::SEARCH_FRAME_MAX];
    match launcher::search::collect_service_search_frame(&mut frame) {
        Some(launcher::search::RetrievalAnswer::Frame(len)) => {
            state.ai_frame[..len].copy_from_slice(&frame[..len]);
            state.ai_frame_len = len;
            state.ai_frame_query[..state.ai_pending_query_len]
                .copy_from_slice(&state.ai_pending_query[..state.ai_pending_query_len]);
            state.ai_frame_query_len = state.ai_pending_query_len;
            state.ai_pending = false;
            // The service answered this query with hits: any earlier refusal of
            // it is history, not the current verdict.
            state.ai_search_refused = false;
            state.ai_search_refused_status = 0;
            // The shell's own account of what the retrieval brought back.
            //
            // WHY this line and not a count in the paint: the rows the retrieval
            // re-ranks are the platform's own entries, and the number of hits the
            // service found is a fact about the service's answer. It is printed so
            // that a reader of the device's transcript can see the answer arrive.
            {
                use core::fmt::Write;
                let mut line = LineBuf::<160>::new();
                let hits = launcher::search::frame_hit_count(&state.ai_frame[..len]);
                let query_len = state.ai_frame_query_len.min(32);
                let _ = writeln!(
                    line,
                    "[LAUNCHER] retrieval: {hits} hits for the query '{}'.",
                    core::str::from_utf8(&state.ai_frame_query[..query_len]).unwrap_or("")
                );
                std::log(line.as_str()).ok();
            }
            true
        }
        Some(launcher::search::RetrievalAnswer::Refused(status)) => {
            // WHY a refusal lands as an answer of its own: the platform did
            // answer -- it said no -- and a shell that dropped that silence
            // would stay lexical with no line saying the retrieval service
            // could not answer. The verdict the surface gives carries the
            // service's own status code, in the platform's words.
            state.ai_pending = false;
            state.ai_search_refused = true;
            state.ai_search_refused_status = status;
            {
                use core::fmt::Write;
                let mut line = LineBuf::<128>::new();
                let _ = write!(
                    line,
                    "[LAUNCHER] retrieval: the search service refused the query (status {status})."
                );
                std::log(line.as_str()).ok();
            }
            true
        }
        None => false,
    }
}

/// Keeps the shell's one outstanding retrieval in step with the query, and
/// says whether an answer landed.
///
/// WHY the request goes out and the answer is collected later: the service
/// embeds the query with the device's own engine, which reads the whole model
/// file again, and a shell that blocked on that would stop answering taps for
/// the length of a model pass. The ranking therefore continues on the lexical
/// path until the answer lands, and the answer is used only for the question it
/// was asked.
fn update_semantic_retrieval(state: &mut LauncherState) -> bool {
    let mut landed = poll_semantic_retrieval(state);

    let query_len = state.search_query_len.min(32);
    let mut query = [0u8; 32];
    query[..query_len].copy_from_slice(&state.search_query[..query_len]);

    if query_len == 0 {
        state.ai_frame_len = 0;
        state.ai_pending = false;
        return landed;
    }

    // A query the person is still typing: the request waits for the typing to
    // settle rather than spending a model pass on a prefix of the question.
    if state.ai_typed_query_len != query_len
        || state.ai_typed_query[..query_len] != query[..query_len]
    {
        state.ai_typed_query[..query_len].copy_from_slice(&query[..query_len]);
        state.ai_typed_query_len = query_len;
        state.ai_typed_tick = current_ticks();
        return landed;
    }

    // The frame in hand already answers this question.
    if frame_answers_query(state, &query[..query_len]) {
        return landed;
    }

    // One request at a time: a second request would be a second model pass
    // for a question the first one is already answering.
    if state.ai_pending {
        return landed;
    }

    let now = current_ticks();
    if now.saturating_sub(state.ai_typed_tick) < AI_RETRIEVAL_QUIET_TICKS {
        return landed;
    }

    match launcher::search::send_service_search_request(&query[..query_len]) {
        launcher::search::SearchRequestOutcome::Sent => {
            state.ai_pending_query[..query_len].copy_from_slice(&query[..query_len]);
            state.ai_pending_query_len = query_len;
            state.ai_pending = true;
            // A new attempt is in flight: the earlier verdict -- whatever the
            // service last said -- is history until this attempt answers.
            state.ai_search_down = false;
            state.ai_search_refused = false;
            state.ai_search_refused_status = 0;
            state.ai_search_too_long = false;
            state.ai_search_send_failed = false;
        }
        launcher::search::SearchRequestOutcome::ServiceDown => {
            // WHY the verdict change reports as a landing: the surface has to
            // say the retrieval service is unavailable rather than staying
            // silently lexical, and the repaint is what puts that line up.
            // WHY the earlier verdicts are cleared with it: one verdict
            // describes the attempt this query just made, and a stale verdict
            // from another query would name a fact the platform did not give.
            if !state.ai_search_down {
                state.ai_search_down = true;
                state.ai_search_refused = false;
                state.ai_search_refused_status = 0;
                state.ai_search_too_long = false;
                state.ai_search_send_failed = false;
                landed = true;
            }
        }
        launcher::search::SearchRequestOutcome::TooLong => {
            // WHY a query that did not go reports as a landing of its own: the
            // surface has to say the query was longer than the request frame
            // carries, rather than showing hits for its first bytes as if the
            // search had run on the whole query the person typed.
            if !state.ai_search_too_long {
                state.ai_search_too_long = true;
                state.ai_search_down = false;
                state.ai_search_refused = false;
                state.ai_search_refused_status = 0;
                state.ai_search_send_failed = false;
                landed = true;
            }
        }
        launcher::search::SearchRequestOutcome::SendFailed => {
            // WHY a refused send is said and not dropped: the request never
            // reached the service, and a surface that stayed silently lexical
            // would read as a search that ran and found nothing -- two
            // different facts, and the person is owed the difference.
            if !state.ai_search_send_failed {
                state.ai_search_send_failed = true;
                state.ai_search_down = false;
                state.ai_search_refused = false;
                state.ai_search_refused_status = 0;
                state.ai_search_too_long = false;
                landed = true;
            }
        }
    }

    landed
}

/// The quiet period between the last keystroke and a generation request, in
/// kernel ticks (1 ms each).
///
/// WHY a quiet period for Ask as well as for retrieval: a generation is one
/// model pass on the device -- the most expensive thing the shell asks for --
/// and a shell that asked on every keystroke would spend a pass on every
/// prefix of the question. The Ask path keeps its own typed-query tracker
/// because the retrieval path's tracker runs on different wakes.
const AI_ANSWER_QUIET_TICKS: u64 = 1500;

/// The wait bound on a generation answer, in kernel ticks (1 ms each).
///
/// WHY a bound at all: the platform's answer arrives when the device's model
/// pass finishes, and a shell with no bound would hold "waiting" forever after
/// a request whose answer never comes. WHY it is longer than the probe's
/// staleness bound: a generation reads the whole model file and decodes tokens,
/// and declaring it dead on a probe-sized bound would report "no answer" while
/// the answer was coming. A timeout says timeout -- the platform sent no answer
/// within the wait -- and never claims the weights are missing unless the
/// platform said the weights are missing.
const AI_ANSWER_TIMEOUT_TICKS: u64 = 60_000;

/// Whether the answer in hand answers the query in hand.
///
/// WHY the question is asked of the held answer and not of the service: a
/// generation answer carries no identity of its own, and an answer to one
/// question read as the answer to another is how a shell attributes the
/// model's words to the wrong words.
fn answer_answers_query(state: &LauncherState, query: &[u8]) -> bool {
    state.ai_answer_query_len == query.len()
        && state.ai_answer_query[..state.ai_answer_query_len] == *query
        && (state.ai_answer_len > 0 || state.ai_answer_unavailable)
}

/// Collects the platform's answer to the outstanding generation request, if it
/// has landed, and says whether the surface has to be repainted.
///
/// WHY the answer is collected and not waited for: a real generation takes far
/// longer than the shell's poll window, and a shell that blocked on it would
/// stop answering taps for the length of a model pass. The request went out;
/// this is asked on every wake, and the answer is used only for the question
/// it was asked.
///
/// WHY the platform's own reason is kept: the service answers a refusal with
/// the sentence that says why, and the old code replaced every one of them
/// with "no local model weights loaded" -- on a device whose weights were
/// present and working. A timeout is reported as a timeout, and an unreadable
/// reply as an unreadable reply; none of the three is the weights sentence
/// unless the platform sent it.
fn poll_ask_answer(state: &mut LauncherState) -> bool {
    if !state.ai_waiting {
        return false;
    }
    let mut answer = [0u8; launcher::search::GENERATE_ANSWER_MAX];
    if let Some(outcome) = launcher::search::collect_generate_answer(&mut answer) {
        // The answer travels with the question it was asked.
        state.ai_answer_query[..state.ai_asked_query_len]
            .copy_from_slice(&state.ai_asked_query[..state.ai_asked_query_len]);
        state.ai_answer_query_len = state.ai_asked_query_len;
        state.ai_waiting = false;
        match outcome {
            launcher::search::GenerateOutcome::Answered { len } => {
                state.ai_answer_len = len.min(state.ai_answer_text.len());
                state.ai_answer_text[..state.ai_answer_len]
                    .copy_from_slice(&answer[..state.ai_answer_len]);
                state.ai_answer_unavailable = false;
            }
            launcher::search::GenerateOutcome::Refused { reason_len, .. } => {
                state.ai_answer_unavailable = true;
                if reason_len == 0 {
                    // WHY a sentence of the shell's own here: the platform
                    // refused and named no reason, and "no reason" has to be
                    // said as such rather than dressed as a reason.
                    let text = b"The platform refused the request and gave no reason.";
                    state.ai_answer_len = text.len().min(state.ai_answer_text.len());
                    state.ai_answer_text[..state.ai_answer_len]
                        .copy_from_slice(&text[..state.ai_answer_len]);
                } else {
                    let take = reason_len.min(state.ai_answer_text.len());
                    state.ai_answer_len = take;
                    state.ai_answer_text[..take].copy_from_slice(&answer[..take]);
                }
            }
            launcher::search::GenerateOutcome::Unreadable => {
                state.ai_answer_unavailable = true;
                let text = b"The platform's reply was not a form the shell can read.";
                state.ai_answer_len = text.len().min(state.ai_answer_text.len());
                state.ai_answer_text[..state.ai_answer_len].copy_from_slice(&text[..state.ai_answer_len]);
            }
        }
        {
            use core::fmt::Write;
            let mut line = LineBuf::<128>::new();
            let query_len = state.ai_answer_query_len.min(32);
            let _ = write!(
                line,
                "[LAUNCHER] ask: the platform answered for the query '{}'.",
                core::str::from_utf8(&state.ai_answer_query[..query_len]).unwrap_or("")
            );
            std::log(line.as_str()).ok();
        }
        return true;
    }
    // WHY a timeout is reported as a timeout: the platform sent no answer
    // within the wait, which is a fact about the wait, not about the weights.
    let now = current_ticks();
    if now.saturating_sub(state.ai_ask_sent_tick) >= AI_ANSWER_TIMEOUT_TICKS {
        state.ai_answer_query[..state.ai_asked_query_len]
            .copy_from_slice(&state.ai_asked_query[..state.ai_asked_query_len]);
        state.ai_answer_query_len = state.ai_asked_query_len;
        state.ai_waiting = false;
        state.ai_answer_unavailable = true;
        let text = b"The platform sent no answer within the wait.";
        state.ai_answer_len = text.len().min(state.ai_answer_text.len());
        state.ai_answer_text[..state.ai_answer_len].copy_from_slice(&text[..state.ai_answer_len]);
        std::log("[LAUNCHER] ask: the platform sent no answer within the wait.").ok();
        return true;
    }
    false
}

/// Keeps the shell's one outstanding generation request in step with the query,
/// and says whether the surface has to be repainted.
///
/// WHY the request goes out and the answer is collected later: the device's
/// model pass takes far longer than the shell's poll window, and a shell that
/// blocked on it would stop answering taps for the length of it. The request
/// waits for the typing to settle, one is outstanding at a time, and the
/// answer is collected across wakes by [`poll_ask_answer`].
fn update_ask_generation(state: &mut LauncherState) -> bool {
    // WHY the poll runs before the mode gate: a late answer to a question asked
    // before the mode changed is still the platform's answer, and it is stored
    // for the question it was asked -- it is only the asking that Ask mode owns.
    let landed = poll_ask_answer(state);

    if state.command_mode != launcher::search::CommandMode::Ask {
        return landed;
    }

    let query_len = state.search_query_len.min(32);
    let mut query = [0u8; 32];
    query[..query_len].copy_from_slice(&state.search_query[..query_len]);

    if query_len == 0 {
        return landed;
    }

    // A query the person is still typing: the request waits for the typing to
    // settle rather than spending a model pass on a prefix of the question.
    let typed_settled = state.ai_ask_typed_query_len == query_len
        && state.ai_ask_typed_query[..query_len] == query[..query_len];
    if !typed_settled {
        state.ai_ask_typed_query[..query_len].copy_from_slice(&query[..query_len]);
        state.ai_ask_typed_query_len = query_len;
        state.ai_ask_typed_tick = current_ticks();
        return landed;
    }

    // The answer in hand already answers this question: asking again would
    // spend a model pass on a question the platform has already answered.
    if answer_answers_query(state, &query[..query_len]) {
        return landed;
    }

    let now = current_ticks();
    // WHY the decision is the library's pure function: the rule -- settled
    // typing, quiet period elapsed, one request at a time -- is the contract,
    // and a host test pins it without a device. `typed_settled` is true here
    // because the branch above returns while it is not.
    if launcher::search::ask_generation_due(
        query_len,
        typed_settled,
        state.ai_waiting,
        now,
        state.ai_ask_typed_tick,
        AI_ANSWER_QUIET_TICKS,
    ) {
        match launcher::search::send_generation_request(&query[..query_len]) {
            launcher::search::GenerateSend::Sent => {
                // WHY the record is the whole question: the question fit the
                // channel, so the frame carries all of it -- the library's
                // framing refuses a question that does not fit -- and the
                // bytes recorded as asked are exactly the bytes the platform
                // took. The answer, when it lands, is compared against this
                // same text.
                state.ai_asked_query[..query_len].copy_from_slice(&query[..query_len]);
                state.ai_asked_query_len = query_len;
                state.ai_ask_sent_tick = now;
                state.ai_waiting = true;
                // WHY the send reports as a landing: the waiting sentence is what the
                // surface must say from the moment the request is in flight, and the
                // repaint is what puts it up. Without this the card would stand blank
                // over a request the shell had already sent, until the answer landed.
                return true;
            }
            refused => {
                // WHY the refusal is on the card: the question did not go, and
                // a card that stood blank over an unasked question would read
                // as a question the platform had been asked and was still
                // deciding. Neither refusal enters the waiting state nor
                // records an asked query, because nothing was asked and
                // nothing is in flight.
                let text: &[u8] = match refused {
                    launcher::search::GenerateSend::TooLong => {
                        launcher::search::GENERATE_QUESTION_TOO_LONG.as_bytes()
                    }
                    _ => launcher::search::GENERATE_REQUEST_NOT_TAKEN.as_bytes(),
                };
                state.ai_answer_len = text.len().min(state.ai_answer_text.len());
                state.ai_answer_text[..state.ai_answer_len]
                    .copy_from_slice(&text[..state.ai_answer_len]);
                state.ai_answer_unavailable = true;
                // WHY the question is stamped as the one the held words are
                // about: the refusal is this question's verdict, and the next
                // wake must not re-announce it every tick -- the same reason a
                // landed refusal is stamped in `poll_ask_answer`.
                state.ai_answer_query[..query_len].copy_from_slice(&query[..query_len]);
                state.ai_answer_query_len = query_len;
                {
                    use core::fmt::Write;
                    let mut line = LineBuf::<128>::new();
                    let _ = write!(line, "[LAUNCHER] ask: the question did not go ({refused:?}).");
                    std::log(line.as_str()).ok();
                }
                // WHY the refusal reports as a landing: the sentence is what
                // the surface must say, and the repaint is what puts it up.
                return true;
            }
        }
    }

    landed
}

/// Whether a package is one of the shell's own parts.
///
/// WHY these are not searchable: the launcher, the compositor and the init
/// service are the shell, not destinations the person can be sent to, and a
/// search result that opens the shell itself is a result that does nothing.
fn is_shell_component(id: &[u8]) -> bool {
    id == b"org.interos.launcher"
        || id == b"launcher"
        || id == b"org.interos.compositor"
        || id == b"compositor"
        || id == b"org.interos.init"
        || id == b"init"
        || id == b"user_init"
        || id == b"org.interos.card_demo"
        || id == b"card_demo"
        || id == b"app_card_demo"
}

/// The section's keywords as one space-separated run.
fn section_keywords(section: interos_std::settings::Section, buf: &mut [u8; 96]) -> usize {
    let mut at = 0usize;
    for keyword in section.keywords() {
        if at > 0 {
            if at + 1 >= buf.len() {
                break;
            }
            buf[at] = b' ';
            at += 1;
        }
        let len = keyword.len().min(buf.len().saturating_sub(at));
        buf[at..at + len].copy_from_slice(&keyword[..len]);
        at += len;
    }
    at
}

/// Adds the files the platform lists in the shared storage to the index.
///
/// WHY the storage is listed one level deep: `/storage` holds the folders the
/// platform creates and the files a person has put there, and a file inside
/// `photos` is a file the person will look for. The listing is the platform's
/// own, so a file that is not there is not offered.
///
/// WHY the subtitle names the app that opens the row: a file row opens the
/// Files app, and a row that names a file and opens something else is a row
/// that does not say what it does. The path is on the row for the same
/// reason: it is where the file is.
fn list_storage_files(state: &mut LauncherState) -> Result<(), &'static str> {
    use launcher::search::{file_row_subtitle, Entry, SearchKind};

    let mut buf = [0u8; 4096];
    let listed = std::fs_list("/storage", &mut buf)
        .map_err(|_| "the platform refused the storage listing")?;
    let mut directories: [([u8; 48], usize); 8] = [([0; 48], 0); 8];
    let mut directory_count = 0usize;

    for line in buf[..listed].split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(|b| *b == b'|');
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(_size) = fields.next() else {
            continue;
        };
        let kind = fields.next().unwrap_or(b"file");
        if name.is_empty() {
            continue;
        }
        let mut path = [0u8; 48];
        let mut at = 0usize;
        for &byte in b"/storage/" {
            if at >= path.len() {
                break;
            }
            path[at] = byte;
            at += 1;
        }
        let len = name.len().min(path.len().saturating_sub(at));
        path[at..at + len].copy_from_slice(&name[..len]);
        at += len;

        if kind == b"dir" {
            if directory_count < directories.len() {
                let mut stored = [0u8; 48];
                stored[..at].copy_from_slice(&path[..at]);
                directories[directory_count] = (stored, at);
                directory_count += 1;
            }
            continue;
        }
        let mut subtitle = [0u8; 40];
        let sub_len = file_row_subtitle(&path[..at], &mut subtitle);
        state
            .search_index
            .push(Entry::new(SearchKind::File, name, &subtitle[..sub_len], &path[..at]));
    }

    // One level into each folder the storage holds.
    for index in 0..directory_count {
        let (path, len) = directories[index];
        let Ok(path_str) = core::str::from_utf8(&path[..len]) else {
            continue;
        };
        let mut inner = [0u8; 4096];
        let Ok(listed) = std::fs_list(path_str, &mut inner) else {
            continue;
        };
        for line in inner[..listed].split(|b| *b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split(|b| *b == b'|');
            let Some(name) = fields.next() else {
                continue;
            };
            let Some(_size) = fields.next() else {
                continue;
            };
            let kind = fields.next().unwrap_or(b"file");
            if name.is_empty() || kind == b"dir" {
                continue;
            }
            let mut full = [0u8; 48];
            let mut at = 0usize;
            for &byte in &path[..len] {
                if at >= full.len() {
                    break;
                }
                full[at] = byte;
                at += 1;
            }
            if at < full.len() {
                full[at] = b'/';
                at += 1;
            }
            let name_len = name.len().min(full.len().saturating_sub(at));
            full[at..at + name_len].copy_from_slice(&name[..name_len]);
            at += name_len;
            let mut subtitle = [0u8; 40];
            let sub_len = file_row_subtitle(&full[..at], &mut subtitle);
            state.search_index.push(Entry::new(
                SearchKind::File,
                name,
                &subtitle[..sub_len],
                &full[..at],
            ));
        }
    }

    Ok(())
}

/// Opens the result at `rank`.
///
/// WHY the three kinds open three different things: a result's label says what
/// it is, so what it opens has to be that thing. An app result opens the app,
/// a settings result opens the Settings app at that section, and a file
/// result opens the Files app -- the platform has no per-file launch intent
/// today, so the row names the file and the path it lives at and the Files app
/// is where files are browsed.
fn open_search_result(state: &mut LauncherState, rank: usize) -> bool {
    use launcher::search::SearchKind;

    let Some(hit) = state.search_results.hit(rank) else {
        return false;
    };
    let Some(entry) = state.search_index.get(hit.index as usize) else {
        return false;
    };
    let kind = entry.kind;
    let mut target = [0u8; 64];
    let len = entry.target().len().min(target.len());
    target[..len].copy_from_slice(&entry.target()[..len]);

    match kind {
        SearchKind::App => {
            let Ok(id) = core::str::from_utf8(&target[..len]) else {
                return false;
            };
            match std::app_launch(id) {
                Ok(task) => {
                    state.push_recent(id, task);
                    state.active_child = Some(task);
                    true
                }
                Err(_) => false,
            }
        }
        SearchKind::Settings => {
            // WHY the intent: the row says "Network", so it has to open the
            // Network page and not the Settings app's landing grid. The
            // Settings app reads this key at startup and opens the section it
            // names.
            let _ = std::settings_set("intent.view.settings", &target[..len]);
            match std::app_launch("org.interos.settings") {
                Ok(task) => {
                    state.active_child = Some(task);
                    true
                }
                Err(_) => false,
            }
        }
        SearchKind::File => match std::app_launch("org.interos.file_manager") {
            Ok(task) => {
                state.active_child = Some(task);
                true
            }
            Err(_) => false,
        },
    }
}

/// Brings the task on the switcher's card to the front.
///
/// WHY it falls back to launching the package: the platform can stop a task
/// without the shell hearing about it, and a card whose task is gone would
/// otherwise open nothing at all. The package the card names is the same
/// package the task was running, so launching it lands the person where the
/// card said they would be.
fn focus_recents_card(state: &mut LauncherState, slot: usize) -> bool {
    if slot >= state.recents_count {
        return false;
    }
    let card = state.recents_cards[slot];
    if card.task_id > 0 && std::app_focus(card.task_id).is_ok() {
        state.active_child = Some(card.task_id);
        return true;
    }
    let Ok(id) = core::str::from_utf8(card.package()) else {
        return false;
    };
    match std::app_launch(id) {
        Ok(task) => {
            let _ = std::app_focus(task);
            state.active_child = Some(task);
            state.recents_cards[slot].task_id = task;
            true
        }
        Err(_) => false,
    }
}

/// Reads the foreground app's surface into the switcher's picture store.
///
/// WHY this is the shell's job and not the switcher's: the app is in the
/// foreground, so its surface is behind the app's own window, and the only
/// moment the platform will hand those pixels over is while the app is still
/// running.
///
/// WHY the target is discovered from the surfaces and not only from
/// `state.active_child`: `active_child` names only apps this shell launched
/// itself (drawer, search, widgets). An app started through the Device
/// Studio bridge or another path the shell did not launch has no
/// `active_child`, so keying capture on it alone meant such an app was
/// captured never and its Recents card could only ever say "No preview".
/// The topmost visible surface's owner is the foreground app whoever
/// launched it, so the capture target is resolved from `window_list`
/// (id|owner|name|x|y|w|h|z|opacity|visible|input) and the owner is mapped
/// to its package through the runtime list. Shell-owned surfaces (the
/// launcher's own panels) are skipped. `active_child` is deliberately not
/// set from this discovery: the bridge-launched task is not this shell's
/// child to reap, and pretending otherwise would make the reap path steal
/// the foreground from a running app. `push_recent` is recorded so the
/// discovered app has a card; the picture store is keyed by package, so the
/// capture lands whether or not a card existed yet.
fn capture_foreground(state: &mut LauncherState) {
    // The visible surfaces, highest z first: (z_order, owner_task, surface_id).
    let mut windows = [0u8; 4096];
    let mut candidates: [(u32, u64, u32); 32] = [(0, 0, 0); 32];
    let mut cand_count = 0usize;
    if let Ok(n) = std::window_list(&mut windows) {
        for line in windows[..n].split(|b| *b == b'\n') {
            if line.is_empty() || cand_count >= candidates.len() {
                continue;
            }
            let mut id = 0u32;
            let mut owner = 0u64;
            let mut z_order = 0u32;
            let mut visible = 0u32;
            let mut have_id = false;
            for (idx, field) in line.split(|b| *b == b'|').enumerate() {
                let text = core::str::from_utf8(field).unwrap_or("");
                match idx {
                    0 => {
                        if let Ok(v) = text.parse::<u32>() {
                            id = v;
                            have_id = true;
                        }
                    }
                    1 => {
                        if let Ok(v) = text.parse::<u64>() {
                            owner = v;
                        }
                    }
                    7 => {
                        if let Ok(v) = text.parse::<u32>() {
                            z_order = v;
                        }
                    }
                    9 => {
                        if let Ok(v) = text.parse::<u32>() {
                            visible = v;
                        }
                    }
                    _ => {}
                }
            }
            if have_id && id != 0 && owner != 0 && visible == 1 {
                candidates[cand_count] = (z_order, owner, id);
                cand_count += 1;
            }
        }
    }
    for i in 0..cand_count {
        for j in (i + 1)..cand_count {
            if candidates[j].0 > candidates[i].0 {
                candidates.swap(i, j);
            }
        }
    }

    // The live tasks, so an owner task resolves to the package it runs.
    let mut tasks = [0u8; 4096];
    let mut live: [([u8; 32], usize, u64); 24] = [([0; 32], 0, 0); 24];
    let mut live_count = 0usize;
    if let Ok(n) = std::app_runtime_list(&mut tasks) {
        for line in tasks[..n].split(|b| *b == b'\n') {
            let mut fields = line.split(|b| *b == b'|');
            let Some(task_raw) = fields.next() else { continue; };
            let Some(package_id) = fields.next() else { continue; };
            let Some(process_state) = fields
                .next()
                .and_then(|v| core::str::from_utf8(v).ok())
                .and_then(|v| v.parse::<u8>().ok())
            else {
                continue;
            };
            let Ok(task_id) = core::str::from_utf8(task_raw).unwrap_or("").parse::<u64>() else {
                continue;
            };
            if process_state > 2 || package_id.is_empty() || package_id.len() > 32 {
                continue;
            }
            if live_count >= live.len() {
                break;
            }
            live[live_count].0[..package_id.len()].copy_from_slice(package_id);
            live[live_count].1 = package_id.len();
            live[live_count].2 = task_id;
            live_count += 1;
        }
    }

    for cand in candidates[..cand_count].iter() {
        let owner = cand.1;
        let surface = cand.2;
        let mut pkg_buf = [0u8; 32];
        let mut pkg_len = 0usize;
        for entry in live[..live_count].iter() {
            if entry.2 == owner {
                pkg_buf[..entry.1].copy_from_slice(&entry.0[..entry.1]);
                pkg_len = entry.1;
                break;
            }
        }
        if pkg_len == 0 {
            continue;
        }
        if is_shell_component(&pkg_buf[..pkg_len]) {
            continue;
        }
        if let Ok(pkg_str) = core::str::from_utf8(&pkg_buf[..pkg_len]) {
            state.push_recent(pkg_str, owner);
        }
        let _ = screens::activity::capture_package(&pkg_buf[..pkg_len], surface);
        return;
    }

    // Fallback for the shell-launched case the discovery above could not
    // resolve (for example a runtime list that has gone stale): the
    // `active_child` task's own card, captured as before.
    let Some(task) = state.active_child else {
        return;
    };
    for index in 0..state.recents_count {
        if state.recents_cards[index].task_id != task {
            continue;
        }
        let mut surface = state.recents_surfaces[index];
        if surface == 0 {
            for cand in candidates[..cand_count].iter() {
                if cand.1 == task {
                    surface = cand.2;
                    state.recents_surfaces[index] = surface;
                    break;
                }
            }
        }
        if surface == 0 {
            return;
        }
        let mut package = [0u8; 40];
        let len = state.recents_cards[index].package().len().min(40);
        package[..len].copy_from_slice(&state.recents_cards[index].package()[..len]);
        let _ = screens::activity::capture_package(&package[..len], surface);
        return;
    }
}

/// Rebuilds the task switcher's cards from the platform.
///
/// WHY the cards are the shell's recent apps and not only the live tasks: an
/// app in this platform exits when the person leaves it, so a switcher built
/// only from the live task list is empty every time it is opened -- an
/// honest answer to a question nobody asked. The card list is what the
/// person has been using, and each card says whether that app is still
/// running, so the live preview appears exactly when the platform really
/// has a picture to give.
fn refresh_recents_cards(state: &mut LauncherState) {
    use launcher::recents::{Card, MAX_CARDS};

    // The surfaces, so a card knows which picture to ask for.
    let mut windows = [0u8; 4096];
    let mut surfaces: [(u64, u32); 24] = [(0, 0); 24];
    let mut surface_count = 0usize;
    if let Ok(n) = std::window_list(&mut windows) {
        for line in windows[..n].split(|b| *b == b'\n') {
            let mut fields = line.split(|b| *b == b'|');
            let Some(id_raw) = fields.next() else {
                continue;
            };
            let Some(owner_raw) = fields.next() else {
                continue;
            };
            let Ok(id) = core::str::from_utf8(id_raw).unwrap_or("").parse::<u32>() else {
                continue;
            };
            let Ok(owner) = core::str::from_utf8(owner_raw).unwrap_or("").parse::<u64>() else {
                continue;
            };
            if surface_count >= surfaces.len() {
                break;
            }
            surfaces[surface_count] = (owner, id);
            surface_count += 1;
        }
    }

    // The live tasks, so a card knows whether its app is still running.
    let mut tasks = [0u8; 4096];
    let mut live: [([u8; 32], usize, u64); 16] = [([0; 32], 0, 0); 16];
    let mut live_count = 0usize;
    if let Ok(n) = std::app_runtime_list(&mut tasks) {
        for line in tasks[..n].split(|b| *b == b'\n') {
            let mut fields = line.split(|b| *b == b'|');
            let Some(task_raw) = fields.next() else {
                continue;
            };
            let Some(package_id) = fields.next() else {
                continue;
            };
            let Some(process_state) = fields
                .next()
                .and_then(|v| core::str::from_utf8(v).ok())
                .and_then(|v| v.parse::<u8>().ok())
            else {
                continue;
            };
            let Ok(task_id) = core::str::from_utf8(task_raw).unwrap_or("").parse::<u64>() else {
                continue;
            };
            if process_state > 2 || package_id.is_empty() || package_id.len() > 32 {
                continue;
            }
            // WHY the shell's own parts are left out: the switcher is for the
            // apps a person is using, and the launcher is the surface they are
            // looking at.
            if is_shell_component(package_id) {
                continue;
            }
            if live_count >= live.len() {
                break;
            }
            live[live_count].0[..package_id.len()].copy_from_slice(package_id);
            live[live_count].1 = package_id.len();
            live[live_count].2 = task_id;
            live_count += 1;
        }
    }

    let mut cards = [Card::EMPTY; MAX_CARDS];
    let mut card_surfaces = [0u32; MAX_CARDS];
    let mut count = 0usize;

    for slot in 0..3usize {
        let len = state.recent_app_lens[slot] as usize;
        if len == 0 || len > 32 {
            continue;
        }
        let package_id = &state.recent_apps[slot][..len];
        if count >= MAX_CARDS {
            break;
        }

        // Is that app still running?
        let mut task_id = 0u64;
        for entry in live.iter().take(live_count) {
            if entry.0[..entry.1] == *package_id {
                task_id = entry.2;
                break;
            }
        }
        let mut surface = 0u32;
        for slot_surface in surfaces.iter().take(surface_count) {
            if slot_surface.0 == task_id && task_id != 0 {
                surface = slot_surface.1;
                break;
            }
        }

        let mut card = Card::EMPTY;
        card.package_id[..len].copy_from_slice(package_id);
        card.package_len = len as u8;
        let mut label = [0u8; 24];
        let label_len = recents_label(state, package_id, &mut label);
        card.label = label;
        card.label_len = label_len as u8;
        card.task_id = task_id;
        card.focused = task_id != 0 && state.active_child == Some(task_id);
        // WHY the preview is asked of the switcher: the picture store lives
        // there, and the card's answer has to be the same answer the painter
        // will draw.
        card.preview = screens::activity::preview_state(package_id, task_id, surface);
        cards[count] = card;
        card_surfaces[count] = surface;
        count += 1;
    }

    state.recents_cards = cards;
    state.recents_surfaces = card_surfaces;
    state.recents_count = count;
    if count == 0 {
        state.activity_focus = 0;
    } else if state.activity_focus >= count {
        state.activity_focus = count - 1;
    }
    screens::activity::invalidate_activity_frame();
}

/// The name a card shows for a package.
///
/// WHY the registry's name when the catalogue knows the package: the
/// registry's display name is the one the package asked to be called, and
/// inventing one from the id would show "File Manager" for a package that
/// calls itself "Files".
fn recents_label(state: &LauncherState, package_id: &[u8], buf: &mut [u8; 24]) -> usize {
    for index in 0..state.app_count {
        let len = state.app_id_lens[index] as usize;
        if len > 0 && &state.app_ids[index][..len] == package_id {
            let label_len = (state.app_label_lens[index] as usize).min(buf.len());
            buf[..label_len].copy_from_slice(&state.app_labels[index][..label_len]);
            return label_len;
        }
    }
    launcher::text::humanise_package_id(package_id, buf).len()
}

fn suspend_background_apps(state: &LauncherState) {
    for card in state.recents_cards[..state.recents_count].iter() {
        if card.task_id != 0 {
            let _ = std::app_background_task(card.task_id);
        }
    }
}

fn refresh_runtime_recents(state: &mut LauncherState) {
    let mut buf = [0u8; 4096];
    let Ok(n) = std::app_runtime_list(&mut buf) else {
        refresh_recents_cards(state);
        return;
    };

    // Reset task IDs (they will be refreshed from running tasks)
    state.recent_task_ids = [0; 3];

    for line in buf[..n].split(|b| *b == b'\n') {
        let mut fields = line.split(|b| *b == b'|');
        let Some(task_raw) = fields.next() else {
            continue;
        };
        let Some(package_id) = fields.next() else {
            continue;
        };
        let Some(process_state) = fields
            .next()
            .and_then(|v| core::str::from_utf8(v).ok())
            .and_then(|v| v.parse::<u8>().ok())
        else {
            continue;
        };
        let Ok(task_id) = core::str::from_utf8(task_raw).unwrap_or("").parse::<u64>() else {
            continue;
        };

        if process_state > 2 || package_id.is_empty() || package_id.len() > 32 {
            continue;
        }

        // Match running tasks to existing recents slots
        let mut matched = false;
        for i in 0..3 {
            let len = state.recent_app_lens[i] as usize;
            if len > 0 && &state.recent_apps[i][..len] == package_id {
                state.recent_task_ids[i] = task_id;
                matched = true;
                break;
            }
        }
        if !matched {
            if let Ok(pkg_str) = core::str::from_utf8(package_id) {
                state.push_recent(pkg_str, task_id);
            }
        }
    }

    // WHY the cards are rebuilt here: the task switcher and this list are two
    // views of the same question -- what is running -- and asking the platform
    // twice would let them disagree.
    refresh_recents_cards(state);
}

#[allow(dead_code)]
fn package_id_at(state: &LauncherState, index: usize) -> Option<&str> {
    if index >= state.app_count {
        return None;
    }
    let len = state.app_id_lens[index] as usize;
    core::str::from_utf8(&state.app_ids[index][..len]).ok()
}

// -----------------------------------------------------------------------------
// Pixel-Accurate Screen Renderers
// -----------------------------------------------------------------------------

// ============================================================================
// Lock Screen design tokens
// ============================================================================
// Single source of truth for the lock surface. Every stage that touches this
// screen after this one reads its geometry from here rather than re-measuring.
//
// Source of truth: the supplied Lock Screen design panel. That panel's phone
// display interior measures 173 x 427 px (the interior spans x 28..200 and
// y 141..567 on the sheet). Every value whose name ends in `_REF` below is
// expressed in that panel's own pixel space; the matching logical values are the
// same measurement mapped onto the guest's 720 x 1440 surface, per axis, because
// the design panel is not drawn
// at the guest's aspect ratio:
//     x_logical = x_panel * 720 / 173
//     y_logical = y_panel * 1440 / 427
// Type sizes are the one exception: FONT_8X8 only draws at integer scales, so
// each scale below is the integer whose cap height (7 font rows) is nearest the
// measured cap height. The panel's typeface is markedly more condensed than
// FONT_8X8 (measured 0.68 glyph-widths per cap height against FONT_8X8's
// 1.14), so matching cap height makes every string wider than the panel's.
// Matching width instead would shrink the clock to 5% of screen height and
// stop it reading as the dominant element, so cap height wins.

/// Reference display width, in reference panel pixels.

/// The closed padlock that sits above the unlock hint.

/// The per-pixel colour function for one view.
///
/// WHY a function pointer instead of a `match` inside the pixel loop: the old loop
/// re-dispatched all nine variants for every one of the 1,036,800 pixels. The view
/// cannot change while a frame is being drawn, so the choice is loop-invariant and
/// the match was pure overhead -- and at `opt-level = 0` it was a nine-way
/// comparison chain per pixel rather than a jump table.
type ScreenPixelFn = fn(usize, usize, &LauncherState) -> u32;

/// Resolves a view to its renderer once, before any pixel is drawn.
fn screen_renderer(view: ViewMode) -> ScreenPixelFn {
    match view {
        ViewMode::BootScreen => screens::boot::get_boot_screen_color,
        ViewMode::PowerTransition => screens::power_transition::get_power_transition_color,
        ViewMode::HomeScreen => get_home_color,
        ViewMode::ActivitySpace => get_activity_color,
        ViewMode::QuickControls => get_quick_controls_color,
        ViewMode::LockScreen => get_lock_screen_color,
        ViewMode::PinEntry => get_pin_color,
        ViewMode::PowerMenu => get_power_menu_color,
        ViewMode::AppDrawer => get_app_drawer_color,
        ViewMode::Notifications => get_notifications_color,
        ViewMode::LiveWidgets => get_live_widgets_color,
        ViewMode::Search => screens::search::get_search_color,
    }
}

/// Guest ticks between two points, saturating at 0 if the counter wrapped.
fn tick_delta(a: Option<u64>, b: Option<u64>) -> u64 {
    match (a, b) {
        (Some(a), Some(b)) => b.wrapping_sub(a),
        _ => 0,
    }
}

/// Emits `[LAUNCHER] FRAME ticks=<n>`.
///
/// WHY this exists at all: "the frame is slow" is not actionable without a number
/// per frame, and the harness keys on fixed substrings, so the number has to go
/// somewhere that cannot break them. It is emitted *after* the matched line and
/// costs two `get_ticks` per frame.
///
/// WHY ticks rather than milliseconds: there is no clock in a `no_std` shell but
/// `get_ticks`, and the guest PIT only advances when the emulated CPU takes the
/// timer interrupt, so under TCG a tick is a poor proxy for wall time. Read it as
/// "guest CPU consumed", which is the part that scales.
fn log_frame_ticks(ticks: u64) {
    let mut line = LineBuf::<64>::new();
    {
        use core::fmt::Write;
        let _ = write!(line, "[LAUNCHER] FRAME ticks={}", ticks);
    }
    std::log(line.as_str()).ok();
}

/// Kind the kernel's gesture router reports for a drag that travelled far enough,
/// fast enough: `InputEventKind::Fling`.
const DRAG_FLING: u8 = 10;

/// Kind the same router reports for a slower drag: `InputEventKind::Pan`.
const DRAG_PAN: u8 = 4;

/// Whether `kind` is a drag this shell acts on as a swipe.
///
/// WHY both kinds: `InputRouter::dispatch_pointer_at` (`kernel/src/input/router.rs`)
/// turns a pointer release into `GestureKind::Fling` when the pointer travelled at
/// least 80 px AND was held no longer than `FLING_WINDOW_TICKS` (250), and into
/// `GestureKind::Scroll` otherwise; `InputEvent::from_canonical` maps those to
/// kinds 10 and 4. They are the same user action carrying the same `dx`/`dy`, so a
/// handler that tests only one of them answers "no gesture" to half of every swipe
/// the device can produce. A console `SWIPE` posts its whole Down/Move/Up sequence
/// from one serial line, so it is always inside the fling window and always arrives
/// as 10; so does a real finger flick. Verified on QEMU: `SWIPE 500 700 150 700 5`
/// reaches the launcher as `[INPUT POLL SUCCESS] Task 11 (launcher) got Fling`.
///
/// WHY a helper rather than `kind == 4 || kind == 10` at each site: the pair is
/// easy to half-apply, and a handler that quietly drops every fast swipe is
/// indistinguishable from a broken gesture until someone tries it in the harness.
#[inline]
fn is_drag(kind: u8) -> bool {
    kind == DRAG_PAN || kind == DRAG_FLING
}

/// Depth of the top edge band that starts a shade pull, and the travel a pull
/// must cover before it counts as one.
///
/// WHY these are separate: an edge swipe that never leaves the edge is a tap that
/// happened to start high, and a long travel that started mid-screen is a scroll
/// or a card dismissal. A shade pull is "pressed at the very top, then dragged
/// down a real distance".
/// Depth of the press band that starts a status-bar pull.
///
/// WHY this matches the 48px tap band below: a finger that taps the status
/// bar anywhere it can be tapped must also be able to drag from there. At 24
/// the pull only began in the top half of the tappable band, so a press at
/// y=40 opened nothing and the shade read as unreachable by finger.
const EDGE_PULL_ZONE: i64 = 48;
const EDGE_PULL_MIN: i64 = 60;

/// The point a completed gesture started at.
///
/// WHY this has to be reconstructed: the kernel reports ONE event per finished
/// gesture, carrying the RELEASE position plus the total displacement
/// (`kernel/src/input/router.rs`, `InputEvent::from_canonical`). Nothing
/// downstream ever learns where the finger went down. Every edge test that read
/// the release position therefore demanded that the finger come back to the edge
/// before the gesture counted - so a natural pull, pressed at y=20 and dragged
/// to y=320, arrived with `dy = +300` and `y = 320`, failed an `y <= 120` test,
/// and fell through to nothing. That is why the notification shade and Quick
/// Controls could not be reached by touch or trackpad at all, and only answered
/// to invisible taps inside the status bar.
///
/// Recovering the start point is exact rather than heuristic: `dx`/`dy` are the
/// total displacement from press to release, so press is release minus it.
fn press_point(input: &std::InputEvent) -> (i64, i64) {
    (
        input.x as i64 - input.dx as i64,
        input.y as i64 - input.dy as i64,
    )
}

/// Kind the kernel's gesture router reports for a press held past
/// `LONG_PRESS_TICKS` (500) without travelling further than `TAP_SLOP` (24):
/// `InputEventKind::LongPress` in `kernel/src/drivers/input.rs`.
///
/// WHY it is named here and not used inline: the shell already had a branch whose
/// comment read "Long-press opens Power Menu" while its condition was
/// `input.kind == 6`, which is `Back`. A long press therefore did nothing at all,
/// and the Back button popped the power menu instead. Both faults came from the
/// same bare literal, so the literal is what gets pinned to a name.
const LONG_PRESS: u8 = 3;

// The bottom navigation bar.
//
// WHY there is no geometry for it in this file any more: the three tap bands used
// to be written here and the three marks painted inside them used to be written in
// `screens/home.rs`, each from numbers that side typed for itself, and the only
// thing holding them together was a comment claiming they agreed. What they had
// actually drifted to is what the person on the device reported: the home pill was
// drawn 140 x 5 at y 1418, and the back and recents marks were built into the
// frame plan and never read by a pixel function, so the left and right thirds of
// the bottom of the screen answered a tap and showed nothing.
//
// WHAT DID NOT MOVE: `launcher::nav::target_at` is the committed hit test --
// y 1380..1440 split into three equal 240-wide thirds, which is what
// `tests/test_serial_tcp.py` taps (360, 1420) and what a person's muscle memory is
// trained on. This task makes the paint match the tap; it does not move the tap.
//
// The per-control behaviour, and why Back reports rather than re-rendering, is on
// the arm that runs it, in the input loop.

fn render_band(surface: u32, state: &LauncherState, min_y: usize, max_y: usize) {
    let min_y = min_y.min(H);
    let max_y = max_y.min(H);
    if min_y >= max_y {
        return;
    }
    // WHY the painted-view record is consulted before a single pixel: a band
    // redraws its rows and leaves every other row exactly as it found it, so it
    // only tells the truth while the surface already holds the view this beat is
    // answering from. When it does not, the untouched rows belong to another
    // screen, and that mixture is precisely the frame where a tap on a painted
    // drawer tile was hit-tested against the home grid and launched nothing.
    //
    // WHY a mismatch escalates to every row instead of refusing: the view this
    // beat asked for is the one that has to be on the panel, and a band cannot
    // put it there. Repainting the whole surface costs rows; it buys one surface
    // and one view, decided together, which is what the tap is about to trust.
    let view = state.current_view;
    let (min_y, max_y) = if painted_view().band_is_safe(view) {
        (min_y, max_y)
    } else {
        painted_view().paint_full(view);
        (0, H)
    };
    let draw = screen_renderer(view);
    let power_frame = (view == ViewMode::PowerMenu).then(|| screens::power::PowerMenuFrame::prepare(state));
    // WHY these three counters: a frame that takes seconds cannot be reasoned
    // about as one number. The three things a repaint does -- call the pixel
    // function, hand the result to the kernel, and tell the kernel we are still
    // alive -- cost wildly different amounts and only two of them are the
    // renderer's fault. Attributing them is the difference between knowing that
    // the pixel path needs rewriting and guessing that it does.
    let mut draw_ticks = 0u64;
    let mut write_ticks = 0u64;
    let mut beat_ticks = 0u64;
    let mut written = 0usize;

    let row_cache = row_damage_cache();
    let mut run_start_y = min_y;
    let mut run_rows = 0usize;
    let mut pending_hashes = [0u64; CHUNK_ROWS];
    let mut t_cursor = current_ticks_opt();

    for y in min_y..=max_y {
        if y < max_y {
            if (y - min_y) % CHUNK_ROWS == 0 {
                let t_beat_start = t_cursor;
                let _ = std::service_heartbeat(10);
                t_cursor = current_ticks_opt();
                beat_ticks += tick_delta(t_beat_start, t_cursor);
            }

            let t_draw_start = t_cursor;
            let row_base = run_rows * W;
            let row_hash = unsafe {
                if let Some(ref pf) = power_frame {
                    for x in 0..W {
                        CHUNK_BUF[row_base + x] = pf.color_at(x, y, state);
                    }
                } else {
                    for x in 0..W {
                        CHUNK_BUF[row_base + x] = draw(x, y, state);
                    }
                }
                hash_row(&CHUNK_BUF[row_base..row_base + W])
            };
            t_cursor = current_ticks_opt();
            draw_ticks += tick_delta(t_draw_start, t_cursor);

            if !row_cache.is_row_clean(y, row_hash) {
                if run_rows == 0 {
                    run_start_y = y;
                }
                pending_hashes[run_rows] = row_hash;
                run_rows += 1;
                if run_rows < CHUNK_ROWS {
                    continue;
                }
            } else if run_rows == 0 {
                continue;
            }
        }

        if run_rows > 0 {
            let t_write_start = t_cursor;
            let count = run_rows * W;
            let offset = run_start_y * W;
            let before = present_gate().pixels();
            surface_write_display(surface, offset, unsafe { &CHUNK_BUF[..count] });
            let after = present_gate().pixels();
            let accepted = after - before;
            written += accepted;
            if accepted == count {
                row_cache.mark_rows_written(run_start_y, &pending_hashes[..run_rows]);
            }
            t_cursor = current_ticks_opt();
            write_ticks += tick_delta(t_write_start, t_cursor);
            run_rows = 0;
        }
    }
    if min_y == 0 && max_y == H {
        row_cache.note_full_frame_if_complete();
    }
    // WHY the count is the gate's and not `W * H`: this line used to print the
    // panel's area for every frame, so a 60-row band and a whole-surface repaint
    // were indistinguishable in the log, and the number quoted as evidence that
    // the shell repainted 1,036,800 pixels after a launch was a constant. What
    // gets reported is what the kernel took, which is the only pixel count this
    // beat can honestly own.
    log_frame_breakdown(draw_ticks, write_ticks, beat_ticks, written);
}

/// Emits `[LAUNCHER] FRAMEBREAK draw= write= beat= px=`.
///
/// WHY a separate line from `FRAME ticks=`: the lifecycle harness keys on that
/// exact substring and must keep working, and the breakdown is a different fact
/// about the same frame. Splitting them lets a run attribute a slow frame
/// without touching the contract the existing harness depends on.
///
/// WHY `px` is an argument: it is the count of pixels this band actually handed
/// to the kernel, and the caller is the only thing that knows it. A constant
/// here would make every frame look like a full-surface repaint, which is the
/// false report this line used to file.
fn log_frame_breakdown(draw: u64, write: u64, beat: u64, px: usize) {
    let mut line = LineBuf::<96>::new();
    {
        use core::fmt::Write;
        let _ = write!(
            line,
            "[LAUNCHER] FRAMEBREAK draw={} write={} beat={} px={}",
            draw, write, beat, px
        );
    }
    std::log(line.as_str()).ok();
}

#[inline(never)]
fn volume_hud_pixel(x: usize, y: usize, volume: u8) -> u32 {
    const W_HUD: usize = 520;
    const H_HUD: usize = 160;
    if x >= W_HUD || y >= H_HUD { return 0; }

    // Capsule dimensions: 460 wide, 96 high, centered in 520x160
    const X0: usize = 30;
    const X1: usize = 490;
    const Y0: usize = 32;
    const Y1: usize = 128;
    const R: usize = 48;

    if x < X0 || x >= X1 || y < Y0 || y >= Y1 { return 0; }

    // Check circular ends of the stadium capsule
    let cy = (Y0 + Y1) / 2; // 80
    let dy = if y < cy { cy - y } else { y - cy };
    if x < X0 + R {
        let dx = (X0 + R) - x;
        if dx * dx + dy * dy > R * R { return 0; }
    } else if x >= X1 - R {
        let dx = x - (X1 - R - 1);
        if dx * dx + dy * dy > R * R { return 0; }
    }

    // 1. Vector Speaker Icon (centered at x = 84, y = 80)
    // Body / magnet box: x in 66..76, y in 73..87
    if x >= 66 && x < 76 && y >= 73 && y < 87 {
        return 0xFFFAF8F4;
    }
    // Speaker expanding cone: x in 76..92
    if x >= 76 && x < 92 {
        let half_h = 7 + (x - 76) * 12 / 16;
        if y >= 80 - half_h && y <= 80 + half_h {
            return 0xFFFAF8F4;
        }
    }
    // Dynamic Sound Waves or Mute Slash
    if volume == 0 {
        // Red diagonal strike-through cutting across speaker
        if x >= 62 && x <= 96 && y >= 64 && y <= 96 {
            let diff = (x as i32 - 62) - (y as i32 - 64);
            if diff.abs() <= 2 {
                return 0xFFFF453A; // Vivid red mute slash
            }
        }
    } else {
        // Sound wave arcs radiating from cone mouth (90, 80)
        let w_dx = x as i32 - 90;
        let w_dy = if y >= 80 { (y - 80) as i32 } else { (80 - y) as i32 };
        if w_dx > 0 && w_dy <= w_dx * 9 / 10 {
            let dist_sq = w_dx * w_dx + w_dy * w_dy;
            // Wave 1: Always when volume > 0 (radius ~14)
            if dist_sq >= 12 * 12 && dist_sq <= 15 * 15 {
                return 0xFF00E5FF;
            }
            // Wave 2: When volume >= 34 (radius ~22)
            if volume >= 34 && dist_sq >= 20 * 20 && dist_sq <= 23 * 23 {
                return 0xFF00D2FF;
            }
            // Wave 3: When volume >= 67 (radius ~30)
            if volume >= 67 && dist_sq >= 28 * 28 && dist_sq <= 31 * 31 {
                return 0xFF3884FF;
            }
        }
    }

    // 2. Volume Level Track (x in 130..360, y in 72..88, 16px high)
    const TRACK_X0: usize = 130;
    const TRACK_X1: usize = 360;
    const TRACK_Y0: usize = 72;
    const TRACK_Y1: usize = 88;
    const TRACK_R: usize = 8;
    if x >= TRACK_X0 && x < TRACK_X1 && y >= TRACK_Y0 && y < TRACK_Y1 {
        let t_cy = (TRACK_Y0 + TRACK_Y1) / 2; // 80
        let t_dy = if y < t_cy { t_cy - y } else { y - t_cy };
        let mut inside_track = true;
        if x < TRACK_X0 + TRACK_R {
            let t_dx = (TRACK_X0 + TRACK_R) - x;
            if t_dx * t_dx + t_dy * t_dy > TRACK_R * TRACK_R { inside_track = false; }
        } else if x >= TRACK_X1 - TRACK_R {
            let t_dx = x - (TRACK_X1 - TRACK_R - 1);
            if t_dx * t_dx + t_dy * t_dy > TRACK_R * TRACK_R { inside_track = false; }
        }

        if inside_track {
            let filled = TRACK_X0 + ((TRACK_X1 - TRACK_X0) * volume as usize) / 100;
            if x < filled {
                if x >= filled.saturating_sub(4) {
                    return 0xFFFFFFFF; // Radiant specular leading bead
                }
                // Gradient from deep electric cyan (0x007ACC) to bright radiant cyan (0x00E5FF)
                let t = ((x - TRACK_X0) * 255) / (TRACK_X1 - TRACK_X0);
                let g = 0x7A + ((0xE5 - 0x7A) * t / 255);
                let b = 0xCC + ((0xFF - 0xCC) * t / 255);
                return 0xFF000000 | ((g as u32) << 8) | (b as u32);
            } else {
                return 0xFF161C26; // Dark obsidian trough
            }
        }
    }

    // 3. Crisp Numeric Readout (x in 376..450, y in 70..90)
    let mut num_buf = [0u8; 6];
    let num_len = if volume == 0 {
        num_buf[..4].copy_from_slice(b"MUTE");
        4
    } else if volume == 100 {
        num_buf[..4].copy_from_slice(b"100%");
        4
    } else if volume >= 10 {
        num_buf[0] = b'0' + (volume / 10);
        num_buf[1] = b'0' + (volume % 10);
        num_buf[2] = b'%';
        3
    } else {
        num_buf[0] = b'0' + volume;
        num_buf[1] = b'%';
        2
    };

    let py = y - Y0;
    let t = (py * 255) / (Y1 - Y0);
    let luma = 14 - (t * 6 / 255);
    let bg = 0xFF000000 | ((luma as u32) << 16) | (((luma * 12 / 10) as u32) << 8) | ((luma * 16 / 10) as u32);
    if let Some(text_color) = test_text_aa(x, y, 382, 71, 1, &num_buf[..num_len], 0xFFFAF8F4, bg) {
        return text_color;
    }

    // 4. Obsidian Ceramic Glass Monolith Backdrop & Beveled Perimeter Rim
    // Top specular highlight edge
    if y == Y0 || (x < X0 + R && (y - Y0) <= 2) || (x >= X1 - R && (y - Y0) <= 2) {
        return 0x705A6E8C;
    }
    // Bottom border reflection
    if y == Y1 - 1 {
        return 0x30263042;
    }
    // Glass gradient body
    let py = y - Y0;
    let t = (py * 255) / (Y1 - Y0);
    let luma = 14 - (t * 6 / 255); // Subtle vertical glass lighting
    let alpha = 0xF0;
    (alpha << 24) | ((luma as u32) << 16) | (((luma * 12 / 10) as u32) << 8) | ((luma * 16 / 10) as u32)
}

fn render_volume_hud_cached(surface: u32, volume: u8, last_rendered: &mut Option<u8>) {
    if *last_rendered == Some(volume) {
        return;
    }
    render_volume_hud(surface, volume);
    *last_rendered = Some(volume);
}

fn render_volume_hud(surface: u32, volume: u8) {
    const HUD_W: usize = 520;
    const HUD_H: usize = 160;
    let total = HUD_W * HUD_H;
    let mut offset = 0usize;
    while offset < total {
        let count = (total - offset).min(CHUNK);
        let mut x = offset % HUD_W;
        let mut y = offset / HUD_W;
        unsafe {
            for i in 0..count {
                CHUNK_BUF[i] = volume_hud_pixel(x, y, volume);
                x += 1;
                if x == HUD_W { x = 0; y += 1; }
            }
            surface_write_display(surface, offset, &CHUNK_BUF[..count]);
        }
        offset += count;
    }
}

/// Steps the mixer's master volume by one notch through the audio service and
/// redraws whatever actually displays the level.
///
/// Returns `true` if the reported volume level changed (so the caller only
/// repaints `Dirty::ShadeLevel` when the value actually moved).
///
/// WHY the reading is taken from the reply and not from the request: the kernel
/// answers with the level the AC'97 register holds after the write, which is the
/// number this surface is allowed to print. Drawing the requested value would let
/// a refused or attenuated change look like one that happened.
///
/// WHY it refuses before it has ever read a level: with no known level there is
/// nothing to step *from*, and asking for `0 + 10` would put a number on the
/// screen that came from the panel rather than from the device.
fn step_master_volume(
    state: &mut LauncherState,
    hud_surface: Option<u32>,
    pacer: &mut FramePacer,
    ticks: u64,
    up: bool,
) -> bool {
    let prev_valid = state.volume_state_valid;
    let prev_volume = state.last_volume_percent;
    if !state.volume_state_valid {
        match std::audio_query_volume() {
            Ok(volume) if volume <= 100 => {
                state.last_volume_percent = volume as u8;
                state.volume_state_valid = true;
            }
            _ => {
                let _ = std::log("[LAUNCHER] Quick Controls volume step refused: the audio service reports no level.").ok();
                return false;
            }
        }
    }
    let requested = if up {
        (state.last_volume_percent as u32).saturating_add(10).min(100)
    } else {
        (state.last_volume_percent as u32).saturating_sub(10)
    };
    match std::audio_set_volume(requested) {
        Ok(volume) if volume <= 100 => {
            let new_vol = volume as u8;
            let changed = !prev_valid || prev_volume != new_vol;
            state.last_volume_percent = new_vol;
            state.volume_hud_until = ticks.saturating_add(VOLUME_HUD_TICKS);
            if let Some(id) = hud_surface {
                render_volume_hud_cached(id, state.last_volume_percent, &mut pacer.last_hud_volume);
                let _ = std::window_set_geometry(id, 100, 220, 100, true);
            }
            let mut line = LineBuf::<96>::new();
            {
                use core::fmt::Write;
                let _ = write!(
                    line,
                    "[LAUNCHER] Quick Controls set master volume to {}%.",
                    state.last_volume_percent
                );
            }
            std::log(line.as_str()).ok();
            changed
        }
        Ok(_) => {
            state.volume_state_valid = false;
            let _ = std::log("[LAUNCHER] Audio service returned an out-of-range level; volume reading hidden.").ok();
            prev_valid
        }
        Err(_) => {
            let _ = std::log("[LAUNCHER] Quick Controls volume step refused by the audio service.").ok();
            false
        }
    }
}

// -----------------------------------------------------------------------------
// Banded rendering: which rows an input actually changed
//
// WHY this exists: every state-changing input used to call `render_view`, which
// re-rasterised all 1,036,800 pixels and then flipped the surface. The kernel
// already offers a narrower present (`DrmKmsController::mark_present_rows` via
// `write_surface_pixels`, plus `diff_present_rows` at flip time), and the other
// apps in this tree took that offer by mapping each input onto the rows it
// moved. This is the shell doing the same thing.
//
// WHY the shell needs a variant per region rather than one band: the shell is
// twelve surfaces, and the rows a tap moves are different on each one. Naming
// the region after what moved is what keeps a band and the painter that draws
// it from being two numbers held together by hand, so every band below is read
// back from the screen that owns it (see `Dirty::rows`).
// -----------------------------------------------------------------------------

/// Which rows of the shell surface an input actually changed.
///
/// WHY `None` exists as a value and not as "the caller just does not render":
/// several inputs move nothing at all -- a tap that lands on no control, or a
/// button for the view that is already presented. Those must not repaint, and
/// making the answer a value is what lets one code path serve both.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dirty {
    /// Nothing moved; the surface is already correct, so do not render at all.
    None,
    /// HomeScreen: the Today / system card, whose only shell-owned state is the
    /// `task0_done` bit on its first row.
    HomeCard,
    /// ActivitySpace: the running-count strip above the deck and all three
    /// recents cards, which shift up when a card is dismissed or closed.
    ActivityCards,
    /// AppDrawer: the page grid and the pagination dots beneath it.
    DrawerPages,
    /// AppDrawer: the query field and everything the query filters -- the chip
    /// row, the grid and the dots.
    DrawerQuery,
    /// AppDrawer: the active category chip and the grid and dots it re-filters.
    ///
    /// WHY this is not `DrawerChips`: a chip tap changes which packages the page
    /// holds and how many pages there are, so the pill row and the pages below it
    /// move together, while the field above them cannot.
    DrawerFilter,
    /// Search: the query field, the result count headline, the result rows and
    /// the per-source verdict card -- everything a keystroke re-ranks.
    SearchQuery,
    /// Search: mode chip selection ([Find] [Ask] [Do]).
    SearchMode,
    /// The home surface's bottom navigation band: the three marks and the rows
    /// that answer them.
    ///
    /// WHY this is the narrowest band here: the bar is 60 of the panel's 1,440
    /// rows, and a tap on it is the single most repeated gesture on the device.
    /// The three controls live entirely inside `nav::band()`, which is both the
    /// rectangle the home painter fills and the rectangle `nav::target_at`
    /// answers, so nothing outside it can move.
    NavBar,
    /// LockScreen: the PIN pad's prompt, sub-prompt and entry dots.
    LockPinPad,
    /// LockScreen: the PIN pad's entry dots alone. WHY this is separate from
    /// `LockPinPad`: backspace removes one digit, which cannot move the prompt
    /// or the sub-prompt, so naming the whole pad would repaint a hundred rows
    /// of unchanged backdrop.
    LockPinDots,
    /// PinEntry: the prompt, the entry dots and the status line under them.
    PinEntry,
    /// PinEntry: the entry dots alone.
    PinEntryDots,
    /// PinEntry: the status line under the dots -- the error line, or the hint.
    PinEntryStatus,
    /// Notifications: the filter pills and the feed rows they admit.
    ///
    /// WHY this is one band and not two: choosing a filter changes which rows
    /// are laid out below the pills, so the pill row and the feed body move
    /// together. Marking only the pills would leave the old subset on screen
    /// under a new active pill.
    EventsFilter,
    /// Quick Controls: the volume row, whose reading and step squares both move
    /// when the mixer is asked for a new level.
    ShadeLevel,
    /// LiveWidgets: the cards that print a figure queried from the kernel.
    ///
    /// WHY they form one band: RAM, disk capacity, the mixer level and the clock
    /// are read in the same refresh, and a reading that moved moves all of the
    /// cards drawn from it. The band is read from the screen that paints them.
    WidgetsReadings,
    /// The union of two regions, as row extents.
    ///
    /// WHY this variant exists at all: `widen` has to be able to answer "these
    /// two bands" with one frame. Collapsing to `Dirty::All` would be correct
    /// but would throw away the rows between the two that provably cannot have
    /// moved, and answering with "the last one" is the bug the combinator is
    /// there to prevent.
    Band(usize, usize),
    /// Every row: a first frame, a view transition, a wallpaper re-read, a pad
    /// that appears or disappears, and any change whose row extent is not known
    /// exactly.
    All,
}

impl Dirty {
    /// The rows this dirty covers, or `None` when it covers the whole surface.
    ///
    /// WHY every band is read from the screen that draws it: a band retyped here
    /// is a band that can disagree with the painter, and the disagreement shows
    /// up as stale pixels in exactly the rows nobody thought to repaint.
    fn rows(self) -> Option<(usize, usize)> {
        match self {
            Dirty::None => Some((0, 0)),
            Dirty::HomeCard => Some(screens::home::system_card_band()),
            Dirty::ActivityCards => Some(screens::activity::recents_band()),
            Dirty::DrawerPages => Some(screens::app_drawer::pages_band()),
            Dirty::DrawerQuery => Some(screens::app_drawer::query_band()),
            Dirty::DrawerFilter => Some(screens::app_drawer::filter_band()),
            Dirty::SearchQuery => Some(screens::search::query_band()),
            Dirty::SearchMode => Some(screens::search::query_band()),
            Dirty::NavBar => Some((nav::BAND_TOP, nav::BAND_BOTTOM)),
            Dirty::LockPinPad => Some(screens::lock::pin_pad_entry_band()),
            Dirty::LockPinDots => Some(screens::lock::pin_pad_dot_band()),
            Dirty::PinEntry => Some(screens::pin::entry_band()),
            Dirty::PinEntryDots => Some(screens::pin::dots_band()),
            Dirty::PinEntryStatus => Some(screens::pin::status_band()),
            Dirty::EventsFilter => Some(screens::notifications::filter_band()),
            Dirty::ShadeLevel => Some(screens::quick_controls::level_band()),
            Dirty::WidgetsReadings => Some(screens::live_widgets::readings_band()),
            Dirty::Band(y0, y1) => Some((y0, y1)),
            Dirty::All => None,
        }
    }

    /// Grows a dirty region so one rendered frame covers everything that moved.
    ///
    /// WHY: one `input_event_poll` batch can carry several events before the
    /// shell is scheduled again, and a single handler can move more than one
    /// region (a catalogue refresh moves the card and the deck; a digit that
    /// also clears an error line moves the dots and the status line). Rendering
    /// only the last region would leave the earlier one stale, and rendering
    /// the whole surface would repaint rows that provably cannot have moved.
    /// The union of the two extents is neither.
    fn widen(self, other: Dirty) -> Dirty {
        if self == Dirty::None {
            return other;
        }
        if other == Dirty::None || self == other {
            return self;
        }
        match (self.rows(), other.rows()) {
            (Some((a0, a1)), Some((b0, b1))) => {
                if a0 >= a1 {
                    other
                } else if b0 >= b1 {
                    self
                } else {
                    Dirty::Band(a0.min(b0), a1.max(b1))
                }
            }
            // One of them names the whole surface, so the frame must too.
            _ => Dirty::All,
        }
    }
}

/// Invalidates per-screen cached frame plans for banded repaints, including
/// widened `Dirty::Band` extents.
fn invalidate_view_cache_for_dirty(view: ViewMode, dirty: Dirty) {
    if dirty == Dirty::None || dirty == Dirty::NavBar || dirty == Dirty::All {
        return;
    }
    match view {
        ViewMode::ActivitySpace => screens::activity::invalidate_activity_frame(),
        ViewMode::AppDrawer => screens::app_drawer::invalidate_app_drawer_frame(),
        ViewMode::HomeScreen => screens::home::invalidate_paint_cache(),
        ViewMode::QuickControls => screens::quick_controls::invalidate_frame_cache(),
        ViewMode::Notifications => screens::notifications::invalidate_events_frame(),
        ViewMode::LiveWidgets => screens::live_widgets::invalidate_widgets_cache(),
        _ => {}
    }
}

/// Repaints the rows `dirty` names, then presents them.
///
/// WHY this sits beside `render_view` instead of replacing it: a whole-surface
/// repaint has to log and measure exactly as it did before, so that path stays a
/// call to `render_view`. This is the path for an input that named its rows.
///
/// WHY a `None` renders and flips nothing: the surface already holds the right
/// bytes, and `surface_flip` composites and copies out the whole scanout, so
/// flipping an unchanged surface is pure cost. The reference apps in this tree
/// (`camera`, `vault`) gate the same way.
fn present_dirty(surface: u32, state: &LauncherState, dirty: Dirty) {
    if dirty == Dirty::None {
        return;
    }
    if dirty == Dirty::All {
        // WHY nothing presents here: `render_view` owns the whole-surface path and
        // flips once, with this beat's writes behind it. The flip that used to sit
        // on the next line was the second present of the beat -- the frame the
        // device log showed as `draw=0 write=0`, filed over an app that had
        // already presented its own.
        render_view(surface, state);
        return;
    }
    invalidate_view_cache_for_dirty(state.current_view, dirty);
    let (y0, y1) = dirty.rows().unwrap_or((0, H));
    if y0 >= y1 {
        return;
    }
    let frame_start = current_ticks_opt();
    render_band(surface, state, y0, y1);
    surface_flip_display();
    log_view_rendered(state);
    log_frame_ticks(tick_delta(frame_start, current_ticks_opt()));
}

/// Emits the current view's render-complete line.
///
/// WHY this is its own function: the banded path in [`present_dirty`] and the
/// full path in [`render_view`] must report the same thing, and one copy of the
/// match is what guarantees it.
fn log_view_rendered(state: &LauncherState) {
    match state.current_view {
        ViewMode::BootScreen => {
            std::log("[LAUNCHER] Boot animation frame rendered from guest state.").ok();
        }
        ViewMode::PowerTransition => {
            std::log("[LAUNCHER] Restart or shutdown transition rendered by the guest.").ok();
        }
        ViewMode::PinEntry => {
            std::log("[LAUNCHER] render_pin_entry complete: Credential entry presented.").ok();
        }
        ViewMode::HomeScreen => {
            // WHY the count is formatted rather than written: this line said
            // "10-app" as a literal, so it reported the same number with four
            // packages installed and with forty. A log that contradicts the
            // screen above it is worse than no log.
            let mut line = LineBuf::<96>::new();
            {
                use core::fmt::Write;
                let _ = writeln!(
                    line,
                    "[LAUNCHER] render_full complete: {}-app home screen canvas initialized. Home surface rendered.",
                    state.app_count
                );
            }
            std::log(line.as_str()).ok();
        }
        ViewMode::ActivitySpace => {
            std::log("[LAUNCHER] render_overview complete: Recent apps overview deck displayed. Recent apps surface rendered.",
            )
            .ok();
        }
        ViewMode::QuickControls => {
            std::log("[LAUNCHER] render_quick_controls complete: Control center presented. Quick controls surface rendered.",
            )
            .ok();
        }
        ViewMode::LockScreen => {
            std::log("[LAUNCHER] render_lock_screen complete: Atmospheric lock screen presented. Lock surface rendered.",
            )
            .ok();
        }
        ViewMode::PowerMenu => {
            std::log("[LAUNCHER] render_power_menu complete: Power & safety drawer presented. Power surface rendered.",
            )
            .ok();
        }
        ViewMode::AppDrawer => {
            // WHY formatted, not literal: "16-app grid presented" was hardcoded, so
            // it reported sixteen with any number of packages installed. The drawer
            // paginates from the real catalogue, so the line has to agree with it.
            let mut line = LineBuf::<96>::new();
            {
                use core::fmt::Write;
                let _ = writeln!(
                    line,
                    "[LAUNCHER] render_app_drawer complete: {}-app grid presented. App drawer surface rendered.",
                    state.app_count
                );
            }
            std::log(line.as_str()).ok();
        }
        ViewMode::Notifications => {
            std::log("[LAUNCHER] render_notifications complete: Notifications & events presented. Notifications surface rendered.",
            )
            .ok();
        }
        ViewMode::LiveWidgets => {
            std::log("[LAUNCHER] render_live_widgets complete: Live widgets dashboard presented. Live widgets surface rendered.",
            )
            .ok();
        }
        ViewMode::Search => {
            // WHY the counts and the query are formatted rather than written:
            // this line is the shell's own account of what the search found,
            // and a literal would report the same number for every query.
            let mut line = LineBuf::<128>::new();
            {
                use core::fmt::Write;
                let query_len = state.search_query_len.min(32);
                let _ = writeln!(
                    line,
                    "[LAUNCHER] render_search complete: {} results over {} entries, query '{}'. Search surface rendered.",
                    state.search_results.count,
                    state.search_index.len(),
                    core::str::from_utf8(&state.search_query[..query_len]).unwrap_or("<not text>")
                );
            }
            std::log(line.as_str()).ok();
        }
    }
}

/// Repaints the whole surface and logs the view's render-complete line.
///
/// WHY this stays the whole-surface path: a first frame, a view transition, a
/// wallpaper re-read and a power transition all move every row, so naming a band
/// for them would claim a precision they do not have. Callers that know better
/// go through [`present_dirty`].
///
/// WHY this presents and its callers must not: the flip below is the beat's one
/// present, earned by the writes `render_band` just performed. A caller that
/// flipped again after this call was presenting a beat that had drawn nothing —
/// which over an app that had already put its own frame on the panel is how the
/// app lost the screen. Those call sites are gone; the gate in
/// [`surface_flip_display`] is what keeps them from coming back.
fn render_view(surface: u32, state: &LauncherState) {
    launcher::outline_text::reset_slot_pool();
    screens::home::invalidate_paint_cache();
    screens::app_drawer::invalidate_app_drawer_frame();
    screens::live_widgets::invalidate_widgets_cache();
    if state.current_view == ViewMode::ActivitySpace {
        screens::activity::invalidate_activity_frame();
    }
    // WHY the record is committed here and nowhere else: a whole-surface paint is
    // the only thing that can make the panel hold `state.current_view`, so this
    // is the one place where the surface and the view being hit-tested become the
    // same fact. A band that arrives while they differ escalates back through
    // `render_band`.
    painted_view().paint_full(state.current_view);
    let frame_start = current_ticks_opt();
    let px_before = present_gate().pixels();
    render_band(surface, state, 0, H);
    let px_written = present_gate().pixels().saturating_sub(px_before);
    if px_written == 0 && is_panel_obscured() {
        // Returning from a child app whose window covered the panel: the
        // launcher's own surface still holds the exact target pixels, so ask
        // the compositor to re-present without rewriting 1,036,800 pixels.
        present_gate().force_next();
    }
    set_panel_obscured(false);
    surface_flip_display();
    log_view_rendered(state);
    log_frame_ticks(tick_delta(frame_start, current_ticks_opt()));
}

fn package_id_by_suffix<'a>(state: &'a LauncherState, suffix: &[u8]) -> Option<&'a str> {
    for i in 0..state.app_count {
        let len = (state.app_id_lens[i] as usize).min(32);
        let id_bytes = &state.app_ids[i][..len];
        if id_bytes.ends_with(suffix) {
            return core::str::from_utf8(id_bytes).ok();
        }
    }
    None
}

fn resolve_app_at_touch<'a>(state: &'a LauncherState, x: u32, y: u32) -> Option<&'a str> {
    let x = x as usize;
    let y = y as usize;

    // 1. App Drawer Grid: strictly resolve by actual item hit geometry
    if state.current_view == ViewMode::AppDrawer {
        // WHY a miss is a miss: the drawer paints and hit-tests a five-row,
        // three-column grid at twelve per page, and this used to fall through
        // into a second, older reading of the same screen that numbered slots
        // four rows deep from y=180. A tap in a gutter or under the last row
        // was therefore resolved -- against a geometry nothing draws -- and
        // launched a different app than the icon under the finger.
        return screens::app_drawer::app_drawer_hit(state, x, y).and_then(|idx| package_id_at(state, idx));
    } else {
        // 2. Home Screen dynamic deck and dock
        //
        // WHY this is the only routing the home screen has: fixed 40x40
        // coordinate boxes used to run first, left over from an older
        // automated test matrix that addressed tiles by number rather than by
        // what was on the screen. The deck moved, the boxes did not, and so a
        // tap on the Phone tile opened the Browser, a tap on the Apps tile
        // opened Notes, a tap on the search field opened the Camera and a tap
        // anywhere on the Today card opened Files, Settings or Calculator. The
        // painted rectangles below are the tiles a person can see, so they are
        // the only ones allowed to answer a touch.

        // Today card Row 0 tap: launches Calendar.
        // WHY the band comes from the painter, and why it starts at the icon
        // column: this used to be the literal 280..385 against x from 100,
        // while the card paints the Schedule row at 275..395 with its glyph at
        // x=78. The bottom ten rows of the row therefore answered for nothing,
        // and a tap aimed at the calendar icon itself fell through to the deck
        // beneath -- so the one glyph on the card that names an app launched
        // whatever tile happened to share its y.
        let card_bands = screens::home::card_row_bands();
        if (card_bands[0].0..card_bands[0].1).contains(&y) && (60..680).contains(&x) {
            return package_id_by_suffix(state, b"calendar").or(Some("org.interos.calendar"));
        }

        if let Some(idx) = screens::home::home_hit(state, x, y) {
            return package_id_at(state, idx);
        }

        // Row 0 of Quick Action Dock: Phone, Messages, Camera
        if (795..1010).contains(&y) {
            if (30..250).contains(&x) {
                return package_id_by_suffix(state, b"dialer").or(Some("org.interos.dialer"));
            } else if (250..475).contains(&x) {
                return package_id_by_suffix(state, b"messages").or(Some("org.interos.messages"));
            } else if (475..695).contains(&x) {
                return package_id_by_suffix(state, b"camera").or(Some("org.interos.camera"));
            }
        }

        // Row 1 of Quick Action Dock: Files, Browser (Slot 5: Apps is a view transition, not an app)
        if (1010..1225).contains(&y) {
            if (30..250).contains(&x) {
                return package_id_by_suffix(state, b"file_manager").or_else(|| package_id_by_suffix(state, b"files")).or(Some("org.interos.file_manager"));
            } else if (250..475).contains(&x) {
                return package_id_by_suffix(state, b"browser").or(Some("org.interos.browser"));
            } else if (475..695).contains(&x) {
                // Apps tile opens drawer
                return None;
            }
        }
    }

    None
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let _ = std::service_heartbeat(10);
    std::log("[LAUNCHER USERSPACE] Live launcher online.").ok();


    std::log("[LAUNCHER] Step 1: Allocating desktop surface (z=0)...").ok();
    let volume_surface = std::surface_create(520, 160, 100).ok();
    if let Some(id) = volume_surface {
        let _ = std::window_set_geometry(id, 100, 220, 100, false);
    }

    let surface = match std::surface_create(W as u32, H as u32, 0) {
        Ok(id) => {
            std::log("[LAUNCHER] Step 2: Surface created successfully.").ok();
            id
        }
        Err(_) => {
            std::log("[LAUNCHER] Step 2: Surface creation failed!").ok();
            std::exit_with_code(1)
        }
    };

    let mut state = LauncherState::new();
    state.boot_started_ticks = current_ticks();
    match std::device_power(5) {
        Ok(powered) => { state.display_was_powered = powered != 0; state.display_power_state_valid = true; }
        Err(_) => { let _ = std::log("[LAUNCHER] Display power state unavailable; refusing to assume an on/off state.").ok(); }
    }
    match std::audio_query_volume() {
        Ok(volume) => { state.last_volume_percent = volume.min(100) as u8; state.volume_state_valid = true; }
        Err(_) => { let _ = std::log("[LAUNCHER] Audio volume unavailable; volume HUD remains inactive until guest state is readable.").ok(); }
    }
    if let Ok(lock_st) = std::user_get_lock_state(1000) {
        state.lock_state = lock_st;
    }
    refresh_package_catalog(&mut state);
    refresh_runtime_recents(&mut state);
    refresh_clock(&mut state);
    refresh_system_readings(&mut state);
    refresh_notifications(&mut state);
    // WHY here and not in the loop: the wallpaper belongs to the surface, so it is
    // resolved before the first frame is drawn. A preference stored by the Settings
    // app on a previous boot is therefore on the very first lock screen.
    refresh_wallpapers(&mut state);
    refresh_user_profile(&mut state);
    refresh_schedule(&mut state);
    // WHY before the first frame: the rung a name is centred, trimmed and inked at is
    // read when the plan is built, and the plan is built at the first pixel of the
    // first frame. A shell that published after `render_view` would draw one frame at
    // one hundred per cent for a person who had long since asked for another.
    publish_text_scale();
    // WHY the count is reported: an empty catalogue is indistinguishable from a
    // refused read at the call site, because `refresh_package_catalog` maps a
    // permission error to `app_count = 0` and returns. That made a kernel-side
    // capability refusal look exactly like "this device has no apps installed".
    std::log("[LAUNCHER] Package catalog loaded from the kernel registry.",
    )
    .ok();
    {
        use core::fmt::Write;
        let mut line = LineBuf::<96>::new();
        let _ = write!(line, "[LAUNCHER] Catalogue contains {} packages.", state.app_count);
        std::log(line.as_str()).ok();
    }

    std::log("[LAUNCHER] Step 3: Rendering launcher UI canvas...").ok();
    // WHY one call covers Step 4 as well: `render_view` presents the frame it has
    // just drawn, and that flip spends the beat's only permission. The separate
    // flip that used to sit after this line presented a second frame the shell
    // had not drawn -- the same zero-write present that let the shell cover an
    // app that already owned the panel.
    std::log("[LAUNCHER] Step 4: Presenting initial frame to scanout...").ok();
    render_view(surface, &state);
    std::log("[LAUNCHER] Step 5: Initial presentation complete.").ok();

    let mut refresh_ticks: u64 = 0;
    let mut pacer = FramePacer::new();

    loop {
        let now_ticks = current_ticks_opt();
        let search_busy = state.current_view == ViewMode::Search
            && (state.ai_pending
                || state.ai_waiting
                || (state.search_query_len > 0
                    && !frame_answers_query(&state, &state.search_query[..state.search_query_len])));
        let poll_timeout = pacer.next_poll_timeout_ticks(
            state.current_view,
            state.active_child.is_some(),
            state.volume_hud_until,
            search_busy,
            now_ticks,
        );
        let events = match std::event_poll(
            std::EVENT_TOUCH_INPUT | std::EVENT_TIMER_TICK,
            poll_timeout,
        ) {
            Ok(ev) => ev,
            Err(_) => {
                std::yield_now();
                continue;
            }
        };
        {
            let _ = std::service_heartbeat(10);

            // WHY on every wake and not only when a child is reaped: the person changes
            // the text size in Settings while this shell is alive, and a backgrounded
            // application is not reaped -- so a shell that read the store only on the
            // reap path kept drawing at the rung it last happened to exit an app at.
            // This is one settings query per wake, ahead of the work the wake does, and
            // never one per glyph, which is the cost the note beside
            // `publish_text_scale` refuses to pay. It is the same shape the Agent
            // Manager and Messages loops landed.
            let rung_moved = publish_text_scale();
            if rung_moved {
                invalidate_rung_caches();
                // WHY the caches go cold even when no repaint follows: the reap path
                // below ends in its own whole-surface paint for the view transition,
                // and a plan that survived into it would centre every name at the rung
                // this wake just replaced.
                //
                // WHY no repaint of our own while a child holds the foreground: that
                // path repaints on the same wake, so a second full frame here would
                // only cost the person a frame they cannot see.
                if state.active_child.is_none() {
                    // WHY `Dirty::All` and not a band: a rung change moves every plate
                    // the shell draws, so the only region that covers it is the screen,
                    // and `present_dirty` is the path the shell already uses to say so.
                    // Naming one screen's band here would leave the others holding the
                    // previous rung's pixels until a touch reached them.
                    present_dirty(surface, &state, Dirty::All);
                }
            }

            // Reap the foreground application when it exits.
            if let Some(child_id) = state.active_child {
                match std::waitpid(child_id) {
                    Ok(()) => {
                        state.active_child = None;
                        refresh_runtime_recents(&mut state);
                        // WHY the wallpaper is re-read here rather than polled:
                        // a wallpaper chosen in Settings is written to the
                        // disk-backed store by a different process, and the
                        // kernel has no channel that would tell this shell about
                        // it. Re-reading when the shell regains the foreground
                        // is the only point at which the store can have changed,
                        // and it costs nothing in the steady state.
                        refresh_wallpapers(&mut state);
                        refresh_user_profile(&mut state);
    refresh_schedule(&mut state);
                        // WHY the same wake as the wallpaper re-read: the rung itself was
                        // already read at the top of this wake, and the caches cleared
                        // there if it moved; what this path adds is the view transition
                        // below, whose `render_view` is the repaint that carries the new
                        // sizes into the names every screen centred and trimmed at the
                        // old one.
                        if let Ok(lock_st) = std::user_get_lock_state(1000) {
                            state.lock_state = lock_st;
                        }
                        // WHY lock-aware: the old code always landed on
                        // HomeScreen, so a camera launched from the lock screen
                        // exited past the lock onto an unlocked home grid. A
                        // still-locked device returns to its lock screen; every
                        // unlock path still goes through user_unlock.
                        state.current_view = if state.lock_state == std::UserLockState::Unlocked {
                            ViewMode::HomeScreen
                        } else {
                            ViewMode::LockScreen
                        };
                        let mut discard = std::InputEvent {
                            kind: 0,
                            x: 0,
                            y: 0,
                            dx: 0,
                            dy: 0,
                            scale_milli: 1000,
                        };
                        while std::input_event_poll(&mut discard).is_ok() {}
                        std::log("[LAUNCHER] Foreground application exited and was reaped.",
                        )
                        .ok();
                        set_panel_obscured(true);
                        render_view(surface, &state);
                    }
                    Err(code) if code != -30 && code != -1 => {
                        // Child exited or invalid PID: clear active_child
                        state.active_child = None;
                        refresh_runtime_recents(&mut state);
                        refresh_wallpapers(&mut state);
                        refresh_user_profile(&mut state);
    refresh_schedule(&mut state);
                        // WHY here and not only on the clean reap: this path is the
                        // other half of "the foreground application is gone", taken
                        // when the child was already gone by the time it was reaped.
                        // The rung it may have written was read at the top of this
                        // wake, and the caches cleared there; what remains is the
                        // view transition and the repaint below.
                        state.current_view = if state.lock_state == std::UserLockState::Unlocked {
                            ViewMode::HomeScreen
                        } else {
                            ViewMode::LockScreen
                        };
                        let mut discard = std::InputEvent {
                            kind: 0,
                            x: 0,
                            y: 0,
                            dx: 0,
                            dy: 0,
                            scale_milli: 1000,
                        };
                        while std::input_event_poll(&mut discard).is_ok() {}
                        std::log("[LAUNCHER] Foreground application no longer running; cleared active child.",
                        )
                        .ok();
                        set_panel_obscured(true);
                        render_view(surface, &state);
                    }
                    _ => {}
                }
            }

            // Consume normalized touch input pipeline, coalescing rapid
            // same-view edits (typing in Search/AppDrawer, PIN digits) into a
            // single rank + banded present per wake batch.
            let mut input = std::InputEvent {
                kind: 0,
                x: 0,
                y: 0,
                dx: 0,
                dy: 0,
                scale_milli: 1000,
            };
            let mut pending_dirty = Dirty::None;
            let mut pending_search_rank = false;
            while std::input_event_poll(&mut input).is_ok()
            {
                    let mut log_line = LineBuf::<128>::new();
                    {
                        use core::fmt::Write;
                        let _ = write!(log_line, "[LAUNCHER] Got input event: kind={} pos=({}, {}) d=({}, {}) view={:?}",
                            input.kind, input.x, input.y, input.dx, input.dy, state.current_view);
                    }
                    std::log(log_line.as_str()).ok();
                    // WHY the keyboard Home joins the gesture arm: the platform
                    // encodes one intent twice — a swipe up arrives as kind 7 and
                    // a Home key press as kind 11 carrying the Home keycode — and
                    // the kernel answers both by bringing the shell forward. A
                    // shell that only ran the gesture arm would keep its own view,
                    // its running child and its recents describing the app the key
                    // had just dismissed, so the next tap painted over a desk the
                    // person had already left.
                    let home_key = input
                        .key_event()
                        .map_or(false, |k| k.pressed && k.code == std::input_key_code::HOME);
                    if input.kind == 7 || home_key {
                        // WHY the child is dismissed here and not in the
                        // Home/Back arm further down: this branch consumes every
                        // Home event first, so that arm never sees one. Without
                        // the dismissal the app kept running, `active_child`
                        // stayed set, and the guard below discarded every later
                        // gesture — the home screen was painted and then could
                        // not be paged or pulled.
                        if !matches!(state.current_view, ViewMode::LockScreen | ViewMode::PinEntry) {
                            if let Some(child_id) = state.active_child.take() {
                                state.current_view = ViewMode::HomeScreen;
                                set_panel_obscured(true);
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Home pressed; dismissed active child app.").ok();
                                let _ = std::app_stop(child_id);
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                        }
                        match state.current_view {
                            ViewMode::BootScreen | ViewMode::PowerTransition => {}
                            ViewMode::HomeScreen => {
                                // WHY the bar's band and not the surface: the Home gesture on
                                // the grid that is already up changes no state at all -- the
                                // child app, if there was one, was dismissed by the arm above,
                                // and every reading on this surface is refreshed by the timer,
                                // not by a gesture. What a person sees when they press Home
                                // here is the bar, so the bar is what gets re-presented.
                                present_dirty(surface, &state, Dirty::NavBar);
                            }
                            ViewMode::LockScreen => {
                                if state.lock_state == std::UserLockState::Unlocked || std::user_unlock(shell_uid(), b"").is_ok() {
                                    state.lock_state = std::UserLockState::Unlocked;
                                    state.pin_pad_visible = false;
                                    state.current_view = ViewMode::HomeScreen;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Device unlocked via swipe/slide gesture. Home surface rendered.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                } else {
                                    state.pin_buffer = [0; 8];
                                    state.pin_len = 0;
                                    state.pin_error = 0;
                                    state.pin_setup_mode = std::user_get_lock_state(std::user_get_current()).ok() == Some(std::UserLockState::Uninitialized);
                                    state.current_view = ViewMode::PinEntry;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Unlock gesture accepted; credential entry required.").ok();
                                }
                            }
                            ViewMode::PinEntry => {}
                            _ => {
                                state.current_view = ViewMode::HomeScreen;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Home pressed; returned to home screen.").ok();
                            }
                        }
                        continue;
                    }
                    if input.kind == 8 {
                        if !matches!(state.current_view, ViewMode::LockScreen | ViewMode::PinEntry) {
                            refresh_runtime_recents(&mut state);
                            suspend_background_apps(&state);
                            screens::activity::refresh_previews(&mut state);
                            state.active_child = None;
                            state.current_view = ViewMode::ActivitySpace;
                            render_view(surface, &state);
                        }
                        continue;
                    }
                    // WHY only Back here: Home is fully handled above, which is
                    // also why listing it here made the arm look live while no
                    // kind-7 event could ever reach it.
                    if input.kind == 6 {
                        if matches!(state.current_view, ViewMode::LockScreen | ViewMode::PinEntry) {
                            continue;
                        }
                        if let Some(child_id) = state.active_child.take() {
                            state.current_view = ViewMode::HomeScreen;
                            set_panel_obscured(true);
                            render_view(surface, &state);
                            std::log("[LAUNCHER] Back/Home pressed; dismissed active child app.").ok();
                            let _ = std::app_stop(child_id);
                            let mut drain = std::InputEvent { kind: 0, x: 0, y: 0, dx: 0, dy: 0, scale_milli: 1000 };
                            while std::input_event_poll(&mut drain).is_ok() {}
                            continue;
                        }
                        if state.current_view != ViewMode::HomeScreen {
                            state.current_view = ViewMode::HomeScreen;
                            render_view(surface, &state);
                            continue;
                        }
                    }
                    if input.kind == 9 { continue; }
                    if input.kind == std::INPUT_EVENT_KIND_KEY {
                        if let Some(key) = input.key_event() {
                            if key.pressed && key.code == std::input_key_code::SCREENSHOT {
                                // WHY this answers unavailable: it used to call
                                // `capture_and_save_screenshot`, which built a PPM
                                // and a path and returned without writing anything
                                // -- and because it also fired on the letters `s`
                                // and `S`, the fake capture swallowed those keys
                                // from every text field in the shell. A real capture
                                // needs VFS write authority it does not hold, so the
                                // key now reports what the build actually does.
                                std::log("[LAUNCHER] Screenshot capture unavailable: this build writes no capture.").ok();
                                continue;
                            }
                            if key.pressed && (key.code == 0x1000F || key.code == std::input_key_code::POWER) {
                                if let Some(child_id) = state.active_child.take() {
                                    let _ = std::app_stop(child_id);
                                }
                                match state.current_view {
                                    ViewMode::BootScreen | ViewMode::PowerTransition => {}
                                    ViewMode::LockScreen => {
                                        // WHY the unlock is asked for and not assumed: the kernel
                                        // holds the lock state and the shell re-reads it on every
                                        // wake, so a branch that only moved its own copy back to
                                        // home was overruled a moment later and the person saw the
                                        // lock screen reappear under the very key that had just
                                        // dismissed it. The swipe path already goes through
                                        // user_unlock; the power key has to answer to the same
                                        // authority, and a device that needs a PIN stays locked.
                                        if state.lock_state == std::UserLockState::Unlocked
                                            || std::user_unlock(shell_uid(), b"").is_ok()
                                        {
                                            state.lock_state = std::UserLockState::Unlocked;
                                            state.pin_pad_visible = false;
                                            state.pin_len = 0;
                                            state.auth_error = false;
                                            state.current_view = ViewMode::HomeScreen;
                                            render_view(surface, &state);
                                            std::log("[LAUNCHER] Power key pressed on lock screen; unlocked to home screen.").ok();
                                        }
                                    }
                                    _ => {
                                        let _ = std::user_lock(1000);
                                        state.lock_state = std::UserLockState::Locked;
                                        state.current_view = ViewMode::LockScreen;
                                        state.pin_pad_visible = false;
                                        state.pin_len = 0;
                                        state.auth_error = false;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Power key pressed; locked to lock screen.").ok();
                                    }
                                }
                                continue;
                            }
                        }
                    }

                    if state.active_child.is_some() {
                        continue;
                    }

                    match state.current_view {
                        ViewMode::BootScreen | ViewMode::PowerTransition => {}
                        ViewMode::PinEntry => {
                            // WHY the double tap answers as a tap: the kernel's
                            // input router emits exactly one event per physical
                            // release, and a second press within 300 ticks of
                            // the last tap at the same spot is classified
                            // `DoubleTap` (kind 2) instead of a second `Tap`
                            // (kind 1). The first of the two presses was already
                            // delivered as kind 1, so answering kind 2 as a tap
                            // is what makes a fast repeat of the same PIN digit
                            // -- "11", "00" -- two digits instead of one.
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;
                                let mut digit = 0u8;
                                let mut hit = false;
                                for row in 0..3 {
                                    for col in 0..3 {
                                        let left = 130 + col * 164;
                                        let top = 520 + row * 128;
                                        if x >= left && x < left + 140 && y >= top && y < top + 104 {
                                            digit = b'1' + (row * 3 + col) as u8;
                                            hit = true;
                                        }
                                    }
                                }
                                if x >= 294 && x < 434 && y >= 904 && y < 1008 {
                                    digit = b'0';
                                    hit = true;
                                }
                                if hit {
                                    // WHY the recorded flag: a key press on a
                                    // full eight-digit entry records nothing and
                                    // clears no error, so the surface is already
                                    // correct and repainting it would
                                    // re-rasterise a million identical pixels.
                                    // That is the inert-input case.
                                    let recorded = state.pin_len < 8;
                                    let had_error = state.pin_error != 0;
                                    if recorded {
                                        state.pin_buffer[state.pin_len as usize] = digit;
                                        state.pin_len += 1;
                                        state.pin_error = 0;
                                    }
                                    // WHY the dots and not the whole surface: a
                                    // digit fills one more entry dot. The status
                                    // line is only dragged in when the error line
                                    // it replaces was showing, which is what
                                    // `widen` unions rather than overwriting.
                                    let mut dirty = if recorded {
                                        Dirty::PinEntryDots
                                    } else {
                                        Dirty::None
                                    };
                                    if recorded && had_error {
                                        dirty = dirty.widen(Dirty::PinEntryStatus);
                                    }
                                    pending_dirty = pending_dirty.widen(dirty);
                                    continue;
                                }

                                if x >= 490 && x < 590 && y >= 1036 && y < 1126 {
                                    let removed = state.pin_len > 0;
                                    if removed {
                                        state.pin_len -= 1;
                                        state.pin_buffer[state.pin_len as usize] = 0;
                                    }
                                    let had_error = state.pin_error != 0;
                                    state.pin_error = 0;
                                    // Same inert case as the digit key: deleting
                                    // from an empty entry with no error line
                                    // showing changes nothing.
                                    let mut dirty = if removed {
                                        Dirty::PinEntryDots
                                    } else {
                                        Dirty::None
                                    };
                                    if had_error {
                                        dirty = dirty.widen(Dirty::PinEntryStatus);
                                    }
                                    pending_dirty = pending_dirty.widen(dirty);
                                    continue;
                                }

                                if x >= 130 && x < 430 && y >= 1036 && y < 1126 {
                                    pending_dirty = Dirty::None;
                                    let uid = std::user_get_current();
                                    let len = state.pin_len as usize;
                                    if len < 4 {
                                        state.pin_error = 1;
                                    } else if state.pin_setup_mode {
                                        // WHY two steps: a PIN typed once and
                                        // stored makes a slip of the finger the
                                        // device's credential, and the owner
                                        // then cannot unlock their own phone.
                                        // The first UNLOCK records the entry,
                                        // the second confirms it against the
                                        // first and only then stores it.
                                        if state.pin_setup_step == 0 {
                                            state.pin_confirm_buffer = state.pin_buffer;
                                            state.pin_confirm_len = len;
                                            state.pin_setup_step = 1;
                                            state.pin_len = 0;
                                            state.pin_error = 0;
                                            // WHY the prompt band: the setup step
                                            // moving forward rewrites the prompt
                                            // ("Set Device PIN" becomes "Confirm
                                            // Device PIN"), swaps the status line
                                            // and empties the dots -- all three
                                            // inside this one extent, and nothing
                                            // below the status line on the
                                            // keypad moves.
                                            present_dirty(surface, &state, Dirty::PinEntry);
                                            std::log("[LAUNCHER] First-boot PIN recorded; confirmation requested.").ok();
                                            continue;
                                        }
                                        let matches = state.pin_buffer[..len]
                                            == state.pin_confirm_buffer[..state.pin_confirm_len];
                                        // WHY this frame was dropped rather than
                                        // banded: nothing in the state has moved
                                        // yet at this line, so the surface is
                                        // already correct. The comparison's
                                        // outcome is repainted immediately below,
                                        // which makes this render a no-op that
                                        // cost a full-surface repaint.
                                        present_dirty(surface, &state, Dirty::None);
                                        if !matches {
                                            state.pin_buffer = [0; 8];
                                            state.pin_len = 0;
                                            state.pin_setup_step = 0;
                                            state.pin_error = 1;
                                            present_dirty(surface, &state, Dirty::PinEntry);
                                            std::log("[LAUNCHER:SECURITY] PIN setup entries did not match; restarted.").ok();
                                            continue;
                                        }
                                        match std::user_set_credential(uid, &state.pin_buffer[..len]) {
                                            Ok(()) => {
                                                let _ = std::user_unlock(uid, &state.pin_buffer[..len]);
                                                state.lock_state = std::UserLockState::Unlocked;
                                                state.pin_buffer = [0; 8];
                                                state.pin_len = 0;
                                                state.pin_error = 0;
                                                state.pin_setup_mode = false;
                                                state.pin_setup_step = 0;
                                                state.current_view = ViewMode::HomeScreen;
                                                render_view(surface, &state);
                                                std::log("[LAUNCHER] First-boot credential established; device unlocked.").ok();
                                                continue;
                                            }
                                            Err(_) => {
                                                state.pin_buffer = [0; 8];
                                                state.pin_len = 0;
                                                state.pin_setup_step = 0;
                                                state.pin_error = 2;
                                            }
                                        }
                                    } else if std::user_unlock(uid, &state.pin_buffer[..len]).is_ok() {
                                        state.lock_state = std::UserLockState::Unlocked;
                                        state.pin_buffer = [0; 8];
                                        state.pin_len = 0;
                                        state.pin_error = 0;
                                        state.current_view = ViewMode::HomeScreen;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] User authentication succeeded; device unlocked.").ok();
                                        continue;
                                    } else {
                                        state.pin_buffer = [0; 8];
                                        state.pin_len = 0;
                                        state.pin_error = 1;
                                    }
                                    // WHY the prompt band: a refused or too-short
                                    // entry empties the dots and puts the error
                                    // line up, and the prompt above them is the
                                    // only other row this surface can move
                                    // without leaving it.
                                    present_dirty(surface, &state, Dirty::PinEntry);
                                    continue;
                                }
                            }

                            if is_drag(input.kind) && input.dy >= 60 {
                                state.pin_buffer = [0; 8];
                                state.pin_len = 0;
                                state.pin_error = 0;
                                state.current_view = ViewMode::LockScreen;
                                render_view(surface, &state);
                                continue;
                            }
                        }
                        ViewMode::ActivitySpace => {
                            // 1. Swipe gestures
                            //
                            // WHY the thresholds live in the model: the card
                            // geometry, the dismiss distance and the gesture
                            // that means "go home" are one decision, and the
                            // painter, the hit test and this handler have to
                            // agree about it.
                            if is_drag(input.kind) {
                                // Horizontal paging: the switcher shows one
                                // card at a time, and a left or right drag on
                                // the card moves the focus rather than the
                                // stack. A vertical drag keeps its old
                                // dismiss/home meaning.
                                let horizontal = input.dx.abs() >= 64
                                    && input.dx.abs() > input.dy.abs()
                                    && state.recents_count > 1;
                                if horizontal {
                                    let count = state.recents_count;
                                    state.activity_focus = if input.dx < 0 {
                                        (state.activity_focus + 1) % count
                                    } else {
                                        (state.activity_focus + count - 1) % count
                                    };
                                    screens::activity::invalidate_activity_frame();
                                    present_dirty(surface, &state, Dirty::ActivityCards);
                                    std::log("[LAUNCHER] Task switcher focused the next recent app.")
                                        .ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                                match launcher::recents::classify_swipe(input.dy) {
                                    launcher::recents::Swipe::Dismiss => {
                                        let origin_y =
                                            (input.y as i32 - input.dy as i32).max(0) as usize;
                                        let x = input.x as usize;
                                        let slot = screens::activity::card_hit_at(
                                            &state,
                                            x,
                                            origin_y,
                                        );
                                        if let Some(slot) = slot {
                                            screens::activity::activity_close_slot(&mut state, slot);
                                            present_dirty(surface, &state, Dirty::ActivityCards);
                                            std::log("[LAUNCHER] Task switcher card dismissed via swipe.")
                                                .ok();
                                            let mut drain = std::InputEvent {
                                                kind: 0,
                                                x: 0,
                                                y: 0,
                                                dx: 0,
                                                dy: 0,
                                                scale_milli: 1000,
                                            };
                                            while std::input_event_poll(&mut drain).is_ok() {}
                                            break;
                                        }
                                    }
                                    launcher::recents::Swipe::Home => {
                                        state.current_view = ViewMode::HomeScreen;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Returned to home grid from the task switcher via swipe.").ok();
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                    launcher::recents::Swipe::None => {}
                                }
                            }

                            // 2. Tap gestures
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;

                                // A. The bottom bar's three controls, which this
                                // surface now paints.
                                //
                                // WHY ahead of the card rules: the bar's rows are
                                // below every card, chip and pill the switcher owns,
                                // so nothing here is being claimed away -- and the
                                // backdrop rule at the end used to be the only thing
                                // that answered a tap in the band, which sent all
                                // three thirds to the home grid while showing none of
                                // them.
                                if nav_panel_tap(
                                    surface,
                                    &mut state,
                                    x,
                                    y,
                                    "[LAUNCHER] Returned to home grid from the task switcher via nav bar.",
                                ) {
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // B. The selector rail: bring that app's card
                                // to the front without switching to it.
                                if let Some(slot) =
                                    screens::activity::selector_hit(&state, x, y)
                                {
                                    state.activity_focus = slot;
                                    screens::activity::invalidate_activity_frame();
                                    present_dirty(surface, &state, Dirty::ActivityCards);
                                    std::log("[LAUNCHER] Task switcher selector changed focus.")
                                        .ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                                // C. The close control on the focused card.
                                if let Some(slot) = screens::activity::activity_close_hit(&state, x, y) {
                                    screens::activity::activity_close_slot(&mut state, slot);
                                    present_dirty(surface, &state, Dirty::ActivityCards);
                                    std::log("[LAUNCHER] Task switcher card closed via its close control.")
                                        .ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                                // D. "Close all".
                                else if {
                                    let ca = screens::activity::close_all_rect();
                                    x >= ca.x.saturating_sub(40) && x <= ca.x + ca.w + 40 && y >= ca.y.saturating_sub(25) && y <= ca.y + ca.h + 25
                                } {
                                    for card in state.recents_cards.iter() {
                                        if card.task_id > 0 {
                                            let _ = std::app_stop(card.task_id);
                                        }
                                    }
                                    let mut r_buf = [0u8; 4096];
                                    if let Ok(n) = std::app_runtime_list(&mut r_buf) {
                                        for line in r_buf[..n].split(|b| *b == b'\n') {
                                            let mut fields = line.split(|b| *b == b'|');
                                            if let Some(task_raw) = fields.next() {
                                                if let Ok(task_id) =
                                                    core::str::from_utf8(task_raw).unwrap_or("").parse::<u64>()
                                                {
                                                    if task_id > 1 {
                                                        let _ = std::app_stop(task_id);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    state.recent_apps = [[0u8; 32]; 3];
                                    state.recent_app_lens = [0; 3];
                                    state.recent_task_ids = [0; 3];
                                    state.active_child = None;
                                    state.recents_count = 0;
                                    state.recents_cards =
                                        [launcher::recents::Card::EMPTY; launcher::recents::MAX_CARDS];
                                    state.recents_surfaces = [0; launcher::recents::MAX_CARDS];
                                    screens::activity::invalidate_activity_frame();
                                    state.current_view = ViewMode::HomeScreen;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Closed all running apps and returned to home instantly.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                                // E. A card's body: bring that task to the front.
                                //
                                // WHY the card is the only thing that opens a task: the
                                // switcher's job is to switch to something that is
                                // already running, and a card that is not there is a
                                // task the platform says is not running.
                                else if let Some(slot) =
                                    screens::activity::card_hit_at(&state, x, y)
                                {
                                    if focus_recents_card(&mut state, slot) {
                                        // WHY launching a task is not a view transition: the app
                                        // paints its own surface over the panel, and the reap path
                                        // that runs when it exits is the beat that both chooses
                                        // the view and draws it. Naming a view here that nothing
                                        // painted is how a tap landed on one screen while the
                                        // shell answered from another.
                                        std::log("[LAUNCHER] Switched to a running app from the task switcher.")
                                            .ok();
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }
                                // F. The backdrop: back to the home surface.
                                else {
                                    state.current_view = ViewMode::HomeScreen;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Returned to home grid from the task switcher via backdrop tap.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                            }
                        }
                        ViewMode::QuickControls => {
                            if is_drag(input.kind) && input.dy <= -60 {
                                state.current_view = ViewMode::HomeScreen;
                                render_view(surface, &state);
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                            // WHY taps only: the kernel reports one event per
                            // finished gesture, with the release position and the
                            // total displacement, so a drag over this panel
                            // arrives once rather than tracking the finger. A
                            // trough you could scrub is therefore not something
                            // this input path can drive honestly; the level is
                            // stepped by two squares instead, and every inert row
                            // still answers `NoOp` so the shade stays open.
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;

                                match screens::quick_controls::quick_controls_hit(&state, x, y) {
                                    screens::quick_controls::QuickControlAction::NoOp => {}
                                    action @ (screens::quick_controls::QuickControlAction::VolumeDown
                                    | screens::quick_controls::QuickControlAction::VolumeUp) => {
                                        let up = matches!(
                                            action,
                                            screens::quick_controls::QuickControlAction::VolumeUp
                                        );
                                        if step_master_volume(
                                            &mut state,
                                            volume_surface,
                                            &mut pacer,
                                            current_ticks(),
                                            up,
                                        ) {
                                            // WHY only the volume row moves: a step
                                            // changes that row's reading and nothing
                                            // else on the shade, and the rest of the
                                            // surface is the same pixels either way.
                                            present_dirty(surface, &state, Dirty::ShadeLevel);
                                        }
                                        break;
                                    }
                                    screens::quick_controls::QuickControlAction::LockScreen => {
                                        let _ = std::user_lock(1000);
                                        state.lock_state = std::user_get_lock_state(1000).unwrap_or(std::UserLockState::Locked);
                                        state.pin_pad_visible = false;
                                        state.pin_len = 0;
                                        state.auth_error = false;
                                        state.current_view = ViewMode::LockScreen;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Quick Controls locked screen.").ok();
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                    screens::quick_controls::QuickControlAction::PowerMenu => {
                                        state.current_view = ViewMode::PowerMenu;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Power menu opened from Quick Controls.",
                                        )
                                        .ok();
                                        break;
                                    }
                                    screens::quick_controls::QuickControlAction::Dismiss => {
                                        state.current_view = ViewMode::HomeScreen;
                                        render_view(surface, &state);
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }
                            }
                        }
                        ViewMode::LockScreen => {
                            // 1. Vertical swipe up to unlock requires a vertical fling <= -28 px.
                            if is_drag(input.kind) {
                                if input.dy <= -28 {
                                    if state.lock_state == std::UserLockState::Unlocked || std::user_unlock(shell_uid(), b"").is_ok() {
                                        state.lock_state = std::UserLockState::Unlocked;
                                        state.pin_pad_visible = false;
                                        state.current_view = ViewMode::HomeScreen;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Device unlocked via swipe/slide gesture. Home surface rendered.")
                                            .ok();
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    } else {
                                        state.pin_buffer = [0; 8];
                                        state.pin_len = 0;
                                        state.pin_error = 0;
                                        state.pin_setup_mode = std::user_get_lock_state(std::user_get_current()).ok() == Some(std::UserLockState::Uninitialized);
                                        state.current_view = ViewMode::PinEntry;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Unlock gesture accepted; credential entry required.")
                                            .ok();
                                    }
                                } else {
                                    // Smaller flings must display informational prompt without bypassing locked state.
                                    std::log("[LAUNCHER] Lock screen tapped; swipe up to unlock.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                            }
                            // 2. Touch tap. WHY kind 2 as well as kind 1: the
                            //    kernel's input router emits exactly one event
                            //    per physical release, and a second press within
                            //    300 ticks of the last tap *at the same spot*
                            //    (TAP_SLOP) is classified DoubleTap. A fast
                            //    repeat of the same PIN digit -- "11", "00" --
                            //    is exactly that, and handling only Tap silently
                            //    dropped every such keystroke: two presses must
                            //    be two digits. Distinct keys are 140+ px apart,
                            //    far outside TAP_SLOP, so they stay Taps.
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;

                                // Battery status bar tap opens PowerMenu
                                if y <= 48 && x >= 480 {
                                    state.current_view = ViewMode::PowerMenu;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Power menu opened via battery status bar tap.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // PIN Keypad hit-testing if visible or uninitialized
                                if state.pin_pad_visible || state.lock_state == std::UserLockState::Uninitialized {
                                    if let Some(ch) = screens::hit_test_pin_pad(x, y) {
                                        state.auth_error = false;
                                        match ch {
                                            '0'..='9' => {
                                                // WHY four and not eight: this is
                                                // the lock screen's own inline pad,
                                                // which draws four dots
                                                // (`PIN_DOT_COUNT` in lock.rs) and
                                                // has no UNLOCK key - the fourth
                                                // digit submits. The PinEntry
                                                // surface (pin.rs) is the one that
                                                // draws eight dots and a UNLOCK
                                                // key and accepts 4..=8 digits.
                                                if state.pin_len < 4 {
                                                    state.pin_buffer[state.pin_len as usize] = ch as u8;
                                                    state.pin_len += 1;
                                                    // WHY the pad's entry band and
                                                    // not the whole surface: a digit
                                                    // fills one dot and clears the
                                                    // error ink on the prompt, and
                                                    // both live between the prompt's
                                                    // origin and the bottom of the
                                                    // dot gate -- see
                                                    // `lock::pin_pad_entry_band`.
                                                     // Nothing on the keypad below
                                                     // moves, and the pad paints
                                                     // its whole surface through a
                                                     // 100% veil
                                                     // (`PIN_PAD_VEIL_PERCENT`), so
                                                     // every row the band leaves out
                                                     // is the pad's own constant
                                                     // backdrop.
                                                     present_dirty(surface, &state, Dirty::LockPinPad);

                                                    if state.pin_len == 4 {
                                                        if state.lock_state == std::UserLockState::Uninitialized {
                                                            if state.pin_setup_step == 0 {
                                                                state.pin_confirm_buffer = state.pin_buffer;
                                                                state.pin_confirm_len = state.pin_len as usize;
                                                                state.pin_setup_step = 1;
                                                                state.pin_len = 0;
                                                                present_dirty(surface, &state, Dirty::LockPinPad);
                                                            } else {
                                                                if state.pin_buffer[..4] == state.pin_confirm_buffer[..4] {
                                                                    let set = std::user_set_credential(1000, &state.pin_buffer[..4]);
                                                                    // WHY this frame was dropped
                                                                    // rather than banded: nothing
                                                                    // in the state has moved at
                                                                    // this line, so the surface
                                                                    // is already correct. The
                                                                    // credential's outcome is
                                                                    // repainted immediately
                                                                    // below.
                                                                    present_dirty(surface, &state, Dirty::None);
                                                                    // WHY the result is
                                                                    // checked: this used to
                                                                    // be discarded, so a
                                                                    // credential the
                                                                    // kernel refused to
                                                                    // accept still produced
                                                                    // the "PIN configured"
                                                                    // home screen - and the
                                                                    // account on disk could
                                                                    // still have no
                                                                    // credential at all.
                                                                     match set {
                                                                         Ok(()) => {
                                                                             let _ = std::user_unlock(shell_uid(), &state.pin_buffer[..4]);
                                                                             state.lock_state = std::UserLockState::Unlocked;
                                                                             state.pin_pad_visible = false;
                                                                             state.pin_setup_step = 0;
                                                                             state.pin_len = 0;
                                                                             state.current_view = ViewMode::HomeScreen;
                                                                             render_view(surface, &state);
                                                                             std::log("[LAUNCHER] Owner PIN configured and device unlocked. Home surface rendered.").ok();
                                                                         }
                                                                         Err(_) => {
                                                                             state.auth_error = true;
                                                                             state.pin_setup_step = 0;
                                                                             state.pin_len = 0;
                                                                             present_dirty(surface, &state, Dirty::LockPinPad);
                                                                             std::log("[LAUNCHER] Owner PIN was NOT stored: the kernel refused the credential, so the account has no PIN and the lock screen stays up.").ok();
                                                                         }
                                                                     }
                                                                     let mut drain = std::InputEvent {
                                                                         kind: 0,
                                                                         x: 0,
                                                                         y: 0,
                                                                         dx: 0,
                                                                         dy: 0,
                                                                         scale_milli: 1000,
                                                                     };
                                                                     while std::input_event_poll(&mut drain).is_ok() {}
                                                                     break;
                                                                 } else {
                                                                     // WHY the pad's entry band: the setup step
                                                                     // went back to zero, which restores the
                                                                     // first prompt, puts the error line up and
                                                                     // empties the dots. All three are inside
                                                                     // the band.
                                                                     state.auth_error = true;
                                                                     state.pin_setup_step = 0;
                                                                     state.pin_len = 0;
                                                                     present_dirty(surface, &state, Dirty::LockPinPad);
                                                                 }
                                                            }
                                                        } else {
                                                            if std::user_unlock(shell_uid(), &state.pin_buffer[..4]).is_ok() {
                                                                state.lock_state = std::UserLockState::Unlocked;
                                                                state.pin_pad_visible = false;
                                                                state.pin_len = 0;
                                                                state.auth_error = false;
                                                                state.current_view = ViewMode::HomeScreen;
                                                                render_view(surface, &state);
                                                                std::log("[LAUNCHER] Device authenticated and unlocked via PIN. Home surface rendered.").ok();
                                                                let mut drain = std::InputEvent {
                                                                    kind: 0,
                                                                    x: 0,
                                                                    y: 0,
                                                                    dx: 0,
                                                                    dy: 0,
                                                                    scale_milli: 1000,
                                                                };
                                                                while std::input_event_poll(&mut drain).is_ok() {}
                                                                break;
                                                            } else {
                                                                state.lock_state = std::user_get_lock_state(1000).unwrap_or(std::UserLockState::Locked);
                                                                state.auth_error = true;
                                                                state.pin_len = 0;
                                                                present_dirty(surface, &state, Dirty::LockPinPad);
                                                                std::log("[LAUNCHER:SECURITY] PIN authentication failed.").ok();
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            // UNLOCK: submits the entry, whatever
                                            // its length in 4..=8. WHY it lives
                                            // here and not on the fourth digit:
                                            // the surface draws a UNLOCK key and
                                            // the entry can be six digits, so the
                                            // key is the only honest end of the
                                            // entry.
                                             'E' if state.pin_len >= 4 => {
                                                 let n = state.pin_len as usize;
                                                 if state.lock_state == std::UserLockState::Uninitialized {
                                                     if state.pin_setup_step == 0 {
                                                         state.pin_confirm_buffer = state.pin_buffer;
                                                         state.pin_confirm_len = n;
                                                         state.pin_setup_step = 1;
                                                         state.pin_len = 0;
                                                         // WHY the pad's entry band: the
                                                         // step moving forward swaps
                                                         // the prompt, swaps the
                                                         // sub-prompt and empties the
                                                         // dots, and all three live in
                                                         // that band.
                                                         present_dirty(surface, &state, Dirty::LockPinPad);
                                                     } else {
                                                         if state.pin_buffer[..n] == state.pin_confirm_buffer[..state.pin_confirm_len] {
                                                             let set = std::user_set_credential(1000, &state.pin_buffer[..n]);
                                                             // Dropped: nothing in the state
                                                             // has moved at this line, and
                                                             // the credential's outcome is
                                                             // repainted immediately below.
                                                             present_dirty(surface, &state, Dirty::None);
                                                             // WHY the result is checked: this
                                                             // used to be discarded, so a
                                                             // credential the kernel
                                                             // refused to accept still
                                                             // produced the "PIN configured"
                                                             // home screen - and the
                                                             // account on disk could still
                                                             // have no credential at all.
                                                             match set {
                                                                 Ok(()) => {
                                                                     let _ = std::user_unlock(shell_uid(), &state.pin_buffer[..n]);
                                                                     state.lock_state = std::UserLockState::Unlocked;
                                                                     state.pin_pad_visible = false;
                                                                     state.pin_setup_step = 0;
                                                                     state.pin_len = 0;
                                                                     state.current_view = ViewMode::HomeScreen;
                                                                     render_view(surface, &state);
                                                                     std::log("[LAUNCHER] Owner PIN configured and device unlocked. Home surface rendered.").ok();
                                                                 }
                                                                 Err(_) => {
                                                                     state.auth_error = true;
                                                                     state.pin_setup_step = 0;
                                                                     state.pin_len = 0;
                                                                     present_dirty(surface, &state, Dirty::LockPinPad);
                                                                     std::log("[LAUNCHER] Owner PIN was NOT stored: the kernel refused the credential, so the account has no PIN and the lock screen stays up.").ok();
                                                                 }
                                                             }
                                                            let mut drain = std::InputEvent {
                                                                kind: 0,
                                                                x: 0,
                                                                y: 0,
                                                                dx: 0,
                                                                dy: 0,
                                                                scale_milli: 1000,
                                                            };
                                                            while std::input_event_poll(&mut drain).is_ok() {}
                                                            break;
                                                         } else {
                                                             state.auth_error = true;
                                                             state.pin_setup_step = 0;
                                                             state.pin_len = 0;
                                                             present_dirty(surface, &state, Dirty::LockPinPad);
                                                         }
                                                     }
                                                 } else if std::user_unlock(shell_uid(), &state.pin_buffer[..n]).is_ok() {
                                                     state.lock_state = std::UserLockState::Unlocked;
                                                     state.pin_pad_visible = false;
                                                     state.pin_len = 0;
                                                     state.auth_error = false;
                                                     state.current_view = ViewMode::HomeScreen;
                                                     render_view(surface, &state);
                                                     std::log("[LAUNCHER] Device authenticated and unlocked via PIN. Home surface rendered.").ok();
                                                     let mut drain = std::InputEvent {
                                                         kind: 0,
                                                         x: 0,
                                                         y: 0,
                                                         dx: 0,
                                                         dy: 0,
                                                         scale_milli: 1000,
                                                     };
                                                     while std::input_event_poll(&mut drain).is_ok() {}
                                                     break;
                                                 } else {
                                                     state.lock_state = std::user_get_lock_state(1000).unwrap_or(std::UserLockState::Locked);
                                                     state.auth_error = true;
                                                     state.pin_len = 0;
                                                     present_dirty(surface, &state, Dirty::LockPinPad);
                                                     std::log("[LAUNCHER:SECURITY] PIN authentication failed.").ok();
                                                 }
                                             }
                                             // Clear-all: the bottom-left "CLR"
                                             // key empties the entry (the old
                                             // `X` key's job) and still dismisses
                                             // the pad on a locked device.
                                             'C' => {
                                                 state.pin_len = 0;
                                                 state.pin_buffer = [0; 8];
                                                 state.auth_error = false;
                                                 let mut dirty = Dirty::LockPinPad;
                                                 if state.lock_state == std::UserLockState::Locked {
                                                     state.pin_pad_visible = false;
                                                     // WHY the whole surface when the pad
                                                     // hides: the pad's veil, its prompt
                                                     // and its twelve keys all disappear,
                                                     // so every row from the status bar
                                                     // down to the pad's home indicator
                                                     // reverts to the lock surface. The
                                                     // prompt band alone would leave the
                                                     // keypad standing.
                                                     dirty = dirty.widen(Dirty::All);
                                                 }
                                                 present_dirty(surface, &state, dirty);
                                             }
                                            // Backspace: the bottom-right key
                                            // (backspace pictogram; the old `C`
                                            // key's job) removes the last digit.
                                             'D' => {
                                                 if state.pin_len > 0 {
                                                     state.pin_len -= 1;
                                                     state.pin_buffer[state.pin_len as usize] = 0;
                                                     // WHY the dots and not the whole
                                                     // pad: backspace removes one
                                                     // entry dot, and neither the
                                                     // prompt nor the sub-prompt can
                                                     // move -- the pad cleared
                                                     // `auth_error` on entry -- so the
                                                     // wider band would repaint a
                                                     // hundred rows of unchanged
                                                     // backdrop.
                                                     present_dirty(surface, &state, Dirty::LockPinDots);
                                                 }
                                             }
                                            _ => {}
                                        }
                                        continue;
                                    }
                                }

                                // Camera circle button. WHY the view stays locked: the
                                // old code flipped to HomeScreen under the camera, so
                                // exiting the camera reaped straight onto the home
                                // grid past the lock (first-boot bypass by
                                // side-effect). The camera runs as a foreground
                                // child over the lock screen instead.
                                let c_dx = (x as i32) - LOCK_BTN_R_CX;
                                let c_dy = (y as i32) - LOCK_BTN_CY;
                                if c_dx * c_dx + c_dy * c_dy <= LOCK_BTN_R * LOCK_BTN_R {
                                    if let Ok(task_id) = std::app_launch("org.interos.camera") {
                                        state.push_recent("org.interos.camera", task_id);
                                        state.active_child = Some(task_id);
                                        // WHY the lock screen stays the painted view: see the note
                                        // above the recents card -- a launch covers the panel, it
                                        // does not move the shell to a view it never drew.
                                        std::log("[LAUNCHER] Camera launched from lock screen shortcut.",
                                        )
                                        .ok();
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }

                                // Torch circle button
                                let f_dx = (x as i32) - LOCK_BTN_L_CX;
                                let f_dy = (y as i32) - LOCK_BTN_CY;
                                if f_dx * f_dx + f_dy * f_dy <= LOCK_BTN_R * LOCK_BTN_R {
                                    let _ = std::audio_haptic_click();
                                    std::log(
                                        "[LAUNCHER] Flashlight unavailable: no torch hardware or capability exists on this platform.",
                                    )
                                    .ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // Tap on lock screen displays informational prompt without bypassing locked state.
                                std::log("[LAUNCHER] Lock screen tapped; swipe up to unlock.").ok();
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                        }
                        ViewMode::PowerMenu => {
                            // Swipe right to dismiss
                            if is_drag(input.kind) && input.dx >= 60 {
                                state.current_view = ViewMode::HomeScreen;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Power menu dismissed via swipe.").ok();
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                            // Touch tap
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;

                                match screens::power::power_menu_hit(x, y) {
                                    screens::power::PowerMenuAction::LockScreen => {
                                        let _ = std::user_lock(1000);
                                        state.lock_state = std::user_get_lock_state(1000).unwrap_or(std::UserLockState::Locked);
                                        state.pin_pad_visible = false;
                                        state.pin_len = 0;
                                        state.auth_error = false;
                                        state.current_view = ViewMode::LockScreen;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Device locked via power menu.").ok();
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                    screens::power::PowerMenuAction::Restart => {
                                        // Card 2: Restart
                                        state.power_transition_action = 0;
                                        state.power_transition_started_ticks = current_ticks();
                                        state.power_transition_progress = 0;
                                        state.current_view = ViewMode::PowerTransition;
                                        render_view(surface, &state);
                                        break;
                                    }
                                    screens::power::PowerMenuAction::PowerOff => {
                                        // Card 3: Power off
                                        state.power_transition_action = 1;
                                        state.power_transition_started_ticks = current_ticks();
                                        state.power_transition_progress = 0;
                                        state.current_view = ViewMode::PowerTransition;
                                        render_view(surface, &state);
                                        break;
                                    }
                                    screens::power::PowerMenuAction::Emergency => {
                                        // Card 4: Emergency
                                        if let Ok(task_id) = std::app_launch("org.interos.dialer") {
                                            state.push_recent("org.interos.dialer", task_id);
                                            state.active_child = Some(task_id);
                                            std::log("[LAUNCHER] Emergency dialer launched from power menu.").ok();
                                            let mut drain = std::InputEvent {
                                                kind: 0,
                                                x: 0,
                                                y: 0,
                                                dx: 0,
                                                dy: 0,
                                                scale_milli: 1000,
                                            };
                                            while std::input_event_poll(&mut drain).is_ok() {}
                                            break;
                                        }
                                    }
                                    screens::power::PowerMenuAction::Cancel | screens::power::PowerMenuAction::Dismiss => {
                                        state.current_view = ViewMode::HomeScreen;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Power menu dismissed.").ok();
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }
                            }
                        }
                        ViewMode::AppDrawer => {
                            // 0. Keyboard event handling for interactive search input
                            //
                            // WHY the keystroke arms below present `Dirty::DrawerQuery` rather
                            // than the surface: a key edits the field AND re-filters the grid,
                            // and an empty result set swaps the whole grid for the "No matching
                            // apps" panel -- so the rows that move are the field, the chips, the
                            // grid and the dots, which `app_drawer::query_band()` reads back from
                            // the same `frame()` the painter and `app_drawer_chip_at` use. The
                            // status bar above the field and the dismiss mark below the dots are
                            // the same bytes for every query, and re-rasterising them per
                            // keystroke is what made typing feel broken.
                            if let Some(key) = input.key_event() {
                                if key.pressed {
                                    if key.code == std::input_key_code::BACKSPACE || key.code == 8 {
                                        if state.search_query_len > 0 {
                                            state.search_query_len -= 1;
                                            state.app_drawer_page = 0;
                                            pending_dirty = pending_dirty.widen(Dirty::DrawerQuery);
                                        }
                                    } else if key.code == std::input_key_code::ESCAPE {
                                        if state.search_query_len > 0 {
                                            state.search_query_len = 0;
                                            state.app_drawer_page = 0;
                                            pending_dirty = pending_dirty.widen(Dirty::DrawerQuery);
                                        } else {
                                            pending_dirty = Dirty::None;
                                            state.current_view = ViewMode::HomeScreen;
                                            render_view(surface, &state);
                                            break;
                                        }
                                    } else if key.code == std::input_key_code::ENTER || key.code == 13 || key.code == 10 {
                                        if pending_dirty != Dirty::None {
                                            present_dirty(surface, &state, pending_dirty);
                                            pending_dirty = Dirty::None;
                                        }
                                        let mut filtered = [0usize; 32];
                                        let count = screens::app_drawer::filtered_indices(&state, state.app_drawer_tab, &mut filtered);
                                        if count > 0 {
                                            let i = filtered[0];
                                            let id_len = (state.app_id_lens[i] as usize).min(state.app_ids[i].len()).min(32);
                                            let mut app_buf = [0u8; 32];
                                            app_buf[..id_len].copy_from_slice(&state.app_ids[i][..id_len]);
                                            if let Ok(target_app) = core::str::from_utf8(&app_buf[..id_len]) {
                                                if let Ok(task_id) = std::app_launch(target_app) {
                                                    state.push_recent(target_app, task_id);
                                                    state.active_child = Some(task_id);
                                                }
                                            }
                                        }
                                        break;
                                    } else if (32..=126).contains(&key.code) {
                                        if state.search_query_len < 32 {
                                            state.search_query[state.search_query_len] = key.code as u8;
                                            state.search_query_len += 1;
                                            state.app_drawer_page = 0;
                                            pending_dirty = pending_dirty.widen(Dirty::DrawerQuery);
                                        }
                                    }
                                }
                                continue;
                            }
                            if pending_dirty != Dirty::None {
                                present_dirty(surface, &state, pending_dirty);
                                pending_dirty = Dirty::None;
                            }

                            // 1. Gesture navigation and real registry pagination.
                            if is_drag(input.kind) && input.dy >= 60 {
                                state.current_view = ViewMode::HomeScreen;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Returned to Home from App Drawer.").ok();
                                break;
                            }
                            if is_drag(input.kind) && input.dx >= 60 {
                                if state.app_drawer_page > 0 {
                                    state.app_drawer_page -= 1;
                                    // WHY the pages band and not the surface: a page turn moves
                                    // the twelve tiles and the current-page dot, and nothing
                                    // above the grid -- `app_drawer::pages_band()` reads both
                                    // from the `frame()` the painter and `app_drawer_dot_at`
                                    // already share. The cache clear `present_dirty` does for
                                    // this region is the one the line that used to sit here did
                                    // by hand.
                                    present_dirty(surface, &state, Dirty::DrawerPages);
                                } else {
                                    state.current_view = ViewMode::HomeScreen;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Returned to Home from App Drawer.").ok();
                                }
                                break;
                            }
                            if is_drag(input.kind) && input.dx <= -60 {
                                // WHY the drawer's own page count and not a division of
                                // `app_count`: this rule turned to a page computed from an
                                // authored twelve while the painter laid out the grid's
                                // capacity, so a swipe could land on a page the dot row did
                                // not count. Asking the screen that draws the tiles and the
                                // dots is the one way the three cannot disagree, tab filter
                                // and query included.
                                let pages = screens::app_drawer::app_drawer_page_count(&state);
                                if state.app_drawer_page + 1 < pages {
                                    state.app_drawer_page += 1;
                                    present_dirty(surface, &state, Dirty::DrawerPages);
                                }
                                break;
                            }
                            // WHY the bar's own thirds and not the platform's home
                            // box: this rule read `home_band::contains` while the
                            // drawer painted one 200 x 6 pill in the middle of the
                            // band, so the left and right thirds were live to a tap
                            // and invisible to an eye, and the rows beside the pill
                            // answered a gesture the pill never advertised. The
                            // drawer now inks all three marks from `launcher::nav`,
                            // and this answers them from the same geometry: what the
                            // person sees is the control they get.
                            //
                            // WHAT DID NOT MOVE: what the middle third does. It still
                            // closes the drawer and presents the home grid, on the same
                            // log line the runtime suites wait for, and a tap under the
                            // band that claims no control still falls through to the
                            // dismiss rule below, because that rule is the drawer's own
                            // "nothing here" answer and not the bar's box.
                            if std::input_event_is_tap(input.kind)
                                && nav_panel_tap(
                                    surface,
                                    &mut state,
                                    input.x as usize,
                                    input.y as usize,
                                    "[LAUNCHER] Returned to Home from App Drawer.",
                                )
                            {
                                break;
                            }
                            // 2. Launch the real package represented by the tapped registry cell.
                            if std::input_event_is_tap(input.kind) {
                                let _x = input.x as usize;
                                let y = input.y as usize;
                                if let Some(tab) = screens::app_drawer::app_drawer_chip_at(input.x as usize, input.y as usize) {
                                    state.app_drawer_tab = tab;
                                    state.app_drawer_page = 0;
                                    // WHY the chip AND the pages: the pill row is what the finger
                                    // landed on, but `filtered_indices` takes the tab, so the tile
                                    // grid and the dot row below it change with it. Presenting the
                                    // pills alone would light the new category over the old one's
                                    // apps. The query field above is not in this band because a
                                    // tab tap cannot edit it.
                                    present_dirty(surface, &state, Dirty::DrawerFilter);
                                    std::log("[LAUNCHER] App drawer category tab switched.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                                if let Some(page) = screens::app_drawer::app_drawer_dot_at(&state, input.x as usize, input.y as usize) {
                                    state.app_drawer_page = page;
                                    present_dirty(surface, &state, Dirty::DrawerPages);
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                                if screens::app_drawer::app_drawer_search_at(input.x as usize, input.y as usize) {
                                    // WHY this mirrors the home bar's arm: the drawer
                                    // paints a search field from `frame().search` and
                                    // nothing answered it. A tap now opens the one
                                    // global search through the same path -- clear the
                                    // query, rebuild the index from the platform, show
                                    // the results -- so the two entries cannot drift.
                                    state.search_query_len = 0usize;
                                    state.command_mode = launcher::search::CommandMode::Find;
                                    state.command_mode_explicit = false;
                                    refresh_search_index(&mut state);
                                    state.current_view = ViewMode::Search;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Global search opened via app drawer search field tap.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                                if let Some(target_desc) = resolve_app_at_touch(&state, input.x, input.y) {
                                    let mut target_buf = [0u8; 32];
                                    let len = target_desc.len().min(32);
                                    target_buf[..len].copy_from_slice(&target_desc.as_bytes()[..len]);
                                    if let Ok(target_app) = core::str::from_utf8(&target_buf[..len]) {
                                        match std::app_launch(target_app) {
                                            Ok(task_id) => {
                                                state.push_recent(target_app, task_id);
                                                state.active_child = Some(task_id);
                                                // WHY the drawer stays the painted view here: this
                                                // is defect B. The surface holds the grid the
                                                // person tapped, the app covers it, and the reap
                                                // path that runs when the app exits is the beat
                                                // that both chooses the view and draws it.
                                                // Repainting home here drew a screen nobody could
                                                // see and left `current_view` naming a view the
                                                // panel never held, so the next tap hit-tested the
                                                // home dashboard against drawer pixels and
                                                // launched nothing.
                                                std::log("[LAUNCHER] Launched registered application.").ok();
                                                break;
                                            }
                                            Err(_) => {
                                                std::log("[LAUNCHER] Application launch rejected by kernel.").ok();
                                            }
                                        }
                                    }
                                } else if y >= nav::BAND_TOP {
                                    // WHY the band's own constant and not a literal:
                                    // this read `y >= 1375` while the drawer paints
                                    // its navigation bar from `nav::BAND_TOP` at 1380,
                                    // so rows 1375..1379 -- bare drawer surface above
                                    // the bar, over no control -- silently dropped
                                    // the person back to Home. The escape now ends
                                    // where the painted band begins.
                                    state.current_view = ViewMode::HomeScreen;
                                    render_view(surface, &state);
                                    break;
                                }
                            }
                        }
                        ViewMode::Notifications => {
                            // Swipe up or bottom tap returns to HomeScreen
                            //
                            // WHY the box is `home_band::HIT` and not `y >= 1350`:
                            // the shade answered the whole width from row 1350,
                            // sixty-six rows of bare surface above the 180 x 6 mark
                            // it painted at (270, 1416), so a tap far from any ink
                            // closed the surface. The platform's box is 240 columns
                            // by 48 at 1392..=1439 and it covers the mark the shade
                            // now paints, `home_band::PILL`. What the tap does is
                            // unchanged -- back to the home grid -- and a swipe up
                            // still returns from anywhere; only the rows and columns
                            // that count as a home tap moved.
                            if (is_drag(input.kind) && input.dy <= -60)
                                || (std::input_event_is_tap(input.kind)
                                    && home_band::contains(
                                        input.x as usize,
                                        input.y as usize,
                                    ))
                            {
                                state.current_view = ViewMode::HomeScreen;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Returned to Home from Notifications.").ok();
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;
                                // WHY exactly the drawn pill: the old bands
                                // ((300..355)/(690..750) with swapped axes) cleared
                                // from pixels that draw no control -- a destructive
                                // action on a phantom band. The drawn header pill is
                                // the only pixel region that clears, and it is the
                                // only control that says "Clear all": a second one
                                // used to sit mid-canvas under a two-card feed, so
                                // the surface asked the same destructive question
                                // twice and the answer depended on which one the
                                // person happened to find.
                                if screens::notifications::HEADER_CLEAR_BTN.contains(x, y) {
                                    let _ = std::notification_cancel("", 0);
                                    state.notifications = [NotificationRecord::EMPTY; 8];
                                    state.notification_count = 0;
                                    state.notification_records_held = 0;
                                    state.current_view = ViewMode::HomeScreen;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Notifications cleared.").ok();
                                    break;
                                }
                                if let Some(notif_id) =
                                    screens::notifications::card_dismiss_at(x, y, &state)
                                {
                                    let _ = std::notification_cancel("", notif_id);
                                    refresh_notifications(&mut state);
                                    // WHY the feed band and not the surface: dismissing a card
                                    // re-flows the rows below the pills, re-inks the pills
                                    // themselves (they carry the real per-source counts) and can
                                    // bring up the empty state -- all of them inside
                                    // `notifications::filter_band()`. The header, the status bar
                                    // and the mark under the feed say the same thing whatever the
                                    // feed holds.
                                    present_dirty(surface, &state, Dirty::EventsFilter);
                                    std::log("[LAUNCHER] Notification dismissed.").ok();
                                    break;
                                }
                                if let Some((pkg, notif_id)) =
                                    screens::notifications::card_open_at(x, y, &state)
                                {
                                    let _ = std::notification_cancel("", notif_id);
                                    refresh_notifications(&mut state);
                                    if !pkg.is_empty() {
                                        // WHY the recent and active child are recorded
                                        // here: every other launch path in this shell
                                        // does both, and without them a
                                        // notification-launched app had no card to
                                        // capture into and no foreground task for the
                                        // switcher to read. The launch itself is
                                        // unchanged and still capability-checked by
                                        // the platform.
                                        if let Ok(task_id) = std::app_launch(pkg) {
                                            state.push_recent(pkg, task_id);
                                            state.active_child = Some(task_id);
                                        }
                                        // WHY the feed band rather than the surface: this branch
                                        // never left the notifications view, and what it did
                                        // change -- the opened card and the pills' counts -- is
                                        // inside `notifications::filter_band()`. The picture the
                                        // launched app puts up is the compositor's, and the shell
                                        // re-renders in full when that app exits.
                                        present_dirty(surface, &state, Dirty::EventsFilter);
                                    } else {
                                        state.current_view = ViewMode::HomeScreen;
                                        render_view(surface, &state);
                                    }
                                    std::log("[LAUNCHER] Notification action activated.").ok();
                                    break;
                                }
                                // WHY the filter pills are answerable here: they
                                // were a legend with real counts that no tap
                                // reached, so the surface printed "Filter reads
                                // All" while drawing no way to change it. The
                                // pill row sits at PILLS_Y with PILL_H,
                                // above the feed body, below the header, and
                                // clear of the CLEAR_BTN the layout harness pins.
                                //
                                // WHAT a tap does: it selects that filter and
                                // repaints the pill row and the feed, so the
                                // surface shows the subset it now holds rather
                                // than the whole list with a pill lit. Tapping
                                // the already-active pill is a no-op rather than
                                // a repaint.
                                if let Some(pill) =
                                    screens::notifications::filter_pill_at(x, y, &state)
                                {
                                    if pill != state.feed_filter {
                                        state.feed_filter = pill;
                                        // WHY the filter band and not the whole
                                        // surface: the pills and the feed below
                                        // them are what a filter changes. The
                                        // status bar, header and derivation lines
                                        // are the same either way.
                                        present_dirty(surface, &state, Dirty::EventsFilter);
                                        std::log("[LAUNCHER] Events filter changed.").ok();
                                    }
                                    break;
                                }
                            }
                        }
                        ViewMode::LiveWidgets => {
                            // Swipe right returns to HomeScreen
                            //
                            // WHY the box is `home_band::HIT`: the dashboard painted
                            // its mark 180 columns by FIVE rows at (270, 1420) and
                            // then answered `y >= 1400` across all 720 columns -- a
                            // five-row ink inside a forty-row band of silence. The
                            // mark is now `home_band::PILL` (200 x 6, rows
                            // 1418..=1423) and the answer is the platform's box
                            // (240 x 48, rows 1392..=1439). Returning home is
                            // unchanged; the swipe right still works from anywhere.
                            if (is_drag(input.kind) && input.dx >= 60)
                                || (std::input_event_is_tap(input.kind)
                                    && home_band::contains(
                                        input.x as usize,
                                        input.y as usize,
                                    ))
                            {
                                state.current_view = ViewMode::HomeScreen;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Returned to Home from Live Widgets.").ok();
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;

                                // Weather widget (135..315, 40..345) -> Sovereign Settings & Telemetry
                                if (135..315).contains(&y) && (40..345).contains(&x) {
                                    if let Ok(task_id) =
                                        std::app_launch("org.interos.settings")
                                    {
                                        state.push_recent("org.interos.settings", task_id);
                                        state.active_child = Some(task_id);
                                        // WHY the widgets dashboard stays the painted view for all
                                        // five cards: the same reason as the drawer tile above.
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }
                                // Build status widget (135..315, 375..680)
                                if (135..315).contains(&y) && (375..680).contains(&x) {
                                        if let Ok(task_id) = std::app_launch("org.interos.calculator") {
                                        state.push_recent("org.interos.calculator", task_id);
                                        state.active_child = Some(task_id);
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }
                                // Media widget (335..485)
                                if (335..485).contains(&y) && (40..680).contains(&x) {
                                        if let Ok(task_id) = std::app_launch("org.interos.music") {
                                        state.push_recent("org.interos.music", task_id);
                                        state.active_child = Some(task_id);
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }
                                // Calendar widget (505..685, 40..345)
                                if (505..685).contains(&y) && (40..345).contains(&x) {
                                        if let Ok(task_id) = std::app_launch("org.interos.calendar") {
                                        state.push_recent("org.interos.calendar", task_id);
                                        state.active_child = Some(task_id);
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }
                                // Vault widget (505..685, 375..680)
                                if (505..685).contains(&y) && (375..680).contains(&x) {
                                        if let Ok(task_id) = std::app_launch("org.interos.vault") {
                                        state.push_recent("org.interos.vault", task_id);
                                        state.active_child = Some(task_id);
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }


                            }
                        }
                        ViewMode::Search => {
                            // 0. The keyboard edits the query.
                            //
                            // WHY the query is typed here and not on a field
                            // screen of its own: the search runs over the whole
                            // platform, so the words a person types have to
                            // reach the one index that holds all of it.
                            //
                            // WHY every arm below presents `Dirty::SearchQuery`
                            // rather than the surface: a key re-ranks, and what a
                            // re-rank re-inks is the field's text, the headline
                            // counting the results, the six result rows and the
                            // per-source verdict card -- one run of rows this
                            // screen owns as `search::query_band()`. The status
                            // bar above it prints the clock, which a keystroke
                            // cannot move, and the hint below it is a literal.
                            if let Some(key) = input.key_event() {
                                if key.pressed {
                                    if key.code == std::input_key_code::BACKSPACE || key.code == 8 {
                                        if state.search_query_len > 0 {
                                            state.search_query_len -= 1;
                                            if state.search_query_len == 0 {
                                                state.command_mode_explicit = false;
                                                state.command_mode = launcher::search::CommandMode::Find;
                                            }
                                            pending_search_rank = true;
                                            pending_dirty = pending_dirty.widen(Dirty::SearchQuery);
                                        }
                                    } else if key.code == std::input_key_code::ESCAPE {
                                        if state.search_query_len > 0 {
                                            state.search_query_len = 0;
                                            state.command_mode_explicit = false;
                                            state.command_mode = launcher::search::CommandMode::Find;
                                            pending_search_rank = true;
                                            pending_dirty = pending_dirty.widen(Dirty::SearchQuery);
                                        } else {
                                            pending_search_rank = false;
                                            pending_dirty = Dirty::None;
                                            state.current_view = ViewMode::HomeScreen;
                                            render_view(surface, &state);
                                            break;
                                        }
                                    } else if (32..=126).contains(&key.code)
                                        && state.search_query_len < state.search_query.len()
                                    {
                                        state.search_query[state.search_query_len] = key.code as u8;
                                        state.search_query_len += 1;
                                        pending_search_rank = true;
                                        pending_dirty = pending_dirty.widen(Dirty::SearchQuery);
                                    }
                                }
                                continue;
                            }
                            if pending_search_rank {
                                rank_search_results(&mut state);
                                pending_search_rank = false;
                            }
                            if pending_dirty != Dirty::None {
                                present_dirty(surface, &state, pending_dirty);
                                pending_dirty = Dirty::None;
                            }

                            // 1. A tap on a result opens it.
                            //
                            // WHY the result decides what opens it: a result
                            // that opened something other than what its label
                            // says is a result that lies, and the whole point
                            // of this search is that every row names a
                            // destination that exists.
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;
                                if let Some(mode) = screens::search::command_chip_at(x, y) {
                                    state.command_mode = mode;
                                    state.command_mode_explicit = true;
                                    rank_search_results(&mut state);
                                    present_dirty(surface, &state, Dirty::SearchMode);
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                                if state.command_mode == launcher::search::CommandMode::Do && state.planned_status == 1 {
                                    if launcher::layout::SEARCH_DO_APPROVE_BTN.contains(x, y) {
                                        if let Ok(st) = launcher::search::query_agent_approve_plan() {
                                            match st {
                                                launcher::search::AgentPlanReply::Plan { status, .. } => {
                                                    state.planned_refusal = false;
                                                    state.planned_status = status as u32;
                                                }
                                                launcher::search::AgentPlanReply::Refused { status, reason, reason_len } => {
                                                    // WHY the refusal keeps the plan's
                                                    // status underneath: the service
                                                    // refused before consuming the plan
                                                    // -- the device was locked, say --
                                                    // so the plan is still awaiting
                                                    // consent and the person can retry
                                                    // once the reason passes. The stored
                                                    // identifiers are kept for exactly
                                                    // that retry, and the service
                                                    // re-validates them on every
                                                    // attempt, so a retry is checked,
                                                    // not trusted.
                                                    state.planned_refusal = true;
                                                    state.planned_refusal_status = status;
                                                    state.planned_refusal_len =
                                                        reason_len.min(state.planned_refusal_reason.len());
                                                    state.planned_refusal_reason[..state.planned_refusal_len]
                                                        .copy_from_slice(&reason[..state.planned_refusal_len]);
                                                }
                                                launcher::search::AgentPlanReply::Truncated => {
                                                    state.planned_refusal = false;
                                                    state.planned_status = 4; // Failed: no execution result from agentd
                                                }
                                            }
                                        } else {
                                            state.planned_refusal = false;
                                            state.planned_status = 4; // Failed: no execution result from agentd
                                        }
                                        present_dirty(surface, &state, Dirty::SearchMode);
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    } else if launcher::layout::SEARCH_DO_CANCEL_BTN.contains(x, y) {
                                        let _ = launcher::search::query_agent_cancel_plan();
                                        state.planned_refusal = false;
                                        // WHY 5 and not 4: the byte is `PlanStatus`, and
                                        // a person who pressed Cancel cancelled the plan
                                        // -- 4 is Failed, and a cancellation that reads
                                        // as a failure is the same lie in the other
                                        // direction.
                                        state.planned_status = 5;
                                        present_dirty(surface, &state, Dirty::SearchMode);
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                }
                                // WHY the row comes from the list this surface would ink and
                                // not from the ranking's count: see `screens::search::result_at`.
                                let tapped = screens::search::result_at(x, y, &state);
                                if let Some(rank) = tapped {
                                    if open_search_result(&mut state, rank) {
                                        // WHY the search results stay painted: the result opened
                                        // an app, and an app is a window over this surface, not a
                                        // view the shell drew.
                                        std::log("[LAUNCHER] Opened a search result.").ok();
                                        let mut drain = std::InputEvent {
                                            kind: 0,
                                            x: 0,
                                            y: 0,
                                            dx: 0,
                                            dy: 0,
                                            scale_milli: 1000,
                                        };
                                        while std::input_event_poll(&mut drain).is_ok() {}
                                        break;
                                    }
                                } else if nav_panel_tap(
                                    surface,
                                    &mut state,
                                    x,
                                    y,
                                    "[LAUNCHER] Returned to home grid from search via home tap.",
                                ) {
                                    // WHY the bar's thirds and not the platform's home box:
                                    // this rule read `home_band::contains` -- 240 columns at
                                    // rows 1392..=1439 -- while `screens/search.rs` inked
                                    // nothing below row 812, so a person who typed a query
                                    // saw an empty strip and had to aim at it. The three
                                    // marks are painted on this surface now, from the same
                                    // `launcher::nav` geometry this call answers, so what is
                                    // on the panel is what a tap does: Back and Home leave for
                                    // the root grid, Recents opens the switcher, and a tap
                                    // that lands on none of them falls through to the swipe
                                    // rule below exactly as it did before.
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }
                            }

                            // 2. A swipe down goes home.
                            if is_drag(input.kind) && input.dy >= 60 {
                                state.current_view = ViewMode::HomeScreen;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Returned to home grid from search via swipe.").ok();
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                        }
                        ViewMode::HomeScreen => {
                            // Long-press opens the Power Menu.
                            //
                            // WHY `LONG_PRESS` and not a literal 6: this arm was
                            // written as `input.kind == 6` under a comment that
                            // said "Long-press opens Power Menu", but 6 is
                            // `InputEventKind::Back`, not `LongPress` (3). Two
                            // buttons were therefore dead or wrong: pressing and
                            // holding the screen did nothing at all, and pressing
                            // the Back control popped the power menu. The kernel
                            // reports kind 3 whenever a press is held past
                            // `LONG_PRESS_TICKS` without leaving `TAP_SLOP`, so
                            // testing the kind the comment names is what makes
                            // that comment true.
                            if input.kind == LONG_PRESS {
                                state.current_view = ViewMode::PowerMenu;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Power menu opened via long-press.").ok();
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }

                            // 1. Gesture Navigation
                            // Swipe up: bottom bar opens Activity Space, middle opens App Drawer
                            //
                            // WHY kinds 7 and 8 no longer appear in this condition:
                            // both are dispatched and `continue`d by the
                            // shell-level handlers at the top of this loop, so no
                            // event with kind 7 or 8 ever reaches here. They were
                            // listed anyway, which read as "the Home button opens
                            // the overview" -- Home opens the home screen and
                            // Recents opens the overview, and having both spelled
                            // out here is exactly the claim a future edit of the
                            // early handlers would silently invalidate.
                            if is_drag(input.kind) && input.dy <= -60 {
                                if input.y >= 1000 {
                                    refresh_runtime_recents(&mut state);
                                    suspend_background_apps(&state);
                                    screens::activity::refresh_previews(&mut state);
                                    state.active_child = None;
                                    state.current_view = ViewMode::ActivitySpace;
                                    let mut win_buf = [0u8; 1024];
                                    let _ = std::window_list(&mut win_buf);
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Overview / Recent Apps switcher opened via swipe-up gesture.").ok();
                                } else {
                                    refresh_package_catalog(&mut state);
                                    refresh_runtime_recents(&mut state);
                                    screens::app_drawer::invalidate_app_drawer_frame();
                                    state.current_view = ViewMode::AppDrawer;
                                    state.app_drawer_tab = 0;
                                    state.app_drawer_page = 0;
                                    state.search_query_len = 0;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] App Drawer opened via upward swipe gesture.",
                                    )
                                    .ok();
                                }
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                            // Pull down from the top edge: left opens Notifications,
                            // right opens Quick Controls.
                            //
                            // WHY the press point decides this and not the release
                            // point: the kernel reports one event per finished gesture
                            // at the RELEASE position, plus the total displacement. The
                            // old arm tested `input.y <= 120`, which required the finger
                            // to travel down and then come back to within 120px of the
                            // top. A real pull - pressed at y=20, dragged to y=320 -
                            // arrives with dy = +300 and y = 320, so it matched nothing
                            // and the shades were unreachable by touch, by finger or by
                            // trackpad, and answered only to an invisible status-bar tap.
                            // Splitting on press_x instead of release_x also makes the
                            // left/right choice stable: the finger cannot slide across
                            // the midline mid-pull and land in the other shade.
                            let (press_x, press_y) = press_point(&input);
                            if is_drag(input.kind) {
                                let mut dbg = LineBuf::<128>::new();
                                {
                                    use core::fmt::Write;
                                    let _ = write!(dbg, "[LAUNCHER] Drag in HomeScreen: dy={} press=({}, {}) pull_zone={} pull_min={}",
                                        input.dy, press_x, press_y, EDGE_PULL_ZONE, EDGE_PULL_MIN);
                                }
                                std::log(dbg.as_str()).ok();
                            }
                            if is_drag(input.kind)
                                && input.dy as i64 >= EDGE_PULL_MIN
                                && press_y <= EDGE_PULL_ZONE
                            {
                                if press_x < 360 {
                                    open_notifications_shade(surface, &mut state, "swipe-down gesture");
                                } else {
                                    state.current_view = ViewMode::QuickControls;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Quick Controls shade opened via swipe-down gesture.").ok();
                                }
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                            // Edge swipe from right opens Quick Controls
                            let press_x = (input.x as i32).saturating_sub(input.dx);
                            if is_drag(input.kind) && input.dx <= -60 && press_x >= 650 {
                                state.current_view = ViewMode::QuickControls;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Quick Controls shade opened via edge swipe gesture.").ok();
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }
                            // Horizontal swipe left opens Live Widgets
                            if is_drag(input.kind) && (input.dx <= -60 || input.dx >= 60) && press_x < 650 {
                                state.current_view = ViewMode::LiveWidgets;
                                render_view(surface, &state);
                                std::log("[LAUNCHER] Live Widgets opened via horizontal swipe gesture.",
                                )
                                .ok();
                                let mut drain = std::InputEvent {
                                    kind: 0,
                                    x: 0,
                                    y: 0,
                                    dx: 0,
                                    dy: 0,
                                    scale_milli: 1000,
                                };
                                while std::input_event_poll(&mut drain).is_ok() {}
                                break;
                            }

                            // 2. Touch Tap
                            if std::input_event_is_tap(input.kind) {
                                let x = input.x as usize;
                                let y = input.y as usize;

                                // Weather / Live Widget card tap on HomeScreen opens Live Widgets
                                if (64..235).contains(&y) && (460..680).contains(&x) {
                                    state.current_view = ViewMode::LiveWidgets;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Live Widgets opened via top weather card tap.",
                                    )
                                    .ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // Tapping top status bar: left opens Notifications, right opens PowerMenu, center opens Quick Controls
                                if y <= 48 {
                                    if x < 240 {
                                        open_notifications_shade(surface, &mut state, "top status bar tap");
                                    } else if x >= 480 {
                                        state.current_view = ViewMode::PowerMenu;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Power menu opened via battery status bar tap.").ok();
                                    } else {
                                        state.current_view = ViewMode::QuickControls;
                                        render_view(surface, &state);
                                        std::log("[LAUNCHER] Quick Controls shade opened via top status bar tap.").ok();
                                    }
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // Today card Tasks row toggle: the row's own glyph.
                                let (tb_x0, tb_x1, tb_y0, tb_y1) = screens::home::tasks_toggle_band();
                                if (tb_x0..tb_x1).contains(&x) && (tb_y0..tb_y1).contains(&y) {
                                    // WHY flip real state: the log below used to fire
                                    // with no state behind it. `task0_done` is the
                                    // bit this control owns, so the log reports an
                                    // actual change.
                                    state.task0_done = !state.task0_done;
                                    // WHY the card band: the checkbox is painted
                                    // inside the Today card and `task0_done` is
                                    // read only by this card's first row, so the
                                    // card's rectangle is the extent that moved
                                    // (168..658 -- see `home::system_card_band`).
                                    // The greeting above, the deck below and the
                                    // nav bar are all untouched by this bit.
                                    present_dirty(surface, &state, Dirty::HomeCard);
                                    std::log("[LAUNCHER] Contextual task 0 toggled.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // Launch application
                                let target_desc = resolve_app_at_touch(&state, input.x, input.y)
                                    .map(|s| {
                                        let mut buf = [0u8; 32];
                                        let len = s.len().min(32);
                                        buf[..len].copy_from_slice(&s.as_bytes()[..len]);
                                        (buf, len)
                                    });
                                if let Some((buf, len)) = target_desc {
                                    if let Ok(target_app) = core::str::from_utf8(&buf[..len]) {
                                        match std::app_launch(target_app) {
                                            Ok(task_id) => {
                                                state.push_recent(target_app, task_id);
                                                state.active_child = Some(task_id);
                                                std::log("[LAUNCHER] Launched application from real touch input.").ok();
                                                break;
                                            }
                                            Err(_) => {
                                                std::log("[LAUNCHER] Application launch rejected by kernel.").ok();
                                                break;
                                            }
                                        }
                                    }
                                }

                                // Today card Row 1 tap: opens Notifications view.
                                // WHY the band comes from the painter: these rows
                                // used to be literals written here, and they had
                                // drifted ten rows above the rectangles the card
                                // actually paints -- so the foot of one row answered
                                // for the row beneath it.
                                let row_bands = screens::home::card_row_bands();
                                if (row_bands[1].0..row_bands[1].1).contains(&y) && (60..680).contains(&x) {
                                    open_notifications_shade(surface, &mut state, "Today card tap");
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // Today card Row 2 tap: toggles task
                                if (row_bands[2].0..row_bands[2].1).contains(&y) && (60..680).contains(&x) {
                                    state.task0_done = !state.task0_done;
                                    present_dirty(surface, &state, Dirty::HomeCard);
                                    std::log("[LAUNCHER] Contextual task 0 toggled.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // Apps dock tile tap (Slot 5: row 1, col 2): opens App Drawer
                                let apps_cell = screens::home::DOCK_TILES[5];
                                if x >= apps_cell.x.saturating_sub(15) && x <= apps_cell.x + apps_cell.w + 15 && y >= apps_cell.y.saturating_sub(15) && y <= apps_cell.y + apps_cell.h + 15 {
                                    refresh_package_catalog(&mut state);
                                    refresh_runtime_recents(&mut state);
                                    screens::app_drawer::invalidate_app_drawer_frame();
                                    state.current_view = ViewMode::AppDrawer;
                                    state.search_query_len = 0;
                                    state.app_drawer_page = 0;
                                    // WHY the tab belongs in this list: a cell is answered
                                    // through the filtered grid, so leaving the last category
                                    // active moved every coordinate to a different package on
                                    // the next open.
                                    state.app_drawer_tab = 0;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] App Drawer opened via Apps dock tile tap.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // Universal search bar tap: the search itself.
                                //
                                // WHY this opens the search and not a launcher-drawn copy of the
                                // Settings app: the field says it searches "apps, settings & files",
                                // and it now does. The surface it used to open -- "System Space" --
                                // was a second name for the Settings app's own page, and a search
                                // result that re-opens the Settings app under another name is a
                                // result that does not say what it does.
                                //
                                // WHY the control is asked of the home screen: the bar is painted
                                // there, so the tap has to be resolved with the numbers the painter
                                // used.
                                if screens::home::search_control_hit(x, y) {
                                    state.search_query_len = 0;
                                    state.command_mode = launcher::search::CommandMode::Find;
                                    state.command_mode_explicit = false;
                                    refresh_search_index(&mut state);
                                    state.current_view = ViewMode::Search;
                                    render_view(surface, &state);
                                    std::log("[LAUNCHER] Global search opened via universal search bar tap.").ok();
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }

                                // Bottom navigation bar: the three painted targets
                                // each do the one thing they are drawn to do.
                                //
                                // WHY the box comes from `launcher::nav`: the three
                                // bands and the three marks are now one geometry, so
                                // the control a person aims at is the control that
                                // answers. The rules themselves are the ones committed
                                // before this change -- y 1380..1440 in three equal
                                // thirds; see the note under `const LONG_PRESS`.
                                //
                                // WHY this replaced two overlapping bands: the
                                // old rules were "x in 240..=480 and y >= 1400
                                // opens the overview" plus "y >= 1380 and x in
                                // 520..640 opens the overview, anything else goes
                                // Home". Both reached the rows the Home control is
                                // drawn on, so the painted Home button opened Recents
                                // above y 1400 and did nothing at all below it, and
                                // the back control at x 120 fell into the catch-all
                                // and performed Home.
                                //
                                // WHY the retired 240..=480 row cut is not the
                                // platform's home box: `design::home_band::HIT` is
                                // 240 columns by 48 at rows 1392..=1439 and it is the
                                // box the shell's own panels -- the drawer, the shade,
                                // the dashboard and the search view -- answer to leave
                                // themselves. This bar is not a panel over another
                                // surface; it is the home surface's three controls, its
                                // thirds are the committed hit test, and they did not
                                // move with that change.
                                //
                                // WHY Back reports instead of pretending: the
                                // launcher home surface is the root of the view
                                // tree, so there is no screen under it to reveal.
                                // Saying so in the log is the honest answer; the
                                // alternative -- a Home re-render -- claimed an
                                // effect that had already happened.
                                //
                                // WHY this stays gated on `Some`: a tap below the
                                // bar must fall through to the dock test below, and
                                // that test's third band reaches y 1400 with x
                                // 490..645, which overlaps the Recents target.
                                // Without the gate a single press would open the
                                // overview and then immediately the drawer.
                                if let Some(target) =
                                    nav::offered_target_at(x, y, nav::Offered::ROOT)
                                {
                                    match target {
                                        NavTarget::Recents => {
                                            refresh_runtime_recents(&mut state);
                                            suspend_background_apps(&state);
                                            screens::activity::refresh_previews(&mut state);
                                            state.active_child = None;
                                            state.current_view = ViewMode::ActivitySpace;
                                            let mut win_buf = [0u8; 1024];
                                            let _ = std::window_list(&mut win_buf);
                                            render_view(surface, &state);
                                            std::log("[LAUNCHER] Overview / Recent Apps switcher opened via recents button.").ok();
                                        }
                                        NavTarget::Home => {
                                            state.current_view = ViewMode::HomeScreen;
                                            // WHY the bar's own band rather than the surface:
                                            // this arm is only reachable with the home grid
                                            // already up -- a child app is answered by the
                                            // dismiss above, every other view is answered by
                                            // the match it sits in, and the deck, the dock and
                                            // the card all `break` before reaching here -- so
                                            // the tap moves the 60 rows of the bar and nothing
                                            // else. `nav::band()` is the rectangle the home
                                            // painter fills AND the rectangle `nav::target_at`
                                            // just answered, so the band presented here cannot
                                            // disagree with either.
                                            present_dirty(surface, &state, Dirty::NavBar);
                                            std::log("[LAUNCHER] Home surface presented via home button.").ok();
                                        }
                                        // WHY this arm is empty: `Offered::ROOT` is
                                        // Home and Recents and never Back -- the
                                        // compile-time gate at the bottom of
                                        // `launcher::nav` says so -- so a tap on the
                                        // bar's left third is not a control on this
                                        // surface and falls through to the rules
                                        // below. The log line that used to sit here
                                        // reported "nothing to dismiss" for a chevron
                                        // the root surface no longer inks: painting a
                                        // control and answering it with words only is
                                        // the defect this change exists to remove, seen
                                        // from the other side.
                                        NavTarget::Back => {}
                                    }
                                    let mut drain = std::InputEvent {
                                        kind: 0,
                                        x: 0,
                                        y: 0,
                                        dx: 0,
                                        dy: 0,
                                        scale_milli: 1000,
                                    };
                                    while std::input_event_poll(&mut drain).is_ok() {}
                                    break;
                                }


                            }
                        }
                    }
                }
            if pending_search_rank {
                rank_search_results(&mut state);
            }
            if pending_dirty != Dirty::None {
                present_dirty(surface, &state, pending_dirty);
            }

            // WHY this is polled and not delivered: the kernel's account layer
            // records a lock from the side button, from Settings and from its
            // own timeout, and none of those paths can wake the shell -- the
            // shell only learned the lock state when an application it had
            // launched exited. So a person pressing the lock key got
            // `[LOCK] locked` in the kernel and went on looking at their home
            // grid.
            //
            // WHY it runs on every wake and not inside the timer branch below:
            // measured on the device, an idle shell at the home grid receives no
            // `EVENT_TIMER_TICK` at all -- 22 s of idling produced no launcher
            // wake-up carrying the tick bit -- so a read placed there only ever
            // runs while an animation is armed, which is precisely when a person
            // is not pressing the lock key. The wake itself is the poll's own
            // timeout, and the read is a plain syscall with no port I/O behind
            // it, so asking it once per wake costs the input path nothing it was
            // not already paying.
            let lock_now = std::user_get_lock_state(1000).unwrap_or(state.lock_state);
            if lock_now != state.lock_state {
                state.lock_state = lock_now;
                if lock_now != std::UserLockState::Unlocked
                    && !matches!(
                        state.current_view,
                        ViewMode::LockScreen | ViewMode::PinEntry | ViewMode::PowerMenu
                    )
                {
                    state.current_view = ViewMode::LockScreen;
                    state.pin_pad_visible = false;
                    state.pin_len = 0;
                    state.auth_error = false;
                    render_view(surface, &state);
                    std::log("[LAUNCHER] Lock observed; presenting the lock screen.").ok();
                }
            }

            // WHY this retires the HUD on every wake: the budget is a wall-clock
            // deadline, so it has to be compared against the clock somewhere the
            // shell is certain to come back. It lived inside the timer branch
            // below, and an idle shell at the home grid never enters it -- the
            // same measurement that moved the lock read -- so the surface stayed
            // visible long after its 180 ms budget had passed and only left when
            // an animation happened to arm a tick. The poll's own 25 ms timeout is
            // the wake this runs on, which puts the hide within 25 ms of the
            // deadline instead of whenever a tick felt like arriving.
            if state.volume_hud_until != 0 && current_ticks() >= state.volume_hud_until {
                state.volume_hud_until = 0;
                if let Some(id) = volume_surface {
                    let _ = std::window_set_geometry(id, 100, 220, 100, false);
                    // WHY this beat is allowed to present without writing: hiding
                    // the HUD changes the composited panel through the window
                    // manager, not through the shell's surface, so there is no
                    // write for the gate to count. It is the one exception in the
                    // rule, named here instead of a hole in the gate.
                    surface_recompose_display();
                }
            }

            if (events & std::EVENT_TIMER_TICK) != 0 {
                refresh_ticks += 1;
                if let Ok(power_state) = std::device_power(5) {
                    let powered = power_state != 0;
                    if !state.display_power_state_valid {
                        state.display_was_powered = powered;
                        state.display_power_state_valid = true;
                    } else if powered != state.display_was_powered {
                        state.display_was_powered = powered;
                        if powered {
                            state.current_view = ViewMode::LockScreen;
                            state.pin_pad_visible = false;
                            state.pin_len = 0;
                            state.auth_error = false;
                            render_view(surface, &state);
                            std::log("[LAUNCHER] Display wake observed; presenting real lock screen.").ok();
                        } else {
                            let _ = std::user_lock(1000);
                            state.lock_state = std::UserLockState::Locked;
                            state.current_view = ViewMode::LockScreen;
                            state.pin_pad_visible = false;
                            state.pin_len = 0;
                            std::log("[LAUNCHER] Display sleep observed; locked to lock screen.").ok();
                        }
                    }
                }
                if state.current_view == ViewMode::PowerTransition {
                    let now_opt = current_ticks_opt();
                    let now = now_opt.unwrap_or(state.power_transition_started_ticks);
                    let elapsed = now.saturating_sub(state.power_transition_started_ticks);
                    let next_progress = ((elapsed.min(POWER_TRANSITION_TICKS) * 1000) / POWER_TRANSITION_TICKS) as u16;
                    if elapsed < POWER_TRANSITION_TICKS && pacer.last_power_progress != Some(next_progress) {
                        state.power_transition_progress = next_progress;
                        pacer.last_power_progress = Some(next_progress);
                        render_band(surface, &state, H / 2 - 130, (H / 2 + 220).min(H));
                        surface_flip_display();
                        pacer.on_animation_frame_presented(now_opt);
                    } else if elapsed >= POWER_TRANSITION_TICKS {
                        state.power_transition_progress = 1000;
                        pacer.reset_animation();
                        // Kernel power ABI: action 0 restarts (POWER.reset) and
                        // action 1 shuts down (POWER.shutdown); every other
                        // action passes through unchanged. The cards only record
                        // the requested action, so dispatch stays in one place.
                        let action = state.power_transition_action as u32;
                        let dispatched = match action {
                            0 => std::device_power(0),
                            1 => std::device_power(1),
                            _ => std::device_power(action),
                        };
                        match dispatched {
                            Ok(_) => {}
                            Err(_) => {
                                std::log("[LAUNCHER] Power transition was rejected by the guest power controller.").ok();
                                state.current_view = ViewMode::PowerMenu;
                                render_view(surface, &state);
                            }
                        }
                    } else {
                        pacer.on_animation_frame_presented(now_opt);
                    }
                    continue;
                }
                if state.current_view == ViewMode::BootScreen {
                    let now_opt = current_ticks_opt();
                    let elapsed = now_opt.unwrap_or(state.boot_started_ticks).saturating_sub(state.boot_started_ticks);
                    let boot_ticks = screens::boot::BOOT_TICKS;
                    let next_progress = ((elapsed.min(boot_ticks) * 1000) / boot_ticks) as u16;
                    let first_frame = state.boot_frame == 0;
                    if elapsed >= boot_ticks && !first_frame {
                        // Skip rendering a throwaway boot band when boot is already complete.
                        pacer.reset_animation();
                        state.current_view = ViewMode::LockScreen;
                        state.boot_progress = 1000;
                        render_view(surface, &state);
                        std::log("[LAUNCHER] Boot presentation complete; lock screen is now guest-owned.").ok();
                        continue;
                    }
                    // WHY the first boot frame paints the whole surface: the
                    // aura and the void are full-screen, and a band-only first
                    // frame left everything above the emblem at whatever the
                    // lock screen or boot splash had put there. After that
                    // frame the band is correct: every animated element lives
                    // inside rows BAND_TOP..BAND_TOP+BAND_ROWS, and the present
                    // path skips unchanged rows, so a per-tick band repaint
                    // costs a fraction of a full-surface repaint under TCG.
                    state.boot_frame = state.boot_frame.wrapping_add(1);
                    if next_progress != state.boot_progress {
                        state.boot_progress = next_progress;
                    }
                    if first_frame {
                        render_view(surface, &state);
                    } else {
                        render_band(
                            surface,
                            &state,
                            screens::boot::BAND_TOP,
                            (screens::boot::BAND_TOP + screens::boot::BAND_ROWS).min(H),
                        );
                        surface_flip_display();
                    }
                    pacer.on_animation_frame_presented(now_opt);
                    if elapsed >= boot_ticks {
                        pacer.reset_animation();
                        state.current_view = ViewMode::LockScreen;
                        state.boot_progress = 1000;
                        render_view(surface, &state);
                        std::log("[LAUNCHER] Boot presentation complete; lock screen is now guest-owned.").ok();
                    }
                    continue;
                }
                pacer.reset_animation();

                let tick_now = current_ticks_opt();
                let fast_due = FramePacer::interval_elapsed(
                    &mut pacer.last_fast_refresh_tick,
                    tick_now,
                    FAST_REFRESH_INTERVAL_TICKS,
                    refresh_ticks % 10 == 0,
                );
                let capture_due = FramePacer::interval_elapsed(
                    &mut pacer.last_capture_tick,
                    tick_now,
                    FOREGROUND_CAPTURE_INTERVAL_TICKS,
                    refresh_ticks % 50 == 0,
                );
                let recents_due = FramePacer::interval_elapsed(
                    &mut pacer.last_recents_tick,
                    tick_now,
                    RECENTS_REFRESH_INTERVAL_TICKS,
                    refresh_ticks % 100 == 0,
                );

                let old_clock = state.clock_time;
                refresh_clock(&mut state);
                if old_clock != state.clock_time || fast_due {
                    refresh_schedule(&mut state);
                }
                if state.current_view == ViewMode::Notifications
                    || (fast_due && matches!(state.current_view, ViewMode::HomeScreen | ViewMode::LiveWidgets))
                {
                    refresh_notifications(&mut state);
                    refresh_open_shade(surface, &mut state);
                }
                // The retrieval answer and the generation answer, when they
                // land, re-rank and re-ink the search.
                //
                // WHY this is on the tick and not only on a keystroke: the
                // services' answers arrive after the person stopped typing, and
                // a shell that only asked on a keystroke would leave the answers
                // on the floor -- the results would keep the lexical ordering,
                // and the Ask card would keep standing blank, for as long as the
                // field was open.
                //
                // WHY the tick also asks: the requests wait for the typing to
                // settle, and a person who stops typing does not press a key.
                // The shell asks on the beat after the quiet period, not on the
                // keystroke that ended the question.
                if state.current_view == ViewMode::Search {
                    let retrieval_landed = update_semantic_retrieval(&mut state);
                    let answer_landed = update_ask_generation(&mut state);
                    if retrieval_landed || answer_landed {
                        rank_search_results(&mut state);
                        present_dirty(surface, &state, Dirty::SearchQuery);
                    }
                }
                if fast_due {
                    if let Ok(volume) = std::audio_query_volume() {
                        let volume_now = volume.min(100) as u8;
                        if !state.volume_state_valid {
                            state.last_volume_percent = volume_now;
                            state.volume_state_valid = true;
                        } else if volume_now != state.last_volume_percent {
                            state.last_volume_percent = volume_now;
                            state.volume_hud_until = current_ticks().saturating_add(VOLUME_HUD_TICKS);
                            if let Some(id) = volume_surface {
                                render_volume_hud_cached(id, volume_now, &mut pacer.last_hud_volume);
                                let _ = std::window_set_geometry(id, 100, 220, 100, true);
                                surface_flip_display();
                            }
                        }
                    }
                    let previous_count = state.app_count;
                    refresh_package_catalog(&mut state);
                    refresh_runtime_recents(&mut state);
                    if previous_count != state.app_count {
                        let _ = std::log("[LAUNCHER] Package catalogue count updated dynamically.");
                        match state.current_view {
                            ViewMode::HomeScreen | ViewMode::AppDrawer => {
                                render_view(surface, &state);
                            }
                            _ => {}
                        }
                    }
                }
                // The task switcher's previews are live, not a photograph.
                //
                // WHY this is on a timer and not only on entry: a preview is a
                // picture of the app's last frame, and an app that is running
                // keeps changing what it is showing. A preview captured once
                // and never refreshed is a photograph, and the switcher is
                // where somebody looks to see what their apps are doing.
                if state.current_view == ViewMode::ActivitySpace && recents_due {
                    refresh_recents_cards(&mut state);
                    screens::activity::refresh_previews(&mut state);
                    present_dirty(surface, &state, Dirty::ActivityCards);
                }
                // The foreground app's picture.
                //
                // WHY the shell reads a running app's surface while the app is
                // running: an app in this platform exits when the person
                // leaves it, so the only way the switcher can hold a picture
                // of an app at all is to take it while that app is still
                // drawing. The picture is the app's own pixels, read through
                // the platform's capture capability.
                if capture_due {
                    capture_foreground(&mut state);
                }
                // The dashboard's numbers are readings, so the screen that shows
                // them re-reads them while it is up.
                //
                // WHY it is not read once at entry: capacity changes when a disk
                // is attached or a task dies, and a card that keeps whatever the
                // entry happened to see is a photograph of the device rather than
                // a report from it.
                if state.current_view == ViewMode::LiveWidgets
                    && fast_due
                    && refresh_system_readings(&mut state)
                {
                    present_dirty(surface, &state, Dirty::WidgetsReadings);
                }
                if matches!(
                    state.current_view,
                    ViewMode::HomeScreen
                        | ViewMode::LiveWidgets
                        | ViewMode::AppDrawer
                        | ViewMode::Search
                ) && state.clock_time != old_clock
                {
                    // WHY the drawer and the search view joined this list: both paint
                    // the live clock in the status bar, and until now a keystroke on
                    // either one re-rasterised the whole surface, which happened to
                    // carry the minute along. Their interactions present only the rows
                    // a key moved, so the bar needs the same once-a-minute visit the
                    // home grid already gets -- otherwise the clock on those two
                    // screens freezes for as long as a person is typing.
                    render_band(surface, &state, 0, 48);
                    surface_flip_display();
                } else if state.current_view == ViewMode::LockScreen && state.clock_time != old_clock {
                    render_band(surface, &state, 0, 360);
                    surface_flip_display();
                }
            }
        }
    }
}

/// Answers a completed tap on the bottom navigation bar for a surface that opened
/// over the home grid: the app drawer, the search screen and the task switcher.
///
/// WHY one body for three screens: all three ink the bar with
/// `launcher::nav::mark_ink` and `nav::Offered::PANEL`, so the three controls the
/// person sees are exactly the three this answers, and what each of them means on a
/// panel is the same thing everywhere -- Back and Home both reveal the root grid
/// underneath, Recents opens the switcher. Three hand-written copies of that match
/// are three chances for a mark to be painted on one screen and dead on the next,
/// which is the bug this routine was written to close.
///
/// WHY the Home log line is an argument: the runtime suites wait for the exact words
/// each surface has always printed when a tap leaves it ("Returned to Home from App
/// Drawer", "Returned to home grid from search via home tap"), so sharing the body
/// must not rewrite what a screen reports.
///
/// WHY the band's rows are left to the caller's own fall-through: `nav::target_at`
/// covers all 720 columns of the bar, so a tap here always lands on a control; a tap
/// above or below the band answers `false` and the screen carries on with its own
/// rules. `Dirty::NavBar` paints these 60 rows when a tap stays on the bar, and a
/// tap that leaves the view repaints them as part of the surface it moves to.
///
/// Returns `true` when the tap moved the person somewhere, which is how the calling
/// arm knows to drain and break.
fn nav_panel_tap(
    surface: u32,
    state: &mut LauncherState,
    x: usize,
    y: usize,
    home_log: &'static str,
) -> bool {
    let Some(target) = nav::offered_target_at(x, y, nav::Offered::PANEL) else {
        return false;
    };
    match target {
        // Back reveals what this panel opened over. It is inked here, and only here,
        // because a panel has something under it; the root grid answers neither this
        // third nor this word.
        NavTarget::Back => {
            state.current_view = ViewMode::HomeScreen;
            render_view(surface, state);
            std::log("[LAUNCHER] Back revealed the home grid under the panel surface.").ok();
        }
        NavTarget::Home => {
            state.current_view = ViewMode::HomeScreen;
            render_view(surface, state);
            std::log(home_log).ok();
        }
        NavTarget::Recents => {
            refresh_runtime_recents(state);
            suspend_background_apps(state);
            screens::activity::refresh_previews(state);
            state.active_child = None;
            state.current_view = ViewMode::ActivitySpace;
            let mut win_buf = [0u8; 1024];
            let _ = std::window_list(&mut win_buf);
            render_view(surface, state);
            std::log("[LAUNCHER] Overview / Recent Apps switcher opened via recents button.").ok();
        }
    }
    true
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let mut line = LineBuf::<256>::new();
    let _ = core::fmt::write(&mut line, format_args!("[LAUNCHER PANIC] {}", info));
    std::log(line.as_str()).ok();
    loop {
        std::yield_now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_widen_preserves_identity_and_ignores_none() {
        assert_eq!(Dirty::None.widen(Dirty::NavBar), Dirty::NavBar);
        assert_eq!(Dirty::NavBar.widen(Dirty::None), Dirty::NavBar);
        assert_eq!(Dirty::HomeCard.widen(Dirty::HomeCard), Dirty::HomeCard);
        assert_eq!(Dirty::HomeCard.widen(Dirty::All), Dirty::All);
        assert_eq!(Dirty::All.widen(Dirty::HomeCard), Dirty::All);

        let nav = Dirty::NavBar.rows().unwrap();
        let card = Dirty::HomeCard.rows().unwrap();
        assert_eq!(
            Dirty::HomeCard.widen(Dirty::NavBar),
            Dirty::Band(card.0.min(nav.0), card.1.max(nav.1))
        );
    }

    #[test]
    fn row_damage_cache_tracks_full_frame_and_detects_single_pixel_change() {
        let mut cache = RowDamageCache::new();
        let mut row = [0xFF11_2233u32; W];
        let h0 = hash_row(&row);

        // Before a full frame has been latched, rows are never skipped.
        assert!(!cache.is_row_clean(10, h0));
        for y in 0..H {
            cache.mark_rows_written(y, &[h0]);
        }
        cache.note_full_frame_if_complete();
        assert!(cache.is_row_clean(10, h0));

        row[W / 2] ^= 1;
        let h1 = hash_row(&row);
        assert_ne!(h0, h1);
        assert!(!cache.is_row_clean(10, h1));

        cache.invalidate_all();
        assert!(!cache.is_row_clean(10, h0));
    }

    #[test]
    fn frame_pacer_targets_16ms_in_animations_and_100ms_when_idle() {
        let mut pacer = FramePacer::new();

        // Idle home screen backs off to IDLE_POLL_TICKS (100 ms).
        assert_eq!(
            pacer.next_poll_timeout_ticks(ViewMode::HomeScreen, false, 0, false, Some(1_000)),
            IDLE_POLL_TICKS
        );

        // Active child / search / volume HUD tighten timeout to <= 50 ms.
        assert_eq!(
            pacer.next_poll_timeout_ticks(ViewMode::HomeScreen, true, 0, false, Some(1_000)),
            INTERACTIVE_POLL_TICKS
        );
        assert_eq!(
            pacer.next_poll_timeout_ticks(ViewMode::HomeScreen, false, 1_012, false, Some(1_000)),
            12
        );
        assert_eq!(
            pacer.next_poll_timeout_ticks(ViewMode::Search, false, 0, true, Some(1_000)),
            INTERACTIVE_POLL_TICKS
        );

        // Boot/Power animations target 16 ms (~60 FPS) deadline pacing.
        assert_eq!(
            pacer.next_poll_timeout_ticks(ViewMode::BootScreen, false, 0, false, Some(1_000)),
            ANIM_FRAME_TICKS as u32
        );
        pacer.on_animation_frame_presented(Some(1_000));
        assert_eq!(
            pacer.next_poll_timeout_ticks(ViewMode::BootScreen, false, 0, false, Some(1_005)),
            11
        );
        // Never returns 0 so EVENT_TIMER_TICK remains armed even under TCG lag.
        assert_eq!(
            pacer.next_poll_timeout_ticks(ViewMode::PowerTransition, false, 0, false, Some(1_025)),
            1
        );
    }
}