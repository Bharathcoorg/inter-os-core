// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The InterOS Agent Store: a native portrait phone app (first slice).
//!
//! WHAT THIS FILE IS: the shell and only the shell. It opens the
//! surface, runs the input/event loop, hands each wake to the
//! presentation layer in `agent_store`, and flips what that layer
//! painted. Every decision -- which destination is showing, what the
//! registry said, which rows fit, what an unavailable destination
//! honestly says -- lives in `lib.rs`, where a host test can reach it.
//! The shape mirrors `apps/agent_manager`: a `#![no_std]`/`#![no_main]`
//! binary over a testable library, per-pixel work kept in chunks the
//! surface service accepts.
//!
//! WHAT THIS SLICE DOES NOT DO: it does not create packages and it
//! keeps no history. Discover lists the signed packages the owner's
//! host staged into the kernel's package namespace, verifies them, and
//! lets the person decide per package; the install itself is the
//! platform's own transaction (the kernel re-verifies the bytes and
//! activates them through the registry, rolling back on any failure).
//! Create and Activity have no on-device backend and say so on screen
//! (see `agent_store::unavailable_sentence`).

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use interos_std as std;

use agent_store::{Destination, StoreApp};

/// The reference viewport width, from the platform's design system.
const W: usize = interos_std::design::viewport::LOGICAL_WIDTH;
/// The reference viewport height, from the platform's design system.
const H: usize = interos_std::design::viewport::LOGICAL_HEIGHT;
/// How many pixels one surface write carries.
const CHUNK: usize = 4096;

/// The home indicator's answering box, from the platform's design system.
///
/// WHY the platform's box and not one of this app's own: the house geometry
/// (`sdk/rust/interos-std/src/design`, `home_band`) owns the bottom edge that
/// answers "go home", and every app that leaves on a tap -- Agent Manager,
/// the video player, the gallery -- answers that one box. This app's
/// navigation bar reaches the same rows, so the box is answered ahead of the
/// bar's slots: the mark a person presses is the mark that answers.
const HOME_HIT: interos_std::design::primitives::Rect =
    interos_std::design::home_band::HIT;

/// The frame the presentation layer paints into, one whole screen.
///
/// WHY a static and not a stack array: a 720x1440 ARGB frame is four
/// mebibytes, which no app stack here holds. The full-frame static is
/// not a new invention -- `apps/video_player` keeps its decoded frame
/// in the same shape (`CANVAS_PIXELS`, `AVI_RGBA_BUF`). The buffer is
/// written by `agent_store::StoreApp::render` through the design
/// system's `Surface`, then handed to the display service in chunks.
static mut FRAME_PIXELS: [u32; W * H] = [0; W * H];

/// Paints one frame from the app state and writes it to the surface.
///
/// The presentation layer paints into `FRAME_PIXELS` behind a
/// `design::draw_target::Surface`; the writes then go out in `CHUNK`
/// spans, the largest span the surface path is built around. Nothing
/// is allocated: the frame is a static the caller already owns.
fn repaint(surface: u32, app: &StoreApp) {
    let pixels = unsafe { &mut *core::ptr::addr_of_mut!(FRAME_PIXELS) };
    {
        let Ok(mut draw) = std::design::draw_target::Surface::new(pixels, W, H) else {
            return;
        };
        app.render(&mut draw);
    }
    let mut offset = 0usize;
    while offset < W * H {
        let count = (W * H - offset).min(CHUNK);
        let _ = std::surface_write(surface, offset, &pixels[offset..offset + count]);
        offset += count;
    }
}

/// Appends `src` to `dst` at `*len`, truncating at the buffer's edge,
/// and returns nothing: the caller owns the count. The boot log line is
/// fixed-buffer by design -- the startup path allocates nothing, so a
/// formatter that needed a heap would break this app's no-allocation
/// guarantee.
fn append(dst: &mut [u8], len: &mut usize, src: &[u8]) {
    let take = src.len().min(dst.len().saturating_sub(*len));
    dst[*len..*len + take].copy_from_slice(&src[..take]);
    *len += take;
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    std::log("[AGENT_STORE (Ring 3)] Agent Store online.").ok();

    let mut app = StoreApp::new();
    // The queries this app makes at boot, taken before the first frame
    // so neither destination paints a list it has not asked for: the
    // registry, for the Library, and the staged namespace, for
    // Discover. A refusal is kept as a refusal and shown as such.
    let listed = app.refresh_packages();
    if listed {
        std::log("[AGENT_STORE] Package registry listed.").ok();
    } else {
        std::log("[AGENT_STORE] Package registry unavailable; Library will say so.").ok();
    }
    app.refresh_discover_listing();
    // The model record, read at boot so the AI panel paints its rows
    // without a second wait when the person taps its chip. A refusal is
    // kept as a refusal and the panel says so; it never shows an empty
    // list in its place.
    if app.refresh_models() {
        let mut scratch = [0u8; 96];
        let mut n = 0usize;
        append(&mut scratch, &mut n, b"[AGENT_STORE] Model record listed: ");
        n += agent_store::format_u32(app.models().len() as u32, &mut scratch[n..]);
        append(&mut scratch, &mut n, b" rows");
        if app.model_dropped() > 0 {
            append(&mut scratch, &mut n, b", ");
            n += agent_store::format_u32(app.model_dropped() as u32, &mut scratch[n..]);
            append(&mut scratch, &mut n, b" dropped");
        }
        append(&mut scratch, &mut n, b".");
        std::log(core::str::from_utf8(&scratch[..n]).unwrap_or("")).ok();
    } else {
        std::log("[AGENT_STORE] Model registry record unavailable; AI panel will say so.")
            .ok();
    }

    let surface = match std::surface_create(W as u32, H as u32, 200) {
        Ok(surface) => surface,
        Err(_) => {
            // WHY it refuses rather than running headless: a store
            // with no surface has nobody to show a list to, and a
            // silent exit would look like a clean start.
            std::log("[AGENT_STORE] Display surface unavailable; refusing headless execution.")
                .ok();
            std::exit_with_code(1);
        }
    };

    repaint(surface, &app);
    let _ = std::surface_flip();
    std::log("[AGENT_STORE] Frame presented to scanout.").ok();

    loop {
        let _ = std::event_poll(std::EVENT_TOUCH_INPUT | std::EVENT_IPC_MSG, 100);

        let mut input = std::InputEvent {
            kind: 0,
            x: 0,
            y: 0,
            dx: 0,
            dy: 0,
            scale_milli: 1000,
        };
        let mut dirty = false;
        while std::input_event_poll(&mut input).is_ok() {
            if input.key_event().is_some() {
                // WHY keys are passed over: this slice has no text
                // field and no keyboard surface, so a key press is
                // the platform's, not this app's to swallow.
                continue;
            }
            if input.kind == 4 || input.kind == 6 || input.kind == 7 || input.kind == 8
                || input.kind == 10
            {
                // The same gesture kinds Agent Manager answers: a
                // drag that lands on a scrollable body scrolls it --
                // the Library lists its packages, Discover its staged
                // rows -- and anything else in this family is the
                // platform's navigation gesture, and the app leaves.
                // The presentation layer answers the drag only when its
                // own body holds the finger and no confirmation card
                // is open, so the bar's slots and the card's controls
                // are never scrolled away from under a press.
                if (input.kind == 4 || input.kind == 10)
                    && app.handle_body_drag(input.x, input.y, input.dy)
                {
                    dirty = true;
                    continue;
                }
                std::log("[AGENT_STORE] Navigation gesture recognized. Returning to the launcher.")
                    .ok();
                let _ = std::surface_destroy(surface);
                std::exit_with_code(0);
            }
            if std::input_event_is_tap(input.kind) {
                // WHY the home box is answered ahead of the bar: the
                // platform's mark stands in this box on every screen
                // (`home_band`), and the app that owns the bottom rows
                // still answers the mark -- Agent Manager answers it
                // ahead of its own bands, and so does this app ahead of
                // its navigation slots. The bar keeps every column the
                // box does not take.
                if HOME_HIT.contains(input.x as usize, input.y as usize) {
                    std::log("[AGENT_STORE] Home indicator tapped. Returning to the launcher.")
                        .ok();
                    let _ = std::surface_destroy(surface);
                    std::exit_with_code(0);
                }
                let destination_before = app.destination();
                if app.handle_tap(input.x, input.y) {
                    // WHY a line only when the destination moved and
                    // not one per tap: `std::log` takes a `&str` and the
                    // shell allocates nothing, so the four names are
                    // four fixed strings the presentation layer already
                    // owns as `title`. A tap that opened a
                    // confirmation card or answered one moved no tab,
                    // and logging "tab switched" over it would report a
                    // move the person did not make. The line is the
                    // acceptance matrix's touch marker for this app.
                    if app.destination() != destination_before {
                        match app.destination() {
                            Destination::Discover => {
                                std::log("[AGENT_STORE] Tab switched to Discover.").ok();
                            }
                            Destination::Library => {
                                std::log("[AGENT_STORE] Tab switched to Library.").ok();
                            }
                            Destination::Create => {
                                std::log("[AGENT_STORE] Tab switched to Create.").ok();
                            }
                            Destination::Activity => {
                                std::log("[AGENT_STORE] Tab switched to Activity.").ok();
                            }
                        }
                    }
                    // Emit the action's console line (if any) so a QEMU run
                    // can assert the platform's answer, e.g. the uninstall
                    // outcome. `take_log` clears it so it is not reprinted.
                    if let Some(line) = app.take_log() {
                        if let Ok(text) = core::str::from_utf8(line) {
                            std::log(text).ok();
                        }
                    }
                    dirty = true;
                }
            }
        }

        if dirty {
            repaint(surface, &app);
            let _ = std::surface_flip();
            std::log("[AGENT_STORE] Frame presented to scanout.").ok();
        }
        std::yield_now();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let mut msg = [0u8; 128];
    let mut n = 0;
    for &b in b"[PANIC] Agent Store: " {
        msg[n] = b;
        n += 1;
    }
    if let Some(loc) = info.location() {
        let f = loc.file().as_bytes();
        let flen = f.len().min(40);
        if n + flen + 1 < msg.len() {
            msg[n..n + flen].copy_from_slice(&f[..flen]);
            n += flen;
            msg[n] = b':';
            n += 1;
            n += agent_store::format_u32(loc.line(), &mut msg[n..]);
        }
    }
    if let Ok(s) = core::str::from_utf8(&msg[..n]) {
        std::log(s).ok();
    } else {
        std::log("[PANIC] Agent Store app error!").ok();
    }
    std::exit_with_code(1);
}
