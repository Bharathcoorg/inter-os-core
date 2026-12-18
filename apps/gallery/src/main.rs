// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! InterOS Native Gallery App (light Photos surface)
//!
//! Native Ring-3 graphical application executing in User Mode:
//! - DRM/KMS Client Surface allocation (z=200) and double-buffered scanout presentation
//! - Every cell renders a REAL image: the device's own wallpaper catalogue,
//!   `interos_std::design::walls::SCENES`, rasterised per pixel through the same
//!   `walls::scene_pixel` the compositor draws the lock and home surfaces with.
//!   The scene tables are traced silhouette and ramp data generated from the
//!   reference artwork (`tools/gen_walls.py`), so the gallery shows the device's
//!   real artwork rather than anything invented here
//! - The photo ledger stays a real ledger and stays empty: `PHOTOS` is only ever
//!   filled from image files found in the guest filesystem, and this build
//!   MEASURES that at boot (`scan_media`) instead of assuming it. The empty
//!   state quotes the measured counts and names the paths it could not read
//! - Full-screen photo inspection view (light themed) driven by a media record,
//!   reaching its previously unreachable state over the wallpaper catalogue
//! - Segmented filter chips (All / Wallpapers / Photos / Videos), each counting a
//!   real set, and a tab bar whose four destinations each hold their own
//! - Every drawn affordance and its hit region come from the same `Rect`, so a
//!   tap is accepted exactly where something is painted
//! - Every string is measured with `interos_std::design::font::measure` /
//!   `ellipsize` at the coordinates it is drawn at, so text never clips or overlaps
//! - Banded rendering (`render_gallery_band`): only the rows an input actually
//!   dirtied are re-rasterised, instead of all 1,036,800 pixels on every event
//! - Asynchronous event reactor loop, graceful lifecycle supervision and clean
//!   return to the Launcher

#![no_std]
#![no_main]
#![allow(dead_code)]

use interos_std::design::outline_text;
use interos_std::design::scroll::ScrollState;

use core::panic::PanicInfo;
use interos_std as std;
use gallery::theme::THEME;
use interos_std::design::accessibility::{DynamicType, UserTextScale};
use std::design::font;
use std::design::primitives::{draw_pill, draw_rounded_rect, Rect};
use std::design::radius;
use std::design::spacing;
use std::design::touch;
use std::design::walls;

pub use gallery::{
    clamp_pan_value, clamp_viewer_zoom, container_label, decode_bmp, decode_image, decode_ppm,
    decode_qoi,
    extract_video_thumbnail,
    decode_raw, deletable_storage_index, delete_storage_item_at, document_meta_line,
    double_tap_zoom, encode_ppm,
    filter_counts, filter_from_setting, fit_size, grid_row_count, has_image_suffix, META_LINE_MAX,
    has_video_suffix, is_media_file, measure_image_header, media_at_with_storage,
    step_viewer_zoom, viewer_display_size, viewer_index_after_removal, viewer_pan_limit,
    viewer_source_pixel, viewer_step_index, write_filter_label, write_zoom_label, Filter,
    FilterCounts, GalleryTab,
    GridPlan, GridRow, Media, MetaSubject, StorageMediaItem, Thumbnail, TimelineGroup, VideoCodec,
    VideoPlayerState, GRID_CELL, GRID_COLUMNS, MAX_STORAGE_ITEMS, SECTION_ROW_H, THUMB_H, THUMB_W,
    VIEWER_MAX_ITEMS,
};

const W: usize = 720;
const H: usize = 1440;
const CHUNK: usize = 4096;

// -----------------------------------------------------------------------------
// Visual Design Tokens
//
// WHY there is no palette here any more: the app used to reach into the
// platform's *palette* module for its colours, which named values rather than
// roles, and carried a second accent of its own on top. Every colour now
// resolves through the platform's theme, so a third-party app that asks the
// SDK for the same roles draws the same gallery. See `gallery::theme` for
// the mapping from the old names to the platform's roles.
//
// WHY the app's two old accents are now one: the gallery's "neon cyan" and
// its "accent sky" were both the app's accent, and the platform has one
// accent role. The second constant is gone rather than kept as a second
// spelling of the same role.
// -----------------------------------------------------------------------------

/// Capability slot that holds `FileSystemRead` for the `app_gallery` task.
///
/// WHY a named constant and not a bare number: `spawn_app_gallery`
/// (`kernel/src/task/user.rs`) inserts its capabilities in a fixed order -
/// SerialOutput, IpcSend, TimerTickRead, HardwarePortIo, FileSystemRead,
/// FileSystemWrite, FrameBufferDirect, EventPoll - and `CapabilityTable::insert`
/// always takes the first free slot, so the filesystem read capability is index
/// 4. Passing slot 3 instead verifies `HardwarePortIo`, which every
/// filesystem-read syscall refuses before it looks at the path. The same slot
/// serves `fs_list` and `settings_get`, because the settings gate
/// (`sys_settings_get`) accepts `FileSystemRead` with READ rights exactly as
/// `fs_list` does.
/// Decoded thumbnails for the stored media items, one per slot.
///
/// WHY a cache and not a decode per frame: decoding a stored image is a
/// file read, and the grid renders per pixel. The thumbnail is decoded once
/// when the storage is scanned.
static mut STORAGE_THUMBS: [Thumbnail; MAX_STORAGE_ITEMS] = [Thumbnail::EMPTY; MAX_STORAGE_ITEMS];

/// Scratch buffer for reading a stored image file.
static mut FILE_SCRATCH: [u8; FILE_SCRATCH_LEN] = [0; FILE_SCRATCH_LEN];

/// Scratch buffer for the full RGBA decode of a stored image.
static mut DECODE_SCRATCH: [u8; DECODE_SCRATCH_LEN] = [0; DECODE_SCRATCH_LEN];
const VIDEO_FRAME_BUF_LEN: usize = 96 * 96 * 4;
static mut VIDEO_FRAME_BUF: [u8; VIDEO_FRAME_BUF_LEN] = [0; VIDEO_FRAME_BUF_LEN];

/// Scratch space used by GIF disposal method 3 (restore to previous).
///
/// WHY a second screen-sized buffer: restoring a frame rectangle needs the
/// pixels that were there before it, and the animation state lives across
/// timer ticks. It is zero-initialised BSS, so it costs no image bytes.
static mut GIF_RESTORE_SCRATCH: [u8; DECODE_SCRATCH_LEN] = [0; DECODE_SCRATCH_LEN];

/// Length of the file read scratch buffer.
///
/// WHY 64 KiB: the platform's `FsRead` accepts at most 64 KiB in one call, and
/// a document larger than that is one this device cannot hold whole anyway.
/// The header at the front still measures, so an oversized document is still
/// listed with its real dimensions.
const FILE_SCRATCH_LEN: usize = 64 * 1024;

/// Length of the RGBA decode scratch buffer.
///
/// WHY one screen at native resolution: 720 x 1440 x 4 bytes is the largest
/// picture this device can show without scaling it down, and it is the buffer
/// the grid thumbnail and the full-screen viewer share. An image whose pixels
/// do not fit is refused by the decoder rather than drawn truncated.
const DECODE_SCRATCH_LEN: usize = 720 * 1440 * 4;

/// The millisecond deadline for the next GIF frame.
///
/// WHY the fallback: the format stores the delay in hundredths of a second,
/// and zero means the document did not state one. Use the 100 ms that viewers
/// conventionally apply rather than inventing a per-frame value.
fn gif_frame_deadline(delay_cs: u16) -> u64 {
    let delay_ms = if delay_cs == 0 { 100 } else { delay_cs as u64 * 10 };
    std::get_ticks().unwrap_or(0).saturating_add(delay_ms)
}

/// Decodes a stored image file into a thumbnail.
///
/// Returns `None` when the file cannot be read, or is not an image the
/// gallery can decode. The caller then draws a labelled placeholder rather
/// than a stand-in for the picture.
fn decode_thumbnail(path: &[u8], name: &[u8]) -> Option<Thumbnail> {
    let path_str = core::str::from_utf8(path).ok()?;

    let read_bytes = {
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(FILE_SCRATCH) };
        let fd = std::fs_open(path_str, std::FS_READ).ok()?;
        let n = std::fs_read(fd, buf).ok()?;
        let _ = std::fs_close(fd);
        n
    };
    if read_bytes == 0 {
        return None;
    }

    let decoded = {
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(DECODE_SCRATCH) };
        let data = unsafe { &*core::ptr::addr_of!(FILE_SCRATCH) };
        decode_image(&data[..read_bytes.min(FILE_SCRATCH_LEN)], name, buf).ok()?
    };
    let (w, h, _len) = decoded;

    let thumb = {
        let buf = unsafe { &*core::ptr::addr_of!(DECODE_SCRATCH) };
        Thumbnail::from_rgba(buf, w, h)?
    };
    Some(thumb)
}

/// Decodes the first frame of a decodable video file (MJPEG, PPM) into a thumbnail.
/// Returns `None` for unsupported codecs (H.264, MP4, WebM, etc.), fulfilling the
/// Platform Truth Contract without synthesizing fake picture content.
fn decode_video_thumbnail(path: &[u8], name: &[u8]) -> Option<Thumbnail> {
    let path_str = core::str::from_utf8(path).ok()?;
    let read_bytes = {
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(FILE_SCRATCH) };
        let fd = std::fs_open(path_str, std::FS_READ).ok()?;
        let n = std::fs_read(fd, buf).ok()?;
        let _ = std::fs_close(fd);
        n
    };
    if read_bytes == 0 {
        return None;
    }
    let data = unsafe { &(&*core::ptr::addr_of!(FILE_SCRATCH))[..read_bytes.min(FILE_SCRATCH_LEN)] };
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(VIDEO_FRAME_BUF) };
    if let Some(thumb) = extract_video_thumbnail(data, name, scratch) {
        return Some(thumb);
    }
    let big_scratch = unsafe { &mut *core::ptr::addr_of_mut!(DECODE_SCRATCH) };
    extract_video_thumbnail(data, name, big_scratch)
}

/// The pixel at byte `offset` of the last successful detail decode.
///
/// Returns `None` when the offset falls outside the bytes that decode wrote,
/// so a renderer never reads past the picture it is drawing. The shared buffer
/// is read through a raw pointer rather than a reference because it is a
/// `static mut`: forming a slice would claim an exclusive borrow for the whole
/// buffer while the thumbnail path may later rewrite another part of it.
fn decoded_detail_pixel(offset: usize, len: usize) -> Option<u32> {
    if offset + 3 >= len || offset + 4 > DECODE_SCRATCH_LEN {
        return None;
    }
    let bytes = core::ptr::addr_of!(DECODE_SCRATCH) as *const u8;
    let r = unsafe { *bytes.add(offset) } as u32;
    let g = unsafe { *bytes.add(offset + 1) } as u32;
    let b = unsafe { *bytes.add(offset + 2) } as u32;
    let a = unsafe { *bytes.add(offset + 3) } as u32;
    Some((a << 24) | (r << 16) | (g << 8) | b)
}

// -----------------------------------------------------------------------------
// Layout constants - single source of truth for rendering *and* hit-testing
// -----------------------------------------------------------------------------
/// Screen margin (8pt grid value).
const MARGIN: usize = spacing::GRID_24;
/// Grid gutter between columns/rows. 8px gutters with a 24px margin cannot
/// produce an integer cell on a 720px canvas (720 - 48 - 16 = 656, 656/3 is not
/// integral), so the gutter is the next 8pt-grid value that divides exactly:
/// 3 x 216 + 2 x 12 + 2 x 24 = 648 + 24 + 48 = 720.
const GUTTER: usize = 12;
const CELL: usize = 216;
const COL_X: [usize; 3] = [MARGIN, MARGIN + CELL + GUTTER, MARGIN + 2 * (CELL + GUTTER)];

/// The first row this app's own chrome may paint in.
///
/// WHY not the top of the panel: the status band owns `0..STATUS_BAR_HEIGHT` and
/// answers the pixel function before any header content is reached, so a 48-tall
/// pill authored at y=34 had the crown of its round end painted over by a surface
/// that was never asked about it.
const HEADER_TOP: usize = std::design::viewport::HEADER_TOP;

const HEADER_H: usize = 144;
/// Where the header's two runs start, clear of the back control's box.
///
/// WHY derived from the control and not typed: the column is the control's right
/// edge plus one grid step, and the inspection bar one screen deeper already puts
/// its title there. A literal here is a second answer to "where does the header
/// text begin", and the two drift the moment the control moves.
const HEADER_TEXT_X: usize =
    std::design::back_button::X + std::design::back_button::SIZE + spacing::GRID_16;
/// WHY checked at compile time: the header branch answers every pixel below
/// `HEADER_H`, so a control whose box reached past it would lose its own bottom
/// rows to the row underneath -- the chip is 48 tall and stands at
/// `HEADER_TOP`, one band below the status band, which is what keeps it whole.
const _: () =
    assert!(std::design::back_button::Y + std::design::back_button::SIZE <= HEADER_H);
/// WHY also checked: `gallery_pixel` answers the band before any header code is
/// reached, so a chip whose box crept above it would be painted over by a
/// surface that was never asked about it.
const _: () = assert!(std::design::back_button::Y >= STATUS_BAR_HEIGHT);
/// Where the title's line box starts. WHY centred in the 48 the pills stand in:
/// the box at this rung is shorter than the control, and a title authored at the
/// control's own top reads high against a round button beside it.
const TITLE_Y: usize = HEADER_TOP + (48 - font::line_height(2)) / 2;
/// The screen's one subtitle line, under the title.
///
/// WHY one line and not the two diagnostic lines this used to be: "Built-in
/// catalogue: N" and "On this device: M" were status output, not a gallery's
/// description of itself, and the second line made the header read as a
/// console readout under the page title. `build_subtitle` puts both measured
/// counts in one sentence, so there is still a real number for each kind.
///
/// WHY below the control row's own bottom: the two line boxes together are taller
/// than the 48 the pills stand in, and the chip row that follows is the header's
/// hard stop -- so the pair is stacked from the title's top rather than centred,
/// which is what keeps the subtitle clear of the row under it.
const SUBTITLE_Y: usize = TITLE_Y + font::line_height(2) + 4;
/// WHY checked at compile time: the header branch answers every pixel below
/// `HEADER_H`, so a subtitle whose line box reached past it would lose its
/// descent to the surface under the row -- the same defect that put the controls
/// here under the band, only one row lower.
const _: () = assert!(SUBTITLE_Y + font::line_height(2) <= HEADER_H);

/// The fullscreen overlay's header strip: the codec badge over a fullscreen
/// video, and the photo viewer's close control and zoom readout.
///
/// WHY it starts at the platform's content boundary and not at the top of the
/// panel: the band answers every pixel above `STATUS_BAR_HEIGHT` before the
/// detail painter is reached, so the badge authored at row 28 lost the crown of
/// every glyph it carries -- twelve of its ink rows, from the top -- and the
/// 48-tall control authored at row 24 lost its whole crown and round end to a
/// surface the viewer never asked permission of.
///
/// WHY the strip is exactly one body line box tall: the badge is the only run
/// inside it, and a strip taller than its run is picture the overlay claims
/// for nothing.
const VIEWER_BAR_TOP: usize = HEADER_TOP;
const VIEWER_BAR_BOTTOM: usize = VIEWER_BAR_TOP + font::line_height(2);
/// The viewer's close control and the zoom readout beside it. The painter and
/// the press both test these rectangles, so a move here moves the tap with it.
const VIEWER_CLOSE: Rect =
    Rect::new(MARGIN, VIEWER_BAR_TOP, spacing::GRID_48, spacing::GRID_48);
const VIEWER_ZOOM: Rect = Rect::new(W - 88, VIEWER_BAR_TOP, 64, spacing::GRID_48);
/// WHY checked at compile time: every run and pill in this strip is authored
/// from its top, and a control whose top crept back above `STATUS_BAR_HEIGHT`
/// would be a control whose ink does not exist -- the exact defect these
/// constants replace. The readout's own gate keeps it on the panel.
const _: () = assert!(VIEWER_BAR_TOP >= interos_std::design::viewport::STATUS_BAR_HEIGHT);
const _: () = assert!(VIEWER_CLOSE.y >= interos_std::design::viewport::STATUS_BAR_HEIGHT);
const _: () = assert!(VIEWER_ZOOM.x + VIEWER_ZOOM.w <= W);

/// The filter chip row.
///
/// WHY the row is on top and not under the tab bar: the tab bar and the chip
/// row both sat at the same height, so one was drawn over the other and the
/// chip row was never drawn at all. The row is the media filter - the grid
/// behind it holds a different set depending on which chip is down - and it
/// is now a row of its own, drawn by the platform's pill widget.
const CHIP_Y: usize = 144;
const CHIP_H: usize = 48;
/// The gap between two filter chips.
const CHIP_GAP: usize = gallery::chip_row::GAP;
/// The padding inside a chip, around its label.
const CHIP_PAD: usize = gallery::chip_row::PAD;
/// The narrowest a chip may be.
const CHIP_MIN_W: usize = gallery::chip_row::MIN_W;

// The painter and the lib's filter-chip gate now read the same numbers; these
// ties fail the build if the row's margin or surface ever drifts from the
// geometry `chip_row` publishes, so a gate can no longer pass a row the screen
// does not actually paint.
const _: () = assert!(MARGIN == gallery::chip_row::START_X);
const _: () = assert!(W == gallery::chip_row::SURFACE_W);

/// The labels of the filter chips, in the order the filter enum holds them.
///
/// WHY the filter and not the tabs: a chip is a filter over one grid, and the
/// tabs are destinations. The old chip row carried the tab labels, which
/// made it a second, undrawn copy of the tab bar.
const CHIP_LABELS: [&[u8]; 4] = gallery::chip_row::BARE_LABELS;

const GRID_TOP: usize = 264;
const ROW_STRIDE: usize = CELL + GUTTER;
const ROWS: usize = 5;
/// 264 + 5 x 216 + 4 x 12 = 1392: the grid stops clear of the home strip.
///
/// WHY the grid reaches the bottom of the screen now: the bottom section bar
/// that used to sit here was drawn but never hit-tested, and two of its three
/// entries named destinations this platform has no index for. The tab bar
/// above is the navigation, and the space the dead bar held is the grid's.
const GRID_BOTTOM: usize = GRID_TOP + ROWS * CELL + (ROWS - 1) * GUTTER;

/// Caption strip under a thumbnail's image.
const CAPTION_H: usize = 46;

/// Clearance above and below a caption's line box inside the strip.
///
/// WHY this is checked at compile time rather than trusted: a caption is
/// vertically centred by reserving `font::line_height(1)` in the strip, and that
/// line box is the platform's own ascent plus descent. If the caption rung's
/// metrics ever grew, the ink would be pushed into the card's bottom corner arc
/// with no call site changing. At the current rung the line box is 27px in a
/// 46px strip, so nine rows stand above the run and ten below it -- the ink
/// clears the bottom edge by 10px against an 8px corner,
/// and `storage_cell_pixel`'s run is ellipsized to `CELL - 16` and drawn 8px in,
/// so its right edge stays at least 8px inside the card.
const CAPTION_INSET: usize = (CAPTION_H - font::line_height(1)) / 2;
const _: () = assert!(CAPTION_INSET >= radius::SMALL);

/// The border row a thumbnail badge plate carries on each side of its run.
const BADGE_BORDER: usize = 1;
/// The plate every caption-rung badge shares: the run's line box and the two
/// border rows around it.
///
/// WHY derived from the ladder and not remembered: the plate was a hand-written
/// 24 rows from before the caption rung grew, and that rung's box reserves 27
/// now, so the run's last rows fell on the plate's own bottom border and the
/// badge read as clipped type.
const BADGE_PLATE_H: usize = font::line_height(1) + 2 * BADGE_BORDER;
/// Where a badge's run starts inside its plate, below the top border row.
const BADGE_TEXT_INSET: usize = BADGE_BORDER;
/// WHY checked at compile time: the plate is only legal while its run's box ends
/// a border row above the plate's bottom edge -- raise the caption rung, or move
/// the inset, and this gate fails instead of the badge losing its descenders
/// again with no call site changed.
const _: () = assert!(BADGE_TEXT_INSET + font::line_height(1) + BADGE_BORDER <= BADGE_PLATE_H);

/// The system home gesture strip: a 200x6 indicator drawn inside a 240x44 box.
///
/// The box the home gesture is answered in, and the mark it is answered for.
///
/// Both come from `std::design::home_band` now. They used to be authored here:
/// the strip was 240 columns from row 1396 -- four rows of a platform floor this
/// app had measured for itself, in a place where the platform had already
/// decided -- while the swipe path below answered a *different* box, `y >= 1400`
/// by 241 columns, asymmetric about the pill's centre and eight rows shallower
/// than the tap. One declaration, so a tap and a swipe on the same mark do the
/// same thing.
const HOME_HIT: Rect = std::design::home_band::HIT;
const HOME_PILL: Rect = std::design::home_band::PILL;

// Inspection view geometry.
/// Where the title's line box starts, in the app bar.
///
/// WHY centred in the back control's row rather than dropped at its top, and
/// why that row is the reference: this is the same idiom the home header uses
/// above. The bar used to author the title at `HEADER_TOP` itself, and once
/// `font::line_height` began answering with a run's ascent plus descent the 32
/// rows the title reserves hung below the 48-tall control it is supposed to sit
/// on, so the pair read as a title sliding off the row it belonged to.
const DETAIL_TITLE_Y: usize =
    HEADER_TOP + (std::design::back_button::SIZE - font::line_height(2)) / 2;
/// The file's one meta line, under the title.
///
/// WHY a full line box plus a gap: the two runs are both at rung 2, and the old
/// offset of 28 put this box 4 rows inside the title's, so the title's descenders
/// were overpainted by the meta line's first rows.
const DETAIL_META_Y: usize = DETAIL_TITLE_Y + font::line_height(2) + spacing::GRID_4;
/// Rows of air under the last line box, and the rule the bar draws on its own
/// last row.
const DETAIL_BAR_PAD_BOTTOM: usize = 2;
const DETAIL_BAR_RULE_H: usize = 1;
/// The app bar's own box, derived from the lowest thing standing in it.
///
/// WHY derived rather than typed: this branch answers every pixel below the
/// bottom, so a bar shorter than its content does not clip -- it paints the
/// surplus straight over the preview underneath. The old literal 120 was short
/// of the meta line's box before the type ladder moved, and 18 rows short of it
/// now: the box ends at `DETAIL_META_Y + font::line_height(2)`, which is 138.
const DETAIL_BAR_H: usize =
    DETAIL_META_Y + font::line_height(2) + DETAIL_BAR_PAD_BOTTOM + DETAIL_BAR_RULE_H;
const _: () = assert!(
    DETAIL_TITLE_Y + font::line_height(2) <= DETAIL_META_Y + font::line_height(2)
        && std::design::back_button::Y + std::design::back_button::SIZE
            <= DETAIL_META_Y + font::line_height(2),
    "the meta line must be the lowest occupant of the bar",
);
/// WHY at compile time: the bar paints its rule on the row before its bottom, so
/// a meta line whose box reached that row would lose its last pixels to a border.
const _: () = assert!(DETAIL_META_Y + font::line_height(2) < DETAIL_BAR_H);
/// The preview's first row: clear of the bar, with one grid step of air.
const DETAIL_VIEW_Y0: usize = DETAIL_BAR_H + spacing::GRID_8;
const DETAIL_VIEW_Y1: usize = 800;
const DETAIL_VIEW_H: usize = DETAIL_VIEW_Y1 - DETAIL_VIEW_Y0;
const DETAIL_VIEW_W: usize = (W - 2 * MARGIN) / 2;
const DETAIL_VIEW_X: usize = (W - DETAIL_VIEW_W) / 2;

/// The detail viewport's plate: one fill and one edge, named once, so the
/// preview and the runs inked inside it stand on the same pixels.
///
/// WHY it needed naming: the viewport was filled with `THEME.surface` -- which
/// on this app's theme is `#FAFAFA`, the exact colour of the page the renderer
/// returns behind it -- and edged with `THEME.border`, `#E5E5E5` on that page:
/// a 1.21:1 hairline around a 1.00:1 fill. The theme documents `border` as the
/// hairline that separates two surfaces and `outline` as the prominent edge,
/// and this repo's own Back chip and File Manager controls take `outline`
/// (`#0A0A0A`, 18.97:1 on the page) for precisely the job of saying "a frame is
/// here". WCAG 1.4.11 asks 3:1 of the visual boundary of a component; a
/// 1.21:1 ring is why the preview read as a blank hole.
///
/// WHY the fill steps down rather than up: `surface_container_low` (`#F2F2F2`)
/// is the theme's recessed step -- a well, a viewport -- and every ink rung the
/// plate carries clears AA on it (the platform's contrast contract holds each
/// ink legible on each surface rung, `#0A0A0A` at 17.68:1, `#525458` at
/// 6.78:1, `#6B6B6B` at 4.76:1).
const DETAIL_PLATE: u32 = THEME.surface_container_low;
/// The plate's edge: the prominent outline, at 18.97:1 on the page and 17.68:1
/// on the plate's own fill, so the frame is the first thing a person sees.
const DETAIL_PLATE_EDGE: u32 = THEME.outline;

const CLOSE: Rect = Rect::new(232, 856, 256, 56);

// Action buttons for CRUD & capture (meeting >= 48px touch targets)
//
// WHY every one of these now starts at `HEADER_TOP`: they are 48 tall and the row
// they belong to is the header's, so authored at 32 or 34 their top quarter fell
// inside the band that answers the pixel function first.
const CAPTURE_BTN: Rect = Rect::new(540, HEADER_TOP, 144, 48);
const PLAY_PAUSE_BTN: Rect = Rect::new(W / 2 - 28, DETAIL_VIEW_Y1 + 16, 56, 56);
const SCRUB_BAR: Rect = Rect::new(MARGIN, DETAIL_VIEW_Y1 + 84, W - 2 * MARGIN, 20);
/// The scrub track's touch region.
const SCRUB_HIT: Rect = Rect::new(
    SCRUB_BAR.x,
    SCRUB_BAR.y + SCRUB_BAR.h / 2 - 24,
    SCRUB_BAR.w,
    48,
);
/// The fullscreen control.
const FULLSCREEN_BTN: Rect = Rect::new(W - MARGIN - 120, DETAIL_VIEW_Y1 + 112, 120, 48);
/// The aspect-ratio control.
const ASPECT_BTN: Rect = Rect::new(W - 88, HEADER_TOP, 68, 48);
const PHOTO_FULLSCREEN_BTN: Rect = Rect::new(W - 88, HEADER_TOP, 68, 48);
const DETAIL_INFO: Rect = Rect::new(W / 2 - 40, H - 100, 80, 48);
const PHOTO_FAV_BTN: Rect = Rect::new(MARGIN + 40, H - 100, 80, 48);
const PHOTO_DEL_BTN: Rect = Rect::new(W - MARGIN - 120, H - 100, 80, 48);
const SET_WALLPAPER_BTN: Rect = Rect::new(MARGIN + 20, H - 164, W - 2 * MARGIN - 40, 48);
const TOAST_RECT: Rect = Rect::new(120, H - 180, 480, 48);
/// The settings key the selected filter is stored under.
///
/// WHY the platform's settings store and not an app-written file: the store is
/// the device's own key/value surface, the gallery already holds both the read
/// and write capabilities for it, and a preference kept in a file of this app's
/// own would be a second, private notion of "stored".
const FILTER_KEY: &str = "gallery.filter";
/// The delete confirmation sheet and its two controls.
///
/// WHY a confirmation at all: the old delete ran on the first tap, so a
/// mis-tap destroyed the document with no way to stop it. The sheet names the
/// document and offers the two answers; nothing is unlinked until Delete.
const DELETE_SHEET: Rect = Rect::new(MARGIN, H - 300, W - 2 * MARGIN, 250);
const DELETE_CONFIRM_BTN: Rect = Rect::new(MARGIN + 24, H - 132, (W - 2 * MARGIN - 72) / 2, 48);
const DELETE_CANCEL_BTN: Rect = Rect::new(
    MARGIN + 24 + (W - 2 * MARGIN - 72) / 2 + 24,
    H - 132,
    (W - 2 * MARGIN - 72) / 2,
    48,
);
/// Rows of air the caption scrim keeps above its first run and below its last.
const VIEWER_CAPTION_PAD: usize = 12;
/// The air between the title's line box and the position line's.
const VIEWER_CAPTION_LINE_GAP: usize = 4;
/// The rows each of the scrim's two runs reserves, read off the ladder.
const VIEWER_CAPTION_TITLE_BOX: usize = outline_text::row_band(0, 2).1;
const VIEWER_CAPTION_POSITION_BOX: usize = outline_text::row_band(0, 1).1;
/// The scrim's height: its two runs' boxes, the air between them, and its own
/// air above and below.
///
/// WHY derived and not remembered: the plate was a written 78 rows from when the
/// caption rung's box was 24, and the ladder has since grown that box to 30 --
/// the two boxes now end at `VIEWER_CAPTION.y + 85`, seven rows past the plate's
/// own foot. Those rows are not clipped, they are answered by the picture branch
/// under the scrim, so the position line's descenders were painted over the
/// photograph the plate was drawn to keep them off.
const VIEWER_CAPTION_H: usize = VIEWER_CAPTION_PAD
    + VIEWER_CAPTION_TITLE_BOX
    + VIEWER_CAPTION_LINE_GAP
    + VIEWER_CAPTION_POSITION_BOX
    + VIEWER_CAPTION_PAD;
/// The viewer's caption scrim, above the home strip.
const VIEWER_CAPTION: Rect = Rect::new(0, H - 174, W, VIEWER_CAPTION_H);
/// The two runs' line-box tops, authored from the plate's own top edge.
const VIEWER_CAPTION_TITLE_Y: usize = VIEWER_CAPTION.y + VIEWER_CAPTION_PAD;
const VIEWER_CAPTION_POSITION_Y: usize =
    VIEWER_CAPTION_TITLE_Y + VIEWER_CAPTION_TITLE_BOX + VIEWER_CAPTION_LINE_GAP;
/// WHY checked at compile time: the plate owns a pixel only while it contains
/// both of the boxes it was built from -- the title's and the position line's --
/// and a rung that grows again has to fail here rather than push a run's last
/// rows onto the picture under the scrim.
const _: () = assert!(
    outline_text::row_band(VIEWER_CAPTION_TITLE_Y, 2).1 <= VIEWER_CAPTION_POSITION_Y
        && outline_text::row_band(VIEWER_CAPTION_POSITION_Y, 1).1
            <= VIEWER_CAPTION.y + VIEWER_CAPTION_H - VIEWER_CAPTION_PAD,
    "the caption scrim must contain both of its runs' boxes, with its air",
);
/// WHY also here: the scrim is bottom-anchored above the system's home strip, so
/// a plate grown by the ladder may not walk into it -- that band belongs to the
/// platform and this app paints nothing there.
const _: () = assert!(VIEWER_CAPTION.y + VIEWER_CAPTION_H <= HOME_HIT.y);
/// The media information sheet's rectangle.
const fn info_sheet_rect() -> Rect {
    Rect::new(MARGIN, H - 490, W - 2 * MARGIN, 370)
}
/// The sheet's "open with" button.
const fn info_open_with_btn() -> Rect {
    Rect::new(MARGIN + 20, H - 490 + 306, 180, 48)
}
/// The sheet's dismiss button.
const fn info_dismiss_btn() -> Rect {
    Rect::new(W - MARGIN - 200, H - 490 + 306, 180, 48)
}
const WP_SHEET_RECT: Rect = Rect::new(MARGIN + 10, H - 380, W - 2 * MARGIN - 20, 320);
const WP_SHEET_TITLE_Y: usize = H - 364;
const WP_TARGET_HOME_BTN: Rect = Rect::new(MARGIN + 30, H - 316, W - 2 * MARGIN - 60, 48);
const WP_TARGET_LOCK_BTN: Rect = Rect::new(MARGIN + 30, H - 256, W - 2 * MARGIN - 60, 48);
const WP_TARGET_BOTH_BTN: Rect = Rect::new(MARGIN + 30, H - 196, W - 2 * MARGIN - 60, 48);
const WP_TARGET_CANCEL_BTN: Rect = Rect::new(MARGIN + 30, H - 136, W - 2 * MARGIN - 60, 48);

const TAB_LABELS: [&[u8]; 4] = [b"Photos", b"Videos", b"Albums", b"Screenshots"];
/// The tab row, under the filter chips.
const TAB_Y: usize = 204;
const TAB_H: usize = 48;

const VIDEO_COL_W: usize = (W - 2 * MARGIN - 16) / 2;
const VIDEO_COL_X: [usize; 2] = [MARGIN, MARGIN + VIDEO_COL_W + 16];
const VIDEO_ROW_H: usize = 230;

/// How many album cards the Albums destination holds.
///
/// WHY named: the grid paints two rows of two and the header has to say the same
/// number, so the count is stated once here rather than as a bare `2` in the
/// painter, a bare `2` in the tap router and a bare `4` in the subtitle.
const ALBUM_CELLS: usize = 4;
const ALBUM_ROWS: usize = ALBUM_CELLS / 2;
const _: () = assert!(ALBUM_CELLS % 2 == 0);

/// The album card's two runs: how far inside the card they start, and the lane
/// they may be trimmed to.
///
/// WHY derived from the card's width and not typed: the card is two columns wide
/// whatever the rung, so a name that gets longer than its lane has to be trimmed
/// to this lane rather than walk over the card's edge into the column beside it.
const ALBUM_TEXT_X: usize = 16;
const ALBUM_TEXT_LANE: usize = VIDEO_COL_W - 2 * ALBUM_TEXT_X;

// The album cards' plates are now cut from the rung the person chose, in
// `gallery::album_card_h_at` / `gallery::album_stride_at`. WHY the ties are
// checked here as well as in the library: the library owns the derivation and
// this binary owns the band the cards are laid out in, and a card grown at the
// top rung that walks past `GRID_BOTTOM` is an empty state the grid band answers
// underneath it. The authored name is the anchor -- the platform rung still paints
// the name at 112 -- and the count band now starts at the name's own ink bottom
// (151) rather than a remembered pixel, so the settled plate is 185 rows at a
// 205-row stride. The five rows the card grew are exactly the overlap it lost.
const _: () = assert!(gallery::album_title_inset_at(gallery::PLATFORM_LEVEL) == 112);
const _: () = assert!(gallery::album_count_inset_at(gallery::PLATFORM_LEVEL) == 151);
const _: () = assert!(gallery::album_card_h_at(gallery::PLATFORM_LEVEL) == 185);
const _: () = assert!(gallery::album_stride_at(gallery::PLATFORM_LEVEL) == 205);
const _: () = assert!(ALBUM_TEXT_LANE > 0);
/// WHY swept rather than checked once: the stride is what both the painter and
/// the press divide a content offset by, so it has to stay a whole number of rows
/// inside the band at every rung the ladder can be handed -- and the floor the
/// cards clear is the platform's touch minimum, which does not move with the rung.
const fn album_grid_fits_the_band() -> bool {
    let mut level = 0usize;
    while level <= gallery::MAX_LEVEL as usize {
        let lvl = level as u8;
        if ALBUM_ROWS * gallery::album_stride_at(lvl) > GRID_BOTTOM - GRID_TOP {
            return false;
        }
        if gallery::album_card_h_at(lvl) < touch::MIN_TARGET {
            return false;
        }
        level += 1;
    }
    true
}
const _: () = assert!(album_grid_fits_the_band());

// -----------------------------------------------------------------------------
// The touch floor, stated once against the plates the painter inks.
//
// WHY these gates live beside the rectangles and not in a Python pin: every
// control above is declared as one `Rect` that the renderer draws and the press
// answers -- that half of the contract is already true, and a second copy of the
// numbers to compare against would only be a second thing that can drift. What
// was never held down is the size: the gallery shipped with no statement of the
// platform's floor anywhere in it, so a plate grown shorter than 44 rows would
// have painted a control a thumb could see and not press. A `const` sweep is the
// strongest form available here: this app's bin target carries `test = false`, so
// a `#[test]` in this file would never run, and these gates fail the build.
// -----------------------------------------------------------------------------
const _: () = {
    use interos_std::design::touch::MIN_TARGET;
    let plates = [
        VIEWER_CLOSE,
        VIEWER_ZOOM,
        CAPTURE_BTN,
        CLOSE,
        PLAY_PAUSE_BTN,
        FULLSCREEN_BTN,
        ASPECT_BTN,
        PHOTO_FULLSCREEN_BTN,
        DETAIL_INFO,
        PHOTO_FAV_BTN,
        PHOTO_DEL_BTN,
        SET_WALLPAPER_BTN,
        DELETE_CONFIRM_BTN,
        DELETE_CANCEL_BTN,
        WP_TARGET_HOME_BTN,
        WP_TARGET_LOCK_BTN,
        WP_TARGET_BOTH_BTN,
        WP_TARGET_CANCEL_BTN,
        HOME_HIT,
    ];
    let mut i = 0;
    while i < plates.len() {
        assert!(plates[i].w >= MIN_TARGET);
        assert!(plates[i].h >= MIN_TARGET);
        assert!(plates[i].x + plates[i].w <= W);
        assert!(plates[i].y + plates[i].h <= H);
        i += 1;
    }
    // The information sheet's two controls are a `const fn` of the sheet, so no
    // rung of the ladder can reach them -- but the plate they clear and the
    // floor they hold can both be pinned.
    let open_with = info_open_with_btn();
    let dismiss = info_dismiss_btn();
    let sheet = info_sheet_rect();
    assert!(open_with.w >= MIN_TARGET && open_with.h >= MIN_TARGET);
    assert!(dismiss.w >= MIN_TARGET && dismiss.h >= MIN_TARGET);
    assert!(open_with.x >= sheet.x && open_with.y >= sheet.y);
    assert!(open_with.x + open_with.w <= sheet.x + sheet.w);
    assert!(open_with.y + open_with.h <= sheet.y + sheet.h);
    assert!(dismiss.x >= sheet.x && dismiss.y >= sheet.y);
    assert!(dismiss.x + dismiss.w <= sheet.x + sheet.w);
    assert!(dismiss.y + dismiss.h <= sheet.y + sheet.h);
    // The rows the grid, the video grid and the album cards answer: every cell
    // is far wider than the floor, and no cell reaches off its own column.
    assert!(CELL >= MIN_TARGET);
    assert!(CHIP_H >= MIN_TARGET);
    assert!(TAB_H >= MIN_TARGET);
    assert!(VIDEO_COL_W >= MIN_TARGET);
    assert!(VIDEO_ROW_H >= MIN_TARGET);
    // The chip row's own floor: the narrowest chip the row may ever lay out,
    // whatever label the filter it names carries.
    assert!(gallery::chip_row::MIN_W >= MIN_TARGET);
    assert!(gallery::chip_row::GAP < gallery::chip_row::MIN_W);
    // The back control is the platform's, and its plate clears the floor.
    assert!(std::design::back_button::SIZE >= MIN_TARGET);
    // The scrub band answers the bar it is drawn for: the same columns, and the
    // bar's own ink standing inside the rows the press takes.
    assert!(SCRUB_HIT.h >= MIN_TARGET);
    assert!(SCRUB_HIT.x == SCRUB_BAR.x);
    assert!(SCRUB_HIT.w == SCRUB_BAR.w);
    assert!(SCRUB_HIT.y <= SCRUB_BAR.y);
    assert!(SCRUB_HIT.y + SCRUB_HIT.h >= SCRUB_BAR.y + SCRUB_BAR.h);
};

// -----------------------------------------------------------------------------
// Text rendering helpers - the gate always matches the glyph line box, so
// glyphs are never clipped mid-row.
// -----------------------------------------------------------------------------
#[inline(always)]
fn text(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    s: &[u8],
    color: u32,
    bg: u32,
) -> Option<u32> {
    if x < x0 || x >= W || y < y0 || y >= y0 + font::line_height(scale) {
        return None;
    }
    // The outline face, chosen ONCE for the run rather than once per pixel.
    //
    // WHY the order matters here specifically: this funnel is called for every
    // pixel of every label, and a per-pixel choice would draw the glyph from
    // both faces at once -- the outline's edge with a hard bitmap ghost one
    // pixel off, on every string on the surface. The launcher's first version of
    // this change did exactly that and it was only visible in the capture.
    if let Some(run) =
        outline_text::OutlineRun::place_run(x0, y0 + font::ascent_for_scale(scale), scale, s, false)
    {
        // WHY the window is the run's and not the cell's: at the em that matches
        // this scale the outline's ascent reaches 18px above the cell origin and
        // its descent 4px past the bottom, so the cell-shaped test above would
        // clip tall glyphs off the top without anything looking wrong. The run's
        // own bounds admit exactly its ink and nothing more, so widening to them
        // cannot put a pixel where a glyph is not.
        let (rx, rtop, rw, rh) = run.bounds();
        if x >= rx && x - rx < rw && y >= rtop && y - rtop < rh {
            return run.pixel(x, y, color, bg);
        }
        // Inside the cell window but outside the run's ink: the caller's
        // background shows through, exactly as an uninked bitmap pixel would.
        return None;
    }
    // The bitmap face is the fallback, not the baseline: a refusal here -- a
    // bold run, a glyph whose ink leaves the window, a run wider than the
    // buffer, a baseline too near the top of the surface -- must leave the text
    // drawn rather than dropped.
    font::test_text_aa(x, y, x0, y0, scale, s, color, bg, false)
}

#[inline(always)]
fn text_bold(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    s: &[u8],
    color: u32,
    bg: u32,
) -> Option<u32> {
    if x < x0 || x >= W || y < y0 || y >= y0 + font::line_height(scale) {
        return None;
    }
    font::test_text_aa(x, y, x0, y0, scale, s, color, bg, true)
}

/// Horizontally centred text inside `[x0, x0 + max_w)`, measured with the real
/// font metrics so it can never run past its container.
///
/// WHY the measured width is the DRAWN face's and not `font::measure`'s: the run
/// is drawn through `text`, which prefers the outline face at scale 2 and above,
/// and that face advances by its own table rather than the bitmap cell's. Both
/// widths are decided by `outline_text::drawn_advance`, which mirrors
/// `place_run`'s refusals, so a label is centred on the width of the run that is
/// actually inked. On the bitmap fallback the answer is `font::measure`, which
/// is what the bitmap rasteriser steps by. The ledger's title was 3px left of
/// the surface's centre on the bitmap width (measured in capture
/// `g2_gal_wall.ppm`: ink x 264..451 for a centre of 360), and every line under
/// it is scale 1, so it was the only one on this screen that moved.
#[inline(always)]
fn text_centered(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    max_w: usize,
    scale: usize,
    s: &[u8],
    color: u32,
    bg: u32,
) -> Option<u32> {
    let w = font::measure(s, scale);
    let mut buf = [0u8; 96];
    let (s_disp, drawn) = if w > max_w {
        let n = font::ellipsize(s, scale, max_w, &mut buf);
        let el = if n > 0 { &buf[..n] } else { s };
        let ew = font::measure(el, scale);
        let drawn = outline_text::drawn_advance(el, scale, None).unwrap_or(ew);
        (el, drawn)
    } else {
        let drawn = outline_text::drawn_advance(s, scale, None).unwrap_or(w);
        (s, drawn)
    };
    text(x, y, x0 + (max_w.saturating_sub(drawn)) / 2, y0, scale, s_disp, color, bg)
}

#[inline(always)]
fn text_centered_bold(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    max_w: usize,
    scale: usize,
    s: &[u8],
    color: u32,
    bg: u32,
) -> Option<u32> {
    let w = font::measure_bold(s, scale);
    let mut buf = [0u8; 96];
    let (s_disp, drawn) = if w > max_w {
        let n = font::ellipsize(s, scale, max_w, &mut buf);
        let el = if n > 0 { &buf[..n] } else { s };
        let ew = font::measure_bold(el, scale);
        let drawn = outline_text::drawn_advance(el, scale, None).unwrap_or(ew);
        (el, drawn)
    } else {
        let drawn = outline_text::drawn_advance(s, scale, None).unwrap_or(w);
        (s, drawn)
    };
    text_bold(x, y, x0 + (max_w.saturating_sub(drawn)) / 2, y0, scale, s_disp, color, bg)
}

// -----------------------------------------------------------------------------
// The person's text size, and the album cards that carry it
// -----------------------------------------------------------------------------

/// Reads the platform's text-size setting and hands the rung to the renderer.
///
/// Returns whether the rung the last frame was laid out with actually moved,
/// which is the caller's signal that the whole screen has to be repainted and not
/// just the band something else dirtied.
///
/// WHY the shared parser and not this app's own chain of compares: the store
/// accepts both the digit and the word for a level, and a reader that understood
/// fewer spellings than the writer produces would read an existing preference as
/// "unset" and quietly reset the rung.
///
/// WHY the rung the process already holds when the store does not answer: a frame
/// that fell back to one hundred per cent because the store was busy would resize
/// the screen under a person who never touched the setting.
fn publish_text_scale() -> bool {
    let mut buf = [0u8; 32];
    let mut want = None;
    if let Ok(n) = std::settings_get("display.text_scale", &mut buf) {
        want = UserTextScale::from_settings_value(&buf[..n]);
    }
    let before = DynamicType::current().scale;
    let next = want.unwrap_or(before);
    // WHY the answer is the rung actually stored and not the one asked for: a
    // level above the ladder's largest setting is clamped on the way in, and a
    // caller that repaints because "the level changed" should be wrong about that
    // only when the pixels really did move.
    DynamicType::new(next).publish() != before
}

/// An album card's run, inked at the rung this process draws at.
///
/// WHY a separate face and not the shared [`text`]: only the album cards' plates
/// are derived from the rung so far, so only their runs may grow. The header, the
/// chips, the tab row, the media cells and the viewer still lay out at the
/// authored ladder, and growing their ink before their boxes would clip them. At
/// the authored level this delegates straight to [`text`] and moves no pixel.
#[inline(always)]
fn album_text(
    x: usize,
    y: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    s: &[u8],
    color: u32,
    bg: u32,
) -> Option<u32> {
    let lvl = gallery::draw_level();
    if lvl == gallery::PLATFORM_LEVEL {
        return text(x, y, x0, y0, scale, s, color, bg);
    }
    if scale == 0 || s.is_empty() || x < x0 || x >= W {
        return None;
    }
    let cap = gallery::cap_at(scale, lvl);
    if let Some(run) = outline_text::place_run_cap(x0, y0, cap, s, None, false) {
        let (rx, rtop, rw, rh) = run.bounds();
        if x >= rx && x - rx < rw && y >= rtop && y - rtop < rh {
            return run.pixel(x, y, color, bg);
        }
        return None;
    }
    // The bitmap face, at the rung it is asked for. The band grows with the level:
    // a run fitted to a scaled em walks taller than the unscaled cell, so the
    // ladder's band would cut the descenders of the very run it enlarged.
    if y >= y0 && y < y0 + gallery::rows_at(scale, lvl) {
        return std::design::monochrome::text_px(x, y, x0, y0, cap, s, color, bg, false);
    }
    None
}

// -----------------------------------------------------------------------------
// Runtime number formatting.
//
// WHY hand-rolled: this is a `no_std` binary with no allocator, and every count
// it shows (entries listed, image files found, paths not readable) only exists
// after a syscall answers. These two helpers build those measured strings into
// stack buffers at boot, so the render path never formats anything.
// -----------------------------------------------------------------------------
/// Appends `bytes` to `buf` at `n` and returns the new length, truncating
/// rather than overrunning.
fn append(buf: &mut [u8], n: usize, bytes: &[u8]) -> usize {
    let take = bytes.len().min(buf.len().saturating_sub(n));
    buf[n..n + take].copy_from_slice(&bytes[..take]);
    n + take
}

/// Appends the decimal form of `value` to `buf` at `n`.
fn append_u64(buf: &mut [u8], mut n: usize, mut value: u64) -> usize {
    if value == 0 {
        return append(buf, n, b"0");
    }
    let mut digits = [0u8; 20];
    let mut len = 0usize;
    while value > 0 && len < 20 {
        digits[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    while len > 0 {
        len -= 1;
        if n < buf.len() {
            buf[n] = digits[len];
            n += 1;
        }
    }
    n
}

/// Builds `prefix ++ decimal(value) ++ suffix` and logs it.
fn log_counted(prefix: &str, value: u64, suffix: &str) {
    let mut buf = [0u8; 192];
    let mut n = append(&mut buf, 0, prefix.as_bytes());
    n = append_u64(&mut buf, n, value);
    n = append(&mut buf, n, suffix.as_bytes());
    log_line(&buf[..n]);
}

/// Logs one assembled ASCII line, refusing a non-UTF-8 one rather than passing
/// `from_utf8_unchecked` to the kernel's logger.
fn log_line(bytes: &[u8]) {
    if let Ok(line) = core::str::from_utf8(bytes) {
        let _ = std::log(line);
    }
}

// -----------------------------------------------------------------------------
// Photo Record Definitions
// -----------------------------------------------------------------------------
#[derive(Debug, Clone, Copy)]
pub struct PhotoItem {
    pub title: &'static str,
    pub date: &'static str,
    pub meta: &'static str,
    pub primary_color: u32,
    pub secondary_color: u32,
}

/// The device photo ledger. It is populated only from real media storage, which
/// currently exposes no images, so the ledger is honestly empty.
///
/// WHY this stays an empty array rather than being filled from the wallpaper
/// catalogue: a wallpaper is the device's own artwork, not a photograph the user
/// took or stored, and listing one here would inflate the photo count the
/// header reports. The wallpapers are shown through `Media::Wallpaper` and
/// `walls::SCENES`, which is what they actually are.
pub static PHOTOS: [PhotoItem; 0] = [];

// -----------------------------------------------------------------------------
// Media model
// -----------------------------------------------------------------------------
/// The media item at a flat grid index, wallpapers first, then photos, then storage items.
fn media_at(app: &GalleryApp, index: usize) -> Option<Media> {
    media_at_with_storage(index, walls::SCENES.len(), PHOTOS.len(), app.storage_count)
}

/// Rows the wallpaper set occupies in the grid.
fn wallpaper_rows() -> usize {
    (walls::SCENES.len() + 2) / 3
}

/// The media a grid cell holds under the current filter, if any.
fn cell_media(app: &GalleryApp, row: usize, col: usize) -> Option<Media> {
    let media = media_at(app, row * 3 + col)?;
    match media {
        Media::Wallpaper(_) if app.filter.shows_wallpapers() => Some(media),
        Media::Photo(_) if app.filter.shows_ledger() => Some(media),
        Media::StorageItem(idx) => {
            if idx < app.storage_count {
                let item = &app.storage_items[idx];
                if item.is_video {
                    if app.filter.shows_videos() { Some(media) } else { None }
                } else {
                    if app.filter.shows_ledger() { Some(media) } else { None }
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

// -----------------------------------------------------------------------------
// The measured media scan.
//
// The gallery's photo ledger is only ever filled from image files that actually
// exist on this device, so the app asks the guest filesystem what it holds
// rather than assuming. `fs_list` is read-only and gated on the same
// `FileSystemRead` capability the Files app uses, so the scan changes nothing
// and needs no authority this app does not already have.
// -----------------------------------------------------------------------------
/// Directory paths the scan asks about.
///
/// WHY this list and no other: `Vfs::list_dir_for_task` -> `enforce_app_path`
/// admits a read of `/system`, `/system/...`, `/packages`, `/packages/...` and
/// the calling task's own storage root, and refuses every other path. These are
/// therefore the whole set of directories this app is entitled to look at.
/// `/data` and `/user` are asked anyway, because their refusal is a real
/// measured answer about this device's sandbox and is reported as one.
const SCAN_PATHS: [&str; 6] = [
    "/system",
    "/system/etc",
    "/system/bin",
    "/packages",
    "/data",
    "/user",
];

/// This task's package id in the kernel's first-party table.
///
/// WHY the literal: `Vfs::app_storage_root` builds
/// `/user/{uid}/apps/{package_id}` from `kernel/src/package/mod.rs`, which maps
/// process name `app_gallery` to `org.interos.gallery`. If that mapping ever
/// moved, this path would come back "not found" and the scan would report that
/// rather than silently listing somewhere else.
const APP_STORAGE_PACKAGE: &str = "org.interos.gallery";

/// What the guest filesystem actually holds, measured at boot.
#[derive(Clone, Copy)]
struct MediaScan {
    /// Directories that answered with a listing.
    listed: usize,
    /// Entries named across those directories.
    entries: usize,
    /// Entries whose name carries an image extension.
    images: usize,
    /// Paths that did not answer, comma separated, as they were asked.
    unreadable: [u8; 128],
    unreadable_len: usize,
}

/// Counts the entries and the image files in one `fs_list` payload.
///
/// WHY only the first field of each line is read: the kernel writes
/// `name|size|type` per line (`Vfs::list_dir`), so the name runs up to the first
/// `|` and nothing after it is trusted for the extension test.
fn count_listing(payload: &[u8]) -> (usize, usize) {
    let mut entries = 0usize;
    let mut images = 0usize;
    for line in payload.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        entries += 1;
        let end = line
            .iter()
            .position(|&b| b == b'|')
            .unwrap_or(line.len());
        if has_image_suffix(&line[..end]) {
            images += 1;
        }
    }
    (entries, images)
}

/// Builds this task's own storage root path for the live foreground user.
fn build_own_storage_path(uid: u32, out: &mut [u8; 128]) -> usize {
    let mut n = append(out, 0, b"/user/");
    n = append_u64(out, n, uid as u64);
    n = append(out, n, b"/apps/");
    append(out, n, APP_STORAGE_PACKAGE.as_bytes())
}

/// Asks the filesystem about one directory and folds the answer into `scan`.
///
/// Each path's own answer is logged as one assembled line, because the serial
/// log is where a per-path outcome belongs; the screen carries the totals.
fn probe_media_path(path: &str, scan: &mut MediaScan, out: &mut [u8; 4096]) {
    let mut line = [0u8; 256];
    let mut n = append(&mut line, 0, b"[GALLERY] media scan '");
    n = append(&mut line, n, path.as_bytes());
    // WHY there is no capability probe before the listing: the kernel
    // authorises a filesystem call by the capability's *type*, so the app
    // asks for the listing and reports the platform's own answer. A slot is
    // a position in this app's capability table, and the position depends
    // on the order the kernel inserted the capabilities in -- the launcher
    // proved that by passing slot 0 while its filesystem read capability sat
    // at slot 3, and the developer-terminal flag it wanted was never read.
    let res = std::fs_list(path, out);
    match res {
        Ok(bytes) => {
            scan.listed += 1;
            let (entries, images) = count_listing(&out[..bytes]);
            scan.entries += entries;
            scan.images += images;
            n = append(&mut line, n, b"': ");
            n = append_u64(&mut line, n, entries as u64);
            n = append(&mut line, n, b" entries, ");
            n = append_u64(&mut line, n, images as u64);
            n = append(&mut line, n, b" image files.");
            log_line(&line[..n]);
        }
        Err(code) => {
            // A path that does not answer is recorded by name so the on-screen
            // empty state can say exactly what it could not read.
            if scan.unreadable_len > 0 {
                scan.unreadable_len = append(&mut scan.unreadable, scan.unreadable_len, b", ");
            }
            scan.unreadable_len =
                append(&mut scan.unreadable, scan.unreadable_len, path.as_bytes());
            n = append(&mut line, n, b"' not readable, code -");
            n = append_u64(&mut line, n, code.unsigned_abs());
            n = append(&mut line, n, b".");
            log_line(&line[..n]);
        }
    }
}

/// Measures what the guest filesystem holds, and logs each path's own answer.
fn scan_media() -> MediaScan {
    let mut scan = MediaScan {
        listed: 0,
        entries: 0,
        images: 0,
        unreadable: [0u8; 128],
        unreadable_len: 0,
    };
    let mut out = [0u8; 4096];

    for path in SCAN_PATHS.iter().copied() {
        probe_media_path(path, &mut scan, &mut out);
    }

    // The app's own storage root is where images would legitimately arrive if
    // anything ever wrote one, so it is asked last, built from the live user.
    let mut root = [0u8; 128];
    let root_len = build_own_storage_path(std::user_get_current(), &mut root);
    if let Ok(root) = core::str::from_utf8(&root[..root_len]) {
        probe_media_path(root, &mut scan, &mut out);
    }

    scan
}

/// Renders the measured totals into `buf` and returns its length.
fn build_scan_line(scan: &MediaScan, buf: &mut [u8; 96]) -> usize {
    let mut n = append(buf, 0, b"Scanned ");
    n = append_u64(buf, n, scan.listed as u64);
    n = append(buf, n, b" paths: ");
    n = append_u64(buf, n, scan.entries as u64);
    n = append(buf, n, b" entries, ");
    n = append_u64(buf, n, scan.images as u64);
    append(buf, n, b" image files")
}

/// Renders the paths that did not answer into `buf` and returns its length.
fn build_unreadable_line(scan: &MediaScan, buf: &mut [u8; 128]) -> usize {
    if scan.unreadable_len == 0 {
        return append(buf, 0, b"Every scanned path answered");
    }
    let n = append(buf, 0, b"Not readable: ");
    append(buf, n, &scan.unreadable[..scan.unreadable_len])
}

/// Renders what the scan actually found, so the empty state cannot state a
/// count it did not measure.
///
/// WHY both arms: a zero-image scan is the common case, but a build that ever
/// booted with a stray image file present must not keep printing "no image
/// files" over a non-zero count. The second arm is also the honest ceiling of
/// what this app could do with one - the guest ships no image decoder at all,
/// so a named file would be a file it cannot read, not one it could show.
fn build_image_note(scan: &MediaScan, buf: &mut [u8; 72]) -> usize {
    if scan.images == 0 {
        return append(buf, 0, b"No image files in the readable paths.");
    }
    let mut n = append_u64(buf, 0, scan.images as u64);
    n = append(buf, n, b" image files by name; none decodable here.");
    n
}

/// Renders the screen's one subtitle: what this gallery holds, in the two kinds
/// it actually holds it.
///
/// WHY the wallpaper count and the photo count share one sentence, with the
/// wallpapers named first: the built-in catalogue is artwork this app carries
/// (`walls::SCENES.len()`, a compile-time table) and the photographs are files
/// the platform's document index reports, so the line has to say which kind each
/// number counts. The two used to be separate lines -- "Built-in catalogue: N"
/// and "On this device: M" -- which read as diagnostics under the title rather
/// than as a gallery describing itself. This is the same two measurements in
/// the shape a gallery subtitle has.
///
/// WHY the photo count is `device_photos_count` and not every storage item:
/// `storage_count` includes videos, and calling a video a photo would make the
/// subtitle say something false about the device. The Photos surface shows the
/// non-video items, which is exactly what this number counts.
///
/// WHY the separator is an ASCII hyphen: the outline face encodes characters
/// 32..126 only (`design::face::FIRST_CHAR..=LAST_CHAR`), so an en dash would
/// refuse the outline run and drop the whole line to the coarse bitmap face.
fn build_subtitle(buf: &mut [u8; 96], wallpapers: usize, photos: usize) -> usize {
    let mut n = append_u64(buf, 0, wallpapers as u64);
    n = append(
        buf,
        n,
        if wallpapers == 1 {
            b" wallpaper - "
        } else {
            b" wallpapers - "
        },
    );
    n = append_u64(buf, n, photos as u64);
    append(
        buf,
        n,
        if photos == 1 {
            b" photo on this device"
        } else {
            b" photos on this device"
        },
    )
}

/// Renders the wallpaper catalogue's real provenance into `buf`.
///
/// WHY the resolution is quoted from the catalogue itself: `SCENE_REF_W` and
/// `SCENE_REF_H` are the panels `tools/gen_walls.py` traced the reference
/// artwork at, so the number on screen is the catalogue's own measurement rather
/// than a claim this app makes about it.
fn build_catalogue_note(buf: &mut [u8; 72]) -> usize {
    let mut n = append(buf, 0, b"Each frame traced at ");
    n = append_u64(buf, n, walls::SCENE_REF_W as u64);
    n = append(buf, n, b"x");
    n = append_u64(buf, n, walls::SCENE_REF_H as u64);
    append(buf, n, b" reference columns")
}

// -----------------------------------------------------------------------------
// The wallpaper's applied state, read out of the persistent settings store.
// -----------------------------------------------------------------------------
/// Resolves one stored wallpaper key to a catalogue scene.
///
/// WHY the value is trimmed: the store is a newline-delimited text file, so a
/// value written by an older build can carry trailing whitespace, and the
/// catalogue resolves keys byte-exactly. A key the catalogue does not hold is
/// reported as "not chosen" rather than defaulted silently.
fn stored_scene_key(key: &str) -> Option<&'static walls::Scene> {
    let mut buf = [0u8; 16];
    match std::settings_get(key, &mut buf) {
        Ok(n) if n > 0 && n <= buf.len() => {
            let raw = &buf[..n];
            let start = raw.iter().position(|b| !b.is_ascii_whitespace())?;
            let end = raw[start..]
                .iter()
                .position(|b| b.is_ascii_whitespace())
                .map(|e| start + e)
                .unwrap_or(raw.len());
            if end <= start {
                return None;
            }
            walls::Scene::by_key(&raw[start..end])
        }
        _ => None,
    }
}

/// Builds the inspection meta line for a wallpaper from the real store.
fn build_applied_label(
    scene: &walls::Scene,
    home: Option<&'static walls::Scene>,
    lock: Option<&'static walls::Scene>,
    buf: &mut [u8],
) -> usize {
    let n = append(buf, 0, b"Wallpaper");
    match (home == Some(scene), lock == Some(scene)) {
        (true, true) => append(buf, n, b", applied on home and lock"),
        (true, false) => append(buf, n, b", applied on home"),
        (false, true) => append(buf, n, b", applied on lock"),
        (false, false) => append(buf, n, b", not chosen in Settings"),
    }
}

/// Playback state for an animated GIF in the inspection view.
///
/// WHY the animation borrows the file scratch for `'static`: the decoded
/// canvas is a shared static buffer, so the app holds only the decoder state
/// and re-decodes each frame into that one canvas. `load_detail_image` clears
/// this state before it overwrites the file scratch.
pub struct GifPlayerState {
    animation: std::image::GifAnimation<'static>,
    /// Timer ticks (milliseconds since boot) when the next frame is due.
    next_frame_ms: u64,
    /// Loops still to play; zero means the document asked for forever.
    remaining_loops: u16,
}

/// What the last look at the document index produced.
///
/// WHY the state is explicit: an empty gallery and a gallery whose index could
/// not be read look the same if both are simply "no items", and they mean
/// opposite things. The grid paints the loading line while a scan runs, the
/// measured contents when it succeeds, and the refusal when it fails -- it never
/// paints a blank grid for a failure.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ScanState {
    Loading,
    Ready,
    Error,
}

pub struct GalleryApp {
    pub filter: Filter,
    /// Every filter chip's measured count, in the same units as the grid.
    pub counts: FilterCounts,
    /// Chip labels with their counts, built when the list changes so the render
    /// path never formats a number.
    pub chip_labels: [[u8; 28]; 4],
    pub chip_lens: [usize; 4],
    /// The Photos grid's immutable row plan for the selected filter.
    pub grid_plan: GridPlan,
    /// The document a pending delete confirmation names, if any.
    pub delete_confirm: Option<Media>,
    /// What the last index scan produced.
    pub scan_state: ScanState,
    /// The items the full-screen viewer can swipe between, and where it is.
    pub viewer_items: [Media; VIEWER_MAX_ITEMS],
    pub viewer_len: usize,
    pub viewer_index: usize,
    pub viewer_caption: [u8; 48],
    pub viewer_caption_len: usize,
    pub viewer_position: [u8; 16],
    pub viewer_position_len: usize,
    /// Why a video was not handed to another app, when it was not.
    pub video_note: [u8; 96],
    pub video_note_len: usize,
    /// The media record open in the inspection view.
    pub open: Option<Media>,
    /// Title of the open record, taken from the record itself.
    pub detail_title: &'static [u8],
    pub detail_title_buf: [u8; 48],
    pub detail_title_len: usize,
    /// Meta line of the open record, built when it was opened.
    pub detail_meta: [u8; META_LINE_MAX],
    pub detail_meta_len: usize,
    /// The screen's subtitle: the wallpaper catalogue and device photo counts
    /// in one measured sentence, rebuilt whenever the media list changes.
    pub subtitle: [u8; 96],
    pub subtitle_len: usize,
    /// Where the grid is scrolled to.
    ///
    /// WHY the scroll lives on the app and not in the renderer: the renderer
    /// runs once per pixel, and a scroll recomputed there would be
    /// recomputed a million times for one gesture.
    pub scroll: ScrollState,
    /// The measured media scan, pre-rendered.
    pub scan_line: [u8; 96],
    pub scan_line_len: usize,
    pub image_note: [u8; 72],
    pub image_note_len: usize,
    pub unreadable_line: [u8; 128],
    pub unreadable_line_len: usize,
    /// Provenance of the wallpaper catalogue, pre-rendered.
    pub catalogue_note: [u8; 72],
    pub catalogue_note_len: usize,
    /// Storage items found in /storage/photos, /storage/pictures, /storage/videos.
    pub storage_items: [StorageMediaItem; MAX_STORAGE_ITEMS],
    pub storage_count: usize,
    /// Native video player state when playing a video.
    pub video_player: Option<VideoPlayerState>,
    /// Animated GIF playback state in the inspection view.
    pub gif_player: Option<GifPlayerState>,
    /// Modern flagship tab selection.
    pub tab: GalleryTab,
    /// Whether info overlay sheet is visible in photo viewer.
    pub show_info_overlay: bool,
    /// Whether target selector sheet is visible in photo viewer.
    pub show_wallpaper_sheet: bool,
    /// Bytes the full-screen viewer may read from `DECODE_SCRATCH`.
    ///
    /// WHY the pixels are not a field: the decoded picture is up to 4 MiB and
    /// the app itself is moved by value, so the pixels live in the shared
    /// static buffer and this records how much of it the last decode wrote.
    pub detail_rgba_len: usize,
    pub detail_w: u32,
    pub detail_h: u32,
    /// Fullscreen mode for photo viewer.
    pub photo_fullscreen: bool,
    /// Zoom level in thousandths (1000 = 1.0x, 2000 = 2.0x, etc.).
    pub photo_zoom: u32,
    pub pan_x: i32,
    pub pan_y: i32,
    pub last_tap_tick: u64,
    pub last_tap_x: usize,
    pub last_tap_y: usize,
    pub launched_from_caller: bool,
    pub opened_from_caller: bool,
    pub last_intent_token: u64,
    pub toast_msg: [u8; 48],
    pub toast_len: usize,
    pub toast_ticks: u32,
    pub toast_is_error: bool,
    pub clock: [u8; 5],
    pub clock_ok: bool,
}

/// Hands an action to the package the platform's registry says owns it.
///
/// WHY the platform resolves it: the answer to "who fills the wallpaper slot"
/// is a property of what is installed, and the registry is built from the
/// installed packages' signed manifests. An app that kept its own table
/// would be able to hand a wallpaper to a program that never asked for it.
///
/// WHY a refusal says so and names nothing: when no package declared the
/// action, the platform has no answer to give.
fn dispatch_wallpaper(action: &str, payload: &str) -> bool {
    match std::content::intent_dispatch(std::content::IntentKind::Action, action, payload) {
        Ok(_) => {
            std::log("[GALLERY] The wallpaper was handed to the package that owns the slot.").ok();
            true
        }
        Err(_) => {
            std::log("[GALLERY] No app handles the wallpaper action; the wallpaper was not changed.").ok();
            false
        }
    }
}

/// Hands the media the user opened to the package that declared a handler for
/// its media type.
///
/// WHY the media type comes from the platform's index and not from the file's
/// name: the index read the document's own bytes when it could, and a name
/// that contradicts the bytes would otherwise send the document to the wrong
/// program.
fn dispatch_open_with(path: &str) -> bool {
    let mut raw = [0u8; 2048];
    let Some(record) = std::content::content_index_find_path(path, &mut raw) else {
        std::log("[GALLERY] The platform's index does not hold this document.").ok();
        return false;
    };
    let mut handler = [0u8; 64];
    let n = match std::content::intent_resolve(
        std::content::IntentKind::Mime,
        record.mime,
        &mut handler,
    ) {
        Ok(n) => n,
        Err(_) => {
            // WHY nothing is named: the platform refused the lookup because no
            // installed package declared a handler for this media type, and
            // offering a substitute would be a guess.
            std::log("[GALLERY] No app handles this file.").ok();
            return false;
        }
    };
    if n == 0 {
        std::log("[GALLERY] No app handles this file.").ok();
        return false;
    }
    let Ok(package) = core::str::from_utf8(&handler[..n]) else {
        std::log("[GALLERY] No app handles this file.").ok();
        return false;
    };
    // WHY the gallery refuses to dispatch to itself: this app's manifest
    // declares the image and video types it can list, and the registry resolves
    // to the first declaration. Dispatching would hand the document back to
    // this screen and claim another app opened it.
    if package == "org.interos.gallery" {
        std::log("[GALLERY] This gallery is the registered handler; no other app declared the format.").ok();
        return false;
    }
    match std::content::intent_dispatch(std::content::IntentKind::Mime, record.mime, path) {
        Ok(_) => {
            std::log("[GALLERY] The document was handed to the app that declared its type.").ok();
            true
        }
        Err(_) => {
            std::log("[GALLERY] The app that handles this file could not be launched.").ok();
            false
        }
    }
}

impl GalleryApp {
    pub const fn new() -> Self {
        Self {
            tab: GalleryTab::Photos,
            filter: Filter::All,
            counts: FilterCounts {
                all: 0,
                wallpapers: 0,
                photos: 0,
                videos: 0,
            },
            chip_labels: [[0u8; 28]; 4],
            chip_lens: [0usize; 4],
            grid_plan: GridPlan::EMPTY,
            delete_confirm: None,
            scan_state: ScanState::Loading,
            viewer_items: [Media::Photo(0); VIEWER_MAX_ITEMS],
            viewer_len: 0,
            viewer_index: 0,
            viewer_caption: [0u8; 48],
            viewer_caption_len: 0,
            viewer_position: [0u8; 16],
            viewer_position_len: 0,
            video_note: [0u8; 96],
            video_note_len: 0,
            open: None,
            show_info_overlay: false,
            show_wallpaper_sheet: false,
            detail_title: b"",
            detail_title_buf: [0u8; 48],
            detail_title_len: 0,
            detail_meta: [0u8; META_LINE_MAX],
            detail_meta_len: 0,
            subtitle: [0u8; 96],
            subtitle_len: 0,
            scroll: ScrollState::new(0, GRID_BOTTOM - GRID_TOP, 0),
            scan_line: [0u8; 96],
            scan_line_len: 0,
            image_note: [0u8; 72],
            image_note_len: 0,
            unreadable_line: [0u8; 128],
            unreadable_line_len: 0,
            catalogue_note: [0u8; 72],
            catalogue_note_len: 0,
            storage_items: [StorageMediaItem::EMPTY; MAX_STORAGE_ITEMS],
            storage_count: 0,
            video_player: None,
            gif_player: None,
            detail_rgba_len: 0,
            detail_w: 0,
            detail_h: 0,
            photo_fullscreen: false,
            photo_zoom: 1000,
            pan_x: 0,
            pan_y: 0,
            last_tap_tick: 0,
            last_tap_x: 0,
            last_tap_y: 0,
            launched_from_caller: false,
            opened_from_caller: false,
            last_intent_token: 0,
            toast_msg: [0u8; 48],
            toast_len: 0,
            toast_ticks: 0,
            toast_is_error: false,
            clock: [b' '; 5],
            clock_ok: false,
        }
    }

    /// Sets an ephemeral notification toast message.
    pub fn set_toast(&mut self, msg: &[u8], is_error: bool) {
        let len = msg.len().min(self.toast_msg.len());
        self.toast_msg[..len].copy_from_slice(&msg[..len]);
        self.toast_len = len;
        self.toast_ticks = 30;
        self.toast_is_error = is_error;
    }

    /// Checks if a caller (such as Camera or File Manager) dispatched an intent.
    pub fn handle_pending_intent(&mut self) -> bool {
        let mut buf = [0u8; 320];
        let n = match std::content::intent_pending(&mut buf) {
            Ok(n) => n,
            Err(_) => return false,
        };
        if n == 0 {
            return false;
        }
        let Some(pending) = std::content::parse_pending(&buf[..n]) else {
            return false;
        };
        // WHY the token is remembered: the pending slot is peeked, not taken,
        // so it stays readable until another dispatch replaces it. Without
        // this the gallery would re-open the same document on every pass.
        if pending.token == self.last_intent_token {
            return false;
        }
        self.last_intent_token = pending.token;
        std::log("[GALLERY] Received intent dispatch from caller.").ok();
        self.launched_from_caller = true;
        let payload = pending.payload;
        if payload.is_empty() {
            return true;
        }

        let payload_bytes = payload.as_bytes();
        for i in 0..self.storage_count {
            if &self.storage_items[i].path[..self.storage_items[i].path_len] == payload_bytes {
                self.opened_from_caller = true;
                open_media(self, Media::StorageItem(i));
                return true;
            }
        }

        let _ = std::content::content_index_refresh();
        let _ = self.rescan_storage();
        self.refresh_media_state();

        for i in 0..self.storage_count {
            if &self.storage_items[i].path[..self.storage_items[i].path_len] == payload_bytes {
                self.opened_from_caller = true;
                open_media(self, Media::StorageItem(i));
                return true;
            }
        }

        true
    }

    /// Hands the wallpaper the user chose to the package that owns the slot.
    ///
    /// WHY it dispatches and does not write the store itself: the wallpaper
    /// slot is the settings app's, and the platform's registry knows which
    /// package declared the action that fills it. The old code built the
    /// value and then dropped it on the floor, so the button did nothing at
    /// all -- the wallpaper never changed and nothing said so.
    ///
    /// WHY the payload is a path or a catalogue key and the target is part of
    /// the action: the settings app has to know which surface the user meant,
    /// and the surface is what the action names.
    pub fn apply_wallpaper_target(&mut self, lock: bool, home: bool) {
        let Some(media) = self.open else { return };
        let mut val = [0u8; 64];
        let val_len: usize = match media {
            Media::Wallpaper(idx) => {
                if idx < std::design::walls::SCENES.len() {
                    let k = std::design::walls::SCENES[idx].key;
                    let len = k.len().min(64);
                    val[..len].copy_from_slice(&k[..len]);
                    len
                } else {
                    0
                }
            }
            Media::StorageItem(idx) => {
                if idx < self.storage_count {
                    let item = &self.storage_items[idx];
                    let len = item.path_len.min(64);
                    val[..len].copy_from_slice(&item.path[..len]);
                    len
                } else {
                    0
                }
            }
            Media::Photo(idx) => {
                if idx < std::design::walls::SCENES.len() {
                    let k = std::design::walls::SCENES[idx].key;
                    let len = k.len().min(64);
                    val[..len].copy_from_slice(&k[..len]);
                    len
                } else {
                    0
                }
            }
        };

        if val_len == 0 {
            std::log("[GALLERY] There is no wallpaper to set.").ok();
            self.set_toast(b"No wallpaper to set", true);
            return;
        }
        let Ok(payload) = core::str::from_utf8(&val[..val_len]) else {
            std::log("[GALLERY] The wallpaper's name is not text; nothing was changed.").ok();
            self.set_toast(b"Invalid wallpaper name", true);
            return;
        };
        let mut dispatched = false;
        if home {
            dispatched |= dispatch_wallpaper(std::content::ACTION_SET_WALLPAPER, payload);
        }
        if lock {
            dispatched |= dispatch_wallpaper(std::content::ACTION_SET_LOCK_WALLPAPER, payload);
        }
        if dispatched {
            if home && lock {
                self.set_toast(b"Applied to Both Screens", false);
            } else if home {
                self.set_toast(b"Applied to Home Screen", false);
            } else if lock {
                self.set_toast(b"Applied to Lock Screen", false);
            }
        } else {
            std::log("[GALLERY] No app handles the wallpaper action; the wallpaper was not changed.").ok();
            self.set_toast(b"Failed to apply wallpaper", true);
        }
    }

    pub fn detail_title(&self) -> &[u8] {
        if self.detail_title_len > 0 {
            &self.detail_title_buf[..self.detail_title_len]
        } else {
            self.detail_title
        }
    }

    /// Rebuilds the gallery's list of the media the device holds.
    ///
    /// WHY the platform's index and not a directory scan of its own: the
    /// index is the device's one description of the documents it holds, and
    /// the file manager reads the same records. Two scans and two parsers
    /// would be two notions of what a file is, and the two would disagree
    /// about a file whose name and contents disagree.
    ///
    /// WHY the media type comes from the index: the platform read the
    /// document's own bytes when it could, so a document named `.jpg` that
    /// holds a PNG is shown as a PNG.
    pub fn rescan_storage(&mut self) -> bool {
        self.scan_state = ScanState::Loading;
        self.storage_count = 0;
        // The thumbnails below reuse the decode buffer, so a picture decoded
        // for the full-screen viewer is no longer there once the scan starts.
        self.detail_rgba_len = 0;
        self.detail_w = 0;
        self.detail_h = 0;
        // An animation draws into that same buffer, so it cannot outlive it.
        self.gif_player = None;
        let mut list_buf = [0u8; 4096];
        let Ok(bytes) = std::content::content_index_list(&mut list_buf) else {
            self.scan_state = ScanState::Error;
            std::log("[GALLERY] The platform's document index could not be read; the gallery shows nothing it cannot name.").ok();
            return false;
        };
        let payload = &list_buf[..bytes];
        for line in payload.split(|&b| b == b'\n') {
            if line.is_empty() || self.storage_count >= MAX_STORAGE_ITEMS {
                continue;
            }
            let Ok(text) = core::str::from_utf8(line) else { continue };
            let Some(record) = std::content::DocumentRecord::parse(text) else { continue };
            let name_bytes = record.path.rsplit('/').next().unwrap_or(&record.path);
            if name_bytes.is_empty() || !is_media_file(name_bytes.as_bytes()) {
                continue;
            }
            let is_video = record.mime.starts_with("video/");
            let mut item = StorageMediaItem::EMPTY;
            let nl = name_bytes.len().min(item.name.len());
            item.name[..nl].copy_from_slice(&name_bytes.as_bytes()[..nl]);
            item.name_len = nl;

            let pl = append(&mut item.path, 0, record.path.as_bytes());
            item.path_len = pl;
            item.size = record.length;
            // WHY the modification time is kept: the platform's index holds
            // it, and the sheet shows it with the source it came from.
            item.mtime = record.mtime;
            item.is_video = is_video;

            let mut fav_key = [0u8; 64];
            let mut kn = append(&mut fav_key, 0, b"gallery.fav.");
            kn = append(&mut fav_key, kn, &name_bytes.as_bytes()[..nl]);
            let mut val_buf = [0u8; 8];
            if let Ok(key_str) = core::str::from_utf8(&fav_key[..kn]) {
                if let Ok(vn) = std::settings_get(key_str, &mut val_buf) {
                    if vn > 0 && val_buf[0] == b'1' {
                        item.is_favourite = true;
                    }
                }
            }

            // WHY the tile colours are neutral now: they used to be
            // hashed from the file name, which produced a gradient that
            // looked like a preview of the photograph and was not one. A
            // stored image that can be decoded is drawn from its own pixels;
            // one that cannot gets a neutral placeholder and says so.
            item.primary_color = 0xFF1E293B;
            item.secondary_color = 0xFF0F172A;

            let slot = self.storage_count;
            if !is_video {
                let thumb =
                    decode_thumbnail(&item.path[..item.path_len], &item.name[..item.name_len]);
                unsafe {
                    STORAGE_THUMBS[slot] = thumb.unwrap_or(Thumbnail::EMPTY);
                }
            } else {
                let thumb =
                    decode_video_thumbnail(&item.path[..item.path_len], &item.name[..item.name_len]);
                unsafe {
                    STORAGE_THUMBS[slot] = thumb.unwrap_or(Thumbnail::EMPTY);
                }
            }

            self.storage_items[self.storage_count] = item;
            self.storage_count += 1;
        }
        self.scan_state = ScanState::Ready;
        true
    }

    /// Reads a document's own header and measures its dimensions.
    ///
    /// WHY the header and not the pixels: the dimensions are in the header,
    /// and a header is a few dozen bytes. The app can therefore say how big
    /// the document is without decoding it, and the sheet can say where the
    /// number came from.
    ///
    /// WHY the old build measured nothing: the resolution line under every
    /// document said "not measured", which is honest but leaves the sheet
    /// with nothing on it. A header is a measurement the platform's own
    /// decoders make, and this app can make it too.
    pub fn load_detail_image(&mut self, idx: usize) {
        self.detail_rgba_len = 0;
        self.detail_w = 0;
        self.detail_h = 0;
        // The animation borrows the file scratch, which this function is
        // about to overwrite, so drop it before the read.
        self.gif_player = None;
        if idx >= self.storage_count {
            return;
        }
        if self.storage_items[idx].is_video {
            return;
        }
        let mut path_buf = [0u8; 64];
        let path_len = self.storage_items[idx].path_len.min(64);
        path_buf[..path_len].copy_from_slice(&self.storage_items[idx].path[..path_len]);
        let mut name_buf = [0u8; 48];
        let name_len = self.storage_items[idx].name_len.min(48);
        name_buf[..name_len].copy_from_slice(&self.storage_items[idx].name[..name_len]);
        let Ok(path) = core::str::from_utf8(&path_buf[..path_len]) else {
            return;
        };
        let Ok(handle) = std::fs_open(path, std::FS_READ) else {
            std::log("[GALLERY] The document could not be opened to read its header.").ok();
            return;
        };
        let read = {
            let buf = unsafe { &mut *core::ptr::addr_of_mut!(FILE_SCRATCH) };
            std::fs_read(handle, buf)
        };
        let _ = std::fs_close(handle);
        let Ok(n) = read else {
            std::log("[GALLERY] The document's header could not be read.").ok();
            return;
        };
        let data = unsafe { &*core::ptr::addr_of!(FILE_SCRATCH) };
        if let Some((w, h)) = measure_image_header(&data[..n], &name_buf[..name_len]) {
            self.storage_items[idx].width = w;
            self.storage_items[idx].height = h;
            self.storage_items[idx].has_dimensions = true;
            self.detail_w = w;
            self.detail_h = h;
        }
        // A file longer than the read buffer arrives truncated, and a decoder
        // handed a truncated document would either refuse it (correct) or, at
        // worst, decode a partial picture as if it were whole. Refuse decode here
        // by size while preserving the real header dimensions measured above.
        if self.storage_items[idx].size > FILE_SCRATCH_LEN as u64 {
            std::log("[GALLERY] The document is larger than the gallery's decode buffer; showing the thumbnail instead.").ok();
            return;
        }
        // An animated GIF advances frame by frame into the shared canvas. A
        // still GIF, and every other image, keeps the one-shot path below.
        //
        // WHY the source borrow is explicitly `'static`: the animation state
        // outlives this call and points into the file scratch, so the read
        // above is the last write to that buffer until the viewer closes.
        let source: &'static [u8] = unsafe {
            core::slice::from_raw_parts(
                core::ptr::addr_of!(FILE_SCRATCH).cast::<u8>(),
                FILE_SCRATCH_LEN,
            )
        };
        if let Ok(info) = std::image::gif_animation_info(&source[..n]) {
            if info.frame_count > 1 {
                let required = (info.width as usize)
                    .saturating_mul(info.height as usize)
                    .saturating_mul(4);
                if required <= DECODE_SCRATCH_LEN {
                    if let Ok(mut animation) = std::image::GifAnimation::new(&source[..n]) {
                        let (canvas, restore) = unsafe {
                            (
                                &mut *core::ptr::addr_of_mut!(DECODE_SCRATCH),
                                &mut *core::ptr::addr_of_mut!(GIF_RESTORE_SCRATCH),
                            )
                        };
                        canvas[..required].fill(0);
                        if let Ok(frame) = animation.decode_next(canvas, restore) {
                            self.detail_w = info.width;
                            self.detail_h = info.height;
                            self.detail_rgba_len = required;
                            self.storage_items[idx].width = info.width;
                            self.storage_items[idx].height = info.height;
                            self.storage_items[idx].has_dimensions = true;
                            self.gif_player = Some(GifPlayerState {
                                animation,
                                next_frame_ms: gif_frame_deadline(frame.delay_cs),
                                remaining_loops: info.loop_count,
                            });
                            std::log("[GALLERY] Animated GIF opened; frames advance from their stored delays.").ok();
                            return;
                        }
                    }
                }
            }
        }

        let decoded = {
            let buf = unsafe { &mut *core::ptr::addr_of_mut!(DECODE_SCRATCH) };
            decode_image(&data[..n], &name_buf[..name_len], buf)
        };
        if let Ok((w, h, len)) = decoded {
            self.detail_w = w;
            self.detail_h = h;
            self.detail_rgba_len = len;
            self.storage_items[idx].width = w;
            self.storage_items[idx].height = h;
            self.storage_items[idx].has_dimensions = true;
        }
    }

    /// The number of entries the Photos tab holds, wallpapers included.
    ///
    /// WHY this is not the photo count: the grid indexes wallpapers first,
    /// so the grid's length has to include them. The number of photographs
    /// on the device is `device_photos_count`.
    pub fn photos_count(&self) -> usize {
        let mut count = walls::SCENES.len() + PHOTOS.len();
        for i in 0..self.storage_count {
            if !self.storage_items[i].is_video {
                count += 1;
            }
        }
        count
    }

    /// The number of photographs on the device, not counting wallpapers.
    ///
    /// WHY this is separate: the header subtitle counts wallpapers and
    /// photographs in one sentence, and the old code passed it the wallpapers
    /// as well, so the two numbers counted the same things. The honest empty
    /// state -- "no photographs on this device" -- was also unreachable,
    /// because the grid always held the built-in wallpapers.
    pub fn device_photos_count(&self) -> usize {
        let mut count = PHOTOS.len();
        for i in 0..self.storage_count {
            if !self.storage_items[i].is_video {
                count += 1;
            }
        }
        count
    }

    /// Rebuilds the header subtitle from the media the destination in front holds.
    ///
    /// WHY this is not left at its boot value: the subtitle is a count of the
    /// media list, and the list changes when the user deletes a document. A
    /// sentence built once would keep quoting a photo the grid no longer has,
    /// which is exactly the kind of stale number the truth contract forbids.
    ///
    /// WHY it is built per tab: the same run used to quote the wallpaper and
    /// photo counts on all four destinations, so the Albums and Screenshots
    /// screens announced a timeline the user was not looking at -- the header
    /// naming one screen while the grid under it held another. Each arm counts
    /// the set its own grid paints, from the same functions that grid calls.
    pub fn refresh_subtitle(&mut self) {
        let photos = self.device_photos_count();
        let videos = self.videos_count();
        let screenshots = self.screenshots_count();
        let buf = &mut self.subtitle;
        self.subtitle_len = match self.tab {
            GalleryTab::Photos => build_subtitle(buf, walls::SCENES.len(), photos),
            GalleryTab::Videos => {
                let n = append_u64(buf, 0, videos as u64);
                append(
                    buf,
                    n,
                    if videos == 1 {
                        b" video on this device"
                    } else {
                        b" videos on this device"
                    },
                )
            }
            GalleryTab::Albums => {
                let n = append_u64(buf, 0, ALBUM_CELLS as u64);
                append(
                    buf,
                    n,
                    if ALBUM_CELLS == 1 {
                        b" album on this device"
                    } else {
                        b" albums on this device"
                    },
                )
            }
            GalleryTab::Screenshots => {
                let n = append_u64(buf, 0, screenshots as u64);
                append(
                    buf,
                    n,
                    if screenshots == 1 {
                        b" screenshot on this device"
                    } else {
                        b" screenshots on this device"
                    },
                )
            }
        };
    }

    /// Moves to a destination and re-states the header for it.
    ///
    /// WHY the assignment is not left inline: the subtitle is now a function of
    /// the tab, so every site that changes the tab without rebuilding it would
    /// paint the previous destination's counts above the new one.
    pub fn select_tab(&mut self, tab: GalleryTab) {
        self.tab = tab;
        self.refresh_subtitle();
    }

    /// Rebuilds the four counts and the chip labels that carry them.
    ///
    /// WHY the labels are built here and not in the renderer: the renderer runs
    /// once per pixel, and formatting "Photos 3" at every pixel of a chip would
    /// format the same number tens of thousands of times a frame. The counts are
    /// measured from the same arrays the grid is planned from, so a chip cannot
    /// promise a set the grid does not hold.
    pub fn refresh_counts(&mut self) {
        self.counts = filter_counts(walls::SCENES.len(), self.device_photos_count(), self.videos_count());
        for index in 0..4 {
            let filter = Filter::from_index(index);
            self.chip_lens[index] =
                write_filter_label(filter, self.counts, &mut self.chip_labels[index]);
        }
    }

    /// Reads the stored filter. An absent or unreadable value selects All.
    pub fn load_filter(&mut self) {
        let mut buf = [0u8; 8];
        if let Ok(n) = std::settings_get(FILTER_KEY, &mut buf) {
            self.filter = filter_from_setting(&buf[..n]);
        }
    }

    /// Stores the selected filter.
    ///
    /// WHY the failure is logged and not shown as an error toast: the filter
    /// still applies to this session; only its persistence failed, and a toast
    /// on every chip tap would report a store the user never asked about.
    pub fn save_filter(&mut self) {
        let byte = [self.filter.setting_byte()];
        if std::settings_set(FILTER_KEY, &byte).is_err() {
            std::log("[GALLERY] The filter could not be stored; it applies to this session.").ok();
        }
    }

    /// Rebuilds the grid plan for the selected filter.
    pub fn rebuild_plan(&mut self) {
        self.grid_plan = GridPlan::build(
            walls::SCENES.len(),
            PHOTOS.len(),
            &self.storage_items[..self.storage_count],
            self.filter,
        );
    }

    /// Brings counts, plan, subtitle and scroll in step with the media list.
    pub fn refresh_media_state(&mut self) {
        self.refresh_counts();
        self.rebuild_plan();
        self.refresh_subtitle();
        self.sync_scroll();
    }

    /// Applies a filter and persists it.
    pub fn apply_filter(&mut self, filter: Filter) {
        self.filter = filter;
        self.save_filter();
        self.refresh_media_state();
        self.reset_scroll();
    }

    /// Fills the viewer's swipe list from the plan, or from the active set when
    /// the item was opened from a tab the plan does not describe.
    pub fn rebuild_viewer_items(&mut self, media: Media) {
        self.viewer_len = 0;
        for entry in self.grid_plan.entries[..self.grid_plan.entry_count].iter() {
            if self.viewer_len >= VIEWER_MAX_ITEMS {
                break;
            }
            self.viewer_items[self.viewer_len] = *entry;
            self.viewer_len += 1;
        }
        if let Some(position) = self.viewer_items[..self.viewer_len]
            .iter()
            .position(|entry| *entry == media)
        {
            self.viewer_index = position;
            return;
        }

        // The plan does not hold this item (a video opened from the Videos tab
        // under the Photos filter, say). The list then holds the real set it
        // came from, never a padded copy of the plan.
        self.viewer_len = 0;
        if let Media::StorageItem(idx) = media {
            if idx < self.storage_count && self.storage_items[idx].is_video {
                for i in 0..self.storage_count {
                    if self.storage_items[i].is_video && self.viewer_len < VIEWER_MAX_ITEMS {
                        self.viewer_items[self.viewer_len] = Media::StorageItem(i);
                        self.viewer_len += 1;
                    }
                }
            }
        }
        if self.viewer_len == 0 {
            self.viewer_items[0] = media;
            self.viewer_len = 1;
        }
        self.viewer_index = self.viewer_items[..self.viewer_len]
            .iter()
            .position(|entry| *entry == media)
            .unwrap_or(0);
    }

    /// Rebuilds the caption and the "n of m" line the viewer shows.
    pub fn refresh_viewer_label(&mut self) {
        // The title may borrow `self.detail_title` or the app's own buffer, so
        // it is copied out before the caption buffer is written.
        let mut title_buf = [0u8; 48];
        let n = {
            let title = self.detail_title();
            let len = title.len().min(title_buf.len());
            title_buf[..len].copy_from_slice(&title[..len]);
            len
        };
        let n = n.min(self.viewer_caption.len());
        self.viewer_caption[..n].copy_from_slice(&title_buf[..n]);
        self.viewer_caption_len = n;
        let mut buf = [0u8; 16];
        let mut len = append_u64(&mut buf, 0, (self.viewer_index + 1) as u64);
        len = append(&mut buf, len, b" of ");
        len = append_u64(&mut buf, len, self.viewer_len as u64);
        let len = len.min(self.viewer_position.len());
        self.viewer_position[..len].copy_from_slice(&buf[..len]);
        self.viewer_position_len = len;
    }

    /// Shows the viewer item at `index`.
    pub fn show_viewer_index(&mut self, index: usize) {
        if index >= self.viewer_len {
            return;
        }
        self.viewer_index = index;
        let media = self.viewer_items[index];
        self.open = Some(media);
        self.present_media(media);
        self.refresh_viewer_label();
    }

    /// Moves the viewer one item, without wrapping past either end.
    pub fn step_viewer(&mut self, forward: bool) -> bool {
        let Some(next) = viewer_step_index(self.viewer_index, self.viewer_len, forward) else {
            return false;
        };
        self.photo_zoom = 1000;
        self.pan_x = 0;
        self.pan_y = 0;
        // A handoff note belongs to the item that was tapped, not to its
        // neighbour. Swiping does not attempt a handoff, so it starts clear.
        self.video_note_len = 0;
        self.show_viewer_index(next);
        true
    }

    /// Puts the viewer's zoom and pan back to the fitted picture.
    pub fn reset_viewer_transform(&mut self) {
        self.photo_zoom = 1000;
        self.pan_x = 0;
        self.pan_y = 0;
    }

    /// The source dimensions the viewer maps its pixels through.
    ///
    /// WHY the decoded length decides and not `detail_w`: a document's header
    /// records dimensions even when its pixels were too large to decode, and a
    /// viewer that mapped into a buffer nobody wrote would sample stale bytes.
    pub fn viewer_source_size(&self, media: Media) -> (usize, usize) {
        match media {
            Media::Wallpaper(_) => (W, H),
            Media::Photo(_) => (W, H),
            Media::StorageItem(idx) => {
                if idx < self.storage_count {
                    if self.detail_rgba_len > 0 && self.detail_w > 0 && self.detail_h > 0 {
                        (self.detail_w as usize, self.detail_h as usize)
                    } else {
                        let thumb = unsafe { STORAGE_THUMBS[idx] };
                        if thumb.valid {
                            (THUMB_W, THUMB_H)
                        } else {
                            (0, 0)
                        }
                    }
                } else {
                    (0, 0)
                }
            }
        }
    }

    /// Applies a pan to the zoomed viewer, clamped so no gap opens at an edge.
    pub fn pan_viewer(&mut self, dx: i32, dy: i32) {
        let Some(media) = self.open else { return };
        let (src_w, src_h) = self.viewer_source_size(media);
        let (fit_w, fit_h) = fit_size(W, H, src_w, src_h);
        let (limit_x, limit_y) = viewer_pan_limit(W, H, fit_w, fit_h, self.photo_zoom);
        self.pan_x = clamp_pan_value(self.pan_x.saturating_add(dx), limit_x);
        self.pan_y = clamp_pan_value(self.pan_y.saturating_add(dy), limit_y);
    }

    /// Sets a new zoom and clamps the pan it may no longer allow.
    pub fn zoom_viewer(&mut self, zoom: u32) {
        self.photo_zoom = clamp_viewer_zoom(zoom);
        let Some(media) = self.open else { return };
        let (src_w, src_h) = self.viewer_source_size(media);
        let (fit_w, fit_h) = fit_size(W, H, src_w, src_h);
        let (limit_x, limit_y) = viewer_pan_limit(W, H, fit_w, fit_h, self.photo_zoom);
        self.pan_x = clamp_pan_value(self.pan_x, limit_x);
        self.pan_y = clamp_pan_value(self.pan_y, limit_y);
    }

    /// Opens a document in the inspection view, reading its real state.
    pub fn present_media(&mut self, media: Media) {
        self.show_info_overlay = false;
        self.show_wallpaper_sheet = false;
        match media {
            Media::Wallpaper(idx) => {
                self.video_player = None;
                self.gif_player = None;
                self.video_note_len = 0;
                self.detail_title_len = 0;
                let scene = &walls::SCENES[idx];
                self.detail_title = scene.name;
                let home = stored_scene_key("ui.wallpaper.home");
                let lock = stored_scene_key("ui.wallpaper.lock");
                self.detail_meta_len = build_applied_label(scene, home, lock, &mut self.detail_meta);
                std::log("[GALLERY] Wallpaper opened in inspection view.").ok();
            }
            Media::Photo(idx) => {
                self.video_player = None;
                self.gif_player = None;
                self.video_note_len = 0;
                self.detail_title_len = 0;
                if let Some(photo) = PHOTOS.get(idx) {
                    self.detail_title = photo.title.as_bytes();
                    let mut n = append(&mut self.detail_meta, 0, b"Photo, ");
                    n = append(&mut self.detail_meta, n, photo.date.as_bytes());
                    n = append(&mut self.detail_meta, n, b", ");
                    self.detail_meta_len = append(&mut self.detail_meta, n, photo.meta.as_bytes());
                }
            }
            Media::StorageItem(idx) => {
                if idx >= self.storage_count {
                    return;
                }
                let item = self.storage_items[idx];
                self.detail_title_buf = item.name;
                self.detail_title_len = item.name_len;
                self.detail_title = b"";
                if item.is_video {
                    // WHY no player is created here: this build has no video
                    // decoder, and the old inline player advanced a position
                    // over a surface it never decoded a frame into. A video is
                    // handed to the package that declared its format instead;
                    // when none can take it, the viewer says exactly that and
                    // shows no invented frame.
                    self.video_player = None;
                    self.gif_player = None;
                    self.detail_meta_len = document_meta_line(
                        MetaSubject::Video,
                        None,
                        Some(item.size),
                        None,
                        &mut self.detail_meta,
                    );
                    // A note from a failed handoff names the format's own
                    // handler; one opened without a handoff (caller intent,
                    // or a swipe from an earlier item) gets the plain measured
                    // reason instead of a stale format name.
                    if self.video_note_len == 0 {
                        note_video(
                            self,
                            b"This build has no video decoder; no frame is shown.",
                        );
                    }
                    std::log("[GALLERY] Storage video opened; no frame can be decoded.").ok();
                } else {
                    self.video_player = None;
                    self.video_note_len = 0;
                    self.gif_player = None;
                    self.load_detail_image(idx);
                    let frames = self
                        .gif_player
                        .as_ref()
                        .map(|player| player.animation.info().frame_count);
                    let measured = if self.detail_w > 0 && self.detail_h > 0 {
                        Some((self.detail_w, self.detail_h))
                    } else {
                        None
                    };
                    self.detail_meta_len = document_meta_line(
                        if self.gif_player.is_some() {
                            MetaSubject::AnimatedGif
                        } else {
                            MetaSubject::Photo
                        },
                        measured,
                        Some(item.size),
                        frames,
                        &mut self.detail_meta,
                    );
                    std::log("[GALLERY] Storage photo opened in inspection view.").ok();
                }
            }
        }
    }

    /// The number of rows the current tab's grid holds.
    ///
    /// WHY it is measured and not a constant: the grid holds what the device
    /// holds, and a fixed row count would either clip a long library or
    /// leave an empty band under a short one.
    pub fn grid_rows(&self) -> usize {
        match self.tab {
            // WHY the plan's row count: a timeline holds section headings and
            // media rows of two different heights, so the old "items / 3" count
            // named a grid the plan does not lay out.
            GalleryTab::Photos => self.grid_plan.row_count,
            GalleryTab::Videos => grid_row_count(self.videos_count(), 2),
            GalleryTab::Albums => 2,
            GalleryTab::Screenshots => grid_row_count(self.screenshots_count(), 3),
        }
    }

    /// The height of the grid's content, which is what the scroll moves over.
    pub fn grid_content_height(&self) -> usize {
        match self.tab {
            GalleryTab::Photos => self.grid_plan.content_h,
            GalleryTab::Videos => self.grid_rows() * VIDEO_ROW_H,
            // WHY the stride is derived here too: the scroll travels over the
            // content the grid actually lays out, so a taller card has to mean
            // a longer grid or the bottom row would sit past the travel limit.
            GalleryTab::Albums => self.grid_rows() * gallery::album_stride_at(gallery::draw_level()),
            _ => self.grid_rows() * ROW_STRIDE,
        }
    }

    /// Scrolls the grid.
    pub fn scroll_by(&mut self, dy: i32) -> bool {
        let before = self.scroll.offset;
        let mut scroll = ScrollState::new(
            self.grid_content_height(),
            GRID_BOTTOM - GRID_TOP,
            self.scroll.offset,
        );
        scroll.apply_drag(dy);
        self.scroll = scroll;
        self.scroll.offset != before
    }

    /// Puts the grid back at the top.
    pub fn reset_scroll(&mut self) {
        self.scroll = ScrollState::new(0, GRID_BOTTOM - GRID_TOP, 0);
    }

    /// Brings the scroll state back in step with what the grid now holds.
    ///
    /// WHY the content height is rebuilt: the library changed, so the scroll
    /// has to be told how long the content is, or it would keep a position
    /// that points past the end.
    pub fn sync_scroll(&mut self) {
        self.scroll = ScrollState::new(
            self.grid_content_height(),
            GRID_BOTTOM - GRID_TOP,
            self.scroll.offset,
        );
    }

    /// Puts the grid back in step with a text size that has just moved.
    ///
    /// WHY the scroll is re-solved and not rebuilt from zero: the album rows
    /// are taller or shorter than they were, so the content length changes
    /// while the reader is looking at it. Keeping the pixel offset they were
    /// at and clamping it to the new extent is what the SDK's scroll state is
    /// for; starting over would throw them back to the top of the grid.
    pub fn relayout_for_rung(&mut self) {
        self.sync_scroll();
    }

    pub fn photo_at(&self, mut index: usize) -> Option<Media> {
        if index < walls::SCENES.len() {
            return Some(Media::Wallpaper(index));
        }
        index -= walls::SCENES.len();
        if index < PHOTOS.len() {
            return Some(Media::Photo(index));
        }
        index -= PHOTOS.len();
        let mut photo_seen = 0;
        for i in 0..self.storage_count {
            if !self.storage_items[i].is_video {
                if photo_seen == index {
                    return Some(Media::StorageItem(i));
                }
                photo_seen += 1;
            }
        }
        None
    }

    pub fn videos_count(&self) -> usize {
        let mut count = 0;
        for i in 0..self.storage_count {
            if self.storage_items[i].is_video {
                count += 1;
            }
        }
        count
    }

    pub fn video_at(&self, index: usize) -> Option<usize> {
        let mut video_seen = 0;
        for i in 0..self.storage_count {
            if self.storage_items[i].is_video {
                if video_seen == index {
                    return Some(i);
                }
                video_seen += 1;
            }
        }
        None
    }

    pub fn screenshots_count(&self) -> usize {
        let mut count = 0;
        for i in 0..self.storage_count {
            let item = &self.storage_items[i];
            if item.name[..item.name_len].starts_with(b"screenshot_") {
                count += 1;
            }
        }
        count
    }

    pub fn screenshot_at(&self, index: usize) -> Option<usize> {
        let mut seen = 0;
        for i in 0..self.storage_count {
            let item = &self.storage_items[i];
            if item.name[..item.name_len].starts_with(b"screenshot_") {
                if seen == index {
                    return Some(i);
                }
                seen += 1;
            }
        }
        None
    }

    pub fn album_count(&self, album_idx: usize) -> usize {
        match album_idx {
            0 => {
                let mut c = 0;
                for i in 0..self.storage_count {
                    let it = &self.storage_items[i];
                    if !it.is_video && !it.name[..it.name_len].starts_with(b"screenshot_") {
                        c += 1;
                    }
                }
                c
            }
            1 => self.screenshots_count(),
            2 => {
                let mut c = 0;
                for i in 0..self.storage_count {
                    let it = &self.storage_items[i];
                    let p = &it.path[..it.path_len];
                    if p.starts_with(b"/storage/pictures") || p.starts_with(b"/storage/videos") {
                        c += 1;
                    }
                }
                c
            }
            3 => walls::SCENES.len(),
            _ => 0,
        }
    }
}

// -----------------------------------------------------------------------------
// Vector Pictogram Engines (one rounded line family, 24-grid geometry)
// -----------------------------------------------------------------------------

/// Empty-state picture frame pictogram (frame + sun + ridge).
fn empty_frame(x: usize, y: usize, cx: usize, cy: usize) -> bool {
    let dx = x as isize - cx as isize;
    let dy = y as isize - cy as isize;
    if dx.abs() <= 60 && dy.abs() <= 48 {
        if dx.abs() >= 57 || dy.abs() >= 45 {
            return true;
        }
        let sun_dx = dx + 22;
        let sun_dy = dy + 16;
        if sun_dx * sun_dx + sun_dy * sun_dy <= 36 {
            return true;
        }
        if dy >= -6 && dy <= 40 {
            let m1 = (dx + 12).abs() * 2 <= (dy + 10) * 3;
            let m2 = (dx - 26).abs() * 2 <= (dy - 4) * 3;
            if m1 || m2 {
                return true;
            }
        }
    }
    false
}

/// Vector icon for the Photos tab (small picture frame).
fn tab_photos_icon(x: usize, y: usize, cx: usize, cy: usize) -> bool {
    let dx = x as isize - cx as isize;
    let dy = y as isize - cy as isize;
    if dx.abs() <= 12 && dy.abs() <= 10 {
        if dx.abs() >= 10 || dy.abs() >= 8 {
            return true;
        }
        if (dx + 5).abs() <= 2 && (dy + 3).abs() <= 2 {
            return true;
        }
        if dy >= 0 && dy <= 6 && (dx - 2).abs() <= dy {
            return true;
        }
    }
    false
}

/// Vector icon for the Albums tab (stacked album cards).
fn tab_albums_icon(x: usize, y: usize, cx: usize, cy: usize) -> bool {
    let dx = x as isize - cx as isize;
    let dy = y as isize - cy as isize;
    let front = (dx >= -8 && dx <= 10 && (dy == -6 || dy == 10))
        || (dy >= -6 && dy <= 10 && (dx == -8 || dx == 10));
    let back = (dx >= -12 && dx <= 6 && dy == -10)
        || (dy >= -10 && dy <= 6 && dx == -12);
    front || back
}

/// Vector icon for the Places tab (map pin marker).
fn tab_places_icon(x: usize, y: usize, cx: usize, cy: usize) -> bool {
    let dx = x as isize - cx as isize;
    let dy = y as isize - cy as isize;
    if dy <= 2 {
        let r2 = dx * dx + (dy + 3) * (dy + 3);
        if r2 <= 81 && r2 >= 25 {
            return true;
        }
    } else if dy <= 11 && dx.abs() <= (11 - dy) {
        return true;
    }
    false
}

/// Back chevron stroke (`half` px tall), apex pointing left, centred on (cx, cy).
fn chevron_left(x: usize, y: usize, cx: usize, cy: usize, half: isize) -> bool {
    let dx = (x as isize) - (cx as isize);
    let dy = (y as isize) - (cy as isize);
    let d = dy.abs();
    dx <= 0 && d <= half && (dx + d).abs() <= 2
}

// -----------------------------------------------------------------------------
// Wallpaper rendering.
//
// The catalogue is the one image source this guest genuinely owns, so the whole
// viewer is built over it: `walls::scene_pixel` is the same function the
// compositor uses for the lock and home surfaces, which means a pixel shown
// here is the pixel the shell draws, computed from the traced scene data and
// not from anything this app invented.
// -----------------------------------------------------------------------------
/// The row of the 720x1440 wallpaper frame a square crop starts on.
///
/// WHY derived from the scene's own band stops rather than the frame's middle:
/// the artwork's interest runs from the far ridge to the foreground, so a square
/// window centred on the midpoint between them shows the most of it. A fixed
/// window would cut the ridge off one scene and the foreground off another.
fn crop_origin_y(scene: &walls::Scene) -> usize {
    let mid = ((scene.horizon_y as usize + scene.rock_y as usize) * H) / (2 * walls::SCENE_REF_H);
    mid.saturating_sub(W / 2).min(H - W)
}

/// The wallpaper's own pixel for surface pixel `(x, y)` inside `rect`.
///
/// WHY the coordinates are projected onto the 720x1440 frame: that is the frame
/// the scene tables were traced for and the one the compositor draws, so
/// `scene_pixel` resolves exactly the artwork's pixel and the thumbnail, the
/// inspector and the lock screen agree. The `.min` clamps are belt-and-braces:
/// `rect` is inside the surface, so the projection cannot leave it, but a
/// rounding edge must not index past the frame either.
fn scene_pixel_in(scene: &walls::Scene, x: usize, y: usize, rect: Rect, crop_y: usize) -> u32 {
    let sx = (x - rect.x) * W / rect.w;
    let sy = crop_y + (y - rect.y) * W / rect.h;
    walls::scene_pixel(
        scene,
        sx.min(W - 1),
        sy.min(H - 1),
        W,
        H,
    )
}

/// The whole wallpaper frame, fitted into `rect`.
fn scene_fit(scene: &walls::Scene, x: usize, y: usize, rect: Rect) -> u32 {
    let sx = (x - rect.x) * W / rect.w;
    let sy = (y - rect.y) * H / rect.h;
    walls::scene_pixel(scene, sx.min(W - 1), sy.min(H - 1), W, H)
}

// -----------------------------------------------------------------------------
// Grid cell: photo records carry their own colours
// -----------------------------------------------------------------------------
#[inline(always)]
fn blend_argb(top: u32, bottom: u32, t: usize) -> u32 {
    let tr = ((top >> 16) & 0xFF) as isize;
    let tg = ((top >> 8) & 0xFF) as isize;
    let tb = (top & 0xFF) as isize;
    let br = ((bottom >> 16) & 0xFF) as isize;
    let bg = ((bottom >> 8) & 0xFF) as isize;
    let bb = (bottom & 0xFF) as isize;
    let ri = tr + (br - tr) * t as isize / 255;
    let gi = tg + (bg - tg) * t as isize / 255;
    let bi = tb + (bb - tb) * t as isize / 255;
    0xFF000000
        | ((ri.clamp(0, 255) as u32) << 16)
        | ((gi.clamp(0, 255) as u32) << 8)
        | (bi.clamp(0, 255) as u32)
}

/// One grid cell holding a wallpaper.
///
/// WHY the cell's top is a parameter: the grid scrolls, and a cell drawn at a
/// fixed height would sit still while the grid moved under it.
fn wallpaper_cell_pixel(x: usize, y: usize, index: usize, col: usize, y0: usize) -> u32 {
    let scene = &walls::SCENES[index];
    let rect = Rect::new(COL_X[col], y0, CELL, CELL);
    let Some(shape) = draw_rounded_rect(x, y, rect, radius::SMALL, THEME.surface_container, Some(THEME.border), 1) else {
        return THEME.surface;
    };
    if shape == THEME.border {
        return THEME.border;
    }
    // The image area is the cell minus its caption strip, and it is tested with
    // the same rounded-rectangle rasteriser so the artwork is clipped by the
    // card's corners rather than painting over them.
    let image = Rect::new(rect.x, rect.y, rect.w, rect.h - CAPTION_H);
    if draw_rounded_rect(x, y, image, radius::SMALL, THEME.surface_container, None, 0).is_some() {
        return scene_pixel_in(scene, x, y, image, crop_origin_y(scene));
    }
    let caption = Rect::new(rect.x, rect.y + rect.h - CAPTION_H, rect.w, CAPTION_H);
    if caption.contains(x, y) {
        if let Some(c) = text_centered(
            x,
            y,
            caption.x,
            caption.y + CAPTION_INSET,
            caption.w,
            1,
            scene.name,
            THEME.on_surface,
            THEME.surface_container,
        ) {
            return c;
        }
        return THEME.surface_container;
    }
    THEME.surface_container
}

/// One grid cell holding a photo-ledger record.
fn photo_cell_pixel(x: usize, y: usize, idx: usize, col: usize, y0: usize) -> u32 {
    let Some(photo) = PHOTOS.get(idx) else {
        return THEME.surface;
    };
    let x0 = COL_X[col];
    let Some(shape) = draw_rounded_rect(
        x,
        y,
        Rect::new(x0, y0, CELL, CELL),
        radius::SMALL,
        THEME.surface_container,
        Some(THEME.border),
        1,
    ) else {
        return THEME.surface;
    };
    if shape == THEME.border {
        return THEME.border;
    }
    let t = ((y - y0) * 255 / CELL.max(1)).min(255);
    blend_argb(photo.primary_color, photo.secondary_color, t)
}

fn storage_cell_pixel(x: usize, y: usize, app: &GalleryApp, idx: usize, col: usize, y0: usize) -> u32 {
    if idx >= app.storage_count {
        return THEME.surface;
    }
    let item = &app.storage_items[idx];
    let x0 = COL_X[col];
    let rect = Rect::new(x0, y0, CELL, CELL);
    let Some(shape) = draw_rounded_rect(
        x,
        y,
        rect,
        radius::SMALL,
        THEME.surface_container,
        Some(THEME.border),
        1,
    ) else {
        return THEME.surface;
    };
    if shape == THEME.border {
        return THEME.border;
    }

    let card_img_h = CELL - CAPTION_H;
    if y < y0 + card_img_h {
        // WHY the tile is drawn from the file's own pixels: the fill used
        // to be a gradient whose colours were hashed from the file name.
        // That looked like a preview of the photograph and was not one.
        // Now a stored image the gallery could decode is drawn from its
        // decoded thumbnail, and one it could not is drawn as a neutral
        // placeholder that says so.
        let thumb = unsafe { STORAGE_THUMBS[idx] };
        // WHY the picture is letterboxed: the image area is wider than it is
        // tall, and stretching a portrait capture across all of it squashed
        // the screen sideways. The thumbnail keeps the file's own aspect and
        // is centred, and the tile's background shows beside it.
        let inner_w = CELL - 2;
        let inner_h = card_img_h.saturating_sub(2);
        let (img_w, img_h) = thumb.fitted_size(inner_w, inner_h);
        let img_x0 = x0 + 1 + (inner_w - img_w) / 2;
        let img_y0 = y0 + 1 + (inner_h - img_h) / 2;
        let grad = if thumb.valid
            && x >= img_x0
            && x < img_x0 + img_w
            && y >= img_y0
            && y < img_y0 + img_h
        {
            thumb
                .sample(
                    (x - img_x0) * THUMB_W / img_w.max(1),
                    (y - img_y0) * THUMB_H / img_h.max(1),
                )
                .unwrap_or(THEME.surface_container)
        } else if (x - x0) < 1 || (x - x0) >= CELL - 1 || (y - y0) < 1 || (y - y0) >= card_img_h - 1 {
            THEME.border
        } else {
            THEME.surface_container
        };

        // WHY this label exists at all: the comment above has always claimed
        // the placeholder "says so", but nothing was ever painted on it, so a
        // file the gallery could not decode was an unlabelled blank tile. The
        // label is centred in the image area -- not in the caption strip,
        // which already names the file -- and `text_centered` measures the
        // drawn run, so 75px of ink cannot reach the card's rounded edge.
        //
        // WHY it is eligible only for an empty thumbnail and not for a video:
        // `Thumbnail::sample` answers `None` exactly when no image was
        // decoded, which is the placeholder's own condition. A video has no
        // thumbnail by design and already carries its play control in the
        // middle of this area, so a label there would be painted under the
        // control and would describe the wrong absence.
        if !thumb.valid && !item.is_video {
            if let Some(c) = text_centered(
                x,
                y,
                x0 + 1,
                y0 + (card_img_h.saturating_sub(font::line_height(1))) / 2,
                CELL - 2,
                1,
                b"No preview",
                THEME.on_surface_variant,
                THEME.surface_container,
            ) {
                return c;
            }
        }

        if item.is_favourite && x >= x0 + CELL - 28 && x < x0 + CELL - 8 && y >= y0 + 8 && y < y0 + 28 {
            let cx = x0 + CELL - 18;
            let cy = y0 + 18;
            let dx = (x as isize - cx as isize).abs();
            let dy = (y as isize - cy as isize).abs();
            if dx * dx + dy * dy <= 36 {
                return THEME.warning;
            }
        }

        if item.is_video {
            let cx = x0 + CELL / 2;
            let cy = y0 + card_img_h / 2;
            let dx = x as isize - cx as isize;
            let dy = y as isize - cy as isize;
            if dx >= -8 && dx <= 12 && dy.abs() <= (dx + 8) {
                return 0xFFFFFFFF;
            }
            if dx * dx + dy * dy >= 400 && dx * dx + dy * dy <= 529 {
                return blend_argb(grad, 0xFFFFFFFF, 128);
            }
        }

        // Format badge (PPM, RAW, MJPEG, QOI, BMP, PNG, JPG)
        let name_slice = &item.name[..item.name_len];
        let badge_opt: Option<&'static [u8]> = if name_slice.ends_with(b".ppm") {
            Some(b"PPM")
        } else if name_slice.ends_with(b".raw") {
            Some(b"RAW")
        } else if name_slice.ends_with(b".mjpeg") || name_slice.ends_with(b".mjpg") {
            Some(b"MJPEG")
        } else if name_slice.ends_with(b".qoi") {
            Some(b"QOI")
        } else if name_slice.ends_with(b".bmp") {
            Some(b"BMP")
        } else if name_slice.ends_with(b".png") {
            Some(b"PNG")
        } else if name_slice.ends_with(b".jpg") || name_slice.ends_with(b".jpeg") {
            Some(b"JPG")
        } else if name_slice.ends_with(b".mp4") {
            Some(b"MP4")
        } else {
            None
        };
        if let Some(badge) = badge_opt {
            let bw = font::measure(badge, 1) + 8;
            let bx0 = x0 + 6;
            let by0 = y0 + 6;
            // WHY the plate is the ladder's and not a row count: the badge is a
            // caption run, and a plate shorter than that run's line box cuts the
            // last rows of every letter onto its own bottom border.
            if x >= bx0 && x < bx0 + bw && y >= by0 && y < by0 + BADGE_PLATE_H {
                if x == bx0 || x == bx0 + bw - 1 || y == by0 || y == by0 + BADGE_PLATE_H - 1 {
                    return 0x88FFFFFF;
                }
                if let Some(tc) = text(x, y, bx0 + 4, by0 + BADGE_TEXT_INSET, 1, badge, 0xFFFFFFFF, 0xCC111214) {
                    return tc;
                }
                return 0xCC111214;
            }
        }

        return grad;
    }

    if y == y0 + card_img_h {
        return THEME.border;
    }
    let text_y = y0 + card_img_h + CAPTION_INSET;
    let mut buf = [0u8; 32];
    let n = font::ellipsize(&item.name[..item.name_len], 1, CELL - 16, &mut buf);
    // WHY the caption is centred on the card's own axis: the wallpaper cells
    // above centre theirs, and a timeline that mixes the two kinds put a
    // left-flush name under a centred one in the same column, so the row read as
    // two different lists. The inset box is the one the run is ellipsized to, so
    // its centre is the card's centre.
    if let Some(c) = text_centered(x, y, x0 + 8, text_y, CELL - 16, 1, &buf[..n], THEME.on_surface, THEME.surface_container) {
        return c;
    }
    THEME.surface_container
}

fn item_pixel(x: usize, y: usize, app: &GalleryApp, media: Media, col: usize, y0: usize) -> u32 {
    match media {
        Media::Wallpaper(idx) => wallpaper_cell_pixel(x, y, idx, col, y0),
        Media::Photo(idx) => photo_cell_pixel(x, y, idx, col, y0),
        Media::StorageItem(idx) => storage_cell_pixel(x, y, app, idx, col, y0),
    }
}

// -----------------------------------------------------------------------------
// The filter chip row
//
// WHY the platform's pill and not a hand-drawn chip: the chip is the
// platform's own control, and a filter row that looks like the shell's
// controls is one a user already knows how to read. The row is also live:
// a chip that is drawn but cannot be chosen is an affordance that lies.
// -----------------------------------------------------------------------------

/// The label a filter chip draws, with its measured count.
fn chip_label(app: &GalleryApp, index: usize) -> &[u8] {
    let len = app.chip_lens[index].min(app.chip_labels[index].len());
    &app.chip_labels[index][..len]
}

/// The chip at an index, from its counted label's own measured width.
///
/// WHY the width is measured from the label WITH the count: the count is part
/// of the text the chip draws, and a rectangle measured from the label alone
/// would clip the last digit or leave a gap the pill does not fill.
fn chip_rect(index: usize, app: &GalleryApp) -> Rect {
    let mut x = MARGIN;
    for i in 0..gallery::chip_row::COUNT {
        let label = chip_label(app, i);
        let w = gallery::chip_row::chip_width(label);
        let rect = Rect::new(x, CHIP_Y, w, CHIP_H);
        if i == index {
            return rect;
        }
        x += w + CHIP_GAP;
    }
    Rect::new(0, 0, 0, 0)
}

/// The chip row, drawn with the platform's pill widget.
fn chip_row_pixel(x: usize, y: usize, app: &GalleryApp) -> Option<u32> {
    if y < CHIP_Y || y >= CHIP_Y + CHIP_H {
        return None;
    }
    // WHY the row is always live: each chip now owns an honest empty state
    // ("No videos", "No photos"), so a chip that selects nothing still shows
    // the measured answer. Recessing the row would hide exactly the state the
    // user needs to see when a filter would be empty.
    for i in 0..4 {
        let rect = chip_rect(i, app);
        if !rect.contains(x, y) {
            continue;
        }
        let label = chip_label(app, i);
        // WHY the fill waits for the timeline: the chips select a set the
        // timeline holds, and the three other destinations draw their own grid
        // regardless of the stored filter. A filled pill on those screens read
        // as "this screen is showing Wallpapers" while it was showing videos,
        // albums or screenshots. The row stays live -- a chip still jumps to
        // the timeline with that set chosen -- but it stops claiming a filter
        // the screen in front of the user is not applying.
        let (fill, ink, border) = if app.tab == GalleryTab::Photos
            && app.filter == Filter::from_index(i)
        {
            (THEME.on_surface, THEME.on_primary, None)
        } else {
            (THEME.surface_container_high, THEME.on_surface, Some(THEME.border))
        };
        let shape = draw_pill(x, y, rect, fill, border)?;
        if shape != fill {
            return Some(shape);
        }
        let lw = outline_text::drawn_advance(label, 2, None).unwrap_or_else(|| font::measure(label, 2));
        let lx = rect.x + rect.w.saturating_sub(lw) / 2;
        let ly = CHIP_Y + (CHIP_H.saturating_sub(font::line_height(2))) / 2;
        if let Some(c) = text(x, y, lx, ly, 2, label, ink, fill) {
            return Some(c);
        }
        return Some(fill);
    }
    None
}

/// The chip at a point, or `None`.
fn chip_at(x: usize, y: usize, app: &GalleryApp) -> Option<usize> {
    if y < CHIP_Y || y >= CHIP_Y + CHIP_H {
        return None;
    }
    for i in 0..4 {
        if chip_rect(i, app).contains(x, y) {
            return Some(i);
        }
    }
    None
}

// -----------------------------------------------------------------------------
// Modern flagship media suite tab bar with neon cyan active underline indicator.
// -----------------------------------------------------------------------------
fn tab_bar_pixel(x: usize, y: usize, app: &GalleryApp) -> Option<u32> {
    if y < TAB_Y || y >= TAB_Y + TAB_H {
        return None;
    }

    let tab_w = W / 4;
    let tab_idx = (x / tab_w).min(3);
    let x0 = tab_idx * tab_w;
    let is_active = (app.tab as usize) == tab_idx;

    // Active Neon Cyan Underline Indicator (height 4px at bottom)
    if is_active && y >= TAB_Y + TAB_H - 4 && y < TAB_Y + TAB_H {
        let line_w = 72;
        let lx0 = x0 + (tab_w - line_w) / 2;
        if x >= lx0 && x < lx0 + line_w {
            return Some(THEME.primary);
        }
    }

    if y == TAB_Y + TAB_H - 1 {
        return Some(THEME.border);
    }

    // Tab Label Text (Scale 2 Body with bold active state)
    let label = TAB_LABELS[tab_idx];
    let text_color = if is_active { THEME.on_surface } else { THEME.on_surface_variant };
    let text_y = TAB_Y + (TAB_H.saturating_sub(font::line_height(2))) / 2;
    if is_active {
        if let Some(c) = text_centered_bold(x, y, x0, text_y, tab_w, 2, label, text_color, THEME.surface_container) {
            return Some(c);
        }
    } else {
        if let Some(c) = text_centered(x, y, x0, text_y, tab_w, 2, label, text_color, THEME.surface_container) {
            return Some(c);
        }
    }

    Some(THEME.surface_container)
}

// -----------------------------------------------------------------------------
// Grid band
// -----------------------------------------------------------------------------
fn col_of(x: usize) -> Option<usize> {
    for (i, x0) in COL_X.iter().enumerate() {
        if x >= *x0 && x < *x0 + CELL {
            return Some(i);
        }
    }
    None
}

fn row_of(app: &GalleryApp, y: usize) -> Option<usize> {
    if y < GRID_TOP || y >= GRID_BOTTOM {
        return None;
    }
    // WHY the scroll is added back: the row a point is in is the row the
    // grid shows at that point, and the grid is scrolled.
    let rel = y - GRID_TOP + app.scroll.offset;
    let row = rel / ROW_STRIDE;
    if row >= app.grid_rows() {
        return None;
    }
    if rel % ROW_STRIDE >= CELL {
        return None;
    }
    Some(row)
}

/// Height of the honest ledger note, from the pictogram's top row to the last
/// caption's bottom row.
const LEDGER_BLOCK_H: usize = 400;

/// Height of the catalogue provenance note: two measured scale-1 lines.
///
/// WHY `line_height`: the provenance note is two scale-1 lines, and the
/// font module's line height is a `const fn`, so the reserve names the
/// boxes the design document asks for rather than the bitmap cell's.
const CATALOGUE_BLOCK_H: usize = 2 * font::line_height(1);

/// Where the honest ledger note is drawn.
///
/// WHY it moves with the filter: the wallpaper set and the ledger are two
/// different sets, and the filter decides which of them are on screen. Under
/// `All` the wallpapers take the rows they occupy and the note is centred in
/// what is left; under `Photos` there is no wallpaper row to clear, so the note
/// takes the whole band. Both are the same note in the same place relative to
/// whatever it sits below.
fn ledger_block_y0(app: &GalleryApp) -> usize {
    let top = if app.filter.shows_wallpapers() {
        GRID_TOP + wallpaper_rows() * ROW_STRIDE
    } else {
        GRID_TOP
    };
    let available = GRID_BOTTOM.saturating_sub(top);
    top + available.saturating_sub(LEDGER_BLOCK_H) / 2
}

/// The honest photo-ledger state: nothing is tiled, and the screen says why.
///
/// WHY every line is here: this is the one surface a user meets when the device
/// holds no photographs, and each line is a measured fact about this device
/// rather than a plausible-sounding placeholder. The camera line is the HAL's
/// own answer - `kernel/src/hal/camera.rs` fixes `hardware_present: false` in a
/// `const fn` that nothing mutates, and its self-test logs "offline ...; failing
/// closed without synthetic frames" - and the file counts are the ones this
/// app's boot-time scan actually returned.
fn ledger_pixel(x: usize, y: usize, app: &GalleryApp) -> u32 {
    let y0 = ledger_block_y0(app);
    if empty_frame(x, y, 360, y0 + 120) {
        return THEME.on_surface_variant;
    }
    // The ledger is drawn for two different empty sets: a device that holds
    // no photographs at all, and a filter that selected none of them. The
    // sentence must not blame the filter for an empty device.
    //
    // WHY the third arm is unreachable, stated rather than hidden: the ledger
    // is reached only from `empty_filter_pixel` under `Filter::Photos`, and
    // that filter shows every non-video document the device names, so an empty
    // grid under it and an empty device are one measurement -- the same number
    // bound twice, and `b"No photos in this filter"` is a sentence no state
    // reaches. It stays because the contract in
    // `tests/test_gallery_truth_contract.py` pins the count's own call, and a
    // refusal that only passes because the branch was deleted forbids nothing.
    let photos_count = app.device_photos_count();
    let device_has_no_photos = app.device_photos_count() == 0;
    let title: &[u8] = if device_has_no_photos {
        b"No photos"
    } else if photos_count == 0 {
        b"No photos"
    } else {
        b"No photos in this filter"
    };
    if let Some(c) = text_centered(x, y, MARGIN, y0 + 200, W - 2 * MARGIN, 2, title, THEME.on_surface, THEME.surface) {
        return c;
    }
    let camera_note = b"No camera hardware on this device.";
    if let Some(c) = text_centered(x, y, MARGIN, y0 + 280, W - 2 * MARGIN, 1, camera_note, THEME.on_surface_variant, THEME.surface)
    {
        return c;
    }
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0 + 304,
        W - 2 * MARGIN,
        1,
        &app.image_note[..app.image_note_len],
        THEME.on_surface_variant,
        THEME.surface,
    ) {
        return c;
    }
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0 + 328,
        W - 2 * MARGIN,
        1,
        &app.scan_line[..app.scan_line_len],
        THEME.on_surface,
        THEME.surface,
    ) {
        return c;
    }
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0 + 352,
        W - 2 * MARGIN,
        1,
        &app.unreadable_line[..app.unreadable_line_len],
        THEME.on_surface_variant,
        THEME.surface,
    ) {
        return c;
    }
    // WHY this line is kept: it is the on-screen reason the two extra bottom-bar
    // entries are painted recessed. The filter chips above it are live, so the
    // note they used to carry is gone; this one still describes something the
    // app cannot do.
    let sections_note = b"Albums and Places need their own index.";
    if let Some(c) = text_centered(x, y, MARGIN, y0 + 376, W - 2 * MARGIN, 1, sections_note, THEME.on_surface_variant, THEME.surface)
    {
        return c;
    }
    THEME.surface
}

/// Where the wallpaper catalogue's provenance note is drawn.
fn catalogue_block_y0() -> usize {
    let top = GRID_TOP + wallpaper_rows() * ROW_STRIDE;
    let available = GRID_BOTTOM.saturating_sub(top);
    top + available.saturating_sub(CATALOGUE_BLOCK_H) / 2
}

/// The wallpaper catalogue's own note, shown when the ledger is filtered out.
///
/// WHY a note rather than empty rows: under the `Wallpapers` filter there is
/// nothing else on this screen, and a band of blank rows would read as a
/// rendering fault. These two lines are the measured provenance of what IS on
/// screen - the same subtitle the header shows, and the resolution the scene
/// tables were traced at - so the empty space says something true instead of
/// nothing.
fn catalogue_pixel(x: usize, y: usize, app: &GalleryApp) -> u32 {
    let y0 = catalogue_block_y0();
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0,
        W - 2 * MARGIN,
        1,
        &app.subtitle[..app.subtitle_len],
        THEME.on_surface,
        THEME.surface,
    ) {
        return c;
    }
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0 + font::line_height(1),
        W - 2 * MARGIN,
        1,
        &app.catalogue_note[..app.catalogue_note_len],
        THEME.on_surface_variant,
        THEME.surface,
    ) {
        return c;
    }
    THEME.surface
}

fn video_col_of(x: usize) -> Option<usize> {
    for (i, x0) in VIDEO_COL_X.iter().enumerate() {
        if x >= *x0 && x < *x0 + VIDEO_COL_W {
            return Some(i);
        }
    }
    None
}

fn video_row_of(app: &GalleryApp, y: usize) -> Option<usize> {
    if y < GRID_TOP || y >= GRID_BOTTOM {
        return None;
    }
    let rel = y - GRID_TOP + app.scroll.offset;
    let row = rel / VIDEO_ROW_H;
    if row >= app.grid_rows() {
        return None;
    }
    if rel % VIDEO_ROW_H >= 210 {
        return None;
    }
    Some(row)
}

fn video_card_pixel(x: usize, y: usize, app: &GalleryApp, storage_idx: usize, col: usize, y0: usize) -> u32 {
    let x0 = VIDEO_COL_X[col];
    let card_rect = Rect::new(x0, y0, VIDEO_COL_W, 210);

    let Some(shape) = draw_rounded_rect(x, y, card_rect, radius::SMALL, THEME.surface_container, Some(THEME.border), 1) else {
        return THEME.surface;
    };
    if shape == THEME.border {
        return THEME.border;
    }

    let item = &app.storage_items[storage_idx];
    let thumb_h = 140;

    if y < y0 + thumb_h {
        let thumb = unsafe { STORAGE_THUMBS[storage_idx] };
        let inner_w = VIDEO_COL_W - 2;
        let inner_h = thumb_h.saturating_sub(2);
        let (img_w, img_h) = thumb.fitted_size(inner_w, inner_h);
        let img_x0 = x0 + 1 + (inner_w - img_w) / 2;
        let img_y0 = y0 + 1 + (inner_h - img_h) / 2;
        let base_col = if thumb.valid
            && x >= img_x0
            && x < img_x0 + img_w
            && y >= img_y0
            && y < img_y0 + img_h
        {
            thumb
                .sample(
                    (x - img_x0) * THUMB_W / img_w.max(1),
                    (y - img_y0) * THUMB_H / img_h.max(1),
                )
                .unwrap_or(THEME.surface_container)
        } else {
            THEME.surface_container
        };

        // Center play button overlay
        let cx = x0 + VIDEO_COL_W / 2;
        let cy = y0 + thumb_h / 2;
        let dx = x as isize - cx as isize;
        let dy = y as isize - cy as isize;
        if dx * dx + dy * dy <= 400 {
            if dx >= -4 && dx <= 8 && dy.abs() <= (dx + 4) {
                return 0xFFFFFFFF;
            }
            return 0xCC0F172A;
        }

        // If no genuine thumbnail could be extracted (e.g. unsupported MP4/H.264),
        // display the truthful video placeholder icon with the container name
        // badge, never a fake picture and never a codec the app did not parse.
        if !thumb.valid {
            let name_slice = &item.name[..item.name_len];
            // WHY a container and not a codec: this badge used to map the
            // extension straight onto a codec -- `.h264` printed "H.264",
            // `.webm` printed "WEBM", `.mkv` printed "MKV" -- on a tile this
            // build cannot decode a frame of. `gallery::container_label`
            // names the container the *name* states and refuses to spell out
            // anything the file's bytes never said, which is the same rule
            // `VideoCodec::as_str` is written to and the same rule the
            // "Container ..." line under this card already follows.
            let container_badge: &[u8] = match gallery::container_label(name_slice) {
                Some(label) => label,
                // A name this app does not recognise still gets the honest
                // kind rather than a guessed format.
                None => b"VIDEO",
            };
            let bw = font::measure(container_badge, 1) + 8;
            let bx0 = x0 + 6;
            let by0 = y0 + 6;
            if x >= bx0 && x < bx0 + bw && y >= by0 && y < by0 + BADGE_PLATE_H {
                if x == bx0 || x == bx0 + bw - 1 || y == by0 || y == by0 + BADGE_PLATE_H - 1 {
                    return 0x88FFFFFF;
                }
                if let Some(tc) = text(x, y, bx0 + 4, by0 + BADGE_TEXT_INSET, 1, container_badge, 0xFFFFFFFF, 0xCC111214) {
                    return tc;
                }
            }

            let marker = b"No preview";
            let mw = font::measure(marker, 1);
            let mx = x0 + (VIDEO_COL_W.saturating_sub(mw)) / 2;
            let my = y0 + thumb_h - font::line_height(1) - 8;
            if let Some(c) = text(x, y, mx, my, 1, marker, THEME.on_surface_variant, THEME.surface_container) {
                return c;
            }
        }

        // Size badge in bottom-right corner.
        //
        // WHY the badge shows a size and not a duration: the old badge read
        // "02:45" for every video, a literal that was never read from a
        // file. The gallery cannot know a video's duration without parsing
        // its container, but the file's size is a real measurement from the
        // directory listing.
        //
        // WHY the plate is the ladder's, anchored on its bottom edge: 22 rows
        // could not hold a 27-row caption box, so `saturating_sub` pinned the run
        // to the rect's top and its last five rows fell outside the rect that
        // answers them. Growing upward keeps the 8 rows of air the plate had
        // above it over the rule at `y0 + thumb_h`.
        let badge_rect = Rect::new(
            x0 + VIDEO_COL_W - 92,
            y0 + thumb_h - BADGE_PLATE_H - 8,
            80,
            BADGE_PLATE_H,
        );
        if badge_rect.contains(x, y) {
            // WHY the badge's own scrim and not a platform role: the badge
            // sits on a *photo*, and a scrim over a picture has to be the
            // picture's own darkness -- the platform's surface colour would
            // put a pale patch on a dark photograph. The app's chrome around
            // the picture comes from the platform's theme.
            let b_shape = draw_rounded_rect(x, y, badge_rect, radius::SMALL, 0xCC000000, Some(THEME.border), 1);
            if let Some(bc) = b_shape {
                if bc != 0xCC000000 { return bc; }
                let mut size_buf = [0u8; 20];
                let size_len = append_u64(&mut size_buf, 0, item.size);
                let dw = font::measure(&size_buf[..size_len], 1);
                let dx_pos = badge_rect.x + (badge_rect.w.saturating_sub(dw)) / 2;
                let dy_pos = badge_rect.y + (badge_rect.h.saturating_sub(font::line_height(1))) / 2;
                if let Some(tc) = text(x, y, dx_pos, dy_pos, 1, &size_buf[..size_len], 0xFFFFFFFF, 0xCC000000) {
                    return tc;
                }
                return 0xCC000000;
            }
        }

        return base_col;
    }

    if y == y0 + thumb_h {
        return THEME.border;
    }

    // Title line
    let mut name_buf = [0u8; 32];
    let n = font::ellipsize(&item.name[..item.name_len], 1, VIDEO_COL_W - 24, &mut name_buf);
    if let Some(c) = text(x, y, x0 + 12, y0 + thumb_h + 12, 1, &name_buf[..n], THEME.on_surface, THEME.surface_container) {
        return c;
    }

    // Subtitle line (container and measured size).
    //
    // WHY the codec and resolution are gone: the old line read "VP9 -
    // 1080p HD" or "H.264 - 1080p HD", derived from the file extension
    // alone. An extension names a container, not a codec, and a resolution
    // cannot be known without parsing the file. What the name does state
    // is the container, and the size is a real measurement.
    let mut meta_buf = [0u8; 44];
    let mut meta_len = 0usize;
    let name = &item.name[..item.name_len];
    // WHY the label comes from the shared face and not from a local upper-case
    // of the extension: the badge above this line is printed from
    // `gallery::container_label`, and two answers to "what container is this"
    // on one card are two answers that can disagree. A name the face refuses
    // -- a codec-named extension such as `.h264`, or one this app does not
    // recognise -- leaves the generic kind standing instead of "Container"
    // over an empty value, because the app does not know that the document
    // is in a container at all.
    match gallery::container_label(name) {
        Some(label) => {
            meta_len = append(&mut meta_buf, meta_len, b"Container ");
            meta_len = append(&mut meta_buf, meta_len, label);
            meta_len = append(&mut meta_buf, meta_len, b"  ");
        }
        None => {
            meta_len = append(&mut meta_buf, meta_len, b"VIDEO  ");
        }
    }
    let mut size_buf = [0u8; 20];
    let size_len = append_u64(&mut size_buf, 0, item.size);
    meta_len = append(&mut meta_buf, meta_len, b"  ");
    meta_len = append(&mut meta_buf, meta_len, &size_buf[..size_len]);
    meta_len = append(&mut meta_buf, meta_len, b" bytes");
    // WHY the composed line is cut to the same lane the name above it is cut to:
    // the buffer caps the *bytes*, not the ink. Twelve digits of size make the run
    // 323 rows at the caption rung and a long container name more than that, on a
    // card 328 rows wide whose lane is 304 -- so the row ran out from under the
    // card and inked the neighbour's ground. The ellipsis is the app's own
    // (`font::ellipsize`), the same one every other row on this list pays for.
    let mut meta_disp = [0u8; 44];
    let meta_disp_len = font::ellipsize(&meta_buf[..meta_len], 1, VIDEO_COL_W - 24, &mut meta_disp);
    if let Some(c) = text(
        x,
        y,
        x0 + 12,
        y0 + thumb_h + 36,
        1,
        &meta_disp[..meta_disp_len],
        THEME.on_surface_variant,
        THEME.surface_container,
    ) {
        return c;
    }

    THEME.surface_container
}

/// One timeline section heading: the group's measured name and its count.
fn section_header_pixel(x: usize, y: usize, app: &GalleryApp, row: usize, y0: usize) -> u32 {
    let GridRow::Section { group, count } = app.grid_plan.rows[row] else {
        return THEME.surface;
    };
    let label_y = y0 + (SECTION_ROW_H.saturating_sub(font::line_height(2))) / 2;
    if let Some(c) = text(x, y, MARGIN, label_y, 2, group.label(), THEME.on_surface, THEME.surface) {
        return c;
    }
    let mut count_buf = [0u8; 20];
    let count_len = append_u64(&mut count_buf, 0, count as u64);
    let count_w = font::measure(&count_buf[..count_len], 2);
    if let Some(c) = text(
        x,
        y,
        W - MARGIN - count_w,
        label_y,
        2,
        &count_buf[..count_len],
        THEME.on_surface_variant,
        THEME.surface,
    ) {
        return c;
    }
    // The hairline that files the run under its heading.
    if y == y0 + SECTION_ROW_H - 1 {
        return THEME.border;
    }
    THEME.surface
}

/// The height of a two-line empty answer: title box, the gap, note box.
const EMPTY_BLOCK_H: usize = font::line_height(2) + 8 + font::line_height(1);
/// The same block when it carries the measured scan line under the note.
const EMPTY_BLOCK_SCANNED_H: usize = EMPTY_BLOCK_H + 24;

/// Where a block of empty-state lines sits inside the grid band.
///
/// WHY centred in the band it is given: the ledger note this app draws when the
/// photo set is empty is already placed that way by `ledger_block_y0`, and the
/// four other empties were pinned 120 rows under the tab row -- a two-line
/// answer with nine hundred rows of blank panel beneath it, which reads as a
/// painting fault rather than as an empty collection.
const fn empty_block_y0(block_h: usize) -> usize {
    GRID_TOP + (GRID_BOTTOM - GRID_TOP).saturating_sub(block_h) / 2
}

/// WHY checked at compile time: the block is placed by subtracting its own
/// height from the band, so a block taller than the band would park its title
/// above the grid the empty state is supposed to fill.
const _: () = assert!(EMPTY_BLOCK_SCANNED_H < GRID_BOTTOM - GRID_TOP);

/// The honest state for a filter that selects nothing.
///
/// WHY it names the filter: each of these sentences is about a different set,
/// and the user chose that set. "No photos" under the Videos chip would be an
/// answer to a question nobody asked.
fn empty_filter_pixel(x: usize, y: usize, app: &GalleryApp) -> u32 {
    if app.filter == Filter::Photos {
        return ledger_pixel(x, y, app);
    }
    let (title, note): (&[u8], &[u8]) = match app.filter {
        Filter::Wallpapers => (
            b"No wallpapers",
            b"This build holds no built-in wallpaper catalogue.",
        ),
        Filter::Videos => (
            b"No videos",
            b"Saved videos in /storage/videos will appear here.",
        ),
        _ => (
            b"Nothing on this device",
            b"Files the document index names will appear here.",
        ),
    };
    let shows_scan_line = app.filter == Filter::All || app.filter == Filter::Videos;
    let y0 = empty_block_y0(if shows_scan_line {
        EMPTY_BLOCK_SCANNED_H
    } else {
        EMPTY_BLOCK_H
    });
    if let Some(c) = text_centered(x, y, MARGIN, y0, W - 2 * MARGIN, 2, title, THEME.on_surface, THEME.surface) {
        return c;
    }
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0 + font::line_height(2) + 8,
        W - 2 * MARGIN,
        1,
        note,
        THEME.on_surface_variant,
        THEME.surface,
    ) {
        return c;
    }
    if shows_scan_line {
        if let Some(c) = text_centered(
            x,
            y,
            MARGIN,
            y0 + EMPTY_BLOCK_H + 2,
            W - 2 * MARGIN,
            1,
            &app.scan_line[..app.scan_line_len],
            THEME.on_surface_variant,
            THEME.surface,
        ) {
            return c;
        }
    }
    THEME.surface
}

/// The document index's own two states: still reading, or unreadable.
fn scan_state_pixel(x: usize, y: usize, app: &GalleryApp) -> u32 {
    let y0 = empty_block_y0(EMPTY_BLOCK_H);
    let (title, note): (&[u8], &[u8]) = if app.scan_state == ScanState::Loading {
        (
            b"Reading the document index",
            b"The gallery lists only documents the platform names.",
        )
    } else {
        (
            b"The document index could not be read",
            b"Nothing is shown rather than guessing what the device holds.",
        )
    };
    if let Some(c) = text_centered(x, y, MARGIN, y0, W - 2 * MARGIN, 2, title, THEME.on_surface, THEME.surface) {
        return c;
    }
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0 + font::line_height(2) + 8,
        W - 2 * MARGIN,
        1,
        note,
        THEME.on_surface_variant,
        THEME.surface,
    ) {
        return c;
    }
    THEME.surface
}

fn photos_grid_pixel(x: usize, y: usize, app: &GalleryApp) -> Option<u32> {
    let rel = y - GRID_TOP + app.scroll.offset;
    if let Some((row, inside)) = app.grid_plan.row_at(rel) {
        let y0 = GRID_TOP + app.grid_plan.tops[row] - app.scroll.offset;
        match app.grid_plan.rows[row] {
            GridRow::Section { .. } => return Some(section_header_pixel(x, y, app, row, y0)),
            GridRow::Media { .. } => {
                if let Some(col) = col_of(x) {
                    if let Some(media) = app.grid_plan.media_at(row, col) {
                        // `inside` is not used for the cell's top: a media row's
                        // height is exactly the cell's, so y0 is its top.
                        let _ = inside;
                        return Some(item_pixel(x, y, app, media, col, y0));
                    }
                }
            }
        }
    }

    if app.grid_plan.entry_count == 0 {
        return Some(empty_filter_pixel(x, y, app));
    }
    Some(THEME.surface)
}

fn videos_grid_pixel(x: usize, y: usize, app: &GalleryApp) -> Option<u32> {
    let count = app.videos_count();
    if count == 0 {
        let y0 = empty_block_y0(EMPTY_BLOCK_H);
        if let Some(c) = text_centered(x, y, MARGIN, y0, W - 2 * MARGIN, 2, b"No videos found", THEME.on_surface, THEME.surface) {
            return Some(c);
        }
        let note = b"Saved videos in /storage/videos will appear here.";
        if let Some(c) = text_centered(x, y, MARGIN, y0 + font::line_height(2) + 8, W - 2 * MARGIN, 1, note, THEME.on_surface_variant, THEME.surface) {
            return Some(c);
        }
        return Some(THEME.surface);
    }

    if let (Some(col), Some(row)) = (video_col_of(x), video_row_of(app, y)) {
        let index = row * 2 + col;
        let y0 = GRID_TOP + row * VIDEO_ROW_H - app.scroll.offset;
        if let Some(storage_idx) = app.video_at(index) {
            return Some(video_card_pixel(x, y, app, storage_idx, col, y0));
        }
    }

    Some(THEME.surface)
}

fn albums_grid_pixel(x: usize, y: usize, app: &GalleryApp) -> Option<u32> {
    let col = if x >= VIDEO_COL_X[0] && x < VIDEO_COL_X[0] + VIDEO_COL_W {
        0
    } else if x >= VIDEO_COL_X[1] && x < VIDEO_COL_X[1] + VIDEO_COL_W {
        1
    } else {
        return Some(THEME.surface);
    };

    // The card's plate, the stride between two cards and both runs' boxes all
    // come from the rung the renderer holds -- and the press path in `handle_tap`
    // reads the same two faces, which is the whole point of deriving them here:
    // a card that grew while its tap band stayed authored would be pressable
    // under its own count line and dead above it.
    let lvl = gallery::draw_level();
    let card_h = gallery::album_card_h_at(lvl);
    let stride = gallery::album_stride_at(lvl);

    let rel_y = y - GRID_TOP + app.scroll.offset;
    let row = rel_y / stride;
    if row >= ALBUM_ROWS || rel_y % stride >= card_h {
        return Some(THEME.surface);
    }

    let album_idx = row * 2 + col;
    let x0 = VIDEO_COL_X[col];
    let y0 = GRID_TOP + row * stride - app.scroll.offset;
    let card_rect = Rect::new(x0, y0, VIDEO_COL_W, card_h);

    let Some(shape) = draw_rounded_rect(x, y, card_rect, radius::SMALL, THEME.surface_container, Some(THEME.border), 1) else {
        return Some(THEME.surface);
    };
    if shape == THEME.border {
        return Some(THEME.border);
    }

    // WHY the banner is the library's authored height and not a local number: it
    // is a picture, not type, so no rung of the ladder sizes it. Everything the
    // card grows, it grows below the banner's rule.
    let banner_h = gallery::ALBUM_BANNER_H;
    if y < y0 + banner_h {
        let t = ((y - y0) * 255 / banner_h).min(255);
        // WHY the banner's own gradient and not the platform's roles: the
        // banner stands for the *album*, and each album has a colour of its
        // own so the user can tell them apart at a glance. The app's chrome
        // around it comes from the platform's theme; the album's colours are
        // content, the way a photo's colours are.
        let grad = match album_idx {
            0 => blend_argb(0xFF1E3A8A, 0xFF2563EB, t),
            1 => blend_argb(0xFF047857, 0xFF10B981, t),
            2 => blend_argb(0xFF7C2D12, 0xFFEA580C, t),
            _ => {
                if !walls::SCENES.is_empty() {
                    let scene = &walls::SCENES[0];
                    let rect = Rect::new(x0, y0, VIDEO_COL_W, banner_h);
                    scene_pixel_in(scene, x, y, rect, crop_origin_y(scene))
                } else {
                    blend_argb(0xFF4C1D95, 0xFF7C3AED, t)
                }
            }
        };
        return Some(grad);
    }

    if y == y0 + banner_h {
        return Some(THEME.border);
    }

    let (title, count): (&[u8], usize) = match album_idx {
        0 => (b"Camera", app.album_count(0)),
        1 => (b"Screenshots", app.screenshots_count()),
        2 => (b"Downloads", app.album_count(2)),
        // WHY the fourth album names itself: the count under it is the
        // length of the wallpaper table this app was built with, and
        // "Sovereign Media" beside a real device count read as a library
        // this device holds. It is the built-in catalogue and it says so.
        _ => (b"Built-in Set", walls::SCENES.len()),
    };

    // At the platform rung both runs are painted exactly as they always were: the
    // raw label, no trim, the ladder's own box. Above it the run is trimmed to the
    // card's lane at that rung's advances, because a name grown past the column
    // edge would print over the card beside it -- the lane is authored, the ink
    // inside it is not, and the trim is what keeps the two honest with each other.
    let title_y = y0 + gallery::album_title_inset_at(lvl);
    let mut title_trim = [0u8; 32];
    let title_run = if lvl == gallery::PLATFORM_LEVEL {
        title
    } else {
        gallery::fitted_run(title, gallery::ALBUM_TITLE_RUNG, ALBUM_TEXT_LANE, &mut title_trim)
    };
    if let Some(c) = album_text(x, y, x0 + ALBUM_TEXT_X, title_y, gallery::ALBUM_TITLE_RUNG, title_run, THEME.on_surface, THEME.surface_container) {
        return Some(c);
    }

    let count_y = y0 + gallery::album_count_inset_at(lvl);
    let mut count_buf = [0u8; 32];
    let mut cn = append_u64(&mut count_buf, 0, count as u64);
    cn = append(&mut count_buf, cn, if album_idx == 3 { b" built-in scenes" } else { b" items" });
    let mut count_trim = [0u8; 48];
    let count_run = if lvl == gallery::PLATFORM_LEVEL {
        &count_buf[..cn]
    } else {
        gallery::fitted_run(&count_buf[..cn], gallery::ALBUM_COUNT_RUNG, ALBUM_TEXT_LANE, &mut count_trim)
    };
    if let Some(c) = album_text(x, y, x0 + ALBUM_TEXT_X, count_y, gallery::ALBUM_COUNT_RUNG, count_run, THEME.on_surface_variant, THEME.surface_container) {
        return Some(c);
    }

    Some(THEME.surface_container)
}

fn screenshots_grid_pixel(x: usize, y: usize, app: &GalleryApp) -> Option<u32> {
    let count = app.screenshots_count();
    if count == 0 {
        let y0 = empty_block_y0(EMPTY_BLOCK_H);
        if let Some(c) = text_centered(x, y, MARGIN, y0, W - 2 * MARGIN, 2, b"No screenshots yet", THEME.on_surface, THEME.surface) {
            return Some(c);
        }
        // WHY the button is the only way mentioned: this app has no keyboard
        // handler, so the old note that told the user to press 'S' named a
        // shortcut that does not exist.
        let note = b"Capture a screen with the + Shot button.";
        if let Some(c) = text_centered(x, y, MARGIN, y0 + font::line_height(2) + 8, W - 2 * MARGIN, 1, note, THEME.on_surface_variant, THEME.surface) {
            return Some(c);
        }
        return Some(THEME.surface);
    }

    if let (Some(col), Some(row)) = (col_of(x), row_of(app, y)) {
        let index = row * 3 + col;
        let y0 = GRID_TOP + row * ROW_STRIDE - app.scroll.offset;
        if let Some(storage_idx) = app.screenshot_at(index) {
            return Some(storage_cell_pixel(x, y, app, storage_idx, col, y0));
        }
    }

    Some(THEME.surface)
}

fn grid_pixel(x: usize, y: usize, app: &GalleryApp) -> Option<u32> {
    if y < GRID_TOP || y >= GRID_BOTTOM {
        return None;
    }

    // The index's own state comes before any tab's list: a failed scan means
    // no tab holds an answer, and a blank grid would be a different claim.
    if app.scan_state != ScanState::Ready {
        return Some(scan_state_pixel(x, y, app));
    }

    // The scroll indicator, over the grid.
    //
    // WHY it is drawn here: a library larger than the band it is drawn in is
    // only reachable if the user can see that there is more of it, and the
    // indicator is the only thing on the screen that says so.
    if let Some((thumb_y, thumb_h)) = app.scroll.thumb_rect(GRID_TOP + 8, GRID_BOTTOM - GRID_TOP - 16, 32)
    {
        let tx = W - 8;
        if x >= tx && x < tx + 4 && y >= thumb_y && y < thumb_y + thumb_h {
            return Some(THEME.primary);
        }
    }

    match app.tab {
        GalleryTab::Photos => photos_grid_pixel(x, y, app),
        GalleryTab::Videos => videos_grid_pixel(x, y, app),
        GalleryTab::Albums => albums_grid_pixel(x, y, app),
        GalleryTab::Screenshots => screenshots_grid_pixel(x, y, app),
    }
}

// -----------------------------------------------------------------------------
// Media inspection view (light)
// -----------------------------------------------------------------------------
/// The inspection app bar's back control.
///
/// WHY a named constant: the old code wrote `Rect::new(MARGIN, 28, 56, 56)` in
/// the renderer and again, literally, in the tap handler. Two copies of a
/// geometry is two chances for the drawn pill and the hit box to disagree, and
/// 56 is the shell's primary action target, so it is taken from the scale rather
/// than retyped.
const DETAIL_BACK: Rect = Rect::new(MARGIN, 28, touch::PRIMARY_ACTION, touch::PRIMARY_ACTION);

fn format_video_time(pos_ms: u32, dur_ms: u32, out: &mut [u8; 32]) -> usize {
    // WHY an unknown duration is shown as dashes: the gallery cannot parse
    // a container, so it does not know how long a video is. Printing
    // "00:00 / 00:00" would say the video is zero seconds long, which is a
    // different and wrong claim.
    if dur_ms == 0 {
        let unknown = b"--:-- / --:--";
        let take = unknown.len().min(out.len());
        out[..take].copy_from_slice(&unknown[..take]);
        return take;
    }
    let p_sec = pos_ms / 1000;
    let d_sec = dur_ms / 1000;
    let pm = p_sec / 60;
    let ps = p_sec % 60;
    let dm = d_sec / 60;
    let ds = d_sec % 60;
    let mut n = 0;
    if pm < 10 { n = append(out, n, b"0"); }
    n = append_u64(out, n, pm as u64);
    n = append(out, n, b":");
    if ps < 10 { n = append(out, n, b"0"); }
    n = append_u64(out, n, ps as u64);
    n = append(out, n, b" / ");
    if dm < 10 { n = append(out, n, b"0"); }
    n = append_u64(out, n, dm as u64);
    n = append(out, n, b":");
    if ds < 10 { n = append(out, n, b"0"); }
    n = append_u64(out, n, ds as u64);
    n
}

/// One pixel of the full-screen viewer's picture.
///
/// WHY every media kind goes through `viewer_source_pixel`: zoom and pan are
/// geometry, and the letterbox is the same question for a wallpaper, a decoded
/// document and a thumbnail. A kind that sampled the raw screen coordinates
/// would ignore the gesture and stretch without preserving aspect.
fn viewer_picture_pixel(x: usize, y: usize, app: &GalleryApp, media: Media) -> u32 {
    if let Media::StorageItem(idx) = media {
        if idx < app.storage_count && app.storage_items[idx].is_video {
            return THEME.surface_container;
        }
    }
    let (src_w, src_h) = app.viewer_source_size(media);
    if src_w == 0 || src_h == 0 {
        return THEME.surface_container;
    }
    let Some((sx, sy)) = viewer_source_pixel(
        x,
        y,
        W,
        H,
        src_w,
        src_h,
        app.photo_zoom,
        app.pan_x,
        app.pan_y,
    ) else {
        // Outside the picture: the viewer's own black letterbox, not an edge
        // pixel stretched across the gap.
        return 0xFF000000;
    };
    match media {
        Media::Wallpaper(idx) => match walls::SCENES.get(idx) {
            Some(scene) => walls::scene_pixel(scene, sx.min(W - 1), sy.min(H - 1), W, H),
            None => THEME.surface_container,
        },
        Media::Photo(idx) => match PHOTOS.get(idx) {
            Some(photo) => {
                let t = (sy * 255 / src_h.max(1)).min(255);
                blend_argb(photo.primary_color, photo.secondary_color, t)
            }
            None => THEME.surface_container,
        },
        Media::StorageItem(idx) => {
            if app.storage_items.get(idx).is_none() {
                return THEME.surface_container;
            }
            if app.detail_rgba_len > 0 && app.detail_w > 0 && app.detail_h > 0 {
                let w = app.detail_w as usize;
                let h = app.detail_h as usize;
                let px = sx.min(w - 1);
                let py = sy.min(h - 1);
                if let Some(colour) = decoded_detail_pixel((py * w + px) * 4, app.detail_rgba_len) {
                    return colour;
                }
            }
            let thumb = unsafe { STORAGE_THUMBS[idx] };
            if thumb.valid {
                if let Some(colour) = thumb.sample(sx.min(THUMB_W - 1), sy.min(THUMB_H - 1)) {
                    return colour;
                }
            }
            THEME.surface_container
        }
    }
}

/// The viewer's truthful no-frame state for a video.
fn viewer_video_placeholder_pixel(x: usize, y: usize, app: &GalleryApp) -> u32 {
    let y0 = H / 2 - 60;
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0,
        W - 2 * MARGIN,
        2,
        b"No frame decoded",
        THEME.on_surface,
        THEME.surface_container,
    ) {
        return c;
    }
    let note: &[u8] = if app.video_note_len > 0 {
        &app.video_note[..app.video_note_len]
    } else {
        b"This build has no video decoder."
    };
    if let Some(c) = text_centered(
        x,
        y,
        MARGIN,
        y0 + 40,
        W - 2 * MARGIN,
        1,
        note,
        THEME.on_surface_variant,
        THEME.surface_container,
    ) {
        return c;
    }
    THEME.surface_container
}

/// The delete confirmation sheet.
///
/// WHY it names the document: the confirmation is the last chance to notice
/// that the wrong tile was tapped, and "this item" would not help. The name
/// comes from the same record the delete will unlink.
fn delete_sheet_pixel(x: usize, y: usize, app: &GalleryApp, target: Media) -> Option<u32> {
    let shape = draw_rounded_rect(
        x,
        y,
        DELETE_SHEET,
        radius::CARD,
        THEME.surface_container,
        Some(THEME.error),
        2,
    )?;
    if shape != THEME.surface_container {
        return Some(shape);
    }
    if let Some(c) = text(x, y, DELETE_SHEET.x + 20, DELETE_SHEET.y + 16, 2, b"Delete this item?", THEME.on_surface, THEME.surface_container) {
        return Some(c);
    }
    let mut name_buf = [0u8; 48];
    let (name, name_len): (&[u8], usize) = match target {
        Media::StorageItem(idx) if idx < app.storage_count => (
            &app.storage_items[idx].name[..],
            app.storage_items[idx].name_len,
        ),
        _ => (&b""[..], 0),
    };
    let n = font::ellipsize(&name[..name_len], 1, DELETE_SHEET.w.saturating_sub(40), &mut name_buf);
    if let Some(c) = text(x, y, DELETE_SHEET.x + 20, DELETE_SHEET.y + 56, 1, &name_buf[..n], THEME.on_surface_variant, THEME.surface_container) {
        return Some(c);
    }
    if let Some(c) = text(
        x,
        y,
        DELETE_SHEET.x + 20,
        DELETE_SHEET.y + 82,
        1,
        b"The document is removed from this device.",
        THEME.on_surface_variant,
        THEME.surface_container,
    ) {
        return Some(c);
    }

    if let Some(c) = draw_pill(x, y, DELETE_CANCEL_BTN, THEME.surface_container_high, Some(THEME.border)) {
        if c != THEME.surface_container_high {
            return Some(c);
        }
        let lw = outline_text::drawn_advance(b"Cancel", 2, None).unwrap_or_else(|| font::measure(b"Cancel", 2));
        let lx = DELETE_CANCEL_BTN.x + (DELETE_CANCEL_BTN.w.saturating_sub(lw)) / 2;
        let ly = DELETE_CANCEL_BTN.y + (DELETE_CANCEL_BTN.h.saturating_sub(font::line_height(2))) / 2;
        if let Some(tc) = text(x, y, lx, ly, 2, b"Cancel", THEME.on_surface, THEME.surface_container_high) {
            return Some(tc);
        }
        return Some(THEME.surface_container_high);
    }
    if let Some(c) = draw_pill(x, y, DELETE_CONFIRM_BTN, THEME.error, None) {
        if c != THEME.error {
            return Some(c);
        }
        let lw = outline_text::drawn_advance(b"Delete", 2, None).unwrap_or_else(|| font::measure(b"Delete", 2));
        let lx = DELETE_CONFIRM_BTN.x + (DELETE_CONFIRM_BTN.w.saturating_sub(lw)) / 2;
        let ly = DELETE_CONFIRM_BTN.y + (DELETE_CONFIRM_BTN.h.saturating_sub(font::line_height(2))) / 2;
        if let Some(tc) = text(x, y, lx, ly, 2, b"Delete", THEME.on_primary, THEME.error) {
            return Some(tc);
        }
        return Some(THEME.error);
    }
    Some(THEME.surface_container)
}

fn detail_pixel(x: usize, y: usize, app: &GalleryApp, media: Media) -> u32 {
    // If video is fullscreen, render fullscreen video surface and controls
    if let Some(ref player) = app.video_player {
        if player.is_fullscreen {
            if y >= VIEWER_BAR_TOP && y < VIEWER_BAR_BOTTOM {
                // Header strip in fullscreen. WHY the strip is the badge's own
                // line box and not the rows above it too: the eight rows between
                // the band and the overlay are picture the overlay has no claim
                // on, and a strip that fills them says the badge is taller than
                // the run it carries.
                let codec_str = player.codec.as_str().as_bytes();
                if let Some(c) = text(
                    x,
                    y,
                    MARGIN,
                    VIEWER_BAR_TOP,
                    2,
                    codec_str,
                    THEME.on_primary,
                    THEME.surface_container_low,
                ) {
                    return c;
                }
                return THEME.surface_container_low;
            }
            if y >= H - 120 {
                // Bottom control overlay
                if let Some(c) = draw_pill(x, y, PLAY_PAUSE_BTN, THEME.surface_container_high, Some(THEME.border)) {
                    if c != THEME.surface_container_high { return c; }
                    let icon: &[u8] = if player.is_playing { b"||" } else { b">" };
                    let lw = font::measure(icon, 2);
                    let lx = PLAY_PAUSE_BTN.x + (PLAY_PAUSE_BTN.w.saturating_sub(lw)) / 2;
                    let ly = PLAY_PAUSE_BTN.y + (PLAY_PAUSE_BTN.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, lx, ly, 2, icon, THEME.on_surface, THEME.surface_container_high) { return tc; }
                    return THEME.surface_container_high;
                }
                if let Some(c) = draw_pill(x, y, FULLSCREEN_BTN, THEME.surface_container_high, Some(THEME.border)) {
                    if c != THEME.surface_container_high { return c; }
                    let lbl = b"Exit Full";
                    let lw = outline_text::drawn_advance(lbl, 2, None).unwrap_or_else(|| font::measure(lbl, 2));
                    let lx = FULLSCREEN_BTN.x + (FULLSCREEN_BTN.w.saturating_sub(lw)) / 2;
                    let ly = FULLSCREEN_BTN.y + (FULLSCREEN_BTN.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, lx, ly, 2, lbl, THEME.on_surface, THEME.surface_container_high) { return tc; }
                    return THEME.surface_container_high;
                }
                return THEME.surface_container_low;
            }
            let t = (player.position_ms * 255 / player.duration_ms.max(1)).min(255) as usize;
            return blend_argb(THEME.surface_container_low, THEME.surface_container, t);
        }
    }

    // Fullscreen viewer: one picture, zoomed and panned in bounds, with its
    // caption, its position in the set, and a close control.
    if app.photo_fullscreen && app.video_player.is_none() {
        // The picture first: every chrome pixel below paints over it.
        let picture = viewer_picture_pixel(x, y, app, media);

        // Floating close control in the top-left. It is tested before the
        // picture's placeholder text so the control is always legible.
        let exit_rect = VIEWER_CLOSE;
        if exit_rect.contains(x, y) {
            if let Some(c) = draw_pill(x, y, exit_rect, 0xCC111214, Some(THEME.border)) {
                if c != 0xCC111214 {
                    return c;
                }
                let lbl = b"<";
                let lw = outline_text::drawn_advance(lbl, 2, None)
                    .unwrap_or_else(|| font::measure(lbl, 2));
                let lx = exit_rect.x + (exit_rect.w.saturating_sub(lw)) / 2;
                let ly =
                    exit_rect.y + (exit_rect.h.saturating_sub(font::line_height(2))) / 2;
                if let Some(tc) = text(x, y, lx, ly, 2, lbl, 0xFFFFFFFF, 0xCC111214) {
                    return tc;
                }
                return c;
            }
        }

        // Zoom readout, from the actual thousandths the viewer is using.
        if app.photo_zoom > 1000 {
            let z_rect = VIEWER_ZOOM;
            if z_rect.contains(x, y) {
                let mut z_buf = [0u8; 8];
                let zn = write_zoom_label(app.photo_zoom, &mut z_buf);
                if let Some(c) = draw_pill(x, y, z_rect, 0xCC111214, Some(THEME.border)) {
                    let lw = outline_text::drawn_advance(&z_buf[..zn], 2, None)
                        .unwrap_or_else(|| font::measure(&z_buf[..zn], 2));
                    let lx = z_rect.x + (z_rect.w.saturating_sub(lw)) / 2;
                    let ly = z_rect.y + (z_rect.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, lx, ly, 2, &z_buf[..zn], THEME.primary, 0xCC111214) {
                        return tc;
                    }
                    return c;
                }
            }
        }

        // A video has no decoded frame to show; saying so is the honest
        // picture, and it is drawn over the viewer's neutral fill.
        if let Media::StorageItem(idx) = media {
            if idx < app.storage_count && app.storage_items[idx].is_video {
                if let Some(c) = text_centered(
                    x,
                    y,
                    MARGIN,
                    H / 2 - 10,
                    W - 2 * MARGIN,
                    2,
                    b"No frame decoded",
                    THEME.on_surface,
                    THEME.surface_container,
                ) {
                    return c;
                }
                let note: &[u8] = if app.video_note_len > 0 {
                    &app.video_note[..app.video_note_len]
                } else {
                    b"This build has no video decoder."
                };
                if let Some(c) = text_centered(
                    x,
                    y,
                    MARGIN,
                    H / 2 + 30,
                    W - 2 * MARGIN,
                    1,
                    note,
                    THEME.on_surface_variant,
                    THEME.surface_container,
                ) {
                    return c;
                }
            }
        }

        // Caption scrim: the title and the position line sit on a dark plate,
        // because a caption over a photograph cannot borrow the app's surface
        // without covering the picture it describes.
        if VIEWER_CAPTION.contains(x, y) {
            let scrim = 0xCC000000;
            if app.viewer_caption_len > 0 {
                let mut cap_buf = [0u8; 48];
                let cap_w = W - 2 * MARGIN;
                let n = font::ellipsize(&app.viewer_caption[..app.viewer_caption_len], 2, cap_w, &mut cap_buf);
                if let Some(c) = text(x, y, MARGIN, VIEWER_CAPTION_TITLE_Y, 2, &cap_buf[..n], 0xFFFFFFFF, scrim) {
                    return c;
                }
            }
            if app.viewer_position_len > 0 {
                let pos = &app.viewer_position[..app.viewer_position_len];
                let pw = font::measure(pos, 1);
                if let Some(c) = text(
                    x,
                    y,
                    W - MARGIN - pw,
                    VIEWER_CAPTION_POSITION_Y,
                    1,
                    pos,
                    0xD0FFFFFF,
                    scrim,
                ) {
                    return c;
                }
            }
            return scrim;
        }

        return picture;
    }

    // Delete confirmation: the only path that unlinks a document.
    if let Some(target) = app.delete_confirm {
        if DELETE_SHEET.contains(x, y) {
            if let Some(c) = delete_sheet_pixel(x, y, app, target) {
                return c;
            }
        }
    }

    // App bar: back control + CRUD / Aspect buttons + title/meta
    if y < DETAIL_BAR_H {
        if y == DETAIL_BAR_H - 1 {
            return THEME.border;
        }
        if let Some(c) = std::design::back_button::pixel_for_theme(x, y, &THEME) {
            return c;
        }

        // Aspect toggle button for video player (Fit vs Fill)
        if let Some(ref player) = app.video_player {
            let aspect_lbl: &[u8] = if player.is_fill { b"Fill" } else { b"Fit" };
            let aspect_color = if player.is_fill { THEME.primary } else { THEME.on_surface };
            if let Some(c) = draw_pill(x, y, ASPECT_BTN, THEME.surface_container_high, Some(THEME.border)) {
                if c != THEME.surface_container_high { return c; }
                let lw = outline_text::drawn_advance(aspect_lbl, 2, None).unwrap_or_else(|| font::measure(aspect_lbl, 2));
                let lx = ASPECT_BTN.x + (ASPECT_BTN.w.saturating_sub(lw)) / 2;
                let ly = ASPECT_BTN.y + (ASPECT_BTN.h.saturating_sub(font::line_height(2))) / 2;
                if let Some(tc) = text(x, y, lx, ly, 2, aspect_lbl, aspect_color, THEME.surface_container_high) { return tc; }
                return THEME.surface_container_high;
            }
        }

        // Fullscreen toggle button for photo viewer
        if app.video_player.is_none() {
            if let Some(c) = draw_pill(x, y, PHOTO_FULLSCREEN_BTN, THEME.surface_container_high, Some(THEME.border)) {
                if c != THEME.surface_container_high { return c; }
                let lbl = b"Full";
                let lw = outline_text::drawn_advance(lbl, 2, None).unwrap_or_else(|| font::measure(lbl, 2));
                let lx = PHOTO_FULLSCREEN_BTN.x + (PHOTO_FULLSCREEN_BTN.w.saturating_sub(lw)) / 2;
                let ly = PHOTO_FULLSCREEN_BTN.y + (PHOTO_FULLSCREEN_BTN.h.saturating_sub(font::line_height(2))) / 2;
                if let Some(tc) = text(x, y, lx, ly, 2, lbl, THEME.on_surface, THEME.surface_container_high) { return tc; }
                return THEME.surface_container_high;
            }
        }

        let text_x = std::design::back_button::X + std::design::back_button::SIZE + spacing::GRID_16;
        let text_w = W.saturating_sub(text_x + 100);
        let title_bytes = app.detail_title();
        if y >= DETAIL_TITLE_Y && y < DETAIL_TITLE_Y + font::line_height(2) {
            let mut buf = [0u8; 48];
            let n = font::ellipsize(title_bytes, 2, text_w, &mut buf);
            if let Some(c) = text(
                x,
                y,
                text_x,
                DETAIL_TITLE_Y,
                2,
                &buf[..n],
                THEME.on_surface,
                THEME.surface_container,
            ) {
                return c;
            }
        }
        if y >= DETAIL_META_Y && y < DETAIL_META_Y + font::line_height(2) {
            let mut buf = [0u8; 64];
            let n = font::ellipsize(&app.detail_meta[..app.detail_meta_len], 2, text_w, &mut buf);
            if let Some(c) = text(
                x,
                y,
                text_x,
                DETAIL_META_Y,
                2,
                &buf[..n],
                THEME.on_surface_variant,
                THEME.surface_container,
            ) {
                return c;
            }
        }
        return THEME.surface_container;
    }

    // Floating Info Sheet Overlay (for photos/wallpapers)
    if app.show_info_overlay && app.video_player.is_none() {
        let sheet = info_sheet_rect();
        if sheet.contains(x, y) {
            if let Some(shape) = draw_rounded_rect(x, y, sheet, radius::CARD, THEME.surface_container, Some(THEME.primary), 2) {
                if shape == THEME.primary { return THEME.primary; }

                // Title
                if let Some(c) = text(x, y, sheet.x + 20, sheet.y + 20, 2, b"Media Information", THEME.on_surface, THEME.surface_container) {
                    return c;
                }

                // Divider
                if y == sheet.y + 56 {
                    return THEME.border;
                }

                // Line 1: File Name
                let name_lbl = b"File: ";
                let nw = font::measure(name_lbl, 2);
                if let Some(c) = text(x, y, sheet.x + 20, sheet.y + 70, 2, name_lbl, THEME.on_surface_variant, THEME.surface_container) {
                    return c;
                }
                let title_bytes = app.detail_title();
                let mut nb = [0u8; 48];
                let nlen = font::ellipsize(title_bytes, 2, sheet.w.saturating_sub(40 + nw), &mut nb);
                if let Some(c) = text(x, y, sheet.x + 20 + nw, sheet.y + 70, 2, &nb[..nlen], THEME.on_surface, THEME.surface_container) {
                    return c;
                }

                // Line 2: Resolution
                //
                // WHY the source is named: a number without a source is a
                // claim, and the sheet's job is to say what is known about
                // the document and where each fact came from.
                let res_lbl = b"Resolution: ";
                let rw = font::measure(res_lbl, 2);
                if let Some(c) = text(x, y, sheet.x + 20, sheet.y + 104, 2, res_lbl, THEME.on_surface_variant, THEME.surface_container) {
                    return c;
                }
                let mut res_buf = [0u8; 48];
                let rn = if app.detail_w > 0 && app.detail_h > 0 {
                    let mut n = append_u64(&mut res_buf, 0, app.detail_w as u64);
                    n = append(&mut res_buf, n, b" x ");
                    n = append_u64(&mut res_buf, n, app.detail_h as u64);
                    let n = append(&mut res_buf, n, b" px");
                    append(&mut res_buf, n, b" (file header)")
                } else {
                // WHY the fallback is not the panel's own size: the old one
                // was the resolution of the screen this app draws on, shown
                // under a "Resolution:" label as if it were a measurement of
                // the media. The media's dimensions are unknown until its
                // header is read, and this build reads it when it can.
                    append(&mut res_buf, 0, b"not measured")
                };
                if let Some(c) = text(x, y, sheet.x + 20 + rw, sheet.y + 104, 2, &res_buf[..rn], THEME.on_surface, THEME.surface_container) {
                    return c;
                }

                // Line 3: File Size
                let size_lbl = b"Size: ";
                let sw = font::measure(size_lbl, 2);
                if let Some(c) = text(x, y, sheet.x + 20, sheet.y + 138, 2, size_lbl, THEME.on_surface_variant, THEME.surface_container) {
                    return c;
                }
                let mut sz_buf = [0u8; 48];
                let sn = if let Media::StorageItem(idx) = media {
                    if idx < app.storage_count {
                        let n = append_u64(&mut sz_buf, 0, app.storage_items[idx].size);
                        let n = append(&mut sz_buf, n, b" bytes");
                        append(&mut sz_buf, n, b" (device index)")
                    } else {
                        append(&mut sz_buf, 0, b"not in the index")
                    }
                } else {
                    append(&mut sz_buf, 0, b"built-in artwork")
                };
                if let Some(c) = text(x, y, sheet.x + 20 + sw, sheet.y + 138, 2, &sz_buf[..sn], THEME.on_surface, THEME.surface_container) {
                    return c;
                }

                // Line 4: Modified
                //
                // WHY it is here and not left out: the platform's document
                // index holds a modification time for every document it
                // knows, and a sheet that leaves it out throws away a fact
                // the app already has.
                let mod_lbl = b"Modified: ";
                let mw = font::measure(mod_lbl, 2);
                if let Some(c) = text(x, y, sheet.x + 20, sheet.y + 172, 2, mod_lbl, THEME.on_surface_variant, THEME.surface_container) {
                    return c;
                }
                let mut mod_buf = [0u8; 48];
                let modn = if let Media::StorageItem(idx) = media {
                    if idx < app.storage_count {
                        let mtime = app.storage_items[idx].mtime;
                        if mtime == 0 {
                            // The platform's VFS leaves the index's modification
                            // tick at zero for files it created without a clock
                            // source. A single zero is not a date, and printing
                            // "0 ticks" beside "Modified" reads as one.
                            append(&mut mod_buf, 0, b"not recorded by the index")
                        } else {
                            let n = append_u64(&mut mod_buf, 0, mtime);
                            append(&mut mod_buf, n, b" ticks (device index)")
                        }
                    } else {
                        append(&mut mod_buf, 0, b"not in the index")
                    }
                } else {
                    append(&mut mod_buf, 0, b"built-in artwork")
                };
                if let Some(c) = text(x, y, sheet.x + 20 + mw, sheet.y + 172, 2, &mod_buf[..modn], THEME.on_surface, THEME.surface_container) {
                    return c;
                }

                // Line 5: Path
                let path_lbl = b"Location: ";
                let pw = font::measure(path_lbl, 2);
                if let Some(c) = text(x, y, sheet.x + 20, sheet.y + 206, 2, path_lbl, THEME.on_surface_variant, THEME.surface_container) {
                    return c;
                }
                let path_bytes = if let Media::StorageItem(idx) = media {
                    if idx < app.storage_count {
                        &app.storage_items[idx].path[..app.storage_items[idx].path_len]
                    } else {
                        b"/storage"
                    }
                } else {
                    // WHY not a path: the old fallback named a directory
                    // under the system's image tree, a path that does not
                    // exist on this platform. A built-in wallpaper is not a
                    // file, and saying where it lives would be a claim
                    // about a filesystem the app never read.
                    b"built-in wallpaper"
                };
                let mut pb = [0u8; 48];
                let pn = font::ellipsize(path_bytes, 2, sheet.w.saturating_sub(40 + pw), &mut pb);
                if let Some(c) = text(x, y, sheet.x + 20 + pw, sheet.y + 206, 2, &pb[..pn], THEME.on_surface, THEME.surface_container) {
                    return c;
                }

                // Line 6: Format
                let fmt_lbl = b"Format: ";
                let fw = font::measure(fmt_lbl, 2);
                if let Some(c) = text(x, y, sheet.x + 20, sheet.y + 240, 2, fmt_lbl, THEME.on_surface_variant, THEME.surface_container) {
                    return c;
                }
                let fmt_str: &[u8] = if let Media::StorageItem(idx) = media {
                    let name = &app.storage_items[idx].name[..app.storage_items[idx].name_len];
                    // WHY the format line names the container and nothing
                    // more: the old line said "Direct Scanout", which claimed
                    // a display path this app does not own and cannot prove.
                    // Every branch below is a format the name states; a name
                    // this list does not know says it is unrecognised rather
                    // than guessing a decoder from a prefix.
                    if name.ends_with(b".ppm") { b"PPM / Portable Pixmap" }
                    else if name.ends_with(b".bmp") { b"BMP / Bitmap Raster" }
                    else if name.ends_with(b".qoi") { b"QOI / Quite OK Image Format" }
                    else if name.ends_with(b".raw") { b"RAW / Uncompressed Raster" }
                    else if name.ends_with(b".mjpeg") || name.ends_with(b".mjpg") { b"MJPEG / Motion JPEG" }
                    else if name.ends_with(b".png") { b"PNG / Portable Network Graphics" }
                    else if name.ends_with(b".jpg") || name.ends_with(b".jpeg") { b"JPEG / JFIF Image" }
                    else if name.ends_with(b".gif") { b"GIF / Graphics Interchange" }
                    else if name.ends_with(b".webp") { b"WebP Image" }
                    else if name.ends_with(b".avi") { b"AVI Video Container" }
                    else if name.ends_with(b".mp4") { b"MP4 Video Container" }
                    else if name.ends_with(b".webm") { b"WebM Video Container" }
                    else if name.ends_with(b".mkv") { b"Matroska Video Container" }
                    else if name.ends_with(b".mov") { b"QuickTime Video Container" }
                    else { b"Unrecognised media format" }
                } else {
                    b"Vector Silhouette Wall Reference"
                };
                if let Some(c) = text(x, y, sheet.x + 20 + fw, sheet.y + 240, 2, fmt_str, THEME.on_surface, THEME.surface_container) {
                    return c;
                }

                // The "open with" button, which hands the document to the app
                // that declared a handler for its media type.
                let open_with_btn = info_open_with_btn();
                if let Some(oc) = draw_pill(x, y, open_with_btn, THEME.surface_container_high, Some(THEME.border)) {
                    if oc != THEME.surface_container_high { return oc; }
                    let o_lbl = b"Open with";
                    let ow = outline_text::drawn_advance(o_lbl, 2, None).unwrap_or_else(|| font::measure(o_lbl, 2));
                    let ox_pos = open_with_btn.x + (open_with_btn.w.saturating_sub(ow)) / 2;
                    let oy_pos = open_with_btn.y + (open_with_btn.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, ox_pos, oy_pos, 2, o_lbl, THEME.on_surface, THEME.surface_container_high) { return tc; }
                    return THEME.surface_container_high;
                }

                // Dismiss Button
                let dismiss_btn = info_dismiss_btn();
                if let Some(dc) = draw_pill(x, y, dismiss_btn, THEME.surface_container_high, Some(THEME.border)) {
                    if dc != THEME.surface_container_high { return dc; }
                    let d_lbl = b"Dismiss";
                    let dw = outline_text::drawn_advance(d_lbl, 2, None).unwrap_or_else(|| font::measure(d_lbl, 2));
                    let dx_pos = dismiss_btn.x + (dismiss_btn.w.saturating_sub(dw)) / 2;
                    let dy_pos = dismiss_btn.y + (dismiss_btn.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, dx_pos, dy_pos, 2, d_lbl, THEME.on_surface, THEME.surface_container_high) { return tc; }
                    return THEME.surface_container_high;
                }

                return THEME.surface_container;
            }
        }
    }

    // Viewport: Image or Video canvas
    if y >= DETAIL_VIEW_Y0 && y < DETAIL_VIEW_Y1 && x >= MARGIN && x < W - MARGIN {
        let view = Rect::new(DETAIL_VIEW_X, DETAIL_VIEW_Y0, DETAIL_VIEW_W, DETAIL_VIEW_H);
        let shape = match draw_rounded_rect(
            x,
            y,
            view,
            radius::SMALL,
            DETAIL_PLATE,
            Some(DETAIL_PLATE_EDGE),
            1,
        ) {
            Some(c) => c,
            // The corner cut-outs and the margin columns beside the plate: the
            // page, which is what the plate is now visibly set off from.
            None => return THEME.surface,
        };
        if shape == DETAIL_PLATE_EDGE {
            return DETAIL_PLATE_EDGE;
        }

        // A video has no frame this build can decode. The inspection view says
        // so in place of the picture instead of filling the rectangle with a
        // surface that reads as a blank photograph.
        if let Media::StorageItem(idx) = media {
            if idx < app.storage_count && app.storage_items[idx].is_video {
                let cy = DETAIL_VIEW_Y0 + DETAIL_VIEW_H / 2 - 20;
                if let Some(c) = text_centered(
                    x,
                    y,
                    DETAIL_VIEW_X,
                    cy,
                    DETAIL_VIEW_W,
                    2,
                    b"No frame decoded",
                    THEME.on_surface,
                    DETAIL_PLATE,
                ) {
                    return c;
                }
                let note: &[u8] = if app.video_note_len > 0 {
                    &app.video_note[..app.video_note_len]
                } else {
                    b"This build has no video decoder."
                };
                if let Some(c) = text_centered(
                    x,
                    y,
                    DETAIL_VIEW_X,
                    cy + 40,
                    DETAIL_VIEW_W,
                    1,
                    note,
                    THEME.on_surface_variant,
                    DETAIL_PLATE,
                ) {
                    return c;
                }
                return DETAIL_PLATE;
            }
        }

        if let Some(ref player) = app.video_player {
            // Video surface: handle Fit vs Fill
            let video_rect = if player.is_fill {
                view
            } else {
                let fit_h = view.w * 9 / 16;
                let fit_y = view.y + (view.h.saturating_sub(fit_h)) / 2;
                Rect::new(view.x, fit_y, view.w, fit_h)
            };

            if !video_rect.contains(x, y) {
                // Letterbox black bars.
                //
                // WHY black and not the platform's darkest surface: the bars
                // are the *picture's* letterbox, the way a film is letterboxed
                // in a cinema, and a bar that carried the app's surface colour
                // would read as part of the app. The app's chrome around the
                // picture comes from the platform's theme.
                return 0xFF000000;
            }

            // The video surface.
            //
            // WHY it is a flat surface and not a picture: this build has no
            // video decoder, so there is no frame to show. The surface used
            // to be an animated scanline ramp labelled as a direct scanout,
            // which read as a playing video and was nothing of the sort.
            //
            // WHY it is the plate's own fill and not a second surface: a
            // `surface_container` canvas inside a `surface_container_low` plate
            // is a step of 1.12:1 -- a frame drawn twice and seen neither way.
            // One plate, one fill; the badge and the note are inked on it, at
            // 17.68:1 and 6.78:1.
            let v_bg = DETAIL_PLATE;

            // Codec watermark badge
            //
            // WHY the run is cut to the plate's own lane: the claim is one
            // sentence of forty-one characters and the plate is 336 rows wide set
            // 16 rows in, so the run measured 376 rows at the caption rung and the
            // last 57 of them inked the page *past* the plate's edge -- with the
            // plate's fill named as their background, so the overflow carried a
            // ground that is not under it. `font::ellipsize` to the lane the plate
            // gives the run is what every other platform string on this surface
            // pays for; the watermark was the one that had been inked unbounded.
            if y >= video_rect.y + 12 && y < video_rect.y + 12 + font::line_height(1) {
                let badge = player.codec.as_str().as_bytes();
                let lane = video_rect.w.saturating_sub(32);
                let mut buf = [0u8; 96];
                let n = font::ellipsize(badge, 1, lane, &mut buf);
                if n > 0 {
                    if let Some(c) =
                        text(x, y, video_rect.x + 16, video_rect.y + 12, 1, &buf[..n], THEME.primary, v_bg)
                    {
                        return c;
                    }
                }
            }

            // WHY the surface says it cannot decode: the tile is otherwise a
            // blank rectangle, and a blank rectangle reads as a broken image
            // rather than as an honest absence.
            let no_decode = b"No video decoder on this device";
            let nw = font::measure(no_decode, 1);
            let nx = video_rect.x + (video_rect.w.saturating_sub(nw)) / 2;
            let ny = video_rect.y + (video_rect.h.saturating_sub(font::line_height(1))) / 2;
            if let Some(c) = text(x, y, nx, ny, 1, no_decode, THEME.on_surface_variant, v_bg) {
                return c;
            }

            return v_bg;
        }

        match media {
            Media::Wallpaper(idx) => {
                let scene = &walls::SCENES[idx];
                return scene_fit(scene, x, y, view);
            }
            Media::Photo(idx) => {
                let Some(photo) = PHOTOS.get(idx) else {
                    return DETAIL_PLATE;
                };
                let t = ((y - DETAIL_VIEW_Y0) * 255 / (DETAIL_VIEW_Y1 - DETAIL_VIEW_Y0)).min(255);
                return blend_argb(photo.primary_color, photo.secondary_color, t);
            }
            Media::StorageItem(idx) => {
                if app.storage_items.get(idx).is_none() {
                    return DETAIL_PLATE;
                }
                let (src_w, src_h) = if app.detail_rgba_len > 0 && app.detail_w > 0 && app.detail_h > 0 {
                    (app.detail_w as usize, app.detail_h as usize)
                } else {
                    let thumb = unsafe { STORAGE_THUMBS[idx] };
                    if thumb.valid {
                        (THUMB_W, THUMB_H)
                    } else {
                        (0, 0)
                    }
                };
                if src_w == 0 || src_h == 0 {
                    return DETAIL_PLATE;
                }
                // The preview keeps the picture's aspect; the spare space stays
                // the plate's own fill so the rounded corners stay clean.
                let (fit_w, fit_h) = fit_size(view.w, view.h, src_w, src_h);
                let left = view.x + (view.w - fit_w) / 2;
                let top = view.y + (view.h - fit_h) / 2;
                if x < left || y < top || x >= left + fit_w || y >= top + fit_h {
                    return DETAIL_PLATE;
                }
                let img_x = ((x - left) * src_w / fit_w.max(1)).min(src_w - 1);
                let img_y = ((y - top) * src_h / fit_h.max(1)).min(src_h - 1);
                if app.detail_rgba_len > 0 && app.detail_w > 0 && app.detail_h > 0 {
                    let offset = (img_y * src_w + img_x) * 4;
                    if let Some(colour) = decoded_detail_pixel(offset, app.detail_rgba_len) {
                        return colour;
                    }
                }
                let thumb = unsafe { STORAGE_THUMBS[idx] };
                if thumb.valid {
                    if let Some(colour) = thumb.sample(
                        img_x * THUMB_W / src_w.max(1),
                        img_y * THUMB_H / src_h.max(1),
                    ) {
                        return colour;
                    }
                }
                return DETAIL_PLATE;
            }
        }
    }

    // Video Player interactive controls (Play/Pause, Scrub bar, Time, Fullscreen)
    if let Some(ref player) = app.video_player {
        if let Some(c) = draw_pill(x, y, PLAY_PAUSE_BTN, THEME.surface_container_high, Some(THEME.border)) {
            if c != THEME.surface_container_high { return c; }
            let icon: &[u8] = if player.is_playing { b"||" } else { b">" };
            let lw = font::measure(icon, 2);
            let lx = PLAY_PAUSE_BTN.x + (PLAY_PAUSE_BTN.w.saturating_sub(lw)) / 2;
            let ly = PLAY_PAUSE_BTN.y + (PLAY_PAUSE_BTN.h.saturating_sub(font::line_height(2))) / 2;
            if let Some(tc) = text(x, y, lx, ly, 2, icon, THEME.on_surface, THEME.surface_container_high) { return tc; }
            return THEME.surface_container_high;
        }

        // Scrub track with Neon Cyan progress and circular seek head thumb
        if SCRUB_BAR.contains(x, y) {
            let progress_w = (player.position_ms as usize * SCRUB_BAR.w / player.duration_ms.max(1) as usize).min(SCRUB_BAR.w);
            let thumb_x = SCRUB_BAR.x + progress_w;
            let thumb_cy = SCRUB_BAR.y + SCRUB_BAR.h / 2;
            let dx = x as isize - thumb_x as isize;
            let dy = y as isize - thumb_cy as isize;
            if dx * dx + dy * dy <= 49 {
                if dx * dx + dy * dy >= 25 {
                    return THEME.primary;
                }
                return 0xFFFFFFFF;
            }
            if x < thumb_x {
                return THEME.primary;
            }
            return THEME.border;
        }

        // Timestamp readout in Scale 2 Body
        if y >= DETAIL_VIEW_Y1 + 114 && y < DETAIL_VIEW_Y1 + 114 + font::line_height(2) {
            let mut time_buf = [0u8; 32];
            let tn = format_video_time(player.position_ms, player.duration_ms, &mut time_buf);
            if let Some(c) = text(x, y, MARGIN, DETAIL_VIEW_Y1 + 114, 2, &time_buf[..tn], THEME.on_surface, THEME.surface) {
                return c;
            }
        }

        // Fullscreen toggle button
        if let Some(c) = draw_pill(x, y, FULLSCREEN_BTN, THEME.surface_container_high, Some(THEME.border)) {
            if c != THEME.surface_container_high { return c; }
            let lbl = b"Fullscreen";
            let lw = outline_text::drawn_advance(lbl, 2, None).unwrap_or_else(|| font::measure(lbl, 2));
            let lx = FULLSCREEN_BTN.x + (FULLSCREEN_BTN.w.saturating_sub(lw)) / 2;
            let ly = FULLSCREEN_BTN.y + (FULLSCREEN_BTN.h.saturating_sub(font::line_height(2))) / 2;
            if let Some(tc) = text(x, y, lx, ly, 2, lbl, THEME.on_surface, THEME.surface_container_high) { return tc; }
            return THEME.surface_container_high;
        }
    }

    // Photo Viewer Bottom Action Bar (Favorite, Info, Delete)
    if app.video_player.is_none() {
        let is_fav = if let Media::StorageItem(idx) = media {
            app.storage_items.get(idx).map(|it| it.is_favourite).unwrap_or(false)
        } else {
            false
        };
        // WHY Favorite and Delete exist only for a stored document: a built-in
        // wallpaper is not a file, so there is nothing to unlink and no stored
        // favourite flag to flip. Painting the controls for one would offer an
        // action the app cannot perform.
        if matches!(media, Media::StorageItem(_)) {
            let fav_bg = if is_fav { THEME.warning } else { THEME.surface_container_high };
            if let Some(c) = draw_pill(x, y, PHOTO_FAV_BTN, fav_bg, Some(THEME.border)) {
                if c != fav_bg { return c; }
                let fav_lbl = b"Fav";
                let lw = outline_text::drawn_advance(fav_lbl, 2, None).unwrap_or_else(|| font::measure(fav_lbl, 2));
                let lx = PHOTO_FAV_BTN.x + (PHOTO_FAV_BTN.w.saturating_sub(lw)) / 2;
                let ly = PHOTO_FAV_BTN.y + (PHOTO_FAV_BTN.h.saturating_sub(font::line_height(2))) / 2;
                let tc_color = if is_fav { 0xFFFFFFFF } else { THEME.on_surface };
                if let Some(tc) = text(x, y, lx, ly, 2, fav_lbl, tc_color, fav_bg) { return tc; }
                return fav_bg;
            }
        }

        let info_bg = if app.show_info_overlay { THEME.primary } else { THEME.surface_container_high };
        if let Some(c) = draw_pill(x, y, DETAIL_INFO, info_bg, Some(THEME.border)) {
            if c != info_bg { return c; }
            let info_lbl = b"Info";
            let lw = outline_text::drawn_advance(info_lbl, 2, None).unwrap_or_else(|| font::measure(info_lbl, 2));
            let lx = DETAIL_INFO.x + (DETAIL_INFO.w.saturating_sub(lw)) / 2;
            let ly = DETAIL_INFO.y + (DETAIL_INFO.h.saturating_sub(font::line_height(2))) / 2;
            let tc_color = if app.show_info_overlay { 0xFFFFFFFF } else { THEME.on_surface };
            if let Some(tc) = text(x, y, lx, ly, 2, info_lbl, tc_color, info_bg) { return tc; }
            return info_bg;
        }

        if matches!(media, Media::StorageItem(_)) {
            if let Some(c) = draw_pill(x, y, PHOTO_DEL_BTN, THEME.surface_container_high, Some(THEME.error)) {
                if c != THEME.surface_container_high { return c; }
                let del_lbl = b"Del";
                let lw = outline_text::drawn_advance(del_lbl, 2, None).unwrap_or_else(|| font::measure(del_lbl, 2));
                let lx = PHOTO_DEL_BTN.x + (PHOTO_DEL_BTN.w.saturating_sub(lw)) / 2;
                let ly = PHOTO_DEL_BTN.y + (PHOTO_DEL_BTN.h.saturating_sub(font::line_height(2))) / 2;
                if let Some(tc) = text(x, y, lx, ly, 2, del_lbl, THEME.error, THEME.surface_container_high) { return tc; }
                return THEME.surface_container_high;
            }
        }

        // A video is not a wallpaper stock: "Set as Wallpaper" is drawn only
        // for the media the wallpaper action can actually take.
        let can_be_wallpaper = match media {
            Media::Wallpaper(_) => true,
            Media::StorageItem(idx) => idx < app.storage_count && !app.storage_items[idx].is_video,
            Media::Photo(_) => false,
        };
        if can_be_wallpaper && !app.show_wallpaper_sheet {
            if let Some(c) = draw_pill(x, y, SET_WALLPAPER_BTN, THEME.surface_container_high, Some(THEME.border)) {
                if c != THEME.surface_container_high { return c; }
                let lbl = b"Set as Wallpaper";
                let lw = outline_text::drawn_advance(lbl, 2, None).unwrap_or_else(|| font::measure(lbl, 2));
                let lx = SET_WALLPAPER_BTN.x + (SET_WALLPAPER_BTN.w.saturating_sub(lw)) / 2;
                let ly = SET_WALLPAPER_BTN.y + (SET_WALLPAPER_BTN.h.saturating_sub(font::line_height(2))) / 2;
                if let Some(tc) = text(x, y, lx, ly, 2, lbl, THEME.on_surface, THEME.surface_container_high) { return tc; }
                return THEME.surface_container_high;
            }
        } else if app.show_wallpaper_sheet {
            // Target selector sheet modal (elevated surface with crisp border)
            if let Some(c) = draw_rounded_rect(x, y, WP_SHEET_RECT, radius::CARD, THEME.surface_container, Some(THEME.border), 2) {
                if c != THEME.surface_container { return c; }
                // Title
                let title = b"Set as Wallpaper";
                let tw = outline_text::drawn_advance(title, 2, None).unwrap_or_else(|| font::measure(title, 2));
                let tx = WP_SHEET_RECT.x + (WP_SHEET_RECT.w.saturating_sub(tw)) / 2;
                if let Some(tc) = text_bold(x, y, tx, WP_SHEET_TITLE_Y, 2, title, THEME.on_surface, THEME.surface_container) { return tc; }

                // Home button
                if let Some(bc) = draw_pill(x, y, WP_TARGET_HOME_BTN, THEME.surface_container_high, Some(THEME.border)) {
                    if bc != THEME.surface_container_high { return bc; }
                    let lbl = b"Home Screen";
                    let lw = outline_text::drawn_advance(lbl, 2, None).unwrap_or_else(|| font::measure(lbl, 2));
                    let lx = WP_TARGET_HOME_BTN.x + (WP_TARGET_HOME_BTN.w.saturating_sub(lw)) / 2;
                    let ly = WP_TARGET_HOME_BTN.y + (WP_TARGET_HOME_BTN.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, lx, ly, 2, lbl, THEME.on_surface, THEME.surface_container_high) { return tc; }
                    return THEME.surface_container_high;
                }

                // Lock button
                if let Some(bc) = draw_pill(x, y, WP_TARGET_LOCK_BTN, THEME.surface_container_high, Some(THEME.border)) {
                    if bc != THEME.surface_container_high { return bc; }
                    let lbl = b"Lock Screen";
                    let lw = outline_text::drawn_advance(lbl, 2, None).unwrap_or_else(|| font::measure(lbl, 2));
                    let lx = WP_TARGET_LOCK_BTN.x + (WP_TARGET_LOCK_BTN.w.saturating_sub(lw)) / 2;
                    let ly = WP_TARGET_LOCK_BTN.y + (WP_TARGET_LOCK_BTN.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, lx, ly, 2, lbl, THEME.on_surface, THEME.surface_container_high) { return tc; }
                    return THEME.surface_container_high;
                }

                // Both button
                if let Some(bc) = draw_pill(x, y, WP_TARGET_BOTH_BTN, THEME.primary, None) {
                    if bc != THEME.primary { return bc; }
                    let lbl = b"Both Screens";
                    let lw = outline_text::drawn_advance(lbl, 2, None).unwrap_or_else(|| font::measure(lbl, 2));
                    let lx = WP_TARGET_BOTH_BTN.x + (WP_TARGET_BOTH_BTN.w.saturating_sub(lw)) / 2;
                    let ly = WP_TARGET_BOTH_BTN.y + (WP_TARGET_BOTH_BTN.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, lx, ly, 2, lbl, THEME.on_primary, THEME.primary) { return tc; }
                    return THEME.primary;
                }

                // Cancel button
                if let Some(bc) = draw_pill(x, y, WP_TARGET_CANCEL_BTN, THEME.surface_container_high, Some(THEME.border)) {
                    if bc != THEME.surface_container_high { return bc; }
                    let lbl = b"Cancel";
                    let lw = outline_text::drawn_advance(lbl, 2, None).unwrap_or_else(|| font::measure(lbl, 2));
                    let lx = WP_TARGET_CANCEL_BTN.x + (WP_TARGET_CANCEL_BTN.w.saturating_sub(lw)) / 2;
                    let ly = WP_TARGET_CANCEL_BTN.y + (WP_TARGET_CANCEL_BTN.h.saturating_sub(font::line_height(2))) / 2;
                    if let Some(tc) = text(x, y, lx, ly, 2, lbl, THEME.on_surface_variant, THEME.surface_container_high) { return tc; }
                    return THEME.surface_container_high;
                }

                return THEME.surface_container;
            }
        }
    }

    // Close control: 256 x 56 pill
    if let Some(c) = draw_pill(x, y, CLOSE, THEME.surface_container_high, Some(THEME.border)) {
        if c != THEME.surface_container_high {
            return c;
        }
        let label = b"Close";
        let lw = outline_text::drawn_advance(label, 2, None).unwrap_or_else(|| font::measure(label, 2));
        let lx = CLOSE.x + (CLOSE.w.saturating_sub(lw)) / 2;
        let ly = CLOSE.y + (CLOSE.h.saturating_sub(font::line_height(2))) / 2;
        if let Some(c) = text(x, y, lx, ly, 2, label, THEME.on_surface, THEME.surface_container_high) {
            return c;
        }
        return THEME.surface_container_high;
    }

    // Home gesture indicator.
    if HOME_PILL.contains(x, y) {
        return THEME.on_surface_variant;
    }

    THEME.surface
}

fn toast_pixel(x: usize, y: usize, app: &GalleryApp) -> Option<u32> {
    if app.toast_ticks == 0 || app.toast_len == 0 {
        return None;
    }
    if !TOAST_RECT.contains(x, y) {
        return None;
    }
    let bg = if app.toast_is_error { 0xFF3E1A1A } else { THEME.surface_container_high };
    let border = if app.toast_is_error { 0xFFE05050 } else { THEME.border };
    let fg = if app.toast_is_error { 0xFFFFFFFF } else { THEME.on_surface };

    if let Some(c) = draw_pill(x, y, TOAST_RECT, bg, Some(border)) {
        if c != bg {
            return Some(c);
        }
        let msg = &app.toast_msg[..app.toast_len];
        // WHY the message is cut to the pill's lane: a toast can name the file it
        // just deleted, and the 48-byte cap on `toast_msg` counts bytes, not
        // pixels -- at the body rung a name that fills it measures wider than the
        // 480 rows the pill is, and the centring below then collapses to the
        // pill's left edge while the ink keeps walking past its right, on top of
        // whatever the toast is laid over. `gallery::fitted_run` is this app's own
        // answer for a run wider than its plate.
        let lane = TOAST_RECT.w.saturating_sub(32);
        let mut trim = [0u8; 48];
        let run = gallery::fitted_run(msg, 2, lane, &mut trim);
        let lw = outline_text::drawn_advance(run, 2, None).unwrap_or_else(|| font::measure(run, 2));
        let lx = TOAST_RECT.x + (TOAST_RECT.w.saturating_sub(lw)) / 2;
        let ly = TOAST_RECT.y + (TOAST_RECT.h.saturating_sub(font::line_height(2))) / 2;
        if let Some(tc) = text(x, y, lx, ly, 2, run, fg, bg) {
            return Some(tc);
        }
        return Some(bg);
    }
    None
}

// -----------------------------------------------------------------------------
// Main screen
// -----------------------------------------------------------------------------
const STATUS_BAR_HEIGHT: usize = interos_std::design::viewport::STATUS_BAR_HEIGHT;

pub fn status_band() -> (usize, usize) {
    (0, STATUS_BAR_HEIGHT)
}

fn refresh_clock(app: &mut GalleryApp) {
    if let Some(now) = std::rtc::Reading::now() {
        app.clock = now.clock_text();
        app.clock_ok = true;
    } else {
        app.clock_ok = false;
    }
}

#[inline(never)]
fn gallery_pixel(x: usize, y: usize, app: &GalleryApp) -> u32 {
    if y < STATUS_BAR_HEIGHT {
        let band = interos_std::design::components::StatusBand::new(W);
        let clock = if app.clock_ok { Some(&app.clock[..]) } else { None };
        return band
            .pixel(x, y, clock, &interos_std::design::components::Instruments::unmeasured(), &THEME)
            .unwrap_or(THEME.surface);
    }
    if let Some(c) = toast_pixel(x, y, app) {
        return c;
    }

    if let Some(media) = app.open {
        return detail_pixel(x, y, app, media);
    }

    // 1. Header: back control + screen title + the measured subtitle + capture button
    if y < HEADER_H {
        // WHY the platform's chip and not this header's own pill: the pill was
        // drawn only for a caller-launched gallery, so the screen most people
        // reach -- opened from the launcher -- painted no way back at all.
        if let Some(c) = std::design::back_button::pixel_for_theme(x, y, &THEME) {
            return c;
        }
        if let Some(c) = draw_pill(x, y, CAPTURE_BTN, THEME.surface_container_high, Some(THEME.border)) {
            if c != THEME.surface_container_high {
                return c;
            }
            let label = b"+ Shot";
            let lw = outline_text::drawn_advance(label, 2, None).unwrap_or_else(|| font::measure(label, 2));
            let lx = CAPTURE_BTN.x + (CAPTURE_BTN.w.saturating_sub(lw)) / 2;
            let ly = CAPTURE_BTN.y + (CAPTURE_BTN.h.saturating_sub(font::line_height(2))) / 2;
            if let Some(tc) = text(x, y, lx, ly, 2, label, THEME.on_surface, THEME.surface_container_high) {
                return tc;
            }
            return THEME.surface_container_high;
        }
        // WHY the title is the tab's own word: the bar used to say "Photos"
        // whatever was underneath it, so the Videos, Albums and Screenshots
        // destinations each opened under a header naming a different screen --
        // and the tab row one band lower was already answering that header
        // wrongly. `TAB_LABELS` is that row's source, so the two cannot disagree.
        if let Some(c) = text_bold(
            x,
            y,
            HEADER_TEXT_X,
            TITLE_Y,
            2,
            TAB_LABELS[app.tab as usize],
            THEME.on_surface,
            THEME.surface,
        ) {
            return c;
        }
        // WHY one subtitle line and not the old pair: the catalogue count and
        // the device count are both measurements, but written on two lines
        // under the title they read as diagnostics rather than as a gallery's
        // description of what it holds. `build_subtitle` states both in one
        // sentence, with the device's own photo count named as such.
        // WHY the run is measured against the capture pill's left edge: standing
        // this column behind the back control moved its start 64px right, and at
        // rung 2 the longest honest subtitle ("N wallpapers - M photos on this
        // device") reached past the pill, where the branch above it answers the
        // pixel first and cuts the tail mid-glyph.
        if y >= SUBTITLE_Y && y < SUBTITLE_Y + font::line_height(2) {
            let sub_w = CAPTURE_BTN.x.saturating_sub(HEADER_TEXT_X + spacing::GRID_8);
            let mut sub_buf = [0u8; 96];
            let sub_n = font::ellipsize(&app.subtitle[..app.subtitle_len], 2, sub_w, &mut sub_buf);
            if let Some(c) = text(
                x,
                y,
                HEADER_TEXT_X,
                SUBTITLE_Y,
                2,
                &sub_buf[..sub_n],
                THEME.on_surface_variant,
                THEME.surface,
            ) {
                return c;
            }
        }
        return THEME.surface;
    }

    // 2. Top Modern Tab Navigation Bar
    if let Some(c) = tab_bar_pixel(x, y, app) {
        return c;
    }

    // 3. Filter chip row, drawn by the platform's pill widget.
    if let Some(c) = chip_row_pixel(x, y, app) {
        return c;
    }

    // 4. Thumbnail grid band (or honest empty state).
    if let Some(c) = grid_pixel(x, y, app) {
        return c;
    }

    // 5. Home gesture indicator.
    if HOME_PILL.contains(x, y) {
        return THEME.on_surface_variant;
    }

    THEME.surface
}

fn render_gallery_ui(surface: u32, app: &GalleryApp) {
    render_gallery_band(surface, app, 0, H);
}

/// Re-rasterises and writes only rows `y0..y1`.
///
/// WHY a band and not a rectangle: a row of the surface is one contiguous run in
/// the surface buffer, so `offset = y0 * W` writes a whole band with no stride
/// bookkeeping. Every band starts on a row boundary, so the running `x`/`y`
/// cursor below is exact.
///
/// WHY this is correct rather than a shortcut: the band is derived from what the
/// input actually changed, and the pixels outside it are correct because nothing
/// about them changed. The old renderer re-rasterised all 1,036,800 pixels on
/// every event, so a tap that changed nothing cost a full-screen pass.
fn render_gallery_band(surface: u32, app: &GalleryApp, y0: usize, y1: usize) {
    let mut chunk = [0u32; CHUNK];
    let mut offset = y0 * W;
    let end = y1.min(H) * W;
    while offset < end {
        let count = (end - offset).min(CHUNK);
        let mut x = offset % W;
        let mut y = offset / W;
        for i in 0..count {
            chunk[i] = gallery_pixel(x, y, app);
            x += 1;
            if x == W {
                x = 0;
                y += 1;
            }
        }
        let _ = std::surface_write(surface, offset, &chunk[..count]);
        offset += count;
    }
}

/// Re-rasterises only the picture rectangle of the full-screen viewer.
///
/// WHY this exists: an animated GIF changes nothing on screen except the
/// picture inside the viewer, and a full-screen pass costs more than the
/// frame's own delay, so the animation ran at the renderer's speed instead of
/// its stored speed. Every pixel outside the rectangle is left untouched,
/// which is what makes this correct: the header, buttons and background were
/// already drawn and nothing in them changed.
fn render_detail_picture(surface: u32, app: &GalleryApp) {
    let mut row = [0u32; DETAIL_VIEW_W];
    for y in DETAIL_VIEW_Y0..DETAIL_VIEW_Y1 {
        for (i, pixel) in row.iter_mut().enumerate() {
            *pixel = gallery_pixel(DETAIL_VIEW_X + i, y, app);
        }
        let _ = std::surface_write(surface, y * W + DETAIL_VIEW_X, &row);
    }
}

// -----------------------------------------------------------------------------
// Input handling. Every region below is hit-tested against the same `Rect` the
// renderer drew, so a control is accepted exactly where it is painted.
// -----------------------------------------------------------------------------

/// Which rows of the surface an input actually changed.
///
/// WHY this exists: the old loop called `render_gallery_ui` from every branch
/// that touched the model, which re-rasterised all 1,036,800 pixels - so a tap
/// on an empty grid, or on one of the two destinations with nothing behind it,
/// cost a full-screen pass to redraw an identical screen.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dirty {
    /// Nothing changed; do not render at all.
    None,
    /// A filter chip was selected: the chip row and the grid band both moved.
    FilterRow,
    /// A media item was opened or closed: the whole screen is replaced.
    All,
}

/// Grow a dirty region so one rendered frame covers everything a poll batch
/// changed.
///
/// WHY: `event_poll` can deliver several taps before the app is scheduled again,
/// and each of them reports its own band. Rendering only the last one would
/// leave the earlier tap's pixels stale.
impl Dirty {
    fn widen(self, other: Dirty) -> Dirty {
        match (self, other) {
            (Dirty::None, d) | (d, Dirty::None) => d,
            (Dirty::FilterRow, Dirty::FilterRow) => Dirty::FilterRow,
            // Every other pair involves the whole screen, so it stays the whole
            // screen.
            _ => Dirty::All,
        }
    }
}

enum Tap {
    /// Nothing on screen moved; the surface is already correct.
    None,
    /// The model moved; render the named region.
    Redraw(Dirty),
    /// Leave to the launcher, logging this exact reason first.
    Leave(&'static str),
}

fn exit_to_launcher(surface: u32) -> ! {
    // WHY the slot is released here and not left to the task's exit: the
    // compositor's client-surface table is a fixed 32 slots
    // (`MAX_CLIENT_SURFACES` in `kernel/src/drivers/display_kms.rs`), and an
    // application that returns to the launcher while still holding its slot
    // spends one of them. Nothing in the exit path reclaims it for a task that
    // is going away, so the table only ever drains when the whole device
    // restarts -- and the Nth application after that finds the ceiling and
    // silently draws nothing, which is the failure this function had.
    //
    // The body used to hold a comment about resolving a slot by type and then
    // call `exit_with_code`, which is the same leak described rather than
    // closed. Every other first-party application destroys its surface on the
    // way out; this one now does too.
    let _ = std::surface_destroy(surface);
    std::exit_with_code(0);
}

/// Hands a stored video to an installed package that declared its exact media
/// type, and records why when none can take it.
///
/// WHY the exact media type and not the suffix: the platform's index read the
/// document's own bytes, and the registry matches on what a package declared.
/// A `.mp4` sent as `video/avi` would launch a decoder that cannot read it.
///
/// WHY `intent_dispatch` is not simply called: the registry resolves an intent
/// to the FIRST declaration, which for MP4 is this gallery's own manifest. This
/// app cannot decode a frame, so dispatching would hand the file back to
/// itself. The listing is read in the registry's own order, and the first
/// matching handler is checked before anything is dispatched.
fn handoff_video(app: &mut GalleryApp, idx: usize) -> bool {
    app.video_note_len = 0;
    if idx >= app.storage_count {
        return false;
    }
    let mut path_buf = [0u8; 64];
    let path_len = app.storage_items[idx].path_len.min(64);
    path_buf[..path_len].copy_from_slice(&app.storage_items[idx].path[..path_len]);
    let Ok(path) = core::str::from_utf8(&path_buf[..path_len]) else {
        note_video(app, b"The document's path is not text; it was not opened.");
        return false;
    };

    let mut raw = [0u8; 2048];
    let Some(record) = std::content::content_index_find_path(path, &mut raw) else {
        note_video(app, b"The document index does not hold this file.");
        return false;
    };
    let mime = record.mime;
    if !mime.starts_with("video/") {
        note_video(app, b"The index does not name this document as a video.");
        return false;
    }

    let mut listing = [0u8; 4096];
    let Ok(len) = std::content::intent_list(&mut listing) else {
        note_mime(app, b"The intent registry could not be read for ", mime);
        return false;
    };
    let dummy = std::content::IntentHandler {
        kind: std::content::IntentKind::Mime,
        value: "",
        package_id: "",
    };
    let mut handlers = [dummy; 16];
    let count = std::content::parse_intents(&listing[..len], &mut handlers);
    let mut first: Option<&str> = None;
    for handler in &handlers[..count] {
        if handler.kind == std::content::IntentKind::Mime && handler.value == mime {
            first = Some(handler.package_id);
            break;
        }
    }

    match first {
        Some(package) if package != "org.interos.gallery" => {
            match std::content::intent_dispatch(std::content::IntentKind::Mime, mime, path) {
                Ok(_) => {
                    std::log("[GALLERY] The video was handed to the app that declared its format.").ok();
                    true
                }
                Err(_) => {
                    note_mime(app, b"The app that declared ", mime);
                    false
                }
            }
        }
        Some(_) => {
            note_mime(
                app,
                b"Gallery is the registered handler for ",
                mime,
            );
            false
        }
        None => {
            note_mime(app, b"No installed app declared ", mime);
            false
        }
    }
}

/// Sets the viewer's one-line note, built into its fixed buffer.
fn note_video(app: &mut GalleryApp, note: &[u8]) {
    let n = note.len().min(app.video_note.len());
    app.video_note[..n].copy_from_slice(&note[..n]);
    app.video_note_len = n;
}

/// Sets a note naming a media type and the reason it was not opened.
fn note_mime(app: &mut GalleryApp, prefix: &[u8], mime: &str) {
    let mut buf = [0u8; 96];
    let mut n = append(&mut buf, 0, prefix);
    n = append(&mut buf, n, mime.as_bytes());
    let reason: &[u8] = if prefix.starts_with(b"Gallery is the registered handler") {
        b"; it has no video decoder."
    } else if prefix.starts_with(b"The app that declared") {
        b" could not be launched."
    } else if prefix.starts_with(b"No installed app declared") {
        b"; no frame can be decoded here."
    } else {
        b"."
    };
    n = append(&mut buf, n, reason);
    let n = n.min(app.video_note.len());
    app.video_note[..n].copy_from_slice(&buf[..n]);
    app.video_note_len = n;
}

/// Deletes the document the confirmation names, and says what happened.
///
/// WHY the result is checked and not assumed: `fs_unlink` is the only call that
/// removes the bytes, and it can refuse. The old code logged "Media deleted"
/// whether or not the syscall succeeded. A refused delete keeps the item and
/// reports the refusal; a successful one names what left the device.
fn confirm_delete(app: &mut GalleryApp) {
    let Some(media) = app.delete_confirm.take() else {
        return;
    };
    let Some(idx) = deletable_storage_index(media, app.storage_count) else {
        app.set_toast(b"Built-in wallpapers cannot be deleted", true);
        return;
    };
    let mut path_buf = [0u8; 64];
    let path_len = app.storage_items[idx].path_len.min(64);
    path_buf[..path_len].copy_from_slice(&app.storage_items[idx].path[..path_len]);
    let mut name_buf = [0u8; 48];
    let name_len = app.storage_items[idx].name_len.min(48);
    name_buf[..name_len].copy_from_slice(&app.storage_items[idx].name[..name_len]);

    let unlinked = match core::str::from_utf8(&path_buf[..path_len]) {
        Ok(path) => std::fs_unlink(path).is_ok(),
        Err(_) => false,
    };
    if !unlinked {
        std::log("[GALLERY] The document could not be removed; it is still on the device.").ok();
        app.set_toast(b"Delete failed; the file is still there", true);
        return;
    }
    let _ = std::content::content_index_refresh();

    // The bytes are gone; now the in-memory list and the thumbnails must agree.
    unsafe {
        delete_storage_item_at(
            &mut app.storage_items,
            &mut *core::ptr::addr_of_mut!(STORAGE_THUMBS),
            &mut app.storage_count,
            idx,
        );
    }

    // The viewer's list still names the old storage slots. Drop the deleted
    // one and shift every later slot down to where the array moved it.
    let removed_pos = app.viewer_items[..app.viewer_len]
        .iter()
        .position(|entry| *entry == media);
    let mut out = 0usize;
    for i in 0..app.viewer_len {
        let entry = app.viewer_items[i];
        if Some(i) == removed_pos {
            continue;
        }
        let shifted = match entry {
            Media::StorageItem(slot) if slot > idx => Media::StorageItem(slot - 1),
            other => other,
        };
        app.viewer_items[out] = shifted;
        out += 1;
    }
    app.viewer_len = out;

    app.refresh_media_state();
    app.show_info_overlay = false;
    app.show_wallpaper_sheet = false;
    app.reset_viewer_transform();

    let mut msg = [0u8; 48];
    let mut n = append(&mut msg, 0, b"Deleted ");
    n = append(&mut msg, n, &name_buf[..name_len]);
    app.set_toast(&msg[..n], false);
    std::log("[GALLERY] Media deleted via fs_unlink.").ok();

    if app.viewer_len == 0 {
        app.open = None;
    } else {
        let keep = removed_pos
            .and_then(|position| viewer_index_after_removal(position, position, app.viewer_len))
            .unwrap_or(0)
            .min(app.viewer_len - 1);
        app.show_viewer_index(keep);
    }
}

/// Handles the platform's Back input: unwinds one surface, then leaves.
fn navigate_back(app: &mut GalleryApp) -> Tap {
    if app.delete_confirm.is_some() {
        app.delete_confirm = None;
        return Tap::Redraw(Dirty::All);
    }
    if app.show_wallpaper_sheet {
        app.show_wallpaper_sheet = false;
        return Tap::Redraw(Dirty::All);
    }
    if app.show_info_overlay {
        app.show_info_overlay = false;
        return Tap::Redraw(Dirty::All);
    }
    if app.photo_fullscreen {
        app.photo_fullscreen = false;
        app.reset_viewer_transform();
        std::log("[GALLERY] Exited fullscreen photo viewer.").ok();
        return Tap::Redraw(Dirty::All);
    }
    if app.open.is_some() {
        if app.opened_from_caller {
            return Tap::Leave("[GALLERY] Returning to caller.");
        }
        app.open = None;
        app.video_player = None;
        app.gif_player = None;
        std::log("[GALLERY] Closed photo inspection view.").ok();
        return Tap::Redraw(Dirty::All);
    }
    Tap::Leave("[GALLERY] Back pressed. Exiting to launcher.")
}

/// Opens a media record in the inspection view, reading the real state its meta
/// line describes.
fn open_media(app: &mut GalleryApp, media: Media) -> Tap {
    app.open = Some(media);
    app.present_media(media);
    app.rebuild_viewer_items(media);
    app.refresh_viewer_label();
    app.reset_viewer_transform();
    Tap::Redraw(Dirty::All)
}

fn create_screenshot(app: &mut GalleryApp) {
    let mut rgb_data = [0u8; 36 * 72 * 3];
    for sy in 0..72 {
        for sx in 0..36 {
            let px = sx * 20 + 10;
            let py = sy * 20 + 10;
            let argb = gallery_pixel(px, py, app);
            let offset = (sy * 36 + sx) * 3;
            rgb_data[offset] = ((argb >> 16) & 0xFF) as u8;
            rgb_data[offset + 1] = ((argb >> 8) & 0xFF) as u8;
            rgb_data[offset + 2] = (argb & 0xFF) as u8;
        }
    }
    let mut saved = false;
    let mut ppm_buf = [0u8; 8192];
    if let Ok(ppm_len) = encode_ppm(36, 72, &rgb_data, false, &mut ppm_buf) {
        let ticks = std::get_ticks().unwrap_or(0);
        let mut path_buf = [0u8; 64];
        let mut n = append(&mut path_buf, 0, b"/storage/photos/screenshot_");
        n = append_u64(&mut path_buf, n, ticks);
        n = append(&mut path_buf, n, b".ppm");
        if let Ok(path_str) = core::str::from_utf8(&path_buf[..n]) {
            if let Ok(fd) = std::fs_open(path_str, std::FS_WRITE) {
                let wrote = std::fs_write(fd, &ppm_buf[..ppm_len]).is_ok();
                let _ = std::fs_close(fd);
                saved = wrote;
            }
        }
    }
    // The capture wrote a document and re-read the index, so the counts, the
    // timeline plan and the header sentence are rebuilt from the list as it
    // now stands. The toast reports what actually happened: a capture the
    // platform refused is not announced as saved.
    if saved {
        let _ = std::content::content_index_refresh();
    }
    let _ = app.rescan_storage();
    app.refresh_media_state();
    if saved {
        std::log("[GALLERY] Screenshot saved to /storage/photos.").ok();
        app.set_toast(b"Screenshot saved to Photos", false);
    } else {
        std::log("[GALLERY] Screenshot could not be written to /storage/photos.").ok();
        app.set_toast(b"Screenshot could not be saved", true);
    }
}

fn handle_tap(app: &mut GalleryApp, x: usize, y: usize) -> Tap {
    // Ephemeral toast tap dismisses immediately.
    if app.toast_ticks > 0 && TOAST_RECT.contains(x, y) {
        app.toast_ticks = 0;
        return Tap::Redraw(Dirty::All);
    }

    // A pending delete confirmation owns the screen until it is answered.
    // WHY it is first: it is modal, and a tap that slipped past it must not
    // reach the delete control that opened it or any control under the sheet.
    if app.delete_confirm.is_some() {
        if DELETE_CONFIRM_BTN.contains(x, y) {
            confirm_delete(app);
            return Tap::Redraw(Dirty::All);
        }
        if DELETE_CANCEL_BTN.contains(x, y) || !DELETE_SHEET.contains(x, y) {
            app.delete_confirm = None;
            return Tap::Redraw(Dirty::All);
        }
        return Tap::None;
    }

    // The full-screen viewer's own controls. The close control lives here, not
    // inside the home-strip branch it used to be nested in -- it is at the top
    // of the screen, and a tap on it has to be reachable.
    if app.photo_fullscreen && app.open.is_some() && app.video_player.is_none() {
        let exit_rect = VIEWER_CLOSE;
        if exit_rect.contains(x, y) {
            app.photo_fullscreen = false;
            app.reset_viewer_transform();
            std::log("[GALLERY] Exited fullscreen photo viewer.").ok();
            return Tap::Redraw(Dirty::All);
        }
        if app.photo_zoom > 1000 && VIEWER_ZOOM.contains(x, y) {
            app.reset_viewer_transform();
            std::log("[GALLERY] Zoom pill tapped; reset viewer zoom to 1.0x.").ok();
            return Tap::Redraw(Dirty::All);
        }
        // The picture itself is driven by pinch, pan and double-tap; a single
        // tap on it changes nothing. The system home strip still falls through
        // so its tap can close the viewer.
        if !HOME_HIT.contains(x, y) {
            return Tap::None;
        }
    }


    // The inspection view's Full control. It is tested HERE and not inside the
    // home-strip branch: it is drawn in the app bar at the top of the screen,
    // and a control that is painted must be reachable where it is painted.
    if app.open.is_some()
        && !app.photo_fullscreen
        && app.video_player.is_none()
        && PHOTO_FULLSCREEN_BTN.contains(x, y)
    {
        app.photo_fullscreen = true;
        app.reset_viewer_transform();
        std::log("[GALLERY] Entered fullscreen photo viewer.").ok();
        return Tap::Redraw(Dirty::All);
    }

    // The root header's back control, tested ahead of the chips, the tab row and
    // the grid: it is painted at the top of the screen, and a control is only
    // honest if a tap where it is drawn is taken by it and by nothing else.
    if app.open.is_none() && std::design::back_button::contains(x, y) {
        if app.launched_from_caller {
            return Tap::Leave("[GALLERY] Returning to caller.");
        }
        return Tap::Leave("[GALLERY] Back control pressed at root. Exiting to launcher.");
    }

    // Bottom home gesture: closes the inspection view, else leaves the app.
    if HOME_HIT.contains(x, y) {
        if app.photo_fullscreen {
            app.photo_fullscreen = false;
            app.reset_viewer_transform();
            std::log("[GALLERY] Exited fullscreen photo viewer.").ok();
            return Tap::Redraw(Dirty::All);
        }

        if app.video_player.is_none() && PHOTO_FULLSCREEN_BTN.contains(x, y) {
            // Unreachable: the app-bar control is handled above. Kept out of
            // the way rather than duplicated with a second geometry.
            return Tap::None;
        }

        if let Some(ref mut player) = app.video_player {
            if player.is_fullscreen {
                player.is_fullscreen = false;
                return Tap::Redraw(Dirty::All);
            }
        }
        if app.show_info_overlay {
            app.show_info_overlay = false;
            return Tap::Redraw(Dirty::All);
        }
        if app.open.is_some() {
            app.open = None;
            app.video_player = None;
            app.gif_player = None;
            app.show_info_overlay = false;
            std::log("[GALLERY] Exited photo inspection view.").ok();
            return Tap::Redraw(Dirty::All);
        }
        return Tap::Leave("[GALLERY] Home gesture pressed. Exiting to launcher.");
    }

    // Inspection view controls.
    if app.open.is_some() {
        if let Some(ref mut player) = app.video_player {
            if player.is_fullscreen {
                if FULLSCREEN_BTN.contains(x, y) {
                    player.is_fullscreen = false;
                    return Tap::Redraw(Dirty::All);
                }
                if PLAY_PAUSE_BTN.contains(x, y) {
                    player.toggle_play();
                    return Tap::Redraw(Dirty::All);
                }
            } else {
                if ASPECT_BTN.contains(x, y) {
                    player.toggle_aspect();
                    return Tap::Redraw(Dirty::All);
                }
                if PLAY_PAUSE_BTN.contains(x, y) {
                    player.toggle_play();
                    return Tap::Redraw(Dirty::All);
                }
                // WHY the fullscreen button is tested before the scrub region:
                // the scrub's touch region is 44 rows and the two of them
                // share two rows at the boundary, and the button is the
                // smaller target of the two.
                if FULLSCREEN_BTN.contains(x, y) {
                    player.is_fullscreen = true;
                    return Tap::Redraw(Dirty::All);
                }

                if SCRUB_HIT.contains(x, y) {
                    let rel_x = x.saturating_sub(SCRUB_BAR.x);
                    let ratio = (rel_x * 1000 / SCRUB_BAR.w.max(1)) as u32;
                    player.seek_to_ratio(ratio);
                    return Tap::Redraw(Dirty::All);
                }
            }
            if std::design::back_button::contains(x, y) {
                if app.opened_from_caller {
                    return Tap::Leave("[GALLERY] Returning to caller.");
                }
                app.open = None;
                app.video_player = None;
                app.gif_player = None;
                app.show_wallpaper_sheet = false;
                std::log("[GALLERY] Closed video player view.").ok();
                return Tap::Redraw(Dirty::All);
            }
            if CLOSE.contains(x, y) {
                app.open = None;
                app.video_player = None;
                app.gif_player = None;
                app.show_wallpaper_sheet = false;
                app.opened_from_caller = false;
                std::log("[GALLERY] Closed video player view.").ok();
                return Tap::Redraw(Dirty::All);
            }
        } else {
            // Target selection modal sheet
            if app.show_wallpaper_sheet {
                if WP_TARGET_HOME_BTN.contains(x, y) {
                    app.apply_wallpaper_target(false, true);
                    app.show_wallpaper_sheet = false;
                    return Tap::Redraw(Dirty::All);
                }
                if WP_TARGET_LOCK_BTN.contains(x, y) {
                    app.apply_wallpaper_target(true, false);
                    app.show_wallpaper_sheet = false;
                    return Tap::Redraw(Dirty::All);
                }
                if WP_TARGET_BOTH_BTN.contains(x, y) {
                    app.apply_wallpaper_target(true, true);
                    app.show_wallpaper_sheet = false;
                    return Tap::Redraw(Dirty::All);
                }
                if WP_TARGET_CANCEL_BTN.contains(x, y) || !WP_SHEET_RECT.contains(x, y) {
                    app.show_wallpaper_sheet = false;
                    return Tap::Redraw(Dirty::All);
                }
                return Tap::None;
            }

            if SET_WALLPAPER_BTN.contains(x, y) {
                let can_be_wallpaper = match app.open {
                    Some(Media::Wallpaper(_)) => true,
                    Some(Media::StorageItem(idx)) => {
                        idx < app.storage_count && !app.storage_items[idx].is_video
                    }
                    _ => false,
                };
                if can_be_wallpaper {
                    app.show_wallpaper_sheet = true;
                    return Tap::Redraw(Dirty::All);
                }
                app.set_toast(b"A video cannot be set as wallpaper", true);
                return Tap::Redraw(Dirty::All);
            }

            // Photo inspection controls
            if app.show_info_overlay {
                // The sheet's "open with" button.
                //
                // WHY the document is looked up in the platform's index and
                // not guessed from the name: the index read the document's
                // own bytes when it could, and the handler that declared
                // that media type is the program that can open it.
                if info_open_with_btn().contains(x, y) {
                    if let Some(Media::StorageItem(idx)) = app.open {
                        if idx < app.storage_count {
                            let item = &app.storage_items[idx];
                            if let Ok(path) =
                                core::str::from_utf8(&item.path[..item.path_len])
                            {
                                let opened = dispatch_open_with(path);
                                if opened {
                                    app.set_toast(b"Opened in another app", false);
                                } else {
                                    app.set_toast(b"No other app declared this format", true);
                                }
                            }
                        }
                    } else {
                        std::log("[GALLERY] There is no document to open with.").ok();
                    }
                    return Tap::Redraw(Dirty::All);
                }
                if info_dismiss_btn().contains(x, y) || !info_sheet_rect().contains(x, y) {
                    app.show_info_overlay = false;
                    return Tap::Redraw(Dirty::All);
                }
                return Tap::None;
            }

            if DETAIL_INFO.contains(x, y) {
                app.show_info_overlay = true;
                return Tap::Redraw(Dirty::All);
            }

            if PHOTO_DEL_BTN.contains(x, y) {
                if let Some(media) = app.open {
                    if deletable_storage_index(media, app.storage_count).is_some() {
                        // WHY the confirmation: the actual unlink happens in
                        // `confirm_delete`, after the sheet's Delete. A tap here
                        // only asks the question.
                        app.delete_confirm = Some(media);
                        return Tap::Redraw(Dirty::All);
                    }
                }
                app.set_toast(b"This item cannot be deleted", true);
                return Tap::Redraw(Dirty::All);
            }

            if PHOTO_FAV_BTN.contains(x, y) {
                if let Some(Media::StorageItem(idx)) = app.open {
                    if idx < app.storage_count {
                        // WHY the store is asked before the flag moves: the
                        // write used to be thrown away with `let _ =` after
                        // the flag had already been flipped, so a store the
                        // device refused left the heart filled and the device
                        // with no record of it -- the next scan read the
                        // missing key back as "not favourite" and the mark
                        // vanished with nothing having said why. The flag now
                        // moves only when the device accepted it, and a
                        // refusal is said.
                        let mut fav_key = [0u8; 64];
                        let mut kn = append(&mut fav_key, 0, b"gallery.fav.");
                        kn = append(&mut fav_key, kn, &app.storage_items[idx].name[..app.storage_items[idx].name_len]);
                        // WHY the write is asked for by name and not through a
                        // slot: the kernel authorises the setting by the
                        // capability's *type*, so the app names the key it
                        // wants and the kernel finds the authority. The old
                        // code resolved a slot and handed it over, and when
                        // the slot argument went away the write went with
                        // it: the button flipped the flag in memory and the
                        // flag was never stored.
                        let mut stored = false;
                        if let Ok(key_str) = core::str::from_utf8(&fav_key[..kn]) {
                            let wanted = !app.storage_items[idx].is_favourite;
                            let val = if wanted { b"1" } else { b"0" };
                            stored = std::settings_set(key_str, val).is_ok();
                        }
                        if stored {
                            app.storage_items[idx].is_favourite = !app.storage_items[idx].is_favourite;
                        } else {
                            app.set_toast(b"Favourite not saved; the store refused it", true);
                        }
                    }
                }
                // WHY the tap returns a redraw: toggling the flag is the whole
                // effect, and falling through to `Tap::None` left the heart
                // showing the old state until some unrelated tap repainted.
                return Tap::Redraw(Dirty::All);
            }

            if std::design::back_button::contains(x, y) {
                return navigate_back(app);
            }
            if CLOSE.contains(x, y) {
                app.open = None;
                app.video_player = None;
                app.gif_player = None;
                app.show_info_overlay = false;
                app.show_wallpaper_sheet = false;
                app.opened_from_caller = false;
                std::log("[GALLERY] Closed photo inspection view.").ok();
                return Tap::Redraw(Dirty::All);
            }
        }
        return Tap::None;
    }

    // Capture button on main screen
    if CAPTURE_BTN.contains(x, y) {
        create_screenshot(app);
        return Tap::Redraw(Dirty::All);
    }

    // The filter chip row.
    //
    // WHY the chips are tested before the tab row: the chip row is the filter
    // over the grid, and a tap on a chip has to change what the grid holds.
    // A chip that is drawn but cannot be chosen is an affordance that lies.
    if let Some(index) = chip_at(x, y, app) {
        let filter = Filter::from_index(index);
        // WHY the chip also lands on the timeline: the four chips filter the
        // timeline, and the Videos, Albums and Screenshots grids ignore the
        // filter entirely -- each holds its own set. Choosing a chip from one of
        // those tabs used to move the pill and store a preference while the
        // screen behind it did not change at all, which is the lying affordance
        // this row exists to avoid. The album cards already answer this way.
        let landed_from_elsewhere = app.tab != GalleryTab::Photos;
        app.select_tab(GalleryTab::Photos);
        if filter == app.filter {
            if landed_from_elsewhere {
                app.reset_scroll();
                std::log("[GALLERY] Gallery filter chip switched; the selection was stored.").ok();
                return Tap::Redraw(Dirty::All);
            }
            std::log("[GALLERY] Gallery filter chip switched; the selection was stored.").ok();
            return Tap::None;
        }
        app.apply_filter(filter);
        std::log("[GALLERY] Gallery filter chip switched; the selection was stored.").ok();
        return Tap::Redraw(Dirty::All);
    }

    // Modern Top Tab Navigation Bar
    if y >= TAB_Y && y < TAB_Y + TAB_H {
        let tab_idx = (x * 4 / W).min(3);
        let new_tab = GalleryTab::from_index(tab_idx);
        if new_tab != app.tab {
            app.select_tab(new_tab);
            // WHY the filter is kept: it is a stored preference, and a tab is
            // a destination. Resetting it on every tab switch would forget the
            // choice the user made one tap earlier.
            app.reset_scroll();
            std::log("[GALLERY] Tab switched.").ok();
            return Tap::Redraw(Dirty::All);
        }
        return Tap::None;
    }

    // Thumbnail grid taps based on active tab
    if y >= GRID_TOP && y < GRID_BOTTOM {
        match app.tab {
            GalleryTab::Photos => {
                // The same plan the painter used, so a tap opens the cell that
                // is under the finger even when the row is a section heading
                // or the last media row is short.
                let rel = y - GRID_TOP + app.scroll.offset;
                if let Some((row, _inside)) = app.grid_plan.row_at(rel) {
                    if let GridRow::Media { .. } = app.grid_plan.rows[row] {
                        if let Some(col) = col_of(x) {
                            if let Some(media) = app.grid_plan.media_at(row, col) {
                                if let Media::StorageItem(idx) = media {
                                    if idx < app.storage_count && app.storage_items[idx].is_video {
                                        if handoff_video(app, idx) {
                                            return Tap::Redraw(Dirty::All);
                                        }
                                    }
                                }
                                return open_media(app, media);
                            }
                        }
                    }
                }
            }
            GalleryTab::Videos => {
                if let (Some(col), Some(row)) = (video_col_of(x), video_row_of(app, y)) {
                    let index = row * 2 + col;
                    if let Some(storage_idx) = app.video_at(index) {
                        if handoff_video(app, storage_idx) {
                            return Tap::Redraw(Dirty::All);
                        }
                        return open_media(app, Media::StorageItem(storage_idx));
                    }
                }
            }
            GalleryTab::Albums => {
                if let Some(col) = video_col_of(x) {
                    // WHY the band comes off the same derivations the painter
                    // uses: the card a reader sees is the card they press, so a
                    // rung that grew the plate has to move the cut with it or
                    // the last rows of every card would answer to nothing.
                    let lvl = gallery::draw_level();
                    let stride = gallery::album_stride_at(lvl);
                    let card_h = gallery::album_card_h_at(lvl);
                    let rel_y = y - GRID_TOP + app.scroll.offset;
                    let row = rel_y / stride;
                    if row < ALBUM_ROWS && rel_y % stride < card_h {
                        let album_idx = row * 2 + col;
                        match album_idx {
                            0 => {
                                app.select_tab(GalleryTab::Photos);
                                app.apply_filter(Filter::All);
                            }
                            1 => app.select_tab(GalleryTab::Screenshots),
                            2 => {
                                app.select_tab(GalleryTab::Photos);
                                app.apply_filter(Filter::All);
                            }
                            3 => {
                                app.select_tab(GalleryTab::Photos);
                                app.apply_filter(Filter::Wallpapers);
                            }
                            _ => {}
                        }
                        app.reset_scroll();
                        return Tap::Redraw(Dirty::All);
                    }
                }
            }
            GalleryTab::Screenshots => {
                if let (Some(col), Some(row)) = (col_of(x), row_of(app, y)) {
                    let index = row * 3 + col;
                    if let Some(storage_idx) = app.screenshot_at(index) {
                        return open_media(app, Media::StorageItem(storage_idx));
                    }
                }
            }
        }
        return Tap::None;
    }

    Tap::None
}

fn handle_gallery_key(app: &mut GalleryApp, key: std::InputKeyEvent) -> Tap {
    use std::input_key_code;
    if !key.pressed {
        return Tap::None;
    }
    if key.code == input_key_code::ESCAPE {
        return navigate_back(app);
    }
    if app.delete_confirm.is_some() || app.show_wallpaper_sheet {
        return Tap::None;
    }
    if let Some(_) = app.open {
        if let Some(ref mut player) = app.video_player {
            return match key.code {
                code if code == b' ' as u32 => {
                    player.toggle_play();
                    Tap::Redraw(Dirty::All)
                }
                code if code == b'f' as u32 || code == b'F' as u32 => {
                    player.is_fullscreen = !player.is_fullscreen;
                    Tap::Redraw(Dirty::All)
                }
                _ => Tap::None,
            };
        }
        if app.show_info_overlay {
            if key.code == b'i' as u32 || key.code == b'I' as u32 {
                app.show_info_overlay = false;
                return Tap::Redraw(Dirty::All);
            }
            return Tap::None;
        }
        return match key.code {
            input_key_code::ARROW_LEFT => {
                if app.photo_fullscreen && app.photo_zoom > 1000 {
                    app.pan_viewer(64, 0);
                    Tap::Redraw(Dirty::All)
                } else if app.step_viewer(false) {
                    Tap::Redraw(Dirty::All)
                } else {
                    Tap::None
                }
            }
            input_key_code::ARROW_RIGHT => {
                if app.photo_fullscreen && app.photo_zoom > 1000 {
                    app.pan_viewer(-64, 0);
                    Tap::Redraw(Dirty::All)
                } else if app.step_viewer(true) {
                    Tap::Redraw(Dirty::All)
                } else {
                    Tap::None
                }
            }
            input_key_code::ARROW_UP if app.photo_fullscreen && app.photo_zoom > 1000 => {
                app.pan_viewer(0, 64);
                Tap::Redraw(Dirty::All)
            }
            input_key_code::ARROW_DOWN if app.photo_fullscreen && app.photo_zoom > 1000 => {
                app.pan_viewer(0, -64);
                Tap::Redraw(Dirty::All)
            }
            code if code == b'f' as u32 || code == b'F' as u32 => {
                app.photo_fullscreen = !app.photo_fullscreen;
                app.reset_viewer_transform();
                Tap::Redraw(Dirty::All)
            }
            code if (code == b'i' as u32 || code == b'I' as u32) && !app.photo_fullscreen => {
                app.show_info_overlay = !app.show_info_overlay;
                Tap::Redraw(Dirty::All)
            }
            code if (code == b'+' as u32 || code == b'=' as u32) && app.photo_fullscreen => {
                let target = step_viewer_zoom(app.photo_zoom, true);
                app.zoom_viewer(target);
                Tap::Redraw(Dirty::All)
            }
            code if (code == b'-' as u32 || code == b'_' as u32) && app.photo_fullscreen => {
                let target = step_viewer_zoom(app.photo_zoom, false);
                app.zoom_viewer(target);
                if target == 1000 {
                    app.reset_viewer_transform();
                }
                Tap::Redraw(Dirty::All)
            }
            code if code == b' ' as u32 && app.photo_fullscreen => {
                let target = double_tap_zoom(app.photo_zoom);
                app.zoom_viewer(target);
                if target == 1000 {
                    app.reset_viewer_transform();
                }
                Tap::Redraw(Dirty::All)
            }
            _ => Tap::None,
        };
    }

    match key.code {
        input_key_code::ARROW_UP => {
            if app.scroll_by(120) {
                Tap::Redraw(Dirty::All)
            } else {
                Tap::None
            }
        }
        input_key_code::ARROW_DOWN => {
            if app.scroll_by(-120) {
                Tap::Redraw(Dirty::All)
            } else {
                Tap::None
            }
        }
        input_key_code::ARROW_LEFT => {
            let cur = app.tab as usize;
            let next = if cur == 0 { 3 } else { cur - 1 };
            app.select_tab(GalleryTab::from_index(next));
            app.reset_scroll();
            Tap::Redraw(Dirty::All)
        }
        input_key_code::ARROW_RIGHT => {
            let next = ((app.tab as usize) + 1) % 4;
            app.select_tab(GalleryTab::from_index(next));
            app.reset_scroll();
            Tap::Redraw(Dirty::All)
        }
        _ => Tap::None,
    }
}

// -----------------------------------------------------------------------------
// Entry Point & Event Reactor Loop
// -----------------------------------------------------------------------------
#[no_mangle]
pub extern "C" fn _start() -> ! {
    std::log("[GALLERY (Ring 3)] Gallery online.").ok();

    let mut app = GalleryApp::new();
    refresh_clock(&mut app);
    let _ = app.rescan_storage();
    // The stored filter is read after the scan, because the counts that label
    // the chips are measured from the list the scan produced.
    app.load_filter();
    app.refresh_media_state();
    app.catalogue_note_len = build_catalogue_note(&mut app.catalogue_note);

    let _ = app.handle_pending_intent();

    // Measure what this device actually holds before anything is drawn, so the
    // first frame already carries the real answer rather than a guess.
    let scan = scan_media();
    app.scan_line_len = build_scan_line(&scan, &mut app.scan_line);
    app.image_note_len = build_image_note(&scan, &mut app.image_note);
    app.unreadable_line_len = build_unreadable_line(&scan, &mut app.unreadable_line);
    log_counted(
        "[GALLERY] media scan: ",
        scan.listed as u64,
        " paths listed.",
    );
    log_counted(
        "[GALLERY] media scan: ",
        scan.entries as u64,
        " entries named across them.",
    );
    log_counted(
        "[GALLERY] media scan: ",
        scan.images as u64,
        " image files by name.",
    );


    // The person's text size is read once here, before any pixel is written, so
    // the first frame already carries the rung the setting names and the scroll
    // extent is solved against the card heights that rung produces.
    if publish_text_scale() {
        app.relayout_for_rung();
    }

    // Allocate client surface (z=200)
    let surface = match std::surface_create(W as u32, H as u32, 200) {
        Ok(id) => {
            std::log("[GALLERY] DRM/KMS Client Surface allocated (z=200).").ok();
            id
        }
        Err(_) => {
            // WHY the refusal is named here and not left as a zero: this used to
            // fall through silently, so an application that could not get a
            // surface sat in its event loop looking alive while the screen still
            // showed whatever was under it. A reader of the console could not
            // tell that from an application that had drawn nothing yet, and the
            // person looking at the device could not tell it from a frozen one.
            // Every sibling application already says this; Gallery was the one
            // that did not.
            std::log("[GALLERY] Display surface unavailable; refusing execution.").ok();
            0
        }
    };

    if surface > 0 {
        render_gallery_ui(surface, &app);
        let _ = std::surface_flip();
        std::log("[GALLERY] Gallery UI presented to scanout buffer.").ok();
    }

    // Interactive Event Loop
    loop {
        let interest = std::EVENT_TOUCH_INPUT | std::EVENT_TIMER_TICK;
        if let Ok(triggered) = std::event_poll(interest, 100) {
            // WHY once per wake and never per glyph: the read below is a
            // syscall, so calling it where the labels are laid out would cost
            // a kernel crossing for every run of text in every frame. One call
            // settles the rung for the whole wake, and the only work it can
            // cause is a re-solved scroll extent and one full repaint.
            //
            // The repaint is deliberate even though a tick or a tap further
            // down may paint again: a moved rung changes the album geometry,
            // and a screen still showing the old one is the defect this gate
            // exists to refuse. The rung moves when a person changes a
            // setting, which is not a per-frame event.
            if publish_text_scale() {
                app.relayout_for_rung();
                if surface > 0 {
                    render_gallery_ui(surface, &app);
                    let _ = std::surface_flip();
                }
            }
            let mut tick_dirty = false;
            if (triggered & std::EVENT_TIMER_TICK) != 0 {
                if app.toast_ticks > 0 {
                    app.toast_ticks = app.toast_ticks.saturating_sub(1);
                    if app.toast_ticks == 0 {
                        tick_dirty = true;
                    }
                }
                if let Some(ref mut player) = app.video_player {
                    if player.is_playing {
                        player.advance_ticks(2);
                        tick_dirty = true;
                    }
                }
                let mut stop_gif = false;
                // Set when only the animated picture changed, so the frame is
                // painted into the viewer rectangle instead of re-rasterising
                // the whole screen. At 720x1440 every extra pixel is a frame
                // of animation the viewer never gets to show.
                let mut picture_only = false;
                if let Some(ref mut gif) = app.gif_player {
                    if std::get_ticks().unwrap_or(0) >= gif.next_frame_ms {
                        let (width, height) = gif.animation.dimensions();
                        let required = (width as usize)
                            .saturating_mul(height as usize)
                            .saturating_mul(4);
                        let (canvas, restore) = unsafe {
                            (
                                &mut *core::ptr::addr_of_mut!(DECODE_SCRATCH),
                                &mut *core::ptr::addr_of_mut!(GIF_RESTORE_SCRATCH),
                            )
                        };
                        match gif.animation.decode_next(canvas, restore) {
                            Ok(frame) => {
                                app.detail_rgba_len = required;
                                gif.next_frame_ms = gif_frame_deadline(frame.delay_cs);
                                tick_dirty = true;
                                picture_only = true;
                            }
                            Err(_) if gif.animation.is_finished() => {
                                // The trailer is a normal end of pass. Loop
                                // count zero is forever; otherwise one pass is
                                // consumed and the viewer stops on the last
                                // frame when no pass remains.
                                if gif.remaining_loops == 0 || gif.remaining_loops > 1 {
                                    if gif.remaining_loops > 1 {
                                        gif.remaining_loops -= 1;
                                    }
                                    gif.animation.rewind();
                                    canvas[..required].fill(0);
                                    if let Ok(frame) = gif.animation.decode_next(canvas, restore) {
                                        gif.next_frame_ms = gif_frame_deadline(frame.delay_cs);
                                    }
                                    tick_dirty = true;
                                    picture_only = true;
                                } else {
                                    stop_gif = true;
                                }
                            }
                            // A malformed stream keeps the last good frame
                            // on screen rather than claiming a new one.
                            Err(_) => stop_gif = true,
                        }
                    }
                }
                if stop_gif {
                    app.gif_player = None;
                }
                if app.handle_pending_intent() {
                    tick_dirty = true;
                    picture_only = false;
                }
                if tick_dirty && surface > 0 {
                    // The picture-only shortcut writes the viewer's inset
                    // rectangle, which is not where a full-screen viewer draws.
                    // In fullscreen the changed frame needs the whole surface.
                    if picture_only && !app.photo_fullscreen {
                        render_detail_picture(surface, &app);
                    } else {
                        render_gallery_ui(surface, &app);
                    }
                    let _ = std::surface_flip();
                }
            }

            if (triggered & std::EVENT_TOUCH_INPUT) != 0 {
                let mut input = std::InputEvent {
                    kind: 0,
                    x: 0,
                    y: 0,
                    dx: 0,
                    dy: 0,
                    scale_milli: 1000,
                };
                let mut dirty = Dirty::None;
                while std::input_event_poll(&mut input).is_ok() {
                    if let Some(key) = input.key_event() {
                        match handle_gallery_key(&mut app, key) {
                            Tap::Leave(msg) => {
                                std::log(msg).ok();
                                exit_to_launcher(surface);
                            }
                            Tap::Redraw(d) => dirty = dirty.widen(d),
                            Tap::None => {}
                        }
                        continue;
                    }
                    // Swipe up home gesture -> Return to launcher.
                    //
                    // WHY the gesture is bound to the home strip and not to
                    // anywhere on the screen: the old code exited the app for
                    // a pan or a fling from any point, so scrolling the grid
                    // threw the user out of the gallery. The gesture belongs
                    // to the bottom strip, which is where the system draws
                    // it.
                    let is_home_gesture = HOME_HIT.contains(input.x as usize, input.y as usize);
                    if is_home_gesture
                        && (input.kind == 4
                            || input.kind == 6
                            || input.kind == 7
                            || input.kind == 8
                            || input.kind == 10)
                    {
                        std::log("[GALLERY] Navigation gesture recognized. Exiting to launcher.",
                        )
                        .ok();
                        exit_to_launcher(surface);
                    }

                    // Platform Back unwinds one surface, then leaves.
                    if input.kind == 6 {
                        match navigate_back(&mut app) {
                            Tap::Leave(msg) => {
                                std::log(msg).ok();
                                exit_to_launcher(surface);
                            }
                            Tap::Redraw(d) => dirty = dirty.widen(d),
                            Tap::None => {}
                        }
                        continue;
                    }

                    // Pinch zoom, clamped to the viewer's own scale range.
                    if app.open.is_some()
                        && app.photo_fullscreen
                        && app.video_player.is_none()
                        && input.scale_milli != 1000
                    {
                        let new_zoom =
                            (app.photo_zoom as u64 * input.scale_milli as u64 / 1000) as u32;
                        app.zoom_viewer(new_zoom);
                        dirty = Dirty::All;
                    }

                    // Double-tap toggles between fit and 2x, clamped to bounds.
                    //
                    // WHY the flag: the full-screen photo viewer has a double
                    // tap of its own, so there the second of two quick presses
                    // is that gesture and not a second press on the control
                    // under the finger. Everywhere else in this app a kind 2
                    // press is the second of two quick presses on the same
                    // control, and it is answered as a tap below.
                    let mut double_tap_claimed = false;
                    if input.kind == 2
                        && app.open.is_some()
                        && app.photo_fullscreen
                        && app.video_player.is_none()
                    {
                        let target = double_tap_zoom(app.photo_zoom);
                        app.zoom_viewer(target);
                        if target == 1000 {
                            app.pan_x = 0;
                            app.pan_y = 0;
                        }
                        std::log("[GALLERY] Double tap changed the viewer zoom.").ok();
                        dirty = Dirty::All;
                        double_tap_claimed = true;
                    }

                    // In the full-screen viewer a drag pans a zoomed picture;
                    // a horizontal fling at fit scale steps to the next item
                    // without wrapping. A fling is the swipe gesture, so the
                    // pan events of the same movement do not also step.
                    if (input.kind == 4 || input.kind == 10)
                        && app.open.is_some()
                        && app.photo_fullscreen
                        && app.video_player.is_none()
                    {
                        if app.photo_zoom > 1000 {
                            app.pan_viewer(input.dx, input.dy);
                            dirty = Dirty::All;
                        } else if input.kind == 10
                            && input.dx.abs() >= 48
                            && input.dx.abs() > input.dy.abs()
                        {
                            if app.step_viewer(input.dx < 0) {
                                std::log("[GALLERY] Viewer stepped to another item.").ok();
                            }
                            dirty = Dirty::All;
                        }
                    }

                    // A pan or a fling over the grid scrolls the grid.
                    //
                    // WHY the grid scrolls and the app does not leave: a
                    // library larger than the band it is drawn in was
                    // unreachable, because nothing on the screen moved.
                    if (input.kind == 4 || input.kind == 10)
                        && app.open.is_none()
                        && input.y as usize >= GRID_TOP
                        && (input.y as usize) < GRID_BOTTOM
                    {
                        if app.scroll_by(input.dy) {
                            dirty = dirty.widen(Dirty::All);
                        }
                    }

                    // WHY the double tap answers as a tap: the kernel emits one
                    // event per physical release and labels the second of two
                    // quick presses at the same spot a double tap, so an app
                    // that answers only the plain tap loses the second press.
                    //
                    // WHY the viewer's own double tap is excluded: the flag
                    // above is set when the second press was the zoom gesture,
                    // and answering it as a tap as well would run the control
                    // under the finger a second time on top of the zoom.
                    if !double_tap_claimed && std::input_event_is_tap(input.kind) {
                        match handle_tap(&mut app, input.x as usize, input.y as usize) {
                            Tap::Leave(msg) => {
                                std::log(msg).ok();
                                exit_to_launcher(surface);
                            }
                            Tap::Redraw(d) => dirty = dirty.widen(d),
                            Tap::None => {}
                        }
                    }
                }
                if dirty != Dirty::None && surface > 0 {
                    match dirty {
                        // A chip tap moves the chip row and, because the grid
                        // band is filtered, the grid rows as well. Both are
                        // re-rasterised and nothing else is: the header, the
                        // tab row and the home strip are all unchanged by a
                        // filter, so they keep the pixels they already have.
                        Dirty::FilterRow => {
                            render_gallery_band(surface, &app, CHIP_Y, CHIP_Y + CHIP_H);
                            render_gallery_band(surface, &app, GRID_TOP, GRID_BOTTOM);
                        }
                        Dirty::All => render_gallery_ui(surface, &app),
                        Dirty::None => {}
                    }
                    let _ = std::surface_flip();
                }
            }
        }
        std::yield_now();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    std::log("[GALLERY] Panic detected! Terminating task...").ok();
    std::exit();
}