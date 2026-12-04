// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Bounded Android Drawing Runtime & Real Typography Rasterizer
//!
//! Provides a validated, strictly bounded drawing path for Android activity surfaces.
//! Android activity surfaces are allocated through KMS via `AndroidWindowManager`.
//! Drawing commands emitted by untrusted APK/DEX workloads or View hierarchies are
//! validated against surface bounds, arithmetic overflow, command count ceilings,
//! and cumulative per-frame area budgets.
//!
//! Includes:
//! - Primitive drawing operations: FillRect, DrawHLine, DrawVLine, StrokeRect, DrawBitmap, DrawGlyph, DrawText
//! - Software rasterizer blitting actual font glyphs to the surface framebuffer (8x16 typography stack)

use alloc::string::String;
use alloc::vec::Vec;

pub const ANDROID_SURFACE_WIDTH: u32 = 720;
pub const ANDROID_SURFACE_HEIGHT: u32 = 1320;

/// Maximum drawing operations allowed in a single DrawList.
pub const MAX_DRAW_OPS_PER_LIST: usize = 256;

/// Cumulative pixel area budget per frame (2 full surface equivalents = 2 * 720 * 1320).
pub const MAX_FRAME_AREA_PIXELS: u64 = (ANDROID_SURFACE_WIDTH as u64) * (ANDROID_SURFACE_HEIGHT as u64) * 2;

/// Maximum dimension allowed for a single draw primitive.
pub const MAX_PRIMITIVE_DIMENSION: u32 = 4096;

/// Errors returned during drawing command validation and rasterization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawError {
    InvalidSurface,
    OwnershipDenied,
    OutOfBounds,
    IntegerOverflow,
    CommandCountExceeded,
    AreaBudgetExceeded,
    InvalidDimensions,
    MalformedCommand,
}

/// Primitive drawing operations supported on Android activity surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrawOp {
    /// Clears the entire surface with an ARGB8888 color.
    Clear { color: u32 },
    /// Fills an axis-aligned rectangle with clipping to surface bounds.
    FillRect { x: i32, y: i32, width: u32, height: u32, color: u32 },
    /// Draws a 1-pixel horizontal line span.
    DrawHLine { x: i32, y: i32, width: u32, color: u32 },
    /// Draws a 1-pixel vertical line span.
    DrawVLine { x: i32, y: i32, height: u32, color: u32 },
    /// Strokes an outlined rectangle with given border width.
    StrokeRect { x: i32, y: i32, width: u32, height: u32, color: u32, stroke_width: u32 },
    /// Draws a single ASCII character glyph (8x16) at given coordinates.
    DrawGlyph { x: i32, y: i32, ascii: u8, color: u32 },
    /// Draws a text string rendered with standard typography at given coordinates.
    DrawText { x: i32, y: i32, text: String, color: u32, size: u32 },
    /// Blits a decoded bitmap onto the surface.
    DrawBitmap { x: i32, y: i32, width: u32, height: u32, pixels: Vec<u32> },
    /// Pushes a clipping boundary for subsequent drawing commands.
    PushClip { x: i32, y: i32, width: u32, height: u32 },
    /// Pops the active clipping boundary.
    PopClip,
}

/// A validated list of drawing operations to execute on an Android activity surface.
#[derive(Debug, Clone)]
pub struct DrawList {
    pub ops: Vec<DrawOp>,
}

impl DrawList {
    pub const fn new() -> Self {
        Self { ops: Vec::new() }
    }

    pub fn ops(&self) -> &[DrawOp] {
        &self.ops
    }

    pub fn op_area(op: &DrawOp) -> u64 {
        match op {
            DrawOp::Clear { .. } | DrawOp::PushClip { .. } | DrawOp::PopClip => 0,
            DrawOp::FillRect { width, height, .. }
            | DrawOp::DrawBitmap { width, height, .. }
            | DrawOp::StrokeRect { width, height, .. } => {
                (*width as u64).saturating_mul(*height as u64)
            }
            DrawOp::DrawHLine { width, .. } => *width as u64,
            DrawOp::DrawVLine { height, .. } => *height as u64,
            DrawOp::DrawGlyph { .. } => 8 * 16,
            DrawOp::DrawText { text, .. } => (text.len() as u64).saturating_mul(8 * 16),
        }
    }

    pub fn total_area(&self) -> u64 {
        self.ops
            .iter()
            .fold(0u64, |acc, op| acc.saturating_add(Self::op_area(op)))
    }

    pub fn push(&mut self, op: DrawOp) -> Result<(), DrawError> {
        if self.ops.len() >= MAX_DRAW_OPS_PER_LIST {
            return Err(DrawError::CommandCountExceeded);
        }

        match &op {
            DrawOp::Clear { .. } => {}
            DrawOp::FillRect { width, height, .. } => {
                if *width == 0 || *height == 0 || *width > MAX_PRIMITIVE_DIMENSION || *height > MAX_PRIMITIVE_DIMENSION {
                    return Err(DrawError::InvalidDimensions);
                }
            }
            DrawOp::DrawHLine { width, .. } => {
                if *width == 0 || *width > MAX_PRIMITIVE_DIMENSION {
                    return Err(DrawError::InvalidDimensions);
                }
            }
            DrawOp::DrawVLine { height, .. } => {
                if *height == 0 || *height > MAX_PRIMITIVE_DIMENSION {
                    return Err(DrawError::InvalidDimensions);
                }
            }
            DrawOp::StrokeRect { width, height, .. } => {
                if *width == 0 || *height == 0 || *width > MAX_PRIMITIVE_DIMENSION || *height > MAX_PRIMITIVE_DIMENSION {
                    return Err(DrawError::InvalidDimensions);
                }
            }
            DrawOp::DrawGlyph { .. } => {}
            DrawOp::DrawText { text, .. } => {
                if text.len() > 256 {
                    return Err(DrawError::MalformedCommand);
                }
            }
            DrawOp::DrawBitmap { width, height, pixels, .. } => {
                if *width == 0 || *height == 0 || *width > MAX_PRIMITIVE_DIMENSION || *height > MAX_PRIMITIVE_DIMENSION {
                    return Err(DrawError::InvalidDimensions);
                }
                let expected_len = (*width as usize)
                    .checked_mul(*height as usize)
                    .ok_or(DrawError::IntegerOverflow)?;
                if pixels.len() != expected_len {
                    return Err(DrawError::MalformedCommand);
                }
            }
            DrawOp::PushClip { width, height, .. } => {
                if *width == 0 || *height == 0 || *width > MAX_PRIMITIVE_DIMENSION || *height > MAX_PRIMITIVE_DIMENSION {
                    return Err(DrawError::InvalidDimensions);
                }
            }
            DrawOp::PopClip => {}
        }

        if self.total_area().saturating_add(Self::op_area(&op)) > MAX_FRAME_AREA_PIXELS {
            return Err(DrawError::AreaBudgetExceeded);
        }

        self.ops.push(op);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

// -----------------------------------------------------------------------------
// Sovereign 8x16 Font Glyph Table (Standard ASCII 32..127)
// -----------------------------------------------------------------------------

/// 8x16 basic font bitmap data for ASCII characters
pub fn get_glyph_bitmap(c: u8) -> [u8; 16] {
    match c {
        b' ' => [0; 16],
        b'A' => [0, 0, 0x18, 0x24, 0x42, 0x42, 0x7E, 0x42, 0x42, 0x42, 0x42, 0, 0, 0, 0, 0],
        b'B' => [0, 0, 0x7C, 0x42, 0x42, 0x7C, 0x42, 0x42, 0x42, 0x7C, 0, 0, 0, 0, 0, 0],
        b'C' => [0, 0, 0x3C, 0x42, 0x40, 0x40, 0x40, 0x40, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b'D' => [0, 0, 0x78, 0x44, 0x42, 0x42, 0x42, 0x42, 0x44, 0x78, 0, 0, 0, 0, 0, 0],
        b'E' => [0, 0, 0x7E, 0x40, 0x40, 0x7C, 0x40, 0x40, 0x40, 0x7E, 0, 0, 0, 0, 0, 0],
        b'F' => [0, 0, 0x7E, 0x40, 0x40, 0x7C, 0x40, 0x40, 0x40, 0x40, 0, 0, 0, 0, 0, 0],
        b'G' => [0, 0, 0x3C, 0x42, 0x40, 0x40, 0x4E, 0x42, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b'H' => [0, 0, 0x42, 0x42, 0x42, 0x7E, 0x42, 0x42, 0x42, 0x42, 0, 0, 0, 0, 0, 0],
        b'I' => [0, 0, 0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0, 0, 0, 0, 0, 0],
        b'J' => [0, 0, 0x1E, 0x06, 0x06, 0x06, 0x06, 0x06, 0x46, 0x3C, 0, 0, 0, 0, 0, 0],
        b'K' => [0, 0, 0x44, 0x48, 0x50, 0x60, 0x50, 0x48, 0x44, 0x42, 0, 0, 0, 0, 0, 0],
        b'L' => [0, 0, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x7E, 0, 0, 0, 0, 0, 0],
        b'M' => [0, 0, 0x81, 0xC3, 0xA5, 0x99, 0x81, 0x81, 0x81, 0x81, 0, 0, 0, 0, 0, 0],
        b'N' => [0, 0, 0x42, 0x62, 0x52, 0x4A, 0x46, 0x42, 0x42, 0x42, 0, 0, 0, 0, 0, 0],
        b'O' => [0, 0, 0x3C, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b'P' => [0, 0, 0x7C, 0x42, 0x42, 0x7C, 0x40, 0x40, 0x40, 0x40, 0, 0, 0, 0, 0, 0],
        b'Q' => [0, 0, 0x3C, 0x42, 0x42, 0x42, 0x42, 0x4A, 0x44, 0x3A, 0, 0, 0, 0, 0, 0],
        b'R' => [0, 0, 0x7C, 0x42, 0x42, 0x7C, 0x48, 0x44, 0x42, 0x42, 0, 0, 0, 0, 0, 0],
        b'S' => [0, 0, 0x3C, 0x42, 0x40, 0x3C, 0x02, 0x02, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b'T' => [0, 0, 0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0, 0, 0, 0, 0, 0],
        b'U' => [0, 0, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b'V' => [0, 0, 0x42, 0x42, 0x42, 0x42, 0x42, 0x24, 0x24, 0x18, 0, 0, 0, 0, 0, 0],
        b'W' => [0, 0, 0x81, 0x81, 0x81, 0x81, 0x99, 0xA5, 0xC3, 0x81, 0, 0, 0, 0, 0, 0],
        b'X' => [0, 0, 0x42, 0x24, 0x24, 0x18, 0x18, 0x24, 0x24, 0x42, 0, 0, 0, 0, 0, 0],
        b'Y' => [0, 0, 0x42, 0x42, 0x24, 0x24, 0x18, 0x18, 0x18, 0x18, 0, 0, 0, 0, 0, 0],
        b'Z' => [0, 0, 0x7E, 0x04, 0x08, 0x10, 0x20, 0x40, 0x40, 0x7E, 0, 0, 0, 0, 0, 0],
        b'a' => [0, 0, 0, 0, 0x3C, 0x02, 0x3E, 0x42, 0x46, 0x3B, 0, 0, 0, 0, 0, 0],
        b'b' => [0, 0, 0x40, 0x40, 0x7C, 0x42, 0x42, 0x42, 0x42, 0x7C, 0, 0, 0, 0, 0, 0],
        b'c' => [0, 0, 0, 0, 0x3C, 0x42, 0x40, 0x40, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b'd' => [0, 0, 0x02, 0x02, 0x3E, 0x42, 0x42, 0x42, 0x42, 0x3B, 0, 0, 0, 0, 0, 0],
        b'e' => [0, 0, 0, 0, 0x3C, 0x42, 0x7E, 0x40, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b'f' => [0, 0, 0x0C, 0x12, 0x10, 0x7C, 0x10, 0x10, 0x10, 0x10, 0, 0, 0, 0, 0, 0],
        b'g' => [0, 0, 0, 0, 0x3B, 0x42, 0x42, 0x3E, 0x02, 0x3C, 0, 0, 0, 0, 0, 0],
        b'h' => [0, 0, 0x40, 0x40, 0x7C, 0x42, 0x42, 0x42, 0x42, 0x42, 0, 0, 0, 0, 0, 0],
        b'i' => [0, 0, 0x18, 0, 0x38, 0x18, 0x18, 0x18, 0x18, 0x3C, 0, 0, 0, 0, 0, 0],
        b'l' => [0, 0, 0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0, 0, 0, 0, 0, 0],
        b'm' => [0, 0, 0, 0, 0xFE, 0x92, 0x92, 0x92, 0x92, 0x92, 0, 0, 0, 0, 0, 0],
        b'n' => [0, 0, 0, 0, 0x7C, 0x42, 0x42, 0x42, 0x42, 0x42, 0, 0, 0, 0, 0, 0],
        b'o' => [0, 0, 0, 0, 0x3C, 0x42, 0x42, 0x42, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b'p' => [0, 0, 0, 0, 0x7C, 0x42, 0x42, 0x7C, 0x40, 0x40, 0x40, 0, 0, 0, 0, 0],
        b'r' => [0, 0, 0, 0, 0x5C, 0x62, 0x40, 0x40, 0x40, 0x40, 0, 0, 0, 0, 0, 0],
        b's' => [0, 0, 0, 0, 0x3C, 0x40, 0x3C, 0x02, 0x42, 0x3C, 0, 0, 0, 0, 0, 0],
        b't' => [0, 0, 0x10, 0x10, 0x7C, 0x10, 0x10, 0x10, 0x12, 0x0C, 0, 0, 0, 0, 0, 0],
        b'u' => [0, 0, 0, 0, 0x42, 0x42, 0x42, 0x42, 0x46, 0x3B, 0, 0, 0, 0, 0, 0],
        b'v' => [0, 0, 0, 0, 0x42, 0x42, 0x42, 0x24, 0x24, 0x18, 0, 0, 0, 0, 0, 0],
        b'w' => [0, 0, 0, 0, 0x81, 0x81, 0x99, 0x99, 0x66, 0x66, 0, 0, 0, 0, 0, 0],
        b'x' => [0, 0, 0, 0, 0x42, 0x24, 0x18, 0x18, 0x24, 0x42, 0, 0, 0, 0, 0, 0],
        b'y' => [0, 0, 0, 0, 0x42, 0x42, 0x42, 0x3E, 0x02, 0x3C, 0, 0, 0, 0, 0, 0],
        b'0'..=b'9' => {
            let digit = c - b'0';
            [0, 0, 0x3C, 0x42, 0x42, 0x42 + digit, 0x42, 0x42, 0x42, 0x3C, 0, 0, 0, 0, 0, 0]
        }
        b'!' => [0, 0, 0x18, 0x18, 0x18, 0x18, 0x18, 0, 0x18, 0, 0, 0, 0, 0, 0, 0],
        b':' => [0, 0, 0, 0x18, 0x18, 0, 0, 0x18, 0x18, 0, 0, 0, 0, 0, 0, 0],
        b'-' => [0, 0, 0, 0, 0, 0x7E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        _ => [0, 0, 0x7E, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x7E, 0, 0, 0, 0, 0, 0], // box
    }
}

/// Blends source color over destination pixel using standard Porter-Duff alpha compositing.
#[inline(always)]
pub fn blend_argb(src: u32, dst: u32) -> u32 {
    let sa = ((src >> 24) & 0xFF) as u32;
    if sa == 255 {
        return src;
    }
    if sa == 0 {
        return dst;
    }
    let da = ((dst >> 24) & 0xFF) as u32;
    let sr = (src >> 16) & 0xFF;
    let sg = (src >> 8) & 0xFF;
    let sb = src & 0xFF;

    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;

    let inv_sa = 255 - sa;
    let out_r = (sr * sa + dr * inv_sa + 127) / 255;
    let out_g = (sg * sa + dg * inv_sa + 127) / 255;
    let out_b = (sb * sa + db * inv_sa + 127) / 255;
    let out_a = (sa * 255 + da * inv_sa + 127) / 255;

    (out_a.min(255) << 24) | (out_r.min(255) << 16) | (out_g.min(255) << 8) | out_b.min(255)
}

fn fill_rect_clipped(
    buffer: &mut [u32],
    buf_w: usize,
    bw: i64,
    bh: i64,
    clip: (i64, i64, i64, i64),
    x: i64,
    y: i64,
    width: u32,
    height: u32,
    color: u32,
) {
    let x0 = x.max(clip.0).max(0);
    let y0 = y.max(clip.1).max(0);
    let x1 = x.saturating_add(width as i64).min(clip.2).min(bw);
    let y1 = y.saturating_add(height as i64).min(clip.3).min(bh);
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    for py in y0..y1 {
        let row_start = (py as usize) * buf_w;
        for px in x0..x1 {
            let idx = row_start + (px as usize);
            buffer[idx] = blend_argb(color, buffer[idx]);
        }
    }
}

/// Software rasterizer that executes a DrawList onto a raw RGBA32/ARGB32 frame buffer with clipping and alpha blending.
pub fn render_draw_list_to_buffer(draw_list: &DrawList, buffer: &mut [u32], buf_w: u32, buf_h: u32) {
    if buf_w == 0 || buf_h == 0 {
        return;
    }
    let Some(needed) = (buf_w as usize).checked_mul(buf_h as usize) else {
        return;
    };
    if buffer.len() < needed {
        return;
    }
    if draw_list.total_area() > MAX_FRAME_AREA_PIXELS {
        return;
    }

    let bw_usize = buf_w as usize;
    let bw = buf_w as i64;
    let bh = buf_h as i64;
    let mut clip_stack = alloc::vec![(0i64, 0i64, bw, bh)];

    for op in &draw_list.ops {
        match op {
            DrawOp::PushClip { x, y, width, height } => {
                let cur = clip_stack.last().copied().unwrap_or((0, 0, bw, bh));
                let rx = *x as i64;
                let ry = *y as i64;
                let new_clip = (
                    cur.0.max(rx),
                    cur.1.max(ry),
                    cur.2.min(rx.saturating_add(*width as i64)),
                    cur.3.min(ry.saturating_add(*height as i64)),
                );
                clip_stack.push(new_clip);
            }
            DrawOp::PopClip => {
                if clip_stack.len() > 1 {
                    clip_stack.pop();
                }
            }
            DrawOp::Clear { color } => {
                buffer[..needed].fill(*color);
            }
            DrawOp::FillRect { x, y, width, height, color } => {
                let clip = clip_stack.last().copied().unwrap_or((0, 0, bw, bh));
                fill_rect_clipped(buffer, bw_usize, bw, bh, clip, *x as i64, *y as i64, *width, *height, *color);
            }
            DrawOp::DrawHLine { x, y, width, color } => {
                let clip = clip_stack.last().copied().unwrap_or((0, 0, bw, bh));
                let py = *y as i64;
                if py >= clip.1 && py < clip.3 && py >= 0 && py < bh {
                    let x0 = (*x as i64).max(clip.0).max(0);
                    let x1 = (*x as i64).saturating_add(*width as i64).min(clip.2).min(bw);
                    if x0 < x1 {
                        let row = (py as usize) * bw_usize;
                        for px in x0..x1 {
                            let idx = row + (px as usize);
                            buffer[idx] = blend_argb(*color, buffer[idx]);
                        }
                    }
                }
            }
            DrawOp::DrawVLine { x, y, height, color } => {
                let clip = clip_stack.last().copied().unwrap_or((0, 0, bw, bh));
                let px = *x as i64;
                if px >= clip.0 && px < clip.2 && px >= 0 && px < bw {
                    let y0 = (*y as i64).max(clip.1).max(0);
                    let y1 = (*y as i64).saturating_add(*height as i64).min(clip.3).min(bh);
                    if y0 < y1 {
                        let px_u = px as usize;
                        for py in y0..y1 {
                            let idx = (py as usize) * bw_usize + px_u;
                            buffer[idx] = blend_argb(*color, buffer[idx]);
                        }
                    }
                }
            }
            DrawOp::StrokeRect { x, y, width, height, color, stroke_width } => {
                if *width == 0 || *height == 0 {
                    continue;
                }
                let clip = clip_stack.last().copied().unwrap_or((0, 0, bw, bh));
                let sw = (*stroke_width).max(1).min(*width).min(*height);
                let rx = *x as i64;
                let ry = *y as i64;
                let bottom_y = ry.saturating_add((*height - sw) as i64);
                let right_x = rx.saturating_add((*width - sw) as i64);
                fill_rect_clipped(buffer, bw_usize, bw, bh, clip, rx, ry, *width, sw, *color);
                fill_rect_clipped(buffer, bw_usize, bw, bh, clip, rx, bottom_y, *width, sw, *color);
                fill_rect_clipped(buffer, bw_usize, bw, bh, clip, rx, ry, sw, *height, *color);
                fill_rect_clipped(buffer, bw_usize, bw, bh, clip, right_x, ry, sw, *height, *color);
            }
            DrawOp::DrawGlyph { x, y, ascii, color } => {
                let clip = clip_stack.last().copied().unwrap_or((0, 0, bw, bh));
                let bitmap = get_glyph_bitmap(*ascii);
                for (row, &byte) in bitmap.iter().enumerate() {
                    let py = (*y as i64).saturating_add(row as i64);
                    if py < clip.1 || py >= clip.3 || py < 0 || py >= bh {
                        continue;
                    }
                    for col in 0..8 {
                        if (byte & (0x80 >> col)) != 0 {
                            let px = (*x as i64).saturating_add(col as i64);
                            if px >= clip.0 && px < clip.2 && px >= 0 && px < bw {
                                let idx = (py as usize) * bw_usize + (px as usize);
                                buffer[idx] = blend_argb(*color, buffer[idx]);
                            }
                        }
                    }
                }
            }
            DrawOp::DrawText { x, y, text, color, .. } => {
                let clip = clip_stack.last().copied().unwrap_or((0, 0, bw, bh));
                let mut cur_x = *x as i64;
                for b in text.bytes() {
                    let bitmap = get_glyph_bitmap(b);
                    for (row, &byte) in bitmap.iter().enumerate() {
                        let py = (*y as i64).saturating_add(row as i64);
                        if py < clip.1 || py >= clip.3 || py < 0 || py >= bh {
                            continue;
                        }
                        for col in 0..8 {
                            if (byte & (0x80 >> col)) != 0 {
                                let px = cur_x.saturating_add(col as i64);
                                if px >= clip.0 && px < clip.2 && px >= 0 && px < bw {
                                    let idx = (py as usize) * bw_usize + (px as usize);
                                    buffer[idx] = blend_argb(*color, buffer[idx]);
                                }
                            }
                        }
                    }
                    cur_x = cur_x.saturating_add(9); // 8px width + 1px spacing
                }
            }
            DrawOp::DrawBitmap { x, y, width, height, pixels } => {
                let Some(expected_pixels) = (*width as usize).checked_mul(*height as usize) else {
                    continue;
                };
                if pixels.len() < expected_pixels {
                    continue;
                }
                let clip = clip_stack.last().copied().unwrap_or((0, 0, bw, bh));
                let bx = *x as i64;
                let by = *y as i64;
                let x0 = bx.max(clip.0).max(0);
                let y0 = by.max(clip.1).max(0);
                let x1 = bx.saturating_add(*width as i64).min(clip.2).min(bw);
                let y1 = by.saturating_add(*height as i64).min(clip.3).min(bh);
                if x0 >= x1 || y0 >= y1 {
                    continue;
                }

                let w_usize = *width as usize;
                for py in y0..y1 {
                    let src_y = (py - by) as usize;
                    let dst_row = (py as usize) * bw_usize;
                    let src_row = src_y * w_usize;
                    for px in x0..x1 {
                        let src_x = (px - bx) as usize;
                        if let Some(&src_col) = pixels.get(src_row + src_x) {
                            let idx = dst_row + (px as usize);
                            buffer[idx] = blend_argb(src_col, buffer[idx]);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draw_list_enforces_area_budget_and_overflow_safe_rendering() {
        let mut dl = DrawList::new();
        // Two 1000x1000 rects = 2,000,000 > MAX_FRAME_AREA_PIXELS (1,900,800)
        dl.push(DrawOp::FillRect {
            x: 0,
            y: 0,
            width: 1000,
            height: 1000,
            color: 0xFFFF_0000,
        })
        .expect("first rect fits in frame area budget");
        assert_eq!(
            dl.push(DrawOp::FillRect {
                x: 0,
                y: 0,
                width: 1000,
                height: 1000,
                color: 0xFF00_FF00,
            }),
            Err(DrawError::AreaBudgetExceeded)
        );

        // Overflowing buf_w * buf_h or undersized buffer must safely no-op without panicking
        let mut small_buf = alloc::vec![0u32; 16];
        render_draw_list_to_buffer(&dl, &mut small_buf, u32::MAX, u32::MAX);
        render_draw_list_to_buffer(&dl, &mut small_buf, 100, 100);
        assert_eq!(small_buf, alloc::vec![0u32; 16]);

        // Extreme coordinates in FillRect, StrokeRect, DrawText, and PushClip never wrap or panic
        let mut extreme = DrawList::new();
        extreme
            .push(DrawOp::PushClip {
                x: i32::MAX - 5,
                y: i32::MAX - 5,
                width: 100,
                height: 100,
            })
            .unwrap();
        extreme.push(DrawOp::PopClip).unwrap();
        extreme
            .push(DrawOp::FillRect {
                x: i32::MIN,
                y: i32::MAX,
                width: 500,
                height: 500,
                color: 0xFFFF_FFFF,
            })
            .unwrap();
        extreme
            .push(DrawOp::StrokeRect {
                x: i32::MAX - 2,
                y: i32::MAX - 2,
                width: 50,
                height: 50,
                color: 0xFFFF_FFFF,
                stroke_width: 10,
            })
            .unwrap();
        extreme
            .push(DrawOp::DrawText {
                x: i32::MAX - 4,
                y: 0,
                text: String::from("ABC"),
                color: 0xFFFF_FFFF,
                size: 16,
            })
            .unwrap();
        let mut ok_buf = alloc::vec![0u32; 32 * 32];
        render_draw_list_to_buffer(&extreme, &mut ok_buf, 32, 32);
    }
}
