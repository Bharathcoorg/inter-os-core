// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! AArch64 Physical Smartphone Display Driver (Simple Framebuffer / SimpleFB)
//!
//! Provides bare-metal display scanout support on physical mobile ARM64 hardware
//! (physical handset boards and single-board compute modules).

use crate::fdt::ArmFdtParser;
use core::sync::atomic::{compiler_fence, Ordering};

pub const FONT_8X8: [[u8; 8]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // 32 ' '
    [0x18, 0x18, 0x18, 0x18, 0x00, 0x00, 0x18, 0x00], // 33 '!'
    [0x66, 0x66, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00], // 34 '"'
    [0x6c, 0x6c, 0xfe, 0x6c, 0xfe, 0x6c, 0x6c, 0x00], // 35 '#'
    [0x18, 0x3e, 0x60, 0x3c, 0x06, 0x7c, 0x18, 0x00], // 36 '$'
    [0x00, 0xc6, 0xcc, 0x18, 0x30, 0x66, 0xc6, 0x00], // 37 '%'
    [0x38, 0x6c, 0x38, 0x76, 0xdc, 0xcc, 0x76, 0x00], // 38 '&'
    [0x18, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00], // 39 '''
    [0x0c, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0c, 0x00], // 40 '('
    [0x30, 0x18, 0x0c, 0x0c, 0x0c, 0x18, 0x30, 0x00], // 41 ')'
    [0x00, 0x66, 0x3c, 0xff, 0x3c, 0x66, 0x00, 0x00], // 42 '*'
    [0x00, 0x18, 0x18, 0x7e, 0x18, 0x18, 0x00, 0x00], // 43 '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30], // 44 ','
    [0x00, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x00, 0x00], // 45 '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00], // 46 '.'
    [0x06, 0x0c, 0x18, 0x30, 0x60, 0xc0, 0x80, 0x00], // 47 '/'
    [0x7c, 0xc6, 0xce, 0xd6, 0xe6, 0xc6, 0x7c, 0x00], // 48 '0'
    [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7e, 0x00], // 49 '1'
    [0x7c, 0xc6, 0x06, 0x1c, 0x30, 0x66, 0xfe, 0x00], // 50 '2'
    [0x7c, 0xc6, 0x06, 0x3c, 0x06, 0xc6, 0x7c, 0x00], // 51 '3'
    [0x1c, 0x3c, 0x6c, 0xcc, 0xfe, 0x0c, 0x1e, 0x00], // 52 '4'
    [0xfe, 0xc0, 0xfc, 0x06, 0x06, 0xc6, 0x7c, 0x00], // 53 '5'
    [0x78, 0x0c, 0xc0, 0xfc, 0xc6, 0xc6, 0x7c, 0x00], // 54 '6'
    [0xfe, 0xc6, 0x0c, 0x18, 0x30, 0x30, 0x30, 0x00], // 55 '7'
    [0x7c, 0xc6, 0xc6, 0x7c, 0xc6, 0xc6, 0x7c, 0x00], // 56 '8'
    [0x7c, 0xc6, 0xc6, 0x7e, 0x06, 0x0c, 0x78, 0x00], // 57 '9'
    [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00], // 58 ':'
    [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x30, 0x00], // 59 ';'
    [0x06, 0x0c, 0x18, 0x30, 0x18, 0x0c, 0x06, 0x00], // 60 '<'
    [0x00, 0x7e, 0x00, 0x7e, 0x00, 0x00, 0x00, 0x00], // 61 '='
    [0x60, 0x30, 0x18, 0x0c, 0x18, 0x30, 0x60, 0x00], // 62 '>'
    [0x7c, 0xc6, 0x0c, 0x18, 0x18, 0x00, 0x18, 0x00], // 63 '?'
    [0x7c, 0xc6, 0xde, 0xde, 0xdc, 0xc0, 0x7c, 0x00], // 64 '@'
    [0x38, 0x6c, 0xc6, 0xfe, 0xc6, 0xc6, 0xc6, 0x00], // 65 'A'
    [0xfc, 0x66, 0x66, 0x7c, 0x66, 0x66, 0xfc, 0x00], // 66 'B'
    [0x3c, 0x66, 0xc0, 0xc0, 0xc0, 0x66, 0x3c, 0x00], // 67 'C'
    [0xf8, 0x6c, 0x66, 0x66, 0x66, 0x6c, 0xf8, 0x00], // 68 'D'
    [0xfe, 0x62, 0x68, 0x78, 0x68, 0x62, 0xfe, 0x00], // 69 'E'
    [0xfe, 0x62, 0x68, 0x78, 0x68, 0x60, 0xf0, 0x00], // 70 'F'
    [0x3c, 0x66, 0xc0, 0xc0, 0xce, 0x66, 0x3e, 0x00], // 71 'G'
    [0xc6, 0xc6, 0xc6, 0xfe, 0xc6, 0xc6, 0xc6, 0x00], // 72 'H'
    [0x7e, 0x18, 0x18, 0x18, 0x18, 0x18, 0x7e, 0x00], // 73 'I'
    [0x1e, 0x0c, 0x0c, 0x0c, 0xcc, 0xcc, 0x78, 0x00], // 74 'J'
    [0xe6, 0x66, 0x6c, 0x78, 0x6c, 0x66, 0xe6, 0x00], // 75 'K'
    [0xf0, 0x60, 0x60, 0x60, 0x62, 0x66, 0xfe, 0x00], // 76 'L'
    [0xc6, 0xee, 0xfe, 0xfe, 0xd6, 0xc6, 0xc6, 0x00], // 77 'M'
    [0xc6, 0xe6, 0xf6, 0xde, 0xce, 0xc6, 0xc6, 0x00], // 78 'N'
    [0x7c, 0xc6, 0xc6, 0xc6, 0xc6, 0xc6, 0x7c, 0x00], // 79 'O'
    [0xfc, 0x66, 0x66, 0x7c, 0x60, 0x60, 0xf0, 0x00], // 80 'P'
    [0x7c, 0xc6, 0xc6, 0xc6, 0xd6, 0xcc, 0x76, 0x00], // 81 'Q'
    [0xfc, 0x66, 0x66, 0x7c, 0x6c, 0x66, 0xe6, 0x00], // 82 'R'
    [0x7c, 0xc6, 0x60, 0x38, 0x0c, 0xc6, 0x7c, 0x00], // 83 'S'
    [0x7e, 0x7e, 0x5a, 0x18, 0x18, 0x18, 0x3c, 0x00], // 84 'T'
    [0xc6, 0xc6, 0xc6, 0xc6, 0xc6, 0xc6, 0x7c, 0x00], // 85 'U'
    [0xc6, 0xc6, 0xc6, 0xc6, 0x6c, 0x38, 0x10, 0x00], // 86 'V'
    [0xc6, 0xc6, 0xd6, 0xfe, 0xfe, 0xee, 0xc6, 0x00], // 87 'W'
    [0xc6, 0x6c, 0x38, 0x38, 0x6c, 0xc6, 0xc6, 0x00], // 88 'X'
    [0x66, 0x66, 0x66, 0x3c, 0x18, 0x18, 0x3c, 0x00], // 89 'Y'
    [0xfe, 0xc6, 0x0c, 0x18, 0x30, 0x62, 0xfe, 0x00], // 90 'Z'
    [0x3c, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3c, 0x00], // 91 '['
    [0xc0, 0x60, 0x30, 0x18, 0x0c, 0x06, 0x02, 0x00], // 92 '\'
    [0x3c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x3c, 0x00], // 93 ']'
    [0x10, 0x38, 0x6c, 0xc6, 0x00, 0x00, 0x00, 0x00], // 94 '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff], // 95 '_'
    [0x30, 0x18, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00], // 96 '`'
    [0x00, 0x00, 0x7c, 0x06, 0x7e, 0xc6, 0x7e, 0x00], // 97 'a'
    [0xe0, 0x60, 0x7c, 0x66, 0x66, 0x66, 0xdc, 0x00], // 98 'b'
    [0x00, 0x00, 0x7c, 0xc6, 0xc0, 0xc6, 0x7c, 0x00], // 99 'c'
    [0x1c, 0x0c, 0x7c, 0xcc, 0xcc, 0xcc, 0x76, 0x00], // 100 'd'
    [0x00, 0x00, 0x7c, 0xc6, 0xfe, 0xc0, 0x7c, 0x00], // 101 'e'
    [0x38, 0x6c, 0x60, 0xf0, 0x60, 0x60, 0xf0, 0x00], // 102 'f'
    [0x00, 0x00, 0x76, 0xcc, 0xcc, 0x7c, 0x0c, 0xf8], // 103 'g'
    [0xe0, 0x60, 0x6c, 0x76, 0x66, 0x66, 0xe6, 0x00], // 104 'h'
    [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3c, 0x00], // 105 'i'
    [0x06, 0x00, 0x0e, 0x06, 0x06, 0x66, 0x66, 0x3c], // 106 'j'
    [0xe0, 0x60, 0x66, 0x6c, 0x78, 0x6c, 0xe6, 0x00], // 107 'k'
    [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3c, 0x00], // 108 'l'
    [0x00, 0x00, 0xe6, 0xff, 0xdb, 0xc9, 0xc9, 0x00], // 109 'm'
    [0x00, 0x00, 0xdc, 0x66, 0x66, 0x66, 0x66, 0x00], // 110 'n'
    [0x00, 0x00, 0x7c, 0xc6, 0xc6, 0xc6, 0x7c, 0x00], // 111 'o'
    [0x00, 0x00, 0xdc, 0x66, 0x66, 0x7c, 0x60, 0xf0], // 112 'p'
    [0x00, 0x00, 0x76, 0xcc, 0xcc, 0x7c, 0x0c, 0x1e], // 113 'q'
    [0x00, 0x00, 0xdc, 0x66, 0x60, 0x60, 0xf0, 0x00], // 114 'r'
    [0x00, 0x00, 0x7c, 0xc0, 0x7c, 0x06, 0xfc, 0x00], // 115 's'
    [0x30, 0x30, 0xfc, 0x30, 0x30, 0x34, 0x18, 0x00], // 116 't'
    [0x00, 0x00, 0xcc, 0xcc, 0xcc, 0xcc, 0x76, 0x00], // 117 'u'
    [0x00, 0x00, 0xc6, 0xc6, 0xc6, 0x6c, 0x38, 0x00], // 118 'v'
    [0x00, 0x00, 0xc6, 0xd6, 0xfe, 0xfe, 0x6c, 0x00], // 119 'w'
    [0x00, 0x00, 0xc6, 0x6c, 0x38, 0x6c, 0xc6, 0x00], // 120 'x'
    [0x00, 0x00, 0xc6, 0xc6, 0xc6, 0x7e, 0x06, 0xfc], // 121 'y'
    [0x00, 0x00, 0x7e, 0x4c, 0x18, 0x32, 0x7e, 0x00], // 122 'z'
    [0x0e, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0e, 0x00], // 123 '{'
    [0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00], // 124 '|'
    [0x70, 0x18, 0x18, 0x0e, 0x18, 0x18, 0x70, 0x00], // 125 '}'
    [0x76, 0xdc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // 126 '~'
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleFbFormat {
    Rgb565,
    Bgr888,
    Rgb888,
    Argb8888,
    Xrgb8888,
}

impl SimpleFbFormat {
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Rgb565 => 2,
            Self::Bgr888 | Self::Rgb888 => 3,
            Self::Argb8888 | Self::Xrgb8888 => 4,
        }
    }

    pub fn from_dtb_string(s: &str) -> Option<Self> {
        match s {
            "r5g6b5" => Some(Self::Rgb565),
            "b8g8r8" => Some(Self::Bgr888),
            "r8g8b8" => Some(Self::Rgb888),
            "a8r8g8b8" => Some(Self::Argb8888),
            "x8r8g8b8" => Some(Self::Xrgb8888),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimpleFramebuffer {
    pub base_paddr: usize,
    pub base_vaddr: usize,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: SimpleFbFormat,
}

pub static FRAMEBUFFER: spin::Mutex<Option<SimpleFramebuffer>> = spin::Mutex::new(None);

pub fn register_framebuffer(fb: SimpleFramebuffer) {
    *FRAMEBUFFER.lock() = Some(fb);
}

pub fn get_framebuffer() -> Option<SimpleFramebuffer> {
    *FRAMEBUFFER.lock()
}

impl SimpleFramebuffer {
    pub const fn new(
        base_paddr: usize,
        base_vaddr: usize,
        width: u32,
        height: u32,
        stride: u32,
        format: SimpleFbFormat,
    ) -> Self {
        Self {
            base_paddr,
            base_vaddr,
            width,
            height,
            stride,
            format,
        }
    }

    pub fn from_fdt(
        parser: &ArmFdtParser,
        node_name: &str,
        base_vaddr: usize,
    ) -> Result<Self, &'static str> {
        let node = parser
            .find_node_by_name(node_name)
            .map_err(|_| "Framebuffer node not found in DTB")?;
        let mut fb = Self::from_fdt_node(parser, &node)?;
        if base_vaddr != 0 {
            fb.base_vaddr = base_vaddr;
        }
        Ok(fb)
    }

    /// Discovers and constructs a SimpleFramebuffer by querying the DTB for
    /// simple-framebuffer compatible strings or node names.
    pub fn probe_from_fdt(parser: &ArmFdtParser) -> Result<Self, &'static str> {
        let node = parser
            .find_framebuffer_node()
            .map_err(|_| "No simple-framebuffer node in DTB")?;
        Self::from_fdt_node(parser, &node)
    }

    /// Constructs a SimpleFramebuffer from a discovered device tree node.
    pub fn from_fdt_node(
        parser: &ArmFdtParser,
        node: &crate::fdt::ArmFdtNode,
    ) -> Result<Self, &'static str> {
        let w_bytes = parser
            .get_node_property(node, "width")
            .map_err(|_| "Missing width property")?;
        if w_bytes.len() < 4 {
            return Err("Invalid width in DTB");
        }
        let width = u32::from_be_bytes([w_bytes[0], w_bytes[1], w_bytes[2], w_bytes[3]]);

        let h_bytes = parser
            .get_node_property(node, "height")
            .map_err(|_| "Missing height property")?;
        if h_bytes.len() < 4 {
            return Err("Invalid height in DTB");
        }
        let height = u32::from_be_bytes([h_bytes[0], h_bytes[1], h_bytes[2], h_bytes[3]]);

        let s_bytes = parser
            .get_node_property(node, "stride")
            .map_err(|_| "Missing stride property")?;
        if s_bytes.len() < 4 {
            return Err("Invalid stride in DTB");
        }
        let stride = u32::from_be_bytes([s_bytes[0], s_bytes[1], s_bytes[2], s_bytes[3]]);

        let fmt_bytes = parser
            .get_node_property(node, "format")
            .map_err(|_| "Missing format property")?;
        let len = if !fmt_bytes.is_empty() && fmt_bytes[fmt_bytes.len() - 1] == 0 {
            fmt_bytes.len() - 1
        } else {
            fmt_bytes.len()
        };
        let fmt_str =
            core::str::from_utf8(&fmt_bytes[..len]).map_err(|_| "Corrupted format string")?;
        let format =
            SimpleFbFormat::from_dtb_string(fmt_str).ok_or("Unsupported SimpleFB format in DTB")?;

        // Validate the geometry before any surface is built from it.
        if width == 0 || height == 0 {
            return Err("Framebuffer geometry is zero");
        }
        let bpp = format.bytes_per_pixel() as u64;
        let min_stride = (width as u64)
            .checked_mul(bpp)
            .ok_or("Framebuffer row size overflow")?;
        if (stride as u64) < min_stride {
            return Err("Framebuffer stride is smaller than one scanline");
        }
        let buffer_size = (stride as u64)
            .checked_mul(height as u64)
            .ok_or("Framebuffer size overflow")?;
        if buffer_size == 0 || buffer_size > usize::MAX as u64 {
            return Err("Framebuffer size is invalid");
        }

        // Parse physical base address honoring 32-bit vs 64-bit cell layouts.
        let reg = parser
            .get_node_property(node, "reg")
            .map_err(|_| "Missing framebuffer reg property")?;
        let base_paddr = if reg.len() >= 16 {
            // 64-bit address, 64-bit size
            u64::from_be_bytes([
                reg[0], reg[1], reg[2], reg[3], reg[4], reg[5], reg[6], reg[7],
            ]) as usize
        } else if reg.len() >= 8 {
            // On 32-bit SoC bus (physical board / U-Boot), reg is <addr size> = 8 bytes.
            // If the first 4 bytes are non-zero, it is a 32-bit address.
            if reg[0..4] != [0, 0, 0, 0] {
                u32::from_be_bytes([reg[0], reg[1], reg[2], reg[3]]) as usize
            } else {
                u64::from_be_bytes([
                    reg[0], reg[1], reg[2], reg[3], reg[4], reg[5], reg[6], reg[7],
                ]) as usize
            }
        } else if reg.len() >= 4 {
            u32::from_be_bytes([reg[0], reg[1], reg[2], reg[3]]) as usize
        } else {
            return Err("Framebuffer reg property is too short");
        };

        if base_paddr == 0 {
            return Err("Framebuffer reg property has no base address");
        }

        // Initially, virtual address matches physical address (identity mapping)
        Ok(Self::new(
            base_paddr, base_paddr, width, height, stride, format,
        ))
    }

    /// Dynamically maps the physical framebuffer into the kernel's virtual memory
    /// and points `base_vaddr` directly at the mapped physical scanout.
    pub fn map_into_kernel(&mut self) -> Result<(), &'static str> {
        if self.base_paddr == 0 {
            return Err("Cannot map framebuffer without physical base address");
        }
        let size = self.buffer_size();
        let mapped = crate::mmu::ArmMmu::ensure_mapped(self.base_paddr as u64, size as u64);
        if !mapped {
            return Err("Failed to map physical framebuffer into MMU translation tables");
        }
        self.base_vaddr = self.base_paddr;
        Ok(())
    }

    pub const fn buffer_size(&self) -> usize {
        (self.stride as usize) * (self.height as usize)
    }

    /// Reads a pixel back from the surface in its native packed encoding.
    ///
    /// Used to prove that rasterisation actually reached the backing store
    /// instead of merely reporting success. Returns `None` for out-of-range
    /// coordinates.
    pub fn get_pixel(&self, x: u32, y: u32) -> Option<u32> {
        if x >= self.width || y >= self.height {
            return None;
        }

        let bpp = self.format.bytes_per_pixel();
        let offset = (y as usize * self.stride as usize) + (x as usize * bpp);
        let ptr = (self.base_vaddr + offset) as *const u8;

        compiler_fence(Ordering::SeqCst);
        let value = unsafe {
            match self.format {
                SimpleFbFormat::Rgb565 => core::ptr::read_volatile(ptr as *const u16) as u32,
                SimpleFbFormat::Bgr888 | SimpleFbFormat::Rgb888 => {
                    let b = core::ptr::read_volatile(ptr) as u32;
                    let g = core::ptr::read_volatile(ptr.add(1)) as u32;
                    let r = core::ptr::read_volatile(ptr.add(2)) as u32;
                    (r << 16) | (g << 8) | b
                }
                SimpleFbFormat::Argb8888 | SimpleFbFormat::Xrgb8888 => {
                    let b = core::ptr::read_volatile(ptr) as u32;
                    let g = core::ptr::read_volatile(ptr.add(1)) as u32;
                    let r = core::ptr::read_volatile(ptr.add(2)) as u32;
                    let a = core::ptr::read_volatile(ptr.add(3)) as u32;
                    (a << 24) | (r << 16) | (g << 8) | b
                }
            }
        };
        compiler_fence(Ordering::SeqCst);
        Some(value)
    }

    /// Packs an 8-bit RGB triple into the surface's native encoding.
    /// Exposed so callers can assert on read-back without duplicating the layout.
    pub fn pack_rgb(&self, r: u8, g: u8, b: u8) -> u32 {
        match self.format {
            SimpleFbFormat::Rgb565 => {
                let r5 = ((r as u32) >> 3) & 0x1F;
                let g6 = ((g as u32) >> 2) & 0x3F;
                let b5 = ((b as u32) >> 3) & 0x1F;
                (r5 << 11) | (g6 << 5) | b5
            }
            _ => (r as u32) << 16 | (g as u32) << 8 | b as u32,
        }
    }

    #[inline]
    pub fn set_pixel(&mut self, x: u32, y: u32, r: u8, g: u8, b: u8) {
        if x >= self.width || y >= self.height {
            return;
        }

        let bpp = self.format.bytes_per_pixel();
        let offset = (y as usize * self.stride as usize) + (x as usize * bpp);
        let ptr = (self.base_vaddr + offset) as *mut u8;

        compiler_fence(Ordering::SeqCst);
        unsafe {
            match self.format {
                SimpleFbFormat::Rgb565 => {
                    let r5 = ((r as u16) >> 3) & 0x1F;
                    let g6 = ((g as u16) >> 2) & 0x3F;
                    let b5 = ((b as u16) >> 3) & 0x1F;
                    let rgb16 = (r5 << 11) | (g6 << 5) | b5;
                    core::ptr::write_volatile(ptr as *mut u16, rgb16);
                }
                SimpleFbFormat::Bgr888 => {
                    core::ptr::write_volatile(ptr, b);
                    core::ptr::write_volatile(ptr.add(1), g);
                    core::ptr::write_volatile(ptr.add(2), r);
                }
                SimpleFbFormat::Rgb888 => {
                    core::ptr::write_volatile(ptr, r);
                    core::ptr::write_volatile(ptr.add(1), g);
                    core::ptr::write_volatile(ptr.add(2), b);
                }
                SimpleFbFormat::Argb8888 => {
                    let argb32 =
                        (0xFF00_0000u32) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
                    core::ptr::write_volatile(ptr as *mut u32, argb32);
                }
                SimpleFbFormat::Xrgb8888 => {
                    let xrgb32 = ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
                    core::ptr::write_volatile(ptr as *mut u32, xrgb32);
                }
            }
        }
        compiler_fence(Ordering::SeqCst);
    }

    #[inline]
    pub fn write_pixel_argb(&mut self, x: u32, y: u32, argb: u32) {
        let a = ((argb >> 24) & 0xFF) as u8;
        if a == 0 {
            return;
        }
        let r = ((argb >> 16) & 0xFF) as u8;
        let g = ((argb >> 8) & 0xFF) as u8;
        let b = (argb & 0xFF) as u8;
        if a == 255 {
            self.set_pixel(x, y, r, g, b);
        } else {
            if let Some(dst_val) = self.get_pixel(x, y) {
                let (dst_r, dst_g, dst_b) = match self.format {
                    SimpleFbFormat::Rgb565 => {
                        let r = (((dst_val >> 11) & 0x1F) * 255 / 31) as u8;
                        let g = (((dst_val >> 5) & 0x3F) * 255 / 63) as u8;
                        let b = ((dst_val & 0x1F) * 255 / 31) as u8;
                        (r, g, b)
                    }
                    _ => (
                        ((dst_val >> 16) & 0xFF) as u8,
                        ((dst_val >> 8) & 0xFF) as u8,
                        (dst_val & 0xFF) as u8,
                    ),
                };
                let inv_a = 255 - a as u32;
                let blended_r = (((r as u32) * (a as u32) + (dst_r as u32) * inv_a) / 255) as u8;
                let blended_g = (((g as u32) * (a as u32) + (dst_g as u32) * inv_a) / 255) as u8;
                let blended_b = (((b as u32) * (a as u32) + (dst_b as u32) * inv_a) / 255) as u8;
                self.set_pixel(x, y, blended_r, blended_g, blended_b);
            } else {
                self.set_pixel(x, y, r, g, b);
            }
        }
    }

    pub fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, r: u8, g: u8, b: u8) {
        let x_end = (x + w).min(self.width);
        let y_end = (y + h).min(self.height);

        for py in y..y_end {
            for px in x..x_end {
                self.set_pixel(px, py, r, g, b);
            }
        }
    }

    pub fn clear(&mut self, r: u8, g: u8, b: u8) {
        self.fill_rect(0, 0, self.width, self.height, r, g, b);
    }

    pub fn draw_char(&mut self, x: u32, y: u32, c: char, fg: (u8, u8, u8), bg: (u8, u8, u8)) {
        let ascii = c as usize;
        if ascii < 32 || ascii > 126 {
            return;
        }

        let glyph = FONT_8X8[ascii - 32];
        for row in 0..8 {
            let row_byte = glyph[row];
            for col in 0..8 {
                let is_fg = (row_byte & (1 << (7 - col))) != 0;
                let color = if is_fg { fg } else { bg };
                self.set_pixel(x + col as u32, y + row as u32, color.0, color.1, color.2);
            }
        }
    }

    pub fn draw_string(
        &mut self,
        mut x: u32,
        y: u32,
        text: &str,
        fg: (u8, u8, u8),
        bg: (u8, u8, u8),
    ) {
        for c in text.chars() {
            if c == '\n' {
                break;
            }
            self.draw_char(x, y, c, fg, bg);
            x += 8;
            if x + 8 > self.width {
                break;
            }
        }
    }
}

extern crate alloc;
use alloc::vec::Vec;

#[derive(Clone)]
pub struct Surface {
    pub id: u32,
    pub owner_task: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub z_order: u32,
    pub opacity: u8,
    pub visible: bool,
    pub input_enabled: bool,
    pub has_frame: bool,
    pub pixels: Vec<u32>,
}

#[derive(Clone, Copy, Default)]
pub struct WindowSnapshot {
    pub id: u32,
    pub owner_task: u32,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub z_order: u32,
    pub opacity: u8,
    pub visible: bool,
    pub input_enabled: bool,
}

pub const MAX_CLIENT_SURFACES: usize = 32;

// ---------------------------------------------------------------------------
// H-01 (background-surface pixel leak): tile occlusion grid.
//
// Port of x86's `TileOcclusionMap` (kernel/src/drivers/display_kms.rs) with
// identical boundary semantics: a 64x64 tile grid over the scanout, committed
// ONLY by fully opaque surfaces, so a translucent foreground never culls the
// layers beneath it. The grid is stack-allocated per flip (2 KiB, against the
// 64 KiB kernel task stack) exactly where x86 allocates it in `composite()`.
// ---------------------------------------------------------------------------

/// H-01: tile edge length of the occlusion grid (x86 parity).
const TILE_SIZE: usize = 64;
/// H-01: maximum tiles the grid can hold (x86 parity).
const MAX_TILES: usize = 2048;

#[derive(Clone, Copy)]
struct TileOcclusionMap {
    occluded: [bool; MAX_TILES],
    cols: usize,
    rows: usize,
    scanout_w: usize,
    scanout_h: usize,
}

impl TileOcclusionMap {
    fn new(scanout_w: usize, scanout_h: usize) -> Self {
        let cols = (scanout_w + TILE_SIZE - 1) / TILE_SIZE;
        let rows = (scanout_h + TILE_SIZE - 1) / TILE_SIZE;
        Self {
            occluded: [false; MAX_TILES],
            cols: cols.min(64),
            rows: rows.min(64),
            scanout_w,
            scanout_h,
        }
    }

    #[inline(always)]
    fn is_occluded(&self, tx: usize, ty: usize) -> bool {
        if tx < self.cols && ty < self.rows {
            let idx = ty * self.cols + tx;
            if idx < MAX_TILES {
                return self.occluded[idx];
            }
        }
        false
    }

    #[inline(always)]
    fn mark_occluded(&mut self, tx: usize, ty: usize) {
        if tx < self.cols && ty < self.rows {
            let idx = ty * self.cols + tx;
            if idx < MAX_TILES {
                self.occluded[idx] = true;
            }
        }
    }

    /// Tests if a rectangular screen region is completely occluded by committed tiles.
    fn is_region_occluded(&self, x0: usize, y0: usize, x1: usize, y1: usize) -> bool {
        if x1 <= x0 || y1 <= y0 {
            return true;
        }
        let tx0 = x0 / TILE_SIZE;
        let ty0 = y0 / TILE_SIZE;
        let tx1 = (x1 + TILE_SIZE - 1) / TILE_SIZE;
        let ty1 = (y1 + TILE_SIZE - 1) / TILE_SIZE;

        // If the query region extends beyond the bounds of the occlusion map grid,
        // it cannot be occluded by tiles inside the grid.
        if tx1 > self.cols || ty1 > self.rows {
            return false;
        }

        for ty in ty0..ty1 {
            for tx in tx0..tx1 {
                if !self.is_occluded(tx, ty) {
                    return false;
                }
            }
        }
        true
    }

    /// Marks all 64x64 tiles strictly contained inside an opaque rectangle as occluded.
    ///
    /// For boundary tiles along the edge of the scanout, if the rectangle extends to or past
    /// the scanout dimension (e.g. x1 >= scanout_w), that tile's visible area is fully covered
    /// because there are no display pixels beyond the scanout border.
    fn commit_opaque_rect(&mut self, x0: usize, y0: usize, x1: usize, y1: usize) {
        let tx0 = if x0 == 0 { 0 } else { (x0 + TILE_SIZE - 1) / TILE_SIZE };
        let ty0 = if y0 == 0 { 0 } else { (y0 + TILE_SIZE - 1) / TILE_SIZE };
        let tx1 = if x1 >= self.scanout_w {
            self.cols
        } else {
            (x1 / TILE_SIZE).min(self.cols)
        };
        let ty1 = if y1 >= self.scanout_h {
            self.rows
        } else {
            (y1 / TILE_SIZE).min(self.rows)
        };

        if tx1 > tx0 && ty1 > ty0 {
            for ty in ty0..ty1 {
                for tx in tx0..tx1 {
                    self.mark_occluded(tx, ty);
                }
            }
        }
    }
}

pub struct SurfaceManager {
    pub surfaces: Vec<Surface>,
    pub next_id: u32,
    pub flip_count: u64,
}

impl SurfaceManager {
    pub const fn new() -> Self {
        Self {
            surfaces: Vec::new(),
            next_id: 1,
            flip_count: 0,
        }
    }

    pub fn create_surface(
        &mut self,
        owner_task: u32,
        width: u32,
        height: u32,
        z_order: u32,
    ) -> Result<u32, i64> {
        if self.surfaces.len() >= MAX_CLIENT_SURFACES {
            return Err(-28); // -ENOSPC: surface table full (M23)
        }
        let width = width.min(1440);
        let height = height.min(2160);
        let pixels_count = (width as usize).saturating_mul(height as usize);
        if pixels_count == 0 || pixels_count > 1440 * 2160 {
            return Err(-22); // -EINVAL
        }
        let current_bytes: usize = self.surfaces.iter().map(|s| s.pixels.len() * 4).sum();
        let new_bytes = pixels_count.saturating_mul(4);
        const MAX_SURFACE_BYTES: usize = 48 * 1024 * 1024;
        if current_bytes.saturating_add(new_bytes) > MAX_SURFACE_BYTES {
            return Err(-12); // -ENOMEM
        }
        let id = self.next_id;
        self.next_id += 1;
        let mut pixels = Vec::with_capacity(pixels_count);
        pixels.resize(pixels_count, 0); // Transparent black initially
        self.surfaces.push(Surface {
            id,
            owner_task,
            x: 0,
            y: 0,
            width,
            height,
            z_order,
            opacity: 255,
            visible: true,
            input_enabled: true,
            has_frame: false,
            pixels,
        });
        // Keep surfaces sorted by z_order at creation so flip() requires zero allocations
        self.surfaces.sort_by_key(|s| s.z_order);
        Ok(id)
    }

    pub fn write_surface(
        &mut self,
        surface_id: u32,
        caller_task: u32,
        offset: usize,
        src_pixels: &[u32],
    ) -> Result<usize, i64> {
        let s = self
            .surfaces
            .iter_mut()
            .find(|s| s.id == surface_id)
            .ok_or(-2)?; // -ENOENT
        if s.owner_task != caller_task {
            return Err(-13); // -EACCES: caller does not own this surface
        }
        if offset >= s.pixels.len() {
            return Err(-22);
        }
        let copy_len = src_pixels.len().min(s.pixels.len() - offset);
        s.pixels[offset..offset + copy_len].copy_from_slice(&src_pixels[..copy_len]);
        s.has_frame = true;
        Ok(copy_len)
    }

    pub fn set_geometry(
        &mut self,
        surface_id: u32,
        caller_task: u32,
        is_admin: bool,
        x: i32,
        y: i32,
        z_order: u32,
        visible: bool,
    ) -> Result<(), i64> {
        let s = self
            .surfaces
            .iter_mut()
            .find(|s| s.id == surface_id)
            .ok_or(-2)?;
        if s.owner_task != caller_task && !is_admin {
            return Err(-13);
        }
        s.x = x;
        s.y = y;
        s.z_order = z_order;
        s.visible = visible;
        self.surfaces.sort_by_key(|surf| surf.z_order);
        Ok(())
    }

    pub fn set_input(
        &mut self,
        surface_id: u32,
        caller_task: u32,
        is_admin: bool,
        enabled: bool,
    ) -> Result<(), i64> {
        let s = self
            .surfaces
            .iter_mut()
            .find(|s| s.id == surface_id)
            .ok_or(-2)?;
        if s.owner_task != caller_task && !is_admin {
            return Err(-13);
        }
        s.input_enabled = enabled;
        Ok(())
    }

    pub fn focus_at(&mut self, x: u32, y: u32) -> Result<u32, i64> {
        let xi = x as i32;
        let yi = y as i32;
        let target_owner = self
            .surfaces
            .iter()
            .rev()
            .find(|s| {
                s.visible
                    && s.input_enabled
                    && !(s.width >= 720 && s.height <= 128)
                    && xi >= s.x
                    && yi >= s.y
                    && xi < s.x.saturating_add(s.width as i32)
                    && yi < s.y.saturating_add(s.height as i32)
            })
            .map(|s| s.owner_task)
            .ok_or(-2)?;
        let _ = self.raise_surfaces_for_task(target_owner);
        Ok(target_owner)
    }

    pub fn capture_surface(
        &self,
        surface_id: u32,
        dst_w: u32,
        dst_h: u32,
        out: &mut [u32],
    ) -> Result<usize, i64> {
        let s = self
            .surfaces
            .iter()
            .find(|s| s.id == surface_id)
            .ok_or(-6)?;
        if !s.has_frame || s.width == 0 || s.height == 0 {
            return Err(-30);
        }
        let needed = (dst_w as usize).saturating_mul(dst_h as usize);
        if needed == 0 || out.len() < needed {
            return Err(-22);
        }
        let sw = s.width as usize;
        let sh = s.height as usize;
        let dw = dst_w as usize;
        let dh = dst_h as usize;
        for dy in 0..dh {
            let sy = (dy * sh) / dh;
            let src_row = sy * sw;
            let dst_row = dy * dw;
            for dx in 0..dw {
                let sx = (dx * sw) / dw;
                out[dst_row + dx] = s.pixels[src_row + sx];
            }
        }
        Ok(needed)
    }

    pub fn snapshot_windows(&self, out: &mut [WindowSnapshot]) -> usize {
        let count = self.surfaces.len().min(out.len());
        for (slot, s) in self.surfaces[..count].iter().enumerate() {
            out[slot] = WindowSnapshot {
                id: s.id,
                owner_task: s.owner_task,
                x: s.x,
                y: s.y,
                width: s.width,
                height: s.height,
                z_order: s.z_order,
                opacity: s.opacity,
                visible: s.visible,
                input_enabled: s.input_enabled,
            };
        }
        count
    }

    pub fn destroy_surface(
        &mut self,
        surface_id: u32,
        caller_task: u32,
        is_admin: bool,
    ) -> Result<(), i64> {
        if let Some(pos) = self.surfaces.iter().position(|s| s.id == surface_id) {
            if self.surfaces[pos].owner_task != caller_task && !is_admin {
                return Err(-13); // -EACCES: caller does not own this surface and lacks ADMIN
            }
            self.surfaces.remove(pos);
            let _ = self.flip();
            Ok(())
        } else {
            Err(-2)
        }
    }

    pub fn destroy_surfaces_owned_by(&mut self, owner_pid: u32) -> usize {
        let before = self.surfaces.len();
        self.surfaces.retain(|s| s.owner_task != owner_pid);
        let removed = before - self.surfaces.len();
        if removed > 0 {
            let _ = self.flip();
        }
        removed
    }

    /// H-01: the foreground owner for this composite -- the (owner, z) of the
    /// topmost surface that may anchor composite focus.
    ///
    /// WHY this predicate: it is the arch's own interactive-focus convention
    /// (`focus_at` and `top_interactive_owner` both hit-test
    /// `visible && input_enabled` surfaces and skip the thin system status
    /// line), gated on `has_frame` the way x86's focused-surface lookup in
    /// `DrmKmsController::composite` gates on frame readiness -- a surface the
    /// owner has never drawn is not a picture of anything and cannot own the
    /// foreground. The thin system line (the compositor's 720x96 status band)
    /// never anchors focus: were it allowed to, the band would cull every
    /// application beneath it on the home screen.
    ///
    /// WHY this is derived per flip instead of stored: x86 needs its explicit
    /// `focused_surface` re-anchored inside `composite()` because
    /// `sys_surface_flip` claims focus for the shell's own surface on every
    /// shell flip, and a shell flip landing while an application holds the
    /// foreground would demote the application below the shell. This arch has
    /// no stored focus to steal: the anchor is recomputed from the surface
    /// table on every flip, so the topmost drawn application is always the
    /// foreground, whoever flipped last. The re-anchor rule's outcome -- a
    /// below-app-band surface never demotes a whole visible application above
    /// it -- holds by construction here.
    fn focused_composite_owner(&self) -> Option<(u32, u32)> {
        self.surfaces
            .iter()
            .filter(|s| {
                s.visible
                    && s.input_enabled
                    && s.opacity > 0
                    && s.has_frame
                    && !(s.width >= 720 && s.height <= 128)
            })
            .max_by_key(|s| s.z_order)
            .map(|s| (s.owner_task, s.z_order))
    }

    /// H-01: x86's focus-filter rule, verbatim: a surface is background --
    /// skipped in BOTH the occlusion pass and the blend pass -- when it
    /// belongs to a different owner than the focused one and sits strictly
    /// below the focused z. Surfaces at or above the focused z, and the
    /// focused owner's own surfaces (a task's overlay draws over its own
    /// canvas), are never skipped by this rule. With no anchor there is no
    /// filter (x86 parity: `focused.map_or(true, ...)`).
    fn is_focus_background(s: &Surface, focused: Option<(u32, u32)>) -> bool {
        match focused {
            Some((focused_owner, focused_z)) => {
                s.owner_task != focused_owner && s.z_order < focused_z
            }
            None => false,
        }
    }

    /// H-01: front-to-back tile occlusion pass, mirroring x86's pass in
    /// `DrmKmsController::composite`: walk surfaces from highest z to lowest;
    /// a surface whose bounding box falls entirely inside committed tiles is
    /// marked occluded (and never blended); otherwise a FULLY OPAQUE surface
    /// commits its rect into the tile grid. The focus filter applies here
    /// too, so a background surface neither commits tiles nor is culled by
    /// them -- it is skipped in the blend pass instead. Returns
    /// `(occluded, opaque_commit)` flags indexed by position in `self.surfaces`
    /// (the table is kept sorted by z_order ascending, so index order is
    /// paint order). Pure and allocation-free: the tile grid lives on the
    /// caller's stack.
    fn occlusion_plan(
        &self,
        focused: Option<(u32, u32)>,
        fb_w: i32,
        fb_h: i32,
    ) -> ([bool; MAX_CLIENT_SURFACES], [bool; MAX_CLIENT_SURFACES]) {
        let mut occluded = [false; MAX_CLIENT_SURFACES];
        let mut opaque_commit = [false; MAX_CLIENT_SURFACES];
        let mut tile_map = TileOcclusionMap::new(fb_w.max(0) as usize, fb_h.max(0) as usize);
        for (i, s) in self.surfaces.iter().enumerate().rev() {
            // Surface-table invariant: create_surface refuses beyond
            // MAX_CLIENT_SURFACES, so `i` is always inside the fixed arrays.
            if !s.visible || s.opacity == 0 || !s.has_frame {
                continue;
            }
            if Self::is_focus_background(s, focused) {
                continue;
            }
            let Some((x0, y0, x1, y1)) = surface_screen_rect(s, fb_w, fb_h) else {
                continue;
            };
            if tile_map.is_region_occluded(x0, y0, x1, y1) {
                occluded[i] = true;
            } else if surface_is_fully_opaque(s) {
                tile_map.commit_opaque_rect(x0, y0, x1, y1);
                opaque_commit[i] = true;
            }
        }
        (occluded, opaque_commit)
    }

    /// H-01 follow-up (first real-QEMU run): repair the frame latch from the
    /// pixels' own state before any gate reads it.
    ///
    /// WHY this exists: the SurfaceWrite syscall handler (SYS_SURFACE_WRITE)
    /// used to copy pixels straight into `Surface.pixels` without latching
    /// `has_frame` -- only the `SurfaceManager::write_surface` helper latched
    /// it, and the real guest's apps draw through the syscall (the helper
    /// serves the boot self-test and the unit suite). A flip that gated the
    /// focus anchor, the occlusion pass and the blend pass on the raw latch
    /// therefore skipped EVERY drawn surface on a real guest: the scanout
    /// froze at the platform clear and the focus filter (the H-01 leak fix)
    /// was inert. Measured on real QEMU -- the first run of
    /// tests/verify_compositor_occlusion_aarch64.py / _riscv64.py: 0 px of
    /// the app frame differed from the launcher baseline on both arches,
    /// while the helper-latched unit pins passed.
    ///
    /// WHY it stays: the syscall handler now latches `has_frame` at the write
    /// boundary (its SYS_SURFACE_WRITE arm sets the latch under the same lock
    /// acquisition as the pixel copy), so for syscall-drawn surfaces the latch
    /// is already truthful when flip() reads it and this repair is a no-op.
    /// It remains as defence-in-depth: any OTHER path that writes
    /// `Surface.pixels` without latching (a future in-kernel drawing path
    /// bypassing both the helper and the syscall) is still repaired from the
    /// pixels' own state before any gate reads it.
    ///
    /// WHAT it guarantees: a surface carrying any pixel with alpha != 0 IS
    /// a drawn surface, whatever path wrote its pixels. WHAT it does not
    /// change: an undrawn surface (allocator fill, every pixel alpha 0)
    /// stays unlatched and is skipped exactly as before, and the blend
    /// loop's per-pixel alpha gate remains the backstop that never lets an
    /// undrawn pixel reach the scanout. The latch, once set, short-circuits
    /// the scan (`!s.has_frame`), so the repair costs at most one
    /// early-exit alpha scan per surface, once per surface lifetime. Zero
    /// heap, pure table walk.
    fn repair_frame_latches(&mut self) {
        for s in self.surfaces.iter_mut() {
            if !s.has_frame && s.pixels.iter().any(|&p| (p >> 24) != 0) {
                s.has_frame = true;
            }
        }
    }

    pub fn flip(&mut self) -> u64 {
        self.flip_count += 1;
        // H-01 follow-up: repair the frame latch from the pixels before any
        // gate reads it -- the SurfaceWrite syscall path now latches at the
        // write boundary, so this is defence-in-depth for any other
        // unlatched pixel-writing path (see repair_frame_latches).
        self.repair_frame_latches();
        let mut flush_height = 0u32;
        {
            let mut fb_guard = FRAMEBUFFER.lock();
            if let Some(fb) = fb_guard.as_mut() {
                flush_height = fb.height;
                let fb_w = fb.width as i32;
                let fb_h = fb.height as i32;

                // H-01 (background-surface pixel leak): the foreground owner
                // for this composite. Surfaces of other owners strictly below
                // it are background and are skipped in BOTH passes below, so a
                // translucent foreground app composites over the platform
                // background instead of revealing a backgrounded app.
                let focused = self.focused_composite_owner();

                // H-01: front-to-back tile occlusion pass. Only fully opaque
                // surfaces commit tiles, so a translucent foreground never
                // culls the layers beneath it (it is culled by nothing and
                // blends over the cleared background instead).
                let (occluded, opaque_commit) =
                    self.occlusion_plan(focused, fb_w, fb_h);

                // H-01: full-cover clear decision. The old rule let the FIRST
                // pixel's alpha decide: a surface whose first pixel was opaque
                // but whose frame carried translucent pixels anywhere
                // (rounded corners, translucent cards) suppressed the clear,
                // and the previous flip's scanout content -- potentially a
                // backgrounded sensitive app -- stayed readable through the
                // foreground app's translucent pixels even with the focus
                // filter in place. This arch blends instead of x86's identity
                // copy, and a blend only REPLACES pixels where the surface's
                // own pixel alpha is 255, so the clear may be skipped only
                // when a fully opaque surface (`opaque_commit[i]`: visible,
                // opacity 255, has_frame, focus-eligible, non-empty rect, not
                // culled) provably covers the whole scanout at the origin.
                // Every pixel it touches is then replaced, and nothing stale
                // can survive under it.
                let has_full_cover = (0..self.surfaces.len()).any(|i| {
                    let s = &self.surfaces[i];
                    opaque_commit[i]
                        && s.x == 0
                        && s.y == 0
                        && s.width >= fb.width
                        && s.height >= fb.height
                });
                if !has_full_cover {
                    fb.clear(16, 21, 32);
                }

                // In-place compositing across pre-sorted surfaces: ZERO heap allocations
                for (i, surface) in self.surfaces.iter().enumerate() {
                    // H-01: a surface fully covered by opaque surfaces above
                    // it is not rasterized at all (x86 parity).
                    if occluded[i] {
                        continue;
                    }
                    // H-01: never blend a surface the owner has not drawn a
                    // frame into -- its pixels are the allocator's fill, not a
                    // picture (x86 parity: the compositor refuses the same
                    // surface the capture path refuses).
                    if !surface.visible || surface.opacity == 0 || !surface.has_frame {
                        continue;
                    }
                    // H-01: skip a surface behind the focused owner -- it
                    // belongs to a background task, and blending it under the
                    // foreground app's translucent pixels is the leak.
                    if Self::is_focus_background(surface, focused) {
                        continue;
                    }
                    for sy in 0..surface.height {
                        let dy = surface.y.saturating_add(sy as i32);
                        if dy < 0 || dy >= fb_h {
                            continue;
                        }
                        let src_row = (sy as usize) * (surface.width as usize);
                        for sx in 0..surface.width {
                            let dx = surface.x.saturating_add(sx as i32);
                            if dx < 0 || dx >= fb_w {
                                continue;
                            }
                            let argb = surface.pixels[src_row + (sx as usize)];
                            let alpha = (argb >> 24) & 0xFF;
                            if alpha != 0 {
                                fb.write_pixel_argb(dx as u32, dy as u32, argb);
                            }
                        }
                    }
                }
            }
        }
        if flush_height > 0 && crate::virtio_gpu::is_active() {
            crate::virtio_gpu::present_rows(0, flush_height);
        }
        self.flip_count
    }

    pub fn top_visible_owner(&self) -> Option<u32> {
        self.surfaces
            .iter()
            .filter(|s| s.visible)
            .max_by_key(|s| s.z_order)
            .map(|s| s.owner_task)
    }

    pub fn top_interactive_owner(&self, compositor_pid: u32) -> Option<u32> {
        self.surfaces
            .iter()
            .filter(|s| {
                s.visible
                    && s.input_enabled
                    && s.owner_task != compositor_pid
                    && !(s.width >= 720 && s.height <= 128)
            })
            .max_by_key(|s| s.z_order)
            .map(|s| s.owner_task)
    }

    pub fn set_surfaces_visibility_for_task(&mut self, owner_task: u32, visible: bool) -> usize {
        let mut updated = 0;
        for s in self.surfaces.iter_mut() {
            if s.owner_task == owner_task && s.visible != visible {
                s.visible = visible;
                updated += 1;
            }
        }
        if updated > 0 {
            let _ = self.flip();
        }
        updated
    }

    pub fn raise_surfaces_for_task(&mut self, owner_task: u32) -> usize {
        let max_z = self.surfaces.iter().map(|s| s.z_order).max().unwrap_or(0);
        let mut raised = 0;
        for s in self.surfaces.iter_mut() {
            if s.owner_task == owner_task {
                s.visible = true;
                s.z_order = max_z.saturating_add(1).saturating_add(raised as u32);
                raised += 1;
            }
        }
        if raised > 0 {
            self.surfaces.sort_by_key(|s| s.z_order);
            let _ = self.flip();
        }
        raised
    }
}

/// H-01: the surface's on-screen rectangle clipped to the framebuffer, or
/// `None` when the intersection is empty. Mirrors x86's clipped destination
/// rect in the occlusion pass; this arch blits 1:1 at the surface's (x, y)
/// offset with no rotation or scaling, so the rect is the surface rect
/// clipped to the scanout bounds.
fn surface_screen_rect(s: &Surface, fb_w: i32, fb_h: i32) -> Option<(usize, usize, usize, usize)> {
    let x0 = s.x.max(0) as usize;
    let y0 = s.y.max(0) as usize;
    let x1 = (s.x.saturating_add(s.width as i32)).max(0).min(fb_w) as usize;
    let y1 = (s.y.saturating_add(s.height as i32)).max(0).min(fb_h) as usize;
    if x1 <= x0 || y1 <= y0 {
        None
    } else {
        Some((x0, y0, x1, y1))
    }
}

/// H-01: "only fully opaque surfaces commit tiles" -- x86's
/// `DrmSurface::is_fully_opaque` rule: layer opacity 255 and every pixel's
/// alpha channel 255. A surface with any translucent pixel commits no tiles,
/// so it never culls the layers beneath it.
fn surface_is_fully_opaque(s: &Surface) -> bool {
    s.opacity == 255 && s.pixels.iter().all(|&p| (p >> 24) == 0xFF)
}

pub static SURFACE_MANAGER: spin::Mutex<SurfaceManager> = spin::Mutex::new(SurfaceManager::new());

pub fn framebuffer_dimensions() -> (u32, u32) {
    if let Some(fb) = FRAMEBUFFER.try_lock().as_ref().and_then(|g| g.as_ref()) {
        (fb.width, fb.height)
    } else {
        (720, 1440)
    }
}

pub fn focused_task_pid() -> u32 {
    let (compositor_pid, launcher_pid, fallback_pid) = {
        let sched = crate::task::SCHEDULER.lock();
        let mut comp = 0u32;
        let mut lnch = 0u32;
        for t in &sched.tasks {
            if t.name == "compositor" {
                comp = t.id;
            } else if t.name == "launcher" {
                lnch = t.id;
            }
        }
        (comp, lnch, sched.current_pid())
    };
    if let Some(owner) = SURFACE_MANAGER.lock().top_interactive_owner(compositor_pid) {
        owner
    } else if launcher_pid != 0 {
        launcher_pid
    } else {
        fallback_pid
    }
}

pub fn focused_task_idx() -> u32 {
    focused_task_pid()
}

pub fn init_bochs_display(bar0_paddr: usize, bar2_paddr: usize) {
    if bar0_paddr == 0 || bar2_paddr == 0 {
        return;
    }
    crate::mmu::ArmMmu::ensure_mapped(bar0_paddr as u64, 16 * 1024 * 1024);
    crate::mmu::ArmMmu::ensure_mapped(bar2_paddr as u64, 4096);

    unsafe {
        let dispi = (bar2_paddr + 0x500) as *mut u16;
        core::ptr::write_volatile(dispi.add(1), 720); // XRES = 720
        core::ptr::write_volatile(dispi.add(2), 1440); // YRES = 1440
        core::ptr::write_volatile(dispi.add(3), 32); // BPP = 32
        core::ptr::write_volatile(dispi.add(4), 0x41); // ENABLE = VBE_DISPI_ENABLED | VBE_DISPI_LFB_ENABLED
        core::ptr::write_volatile(dispi.add(6), 720); // VIRT_WIDTH = 720
        core::ptr::write_volatile(dispi.add(7), 1440); // VIRT_HEIGHT = 1440
    }

    let mut fb = SimpleFramebuffer::new(
        bar0_paddr,
        bar0_paddr,
        720,
        1440,
        720 * 4,
        SimpleFbFormat::Argb8888,
    );
    fb.clear(16, 21, 32);
    register_framebuffer(fb);
    crate::kprintln!(
        "[OK] Display: Bochs PCI display bound @ 0x{:08X} (720x1440 32bpp ARGB scanout).",
        bar0_paddr
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_and_foreground_update_surface_visibility_and_focus() {
        let mut sm = SurfaceManager::new();
        let _s1 = sm.create_surface(10, 32, 32, 1).unwrap();
        let _s2 = sm.create_surface(20, 32, 32, 2).unwrap();
        assert_eq!(sm.top_visible_owner(), Some(20));

        assert_eq!(sm.set_surfaces_visibility_for_task(20, false), 1);
        assert_eq!(sm.top_visible_owner(), Some(10));

        assert_eq!(sm.raise_surfaces_for_task(20), 1);
        assert_eq!(sm.top_visible_owner(), Some(20));

        assert_eq!(sm.raise_surfaces_for_task(10), 1);
        assert_eq!(sm.top_visible_owner(), Some(10));
    }

    #[test]
    fn geometry_capture_and_interactive_focus_skip_thin_system_bar() {
        let mut sm = SurfaceManager::new();
        let launcher_sid = sm.create_surface(10, 720, 1440, 10).unwrap();
        let comp_sid = sm.create_surface(9, 720, 96, 100).unwrap();

        let err = sm.capture_surface(launcher_sid, 8, 8, &mut [0u32; 64]);
        assert_eq!(err, Err(-30));

        assert_eq!(
            sm.write_surface(launcher_sid, 10, 0, &[0xFF11_2233u32; 720]),
            Ok(720)
        );
        let mut preview = [0u32; 64];
        assert_eq!(
            sm.capture_surface(launcher_sid, 8, 8, &mut preview),
            Ok(64)
        );
        assert_eq!(preview[0], 0xFF11_2233);

        // Compositor 720x96 thin bar at z=100 must not steal interactive focus
        assert_eq!(sm.top_interactive_owner(9), Some(10));

        // Hiding surface via set_geometry updates visibility and focus order
        assert_eq!(sm.set_geometry(comp_sid, 9, false, 0, 0, 100, false), Ok(()));
        let mut snaps = [WindowSnapshot::default(); 4];
        assert_eq!(sm.snapshot_windows(&mut snaps), 2);
        assert!(!snaps[1].visible);
    }

    // ---------------------------------------------------------------------
    // H-01 (background-surface pixel leak): the focus filter, the tile
    // occlusion discipline, and the full-cover clear rule that keep a
    // backgrounded surface from bleeding through a translucent foreground.
    // These mirror the x86 contracts pinned in
    // kernel/src/drivers/display_kms.rs (opaque_app_owns_scanout_*,
    // translucent_app_does_not_bleed_*) and the journey in
    // tests/verify_compositor_occlusion_x86_64.py. The occlusion plan and
    // the decision helpers are pure functions of the surface table, so these
    // tests need no framebuffer.
    // ---------------------------------------------------------------------

    #[test]
    fn flip_repairs_the_frame_latch_from_unlatched_pixels() {
        // The SurfaceWrite syscall path copies pixels straight into
        // Surface.pixels without latching has_frame (only write_surface
        // latches, and the real guest's apps draw through the syscall). A
        // flip must still treat such a surface as drawn: without the repair
        // the scanout froze at the platform clear on real QEMU -- the first
        // run of both occlusion journeys measured 0 px of app frame vs the
        // launcher baseline on both arches.
        let mut sm = SurfaceManager::new();
        let drawn = sm.create_surface(10, 8, 8, 0).unwrap();
        let undrawn = sm.create_surface(20, 8, 8, 10).unwrap();
        let di = sm.surfaces.iter().position(|s| s.id == drawn).unwrap();
        let ui = sm.surfaces.iter().position(|s| s.id == undrawn).unwrap();
        // Written OUTSIDE write_surface, exactly as the syscall handler does.
        sm.surfaces[di].pixels[0] = 0xFF112233;
        assert!(!sm.surfaces[di].has_frame && !sm.surfaces[ui].has_frame);
        let _ = sm.flip();
        assert!(
            sm.surfaces[di].has_frame,
            "flip did not repair the drawn surface's frame latch"
        );
        assert!(
            !sm.surfaces[ui].has_frame,
            "flip latched a surface the owner never drew into"
        );
        // The repaired surface anchors composite focus; the undrawn one never does.
        assert_eq!(sm.focused_composite_owner(), Some((10, 0)));
    }

    #[test]
    fn focus_anchor_is_the_topmost_drawn_non_bar_surface() {
        let mut sm = SurfaceManager::new();
        let launcher = sm.create_surface(10, 64, 64, 0).unwrap();
        let bar = sm.create_surface(9, 720, 96, 100).unwrap();
        let app = sm.create_surface(20, 64, 64, 200).unwrap();

        // Nothing drawn yet: no anchor (and nothing blendable either).
        assert_eq!(sm.focused_composite_owner(), None);

        // The thin system status line never owns composite focus, even when
        // drawn: were it allowed to, the band would cull every application
        // beneath it on the home screen.
        sm.write_surface(bar, 9, 0, &[0xFF101010u32; 64]).unwrap();
        assert_eq!(sm.focused_composite_owner(), None);

        // The drawn launcher is the foreground on the home screen.
        sm.write_surface(launcher, 10, 0, &[0xFF202020u32; 64 * 64]).unwrap();
        assert_eq!(sm.focused_composite_owner(), Some((10, 0)));

        // The drawn app above it takes the foreground.
        sm.write_surface(app, 20, 0, &[0xFF303030u32; 64 * 64]).unwrap();
        assert_eq!(sm.focused_composite_owner(), Some((20, 200)));

        // An input-disabled surface cannot own composite focus.
        sm.set_input(app, 20, false, false).unwrap();
        assert_eq!(sm.focused_composite_owner(), Some((10, 0)));
    }

    #[test]
    fn background_surface_below_the_focus_is_never_blended() {
        let mut sm = SurfaceManager::new();
        let launcher = sm.create_surface(10, 64, 64, 0).unwrap();
        let bar = sm.create_surface(9, 720, 96, 100).unwrap();
        let app = sm.create_surface(20, 64, 64, 200).unwrap();
        sm.write_surface(launcher, 10, 0, &[0xFF112233u32; 64 * 64]).unwrap();
        sm.write_surface(bar, 9, 0, &[0xFF445566u32; 64]).unwrap();
        sm.write_surface(app, 20, 0, &[0xFF778899u32; 64 * 64]).unwrap();

        let focused = sm.focused_composite_owner();
        assert_eq!(focused, Some((20, 200)));

        let of = |id: u32| sm.surfaces.iter().find(|s| s.id == id).unwrap();
        // H-01: the backgrounded launcher and the system bar below the focus
        // are skipped in BOTH the occlusion pass and the blend pass.
        assert!(SurfaceManager::is_focus_background(of(launcher), focused));
        assert!(SurfaceManager::is_focus_background(of(bar), focused));
        // The focused surface itself is never skipped.
        assert!(!SurfaceManager::is_focus_background(of(app), focused));

        // On the home screen (launcher focused at z=0) nothing sits below:
        // the launcher blends, and the bar above the focus still blends.
        let home = Some((10, 0));
        assert!(!SurfaceManager::is_focus_background(of(launcher), home));
        assert!(!SurfaceManager::is_focus_background(of(bar), home));
    }

    #[test]
    fn opaque_foreground_culls_the_background_in_the_occlusion_plan() {
        let mut sm = SurfaceManager::new();
        // One task, two layers (canvas + overlay): the focus filter keeps
        // both, so the tile rule alone must do the culling.
        let canvas = sm.create_surface(10, 128, 128, 0).unwrap();
        let overlay = sm.create_surface(10, 128, 128, 200).unwrap();
        sm.write_surface(canvas, 10, 0, &alloc::vec![0xFF112233u32; 128 * 128])
            .unwrap();
        sm.write_surface(overlay, 10, 0, &alloc::vec![0xFFEEFFCCu32; 128 * 128])
            .unwrap();

        let focused = sm.focused_composite_owner();
        assert_eq!(focused, Some((10, 200)));
        let (occluded, opaque_commit) = sm.occlusion_plan(focused, 128, 128);
        let ci = sm.surfaces.iter().position(|s| s.id == canvas).unwrap();
        let oi = sm.surfaces.iter().position(|s| s.id == overlay).unwrap();
        // The opaque overlay commits its tiles and the layer beneath is
        // fully covered, so it is never blended (x86 parity: "lower surface
        // covered by opaque higher surface must be occluded").
        assert!(opaque_commit[oi]);
        assert!(occluded[ci]);
        assert!(!occluded[oi]);
    }

    #[test]
    fn translucent_foreground_does_not_cull_the_layer_beneath() {
        let mut sm = SurfaceManager::new();
        let canvas = sm.create_surface(10, 128, 128, 0).unwrap();
        let overlay = sm.create_surface(10, 128, 128, 200).unwrap();
        sm.write_surface(canvas, 10, 0, &alloc::vec![0xFF112233u32; 128 * 128])
            .unwrap();
        // Translucent overlay: opaque everywhere except a cutout band.
        let mut overlay_px = alloc::vec![0xFFEEFFCCu32; 128 * 128];
        for p in overlay_px.iter_mut().take(128 * 64) {
            *p = 0x00000000;
        }
        sm.write_surface(overlay, 10, 0, &overlay_px).unwrap();

        let focused = sm.focused_composite_owner();
        let (occluded, opaque_commit) = sm.occlusion_plan(focused, 128, 128);
        let ci = sm.surfaces.iter().position(|s| s.id == canvas).unwrap();
        let oi = sm.surfaces.iter().position(|s| s.id == overlay).unwrap();
        // x86 parity: "Semi-transparent surface must NOT cull lower
        // surface!" The translucent overlay commits no tiles, so the layer
        // beneath is not tile-occluded. (When the layer beneath belongs to
        // a DIFFERENT owner below the focus it is skipped by the focus rule
        // instead -- that is the H-01 leak path; same-owner layers keep
        // compositing, which is the overlay-over-its-own-canvas case.)
        assert!(!opaque_commit[oi]);
        assert!(!occluded[ci]);
        assert!(!occluded[oi]);
    }

    #[test]
    fn focus_filtered_surfaces_do_not_commit_tiles_in_the_occlusion_pass() {
        let mut sm = SurfaceManager::new();
        let launcher = sm.create_surface(10, 64, 64, 0).unwrap();
        let bar = sm.create_surface(9, 128, 128, 100).unwrap();
        let app = sm.create_surface(20, 64, 64, 200).unwrap();
        sm.write_surface(launcher, 10, 0, &[0xFF112233u32; 64 * 64]).unwrap();
        sm.write_surface(bar, 9, 0, &alloc::vec![0xFF445566u32; 128 * 128])
            .unwrap();
        // Translucent app: the anchor, but it commits no tiles.
        let mut app_px = [0xFF778899u32; 64 * 64];
        app_px[0] = 0x00000000;
        sm.write_surface(app, 20, 0, &app_px).unwrap();

        let focused = sm.focused_composite_owner();
        assert_eq!(focused, Some((20, 200)));
        let (occluded, _opaque_commit) = sm.occlusion_plan(focused, 128, 128);
        let li = sm.surfaces.iter().position(|s| s.id == launcher).unwrap();
        let bi = sm.surfaces.iter().position(|s| s.id == bar).unwrap();
        // The opaque bar's rect fully covers the launcher's rect. Were the
        // focus filter missing from the occlusion pass, the bar would commit
        // its tiles and the launcher would be culled by them. With the
        // filter, the bar is focus-skipped (different owner, z below the
        // app's), commits nothing, and the launcher is not tile-occluded --
        // it is skipped in the blend pass by the same focus rule instead.
        assert!(!occluded[li]);
        assert!(!occluded[bi]);
    }

    #[test]
    fn only_fully_opaque_surfaces_are_fully_opaque() {
        let mut sm = SurfaceManager::new();
        let s = sm.create_surface(10, 4, 4, 1).unwrap();
        sm.write_surface(s, 10, 0, &[0xFF112233u32; 16]).unwrap();
        let si = sm.surfaces.iter().position(|x| x.id == s).unwrap();
        assert!(surface_is_fully_opaque(&sm.surfaces[si]));
        // Any translucent pixel disqualifies the surface from committing
        // tiles (and from suppressing the full-cover clear).
        sm.surfaces[si].pixels[5] = 0x80112233;
        assert!(!surface_is_fully_opaque(&sm.surfaces[si]));
        // Layer opacity below 255 disqualifies it even with opaque pixels.
        sm.surfaces[si].pixels[5] = 0xFF112233;
        sm.surfaces[si].opacity = 128;
        assert!(!surface_is_fully_opaque(&sm.surfaces[si]));
    }

    #[test]
    fn tile_occlusion_map_boundary_semantics() {
        // A 128x128 scanout is a 2x2 tile grid.
        let mut map = TileOcclusionMap::new(128, 128);
        assert!(!map.is_region_occluded(64, 64, 128, 128));
        map.commit_opaque_rect(64, 64, 128, 128);
        // The strictly contained tile is occluded ...
        assert!(map.is_region_occluded(64, 64, 128, 128));
        // ... its neighbours are not.
        assert!(!map.is_region_occluded(0, 0, 64, 64));
        // A region extending beyond the grid cannot be occluded by tiles
        // inside the grid.
        assert!(!map.is_region_occluded(64, 64, 192, 128));
        // A full-screen commit occludes everything, edge tiles included.
        let mut full = TileOcclusionMap::new(128, 128);
        full.commit_opaque_rect(0, 0, 128, 128);
        assert!(full.is_region_occluded(0, 0, 128, 128));
        assert!(full.is_region_occluded(64, 64, 128, 128));
    }
}
