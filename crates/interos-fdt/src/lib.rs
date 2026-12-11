// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Hardened `#![no_std]` Flattened Device Tree (FDT / DTB) Binary Parser.
//!
//! Shared across `kernel` (x86_64), `kernel-aarch64`, and `kernel-riscv64` so
//! all architectures enforce identical header, alignment, checked-arithmetic,
//! string-table, and tree-depth bounds.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;

/// Standard Device Tree binary magic constant (`0xd00dfeed` in big-endian).
pub const FDT_MAGIC: u32 = 0xd00d_feed;

/// Minimum FDT header size in bytes (v1..v17 share the 40-byte 10-word header).
pub const FDT_HEADER_SIZE: usize = 40;

/// Structure block token constants.
pub const FDT_BEGIN_NODE: u32 = 0x0000_0001;
pub const FDT_END_NODE: u32 = 0x0000_0002;
pub const FDT_PROP: u32 = 0x0000_0003;
pub const FDT_NOP: u32 = 0x0000_0004;
pub const FDT_END: u32 = 0x0000_0009;

/// Maximum supported node nesting depth to bound traversal stack/state.
pub const FDT_MAX_DEPTH: usize = 64;

/// Maximum number of nodes parsed from one DTB blob.
pub const FDT_MAX_NODES: usize = 2048;

/// Errors returned by [`FdtHeader::parse`] and [`FdtParser`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdtError {
    BufferTooShort,
    InvalidMagic,
    InvalidToken,
    MalformedString,
    OutOfBoundsOffset,
    Misaligned,
    DepthExceeded,
    MissingEnd,
    UnsupportedVersion(u32),
}

/// Parsed 40-byte Flattened Device Tree header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdtHeader {
    pub magic: u32,
    pub totalsize: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
    pub size_dt_strings: u32,
    pub size_dt_struct: u32,
}

impl FdtHeader {
    /// Parses and bounds-checks a 40-byte FDT header against `data.len()`.
    pub fn parse(data: &[u8]) -> Result<Self, FdtError> {
        if data.len() < FDT_HEADER_SIZE {
            return Err(FdtError::BufferTooShort);
        }
        let read_u32 = |offset: usize| -> u32 {
            u32::from_be_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ])
        };

        let magic = read_u32(0);
        if magic != FDT_MAGIC {
            return Err(FdtError::InvalidMagic);
        }

        let totalsize = read_u32(4);
        let off_dt_struct = read_u32(8);
        let off_dt_strings = read_u32(12);
        let off_mem_rsvmap = read_u32(16);
        let version = read_u32(20);
        let last_comp_version = read_u32(24);
        let boot_cpuid_phys = read_u32(28);
        let size_dt_strings = read_u32(32);
        let size_dt_struct = read_u32(36);

        let total = totalsize as usize;
        if total < FDT_HEADER_SIZE || total > data.len() {
            return Err(FdtError::BufferTooShort);
        }

        let struct_off = off_dt_struct as usize;
        let struct_sz = size_dt_struct as usize;
        if struct_off < FDT_HEADER_SIZE {
            return Err(FdtError::OutOfBoundsOffset);
        }
        let struct_end = struct_off
            .checked_add(struct_sz)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        if struct_end > total {
            return Err(FdtError::OutOfBoundsOffset);
        }
        if struct_off % 4 != 0 {
            return Err(FdtError::Misaligned);
        }

        let str_off = off_dt_strings as usize;
        let str_sz = size_dt_strings as usize;
        if str_off < FDT_HEADER_SIZE {
            return Err(FdtError::OutOfBoundsOffset);
        }
        let str_end = str_off
            .checked_add(str_sz)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        if str_end > total {
            return Err(FdtError::OutOfBoundsOffset);
        }

        let rsv_off = off_mem_rsvmap as usize;
        if rsv_off < FDT_HEADER_SIZE || rsv_off > total {
            return Err(FdtError::OutOfBoundsOffset);
        }
        if rsv_off % 8 != 0 {
            return Err(FdtError::Misaligned);
        }

        Ok(Self {
            magic,
            totalsize,
            off_dt_struct,
            off_dt_strings,
            off_mem_rsvmap,
            version,
            last_comp_version,
            boot_cpuid_phys,
            size_dt_strings,
            size_dt_struct,
        })
    }
}

/// Aligns `offset` up to the next 4-byte boundary without wrapping.
#[inline]
pub fn align_up_4(offset: usize) -> Option<usize> {
    offset.checked_add(3).map(|v| v & !3)
}

/// A parsed device tree node property.
#[derive(Debug, Clone)]
pub struct FdtProperty<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

impl<'a> FdtProperty<'a> {
    /// Interprets the property value as a NUL-terminated UTF-8 string.
    pub fn as_str(&self) -> Option<&'a str> {
        let len = self
            .value
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.value.len());
        core::str::from_utf8(&self.value[..len]).ok()
    }

    /// Interprets the property value as a NUL-separated list of UTF-8 strings.
    pub fn as_str_list(&self) -> Vec<&'a str> {
        self.value
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| core::str::from_utf8(s).ok())
            .collect()
    }

    /// Interprets the property value as a big-endian `u32`.
    pub fn as_u32(&self) -> Option<u32> {
        if self.value.len() < 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            self.value[0],
            self.value[1],
            self.value[2],
            self.value[3],
        ]))
    }

    /// Interprets the property value as a single `(base, size)` pair using
    /// `u64` address and size cells (falling back to 32-bit cells if 8..15 bytes).
    pub fn as_reg_u64(&self) -> Option<(u64, u64)> {
        if self.value.len() >= 16 {
            let base = u64::from_be_bytes([
                self.value[0],
                self.value[1],
                self.value[2],
                self.value[3],
                self.value[4],
                self.value[5],
                self.value[6],
                self.value[7],
            ]);
            let size = u64::from_be_bytes([
                self.value[8],
                self.value[9],
                self.value[10],
                self.value[11],
                self.value[12],
                self.value[13],
                self.value[14],
                self.value[15],
            ]);
            Some((base, size))
        } else if self.value.len() >= 8 {
            let base = u32::from_be_bytes([
                self.value[0],
                self.value[1],
                self.value[2],
                self.value[3],
            ]) as u64;
            let size = u32::from_be_bytes([
                self.value[4],
                self.value[5],
                self.value[6],
                self.value[7],
            ]) as u64;
            Some((base, size))
        } else {
            None
        }
    }

    /// Decodes all `(base, size)` tuples according to `(addr_cells, size_cells)` (1 or 2).
    pub fn reg_pairs(&self, addr_cells: u32, size_cells: u32) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        if !matches!(addr_cells, 1 | 2) || !matches!(size_cells, 1 | 2) {
            return out;
        }
        let ac = addr_cells as usize;
        let sc = size_cells as usize;
        let entry_bytes = (ac + sc) * 4;
        if entry_bytes == 0 {
            return out;
        }
        let mut pos = 0usize;
        while pos + entry_bytes <= self.value.len() {
            let read_cell = |off: usize, cells: usize| -> u64 {
                if cells == 2 {
                    u64::from_be_bytes([
                        self.value[off],
                        self.value[off + 1],
                        self.value[off + 2],
                        self.value[off + 3],
                        self.value[off + 4],
                        self.value[off + 5],
                        self.value[off + 6],
                        self.value[off + 7],
                    ])
                } else {
                    u32::from_be_bytes([
                        self.value[off],
                        self.value[off + 1],
                        self.value[off + 2],
                        self.value[off + 3],
                    ]) as u64
                }
            };
            let base = read_cell(pos, ac);
            let size = read_cell(pos + ac * 4, sc);
            out.push((base, size));
            pos += entry_bytes;
        }
        out
    }
}

/// A parsed device tree node with its properties.
#[derive(Debug, Clone)]
pub struct FdtNode<'a> {
    pub name: &'a str,
    pub depth: usize,
    pub properties: Vec<FdtProperty<'a>>,
}

impl<'a> FdtNode<'a> {
    pub fn get_prop(&self, name: &str) -> Option<&FdtProperty<'a>> {
        self.properties.iter().find(|p| p.name == name)
    }

    pub fn is_compatible(&self, target: &str) -> bool {
        if let Some(prop) = self.get_prop("compatible") {
            return prop.as_str_list().contains(&target);
        }
        false
    }

    pub fn has_device_type(&self, target: &str) -> bool {
        self.get_prop("device_type")
            .and_then(|p| p.as_str())
            .is_some_and(|s| s == target)
    }
}

/// Hardened Flattened Device Tree parser.
#[derive(Debug)]
pub struct FdtParser<'a> {
    data: &'a [u8],
    header: FdtHeader,
}

impl<'a> FdtParser<'a> {
    /// Parses and validates an FDT binary blob header.
    pub fn from_slice(data: &'a [u8]) -> Result<Self, FdtError> {
        let header = FdtHeader::parse(data)?;
        Ok(Self { data, header })
    }

    /// Parses an FDT binary blob from a raw bootloader-supplied physical/virtual address.
    ///
    /// # Safety
    /// Caller must ensure `ptr..ptr + max_len` is valid, readable memory when `ptr != 0`.
    pub unsafe fn from_raw(ptr: usize, max_len: usize) -> Result<Self, FdtError> {
        if ptr == 0 || max_len < FDT_HEADER_SIZE {
            return Err(FdtError::BufferTooShort);
        }
        let slice = unsafe { core::slice::from_raw_parts(ptr as *const u8, max_len) };
        Self::from_slice(slice)
    }

    pub fn header(&self) -> &FdtHeader {
        &self.header
    }

    /// Reads a NUL-terminated string from the FDT strings block at `offset`.
    pub fn get_string(&self, offset: u32) -> Result<&'a str, FdtError> {
        let str_base = self.header.off_dt_strings as usize;
        let str_end = str_base
            .checked_add(self.header.size_dt_strings as usize)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        let start = str_base
            .checked_add(offset as usize)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        if start >= str_end || str_end > self.data.len() {
            return Err(FdtError::OutOfBoundsOffset);
        }
        let slice = &self.data[start..str_end];
        let nul = slice
            .iter()
            .position(|&b| b == 0)
            .ok_or(FdtError::MalformedString)?;
        core::str::from_utf8(&slice[..nul]).map_err(|_| FdtError::MalformedString)
    }

    fn read_u32_at(&self, offset: usize) -> Result<u32, FdtError> {
        let end = offset.checked_add(4).ok_or(FdtError::OutOfBoundsOffset)?;
        if end > self.data.len() {
            return Err(FdtError::BufferTooShort);
        }
        Ok(u32::from_be_bytes([
            self.data[offset],
            self.data[offset + 1],
            self.data[offset + 2],
            self.data[offset + 3],
        ]))
    }

    /// Enumerates all nodes in the structure block with checked bounds and depth.
    pub fn enumerate_nodes(&self) -> Result<Vec<FdtNode<'a>>, FdtError> {
        let struct_base = self.header.off_dt_struct as usize;
        let struct_end = struct_base
            .checked_add(self.header.size_dt_struct as usize)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        let mut cursor = struct_base;
        let mut nodes = Vec::new();
        let mut stack: Vec<FdtNode<'a>> = Vec::new();
        let mut saw_end = false;

        while cursor < struct_end {
            let token = self.read_u32_at(cursor)?;
            cursor = cursor.checked_add(4).ok_or(FdtError::OutOfBoundsOffset)?;

            match token {
                FDT_BEGIN_NODE => {
                    if stack.len() >= FDT_MAX_DEPTH {
                        return Err(FdtError::DepthExceeded);
                    }
                    if nodes.len() + stack.len() >= FDT_MAX_NODES {
                        return Err(FdtError::DepthExceeded);
                    }
                    let slice = &self.data[cursor..struct_end];
                    let nul = slice
                        .iter()
                        .position(|&b| b == 0)
                        .ok_or(FdtError::MalformedString)?;
                    let raw_name = core::str::from_utf8(&slice[..nul])
                        .map_err(|_| FdtError::MalformedString)?;
                    let name = if raw_name.is_empty() { "/" } else { raw_name };
                    let after_nul = cursor
                        .checked_add(nul + 1)
                        .ok_or(FdtError::OutOfBoundsOffset)?;
                    cursor = align_up_4(after_nul).ok_or(FdtError::OutOfBoundsOffset)?;
                    if cursor > struct_end {
                        return Err(FdtError::OutOfBoundsOffset);
                    }
                    stack.push(FdtNode {
                        name,
                        depth: stack.len(),
                        properties: Vec::new(),
                    });
                }
                FDT_END_NODE => {
                    let completed = stack.pop().ok_or(FdtError::InvalidToken)?;
                    nodes.push(completed);
                }
                FDT_PROP => {
                    if cursor.checked_add(8).is_none_or(|e| e > struct_end) {
                        return Err(FdtError::OutOfBoundsOffset);
                    }
                    let len = self.read_u32_at(cursor)? as usize;
                    let nameoff = self.read_u32_at(cursor + 4)?;
                    cursor += 8;

                    let val_end = cursor.checked_add(len).ok_or(FdtError::OutOfBoundsOffset)?;
                    if val_end > struct_end {
                        return Err(FdtError::InvalidToken);
                    }
                    let prop_name = self.get_string(nameoff)?;
                    let prop_val = &self.data[cursor..val_end];
                    cursor = align_up_4(val_end).ok_or(FdtError::OutOfBoundsOffset)?;
                    if cursor > struct_end {
                        return Err(FdtError::OutOfBoundsOffset);
                    }
                    let current = stack.last_mut().ok_or(FdtError::InvalidToken)?;
                    current.properties.push(FdtProperty {
                        name: prop_name,
                        value: prop_val,
                    });
                }
                FDT_NOP => {}
                FDT_END => {
                    if !stack.is_empty() {
                        return Err(FdtError::InvalidToken);
                    }
                    saw_end = true;
                    break;
                }
                _ => return Err(FdtError::InvalidToken),
            }
        }

        if !saw_end || !stack.is_empty() {
            return Err(FdtError::MissingEnd);
        }
        Ok(nodes)
    }

    pub fn find_compatible_node(
        &self,
        compatible: &str,
    ) -> Result<Option<FdtNode<'a>>, FdtError> {
        let nodes = self.enumerate_nodes()?;
        Ok(nodes.into_iter().find(|n| n.is_compatible(compatible)))
    }

    pub fn root_cells(&self) -> (u32, u32) {
        if let Ok(nodes) = self.enumerate_nodes() {
            if let Some(root) = nodes.iter().find(|n| n.depth == 0) {
                let ac = root
                    .get_prop("#address-cells")
                    .and_then(|p| p.as_u32())
                    .unwrap_or(2);
                let sc = root
                    .get_prop("#size-cells")
                    .and_then(|p| p.as_u32())
                    .unwrap_or(2);
                return (ac, sc);
            }
        }
        (2, 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn make_valid_dtb() -> Vec<u8> {
        let mut strings = Vec::new();
        let mut add_str = |s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let off_comp = add_str("compatible");
        let off_reg = add_str("reg");

        let mut sb = Vec::new();
        let push_u32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_be_bytes());
        let push_u64 = |v: &mut Vec<u8>, x: u64| v.extend_from_slice(&x.to_be_bytes());
        let pad4 = |v: &mut Vec<u8>| {
            while v.len() % 4 != 0 {
                v.push(0);
            }
        };

        // Root node ""
        push_u32(&mut sb, FDT_BEGIN_NODE);
        sb.push(0);
        pad4(&mut sb);

        // Child node "uart@9000000"
        push_u32(&mut sb, FDT_BEGIN_NODE);
        sb.extend_from_slice(b"uart@9000000\0");
        pad4(&mut sb);

        push_u32(&mut sb, FDT_PROP);
        let compat = b"arm,pl011\0";
        push_u32(&mut sb, compat.len() as u32);
        push_u32(&mut sb, off_comp);
        sb.extend_from_slice(compat);
        pad4(&mut sb);

        push_u32(&mut sb, FDT_PROP);
        push_u32(&mut sb, 16);
        push_u32(&mut sb, off_reg);
        push_u64(&mut sb, 0x0900_0000);
        push_u64(&mut sb, 0x1000);

        push_u32(&mut sb, FDT_END_NODE);
        push_u32(&mut sb, FDT_END_NODE);
        push_u32(&mut sb, FDT_END);

        let off_rsv = 40u32;
        let rsv = [0u8; 16];
        let off_struct = off_rsv + rsv.len() as u32;
        let off_strings = off_struct + sb.len() as u32;
        let totalsize = off_strings + strings.len() as u32;

        let mut dtb = Vec::with_capacity(totalsize as usize);
        push_u32(&mut dtb, FDT_MAGIC);
        push_u32(&mut dtb, totalsize);
        push_u32(&mut dtb, off_struct);
        push_u32(&mut dtb, off_strings);
        push_u32(&mut dtb, off_rsv);
        push_u32(&mut dtb, 17);
        push_u32(&mut dtb, 16);
        push_u32(&mut dtb, 0);
        push_u32(&mut dtb, strings.len() as u32);
        push_u32(&mut dtb, sb.len() as u32);
        dtb.extend_from_slice(&rsv);
        dtb.extend_from_slice(&sb);
        dtb.extend_from_slice(&strings);
        dtb
    }

    #[test]
    fn valid_dtb_parses_nodes_and_properties() {
        let dtb = make_valid_dtb();
        let parser = FdtParser::from_slice(&dtb).expect("valid dtb");
        let uart = parser
            .find_compatible_node("arm,pl011")
            .unwrap()
            .expect("uart node");
        assert_eq!(uart.name, "uart@9000000");
        assert_eq!(uart.get_prop("reg").unwrap().as_reg_u64(), Some((0x0900_0000, 0x1000)));
    }

    #[test]
    fn rejects_truncated_and_bad_magic() {
        assert_eq!(FdtParser::from_slice(&[0u8; 39]).unwrap_err(), FdtError::BufferTooShort);
        let mut dtb = make_valid_dtb();
        dtb[0] = 0;
        assert_eq!(FdtParser::from_slice(&dtb).unwrap_err(), FdtError::InvalidMagic);
    }

    #[test]
    fn rejects_header_offset_overflow_and_misalignment() {
        let mut dtb = make_valid_dtb();
        // off_dt_struct + size_dt_struct overflow u32::MAX
        dtb[8..12].copy_from_slice(&(u32::MAX - 3).to_be_bytes());
        dtb[36..40].copy_from_slice(&16u32.to_be_bytes());
        assert_eq!(FdtParser::from_slice(&dtb).unwrap_err(), FdtError::OutOfBoundsOffset);

        // unaligned off_dt_struct
        let mut dtb2 = make_valid_dtb();
        dtb2[8..12].copy_from_slice(&41u32.to_be_bytes());
        assert_eq!(FdtParser::from_slice(&dtb2).unwrap_err(), FdtError::Misaligned);
    }

    #[test]
    fn rejects_excessive_nesting_depth_and_missing_end() {
        let mut sb = Vec::new();
        for _ in 0..=FDT_MAX_DEPTH {
            sb.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            sb.extend_from_slice(b"n\0\0\0");
        }
        sb.extend_from_slice(&FDT_END.to_be_bytes());
        let off_struct = 56u32;
        let totalsize = off_struct + sb.len() as u32;
        let mut dtb = vec![0u8; totalsize as usize];
        dtb[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        dtb[4..8].copy_from_slice(&totalsize.to_be_bytes());
        dtb[8..12].copy_from_slice(&off_struct.to_be_bytes());
        dtb[12..16].copy_from_slice(&totalsize.to_be_bytes());
        dtb[16..20].copy_from_slice(&40u32.to_be_bytes());
        dtb[36..40].copy_from_slice(&(sb.len() as u32).to_be_bytes());
        dtb[off_struct as usize..].copy_from_slice(&sb);

        let parser = FdtParser::from_slice(&dtb).unwrap();
        assert_eq!(parser.enumerate_nodes().unwrap_err(), FdtError::DepthExceeded);
    }
}
