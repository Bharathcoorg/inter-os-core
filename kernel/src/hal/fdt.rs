// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Flattened Device Tree (FDT / DTB v0.4) Binary Parser
//!
//! Provides zero-allocation, bare-metal hardware discovery for mobile ARM64 SoCs
//! (Snapdragon, Dimensity, Tensor, Apple Silicon, and QEMU-virt AArch64).
//! Parses Devicetree blobs passed by mobile bootloaders into peripheral descriptors.

use alloc::string::String;
use alloc::vec::Vec;

/// Standard Device Tree binary magic constant (`0xd00dfeed` in big-endian).
pub const FDT_MAGIC: u32 = 0xd00dfeed;

/// Structure block token constants.
pub const FDT_BEGIN_NODE: u32 = 0x00000001;
pub const FDT_END_NODE: u32 = 0x00000002;
pub const FDT_PROP: u32 = 0x00000003;
pub const FDT_NOP: u32 = 0x00000004;
pub const FDT_END: u32 = 0x00000009;

/// Parsed header of a Flattened Device Tree binary.
#[derive(Debug, Clone, Copy)]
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

/// A parsed device tree node property.
#[derive(Debug, Clone)]
pub struct FdtProperty<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

impl<'a> FdtProperty<'a> {
    /// Interprets property value as a null-terminated UTF-8 string.
    pub fn as_str(&self) -> Option<&'a str> {
        let trimmed = if self.value.ends_with(b"\0") {
            &self.value[..self.value.len() - 1]
        } else {
            self.value
        };
        core::str::from_utf8(trimmed).ok()
    }

    /// Interprets property value as a list of null-terminated UTF-8 strings (e.g. `compatible`).
    pub fn as_str_list(&self) -> Vec<&'a str> {
        self.value
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| core::str::from_utf8(s).ok())
            .collect()
    }

    /// Interprets property value as a big-endian 32-bit unsigned integer.
    pub fn as_u32(&self) -> Option<u32> {
        if self.value.len() >= 4 {
            Some(u32::from_be_bytes([self.value[0], self.value[1], self.value[2], self.value[3]]))
        } else {
            None
        }
    }

    /// Interprets property value as a pair of big-endian 64-bit integers (`reg = <base size>`).
    pub fn as_reg_u64(&self) -> Option<(u64, u64)> {
        if self.value.len() >= 16 {
            let base = u64::from_be_bytes([
                self.value[0], self.value[1], self.value[2], self.value[3],
                self.value[4], self.value[5], self.value[6], self.value[7],
            ]);
            let size = u64::from_be_bytes([
                self.value[8], self.value[9], self.value[10], self.value[11],
                self.value[12], self.value[13], self.value[14], self.value[15],
            ]);
            Some((base, size))
        } else if self.value.len() >= 8 {
            let base = u32::from_be_bytes([self.value[0], self.value[1], self.value[2], self.value[3]]) as u64;
            let size = u32::from_be_bytes([self.value[4], self.value[5], self.value[6], self.value[7]]) as u64;
            Some((base, size))
        } else {
            None
        }
    }
}

/// A parsed device tree peripheral node.
#[derive(Debug, Clone)]
pub struct FdtNode<'a> {
    pub name: &'a str,
    pub properties: Vec<FdtProperty<'a>>,
}

impl<'a> FdtNode<'a> {
    /// Retrieves a property by its exact name.
    pub fn get_prop(&self, name: &str) -> Option<&FdtProperty<'a>> {
        self.properties.iter().find(|p| p.name == name)
    }

    /// Checks if this node's `compatible` property contains the specified target string.
    pub fn is_compatible(&self, target: &str) -> bool {
        if let Some(prop) = self.get_prop("compatible") {
            return prop.as_str_list().iter().any(|&s| s == target);
        }
        false
    }
}

/// Flattened peripheral device descriptor extracted from an FDT node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub name: String,
    pub compatible: Vec<String>,
    pub mmio_base: Option<u64>,
    pub mmio_size: Option<u64>,
    pub irq: Option<u32>,
}

/// Error conditions encountered during FDT parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdtError {
    BufferTooShort,
    InvalidMagic,
    UnsupportedVersion,
    MalformedStructure,
    OutOfBoundsOffset,
}

/// Aligns `offset` up to the next 4-byte boundary without wrapping.
#[inline]
fn align_up_4(offset: usize) -> Option<usize> {
    offset.checked_add(3).map(|v| v & !3)
}

/// Zero-allocation, high-performance Flattened Device Tree viewer.
#[derive(Debug)]
pub struct FdtParser<'a> {
    data: &'a [u8],
    header: FdtHeader,
}

impl<'a> FdtParser<'a> {
    /// Parses and validates an FDT binary blob header.
    pub fn from_slice(data: &'a [u8]) -> Result<Self, FdtError> {
        const HEADER_SIZE: usize = 40;
        if data.len() < HEADER_SIZE {
            return Err(FdtError::BufferTooShort);
        }

        let read_u32 = |offset: usize| -> u32 {
            u32::from_be_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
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

        let totalsize_usize = totalsize as usize;
        if totalsize_usize < HEADER_SIZE || totalsize_usize > data.len() {
            return Err(FdtError::BufferTooShort);
        }

        if version < 16 || last_comp_version > version {
            return Err(FdtError::UnsupportedVersion);
        }

        // Validate structure block alignment and bounds against totalsize.
        if (off_dt_struct % 4) != 0 {
            return Err(FdtError::MalformedStructure);
        }
        let struct_start = off_dt_struct as usize;
        let struct_end = struct_start
            .checked_add(size_dt_struct as usize)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        if struct_start < HEADER_SIZE || struct_end > totalsize_usize {
            return Err(FdtError::OutOfBoundsOffset);
        }

        // Validate strings block bounds against totalsize.
        let strings_start = off_dt_strings as usize;
        let strings_end = strings_start
            .checked_add(size_dt_strings as usize)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        if strings_start < HEADER_SIZE || strings_end > totalsize_usize {
            return Err(FdtError::OutOfBoundsOffset);
        }

        // Validate memory reservation map alignment and bounds against totalsize.
        if (off_mem_rsvmap % 8) != 0 {
            return Err(FdtError::MalformedStructure);
        }
        let rsvmap_start = off_mem_rsvmap as usize;
        if rsvmap_start < HEADER_SIZE || rsvmap_start > totalsize_usize {
            return Err(FdtError::OutOfBoundsOffset);
        }

        let header = FdtHeader {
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
        };

        Ok(Self {
            data: &data[..totalsize_usize],
            header,
        })
    }

    /// Returns the parsed FDT header.
    pub fn header(&self) -> &FdtHeader {
        &self.header
    }

    /// Resolves a null-terminated property name string from the strings block.
    fn resolve_string(&self, nameoff: u32) -> Result<&'a str, FdtError> {
        // WHY checked_add + strings_end bound: `nameoff` is an untrusted u32 from
        // an FDT_PROP record. Both the addition and the NUL scan must stay within
        // the validated strings block (`off_dt_strings .. off_dt_strings + size_dt_strings`).
        let strings_start = self.header.off_dt_strings as usize;
        let strings_end = strings_start
            .checked_add(self.header.size_dt_strings as usize)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        let base = strings_start
            .checked_add(nameoff as usize)
            .ok_or(FdtError::OutOfBoundsOffset)?;
        if base >= strings_end || strings_end > self.data.len() {
            return Err(FdtError::OutOfBoundsOffset);
        }

        let rel_end = self.data[base..strings_end]
            .iter()
            .position(|&b| b == 0)
            .ok_or(FdtError::MalformedStructure)?;

        core::str::from_utf8(&self.data[base..base + rel_end]).map_err(|_| FdtError::MalformedStructure)
    }

    /// Scans the entire FDT structure block and enumerates all declared hardware peripheral nodes.
    pub fn enumerate_nodes(&self) -> Result<Vec<FdtNode<'a>>, FdtError> {
        let mut nodes = Vec::new();
        let mut offset = self.header.off_dt_struct as usize;
        let struct_end = offset
            .checked_add(self.header.size_dt_struct as usize)
            .ok_or(FdtError::OutOfBoundsOffset)?;

        if struct_end > self.data.len() {
            return Err(FdtError::OutOfBoundsOffset);
        }

        let read_u32_at = |pos: usize| -> Result<u32, FdtError> {
            let end = pos.checked_add(4).ok_or(FdtError::OutOfBoundsOffset)?;
            if end > struct_end {
                return Err(FdtError::MalformedStructure);
            }
            Ok(u32::from_be_bytes([
                self.data[pos],
                self.data[pos + 1],
                self.data[pos + 2],
                self.data[pos + 3],
            ]))
        };

        let mut node_stack: Vec<(&'a str, Vec<FdtProperty<'a>>)> = Vec::new();
        let mut saw_end = false;

        while offset < struct_end {
            let token = read_u32_at(offset)?;
            offset = offset.checked_add(4).ok_or(FdtError::OutOfBoundsOffset)?;

            match token {
                FDT_BEGIN_NODE => {
                    // Read null-terminated node name within struct_end.
                    let rel_nul = self.data[offset..struct_end]
                        .iter()
                        .position(|&b| b == 0)
                        .ok_or(FdtError::MalformedStructure)?;
                    let name_raw = &self.data[offset..offset + rel_nul];
                    let node_name =
                        core::str::from_utf8(name_raw).map_err(|_| FdtError::MalformedStructure)?;
                    offset = offset
                        .checked_add(rel_nul)
                        .and_then(|o| o.checked_add(1))
                        .ok_or(FdtError::OutOfBoundsOffset)?;
                    offset = align_up_4(offset).ok_or(FdtError::OutOfBoundsOffset)?;
                    if offset > struct_end {
                        return Err(FdtError::MalformedStructure);
                    }

                    let clean_name = if node_name.is_empty() { "/" } else { node_name };
                    node_stack.push((clean_name, Vec::new()));
                }

                FDT_PROP => {
                    let val_len = read_u32_at(offset)? as usize;
                    offset = offset.checked_add(4).ok_or(FdtError::OutOfBoundsOffset)?;
                    let nameoff = read_u32_at(offset)?;
                    offset = offset.checked_add(4).ok_or(FdtError::OutOfBoundsOffset)?;

                    // WHY checked_add before slicing: `val_len` is an untrusted u32
                    // from the blob; it must not overflow or extend past `struct_end`.
                    let val_end = offset
                        .checked_add(val_len)
                        .ok_or(FdtError::OutOfBoundsOffset)?;
                    if val_end > struct_end {
                        return Err(FdtError::MalformedStructure);
                    }

                    let val_bytes = &self.data[offset..val_end];
                    offset = align_up_4(val_end).ok_or(FdtError::OutOfBoundsOffset)?;
                    if offset > struct_end {
                        return Err(FdtError::MalformedStructure);
                    }

                    let prop_name = self.resolve_string(nameoff)?;
                    let top = node_stack.last_mut().ok_or(FdtError::MalformedStructure)?;
                    top.1.push(FdtProperty {
                        name: prop_name,
                        value: val_bytes,
                    });
                }

                FDT_END_NODE => {
                    let (name, properties) =
                        node_stack.pop().ok_or(FdtError::MalformedStructure)?;
                    nodes.push(FdtNode { name, properties });
                }

                FDT_NOP => {
                    // No-op token; advance to next
                }

                FDT_END => {
                    if !node_stack.is_empty() {
                        return Err(FdtError::MalformedStructure);
                    }
                    saw_end = true;
                    break;
                }

                _ => return Err(FdtError::MalformedStructure),
            }
        }

        if !saw_end {
            return Err(FdtError::MalformedStructure);
        }

        Ok(nodes)
    }

    /// Walks the device tree and extracts hardware peripheral descriptors.
    pub fn discover_devices(&self) -> Result<Vec<DiscoveredDevice>, FdtError> {
        let nodes = self.enumerate_nodes()?;
        let mut devices = Vec::new();
        for node in nodes {
            let compatible: Vec<String> = node
                .get_prop("compatible")
                .map(|p| p.as_str_list().into_iter().map(String::from).collect())
                .unwrap_or_default();
            let (mmio_base, mmio_size) = node
                .get_prop("reg")
                .and_then(|p| p.as_reg_u64())
                .map(|(b, s)| (Some(b), Some(s)))
                .unwrap_or((None, None));
            let irq = node.get_prop("interrupts").and_then(|p| p.as_u32());

            if !compatible.is_empty() || mmio_base.is_some() {
                devices.push(DiscoveredDevice {
                    name: String::from(node.name),
                    compatible,
                    mmio_base,
                    mmio_size,
                    irq,
                });
            }
        }
        Ok(devices)
    }

    /// Finds the first device node matching the specified `compatible` string.
    pub fn find_compatible_node(&self, compatible: &str) -> Result<Option<FdtNode<'a>>, FdtError> {
        let nodes = self.enumerate_nodes()?;
        for node in nodes {
            if node.is_compatible(compatible) {
                return Ok(Some(node));
            }
        }
        Ok(None)
    }
}

/// Helper to build a valid binary FDT blob in memory for testing and synthesis.
pub fn build_synthetic_dtb() -> Vec<u8> {
    let mut dtb = Vec::new();

    // Strings table
    let mut strings = Vec::new();
    let add_str = |strs: &mut Vec<u8>, s: &str| -> u32 {
        let off = strs.len() as u32;
        strs.extend_from_slice(s.as_bytes());
        strs.push(0);
        off
    };

    let name_model = add_str(&mut strings, "model");
    let name_compat = add_str(&mut strings, "compatible");
    let name_reg = add_str(&mut strings, "reg");
    let name_irq = add_str(&mut strings, "interrupts");
    let _name_freq = add_str(&mut strings, "clock-frequency");

    // Align strings block
    while (strings.len() % 4) != 0 {
        strings.push(0);
    }

    // Structure block
    let mut structs = Vec::new();

    let align_struct = |s: &mut Vec<u8>| {
        while (s.len() % 4) != 0 {
            s.push(0);
        }
    };

    // Root node
    structs.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    structs.push(0); // Root name is empty
    align_struct(&mut structs);

    // Prop: model = "InterOS Mobile DevBoard v1.0"
    structs.extend_from_slice(&FDT_PROP.to_be_bytes());
    let val_model = b"InterOS Mobile DevBoard v1.0\0";
    structs.extend_from_slice(&(val_model.len() as u32).to_be_bytes());
    structs.extend_from_slice(&name_model.to_be_bytes());
    structs.extend_from_slice(val_model);
    align_struct(&mut structs);

    // Node 1: uart@09000000 (ARM PrimeCell PL011)
    structs.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    structs.extend_from_slice(b"uart@09000000\0");
    align_struct(&mut structs);

    structs.extend_from_slice(&FDT_PROP.to_be_bytes());
    let val_compat_uart = b"arm,pl011\0arm,primecell\0";
    structs.extend_from_slice(&(val_compat_uart.len() as u32).to_be_bytes());
    structs.extend_from_slice(&name_compat.to_be_bytes());
    structs.extend_from_slice(val_compat_uart);
    align_struct(&mut structs);

    structs.extend_from_slice(&FDT_PROP.to_be_bytes());
    let mut val_reg_uart = [0u8; 8];
    val_reg_uart[0..4].copy_from_slice(&0x09000000u32.to_be_bytes());
    val_reg_uart[4..8].copy_from_slice(&0x00001000u32.to_be_bytes());
    structs.extend_from_slice(&(8u32).to_be_bytes());
    structs.extend_from_slice(&name_reg.to_be_bytes());
    structs.extend_from_slice(&val_reg_uart);
    align_struct(&mut structs);

    structs.extend_from_slice(&FDT_END_NODE.to_be_bytes());

    // Node 2: touchscreen@5d (Goodix GT911 Capacitive Touchscreen on I2C)
    structs.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    structs.extend_from_slice(b"touchscreen@5d\0");
    align_struct(&mut structs);

    structs.extend_from_slice(&FDT_PROP.to_be_bytes());
    let val_compat_touch = b"goodix,gt911\0";
    structs.extend_from_slice(&(val_compat_touch.len() as u32).to_be_bytes());
    structs.extend_from_slice(&name_compat.to_be_bytes());
    structs.extend_from_slice(val_compat_touch);
    align_struct(&mut structs);

    structs.extend_from_slice(&FDT_PROP.to_be_bytes());
    let val_irq_touch = 35u32.to_be_bytes(); // IRQ 35
    structs.extend_from_slice(&(4u32).to_be_bytes());
    structs.extend_from_slice(&name_irq.to_be_bytes());
    structs.extend_from_slice(&val_irq_touch);
    align_struct(&mut structs);

    structs.extend_from_slice(&FDT_END_NODE.to_be_bytes());

    // End of root
    structs.extend_from_slice(&FDT_END_NODE.to_be_bytes());
    structs.extend_from_slice(&FDT_END.to_be_bytes());

    // Compute layout
    let header_size = 40usize;
    let rsvmap_size = 16usize; // Two empty 64-bit entries
    let off_rsvmap = header_size;
    let off_struct = off_rsvmap + rsvmap_size;
    let off_strings = off_struct + structs.len();
    let total_size = off_strings + strings.len();

    // Assemble final DTB binary
    dtb.extend_from_slice(&FDT_MAGIC.to_be_bytes());
    dtb.extend_from_slice(&(total_size as u32).to_be_bytes());
    dtb.extend_from_slice(&(off_struct as u32).to_be_bytes());
    dtb.extend_from_slice(&(off_strings as u32).to_be_bytes());
    dtb.extend_from_slice(&(off_rsvmap as u32).to_be_bytes());
    dtb.extend_from_slice(&17u32.to_be_bytes()); // version 17
    dtb.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version 16
    dtb.extend_from_slice(&0u32.to_be_bytes());  // boot_cpuid_phys
    dtb.extend_from_slice(&(strings.len() as u32).to_be_bytes());
    dtb.extend_from_slice(&(structs.len() as u32).to_be_bytes());

    // Reservation map (empty terminator)
    dtb.extend_from_slice(&[0u8; 16]);

    // Structure block
    dtb.extend_from_slice(&structs);

    // Strings block
    dtb.extend_from_slice(&strings);

    dtb
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_prop_len_offset(dtb: &[u8]) -> usize {
        let off_struct = u32::from_be_bytes([dtb[8], dtb[9], dtb[10], dtb[11]]) as usize;
        let mut i = off_struct;
        while i + 4 <= dtb.len() {
            let token = u32::from_be_bytes([dtb[i], dtb[i + 1], dtb[i + 2], dtb[i + 3]]);
            if token == FDT_PROP {
                return i + 4;
            }
            i += 4;
        }
        panic!("fixture must contain at least one FDT_PROP");
    }

    #[test]
    fn fdt_bounds_oversized_property_refused_without_slice_panic() {
        let mut dtb = build_synthetic_dtb();
        let len_at = first_prop_len_offset(&dtb);
        dtb[len_at..len_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let parser = FdtParser::from_slice(&dtb).expect("header still valid");
        assert!(matches!(
            parser.enumerate_nodes(),
            Err(FdtError::OutOfBoundsOffset | FdtError::MalformedStructure)
        ));
    }

    #[test]
    fn fdt_bounds_property_len_just_past_totalsize_refused() {
        let mut dtb = build_synthetic_dtb();
        let len_at = first_prop_len_offset(&dtb);
        let off_struct = u32::from_be_bytes([dtb[8], dtb[9], dtb[10], dtb[11]]) as usize;
        let size_struct = u32::from_be_bytes([dtb[36], dtb[37], dtb[38], dtb[39]]) as usize;
        let struct_end = off_struct + size_struct;
        let forged = (struct_end - (len_at + 8) + 1) as u32;
        dtb[len_at..len_at + 4].copy_from_slice(&forged.to_be_bytes());
        let parser = FdtParser::from_slice(&dtb).expect("header still valid");
        assert_eq!(parser.enumerate_nodes().unwrap_err(), FdtError::MalformedStructure);
    }

    #[test]
    fn fdt_bounds_forged_nameoff_and_unterminated_strings_do_not_panic() {
        let mut dtb = build_synthetic_dtb();
        let len_at = first_prop_len_offset(&dtb);
        dtb[len_at + 4..len_at + 8].copy_from_slice(&u32::MAX.to_be_bytes());
        let parser = FdtParser::from_slice(&dtb).expect("header still valid");
        assert_eq!(parser.enumerate_nodes().unwrap_err(), FdtError::OutOfBoundsOffset);

        let mut dtb2 = build_synthetic_dtb();
        let off_strings = u32::from_be_bytes([dtb2[12], dtb2[13], dtb2[14], dtb2[15]]) as usize;
        for b in &mut dtb2[off_strings..] {
            *b = b'A';
        }
        let parser2 = FdtParser::from_slice(&dtb2).expect("header still valid");
        assert_eq!(parser2.enumerate_nodes().unwrap_err(), FdtError::MalformedStructure);
    }

    #[test]
    fn fdt_bounds_malformed_header_offsets_and_alignment_refused() {
        let mut dtb = build_synthetic_dtb();
        // Unaligned off_dt_struct
        dtb[8..12].copy_from_slice(&41u32.to_be_bytes());
        assert_eq!(FdtParser::from_slice(&dtb).unwrap_err(), FdtError::MalformedStructure);

        // Overflowing off_dt_struct + size_dt_struct
        let mut dtb2 = build_synthetic_dtb();
        dtb2[36..40].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(FdtParser::from_slice(&dtb2).unwrap_err(), FdtError::OutOfBoundsOffset);

        // Truncated totalsize smaller than header
        let mut dtb3 = build_synthetic_dtb();
        dtb3[4..8].copy_from_slice(&16u32.to_be_bytes());
        assert_eq!(FdtParser::from_slice(&dtb3).unwrap_err(), FdtError::BufferTooShort);

        // Unaligned off_mem_rsvmap
        let mut dtb4 = build_synthetic_dtb();
        dtb4[16..20].copy_from_slice(&44u32.to_be_bytes());
        assert_eq!(FdtParser::from_slice(&dtb4).unwrap_err(), FdtError::MalformedStructure);
    }

    #[test]
    fn fdt_bounds_valid_fixture_still_discovers_both_devices() {
        let dtb = build_synthetic_dtb();
        let truncated = &dtb[..dtb.len() - 4];
        assert_eq!(FdtParser::from_slice(truncated).unwrap_err(), FdtError::BufferTooShort);

        let parser = FdtParser::from_slice(&dtb).expect("valid fixture");
        let devices = parser.discover_devices().expect("valid fixture discovers");
        assert_eq!(devices.len(), 2);
        std::println!("[FDT-BOUNDS] valid fixture discovered {} devices", devices.len());

        let uart = devices
            .iter()
            .find(|d| d.compatible.iter().any(|c| c == "arm,pl011"))
            .expect("uart device");
        assert_eq!(uart.mmio_base, Some(0x09000000));
        assert_eq!(uart.mmio_size, Some(0x1000));
        assert!(uart.compatible.iter().any(|c| c == "arm,primecell"));

        let touch = devices
            .iter()
            .find(|d| d.compatible.iter().any(|c| c == "goodix,gt911"))
            .expect("touch device");
        assert_eq!(touch.irq, Some(35));
    }
}
