// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Flattened Device Tree (FDT / DTB v0.4) Binary Parser
//!
//! Provides zero-allocation, bare-metal hardware discovery for mobile ARM64 SoCs
//! (Snapdragon, Dimensity, Tensor, Apple Silicon, and QEMU-virt AArch64).
//! Parses Devicetree blobs passed by mobile bootloaders into peripheral descriptors.

use alloc::string::String;
use alloc::vec::Vec;

pub use interos_fdt::{
    FdtHeader, FdtNode, FdtProperty, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_MAGIC, FDT_NOP,
    FDT_PROP,
};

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

impl From<interos_fdt::FdtError> for FdtError {
    fn from(err: interos_fdt::FdtError) -> Self {
        match err {
            interos_fdt::FdtError::BufferTooShort => FdtError::BufferTooShort,
            interos_fdt::FdtError::InvalidMagic => FdtError::InvalidMagic,
            interos_fdt::FdtError::UnsupportedVersion(_) => FdtError::UnsupportedVersion,
            interos_fdt::FdtError::OutOfBoundsOffset => FdtError::OutOfBoundsOffset,
            interos_fdt::FdtError::InvalidToken
            | interos_fdt::FdtError::MalformedString
            | interos_fdt::FdtError::Misaligned
            | interos_fdt::FdtError::DepthExceeded
            | interos_fdt::FdtError::MissingEnd => FdtError::MalformedStructure,
        }
    }
}

/// Zero-allocation, high-performance Flattened Device Tree viewer backed by `interos-fdt`.
#[derive(Debug)]
pub struct FdtParser<'a> {
    inner: interos_fdt::FdtParser<'a>,
}

impl<'a> FdtParser<'a> {
    /// Parses and validates an FDT binary blob header.
    pub fn from_slice(data: &'a [u8]) -> Result<Self, FdtError> {
        let inner = interos_fdt::FdtParser::from_slice(data)?;
        let h = inner.header();
        if h.version < 16 || h.last_comp_version > h.version {
            return Err(FdtError::UnsupportedVersion);
        }
        Ok(Self { inner })
    }

    /// Returns the parsed FDT header.
    pub fn header(&self) -> &FdtHeader {
        self.inner.header()
    }

    /// Scans the entire FDT structure block and enumerates all declared hardware peripheral nodes.
    pub fn enumerate_nodes(&self) -> Result<Vec<FdtNode<'a>>, FdtError> {
        self.inner.enumerate_nodes().map_err(FdtError::from)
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
