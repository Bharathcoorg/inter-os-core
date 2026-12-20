// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Flattened Device Tree (FDT / DTB v17) Board Topology for RISC-V 64
//!
//! Uses the shared hardened `interos-fdt` parser to read the DTB pointer
//! handed to `_start` in `a1` by the bootloader/firmware and records the
//! physical memory base/size, 16550 UART aperture and interrupt source, PLIC,
//! CLINT, and timebase frequency. Missing nodes fall back to documented QEMU
//! `virt` defaults with `from_fdt == false`.

use spin::Mutex;

pub use interos_fdt::{
    FdtError, FdtHeader, FdtNode, FdtParser, FdtProperty, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE,
    FDT_MAGIC, FDT_NOP, FDT_PROP,
};

pub const MAX_FDT_VIRTIO_MMIO: usize = 16;

/// Discovered board topology. Populated from the DTB when present; otherwise
/// the documented QEMU `virt` defaults are reported with `from_fdt == false`.
#[derive(Debug, Clone, Copy)]
pub struct BoardInfo {
    pub memory_base: u64,
    pub memory_size: u64,
    pub uart_base: u64,
    /// PLIC source number of the UART interrupt, from the DTB `interrupts`
    /// property of the UART node; the documented QEMU `virt` value (10) when
    /// the DTB does not describe it.
    pub uart_irq: u32,
    pub plic_base: u64,
    pub clint_base: u64,
    pub timebase_freq: u64,
    pub virtio_mmio_bases: [u64; MAX_FDT_VIRTIO_MMIO],
    pub virtio_mmio_count: usize,
    pub from_fdt: bool,
}

impl BoardInfo {
    /// Documented QEMU `virt` RISC-V memory map (fallback, not fabrication).
    pub const fn virt_default() -> Self {
        Self {
            memory_base: 0x8000_0000,
            memory_size: 0,
            uart_base: 0x1000_0000,
            // WHY 10: the documented QEMU `virt` wiring puts UART0 on PLIC
            // source 10. Used only when the DTB does not describe the UART
            // interrupt, mirroring the uart_base default above -- the same
            // machine, the same documented map.
            uart_irq: 10,
            plic_base: 0x0c00_0000,
            clint_base: 0x0200_0000,
            timebase_freq: 10_000_000,
            virtio_mmio_bases: [0; MAX_FDT_VIRTIO_MMIO],
            virtio_mmio_count: 0,
            from_fdt: false,
        }
    }

    pub fn virtio_mmio_candidates(&self) -> &[u64] {
        &self.virtio_mmio_bases[..self.virtio_mmio_count.min(MAX_FDT_VIRTIO_MMIO)]
    }
}

static BOARD: Mutex<BoardInfo> = Mutex::new(BoardInfo::virt_default());

/// Parses `parser` and records the discovered board topology. Returns the
/// stored `BoardInfo`. Missing nodes keep their QEMU `virt` default value.
pub fn init_from_fdt(parser: &FdtParser) -> BoardInfo {
    let mut info = BoardInfo::virt_default();
    info.from_fdt = true;
    let (ac, sc) = parser.root_cells();

    if let Ok(nodes) = parser.enumerate_nodes() {
        for node in &nodes {
            let is_mem = node.has_device_type("memory") || node.name.starts_with("memory");
            if is_mem {
                if let Some(reg) = node.get_prop("reg") {
                    if let Some((base, size)) = reg.reg_pairs(ac, sc).into_iter().next() {
                        info.memory_base = base;
                        info.memory_size = size;
                    }
                }
            }
            if node.is_compatible("ns16550a") {
                if let Some((base, _)) = node.get_prop("reg").and_then(|r| r.as_reg_u64()) {
                    info.uart_base = base;
                }
                // WHY as_u32 works here: a PLIC interrupt specifier's first
                // cell is the source number (`#interrupt-cells = 2`, cell 0 =
                // interrupt id), and `as_u32` reads the property's first
                // big-endian cell. A missing property or a zero first cell
                // keeps the documented QEMU `virt` default rather than
                // routing source 0, which does not exist.
                if let Some(irq) = node.get_prop("interrupts").and_then(|p| p.as_u32()) {
                    if irq != 0 {
                        info.uart_irq = irq;
                    }
                }
            }
            if node.is_compatible("sifive,plic-1.0") || node.is_compatible("riscv,plic0") {
                if let Some((base, _)) = node.get_prop("reg").and_then(|r| r.as_reg_u64()) {
                    info.plic_base = base;
                }
            }
            if node.is_compatible("sifive,clint0") || node.is_compatible("riscv,clint0") {
                if let Some((base, _)) = node.get_prop("reg").and_then(|r| r.as_reg_u64()) {
                    info.clint_base = base;
                }
            }
            if node.is_compatible("virtio,mmio") && info.virtio_mmio_count < MAX_FDT_VIRTIO_MMIO {
                if let Some((base, _)) = node
                    .get_prop("reg")
                    .and_then(|r| r.reg_pairs(ac, sc).into_iter().next())
                {
                    if base != 0 && !info.virtio_mmio_bases[..info.virtio_mmio_count].contains(&base)
                    {
                        info.virtio_mmio_bases[info.virtio_mmio_count] = base;
                        info.virtio_mmio_count += 1;
                    }
                }
            }
            if node.depth == 0 || node.name == "/" {
                if let Some(freq) = node.get_prop("timebase-frequency").and_then(|p| p.as_u32()) {
                    if freq != 0 {
                        info.timebase_freq = freq as u64;
                    }
                }
            }
        }
    }

    *BOARD.lock() = info;
    info
}

/// Returns the most recently discovered board topology.
pub fn board_info() -> BoardInfo {
    *BOARD.lock()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_magic() {
        let junk = [0u8; 64];
        assert!(matches!(
            FdtParser::from_slice(&junk),
            Err(FdtError::InvalidMagic)
        ));
    }

    #[test]
    fn virt_default_has_empty_fdt_virtio_list() {
        let info = BoardInfo::virt_default();
        assert!(!info.from_fdt);
        assert!(info.virtio_mmio_candidates().is_empty());
    }
}
