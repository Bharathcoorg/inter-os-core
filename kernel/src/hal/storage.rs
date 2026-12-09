// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Block Storage HAL Implementation (SDHCI & Simulator)
//!
//! Bridges the [`StorageHal`] trait in `hal::traits` to [`SdhciController`]
//! and provides [`MemoryBlockStorageHal`] for deterministic in-memory testing.

use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::ata::AtaError;
use crate::drivers::sdhci::SdhciController;
use crate::hal::traits::{DriverKind, StorageHal};
use crate::storage::block::SECTOR_SIZE;

fn map_ata_error(err: AtaError) -> &'static str {
    match err {
        AtaError::LbaOutOfRange => "SDHCI LBA out of range",
        AtaError::Timeout => "SDHCI command timeout",
        AtaError::DeviceNotFound => "SDHCI device not found",
        AtaError::ReadError => "SDHCI read error",
        AtaError::WriteError => "SDHCI write error",
        AtaError::DeviceFault => "SDHCI device fault",
        AtaError::InvalidBuffer => "SDHCI invalid buffer",
    }
}

/// [`StorageHal`] adapter backed by [`SdhciController`].
pub struct SdhciStorageHal {
    controller: SdhciController,
    driver_kind: DriverKind,
}

impl SdhciStorageHal {
    /// Creates a new [`SdhciStorageHal`] wrapping `controller` with explicit provenance.
    pub const fn new(controller: SdhciController, driver_kind: DriverKind) -> Self {
        Self {
            controller,
            driver_kind,
        }
    }

    /// Creates a QEMU-virtualized SDHCI storage HAL.
    pub const fn new_virtual_qemu(controller: SdhciController) -> Self {
        Self::new(controller, DriverKind::VirtualQemu)
    }

    /// Creates a simulator-backed SDHCI storage HAL.
    pub const fn new_simulator(controller: SdhciController) -> Self {
        Self::new(controller, DriverKind::Simulator)
    }

    /// Returns a shared reference to the underlying [`SdhciController`].
    pub fn controller(&self) -> &SdhciController {
        &self.controller
    }

    /// Returns a mutable reference to the underlying [`SdhciController`].
    pub fn controller_mut(&mut self) -> &mut SdhciController {
        &mut self.controller
    }
}

impl StorageHal for SdhciStorageHal {
    fn driver_kind(&self) -> DriverKind {
        self.driver_kind
    }

    fn sector_count(&self) -> u64 {
        self.controller.total_sectors as u64
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), &'static str> {
        if self.driver_kind == DriverKind::NotPresent {
            return Err("SDHCI storage not present");
        }
        if lba >= self.sector_count() {
            return Err("SDHCI LBA out of range");
        }
        let lba_u32 = u32::try_from(lba).map_err(|_| "SDHCI LBA out of range")?;
        self.controller
            .read_block(lba_u32, buf)
            .map_err(map_ata_error)
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), &'static str> {
        if self.driver_kind == DriverKind::NotPresent {
            return Err("SDHCI storage not present");
        }
        if lba >= self.sector_count() {
            return Err("SDHCI LBA out of range");
        }
        let lba_u32 = u32::try_from(lba).map_err(|_| "SDHCI LBA out of range")?;
        self.controller
            .write_block(lba_u32, buf)
            .map_err(map_ata_error)
    }

    fn flush(&mut self) -> Result<(), &'static str> {
        if self.driver_kind == DriverKind::NotPresent {
            return Err("SDHCI storage not present");
        }
        Ok(())
    }
}

/// Pure in-memory [`StorageHal`] implementation for deterministic simulator tests.
pub struct MemoryBlockStorageHal {
    sectors: Vec<[u8; SECTOR_SIZE]>,
    driver_kind: DriverKind,
    flush_count: u64,
}

impl MemoryBlockStorageHal {
    /// Creates an in-memory block storage HAL with `sector_count` zeroed sectors.
    pub fn new(sector_count: usize, driver_kind: DriverKind) -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; sector_count],
            driver_kind,
            flush_count: 0,
        }
    }

    /// Creates a simulator-backed in-memory block storage HAL.
    pub fn new_simulator(sector_count: usize) -> Self {
        Self::new(sector_count, DriverKind::Simulator)
    }

    /// Creates a QEMU-virtualized in-memory block storage HAL.
    pub fn new_virtual_qemu(sector_count: usize) -> Self {
        Self::new(sector_count, DriverKind::VirtualQemu)
    }

    /// Returns the number of times [`StorageHal::flush`] has succeeded.
    pub fn flush_count(&self) -> u64 {
        self.flush_count
    }
}

impl StorageHal for MemoryBlockStorageHal {
    fn driver_kind(&self) -> DriverKind {
        self.driver_kind
    }

    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), &'static str> {
        if lba >= self.sector_count() {
            return Err("LBA out of range");
        }
        buf.copy_from_slice(&self.sectors[lba as usize]);
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), &'static str> {
        if lba >= self.sector_count() {
            return Err("LBA out of range");
        }
        self.sectors[lba as usize].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), &'static str> {
        self.flush_count = self.flush_count.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::sdhci::{
        SDHCI_BUFFER_PORT, SDHCI_PRESENT_STATE, STATE_BUFFER_READ_EN, STATE_BUFFER_WRITE_EN,
        STATE_CARD_INSERTED,
    };

    #[test]
    fn memory_storage_roundtrip_bounds_and_flush() {
        let mut storage = MemoryBlockStorageHal::new_simulator(4);
        assert_eq!(storage.driver_kind(), DriverKind::Simulator);
        assert_eq!(storage.sector_count(), 4);

        let mut payload = [0u8; SECTOR_SIZE];
        payload[0..7].copy_from_slice(b"INTEROS");
        payload[508..512].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);

        storage.write_sector(2, &payload).expect("write LBA 2");
        storage.flush().expect("flush");
        assert_eq!(storage.flush_count(), 1);

        let mut read_back = [0u8; SECTOR_SIZE];
        storage.read_sector(2, &mut read_back).expect("read LBA 2");
        assert_eq!(read_back, payload);

        // Out-of-bounds LBA must be rejected.
        assert!(storage.read_sector(4, &mut read_back).is_err());
        assert!(storage.write_sector(4, &payload).is_err());
        assert!(storage.read_sector(u64::MAX, &mut read_back).is_err());
    }

    #[test]
    fn sdhci_bounds_check_refuses_oob_before_mmio() {
        // base_vaddr = 0 is unmapped; bounds check must reject before any MMIO access.
        let mut ctrl = SdhciController::new(0);
        ctrl.total_sectors = 16;
        ctrl.high_capacity = true;

        let mut hal = SdhciStorageHal::new_virtual_qemu(ctrl);
        assert_eq!(hal.driver_kind(), DriverKind::VirtualQemu);
        assert_eq!(hal.sector_count(), 16);

        let mut buf = [0u8; SECTOR_SIZE];
        assert_eq!(hal.read_sector(16, &mut buf), Err("SDHCI LBA out of range"));
        assert_eq!(hal.write_sector(16, &buf), Err("SDHCI LBA out of range"));
        assert_eq!(hal.read_sector(u64::MAX, &mut buf), Err("SDHCI LBA out of range"));
        assert_eq!(hal.flush(), Ok(()));
    }

    #[test]
    fn sdhci_loopback_read_write_through_hal() {
        let mut mmio = [0u32; 64];
        mmio[SDHCI_PRESENT_STATE / 4] =
            STATE_CARD_INSERTED | STATE_BUFFER_READ_EN | STATE_BUFFER_WRITE_EN;

        let mut ctrl = SdhciController::new(mmio.as_mut_ptr() as usize);
        ctrl.loopback = true;
        ctrl.high_capacity = true;
        ctrl.total_sectors = 32;

        let mut hal = SdhciStorageHal::new_simulator(ctrl);
        assert_eq!(hal.driver_kind(), DriverKind::Simulator);

        let write_buf = [0x3Cu8; SECTOR_SIZE];
        hal.write_sector(5, &write_buf).expect("loopback write");

        unsafe {
            core::ptr::write_volatile(
                mmio.as_mut_ptr().add(SDHCI_BUFFER_PORT / 4),
                0x5A5A_5A5A,
            );
        }
        let mut read_buf = [0u8; SECTOR_SIZE];
        hal.read_sector(5, &mut read_buf).expect("loopback read");
        assert!(read_buf.iter().all(|&b| b == 0x5A));
        hal.flush().expect("flush");
    }
}
