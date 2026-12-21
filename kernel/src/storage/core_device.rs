// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Adapts the x86 ATA device to the shared core `BlockDevice` trait.
//!
//! WHY this exists: the x86 kernel owns `storage::block::BlockDevice` with the
//! ATA multi-sector fast path (`read_multi_sector`/`write_multi_sector` and the
//! per-transport preferred-sector counts), while `interos-kernel-core` owns the
//! platform-neutral contract the shared InterFS/filesystem layer targets. The
//! two traits are structurally identical but distinct, and the orphan rule
//! forbids implementing the core trait for `AtaDrive` from here (the trait is
//! foreign to this crate). Rather than rewrite every `impl BlockDevice` or make
//! the core trait depend on x86, this adapter wraps an `&mut dyn x86::BlockDevice`
//! and implements the core trait by delegation.
//!
//! WHY `read`/`write` are overridden instead of using the core defaults: the
//! core defaults issue one sector per command. Delegating to the x86 `read`/
//! `write` preserves the ATA multi-sector path and the device's preferred
//! sector counts, so sharing the filesystem layer does not regress x86 I/O.
//! The error enums are distinct types with identical variants, so they are
//! mapped one-for-one; no error is swallowed or reclassified.

use interos_kernel_core::storage::block::{
    BlockDevice as CoreBlockDevice, BlockDeviceError as CoreError, SECTOR_SIZE as CORE_SECTOR_SIZE,
};
use crate::storage::block::{BlockDevice, BlockDeviceError};

/// A core-block-device view over one x86 block device.
///
/// WHY a newtype and not a blanket impl: a blanket
/// `impl<T: x86::BlockDevice> core::BlockDevice for T` would conflict with the
/// core crate's own impls and, more fundamentally, the orphan rule lets a crate
/// implement a foreign trait only for a local type. This type is local to the
/// kernel and is created per operation while the ATA lock is held.
pub(crate) struct CoreDeviceAdapter<'a> {
    inner: &'a mut dyn BlockDevice,
}

impl<'a> CoreDeviceAdapter<'a> {
    /// Wraps the x86 device the caller already holds a mutable reference to.
    pub(crate) fn new(inner: &'a mut dyn BlockDevice) -> Self {
        Self { inner }
    }
}

fn map(err: BlockDeviceError) -> CoreError {
    match err {
        BlockDeviceError::DeviceNotFound => CoreError::DeviceNotFound,
        BlockDeviceError::DeviceFault => CoreError::DeviceFault,
        BlockDeviceError::Timeout => CoreError::Timeout,
        BlockDeviceError::ReadError => CoreError::ReadError,
        BlockDeviceError::WriteError => CoreError::WriteError,
        BlockDeviceError::LbaOutOfRange => CoreError::LbaOutOfRange,
        BlockDeviceError::InvalidBuffer => CoreError::InvalidBuffer,
    }
}

impl CoreBlockDevice for CoreDeviceAdapter<'_> {
    fn read_sector(&mut self, lba: u32, buf: &mut [u8; CORE_SECTOR_SIZE]) -> Result<(), CoreError> {
        self.inner.read_sector(lba, buf).map_err(map)
    }

    fn write_sector(&mut self, lba: u32, buf: &[u8; CORE_SECTOR_SIZE]) -> Result<(), CoreError> {
        self.inner.write_sector(lba, buf).map_err(map)
    }

    fn sector_count(&self) -> u32 {
        self.inner.sector_count()
    }

    fn model(&self) -> &str {
        self.inner.model()
    }

    fn flush(&mut self) -> Result<(), CoreError> {
        self.inner.flush().map_err(map)
    }

    fn capacity(&self) -> u64 {
        self.inner.capacity()
    }

    fn block_size(&self) -> usize {
        self.inner.block_size()
    }

    // WHY override: the core default would read/write one sector per command.
    // The x86 implementation keeps the multi-sector fast path and the
    // device's preferred-sector window, which is the whole reason the adapter
    // exists rather than a trait re-export.
    fn read(&mut self, block: u32, buffer: &mut [u8]) -> Result<(), CoreError> {
        self.inner.read(block, buffer).map_err(map)
    }

    fn write(&mut self, block: u32, buffer: &[u8]) -> Result<(), CoreError> {
        self.inner.write(block, buffer).map_err(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::block::{BlockDevice as X86BlockDevice, BlockDeviceError as X86Error};

    /// A deterministic x86 device that counts multi-sector commands so the test
    /// can prove the adapter preserves the fast path.
    struct MockDevice {
        sectors: u32,
        multi_reads: usize,
        multi_writes: usize,
        fail_read: bool,
    }

    impl MockDevice {
        fn new(sectors: u32) -> Self {
            Self { sectors, multi_reads: 0, multi_writes: 0, fail_read: false }
        }

        fn fail_reads(mut self) -> Self {
            self.fail_read = true;
            self
        }
    }

    impl X86BlockDevice for MockDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; 512]) -> Result<(), X86Error> {
            if self.fail_read {
                return Err(X86Error::ReadError);
            }
            for (i, byte) in buf.iter_mut().enumerate() {
                *byte = (lba as u8).wrapping_add(i as u8);
            }
            Ok(())
        }

        fn write_sector(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), X86Error> {
            for (i, byte) in buf.iter().enumerate() {
                let _ = (lba, i, byte);
            }
            Ok(())
        }

        fn sector_count(&self) -> u32 {
            self.sectors
        }

        fn model(&self) -> &str {
            "mock-ata"
        }

        fn read_multi_sector(&mut self, lba: u32, buffer: &mut [u8]) -> Result<bool, X86Error> {
            if self.fail_read {
                return Err(X86Error::ReadError);
            }
            self.multi_reads += 1;
            for (i, byte) in buffer.iter_mut().enumerate() {
                *byte = (lba as u8).wrapping_add((i / 512) as u8);
            }
            Ok(true)
        }

        fn write_multi_sector(&mut self, lba: u32, buffer: &[u8]) -> Result<bool, X86Error> {
            let _ = (lba, buffer);
            self.multi_writes += 1;
            Ok(true)
        }

        fn preferred_read_sectors(&self) -> usize {
            16
        }
    }

    #[test]
    fn adapter_delegates_geometry_and_model() {
        let mut mock = MockDevice::new(4096);
        {
            let mut adapter = CoreDeviceAdapter::new(&mut mock);
            assert_eq!(adapter.sector_count(), 4096);
            assert_eq!(adapter.model(), "mock-ata");
            assert_eq!(adapter.capacity(), 4096 * 512);
            assert_eq!(adapter.block_size(), 512);
        }
    }

    #[test]
    fn adapter_preserves_the_multisector_fast_path() {
        let mut mock = MockDevice::new(4096);
        let mut buffer = [0u8; 4 * 512];
        {
            let mut adapter = CoreDeviceAdapter::new(&mut mock);
            adapter.read(0, &mut buffer).expect("read");
        }
        assert_eq!(mock.multi_reads, 1, "the adapter must use the x86 multi-sector read");
        assert_eq!(buffer[0], 0, "first byte comes from LBA 0");
        assert_eq!(buffer[512], 1, "second sector comes from LBA 1");
    }

    #[test]
    fn adapter_preserves_the_multisector_write_path() {
        let mut mock = MockDevice::new(4096);
        let buffer = [7u8; 2 * 512];
        {
            let mut adapter = CoreDeviceAdapter::new(&mut mock);
            adapter.write(0, &buffer).expect("write");
        }
        assert_eq!(mock.multi_writes, 1, "the adapter must use the x86 multi-sector write");
    }

    #[test]
    fn adapter_maps_read_errors_to_the_core_error() {
        let mut mock = MockDevice::new(4096).fail_reads();
        let mut buffer = [0u8; 512];
        let mut adapter = CoreDeviceAdapter::new(&mut mock);
        assert_eq!(
            adapter.read_sector(0, &mut buffer),
            Err(CoreError::ReadError),
            "a device read error must surface as the core ReadError, not be swallowed"
        );
    }

    #[test]
    fn adapter_maps_out_of_range_errors() {
        struct OobDevice;
        impl X86BlockDevice for OobDevice {
            fn read_sector(&mut self, _lba: u32, _buf: &mut [u8; 512]) -> Result<(), X86Error> {
                Err(X86Error::LbaOutOfRange)
            }
            fn write_sector(&mut self, _lba: u32, _buf: &[u8; 512]) -> Result<(), X86Error> {
                Err(X86Error::LbaOutOfRange)
            }
            fn sector_count(&self) -> u32 {
                0
            }
            fn model(&self) -> &str {
                "oob"
            }
        }

        let mut device = OobDevice;
        let mut buffer = [0u8; 512];
        let mut adapter = CoreDeviceAdapter::new(&mut device);
        assert_eq!(adapter.read_sector(0, &mut buffer), Err(CoreError::LbaOutOfRange));
    }
}