// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Platform-neutral block storage contract.

use alloc::string::String;

pub const SECTOR_SIZE: usize = 512;

/// The most sectors one device command may carry.
///
/// WHY 16 and not more: the ATA sector-count register holds the count of a
/// multi-sector command, and sixteen is the largest count every ATA
/// implementation is required to accept. A request larger than this is split
/// into several commands rather than refused, so a caller never has to know
/// the transport's limit.
pub const MAX_MULTI_SECTOR_TRANSFER: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDeviceError {
    DeviceNotFound,
    DeviceFault,
    Timeout,
    ReadError,
    WriteError,
    LbaOutOfRange,
    InvalidBuffer,
}

pub trait BlockDevice: Send + Sync {
    fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError>;
    fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError>;
    fn sector_count(&self) -> u32;
    fn model(&self) -> &str;

    /// Flushes volatile hardware write caches to persistent media.
    fn flush(&mut self) -> Result<(), BlockDeviceError> {
        Ok(())
    }

    /// Total capacity of the device in bytes.
    fn capacity(&self) -> u64 {
        (self.sector_count() as u64).saturating_mul(self.block_size() as u64)
    }

    /// Hardware sector / block size in bytes.
    fn block_size(&self) -> usize {
        SECTOR_SIZE
    }

    /// Validated multi-sector read operation.
    /// Enforces sector alignment, non-empty buffers, capacity bounds, and checked arithmetic.
    fn read(&mut self, block: u32, buffer: &mut [u8]) -> Result<(), BlockDeviceError> {
        if buffer.is_empty() || buffer.len() % SECTOR_SIZE != 0 {
            return Err(BlockDeviceError::InvalidBuffer);
        }
        let sectors = (buffer.len() / SECTOR_SIZE) as u32;
        let end_block = block.checked_add(sectors).ok_or(BlockDeviceError::LbaOutOfRange)?;
        let total = self.sector_count();
        if total > 0 && end_block > total {
            return Err(BlockDeviceError::LbaOutOfRange);
        }
        let mut done = 0usize;
        while done < buffer.len() {
            let remaining = buffer.len() - done;
            let chunk_sectors = core::cmp::min(MAX_MULTI_SECTOR_TRANSFER, remaining / SECTOR_SIZE);
            let chunk_len = chunk_sectors * SECTOR_SIZE;
            let lba = block + (done / SECTOR_SIZE) as u32;
            let chunk = &mut buffer[done..done + chunk_len];
            // WHY the device is asked first: a transport that can move several
            // sectors in one command does the work in one command, and a
            // transport that cannot says so instead of pretending.
            if self.read_multi_sector(lba, chunk)? {
                done += chunk_len;
                continue;
            }
            for (i, sec) in chunk.chunks_exact_mut(SECTOR_SIZE).enumerate() {
                let mut sec_buf = [0u8; SECTOR_SIZE];
                self.read_sector(lba + i as u32, &mut sec_buf)?;
                sec.copy_from_slice(&sec_buf);
            }
            done += chunk_len;
        }
        Ok(())
    }

    /// Validated multi-sector write operation followed by hardware cache flush.
    /// Enforces sector alignment, non-empty buffers, capacity bounds, and checked arithmetic.
    fn write(&mut self, block: u32, buffer: &[u8]) -> Result<(), BlockDeviceError> {
        if buffer.is_empty() || buffer.len() % SECTOR_SIZE != 0 {
            return Err(BlockDeviceError::InvalidBuffer);
        }
        let sectors = (buffer.len() / SECTOR_SIZE) as u32;
        let end_block = block.checked_add(sectors).ok_or(BlockDeviceError::LbaOutOfRange)?;
        let total = self.sector_count();
        if total > 0 && end_block > total {
            return Err(BlockDeviceError::LbaOutOfRange);
        }
        let mut done = 0usize;
        while done < buffer.len() {
            let remaining = buffer.len() - done;
            let chunk_sectors = core::cmp::min(MAX_MULTI_SECTOR_TRANSFER, remaining / SECTOR_SIZE);
            let chunk_len = chunk_sectors * SECTOR_SIZE;
            let lba = block + (done / SECTOR_SIZE) as u32;
            let chunk = &buffer[done..done + chunk_len];
            if self.write_multi_sector(lba, chunk)? {
                done += chunk_len;
                continue;
            }
            for (i, sec) in chunk.chunks_exact(SECTOR_SIZE).enumerate() {
                let mut sec_buf = [0u8; SECTOR_SIZE];
                sec_buf.copy_from_slice(sec);
                self.write_sector(lba + i as u32, &sec_buf)?;
            }
            done += chunk_len;
        }
        self.flush()
    }

    /// Transfers up to `MAX_MULTI_SECTOR_TRANSFER` sectors in one device command.
    ///
    /// The buffer must hold a whole number of sectors and no more than
    /// `MAX_MULTI_SECTOR_TRANSFER` of them. `Ok(false)` means the transport has
    /// no multi-sector path and the caller falls back to `read_sector` one
    /// sector at a time.
    ///
    /// WHY a device that starts the command must finish or undo it itself: the
    /// caller cannot tell how much of the buffer a failed command filled, and a
    /// half-filled buffer handed back as a successful read is data that was
    /// never on the medium.
    fn read_multi_sector(&mut self, _lba: u32, _buffer: &mut [u8]) -> Result<bool, BlockDeviceError> {
        Ok(false)
    }

    /// Writes up to `MAX_MULTI_SECTOR_TRANSFER` sectors in one device command.
    ///
    /// The same contract as `read_multi_sector`: `Ok(false)` means the caller
    /// writes the sectors one at a time, and a device that fails part way
    /// through has to leave the medium holding either the old or the new
    /// content, never a mixture.
    fn write_multi_sector(&mut self, _lba: u32, _buffer: &[u8]) -> Result<bool, BlockDeviceError> {
        Ok(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDeviceKind { Ata, Emmc, Sd, Nvme, Virtual }

#[derive(Debug, Clone)]
pub struct BlockDeviceInfo {
    pub kind: BlockDeviceKind,
    pub model: String,
    pub sector_count: u32,
    pub sector_size: usize,
}

impl BlockDeviceInfo {
    pub fn from_device(kind: BlockDeviceKind, device: &dyn BlockDevice) -> Self {
        Self { kind, model: String::from(device.model()), sector_count: device.sector_count(), sector_size: SECTOR_SIZE }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// A device that records how it was asked to move data.
    struct RecordingDevice {
        sectors: u32,
        multi: bool,
        single_reads: Vec<u32>,
        multi_reads: Vec<(u32, usize)>,
        writes: Vec<u32>,
    }

    impl RecordingDevice {
        fn new(sectors: u32, multi: bool) -> Self {
            Self { sectors, multi, single_reads: Vec::new(), multi_reads: Vec::new(), writes: Vec::new() }
        }
    }

    impl BlockDevice for RecordingDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            self.single_reads.push(lba);
            buf.fill((lba & 0xFF) as u8);
            Ok(())
        }

        fn write_sector(&mut self, lba: u32, _buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            self.writes.push(lba);
            Ok(())
        }

        fn sector_count(&self) -> u32 { self.sectors }

        fn model(&self) -> &str { "recording" }

        fn read_multi_sector(&mut self, lba: u32, buffer: &mut [u8]) -> Result<bool, BlockDeviceError> {
            if !self.multi { return Ok(false); }
            self.multi_reads.push((lba, buffer.len() / SECTOR_SIZE));
            for (index, byte) in buffer.iter_mut().enumerate() {
                *byte = ((lba + (index / SECTOR_SIZE) as u32) & 0xFF) as u8;
            }
            Ok(true)
        }

        fn write_multi_sector(&mut self, lba: u32, buffer: &[u8]) -> Result<bool, BlockDeviceError> {
            if !self.multi { return Ok(false); }
            self.multi_reads.push((lba, buffer.len() / SECTOR_SIZE));
            let count = (buffer.len() / SECTOR_SIZE) as u32;
            for sector in 0..count { self.writes.push(lba + sector); }
            Ok(true)
        }
    }

    #[test]
    fn a_device_without_a_multi_sector_path_is_read_one_sector_at_a_time() {
        let mut device = RecordingDevice::new(64, false);
        let mut buffer = [0u8; SECTOR_SIZE * 4];
        device.read(8, &mut buffer).expect("read");
        assert_eq!(device.single_reads, alloc::vec![8, 9, 10, 11]);
        assert!(device.multi_reads.is_empty());
    }

    #[test]
    fn a_multi_sector_request_is_split_into_transport_sized_commands() {
        let mut device = RecordingDevice::new(64, true);
        let mut buffer = [0u8; SECTOR_SIZE * 40];
        device.read(0, &mut buffer).expect("read");
        assert_eq!(device.multi_reads, alloc::vec![(0, 16), (16, 16), (32, 8)]);
        assert!(device.single_reads.is_empty());
    }

    #[test]
    fn a_multi_sector_write_reaches_every_sector_exactly_once() {
        let mut device = RecordingDevice::new(64, true);
        let buffer = [0u8; SECTOR_SIZE * 20];
        device.write(2, &buffer).expect("write");
        assert_eq!(device.multi_reads, alloc::vec![(2, 16), (18, 4)]);
        assert_eq!(device.writes.len(), 20);
        assert_eq!(device.writes[0], 2);
        assert_eq!(device.writes[19], 21);
    }

    #[test]
    fn a_misaligned_or_empty_buffer_is_refused_before_the_device_is_touched() {
        let mut device = RecordingDevice::new(64, true);
        let mut odd = [0u8; 7];
        assert_eq!(device.read(0, &mut odd), Err(BlockDeviceError::InvalidBuffer));
        let mut empty: [u8; 0] = [];
        assert_eq!(device.read(0, &mut empty), Err(BlockDeviceError::InvalidBuffer));
        assert!(device.multi_reads.is_empty());
        assert!(device.single_reads.is_empty());
    }

    #[test]
    fn a_request_past_the_end_of_the_device_is_refused() {
        let mut device = RecordingDevice::new(64, true);
        let mut buffer = [0u8; SECTOR_SIZE * 4];
        assert_eq!(device.read(62, &mut buffer), Err(BlockDeviceError::LbaOutOfRange));
        assert!(device.multi_reads.is_empty());
    }
}
