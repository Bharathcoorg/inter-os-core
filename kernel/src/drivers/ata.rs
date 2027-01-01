// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Primary ATA / IDE PIO Block Device Driver
//!
//! Provides bare-metal sector-level read and write access to IDE/ATA hard drives
//! on the x86_64 architecture (Ports 0x1F0-0x1F7, 0x3F6).
//! This is the foundational block device driver for persistent storage in Inter OS.

use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

pub use crate::storage::block::{BlockDevice, BlockDeviceError};
pub type AtaError = BlockDeviceError;
use x86_64::instructions::port::{Port, PortReadOnly, PortWriteOnly};

use super::ata_dma::{BusMaster, BusMasterError};

/// Sector size in bytes for standard ATA drives.
pub const SECTOR_SIZE: usize = 512;

/// Primary ATA I/O base ports.
const ATA_DATA_PORT: u16 = 0x1F0;
const ATA_ERROR_PORT: u16 = 0x1F1;
const ATA_SECTOR_COUNT_PORT: u16 = 0x1F2;
const ATA_LBA_LOW_PORT: u16 = 0x1F3;
const ATA_LBA_MID_PORT: u16 = 0x1F4;
const ATA_LBA_HIGH_PORT: u16 = 0x1F5;
const ATA_DRIVE_HEAD_PORT: u16 = 0x1F6;
const ATA_STATUS_CMD_PORT: u16 = 0x1F7;
const ATA_CONTROL_PORT: u16 = 0x3F6;

/// The secondary ATA channel's base ports.
///
/// WHY this channel is reached at all: the demo device occupies the primary
/// channel with the boot image (unit 0) and the data disk (unit 1), so a third
/// disk has nowhere else to sit on this transport. QEMU's `piix3-ide` exposes
/// `ide.1` for exactly that, and provisioning needs one more disk -- the
/// disposable staging image a host tool writes -- without moving either of the
/// two the device already depends on.
const ATA2_DATA_PORT: u16 = 0x170;
const ATA2_ERROR_PORT: u16 = 0x171;
const ATA2_SECTOR_COUNT_PORT: u16 = 0x172;
const ATA2_LBA_LOW_PORT: u16 = 0x173;
const ATA2_LBA_MID_PORT: u16 = 0x174;
const ATA2_LBA_HIGH_PORT: u16 = 0x175;
const ATA2_DRIVE_HEAD_PORT: u16 = 0x176;
const ATA2_STATUS_CMD_PORT: u16 = 0x177;
const ATA2_CONTROL_PORT: u16 = 0x376;

/// ATA Commands.
const CMD_IDENTIFY: u8 = 0xEC;
const CMD_READ_SECTORS: u8 = 0x20;
const CMD_WRITE_SECTORS: u8 = 0x30;
const CMD_READ_MULTIPLE_SECTORS: u8 = 0xC4;
const CMD_WRITE_MULTIPLE_SECTORS: u8 = 0xC5;
const CMD_CACHE_FLUSH: u8 = 0xE7;
/// The command that hands the transfer to the bus-master engine.
///
/// WHY this and not the extended form: the extended command addresses the
/// disk's high-order address and count bytes, which this driver does not
/// program, so the plain command is the one the taskfile this driver writes
/// actually describes.
const CMD_READ_DMA: u8 = 0xC8;
/// The bus-master write command.
///
/// WHY the command exists: the program-controlled write path moves a sector
/// through two hundred and fifty-six port writes, and a payload the device
/// has to write whole -- a model file, an update image -- pays that per
/// sector. The bus-master command moves the same bytes the other way, from
/// the engine's buffer to the medium.
const CMD_WRITE_DMA: u8 = 0xCA;

/// ATA Status bits.
const STATUS_ERR: u8 = 1 << 0;  // Error
const STATUS_DRQ: u8 = 1 << 3;  // Data Request Ready
const STATUS_DF: u8 = 1 << 5;   // Device Fault
#[allow(dead_code)]
const STATUS_RDY: u8 = 1 << 6;  // Drive Ready
const STATUS_BSY: u8 = 1 << 7;  // Drive Busy

/// How many bus-master transfers the measurement window covers.
///
/// WHY a window and not a print per transfer: a print per transfer would cost
/// the path it is measuring more than the measurement itself, because every
/// line leaves the guest through a serial port. A window of this many transfers
/// is long enough that the milliseconds it reports are worth reading.
const DMA_MEASUREMENT_WINDOW: u64 = 1024;

/// The smallest transfer the measurement calls a bulk transfer.
///
/// WHY there are two classes: the model read path moves the payload in large
/// windows, and the filesystem around it asks for single sectors. One rate
/// over both hides which of the two the time is going to.
const DMA_BULK_MIN_BYTES: usize = 32 * 1024;

/// The transfers the bus-master path has completed.
static DMA_TRANSFERS: AtomicU64 = AtomicU64::new(0);
/// The bytes those transfers moved.
static DMA_BYTES: AtomicU64 = AtomicU64::new(0);
/// The status reads the path spent waiting for the engine to stop.
static DMA_POLLS: AtomicU64 = AtomicU64::new(0);
/// The milliseconds the bulk transfers themselves took.
static DMA_BULK_MS: AtomicU64 = AtomicU64::new(0);
/// The bulk transfers completed.
static DMA_BULK_TRANSFERS: AtomicU64 = AtomicU64::new(0);
/// The bytes the bulk transfers moved.
static DMA_BULK_BYTES: AtomicU64 = AtomicU64::new(0);
/// The small transfers completed.
static DMA_SMALL_TRANSFERS: AtomicU64 = AtomicU64::new(0);
/// The milliseconds the small transfers themselves took.
static DMA_SMALL_MS: AtomicU64 = AtomicU64::new(0);
/// The millisecond stamp the current measurement window opened at.
static DMA_WINDOW_START_MS: AtomicU64 = AtomicU64::new(0);
/// The byte count the current measurement window opened at.
static DMA_WINDOW_START_BYTES: AtomicU64 = AtomicU64::new(0);
/// The status-read count the current measurement window opened at.
static DMA_WINDOW_START_POLLS: AtomicU64 = AtomicU64::new(0);
/// The bulk millisecond count the current measurement window opened at.
static DMA_WINDOW_START_BULK_MS: AtomicU64 = AtomicU64::new(0);
/// The small transfer count the current measurement window opened at.
static DMA_WINDOW_START_SMALL_TRANSFERS: AtomicU64 = AtomicU64::new(0);
/// The small millisecond count the current measurement window opened at.
static DMA_WINDOW_START_SMALL_MS: AtomicU64 = AtomicU64::new(0);
/// How many measurement windows have closed.
static DMA_WINDOWS: AtomicU64 = AtomicU64::new(0);

/// Records one completed bus-master transfer and reports the window's rate.
///
/// WHY this exists: the model read path moves the whole of a model file
/// through this path, and the only honest way to say what a transfer costs is
/// to count the transfers, the bytes, and the status reads that were spent
/// waiting for the engine, and to report the rate they add up to. Without the
/// poll count the rate says only that something is slow; with it, a slow
/// transfer is either waiting on the controller or moving bytes.
///
/// WHY the window's own clock: the milliseconds come from the device's clock,
/// so the number is the device's own time and not the host's.
fn record_dma_transfer(bytes: usize, polls: u32, elapsed_ms: u64) {
    let transfers = DMA_TRANSFERS.fetch_add(1, Ordering::Relaxed) + 1;
    DMA_BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
    DMA_POLLS.fetch_add(polls as u64, Ordering::Relaxed);
    let bulk = bytes >= DMA_BULK_MIN_BYTES;
    if bulk {
        DMA_BULK_MS.fetch_add(elapsed_ms, Ordering::Relaxed);
        DMA_BULK_TRANSFERS.fetch_add(1, Ordering::Relaxed);
        DMA_BULK_BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
    } else {
        DMA_SMALL_TRANSFERS.fetch_add(1, Ordering::Relaxed);
        DMA_SMALL_MS.fetch_add(elapsed_ms, Ordering::Relaxed);
    }
    if transfers % DMA_MEASUREMENT_WINDOW != 0 {
        return;
    }
    let now_ms = crate::interrupts::monotonic_ms();
    let bytes_so_far = DMA_BYTES.load(Ordering::Relaxed);
    let polls_so_far = DMA_POLLS.load(Ordering::Relaxed);
    let bulk_ms_so_far = DMA_BULK_MS.load(Ordering::Relaxed);
    let small_transfers_so_far = DMA_SMALL_TRANSFERS.load(Ordering::Relaxed);
    let small_ms_so_far = DMA_SMALL_MS.load(Ordering::Relaxed);
    let window_bytes = bytes_so_far - DMA_WINDOW_START_BYTES.swap(bytes_so_far, Ordering::Relaxed);
    let window_polls = polls_so_far - DMA_WINDOW_START_POLLS.swap(polls_so_far, Ordering::Relaxed);
    let window_bulk_ms = bulk_ms_so_far - DMA_WINDOW_START_BULK_MS.swap(bulk_ms_so_far, Ordering::Relaxed);
    let window_small_transfers =
        small_transfers_so_far - DMA_WINDOW_START_SMALL_TRANSFERS.swap(small_transfers_so_far, Ordering::Relaxed);
    let window_small_ms = small_ms_so_far - DMA_WINDOW_START_SMALL_MS.swap(small_ms_so_far, Ordering::Relaxed);
    let start_ms = DMA_WINDOW_START_MS.swap(now_ms, Ordering::Relaxed);
    let elapsed_ms = now_ms.saturating_sub(start_ms).max(1);
    let windows = DMA_WINDOWS.fetch_add(1, Ordering::Relaxed) + 1;
    if windows == 1 {
        // WHY the first window is not reported: it opens at the first transfer
        // and would carry every millisecond since boot, which is not the cost
        // of the transfers inside it.
        DMA_WINDOW_START_BYTES.store(bytes_so_far, Ordering::Relaxed);
        DMA_WINDOW_START_POLLS.store(polls_so_far, Ordering::Relaxed);
        DMA_WINDOW_START_BULK_MS.store(bulk_ms_so_far, Ordering::Relaxed);
        DMA_WINDOW_START_SMALL_TRANSFERS.store(small_transfers_so_far, Ordering::Relaxed);
        DMA_WINDOW_START_SMALL_MS.store(small_ms_so_far, Ordering::Relaxed);
        DMA_WINDOW_START_MS.store(now_ms, Ordering::Relaxed);
        return;
    }
    let mib = window_bytes as f64 / (1024.0 * 1024.0);
    let rate = mib / (elapsed_ms as f64 / 1000.0);
    let polls_per_transfer = window_polls as f64 / DMA_MEASUREMENT_WINDOW as f64;
    let bulk_rate = if window_bulk_ms > 0 {
        (window_bytes as f64 / (1024.0 * 1024.0)) / (window_bulk_ms as f64 / 1000.0)
    } else {
        0.0
    };
    crate::serial_println!(
        "[ATA] bus-master: {} transfers, {:.1} MiB in {} ms = {:.1} MiB/s, {:.1} status reads per transfer",
        DMA_MEASUREMENT_WINDOW,
        mib,
        elapsed_ms,
        rate,
        polls_per_transfer
    );
    crate::serial_println!(
        "[ATA] bus-master: bulk transfers ran in {} ms = {:.1} MiB/s; {} small transfers ran in {} ms; {} cached placements",
        window_bulk_ms,
        bulk_rate,
        window_small_transfers,
        window_small_ms,
        crate::storage::filesystem::cached_placement_count()
    );
    DMA_WINDOW_START_BYTES.store(bytes_so_far, Ordering::Relaxed);
    DMA_WINDOW_START_POLLS.store(polls_so_far, Ordering::Relaxed);
    DMA_WINDOW_START_BULK_MS.store(bulk_ms_so_far, Ordering::Relaxed);
    DMA_WINDOW_START_SMALL_TRANSFERS.store(small_transfers_so_far, Ordering::Relaxed);
    DMA_WINDOW_START_SMALL_MS.store(small_ms_so_far, Ordering::Relaxed);
    DMA_WINDOW_START_MS.store(now_ms, Ordering::Relaxed);
}

/// Primary ATA Controller Hardware Driver.
pub struct AtaDrive {
    data_port: Port<u16>,
    _error_port: PortReadOnly<u8>,
    sector_count_port: Port<u8>,
    lba_low_port: Port<u8>,
    lba_mid_port: Port<u8>,
    lba_high_port: Port<u8>,
    drive_head_port: Port<u8>,
    status_port: PortReadOnly<u8>,
    cmd_port: PortWriteOnly<u8>,
    _control_port: PortWriteOnly<u8>,
    alt_status_port: PortReadOnly<u8>,
    total_sectors: u32,
    model_name: String,
    is_master: bool,
    /// Whether this instance is a *presence probe* rather than a working disk.
    ///
    /// WHY a flag on the drive and not a flag on the caller: an empty IDE slot
    /// never asserts DRQ, and `wait_drq` spins ten million status reads before
    /// it says so. That is the right patience for a disk the OS is about to
    /// store on and the wrong patience for a device that is usually not there --
    /// every boot of a real phone would pay it. A probe waits a bounded number of
    /// reads and reports absence instead of timing out on the console, because a
    /// provisioning channel that was never attached is not a fault.
    probe_only: bool,
    /// Whether this drive has accepted the multi-sector commands, and whether
    /// that is known yet.
    ///
    /// WHY the answer is remembered: a drive that refuses the multi-sector
    /// command answers the refusal quickly, but a drive that simply never
    /// asserts DRQ for the second sector of the transfer makes the caller wait
    /// out the whole transfer patience. Remembering the refusal means the
    /// single-sector path is used from the second request onwards, and the
    /// guest is not paying a timeout on every read.
    multi_sector_reads: Option<bool>,
    /// The same, for writes.
    multi_sector_writes: Option<bool>,
    dma_writes: Option<bool>,
    consecutive_dma_write_timeouts: u8,
    /// Whether this drive has accepted a bus-master transfer, and whether that
    /// is known yet.
    ///
    /// WHY the answer is remembered: the bus-master engine belongs to the
    /// channel rather than to the drive, so a refusal from it is a statement
    /// about the controller and not about one disk. Remembering it means the
    /// data-port path is used from the next request onwards instead of the
    /// guest paying for another refused transfer on every read.
    dma_reads: Option<bool>,
    /// Consecutive bus-master read timeouts after DMA was confirmed working;
    /// falls back permanently to PIO after 3 consecutive timeouts.
    consecutive_dma_timeouts: u8,
    /// Whether the bus-master engine this driver instances serves this drive's
    /// channel.
    ///
    /// WHY the engine is bound to a channel and not to a drive: the engine and
    /// the descriptor table it reads belong to one channel (`BUS_MASTER` is
    /// discovered at the primary channel's half of the controller's bus-master
    /// window, and the secondary channel's half has no engine of its own here).
    /// A bus-master command issued on the secondary channel while the primary
    /// engine is armed leaves the secondary drive latched in a DMA-pending
    /// state: the drive waits for data movement its own channel never starts,
    /// and the IDE core then ignores every taskfile register write to it while
    /// it is "busy with the previous command". The reads that follow answer
    /// with the wrong bytes and the writes are swallowed while their DRQ
    /// handshake still passes -- a disk that reports success and holds nothing.
    /// The secondary channel is therefore program-controlled only, and this
    /// flag is what keeps its drives off the engine.
    bus_master_capable: bool,
}

impl AtaDrive {
    /// Creates and initializes the primary ATA controller for the master drive.
    pub fn new_primary_master() -> Self {
        Self {
            data_port: Port::new(ATA_DATA_PORT),
            _error_port: PortReadOnly::new(ATA_ERROR_PORT),
            sector_count_port: Port::new(ATA_SECTOR_COUNT_PORT),
            lba_low_port: Port::new(ATA_LBA_LOW_PORT),
            lba_mid_port: Port::new(ATA_LBA_MID_PORT),
            lba_high_port: Port::new(ATA_LBA_HIGH_PORT),
            drive_head_port: Port::new(ATA_DRIVE_HEAD_PORT),
            status_port: PortReadOnly::new(ATA_STATUS_CMD_PORT),
            cmd_port: PortWriteOnly::new(ATA_STATUS_CMD_PORT),
            _control_port: PortWriteOnly::new(ATA_CONTROL_PORT),
            alt_status_port: PortReadOnly::new(ATA_CONTROL_PORT),
            total_sectors: 0,
            model_name: String::new(),
            is_master: true,
            probe_only: false,
            multi_sector_reads: None,
            multi_sector_writes: None,
            dma_writes: None,
            consecutive_dma_write_timeouts: 0,
            dma_reads: None,
            consecutive_dma_timeouts: 0,
            // The primary channel is the channel `BUS_MASTER` serves.
            bus_master_capable: true,
        }
    }

    /// Creates and initializes the primary ATA controller for the slave drive.
    pub fn new_primary_slave() -> Self {
        Self {
            data_port: Port::new(ATA_DATA_PORT),
            _error_port: PortReadOnly::new(ATA_ERROR_PORT),
            sector_count_port: Port::new(ATA_SECTOR_COUNT_PORT),
            lba_low_port: Port::new(ATA_LBA_LOW_PORT),
            lba_mid_port: Port::new(ATA_LBA_MID_PORT),
            lba_high_port: Port::new(ATA_LBA_HIGH_PORT),
            drive_head_port: Port::new(ATA_DRIVE_HEAD_PORT),
            status_port: PortReadOnly::new(ATA_STATUS_CMD_PORT),
            cmd_port: PortWriteOnly::new(ATA_STATUS_CMD_PORT),
            _control_port: PortWriteOnly::new(ATA_CONTROL_PORT),
            alt_status_port: PortReadOnly::new(ATA_CONTROL_PORT),
            total_sectors: 0,
            model_name: String::new(),
            is_master: false,
            probe_only: false,
            multi_sector_reads: None,
            multi_sector_writes: None,
            dma_writes: None,
            consecutive_dma_write_timeouts: 0,
            dma_reads: None,
            consecutive_dma_timeouts: 0,
            // The primary channel is the channel `BUS_MASTER` serves.
            bus_master_capable: true,
        }
    }

    /// The staging channel: the master drive of the secondary ATA controller.
    ///
    /// WHY a drive of its own: the boot image and the data disk already hold both
    /// units of the primary channel, and a payload copied in from the host has to
    /// arrive on a disk that is not either of them -- one that provisioning can
    /// attach for a single run and detach forever after.
    ///
    /// WHY `is_probe` decides the patience: presence is established with bounded
    /// waits, because an empty slot never answers and a real phone boots without
    /// this disk attached. Once the slot has answered, the same drive is taken
    /// again with the ordinary patience, so a slow sector read on a drive that is
    /// genuinely there is never mistaken for absence.
    fn secondary(is_probe: bool) -> Self {
        Self {
            data_port: Port::new(ATA2_DATA_PORT),
            _error_port: PortReadOnly::new(ATA2_ERROR_PORT),
            sector_count_port: Port::new(ATA2_SECTOR_COUNT_PORT),
            lba_low_port: Port::new(ATA2_LBA_LOW_PORT),
            lba_mid_port: Port::new(ATA2_LBA_MID_PORT),
            lba_high_port: Port::new(ATA2_LBA_HIGH_PORT),
            drive_head_port: Port::new(ATA2_DRIVE_HEAD_PORT),
            status_port: PortReadOnly::new(ATA2_STATUS_CMD_PORT),
            cmd_port: PortWriteOnly::new(ATA2_STATUS_CMD_PORT),
            _control_port: PortWriteOnly::new(ATA2_CONTROL_PORT),
            alt_status_port: PortReadOnly::new(ATA2_CONTROL_PORT),
            total_sectors: 0,
            model_name: String::new(),
            // The drive/head byte selects the drive *within* the channel the
            // ports already chose, so the secondary master uses the same 0xA0 and
            // 0xE0 values the primary master does.
            is_master: true,
            probe_only: is_probe,
            multi_sector_reads: None,
            multi_sector_writes: None,
            dma_writes: None,
            consecutive_dma_write_timeouts: 0,
            dma_reads: None,
            consecutive_dma_timeouts: 0,
            // The secondary channel has no bus-master engine in this driver:
            // the one engine belongs to the primary channel, and a bus-master
            // command on this channel would latch the drive in a DMA-pending
            // state no engine will ever finish. See `bus_master_capable`.
            bus_master_capable: false,
        }
    }

    /// Probes the secondary channel's master for a staging drive, patiently.
    pub fn new_secondary_master_probe() -> Self {
        Self::secondary(true)
    }

    /// The secondary channel's master as a working disk.
    pub fn new_secondary_master() -> Self {
        Self::secondary(false)
    }

    /// Performs bus delay by reading the alternate status register 4 times (~400ns).
    fn delay_400ns(&mut self) {
        unsafe {
            let _ = self.alt_status_port.read();
            let _ = self.alt_status_port.read();
            let _ = self.alt_status_port.read();
            let _ = self.alt_status_port.read();
        }
    }

    /// Pulses SRST once so the drive starts from a known state.
    ///
    /// WHY this is not done per operation: the device control register bit 1
    /// is software reset, and holding it asserted keeps the whole channel in
    /// reset. Asserting it before every sector read/write (as this driver used
    /// to) makes each I/O depend on when the asynchronous reset is serviced;
    /// a command issued before it lands is aborted, DRQ never asserts, and the
    /// poll below spins until its timeout. The register is left at 0x00
    /// (SRST low, interrupts enabled) and no I/O path touches it again.
    fn soft_reset(&mut self) {
        unsafe {
            self._control_port.write(0x02);
            // ATA requires SRST to be held for at least 5us.
            for _ in 0..10_000 {
                core::hint::spin_loop();
            }
            self._control_port.write(0x00);
            // After SRST is released the device may stay busy for up to 2ms;
            // wait_not_busy polls the status register for that window.
            let _ = self.wait_not_busy();
        }
    }

    /// The most status polls a presence probe spends before calling the slot
    /// empty. A working disk waits ten million; an empty IDE slot answers nothing
    /// at all, so a probe has to stop early and say "absent" rather than spin for
    /// the whole patience a real transfer deserves.
    const PROBE_POLL_LIMIT: u32 = 200_000;
    /// The most status polls a transfer waits out before the operation fails.
    const TRANSFER_POLL_LIMIT: u32 = 10_000_000;

    /// Waits until the drive clears the BSY status bit with a timeout counter.
    fn wait_not_busy(&mut self) -> Result<u8, AtaError> {
        let limit = if self.probe_only { Self::PROBE_POLL_LIMIT } else { Self::TRANSFER_POLL_LIMIT };
        let mut timeout = limit;
        while timeout > 0 {
            let status = unsafe { self.status_port.read() };
            if (status & STATUS_BSY) == 0 {
                return Ok(status);
            }
            core::hint::spin_loop();
            timeout -= 1;
        }
        let status = unsafe { self.status_port.read() };
        // WHY a probe stays quiet: an empty slot is the normal state of the
        // staging channel, and a timeout line on the console for a disk that was
        // never attached reads like a failing drive.
        if !self.probe_only {
            crate::serial_println!("[ATA] wait_not_busy timed out, status={:#04X}", status);
        }
        Err(AtaError::Timeout)
    }

    /// Waits until the drive asserts DRQ (Data Request Ready) or returns an error.
    fn wait_drq(&mut self) -> Result<(), AtaError> {
        let limit = if self.probe_only { Self::PROBE_POLL_LIMIT } else { Self::TRANSFER_POLL_LIMIT };
        let mut timeout = limit;
        while timeout > 0 {
            let status = unsafe { self.status_port.read() };
            if (status & STATUS_ERR) != 0 {
                return Err(AtaError::ReadError);
            }
            if (status & STATUS_DF) != 0 {
                return Err(AtaError::DeviceFault);
            }
            if (status & STATUS_DRQ) != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
            timeout -= 1;
        }
        let status = unsafe { self.status_port.read() };
        if !self.probe_only {
            crate::serial_println!("[ATA] wait_drq timed out, status={:#04X}", status);
        }
        Err(AtaError::Timeout)
    }

    /// Selects the drive and programs the sector count and the LBA registers.
    ///
    /// WHY one helper: the multi-sector commands and the single-sector command
    /// address the same registers, and a transfer that programmed them
    /// differently from the single-sector path would be a second, subtly
    /// different addressing scheme in the same driver.
    fn program_transfer(&mut self, lba: u32, sectors: u32) {
        unsafe {
            let drive_head = (if self.is_master { 0xE0 } else { 0xF0 }) | ((lba >> 24) & 0x0F) as u8;
            self.drive_head_port.write(drive_head);
            self.delay_400ns();
            self.sector_count_port.write(sectors as u8);
            self.lba_low_port.write((lba & 0xFF) as u8);
            self.lba_mid_port.write(((lba >> 8) & 0xFF) as u8);
            self.lba_high_port.write(((lba >> 16) & 0xFF) as u8);
        }
    }

    /// Reads `sectors` sectors with one multi-sector command.
    ///
    /// WHY the per-sector handshake: a device that implements the multi-sector
    /// read command still hands the data over one sector at a time, dropping
    /// and re-asserting DRQ between them. Reading 16 sectors as one block of
    /// words would take the second sector's bytes while the drive was still
    /// asserting DRQ for the first.
    fn read_multiple_sectors(&mut self, lba: u32, sectors: u32, buffer: &mut [u8]) -> Result<(), AtaError> {
        unsafe {
            self.program_transfer(lba, sectors);
            self.cmd_port.write(CMD_READ_MULTIPLE_SECTORS);
            self.delay_400ns();
            for index in 0..sectors as usize {
                let status = self.wait_not_busy().map_err(map_block_error)?;
                if let Some(error) = ata_status_error(status) { return Err(error); }
                self.wait_drq().map_err(map_block_error)?;
                let base = index * SECTOR_SIZE;
                for word in 0..256 {
                    let value = self.data_port.read();
                    buffer[base + word * 2] = (value & 0xFF) as u8;
                    buffer[base + word * 2 + 1] = (value >> 8) as u8;
                }
            }
            let status = self.wait_not_busy().map_err(map_block_error)?;
            if let Some(error) = ata_status_error(status) { return Err(error); }
            Ok(())
        }
    }

    /// Writes `sectors` sectors with one multi-sector command.
    fn write_multiple_sectors(&mut self, lba: u32, sectors: u32, buffer: &[u8]) -> Result<(), AtaError> {
        unsafe {
            self.program_transfer(lba, sectors);
            self.cmd_port.write(CMD_WRITE_MULTIPLE_SECTORS);
            self.delay_400ns();
            for index in 0..sectors as usize {
                let status = self.wait_not_busy().map_err(map_block_error)?;
                if let Some(error) = ata_status_error(status) { return Err(error); }
                self.wait_drq().map_err(map_block_error)?;
                let base = index * SECTOR_SIZE;
                for word in 0..256 {
                    let value = (buffer[base + word * 2] as u16) | ((buffer[base + word * 2 + 1] as u16) << 8);
                    self.data_port.write(value);
                }
            }
            let status = self.wait_not_busy().map_err(map_block_error)?;
            if let Some(error) = ata_status_error(status) { return Err(error); }
            Ok(())
        }
    }

    /// Clears the error state a refused command left behind.
    ///
    /// WHY both registers are read: the status register holds the pending
    /// interrupt and the error register holds the reason. A drive that is asked
    /// for the next transfer while the previous error is still latched answers
    /// the next command with the old error, so the fallback would fail for a
    /// reason that has nothing to do with the data it is trying to read.
    fn clear_error_state(&mut self) {
        unsafe {
            let _ = self._error_port.read();
            let _ = self.status_port.read();
        }
    }

    /// Probes the drive using the ATA `IDENTIFY` command (0xEC).
    pub fn identify(&mut self) -> Result<(), AtaError> {
        unsafe {
            self.soft_reset();

            // Select drive: 0xA0 for Master, 0xB0 for Slave
            let select = if self.is_master { 0xA0 } else { 0xB0 };
            self.drive_head_port.write(select);
            self.delay_400ns();

            // Clear sector count and LBA ports
            self.sector_count_port.write(0);
            self.lba_low_port.write(0);
            self.lba_mid_port.write(0);
            self.lba_high_port.write(0);

            // Send IDENTIFY command
            self.cmd_port.write(CMD_IDENTIFY);
            self.delay_400ns();

            // Check if drive is present
            let status = self.status_port.read();
            if status == 0 || status == 0xFF {
                return Err(AtaError::DeviceNotFound);
            }

            // Wait for drive to become ready
            self.wait_not_busy()?;

            // Check for ATAPI/SATA non-standard devices (lba_mid != 0 or lba_high != 0)
            let mid = self.lba_mid_port.read();
            let high = self.lba_high_port.read();
            if mid != 0 || high != 0 {
                return Err(AtaError::DeviceNotFound);
            }

            // Wait for DRQ
            self.wait_drq()?;

            // Read 256 16-bit words (512 bytes) of identity data
            let mut id_data = [0u16; 256];
            for word in id_data.iter_mut() {
                *word = self.data_port.read();
            }

            // Word 60 and 61 contain total 28-bit LBA addressable sectors
            let lba_sectors = (id_data[60] as u32) | ((id_data[61] as u32) << 16);
            self.total_sectors = lba_sectors;

            // Words 27..47 contain the ASCII Model Name (byte-swapped pairs)
            let mut model_bytes = [0u8; 40];
            for i in 0..20 {
                let word = id_data[27 + i];
                model_bytes[i * 2] = (word >> 8) as u8;
                model_bytes[i * 2 + 1] = (word & 0xFF) as u8;
            }

            let raw_str = core::str::from_utf8(&model_bytes).unwrap_or("QEMU HARDDISK");
            self.model_name = String::from(raw_str.trim());

            Ok(())
        }
    }

    /// What the controller and the drive said when a bus-master transfer
    /// failed.
    ///
    /// WHY it is worth reporting: the two of them fail in different ways, and
    /// a failure that is only counted is a failure nobody can act on. The
    /// engine's status byte says whether the controller ever started the
    /// transfer and whether it faulted; the drive's status and error
    /// registers say whether the drive took the command at all.
    fn bus_master_diagnostics(&mut self, bus_master: &BusMaster) -> String {
        let engine = bus_master.status();
        let drive_status = unsafe { self.status_port.read() };
        let drive_error = unsafe { self._error_port.read() };
        let mut text = String::new();
        text.push_str(&alloc::format!(
            "engine status {:#04X}, drive status {:#04X}, drive error {:#04X}",
            engine, drive_status, drive_error
        ));
        text
    }

    /// Moves a block of sectors with one bus-master command.
    ///
    /// WHY the order of the steps: the engine has to be armed with the
    /// descriptor table before the command is issued, because the controller
    /// reads the table when the command arrives. The taskfile is programmed
    /// after the engine is armed and before the command, because a controller
    /// that is still busy with the previous transfer ignores writes to the
    /// command block.
    fn read_over_bus_master(
        &mut self,
        bus_master: &mut BusMaster,
        lba: u32,
        sectors: u32,
        buffer: &mut [u8],
    ) -> Result<(), BusMasterError> {
        // The beacon.
        //
        // WHY it is here: a bus-master transfer has a step that can block
        // inside the controller rather than in the driver, and when that
        // happens the driver is waiting on a command that will never answer.
        // The beacon says which step the guest was on when the silence
        // started, so the fault is located instead of guessed at.
        let beacon = bus_master.transfer_count();
        let transfer_started_ms = crate::interrupts::monotonic_ms();
        if beacon < 4 {
            crate::serial_println!(
                "[ATA] bus-master read {}: LBA {}, {} sectors, starting.",
                beacon, lba, sectors
            );
        }
        bus_master.begin(buffer.len())?;
        if beacon < 4 {
            crate::serial_println!("[ATA] bus-master read {}: armed.", beacon);
        }
        self.program_transfer(lba, sectors);
        unsafe {
            self.cmd_port.write(CMD_READ_DMA);
        }
        if beacon < 4 {
            crate::serial_println!("[ATA] bus-master read {}: issued.", beacon);
        }
        self.delay_400ns();

        // Wait for the engine to stop.
        //
        // WHY the drive's own status is watched as well: a command the drive
        // refuses leaves the engine armed and the transfer never finishes, so
        // waiting only for the engine would spend the whole patience on a
        // refusal the drive already reported.
        //
        // WHY the reads are counted: every one of them is a port access, and
        // under hardware acceleration a port access leaves the guest. The
        // count is what says whether a transfer is slow because the
        // controller is slow or because the guest spent its time watching.
        let mut polls = super::ata_dma::TRANSFER_POLL_LIMIT;
        let mut status_reads = 0u32;
        loop {
            if bus_master.reported_error() {
                return Err(BusMasterError::DeviceFault);
            }
            if !bus_master.is_running() {
                break;
            }
            let status = unsafe { self.status_port.read() };
            status_reads += 1;
            if status & (STATUS_ERR | STATUS_DF) != 0 {
                return Err(BusMasterError::DeviceFault);
            }
            core::hint::spin_loop();
            polls -= 1;
            if polls == 0 {
                return Err(BusMasterError::Timeout);
            }
        }

        // The drive's own status is the authority on whether the transfer
        // succeeded; the engine only knows whether it stopped.
        //
        // WHY this wait has its own, short bound rather than the data port's
        // long one: the engine has already said the transfer finished, so the
        // drive has only to stop asserting that it is busy, and a drive that
        // still is busy after the engine stopped is a drive that did not do
        // what the engine said it did. The data port's bound is for a drive
        // that has not answered at all, and under hardware acceleration every
        // one of those reads is a transition into the hypervisor, so spending
        // the long patience here would cost more than the data it was moving.
        let mut polls = super::ata_dma::TRANSFER_POLL_LIMIT;
        let status = loop {
            let status = unsafe { self.status_port.read() };
            status_reads += 1;
            if status & STATUS_BSY == 0 {
                break status;
            }
            core::hint::spin_loop();
            polls -= 1;
            if polls == 0 {
                return Err(BusMasterError::Timeout);
            }
        };
        if ata_status_error(status).is_some() {
            return Err(BusMasterError::DeviceFault);
        }
        bus_master.copy_out(buffer);
        let transfer_elapsed_ms = crate::interrupts::monotonic_ms().saturating_sub(transfer_started_ms);
        record_dma_transfer(buffer.len(), status_reads, transfer_elapsed_ms);
        if beacon < 4 || beacon % 256 == 0 {
            crate::serial_println!("[ATA] bus-master read {}: completed.", beacon);
        }
        Ok(())
    }

    /// Writes a block of sectors with one bus-master command.
    ///
    /// WHY the buffer is filled before the engine is armed: the controller
    /// reads the buffer once the command arrives, so the bytes it is supposed
    /// to write have to be there before the command is issued. The arm, the
    /// taskfile and the command then follow the same order the read takes,
    /// because a controller that is still busy with the previous transfer
    /// ignores writes to the command block.
    ///
    /// WHY the wait is the same wait: the engine stopping says the controller
    /// finished moving bytes, and the drive's own status is still the
    /// authority on whether the medium holds them.
    fn write_over_bus_master(
        &mut self,
        bus_master: &mut BusMaster,
        lba: u32,
        sectors: u32,
        buffer: &[u8],
    ) -> Result<(), BusMasterError> {
        if !bus_master.copy_in(buffer) {
            return Err(BusMasterError::TooLarge);
        }
        bus_master.begin(buffer.len())?;
        self.program_transfer(lba, sectors);
        unsafe {
            self.cmd_port.write(CMD_WRITE_DMA);
        }
        self.delay_400ns();

        let mut polls = super::ata_dma::TRANSFER_POLL_LIMIT;
        loop {
            if bus_master.reported_error() {
                return Err(BusMasterError::DeviceFault);
            }
            if !bus_master.is_running() {
                break;
            }
            let status = unsafe { self.status_port.read() };
            if status & (STATUS_ERR | STATUS_DF) != 0 {
                return Err(BusMasterError::DeviceFault);
            }
            core::hint::spin_loop();
            polls -= 1;
            if polls == 0 {
                return Err(BusMasterError::Timeout);
            }
        }
        let mut polls = super::ata_dma::TRANSFER_POLL_LIMIT;
        let status = loop {
            let status = unsafe { self.status_port.read() };
            if status & STATUS_BSY == 0 {
                break status;
            }
            core::hint::spin_loop();
            polls -= 1;
            if polls == 0 {
                return Err(BusMasterError::Timeout);
            }
        };
        if ata_status_error(status).is_some() {
            return Err(BusMasterError::DeviceFault);
        }
        Ok(())
    }
}

fn map_block_error(e: AtaError) -> BlockDeviceError {
    match e { AtaError::DeviceNotFound => BlockDeviceError::DeviceNotFound, AtaError::Timeout => BlockDeviceError::Timeout, AtaError::LbaOutOfRange => BlockDeviceError::LbaOutOfRange, _ => BlockDeviceError::DeviceFault }
}

fn ata_status_error(status: u8) -> Option<BlockDeviceError> {
    if (status & (STATUS_ERR | STATUS_DF)) != 0 {
        Some(BlockDeviceError::DeviceFault)
    } else {
        None
    }
}

/// The sector count one multi-sector command may carry for a buffer of `bytes`.
///
/// WHY the bound is a parameter and not a constant: the command programs the
/// count into an eight-bit register, and a count of zero means "256 sectors"
/// to the drive. The program-controlled command is limited to sixteen sectors
/// by the standard, while the bus-master command carries more. A buffer that
/// does not fit the transport's limit has to be refused, not truncated.
fn multi_sector_count(bytes: usize, max_sectors: usize) -> Option<u32> {
    if bytes == 0 || bytes % SECTOR_SIZE != 0 { return None; }
    let sectors = bytes / SECTOR_SIZE;
    if sectors > max_sectors { return None; }
    Some(sectors as u32)
}

impl BlockDevice for AtaDrive {
    fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
        let _channel = ATA_CHANNEL.lock();
        if self.total_sectors > 0 && lba >= self.total_sectors {
            return Err(BlockDeviceError::LbaOutOfRange);
        }

        // WHY the engine comes first: the data port moves a sector in two
        // hundred and fifty-six port reads, and under hardware acceleration
        // every one of those reads leaves the guest. The engine moves the same
        // sector in one command. The filesystem asks for single sectors when
        // it walks the inode table, and that walk is on the path every model
        // byte takes, so the difference is the difference between a model
        // read and a model read that crawls.
        //
        // WHY the channel is asked first: the engine serves one channel. A
        // drive on the other channel has no engine, and a bus-master command
        // issued for it would latch the drive in a DMA-pending state that no
        // engine will ever finish -- see `bus_master_capable`.
        if self.bus_master_capable && self.dma_reads != Some(false) {
            let mut engine = BUS_MASTER.lock();
            if let Some(bus_master) = engine.as_mut() {
                if bus_master.capacity() >= SECTOR_SIZE {
                    match self.read_over_bus_master(bus_master, lba, 1, buf) {
                        Ok(()) => {
                            if self.dma_reads.is_none() {
                                crate::serial_println!(
                                    "[ATA] this drive accepted the bus-master read command."
                                );
                            }
                            self.dma_reads = Some(true);
                            self.consecutive_dma_timeouts = 0;
                            return Ok(());
                        }
                        Err(error) => {
                            bus_master.stop();
                            let diagnostics = self.bus_master_diagnostics(bus_master);
                            self.clear_error_state();
                            if self.dma_reads.is_none() || !matches!(error, BusMasterError::Timeout) {
                                self.dma_reads = Some(false);
                            } else {
                                self.consecutive_dma_timeouts = self.consecutive_dma_timeouts.saturating_add(1);
                                if self.consecutive_dma_timeouts >= 3 {
                                    self.dma_reads = Some(false);
                                }
                            }
                            crate::serial_println!(
                                "[ATA] the bus-master read failed ({}; {}); using the data port.",
                                bus_master_error_text(error),
                                diagnostics,
                            );
                        }
                    }
                }
            }
        }

        unsafe {
            // Select Drive/Head with LBA mode enabled (0xE0 for Master, 0xF0 for Slave) + top 4 bits of LBA
            let drive_head = (if self.is_master { 0xE0 } else { 0xF0 }) | ((lba >> 24) & 0x0F) as u8;
            self.drive_head_port.write(drive_head);
            self.delay_400ns();
            self.wait_not_busy().map_err(map_block_error)?;

            // Write sector count = 1
            self.sector_count_port.write(1);

            // Write LBA registers
            self.lba_low_port.write((lba & 0xFF) as u8);
            self.lba_mid_port.write(((lba >> 8) & 0xFF) as u8);
            self.lba_high_port.write(((lba >> 16) & 0xFF) as u8);

            // Send READ SECTORS command
            self.cmd_port.write(CMD_READ_SECTORS);
            self.delay_400ns();

            // Wait for drive to process and assert DRQ
            self.wait_not_busy().map_err(map_block_error)?;
            self.wait_drq().map_err(map_block_error)?;

            // Read 256 16-bit words from Data port
            for i in 0..256 {
                let word = self.data_port.read();
                buf[i * 2] = (word & 0xFF) as u8;
                buf[i * 2 + 1] = (word >> 8) as u8;
            }
            let _ = self.status_port.read();

            Ok(())
        }
    }

    fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
        let _channel = ATA_CHANNEL.lock();
        if self.total_sectors > 0 && lba >= self.total_sectors {
            return Err(AtaError::LbaOutOfRange);
        }

        unsafe {
            // Select Drive/Head with LBA mode enabled (0xE0 for Master, 0xF0 for Slave) + top 4 bits of LBA
            let drive_head = (if self.is_master { 0xE0 } else { 0xF0 }) | ((lba >> 24) & 0x0F) as u8;
            self.drive_head_port.write(drive_head);
            self.delay_400ns();
            self.wait_not_busy().map_err(map_block_error)?;

            // Write sector count = 1
            self.sector_count_port.write(1);

            // Write LBA registers
            self.lba_low_port.write((lba & 0xFF) as u8);
            self.lba_mid_port.write(((lba >> 8) & 0xFF) as u8);
            self.lba_high_port.write(((lba >> 16) & 0xFF) as u8);

            // Send WRITE SECTORS command
            self.cmd_port.write(CMD_WRITE_SECTORS);
            self.delay_400ns();

            // Wait for drive to signal ready for data (DRQ)
            self.wait_not_busy().map_err(map_block_error)?;
            self.wait_drq().map_err(map_block_error)?;

            // Write 256 16-bit words to Data port
            for i in 0..256 {
                let word = (buf[i * 2] as u16) | ((buf[i * 2 + 1] as u16) << 8);
                self.data_port.write(word);
            }

            self.delay_400ns();
            self.wait_not_busy().map_err(map_block_error)?;
            let _ = self.status_port.read();

            Ok(())
        }
    }

    fn flush(&mut self) -> Result<(), BlockDeviceError> {
        let _channel = ATA_CHANNEL.lock();
        unsafe {
            let select = if self.is_master { 0xE0 } else { 0xF0 };
            self.drive_head_port.write(select);
            self.delay_400ns();
            let status = self.wait_not_busy().map_err(map_block_error)?;
            if let Some(error) = ata_status_error(status) {
                return Err(error);
            }
            self.cmd_port.write(CMD_CACHE_FLUSH);
            self.delay_400ns();
            let status = self.wait_not_busy().map_err(map_block_error)?;
            if let Some(error) = ata_status_error(status) {
                return Err(error);
            }
            Ok(())
        }
    }

    /// Reads several sectors with one command, falling back to the
    /// single-sector path when the drive refuses the command.
    ///
    /// WHY the fallback lives here and not in the caller: a drive that answers
    /// ERR or ABRT to the multi-sector command is a drive that can still be
    /// read one sector at a time, and reporting that as a disk failure would be
    /// a claim about the hardware that the hardware itself contradicts. The
    /// refusal is remembered, so the drive is asked once and the single-sector
    /// path is used from then on.
    fn read_multi_sector(&mut self, lba: u32, buffer: &mut [u8]) -> Result<bool, BlockDeviceError> {
        if self.multi_sector_reads == Some(false) {
            return Ok(false);
        }
        let Some(sectors) = multi_sector_count(buffer.len(), crate::storage::block::MAX_DMA_SECTORS) else {
            return Err(BlockDeviceError::InvalidBuffer);
        };
        if self.total_sectors > 0 {
            let end = lba.checked_add(sectors).ok_or(BlockDeviceError::LbaOutOfRange)?;
            if end > self.total_sectors { return Err(BlockDeviceError::LbaOutOfRange); }
        }

        // The bus-master engine moves the same bytes without the two hundred
        // and fifty-six data-port reads a sector costs, and under hardware
        // acceleration those reads are what the transfer is made of. A drive
        // on the channel the engine does not serve has no engine to ask
        // (`bus_master_capable`), and goes straight to the program-controlled
        // path below.
        if self.bus_master_capable && self.dma_reads != Some(false) {
            let _channel = ATA_CHANNEL.lock();
            let mut engine = BUS_MASTER.lock();
            if let Some(bus_master) = engine.as_mut() {
                if bus_master.capacity() >= buffer.len() {
                    match self.read_over_bus_master(bus_master, lba, sectors, buffer) {
                        Ok(()) => {
                            if self.dma_reads.is_none() {
                                crate::serial_println!(
                                    "[ATA] this drive accepted the bus-master read command."
                                );
                            }
                            self.dma_reads = Some(true);
                            self.consecutive_dma_timeouts = 0;
                            return Ok(true);
                        }
                        Err(error) => {
                            bus_master.stop();
                            let diagnostics = self.bus_master_diagnostics(bus_master);
                            self.clear_error_state();
                            if self.dma_reads.is_none() || !matches!(error, BusMasterError::Timeout) {
                                self.dma_reads = Some(false);
                            } else {
                                self.consecutive_dma_timeouts = self.consecutive_dma_timeouts.saturating_add(1);
                                if self.consecutive_dma_timeouts >= 3 {
                                    self.dma_reads = Some(false);
                                }
                            }
                            crate::serial_println!(
                                "[ATA] the bus-master read failed ({}; {}); using the data port.",
                                bus_master_error_text(error),
                                diagnostics,
                            );
                        }
                    }
                }
            }
        }

        // The program-controlled path carries at most sixteen sectors per
        // command, because that is what the standard's multi-sector command
        // allows. A request that is larger is split here rather than in the
        // caller, so the caller can ask for what the bus-master engine moves
        // and still have a working path when the engine is absent.
        let mut done = 0usize;
        while done < buffer.len() {
            let remaining = buffer.len() - done;
            let chunk_sectors = core::cmp::min(
                crate::storage::block::MAX_MULTI_SECTOR_TRANSFER,
                remaining / SECTOR_SIZE,
            );
            let chunk_len = chunk_sectors * SECTOR_SIZE;
            let chunk = &mut buffer[done..done + chunk_len];
            let chunk_lba = lba + (done / SECTOR_SIZE) as u32;
            if let Err(_) = self.read_multiple_sectors(chunk_lba, chunk_sectors as u32, chunk) {
                self.multi_sector_reads = Some(false);
                self.clear_error_state();
                crate::serial_println!(
                    "[ATA] this drive refused the multi-sector read command; using one sector per transfer."
                );
                return Ok(false);
            }
            done += chunk_len;
        }
        if self.multi_sector_reads.is_none() {
            crate::serial_println!(
                "[ATA] this drive accepted the multi-sector read command."
            );
        }
        self.multi_sector_reads = Some(true);
        Ok(true)
    }

    /// Writes several sectors with one command, falling back to the
    /// single-sector path when the drive refuses the command.
    ///
    /// WHY the fallback is safe here: every sector of the request carries the
    /// same bytes, so writing them again after a failed multi-sector command
    /// leaves the medium holding either the old content or the new content --
    /// the interrupted command may have written some of them, and the fallback
    /// rewrites all of them with the same data.
    fn write_multi_sector(&mut self, lba: u32, buffer: &[u8]) -> Result<bool, BlockDeviceError> {
        let _channel = ATA_CHANNEL.lock();
        if self.multi_sector_writes == Some(false) {
            return Ok(false);
        }
        let Some(sectors) =
            multi_sector_count(buffer.len(), crate::storage::block::MAX_DMA_SECTORS)
        else {
            return Err(BlockDeviceError::InvalidBuffer);
        };
        if self.total_sectors > 0 {
            let end = lba.checked_add(sectors).ok_or(BlockDeviceError::LbaOutOfRange)?;
            if end > self.total_sectors { return Err(BlockDeviceError::LbaOutOfRange); }
        }

        // The bus-master engine moves the same bytes without the two hundred
        // and fifty-six data-port writes a sector costs, and a payload the
        // device writes whole pays that per sector. A drive on the channel the
        // engine does not serve has no engine to ask (`bus_master_capable`),
        // and a bus-master write issued for it would latch the drive in a
        // DMA-pending state whose data the engine never moves.
        if self.bus_master_capable && self.dma_writes != Some(false) {
            let mut engine = BUS_MASTER.lock();
            if let Some(bus_master) = engine.as_mut() {
                if bus_master.capacity() >= buffer.len() {
                    match self.write_over_bus_master(bus_master, lba, sectors, buffer) {
                        Ok(()) => {
                            if self.dma_writes.is_none() {
                                crate::serial_println!(
                                    "[ATA] this drive accepted the bus-master write command."
                                );
                            }
                            self.dma_writes = Some(true);
                            self.consecutive_dma_write_timeouts = 0;
                            return Ok(true);
                        }
                        Err(error) => {
                            bus_master.stop();
                            let diagnostics = self.bus_master_diagnostics(bus_master);
                            self.clear_error_state();
                            if self.dma_writes.is_none()
                                || !matches!(error, BusMasterError::Timeout)
                            {
                                self.dma_writes = Some(false);
                            } else {
                                self.consecutive_dma_write_timeouts =
                                    self.consecutive_dma_write_timeouts.saturating_add(1);
                                if self.consecutive_dma_write_timeouts >= 3 {
                                    self.dma_writes = Some(false);
                                }
                            }
                            crate::serial_println!(
                                "[ATA] the bus-master write failed ({}; {}); using the data port.",
                                bus_master_error_text(error),
                                diagnostics,
                            );
                        }
                    }
                }
            }
        }

        // The program-controlled path carries at most sixteen sectors per
        // command, because that is what the standard's multi-sector command
        // allows. A request that is larger is split here rather than in the
        // caller, so the caller can ask for what the bus-master engine moves
        // and still have a working path when the engine is absent.
        let mut done = 0usize;
        while done < buffer.len() {
            let remaining = buffer.len() - done;
            let chunk_sectors = core::cmp::min(
                crate::storage::block::MAX_MULTI_SECTOR_TRANSFER,
                remaining / SECTOR_SIZE,
            );
            let chunk_len = chunk_sectors * SECTOR_SIZE;
            let chunk = &buffer[done..done + chunk_len];
            let chunk_lba = lba + (done / SECTOR_SIZE) as u32;
            if self.write_multiple_sectors(chunk_lba, chunk_sectors as u32, chunk).is_err() {
                self.multi_sector_writes = Some(false);
                self.clear_error_state();
                crate::serial_println!(
                    "[ATA] this drive refused the multi-sector write command; using one sector per transfer."
                );
                return Ok(false);
            }
            done += chunk_len;
        }
        if self.multi_sector_writes.is_none() {
            crate::serial_println!("[ATA] this drive accepted the multi-sector write command.");
        }
        self.multi_sector_writes = Some(true);
        Ok(true)
    }

    fn sector_count(&self) -> u32 {
        self.total_sectors
    }

    /// The sectors one read command moves when the bus-master engine is there.
    ///
    /// WHY the engine decides this: the bus-master command carries more
    /// sectors than the standard's program-controlled command allows, and the
    /// engine's bounce buffer is what has to hold the transfer. A machine with
    /// no engine gets the standard's sixteen sectors, and a machine whose
    /// engine failed a transfer still gets a working path because the
    /// program-controlled path splits a larger request.
    fn preferred_read_sectors(&self) -> usize {
        // WHY the drive's channel decides: the window below is the engine's,
        // and a drive on the channel the engine does not serve never moves a
        // byte through it -- its one-command window is the program-controlled
        // multi-sector limit the trait's default answers with.
        if !self.bus_master_capable {
            return crate::storage::block::MAX_MULTI_SECTOR_TRANSFER;
        }
        let engine = BUS_MASTER.lock();
        match engine.as_ref() {
            Some(bus_master) => core::cmp::min(
                bus_master.capacity() / SECTOR_SIZE,
                crate::storage::block::MAX_DMA_SECTORS,
            ),
            None => crate::storage::block::MAX_MULTI_SECTOR_TRANSFER,
        }
    }

    fn preferred_write_sectors(&self) -> usize {
        // WHY this is the same window the read moves: the engine's buffer is
        // the bound in both directions, and a write that moves sixty-four
        // kibibytes in one command costs the guest a quarter of the setup of
        // one that moves sixteen.
        self.preferred_read_sectors()
    }

    fn model(&self) -> &str {
        if self.model_name.is_empty() {
            "QEMU ATA HARDDISK"
        } else {
            &self.model_name
        }
    }
}

/// Global synchronized ATA controller instance for boot disk.
pub static ATA_BOOT: Mutex<Option<AtaDrive>> = Mutex::new(None);

/// Global synchronized ATA controller instance for persistent storage.
pub static ATA_PRIMARY: Mutex<Option<AtaDrive>> = Mutex::new(None);

/// The primary channel's bus-master engine.
///
/// WHY it is one engine for the whole channel and not one per drive: the
/// engine and the descriptor table it reads belong to the channel, so two
/// drives on the channel cannot each have one.
static BUS_MASTER: Mutex<Option<BusMaster>> = Mutex::new(None);

/// The primary channel's command and status registers.
///
/// WHY the channel is what has to be exclusive and not the drive: those
/// registers belong to the channel, and the bus-master window belongs to it
/// too. Two drives transferring at once would program each other's taskfile,
/// so the channel is the unit that has to be exclusive.
static ATA_CHANNEL: Mutex<()> = Mutex::new(());

/// The name a bus-master failure is reported under.
fn bus_master_error_text(error: BusMasterError) -> &'static str {
    match error {
        BusMasterError::Unavailable => "no bus-master engine",
        BusMasterError::TooLarge => "the transfer does not fit the engine's buffer",
        BusMasterError::DeviceFault => "the controller reported an error",
        BusMasterError::Timeout => "the controller never finished the transfer",
    }
}

/// Secondary ATA channel master drive.
///
/// NOTE on platform topology and VFS provisioning truth: in canonical QEMU
/// instances (`emulator/server.py`), only primary master (`ATA_BOOT` on `ide.0,unit=0`)
/// and primary slave (`ATA_PRIMARY` on `ide.0,unit=1`) are attached. The secondary
/// channel (`ide.1`) has no physical disk attached, so `probe_staging_channel()`
/// consistently finds no device (`None`). Model provisioning in InterOS operates
/// directly via `ATA_PRIMARY` using host-prepared InterFS images (via `tools/model_provisioning.py`),
/// imported at boot via `kernel/src/fs/vfs.rs:import_provisioned_models()`. This secondary
/// staging drive handle is preserved for physical secondary-channel controller hardware,
/// but is unattached in standard QEMU emulation.
pub static ATA_STAGING: Mutex<Option<AtaDrive>> = Mutex::new(None);

/// Initializes and probes the ATA hard drives.
/// If a dedicated secondary drive (Primary Slave) is present, it is mounted
/// as the persistent storage disk (ATA_PRIMARY), separating persistent state
/// from the read-only boot image on Primary Master (ATA_BOOT).
/// If no secondary drive is detected, falls back to Primary Master.
pub fn init() -> Result<(), AtaError> {
    // The bus-master engine is set up before the drives are, because a drive
    // that is identified over the data port can still be read over the engine.
    match BusMaster::discover() {
        Some(bus_master) => {
            crate::serial_println!(
                "[ATA] bus-master engine online at I/O {:04x}, {} byte buffer.",
                bus_master.base(),
                bus_master.capacity(),
            );
            *BUS_MASTER.lock() = Some(bus_master);
        }
        None => {
            crate::serial_println!(
                "[ATA] no bus-master engine on this controller; reads will use the data port."
            );
        }
    }

    let mut master = AtaDrive::new_primary_master();
    let master_found = master.identify().is_ok();
    if master_found {
        *ATA_BOOT.lock() = Some(master);
    }

    let mut slave = AtaDrive::new_primary_slave();
    let slave_found = slave.identify().is_ok();

    probe_staging_channel();

    if slave_found {
        *ATA_PRIMARY.lock() = Some(slave);
        Ok(())
    } else if master_found {
        // Fallback: use master as storage disk if slave is not attached
        let mut master_primary = AtaDrive::new_primary_master();
        master_primary.identify()?;
        *ATA_PRIMARY.lock() = Some(master_primary);
        Ok(())
    } else {
        Err(AtaError::DeviceNotFound)
    }
}

/// Looks once, patiently-but-boundedly, for a staging disk on the secondary
/// channel and keeps it if it answers.
///
/// WHY the answer is silent when nothing is there: a device that has never been
/// provisioned is the ordinary case, and a console line for it on every boot
/// trains anyone reading the log to ignore the lines that matter. When a disk
/// *is* there, provisioning is about to spend minutes on it, so the fact it was
/// seen belongs on the console.
fn probe_staging_channel() {
    let mut probe = AtaDrive::new_secondary_master_probe();
    if probe.identify().is_err() {
        return;
    }
    // Re-identify without the probe's impatience, so the disk the OS is about to
    // read six hundred thousand sectors from is held to the same patience as any
    // other drive.
    let mut staging = AtaDrive::new_secondary_master();
    if staging.identify().is_err() {
        return;
    }
    let sectors = staging.sector_count();
    let model = String::from(staging.model());
    crate::serial_println!("[ATA] staging channel: model '{}' online, {} sectors.", model, sectors);
    *ATA_STAGING.lock() = Some(staging);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_probe_configures_probe_patience_and_secondary_master() {
        let probe = AtaDrive::new_secondary_master_probe();
        assert!(probe.is_master);
        assert!(probe.probe_only);
    }

    #[test]
    fn staging_working_drive_is_not_probe_only() {
        let working = AtaDrive::new_secondary_master();
        assert!(working.is_master);
        assert!(!working.probe_only);
    }

    #[test]
    fn the_bus_master_engine_belongs_to_the_primary_channel_alone() {
        // The engine and the descriptor table it reads belong to one channel,
        // and the driver instances one engine on the primary channel. A drive
        // on the secondary channel must never be asked to issue a bus-master
        // command: the drive would latch in a DMA-pending state no engine will
        // ever finish, and the IDE core would ignore its taskfile writes from
        // then on.
        assert!(AtaDrive::new_primary_master().bus_master_capable);
        assert!(AtaDrive::new_primary_slave().bus_master_capable);
        assert!(!AtaDrive::new_secondary_master_probe().bus_master_capable);
        assert!(!AtaDrive::new_secondary_master().bus_master_capable);
    }

    #[test]
    fn a_secondary_drive_answers_with_the_program_controlled_window() {
        // A drive with no engine of its own moves one program-controlled
        // command's worth of sectors, not the engine's larger window.
        let working = AtaDrive::new_secondary_master();
        assert_eq!(
            working.preferred_read_sectors(),
            crate::storage::block::MAX_MULTI_SECTOR_TRANSFER
        );
        assert_eq!(
            working.preferred_write_sectors(),
            crate::storage::block::MAX_MULTI_SECTOR_TRANSFER
        );
    }

    #[test]
    fn staging_poll_limits_are_honest_and_bounded() {
        assert_eq!(AtaDrive::PROBE_POLL_LIMIT, 200_000);
        assert_eq!(AtaDrive::TRANSFER_POLL_LIMIT, 10_000_000);
        assert!(AtaDrive::PROBE_POLL_LIMIT < AtaDrive::TRANSFER_POLL_LIMIT);
    }

    #[test]
    fn cache_flush_status_errors_are_not_treated_as_success() {
        assert_eq!(ata_status_error(STATUS_ERR), Some(BlockDeviceError::DeviceFault));
        assert_eq!(ata_status_error(STATUS_DF), Some(BlockDeviceError::DeviceFault));
        assert_eq!(ata_status_error(STATUS_RDY | STATUS_DRQ), None);
    }

    #[test]
    fn a_multi_sector_request_is_bounded_by_the_transport_limit() {
        assert_eq!(multi_sector_count(SECTOR_SIZE, crate::storage::block::MAX_MULTI_SECTOR_TRANSFER), Some(1));
        assert_eq!(multi_sector_count(SECTOR_SIZE * 16, crate::storage::block::MAX_MULTI_SECTOR_TRANSFER), Some(16));
        assert_eq!(multi_sector_count(SECTOR_SIZE * 17, crate::storage::block::MAX_MULTI_SECTOR_TRANSFER), None);
        assert_eq!(multi_sector_count(0, crate::storage::block::MAX_MULTI_SECTOR_TRANSFER), None);
        assert_eq!(multi_sector_count(SECTOR_SIZE + 1, crate::storage::block::MAX_MULTI_SECTOR_TRANSFER), None);
    }

    #[test]
    fn the_bus_master_path_carries_more_sectors_than_the_program_controlled_one() {
        let dma = crate::storage::block::MAX_DMA_SECTORS;
        let program_controlled = crate::storage::block::MAX_MULTI_SECTOR_TRANSFER;
        assert_eq!(multi_sector_count(SECTOR_SIZE * dma, dma), Some(dma as u32));
        assert_eq!(multi_sector_count(SECTOR_SIZE * dma, program_controlled), None);
        assert!(dma > program_controlled);
    }
}
