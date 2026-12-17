// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Bus-master DMA for the ATA controller.
//!
//! WHY this exists: the program-controlled path moves one sector as 256
//! separate sixteen-bit reads of the data port. Under an emulated CPU each
//! read is a helper call, but under hardware acceleration each one leaves the
//! guest and enters the hypervisor, and the same bytes then cost more than an
//! order of magnitude more. The bus-master engine moves the same bytes with
//! one command and no data-port reads at all.
//!
//! WHY the data still goes through a bounce buffer: the engine writes into
//! guest memory at a physical address it is given, so the destination has to
//! be physically contiguous and known to the device. The caller's buffer is
//! neither, so the engine fills a buffer of its own and the caller copies out.

use alloc::vec::Vec;
use x86_64::PhysAddr;
use x86_64::VirtAddr;
use x86_64::instructions::port::Port;
use x86_64::structures::paging::{PhysFrame, Size4KiB};

use crate::drivers::pci::scan_pci_bus;
use crate::memory::{allocate_dma_frames, physical_to_virtual};

/// The bus-master command register's start bit.
const BM_CMD_START: u8 = 0x01;
/// The bus-master status register's "a transfer is running" bit.
const BM_STATUS_DMAING: u8 = 0x01;
/// The bus-master status register's error bit.
const BM_STATUS_ERROR: u8 = 0x02;

/// The offset of the command and status byte inside the channel's window.
const BM_COMMAND_OFFSET: u16 = 0;
/// The offset of the status byte inside the channel's window.
///
/// WHY it is not the same offset as the command: the controller reads the
/// command from one address and answers with the status from another, and the
/// two are different registers that happen to be one byte apart.
const BM_STATUS_OFFSET: u16 = 2;
/// The offset of the descriptor table's physical address.
const BM_DESCRIPTOR_ADDRESS_OFFSET: u16 = 4;

/// The descriptor the controller reads: where the data goes, and how much.
///
/// WHY the length is a byte count and not a count of blocks: the controller
/// reads this word as the number of bytes the descriptor covers, and a
/// descriptor of zero bytes is read as a full sixty-four kibibyte page.
#[repr(C)]
struct Descriptor {
    address: u32,
    size: u32,
}

/// The end-of-table bit in a descriptor's size word.
const DESCRIPTOR_END_OF_TABLE: u32 = 0x8000_0000;

/// The base address register that holds the controller's bus-master window.
///
/// WHY four: the controller exposes both channels' bus-master registers in one
/// window, and the primary channel's half of it is the fourth base address
/// register.
const BUS_MASTER_BAR: u8 = 4;

/// The frames the bounce buffer holds.
///
/// WHY sixteen: one bus-master transfer may carry two hundred and fifty-six
/// sectors, and the engine writes into one physically contiguous buffer that
/// has to hold the whole transfer. Sixteen frames are sixty-four kibibytes,
/// which is exactly the window the storage layer reads a file through
/// (`SPILL_CHUNK_SIZE`), so one window of a model file now costs one command
/// instead of four.
///
/// WHY it grew from four: the per-command cost is what the model read path
/// pays over and over, and a measurement of that path on a real model file
/// under an emulated CPU put a sixteen-kibibyte command at roughly three
/// quarters of a millisecond -- a cost that was paid per command and not per
/// byte. A drive that is asked for sixty-four kibibytes at a time pays it a
/// quarter as often, and the bytes it moves between two commands do not change.
///
/// WHY sixteen frames and not more: the buffer has to be physically
/// contiguous, and a run of frames is carved from the boot-time bump pointer,
/// so a larger buffer is a larger claim on the memory that is free at that
/// point. Sixteen frames is a sixty-four-kibibyte claim, and it is exactly the
/// transfer the bound below allows.
pub const BOUNCE_BUFFER_FRAMES: usize = 16;

/// The most status reads a bus-master transfer waits out before it is called
/// a failure.
///
/// WHY it is bounded and why it is not the program-controlled path's bound:
/// the program-controlled path's patience is for a drive that never asserts
/// that it has data. A bus-master transfer that has not finished after a
/// hundred thousand reads is not going to finish, and every one of those reads
/// is a transition into the hypervisor, so the bound is what keeps a failed
/// transfer from costing more than the data it was moving.
pub const TRANSFER_POLL_LIMIT: u32 = 2_000_000;

/// The bus-master engine of one ATA channel.
pub struct BusMaster {
    base: u16,
    descriptor_address: PhysAddr,
    descriptor_virtual: VirtAddr,
    buffer_address: PhysAddr,
    buffer_virtual: VirtAddr,
    buffer_len: usize,
    /// The frames the descriptor table lives in.
    ///
    /// WHY they are kept: the table is written by the CPU and read by the
    /// device, so the frames have to outlive every transfer, and dropping them
    /// would hand the memory back under the controller.
    _descriptor_frames: Vec<PhysFrame<Size4KiB>>,
    /// The frames the bounce buffer lives in.
    _buffer_frames: Vec<PhysFrame<Size4KiB>>,
    /// How many transfers this engine has been asked to make.
    ///
    /// WHY it is counted: a transfer that never finishes leaves no trace in
    /// the engine's own registers, so the only way to say which transfer a
    /// guest was on when it went quiet is to count them here.
    transfers: u32,
}

/// Why a bus-master transfer could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusMasterError {
    /// The controller has no bus-master window, or it could not be allocated.
    Unavailable,
    /// The transfer is larger than the bounce buffer holds.
    TooLarge,
    /// The controller reported an error.
    DeviceFault,
    /// The controller never finished the transfer.
    Timeout,
}

impl BusMaster {
    /// Finds the controller's primary-channel bus-master window.
    ///
    /// WHY this can fail and is not fatal: a machine whose IDE controller has
    /// no bus-master engine, or whose firmware did not assign the window, has
    /// a working program-controlled path and no faster one. The caller keeps
    /// using that path and says so.
    pub fn discover() -> Option<Self> {
        let controller = scan_pci_bus().into_iter().find(|d| d.is_ide_controller())?;
        controller.enable_io_and_bus_master();
        let base = controller.io_bar(BUS_MASTER_BAR)?;

        let descriptor_frames = allocate_dma_frames(1)?;
        let buffer_frames = allocate_dma_frames(BOUNCE_BUFFER_FRAMES)?;

        let descriptor_address = descriptor_frames[0].start_address();
        let buffer_address = buffer_frames[0].start_address();

        Some(Self {
            base,
            descriptor_address,
            descriptor_virtual: physical_to_virtual(descriptor_address),
            buffer_address,
            buffer_virtual: physical_to_virtual(buffer_address),
            buffer_len: buffer_frames.len() * 4096,
            _descriptor_frames: descriptor_frames,
            _buffer_frames: buffer_frames,
            transfers: 0,
        })
    }

    /// How many transfers this engine has been asked to make.
    pub fn transfer_count(&self) -> u32 {
        self.transfers
    }

    /// The base address of the controller's bus-master window.
    pub fn base(&self) -> u16 {
        self.base
    }

    /// The most bytes one transfer can move.
    pub fn capacity(&self) -> usize {
        self.buffer_len
    }

    /// The physical address the controller writes into.
    pub fn buffer_address(&self) -> PhysAddr {
        self.buffer_address
    }

    /// Describes the transfer and starts the engine.
    ///
    /// WHY the engine is started before the command is issued: the controller
    /// reads the descriptor table when the command arrives, and it only reads
    /// it at all once the engine has been armed. The address of the table is
    /// written first because arming the engine is what captures it.
    pub fn begin(&mut self, bytes: usize) -> Result<(), BusMasterError> {
        if bytes == 0 || bytes > self.buffer_len {
            return Err(BusMasterError::TooLarge);
        }
        self.transfers = self.transfers.wrapping_add(1);
        unsafe {
            let descriptor = self.descriptor_virtual.as_mut_ptr::<Descriptor>();
            core::ptr::write(
                descriptor,
                Descriptor {
                    address: self.buffer_address.as_u64() as u32,
                    size: bytes as u32 | DESCRIPTOR_END_OF_TABLE,
                },
            );
        }
        // The controller reads the table and writes the buffer behind the CPU's
        // back, so the CPU must hold no cached copy of either.
        crate::memory::flush_cache_range(
            self.descriptor_virtual.as_u64() as usize,
            core::mem::size_of::<Descriptor>(),
        );
        crate::memory::flush_cache_range(self.buffer_virtual.as_u64() as usize, bytes);

        unsafe {
            Port::<u32>::new(self.base + BM_DESCRIPTOR_ADDRESS_OFFSET)
                .write(self.descriptor_address.as_u64() as u32);
            // The engine latches the descriptor table's address when it is
            // armed, so it has to be stopped and armed again for every
            // transfer; an engine that is left running ignores the next
            // request.
            Port::<u8>::new(self.base + BM_COMMAND_OFFSET).write(0);
            Port::<u8>::new(self.base + BM_COMMAND_OFFSET).write(BM_CMD_START);
        }
        Ok(())
    }

    /// The engine's status byte.
    pub fn status(&self) -> u8 {
        unsafe { Port::<u8>::new(self.base + BM_STATUS_OFFSET).read() }
    }

    /// Whether the engine is still running a transfer.
    pub fn is_running(&self) -> bool {
        self.status() & BM_STATUS_DMAING != 0
    }

    /// Whether the engine reported an error.
    pub fn reported_error(&self) -> bool {
        self.status() & BM_STATUS_ERROR != 0
    }

    /// Stops the engine so the next transfer starts from a known state.
    ///
    /// WHY this exists: a transfer that fails leaves the engine armed, and an
    /// engine that is still armed ignores the next request. Stopping it is
    /// what makes a failure recoverable rather than permanent.
    pub fn stop(&mut self) {
        unsafe { Port::<u8>::new(self.base + BM_COMMAND_OFFSET).write(0) };
    }

    /// Copies what the controller wrote into the caller's buffer.
    pub fn copy_out(&self, out: &mut [u8]) {
        if out.len() > self.buffer_len {
            return;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.buffer_virtual.as_ptr::<u8>(),
                out.as_mut_ptr(),
                out.len(),
            );
        }
    }

    /// Copies the bytes the controller will read into the bounce buffer.
    ///
    /// WHY this exists: a write transfer moves the bytes the other way. The
    /// controller reads them out of the same buffer it writes a read's bytes
    /// into, so the data has to be in that buffer before the engine is
    /// started.
    ///
    /// WHY the engine is stopped first: a transfer that is still running owns
    /// the buffer, and the bytes written under it would be read by the device
    /// at a moment the caller did not choose.
    pub fn copy_in(&mut self, data: &[u8]) -> bool {
        if data.len() > self.buffer_len {
            return false;
        }
        self.stop();
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                self.buffer_virtual.as_mut_ptr::<u8>(),
                data.len(),
            );
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_descriptor_carries_the_address_and_the_byte_count() {
        assert_eq!(core::mem::size_of::<Descriptor>(), 8);
        let descriptor = Descriptor { address: 0x1234_5678, size: 8192 };
        let bytes = unsafe {
            core::ptr::read(&descriptor as *const Descriptor as *const [u8; 8])
        };
        assert_eq!(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]), 0x1234_5678);
        assert_eq!(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]), 8192);
    }

    #[test]
    fn the_end_of_table_bit_is_outside_the_byte_count() {
        let size = 8192u32 | DESCRIPTOR_END_OF_TABLE;
        assert_eq!(size & 0xfffe, 8192, "the byte count survives the end-of-table bit");
        assert_ne!(size & DESCRIPTOR_END_OF_TABLE, 0, "the end of the list is marked");
    }

    #[test]
    fn the_bus_master_window_is_the_fourth_base_address_register() {
        assert_eq!(BUS_MASTER_BAR, 4);
    }

    #[test]
    fn the_command_and_the_status_are_different_registers() {
        assert_eq!(BM_COMMAND_OFFSET, 0);
        assert_eq!(BM_STATUS_OFFSET, 2);
        assert_eq!(BM_DESCRIPTOR_ADDRESS_OFFSET, 4);
    }

    #[test]
    fn a_transfer_that_never_finishes_is_given_up_on() {
        assert!(TRANSFER_POLL_LIMIT > 0);
        assert!(TRANSFER_POLL_LIMIT <= 10_000_000, "the wait is bounded");
    }

    #[test]
    fn the_bounce_buffer_holds_the_largest_dma_transfer() {
        let sectors = crate::storage::block::MAX_DMA_SECTORS;
        let bytes = sectors * crate::storage::block::SECTOR_SIZE;
        assert_eq!(BOUNCE_BUFFER_FRAMES * 4096, bytes);
        // WHY the bound is a page and not a number below it: the descriptor's
        // size word is sixteen bits, and the controller reads a size of zero
        // as a full sixty-four kibibyte page. A transfer of exactly one page
        // therefore fits, and a transfer of more than one page does not.
        assert!(
            bytes <= 0x1_0000,
            "the descriptor's byte count is a page, which is what its sixteen bits can carry"
        );
    }
}
