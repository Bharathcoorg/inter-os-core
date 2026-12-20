// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The durable, block-device-backed A/B slot store.
//!
//! WHAT IS ON THE MEDIA, in plain words, for the geometry the x86 QEMU phone
//! uses (`x86_phone_ota_region`):
//!
//! ```text
//!   LBA 2048    metadata copy A   (one sector: state + generation + digest)
//!   LBA 2049    metadata copy B   (one sector: state + generation + digest)
//!   LBA 2050    slot A header     (one sector: image length + image digest)
//!   LBA 2051..  slot A image      (up to 49152 sectors = 24 MiB)
//!   LBA 51203   slot B header
//!   LBA 51204.. slot B image      (up to 49152 sectors = 24 MiB)
//! ```
//!
//! WHY THESE NUMBERS ARE THE ONES `X86_PHONE_OTA_SLOT_SECTORS` PRODUCES, and not
//! a table somebody remembers: slot B's header sits at 2050 + 1 + 49152 = 51203,
//! which is what `Layout::at` computes. The table carried 32768 sectors / 16 MiB
//! and LBA 34819 for years after the constant became `48 * 1024`, and every number
//! in it was wrong while the code around it was right.
//!
//! The same shape holds at any other base or slot size -- `Layout::at` is the
//! only place the numbers are computed -- but the numbers themselves are named
//! once, here, so the host tool, the kernel and the guest read the same
//! geometry instead of three literals that can drift apart.
//!
//! The qemu-virt boards (AArch64 and RISC-V 64) carry their OTA region
//! (`qemu_virt_ota_region`) on the *same* virtio-blk data device as the
//! kernel-core journal, so that geometry is placed in the gap between the
//! canonical data-disk reservations and the journal's tail-anchored
//! footprint. The constants cite the extents that placement was chosen
//! against; the x86 region, by contrast, is written on a dedicated device.
//!
//! THE INVARIANTS THIS FILE ENCODES:
//!
//! * I1 — A metadata record is believed only when its own SHA-256 verifies.
//! * I2 — The selected metadata is the verifying record with the highest
//!   generation; two copies at the same generation with different contents
//!   are refused, never guessed.
//! * I3 — The generation only increases: a commit writes `previous + 1`.
//! * I4 — A commit writes to the copy that does NOT hold the newest
//!   generation. A crash during that write leaves the previous generation
//!   intact, intact and selected. The device therefore always selects the
//!   previous generation after an interrupted commit.
//! * I5 — An image is written before the header that names it, and the header
//!   carries the image's SHA-256. A torn image is therefore detectable: the
//!   bytes are re-read and re-hashed.
//! * I6 — A successful commit is confirmed by reading the record back off the
//!   device. `Ok` means "the bytes came back", not "the write call returned".
//! * I7 — Nothing outside the layout is ever written. The store's writes are
//!   computed from the layout alone, so a user-data region on the same device
//!   cannot be reached by an OTA operation.

use alloc::vec;
use alloc::vec::Vec;

use crate::sha256::{constant_time_eq_32, sha256, Sha256};
use crate::state::{
    select_latest, MetadataRecord, OtaError, OtaState, Slot, SECTOR_SIZE,
};

/// Slot header magic: "INTR_SLH" (Inter OS SLOT Header).
pub const SLOT_HEADER_MAGIC: [u8; 8] = *b"INTR_SLH";

/// The first sector of the OTA region on the x86 QEMU phone's OTA device.
///
/// WHY IT IS NOT ZERO: the OTA device is a disk that may also carry a
/// partition table, and an update write that could reach the first sectors
/// would overwrite it. One mebibyte of reserved space keeps the two apart.
pub const X86_PHONE_OTA_BASE_LBA: u32 = 2048;

/// The sectors reserved for one slot's image on the x86 QEMU phone (24 MiB).
///
/// WHY 24 MiB: it holds the phone's boot image (~16.5 MiB) with room to spare,
/// and the QEMU journey that installs a second image writes a payload of this order.
pub const X86_PHONE_OTA_SLOT_SECTORS: u32 = 48 * 1024;

/// The first sector of the OTA region on the qemu-virt data device
/// (AArch64 and RISC-V 64 QEMU `virt`).
///
/// WHY 40960 (20 MiB), stated against the extents this region must not touch
/// on the one virtio-blk device the qemu-virt boards attach (`datad`):
///
/// * THE JOURNAL IS THE HARD EXTENT. The kernel-core journal anchors its slots
///   to the *tail* of whatever device it is bound to
///   (`kernel-aarch64/kernel-core/src/storage/persistent.rs:137-168`:
///   `region_base = total - journal_reserved()`, with `journal_reserved()` =
///   20 slots × 128 sectors = 2560, from `SLOT_SECTORS = 128` at :41 and
///   `TOTAL_SLOT_COUNT = 16 + 4` at :90-104). Both qemu-virt kernels bind the
///   journal to the first virtio-mmio block device — the data disk
///   (`kernel-aarch64/src/storage.rs:413-478`, `kernel-riscv64/src/storage.rs:101-128`).
///   On the 64 MiB reference data image the verifiers create
///   (`tests/verify_aarch64_boot.py:85-89`, `tests/verify_riscv_boot.py:85-89`,
///   and the journal's own "64 MiB reference image" at
///   `persistent.rs:803`), the journal therefore owns [128512, 131072).
///   Because the anchor is the device tail, the journal starts at
///   `total - 2560` ≥ 128512 on *every* device of 64 MiB or more, so this
///   region's end (sector 106500, exclusive) stays clear of the journal on
///   every device at or above the reference size — with 22012 sectors
///   (10.75 MiB) of margin on the smallest one.
/// * THE VFS DATA IS THE SAME EXTENT. On qemu-virt the VFS is not a separate
///   on-disk filesystem: it persists as journal records (kind 4,
///   `kernel-aarch64/src/vfs.rs:688,709`; models and package blobs are VFS
///   paths under `/data`, `kernel-aarch64/src/vfs.rs:147,160-176`), so all
///   VFS data lives inside the journal tail above, nowhere else.
/// * THE CANONICAL DATA-DISK RESERVATIONS ARE AVOIDED TOO. The data-disk
///   contract of this repository reserves [0, 4096) for the bootloader and
///   partition area and documents the InterFS region as starting at LBA 4096
///   (`kernel/src/storage/filesystem.rs:15`), historically capped at 32809
///   sectors and ending at LBA 36905 (`persistent.rs:21-24`, the gap the
///   journal's own extension region was carved from). Neither InterFS nor the
///   vault runs on qemu-virt today — kernel-core's storage has no filesystem
///   module (`kernel-aarch64/kernel-core/src/storage/mod.rs:32-35`) — so this
///   avoidance is forward compatibility with the documented data-disk shape,
///   not a current writer. 40960 is the first mebibyte-aligned sector above
///   36905.
///
/// The x86 base (2048) is deliberately NOT reused: on x86 the OTA region sits
/// on a dedicated device (`ATA_STAGING`, `ide.1,0`), while here it shares the
/// data device with the journal, and 2048 falls inside the reserved boot area
/// of the canonical data-disk contract.
pub const QEMU_VIRT_OTA_BASE_LBA: u32 = 40960;

/// The sectors reserved for one slot's image on the qemu-virt data device
/// (16 MiB).
///
/// WHY 16 MiB AND NOT THE x86 PHONE'S 24 MiB: the x86 geometry does not fit.
/// Its region needs 2 + 2 × (1 + 49152) = 98308 sectors, and only
/// 128512 − 40960 = 87552 sectors lie between this region's base and the
/// journal start on the 64 MiB reference image. 16 MiB (32768 sectors) holds
/// the measured AArch64 kernel image — `target/kernel-aarch64.img` is
/// 13,337,736 bytes (12.72 MiB, 26051 sectors) — with 3.28 MiB of headroom,
/// and keeps the whole region (65540 sectors) clear of the journal tail.
/// A slot that cannot hold the image is refused at staging with
/// `SlotContentTooLarge`, so the bound is enforced, not merely documented.
pub const QEMU_VIRT_OTA_SLOT_SECTORS: u32 = 32 * 1024;

/// Slot header format version.
pub const SLOT_HEADER_VERSION: u32 = 1;

/// Bytes of a slot header covered by the header digest.
const SLOT_HEADER_BODY_LEN: usize = 56;

/// Offset of the header digest inside a slot header.
const SLOT_HEADER_DIGEST_OFFSET: usize = SLOT_HEADER_BODY_LEN;

/// Errors the block layer reports.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// No device is bound.
    DeviceNotFound,
    /// The sector read failed.
    ReadError,
    /// The sector write failed.
    WriteError,
    /// The flush of volatile caches failed.
    FlushError,
    /// The sector address is outside the device.
    LbaOutOfRange,
}

/// The narrow block contract the OTA store needs.
///
/// WHY THIS TRAIT AND NOT THE KERNEL'S: the store must be testable on a host
/// with no MMIO, and the kernel's contract lives in an architecture tree that
/// is not a workspace member. The trait is four sector operations; the
/// architecture supplies the implementation (virtio-mmio on QEMU, an eMMC or
/// UFS controller on a phone) and nothing else.
pub trait BlockDevice {
    /// Reads one sector.
    fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockError>;

    /// Writes one sector.
    fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockError>;

    /// Number of sectors the device holds.
    fn sector_count(&self) -> u32;

    /// Flushes volatile write caches to persistent media.
    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }
}

/// The storage contract the OTA engine consumes.
pub trait OtaStore {
    /// The last committed state, or `Ok(None)` when nothing has been committed
    /// yet (a fresh device).
    fn load(&mut self) -> Result<Option<OtaState>, OtaError>;

    /// Commits a state. On `Ok` the state is on the device and has been read
    /// back. On `Err` the caller must not assume anything changed.
    fn save(&mut self, state: &OtaState) -> Result<(), OtaError>;

    /// Whether this backend holds slot images.
    fn holds_slot_content(&self) -> bool {
        false
    }

    /// Writes a slot image and publishes it with its slot header.
    fn write_slot(&mut self, slot: Slot, image: &[u8]) -> Result<(), OtaError>;

    /// Reads a slot image back, verifying it against the digest its header
    /// names. `Ok(None)` means the slot holds no image.
    fn read_slot(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, OtaError>;
}

/// Where the OTA regions live on a device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// First sector of metadata copy A.
    pub meta_a_lba: u32,
    /// First sector of metadata copy B.
    pub meta_b_lba: u32,
    /// First sector of slot A (its header sector).
    pub slot_a_lba: u32,
    /// First sector of slot B (its header sector).
    pub slot_b_lba: u32,
    /// Sectors available for each slot's image.
    pub slot_payload_sectors: u32,
}

impl Layout {
    /// A layout with the metadata copies, then the two slots, at `base`.
    pub const fn at(base: u32, slot_payload_sectors: u32) -> Layout {
        let slot_a_lba = base + 2;
        let slot_b_lba = slot_a_lba + 1 + slot_payload_sectors;
        Layout {
            meta_a_lba: base,
            meta_b_lba: base + 1,
            slot_a_lba,
            slot_b_lba,
            slot_payload_sectors,
        }
    }

    /// The layout used on the dedicated OTA device: it starts one mebibyte
    /// into the disk, so the first sectors of a disk that also carries a
    /// partition table are never in range of an OTA write.
    ///
    /// WHY THIS IS NOT THE PLATFORM'S GEOMETRY: this is the compact layout the
    /// crate's own host tests use, so an in-memory fake device of a few
    /// thousand sectors can hold a whole OTA region. The geometry the x86 QEMU
    /// phone actually uses is `x86_phone_ota_region`, and the host tool, the
    /// kernel and the guest all read their numbers from there.
    pub const fn default_ota_region() -> Layout {
        Layout::at(2048, 64)
    }

    /// The OTA geometry of the x86 QEMU phone: metadata at 2048 and 2049, and
    /// 24 MiB of image space per slot.
    ///
    /// WHY THE NUMBERS ARE NAMED HERE AND NOT IN THE CALLERS: the host tool
    /// writes this geometry, the kernel refuses to place an update region on a
    /// disk that already carries one, and the guest reads the same regions when
    /// it reports what the durable media holds. Three literals in three places
    /// are three chances to disagree about where a slot lives, and a
    /// disagreement here is an update that writes over the wrong sectors.
    pub const fn x86_phone_ota_region() -> Layout {
        Layout::at(X86_PHONE_OTA_BASE_LBA, X86_PHONE_OTA_SLOT_SECTORS)
    }

    /// The OTA geometry of the qemu-virt data device (AArch64 and RISC-V 64):
    /// metadata at 40960 and 40961, then two 16 MiB image slots, ending at
    /// sector 106500 — clear of the kernel-core journal's tail-anchored
    /// region on every device of at least the 64 MiB reference size.
    ///
    /// WHY A NAMED CONSTRUCTOR AND NOT A PARAMETERIZED CALLER: for exactly
    /// the reason `x86_phone_ota_region` is one — a geometry that the host
    /// tool, the kernel and the guest must all read has to be named once.
    /// The qemu-virt slices that will consume this (the aarch64/riscv syscall
    /// batch, and whatever host tool stages images onto the `datad` device)
    /// would otherwise carry base and slot literals of their own, and a
    /// disagreement about where a slot lives is an update that writes over
    /// the wrong sectors. `Layout::at` remains for geometries that are
    /// genuinely per-caller (the host tests' compact `default_ota_region`).
    ///
    /// WHY THIS REGION AND THE x86 REGION MAY NUMERICALLY OVERLAP WITHOUT
    /// CONFLICT: they live on different media. The x86 region is written on a
    /// dedicated OTA device (`ATA_STAGING`); this one is written on the
    /// qemu-virt data device, which carries the journal and nothing else.
    /// Neither kernel ever binds both geometries to one device.
    pub const fn qemu_virt_ota_region() -> Layout {
        Layout::at(QEMU_VIRT_OTA_BASE_LBA, QEMU_VIRT_OTA_SLOT_SECTORS)
    }

    /// The first sector of a slot's header.
    pub const fn slot_base(&self, slot: Slot) -> u32 {
        match slot {
            Slot::SlotA => self.slot_a_lba,
            Slot::SlotB => self.slot_b_lba,
        }
    }

    /// The first sector of a slot's image.
    pub const fn slot_payload_base(&self, slot: Slot) -> u32 {
        self.slot_base(slot) + 1
    }

    /// The first sector of metadata copy `index`.
    pub const fn meta_lba(&self, index: usize) -> u32 {
        if index == 0 {
            self.meta_a_lba
        } else {
            self.meta_b_lba
        }
    }

    /// Whether `lba` falls within the OTA metadata or slot regions.
    pub const fn contains_lba(&self, lba: u32) -> bool {
        let lba = lba as u64;
        let span = self.slot_payload_sectors as u64;
        let a_start = self.slot_a_lba as u64;
        let b_start = self.slot_b_lba as u64;
        lba == self.meta_a_lba as u64
            || lba == self.meta_b_lba as u64
            || (lba >= a_start && lba <= a_start + span)
            || (lba >= b_start && lba <= b_start + span)
    }

    /// Total sectors the layout occupies.
    pub const fn total_sectors(&self) -> u32 {
        self.slot_b_lba + 1 + self.slot_payload_sectors
    }

    /// Bytes an image may occupy in one slot.
    pub const fn slot_capacity_bytes(&self) -> usize {
        (self.slot_payload_sectors as usize) * SECTOR_SIZE
    }
}

/// A block-device-backed A/B OTA store.
///
/// WHY THE STORE OWNS THE GENERATION COUNTER: the generation is a property of
/// the media, not of the caller. Two engines on the same device must not be
/// able to publish the same generation, and the counter has to keep rising
/// across reboots. It therefore lives with the copies it describes.
pub struct BlockDeviceOtaStore<D> {
    device: D,
    layout: Layout,
    next_generation: u64,
    copies: [Option<MetadataRecord>; 2],
    boot_area_checked: bool,
}

impl<D: BlockDevice> BlockDeviceOtaStore<D> {
    /// Creates a store over `device` with the given layout.
    pub fn new(device: D, layout: Layout) -> BlockDeviceOtaStore<D> {
        BlockDeviceOtaStore {
            device,
            layout,
            next_generation: 0,
            copies: [None, None],
            boot_area_checked: false,
        }
    }

    /// The layout this store writes within.
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// The device this store writes to.
    pub fn device(&self) -> &D {
        &self.device
    }

    /// The device this store writes to, mutably.
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    /// The generation the next commit will use.
    pub fn next_generation(&self) -> u64 {
        self.next_generation
    }

    /// Refuses to write to a device whose first sector carries a boot
    /// signature.
    ///
    /// WHY: the OTA region is not the only thing a disk can hold. A disk whose
    /// sector 0 ends in `55 AA` is a bootable disk, and writing an OTA region
    /// onto it can destroy the very thing that boots the device. The check
    /// runs once, before the first write, and the answer is remembered.
    fn check_boot_area(&mut self) -> Result<(), OtaError> {
        if self.boot_area_checked {
            return Ok(());
        }
        let mut sector = [0u8; SECTOR_SIZE];
        self.device
            .read_sector(0, &mut sector)
            .map_err(|_| OtaError::DeviceReadFailed)?;
        if sector[510] == 0x55 && sector[511] == 0xAA {
            return Err(OtaError::BootDeviceProtected);
        }
        self.boot_area_checked = true;
        Ok(())
    }

    /// Reads one sector, mapping the block error vocabulary.
    fn read_sector(&mut self, lba: u32) -> Result<[u8; SECTOR_SIZE], OtaError> {
        let mut buf = [0u8; SECTOR_SIZE];
        self.device
            .read_sector(lba, &mut buf)
            .map_err(|err| match err {
                BlockError::DeviceNotFound => OtaError::DeviceNotFound,
                BlockError::LbaOutOfRange => OtaError::DeviceOutOfRange,
                _ => OtaError::DeviceReadFailed,
            })?;
        Ok(buf)
    }

    /// Ensures the bound device exists and is large enough for the layout.
    fn ensure_device_capacity(&self) -> Result<(), OtaError> {
        let total = self.device.sector_count();
        if total == 0 {
            return Err(OtaError::DeviceNotFound);
        }
        if total < self.layout.total_sectors() {
            return Err(OtaError::LayoutOutOfRange);
        }
        Ok(())
    }

    /// Writes one sector, mapping the block error vocabulary.
    fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), OtaError> {
        if !self.layout.contains_lba(lba) {
            return Err(OtaError::DeviceOutOfRange);
        }
        self.device
            .write_sector(lba, buf)
            .map_err(|err| match err {
                BlockError::DeviceNotFound => OtaError::DeviceNotFound,
                BlockError::LbaOutOfRange => OtaError::DeviceOutOfRange,
                _ => OtaError::DeviceWriteFailed,
            })
    }

    /// Flushes the device, mapping the block error vocabulary.
    fn flush(&mut self) -> Result<(), OtaError> {
        self.device
            .flush()
            .map_err(|_| OtaError::DeviceFlushFailed)
    }

    /// Reads one metadata copy, returning `None` when it holds no verifying
    /// record.
    fn read_copy(&mut self, index: usize) -> Result<Option<MetadataRecord>, OtaError> {
        let bytes = self.read_sector(self.layout.meta_lba(index))?;
        match MetadataRecord::decode(&bytes) {
            Ok(record) => Ok(Some(record)),
            // A copy that does not verify is not a record. It does not make
            // the load fail: the other copy may still carry a good state.
            Err(_) => Ok(None),
        }
    }

    /// The copy a commit must write: the one that does not hold the newest
    /// generation. Writing the older copy is what makes an interrupted commit
    /// harmless (invariant I4).
    fn target_copy(&self) -> usize {
        let gen_a = self.copies[0].map(|r| r.generation).unwrap_or(0);
        let gen_b = self.copies[1].map(|r| r.generation).unwrap_or(0);
        if gen_a <= gen_b {
            0
        } else {
            1
        }
    }
}

impl<D: BlockDevice> OtaStore for BlockDeviceOtaStore<D> {
    fn load(&mut self) -> Result<Option<OtaState>, OtaError> {
        self.ensure_device_capacity()?;
        let copy_a = self.read_copy(0)?;
        let copy_b = self.read_copy(1)?;
        let selected = select_latest(copy_a, copy_b)?;
        self.copies = [copy_a, copy_b];
        self.next_generation = selected.map(|r| r.generation).unwrap_or(0);
        Ok(selected.map(|r| r.state))
    }

    fn save(&mut self, state: &OtaState) -> Result<(), OtaError> {
        self.ensure_device_capacity()?;
        self.check_boot_area()?;

        // WHY THE COPIES ARE READ BACK BEFORE THE TARGET IS CHOSEN: the store
        // may not have loaded since the device was last written — by another
        // writer, or by this store before a power cycle. A commit that picked
        // its target from a stale view would write generation one over the
        // copy that already holds the newest record, and the reader would
        // then select the *older* copy and lose the commit without ever
        // being told. The device, not the store's memory, decides where a
        // commit goes and what generation it carries.
        let copy_a = self.read_copy(0)?;
        let copy_b = self.read_copy(1)?;
        self.copies = [copy_a, copy_b];
        let newest = self.copies[0]
            .map(|record| record.generation)
            .unwrap_or(0)
            .max(self.copies[1].map(|record| record.generation).unwrap_or(0));

        let generation = newest.saturating_add(1);
        let record = MetadataRecord {
            generation,
            state: *state,
        };
        let bytes = record.encode();
        let target = self.target_copy();

        // The record is written whole: one sector, one write. A torn sector
        // fails its digest and is discarded by the reader, which then selects
        // the other copy — the previous generation.
        self.write_sector(self.layout.meta_lba(target), &bytes)?;
        self.flush()?;

        // Read-back verification: `Ok` means the bytes came back off the
        // device and describe exactly what was committed (invariant I6).
        let readback = self.read_sector(self.layout.meta_lba(target))?;
        let decoded = MetadataRecord::decode(&readback).map_err(|_| OtaError::PersistenceFailed)?;
        if decoded.generation != generation || decoded.state != *state {
            return Err(OtaError::PersistenceFailed);
        }

        self.copies[target] = Some(record);
        self.next_generation = generation;
        Ok(())
    }

    fn holds_slot_content(&self) -> bool {
        true
    }

    fn write_slot(&mut self, slot: Slot, image: &[u8]) -> Result<(), OtaError> {
        self.ensure_device_capacity()?;
        let image_len = u32::try_from(image.len()).map_err(|_| OtaError::SlotContentTooLarge)?;
        let capacity = self.layout.slot_capacity_bytes();
        if image.len() > capacity {
            return Err(OtaError::SlotContentTooLarge);
        }
        self.check_boot_area()?;

        // The image first, then the header that names it. The header is the
        // only thing that publishes the slot, so a crash between the two
        // leaves an unpublished image that no reader will believe.
        let payload_base = self.layout.slot_payload_base(slot);
        let mut sector = [0u8; SECTOR_SIZE];
        for (index, chunk) in image.chunks(SECTOR_SIZE).enumerate() {
            sector.fill(0);
            sector[..chunk.len()].copy_from_slice(chunk);
            self.write_sector(payload_base + index as u32, &sector)?;
        }
        self.flush()?;

        let digest = sha256(image);
        let header = encode_slot_header(image_len, digest);
        self.write_sector(self.layout.slot_base(slot), &header)?;
        self.flush()?;

        // Read-back verification of the slot header: `Ok` means the header
        // reached persistent media and matches what was written.
        let readback = self.read_sector(self.layout.slot_base(slot))?;
        let (read_len, read_digest) =
            decode_slot_header(&readback).map_err(|_| OtaError::PersistenceFailed)?;
        if read_len != image_len || !constant_time_eq_32(&read_digest, &digest) {
            return Err(OtaError::PersistenceFailed);
        }
        Ok(())
    }

    fn read_slot(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, OtaError> {
        read_slot_from(&mut self.device, &self.layout, slot)
    }
}

/// Reads a slot's published image off `device`, verifying it against the
/// digest its own header names.
///
/// WHY THIS IS A FREE FUNCTION AND NOT ONLY A STORE METHOD: the guest reads
/// the media after the boot decision, with a device it already owns and does
/// not hand over. A free function over a borrowed device is what lets the
/// kernel check the slot it is looking at without moving the drive into a
/// store and back out of it again.
pub fn read_slot_from<D: BlockDevice>(
    device: &mut D,
    layout: &Layout,
    slot: Slot,
) -> Result<Option<Vec<u8>>, OtaError> {
    let header = read_sector(device, layout.slot_base(slot))?;
    if header[0..8] != SLOT_HEADER_MAGIC {
        // No header: the slot holds no published image.
        return Ok(None);
    }
    let (len, digest) = decode_slot_header(&header)?;
    let capacity = layout.slot_capacity_bytes();
    if len as usize > capacity {
        return Err(OtaError::SlotContentTooLarge);
    }
    let mut out = vec![0u8; len as usize];
    let payload_base = layout.slot_payload_base(slot);
    let mut written = 0usize;
    while written < out.len() {
        let index = written / SECTOR_SIZE;
        let sector = read_sector(device, payload_base + index as u32)?;
        let take = (out.len() - written).min(SECTOR_SIZE);
        out[written..written + take].copy_from_slice(&sector[..take]);
        written += take;
    }
    // The bytes that came back are hashed again here. This is the check
    // that makes a torn image detectable (invariant I5).
    if !constant_time_eq_32(&sha256(&out), &digest) {
        return Err(OtaError::SlotDigestMismatch);
    }
    Ok(Some(out))
}

/// Reads one sector through the store's narrow block contract.
fn read_sector<D: BlockDevice>(
    device: &mut D,
    lba: u32,
) -> Result<[u8; SECTOR_SIZE], OtaError> {
    let mut sector = [0u8; SECTOR_SIZE];
    device
        .read_sector(lba, &mut sector)
        .map_err(|_| OtaError::PersistenceFailed)?;
    Ok(sector)
}

/// Checks a slot's published image against the digest its own header names,
/// without holding the image in memory.
///
/// WHY THE STREAMING FORM EXISTS: the image is up to sixteen mebibytes, and
/// the reader may be a kernel with no room for it. The bytes are hashed as
/// they come off the device, so the same check costs one sector of memory.
pub fn verify_slot_from<D: BlockDevice>(
    device: &mut D,
    layout: &Layout,
    slot: Slot,
) -> Result<Option<u32>, OtaError> {
    verify_slot_with_expected(device, layout, slot, None)
}

/// Stream verification against both the slot header and committed metadata.
pub fn verify_slot_against<D: BlockDevice>(
    device: &mut D,
    layout: &Layout,
    slot: Slot,
    len: u32,
    digest: &[u8; 32],
) -> Result<Option<u32>, OtaError> {
    verify_slot_with_expected(device, layout, slot, Some((len, digest)))
}

fn verify_slot_with_expected<D: BlockDevice>(
    device: &mut D,
    layout: &Layout,
    slot: Slot,
    expected: Option<(u32, &[u8; 32])>,
) -> Result<Option<u32>, OtaError> {
    let header = read_sector(device, layout.slot_base(slot))?;
    if header[0..8] != SLOT_HEADER_MAGIC {
        // No header: the slot holds no published image.
        return Ok(None);
    }
    let (len, digest) = decode_slot_header(&header)?;
    if let Some((expected_len, expected_digest)) = expected {
        if len != expected_len || !constant_time_eq_32(&digest, expected_digest) {
            return Err(OtaError::SlotDigestMismatch);
        }
    }
    let capacity = layout.slot_capacity_bytes();
    if len as usize > capacity {
        return Err(OtaError::SlotContentTooLarge);
    }
    let payload_base = layout.slot_payload_base(slot);
    let mut hasher = Sha256::new();
    let mut remaining = len as usize;
    let mut index = 0u32;
    while remaining > 0 {
        let sector = read_sector(device, payload_base + index)?;
        let take = remaining.min(SECTOR_SIZE);
        hasher.update(&sector[..take]);
        remaining -= take;
        index += 1;
    }
    if !constant_time_eq_32(&hasher.finalize(), &digest) {
        return Err(OtaError::SlotDigestMismatch);
    }
    Ok(Some(len))
}

/// Encodes a slot header naming an image.
fn encode_slot_header(len: u32, digest: [u8; 32]) -> [u8; SECTOR_SIZE] {
    let mut out = [0u8; SECTOR_SIZE];
    out[0..8].copy_from_slice(&SLOT_HEADER_MAGIC);
    out[8..12].copy_from_slice(&SLOT_HEADER_VERSION.to_le_bytes());
    out[12..20].copy_from_slice(&0u64.to_le_bytes());
    out[20..24].copy_from_slice(&len.to_le_bytes());
    out[24..56].copy_from_slice(&digest);
    let header_digest = sha256(&out[..SLOT_HEADER_BODY_LEN]);
    out[SLOT_HEADER_DIGEST_OFFSET..SLOT_HEADER_DIGEST_OFFSET + 32].copy_from_slice(&header_digest);
    out
}

/// Decodes a slot header, verifying the header's own digest.
fn decode_slot_header(header: &[u8; SECTOR_SIZE]) -> Result<(u32, [u8; 32]), OtaError> {
    let version = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    if version != SLOT_HEADER_VERSION {
        return Err(OtaError::SlotHeaderCorrupt);
    }
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&header[SLOT_HEADER_DIGEST_OFFSET..SLOT_HEADER_DIGEST_OFFSET + 32]);
    if !constant_time_eq_32(&sha256(&header[..SLOT_HEADER_BODY_LEN]), &expected) {
        return Err(OtaError::SlotHeaderCorrupt);
    }
    let len = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&header[24..56]);
    Ok((len, digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake_device::FakeDevice;
    use crate::state::SlotStatus;

    const TEST_SECTORS: u32 = 4096;

    fn test_layout() -> Layout {
        Layout::default_ota_region()
    }

    struct CorruptReadbackDevice {
        inner: FakeDevice,
        corrupt_read_lba: u32,
        corrupt_after_writes: usize,
    }

    impl BlockDevice for CorruptReadbackDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockError> {
            self.inner.read_sector(lba, buf)?;
            if lba == self.corrupt_read_lba && self.inner.writes >= self.corrupt_after_writes {
                buf[SLOT_HEADER_DIGEST_OFFSET] ^= 0xFF;
            }
            Ok(())
        }

        fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockError> {
            self.inner.write_sector(lba, buf)
        }

        fn sector_count(&self) -> u32 {
            self.inner.sector_count()
        }

        fn flush(&mut self) -> Result<(), BlockError> {
            self.inner.flush()
        }
    }

    #[test]
    fn write_slot_writes_payload_then_header_last_and_flushes() {
        let layout = test_layout();
        let mut store = BlockDeviceOtaStore::new(FakeDevice::new(TEST_SECTORS), layout);
        let image = vec![0x42u8; SECTOR_SIZE * 2 + 123];

        store.write_slot(Slot::SlotB, &image).expect("write_slot");

        let payload_base = layout.slot_payload_base(Slot::SlotB);
        assert_eq!(
            store.device().write_log,
            vec![
                payload_base,
                payload_base + 1,
                payload_base + 2,
                layout.slot_base(Slot::SlotB),
            ]
        );
        assert!(store.device().flushes >= 2);
        assert_eq!(
            store.read_slot(Slot::SlotB).expect("read_slot"),
            Some(image)
        );
    }

    #[test]
    fn write_slot_mid_payload_interrupted_write_leaves_previous_slot_intact() {
        let layout = test_layout();
        let mut device = FakeDevice::new(TEST_SECTORS);
        let slot_a_img = vec![0x11u8; SECTOR_SIZE * 2];
        let mut store = BlockDeviceOtaStore::new(device.clone_media(), layout);
        store.write_slot(Slot::SlotA, &slot_a_img).expect("slot A");

        // Interrupt mid-payload on Slot B (2nd sector write fails).
        device = store.device().clone_media();
        device.fail_nth_write = Some(2);
        let mut failing_store = BlockDeviceOtaStore::new(device, layout);
        let slot_b_img = vec![0x22u8; SECTOR_SIZE * 3];
        assert_eq!(
            failing_store.write_slot(Slot::SlotB, &slot_b_img).err(),
            Some(OtaError::DeviceWriteFailed)
        );

        let mut reopened =
            BlockDeviceOtaStore::new(failing_store.device().clone_media(), layout);
        assert_eq!(reopened.read_slot(Slot::SlotA).expect("slot A"), Some(slot_a_img));
        assert_eq!(reopened.read_slot(Slot::SlotB).expect("slot B"), None);
    }

    #[test]
    fn write_slot_mid_header_interrupted_write_is_rejected_and_previous_slot_intact() {
        let layout = test_layout();
        let mut store = BlockDeviceOtaStore::new(FakeDevice::new(TEST_SECTORS), layout);
        let slot_a_img = vec![0x33u8; 700];
        store.write_slot(Slot::SlotA, &slot_a_img).expect("slot A");

        let mut device = store.device().clone_media();
        // Partial write on Slot B header leaves magic intact but tears digest.
        device.partial_write = Some((layout.slot_base(Slot::SlotB), 24));
        let mut failing_store = BlockDeviceOtaStore::new(device, layout);
        let slot_b_img = vec![0x44u8; 1024];
        assert_eq!(
            failing_store.write_slot(Slot::SlotB, &slot_b_img).err(),
            Some(OtaError::DeviceWriteFailed)
        );

        let mut reopened =
            BlockDeviceOtaStore::new(failing_store.device().clone_media(), layout);
        assert_eq!(reopened.read_slot(Slot::SlotA).expect("slot A"), Some(slot_a_img));
        assert_eq!(
            reopened.read_slot(Slot::SlotB).err(),
            Some(OtaError::SlotHeaderCorrupt)
        );
    }

    #[test]
    fn write_slot_readback_mismatch_returns_persistence_failed() {
        let layout = test_layout();
        let dev = CorruptReadbackDevice {
            inner: FakeDevice::new(TEST_SECTORS),
            corrupt_read_lba: layout.slot_base(Slot::SlotB),
            corrupt_after_writes: 2,
        };
        let mut store = BlockDeviceOtaStore::new(dev, layout);
        let image = vec![0x55u8; 1024];
        assert_eq!(
            store.write_slot(Slot::SlotB, &image).err(),
            Some(OtaError::PersistenceFailed)
        );
    }

    #[test]
    fn metadata_commits_alternate_ab_and_survive_mid_metadata_power_cut() {
        let layout = test_layout();
        let mut store = BlockDeviceOtaStore::new(FakeDevice::new(TEST_SECTORS), layout);
        let s1 = OtaState::initial(1);
        store.save(&s1).expect("gen 1");
        assert_eq!(store.device().write_log.last().copied(), Some(layout.meta_a_lba));

        let mut s2 = s1;
        s2.slot_b.version = 2;
        s2.slot_b.status = SlotStatus::Testing;
        store.save(&s2).expect("gen 2");
        assert_eq!(store.device().write_log.last().copied(), Some(layout.meta_b_lba));

        let mut s3 = s2;
        s3.slot_b.status = SlotStatus::Valid;
        store.save(&s3).expect("gen 3");
        assert_eq!(store.device().write_log.last().copied(), Some(layout.meta_a_lba));

        // Power cut mid-metadata write on gen 4 (targets meta_b_lba).
        let mut failing_dev = store.device().clone_media();
        failing_dev.partial_write = Some((layout.meta_b_lba, 48));
        let mut failing_store = BlockDeviceOtaStore::new(failing_dev, layout);
        let mut s4 = s3;
        s4.slot_a.version = 4;
        assert_eq!(
            failing_store.save(&s4).err(),
            Some(OtaError::DeviceWriteFailed)
        );

        let mut recovered =
            BlockDeviceOtaStore::new(failing_store.device().clone_media(), layout);
        assert_eq!(recovered.load().expect("load"), Some(s3));
        assert_eq!(recovered.next_generation(), 3);
    }

    #[test]
    fn userdata_regions_before_and_after_ota_layout_are_never_touched() {
        let layout = test_layout();
        let mut device = FakeDevice::new(TEST_SECTORS);
        let sentinel = [0xA5u8; SECTOR_SIZE];
        for lba in 1..layout.meta_a_lba {
            device.poke(lba, 0, &sentinel);
        }
        for lba in layout.total_sectors()..TEST_SECTORS {
            device.poke(lba, 0, &sentinel);
        }

        let mut store = BlockDeviceOtaStore::new(device, layout);
        store.save(&OtaState::initial(1)).expect("save 1");
        store.write_slot(Slot::SlotA, &[0x11u8; 2048]).expect("slot A");
        store.write_slot(Slot::SlotB, &[0x22u8; 2048]).expect("slot B");
        store.save(&OtaState::initial(2)).expect("save 2");

        // Direct out-of-layout write_sector is also refused.
        assert_eq!(
            store.write_sector(layout.meta_a_lba - 1, &sentinel).err(),
            Some(OtaError::DeviceOutOfRange)
        );
        assert_eq!(
            store.write_sector(layout.total_sectors(), &sentinel).err(),
            Some(OtaError::DeviceOutOfRange)
        );

        for lba in 1..layout.meta_a_lba {
            assert_eq!(store.device().sector(lba), &sentinel, "before OTA LBA {lba}");
        }
        for lba in layout.total_sectors()..TEST_SECTORS {
            assert_eq!(store.device().sector(lba), &sentinel, "after OTA LBA {lba}");
        }
    }
}
