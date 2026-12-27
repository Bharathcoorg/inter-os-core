// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Minimal on-disk InterOS filesystem backend.
//!
//! Block-backed filesystem boundary above `BlockDevice`.
//! The format is intentionally small and deterministic: a superblock, allocation
//! bitmap, fixed-size inode table, and contiguous file data extents. VFS can use
//! this backend without knowing the physical ATA/SDHCI implementation,
//! with transactional metadata publication and deterministic crash
//! recovery around mutations.
//!
//! # Version 2: a geometry that follows the disk
//!
//! Version 1 hard-coded the geometry. The bitmap was eight sectors, so it
//! could address 32,768 sectors however large the disk was, and the data
//! region started at a fixed LBA right after it. Every filesystem was
//! therefore 16.8 MiB of usable data, on a 512 MiB disk and on a 6 GiB one
//! alike, and a 167 MiB model could not be stored on any of them.
//!
//! Version 2 derives the geometry from the region it is formatted on:
//!
//! ```text
//! LBA 0                       superblock (carries the transaction record)
//! LBA 1 .. 1 + B              allocation bitmap, B = ceil(region / 4096)
//! LBA 1 + B .. 1 + B + 32     inode table (256 inodes of 64 bytes)
//! LBA data_start .. end       file data extents
//! ```
//!
//! One bitmap bit addresses one sector, so one bitmap sector covers 4096
//! sectors and the bitmap grows with the region instead of being a constant.
//! The superblock records every one of those addresses, so the layout is read
//! back from the disk rather than assumed, and `FS_VERSION` separates this
//! format from version 1: a version 1 superblock is *rejected*, never
//! reinterpreted as a version 2 one. Reinterpreting it would be reading a
//! version 1 data region as version 2 extents, and the bytes that come back
//! would be somebody else's file.
//!
//! # Streaming
//!
//! A file larger than the kernel heap is written a chunk at a time, so the
//! backend has to be able to place bytes inside a file that is already on the
//! disk. `create_stream` reserves the extent once, and `write_at` then writes
//! sectors in place; the file only relocates when the reserved extent is too
//! small, and it relocates geometrically so the total copy cost stays linear
//! in the file size.
//!
//! # The single-extent bound, measured
//!
//! One inode describes one contiguous extent: `start_sector` plus
//! `sector_count`. Nothing in the format caps that run at a size -- the count
//! is a `u32` of sectors, so the field reaches 2 TiB -- so the bound on a file
//! is the geometry, and the bound *today* is the longest consecutive free run
//! the bitmap holds. Both are reported by `space_report`, and neither is a
//! constant.
//!
//! For the demo data disk as the emulator builds it -- 6 GiB, so 12,582,912
//! sectors -- the placement layer in `storage::filesystem` leaves the first
//! 4,096 sectors to the boot area and the last 2,560 to the journal, giving a
//! region of 12,576,256 sectors. That region's bitmap is 3,071 sectors, the
//! inode table 32, and the superblock 1, so data starts at sector 3,104 and the
//! data region is 12,573,152 sectors = 6,437,453,824 bytes.
//!
//! A 333,590,944-byte model file is 651,545 sectors -- 5.18% of that region. On
//! a freshly formatted disk `format_region` zeroes the bitmap, so the whole
//! data region is one free run and the model needs no multi-extent support: the
//! single extent the format already gives is nineteen times larger than the
//! file. `SpaceReport` exists so that claim stays measured rather than
//! asserted: once other files have been written, the free *total* keeps
//! matching while the free *run* may not, and the refusal then says which.

use alloc::format;
use crate::crypto::Sha256;
use crate::storage::block::{BlockDevice, BlockDeviceError, SECTOR_SIZE};
use crate::storage::boot_guard::{self, SectorRange, WriteVerdict};

pub const FS_MAGIC: [u8; 4] = *b"IOFS";
pub const FS_VERSION: u32 = 2;
pub const FS_SUPERBLOCK_LBA: u32 = 0;

/// Sectors the superblock occupies. It also carries the transaction record.
const SUPERBLOCK_SECTORS: u32 = 1;
/// Size of one on-disk inode record.
const INODE_SIZE: usize = 64;
/// Inodes packed into one sector.
const INODES_PER_SECTOR: usize = SECTOR_SIZE / INODE_SIZE;
/// Sectors of the inode table: 256 inodes.
pub const INODE_SECTORS: u32 = 32;
/// Inodes the filesystem can hold.
pub const MAX_INODES: u32 = (INODE_SECTORS as usize * INODES_PER_SECTOR) as u32;
/// Path bytes in one inode.
///
/// WHY 46 and not 47: the version 2 inode carries the file size as a 64-bit
/// count, which costs two bytes of the 64-byte record, and the path field
/// takes the rest.
///
/// WHY this is published: a file the kernel looks up by name on the device is
/// only findable if its name fits, and the code that chooses such a name is not
/// the code that packs the record. The provisioning manifest's path is one of
/// those names, and a gate on it is the only way a later rename cannot silently
/// make the file unfindable.
pub const MAX_PATH: usize = 46;
/// Smallest region that can hold a superblock, a bitmap, the inode table and
/// one data sector.
pub const MIN_REGION_SECTORS: u32 = SUPERBLOCK_SECTORS + 1 + INODE_SECTORS + 1;
const TXN_OFFSET: usize = 64;
const TXN_SIZE: usize = 64;
const TXN_MAGIC: [u8; 4] = *b"IFTX";
const TXN_VERSION: u8 = 2;

/// Transaction operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxnOp {
    /// A new file, with no previous extent.
    Create = 1,
    /// The file's extent is replaced: the old and the new extents differ.
    Write = 2,
    /// The file is removed.
    Delete = 3,
    /// The file's extent is unchanged and only its published size grows.
    ///
    /// WHY a separate operation: the recovery rule for a replaced extent is
    /// "free whichever extent the inode does not point at". For an in-place
    /// extension the old and the new extent are the *same* extent, so that
    /// rule would free the blocks the file still uses. The recovery for this
    /// operation therefore keeps whatever size the inode carries.
    Extend = 4,
}

#[derive(Debug, Clone, Copy)]
struct FsTransaction {
    op: u8,
    inode_index: u32,
    old_used: bool,
    old_size: u64,
    old_start: u32,
    old_count: u32,
    new_used: bool,
    new_size: u64,
    new_start: u32,
    new_count: u32,
}

impl FsTransaction {
    fn encode(&self, out: &mut [u8; TXN_SIZE]) {
        out.fill(0);
        out[0..4].copy_from_slice(&TXN_MAGIC);
        out[4] = TXN_VERSION;
        out[5] = self.op;
        out[8..12].copy_from_slice(&self.inode_index.to_le_bytes());
        out[12] = self.old_used as u8;
        out[13..21].copy_from_slice(&self.old_size.to_le_bytes());
        out[21..25].copy_from_slice(&self.old_start.to_le_bytes());
        out[25..29].copy_from_slice(&self.old_count.to_le_bytes());
        out[29] = self.new_used as u8;
        out[30..38].copy_from_slice(&self.new_size.to_le_bytes());
        out[38..42].copy_from_slice(&self.new_start.to_le_bytes());
        out[42..46].copy_from_slice(&self.new_count.to_le_bytes());
        // The digest covers the record's own fields, so a torn or edited
        // transaction is discarded rather than acted upon.
        let digest = Sha256::digest(&out[..56]);
        out[56..64].copy_from_slice(&digest[..8]);
    }

    fn decode(buf: &[u8; TXN_SIZE]) -> Option<Self> {
        if buf[0..4] != TXN_MAGIC || buf[4] != TXN_VERSION { return None; }
        if Sha256::digest(&buf[..56])[..8] != buf[56..64] { return None; }
        if buf[12] > 1 || buf[29] > 1 { return None; }
        Some(Self {
            op: buf[5],
            inode_index: u32::from_le_bytes([buf[8],buf[9],buf[10],buf[11]]),
            old_used: buf[12] != 0,
            old_size: u64::from_le_bytes([buf[13],buf[14],buf[15],buf[16],buf[17],buf[18],buf[19],buf[20]]),
            old_start: u32::from_le_bytes([buf[21],buf[22],buf[23],buf[24]]),
            old_count: u32::from_le_bytes([buf[25],buf[26],buf[27],buf[28]]),
            new_used: buf[29] != 0,
            new_size: u64::from_le_bytes([buf[30],buf[31],buf[32],buf[33],buf[34],buf[35],buf[36],buf[37]]),
            new_start: u32::from_le_bytes([buf[38],buf[39],buf[40],buf[41]]),
            new_count: u32::from_le_bytes([buf[42],buf[43],buf[44],buf[45]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsCheckReport { pub used_inodes: u32, pub allocated_sectors: u32, pub referenced_sectors: u32 }

/// What the disk was observed to hold when a reservation was asked for.
///
/// WHY the largest *contiguous* run and not the free total: InterFS gives a
/// file one extent (`DiskInode::start_sector` plus `sector_count`), so the
/// number that decides whether a payload can be stored at all is the longest
/// consecutive free run the allocation bitmap holds. A disk with 3 GiB free in
/// a thousand fragments cannot hold a 333 MB model, and reporting the free
/// total as though it could would be a capacity claim the device cannot keep.
///
/// WHY every field is measured rather than derived from the superblock: the
/// geometry says how large the data region *is*; only the bitmap says how much
/// of it is free right now. Both are reported, because the refusal is only
/// actionable if the reader can tell "the format cannot express this" apart from
/// "this disk does not currently have the run".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceReport {
    /// Bytes the caller asked to reserve.
    pub asked_bytes: u64,
    /// Bytes in the longest consecutive free run the bitmap holds.
    pub largest_free_run_bytes: u64,
    /// Free bytes in total, consecutive or not.
    pub free_bytes: u64,
    /// Bytes of the data region -- the ceiling one extent can ever reach.
    pub data_region_bytes: u64,
}

impl SpaceReport {
    /// Whether the ask fits in the one extent InterFS would give it.
    pub fn fits(&self) -> bool {
        self.asked_bytes <= self.largest_free_run_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsBackendError {
    Io(BlockDeviceError),
    InvalidFormat,
    NoSpace,
    TooManyFiles,
    FileNotFound,
    InvalidPath,
    FileTooLarge,
    CorruptMetadata,
    /// The superblock names a filesystem version this build cannot read.
    ///
    /// WHY a distinct variant rather than `InvalidFormat`: `InvalidFormat`
    /// means "there is no filesystem here", and the mount path answers that by
    /// formatting the region. A device that carries a *foreign* filesystem is
    /// a different situation, and the caller has to be able to tell the two
    /// apart before it destroys anything.
    UnsupportedVersion,
    /// The requested range is inside the bootable region of the device the
    /// kernel is executing from, so it was not written.
    ///
    /// WHY a distinct variant rather than `NoSpace`: no space is being denied.
    /// The write was declined because it would have destroyed the running
    /// image, and the caller has to say so on the console rather than report a
    /// capacity problem the user can do nothing about.
    BootDeviceProtected,
    /// The filesystem was opened read-only, and the operation would have
    /// written to it.
    ///
    /// WHY a distinct variant rather than `InvalidPath` or `Io`: a read-only
    /// mount is a deliberate decision about authority, and the caller has to be
    /// able to tell "this handle may not write" from "the medium failed".
    ReadOnly,
    /// The medium does not hold what the caller said it holds.
    ///
    /// WHY a distinct variant rather than `CorruptMetadata`: corruption is a
    /// claim about the medium, and this is a disagreement between two
    /// statements about it -- the caller's and the medium's. The caller has to
    /// be able to tell "the disk is broken" from "the disk changed under me".
    IntegrityViolation,
}

impl From<BlockDeviceError> for FsBackendError {
    fn from(value: BlockDeviceError) -> Self { Self::Io(value) }
}

/// The on-disk geometry of a formatted region.
///
/// WHY this is a value and not a set of constants: every address in the
/// format is a function of the region's size, and the superblock records the
/// result. A filesystem therefore has exactly one geometry, and it is the one
/// the disk was formatted with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsLayout {
    /// First sector of the allocation bitmap.
    pub bitmap_lba: u32,
    /// Sectors of the allocation bitmap.
    pub bitmap_sectors: u32,
    /// First sector of the inode table.
    pub inode_lba: u32,
    /// Sectors of the inode table.
    pub inode_sectors: u32,
    /// First sector of the data region, relative to the region's base.
    pub data_start: u32,
    /// Sectors of the data region.
    pub data_sectors: u32,
}

impl FsLayout {
    /// The geometry of a region of `region_sectors` sectors.
    ///
    /// WHY the bitmap is sized from the *region* and not from the data
    /// region: the data region's size depends on where it starts, and the data
    /// region starts after the bitmap, so sizing the bitmap from the data
    /// region would be circular. Sizing it from the region is not -- the
    /// region is known before anything is placed -- and it over-allocates by
    /// the bitmap's own size, which is one part in 4096 of the disk.
    pub fn for_region(region_sectors: u32) -> Option<Self> {
        let bitmap_sectors = bitmap_sectors_for(region_sectors);
        let inode_lba = SUPERBLOCK_SECTORS.checked_add(bitmap_sectors)?;
        let data_start = inode_lba.checked_add(INODE_SECTORS)?;
        let data_sectors = region_sectors.checked_sub(data_start)?;
        if data_sectors == 0 { return None; }
        Some(Self {
            bitmap_lba: SUPERBLOCK_SECTORS,
            bitmap_sectors,
            inode_lba,
            inode_sectors: INODE_SECTORS,
            data_start,
            data_sectors,
        })
    }

    /// Bytes the data region can hold.
    pub fn capacity_bytes(&self) -> u64 {
        (self.data_sectors as u64).saturating_mul(SECTOR_SIZE as u64)
    }
}

/// Sectors of allocation bitmap needed to address `region_sectors` sectors.
///
/// One bit per sector, one bitmap sector per 4096 addressed sectors.
fn bitmap_sectors_for(region_sectors: u32) -> u32 {
    let bits = region_sectors as u64;
    let bytes = (bits + 7) / 8;
    let sectors = (bytes + (SECTOR_SIZE as u64 - 1)) / (SECTOR_SIZE as u64);
    // At least one sector, so the bitmap is never empty.
    if sectors == 0 { 1 } else { sectors as u32 }
}

/// Sectors a payload of `bytes` needs.
fn sectors_for(bytes: u64) -> Option<u32> {
    let sectors = bytes.checked_add(SECTOR_SIZE as u64 - 1)? / SECTOR_SIZE as u64;
    u32::try_from(sectors).ok()
}

#[derive(Debug, Clone, Copy)]
struct Superblock {
    /// Sectors of the region this filesystem was formatted on.
    total_sectors: u32,
    layout: FsLayout,
    inode_count: u32,
}

impl Superblock {
    fn encode(&self, out: &mut [u8; SECTOR_SIZE]) {
        out.fill(0);
        out[0..4].copy_from_slice(&FS_MAGIC);
        out[4..8].copy_from_slice(&FS_VERSION.to_le_bytes());
        out[8..12].copy_from_slice(&self.total_sectors.to_le_bytes());
        out[12..16].copy_from_slice(&self.layout.data_start.to_le_bytes());
        out[16..20].copy_from_slice(&self.layout.data_sectors.to_le_bytes());
        out[20..24].copy_from_slice(&self.inode_count.to_le_bytes());
        out[24..28].copy_from_slice(&self.layout.bitmap_lba.to_le_bytes());
        out[28..32].copy_from_slice(&self.layout.bitmap_sectors.to_le_bytes());
        out[32..36].copy_from_slice(&self.layout.inode_lba.to_le_bytes());
        out[36..40].copy_from_slice(&self.layout.inode_sectors.to_le_bytes());
        out[40..44].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
    }

    fn decode(buf: &[u8; SECTOR_SIZE]) -> Result<Self, FsBackendError> {
        if buf[0..4] != FS_MAGIC {
            // No filesystem here at all: the caller may format the region.
            return Err(FsBackendError::InvalidFormat);
        }
        let version = u32::from_le_bytes([buf[4],buf[5],buf[6],buf[7]]);
        if version != FS_VERSION {
            // A filesystem this build cannot read. It is refused rather than
            // reinterpreted: the fields below mean something else in the other
            // version, and reading them as this version's would return another
            // format's files as if they were this one's.
            return Err(FsBackendError::UnsupportedVersion);
        }
        let total = u32::from_le_bytes([buf[8],buf[9],buf[10],buf[11]]);
        let data_start = u32::from_le_bytes([buf[12],buf[13],buf[14],buf[15]]);
        let data_sectors = u32::from_le_bytes([buf[16],buf[17],buf[18],buf[19]]);
        let inode_count = u32::from_le_bytes([buf[20],buf[21],buf[22],buf[23]]);
        let bitmap_lba = u32::from_le_bytes([buf[24],buf[25],buf[26],buf[27]]);
        let bitmap_sectors = u32::from_le_bytes([buf[28],buf[29],buf[30],buf[31]]);
        let inode_lba = u32::from_le_bytes([buf[32],buf[33],buf[34],buf[35]]);
        let inode_sectors = u32::from_le_bytes([buf[36],buf[37],buf[38],buf[39]]);
        let sector_size = u32::from_le_bytes([buf[40],buf[41],buf[42],buf[43]]);
        if sector_size != SECTOR_SIZE as u32 || total == 0 {
            return Err(FsBackendError::CorruptMetadata);
        }
        // The geometry has to be the one this version derives from the region
        // size, or the superblock is describing a filesystem that does not
        // exist.
        let expected = FsLayout::for_region(total).ok_or(FsBackendError::CorruptMetadata)?;
        if bitmap_lba != expected.bitmap_lba
            || bitmap_sectors != expected.bitmap_sectors
            || inode_lba != expected.inode_lba
            || inode_sectors != expected.inode_sectors
            || data_start != expected.data_start
            || data_sectors != expected.data_sectors
            || inode_count != MAX_INODES
        {
            return Err(FsBackendError::CorruptMetadata);
        }
        Ok(Self { total_sectors: total, layout: expected, inode_count })
    }
}

/// Reports whether the superblock sector at `base_lba` carries no trace of a
/// filesystem: all 512 of its bytes are uniformly `0x00` (a never-written or
/// fully zeroed sector) or uniformly `0xFF` (an erased flash sector).
///
/// WHY the whole sector and not only the 44 content bytes: a formatted
/// superblock carries its magic in the first four bytes and a transaction
/// record at `TXN_OFFSET`, so any real filesystem -- and any corruption that
/// left even one non-zero byte behind -- makes the sector non-uniform. Testing
/// the whole sector means the only thing classified as blank is a sector that
/// looks never-written, which is the one case where formatting destroys
/// nothing.
///
/// WHY this exists: `init_block_filesystem_with_layout` formats the region when
/// the superblock does not decode. Without this check that path cannot tell a
/// fresh disk (safe to format) from a corrupted one (formatting destroys every
/// file in the region -- VFS spills, snapshots, models and package payloads
/// all live here), and a single lost magic byte would silently wipe the device.
/// The check lets the caller format only a provably blank region and refuse a
/// corrupt one, leaving the bytes for recovery.
///
/// The residual it cannot close: a corruption that zeroes the entire superblock
/// sector is indistinguishable from a never-written disk and will still be
/// formatted. Closing that needs a redundant superblock, a format-version
/// change.
pub fn region_is_blank(device: &mut dyn BlockDevice, base_lba: u32) -> Result<bool, FsBackendError> {
    let mut sector = [0u8; SECTOR_SIZE];
    device.read_sector(base_lba + FS_SUPERBLOCK_LBA, &mut sector)?;
    let all_zero = sector.iter().all(|&b| b == 0x00);
    let all_erased = sector.iter().all(|&b| b == 0xFF);
    Ok(all_zero || all_erased)
}

#[derive(Debug, Clone, Copy)]
struct DiskInode {
    used: bool,
    file_size: u64,
    start_sector: u32,
    sector_count: u32,
    path_len: u8,
    path: [u8; MAX_PATH],
}

impl DiskInode {
    fn empty() -> Self {
        Self { used:false, file_size:0, start_sector:0, sector_count:0, path_len:0, path:[0; MAX_PATH] }
    }

    fn encode(&self, out: &mut [u8; INODE_SIZE]) {
        out.fill(0);
        out[0] = self.used as u8;
        out[1..9].copy_from_slice(&self.file_size.to_le_bytes());
        out[9..13].copy_from_slice(&self.start_sector.to_le_bytes());
        out[13..17].copy_from_slice(&self.sector_count.to_le_bytes());
        out[17] = self.path_len;
        out[18..18+MAX_PATH].copy_from_slice(&self.path);
    }

    fn decode(buf: &[u8; INODE_SIZE]) -> Result<Self, FsBackendError> {
        if buf[0] > 1 || buf[17] as usize > MAX_PATH {
            return Err(FsBackendError::CorruptMetadata);
        }
        let mut path=[0u8; MAX_PATH];
        path.copy_from_slice(&buf[18..18+MAX_PATH]);
        Ok(Self {
            used: buf[0] != 0,
            file_size: u64::from_le_bytes([buf[1],buf[2],buf[3],buf[4],buf[5],buf[6],buf[7],buf[8]]),
            start_sector: u32::from_le_bytes([buf[9],buf[10],buf[11],buf[12]]),
            sector_count: u32::from_le_bytes([buf[13],buf[14],buf[15],buf[16]]),
            path_len: buf[17],
            path,
        })
    }

    fn path(&self) -> Result<&str, FsBackendError> {
        core::str::from_utf8(&self.path[..self.path_len as usize])
            .map_err(|_| FsBackendError::CorruptMetadata)
    }

    fn set_path(&mut self, path: &str) {
        let bytes = path.as_bytes();
        let len = bytes.len().min(MAX_PATH);
        self.path[..len].copy_from_slice(&bytes[..len]);
        self.path_len = len as u8;
    }

    /// Bytes the file's reserved extent can hold.
    fn capacity(&self) -> u64 {
        (self.sector_count as u64).saturating_mul(SECTOR_SIZE as u64)
    }
}

pub struct InterFs<'a, D: BlockDevice + ?Sized> {
    device: &'a mut D,
    superblock: Superblock,
    base_lba: u32,
    /// Whether this handle may write to the region.
    ///
    /// WHY the flag lives in the handle rather than in the mount path alone: a
    /// read-only mount that recovered an interrupted transaction has already
    /// written to the region once, and the handle it returns must not be able
    /// to write again. The mount decides whether recovery is needed; the flag
    /// decides what the caller may do afterwards.
    readonly: bool,
    /// Whether mounting this handle recovered an interrupted transaction.
    ///
    /// WHY the mount reports it: a recovery republishes an inode, so a caller
    /// that cached what the filesystem published before the mount is holding a
    /// placement the filesystem has since replaced.
    recovered: bool,
}

impl<'a, D: BlockDevice + ?Sized> InterFs<'a, D> {
    pub fn format(device: &'a mut D) -> Result<Self, FsBackendError> {
        Self::format_at(device, 0)
    }

    pub fn format_at(device: &'a mut D, base_lba: u32) -> Result<Self, FsBackendError> {
        let total = device.sector_count();
        let region_sectors = total.checked_sub(base_lba).ok_or(FsBackendError::NoSpace)?;
        Self::format_region(device, base_lba, region_sectors)
    }

    pub fn format_region(device: &'a mut D, base_lba: u32, region_sectors: u32) -> Result<Self, FsBackendError> {
        let layout = FsLayout::for_region(region_sectors).ok_or(FsBackendError::NoSpace)?;
        // WHY the guard lives here as well as in `storage::filesystem`: this is
        // the destructive primitive. A caller reaching it directly -- a recovery
        // path, a future tool, the serial console -- must not be able to format
        // the device the kernel is executing from. The placement layer guards
        // first so it can report the refusal with the layout it intended; this
        // one is the backstop for everyone else.
        if let Some(range) = SectorRange::new(base_lba, region_sectors) {
            if let WriteVerdict::Refused(refusal) = boot_guard::evaluate_device_writes(device, range) {
                boot_guard::announce_refusal("InterFS format", device, range, None, refusal);
                return Err(FsBackendError::BootDeviceProtected);
            }
        }
        let sb = Superblock { total_sectors: region_sectors, layout, inode_count: MAX_INODES };
        let mut sector=[0u8; SECTOR_SIZE];
        sb.encode(&mut sector);
        device.write_sector(base_lba + FS_SUPERBLOCK_LBA, &sector)?;

        sector.fill(0);
        for lba in layout.bitmap_lba..layout.bitmap_lba + layout.bitmap_sectors {
            device.write_sector(base_lba + lba, &sector)?;
        }
        for lba in layout.inode_lba..layout.inode_lba + layout.inode_sectors {
            device.write_sector(base_lba + lba, &sector)?;
        }
        Ok(Self { device, superblock: sb, base_lba, readonly: false, recovered: false })
    }

    pub fn mount(device: &'a mut D) -> Result<Self, FsBackendError> {
        Self::mount_at(device, 0)
    }

    pub fn mount_at(device: &'a mut D, base_lba: u32) -> Result<Self, FsBackendError> {
        let available = device.sector_count().checked_sub(base_lba).ok_or(FsBackendError::CorruptMetadata)?;
        Self::mount_region(device, base_lba, available)
    }

    pub fn mount_region(device: &'a mut D, base_lba: u32, region_sectors: u32) -> Result<Self, FsBackendError> {
        // WHY mounting is guarded: `recover_transaction` republishes the
        // superblock, so a mount that recovers is not a read. The read path
        // uses `mount_readonly_region`, which skips the recovery write when
        // there is nothing to recover; this path always recovers and is
        // therefore always a write, so it is guarded.
        if let Some(range) = SectorRange::new(base_lba, region_sectors) {
            if let WriteVerdict::Refused(refusal) = boot_guard::evaluate_device_writes(device, range) {
                boot_guard::announce_refusal("InterFS mount", device, range, None, refusal);
                return Err(FsBackendError::BootDeviceProtected);
            }
        }
        let mut sector=[0u8; SECTOR_SIZE];
        device.read_sector(base_lba + FS_SUPERBLOCK_LBA, &mut sector)?;
        let sb=Superblock::decode(&sector)?;
        // The geometry is the one the superblock carries, and it describes the
        // region the filesystem was formatted on. A device that has grown since
        // keeps the filesystem it has -- the spare sectors are simply not part
        // of it -- and a device that has *shrank* would cut the filesystem in
        // half, which is refused.
        if sb.total_sectors > region_sectors {
            return Err(FsBackendError::CorruptMetadata);
        }
        let mut fs = Self { device, superblock: sb, base_lba, readonly: false, recovered: false };
        fs.recover_transaction()?;
        fs.recovered = true;
        Ok(fs)
    }

    /// Opens the region for reading, and writes to it only when it has to.
    ///
    /// WHY this path exists: a read that republished the superblock would be a
    /// write, and a write on a read path is a write the caller did not ask
    /// for -- on the device the kernel is running from, that is the difference
    /// between reading a file and destroying the running image.
    ///
    /// WHY the one write that remains is guarded: an interrupted transaction
    /// left the region in a state where the published inode and the extents on
    /// the medium disagree. Recovery has to republish the superblock to settle
    /// it, and that publication goes through the same boot-area guard the
    /// ordinary mount uses. When there is no transaction outstanding -- the
    /// normal case -- nothing is written at all.
    pub fn mount_readonly_region(device: &'a mut D, base_lba: u32, region_sectors: u32) -> Result<Self, FsBackendError> {
        let mut sector=[0u8; SECTOR_SIZE];
        device.read_sector(base_lba + FS_SUPERBLOCK_LBA, &mut sector)?;
        let sb=Superblock::decode(&sector)?;
        if sb.total_sectors > region_sectors {
            return Err(FsBackendError::CorruptMetadata);
        }
        let mut raw=[0u8; TXN_SIZE];
        raw.copy_from_slice(&sector[TXN_OFFSET..TXN_OFFSET+TXN_SIZE]);
        if FsTransaction::decode(&raw).is_some() {
            let mut fs = Self::mount_region(device, base_lba, region_sectors)?;
            fs.readonly = true;
            return Ok(fs);
        }
        Ok(Self { device, superblock: sb, base_lba, readonly: true, recovered: false })
    }

    /// Whether mounting this handle recovered an interrupted transaction.
    ///
    /// WHY a caller outside the filesystem asks: a caller that caches what the
    /// filesystem published has to forget it when the filesystem republishes an
    /// inode underneath it.
    pub fn recovered(&self) -> bool {
        self.recovered
    }

    /// The placement the filesystem published for a path.
    ///
    /// WHY this is public: the storage layer resolves a path once and then
    /// moves the file's bytes without mounting the filesystem again. The
    /// resolution is the expensive part -- it walks the inode table -- and the
    /// bytes are not.
    pub fn placement_of(&mut self, path: &str) -> Result<(u32, u64, u32), FsBackendError> {
        Self::validate_path(path)?;
        let (_index, inode) = self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        Ok((inode.start_sector, inode.file_size, inode.sector_count))
    }

    /// Whether this handle may write to the region.
    pub fn is_readonly(&self) -> bool { self.readonly }

    /// Refuses a write on a read-only handle.
    fn ensure_writable(&self) -> Result<(), FsBackendError> {
        if self.readonly { return Err(FsBackendError::ReadOnly); }
        Ok(())
    }

    fn write_transaction(&mut self, txn: &FsTransaction) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        let mut sector=[0u8; SECTOR_SIZE];
        self.device.read_sector(self.base_lba + FS_SUPERBLOCK_LBA, &mut sector)?;
        let mut encoded=[0u8; TXN_SIZE];
        txn.encode(&mut encoded);
        sector[TXN_OFFSET..TXN_OFFSET + TXN_SIZE].copy_from_slice(&encoded);
        self.device.write_sector(self.base_lba + FS_SUPERBLOCK_LBA, &sector)?;
        self.device.flush()?;
        Ok(())
    }

    fn clear_transaction(&mut self) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        let mut sector=[0u8; SECTOR_SIZE];
        self.device.read_sector(self.base_lba + FS_SUPERBLOCK_LBA, &mut sector)?;
        sector[TXN_OFFSET..TXN_OFFSET + TXN_SIZE].fill(0);
        self.device.write_sector(self.base_lba + FS_SUPERBLOCK_LBA, &sector)?;
        self.device.flush()?;
        Ok(())
    }

    fn inode_matches(&mut self, index: u32, used: bool, size: u64, start: u32, count: u32) -> Result<bool, FsBackendError> {
        let inode = self.read_inode(index)?;
        Ok(inode.used == used && inode.file_size == size && inode.start_sector == start && inode.sector_count == count)
    }

    fn recover_transaction(&mut self) -> Result<(), FsBackendError> {
        let mut sector=[0u8; SECTOR_SIZE];
        self.device.read_sector(self.base_lba + FS_SUPERBLOCK_LBA, &mut sector)?;
        let mut raw=[0u8; TXN_SIZE];
        raw.copy_from_slice(&sector[TXN_OFFSET..TXN_OFFSET + TXN_SIZE]);
        let Some(txn)=FsTransaction::decode(&raw) else { return Ok(()); };
        if txn.inode_index >= MAX_INODES { return Err(FsBackendError::CorruptMetadata); }

        // An in-place extension keeps the same extent, so there is nothing to
        // free: whichever size the inode carries is the file's size, and the
        // bytes past it are not part of the file.
        if txn.op == TxnOp::Extend as u8 {
            return self.clear_transaction();
        }

        let current_new = self.inode_matches(txn.inode_index, txn.new_used, txn.new_size, txn.new_start, txn.new_count)?;
        let current_old = self.inode_matches(txn.inode_index, txn.old_used, txn.old_size, txn.old_start, txn.old_count)?;
        if current_new {
            if txn.old_count != 0 { self.free_extent(txn.old_start, txn.old_count)?; }
        } else if current_old {
            if txn.new_count != 0 { self.free_extent(txn.new_start, txn.new_count)?; }
        } else {
            return Err(FsBackendError::CorruptMetadata);
        }
        self.clear_transaction()?;
        Ok(())
    }

    /// Sectors of data the filesystem can address.
    pub fn capacity_sectors(&self) -> u32 { self.superblock.layout.data_sectors }
    /// Bytes of data the filesystem can hold.
    pub fn capacity_bytes(&self) -> u64 { self.superblock.layout.capacity_bytes() }
    pub fn max_inodes(&self) -> u32 { self.superblock.inode_count }
    /// The geometry this filesystem was formatted with.
    pub fn layout(&self) -> FsLayout { self.superblock.layout }
    /// Sectors of the region this filesystem occupies.
    pub fn region_sectors(&self) -> u32 { self.superblock.total_sectors }

    fn read_inode(&mut self, index: u32) -> Result<DiskInode, FsBackendError> {
        if index >= MAX_INODES { return Err(FsBackendError::CorruptMetadata); }
        let lba=self.superblock.layout.inode_lba + index / INODES_PER_SECTOR as u32;
        let offset=(index as usize % INODES_PER_SECTOR) * INODE_SIZE;
        let mut sector=[0u8; SECTOR_SIZE];
        self.device.read_sector(self.base_lba + lba,&mut sector)?;
        let mut raw=[0u8; INODE_SIZE];
        raw.copy_from_slice(&sector[offset..offset+INODE_SIZE]);
        let inode = DiskInode::decode(&raw)?;
        if !inode.used {
            return Ok(inode);
        }

        let path = inode.path()?;
        if path.is_empty() || !path.starts_with('/') || path.contains("//") {
            return Err(FsBackendError::CorruptMetadata);
        }

        if inode.file_size == 0 {
            if inode.start_sector != 0 || inode.sector_count != 0 {
                return Err(FsBackendError::CorruptMetadata);
            }
        } else {
            if inode.sector_count == 0 || inode.start_sector.checked_add(inode.sector_count)
                .map_or(true, |end| end > self.superblock.layout.data_sectors)
            {
                return Err(FsBackendError::CorruptMetadata);
            }
            let capacity = (inode.sector_count as u64) * SECTOR_SIZE as u64;
            if inode.file_size > capacity {
                return Err(FsBackendError::CorruptMetadata);
            }
        }
        Ok(inode)
    }

    fn write_inode(&mut self, index: u32, inode: &DiskInode) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        if index >= MAX_INODES { return Err(FsBackendError::CorruptMetadata); }
        let lba=self.superblock.layout.inode_lba + index / INODES_PER_SECTOR as u32;
        let offset=(index as usize % INODES_PER_SECTOR) * INODE_SIZE;
        let mut sector=[0u8; SECTOR_SIZE];
        self.device.read_sector(self.base_lba + lba,&mut sector)?;
        let mut raw=[0u8; INODE_SIZE];
        inode.encode(&mut raw);
        sector[offset..offset+INODE_SIZE].copy_from_slice(&raw);
        self.device.write_sector(self.base_lba + lba,&sector)?;
        Ok(())
    }

    /// Whether a data sector is allocated.
    #[allow(dead_code)]
    fn bitmap_bit(&mut self, block: u32) -> Result<bool, FsBackendError> {
        if block >= self.superblock.layout.data_sectors { return Err(FsBackendError::CorruptMetadata); }
        let byte_index=block as usize / 8;
        let bit=1u8 << (block % 8);
        let lba=self.superblock.layout.bitmap_lba + (byte_index / SECTOR_SIZE) as u32;
        let mut sector=[0u8; SECTOR_SIZE];
        self.device.read_sector(self.base_lba + lba, &mut sector)?;
        Ok((sector[byte_index % SECTOR_SIZE] & bit) != 0)
    }

    /// Allocates or releases one data sector in the bitmap.
    #[allow(dead_code)]
    fn set_bitmap_bit(&mut self, block: u32, used: bool) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        if block >= self.superblock.layout.data_sectors { return Err(FsBackendError::CorruptMetadata); }
        let byte_index=block as usize / 8;
        let bit=1u8 << (block % 8);
        let lba=self.superblock.layout.bitmap_lba + (byte_index / SECTOR_SIZE) as u32;
        let mut sector=[0u8; SECTOR_SIZE];
        self.device.read_sector(self.base_lba + lba, &mut sector)?;
        if used { sector[byte_index % SECTOR_SIZE] |= bit; }
        else { sector[byte_index % SECTOR_SIZE] &= !bit; }
        self.device.write_sector(self.base_lba + lba, &sector)?;
        Ok(())
    }

    fn find_free_extent(&mut self, needed: u32) -> Result<u32, FsBackendError> {
        if needed == 0 { return Ok(0); }
        let max = self.superblock.layout.data_sectors;
        let mut run = 0u32;
        let mut start = 0u32;
        let mut cur_lba = u32::MAX;
        let mut cur_sector = [0u8; SECTOR_SIZE];
        for block in 0..max {
            let byte_index = block as usize / 8;
            let bit = 1u8 << (block % 8);
            let lba = self.superblock.layout.bitmap_lba + (byte_index / SECTOR_SIZE) as u32;
            if lba != cur_lba {
                self.device.read_sector(self.base_lba + lba, &mut cur_sector)?;
                cur_lba = lba;
            }
            let used = (cur_sector[byte_index % SECTOR_SIZE] & bit) != 0;
            if !used {
                if run == 0 { start = block; }
                run += 1;
                if run >= needed { return Ok(start); }
            } else {
                run = 0;
            }
        }
        Err(FsBackendError::NoSpace)
    }

    /// The longest consecutive free run and the total free sectors, read from
    /// the on-disk allocation bitmap.
    ///
    /// WHY this walks the whole bitmap when `find_free_extent` can stop early:
    /// `find_free_extent` answers "is there a run of N", and a refusal has to
    /// answer "how large is the largest run there is". The first question is
    /// settled by the first hit; the second is not settled until every bit has
    /// been read. This is the difference between a bare `NoSpace` and a number
    /// the operator can act on.
    ///
    /// WHY it reads one bitmap sector at a time and caches it: the bitmap is
    /// sized from the region, so a 6 GiB disk carries 3,071 bitmap sectors.
    /// Re-reading the sector for each of the 12,573,152 bits it addresses would
    /// turn one pass into four thousand times as many reads.
    fn measure_free_sectors(&mut self) -> Result<(u32, u32), FsBackendError> {
        let max = self.superblock.layout.data_sectors;
        let mut cur_lba = u32::MAX;
        let mut cur_sector = [0u8; SECTOR_SIZE];
        let mut run = 0u32;
        let mut largest = 0u32;
        let mut free = 0u32;
        for block in 0..max {
            let byte_index = block as usize / 8;
            let bit = 1u8 << (block % 8);
            let lba = self.superblock.layout.bitmap_lba + (byte_index / SECTOR_SIZE) as u32;
            if lba != cur_lba {
                self.device.read_sector(self.base_lba + lba, &mut cur_sector)?;
                cur_lba = lba;
            }
            if (cur_sector[byte_index % SECTOR_SIZE] & bit) != 0 {
                if run > largest { largest = run; }
                run = 0;
            } else {
                run += 1;
                free += 1;
            }
        }
        if run > largest { largest = run; }
        Ok((largest, free))
    }

    /// The largest single-extent file this disk can hold right now, in bytes.
    ///
    /// WHY this is published: the bound is a property of the disk at the moment
    /// of the ask, so a caller that wants to state the maximum model size has to
    /// read it off the device rather than recite a constant that will be wrong
    /// on the next one.
    pub fn largest_free_extent_bytes(&mut self) -> Result<u64, FsBackendError> {
        let (largest, _) = self.measure_free_sectors()?;
        Ok((largest as u64).saturating_mul(SECTOR_SIZE as u64))
    }

    /// Measures what the disk can hold for `asked_bytes`, before writing.
    pub fn space_report(&mut self, asked_bytes: u64) -> Result<SpaceReport, FsBackendError> {
        let (largest, free) = self.measure_free_sectors()?;
        Ok(SpaceReport {
            asked_bytes,
            largest_free_run_bytes: (largest as u64).saturating_mul(SECTOR_SIZE as u64),
            free_bytes: (free as u64).saturating_mul(SECTOR_SIZE as u64),
            data_region_bytes: self.superblock.layout.capacity_bytes(),
        })
    }

    fn set_extent_bitmap(&mut self, start: u32, count: u32, used: bool) -> Result<(), FsBackendError> {
        if count == 0 { return Ok(()); }
        if start.checked_add(count).unwrap_or(u32::MAX) > self.superblock.layout.data_sectors {
            return Err(FsBackendError::CorruptMetadata);
        }
        let mut cur_lba = u32::MAX;
        let mut cur_sector = [0u8; SECTOR_SIZE];
        let mut dirty = false;
        for block in start..start + count {
            let byte_index = block as usize / 8;
            let bit = 1u8 << (block % 8);
            let lba = self.superblock.layout.bitmap_lba + (byte_index / SECTOR_SIZE) as u32;
            if lba != cur_lba {
                if dirty && cur_lba != u32::MAX {
                    self.device.write_sector(self.base_lba + cur_lba, &cur_sector)?;
                }
                self.device.read_sector(self.base_lba + lba, &mut cur_sector)?;
                cur_lba = lba;
            }
            if used {
                cur_sector[byte_index % SECTOR_SIZE] |= bit;
            } else {
                cur_sector[byte_index % SECTOR_SIZE] &= !bit;
            }
            dirty = true;
        }
        if dirty && cur_lba != u32::MAX {
            self.device.write_sector(self.base_lba + cur_lba, &cur_sector)?;
        }
        Ok(())
    }

    fn mark_extent(&mut self, start: u32, count: u32) -> Result<(), FsBackendError> {
        self.set_extent_bitmap(start, count, true)
    }

    fn free_extent(&mut self, start: u32, count: u32) -> Result<(), FsBackendError> {
        self.set_extent_bitmap(start, count, false)
    }

    fn find_inode(&mut self, path: &str) -> Result<Option<(u32, DiskInode)>, FsBackendError> {
        // WHY the table is read in one command: the walk below touches every
        // inode the table holds, and the device moves the whole table in a
        // single read. One read of sixteen kibibytes is one bus-master
        // transfer; thirty-two reads of one sector each is thirty-two of them,
        // and each one costs the guest a command.
        //
        // WHY the walk stays linear: the table holds 256 inodes and there is
        // no index to binary-search, so the cost is the table's own size and
        // not the file's position in it.
        let start = self.superblock.layout.inode_lba;
        let mut table = [0u8; (INODE_SECTORS as usize) * SECTOR_SIZE];
        self.device.read(self.base_lba + start, &mut table)?;
        for index in 0..MAX_INODES {
            let offset = index as usize * INODE_SIZE;
            let mut raw = [0u8; INODE_SIZE];
            raw.copy_from_slice(&table[offset..offset + INODE_SIZE]);
            let inode = DiskInode::decode(&raw)?;
            if inode.used && inode.path()? == path {
                return Ok(Some((index, inode)));
            }
        }
        Ok(None)
    }

    /// Visits the path of every used inode whose path starts with `prefix`.
    ///
    /// WHY a scan primitive exists: a lookup by name cannot find a file whose
    /// name nobody remembers, and the blob store's boot-time orphan sweep is
    /// exactly that case -- a content-addressed payload file a power loss
    /// stranded on the medium with no journal record referencing it. The inode
    /// table is the only place that enumerates everything the filesystem
    /// holds, so the sweep enumerates it here, once, bounded.
    ///
    /// WHY the bound is structural and not a parameter: the table holds exactly
    /// `MAX_INODES` records and the scan reads the whole table in one device
    /// command (the `find_inode` idiom), so this visits at most `MAX_INODES`
    /// paths, allocates nothing, and cannot run longer than the table itself.
    /// A boot-time janitor must be bounded by construction, not by caller
    /// discipline: a disk full of orphans costs one table read plus one visit
    /// per entry, never more.
    ///
    /// WHY an undecodable inode is skipped rather than fatal: this primitive
    /// serves a best-effort sweep in which one unreadable record must not stop
    /// the rest of the scan or brick the boot. `check_integrity` remains the
    /// tool that reports corruption, and a caller that needs an all-or-nothing
    /// view uses that instead.
    ///
    /// `visit` returns `false` to stop the enumeration early; the scan then
    /// ends and `Ok(())` is returned. Device read failures propagate, because
    /// a scan that could not read the table has visited nothing and the caller
    /// has to be able to tell that apart from "the table holds no matches".
    pub fn for_each_path_with_prefix(
        &mut self,
        prefix: &str,
        visit: &mut dyn FnMut(&str) -> bool,
    ) -> Result<(), FsBackendError> {
        Self::validate_path(prefix)?;
        let start = self.superblock.layout.inode_lba;
        let mut table = [0u8; (INODE_SECTORS as usize) * SECTOR_SIZE];
        self.device.read(self.base_lba + start, &mut table)?;
        for index in 0..MAX_INODES {
            let offset = index as usize * INODE_SIZE;
            let mut raw = [0u8; INODE_SIZE];
            raw.copy_from_slice(&table[offset..offset + INODE_SIZE]);
            let inode = match DiskInode::decode(&raw) {
                Ok(inode) => inode,
                // A record this build cannot decode says nothing trustworthy
                // about its path: skip it and keep the scan bounded and alive.
                Err(_) => continue,
            };
            if !inode.used {
                continue;
            }
            let path = match inode.path() {
                Ok(path) if path.starts_with(prefix) => path,
                _ => continue,
            };
            if !visit(path) {
                break;
            }
        }
        Ok(())
    }

    /// The first free inode index, or `TooManyFiles` when the table is full.
    fn alloc_inode_index(&mut self) -> Result<u32, FsBackendError> {
        let start = self.superblock.layout.inode_lba;
        let mut table = [0u8; (INODE_SECTORS as usize) * SECTOR_SIZE];
        self.device.read(self.base_lba + start, &mut table)?;
        for index in 0..MAX_INODES {
            let offset = index as usize * INODE_SIZE;
            let mut raw = [0u8; INODE_SIZE];
            raw.copy_from_slice(&table[offset..offset + INODE_SIZE]);
            let inode = DiskInode::decode(&raw)?;
            if !inode.used { return Ok(index); }
        }
        Err(FsBackendError::TooManyFiles)
    }

    fn validate_path(path: &str) -> Result<(), FsBackendError> {
        if path.is_empty() || !path.starts_with('/') || path.len() > MAX_PATH || path.contains("//") {
            return Err(FsBackendError::InvalidPath);
        }
        Ok(())
    }

    /// Writes `data` into the file's reserved extent at `offset`.
    ///
    /// A sector that is only partly covered is read, patched and written back,
    /// because a streamed write lands on arbitrary byte offsets.
    fn write_extent_bytes(&mut self, inode: &DiskInode, offset: u64, data: &[u8]) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        let mut written = 0usize;
        while written < data.len() {
            let absolute = offset + written as u64;
            let sector_index = (absolute / SECTOR_SIZE as u64) as u32;
            let within = (absolute % SECTOR_SIZE as u64) as usize;
            let take = core::cmp::min(SECTOR_SIZE - within, data.len() - written);
            let lba = self.base_lba + self.superblock.layout.data_start + inode.start_sector + sector_index;
            // WHY whole sectors go out in one command: a payload the device
            // writes whole -- a model file, an update image -- is written in
            // sixty-four kibibytes of whole sectors, and a command per sector
            // is a command per five hundred and twelve bytes. The device is
            // asked for what it moves in one command and splits the rest
            // itself, so this stays correct on a transport with a smaller
            // window.
            if within == 0 && take == SECTOR_SIZE {
                let aligned = (data.len() - written) / SECTOR_SIZE * SECTOR_SIZE;
                if aligned > 0 {
                    self.device.write(lba, &data[written..written + aligned])?;
                    written += aligned;
                    continue;
                }
            }
            let mut sector = [0u8; SECTOR_SIZE];
            self.device.read_sector(lba, &mut sector)?;
            sector[within..within + take].copy_from_slice(&data[written..written + take]);
            self.device.write_sector(lba, &sector)?;
            written += take;
        }
        Ok(())
    }

    /// Reads up to `out.len()` bytes from the file's extent at `offset`.
    ///
    /// WHY the range read: a file is a contiguous extent, so the aligned part
    /// of a read is one range and not one request per sector. The bytes that
    /// cross a sector boundary are still copied out of a single sector, so the
    /// content the caller receives is the same either way.
    fn read_extent_bytes(&mut self, inode: &DiskInode, offset: u64, out: &mut [u8]) -> Result<usize, FsBackendError> {
        let mut copied = 0usize;
        while copied < out.len() {
            let absolute = offset + copied as u64;
            let sector_index = (absolute / SECTOR_SIZE as u64) as u32;
            let within = (absolute % SECTOR_SIZE as u64) as usize;
            let lba = self.base_lba + self.superblock.layout.data_start + inode.start_sector + sector_index;
            if within == 0 {
                let aligned = (out.len() - copied) / SECTOR_SIZE * SECTOR_SIZE;
                if aligned > 0 {
                    self.device.read(lba, &mut out[copied..copied + aligned])?;
                    copied += aligned;
                    continue;
                }
            }
            let take = core::cmp::min(SECTOR_SIZE - within, out.len() - copied);
            let mut sector = [0u8; SECTOR_SIZE];
            self.device.read_sector(lba, &mut sector)?;
            out[copied..copied + take].copy_from_slice(&sector[within..within + take]);
            copied += take;
        }
        Ok(copied)
    }

    /// Moves a file's extent to a larger one, keeping the bytes it holds.
    ///
    /// WHY geometric growth: a streamed writer that does not know the final
    /// size would otherwise relocate the file on every chunk, and the copy
    /// would make writing a file quadratic in its size. Doubling keeps the
    /// number of relocations logarithmic and the total copy linear.
    fn grow_extent(&mut self, index: u32, old: &DiskInode, needed: u64) -> Result<DiskInode, FsBackendError> {
        let old_capacity = old.capacity();
        let target = core::cmp::max(needed, old_capacity.saturating_mul(2));
        let exact = sectors_for(needed).ok_or(FsBackendError::FileTooLarge)?;
        let room = self.superblock.layout.data_sectors;
        let mut chosen: Option<(u32, u32)> = None;
        if let Some(sectors) = sectors_for(target).filter(|s| *s <= room) {
            if let Ok(start) = self.find_free_extent(sectors) {
                chosen = Some((start, sectors));
            }
        }
        if chosen.is_none() {
            // Fragmentation must not stop a file that still fits: fall back to
            // exactly the size the caller asked for.
            let start = self.find_free_extent(exact)?;
            chosen = Some((start, exact));
        }
        let (start, sectors) = chosen.ok_or(FsBackendError::NoSpace)?;
        let mut inode = *old;
        inode.start_sector = start;
        inode.sector_count = sectors;
        self.relocate_extent(index, old, &inode)
    }

    /// Publishes a new extent for a file and releases the old one.
    fn relocate_extent(&mut self, index: u32, old: &DiskInode, new: &DiskInode) -> Result<DiskInode, FsBackendError> {
        let txn = FsTransaction {
            op: TxnOp::Write as u8,
            inode_index: index,
            old_used: old.used, old_size: old.file_size, old_start: old.start_sector, old_count: old.sector_count,
            new_used: new.used, new_size: new.file_size, new_start: new.start_sector, new_count: new.sector_count,
        };
        self.write_transaction(&txn)?;
        if let Err(e) = self.mark_extent(new.start_sector, new.sector_count) {
            let _ = self.clear_transaction();
            return Err(e);
        }
        // The old bytes are copied before the inode is published, so the file
        // never points at an extent that does not hold its content yet.
        if let Err(e) = self.copy_extent(old, new) {
            let _ = self.free_extent(new.start_sector, new.sector_count);
            let _ = self.clear_transaction();
            return Err(e);
        }
        // Flush the copied bytes before publishing the inode that names them.
        self.device.flush()?;
        if let Err(e) = self.write_inode(index, new) {
            let _ = self.free_extent(new.start_sector, new.sector_count);
            let _ = self.clear_transaction();
            return Err(e);
        }
        if old.sector_count != 0 {
            self.free_extent(old.start_sector, old.sector_count)?;
        }
        self.clear_transaction()?;
        Ok(*new)
    }

    /// Copies the bytes a file holds from one extent into another.
    fn copy_extent(&mut self, old: &DiskInode, new: &DiskInode) -> Result<(), FsBackendError> {
        if old.file_size == 0 { return Ok(()); }
        let mut copied = 0u64;
        while copied < old.file_size {
            let take = core::cmp::min(SECTOR_SIZE as u64, old.file_size - copied) as usize;
            let mut sector = [0u8; SECTOR_SIZE];
            let src = self.base_lba + self.superblock.layout.data_start + old.start_sector + (copied / SECTOR_SIZE as u64) as u32;
            let dst = self.base_lba + self.superblock.layout.data_start + new.start_sector + (copied / SECTOR_SIZE as u64) as u32;
            self.device.read_sector(src, &mut sector)?;
            self.device.write_sector(dst, &sector)?;
            copied += take as u64;
        }
        Ok(())
    }

    pub fn create_file(&mut self, path: &str, data: &[u8]) -> Result<u32, FsBackendError> {
        self.ensure_writable()?;
        Self::validate_path(path)?;
        if self.find_inode(path)?.is_some() { return Err(FsBackendError::InvalidPath); }
        let data_len = data.len() as u64;
        if data_len > (self.superblock.layout.data_sectors as u64).saturating_mul(SECTOR_SIZE as u64) {
            return Err(FsBackendError::FileTooLarge);
        }
        let sectors=sectors_for(data_len).unwrap_or(0);
        let index=self.alloc_inode_index()?;
        let start=self.find_free_extent(sectors)?;
        let mut inode=DiskInode::empty();
        inode.used=true;
        inode.file_size=data_len;
        inode.start_sector=if sectors == 0 { 0 } else { start };
        inode.sector_count=sectors;
        inode.set_path(path);
        let txn = FsTransaction {
            op: TxnOp::Create as u8,
            inode_index: index,
            old_used: false, old_size: 0, old_start: 0, old_count: 0,
            new_used: true, new_size: inode.file_size, new_start: inode.start_sector, new_count: inode.sector_count,
        };
        if let Err(e)=self.write_transaction(&txn) {
            return Err(e);
        }
        if let Err(e)=self.mark_extent(start,sectors) {
            let _=self.free_extent(start,sectors);
            let _=self.clear_transaction();
            return Err(e);
        }
        for block in 0..sectors {
            let mut sector=[0u8; SECTOR_SIZE];
            let begin=block as usize*SECTOR_SIZE;
            let end=(begin+SECTOR_SIZE).min(data.len());
            if begin<end { sector[..end-begin].copy_from_slice(&data[begin..end]); }
            if let Err(e)=self.device.write_sector(self.base_lba + self.superblock.layout.data_start+start+block,&sector) {
                let _=self.free_extent(start,sectors);
                let _=self.clear_transaction();
                return Err(e.into());
            }
        }
        // Flush the data before publishing the inode, so a power cut cannot
        // leave a durable inode pointing at non-durable data.
        self.device.flush()?;
        if let Err(e)=self.write_inode(index,&inode) {
            let _=self.free_extent(start,sectors);
            return Err(e);
        }
        self.clear_transaction()?;
        Ok(index)
    }

    /// Creates a file whose extent is reserved for `capacity` bytes.
    ///
    /// WHY a reserved extent rather than one that grows with the content: a
    /// streamed write must not relocate the file's blocks on every chunk. The
    /// reservation is made once, and each chunk is then an in-place sector
    /// write.
    pub fn create_stream(&mut self, path: &str, capacity: u64) -> Result<u32, FsBackendError> {
        Self::validate_path(path)?;
        if self.find_inode(path)?.is_some() { return Err(FsBackendError::InvalidPath); }
        let sectors = sectors_for(capacity).ok_or(FsBackendError::FileTooLarge)?;
        if sectors > self.superblock.layout.data_sectors {
            return Err(FsBackendError::FileTooLarge);
        }
        let index = self.alloc_inode_index()?;
        let start = self.find_free_extent(sectors)?;
        let mut inode = DiskInode::empty();
        inode.used = true;
        inode.file_size = 0;
        inode.start_sector = if sectors == 0 { 0 } else { start };
        inode.sector_count = sectors;
        inode.set_path(path);
        let txn = FsTransaction {
            op: TxnOp::Create as u8,
            inode_index: index,
            old_used: false, old_size: 0, old_start: 0, old_count: 0,
            new_used: true, new_size: inode.file_size, new_start: inode.start_sector, new_count: inode.sector_count,
        };
        self.write_transaction(&txn)?;
        if let Err(e) = self.mark_extent(start, sectors) {
            let _ = self.free_extent(start, sectors);
            let _ = self.clear_transaction();
            return Err(e);
        }
        if let Err(e) = self.write_inode(index, &inode) {
            let _ = self.free_extent(start, sectors);
            return Err(e);
        }
        self.clear_transaction()?;
        Ok(index)
    }

    /// The published size of a file, in bytes.
    pub fn file_len(&mut self, path: &str) -> Result<u64, FsBackendError> {
        Self::validate_path(path)?;
        let (_index, inode) = self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        Ok(inode.file_size)
    }

    /// Publishes the size of a file whose bytes were written in place.
    ///
    /// WHY this exists: a payload copied in chunks writes each chunk's bytes
    /// through the device directly, and the only metadata that changes is the
    /// published length. Publishing that length is the same commit the
    /// general write performs, and this performs it without a second walk of
    /// the inode table to reach an inode the caller already located.
    ///
    /// WHY the placed extent is checked against the medium: the caller's
    /// placement says where the bytes went, and if the medium disagrees the
    /// length would be published over a file the caller did not write.
    pub fn publish_length(
        &mut self,
        path: &str,
        placement: &(u32, u64),
        new_size: u64,
    ) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        Self::validate_path(path)?;
        let (index, inode) = self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        if inode.start_sector != placement.0 || inode.file_size != placement.1 {
            // The file moved under the caller, which means the bytes it wrote
            // landed somewhere else. Publishing a length here would record a
            // size for content that is not this file's.
            return Err(FsBackendError::IntegrityViolation);
        }
        if new_size <= inode.file_size {
            return Ok(());
        }
        let capacity = inode.capacity();
        if new_size > capacity {
            return Err(FsBackendError::FileTooLarge);
        }
        let txn = FsTransaction {
            op: TxnOp::Extend as u8,
            inode_index: index,
            old_used: inode.used,
            old_size: inode.file_size,
            old_start: inode.start_sector,
            old_count: inode.sector_count,
            new_used: inode.used,
            new_size,
            new_start: inode.start_sector,
            new_count: inode.sector_count,
        };
        self.write_transaction(&txn)?;
        let mut updated = inode;
        updated.file_size = new_size;
        if let Err(e) = self.write_inode(index, &updated) {
            let _ = self.clear_transaction();
            return Err(e);
        }
        self.clear_transaction()?;
        Ok(())
    }

    /// Makes sure a file exists with room for `capacity` bytes.
    ///
    /// An existing file keeps its bytes and is grown if it does not have the
    /// room; a missing one is created with a reserved extent.
    pub fn reserve_stream(&mut self, path: &str, capacity: u64) -> Result<(), FsBackendError> {
        Self::validate_path(path)?;
        match self.find_inode(path)? {
            Some((index, inode)) => {
                if inode.capacity() >= capacity { return Ok(()); }
                self.grow_extent(index, &inode, capacity)?;
                Ok(())
            }
            None => {
                self.create_stream(path, capacity)?;
                Ok(())
            }
        }
    }

    /// Writes `data` at `offset` inside a file, growing the file if needed.
    ///
    /// WHY the size is published separately from the bytes: the size is the
    /// file's commit point. A crash between the byte write and the size
    /// publication leaves the file at its old size, and the bytes past it are
    /// not part of the file.
    pub fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<usize, FsBackendError> {
        self.ensure_writable()?;
        Self::validate_path(path)?;
        if data.is_empty() { return Ok(0); }
        let (index, inode) = self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        let end = offset.checked_add(data.len() as u64).ok_or(FsBackendError::FileTooLarge)?;
        let mut current = inode;
        if end > current.capacity() {
            current = self.grow_extent(index, &current, end)?;
        }
        self.write_extent_bytes(&current, offset, data)?;
        if end > current.file_size {
            let txn = FsTransaction {
                op: TxnOp::Extend as u8,
                inode_index: index,
                old_used: current.used, old_size: current.file_size, old_start: current.start_sector, old_count: current.sector_count,
                new_used: current.used, new_size: end, new_start: current.start_sector, new_count: current.sector_count,
            };
            self.write_transaction(&txn)?;
            let mut updated = current;
            updated.file_size = end;
            if let Err(e) = self.write_inode(index, &updated) {
                let _ = self.clear_transaction();
                return Err(e);
            }
            self.clear_transaction()?;
        }
        Ok(data.len())
    }

    /// Reads up to `out.len()` bytes from a file at `offset`.
    pub fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, FsBackendError> {
        Self::validate_path(path)?;
        let (_index, inode) = self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        if offset >= inode.file_size || out.is_empty() { return Ok(0); }
        let available = (inode.file_size - offset) as usize;
        let take = core::cmp::min(available, out.len());
        self.read_extent_bytes(&inode, offset, &mut out[..take])
    }

    pub fn read_file(&mut self, path: &str, out: &mut [u8]) -> Result<usize, FsBackendError> {
        Self::validate_path(path)?;
        let (_index,inode)=self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        if inode.file_size == 0 { return Ok(0); }
        if inode.sector_count == 0 || inode.start_sector.checked_add(inode.sector_count).unwrap_or(u32::MAX) > self.superblock.layout.data_sectors {
            return Err(FsBackendError::CorruptMetadata);
        }
        if out.len() < inode.file_size as usize { return Err(FsBackendError::FileTooLarge); }
        let size = inode.file_size as usize;
        let full = size / SECTOR_SIZE;
        let tail = size % SECTOR_SIZE;
        let base = self.base_lba + self.superblock.layout.data_start + inode.start_sector;
        if full > 0 {
            // WHY the range read: the whole sectors of the file are one
            // contiguous range, so they are fetched in one request. The bytes
            // that follow are the tail of the last sector and are copied out
            // of that sector, exactly as before.
            self.device.read(base, &mut out[..full * SECTOR_SIZE])?;
        }
        if tail > 0 {
            let mut sector=[0u8; SECTOR_SIZE];
            self.device.read_sector(base + full as u32, &mut sector)?;
            out[full * SECTOR_SIZE..full * SECTOR_SIZE + tail].copy_from_slice(&sector[..tail]);
        }
        Ok(size)
    }

    /// Replaces file contents through the atomic transaction protocol: the intent
    /// is durable before extent reservation, payload is written before inode
    /// publication, and recovery finalizes or rolls back an interrupted update.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        Self::validate_path(path)?;
        let (index,old)=self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        let data_len = data.len() as u64;
        if data_len > (self.superblock.layout.data_sectors as u64).saturating_mul(SECTOR_SIZE as u64) {
            return Err(FsBackendError::FileTooLarge);
        }
        let sectors=sectors_for(data_len).unwrap_or(0);
        let start=self.find_free_extent(sectors)?;
        let mut inode=old;
        inode.file_size=data_len;
        inode.start_sector=if sectors == 0 { 0 } else { start };
        inode.sector_count=sectors;
        let txn = FsTransaction {
            op: TxnOp::Write as u8,
            inode_index: index,
            old_used: old.used, old_size: old.file_size, old_start: old.start_sector, old_count: old.sector_count,
            new_used: inode.used, new_size: inode.file_size, new_start: inode.start_sector, new_count: inode.sector_count,
        };
        self.write_transaction(&txn)?;
        if let Err(e)=self.mark_extent(start,sectors) {
            let _=self.clear_transaction();
            return Err(e);
        }
        for block in 0..sectors {
            let mut sector=[0u8; SECTOR_SIZE];
            let begin=block as usize*SECTOR_SIZE;
            let end=(begin+SECTOR_SIZE).min(data.len());
            if begin<end { sector[..end-begin].copy_from_slice(&data[begin..end]); }
            if let Err(e)=self.device.write_sector(self.base_lba + self.superblock.layout.data_start+start+block,&sector) {
                let _=self.free_extent(start,sectors);
                let _=self.clear_transaction();
                return Err(e.into());
            }
        }
        // Flush the data before publishing the inode, so a power cut cannot
        // leave a durable inode pointing at non-durable data.
        self.device.flush()?;
        if let Err(e)=self.write_inode(index,&inode) {
            let _=self.free_extent(start,sectors);
            return Err(e);
        }
        // WHY the cleanup does not fail the write: the inode is durable, so
        // the file was written. Reporting a failure here would tell the
        // caller to undo a write the device already kept, and the caller would
        // delete the payload the durable record names. The recovery path
        // finishes this bookkeeping: it sees the new inode, frees the old
        // extent, and clears the transaction record.
        if self.free_extent(old.start_sector,old.sector_count).is_err() {
            crate::console::print_line(&format!(
                "[INTERFS] the old extent of {} could not be freed; the write stands.",
                path
            ));
        }
        if self.clear_transaction().is_err() {
            crate::console::print_line(&format!(
                "[INTERFS] the transaction record of {} could not be cleared; the write stands.",
                path
            ));
        }
        Ok(())
    }

    /// Resizes a file while preserving existing bytes and zero-filling growth.
    ///
    /// The final publication uses the existing write transaction protocol, so a
    /// crash cannot expose a partially rewritten inode or leaked extent.
    ///
    /// WHY it does not rewrite the whole file: the old implementation read the
    /// file into a buffer and wrote it back, which needs as much memory as the
    /// file is large. A 2 GiB model cannot be resized that way on a 64 MiB
    /// heap, so the extent is resized in place instead.
    pub fn truncate_file(&mut self, path: &str, new_size: u64) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        Self::validate_path(path)?;
        let (index, inode) = self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        if new_size == inode.file_size {
            return Ok(());
        }
        if new_size > (self.superblock.layout.data_sectors as u64).saturating_mul(SECTOR_SIZE as u64) {
            return Err(FsBackendError::FileTooLarge);
        }
        let mut current = inode;
        if new_size > current.capacity() {
            current = self.grow_extent(index, &current, new_size)?;
        }
        if new_size > current.file_size {
            // Zero-fill the bytes between the old size and the new one.
            let start = current.file_size;
            let mut remaining = new_size - start;
            let mut offset = start;
            let zeros = [0u8; SECTOR_SIZE];
            while remaining > 0 {
                let take = core::cmp::min(SECTOR_SIZE as u64, remaining) as usize;
                self.write_extent_bytes(&current, offset, &zeros[..take])?;
                offset += take as u64;
                remaining -= take as u64;
            }
        }
        let txn = FsTransaction {
            op: TxnOp::Extend as u8,
            inode_index: index,
            old_used: current.used, old_size: current.file_size, old_start: current.start_sector, old_count: current.sector_count,
            new_used: current.used, new_size: new_size, new_start: current.start_sector, new_count: current.sector_count,
        };
        self.write_transaction(&txn)?;
        let mut updated = current;
        updated.file_size = new_size;
        if let Err(e) = self.write_inode(index, &updated) {
            let _ = self.clear_transaction();
            return Err(e);
        }
        self.clear_transaction()?;
        Ok(())
    }

    pub fn check_integrity(&mut self) -> Result<FsCheckReport, FsBackendError> {
        let mut report = FsCheckReport { used_inodes: 0, allocated_sectors: 0, referenced_sectors: 0 };
        // One bit per data sector: a 6 GiB region needs 786 KiB of reference
        // map, which is affordable, and it is what makes the comparison
        // against the on-disk bitmap exact.
        let mut referenced = alloc::vec![false; self.superblock.layout.data_sectors as usize];
        let mut cur_inode_lba = u32::MAX;
        let mut cur_inode_sector = [0u8; SECTOR_SIZE];
        for index in 0..MAX_INODES {
            let lba = self.superblock.layout.inode_lba + index / INODES_PER_SECTOR as u32;
            let offset = (index as usize % INODES_PER_SECTOR) * INODE_SIZE;
            if lba != cur_inode_lba {
                self.device.read_sector(self.base_lba + lba, &mut cur_inode_sector)?;
                cur_inode_lba = lba;
            }
            let mut raw = [0u8; INODE_SIZE];
            raw.copy_from_slice(&cur_inode_sector[offset..offset+INODE_SIZE]);
            let inode = DiskInode::decode(&raw)?;
            if !inode.used { continue; }
            report.used_inodes = report.used_inodes.saturating_add(1);
            if inode.path_len == 0 || inode.path_len as usize > MAX_PATH { return Err(FsBackendError::CorruptMetadata); }
            let _ = inode.path()?;
            if inode.file_size == 0 {
                if inode.sector_count != 0 { return Err(FsBackendError::CorruptMetadata); }
                continue;
            }
            let end = inode.start_sector.checked_add(inode.sector_count).ok_or(FsBackendError::CorruptMetadata)?;
            if inode.sector_count == 0 || end > self.superblock.layout.data_sectors { return Err(FsBackendError::CorruptMetadata); }
            let required = ((inode.file_size + SECTOR_SIZE as u64 - 1) / SECTOR_SIZE as u64) as u32;
            // The extent may be larger than the file needs: a streamed file
            // reserves its blocks before it fills them.
            if inode.sector_count < required { return Err(FsBackendError::CorruptMetadata); }
            for block in inode.start_sector..end {
                let slot = &mut referenced[block as usize];
                if *slot { return Err(FsBackendError::CorruptMetadata); }
                *slot = true;
                report.referenced_sectors = report.referenced_sectors.saturating_add(1);
            }
        }
        let mut cur_lba = u32::MAX;
        let mut cur_sector = [0u8; SECTOR_SIZE];
        for block in 0..self.superblock.layout.data_sectors {
            let byte_index = block as usize / 8;
            let bit = 1u8 << (block % 8);
            let lba = self.superblock.layout.bitmap_lba + (byte_index / SECTOR_SIZE) as u32;
            if lba != cur_lba {
                self.device.read_sector(self.base_lba + lba, &mut cur_sector)?;
                cur_lba = lba;
            }
            let marked = (cur_sector[byte_index % SECTOR_SIZE] & bit) != 0;
            if marked != referenced[block as usize] { return Err(FsBackendError::CorruptMetadata); }
            if marked { report.allocated_sectors = report.allocated_sectors.saturating_add(1); }
        }
        Ok(report)
    }

    pub fn delete_file(&mut self, path: &str) -> Result<(), FsBackendError> {
        self.ensure_writable()?;
        Self::validate_path(path)?;
        let (index, inode) = self.find_inode(path)?.ok_or(FsBackendError::FileNotFound)?;
        let txn = FsTransaction {
            op: TxnOp::Delete as u8,
            inode_index: index,
            old_used: inode.used, old_size: inode.file_size, old_start: inode.start_sector, old_count: inode.sector_count,
            new_used: false, new_size: 0, new_start: 0, new_count: 0,
        };
        self.write_transaction(&txn)?;
        self.write_inode(index, &DiskInode::empty())?;
        if inode.sector_count != 0 {
            self.free_extent(inode.start_sector, inode.sector_count)?;
        }
        self.clear_transaction()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::filesystem::{init_block_filesystem_with_layout, FilesystemLayout};
    use alloc::collections::BTreeMap;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    /// A device that only stores the sectors that were written.
    ///
    /// WHY it is sparse: the geometry tests format a 6 GiB region, and a
    /// device that held every sector of that region in memory would need six
    /// gigabytes of host memory to prove a number.
    struct SparseDevice {
        total: u32,
        sectors: BTreeMap<u32, [u8; SECTOR_SIZE]>,
        /// How many sectors were written, so a test can prove a path wrote
        /// nothing rather than only that it returned the right bytes.
        writes: usize,
    }

    impl SparseDevice {
        fn new(total: u32) -> Self {
            Self { total, sectors: BTreeMap::new(), writes: 0 }
        }
    }

    impl BlockDevice for SparseDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total { return Err(BlockDeviceError::LbaOutOfRange); }
            if let Some(sector) = self.sectors.get(&lba) {
                buf.copy_from_slice(sector);
            } else {
                buf.fill(0);
            }
            Ok(())
        }
        fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total { return Err(BlockDeviceError::LbaOutOfRange); }
            self.sectors.insert(lba, *buf);
            self.writes += 1;
            Ok(())
        }
        fn sector_count(&self) -> u32 { self.total }
        fn model(&self) -> &str { "sparse" }
    }

    /// 6 GiB in sectors.
    ///
    /// WHY the multiplication is written the way it is: 6 * 1024 * 1024 * 1024
    /// overflows a `u32` before the division by the sector size, and a
    /// constant that overflows is an error rather than a wrong number.
    const SIX_GB_SECTORS: u32 = 6 * 1024 * 1024 * 2;
    /// 512 MiB in sectors.
    const HALF_GB_SECTORS: u32 = 512 * 1024 * 1024 / 512;

    /// The defect this pins: the geometry used to be a constant, so every
    /// filesystem was 16.8 MiB of usable data however large the disk was.
    ///
    /// The proving assertions are the capacities: a 6 GiB disk has to address
    /// far more than the old 32,768 sectors, and it has to address more than
    /// a 512 MiB disk does.
    #[test]
    fn the_usable_area_follows_the_size_of_the_disk() {
        let mut small = SparseDevice::new(HALF_GB_SECTORS);
        let mut large = SparseDevice::new(SIX_GB_SECTORS);

        let small_fs = InterFs::format_at(&mut small, 0).expect("a 512 MiB disk must format");
        let large_fs = InterFs::format_at(&mut large, 0).expect("a 6 GiB disk must format");

        assert!(
            large_fs.capacity_bytes() > 5 * 1024 * 1024 * 1024,
            "a 6 GiB disk must address gigabytes, not {} bytes",
            large_fs.capacity_bytes(),
        );
        assert!(
            large_fs.capacity_bytes() > small_fs.capacity_bytes() * 10,
            "a 6 GiB disk must address far more than a 512 MiB disk: {} vs {}",
            large_fs.capacity_bytes(),
            small_fs.capacity_bytes(),
        );
        // The old layout could address 32,768 sectors no matter what.
        assert!(large_fs.capacity_sectors() > 32_768);
    }

    /// The bitmap has to grow with the region, or the data region cannot be
    /// addressed at all.
    #[test]
    fn the_bitmap_covers_the_whole_data_region() {        for total in [HALF_GB_SECTORS, SIX_GB_SECTORS] {
            let layout = FsLayout::for_region(total).expect("a usable region");
            let bitmap_capacity = layout.bitmap_sectors as u64 * SECTOR_SIZE as u64 * 8;
            assert!(
                bitmap_capacity >= layout.data_sectors as u64,
                "the bitmap must address every data sector: {} bits for {} sectors",
                bitmap_capacity,
                layout.data_sectors,
            );
        }
    }

    /// A superblock written by the old layout must not be read as this one.
    ///
    /// WHY the version field is the whole defence: the two layouts disagree
    /// about what the bytes after the magic mean, so a version 1 superblock
    /// read as version 2 would place the data region somewhere the old format
    /// never wrote, and every file would come back as somebody else's bytes.
    #[test]
    fn a_superblock_from_the_old_layout_is_rejected_rather_than_misread() {
        // A version 1 superblock: the same magic, version 1, and the old
        // fixed geometry (bitmap at LBA 1 with 8 sectors, inode table at 9,
        // data at 41).
        let mut old = [0u8; SECTOR_SIZE];
        old[0..4].copy_from_slice(&FS_MAGIC);
        old[4..8].copy_from_slice(&1u32.to_le_bytes());
        old[8..12].copy_from_slice(&HALF_GB_SECTORS.to_le_bytes());
        old[12..16].copy_from_slice(&41u32.to_le_bytes());
        old[16..20].copy_from_slice(&(HALF_GB_SECTORS - 41).to_le_bytes());
        old[20..24].copy_from_slice(&MAX_INODES.to_le_bytes());
        old[24..28].copy_from_slice(&1u32.to_le_bytes());
        old[28..32].copy_from_slice(&8u32.to_le_bytes());
        old[32..36].copy_from_slice(&9u32.to_le_bytes());
        old[36..40].copy_from_slice(&32u32.to_le_bytes());

        assert!(
            matches!(Superblock::decode(&old), Err(FsBackendError::UnsupportedVersion)),
            "a version 1 superblock must be refused, not reinterpreted",
        );

        // And a device that carries one does not mount.
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        dev.write_sector(0, &old).expect("the superblock must be writable");
        assert_eq!(
            InterFs::mount_at(&mut dev, 0).err(),
            Some(FsBackendError::UnsupportedVersion),
        );
    }

    /// The other direction: a version 2 superblock is not a version 1 one, and
    /// the version field is what says so.
    #[test]
    fn a_superblock_from_this_layout_is_not_a_version_1_one() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        // WHY the filesystem is scoped: it holds a borrow of the device, so
        // the sector read below has to happen after the filesystem is done
        // with it.
        let capacity = {
            let fs = InterFs::format_at(&mut dev, 0).expect("format");
            fs.capacity_sectors()
        };
        let mut sector = [0u8; SECTOR_SIZE];
        dev.read_sector(0, &mut sector).expect("read");
        assert_eq!(&sector[0..4], &FS_MAGIC);
        assert_eq!(u32::from_le_bytes([sector[4],sector[5],sector[6],sector[7]]), FS_VERSION);
        assert_ne!(FS_VERSION, 1);
        assert!(capacity > 32_768);
    }

    /// WHY the blank check is pinned on its own: it is the only thing standing
    /// between a corrupted superblock and a silent reformat, so each
    /// classification it must make is asserted -- never-written, erased,
    /// marked, and corrupted-but-non-zero.
    #[test]
    fn region_is_blank_classifies_a_sector_by_its_bytes() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        // Never-written: SparseDevice reads an absent sector as all zero.
        assert!(region_is_blank(&mut dev, 0).expect("read"), "a never-written sector is blank");
        // Erased flash: uniformly 0xFF.
        dev.write_sector(0, &[0xFFu8; SECTOR_SIZE]).expect("write");
        assert!(region_is_blank(&mut dev, 0).expect("read"), "an erased sector is blank");
        // A formatted superblock carries the magic: not blank.
        let mut marked = [0u8; SECTOR_SIZE];
        marked[0..4].copy_from_slice(&FS_MAGIC);
        dev.write_sector(0, &marked).expect("write");
        assert!(!region_is_blank(&mut dev, 0).expect("read"), "a marked sector is not blank");
        // Corruption that destroyed the magic but left a non-zero byte: not blank.
        let mut corrupt = [0u8; SECTOR_SIZE];
        corrupt[0..4].copy_from_slice(b"XXXX");
        dev.write_sector(0, &corrupt).expect("write");
        assert!(!region_is_blank(&mut dev, 0).expect("read"), "a corrupted sector is not blank");
    }

    /// A never-written region is blank and formats, so the fresh-data-disk path
    /// the acceptance journeys rely on is unchanged by the corrupt-region
    /// refusal: the superblock it writes carries the magic.
    #[test]
    fn init_formats_a_provably_blank_region() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        let layout = FilesystemLayout::canonical();
        assert!(
            init_block_filesystem_with_layout(&mut dev, layout, None).is_ok(),
            "a never-written region is blank and must format"
        );
        assert!(dev.writes > 0, "formatting a blank region writes the superblock and tables");
        let mut sector = [0u8; SECTOR_SIZE];
        dev.read_sector(layout.base_lba, &mut sector).expect("read");
        assert_eq!(&sector[0..4], &FS_MAGIC, "the formatted superblock carries the magic");
    }

    /// The defect this pins: a region whose superblock magic was destroyed by
    /// corruption must be refused, not reformatted. Before the blank check the
    /// init path could not tell a fresh disk from a corrupted one and would
    /// format either, destroying every file in the region -- VFS spills,
    /// snapshots, models and package payloads all live here.
    #[test]
    fn init_refuses_a_corrupted_superblock_and_writes_nothing() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        let layout = FilesystemLayout::canonical();
        // Format a real region, then destroy only the superblock's magic.
        init_block_filesystem_with_layout(&mut dev, layout, None).expect("format");
        let mut corrupt = [0u8; SECTOR_SIZE];
        corrupt[0..4].copy_from_slice(b"XXXX");
        dev.write_sector(layout.base_lba, &corrupt).expect("write");
        let writes_before = dev.writes;
        assert_eq!(
            init_block_filesystem_with_layout(&mut dev, layout, None),
            Err(FsBackendError::CorruptMetadata),
            "a corrupted superblock must be refused, not reformatted"
        );
        assert_eq!(dev.writes, writes_before, "a refused init must not write a single sector");
    }

    /// A foreign-version filesystem is real data: it is refused, not
    /// reformatted, so a build that can speak the other version can still
    /// migrate it instead of finding a wiped region.
    #[test]
    fn init_refuses_a_foreign_version_superblock_and_writes_nothing() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        let layout = FilesystemLayout::canonical();
        // A version 1 superblock: the same magic, a foreign version.
        let mut old = [0u8; SECTOR_SIZE];
        old[0..4].copy_from_slice(&FS_MAGIC);
        old[4..8].copy_from_slice(&1u32.to_le_bytes());
        dev.write_sector(layout.base_lba, &old).expect("write");
        let writes_before = dev.writes;
        assert_eq!(
            init_block_filesystem_with_layout(&mut dev, layout, None),
            Err(FsBackendError::UnsupportedVersion),
            "a foreign-version filesystem must be refused, not reformatted"
        );
        assert_eq!(dev.writes, writes_before, "a refused init must not write a single sector");
    }

    /// A file written a chunk at a time has to come back byte for byte, and
    /// the file's size has to be the size of what was written.
    #[test]
    fn a_file_written_in_chunks_reads_back_exactly() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        let mut fs = InterFs::mount_at(&mut dev, 0).expect("mount");

        fs.create_stream("/models/model.bin", 64 * 1024).expect("reserve the extent");

        let chunk: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let mut expected = Vec::new();
        for round in 0..5u32 {
            fs.write_at("/models/model.bin", round as u64 * 4096, &chunk).expect("write the chunk");
            expected.extend_from_slice(&chunk);
        }

        assert_eq!(fs.file_len("/models/model.bin").expect("length"), expected.len() as u64);

        let mut out = alloc::vec![0u8; expected.len()];
        let read = fs.read_at("/models/model.bin", 0, &mut out).expect("read back");
        assert_eq!(read, expected.len());
        assert_eq!(&out[..], &expected[..]);

        // ...and a read from the middle of the file is just as exact.
        let mut middle = [0u8; 100];
        let read = fs.read_at("/models/model.bin", 4096, &mut middle).expect("read the middle");
        assert_eq!(read, 100);
        assert_eq!(&middle[..], &expected[4096..4196]);
    }

    /// A file larger than the region cannot be reserved, and the refusal has
    /// to arrive before anything is allocated.
    #[test]
    fn a_file_larger_than_the_disk_is_refused() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        let mut fs = InterFs::mount_at(&mut dev, 0).expect("mount");
        assert_eq!(
            fs.create_stream("/models/too-big.bin", 4 * 1024 * 1024 * 1024).err(),
            Some(FsBackendError::FileTooLarge),
        );
    }

    /// The ordinary whole-file path still works, and the integrity checker
    /// still agrees with the bitmap.
    #[test]
    fn a_whole_file_round_trips_and_the_bitmap_agrees() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        let mut fs = InterFs::mount_at(&mut dev, 0).expect("mount");

        fs.create_file("/data/hello.txt", b"hello interfs").expect("create");
        let mut out = [0u8; 64];
        let read = fs.read_file("/data/hello.txt", &mut out).expect("read");
        assert_eq!(&out[..read], b"hello interfs");

        fs.write_file("/data/hello.txt", b"a different payload").expect("write");
        let read = fs.read_file("/data/hello.txt", &mut out).expect("read");
        assert_eq!(&out[..read], b"a different payload");

        let report = fs.check_integrity().expect("the filesystem must be consistent");
        assert_eq!(report.used_inodes, 1);
        assert!(report.allocated_sectors >= 1);

        fs.delete_file("/data/hello.txt").expect("delete");
        let report = fs.check_integrity().expect("the filesystem must be consistent");
        assert_eq!(report.used_inodes, 0);
        assert_eq!(report.allocated_sectors, 0);
    }

    /// The size of a file is what a reader sees, and it survives a remount.
    #[test]
    fn the_published_size_survives_a_remount() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        {
            let mut fs = InterFs::mount_at(&mut dev, 0).expect("mount");
            fs.create_stream("/models/sized.bin", 8192).expect("reserve");
            fs.write_at("/models/sized.bin", 0, &[7u8; 3000]).expect("write");
        }
        let mut fs = InterFs::mount_at(&mut dev, 0).expect("remount");
        assert_eq!(fs.file_len("/models/sized.bin").expect("length"), 3000);
        let mut out = [0u8; 3000];
        let read = fs.read_at("/models/sized.bin", 0, &mut out).expect("read");
        assert_eq!(read, 3000);
        assert!(out.iter().all(|b| *b == 7));
    }

    /// The defect this pins: `truncate_file` used to read the file into a buffer
    /// and write it back, so resizing a payload larger than the kernel's spill
    /// ceiling could not be done at all -- and the length of a streamed install
    /// is set by the bytes that arrived, not by the heap.
    #[test]
    fn a_stream_above_the_spill_ceiling_is_resized_in_place_and_keeps_its_bytes() {
        const CHUNK: usize = 2 * 1024 * 1024;
        // Ten chunks is 20 MiB: above the ceiling a resident payload is
        // refused, and the reason the resize must not need the file in memory.
        const CHUNKS: usize = 10;
        // WHY a literal: the core has no VFS spill ceiling, so this preserves the
        // test's premise (20 MiB exceeds the x86 VFS ceiling it was written
        // against: HEAP_SIZE/4 with HEAP_SIZE = 64 MiB) without naming x86.
        const X86_SPILL_CEILING: usize = 16 * 1024 * 1024;
        assert!(CHUNK * CHUNKS > X86_SPILL_CEILING);

        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        let mut fs = InterFs::mount_at(&mut dev, 0).expect("mount");

        fs.create_stream("/models/large.gguf", (CHUNK * CHUNKS * 2) as u64).expect("reserve");
        let chunk: Vec<u8> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
        for round in 0..CHUNKS {
            fs.write_at("/models/large.gguf", (round * CHUNK) as u64, &chunk).expect("chunk");
        }
        assert_eq!(
            fs.file_len("/models/large.gguf").expect("length"),
            (CHUNK * CHUNKS) as u64,
            "the streamed bytes publish their own length"
        );

        // Shrink, then grow past the old end: the resize never holds the file.
        fs.truncate_file("/models/large.gguf", (CHUNK * 3) as u64).expect("shrink");
        assert_eq!(fs.file_len("/models/large.gguf").expect("length"), (CHUNK * 3) as u64);
        fs.truncate_file("/models/large.gguf", (CHUNK * 6) as u64).expect("grow");
        assert_eq!(fs.file_len("/models/large.gguf").expect("length"), (CHUNK * 6) as u64);

        let mut head = alloc::vec![0u8; CHUNK];
        assert_eq!(fs.read_at("/models/large.gguf", 0, &mut head).expect("head"), CHUNK);
        assert_eq!(head[..], chunk[..], "the bytes before the shrink are untouched");
        let mut grown = [0u8; 512];
        assert_eq!(
            fs.read_at("/models/large.gguf", (CHUNK * 4) as u64, &mut grown).expect("grown region"),
            512,
        );
        assert!(grown.iter().all(|b| *b == 0), "the region grown past the end is zero-filled");

        // The resize is what the next mount sees, and the metadata still agrees
        // with the bitmap.
        drop(fs);
        let mut fs = InterFs::mount_at(&mut dev, 0).expect("remount");
        assert_eq!(fs.file_len("/models/large.gguf").expect("length"), (CHUNK * 6) as u64);
        let report = fs.check_integrity().expect("the filesystem is consistent after a resize");
        assert_eq!(report.used_inodes, 1);
    }

    /// The defect this pins: a read republished the superblock.
    ///
    /// WHY it matters: on the packaged single-disk image the filesystem region
    /// starts inside the partition that holds the running kernel, so a read
    /// that writes the superblock is a read that damages the image the device
    /// is running from. The mount has to write nothing when there is nothing to
    /// recover.
    #[test]
    fn a_read_only_mount_writes_nothing_when_there_is_nothing_to_recover() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        {
            let mut fs = InterFs::format_at(&mut dev, 0).expect("format");
            fs.create_file("/data/hello", b"payload").expect("create");
        }
        let writes_before = dev.writes;
        let mut out = [0u8; 16];
        {
            let mut fs = InterFs::mount_readonly_region(&mut dev, 0, HALF_GB_SECTORS).expect("read-only mount");
            assert!(fs.is_readonly());
            assert_eq!(fs.read_file("/data/hello", &mut out), Ok(7));
            assert_eq!(&out[..7], b"payload");
        }
        assert_eq!(dev.writes, writes_before, "a read must not write a single sector");
    }

    /// A read-only handle is read-only: every write path refuses it.
    #[test]
    fn a_read_only_handle_refuses_every_write() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        {
            let mut fs = InterFs::format_at(&mut dev, 0).expect("format");
            fs.create_file("/data/hello", b"payload").expect("create");
        }
        let writes_before = dev.writes;
        {
            let mut fs = InterFs::mount_readonly_region(&mut dev, 0, HALF_GB_SECTORS).expect("read-only mount");
            assert_eq!(fs.write_file("/data/hello", b"other"), Err(FsBackendError::ReadOnly));
            assert_eq!(fs.create_file("/data/new", b"other"), Err(FsBackendError::ReadOnly));
            assert_eq!(fs.write_at("/data/hello", 0, b"other"), Err(FsBackendError::ReadOnly));
            assert_eq!(fs.truncate_file("/data/hello", 0), Err(FsBackendError::ReadOnly));
            assert_eq!(fs.delete_file("/data/hello"), Err(FsBackendError::ReadOnly));
        }
        assert_eq!(dev.writes, writes_before, "a refused write must not reach the device");
    }

    /// The one write a read-only mount may still make: the recovery of an
    /// interrupted transaction, which has to settle the published inode
    /// against the extents on the medium.
    #[test]
    fn a_read_only_mount_recovers_an_interrupted_transaction_and_then_refuses_writes() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        // An interrupted create: the transaction names an extent the medium
        // never received, so the recovery has to free it and clear the record.
        let txn = FsTransaction {
            op: TxnOp::Create as u8,
            inode_index: 0,
            old_used: false, old_size: 0, old_start: 0, old_count: 0,
            new_used: true, new_size: SECTOR_SIZE as u64, new_start: 0, new_count: 1,
        };
        let mut encoded = [0u8; TXN_SIZE];
        txn.encode(&mut encoded);
        let mut sector = [0u8; SECTOR_SIZE];
        dev.read_sector(0, &mut sector).expect("superblock");
        sector[TXN_OFFSET..TXN_OFFSET + TXN_SIZE].copy_from_slice(&encoded);
        dev.write_sector(0, &sector).expect("stage the interrupted transaction");

        let writes_before = dev.writes;
        {
            let mut fs = InterFs::mount_readonly_region(&mut dev, 0, HALF_GB_SECTORS).expect("read-only mount");
            assert!(fs.is_readonly());
            assert_eq!(fs.write_file("/data/other", b"other"), Err(FsBackendError::ReadOnly));
        }
        assert!(dev.writes > writes_before, "the recovery had to republish the superblock");
        let writes_after_recovery = dev.writes;
        {
            let _fs = InterFs::mount_readonly_region(&mut dev, 0, HALF_GB_SECTORS).expect("second mount");
        }
        assert_eq!(dev.writes, writes_after_recovery, "a settled region needs no recovery write");
    }

    /// The enumeration primitive the blob store's boot orphan sweep rides on.
    ///
    /// WHAT IT PROVES: a prefixed scan visits exactly the used inodes whose
    /// path carries the prefix, and nothing else -- not a foreign namespace,
    /// not a near-miss name that stops one byte short of the prefix, and not
    /// a free inode. WHAT IT MUST NEVER DO: visit a path outside the prefix,
    /// because the sweep deletes on the strength of what this reports.
    #[test]
    fn a_prefixed_scan_visits_exactly_the_matching_used_inodes() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        {
            let mut fs = InterFs::mount_at(&mut dev, 0).expect("mount");
            fs.create_file("/data/.pkg.0000000000000001", b"a").expect("create backing 1");
            fs.create_file("/data/.pkg.0000000000000002", b"b").expect("create backing 2");
            // A near miss: one byte short of the prefix. The real prefix is
            // "/data/.pkg." (with the trailing dot); this name must not match.
            fs.create_file("/data/.pkg", b"near-miss").expect("create near-miss");
            // Foreign namespaces the sweep must never be shown, let alone delete.
            fs.create_file("/data/.vfs.a.snapshot", b"artifact").expect("create artifact");
            fs.create_file("/data/notes.txt", b"other").expect("create other");
            fs.create_file("/models/x", b"model").expect("create model");
        }

        let mut seen = Vec::new();
        {
            // WHY a read-only mount: enumeration is a read, and the sweep's
            // deletions go through the mutating mount path, not this one.
            let mut fs = InterFs::mount_readonly_region(&mut dev, 0, HALF_GB_SECTORS).expect("read-only mount");
            fs.for_each_path_with_prefix("/data/.pkg.", &mut |path| {
                seen.push(path.to_string());
                true
            })
            .expect("scan");
        }
        seen.sort();
        assert_eq!(
            seen,
            vec!["/data/.pkg.0000000000000001".to_string(), "/data/.pkg.0000000000000002".to_string()],
            "the scan must visit exactly the prefixed used inodes"
        );
    }

    /// The scan is bounded by the table and stops when the visitor stops: a
    /// boot-time janitor cannot be made to run longer than the inode table,
    /// and an early stop must end the enumeration rather than being ignored.
    #[test]
    fn a_prefixed_scan_stops_when_the_visitor_stops() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        {
            let mut fs = InterFs::mount_at(&mut dev, 0).expect("mount");
            for i in 0..5u64 {
                let name = alloc::format!("/data/.pkg.{:016x}", i);
                fs.create_file(&name, b"x").expect("create");
            }
        }
        let mut visits = 0usize;
        {
            let mut fs = InterFs::mount_readonly_region(&mut dev, 0, HALF_GB_SECTORS).expect("read-only mount");
            fs.for_each_path_with_prefix("/data/.pkg.", &mut |_| {
                visits += 1;
                visits < 2
            })
            .expect("scan");
        }
        assert_eq!(visits, 2, "a false from the visitor must end the enumeration");
    }

    /// The fail-open half of the janitor's contract: one undecodable inode
    /// record must not stop the scan, because the sweep runs at boot and a
    /// single corrupt table slot cannot be allowed to strand every later
    /// orphan forever. `check_integrity` stays the corruption reporter.
    #[test]
    fn a_prefixed_scan_skips_an_undecodable_inode_and_keeps_going() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        let layout = FsLayout::for_region(HALF_GB_SECTORS).expect("layout");
        {
            let mut fs = InterFs::mount_at(&mut dev, 0).expect("mount");
            // First create lands in inode 0, the second in inode 1.
            fs.create_file("/data/.pkg.0000000000000001", b"a").expect("create first");
            fs.create_file("/data/.pkg.0000000000000002", b"b").expect("create second");
        }
        // Corrupt inode 0's path-length byte past the decodable bound: the
        // record now fails `DiskInode::decode`, exactly like a torn write.
        let mut sector = [0u8; SECTOR_SIZE];
        dev.read_sector(layout.inode_lba, &mut sector).expect("read inode table");
        sector[17] = 200; // > MAX_PATH (46): decode must refuse this record.
        dev.write_sector(layout.inode_lba, &sector).expect("corrupt inode 0");

        let mut seen = Vec::new();
        {
            let mut fs = InterFs::mount_readonly_region(&mut dev, 0, HALF_GB_SECTORS).expect("read-only mount");
            fs.for_each_path_with_prefix("/data/.pkg.", &mut |path| {
                seen.push(path.to_string());
                true
            })
            .expect("the scan must survive the corrupt record");
        }
        assert_eq!(
            seen,
            vec!["/data/.pkg.0000000000000002".to_string()],
            "the undecodable inode is skipped and the scan still reaches the rest of the table"
        );
    }

    /// A freshly formatted table holds no matches: the scan is a bounded
    /// no-op, which is the shape every first boot sees.
    #[test]
    fn a_prefixed_scan_of_an_empty_table_visits_nothing() {
        let mut dev = SparseDevice::new(HALF_GB_SECTORS);
        InterFs::format_at(&mut dev, 0).expect("format");
        let mut visits = 0usize;
        {
            let mut fs = InterFs::mount_readonly_region(&mut dev, 0, HALF_GB_SECTORS).expect("read-only mount");
            fs.for_each_path_with_prefix("/data/.pkg.", &mut |_| {
                visits += 1;
                true
            })
            .expect("scan");
        }
        assert_eq!(visits, 0);
    }
}
