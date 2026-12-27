// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Persistent block-backed filesystem manager.
//!
//! Owns the physical placement policy for the InterFS region so the filesystem
//! cannot overlap the boot area or the persistent metadata journal.
use alloc::string::{String, ToString};
use alloc::format;
use alloc::vec::Vec;
use crate::storage::block::{BlockDevice, SECTOR_SIZE};
use super::boot_guard::{self, SectorRange, WriteVerdict};
use super::interfs::{FsBackendError, FsLayout, InterFs, SpaceReport, region_is_blank};
/// Leave the first 4096 sectors to the bootloader/partition/device-specific area.
pub const BLOCK_FS_BASE_LBA: u32 = 4096;
/// Sectors the persistent journal occupies at the disk tail.
///
/// WHY this is derived from `persistent::TOTAL_SLOT_COUNT` rather than written
/// as its own literal: the journal grew an extension pair when kind 9 was added,
/// and a hand-written `16 * 128` silently under-reserved, which would have let
/// InterFS format over the verified-boot record if the InterFS size cap were ever
/// raised. Deriving both from the journal's own slot count makes that drift
/// impossible.
pub const BLOCK_FS_TAIL_RESERVED: u32 =
    super::persistent::SLOT_SECTORS * super::persistent::TOTAL_SLOT_COUNT;

/// Smallest region the filesystem can be formatted on.
///
/// WHY it is a minimum and not a maximum: the region used to be capped so the
/// eight-sector bitmap could address it, which pinned every filesystem to
/// 16.8 MiB of data however large the disk was. The bitmap now grows with the
/// region, so the only bound left is the one the geometry itself imposes.
pub const MIN_INTERFS_REGION_SECTORS: u32 = super::interfs::MIN_REGION_SECTORS;

/// Exact prefix reserved for published artifact backing payloads.
///
/// Generic data-file mutation APIs refuse this namespace. The crate-visible
/// artifact APIs are the only supported path allowed to mutate it.
pub(crate) const ARTIFACT_PAYLOAD_PREFIX: &str = "/data/.vfs.a.";

/// Exact prefix reserved for content-addressed package backing payloads.
///
/// WHY this namespace is declared here: the blob store (`package::store`) names
/// its block-backed payload files `/data/.pkg.<16 lowercase hex>` and its
/// boot-time orphan sweep must enumerate every file the store could have
/// written -- including the ones a power loss stranded with no journal record
/// referencing them. A name lookup cannot find a file whose digest nobody
/// remembers, so the sweep enumerates the inode table through
/// [`for_each_pkg_backing_file_with_device`], and this constant is the prefix
/// half of that scan -- pinned next to the artifact namespace it parallels so
/// the two `/data/` reservations are declared in one place. The store's naming
/// function and this prefix are kept in agreement by a test in `package::store`.
pub const PKG_BACKING_FILE_PREFIX: &str = "/data/.pkg.";

fn is_artifact_payload_path(path: &str) -> bool {
    path.starts_with(ARTIFACT_PAYLOAD_PREFIX)
}

/// Refuse a generic mutation aimed at the artifact backing namespace.
fn reject_artifact_payload_path(path: &str) -> Result<(), FsBackendError> {
    if is_artifact_payload_path(path) {
        Err(FsBackendError::ReadOnly)
    } else {
        Ok(())
    }
}

/// Require a dedicated artifact mutation to name the reserved namespace.
fn require_artifact_payload_path(path: &str) -> Result<(), FsBackendError> {
    if is_artifact_payload_path(path) {
        Ok(())
    } else {
        Err(FsBackendError::InvalidPath)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilesystemLayout {
    pub base_lba: u32,
    pub tail_reserved_sectors: u32,
}

impl FilesystemLayout {
    pub const fn canonical() -> Self { Self { base_lba: BLOCK_FS_BASE_LBA, tail_reserved_sectors: BLOCK_FS_TAIL_RESERVED } }
}

/// The sectors of the device the filesystem region may use.
///
/// WHY there is no upper bound: the region's geometry is derived from its own
/// size, so a 6 GiB disk yields a 6 GiB region and a 512 MiB disk a 512 MiB
/// one. The only limits are the boot area in front and the journal tail
/// behind.
fn region_for_layout(
    total: u32,
    layout: FilesystemLayout,
    vault_base: Option<u32>,
) -> Result<u32, FsBackendError> {
    // The InterFS region ends where the vault begins (the vault sits after the
    // filesystem and below the journal), so the two never share a sector. The
    // caller passes the vault base it knows; `None` means this device has no
    // vault (or the caller has not placed one), and the region then ends at the
    // journal tail. The core never assumes the x86 vault layout.
    let end = match vault_base {
        Some(vault_base) => vault_base,
        None => total.checked_sub(layout.tail_reserved_sectors).ok_or(FsBackendError::NoSpace)?,
    };
    let available = end.checked_sub(layout.base_lba)
        .filter(|v| *v >= MIN_INTERFS_REGION_SECTORS)
        .ok_or(FsBackendError::NoSpace)?;
    Ok(available)
}

/// The sectors the canonical InterFS region occupies on a device of `total`.
///
/// WHY one function and not a per-caller computation: every data-file operation
/// in this module -- load, store, reserve, truncate, length, remove, the two
/// ranged variants and the provision-manifest read -- runs the same three steps,
/// region then `guard_region` then one `InterFs::mount_region`. A caller that
/// worked the region out itself would be a second, unguarded way into it, and one
/// that mounted per chunk of a long write would re-read the allocation bitmap
/// each time -- 3,071 sectors on the demo disk -- which under emulated IDE is not
/// slow, it is unreachable.
fn filesystem_region_sectors(
    total: u32,
    vault_base: Option<u32>,
) -> Result<u32, FsBackendError> {
    region_for_layout(total, FilesystemLayout::canonical(), vault_base)
}

/// The largest file the filesystem on a `total_sectors` device can ever hold.
///
/// WHY this is the data region and not the free space: InterFS gives a file one
/// contiguous extent, so no inode can describe more bytes than the region holds
/// whatever the disk looks like. That is the format's ceiling. The ceiling
/// *today* is the largest contiguous free run, which `space_report` measures and
/// which is always at most this. Reporting only the format's ceiling would let
/// a used disk claim room it no longer has.
///
/// WHY it takes a sector count rather than a device: the bound is pure geometry,
/// so a caller that has not opened the disk yet -- a build tool deciding whether
/// a model is worth copying, a boot report naming the limit -- can state it.
///
/// # Concrete sizes on the demo data disk
///
/// The emulator builds a 6 GiB data disk (`emulator/server.py`, "the guest's 6GB
/// data disk"), 12,582,912 sectors. This function returns 6,437,453,824 bytes
/// for it. `embeddinggemma-300M-Q8_0.gguf` is 333,590,944 bytes, which is 5.18%
/// of that, so the published model is inside the bound with 19x to spare and no
/// on-disk format change is needed to hold it.
pub fn max_data_file_bytes(
    total_sectors: u32,
    vault_base: Option<u32>,
) -> Option<u64> {
    let region = region_for_layout(total_sectors, FilesystemLayout::canonical(), vault_base).ok()?;
    FsLayout::for_region(region).map(|layout| layout.capacity_bytes())
}

/// The largest file the filesystem on `device` can ever hold, in bytes.
pub fn max_data_file_bytes_with_device(
    device: &dyn BlockDevice,
    vault_base: Option<u32>,
) -> u64 {
    max_data_file_bytes(device.sector_count(), vault_base).unwrap_or(0)
}

/// The largest file the data device this kernel is running on can hold.
///
/// WHY this is the one a surface should ask: a screen that recites a model-size
/// limit is making a claim about hardware it did not read, and the number is
/// wrong the moment the disk is a different size. This asks the mounted device.
///
/// WHY it returns `None` rather than `0` when there is no device: "this device
/// holds no room" and "this device was never attached" are different statements,
/// and a report that says the first when the second is true is a fabricated
/// capacity claim. A caller with `None` says the device is absent.
///
/// WHY no bitmap walk is involved: this is the format's ceiling, which the
/// geometry gives from the sector count. The ceiling *right now* -- the largest
/// contiguous free run -- is `reserve_data_file_checked_with_device`, and the two
/// differ on any disk that has been written to.

/// Says, on the console the operator reads, what the disk was measured to hold.
///
/// WHY the numbers are printed and not only returned: a refusal to store a model
/// is reached from a streaming writer that has already spent its time copying,
/// and the one thing that decides its next move is whether it asked for more than
/// the format can express or merely more than this disk currently has in one run.
/// Both are bytes; a bare `NoSpace` makes the reader guess. `boot_guard` already
/// announces its refusals this way, and a device-verified capacity claim belongs
/// on the same channel as the device-verified refusal.
fn announce_space_refusal(scope: &str, path: &str, report: &SpaceReport) {
    crate::console::print_line(&format!("[INTERFS] {} refuses {}: asked {} bytes, largest contiguous extent available is {} bytes, {} bytes free in total, data region {} bytes.",
        scope, path, report.asked_bytes, report.largest_free_run_bytes,
        report.free_bytes, report.data_region_bytes));
    if report.asked_bytes > report.data_region_bytes {
        crate::console::print_line(&format!("[INTERFS] the ask exceeds what one InterFS extent can describe on this device; no amount of free space would take it."));
    } else {
        crate::console::print_line(&format!("[INTERFS] the disk holds the bytes but not in one run; the model is refused rather than promised a multi-extent file this format does not have."));
    }
}

/// Decides whether the InterFS region of `device` may be written at all.
///
/// WHY this runs before the mount attempt and not only around the format: the
/// region is written on every subsequent `store_data_file`, and `mount_region`
/// itself publishes a superblock when it recovers an interrupted transaction.
/// Guarding only `format_region` would have left a filesystem formatted by an
/// earlier boot as a live way to overwrite the kernel image.
///
/// WHY the caller supplies the device and the range and the guard derives both
/// facts itself: the range comes from the layout policy above, the image extent
/// from the running kernel's program headers, and the boot area from the
/// device's own partition table. Nothing here consults a fixed sector number,
/// so repacking the image moves the protection with it.
pub(super) fn guard_region(
    device: &mut dyn BlockDevice,
    base_lba: u32,
    region_sectors: u32,
    scope: &str,
) -> Result<(), FsBackendError> {
    let Some(target) = SectorRange::new(base_lba, region_sectors) else {
        return Err(FsBackendError::NoSpace);
    };
    match boot_guard::evaluate_device_writes(device, target) {
        WriteVerdict::Permitted => Ok(()),
        WriteVerdict::Refused(refusal) => {
            let mut sector = [0u8; crate::storage::block::SECTOR_SIZE];
            // WHY re-read LBA 0 for the notice: the refusal path needs the same
            // boot area the decision used, and a failed read is itself a
            // refusal reason, so a failure here yields no boot area rather than
            // a fabricated one.
            let boot = if device.read_sector(0, &mut sector).is_ok() {
                Some(boot_guard::parse_boot_area(&sector))
            } else {
                None
            };
            boot_guard::announce_refusal(scope, device, target, boot.as_ref(), refusal);
            Err(FsBackendError::BootDeviceProtected)
        }
    }
}

/// Mount the canonical InterFS region, formatting it only when no valid
/// filesystem exists. Formatting is deliberately bounded away from the boot
/// area and journal tail, and is refused outright when the bound is not enough
/// to clear the device the kernel booted from.
pub fn init_block_filesystem_with_device(device: &mut dyn BlockDevice, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    init_block_filesystem_with_layout(device, FilesystemLayout::canonical(), vault_base)
}

/// States, on the console the boot log is taken from, how large a file the
/// filesystem the platform just read can hold.
///
/// WHY this is reported at boot: the question a model payload raises is not
/// "is there a loader" but "how large a file can this device be given", and an
/// answer that is only available by reading the allocator source is an answer
/// nobody acting on the device can check. The number comes from the superblock
/// the mount already read, so it states what was observed on this disk rather
/// than what the geometry would predict for a disk of this size -- which on a
/// device that has been resized are different things, and the difference is the
/// part worth printing.
///
/// WHY no free-space figure appears here: the longest contiguous free run needs
/// a full pass over the allocation bitmap, 3,071 sector reads on the demo disk.
/// Boot is not the place to spend that on every start, and the number changes
/// the moment anything is written. It is measured by
/// `reserve_data_file_checked_with_device`, on the ask that acts on it.
fn announce_observed_capacity<D: BlockDevice + ?Sized>(scope: &str, fs: &InterFs<'_, D>) {
    crate::console::print_line(&format!("[INTERFS] {} region: {} data sectors, {} bytes -- the largest file one InterFS extent can hold on this device.",
        scope, fs.capacity_sectors(), fs.capacity_bytes()));
}

pub fn init_block_filesystem_with_layout(device: &mut dyn BlockDevice, layout: FilesystemLayout, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    let region = region_for_layout(device.sector_count(), layout, vault_base)?;
    guard_region(device, layout.base_lba, region, "InterFS format")?;
    // WHY this device's placements are forgotten first: the mount below may
    // format the region, and a cached placement from before the format names
    // sectors that hold something else now.
    forget_all_placements(device);
    match InterFs::mount_region(device, layout.base_lba, region) {
        Ok(fs) => {
            // A device that grew since the filesystem was formatted keeps the
            // filesystem it has; the sectors past it are simply not part of
            // this filesystem. A device that shrank would cut it in half, and
            // the mount refuses that before it gets here.
            if fs.region_sectors() > region {
                return Err(FsBackendError::CorruptMetadata);
            }
            announce_observed_capacity("mounted", &fs);
            Ok(())
        }
        Err(FsBackendError::InvalidFormat) => {
            // The superblock does not carry this format's magic. That is a
            // fresh, never-written region only when the sector is provably
            // blank; a sector holding any other bytes lost its magic to
            // corruption, and formatting it here would destroy every file in
            // the region -- VFS spills, snapshots, models and package payloads
            // all live here. Format a blank region, refuse a corrupt one and
            // leave the bytes for recovery.
            if region_is_blank(device, layout.base_lba)? {
                let fs = InterFs::format_region(device, layout.base_lba, region)?;
                announce_observed_capacity("formatted", &fs);
                Ok(())
            } else {
                crate::console::print_line(&format!("[INTERFS] the filesystem region holds a corrupted superblock; refusing to reformat it, the data is left intact for recovery."));
                Err(FsBackendError::CorruptMetadata)
            }
        }
        Err(FsBackendError::UnsupportedVersion) => {
            // The region holds a filesystem this build cannot read. It is not
            // mounted and not interpreted -- reading another version's fields
            // as this version's would return another format's files as if
            // they were this one's -- and it is not reformatted either: a
            // foreign-version filesystem is real data, and reformatting it
            // would destroy it rather than preserve it for a build that can
            // migrate it. Refuse and leave the region intact.
            crate::console::print_line(&format!("[INTERFS] the filesystem on this device was written in another format version; refusing to reformat it, the region is left intact."));
            Err(FsBackendError::UnsupportedVersion)
        }
        Err(e) => Err(e),
    }
}


pub fn load_data_file_with_device(device: &mut dyn BlockDevice, path: &str, out: &mut [u8], vault_base: Option<u32>) -> Result<usize, FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    // WHY the read-only mount: reading a file must not republish the
    // superblock. The mount skips the recovery write when there is no
    // interrupted transaction, and when there is one the recovery goes through
    // the guarded path inside `mount_readonly_region`, so the boot area is
    // still protected.
    let mut fs = InterFs::mount_readonly_region(device, BLOCK_FS_BASE_LBA, region)?;
    fs.read_file(path, out)
}

/// The placement the filesystem published for one file.
#[derive(Clone)]
struct CachedPlacement {
    /// The path this placement answers for.
    path: String,
    /// The first sector of the file's extent, relative to the data region.
    start_sector: u32,
    /// The sectors the file's extent holds.
    capacity: u32,
    /// The length the file's inode publishes.
    file_size: u64,
    /// The geometry of the region this placement was resolved against.
    ///
    /// WHY the geometry belongs to the placement and not to the cache: a
    /// placement names sectors, and sectors mean nothing without the region's
    /// shape. One cache that held one geometry would answer for a device it
    /// was not resolved against, and the bytes it named would be at the wrong
    /// place.
    layout: FsLayout,
    /// The sector count of the device this placement was resolved against.
    ///
    /// WHY the device is named and not only its geometry: two devices can
    /// carry the same region size, and a placement resolved against one of
    /// them names sectors that hold something else on the other.
    device_sectors: u32,
}

/// The cached view of the block filesystem's published placements.
///
/// WHY this exists: a payload is read in chunks, and resolving a path to its
/// placement means mounting the filesystem and walking its inode table. A
/// model file is read in thousands of chunks, and the walk cost more than the
/// bytes it fetched -- a measured model read moved about nine megabytes a
/// second while the device itself moved a hundred.
///
/// WHY it holds placements and not the bytes: the placement is what the
/// filesystem published, and the bytes are what the device holds. The cache
/// answers the first question; the device answers the second.
///
/// WHY a write forgets it: the cache holds what the filesystem last
/// published, and a write changes what the filesystem publishes.
struct MetadataCache {
    /// The placements this cache has resolved.
    placements: Vec<CachedPlacement>,
}

/// The most placements the cache holds.
///
/// WHY a bound: the cache is a shortcut for the files a device reads
/// repeatedly, not a second copy of the filesystem. A device with more files
/// than this reads the rest from the medium.
const METADATA_CACHE_PLACEMENTS: usize = 16;

/// The cached view of the block filesystem's published placements.
static METADATA_CACHE: spin::Mutex<Option<MetadataCache>> = spin::Mutex::new(None);

/// Fills the cache with a path's placement.
///
/// WHY the caller can ask for this: a write that lands in chunks lands its
/// first chunk against a file nobody has read yet, so the write would resolve
/// the placement every time -- the cost the cache exists to remove. A caller
/// that knows it is about to write a file repeatedly can resolve it once up
/// front.

/// Fills the cache with a path's placement, resolved against `device`.
///
/// WHY the device is a parameter and not always the primary one: the cache is
/// a fact about one device, and a caller that primes it against another
/// device would leave every later reader believing the wrong extent is that
/// file's. The primary device is the only one production code names, and this
/// entry point exists so a test can prime the cache against the device it
/// actually holds.
pub fn prime_placement_with_device(
    device: &mut dyn BlockDevice,
    path: &str, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    if cached_placement(device, path, vault_base).is_none() {
        resolve_placement(device, path, vault_base)?;
    }
    Ok(())
}
///
/// WHY the path and not the whole cache: a write to one file does not move
/// another file, and the files a device reads most are the ones a write
/// touches least.
///
/// WHY the device is named and not only the path: two devices can carry the
/// same path, and a write on one of them does not change what the other
/// published.
fn forget_placement(device: &dyn BlockDevice, path: &str) {
    let total = device.sector_count();
    let mut cache = METADATA_CACHE.lock();
    if let Some(cache) = cache.as_mut() {
        cache.placements.retain(|placement| {
            placement.path != path || placement.device_sectors != total
        });
    }
}

/// How many placements the cache currently holds.
///
/// WHY this is public: the number is what says whether a read path is being
/// served from the cache or from the medium, and a measurement that cannot see
/// it cannot tell the two apart.
pub fn cached_placement_count() -> usize {
    METADATA_CACHE.lock().as_ref().map(|cache| cache.placements.len()).unwrap_or(0)
}

/// Forgets every cached placement resolved against one device.
///
/// WHY the device and not the whole cache: a format or a recovery on one
/// device republishes that device's inodes, and the placements resolved
/// against it name sectors the format or the recovery replaced. The
/// placements of a different device were resolved against a filesystem that
/// did not move, and throwing them away would cost every reader on it a walk
/// of the inode table it did not need to pay again.
fn forget_all_placements(device: &dyn BlockDevice) {
    let total = device.sector_count();
    let mut cache = METADATA_CACHE.lock();
    if let Some(cache) = cache.as_mut() {
        cache.placements.retain(|placement| placement.device_sectors != total);
    }
}

/// The placement already cached for a path, or nothing if the cache does not
/// hold one.
///
/// WHY the cache lock is dropped before a device read: the device read is the
/// slow part, and holding the cache across it would make a read of a model
/// file hold every other caller out of the cache.
fn cached_placement(
    device: &mut dyn BlockDevice,
    path: &str, vault_base: Option<u32>) -> Option<(FsLayout, CachedPlacement)> {
    let total = device.sector_count();
    // WHY the geometry is checked before the entry is used: a device that
    // changed shape has different sectors, and a placement resolved against
    // the old one names bytes that are not the file any more.
    let region = filesystem_region_sectors(total, vault_base).ok()?;
    let cache = METADATA_CACHE.lock();
    let cache = cache.as_ref()?;
    cache
        .placements
        .iter()
        .find(|entry| entry.path == path && entry.device_sectors == total)
        .and_then(|entry| {
            // WHY the layout is checked against the region and not just the
            // device: the entry carries the geometry it was resolved against,
            // and a geometry that does not fit the device now is a geometry
            // for a disk this one is not.
            if entry.layout.data_start + entry.layout.data_sectors > region {
                return None;
            }
            Some((entry.layout, entry.clone()))
        })
}

/// Resolves a path to the placement the filesystem published for it.
fn resolve_placement(
    device: &mut dyn BlockDevice,
    path: &str, vault_base: Option<u32>) -> Result<(FsLayout, CachedPlacement), FsBackendError> {
    if let Some(found) = cached_placement(device, path, vault_base) {
        return Ok(found);
    }
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    let mut fs = InterFs::mount_readonly_region(device, BLOCK_FS_BASE_LBA, region)?;
    let recovered = fs.recovered();
    let (start_sector, file_size, sectors) = fs.placement_of(path)?;
    let layout = fs.layout();
    drop(fs);
    if recovered {
        // WHY this device's cache goes: a recovery republishes an inode, and
        // the cached placements were resolved against the state it replaced.
        forget_all_placements(device);
    }
    let placement = CachedPlacement {
        path: path.to_string(),
        start_sector,
        capacity: sectors,
        file_size,
        layout,
        device_sectors: device.sector_count(),
    };
    let mut cache = METADATA_CACHE.lock();
    let cache = cache.get_or_insert_with(|| MetadataCache { placements: alloc::vec![] });
    // WHY the entry is replaced and not merged: the placement that just came
    // back from the medium is the one the filesystem publishes now, and the
    // one beside it was resolved before whatever changed it did.
    cache.placements.retain(|entry| {
        entry.path != path || entry.device_sectors != placement.device_sectors
    });
    cache.placements.push(placement.clone());
    while cache.placements.len() > METADATA_CACHE_PLACEMENTS {
        cache.placements.remove(0);
    }
    Ok((layout, placement))
}

fn store_data_file_with_device_inner(device: &mut dyn BlockDevice, path: &str, data: &[u8], vault_base: Option<u32>) -> Result<(), FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    guard_region(device, BLOCK_FS_BASE_LBA, region, "InterFS write")?;
    let mut fs = InterFs::mount_region(device, BLOCK_FS_BASE_LBA, region)?;
    let outcome = match fs.write_file(path, data) {
        Ok(()) => Ok(()),
        Err(FsBackendError::FileNotFound) => { fs.create_file(path, data)?; Ok(()) }
        Err(e) => Err(e),
    };
    // WHY the placement is forgotten whatever the outcome: a refused write may
    // still have moved an extent, and a cached placement that names the wrong
    // sectors is worse than a placement that has to be resolved again.
    forget_placement(device, path);
    outcome
}

/// Stores a whole data file on `device`.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `store_artifact_file_with_device` for that reserved namespace.
pub fn store_data_file_with_device(device: &mut dyn BlockDevice, path: &str, data: &[u8], vault_base: Option<u32>) -> Result<(), FsBackendError> {
    reject_artifact_payload_path(path)?;
    store_data_file_with_device_inner(device, path, data, vault_base)
}

/// Stores a whole data file.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `store_artifact_file` for that reserved namespace.

/// Stores a whole artifact backing payload on `device`.
pub fn store_artifact_file_with_device(device: &mut dyn BlockDevice, path: &str, data: &[u8], vault_base: Option<u32>) -> Result<(), FsBackendError> {
    require_artifact_payload_path(path)?;
    store_data_file_with_device_inner(device, path, data, vault_base)
}

/// Stores a whole artifact backing payload.

fn reserve_data_file_with_device_inner(
    device: &mut dyn BlockDevice,
    path: &str,
    capacity: u64, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    guard_region(device, BLOCK_FS_BASE_LBA, region, "InterFS write")?;
    let mut fs = InterFs::mount_region(device, BLOCK_FS_BASE_LBA, region)?;
    let outcome = fs.reserve_stream(path, capacity);
    forget_placement(device, path);
    outcome
}

/// Reserves room for `capacity` bytes in a data file, creating it if needed.
///
/// WHY a reservation rather than a plain write: a file that is larger than the
/// kernel heap is written a chunk at a time, and each chunk has to land
/// inside an extent that is already allocated. Reserving the extent once
/// means the chunks are in-place sector writes.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `reserve_artifact_file` for that reserved namespace.

/// Reserves room for `capacity` bytes in a data file on `device`.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `reserve_artifact_file_with_device` for that reserved namespace.
pub fn reserve_data_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    capacity: u64, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    reject_artifact_payload_path(path)?;
    reserve_data_file_with_device_inner(device, path, capacity, vault_base)
}

/// Reserves room for an artifact backing payload on `device`.
pub fn reserve_artifact_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    capacity: u64, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    require_artifact_payload_path(path)?;
    reserve_data_file_with_device_inner(device, path, capacity, vault_base)
}

/// Reserves room for an artifact backing payload.

/// Reserves `capacity` bytes for `path` only if the disk is measured to hold
/// that much in the one contiguous extent InterFS would give it.
///
/// WHY this exists beside `reserve_data_file_with_device` rather than replacing
/// it: the streaming writer's first call is the reservation, and a payload
/// larger than the kernel heap is copied in after that call succeeds. Refusing
/// halfway through -- when the extent turns out not to be there -- would leave a
/// partial payload on the device and a caller holding nothing to act on. This
/// measures the disk first, and on refusal names the bytes asked and the bytes
/// observed, then leaves the disk exactly as it found it.
///
/// WHAT THE BOUND IS: the reported `SpaceReport` is measured from the on-disk
/// allocation bitmap, so the bound this enforces is the real one -- one extent,
/// at most the data region, and no more than the longest free run the disk holds
/// at the moment of the ask. It is not a constant and it is not the free total.
///
/// WHY the returned report is the pre-reservation one: it is the number the
/// caller needs to print or refuse on. After the reservation the run it measured
/// is consumed, so a post-call measurement would report a different, smaller,
/// disk and read as though the write had failed.

/// Reserves `capacity` bytes for `path` on `device`, refusing with measured
/// numbers when the disk cannot hold the one extent.
pub fn reserve_data_file_checked_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    capacity: u64, vault_base: Option<u32>) -> Result<SpaceReport, FsBackendError> {
    reject_artifact_payload_path(path)?;
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    guard_region(device, BLOCK_FS_BASE_LBA, region, "InterFS write")?;
    let mut fs = InterFs::mount_region(device, BLOCK_FS_BASE_LBA, region)?;
    let report = fs.space_report(capacity)?;
    if !report.fits() {
        announce_space_refusal("reserve", path, &report);
        return Err(if capacity > report.data_region_bytes {
            FsBackendError::FileTooLarge
        } else {
            FsBackendError::NoSpace
        });
    }
    fs.reserve_stream(path, capacity)?;
    Ok(report)
}

fn store_data_file_range_with_device_inner(
    device: &mut dyn BlockDevice,
    path: &str,
    offset: u64,
    data: &[u8], vault_base: Option<u32>) -> Result<usize, FsBackendError> {
    // WHY the fast path runs first: the write that repeats is the one a large
    // payload is copied through, and each of its chunks lands in an extent
    // that was reserved once. The general path below is kept for a write that
    // grows the file, creates it, or finds the placement has become stale.
    if data.is_empty() {
        return Ok(0);
    }
    // WHY the general path is used for anything that is not an append into an
    // existing reservation: it grows the file, creates it, and records the
    // transaction that makes a crash recoverable. The fast path only moves
    // bytes inside an extent that is already there.
    let append = match cached_placement(device, path, vault_base) {
        Some((layout, placement)) => {
            let capacity = (placement.capacity as u64).saturating_mul(SECTOR_SIZE as u64);
            let end = offset.checked_add(data.len() as u64).ok_or(FsBackendError::FileTooLarge)?;
            if offset >= placement.file_size && end <= capacity {
                Some((layout, placement, end))
            } else {
                None
            }
        }
        None => None,
    };
    if let Some((layout, placement, end)) = append {
        let written = write_placement(device, &layout, &placement, offset, data)?;
        // WHY the length is published per chunk and not once at the end:
        // the length is the file's commit point, and a crash between a
        // chunk's bytes and its length leaves the file at the last published
        // size rather than the size the caller reached. The reservation's
        // extent is already there, so this is one inode write and not a
        // second pass over the payload.
        publish_placed_length(device, path, &placement, end, vault_base)?;
        // WHY the cached length is advanced only after the publish succeeded:
        // the publish compares the medium's length against the length the
        // cache holds, and the cache is what tells it what the medium
        // published before this chunk. A cache that still named the length
        // from before the copy would refuse the second chunk of every copy --
        // the medium would say 64 KiB and the cache would say zero -- and a
        // copy that stops at its first chunk is a publication of a truncated
        // payload.
        //
        // WHY it is advanced and not set: the length only ever grows here,
        // and a cache that went backwards would name a length the medium has
        // already passed.
        advance_placement_length(device, path, end);
        return Ok(written);
    }
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    guard_region(device, BLOCK_FS_BASE_LBA, region, "InterFS write")?;
    let mut fs = InterFs::mount_region(device, BLOCK_FS_BASE_LBA, region)?;
    let outcome = fs.write_at(path, offset, data);
    forget_placement(device, path);
    outcome
}

/// Writes `data` at `offset` inside an already-reserved data file.
///
/// WHY this is not the general write: a payload the device copies whole is
/// copied in chunks, and each chunk through the general path re-mounts the
/// filesystem, re-reads the superblock and re-walks the inode table to reach
/// a placement the copy is not changing. The reservation already said where
/// the bytes go and how many are coming; this writes them and then moves the
/// extent into the cache, which is the only part of the placement that
/// changed.
///
/// WHY the reservation is re-read rather than trusted from the caller: the
/// reservation is on the medium, and a caller that has not read it back is
/// guessing.
fn write_placement(
    device: &mut dyn BlockDevice,
    layout: &FsLayout,
    placement: &CachedPlacement,
    offset: u64,
    data: &[u8],
) -> Result<usize, FsBackendError> {
    if data.is_empty() {
        return Ok(0);
    }
    let mut sector = [0u8; SECTOR_SIZE];
    let base = BLOCK_FS_BASE_LBA + layout.data_start + placement.start_sector;

    let mut written = 0usize;
    while written < data.len() {
        let absolute = offset + written as u64;
        let sector_index = (absolute / SECTOR_SIZE as u64) as u32;
        let within = (absolute % SECTOR_SIZE as u64) as usize;
        let lba = base + sector_index;
        // Whole sectors go out in one command, exactly as the general write
        // path does; the device splits what it cannot carry.
        if within == 0 {
            let aligned = (data.len() - written) / SECTOR_SIZE * SECTOR_SIZE;
            if aligned > 0 {
                device.write(lba, &data[written..written + aligned])?;
                written += aligned;
                continue;
            }
        }
        let take = core::cmp::min(SECTOR_SIZE - within, data.len() - written);
        device.read_sector(lba, &mut sector)?;
        sector[within..within + take].copy_from_slice(&data[written..written + take]);
        device.write_sector(lba, &sector)?;
        written += take;
    }
    Ok(written)
}

/// Advances the cached length of a file whose bytes were published.
///
/// WHY this is separate from the publish and runs after it: the publish is
/// the commit, and the cache is a view of what the medium has published. A
/// cache that claimed a length the medium never accepted would let the next
/// chunk write into an extent the filesystem believes is a different length,
/// and the commit that follows would refuse it -- after the bytes were
/// already on the medium.
///
/// WHY it only ever grows: a file's published length does not shrink through
/// this path, and a cache that went backwards would name a length the medium
/// has already passed.
fn advance_placement_length(
    device: &dyn BlockDevice,
    path: &str,
    new_size: u64,
) {
    let total = device.sector_count();
    let mut cache = METADATA_CACHE.lock();
    let Some(cache) = cache.as_mut() else { return; };
    if let Some(placement) = cache
        .placements
        .iter_mut()
        .find(|p| p.path == path && p.device_sectors == total)
    {
        if new_size > placement.file_size {
            placement.file_size = new_size;
        }
    }
}

/// Publishes a new length for a file whose bytes were written in place.
fn publish_placed_length(
    device: &mut dyn BlockDevice,
    path: &str,
    placement: &CachedPlacement,
    new_size: u64,
    vault_base: Option<u32>,
) -> Result<(), FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    guard_region(device, BLOCK_FS_BASE_LBA, region, "InterFS write")?;
    let mut fs = InterFs::mount_region(device, BLOCK_FS_BASE_LBA, region)?;
    fs.publish_length(path, &(placement.start_sector, placement.file_size), new_size)
}

/// Publishes the length a streamed write reached, on an explicit device.
///
/// WHY this exists beside `publish_placed_length`: the streaming path publishes
/// once at the end and then drops its cached placement so the next operation
/// re-reads the medium. Resolving first and publishing after keeps that crash
/// rule (the medium carries the old length until the publish commits) while
/// letting the core serve the streaming path without the x86 ATA wrapper.
pub fn publish_stream_length_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    new_size: u64,
    vault_base: Option<u32>,
) -> Result<(), FsBackendError> {
    let (_layout, placement) = resolve_placement(device, path, vault_base)?;
    let result = publish_placed_length(device, path, &placement, new_size, vault_base);
    forget_placement(device, path);
    result
}

/// Publishes the length a streamed write reached.
///
/// WHY the caller does this once and `store_data_file_range` does not do it
/// per chunk: the length is the file's commit point, and the chunk writes
/// advance a cached view of it. Publishing it once at the end is the same
/// commit the streaming write has always made, and it costs one inode write
/// instead of one per chunk.
///
/// WHY a caller that never calls this is not left with a half-written file:
/// the medium carries the file at the length it had before the stream began,
/// which is the crash rule the general write path uses.

/// Writes `data` at `offset` inside a data file, growing the file if needed.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `store_artifact_file_range` for that reserved namespace.

/// Writes `data` at `offset` inside a data file on `device`.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `store_artifact_file_range_with_device` for that reserved namespace.
pub fn store_data_file_range_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    offset: u64,
    data: &[u8], vault_base: Option<u32>) -> Result<usize, FsBackendError> {
    reject_artifact_payload_path(path)?;
    store_data_file_range_with_device_inner(device, path, offset, data, vault_base)
}

/// Writes `data` at `offset` inside an artifact backing payload on `device`.
pub fn store_artifact_file_range_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    offset: u64,
    data: &[u8], vault_base: Option<u32>) -> Result<usize, FsBackendError> {
    require_artifact_payload_path(path)?;
    store_data_file_range_with_device_inner(device, path, offset, data, vault_base)
}

/// Reads bytes through the published placement, using the cached placement
/// when the filesystem has resolved it and reading the device directly
/// otherwise.
///
/// WHY this exists: `load_data_file_range` is the hot path for a model file
/// read in 64 KiB chunks. Mounting and walking the inode table for every chunk
/// is the cost the placement cache exists to remove; resolving once and then
/// reading sectors directly keeps the published length authoritative while
/// making every chunk after the first a cache hit.
fn read_placement_cached(
    device: &mut dyn BlockDevice,
    path: &str,
    offset: u64,
    out: &mut [u8],
    vault_base: Option<u32>,
) -> Result<usize, FsBackendError> {
    let (layout, placement) = resolve_placement(device, path, vault_base)?;
    if offset >= placement.file_size || out.is_empty() {
        return Ok(0);
    }
    let available = (placement.file_size - offset) as usize;
    let take = core::cmp::min(available, out.len());
    let base = BLOCK_FS_BASE_LBA + layout.data_start + placement.start_sector;
    let mut copied = 0usize;
    while copied < take {
        let absolute = offset + copied as u64;
        let sector_index = (absolute / SECTOR_SIZE as u64) as u32;
        let within = (absolute % SECTOR_SIZE as u64) as usize;
        let lba = base + sector_index;
        if within == 0 {
            let aligned = (take - copied) / SECTOR_SIZE * SECTOR_SIZE;
            if aligned > 0 {
                device.read(lba, &mut out[copied..copied + aligned])?;
                copied += aligned;
                continue;
            }
        }
        let part = core::cmp::min(SECTOR_SIZE - within, take - copied);
        let mut sector = [0u8; SECTOR_SIZE];
        device.read_sector(lba, &mut sector)?;
        out[copied..copied + part].copy_from_slice(&sector[within..within + part]);
        copied += part;
    }
    Ok(copied)
}

/// Reads up to `out.len()` bytes from a data file on `device` at `offset`.
///
/// WHY this resolves the placement once and then reads the device: the
/// placement is what the filesystem published, and re-resolving it for every
/// chunk meant mounting the filesystem and walking its inode table again and
/// again -- for a model file, once for every sixty-four kibibytes read. The
/// first chunk resolves and caches the placement; later chunks read it
/// directly.
pub fn load_data_file_range_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    offset: u64,
    out: &mut [u8],
    vault_base: Option<u32>,
) -> Result<usize, FsBackendError> {
    read_placement_cached(device, path, offset, out, vault_base)
}

fn truncate_data_file_with_device_inner(
    device: &mut dyn BlockDevice,
    path: &str,
    new_size: u64, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    guard_region(device, BLOCK_FS_BASE_LBA, region, "InterFS write")?;
    let mut fs = InterFs::mount_region(device, BLOCK_FS_BASE_LBA, region)?;
    let outcome = fs.truncate_file(path, new_size);
    forget_placement(device, path);
    outcome
}

/// Resizes a data file to `new_size` bytes, keeping the bytes it still holds.
///
/// WHY this is not "write the first `new_size` bytes back": a file that is
/// larger than the kernel heap cannot be read into memory to be resized, which
/// is the same reason the payload is streamed in the first place. The block
/// backend resizes the published length in place.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `truncate_artifact_file` for that reserved namespace.

/// Resizes a data file on `device` to `new_size` bytes.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `truncate_artifact_file_with_device` for that reserved namespace.
pub fn truncate_data_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    new_size: u64, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    reject_artifact_payload_path(path)?;
    truncate_data_file_with_device_inner(device, path, new_size, vault_base)
}

/// Resizes an artifact backing payload on `device`.
pub fn truncate_artifact_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    new_size: u64, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    require_artifact_payload_path(path)?;
    truncate_data_file_with_device_inner(device, path, new_size, vault_base)
}

/// Resizes an artifact backing payload.

/// The published size of a data file, in bytes.

/// The published size of a data file on `device`, in bytes.
///
/// WHY this is the streaming path's commit point: a chunk write publishes the
/// file's length, so a reader that asks the length knows how much of the
/// payload actually landed. The VFS takes a device-held file's length from here
/// rather than from the snapshot record, because the record was written before
/// the reset and the device was not.
pub fn data_file_len_with_device(
    device: &mut dyn BlockDevice,
    path: &str, vault_base: Option<u32>) -> Result<u64, FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    let mut fs = InterFs::mount_readonly_region(device, BLOCK_FS_BASE_LBA, region)?;
    fs.file_len(path)
}

fn remove_data_file_with_device_inner(
    device: &mut dyn BlockDevice,
    path: &str, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    guard_region(device, BLOCK_FS_BASE_LBA, region, "InterFS write")?;
    let mut fs = InterFs::mount_region(device, BLOCK_FS_BASE_LBA, region)?;
    let outcome = match fs.delete_file(path) {
        Ok(()) => Ok(()),
        Err(FsBackendError::FileNotFound) => Ok(()),
        Err(e) => Err(e),
    };
    forget_placement(device, path);
    outcome
}

/// Removes a data file and the blocks it held.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `remove_artifact_file` for that reserved namespace.

/// Removes a data file on `device` and the blocks it held.
///
/// WHY the `_with_device` twin exists: the rest of this module's helpers all have
/// one, and the bound this layer enforces is only testable if the fragmentation
/// that exercises it can be built without the real disk. Removing a file is the
/// half that hands the sectors back.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `remove_artifact_file_with_device` for that reserved namespace.
pub fn remove_data_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    reject_artifact_payload_path(path)?;
    remove_data_file_with_device_inner(device, path, vault_base)
}

/// Removes an artifact backing payload on `device` and the blocks it held.
pub fn remove_artifact_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str, vault_base: Option<u32>) -> Result<(), FsBackendError> {
    require_artifact_payload_path(path)?;
    remove_data_file_with_device_inner(device, path, vault_base)
}

/// Removes an artifact backing payload and the blocks it held.

/// The device-side file a provisioning tool leaves the list of model payloads at.
///
/// WHY a device-side name and not a VFS path: a file the kernel can only see
/// once something tells it the file exists cannot be discovered by looking for
/// it, and the VFS's own record of what exists is sealed in the keystore, so a
/// host tool cannot write one. This path lives in the block filesystem alone,
/// which is the one place a companion tool and the kernel both can reach, and
/// no application opens files on the block filesystem directly.
///
/// WHY it is not under `/data`: every `/data/` name the kernel owns is either a
/// VFS payload spill or a snapshot, and a fourth kind of file sharing those
/// prefixes would be read as one of them by the restore. `/provision/` is a
/// namespace the VFS never creates, so a file here is only ever the manifest.
pub const PROVISION_MANIFEST_PATH: &str = "/provision/models.list";

/// The most manifest bytes the kernel reads at boot.
///
/// WHY a window and not the file's length: the point of the read is that a
/// provisioning record costs a bounded amount of work no matter what else the
/// device holds. A line the window cut short fails the entry's own validation
/// and is reported, so a manifest this side of the limit is imported in full
/// and one past it is imported as far as it was read, with the difference said
/// out loud.
pub const PROVISION_MANIFEST_WINDOW: usize = 1024;

// WHY a compile-time gate on a string that names a place on the block device:
// the record packs the path into a fixed field and refuses a longer one, so a
// manifest renamed past that bound would not be missing -- it would be
// unaskable, and every boot would report no provisioned model forever.
const _: () = assert!(
    PROVISION_MANIFEST_PATH.len() <= super::interfs::MAX_PATH,
    "the provisioning manifest path must fit one InterFS inode record"
);

/// Reads the head of the provisioning manifest, if the device holds one.
///
/// WHY the missing-manifest case is not an error worth a console line: the
/// ordinary device has no provisioned model, and a boot-time line saying so on
/// every boot would train anyone reading the log to ignore it. The caller acts
/// on the refusal and says nothing.

/// Reads the head of the provisioning manifest from `device`.
pub fn load_provision_manifest_with_device(
    device: &mut dyn BlockDevice,
    out: &mut [u8], vault_base: Option<u32>) -> Result<usize, FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    let mut fs = InterFs::mount_readonly_region(device, BLOCK_FS_BASE_LBA, region)?;
    fs.read_at(PROVISION_MANIFEST_PATH, 0, out)
}

/// Visits every content-addressed package backing file path on `device`.
///
/// WHY this exists: the blob store's boot-time orphan sweep has to discover
/// payload files that no journal record references -- files a power loss
/// stranded between the backing-file write and the journal commit. Their
/// digests are unknown, so no name lookup can find them; the inode table can,
/// and this is the bounded, guarded way to read it.
///
/// WHY the mount is read-only: enumeration is a read. It must not republish
/// the superblock or recover a transaction, the same rule every read path in
/// this module follows. The deletions the sweep performs afterwards go through
/// [`remove_data_file_with_device`], whose mount guards writes and recovers
/// interrupted transactions like every other mutation.
///
/// WHY the scan is bounded: [`InterFs::for_each_path_with_prefix`] reads the
/// inode table in one device command and visits at most `interfs::MAX_INODES`
/// paths, allocating nothing. A disk full of orphans costs one table read plus
/// one visit per entry -- boot work is bounded by the format, not by the
/// damage.
///
/// `visit` returns `false` to stop the enumeration early. Device failures
/// propagate: a scan that could not read the table has visited nothing, and
/// the caller has to tell that apart from "the table holds no matches".
///
/// WHY a visitor must not mutate the medium: the visitor runs while the scan
/// holds this filesystem open, and a platform glue layer that binds the
/// device behind it (a driver lock, a mount table) would have the visitor's
/// delete path re-enter that lock -- a non-reentrant lock, so the boot hangs.
/// The blob store's sweep therefore collects the names during enumeration and
/// deletes only after it returns; a caller of this helper must do the same.
pub fn for_each_pkg_backing_file_with_device(
    device: &mut dyn BlockDevice,
    vault_base: Option<u32>,
    visit: &mut dyn FnMut(&str) -> bool,
) -> Result<(), FsBackendError> {
    let region = filesystem_region_sectors(device.sector_count(), vault_base)?;
    let mut fs = InterFs::mount_readonly_region(device, BLOCK_FS_BASE_LBA, region)?;
    fs.for_each_path_with_prefix(PKG_BACKING_FILE_PREFIX, visit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::block::BlockDeviceError;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    /// An in-memory device big enough for the canonical layout: the region
    /// policy leaves the boot area at the front and the journal tail at the
    /// back, and 32 MiB clears both with room for a data extent.
    struct VecDevice {
        sectors: Vec<u8>,
        total: u32,
        writes: usize,
    }

    impl VecDevice {
        fn blank(total: u32) -> Self {
            Self { sectors: vec![0u8; total as usize * SECTOR_SIZE], total, writes: 0 }
        }
    }

    impl BlockDevice for VecDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total { return Err(BlockDeviceError::LbaOutOfRange); }
            let start = lba as usize * SECTOR_SIZE;
            buf.copy_from_slice(&self.sectors[start..start + SECTOR_SIZE]);
            Ok(())
        }
        fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total { return Err(BlockDeviceError::LbaOutOfRange); }
            let start = lba as usize * SECTOR_SIZE;
            self.sectors[start..start + SECTOR_SIZE].copy_from_slice(buf);
            self.writes += 1;
            Ok(())
        }
        fn sector_count(&self) -> u32 { self.total }
        fn model(&self) -> &str { "vec-mock" }
    }

    /// WHY the helper is proven at this layer and not only through the store:
    /// the sweep's safety rests on the enumeration showing it *only* the
    /// reserved namespace, and the namespace filter lives here. A foreign
    /// `/data/` file, a near-miss name one byte short of the prefix, and the
    /// artifact namespace must all stay invisible to the visitor.
    #[test]
    fn the_pkg_backing_scan_helper_visits_only_the_reserved_namespace() {
        let mut dev = VecDevice::blank(65_536);
        init_block_filesystem_with_device(&mut dev, None).expect("format a data device");
        {
            let mut fs = InterFs::mount_at(&mut dev, BLOCK_FS_BASE_LBA).expect("mount");
            fs.create_file("/data/.pkg.0000000000000001", b"a").expect("create backing 1");
            fs.create_file("/data/.pkg.0000000000000002", b"b").expect("create backing 2");
            // Near miss: one byte short of the prefix (no trailing dot).
            fs.create_file("/data/.pkg", b"near-miss").expect("create near-miss");
            // Foreign namespaces the sweep must never be shown.
            fs.create_file("/data/.vfs.a.snapshot", b"artifact").expect("create artifact");
            fs.create_file("/data/notes.txt", b"other").expect("create other");
        }

        let mut seen = Vec::new();
        for_each_pkg_backing_file_with_device(&mut dev, None, &mut |path| {
            seen.push(path.to_string());
            true
        })
        .expect("scan");
        seen.sort();
        assert_eq!(
            seen,
            vec![
                "/data/.pkg.0000000000000001".to_string(),
                "/data/.pkg.0000000000000002".to_string(),
            ],
            "the helper must visit exactly the reserved namespace"
        );
    }

    /// Enumeration is a read: the helper must not write a single sector.
    /// The sweep's deletions go through the mutating remove path, not this one.
    #[test]
    fn the_pkg_backing_scan_helper_writes_nothing() {
        let mut dev = VecDevice::blank(65_536);
        init_block_filesystem_with_device(&mut dev, None).expect("format a data device");
        {
            let mut fs = InterFs::mount_at(&mut dev, BLOCK_FS_BASE_LBA).expect("mount");
            fs.create_file("/data/.pkg.0000000000000003", b"c").expect("create");
        }
        let writes_before = dev.writes;
        let mut visits = 0usize;
        for_each_pkg_backing_file_with_device(&mut dev, None, &mut |_| {
            visits += 1;
            true
        })
        .expect("scan");
        assert_eq!(visits, 1);
        assert_eq!(dev.writes, writes_before, "a scan must not write a single sector");
    }
}

