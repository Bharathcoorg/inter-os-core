// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Persistent block-backed filesystem manager.
//!
//! Owns the physical placement policy for the InterFS region so the filesystem
//! cannot overlap the boot area or the persistent metadata journal.
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use crate::storage::block::{BlockDevice, BlockDeviceError};
use interos_kernel_core::console::ConsoleSink;
use interos_kernel_core::storage::filesystem as core_fs;
use super::core_device::CoreDeviceAdapter;

#[cfg(test)]
use super::interfs::InterFs;

// WHY the two InterFS copies are pinned at compile time: the core copy is the
// runtime implementation and the x86 copy still serves FSCK/tests. The on-disk
// format constants must not drift between them; a drift would compile silently
// and corrupt existing disks. (The full byte-level diff is a separate contract.)
const _: () = {
    assert!(interos_kernel_core::storage::interfs::FS_VERSION == super::interfs::FS_VERSION);
    assert!(interos_kernel_core::storage::interfs::MAX_PATH == super::interfs::MAX_PATH);
    assert!(interos_kernel_core::storage::interfs::INODE_SECTORS == super::interfs::INODE_SECTORS);
    assert!(interos_kernel_core::storage::interfs::MIN_REGION_SECTORS == super::interfs::MIN_REGION_SECTORS);
    let core_magic = interos_kernel_core::storage::interfs::FS_MAGIC;
    let x86_magic = super::interfs::FS_MAGIC;
    assert!(core_magic[0] == x86_magic[0]
        && core_magic[1] == x86_magic[1]
        && core_magic[2] == x86_magic[2]
        && core_magic[3] == x86_magic[3]);
    // WHY the reserved "/data/.pkg." prefix is NOT pinned here: a `str`
    // comparison is not const-stable on this toolchain. It is pinned by
    // `the_reserved_pkg_backing_prefix_is_identical_in_both_layers` below,
    // which fails the test run on any drift between the two copies.
};

/// Forwards core console lines to the x86 serial port.
///
/// WHY: the core filesystem/boot guard report refusals and measurements through
/// the core console seam. On x86 that seam must be installed or those notices
/// are dropped, which would hide exactly the boot-area/space refusals operators
/// need. This sink bridges to the existing serial printer.
struct SerialConsole;

impl ConsoleSink for SerialConsole {
    fn write_line(&self, line: &str) {
        crate::serial_println!("{}", line);
    }
}

static SERIAL_CONSOLE: SerialConsole = SerialConsole;
static CORE_CONSOLE_READY: AtomicBool = AtomicBool::new(false);

fn ensure_core_console() {
    if !CORE_CONSOLE_READY.swap(true, Ordering::Relaxed) {
        interos_kernel_core::console::install_console(&SERIAL_CONSOLE);
    }
}

/// Forwards the x86 kernel's own image extent to the core boot guard.
///
/// WHY: the core filesystem's guard must decide against the same running image
/// the x86 guard decides against. The core guard has its own installed-source
/// seam; without it, its default extent is not the x86 image and every write
/// that overlaps the boot area is refused (or, worse, allowed). This adapter
/// reads the x86 `current_image()` and presents it in the core's identical
/// `ImageExtent` shape.
struct X86ImageExtentSource;

impl interos_kernel_core::storage::boot_guard::ImageExtentSource for X86ImageExtentSource {
    fn image_extent(&self) -> Option<interos_kernel_core::storage::boot_guard::ImageExtent> {
        crate::storage::boot_guard::current_image().map(|e| {
            interos_kernel_core::storage::boot_guard::ImageExtent {
                hdr_vaddr: e.hdr_vaddr,
                vaddr_start: e.vaddr_start,
                vaddr_end: e.vaddr_end,
                paddr_start: e.paddr_start,
                paddr_end: e.paddr_end,
                file_bytes: e.file_bytes,
            }
        })
    }
}

static X86_IMAGE_SOURCE: X86ImageExtentSource = X86ImageExtentSource;
static CORE_BOOT_READY: spin::Mutex<bool> = spin::Mutex::new(false);

fn ensure_core_boot_source() {
    ensure_core_console();
    let mut ready = CORE_BOOT_READY.lock();
    if !*ready {
        interos_kernel_core::storage::boot_guard::install_image_extent_source(&X86_IMAGE_SOURCE);
        *ready = true;
    }
}

/// Maps the core filesystem error onto the x86 InterFS error type.
///
/// WHY a mapping instead of a shared alias: the x86 tree still has its own
/// `interfs::FsBackendError` (and its own `BlockDeviceError`) for the rest of
/// the x86 storage stack. The variants are identical one-for-one; mapping them
/// keeps the facade's public error type unchanged while the implementation
/// moves to the core.
fn map_fs_error(err: interos_kernel_core::storage::interfs::FsBackendError) -> FsBackendError {
    use interos_kernel_core::storage::block::BlockDeviceError as CoreBlockDeviceError;
    match err {
        interos_kernel_core::storage::interfs::FsBackendError::Io(err) => {
            FsBackendError::Io(match err {
                CoreBlockDeviceError::DeviceNotFound => BlockDeviceError::DeviceNotFound,
                CoreBlockDeviceError::DeviceFault => BlockDeviceError::DeviceFault,
                CoreBlockDeviceError::Timeout => BlockDeviceError::Timeout,
                CoreBlockDeviceError::ReadError => BlockDeviceError::ReadError,
                CoreBlockDeviceError::WriteError => BlockDeviceError::WriteError,
                CoreBlockDeviceError::LbaOutOfRange => BlockDeviceError::LbaOutOfRange,
                CoreBlockDeviceError::InvalidBuffer => BlockDeviceError::InvalidBuffer,
            })
        }
        interos_kernel_core::storage::interfs::FsBackendError::InvalidFormat => FsBackendError::InvalidFormat,
        interos_kernel_core::storage::interfs::FsBackendError::NoSpace => FsBackendError::NoSpace,
        interos_kernel_core::storage::interfs::FsBackendError::TooManyFiles => FsBackendError::TooManyFiles,
        interos_kernel_core::storage::interfs::FsBackendError::FileNotFound => FsBackendError::FileNotFound,
        interos_kernel_core::storage::interfs::FsBackendError::InvalidPath => FsBackendError::InvalidPath,
        interos_kernel_core::storage::interfs::FsBackendError::FileTooLarge => FsBackendError::FileTooLarge,
        interos_kernel_core::storage::interfs::FsBackendError::CorruptMetadata => FsBackendError::CorruptMetadata,
        interos_kernel_core::storage::interfs::FsBackendError::UnsupportedVersion => FsBackendError::UnsupportedVersion,
        interos_kernel_core::storage::interfs::FsBackendError::BootDeviceProtected => FsBackendError::BootDeviceProtected,
        interos_kernel_core::storage::interfs::FsBackendError::ReadOnly => FsBackendError::ReadOnly,
        interos_kernel_core::storage::interfs::FsBackendError::IntegrityViolation => FsBackendError::IntegrityViolation,
    }
}
use crate::drivers::ATA_PRIMARY;
use super::interfs::{FsBackendError, FsLayout, SpaceReport};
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
/// WHY this namespace is declared here: the x86 blob store (`package::store`)
/// names its block-backed payload files `/data/.pkg.<16 lowercase hex>` and
/// its boot-time orphan sweep must enumerate every file the store could have
/// written -- including the ones a power loss stranded with no journal record
/// referencing them. A name lookup cannot find a file whose digest nobody
/// remembers, so the sweep enumerates the inode table through
/// [`list_pkg_backing_files`], and this constant is the prefix half of that
/// scan -- pinned against the core copy by a test in this file's test module
/// so the two declarations cannot drift (a `str` comparison is not
/// const-stable, so the format pins at the top of the file cannot carry it).
/// The store's naming function and this prefix are kept in agreement by a
/// test in `package::store`.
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
fn region_for_layout(total: u32, layout: FilesystemLayout) -> Result<u32, FsBackendError> {
    // The InterFS region ends where the vault begins (the vault sits after the
    // filesystem and below the journal), so the two never share a sector. On a
    // disk too small to hold the vault after the filesystem, there is no vault
    // region (vault ops fail closed) and the filesystem uses the full tail.
    let end = match crate::storage::vault::vault_base_lba(total) {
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
/// The region size a `total_sectors` device presents, for the tests that need
/// the policy without a device.
///
/// WHY test-only: production resolves the region inside the core implementation
/// from the same layout policy, so keeping a device-free copy here would be a
/// second policy to drift.
#[cfg(test)]
fn filesystem_region_sectors(total: u32) -> Result<u32, FsBackendError> {
    region_for_layout(total, FilesystemLayout::canonical())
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
pub fn max_data_file_bytes(total_sectors: u32) -> Option<u64> {
    let region = region_for_layout(total_sectors, FilesystemLayout::canonical()).ok()?;
    FsLayout::for_region(region).map(|layout| layout.capacity_bytes())
}

/// The largest file the filesystem on `device` can ever hold, in bytes.
pub fn max_data_file_bytes_with_device(device: &dyn BlockDevice) -> u64 {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    // WHY the pure geometry function instead of the device-taking one: this
    // entry point takes a shared reference, and the core device-taking function
    // needs a mutable adapter. The bound is pure geometry, so the total and the
    // vault base are all it needs.
    core_fs::max_data_file_bytes(device.sector_count(), vault_base).unwrap_or(0)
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
pub fn max_data_file_bytes_on_device() -> Option<u64> {
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut()?;
    Some(max_data_file_bytes_with_device(device))
}


/// Mount the canonical InterFS region, formatting it only when no valid
/// filesystem exists. Formatting is deliberately bounded away from the boot
/// area and journal tail, and is refused outright when the bound is not enough
/// to clear the device the kernel booted from.
pub fn init_block_filesystem_with_device(device: &mut dyn BlockDevice) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::init_block_filesystem_with_device(&mut adapter, vault_base).map_err(map_fs_error)
}


pub fn init_block_filesystem_with_layout(device: &mut dyn BlockDevice, layout: FilesystemLayout) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    let core_layout = core_fs::FilesystemLayout {
        base_lba: layout.base_lba,
        tail_reserved_sectors: layout.tail_reserved_sectors,
    };
    core_fs::init_block_filesystem_with_layout(&mut adapter, core_layout, vault_base).map_err(map_fs_error)
}

pub fn init_block_filesystem() -> Result<(), FsBackendError> {
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    init_block_filesystem_with_layout(device, FilesystemLayout::canonical())
}

pub fn load_data_file_with_device(device: &mut dyn BlockDevice, path: &str, out: &mut [u8]) -> Result<usize, FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::load_data_file_with_device(&mut adapter, path, out, vault_base).map_err(map_fs_error)
}


/// Fills the cache with a path's placement.
///
/// WHY the caller can ask for this: a write that lands in chunks lands its
/// first chunk against a file nobody has read yet, so the write would resolve
/// the placement every time -- the cost the cache exists to remove. A caller
/// that knows it is about to write a file repeatedly can resolve it once up
/// front.
pub fn prime_placement(path: &str) -> Result<(), FsBackendError> {
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    prime_placement_with_device(device, path)
}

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
    path: &str,
) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::prime_placement_with_device(&mut adapter, path, vault_base).map_err(map_fs_error)
}

/// How many placements the cache currently holds.
///
/// WHY this is public: the number is what says whether a read path is being
/// served from the cache or from the medium, and a measurement that cannot see
/// it cannot tell the two apart.
pub fn cached_placement_count() -> usize {
    // WHY the core cache: the live read/write paths run on it after the
    // device-free read delegation, so reporting the x86 half would show zero
    // while reads are actually cached.
    core_fs::cached_placement_count()
}



pub fn load_data_file(path: &str, out: &mut [u8]) -> Result<usize, FsBackendError> {
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    load_data_file_with_device(device, path, out)
}


/// Stores a whole data file on `device`.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `store_artifact_file_with_device` for that reserved namespace.
pub fn store_data_file_with_device(device: &mut dyn BlockDevice, path: &str, data: &[u8]) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::store_data_file_with_device(&mut adapter, path, data, vault_base).map_err(map_fs_error)
}

/// Stores a whole data file.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `store_artifact_file` for that reserved namespace.
pub fn store_data_file(path: &str, data: &[u8]) -> Result<(), FsBackendError> {
    reject_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    store_data_file_with_device(device, path, data)
}

/// Stores a whole artifact backing payload on `device`.
pub(crate) fn store_artifact_file_with_device(device: &mut dyn BlockDevice, path: &str, data: &[u8]) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::store_artifact_file_with_device(&mut adapter, path, data, vault_base).map_err(map_fs_error)
}

/// Stores a whole artifact backing payload.
pub(crate) fn store_artifact_file(path: &str, data: &[u8]) -> Result<(), FsBackendError> {
    require_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    store_artifact_file_with_device(device, path, data)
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
pub fn reserve_data_file(path: &str, capacity: u64) -> Result<(), FsBackendError> {
    reject_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    reserve_data_file_with_device(device, path, capacity)
}

/// Reserves room for `capacity` bytes in a data file on `device`.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `reserve_artifact_file_with_device` for that reserved namespace.
pub fn reserve_data_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    capacity: u64,
) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::reserve_data_file_with_device(&mut adapter, path, capacity, vault_base).map_err(map_fs_error)
}

/// Reserves room for an artifact backing payload on `device`.
pub(crate) fn reserve_artifact_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    capacity: u64,
) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::reserve_artifact_file_with_device(&mut adapter, path, capacity, vault_base).map_err(map_fs_error)
}

/// Reserves room for an artifact backing payload.
pub(crate) fn reserve_artifact_file(path: &str, capacity: u64) -> Result<(), FsBackendError> {
    require_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    reserve_artifact_file_with_device(device, path, capacity)
}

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
pub fn reserve_data_file_checked(
    path: &str,
    capacity: u64,
) -> Result<SpaceReport, FsBackendError> {
    reject_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    reserve_data_file_checked_with_device(device, path, capacity)
}

/// Reserves `capacity` bytes for `path` on `device`, refusing with measured
/// numbers when the disk cannot hold the one extent.
pub fn reserve_data_file_checked_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    capacity: u64,
) -> Result<SpaceReport, FsBackendError> {
    ensure_core_boot_source();
    // WHY the namespace refusal comes first: an artifact path is ReadOnly
    // regardless of size, and the operator must see that rather than a size
    // refusal that would mask the reserved namespace.
    reject_artifact_payload_path(path)?;
    // WHY no capacity pre-check here: the core reserve measures the same data
    // region and returns FileTooLarge at the same bound, but after the boot
    // guard. Keeping the pre-check would mask a boot-device protection refusal
    // with a size refusal for an oversize ask on the running image's disk.
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    let report = core_fs::reserve_data_file_checked_with_device(&mut adapter, path, capacity, vault_base)
        .map_err(map_fs_error)?;
    Ok(SpaceReport {
        asked_bytes: report.asked_bytes,
        largest_free_run_bytes: report.largest_free_run_bytes,
        free_bytes: report.free_bytes,
        data_region_bytes: report.data_region_bytes,
    })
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
pub fn publish_stream_length(path: &str, new_size: u64) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::publish_stream_length_with_device(&mut adapter, path, new_size, vault_base).map_err(map_fs_error)
}

/// Writes `data` at `offset` inside a data file, growing the file if needed.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `store_artifact_file_range` for that reserved namespace.
pub fn store_data_file_range(path: &str, offset: u64, data: &[u8]) -> Result<usize, FsBackendError> {
    reject_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    store_data_file_range_with_device(device, path, offset, data)
}

/// Writes `data` at `offset` inside a data file on `device`.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `store_artifact_file_range_with_device` for that reserved namespace.
pub fn store_data_file_range_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    offset: u64,
    data: &[u8],
) -> Result<usize, FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::store_data_file_range_with_device(&mut adapter, path, offset, data, vault_base).map_err(map_fs_error)
}

/// Writes `data` at `offset` inside an artifact backing payload on `device`.
pub(crate) fn store_artifact_file_range_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    offset: u64,
    data: &[u8],
) -> Result<usize, FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::store_artifact_file_range_with_device(&mut adapter, path, offset, data, vault_base).map_err(map_fs_error)
}

/// Writes `data` at `offset` inside an artifact backing payload.
pub(crate) fn store_artifact_file_range(path: &str, offset: u64, data: &[u8]) -> Result<usize, FsBackendError> {
    require_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    store_artifact_file_range_with_device(device, path, offset, data)
}

/// Reads up to `out.len()` bytes from a data file at `offset`.
///
/// WHY this resolves the placement once and then reads the device: the
/// placement is what the filesystem published, and re-resolving it for every
/// chunk meant mounting the filesystem and walking its inode table again and
/// again -- for a model file, once for every sixty-four kibibytes read.
pub fn load_data_file_range(path: &str, offset: u64, out: &mut [u8]) -> Result<usize, FsBackendError> {
    // WHY this delegates to the core instead of using the x86 placement cache:
    // the write path (`store_data_file*` / `prime_placement`) already runs on
    // the core cache. A device-free read that used the x86 cache could serve a
    // stale extent after a core-side write/format, which is the exact incoherence
    // the split introduced. One cache, one implementation.
    ensure_core_boot_source();
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::load_data_file_range_with_device(&mut adapter, path, offset, out, vault_base).map_err(map_fs_error)
}

/// Reads up to `out.len()` bytes from a data file on `device` at `offset`.
pub fn load_data_file_range_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    offset: u64,
    out: &mut [u8],
) -> Result<usize, FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::load_data_file_range_with_device(&mut adapter, path, offset, out, vault_base).map_err(map_fs_error)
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
pub fn truncate_data_file(path: &str, new_size: u64) -> Result<(), FsBackendError> {
    reject_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    truncate_data_file_with_device(device, path, new_size)
}

/// Resizes a data file on `device` to `new_size` bytes.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `truncate_artifact_file_with_device` for that reserved namespace.
pub fn truncate_data_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    new_size: u64,
) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::truncate_data_file_with_device(&mut adapter, path, new_size, vault_base).map_err(map_fs_error)
}

/// Resizes an artifact backing payload on `device`.
pub(crate) fn truncate_artifact_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
    new_size: u64,
) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::truncate_artifact_file_with_device(&mut adapter, path, new_size, vault_base).map_err(map_fs_error)
}

/// Resizes an artifact backing payload.
pub(crate) fn truncate_artifact_file(path: &str, new_size: u64) -> Result<(), FsBackendError> {
    require_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    truncate_artifact_file_with_device(device, path, new_size)
}

/// The published size of a data file, in bytes.
pub fn data_file_len(path: &str) -> Result<u64, FsBackendError> {
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    data_file_len_with_device(device, path)
}

/// The published size of a data file on `device`, in bytes.
///
/// WHY this is the streaming path's commit point: a chunk write publishes the
/// file's length, so a reader that asks the length knows how much of the
/// payload actually landed. The VFS takes a device-held file's length from here
/// rather than from the snapshot record, because the record was written before
/// the reset and the device was not.
pub fn data_file_len_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
) -> Result<u64, FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::data_file_len_with_device(&mut adapter, path, vault_base).map_err(map_fs_error)
}


/// Removes a data file and the blocks it held.
///
/// Artifact backing payloads are excluded from this generic API. Use
/// `remove_artifact_file` for that reserved namespace.
pub fn remove_data_file(path: &str) -> Result<(), FsBackendError> {
    reject_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    remove_data_file_with_device(device, path)
}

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
    path: &str,
) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::remove_data_file_with_device(&mut adapter, path, vault_base).map_err(map_fs_error)
}

/// Removes an artifact backing payload on `device` and the blocks it held.
pub(crate) fn remove_artifact_file_with_device(
    device: &mut dyn BlockDevice,
    path: &str,
) -> Result<(), FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::remove_artifact_file_with_device(&mut adapter, path, vault_base).map_err(map_fs_error)
}

/// Removes an artifact backing payload and the blocks it held.
pub(crate) fn remove_artifact_file(path: &str) -> Result<(), FsBackendError> {
    require_artifact_payload_path(path)?;
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    remove_artifact_file_with_device(device, path)
}

/// Lists every content-addressed package backing file path on `device`.
///
/// WHY this exists: the blob store's boot-time orphan sweep has to discover
/// payload files that no journal record references -- files a power loss
/// stranded between the backing-file write and the journal commit. Their
/// digests are unknown, so no name lookup can find them; the inode table can,
/// and this is the bounded, guarded way to read it.
///
/// WHY a list and not a visitor callback: the caller's next step is deleting
/// the unreferenced names, and a delete re-enters this module through
/// `remove_data_file` -- which locks the same device the enumeration runs
/// behind. A visitor invoked *during* the scan would re-enter a non-reentrant
/// lock and hang the boot; handing back the names instead makes the
/// enumerate-then-delete order structural. (The core primitive underneath is
/// callback-based; the collection here is what the sweep needs.)
///
/// WHY the enumeration is read-only: it must not republish the superblock or
/// recover a transaction, the same rule every read path here follows. The
/// deletions the sweep performs afterwards go through `remove_data_file`,
/// whose mount guards writes and recovers interrupted transactions like every
/// other mutation.
///
/// WHY the list is bounded: the core primitive reads the inode table in one
/// device command and visits at most `MAX_INODES` paths. A disk full of
/// orphans costs one table read plus at most one `String` per inode -- boot
/// work is bounded by the format, not by the damage.
///
/// A device failure propagates: a scan that could not read the table has
/// listed nothing, and the caller has to tell that apart from "the table
/// holds no matches".
pub fn list_pkg_backing_files_with_device(device: &mut dyn BlockDevice) -> Result<Vec<String>, FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    let mut names: Vec<String> = Vec::new();
    core_fs::for_each_pkg_backing_file_with_device(&mut adapter, vault_base, &mut |path| {
        names.push(path.to_string());
        true
    })
    .map_err(map_fs_error)?;
    Ok(names)
}

/// Lists every content-addressed package backing file path on the primary
/// data device. The boot orphan sweep's enumeration entry point.
pub fn list_pkg_backing_files() -> Result<Vec<String>, FsBackendError> {
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    list_pkg_backing_files_with_device(device)
}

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
pub fn load_provision_manifest(out: &mut [u8]) -> Result<usize, FsBackendError> {
    let mut guard = ATA_PRIMARY.lock();
    let device = guard.as_mut().ok_or(FsBackendError::NoSpace)?;
    load_provision_manifest_with_device(device, out)
}

/// Reads the head of the provisioning manifest from `device`.
pub fn load_provision_manifest_with_device(
    device: &mut dyn BlockDevice,
    out: &mut [u8],
) -> Result<usize, FsBackendError> {
    ensure_core_boot_source();
    let vault_base = crate::storage::vault::vault_base_lba(device.sector_count());
    let mut adapter = CoreDeviceAdapter::new(device);
    core_fs::load_provision_manifest_with_device(&mut adapter, out, vault_base).map_err(map_fs_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::block::{BlockDeviceError, MAX_MULTI_SECTOR_TRANSFER, SECTOR_SIZE};
    use alloc::vec;
    use alloc::vec::Vec;

    /// Sector count of the packaged reference image: a 4 MiB FAT boot
    /// partition that starts at LBA 962 and runs to the end of the file.
    const PACKAGED_SECTORS: u32 = 9154;

    /// In-memory device that records every write, so a test can prove the disk
    /// was left untouched rather than only that an error came back.
    struct MockDevice {
        sectors: Vec<u8>,
        total: u32,
        writes: usize,
    }

    impl MockDevice {
        fn blank(total: u32) -> Self {
            Self { sectors: vec![0u8; total as usize * SECTOR_SIZE], total, writes: 0 }
        }

        /// A device that presents itself as boot media, with the given
        /// partition table.
        fn boot_media_with(total: u32, parts: &[(u32, u32)]) -> Self {
            let mut dev = Self::blank(total);
            let mut mbr = [0u8; SECTOR_SIZE];
            for (i, (lba, count)) in parts.iter().enumerate() {
                let o = 446 + i * 16;
                mbr[o] = 0x80;
                mbr[o + 4] = 0x0C;
                mbr[o + 8..o + 12].copy_from_slice(&lba.to_le_bytes());
                mbr[o + 12..o + 16].copy_from_slice(&count.to_le_bytes());
            }
            mbr[510] = 0x55;
            mbr[511] = 0xAA;
            dev.sectors[..SECTOR_SIZE].copy_from_slice(&mbr);
            dev
        }

        /// The packaged reference image: a loader partition at LBA 1 and a
        /// 4 MiB FAT partition at LBA 962 running to the end of the file. The
        /// kernel ELF lives inside that FAT partition.
        fn packaged_boot_image() -> Self {
            Self::boot_media_with(PACKAGED_SECTORS, &[(1, 961), (962, 8192)])
        }

        fn sector(&self, lba: u32) -> &[u8] {
            let start = lba as usize * SECTOR_SIZE;
            &self.sectors[start..start + SECTOR_SIZE]
        }
    }

    impl BlockDevice for MockDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total { return Err(BlockDeviceError::LbaOutOfRange); }
            buf.copy_from_slice(self.sector(lba));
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
        fn model(&self) -> &str { "MOCK" }
    }

    /// The defect this pins: on the packaged single-disk image the canonical
    /// InterFS region starts at LBA 4096, which is inside the FAT boot partition
    /// that holds `kernel-x86_64`. Before the guard existed this call formatted
    /// 41 metadata sectors there plus a data extent, replacing 22,437 bytes of
    /// the running image and faulting the *next* boot.
    #[test]
    fn formatting_the_boot_device_is_refused_and_writes_nothing() {
        let mut dev = MockDevice::packaged_boot_image();
        let before = dev.sectors.clone();
        assert_eq!(dev.writes, 0);

        let result = init_block_filesystem_with_device(&mut dev);

        assert_eq!(result, Err(FsBackendError::BootDeviceProtected));
        assert_eq!(dev.writes, 0, "a refused format must not issue a single write");
        assert_eq!(dev.sectors, before, "the device must be byte-identical afterwards");
        // The evidence the refusal is protecting: LBA 0 still holds the boot
        // sector, and the filesystem base still holds whatever it held.
        assert_eq!(dev.sector(0)[510], 0x55);
    }

    #[test]
    fn the_same_layout_is_still_formatted_on_a_device_with_no_boot_sector() {
        // A data disk has no 0x55AA boot sector, so no boot chain can have
        // started from it and it is safe to initialise. Refusing here would have
        // turned a protection into a loss of persistence.
        let mut dev = MockDevice::blank(PACKAGED_SECTORS);
        assert_eq!(init_block_filesystem_with_device(&mut dev), Ok(()));
        assert!(dev.writes > 0);
        assert_eq!(&dev.sector(BLOCK_FS_BASE_LBA)[0..4], b"IOFS");
    }

    /// WHY this is the test that shows the guard is not "never format LBA 4096":
    /// the same device, the same partition table, the same canonical base -- and
    /// a filesystem placed past the advertised boot area formats normally. Only
    /// the overlap decides.
    #[test]
    fn a_layout_past_the_boot_area_formats_even_on_boot_media() {
        // Boot area ends at LBA 9154 per this partition table, so place the
        // filesystem beyond it.
        let mut dev = MockDevice::boot_media_with(65536, &[(1, 961), (962, 8192)]);
        let layout = FilesystemLayout { base_lba: 16384, tail_reserved_sectors: BLOCK_FS_TAIL_RESERVED };
        let before = dev.sectors.clone();
        assert_eq!(init_block_filesystem_with_layout(&mut dev, layout), Ok(()));
        assert!(dev.writes > 0);
        assert_eq!(&dev.sector(16384)[0..4], b"IOFS");
        // ...and nothing below the boot area was touched.
        assert_eq!(&dev.sectors[..16384 * SECTOR_SIZE], &before[..16384 * SECTOR_SIZE]);
    }

    /// The counterpart: move that same layout back inside the advertised boot
    /// area and the identical call is refused.
    #[test]
    fn the_same_layout_inside_the_boot_area_is_refused() {
        let mut dev = MockDevice::boot_media_with(65536, &[(1, 961), (962, 8192)]);
        let layout = FilesystemLayout { base_lba: 8192, tail_reserved_sectors: BLOCK_FS_TAIL_RESERVED };
        let before = dev.sectors.clone();
        assert_eq!(
            init_block_filesystem_with_layout(&mut dev, layout),
            Err(FsBackendError::BootDeviceProtected)
        );
        assert_eq!(dev.writes, 0);
        assert_eq!(dev.sectors, before);
    }

    #[test]
    fn a_write_through_store_is_refused_on_the_boot_device_too() {
        // Formatting is not the only way to destroy the image: every later
        // `store_data_file` writes the same region.
        let mut dev = MockDevice::packaged_boot_image();
        let before = dev.sectors.clone();
        assert_eq!(
            store_data_file_with_device(&mut dev, "/data/test", b"payload"),
            Err(FsBackendError::BootDeviceProtected)
        );
        assert_eq!(dev.writes, 0);
        assert_eq!(dev.sectors, before);
    }

    /// The backstop inside the destructive primitive itself. A caller that skips
    /// the placement layer -- the serial console, a recovery path, a future tool
    /// -- must not be able to format the boot device either.
    #[test]
    fn format_region_itself_refuses_the_boot_device() {
        let mut dev = MockDevice::packaged_boot_image();
        let before = dev.sectors.clone();
        let result = InterFs::format_region(&mut dev, BLOCK_FS_BASE_LBA, 2754);
        assert!(matches!(result, Err(FsBackendError::BootDeviceProtected)), "{:?}", result.err());
        assert_eq!(dev.writes, 0);
        assert_eq!(dev.sectors, before);
    }

    /// ...and it still formats a data device, so the backstop does not simply
    /// disable the operation.
    #[test]
    fn format_region_still_formats_a_data_device() {
        let mut dev = MockDevice::blank(PACKAGED_SECTORS);
        let fs = InterFs::format_region(&mut dev, BLOCK_FS_BASE_LBA, 2754).expect("data device must format");
        // The geometry now follows the region: a superblock, one bitmap
        // sector, the inode table and everything else is data.
        let expected = super::super::interfs::FsLayout::for_region(2754).expect("a usable region");
        assert_eq!(fs.capacity_sectors(), expected.data_sectors);
        assert_eq!(fs.capacity_sectors(), 2754 - 34);
        assert_eq!(&dev.sector(BLOCK_FS_BASE_LBA)[0..4], b"IOFS");
    }

    /// The defect this pins: the region used to be capped at the size the
    /// eight-sector bitmap could address, so a large disk was formatted with
    /// 16.8 MiB of usable data and the rest of it was unreachable.
    #[test]
    fn the_region_follows_the_size_of_the_device() {
        // A 6 GiB device: 12,582,912 sectors.
        //
        // WHY the multiplication is written the way it is: 6 * 1024 * 1024 * 1024
        // overflows a `u32` before the division by the sector size, and an
        // arithmetic overflow in a constant is an error rather than a wrong
        // number.
        let total = 6u32 * 1024 * 1024 * 2;
        let region = region_for_layout(total, FilesystemLayout::canonical())
            .expect("a 6 GiB device must have a filesystem region");
        assert!(
            region > 12_000_000,
            "a 6 GiB device must yield a region of its own size, not a capped one: {region}",
        );
        assert!(region > MIN_INTERFS_REGION_SECTORS);
    }

    /// The streamed path the VFS uses for a payload it must not hold: reserve
    /// once, write a chunk at a time, read a range back, resize in place. None
    /// of these calls ever carries the whole file, and none of them is the
    /// whole-file `store_data_file`, which would need the payload in memory.
    #[test]
    fn a_streamed_payload_round_trips_through_the_range_helpers() {
        let path = "/data/models/streamed.gguf";
        let mut dev = MockDevice::blank(PACKAGED_SECTORS);
        init_block_filesystem_with_device(&mut dev).expect("format a data device");

        reserve_data_file_with_device(&mut dev, path, 512 * 1024).expect("reserve the extent");
        // A reservation is not a payload: the file exists and holds nothing.
        assert_eq!(data_file_len_with_device(&mut dev, path).expect("length"), 0);

        let chunk: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            store_data_file_range_with_device(&mut dev, path, 0, &chunk).expect("first chunk"),
            chunk.len()
        );
        assert_eq!(
            store_data_file_range_with_device(&mut dev, path, 4096, &chunk).expect("second chunk"),
            chunk.len()
        );
        assert_eq!(data_file_len_with_device(&mut dev, path).expect("length"), 8192);

        let mut out = alloc::vec![0u8; 4096];
        assert_eq!(load_data_file_range_with_device(&mut dev, path, 4096, &mut out).expect("read the second chunk"), 4096);
        assert_eq!(out[..], chunk[..], "the chunk reads back byte for byte at its offset");

        // Shrink and grow: the resize is what the next mount sees, and the
        // grown region is zeroes rather than whatever the extent held before.
        truncate_data_file_with_device(&mut dev, path, 2048).expect("shrink");
        assert_eq!(data_file_len_with_device(&mut dev, path).expect("length"), 2048);
        truncate_data_file_with_device(&mut dev, path, 300 * 1024).expect("grow");
        assert_eq!(data_file_len_with_device(&mut dev, path).expect("length"), 300 * 1024);

        let mut head = [0u8; 64];
        load_data_file_range_with_device(&mut dev, path, 0, &mut head).expect("read the head");
        assert_eq!(head[..], chunk[..64], "the bytes before the shrink survived");
        let mut grown = [0u8; 512];
        load_data_file_range_with_device(&mut dev, path, 100 * 1024, &mut grown).expect("read the grown region");
        assert!(grown.iter().all(|b| *b == 0), "the region past the end is zero-filled");

        // A range write to a file the store does not have is refused rather
        // than silently creating one with no extent behind it.
        assert_eq!(
            store_data_file_range_with_device(&mut dev, "/data/models/absent.gguf", 0, &chunk).err(),
            Some(FsBackendError::FileNotFound),
        );
    }

    /// The boot guard is not bypassed by the streaming helpers: a payload can
    /// only be streamed into a region the placement layer already allows.
    #[test]
    fn the_streaming_helpers_refuse_the_boot_device() {
        let mut dev = MockDevice::packaged_boot_image();
        let before = dev.sectors.clone();
        assert_eq!(
            reserve_data_file_with_device(&mut dev, "/data/models/x.gguf", 4096),
            Err(FsBackendError::BootDeviceProtected)
        );
        assert_eq!(dev.writes, 0);
        assert_eq!(dev.sectors, before);
    }

    /// Generic mutation cannot reach the artifact backing namespace, and the
    /// refusal happens before any filesystem or device write.
    #[test]
    fn generic_mutators_refuse_the_reserved_artifact_payload_namespace() {
        let path = "/data/.vfs.a.model.gguf";
        let mut dev = MockDevice::blank(PACKAGED_SECTORS);
        init_block_filesystem_with_device(&mut dev).expect("format a data device");
        let writes = dev.writes;

        assert_eq!(
            store_data_file_with_device(&mut dev, path, b"artifact"),
            Err(FsBackendError::ReadOnly),
        );
        assert_eq!(
            reserve_data_file_with_device(&mut dev, path, 512),
            Err(FsBackendError::ReadOnly),
        );
        assert_eq!(
            reserve_data_file_checked_with_device(&mut dev, path, 512),
            Err(FsBackendError::ReadOnly),
        );
        assert_eq!(
            store_data_file_range_with_device(&mut dev, path, 0, b"artifact"),
            Err(FsBackendError::ReadOnly),
        );
        assert_eq!(
            truncate_data_file_with_device(&mut dev, path, 0),
            Err(FsBackendError::ReadOnly),
        );
        assert_eq!(
            remove_data_file_with_device(&mut dev, path),
            Err(FsBackendError::ReadOnly),
        );

        // The device-free wrappers make the same decision before they look for
        // a disk, so the reserved namespace cannot be reached by changing which
        // entry point a caller chooses.
        assert_eq!(store_data_file(path, b"artifact"), Err(FsBackendError::ReadOnly));
        assert_eq!(reserve_data_file(path, 512), Err(FsBackendError::ReadOnly));
        assert_eq!(reserve_data_file_checked(path, 512), Err(FsBackendError::ReadOnly));
        assert_eq!(store_data_file_range(path, 0, b"artifact"), Err(FsBackendError::ReadOnly));
        assert_eq!(truncate_data_file(path, 0), Err(FsBackendError::ReadOnly));
        assert_eq!(remove_data_file(path), Err(FsBackendError::ReadOnly));

        assert_eq!(dev.writes, writes, "a refused artifact mutation writes nothing");
        assert_eq!(
            data_file_len_with_device(&mut dev, path).err(),
            Some(FsBackendError::FileNotFound),
            "the generic refusals did not create a backing file",
        );
    }

    /// The dedicated artifact APIs are the mutation path into the reserved
    /// namespace, while the ordinary read APIs remain usable there.
    #[test]
    fn dedicated_artifact_mutators_accept_the_reserved_namespace() {
        let mut dev = MockDevice::blank(PACKAGED_SECTORS);
        init_block_filesystem_with_device(&mut dev).expect("format a data device");

        let whole = "/data/.vfs.a.whole";
        assert_eq!(
            store_artifact_file_with_device(&mut dev, whole, b"abc"),
            Ok(()),
        );
        let mut out = [0u8; 3];
        assert_eq!(load_data_file_with_device(&mut dev, whole, &mut out), Ok(3));
        assert_eq!(&out, b"abc", "the generic read API can read an artifact payload");

        let streamed = "/data/.vfs.a.streamed";
        assert_eq!(
            reserve_artifact_file_with_device(&mut dev, streamed, 512),
            Ok(()),
        );
        assert_eq!(
            store_artifact_file_range_with_device(&mut dev, streamed, 0, b"xy"),
            Ok(2),
        );
        assert_eq!(
            truncate_artifact_file_with_device(&mut dev, streamed, 1),
            Ok(()),
        );
        assert_eq!(data_file_len_with_device(&mut dev, streamed), Ok(1));
        assert_eq!(remove_artifact_file_with_device(&mut dev, streamed), Ok(()));
        assert_eq!(
            data_file_len_with_device(&mut dev, streamed).err(),
            Some(FsBackendError::FileNotFound),
        );
    }

    /// The dedicated APIs cannot be used as a second ordinary data-file API:
    /// every one of them requires the reserved prefix.
    #[test]
    fn dedicated_artifact_mutators_refuse_paths_outside_the_reserved_namespace() {
        let path = "/data/models/not-an-artifact.gguf";
        let mut dev = MockDevice::blank(PACKAGED_SECTORS);
        init_block_filesystem_with_device(&mut dev).expect("format a data device");
        let writes = dev.writes;

        assert_eq!(
            store_artifact_file_with_device(&mut dev, path, b"artifact"),
            Err(FsBackendError::InvalidPath),
        );
        assert_eq!(
            reserve_artifact_file_with_device(&mut dev, path, 512),
            Err(FsBackendError::InvalidPath),
        );
        assert_eq!(
            store_artifact_file_range_with_device(&mut dev, path, 0, b"artifact"),
            Err(FsBackendError::InvalidPath),
        );
        assert_eq!(
            truncate_artifact_file_with_device(&mut dev, path, 0),
            Err(FsBackendError::InvalidPath),
        );
        assert_eq!(
            remove_artifact_file_with_device(&mut dev, path),
            Err(FsBackendError::InvalidPath),
        );

        assert_eq!(store_artifact_file(path, b"artifact"), Err(FsBackendError::InvalidPath));
        assert_eq!(reserve_artifact_file(path, 512), Err(FsBackendError::InvalidPath));
        assert_eq!(store_artifact_file_range(path, 0, b"artifact"), Err(FsBackendError::InvalidPath));
        assert_eq!(truncate_artifact_file(path, 0), Err(FsBackendError::InvalidPath));
        assert_eq!(remove_artifact_file(path), Err(FsBackendError::InvalidPath));
        assert_eq!(dev.writes, writes, "an out-of-namespace refusal writes nothing");
    }

    /// A device that stores only the sectors that were written.
    ///
    /// WHY this is not the `MockDevice` above: proving that the published model
    /// file fits one extent means exercising the 6 GiB geometry, and a device
    /// holding every sector of it in memory would need six gigabytes of host
    /// RAM to prove one number. Sparse, the same proof costs the 333 MB actually
    /// written.
    struct SparseDevice {
        total: u32,
        sectors: std::collections::BTreeMap<u32, [u8; SECTOR_SIZE]>,
        writes: u64,
    }

    impl SparseDevice {
        fn new(total: u32) -> Self {
            Self { total, sectors: std::collections::BTreeMap::new(), writes: 0 }
        }
    }

    impl BlockDevice for SparseDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if lba >= self.total { return Err(BlockDeviceError::LbaOutOfRange); }
            match self.sectors.get(&lba) {
                Some(sector) => buf.copy_from_slice(sector),
                None => buf.fill(0),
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

        /// The multi-sector path the ATA transport offers, so a measurement
        /// taken here sees the same command shape the device does.
        fn read_multi_sector(&mut self, lba: u32, buffer: &mut [u8]) -> Result<bool, BlockDeviceError> {
            let count = buffer.len() / SECTOR_SIZE;
            for index in 0..count {
                let sector = lba + index as u32;
                if sector >= self.total { return Err(BlockDeviceError::LbaOutOfRange); }
                let start = index * SECTOR_SIZE;
                match self.sectors.get(&sector) {
                    Some(data) => buffer[start..start + SECTOR_SIZE].copy_from_slice(data),
                    None => buffer[start..start + SECTOR_SIZE].fill(0),
                }
            }
            Ok(true)
        }
    }

    /// 6 GiB in sectors, as the emulator builds the data disk.
    const SIX_GB_SECTORS: u32 = 6 * 1024 * 1024 * 2;

    /// The InterFS, vault and journal regions must be disjoint on any disk large
    /// enough to hold all three: `[base, vault_base)` is the filesystem,
    /// `[vault_base, vault_base+vault)` the vault, and the journal the tail.
    #[test]
    fn filesystem_vault_and_journal_regions_never_overlap() {
        let total = SIX_GB_SECTORS;
        let vault_base = crate::storage::vault::vault_base_lba(total).expect("6 GiB holds a vault");
        let journal = crate::storage::persistent::SLOT_SECTORS * crate::storage::persistent::TOTAL_SLOT_COUNT;
        // Filesystem ends where the vault begins.
        let region = filesystem_region_sectors(total).expect("region");
        assert_eq!(BLOCK_FS_BASE_LBA + region, vault_base);
        // Vault ends where the journal begins.
        assert_eq!(vault_base + crate::storage::vault::VAULT_TOTAL_SECTORS + journal, total);
        // Vault does not overlap the filesystem.
        assert!(vault_base >= BLOCK_FS_BASE_LBA + region);
        // Minimum vault disk: region is exactly MIN_INTERFS_REGION_SECTORS.
        //
        // WHY the minimum grew twice by 256 sectors: the journal tail grew from
        // 24 to 26 slots, and then kind 14 (the TLS trust-anchor store) grew it
        // to 28, and the vault and the filesystem have to fit in front of it.
        let min_total = 15_907;
        assert_eq!(crate::storage::vault::vault_base_lba(min_total), Some(4_131));
        assert_eq!(filesystem_region_sectors(min_total), Ok(MIN_INTERFS_REGION_SECTORS));
        // No-vault small disk: the filesystem uses the full tail.
        let small = 8_192;
        assert!(crate::storage::vault::vault_base_lba(small).is_none());
        assert_eq!(filesystem_region_sectors(small), Ok(small - BLOCK_FS_TAIL_RESERVED - BLOCK_FS_BASE_LBA));
    }

    /// The published model: `target/verify/models/embeddinggemma-300M-Q8_0.gguf`,
    /// measured from the file on this host rather than quoted from a ticket.
    const MODEL_BYTES: u64 = 333_590_944;

    /// The byte at an offset of the streamed payload.
    ///
    /// WHY a function of position and not a table: the payload must never be
    /// resident. A 333 MB `Vec` would make the test prove the filesystem holds
    /// the file by spending the same memory the test is meant to fit in, which
    /// is the property the kernel cannot have either.
    fn payload_byte(offset: u64) -> u8 {
        let x = offset.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 29;
        (x as u8) ^ ((offset >> 7) as u8) ^ ((offset >> 13) as u8)
    }

    /// The defect this pins: the claim that a 333 MB model cannot be created
    /// because InterFS allocates contiguous extents only.
    ///
    /// WHAT THE CODE ACTUALLY DOES: `DiskInode::sector_count` is a `u32` of
    /// sectors, so the field reaches 2 TiB, and the only bound `create_stream`
    /// applies is `sectors > data_sectors`. On the 6 GiB demo disk that region is
    /// 12,563,938 sectors, and `format_region` zeroes the bitmap, so the whole
    /// region is one free run and the model needs 651,545 of it -- 5.19%.
    ///
    /// So multi-extent allocation is not what this file needs, and adding it would
    /// have moved a persisted on-disk format for no reason. The bound is the disk.
    ///
    /// WHY a whole round trip and not a reservation: a reservation only proves the
    /// bitmap was marked. This writes every one of the 333,590,944 bytes, in
    /// 2,545 chunks that never hold more than 128 KiB at once, then reads all of
    /// them back and compares byte for byte. The assertion names the counts so a
    /// regression that silently truncates cannot pass by accident.
    #[test]
    fn a_333_megabyte_model_round_trips_through_one_extent() {
        let mut dev = SparseDevice::new(SIX_GB_SECTORS);
        init_block_filesystem_with_device(&mut dev).expect("format the demo data disk");

        // The bound the design rests on, measured off the disk that was just
        // formatted -- not recited from a constant.
        let max = max_data_file_bytes_with_device(&mut dev);
        assert_eq!(
            max, 6_432_736_256,
            "the 6 GiB demo disk's one-extent ceiling is the data region, in bytes"
        );
        assert!(
            MODEL_BYTES < max,
            "a {MODEL_BYTES} byte model needs {MODEL_BYTES} bytes of run and the region holds {max}"
        );

        // WHY this exact path, and why no parallel case may share it on a
        // six-gigabyte device: the core placement cache keys an entry by path
        // and sector count, not by device, so a case holding the same path on
        // another device of the same size has its extent served for this
        // file's. This path is reserved for this case; see `measure_window`.
        let path = "/data/models/embeddinggemma-300M-Q8_0.gguf";
        assert!(
            path.len() <= super::super::interfs::MAX_PATH,
            "the real model name has to fit one inode record, or it is unaskable: {} vs {}",
            path.len(), super::super::interfs::MAX_PATH,
        );

        let report = reserve_data_file_checked_with_device(&mut dev, path, MODEL_BYTES)
            .expect("the published model must be reservable in the extent the format gives");
        assert_eq!(report.asked_bytes, MODEL_BYTES);
        assert_eq!(
            report.largest_free_run_bytes, 12_563_938 * 512,
            "a fresh region is one free run, so the largest extent available is all of it"
        );
        assert!(report.fits());

        // Stream the payload in. 128 KiB is the most this holds at one time.
        const CHUNK: usize = 128 * 1024;
        let mut chunk = vec![0u8; CHUNK];
        let mut written: u64 = 0;
        let mut chunks = 0u64;
        while written < MODEL_BYTES {
            let want = core::cmp::min(CHUNK as u64, MODEL_BYTES - written) as usize;
            for i in 0..want {
                chunk[i] = payload_byte(written + i as u64);
            }
            let n = store_data_file_range_with_device(&mut dev, path, written, &chunk[..want])
                .unwrap_or_else(|e| panic!("chunk at {written} landed: {e:?}"));
            assert_eq!(n, want, "the store takes every byte it was handed");
            written += want as u64;
            chunks += 1;
        }
        assert_eq!(written, MODEL_BYTES, "every byte of the model was handed to the store");
        assert_eq!(
            data_file_len_with_device(&mut dev, path).expect("the published length"),
            MODEL_BYTES,
            "the file publishes its full {} bytes", MODEL_BYTES,
        );

        // Read all of it back and compare, without ever holding the file.
        let mut read: u64 = 0;
        let mut reads = 0u64;
        while read < MODEL_BYTES {
            let want = core::cmp::min(CHUNK as u64, MODEL_BYTES - read) as usize;
            let n = load_data_file_range_with_device(&mut dev, path, read, &mut chunk[..want])
                .expect("the range reads back");
            assert_eq!(n, want, "the read returns the bytes it asked for at {read}");
            for i in 0..want {
                let at = read + i as u64;
                assert_eq!(chunk[i], payload_byte(at), "byte {} of the model differs", at);
            }
            read += want as u64;
            reads += 1;
        }
        assert_eq!(
            read, MODEL_BYTES,
            "{} bytes streamed in {} chunks of at most {} bytes, and all {} bytes read back byte for byte over {} reads",
            MODEL_BYTES, chunks, CHUNK, read, reads,
        );

        // The extent the model holds is the whole ask in one run, and nothing
        // else on the disk moved.
        let after = reserve_data_file_checked_with_device(&mut dev, path, 512)
            .expect("an existing file keeps its extent");
        assert!(
            after.largest_free_run_bytes < report.largest_free_run_bytes,
            "the model's extent came out of the free run: {} -> {}",
            report.largest_free_run_bytes, after.largest_free_run_bytes,
        );
    }

    /// A device that counts what the read path asks of it.
    ///
    /// WHY this exists: the read path's cost on real silicon is not the bytes
    /// it moves but the commands it issues, and the two are not the same
    /// number. A wrapper that counts sectors and commands is the only way to
    /// tell a path that reads what it needs from one that re-reads the same
    /// metadata for every window.
    struct CountingDevice<D> {
        inner: D,
        single_sectors: u64,
        multi_commands: u64,
        multi_sectors: u64,
    }

    impl<D> CountingDevice<D> {
        fn new(inner: D) -> Self {
            Self { inner, single_sectors: 0, multi_commands: 0, multi_sectors: 0 }
        }

        /// The sectors the path moved, counted however it moved them.
        fn sectors_moved(&self) -> u64 { self.single_sectors + self.multi_sectors }

        /// The device commands the path issued.
        fn commands(&self) -> u64 { self.single_sectors + self.multi_commands }

        fn reset(&mut self) {
            self.single_sectors = 0;
            self.multi_commands = 0;
            self.multi_sectors = 0;
        }
    }

    impl<D: BlockDevice> BlockDevice for CountingDevice<D> {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            self.single_sectors += 1;
            self.inner.read_sector(lba, buf)
        }
        fn write_sector(&mut self, lba: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            self.inner.write_sector(lba, buf)
        }
        fn sector_count(&self) -> u32 { self.inner.sector_count() }
        fn model(&self) -> &str { self.inner.model() }
        fn preferred_read_sectors(&self) -> usize { self.inner.preferred_read_sectors() }
        fn read_multi_sector(&mut self, lba: u32, buffer: &mut [u8]) -> Result<bool, BlockDeviceError> {
            let sectors = (buffer.len() / SECTOR_SIZE) as u64;
            match self.inner.read_multi_sector(lba, buffer)? {
                true => {
                    self.multi_commands += 1;
                    self.multi_sectors += sectors;
                    Ok(true)
                }
                false => Ok(false),
            }
        }
        fn write_multi_sector(&mut self, lba: u32, buffer: &[u8]) -> Result<bool, BlockDeviceError> {
            self.inner.write_multi_sector(lba, buffer)
        }
    }

    /// Reads one 64 KiB window of the model on a device that already holds
    /// `filler_files` other files, and reports what the device was asked for.
    ///
    /// WHY the filler files are a parameter: the bookkeeping a window pays is
    /// the inode sectors the scan walks before it finds the file, so the cost
    /// depends on where the file sits in the inode table. A provisioned device
    /// puts the model first, because provisioning writes the payload before
    /// anything else; a device that has run for a while has other files in
    /// front of it. Both are real layouts, so both are measured.
    ///
    /// WHY the path is a parameter and not the published model's: the core
    /// placement cache -- the one `load_data_file_range_with_device` resolves
    /// through -- keys an entry by the file path and the device's sector count,
    /// and the sector count is not a device identity. Two cases that share a
    /// path and a device size run on parallel threads serve each other's
    /// extents: measured, the round trip over the same path and size died on a
    /// chunk write whose cached placement named the window case's extent on
    /// another device (`IntegrityViolation` at the publish), and a single
    /// threaded two-device probe reads one device's file entirely from the
    /// other's extent. Every case in this module that touches the placement
    /// cache through a six-gigabyte device therefore names its own path; the
    /// published model's path is reserved for the one case that pins it.
    fn measure_window(filler_files: u32, path: &str) -> (u64, u64, u64) {
        let mut dev = CountingDevice::new(SparseDevice::new(SIX_GB_SECTORS));
        init_block_filesystem_with_device(&mut dev).expect("format the demo data disk");

        for index in 0..filler_files {
            let other = alloc::format!("/data/other/{index}.bin");
            reserve_data_file_checked_with_device(&mut dev, &other, 4096).expect("reserve");
        }
        reserve_data_file_checked_with_device(&mut dev, path, 4 * 1024 * 1024).expect("reserve");
        let chunk: Vec<u8> = (0..1024 * 1024usize).map(|i| payload_byte(i as u64)).collect();
        store_data_file_range_with_device(&mut dev, path, 0, &chunk).expect("write");

        // One window, exactly the size the service asks the kernel for.
        let mut out = vec![0u8; 64 * 1024];
        dev.reset();
        let n = load_data_file_range_with_device(&mut dev, path, 0, &mut out).expect("read a window");
        assert_eq!(n, out.len(), "the window read in full");
        (dev.single_sectors, dev.multi_commands, dev.multi_sectors)
    }

    /// The read amplification of the streaming path, measured.
    ///
    /// WHY the numbers matter: the device reads a model through this path one
    /// 64 KiB window at a time, and every window re-opens the filesystem and
    /// re-scans the inode table before it moves a single byte of the payload.
    /// The payload itself is read in large aligned runs, so the question this
    /// answers is how much of the device's work is the payload and how much is
    /// the bookkeeping around it.
    ///
    /// WHY the model is put at the end of the inode table: a file at index
    /// zero is found in the first inode sector, and a file at the end costs the
    /// whole table. A device holding a provisioned model holds other files too,
    /// so the model is not at index zero and the measurement has to say so.
    #[test]
    fn a_window_read_moves_the_payload_and_costs_what_the_inode_table_costs() {
        let (single_commands, multi_commands, multi_sectors) =
            measure_window(200, "/data/models/window-200.gguf");
        let payload_sectors = (64 * 1024 / SECTOR_SIZE) as u64;
        let table_sectors = super::super::interfs::INODE_SECTORS as u64;

        assert_eq!(
            multi_sectors,
            payload_sectors + table_sectors,
            "the window moved the payload, then the inode table it walked to find it"
        );
        // The bookkeeping is the same whatever the model's position in the
        // table: the superblock, then the whole inode table in one command.
        assert_eq!(
            single_commands, 1,
            "a window reads the superblock in one command, whatever the model's position"
        );
        assert_eq!(
            multi_commands,
            payload_sectors.div_ceil(MAX_MULTI_SECTOR_TRANSFER as u64)
                + table_sectors.div_ceil(MAX_MULTI_SECTOR_TRANSFER as u64),
            "the payload and the table each moved in as few commands as the transport allows"
        );
    }

    /// The provisioned layout is the cheap one, and it is the layout a model
    /// file actually arrives in.
    ///
    /// WHY this is pinned: provisioning writes the model payload before
    /// anything else, so the model holds inode zero and the scan finds it in
    /// the first inode sector. A window then pays one superblock read and one
    /// inode read against 128 payload sectors, which is 1.5 per cent overhead.
    /// Any change that makes the scan walk further for a file at inode zero is
    /// a regression on the path every device read takes.
    #[test]
    fn a_provisioned_model_window_costs_one_bookkeeping_read() {
        // WHY the counts are what they are: the walk reads the superblock,
        // then the inode table, and the inode table is a contiguous run of
        // sectors the device is asked for in one command. So the bookkeeping
        // is one command that carries the whole table, not one command per
        // inode sector as the walk used to do, and it is the same cost
        // whatever position the file holds in the table.
        let (single_commands, multi_commands, multi_sectors) =
            measure_window(0, "/data/models/window-0.gguf");
        assert_eq!(
            single_commands, 1,
            "a window on a provisioned device read the superblock in one command"
        );
        assert_eq!(
            multi_sectors,
            128 + super::super::interfs::INODE_SECTORS as u64,
            "the window moved the payload, then the inode table it walked to find it"
        );
        assert_eq!(multi_commands, 10, "the payload and the table each moved in as few commands as the transport allows");
    }

    /// The bound is the largest contiguous run, not the free total -- and the
    /// refusal says so in bytes.
    ///
    /// WHY this test exists beside the round trip: the round trip proves a fresh
    /// disk takes the model. It does not prove the enforcement is real. A device
    /// that has written and deleted files holds the same total free space in more
    /// than one piece, and a file needing more than any single piece must be
    /// refused, because InterFS gives a file one extent and this build has no
    /// multi-extent allocation to promise. Reporting the free total as if it were
    /// available would be exactly the capacity claim the platform truth rule
    /// forbids.
    #[test]
    fn a_reservation_is_refused_by_the_largest_run_not_the_free_total() {
        // 32 MiB: region 49,664 sectors, bitmap 13, data start 46, data 49,618.
        let mut dev = SparseDevice::new(65_536);
        init_block_filesystem_with_device(&mut dev).expect("format");

        let kept = 10_000 * 512;
        reserve_data_file_checked_with_device(&mut dev, "/data/models/a.gguf", kept).expect("first");
        reserve_data_file_checked_with_device(&mut dev, "/data/models/b.gguf", kept).expect("second");
        // Removing the first leaves a 10,000-sector hole before a 29,618-sector
        // tail: two runs, one free total.
        remove_data_file_with_device(&mut dev, "/data/models/a.gguf").expect("remove the first");

        // 35,000 sectors: more than either run, less than the free total, and
        // less than the data region, so this is a fragmentation refusal and not
        // a "too large for the format" one.
        let asked = 35_000u64 * 512;
        let err = reserve_data_file_checked_with_device(&mut dev, "/data/models/big.gguf", asked)
            .expect_err("no single run is this wide, so the ask is refused");
        assert_eq!(err, FsBackendError::NoSpace, "the disk has the bytes, just not in one extent");

        // The numbers a caller is refused with are measured, not asserted.
        let mounted = {
            let region = filesystem_region_sectors(dev.sector_count()).expect("region");
            InterFs::mount_region(&mut dev, BLOCK_FS_BASE_LBA, region).expect("mount")
        };
        let mut mounted = mounted;
        let report = mounted.space_report(asked).expect("measure the ask");
        assert_eq!(report.asked_bytes, asked, "35,000 sectors asked");
        assert_eq!(report.largest_free_run_bytes, 29_618 * 512, "the tail run is the widest");
        assert_eq!(report.free_bytes, 39_618 * 512, "both runs together");
        assert_eq!(report.data_region_bytes, 49_618 * 512, "the region the format reaches");
        assert!(!report.fits(), "the widest run is {} bytes and the ask is {}",
            report.largest_free_run_bytes, asked);
        assert!(report.free_bytes > asked, "the refusal is about contiguity, not volume");
        assert!(asked <= report.data_region_bytes, "and the format could describe it, so this is not FileTooLarge");

        // Nothing was written by the refusal: the file does not exist.
        assert_eq!(
            data_file_len_with_device(&mut dev, "/data/models/big.gguf")
                .err(),
            Some(FsBackendError::FileNotFound),
            "a refused reservation leaves no half-file behind"
        );
    }

    /// An ask the format itself cannot describe is refused as too large, and the
    /// refusal says which bound it hit.
    #[test]
    fn an_extent_larger_than_the_data_region_is_refused_as_too_large() {
        let mut dev = SparseDevice::new(65_536);
        init_block_filesystem_with_device(&mut dev).expect("format");
        let region_bytes = max_data_file_bytes_with_device(&mut dev);
        assert_eq!(region_bytes, 49_618 * 512, "the 32 MiB device's data region");
        let asked = region_bytes + 512;
        assert_eq!(
            reserve_data_file_checked_with_device(&mut dev, "/data/models/too.gguf", asked).err(),
            Some(FsBackendError::FileTooLarge),
            "{asked} bytes past a {region_bytes} byte region is beyond one extent, not beyond free space",
        );
    }

    /// The documented bound, stated as the number it is.
    ///
    /// WHY the exact figure and not just "large enough": the question this
    /// answers is "can the device hold the published model", and an answer that
    /// cannot be checked against a byte count is not an answer. 6,432,736,256 is
    /// 12,563,938 sectors, which is the 6 GiB disk less the 4,096-sector boot area,
    /// the 8,192-sector vault, the 3,584-sector journal tail (28 slots: kind 14,
    /// the TLS trust-anchor store, grew it by two), the superblock, the
    /// 3,069-sector bitmap and the 32-sector inode table.
    #[test]
    fn the_demo_disk_extent_bound_is_the_number_the_geometry_gives() {
        assert_eq!(
            max_data_file_bytes(SIX_GB_SECTORS),
            Some(6_432_736_256),
            "a 6 GiB data disk bounds one file at the data region, in bytes",
        );
        assert!(
            MODEL_BYTES <= 6_432_736_256,
            "the {} byte model is inside the {} byte bound; {} sectors of {}",
            MODEL_BYTES, 6_432_736_256u64,
            (MODEL_BYTES + 511) / 512, 12_563_938,
        );
        // A disk with no room for a region has no bound to claim, and says so
        // rather than reporting a capacity it does not have.
        assert_eq!(max_data_file_bytes(1024), None, "a 1024 sector device holds no region");
    }

    /// The on-disk format did not move for this, and an existing disk still
    /// mounts.
    ///
    /// WHY this is asserted rather than assumed: Option A was chosen because the
    /// measured geometry already reaches the model, so no inode field changed and
    /// `FS_VERSION` stayed at 2. A disk the device already booted from therefore
    /// reads back unchanged. If a later change does move the record, the version
    /// has to move with it and the test has to say so out loud.
    #[test]
    fn the_inode_record_is_unchanged_so_existing_disks_still_mount() {
        assert_eq!(super::super::interfs::FS_VERSION, 2, "the version this build writes");
        assert_eq!(super::super::interfs::MAX_PATH, 46, "the path field of the v2 record");
        assert_eq!(super::super::interfs::INODE_SECTORS, 32, "the v2 inode table");
        // Every byte of the model's own size, written and read on a fresh disk,
        // then re-read by a second mount of the same disk.
        let mut dev = SparseDevice::new(2_097_152); // 1 GiB
        init_block_filesystem_with_device(&mut dev).expect("format");
        let path = "/data/models/remount.gguf";
        reserve_data_file_checked_with_device(&mut dev, path, 1024 * 1024).expect("reserve 1 MiB");
        let chunk: Vec<u8> = (0..1024 * 1024u64).map(payload_byte).collect();
        store_data_file_range_with_device(&mut dev, path, 0, &chunk).expect("write 1 MiB");
        // A second mount of the same disk -- what the next boot does.
        let region = filesystem_region_sectors(dev.sector_count()).expect("region");
        let mut fs = InterFs::mount_region(&mut dev, BLOCK_FS_BASE_LBA, region)
            .expect("a disk written by this build remounts");
        assert_eq!(fs.file_len(path).expect("the file is there"), 1024 * 1024);
        let mut head = [0u8; 512];
        fs.read_at(path, 0, &mut head).expect("the head reads");
        for (i, b) in head.iter().enumerate() {
            assert_eq!(*b, payload_byte(i as u64), "byte {} survived the remount", i);
        }
    }

    /// The publication copy the VFS performs before a payload is named immutable:
    /// read a block-backed source in chunks, write each chunk to a fresh
    /// content-addressed artifact, then publish the reached length.
    ///
    /// WHY this test exists: the guest logged
    /// "could not be copied to an immutable backing name; it is not published"
    /// while the same shape of copy passes when it is written through one
    /// namespace. The copy spans two namespaces -- the source is the block
    /// spill (`/data/.vfs.s.`) and the destination is the content-addressed
    /// artifact (`/data/.vfs.a.`) -- and a failure that only shows when both
    /// are involved has to be pinned rather than left to a boot log.
    ///
    /// WHY the placements are primed and not left to the callers: the copy in
    /// the guest resolves both names once and then writes every chunk straight
    /// into the cached extent. A test that let each chunk resolve its own
    /// placement would take the slow path, and the slow path reads the
    /// published length from the medium every time -- so the defect this pins,
    /// a cached length that stops naming what the medium published, would
    /// never appear.
    #[test]
    fn the_publication_copy_from_spill_to_artifact_stays_whole() {
        let source = "/data/.vfs.s.0123456789abcdef0123456789abcdef";
        let target = "/data/.vfs.a.0123456789abcdef0123456789abcdef";
        // WHY a sparse device: the copy holds a source and a destination of the
        // same size at once, and the packaged reference device (4 MiB) cannot
        // hold two 512 KiB payloads plus their extents. The guest provisions
        // onto its 6 GiB data disk, so the test uses a device that can -- and
        // a sparse one, because a dense device of that size would cost a
        // gigabyte of host memory to prove a defect that is about metadata.
        //
        // WHY the size is one no other test uses: the placement cache is a
        // fact about one device, and a test that ran against a device another
        // test was using would be reading the other's filesystem.
        let mut dev = SparseDevice::new(2_097_153);
        init_block_filesystem_with_device(&mut dev).expect("format a data device");

        const SIZE: usize = 521_536;
        const CHUNK: usize = 64 * 1024;

        // The source: a reserved block-spill file, written chunk by chunk.
        reserve_data_file_with_device(&mut dev, source, SIZE as u64).expect("reserve the source");
        // WHY the placement is primed here: this is what the guest's copy does
        // before it writes a chunk, and it is what puts the write on the
        // cached extent.
        prime_placement_with_device(&mut dev, source).expect("prime the source");
        let payload: Vec<u8> = (0..SIZE as u64).map(payload_byte).collect();
        let mut offset = 0usize;
        while offset < SIZE {
            let end = core::cmp::min(offset + CHUNK, SIZE);
            store_data_file_range_with_device(&mut dev, source, offset as u64, &payload[offset..end])
                .expect("write a source chunk");
            offset = end;
        }
        truncate_data_file_with_device(&mut dev, source, SIZE as u64).expect("publish the source length");
        assert_eq!(data_file_len_with_device(&mut dev, source), Ok(SIZE as u64));

        // The destination: a fresh artifact name, written chunk by chunk and
        // then length-published, exactly as the publication copy does.
        reserve_artifact_file_with_device(&mut dev, target, SIZE as u64).expect("reserve the artifact");
        prime_placement_with_device(&mut dev, target).expect("prime the artifact");
        offset = 0;
        while offset < SIZE {
            let end = core::cmp::min(offset + CHUNK, SIZE);
            let mut buf = alloc::vec![0u8; end - offset];
            let got = load_data_file_range_with_device(&mut dev, source, offset as u64, &mut buf)
                .expect("read a source chunk");
            assert_eq!(got, end - offset);
            store_artifact_file_range_with_device(&mut dev, target, offset as u64, &buf)
                .expect("write an artifact chunk");
            offset = end;
        }
        truncate_artifact_file_with_device(&mut dev, target, SIZE as u64).expect("publish the artifact length");
        assert_eq!(data_file_len_with_device(&mut dev, target), Ok(SIZE as u64));

        // Every byte of the destination equals the source.
        offset = 0;
        while offset < SIZE {
            let end = core::cmp::min(offset + CHUNK, SIZE);
            let mut buf = alloc::vec![0u8; end - offset];
            let got = load_data_file_range_with_device(&mut dev, target, offset as u64, &mut buf)
                .expect("read an artifact chunk back");
            assert_eq!(got, end - offset);
            assert_eq!(&buf[..], &payload[offset..end], "artifact chunk at {} differs", offset);
            offset = end;
        }
    }

    /// The defect behind the guest's "could not be copied to an immutable
    /// backing name": a chunked write that goes straight into the cached
    /// extent commits each chunk's length, and the cache has to name the
    /// length the medium published before the next chunk's commit compares
    /// against it.
    ///
    /// WHY the commit is the thing that refuses: the commit checks that the
    /// file still publishes the length the writer believes it does. A cache
    /// that stopped at the pre-copy length would make the medium say 64 KiB
    /// and the cache say zero, and the second chunk of every copy would be
    /// refused -- which is exactly what the guest reported.
    #[test]
    fn a_chunked_write_onto_the_cached_extent_publishes_every_chunk() {
        // WHY a size no other test uses: the placement cache is a fact about
        // one device, and a test that ran against a device another test was
        // using would be reading the other's filesystem.
        let mut dev = SparseDevice::new(2_097_155);
        init_block_filesystem_with_device(&mut dev).expect("format a data device");
        let path = "/data/.vfs.a.chunked-publication.gguf";

        const SIZE: usize = 3 * 64 * 1024;
        reserve_artifact_file_with_device(&mut dev, path, SIZE as u64).expect("reserve the extent");
        prime_placement_with_device(&mut dev, path).expect("prime the placement");

        let payload: Vec<u8> = (0..SIZE as u64).map(payload_byte).collect();
        let mut offset = 0usize;
        while offset < SIZE {
            let end = core::cmp::min(offset + 64 * 1024, SIZE);
            store_artifact_file_range_with_device(&mut dev, path, offset as u64, &payload[offset..end])
                .unwrap_or_else(|e| panic!("the chunk at {offset} was refused: {e:?}"));
            // WHY the length is checked per chunk: a copy that stops at its
            // first chunk publishes a truncated payload, and the length is
            // the only thing that says how much of the payload the medium
            // holds.
            assert_eq!(
                data_file_len_with_device(&mut dev, path),
                Ok(end as u64),
                "the chunk at {offset} did not publish its length"
            );
            offset = end;
        }
    }

    /// WHY the two prefix copies are pinned against each other: the blob
    /// store's boot orphan sweep enumerates "/data/.pkg." names through the
    /// core scan and gates every delete on the x86 half's copy of the prefix.
    /// A drift between the two declarations would make the sweep enumerate
    /// one namespace and classify under another -- silent, and exactly the
    /// kind of bug the format pins at the top of this file exist to prevent.
    #[test]
    fn the_reserved_pkg_backing_prefix_is_identical_in_both_layers() {
        assert_eq!(
            interos_kernel_core::storage::filesystem::PKG_BACKING_FILE_PREFIX,
            PKG_BACKING_FILE_PREFIX
        );
    }

    /// The enumeration the blob store's boot orphan sweep rides on, proven at
    /// the facade layer: the scan must show the sweep *only* the reserved
    /// namespace, because the sweep's reference gate acts on what it lists.
    /// Foreign names, the artifact namespace and a near-miss one byte short
    /// of the prefix must all stay invisible.
    #[test]
    fn the_pkg_backing_scan_facade_lists_only_the_reserved_namespace() {
        let mut dev = MockDevice::blank(65_536);
        init_block_filesystem_with_device(&mut dev).expect("format a data device");
        store_data_file_with_device(&mut dev, "/data/.pkg.0000000000000001", b"a").expect("create backing 1");
        store_data_file_with_device(&mut dev, "/data/.pkg.0000000000000002", b"b").expect("create backing 2");
        // Near miss: one byte short of the prefix (no trailing dot).
        store_data_file_with_device(&mut dev, "/data/.pkg", b"near-miss").expect("create near-miss");
        // Foreign namespaces the sweep must never be shown.
        store_artifact_file_with_device(&mut dev, "/data/.vfs.a.snapshot", b"artifact").expect("create artifact");
        store_data_file_with_device(&mut dev, "/data/notes.txt", b"other").expect("create other");

        let mut seen = list_pkg_backing_files_with_device(&mut dev).expect("scan");
        seen.sort();
        assert_eq!(
            seen,
            vec![
                "/data/.pkg.0000000000000001".to_string(),
                "/data/.pkg.0000000000000002".to_string(),
            ],
            "the facade must list exactly the reserved namespace"
        );
    }

    /// Enumeration is a read: the facade must not write a single sector.
    /// The sweep's deletions go through the mutating remove path, not this one.
    #[test]
    fn the_pkg_backing_scan_facade_writes_nothing() {
        let mut dev = MockDevice::blank(65_536);
        init_block_filesystem_with_device(&mut dev).expect("format a data device");
        store_data_file_with_device(&mut dev, "/data/.pkg.0000000000000003", b"c").expect("create");
        let writes_before = dev.writes;
        let seen = list_pkg_backing_files_with_device(&mut dev).expect("scan");
        assert_eq!(seen, vec!["/data/.pkg.0000000000000003".to_string()]);
        assert_eq!(dev.writes, writes_before, "a scan must not write a single sector");
    }
}
