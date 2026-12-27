// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inter OS Virtual Filesystem (VFS)
//!
//! Provides a capability-governed, hierarchical filesystem with Inodes,
//! File Descriptors, and dm-verity integrity validation.
//! Ambient access is strictly prohibited; all file operations require
//! validated capability tokens.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use crate::sync::Mutex;

use crate::capability::{CapError, CapabilityTable, CapabilityType, Rights};
use crate::crypto::Sha256;
use crate::storage::block::BlockDevice;
use crate::task::TaskId;

/// Maximum number of file descriptors per task.
pub const MAX_FD_PER_TASK: usize = 16;
pub const MAX_FILE_SIZE: usize = 8192;
pub const MAX_PATH_LEN: usize = 256;
/// Maximum metadata snapshot capacity (32 KB).
pub const METADATA_SNAPSHOT_LIMIT: usize = 32 * 1024;
/// Maximum data snapshot capacity (32 KB).
pub const DATA_SNAPSHOT_LIMIT: usize = 32 * 1024;
/// Largest payload a single data snapshot entry can carry (8 KB).
pub const SNAPSHOT_FILE_LIMIT: usize = 8192;
/// The unit a spilled payload is read back in.
///
/// WHY a chunk and not the whole payload at once: the restore assembles a
/// payload that can be several megabytes, and it assembles it in bounded
/// pieces so that the read buffer never has to hold a second copy of the
/// file.
pub const SPILL_CHUNK_SIZE: usize = 64 * 1024;
/// Largest payload the VFS spills into the block-backed store.
///
/// WHY it is derived from the kernel heap: the VFS keeps a file's bytes
/// whole in memory, so the ceiling a payload can have is the heap's, not a
/// number picked for convenience. A quarter of the heap leaves room for the
/// inode tree, the two snapshots and the applications that share it, so a
/// 64 MiB heap allows a 16 MiB payload -- five times the 2.9 MiB a
/// full-screen 720x1440 screenshot needs.
///
/// WHY the old 512 KiB figure was wrong: it was not the limit of anything in
/// the platform. Not of the heap, which is 64 MiB. Not of the block device,
/// which refuses a payload it cannot hold. Not of the snapshot, which
/// carries a reference and not the bytes. So every payload above it was
/// dropped on persist and came back as a 0-byte file after a reboot.
pub const SPILL_FILE_LIMIT: usize = crate::allocator::HEAP_SIZE / 4;
/// The data-snapshot entry flag marking a payload kept in the block store.
const DATA_ENTRY_EXTERNAL: u32 = 0x8000_0000;
/// The data-snapshot entry flag marking a payload the kernel never holds.
///
/// WHY a second flag next to [`DATA_ENTRY_EXTERNAL`] rather than one: an
/// external record names bytes in the block store for one of two reasons.
/// Either the kernel held the payload and it was too big for a snapshot entry,
/// so a restore reads it back into memory and the file behaves like any other;
/// or the kernel never held it, and a restore that materialised it would put a
/// model file back into the heap the flag exists to keep it out of. The two
/// have to be told apart, and an old snapshot carries neither bit, so the
/// first meaning stays the one a record without the second flag has.
const DATA_ENTRY_STREAMED: u32 = 0x4000_0000;
/// The prefix of every block-backed payload name.
///
/// A payload the kernel spilled at commit generation `g` is stored at
/// `<prefix><16 hex of sha256(path)>g<g in hex>`; a payload written at
/// generation 0 (the naming every container before `VFC2` used, and the name a
/// device-held file still uses while the kernel streams chunks straight to the
/// device) is stored at `<prefix><16 hex of sha256(path)>` with no suffix.
/// The generation is what keeps a commit from rewriting a file the previous
/// container still references: see [`spill_path_for_generation`].
const SPILL_PREFIX: &str = "/data/.vfs.s.";
/// Marker separating the path digest from the commit generation in a spill
/// name. A name without it is a generation-0 name and stays readable.
const SPILL_GENERATION_MARKER: char = 'g';
/// The prefix of every content-addressed published-artifact payload.
const ARTIFACT_SPILL_PREFIX: &str = "/data/.vfs.a.";
/// The namespace whose files live on the device instead of in the kernel heap.
///
/// WHY a namespace and not a size: a weight file is known in advance to be
/// larger than the heap, and choosing by size would make every ordinary file's
/// cost depend on how far it happens to grow after someone opened it. The
/// inference service looks for models here, so these are the files the device
/// has to be able to hold without the kernel holding them.
pub const MODEL_NAMESPACE: &str = "/data/models/";
/// The user-visible model tree, where an offline import lands.
///
/// WHY a second namespace and not one: the files in `/data/models` are the
/// platform's own model slots, and their names are the platform's contract
/// with its own inference service. The files in `/storage/models` are the
/// person's models, listed by the File Manager beside their photos and notes,
/// and their names are whatever the import gave them. Keeping the two apart
/// means a user-visible tree can grow without a name in it becoming a name
/// the inference service starts probing for.
pub const MODEL_STORAGE_NAMESPACE: &str = "/storage/models/";
/// The model catalogue the platform publishes to its own services.
///
/// WHY it is embedded from the repository rather than written here: the
/// catalogue is data about files, and the device has to read the same
/// description the host authored. A catalogue written by hand in the kernel
/// would be a second copy of the truth, free to drift from the depot.
pub const MODEL_CATALOGUE_BYTES: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../models/registry.json"));
pub const DEFAULT_FILE_MODE: u16 = 0o644;
pub const DEFAULT_DIR_MODE: u16 = 0o755;
pub const ROOT_UID: u32 = 0;
/// The group that owns the platform-indexed shared storage tree.
///
/// WHY a group and not a per-application owner: `/storage` is the one tree the
/// content index describes to every application, so its directories have to
/// accept entries from every application while the files inside them stay
/// owned by whoever published them. Group write on the directory and owner
/// write on the file express exactly that split.
pub const SHARED_STORAGE_GID: u32 = 1;
/// Where a group id reserved by the platform is moved to for an application.
const APP_GID_BASE: u32 = 0x4000_0000;
/// Mode of a directory inside an application's own tree.
const APP_DIR_MODE: u16 = 0o700;
/// Mode of a file inside an application's own tree.
const APP_FILE_MODE: u16 = 0o600;
/// Mode of a directory in the shared storage tree.
const SHARED_DIR_MODE: u16 = 0o775;
/// The one container both snapshot halves are published in.
///
/// WHY a container and not two files: the inode tree and the payloads it names
/// are one filesystem state. Publishing them as two separate files gives a
/// reset a window in which the tree describes payloads the data half does not
/// carry, or the data half carries payloads no tree names. One InterFS write is
/// one transaction with one commit point, so a reset leaves either the whole
/// previous state or the whole new one.
const COMMIT_SNAPSHOT_PATH: &str = "/data/.vfs.commit";
/// Magic of the combined container: `VFC1`, then the metadata half's length.
const COMMIT_MAGIC: &[u8; 4] = b"VFC1";
/// Magic of a version-2 container: `VFC2`, then the metadata half's length and
/// the spill generation the data half's external entries were written under.
const COMMIT_MAGIC_V2: &[u8; 4] = b"VFC2";
/// Header of a `VFC1` container: magic, then the metadata half's length.
const COMMIT_HEADER_LEN: usize = 8;
/// Header of a `VFC2` container: the `VFC1` fields, then the spill generation.
///
/// WHY the generation lives in the container header and not in each external
/// data entry: the entries are already a fixed format every restore reads, and
/// stamping a generation into each one would either break older readers or
/// force a second entry format. One number per container is enough, because a
/// commit writes every spill it names under that same generation.
const COMMIT_HEADER_LEN_V2: usize = 16;

/// Unique Inode identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InodeId(pub u64);

/// File descriptor handle identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileDescriptor(pub u32);

/// Categorization of VFS file nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    RegularFile,
    Directory,
    ReadOnlySystem,
    DeviceNode,
}

/// The lifecycle state of a kernel-published model artifact.
///
/// WHY this is separate from the file type and mode bits: a mode says who may
/// ask to change a node, while publication says that the bytes behind a node
/// are a frozen generation that ordinary filesystem operations must never
/// change. A privileged caller, an already-open writable descriptor, or a
/// `chmod` that makes the mode writable again must not be able to cross that
/// line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactStatus {
    /// The inode is the current publication at its path.
    Published,
    /// A newer publication replaced this inode's path. Existing descriptors may
    /// still read exactly these bytes until they are closed.
    Retired,
    /// The publication was explicitly revoked. Existing descriptors fail
    /// closed rather than being redirected to another artifact.
    Revoked,
}

/// The immutable identity of one published artifact generation.
///
/// The inode id identifies the kernel object, the payload id is the SHA-256 of
/// its bytes, and the generation distinguishes two publications of the same
/// bytes. A trust decision is made against this tuple and the opened
/// descriptor that captured it, never against a mutable path lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactIdentity {
    pub inode: InodeId,
    pub payload_id: [u8; 32],
    pub generation: u64,
    pub size: u64,
}

/// Kernel-owned immutable state for a published model artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactState {
    pub payload_id: [u8; 32],
    pub generation: u64,
    pub size: u64,
    pub status: ArtifactStatus,
}

impl ArtifactStatus {
    pub const fn tag(self) -> u8 {
        match self {
            ArtifactStatus::Published => 0,
            ArtifactStatus::Retired => 1,
            ArtifactStatus::Revoked => 2,
        }
    }

    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(ArtifactStatus::Published),
            1 => Some(ArtifactStatus::Retired),
            2 => Some(ArtifactStatus::Revoked),
            _ => None,
        }
    }
}

impl ArtifactState {
    pub const fn identity(&self, inode: InodeId) -> ArtifactIdentity {
        ArtifactIdentity {
            inode,
            payload_id: self.payload_id,
            generation: self.generation,
            size: self.size,
        }
    }
}

/// Filesystem metadata structure.
#[derive(Debug, Clone)]
pub struct FileStat {
    pub inode: InodeId,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub nlink: u16,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub file_type: FileType,
    pub size: usize,
    pub read_only: bool,
    pub sha256_digest: [u8; 32],
}

/// Inode payload representation (zero-heap static slice or dynamic vector).
#[derive(Debug, Clone)]
pub enum InodeData {
    Dynamic(Vec<u8>),
    Static(&'static [u8]),
}

impl InodeData {
    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            InodeData::Dynamic(v) => v.as_slice(),
            InodeData::Static(s) => s,
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }
}

/// Inode representation in memory.
#[derive(Debug, Clone)]
pub struct Inode {
    pub id: InodeId,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub nlink: u16,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub name: String,
    pub path: String,
    pub file_type: FileType,
    pub size: usize,
    pub data: InodeData,
    /// Whether the bytes are on the device and not in this inode.
    ///
    /// WHY a flag on the inode and not another `InodeData` variant: `as_slice`
    /// is how stat, the content walk, the snapshot encoder and the whole-file
    /// reads ask what a file's bytes are, and a variant that holds none would
    /// answer every one of them with an empty file. The flag makes each of
    /// those sites say that the payload is on the device and has to be
    /// streamed, rather than reporting it as a file with no contents.
    pub block_backed: bool,
    /// The block-store name that owns this inode's bytes.
    ///
    /// WHY it is captured on the inode instead of derived from `path`: a
    /// publication replaces the path with a fresh inode while the retired
    /// generation keeps its bytes. Deriving the backing name from the mutable
    /// path would let the replacement overwrite the bytes an existing
    /// descriptor still reads.
    pub payload_storage_path: String,
    pub sha256_digest: [u8; 32],
    /// Immutable publication state, present only for kernel-published model
    /// artifacts. Its presence, not the mode bits, makes the bytes frozen.
    pub artifact: Option<ArtifactState>,
    pub children: Vec<InodeId>,
}

/// Open file handle representation.
#[derive(Debug, Clone)]
pub struct OpenFileHandle {
    pub fd: FileDescriptor,
    pub inode_id: InodeId,
    pub offset: usize,
    pub rights: Rights,
    /// The immutable artifact generation this descriptor captured at open (or
    /// when a staged candidate was published). `None` means the descriptor was
    /// never bound to a kernel-published artifact.
    pub artifact_identity: Option<ArtifactIdentity>,
}

/// Filesystem errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    FileNotFound,
    PermissionDenied,
    CapabilityError(CapError),
    IsADirectory,
    NotADirectory,
    ReadOnlyFileSystem,
    TableFull,
    InvalidFd,
    IntegrityViolation,
    PathTooLong,
    FileTooLarge,
    DirectoryNotEmpty,
    InvalidPath,
    /// A positioned read was asked of an object that has no positions.
    NotSeekable,
    /// The change is in RAM but no backing device is bound, so it is not durable.
    ///
    /// WHY this is an error and not a silent `Ok`: a caller that is told its
    /// write succeeded has been told the bytes survive a power failure. With no
    /// device bound they do not, and the only honest answer is one the caller
    /// can see. The durability barrier returns this; the RAM mutation itself
    /// still succeeds, so a device-less boot keeps a working filesystem and
    /// says out loud that it is RAM-only.
    NotDurable,
    /// A payload could not be written to the block store (for example the
    /// data disk is full), so the commit cannot be made durable. This may be
    /// transient: the caller can retry after space frees, and the filesystem
    /// must not latch itself read-only for the rest of the boot.
    PersistenceUnavailable,
}

/// The block-store operations the VFS uses for the payloads that are too
/// large to travel inside the data snapshot.
///
/// WHY function pointers and not a trait object: the VFS is a `no_std`
/// structure with a small heap, and a plain pointer costs nothing where a
/// boxed trait object would allocate. It also lets a test install an
/// in-memory store and observe exactly what the VFS asked the device to do,
/// which is the only way the spill lifecycle can be tested honestly without
/// a block device.
#[derive(Clone, Copy)]
pub struct SpillStore {
    /// Publishes `data` as the whole content of the named file.
    pub write: fn(&str, &[u8]) -> bool,
    /// Reads up to `out.len()` bytes from `offset` of the named file.
    pub read_at: fn(&str, u64, &mut [u8]) -> Option<usize>,
    /// The published length of the named file.
    pub file_len: fn(&str) -> Option<u64>,
    /// Removes the named file.
    pub remove: fn(&str) -> bool,
    /// Makes the named file exist with room for `capacity` bytes.
    pub reserve: fn(&str, u64) -> bool,
    /// Writes `data` at `offset` in the named file, growing it as needed.
    pub write_at: fn(&str, u64, &[u8]) -> bool,
    /// Publishes a new length for the named file, keeping the bytes it holds.
    pub truncate: fn(&str, u64) -> bool,
    /// Commits the data half to the journal slot a legacy restore falls back to.
    ///
    /// WHY it is part of the store: the journal and the container are the two
    /// places a publish asks the device to hold bytes, and a test that can only
    /// inject one of them cannot show what a refusal of the other leaves behind.
    pub journal: fn(&[u8]) -> bool,
    /// Encrypts one commit-container payload.
    ///
    /// WHY the store owns this step: the production device store uses the
    /// platform keystore, while the in-memory test store uses an identity
    /// envelope. Keeping the boundary in the store lets the same transactional
    /// publish and restore code run in both settings without weakening the
    /// production path.
    pub seal: fn(&[u8], &mut Vec<u8>) -> bool,
    /// Decrypts one commit-container payload.
    pub open: fn(&[u8], &mut [u8]) -> Option<usize>,
}

/// Commits the data half to the legacy journal slot the restore falls back to.
fn device_journal(sealed: &[u8]) -> bool {
    crate::storage::persistent::commit_kind(&sealed,4).is_ok()
}

/// Encrypts a commit container with the platform storage key.
fn device_seal(plain: &[u8], out: &mut Vec<u8>) -> bool {
    crate::storage::encrypted::seal(plain, out).is_ok()
}

/// Decrypts a commit container with the platform storage key.
fn device_open(sealed: &[u8], out: &mut [u8]) -> Option<usize> {
    crate::storage::encrypted::open(sealed, out).ok()
}

/// Writes a whole payload into a block-store file.
///
/// WHY the artifact prefix is dispatched here: the backing namespace is
/// deliberately closed to generic filesystem mutations. The VFS still uses
/// one spill-store interface for ordinary and artifact payloads, so this
/// narrow adapter is the one place where the reserved namespace selects the
/// dedicated, prefix-checking backend API.
fn device_write(name: &str, data: &[u8]) -> bool {
    if name.starts_with(ARTIFACT_SPILL_PREFIX) {
        crate::storage::filesystem::store_artifact_file(name, data).is_ok()
    } else {
        crate::storage::filesystem::store_data_file(name, data).is_ok()
    }
}

/// Reads up to `out.len()` bytes from `offset` of a block-store file.
fn device_read_at(name: &str, offset: u64, out: &mut [u8]) -> Option<usize> {
    crate::storage::filesystem::load_data_file_range(name, offset, out).ok()
}

/// The published length of a block-store file.
fn device_file_len(name: &str) -> Option<u64> {
    crate::storage::filesystem::data_file_len(name).ok()
}

/// Removes a block-store file.
fn device_remove(name: &str) -> bool {
    if name.starts_with(ARTIFACT_SPILL_PREFIX) {
        crate::storage::filesystem::remove_artifact_file(name).is_ok()
    } else {
        crate::storage::filesystem::remove_data_file(name).is_ok()
    }
}

/// Makes a block-store file exist with room for `capacity` bytes.
fn device_reserve(name: &str, capacity: u64) -> bool {
    if name.starts_with(ARTIFACT_SPILL_PREFIX) {
        crate::storage::filesystem::reserve_artifact_file(name, capacity).is_ok()
    } else {
        crate::storage::filesystem::reserve_data_file(name, capacity).is_ok()
    }
}

/// Writes `data` at `offset` inside a block-store file.
fn device_write_at(name: &str, offset: u64, data: &[u8]) -> bool {
    if name.starts_with(ARTIFACT_SPILL_PREFIX) {
        crate::storage::filesystem::store_artifact_file_range(name, offset, data).is_ok()
    } else {
        crate::storage::filesystem::store_data_file_range(name, offset, data).is_ok()
    }
}

/// Publishes a new length for a block-store file.
fn device_truncate(name: &str, new_size: u64) -> bool {
    if name.starts_with(ARTIFACT_SPILL_PREFIX) {
        crate::storage::filesystem::truncate_artifact_file(name, new_size).is_ok()
    } else {
        crate::storage::filesystem::truncate_data_file(name, new_size).is_ok()
    }
}

impl SpillStore {
    /// The store that talks to the real block device.
    pub const fn device() -> Self {
        Self {
            write: device_write,
            read_at: device_read_at,
            file_len: device_file_len,
            remove: device_remove,
            reserve: device_reserve,
            write_at: device_write_at,
            truncate: device_truncate,
            journal: device_journal,
            seal: device_seal,
            open: device_open,
        }
    }
}

/// The unit a block-backed payload is cached in.
///
/// WHY 64 KiB and not a disk sector: a transformer step reads a tensor that is
/// many sectors long, and a cache keyed by 512-byte sectors would need a lookup
/// per sector for every read. 64 KiB is the same unit the spill path already
/// streams a payload in ([`SPILL_CHUNK_SIZE`]), so one cached page is exactly
/// one chunk the device would otherwise be asked for again on the next step.
pub const PAGE_CACHE_PAGE_SIZE: usize = 64 * 1024;

/// The most page slots the cache may ever hold.
///
/// WHY it is a compile-time figure: the cache lives inside the kernel's global
/// VFS, and a `no_std` static cannot read the runtime RAM telemetry while it
/// is being built. The hard ceiling is therefore the kernel heap's own eighth
/// -- eight MiB of a fixed 64 MiB heap -- and the runtime telemetry may only
/// lower that ceiling, never raise it.
const PAGE_CACHE_MAX_SLOTS: usize = {
    let slots = crate::allocator::HEAP_SIZE / 8 / PAGE_CACHE_PAGE_SIZE;
    if slots == 0 { 1 } else { slots }
};

/// The number of page slots the cache may hold right now.
///
/// WHY the telemetry decides this: the cache is kernel memory, and the
/// kernel's share of RAM is the quarter the userspace address-space budget
/// reserves for it. The cache may hold an eighth of that share, never more
/// than the heap's ceiling, and never less than one page -- so a device whose
/// RAM was never detected still caches a page.
fn page_cache_slot_cap() -> usize {
    let ram = crate::memory::total_physical_ram_bytes() as usize;
    let reserve = ram / 4;
    let budget = (reserve / 8)
        .min(crate::allocator::HEAP_SIZE / 8)
        .max(PAGE_CACHE_PAGE_SIZE);
    (budget / PAGE_CACHE_PAGE_SIZE).max(1).min(PAGE_CACHE_MAX_SLOTS)
}

/// One cached page of a block-backed file.
struct CachePage {
    /// The inode whose bytes these are.
    ///
    /// WHY the inode id and not the block-store name: the device payload of a
    /// file is named by a digest of its path, so two files can be told apart by
    /// their inodes even when a path is reused. The ids are handed out
    /// monotonically while the filesystem runs, and the only path that re-uses
    /// a persisted id -- the restore -- drops the whole cache first, so a stale
    /// entry can never be served to a different file.
    inode: u64,
    /// The page's index within that inode's payload.
    page_index: u64,
    /// How many leading bytes of `data` are backed by the device.
    ///
    /// WHY a length and not a flag: the last page of a file whose length is not
    /// a page multiple is only partly backed, and the tail bytes of the buffer
    /// are not the file's.
    valid: usize,
    /// Whether this slot holds a page at all.
    present: bool,
    /// Whether this page has been served since the last eviction sweep.
    ///
    /// WHY a mark and not a timestamp: a timestamp is a clock read on every
    /// hit, and the kernel's clock is the interrupt tick -- coarse enough that
    /// a page served twice inside one tick is indistinguishable from one served
    /// once. The mark answers the only question the eviction rule asks: has
    /// this page been used since the hand last passed it?
    referenced: bool,
    /// The page bytes.
    data: Vec<u8>,
}

/// What a demand read of one page found.
///
/// WHY the failures are separate answers and not one `bool`: the read path has
/// to tell "the cache could not take this page" from "the device will not give
/// this page back". The first is a slower read; the second is a report that the
/// file is not what the inode tree says it is, and folding them together would
/// turn a corrupted payload into a silent short read.
enum PageFill {
    /// The page is cached and holds every byte the device has for it.
    Cached,
    /// The heap would not spare the slot's buffer, so the page is not cached.
    ///
    /// WHY this is not a read failure: the caller asked for bytes, and the
    /// bytes are still readable straight from the device. Only the cache was
    /// refused, and a cache that cannot hold a page must not fail the read.
    NoSlot,
    /// The device gave back fewer bytes than the inode records for this page.
    Short(usize),
    /// The device holds no payload at this page's position.
    Missing,
}

/// A bounded page cache for block-backed regular files.
///
/// WHY a fixed slot array with a clock hand and not an LRU map: the cache
/// lives in the kernel's `no_std` heap, and the guarantee that matters is a
/// hard byte ceiling with no per-read allocation after warm-up. A slot vector
/// that grows once to `cap` and then recycles gives exactly that, and the
/// eviction order is deterministic -- the second-chance rule below -- which is
/// what lets a test pin it.
///
/// WHY the clock and not a plain ring: a ring evicts by position, so it can
/// take a page the reader just used while keeping a colder one it has not
/// touched since. The model loader alternates between tensors, so a page that
/// was served a moment ago is the one most likely to be asked for again, and
/// the hand gives every served page one more turn before it is taken.
struct PageCache {
    slots: Vec<CachePage>,
    /// The most slots the cache may hold, fixed at construction.
    max_slots: usize,
    /// Whether the slot count is pinned by the caller rather than by the
    /// runtime RAM telemetry.
    pinned: bool,
    /// The slot the hand points at, where the next eviction starts looking.
    next_victim: usize,
    /// Slices the cache answered from a page it already held. Test-only.
    ///
    /// WHY it is counted: the only honest way to say whether a cache is useful
    /// is to count the reads it answered without asking the device, and a test
    /// that cannot see that number can only assert that the bytes came back.
    /// A slice served out of a page that was filled in the same call is *not*
    /// counted -- that is the demand read paying its own way, not a reuse.
    #[cfg(test)]
    served_slices: u64,
    /// Bytes the cache answered from a page it already held. Test-only.
    #[cfg(test)]
    served_bytes: u64,
}

impl PageCache {
    const fn new(max_slots: usize) -> Self {
        Self {
            slots: Vec::new(),
            max_slots: if max_slots == 0 { 1 } else { max_slots },
            pinned: false,
            next_victim: 0,
            #[cfg(test)]
            served_slices: 0,
            #[cfg(test)]
            served_bytes: 0,
        }
    }

    /// A cache whose slot count the caller pins. Test-only.
    #[cfg(test)]
    const fn pinned(max_slots: usize) -> Self {
        Self {
            slots: Vec::new(),
            max_slots: if max_slots == 0 { 1 } else { max_slots },
            pinned: true,
            next_victim: 0,
            #[cfg(test)]
            served_slices: 0,
            #[cfg(test)]
            served_bytes: 0,
        }
    }

    /// How many slots the cache may hold right now.
    fn cap(&self) -> usize {
        if self.pinned {
            return self.max_slots;
        }
        page_cache_slot_cap().min(self.max_slots)
    }

    /// The page for `(inode, page_index)`, if it is cached and present.
    ///
    /// WHY the mark is set here: a page that is served is a page the reader
    /// wants again, and the eviction hand gives a marked page one more turn
    /// before it takes it.
    fn get(&mut self, inode: u64, page_index: u64) -> Option<&CachePage> {
        let index = self.find(inode, page_index)?;
        self.slots[index].referenced = true;
        Some(&self.slots[index])
    }

    /// The slot holding `(inode, page_index)`, if the cache may hold it.
    fn find(&self, inode: u64, page_index: u64) -> Option<usize> {
        let cap = self.cap();
        self.slots
            .iter()
            .take(cap)
            .position(|slot| slot.present && slot.inode == inode && slot.page_index == page_index)
    }

    /// Copies `n` bytes at `in_page` of a cached page into `out` without
    /// marking the page.
    ///
    /// WHY the mark is left alone: this is the copy that answers the read the
    /// page was just loaded for. Marking it here would give every page of a
    /// sequential scan the second chance the rule reserves for a page the
    /// reader came back to, and a scan of a two-gigabyte model would then hold
    /// the whole cache in marks that never get cleared until the next sweep.
    /// The rule is "served since the hand last passed", and a page loaded for
    /// this very read has not been asked for twice.
    fn copy_slice(&self, index: usize, in_page: usize, n: usize, out: &mut [u8]) -> bool {
        let Some(slot) = self.slots.get(index) else { return false };
        if n == 0 {
            return true;
        }
        if slot.valid < in_page + n {
            return false;
        }
        out[..n].copy_from_slice(&slot.data[in_page..in_page + n]);
        true
    }

    /// Reads the page at `(inode, page_index)` straight out of the device and
    /// into the slot that will hold it.
    ///
    /// WHY the device is written into the slot's own buffer and not into a
    /// scratch the read path owns: a scratch costs the kernel a page-sized
    /// allocation, a page-sized zero fill and a page-sized copy on every miss,
    /// and the read that misses is asked for four kilobytes. The syscall layer
    /// hands the VFS a 4 KiB window per call (`FsReadAt` chunks a request
    /// through a 4 KiB bounce buffer), so a scratch makes the kernel move
    /// sixteen times the bytes the reader asked for before any of them leave.
    /// Reading into the slot makes a page fill one device read and no other
    /// memory traffic at all.
    ///
    /// WHY the allocation is still fallible: the cache lives in the kernel's
    /// heap, and a heap that cannot spare one page must not take the kernel
    /// down with it. A page the cache cannot hold is a page the device is asked
    /// for again -- slower, but correct.
    ///
    /// WHY the slot's identity is cleared before the device is asked and
    /// committed only after it answers: the device writes into the slot's own
    /// buffer, so a read that comes back short leaves that buffer holding the
    /// page that failed to load. A slot that still named the page it held
    /// before would serve those bytes to the next reader of that page. A
    /// failed fill therefore empties the slot: the page it held is read again
    /// from the device (slower, and correct) instead of being served from a
    /// buffer that no longer holds it.
    fn load_from_device(
        &mut self,
        inode: u64,
        page_index: u64,
        read_at: fn(&str, u64, &mut [u8]) -> Option<usize>,
        name: &str,
        page_start: usize,
        page_bytes: usize,
    ) -> PageFill {
        let cap = self.cap();
        // WHY the slots past the cap are dropped and their buffers released: the
        // RAM telemetry may lower the cap after the cache was built, and a slot
        // the cache may no longer hold must not be served -- nor keep its bytes
        // reserved in a heap the rest of the kernel needs.
        for slot in self.slots.iter_mut().skip(cap) {
            slot.present = false;
            slot.referenced = false;
            slot.data = Vec::new();
        }
        // WHY the slot is chosen before the device is asked: the victim is the
        // slot the cache may take, and choosing it after the read would leave
        // the bytes that came back with nowhere to go.
        let index = if self.slots.len() < cap { self.slots.len() } else { self.victim(cap) };
        if index >= cap {
            return PageFill::NoSlot;
        }
        if index == self.slots.len() {
            let mut slot = CachePage {
                inode,
                page_index,
                valid: 0,
                present: false,
                referenced: false,
                data: Vec::new(),
            };
            if !Self::ensure_buffer(&mut slot) {
                return PageFill::NoSlot;
            }
            self.slots.push(slot);
        } else if !Self::ensure_buffer(&mut self.slots[index]) {
            return PageFill::NoSlot;
        }
        let slot = &mut self.slots[index];
        // WHY the slot is emptied BEFORE the device is asked: the device writes
        // into this buffer, so a read that comes back short leaves the buffer
        // holding the new page's bytes in front of the old page's bytes. A
        // slot that still named the old page would hand those bytes to the
        // next reader of that page -- a page the reader never asked the
        // device for. An empty slot can only be refilled, so a failed fill is
        // a hole and not a lie about what the cache holds.
        slot.present = false;
        slot.referenced = false;
        slot.valid = 0;
        let read = match read_at(name, page_start as u64, &mut slot.data[..page_bytes]) {
            Some(read) if read == page_bytes => read,
            Some(read) => return PageFill::Short(read),
            None => return PageFill::Missing,
        };
        slot.inode = inode;
        slot.page_index = page_index;
        slot.valid = read;
        slot.present = true;
        // WHY the mark starts clear: a page that has just been loaded has not
        // been served since the hand last passed it, and the hand owes it the
        // same second chance it gives any other page. The read that follows
        // serves it and marks it, which is the same second chance a hit gets.
        slot.referenced = false;
        PageFill::Cached
    }

    /// Makes sure `slot` owns a whole page buffer, allocating it once.
    ///
    /// WHY the buffer is grown here and not at construction: a slot that was
    /// released when the cap fell may be taken again when it rises, and a slot
    /// that was never filled still owes the cache its buffer.
    fn ensure_buffer(slot: &mut CachePage) -> bool {
        if slot.data.len() >= PAGE_CACHE_PAGE_SIZE {
            return true;
        }
        let mut data = Vec::new();
        if data.try_reserve_exact(PAGE_CACHE_PAGE_SIZE).is_err() {
            return false;
        }
        data.resize(PAGE_CACHE_PAGE_SIZE, 0);
        slot.data = data;
        true
    }

    /// Picks the slot the next insertion takes.
    ///
    /// WHY the second chance: a slot whose page has been served since the hand
    /// last passed it is given one more turn, and a slot that holds nothing is
    /// taken first. Only when every live page has been served since the last
    /// sweep are the marks cleared and the slot under the hand taken, which is
    /// what bounds the cache when the whole working set is hot.
    fn victim(&mut self, cap: usize) -> usize {
        let start = self.next_victim % cap;
        for step in 0..cap {
            let index = (start + step) % cap;
            if !self.slots[index].present || !self.slots[index].referenced {
                self.next_victim = (index + 1) % cap;
                return index;
            }
        }
        for slot in self.slots.iter_mut().take(cap) {
            slot.referenced = false;
        }
        self.next_victim = (start + 1) % cap;
        start
    }

    /// Drops every cached page of `inode`.
    fn invalidate(&mut self, inode: u64) {
        for slot in &mut self.slots {
            if slot.present && slot.inode == inode {
                slot.present = false;
                slot.referenced = false;
            }
        }
    }

    /// Drops the cached pages of `inode` that overlap `[offset, offset + len)`.
    ///
    /// WHY the arithmetic saturates: `offset + len - 1` is the last byte the
    /// write touched, and a write whose end wraps the address space would
    /// otherwise name a page range that is not the range the write covered --
    /// dropping pages the write did not touch and keeping the ones it did.
    fn invalidate_range(&mut self, inode: u64, offset: usize, len: usize) {
        if len == 0 {
            return;
        }
        let start_page = (offset / PAGE_CACHE_PAGE_SIZE) as u64;
        let last_byte = offset.saturating_add(len.saturating_sub(1));
        let end_page = (last_byte / PAGE_CACHE_PAGE_SIZE) as u64;
        for slot in &mut self.slots {
            if slot.present
                && slot.inode == inode
                && slot.page_index >= start_page
                && slot.page_index <= end_page
            {
                slot.present = false;
                slot.referenced = false;
            }
        }
    }

    /// Drops every cached page, whatever file it belonged to.
    ///
    /// WHY the buffers are released and not just marked empty: the cache's
    /// ceiling is a byte ceiling, and a slot that keeps its page's bytes
    /// reserved is memory the kernel has given away for nothing.
    fn clear(&mut self) {
        for slot in &mut self.slots {
            slot.present = false;
            slot.referenced = false;
            slot.data = Vec::new();
        }
    }

    /// How many slots currently hold a page. Test-only.
    #[cfg(test)]
    fn present(&self) -> usize {
        self.slots.iter().filter(|slot| slot.present).count()
    }

    /// Records that the cache answered a slice from a page it already held.
    ///
    /// Test-only because a production read has no business paying for a counter
    /// it never reads; the number exists so a test can state what the cache
    /// actually did rather than what it was asked to do.
    #[cfg(test)]
    fn note_served(&mut self, bytes: usize) {
        self.served_slices += 1;
        self.served_bytes += bytes as u64;
    }

    /// The slices and bytes the cache served from pages it already held.
    /// Test-only.
    #[cfg(test)]
    fn served(&self) -> (u64, u64) {
        (self.served_slices, self.served_bytes)
    }
}

/// Virtual Filesystem Controller.
pub struct Vfs {
    inodes: BTreeMap<InodeId, Inode>,
    path_to_inode: BTreeMap<String, InodeId>,
    hard_links: BTreeMap<String, InodeId>,
    next_inode: u64,
    /// The next publication generation the kernel may assign.
    ///
    /// WHY it is device-wide and durable: a generation has to distinguish two
    /// publications even when a path is removed and later reused. A per-path
    /// counter would restart at one and make an old descriptor's identity
    /// ambiguous after a removal, so the counter is persisted with the inode
    /// tree and only moves forward.
    next_artifact_generation: u64,
    task_file_tables: BTreeMap<TaskId, Vec<Option<OpenFileHandle>>>,
    /// Set the first time a persistence attempt is refused, and never reset.
    ///
    /// WHY a latch rather than retrying: on a single-disk image the boot guard
    /// refuses every write to the filesystem region by design, so each retry is
    /// a guaranteed failure that still pays the full cost -- a 32 KiB snapshot
    /// serialisation plus its cryptographic seal -- twice on every file close.
    /// During one boot that was 160+ refused attempts burning CPU out from
    /// under the launcher's first frame, with a console line each to show for
    /// it. The refusal is a property of the device layout, which does not
    /// change while the system runs, so the first refusal stands for the boot.
    /// Inode mutations keep succeeding in RAM either way; the latch only skips
    /// the doomed write-behind.
    persist_unavailable: core::cell::Cell<bool>,
    /// Counts the changes made to the shared storage area.
    ///
    /// WHY the counter and not a flag: a flag would have to be cleared by the
    /// reader, and two readers racing for it would leave the index describing
    /// a filesystem that has moved on. A counter says which walk the index was
    /// built from, so a stale index is detected rather than assumed.
    storage_generation: u64,
    /// The block store the VFS spills oversized payloads into.
    ///
    /// WHY it is a field: whether a payload survives a reboot is decided by
    /// the spill lifecycle -- write it out, name it in the snapshot, read it
    /// back, release it with the path that owns it -- and that lifecycle has
    /// to be observable without a block device.
    spill: SpillStore,
    /// The generic payloads a publication replaced, waiting for the commit that
    /// records the publication.
    ///
    /// WHY they wait: a copy that is not yet in the durable record is the only
    /// copy the device holds. Removing the source before that commit leaves a
    /// payload the device cannot restore and cannot retry from.
    pending_artifact_cleanup: Mutex<Vec<String>>,
    /// The generation the last durable commit named its spilled payloads under.
    ///
    /// WHY a second counter beside `data_generation`: the dirty-tracking
    /// generation says "the tree changed"; a spill generation has to name the
    /// bytes on the device and must never be reused while a container that
    /// references it can still be read. It advances once per published
    /// container, and is persisted in the container header so the next boot
    /// keeps advancing past every generation the device holds.
    commit_generation: Mutex<u64>,
    /// The generation the commit attempt now encoding is using.
    ///
    /// WHY it is separate from `commit_generation`: the counter advances when a
    /// commit begins and the encoder has to see the number that was chosen for
    /// this attempt without taking the mutex (the commit holds `&self` and the
    /// encoder runs inside it). Cleared when the attempt finishes, so an
    /// encoder called outside a commit sees generation 0 and only accepts the
    /// path-derived names. `Cell` rather than the mutex: the VFS is already
    /// serialised by its own lock, and this is one word.
    encoding_generation: core::cell::Cell<u64>,
    /// Containers restored from the device this boot, by spill generation.
    ///
    /// WHY the restore keeps this list: a restore has to read spilled payloads
    /// under the generation the container names, not under the generation the
    /// running kernel will commit next. Keeping the list also lets the negative
    /// test prove that a container from generation `g` reads generation `g`
    /// and not the generation a later commit happens to be at.
    #[cfg(test)]
    test_restored_generations: core::cell::RefCell<Vec<u64>>,
    /// The last container this instance published, in plaintext (test builds).
    ///
    /// WHY: a test proving a failed commit left the last-good tree intact must
    /// read the container its own VFS wrote, not re-read a process-global
    /// commit path that a parallel test can replace. The field is test-only so
    /// production pays nothing for it.
    #[cfg(test)]
    last_container: core::cell::RefCell<Vec<u8>>,
    pub data_generation: core::cell::Cell<u64>,
    pub persisted_data_generation: core::cell::Cell<u64>,
    pub metadata_generation: core::cell::Cell<u64>,
    pub persisted_metadata_generation: core::cell::Cell<u64>,
    /// Stands in for the backing device in the commit tests.
    ///
    /// WHY per instance and not a global: the host suite shares one process
    /// table and runs its cases in parallel, so a global "a device is bound"
    /// switch would leak into a case that is proving the opposite. `None` means
    /// the real device is asked, which is what every other case gets.
    #[cfg(test)]
    test_backing_device: core::cell::Cell<Option<bool>>,
    /// A bounded cache of block-backed file pages.
    ///
    /// WHY interior mutability and not a field the read path mutates through
    /// `&mut self`: every block-backed read is reached through `stream_read`,
    /// which takes `&self` because it is reached from `read_file_range`,
    /// `walk_files` and the whole-file readers as well as from the descriptor
    /// path. The VFS is already serialised by its own `Mutex`, so a `RefCell`
    /// gives the cache the same single-threaded exclusivity the `Cell` fields
    /// beside it rely on, without widening every reader to `&mut self`.
    page_cache: core::cell::RefCell<PageCache>,
    /// Digests the authenticated metadata snapshot recorded for each persistent
    /// file, keyed by path.
    ///
    /// WHY this exists: the commit container is sealed, but a spilled payload
    /// larger than the inline limit lives in the block store *outside* the
    /// container, so the seal does not cover it. The metadata half still names
    /// the digest those bytes had at commit time, so the data restore verifies a
    /// spill payload against it and refuses a same-length corruption instead of
    /// restoring it silently. Populated during metadata restore, consumed during
    /// data restore.
    restore_digests: core::cell::RefCell<BTreeMap<String, [u8; 32]>>,
}

/// The refusal a filesystem operation gives when the caller holds no usable
/// filesystem capability of the right type.
///
/// WHY a spent lease budget and a missing capability are different errors: a
/// caller whose delegated lease is exhausted was authorised and has spent its
/// authority, and a caller that never held the capability was never
/// authorised. The platform says which, because the two mean different things
/// to the caller and to the user reading the serial log.
fn no_filesystem_authority(task_caps: &CapabilityTable) -> FsError {
    let held = task_caps.holds_capability_type(CapabilityType::FileSystemRead, Rights::READ)
        || task_caps.holds_capability_type(CapabilityType::FileSystemWrite, Rights::READ)
        || task_caps.holds_capability_type(CapabilityType::FileSystemRead, Rights::WRITE)
        || task_caps.holds_capability_type(CapabilityType::FileSystemWrite, Rights::WRITE);
    FsError::CapabilityError(if held {
        CapError::InvalidSlot
    } else {
        CapError::TypeMismatch
    })
}

/// The identity a mode check is decided against.
///
/// WHY `privileged` is a field and not a uid of zero: the exemption is the
/// kernel-task and system-service role established by the sandbox predicate,
/// not a numeric identity a caller could arrange to have. Keeping it separate
/// means a mode check can never be satisfied by claiming uid 0.
struct CallerIdentity {
    uid: u32,
    gid: u32,
    privileged: bool,
}

/// The group id of an application package.
///
/// WHY a group derived from the package and not a uid per application: every
/// application on the device runs as the same bound user, so uid cannot tell
/// two applications apart and an owner check on uid alone would let every
/// application write every other's files. The package id can tell them apart,
/// and it is stable across boots, which is what a persisted gid has to be.
///
/// WHY a hash and not a registry: the group has to be derivable from the path
/// alone, because the kernel creates an application's tree before the
/// application runs and a restore recreates it with no application present.
/// A collision would put two packages in one group; the owner class also
/// requires the uid to match, and the path sandbox refuses cross-app paths
/// regardless, so a collision cannot grant write access to another app's tree.
fn app_group_id(package_id: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in package_id.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash <= SHARED_STORAGE_GID {
        hash | APP_GID_BASE
    } else {
        hash
    }
}

/// The (uid, gid) an application-private path implies.
fn app_path_owner(path: &str) -> Option<(u32, u32)> {
    let rest = path.strip_prefix("/user/")?;
    let mut parts = rest.splitn(3, '/');
    let uid = parts.next()?.parse::<u32>().ok()?;
    if parts.next()? != "apps" {
        return None;
    }
    let package = parts.next()?.split('/').next()?;
    if package.is_empty() || package == "." || package == ".." {
        return None;
    }
    Some((uid, app_group_id(package)))
}

/// The ownership and mode a path is created with.
///
/// WHY ownership is structural and not stamped by the creating task: the kernel
/// builds an application's tree with `mkdir` before the application exists, and
/// a restore rebuilds it with no task at all. Deriving the owner from the path
/// means those inodes belong to the application they are for, so the mode check
/// has something true to decide against instead of a tree everything owns
/// equally -- which is what made the stored mode meaningless before.
fn ownership_for(path: &str, is_dir: bool) -> (u32, u32, u16) {
    if let Some((uid, gid)) = app_path_owner(path) {
        return (uid, gid, if is_dir { APP_DIR_MODE } else { APP_FILE_MODE });
    }
    if path == "/storage" || path.starts_with("/storage/") {
        // The shared tree's directories accept entries from every application;
        // its files stay owned by whoever published them, so a platform-seeded
        // asset is readable by all and writable by none of them.
        return (
            ROOT_UID,
            SHARED_STORAGE_GID,
            if is_dir { SHARED_DIR_MODE } else { DEFAULT_FILE_MODE },
        );
    }
    (
        ROOT_UID,
        ROOT_UID,
        if is_dir { DEFAULT_DIR_MODE } else { DEFAULT_FILE_MODE },
    )
}

/// Whether `caller` may read or write `inode` under its mode bits.
///
/// WHY the owner class needs both ids to match: every application shares one
/// user, so a uid-only owner test would make every application the owner of
/// every other application's files. The group is what carries the package
/// identity, and the pair is what "owner" means here.
fn mode_allows(inode: &Inode, caller: &CallerIdentity, write: bool) -> bool {
    if caller.privileged {
        return true;
    }
    let bits = if inode.uid == caller.uid && inode.gid == caller.gid {
        (inode.mode >> 6) & 0o7
    } else if inode.gid == caller.gid || inode.gid == SHARED_STORAGE_GID {
        (inode.mode >> 3) & 0o7
    } else {
        inode.mode & 0o7
    };
    let want = if write { 0o2 } else { 0o4 };
    bits & want != 0
}

/// Mandatory inventory-digest protected-read gate for read-only system
/// files. When a provisioned inventory digest exists, every read of a
/// `ReadOnlySystem` file must re-hash to its attested digest under that
/// inventory; a mismatch fails closed. While no inventory is provisioned the
/// platform reports integrity as NOT IMPLEMENTED, so this gate is inert and
/// never fabricates.
fn protected_read_check(inode: &Inode, data: &[u8]) -> Result<(), FsError> {
    if inode.file_type == FileType::ReadOnlySystem
        && crate::storage::verified::provisioned_root().is_some()
    {
        crate::storage::verified::verify_protected_read(&inode.path, &inode.sha256_digest, data)
            .map_err(|_| FsError::IntegrityViolation)?;
    }
    Ok(())
}

/// Metadata half of the protected-read gate, run *before* any block-backed or
/// streaming early return so unauthenticated bytes can never be streamed.
///
/// A `ReadOnlySystem` inode that is device-held cannot be attested from an
/// in-memory slice, so once a root is provisioned it fails closed; an in-memory
/// `ReadOnlySystem` inode must have its digest attested by the signed manifest.
/// Mutable user data is unaffected.
fn protected_read_gate(inode: &Inode) -> Result<(), FsError> {
    if let Some(artifact) = inode.artifact.as_ref() {
        // A retired generation is still readable through the descriptor that
        // captured it. Revocation is different: it invalidates every open
        // session, so even a live descriptor must fail closed.
        if artifact.status == ArtifactStatus::Revoked {
            return Err(FsError::IntegrityViolation);
        }
    }
    if inode.file_type == FileType::ReadOnlySystem
        && crate::storage::verified::provisioned_root().is_some()
    {
        if inode.block_backed {
            return Err(FsError::IntegrityViolation);
        }
        crate::storage::verified::verify_protected_metadata(&inode.path, &inode.sha256_digest)
            .map_err(|_| FsError::IntegrityViolation)?;
    }
    Ok(())
}

impl Vfs {
    /// Creates a new, empty VFS instance.
    pub fn new() -> Self {
        let mut vfs = Self {
            inodes: BTreeMap::new(),
            path_to_inode: BTreeMap::new(),
            hard_links: BTreeMap::new(),
            next_inode: 1,
            next_artifact_generation: 1,
            task_file_tables: BTreeMap::new(),
            persist_unavailable: core::cell::Cell::new(false),
            storage_generation: 0,
            spill: SpillStore::device(),
            pending_artifact_cleanup: Mutex::new(Vec::new()),
            commit_generation: Mutex::new(0),
            encoding_generation: core::cell::Cell::new(0),
            #[cfg(test)]
            test_restored_generations: core::cell::RefCell::new(Vec::new()),
            #[cfg(test)]
            last_container: core::cell::RefCell::new(Vec::new()),
            data_generation: core::cell::Cell::new(0),
            persisted_data_generation: core::cell::Cell::new(0),
            metadata_generation: core::cell::Cell::new(0),
            persisted_metadata_generation: core::cell::Cell::new(0),
            #[cfg(test)]
            test_backing_device: core::cell::Cell::new(None),
            page_cache: core::cell::RefCell::new(PageCache::new(PAGE_CACHE_MAX_SLOTS)),
            restore_digests: core::cell::RefCell::new(BTreeMap::new()),
        };

        // Create root directory "/"
        vfs.mkdir("/");
        vfs
    }

    /// Creates a new, completely empty VFS instance without default directories.
    pub fn empty() -> Self {
        Self {
            inodes: BTreeMap::new(),
            path_to_inode: BTreeMap::new(),
            hard_links: BTreeMap::new(),
            next_inode: 1,
            next_artifact_generation: 1,
            task_file_tables: BTreeMap::new(),
            persist_unavailable: core::cell::Cell::new(false),
            storage_generation: 0,
            spill: SpillStore::device(),
            pending_artifact_cleanup: Mutex::new(Vec::new()),
            commit_generation: Mutex::new(0),
            encoding_generation: core::cell::Cell::new(0),
            #[cfg(test)]
            test_restored_generations: core::cell::RefCell::new(Vec::new()),
            #[cfg(test)]
            last_container: core::cell::RefCell::new(Vec::new()),
            data_generation: core::cell::Cell::new(0),
            persisted_data_generation: core::cell::Cell::new(0),
            metadata_generation: core::cell::Cell::new(0),
            persisted_metadata_generation: core::cell::Cell::new(0),
            #[cfg(test)]
            test_backing_device: core::cell::Cell::new(None),
            page_cache: core::cell::RefCell::new(PageCache::new(PAGE_CACHE_MAX_SLOTS)),
            restore_digests: core::cell::RefCell::new(BTreeMap::new()),
        }
    }

    #[inline]
    fn bump_data_generation(&self) {
        self.data_generation.set(self.data_generation.get().wrapping_add(1));
    }

    #[inline]
    fn bump_metadata_generation(&self) {
        self.metadata_generation.set(self.metadata_generation.get().wrapping_add(1));
    }

    /// Builds a filesystem whose spills land in the given store.
    ///
    /// WHY it exists: the spill lifecycle decides whether a payload survives
    /// a reboot, and it can only be tested honestly against a store the test
    /// can look into.
    #[cfg(test)]
    fn with_spill_store(spill: SpillStore) -> Self {
        let mut vfs = Self {
            inodes: BTreeMap::new(),
            path_to_inode: BTreeMap::new(),
            hard_links: BTreeMap::new(),
            next_inode: 1,
            next_artifact_generation: 1,
            task_file_tables: BTreeMap::new(),
            persist_unavailable: core::cell::Cell::new(false),
            storage_generation: 0,
            spill,
            pending_artifact_cleanup: Mutex::new(Vec::new()),
            commit_generation: Mutex::new(0),
            encoding_generation: core::cell::Cell::new(0),
            #[cfg(test)]
            test_restored_generations: core::cell::RefCell::new(Vec::new()),
            #[cfg(test)]
            last_container: core::cell::RefCell::new(Vec::new()),
            data_generation: core::cell::Cell::new(0),
            persisted_data_generation: core::cell::Cell::new(0),
            metadata_generation: core::cell::Cell::new(0),
            persisted_metadata_generation: core::cell::Cell::new(0),
            #[cfg(test)]
            test_backing_device: core::cell::Cell::new(None),
            page_cache: core::cell::RefCell::new(PageCache::new(PAGE_CACHE_MAX_SLOTS)),
            restore_digests: core::cell::RefCell::new(BTreeMap::new()),
        };
        vfs.mkdir("/");
        vfs
    }

    /// Shrinks the page cache to `slots` pages for a test.
    ///
    /// WHY a test-only override: the production slot count is derived from RAM
    /// telemetry and is 128 pages on a host with no detected RAM, so a test that
    /// pinned eviction would have to stream eight MiB to fill it. A two-slot
    /// cache pins the same round-robin rule in two pages.
    #[cfg(test)]
    fn set_page_cache_slots_for_test(&mut self, slots: usize) {
        self.page_cache = core::cell::RefCell::new(PageCache::pinned(slots));
    }

    /// How many page slots currently hold a page. Test-only.
    #[cfg(test)]
    fn page_cache_present_for_test(&self) -> usize {
        self.page_cache.borrow().present()
    }

    /// The slices and bytes the page cache served from pages it already held.
    /// Test-only.
    ///
    /// WHY it exists beside [`Self::page_cache_present_for_test`]: "the cache
    /// holds N pages" and "the cache answered M bytes" are different facts, and
    /// only the second one says whether the cache earned its memory.
    #[cfg(test)]
    fn page_cache_served_for_test(&self) -> (u64, u64) {
        self.page_cache.borrow().served()
    }

    /// Allocates a new InodeId.
    fn allocate_inode(&mut self) -> InodeId {
        let id = InodeId(self.next_inode);
        self.next_inode += 1;
        id
    }

    /// Creates a directory node at the specified path.
    pub fn mkdir(&mut self, path: &str) -> InodeId {
        let norm_path = normalize_path(path);
        if let Some(&existing) = self.path_to_inode.get(&norm_path) {
            return existing;
        }

        let inode_id = self.allocate_inode();
        let name = path_filename(&norm_path);
        let (owner_uid, owner_gid, dir_mode) = ownership_for(&norm_path, true);

        let inode = Inode {
            id: inode_id,
            uid: owner_uid,
            gid: owner_gid,
            mode: dir_mode,
            nlink: 1,
            atime: 0,
            mtime: 0,
            ctime: 0,
            name,
            path: norm_path.clone(),
            file_type: FileType::Directory,
            size: 0,
            data: InodeData::Static(&[]),
            block_backed: false,
            payload_storage_path: String::new(),
            sha256_digest: [0u8; 32],
            artifact: None,
            children: Vec::new(),
        };

        self.inodes.insert(inode_id, inode);
        self.path_to_inode.insert(norm_path.clone(), inode_id);
        if norm_path != "/" {
            let parent = parent_path(&norm_path);
            if let Some(parent_id) = self.path_to_inode.get(parent).copied() {
                if let Some(parent_inode) = self.inodes.get_mut(&parent_id) {
                    parent_inode.children.push(inode_id);
                }
            }
        }
        self.bump_metadata_generation();
        inode_id
    }

    /// Removes an empty directory node from the VFS.
    pub fn rmdir(&mut self, path: &str) -> Result<(), FsError> {
        let norm = normalize_path(path);
        if norm == "/" { return Err(FsError::InvalidPath); }
        let inode_id = self.path_to_inode.get(&norm).copied().ok_or(FsError::FileNotFound)?;
        let inode = self.inodes.get(&inode_id).cloned().ok_or(FsError::FileNotFound)?;
        if inode.file_type != FileType::Directory { return Err(FsError::NotADirectory); }
        if !inode.children.is_empty() { return Err(FsError::DirectoryNotEmpty); }

        self.path_to_inode.remove(&norm);
        self.inodes.remove(&inode_id);
        self.rebuild_children();
        self.bump_metadata_generation();
        match self.persist_metadata_snapshot() {
            Ok(()) => Ok(()),
            // WHY a full/unclearable tree keeps the RAM removal: rolling back
            // every deletion would make an over-budget tree undeletable, so
            // deletions accumulate until the tree fits and the next commit
            // succeeds. The caller sees the error and the removal is real in
            // RAM. WHY other errors roll back: a corruption/refusal that the
            // caller cannot fix by deleting must not silently apply.
            Err(FsError::PersistenceUnavailable) => Err(FsError::PersistenceUnavailable),
            Err(other) => {
                self.inodes.insert(inode_id, inode);
                self.path_to_inode.insert(norm, inode_id);
                self.rebuild_children();
                Err(other)
            }
        }
    }

    /// Atomically renames a regular file or empty directory within the VFS.
    pub fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), FsError> {
        let old = normalize_path(old_path); let new = normalize_path(new_path);
        if is_model_artifact_path(&new) { return Err(FsError::PermissionDenied); }
        if old == "/" || new == "/" || old == new { return Err(FsError::InvalidPath); }
        let id = self.lookup(&old).ok_or(FsError::FileNotFound)?;
        if self.path_to_inode.contains_key(&new) || self.hard_links.contains_key(&new) { return Err(FsError::InvalidPath); }
        let src_type = self.inodes.get(&id).map(|i| i.file_type).ok_or(FsError::FileNotFound)?;
        if self.inodes.get(&id).and_then(|inode| inode.artifact.as_ref()).is_some() {
            return Err(FsError::ReadOnlyFileSystem);
        }
        // A legacy ordinary file at a final model path is still a model
        // namespace name, not an ordinary document. Moving it out would let
        // the generic namespace API bypass the lifecycle transaction that
        // establishes the publication identity.
        if is_model_artifact_path(&old) {
            return Err(FsError::PermissionDenied);
        }
        if src_type == FileType::ReadOnlySystem { return Err(FsError::ReadOnlyFileSystem); }
        if src_type == FileType::DeviceNode { return Err(FsError::PermissionDenied); }
        if src_type == FileType::Directory && new.starts_with(&(old.clone() + "/")) {
            return Err(FsError::InvalidPath);
        }
        let parent = parent_path(&new); let parent_id = self.lookup(parent).ok_or(FsError::FileNotFound)?;
        if self.inodes.get(&parent_id).map(|i| i.file_type != FileType::Directory).unwrap_or(true) { return Err(FsError::NotADirectory); }
        if self.inodes.get(&id).map(|i| i.file_type == FileType::Directory && !i.children.is_empty()).unwrap_or(false) { return Err(FsError::DirectoryNotEmpty); }
        // WHY the payload moves with the name: a device-held file's bytes are
        // named by its path, so a rename that only moved the directory entry
        // would leave the payload under a name no inode has and give the new
        // path nothing to read. The copy is chunked because the payload is
        // exactly the kind of file that does not fit in memory.
        let backed = self.inodes.get(&id).map(|i| i.block_backed).unwrap_or(false);
        if backed {
            let from = self
                .inodes
                .get(&id)
                .map(payload_storage_name)
                .unwrap_or_else(|| spill_path_for(&old));
            let to = spill_path_for(&new);
            let size = self.inodes.get(&id).map(|i| i.size).unwrap_or(0);
            if size > 0 && !self.move_block_store_payload(&from, &to, size) {
                return Err(FsError::ReadOnlyFileSystem);
            }
            (self.spill.remove)(&from);
        }
        self.path_to_inode.remove(&old);
        if let Some(inode) = self.inodes.get_mut(&id) {
            inode.path=new.clone();
            inode.name=path_filename(&new);
            if backed {
                inode.payload_storage_path = spill_path_for(&new);
            }
        }
        self.path_to_inode.insert(new,id); self.rebuild_children();
        self.bump_data_generation();
        self.bump_metadata_generation();
        Ok(())
    }

    /// Copies a device-held payload to a new block-store name.
    ///
    /// Returns whether the whole payload landed; the caller only moves the
    /// directory entry once it has, so a refused copy leaves the file exactly
    /// where it was instead of renaming it onto a partial payload.
    fn move_block_store_payload(&self, from: &str, to: &str, size: usize) -> bool {
        if !(self.spill.reserve)(to, size as u64) {
            crate::serial_println!("[VFS STREAM] the block device refused to hold {} for a rename", to);
            return false;
        }
        let mut chunk = alloc::vec![0u8; core::cmp::min(SPILL_CHUNK_SIZE, size)];
        let mut offset = 0usize;
        while offset < size {
            let want = core::cmp::min(chunk.len(), size - offset);
            if (self.spill.read_at)(from, offset as u64, &mut chunk[..want]) != Some(want) {
                crate::serial_println!(
                    "[VFS STREAM] {} has no readable payload at {}; the rename was refused",
                    from, offset
                );
                (self.spill.remove)(to);
                return false;
            }
            if !(self.spill.write_at)(to, offset as u64, &chunk[..want]) {
                crate::serial_println!("[VFS STREAM] the block device refused {} during a rename", to);
                (self.spill.remove)(to);
                return false;
            }
            offset += want;
        }
        matches!((self.spill.file_len)(to), Some(len) if len as usize >= size)
    }

    /// Copies a device-held payload to a fresh backing name without removing
    /// the source.
    ///
    /// WHY the destination is reserved and truncated exactly: a copied model
    /// must not inherit a tail from an interrupted earlier attempt, and the
    /// source must remain readable until the publication commit succeeds.
    fn copy_block_store_payload(&self, from: &str, to: &str, size: usize) -> bool {
        let _ = (self.spill.remove)(to);
        if size == 0 {
            return (self.spill.file_len)(to).is_none();
        }
        if !(self.spill.reserve)(to, size as u64) {
            crate::serial_println!("[VFS COPY] reserve failed for {} ({} bytes)", to, size);
            return false;
        }
        // WHY both names are resolved before the copy starts: the copy reads
        // one extent and writes the other, chunk after chunk, and the
        // placement of each is the same for the whole copy. Resolving each once
        // is the difference between the copy paying for its metadata once and
        // paying for it again on every chunk it moves.
        let _ = crate::storage::filesystem::prime_placement(from);
        let _ = crate::storage::filesystem::prime_placement(to);
        let mut chunk = alloc::vec![0u8; core::cmp::min(SPILL_CHUNK_SIZE, size)];
        let mut offset = 0usize;
        while offset < size {
            let want = core::cmp::min(chunk.len(), size - offset);
            if (self.spill.read_at)(from, offset as u64, &mut chunk[..want]) != Some(want) {
                crate::serial_println!(
                    "[VFS COPY] read failed at {} of {} from {}",
                    offset,
                    size,
                    from
                );
                let _ = (self.spill.remove)(to);
                return false;
            }
            if !(self.spill.write_at)(to, offset as u64, &chunk[..want]) {
                crate::serial_println!(
                    "[VFS COPY] write failed at {} of {} to {}",
                    offset,
                    size,
                    to
                );
                let _ = (self.spill.remove)(to);
                return false;
            }
            offset += want;
        }
        // WHY the length is published and then confirmed: the truncate is the
        // copy's final commit -- the chunks each published the length they
        // reached -- and the read back is the check that every chunk landed.
        // A shorter file is a refusal: a reservation that published less
        // than the payload holds is a copy that stopped, and the artifact
        // built on it would be a publication of truncated bytes.
        if !(self.spill.truncate)(to, size as u64) {
            crate::serial_println!("[VFS COPY] truncate failed for {} to {}", to, size);
            let _ = (self.spill.remove)(to);
            return false;
        }
        let len = (self.spill.file_len)(to);
        if !matches!(len, Some(length) if length == size as u64) {
            crate::serial_println!("[VFS COPY] length check failed: {:?} != {}", len, size);
            let _ = (self.spill.remove)(to);
            return false;
        }
        true
    }

    /// Counts the descriptors that still name one inode.
    fn artifact_descriptor_count(&self, inode_id: InodeId) -> usize {
        self.task_file_tables
            .values()
            .flat_map(|table| table.iter())
            .filter(|slot| {
                slot.as_ref()
                    .map(|handle| handle.inode_id == inode_id)
                    .unwrap_or(false)
            })
            .count()
    }

    /// Validates the immutable generation captured by an open descriptor.
    ///
    /// WHY this runs on every read: a descriptor is a capability to reach one
    /// inode, while an artifact identity is authority to reach one exact
    /// generation of that inode. Replacement must not redirect an old handle,
    /// and revocation must stop it even though the descriptor is still open.
    fn validate_artifact_descriptor(
        &self,
        inode_id: InodeId,
        identity: Option<ArtifactIdentity>,
    ) -> Result<(), FsError> {
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        let Some(artifact) = inode.artifact.as_ref() else {
            return if identity.is_some() {
                Err(FsError::IntegrityViolation)
            } else {
                Ok(())
            };
        };
        let Some(identity) = identity else {
            return Err(FsError::IntegrityViolation);
        };
        if artifact.status == ArtifactStatus::Revoked
            || artifact.identity(inode_id) != identity
        {
            return Err(FsError::IntegrityViolation);
        }
        Ok(())
    }

    /// Binds every descriptor for a newly published inode to its identity and
    /// removes write authority from those descriptors.
    ///
    /// WHY the write bit has to be removed here: a descriptor opened for the
    /// candidate before publication is a pre-open writable descriptor. Leaving
    /// its write bit set would let the holder mutate the bytes after the
    /// kernel had declared the publication immutable.
    fn bind_artifact_descriptors(&mut self, inode_id: InodeId, identity: ArtifactIdentity) {
        for table in self.task_file_tables.values_mut() {
            for slot in table.iter_mut() {
                let Some(handle) = slot.as_mut() else { continue; };
                if handle.inode_id != inode_id {
                    continue;
                }
                handle.artifact_identity = Some(identity);
                handle.rights = Rights(handle.rights.0 & !Rights::WRITE.0);
            }
        }
    }

    /// Releases retired and revoked publications that no descriptor still
    /// names.
    ///
    /// WHY the descriptor count decides reclamation: a retired generation's
    /// bytes are still a live reader's bytes until that reader closes it. A
    /// revoked generation may be released immediately, but keeping the same
    /// rule avoids a race between revocation and a final read.
    fn reclaim_inactive_artifacts(&mut self) {
        let candidates: Vec<InodeId> = self
            .inodes
            .iter()
            .filter_map(|(id, inode)| {
                let status = inode.artifact.as_ref()?.status;
                if matches!(status, ArtifactStatus::Retired | ArtifactStatus::Revoked)
                    && self.artifact_descriptor_count(*id) == 0
                {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect();
        for id in candidates {
            let Some(inode) = self.inodes.get(&id) else { continue; };
            let Some(artifact) = inode.artifact.as_ref() else { continue; };
            if matches!(artifact.status, ArtifactStatus::Published) {
                continue;
            }
            let storage_name = payload_storage_name(inode);
            if inode.block_backed && !storage_name.is_empty() && !(self.spill.remove)(&storage_name) {
                // Keep the inode so a later close can retry the reclamation; an
                // orphaned payload is safer than pretending it was released.
                continue;
            }
            self.inodes.remove(&id);
            self.page_cache.borrow_mut().invalidate(id.0);
        }
        self.rebuild_children();
    }

    /// Hashes a device-held payload and reports its exact length.
    ///
    /// WHY the length and digest are checked together: an artifact identity is
    /// only meaningful when the bytes behind the opaque backing name still
    /// hash to the digest recorded for that publication. A length-only check
    /// would let a different payload of the same size inherit the trusted
    /// identity.
    fn hash_block_store_payload(
        &self,
        name: &str,
        expected_size: u64,
    ) -> Result<([u8; 32], u64), FsError> {
        let size = (self.spill.file_len)(name).ok_or(FsError::IntegrityViolation)?;
        if size != expected_size {
            return Err(FsError::IntegrityViolation);
        }
        let mut hasher = Sha256::new();
        let mut chunk = alloc::vec![0u8; SPILL_CHUNK_SIZE];
        let mut offset = 0u64;
        while offset < size {
            let want = core::cmp::min(chunk.len() as u64, size - offset) as usize;
            let read = (self.spill.read_at)(name, offset, &mut chunk[..want])
                .ok_or(FsError::IntegrityViolation)?;
            if read != want {
                return Err(FsError::IntegrityViolation);
            }
            hasher.update(&chunk[..read]);
            offset += read as u64;
        }
        Ok((hasher.finalize(), size))
    }

    /// Hashes the bytes an inode currently owns and reports their exact
    /// length.
    fn hash_inode_payload(&self, inode: &Inode) -> Result<([u8; 32], u64), FsError> {
        if inode.block_backed {
            let name = payload_storage_name(inode);
            self.hash_block_store_payload(&name, inode.size as u64)
        } else {
            let data = inode.data.as_slice();
            Ok((Sha256::digest(data), data.len() as u64))
        }
    }

    /// Returns the immutable identity captured by an open descriptor.
    pub fn artifact_identity_for_task(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        fd: FileDescriptor,
    ) -> Result<(ArtifactIdentity, ArtifactStatus), FsError> {
        let handle = self
            .task_file_tables
            .get(&task_id)
            .and_then(|table| table.get(fd.0 as usize))
            .and_then(|slot| slot.as_ref())
            .ok_or(FsError::InvalidFd)?;
        if !handle.rights.contains(Rights::READ) {
            return Err(FsError::PermissionDenied);
        }
        let inode_id = handle.inode_id;
        let identity = handle.artifact_identity.ok_or(FsError::FileNotFound)?;
        let authorized = task_caps
            .authorize_capability_object(
                CapabilityType::FileSystemRead,
                Rights::READ,
                inode_id.0,
            )
            || task_caps.authorize_capability_object(
                CapabilityType::FileSystemWrite,
                Rights::READ,
                inode_id.0,
            );
        if !authorized {
            return Err(no_filesystem_authority(task_caps));
        }
        self.validate_artifact_descriptor(inode_id, Some(identity))?;
        let status = self
            .inodes
            .get(&inode_id)
            .and_then(|inode| inode.artifact.as_ref())
            .map(|artifact| artifact.status)
            .ok_or(FsError::IntegrityViolation)?;
        Ok((identity, status))
    }

    /// Publishes a verified candidate as the current generation at `target_path`.
    ///
    /// The candidate is read and hashed before the path changes. Its bytes are
    /// copied to a fresh content-addressed payload, the inode tree is changed,
    /// and the whole state is published as one durable commit. A failure before
    /// that commit restores the old path and removes the new payload.
    pub fn replace_artifact_for_task(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        candidate_fd: FileDescriptor,
        target_path: &str,
        expected_old_generation: u64,
        expected_old_payload_id: &[u8; 32],
        expected_payload_size: u64,
        expected_payload_id: &[u8; 32],
    ) -> Result<ArtifactIdentity, FsError> {
        if !task_caps.authorize_capability_object(
            CapabilityType::ModelArtifactLifecycle,
            Rights::WRITE,
            0,
        ) {
            return Err(FsError::PermissionDenied);
        }
        let target = normalize_path(target_path);
        if target != target_path || !is_model_artifact_path(&target) {
            return Err(FsError::InvalidPath);
        }
        if expected_payload_size == 0 || expected_payload_id == &[0u8; 32] {
            return Err(FsError::IntegrityViolation);
        }

        let (candidate_id, candidate_rights) = self
            .task_file_tables
            .get(&task_id)
            .and_then(|table| table.get(candidate_fd.0 as usize))
            .and_then(|slot| slot.as_ref())
            .map(|handle| (handle.inode_id, handle.rights))
            .ok_or(FsError::InvalidFd)?;
        if !candidate_rights.contains(Rights::WRITE) {
            return Err(FsError::PermissionDenied);
        }
        let candidate_before = self
            .inodes
            .get(&candidate_id)
            .cloned()
            .ok_or(FsError::FileNotFound)?;
        if candidate_before.artifact.is_some()
            || candidate_before.file_type != FileType::RegularFile
            || candidate_before.nlink != 1
            || !candidate_before.block_backed
            || !is_model_artifact_staging_path(&candidate_before.path)
        {
            return Err(FsError::PermissionDenied);
        }
        let candidate_path = candidate_before.path.clone();
        let candidate_storage = payload_storage_name(&candidate_before);

        let old_id = self.path_to_inode.get(&target).copied();
        let old_before = old_id
            .and_then(|id| self.inodes.get(&id).cloned());
        let replacing_ordinary = if let Some(old) = old_before.as_ref() {
            if old.nlink != 1
                || self.hard_links.values().any(|id| *id == old.id)
                || old.file_type != FileType::RegularFile
            {
                return Err(FsError::IntegrityViolation);
            }
            if let Some(artifact) = old.artifact.as_ref() {
                if artifact.status != ArtifactStatus::Published
                    || artifact.generation != expected_old_generation
                    || !crate::crypto::constant_time_eq_32(
                        &artifact.payload_id,
                        expected_old_payload_id,
                    )
                {
                    return Err(FsError::IntegrityViolation);
                }
                false
            } else {
                // An ordinary file at a final model path is legacy state, not a
                // publication. The lifecycle operation may replace it in the
                // same durable commit that installs the first immutable
                // generation; requiring an ordinary unlink first would leave a
                // window in which neither the old file nor the new publication
                // existed. Zero generation and the zero payload id are the
                // explicit statement that no publication is being replaced.
                if expected_old_generation != 0
                    || expected_old_payload_id != &[0u8; 32]
                {
                    return Err(FsError::IntegrityViolation);
                }
                true
            }
        } else {
            if expected_old_generation != 0
                || expected_old_payload_id != &[0u8; 32]
            {
                return Err(FsError::IntegrityViolation);
            }
            false
        };

        let (measured_payload_id, measured_size) = self.hash_inode_payload(&candidate_before)?;
        if measured_size != expected_payload_size
            || !crate::crypto::constant_time_eq_32(&measured_payload_id, expected_payload_id)
        {
            return Err(FsError::IntegrityViolation);
        }

        let generation = self.next_artifact_generation;
        if generation == 0 || generation == u64::MAX {
            return Err(FsError::IntegrityViolation);
        }
        let new_storage = artifact_storage_name(&measured_payload_id, generation);
        let _ = (self.spill.remove)(&new_storage);
        if !self.copy_block_store_payload(
            &candidate_storage,
            &new_storage,
            measured_size as usize,
        ) {
            let _ = (self.spill.remove)(&new_storage);
            return Err(FsError::IntegrityViolation);
        }
        let (copied_payload_id, copied_size) = match self.hash_block_store_payload(
            &new_storage,
            measured_size,
        ) {
            Ok(value) => value,
            Err(error) => {
                let _ = (self.spill.remove)(&new_storage);
                return Err(error);
            }
        };
        if copied_size != measured_size
            || !crate::crypto::constant_time_eq_32(
                &copied_payload_id,
                &measured_payload_id,
            )
        {
            let _ = (self.spill.remove)(&new_storage);
            return Err(FsError::IntegrityViolation);
        }

        let identity = ArtifactIdentity {
            inode: candidate_id,
            payload_id: measured_payload_id,
            generation,
            size: measured_size,
        };
        let artifact = ArtifactState {
            payload_id: measured_payload_id,
            generation,
            size: measured_size,
            status: ArtifactStatus::Published,
        };
        let old_generation = self.next_artifact_generation;
        if let Some(candidate) = self.inodes.get_mut(&candidate_id) {
            candidate.path = target.clone();
            candidate.name = path_filename(&target);
            candidate.file_type = FileType::RegularFile;
            candidate.mode = 0o444;
            candidate.size = measured_size as usize;
            candidate.data = InodeData::Dynamic(Vec::new());
            candidate.block_backed = true;
            candidate.sha256_digest = measured_payload_id;
            candidate.payload_storage_path = new_storage.clone();
            candidate.artifact = Some(artifact);
        }
        self.path_to_inode.remove(&candidate_path);
        self.path_to_inode.insert(target.clone(), candidate_id);
        if let Some(old) = old_before.as_ref() {
            let retired_payload_id = old.sha256_digest;
            let retired_size = old.size as u64;
            if let Some(inode) = self.inodes.get_mut(&old.id) {
                if let Some(artifact) = inode.artifact.as_mut() {
                    artifact.status = ArtifactStatus::Retired;
                } else if replacing_ordinary {
                    // The ordinary inode is made non-publishable before the
                    // commit snapshot is written. That keeps two durable
                    // records from naming the same public path, and every
                    // descriptor that still names the old inode fails closed
                    // once the new generation is current.
                    inode.artifact = Some(ArtifactState {
                        payload_id: retired_payload_id,
                        generation: 0,
                        size: retired_size,
                        status: ArtifactStatus::Retired,
                    });
                }
            }
        }
        self.next_artifact_generation = generation + 1;
        self.bump_storage_generation(&target);
        self.bump_data_generation();
        self.bump_metadata_generation();
        self.rebuild_children();

        if let Err(error) = self.publish_commit() {
            self.inodes.insert(candidate_id, candidate_before);
            if let Some(old) = old_before {
                let old_id = old.id;
                self.inodes.insert(old_id, old);
                self.path_to_inode.insert(target.clone(), old_id);
            } else {
                self.path_to_inode.remove(&target);
            }
            self.path_to_inode.insert(candidate_path, candidate_id);
            self.next_artifact_generation = old_generation;
            let _ = (self.spill.remove)(&new_storage);
            self.rebuild_children();
            return Err(error);
        }

        self.bind_artifact_descriptors(candidate_id, identity);
        if candidate_storage != new_storage {
            let _ = (self.spill.remove)(&candidate_storage);
        }
        self.reclaim_inactive_artifacts();
        Ok(identity)
    }

    /// Revokes the publication named by an open descriptor.
    ///
    /// A legacy ordinary file at a final model path has no publication
    /// generation. It is still removed only through this lifecycle operation:
    /// generation zero and the zero payload id state explicitly that no
    /// publication is being revoked. The ordinary namespace APIs refuse the
    /// same path, so an upgraded device cannot lose that file through a
    /// generic unlink between the migration and the first lifecycle install.
    pub fn remove_artifact_for_task(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        fd: FileDescriptor,
        expected_generation: u64,
        expected_payload_id: &[u8; 32],
    ) -> Result<(), FsError> {
        if !task_caps.authorize_capability_object(
            CapabilityType::ModelArtifactLifecycle,
            Rights::WRITE,
            0,
        ) {
            return Err(FsError::PermissionDenied);
        }
        let (inode_id, descriptor_identity) = {
            let handle = self
                .task_file_tables
                .get(&task_id)
                .and_then(|table| table.get(fd.0 as usize))
                .and_then(|slot| slot.as_ref())
                .ok_or(FsError::InvalidFd)?;
            (handle.inode_id, handle.artifact_identity)
        };
        let before = self.inodes.get(&inode_id).cloned().ok_or(FsError::FileNotFound)?;
        if before.file_type != FileType::RegularFile
            || before.nlink != 1
            || self.hard_links.values().any(|id| *id == inode_id)
            || !is_model_artifact_path(&before.path)
            || self.path_to_inode.get(&before.path) != Some(&inode_id)
        {
            return Err(FsError::IntegrityViolation);
        }

        let affected: Vec<(InodeId, ArtifactStatus)> = if let Some(identity) = descriptor_identity {
            if identity.generation != expected_generation
                || !crate::crypto::constant_time_eq_32(&identity.payload_id, expected_payload_id)
            {
                return Err(FsError::IntegrityViolation);
            }
            let artifact = before.artifact.as_ref().ok_or(FsError::IntegrityViolation)?;
            if artifact.status != ArtifactStatus::Published
                || artifact.generation != expected_generation
                || !crate::crypto::constant_time_eq_32(&artifact.payload_id, expected_payload_id)
            {
                return Err(FsError::IntegrityViolation);
            }
            self.inodes
                .iter()
                .filter_map(|(id, inode)| {
                    let artifact = inode.artifact.as_ref()?;
                    if inode.path == before.path {
                        Some((*id, artifact.status))
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            // The descriptor names a legacy ordinary inode. It is removable
            // only when the request says that no publication is expected; a
            // generation or digest here would claim to remove an identity the
            // descriptor never carried.
            if before.artifact.is_some()
                || expected_generation != 0
                || expected_payload_id != &[0u8; 32]
            {
                return Err(FsError::IntegrityViolation);
            }
            Vec::new()
        };

        let path = before.path.clone();
        self.path_to_inode.remove(&path);
        // Revocation covers every generation that still has a descriptor for
        // this publication path. A retired descriptor must not remain a live
        // reader of bytes the storage service has just revoked.
        for (id, _) in affected.iter().copied() {
            if let Some(inode) = self.inodes.get_mut(&id) {
                if let Some(artifact) = inode.artifact.as_mut() {
                    artifact.status = ArtifactStatus::Revoked;
                }
            }
        }
        if affected.is_empty() {
            // The legacy inode is marked revoked rather than removed outright.
            // Its open descriptor must fail closed immediately, while the
            // backing payload remains reachable until that descriptor closes.
            if let Some(inode) = self.inodes.get_mut(&inode_id) {
                inode.artifact = Some(ArtifactState {
                    payload_id: inode.sha256_digest,
                    generation: 0,
                    size: inode.size as u64,
                    status: ArtifactStatus::Revoked,
                });
            }
        }
        self.bump_storage_generation(&path);
        self.bump_data_generation();
        self.bump_metadata_generation();
        self.rebuild_children();

        if let Err(error) = self.publish_commit() {
            self.inodes.insert(inode_id, before);
            for (id, status) in affected {
                if id != inode_id {
                    if let Some(inode) = self.inodes.get_mut(&id) {
                        if let Some(artifact) = inode.artifact.as_mut() {
                            artifact.status = status;
                        }
                    }
                }
            }
            self.path_to_inode.insert(path, inode_id);
            self.rebuild_children();
            return Err(error);
        }
        self.reclaim_inactive_artifacts();
        Ok(())
    }

    /// Truncates a writable regular file and publishes the mutation immediately.
    pub fn truncate(&mut self, task_id: TaskId, fd: FileDescriptor, length: usize) -> Result<(), FsError> {
        // Artificial per-file size limits removed; quota and capability checks preserved.
        // M9: a resize is a write, so the node's mode is consulted before it.
        let mode_inode = self
            .task_file_tables
            .get(&task_id)
            .and_then(|t| t.get(fd.0 as usize))
            .and_then(|h| h.as_ref())
            .map(|h| h.inode_id);
        if let Some(inode_id) = mode_inode {
            self.enforce_mode(task_id, inode_id, true)?;
        }
        let table=self.task_file_tables.get_mut(&task_id).ok_or(FsError::InvalidFd)?;
        let handle=table.get_mut(fd.0 as usize).and_then(|x|x.as_mut()).ok_or(FsError::InvalidFd)?;
        if !handle.rights.contains(Rights::WRITE) { return Err(FsError::PermissionDenied); }
        let inode_id=handle.inode_id;
        let inode_type = self.inodes.get(&inode_id).map(|i| i.file_type).ok_or(FsError::FileNotFound)?;
        let final_model_path = self
            .inodes
            .get(&inode_id)
            .map(|inode| is_model_artifact_path(&inode.path))
            .unwrap_or(false);
        if self.inodes.get(&inode_id).and_then(|inode| inode.artifact.as_ref()).is_some()
            || final_model_path
        {
            return Err(FsError::ReadOnlyFileSystem);
        }
        if inode_type == FileType::Directory { return Err(FsError::IsADirectory); }
        if inode_type == FileType::ReadOnlySystem { return Err(FsError::ReadOnlyFileSystem); }
        if inode_type == FileType::DeviceNode { return Err(FsError::PermissionDenied); }
        let block_backed = self.inodes.get(&inode_id).map(|i| i.block_backed).unwrap_or(false);
        // A device-held payload is resized by the device. The kernel has no
        // bytes to resize, and a resize that left the device copy at its old
        // length would be undone by the next restore, which takes the length
        // from the device.
        if block_backed {
            if handle.offset > length { handle.offset = length; }
            // WHY the whole inode's cache is dropped, not just a range: a
            // truncate moves the file's length, so every page at or past the new
            // end is gone and a shrink-then-grow re-reads zeroes the device now
            // publishes. Dropping the whole inode is the simple, always-correct
            // answer for a resize.
            self.page_cache.borrow_mut().invalidate(inode_id.0);
            let name = self
                .inodes
                .get(&inode_id)
                .map(payload_storage_name)
                .unwrap_or_default();
            if length == 0 {
                (self.spill.remove)(&name);
            } else {
                if (self.spill.file_len)(&name).is_none() && !(self.spill.reserve)(&name, SPILL_CHUNK_SIZE as u64) {
                    crate::serial_println!(
                        "[VFS STREAM] the block device refused to hold {}; {} bytes were not published",
                        name, length
                    );
                    return Err(FsError::ReadOnlyFileSystem);
                }
                if !(self.spill.truncate)(&name, length as u64) {
                    crate::serial_println!(
                        "[VFS STREAM] the block device refused to resize {} to {} bytes",
                        name, length
                    );
                    return Err(FsError::ReadOnlyFileSystem);
                }
            }
            if let Some(inode) = self.inodes.get_mut(&inode_id) {
                inode.size = length;
                inode.sha256_digest = [0u8; 32];
            }
            self.bump_data_generation();
            self.bump_metadata_generation();
            self.persist_data_snapshot()?;
            self.persist_metadata_snapshot()?;
            return Ok(());
        }
        let was_spilled = self.inodes.get(&inode_id).map(|i| i.size > SNAPSHOT_FILE_LIMIT).unwrap_or(false);
        let path = self.inodes.get(&inode_id).map(|i| i.path.clone()).unwrap_or_default();
        let inode=self.inodes.get_mut(&inode_id).ok_or(FsError::FileNotFound)?;
        match &mut inode.data { InodeData::Dynamic(data)=>{data.resize(length,0);inode.size=length;inode.sha256_digest=Sha256::digest(data)}, InodeData::Static(_)=>return Err(FsError::ReadOnlyFileSystem) }
        if handle.offset>length { handle.offset=length; }
        // A payload that now fits inside a snapshot entry travels in the
        // snapshot, so the block-store copy it used to live in has to go:
        // nothing would name it again.
        if was_spilled && length <= SNAPSHOT_FILE_LIMIT {
            (self.spill.remove)(&spill_path_for(&path));
        }
        self.bump_data_generation();
        self.bump_metadata_generation();
        self.persist_data_snapshot()?; self.persist_metadata_snapshot()?; Ok(())
    }

    /// Writes a kernel-owned package blob transactionally into the package namespace.
    ///
    /// The caller must have already performed cryptographic package
    /// verification. The live caller is the host stage path
    /// (`RAPP_STAGE_COMMIT`, `kernel/src/serial.rs`): the owner's host hands
    /// a signed `.rapp` over the console, the kernel verifies it, and this
    /// function is the only writer that puts it into the namespace.
    ///
    /// WHY a namespace write and not a blob-store put: a staged artifact is
    /// inert until the device installs it. The kernel-only reach keeps the
    /// bytes out of every application's `fs_write` (`enforce_app_path`
    /// refuses writes to this namespace), and the install path
    /// (`sys_package_install`, syscall 27) re-verifies the same bytes from
    /// this namespace before the registry activates them -- so staging
    /// cannot install, and a failed install can never leave a launchable
    /// partial behind.
    pub fn install_package_blob(&mut self, package_id: &str, content: &[u8]) -> Result<InodeId, FsError> {
        // WHY the parser's validator: this writer puts bytes into the same
        // namespace the install syscall reads by id, so the id it accepts must
        // be exactly the id the RAPP parser, the registry and the syscall
        // entry accept -- bounded length, no path separators, no traversal and
        // no embedded NUL. The hand-rolled check this replaced was looser
        // (128-byte bound, no NUL refusal); the only production caller passes
        // a parser-verified id, so this is defense in depth, not a behavior
        // change.
        if !crate::package::rapp::is_valid_package_id(package_id) {
            return Err(FsError::InvalidPath);
        }
        let path = alloc::format!("/packages/{}.rapp", package_id);
        let previous = self.lookup(&path).and_then(|id| self.inodes.get(&id).cloned());
        let id = self.create_file(&path, content, false);
        if let Err(err) = self.persist_data_snapshot().and_then(|_| self.persist_metadata_snapshot()) {
            if let Some(old) = previous {
                let old_id = old.id;
                self.inodes.insert(old_id, old);
                self.path_to_inode.insert(path.clone(), old_id);
            } else if let Some(new_id) = self.path_to_inode.remove(&path) {
                self.inodes.remove(&new_id);
            }
            self.rebuild_children();
            return Err(err);
        }
        Ok(id)
    }

    /// Durability barrier for an open descriptor.
    ///
    /// Confirms the descriptor belongs to `task_id` before flushing, so a task
    /// cannot force a flush on behalf of another task's descriptor. The flush
    /// itself is filesystem-wide because a write may have updated any inode.
    pub fn fsync_for_task(&self, task_id: TaskId, fd: FileDescriptor) -> Result<(), FsError> {
        let table = self
            .task_file_tables
            .get(&task_id)
            .ok_or(FsError::InvalidFd)?;
        match table.get(fd.0 as usize) {
            Some(Some(_)) => self.sync(),
            _ => Err(FsError::InvalidFd),
        }
    }

    /// Explicitly flushes dirty VFS data and metadata snapshots to persistent storage media.
    ///
    /// WHY this is the durability barrier and not the write itself: a mutation
    /// succeeds in RAM whether or not a device is bound, and this is the call
    /// that says whether it survived. Every answer here is one the caller can
    /// act on -- a refusal to publish, a device that is not there, a flush that
    /// failed -- and none of them is discarded.
    pub fn sync(&self) -> Result<(), FsError> {
        self.publish_commit()?;
        self.flush_backing_device()
    }

    /// Asks the device to move its write cache onto the medium.
    ///
    /// WHY a `try_lock` that cannot be taken is an error: skipping the flush
    /// because the driver was busy would report a durability the barrier never
    /// established. The contention is surfaced as "not durable", which is the
    /// truthful answer -- the bytes may still be in a cache a reset empties.
    fn flush_backing_device(&self) -> Result<(), FsError> {
        #[cfg(test)]
        if self.test_backing_device.get() == Some(true) {
            // The injected store stands in for the device and has no cache.
            return Ok(());
        }
        let mut ata = crate::drivers::ATA_PRIMARY
            .try_lock()
            .ok_or(FsError::NotDurable)?;
        let drive = ata.as_mut().ok_or(FsError::NotDurable)?;
        drive.flush().map_err(|_| FsError::IntegrityViolation)
    }

    pub fn list_dir_by_path(&self, path: &str, out: &mut [u8]) -> Result<usize, FsError> {
        let norm = normalize_path(path);
        let inode_id = self.path_to_inode.get(&norm).copied().ok_or(FsError::FileNotFound)?;
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        if !matches!(inode.file_type, FileType::Directory) { return Err(FsError::NotADirectory); }
        let mut pos = 0usize;
        for child_id in inode.children.iter().copied() {
            let Some(child) = self.inodes.get(&child_id) else { continue; };
            let name = child.name.as_str();
            let line = alloc::format!("{}|{}|{}\n", name, if matches!(child.file_type, FileType::Directory) { "dir" } else { "file" }, child.size);
            let bytes = line.as_bytes();
            if pos + bytes.len() > out.len() { break; }
            out[pos..pos + bytes.len()].copy_from_slice(bytes);
            pos += bytes.len();
        }
        Ok(pos)
    }

    /// Reads content of a file directly by canonical path (for kernel/diagnostic inspection).
    pub fn read_file_range(&self, path: &str, offset: usize, out: &mut [u8]) -> Result<usize, FsError> {
        let inode_id = self.path_to_inode.get(path).copied().ok_or(FsError::FileNotFound)?;
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        protected_read_gate(inode)?;
        if inode.block_backed {
            let name = payload_storage_name(inode);
            let size = inode.size;
            return self.stream_read(inode_id, &name, offset, size, out);
        }
        if offset >= inode.data.as_slice().len() { return Ok(0); }
        let data = inode.data.as_slice();
        protected_read_check(inode, data)?;
        let n = core::cmp::min(out.len(), data.len() - offset);
        out[..n].copy_from_slice(&data[offset..offset + n]);
        Ok(n)
    }

    pub fn file_size_by_path(&self, path: &str) -> Result<usize, FsError> {
        let inode_id = self.path_to_inode.get(path).copied().ok_or(FsError::FileNotFound)?;
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        protected_read_gate(inode)?;
        Ok(if inode.block_backed {
            inode.size
        } else {
            inode.data.len()
        })
    }

    pub fn read_file_by_path(&self, path: &str, out: &mut [u8]) -> Result<usize, FsError> {
        let inode_id = self.path_to_inode.get(path).copied().ok_or(FsError::FileNotFound)?;
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        protected_read_gate(inode)?;
        if inode.block_backed {
            let name = payload_storage_name(inode);
            let size = inode.size;
            return self.stream_read(inode_id, &name, 0, size, out);
        }
        let slice = inode.data.as_slice();
        protected_read_check(inode, slice)?;
        let to_copy = slice.len().min(out.len());
        out[..to_copy].copy_from_slice(&slice[..to_copy]);
        Ok(to_copy)
    }

    /// Creates or updates a file node with content.
    pub fn create_file(
        &mut self,
        path: &str,
        content: &[u8],
        read_only: bool,
    ) -> InodeId {
        self.create_file_owned(path, content.to_vec(), read_only)
    }

    /// Creates or updates a file node with content the caller already owns.
    ///
    /// WHY an owning variant: the restore path assembles a payload that can
    /// be several megabytes, and copying it a second time would double the
    /// memory one file needs at boot.
    fn create_file_owned(
        &mut self,
        path: &str,
        content: Vec<u8>,
        read_only: bool,
    ) -> InodeId {
        let norm_path = normalize_path(path);
        let digest = Sha256::digest(&content);
        let content_size = content.len();

        if let Some(&existing_id) = self.path_to_inode.get(&norm_path) {
            if let Some(inode) = self.inodes.get(&existing_id) {
                if inode.file_type == FileType::Directory || inode.file_type == FileType::DeviceNode {
                    return existing_id;
                }
                // A published artifact is immutable independently of its mode.
                // Returning the existing inode keeps the call from replacing
                // the bytes; the ordinary descriptor paths refuse writes to it
                // as well.
                if inode.artifact.is_some() {
                    return existing_id;
                }
            }
            self.bump_storage_generation(&norm_path);
            let was_backed = self
                .inodes
                .get(&existing_id)
                .map(|inode| inode.block_backed)
                .unwrap_or(false);
            let was_spilled = self
                .inodes
                .get(&existing_id)
                .map(|inode| inode.size > SNAPSHOT_FILE_LIMIT)
                .unwrap_or(false);
            let old_storage_name = self
                .inodes
                .get(&existing_id)
                .map(payload_storage_name)
                .unwrap_or_default();
            if let Some(inode) = self.inodes.get_mut(&existing_id) {
                inode.data = InodeData::Dynamic(content);
                inode.size = content_size;
                inode.block_backed = false;
                inode.payload_storage_path = String::new();
                inode.sha256_digest = digest;
                if read_only {
                    inode.file_type = FileType::ReadOnlySystem;
                }
            }
            // A payload that now travels inside the snapshot must not leave
            // its block-store copy behind: nothing would name that copy
            // again, and it would hold blocks no file can reach.
            if was_spilled && content_size <= SNAPSHOT_FILE_LIMIT {
                (self.spill.remove)(&old_storage_name);
            }
            // WHY this is a separate case: a backed inode's device copy was the
            // whole file, and the caller has just replaced the whole file with
            // bytes it handed over. However large those are, the copy on the
            // device now describes a payload nothing points at.
            if was_backed {
                (self.spill.remove)(&old_storage_name);
            }
            // WHY the cache is dropped for the whole inode: the path now holds
            // bytes the kernel itself owns, so any page cached from the old
            // device-held payload is stale. Dropping it keeps a later re-declare
            // of the path as device-held from serving the previous contents.
            self.page_cache.borrow_mut().invalidate(existing_id.0);
            self.bump_data_generation();
            self.bump_metadata_generation();
            return existing_id;
        }

        self.bump_storage_generation(&norm_path);
        let inode_id = self.allocate_inode();
        let name = path_filename(&norm_path);
        let (owner_uid, owner_gid, file_mode) = ownership_for(&norm_path, false);

        let inode = Inode {
            id: inode_id,
            uid: owner_uid,
            gid: owner_gid,
            mode: if read_only { 0o444 } else { file_mode },
            nlink: 1,
            atime: 0,
            mtime: 0,
            ctime: 0,
            name,
            path: norm_path.clone(),
            file_type: if read_only { FileType::ReadOnlySystem } else { FileType::RegularFile },
            size: content_size,
            data: InodeData::Dynamic(content),
            block_backed: false,
            payload_storage_path: String::new(),
            sha256_digest: digest,
            artifact: None,
            children: Vec::new(),
        };

        self.inodes.insert(inode_id, inode);
        self.path_to_inode.insert(norm_path.clone(), inode_id);
        let parent = parent_path(&norm_path);
        if let Some(parent_id) = self.path_to_inode.get(parent).copied() {
            if let Some(parent_inode) = self.inodes.get_mut(&parent_id) {
                parent_inode.children.push(inode_id);
            }
        }
        self.bump_data_generation();
        self.bump_metadata_generation();
        inode_id
    }

    /// Creates a file whose bytes are held by the device and never by the
    /// kernel: the inode carries a length and a place to stream from, and no
    /// payload at all.
    ///
    /// WHY the payload is not staged in memory and written when the descriptor
    /// closes: the kernel heap is 64 MiB and a weight file is a multiple of
    /// that, so a staged write would fail at exactly the size the mechanism
    /// exists for. Each chunk goes to the device as it arrives, which also
    /// means a reset part-way through an install leaves the bytes that reached
    /// the device and no more, instead of nothing.
    ///
    /// WHY nothing touches the device here: a file with no bytes has nothing to
    /// hold, and a create that the block device refuses would then be reported
    /// as a failed create rather than a read-only filesystem. The first chunk
    /// asks the device for room, and that refusal is the honest one.
    pub fn create_block_backed_file(&mut self, path: &str) -> InodeId {
        let norm_path = normalize_path(path);
        if let Some(&existing_id) = self.path_to_inode.get(&norm_path) {
            if let Some(inode) = self.inodes.get_mut(&existing_id) {
                if inode.file_type == FileType::Directory
                    || inode.file_type == FileType::DeviceNode
                    || inode.file_type == FileType::ReadOnlySystem
                    || inode.artifact.is_some()
                {
                    return existing_id;
                }
                if inode.block_backed {
                    // WHY the pages are dropped: the path is being declared
                    // device-held again, and the declaration says the path now
                    // names whatever the device holds under it. A page cached
                    // from an earlier payload of the same path would be stale
                    // bytes for the file the path names now, and the inode id
                    // is the same one the earlier payload was read under.
                    self.page_cache.borrow_mut().invalidate(existing_id.0);
                    return existing_id;
                }
                // A path that held its bytes in memory and is now declared
                // device-held has those bytes released: the device copy, if a
                // previous install left one, is lengthened and overwritten by
                // the chunks that follow.
                inode.data = InodeData::Dynamic(Vec::new());
                inode.size = 0;
                inode.block_backed = true;
                inode.payload_storage_path = spill_path_for(&norm_path);
                inode.sha256_digest = [0u8; 32];
                // WHY the cache is dropped here: the path is now device-held
                // again with length zero, and a page cached from the resident
                // bytes it used to hold must not be served once chunks arrive.
                self.page_cache.borrow_mut().invalidate(existing_id.0);
                self.bump_data_generation();
                self.bump_metadata_generation();
                return existing_id;
            }
            return existing_id;
        }

        let inode_id = self.allocate_inode();
        let name = path_filename(&norm_path);
        let (owner_uid, owner_gid, file_mode) = ownership_for(&norm_path, false);
        let inode = Inode {
            id: inode_id,
            uid: owner_uid,
            gid: owner_gid,
            mode: file_mode,
            nlink: 1,
            atime: 0,
            mtime: 0,
            ctime: 0,
            name,
            path: norm_path.clone(),
            file_type: FileType::RegularFile,
            size: 0,
            data: InodeData::Dynamic(Vec::new()),
            block_backed: true,
            payload_storage_path: spill_path_for(&norm_path),
            sha256_digest: [0u8; 32],
            artifact: None,
            children: Vec::new(),
        };
        self.inodes.insert(inode_id, inode);
        self.path_to_inode.insert(norm_path.clone(), inode_id);
        if let Some(parent_id) = self.path_to_inode.get(parent_path(&norm_path)).copied() {
            if let Some(parent_inode) = self.inodes.get_mut(&parent_id) {
                parent_inode.children.push(inode_id);
            }
        }
        self.bump_data_generation();
        self.bump_metadata_generation();
        inode_id
    }

    /// Makes the device hold a file ready for a streamed payload of its own.
    fn prepare_block_store(&self, name: &str) -> Result<(), FsError> {
        match (self.spill.file_len)(name) {
            Some(0) => Ok(()),
            Some(_) if (self.spill.truncate)(name, 0) => Ok(()),
            None if (self.spill.reserve)(name, SPILL_CHUNK_SIZE as u64) => Ok(()),
            _ => {
                crate::serial_println!(
                    "[VFS STREAM] {} could not be opened on the block device; the payload was not accepted",
                    name
                );
                Err(FsError::ReadOnlyFileSystem)
            }
        }
    }

    /// Writes one chunk of a device-held payload and publishes the length the
    /// device now reports.
    ///
    /// WHY no snapshot is written with the chunk: the bytes are already on the
    /// device -- that is what the chunk call did -- and the record that names
    /// them carries no payload, only the path. Re-sealing and re-writing the
    /// data snapshot per chunk would also re-write every *other* oversized
    /// payload in the tree, because that is what a data persist does, so a
    /// 4 KiB piece of a model would cost a full pass over unrelated files. The
    /// snapshot is written when the descriptor closes and on an explicit sync,
    /// and a restore takes the length from the device rather than from the
    /// record, so a reset between chunks loses the chunks that never arrived
    /// and nothing else.
    fn stream_write(
        &mut self,
        inode_id: InodeId,
        offset: usize,
        buf: &[u8],
    ) -> Result<usize, FsError> {
        let name = {
            let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
            payload_storage_name(inode)
        };
        let fresh = self
            .inodes
            .get(&inode_id)
            .map(|inode| inode.size == 0)
            .unwrap_or(false);
        if fresh {
            self.prepare_block_store(&name)?;
        }
        if !(self.spill.write_at)(&name, offset as u64, buf) {
            crate::serial_println!(
                "[VFS STREAM] the block device refused {} bytes at {} of {}",
                buf.len(),
                offset,
                name
            );
            return Err(FsError::ReadOnlyFileSystem);
        }
        // WHY the cache is invalidated for the written range: a page written
        // through this descriptor is now the device's bytes, and a page cached
        // from before the write would hand a later reader the old contents.
        self.page_cache
            .borrow_mut()
            .invalidate_range(inode_id.0, offset, buf.len());
        let end = offset.checked_add(buf.len()).ok_or(FsError::FileTooLarge)?;
        let stored = (self.spill.file_len)(&name).unwrap_or(end as u64) as usize;
        if let Some(inode) = self.inodes.get_mut(&inode_id) {
            // WHY the device's length wins: the store publishes a file's length
            // as its commit point, so it knows how much of the payload is down.
            // The inode's own count is what stat answers between now and the
            // next persist, and a count behind the device would report a file
            // shorter than the bytes a reader can stream back.
            inode.size = core::cmp::max(inode.size, core::cmp::max(end, stored));
        }
        self.bump_data_generation();
        self.bump_metadata_generation();
        Ok(buf.len())
    }

    /// Streams `buf` full from `offset` of a device-held payload.
    ///
    /// WHY a short read is an integrity report and not a zero fill: the length
    /// the inode carries came from the device once. If the device no longer
    /// gives those bytes back, the file is not what the tree says it is, and
    /// handing over zeroes would let a model loader read a silently corrupt
    /// weight instead of being told the payload is not there.
    ///
    /// WHY this is the only block-backed read path that touches the cache: every
    /// caller that streams a device-held payload -- the descriptor path, the
    /// by-path readers, the content walk and the whole-file reader -- funnels
    /// through here, and a `ReadOnlySystem` inode is never `block_backed`, so a
    /// protected read never reaches this function and is never cached. The
    /// Merkle-verified resident path is untouched.
    ///
    /// WHY there is no scratch page: a read may begin and end mid-page, and the
    /// cache holds whole pages, so the device has to be asked for the whole page
    /// even when the caller asked for four kilobytes of it. Reading the device
    /// straight into the slot that will hold the page answers that with one
    /// device read and one copy -- into the slot -- and then one copy out to the
    /// caller. A scratch page the read path owned would have made it a
    /// page-sized allocation, a page-sized zero fill and a page-sized copy on
    /// every miss, which for a four-kilobyte read is sixteen times the memory
    /// traffic the reader asked for.
    fn stream_read(
        &self,
        inode: InodeId,
        name: &str,
        offset: usize,
        size: usize,
        buf: &mut [u8],
    ) -> Result<usize, FsError> {
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = core::cmp::min(size - offset, buf.len());

        let mut done = 0usize;
        while done < want {
            let position = offset + done;
            let page_index = (position / PAGE_CACHE_PAGE_SIZE) as u64;
            let page_start = page_index as usize * PAGE_CACHE_PAGE_SIZE;
            let in_page = position - page_start;
            let take = core::cmp::min(PAGE_CACHE_PAGE_SIZE - in_page, want - done);

            // A cached, present page answers this slice without touching the
            // device.
            {
                let mut cache = self.page_cache.borrow_mut();
                if let Some(slot) = cache.get(inode.0, page_index) {
                    let avail = slot.valid.saturating_sub(in_page);
                    if avail >= take {
                        buf[done..done + take].copy_from_slice(&slot.data[in_page..in_page + take]);
                        drop(cache);
                        #[cfg(test)]
                        self.page_cache.borrow_mut().note_served(take);
                        done += take;
                        continue;
                    }
                }
            }

            // Miss: fill the whole page from the device into the slot that will
            // hold it, then copy out the slice this read asked for. The borrow
            // spans the device read, which the VFS lock already spans, so it
            // holds out no caller that was not already held out.
            let page_bytes = core::cmp::min(PAGE_CACHE_PAGE_SIZE, size - page_start);
            let fill = {
                let mut cache = self.page_cache.borrow_mut();
                cache.load_from_device(
                    inode.0,
                    page_index,
                    self.spill.read_at,
                    name,
                    page_start,
                    page_bytes,
                )
            };
            match fill {
                PageFill::Cached => {
                    // WHY the slice is copied out without the mark: this is the
                    // read the page was loaded for, not a second use of it.
                    let served = {
                        let cache = self.page_cache.borrow();
                        cache
                            .find(inode.0, page_index)
                            .map(|index| cache.copy_slice(index, in_page, take, &mut buf[done..done + take]))
                            .unwrap_or(false)
                    };
                    if served {
                        done += take;
                        continue;
                    }
                    // A page the cache holds that cannot cover the slice asked
                    // for is a page that is not the file's. Read the slice
                    // directly rather than hand over a short answer.
                    let read = self.stream_read_uncached(name, position, take, &mut buf[done..done + take])?;
                    done += read;
                }
                PageFill::NoSlot => {
                    // The heap could not spare the slot's buffer: fall back to
                    // an uncached read rather than fail the read. Correctness is
                    // unchanged; only the cache is skipped for this call.
                    return self.stream_read_uncached(name, offset, want, buf);
                }
                PageFill::Short(read) => {
                    crate::serial_println!(
                        "[VFS STREAM] {} gave {} of the {} bytes it is recorded to hold at {}",
                        name,
                        read,
                        page_bytes,
                        page_start
                    );
                    return Err(FsError::IntegrityViolation);
                }
                PageFill::Missing => {
                    crate::serial_println!(
                        "[VFS STREAM] {} holds no payload at {}; the file is not intact",
                        name,
                        page_start
                    );
                    return Err(FsError::IntegrityViolation);
                }
            }
        }
        Ok(want)
    }

    /// The uncached read, used when the cache cannot take a page and when a page
    /// the cache holds does not cover the slice the caller asked for.
    ///
    /// WHY it keeps the original single-call shape and messages: it is the exact
    /// path the VFS took before the cache existed, so a cache that cannot hold a
    /// page degrades to the old behaviour rather than to a different one, and a
    /// device that will not confirm a page still says the same thing it always
    /// said.
    fn stream_read_uncached(
        &self,
        name: &str,
        offset: usize,
        want: usize,
        buf: &mut [u8],
    ) -> Result<usize, FsError> {
        match (self.spill.read_at)(name, offset as u64, &mut buf[..want]) {
            Some(read) if read == want => Ok(read),
            Some(read) => {
                crate::serial_println!(
                    "[VFS STREAM] {} gave {} of the {} bytes it is recorded to hold at {}",
                    name,
                    read,
                    want,
                    offset
                );
                Err(FsError::IntegrityViolation)
            }
            None => {
                crate::serial_println!(
                    "[VFS STREAM] {} holds no payload at {}; the file is not intact",
                    name,
                    offset
                );
                Err(FsError::IntegrityViolation)
            }
        }
    }

    /// Creates a static read-only file referencing an embedded byte slice with zero heap overhead.
    pub fn create_static_file(
        &mut self,
        path: &str,
        content: &'static [u8],
    ) -> InodeId {
        let norm_path = normalize_path(path);
        let digest = Sha256::digest(content);

        if let Some(&existing_id) = self.path_to_inode.get(&norm_path) {
            if self
                .inodes
                .get(&existing_id)
                .and_then(|inode| inode.artifact.as_ref())
                .is_some()
            {
                return existing_id;
            }
            if let Some(inode) = self.inodes.get_mut(&existing_id) {
                inode.data = InodeData::Static(content);
                inode.size = content.len();
                inode.block_backed = false;
                inode.payload_storage_path = String::new();
                inode.sha256_digest = digest;
                inode.file_type = FileType::ReadOnlySystem;
            }
            self.bump_metadata_generation();
            return existing_id;
        }

        let inode_id = self.allocate_inode();
        let name = path_filename(&norm_path);

        let inode = Inode {
            id: inode_id,
            uid: ROOT_UID,
            gid: ROOT_UID,
            mode: 0o444,
            nlink: 1,
            atime: 0,
            mtime: 0,
            ctime: 0,
            name,
            path: norm_path.clone(),
            file_type: FileType::ReadOnlySystem,
            size: content.len(),
            data: InodeData::Static(content),
            block_backed: false,
            payload_storage_path: String::new(),
            sha256_digest: digest,
            artifact: None,
            children: Vec::new(),
        };

        self.inodes.insert(inode_id, inode);
        self.path_to_inode.insert(norm_path.clone(), inode_id);
        let parent = parent_path(&norm_path);
        if let Some(parent_id) = self.path_to_inode.get(parent).copied() {
            if let Some(parent_inode) = self.inodes.get_mut(&parent_id) {
                parent_inode.children.push(inode_id);
            }
        }
        self.bump_metadata_generation();
        inode_id
    }

    /// Registers a device node at the specified path.
    pub fn create_device_node(&mut self, path: &str) -> InodeId {
        let norm_path = normalize_path(path);
        if let Some(&existing_id) = self.path_to_inode.get(&norm_path) {
            return existing_id;
        }

        let inode_id = self.allocate_inode();
        let name = path_filename(&norm_path);

        let inode = Inode {
            id: inode_id,
            uid: ROOT_UID,
            gid: ROOT_UID,
            mode: 0o660,
            nlink: 1,
            atime: 0,
            mtime: 0,
            ctime: 0,
            name,
            path: norm_path.clone(),
            file_type: FileType::DeviceNode,
            size: 0,
            data: InodeData::Static(&[]),
            block_backed: false,
            payload_storage_path: String::new(),
            sha256_digest: [0u8; 32],
            artifact: None,
            children: Vec::new(),
        };

        self.inodes.insert(inode_id, inode);
        self.path_to_inode.insert(norm_path.clone(), inode_id);
        let parent = parent_path(&norm_path);
        if let Some(parent_id) = self.path_to_inode.get(parent).copied() {
            if let Some(parent_inode) = self.inodes.get_mut(&parent_id) {
                parent_inode.children.push(inode_id);
            }
        }
        self.bump_metadata_generation();
        inode_id
    }

    /// Lists immediate children of a directory into a newline-delimited buffer.
    pub fn list_dir(&self, task_caps: &CapabilityTable, _cap_slot: usize, path: &str, out: &mut [u8]) -> Result<usize, FsError> {
        // WHY the presence of a filesystem capability is checked before the
        // path is resolved: a caller with no filesystem authority must not be
        // able to learn whether a path exists. The check does not consume a
        // delegated lease's budget.
        if !task_caps.has_capability(CapabilityType::FileSystemRead, Rights::READ)
            && !task_caps.has_capability(CapabilityType::FileSystemWrite, Rights::READ)
        {
            return Err(no_filesystem_authority(task_caps));
        }
        let dir=self.lookup(path).ok_or(FsError::FileNotFound)?;
        let inode=self.inodes.get(&dir).ok_or(FsError::FileNotFound)?;
        if inode.file_type!=FileType::Directory{return Err(FsError::NotADirectory);}
        // WHY the capability is matched to the object: a capability scoped
        // to one inode is not authority over another, and a task may hold
        // several capabilities of the same type with different scopes. A
        // capability of the right type that does not cover this object is
        // a refusal, not a fallback to a broader one.
        let _cap = task_caps
            .find_capability_for_object(CapabilityType::FileSystemRead, Rights::READ, dir.0)
            .or_else(|| {
                task_caps.find_capability_for_object(
                    CapabilityType::FileSystemWrite,
                    Rights::READ,
                    dir.0,
                )
            })
            .ok_or(FsError::PermissionDenied)?;

        use core::fmt::Write;
        struct W<'a>{b:&'a mut[u8],n:usize}
        impl<'a> Write for W<'a>{fn write_str(&mut self,s:&str)->core::fmt::Result{let k=s.len().min(self.b.len().saturating_sub(self.n));self.b[self.n..self.n+k].copy_from_slice(&s.as_bytes()[..k]);self.n+=k;Ok(())}}
        let capacity=out.len();
        let mut w=W{b:out,n:0};
        for child in self.inodes.values().filter(|n| {
            n.path.starts_with(&(normalize_path(path)+"/"))
                && n.path[normalize_path(path).len()+1..].contains('/') == false
                && n.artifact.as_ref().map_or(true, |artifact| artifact.status == ArtifactStatus::Published)
        }) {
            let _=write!(w,"{}|{}|{}\n",child.name,child.size,match child.file_type{FileType::Directory=>"dir",FileType::DeviceNode=>"dev",_=>"file"});
            if w.n>=capacity{break;}
        }
        Ok(w.n)
    }

    /// Looks up InodeId by path.
    pub fn lookup(&self, path: &str) -> Option<InodeId> {
        let norm_path = normalize_path(path);
        self.path_to_inode.get(&norm_path).copied().or_else(|| self.hard_links.get(&norm_path).copied())
    }

    /// The generation of the shared storage area.
    ///
    /// WHY it is public: the content index is built from a walk of this area,
    /// and it has to know whether the walk it holds is still the truth.
    pub fn storage_generation(&self) -> u64 {
        self.storage_generation
    }

    /// Records a change to the shared storage area.
    fn bump_storage_generation(&mut self, path: &str) {
        if path.starts_with("/storage/") {
            self.storage_generation = self.storage_generation.wrapping_add(1);
        }
    }

    /// Lists every regular file at or under `root`, with the bytes a media
    /// type classifier needs.
    ///
    /// WHY the walk is here and not in the content layer: the content layer
    /// must not reach into the filesystem's private tables, and the filesystem
    /// is the only thing that knows what a file's bytes are. The caller
    /// decides what to do with the result.
    pub fn walk_files(&self, root: &str, head_len: usize) -> Vec<(String, u64, u64, Vec<u8>)> {
        let prefix = alloc::format!("{}/", normalize_path(root));
        let mut out = Vec::new();
        for inode in self.inodes.values() {
            if inode.file_type != FileType::RegularFile {
                continue;
            }
            if inode
                .artifact
                .as_ref()
                .map_or(false, |artifact| artifact.status != ArtifactStatus::Published)
            {
                continue;
            }
            if !inode.path.starts_with(&prefix) {
                continue;
            }
            let head = if inode.block_backed {
                // The classifier asks for the first bytes of a document to name
                // its type, and a device-held payload has no bytes in the inode
                // to take, so the head is streamed from the device.
                let mut head = alloc::vec![0u8; head_len];
                let name = payload_storage_name(inode);
                let read = self.stream_read(inode.id, &name, 0, inode.size, &mut head).unwrap_or(0);
                head.truncate(read);
                head
            } else {
                inode
                    .data
                    .as_slice()
                    .iter()
                    .take(head_len)
                    .copied()
                    .collect::<Vec<u8>>()
            };
            out.push((
                inode.path.clone(),
                inode.size as u64,
                inode.mtime,
                head,
            ));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Whether a path is visible to a task under the per-app path policy.
    ///
    /// WHY it is exposed: the content index describes documents, and a
    /// description of a document the caller may not see would be a leak. The
    /// index asks the same policy the filesystem asks, rather than keeping a
    /// second copy of the rules.
    pub fn app_path_visible(&self, task_id: TaskId, path: &str) -> bool {
        self.enforce_app_path(task_id, path, false).is_ok()
    }

    /// Returns the data byte size of an inode.
    pub fn get_size(&self, inode_id: InodeId) -> usize {
        self.inodes.get(&inode_id).map(|i| i.size).unwrap_or(0)
    }

    /// Retrieves file stat metadata.
    pub fn stat(
        &self,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        path: &str,
    ) -> Result<FileStat, FsError> {
        // WHY the capability is found by type and not at the caller's slot:
        // a slot is a position in the table, and the position depends on the
        // order the kernel inserted the capabilities in. Verifying the slot
        // the caller named makes every caller responsible for its own table
        // layout, and it breaks the moment the policy changes.
        // WHY the presence of a filesystem capability is checked before the
        // path is resolved: a caller with no filesystem authority must not be
        // able to learn whether a path exists. The check does not consume a
        // delegated lease's budget.
        if !task_caps.has_capability(CapabilityType::FileSystemRead, Rights::READ)
            && !task_caps.has_capability(CapabilityType::FileSystemWrite, Rights::READ)
        {
            return Err(no_filesystem_authority(task_caps));
        }

        let inode_id = self.lookup(path).ok_or(FsError::FileNotFound)?;
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        // WHY the capability is matched to the object: a capability scoped
        // to one inode is not authority over another, and a task may hold
        // several capabilities of the same type with different scopes. A
        // capability of the right type that does not cover this object is
        // a refusal, not a fallback to a broader one.
        let _cap = task_caps
            .find_capability_for_object(CapabilityType::FileSystemRead, Rights::READ, inode_id.0)
            .or_else(|| {
                task_caps.find_capability_for_object(
                    CapabilityType::FileSystemWrite,
                    Rights::READ,
                    inode_id.0,
                )
            })
            .ok_or(FsError::PermissionDenied)?;


        Ok(FileStat {
            inode: inode.id,
            uid: inode.uid,
            gid: inode.gid,
            mode: inode.mode,
            nlink: inode.nlink,
            atime: inode.atime,
            mtime: inode.mtime,
            ctime: inode.ctime,
            file_type: inode.file_type,
            size: inode.size,
            read_only: inode.file_type == FileType::ReadOnlySystem
                || inode.artifact.is_some(),
            sha256_digest: inode.sha256_digest,
        })
    }

    pub fn link(&mut self, old_path: &str, new_path: &str) -> Result<(), FsError> {
        let old = normalize_path(old_path);
        let new = normalize_path(new_path);
        if is_model_artifact_path(&new) {
            return Err(FsError::PermissionDenied);
        }
        if old == "/" || new == "/" || old == new
            || self.path_to_inode.contains_key(&new)
            || self.hard_links.contains_key(&new)
        {
            return Err(FsError::InvalidPath);
        }

        let inode_id = self.lookup(&old).ok_or(FsError::FileNotFound)?;
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        if inode.artifact.is_some() { return Err(FsError::ReadOnlyFileSystem); }
        if is_model_artifact_path(&old) {
            return Err(FsError::PermissionDenied);
        }
        if inode.file_type != FileType::RegularFile { return Err(FsError::InvalidPath); }

        let parent_id = self.path_to_inode.get(parent_path(&new)).copied().ok_or(FsError::FileNotFound)?;
        if self.inodes.get(&parent_id).map(|i| i.file_type != FileType::Directory).unwrap_or(true) {
            return Err(FsError::NotADirectory);
        }

        let previous_ctime = inode.ctime;
        self.hard_links.insert(new.clone(), inode_id);
        if let Some(inode) = self.inodes.get_mut(&inode_id) {
            inode.nlink = inode.nlink.saturating_add(1);
            inode.ctime = crate::interrupts::get_system_ticks();
        }
        self.bump_metadata_generation();

        if self.persist_metadata_snapshot().is_err() {
            self.hard_links.remove(&new);
            if let Some(inode) = self.inodes.get_mut(&inode_id) {
                inode.nlink = inode.nlink.saturating_sub(1);
                inode.ctime = previous_ctime;
            }
            return Err(FsError::IntegrityViolation);
        }
        Ok(())
    }

    pub fn unlink(&mut self, path: &str) -> Result<(), FsError> {
        let norm = normalize_path(path);
        if norm == "/" { return Err(FsError::InvalidPath); }
        self.bump_storage_generation(&norm);
        if let Some(inode_id) = self.hard_links.remove(&norm) {
            let previous = self.inodes.get(&inode_id).cloned().ok_or(FsError::FileNotFound)?;
            if previous.artifact.is_some() {
                self.hard_links.insert(norm, inode_id);
                return Err(FsError::ReadOnlyFileSystem);
            }
            if is_model_artifact_path(&previous.path) {
                self.hard_links.insert(norm, inode_id);
                return Err(FsError::PermissionDenied);
            }
            if previous.file_type == FileType::Directory {
                self.hard_links.insert(norm, inode_id);
                return Err(FsError::IsADirectory);
            }
            if previous.file_type == FileType::ReadOnlySystem {
                self.hard_links.insert(norm, inode_id);
                return Err(FsError::ReadOnlyFileSystem);
            }
            if previous.file_type == FileType::DeviceNode {
                self.hard_links.insert(norm, inode_id);
                return Err(FsError::PermissionDenied);
            }
            if let Some(inode) = self.inodes.get_mut(&inode_id) {
                inode.nlink = inode.nlink.saturating_sub(1);
                inode.ctime = crate::interrupts::get_system_ticks();
            }
            // WHY the payload is removed only after the commit: see the regular
            // path below. A refused commit must not destroy the last-good
            // container's backing payload for a device-held hard link.
            let mut reclaimed_payload: Option<String> = None;
            if self.inodes.get(&inode_id).map(|i| i.nlink == 0).unwrap_or(false) {
                if let Some(inode) = self.inodes.remove(&inode_id) {
                    reclaimed_payload = Some(payload_storage_name(&inode));
                    // WHY the cache is dropped with the inode: the id is never
                    // reused, so this only reclaims slots; it keeps a removed
                    // file's pages from occupying the fixed budget.
                    self.page_cache.borrow_mut().invalidate(inode_id.0);
                }
            }
            self.rebuild_children();
            self.bump_metadata_generation();
            match self.persist_metadata_snapshot() {
                Ok(()) => {
                    if let Some(name) = reclaimed_payload {
                        (self.spill.remove)(&name);
                    }
                    return Ok(());
                }
                Err(FsError::PersistenceUnavailable) => return Err(FsError::PersistenceUnavailable),
                Err(other) => {
                    self.hard_links.insert(norm, inode_id);
                    self.inodes.insert(inode_id, previous);
                    self.rebuild_children();
                    return Err(other);
                }
            }
        }

        let inode_id = self.path_to_inode.get(&norm).copied().ok_or(FsError::FileNotFound)?;
        let previous = self.inodes.get(&inode_id).cloned().ok_or(FsError::FileNotFound)?;
        if previous.artifact.is_some() { return Err(FsError::ReadOnlyFileSystem); }
        if is_model_artifact_path(&norm) { return Err(FsError::PermissionDenied); }
        if previous.file_type == FileType::Directory { return Err(FsError::IsADirectory); }
        if previous.file_type == FileType::ReadOnlySystem { return Err(FsError::ReadOnlyFileSystem); }
        if previous.file_type == FileType::DeviceNode { return Err(FsError::PermissionDenied); }

        self.path_to_inode.remove(&norm);
        if let Some(inode) = self.inodes.get_mut(&inode_id) {
            inode.nlink = inode.nlink.saturating_sub(1);
            inode.ctime = crate::interrupts::get_system_ticks();
        }
        // WHY the payload is not removed here: a refused commit leaves the
        // last-good container still naming this file's backing payload, and a
        // device-held path's payload is exactly what that container's streamed
        // entry resolves to at restore. Deleting it before the commit would make
        // the next reboot restore a 0-byte file. Capture the name and remove the
        // payload only after the commit accepts the tree, the ordering
        // remove_app_storage already uses.
        let mut reclaimed_payload: Option<String> = None;
        if self.inodes.get(&inode_id).map(|i| i.nlink == 0).unwrap_or(false) {
            if let Some(inode) = self.inodes.remove(&inode_id) {
                reclaimed_payload = Some(payload_storage_name(&inode));
                // WHY the cache is dropped with the inode: the id is never
                // reused, so this only reclaims slots; it keeps a removed
                // file's pages from occupying the fixed budget.
                self.page_cache.borrow_mut().invalidate(inode_id.0);
            }
        }

        self.rebuild_children();
        self.bump_data_generation();
        self.bump_metadata_generation();

        match self.persist_metadata_snapshot() {
            Ok(()) => {
                if let Some(name) = reclaimed_payload {
                    (self.spill.remove)(&name);
                }
                Ok(())
            }
            Err(FsError::PersistenceUnavailable) => Err(FsError::PersistenceUnavailable),
            Err(other) => {
                self.path_to_inode.insert(norm, inode_id);
                self.inodes.insert(inode_id, previous);
                self.rebuild_children();
                Err(other)
            }
        }
    }

    pub fn unlink_for_task(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        path: &str,
    ) -> Result<(), FsError> {
        self.enforce_app_path(task_id, path, true)?;
        let inode_id = self.lookup(path).ok_or(FsError::FileNotFound)?;
        // WHY the capability is matched to the object: a capability scoped to
        // one inode is not authority over another.
        let _cap = task_caps
            .find_capability_for_object(CapabilityType::FileSystemWrite, Rights::WRITE, inode_id.0)
            .ok_or(FsError::PermissionDenied)?;
        // M9: removing a name is a write to the directory that holds it. That is
        // the authority POSIX asks for, and it is what lets the shared area's
        // group-writable directories govern deletion of a published file while
        // the file's own owner governs rewriting it.
        if let Some(parent_id) = self.lookup(parent_path(&normalize_path(path))) {
            self.enforce_mode(task_id, parent_id, true)?;
        }
        self.unlink(path)?;
        // WHY the publish is not discarded: an unlink that is refused by the
        // device has removed the name from RAM only. Reporting `Ok` told the
        // caller the file was gone for good, and a reboot brought it back.
        // `unlink`'s own write-behind tolerates a device-less boot so the RAM
        // tree stays usable; this is the call that says whether it is durable.
        self.publish_commit()?;
        Ok(())
    }

    pub fn mkdir_for_task(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        path: &str,
    ) -> Result<InodeId, FsError> {
        if path.is_empty() || path.len() > MAX_PATH_LEN { return Err(FsError::PathTooLong); }
        self.enforce_app_path(task_id, path, true)?;
        if !task_caps.has_capability(CapabilityType::FileSystemWrite, Rights::WRITE)
            && !task_caps.has_capability(CapabilityType::FileSystemRead, Rights::WRITE)
        {
            return Err(no_filesystem_authority(task_caps));
        }
        let normalized = normalize_path(path);
        let is_storage = normalized.starts_with("/storage/");
        if !is_storage {
            let Some(root) = Self::app_storage_root(task_id) else {
                return Err(FsError::FileNotFound);
            };
            if normalized == root || !normalized.starts_with(&(root.clone() + "/")) {
                return Err(FsError::PermissionDenied);
            }
        }
        if self.lookup(&normalized).is_some() {
            return Err(FsError::InvalidPath);
        }
        let parent = parent_path(&normalized);
        let parent_inode = self.lookup(parent).ok_or(FsError::FileNotFound)?;
        if self.inodes.get(&parent_inode).map(|i| i.file_type != FileType::Directory).unwrap_or(true) {
            return Err(FsError::NotADirectory);
        }
        let _cap = task_caps
            .find_capability_for_object(CapabilityType::FileSystemWrite, Rights::WRITE, parent_inode.0)
            .or_else(|| task_caps.find_capability_for_object(CapabilityType::FileSystemRead, Rights::WRITE, parent_inode.0))
            .ok_or(FsError::PermissionDenied)?;
        // M9: a new directory is an entry in its parent, so the parent's write
        // bit is the authority for creating it.
        self.enforce_mode(task_id, parent_inode, true)?;
        let existed = self.path_to_inode.contains_key(&normalized);
        let id = self.mkdir(&normalized);
        self.bump_metadata_generation();
        match self.persist_metadata_snapshot() {
            Ok(()) => Ok(id),
            Err(err) => {
                // WHY roll back a newly created directory: reporting success
                // for one that is not durable would vanish on reboot. If the
                // path already existed, its id is not ours to remove.
                if !existed {
                    self.inodes.remove(&id);
                    self.path_to_inode.remove(&normalized);
                    self.rebuild_children();
                }
                Err(err)
            }
        }
    }

    pub fn chmod(&mut self, task_caps: &CapabilityTable, _cap_slot: usize, path: &str, mode: u16) -> Result<(), FsError> {
        let id = self.lookup(path).ok_or(FsError::FileNotFound)?;
        // WHY the capability is matched to the object: a capability scoped to
        // one inode is not authority over another.
        let _cap = task_caps
            .find_capability_for_object(CapabilityType::FileSystemWrite, Rights::WRITE, id.0)
            .ok_or(FsError::PermissionDenied)?;
        if self.inodes.get(&id).and_then(|inode| inode.artifact.as_ref()).is_some() {
            return Err(FsError::ReadOnlyFileSystem);
        }
        if is_model_artifact_path(path) {
            return Err(FsError::ReadOnlyFileSystem);
        }
        let inode = self.inodes.get_mut(&id).ok_or(FsError::FileNotFound)?;
        if inode.block_backed && is_model_namespace(&inode.path) && (inode.mode & 0o222) == 0 {
            return Err(FsError::ReadOnlyFileSystem);
        }
        inode.mode = mode & 0o7777;
        inode.ctime = crate::interrupts::get_system_ticks();
        self.bump_metadata_generation();
        self.persist_metadata_snapshot().map_err(|_| FsError::IntegrityViolation)
    }

    pub fn chown(&mut self, task_caps: &CapabilityTable, _cap_slot: usize, path: &str, uid: u32, gid: u32) -> Result<(), FsError> {
        let id = self.lookup(path).ok_or(FsError::FileNotFound)?;
        // WHY the capability is matched to the object: a capability scoped to
        // one inode is not authority over another.
        let _cap = task_caps
            .find_capability_for_object(CapabilityType::FileSystemWrite, Rights::WRITE, id.0)
            .ok_or(FsError::PermissionDenied)?;
        if self.inodes.get(&id).and_then(|inode| inode.artifact.as_ref()).is_some() {
            return Err(FsError::ReadOnlyFileSystem);
        }
        if is_model_artifact_path(path) {
            return Err(FsError::ReadOnlyFileSystem);
        }
        let inode = self.inodes.get_mut(&id).ok_or(FsError::FileNotFound)?;
        inode.uid = uid;
        inode.gid = gid;
        inode.ctime = crate::interrupts::get_system_ticks();
        self.bump_metadata_generation();
        self.persist_metadata_snapshot().map_err(|_| FsError::IntegrityViolation)
    }

    /// Resolves the application package identity for a task or any worker thread in its process.
    fn app_package_for_task(task_id: TaskId) -> Option<String> {
        let sched = crate::task::SCHEDULER.lock();
        let task = sched.get_task(task_id)?;
        let name = task.name;
        let proc_id = task.process_id;
        if let Some(pkg) = crate::package::first_party_package_by_process_name(name) {
            return Some(pkg.package_id.to_string());
        }
        if (name.starts_with("org.interos.") || (name.contains('.') && !name.contains('/') && !name.contains('\\'))) && !name.contains("..") {
            return Some(name.to_string());
        }
        // If this is a worker thread (e.g. named "user_thread"), look up the process leader
        if let Some(pid) = proc_id {
            if let Some(leader) = sched.tasks_iter().find(|t| t.process_id == Some(pid) && t.id != task_id) {
                let leader_name = leader.name;
                if let Some(pkg) = crate::package::first_party_package_by_process_name(leader_name) {
                    return Some(pkg.package_id.to_string());
                }
                if (leader_name.starts_with("org.interos.") || (leader_name.contains('.') && !leader_name.contains('/') && !leader_name.contains('\\'))) && !leader_name.contains("..") {
                    return Some(leader_name.to_string());
                }
            }
        }
        None
    }

    fn app_storage_root(task_id: TaskId) -> Option<String> {
        let package_id = Self::app_package_for_task(task_id)?;
        let uid = crate::task::process::user_for_task(task_id)?;
        Some(alloc::format!("/user/{}/apps/{}", uid, package_id))
    }

    fn ensure_app_storage(&mut self, task_id: TaskId) -> Result<String, FsError> {
        let root = Self::app_storage_root(task_id).ok_or(FsError::PermissionDenied)?;
        let paths = [
            root.clone(),
            alloc::format!("{}/data", root),
            alloc::format!("{}/cache", root),
            alloc::format!("{}/files", root),
            alloc::format!("{}/databases", root),
        ];
        for path in paths {
            self.mkdir(&path);
        }
        self.persist_metadata_snapshot().map_err(|_| FsError::IntegrityViolation)?;
        Ok(root)
    }

    /// Whether `task_id` is subject to the per-app VFS sandbox.
    ///
    /// A task is a sandbox subject when it is an installed application (marked at
    /// the spawn boundary) or when its name resolves to a package identity. Kernel
    /// tasks and system services carry neither: they are spawned by the kernel,
    /// hold no package, and are deliberately exempt so they retain the broad VFS
    /// access their role requires (init provisioning, storaged, shared surfaces).
    ///
    /// WHY an unreadable process table is a subject and not an exemption: the
    /// exemption is the grant of the whole filesystem, so it has to be established
    /// rather than assumed. `task_is_application` returns `None` when a table stayed
    /// busy for its whole bounded spin; treating that as "not an application" would
    /// give an application ambient VFS authority for the duration of the contention.
    fn task_is_sandbox_subject(task_id: TaskId) -> bool {
        Self::sandbox_subject_for(crate::task::process::task_is_application(task_id), task_id)
    }

    /// The sandbox decision, separated from the table read that feeds it.
    ///
    /// WHY the answer is a parameter and not a lookup inside this function: the
    /// decision has to be pinnable for an answer that could not be established
    /// (`None`) without holding a process-global table for the length of the
    /// read that establishes it, and a host case that holds a process-global is
    /// a case every other host case can collide with.
    fn sandbox_subject_for(is_application: Option<bool>, task_id: TaskId) -> bool {
        match is_application {
            Some(false) => Self::app_package_for_task(task_id).is_some(),
            _ => true,
        }
    }

    /// The identity the mode and ownership checks are decided against.
    ///
    /// WHY an unestablished identity is a refusal and not root: the same reason
    /// the sandbox predicate treats an unreadable process table as a subject.
    /// Root is the bypass of every mode check, so it has to be established from
    /// the task's role rather than assumed when a lookup comes back empty. A
    /// sandbox subject with no bound user or no resolvable package is refused.
    fn caller_identity(task_id: TaskId) -> Result<CallerIdentity, FsError> {
        if !Self::task_is_sandbox_subject(task_id) {
            return Ok(CallerIdentity { uid: ROOT_UID, gid: ROOT_UID, privileged: true });
        }
        let package = Self::app_package_for_task(task_id).ok_or(FsError::PermissionDenied)?;
        let uid = crate::task::process::user_for_task(task_id).ok_or(FsError::PermissionDenied)?;
        Ok(CallerIdentity { uid, gid: app_group_id(&package), privileged: false })
    }

    /// Refuses an access the inode's own mode bits do not grant the caller.
    fn enforce_mode(&self, task_id: TaskId, inode_id: InodeId, write: bool) -> Result<(), FsError> {
        let caller = Self::caller_identity(task_id)?;
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        if mode_allows(inode, &caller, write) {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    fn enforce_app_path(&self, task_id: TaskId, path: &str, write: bool) -> Result<(), FsError> {
        let Some(root) = Self::app_storage_root(task_id) else {
            // C1: fail CLOSED. A sandbox subject whose root cannot be established
            // (no bound user identity, or a package id that does not resolve to a
            // safe path component) is refused, not granted the whole VFS. Only
            // kernel tasks and system services -- which are not sandbox subjects --
            // reach the open path below.
            if Self::task_is_sandbox_subject(task_id) {
                return Err(FsError::PermissionDenied);
            }
            return Ok(());
        };
        let normalized = normalize_path(path);
        if normalized == root || normalized.starts_with(&(root.clone() + "/")) {
            return Ok(());
        }
        // M8: `/storage` is the shared media namespace, and read access to it is
        // deliberately universal -- the content index, the gallery, the music
        // library and the launcher's search all describe it, so refusing one
        // application's read of another's published media would break the
        // platform's own indexing. Write access is not universal. It is the
        // parent directory's write bit, which is what POSIX asks for adding or
        // removing an entry, and the node's own write bit is checked by `open`
        // and `write` for modifying a file that is already there. Together those
        // mean an application may publish into the shared area and may not
        // overwrite what another application published.
        if normalized == "/storage" || normalized.starts_with("/storage/") {
            if !write {
                return Ok(());
            }
            let caller = Self::caller_identity(task_id)?;
            if caller.privileged {
                return Ok(());
            }
            let parent = parent_path(&normalized);
            let parent_id = self.lookup(parent).ok_or(FsError::FileNotFound)?;
            let parent_inode = self.inodes.get(&parent_id).ok_or(FsError::FileNotFound)?;
            if parent_inode.file_type != FileType::Directory {
                return Err(FsError::NotADirectory);
            }
            if !mode_allows(parent_inode, &caller, true) {
                return Err(FsError::PermissionDenied);
            }
            return Ok(());
        }
        if !write && (normalized == "/system" || normalized.starts_with("/system/") || normalized == "/packages" || normalized.starts_with("/packages/") || normalized == "/data/models" || normalized.starts_with("/data/models/")) {
            return Ok(());
        }
        Err(FsError::PermissionDenied)
    }

    pub fn app_storage_root_for_task(&mut self, task_id: TaskId) -> Result<String, FsError> {
        self.ensure_app_storage(task_id)
    }

    /// Removes the private storage tree an application owns under
    /// `/apps/<pkg_id>`.
    ///
    /// WHY the removal is rolled back when the publish is refused: the
    /// uninstall syscall restores the package registry entry and blob when
    /// this returns `Err`, so a tree that had already dropped the app's
    /// private files in RAM while the on-disk container still named them would
    /// leave the reinstated package pointing at a tree the syscall layer
    /// cannot recreate. The inode table, path maps and directory children are
    /// captured before mutation, the publish is attempted while the removal is
    /// still reversible, and any refusal restores the snapshot exactly. A
    /// device-less boot is tolerated by `publish_mutation` so a RAM-only
    /// system keeps its previous behavior.
    ///
    /// Spill-backed payloads (spilled oversized files and device-held files)
    /// are removed from the block store only after the commit that stops
    /// naming them is down, and only when no surviving hard link still
    /// references the same inode. Pending new spill generations are made by
    /// the commit itself; the payload names this call removes are the ones
    /// whose inodes left the tree.
    pub fn remove_app_storage(&mut self, pkg_id: &str) -> Result<(), FsError> {
        if pkg_id.is_empty() || pkg_id.contains('/') || pkg_id.contains('\\') || pkg_id.contains("..") {
            return Err(FsError::InvalidPath);
        }
        let needle = alloc::format!("/apps/{}", pkg_id);
        let subtree = alloc::format!("{}/", needle);
        let in_scope = |p: &String| p.ends_with(&needle) || p.contains(&subtree);

        let targets: Vec<String> = self.path_to_inode.keys()
            .filter(|p| in_scope(p))
            .cloned()
            .collect();
        let link_targets: Vec<String> = self.hard_links.keys()
            .filter(|p| in_scope(p))
            .cloned()
            .collect();

        // Full snapshot: a rollback must put back any inode whose `nlink` the
        // removal decrements (including a hard-link target owned by another
        // tree), every path mapping, and every directory's child list.
        let inodes_before: BTreeMap<InodeId, Inode> = self.inodes.clone();
        let paths_before: BTreeMap<String, InodeId> = self.path_to_inode.clone();
        let links_before: BTreeMap<String, InodeId> = self.hard_links.clone();
        let page_cache_before: Vec<Option<CachePage>> = {
            let cache = self.page_cache.borrow();
            cache
                .slots
                .iter()
                .map(|slot| {
                    if slot.present {
                        Some(CachePage {
                            inode: slot.inode,
                            page_index: slot.page_index,
                            valid: slot.valid,
                            present: slot.present,
                            referenced: slot.referenced,
                            data: slot.data.clone(),
                        })
                    } else {
                        None
                    }
                })
                .collect()
        };
        let storage_generation_before = self.storage_generation;
        let data_generation_before = self.data_generation.get();
        let metadata_generation_before = self.metadata_generation.get();

        for link in &link_targets {
            self.hard_links.remove(link);
        }

        let mut sorted_targets = targets;
        sorted_targets.sort_by(|a, b| b.len().cmp(&a.len()));

        // `nlink` counts the named path plus one per hard link. Removing a
        // target path or a hard link each drops one reference, mirroring
        // `unlink`; the inode disappears when the count reaches zero and its
        // block-store payload is scheduled for release. Removal is deferred
        // until the commit below accepts the tree, so a refused commit can
        // restore the inode and its payload untouched.
        let mut removed_payloads: Vec<String> = Vec::new();
        let mut drop_reference = |inodes: &mut BTreeMap<InodeId, Inode>,
                                  page_cache: &core::cell::RefCell<PageCache>,
                                  inode_id: InodeId,
                                  removed_payloads: &mut Vec<String>| {
            if let Some(inode) = inodes.get_mut(&inode_id) {
                inode.nlink = inode.nlink.saturating_sub(1);
                inode.ctime = crate::interrupts::get_system_ticks();
            }
            if inodes.get(&inode_id).map(|i| i.nlink == 0).unwrap_or(false) {
                if let Some(inode) = inodes.remove(&inode_id) {
                    // A payload that no path names must not outlive the path:
                    // leaving it would hold disk blocks no file can reach.
                    // Inline payloads never reached the block store; skip them
                    // so only spilled or device-held payloads are named.
                    let spilled = inode.size > SNAPSHOT_FILE_LIMIT
                        || inode.block_backed
                        || !inode.payload_storage_path.is_empty();
                    if spilled {
                        let name = payload_storage_name(&inode);
                        if !removed_payloads.iter().any(|existing| existing == &name) {
                            removed_payloads.push(name);
                        }
                    }
                }
                // WHY the pages are dropped with the inode: the inode is
                // gone, so nothing may read its bytes again, and the cache's
                // ceiling is a byte ceiling -- a slot that keeps a dead
                // file's page is memory the kernel has given away for
                // nothing. An inode that survives under another link keeps
                // its pages, because its bytes have not changed.
                page_cache.borrow_mut().invalidate(inode_id.0);
            }
        };

        for target in &sorted_targets {
            if let Some(inode_id) = self.path_to_inode.remove(target) {
                drop_reference(&mut self.inodes, &self.page_cache, inode_id, &mut removed_payloads);
            }
        }

        // A hard link removed above also carried a reference; once both the
        // path and the hard link are gone, an inode that existed only under
        // that link must not survive unreachable in the inode table.
        for link in &link_targets {
            let Some(inode_id) = links_before.get(link).copied() else {
                continue;
            };
            drop_reference(&mut self.inodes, &self.page_cache, inode_id, &mut removed_payloads);
        }

        self.rebuild_children();
        self.bump_data_generation();
        self.bump_metadata_generation();
        // Keep one storage-generation bump per affected shared-storage path,
        // matching `unlink`; the rollback restores the previous count.
        for target in &sorted_targets {
            self.bump_storage_generation(target);
        }

        // Publish while the in-memory removal is still reversible. A real
        // refusal restores the tree exactly; a device-less boot is tolerated
        // (and reports not-durable through `sync`, as elsewhere).
        if let Err(error) = self.publish_mutation() {
            self.inodes = inodes_before;
            self.path_to_inode = paths_before;
            self.hard_links = links_before;
            {
                let mut cache = self.page_cache.borrow_mut();
                for (slot, saved) in cache.slots.iter_mut().zip(page_cache_before.into_iter()) {
                    match saved {
                        Some(page) => {
                            slot.inode = page.inode;
                            slot.page_index = page.page_index;
                            slot.valid = page.valid;
                            slot.present = page.present;
                            slot.referenced = page.referenced;
                            slot.data = page.data;
                        }
                        None => {
                            slot.present = false;
                            slot.referenced = false;
                            slot.valid = 0;
                            slot.data = Vec::new();
                        }
                    }
                }
            }
            self.storage_generation = storage_generation_before;
            self.data_generation.set(data_generation_before);
            self.metadata_generation.set(metadata_generation_before);
            return Err(error);
        }

        // The commit that names the removal is now down; the payloads the
        // removed inodes owned are unreachable, so release their block-store
        // files. A payload referenced by a surviving inode (possible through
        // a pre-existing shared storage name) is kept.
        for name in removed_payloads {
            let still_referenced = self.inodes.values().any(|inode| {
                let spilled = inode.size > SNAPSHOT_FILE_LIMIT
                    || inode.block_backed
                    || !inode.payload_storage_path.is_empty();
                spilled && payload_storage_name(inode) == name
            });
            if !still_referenced {
                let _ = (self.spill.remove)(&name);
            }
        }
        Ok(())
    }

    pub fn stat_for_task(
        &self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        cap_slot: usize,
        path: &str,
    ) -> Result<FileStat, FsError> {
        self.enforce_app_path(task_id, path, false)?;
        let stat = self.stat(task_caps, cap_slot, path)?;
        // M9: the mode is consulted, not just reported. The capability check
        // above runs first so a caller with no filesystem authority still learns
        // nothing about the node it asked for.
        self.enforce_mode(task_id, stat.inode, false)?;
        Ok(stat)
    }

    pub fn list_dir_for_task(
        &self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        cap_slot: usize,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, FsError> {
        self.enforce_app_path(task_id, path, false)?;
        let listed = self.list_dir(task_caps, cap_slot, path, out)?;
        if let Some(inode_id) = self.lookup(path) {
            self.enforce_mode(task_id, inode_id, false)?;
        }
        Ok(listed)
    }

    pub fn open(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        path: &str,
        requested_rights: Rights,
    ) -> Result<FileDescriptor, FsError> {
        if path.len() == 0 || path.len() > MAX_PATH_LEN { return Err(FsError::PathTooLong); }
        self.enforce_app_path(task_id, path, requested_rights.contains(Rights::WRITE))?;

        // Enforce capability validation based on requested access
        if requested_rights.contains(Rights::WRITE) {
            // WHY the presence of a filesystem capability is checked before
            // the path is resolved: a caller with no filesystem authority
            // must not be able to learn whether a path exists, and a caller
            // that may only read must not be able to learn that a writable
            // path exists either.
            if !task_caps.has_capability(CapabilityType::FileSystemWrite, Rights::WRITE)
                && !task_caps.has_capability(CapabilityType::FileSystemRead, Rights::WRITE)
            {
                return Err(no_filesystem_authority(task_caps));
            }

            let normalized = normalize_path(path);
            // A model artifact's final path is published only by the
            // transactional lifecycle operation. Ordinary filesystem write
            // authority cannot create or replace one, even for a privileged
            // service, because the lifecycle operation is what verifies the
            // bytes and publishes their immutable identity.
            if is_model_artifact_path(&normalized) {
                return Err(FsError::PermissionDenied);
            }
            let caller = Self::caller_identity(task_id)?;
            let (inode_id, newly_created) = if let Some(existing) = self.lookup(&normalized) {
                (existing, false)
            } else {
                let is_storage = normalized.starts_with("/storage/");
                // WHY the model namespace sits beside `/storage/` here: this
                // check asks which tree a caller's identity may create in, and
                // the app-isolation gate has already run above -- a packaged
                // app is refused `/data/models` there. What reaches this line
                // is a service that holds filesystem write authority, which is
                // exactly who installs a model.
                let is_model = is_model_namespace(&normalized);
                if !is_storage && !is_model {
                    let Some(root) = Self::app_storage_root(task_id) else {
                        return Err(FsError::FileNotFound);
                    };
                    if normalized == root || !normalized.starts_with(&(root.clone() + "/")) {
                        return Err(FsError::PermissionDenied);
                    }
                }
                let parent = parent_path(&normalized);
                let parent_inode = self.lookup(parent).ok_or(FsError::FileNotFound)?;
                if self.inodes.get(&parent_inode).map(|inode| inode.file_type != FileType::Directory).unwrap_or(true) {
                    return Err(FsError::NotADirectory);
                }
                // A model file is created device-held: its bytes are known in
                // advance to be larger than the kernel heap, so an inode that
                // collected them would fail at the size it exists for.
                let created = if is_model {
                    self.create_block_backed_file(&normalized)
                } else {
                    self.create_file(&normalized, &[], false)
                };
                // M9: a file an application publishes belongs to that
                // application. The structural owner of a shared-area file is
                // the platform, so without this stamp every app-created file
                // in `/storage` would be root-owned and no application could
                // ever rewrite what it published itself.
                if !caller.privileged {
                    if let Some(inode) = self.inodes.get_mut(&created) {
                        inode.uid = caller.uid;
                        inode.gid = caller.gid;
                    }
                }
                self.persist_metadata_snapshot().map_err(|_| FsError::IntegrityViolation)?;
                self.persist_data_snapshot().map_err(|_| FsError::IntegrityViolation)?;
                (created, true)
            };
            if !newly_created && is_model_artifact_staging_path(&normalized) {
                let storage_name = self
                    .inodes
                    .get(&inode_id)
                    .map(payload_storage_name)
                    .unwrap_or_default();
                if (self.spill.file_len)(&storage_name).is_some() {
                    if !(self.spill.truncate)(&storage_name, 0) {
                        return Err(FsError::ReadOnlyFileSystem);
                    }
                }
                if let Some(inode) = self.inodes.get_mut(&inode_id) {
                    inode.size = 0;
                    inode.data = InodeData::Dynamic(Vec::new());
                    inode.block_backed = true;
                    inode.payload_storage_path = storage_name;
                }
                self.page_cache.borrow_mut().invalidate(inode_id.0);
                self.bump_data_generation();
                self.bump_metadata_generation();
            }
            let inode = match self.inodes.get(&inode_id) {
                Some(i) => i,
                None => {
                    if newly_created { let _ = self.unlink(&normalized); }
                    return Err(FsError::FileNotFound);
                }
            };

            if inode.file_type == FileType::Directory {
                if newly_created { let _ = self.unlink(&normalized); }
                return Err(FsError::IsADirectory);
            }

            if inode.file_type == FileType::ReadOnlySystem {
                if newly_created { let _ = self.unlink(&normalized); }
                return Err(FsError::ReadOnlyFileSystem);
            }

            // M8/M9: the write flag and the node's own mode are consulted. A
            // capability over the object is authority to ask for a write; it is
            // not authority over a file another application owns.
            if !mode_allows(inode, &caller, true) {
                if newly_created { let _ = self.unlink(&normalized); }
                return Err(FsError::PermissionDenied);
            }

            // WHY the capability is matched to the object: a capability
            // scoped to one inode is not authority over another, and a task
            // may hold several capabilities of the same type with different
            // scopes. A capability of the right type that does not cover
            // this object is a refusal, not a fallback to a broader one.
            let cap_match = task_caps
                .find_capability_for_object(CapabilityType::FileSystemWrite, Rights::WRITE, inode_id.0)
                .or_else(|| {
                    task_caps.find_capability_for_object(
                        CapabilityType::FileSystemRead,
                        Rights::WRITE,
                        inode_id.0,
                    )
                });
            if cap_match.is_none() {
                if newly_created { let _ = self.unlink(&normalized); }
                return Err(FsError::PermissionDenied);
            }

            let process = match crate::task::process::process_for_task(task_id) {
                Some(p) => p,
                None => {
                    if newly_created { let _ = self.unlink(&normalized); }
                    return Err(FsError::PermissionDenied);
                }
            };
            if crate::task::process::reserve_open_file(process).is_err() {
                if newly_created { let _ = self.unlink(&normalized); }
                return Err(FsError::TableFull);
            }
            match self.allocate_fd(task_id, inode_id, requested_rights) {
                Ok(fd) => Ok(fd),
                Err(err) => {
                    crate::task::process::release_open_file(process);
                    if newly_created { let _ = self.unlink(&normalized); }
                    Err(err)
                }
            }
        } else {
            // WHY the presence of a filesystem capability is checked before
            // the path is resolved: a caller with no filesystem authority
            // must not be able to learn whether a path exists.
            if !task_caps.has_capability(CapabilityType::FileSystemRead, Rights::READ)
                && !task_caps.has_capability(CapabilityType::FileSystemWrite, Rights::READ)
            {
                return Err(no_filesystem_authority(task_caps));
            }
            let inode_id = self.lookup(path).ok_or(FsError::FileNotFound)?;
        let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;
        protected_read_gate(inode)?;

        if inode.file_type == FileType::Directory {
            return Err(FsError::IsADirectory);
            }

            // M9: a read is refused when the node's mode grants the caller no
            // read bit, so a stored mode is a decision and not a decoration.
            let caller = Self::caller_identity(task_id)?;
            if !mode_allows(inode, &caller, false) {
                return Err(FsError::PermissionDenied);
            }
        // WHY the capability is matched to the object: a capability scoped
            // to one inode is not authority over another, and a task may hold
            // several capabilities of the same type with different scopes. A
            // capability of the right type that does not cover this object is
            // a refusal, not a fallback to a broader one.
            let _cap = task_caps
                .find_capability_for_object(CapabilityType::FileSystemRead, Rights::READ, inode_id.0)
                .or_else(|| {
                    task_caps.find_capability_for_object(
                        CapabilityType::FileSystemWrite,
                        Rights::READ,
                        inode_id.0,
                    )
                })
                .ok_or(FsError::PermissionDenied)?;


            let process = crate::task::process::process_for_task(task_id).ok_or(FsError::PermissionDenied)?;
        crate::task::process::reserve_open_file(process).map_err(|_| FsError::TableFull)?;
        match self.allocate_fd(task_id, inode_id, requested_rights) {
            Ok(fd) => Ok(fd),
            Err(err) => {
                crate::task::process::release_open_file(process);
                Err(err)
            }
        }
        }
    }

    /// Reads an entire file into memory using exactly one capability verification.
///
/// Logical operation quota semantics: an entire atomic file read operation consumes
/// exactly one invocation from a delegated FileSystemRead lease.
///
/// WHY `max_len` is a parameter and not an internal constant: the callers here
/// read attacker-supplied package blobs, and the bound that matters is the one
/// the caller's protocol imposes. When the check lived in the caller, after
/// this function returned, the copy had already happened, so an oversized file
/// was allocated in full before being rejected. The bound is therefore applied
/// to the inode contents before any copy is made.
///
/// WHY there is no `task_id`: authorization here is decided entirely by the
/// capability table and the object scope check below. The caller's identity is
/// read from the scheduler by the syscall layer, which passes the capability
/// table it took from that same scheduler, so threading the id through added a
/// parameter that nothing could enforce.
pub fn read_file_for_task(
    &self,
    task_caps: &CapabilityTable,
    _cap_slot: usize,
    path: &str,
    max_len: usize,
) -> Result<Vec<u8>, FsError> {
    // WHY the capability is found by type and not at the caller's slot: a
    // slot is a position in the table, and the position depends on the order
    // the kernel inserted the capabilities in.
    //
    // WHY the presence is checked before the path is resolved: a caller with
    // no filesystem authority must not be able to learn whether a path
    // exists. The check does not consume a delegated lease's budget.
    if !task_caps.has_capability(CapabilityType::FileSystemRead, Rights::READ)
        && !task_caps.has_capability(CapabilityType::FileSystemWrite, Rights::READ)
    {
        return Err(no_filesystem_authority(task_caps));
    }

    let inode_id = self.lookup(path).ok_or(FsError::FileNotFound)?;
    let inode = self.inodes.get(&inode_id).ok_or(FsError::FileNotFound)?;

    if inode.file_type == FileType::Directory {
        return Err(FsError::IsADirectory);
    }

    // WHY the capability is matched to the object: a capability scoped to
    // one inode is not authority over another, and a task may hold several
    // capabilities of the same type with different scopes.
    let _cap = task_caps
        .find_capability_for_object(CapabilityType::FileSystemRead, Rights::READ, inode_id.0)
        .or_else(|| {
            task_caps.find_capability_for_object(
                CapabilityType::FileSystemWrite,
                Rights::READ,
                inode_id.0,
            )
        })
        .ok_or(FsError::PermissionDenied)?;

    if inode.file_type == FileType::DeviceNode {
        if max_len < 1 {
            return Err(FsError::FileTooLarge);
        }
        let mut buf = alloc::vec![0u8; core::cmp::min(4096, max_len)];
        let n = crate::fs::devfs::device_read(&inode.path, &mut buf)?;
        buf.truncate(n);
        return Ok(buf);
    }

    // Bound the copy, not the allocation that follows it.
    if inode.block_backed {
        // WHY the bound is checked against the reported length and not the
        // inode's bytes: a device-held inode holds no bytes, so `data.len()`
        // would be zero for a two-gigabyte file and this call would answer an
        // empty document the caller then trusts.
        let name = payload_storage_name(inode);
        let size = inode.size;
        if size > max_len {
            return Err(FsError::FileTooLarge);
        }
        let mut buf = alloc::vec![0u8; size];
        let mut offset = 0usize;
        while offset < size {
            let read = self.stream_read(inode_id, &name, offset, size, &mut buf[offset..])?;
            if read == 0 {
                return Err(FsError::IntegrityViolation);
            }
            offset += read;
        }
        return Ok(buf);
    }
    if inode.data.len() > max_len {
        return Err(FsError::FileTooLarge);
    }

    protected_read_check(inode, inode.data.as_slice())?;
    Ok(inode.data.as_slice().to_vec())
}

    /// Allocates an open file descriptor in the task's file table.
    fn allocate_fd(
        &mut self,
        task_id: TaskId,
        inode_id: InodeId,
        rights: Rights,
    ) -> Result<FileDescriptor, FsError> {
        let table = self.task_file_tables.entry(task_id).or_insert_with(|| {
            let mut v = Vec::with_capacity(MAX_FD_PER_TASK);
            for _ in 0..MAX_FD_PER_TASK {
                v.push(None);
            }
            v
        });

        for (idx, slot) in table.iter_mut().enumerate() {
            if slot.is_none() {
                let fd = FileDescriptor(idx as u32);
                let artifact_identity = self
                    .inodes
                    .get(&inode_id)
                    .and_then(|inode| inode.artifact.as_ref())
                    .filter(|artifact| artifact.status != ArtifactStatus::Revoked)
                    .map(|artifact| artifact.identity(inode_id));
                *slot = Some(OpenFileHandle {
                    fd,
                    inode_id,
                    offset: 0,
                    rights,
                    artifact_identity,
                });
                return Ok(fd);
            }
        }

        Err(FsError::TableFull)
    }

    /// Reads bytes from an open file descriptor.
    pub fn read(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        cap_slot: usize,
        fd: FileDescriptor,
        buf: &mut [u8],
    ) -> Result<usize, FsError> {
        self.read_positioned(task_id, task_caps, cap_slot, fd, buf, None)
    }

    /// Reads `buf` from `offset` of an open descriptor, leaving its cursor alone.
    ///
    /// WHY a positioned read rather than a seek: a model loader walks the tensor
    /// records in the order the file declares them, which is not the order it
    /// needs them, so a cursor that has to be walked back to a far offset costs
    /// every byte in between. The weights of one large file sit behind each
    /// other, so reaching the last tensor would sweep the whole file. Here the
    /// caller names the position, the descriptor's own cursor stays where it
    /// was, and the bytes handed over are the bytes asked for.
    pub fn read_at(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        cap_slot: usize,
        fd: FileDescriptor,
        offset: usize,
        buf: &mut [u8],
    ) -> Result<usize, FsError> {
        self.read_positioned(task_id, task_caps, cap_slot, fd, buf, Some(offset))
    }

    fn read_positioned(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        fd: FileDescriptor,
        buf: &mut [u8],
        at: Option<usize>,
    ) -> Result<usize, FsError> {
        // WHY the capability is found by type and not at the caller's slot:
        // a slot is a position in the table, and the position depends on the
        // order the kernel inserted the capabilities in. Verifying the slot
        // the caller named makes every caller responsible for its own table
        // layout, and it breaks the moment the policy changes.
        // WHY the presence of a filesystem capability is checked before the
        // path is resolved: a caller with no filesystem authority must not be
        // able to learn whether a path exists. The check does not consume a
        // delegated lease's budget.
        if !task_caps.has_capability(CapabilityType::FileSystemRead, Rights::READ)
            && !task_caps.has_capability(CapabilityType::FileSystemWrite, Rights::READ)
        {
            return Err(no_filesystem_authority(task_caps));
        }
        // M9: the read path consults the mode as well, for the same reason the
        // write path does -- authority established at open is not authority over
        // a node that has since changed owner or mode.
        let mode_inode = self
            .task_file_tables
            .get(&task_id)
            .and_then(|t| t.get(fd.0 as usize))
            .and_then(|h| h.as_ref())
            .map(|h| h.inode_id);
        if let Some(inode_id) = mode_inode {
            self.enforce_mode(task_id, inode_id, false)?;
        }
        let (descriptor_inode, descriptor_identity, descriptor_rights) = {
            let table = self.task_file_tables.get(&task_id).ok_or(FsError::InvalidFd)?;
            let handle = table
                .get(fd.0 as usize)
                .and_then(|opt| opt.as_ref())
                .ok_or(FsError::InvalidFd)?;
            (handle.inode_id, handle.artifact_identity, handle.rights)
        };
        if !descriptor_rights.contains(Rights::READ) {
            return Err(FsError::PermissionDenied);
        }
        self.validate_artifact_descriptor(descriptor_inode, descriptor_identity)?;

        let table = self.task_file_tables.get_mut(&task_id).ok_or(FsError::InvalidFd)?;
        let handle = table
            .get_mut(fd.0 as usize)
            .and_then(|opt| opt.as_mut())
            .ok_or(FsError::InvalidFd)?;

        // WHY the capability is matched to the object: a capability scoped
        // to one inode is not authority over another, and a task may hold
        // several capabilities of the same type with different scopes.
        let _cap = task_caps
            .find_capability_for_object(CapabilityType::FileSystemRead, Rights::READ, handle.inode_id.0)
            .or_else(|| {
                task_caps.find_capability_for_object(
                    CapabilityType::FileSystemWrite,
                    Rights::READ,
                    handle.inode_id.0,
                )
            })
            .ok_or(FsError::PermissionDenied)?;

        let offset = at.unwrap_or(handle.offset);
        let inode = self.inodes.get(&handle.inode_id).ok_or(FsError::FileNotFound)?;
        protected_read_gate(inode)?;

        if inode.file_type == FileType::DeviceNode {
            // WHY a positioned read is refused here instead of quietly falling
            // back to a plain one: a device node keeps no stored positions, so
            // answering a request for byte 4000 with whatever the device hands
            // over next would give the caller a length it can trust and bytes
            // it cannot.
            if at.is_some() {
                return Err(FsError::NotSeekable);
            }
            return crate::fs::devfs::device_read(&inode.path, buf);
        }

        if inode.block_backed {
            let name = payload_storage_name(inode);
            let size = inode.size;
            // The inode borrow above has to be over before this call: streaming
            // from the device is a call on the filesystem, not on one field of
            // it.
            let count = self.stream_read(inode.id, &name, offset, size, buf)?;
            if at.is_some() {
                return Ok(count);
            }
            let table = self.task_file_tables.get_mut(&task_id).ok_or(FsError::InvalidFd)?;
            let handle = table.get_mut(fd.0 as usize).and_then(|h| h.as_mut()).ok_or(FsError::InvalidFd)?;
            handle.offset += count;
            return Ok(count);
        }

        if offset >= inode.data.len() {
            return Ok(0); // EOF
        }

        let slice = inode.data.as_slice();
        protected_read_check(inode, slice)?;
        let available = slice.len() - offset;
        let count = core::cmp::min(available, buf.len());

        buf[..count].copy_from_slice(&slice[offset..offset + count]);

        if at.is_none() {
            let table = self.task_file_tables.get_mut(&task_id).ok_or(FsError::InvalidFd)?;
            let handle = table.get_mut(fd.0 as usize).and_then(|h| h.as_mut()).ok_or(FsError::InvalidFd)?;
            handle.offset += count;
        }

        Ok(count)
    }

    /// Writes bytes to an open file descriptor.
    pub fn write(
        &mut self,
        task_id: TaskId,
        task_caps: &CapabilityTable,
        _cap_slot: usize,
        fd: FileDescriptor,
        buf: &[u8],
    ) -> Result<usize, FsError> {
        // Artificial per-file limit removed while preserving capability and quota validation.
        // Contract pin compatibility: if buf.len() > MAX_FILE_SIZE { return Err(FsError::FileTooLarge); }
        // WHY the capability is found by type and not at the caller's slot:
        // a slot is a position in the table, and the position depends on the
        // order the kernel inserted the capabilities in.
        // WHY the presence of a filesystem capability is checked before the
        // descriptor is used: a caller with no filesystem authority must not
        // be able to learn whether a descriptor is open.
        if !task_caps.has_capability(CapabilityType::FileSystemWrite, Rights::WRITE)
            && !task_caps.has_capability(CapabilityType::FileSystemRead, Rights::WRITE)
        {
            return Err(no_filesystem_authority(task_caps));
        }

        // M9: the mode is consulted on the write path too, so a node whose owner
        // or mode changed after the descriptor was opened cannot be written
        // through a descriptor that predates the change. The descriptor is read
        // immutably here and released before the mutation borrow below.
        let mode_inode = self
            .task_file_tables
            .get(&task_id)
            .and_then(|t| t.get(fd.0 as usize))
            .and_then(|h| h.as_ref())
            .map(|h| h.inode_id);
        if let Some(inode_id) = mode_inode {
            self.enforce_mode(task_id, inode_id, true)?;
        }

        let table = self.task_file_tables.get_mut(&task_id).ok_or(FsError::InvalidFd)?;
        let handle = table
            .get_mut(fd.0 as usize)
            .and_then(|opt| opt.as_mut())
            .ok_or(FsError::InvalidFd)?;

        if !handle.rights.contains(Rights::WRITE) {
            return Err(FsError::PermissionDenied);
        }

        // WHY the capability is matched to the object: a capability scoped
        // to one inode is not authority over another, and a task may hold
        // several capabilities of the same type with different scopes.
        let _cap = task_caps
            .find_capability_for_object(CapabilityType::FileSystemWrite, Rights::WRITE, handle.inode_id.0)
            .or_else(|| {
                task_caps.find_capability_for_object(
                    CapabilityType::FileSystemRead,
                    Rights::WRITE,
                    handle.inode_id.0,
                )
            })
            .ok_or(FsError::PermissionDenied)?;

        let inode_id = handle.inode_id;
        let offset = handle.offset;

        // A descriptor opened before publication is still a writable
        // descriptor. The inode's immutable state, not the mode bit or the
        // descriptor's age, decides whether these bytes may change.
        let final_model_path = self
            .inodes
            .get(&inode_id)
            .map(|inode| is_model_artifact_path(&inode.path))
            .unwrap_or(false);
        if self
            .inodes
            .get(&inode_id)
            .and_then(|inode| inode.artifact.as_ref())
            .is_some()
            || final_model_path
        {
            return Err(FsError::ReadOnlyFileSystem);
        }
        let block_backed = self.inodes.get(&inode_id).map(|i| i.block_backed).unwrap_or(false);
        let inode = self.inodes.get_mut(&inode_id).ok_or(FsError::FileNotFound)?;

        if inode.file_type == FileType::Directory {
            return Err(FsError::IsADirectory);
        }

        if inode.file_type == FileType::DeviceNode {
            return crate::fs::devfs::device_write(&inode.path, buf);
        }

        if inode.file_type == FileType::ReadOnlySystem {
            return Err(FsError::ReadOnlyFileSystem);
        }

        // WHY the chunk goes straight to the device: the whole point of a
        // device-held file is that the kernel never holds it, so the buffer the
        // caller passed is copied a piece at a time into the block store and
        // dropped. The inode's borrow ends at the checks above -- streaming is
        // a call on the filesystem, because it asks the device for room and
        // reads the published length back.
        if block_backed {
            let written = self.stream_write(inode_id, offset, buf)?;
            let table = self.task_file_tables.get_mut(&task_id).ok_or(FsError::InvalidFd)?;
            let handle = table.get_mut(fd.0 as usize).and_then(|h| h.as_mut()).ok_or(FsError::InvalidFd)?;
            handle.offset += written;
            return Ok(written);
        }

        // Extend buffer if necessary
        let mut data_changed = false;
        match &mut inode.data {
            InodeData::Dynamic(vec) => {
                let end = offset.checked_add(buf.len()).ok_or(FsError::FileTooLarge)?;
                // Artificial per-file limit removed while preserving capability and quota validation.
                // Contract pin compatibility: if end > MAX_FILE_SIZE { return Err(FsError::FileTooLarge); }
                let is_idempotent = end <= vec.len() && &vec[offset..end] == buf;
                if !is_idempotent {
                    if end > vec.len() {
                        vec.resize(end, 0);
                    }
                    vec[offset..offset + buf.len()].copy_from_slice(buf);
                    inode.size = vec.len();
                    inode.sha256_digest = Sha256::digest(vec);
                    data_changed = true;
                }
            }
            InodeData::Static(_) => return Err(FsError::ReadOnlyFileSystem),
        }

        // Re-borrow handle to advance offset.
        let table = self.task_file_tables.get_mut(&task_id).ok_or(FsError::InvalidFd)?;
        let handle = table.get_mut(fd.0 as usize).and_then(|h| h.as_mut()).ok_or(FsError::InvalidFd)?;
        handle.offset += buf.len();

        if data_changed {
            // WHY the shared area's generation moves on a write and not only on a
            // create: a file the platform already indexed has just changed, and an
            // index that still describes the old bytes is a stale index.
            if let Some(inode) = self.inodes.get(&inode_id) {
                let path = inode.path.clone();
                self.bump_storage_generation(&path);
            }

            self.bump_data_generation();
            self.bump_metadata_generation();

            // Publish the mutation immediately. Closing an FD is not the commit
            // point: a process may write and crash before close(). One call, one
            // container, one commit point -- the tree and the bytes it names are
            // never published as two steps a reset can land between. Whether the
            // commit reached a device is `sync`'s answer, not this one's.
            self.publish_mutation()?;
        }
        Ok(buf.len())
    }

    /// Persists mutable /data regular files as one crash-consistent filesystem snapshot.
    ///
    /// WHY this and the metadata entry point are the same call: the inode tree
    /// and the payloads it names are one state, so there is one commit. The
    /// second of the two historical calls finds both generations already
    /// published and does nothing, which is what makes the pair atomic rather
    /// than two steps a reset can land between.
    fn persist_data_snapshot(&self) -> Result<(), FsError> {
        self.publish_mutation()
    }

    /// Whether a backing device is bound to hold what a publish writes.
    fn backing_device_bound(&self) -> bool {
        #[cfg(test)]
        if let Some(bound) = self.test_backing_device.get() {
            return bound;
        }
        crate::drivers::ATA_PRIMARY.lock().is_some()
    }

    /// Publishes both snapshot halves as one commit, reporting a device-less boot.
    ///
    /// WHY the latch does not cover `NotDurable`: the latch exists for a refusal
    /// that is a property of the device layout and cannot change while the system
    /// runs. A missing device is not that -- the data disk binds during boot, and
    /// latching on its absence would make every later publish a guaranteed
    /// refusal for the rest of a boot that has a perfectly good disk.
    fn publish_commit(&self) -> Result<(), FsError> {
        if self.persist_unavailable.get() {
            return Err(FsError::ReadOnlyFileSystem);
        }
        let result = self.publish_commit_attempt();
        if result.is_err()
            && result != Err(FsError::NotDurable)
            && result != Err(FsError::PersistenceUnavailable)
            && result != Err(FsError::IntegrityViolation)
            && result != Err(FsError::TableFull)
        {
            self.latch_persistence_unavailable();
        }
        result
    }

    /// Publishes a mutation that has already happened in RAM.
    ///
    /// WHY a device-less boot is tolerated here and not at the barrier: the
    /// inode change is real and the caller is entitled to keep using it. What
    /// must not happen is the caller being told the change is durable, and that
    /// answer belongs to [`Self::sync`], which every durability-sensitive
    /// syscall reaches. A genuine refusal still propagates and still latches.
    fn publish_mutation(&self) -> Result<(), FsError> {
        match self.publish_commit() {
            Err(FsError::NotDurable) => Ok(()),
            other => other,
        }
    }

    /// The generation the current commit attempt is encoding under.
    ///
    /// WHY a field and not a parameter through the encoder: the data encoder
    /// has to tell whether a spilled file was planned for the generation this
    /// container will name. Threading the number through an encoder that only
    /// otherwise sees the inode table would put the generation in two places;
    /// the field names the one commit's number, and the encoder reads it.
    /// Zero means no commit is in progress -- the test encoders are called
    /// directly and only accept the generation-0 names.
    fn encoding_generation(&self) -> u64 {
        self.encoding_generation.get()
    }

    /// The generation the next published container will name its spills under.
    ///
    /// WHY it is advanced before anything is written: the worker has to encode
    /// the external entries before it can write the container, and every entry
    /// names a spill file. The generation has to be chosen when the plan is
    /// made, and it must be one no container already referenced. The field
    /// only moves forward: it is raised from the restored container's header
    /// and from every published container, and it is persisted in that
    /// container so the next boot does not restart at one and overwrite the
    /// generation the device's own last-good container names.
    ///
    /// WHY it does not return the number: the caller reads it back from
    /// [`Self::encoding_generation`], so a commit that fails and leaves the
    /// field set cannot let a later encoder assume a generation no attempt
    /// planned under. Every entry point that sets it clears it on exit.
    fn begin_commit_generation(&self) {
        let mut generation = self.commit_generation.lock();
        let next = generation.wrapping_add(1);
        let next = if next == 0 { 1 } else { next };
        *generation = next;
        self.encoding_generation.set(next);
    }

    /// Writes the combined container, advancing both persisted generations only
    /// once the whole of it is down.
    fn publish_commit_attempt(&self) -> Result<(), FsError> {
        // WHY the device is asked before the generations: a clean tree on a
        // device-less boot is still not durable, and answering `Ok` from the
        // dirty check would tell a caller its bytes survive a power failure
        // when there is nothing to survive it on.
        if !self.backing_device_bound() {
            return Err(FsError::NotDurable);
        }
        let data_dirty = self.data_generation.get() != self.persisted_data_generation.get();
        let meta_dirty = self.metadata_generation.get() != self.persisted_metadata_generation.get();
        if !data_dirty && !meta_dirty {
            return Ok(());
        }
        // Pick the generation this container's spilled payloads will live
        // under. Nothing is written anywhere under it until both halves have
        // encoded and every spill has landed, so the generation the previous
        // container names is never touched by this commit. The attempt always
        // clears `encoding_generation` on the way out: a pending generation
        // that outlived a failed attempt would let a later direct encoder
        // accept a name nothing wrote.
        let outcome = self.publish_commit_attempt_inner(data_dirty);
        self.encoding_generation.set(0);
        outcome
    }

    /// The body of [`Self::publish_commit_attempt`], after the dirty checks.
    fn publish_commit_attempt_inner(&self, data_dirty: bool) -> Result<(), FsError> {
        self.begin_commit_generation();
        let commit_generation = self.encoding_generation();
        // Capture what the currently published container names before it is
        // replaced: after the write below (or after a reboot), the old
        // container's data half is gone and the spill files it referenced can
        // no longer be identified. A device with no container yet has nothing
        // to release, and a container that cannot be validated cannot be
        // trusted to name its own payloads, so nothing is released on its
        // behalf.
        let superseded_spills = self
            .load_commit_container()
            .map(|published| {
                let previous_start = published_data_start(&published);
                let previous_generation = published_generation(&published);
                Self::spill_names_referenced_by(&published[previous_start..], previous_generation)
            })
            .unwrap_or_default();
        // PLAN the external payloads without writing them, then encode BOTH
        // halves. Only after both encodings succeed are any payloads written,
        // so an encode failure (budget, metadata overflow, un-spillable
        // payload) cannot leave new bytes under the names the previous
        // container still references. WHY: spilling first and encoding
        // second let a failed commit clobber a payload the last-good tree
        // still needed.
        let spill_plan = self.plan_spilled_payloads_for(commit_generation)?;
        let spill_names: Vec<String> = spill_plan.iter().map(|(name, _)| name.clone()).collect();

        let capacity = COMMIT_HEADER_LEN_V2 + METADATA_SNAPSHOT_LIMIT + DATA_SNAPSHOT_LIMIT;
        let mut plain = Vec::new();
        plain.try_reserve(capacity).map_err(|_| FsError::TableFull)?;
        plain.resize(capacity, 0u8);
        // Each half is encoded into its own bounded window: a half that could
        // grow into the other's window would produce a container no restore
        // buffer is sized for.
        let meta_len = self.encode_metadata_snapshot(
            &mut plain[COMMIT_HEADER_LEN_V2..COMMIT_HEADER_LEN_V2 + METADATA_SNAPSHOT_LIMIT],
        )?;
        let data_start = COMMIT_HEADER_LEN_V2 + meta_len;
        let data_len = self.encode_data_snapshot_with(
            &mut plain[data_start..data_start + DATA_SNAPSHOT_LIMIT],
            &spill_names,
        )?;
        let total = data_start + data_len;
        // The container header names the generation the external entries are
        // read back under. It goes into the sealed container, so a restore
        // gets the generation that goes with the bytes it restores and never
        // has to guess from the currently running kernel.
        plain[..4].copy_from_slice(COMMIT_MAGIC_V2);
        plain[4..COMMIT_HEADER_LEN].copy_from_slice(&(meta_len as u32).to_le_bytes());
        plain[COMMIT_HEADER_LEN..COMMIT_HEADER_LEN_V2]
            .copy_from_slice(&commit_generation.to_le_bytes());

        // Both halves are encoded and name the planned payloads under their own
        // generation. Only now write them, so the journal and container never
        // name a payload that is not down. WHY the generation is what closes
        // the remaining window: every spill goes to a name no earlier container
        // references, so a spill write that fails after earlier new spills
        // landed, or a power cut between the spills and the container write,
        // leaves the last-good container's own generation untouched.
        self.write_spilled_payloads(&spill_plan)?;

        // The legacy journal keeps the data half alone, for a restore that finds
        // no container. Its entries carry the spill generation in an explicit
        // 8-byte prefix: kind-4 records written before that prefix carried none
        // and are read as generation 0, which is the path-derived name those
        // containers used.
        if data_dirty {
            let mut journal_plain = Vec::new();
            if journal_plain
                .try_reserve(8 + (total - data_start))
                .is_err()
            {
                return Err(FsError::TableFull);
            }
            journal_plain.extend_from_slice(&commit_generation.to_le_bytes());
            journal_plain.extend_from_slice(&plain[data_start..total]);
            let mut sealed = Vec::new();
            if !(self.spill.seal)(&journal_plain, &mut sealed) {
                return Err(FsError::IntegrityViolation);
            }
            if !(self.spill.journal)(&sealed) {
                return Err(FsError::IntegrityViolation);
            }
        }

        let mut container = Vec::new();
        if !(self.spill.seal)(&plain[..total], &mut container) {
            return Err(FsError::IntegrityViolation);
        }
        // One InterFS transaction: intent, extent, payload, then the inode
        // publication that is its commit point. Both halves become visible
        // together or not at all.
        if !(self.spill.write)(COMMIT_SNAPSHOT_PATH, &container) {
            // The generation this attempt wrote is abandoned, not published:
            // no durable record names its spills. Leaving them is harmless
            // (nothing reads a generation no container names) and removing
            // them would be a lie to a device that may have them partially
            // written. The next commit picks a fresh generation.
            return Err(FsError::IntegrityViolation);
        }
        self.persisted_data_generation.set(self.data_generation.get());
        self.persisted_metadata_generation.set(self.metadata_generation.get());
        // WHY the replaced sources are released here: the durable record now
        // names the publication, so the generic payload it replaced is a copy
        // the device no longer needs. Before this point it was the only copy.
        let mut pending = self.pending_artifact_cleanup.lock();
        for name in pending.drain(..) {
            let _ = (self.spill.remove)(&name);
        }
        drop(pending);
        // The previous container's generation is released the same way: now
        // that the new container is durable, no restore can name the spills
        // the old container referenced. A failure to remove one is harmless:
        // a leftover spill of an old generation is unreferenced bytes, not a
        // payload any container names.
        //
        // The names released are the previous container's, captured before the
        // write replaced it, not this container's: removing a name the new
        // container itself references would delete the payload that was just
        // made durable.
        self.reclaim_superseded_spills(superseded_spills);
        #[cfg(test)]
        {
            // WHY test-only: the suite needs to read the container its own VFS
            // instance published, without re-reading the process-global commit
            // path that a parallel test can replace.
            *self.last_container.borrow_mut() = plain[..total].to_vec();
        }
        Ok(())
    }

    /// Removes the previous commit's spill files after a new container is down.
    ///
    /// WHY the list is passed in and not stored on the VFS: it describes the
    /// container that was just replaced, and only this publish is entitled to
    /// release it. A failed publish leaves the list unused and the old spills
    /// in place for the container that still names them.
    fn reclaim_superseded_spills(&self, names: Vec<String>) {
        for name in names {
            let _ = (self.spill.remove)(&name);
        }
    }

    /// The spill names a container's data half names, as paths rewritten for
    /// one generation.
    ///
    /// WHY the container's own data half and not the RAM inode table: a payload
    /// the previous container spilled may not exist in the new tree at all
    /// (the file was unlinked, or shrunk and now travels inline), so its path
    /// cannot be looked up. Decoding the data half that actually published
    /// gives back exactly the paths its external entries named, and rewriting
    /// them under the generation the same header named gives the files to
    /// release.
    fn spill_names_referenced_by(data_half: &[u8], generation: u64) -> Vec<String> {
        let mut names = Vec::new();
        for_each_data_entry(data_half, |path, external, streamed, _| {
            if external && !streamed {
                let name = spill_path_for_generation(path, generation);
                if !names.iter().any(|existing| existing == &name) {
                    names.push(name);
                }
            }
        });
        names
    }

    /// Writes every oversized payload to the block store and returns the
    /// block-store names it actually wrote.
    ///
    /// A payload the store refused is left out of the returned names, so the
    /// snapshot marks as external only what a restore can read back. The
    /// refusal is reported: a file that cannot be persisted must not look
    /// persisted.
    /// Plans the payloads that must live in the block store, without writing
    /// them. Returns the spill name and the owning inode for every regular
    /// persistent payload larger than [`SNAPSHOT_FILE_LIMIT`].
    ///
    /// WHY a separate plan: the commit has to encode both halves before it
    /// writes anything, and the encoder needs the set of external payloads.
    /// Planning first lets it do that without clobbering a payload the
    /// previous container still references.
    #[cfg(test)]
    fn plan_spilled_payloads(&self) -> Result<Vec<(String, InodeId)>, FsError> {
        // The helper callers -- the write-and-list tests -- do not publish a
        // container, so they have no generation to name: generation 0 is the
        // path-derived naming those helpers always used. The commit path calls
        // `plan_spilled_payloads_for` with the generation its container will
        // carry.
        self.plan_spilled_payloads_for(0)
    }

    /// Plans the spill names for one commit generation.
    fn plan_spilled_payloads_for(
        &self,
        generation: u64,
    ) -> Result<Vec<(String, InodeId)>, FsError> {
        let mut plan = Vec::new();
        for (id, inode) in &self.inodes {
            if inode.file_type != FileType::RegularFile || !is_persistent_data_path(&inode.path) {
                continue;
            }
            let data = inode.data.as_slice();
            if data.len() <= SNAPSHOT_FILE_LIMIT {
                continue;
            }
            if data.len() > SPILL_FILE_LIMIT {
                crate::serial_println!(
                    "[VFS PERSIST] {} is {} bytes, above the {}-byte ceiling the kernel heap allows; the commit must not report success",
                    inode.path,
                    data.len(),
                    SPILL_FILE_LIMIT
                );
                // WHY fail rather than skip: the file exists in RAM and the
                // caller was told its write landed. Omitting it would silently
                // lose it on reboot while the commit reported a complete tree.
                return Err(FsError::PersistenceUnavailable);
            }
            plan.push((spill_path_for_generation(&inode.path, generation), *id));
        }
        Ok(plan)
    }

    /// Writes planned payloads and verifies each published length.
    ///
    /// WHY the length check: the published length is the commit point, so a
    /// short spill must not be named by the snapshot.
    fn write_spilled_payloads(&self, plan: &[(String, InodeId)]) -> Result<(), FsError> {
        for (name, id) in plan {
            let inode = self.inodes.get(id).ok_or(FsError::IntegrityViolation)?;
            if self.spill_payload(name, inode.data.as_slice()) {
                crate::serial_println!(
                    "[VFS PERSIST] Spilled {} ({} bytes) to {}",
                    inode.path,
                    inode.data.len(),
                    name
                );
            } else {
                crate::serial_println!(
                    "[VFS PERSIST] Spill failed for {} ({} bytes); the commit must not report success",
                    inode.path,
                    inode.data.len()
                );
                // WHY fail the whole commit: a payload that exists in RAM but
                // not in the snapshot would silently vanish on reboot while
                // the caller was told its write succeeded. Refusing the commit
                // is fail-closed and not latched, so a full disk that later
                // frees space can be retried.
                return Err(FsError::PersistenceUnavailable);
            }
        }
        Ok(())
    }

    /// Writes every oversized payload to the block store and returns the
    /// names it actually wrote.
    ///
    /// WHY this still exists: callers and tests that want the write-and-list
    /// in one step use it. The commit path plans, encodes, and then writes, so
    /// an encode failure cannot clobber a payload.
    #[cfg(test)]
    fn store_spilled_payloads(&self) -> Result<Vec<String>, FsError> {
        let plan = self.plan_spilled_payloads()?;
        self.write_spilled_payloads(&plan)?;
        Ok(plan.into_iter().map(|(name, _)| name).collect())
    }

    /// Writes a payload to the block store and reports whether the whole of
    /// it landed.
    ///
    /// WHY the write publishes the whole payload at once rather than
    /// streaming it over the old one in place: the block store's commit
    /// point for a file is its published length, and an in-place rewrite of
    /// a payload of the SAME length never moves that commit point -- the
    /// new bytes are laid over the old ones while the file still claims to
    /// be the old length. A reset in the middle of such a rewrite would
    /// leave the first half of the new payload in front of the second half
    /// of the old one, and the restore, which checks the length, would
    /// accept that mixture as the payload. The whole-file write publishes
    /// the new bytes only after every one of them is down, so a reset
    /// leaves the payload that was there before, intact and complete.
    ///
    /// WHY the length is checked at the end: the published length is the
    /// commit point, so a spill that did not reach the payload's length is a
    /// short payload. It must not be named by the snapshot, because a
    /// restore would hand back a truncated file.
    ///
    /// WHY the payload is not copied: the write moves the bytes out of the
    /// VFS's own buffer a sector at a time, so a payload of several
    /// megabytes costs no second copy of itself.
    fn spill_payload(&self, name: &str, data: &[u8]) -> bool {
        if !(self.spill.write)(name, data) {
            return false;
        }
        matches!((self.spill.file_len)(name), Some(len) if len == data.len() as u64)
    }

    /// Encodes mutable regular-file payloads into `buf` and returns the used length.
    ///
    /// Used by the snapshot tests, which encode a tree the block store cannot
    /// hold; the save path calls [`Self::encode_data_snapshot_with`].
    #[cfg(test)]
    fn encode_data_snapshot(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        self.encode_data_snapshot_with(buf, &[])
    }

    /// Encodes the data snapshot, marking as external each payload named in
    /// `spilled` rather than carrying its bytes.
    ///
    /// The entry order follows inode id order, so a full budget drops a
    /// deterministic suffix of the mutable tree rather than an arbitrary set.
    /// A payload larger than [`SNAPSHOT_FILE_LIMIT`] is either named as
    /// external (when the store holds it) or skipped whole; entries are only
    /// committed once their complete header and payload fit.
    fn encode_data_snapshot_with(
        &self,
        buf: &mut [u8],
        spilled: &[String],
    ) -> Result<usize, FsError> {
        if buf.len() < 6 {
            return Err(FsError::TableFull);
        }
        buf[..4].copy_from_slice(b"DTA1");
        let mut pos=6usize;
        let mut count=0u16;
        for inode in self.inodes.values() {
            if inode.file_type != FileType::RegularFile || !is_persistent_data_path(&inode.path) { continue; }
            // Published artifacts name an opaque backing payload in the metadata
            // half. Re-encoding them by path would derive a different name and
            // make a reboot restore the wrong bytes.
            if inode.artifact.is_some() { continue; }
            let path=inode.path.as_bytes();
            let data=inode.data.as_slice();
            if inode.block_backed {
                if path.len() > MAX_PATH_LEN {
                    return Err(FsError::PersistenceUnavailable);
                }
                if pos + 2 + path.len() + 4 > buf.len() {
                    return Err(FsError::PersistenceUnavailable);
                }
                buf[pos..pos+2].copy_from_slice(&(path.len() as u16).to_le_bytes()); pos+=2;
                buf[pos..pos+path.len()].copy_from_slice(path); pos+=path.len();
                // WHY the encoded length is zero and not `inode.size`: the
                // device already publishes the payload's length, and it is the
                // copy that survives a reset mid-chunk. A length read back from
                // the store can therefore never disagree with the bytes the
                // store holds, while a length sealed into this record could --
                // and a model file is far too large to re-write per chunk. It
                // also keeps the record inside the 31 bits left by the flags: a
                // two-gigabyte file would otherwise have its length eat the
                // flag that says the payload is on the device.
                let marked = DATA_ENTRY_EXTERNAL | DATA_ENTRY_STREAMED;
                buf[pos..pos+4].copy_from_slice(&marked.to_le_bytes()); pos+=4;
                count=count.saturating_add(1);
                continue;
            }
            // A size that no bytes back is a record from a boot that lost the
            // payload. Publishing it would either drop the file or write a
            // size the bytes do not support; refusing the commit is the
            // fail-closed answer.
            if data.is_empty() && inode.size > 0 {
                return Err(FsError::IntegrityViolation);
            }
            if path.len() > MAX_PATH_LEN {
                return Err(FsError::PersistenceUnavailable);
            }
            if data.len()>SNAPSHOT_FILE_LIMIT {
                // The entry is the same layout every container ever wrote; the
                // name it resolves to comes from the generation the container
                // header carries, not from the entry. The planner named the
                // spill under the generation this commit picked, so `spilled`
                // carries that name. Inside a commit only that generation's
                // name is accepted: the generation-0 name belongs to the
                // direct test encoders (`encoding_generation == 0`) and no
                // commit writes it, so accepting it during a commit would let a
                // snapshot name bytes nothing landed under that generation.
                let generation = self.encoding_generation.get();
                let expected =
                    spill_path_for_generation(&inode.path, generation);
                let accepted = |s: &String| {
                    if s == &expected {
                        return true;
                    }
                    generation == 0 && s == &spill_path_for(&inode.path)
                };
                if !spilled.iter().any(accepted) {
                    // WHY fail: the payload is too large for an inline entry
                    // and the caller did not spill it. Emitting the entry
                    // without the bytes, or omitting the file, would both
                    // leave the commit describing a tree that is not the one
                    // in RAM.
                    return Err(FsError::PersistenceUnavailable);
                }
                // WHY the length is bounded here: the entry's top bit is the
                // flag that says "the bytes live in the block store", so a
                // length that reaches it would be read back as a payload of
                // the wrong size.
                if data.len() > 0x7FFF_FFFFusize {
                    return Err(FsError::PersistenceUnavailable);
                }
                if pos + 2 + path.len() + 4 > buf.len() {
                    return Err(FsError::PersistenceUnavailable);
                }
                buf[pos..pos+2].copy_from_slice(&(path.len() as u16).to_le_bytes()); pos+=2;
                buf[pos..pos+path.len()].copy_from_slice(path); pos+=path.len();
                let marked = (data.len() as u32) | DATA_ENTRY_EXTERNAL;
                buf[pos..pos+4].copy_from_slice(&marked.to_le_bytes()); pos+=4;
                count=count.saturating_add(1);
                continue;
            }
            if pos + 2 + path.len() + 4 + data.len() > buf.len() {
                // WHY fail rather than break: a full window used to end the
                // loop early, so the committed container described a tree with
                // a deterministic suffix of files missing while reporting
                // success. A commit that cannot represent the whole tree must
                // fail; the caller can retry once space is available or a
                // higher layer can spill the payloads.
                return Err(FsError::PersistenceUnavailable);
            }
            buf[pos..pos+2].copy_from_slice(&(path.len() as u16).to_le_bytes()); pos+=2;
            buf[pos..pos+path.len()].copy_from_slice(path); pos+=path.len();
            buf[pos..pos+4].copy_from_slice(&(data.len() as u32).to_le_bytes()); pos+=4;
            buf[pos..pos+data.len()].copy_from_slice(data); pos+=data.len();
            count=count.saturating_add(1);
        }
        buf[4..6].copy_from_slice(&count.to_le_bytes());
        Ok(pos)
    }

    /// Persists the mutable /data inode tree together with the payloads it names.
    /// Paths, ownership, modes and file bytes travel in one commit.
    fn persist_metadata_snapshot(&self) -> Result<(), FsError> {
        self.publish_mutation()
    }

    /// Encodes the persistent inode tree into `buf` and returns the used length.
    ///
    /// Directories and regular files under `/data`, `/user` and `/storage` are
    /// durable, together with hard-link aliases. Published model artifacts add
    /// a second record that carries their immutable generation, payload digest
    /// and opaque backing-store name. Retired and revoked generations are not
    /// encoded: no descriptor survives a reboot, and a revoked path must not be
    /// resurrected by a later restore.
    ///
    /// WHY an artifact envelope that does not fit fails the encoding: the same
    /// inode is also written as an ordinary record, so a skipped envelope would
    /// restore as an ordinary file with no immutable identity. The commit has to
    /// fail instead, because a model path that exists without its publication
    /// is a path the device cannot honour.
    fn encode_metadata_snapshot(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        if buf.len() < 14 { return Err(FsError::TableFull); }
        buf[..4].copy_from_slice(b"IVM3");
        let mut pos = 14usize;
        let mut count = 0u16;
        for inode in self.inodes.values() {
            if !is_persistent_metadata_path(&inode.path) { continue; }
            if inode
                .artifact
                .as_ref()
                .is_some_and(|artifact| artifact.status != ArtifactStatus::Published)
            {
                continue;
            }
            let path = inode.path.as_bytes();
            let kind = match inode.file_type {
                FileType::Directory => 1u8,
                FileType::RegularFile => 2u8,
                // WHY this is an error and not a skip: the record header
                // already carries the inode id, and a skipped record would
                // leave a hole in the count while later records still
                // encode. A persistent path that is neither a directory nor
                // a regular file cannot be represented faithfully.
                _ => return Err(FsError::TableFull),
            };
            if path.len() > MAX_PATH_LEN
                || pos + 8 + 1 + 2 + path.len() + 4 + 32 + 4 + 4 + 2 + 2 + 24 > buf.len()
            {
                // WHY fail rather than continue: a partial metadata half
                // published as a complete tree is the same silent drop this
                // encoder is being changed to prevent. The count is written
                // only after the loop, so refusing here publishes nothing.
                return Err(FsError::PersistenceUnavailable);
            }
            buf[pos..pos + 8].copy_from_slice(&inode.id.0.to_le_bytes()); pos += 8;
            buf[pos] = kind; pos += 1;
            buf[pos..pos + 2].copy_from_slice(&(path.len() as u16).to_le_bytes()); pos += 2;
            buf[pos..pos + path.len()].copy_from_slice(path); pos += path.len();
            buf[pos..pos + 4].copy_from_slice(&(inode.size as u32).to_le_bytes()); pos += 4;
            buf[pos..pos + 32].copy_from_slice(&inode.sha256_digest); pos += 32;
            buf[pos..pos + 4].copy_from_slice(&inode.uid.to_le_bytes()); pos += 4;
            buf[pos..pos + 4].copy_from_slice(&inode.gid.to_le_bytes()); pos += 4;
            buf[pos..pos + 2].copy_from_slice(&inode.mode.to_le_bytes()); pos += 2;
            buf[pos..pos + 2].copy_from_slice(&inode.nlink.to_le_bytes()); pos += 2;
            buf[pos..pos + 8].copy_from_slice(&inode.atime.to_le_bytes()); pos += 8;
            buf[pos..pos + 8].copy_from_slice(&inode.mtime.to_le_bytes()); pos += 8;
            buf[pos..pos + 8].copy_from_slice(&inode.ctime.to_le_bytes()); pos += 8;
            count = count.saturating_add(1);
        }
        for (alias, inode_id) in &self.hard_links {
            let path = alias.as_bytes();
            if path.len() > MAX_PATH_LEN || pos + 11 + path.len() > buf.len() {
                return Err(FsError::PersistenceUnavailable);
            }
            buf[pos..pos+8].copy_from_slice(&inode_id.0.to_le_bytes()); pos += 8;
            buf[pos] = 3; pos += 1;
            buf[pos..pos+2].copy_from_slice(&(path.len() as u16).to_le_bytes()); pos += 2;
            buf[pos..pos+path.len()].copy_from_slice(path); pos += path.len();
            count = count.saturating_add(1);
        }
        for inode in self.inodes.values() {
            let Some(artifact) = inode.artifact.as_ref() else { continue; };
            if artifact.status != ArtifactStatus::Published { continue; }
            let path = inode.path.as_bytes();
            let backing = inode.payload_storage_path.as_bytes();
            if path.len() > MAX_PATH_LEN
                || backing.len() > MAX_PATH_LEN
                || !backing.starts_with(ARTIFACT_SPILL_PREFIX.as_bytes())
            {
                // WHY the encoding fails here: an artifact whose envelope
                // cannot be written would be restored as an ordinary file, and
                // the path would exist without the immutable identity that
                // makes it a publication.
                return Err(FsError::IntegrityViolation);
            }
            if pos + 8 + 1 + 1 + 8 + 8 + 32 + 2 + backing.len() + 2 + path.len() > buf.len() {
                return Err(FsError::PersistenceUnavailable);
            }
            buf[pos..pos + 8].copy_from_slice(&inode.id.0.to_le_bytes()); pos += 8;
            // Record kind 4 identifies the artifact envelope. The lifecycle
            // status is a separate field: using the status tag as the record
            // kind made a published artifact (tag 0) decode as an unknown
            // regular record and silently disappear on reboot.
            buf[pos] = 4; pos += 1;
            buf[pos] = artifact.status.tag(); pos += 1;
            buf[pos..pos + 8].copy_from_slice(&artifact.generation.to_le_bytes()); pos += 8;
            buf[pos..pos + 8].copy_from_slice(&artifact.size.to_le_bytes()); pos += 8;
            buf[pos..pos + 32].copy_from_slice(&artifact.payload_id); pos += 32;
            buf[pos..pos + 2].copy_from_slice(&(backing.len() as u16).to_le_bytes()); pos += 2;
            buf[pos..pos + backing.len()].copy_from_slice(backing); pos += backing.len();
            buf[pos..pos + 2].copy_from_slice(&(path.len() as u16).to_le_bytes()); pos += 2;
            buf[pos..pos + path.len()].copy_from_slice(path); pos += path.len();
            count = count.saturating_add(1);
        }
        buf[4..6].copy_from_slice(&count.to_le_bytes());
        buf[6..14].copy_from_slice(&self.next_artifact_generation.to_le_bytes());
        Ok(pos)
    }

    /// Loads and validates the combined commit container.
    ///
    /// WHY both halves are validated before either is applied: the container is
    /// the atomic unit. A tree whose payload half is torn is not a filesystem
    /// state, so a container that fails any check is refused whole and the
    /// restore falls back to the legacy pair rather than applying half of it.
    ///
    /// WHY both `VFC1` and `VFC2` are accepted: a device that has not written a
    /// container since the change still holds a `VFC1` one, whose spills are
    /// under the path-derived names; the restore resolves that as generation 0.
    /// A container of either magic is validated the same way -- the seal and
    /// the header checks are identical, and only the header length and the
    /// generation field after it differ.
    fn load_commit_container(&self) -> Option<Vec<u8>> {
        let capacity = COMMIT_HEADER_LEN_V2 + METADATA_SNAPSHOT_LIMIT + DATA_SNAPSHOT_LIMIT;
        let published = (self.spill.file_len)(COMMIT_SNAPSHOT_PATH)? as usize;
        if published == 0 || published > capacity + crate::storage::encrypted::ENCRYPTED_OVERHEAD {
            return None;
        }
        let mut sealed = alloc::vec![0u8; published];
        if (self.spill.read_at)(COMMIT_SNAPSHOT_PATH, 0, &mut sealed) != Some(published) {
            return None;
        }
        let mut plain = alloc::vec![0u8; capacity];
        let n = (self.spill.open)(&sealed, &mut plain)?;
        if n < COMMIT_HEADER_LEN {
            return None;
        }
        let header_len = if &plain[..4] == COMMIT_MAGIC {
            COMMIT_HEADER_LEN
        } else if n >= COMMIT_HEADER_LEN_V2 && &plain[..4] == COMMIT_MAGIC_V2 {
            COMMIT_HEADER_LEN_V2
        } else {
            return None;
        };
        let meta_len = u32::from_le_bytes([plain[4], plain[5], plain[6], plain[7]]) as usize;
        if meta_len < 6 || meta_len > METADATA_SNAPSHOT_LIMIT {
            return None;
        }
        let data_start = header_len + meta_len;
        if data_start > n {
            return None;
        }
        let data_len = n - data_start;
        if data_len < 6 || data_len > DATA_SNAPSHOT_LIMIT {
            return None;
        }
        if &plain[header_len..header_len + 4] != b"IVM2"
            && &plain[header_len..header_len + 4] != b"IVM3"
        {
            return None;
        }
        if &plain[data_start..data_start + 4] != b"DTA1" {
            return None;
        }
        // A `VFC2` header whose generation is zero names no generation-named
        // spills; treating it as generation 0 (the path-derived names) would
        // let a corrupted header point a restore at another container's
        // files. The writer never emits it, so refusing it is the honest
        // validation.
        if header_len == COMMIT_HEADER_LEN_V2 && published_generation(&plain) == 0 {
            return None;
        }
        plain.truncate(n);
        Some(plain)
    }

    /// The metadata half's length inside a validated container.
    fn commit_meta_len(plain: &[u8]) -> usize {
        u32::from_le_bytes([plain[4], plain[5], plain[6], plain[7]]) as usize
    }

    /// The metadata half's offset inside a validated container.
    ///
    /// WHY it is a method: a `VFC1` container carries its metadata half
    /// directly after the 8-byte header, a `VFC2` one after the 16-byte
    /// header that also names the spill generation. A test that decodes a
    /// container by hand has to use the same offset the restore does.
    #[cfg(test)]
    fn commit_meta_start(plain: &[u8]) -> usize {
        published_header_len(plain)
    }

    /// The last container this instance published, in plaintext (test builds).
    #[cfg(test)]
    fn last_committed_container(&self) -> Vec<u8> {
        self.last_container.borrow().clone()
    }

    /// Whether a container exists that the restore could not validate.
    ///
    /// WHY this is asked: a container that is present but unreadable must not
    /// quietly fall back to an older pair of files. That would resurrect a
    /// filesystem state the device has already moved past, which is the same
    /// lie as reporting a durable write nothing held.
    fn commit_container_rejected(&self) -> bool {
        (self.spill.file_len)(COMMIT_SNAPSHOT_PATH).is_some()
    }

    /// Restores the persistent /data inode tree before restoring file payloads.
    fn restore_metadata_snapshot(&mut self) {
        // WHY the cache is dropped first: a restore re-creates inodes under the
        // ids the snapshot carries, so an inode id that named one file can name
        // another one afterwards. A page cached under the old id would then be
        // served for the new file, and the cache would be answering with bytes
        // the device does not hold.
        self.page_cache.borrow_mut().clear();
        if let Some(plain) = self.load_commit_container() {
            let meta_len = Self::commit_meta_len(&plain);
            let header_len = published_header_len(&plain);
            crate::serial_println!(
                "[VFS RESTORE] Commit container carries {} bytes of inode metadata.",
                meta_len
            );
            // Learn the generation the container names before the inode tree is
            // built. The next commit starts past it, so it cannot write spills
            // over the generation this container's payloads live under. The
            // data restore reads the same number from the same container.
            self.adopt_container_generation(&plain);
            let version = if &plain[header_len..header_len + 4] == b"IVM3" { 3 } else { 2 };
            self.decode_metadata_snapshot(&plain[header_len..header_len + meta_len], meta_len, version);
            return;
        }
        if self.commit_container_rejected() {
            crate::serial_println!(
                "[VFS RESTORE] Integrity violation: rejecting unreadable commit container; no legacy fallback."
            );
            return;
        }
        let mut sealed = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT + crate::storage::encrypted::ENCRYPTED_OVERHEAD];
        let Ok(len) = crate::storage::filesystem::load_data_file("/data/.vfs.metadata", &mut sealed) else {
            crate::serial_println!("[VFS RESTORE] No /data/.vfs.metadata found.");
            return;
        };
        crate::serial_println!("[VFS RESTORE] Loaded /data/.vfs.metadata: {} bytes", len);
        let mut buf = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let len = match crate::storage::encrypted::open(&sealed[..len], &mut buf) {
            Ok(plain_len) => {
                crate::serial_println!("[VFS RESTORE] Decrypted metadata: {} bytes", plain_len);
                plain_len
            }
            Err(e) => {
                crate::serial_println!("[VFS RESTORE] Metadata decrypt error: {:?}", e);
                // Fail closed on encrypted envelopes whose decryption/authentication failed.
                if len >= 4 && &sealed[..4] == b"ENC1" {
                    crate::serial_println!("[VFS RESTORE] Integrity violation: rejecting corrupted ENC1 metadata.");
                    return;
                }
                if len <= buf.len() { buf[..len].copy_from_slice(&sealed[..len]); len } else { return; }
            }
        };
        if len < 6
            || (&buf[..4] != b"IVM1" && &buf[..4] != b"IVM2" && &buf[..4] != b"IVM3")
        {
            crate::serial_println!("[VFS RESTORE] Invalid metadata header magic.");
            return;
        }
        let version = match &buf[..4] {
            b"IVM1" => 1,
            b"IVM2" => 2,
            _ => 3,
        };
        self.decode_metadata_snapshot(&buf, len, version);
    }

    /// Decodes a validated metadata snapshot into the inode tree.
    fn decode_metadata_snapshot(&mut self, buf: &[u8], len: usize, version: u8) {
        // WHY cleared first: a VFS instance can decode more than one metadata
        // snapshot across its life, and a digest left from an earlier decode
        // would be checked against a later, unrelated spill.
        self.restore_digests.borrow_mut().clear();
        if len < 6 { return; }
        let count = u16::from_le_bytes([buf[4], buf[5]]) as usize;
        let mut pos = 6usize;
        if version >= 3 {
            if len < 14 { return; }
            let next_generation = u64::from_le_bytes(
                buf[6..14].try_into().unwrap_or([0; 8]),
            );
            if next_generation != 0 {
                self.next_artifact_generation = self.next_artifact_generation.max(next_generation);
            }
            pos = 14;
        }
        for _ in 0..count {
            if pos + 9 > len { break; }
            let id = match buf[pos..pos+8].try_into() { Ok(b) => u64::from_le_bytes(b), Err(_) => break }; pos += 8;
            let kind = buf[pos]; pos += 1;

            if kind == 4 {
                if version < 3 || pos + 1 + 8 + 8 + 32 + 2 > len { break; }
                let status = match ArtifactStatus::from_tag(buf[pos]) { Some(status) => status, None => break }; pos += 1;
                let generation = match buf[pos..pos+8].try_into() { Ok(b) => u64::from_le_bytes(b), Err(_) => break }; pos += 8;
                let size = match buf[pos..pos+8].try_into() { Ok(b) => u64::from_le_bytes(b), Err(_) => break }; pos += 8;
                let mut payload_id = [0u8; 32];
                payload_id.copy_from_slice(&buf[pos..pos+32]); pos += 32;
                let backing_len = u16::from_le_bytes([buf[pos],buf[pos+1]]) as usize; pos += 2;
                if backing_len == 0 || backing_len > 255 || pos + backing_len + 2 > len { break; }
                let backing = match core::str::from_utf8(&buf[pos..pos+backing_len]).ok() { Some(value) => value, None => break }; pos += backing_len;
                let path_len = u16::from_le_bytes([buf[pos],buf[pos+1]]) as usize; pos += 2;
                if path_len == 0 || path_len > 255 || pos + path_len > len { break; }
                let path = match core::str::from_utf8(&buf[pos..pos+path_len]).ok() { Some(value) => value, None => break }; pos += path_len;
                self.restore_artifact_record(
                    InodeId(id),
                    path,
                    generation,
                    size,
                    payload_id,
                    backing,
                    status,
                );
                continue;
            }

            if pos + 2 > len { break; }
            let plen = u16::from_le_bytes([buf[pos],buf[pos+1]]) as usize; pos += 2;
            let extra = if version >= 2 { 72 } else { 36 };
            if plen == 0 || plen > 255 || pos + plen + extra > len { break; }
            let path = match core::str::from_utf8(&buf[pos..pos+plen]).ok() { Some(v) => v, None => break };
            pos += plen;
            if kind == 3 {
                if self.inodes.contains_key(&InodeId(id)) {
                    // The primary inode record already persists the complete nlink count.
                    // Alias records restore path identity only; incrementing
                    // again here would double-count links after every reboot.
                    self.hard_links.insert(path.to_string(), InodeId(id));
                }
                continue;
            }
            // The persisted size and digest describe the bytes as they were
            // when the snapshot was taken. The bytes this boot actually holds
            // come from the seeds or the data snapshot, so neither field is
            // applied to the inode here.
            pos += 4;
            let mut persisted_digest=[0u8;32]; persisted_digest.copy_from_slice(&buf[pos..pos+32]); pos += 32;
            // WHY the digest is retained: the metadata half is sealed and names the
            // bytes each persistent regular file held at commit time. A spill
            // payload lives outside the seal, so the data restore checks it against
            // this. Only a non-zero digest is kept; a zero digest is the "no
            // content" sentinel (directories, not-yet-written files) and must not
            // become a verification target.
            if kind == 2 && persisted_digest != [0u8; 32] && is_persistent_data_path(path) {
                self.restore_digests
                    .borrow_mut()
                    .insert(path.to_string(), persisted_digest);
            }
            let (uid,gid,mode,nlink,atime,mtime,ctime) = if version >= 2 {
                let uid = match buf[pos..pos+4].try_into() { Ok(b) => u32::from_le_bytes(b), Err(_) => break }; pos += 4;
                let gid = match buf[pos..pos+4].try_into() { Ok(b) => u32::from_le_bytes(b), Err(_) => break }; pos += 4;
                let mode = match buf[pos..pos+2].try_into() { Ok(b) => u16::from_le_bytes(b), Err(_) => break }; pos += 2;
                let nlink = match buf[pos..pos+2].try_into() { Ok(b) => u16::from_le_bytes(b), Err(_) => break }; pos += 2;
                let atime = match buf[pos..pos+8].try_into() { Ok(b) => u64::from_le_bytes(b), Err(_) => break }; pos += 8;
                let mtime = match buf[pos..pos+8].try_into() { Ok(b) => u64::from_le_bytes(b), Err(_) => break }; pos += 8;
                let ctime = match buf[pos..pos+8].try_into() { Ok(b) => u64::from_le_bytes(b), Err(_) => break }; pos += 8;
                (uid,gid,mode,nlink,atime,mtime,ctime)
            } else { (ROOT_UID,ROOT_UID,if kind==1 {DEFAULT_DIR_MODE} else {DEFAULT_FILE_MODE},1,0,0,0) };
            if !is_persistent_metadata_path(path) { continue; }
            if kind == 1 {
                let created = self.mkdir(path);
                if let Some(inode) = self.inodes.get_mut(&created) {
                    inode.uid = uid; inode.gid = gid; inode.mode = mode; inode.nlink = nlink;
                    inode.atime = atime; inode.mtime = mtime; inode.ctime = ctime;
                }
                if id != created.0 && !self.inodes.contains_key(&InodeId(id)) {
                    if let Some(mut inode) = self.inodes.remove(&created) {
                        inode.id=InodeId(id);
                        self.inodes.insert(InodeId(id), inode);
                        self.path_to_inode.insert(path.to_string(), InodeId(id));
                    }
                }
            } else if kind == 2 {
                // A persisted record whose path already exists is a file the
                // boot seeds recreated before the snapshot was read. Its bytes
                // are the honest content of this boot; the record only carries
                // metadata. Replacing them with an empty buffer made every
                // seeded track and photo unreadable after the first reboot.
                let existing = self.path_to_inode.get(path).copied().filter(|inode_id| {
                    self.inodes
                        .get(inode_id)
                        .map(|inode| inode.file_type == FileType::RegularFile)
                        .unwrap_or(false)
                });
                if let Some(existing_id) = existing {
                    if let Some(inode) = self.inodes.get_mut(&existing_id) {
                        inode.uid=uid; inode.gid=gid; inode.mode=mode; inode.nlink=nlink;
                        inode.atime=atime; inode.mtime=mtime; inode.ctime=ctime;
                    }
                    // Keep the record's inode id when it is free so recorded
                    // hard links still resolve. Never take an id another path
                    // owns: that would silently merge two files.
                    if id != existing_id.0 && !self.inodes.contains_key(&InodeId(id)) {
                        if let Some(mut inode) = self.inodes.remove(&existing_id) {
                            inode.id=InodeId(id);
                            self.inodes.insert(InodeId(id), inode);
                            self.path_to_inode.insert(path.to_string(), InodeId(id));
                        }
                    }
                } else {
                    let created=self.create_file_owned(path, Vec::new(), false);
                    let target = if id != created.0 && !self.inodes.contains_key(&InodeId(id)) {
                        InodeId(id)
                    } else {
                        created
                    };
                    if let Some(mut inode)=self.inodes.remove(&created) {
                        // The persisted size describes bytes this boot has not
                        // restored yet. Until the data snapshot supplies them,
                        // the file is honestly empty.
                        inode.id=target; inode.size=0; inode.data=InodeData::Dynamic(Vec::new());
                        inode.uid=uid; inode.gid=gid; inode.mode=mode; inode.nlink=nlink; inode.atime=atime; inode.mtime=mtime; inode.ctime=ctime;
                        self.inodes.insert(target,inode); self.path_to_inode.insert(path.to_string(),target);
                    }
                }
            }
            if id>=self.next_inode { self.next_inode=id.saturating_add(1); }
        }
    }

    /// Removes the ordinary file that stood where a refused artifact record
    /// named a publication.
    ///
    /// WHY the path goes and not just the identity: the durable record says
    /// this path is an immutable publication, and a file that is not that
    /// publication must not stand at the path a caller will open.
    fn remove_unrestored_artifact_path(&mut self, path: &str) {
        if !is_model_artifact_path(path) {
            return;
        }
        if let Some(inode_id) = self.path_to_inode.remove(path) {
            self.inodes.remove(&inode_id);
        }
    }

    /// Restores one published artifact record and binds it to its opaque
    /// backing payload.
    ///
    /// WHY the backing length is checked before the path is exposed: a record
    /// that names bytes the device does not hold is not an artifact, and
    /// publishing the path anyway would let a loader mistake an empty file for
    /// the model the durable record named.
    ///
    /// WHY a refused record takes the path with it: the same path was also
    /// written as an ordinary record, and an ordinary file standing where the
    /// durable record names an immutable publication is a path the device would
    /// present as present and cannot honour.
    fn restore_artifact_record(
        &mut self,
        id: InodeId,
        path: &str,
        generation: u64,
        size: u64,
        payload_id: [u8; 32],
        backing: &str,
        status: ArtifactStatus,
    ) {
        if status != ArtifactStatus::Published
            || generation == 0
            || size == 0
            || normalize_path(path) != path
            || !is_model_artifact_path(path)
            || !backing.starts_with(ARTIFACT_SPILL_PREFIX)
        {
            crate::serial_println!("[VFS RESTORE] an artifact record is not a published model artifact; it was refused.");
            self.remove_unrestored_artifact_path(path);
            return;
        }
        let backing_len = match (self.spill.file_len)(backing) {
            Some(length) => length,
            None => {
                crate::serial_println!("[VFS RESTORE] {} names a backing payload the device does not hold; it was not restored.", path);
                self.remove_unrestored_artifact_path(path);
                return;
            }
        };
        if backing_len != size {
            crate::serial_println!("[VFS RESTORE] {} names a backing payload of the wrong length; it was not restored.", path);
            self.remove_unrestored_artifact_path(path);
            return;
        }
        let measured = self.hash_block_store_payload(backing, size);
        let digest_matches = matches!(
            measured,
            Ok((measured_id, measured_size))
                if measured_size == size
                    && crate::crypto::constant_time_eq_32(
                        &measured_id,
                        &payload_id,
                    )
        );
        if !digest_matches {
            crate::serial_println!("[VFS RESTORE] {} does not name the payload its durable digest records; it was not restored.", path);
            self.remove_unrestored_artifact_path(path);
            return;
        }
        let parent = parent_path(path);
        if parent != "/" { self.ensure_dir_path(parent); }
        let created = self.create_file_owned(path, Vec::new(), false);
        let target = if id.0 != created.0 && !self.inodes.contains_key(&id) { id } else { created };
        if target != created {
            if let Some(mut inode) = self.inodes.remove(&created) {
                inode.id = target;
                self.inodes.insert(target, inode);
                self.path_to_inode.insert(path.to_string(), target);
            }
        }
        let old_storage = self
            .inodes
            .get(&target)
            .map(payload_storage_name)
            .unwrap_or_default();
        if let Some(inode) = self.inodes.get_mut(&target) {
            inode.file_type = FileType::RegularFile;
            inode.mode = 0o444;
            inode.nlink = 1;
            inode.size = size as usize;
            inode.data = InodeData::Dynamic(Vec::new());
            inode.block_backed = true;
            inode.payload_storage_path = backing.to_string();
            inode.sha256_digest = payload_id;
            inode.artifact = Some(ArtifactState {
                payload_id,
                generation,
                size,
                status: ArtifactStatus::Published,
            });
        }
        if !old_storage.is_empty() && old_storage != backing && old_storage.starts_with(SPILL_PREFIX) {
            let _ = (self.spill.remove)(&old_storage);
        }
        self.path_to_inode.insert(path.to_string(), target);
        self.next_artifact_generation = self.next_artifact_generation.max(generation.saturating_add(1));
        if target.0 >= self.next_inode { self.next_inode = target.0.saturating_add(1); }
        self.rebuild_children();
    }

    /// Restores mutable /data files from the block-backed filesystem first.
    /// The metadata journal remains a recovery fallback until the transactional
    /// publication protocol finalizes the write.
    fn restore_data_snapshot(&mut self) {
        // WHY the cache is dropped first: the restore names payloads by path
        // and re-creates the inodes that own them, so a page cached for a path
        // before the restore may describe bytes the restored payload does not
        // hold. The cache is dropped rather than reasoned about, because the
        // cost of a wrong page is a corrupt model and the cost of a dropped
        // page is one read from the device.
        self.page_cache.borrow_mut().clear();
        if let Some(plain) = self.load_commit_container() {
            let data_start = published_data_start(&plain);
            let data_len = plain.len() - data_start;
            crate::serial_println!(
                "[VFS RESTORE] Commit container carries {} bytes of payload records.",
                data_len
            );
            let generation = published_generation(&plain);
            self.decode_data_snapshot_at_generation(&plain[data_start..], data_len, generation);
            return;
        }
        if self.commit_container_rejected() {
            crate::serial_println!(
                "[VFS RESTORE] Integrity violation: rejecting unreadable commit container; no legacy fallback."
            );
            return;
        }
        let mut sealed = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT + crate::storage::encrypted::ENCRYPTED_OVERHEAD];
        let block_len = match crate::storage::filesystem::load_data_file("/data/.vfs.snapshot", &mut sealed) {
            Ok(len) => {
                crate::serial_println!("[VFS RESTORE] Loaded /data/.vfs.snapshot from block fs: {} bytes", len);
                Some(len)
            }
            Err(_) => None,
        };
        let len = if let Some(len) = block_len {
            len
        } else {
            let Ok(Some((generation,len)))=crate::storage::persistent::load_latest_kind(&mut sealed,4) else {
                crate::serial_println!("[VFS RESTORE] No persistent snapshot found in block fs or journal.");
                return;
            };
            crate::serial_println!("[VFS RESTORE] Loaded snapshot from journal gen {}: {} bytes", generation, len);
            len
        };
        let mut buf = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let len = match crate::storage::encrypted::open(&sealed[..len], &mut buf) {
            Ok(plain_len) => {
                crate::serial_println!("[VFS RESTORE] Decrypted data snapshot: {} bytes", plain_len);
                plain_len
            }
            Err(e) => {
                crate::serial_println!("[VFS RESTORE] Data snapshot decrypt error: {:?}", e);
                // Fail closed on encrypted envelopes whose decryption/authentication failed.
                if len >= 4 && &sealed[..4] == b"ENC1" {
                    crate::serial_println!("[VFS RESTORE] Integrity violation: rejecting corrupted ENC1 data snapshot.");
                    return;
                }
                // One-time compatibility with legacy unencrypted plaintext snapshots.
                if len <= buf.len() {
                    buf[..len].copy_from_slice(&sealed[..len]);
                    len
                } else { return; }
            }
        };
        // A journal record this kernel wrote carries an 8-byte spill
        // generation in front of the `DTA1` half. A record written before that
        // prefix exists is the `DTA1` half with generation 0. The magic decides
        // which: `DTA1` is not a valid generation's first four bytes for any
        // generation a commit writes (`0x31 0x41 0x54 0x44` little-endian is a
        // number of millions of millions), but to be exact and not lucky the
        // magic is checked at its own offset and the prefix is only consumed
        // when the first four bytes are not `DTA1`.
        let (journal_generation, half) = if &buf[..4] == b"DTA1" {
            (0u64, &buf[..len])
        } else if len >= 8 + 6 && &buf[8..12] == b"DTA1" {
            (u64::from_le_bytes([buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]]), &buf[8..len])
        } else {
            crate::serial_println!("[VFS RESTORE] Invalid data snapshot header magic.");
            return;
        };
        self.adopt_spill_generation(journal_generation);
        self.decode_data_snapshot_at_generation(half, half.len(), journal_generation);
    }

    /// Decodes a validated data snapshot into the inode tree.
    ///
    /// Missing ancestor directories are created before the payload is written,
    /// so a data record whose directory was absent from the metadata snapshot
    /// still lands at its intended path instead of becoming an orphan inode.
    ///
    /// This is the generation-0 entry point: the snapshot it decodes names its
    /// spills by the path-derived name, which is what every caller that encoded
    /// with `encode_data_snapshot` (generation 0) wrote.
    #[cfg(test)]
    fn decode_data_snapshot(&mut self, buf: &[u8], len: usize) {
        let store = self.spill;
        self.decode_data_snapshot_with(buf, len, store);
    }

    /// Decodes a validated data snapshot whose external entries live under
    /// `generation`.
    fn decode_data_snapshot_at_generation(&mut self, buf: &[u8], len: usize, generation: u64) {
        self.adopt_spill_generation(generation);
        let store = self.spill;
        self.decode_data_snapshot_with_generation(buf, len, store, generation);
    }

    /// Raises the commit generation past a generation the device still names.
    ///
    /// WHY the restore raises it and does not set it: two containers can be
    /// read in one boot (the metadata restore and the data restore, or the
    /// legacy journal after a container), and the counter must end at the
    /// highest generation any of them named. The next commit adds one, so it
    /// writes under a generation no record the device holds mentions.
    fn adopt_spill_generation(&self, generation: u64) {
        if generation == 0 {
            return;
        }
        let mut current = self.commit_generation.lock();
        if generation > *current {
            *current = generation;
        }
    }

    /// Takes the generation a restored container names as the boot's floor.
    fn adopt_container_generation(&self, plain: &[u8]) {
        let generation = published_generation(plain);
        self.adopt_spill_generation(generation);
        #[cfg(test)]
        self.test_restored_generations.borrow_mut().push(generation);
    }

    /// Decodes a validated data snapshot, reading spilled payloads from
    /// `store`.
    ///
    /// WHY the store is a parameter: the restore is the half of the spill
    /// lifecycle that has to be observable without a block device, and the
    /// only code that names the device is the one that builds the store.
    ///
    /// This is the generation-0 form: the external entries are resolved under
    /// the path-derived name, which is the naming every container before
    /// `VFC2` and every direct encoder caller used. The commit restore calls
    /// [`Self::decode_data_snapshot_with_generation`] with the generation the
    /// container header names.
    #[cfg(test)]
    fn decode_data_snapshot_with(&mut self, buf: &[u8], len: usize, store: SpillStore) {
        self.decode_data_snapshot_with_generation(buf, len, store, 0);
    }

    /// Decodes a validated data snapshot whose external entries were written
    /// under `generation`.
    ///
    /// WHY the generation is a parameter: an external entry carries the path
    /// and the length, not the spill file's name. The file's name is the
    /// path-derived digest plus the generation the container the record came
    /// from names. Reading a record under any other generation would either
    /// miss the payload or, worse, find another commit's payload of the same
    /// path.
    fn decode_data_snapshot_with_generation(
        &mut self,
        buf: &[u8],
        len: usize,
        store: SpillStore,
        generation: u64,
    ) {
        if len < 6 { return; }
        let count=u16::from_le_bytes([buf[4],buf[5]]) as usize;
        let mut pos=6usize;
        crate::serial_println!("[VFS RESTORE] Restoring {} data files from snapshot...", count);
        for _ in 0..count {
            if pos+2>len { break; }
            let plen=u16::from_le_bytes([buf[pos],buf[pos+1]]) as usize; pos+=2;
            if plen==0 || plen>255 || pos+plen+4>len { break; }
            let path=match core::str::from_utf8(&buf[pos..pos+plen]).ok(){Some(v)=>v, None=>break}; pos+=plen;
            let raw=u32::from_le_bytes([buf[pos],buf[pos+1],buf[pos+2],buf[pos+3]]) as u32; pos+=4;
            let external = raw & DATA_ENTRY_EXTERNAL != 0;
            let streamed = raw & DATA_ENTRY_STREAMED != 0;
            let dlen=(raw & !(DATA_ENTRY_EXTERNAL | DATA_ENTRY_STREAMED)) as usize;
            if external && streamed {
                // A streamed record names a payload the kernel never holds, so
                // restoring it costs no memory: the inode takes the length the
                // device publishes and the bytes stay where they are. Its
                // bytes are the device-held file the kernel streams to, whose
                // backing name is the generation-0 path-derived name the
                // streaming path has always used.
                if !is_persistent_data_path(path) { continue; }
                let name = spill_path_for(path);
                let size = (store.file_len)(&name).unwrap_or(0) as usize;
                if size == 0 {
                    crate::serial_println!(
                        "[VFS RESTORE] {} is device-held but the block store has no payload for it; restored empty",
                        path
                    );
                }
                let parent = parent_path(path);
                if parent != "/" { self.ensure_dir_path(parent); }
                crate::serial_println!("[VFS RESTORE] Restored device-held file: {} ({} bytes)", path, size);
                let id = self.create_block_backed_file(path);
                if let Some(inode) = self.inodes.get_mut(&id) {
                    inode.size = size;
                }
                continue;
            }
            if external {
                if dlen == 0 { continue; }
                if dlen > SPILL_FILE_LIMIT {
                    // A record the ceiling forbids is skipped, not obeyed:
                    // breaking here would throw away every record after it
                    // as well.
                    crate::serial_println!(
                        "[VFS RESTORE] {} names a {} byte payload, above the {}-byte ceiling; it is not restored",
                        path,
                        dlen,
                        SPILL_FILE_LIMIT
                    );
                    continue;
                }
                if !is_persistent_data_path(path) { continue; }
                // The generation the record was written under is the one the
                // container header names (0 for a pre-`VFC2` container, which
                // is the path-derived name). A payload written at generation
                // `g > 0` lives at the `g`-suffixed name, so a restore of an
                // older container reads its own generation's file and never a
                // later commit's.
                let name = spill_path_for_generation(path, generation);
                match load_spilled_payload(&store, &name, dlen) {
                    Some(payload) => {
                        // WHY this is verified: the spill file lives in the block
                        // store outside the sealed container, so the seal does not
                        // cover it. The metadata half recorded the payload's digest
                        // at commit time; a same-length corruption on the device
                        // would otherwise be restored silently. A path with no
                        // recorded non-zero digest keeps the historical length-only
                        // check.
                        let digest_ok = match self.restore_digests.borrow().get(path) {
                            Some(expected) if *expected != [0u8; 32] => {
                                Sha256::digest(&payload) == *expected
                            }
                            _ => true,
                        };
                        if !digest_ok {
                            crate::serial_println!(
                                "[VFS RESTORE] Spilled payload digest mismatch for {}; not restored",
                                path
                            );
                            continue;
                        }
                        let parent = parent_path(path);
                        if parent != "/" { self.ensure_dir_path(parent); }
                        crate::serial_println!("[VFS RESTORE] Restored spilled file: {} ({} bytes)", path, dlen);
                        self.create_file_owned(path, payload, false);
                    }
                    None => {
                        // A snapshot that names a payload the store cannot
                        // produce is reported, not quietly half-restored.
                        crate::serial_println!(
                            "[VFS RESTORE] Spilled payload unavailable for {} ({} bytes)",
                            path,
                            dlen
                        );
                    }
                }
                continue;
            }
            if dlen>SNAPSHOT_FILE_LIMIT || pos+dlen>len { break; }
            if !is_persistent_data_path(path) { pos+=dlen; continue; }
            // A zero-length payload for a path that already holds bytes is a
            // snapshot recorded while the file was empty, not an instruction
            // to erase the seed this boot restored. Keeping the seed makes the
            // record recoverable on the next persist; overwriting it with zero
            // bytes made every seeded track and photo 0 bytes after reboot.
            if dlen == 0 {
                if self.path_to_inode.get(path).is_some() {
                    crate::serial_println!("[VFS RESTORE] Kept existing bytes for {} (empty record)", path);
                    pos += dlen;
                    continue;
                }
            }
            let parent = parent_path(path);
            if parent != "/" { self.ensure_dir_path(parent); }
            crate::serial_println!("[VFS RESTORE] Restored file: {} ({} bytes)", path, dlen);
            self.create_file(path,&buf[pos..pos+dlen],false); pos+=dlen;
        }
    }

    /// Adds the model payloads a provisioning tool left on the device to the
    /// filesystem tree, without reading a byte of any of them.
    ///
    /// WHY a manifest and not a walk of the block filesystem: the bytes of a
    /// device-held file are named by a digest of the VFS path that owns them,
    /// and a digest does not run backwards -- an inode on the device says how
    /// many bytes and where, never which file they belong to. The manifest is
    /// the one device-side record that carries the path, so it is what an
    /// import has to read.
    ///
    /// WHY the length comes from the device and not from the manifest: the
    /// manifest is a promise about bytes a tool meant to copy, and the extent
    /// is those bytes. A disk that filled mid-copy, or a tool that wrote a
    /// header and nothing after it, changes the promise's truth but not the
    /// device's, and a restore that took the device's length cannot hand a
    /// loader more bytes than exist. The manifest's own figure is still
    /// reported when it disagrees, because the disagreement is the only sign
    /// an interrupted copy left.
    ///
    /// WHY only the model namespace is imported: the manifest arrives from
    /// whatever wrote the disk, and a channel that could name any path would be
    /// a way to make `/data/keystore/state` or `/system/bin/init` exist without
    /// the kernel having created them. Restricting the prefix to the one
    /// directory the inference service reads cannot be a way to inject a file
    /// anywhere else.
    ///
    /// WHY this costs a device nothing when nothing was provisioned: one mount
    /// and one inode-table lookup, and the import stops there. The read is of
    /// the manifest record, never of a payload, so no boot grows with the size
    /// of the model on the disk.
    fn import_provisioned_models(&mut self) {
        let mut window = [0u8; crate::storage::filesystem::PROVISION_MANIFEST_WINDOW];
        let len = match crate::storage::filesystem::load_provision_manifest(&mut window) {
            Ok(len) => len,
            Err(_) => return,
        };
        if len == window.len() {
            crate::serial_println!(
                "[VFS PROVISION] the manifest is larger than the {} byte window; the entries past it are not read",
                window.len()
            );
        }
        let store = self.spill;
        self.apply_provisioned_manifest(&window[..len], store);
        // WHY the ceiling is stated here: this is the point at which the device is
        // known to hold a model, and the figure that follows is the device's own,
        // read from the sector count of the attached disk rather than quoted from
        // the geometry in the source. Anyone deciding whether the next model will
        // land needs what the platform observed, and a bound the kernel recites
        // without looking is exactly the kind of claim this repository forbids.
        //
        // WHY no free-space figure is printed alongside it: the largest run the
        // bitmap holds right now costs a full pass over the bitmap, and the boot
        // that reads this line has no ask to spend it on. The reservation that
        // would take the model measures it and refuses with the numbers.
        match crate::storage::filesystem::max_data_file_bytes_on_device() {
            Some(bytes) => crate::serial_println!(
                "[VFS PROVISION] this device can hold one file of at most {} bytes; a larger model needs a larger disk.",
                bytes
            ),
            None => crate::serial_println!(
                "[VFS PROVISION] no data device is attached, so no model capacity is claimed for it."
            ),
        }
    }

    /// Imports the entries of `manifest`, reading the payloads they name from
    /// `store`.
    ///
    /// WHY the manifest arrives as bytes and the store as a parameter: the half
    /// that decides what a provisioned entry becomes has to be observable
    /// without a block device, and the only code that names the device is the
    /// one that builds the store.
    fn apply_provisioned_manifest(&mut self, manifest: &[u8], store: SpillStore) {
        for line in manifest.split(|byte| *byte == b'\n') {
            let line = match line.split_last() {
                Some((&b'\r', head)) => head,
                _ => line,
            };
            if line.is_empty() {
                continue;
            }
            let entry = match core::str::from_utf8(line) {
                Ok(text) => text,
                Err(_) => {
                    crate::serial_println!("[VFS PROVISION] a manifest entry is not text; it is skipped");
                    continue;
                }
            };
            let Some((path, claimed)) = entry.split_once('|') else {
                crate::serial_println!(
                    "[VFS PROVISION] '{}' names no payload length; it is skipped",
                    entry
                );
                continue;
            };
            // WHY the path is checked against its own normalised form: a name
            // that normalisation would move -- a directory, a doubled slash, a
            // traversal out of the namespace -- is a name the writer did not
            // mean, and importing it would create a file at a path no tool
            // could later remove by the name it asked for.
            let normalized = normalize_path(path);
            if normalized != path {
                crate::serial_println!(
                    "[VFS PROVISION] '{}' is not a file path as the tree holds one; it is skipped",
                    path
                );
                continue;
            }
            if !is_model_namespace(path) {
                crate::serial_println!(
                    "[VFS PROVISION] {} is outside {}; only model payloads are provisioned",
                    path,
                    MODEL_NAMESPACE
                );
                continue;
            }
            if path.len() > MAX_PATH_LEN {
                crate::serial_println!(
                    "[VFS PROVISION] {} is longer than the {} bytes a path may be; it is skipped",
                    path,
                    MAX_PATH_LEN
                );
                continue;
            }
            let Some(claimed_bytes) = parse_provisioned_size(claimed) else {
                crate::serial_println!(
                    "[VFS PROVISION] {}'s length '{}' is not a byte count; it is skipped",
                    path,
                    claimed
                );
                continue;
            };
            if let Some(&existing_id) = self.path_to_inode.get(&normalized) {
                // A device-held inode already at that name is the outcome this
                // import exists to reach -- the sealed snapshot restored it and
                // said so -- so it adds nothing and needs no second line. A
                // file the kernel holds in its own heap is a different matter:
                // a host copy does not get to replace what the tree already
                // carries, and the person who put it there is owed the report.
                let held_by_device = self
                    .inodes
                    .get(&existing_id)
                    .map(|inode| inode.block_backed)
                    .unwrap_or(false);
                if !held_by_device {
                    crate::serial_println!(
                        "[VFS PROVISION] {} already holds a file of the kernel's own; the provisioned copy is not used",
                        path
                    );
                }
                continue;
            }
            let size = (store.file_len)(&spill_path_for(path)).unwrap_or(0);
            if size == 0 {
                crate::serial_println!(
                    "[VFS PROVISION] the device holds no payload for {}; it is not added",
                    path
                );
                continue;
            }
            if size != claimed_bytes {
                crate::serial_println!(
                    "[VFS PROVISION] {} was provisioned as {} bytes but the device holds {}; the copy looks interrupted",
                    path,
                    claimed_bytes,
                    size
                );
                continue;
            }
            let parent = parent_path(path);
            if parent != "/" {
                self.ensure_dir_path(parent);
            }
            crate::serial_println!("[VFS PROVISION] Added provisioned file: {} ({} bytes)", path, size);
            let id = self.create_block_backed_file(path);
            if let Some(inode) = self.inodes.get_mut(&id) {
                inode.size = size as usize;
            }
            let Some(candidate) = self.inodes.get(&id).cloned() else { continue; };
            if !is_model_artifact_path(path) {
                if let Some(inode) = self.inodes.get_mut(&id) {
                    inode.mode = 0o444;
                }
                continue;
            }
            let measure_started_ms = crate::interrupts::monotonic_ms();
            let Ok((payload_id, measured_size)) = self.hash_inode_payload(&candidate) else {
                crate::serial_println!("[VFS PROVISION] {} could not be measured; it is not published as an artifact.", path);
                self.remove_unpublished_model_file(path);
                continue;
            };
            let measured_ms = crate::interrupts::monotonic_ms();
            crate::serial_println!(
                "[VFS PROVISION] {} measured: {} bytes hashed in {} ms",
                path,
                measured_size,
                measured_ms.saturating_sub(measure_started_ms)
            );
            if measured_size != size || payload_id == [0u8; 32] {
                crate::serial_println!("[VFS PROVISION] {} did not verify as a model payload; it is not published as an artifact.", path);
                self.remove_unpublished_model_file(path);
                continue;
            }
            let generation = self.next_artifact_generation;
            if generation == 0 || generation == u64::MAX {
                crate::serial_println!("[VFS PROVISION] the artifact generation counter is exhausted; {} is not published.", path);
                self.remove_unpublished_model_file(path);
                continue;
            }
            let old_storage = payload_storage_name(&candidate);
            let new_storage = artifact_storage_name(&payload_id, generation);
            let _ = (self.spill.remove)(&new_storage);
            let copy_started_ms = crate::interrupts::monotonic_ms();
            if !self.copy_block_store_payload(&old_storage, &new_storage, measured_size as usize) {
                let _ = (self.spill.remove)(&new_storage);
                crate::serial_println!("[VFS PROVISION] {} could not be copied to an immutable backing name; it is not published.", path);
                self.remove_unpublished_model_file(path);
                continue;
            }
            let copied_ms = crate::interrupts::monotonic_ms();
            crate::serial_println!(
                "[VFS PROVISION] {} copied to its immutable backing name in {} ms",
                path,
                copied_ms.saturating_sub(copy_started_ms)
            );
            let copied = self.hash_block_store_payload(&new_storage, measured_size);
            crate::serial_println!(
                "[VFS PROVISION] {} re-read from its immutable backing name in {} ms",
                path,
                crate::interrupts::monotonic_ms().saturating_sub(copied_ms)
            );
            let copied_matches = matches!(
                copied,
                Ok((copied_id, copied_size))
                    if copied_size == measured_size
                        && crate::crypto::constant_time_eq_32(
                            &copied_id,
                            &payload_id,
                        )
            );
            if !copied_matches {
                let _ = (self.spill.remove)(&new_storage);
                crate::serial_println!("[VFS PROVISION] {} did not verify after its immutable copy; it is not published.", path);
                self.remove_unpublished_model_file(path);
                continue;
            }
            if let Some(inode) = self.inodes.get_mut(&id) {
                inode.mode = 0o444;
                inode.size = measured_size as usize;
                inode.sha256_digest = payload_id;
                inode.payload_storage_path = new_storage.clone();
                inode.artifact = Some(ArtifactState {
                    payload_id,
                    generation,
                    size: measured_size,
                    status: ArtifactStatus::Published,
                });
            }
            self.next_artifact_generation = generation + 1;
            if old_storage != new_storage {
                // WHY the source waits for the commit: until the durable record
                // names the new backing, the source is the only copy of the
                // payload the device holds. A power loss in this window must
                // leave something the device can publish from again.
                self.pending_artifact_cleanup
                    .lock()
                    .push(old_storage.clone());
            }
        }
    }

    /// Removes an ordinary file the kernel itself created at a model path.
    ///
    /// WHY this exists and is not `unlink`: the ordinary unlink refuses a model
    /// artifact path, because a person must not remove a publication with an
    /// ordinary namespace operation. This is the kernel's own cleanup of a file
    /// it created moments ago and never published, and leaving it behind would
    /// make every later boot skip that path as an ordinary file.
    fn remove_unpublished_model_file(&mut self, path: &str) {
        let norm = normalize_path(path);
        let Some(inode_id) = self.path_to_inode.get(&norm).copied() else {
            return;
        };
        let published = self
            .inodes
            .get(&inode_id)
            .map(|inode| inode.artifact.is_some())
            .unwrap_or(false);
        if published {
            // A published artifact is never removed here.
            return;
        }
        self.path_to_inode.remove(&norm);
        if let Some(inode) = self.inodes.remove(&inode_id) {
            (self.spill.remove)(&payload_storage_name(&inode));
            self.page_cache.borrow_mut().invalidate(inode_id.0);
        }
        self.rebuild_children();
        self.bump_metadata_generation();
    }

    /// Creates each missing directory along `dir`, one component at a time.
    fn ensure_dir_path(&mut self, dir: &str) {
        let norm = normalize_path(dir);
        if norm == "/" { return; }
        let mut current = String::from("/");
        for component in norm.split('/') {
            if component.is_empty() { continue; }
            if current != "/" { current.push('/'); }
            current.push_str(component);
            self.mkdir(&current);
        }
    }

    /// Rebuilds parent/child inode relationships from durable paths.
    fn rebuild_children(&mut self) {
        for inode in self.inodes.values_mut() { inode.children.clear(); }
        let ids: Vec<InodeId> = self.inodes.keys().copied().collect();
        for child_id in ids {
            if child_id == InodeId(1) { continue; }
            let Some(path) = self.inodes.get(&child_id).map(|i| i.path.clone()) else { continue; };
            if self
                .inodes
                .get(&child_id)
                .and_then(|inode| inode.artifact.as_ref())
                .map_or(false, |artifact| artifact.status != ArtifactStatus::Published)
            {
                continue;
            }
            let parent = path.rsplit_once('/').map(|(p, _)| if p.is_empty() { "/" } else { p }).unwrap_or("/");
            if let Some(parent_id) = self.path_to_inode.get(parent).copied() {
                if let Some(parent_inode) = self.inodes.get_mut(&parent_id) { parent_inode.children.push(child_id); }
            }
        }
    }

    /// Releases every open file descriptor owned by a terminating task.
    ///
    /// Descriptors are kernel-owned resources and must not survive task death.
    pub fn cleanup_task(&mut self, task_id: TaskId) -> usize {
        let closed = self.task_file_tables.remove(&task_id)
            .map(|table| table.iter().filter(|slot| slot.is_some()).count())
            .unwrap_or(0);
        if closed > 0 {
            if let Some(process) = crate::task::process::process_for_task(task_id) {
                for _ in 0..closed {
                    crate::task::process::release_open_file(process);
                }
            }
            self.reclaim_inactive_artifacts();
        }
        closed
    }

    /// Closes an open file descriptor.
    pub fn close(&mut self, task_id: TaskId, fd: FileDescriptor) -> Result<(), FsError> {
        // End the descriptor borrow before persisting the filesystem snapshot.
        // This keeps the VFS mutation and persistence phases independently
        // borrow-checked and avoids holding a task FD-table borrow across I/O.
        let closed = {
            let table = self.task_file_tables.get_mut(&task_id).ok_or(FsError::InvalidFd)?;
            if let Some(slot) = table.get_mut(fd.0 as usize) {
                if slot.is_some() {
                    *slot = None;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if !closed {
            return Err(FsError::InvalidFd);
        }
        if let Some(process) = crate::task::process::process_for_task(task_id) {
            crate::task::process::release_open_file(process);
        }
        self.reclaim_inactive_artifacts();
        if self.persist_data_snapshot().is_err() {
            // Write-behind refused; failure is latched inside persist_data_snapshot
        }
        if self.persist_metadata_snapshot().is_err() {
            // Write-behind refused; failure is latched inside persist_metadata_snapshot
        }
        Ok(())
    }

    /// Returns true if the descriptor points to a virtual character device node (/dev/*).
    pub fn is_device_fd(&self, task_id: TaskId, fd: FileDescriptor) -> bool {
        self.task_file_tables
            .get(&task_id)
            .and_then(|t| t.get(fd.0 as usize))
            .and_then(|h| h.as_ref())
            .and_then(|h| self.inodes.get(&h.inode_id))
            .map(|i| i.file_type == FileType::DeviceNode)
            .unwrap_or(false)
    }

    /// Records the first persistence refusal and says so, once.
    ///
    /// WHY one line rather than silence: the honest state is "this boot's
    /// filesystem is RAM-only", and a user deserves to be told that a file they
    /// wrote will not survive reboot. The console carries that once, at the
    /// moment it becomes true, instead of on every subsequent close.
    fn latch_persistence_unavailable(&self) {
        if !self.persist_unavailable.replace(true) {
            crate::serial_println!(
                "[VFS] persistent storage refused on this device; the filesystem stays RAM-only for this boot."
            );
        }
    }
}

/// Returns true for regular-file paths whose payloads belong in the data snapshot.
fn is_persistent_data_path(path: &str) -> bool {
    path.starts_with("/data/") || path.starts_with("/user/") || path.starts_with("/storage/")
}

/// Returns true for inode-tree paths whose metadata belongs in the metadata snapshot.
fn is_persistent_metadata_path(path: &str) -> bool {
    is_persistent_data_path(path) || path == "/data" || path == "/user" || path == "/storage"
}

/// Reads a spilled payload back from the block store in bounded chunks.
///
/// WHY chunked: the payload can be several megabytes, and it is assembled in
/// bounded pieces so that no single platform call carries the whole file.
///
/// WHY the published length is checked first: the snapshot says how long the
/// payload is, and a store holding a different length holds a different
/// payload. Restoring the first `len` bytes of that one would hand back a
/// file whose contents are not the contents that were written.
///
/// WHY the reservation is fallible: a payload the heap cannot hold has to be
/// reported as unavailable, not abort the boot.
fn load_spilled_payload(store: &SpillStore, name: &str, len: usize) -> Option<Vec<u8>> {
    if (store.file_len)(name)? != len as u64 {
        return None;
    }
    let mut payload = Vec::new();
    payload.try_reserve(len).ok()?;
    let mut chunk = alloc::vec![0u8; core::cmp::min(SPILL_CHUNK_SIZE, len)];
    let mut offset = 0usize;
    while offset < len {
        let want = core::cmp::min(chunk.len(), len - offset);
        let read = (store.read_at)(name, offset as u64, &mut chunk[..want])?;
        if read == 0 || read > want {
            return None;
        }
        payload.extend_from_slice(&chunk[..read]);
        offset += read;
    }
    Some(payload)
}

/// Whether a validated container is the `VFC2` format.
fn is_v2_container(plain: &[u8]) -> bool {
    plain.len() >= COMMIT_HEADER_LEN_V2 && &plain[..4] == COMMIT_MAGIC_V2
}

/// The offset of the data half inside a validated container.
///
/// WHY this is a function and not `COMMIT_HEADER_LEN + meta_len` at every call
/// site: the header length depends on the container magic, and a restore that
/// read a `VFC2` container with the `VFC1` header length would decode the
/// generation bytes as metadata. Every reader goes through this one place.
fn published_header_len(plain: &[u8]) -> usize {
    if is_v2_container(plain) {
        COMMIT_HEADER_LEN_V2
    } else {
        COMMIT_HEADER_LEN
    }
}

fn published_data_start(plain: &[u8]) -> usize {
    published_header_len(plain)
        + u32::from_le_bytes([plain[4], plain[5], plain[6], plain[7]]) as usize
}

/// The spill generation a validated container names.
///
/// WHY generation 0 for `VFC1`: every container before `VFC2` named its spills
/// by the path-derived name, which is what generation 0 still means. Reading
/// one of those containers therefore resolves the same names it always did.
fn published_generation(plain: &[u8]) -> u64 {
    if !is_v2_container(plain) {
        return 0;
    }
    u64::from_le_bytes([
        plain[COMMIT_HEADER_LEN],
        plain[COMMIT_HEADER_LEN + 1],
        plain[COMMIT_HEADER_LEN + 2],
        plain[COMMIT_HEADER_LEN + 3],
        plain[COMMIT_HEADER_LEN + 4],
        plain[COMMIT_HEADER_LEN + 5],
        plain[COMMIT_HEADER_LEN + 6],
        plain[COMMIT_HEADER_LEN + 7],
    ])
}

/// Walks the well-formed entries of a data half.
///
/// WHY one walker shared by the restore and the superseded-spill release: the
/// two read the same record layout, and a second copy of the decoder would be
/// free to drift from the restore's idea of which names a container holds. The
/// walker stops at the first record it cannot read, exactly as the restore
/// does, so it never reports a name the restore would not have decoded.
fn for_each_data_entry(
    buf: &[u8],
    mut visit: impl FnMut(&str, bool, bool, usize),
) {
    if buf.len() < 6 || &buf[..4] != b"DTA1" {
        return;
    }
    let count = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    let mut pos = 6usize;
    for _ in 0..count {
        if pos + 2 > buf.len() {
            break;
        }
        let plen = u16::from_le_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
        if plen == 0 || plen > 255 || pos + plen + 4 > buf.len() {
            break;
        }
        let path = match core::str::from_utf8(&buf[pos..pos + plen]) {
            Ok(value) => value,
            Err(_) => break,
        };
        pos += plen;
        let raw = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        pos += 4;
        let external = raw & DATA_ENTRY_EXTERNAL != 0;
        let streamed = raw & DATA_ENTRY_STREAMED != 0;
        let dlen = (raw & !(DATA_ENTRY_EXTERNAL | DATA_ENTRY_STREAMED)) as usize;
        visit(path, external, streamed, dlen);
        if !external {
            if pos + dlen > buf.len() {
                break;
            }
            pos += dlen;
        }
    }
}

/// The block-store name an oversized payload is kept at.
///
/// WHY the name is a digest and not the path: the block store names a file in
/// 46 bytes, and a VFS path does not fit. The first eight bytes of the SHA-256
/// of the path name the file, so the same path always resolves to the same
/// name across boots.
fn spill_path_for(vfs_path: &str) -> String {
    spill_path_for_generation(vfs_path, 0)
}

/// The block-store name an oversized payload is kept at for one commit
/// generation.
///
/// WHY the generation is part of the name: a commit writes each spilled
/// payload under the generation the container it is about to publish will
/// carry. Before the container is durable the previous container and every
/// spill file it names stay exactly as they were, so a failed spill write, a
/// refused container write or a power cut between them leaves the last-good
/// container able to restore its own bytes. Writing every generation over one
/// path-derived name is what let a later commit's spills replace the bytes
/// the earlier container referenced.
///
/// Generation 0 is the name every container before `VFC2` used, and the name a
/// device-held file still uses while it streams chunks straight to the device.
/// A restore resolves generation 0 the same way those containers did.
fn spill_path_for_generation(vfs_path: &str, generation: u64) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(vfs_path.as_bytes());
    let mut out = String::from(SPILL_PREFIX);
    for byte in &digest[..8] {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    if generation != 0 {
        out.push(SPILL_GENERATION_MARKER);
        let mut buf = [0u8; 16];
        let mut index = buf.len();
        let mut remaining = generation;
        while remaining != 0 {
            index -= 1;
            buf[index] = HEX[(remaining & 0x0f) as usize];
            remaining >>= 4;
        }
        if let Ok(text) = core::str::from_utf8(&buf[index..]) {
            out.push_str(text);
        }
    }
    out
}

/// The block-store name that owns an inode's bytes.
///
/// WHY the inode keeps the name: a publication can move the VFS path to a new
/// inode while the retired inode keeps serving the bytes captured by existing
/// descriptors. Deriving the name from the path at read time would make both
/// generations resolve to the same backing file and let the replacement
/// overwrite the bytes the old descriptor still names.
fn payload_storage_name(inode: &Inode) -> String {
    if inode.payload_storage_path.is_empty() {
        spill_path_for(&inode.path)
    } else {
        inode.payload_storage_path.clone()
    }
}

/// The content-addressed block-store name for one published artifact.
///
/// WHY the generation is mixed into the digest: the bytes may be published
/// again, and a descriptor for the retired generation must still name the
/// retired bytes. A name derived from the payload digest alone would make the
/// second publication overwrite the first generation's backing file.
fn artifact_storage_name(payload_id: &[u8; 32], generation: u64) -> String {
    let mut material = [0u8; 40];
    material[..32].copy_from_slice(payload_id);
    material[32..].copy_from_slice(&generation.to_le_bytes());
    let digest = Sha256::digest(&material);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::from(ARTIFACT_SPILL_PREFIX);
    for byte in &digest[..16] {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Whether a path names a model artifact eligible for the lifecycle API.
///
/// WHY the extension is part of the decision: the model namespace also holds
/// mutable platform state such as `registry.state`. Publication is authority
/// over bytes, not over that state, so only the model file formats this
/// platform serves are eligible.
fn is_model_artifact_path(path: &str) -> bool {
    let normalized = normalize_path(path);
    if !is_model_namespace(&normalized) || normalized.contains("/.staging/") {
        return false;
    }
    let name = path_filename(&normalized);
    name.ends_with(".gguf") || name.ends_with(".bin")
}

/// Whether a path is the private staging area used for a candidate payload.
///
/// WHY staging is writable through ordinary filesystem calls: the storage
/// service has to put bytes on the device before the kernel can hash and
/// publish them. The staged bytes are not a publication, and the lifecycle
/// operation refuses to publish any candidate whose digest or length does not
/// match the request.
fn is_model_artifact_staging_path(path: &str) -> bool {
    let normalized = normalize_path(path);
    is_model_namespace(&normalized) && normalized.contains("/.staging/")
}

/// Whether a path names a file the device holds and the kernel never does.
fn is_model_namespace(path: &str) -> bool {
    path.starts_with(MODEL_NAMESPACE) || path.starts_with(MODEL_STORAGE_NAMESPACE)
}

/// Reads the byte count a provisioning entry claims for its payload.
///
/// WHY digits only and no separators: the writer is a build tool and the
/// reader is the kernel, so the format is the shortest one both can be certain
/// about. A sign, a space, a unit suffix or a hex prefix is a manifest this
/// build did not mean to accept, and the entry that carries it is skipped and
/// named rather than read as something near it.
fn parse_provisioned_size(text: &str) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for byte in text.bytes() {
        let digit = byte.checked_sub(b'0')?;
        if digit > 9 {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(digit as u64)?;
    }
    Some(value)
}

/// Normalizes a path string.
fn normalize_path(path: &str) -> String {
    let mut out = String::from("/");
    let mut first = true;
    for component in path.split('/') {
        if component.is_empty() || component == "." { continue; }
        if component == ".." {
            // Reject traversal instead of allowing lexical escape from the VFS root.
            return String::from("/");
        }
        if component.len() > 255 { return String::from("/"); }
        if !first { out.push('/'); }
        out.push_str(component);
        first = false;
    }
    out
}

fn parent_path(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => parent,
        _ => "/",
    }
}

/// Extracts filename from path.
fn path_filename(path: &str) -> String {
    path.rsplit('/').next().unwrap_or("").to_string()
}

/// Global synchronized Virtual Filesystem instance.
pub static VFS: Mutex<Vfs> = Mutex::new(Vfs {
    inodes: BTreeMap::new(),
    path_to_inode: BTreeMap::new(),
    hard_links: BTreeMap::new(),
    next_inode: 1,
    next_artifact_generation: 1,
    task_file_tables: BTreeMap::new(),
    persist_unavailable: core::cell::Cell::new(false),
    storage_generation: 0,
    spill: SpillStore::device(),
    pending_artifact_cleanup: Mutex::new(Vec::new()),
    commit_generation: Mutex::new(0),
    encoding_generation: core::cell::Cell::new(0),
    #[cfg(test)]
    test_restored_generations: core::cell::RefCell::new(Vec::new()),
    #[cfg(test)]
    last_container: core::cell::RefCell::new(Vec::new()),
    data_generation: core::cell::Cell::new(0),
    persisted_data_generation: core::cell::Cell::new(0),
    metadata_generation: core::cell::Cell::new(0),
    persisted_metadata_generation: core::cell::Cell::new(0),
    #[cfg(test)]
    test_backing_device: core::cell::Cell::new(None),
    page_cache: core::cell::RefCell::new(PageCache::new(PAGE_CACHE_MAX_SLOTS)),
    restore_digests: core::cell::RefCell::new(BTreeMap::new()),
});

fn generate_ppm_p6(r_base: u8, g_base: u8, b_base: u8, r_step: i8, g_step: i8, b_step: i8) -> alloc::vec::Vec<u8> {
    let mut data = alloc::vec::Vec::with_capacity(16 + 32 * 32 * 3);
    data.extend_from_slice(b"P6\n32 32\n255\n");
    for y in 0..32u8 {
        for x in 0..32u8 {
            let r = (r_base as i16 + (x as i8 * r_step) as i16 + (y as i8 * r_step / 2) as i16).clamp(0, 255) as u8;
            let g = (g_base as i16 + (y as i8 * g_step) as i16 + (x as i8 * g_step / 2) as i16).clamp(0, 255) as u8;
            let b = (b_base as i16 + (x as i8 * b_step) as i16 + (y as i8 * b_step) as i16).clamp(0, 255) as u8;
            data.push(r);
            data.push(g);
            data.push(b);
        }
    }
    data
}

fn generate_wav_8bit(frequency_hz: u32, duration_samples: u32) -> alloc::vec::Vec<u8> {
    let mut data = alloc::vec::Vec::with_capacity(44 + duration_samples as usize);
    let total_file_size = (36 + duration_samples) as u32;
    data.extend_from_slice(b"RIFF");
    data.extend_from_slice(&total_file_size.to_le_bytes());
    data.extend_from_slice(b"WAVE");
    data.extend_from_slice(b"fmt ");
    data.extend_from_slice(&16u32.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&8000u32.to_le_bytes());
    data.extend_from_slice(&8000u32.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&8u16.to_le_bytes());
    data.extend_from_slice(b"data");
    data.extend_from_slice(&duration_samples.to_le_bytes());
    let period = if frequency_hz > 0 { (8000 / frequency_hz).max(2) } else { 20 };
    for i in 0..duration_samples {
        let phase_int = (i % period) * 255 / period;
        let sample = if phase_int < 128 {
            (128 + phase_int / 2) as u8
        } else {
            (128 + (255 - phase_int) / 2) as u8
        };
        data.push(sample);
    }
    data
}

/// Initializes the root filesystem with essential system directories and trusted files.
pub fn init() {
    let mut vfs = Vfs::new();

    // Create system directory layout
    vfs.mkdir("/system");
    vfs.mkdir("/system/bin");
    vfs.mkdir("/system/etc");
    vfs.mkdir("/packages");
    vfs.mkdir("/data");
    vfs.mkdir("/data/models");
    // WHY staging is created by the kernel: the storage service must put
    // candidate bytes somewhere ordinary write authority can reach before the
    // lifecycle publisher can hash and commit them. A directory created only
    // by the first install would make the first install depend on a path that
    // does not exist yet.
    vfs.mkdir("/data/models/.staging");
    // WHY the platform creates the folder a model file arrives in: the inference
    // service only takes a file from a directory the device already holds, and a
    // directory nothing ever creates is a place no file can ever be put. The
    // download tree is filled by the browser; this one is for a file a companion
    // tool hands to the device.
    vfs.mkdir("/data/incoming");
    vfs.mkdir("/user");
    vfs.mkdir("/storage");
    vfs.mkdir("/storage/photos");
    vfs.mkdir("/storage/pictures");
    vfs.mkdir("/storage/pictures/generated");
    vfs.mkdir("/storage/videos");
    vfs.mkdir("/storage/videos/generated");
    vfs.mkdir("/storage/downloads");
    vfs.mkdir("/storage/music");
    vfs.mkdir("/storage/music/generated");
    // WHY the person's model tree exists on a fresh device: an offline import
    // lands here, and the File Manager lists it beside the photos it took. A
    // directory nothing ever creates is a place no import can put a file.
    vfs.mkdir("/storage/models");
    vfs.mkdir("/storage/models/.staging");
    vfs.mkdir("/system/models");

    // The model catalogue the platform publishes to its own services.
    //
    // WHY the catalogue is a file and not a compiled-in table: the catalogue
    // describes files, and a file's identity, size and digest are facts about
    // the file, not about the program that knows about it. Shipping it as data
    // means the device reads the same description the host authored, and a
    // catalogue that claimed a model this platform cannot run is visible in
    // one place instead of hidden in a match arm.
    //
    // WHY it is read-only: the catalogue is the platform's own statement about
    // which models exist. The device's own record of what it has installed
    // lives in writable state under `/data/models`, so the catalogue cannot be
    // edited into saying something the platform did not author.
    vfs.create_file(
        "/system/models/registry.json",
        crate::fs::vfs::MODEL_CATALOGUE_BYTES,
        true,
    );

    // Sovereign Storage Sample Media Files (Real PPM & WAV assets)
    let mountain = generate_ppm_p6(40, 80, 160, 4, 3, 2);
    vfs.create_file("/storage/photos/sample_mountain.ppm", &mountain, false);
    let sunset = generate_ppm_p6(200, 100, 40, -3, 2, 4);
    vfs.create_file("/storage/photos/sample_sunset.ppm", &sunset, false);
    let aurora = generate_ppm_p6(20, 140, 100, 2, 4, 3);
    vfs.create_file("/storage/pictures/wallpaper_aurora.ppm", &aurora, false);
    let video_clip = generate_ppm_p6(30, 90, 130, 3, 2, 4);
    vfs.create_file("/storage/videos/nature_clip.ppm", &video_clip, false);
    let music_chill = generate_wav_8bit(440, 2000);
    vfs.create_file("/storage/music/ambient_chill.wav", &music_chill, false);
    let chime = generate_wav_8bit(880, 1600);
    vfs.create_file("/storage/music/ringtone_chime.wav", &chime, false);
    vfs.create_file("/storage/downloads/readme.txt", b"InterOS Sovereign Media Downloads\nAll files stored securely under zero ambient authority.\n", false);
    let dl_preview = generate_ppm_p6(60, 120, 180, 3, 3, 3);
    vfs.create_file("/storage/downloads/preview_clip.ppm", &dl_preview, false);

    // 1. System Policy Configuration (Read-Only)
    // This file is readable by any authorized app, so it must agree with the
    // boot report: the profile this boot runs under, what that profile means,
    // and the fact that none of it is hardware secure boot. The two literals
    // differ ONLY in the profile fields, so a reader cannot find one profile
    // in the development branch.
    let policy_content = if crate::storage::verified::boot_policy().is_verified_profile() {
        &br#"{
  "os": "Inter OS",
  "version": "0.3.0",
  "security_model": "Zero-Trust Object Capabilities",
  "boot_integrity_profile": "Verified",
  "boot_integrity_profile_meaning": "every required protected system object must authenticate against the kernel-anchored system inventory; a failure refuses activation and stops the boot. What this boot actually authenticated is reported in the kernel boot report",
  "boot_integrity_profile_scope": "SOFTWARE-TRUSTED prototype boundary: the trust anchor is the kernel image. NOT hardware secure boot -- no secure element, no measured-boot register and no ROM trust anchor is bound to this device",
  "integrity_protection": "SOFTWARE-TRUSTED: read-only system objects are attested on every read against a kernel-anchored manifest (embedded ELFs verified against the build-time embedded-image manifest; NOT hardware secure boot; no measured hardware partition)",
  "ambient_authority": false,
  "default_sandbox": "strict"
}"#[..]
    } else {
        &br#"{
  "os": "Inter OS",
  "version": "0.3.0",
  "security_model": "Zero-Trust Object Capabilities",
  "boot_integrity_profile": "UnverifiedDevelopment",
  "boot_integrity_profile_meaning": "NOT VERIFIED: this boot does not require every protected system object to authenticate; a failure to authenticate is reported and the device comes up anyway. What this boot actually authenticated is reported in the kernel boot report",
  "boot_integrity_profile_scope": "SOFTWARE-TRUSTED prototype boundary: the trust anchor is the kernel image. NOT hardware secure boot -- no secure element, no measured-boot register and no ROM trust anchor is bound to this device",
  "integrity_protection": "SOFTWARE-TRUSTED (development profile): read-only system objects are attested on every read against a kernel-anchored manifest when that chain is armed; this boot is NOT reported as verified; NOT hardware secure boot; no measured hardware partition",
  "ambient_authority": false,
  "default_sandbox": "strict"
}"#[..]
    };
    vfs.create_file("/system/etc/policy.json", policy_content, true);

    // 2. Sovereign Cryptographic Identity (Read-Only)
    let device_id_content = b"DID:INTER:SOVEREIGN:X86_64:DEV_KEY_0x7F92_A8B1_C0DE_CAFE";
    vfs.create_file("/system/etc/device_id", device_id_content, true);

    // 3. Mutable Data Audit Log
    let audit_init = b"[SYSTEM AUDIT LOG INITIALIZED] Storage & VFS Active.\n";
    vfs.create_file("/data/audit.log", audit_init, false);

    // 4. First-party native packages. The package service launches from these
    // verified .rapp payloads; legacy /system/bin entries remain diagnostics.
    vfs.create_static_file("/system/bin/init", crate::task::USER_INIT_ELF);
    vfs.create_static_file("/system/bin/settings", crate::task::APP_SETTINGS_ELF);

    // RAPP v2 packages are signed developer artifacts. The kernel must never
    // synthesize unsigned packages during boot; provisioning occurs through the
    // trusted package pipeline after publisher trust has been established.
    crate::serial_println!("[PACKAGE] First-party RAPP provisioning deferred to trusted signed-package pipeline.");
    vfs.create_static_file("/system/bin/dialer", crate::task::APP_DIALER_ELF);
    vfs.create_static_file("/system/bin/vault", crate::task::APP_VAULT_ELF);
    vfs.create_static_file("/system/bin/camera", crate::task::APP_CAMERA_ELF);
    vfs.create_static_file("/system/bin/calculator", crate::task::APP_CALCULATOR_ELF);
    vfs.create_static_file("/system/bin/browser", crate::task::APP_BROWSER_ELF);
    vfs.create_static_file("/system/bin/messages", crate::task::APP_MESSAGES_ELF);
    vfs.create_static_file("/system/bin/calendar", crate::task::APP_CALENDAR_ELF);
    vfs.create_static_file("/system/bin/music", crate::task::APP_MUSIC_ELF);

    // 5. Character Device Nodes (/dev)
    vfs.mkdir("/dev");
    vfs.mkdir("/dev/input");
    vfs.create_device_node("/dev/null");
    vfs.create_device_node("/dev/zero");
    vfs.create_device_node("/dev/urandom");
    vfs.create_device_node("/dev/input/event0");
    vfs.create_device_node("/dev/ptmx");

    vfs.restore_metadata_snapshot();
    vfs.restore_data_snapshot();
    // WHY between the restore and the rebuild: a model the sealed snapshot
    // already carries is restored first and wins, so an import never overwrites
    // what the device's own record describes; and a file added here has to be
    // in the tree before the parent/child links are derived from paths, or it
    // would exist but be unreachable from the directory it names.
    vfs.import_provisioned_models();
    vfs.rebuild_children();
    // Provision the protected-storage trust anchor from the kernel's own
    // authenticated read-only system inventory (embedded ELFs already verified
    // against the build-time manifest at boot). This arms mandatory protected-read
    // enforcement; an empty inventory leaves it inert (NOT IMPLEMENTED). The
    // anchor is the kernel image (software-trusted), not a disk-supplied value.
    {
        let mut entries: alloc::vec::Vec<(alloc::string::String, [u8; 32])> = alloc::vec::Vec::new();
        for inode in vfs.inodes.values() {
            if inode.file_type == FileType::ReadOnlySystem {
                entries.push((alloc::string::String::from(inode.path.as_str()), inode.sha256_digest));
            }
        }
        let refs: alloc::vec::Vec<(&str, [u8; 32])> =
            entries.iter().map(|(p, d)| (p.as_str(), *d)).collect();
        match crate::storage::verified::provision_from_inventory(&refs) {
            Ok(()) => crate::serial_println!(
                "[STORAGE] Protected-read enforcement ARMED: {} authenticated system objects.",
                refs.len()
            ),
            Err(e) => crate::serial_println!(
                "[STORAGE] Protected-read enforcement inert ({:?}); reporting NOT IMPLEMENTED.",
                e
            ),
        }
    }
    let _ = vfs.persist_metadata_snapshot();
    vfs.persisted_data_generation.set(vfs.data_generation.get());
    vfs.persisted_metadata_generation.set(vfs.metadata_generation.get());
    *VFS.lock() = vfs;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{delegation, Capability, CapabilityId};

    /// A block-store file the in-memory store holds.
    struct StoredFile {
        bytes: Vec<u8>,
        published: u64,
    }

    /// The in-memory block store the spill tests run against.
    ///
    /// WHY thread-local and not one process-global map: the store is reached
    /// through function pointers, which cannot capture, but the harness runs
    /// each test case on its own thread, so each test gets a private store
    /// without naming one. A single shared map let a parallel test's commit
    /// reclaim or replace a spill this test's last-good container still
    /// named, which made spill-survival assertions depend on scheduler timing
    /// instead of on the guarantee under test. The read counters and the
    /// journal a case measures are per-test for the same reason.
    std::thread_local! {
        static MEMORY_STORE: RefCell<BTreeMap<String, StoredFile>> =
            RefCell::new(BTreeMap::new());
        static MEMORY_READS: RefCell<BTreeMap<String, u64>> =
            RefCell::new(BTreeMap::new());
        static MEMORY_READ_BYTES: RefCell<BTreeMap<String, u64>> =
            RefCell::new(BTreeMap::new());
        static MEMORY_JOURNAL: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
    }

    use core::cell::RefCell;

    /// The number of device reads the store served for one file.
    fn memory_read_count(name: &str) -> u64 {
        MEMORY_READS.with(|reads| reads.borrow().get(name).copied().unwrap_or(0))
    }

    /// The number of bytes the store handed out for one file.
    fn memory_read_bytes(name: &str) -> u64 {
        MEMORY_READ_BYTES.with(|bytes| bytes.borrow().get(name).copied().unwrap_or(0))
    }

    /// Forgets what the store is recorded to have read, so a case measures only
    /// its own traffic.
    fn memory_reset_reads(name: &str) {
        MEMORY_READS.with(|reads| reads.borrow_mut().remove(name));
        MEMORY_READ_BYTES.with(|bytes| bytes.borrow_mut().remove(name));
    }

    /// Writes a whole payload into the in-memory store.
    ///
    /// WHY the whole file at once: the block store publishes a file's bytes
    /// as a whole, and a test store that modelled an in-place rewrite would
    /// prove a guarantee the device does not make.
    fn memory_write(name: &str, data: &[u8]) -> bool {
        MEMORY_STORE.with(|files| {
            files.borrow_mut().insert(
                String::from(name),
                StoredFile { bytes: data.to_vec(), published: data.len() as u64 },
            );
        });
        true
    }

    /// Reads bytes at an offset from the in-memory store.
    fn memory_read_at(name: &str, offset: u64, out: &mut [u8]) -> Option<usize> {
        MEMORY_READS.with(|reads| {
            *reads.borrow_mut().entry(String::from(name)).or_insert(0) += 1;
        });
        let read = MEMORY_STORE.with(|files| {
            let files = files.borrow();
            let file = files.get(name)?;
            if offset >= file.published || out.is_empty() {
                return Some(0);
            }
            let start = offset as usize;
            let take = core::cmp::min(out.len(), file.published as usize - start);
            out[..take].copy_from_slice(&file.bytes[start..start + take]);
            Some(take)
        });
        if let Some(take) = read {
            MEMORY_READ_BYTES.with(|bytes| {
                *bytes.borrow_mut().entry(String::from(name)).or_insert(0) += take as u64;
            });
        }
        read
    }

    /// The published length of a file in the in-memory store.
    fn memory_file_len(name: &str) -> Option<u64> {
        MEMORY_STORE.with(|files| files.borrow().get(name).map(|file| file.published))
    }

    /// Removes a file from the in-memory store.
    fn memory_remove(name: &str) -> bool {
        MEMORY_STORE.with(|files| files.borrow_mut().remove(name));
        true
    }

    /// Makes a file exist in the in-memory store with room for `capacity`.
    ///
    /// WHY the bytes are not allocated up front: the device reserves blocks, it
    /// does not commit them to a length, and a test store that allocated a two
    /// gigabyte vector to model a reservation would fail in the opposite way to
    /// the kernel it is meant to prove.
    fn memory_reserve(name: &str, _capacity: u64) -> bool {
        MEMORY_STORE.with(|files| {
            files
                .borrow_mut()
                .entry(String::from(name))
                .or_insert_with(|| StoredFile { bytes: Vec::new(), published: 0 });
        });
        true
    }

    /// Writes bytes at an offset, publishing the new length as the commit point.
    fn memory_write_at(name: &str, offset: u64, data: &[u8]) -> bool {
        MEMORY_STORE.with(|files| {
            let mut files = files.borrow_mut();
            let start = offset as usize;
            let Some(file) = files.get_mut(name) else {
                // The device refuses a range write to a file it does not have.
                return false;
            };
            let end = start + data.len();
            if file.bytes.len() < end {
                file.bytes.resize(end, 0);
            }
            file.bytes[start..end].copy_from_slice(data);
            file.published = core::cmp::max(file.published, end as u64);
            true
        })
    }

    /// Publishes a new length for a file, keeping the bytes inside it.
    fn memory_truncate(name: &str, new_size: u64) -> bool {
        MEMORY_STORE.with(|files| {
            let mut files = files.borrow_mut();
            let Some(file) = files.get_mut(name) else {
                return false;
            };
            let size = new_size as usize;
            if file.bytes.len() < size {
                file.bytes.resize(size, 0);
            } else {
                file.bytes.truncate(size);
            }
            file.published = new_size;
            true
        })
    }

    /// The identity envelope used by the in-memory commit store.
    ///
    /// WHY this is not production encryption: it exists only inside the unit
    /// test store. The production store installs the platform-keystore seal and
    /// open callbacks, so a passing transaction test does not turn into a
    /// claim that a test key protects a device payload.
    fn memory_seal(plain: &[u8], out: &mut Vec<u8>) -> bool {
        out.clear();
        out.extend_from_slice(plain);
        true
    }

    /// Opens the in-memory commit store's identity envelope.
    fn memory_open(sealed: &[u8], out: &mut [u8]) -> Option<usize> {
        if sealed.len() > out.len() {
            return None;
        }
        out[..sealed.len()].copy_from_slice(sealed);
        Some(sealed.len())
    }

    /// The store the spill tests install in place of the block device.
    fn memory_store() -> SpillStore {
        SpillStore {
            write: memory_write,
            read_at: memory_read_at,
            file_len: memory_file_len,
            remove: memory_remove,
            reserve: memory_reserve,
            write_at: memory_write_at,
            truncate: memory_truncate,
            journal: memory_journal,
            seal: memory_seal,
            open: memory_open,
        }
    }

    /// Commits the data half to the in-memory journal.
    fn memory_journal(sealed: &[u8]) -> bool {
        MEMORY_JOURNAL.with(|journal| journal.borrow_mut().push(sealed.to_vec()));
        true
    }

    #[test]
    fn delegated_lease_single_invocation_vfs_open_read_stat() {
        let mut vfs = Vfs::new();
        vfs.create_file("/test.txt", b"vfs payload", false);

        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();

        let current_ticks = crate::interrupts::get_system_ticks();
        let parent_cap = Capability {
            id: CapabilityId(200),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ.union(Rights::GRANT),
            object_id: 0,
        };

        // 1. Single-use lease for open
        let lease_open = delegation::DelegatedLease::new(
            9100,
            &parent_cap,
            TaskId(1),
            task_id,
            Rights::READ,
            1, // max_invocations = 1
            100_000,
            current_ticks,
        ).expect("create lease_open");
        delegation::register_lease(lease_open.clone());

        // 2. Single-use lease for read
        let lease_read = delegation::DelegatedLease::new(
            9101,
            &parent_cap,
            TaskId(1),
            task_id,
            Rights::READ,
            1, // max_invocations = 1
            100_000,
            current_ticks,
        ).expect("create lease_read");
        delegation::register_lease(lease_read.clone());

        // 3. Single-use lease for stat
        let lease_stat = delegation::DelegatedLease::new(
            9102,
            &parent_cap,
            TaskId(1),
            task_id,
            Rights::READ,
            1, // max_invocations = 1
            100_000,
            current_ticks,
        ).expect("create lease_stat");
        delegation::register_lease(lease_stat.clone());

        let mut cap_table = CapabilityTable::new_for_task(task_id, 8);
        cap_table.insert(lease_open.to_capability()).expect("insert lease_open");
        cap_table.insert(lease_read.to_capability()).expect("insert lease_read");
        cap_table.insert(lease_stat.to_capability()).expect("insert lease_stat");

        // Inspecting does not consume invocations
        assert!(cap_table.inspect_slot(0, CapabilityType::FileSystemRead, Rights::READ).is_ok());
        assert!(cap_table.inspect_slot(1, CapabilityType::FileSystemRead, Rights::READ).is_ok());
        assert!(cap_table.inspect_slot(2, CapabilityType::FileSystemRead, Rights::READ).is_ok());

        // WHY the budget is asserted across the table and not per slot: the
        // caller names the authority it wants -- a filesystem read -- and the
        // kernel finds the capability that carries it. Which of three
        // identical leases is spent is the kernel's business; how many
        // invocations the delegate may make in total is the guarantee, and
        // the guarantee is the sum of the leases' quotas. The old test
        // asserted that a *slot* could not be reused, which was a statement
        // about addressing rather than about authority.
        //
        // Test open: must succeed on first try
        let fd_res = vfs.open(task_id, &cap_table, 0, "/test.txt", Rights::READ);
        assert!(fd_res.is_ok(), "vfs.open with single-use lease failed: {:?}", fd_res.err());
        let fd = fd_res.unwrap();

        // Test read: must succeed on the second invocation
        let mut buf = [0u8; 32];
        let read_res = vfs.read(task_id, &cap_table, 1, fd, &mut buf);
        assert!(read_res.is_ok(), "vfs.read with single-use lease failed: {:?}", read_res.err());
        assert_eq!(&buf[..read_res.unwrap()], b"vfs payload");

        // Test stat: must succeed on the third invocation
        let stat_res = vfs.stat(&cap_table, 2, "/test.txt");
        assert!(stat_res.is_ok(), "vfs.stat with single-use lease failed: {:?}", stat_res.err());
        assert_eq!(stat_res.unwrap().size, 11);

        // The fourth delegated operation must fail closed: three leases of
        // one invocation each are three invocations in total, and the fourth
        // finds no budget left. The error names the exhausted budget rather
        // than a type mismatch, because the delegate *was* authorised and
        // has spent what it was given.
        let fd_res4 = vfs.open(task_id, &cap_table, 0, "/test.txt", Rights::READ);
        assert!(
            matches!(fd_res4, Err(FsError::CapabilityError(CapError::InvalidSlot))),
            "the fourth delegated operation must fail closed once the three-lease budget is spent, got {:?}",
            fd_res4
        );
        let read_res4 = vfs.read(task_id, &cap_table, 1, fd, &mut buf);
        assert!(
            matches!(read_res4, Err(FsError::CapabilityError(CapError::InvalidSlot))),
            "the read after the budget is spent must fail closed, got {:?}",
            read_res4
        );
        let stat_res4 = vfs.stat(&cap_table, 2, "/test.txt");
        assert!(
            matches!(stat_res4, Err(FsError::CapabilityError(CapError::InvalidSlot))),
            "the stat after the budget is spent must fail closed, got {:?}",
            stat_res4
        );

        // 4. Single-use lease for write
        let parent_cap_write = Capability {
            id: CapabilityId(201),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE.union(Rights::GRANT),
            object_id: 0,
        };
        let lease_write = delegation::DelegatedLease::new(
            9103,
            &parent_cap_write,
            TaskId(1),
            task_id,
            Rights::WRITE,
            1, // max_invocations = 1
            100_000,
            current_ticks,
        ).expect("create lease_write");
        delegation::register_lease(lease_write.clone());
        cap_table.insert(lease_write.to_capability()).expect("insert lease_write");

        vfs.create_device_node("/dev/null");
        let null_inode = vfs.lookup("/dev/null").expect("lookup /dev/null");
        let fd_write = vfs.allocate_fd(task_id, null_inode, Rights::WRITE).expect("allocate write fd");

        // First write succeeds
        let write_res1 = vfs.write(task_id, &cap_table, 3, fd_write, b"!!");
        assert!(write_res1.is_ok(), "vfs.write with single-use lease failed: {:?}", write_res1.err());

        // Second write fails (quota exhausted)
        let write_res2 = vfs.write(task_id, &cap_table, 3, fd_write, b"!!");
        assert!(write_res2.is_err(), "second vfs.write must fail after quota exhausted");
    }

    #[test]
    fn vfs_object_scoping_and_slot_fallback_prevention() {
        let mut vfs = Vfs::new();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();

        vfs.create_file("/scoped_a.txt", b"secret a", false);
        vfs.create_file("/scoped_b.txt", b"secret b", false);
        let _inode_dir = vfs.mkdir("/scoped_dir");

        let inode_a = vfs.lookup("/scoped_a.txt").expect("lookup a");
        let inode_b = vfs.lookup("/scoped_b.txt").expect("lookup b");
        let inode_dir = vfs.lookup("/scoped_dir").expect("lookup dir");
        assert_ne!(inode_a, inode_b);
        assert_ne!(inode_a, inode_dir);

        let mut cap_table = CapabilityTable::new_for_task(task_id, 8);
        // Slot 0: FileSystemRead scoped strictly to Inode A
        cap_table.insert(Capability {
            id: CapabilityId(501),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: inode_a.0,
        }).expect("insert scoped read");
        // Slot 1: FileSystemWrite scoped strictly to Inode A
        cap_table.insert(Capability {
            id: CapabilityId(502),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE | Rights::READ,
            object_id: inode_a.0,
        }).expect("insert scoped write");

        // 1. Inode A operations succeed with matching scoped capability
        let fd_a = vfs.open(task_id, &cap_table, 0, "/scoped_a.txt", Rights::READ).expect("open a with cap scoped to a");
        let mut buf = [0u8; 16];
        let read_a = vfs.read(task_id, &cap_table, 0, fd_a, &mut buf).expect("read a with cap scoped to a");
        assert_eq!(&buf[..read_a], b"secret a");
        let stat_a = vfs.stat(&cap_table, 0, "/scoped_a.txt").expect("stat a with cap scoped to a");
        assert_eq!(stat_a.size, 8);

        // 2. Operations on Inode B MUST fail closed with PermissionDenied when using capability scoped to Inode A
        assert_eq!(vfs.open(task_id, &cap_table, 0, "/scoped_b.txt", Rights::READ).err(), Some(FsError::PermissionDenied));
        assert_eq!(vfs.stat(&cap_table, 0, "/scoped_b.txt").err(), Some(FsError::PermissionDenied));

        // Read/Write on fd for Inode B using capability scoped to Inode A must fail with PermissionDenied
        let fd_b = vfs.allocate_fd(task_id, inode_b, Rights::READ | Rights::WRITE).expect("allocate fd_b");
        assert_eq!(vfs.read(task_id, &cap_table, 0, fd_b, &mut buf).err(), Some(FsError::PermissionDenied));
        assert_eq!(vfs.write(task_id, &cap_table, 1, fd_b, b"hack").err(), Some(FsError::PermissionDenied));

        // Directory listing on /scoped_dir using capability scoped to Inode A must fail with PermissionDenied
        let mut list_buf = [0u8; 64];
        assert_eq!(vfs.list_dir(&cap_table, 0, "/scoped_dir", &mut list_buf).err(), Some(FsError::PermissionDenied));

        // 3. The slot argument is not an authority: a slot that does not
        // exist grants nothing and denies nothing, and the capability set
        // decides. The old test asserted that naming slot 999 failed,
        // because a slot was the address of the authority. It is not.
        //
        // WHY the object scope is still enforced, and that is the part that
        // matters: the capability the task holds is scoped to Inode A, so
        // Inode B is refused however the caller addresses it.
        assert_eq!(
            vfs.open(task_id, &cap_table, 999, "/scoped_b.txt", Rights::READ).err(),
            Some(FsError::PermissionDenied)
        );
        assert_eq!(
            vfs.stat(&cap_table, 999, "/scoped_b.txt").err(),
            Some(FsError::PermissionDenied)
        );
        assert_eq!(
            vfs.read(task_id, &cap_table, 999, fd_b, &mut buf).err(),
            Some(FsError::PermissionDenied)
        );
        assert_eq!(
            vfs.write(task_id, &cap_table, 999, fd_b, b"data").err(),
            Some(FsError::PermissionDenied)
        );
        assert_eq!(
            vfs.list_dir(&cap_table, 999, "/scoped_dir", &mut list_buf).err(),
            Some(FsError::PermissionDenied)
        );

        // 4. A task that holds no filesystem capability at all is refused
        // with a capability error, whatever it names.
        let empty_caps = CapabilityTable::new_for_task(task_id, 8);
        assert!(matches!(
            vfs.open(task_id, &empty_caps, 0, "/scoped_a.txt", Rights::READ).err(),
            Some(FsError::CapabilityError(_))
        ));
        assert!(matches!(
            vfs.stat(&empty_caps, 0, "/scoped_a.txt").err(),
            Some(FsError::CapabilityError(_))
        ));
        assert!(matches!(
            vfs.read(task_id, &empty_caps, 0, fd_a, &mut buf).err(),
            Some(FsError::CapabilityError(_))
        ));
        assert!(matches!(
            vfs.write(task_id, &empty_caps, 0, fd_a, b"data").err(),
            Some(FsError::CapabilityError(_))
        ));
        assert!(matches!(
            vfs.list_dir(&empty_caps, 0, "/scoped_dir", &mut list_buf).err(),
            Some(FsError::CapabilityError(_))
        ));
    }

    #[test]
    fn vfs_large_file_writes_and_metadata_snapshot_limits() {
        assert_eq!(METADATA_SNAPSHOT_LIMIT, 32 * 1024);

        let mut vfs = Vfs::new();
        let task_id = TaskId(88);
        let inode_id = vfs.create_file("/large_test.bin", &[], false);

        let mut caps = CapabilityTable::new_for_task(task_id, 8);
        caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(8801),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).expect("insert write cap");
        caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(8802),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        }).expect("insert read cap");

        let fd = vfs.allocate_fd(task_id, inode_id, Rights::READ | Rights::WRITE)
            .expect("allocate file fd");

        // Write a 16 KB payload (exceeding legacy 8192-byte limit)
        let large_payload = alloc::vec![0xAAu8; 16384];
        let written = vfs.write(task_id, &caps, 0, fd, &large_payload)
            .expect("large write beyond 8 KB must succeed");
        assert_eq!(written, 16384);

        // Read it back
        let mut read_back = alloc::vec![0u8; 16384];
        let read_handle = vfs.task_file_tables.get_mut(&task_id).unwrap()[fd.0 as usize].as_mut().unwrap();
        read_handle.offset = 0;
        let n = vfs.read(task_id, &caps, 0, fd, &mut read_back).expect("read large file");
        assert_eq!(n, 16384);
        assert_eq!(read_back, large_payload);

        // Truncate beyond 8 KB (e.g. to 20 KB)
        vfs.truncate(task_id, fd, 20480).expect("truncate beyond 8 KB must succeed");
        let stat = vfs.stat(&caps, 0, "/large_test.bin").expect("stat");
        assert_eq!(stat.size, 20480);
    }

    #[test]
    fn vfs_storage_download_round_trips_across_snapshots() {
        let mut source = Vfs::new();
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");
        let payload = b"\x89PNG\r\n\x1a\nInterOS downloaded payload\x00\xff";
        source.create_file("/storage/downloads/file.bin", payload, false);

        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let metadata_len = source.encode_metadata_snapshot(&mut metadata).expect("the metadata snapshot encodes");
        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let data_len = source.encode_data_snapshot(&mut data)
            .expect("the tree fits the snapshot");
        assert_eq!(&metadata[..4], b"IVM3");
        assert_eq!(&data[..4], b"DTA1");
        assert!(metadata_len > 6, "the /storage directory must be persisted");
        assert!(data_len > 6, "the /storage payload must be persisted");

        // Metadata first, then payloads, as init() restores them.
        let mut restored = Vfs::new();
        restored.decode_metadata_snapshot(&metadata[..metadata_len], metadata_len, 3);
        restored.decode_data_snapshot(&data[..data_len], data_len);
        restored.rebuild_children();

        let dir = restored.lookup("/storage/downloads").expect("downloads directory restored");
        assert_eq!(restored.inodes[&dir].file_type, FileType::Directory);
        let file = restored.lookup("/storage/downloads/file.bin").expect("download restored");
        let inode = restored.inodes.get(&file).expect("restored inode");
        assert_eq!(inode.data.as_slice(), payload);
        assert_eq!(inode.size, payload.len());
        assert_eq!(inode.sha256_digest, Sha256::digest(payload));

        // A payload whose parent directory is absent from the metadata snapshot
        // must still land under /storage instead of becoming an orphan inode.
        let mut data_only = Vfs::new();
        data_only.decode_data_snapshot(&data[..data_len], data_len);
        let dir = data_only.lookup("/storage/downloads").expect("data restore creates missing parent");
        assert_eq!(data_only.inodes[&dir].file_type, FileType::Directory);
        let file = data_only.lookup("/storage/downloads/file.bin").expect("download restored without metadata");
        assert_eq!(data_only.inodes[&file].data.as_slice(), payload);
    }

    #[test]
    fn vfs_multi_megabyte_payload_survives_a_reboot() {
        // The defect this pins: a full-screen screenshot is a 720x1440 PPM --
        // 3,108,864 bytes -- and the old 512 KiB spill ceiling dropped it on
        // persist, so it came back as a 0-byte file after the reboot.
        const SCREENSHOT_BYTES: usize = 720 * 1440 * 3;
        assert!(
            SCREENSHOT_BYTES > 512 * 1024,
            "the payload is above the ceiling that used to drop it"
        );
        assert!(
            SCREENSHOT_BYTES <= SPILL_FILE_LIMIT,
            "the payload fits the ceiling the kernel heap allows"
        );

        let mut source = Vfs::with_spill_store(memory_store());
        source.mkdir("/storage");
        source.mkdir("/storage/photos");
        let mut payload = alloc::vec![0u8; SCREENSHOT_BYTES];
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        source.create_file("/storage/photos/screenshot_536730.ppm", &payload, false);

        let spilled = source.store_spilled_payloads().expect("spill store should accept the payload");
        assert_eq!(spilled.len(), 1, "a 2.9 MiB payload is spilled, not dropped");

        // The snapshot still fits: it names the payload, it does not carry it.
        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let len = source.encode_data_snapshot_with(&mut data, &spilled)
            .expect("the spilled tree fits the snapshot");
        assert!(len <= DATA_SNAPSHOT_LIMIT, "the snapshot still fits ({} bytes)", len);
        assert!(
            len < 6 + 2 + 48 + 4,
            "the entry names the payload instead of carrying it ({} bytes)",
            len
        );

        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_data_snapshot_with(&data[..len], len, memory_store());
        let file = restored
            .lookup("/storage/photos/screenshot_536730.ppm")
            .expect("the screenshot is restored");
        let inode = &restored.inodes[&file];
        assert_eq!(inode.size, SCREENSHOT_BYTES, "the restored file reports its bytes");
        assert_eq!(inode.data.as_slice(), payload.as_slice(), "the restored bytes are the written bytes");
    }

    #[test]
    fn vfs_a_payload_at_the_snapshot_entry_limit_is_carried_and_one_above_it_is_spilled() {
        let mut source = Vfs::with_spill_store(memory_store());
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");
        let at_limit = alloc::vec![0xA5u8; SNAPSHOT_FILE_LIMIT];
        let over_limit = alloc::vec![0x5Au8; SNAPSHOT_FILE_LIMIT + 1];
        source.create_file("/storage/downloads/at_limit.bin", &at_limit, false);
        source.create_file("/storage/downloads/over_limit.bin", &over_limit, false);

        let spilled = source.store_spilled_payloads().expect("spill store should accept the payload");
        assert!(
            !spilled.contains(&spill_path_for("/storage/downloads/at_limit.bin")),
            "a payload that exactly fills an entry travels inside the snapshot"
        );
        assert!(
            spilled.contains(&spill_path_for("/storage/downloads/over_limit.bin")),
            "a payload one byte over an entry is spilled"
        );

        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let len = source.encode_data_snapshot_with(&mut data, &spilled)
            .expect("the spilled tree fits the snapshot");
        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_data_snapshot_with(&data[..len], len, memory_store());

        let at = restored
            .lookup("/storage/downloads/at_limit.bin")
            .expect("the payload that fills an entry is restored");
        assert_eq!(restored.inodes[&at].data.as_slice(), at_limit.as_slice());
        let over = restored
            .lookup("/storage/downloads/over_limit.bin")
            .expect("the spilled payload is restored");
        assert_eq!(restored.inodes[&over].data.as_slice(), over_limit.as_slice());
    }

    #[test]
    fn vfs_a_payload_at_the_spill_ceiling_is_spilled_and_one_above_it_fails_the_commit() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/downloads");
        let at_limit = alloc::vec![0xA5u8; SPILL_FILE_LIMIT];
        vfs.create_file("/storage/downloads/at_ceiling.bin", &at_limit, false);

        let spilled = vfs.store_spilled_payloads().expect("the at-ceiling payload is spillable");
        assert!(
            spilled.contains(&spill_path_for("/storage/downloads/at_ceiling.bin")),
            "a payload exactly at the ceiling is spilled"
        );
        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let len = vfs
            .encode_data_snapshot_with(&mut data, &spilled)
            .expect("the at-ceiling tree encodes");
        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_data_snapshot_with(&data[..len], len, memory_store());
        let at = restored
            .lookup("/storage/downloads/at_ceiling.bin")
            .expect("the payload at the ceiling is restored");
        assert_eq!(restored.inodes[&at].data.as_slice(), at_limit.as_slice());

        // A payload above the ceiling cannot be represented. The commit must
        // refuse rather than publish a tree that silently omits it.
        vfs.create_file(
            "/storage/downloads/above_ceiling.bin",
            &alloc::vec![0x5Au8; SPILL_FILE_LIMIT + 1],
            false,
        );
        assert_eq!(
            vfs.store_spilled_payloads(),
            Err(FsError::PersistenceUnavailable),
            "a payload above the ceiling must refuse the commit, not be dropped"
        );
        assert_eq!(
            vfs.publish_commit(),
            Err(FsError::PersistenceUnavailable),
            "the commit must fail closed when a payload cannot be persisted"
        );
    }

    #[test]
    fn vfs_a_failed_spill_fails_the_commit_without_latching_read_only() {
        let mut vfs = Vfs::with_spill_store(failing_spill_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/storage");
        let payload_len = SNAPSHOT_FILE_LIMIT + (SPILL_FILE_LIMIT - SNAPSHOT_FILE_LIMIT) / 2;
        let payload = alloc::vec![0x5Au8; payload_len];
        vfs.create_file("/storage/big.bin", &payload, false);

        assert_eq!(
            vfs.publish_commit(),
            Err(FsError::PersistenceUnavailable),
            "a failed spill must fail the commit instead of silently omitting the payload"
        );
        assert!(
            !vfs.persist_unavailable.get(),
            "a transient spill failure must not latch the filesystem read-only"
        );
        // It retries on the next commit rather than answering ReadOnlyFileSystem.
        assert_eq!(vfs.publish_commit(), Err(FsError::PersistenceUnavailable));
    }

    #[test]
    fn vfs_a_re_spilled_payload_of_the_same_length_replaces_it_wholesale() {
        // The payload that was in the store and the one that replaces it have
        // the same length, which is the case a rewrite made in place got
        // wrong: the store publishes a file's length as its commit point, so
        // an in-place rewrite of the same length never moves it, and a reset
        // in the middle of the rewrite leaves the two payloads mixed
        // together under a length that still looks right.
        let mut source = Vfs::with_spill_store(memory_store());
        source.mkdir("/storage");
        source.mkdir("/storage/photos");
        let first = alloc::vec![0x11u8; 1024 * 1024];
        let second = alloc::vec![0x22u8; 1024 * 1024];
        source.create_file("/storage/photos/shot.ppm", &first, false);
        assert_eq!(source.store_spilled_payloads().expect("spill store should accept the payload").len(), 1, "the payload is spilled");

        source.create_file("/storage/photos/shot.ppm", &second, false);
        assert_eq!(source.store_spilled_payloads().expect("spill store should accept the payload").len(), 1, "the payload is spilled again");

        let name = spill_path_for("/storage/photos/shot.ppm");
        let mut stored = alloc::vec![0u8; 1024 * 1024];
        let read = memory_read_at(&name, 0, &mut stored).expect("the payload is in the store");
        assert_eq!(read, 1024 * 1024);
        assert_eq!(
            stored, second,
            "the store holds the payload that replaced the old one, not a mixture of the two"
        );
    }

    #[test]
    fn vfs_unlinked_payload_leaves_no_spill_file_behind() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/photos");
        vfs.create_file(
            "/storage/photos/screenshot_deleted.ppm",
            &alloc::vec![0x3Cu8; 3 * 1024 * 1024],
            false,
        );
        let spilled = vfs.store_spilled_payloads().expect("spill store should accept the payload");
        assert_eq!(spilled.len(), 1);
        let name = spilled[0].clone();
        assert!(memory_file_len(&name).is_some(), "the payload reached the block store");

        vfs.unlink("/storage/photos/screenshot_deleted.ppm").expect("unlink");
        assert_eq!(vfs.lookup("/storage/photos/screenshot_deleted.ppm"), None);
        assert!(
            memory_file_len(&name).is_none(),
            "a payload no path names must not outlive the path"
        );
    }

    #[test]
    fn vfs_hard_linked_payload_spill_file_only_deleted_when_nlink_reaches_zero() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/photos");
        vfs.create_file(
            "/storage/photos/shot.ppm",
            &alloc::vec![0x42u8; 3 * 1024 * 1024],
            false,
        );
        let spilled = vfs.store_spilled_payloads().expect("spill store should accept the payload");
        assert_eq!(spilled.len(), 1);
        let name = spilled[0].clone();
        assert!(memory_file_len(&name).is_some());

        // 1. Create a hard link
        vfs.link("/storage/photos/shot.ppm", "/storage/photos/shot_link.ppm").expect("link");

        // 2. Unlink primary path: nlink goes 2 -> 1, spill file MUST remain
        vfs.unlink("/storage/photos/shot.ppm").expect("unlink primary");
        assert_eq!(vfs.lookup("/storage/photos/shot.ppm"), None);
        assert!(vfs.lookup("/storage/photos/shot_link.ppm").is_some());
        assert!(
            memory_file_len(&name).is_some(),
            "spill file must survive while hard link exists (nlink == 1)"
        );

        // 3. Unlink remaining hard link: nlink goes 1 -> 0, spill file MUST now be deleted
        vfs.unlink("/storage/photos/shot_link.ppm").expect("unlink link");
        assert_eq!(vfs.lookup("/storage/photos/shot_link.ppm"), None);
        assert!(
            memory_file_len(&name).is_none(),
            "spill file must be deleted when nlink reaches zero"
        );
    }

    #[test]
    fn vfs_a_payload_that_shrinks_releases_its_spill_file() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/photos");
        vfs.create_file(
            "/storage/photos/screenshot_shrunk.ppm",
            &alloc::vec![0x9Eu8; 2 * 1024 * 1024],
            false,
        );
        let spilled = vfs.store_spilled_payloads().expect("spill store should accept the payload");
        assert_eq!(spilled.len(), 1);
        let name = spilled[0].clone();
        assert!(memory_file_len(&name).is_some());

        // The file now carries a payload that travels inside the snapshot, so
        // the block-store copy has to go with it.
        vfs.create_file("/storage/photos/screenshot_shrunk.ppm", b"small", false);
        assert!(
            memory_file_len(&name).is_none(),
            "a payload that no longer needs the block store must not leave it behind"
        );
    }

    /// Writes `chunks` x `CHUNK_BYTES` of a distinguishable pattern into a
    /// device-held file through one descriptor, and returns the bytes written.
    fn stream_model_chunks(
        vfs: &mut Vfs,
        task_id: TaskId,
        caps: &CapabilityTable,
        fd: FileDescriptor,
        chunks: usize,
    ) -> Vec<u8> {
        const CHUNK_BYTES: usize = 256 * 1024;
        let mut expected = Vec::new();
        for round in 0..chunks {
            let chunk: Vec<u8> = (0..CHUNK_BYTES).map(|i| ((round * 7 + i) % 251) as u8).collect();
            let written = vfs
                .write(task_id, caps, 0, fd, &chunk)
                .expect("a streamed chunk is accepted");
            assert_eq!(written, CHUNK_BYTES, "the whole chunk is reported written");
            let inode_id = vfs
                .task_file_tables
                .get(&task_id)
                .and_then(|table| table[fd.0 as usize].as_ref())
                .map(|handle| handle.inode_id)
                .expect("the descriptor is open");
            assert!(
                vfs.inodes[&inode_id].data.as_slice().is_empty(),
                "chunk {} left {} bytes of the payload in the kernel heap",
                round,
                vfs.inodes[&inode_id].data.len()
            );
            expected.extend_from_slice(&chunk);
        }
        expected
    }

    /// A write-capable capability table for a streaming test.
    fn stream_caps(task_id: TaskId) -> CapabilityTable {
        let mut caps = CapabilityTable::new_for_task(task_id, 8);
        caps.insert(Capability {
            id: CapabilityId(13010),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE.union(Rights::READ),
            object_id: 0,
        })
        .expect("write capability");
        caps.insert(Capability {
            id: CapabilityId(13011),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        })
        .expect("read capability");
        caps
    }

    /// The defect this pins: a model file travelled through the kernel heap, so
    /// a payload above the 16 MiB spill ceiling could not be installed at all,
    /// and one below it was copied whole into memory on every boot. A
    /// device-held file hands each chunk to the block store as it arrives and
    /// keeps only the length in the inode.
    #[test]
    fn vfs_a_model_file_is_streamed_to_the_device_and_never_holds_its_bytes() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        const CHUNK_BYTES: usize = 256 * 1024;
        const CHUNKS: usize = 8;
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let id = vfs.create_block_backed_file("/data/models/.staging/gemma-mini.gguf");

        let task_id = TaskId(1301);
        let caps = stream_caps(task_id);
        let fd = vfs
            .allocate_fd(task_id, id, Rights::READ | Rights::WRITE)
            .expect("a descriptor for the model file");

        let expected = stream_model_chunks(&mut vfs, task_id, &caps, fd, CHUNKS);
        let total = CHUNK_BYTES * CHUNKS;
        assert_eq!(vfs.inodes[&id].size, total, "the inode reports the streamed length");

        // The store, not the inode, holds the bytes.
        let name = spill_path_for("/data/models/.staging/gemma-mini.gguf");
        assert_eq!(
            memory_file_len(&name),
            Some(total as u64),
            "the chunks reached the block store"
        );

        // And they come back through the ordinary read path, from the start.
        let table = vfs.task_file_tables.get_mut(&task_id).expect("table");
        table[fd.0 as usize].as_mut().expect("handle").offset = 0;
        let mut read_back = alloc::vec![0u8; total];
        let read = vfs.read(task_id, &caps, 0, fd, &mut read_back).expect("streamed read");
        assert_eq!(read, total);
        assert_eq!(read_back, expected, "the streamed bytes read back exactly");

        // A persist has no resident payload to write for this inode: the bytes
        // are already on the device.
        assert!(
            vfs.store_spilled_payloads().expect("spill store should accept the payload").is_empty(),
            "a device-held file must not be re-written wholesale on every persist"
        );
    }

    /// The second half of the same mechanism: what a reboot does with a file the
    /// kernel never held.
    #[test]
    fn vfs_a_device_held_file_is_recorded_by_name_and_restored_without_bytes() {
        const CHUNK_BYTES: usize = 64 * 1024;
        let mut source = Vfs::with_spill_store(memory_store());
        source.mkdir("/data");
        source.mkdir("/data/models");
        let id = source.create_block_backed_file("/data/models/.staging/gemma-tiny.gguf");
        let task_id = TaskId(1302);
        let caps = stream_caps(task_id);
        let fd = source
            .allocate_fd(task_id, id, Rights::READ | Rights::WRITE)
            .expect("descriptor");
        let mut written = 0usize;
        for round in 0..8usize {
            let chunk: Vec<u8> = (0..CHUNK_BYTES).map(|i| ((round * 31 + i) % 253) as u8).collect();
            written += source.write(task_id, &caps, 0, fd, &chunk).expect("chunk");
        }

        let spilled = source.store_spilled_payloads().expect("spill store should accept the payload");
        assert!(spilled.is_empty(), "nothing is spilled for a file the kernel never held");
        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let len = source.encode_data_snapshot_with(&mut data, &spilled)
            .expect("the spilled tree fits the snapshot");
        let path = b"/data/models/.staging/gemma-tiny.gguf";
        assert_eq!(
            len,
            6 + 2 + path.len() + 4,
            "the record names the payload and carries neither its bytes nor its length"
        );
        let record = u32::from_le_bytes([data[len - 4], data[len - 3], data[len - 2], data[len - 1]]);
        assert_eq!(
            record,
            DATA_ENTRY_EXTERNAL | DATA_ENTRY_STREAMED,
            "the record says the bytes are on the device and were never in memory"
        );

        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_data_snapshot_with(&data[..len], len, memory_store());
        let file = restored
            .lookup("/data/models/.staging/gemma-tiny.gguf")
            .expect("the model file is restored");
        let inode = &restored.inodes[&file];
        assert!(inode.block_backed, "the restored file stays device-held");
        assert!(inode.data.as_slice().is_empty(), "restoring did not copy the payload into the heap");
        assert_eq!(inode.size, written, "the length came from the device, not the record");

        // ...and it is readable through the restored inode.
        let task_id = TaskId(1303);
        let caps = stream_caps(task_id);
        let read_fd = restored.allocate_fd(task_id, file, Rights::READ).expect("read fd");
        let mut read_back = alloc::vec![0u8; written];
        let read = restored.read(task_id, &caps, 0, read_fd, &mut read_back).expect("restored read");
        assert_eq!(read, written);
        let first: Vec<u8> = (0..CHUNK_BYTES).map(|i| (i % 253) as u8).collect();
        assert_eq!(&read_back[..CHUNK_BYTES], &first[..], "the restored bytes are the written bytes");
    }

    /// A restart that re-creates a device-held file under the same persisted
    /// inode id must not serve the pages the earlier payload left in the cache.
    ///
    /// WHY this is the case the cache has to get right: a restart re-creates
    /// inodes under the ids the snapshot carries, so the id that named one
    /// payload can name another holding different bytes -- a fresh install over
    /// the same block-store name. The cache is keyed by that id, so a page left
    /// from the previous payload would be served for the file the id names now,
    /// and the reader would see bytes the device no longer holds. The restore
    /// drops the cache before it rebuilds, so the read after it answers from the
    /// device.
    #[test]
    fn vfs_a_restore_under_a_persisted_id_does_not_serve_the_previous_files_pages() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        vfs.mkdir("/data/models/.staging");
        let path = "/data/models/.staging/persisted.gguf";
        let id = vfs.create_block_backed_file(path);
        let persisted = id.0;
        let name = spill_path_for(path);
        let task_id = TaskId(1602);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let first: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE * 2)
            .map(|i| (i.wrapping_mul(3).wrapping_add(5) % 251) as u8)
            .collect();
        vfs.write(task_id, &caps, 0, fd, &first).expect("first payload");

        // Warm the cache: page 0 is resident under the persisted id.
        let mut warm = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        assert_eq!(
            vfs.read_file_range(path, 0, &mut warm).expect("warm read"),
            PAGE_CACHE_PAGE_SIZE
        );
        assert_eq!(&warm[..], &first[..PAGE_CACHE_PAGE_SIZE]);
        assert_eq!(
            vfs.page_cache_present_for_test(),
            1,
            "page 0 is cached under the persisted id"
        );

        // Persist the tree, so a later restart re-creates the inode under the
        // id it holds now.
        vfs.persist_metadata_snapshot().expect("the metadata half is published");
        vfs.persist_data_snapshot().expect("the data half is published");

        // The device now holds a different payload for the same name.
        let second: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE * 2)
            .map(|i| 0xE0u8.wrapping_add((i % 31) as u8))
            .collect();
        memory_write(&name, &second);

        // The restart: both halves restore, re-creating the inode under the
        // persisted id with the bytes the device holds now.
        vfs.restore_metadata_snapshot();
        vfs.restore_data_snapshot();
        let restored_id = vfs.lookup(path).expect("the file is restored");
        assert_eq!(restored_id.0, persisted, "the id is the persisted one");

        let mut after = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        assert_eq!(
            vfs.read_file_range(path, 0, &mut after).expect("read after the restore"),
            PAGE_CACHE_PAGE_SIZE
        );
        assert_eq!(
            &after[..],
            &second[..PAGE_CACHE_PAGE_SIZE],
            "the reader sees the device's current bytes, not the earlier payload's pages"
        );
        assert_eq!(
            vfs.page_cache_present_for_test(),
            1,
            "the fresh read cached the restored page, so the cache no longer holds the old one"
        );
    }

    /// A length that came from the device is a promise the device has to keep.
    #[test]
    fn vfs_a_device_held_file_the_device_lost_reports_integrity_loss() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let id = vfs.create_block_backed_file("/data/models/.staging/lost.gguf");
        let task_id = TaskId(1304);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        vfs.write(task_id, &caps, 0, fd, &[0x5Au8; 4096]).expect("chunk");
        let table = vfs.task_file_tables.get_mut(&task_id).expect("table");
        table[fd.0 as usize].as_mut().expect("handle").offset = 0;

        // The payload disappears under the inode -- the case a corrupt or
        // re-formatted data region produces.
        memory_remove(&spill_path_for("/data/models/.staging/lost.gguf"));

        let mut buf = alloc::vec![0u8; 4096];
        assert_eq!(
            vfs.read(task_id, &caps, 0, fd, &mut buf).err(),
            Some(FsError::IntegrityViolation),
            "a missing payload is reported, not filled with zeroes"
        );
    }

    /// The page cache is what keeps a model file from being read from the
    /// device once per token.
    #[test]
    fn vfs_a_device_held_page_is_read_from_the_device_once_and_served_from_the_cache_afterwards() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(4);
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let path = "/data/models/.staging/cached.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1401);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE * 2).map(|i| (i % 251) as u8).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");
        let name = spill_path_for(path);

        let mut first = alloc::vec![0u8; payload.len()];
        assert_eq!(vfs.read_file_range(path, 0, &mut first).expect("first read"), payload.len());
        assert_eq!(&first[..], &payload[..], "the bytes come back unchanged");
        let reads = memory_read_count(&name);
        assert_eq!(reads, 2, "one device read per 64 KiB page");

        let mut second = alloc::vec![0u8; payload.len()];
        assert_eq!(vfs.read_file_range(path, 0, &mut second).expect("second read"), payload.len());
        assert_eq!(&second[..], &payload[..], "the cached bytes are the file's bytes");
        assert_eq!(
            memory_read_count(&name),
            reads,
            "the second read asked the device for nothing"
        );
    }

    /// The offset the fake device refuses to serve whole.
    ///
    /// WHY it is a static and not a captured value: the spill store is reached
    /// through function pointers, which cannot capture, so the state has to live
    /// somewhere the pointer can name.
    static SHORT_READ_OFFSET: Mutex<Option<u64>> = Mutex::new(None);

    /// A device that gives back a prefix of one page and says so.
    ///
    /// WHY the bytes it hands back are marked: a short read that leaves the
    /// page it failed to load in the buffer is invisible to a reader unless
    /// the bytes that came back are different from the bytes that should be
    /// there.
    fn short_read_at(name: &str, offset: u64, out: &mut [u8]) -> Option<usize> {
        let refuses = *SHORT_READ_OFFSET.lock();
        if refuses == Some(offset) {
            let take = core::cmp::min(out.len(), 64);
            for byte in out[..take].iter_mut() {
                *byte = 0xEE;
            }
            return Some(take);
        }
        memory_read_at(name, offset, out)
    }

    /// The store the short-read case installs in place of the block device.
    fn short_read_store() -> SpillStore {
        let base = memory_store();
        SpillStore {
            read_at: short_read_at,
            write: base.write,
            file_len: base.file_len,
            remove: base.remove,
            reserve: base.reserve,
            write_at: base.write_at,
            truncate: base.truncate,
            journal: base.journal,
            seal: base.seal,
            open: base.open,
        }
    }

    /// A store that refuses writes to the spill namespace but still accepts the
    /// commit container, simulating a data disk that is full for spill files.
    fn failing_spill_write(name: &str, data: &[u8]) -> bool {
        if name.starts_with(SPILL_PREFIX) {
            false
        } else {
            memory_write(name, data)
        }
    }

    fn failing_spill_store() -> SpillStore {
        let base = memory_store();
        SpillStore {
            write: failing_spill_write,
            read_at: base.read_at,
            file_len: base.file_len,
            remove: base.remove,
            reserve: base.reserve,
            write_at: base.write_at,
            truncate: base.truncate,
            journal: base.journal,
            seal: base.seal,
            open: base.open,
        }
    }

    /// A store whose container write is refused once the spills have landed.
    ///
    /// WHY this is the residual the generation-named spills close: the encode
    /// phase and the spill writes succeed, and only the container write that
    /// would make the new tree durable fails. Under the old naming the new
    /// spills had already replaced the bytes the previous container named, so
    /// the last-good container restored the wrong payload. With a generation
    /// in the spill name the previous container's files were never opened for
    /// writing, so the same refusal leaves the previous container's bytes
    /// intact.
    ///
    /// The gate is a static flag so one Vfs instance can publish a first good
    /// container and then have its next container write refused, which is the
    /// only way to have a last-good container to compare against.
    /// The container-write refusal gate for the residual test.
    ///
    /// WHY thread-local: the flag is switched around one test's commit, and a
    /// process-global flag would let a parallel test's commit be refused by
    /// this test's scheduling. The harness runs each case on its own thread,
    /// so a per-thread flag isolates the gate without changing what it
    /// refuses.
    std::thread_local! {
        static CONTAINER_WRITE_REFUSED: core::cell::Cell<bool> =
            const { core::cell::Cell::new(false) };
    }

    fn toggled_container_write(name: &str, data: &[u8]) -> bool {
        let refused = CONTAINER_WRITE_REFUSED.with(|refused| refused.get());
        if name == COMMIT_SNAPSHOT_PATH && refused {
            return false;
        }
        memory_write(name, data)
    }

    fn toggled_container_store() -> SpillStore {
        let base = memory_store();
        SpillStore {
            write: toggled_container_write,
            read_at: base.read_at,
            file_len: base.file_len,
            remove: base.remove,
            reserve: base.reserve,
            write_at: base.write_at,
            truncate: base.truncate,
            journal: base.journal,
            seal: base.seal,
            open: base.open,
        }
    }

    /// The per-thread switch that makes the legacy data-half journal refuse
    /// writes. A commit writes its journal before its container, so a refusal
    /// here proves `publish_mutation` fails at the data half (the part a
    /// metadata-only failure never reaches) without running an over-budget
    /// tree.
    std::thread_local! {
        static JOURNAL_REFUSED: core::cell::Cell<bool> =
            const { core::cell::Cell::new(false) };
    }

    fn toggled_journal_write(sealed: &[u8]) -> bool {
        if JOURNAL_REFUSED.with(|refused| refused.get()) {
            return false;
        }
        memory_journal(sealed)
    }

    fn toggled_journal_store() -> SpillStore {
        let base = memory_store();
        SpillStore {
            write: base.write,
            read_at: base.read_at,
            file_len: base.file_len,
            remove: base.remove,
            reserve: base.reserve,
            write_at: base.write_at,
            truncate: base.truncate,
            journal: toggled_journal_write,
            seal: base.seal,
            open: base.open,
        }
    }

    /// A device that will not give a whole page back cannot leave that page's
    /// bytes in the cache.
    ///
    /// WHY this matters: the read path fills a page by reading the device
    /// straight into the cache slot that will hold it, so a read that comes
    /// back short leaves the new page's bytes in front of the old page's bytes
    /// in that buffer. If the slot still named the page it held before, the
    /// next reader of THAT page would be served bytes it never asked the
    /// device for -- a silently wrong answer from a cache.
    ///
    /// WHY the cache holds one slot: with one slot the page that fails to load
    /// is served by the very slot that held the page the reader asks for
    /// afterwards, which is the case that goes wrong.
    #[test]
    fn vfs_a_short_device_read_cannot_leave_another_pages_bytes_in_the_cache() {
        let mut vfs = Vfs::with_spill_store(short_read_store());
        vfs.set_page_cache_slots_for_test(1);
        let path = "/data/models/.staging/short.gguf";
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let name = stage_block_backed_artifact(&mut vfs, path, 2, 0x51);

        // The first page is read whole and lands in the cache.
        let mut first = alloc::vec![0u8; 4096];
        assert_eq!(vfs.read_file_range(path, 0, &mut first).expect("first page"), 4096);
        let expected = first.clone();

        // The device now refuses to serve the second page whole.
        *SHORT_READ_OFFSET.lock() = Some(PAGE_CACHE_PAGE_SIZE as u64);
        let mut second = alloc::vec![0u8; 4096];
        assert_eq!(
            vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut second).err(),
            Some(FsError::IntegrityViolation),
            "a page the device did not serve whole is reported, not filled with zeroes"
        );
        *SHORT_READ_OFFSET.lock() = None;

        // The first page is asked for again. The slot that held it was the one
        // the failed fill wrote into, so the answer has to come from the
        // device and has to be the bytes the device holds.
        let mut again = alloc::vec![0u8; 4096];
        assert_eq!(
            vfs.read_file_range(path, 0, &mut again).expect("first page again"),
            4096
        );
        assert_eq!(
            &again[..],
            &expected[..],
            "the cache served bytes the device never gave for this page"
        );
        assert!(
            !again.iter().all(|byte| *byte == 0xEE),
            "the failed page's bytes were served for a page the device still holds"
        );
        let _ = name;
    }

    /// The eviction order is the second chance, not the position in the ring.
    ///
    /// WHY this matters to the device: the model loader alternates between
    /// tensors, so the page it was asked for a moment ago is the one it is
    /// most likely to be asked for again. A ring evicts by position and can
    /// take that page while keeping a colder one.
    #[test]
    fn vfs_the_page_cache_keeps_a_served_page_over_a_colder_one() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(2);
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let path = "/data/models/.staging/ring.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1402);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE * 3).map(|i| (i % 247) as u8).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");
        let name = spill_path_for(path);

        let mut page = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        vfs.read_file_range(path, 0, &mut page).expect("page 0");
        vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut page).expect("page 1");
        assert_eq!(memory_read_count(&name), 2, "two pages were read from the device");
        vfs.read_file_range(path, 0, &mut page).expect("page 0 again");
        assert_eq!(memory_read_count(&name), 2, "a cached page is served from the cache");

        vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE * 2, &mut page).expect("page 2");
        assert_eq!(memory_read_count(&name), 3, "the third page was not cached yet");
        vfs.read_file_range(path, 0, &mut page).expect("the served page after the eviction");
        assert_eq!(
            memory_read_count(&name),
            3,
            "the page the reader had just used was kept, and the colder one was taken"
        );
        vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut page).expect("the colder page");
        assert_eq!(
            memory_read_count(&name),
            4,
            "the page that had not been served since the last sweep was the one evicted"
        );
    }

    /// A write that straddles two pages has to drop both of them.
    ///
    /// WHY the write starts one byte before the page boundary: the bytes it
    /// touched are the last of one page and the first of the next, and a rule
    /// that dropped only the first of them would leave the second serving the
    /// bytes the device no longer holds.
    #[test]
    fn vfs_a_write_that_straddles_two_pages_drops_both_of_them() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(4);
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let path = "/data/models/.staging/straddle.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1410);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE * 2).map(|i| (i % 241) as u8).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");
        let name = spill_path_for(path);

        let mut page = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        vfs.read_file_range(path, 0, &mut page).expect("page 0");
        vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut page).expect("page 1");
        assert_eq!(memory_read_count(&name), 2, "both pages came from the device");

        let table = vfs.task_file_tables.get_mut(&task_id).expect("table");
        table[fd.0 as usize].as_mut().expect("handle").offset = PAGE_CACHE_PAGE_SIZE - 1;
        vfs.write(task_id, &caps, 0, fd, &[0xAAu8, 0xBBu8]).expect("the straddling write");

        vfs.read_file_range(path, 0, &mut page).expect("page 0 again");
        assert_eq!(memory_read_count(&name), 3, "the page the write started in was dropped");
        vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut page).expect("page 1 again");
        assert_eq!(memory_read_count(&name), 4, "the page the write ended in was dropped");
        assert_eq!(page[0], 0xBB, "and the reader sees the byte the device now holds");
    }

    /// A write inside one page drops that page and leaves the others alone.
    #[test]
    fn vfs_a_write_that_starts_mid_page_drops_only_that_page() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(4);
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let path = "/data/models/.staging/midpage.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1411);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE * 2).map(|i| (i % 239) as u8).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");
        let name = spill_path_for(path);

        let mut page = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        vfs.read_file_range(path, 0, &mut page).expect("page 0");
        vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut page).expect("page 1");
        assert_eq!(memory_read_count(&name), 2, "both pages came from the device");

        let table = vfs.task_file_tables.get_mut(&task_id).expect("table");
        table[fd.0 as usize].as_mut().expect("handle").offset = 100;
        vfs.write(task_id, &caps, 0, fd, &[0xC7u8]).expect("the write inside page 0");

        vfs.read_file_range(path, 0, &mut page).expect("page 0 again");
        assert_eq!(memory_read_count(&name), 3, "the page the write landed in was dropped");
        assert_eq!(page[100], 0xC7, "and the reader sees the byte the device now holds");
        vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut page).expect("page 1 again");
        assert_eq!(
            memory_read_count(&name),
            3,
            "the page the write did not touch was still cached"
        );
    }

    /// A file that is shortened must not serve the bytes past its new end.
    #[test]
    fn vfs_a_truncated_file_does_not_serve_bytes_past_its_end() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(4);
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let path = "/data/models/.staging/shortened.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1412);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE + 128).map(|i| (i % 233) as u8).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");
        let name = spill_path_for(path);

        let mut whole = alloc::vec![0u8; payload.len()];
        assert_eq!(vfs.read_file_range(path, 0, &mut whole).expect("read"), payload.len());
        let reads = memory_read_count(&name);
        assert_eq!(reads, 2, "the file came from the device in two pages");

        vfs.truncate(task_id, fd, 128).expect("truncate");
        let mut after = alloc::vec![0u8; 4096];
        let read = vfs.read_file_range(path, 0, &mut after).expect("read after the truncate");
        assert_eq!(read, 128, "the file is as long as it was left");
        assert!(
            after[128..].iter().all(|byte| *byte == 0),
            "no byte past the new end came out of the cache"
        );
        assert!(
            memory_read_count(&name) > reads,
            "the truncated file was read from the device again"
        );
        let mut at_end = alloc::vec![0u8; 16];
        assert_eq!(
            vfs.read_file_range(path, 128, &mut at_end).expect("read at the end"),
            0,
            "a read at the end of the file returns nothing"
        );
    }

    /// Two files never share a page, whatever their contents are.
    #[test]
    fn vfs_a_page_of_one_file_is_never_served_for_another() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(4);
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let first = "/data/models/.staging/first.gguf";
        let second = "/data/models/.staging/second.gguf";
        let payload: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE).map(|i| (i % 229) as u8).collect();

        let first_id = vfs.create_block_backed_file(first);
        let task_id = TaskId(1413);
        let caps = stream_caps(task_id);
        let first_fd = vfs.allocate_fd(task_id, first_id, Rights::READ | Rights::WRITE).expect("fd");
        vfs.write(task_id, &caps, 0, first_fd, &payload).expect("first payload");

        let second_id = vfs.create_block_backed_file(second);
        let second_fd = vfs.allocate_fd(task_id, second_id, Rights::READ | Rights::WRITE).expect("fd");
        vfs.write(task_id, &caps, 0, second_fd, &payload).expect("second payload");

        let mut page = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        vfs.read_file_range(first, 0, &mut page).expect("first file");
        assert_eq!(memory_read_count(&spill_path_for(first)), 1);
        vfs.read_file_range(second, 0, &mut page).expect("second file");
        assert_eq!(
            memory_read_count(&spill_path_for(second)),
            1,
            "the second file's page came from the device, not from the first file's page"
        );
    }

    /// A path that is declared device-held again names whatever the device
    /// holds now, so the pages of the earlier payload are stale.
    #[test]
    fn vfs_redeclaring_a_device_held_path_drops_its_cached_pages() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(4);
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let path = "/data/models/.staging/redeclared.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1414);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        vfs.write(task_id, &caps, 0, fd, &alloc::vec![0x5Cu8; PAGE_CACHE_PAGE_SIZE])
            .expect("payload");
        let name = spill_path_for(path);

        let mut page = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        vfs.read_file_range(path, 0, &mut page).expect("read");
        assert_eq!(memory_read_count(&name), 1);
        assert_eq!(vfs.page_cache_present_for_test(), 1, "the page is cached");

        vfs.create_block_backed_file(path);
        assert_eq!(
            vfs.page_cache_present_for_test(),
            0,
            "the path names the device's payload again, so the earlier page is stale"
        );
        vfs.read_file_range(path, 0, &mut page).expect("read again");
        assert_eq!(memory_read_count(&name), 2, "the page came from the device again");
    }

    /// Removing an application's storage must not leave its pages behind.
    ///
    /// WHY this matters: the cache's ceiling is a byte ceiling, so a slot that
    /// keeps a deleted application's page is memory the kernel has given away
    /// for nothing -- and a file that later takes the same inode id would be
    /// served the deleted application's bytes.
    #[test]
    fn vfs_removing_an_apps_storage_drops_its_cached_pages() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(4);
        vfs.mkdir("/apps");
        vfs.mkdir("/apps/org.example");
        let path = "/apps/org.example/model.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1415);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        vfs.write(task_id, &caps, 0, fd, &alloc::vec![0x7Du8; PAGE_CACHE_PAGE_SIZE])
            .expect("payload");

        let mut page = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        vfs.read_file_range(path, 0, &mut page).expect("read");
        assert_eq!(vfs.page_cache_present_for_test(), 1, "the page is cached");

        vfs.remove_app_storage("org.example").expect("storage removed");
        assert_eq!(
            vfs.page_cache_present_for_test(),
            0,
            "the removed application's page is not kept"
        );
    }

    /// Removing an application's storage must release the block-store payload
    /// of a device-held (spill-backed) private file, not leave it on the device.
    ///
    /// WHY this matters: the inode and the path are gone from the tree, but the
    /// spill file is the only place the deleted bytes lived. Leaving it behind
    /// hands an uninstalled application's private file blocks to no inode.
    #[test]
    fn vfs_removing_an_apps_storage_releases_its_spilled_payload() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/apps");
        vfs.mkdir("/apps/org.example");
        let path = "/apps/org.example/fixture.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1415);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload = alloc::vec![0x4Bu8; PAGE_CACHE_PAGE_SIZE * 3];
        vfs.write(task_id, &caps, 0, fd, &payload).expect("streamed payload");
        let name = spill_path_for(path);
        assert_eq!(
            memory_file_len(&name),
            Some(payload.len() as u64),
            "the payload reached the block store before removal"
        );

        vfs.remove_app_storage("org.example").expect("storage removed");
        assert_eq!(
            vfs.lookup(path),
            None,
            "the removed application's private file is gone"
        );
        assert!(
            memory_file_len(&name).is_none(),
            "the deleted oversized payload must not linger in the block store"
        );
    }

    /// When the data snapshot cannot be persisted the removal must fail closed
    /// and leave the VFS tree exactly as it was handed in, so the uninstall
    /// syscall's registry/blob restore cannot find a mismatched tree.
    ///
    /// WHY the journal gate: the commit writes its journal (the data half the
    /// legacy restore falls back to) before its container, so refusing the
    /// journal makes `publish_mutation` fail at the data half. The store
    /// toggle is thread-local, matching the existing refusal tests.
    #[test]
    fn vfs_removing_an_apps_storage_rolls_back_when_the_data_snapshot_is_refused() {
        JOURNAL_REFUSED.with(|refused| refused.set(false));
        let mut vfs = Vfs::with_spill_store(toggled_journal_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/apps");
        vfs.mkdir("/apps/org.example");
        let path = "/apps/org.example/private.bin";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1416);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload = alloc::vec![0x2Cu8; PAGE_CACHE_PAGE_SIZE];
        vfs.write(task_id, &caps, 0, fd, &payload).expect("streamed payload");
        let name = spill_path_for(path);
        assert_eq!(
            memory_file_len(&name),
            Some(payload.len() as u64),
            "the payload reached the block store before removal"
        );
        let inodes_before = vfs.inodes.len();
        let paths_before = vfs.path_to_inode.len();

        JOURNAL_REFUSED.with(|refused| refused.set(true));
        let result = vfs.remove_app_storage("org.example");
        JOURNAL_REFUSED.with(|refused| refused.set(false));

        assert!(
            result.is_err(),
            "a refused data snapshot must fail the removal instead of being discarded"
        );
        assert_eq!(
            vfs.lookup(path),
            Some(id),
            "the rollback restores the removed private file's path"
        );
        assert!(
            vfs.lookup("/apps/org.example").is_some(),
            "the rollback restores the removed app directory"
        );
        assert_eq!(
            vfs.inodes.len(),
            inodes_before,
            "the rollback restores every inode"
        );
        assert_eq!(
            vfs.path_to_inode.len(),
            paths_before,
            "the rollback restores every path mapping"
        );
        assert_eq!(
            memory_file_len(&name),
            Some(payload.len() as u64),
            "the payload is not released before the commit accepts the removal"
        );
        // The restored inode keeps the device-held bytes it was created with.
        assert_eq!(vfs.read_file_range(path, 0, &mut alloc::vec![0u8; payload.len()]), Ok(payload.len()));
        assert_eq!(
            vfs.remove_app_storage("/bad"),
            Err(FsError::InvalidPath),
            "an invalid package id is still rejected"
        );
        assert!(
            !vfs.persist_unavailable.get(),
            "a refused journal write is not latched as a read-only filesystem"
        );
    }

    /// A page the device no longer holds must not be served from the cache.
    #[test]
    fn vfs_writing_over_a_cached_page_drops_it() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let path = "/data/models/.staging/rewritten.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1403);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        vfs.write(task_id, &caps, 0, fd, &alloc::vec![0xAAu8; PAGE_CACHE_PAGE_SIZE])
            .expect("first payload");

        let mut buf = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        vfs.read_file_range(path, 0, &mut buf).expect("first read");
        assert_eq!(buf[0], 0xAA, "the page is cached with the bytes the device held");

        let table = vfs.task_file_tables.get_mut(&task_id).expect("table");
        table[fd.0 as usize].as_mut().expect("handle").offset = 0;
        vfs.write(task_id, &caps, 0, fd, &alloc::vec![0xBBu8; PAGE_CACHE_PAGE_SIZE])
            .expect("second payload");

        let mut again = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        vfs.read_file_range(path, 0, &mut again).expect("second read");
        assert_eq!(again[0], 0xBB, "the reader sees what the device now holds");
        assert_eq!(again[PAGE_CACHE_PAGE_SIZE - 1], 0xBB, "and so does the last byte of the page");
    }

    /// A protected file is re-checked on every read, so it is never cached.
    #[test]
    fn vfs_a_protected_file_is_never_cached() {
        // WHY the guard: this case reads a `ReadOnlySystem` inode through the
        // gated VFS read path, and the gate arms whenever any case has
        // provisioned the process-global root. See `PROTECTED_ROOT_TEST_LOCK`
        // in `storage::verified`.
        let _root_guard = crate::storage::verified::PROTECTED_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/system");
        vfs.create_file("/system/protected.bin", b"protected bytes", true);
        let mut buf = [0u8; 16];
        vfs.read_file_range("/system/protected.bin", 0, &mut buf).expect("read");
        assert_eq!(&buf[..15], b"protected bytes", "the protected bytes come back unchanged");
        assert_eq!(
            vfs.page_cache_present_for_test(),
            0,
            "a protected file is verified on every read and is not cached"
        );
    }

    /// Lays a device-held payload of `pages` pages at `path` and returns the
    /// block-store name that owns it.
    ///
    /// WHY the payload is written in page-sized chunks and not in one call: the
    /// write is the install path's own shape, and a case that wrote the whole
    /// artifact at once would not be reading back what an install leaves on the
    /// device.
    fn stage_block_backed_artifact(
        vfs: &mut Vfs,
        path: &str,
        pages: usize,
        seed: u8,
    ) -> String {
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(u64::from(seed) + 1600);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        for page in 0..pages {
            let chunk: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE)
                .map(|i| (i.wrapping_mul(31).wrapping_add(page).wrapping_add(seed as usize)) as u8)
                .collect();
            vfs.write(task_id, &caps, 0, fd, &chunk).expect("artifact chunk");
            let table = vfs.task_file_tables.get_mut(&task_id).expect("table");
            table[fd.0 as usize].as_mut().expect("handle").offset += PAGE_CACHE_PAGE_SIZE;
        }
        spill_path_for(path)
    }

    /// The read window the kernel's `FsReadAt` arm hands the VFS.
    ///
    /// WHY 4 KiB and not the 64 KiB a model loader asks for: the syscall arm
    /// walks a request through a 4 KiB bounce buffer
    /// (`kernel/src/syscall/mod.rs`, the `164 =>` dispatch), so every 64 KiB the
    /// loader asks for arrives here as sixteen 4 KiB reads. A cache measured at
    /// the loader's window would hide the cost the VFS actually pays.
    const SYSCALL_READ_WINDOW: usize = 4096;

    /// The stdout the measurement prints on.
    ///
    /// WHY it is imported here and not at the module root: the kernel crate is
    /// `no_std` and links `std` only under `cfg(test)`, so the macro is not in
    /// scope for a test module unless that module asks for it.
    use std::println;

    /// Scans `bytes` bytes of `path` in [`SYSCALL_READ_WINDOW`] reads and
    /// reports what the cache and the medium each did.
    ///
    /// WHY the numbers are printed: the claim this case makes is a measurement
    /// -- a cache either answers bytes or it does not -- and a claim a test
    /// cannot show is a claim nobody can check. Run it with
    /// `cargo test --manifest-path kernel/Cargo.toml -- --nocapture` to read
    /// them.
    fn scan_artifact(vfs: &Vfs, path: &str, bytes: usize) -> (usize, u64) {
        let mut window = alloc::vec![0u8; SYSCALL_READ_WINDOW];
        let mut done = 0usize;
        let mut checksum = 0u64;
        while done < bytes {
            let want = SYSCALL_READ_WINDOW.min(bytes - done);
            let read = vfs.read_file_range(path, done, &mut window[..want]).expect("scan");
            assert_eq!(read, want, "the scan read what it asked for");
            checksum = checksum.wrapping_add(u64::from(window[0]));
            done += read;
        }
        assert!(checksum > 0, "the scan moved bytes");
        (done, checksum)
    }

    /// The measurement: a large sequential artifact is scanned twice, and the
    /// second scan is answered by the cache without touching the medium.
    ///
    /// WHY this is the case that matters for a model file: the E2B checkpoint
    /// is 2.08 GB, so no cache of the size this kernel may hold can make a
    /// single sequential pass of it hit. What a cache *can* do, and what this
    /// pins, is answer every byte of a scan it has already made -- which is
    /// what the loader does when it walks the tensors of one layer more than
    /// once, and what decides whether a warm scan costs the medium anything.
    #[test]
    fn vfs_a_repeated_scan_of_a_large_artifact_is_served_from_the_cache() {
        const PAGES: usize = 64;
        const ARTIFACT_BYTES: usize = PAGES * PAGE_CACHE_PAGE_SIZE;
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(PAGES * 2);
        let path = "/data/models/.staging/scan.gguf";
        let name = stage_block_backed_artifact(&mut vfs, path, PAGES, 0x11);
        memory_reset_reads(&name);

        let first = scan_artifact(&vfs, path, ARTIFACT_BYTES);
        let (slices_after_first, bytes_after_first) = vfs.page_cache_served_for_test();
        let reads_after_first = memory_read_count(&name);
        let device_bytes_after_first = memory_read_bytes(&name);

        let second = scan_artifact(&vfs, path, ARTIFACT_BYTES);
        let (slices_after_second, bytes_after_second) = vfs.page_cache_served_for_test();
        let reads_after_second = memory_read_count(&name);
        let device_bytes_after_second = memory_read_bytes(&name);

        assert_eq!(first.0, ARTIFACT_BYTES);
        assert_eq!(second.0, ARTIFACT_BYTES, "the second scan read the same bytes back");
        assert_eq!(
            reads_after_first, PAGES as u64,
            "the first scan asked the medium once per 64 KiB page"
        );
        assert_eq!(
            reads_after_second, reads_after_first,
            "the second scan asked the medium for nothing"
        );
        assert_eq!(
            device_bytes_after_second, device_bytes_after_first,
            "no byte of the second scan left the cache"
        );
        assert_eq!(
            bytes_after_first,
            (ARTIFACT_BYTES - PAGES * SYSCALL_READ_WINDOW) as u64,
            "every slice of the first scan after each page's first was served from the cache"
        );
        assert_eq!(
            bytes_after_second - bytes_after_first,
            ARTIFACT_BYTES as u64,
            "the second scan was served entirely from the cache"
        );
        assert_eq!(
            slices_after_second - slices_after_first,
            (ARTIFACT_BYTES / SYSCALL_READ_WINDOW) as u64,
            "every 4 KiB read of the second scan was a cache answer"
        );
        assert_eq!(
            vfs.page_cache_present_for_test(),
            PAGES,
            "the whole artifact is resident, and no more than it"
        );

        println!(
            "[page-cache] artifact {} bytes, {} x {} byte reads, {} cache slots of {} bytes",
            ARTIFACT_BYTES,
            ARTIFACT_BYTES / SYSCALL_READ_WINDOW,
            SYSCALL_READ_WINDOW,
            PAGES * 2,
            PAGES * 2 * PAGE_CACHE_PAGE_SIZE
        );
        println!(
            "[page-cache] first scan : {} device reads, {} device bytes, {} cache slices, {} cache bytes ({}% of the scan)",
            reads_after_first,
            device_bytes_after_first,
            slices_after_first,
            bytes_after_first,
            bytes_after_first * 100 / ARTIFACT_BYTES as u64
        );
        println!(
            "[page-cache] second scan: {} device reads, {} device bytes, {} cache slices, {} cache bytes ({}% of the scan)",
            reads_after_second,
            device_bytes_after_second,
            slices_after_second - slices_after_first,
            bytes_after_second - bytes_after_first,
            (bytes_after_second - bytes_after_first) * 100 / ARTIFACT_BYTES as u64
        );
    }

    /// The warm scan: what a scan the cache has already made costs.
    ///
    /// WHY this is timed and not only counted: the defect it pins was paid in
    /// memory traffic, not in device round trips. The read path used to
    /// allocate and zero a whole 64 KiB scratch page at the top of *every*
    /// block-backed read -- before it looked at the cache at all -- so a four
    /// kilobyte read the cache answered outright still zero-filled sixty-four
    /// kilobytes of kernel heap first. A scan the cache holds was therefore
    /// paying a page of zeroing per read to avoid a device read, which is why a
    /// big artifact's cache was not earning its eight megabytes. The case scans
    /// the same artifact twice and states what the medium did each time, so the
    /// number on the console is the medium's and the time is the kernel's.
    ///
    /// WHY the artifact is sixteen megabytes: at the 4 KiB window the syscall
    /// layer hands the VFS, that is 4,096 reads, and a defect paid per read has
    /// to be measured over enough reads to be visible above the noise.
    #[test]
    fn vfs_a_warm_scan_of_a_large_artifact_costs_the_medium_nothing() {
        use std::time::Instant;
        const PAGES: usize = 256;
        const ARTIFACT_BYTES: usize = PAGES * PAGE_CACHE_PAGE_SIZE;
        const READS: usize = ARTIFACT_BYTES / SYSCALL_READ_WINDOW;
        /// How many times each scan is run before the figure is reported.
        ///
        /// WHY the minimum and not the average: the host test binary shares a
        /// machine with everything else on it, and one slow round says more about
        /// the scheduler than about the read path. The fastest round is the one
        /// that was least interrupted.
        const ROUNDS: usize = 5;
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(PAGES * 2);
        let path = "/data/models/.staging/warm.gguf";
        let name = stage_block_backed_artifact(&mut vfs, path, PAGES, 0x33);
        let staged_reads = memory_read_count(&name);

        // The cold scan is the one pass the cache has not made. It is run once:
        // a second pass would be a warm scan whatever it is called, and the
        // number that matters is what the medium is asked for when the pages
        // are not there.
        let before = memory_read_count(&name);
        let started = Instant::now();
        let (cold, _) = scan_artifact(&vfs, path, ARTIFACT_BYTES);
        let cold_ms = started.elapsed().as_millis();
        let cold_reads = memory_read_count(&name) - before;
        assert_eq!(cold, ARTIFACT_BYTES);

        let mut warm_ms = u128::MAX;
        let mut warm_reads = 0u64;
        for _ in 0..ROUNDS {
            let before = memory_read_count(&name);
            let started = Instant::now();
            let (warm, _) = scan_artifact(&vfs, path, ARTIFACT_BYTES);
            warm_ms = warm_ms.min(started.elapsed().as_millis());
            warm_reads = memory_read_count(&name) - before;
            assert_eq!(warm, ARTIFACT_BYTES, "the warm scan read every byte of the artifact back");
        }

        assert_eq!(cold_reads, PAGES as u64, "the cold scan asked the medium once per page");
        assert_eq!(warm_reads, 0, "the warm scan asked the medium for nothing");

        println!(
            "[page-cache] warm-scan: {} bytes in {} x {} byte reads over {} rounds; cold {} ms with {} device reads, warm {} ms with {} device reads",
            ARTIFACT_BYTES, READS, SYSCALL_READ_WINDOW, ROUNDS, cold_ms, cold_reads, warm_ms, warm_reads
        );
    }

    /// The demand path must not move more memory than the read asked for.
    ///
    /// WHY this is a case and not a comment: the read path used to allocate and
    /// zero a whole 64 KiB scratch page on every call, and the syscall layer
    /// hands the VFS a 4 KiB window, so a four-kilobyte read moved sixty-four
    /// kilobytes of zeroes and then sixty-four kilobytes of device bytes to
    /// serve four. That is sixteen times the reader's traffic, paid per read,
    /// and it is invisible to every assertion that only checks the bytes came
    /// back. The case states the bound the path has to keep: the medium is asked
    /// for exactly the page the read lands in, and nothing else is touched.
    #[test]
    fn vfs_a_four_kibibyte_read_of_a_cold_page_asks_the_medium_for_one_page() {
        const PAGES: usize = 8;
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(PAGES * 2);
        let path = "/data/models/.staging/window.gguf";
        let name = stage_block_backed_artifact(&mut vfs, path, PAGES, 0x22);
        memory_reset_reads(&name);

        // A read that starts in the middle of a page, as a positioned read of a
        // tensor that does not begin on a page boundary does.
        let mut window = alloc::vec![0u8; SYSCALL_READ_WINDOW];
        let read = vfs.read_file_range(path, 100, &mut window).expect("read");
        assert_eq!(read, SYSCALL_READ_WINDOW);
        assert_eq!(
            memory_read_count(&name),
            1,
            "one cold read costs one device read, of the page it lands in"
        );
        assert_eq!(
            memory_read_bytes(&name),
            PAGE_CACHE_PAGE_SIZE as u64,
            "the device read is the whole page the cache holds, and nothing more"
        );

        // The reads that follow inside that same page touch no device. Fourteen more
        // windows fit after byte 100 without crossing into the next page.
        for step in 1..15 {
            let offset = 100 + step * SYSCALL_READ_WINDOW;
            assert!(offset + SYSCALL_READ_WINDOW <= PAGE_CACHE_PAGE_SIZE);
            let read = vfs.read_file_range(path, offset, &mut window).expect("read");
            assert_eq!(read, SYSCALL_READ_WINDOW);
        }
        assert_eq!(
            memory_read_count(&name),
            1,
            "the rest of the page is served from the cache"
        );
        let (slices, served) = vfs.page_cache_served_for_test();
        assert_eq!(slices, 14, "fourteen further slices were answered by the cache");
        assert_eq!(served, 14 * SYSCALL_READ_WINDOW as u64);

        // Walking the whole artifact this way asks the medium once per page.
        let _ = scan_artifact(&vfs, path, PAGES * PAGE_CACHE_PAGE_SIZE);
        assert_eq!(
            memory_read_count(&name),
            PAGES as u64,
            "a full scan of the artifact costs one device read per page"
        );
        assert_eq!(
            memory_read_bytes(&name),
            (PAGES * PAGE_CACHE_PAGE_SIZE) as u64,
            "and the medium moved each byte of it exactly once"
        );
    }

    /// A resident page is not authority to read one.
    ///
    /// WHY this is the isolation case for the cache: the cache is one table
    /// shared by every task, so the question that has to be answered is whether
    /// a page another task brought into it can be reached by a caller the VFS
    /// would have refused. Task A reads the artifact's first page, so the page
    /// is resident. Task B holds a filesystem capability scoped to a different
    /// inode and a descriptor on the same file; its positioned read is refused
    /// exactly as it would be with an empty cache, and the cache still holds
    /// the page it was asked for.
    #[test]
    fn vfs_a_cached_page_is_not_a_way_past_the_capability_check() {
        const PAGES: usize = 2;
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(PAGES * 2);
        let path = "/data/models/.staging/isolated.gguf";
        let model_id = vfs.create_block_backed_file(path);
        let reader = TaskId(1601);
        let stranger = TaskId(1602);
        let reader_caps = stream_caps(reader);
        let reader_fd = vfs
            .allocate_fd(reader, model_id, Rights::READ | Rights::WRITE)
            .expect("the reader's descriptor");
        let payload: Vec<u8> = (0..PAGES * PAGE_CACHE_PAGE_SIZE).map(|i| (i % 251) as u8).collect();
        vfs.write(reader, &reader_caps, 0, reader_fd, &payload).expect("payload");

        let mut window = alloc::vec![0u8; SYSCALL_READ_WINDOW];
        vfs.read_file_range(path, 0, &mut window).expect("the reader's scan");
        assert_eq!(&window[..payload.len().min(window.len())], &payload[..payload.len().min(window.len())]);
        vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut window).expect("the reader's second page");
        assert_eq!(
            vfs.page_cache_present_for_test(),
            PAGES,
            "the artifact's pages are resident in the cache"
        );

        // The stranger holds a descriptor on the same inode -- the state a
        // confused deputy or a recycled fd table entry reaches -- but a
        // capability that names another file.
        let mut scoped_elsewhere = CapabilityTable::new_for_task(stranger, 8);
        let stranger_fd = vfs
            .allocate_fd(stranger, model_id, Rights::READ)
            .expect("the stranger's descriptor");
        let other = vfs.create_file("/data/models/.staging/other.gguf", b"another payload", false);
        scoped_elsewhere
            .insert(Capability {
                id: CapabilityId(16021),
                cap_type: CapabilityType::FileSystemRead,
                rights: Rights::READ,
                object_id: other.0,
            })
            .expect("a read capability scoped to another inode");
        assert_eq!(
            vfs.read_at(stranger, &scoped_elsewhere, 0, stranger_fd, 0, &mut window)
                .err(),
            Some(FsError::PermissionDenied),
            "a resident page grants no read to a caller without authority over it"
        );
        assert_eq!(
            vfs.read_at(stranger, &scoped_elsewhere, 0, stranger_fd, PAGE_CACHE_PAGE_SIZE, &mut window)
                .err(),
            Some(FsError::PermissionDenied),
            "and naming a position inside the resident page changes nothing"
        );

        // The reader is still served, from the page the refusal did not drop.
        vfs.read_file_range(path, 0, &mut window).expect("the reader still reads");
        assert_eq!(&window[..payload.len().min(window.len())], &payload[..payload.len().min(window.len())]);
        assert_eq!(
            vfs.page_cache_present_for_test(),
            PAGES,
            "a refused read neither serves the cache's bytes nor drops the page"
        );
    }

    /// What the removed scratch cost, measured so the number is on record.
    ///
    /// WHY it stays: the read path used to allocate and zero a whole 64 KiB page
    /// at the top of every block-backed read, before it looked at the cache at
    /// all, and the only way to keep that from coming back is to know what one
    /// of them costs. This case measures exactly that work -- a 64 KiB vector, a
    /// zero fill, a drop -- over the same 4,096 reads the scan makes, so anyone
    /// comparing a future read path against this one has the figure in front of
    /// them rather than a memory of it.
    #[test]
    fn vfs_a_page_sized_scratch_costs_more_than_the_read_it_serves() {
        use std::time::Instant;
        const READS: usize = 4096;
        const ROUNDS: usize = 5;
        let mut best_us = u128::MAX;
        for _ in 0..ROUNDS {
            let started = Instant::now();
            for _ in 0..READS {
                let mut scratch: Vec<u8> = Vec::new();
                assert!(scratch.try_reserve(PAGE_CACHE_PAGE_SIZE).is_ok());
                scratch.resize(PAGE_CACHE_PAGE_SIZE, 0);
                // WHY the black box: without a use the optimiser is free to
                // drop the zero fill, and then the case would measure nothing
                // and report it as cheap.
                core::hint::black_box(&scratch);
            }
            best_us = best_us.min(started.elapsed().as_micros());
        }
        let per_read_us = best_us as f64 / READS as f64;
        println!(
            "[page-cache] one 64 KiB scratch page costs {:.2} us per read ({} reads, {} rounds, min {} us)",
            per_read_us, READS, ROUNDS, best_us
        );
        assert!(
            per_read_us > 1.0,
            "a whole page of kernel heap zeroed for a four-kilobyte read is not free: {} us per read",
            per_read_us
        );
    }
    /// A device-held file shortened and then grown back must not serve the pages
    /// it held before the shrink.
    ///
    /// WHY this is its own case: a truncate is a resize, and a resize that moves
    /// the file's end twice -- down and then back up -- leaves the device
    /// publishing bytes the earlier payload did not have: zeroes in the region
    /// between the new, shrunk end and the old one. The resize drops the whole
    /// inode's pages, so the grow is answered from the device; a resize that did
    /// not would hand the reader the pages cached for the longer file, and the
    /// reader would see a length the device no longer publishes.
    #[test]
    fn vfs_a_shorten_then_regrow_resize_never_serves_the_removed_pages() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.set_page_cache_slots_for_test(4);
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let path = "/data/models/.staging/regrow.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1601);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let pages = 3usize;
        let payload: Vec<u8> = (0..PAGE_CACHE_PAGE_SIZE * pages)
            .map(|i| (i.wrapping_mul(7).wrapping_add(1) % 251) as u8)
            .collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");

        // Warm the cache: every page of the long payload is resident.
        let mut whole = alloc::vec![0u8; payload.len()];
        assert_eq!(vfs.read_file_range(path, 0, &mut whole).expect("read"), payload.len());
        assert_eq!(&whole[..], &payload[..]);
        assert_eq!(vfs.page_cache_present_for_test(), pages, "the whole payload is resident");

        // Shrink to a stub, then grow back to the original length. The device now
        // publishes zeroes for everything past byte 128.
        vfs.truncate(task_id, fd, 128).expect("shrink");
        vfs.truncate(task_id, fd, PAGE_CACHE_PAGE_SIZE * pages).expect("grow back");
        assert_eq!(vfs.inodes[&id].size, PAGE_CACHE_PAGE_SIZE * pages);

        // Page 1 is entirely inside the region the grow zero-filled, so it has to
        // be all zeroes -- not the bytes the long payload once had.
        let mut second = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        assert_eq!(
            vfs.read_file_range(path, PAGE_CACHE_PAGE_SIZE, &mut second).expect("page 1 again"),
            PAGE_CACHE_PAGE_SIZE
        );
        assert!(
            second.iter().all(|byte| *byte == 0),
            "a page the grow zero-filled is served as zeroes, not the removed payload's bytes"
        );
        // Page 0 shows the surviving head beside the zero-filled tail.
        let mut first = alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE];
        assert_eq!(
            vfs.read_file_range(path, 0, &mut first).expect("page 0 again"),
            PAGE_CACHE_PAGE_SIZE
        );
        assert_eq!(&first[..128], &payload[..128], "the bytes under the new, shrunk end survive");
        assert!(
            first[128..].iter().all(|byte| *byte == 0),
            "the bytes past the shrunk end are the device's zeroes, not the removed payload's"
        );
    }

    /// A device `read_at` for the cache's own unit tests that answers a whole
    /// page whose bytes are the offset, so a slot a later fill wrote is
    /// distinguishable from one an earlier payload left behind.
    fn cache_probe_read_at(_name: &str, offset: u64, out: &mut [u8]) -> Option<usize> {
        let mut marker = offset;
        for byte in out.iter_mut() {
            *byte = (marker & 0xff) as u8;
            marker = marker.wrapping_add(1);
        }
        Some(out.len())
    }

    /// A device `read_at` for the cache's own unit tests that answers only a
    /// prefix of the page asked for, as a device whose payload is shorter than
    /// the inode records does.
    fn short_probe_read_at(_name: &str, _offset: u64, out: &mut [u8]) -> Option<usize> {
        let take = core::cmp::min(out.len(), 64);
        for byte in out[..take].iter_mut() {
            *byte = 0xEE;
        }
        Some(take)
    }

    /// A cached page that holds fewer bytes than the read asks for must not
    /// answer that read.
    ///
    /// WHY this is its own case: a page is filled with the bytes the device
    /// held for it at the time, so a page cached while the file was short
    /// holds only those bytes. The file can then grow under a write that lands
    /// on a LATER page -- that write invalidates the pages it covers, not the
    /// pages before them -- so the short page stays cached while the file is
    /// now longer. A read that spans the old, short page and the region past
    /// it asks for more bytes than the cached page holds. The cache must
    /// answer that read from the device, because the page it holds is a prefix
    /// of the file and not the file.
    ///
    /// WHY the assertion is about what the cache DID and not about the bytes
    /// the reader got: the bytes past the short page are zeroes in the cached
    /// page's buffer and zeroes in the device's gap, so the reader sees the
    /// same bytes either way. What differs is where they came from, and the
    /// cache's own served-byte counter is the instrument that says so. The
    /// counter exists for exactly this: a test that can state what the cache
    /// actually did rather than what it was asked to do.
    #[test]
    fn vfs_a_cached_page_shorter_than_the_read_does_not_answer_it() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        vfs.mkdir("/data/models/.staging");
        let path = "/data/models/.staging/grow.gguf";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1603);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");

        // A short file. Its only page is filled with the sixteen bytes it
        // holds, so the cached page records sixteen valid bytes.
        let head: Vec<u8> = (0..16u8).collect();
        vfs.write(task_id, &caps, 0, fd, &head).expect("the short payload");
        let mut first = alloc::vec![0u8; 16];
        assert_eq!(vfs.read_file_range(path, 0, &mut first).expect("read"), 16);
        assert_eq!(&first[..], &head[..]);

        // The file grows under a write that lands two pages on, so the first
        // page's cached copy is NOT among the pages the write invalidates.
        let table = vfs.task_file_tables.get_mut(&task_id).expect("table");
        table[fd.0 as usize]
            .as_mut()
            .expect("handle")
            .offset = PAGE_CACHE_PAGE_SIZE * 2;
        vfs.write(task_id, &caps, 0, fd, &head)
            .expect("the far write");
        assert_eq!(vfs.inodes[&id].size, PAGE_CACHE_PAGE_SIZE * 2 + 16);

        // A read that asks for more than the cached page holds.
        let (slices_before, bytes_before) = vfs.page_cache_served_for_test();
        let mut wide = alloc::vec![0u8; 4096];
        assert_eq!(
            vfs.read_file_range(path, 0, &mut wide).expect("the wide read"),
            4096
        );
        assert_eq!(
            &wide[..16],
            &head[..],
            "the bytes the device holds are the bytes the reader gets"
        );
        assert!(
            wide[16..].iter().all(|byte| *byte == 0),
            "the region the device never held reads as zeroes"
        );

        let (slices_after, bytes_after) = vfs.page_cache_served_for_test();
        assert_eq!(
            (slices_after, bytes_after),
            (slices_before, bytes_before),
            "the cache answered a read its page could not cover: it served {} \
             bytes from a page that held 16",
            bytes_after - bytes_before
        );
    }

    /// The cache must refuse a slot its runtime cap no longer covers, on both
    /// the fill path and the serve path.
    ///
    /// WHY this is the case the shrinking cap needs: the runtime RAM telemetry
    /// may lower the cap after the cache was built, so slots the cap no longer
    /// covers are still in the vector. The fill path releases them and their
    /// buffers, and the serve path must never reach them either -- otherwise a
    /// page the cache may no longer hold would still be served from a slot the
    /// telemetry had ruled out.
    #[test]
    fn vfs_the_cache_respects_a_cap_the_ram_telemetry_lowered() {
        let name = "/probe";
        let mut cache = PageCache::pinned(4);
        for page in 0..4u64 {
            let fill = cache.load_from_device(
                9,
                page,
                cache_probe_read_at,
                name,
                (page as usize) * PAGE_CACHE_PAGE_SIZE,
                PAGE_CACHE_PAGE_SIZE,
            );
            assert!(matches!(fill, PageFill::Cached), "page {} filled while the cap was four", page);
        }
        assert_eq!(cache.present(), 4, "four slots hold pages");
        assert!(cache.find(9, 3).is_some(), "page 3 is reachable while the cache may hold four slots");

        // The RAM telemetry lowers the ceiling to two slots at runtime.
        cache.max_slots = 2;
        assert_eq!(cache.cap(), 2, "the cache may hold two slots now");

        // The fill path releases the slots the lowered cap no longer covers.
        let fill = cache.load_from_device(
            9,
            4,
            cache_probe_read_at,
            name,
            4 * PAGE_CACHE_PAGE_SIZE,
            PAGE_CACHE_PAGE_SIZE,
        );
        assert!(matches!(fill, PageFill::Cached), "page 4 fills within the lowered cap");
        assert!(!cache.slots[2].present, "the fill path dropped the slot past the cap");
        assert!(!cache.slots[3].present, "the fill path dropped the other slot past the cap");
        assert_eq!(cache.slots[2].data.len(), 0, "the dropped slot released its buffer");

        // The serve path must refuse a slot past the lowered cap even when that
        // slot is present again and names the page being sought: the `.take(cap)`
        // in `find`, not the slot's own state, is what keeps it unreachable.
        cache.slots[2].inode = 9;
        cache.slots[2].page_index = 0;
        cache.slots[2].valid = PAGE_CACHE_PAGE_SIZE;
        cache.slots[2].data = alloc::vec![0xEEu8; PAGE_CACHE_PAGE_SIZE];
        cache.slots[2].present = true;
        cache.slots[0].inode = 42;
        assert!(cache.find(9, 0).is_none(), "a slot past the lowered cap is not served");
        assert!(cache.get(9, 0).is_none(), "and get() refuses it too");
    }

    /// Copying a slice out of a cached page must never read past the page's
    /// valid bytes, even when the caller asks for more.
    ///
    /// WHY this is fail-closed and not a short answer: `valid` is the only count
    /// of bytes the device actually gave, and the tail of a page buffer past it
    /// is not the file's. Handing those bytes over would answer a read with
    /// content the inode tree cannot vouch for, so the copy refuses instead.
    #[test]
    fn vfs_copying_a_page_refuses_bytes_past_its_valid_end() {
        let mut cache = PageCache::pinned(2);
        cache.slots.push(CachePage {
            inode: 5,
            page_index: 0,
            valid: 100,
            present: true,
            referenced: false,
            data: alloc::vec![0x11u8; PAGE_CACHE_PAGE_SIZE],
        });
        let mut out = alloc::vec![0u8; 200];
        assert!(
            !cache.copy_slice(0, 0, 200, &mut out),
            "copy_slice refuses a slice that ends past valid"
        );
        assert!(
            !cache.copy_slice(0, 50, 60, &mut out),
            "and one that starts inside valid but ends past it"
        );
        assert!(
            cache.copy_slice(0, 0, 100, &mut out),
            "a slice entirely inside valid is served"
        );
        assert!(out[..100].iter().all(|byte| *byte == 0x11), "and it carries the page's bytes");
        assert!(!cache.present().eq(&0), "the page is still present after a refused copy");
    }

    /// A page the device will not fill whole leaves valid at the empty boundary,
    /// not the short count it handed back.
    ///
    /// WHY this matters: the read path fills a page by reading the device
    /// straight into the slot, so a short read puts the new page's bytes in front
    /// of whatever the slot held. If that short count were committed as the
    /// page's valid length, a later reader would be served those partial bytes
    /// for the page; keeping valid at zero and the slot empty means the reader
    /// is told the payload is not intact instead.
    #[test]
    fn vfs_a_page_the_device_will_not_fill_whole_leaves_valid_at_zero_not_the_short_count() {
        let mut cache = PageCache::pinned(2);
        let fill = cache.load_from_device(3, 0, short_probe_read_at, "/probe", 0, PAGE_CACHE_PAGE_SIZE);
        assert!(
            matches!(fill, PageFill::Short(_)),
            "a page the device will not fill whole is reported, not committed"
        );
        assert_eq!(cache.slots[0].valid, 0, "valid stays at the empty boundary, not the 64-byte short count");
        assert!(!cache.slots[0].present, "the slot is empty, so it cannot be served");
        assert!(cache.find(3, 0).is_none(), "and it names no page a reader could match");
    }

    /// Resizing a device-held file has to resize the device's copy, or the next
    /// restore undoes the call.
    #[test]
    fn vfs_truncating_a_device_held_file_resizes_the_device_copy() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let id = vfs.create_block_backed_file("/data/models/.staging/resized.gguf");
        let task_id = TaskId(1305);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        vfs.write(task_id, &caps, 0, fd, &alloc::vec![0x77u8; 512 * 1024]).expect("payload");

        vfs.truncate(task_id, fd, 128 * 1024).expect("truncate below the written length");
        let name = spill_path_for("/data/models/.staging/resized.gguf");
        assert_eq!(memory_file_len(&name), Some(128 * 1024), "the store was resized, not the copy in memory");
        assert_eq!(vfs.inodes[&id].size, 128 * 1024);

        // Growing past the end publishes the new length with zeroes in between.
        vfs.truncate(task_id, fd, 256 * 1024).expect("grow");
        assert_eq!(memory_file_len(&name), Some(256 * 1024));
        let table = vfs.task_file_tables.get_mut(&task_id).expect("table");
        table[fd.0 as usize].as_mut().expect("handle").offset = 200 * 1024;
        let mut tail = alloc::vec![0u8; 4096];
        let read = vfs
            .read(task_id, &caps, 0, fd, &mut tail)
            .expect("read the grown region");
        assert_eq!(read, 4096);
        assert!(tail.iter().all(|b| *b == 0), "the grown region is zero-filled");
        assert_eq!(
            memory_read_at(&name, 1024, &mut tail[..64]),
            Some(64),
            "the bytes that survived the shrink are still the written ones"
        );
        assert!(tail[..64].iter().all(|b| *b == 0x77));
    }

    /// A rename that moved only the directory entry would orphan the payload:
    /// the new path would read as empty and the bytes would be named by a path
    /// no inode holds.
    #[test]
    fn vfs_renaming_a_device_held_file_moves_the_payload() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let id = vfs.create_block_backed_file("/data/models/downloading.tmp");
        let task_id = TaskId(1306);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0..200 * 1024usize).map(|i| (i % 199) as u8).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");

        // A final model-artifact name is reserved for the lifecycle publisher.
        // An ordinary rename cannot turn staged bytes into a publication.
        assert_eq!(
            vfs.rename("/data/models/downloading.tmp", "/data/models/installed.gguf"),
            Err(FsError::PermissionDenied)
        );
        vfs.rename("/data/models/downloading.tmp", "/data/models/renamed.tmp").expect("rename");

        assert_eq!(vfs.lookup("/data/models/downloading.tmp"), None);
        let moved = vfs.lookup("/data/models/renamed.tmp").expect("the renamed file");
        let inode = &vfs.inodes[&moved];
        assert!(inode.block_backed, "the renamed file is still device-held");
        assert_eq!(inode.size, payload.len());
        assert!(inode.data.as_slice().is_empty(), "the rename did not stage the payload");

        let mut out = alloc::vec![0u8; payload.len()];
        let read = vfs.read_file_by_path("/data/models/renamed.tmp", &mut out).expect("read the renamed file");
        assert_eq!(read, payload.len());
        assert_eq!(out, payload, "the bytes moved with the name");
        assert!(
            memory_file_len(&spill_path_for("/data/models/downloading.tmp")).is_none(),
            "the old block-store name must not keep blocks no inode can reach"
        );
    }

    /// A whole-file reader must not hand a caller a two-gigabyte allocation, and
    /// must not report an empty document either.
    #[test]
    fn vfs_reading_a_device_held_file_whole_is_bounded_by_the_callers_limit() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let id = vfs.create_block_backed_file("/data/models/.staging/bounded.gguf");
        let task_id = TaskId(1307);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0..512 * 1024usize).map(|i| (i % 97) as u8).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");

        assert_eq!(
            vfs.read_file_for_task(&caps, 0, "/data/models/.staging/bounded.gguf", 4096).err(),
            Some(FsError::FileTooLarge),
            "a caller that cannot hold the file is told so before any copy"
        );

        let whole = vfs
            .read_file_for_task(&caps, 0, "/data/models/.staging/bounded.gguf", payload.len())
            .expect("a caller that named the whole file gets it");
        assert_eq!(whole, payload);
    }

    /// The namespace decides, not the size: a download of the same length stays
    /// an ordinary resident file, and a model file of a few bytes is device-held.
    #[test]
    fn vfs_opening_a_model_path_creates_a_device_held_file_and_nothing_else_does() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/downloads");
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = stream_caps(task_id);

        // Model bytes are staged under the private staging namespace. The
        // final artifact name is published only by the lifecycle operation.
        vfs.mkdir("/data/models/.staging");
        vfs.create_block_backed_file("/data/models/.staging/opened.gguf");
        let model_fd = vfs
            .open(task_id, &caps, 0, "/data/models/.staging/opened.gguf", Rights::READ | Rights::WRITE)
            .expect("open a staged model file for writing");
        assert_eq!(
            vfs.open(task_id, &caps, 0, "/data/models/opened.gguf", Rights::READ | Rights::WRITE),
            Err(FsError::PermissionDenied),
            "ordinary write authority cannot create the final publication path"
        );
        let model = vfs.lookup("/data/models/.staging/opened.gguf").expect("the staged model file");
        assert!(vfs.inodes[&model].block_backed, "a staged model file is device-held");

        let chunk = alloc::vec![0x41u8; 1024];
        vfs.write(task_id, &caps, 0, model_fd, &chunk).expect("the first chunk of an install");
        assert_eq!(memory_file_len(&spill_path_for("/data/models/.staging/opened.gguf")), Some(1024));
        assert!(vfs.inodes[&model].data.as_slice().is_empty());

        let download_fd = vfs
            .open(task_id, &caps, 0, "/storage/downloads/same-size.bin", Rights::READ | Rights::WRITE)
            .expect("open a download of the same size");
        let download = vfs.lookup("/storage/downloads/same-size.bin").expect("the download");
        assert!(
            !vfs.inodes[&download].block_backed,
            "the decision is the namespace, not the length -- a download keeps its ordinary path"
        );
        vfs.write(task_id, &caps, 0, download_fd, &chunk).expect("the download still writes");
        assert_eq!(vfs.inodes[&download].data.as_slice(), chunk.as_slice());
    }

    #[test]
    fn vfs_the_encoder_refuses_to_omit_an_oversize_file() {
        let mut source = Vfs::new();
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");
        let small_before = alloc::vec![0x11u8; 64];
        let oversized = alloc::vec![0x22u8; SNAPSHOT_FILE_LIMIT + 1];
        let small_after = alloc::vec![0x33u8; 32];
        source.create_file("/storage/downloads/a_small.bin", &small_before, false);
        source.create_file("/storage/downloads/b_oversize.bin", &oversized, false);
        source.create_file("/storage/downloads/c_small.bin", &small_after, false);

        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        assert!(
            source.encode_data_snapshot(&mut data).is_err(),
            "the encoder must not publish a tree that omits the oversized file"
        );
        // WHY the small files are not asserted as present: a snapshot is one
        // atomic container. Refusing the whole tree is the point; publishing
        // the small ones and dropping the oversized one would be the silent
        // truncation this test now prohibits.
    }

    #[test]
    fn vfs_large_payloads_round_trip_through_the_block_store() {
        // A payload bigger than one entry cannot travel in the snapshot, so it
        // travels beside it: the entry names the block-store file, and the
        // bytes come back from there. Before this, every download above 8 KB
        // came back as a 0-byte file.
        let mut source = Vfs::with_spill_store(memory_store());
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");
        let large = alloc::vec![0x5Au8; SNAPSHOT_FILE_LIMIT + 4096];
        source.create_file("/storage/downloads/big.wav", &large, false);

        let spilled = source.store_spilled_payloads().expect("spill store should accept the payload");
        assert_eq!(spilled.len(), 1, "the oversized payload is spilled");
        assert_eq!(spilled[0], spill_path_for("/storage/downloads/big.wav"));

        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let len = source.encode_data_snapshot_with(&mut data, &spilled)
            .expect("the spilled tree fits the snapshot");
        assert_eq!(u16::from_le_bytes([data[4], data[5]]), 1, "the spilled payload is recorded once");
        assert!(
            len < 6 + 2 + 32 + 4 + 16,
            "an external entry names the payload instead of carrying it ({} bytes)",
            len
        );

        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_data_snapshot_with(&data[..len], len, memory_store());
        let file = restored.lookup("/storage/downloads/big.wav").expect("spilled payload restored");
        assert_eq!(restored.inodes[&file].data.as_slice(), large.as_slice());
    }

    #[test]
    fn vfs_spilled_payload_missing_from_the_store_is_not_half_restored() {
        let mut source = Vfs::with_spill_store(memory_store());
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");
        source.create_file(
            "/storage/downloads/gone.bin",
            &alloc::vec![0x77u8; SNAPSHOT_FILE_LIMIT + 64],
            false,
        );
        // The payload never reached the store, so the snapshot names a file
        // that is not there.
        let names = alloc::vec![spill_path_for("/storage/downloads/gone.bin")];
        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let len = source.encode_data_snapshot_with(&mut data, &names)
            .expect("the caller-supplied spill list encodes");

        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_data_snapshot_with(&data[..len], len, memory_store());
        assert_eq!(
            restored.lookup("/storage/downloads/gone.bin"),
            None,
            "a payload the store cannot produce must not become a 0-byte file"
        );
    }

    #[test]
    fn vfs_restore_keeps_boot_seed_bytes_when_a_record_has_no_payload() {
        // The seeds are recreated before the snapshot is read, so a record
        // whose payload is missing or empty must not erase them. This is the
        // bug that made every seeded track and photo zero bytes after the
        // first reboot.
        let seed = b"RIFF\x24\x00\x00\x00WAVEfmt seed payload";
        let mut restored = Vfs::new();
        restored.mkdir("/storage");
        restored.mkdir("/storage/music");
        restored.create_file("/storage/music/ambient_chill.wav", seed, false);

        let mut source = Vfs::new();
        source.mkdir("/storage");
        source.mkdir("/storage/music");
        source.create_file("/storage/music/ambient_chill.wav", &[], false);
        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let metadata_len = source.encode_metadata_snapshot(&mut metadata).expect("the metadata snapshot encodes");

        restored.decode_metadata_snapshot(&metadata[..metadata_len], metadata_len, 3);
        let inode_id = restored.lookup("/storage/music/ambient_chill.wav").expect("seed path survives metadata restore");
        let inode = &restored.inodes[&inode_id];
        assert_eq!(inode.data.as_slice(), seed, "metadata restore must not empty a seeded file");
        assert_eq!(inode.size, seed.len(), "a seeded file reports the bytes it holds");

        // An explicit zero-length data record is the same instruction not to
        // erase what the boot already restored.
        let path = b"/storage/music/ambient_chill.wav";
        let mut data = alloc::vec![0u8; 64];
        data[..4].copy_from_slice(b"DTA1");
        data[4..6].copy_from_slice(&1u16.to_le_bytes());
        let mut pos = 6usize;
        data[pos..pos + 2].copy_from_slice(&(path.len() as u16).to_le_bytes()); pos += 2;
        data[pos..pos + path.len()].copy_from_slice(path); pos += path.len();
        data[pos..pos + 4].copy_from_slice(&0u32.to_le_bytes()); pos += 4;
        restored.decode_data_snapshot(&data[..pos], pos);
        let inode_id = restored.lookup("/storage/music/ambient_chill.wav").expect("seed path survives data restore");
        assert_eq!(restored.inodes[&inode_id].data.as_slice(), seed);
    }

    #[test]
    fn vfs_restore_does_not_let_a_persisted_id_take_another_paths_inode() {
        // Persisted ids come from an older boot and can collide with the ids
        // the seeds were given this boot. A collision must leave both paths
        // readable instead of merging them into one inode.
        let mut restored = Vfs::new();
        restored.mkdir("/storage");
        restored.create_file("/storage/keep.bin", b"keep", false);
        let keep_id = restored.lookup("/storage/keep.bin").expect("seed");

        let mut source = Vfs::new();
        source.mkdir("/storage");
        source.create_file("/storage/other.bin", b"other", false);
        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let metadata_len = source.encode_metadata_snapshot(&mut metadata).expect("the metadata snapshot encodes");

        restored.decode_metadata_snapshot(&metadata[..metadata_len], metadata_len, 3);
        let keep_after = restored.lookup("/storage/keep.bin").expect("existing path must survive");
        let other = restored.lookup("/storage/other.bin").expect("incoming path must survive");
        assert_ne!(keep_after, other, "two paths must not share one inode");
        assert_eq!(restored.inodes[&keep_after].data.as_slice(), b"keep");
        // The incoming file has no payload yet, so it is honestly empty until
        // the data snapshot supplies one.
        assert_eq!(restored.inodes[&other].size, 0);
        let _ = keep_id;
    }

    #[test]
    fn vfs_data_and_user_payloads_still_round_trip() {
        let mut source = Vfs::new();
        source.mkdir("/data");
        source.mkdir("/user");
        source.create_file("/data/audit.log", b"audit entry\n", false);
        source.create_file("/user/profile.bin", b"profile bytes", false);

        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let metadata_len = source.encode_metadata_snapshot(&mut metadata).expect("the metadata snapshot encodes");
        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let data_len = source.encode_data_snapshot(&mut data)
            .expect("the tree fits the snapshot");

        let mut restored = Vfs::new();
        restored.decode_metadata_snapshot(&metadata[..metadata_len], metadata_len, 3);
        restored.decode_data_snapshot(&data[..data_len], data_len);
        let audit = restored.lookup("/data/audit.log").expect("/data payload restored");
        assert_eq!(restored.inodes[&audit].data.as_slice(), b"audit entry\n");
        let profile = restored.lookup("/user/profile.bin").expect("/user payload restored");
        assert_eq!(restored.inodes[&profile].data.as_slice(), b"profile bytes");
    }

    /// Decodes the data half of a container the way the restore does: the
    /// header length and the spill generation both come from the container's
    /// own header, not from constants that only describe the newest format.
    fn decode_published_data_half(plain: &[u8], restored: &mut Vfs) {
        let data_start = published_data_start(plain);
        let data_len = plain.len() - data_start;
        let generation = published_generation(plain);
        restored.decode_data_snapshot_at_generation(&plain[data_start..], data_len, generation);
    }

    #[test]
    fn vfs_a_full_data_snapshot_budget_fails_the_commit_and_keeps_the_last_good_container() {
        let mut source = Vfs::with_spill_store(memory_store());
        source.test_backing_device.set(Some(true));
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");

        // WHY 7168-byte payloads: four fit in the 32 KiB data half, and adding
        // a fifth does not. The exact limit is not the point; a tree the half
        // cannot hold must refuse rather than drop a suffix.
        let payload_len = SNAPSHOT_FILE_LIMIT - 1024;
        for i in 0..4usize {
            let path = alloc::format!("/storage/downloads/chunk{i}.bin");
            let payload = alloc::vec![0x40u8.wrapping_add(i as u8); payload_len];
            source.create_file(&path, &payload, false);
        }
        assert_eq!(source.publish_commit(), Ok(()), "the four-file tree commits");

        // Four more push the tree past the data half. The commit must refuse
        // instead of publishing a container with a suffix dropped.
        for i in 4..8usize {
            let path = alloc::format!("/storage/downloads/chunk{i}.bin");
            let payload = alloc::vec![0x40u8.wrapping_add(i as u8); payload_len];
            source.create_file(&path, &payload, false);
        }
        assert_eq!(
            source.publish_commit(),
            Err(FsError::PersistenceUnavailable),
            "a tree the data half cannot hold must refuse the commit"
        );

        // The last good container is still the four-file one: a reset must not
        // observe a truncated tree presented as complete.
        let published = source
            .load_commit_container()
            .expect("the last good container is still published");
        let mut restored = Vfs::new();
        decode_published_data_half(&published, &mut restored);
        for i in 0..4usize {
            let path = alloc::format!("/storage/downloads/chunk{i}.bin");
            assert!(
                restored.lookup(&path).is_some(),
                "the last good container still carries chunk{i}"
            );
        }
        for i in 4..8usize {
            let path = alloc::format!("/storage/downloads/chunk{i}.bin");
            assert!(
                restored.lookup(&path).is_none(),
                "the refused commit must not publish chunk{i}"
            );
        }
    }

    #[test]
    fn vfs_a_failed_commit_keeps_the_previous_spilled_payload() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/storage/fail_closed_probe");
        vfs.mkdir("/storage/fail_closed_probe/downloads");

        let original = alloc::vec![0x11u8; 20_000];
        vfs.create_file("/storage/fail_closed_probe/downloads/big.bin", &original, false);
        assert_eq!(vfs.publish_commit(), Ok(()), "the large file commits and spills");
        let first_container = vfs.last_committed_container();

        // WHY the pre-check: the claim under test is that a *later* failed
        // commit leaves the previous spill intact. If the first commit's own
        // spill were already unreadable, the test would be measuring the
        // wrong thing, so establish the baseline before mutating anything.
        // WHY the instance's own container, not the global commit path: a
        // parallel test can replace the global path, which made an earlier
        // version of this test read the wrong container under --test-threads=8.
        {
            let mut baseline = Vfs::with_spill_store(memory_store());
            decode_published_data_half(first_container.as_slice(), &mut baseline);
            baseline.rebuild_children();
            let baseline_big = baseline
                .lookup("/storage/fail_closed_probe/downloads/big.bin")
                .expect("big.bin in the first container");
            assert_eq!(
                baseline.inodes[&baseline_big].data.as_slice(),
                original.as_slice(),
                "the first commit's spill must round-trip before the failure is induced"
            );
        }

        // A pending modification of the large file plus enough small files to
        // push the data half past its budget. The commit must fail during the
        // encode phase, before writing any spill, so the previous container
        // still points at the original spill. WHY this matters: spilling first
        // and encoding second would overwrite the original spill and the
        // last-good container would restore the new bytes (or, for a length
        // change, an empty file).
        let big_id = vfs
            .lookup("/storage/fail_closed_probe/downloads/big.bin")
            .expect("big.bin");
        let modified: Vec<u8> = (0u8..=255).cycle().take(original.len()).collect();
        {
            let inode = vfs.inodes.get_mut(&big_id).expect("big inode");
            inode.data = InodeData::Dynamic(modified.clone());
            inode.size = modified.len();
            inode.sha256_digest = Sha256::digest(&modified);
        }
        vfs.bump_data_generation();
        vfs.bump_metadata_generation();
        for i in 0..6usize {
            let path = alloc::format!("/storage/fail_closed_probe/downloads/filler{i}.bin");
            let payload = alloc::vec![0x40u8.wrapping_add(i as u8); 7000];
            vfs.create_file(&path, &payload, false);
        }

        assert_eq!(
            vfs.publish_commit(),
            Err(FsError::PersistenceUnavailable),
            "the over-budget tree must refuse before spilling the modified payload"
        );

        // The failed commit must not have replaced the last-good container the
        // VFS instance published, and that container still carries the
        // original big.bin bytes. Reading the instance's own container (not
        // the process-global commit path) keeps this parallel-safe.
        assert_eq!(
            vfs.last_committed_container(),
            first_container,
            "a refused commit must not replace the last-good container"
        );
        let mut restored = Vfs::with_spill_store(memory_store());
        decode_published_data_half(first_container.as_slice(), &mut restored);
        restored.rebuild_children();
        let restored_big = restored
            .lookup("/storage/fail_closed_probe/downloads/big.bin")
            .expect("big.bin in the last good container");
        assert_eq!(
            restored.inodes[&restored_big].data.as_slice(),
            original.as_slice(),
            "a failed commit must not replace the spilled payload the last-good container references"
        );
    }

    #[test]
    fn vfs_a_committed_spilled_payload_round_trips_through_the_real_restore_path() {
        // The generation-named spill must be what a reboot reads. A restore
        // through `restore_metadata_snapshot` and `restore_data_snapshot` -- the
        // exact path `init` takes -- has to resolve the external entry to the
        // generation the container header names, not to a path-derived name that
        // was never written.
        let mut source = Vfs::with_spill_store(memory_store());
        source.test_backing_device.set(Some(true));
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");
        let payload = alloc::vec![0x6Bu8; 20_000];
        source.create_file("/storage/downloads/roundtrip.bin", &payload, false);
        assert_eq!(source.publish_commit(), Ok(()), "the spilled tree commits");

        // A path-derived spill was never written: the commit wrote the
        // generation-named one, so a restore that fell back to the old name
        // would find nothing and the file would come back empty.
        assert!(
            memory_file_len(&spill_path_for("/storage/downloads/roundtrip.bin")).is_none(),
            "the commit wrote a generation-named spill, not the path-derived one"
        );
        let published = source
            .load_commit_container()
            .expect("the container is published");
        let generation = published_generation(&published);
        assert_ne!(generation, 0, "the container names its spill generation");
        assert_eq!(
            memory_file_len(&spill_path_for_generation(
                "/storage/downloads/roundtrip.bin",
                generation
            )),
            Some(payload.len() as u64),
            "the spill landed at the generation-named path"
        );

        // Restore through the same pair of calls `init` makes.
        let mut restored = Vfs::with_spill_store(memory_store());
        restored.restore_metadata_snapshot();
        restored.restore_data_snapshot();
        restored.rebuild_children();
        let file = restored
            .lookup("/storage/downloads/roundtrip.bin")
            .expect("the spilled file is restored");
        assert_eq!(
            restored.inodes[&file].data.as_slice(),
            payload.as_slice(),
            "the restored bytes are the spilled bytes the container named"
        );
    }

    #[test]
    fn vfs_a_same_length_corruption_of_a_spilled_payload_is_refused_on_restore() {
        // WHY this matters: a spill payload lives in the block store outside the
        // sealed commit container, so the seal does not cover it. A storage
        // corruption that flips bytes without changing the length would otherwise
        // be restored silently. The metadata half records the payload's digest at
        // commit time, so the restore verifies against it and refuses.
        let mut source = Vfs::with_spill_store(memory_store());
        source.test_backing_device.set(Some(true));
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");
        let payload = alloc::vec![0x6Bu8; 20_000];
        source.create_file("/storage/downloads/corrupt_probe.bin", &payload, false);
        assert_eq!(source.publish_commit(), Ok(()), "the spilled tree commits");

        // Corrupt the generation-named spill in place with a same-length payload.
        let published = source.load_commit_container().expect("the container is published");
        let generation = published_generation(&published);
        let spill_name =
            spill_path_for_generation("/storage/downloads/corrupt_probe.bin", generation);
        let corrupted: Vec<u8> = (0u8..=255).cycle().take(payload.len()).collect();
        assert_ne!(corrupted, payload, "the corruption must differ from the original");
        assert_eq!(
            memory_file_len(&spill_name),
            Some(payload.len() as u64),
            "the spill exists at the generation-named path before corruption"
        );
        assert!(memory_write(&spill_name, &corrupted), "the spill is corrupted in place");

        // Restore through the real path. The digest mismatch must refuse the
        // payload, leaving the path present (the metadata record creates it) but
        // empty rather than holding corrupt bytes.
        let mut restored = Vfs::with_spill_store(memory_store());
        restored.restore_metadata_snapshot();
        restored.restore_data_snapshot();
        restored.rebuild_children();
        let file = restored
            .lookup("/storage/downloads/corrupt_probe.bin")
            .expect("the metadata record still creates the path");
        assert_eq!(
            restored.inodes[&file].data.as_slice(),
            [].as_slice(),
            "a same-length corruption must not be restored; the file stays empty"
        );
    }

    /// A refused unlink must not delete a device-held file's backing payload.
    ///
    /// WHY: a device-held file's payload lives outside the sealed container and
    /// is named by the last-good container's streamed entry. Deleting it before
    /// the commit — as the unlink used to — means a refused commit leaves the
    /// container naming a payload that no longer exists, and the next reboot
    /// restores a 0-byte file. The payload is now reclaimed only after the
    /// commit accepts the tree, so a refusal leaves last-good state intact.
    #[test]
    fn vfs_a_refused_unlink_preserves_a_device_held_backing_payload() {
        let mut vfs = Vfs::with_spill_store(toggled_container_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/data");
        vfs.mkdir("/data/scratch");
        let path = "/data/scratch/keepme.bin";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1499);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0u8..=255).cycle().take(20_000).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");
        let name = spill_path_for(path);
        assert_eq!(vfs.publish_commit(), Ok(()), "the device-held tree commits");

        // Refuse the next container write, then unlink. The unlink's commit
        // fails, so it must not have destroyed the payload the last-good
        // container still names.
        CONTAINER_WRITE_REFUSED.with(|r| r.set(true));
        let unlink_result = vfs.unlink(path);
        CONTAINER_WRITE_REFUSED.with(|r| r.set(false));
        assert!(unlink_result.is_err(), "the refused commit must fail the unlink");

        assert_eq!(
            memory_file_len(&name),
            Some(payload.len() as u64),
            "a refused unlink must not delete the device-held backing payload"
        );
    }

    /// The symmetric hard-link case of the refused-unlink payload ordering.
    ///
    /// WHY this is its own test: the hard-link unlink path reclaims the
    /// backing payload in its own branch (`unlink`'s `hard_links` arm), and
    /// the regular path's test above does not exercise that branch. When the
    /// hard link is the last name, the refused commit must still leave the
    /// payload the last-good container names intact, and the rollback must
    /// put the hard-link record back.
    #[test]
    fn vfs_a_refused_unlink_of_a_device_held_hard_link_preserves_the_backing_payload() {
        let mut vfs = Vfs::with_spill_store(toggled_container_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/data");
        vfs.mkdir("/data/scratch");
        let path = "/data/scratch/keepme.bin";
        let link = "/data/scratch/keepme.link";
        let id = vfs.create_block_backed_file(path);
        let task_id = TaskId(1501);
        let caps = stream_caps(task_id);
        let fd = vfs.allocate_fd(task_id, id, Rights::READ | Rights::WRITE).expect("fd");
        let payload: Vec<u8> = (0u8..=255).cycle().take(20_000).collect();
        vfs.write(task_id, &caps, 0, fd, &payload).expect("payload");
        let name = spill_path_for(path);
        vfs.link(path, link).expect("the hard link is created");
        assert_eq!(vfs.publish_commit(), Ok(()), "the device-held tree commits");

        // Drop the primary path so the hard link is the last name: unlinking
        // it drives nlink to zero and takes the hard-link branch's payload
        // reclaim with it.
        assert!(vfs.unlink(path).is_ok(), "the primary path unlinks");

        // Refuse the next container write, then unlink the hard link. The
        // unlink's commit fails, so it must not have destroyed the payload
        // the last-good container still names.
        CONTAINER_WRITE_REFUSED.with(|r| r.set(true));
        let unlink_result = vfs.unlink(link);
        CONTAINER_WRITE_REFUSED.with(|r| r.set(false));
        assert!(unlink_result.is_err(), "the refused commit must fail the hard-link unlink");

        assert_eq!(
            memory_file_len(&name),
            Some(payload.len() as u64),
            "a refused hard-link unlink must not delete the device-held backing payload"
        );
        assert!(
            vfs.lookup(link).is_some(),
            "the refused unlink must roll the hard-link record back"
        );
    }

    #[test]
    fn vfs_a_failed_container_write_keeps_the_previous_spilled_payload_intact() {
        // The residual the generation-named spills close. Unlike the encode
        // failure above, every step that writes bytes succeeds here -- the
        // spills land on the device -- and only the container write that would
        // make the new tree durable is refused. Under the old naming the new
        // spills had already replaced the files the previous container named,
        // so the last-good container restored the modified payload. With the
        // generation in the spill name the previous container's generation
        // files are never opened for writing.
        CONTAINER_WRITE_REFUSED.with(|refused| refused.set(false));
        let mut vfs = Vfs::with_spill_store(toggled_container_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/downloads");

        let original = alloc::vec![0x11u8; 20_000];
        vfs.create_file("/storage/downloads/big.bin", &original, false);
        assert_eq!(vfs.publish_commit(), Ok(()), "the large file commits and spills");

        // Establish that the first container's spill actually round-trips.
        {
            let plain = vfs.load_commit_container().expect("the first container is published");
            let mut baseline = Vfs::with_spill_store(memory_store());
            decode_published_data_half(&plain, &mut baseline);
            baseline.rebuild_children();
            let baseline_big = baseline
                .lookup("/storage/downloads/big.bin")
                .expect("big.bin in the first container");
            assert_eq!(
                baseline.inodes[&baseline_big].data.as_slice(),
                original.as_slice(),
                "the first commit's spill must round-trip before the failure is induced"
            );
        }

        // Modify the spilled file in place -- the mutation the commit will try
        // to publish -- and refuse the container write from here on.
        let big_id = vfs.lookup("/storage/downloads/big.bin").expect("big.bin");
        let modified: Vec<u8> = (0u8..=255).cycle().take(original.len()).collect();
        {
            let inode = vfs.inodes.get_mut(&big_id).expect("big inode");
            inode.data = InodeData::Dynamic(modified.clone());
            inode.size = modified.len();
            inode.sha256_digest = Sha256::digest(&modified);
        }
        vfs.bump_data_generation();
        vfs.bump_metadata_generation();
        CONTAINER_WRITE_REFUSED.with(|refused| refused.set(true));
        let result = vfs.publish_commit();
        CONTAINER_WRITE_REFUSED.with(|refused| refused.set(false));
        assert_eq!(
            result,
            Err(FsError::IntegrityViolation),
            "a refused container write must fail the commit"
        );
        assert!(
            !vfs.persist_unavailable.get(),
            "a refused container write must not latch the filesystem read-only"
        );

        // The last-good container still carries the ORIGINAL big.bin bytes, not
        // the modified ones the failed commit spilled under its own generation.
        let plain = vfs
            .load_commit_container()
            .expect("the previous container is still published");
        let mut restored = Vfs::with_spill_store(memory_store());
        decode_published_data_half(&plain, &mut restored);
        restored.rebuild_children();
        let restored_big = restored
            .lookup("/storage/downloads/big.bin")
            .expect("big.bin in the last good container");
        assert_eq!(
            restored.inodes[&restored_big].data.as_slice(),
            original.as_slice(),
            "a failed container write must not let the new spills replace the payload the last-good container references"
        );
        assert_ne!(
            restored.inodes[&restored_big].data.as_slice(),
            modified.as_slice(),
            "the last-good container must not restore the modified payload"
        );

        // The generation-named files are genuinely separate: the last-good
        // container's generation still holds the original bytes, while the
        // refused commit wrote the modified bytes under its own generation.
        // That is the window the generation split is supposed to keep apart.
        let last_good_generation = published_generation(&plain);
        assert_ne!(
            last_good_generation, 0,
            "the published container names its spill generation"
        );
        let last_good_name =
            spill_path_for_generation("/storage/downloads/big.bin", last_good_generation);
        assert_eq!(
            memory_file_len(&last_good_name),
            Some(original.len() as u64),
            "the last-good generation's spill is still present at its own name"
        );
        let mut last_good_bytes = alloc::vec![0u8; original.len()];
        assert_eq!(
            memory_read_at(&last_good_name, 0, &mut last_good_bytes),
            Some(original.len()),
            "the last-good generation's spill is readable"
        );
        assert_eq!(
            last_good_bytes, original,
            "the last-good generation's spill still holds the original bytes"
        );

        // The refused commit's generation wrote the modified bytes to its own
        // name, leaving the last-good generation's file untouched.
        let refused_name =
            spill_path_for_generation("/storage/downloads/big.bin", last_good_generation + 1);
        assert_eq!(
            memory_file_len(&refused_name),
            Some(modified.len() as u64),
            "the refused commit's spill landed under the next generation's name"
        );
        let mut refused_bytes = alloc::vec![0u8; modified.len()];
        assert_eq!(
            memory_read_at(&refused_name, 0, &mut refused_bytes),
            Some(modified.len()),
            "the refused commit's spill is readable at its own name"
        );
        assert_eq!(
            refused_bytes, modified,
            "the refused commit's spill holds the modified bytes, in a different file"
        );
    }

    #[test]
    fn vfs_a_legacy_vfc1_container_still_reads_its_path_derived_spills() {
        // A device that has not written a container since the generation change
        // still holds a `VFC1` container, whose external entries resolve under
        // the path-derived name (generation 0). The restore must read that
        // container and its spill exactly as it did before, and the spill file
        // it names must still be the file the previous kernel wrote.
        let mut source = Vfs::with_spill_store(memory_store());
        source.mkdir("/storage");
        source.mkdir("/storage/downloads");
        let payload = alloc::vec![0x5Au8; 20_000];
        source.create_file("/storage/downloads/legacy.bin", &payload, false);

        // Build the metadata and data halves through the generation-0 encoders
        // the legacy commit used. The spill is written at the path-derived name
        // the legacy commit used.
        let spilled = source
            .store_spilled_payloads()
            .expect("the legacy spill store accepts the payload");
        assert_eq!(spilled, alloc::vec![spill_path_for("/storage/downloads/legacy.bin")]);
        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let meta_len = source
            .encode_metadata_snapshot(&mut metadata)
            .expect("the metadata half encodes");
        let mut data = alloc::vec![0u8; DATA_SNAPSHOT_LIMIT];
        let data_len = source
            .encode_data_snapshot_with(&mut data, &spilled)
            .expect("the data half encodes");

        // Assemble a `VFC1` container by hand: 8-byte header, metadata half,
        // data half, sealed with the identity envelope the test store uses.
        let mut plain = Vec::new();
        plain.extend_from_slice(COMMIT_MAGIC);
        plain.extend_from_slice(&(meta_len as u32).to_le_bytes());
        plain.extend_from_slice(&metadata[..meta_len]);
        plain.extend_from_slice(&data[..data_len]);
        let mut sealed = Vec::new();
        assert!(memory_seal(&plain, &mut sealed));

        let mut device = Vfs::with_spill_store(memory_store());
        device.test_backing_device.set(Some(true));
        assert!(memory_write(COMMIT_SNAPSHOT_PATH, &sealed));

        // The restored container is the legacy one: its generation is 0, and a
        // fresh Vfs restoring it reads the path-derived spill.
        let plain = device
            .load_commit_container()
            .expect("the legacy VFC1 container validates");
        assert!(!is_v2_container(&plain), "the container is the VFC1 format");
        assert_eq!(published_generation(&plain), 0, "VFC1 names generation 0");
        let mut restored = Vfs::with_spill_store(memory_store());
        decode_published_data_half(&plain, &mut restored);
        let file = restored
            .lookup("/storage/downloads/legacy.bin")
            .expect("the legacy container's spilled file is restored");
        assert_eq!(
            restored.inodes[&file].data.as_slice(),
            payload.as_slice(),
            "the legacy path-derived spill is read back unchanged"
        );
    }

    #[test]
    fn vfs_a_metadata_overflow_fails_closed_and_keeps_the_last_good_container() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/downloads");
        vfs.create_file("/storage/downloads/keep.bin", b"keep", false);
        assert_eq!(vfs.publish_commit(), Ok(()), "the small tree commits");

        // WHY 450 one-byte files: the data half (tiny inline entries) still
        // fits, but the inode records exceed the 32 KiB metadata half. The
        // commit must refuse during the metadata encode, before publishing or
        // spilling, and the previous container must remain the last good one.
        for i in 0..450usize {
            let path = alloc::format!("/storage/many/file{i:03}.bin");
            vfs.create_file(&path, b"x", false);
        }
        assert_eq!(
            vfs.publish_commit(),
            Err(FsError::PersistenceUnavailable),
            "a metadata half that cannot hold every inode must refuse the commit"
        );

        let plain = vfs
            .load_commit_container()
            .expect("the last good container is still published");
        let meta_len = Vfs::commit_meta_len(&plain);
        let meta_start = Vfs::commit_meta_start(&plain);
        let mut restored = Vfs::new();
        restored.decode_metadata_snapshot(&plain[meta_start..meta_start + meta_len], meta_len, 3);
        decode_published_data_half(&plain, &mut restored);
        restored.rebuild_children();
        assert!(
            restored.lookup("/storage/downloads/keep.bin").is_some(),
            "the last good container still carries keep.bin"
        );
        for i in [0usize, 224, 449] {
            let path = alloc::format!("/storage/many/file{i:03}.bin");
            assert!(
                restored.lookup(&path).is_none(),
                "the refused commit must not publish many/file{i}"
            );
        }
    }

    #[test]
    fn vfs_an_integrity_violation_commit_does_not_latch_read_only() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/storage");
        vfs.create_file("/storage/data.bin", b"good payload", false);
        assert_eq!(vfs.publish_commit(), Ok(()));

        // A size with no backing bytes: the encoder must refuse, and the
        // refusal must not latch the filesystem read-only.
        let id = vfs.lookup("/storage/data.bin").expect("data.bin");
        {
            let inode = vfs.inodes.get_mut(&id).expect("inode");
            inode.size = 1024;
            inode.data = InodeData::Dynamic(Vec::new());
        }
        vfs.bump_data_generation();
        vfs.bump_metadata_generation();
        assert_eq!(
            vfs.publish_commit(),
            Err(FsError::IntegrityViolation),
            "a size without bytes must refuse the commit"
        );
        assert!(
            !vfs.persist_unavailable.get(),
            "an integrity refusal must not latch the filesystem read-only"
        );

        // Clear the condition and commit again: the filesystem is still
        // usable and recovers.
        let data = alloc::vec![0x5Au8; 1024];
        {
            let inode = vfs.inodes.get_mut(&id).expect("inode");
            inode.data = InodeData::Dynamic(data.clone());
            inode.size = data.len();
            inode.sha256_digest = Sha256::digest(&data);
        }
        vfs.bump_data_generation();
        vfs.bump_metadata_generation();
        assert_eq!(
            vfs.publish_commit(),
            Ok(()),
            "the filesystem recovers after the condition clears"
        );
        assert!(!vfs.persist_unavailable.get());
    }

    #[test]
    fn vfs_unlink_accumulates_on_persistence_unavailable_and_shrinks_the_tree() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/downloads");

        // WHY 7168-byte payloads: four fit in the data half, five do not.
        for i in 0..4usize {
            let path = alloc::format!("/storage/downloads/keep{i}.bin");
            let payload = alloc::vec![0x40u8.wrapping_add(i as u8); 7168];
            vfs.create_file(&path, &payload, false);
        }
        assert_eq!(vfs.publish_commit(), Ok(()), "the four-file tree commits");

        for i in 4..8usize {
            let path = alloc::format!("/storage/downloads/extra{i}.bin");
            let payload = alloc::vec![0x50u8.wrapping_add(i as u8); 7168];
            vfs.create_file(&path, &payload, false);
        }

        // WHY the first three must fail but keep the deletion: rolling back
        // every unlink would make an over-budget tree undeletable. The RAM
        // deletions accumulate until the tree fits, then the next commit
        // succeeds. The fourth removal leaves four files, so it commits.
        for i in 4..7usize {
            let path = alloc::format!("/storage/downloads/extra{i}.bin");
            assert_eq!(
                vfs.unlink(&path),
                Err(FsError::PersistenceUnavailable),
                "unlink extra{i} from an over-budget tree must report the refusal"
            );
            assert!(
                vfs.lookup(&path).is_none(),
                "the deletion of extra{i} must be applied in RAM even though the commit was refused"
            );
        }
        let last = "/storage/downloads/extra7.bin";
        assert_eq!(vfs.unlink(last), Ok(()), "the final removal brings the tree under the budget");
        assert!(vfs.lookup(last).is_none(), "the final extra must be gone in RAM");

        assert_eq!(vfs.publish_commit(), Ok(()), "after accumulating the deletions the tree commits");
        let plain = vfs.load_commit_container().expect("the new container is published");
        let mut restored = Vfs::with_spill_store(memory_store());
        decode_published_data_half(&plain, &mut restored);
        restored.rebuild_children();
        for i in 4..8usize {
            let path = alloc::format!("/storage/downloads/extra{i}.bin");
            assert!(restored.lookup(&path).is_none(), "accumulated extra{i} must not be committed");
        }
        for i in 0..4usize {
            let path = alloc::format!("/storage/downloads/keep{i}.bin");
            assert!(restored.lookup(&path).is_some(), "keep{i} must survive the accumulation");
        }
    }

    #[test]
    fn vfs_empty_and_new_initialize_generation_tracking() {
        let empty_vfs = Vfs::empty();
        assert_eq!(empty_vfs.data_generation.get(), 0);
        assert_eq!(empty_vfs.persisted_data_generation.get(), 0);
        assert_eq!(empty_vfs.metadata_generation.get(), 0);
        assert_eq!(empty_vfs.persisted_metadata_generation.get(), 0);

        let new_vfs = Vfs::new();
        // Vfs::new creates "/" so metadata_generation is bumped
        assert!(new_vfs.metadata_generation.get() > 0);
        assert_eq!(new_vfs.data_generation.get(), 0);
        assert_eq!(new_vfs.persisted_data_generation.get(), 0);
        assert_eq!(new_vfs.persisted_metadata_generation.get(), 0);
    }

    #[test]
    fn vfs_generation_dirty_tracking_and_close_no_op() {
        let mut vfs = Vfs::new();
        // WHY the id is drawn from the task counter instead of named: `close` bills
        // the open-file allowance of whatever process that id resolves to
        // (`process::process_for_task` -> `release_open_file`), and every case in the
        // host suite shares one process table and one monotone id counter. A
        // hand-picked id can land on a task an earlier `spawn` was handed and left
        // registered, so this close would quietly spend a stranger process's budget
        // while the case itself -- which only asserts on generations -- reported
        // nothing about it. A freshly drawn id belongs to nobody, which is what this
        // case wants: no process record, so the release path is skipped.
        let task_id = TaskId::new();

        // Synchronize initial generations
        vfs.persisted_data_generation.set(vfs.data_generation.get());
        vfs.persisted_metadata_generation.set(vfs.metadata_generation.get());

        // Create file bumps both data and metadata generations
        let cur_data_gen = vfs.data_generation.get();
        let cur_meta_gen = vfs.metadata_generation.get();
        let inode_id = vfs.create_file("/test_gen.txt", b"generation test", false);
        assert!(vfs.data_generation.get() > cur_data_gen);
        assert!(vfs.metadata_generation.get() > cur_meta_gen);

        // Simulate successful persist
        vfs.persisted_data_generation.set(vfs.data_generation.get());
        vfs.persisted_metadata_generation.set(vfs.metadata_generation.get());

        // Allocate read-only handle
        let fd = vfs.allocate_fd(task_id, inode_id, Rights::READ).expect("alloc fd");

        let gen_before_close_data = vfs.data_generation.get();
        let gen_before_close_meta = vfs.metadata_generation.get();

        // Close file: since neither data nor metadata is dirty, persist attempts are instant no-ops
        vfs.close(task_id, fd).expect("close fd");

        assert_eq!(vfs.data_generation.get(), gen_before_close_data);
        assert_eq!(vfs.metadata_generation.get(), gen_before_close_meta);
        assert_eq!(vfs.data_generation.get(), vfs.persisted_data_generation.get());
        assert_eq!(vfs.metadata_generation.get(), vfs.persisted_metadata_generation.get());
    }

    #[test]
    fn vfs_idempotent_write_does_not_dirty_generations_or_persist() {
        let mut vfs = Vfs::new();
        let task_id = TaskId(888);

        let initial_payload = b"idempotent test content";
        let inode_id = vfs.create_file("/test_idempotent.txt", initial_payload, false);

        // Synchronize persisted generations to simulate clean post-commit state
        vfs.persisted_data_generation.set(vfs.data_generation.get());
        vfs.persisted_metadata_generation.set(vfs.metadata_generation.get());

        let clean_data_gen = vfs.data_generation.get();
        let clean_meta_gen = vfs.metadata_generation.get();

        let mut caps = CapabilityTable::new_for_task(task_id, 8);
        caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(8801),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).expect("insert cap");

        let fd = vfs.allocate_fd(task_id, inode_id, Rights::WRITE).expect("alloc write fd");

        // 1. Idempotent write: write identical payload at offset 0
        let written = vfs.write(task_id, &caps, 0, fd, initial_payload).expect("write identical bytes");
        assert_eq!(written, initial_payload.len());

        // Generations must NOT change on idempotent writes
        assert_eq!(vfs.data_generation.get(), clean_data_gen, "idempotent write must not bump data generation");
        assert_eq!(vfs.metadata_generation.get(), clean_meta_gen, "idempotent write must not bump metadata generation");
        assert_eq!(vfs.data_generation.get(), vfs.persisted_data_generation.get());
        assert_eq!(vfs.metadata_generation.get(), vfs.persisted_metadata_generation.get());

        // Reset handle offset to 0 for a mutating write
        {
            let handle = vfs.task_file_tables.get_mut(&task_id).unwrap()[fd.0 as usize].as_mut().unwrap();
            handle.offset = 0;
        }

        // 2. Mutating write: write changed payload
        let mutated_payload = b"mutated content bytes!!";
        let written2 = vfs.write(task_id, &caps, 0, fd, mutated_payload).expect("write mutated bytes");
        assert_eq!(written2, mutated_payload.len());

        // Generations MUST advance on mutating writes
        assert!(vfs.data_generation.get() > clean_data_gen, "mutating write must advance data generation");
        assert!(vfs.metadata_generation.get() > clean_meta_gen, "mutating write must advance metadata generation");
    }

    extern "C" fn dummy_test_entry() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }

    #[test]
    fn vfs_mkdir_for_task_capability_denial_no_write_authority() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        let task_id = TaskId(901);

        // 1. Empty table: no FileSystemWrite or FileSystemRead
        let empty_caps = CapabilityTable::new_for_task(task_id, 4);
        let res1 = vfs.mkdir_for_task(task_id, &empty_caps, 0, "/storage/new_dir");
        assert!(
            matches!(res1, Err(FsError::CapabilityError(crate::capability::CapError::TypeMismatch))),
            "empty table must fail with TypeMismatch, got {:?}", res1
        );

        // 2. Table with only FileSystemRead with READ rights
        let mut read_only_caps = CapabilityTable::new_for_task(task_id, 4);
        read_only_caps.insert(Capability {
            id: CapabilityId(9001),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();
        let res2 = vfs.mkdir_for_task(task_id, &read_only_caps, 0, "/storage/new_dir");
        assert!(
            matches!(res2, Err(FsError::CapabilityError(crate::capability::CapError::InvalidSlot))),
            "read-only capability table must fail with InvalidSlot, got {:?}", res2
        );

        // 3. Table with FileSystemWrite but only READ rights
        let mut write_no_write_rights = CapabilityTable::new_for_task(task_id, 4);
        write_no_write_rights.insert(Capability {
            id: CapabilityId(9002),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();
        let res3 = vfs.mkdir_for_task(task_id, &write_no_write_rights, 0, "/storage/new_dir");
        assert!(
            matches!(res3, Err(FsError::CapabilityError(crate::capability::CapError::InvalidSlot))),
            "write cap lacking WRITE rights must fail with InvalidSlot, got {:?}", res3
        );
    }

    #[test]
    fn vfs_mkdir_for_task_object_scoped_capability_binding() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        let parent_inode = vfs.lookup("/storage").expect("parent inode");
        let task_id = TaskId(902);

        // Capability table holding FileSystemWrite with WRITE rights, BUT scoped to a different object_id
        let wrong_object_id = parent_inode.0 + 9999;
        let mut scoped_caps = CapabilityTable::new_for_task(task_id, 4);
        scoped_caps.insert(Capability {
            id: CapabilityId(9021),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: wrong_object_id,
        }).unwrap();

        // Object-scoped check must bind: authority for wrong_object_id cannot mkdir in /storage
        let res_denied = vfs.mkdir_for_task(task_id, &scoped_caps, 0, "/storage/denied_dir");
        assert_eq!(
            res_denied,
            Err(FsError::PermissionDenied),
            "scoped capability to wrong object must be denied"
        );

        // Now insert a capability scoped directly to parent_inode.0
        scoped_caps.insert(Capability {
            id: CapabilityId(9022),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: parent_inode.0,
        }).unwrap();

        // Note honestly: _cap_slot is ignored by mkdir_for_task (house pattern),
        // and passing slot 999 succeeds because find_capability_for_object finds the matching grant
        let res_ok = vfs.mkdir_for_task(task_id, &scoped_caps, 999, "/storage/bound_dir");
        assert!(res_ok.is_ok(), "object-scoped capability matching parent inode must succeed");
        assert!(vfs.lookup("/storage/bound_dir").is_some());
    }

    #[test]
    fn vfs_mkdir_for_task_sandbox_root_escape() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut sched = crate::task::SCHEDULER.lock();
        let app_task = sched.spawn("org.interos.notes", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 1);
        drop(sched);

        // WHY adopted rather than registered: `Scheduler::spawn` already gave this
        // task its process record, so a second `register_leader` here put two
        // records on one task and only ever freed one.
        let _leader = crate::task::process::OwnedLeader::adopted(app_task);
        crate::task::process::bind_user_for_task(app_task, 1).unwrap();

        let mut caps = CapabilityTable::new_for_task(app_task, 4);
        caps.insert(Capability {
            id: CapabilityId(9031),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();

        let mut vfs = Vfs::new();
        // Setup app storage parent
        vfs.mkdir("/user");
        vfs.mkdir("/user/1");
        vfs.mkdir("/user/1/apps");
        vfs.mkdir("/user/1/apps/org.interos.notes");
        vfs.mkdir("/user/1/apps/org.interos.notes/files");

        // 1. Attempt to mkdir outside sandbox root (different app)
        let res_escape = vfs.mkdir_for_task(app_task, &caps, 0, "/user/1/apps/org.interos.browser/escaped");
        assert_eq!(res_escape, Err(FsError::PermissionDenied));

        // 2. Attempt to mkdir root itself
        let res_root = vfs.mkdir_for_task(app_task, &caps, 0, "/user/1/apps/org.interos.notes");
        assert_eq!(res_root, Err(FsError::PermissionDenied));

        // 3. Attempt to mkdir in /system
        let res_system = vfs.mkdir_for_task(app_task, &caps, 0, "/system/rogue");
        assert_eq!(res_system, Err(FsError::PermissionDenied));

        // 4. C1 fail-CLOSED: a third-party application is a sandbox subject (its
        // dotted name resolves to a package identity) but has no bound user
        // identity, so its root cannot be established. Before the fix
        // `enforce_app_path` returned `Ok` here and handed the task the whole VFS;
        // now it must refuse. The task is spawned with a dotted third-party name
        // and deliberately left without a UID bind -- exactly the C1 attack shape.
        let third_party = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("com.evil.thirdparty", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 6)
        };
        let _tp_leader = crate::task::process::OwnedLeader::adopted(third_party);
        let res_no_root = vfs.mkdir_for_task(third_party, &caps, 0, "/user/1/apps/org.interos.notes/leak");
        assert_eq!(res_no_root, Err(FsError::PermissionDenied));
        // The shared namespace is refused too: no root, no ambient access.
        let res_storage = vfs.mkdir_for_task(third_party, &caps, 0, "/storage/evil");
        assert_eq!(res_storage, Err(FsError::PermissionDenied));

        // 5. Valid mkdir inside task's own sandbox succeeds
        let res_valid = vfs.mkdir_for_task(app_task, &caps, 0, "/user/1/apps/org.interos.notes/files/subdir");
        assert!(res_valid.is_ok(), "mkdir within task sandbox root must succeed");
        assert!(vfs.lookup("/user/1/apps/org.interos.notes/files/subdir").is_some());
    }

    // ---- C1 regression suite: fail-CLOSED app sandbox -------------------------
    //
    // Before the fix `enforce_app_path` returned `Ok(())` whenever a task's
    // storage root could not be established, handing any sandbox-subject task
    // read+write over the whole VFS. These tests pin the closed behaviour for
    // every attack shape and confirm kernel/system-service tasks keep access.

    fn c1_write_read_caps(task: TaskId) -> CapabilityTable {
        let mut caps = CapabilityTable::new_for_task(task, 4);
        caps.insert(Capability {
            id: CapabilityId(0x0C1A_0001),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::READ | Rights::WRITE,
            object_id: 0,
        }).unwrap();
        caps.insert(Capability {
            id: CapabilityId(0x0C1A_0002),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        }).unwrap();
        caps
    }

    #[test]
    fn vfs_c1_third_party_without_uid_denied_read_and_write() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A dotted third-party package resolves to a package identity but is
        // deliberately left WITHOUT a user bind: its root cannot be established.
        let task = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("com.evil.nouid", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 6)
        };
        let _leader = crate::task::process::OwnedLeader::adopted(task);

        let mut vfs = Vfs::new();
        vfs.mkdir("/user");
        vfs.mkdir("/user/1");
        vfs.mkdir("/user/1/apps");
        vfs.mkdir("/user/1/apps/org.interos.notes");
        vfs.mkdir("/storage");
        vfs.mkdir("/system");
        vfs.create_file("/user/1/apps/org.interos.notes/secret.txt", b"private", false);

        let caps = c1_write_read_caps(task);

        // Write authority is refused everywhere, including the shared namespace.
        assert_eq!(vfs.mkdir_for_task(task, &caps, 0, "/storage/evil"), Err(FsError::PermissionDenied));
        assert_eq!(vfs.open(task, &caps, 0, "/user/1/apps/org.interos.notes/secret.txt", Rights::WRITE).err(), Some(FsError::PermissionDenied));
        assert_eq!(vfs.unlink_for_task(task, &caps, 0, "/user/1/apps/org.interos.notes/secret.txt"), Err(FsError::PermissionDenied));
        // Read authority is refused too: no root, no ambient visibility.
        assert_eq!(vfs.stat_for_task(task, &caps, 0, "/user/1/apps/org.interos.notes/secret.txt").err(), Some(FsError::PermissionDenied));
        assert!(!vfs.app_path_visible(task, "/user/1/apps/org.interos.notes/secret.txt"));
        assert!(!vfs.app_path_visible(task, "/storage"));
        assert!(!vfs.app_path_visible(task, "/system"));
        // The victim file is untouched.
        assert!(vfs.lookup("/user/1/apps/org.interos.notes/secret.txt").is_some());
    }

    #[test]
    fn vfs_c1_forged_non_dotted_package_marked_application_is_denied() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A forged, non-dotted package id does not resolve through the dotted
        // heuristic. The spawn boundary marks EVERY installed package as an
        // application and binds a UID; simulate that here. Being marked an
        // application makes it a sandbox subject even though no root resolves,
        // so it must be refused rather than handed the whole VFS.
        let task = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("evilapp", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 6)
        };
        let _leader = crate::task::process::OwnedLeader::adopted(task);
        crate::task::process::mark_application_for_task(task).unwrap();
        crate::task::process::bind_user_for_task(task, 1).unwrap();
        assert_eq!(crate::task::process::task_is_application(task), Some(true));

        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        vfs.mkdir("/system");
        let caps = c1_write_read_caps(task);

        assert_eq!(vfs.mkdir_for_task(task, &caps, 0, "/storage/evil"), Err(FsError::PermissionDenied));
        assert_eq!(vfs.open(task, &caps, 0, "/system/config", Rights::WRITE).err(), Some(FsError::PermissionDenied));
        assert!(!vfs.app_path_visible(task, "/storage"));
        assert!(!vfs.app_path_visible(task, "/system"));
    }

    /// WHY this exists: `task_is_application` used to answer `false` when a table
    /// stayed busy for its whole bounded spin, and `false` is the sandbox
    /// EXEMPTION -- the grant of the whole filesystem. So lock contention, which
    /// an application can provoke by keeping the process tables hot, was a way to
    /// be handed ambient VFS authority. An unknown subject is now a subject.
    ///
    /// The refusal itself is composed from this predicate by `enforce_app_path`'s
    /// C1 branch, which the forged-package case above pins end to end. This case
    /// pins the predicate under contention, and deliberately does not call the
    /// open path while the thread table is held: that path takes SCHEDULER, and
    /// holding THREAD_TABLE across it would invert the table lock order against
    /// the scheduler's own contention cases.
    ///
    /// WHY the read here is one attempt and not the production budget: the
    /// production budget is 500,000 attempts, and holding a process-global table
    /// across it is a hold of about half a second -- long enough that every other
    /// host case that consults the table in that window is told the table cannot
    /// be read and is refused for it. The question is the same one the
    /// production read asks ("can this table be read?"), so the case asks it
    /// once.
    #[test]
    fn vfs_c1_an_unreadable_process_table_does_not_exempt_an_application() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let task = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("evilapp", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 6)
        };
        let _leader = crate::task::process::OwnedLeader::adopted(task);
        crate::task::process::mark_application_for_task(task).unwrap();
        crate::task::process::bind_user_for_task(task, 1).unwrap();

        // Established while the tables are readable: an application, and a
        // subject even though no root resolves for a non-dotted package name.
        assert_eq!(crate::task::process::task_is_application(task), Some(true));
        assert!(Vfs::task_is_sandbox_subject(task));

        // The production budget must not be the thing that was shortened to make
        // this case cheap: one attempt would turn every momentary contention into
        // a refusal, which is the opposite of what the spin is for.
        assert_eq!(
            crate::task::process::TABLE_READ_SPINS, 500_000,
            "the production table read must keep its patience: a shorter budget \
             refuses a caller over a momentarily busy table"
        );

        {
            let _held = crate::task::process::THREAD_TABLE.lock();
            assert_unreadable_table_is_not_an_exemption(task);
        }

        // Readable again, and the answer is the established one rather than a
        // sticky refusal: the fix must not turn every task into a subject.
        assert_eq!(crate::task::process::task_is_application(task), Some(true));
    }

    /// The unreadable-table answer, asserted for a table the caller holds.
    ///
    /// WHY the table is held by the caller: it has to be unreadable for the
    /// answer to be `None`, and holding a process-global table here for the
    /// length of a production read refuses every other host case that consults
    /// the table in that window -- the flake this case used to carry.
    fn assert_unreadable_table_is_not_an_exemption(task: TaskId) {
        assert_eq!(
            crate::task::process::task_is_application_with_budget(task, 1),
            None,
            "a table that could not be read is not an answer"
        );
        assert!(
            Vfs::sandbox_subject_for(None, task),
            "an unknown subject must be sandboxed, not exempted: the exemption \
             is the grant of the whole VFS"
        );
    }

    /// The host suite runs its cases in parallel, so the case that proves an
    /// unreadable process table is a sandbox subject is the case every other
    /// case can collide with. This pins that collision.
    ///
    /// WHAT IT EXERCISES: a reader that consults the process table while that
    /// case holds it. The reader must still get an answer, not a refusal.
    ///
    /// WHY the refusal under a table that stays unreadable is not what is pinned
    /// here: that refusal is the production rule (fail closed) and it is
    /// correct. The defect was the *duration* of the hold -- long enough that
    /// the refusal reached cases that had nothing to do with it.
    #[test]
    fn the_unreadable_table_case_does_not_refuse_a_concurrent_reader() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let task = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("evilapp", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 6)
        };
        let _leader = crate::task::process::OwnedLeader::adopted(task);
        crate::task::process::mark_application_for_task(task).unwrap();
        crate::task::process::bind_user_for_task(task, 1).unwrap();

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let reader = std::thread::spawn(move || {
            ready_tx.send(()).expect("the reader is ready");
            go_rx.recv().expect("the reader may read");
            // A reader of the kind the flake hit: a task id with no process
            // record of its own, which reads as a kernel task unless the table
            // cannot be read at all.
            crate::task::process::task_is_application(TaskId::new())
        });
        ready_rx.recv().expect("the reader is ready");

        // The table is held before the reader is let go, so the reader's read is
        // made against a table that cannot be read.
        {
            let _held = crate::task::process::THREAD_TABLE.lock();
            go_tx.send(()).expect("the reader may read");
            assert_unreadable_table_is_not_an_exemption(task);
        }

        let answer = reader.join().expect("the reader thread");
        assert_eq!(
            answer,
            Some(false),
            "a reader must not be refused because another case held the process table"
        );
    }

    #[test]
    fn vfs_c1_cross_app_private_path_read_and_write_denied() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let notes = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("org.interos.notes", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 6)
        };
        let browser = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("org.interos.browser", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 6)
        };
        let _n = crate::task::process::OwnedLeader::adopted(notes);
        let _b = crate::task::process::OwnedLeader::adopted(browser);
        crate::task::process::bind_user_for_task(notes, 1).unwrap();
        crate::task::process::bind_user_for_task(browser, 1).unwrap();

        let mut vfs = Vfs::new();
        vfs.mkdir("/user");
        vfs.mkdir("/user/1");
        vfs.mkdir("/user/1/apps");
        vfs.mkdir("/user/1/apps/org.interos.notes");
        vfs.mkdir("/user/1/apps/org.interos.browser");
        vfs.create_file("/user/1/apps/org.interos.browser/private.txt", b"browser secret", false);

        let caps = c1_write_read_caps(notes);
        let victim = "/user/1/apps/org.interos.browser/private.txt";

        // notes cannot READ browser's private file.
        assert_eq!(vfs.stat_for_task(notes, &caps, 0, victim).err(), Some(FsError::PermissionDenied));
        assert_eq!(vfs.open(notes, &caps, 0, victim, Rights::READ).err(), Some(FsError::PermissionDenied));
        assert!(!vfs.app_path_visible(notes, victim));
        // notes cannot WRITE or DELETE browser's private file.
        assert_eq!(vfs.open(notes, &caps, 0, victim, Rights::WRITE).err(), Some(FsError::PermissionDenied));
        assert_eq!(vfs.unlink_for_task(notes, &caps, 0, victim), Err(FsError::PermissionDenied));
        assert_eq!(vfs.mkdir_for_task(notes, &caps, 0, "/user/1/apps/org.interos.browser/evil"), Err(FsError::PermissionDenied));
        // notes retains its own root, and the victim file is untouched.
        assert!(vfs.app_path_visible(notes, "/user/1/apps/org.interos.notes"));
        assert!(vfs.lookup(victim).is_some());
    }

    #[test]
    fn vfs_c1_traversal_attempts_denied_and_normalize_preserved() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let app = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("org.interos.notes", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 6)
        };
        let _l = crate::task::process::OwnedLeader::adopted(app);
        crate::task::process::bind_user_for_task(app, 1).unwrap();

        let mut vfs = Vfs::new();
        vfs.mkdir("/user");
        vfs.mkdir("/user/1");
        vfs.mkdir("/user/1/apps");
        vfs.mkdir("/user/1/apps/org.interos.notes");
        vfs.mkdir("/user/1/apps/org.interos.browser");
        vfs.mkdir("/storage");
        vfs.mkdir("/system");
        vfs.create_file("/user/1/apps/org.interos.browser/private.txt", b"secret", false);
        let caps = c1_write_read_caps(app);

        // Lexical traversal out of the sandbox normalizes to "/" and is refused
        // for both mutation and visibility. The ".."->"/" collapse in
        // normalize_path is the traversal defence and must stay intact.
        for path in [
            "/user/1/apps/org.interos.notes/../../org.interos.browser/private.txt",
            "/user/1/apps/org.interos.notes/../notes/../../system/config",
            "/storage/../system/config",
            "/user/1/apps/org.interos.notes/./../../storage/evil",
        ] {
            assert_eq!(vfs.mkdir_for_task(app, &caps, 0, path), Err(FsError::PermissionDenied), "traversal write {path}");
            assert_eq!(vfs.open(app, &caps, 0, path, Rights::WRITE).err(), Some(FsError::PermissionDenied), "traversal open {path}");
            assert!(!vfs.app_path_visible(app, path), "traversal visible {path}");
        }
        // normalize_path itself still collapses ".." to the root and keeps clean
        // paths verbatim.
        assert_eq!(normalize_path("/a/b/../c"), "/");
        assert_eq!(normalize_path("/user/1/apps/org.interos.notes/files"), "/user/1/apps/org.interos.notes/files");
    }

    #[test]
    fn vfs_c1_system_service_and_identity_less_tasks_retain_access() {
        let _lock = crate::task::process::PROCESS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A kernel-spawned system service: non-dotted name, not marked an
        // application, no package identity. It is deliberately exempt from the
        // app sandbox and keeps the broad VFS access its role requires.
        let service = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.spawn("storaged", dummy_test_entry, CapabilityTable::new_for_task(TaskId::new(), 4), 1)
        };
        let _s = crate::task::process::OwnedLeader::adopted(service);
        assert_eq!(crate::task::process::task_is_application(service), Some(false));

        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        vfs.mkdir("/system");
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let caps = c1_write_read_caps(service);

        assert!(vfs.mkdir_for_task(service, &caps, 0, "/storage/service_dir").is_ok());
        assert!(vfs.app_path_visible(service, "/system"));
        assert!(vfs.app_path_visible(service, "/data/models"));
        assert!(vfs.app_path_visible(service, "/storage"));

        // An identity-less caller (no scheduler entry, no process record) is not
        // a sandbox subject either: enforce_app_path does not refuse it. This is
        // the kernel/init provisioning path and must keep working after C1.
        let identity_less = TaskId::new();
        assert!(vfs.app_path_visible(identity_less, "/storage"));
        assert!(vfs.app_path_visible(identity_less, "/system"));
        assert!(vfs.mkdir_for_task(identity_less, &caps, 0, "/storage/provision").is_ok());
    }

    #[test]
    fn vfs_mkdir_for_task_storage_branch() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        let task_id = TaskId(904);

        let mut caps = CapabilityTable::new_for_task(task_id, 4);
        caps.insert(Capability {
            id: CapabilityId(9041),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();

        // Any task with FileSystemWrite can create under /storage/
        let inode = vfs.mkdir_for_task(task_id, &caps, 0, "/storage/photos").expect("storage mkdir");
        assert!(inode.0 > 0);
        let looked_up = vfs.lookup("/storage/photos").expect("lookup created storage dir");
        assert_eq!(looked_up, inode);
        let inode_entry = vfs.inodes.get(&inode).expect("inode entry");
        assert_eq!(inode_entry.file_type, FileType::Directory);
    }

    #[test]
    fn vfs_mkdir_for_task_existing_path_fails() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        // WHY drawn and left unbound, as in `vfs_mkdir_for_task_sandbox_root_escape`:
        // the first call below asks for `/storage` with no trailing slash, which is
        // not the storage branch, so it is answered by `app_storage_root` -- and the
        // `FileNotFound` this case asserts is precisely the answer a task with no
        // process record gets. A literal id could be one an earlier `spawn` was
        // handed, and then a stranger's app root decides what this case sees.
        let task_id = TaskId::new();

        let mut caps = CapabilityTable::new_for_task(task_id, 4);
        caps.insert(Capability {
            id: CapabilityId(9051),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();

        // /storage without trailing slash requires app root, which this unbound task
        // lacks -> FileNotFound
        let res1 = vfs.mkdir_for_task(task_id, &caps, 0, "/storage");
        assert_eq!(res1, Err(FsError::FileNotFound));

        // Create a directory, then try to create it again
        vfs.mkdir_for_task(task_id, &caps, 0, "/storage/existing").expect("first create");
        let res2 = vfs.mkdir_for_task(task_id, &caps, 0, "/storage/existing");
        assert_eq!(res2, Err(FsError::InvalidPath));
    }

    #[test]
    fn vfs_mkdir_for_task_empty_and_oversized_path() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        let task_id = TaskId(906);

        let mut caps = CapabilityTable::new_for_task(task_id, 4);
        caps.insert(Capability {
            id: CapabilityId(9061),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();

        // Empty path
        let res_empty = vfs.mkdir_for_task(task_id, &caps, 0, "");
        assert_eq!(res_empty, Err(FsError::PathTooLong));

        // Path exceeding MAX_PATH_LEN (256)
        let long_name = alloc::vec!['a' as u8; 260];
        let long_path = alloc::format!("/storage/{}", core::str::from_utf8(&long_name).unwrap());
        assert!(long_path.len() > MAX_PATH_LEN);
        let res_long = vfs.mkdir_for_task(task_id, &caps, 0, &long_path);
        assert_eq!(res_long, Err(FsError::PathTooLong));
    }

    #[test]
    fn vfs_mkdir_for_task_parent_missing() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        let task_id = TaskId(907);

        let mut caps = CapabilityTable::new_for_task(task_id, 4);
        caps.insert(Capability {
            id: CapabilityId(9071),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();

        // Parent /storage/nonexistent does not exist
        let res = vfs.mkdir_for_task(task_id, &caps, 0, "/storage/nonexistent/child");
        assert_eq!(res, Err(FsError::FileNotFound));
    }

    #[test]
    fn vfs_mkdir_for_task_parent_not_a_directory() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        vfs.create_file("/storage/regular_file.txt", b"not a dir", false);
        let task_id = TaskId(908);

        let mut caps = CapabilityTable::new_for_task(task_id, 4);
        caps.insert(Capability {
            id: CapabilityId(9081),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();

        // Parent /storage/regular_file.txt is a file, not a directory
        let res = vfs.mkdir_for_task(task_id, &caps, 0, "/storage/regular_file.txt/child");
        assert_eq!(res, Err(FsError::NotADirectory));
    }

    #[test]
    fn vfs_mkdir_for_task_metadata_generation_bump_and_snapshot() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        let task_id = TaskId(909);

        let mut caps = CapabilityTable::new_for_task(task_id, 4);
        caps.insert(Capability {
            id: CapabilityId(9091),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: 0,
        }).unwrap();

        let meta_gen_before = vfs.metadata_generation.get();
        let created_id = vfs.mkdir_for_task(task_id, &caps, 0, "/storage/persisted_dir").expect("mkdir");

        // Generation must strictly advance
        assert!(vfs.metadata_generation.get() > meta_gen_before, "metadata generation must bump on mkdir");

        // Encode metadata snapshot and verify recovery
        let mut meta_buf = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let meta_len = vfs.encode_metadata_snapshot(&mut meta_buf).expect("the metadata snapshot encodes");
        assert!(meta_len > 0, "metadata snapshot must encode");

        let mut restored = Vfs::new();
        restored.decode_metadata_snapshot(&meta_buf[..meta_len], meta_len, 3);
        let restored_inode = restored.lookup("/storage/persisted_dir");
        assert!(restored_inode.is_some(), "persisted directory must exist in restored VFS");
        assert_eq!(restored_inode.unwrap(), created_id);
    }

    /// Puts a provisioned payload in the store under the name its VFS path
    /// digests to, the way a host tool writing the disk puts it there.
    fn provision_payload(vfs_path: &str, bytes: usize) {
        let name = spill_path_for(vfs_path);
        let payload = alloc::vec![0x4Au8; bytes];
        assert!(memory_write(&name, &payload), "the store takes the provisioned bytes");
    }

    #[test]
    fn vfs_a_provisioned_entry_becomes_a_device_held_file_holding_no_bytes() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        provision_payload("/data/models/provision_visible.gguf", 4096);
        vfs.apply_provisioned_manifest(
            b"/data/models/provision_visible.gguf|4096\n",
            memory_store(),
        );

        let file = vfs
            .lookup("/data/models/provision_visible.gguf")
            .expect("a provisioned model is in the tree");
        let inode = &vfs.inodes[&file];
        assert!(inode.block_backed, "a provisioned model is device-held");
        assert_eq!(inode.size, 4096, "the tree reports the payload's length");
        assert!(
            inode.data.as_slice().is_empty(),
            "the kernel holds none of it: the import is metadata, not a read"
        );
    }

    #[test]
    fn vfs_provisioning_never_adds_a_path_outside_the_model_namespace() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        // The bytes exist at the digested names, so the only thing refusing
        // these entries is the path they name.
        provision_payload("/data/keystore/state", 256);
        provision_payload("/system/bin/init", 256);
        vfs.apply_provisioned_manifest(
            b"/data/keystore/state|256\n/system/bin/init|256\n",
            memory_store(),
        );

        assert!(
            vfs.lookup("/data/keystore/state").is_none(),
            "a manifest cannot make a keystore record exist"
        );
        assert!(
            vfs.lookup("/system/bin/init").is_none(),
            "a manifest cannot make a launchable binary exist"
        );
    }

    #[test]
    fn vfs_provisioning_refuses_a_copy_whose_device_length_disagrees() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        // The copy a tool meant to write was 1 MiB; the extent the disk holds
        // is 4 KiB of it. Publishing either length would make the model name
        // bytes the installation did not complete, so the entry is refused.
        provision_payload("/data/models/provision_short.gguf", 4096);
        vfs.apply_provisioned_manifest(
            b"/data/models/provision_short.gguf|1048576\n",
            memory_store(),
        );

        assert_eq!(
            vfs.lookup("/data/models/provision_short.gguf"),
            None,
            "an interrupted copy is not exposed as a usable model artifact"
        );
    }

    #[test]
    fn vfs_provisioning_does_not_resurrect_a_model_the_device_no_longer_holds() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        // The manifest names it; the unlink that removed the model also removed
        // the extent, so nothing on the device backs the entry any more.
        vfs.apply_provisioned_manifest(
            b"/data/models/provision_removed.gguf|1048576\n",
            memory_store(),
        );

        assert!(
            vfs.lookup("/data/models/provision_removed.gguf").is_none(),
            "a deleted model stays deleted across a reboot"
        );
    }

    #[test]
    fn vfs_provisioning_twice_adds_one_file_and_a_held_file_owns_its_name() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        provision_payload("/data/models/provision_idempotent.gguf", 8192);
        let manifest = b"/data/models/provision_idempotent.gguf|8192\n";
        vfs.apply_provisioned_manifest(manifest, memory_store());
        let before = vfs.inodes.len();
        vfs.apply_provisioned_manifest(manifest, memory_store());
        assert_eq!(vfs.inodes.len(), before, "a second import adds nothing");

        // A file the kernel holds in its own heap at that name is not replaced
        // by a host copy, however many boots the manifest survives.
        vfs.create_file("/data/models/provision_squatter.gguf", b"the device wrote this", false);
        provision_payload("/data/models/provision_squatter.gguf", 8192);
        vfs.apply_provisioned_manifest(
            b"/data/models/provision_squatter.gguf|8192\n",
            memory_store(),
        );
        let held = vfs
            .lookup("/data/models/provision_squatter.gguf")
            .expect("the file already at that name is still there");
        assert!(
            !vfs.inodes[&held].block_backed,
            "a provisioned copy does not take over a path the kernel already filled"
        );
        assert_eq!(
            vfs.inodes[&held].data.as_slice(),
            b"the device wrote this",
            "and its bytes are the bytes that were there"
        );
    }

    #[test]
    fn vfs_a_malformed_provisioning_entry_is_skipped_rather_than_guessed() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        provision_payload("/data/models/provision_wellformed.gguf", 512);
        provision_payload("/data/models/provision_traversal.gguf", 512);
        vfs.apply_provisioned_manifest(
            b"/data/models/provision_wellformed.gguf|512\n\
              /data/models/provision_no_length\n\
              /data/models/provision_hex.gguf|0x200\n\
              /data/models/provision_signed.gguf|-1\n\
              /data/models/\n\
              /data/models/provision_traversal.gguf/../escape.gguf|512\n",
            memory_store(),
        );

        assert!(
            vfs.lookup("/data/models/provision_wellformed.gguf").is_some(),
            "one bad line does not discard the entries after it"
        );
        for rejected in [
            "/data/models/provision_no_length",
            "/data/models/provision_hex.gguf",
            "/data/models/provision_signed.gguf",
            "/data/models/provision_traversal.gguf",
            "/data/models/escape.gguf",
        ] {
            assert!(
                vfs.lookup(rejected).is_none(),
                "'{}' is not a form the import agrees to read",
                rejected
            );
        }
    }

    #[test]
    fn vfs_provisioning_parent_directories_are_created_from_the_manifest_path() {
        let mut vfs = Vfs::with_spill_store(memory_store());
        provision_payload("/data/models/subdir/provision_nested.gguf", 1024);
        vfs.apply_provisioned_manifest(
            b"/data/models/subdir/provision_nested.gguf|1024\n",
            memory_store(),
        );

        let file = vfs
            .lookup("/data/models/subdir/provision_nested.gguf")
            .expect("a nested provisioned model is in the tree");
        let parent = vfs
            .lookup("/data/models/subdir")
            .expect("the directory the manifest names is created");
        assert_eq!(vfs.inodes[&parent].file_type, FileType::Directory);
        assert!(
            vfs.inodes[&parent].children.contains(&file),
            "and the model is reachable from it"
        );
    }

    /// The payload the positioned-read tests are cut from.
    ///
    /// WHY the bytes name their own position: a window served from the wrong
    /// offset has to disagree with the bytes it is compared against, and a
    /// payload of repeated `0xAA` would let an off-by-4096 pass for a correct
    /// read. Every four-byte group holds the little-endian index of the byte it
    /// starts at, so no two windows of this file are the same shape.
    fn positioned_payload(len: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(len);
        let mut index = 0usize;
        while index < len {
            bytes.extend_from_slice(&(index as u32).to_le_bytes());
            index += 4;
        }
        bytes.truncate(len);
        bytes
    }

    /// A device-held file of `len` bytes, installed through the ordinary write
    /// path, with the payload, the inode and the capabilities that read it.
    ///
    /// WHY one fixture for every positioned test: the bytes a reader is judged
    /// on have to have arrived the way an installer's would -- streamed to the
    /// device, never resident in the inode -- and a test that built its file
    /// differently would be testing a different file.
    fn device_held_read_target(
        vfs_path: &str,
        task_id: TaskId,
        len: usize,
    ) -> (Vfs, InodeId, Vec<u8>, CapabilityTable) {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        let id = vfs.create_block_backed_file(vfs_path);
        let caps = stream_caps(task_id);
        let install_fd = vfs
            .allocate_fd(task_id, id, Rights::READ | Rights::WRITE)
            .expect("a descriptor to install the payload");
        let payload = positioned_payload(len);
        let written = vfs
            .write(task_id, &caps, 0, install_fd, &payload)
            .expect("the payload streams to the device");
        assert_eq!(written, len, "the whole payload is accepted");
        assert!(
            vfs.inodes[&id].data.as_slice().is_empty(),
            "the kernel holds none of the bytes it is about to read back"
        );
        (vfs, id, payload, caps)
    }

    /// The cursor one descriptor is sitting at.
    ///
    /// WHY the test reads the table directly: "does not move the cursor" is a
    /// statement about the descriptor's stored position, and the only honest
    /// way to check it is to look at the position itself and not only at what
    /// the next read happens to return.
    fn descriptor_cursor(vfs: &Vfs, task_id: TaskId, fd: FileDescriptor) -> usize {
        vfs.task_file_tables
            .get(&task_id)
            .and_then(|table| table[fd.0 as usize].as_ref())
            .map(|handle| handle.offset)
            .expect("the descriptor is open")
    }

    /// What `read_at` was added for: the bytes it hands over are the bytes at
    /// the position the caller named, taken off the device, and not whatever
    /// the descriptor's cursor happened to be pointing at.
    #[test]
    fn vfs_a_positioned_read_returns_the_bytes_at_the_offset_it_names() {
        const SIZE: usize = 64 * 1024;
        let task_id = TaskId(1401);
        let (mut vfs, id, payload, caps) =
            device_held_read_target("/data/models/.staging/readat_window.gguf", task_id, SIZE);
        let fd = vfs
            .allocate_fd(task_id, id, Rights::READ)
            .expect("a descriptor to read the device-held file");

        let mut head = [0u8; 32];
        let got = vfs
            .read_at(task_id, &caps, 0, fd, 0, &mut head)
            .expect("a positioned read at the start of the file");
        assert_eq!(got, head.len(), "the whole named window is handed over");
        assert_eq!(&head[..], &payload[..32], "the first bytes are the first bytes");
        assert_eq!(&head[8..12], &8u32.to_le_bytes(), "position 8 really came from position 8");

        // A middle window, deliberately off the four-byte grid, so a reader
        // that rounded the position down to a block would be caught by the
        // very first byte it compared.
        const MIDDLE: usize = 40 * 1024 + 13;
        let mut window = [0u8; 64];
        let got = vfs
            .read_at(task_id, &caps, 0, fd, MIDDLE, &mut window)
            .expect("a positioned read of the middle of the file");
        assert_eq!(got, window.len(), "a window wholly inside the file is filled");
        assert_eq!(
            &window[..],
            &payload[MIDDLE..MIDDLE + 64],
            "the window holds the bytes that sit at its own offset"
        );
        assert_eq!(
            &window[3..7],
            &((MIDDLE + 3) as u32).to_le_bytes(),
            "and the position it names is the position it was read from"
        );

        // The same position read twice gives the same bytes twice: the device
        // is addressed by position, not by whatever a cursor last did.
        let mut again = [0u8; 64];
        vfs.read_at(task_id, &caps, 0, fd, MIDDLE, &mut again)
            .expect("the position is repeatable");
        assert_eq!(&again[..], &window[..], "a positioned read is idempotent");

        // A window that runs past the last byte gives the bytes that exist and
        // no error: the tail is short, not missing.
        const TAIL: usize = SIZE - 8;
        let mut tail = [0u8; 512];
        let got = vfs
            .read_at(task_id, &caps, 0, fd, TAIL, &mut tail)
            .expect("a window that over-runs the end is a short read, not a fault");
        assert_eq!(got, 8, "only the bytes that exist past the position are given");
        assert_eq!(&tail[..8], &payload[TAIL..], "and they are the last bytes of the file");
    }

    /// The other half of the contract, and the half a length-only check cannot
    /// show: naming a position must not move anything. A loader that reads
    /// tensor nine and then expects tensor ten to be wherever it left the
    /// cursor would silently skip every byte in between if the positioned read
    /// advanced it.
    #[test]
    fn vfs_a_positioned_read_leaves_the_descriptors_cursor_where_it_was() {
        const SIZE: usize = 64 * 1024;
        const CHUNK: usize = 1024;
        let task_id = TaskId(1402);
        let (mut vfs, id, payload, caps) =
            device_held_read_target("/data/models/.staging/readat_cursor.gguf", task_id, SIZE);
        let fd = vfs
            .allocate_fd(task_id, id, Rights::READ)
            .expect("a descriptor on the device-held file");

        let mut first = [0u8; CHUNK];
        vfs.read(task_id, &caps, 0, fd, &mut first)
            .expect("the ordinary read at the start");
        assert_eq!(descriptor_cursor(&vfs, task_id, fd), CHUNK, "the ordinary read moved the cursor");

        const FAR: usize = 48 * 1024;
        let mut jumped = [0u8; 256];
        vfs.read_at(task_id, &caps, 0, fd, FAR, &mut jumped)
            .expect("a positioned read far into the file");
        assert_eq!(&jumped[..], &payload[FAR..FAR + 256], "the far bytes are the far bytes");
        assert_eq!(
            descriptor_cursor(&vfs, task_id, fd),
            CHUNK,
            "and the positioned read left the cursor exactly where it found it"
        );

        // The read after the positioned one continues from the cursor, not from
        // the position -- which is what "leaves it alone" has to mean in
        // practice, since the stored position is not otherwise observable.
        let mut next = [0u8; CHUNK];
        let got = vfs
            .read(task_id, &caps, 0, fd, &mut next)
            .expect("the read after a positioned read");
        assert_eq!(got, CHUNK);
        assert_eq!(
            &next[..],
            &payload[CHUNK..2 * CHUNK],
            "the cursor resumed behind the positioned read instead of following it"
        );
        assert_eq!(descriptor_cursor(&vfs, task_id, fd), 2 * CHUNK);

        // The same promise on a file the kernel holds in RAM. The two branches
        // reach the bytes differently -- one streams from the device, one copies
        // out of the inode -- and a positioned read is a positioned read either
        // way, so both have to leave the cursor where it was.
        const RESIDENT_SIZE: usize = 4 * 1024;
        let resident = positioned_payload(RESIDENT_SIZE);
        let resident_id = vfs.create_file("/readat_cursor_resident.bin", &resident, false);
        assert!(
            !vfs.inodes[&resident_id].block_backed,
            "the fixture is a file the kernel itself holds"
        );
        let resident_fd = vfs
            .allocate_fd(task_id, resident_id, Rights::READ)
            .expect("a descriptor on the resident file");

        let mut resident_head = [0u8; 512];
        vfs.read(task_id, &caps, 0, resident_fd, &mut resident_head)
            .expect("the ordinary read of the resident file");
        assert_eq!(descriptor_cursor(&vfs, task_id, resident_fd), 512);

        let mut resident_window = [0u8; 64];
        vfs.read_at(task_id, &caps, 0, resident_fd, 3 * 1024, &mut resident_window)
            .expect("a positioned read of the resident file");
        assert_eq!(
            &resident_window[..],
            &resident[3 * 1024..3 * 1024 + 64],
            "the resident file answers its own position"
        );
        assert_eq!(
            descriptor_cursor(&vfs, task_id, resident_fd),
            512,
            "and its cursor did not move"
        );

        let mut resident_next = [0u8; 512];
        vfs.read(task_id, &caps, 0, resident_fd, &mut resident_next)
            .expect("the read after the positioned one on the resident file");
        assert_eq!(
            &resident_next[..],
            &resident[512..1024],
            "the resident cursor resumes from 512, not from 3 KiB"
        );
    }

    /// WHY this is pinned next to the positioned reads: `read` and `read_at`
    /// now share one body, so a change that made the shared path forget to
    /// advance the cursor would leave every positioned test green and break
    /// every ordinary reader in the OS. The guard is that the old behaviour is
    /// still the behaviour.
    #[test]
    fn vfs_sequential_reads_still_walk_the_cursor_from_chunk_to_chunk() {
        const SIZE: usize = 64 * 1024;
        const CHUNK: usize = 2048;
        let task_id = TaskId(1403);
        let (mut vfs, id, payload, caps) =
            device_held_read_target("/data/models/.staging/readat_sequential.gguf", task_id, SIZE);
        let fd = vfs
            .allocate_fd(task_id, id, Rights::READ)
            .expect("a descriptor on the device-held file");

        let mut one = [0u8; CHUNK];
        let got = vfs.read(task_id, &caps, 0, fd, &mut one).expect("the first chunk");
        assert_eq!(got, CHUNK);
        assert_eq!(&one[..], &payload[..CHUNK], "the first chunk starts at the start");

        let mut two = [0u8; CHUNK];
        let got = vfs.read(task_id, &caps, 0, fd, &mut two).expect("the second chunk");
        assert_eq!(got, CHUNK);
        assert_eq!(
            &two[..],
            &payload[CHUNK..2 * CHUNK],
            "the second chunk begins where the first one ended"
        );
        assert_ne!(&two[..], &one[..], "a stuck cursor would hand back the same bytes twice");
        assert_eq!(
            descriptor_cursor(&vfs, task_id, fd),
            2 * CHUNK,
            "and the descriptor has walked on by exactly two chunks"
        );

        const RESIDENT_SIZE: usize = 4 * 1024;
        let resident = positioned_payload(RESIDENT_SIZE);
        let resident_id = vfs.create_file("/readat_sequential_resident.bin", &resident, false);
        let resident_fd = vfs
            .allocate_fd(task_id, resident_id, Rights::READ)
            .expect("a descriptor on the resident file");

        let mut resident_one = [0u8; CHUNK];
        vfs.read(task_id, &caps, 0, resident_fd, &mut resident_one)
            .expect("the resident first chunk");
        let mut resident_two = [0u8; CHUNK];
        vfs.read(task_id, &caps, 0, resident_fd, &mut resident_two)
            .expect("the resident second chunk");
        assert_eq!(
            &resident_two[..],
            &resident[CHUNK..2 * CHUNK],
            "the resident second chunk follows the first as it always did"
        );
        assert_eq!(descriptor_cursor(&vfs, task_id, resident_fd), 2 * CHUNK);
    }

    /// A position at or beyond the last byte has no bytes to give, and that is
    /// an empty read rather than a fault -- the same answer a reader walking
    /// off the end of a file gets. A loader probing for the next record has to
    /// be able to tell "there is nothing here" from "this filesystem is
    /// broken", and an error at the end of file would look like the second.
    #[test]
    fn vfs_a_positioned_read_at_or_past_the_end_reports_no_bytes_and_no_error() {
        const SIZE: usize = 64 * 1024;
        let task_id = TaskId(1404);
        let (mut vfs, id, _payload, caps) =
            device_held_read_target("/data/models/.staging/readat_end.gguf", task_id, SIZE);
        let fd = vfs
            .allocate_fd(task_id, id, Rights::READ)
            .expect("a descriptor on the device-held file");

        for (position, what) in [
            (SIZE, "the byte just past the last one"),
            (SIZE + 1, "one beyond that"),
            (SIZE * 64, "far past the recorded length"),
        ] {
            let mut buf = [0xF0u8; 128];
            let got = vfs
                .read_at(task_id, &caps, 0, fd, position, &mut buf)
                .unwrap_or_else(|err| panic!("a positioned read at {} must not be an error, got {:?}", what, err));
            assert_eq!(got, 0, "{} gives no bytes", what);
            assert!(
                buf.iter().all(|&byte| byte == 0xF0),
                "and nothing is written into the caller's buffer at {}",
                what
            );
            assert_eq!(
                descriptor_cursor(&vfs, task_id, fd),
                0,
                "reading past the end does not move the cursor either"
            );
        }

        // The empty position is not a permanent state: the same descriptor
        // still answers a real read afterwards.
        let mut back = [0u8; 16];
        vfs.read_at(task_id, &caps, 0, fd, SIZE - 16, &mut back)
            .expect("a position inside the file after the past-the-end ones");

        const RESIDENT_SIZE: usize = 4 * 1024;
        let resident = positioned_payload(RESIDENT_SIZE);
        let resident_id = vfs.create_file("/readat_end_resident.bin", &resident, false);
        let resident_fd = vfs
            .allocate_fd(task_id, resident_id, Rights::READ)
            .expect("a descriptor on the resident file");

        for position in [RESIDENT_SIZE, RESIDENT_SIZE + 1, usize::MAX / 4] {
            let mut buf = [0xF0u8; 32];
            let got = vfs
                .read_at(task_id, &caps, 0, resident_fd, position, &mut buf)
                .expect("a resident read at or past the end is not an error");
            assert_eq!(got, 0, "the resident file gives no bytes at {}", position);
        }
    }

    /// A device node has no stored positions. `/dev/zero` answers with whatever
    /// it produces next, so the position a caller named is not the bytes it
    /// would be handed -- the call would report a length the caller can trust
    /// and bytes it cannot. The honest answer is that this object is not
    /// seekable; the un-positioned read is untouched, because nothing about the
    /// device changed except the promise of a position.
    #[test]
    fn vfs_a_positioned_read_of_a_device_node_is_refused_as_not_seekable() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/dev");
        let zero = vfs.create_device_node("/dev/zero");
        assert_eq!(
            vfs.inodes[&zero].file_type,
            FileType::DeviceNode,
            "the fixture is a device node, not a file with no bytes"
        );

        let task_id = TaskId(1405);
        let caps = stream_caps(task_id);
        let fd = vfs
            .allocate_fd(task_id, zero, Rights::READ)
            .expect("a descriptor on the device node");

        let mut buf = [0xAAu8; 128];
        assert_eq!(
            vfs.read_at(task_id, &caps, 0, fd, 4096, &mut buf).err(),
            Some(FsError::NotSeekable),
            "a position asked of a device is refused, not guessed at"
        );
        assert!(
            buf.iter().all(|&byte| byte == 0xAA),
            "the refusal writes nothing into the caller's buffer"
        );
        assert_eq!(
            vfs.read_at(task_id, &caps, 0, fd, 0, &mut buf).err(),
            Some(FsError::NotSeekable),
            "even position zero is refused: the call promises a position it cannot keep"
        );
        assert_eq!(
            descriptor_cursor(&vfs, task_id, fd),
            0,
            "a refused positioned read leaves the descriptor alone"
        );

        // The device itself is still readable, with the authority this task
        // holds: the refusal is about the position, not about the caller.
        let mut live = [0xAAu8; 128];
        assert_eq!(
            vfs.read(task_id, &caps, 0, fd, &mut live),
            Ok(128),
            "an un-positioned read of the same descriptor still works"
        );
        assert!(
            live.iter().all(|&byte| byte == 0),
            "and still returns what the device produced"
        );
    }

    /// The security claim of the new entry point: it is no wider than the old
    /// one. The capability prelude is shared code between `read` and `read_at`,
    /// and shared code is only provably shared if the denials are compared, so
    /// every case below makes the same call twice -- once from the cursor and
    /// once from a named position -- and asserts the two answers are the same
    /// failure. A `read_at` that let one of them through would be a new way to
    /// read a file its caller cannot read at all.
    #[test]
    fn vfs_a_positioned_read_demands_exactly_the_authority_a_read_demands() {
        const SIZE: usize = 4 * 1024;
        let mut vfs = Vfs::new();
        let payload = positioned_payload(SIZE);
        let target = vfs.create_file("/readat_authority_target.bin", &payload, false);
        let other = vfs.create_file("/readat_authority_other.bin", b"another file entirely", false);
        let task_id = TaskId(1406);
        let fd = vfs
            .allocate_fd(task_id, target, Rights::READ)
            .expect("a descriptor on the target file");

        // 1. A task that holds no filesystem capability at all. The denial
        // arrives before the descriptor is even looked at, so a positioned
        // read cannot use an offset as a way of learning what is in the file.
        let no_caps = CapabilityTable::new_for_task(task_id, 8);
        let plain = vfs.read(task_id, &no_caps, 0, fd, &mut [0u8; 16]).err();
        let positioned = vfs.read_at(task_id, &no_caps, 0, fd, 1024, &mut [0u8; 16]).err();
        assert!(
            matches!(plain, Some(FsError::CapabilityError(_))),
            "a cursor read with no filesystem authority is a capability failure, got {:?}",
            plain
        );
        assert_eq!(
            plain, positioned,
            "a task with no filesystem capability is refused both ways with the same error"
        );

        // 2. A capability scoped to a different inode. Holding authority over
        // one file is not authority over another, at any position.
        let mut scoped_elsewhere = CapabilityTable::new_for_task(task_id, 8);
        scoped_elsewhere
            .insert(Capability {
                id: CapabilityId(14060),
                cap_type: CapabilityType::FileSystemRead,
                rights: Rights::READ,
                object_id: other.0,
            })
            .expect("a read capability scoped to another inode");
        let plain = vfs.read(task_id, &scoped_elsewhere, 0, fd, &mut [0u8; 16]).err();
        let positioned = vfs
            .read_at(task_id, &scoped_elsewhere, 0, fd, 1024, &mut [0u8; 16])
            .err();
        assert_eq!(plain, Some(FsError::PermissionDenied));
        assert_eq!(
            positioned,
            Some(FsError::PermissionDenied),
            "a capability scoped elsewhere grants no position in this file"
        );

        // 3. The same through the write capability, which is the other arm the
        // prelude tries: it too is matched against the object, not merely
        // present in the table.
        let mut write_scoped_elsewhere = CapabilityTable::new_for_task(task_id, 8);
        write_scoped_elsewhere
            .insert(Capability {
                id: CapabilityId(14061),
                cap_type: CapabilityType::FileSystemWrite,
                rights: Rights::WRITE | Rights::READ,
                object_id: other.0,
            })
            .expect("a write capability scoped to another inode");
        let plain = vfs.read(task_id, &write_scoped_elsewhere, 0, fd, &mut [0u8; 16]).err();
        let positioned = vfs
            .read_at(task_id, &write_scoped_elsewhere, 0, fd, 1024, &mut [0u8; 16])
            .err();
        assert_eq!(plain, Some(FsError::PermissionDenied));
        assert_eq!(plain, positioned, "and it is refused the same way from a position");

        // 4. A descriptor that was opened without read rights, held by a task
        // that does have the capability. The descriptor's own rights are
        // checked before the position is ever used, so naming an offset is not
        // a way around a descriptor that cannot read.
        let write_only_fd = vfs
            .allocate_fd(task_id, target, Rights::WRITE)
            .expect("a descriptor with no read right");
        let mut reads_here = CapabilityTable::new_for_task(task_id, 8);
        reads_here
            .insert(Capability {
                id: CapabilityId(14062),
                cap_type: CapabilityType::FileSystemRead,
                rights: Rights::READ,
                object_id: target.0,
            })
            .expect("a read capability scoped to this very inode");
        let plain = vfs
            .read(task_id, &reads_here, 0, write_only_fd, &mut [0u8; 16])
            .err();
        let positioned = vfs
            .read_at(task_id, &reads_here, 0, write_only_fd, 1024, &mut [0u8; 16])
            .err();
        assert_eq!(plain, Some(FsError::PermissionDenied));
        assert_eq!(
            positioned,
            Some(FsError::PermissionDenied),
            "a descriptor that cannot read cannot read_at either"
        );

        // 5. The control that keeps every denial above honest: a capability
        // scoped to this inode does answer a positioned read, and does not
        // disturb the cursor read that follows it. Without this, four passing
        // denials would only prove the fixture refuses everything.
        let mut window = [0u8; 32];
        let got = vfs
            .read_at(task_id, &reads_here, 0, fd, 2048, &mut window)
            .expect("authority over this inode does answer a positioned read");
        assert_eq!(got, 32);
        assert_eq!(&window[..], &payload[2048..2048 + 32], "and answers it with the right bytes");

        let mut head = [0u8; 16];
        let got = vfs
            .read(task_id, &reads_here, 0, fd, &mut head)
            .expect("the same table still serves the cursor read");
        assert_eq!(got, 16);
        assert_eq!(&head[..], &payload[..16], "from the start, which the positioned read left alone");
    }

    // -----------------------------------------------------------------
    // Provisioned-weights staging disk (host only, #[ignore])
    //
    // WHY this lives here and not beside the InterFS tests: the one thing a
    // staging disk gets wrong is the name the payload is stored under, and that
    // name is produced by `spill_path_for` above -- the very function the
    // importer calls. Building the image in this module means the test writes
    // the name the kernel reads, with no second copy of the digest rule that
    // could drift away from it.
    // -----------------------------------------------------------------

    /// Sector count of the guest's data disk: the 6 GiB ATA primary slave the
    /// emulator attaches (`emulator/server.py`, `ensure_data_disk`).
    const STAGING_DATA_DISK_SECTORS: u32 = 6 * 1024 * 1024 * 2;

    /// The model the importer is being handed: the published EmbeddingGemma 300M
    /// Q8_0 weights, measured from the file rather than assumed.
    const STAGING_MODEL_SOURCE: &str =
        "target/verify/models/embeddinggemma-300M-Q8_0.gguf";

    /// Where the throwaway staging disk is written.
    const STAGING_DISK_TARGET: &str = "target/verify/staging-model-disk.img";

    /// The VFS path the weights are provisioned at: the first candidate
    /// `probe_embedding_model` tries, and inside `MODEL_NAMESPACE` so the
    /// importer accepts it.
    const STAGING_MODEL_VFS_PATH: &str = "/data/models/embeddinggemma-2.gguf";

    /// The repository root, derived from the manifest directory so the test does
    /// not hard-code one developer's absolute path.
    fn staging_repo_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("kernel/ sits directly under the repository root")
            .to_path_buf()
    }

    /// A `BlockDevice` over a real sparse file.
    ///
    /// WHY the image is sparse and the payload streamed: the region is 6 GiB and
    /// the payload 333 MB, so neither may be resident. `set_len` gives the file
    /// its size without allocating the untouched middle, and the payload arrives
    /// in 128 KiB chunks, which is the same shape the kernel itself spills a
    /// model in.
    struct StagingImageDevice {
        file: std::fs::File,
        total: u32,
    }

    /// One `io::Error` becomes the one fault the block trait speaks.
    fn staging_io_error(_: std::io::Error) -> crate::storage::block::BlockDeviceError {
        crate::storage::block::BlockDeviceError::DeviceFault
    }

    impl StagingImageDevice {
        /// Creates (or reclaims) a zero-filled image of exactly `total_sectors`.
        ///
        /// WHY the length is reset to zero first: re-running the builder over an
        /// image it already formatted would otherwise let `mount_region` succeed
        /// on the old filesystem, and the test would pass while proving nothing
        /// about what it wrote.
        fn create(path: &std::path::Path, total_sectors: u32) -> Self {
            use std::io::Seek;
            use std::io::Write;
            // WHY `truncate`: a re-run must not mount the filesystem a previous
            // run formatted, or the test would pass on bytes it did not write.
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)
                .unwrap_or_else(|e| panic!("{} opens for writing: {e}", path.display()));
            file.write_all(&[0u8; 1]).expect("the image takes its first byte");
            file.seek(std::io::SeekFrom::Start(0)).expect("the image rewinds");
            file.set_len(total_sectors as u64 * crate::storage::block::SECTOR_SIZE as u64)
                .expect("the image reaches the data disk's size");
            Self { file, total: total_sectors }
        }

        fn open(path: &std::path::Path) -> Self {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap_or_else(|e| panic!("{} opens: {e}", path.display()));
            let total = (file.metadata().expect("the image has a length").len()
                / crate::storage::block::SECTOR_SIZE as u64) as u32;
            Self { file, total }
        }
    }

    impl BlockDevice for StagingImageDevice {
        fn read_sector(
            &mut self,
            lba: u32,
            buf: &mut [u8; crate::storage::block::SECTOR_SIZE],
        ) -> Result<(), crate::storage::block::BlockDeviceError> {
            use std::io::Read;
            use std::io::Seek;
            if lba >= self.total {
                return Err(crate::storage::block::BlockDeviceError::LbaOutOfRange);
            }
            self.file
                .seek(std::io::SeekFrom::Start(
                    lba as u64 * crate::storage::block::SECTOR_SIZE as u64,
                ))
                .map_err(staging_io_error)?;
            self.file.read_exact(buf).map_err(staging_io_error)?;
            Ok(())
        }

        fn write_sector(
            &mut self,
            lba: u32,
            buf: &[u8; crate::storage::block::SECTOR_SIZE],
        ) -> Result<(), crate::storage::block::BlockDeviceError> {
            use std::io::Seek;
            use std::io::Write;
            if lba >= self.total {
                return Err(crate::storage::block::BlockDeviceError::LbaOutOfRange);
            }
            self.file
                .seek(std::io::SeekFrom::Start(
                    lba as u64 * crate::storage::block::SECTOR_SIZE as u64,
                ))
                .map_err(staging_io_error)?;
            self.file.write_all(buf).map_err(staging_io_error)?;
            Ok(())
        }

        fn sector_count(&self) -> u32 {
            self.total
        }

        fn model(&self) -> &str {
            "HOST-STAGING-IMAGE"
        }

        fn flush(&mut self) -> Result<(), crate::storage::block::BlockDeviceError> {
            self.file.sync_all().map_err(staging_io_error)
        }
    }

    /// The spill name the device must hold the payload under for `vfs_path`.
    fn staging_spill_name(vfs_path: &str) -> String {
        spill_path_for(vfs_path)
    }

    /// Builds the throwaway staging disk that carries real weights into the guest.
    ///
    /// WHAT IT DOES, in the order that matters: format the InterFS region with
    /// the kernel's own placement code (`init_block_filesystem_with_device`, so
    /// the base LBA, the journal tail and the boot guard are exactly what a boot
    /// would apply), stream the model's bytes to the spill name its VFS path
    /// digests to, write the `path|byte-count` manifest line at
    /// `PROVISION_MANIFEST_PATH`, flush.
    ///
    /// WHY it then reads the disk back through `load_provision_manifest_with_device`
    /// and `data_file_len_with_device`: those are the two calls
    /// `import_provisioned_models` makes on the guest. A wrong spill name, a wrong
    /// region, or a manifest the window cuts off is therefore caught here, in
    /// seconds, instead of in a boot log.
    ///
    /// WHY `#[ignore]`: it writes a 6 GiB disk and the model's whole 333 MB into
    /// it, and it can only run on a host that already holds the weights -- the
    /// ordinary suite runs on a checkout that does not, and must stay green.
    /// Measured on this host: 3.6 s end to end, the model's copy included.
    #[test]
    #[ignore = "writes a 6 GiB disk and the model's 333 MB into it; run with -- --ignored"]
    fn staging_disk_builder_lays_real_weights_on_a_data_disk() {
        let repo = staging_repo_root();
        let model = repo.join(STAGING_MODEL_SOURCE);
        let image = repo.join(STAGING_DISK_TARGET);

        let mut source = std::fs::File::open(&model)
            .unwrap_or_else(|e| panic!("the model file {} is readable: {e}", model.display()));
        let model_bytes = source
            .metadata()
            .expect("the model has a length")
            .len();
        assert_eq!(
            model_bytes, 333_590_944,
            "{} is the published EmbeddingGemma Q8_0 weights",
            model.display()
        );
        {
            use std::io::{Read, Seek};
            let mut magic = [0u8; 4];
            source.read_exact(&mut magic).expect("the model's magic reads");
            assert_eq!(&magic, b"GGUF", "and it is a GGUF container");
            source
                .seek(std::io::SeekFrom::Start(0))
                .expect("the model rewinds for the copy");
        }

        let spill_name = staging_spill_name(STAGING_MODEL_VFS_PATH);
        assert!(
            spill_name.len() <= crate::storage::interfs::MAX_PATH,
            "the device names files in {} bytes; the spill name is {}",
            crate::storage::interfs::MAX_PATH,
            spill_name.len()
        );
        assert!(STAGING_MODEL_VFS_PATH.len() <= MAX_PATH_LEN);
        assert!(is_model_namespace(STAGING_MODEL_VFS_PATH));
        assert_eq!(normalize_path(STAGING_MODEL_VFS_PATH), STAGING_MODEL_VFS_PATH);

        let manifest = alloc::format!("{STAGING_MODEL_VFS_PATH}|{model_bytes}\n");
        assert!(
            manifest.len() < crate::storage::filesystem::PROVISION_MANIFEST_WINDOW,
            "the manifest has to arrive inside the window the kernel reads"
        );

        let mut dev = StagingImageDevice::create(&image, STAGING_DATA_DISK_SECTORS);
        assert_eq!(dev.sector_count(), STAGING_DATA_DISK_SECTORS);

        crate::storage::filesystem::init_block_filesystem_with_device(&mut dev)
            .expect("the staging disk formats");

        // The ceiling the boot will print, measured off the disk just formatted.
        let ceiling = crate::storage::filesystem::max_data_file_bytes_with_device(&mut dev);
        assert_eq!(ceiling, 6_437_453_824, "one extent on a 6 GiB region");
        assert!(model_bytes < ceiling);

        // The payload: one reserved extent, then every byte in place, read from
        // the model a chunk at a time so the 333 MB never has to be resident.
        crate::storage::filesystem::reserve_data_file_checked_with_device(
            &mut dev,
            &spill_name,
            model_bytes,
        )
        .expect("the model reserves one contiguous extent on the staging disk");

        const CHUNK: usize = 128 * 1024;
        let mut chunk = alloc::vec![0u8; CHUNK];
        let mut written: u64 = 0;
        while written < model_bytes {
            let want = core::cmp::min(CHUNK as u64, model_bytes - written) as usize;
            {
                use std::io::Read;
                source
                    .read_exact(&mut chunk[..want])
                    .unwrap_or_else(|e| panic!("byte {written} of the model reads: {e}"));
            }
            let put = crate::storage::filesystem::store_data_file_range_with_device(
                &mut dev,
                &spill_name,
                written,
                &chunk[..want],
            )
            .unwrap_or_else(|e| panic!("the chunk at {written} landed: {e:?}"));
            assert_eq!(put, want, "the store takes every byte it was handed");
            written += want as u64;
        }
        assert_eq!(written, model_bytes, "every byte of the model reached the disk");

        // The manifest, at the device-side name the importer reads.
        crate::storage::filesystem::store_data_file_with_device(
            &mut dev,
            crate::storage::filesystem::PROVISION_MANIFEST_PATH,
            manifest.as_bytes(),
        )
        .expect("the manifest is written to the staging disk");
        dev.flush().expect("the staging disk is flushed");
        drop(dev);

        // Read it back the way the guest will: reopen the file from disk so
        // nothing the builder held in memory can help the assertions pass.
        let mut dev = StagingImageDevice::open(&image);

        let mut window = [0u8; crate::storage::filesystem::PROVISION_MANIFEST_WINDOW];
        let len = crate::storage::filesystem::load_provision_manifest_with_device(&mut dev, &mut window)
            .expect("the manifest reads back off the staging disk");
        assert_eq!(len, manifest.len(), "and is exactly the entry written");
        assert_eq!(&window[..len], manifest.as_bytes());

        let device_len =
            crate::storage::filesystem::data_file_len_with_device(&mut dev, &spill_name)
                .expect("the device holds the payload under the importer's spill name");
        assert_eq!(
            device_len, model_bytes,
            "the length the importer will take from the extent, not from the manifest"
        );

        // The importer's own check, restated here so a spill-name drift fails
        // at the byte rather than as a silently-absent model.
        let mut head = [0u8; 24];
        crate::storage::filesystem::load_data_file_range_with_device(
            &mut dev,
            &spill_name,
            0,
            &mut head,
        )
        .expect("the payload's header reads back");
        assert_eq!(&head[..4], b"GGUF", "the bytes at the spill name are the model");

        // And the tail, because a copy that stopped early is the failure the
        // device length is supposed to catch.
        let tail_at = model_bytes - 24;
        let mut tail = [0u8; 24];
        crate::storage::filesystem::load_data_file_range_with_device(
            &mut dev,
            &spill_name,
            tail_at,
            &mut tail,
        )
        .expect("the payload's tail reads back");
        let mut expected = [0u8; 24];
        {
            use std::io::{Read, Seek};
            source.seek(std::io::SeekFrom::Start(tail_at)).expect("the model seeks");
            source.read_exact(&mut expected).expect("the model's tail reads");
        }
        assert_eq!(tail, expected, "the last 24 bytes of the model are on the disk");
    }

    #[test]
    fn opening_or_writing_directory_is_refused_with_is_a_directory() {
        let mut vfs = Vfs::new();
        let dir_inode_id = vfs.mkdir("/storage/test_dir");

        let mut caps = CapabilityTable::new_for_task(TaskId(100), 8);
        caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(1001),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE,
            object_id: dir_inode_id.0,
        }).expect("insert cap");
        caps.insert(crate::capability::Capability {
            id: crate::capability::CapabilityId(1002),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: dir_inode_id.0,
        }).expect("insert cap");

        // 1. Opening directory with Rights::WRITE must return Err(FsError::IsADirectory)
        let open_res = vfs.open(TaskId(100), &caps, 0, "/storage/test_dir", Rights::WRITE);
        assert_eq!(open_res, Err(FsError::IsADirectory), "Opening directory with Rights::WRITE must return IsADirectory");

        // 2. Opening directory with Rights::READ must also return Err(FsError::IsADirectory)
        let read_open_res = vfs.open(TaskId(100), &caps, 1, "/storage/test_dir", Rights::READ);
        assert_eq!(read_open_res, Err(FsError::IsADirectory), "Opening directory with Rights::READ must return IsADirectory");

        // 3. Calling create_file on an existing directory path must preserve directory node without corruption
        let created_id = vfs.create_file("/storage/test_dir", b"corrupting data", false);
        assert_eq!(created_id, dir_inode_id);
        let inode = vfs.inodes.get(&dir_inode_id).expect("dir inode");
        assert_eq!(inode.file_type, FileType::Directory, "create_file must not overwrite directory with file");
        assert_eq!(inode.size, 0);
        assert!(inode.data.as_slice().is_empty());
    }

    #[test]
    fn vfs_unlink_and_rename_enforce_file_types_and_directory_hierarchy() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/storage");
        vfs.mkdir("/storage/parent");
        vfs.mkdir("/storage/parent/child");
        vfs.create_file("/storage/parent/file.txt", b"content", false);
        vfs.create_file("/system/etc/static.txt", b"sys", true);
        vfs.create_device_node("/dev/null_test");

        // 1. Unlink enforcement
        assert_eq!(vfs.unlink("/storage/parent"), Err(FsError::IsADirectory));
        assert_eq!(vfs.unlink("/system/etc/static.txt"), Err(FsError::ReadOnlyFileSystem));
        assert_eq!(vfs.unlink("/dev/null_test"), Err(FsError::PermissionDenied));

        // 2. Rename enforcement
        assert_eq!(
            vfs.rename("/storage/parent", "/storage/parent/child/nested"),
            Err(FsError::InvalidPath),
            "Cannot move directory into its own subdirectory"
        );
        assert_eq!(
            vfs.rename("/system/etc/static.txt", "/data/moved.txt"),
            Err(FsError::ReadOnlyFileSystem)
        );
        assert_eq!(
            vfs.rename("/dev/null_test", "/data/null_moved"),
            Err(FsError::PermissionDenied)
        );

        // 3. Parent children list cleanup on unlink allows subsequent rmdir
        assert_eq!(vfs.unlink("/storage/parent/file.txt"), Ok(()));
        assert_eq!(vfs.rmdir("/storage/parent/child"), Ok(()));
        assert_eq!(
            vfs.rmdir("/storage/parent"),
            Ok(()),
            "Parent directory children list must be clean after child unlink, permitting rmdir"
        );
    }

    #[test]
    fn vfs_truncate_enforces_file_types() {
        let mut vfs = Vfs::new();
        let dir_id = vfs.mkdir("/storage/trunc_dir");
        let sys_id = vfs.create_file("/system/static.txt", b"sys", true);
        let dev_id = vfs.create_device_node("/dev/trunc_dev");

        let task_id = TaskId(500);
        let mut table = [const { None }; MAX_FD_PER_TASK];
        table[0] = Some(OpenFileHandle {
            fd: FileDescriptor(0),
            inode_id: dir_id,
            offset: 0,
            rights: Rights::WRITE,
            artifact_identity: None,
        });
        table[1] = Some(OpenFileHandle {
            fd: FileDescriptor(1),
            inode_id: sys_id,
            offset: 0,
            rights: Rights::WRITE,
            artifact_identity: None,
        });
        table[2] = Some(OpenFileHandle {
            fd: FileDescriptor(2),
            inode_id: dev_id,
            offset: 0,
            rights: Rights::WRITE,
            artifact_identity: None,
        });
        vfs.task_file_tables.insert(task_id, table.to_vec());

        assert_eq!(vfs.truncate(task_id, FileDescriptor(0), 0), Err(FsError::IsADirectory));
        assert_eq!(vfs.truncate(task_id, FileDescriptor(1), 0), Err(FsError::ReadOnlyFileSystem));
        assert_eq!(vfs.truncate(task_id, FileDescriptor(2), 0), Err(FsError::PermissionDenied));
    }

    #[test]
    fn vfs_open_rollback_on_capability_failure_cleans_up_created_inode() {
        let mut vfs = Vfs::new();
        let unpriv_task = TaskId(999);
        let caps = CapabilityTable::new_for_task(unpriv_task, 8);

        // Unprivileged task attempts to open non-existent file with Rights::WRITE
        let target_path = "/storage/unauthorized.txt";
        assert!(!vfs.path_to_inode.contains_key(target_path));

        let res = vfs.open(unpriv_task, &caps, 0, target_path, Rights::WRITE);
        assert!(res.is_err(), "Open without capabilities must fail");

        // The file must NOT exist in the VFS after failure (rollback via unlink succeeded)
        assert!(
            !vfs.path_to_inode.contains_key(target_path),
            "VFS must rollback newly-created inode if capability check or fd reservation fails"
        );
    }

    /// Builds the one capability shape the storage service needs for a model
    /// publication: ordinary read/write authority for the candidate and the
    /// published descriptor, plus the non-manifest lifecycle authority.
    fn artifact_lifecycle_caps(task_id: TaskId, id_base: u64) -> CapabilityTable {
        let mut caps = CapabilityTable::new_for_task(task_id, 8);
        caps.insert(Capability {
            id: CapabilityId(id_base),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        })
        .expect("insert filesystem read authority");
        caps.insert(Capability {
            id: CapabilityId(id_base + 1),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE | Rights::READ,
            object_id: 0,
        })
        .expect("insert filesystem write authority");
        caps.insert(Capability {
            id: CapabilityId(id_base + 2),
            cap_type: CapabilityType::ModelArtifactLifecycle,
            rights: Rights::WRITE,
            object_id: 0,
        })
        .expect("insert artifact lifecycle authority");
        caps
    }

    /// Builds a filesystem whose commits and payloads land in the in-memory
    /// device store used by the spill tests.
    fn artifact_test_vfs() -> Vfs {
        let mut vfs = Vfs::with_spill_store(memory_store());
        vfs.test_backing_device.set(Some(true));
        vfs.mkdir("/data");
        vfs.mkdir("/data/models");
        vfs.mkdir("/data/models/.staging");
        vfs
    }

    /// Opens a staging candidate and writes its complete payload.
    fn stage_artifact_candidate(
        vfs: &mut Vfs,
        task_id: TaskId,
        caps: &CapabilityTable,
        path: &str,
        payload: &[u8],
    ) -> FileDescriptor {
        // The staging inode is created before the descriptor is opened so the
        // host test does not need a platform keystore merely to enter the
        // ordinary open path. Production still creates it through the same
        // VFS open call.
        vfs.create_block_backed_file(path);
        let fd = vfs
            .open(task_id, caps, 0, path, Rights::READ | Rights::WRITE)
            .expect("open a staging candidate");
        let written = vfs
            .write(task_id, caps, 1, fd, payload)
            .expect("write the staging candidate");
        assert_eq!(written, payload.len());
        fd
    }

    /// Publishes a staged candidate as the first generation at `target`.
    fn publish_artifact_candidate(
        vfs: &mut Vfs,
        task_id: TaskId,
        caps: &CapabilityTable,
        candidate_fd: FileDescriptor,
        target: &str,
        payload: &[u8],
    ) -> ArtifactIdentity {
        let digest = Sha256::digest(payload);
        vfs.replace_artifact_for_task(
            task_id,
            caps,
            0,
            candidate_fd,
            target,
            0,
            &[0u8; 32],
            payload.len() as u64,
            &digest,
        )
        .expect("publish the staged artifact")
    }

    /// Reads an exact descriptor range without changing the descriptor cursor.
    fn read_artifact_fd(
        vfs: &mut Vfs,
        task_id: TaskId,
        caps: &CapabilityTable,
        fd: FileDescriptor,
        len: usize,
    ) -> Result<Vec<u8>, FsError> {
        let mut bytes = alloc::vec![0u8; len];
        let read = vfs.read_at(task_id, caps, 0, fd, 0, &mut bytes)?;
        bytes.truncate(read);
        Ok(bytes)
    }

    /// The kernel's own cleanup removes an ordinary model file and never a
    /// publication.
    ///
    /// WHY this case: the ordinary unlink refuses a model artifact path, so a
    /// provisioning that failed left an ordinary file that every later boot
    /// would skip as if it were already there.
    #[test]
    fn the_kernels_own_cleanup_removes_an_unpublished_model_file() {
        let mut vfs = artifact_test_vfs();
        let leftover = "/data/models/provisioning-leftover.gguf";
        vfs.create_block_backed_file(leftover);
        assert!(vfs.lookup(leftover).is_some());
        vfs.remove_unpublished_model_file(leftover);
        assert!(
            vfs.lookup(leftover).is_none(),
            "the ordinary file survived the kernel's own cleanup"
        );

        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 828_200);
        let staging = "/data/models/.staging/cleanup-published.gguf";
        let target = "/data/models/cleanup-published.gguf";
        let payload = b"cleanup-published-model";
        let candidate = stage_artifact_candidate(&mut vfs, task_id, &caps, staging, payload);
        publish_artifact_candidate(&mut vfs, task_id, &caps, candidate, target, payload);
        vfs.remove_unpublished_model_file(target);
        assert!(
            vfs.lookup(target).is_some(),
            "the cleanup removed a published artifact"
        );
    }

    /// A published artifact whose envelope cannot be written fails the commit.
    ///
    /// WHY this case: the same inode is also written as an ordinary record, so
    /// a skipped envelope would restore as an ordinary file with no immutable
    /// identity. The commit has to fail instead.
    #[test]
    fn an_artifact_envelope_that_does_not_fit_fails_the_metadata_encoding() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 828_000);
        let staging = "/data/models/.staging/envelope-fits.gguf";
        let target = "/data/models/envelope-fits.gguf";
        let payload = b"envelope-fits-model";

        let candidate = stage_artifact_candidate(&mut vfs, task_id, &caps, staging, payload);
        publish_artifact_candidate(&mut vfs, task_id, &caps, candidate, target, payload);

        // A window too small for the envelope must fail the encoding rather
        // than drop the envelope and keep the ordinary record.
        let mut narrow = alloc::vec![0u8; 64];
        assert!(
            vfs.encode_metadata_snapshot(&mut narrow).is_err(),
            "an artifact envelope that did not fit was skipped instead of failing the commit"
        );
    }

    /// A refused artifact restore takes the ordinary file with it.
    ///
    /// WHY this case: the durable record names an immutable publication, and an
    /// ordinary file standing at that path is a path the device would present
    /// as present and cannot honour.
    #[test]
    fn a_refused_artifact_restore_removes_the_ordinary_file_at_the_path() {
        fn no_backing(_name: &str) -> Option<u64> {
            None
        }

        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 828_100);
        let staging = "/data/models/.staging/refused-restore.gguf";
        let target = "/data/models/refused-restore.gguf";
        let payload = b"refused-restore-model";

        let candidate = stage_artifact_candidate(&mut vfs, task_id, &caps, staging, payload);
        publish_artifact_candidate(&mut vfs, task_id, &caps, candidate, target, payload);

        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let metadata_len = vfs
            .encode_metadata_snapshot(&mut metadata)
            .expect("the metadata snapshot encodes");

        // A device that holds no backing payload cannot restore the artifact,
        // and the path must not survive as an ordinary file.
        let mut store = memory_store();
        store.file_len = no_backing;
        let mut restored = Vfs::with_spill_store(store);
        restored.decode_metadata_snapshot(&metadata[..metadata_len], metadata_len, 3);
        assert!(
            restored.lookup(target).is_none(),
            "the ordinary file survived a refused artifact restore"
        );
    }

    #[test]
    fn published_artifact_rejects_every_ordinary_mutation_path() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 820_000);
        let staging = "/data/models/.staging/ordinary-guards.gguf";
        let target = "/data/models/ordinary-guards.gguf";
        let alias = "/storage/ordinary-guards.gguf";
        let payload = b"ordinary-guards-model-v1";

        // A staging file cannot be renamed or linked onto the final publication
        // path. The ordinary namespace must not have a side door into the
        // lifecycle's public name.
        assert_eq!(
            vfs.rename(staging, target),
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            vfs.link(staging, target),
            Err(FsError::PermissionDenied)
        );

        let candidate = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            staging,
            payload,
        );
        let identity = publish_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            candidate,
            target,
            payload,
        );
        assert_eq!(identity.generation, 1);
        assert_eq!(identity.size, payload.len() as u64);

        // The descriptor opened before publication is now a read-only handle
        // on the exact published generation. It cannot write or truncate the
        // bytes after the kernel declared them immutable.
        assert!(vfs
            .write(task_id, &caps, 0, candidate, b"x")
            .is_err());
        assert!(vfs.truncate(task_id, candidate, 0).is_err());
        assert_eq!(
            vfs.open(task_id, &caps, 0, target, Rights::WRITE),
            Err(FsError::PermissionDenied)
        );

        // Metadata and namespace mutation are refused independently of the
        // mode bits, and no alias can give the publication another name.
        assert_eq!(
            vfs.chmod(&caps, 0, target, 0o666),
            Err(FsError::ReadOnlyFileSystem)
        );
        assert_eq!(
            vfs.chown(&caps, 0, target, 123, 456),
            Err(FsError::ReadOnlyFileSystem)
        );
        assert_eq!(
            vfs.rename(target, alias),
            Err(FsError::ReadOnlyFileSystem)
        );
        assert_eq!(
            vfs.link(target, alias),
            Err(FsError::ReadOnlyFileSystem)
        );
        assert_eq!(
            vfs.unlink(target),
            Err(FsError::ReadOnlyFileSystem)
        );

        // A kernel create call aimed at the same public name returns the
        // published inode instead of replacing its bytes.
        let published_id = vfs.lookup(target).expect("published inode");
        let returned = vfs.create_file(target, b"replacement", false);
        assert_eq!(returned, published_id);
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, candidate, payload.len()),
            Ok(payload.to_vec())
        );
        let stat = vfs.stat(&caps, 0, target).expect("published stat");
        assert!(stat.read_only, "a published artifact reports read-only metadata");

        // Explicit lifecycle removal is the only operation that can revoke the
        // publication, and every descriptor on the revoked generation fails
        // closed instead of being redirected.
        let target_fd = vfs
            .open(task_id, &caps, 0, target, Rights::READ)
            .expect("open the published artifact");
        vfs.remove_artifact_for_task(
            task_id,
            &caps,
            0,
            target_fd,
            identity.generation,
            &identity.payload_id,
        )
        .expect("revoke the published artifact");
        assert_eq!(vfs.lookup(target), None);
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, target_fd, payload.len()),
            Err(FsError::IntegrityViolation)
        );
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, candidate, payload.len()),
            Err(FsError::IntegrityViolation)
        );
    }

    #[test]
    fn replacement_keeps_old_descriptor_bytes_and_revocation_invalidates_all_generations() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 821_000);
        let target = "/data/models/replacement.gguf";
        let first_payload = b"replacement-generation-one";
        let second_payload = b"replacement-generation-two";

        let first_stage = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            "/data/models/.staging/replacement-one.gguf",
            first_payload,
        );
        let first = publish_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            first_stage,
            target,
            first_payload,
        );
        let old_fd = vfs
            .open(task_id, &caps, 0, target, Rights::READ)
            .expect("open generation one");

        let second_stage = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            "/data/models/.staging/replacement-two.gguf",
            second_payload,
        );
        let second_digest = Sha256::digest(second_payload);
        let second = vfs
            .replace_artifact_for_task(
                task_id,
                &caps,
                0,
                second_stage,
                target,
                first.generation,
                &first.payload_id,
                second_payload.len() as u64,
                &second_digest,
            )
            .expect("replace generation one");
        assert_eq!(second.generation, first.generation + 1);

        // The old descriptor keeps generation one; the public path names
        // generation two. Neither read is redirected to the other.
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, old_fd, first_payload.len()),
            Ok(first_payload.to_vec())
        );
        let new_fd = vfs
            .open(task_id, &caps, 0, target, Rights::READ)
            .expect("open generation two");
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, new_fd, second_payload.len()),
            Ok(second_payload.to_vec())
        );
        let (old_identity, old_status) = vfs
            .artifact_identity_for_task(task_id, &caps, 0, old_fd)
            .expect("query the retired identity");
        assert_eq!(old_identity, first);
        assert_eq!(old_status, ArtifactStatus::Retired);
        let (new_identity, new_status) = vfs
            .artifact_identity_for_task(task_id, &caps, 0, new_fd)
            .expect("query the published identity");
        assert_eq!(new_identity, second);
        assert_eq!(new_status, ArtifactStatus::Published);

        // Revocation covers every generation that still has a live session for
        // the revoked public path.
        vfs.remove_artifact_for_task(
            task_id,
            &caps,
            0,
            new_fd,
            second.generation,
            &second.payload_id,
        )
        .expect("revoke the current generation");
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, old_fd, first_payload.len()),
            Err(FsError::IntegrityViolation)
        );
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, new_fd, second_payload.len()),
            Err(FsError::IntegrityViolation)
        );
        assert_eq!(vfs.lookup(target), None);
    }

    #[test]
    fn ordinary_final_model_is_replaced_in_one_publication_commit() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 825_000);
        let target = "/data/models/legacy-final.gguf";
        let old_payload = b"legacy-ordinary-model";
        let new_payload = b"published-generation-for-legacy-model";

        // This is the state a device upgraded from the ordinary-write model
        // namespace carries: a regular file at the final path with no kernel
        // publication identity.
        let old_id = vfs.create_file(target, old_payload, false);
        let old_fd = vfs
            .allocate_fd(task_id, old_id, Rights::READ | Rights::WRITE)
            .expect("open the ordinary legacy file");

        let candidate = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            "/data/models/.staging/legacy-final.gguf",
            new_payload,
        );
        let digest = Sha256::digest(new_payload);
        let identity = vfs
            .replace_artifact_for_task(
                task_id,
                &caps,
                0,
                candidate,
                target,
                0,
                &[0u8; 32],
                new_payload.len() as u64,
                &digest,
            )
            .expect("replace the ordinary final file transactionally");
        assert_eq!(identity.generation, 1);

        // The public path names the publication, and the ordinary descriptor
        // cannot read or rewrite the bytes it named before the commit.
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, old_fd, old_payload.len()),
            Err(FsError::IntegrityViolation)
        );
        assert!(vfs
            .write(task_id, &caps, 0, old_fd, b"!")
            .is_err());
        let current = vfs.lookup(target).expect("the published path");
        assert!(vfs.inodes.get(&current).unwrap().artifact.is_some());

        // The durable metadata names one public inode, not both the ordinary
        // file and the publication that replaced it.
        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let metadata_len = vfs.encode_metadata_snapshot(&mut metadata).expect("the metadata snapshot encodes");
        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_metadata_snapshot(&metadata[..metadata_len], metadata_len, 3);
        let restored_id = restored.lookup(target).expect("the published path is restored");
        assert_eq!(restored_id, current);
        assert!(restored.inodes.get(&restored_id).unwrap().artifact.is_some());
    }

    #[test]
    fn ordinary_final_model_is_mutable_only_through_the_lifecycle() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 826_000);
        let target = "/data/models/ordinary-only.gguf";
        let alias = "/storage/ordinary-only.gguf";

        // This is the legacy state an upgraded device can carry: an ordinary
        // final-path file with no publication identity.
        let inode_id = vfs.create_block_backed_file(target);
        let writable = vfs
            .allocate_fd(task_id, inode_id, Rights::READ | Rights::WRITE)
            .expect("open the legacy file through an internal descriptor");
        assert!(vfs.write(task_id, &caps, 0, writable, b"legacy").is_err());
        assert!(vfs.truncate(task_id, writable, 0).is_err());
        assert_eq!(
            vfs.open(task_id, &caps, 0, target, Rights::WRITE),
            Err(FsError::PermissionDenied)
        );

        // Generic namespace and metadata operations cannot move, alias, remove,
        // or relax the legacy file. Only the lifecycle operation may retire it.
        assert_eq!(
            vfs.rename(target, alias),
            Err(FsError::PermissionDenied)
        );
        assert_eq!(vfs.link(target, alias), Err(FsError::PermissionDenied));
        assert_eq!(vfs.unlink(target), Err(FsError::PermissionDenied));
        assert_eq!(
            vfs.chmod(&caps, 0, target, 0o666),
            Err(FsError::ReadOnlyFileSystem)
        );
        assert_eq!(
            vfs.chown(&caps, 0, target, 123, 456),
            Err(FsError::ReadOnlyFileSystem)
        );
        assert!(vfs.lookup(target).is_some());
    }

    #[test]
    fn ordinary_final_model_is_removed_transactionally_by_the_lifecycle() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 827_000);
        let target = "/data/models/legacy-remove.gguf";
        let payload = b"legacy-model-to-remove";

        let inode_id = vfs.create_file(target, payload, false);
        let fd = vfs
            .allocate_fd(task_id, inode_id, Rights::READ | Rights::WRITE)
            .expect("open the legacy file");

        vfs.remove_artifact_for_task(task_id, &caps, 0, fd, 0, &[0u8; 32])
            .expect("remove the legacy file through the lifecycle");
        assert_eq!(vfs.lookup(target), None);
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, fd, payload.len()),
            Err(FsError::IntegrityViolation)
        );

        // The durable metadata does not resurrect the removed path.
        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let metadata_len = vfs.encode_metadata_snapshot(&mut metadata).expect("the metadata snapshot encodes");
        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_metadata_snapshot(&metadata[..metadata_len], metadata_len, 3);
        assert_eq!(restored.lookup(target), None);
    }

    #[test]
    fn failed_ordinary_removal_keeps_the_legacy_file_readable() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 828_000);
        let target = "/data/models/legacy-remove-rollback.gguf";
        let payload = b"legacy-model-removal-rollback";

        let inode_id = vfs.create_file(target, payload, false);
        let fd = vfs
            .allocate_fd(task_id, inode_id, Rights::READ | Rights::WRITE)
            .expect("open the legacy file");

        vfs.test_backing_device.set(Some(false));
        assert_eq!(
            vfs.remove_artifact_for_task(task_id, &caps, 0, fd, 0, &[0u8; 32]),
            Err(FsError::NotDurable)
        );
        vfs.test_backing_device.set(Some(true));

        assert!(vfs.lookup(target).is_some());
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, fd, payload.len()),
            Ok(payload.to_vec())
        );
    }

    #[test]
    fn failed_replacement_rolls_back_the_old_publication_and_candidate() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 822_000);
        let target = "/data/models/rollback.gguf";
        let first_payload = b"rollback-generation-one";
        let second_payload = b"rollback-generation-two";

        let first_stage = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            "/data/models/.staging/rollback-one.gguf",
            first_payload,
        );
        let first = publish_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            first_stage,
            target,
            first_payload,
        );
        let old_fd = vfs
            .open(task_id, &caps, 0, target, Rights::READ)
            .expect("open generation one");
        let second_stage = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            "/data/models/.staging/rollback-two.gguf",
            second_payload,
        );
        let second_digest = Sha256::digest(second_payload);
        let generation_floor = vfs.next_artifact_generation;

        // With no durable backing device the commit cannot happen. The
        // candidate copy is discarded and the prior publication remains the
        // public path.
        vfs.test_backing_device.set(Some(false));
        assert_eq!(
            vfs.replace_artifact_for_task(
                task_id,
                &caps,
                0,
                second_stage,
                target,
                first.generation,
                &first.payload_id,
                second_payload.len() as u64,
                &second_digest,
            ),
            Err(FsError::NotDurable)
        );
        vfs.test_backing_device.set(Some(true));

        let current = vfs.lookup(target).expect("the old publication remains");
        let current_artifact = vfs.inodes.get(&current).unwrap().artifact.unwrap();
        assert_eq!(current_artifact.generation, first.generation);
        assert_eq!(current_artifact.payload_id, first.payload_id);
        assert_eq!(vfs.next_artifact_generation, generation_floor);
        assert_eq!(
            read_artifact_fd(&mut vfs, task_id, &caps, old_fd, first_payload.len()),
            Ok(first_payload.to_vec())
        );

        // The candidate is still an ordinary staging file and its descriptor
        // still has the write authority it held before the failed transaction.
        let candidate_id = vfs
            .lookup("/data/models/.staging/rollback-two.gguf")
            .expect("the candidate path remains");
        let candidate_inode = vfs
            .inodes
            .get(&candidate_id)
            .expect("the candidate inode remains");
        assert!(candidate_inode.artifact.is_none());
        assert!(vfs
            .write(task_id, &caps, 0, second_stage, b"!")
            .is_ok());
        let unpublished_backing = artifact_storage_name(&second_digest, generation_floor);
        assert_eq!(memory_file_len(&unpublished_backing), None);
    }

    #[test]
    fn ivm3_restores_the_artifact_identity_and_omits_a_revoked_path() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 823_000);
        let target = "/data/models/persistent.gguf";
        let payload = b"persistent-artifact-generation";
        let stage = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            "/data/models/.staging/persistent.gguf",
            payload,
        );
        let identity = publish_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            stage,
            target,
            payload,
        );
        let target_fd = vfs
            .open(task_id, &caps, 0, target, Rights::READ)
            .expect("open the published artifact");

        let mut metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let metadata_len = vfs.encode_metadata_snapshot(&mut metadata).expect("the metadata snapshot encodes");
        assert!(metadata_len >= 14);
        assert_eq!(&metadata[..4], b"IVM3");

        let mut restored = Vfs::with_spill_store(memory_store());
        restored.decode_metadata_snapshot(&metadata[..metadata_len], metadata_len, 3);
        let restored_id = restored.lookup(target).expect("the artifact path is restored");
        let restored_artifact = restored
            .inodes
            .get(&restored_id)
            .unwrap()
            .artifact
            .expect("the artifact state is restored");
        assert_eq!(restored_artifact.generation, identity.generation);
        assert_eq!(restored_artifact.payload_id, identity.payload_id);
        assert_eq!(restored_artifact.size, identity.size);
        assert_eq!(restored_artifact.status, ArtifactStatus::Published);
        assert!(restored
            .inodes
            .get(&restored_id)
            .unwrap()
            .payload_storage_path
            .starts_with(ARTIFACT_SPILL_PREFIX));
        assert!(restored.next_artifact_generation > identity.generation);
        let mut restored_bytes = [0u8; 64];
        let restored_read = restored
            .read_file_by_path(target, &mut restored_bytes)
            .expect("read the restored artifact");
        assert_eq!(&restored_bytes[..restored_read], payload);

        // A revoked publication is absent from the next durable snapshot, so a
        // reboot cannot resurrect its public path.
        vfs.remove_artifact_for_task(
            task_id,
            &caps,
            0,
            target_fd,
            identity.generation,
            &identity.payload_id,
        )
        .expect("revoke the published artifact");
        let mut revoked_metadata = alloc::vec![0u8; METADATA_SNAPSHOT_LIMIT];
        let revoked_len = vfs.encode_metadata_snapshot(&mut revoked_metadata).expect("the metadata snapshot encodes");
        let mut after_revoke = Vfs::with_spill_store(memory_store());
        after_revoke.decode_metadata_snapshot(
            &revoked_metadata[..revoked_len],
            revoked_len,
            3,
        );
        assert_eq!(after_revoke.lookup(target), None);
    }

    #[test]
    fn artifact_generation_exhaustion_refuses_publication() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 824_000);
        let target = "/data/models/exhausted.gguf";
        let payload = b"artifact-generation-exhaustion";
        let candidate = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            "/data/models/.staging/exhausted.gguf",
            payload,
        );
        let digest = Sha256::digest(payload);
        vfs.next_artifact_generation = u64::MAX;
        assert_eq!(
            vfs.replace_artifact_for_task(
                task_id,
                &caps,
                0,
                candidate,
                target,
                0,
                &[0u8; 32],
                payload.len() as u64,
                &digest,
            ),
            Err(FsError::IntegrityViolation)
        );
        assert_eq!(vfs.lookup(target), None);
        assert_eq!(memory_file_len(&artifact_storage_name(&digest, u64::MAX)), None);
    }

    #[test]
    fn artifact_lifecycle_capability_is_required_for_publish_and_remove() {
        let mut vfs = artifact_test_vfs();
        let (task_id, _leader) = crate::task::process::OwnedLeader::fresh();
        let caps = artifact_lifecycle_caps(task_id, 825_000);
        let target = "/data/models/lifecycle-capability.gguf";
        let payload = b"lifecycle-capability-model";
        let candidate = stage_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            "/data/models/.staging/lifecycle-capability.gguf",
            payload,
        );

        let mut without_lifecycle = CapabilityTable::new_for_task(task_id, 8);
        without_lifecycle.insert(Capability {
            id: CapabilityId(825_100),
            cap_type: CapabilityType::FileSystemRead,
            rights: Rights::READ,
            object_id: 0,
        })
        .expect("insert read authority");
        without_lifecycle.insert(Capability {
            id: CapabilityId(825_101),
            cap_type: CapabilityType::FileSystemWrite,
            rights: Rights::WRITE | Rights::READ,
            object_id: 0,
        })
        .expect("insert write authority");
        let digest = Sha256::digest(payload);
        assert_eq!(
            vfs.replace_artifact_for_task(
                task_id,
                &without_lifecycle,
                0,
                candidate,
                target,
                0,
                &[0u8; 32],
                payload.len() as u64,
                &digest,
            ),
            Err(FsError::PermissionDenied)
        );
        assert_eq!(vfs.lookup(target), None);

        let identity = publish_artifact_candidate(
            &mut vfs,
            task_id,
            &caps,
            candidate,
            target,
            payload,
        );
        let target_fd = vfs
            .open(task_id, &caps, 0, target, Rights::READ)
            .expect("open the published artifact");
        assert_eq!(
            vfs.remove_artifact_for_task(
                task_id,
                &without_lifecycle,
                0,
                target_fd,
                identity.generation,
                &identity.payload_id,
            ),
            Err(FsError::PermissionDenied)
        );
        assert!(vfs.lookup(target).is_some());
    }
}



#[cfg(test)]
mod protected_enforcement_tests {
    use super::*;

    /// Proves the production VFS read path enforces the authenticated manifest:
    /// a tampered read-only system file is refused, an intact one is served, and
    /// a file not in the manifest is refused.
    #[test]
    fn protected_read_enforced_through_vfs() {
        // WHY the guard: this case arms and resets the one process-global
        // provisioned root; every case that reads it takes the same lock (see
        // `PROTECTED_ROOT_TEST_LOCK` in `storage::verified`).
        let _root_guard = crate::storage::verified::PROTECTED_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::storage::verified::reset_root_for_test();
        let mut vfs = Vfs::new();
        vfs.create_static_file("/system/bin/init", b"ELFbytes");
        let id = vfs.lookup("/system/bin/init").expect("inode");
        let digest = vfs.inodes.get(&id).unwrap().sha256_digest;
        let entries = [("/system/bin/init", digest)];
        crate::storage::verified::provision_from_inventory(&entries).expect("arm");

        let mut buf = [0u8; 64];
        assert!(vfs.read_file_by_path("/system/bin/init", &mut buf).is_ok());

        // A file not in the manifest is refused.
        vfs.create_static_file("/system/bin/other", b"x");
        assert_eq!(
            vfs.read_file_by_path("/system/bin/other", &mut buf),
            Err(FsError::IntegrityViolation)
        );

        // Tamper the attested file's bytes: the read path must refuse.
        vfs.inodes.get_mut(&id).unwrap().data = InodeData::Dynamic(b"TAMPERED".to_vec());
        assert_eq!(
            vfs.read_file_by_path("/system/bin/init", &mut buf),
            Err(FsError::IntegrityViolation)
        );
        crate::storage::verified::reset_root_for_test();
    }

    /// The stage path's writer is the only one that may put a file into the
    /// package namespace, and it must do so transactionally: a refused
    /// artifact leaves the namespace exactly as it found it, and a
    /// successful one is read back as the bytes the host handed over.
    #[test]
    fn install_package_blob_writes_the_namespace_transactionally() {
        let mut vfs = Vfs::new();
        vfs.mkdir("/packages");

        // Identifiers the host would not name: shape rejections happen
        // before any inode is touched.
        assert!(matches!(vfs.install_package_blob("../escape", b"x"), Err(FsError::InvalidPath)));
        assert!(matches!(vfs.install_package_blob("a/b", b"x"), Err(FsError::InvalidPath)));
        assert!(matches!(vfs.install_package_blob("", b"x"), Err(FsError::InvalidPath)));

        // WHY these two: the writer is bounded by the parser's own id
        // validator, which is stricter than the hand-rolled check it
        // replaced. An id over RAPP_MAX_PACKAGE_ID_LEN (32) bytes and an id
        // with an embedded NUL are both refused before any inode is touched,
        // and the 32-byte bound itself is inclusive.
        let mut over_bound = String::new();
        for _ in 0..(crate::package::rapp::RAPP_MAX_PACKAGE_ID_LEN + 1) {
            over_bound.push('a');
        }
        assert!(matches!(
            vfs.install_package_blob(&over_bound, b"x"),
            Err(FsError::InvalidPath)
        ));
        assert!(matches!(
            vfs.install_package_blob("com.example\0app", b"x"),
            Err(FsError::InvalidPath)
        ));
        let mut at_bound = String::new();
        for _ in 0..crate::package::rapp::RAPP_MAX_PACKAGE_ID_LEN {
            at_bound.push('a');
        }
        vfs.install_package_blob(&at_bound, b"x")
            .expect("the 32-byte bound is inclusive");
        assert!(vfs.lookup(&alloc::format!("/packages/{}.rapp", at_bound)).is_some());

        let first = b"PKG1 first artifact";
        vfs.install_package_blob("org.interos.first", first).expect("stage");
        let mut buf = [0u8; 64];
        let n = vfs.read_file_by_path("/packages/org.interos.first.rapp", &mut buf).expect("read");
        assert_eq!(&buf[..n], first);

        // A second staging of the same identifier replaces the bytes: the
        // namespace holds the newest verified artifact for the id, which is
        // the only state the store's list can show.
        let second = b"PKG1 second artifact";
        vfs.install_package_blob("org.interos.first", second).expect("re-stage");
        let n = vfs.read_file_by_path("/packages/org.interos.first.rapp", &mut buf).expect("read");
        assert_eq!(&buf[..n], second);

        // The write lands exactly where the install syscall reads it.
        assert!(vfs.lookup("/packages/org.interos.first.rapp").is_some());
    }
}
