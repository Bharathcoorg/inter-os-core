// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Virtual Filesystem (VFS) for sovereign userspace tasks (AArch64).
//!
//! Provides capability-governed hierarchical filesystem access without ambient authority.

extern crate alloc;
use crate::capability::{CapabilityTable, CapabilityType, Rights};
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;

pub const MAX_FD_PER_TASK: usize = 16;
pub const FILE_STAT_BYTES: usize = 96;
const MAX_PATH_BYTES: usize = 255;
const SNAPSHOT_BYTES: usize = 64 * 1024;
const MAX_SNAPSHOT_NODES: usize = 1024;

fn valid_path(path: &str) -> bool {
    path == "/" || (path.starts_with('/') && path.len() <= MAX_PATH_BYTES
        && !path.bytes().any(|b| b.is_ascii_control() || b == b'\\')
        && path[1..].split('/').all(|part| !part.is_empty() && part != "." && part != ".."))
}

fn protected_path(path: &str) -> bool {
    path == "/" || path == "/system" || path.starts_with("/system/")
        || path == "/dev" || path.starts_with("/dev/")
        || path.starts_with("/data/.vfs.")
}

/// App-facing write-block predicate: [`protected_path`] plus the boot-trust
/// carrier directory `/data/provision/` (see
/// `interos_kernel_core::boot_trust::{UPDATE_TRUST_PATH, PQ_ROOTS_PATH,
/// BOOT_METADATA_RECORD_PATH, BOOT_METADATA_ENVELOPE_PATH}`).
///
/// WHY this is a separate predicate and not an extension of
/// `protected_path`: `protected_path` does DOUBLE duty. It is the app-write
/// block (open/write/unlink/mkdir) AND the snapshot-decode validity gate
/// ([`decode_snapshot`] refuses any record whose path it covers). The
/// provisioning carrier lives under `/data/provision/` and MUST stay
/// decodable: `restore_persistent_snapshot` restores it from journal kind 4
/// before the boot-integrity gate reads it. Folding `/data/provision/` into
/// `protected_path` would make the decoder refuse the carrier, restore would
/// fail on every provisioning boot, and the gate would then see an absent
/// pair and silently stand down — a brick wrapped as a downgrade. So the two
/// concerns are separated: `protected_path` stays the decode-validity gate,
/// `app_write_protected` adds the carrier to the app-write block only.
///
/// WHAT this predicate does NOT block, deliberately:
/// - Reads of `/data/provision/` stay allowed: the carrier holds public keys
///   and metadata, not secrets, and the boot gate reads it through
///   [`Vfs::get_file_content`], which has no write check.
/// - [`Vfs::create_file`] is not gated by it: `create_file` is
///   kernel-internal (not reachable from any syscall — the syscall surface is
///   open/read/write/unlink/mkdir/close/sync/get_file_content) and is exactly
///   how the debug-console provisioning verbs persist the carrier, including
///   re-provision overwrites.
/// - [`Vfs::restore_persistent_snapshot`] is not gated by it: restore inserts
///   nodes directly into the node map, bypassing the checked public methods,
///   which is what keeps the carrier restorable.
fn app_write_protected(path: &str) -> bool {
    protected_path(path) || path == "/data/provision" || path.starts_with("/data/provision/")
}

/// Mandatory protected-read gate for read-only system files, mirroring the x86
/// kernel's `protected_read_gate` + `protected_read_check` pair in one call.
///
/// When a system-image Merkle root has been provisioned (see
/// [`Vfs::provision_protected_root`]), every read of a `ReadOnlySystem` object
/// must re-hash the WHOLE object to the digest recorded at creation, and that
/// recorded `(path, digest)` pair must be attested by the provisioned manifest.
/// A mismatch fails closed with -EIO; unauthenticated bytes are never served.
/// While no root is provisioned the platform reports integrity as NOT
/// IMPLEMENTED, so this gate is inert and never fabricates.
///
/// WHY the whole object and not the requested slice: the attested digest covers
/// the whole object, so a slice of a tampered object must not be served on the
/// strength of an untouched prefix. WHY there is no block-backed branch (the
/// x86 gate has one): every AArch64 VFS object is in-memory; this VFS has no
/// block-backed protected object to refuse, and saying so is more honest than
/// carrying a branch that can never fire.
fn protected_read_gate(node: &VfsNode) -> Result<(), i64> {
    if node.file_type == 2 /* ReadOnlySystem */
        && interos_kernel_core::storage::verified::provisioned_root().is_some()
    {
        interos_kernel_core::storage::verified::verify_protected_read(
            &node.path,
            &node.sha256_digest,
            &node.data,
        )
        .map_err(|_| -5i64)?; // -EIO: integrity refusal, fail closed
    }
    Ok(())
}

/// Validate the entire journal record before changing the namespace.
fn decode_snapshot(buf: &[u8]) -> Result<Vec<(&str, bool, &[u8])>, i64> {
    if buf.len() < 6 || buf.len() > SNAPSHOT_BYTES || &buf[..4] != b"DTA1" {
        return Err(-5);
    }
    let count = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    if count > MAX_SNAPSHOT_NODES { return Err(-5); }
    let mut records: Vec<(&str, bool, &[u8])> = Vec::new();
    let mut pos = 6usize;
    for _ in 0..count {
        let header = buf.get(pos..pos + 2).ok_or(-5i64)?;
        let plen = u16::from_le_bytes([header[0], header[1]]) as usize;
        pos += 2;
        let path = core::str::from_utf8(buf.get(pos..pos + plen).ok_or(-5i64)?)
            .map_err(|_| -5i64)?;
        if !valid_path(path) || !Vfs::is_persistent_path(path) || protected_path(path) {
            return Err(-5);
        }
        pos += plen;
        let raw = u32::from_le_bytes(buf.get(pos..pos + 4).ok_or(-5i64)?
            .try_into().map_err(|_| -5i64)?);
        pos += 4;
        let is_dir = raw & 0x2000_0000 != 0;
        let dlen = (raw & 0x1fff_ffff) as usize;
        if raw & 0xc000_0000 != 0 || (is_dir && dlen != 0) {
            return Err(-5);
        }
        let bytes = buf.get(pos..pos + dlen).ok_or(-5i64)?;
        pos += dlen;
        for &(old, old_dir, _) in &records {
            let child_of_old = path.strip_prefix(old).is_some_and(|tail| tail.starts_with('/'));
            let old_child_of_new = old.strip_prefix(path).is_some_and(|tail| tail.starts_with('/'));
            if old == path || (child_of_old && !old_dir) || (old_child_of_new && !is_dir) {
                return Err(-5);
            }
        }
        records.push((path, is_dir, bytes));
    }
    if pos != buf.len() { return Err(-5); }
    Ok(records)
}

#[derive(Clone)]
pub struct VfsNode {
    pub inode: u64,
    pub path: String,
    pub data: Vec<u8>,
    pub is_dir: bool,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub mtime: u64,
    pub file_type: u32, // 1=RegularFile, 2=ReadOnlySystem, 3=Directory, 4=DeviceNode
    pub read_only: bool,
    /// SHA-256 of the object's content recorded at creation, for the
    /// protected-read gate. Only `ReadOnlySystem` objects (file_type 2) carry a
    /// recorded digest; every other node type holds all-zero bytes and is never
    /// gated. Mirrors the x86 inode's `sha256_digest`: the gate attests THIS
    /// recorded value against the provisioned manifest and re-hashes the data
    /// against it, so tampered content cannot ride on an attested name.
    pub sha256_digest: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct OpenFile {
    pub inode: u64,
    pub offset: usize,
    pub is_write: bool,
    pub is_read: bool,
}

// Internal VFS tags are not the public FsStat wire tags.
fn stat_file_type(tag: u32) -> Result<u32, i64> {
    match tag {
        1 => Ok(0), // regular
        2 => Ok(2), // read-only system
        3 => Ok(1), // directory
        4 => Ok(3), // device
        _ => Err(-22),
    }
}

pub struct Vfs {
    nodes: BTreeMap<String, VfsNode>,
    next_inode: u64,
    descriptors: BTreeMap<u32, BTreeMap<u32, OpenFile>>,
    next_fd: BTreeMap<u32, u32>,
}

impl Vfs {
    pub const fn empty() -> Self {
        Self {
            nodes: BTreeMap::new(),
            next_inode: 1,
            descriptors: BTreeMap::new(),
            next_fd: BTreeMap::new(),
        }
    }

    pub fn new() -> Self {
        let mut vfs = Self::empty();
        vfs.init_defaults();
        vfs
    }

    pub fn ensure_initialized(&mut self) {
        if self.nodes.is_empty() {
            self.init_defaults();
            if interos_kernel_core::storage::persistent::is_block_device_bound() {
                self.restore_persistent_snapshot();
            }
        }
    }

    fn init_defaults(&mut self) {
        self.mkdir_internal("/");
        self.mkdir_internal("/system");
        self.mkdir_internal("/system/bin");
        self.mkdir_internal("/system/etc");
        self.mkdir_internal("/packages");
        self.mkdir_internal("/data");
        self.mkdir_internal("/data/models");
        self.mkdir_internal("/storage");
        self.mkdir_internal("/storage/shared");
        self.mkdir_internal("/tmp");
        self.mkdir_internal("/dev");

        self.add_system_file(
            "/system/etc/os-release",
            b"NAME=\"InterOS\"\nVERSION=\"1.0\"\nID=interos\n",
        );
        self.add_system_file("/system/etc/hostname", b"interos-phone\n");

        self.add_package_file(
            "/packages/org.interos.calculator.rapp",
            b"RAPP\x02\x00\x00\x00org.interos.calculator\x001.0.0\x00",
        );
        self.add_package_file(
            "/packages/org.interos.settings.rapp",
            b"RAPP\x02\x00\x00\x00org.interos.settings\x001.0.0\x00",
        );
        self.add_package_file(
            "/packages/org.interos.notes.rapp",
            b"RAPP\x02\x00\x00\x00org.interos.notes\x001.0.0\x00",
        );
        self.add_package_file(
            "/packages/org.interos.browser.rapp",
            b"RAPP\x02\x00\x00\x00org.interos.browser\x001.0.0\x00",
        );
        self.add_package_file(
            "/packages/org.interos.file_manager.rapp",
            b"RAPP\x02\x00\x00\x00org.interos.file_manager\x001.0.0\x00",
        );
    }

    fn mkdir_internal(&mut self, path: &str) {
        let inode = self.next_inode;
        self.next_inode += 1;
        self.nodes.insert(
            path.to_string(),
            VfsNode {
                inode,
                path: path.to_string(),
                data: Vec::new(),
                is_dir: true,
                uid: 0,
                gid: 0,
                mode: 0o755,
                mtime: 0,
                file_type: 3, // Directory
                read_only: false,
                sha256_digest: [0u8; 32],
            },
        );
    }

    fn add_system_file(&mut self, path: &str, content: &[u8]) {
        let inode = self.next_inode;
        self.next_inode += 1;
        self.nodes.insert(
            path.to_string(),
            VfsNode {
                inode,
                path: path.to_string(),
                data: content.to_vec(),
                is_dir: false,
                uid: 0,
                gid: 0,
                mode: 0o644,
                mtime: 0,
                file_type: 2, // ReadOnlySystem
                read_only: true,
                // The recorded digest is computed from the kernel's own embedded
                // content at creation; the boot provisioning arms the manifest
                // over exactly these (path, digest) pairs.
                sha256_digest: crate::crypto::sha256(content),
            },
        );
    }

    fn add_package_file(&mut self, path: &str, content: &[u8]) {
        let inode = self.next_inode;
        self.next_inode += 1;
        self.nodes.insert(
            path.to_string(),
            VfsNode {
                inode,
                path: path.to_string(),
                data: content.to_vec(),
                is_dir: false,
                uid: 0,
                gid: 0,
                mode: 0o644,
                mtime: 0,
                file_type: 1, // RegularFile
                read_only: true,
                sha256_digest: [0u8; 32],
            },
        );
    }

    pub fn open(
        &mut self,
        task_id: u32,
        path: &str,
        rights: u32,
        caps: &CapabilityTable,
    ) -> Result<u32, i64> {
        self.ensure_initialized();
        if !valid_path(path) || rights == 0 || rights & !3 != 0 { return Err(-22); }
        let is_write = (rights & 2) != 0;
        let is_read = (rights & 1) != 0;
        if is_write && app_write_protected(path) { return Err(-30); }
        if self.descriptors.get(&task_id).is_some_and(|fds| fds.len() >= MAX_FD_PER_TASK) {
            return Err(-24);
        }
        let fd = self.next_fd.get(&task_id).copied().unwrap_or(3);
        let next_fd = fd.checked_add(1).ok_or(-24i64)?;
        if self.descriptors.get(&task_id).is_some_and(|fds| fds.contains_key(&fd)) {
            return Err(-24);
        }
        if is_write {
            if caps
                .check(CapabilityType::FileSystemWrite, Rights::WRITE)
                .is_err()
            {
                return Err(-13); // -EACCES
            }
        } else {
            if caps
                .check(CapabilityType::FileSystemRead, Rights::READ)
                .is_err()
                && caps
                    .check(CapabilityType::FileSystemWrite, Rights::READ)
                    .is_err()
            {
                return Err(-13); // -EACCES
            }
        }

        let inode = if let Some(n) = self.nodes.get(path) {
            if n.is_dir {
                return Err(-21); // -EISDIR
            }
            if is_write && n.read_only {
                return Err(-30); // -EROFS
            }
            n.inode
        } else {
            if is_write {
                self.validate_parent_dirs(path)?;
                self.ensure_parents(path);
                let inode = self.next_inode;
                self.next_inode = inode.checked_add(1).ok_or(-28i64)?;
                let new_node = VfsNode {
                    inode,
                    path: path.to_string(),
                    data: Vec::new(),
                    is_dir: false,
                    uid: task_id,
                    gid: 0,
                    mode: 0o644,
                    mtime: 0,
                    file_type: 1,
                    read_only: false,
                    sha256_digest: [0u8; 32],
                };
                self.nodes.insert(path.to_string(), new_node);
                inode
            } else {
                return Err(-2); // -ENOENT
            }
        };

        self.next_fd.insert(task_id, next_fd);
        self.descriptors.entry(task_id).or_insert_with(BTreeMap::new).insert(fd, OpenFile {
            inode, offset: 0, is_write, is_read,
        });
        Ok(fd)
    }

    pub fn read(
        &mut self,
        task_id: u32,
        fd: u32,
        buf: &mut [u8],
        caps: &CapabilityTable,
    ) -> Result<usize, i64> {
        if caps
            .check(CapabilityType::FileSystemRead, Rights::READ)
            .is_err()
            && caps
                .check(CapabilityType::FileSystemWrite, Rights::READ)
                .is_err()
        {
            return Err(-13); // -EACCES
        }
        let task_fds = self.descriptors.get_mut(&task_id).ok_or(-9i64)?;
        let open_file = task_fds.get_mut(&fd).ok_or(-9i64)?;
        if !open_file.is_read { return Err(-9); }
        let inode = open_file.inode;
        let offset = open_file.offset;

        let node = self
            .nodes
            .values()
            .find(|n| n.inode == inode)
            .ok_or(-2i64)?;
        protected_read_gate(node)?;
        if offset >= node.data.len() {
            return Ok(0);
        }
        let avail = &node.data[offset..];
        let to_copy = avail.len().min(buf.len());
        buf[..to_copy].copy_from_slice(&avail[..to_copy]);
        open_file.offset += to_copy;
        Ok(to_copy)
    }

    pub fn read_at(
        &mut self,
        task_id: u32,
        fd: u32,
        offset: usize,
        buf: &mut [u8],
        caps: &CapabilityTable,
    ) -> Result<usize, i64> {
        if caps
            .check(CapabilityType::FileSystemRead, Rights::READ)
            .is_err()
            && caps
                .check(CapabilityType::FileSystemWrite, Rights::READ)
                .is_err()
        {
            return Err(-13); // -EACCES
        }
        let task_fds = self.descriptors.get(&task_id).ok_or(-9i64)?;
        let open_file = task_fds.get(&fd).ok_or(-9i64)?;
        if !open_file.is_read { return Err(-9); }
        let inode = open_file.inode;

        let node = self
            .nodes
            .values()
            .find(|n| n.inode == inode)
            .ok_or(-2i64)?;
        protected_read_gate(node)?;
        if offset >= node.data.len() {
            return Ok(0);
        }
        let avail = &node.data[offset..];
        let to_copy = avail.len().min(buf.len());
        buf[..to_copy].copy_from_slice(&avail[..to_copy]);
        Ok(to_copy)
    }

    pub fn write(
        &mut self,
        task_id: u32,
        fd: u32,
        buf: &[u8],
        caps: &CapabilityTable,
    ) -> Result<usize, i64> {
        if caps
            .check(CapabilityType::FileSystemWrite, Rights::WRITE)
            .is_err()
        {
            return Err(-13); // -EACCES
        }
        let task_fds = self.descriptors.get_mut(&task_id).ok_or(-9i64)?;
        let open_file = task_fds.get_mut(&fd).ok_or(-9i64)?;
        if !open_file.is_write {
            return Err(-9); // -EBADF
        }
        let inode = open_file.inode;
        let offset = open_file.offset;

        let node = self
            .nodes
            .values_mut()
            .find(|n| n.inode == inode)
            .ok_or(-2i64)?;
        // Defense in depth: the open() gate already refuses a write descriptor
        // on an app-write-protected path, but the write itself resolves the
        // node by inode, so re-check the resolved node's path here. A carrier
        // node is never mutated through this channel even if a descriptor
        // ever pointed at one.
        if app_write_protected(&node.path) {
            return Err(-30); // -EROFS
        }
        if node.read_only {
            return Err(-30); // -EROFS
        }
        let end = offset.checked_add(buf.len()).ok_or(-27i64)?;
        if end > SNAPSHOT_BYTES { return Err(-27); }
        if end > node.data.len() {
            node.data.try_reserve(end - node.data.len()).map_err(|_| -12i64)?;
            node.data.resize(end, 0);
        }
        node.data[offset..end].copy_from_slice(buf);
        open_file.offset = end;
        Ok(buf.len())
    }

    pub fn close(&mut self, task_id: u32, fd: u32) -> Result<(), i64> {
        let task_fds = self.descriptors.get_mut(&task_id).ok_or(-9i64)?;
        let open_file = task_fds.remove(&fd).ok_or(-9i64)?;
        if task_fds.is_empty() { self.descriptors.remove(&task_id); }
        if open_file.is_write {
            self.sync()?;
        }
        Ok(())
    }

    /// Drop file handles and descriptor state after the task has stopped.
    pub fn cleanup_task(&mut self, task_id: u32) {
        self.descriptors.remove(&task_id);
        self.next_fd.remove(&task_id);
    }

    fn validate_parent_dirs(&self, path: &str) -> Result<(), i64> {
        for (idx, _) in path.match_indices('/').skip(1) {
            if self.nodes.get(&path[..idx]).is_some_and(|node| !node.is_dir) {
                return Err(-20);
            }
        }
        Ok(())
    }

    pub fn is_persistent_path(path: &str) -> bool {
        (path.starts_with("/data/") || path.starts_with("/user/") || path.starts_with("/storage/"))
            && !path.starts_with("/data/.vfs.")
    }

    pub fn ensure_parents(&mut self, path: &str) {
        let mut idx = 0;
        let bytes = path.as_bytes();
        while idx < bytes.len() {
            if bytes[idx] == b'/' && idx > 0 {
                let parent = &path[..idx];
                if !self.nodes.contains_key(parent) {
                    self.mkdir_internal(parent);
                }
            }
            idx += 1;
        }
    }

    pub fn create_file(&mut self, path: &str, content: &[u8], read_only: bool) -> Result<u64, i64> {
        self.ensure_initialized();
        if !valid_path(path) || path == "/" { return Err(-22); }
        if content.len() > SNAPSHOT_BYTES && !read_only { return Err(-27); }
        if self.nodes.get(path).is_some_and(|node| node.read_only || node.is_dir) {
            return Err(-30);
        }
        self.validate_parent_dirs(path)?;
        self.ensure_parents(path);
        let inode = self.next_inode;
        self.next_inode += 1;
        self.nodes.insert(
            path.to_string(),
            VfsNode {
                inode,
                path: path.to_string(),
                data: content.to_vec(),
                is_dir: false,
                uid: 0,
                gid: 0,
                mode: if read_only { 0o444 } else { 0o644 },
                mtime: 0,
                file_type: 1,
                read_only,
                sha256_digest: [0u8; 32],
            },
        );
        if Self::is_persistent_path(path) {
            self.sync()?;
        }
        Ok(inode)
    }

    pub fn mkdir(&mut self, path: &str, caps: &CapabilityTable) -> Result<u64, i64> {
        self.ensure_initialized();
        if !valid_path(path) { return Err(-22); }
        if app_write_protected(path) { return Err(-30); }
        self.validate_parent_dirs(path)?;
        if caps
            .check(CapabilityType::FileSystemWrite, Rights::WRITE)
            .is_err()
        {
            return Err(-13); // -EACCES
        }
        if self.nodes.contains_key(path) {
            return Err(-17); // -EEXIST
        }
        self.ensure_parents(path);
        let inode = self.next_inode;
        self.next_inode += 1;
        self.nodes.insert(
            path.to_string(),
            VfsNode {
                inode,
                path: path.to_string(),
                data: Vec::new(),
                is_dir: true,
                uid: 0,
                gid: 0,
                mode: 0o755,
                mtime: 0,
                file_type: 3,
                read_only: false,
                sha256_digest: [0u8; 32],
            },
        );
        if Self::is_persistent_path(path) {
            self.sync()?;
        }
        Ok(inode)
    }

    pub fn unlink(&mut self, path: &str, caps: &CapabilityTable) -> Result<(), i64> {
        self.ensure_initialized();
        if !valid_path(path) { return Err(-22); }
        if app_write_protected(path) { return Err(-30); }
        if caps
            .check(CapabilityType::FileSystemWrite, Rights::WRITE)
            .is_err()
        {
            return Err(-13); // -EACCES
        }
        let node = self.nodes.get(path).ok_or(-2i64)?;
        if node.read_only {
            return Err(-30); // -EROFS
        }
        if node.is_dir {
            return Err(-21); // -EISDIR
        }
        self.nodes.remove(path);
        if Self::is_persistent_path(path) {
            self.sync()?;
        }
        Ok(())
    }

    pub fn stat(
        &mut self,
        path: &str,
        out: &mut [u8],
        caps: &CapabilityTable,
    ) -> Result<usize, i64> {
        self.ensure_initialized();
        let path = if path == "/" { path } else { path.trim_end_matches('/') };
        if !valid_path(path) { return Err(-22); }
        if caps
            .check(CapabilityType::FileSystemRead, Rights::READ)
            .is_err()
            && caps
                .check(CapabilityType::FileSystemWrite, Rights::READ)
                .is_err()
        {
            return Err(-13); // -EACCES
        }
        if out.len() < FILE_STAT_BYTES {
            return Err(-22); // -EINVAL
        }
        let node = self.nodes.get(path).ok_or(-2i64)?;

        out.fill(0);
        out[0..8].copy_from_slice(&node.inode.to_le_bytes());
        out[8..12].copy_from_slice(&node.uid.to_le_bytes());
        out[12..16].copy_from_slice(&node.gid.to_le_bytes());
        out[16..18].copy_from_slice(&node.mode.to_le_bytes());
        out[18..20].copy_from_slice(&1u16.to_le_bytes()); // nlink
        out[20..28].copy_from_slice(&node.mtime.to_le_bytes()); // atime
        out[28..36].copy_from_slice(&node.mtime.to_le_bytes()); // mtime
        out[36..44].copy_from_slice(&node.mtime.to_le_bytes()); // ctime
        out[44..48].copy_from_slice(&stat_file_type(node.file_type)?.to_le_bytes());
        out[48] = if node.read_only { 1 } else { 0 };
        out[88..96].copy_from_slice(&(node.data.len() as u64).to_le_bytes());
        Ok(FILE_STAT_BYTES)
    }

    pub fn list(
        &mut self,
        path: &str,
        out: &mut [u8],
        caps: &CapabilityTable,
    ) -> Result<usize, i64> {
        self.ensure_initialized();
        let path = if path == "/" { path } else { path.trim_end_matches('/') };
        if !valid_path(path) { return Err(-22); }
        if caps
            .check(CapabilityType::FileSystemRead, Rights::READ)
            .is_err()
            && caps
                .check(CapabilityType::FileSystemWrite, Rights::READ)
                .is_err()
        {
            return Err(-13); // -EACCES
        }
        if !self.nodes.get(path).ok_or(-2i64)?.is_dir { return Err(-20); }
        let mut prefix = path.to_string();
        if !prefix.ends_with('/') {
            prefix.push('/');
        }

        let mut written = 0usize;
        for (node_path, _) in &self.nodes {
            if node_path.starts_with(&prefix) && node_path != path {
                let sub = &node_path[prefix.len()..];
                if !sub.contains('/') || (sub.ends_with('/') && sub.matches('/').count() == 1) {
                    let entry_bytes = sub.trim_end_matches('/').as_bytes();
                    if written + entry_bytes.len() + 1 <= out.len() {
                        out[written..written + entry_bytes.len()].copy_from_slice(entry_bytes);
                        written += entry_bytes.len();
                        out[written] = b'\n';
                        written += 1;
                    }
                }
            }
        }
        Ok(written)
    }

    pub fn sync(&self) -> Result<(), i64> {
        if !interos_kernel_core::storage::persistent::is_block_device_bound() {
            return Ok(());
        }
        let mut buf = alloc::vec![0u8; 64 * 1024];
        buf[0..4].copy_from_slice(b"DTA1");
        let mut pos = 6usize;
        let mut count = 0u16;

        for (path, node) in &self.nodes {
            if node.read_only || !Self::is_persistent_path(path) {
                continue;
            }
            let p_bytes = path.as_bytes();
            if !valid_path(path) || count as usize >= MAX_SNAPSHOT_NODES {
                return Err(-28);
            }
            let is_dir = node.is_dir;
            let d_len = if is_dir { 0 } else { node.data.len() };
            let marked_len = (d_len as u32) | if is_dir { 0x2000_0000 } else { 0 };
            if d_len > SNAPSHOT_BYTES || pos + 2 + p_bytes.len() + 4 + d_len > buf.len() {
                // Keep the previous complete generation; never commit a prefix.
                return Err(-28);
            }
            buf[pos..pos + 2].copy_from_slice(&(p_bytes.len() as u16).to_le_bytes());
            pos += 2;
            buf[pos..pos + p_bytes.len()].copy_from_slice(p_bytes);
            pos += p_bytes.len();
            buf[pos..pos + 4].copy_from_slice(&marked_len.to_le_bytes());
            pos += 4;
            if !is_dir && d_len > 0 {
                buf[pos..pos + d_len].copy_from_slice(&node.data);
                pos += d_len;
            }
            count = count.saturating_add(1);
        }
        buf[4..6].copy_from_slice(&count.to_le_bytes());
        match interos_kernel_core::storage::persistent::commit_kind(&buf[..pos], 4) {
            Ok(gen) => {
                crate::kprintln!(
                    "[VFS] Persisted {} nodes ({} bytes) to journal generation {}.",
                    count,
                    pos,
                    gen
                );
                Ok(())
            }
            Err(_) => Err(-5), // -EIO
        }
    }

    pub fn restore_persistent_snapshot(&mut self) {
        self.ensure_initialized();
        if !interos_kernel_core::storage::persistent::is_block_device_bound() {
            return;
        }
        let mut buf = alloc::vec![0u8; 64 * 1024];
        let (gen, len) =
            match interos_kernel_core::storage::persistent::load_latest_kind(&mut buf, 4) {
                Ok(Some(res)) => res,
                Ok(None) => {
                    crate::kprintln!("[VFS RESTORE] No persistent snapshot found in journal.");
                    return;
                }
                Err(err) => {
                    crate::kprintln!("[VFS RESTORE] Failed to load snapshot: {:?}", err);
                    return;
                }
            };
        let records = match buf.get(..len).ok_or(-5i64).and_then(decode_snapshot) {
            Ok(records) => records,
            Err(_) => {
                crate::kprintln!("[VFS RESTORE] Refused malformed snapshot generation {}.", gen);
                return;
            }
        };
        // Preflight conflicts with existing platform nodes, including parents.
        if records.iter().any(|(path, is_dir, _)| {
            self.validate_parent_dirs(path).is_err()
                || self.nodes.get(*path).is_some_and(|n| n.read_only || n.is_dir != *is_dir)
        }) {
            crate::kprintln!("[VFS RESTORE] Refused conflicting snapshot generation {}.", gen);
            return;
        }
        let mut restored = 0usize;
        for (path, is_dir, file_bytes) in records {
            self.ensure_parents(path);
            if is_dir {
                if !self.nodes.contains_key(path) { self.mkdir_internal(path); }
            } else {
                let inode = self.next_inode;
                self.next_inode += 1;
                self.nodes.insert(path.to_string(), VfsNode {
                    inode, path: path.to_string(), data: file_bytes.to_vec(),
                    is_dir: false, uid: 0, gid: 0, mode: 0o644,
                    mtime: 0, file_type: 1, read_only: false,
                    sha256_digest: [0u8; 32],
                });
            }
            restored += 1;
        }
        crate::kprintln!(
            "[VFS RESTORE] Restored {} persistent nodes from journal generation {} ({} bytes).",
            restored,
            gen,
            len
        );
    }

    pub fn get_file_content(&mut self, path: &str) -> Option<Vec<u8>> {
        self.ensure_initialized();
        let node = self.nodes.get(path)?;
        if node.is_dir {
            return None;
        }
        // Fail closed on an integrity refusal: this channel carries no error
        // code, so an unauthenticated protected object is not served at all
        // (the refusal itself is still counted and reported by the verified
        // module). The authoritative gates are the descriptor read paths.
        if protected_read_gate(node).is_err() {
            return None;
        }
        Some(node.data.clone())
    }

    /// Provisions the protected-storage trust anchor from this VFS's own
    /// read-only system inventory, mirroring the x86 boot path.
    ///
    /// WHY this is an authorized source and not first-writer enrollment: the
    /// entries are the read-only system inodes the kernel itself built from its
    /// own embedded constants (`init_defaults`). The anchor is recomputed
    /// deterministically from that inventory each boot, so an attacker who can
    /// only write the data partition cannot change it. The trust anchor is the
    /// kernel image (software-trusted), NOT a disk-supplied value and NOT
    /// hardware secure boot.
    ///
    /// WHY only `ReadOnlySystem` objects: they are the protected system
    /// objects the gate enforces; package files and user data are not part of
    /// the system-image inventory. An empty inventory leaves the chain inert
    /// (`Err`), and the boot path then reports NOT IMPLEMENTED rather than
    /// fabricating a root.
    ///
    /// Returns the number of authenticated system objects armed.
    pub fn provision_protected_root(
        &self,
    ) -> Result<usize, interos_kernel_core::storage::verified::StorageError> {
        let mut entries: Vec<(String, [u8; 32])> = Vec::new();
        for node in self.nodes.values() {
            if node.file_type == 2 /* ReadOnlySystem */ {
                entries.push((node.path.clone(), node.sha256_digest));
            }
        }
        let refs: Vec<(&str, [u8; 32])> =
            entries.iter().map(|(p, d)| (p.as_str(), *d)).collect();
        interos_kernel_core::storage::verified::provision_from_inventory(&refs)?;
        Ok(refs.len())
    }

    /// The read-only system inventory as `(path, sha256)` pairs, in the
    /// nodes' own order — the same inventory `provision_protected_root`
    /// arms, exposed so the boot-integrity gate can bind a signed record's
    /// inventory digest against what this kernel image actually carries.
    pub fn protected_inventory(&self) -> Vec<(String, [u8; 32])> {
        let mut entries: Vec<(String, [u8; 32])> = Vec::new();
        for node in self.nodes.values() {
            if node.file_type == 2 /* ReadOnlySystem */ {
                entries.push((node.path.clone(), node.sha256_digest));
            }
        }
        entries
    }
}

pub static GLOBAL_VFS: Mutex<Vfs> = Mutex::new(Vfs::empty());

#[cfg(test)]
mod tests {
    use super::*;

    fn record(buf: &mut Vec<u8>, path: &str, data: &[u8]) {
        buf.extend_from_slice(&(path.len() as u16).to_le_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
    }

    #[test]
    fn rejects_incomplete_duplicate_and_conflicting_snapshots() {
        let mut bytes = b"DTA1\x02\x00".to_vec();
        record(&mut bytes, "/data/a", b"one");
        assert!(decode_snapshot(&bytes).is_err());
        record(&mut bytes, "/data/a/b", b"two");
        assert!(decode_snapshot(&bytes).is_err());
        let mut bytes = b"DTA1\x02\x00".to_vec();
        record(&mut bytes, "/data/a", b"one");
        record(&mut bytes, "/data/a", b"two");
        assert!(decode_snapshot(&bytes).is_err());
        let mut bytes = b"DTA1\x01\x00".to_vec();
        record(&mut bytes, "/data/a", b"one");
        assert_eq!(decode_snapshot(&bytes).unwrap(), alloc::vec![("/data/a", false, &b"one"[..])]);
        bytes.push(0);
        assert!(decode_snapshot(&bytes).is_err());
    }

    #[test]
    fn write_only_descriptor_cannot_be_used_for_read_or_read_at() {
        let mut vfs = Vfs::empty();
        let mut caps = CapabilityTable::new();
        // Fresh one-grant table: far below MAX_CAPS, so a refusal is a bug.
        caps.mint(CapabilityType::FileSystemRead, Rights::READ, None)
            .expect("fresh table cannot reach MAX_CAPS");
        vfs.descriptors.entry(7).or_default().insert(41, OpenFile {
            inode: 1, offset: 0, is_write: true, is_read: false,
        });
        let mut bytes = [0u8; 4];
        assert_eq!(vfs.read(7, 41, &mut bytes, &caps), Err(-9));
        assert_eq!(vfs.read_at(7, 41, 0, &mut bytes, &caps), Err(-9));
    }

    #[test]
    fn stat_tags_match_the_sdk_abi() {
        assert_eq!(stat_file_type(1), Ok(0));
        assert_eq!(stat_file_type(2), Ok(2));
        assert_eq!(stat_file_type(3), Ok(1));
        assert_eq!(stat_file_type(4), Ok(3));
        assert_eq!(stat_file_type(0), Err(-22));
    }

    // ---------------------------------------------------------------------
    // Boot-trust carrier protection (G1/F1).
    //
    // HOST-RUNNABILITY NOTE: these tests live in the aarch64 kernel's bin
    // target, whose test harness cannot be CODE-GENERATED on an x86/ARM host
    // (the crate's aarch64 inline assembly fails to assemble for the host
    // target), so `cargo test` cannot execute them here. They are type-checked
    // on the host with `cargo check --tests --manifest-path
    // kernel-aarch64/Cargo.toml` and are the in-guest specification of the
    // carrier contract. The host-runnable static contract for the same wiring
    // is tests/test_boot_carrier_protection.py.
    // ---------------------------------------------------------------------

    #[test]
    fn app_write_block_covers_the_carrier_and_nothing_else_under_data() {
        // The carrier container and every carrier file are app-write blocked.
        assert!(app_write_protected("/data/provision"));
        assert!(app_write_protected("/data/provision/"));
        assert!(app_write_protected("/data/provision/update.trust"));
        assert!(app_write_protected("/data/provision/update.pqroots"));
        assert!(app_write_protected("/data/provision/boot.metadata"));
        assert!(app_write_protected("/data/provision/boot.metadata.env"));
        // The original protected surface is still covered.
        assert!(app_write_protected("/"));
        assert!(app_write_protected("/system/etc/new"));
        assert!(app_write_protected("/dev/null"));
        assert!(app_write_protected("/data/.vfs.journal"));
        // Everything else under /data/ stays writable for apps: the protection
        // is specific to the carrier, not to all of /data/.
        assert!(!app_write_protected("/data"));
        assert!(!app_write_protected("/data/app/notes.txt"));
        assert!(!app_write_protected("/data/models/model.bin"));
        assert!(!app_write_protected("/data/provisional"));
        assert!(!app_write_protected("/data/provisionx/evil"));
        assert!(!app_write_protected("/storage/shared/file"));
        assert!(!app_write_protected("/user/notes"));
    }

    #[test]
    fn snapshot_decoder_still_accepts_the_boot_trust_carrier() {
        // THE BRICKING GUARD: protected_path() is the snapshot-decode
        // validity gate. It must NOT cover /data/provision/, or
        // restore_persistent_snapshot would refuse the carrier generation and
        // every provisioning boot would lose its roots and metadata pair --
        // the gate would then classify the pair as Absent and silently stand
        // down (BootGateAction::Continue), a downgrade wrapped as a boot.
        // Restore itself inserts nodes directly into the node map (it cannot
        // run in these tests: it needs a bound block device), so the decode
        // gate is the part that can silently brick, and it is the part pinned
        // here.
        assert!(!protected_path("/data/provision"));
        assert!(!protected_path("/data/provision/update.trust"));
        assert!(!protected_path("/data/provision/boot.metadata"));
        assert!(!protected_path("/data/provision/boot.metadata.env"));

        // Carrier file records decode.
        let mut bytes = b"DTA1\x02\x00".to_vec();
        record(&mut bytes, "/data/provision/update.trust", b"UTK1-carrier");
        record(&mut bytes, "/data/provision/boot.metadata", b"record-bytes");
        let records = decode_snapshot(&bytes).expect("carrier snapshot must decode");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0, "/data/provision/update.trust");
        assert_eq!(records[0].2, b"UTK1-carrier");
        assert_eq!(records[1].0, "/data/provision/boot.metadata");

        // The carrier container as a directory record (0x2000_0000 dir bit,
        // zero payload) decodes too.
        let mut bytes = b"DTA1\x01\x00".to_vec();
        let path = "/data/provision";
        bytes.extend_from_slice(&(path.len() as u16).to_le_bytes());
        bytes.extend_from_slice(path.as_bytes());
        bytes.extend_from_slice(&0x2000_0000u32.to_le_bytes());
        let records = decode_snapshot(&bytes).expect("carrier dir record must decode");
        assert_eq!(records.len(), 1);
        assert!(records[0].1, "dir bit must survive the round trip");
    }

    #[test]
    fn app_context_cannot_open_write_unlink_or_mkdir_the_carrier() {
        let mut vfs = Vfs::empty();
        vfs.init_defaults();
        let mut caps = CapabilityTable::new();
        // A full-privilege app: FileSystemWrite. Every refusal below must be
        // the carrier rule, never a missing capability.
        caps.mint(CapabilityType::FileSystemWrite, Rights::WRITE, None)
            .expect("fresh table cannot reach MAX_CAPS");

        // A carrier node exactly as the provisioning verbs leave it.
        vfs.create_file("/data/provision/update.trust", b"UTK1-bytes", false)
            .expect("kernel provisioning create_file must succeed");

        // open(WRITE) on an existing carrier node: refused, no fd.
        assert_eq!(
            vfs.open(7, "/data/provision/update.trust", 2, &caps),
            Err(-30)
        );
        // open(WRITE) creating a NEW node under the carrier: refused, and no
        // node is created (the check precedes node insertion).
        assert_eq!(vfs.open(7, "/data/provision/evil", 2, &caps), Err(-30));
        assert!(!vfs.nodes.contains_key("/data/provision/evil"));
        // unlink of the carrier pair member: refused, node survives.
        assert_eq!(vfs.unlink("/data/provision/update.trust", &caps), Err(-30));
        assert!(vfs.nodes.contains_key("/data/provision/update.trust"));
        // unlink of the container directory itself: refused.
        assert_eq!(vfs.unlink("/data/provision", &caps), Err(-30));
        // mkdir under the carrier: refused.
        assert_eq!(vfs.mkdir("/data/provision/x", &caps), Err(-30));
        assert!(!vfs.nodes.contains_key("/data/provision/x"));
        // Defense in depth: even a forged write descriptor resolved by inode
        // cannot mutate the carrier through write().
        let inode = vfs.nodes["/data/provision/update.trust"].inode;
        vfs.descriptors.entry(7).or_default().insert(41, OpenFile {
            inode, offset: 0, is_write: true, is_read: false,
        });
        assert_eq!(vfs.write(7, 41, b"tamper", &caps), Err(-30));
        assert_eq!(&vfs.nodes["/data/provision/update.trust"].data, b"UTK1-bytes");
    }

    #[test]
    fn provisioning_create_file_and_app_storage_writes_both_still_work() {
        let mut vfs = Vfs::empty();
        vfs.init_defaults();
        let mut caps = CapabilityTable::new();
        caps.mint(CapabilityType::FileSystemWrite, Rights::WRITE, None)
            .expect("fresh table cannot reach MAX_CAPS");

        // Positive control: the app's own /data/ tree stays writable. The
        // carrier rule is specific to /data/provision/, not to all of /data/.
        let fd = vfs
            .open(7, "/data/app/notes.txt", 2, &caps)
            .expect("app storage must stay writable for a FileSystemWrite app");
        assert_eq!(vfs.write(7, fd, b"hello", &caps), Ok(5));
        assert_eq!(vfs.unlink("/data/app/notes.txt", &caps), Ok(()));

        // Kernel-internal provisioning: create_file is not syscall-exposed and
        // must keep working for the carrier, including a re-provision
        // overwrite of an existing writable carrier node.
        assert!(vfs
            .create_file("/data/provision/update.trust", b"generation-1", false)
            .is_ok());
        assert!(vfs
            .create_file("/data/provision/update.trust", b"generation-2", false)
            .is_ok());
        assert_eq!(&vfs.nodes["/data/provision/update.trust"].data, b"generation-2");
        assert!(vfs
            .create_file("/data/provision/boot.metadata.env", b"envelope", false)
            .is_ok());

        // Reads of the carrier stay allowed: it holds public keys and
        // metadata, not secrets, and the boot gate reads it through
        // get_file_content, which has no write check.
        assert_eq!(
            vfs.get_file_content("/data/provision/update.trust").as_deref(),
            Some(&b"generation-2"[..])
        );
    }

    #[test]
    fn validates_canonical_paths_and_cleans_task_descriptors() {
        for path in ["relative", "/data/../system", "/data//a", "/data/./a", "/data/a\n"] {
            assert!(!valid_path(path));
        }
        assert!(valid_path("/data/a"));
        assert!(protected_path("/system/etc/new"));
        let mut vfs = Vfs::empty();
        vfs.next_fd.insert(7, 42);
        vfs.descriptors.entry(7).or_default().insert(41, OpenFile { inode: 1, offset: 0, is_write: false, is_read: true });
        vfs.cleanup_task(7);
        assert!(!vfs.next_fd.contains_key(&7));
        assert!(!vfs.descriptors.contains_key(&7));
    }
}
