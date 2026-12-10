// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Virtualized Android Sandbox Filesystem (Zone 4 Isolation)
//!
//! Provides an isolated filesystem view for Android guest processes.
//! Enforces strict non-leakage invariants: Android applications can NEVER access
//! native Inter OS private storage, sovereign keys, or kernel policy partitions.
//!
//! Implements Android Scoped Storage and per-app directory isolation:
//! - Root-bound canonical path resolution (preventing directory traversal out of jail).
//! - Per-app isolated private sandbox (`/data/data/<package_name>/`).
//! - Scoped external storage (`/sdcard/Android/data/<package_name>/`).
//! - Symlink resolution jail (cycle detection & escape prevention).
//! - Snapshot serialization for durable persistence across guest lifecycles.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

const SNAPSHOT_MAGIC: &[u8; 16] = b"ANDR_VFS_SNAP_V1";
const MAX_SYMLINK_HOPS: usize = 8;
const MAX_SNAPSHOT_INODES: usize = 10_000;
const MAX_SNAPSHOT_DATA_SIZE: usize = 32 * 1024 * 1024;
const MAX_PATH_LENGTH: usize = 1024;

fn compute_adler32(data: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    (s2 << 16) | s1
}

/// Errors returned by the Android virtualized filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidFsError {
    /// Attempted unauthorized access to host Inter OS private state or sandbox traversal escape.
    SecurityViolation,
    /// Path not found in the virtual Android tree.
    NotFound,
    /// Access denied by container policy or scoped storage permissions.
    PermissionDenied,
    /// Corrupt snapshot payload or deserialization failure.
    CorruptSnapshot,
}

/// Storage capability flags granted to an Android application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AndroidStorageCaps {
    pub read_external_storage: bool,
    pub write_external_storage: bool,
    pub manage_external_storage: bool,
}

impl AndroidStorageCaps {
    /// Sandboxed isolated storage only (private dirs only).
    pub const fn isolated() -> Self {
        Self {
            read_external_storage: false,
            write_external_storage: false,
            manage_external_storage: false,
        }
    }

    /// Standard media permissions.
    pub const fn standard_media() -> Self {
        Self {
            read_external_storage: true,
            write_external_storage: true,
            manage_external_storage: false,
        }
    }

    /// All files management permission (e.g. File Manager app).
    pub const fn all_files_access() -> Self {
        Self {
            read_external_storage: true,
            write_external_storage: true,
            manage_external_storage: true,
        }
    }
}

/// Caller context for capability-checked filesystem operations.
#[derive(Debug, Clone)]
pub struct AndroidCaller {
    pub package_name: String,
    pub app_id: u32,
    pub caps: AndroidStorageCaps,
}

impl AndroidCaller {
    /// Constructs a validated application caller identity.
    pub fn new(package_name: &str, app_id: u32, caps: AndroidStorageCaps) -> Result<Self, AndroidFsError> {
        if package_name.is_empty()
            || package_name.len() > 128
            || package_name.contains('/')
            || package_name.contains('\\')
            || package_name.contains('\0')
            || package_name.contains("..")
        {
            return Err(AndroidFsError::SecurityViolation);
        }
        Ok(Self {
            package_name: String::from(package_name),
            app_id,
            caps,
        })
    }

    /// Privileged system caller identity (UID 1000).
    pub fn system() -> Self {
        Self {
            package_name: String::from("android.system"),
            app_id: 1000,
            caps: AndroidStorageCaps::all_files_access(),
        }
    }

    /// Constructs an unprivileged application caller identity from its UID,
    /// package name, and audit-granted Android permissions.
    pub fn app(uid: u32, package_name: &str, granted_permissions: Vec<String>) -> Self {
        let read_external = granted_permissions
            .iter()
            .any(|p| p == "android.permission.READ_EXTERNAL_STORAGE");
        let write_external = granted_permissions
            .iter()
            .any(|p| p == "android.permission.WRITE_EXTERNAL_STORAGE");
        let manage_external = granted_permissions
            .iter()
            .any(|p| p == "android.permission.MANAGE_EXTERNAL_STORAGE");
        let caps = AndroidStorageCaps {
            read_external_storage: read_external || write_external || manage_external,
            write_external_storage: write_external || manage_external,
            manage_external_storage: manage_external,
        };
        let safe_uid = if uid == 1000 && package_name == "android.system" {
            10000
        } else {
            uid
        };
        let safe_pkg = if package_name.is_empty()
            || package_name.len() > 128
            || package_name.contains('/')
            || package_name.contains('\\')
            || package_name.contains('\0')
            || package_name.contains("..")
            || package_name == "android.system"
        {
            String::new()
        } else {
            String::from(package_name)
        };
        Self {
            package_name: safe_pkg,
            app_id: safe_uid,
            caps,
        }
    }
}

fn is_protected_path(path: &str) -> bool {
    path.starts_with("/system/etc")
        || path.starts_with("/packages")
        || path.starts_with("/system/recovery")
        || path == "/data/audit.log"
        || path.starts_with("/data/system")
}

fn normalize_path_pure(path: &str) -> Result<String, AndroidFsError> {
    if path.is_empty() || path.contains('\0') {
        return Err(AndroidFsError::SecurityViolation);
    }

    if is_protected_path(path) {
        return Err(AndroidFsError::SecurityViolation);
    }

    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        } else if seg == ".." {
            if segments.pop().is_none() {
                return Err(AndroidFsError::SecurityViolation);
            }
        } else {
            segments.push(seg);
        }
    }

    let mut canonical = String::from("/");
    for (i, seg) in segments.iter().enumerate() {
        if i > 0 {
            canonical.push('/');
        }
        canonical.push_str(seg);
    }

    if is_protected_path(&canonical) {
        return Err(AndroidFsError::SecurityViolation);
    }

    Ok(canonical)
}

/// An isolated virtual filesystem inode within the Android container sandbox.
#[derive(Debug, Clone)]
pub struct AndroidVirtualInode {
    pub path: String,
    pub data: Vec<u8>,
    pub is_directory: bool,
    pub symlink_target: Option<String>,
}

/// Virtualized Android sandbox filesystem.
pub struct AndroidSandboxFs {
    inodes: BTreeMap<String, AndroidVirtualInode>,
    security_violations: usize,
}

impl AndroidSandboxFs {
    /// Creates an empty virtual Android sandbox filesystem.
    pub const fn empty() -> Self {
        Self {
            inodes: BTreeMap::new(),
            security_violations: 0,
        }
    }

    /// Populates standard Android guest mount points and virtual framework binaries.
    pub fn populate_defaults(&mut self) {
        if !self.inodes.is_empty() {
            return;
        }
        // Initialize standard Android guest mount points
        self.create_directory("/system");
        self.create_directory("/system/bin");
        self.create_directory("/system/framework");
        self.create_directory("/data");
        self.create_directory("/data/app");
        self.create_directory("/data/data");
        self.create_directory("/sdcard");
        self.create_directory("/sdcard/Android");
        self.create_directory("/sdcard/Android/data");
        self.create_directory("/sdcard/DCIM");
        self.create_directory("/sdcard/Download");
        self.create_directory("/sdcard/Documents");
    }

    /// Provisions per-application isolated directories for a given package.
    pub fn provision_app_sandbox(&mut self, package_name: &str) {
        let internal_base = format!("/data/data/{}", package_name);
        self.create_directory(&internal_base);
        self.create_directory(&format!("{}/files", internal_base));
        self.create_directory(&format!("{}/shared_prefs", internal_base));
        self.create_directory(&format!("{}/databases", internal_base));
        self.create_directory(&format!("{}/cache", internal_base));

        let external_base = format!("/sdcard/Android/data/{}", package_name);
        self.create_directory(&external_base);
        self.create_directory(&format!("{}/files", external_base));
        self.create_directory(&format!("{}/cache", external_base));
    }

    /// Normalizes and canonicalizes a path, verifying it does not traverse host Inter OS boundaries.
    pub fn canonicalize_path(&mut self, path: &str) -> Result<String, AndroidFsError> {
        match normalize_path_pure(path) {
            Ok(canonical) => Ok(canonical),
            Err(err) => {
                if err == AndroidFsError::SecurityViolation {
                    self.security_violations += 1;
                }
                Err(err)
            }
        }
    }

    /// Resolves intermediate and terminal symlinks iteratively up to MAX_SYMLINK_HOPS,
    /// preventing symlink directory escapes and infinite cycles.
    fn resolve_symlinks(&mut self, start_path: &str) -> Result<String, AndroidFsError> {
        let normalized = self.canonicalize_path(start_path)?;
        let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
        let mut current_resolved = String::new();
        let mut hops = 0;

        for seg in segments {
            current_resolved.push('/');
            current_resolved.push_str(seg);

            // Follow symlinks on the current resolved path prefix
            while let Some(target) = self.inodes.get(&current_resolved).and_then(|i| i.symlink_target.clone()) {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    self.security_violations += 1;
                    return Err(AndroidFsError::SecurityViolation);
                }
                current_resolved = self.canonicalize_path(&target)?;
            }
        }
        if current_resolved.is_empty() {
            current_resolved.push('/');
        }
        Ok(current_resolved)
    }

    /// Checks if a caller is authorized to access the canonical target path.
    /// Default-deny: Any unrecognized, foreign, or unauthorized path is rejected.
    fn check_caller_access(
        &mut self,
        caller: &AndroidCaller,
        canonical_path: &str,
        is_write: bool,
    ) -> Result<(), AndroidFsError> {
        // Sensitive host microkernel and system paths are unconditionally blocked for ALL callers
        if is_protected_path(canonical_path) || caller.package_name.is_empty() {
            self.security_violations += 1;
            return Err(AndroidFsError::SecurityViolation);
        }

        // System caller (UID 1000) authorization
        if caller.package_name == "android.system" && caller.app_id == 1000 {
            if is_write && canonical_path.starts_with("/system") {
                return Err(AndroidFsError::PermissionDenied); // system partition is strictly read-only
            }
            return Ok(());
        }

        // 1. Private data access: /data/data/<pkg>/**
        if let Some(rest) = canonical_path.strip_prefix("/data/data/") {
            let pkg_owner = rest.split('/').next().unwrap_or("");
            if pkg_owner != caller.package_name {
                // Cross-app private data access strictly forbidden
                self.security_violations += 1;
                return Err(AndroidFsError::SecurityViolation);
            }
            return Ok(());
        }

        // 2. Scoped external storage: /sdcard/Android/data/<pkg>/**
        if let Some(rest) = canonical_path.strip_prefix("/sdcard/Android/data/") {
            let pkg_owner = rest.split('/').next().unwrap_or("");
            if pkg_owner == caller.package_name {
                return Ok(());
            }
            // Another app's scoped external data requires manage_external_storage
            if !caller.caps.manage_external_storage {
                return Err(AndroidFsError::PermissionDenied);
            }
            return Ok(());
        }

        // 3. Shared external storage: /sdcard/**
        if canonical_path.starts_with("/sdcard") {
            if caller.caps.manage_external_storage {
                return Ok(());
            }
            if is_write {
                if !caller.caps.write_external_storage {
                    return Err(AndroidFsError::PermissionDenied);
                }
            } else {
                if !caller.caps.read_external_storage {
                    return Err(AndroidFsError::PermissionDenied);
                }
            }
            return Ok(());
        }

        // 4. System framework paths: /system/** (read-only for apps)
        if canonical_path.starts_with("/system") {
            if is_write {
                return Err(AndroidFsError::PermissionDenied);
            }
            return Ok(());
        }

        // 5. Installed app APK directory: /data/app/** (read-only for apps)
        if canonical_path.starts_with("/data/app") {
            if is_write {
                return Err(AndroidFsError::PermissionDenied);
            }
            return Ok(());
        }

        // 6. DEFAULT DENY: Unknown, foreign, or unauthorized path
        self.security_violations += 1;
        Err(AndroidFsError::PermissionDenied)
    }

    /// Reads a file with caller capability gating and symlink resolution.
    pub fn open_read_as(&mut self, caller: &AndroidCaller, target_path: &str) -> Result<&[u8], AndroidFsError> {
        let canonical = self.resolve_symlinks(target_path)?;
        self.check_caller_access(caller, &canonical, false)?;

        if let Some(inode) = self.inodes.get(&canonical) {
            if inode.is_directory {
                return Err(AndroidFsError::PermissionDenied);
            }
            Ok(&inode.data)
        } else {
            Err(AndroidFsError::NotFound)
        }
    }

    /// Writes a file with caller capability gating and symlink resolution.
    pub fn open_write_as(
        &mut self,
        caller: &AndroidCaller,
        target_path: &str,
        data: &[u8],
    ) -> Result<(), AndroidFsError> {
        let canonical = self.resolve_symlinks(target_path)?;
        self.check_caller_access(caller, &canonical, true)?;
        self.create_file(&canonical, data);
        Ok(())
    }

    /// Deletes a file with caller capability gating.
    pub fn delete_file_as(&mut self, caller: &AndroidCaller, target_path: &str) -> Result<bool, AndroidFsError> {
        let canonical = self.resolve_symlinks(target_path)?;
        self.check_caller_access(caller, &canonical, true)?;
        Ok(self.inodes.remove(&canonical).is_some())
    }

    /// Creates a symlink in the virtual filesystem with caller capability checks.
    pub fn create_symlink_as(
        &mut self,
        caller: &AndroidCaller,
        link_path: &str,
        target_path: &str,
    ) -> Result<(), AndroidFsError> {
        let canonical_link = self.canonicalize_path(link_path)?;
        let canonical_target = self.canonicalize_path(target_path)?;
        self.check_caller_access(caller, &canonical_link, true)?;

        self.inodes.insert(
            canonical_link.clone(),
            AndroidVirtualInode {
                path: canonical_link,
                data: Vec::new(),
                is_directory: false,
                symlink_target: Some(canonical_target),
            },
        );
        Ok(())
    }

    /// Renames a file with caller capability checks on both source and destination.
    pub fn rename_file_as(
        &mut self,
        caller: &AndroidCaller,
        from_path: &str,
        to_path: &str,
    ) -> Result<(), AndroidFsError> {
        let from_canon = self.resolve_symlinks(from_path)?;
        let to_canon = self.canonicalize_path(to_path)?;
        self.check_caller_access(caller, &from_canon, true)?;
        self.check_caller_access(caller, &to_canon, true)?;

        if let Some(mut inode) = self.inodes.remove(&from_canon) {
            inode.path = to_canon.clone();
            self.inodes.insert(to_canon, inode);
            Ok(())
        } else {
            Err(AndroidFsError::NotFound)
        }
    }

    /// Creates a directory with caller capability gating and symlink resolution.
    pub fn create_directory_as(
        &mut self,
        caller: &AndroidCaller,
        target_path: &str,
    ) -> Result<bool, AndroidFsError> {
        let canonical = self.resolve_symlinks(target_path)?;
        self.check_caller_access(caller, &canonical, true)?;
        if let Some(existing) = self.inodes.get(&canonical) {
            if existing.is_directory {
                return Ok(false);
            }
            return Err(AndroidFsError::PermissionDenied);
        }
        self.create_directory(&canonical);
        Ok(true)
    }

    /// Creates a directory in the virtual Android sandbox.
    pub fn create_directory(&mut self, path: &str) {
        self.inodes.insert(
            String::from(path),
            AndroidVirtualInode {
                path: String::from(path),
                data: Vec::new(),
                is_directory: true,
                symlink_target: None,
            },
        );
    }

    /// Creates a file in the virtual Android sandbox.
    pub fn create_file(&mut self, path: &str, content: &[u8]) {
        self.inodes.insert(
            String::from(path),
            AndroidVirtualInode {
                path: String::from(path),
                data: content.to_vec(),
                is_directory: false,
                symlink_target: None,
            },
        );
    }

    /// Reads a file from the Android sandbox (test-only helper using system caller).
    #[cfg(test)]
    pub fn open_read(&mut self, target_path: &str) -> Result<&[u8], AndroidFsError> {
        let system_caller = AndroidCaller::system();
        self.open_read_as(&system_caller, target_path)
    }

    /// Writes a file into the Android sandbox (test-only helper using system caller).
    #[cfg(test)]
    pub fn open_write(&mut self, target_path: &str, data: &[u8]) -> Result<(), AndroidFsError> {
        let system_caller = AndroidCaller::system();
        self.open_write_as(&system_caller, target_path, data)
    }

    /// Deletes a file or directory from the sandbox (test-only helper using system caller).
    #[cfg(test)]
    pub fn delete_file(&mut self, target_path: &str) -> Result<bool, AndroidFsError> {
        let system_caller = AndroidCaller::system();
        self.delete_file_as(&system_caller, target_path)
    }

    /// Checks if a path exists with caller capability gating and symlink resolution.
    pub fn exists_as(&mut self, caller: &AndroidCaller, target_path: &str) -> bool {
        let canonical = match self.resolve_symlinks(target_path) {
            Ok(c) => c,
            Err(_) => return false,
        };
        if self.check_caller_access(caller, &canonical, false).is_err() {
            return false;
        }
        self.inodes.contains_key(&canonical)
    }

    /// Checks if a path is a directory with caller capability gating and symlink resolution.
    pub fn is_directory_as(&mut self, caller: &AndroidCaller, target_path: &str) -> bool {
        let canonical = match self.resolve_symlinks(target_path) {
            Ok(c) => c,
            Err(_) => return false,
        };
        if self.check_caller_access(caller, &canonical, false).is_err() {
            return false;
        }
        self.inodes.get(&canonical).map(|i| i.is_directory).unwrap_or(false)
    }

    /// Lists directory entries directly under target_path with caller capability gating.
    pub fn list_directory_as(
        &mut self,
        caller: &AndroidCaller,
        target_path: &str,
    ) -> Result<Vec<String>, AndroidFsError> {
        let canonical = self.resolve_symlinks(target_path)?;
        self.check_caller_access(caller, &canonical, false)?;
        self.list_directory(&canonical)
    }

    /// Checks if a path exists in the sandbox (rejects protected paths, `..`, and NUL).
    pub fn exists(&self, target_path: &str) -> bool {
        if target_path.contains("..") || target_path.contains('\0') || is_protected_path(target_path) {
            return false;
        }
        let Ok(canonical) = normalize_path_pure(target_path) else {
            return false;
        };
        self.inodes.contains_key(&canonical)
    }

    /// Checks if a path is a directory (rejects protected paths, `..`, and NUL).
    pub fn is_directory(&self, target_path: &str) -> bool {
        if target_path.contains("..") || target_path.contains('\0') || is_protected_path(target_path) {
            return false;
        }
        let Ok(canonical) = normalize_path_pure(target_path) else {
            return false;
        };
        self.inodes.get(&canonical).map(|i| i.is_directory).unwrap_or(false)
    }

    /// Lists directory entries directly under target_path (rejects protected paths, `..`, and NUL).
    pub fn list_directory(&self, target_path: &str) -> Result<Vec<String>, AndroidFsError> {
        if target_path.contains("..") || target_path.contains('\0') || is_protected_path(target_path) {
            return Err(AndroidFsError::SecurityViolation);
        }
        let canonical = normalize_path_pure(target_path)?;
        let prefix = if canonical == "/" {
            String::from("/")
        } else {
            alloc::format!("{}/", canonical)
        };
        let mut entries = Vec::new();
        for key in self.inodes.keys() {
            if let Some(sub) = key.strip_prefix(&prefix) {
                if !sub.is_empty() && !sub.contains('/') {
                    entries.push(String::from(sub));
                }
            }
        }
        Ok(entries)
    }

    /// Returns the total number of intercepted security boundary breaches.
    pub fn security_violations(&self) -> usize {
        self.security_violations
    }

    /// Serializes the entire virtual filesystem state for persistent storage with checksum protection.
    pub fn export_snapshot(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(SNAPSHOT_MAGIC);

        let count = self.inodes.len() as u32;
        buf.extend_from_slice(&count.to_le_bytes());

        for inode in self.inodes.values() {
            let path_bytes = inode.path.as_bytes();
            buf.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(path_bytes);

            buf.push(if inode.is_directory { 1 } else { 0 });

            if let Some(ref target) = inode.symlink_target {
                let target_bytes = target.as_bytes();
                buf.extend_from_slice(&(target_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(target_bytes);
            } else {
                buf.extend_from_slice(&0u32.to_le_bytes());
            }

            buf.extend_from_slice(&(inode.data.len() as u32).to_le_bytes());
            buf.extend_from_slice(&inode.data);
        }

        let checksum = compute_adler32(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());

        buf
    }

    /// Restores filesystem state from a serialized snapshot with checksum and bounds enforcement.
    pub fn restore_snapshot(&mut self, bytes: &[u8]) -> Result<(), AndroidFsError> {
        if bytes.len() < 24 || &bytes[..16] != SNAPSHOT_MAGIC {
            return Err(AndroidFsError::CorruptSnapshot);
        }

        let payload_len = bytes.len() - 4;
        let expected_checksum = u32::from_le_bytes([
            bytes[payload_len],
            bytes[payload_len + 1],
            bytes[payload_len + 2],
            bytes[payload_len + 3],
        ]);
        if compute_adler32(&bytes[..payload_len]) != expected_checksum {
            return Err(AndroidFsError::CorruptSnapshot);
        }

        let mut offset = 16;
        let count = u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]) as usize;
        offset += 4;

        if count > MAX_SNAPSHOT_INODES {
            return Err(AndroidFsError::CorruptSnapshot);
        }

        let mut total_data_bytes = 0usize;
        let mut restored_inodes = BTreeMap::new();

        for _ in 0..count {
            if offset + 4 > payload_len {
                return Err(AndroidFsError::CorruptSnapshot);
            }
            let path_len = u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]) as usize;
            offset += 4;
            if path_len == 0 || path_len > MAX_PATH_LENGTH || offset + path_len > payload_len {
                return Err(AndroidFsError::CorruptSnapshot);
            }
            let path_str = core::str::from_utf8(&bytes[offset..offset + path_len])
                .map_err(|_| AndroidFsError::CorruptSnapshot)?;
            offset += path_len;

            if offset >= payload_len {
                return Err(AndroidFsError::CorruptSnapshot);
            }
            let is_directory = bytes[offset] == 1;
            offset += 1;

            if offset + 4 > payload_len {
                return Err(AndroidFsError::CorruptSnapshot);
            }
            let symlink_len = u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]) as usize;
            offset += 4;

            let symlink_target = if symlink_len > 0 {
                if symlink_len > MAX_PATH_LENGTH || offset + symlink_len > payload_len {
                    return Err(AndroidFsError::CorruptSnapshot);
                }
                let target_str = core::str::from_utf8(&bytes[offset..offset + symlink_len])
                    .map_err(|_| AndroidFsError::CorruptSnapshot)?;
                offset += symlink_len;
                Some(String::from(target_str))
            } else {
                None
            };

            if offset + 4 > payload_len {
                return Err(AndroidFsError::CorruptSnapshot);
            }
            let data_len = u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]) as usize;
            offset += 4;
            total_data_bytes = total_data_bytes.saturating_add(data_len);
            if total_data_bytes > MAX_SNAPSHOT_DATA_SIZE || offset + data_len > payload_len {
                return Err(AndroidFsError::CorruptSnapshot);
            }
            let data = bytes[offset..offset + data_len].to_vec();
            offset += data_len;

            restored_inodes.insert(
                String::from(path_str),
                AndroidVirtualInode {
                    path: String::from(path_str),
                    data,
                    is_directory,
                    symlink_target,
                },
            );
        }

        self.inodes = restored_inodes;
        Ok(())
    }
}

/// Global system-wide virtual Android sandbox filesystem.
pub static ANDROID_SANDBOX_FS: Mutex<AndroidSandboxFs> = Mutex::new(AndroidSandboxFs::empty());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vfs_sandbox_defaults_and_creation() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();
        assert_eq!(fs.security_violations(), 0);

        // Attempting to read a directory should yield PermissionDenied
        assert_eq!(fs.open_read("/system"), Err(AndroidFsError::PermissionDenied));
        assert_eq!(fs.open_read("/nonexistent"), Err(AndroidFsError::NotFound));

        // Create and read a regular file
        fs.create_file("/data/data/app.txt", b"android sandbox test data");
        let content = fs.open_read("/data/data/app.txt").expect("read created file");
        assert_eq!(content, b"android sandbox test data");
    }

    #[test]
    fn test_vfs_security_violations_intercepted() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();

        // Host private directories must trigger SecurityViolation and increment counter
        assert_eq!(fs.open_read("/system/etc/policy.json"), Err(AndroidFsError::SecurityViolation));
        assert_eq!(fs.open_read("/packages/org.interos.vault.bin"), Err(AndroidFsError::SecurityViolation));
        assert_eq!(fs.open_read("/data/audit.log"), Err(AndroidFsError::SecurityViolation));
        assert_eq!(fs.open_read("/sdcard/../system/etc/shadow"), Err(AndroidFsError::SecurityViolation));

        assert_eq!(fs.security_violations(), 4);
    }

    #[test]
    fn test_vfs_per_app_sandbox_isolation_and_boundary_checks() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();

        let app_a = AndroidCaller {
            package_name: String::from("org.fossify.filemanager"),
            app_id: 10001,
            caps: AndroidStorageCaps::isolated(),
        };
        let app_b = AndroidCaller {
            package_name: String::from("com.example.malicious"),
            app_id: 10002,
            caps: AndroidStorageCaps::isolated(),
        };

        fs.provision_app_sandbox("org.fossify.filemanager");
        fs.provision_app_sandbox("com.example.malicious");

        // App A writes to its private storage
        let file_a = "/data/data/org.fossify.filemanager/files/keys.json";
        fs.open_write_as(&app_a, file_a, b"{\"secret\":\"12345\"}").expect("write private file");

        // App A can read its own private storage
        let content = fs.open_read_as(&app_a, file_a).expect("read own private file");
        assert_eq!(content, b"{\"secret\":\"12345\"}");

        // App B attempts to read App A's private storage -> SecurityViolation
        let breach = fs.open_read_as(&app_b, file_a);
        assert_eq!(breach, Err(AndroidFsError::SecurityViolation));

        // Traversal attempt by App B: /data/data/com.example.malicious/../org.fossify.filemanager/files/keys.json
        let escape_attempt = "/data/data/com.example.malicious/../org.fossify.filemanager/files/keys.json";
        let escaped = fs.open_read_as(&app_b, escape_attempt);
        assert_eq!(escaped, Err(AndroidFsError::SecurityViolation));
    }

    #[test]
    fn test_vfs_scoped_storage_capabilities() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();
        fs.create_file("/sdcard/DCIM/photo.jpg", b"JPEG_DATA_1234");

        let app_isolated = AndroidCaller {
            package_name: String::from("com.isolated.app"),
            app_id: 10003,
            caps: AndroidStorageCaps::isolated(),
        };
        let app_media = AndroidCaller {
            package_name: String::from("com.gallery.app"),
            app_id: 10004,
            caps: AndroidStorageCaps::standard_media(),
        };

        // Isolated app denied shared storage read
        assert_eq!(
            fs.open_read_as(&app_isolated, "/sdcard/DCIM/photo.jpg"),
            Err(AndroidFsError::PermissionDenied)
        );

        // Media app permitted shared storage read
        let data = fs.open_read_as(&app_media, "/sdcard/DCIM/photo.jpg").expect("read shared photo");
        assert_eq!(data, b"JPEG_DATA_1234");
    }

    #[test]
    fn test_vfs_symlink_jail_and_cycle_prevention() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();

        let app = AndroidCaller {
            package_name: String::from("com.test.app"),
            app_id: 10005,
            caps: AndroidStorageCaps::isolated(),
        };
        fs.provision_app_sandbox("com.test.app");

        // Symlink pointing to host private file is rejected on creation/access
        let link_path = "/data/data/com.test.app/files/bad_symlink";
        assert_eq!(
            fs.create_symlink_as(&app, link_path, "/system/etc/shadow"),
            Err(AndroidFsError::SecurityViolation)
        );

        // Circular symlink: a -> b -> a
        let link_a = "/data/data/com.test.app/files/link_a";
        let link_b = "/data/data/com.test.app/files/link_b";
        fs.create_symlink_as(&app, link_a, link_b).unwrap();
        fs.create_symlink_as(&app, link_b, link_a).unwrap();

        assert_eq!(fs.open_read_as(&app, link_a), Err(AndroidFsError::SecurityViolation));
    }

    #[test]
    fn test_vfs_snapshot_persistence_roundtrip() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();
        fs.provision_app_sandbox("org.fossify.filemanager");
        fs.create_file("/data/data/org.fossify.filemanager/files/config.xml", b"<config>val</config>");

        let snapshot = fs.export_snapshot();
        assert!(snapshot.len() > 32);

        // Create fresh empty filesystem and restore snapshot
        let mut restored_fs = AndroidSandboxFs::empty();
        restored_fs.restore_snapshot(&snapshot).expect("restore snapshot");

        let content = restored_fs.open_read("/data/data/org.fossify.filemanager/files/config.xml").expect("read restored file");
        assert_eq!(content, b"<config>val</config>");
    }

    #[test]
    fn test_vfs_intermediate_symlink_directory_escape() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();

        let victim = AndroidCaller::new("com.victim.app", 10005, AndroidStorageCaps::isolated()).unwrap();
        let attacker = AndroidCaller::new("com.attacker.app", 10006, AndroidStorageCaps::all_files_access()).unwrap();
        fs.provision_app_sandbox("com.victim.app");
        fs.provision_app_sandbox("com.attacker.app");

        fs.open_write_as(&victim, "/data/data/com.victim.app/files/secret.txt", b"VICTIM_DATA").unwrap();

        // Intermediate directory symlink created in attacker's directory pointing to victim's sandbox:
        // /data/data/com.attacker.app/files/escape_dir -> /data/data/com.victim.app/files
        fs.create_symlink_as(&attacker, "/data/data/com.attacker.app/files/escape_dir", "/data/data/com.victim.app/files").unwrap();

        // Accessing file through intermediate directory symlink must fail closed with SecurityViolation
        let breach = fs.open_read_as(&attacker, "/data/data/com.attacker.app/files/escape_dir/secret.txt");
        assert_eq!(breach, Err(AndroidFsError::SecurityViolation));
    }

    #[test]
    fn test_vfs_default_deny_unknown_paths() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();

        let app = AndroidCaller::new("com.normal.app", 10007, AndroidStorageCaps::all_files_access()).unwrap();
        fs.provision_app_sandbox("com.normal.app");

        // Arbitrary unmounted paths must return PermissionDenied (Default Deny)
        assert_eq!(fs.open_read_as(&app, "/random/unknown/path"), Err(AndroidFsError::PermissionDenied));
        assert_eq!(fs.open_write_as(&app, "/var/run/secret", b"data"), Err(AndroidFsError::PermissionDenied));
    }

    #[test]
    fn test_vfs_corrupted_snapshot_fails_closed() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();

        // 1. Corrupted magic header
        let mut bad_magic = fs.export_snapshot();
        bad_magic[0] = b'X';
        let mut test_fs1 = AndroidSandboxFs::empty();
        assert_eq!(test_fs1.restore_snapshot(&bad_magic), Err(AndroidFsError::CorruptSnapshot));

        // 2. Corrupted checksum
        let mut bad_checksum = fs.export_snapshot();
        let last_idx = bad_checksum.len() - 1;
        bad_checksum[last_idx] ^= 0xFF;
        let mut test_fs2 = AndroidSandboxFs::empty();
        assert_eq!(test_fs2.restore_snapshot(&bad_checksum), Err(AndroidFsError::CorruptSnapshot));

        // 3. Truncated snapshot
        let truncated = &fs.export_snapshot()[..18];
        let mut test_fs3 = AndroidSandboxFs::empty();
        assert_eq!(test_fs3.restore_snapshot(truncated), Err(AndroidFsError::CorruptSnapshot));
    }

    #[test]
    fn test_vfs_atomic_cross_app_rename_rejection() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();

        let app_a = AndroidCaller::new("com.victim.app", 10008, AndroidStorageCaps::isolated()).unwrap();
        let app_b = AndroidCaller::new("com.attacker.app", 10009, AndroidStorageCaps::isolated()).unwrap();

        fs.provision_app_sandbox("com.victim.app");
        fs.provision_app_sandbox("com.attacker.app");

        fs.open_write_as(&app_a, "/data/data/com.victim.app/files/vault.db", b"SECRET_VAULT").unwrap();

        // Attacker attempts to rename victim's file into attacker's sandbox
        let breach = fs.rename_file_as(
            &app_b,
            "/data/data/com.victim.app/files/vault.db",
            "/data/data/com.attacker.app/files/stolen.db",
        );
        assert_eq!(breach, Err(AndroidFsError::SecurityViolation));

        // Victim file remains intact
        let victim_data = fs.open_read_as(&app_a, "/data/data/com.victim.app/files/vault.db").unwrap();
        assert_eq!(victim_data, b"SECRET_VAULT");
    }

    #[test]
    fn test_vfs_caller_identity_validation() {
        assert!(AndroidCaller::new("com.valid.app", 10010, AndroidStorageCaps::isolated()).is_ok());

        // Forged or traversing package names rejected
        assert_eq!(
            AndroidCaller::new("com/invalid/app", 10011, AndroidStorageCaps::isolated()).unwrap_err(),
            AndroidFsError::SecurityViolation
        );
        assert_eq!(
            AndroidCaller::new("../escape", 10012, AndroidStorageCaps::isolated()).unwrap_err(),
            AndroidFsError::SecurityViolation
        );
        assert_eq!(
            AndroidCaller::new("", 10013, AndroidStorageCaps::isolated()).unwrap_err(),
            AndroidFsError::SecurityViolation
        );
    }

    #[test]
    fn test_vfs_metadata_queries_reject_protected_paths_traversal_and_nul() {
        let mut fs = AndroidSandboxFs::empty();
        fs.populate_defaults();
        fs.provision_app_sandbox("org.example.app");
        // Seed protected-looking inodes directly to ensure exists/is_directory/list_directory still block them.
        fs.create_directory("/data/system");
        fs.create_file("/data/system/keys.db", b"SECRET");
        fs.create_file("/system/etc/policy.json", b"POLICY");

        for bad in [
            "/system/etc",
            "/system/etc/policy.json",
            "/packages/vault",
            "/system/recovery",
            "/data/audit.log",
            "/data/system",
            "/data/system/keys.db",
            "/sdcard/../data/data",
            "/data/data/org.example.app\0",
        ] {
            assert!(!fs.exists(bad), "exists must reject {bad}");
            assert!(!fs.is_directory(bad), "is_directory must reject {bad}");
            assert_eq!(
                fs.list_directory(bad),
                Err(AndroidFsError::SecurityViolation),
                "list_directory must reject {bad}"
            );
        }

        // Canonicalization normalizes trailing slash and double slashes for valid paths.
        assert!(fs.exists("/data/data/org.example.app/"));
        assert!(fs.is_directory("/data//data/org.example.app/files/"));
        let entries = fs.list_directory("/data/data/org.example.app/").unwrap();
        assert!(entries.contains(&String::from("files")));

        // AndroidCaller::app cannot impersonate UID 1000 android.system.
        let forged = AndroidCaller::app(
            1000,
            "android.system",
            alloc::vec![String::from("android.permission.MANAGE_EXTERNAL_STORAGE")],
        );
        assert_eq!(
            fs.open_read_as(&forged, "/data/data/org.example.app/files/x"),
            Err(AndroidFsError::SecurityViolation)
        );
    }
}
