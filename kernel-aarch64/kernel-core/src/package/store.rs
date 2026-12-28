// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Persistent package payload store.
//! Payloads are kept separate from registry metadata and addressed by package ID.
#[cfg(test)]
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;
/// Verdict returned when the platform seam cannot serve an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageStoreError {
    /// No backend is installed, or the platform cannot serve the operation.
    Unavailable,
    /// The backend refused the operation (full, read-only, corrupt, ...).
    Failed,
}

/// The platform seam the store needs: a journal record plus the content-addressed
/// block filesystem. Architecture glue installs one at boot; with none installed
/// every operation fails closed, exactly like the journal's `Unavailable`.
///
/// The operations are plain function pointers so the store holds no device, lock
/// or architecture state; a backend is `Copy` and installed once at boot.
#[derive(Clone, Copy)]
pub struct PackageStoreBackend {
    pub commit_record: fn(&[u8]) -> Result<(), PackageStoreError>,
    pub load_record: fn(&mut [u8]) -> Result<Option<(u64, usize)>, PackageStoreError>,
    pub fs_reserve: fn(path: &str, capacity: u64) -> Result<(), PackageStoreError>,
    pub fs_write_range: fn(path: &str, offset: u64, data: &[u8]) -> Result<usize, PackageStoreError>,
    pub fs_truncate: fn(path: &str, new_size: u64) -> Result<(), PackageStoreError>,
    pub fs_load_range: fn(path: &str, offset: u64, out: &mut [u8]) -> Result<usize, PackageStoreError>,
    pub fs_len: fn(path: &str) -> Result<u64, PackageStoreError>,
    pub fs_remove: fn(path: &str) -> Result<(), PackageStoreError>,
    /// The journal's payload capacity in bytes. The store sizes PKG1/PKG2
    /// records to it; the x86 engine used a stale 65472 bound while the journal
    /// holds 65024, promising a band it could never commit.
    pub record_capacity: usize,
}

static PACKAGE_STORE_BACKEND: Mutex<Option<PackageStoreBackend>> = Mutex::new(None);

/// Installs the platform backend. Refuses a second install so a boot path cannot
/// silently redirect the store to another device.
pub fn install_package_store_backend(backend: PackageStoreBackend) -> Result<(), ()> {
    // WHY validate: the capacity sizes the record buffer and every index in
    // persist/restore. A bogus value would panic on first use instead of
    // failing closed, which contradicts this module's contract.
    if backend.record_capacity < 5 || backend.record_capacity > MAX_JOURNAL_RECORD_CAPACITY {
        return Err(());
    }
    let mut slot = PACKAGE_STORE_BACKEND.lock();
    if slot.is_some() {
        return Err(());
    }
    *slot = Some(backend);
    Ok(())
}

/// The installed backend, or `None` when the platform has not supplied one.
pub fn package_store_backend() -> Option<PackageStoreBackend> {
    *PACKAGE_STORE_BACKEND.lock()
}

/// The platform seam the store's boot-time orphan sweep needs: bounded
/// enumeration of the content-addressed backing files on the medium.
///
/// WHY this is a separate seam and not a field on [`PackageStoreBackend`]:
/// enumeration is an *optional* platform capability. A platform with no block
/// filesystem mounted -- the current state on AArch64 and RISC-V, where every
/// `fs_*` operation fails closed with `Unavailable` -- has nothing to
/// enumerate, and making the lister a separate installable hook lets the
/// sweep be a no-op exactly where the platform cannot serve it instead of
/// forcing every backend installer to supply a list operation it cannot honor.
///
/// Contract: the lister calls `visit` once per existing backing-file path, in
/// at most `storage::interfs::MAX_INODES` calls (the inode table is the only
/// place such names exist), and may stop early on a device error -- the sweep
/// is best-effort by design: a name it misses stays an orphan, and orphans are
/// inert until a later boot's sweep retries. Enumeration is read-only: the
/// lister deletes nothing. Deletion is the store's decision, gated by the
/// reference check in [`PackageBlobStore::sweep_visit`].
pub type PkgBackingLister = fn(&mut dyn FnMut(&str) -> bool);

static PKG_BACKING_LISTER: Mutex<Option<PkgBackingLister>> = Mutex::new(None);

/// Installs the platform's backing-file lister. Refuses a second install so a
/// boot path cannot silently redirect the sweep at another device, exactly
/// like [`install_package_store_backend`].
pub fn install_pkg_backing_lister(lister: PkgBackingLister) -> Result<(), ()> {
    let mut slot = PKG_BACKING_LISTER.lock();
    if slot.is_some() {
        return Err(());
    }
    *slot = Some(lister);
    Ok(())
}

/// The installed lister, or `None` when the platform has not supplied one.
/// With no lister the orphan sweep is a no-op: a platform that cannot
/// enumerate cannot have stranded orphans it cannot see (and on AArch64 and
/// RISC-V, where no block filesystem is mounted, block-backed payloads cannot
/// be written at all -- every `fs_*` operation fails closed).
pub fn pkg_backing_lister() -> Option<PkgBackingLister> {
    *PKG_BACKING_LISTER.lock()
}

impl PackageStoreBackend {
    /// Method wrappers over the function pointers, so call sites read as
    /// operations while the stored data stays plain `fn` values (which is what
    /// makes the table `Send + Sync` and cheap to copy into a static).
    pub fn commit_record(&self, payload: &[u8]) -> Result<(), PackageStoreError> {
        (self.commit_record)(payload)
    }

    pub fn load_record(
        &self,
        buf: &mut [u8],
    ) -> Result<Option<(u64, usize)>, PackageStoreError> {
        (self.load_record)(buf)
    }

    pub fn fs_reserve(&self, path: &str, capacity: u64) -> Result<(), PackageStoreError> {
        (self.fs_reserve)(path, capacity)
    }

    pub fn fs_write_range(
        &self,
        path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, PackageStoreError> {
        (self.fs_write_range)(path, offset, data)
    }

    pub fn fs_truncate(&self, path: &str, new_size: u64) -> Result<(), PackageStoreError> {
        (self.fs_truncate)(path, new_size)
    }

    pub fn fs_load_range(
        &self,
        path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, PackageStoreError> {
        (self.fs_load_range)(path, offset, out)
    }

    pub fn fs_len(&self, path: &str) -> Result<u64, PackageStoreError> {
        (self.fs_len)(path)
    }

    pub fn fs_remove(&self, path: &str) -> Result<(), PackageStoreError> {
        (self.fs_remove)(path)
    }
}

/// The journal payload capacity (127 sectors), used by the in-memory mock and
/// as the fallback before a platform backend is installed. Production always
/// has a backend and uses its own `record_capacity`.
const RECORD_CAPACITY: usize = 65024;
/// The largest capacity a platform may advertise: the journal's own payload
/// capacity. An installer cannot legitimately claim more.
const MAX_JOURNAL_RECORD_CAPACITY: usize = RECORD_CAPACITY;

const MAX_BLOBS:usize=32;
pub const MAX_BLOB_SIZE:usize=60000;
pub const MAX_RUNTIME_ARTIFACT_SIZE:usize = 16 * 1024 * 1024;
/// Bounded total byte quota across all entries in `PackageBlobStore` (leaves safe
/// headroom inside the 64 MiB kernel heap against cumulative allocation DoS).
pub const MAX_TOTAL_STORE_BYTES:usize = 32 * 1024 * 1024;
/// Bounded total byte quota across all staged/allocated sessions in `CandidateArtifactStore`
/// so concurrent staging sessions cannot exhaust the 64 MiB kernel heap.
pub const MAX_TOTAL_CANDIDATE_BYTES: usize = 32 * 1024 * 1024;

#[cfg(test)]
static TEST_BACKING_FILES: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());

/// Reads a blob through an explicit backend, shared by the blob's own read
/// (global backend) and the store's per-instance read (test override or the
/// platform global).
/// Reads and verifies a blob through an explicit backend, sharing the body with
/// `PackageBlob::read_all_verified` so the store-level override path and the
/// blob-level path cannot drift.
fn read_blob_verified(
    blob: &PackageBlob,
    backend: PackageStoreBackend,
) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let len = blob.len();
    if out.try_reserve_exact(len).is_err() {
        return Err(());
    }
    out.resize(len, 0);
    let mut off = 0usize;
    while off < len {
        let end = core::cmp::min(off + 65536, len);
        let got = read_blob_range(blob, backend, off, &mut out[off..end])?;
        if got != (end - off) {
            return Err(());
        }
        off = end;
    }
    let actual = crate::crypto::Sha256::digest(&out);
    if actual != blob.code_digest && blob.code_digest != [0u8; 32] {
        return Err(());
    }
    if let PackagePayload::BlockBacked { digest, .. } = &blob.payload {
        if *digest != actual {
            return Err(());
        }
    }
    Ok(out)
}

fn read_blob_range(
    blob: &PackageBlob,
    backend: PackageStoreBackend,
    offset: usize,
    out: &mut [u8],
) -> Result<usize, ()> {
    let total_len = blob.len();
    if out.is_empty() || offset >= total_len {
        return Ok(0);
    }
    let available = total_len - offset;
    let to_read = core::cmp::min(available, out.len());
    match &blob.payload {
        PackagePayload::Inline(bytes) => {
            out[..to_read].copy_from_slice(&bytes[offset..offset + to_read]);
            Ok(to_read)
        }
        PackagePayload::BlockBacked { digest, .. } => {
            let fname = PackageBlobStore::pkg_data_file_name_for_digest(digest);
            let mut read_total = 0usize;
            while read_total < to_read {
                let chunk_end = core::cmp::min(read_total + 65536, to_read);
                let got = backend
                    .fs_load_range(&fname, (offset + read_total) as u64, &mut out[read_total..chunk_end])
                    .map_err(|_| ())?;
                if got == 0 {
                    break;
                }
                let expected = chunk_end - read_total;
                read_total += got;
                if got < expected {
                    break;
                }
            }
            Ok(read_total)
        }
    }
}

/// Payload representation for a persisted package blob.
///
/// Small payloads (`<= MAX_BLOB_SIZE`) are held inline in the `PKG1`/`PKG2`
/// journal record; large payloads (`> MAX_BLOB_SIZE`, up to `MAX_RUNTIME_ARTIFACT_SIZE`)
/// are stored in content-addressed files on the persistent block filesystem so
/// multi-megabyte APKs are not retained in the kernel heap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackagePayload {
    Inline(Vec<u8>),
    BlockBacked { len: usize, digest: [u8; 32] },
}

#[derive(Clone)]
pub struct PackageBlob {
    pub package_id: String,
    pub version: (u16, u16, u16),
    pub code_digest: [u8; 32],
    pub payload: PackagePayload,
}

impl PackageBlob {
    pub fn len(&self) -> usize {
        match &self.payload {
            PackagePayload::Inline(bytes) => bytes.len(),
            PackagePayload::BlockBacked { len, .. } => *len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_block_backed(&self) -> bool {
        matches!(self.payload, PackagePayload::BlockBacked { .. })
    }

    pub fn backing_digest(&self) -> Option<[u8; 32]> {
        match &self.payload {
            PackagePayload::BlockBacked { digest, .. } => Some(*digest),
            PackagePayload::Inline(_) => None,
        }
    }

    /// Reads up to `out.len()` bytes starting at `offset` from either the inline
    /// buffer or the content-addressed block-backed file.
    pub fn read_range(&self, offset: usize, out: &mut [u8]) -> Result<usize, ()> {
        // WHY the test map is tried first: host tests that never install a
        // platform backend still exercise block-backed reads through the
        // in-memory map. Production has no map and uses the installed backend.
        #[cfg(test)]
        if let PackagePayload::BlockBacked { digest, .. } = &self.payload {
            let fname = PackageBlobStore::pkg_data_file_name_for_digest(digest);
            let files = TEST_BACKING_FILES.lock();
            if let Some(data) = files.get(&fname) {
                if offset >= data.len() {
                    return Ok(0);
                }
                let to_read = core::cmp::min(
                    core::cmp::min(out.len(), self.len() - offset),
                    data.len() - offset,
                );
                out[..to_read].copy_from_slice(&data[offset..offset + to_read]);
                return Ok(to_read);
            }
        }
        let backend = package_store_backend().ok_or(())?;
        read_blob_range(self, backend, offset, out)
    }

    /// Reads the entire payload and verifies its SHA-256 digest against `code_digest`.
    ///
    /// WHY inline payloads need no backend and block-backed ones do: the bytes
    /// are already in RAM, while a block-backed blob reads through the platform
    /// seam. This method uses the process-global backend, which production
    /// installs; a host test with a per-instance override should call
    /// `PackageBlobStore::read_all_verified(id)` instead.
    pub fn read_all_verified(&self) -> Result<Vec<u8>, ()> {
        match &self.payload {
            PackagePayload::Inline(bytes) => {
                let actual = crate::crypto::Sha256::digest(bytes);
                if self.code_digest != [0u8; 32] && actual != self.code_digest {
                    return Err(());
                }
                Ok(bytes.clone())
            }
            PackagePayload::BlockBacked { .. } => {
                // WHY through self.read_range: that helper tries the in-memory
                // test map first and the global backend second, so host tests
                // that never install a platform still restore block-backed
                // blobs, while production uses the installed seam.
                let mut out = Vec::new();
                if out.try_reserve_exact(self.len()).is_err() {
                    return Err(());
                }
                out.resize(self.len(), 0);
                let mut off = 0usize;
                while off < self.len() {
                    let end = core::cmp::min(off + 65536, self.len());
                    let got = self.read_range(off, &mut out[off..end])?;
                    if got != (end - off) {
                        return Err(());
                    }
                    off = end;
                }
                let actual = crate::crypto::Sha256::digest(&out);
                if actual != self.code_digest && self.code_digest != [0u8; 32] {
                    return Err(());
                }
                if let PackagePayload::BlockBacked { digest, .. } = &self.payload {
                    if *digest != actual {
                        return Err(());
                    }
                }
                Ok(out)
            }
        }
    }
}

pub struct PackageBlobStore {
    blobs: Vec<PackageBlob>,
    /// Digests of old block-backed generations awaiting safe reclamation once
    /// the new `PKG2` journal record has committed and no blob references them.
    pending_reclaim_digests: Vec<[u8; 32]>,
    /// Test-only persist override (0=real device, 1=succeed, 2=fail). Per-instance
    /// so the parallel host test runner cannot race a global.
    #[cfg(test)]
    persist_mode: core::cell::Cell<u8>,
    #[cfg(test)]
    mock_journal: core::cell::RefCell<Option<Vec<u8>>>,
    /// Test-only per-instance backend, so a backend test cannot change the
    /// process global that parallel tests observe.
    #[cfg(test)]
    backend_override: Option<PackageStoreBackend>,
    /// Test-only per-instance backing-file lister, for the same reason: the
    /// sweep deletes whatever the enumeration surfaces, so a sweep test must
    /// not point a parallel test's restore at a lister it does not own.
    #[cfg(test)]
    lister_override: Option<PkgBackingLister>,
}

impl PackageBlobStore {
    pub const fn new() -> Self {
        Self {
            blobs: Vec::new(),
            pending_reclaim_digests: Vec::new(),
            #[cfg(test)]
            persist_mode: core::cell::Cell::new(0),
            #[cfg(test)]
            mock_journal: core::cell::RefCell::new(None),
            #[cfg(test)]
            backend_override: None,
            #[cfg(test)]
            lister_override: None,
        }
    }

    /// The backend this instance uses: a test override when set, else the
    /// process global installed by the platform.
    fn active_backend(&self) -> Option<PackageStoreBackend> {
        #[cfg(test)]
        {
            if let Some(backend) = self.backend_override {
                return Some(backend);
            }
        }
        package_store_backend()
    }

    /// The backing-file lister this instance uses: a test override when set,
    /// else the process global installed by the platform.
    fn active_backing_lister(&self) -> Option<PkgBackingLister> {
        #[cfg(test)]
        {
            if let Some(lister) = self.lister_override {
                return Some(lister);
            }
        }
        pkg_backing_lister()
    }

    /// WHY the mock is opt-out-able: a test that installs a backend override
    /// must exercise the real routing even if it also sets a persist mode, so
    /// the in-memory mock is used only when no backend is active.
    #[cfg(test)]
    fn mock_mode(&self) -> bool {
        self.persist_mode.get() != 0 && self.active_backend().is_none()
    }

    /// Loads the record into `buf`, returning its length. The test mock and the
    /// platform backend share this shape so `restore` has one code path.
    fn load_record(&self, buf: &mut [u8]) -> Option<usize> {
        #[cfg(test)]
        if self.mock_mode() {
            let journal = self.mock_journal.borrow();
            let record = journal.as_ref()?;
            let len = core::cmp::min(record.len(), buf.len());
            buf[..len].copy_from_slice(&record[..len]);
            return Some(len);
        }
        let backend = self.active_backend()?;
        match backend.load_record(buf) {
            Ok(Some((_generation, len))) => Some(len),
            _ => None,
        }
    }

    /// Test seam: install a backend on this instance without touching the
    /// process global, so a backend test cannot change parallel tests.
    #[cfg(test)]
    fn set_backend_for_test(&mut self, backend: PackageStoreBackend) {
        self.backend_override = Some(backend);
    }

    /// Test seam: install a backing-file lister on this instance without
    /// touching the process global, so a sweep test cannot change parallel
    /// tests. The lister must honour the [`PkgBackingLister`] contract:
    /// bounded visits, read-only, best-effort.
    #[cfg(test)]
    fn set_lister_for_test(&mut self, lister: PkgBackingLister) {
        self.lister_override = Some(lister);
    }

    fn total_bytes(&self) -> usize {
        self.blobs.iter().fold(0usize, |acc, b| acc.saturating_add(b.len()))
    }

    pub(crate) fn pkg_data_file_name_for_digest(code_digest: &[u8; 32]) -> String {
        let tag = Self::backing_tag(code_digest);
        format!("/data/.pkg.{:016x}", tag)
    }

    /// The tag a content digest encodes into its backing-file name: the first
    /// eight bytes, big-endian -- exactly the value `pkg_data_file_name_for_digest`
    /// writes into the name. One definition, so the writer and the sweep's
    /// parser cannot drift apart.
    fn backing_tag(code_digest: &[u8; 32]) -> u64 {
        u64::from_be_bytes([
            code_digest[0], code_digest[1], code_digest[2], code_digest[3],
            code_digest[4], code_digest[5], code_digest[6], code_digest[7],
        ])
    }

    /// Parses a backing-file name into its tag, or `None` unless the name is
    /// exactly what the store's naming rule writes: the reserved prefix
    /// (`storage::filesystem::PKG_BACKING_FILE_PREFIX`), then exactly 16
    /// lowercase hex digits.
    ///
    /// WHY the parse is strict: the writer emits `{:016x}`, so a name with
    /// uppercase hex, a short or long tail, or any other foreign shape was not
    /// written by this store's naming rule. The sweep's first rule is that it
    /// never deletes a name it cannot fully account for -- an unparseable name
    /// is someone else's file, or garbage, and neither is the store's to remove.
    fn pkg_backing_tag_from_name(name: &str) -> Option<u64> {
        let rest = name.strip_prefix(crate::storage::filesystem::PKG_BACKING_FILE_PREFIX)?;
        if rest.len() != 16 {
            return None;
        }
        let mut tag = 0u64;
        for byte in rest.bytes() {
            let digit = match byte {
                b'0'..=b'9' => (byte - b'0') as u64,
                b'a'..=b'f' => (byte - b'a') as u64 + 10,
                _ => return None,
            };
            tag = (tag << 4) | digit;
        }
        Some(tag)
    }

    fn is_digest_block_referenced(&self, digest: &[u8; 32]) -> bool {
        self.blobs.iter().any(|b| match &b.payload {
            PackagePayload::BlockBacked { digest: d, .. } => d == digest,
            PackagePayload::Inline(_) => false,
        })
    }

    /// Whether any restored blob's block-backed digest carries `tag`.
    ///
    /// WHY a tag check gates the sweep where [`Self::is_digest_block_referenced`]
    /// needs the whole digest: a file name only carries the tag (the first
    /// eight digest bytes), and a backing file is only ever written or read
    /// through the name its digest's tag produces. So a file with tag `T` can
    /// only be referenced by a blob whose digest also has tag `T` -- the tag
    /// test is a conservative superset of the digest test (equal digests always
    /// have equal tags), and a 2-in-2^64 tag collision between two digests can
    /// only ever retain a file longer, never delete a referenced one.
    fn is_tag_block_referenced(&self, tag: u64) -> bool {
        self.blobs.iter().any(|b| match &b.payload {
            PackagePayload::BlockBacked { digest, .. } => Self::backing_tag(digest) == tag,
            PackagePayload::Inline(_) => false,
        })
    }

    fn write_backing_file(&self, fname: &str, bytes: &[u8]) -> Result<(), ()> {
        #[cfg(test)]
        if self.mock_mode() {
            TEST_BACKING_FILES
                .lock()
                .insert(fname.to_string(), bytes.to_vec());
            return Ok(());
        }
        let backend = self.active_backend().ok_or(())?;
        let total = bytes.len() as u64;
        backend.fs_reserve(fname, total).map_err(|_| ())?;
        let mut off = 0usize;
        while off < bytes.len() {
            let end = core::cmp::min(off + 65536, bytes.len());
            backend
                .fs_write_range(fname, off as u64, &bytes[off..end])
                .map_err(|_| ())?;
            off = end;
        }
        backend.fs_truncate(fname, total).map_err(|_| ())
    }

    fn remove_backing_file(&self, fname: &str) -> Result<(), ()> {
        #[cfg(test)]
        if self.mock_mode() {
            TEST_BACKING_FILES.lock().remove(fname);
            return Ok(());
        }
        self.active_backend().ok_or(())?.fs_remove(fname).map_err(|_| ())
    }

    fn backing_file_len(&self, fname: &str) -> Result<u64, ()> {
        #[cfg(test)]
        if self.mock_mode() {
            return TEST_BACKING_FILES
                .lock()
                .get(fname)
                .map(|v| v.len() as u64)
                .ok_or(());
        }
        self.active_backend().ok_or(())?.fs_len(fname).map_err(|_| ())
    }

    /// Reclaims any unreferenced content-addressed backing files queued after
    /// package updates or removals.
    pub fn reclaim_unreferenced_backing_files(&mut self) {
        if self.pending_reclaim_digests.is_empty() {
            return;
        }
        let pending = core::mem::take(&mut self.pending_reclaim_digests);
        for digest in pending {
            if !self.is_digest_block_referenced(&digest) {
                let fname = Self::pkg_data_file_name_for_digest(&digest);
                let _ = self.remove_backing_file(&fname);
            }
        }
    }

    /// Phase 2 of the orphan sweep for one collected candidate: gate it, and
    /// delete it only when the gate says it is an orphan.
    ///
    /// The two rules, in order, and why the order is the whole safety story:
    ///
    /// 1. A name the store's naming rule cannot parse is never touched. It is
    ///    a foreign file, a garbage name, or a corruption artifact -- none of
    ///    them are the store's to delete.
    /// 2. A name whose tag any restored blob carries is referenced, and the
    ///    delete call is unreachable for it: the reference check *gates* the
    ///    delete, so a referenced file cannot be deleted by construction, not
    ///    merely by a test passing. (A file name only carries the tag, so the
    ///    check is the tag-level superset of `is_digest_block_referenced`;
    ///    see [`Self::is_tag_block_referenced`] for why that cannot delete a
    ///    referenced file.)
    ///
    /// A deletion failure is logged and counted, never fatal: orphans are
    /// inert (launch consults the registry and the journal, never the bare
    /// medium), so a failed cleanup costs bounded space until the next boot,
    /// while bricking the boot over a janitor would cost the device.
    fn sweep_visit(&self, name: &str, removed: &mut usize, failed: &mut usize) {
        let Some(tag) = Self::pkg_backing_tag_from_name(name) else {
            return;
        };
        if self.is_tag_block_referenced(tag) {
            return;
        }
        match self.remove_backing_file(name) {
            Ok(()) => *removed += 1,
            Err(()) => {
                *failed += 1;
                crate::console::print_line(&format!(
                    "[PACKAGE] orphan sweep: deletion of '{}' failed; the orphan is inert and the next boot retries.",
                    name
                ));
            }
        }
    }

    /// The cross-boot orphan sweep: delete every content-addressed backing
    /// file on the medium whose tag no restored blob references.
    ///
    /// WHY this exists and the RAM reclaim does not cover it: `put_verified`
    /// writes the block-backed payload file *before* the journal commit. A
    /// power loss in that window leaves the file on the medium with no blob
    /// referencing it, and `pending_reclaim_digests` -- the RAM queue the
    /// reclaim above drains -- was never populated for it. Repeated crashes
    /// during oversized installs would otherwise accumulate orphans until the
    /// disk fills (after which installs fail closed at the reserve, so the
    /// leak is bounded by the medium, not by correctness). This sweep runs
    /// once per boot, after the restored blob set is final, and reclaims what
    /// no boot will ever reference again.
    ///
    /// WHY it is idempotent and crash-safe: each deletion goes through the
    /// platform's `fs_remove` -- the existing transactional delete path, with
    /// its own recovery -- so a power loss mid-sweep leaves either the file
    /// (the next boot's sweep retries) or a cleanly deleted file. Nothing the
    /// sweep does depends on having completed before.
    ///
    /// WHY a missing lister is a silent no-op: the platform cannot enumerate
    /// (no InterFS mount -- the current AArch64/RISC-V state, where every
    /// `fs_*` operation fails closed and block-backed payloads cannot be
    /// written in the first place). There is nothing to sweep and nothing to
    /// say; the console would repeat the same line every boot about a
    /// capability the platform never claimed.
    fn sweep_orphan_backing_files(&self) {
        let Some(lister) = self.active_backing_lister() else {
            return;
        };
        // WHY two phases -- collect every candidate name first, delete only
        // after the enumeration has returned: a platform lister may hold the
        // medium's lock across the whole scan (the x86 facade holds the ATA
        // device lock for its enumeration), and the store's delete path takes
        // that same lock. Deleting from inside the enumeration callback would
        // re-enter a non-reentrant lock and hang the boot -- the exact failure
        // the bounded-work rule exists to prevent.
        //
        // WHY the collection is bounded: the lister contract allows at most
        // one visit per inode (`storage::interfs::MAX_INODES`), and the cap
        // below is enforced here as well, so a misbehaving lister cannot grow
        // the sweep without bound. A truncated enumeration logs and leaves
        // the remainder to the next boot -- the sweep is idempotent.
        let cap = crate::storage::interfs::MAX_INODES as usize;
        let mut candidates: Vec<String> = Vec::new();
        let mut truncated = false;
        lister(&mut |name| {
            if candidates.len() >= cap {
                truncated = true;
                return false;
            }
            candidates.push(name.to_string());
            true
        });
        let mut removed = 0usize;
        let mut failed = 0usize;
        for name in &candidates {
            self.sweep_visit(name, &mut removed, &mut failed);
        }
        if truncated {
            crate::console::print_line(
                "[PACKAGE] orphan backing-file sweep: enumeration exceeded the inode-table bound; the remainder retries at the next boot.",
            );
        }
        if removed != 0 || failed != 0 {
            crate::console::print_line(&format!(
                "[PACKAGE] orphan backing-file sweep: removed {} unreferenced file(s), {} deletion failure(s).",
                removed, failed
            ));
        }
    }

    pub fn put(&mut self, package_id: &str, version: (u16, u16, u16), bytes: &[u8]) -> Result<(), ()> {
        if !crate::package::rapp::is_valid_package_id(package_id) {
            return Err(());
        }
        if bytes.is_empty() || bytes.len() > MAX_BLOB_SIZE {
            return Err(());
        }
        let existing_idx = self.blobs.iter().position(|b| b.package_id == package_id);
        if existing_idx.is_none() && self.blobs.len() >= MAX_BLOBS {
            return Err(());
        }
        let code_digest = crate::crypto::Sha256::digest(bytes);
        let new_blob = PackageBlob {
            package_id: package_id.to_string(),
            version,
            code_digest,
            payload: PackagePayload::Inline(bytes.to_vec()),
        };
        let previous_entry = if let Some(idx) = existing_idx {
            Some((idx, core::mem::replace(&mut self.blobs[idx], new_blob)))
        } else {
            self.blobs.push(new_blob);
            None
        };
        if self.persist().is_err() {
            match previous_entry {
                Some((idx, prev)) => {
                    self.blobs[idx] = prev;
                }
                None => {
                    self.blobs.pop();
                }
            }
            return Err(());
        }
        if let Some((_, prev)) = previous_entry {
            if let Some(old_digest) = prev.backing_digest() {
                self.pending_reclaim_digests.push(old_digest);
                self.reclaim_unreferenced_backing_files();
            }
        }
        Ok(())
    }

    pub fn put_verified(
        &mut self,
        package_id: &str,
        version: (u16, u16, u16),
        code_digest: [u8; 32],
        bytes: &[u8],
    ) -> Result<(), ()> {
        if !crate::package::rapp::is_valid_package_id(package_id) {
            return Err(());
        }
        if bytes.is_empty() || bytes.len() > MAX_RUNTIME_ARTIFACT_SIZE {
            return Err(());
        }
        let existing_idx = self.blobs.iter().position(|b| b.package_id == package_id);
        let existing_len = existing_idx.map(|i| self.blobs[i].len()).unwrap_or(0);
        if existing_idx.is_none() && self.blobs.len() >= MAX_BLOBS {
            return Err(());
        }
        let new_total = self
            .total_bytes()
            .saturating_sub(existing_len)
            .checked_add(bytes.len())
            .ok_or(())?;
        if new_total > MAX_TOTAL_STORE_BYTES {
            return Err(());
        }

        // Write the new generation's content-addressed backing file FIRST so an
        // interrupted write or failed journal commit never overwrites the active generation.
        let payload = if bytes.len() > MAX_BLOB_SIZE {
            let fname = Self::pkg_data_file_name_for_digest(&code_digest);
            self.write_backing_file(&fname, bytes)?;
            PackagePayload::BlockBacked {
                len: bytes.len(),
                digest: code_digest,
            }
        } else {
            PackagePayload::Inline(bytes.to_vec())
        };

        let new_blob = PackageBlob {
            package_id: package_id.to_string(),
            version,
            code_digest,
            payload,
        };
        let previous_entry = if let Some(idx) = existing_idx {
            Some((idx, core::mem::replace(&mut self.blobs[idx], new_blob)))
        } else {
            self.blobs.push(new_blob);
            None
        };

        // Fail closed if persistence fails rather than silently drifting between
        // registry and blob store.
        if self.persist().is_err() {
            match previous_entry {
                Some((idx, prev)) => {
                    self.blobs[idx] = prev;
                }
                None => {
                    self.blobs.pop();
                }
            }
            if bytes.len() > MAX_BLOB_SIZE && !self.is_digest_block_referenced(&code_digest) {
                let fname = Self::pkg_data_file_name_for_digest(&code_digest);
                let _ = self.remove_backing_file(&fname);
            }
            return Err(());
        }

        if let Some((_, prev)) = previous_entry {
            if let Some(old_digest) = prev.backing_digest() {
                if old_digest != code_digest {
                    self.pending_reclaim_digests.push(old_digest);
                    self.reclaim_unreferenced_backing_files();
                }
            }
        }
        Ok(())
    }

    pub fn put_runtime(&mut self, package_id: &str, version: (u16, u16, u16), bytes: &[u8]) -> Result<(), ()> {
        if !crate::package::rapp::is_valid_package_id(package_id) {
            return Err(());
        }
        // Accept only what the PKG1 journal can persist; a larger payload cannot be
        // encoded and is refused rather than accepted as a non-durable drift.
        if bytes.is_empty() || bytes.len() > MAX_BLOB_SIZE {
            return Err(());
        }
        let existing_idx = self.blobs.iter().position(|b| b.package_id == package_id);
        let existing_len = existing_idx.map(|i| self.blobs[i].len()).unwrap_or(0);
        if existing_idx.is_none() && self.blobs.len() >= MAX_BLOBS {
            return Err(());
        }
        let new_total = self
            .total_bytes()
            .saturating_sub(existing_len)
            .checked_add(bytes.len())
            .ok_or(())?;
        if new_total > MAX_TOTAL_STORE_BYTES {
            return Err(());
        }
        let code_digest = crate::crypto::Sha256::digest(bytes);
        let new_blob = PackageBlob {
            package_id: package_id.to_string(),
            version,
            code_digest,
            payload: PackagePayload::Inline(bytes.to_vec()),
        };
        let previous_entry = if let Some(idx) = existing_idx {
            Some((idx, core::mem::replace(&mut self.blobs[idx], new_blob)))
        } else {
            self.blobs.push(new_blob);
            None
        };
        // Fail closed: a persist failure rolls the in-RAM store back.
        if self.persist().is_err() {
            match previous_entry {
                Some((idx, prev)) => {
                    self.blobs[idx] = prev;
                }
                None => {
                    self.blobs.pop();
                }
            }
            return Err(());
        }
        if let Some((_, prev)) = previous_entry {
            if let Some(old_digest) = prev.backing_digest() {
                self.pending_reclaim_digests.push(old_digest);
                self.reclaim_unreferenced_backing_files();
            }
        }
        Ok(())
    }

    pub fn append_runtime(&mut self, package_id: &str, chunk: &[u8]) -> Result<(), ()> {
        if !crate::package::rapp::is_valid_package_id(package_id) {
            return Err(());
        }
        if chunk.is_empty() {
            return Err(());
        }
        let idx = self.blobs.iter().position(|b| b.package_id == package_id).ok_or(())?;
        let cur_len = self.blobs[idx].len();
        let new_blob_len = cur_len.checked_add(chunk.len()).ok_or(())?;
        // Never grow a blob past what the PKG1 record can persist.
        if new_blob_len > MAX_BLOB_SIZE {
            return Err(());
        }
        let new_total = self.total_bytes().checked_add(chunk.len()).ok_or(())?;
        if new_total > MAX_TOTAL_STORE_BYTES {
            return Err(());
        }
        let prev_digest = self.blobs[idx].code_digest;
        let prev_len = {
            let b = &mut self.blobs[idx];
            match &mut b.payload {
                PackagePayload::Inline(vec) => {
                    let old_len = vec.len();
                    vec.extend_from_slice(chunk);
                    b.code_digest = crate::crypto::Sha256::digest(vec);
                    old_len
                }
                PackagePayload::BlockBacked { .. } => return Err(()),
            }
        };
        if self.persist().is_err() {
            let b = &mut self.blobs[idx];
            if let PackagePayload::Inline(vec) = &mut b.payload {
                vec.truncate(prev_len);
            }
            b.code_digest = prev_digest;
            return Err(());
        }
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&PackageBlob> {
        self.blobs.iter().find(|b| b.package_id == id)
    }

    /// Reads a stored payload through this instance's backend (the platform
    /// backend in production, a test override in host tests).
    pub fn read_payload(&self, id: &str, offset: usize, out: &mut [u8]) -> Result<usize, ()> {
        let blob = self.get(id).ok_or(())?;
        let backend = self.active_backend().ok_or(())?;
        read_blob_range(blob, backend, offset, out)
    }

    /// Reads and verifies a stored payload through this instance's backend.
    ///
    /// WHY this exists: `PackageBlob::read_all_verified` uses the process-global
    /// backend, which a per-instance test override is not. The store-level
    /// method threads the same backend that wrote or restored the blob, so a
    /// block-backed payload verifies through the seam that owns it.
    pub fn read_all_verified(&self, id: &str) -> Result<Vec<u8>, ()> {
        let blob = self.get(id).ok_or(())?;
        let backend = self.active_backend().ok_or(())?;
        read_blob_verified(blob, backend)
    }

    pub fn remove(&mut self, id: &str) -> Result<bool, ()> {
        let Some(pos) = self.blobs.iter().position(|b| b.package_id == id) else {
            return Ok(false);
        };
        let removed = self.blobs.remove(pos);
        if self.persist().is_err() {
            self.blobs.insert(pos, removed);
            return Err(());
        }
        if let Some(digest) = removed.backing_digest() {
            self.pending_reclaim_digests.push(digest);
            self.reclaim_unreferenced_backing_files();
        }
        Ok(true)
    }

    fn persist(&self) -> Result<(), ()> {
        #[cfg(test)]
        if self.persist_mode.get() == 2 {
            return Err(());
        }
        #[cfg(test)]
        let mock = self.mock_mode();
        #[cfg(not(test))]
        let mock = false;
        let backend = self.active_backend();
        if !mock && backend.is_none() {
            // WHY fail closed: without a platform seam the store cannot durably
            // commit, and a RAM-only write would drift from the registry.
            return Err(());
        }
        // WHY the backend's capacity and not a literal: the journal payload
        // capacity is 65024 on every platform. The old 65472 advertised a
        // 448-byte band the journal refused, so a record there rolled back.
        let capacity = backend.map(|b| b.record_capacity).unwrap_or(RECORD_CAPACITY);
        // Fast path: if every blob is inline and fits in the journal record,
        // keep the legacy PKG1 format for full backward compatibility.
        let fits_pkg1 = {
            let mut need = 5usize;
            let mut ok = true;
            for b in &self.blobs {
                let PackagePayload::Inline(bytes) = &b.payload else {
                    ok = false;
                    break;
                };
                if !crate::package::rapp::is_valid_package_id(&b.package_id) || bytes.len() > MAX_BLOB_SIZE {
                    ok = false;
                    break;
                }
                match need.checked_add(1 + b.package_id.len() + 6 + 4 + bytes.len()) {
                    Some(n) if n <= capacity => need = n,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            ok
        };
        if fits_pkg1 {
            let mut out = Vec::with_capacity(capacity);
            out.resize(capacity, 0);
            out[..4].copy_from_slice(b"PKG1");
            out[4] = self.blobs.len() as u8;
            let mut p = 5;
            for b in &self.blobs {
                let PackagePayload::Inline(bytes) = &b.payload else {
                    return Err(());
                };
                let id = b.package_id.as_bytes();
                if !crate::package::rapp::is_valid_package_id(&b.package_id)
                    || p + 1 + id.len() + 6 + 4 + bytes.len() > out.len()
                {
                    return Err(());
                }
                out[p] = id.len() as u8;
                p += 1;
                out[p..p + id.len()].copy_from_slice(id);
                p += id.len();
                out[p..p + 2].copy_from_slice(&b.version.0.to_le_bytes());
                out[p + 2..p + 4].copy_from_slice(&b.version.1.to_le_bytes());
                out[p + 4..p + 6].copy_from_slice(&b.version.2.to_le_bytes());
                p += 6;
                out[p..p + 4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                p += 4;
                out[p..p + bytes.len()].copy_from_slice(bytes);
                p += bytes.len();
            }
            if mock {
                #[cfg(test)]
                {
                    *self.mock_journal.borrow_mut() = Some(out[..p].to_vec());
                    return Ok(());
                }
            }
            let backend = backend.expect("checked above");
            return backend.commit_record(&out[..p]).map_err(|_| ());
        }

        // PKG2 path: payloads exceeding MAX_BLOB_SIZE (real Android APKs up to
        // MAX_RUNTIME_ARTIFACT_SIZE) are persisted durably in content-addressed
        // files on the persistent block filesystem and referenced by SHA-256
        // digest + length in the PKG2 journal.
        let mut out = Vec::with_capacity(capacity);
        out.resize(capacity, 0);
        out[..4].copy_from_slice(b"PKG2");
        out[4] = self.blobs.len() as u8;
        let mut p = 5usize;
        for b in &self.blobs {
            let id = b.package_id.as_bytes();
            let blen = b.len();
            if !crate::package::rapp::is_valid_package_id(&b.package_id)
                || blen == 0
                || blen > MAX_RUNTIME_ARTIFACT_SIZE
            {
                return Err(());
            }
            match &b.payload {
                PackagePayload::Inline(bytes)
                    if bytes.len() <= MAX_BLOB_SIZE
                        && p.saturating_add(1 + id.len() + 6 + 1 + 4 + bytes.len()) <= out.len() =>
                {
                    out[p] = id.len() as u8;
                    p += 1;
                    out[p..p + id.len()].copy_from_slice(id);
                    p += id.len();
                    out[p..p + 2].copy_from_slice(&b.version.0.to_le_bytes());
                    out[p + 2..p + 4].copy_from_slice(&b.version.1.to_le_bytes());
                    out[p + 4..p + 6].copy_from_slice(&b.version.2.to_le_bytes());
                    p += 6;
                    out[p] = 0;
                    p += 1; // inline payload
                    out[p..p + 4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                    p += 4;
                    out[p..p + bytes.len()].copy_from_slice(bytes);
                    p += bytes.len();
                }
                PackagePayload::Inline(bytes) => {
                    if p + 1 + id.len() + 6 + 1 + 4 + 32 > out.len() {
                        return Err(());
                    }
                    let fname = Self::pkg_data_file_name_for_digest(&b.code_digest);
                    self.write_backing_file(&fname, bytes)?;
                    out[p] = id.len() as u8;
                    p += 1;
                    out[p..p + id.len()].copy_from_slice(id);
                    p += id.len();
                    out[p..p + 2].copy_from_slice(&b.version.0.to_le_bytes());
                    out[p + 2..p + 4].copy_from_slice(&b.version.1.to_le_bytes());
                    out[p + 4..p + 6].copy_from_slice(&b.version.2.to_le_bytes());
                    p += 6;
                    out[p] = 1;
                    p += 1; // block-store-backed payload
                    out[p..p + 4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                    p += 4;
                    out[p..p + 32].copy_from_slice(&b.code_digest);
                    p += 32;
                }
                PackagePayload::BlockBacked { len, digest } => {
                    if p + 1 + id.len() + 6 + 1 + 4 + 32 > out.len() {
                        return Err(());
                    }
                    out[p] = id.len() as u8;
                    p += 1;
                    out[p..p + id.len()].copy_from_slice(id);
                    p += id.len();
                    out[p..p + 2].copy_from_slice(&b.version.0.to_le_bytes());
                    out[p + 2..p + 4].copy_from_slice(&b.version.1.to_le_bytes());
                    out[p + 4..p + 6].copy_from_slice(&b.version.2.to_le_bytes());
                    p += 6;
                    out[p] = 1;
                    p += 1; // block-store-backed payload
                    out[p..p + 4].copy_from_slice(&(*len as u32).to_le_bytes());
                    p += 4;
                    out[p..p + 32].copy_from_slice(digest);
                    p += 32;
                }
            }
        }
        if mock {
            #[cfg(test)]
            {
                *self.mock_journal.borrow_mut() = Some(out[..p].to_vec());
                return Ok(());
            }
        }
        let backend = backend.expect("checked above");
        backend.commit_record(&out[..p]).map_err(|_| ())
    }

    #[cfg(test)]
    pub fn set_persist_for_test(&mut self, mode: u8) {
        self.persist_mode.set(mode);
    }

    #[cfg(test)]
    pub fn insert_for_test(&mut self, package_id: &str, version: (u16, u16, u16), bytes: &[u8]) {
        let code_digest = crate::crypto::Sha256::digest(bytes);
        self.blobs.retain(|b| b.package_id != package_id);
        self.blobs.push(PackageBlob {
            package_id: package_id.to_string(),
            version,
            code_digest,
            payload: PackagePayload::Inline(bytes.to_vec()),
        });
    }

    #[cfg(test)]
    pub fn remove_for_test(&mut self, package_id: &str) {
        self.blobs.retain(|b| b.package_id != package_id);
    }

    pub fn restore(&mut self) {
        // WHY the backend's capacity: the record buffer must be at least the
        // journal payload capacity, and the platform supplies it. With no
        // backend the restore is a no-op rather than reading a stale bound.
        let capacity = self
            .active_backend()
            .map(|b| b.record_capacity)
            .unwrap_or(RECORD_CAPACITY);
        let mut b = Vec::with_capacity(capacity);
        b.resize(capacity, 0);
        let len = match self.load_record(&mut b) {
            Some(len) => len,
            None => return,
        };
        if len < 5 {
            return;
        }
        let is_pkg2 = match &b[..4] {
            b"PKG1" => false,
            b"PKG2" => true,
            _ => return,
        };

        let n = b[4] as usize;
        if n > MAX_BLOBS {
            return;
        }

        let mut restored = Vec::with_capacity(n);
        let mut total_restored = 0usize;
        let mut p = 5usize;
        for _ in 0..n {
            if p >= len {
                return;
            }
            let il = b[p] as usize;
            p += 1;
            if il == 0 || il > crate::package::rapp::RAPP_MAX_PACKAGE_ID_LEN {
                return;
            }
            let min_hdr = if is_pkg2 { il + 11 } else { il + 10 };
            if p.checked_add(min_hdr).map(|end| end > len).unwrap_or(true) {
                return;
            }
            let id = match core::str::from_utf8(&b[p..p + il]).ok() {
                Some(v) => v,
                None => return,
            };
            if !crate::package::rapp::is_valid_package_id(id) {
                return;
            }
            if restored.iter().any(|entry: &PackageBlob| entry.package_id == id) {
                return;
            }
            p += il;

            let v = (
                u16::from_le_bytes([b[p], b[p + 1]]),
                u16::from_le_bytes([b[p + 2], b[p + 3]]),
                u16::from_le_bytes([b[p + 4], b[p + 5]]),
            );
            p += 6;
            let storage_kind = if is_pkg2 {
                let k = b[p];
                p += 1;
                k
            } else {
                0u8
            };
            let dl = u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]]) as usize;
            p += 4;

            let (payload, code_digest) = match storage_kind {
                0 => {
                    if dl == 0 || dl > MAX_BLOB_SIZE || p.checked_add(dl).map(|end| end > len).unwrap_or(true) {
                        return;
                    }
                    let bytes = b[p..p + dl].to_vec();
                    p += dl;
                    let digest = crate::crypto::Sha256::digest(&bytes);
                    (PackagePayload::Inline(bytes), digest)
                }
                1 if is_pkg2 => {
                    if dl == 0
                        || dl > MAX_RUNTIME_ARTIFACT_SIZE
                        || p.checked_add(32).map(|end| end > len).unwrap_or(true)
                    {
                        return;
                    }
                    let mut expected_digest = [0u8; 32];
                    expected_digest.copy_from_slice(&b[p..p + 32]);
                    p += 32;
                    let fname = Self::pkg_data_file_name_for_digest(&expected_digest);
                    let Ok(actual_len) = self.backing_file_len(&fname) else {
                        crate::console::print_line(&format!(
                            "[PACKAGE] restore skipped: missing block-backed payload for '{}'",
                            id
                        ));
                        // WHY skip instead of aborting the whole restore: the
                        // journal record is still structurally sound; one
                        // missing content-addressed file must not make every
                        // installed package unlaunchable. The affected id is
                        // simply absent, so its launch fails closed while the
                        // other entries restore.
                        continue;
                    };
                    if actual_len != dl as u64 {
                        crate::console::print_line(&format!(
                            "[PACKAGE] restore skipped: size mismatch on block-backed payload for '{}' (expected {}, got {})",
                            id,
                            dl,
                            actual_len
                        ));
                        continue;
                    }
                    (
                        PackagePayload::BlockBacked {
                            len: dl,
                            digest: expected_digest,
                        },
                        expected_digest,
                    )
                }
                _ => return,
            };
            total_restored = match total_restored.checked_add(dl) {
                Some(t) if t <= MAX_TOTAL_STORE_BYTES => t,
                _ => return,
            };
            restored.push(PackageBlob {
                package_id: id.to_string(),
                version: v,
                code_digest,
                payload,
            });
        }

        if p != len {
            return;
        }
        let previous = core::mem::replace(&mut self.blobs, restored);
        for old in previous {
            if let Some(old_digest) = old.backing_digest() {
                if !self.is_digest_block_referenced(&old_digest) {
                    self.pending_reclaim_digests.push(old_digest);
                }
            }
        }
        self.reclaim_unreferenced_backing_files();
        // WHY the cross-boot sweep runs here and only here: after the restored
        // blob set is final and the RAM-queued reclaim has run, but before
        // `restore` returns -- so every surface that runs after the restore
        // (the registry reconcile, launch, the install lifecycle) observes a
        // store whose backing files are settled, and the sweep can never
        // delete a file a later phase of the same boot still needs to read.
        //
        // WHY only on this success path: every early return above means the
        // journal was absent, unreadable or structurally unsound, so what is
        // referenced was NOT established. Sweeping against an unknown set
        // could delete a payload the next boot's readable journal still
        // references; orphans are inert and the next boot retries.
        self.sweep_orphan_backing_files();
    }
}
pub static PACKAGE_BLOB_STORE:Mutex<PackageBlobStore>=Mutex::new(PackageBlobStore::new());

/// Temporary staged candidate package artifact awaiting verification by ACR.
#[derive(Clone)]
pub struct CandidateArtifact {
    pub handle: u32,
    pub caller_task_id: u64,
    pub package_name: String,
    pub expected_len: usize,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateOwner {
    Process(u64),
    System,
}

impl CandidateOwner {
    pub const fn process(task_id: u64) -> Option<Self> {
        if task_id == 0 { None } else { Some(Self::Process(task_id)) }
    }

    fn task_id(self) -> Option<u64> {
        match self {
            Self::Process(task_id) if task_id != 0 => Some(task_id),
            _ => None,
        }
    }
}

impl From<u64> for CandidateOwner {
    fn from(task_id: u64) -> Self {
        Self::Process(task_id)
    }
}

impl CandidateArtifact {
    pub fn compute_digest(&self) -> [u8; 32] {
        crate::crypto::Sha256::digest(&self.bytes)
    }
}

/// Why a candidate artifact operation was refused.
///
/// WHY the reason is carried instead of a bare unit error: "there is no such
/// artifact" and "the artifact belongs to another task" are different facts
/// with different remedies, and the caller has to answer them differently. A
/// unit error forced the syscall to report an ownership violation as a
/// missing file, which told an unauthorized reader that the handle did not
/// exist at all while telling the platform nothing about the refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateError {
    /// No staged candidate carries this handle.
    NotFound,
    /// The staged candidate carries this handle but belongs to another task.
    NotOwner,
    /// The request itself was refused: an empty chunk, an oversized chunk, or
    /// a staging session table with no room for another entry.
    Refused,
}

/// Out-of-band store for unverified candidate package artifacts.
pub struct CandidateArtifactStore {
    candidates: Vec<CandidateArtifact>,
    next_handle: u32,
}

impl CandidateArtifactStore {
    pub const fn new() -> Self {
        Self {
            candidates: Vec::new(),
            next_handle: 1,
        }
    }

    /// Allocates a non-zero handle that does not collide with any live candidate.
    fn alloc_handle(&mut self) -> Result<u32, CandidateError> {
        let mut candidate = if self.next_handle == 0 { 1 } else { self.next_handle };
        for _ in 0..=self.candidates.len() {
            if !self.candidates.iter().any(|c| c.handle == candidate) {
                let next = candidate.wrapping_add(1);
                self.next_handle = if next == 0 { 1 } else { next };
                return Ok(candidate);
            }
            candidate = candidate.wrapping_add(1);
            if candidate == 0 {
                candidate = 1;
            }
        }
        Err(CandidateError::Refused)
    }

    fn accounted_bytes(candidate: &CandidateArtifact) -> usize {
        candidate.bytes.len().max(candidate.expected_len)
    }

    fn total_candidate_bytes(&self) -> usize {
        self.candidates
            .iter()
            .fold(0usize, |acc, c| acc.saturating_add(Self::accounted_bytes(c)))
    }

    fn total_candidate_bytes_excluding(&self, exclude_pos: usize) -> usize {
        self.candidates
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != exclude_pos)
            .fold(0usize, |acc, (_, c)| acc.saturating_add(Self::accounted_bytes(c)))
    }

    /// Number of active candidate staging sessions currently held in memory.
    pub fn active_session_count(&self) -> usize {
        self.candidates.len()
    }

    /// Allocates an out-of-band candidate staging session.
    pub fn allocate_session(&mut self, package_name: &str, expected_len: usize) -> Result<u32, ()> {
        if self.candidates.len() >= 8 || expected_len == 0 || expected_len > MAX_RUNTIME_ARTIFACT_SIZE {
            return Err(());
        }
        let new_total = self.total_candidate_bytes().checked_add(expected_len).ok_or(())?;
        if new_total > MAX_TOTAL_CANDIDATE_BYTES {
            return Err(());
        }
        let h = self.alloc_handle().map_err(|_| ())?;
        self.candidates.push(CandidateArtifact {
            handle: h,
            caller_task_id: 0,
            package_name: String::from(package_name),
            expected_len,
            bytes: Vec::new(),
        });
        Ok(h)
    }

    /// Pre-reserves exact backing storage for a trusted/VFS-staged candidate session
    /// so large payloads do not power-of-two double past the kernel heap limit.
    pub fn reserve_session_exact(&mut self, handle: u32, len: usize) -> Result<(), ()> {
        let cand = self.candidates.iter_mut().find(|c| c.handle == handle).ok_or(())?;
        cand.bytes.try_reserve_exact(len).map_err(|_| ())
    }

    /// Appends a raw chunk to an existing candidate staging session.
    pub fn append_chunk(&mut self, handle: u32, chunk: &[u8]) -> Result<(), ()> {
        let pos = self.candidates.iter().position(|c| c.handle == handle).ok_or(())?;
        let new_len = self.candidates[pos].bytes.len().checked_add(chunk.len()).ok_or(())?;
        if new_len > MAX_RUNTIME_ARTIFACT_SIZE {
            return Err(());
        }
        let new_accounted = new_len.max(self.candidates[pos].expected_len);
        let new_total = self
            .total_candidate_bytes_excluding(pos)
            .checked_add(new_accounted)
            .ok_or(())?;
        if new_total > MAX_TOTAL_CANDIDATE_BYTES {
            return Err(());
        }
        self.candidates[pos].bytes.extend_from_slice(chunk);
        Ok(())
    }

    /// Returns a reference to a candidate artifact session by handle.
    pub fn get_candidate(&self, handle: u32) -> Option<&CandidateArtifact> {
        self.candidates.iter().find(|c| c.handle == handle)
    }

    /// Returns a candidate only when the requester owns it.
    pub fn get_candidate_owned(
        &self,
        handle: u32,
        owner: impl Into<CandidateOwner>,
    ) -> Result<&CandidateArtifact, CandidateError> {
        let candidate = self.candidates.iter().find(|c| c.handle == handle).ok_or(CandidateError::NotFound)?;
        if !Self::is_owned_by(candidate, owner.into()) {
            return Err(CandidateError::NotOwner);
        }
        Ok(candidate)
    }

    fn is_owned_by(candidate: &CandidateArtifact, owner: CandidateOwner) -> bool {
        match owner {
            CandidateOwner::Process(caller_task_id) => {
                caller_task_id != 0 && candidate.caller_task_id == caller_task_id
            }
            CandidateOwner::System => true,
        }
    }

    pub fn stage_chunk(
        &mut self,
        handle: u32,
        owner: impl Into<CandidateOwner>,
        chunk: &[u8],
        append: bool,
    ) -> Result<u32, CandidateError> {
        let owner = owner.into();
        if chunk.is_empty() {
            return Err(CandidateError::Refused);
        }
        if handle == 0 {
            let owner_task_id = owner.task_id();
            if matches!(owner, CandidateOwner::Process(_)) && owner_task_id.is_none() {
                return Err(CandidateError::NotOwner);
            }
            if self.candidates.len() >= 8 {
                return Err(CandidateError::Refused);
            }
            if chunk.len() > MAX_RUNTIME_ARTIFACT_SIZE {
                return Err(CandidateError::Refused);
            }
            let new_total = self
                .total_candidate_bytes()
                .checked_add(chunk.len())
                .ok_or(CandidateError::Refused)?;
            if new_total > MAX_TOTAL_CANDIDATE_BYTES {
                return Err(CandidateError::Refused);
            }
            let h = self.alloc_handle()?;
            self.candidates.push(CandidateArtifact {
                handle: h,
                caller_task_id: owner_task_id.unwrap_or(0),
                package_name: String::new(),
                expected_len: chunk.len(),
                bytes: chunk.to_vec(),
            });
            Ok(h)
        } else {
            let pos = self
                .candidates
                .iter()
                .position(|c| c.handle == handle)
                .ok_or(CandidateError::NotFound)?;
            if !Self::is_owned_by(&self.candidates[pos], owner) {
                return Err(CandidateError::NotOwner);
            }
            let other_total = self.total_candidate_bytes_excluding(pos);
            if append {
                let new_len = self.candidates[pos]
                    .bytes
                    .len()
                    .checked_add(chunk.len())
                    .ok_or(CandidateError::Refused)?;
                if new_len > MAX_RUNTIME_ARTIFACT_SIZE {
                    return Err(CandidateError::Refused);
                }
                let new_accounted = new_len.max(self.candidates[pos].expected_len);
                let new_total = other_total
                    .checked_add(new_accounted)
                    .ok_or(CandidateError::Refused)?;
                if new_total > MAX_TOTAL_CANDIDATE_BYTES {
                    return Err(CandidateError::Refused);
                }
                self.candidates[pos].bytes.extend_from_slice(chunk);
            } else {
                if chunk.len() > MAX_RUNTIME_ARTIFACT_SIZE {
                    return Err(CandidateError::Refused);
                }
                let new_accounted = chunk.len().max(self.candidates[pos].expected_len);
                let new_total = other_total
                    .checked_add(new_accounted)
                    .ok_or(CandidateError::Refused)?;
                if new_total > MAX_TOTAL_CANDIDATE_BYTES {
                    return Err(CandidateError::Refused);
                }
                self.candidates[pos].bytes.clear();
                self.candidates[pos].bytes.extend_from_slice(chunk);
            }
            Ok(handle)
        }
    }

    /// Reads a chunk from a staged candidate artifact for userspace verification.
    pub fn read_chunk(
        &self,
        handle: u32,
        owner: impl Into<CandidateOwner>,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, CandidateError> {
        let owner = owner.into();
        let candidate = self.candidates.iter().find(|c| c.handle == handle).ok_or(CandidateError::NotFound)?;
        if !Self::is_owned_by(candidate, owner) {
            return Err(CandidateError::NotOwner);
        }
        if offset >= candidate.bytes.len() {
            return Ok(0);
        }
        let available = candidate.bytes.len() - offset;
        let to_copy = core::cmp::min(available, out.len());
        out[..to_copy].copy_from_slice(&candidate.bytes[offset..offset + to_copy]);
        Ok(to_copy)
    }

    /// Consumes and removes a candidate artifact upon atomic registration promotion.
    pub fn take_candidate(
        &mut self,
        handle: u32,
        owner: impl Into<CandidateOwner>,
    ) -> Result<CandidateArtifact, CandidateError> {
        let owner = owner.into();
        let pos = self.candidates.iter().position(|c| c.handle == handle).ok_or(CandidateError::NotFound)?;
        if !Self::is_owned_by(&self.candidates[pos], owner) {
            return Err(CandidateError::NotOwner);
        }
        Ok(self.candidates.remove(pos))
    }

    /// Transfers a platform-owned candidate to the authenticated coordinator that will verify it.
    pub fn claim_candidate(&mut self, handle: u32, caller_task_id: u64) -> Result<(), ()> {
        if caller_task_id == 0 {
            return Err(());
        }
        let candidate = self.candidates.iter_mut().find(|c| c.handle == handle).ok_or(())?;
        if candidate.caller_task_id != 0 {
            return Err(());
        }
        candidate.caller_task_id = caller_task_id;
        Ok(())
    }

    /// Discards a candidate artifact.
    pub fn discard(&mut self, handle: u32, owner: impl Into<CandidateOwner>) -> Result<(), CandidateError> {
        let owner = owner.into();
        let pos = self.candidates.iter().position(|c| c.handle == handle).ok_or(CandidateError::NotFound)?;
        if !Self::is_owned_by(&self.candidates[pos], owner) {
            return Err(CandidateError::NotOwner);
        }
        self.candidates.remove(pos);
        Ok(())
    }
}

pub static CANDIDATE_ARTIFACT_STORE: Mutex<CandidateArtifactStore> =
    Mutex::new(CandidateArtifactStore::new());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_runtime_enforces_persistable_bound_and_total_quota() {
        let mut store = PackageBlobStore::new();
        store.set_persist_for_test(1); // persist-capable

        // A payload above MAX_BLOB_SIZE cannot be persisted and must be refused.
        let oversized = alloc::vec![0xAAu8; MAX_BLOB_SIZE + 1];
        assert!(store.put_runtime("pkg.oversized", (1, 0, 0), &oversized).is_err());
        assert!(store.get("pkg.oversized").is_none());

        // Two max-persistable artifacts fit within MAX_TOTAL_STORE_BYTES.
        let half = alloc::vec![0x11u8; MAX_BLOB_SIZE];
        assert!(store.put_runtime("pkg.one", (1, 0, 0), &half).is_ok());
        assert!(store.put_runtime("pkg.two", (1, 0, 0), &half).is_ok());

        // Replacing an existing entry within total quota succeeds and persists.
        assert!(store.put_runtime("pkg.one", (1, 0, 1), &[0x33u8; 64]).is_ok());
        assert_eq!(store.get("pkg.one").unwrap().len(), 64);
    }

    #[test]
    fn put_runtime_rolls_back_when_persist_fails() {
        let mut store = PackageBlobStore::new();
        store.set_persist_for_test(1);
        assert!(store.put_runtime("pkg.keep", (1, 0, 0), &[0x44u8; 32]).is_ok());
        // Persist now fails: the mutation must roll back and fail closed.
        store.set_persist_for_test(2);
        assert!(store.put_runtime("pkg.keep", (2, 0, 0), &[0x55u8; 48]).is_err());
        let kept = store.get("pkg.keep").expect("rollback restores previous blob");
        assert_eq!(kept.version, (1, 0, 0));
        assert_eq!(kept.read_all_verified().unwrap(), alloc::vec![0x44u8; 32]);
        assert!(store.put_runtime("pkg.new", (1, 0, 0), &[0x66u8; 16]).is_err());
        assert!(store.get("pkg.new").is_none());
    }

    #[test]
    fn append_runtime_enforces_persistable_bound_and_rolls_back() {
        let mut store = PackageBlobStore::new();
        store.set_persist_for_test(1);
        let initial = alloc::vec![0x44u8; MAX_BLOB_SIZE - 4];
        assert!(store.put_runtime("pkg.stream", (1, 0, 0), &initial).is_ok());
        // Appending 5 bytes would exceed MAX_BLOB_SIZE and must not grow the vec.
        assert!(store.append_runtime("pkg.stream", &[1, 2, 3, 4, 5]).is_err());
        assert_eq!(store.get("pkg.stream").unwrap().len(), MAX_BLOB_SIZE - 4);
        // Appending 4 bytes reaches MAX_BLOB_SIZE exactly and persists.
        assert!(store.append_runtime("pkg.stream", &[1, 2, 3, 4]).is_ok());
        assert_eq!(store.get("pkg.stream").unwrap().len(), MAX_BLOB_SIZE);
        // A persist failure rolls the append back.
        store.set_persist_for_test(2);
        assert!(store.append_runtime("pkg.stream", &[9, 9, 9]).is_err());
        assert_eq!(store.get("pkg.stream").unwrap().len(), MAX_BLOB_SIZE);
    }

    #[test]
    fn put_verified_fails_closed_when_persist_cannot_succeed() {
        let mut store = PackageBlobStore::new();
        let bytes = alloc::vec![0x77u8; MAX_BLOB_SIZE + 1];
        let digest = crate::crypto::Sha256::digest(&bytes);

        // A payload larger than MAX_BLOB_SIZE cannot fit in the PKG1 journal record,
        // so put_verified must fail closed and leave the store untouched.
        assert!(store.put_verified("pkg.unpersistable", (1, 0, 0), digest, &bytes).is_err());
        assert!(store.get("pkg.unpersistable").is_none());

        // Even for a small payload, without an active persistent block device in unit tests,
        // persist() fails and put_verified must roll back and fail closed.
        let small = b"small-verified-blob";
        let small_digest = crate::crypto::Sha256::digest(small);
        assert!(store.put_verified("pkg.nodisk", (1, 0, 0), small_digest, small).is_err());
        assert!(store.get("pkg.nodisk").is_none());
    }

    #[test]
    fn candidate_read_and_take_are_owner_scoped() {
        let mut store = CandidateArtifactStore::new();
        let handle = store.stage_chunk(0, 42, b"candidate", false).unwrap();
        let mut out = [0u8; 9];

        assert_eq!(store.read_chunk(handle, 43, 0, &mut out), Err(CandidateError::NotOwner));
        assert_eq!(store.read_chunk(handle, 42, 0, &mut out).unwrap(), 9);
        assert_eq!(&out, b"candidate");
        assert_eq!(store.take_candidate(handle, 43).err(), Some(CandidateError::NotOwner));
        assert!(store.take_candidate(handle, 42).is_ok());
    }

    /// WHY the reason is pinned separately: a handle that does not exist and a
    /// handle that belongs to another task are different faults. A caller that
    /// cannot tell them apart cannot answer either one correctly, and an
    /// ownership violation reported as a missing file is a refusal that says
    /// nothing about what was wrong.
    #[test]
    fn a_missing_candidate_is_distinguished_from_a_foreign_one() {
        let mut store = CandidateArtifactStore::new();
        let handle = store.stage_chunk(0, 42, b"candidate", false).unwrap();
        let mut out = [0u8; 9];

        assert_eq!(
            store.read_chunk(4242, 42, 0, &mut out),
            Err(CandidateError::NotFound),
            "a handle no candidate carries must be reported as missing"
        );
        assert_eq!(
            store.take_candidate(4242, 42).err(),
            Some(CandidateError::NotFound),
            "a handle no candidate carries must be reported as missing"
        );
        assert_eq!(
            store.stage_chunk(4242, 42, b"x", true),
            Err(CandidateError::NotFound),
            "a handle no candidate carries must be reported as missing"
        );
        assert_eq!(
            store.read_chunk(handle, 43, 0, &mut out),
            Err(CandidateError::NotOwner),
            "a candidate another task owns must be reported as a refusal of ownership"
        );
        assert_eq!(
            store.stage_chunk(handle, 43, b"x", true),
            Err(CandidateError::NotOwner),
            "a candidate another task owns must be reported as a refusal of ownership"
        );
    }

    /// A candidate that no task has claimed yet is not writable by any task,
    /// including the kernel's own task id.
    ///
    /// WHY the kernel's own id is refused too: an exemption for task zero was
    /// a way for a caller to write into an artifact that belonged to nobody
    /// while the coordinator was about to claim and verify it. The bytes a
    /// coordinator verifies have to be the bytes the owner staged, so the
    /// write path has to be scoped to the owner exactly.
    #[test]
    fn an_unclaimed_candidate_is_not_writable_by_any_task() {
        let mut store = CandidateArtifactStore::new();
        let handle = store.allocate_session("pkg.unclaimed", 4).unwrap();
        store.append_chunk(handle, b"data").unwrap();

        assert_eq!(
            store.stage_chunk(handle, 0, b"x", true),
            Err(CandidateError::NotOwner),
            "the kernel's own task id must not be an ownership exemption"
        );
        assert_eq!(
            store.stage_chunk(handle, 7, b"x", true),
            Err(CandidateError::NotOwner),
            "an unclaimed candidate must not be writable by a task that does not own it"
        );
        let mut out = [0u8; 4];
        assert_eq!(store.read_chunk(handle, 7, 0, &mut out), Err(CandidateError::NotOwner));
        assert_eq!(store.read_chunk(handle, 0, 0, &mut out), Err(CandidateError::NotOwner));

        // Once the coordinator claims it, it owns the bytes it is about to verify.
        store.claim_candidate(handle, 7).unwrap();
        assert_eq!(store.stage_chunk(handle, 7, b"x", true), Ok(handle));
        assert_eq!(store.read_chunk(handle, 7, 0, &mut out).unwrap(), 4);
    }

    #[test]
    fn platform_owner_can_operate_on_candidates_for_any_process() {
        let mut store = CandidateArtifactStore::new();
        let handle = store.stage_chunk(0, CandidateOwner::Process(42), b"candidate", false).unwrap();
        let mut out = [0u8; 9];

        assert_eq!(
            store.read_chunk(handle, CandidateOwner::Process(43), 0, &mut out),
            Err(CandidateError::NotOwner)
        );
        assert_eq!(
            store.read_chunk(handle, CandidateOwner::System, 0, &mut out).unwrap(),
            9
        );
        assert_eq!(&out, b"candidate");
        assert_eq!(
            store.take_candidate(handle, CandidateOwner::Process(43)).err(),
            Some(CandidateError::NotOwner)
        );
        assert!(store.take_candidate(handle, CandidateOwner::System).is_ok());
    }

    #[test]
    fn candidate_query_remove_and_activation_paths_share_the_owner_check() {
        let mut store = CandidateArtifactStore::new();
        let handle = store.stage_chunk(0, CandidateOwner::Process(42), b"candidate", false).unwrap();

        assert_eq!(
            store.get_candidate_owned(handle, CandidateOwner::Process(43)).err(),
            Some(CandidateError::NotOwner)
        );
        assert!(store.get_candidate_owned(handle, CandidateOwner::Process(42)).is_ok());
        assert_eq!(
            store.discard(handle, CandidateOwner::Process(43)).err(),
            Some(CandidateError::NotOwner)
        );
        assert_eq!(
            store.take_candidate(handle, CandidateOwner::Process(43)).err(),
            Some(CandidateError::NotOwner)
        );
        assert!(store.discard(handle, CandidateOwner::Process(42)).is_ok());
    }

    #[test]
    fn platform_owned_candidate_can_be_claimed_once_by_its_process() {
        let mut store = CandidateArtifactStore::new();
        let handle = store.allocate_session("pkg.platform", 4).unwrap();
        store.append_chunk(handle, b"data").unwrap();

        assert_eq!(
            store.read_chunk(handle, CandidateOwner::Process(7), 0, &mut [0u8; 4]),
            Err(CandidateError::NotOwner)
        );
        assert!(store.claim_candidate(handle, 7).is_ok());
        assert!(store.claim_candidate(handle, 8).is_err());
        assert_eq!(
            store.read_chunk(handle, CandidateOwner::Process(7), 0, &mut [0u8; 4]).unwrap(),
            4
        );
    }

    #[test]
    fn candidate_ownership_can_be_claimed_once() {
        let mut store = CandidateArtifactStore::new();
        let handle = store.allocate_session("pkg.owner", 4).unwrap();
        store.append_chunk(handle, b"data").unwrap();

        assert!(store.claim_candidate(handle, 7).is_ok());
        assert!(store.claim_candidate(handle, 8).is_err());
        let mut out = [0u8; 4];
        assert!(store.read_chunk(handle, 8, 0, &mut out).is_err());
        assert_eq!(store.read_chunk(handle, 7, 0, &mut out).unwrap(), 4);
    }

    #[test]
    fn put_methods_reject_invalid_and_oversized_package_ids() {
        let mut store = PackageBlobStore::new();
        store.set_persist_for_test(1);
        let payload = b"valid-blob";
        let digest = crate::crypto::Sha256::digest(payload);

        for bad_id in ["", "org/evil", "org\\evil", "org..evil", "org\0evil", "org.interos.this_package_id_is_33"] {
            assert!(store.put(bad_id, (1, 0, 0), payload).is_err());
            assert!(store.put_verified(bad_id, (1, 0, 0), digest, payload).is_err());
            assert!(store.put_runtime(bad_id, (1, 0, 0), payload).is_err());
            assert!(store.append_runtime(bad_id, payload).is_err());
        }

        let max_id = "org.interos.valid_32_byte_pkg_id";
        assert_eq!(max_id.len(), crate::package::rapp::RAPP_MAX_PACKAGE_ID_LEN);
        assert!(store.put(max_id, (1, 0, 0), payload).is_ok());
        assert!(store.get(max_id).is_some());
    }

    #[test]
    fn candidate_handle_wraparound_skips_live_handles() {
        let mut store = CandidateArtifactStore::new();
        let h1 = store.stage_chunk(0, 10, b"first", false).unwrap();
        let h2 = store.stage_chunk(0, 10, b"second", false).unwrap();
        assert_eq!(h1, 1);
        assert_eq!(h2, 2);

        // Simulate handle counter wrapping back around to u32::MAX -> 1 -> 2.
        store.next_handle = u32::MAX;
        let h_max = store.stage_chunk(0, 10, b"max", false).unwrap();
        assert_eq!(h_max, u32::MAX);

        let h_next = store.stage_chunk(0, 10, b"wrapped", false).unwrap();
        assert_eq!(h_next, 3, "wraparound must skip live handles 1 and 2");

        let h_sess = store.allocate_session("pkg.wrap", 4).unwrap();
        assert_eq!(h_sess, 4);
    }

    #[test]
    fn candidate_store_enforces_max_total_candidate_bytes() {
        let mut store = CandidateArtifactStore::new();
        let half = MAX_RUNTIME_ARTIFACT_SIZE;
        assert_eq!(half * 2, MAX_TOTAL_CANDIDATE_BYTES);

        // Two max-sized sessions consume the entire 32 MiB global quota.
        let h1 = store.allocate_session("pkg.one", half).unwrap();
        let _h2 = store.allocate_session("pkg.two", half).unwrap();
        assert!(
            store.allocate_session("pkg.three", 1).is_err(),
            "a third session must not exceed MAX_TOTAL_CANDIDATE_BYTES"
        );
        assert_eq!(
            store.stage_chunk(0, 10, b"extra", false),
            Err(CandidateError::Refused),
            "stage_chunk must not exceed MAX_TOTAL_CANDIDATE_BYTES"
        );

        // Appending within h1's already-reserved expected_len succeeds,
        // while exceeding the quota via append_chunk is refused.
        let chunk = alloc::vec![0xABu8; 4096];
        assert!(store.append_chunk(h1, &chunk).is_ok());

        // Claim and discard h1 to release its 16 MiB reservation.
        store.claim_candidate(h1, 10).unwrap();
        store.discard(h1, 10).unwrap();

        let h3 = store.stage_chunk(0, 11, &alloc::vec![0xCDu8; half], false).unwrap();
        assert_eq!(
            store.stage_chunk(h3, 11, &[1u8], true),
            Err(CandidateError::Refused),
            "exceeding MAX_RUNTIME_ARTIFACT_SIZE or MAX_TOTAL_CANDIDATE_BYTES via stage_chunk append must be refused"
        );

        // Discard h3, then allocate a small session and verify append_chunk also obeys the remaining global quota.
        store.discard(h3, 11).unwrap();
        let h4 = store.allocate_session("pkg.four", 4).unwrap();
        assert!(store.append_chunk(h4, &alloc::vec![1u8; half]).is_ok());
        assert!(store.append_chunk(h4, &[2u8]).is_err());
    }

    #[test]
    fn stage_chunk_rejects_zero_caller_task_id() {
        let mut store = CandidateArtifactStore::new();
        assert_eq!(
            store.stage_chunk(0, 0, b"unowned", false),
            Err(CandidateError::NotOwner),
            "stage_chunk must refuse creating an unowned (task 0) candidate"
        );
        assert!(store.candidates.is_empty());
    }

    #[test]
    fn discard_rejects_zero_caller_task_id_on_unclaimed_session() {
        let mut store = CandidateArtifactStore::new();
        let handle = store.allocate_session("pkg.unclaimed", 8).unwrap();
        store.append_chunk(handle, b"payload!").unwrap();

        // Unclaimed sessions (caller_task_id == 0) must not be discardable by task 0 or foreign tasks.
        store.discard(handle, 0).unwrap_err();
        assert!(store.get_candidate(handle).is_some());
        store.discard(handle, 99).unwrap_err();
        assert!(store.get_candidate(handle).is_some());

        // Once claimed by the coordinator, only that owner can discard it.
        store.claim_candidate(handle, 42).unwrap();
        store.discard(handle, 0).unwrap_err();
        assert!(store.get_candidate(handle).is_some());
        store.discard(handle, 42).unwrap();
        assert!(store.get_candidate(handle).is_none());
    }

    #[test]
    fn content_addressed_backing_files_isolate_generations_and_reclaim_old() {
        let mut store = PackageBlobStore::new();
        store.set_persist_for_test(1);

        let gen1 = alloc::vec![0xA1u8; MAX_BLOB_SIZE + 512];
        let d1 = crate::crypto::Sha256::digest(&gen1);
        let f1 = PackageBlobStore::pkg_data_file_name_for_digest(&d1);

        let gen2 = alloc::vec![0xB2u8; MAX_BLOB_SIZE + 1024];
        let d2 = crate::crypto::Sha256::digest(&gen2);
        let f2 = PackageBlobStore::pkg_data_file_name_for_digest(&d2);
        assert_ne!(f1, f2, "distinct digests must use distinct content-addressed paths");

        store.put_verified("pkg.ca.update", (1, 0, 0), d1, &gen1).unwrap();
        assert!(TEST_BACKING_FILES.lock().contains_key(&f1));

        // Updating to gen2 writes f2 first, commits, and reclaims f1.
        store.put_verified("pkg.ca.update", (2, 0, 0), d2, &gen2).unwrap();
        assert!(!TEST_BACKING_FILES.lock().contains_key(&f1), "old generation backing file must be reclaimed");
        assert!(TEST_BACKING_FILES.lock().contains_key(&f2), "new generation backing file must exist");

        // If another package shares the same digest, removing one must keep the backing file.
        store.put_verified("pkg.ca.shared", (1, 0, 0), d2, &gen2).unwrap();
        assert!(store.remove("pkg.ca.update").unwrap());
        assert!(TEST_BACKING_FILES.lock().contains_key(&f2), "shared backing file must not be reclaimed while still referenced");

        // Removing the last reference reclaims f2.
        assert!(store.remove("pkg.ca.shared").unwrap());
        assert!(!TEST_BACKING_FILES.lock().contains_key(&f2), "unreferenced backing file must be reclaimed on remove");
    }

    #[test]
    fn failed_persist_leaves_previous_generation_and_backing_file_intact() {
        let mut store = PackageBlobStore::new();
        store.set_persist_for_test(1);

        let gen1 = alloc::vec![0xC3u8; MAX_BLOB_SIZE + 256];
        let d1 = crate::crypto::Sha256::digest(&gen1);
        let f1 = PackageBlobStore::pkg_data_file_name_for_digest(&d1);
        store.put_verified("pkg.ca.rollback", (1, 0, 0), d1, &gen1).unwrap();

        let gen2 = alloc::vec![0xD4u8; MAX_BLOB_SIZE + 768];
        let d2 = crate::crypto::Sha256::digest(&gen2);
        let f2 = PackageBlobStore::pkg_data_file_name_for_digest(&d2);

        // Simulate journal commit failure on update.
        store.set_persist_for_test(2);
        assert!(store.put_verified("pkg.ca.rollback", (2, 0, 0), d2, &gen2).is_err());

        let kept = store.get("pkg.ca.rollback").expect("previous generation must remain");
        assert_eq!(kept.version, (1, 0, 0));
        assert_eq!(kept.code_digest, d1);
        assert_eq!(kept.len(), gen1.len());
        let mut head = [0u8; 16];
        assert_eq!(kept.read_range(0, &mut head).unwrap(), 16);
        assert_eq!(head, [0xC3u8; 16]);
        assert!(TEST_BACKING_FILES.lock().contains_key(&f1), "previous backing file must remain intact");
        assert!(!TEST_BACKING_FILES.lock().contains_key(&f2), "failed generation backing file must be cleaned up");

        store.set_persist_for_test(1);
        assert!(store.remove("pkg.ca.rollback").unwrap());
    }

    #[test]
    fn pkg2_restore_streams_block_backed_without_ram_retention() {
        let mut store1 = PackageBlobStore::new();
        store1.set_persist_for_test(1);

        let mut large = alloc::vec![0u8; 2 * 1024 * 1024];
        for (i, b) in large.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xFF) as u8;
        }
        let large_digest = crate::crypto::Sha256::digest(&large);
        let small = b"inline-small-payload".to_vec();
        let small_digest = crate::crypto::Sha256::digest(&small);

        store1.put_verified("pkg.large.restore", (1, 2, 3), large_digest, &large).unwrap();
        store1.put_verified("pkg.small.restore", (1, 0, 0), small_digest, &small).unwrap();

        let journal_snapshot = store1.mock_journal.borrow().clone().expect("PKG2 journal must be written");
        assert_eq!(&journal_snapshot[..4], b"PKG2");

        let mut store2 = PackageBlobStore::new();
        store2.set_persist_for_test(1);
        *store2.mock_journal.borrow_mut() = Some(journal_snapshot);
        store2.restore();

        let restored_large = store2.get("pkg.large.restore").expect("large blob must restore");
        assert!(restored_large.is_block_backed(), "restored large blob must not retain Vec<u8> in RAM");
        assert_eq!(restored_large.len(), large.len());
        assert_eq!(restored_large.code_digest, large_digest);

        let mut buf = [0u8; 128];
        assert_eq!(restored_large.read_range(0, &mut buf).unwrap(), 128);
        assert_eq!(&buf[..], &large[..128]);
        let mid = 1024 * 1024 + 13;
        assert_eq!(restored_large.read_range(mid, &mut buf).unwrap(), 128);
        assert_eq!(&buf[..], &large[mid..mid + 128]);
        let tail = large.len() - 64;
        assert_eq!(restored_large.read_range(tail, &mut buf).unwrap(), 64);
        assert_eq!(&buf[..64], &large[tail..]);
        assert_eq!(restored_large.read_all_verified().unwrap(), large);

        let restored_small = store2.get("pkg.small.restore").expect("small blob must restore");
        assert!(!restored_small.is_block_backed());
        assert_eq!(restored_small.read_all_verified().unwrap(), small);

        assert!(store2.remove("pkg.large.restore").unwrap());
    }

    #[test]
    fn pkg2_restore_skips_a_missing_block_backed_payload_and_keeps_the_others() {
        let mut store1 = PackageBlobStore::new();
        store1.set_persist_for_test(1);

        let missing = alloc::vec![0x11u8; MAX_BLOB_SIZE + 777];
        let missing_digest = crate::crypto::Sha256::digest(&missing);
        let present = alloc::vec![0x22u8; MAX_BLOB_SIZE + 888];
        let present_digest = crate::crypto::Sha256::digest(&present);
        store1.put_verified("pkg.ca.missing", (1, 0, 0), missing_digest, &missing).unwrap();
        store1.put_verified("pkg.ca.present", (1, 0, 0), present_digest, &present).unwrap();

        let journal = store1.mock_journal.borrow().clone().expect("PKG2 journal must be written");
        let missing_name = PackageBlobStore::pkg_data_file_name_for_digest(&missing_digest);
        TEST_BACKING_FILES.lock().remove(&missing_name);

        let mut store2 = PackageBlobStore::new();
        store2.set_persist_for_test(1);
        *store2.mock_journal.borrow_mut() = Some(journal);
        store2.restore();

        assert!(
            store2.get("pkg.ca.present").is_some(),
            "one missing block-backed payload must not abort the whole restore"
        );
        assert!(
            store2.get("pkg.ca.missing").is_none(),
            "the id whose backing file is absent must not be restored"
        );
        assert_eq!(store2.get("pkg.ca.present").unwrap().read_all_verified().unwrap(), present);
    }

    #[test]
    fn put_verified_enforces_max_runtime_artifact_and_total_store_quotas() {
        let mut store = PackageBlobStore::new();
        store.set_persist_for_test(1);

        // Single artifact above MAX_RUNTIME_ARTIFACT_SIZE is rejected.
        let too_big = alloc::vec![0xE5u8; MAX_RUNTIME_ARTIFACT_SIZE + 1];
        let too_big_digest = crate::crypto::Sha256::digest(&too_big);
        assert!(store.put_verified("pkg.quota.oversize", (1, 0, 0), too_big_digest, &too_big).is_err());

        // Two MAX_RUNTIME_ARTIFACT_SIZE entries fill MAX_TOTAL_STORE_BYTES (32 MiB).
        let half_a = alloc::vec![0x51u8; MAX_RUNTIME_ARTIFACT_SIZE];
        let digest_a = crate::crypto::Sha256::digest(&half_a);
        let half_b = alloc::vec![0x52u8; MAX_RUNTIME_ARTIFACT_SIZE];
        let digest_b = crate::crypto::Sha256::digest(&half_b);
        store.put_verified("pkg.quota.a", (1, 0, 0), digest_a, &half_a).unwrap();
        store.put_verified("pkg.quota.b", (1, 0, 0), digest_b, &half_b).unwrap();

        // A third entry of even 1 byte must be refused by MAX_TOTAL_STORE_BYTES.
        let tiny = [0x99u8; 1];
        let tiny_digest = crate::crypto::Sha256::digest(&tiny);
        assert!(store.put_verified("pkg.quota.c", (1, 0, 0), tiny_digest, &tiny).is_err());
        assert!(store.get("pkg.quota.c").is_none());

        // Replacing an existing entry within quota succeeds.
        store.put_verified("pkg.quota.a", (2, 0, 0), tiny_digest, &tiny).unwrap();
        assert_eq!(store.get("pkg.quota.a").unwrap().len(), 1);

        assert!(store.remove("pkg.quota.b").unwrap());
    }

    use alloc::collections::BTreeMap;
    use alloc::vec;
    use spin::Mutex;

    static TEST_BACKEND_JOURNAL: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    static TEST_BACKEND_FILES: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());

    fn test_backend_commit(payload: &[u8]) -> Result<(), PackageStoreError> {
        *TEST_BACKEND_JOURNAL.lock() = Some(payload.to_vec());
        Ok(())
    }

    fn test_backend_load(buf: &mut [u8]) -> Result<Option<(u64, usize)>, PackageStoreError> {
        let journal = TEST_BACKEND_JOURNAL.lock();
        match journal.as_ref() {
            Some(record) if !record.is_empty() => {
                let len = core::cmp::min(record.len(), buf.len());
                buf[..len].copy_from_slice(&record[..len]);
                Ok(Some((1, len)))
            }
            _ => Ok(None),
        }
    }

    fn test_backend_reserve(path: &str, capacity: u64) -> Result<(), PackageStoreError> {
        TEST_BACKEND_FILES
            .lock()
            .insert(path.to_string(), vec![0u8; capacity as usize]);
        Ok(())
    }

    fn test_backend_write(path: &str, offset: u64, data: &[u8]) -> Result<usize, PackageStoreError> {
        let mut files = TEST_BACKEND_FILES.lock();
        let entry = files.get_mut(path).ok_or(PackageStoreError::Failed)?;
        let offset = offset as usize;
        if offset > entry.len() {
            return Err(PackageStoreError::Failed);
        }
        if offset + data.len() > entry.len() {
            entry.resize(offset + data.len(), 0);
        }
        entry[offset..offset + data.len()].copy_from_slice(data);
        Ok(data.len())
    }

    fn test_backend_truncate(path: &str, new_size: u64) -> Result<(), PackageStoreError> {
        let mut files = TEST_BACKEND_FILES.lock();
        let entry = files.get_mut(path).ok_or(PackageStoreError::Failed)?;
        if (new_size as usize) < entry.len() {
            entry.truncate(new_size as usize);
        } else {
            entry.resize(new_size as usize, 0);
        }
        Ok(())
    }

    fn test_backend_load_range(path: &str, offset: u64, out: &mut [u8]) -> Result<usize, PackageStoreError> {
        let files = TEST_BACKEND_FILES.lock();
        let data = files.get(path).ok_or(PackageStoreError::Failed)?;
        let offset = offset as usize;
        if offset >= data.len() {
            return Ok(0);
        }
        let avail = core::cmp::min(out.len(), data.len() - offset);
        out[..avail].copy_from_slice(&data[offset..offset + avail]);
        Ok(avail)
    }

    fn test_backend_len(path: &str) -> Result<u64, PackageStoreError> {
        TEST_BACKEND_FILES
            .lock()
            .get(path)
            .map(|v| v.len() as u64)
            .ok_or(PackageStoreError::Failed)
    }

    fn test_backend_remove(path: &str) -> Result<(), PackageStoreError> {
        TEST_BACKEND_FILES.lock().remove(path);
        Ok(())
    }

    #[test]
    fn store_round_trips_through_an_installed_backend() {
        // WHY clear: the statics are process globals and this test is the only
        // consumer; starting from a clean journal/map keeps the result
        // independent of execution order and of a retried-in-process run.
        *TEST_BACKEND_JOURNAL.lock() = None;
        TEST_BACKEND_FILES.lock().clear();

        let backend = PackageStoreBackend {
            commit_record: test_backend_commit,
            load_record: test_backend_load,
            fs_reserve: test_backend_reserve,
            fs_write_range: test_backend_write,
            fs_truncate: test_backend_truncate,
            fs_load_range: test_backend_load_range,
            fs_len: test_backend_len,
            fs_remove: test_backend_remove,
            record_capacity: 65024,
        };

        let large = alloc::vec![0x5Au8; 70_000];
        let large_digest = crate::crypto::Sha256::digest(&large);
        let small = b"backend-small-payload";

        let mut store = PackageBlobStore::new();
        store.set_backend_for_test(backend);
        store.set_persist_for_test(0);
        assert!(store
            .put_verified("pkg.backend.large", (1, 0, 0), large_digest, &large)
            .is_ok());
        assert!(store.put_runtime("pkg.backend.small", (1, 0, 0), small).is_ok());

        let mut restored = PackageBlobStore::new();
        restored.set_backend_for_test(backend);
        restored.set_persist_for_test(0);
        restored.restore();

        let restored_large = restored.get("pkg.backend.large").expect("large blob must restore");
        assert!(restored_large.is_block_backed());
        assert_eq!(restored_large.code_digest, large_digest);
        assert_eq!(restored.read_all_verified("pkg.backend.large").unwrap(), large);
        assert_eq!(restored.read_all_verified("pkg.backend.small").unwrap(), small);
    }

    // ---- Cross-boot orphan sweep ----
    //
    // WHY dedicated statics: the sweep deletes whatever the enumeration
    // surfaces, and SWEEP_TEST_LOCK serializes the sweep tests against each
    // other. The round-trip backend tests above share their own statics
    // without that lock, so the sweep tests must not touch those maps -- and
    // the mock-mode tests must not point at the sweep's, because a mock
    // restore in a test that never asked for a sweep must sweep nothing.

    static SWEEP_TEST_LOCK: Mutex<()> = Mutex::new(());
    static TEST_SWEEP_JOURNAL: Mutex<Option<Vec<u8>>> = Mutex::new(None);
    static TEST_SWEEP_FILES: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());

    fn sweep_backend_commit(payload: &[u8]) -> Result<(), PackageStoreError> {
        *TEST_SWEEP_JOURNAL.lock() = Some(payload.to_vec());
        Ok(())
    }

    fn sweep_backend_load(buf: &mut [u8]) -> Result<Option<(u64, usize)>, PackageStoreError> {
        let journal = TEST_SWEEP_JOURNAL.lock();
        match journal.as_ref() {
            Some(record) if !record.is_empty() => {
                let len = core::cmp::min(record.len(), buf.len());
                buf[..len].copy_from_slice(&record[..len]);
                Ok(Some((1, len)))
            }
            _ => Ok(None),
        }
    }

    fn sweep_backend_reserve(path: &str, capacity: u64) -> Result<(), PackageStoreError> {
        TEST_SWEEP_FILES
            .lock()
            .insert(path.to_string(), vec![0u8; capacity as usize]);
        Ok(())
    }

    fn sweep_backend_write(path: &str, offset: u64, data: &[u8]) -> Result<usize, PackageStoreError> {
        let mut files = TEST_SWEEP_FILES.lock();
        let entry = files.get_mut(path).ok_or(PackageStoreError::Failed)?;
        let offset = offset as usize;
        if offset > entry.len() {
            return Err(PackageStoreError::Failed);
        }
        if offset + data.len() > entry.len() {
            entry.resize(offset + data.len(), 0);
        }
        entry[offset..offset + data.len()].copy_from_slice(data);
        Ok(data.len())
    }

    fn sweep_backend_truncate(path: &str, new_size: u64) -> Result<(), PackageStoreError> {
        let mut files = TEST_SWEEP_FILES.lock();
        let entry = files.get_mut(path).ok_or(PackageStoreError::Failed)?;
        if (new_size as usize) < entry.len() {
            entry.truncate(new_size as usize);
        } else {
            entry.resize(new_size as usize, 0);
        }
        Ok(())
    }

    fn sweep_backend_load_range(path: &str, offset: u64, out: &mut [u8]) -> Result<usize, PackageStoreError> {
        let files = TEST_SWEEP_FILES.lock();
        let data = files.get(path).ok_or(PackageStoreError::Failed)?;
        let offset = offset as usize;
        if offset >= data.len() {
            return Ok(0);
        }
        let avail = core::cmp::min(out.len(), data.len() - offset);
        out[..avail].copy_from_slice(&data[offset..offset + avail]);
        Ok(avail)
    }

    fn sweep_backend_len(path: &str) -> Result<u64, PackageStoreError> {
        TEST_SWEEP_FILES
            .lock()
            .get(path)
            .map(|v| v.len() as u64)
            .ok_or(PackageStoreError::Failed)
    }

    fn sweep_backend_remove(path: &str) -> Result<(), PackageStoreError> {
        TEST_SWEEP_FILES.lock().remove(path);
        Ok(())
    }

    fn sweep_remove_refused(_path: &str) -> Result<(), PackageStoreError> {
        Err(PackageStoreError::Failed)
    }

    fn sweep_reserve_refused(_path: &str, _capacity: u64) -> Result<(), PackageStoreError> {
        Err(PackageStoreError::Failed)
    }

    fn sweep_backend_with(
        remove: fn(&str) -> Result<(), PackageStoreError>,
        reserve: fn(&str, u64) -> Result<(), PackageStoreError>,
    ) -> PackageStoreBackend {
        PackageStoreBackend {
            commit_record: sweep_backend_commit,
            load_record: sweep_backend_load,
            fs_reserve: reserve,
            fs_write_range: sweep_backend_write,
            fs_truncate: sweep_backend_truncate,
            fs_load_range: sweep_backend_load_range,
            fs_len: sweep_backend_len,
            fs_remove: remove,
            record_capacity: 65024,
        }
    }

    fn sweep_backend() -> PackageStoreBackend {
        sweep_backend_with(sweep_backend_remove, sweep_backend_reserve)
    }

    /// A lister faithful to the [`PkgBackingLister`] contract: it surfaces
    /// only the reserved namespace (the real one is the InterFS inode scan,
    /// which filters by the same prefix) and reads the map before visiting,
    /// so a deletion during a visit cannot race the enumeration.
    fn sweep_list_pkg_prefixed(visit: &mut dyn FnMut(&str) -> bool) {
        let names: Vec<String> = TEST_SWEEP_FILES
            .lock()
            .keys()
            .filter(|k| k.starts_with(crate::storage::filesystem::PKG_BACKING_FILE_PREFIX))
            .cloned()
            .collect();
        for name in names {
            if !visit(&name) {
                break;
            }
        }
    }

    /// An adversarial lister: it surfaces every name it holds, including
    /// foreign ones. The store's own naming rule must gate every deletion
    /// regardless of what enumeration returns.
    fn sweep_list_all_names(visit: &mut dyn FnMut(&str) -> bool) {
        let names: Vec<String> = TEST_SWEEP_FILES.lock().keys().cloned().collect();
        for name in names {
            if !visit(&name) {
                break;
            }
        }
    }

    fn clear_sweep_statics() {
        *TEST_SWEEP_JOURNAL.lock() = None;
        TEST_SWEEP_FILES.lock().clear();
    }

    /// (a)+(b): a crash-orphaned backing file is deleted by the boot sweep,
    /// and every referenced file survives byte-identical.
    ///
    /// The orphan here is the exact shape the mechanism produces: a
    /// `put_verified` for an oversized payload wrote the backing file, then
    /// power was lost before the journal commit -- the file is on the medium,
    /// no record references it, and the RAM reclaim queue never knew about it.
    #[test]
    fn the_boot_sweep_deletes_a_crash_orphan_and_keeps_every_referenced_file() {
        let _guard = SWEEP_TEST_LOCK.lock();
        clear_sweep_statics();

        // Generation A: committed and block-backed. The journal references it.
        let payload_a = alloc::vec![0xA1u8; MAX_BLOB_SIZE + 512];
        let digest_a = crate::crypto::Sha256::digest(&payload_a);
        let name_a = PackageBlobStore::pkg_data_file_name_for_digest(&digest_a);

        let mut store1 = PackageBlobStore::new();
        store1.set_backend_for_test(sweep_backend());
        store1.set_persist_for_test(0);
        store1
            .put_verified("pkg.sweep.a", (1, 0, 0), digest_a, &payload_a)
            .unwrap();
        assert!(TEST_SWEEP_FILES.lock().contains_key(&name_a));
        assert!(TEST_SWEEP_JOURNAL.lock().is_some());

        // Simulated power loss: a later put_verified for payload B stranded
        // B's backing file on the medium. No committed record references it.
        let payload_b = alloc::vec![0xB2u8; MAX_BLOB_SIZE + 1024];
        let digest_b = crate::crypto::Sha256::digest(&payload_b);
        let name_b = PackageBlobStore::pkg_data_file_name_for_digest(&digest_b);
        TEST_SWEEP_FILES.lock().insert(name_b.clone(), payload_b.clone());

        // The next boot: restore from the committed journal, sweep included.
        let mut store2 = PackageBlobStore::new();
        store2.set_backend_for_test(sweep_backend());
        store2.set_persist_for_test(0);
        store2.set_lister_for_test(sweep_list_pkg_prefixed);
        store2.restore();

        // (a) The orphan is gone.
        assert!(
            !TEST_SWEEP_FILES.lock().contains_key(&name_b),
            "a backing file no restored blob references must be swept"
        );
        // (b) The referenced file survives byte-identical, and its blob is
        // still readable through the restored store.
        let files = TEST_SWEEP_FILES.lock();
        assert_eq!(
            files.get(&name_a).map(|v| v.as_slice()),
            Some(payload_a.as_slice()),
            "a referenced backing file must survive the sweep byte-identical"
        );
        drop(files);
        let restored = store2.get("pkg.sweep.a").expect("blob A must restore");
        assert!(restored.is_block_backed());
        assert_eq!(restored.code_digest, digest_a);
        assert_eq!(store2.read_all_verified("pkg.sweep.a").unwrap(), payload_a);

        // Idempotence: a second sweep of the same medium finds nothing more
        // to delete and still does not touch the referenced file.
        store2.sweep_orphan_backing_files();
        let files = TEST_SWEEP_FILES.lock();
        assert_eq!(
            files.get(&name_a).map(|v| v.as_slice()),
            Some(payload_a.as_slice()),
            "a repeated sweep must never touch a referenced file"
        );
        assert!(!files.contains_key(&name_b));
    }

    /// (c): a sweep deletion failure must not brick the restore: the boot
    /// continues, the blob is readable, and the orphan stays for the next
    /// boot. The sweep is fail-open by design -- orphans are inert, a bricked
    /// boot is not.
    #[test]
    fn a_failing_sweep_deletion_does_not_brick_the_restore() {
        let _guard = SWEEP_TEST_LOCK.lock();
        clear_sweep_statics();

        let payload_a = alloc::vec![0xC3u8; MAX_BLOB_SIZE + 256];
        let digest_a = crate::crypto::Sha256::digest(&payload_a);
        let name_a = PackageBlobStore::pkg_data_file_name_for_digest(&digest_a);
        let mut store1 = PackageBlobStore::new();
        store1.set_backend_for_test(sweep_backend());
        store1.set_persist_for_test(0);
        store1
            .put_verified("pkg.sweep.rollback", (1, 0, 0), digest_a, &payload_a)
            .unwrap();

        let payload_b = alloc::vec![0xD4u8; MAX_BLOB_SIZE + 768];
        let digest_b = crate::crypto::Sha256::digest(&payload_b);
        let name_b = PackageBlobStore::pkg_data_file_name_for_digest(&digest_b);
        TEST_SWEEP_FILES.lock().insert(name_b.clone(), payload_b);

        let mut store2 = PackageBlobStore::new();
        // WHY this backend: every fs operation works except the delete, which
        // is the one the sweep depends on -- the failure must land there and
        // nowhere else.
        store2.set_backend_for_test(sweep_backend_with(sweep_remove_refused, sweep_backend_reserve));
        store2.set_persist_for_test(0);
        store2.set_lister_for_test(sweep_list_pkg_prefixed);
        // The restore must complete, not panic and not return early.
        store2.restore();

        assert!(
            store2.get("pkg.sweep.rollback").is_some(),
            "the restore must complete despite the sweep deletion failure"
        );
        assert_eq!(
            store2.read_all_verified("pkg.sweep.rollback").unwrap(),
            payload_a,
            "the referenced payload must stay readable after a failed sweep"
        );
        assert!(
            TEST_SWEEP_FILES.lock().contains_key(&name_b),
            "a failed deletion leaves the orphan in place; the next boot retries"
        );
        assert!(TEST_SWEEP_FILES.lock().contains_key(&name_a));
    }

    /// (d): an inline-only store sweeps nothing -- the lister is consulted
    /// once and zero files are deleted when the medium holds no backing
    /// files.
    #[test]
    fn an_inline_only_store_sweeps_nothing_when_no_backing_files_exist() {
        let _guard = SWEEP_TEST_LOCK.lock();
        clear_sweep_statics();
        static SWEEP_LIST_CALLS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
        fn sweep_list_counting(visit: &mut dyn FnMut(&str) -> bool) {
            SWEEP_LIST_CALLS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
            sweep_list_pkg_prefixed(visit);
        }
        SWEEP_LIST_CALLS.store(0, core::sync::atomic::Ordering::SeqCst);

        let mut store1 = PackageBlobStore::new();
        store1.set_backend_for_test(sweep_backend());
        store1.set_persist_for_test(0);
        // `put` is the inline-only path: a PKG1 record, no backing files.
        store1.put("pkg.inline.only", (1, 0, 0), b"small inline payload").unwrap();
        assert!(TEST_SWEEP_JOURNAL.lock().is_some());
        assert!(TEST_SWEEP_FILES.lock().is_empty());

        let mut store2 = PackageBlobStore::new();
        store2.set_backend_for_test(sweep_backend());
        store2.set_persist_for_test(0);
        store2.set_lister_for_test(sweep_list_counting);
        store2.restore();

        assert_eq!(
            SWEEP_LIST_CALLS.load(core::sync::atomic::Ordering::SeqCst),
            1,
            "the sweep must consult the lister exactly once per successful restore"
        );
        assert!(
            TEST_SWEEP_FILES.lock().is_empty(),
            "an inline-only store with no backing files on the medium sweeps nothing"
        );
        assert!(store2.get("pkg.inline.only").is_some());
    }

    /// The most common orphan shape: the first oversized install crashed
    /// before its PKG2 commit, so the journal still holds the previous PKG1
    /// record. The stranded backing file is referenced by nothing -- an
    /// inline-only journal does not exempt the medium from the sweep.
    #[test]
    fn an_inline_only_journal_still_sweeps_a_stranded_backing_file() {
        let _guard = SWEEP_TEST_LOCK.lock();
        clear_sweep_statics();

        let mut store1 = PackageBlobStore::new();
        store1.set_backend_for_test(sweep_backend());
        store1.set_persist_for_test(0);
        store1.put("pkg.inline.gate", (1, 0, 0), b"previous inline record").unwrap();

        let payload_b = alloc::vec![0xE5u8; MAX_BLOB_SIZE + 1];
        let digest_b = crate::crypto::Sha256::digest(&payload_b);
        let name_b = PackageBlobStore::pkg_data_file_name_for_digest(&digest_b);
        TEST_SWEEP_FILES.lock().insert(name_b.clone(), payload_b);

        let mut store2 = PackageBlobStore::new();
        store2.set_backend_for_test(sweep_backend());
        store2.set_persist_for_test(0);
        store2.set_lister_for_test(sweep_list_pkg_prefixed);
        store2.restore();

        assert!(
            !TEST_SWEEP_FILES.lock().contains_key(&name_b),
            "a stranded backing file is an orphan even when the journal is inline-only"
        );
        assert!(store2.get("pkg.inline.gate").is_some());
    }

    /// The bound the leak hits: when backing storage is full, an oversized
    /// install fails closed -- no blob, no journal record, and no orphan left
    /// behind. Repeated crash-orphans can therefore fill the medium, but a
    /// full medium refuses installs instead of corrupting them.
    #[test]
    fn a_block_backed_install_fails_closed_when_the_backing_storage_is_full() {
        let _guard = SWEEP_TEST_LOCK.lock();
        clear_sweep_statics();

        let mut store = PackageBlobStore::new();
        store.set_backend_for_test(sweep_backend_with(sweep_backend_remove, sweep_reserve_refused));
        store.set_persist_for_test(0);
        let big = alloc::vec![0xC1u8; MAX_BLOB_SIZE + 1];
        let digest = crate::crypto::Sha256::digest(&big);
        assert!(
            store.put_verified("pkg.full", (1, 0, 0), digest, &big).is_err(),
            "an install that cannot reserve its backing storage must fail closed"
        );
        assert!(store.get("pkg.full").is_none());
        assert!(
            TEST_SWEEP_JOURNAL.lock().is_none(),
            "a refused install must not commit a journal record"
        );
        assert!(
            TEST_SWEEP_FILES.lock().is_empty(),
            "a refused install must not leave an orphan behind"
        );
    }

    /// The sweep's deletion gate, unit-proved: only names the store's own
    /// naming rule wrote are ever deletable, and every name the writer emits
    /// parses back to the digest's tag.
    #[test]
    fn the_sweep_only_ever_deletes_names_the_store_naming_rule_wrote() {
        // Round trip: the writer's name parses back to its digest's tag, and
        // the writer's prefix is the filesystem layer's reserved namespace.
        let digest = crate::crypto::Sha256::digest(b"naming-rule");
        let name = PackageBlobStore::pkg_data_file_name_for_digest(&digest);
        let prefix = crate::storage::filesystem::PKG_BACKING_FILE_PREFIX;
        assert!(name.starts_with(prefix));
        assert_eq!(
            PackageBlobStore::pkg_backing_tag_from_name(&name),
            Some(PackageBlobStore::backing_tag(&digest))
        );

        // Rejections: uppercase hex, 15 digits, 17 digits, a foreign prefix,
        // an empty tail, and a non-hex character.
        assert_eq!(PackageBlobStore::pkg_backing_tag_from_name("/data/.pkg.0123456789ABCDEF"), None);
        assert_eq!(PackageBlobStore::pkg_backing_tag_from_name("/data/.pkg.0123456789abc"), None);
        assert_eq!(PackageBlobStore::pkg_backing_tag_from_name("/data/.pkg.0123456789abcde"), None);
        assert_eq!(PackageBlobStore::pkg_backing_tag_from_name("/data/other.0123456789abcdef"), None);
        assert_eq!(PackageBlobStore::pkg_backing_tag_from_name("/data/.pkg."), None);
        assert_eq!(PackageBlobStore::pkg_backing_tag_from_name("/data/.pkg.g123456789abcde"), None);
        assert_eq!(PackageBlobStore::pkg_backing_tag_from_name("/data/.pkg.0123456789abcdeg"), None);
    }

    /// A misbehaving lister that surfaces foreign names must not get the
    /// sweep to delete them: the store's naming rule and the reference check
    /// gate every delete call, independently of what enumeration returns.
    #[test]
    fn the_sweep_never_touches_a_foreign_name_even_if_a_lister_surfaces_it() {
        let _guard = SWEEP_TEST_LOCK.lock();
        clear_sweep_statics();

        let mut store1 = PackageBlobStore::new();
        store1.set_backend_for_test(sweep_backend());
        store1.set_persist_for_test(0);
        store1.put("pkg.gate", (1, 0, 0), b"gate").unwrap();

        // Foreign shapes: the artifact namespace, a plain data file, a
        // near-miss prefix, an uppercase tag and a 17-char tail.
        let foreign = [
            "/data/.vfs.a.snapshot",
            "/data/notes.txt",
            "/data/.pkg",
            "/data/.pkg.0123456789ABCDEF",
            "/data/.pkg.0123456789abcdefg",
        ];
        for name in foreign {
            TEST_SWEEP_FILES.lock().insert(name.to_string(), vec![1, 2, 3]);
        }
        // Plus one true orphan, which must be the only deletion.
        let payload_b = alloc::vec![0xF7u8; MAX_BLOB_SIZE + 64];
        let digest_b = crate::crypto::Sha256::digest(&payload_b);
        let name_b = PackageBlobStore::pkg_data_file_name_for_digest(&digest_b);
        TEST_SWEEP_FILES.lock().insert(name_b.clone(), payload_b);

        let mut store2 = PackageBlobStore::new();
        store2.set_backend_for_test(sweep_backend());
        store2.set_persist_for_test(0);
        store2.set_lister_for_test(sweep_list_all_names);
        store2.restore();

        assert!(!TEST_SWEEP_FILES.lock().contains_key(&name_b));
        let files = TEST_SWEEP_FILES.lock();
        for name in foreign {
            assert!(files.contains_key(name), "the sweep must never delete '{}'", name);
        }
        assert!(store2.get("pkg.gate").is_some());
    }

    // ---- D2 arch-glue seam: installing the real InterFS enumeration ----

    /// An in-memory device that can host a real InterFS instance, built the same
    /// way `storage::filesystem`'s own test does, so a host test can prove that
    /// the platform lister the arch glue installs is a faithful adapter around
    /// `for_each_pkg_backing_file_with_device` rather than a reimplementation
    /// that might drift from the store's naming rule.
    struct TestBackingDevice {
        sectors: Vec<u8>,
        total: u32,
        writes: usize,
    }

    impl TestBackingDevice {
        fn blank(total: u32) -> Self {
            Self { sectors: vec![0u8; total as usize * crate::storage::block::SECTOR_SIZE], total, writes: 0 }
        }
    }

    impl crate::storage::block::BlockDevice for TestBackingDevice {
        fn read_sector(
            &mut self,
            lba: u32,
            buf: &mut [u8; crate::storage::block::SECTOR_SIZE],
        ) -> Result<(), crate::storage::block::BlockDeviceError> {
            if lba >= self.total {
                return Err(crate::storage::block::BlockDeviceError::LbaOutOfRange);
            }
            let start = lba as usize * crate::storage::block::SECTOR_SIZE;
            buf.copy_from_slice(&self.sectors[start..start + crate::storage::block::SECTOR_SIZE]);
            Ok(())
        }
        fn write_sector(
            &mut self,
            lba: u32,
            buf: &[u8; crate::storage::block::SECTOR_SIZE],
        ) -> Result<(), crate::storage::block::BlockDeviceError> {
            if lba >= self.total {
                return Err(crate::storage::block::BlockDeviceError::LbaOutOfRange);
            }
            let start = lba as usize * crate::storage::block::SECTOR_SIZE;
            self.sectors[start..start + crate::storage::block::SECTOR_SIZE].copy_from_slice(buf);
            self.writes += 1;
            Ok(())
        }
        fn sector_count(&self) -> u32 {
            self.total
        }
        fn model(&self) -> &str {
            "vec-mock"
        }
    }

    /// The device the arch glue's installed lister scans. A `fn` pointer cannot
    /// carry a device, so the platform publishes its journal-bound device in
    /// this one-slot holder before installing the lister; the lister reads it
    /// at sweep time. The production arch glue has the same shape: it holds the
    /// bound device and the lister closure borrows it.
    static ARCH_GLUE_DEVICE: spin::Mutex<Option<TestBackingDevice>> = spin::Mutex::new(None);

    /// The adapter the arch glue installs: enumerate through the D2 core
    /// primitive (the same one `list_pkg_backing_files` uses on x86) and hand
    /// each reserved-namespace name to the visitor. Built here so the seam
    /// contract -- bounded visits, read-only, best-effort -- is proven against
    /// the real enumeration rather than a mock lister.
    fn arch_glue_list_pkg_backing_files(visit: &mut dyn FnMut(&str) -> bool) {
        // WHY the device is read under the lock and released before the scan:
        // the scan issues device commands, and the caller must not hold the
        // lock across them. The closure is a `fn` pointer and cannot capture a
        // device, so the platform publishes it in the holder above.
        let mut device = match ARCH_GLUE_DEVICE.lock().take() {
            Some(device) => device,
            None => return,
        };
        // WHY the holder is refilled after the scan: the device is moved out so
        // the scan can hold `&mut`, and a sweep that ran without a device would
        // otherwise leave the holder empty for the next boot's sweep. Refilling
        // keeps the one-slot holder valid across sweep calls.
        let result = crate::storage::filesystem::for_each_pkg_backing_file_with_device(
            &mut device,
            None,
            visit,
        );
        *ARCH_GLUE_DEVICE.lock() = Some(device);
        let _ = result;
    }

    /// Publishes the device the installed lister scans, then installs the lister
    /// that reads it. This is the host-testable form of the arch glue's boot
    /// wiring: the lister is the D2 primitive, the device is the platform's.
    ///
    /// WHY it swaps rather than borrows: the lister is a `fn` pointer and reads
    /// the device through the holder, so the caller hands over ownership of the
    /// device it built and gets it back once the install has been refused (a
    /// second install must not consume it, or a retry would lose the medium).
    fn install_arch_glue_lister(device: TestBackingDevice) -> Result<(), ()> {
        let mut holder = ARCH_GLUE_DEVICE.lock();
        let previous = holder.replace(device);
        let result = install_pkg_backing_lister(arch_glue_list_pkg_backing_files);
        if result.is_err() {
            // A refused install leaves the holder as it was: the platform keeps
            // its device bound and can retry the wiring on a later boot path.
            *holder = previous;
        }
        drop(holder);
        result
    }

    /// Test-only reset of the process-global lister, so a test that installs the
    /// glue lister does not leak it into a parallel test that must observe the
    /// no-lister no-op. The core has no production uninstall by design (a boot
    /// path cannot redirect the sweep); a test slate is the one exception.
    #[cfg(test)]
    fn reset_pkg_backing_lister_for_test() {
        // WHY a separate slot rather than reusing the global: the global is the
        // production one-slot install, and a test may clear it because the suite
        // is single-threaded per test and the lister is only ever installed by
        // the boot path in production, not concurrently with a test.
        *PKG_BACKING_LISTER.lock() = None;
    }
    /// The lister seam is a one-time install: a second install must be refused
    /// (a boot path cannot silently redirect the sweep at another device), and
    /// a sweep with no lister installed must be a silent no-op rather than a
    /// refusal that bricks the boot. The second-install refusal is the guard
    /// that makes the one-time install at the arch boot point safe.
    ///
    /// WHY the reset: the two tests in this module install the glue lister into
    /// the process-global slot, so each starts by clearing it -- the lister seam
    /// has no uninstall in production (by design: a boot path cannot redirect
    /// the sweep), and a test that must observe the single-shot behaviour needs
    /// a slate that matches a fresh boot.
    #[test]
    fn installing_a_pkg_backing_lister_is_single_shot() {
        let _guard = SWEEP_TEST_LOCK.lock();
        clear_sweep_statics();
        reset_pkg_backing_lister_for_test();

        let spare = TestBackingDevice::blank(1);
        let mut first = TestBackingDevice::blank(65_536);
        crate::storage::filesystem::init_block_filesystem_with_device(&mut first, None)
            .expect("format a data device");
        {
            let mut fs = crate::storage::interfs::InterFs::mount_at(
                &mut first,
                crate::storage::filesystem::BLOCK_FS_BASE_LBA,
            )
            .expect("mount");
            fs.create_file("/data/.pkg.0000000000000009", b"orphan")
                .expect("plant an orphan");
        }

        assert!(
            install_arch_glue_lister(first).is_ok(),
            "the first install must succeed"
        );
        assert!(
            install_arch_glue_lister(spare).is_err(),
            "a second install must be refused so the sweep cannot be redirected"
        );
        assert!(
            pkg_backing_lister().is_some(),
            "the installed lister must be visible to the sweep"
        );
    }
    /// The installed lister, when the medium actually holds an orphan and a
    /// referenced file, must delete exactly the orphan and keep the referenced
    /// file -- proving the arch glue's enumeration wiring is the D2 primitive
    /// and not a per-arch re-implementation.
    #[test]
    fn the_installed_lister_wires_the_real_enumeration_into_the_sweep() {
        let _guard = SWEEP_TEST_LOCK.lock();
        clear_sweep_statics();
        reset_pkg_backing_lister_for_test();

        // Generation A: committed and block-backed, so its file is referenced.
        let payload_a = alloc::vec![0x42u8; MAX_BLOB_SIZE + 256];
        let digest_a = crate::crypto::Sha256::digest(&payload_a);
        let name_a = PackageBlobStore::pkg_data_file_name_for_digest(&digest_a);

        let mut device = TestBackingDevice::blank(65_536);
        crate::storage::filesystem::init_block_filesystem_with_device(&mut device, None)
            .expect("format a data device");
        {
            let mut fs = crate::storage::interfs::InterFs::mount_at(
                &mut device,
                crate::storage::filesystem::BLOCK_FS_BASE_LBA,
            )
            .expect("mount");
            fs.create_file(&name_a, &payload_a).expect("create referenced file");
            fs.create_file("/data/.pkg.0000000000000009", b"orphan")
                .expect("plant orphan");
            fs.create_file("/data/notes.txt", b"other").expect("create foreign");
        }

        // WHY the sweep backend's map is seeded with the same names: the sweep
        // backend is an in-memory stand-in, and this test proves that the
        // INSTALLED lister (which reads the device through the D2 primitive)
        // decides which names the sweep acts on. Seeding the three names makes
        // the device and the stand-in agree so the assertion is about
        // selection, not about two unrelated stores.
        {
            let mut files = TEST_SWEEP_FILES.lock();
            files.insert(name_a.clone(), payload_a.clone());
            files.insert("/data/.pkg.0000000000000009".to_string(), b"orphan".to_vec());
            files.insert("/data/notes.txt".to_string(), b"other".to_vec());
        }

        let mut store1 = PackageBlobStore::new();
        store1.set_backend_for_test(sweep_backend());
        store1.set_persist_for_test(0);
        store1
            .put_verified("pkg.seem.referenced", (1, 0, 0), digest_a, &payload_a)
            .unwrap();

        let mut store2 = PackageBlobStore::new();
        store2.set_backend_for_test(sweep_backend());
        store2.set_persist_for_test(0);
        assert!(
            install_arch_glue_lister(device).is_ok(),
            "the glue lister must install"
        );
        store2.restore();

        assert!(
            !TEST_SWEEP_FILES.lock().contains_key("/data/.pkg.0000000000000009"),
            "the installed lister must surface the orphan and the sweep must delete it"
        );
        assert!(
            TEST_SWEEP_FILES.lock().contains_key(&name_a),
            "a referenced file must survive a sweep through the installed lister"
        );
        // The foreign name was never visible to the lister, so it is untouched.
        assert!(TEST_SWEEP_FILES.lock().contains_key("/data/notes.txt"));
    }
}
