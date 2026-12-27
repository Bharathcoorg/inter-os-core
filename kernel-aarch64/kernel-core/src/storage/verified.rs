// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Cryptographic Merkle Tree & Verified Storage Layer (shared core).
//!
//! Enforces dm-verity inspired integrity verification on system partitions.
//! Any block read from disk or rootfs must have its cryptographic SHA-256
//! digest attested against expected Merkle root digests before it is trusted.
//!
//! WHY this module lives in the shared core: the authenticated-read path is
//! architecture-neutral logic — Merkle proofs, a provisioned root and an
//! inventory manifest — with no CPU, driver or console-register dependency.
//! This is a port of the x86 kernel's `kernel/src/storage/verified.rs`,
//! adapted to the core's `crypto::Sha256`, `storage::block::BlockDevice` and
//! console seams. The x86 tree still builds its own copy until the x86 switch
//! lands; the two are kept diffable, and the differences are exactly: the
//! console (core seam instead of the x86 `serial_println!` macro), the sector
//! size source (`storage::block::SECTOR_SIZE` instead of the x86 driver
//! constant), and the absence of the boot integrity profile below.
//!
//! WHY the trust anchor is software: the kernel-created system inventory is a
//! SOFTWARE-TRUSTED prototype boundary — the anchor is the kernel image, not a
//! ROM, a secure element or a measured-boot register. Nothing in this module
//! fabricates a hardware anchor, and a consumer must report integrity as
//! NOT IMPLEMENTED rather than claim verification while no root is
//! provisioned.
//!
//! WHAT is deliberately NOT here: the x86 boot integrity profile (`BootPolicy`,
//! `resolve_boot_policy`, the activation refusal and the device policy request)
//! is x86-kernel policy and was not ported. This module owns the verification
//! primitives and the provisioned-root/inventory binding needed for
//! authenticated reads; an architecture that wants a boot profile builds it on
//! top, on this architecture's own boot path.

use crate::crypto::{Sha256, SHA256_DIGEST_LENGTH};
use crate::storage::block::{BlockDevice, SECTOR_SIZE};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use spin::Mutex;

/// Verified block size in bytes (matches standard hardware sector size).
pub const VERIFIED_BLOCK_SIZE: usize = SECTOR_SIZE;

/// Maximum Merkle branch proof depth (supports partitions up to 2^16 = 65,536 blocks = 32 MiB).
pub const MAX_MERKLE_PROOF_DEPTH: usize = 16;

/// Verification and storage error states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    IntegrityViolation,
    BlockOutOfRange,
    DeviceError,
    TamperedData,
    GeometryMismatch,
    UnauthenticatedRoot,
}

/// Cryptographically attested block descriptor.
#[derive(Debug, Clone)]
pub struct VerifiedBlock {
    pub lba: u32,
    pub expected_hash: [u8; SHA256_DIGEST_LENGTH],
}

/// In-kernel Merkle rootfs verifier.
pub struct MerkleVerifier {
    root_digest: [u8; SHA256_DIGEST_LENGTH],
}

impl MerkleVerifier {
    /// Creates a new verifier anchored by an authorized Merkle root hash.
    pub const fn new(root_digest: [u8; SHA256_DIGEST_LENGTH]) -> Self {
        Self { root_digest }
    }

    /// Verifies a data block against its expected SHA-256 digest.
    pub fn verify_block(data: &[u8], expected_digest: &[u8; SHA256_DIGEST_LENGTH]) -> Result<(), StorageError> {
        let actual_digest = Sha256::digest(data);
        if &actual_digest == expected_digest {
            Ok(())
        } else {
            Err(StorageError::IntegrityViolation)
        }
    }

    /// Returns the active Merkle root digest.
    pub fn root_digest(&self) -> &[u8; SHA256_DIGEST_LENGTH] {
        &self.root_digest
    }

    /// Computes parent hash of two child Merkle nodes: SHA256(left || right).
    pub fn combine_hashes(
        left: &[u8; SHA256_DIGEST_LENGTH],
        right: &[u8; SHA256_DIGEST_LENGTH],
    ) -> [u8; SHA256_DIGEST_LENGTH] {
        let mut hasher = Sha256::new();
        hasher.update(left);
        hasher.update(right);
        hasher.finalize()
    }

    /// Verifies a cryptographic Merkle branch proof from a leaf block to the anchor root digest.
    pub fn verify_branch_proof(
        &self,
        leaf_data: &[u8],
        leaf_index: usize,
        audit_path: &[[u8; SHA256_DIGEST_LENGTH]],
    ) -> Result<(), StorageError> {
        if audit_path.len() > MAX_MERKLE_PROOF_DEPTH {
            return Err(StorageError::BlockOutOfRange);
        }
        if leaf_index >> audit_path.len() != 0 {
            return Err(StorageError::GeometryMismatch);
        }
        let mut current_hash = Sha256::digest(leaf_data);
        let mut idx = leaf_index;
        for sibling in audit_path {
            if idx % 2 == 0 {
                current_hash = Self::combine_hashes(&current_hash, sibling);
            } else {
                current_hash = Self::combine_hashes(sibling, &current_hash);
            }
            idx /= 2;
        }
        if current_hash == self.root_digest {
            Ok(())
        } else {
            Err(StorageError::IntegrityViolation)
        }
    }

    /// Validates an in-memory block read with bounds and proof verification.
    pub fn verify_authenticated_read(
        &self,
        block_index: usize,
        total_blocks: usize,
        block_data: &[u8],
        proof: &[[u8; SHA256_DIGEST_LENGTH]],
    ) -> Result<(), StorageError> {
        if block_index >= total_blocks {
            return Err(StorageError::BlockOutOfRange);
        }
        let depth = SystemImageGeometry::compute_depth(total_blocks);
        if depth > MAX_MERKLE_PROOF_DEPTH || proof.len() > MAX_MERKLE_PROOF_DEPTH {
            return Err(StorageError::BlockOutOfRange);
        }
        if proof.len() != depth {
            return Err(StorageError::GeometryMismatch);
        }
        if block_data.len() != VERIFIED_BLOCK_SIZE {
            return Err(StorageError::IntegrityViolation);
        }
        self.verify_branch_proof(block_data, block_index, proof)
    }
}

/// The provisioned system-image Merkle root, or `None` until the boot path
/// installs it from authorized boot metadata. Protected reads fail closed while
/// it is `None`; the platform reports integrity as NOT IMPLEMENTED rather than
/// fabricating a root.
///
/// WHY the name says "inventory": the value is the digest of the RUNTIME
/// read-only system inventory (the VFS's read-only system objects). It is not
/// the build-time embedded-image manifest digest, which covers different data
/// with a different encoding, and the two are never compared.
static PROVISIONED_INVENTORY_DIGEST: Mutex<Option<[u8; SHA256_DIGEST_LENGTH]>> = Mutex::new(None);

/// The authenticated metadata manifest installed with the inventory digest:
/// the set of `(name, sha256)` pairs the digest commits to. A read-only system
/// inode is trusted only when its own digest appears here under the provisioned
/// digest, so an attacker who can write the inode tree cannot substitute a
/// digest the inventory never attested.
static PROVISIONED_INVENTORY_MANIFEST: Mutex<Option<Vec<(alloc::string::String, [u8; SHA256_DIGEST_LENGTH])>>> =
    Mutex::new(None);

/// Serializes every test case that touches the provisioned-root state.
///
/// WHY this exists: the digest and its manifest are one process-global slot,
/// and a case that arms, resets or verifies against it cannot run at the same
/// instant as a case doing the same to a different value -- the second writer
/// wins the slot and the first reader fails closed on a root it never saw.
/// The lock follows the x86 module's pattern: cases that share a
/// process-global take part in one lock, and every other case still runs in
/// parallel. A case that arms, resets or verifies the root takes this guard for
/// its whole body. Every arming case resets at the end and every case resets at
/// the start, so the root is `None` at each test boundary and each case begins
/// from a state it does not have to guess.
#[cfg(test)]
pub(crate) static PROTECTED_ROOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Boot metadata that authorizes a system-image root. A root is trustworthy only
/// when it is the digest of a manifest the firmware/build measured, not the first
/// nonzero value a caller passes.
///
/// WHY the field says "inventory": it carries the digest of the RUNTIME
/// read-only system inventory, not the build-time embedded-image manifest
/// digest. Those are different values over different data (see
/// [`system_inventory_manifest_digest`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootAttestation {
    pub inventory_manifest_digest: [u8; SHA256_DIGEST_LENGTH],
}

/// Computes the digest OF the runtime read-only system inventory.
///
/// WHY this encoding: it hashes `u64 name_len || name || digest` over the
/// canonical VFS paths of the read-only system objects. The length prefix makes
/// an unambiguous encoding, and because the covered data and the encoding both
/// differ from the build-time embedded-image manifest, the two digests are
/// different values and are never compared with each other.
fn system_inventory_manifest_digest(entries: &[(&str, [u8; SHA256_DIGEST_LENGTH])]) -> [u8; SHA256_DIGEST_LENGTH] {
    let mut buf = Vec::new();
    for (name, digest) in entries {
        buf.extend_from_slice(&(name.len() as u64).to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(digest);
    }
    Sha256::digest(&buf)
}

/// Installs the trusted system-image root and its authenticated metadata manifest
/// from authorized boot metadata. The root is accepted only when it equals the
/// boot-attested inventory digest AND the supplied entries recompute to that
/// digest; a caller cannot install an arbitrary nonzero root. Duplicate canonical
/// paths are refused so one entry can never shadow another.
pub fn provision_root_from_boot(
    attestation: &BootAttestation,
    root: &[u8; SHA256_DIGEST_LENGTH],
    entries: &[(&str, [u8; SHA256_DIGEST_LENGTH])],
) -> Result<(), StorageError> {
    if root == &[0u8; SHA256_DIGEST_LENGTH] {
        return Err(StorageError::UnauthenticatedRoot);
    }
    if root != &attestation.inventory_manifest_digest {
        return Err(StorageError::UnauthenticatedRoot);
    }
    if &system_inventory_manifest_digest(entries) != root {
        return Err(StorageError::UnauthenticatedRoot);
    }
    // Reject duplicate canonical paths and empty/invalid names: an ambiguous
    // manifest could authorize one object's digest for another.
    let mut seen: Vec<&str> = Vec::with_capacity(entries.len());
    for (name, _) in entries {
        if name.is_empty() || name.contains('\\') || !name.starts_with('/') {
            return Err(StorageError::UnauthenticatedRoot);
        }
        if seen.iter().any(|n| *n == *name) {
            return Err(StorageError::UnauthenticatedRoot);
        }
        seen.push(name);
    }
    let owned: Vec<(alloc::string::String, [u8; SHA256_DIGEST_LENGTH])> =
        entries.iter().map(|(n, d)| (alloc::string::String::from(*n), *d)).collect();
    let mut slot = PROVISIONED_INVENTORY_DIGEST.lock();
    match *slot {
        None => {
            *slot = Some(*root);
            *PROVISIONED_INVENTORY_MANIFEST.lock() = Some(owned);
            Ok(())
        }
        Some(existing) if &existing == root => Ok(()),
        Some(_) => Err(StorageError::UnauthenticatedRoot),
    }
}

/// The digest OF the runtime read-only system inventory, or `None`.
///
/// WHY this is not the build-time embedded-image manifest digest: that digest
/// covers the embedded image names and their file digests with the build
/// script's own encoding, while this one covers the canonical VFS paths of the
/// read-only system objects with a length-prefixed encoding. Different data,
/// different encoding, different value -- and nothing in the kernel compares
/// the two.
pub fn provisioned_root() -> Option<[u8; SHA256_DIGEST_LENGTH]> {
    *PROVISIONED_INVENTORY_DIGEST.lock()
}

/// The armed inventory: the `(path, digest)` pairs the inventory digest commits to.
///
/// WHY a copy and not a borrow: the manifest lives behind a lock, and a caller
/// that held it while reading the objects it names would hold the storage lock
/// across filesystem I/O. The boot path takes a copy and drops the lock.
pub fn provisioned_inventory() -> Vec<(alloc::string::String, [u8; SHA256_DIGEST_LENGTH])> {
    PROVISIONED_INVENTORY_MANIFEST
        .lock()
        .as_ref()
        .map(|entries| entries.clone())
        .unwrap_or_default()
}

/// Provisions the protected-storage trust anchor from the kernel's own
/// authenticated read-only system inventory at boot.
///
/// WHY this is an authorized source and not first-writer enrollment: the entries
/// are the VFS's read-only system inodes, which the kernel itself built from its
/// own embedded constants. The anchor is recomputed deterministically from that
/// inventory each boot, so an attacker who can only write the data partition
/// cannot change it; the trust anchor is the kernel image (software-trusted,
/// NOT hardware secure boot).
///
/// WHY the anchor is NOT the build-time image manifest digest: that digest
/// covers the embedded images with the build script's own encoding
/// (`name || digest`), while this one covers the VFS's read-only objects with a
/// length-prefixed encoding (`path_len || path || digest`). They are different
/// values over different data, they are named apart, and no code compares them.
/// An empty inventory leaves the chain inert (NOT IMPLEMENTED).
pub fn provision_from_inventory(entries: &[(&str, [u8; SHA256_DIGEST_LENGTH])]) -> Result<(), StorageError> {
    if entries.is_empty() {
        return Err(StorageError::UnauthenticatedRoot);
    }
    let root = system_inventory_manifest_digest(entries);
    let attestation = BootAttestation { inventory_manifest_digest: root };
    provision_root_from_boot(&attestation, &root, entries)
}

/// Re-verifies protected metadata: the inventory must be provisioned and the
/// object's **full canonical path** and `recorded_digest` must be attested by
/// the armed manifest. Basename matching is never used for authorization, so
/// two files with the same basename in different directories are distinct
/// objects.
pub fn verify_protected_metadata(
    path: &str,
    recorded_digest: &[u8; SHA256_DIGEST_LENGTH],
) -> Result<(), StorageError> {
    provisioned_root().ok_or(StorageError::UnauthenticatedRoot)?;
    let manifest = PROVISIONED_INVENTORY_MANIFEST.lock();
    let attested = manifest
        .as_ref()
        .map(|entries| entries.iter().any(|(n, d)| n.as_str() == path && d == recorded_digest))
        .unwrap_or(false);
    if attested { Ok(()) } else { Err(StorageError::IntegrityViolation) }
}

/// Counts the protected objects the boot refused to serve.
static PROTECTED_READ_REFUSALS: AtomicUsize = AtomicUsize::new(0);

/// Whether the first protected-read refusal has already been reported.
static PROTECTED_READ_REFUSAL_REPORTED: AtomicU8 = AtomicU8::new(0);

/// Reports a refused protected read.
///
/// WHY only the first refusal is printed: the console is a shared, lossy
/// channel, and an object that fails every time it is read would otherwise
/// turn one tampered file into a console flood. The counter keeps the rest,
/// so the number of refusals is still visible to whoever asks.
///
/// WHY the line names no boot profile: the x86 kernel's refusal line carries
/// its boot integrity profile token, and that profile is x86-kernel policy this
/// module deliberately does not own. This line says exactly what happened --
/// the object was refused, why, and that further refusals are counted -- and
/// claims no profile this architecture does not run.
fn report_protected_read_refusal(path: &str, reason: StorageError) {
    PROTECTED_READ_REFUSALS.fetch_add(1, Ordering::Relaxed);
    if PROTECTED_READ_REFUSAL_REPORTED.swap(1, Ordering::AcqRel) == 0 {
        crate::console::print_line(&alloc::format!(
            "[STORAGE] PROTECTED OBJECT REFUSED: path={} reason={:?} (further refusals are counted, not printed).",
            path, reason
        ));
    }
}

/// How many protected objects the boot refused to serve.
pub fn protected_read_refusal_count() -> usize {
    PROTECTED_READ_REFUSALS.load(Ordering::Relaxed)
}

/// Re-verifies a protected read against the provisioned inventory digest and
/// its authenticated metadata manifest. Fails closed with `UnauthenticatedRoot`
/// when no inventory is provisioned, `IntegrityViolation` when the inode's
/// digest is not attested by the manifest, and `IntegrityViolation` when the
/// data does not match the recorded digest. Every refusal is reported, so a
/// tampered protected object cannot be served silently.
pub fn verify_protected_read(
    path: &str,
    recorded_digest: &[u8; SHA256_DIGEST_LENGTH],
    data: &[u8],
) -> Result<(), StorageError> {
    if let Err(reason) = verify_protected_metadata(path, recorded_digest) {
        report_protected_read_refusal(path, reason);
        return Err(reason);
    }
    if let Err(reason) = MerkleVerifier::verify_block(data, recorded_digest) {
        report_protected_read_refusal(path, reason);
        return Err(reason);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn reset_root_for_test() {
    *PROVISIONED_INVENTORY_DIGEST.lock() = None;
    *PROVISIONED_INVENTORY_MANIFEST.lock() = None;
    PROTECTED_READ_REFUSALS.store(0, Ordering::Relaxed);
    PROTECTED_READ_REFUSAL_REPORTED.store(0, Ordering::Relaxed);
}

/// An authenticated block reader connecting physical or virtual block storage
/// to cryptographic Merkle proof verification, ensuring block authentication before use.
pub struct AuthenticatedBlockReader<D> {
    device: D,
    verifier: MerkleVerifier,
    total_blocks: usize,
}

impl<D> AuthenticatedBlockReader<D> {
    /// Creates a new authenticated block reader anchored by a trusted Merkle root.
    pub const fn new(device: D, verifier: MerkleVerifier, total_blocks: usize) -> Self {
        Self {
            device,
            verifier,
            total_blocks,
        }
    }

    /// Access the underlying block device.
    pub fn device(&self) -> &D {
        &self.device
    }

    /// Access the underlying block device mutably.
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    /// Access the verifier.
    pub fn verifier(&self) -> &MerkleVerifier {
        &self.verifier
    }

    /// Total verified block count.
    pub fn total_blocks(&self) -> usize {
        self.total_blocks
    }
}

impl<D: BlockDevice> AuthenticatedBlockReader<D> {
    /// Reads a block from the underlying block device and cryptographically authenticates it
    /// against the anchored Merkle root before returning the verified data to callers.
    pub fn read_authenticated_block(
        &mut self,
        block_index: usize,
        proof: &[[u8; SHA256_DIGEST_LENGTH]],
        out: &mut [u8; VERIFIED_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        out.fill(0);
        if block_index >= self.total_blocks {
            return Err(StorageError::BlockOutOfRange);
        }
        let depth = SystemImageGeometry::compute_depth(self.total_blocks);
        if depth > MAX_MERKLE_PROOF_DEPTH || proof.len() > MAX_MERKLE_PROOF_DEPTH {
            return Err(StorageError::BlockOutOfRange);
        }
        if proof.len() != depth {
            return Err(StorageError::GeometryMismatch);
        }

        let mut candidate = [0u8; VERIFIED_BLOCK_SIZE];
        self.device
            .read_sector(block_index as u32, &mut candidate)
            .map_err(|_| StorageError::DeviceError)?;

        self.verifier.verify_authenticated_read(
            block_index, self.total_blocks, &candidate, proof,
        )?;
        out.copy_from_slice(&candidate);
        Ok(())
    }
}

/// Layout and cryptographic proof geometry for a protected system image partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemImageGeometry {
    pub start_lba: u32,
    pub block_count: usize,
    pub block_size: usize,
    pub tree_depth: usize,
}

impl SystemImageGeometry {
    /// Computes the exact tree depth required for `block_count` leaves.
    pub const fn compute_depth(block_count: usize) -> usize {
        if block_count <= 1 {
            return 0;
        }
        let mut depth = 0;
        let mut count = block_count - 1;
        while count > 0 {
            count >>= 1;
            depth += 1;
        }
        depth
    }

    /// Creates and validates system image partition geometry.
    pub fn new(start_lba: u32, block_count: usize) -> Result<Self, StorageError> {
        if block_count == 0 {
            return Err(StorageError::BlockOutOfRange);
        }
        let depth = Self::compute_depth(block_count);
        if depth > MAX_MERKLE_PROOF_DEPTH
            || start_lba.checked_add((block_count - 1) as u32).is_none()
        {
            return Err(StorageError::BlockOutOfRange);
        }
        Ok(Self {
            start_lba,
            block_count,
            block_size: VERIFIED_BLOCK_SIZE,
            tree_depth: depth,
        })
    }
}

/// A protected system image reader that enforces fail-closed cryptographic Merkle verification
/// on every block read from the system partition.
///
/// Protected reads cannot bypass verification: any attempt to read from this partition
/// requires a cryptographically valid branch proof leading to the authenticated Merkle root.
pub struct ProtectedSystemImage<D> {
    device: D,
    geometry: SystemImageGeometry,
    verifier: MerkleVerifier,
}

impl<D> ProtectedSystemImage<D> {
    /// Anchors the protected system image with an authenticated root and partition geometry.
    pub fn new(
        device: D,
        geometry: SystemImageGeometry,
        root_digest: [u8; SHA256_DIGEST_LENGTH],
    ) -> Result<Self, StorageError> {
        if root_digest == [0u8; SHA256_DIGEST_LENGTH] {
            return Err(StorageError::UnauthenticatedRoot);
        }
        let canonical = SystemImageGeometry::new(geometry.start_lba, geometry.block_count)?;
        if geometry != canonical {
            return Err(StorageError::GeometryMismatch);
        }
        Ok(Self {
            device,
            geometry: canonical,
            verifier: MerkleVerifier::new(root_digest),
        })
    }

    pub fn geometry(&self) -> &SystemImageGeometry {
        &self.geometry
    }

    pub fn root_digest(&self) -> &[u8; SHA256_DIGEST_LENGTH] {
        self.verifier.root_digest()
    }

    pub fn device(&self) -> &D {
        &self.device
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }
}

impl<D: BlockDevice> ProtectedSystemImage<D> {
    /// Reads and cryptographically authenticates a block from the protected system partition.
    ///
    /// Fails closed: if boundary check, proof geometry, device I/O, or SHA-256 branch proof fails,
    /// `out` is zeroized and the error is returned immediately. Unauthenticated data is never leaked.
    pub fn read_protected_block(
        &mut self,
        relative_lba: usize,
        proof: &[[u8; SHA256_DIGEST_LENGTH]],
        out: &mut [u8; VERIFIED_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        // 1. Boundary check: ensure read is strictly within partition geometry
        if relative_lba >= self.geometry.block_count {
            out.fill(0);
            return Err(StorageError::BlockOutOfRange);
        }

        // 2. Exact proof geometry check
        if proof.len() != self.geometry.tree_depth {
            out.fill(0);
            return Err(StorageError::GeometryMismatch);
        }

        // 3. Compute absolute LBA on hardware storage device
        let physical_lba = self.geometry.start_lba
            .checked_add(relative_lba as u32)
            .ok_or_else(|| {
                out.fill(0);
                StorageError::BlockOutOfRange
            })?;

        // 4. Read raw sector from hardware storage device into private buffer
        let mut temp_buf = [0u8; VERIFIED_BLOCK_SIZE];
        if self.device.read_sector(physical_lba, &mut temp_buf).is_err() {
            out.fill(0);
            return Err(StorageError::DeviceError);
        }

        // 5. Cryptographic Merkle branch verification against authenticated root
        match self.verifier.verify_authenticated_read(
            relative_lba, self.geometry.block_count, &temp_buf, proof,
        ) {
            Ok(()) => {
                out.copy_from_slice(&temp_buf);
                Ok(())
            }
            Err(e) => {
                out.fill(0);
                Err(e)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Signed boot-integrity metadata: the canonical record (shared primitives)
// ---------------------------------------------------------------------------
//
// WHY these primitives live in the shared core: the record format is
// architecture-neutral bytes -- a fixed layout, an exact parse and a refusal
// enum -- with no console, no driver and no signature-scheme dependency. The
// x86 kernel builds its boot integration on these primitives
// (`kernel/src/storage/verified.rs`); an AArch64 boot integration is a
// follow-up that is pending that architecture's post-quantum and trust-store
// prerequisites, and this module deliberately carries no policy for it yet.
//
// WHAT is deliberately NOT here: envelope verification. The record is the
// signed *payload*; the signature envelope, the trust domains and the
// device-owned policy are the consuming architecture's verification seam
// (on x86, `kernel/src/crypto/signature_envelope.rs` under
// `ArtifactClass::BootImage`). Keeping the crypto out of this module is what
// lets the core stay free of a post-quantum dependency.
//
// THE RECORD FORMAT (all integers little-endian):
//
// ```text
// offset  size  field
//      0     2  format version (u16) = 1
//      2     1  flags (u8) = 0
//      3     1  policy token length (u8)
//      4    32  inventory digest (SHA-256 of the system inventory manifest)
//     36     N  policy token bytes, exactly one of the two canonical tokens
//    36+N    8  generation (u64)
// ```
//
// WHY a length-prefixed token and not a fixed slot: the two canonical tokens
// have different lengths, and a length prefix makes the encoding unambiguous
// -- the parse refuses any record whose length is not exactly the overhead
// plus the declared token length, so a record can never carry trailing bytes
// or a truncated token. The token is matched EXACTLY (no case folding, no
// trimming): a signed record is canonical bytes, and a reader that rounded a
// near-miss token to a profile would be reading a record the owner did not
// sign.

/// The record format version this implementation reads.
pub const BOOT_METADATA_FORMAT_VERSION: u16 = 1;

/// The flags value this record format defines. Any other value is refused.
pub const BOOT_METADATA_FLAGS: u8 = 0;

/// The longest policy-token byte count the record format allows.
pub const BOOT_METADATA_MAX_TOKEN_LEN: usize = 32;

/// The fixed part of the record: version (2) + flags (1) + token length (1)
/// + inventory digest (32) + generation (8). The token bytes follow.
pub const BOOT_METADATA_RECORD_OVERHEAD: usize = 44;

/// The policy token a signed boot-integrity record nominates.
///
/// WHY this is an enum and not the consuming architecture's policy type: the
/// token names a profile, but the profile machinery (`BootPolicy` and
/// friends) is x86-kernel policy this module deliberately does not own. The
/// record carries the token; the consumer maps it to its own policy type and
/// applies its own downgrade rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMetadataPolicyToken {
    /// The record nominates the verified profile.
    Verified,
    /// The record nominates the unverified-development profile.
    UnverifiedDevelopment,
}

impl BootMetadataPolicyToken {
    /// The canonical token bytes this variant encodes as.
    pub const fn token(self) -> &'static str {
        match self {
            BootMetadataPolicyToken::Verified => "verified",
            BootMetadataPolicyToken::UnverifiedDevelopment => "unverified-development",
        }
    }

    /// Parses a token EXACTLY: the bytes must be one of the two canonical
    /// tokens, byte for byte.
    ///
    /// WHY exact and not lenient: this token travelled inside a signed
    /// record. The signed bytes are the owner's statement; a reader that
    /// case-folded or trimmed them would accept a record whose token bytes
    /// are not the ones that were signed, and the record would no longer be
    /// the canonical bytes the digest covers.
    pub fn parse_exact(bytes: &[u8]) -> Option<Self> {
        if bytes == BootMetadataPolicyToken::Verified.token().as_bytes() {
            Some(BootMetadataPolicyToken::Verified)
        } else if bytes == BootMetadataPolicyToken::UnverifiedDevelopment.token().as_bytes() {
            Some(BootMetadataPolicyToken::UnverifiedDevelopment)
        } else {
            None
        }
    }
}

/// Why a boot-integrity record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMetadataRefusal {
    /// The bytes are shorter than the fixed record overhead.
    TooShort,
    /// The record names a format version this implementation does not read.
    UnsupportedVersion,
    /// The flags field carries bits this record format does not define.
    BadFlags,
    /// The policy-token length is zero or past the bound the format allows.
    BadTokenLength,
    /// The record's length is not the fixed overhead plus the declared token
    /// length: bytes are missing, or bytes trail the record.
    BadLength,
    /// The token bytes are not one of the two canonical policy tokens.
    UnknownPolicyToken,
}

impl BootMetadataRefusal {
    /// A short, stable name for the refusal, for the device's own reports.
    pub const fn name(self) -> &'static str {
        match self {
            BootMetadataRefusal::TooShort => "the record is shorter than its fixed overhead",
            BootMetadataRefusal::UnsupportedVersion => "the record names an unknown format version",
            BootMetadataRefusal::BadFlags => "the record sets a flag this format does not define",
            BootMetadataRefusal::BadTokenLength => "the record's policy-token length is out of bounds",
            BootMetadataRefusal::BadLength => "the record's length does not match its declared token",
            BootMetadataRefusal::UnknownPolicyToken => "the record's policy token is not one of the two canonical tokens",
        }
    }
}

/// The canonical signed boot-integrity record.
///
/// WHY a fixed format and not a flexible one: this record is the payload a
/// signature envelope covers. Its digest is part of what the signatures bind,
/// so the encoding has to be canonical -- one record, one byte string, one
/// digest -- and the parser has to be total and exact over attacker-
/// controlled bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootMetadata {
    /// The digest of the system inventory this record attests.
    ///
    /// WHY the field says "inventory": it carries the digest of the RUNTIME
    /// read-only system inventory with the length-prefixed encoding
    /// (`u64 name_len || name || digest` per entry) that
    /// [`system_inventory_manifest_digest`] computes -- the same encoding the
    /// provisioned-root binding uses. It is not the build-time embedded-image
    /// manifest digest, and the two are never compared.
    pub inventory_digest: [u8; SHA256_DIGEST_LENGTH],
    /// The profile token the record nominates.
    pub policy_token: BootMetadataPolicyToken,
    /// The record's generation: a monotonic counter the owner advances when
    /// the record is re-signed.
    ///
    /// WHY the generation is parsed here but not enforced here: refusing a
    /// replayed record requires a durable floor -- the highest generation
    /// ever accepted, stored where a rollback cannot reach it. This module
    /// carries no journal and owns no anchor; see
    /// [`compare_boot_generation`] for the comparison semantics and their
    /// current (unanchored) status.
    pub generation: u64,
}

impl BootMetadata {
    /// Parses a canonical record from bytes. Total and exact: every field is
    /// bounds-checked, the length must match the declared token exactly, and
    /// trailing bytes are a refusal rather than something to ignore.
    pub fn parse(bytes: &[u8]) -> Result<Self, BootMetadataRefusal> {
        if bytes.len() < BOOT_METADATA_RECORD_OVERHEAD {
            return Err(BootMetadataRefusal::TooShort);
        }
        let format_version =
            u16::from_le_bytes([bytes[0], bytes[1]]);
        if format_version != BOOT_METADATA_FORMAT_VERSION {
            return Err(BootMetadataRefusal::UnsupportedVersion);
        }
        if bytes[2] != BOOT_METADATA_FLAGS {
            return Err(BootMetadataRefusal::BadFlags);
        }
        let token_len = bytes[3] as usize;
        if token_len == 0 || token_len > BOOT_METADATA_MAX_TOKEN_LEN {
            return Err(BootMetadataRefusal::BadTokenLength);
        }
        if bytes.len() != BOOT_METADATA_RECORD_OVERHEAD + token_len {
            return Err(BootMetadataRefusal::BadLength);
        }
        let mut inventory_digest = [0u8; SHA256_DIGEST_LENGTH];
        inventory_digest.copy_from_slice(&bytes[4..36]);
        let token = &bytes[36..36 + token_len];
        let policy_token = BootMetadataPolicyToken::parse_exact(token)
            .ok_or(BootMetadataRefusal::UnknownPolicyToken)?;
        let generation = u64::from_le_bytes([
            bytes[36 + token_len],
            bytes[37 + token_len],
            bytes[38 + token_len],
            bytes[39 + token_len],
            bytes[40 + token_len],
            bytes[41 + token_len],
            bytes[42 + token_len],
            bytes[43 + token_len],
        ]);
        Ok(Self {
            inventory_digest,
            policy_token,
            generation,
        })
    }

    /// The canonical encoding of this record.
    ///
    /// WHY a `Vec` and not a fixed array: the two canonical tokens have
    /// different lengths, so the record is 52 or 66 bytes. The encoding is
    /// still canonical -- for a given record there is exactly one byte
    /// string, and [`BootMetadata::parse`] reads it back byte for byte.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let token = self.policy_token.token().as_bytes();
        let mut out = Vec::with_capacity(BOOT_METADATA_RECORD_OVERHEAD + token.len());
        out.extend_from_slice(&BOOT_METADATA_FORMAT_VERSION.to_le_bytes());
        out.push(BOOT_METADATA_FLAGS);
        out.push(token.len() as u8);
        out.extend_from_slice(&self.inventory_digest);
        out.extend_from_slice(token);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out
    }
}

/// The verdict on presenting one record generation against a stored floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootGenerationVerdict {
    /// No floor is stored yet: this generation is accepted and becomes the
    /// floor.
    AcceptInitial,
    /// The generation is at or above the floor: accepted. An equal
    /// generation is accepted explicitly -- the floor only advances when the
    /// owner re-signs, so refusing an equal generation would refuse the
    /// second boot of identical legitimate metadata.
    Accept,
    /// The generation is below the floor: refused as a replay of metadata
    /// the device has already moved past.
    RefuseReplay,
}

/// Compares an incoming record generation against the stored floor.
///
/// WHY this exists and WHY IT IS NOT WIRED TO DURABLE STORAGE: the floor is
/// the highest generation ever accepted, and it has to survive in a place a
/// metadata rollback cannot reach. On x86 every journal record kind is
/// claimed -- kinds 1..=10 and 13 by production subsystems, kind 11 by the
/// post-quantum trust roots, and kind 12 by the verified-boot VERSION floor,
/// a different fact (docs/CRYPTOGRAPHY_ARCHITECTURE.md 5.4: one kind per
/// fact, because two records that share a kind hide one another) -- and
/// `JOURNAL_MAX_KIND = 13` / `EXTENSION_SLOT_COUNT = 10` are pinned by
/// `tests/test_storage_contract.py`, so no collision-free kind can be added
/// without a journal-geometry change. Until an anchor lands, the boot path
/// parses and reports the generation but performs NO cross-boot generation
/// check, and no replay protection is claimed anywhere. This function pins
/// the intended semantics -- accept initial, accept equal, accept greater,
/// refuse older -- so the follow-up that lands the anchor implements them
/// instead of reinventing them.
pub const fn compare_boot_generation(
    stored_floor: Option<u64>,
    incoming: u64,
) -> BootGenerationVerdict {
    match stored_floor {
        None => BootGenerationVerdict::AcceptInitial,
        Some(floor) if incoming >= floor => BootGenerationVerdict::Accept,
        Some(_) => BootGenerationVerdict::RefuseReplay,
    }
}

/// The floor after accepting `incoming`: the maximum of the stored floor and
/// the incoming generation, committed upward only.
///
/// WHY upward only: a floor that could move down would let a later, older
/// record widen what the device accepts. A crash before the floor commit
/// leaves the old floor in place, and the next boot re-accepts the same
/// generation -- which [`compare_boot_generation`] accepts, so the retry is
/// correct rather than a refusal loop.
pub const fn ratcheted_boot_generation(stored_floor: Option<u64>, incoming: u64) -> u64 {
    match stored_floor {
        Some(floor) if floor > incoming => floor,
        _ => incoming,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::block::BlockDeviceError;

    struct MockBlockDevice {
        start_lba: u32,
        blocks: [[u8; VERIFIED_BLOCK_SIZE]; 4],
        fail_reads: bool,
    }

    impl BlockDevice for MockBlockDevice {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            if self.fail_reads {
                return Err(BlockDeviceError::ReadError);
            }
            if lba >= self.start_lba {
                let idx = (lba - self.start_lba) as usize;
                if idx < self.blocks.len() {
                    buf.copy_from_slice(&self.blocks[idx]);
                    return Ok(());
                }
            }
            Err(BlockDeviceError::LbaOutOfRange)
        }

        fn write_sector(&mut self, _lba: u32, _buf: &[u8; SECTOR_SIZE]) -> Result<(), BlockDeviceError> {
            Ok(())
        }

        fn sector_count(&self) -> u32 {
            self.start_lba + self.blocks.len() as u32
        }

        fn model(&self) -> &str {
            "MockVerifiedStorage"
        }
    }

    #[test]
    fn merkle_branch_proof_valid_and_tampered() {
        let leaf0 = b"Partition block 0 content";
        let leaf1 = b"Partition block 1 content";
        let leaf2 = b"Partition block 2 content";
        let leaf3 = b"Partition block 3 content";

        let h0 = Sha256::digest(leaf0);
        let h1 = Sha256::digest(leaf1);
        let h2 = Sha256::digest(leaf2);
        let h3 = Sha256::digest(leaf3);

        let parent0 = MerkleVerifier::combine_hashes(&h0, &h1);
        let parent1 = MerkleVerifier::combine_hashes(&h2, &h3);
        let root = MerkleVerifier::combine_hashes(&parent0, &parent1);

        let verifier = MerkleVerifier::new(root);

        // Valid proof for leaf 0: audit path = [h1, parent1]
        assert_eq!(verifier.verify_branch_proof(leaf0, 0, &[h1, parent1]), Ok(()));

        // Valid proof for leaf 2: audit path = [h3, parent0]
        assert_eq!(verifier.verify_branch_proof(leaf2, 2, &[h3, parent0]), Ok(()));

        // A proof cannot be reused at a position outside its tree.
        assert_eq!(
            verifier.verify_branch_proof(leaf0, 4, &[h1, parent1]),
            Err(StorageError::GeometryMismatch)
        );

        // Tampered leaf data must be rejected
        let tampered_leaf = b"Partition block 0 TAMPERED";
        assert_eq!(
            verifier.verify_branch_proof(tampered_leaf, 0, &[h1, parent1]),
            Err(StorageError::IntegrityViolation)
        );

        // Tampered sibling in audit path must be rejected
        let mut tampered_h1 = h1;
        tampered_h1[0] ^= 0xFF;
        assert_eq!(
            verifier.verify_branch_proof(leaf0, 0, &[tampered_h1, parent1]),
            Err(StorageError::IntegrityViolation)
        );
    }

    #[test]
    fn authenticated_block_reader_full_lifecycle() {
        let mut b0 = [0u8; VERIFIED_BLOCK_SIZE];
        let mut b1 = [0u8; VERIFIED_BLOCK_SIZE];
        let mut b2 = [0u8; VERIFIED_BLOCK_SIZE];
        let mut b3 = [0u8; VERIFIED_BLOCK_SIZE];

        b0[0..12].copy_from_slice(b"RootFsBlock0");
        b1[0..12].copy_from_slice(b"RootFsBlock1");
        b2[0..12].copy_from_slice(b"RootFsBlock2");
        b3[0..12].copy_from_slice(b"RootFsBlock3");

        let h0 = Sha256::digest(&b0);
        let h1 = Sha256::digest(&b1);
        let h2 = Sha256::digest(&b2);
        let h3 = Sha256::digest(&b3);

        let parent0 = MerkleVerifier::combine_hashes(&h0, &h1);
        let parent1 = MerkleVerifier::combine_hashes(&h2, &h3);
        let root = MerkleVerifier::combine_hashes(&parent0, &parent1);

        let verifier = MerkleVerifier::new(root);
        let dev = MockBlockDevice {
            start_lba: 0,
            blocks: [b0, b1, b2, b3],
            fail_reads: false,
        };

        let mut reader = AuthenticatedBlockReader::new(dev, verifier, 4);

        // 1. Valid read of block 0
        let mut out = [0u8; VERIFIED_BLOCK_SIZE];
        assert_eq!(reader.read_authenticated_block(0, &[h1, parent1], &mut out), Ok(()));
        assert_eq!(&out[0..12], b"RootFsBlock0");

        // 2. Valid read of block 2
        assert_eq!(reader.read_authenticated_block(2, &[h3, parent0], &mut out), Ok(()));
        assert_eq!(&out[0..12], b"RootFsBlock2");

        // 3. Out of bounds block index
        assert_eq!(
            reader.read_authenticated_block(4, &[h1, parent1], &mut out),
            Err(StorageError::BlockOutOfRange)
        );

        // 4. Proof depth overflow
        let deep_proof = [[0u8; SHA256_DIGEST_LENGTH]; MAX_MERKLE_PROOF_DEPTH + 1];
        assert_eq!(
            reader.read_authenticated_block(0, &deep_proof, &mut out),
            Err(StorageError::BlockOutOfRange)
        );

        assert_eq!(out, [0u8; VERIFIED_BLOCK_SIZE]);

        // A short proof must not authenticate a block in a larger tree.
        out.fill(0xAA);
        assert_eq!(
            reader.read_authenticated_block(0, &[], &mut out),
            Err(StorageError::GeometryMismatch)
        );
        assert_eq!(out, [0u8; VERIFIED_BLOCK_SIZE]);

        // 5. Tampered block on storage device
        out.fill(0xAA);
        reader.device_mut().blocks[0][0] ^= 0x55;
        assert_eq!(
            reader.read_authenticated_block(0, &[h1, parent1], &mut out),
            Err(StorageError::IntegrityViolation)
        );

        assert_eq!(out, [0u8; VERIFIED_BLOCK_SIZE]);

        // 6. Device I/O failure
        out.fill(0xAA);
        reader.device_mut().fail_reads = true;
        assert_eq!(
            reader.read_authenticated_block(2, &[h3, parent0], &mut out),
            Err(StorageError::DeviceError)
        );
        assert_eq!(out, [0u8; VERIFIED_BLOCK_SIZE]);
    }

    #[test]
    fn authenticated_read_rejects_inconsistent_tree_geometry() {
        let block = [7u8; VERIFIED_BLOCK_SIZE];
        let root = Sha256::digest(&block);
        let verifier = MerkleVerifier::new(root);
        assert_eq!(verifier.verify_authenticated_read(0, 1, &block, &[]), Ok(()));
        assert_eq!(
            verifier.verify_authenticated_read(0, 2, &block, &[]),
            Err(StorageError::GeometryMismatch)
        );
        assert_eq!(
            SystemImageGeometry::new(u32::MAX, 2),
            Err(StorageError::BlockOutOfRange)
        );
        let mut geometry = SystemImageGeometry::new(0, 4).unwrap();
        geometry.tree_depth = 0;
        let dev = MockBlockDevice { start_lba: 0, blocks: [block; 4], fail_reads: false };
        assert_eq!(
            ProtectedSystemImage::new(dev, geometry, root).map(|_| ()),
            Err(StorageError::GeometryMismatch)
        );
    }

    #[test]
    fn protected_system_image_fail_closed_and_geometry() {
        let mut b0 = [0u8; VERIFIED_BLOCK_SIZE];
        let mut b1 = [0u8; VERIFIED_BLOCK_SIZE];
        let mut b2 = [0u8; VERIFIED_BLOCK_SIZE];
        let mut b3 = [0u8; VERIFIED_BLOCK_SIZE];

        b0[0..16].copy_from_slice(b"SystemPartition0");
        b1[0..16].copy_from_slice(b"SystemPartition1");
        b2[0..16].copy_from_slice(b"SystemPartition2");
        b3[0..16].copy_from_slice(b"SystemPartition3");

        let h0 = Sha256::digest(&b0);
        let h1 = Sha256::digest(&b1);
        let h2 = Sha256::digest(&b2);
        let h3 = Sha256::digest(&b3);

        let parent0 = MerkleVerifier::combine_hashes(&h0, &h1);
        let parent1 = MerkleVerifier::combine_hashes(&h2, &h3);
        let root = MerkleVerifier::combine_hashes(&parent0, &parent1);

        // Partition offset LBA 2048, 4 blocks
        let geometry = SystemImageGeometry::new(2048, 4).expect("valid geometry");
        assert_eq!(geometry.tree_depth, 2);
        assert_eq!(geometry.start_lba, 2048);
        assert_eq!(geometry.block_count, 4);

        // Reject all-zero unauthenticated root
        let zero_root = [0u8; SHA256_DIGEST_LENGTH];
        let dev0 = MockBlockDevice { start_lba: 2048, blocks: [b0, b1, b2, b3], fail_reads: false };
        assert_eq!(
            ProtectedSystemImage::new(dev0, geometry, zero_root).map(|_| ()),
            Err(StorageError::UnauthenticatedRoot)
        );

        let dev = MockBlockDevice { start_lba: 2048, blocks: [b0, b1, b2, b3], fail_reads: false };
        let mut sys_img = ProtectedSystemImage::new(dev, geometry, root).expect("valid image");

        // 1. Valid read of block 0 with exact proof geometry (depth = 2)
        let mut out = [0u8; VERIFIED_BLOCK_SIZE];
        assert_eq!(sys_img.read_protected_block(0, &[h1, parent1], &mut out), Ok(()));
        assert_eq!(&out[0..16], b"SystemPartition0");

        // 2. Valid read of block 3
        assert_eq!(sys_img.read_protected_block(3, &[h2, parent0], &mut out), Ok(()));
        assert_eq!(&out[0..16], b"SystemPartition3");

        // 3. Proof geometry mismatch (depth 1 instead of 2) -> fail-closed, output zeroed
        out.fill(0xAA);
        assert_eq!(
            sys_img.read_protected_block(0, &[h1], &mut out),
            Err(StorageError::GeometryMismatch)
        );
        assert_eq!(out, [0u8; VERIFIED_BLOCK_SIZE]);

        // 4. Boundary violation (relative_lba >= block_count) -> fail-closed, output zeroed
        out.fill(0xAA);
        assert_eq!(
            sys_img.read_protected_block(4, &[h1, parent1], &mut out),
            Err(StorageError::BlockOutOfRange)
        );
        assert_eq!(out, [0u8; VERIFIED_BLOCK_SIZE]);

        // 5. Tampered media block on disk -> fail-closed, output zeroed
        out.fill(0xAA);
        sys_img.device_mut().blocks[0][0] ^= 0x55;
        assert_eq!(
            sys_img.read_protected_block(0, &[h1, parent1], &mut out),
            Err(StorageError::IntegrityViolation)
        );
        assert_eq!(out, [0u8; VERIFIED_BLOCK_SIZE]);

        // 6. Device I/O failure -> fail-closed, output zeroed
        out.fill(0xAA);
        sys_img.device_mut().fail_reads = true;
        assert_eq!(
            sys_img.read_protected_block(3, &[h2, parent0], &mut out),
            Err(StorageError::DeviceError)
        );
        assert_eq!(out, [0u8; VERIFIED_BLOCK_SIZE]);
    }

    #[test]
    fn protected_read_requires_authenticated_metadata() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let data = b"protected system image block";
        let digest = Sha256::digest(data);
        let entries = [("/system/bin/init", digest)];
        let root = system_inventory_manifest_digest(&entries);
        let att = BootAttestation { inventory_manifest_digest: root };

        // No root: protected read fails closed (inert NOT IMPLEMENTED).
        assert_eq!(verify_protected_read("/system/bin/init", &digest, data), Err(StorageError::UnauthenticatedRoot));

        // A root that is not the boot-attested manifest digest is refused.
        let bogus = Sha256::digest(b"attacker-chosen root");
        assert_eq!(provision_root_from_boot(&att, &bogus, &entries), Err(StorageError::UnauthenticatedRoot));
        // Entries that do not recompute to the attested root are refused.
        let other = [("/system/bin/init", Sha256::digest(b"other"))];
        assert_eq!(provision_root_from_boot(&att, &root, &other), Err(StorageError::UnauthenticatedRoot));

        // Authorized provisioning arms the chain.
        assert_eq!(provision_root_from_boot(&att, &root, &entries), Ok(()));
        assert_eq!(verify_protected_read("/system/bin/init", &digest, data), Ok(()));
        // A path the manifest does not attest fails closed (full-path binding).
        assert_eq!(verify_protected_read("/system/etc/policy.json", &digest, data), Err(StorageError::IntegrityViolation));
        // A digest the manifest does not attest fails closed.
        let rogue = Sha256::digest(b"rogue");
        assert_eq!(verify_protected_read("/system/bin/init", &rogue, b"rogue"), Err(StorageError::IntegrityViolation));
        // Tampered data under an attested digest fails closed.
        assert_eq!(verify_protected_read("/system/bin/init", &digest, b"protected system image blocK"), Err(StorageError::IntegrityViolation));

        reset_root_for_test();
        assert!(provisioned_root().is_none());
    }

    #[test]
    fn same_basename_in_different_dirs_is_not_aliased() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let a = b"init-A";
        let b = b"init-B";
        let da = Sha256::digest(a);
        let db = Sha256::digest(b);
        // Two objects named "init" in different directories, both attested.
        let entries = [("/system/bin/init", da), ("/other/init", db)];
        let root = system_inventory_manifest_digest(&entries);
        let att = BootAttestation { inventory_manifest_digest: root };
        assert_eq!(provision_root_from_boot(&att, &root, &entries), Ok(()));
        // Each full path authorizes only its own digest.
        assert_eq!(verify_protected_read("/system/bin/init", &da, a), Ok(()));
        assert_eq!(verify_protected_read("/other/init", &db, b), Ok(()));
        assert_eq!(verify_protected_read("/system/bin/init", &db, b), Err(StorageError::IntegrityViolation));
        // A duplicate canonical path is refused.
        reset_root_for_test();
        let dup = [("/system/bin/init", da), ("/system/bin/init", db)];
        let root2 = system_inventory_manifest_digest(&dup);
        let att2 = BootAttestation { inventory_manifest_digest: root2 };
        assert_eq!(provision_root_from_boot(&att2, &root2, &dup), Err(StorageError::UnauthenticatedRoot));
        reset_root_for_test();
    }

    #[test]
    fn the_runtime_inventory_digest_is_not_the_build_time_image_manifest_digest() {
        // WHY this test exists: the kernel once carried a build-time manifest
        // digest and a runtime manifest digest under similar names, and a
        // reader could take the two for the same value. They cover different
        // data with different encodings, so they are different values, and
        // nothing may compare them.
        let entries = [("/system/bin/init", Sha256::digest(b"init-bytes"))];
        let runtime = system_inventory_manifest_digest(&entries);

        // The build script's own encoding over the very same pair: the name
        // bytes, then the 32 raw digest bytes, with no length prefix.
        let mut build_hasher = Sha256::new();
        for (name, digest) in entries {
            build_hasher.update(name.as_bytes());
            build_hasher.update(&digest);
        }
        let build_time: [u8; 32] = build_hasher.finalize();
        assert_ne!(
            runtime, build_time,
            "the runtime inventory digest and the build-time image manifest digest must not be one value"
        );

        // The runtime digest is over the inventory entries, in order.
        let reordered = [
            ("/system/bin/other", Sha256::digest(b"other")),
            ("/system/bin/init", Sha256::digest(b"init-bytes")),
        ];
        assert_ne!(runtime, system_inventory_manifest_digest(&reordered));
    }

    #[test]
    fn a_refused_protected_read_is_counted_and_reported() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        let data = b"protected system image block";
        let digest = Sha256::digest(data);
        let entries = [("/system/bin/init", digest)];
        let root = system_inventory_manifest_digest(&entries);
        let att = BootAttestation { inventory_manifest_digest: root };
        assert_eq!(provision_root_from_boot(&att, &root, &entries), Ok(()));
        assert_eq!(protected_read_refusal_count(), 0);

        // Tampered bytes under an attested digest: the read is refused and the
        // refusal is visible, not silent.
        assert_eq!(
            verify_protected_read("/system/bin/init", &digest, b"protected system image blocK"),
            Err(StorageError::IntegrityViolation)
        );
        assert_eq!(protected_read_refusal_count(), 1);
        reset_root_for_test();
        assert_eq!(protected_read_refusal_count(), 0);
    }

    #[test]
    fn an_empty_inventory_leaves_the_chain_inert() {
        let _root_guard = PROTECTED_ROOT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_root_for_test();
        // WHY: the boot path must be able to tell an empty inventory (nothing
        // to authenticate against) from an armed chain, and an empty inventory
        // must never arm one -- the platform then reports NOT IMPLEMENTED
        // instead of fabricating a root.
        assert_eq!(provision_from_inventory(&[]), Err(StorageError::UnauthenticatedRoot));
        assert!(provisioned_root().is_none());
        let data = b"protected system image block";
        let digest = Sha256::digest(data);
        assert_eq!(
            verify_protected_read("/system/bin/init", &digest, data),
            Err(StorageError::UnauthenticatedRoot)
        );
        reset_root_for_test();
    }

    // -----------------------------------------------------------------------
    // Signed boot-integrity metadata: the canonical record primitives.
    //
    // WHY these are unit tests over bytes: the record is the payload a
    // signature envelope covers, so its encoding has to be canonical and its
    // parser total and exact over attacker-controlled input. The envelope
    // verification that consumes the record lives in the consuming
    // architecture's kernel, not here.
    // -----------------------------------------------------------------------

    fn sample_record(token: BootMetadataPolicyToken, generation: u64) -> BootMetadata {
        BootMetadata {
            inventory_digest: Sha256::digest(b"system inventory manifest"),
            policy_token: token,
            generation,
        }
    }

    #[test]
    fn a_record_round_trips_through_its_canonical_encoding() {
        for token in [
            BootMetadataPolicyToken::Verified,
            BootMetadataPolicyToken::UnverifiedDevelopment,
        ] {
            for generation in [0u64, 1, u64::from(u32::MAX), u64::MAX] {
                let record = sample_record(token, generation);
                let bytes = record.canonical_bytes();
                // The two canonical tokens have different lengths, so the
                // record is 52 or 66 bytes -- and nothing else.
                assert_eq!(
                    bytes.len(),
                    BOOT_METADATA_RECORD_OVERHEAD + token.token().len()
                );
                assert_eq!(BootMetadata::parse(&bytes), Ok(record));
                // The encoding is canonical: parsing the bytes and re-encoding
                // produces the identical byte string.
                let reparsed = BootMetadata::parse(&bytes).expect("the record parses");
                assert_eq!(reparsed.canonical_bytes(), bytes);
            }
        }
    }

    #[test]
    fn the_canonical_record_layout_is_the_documented_one() {
        // WHY this pins the bytes and not just the round trip: the envelope
        // digest covers the record's bytes, so a layout change is a format
        // change. This test is the layout's contract.
        let record = BootMetadata {
            inventory_digest: [0xABu8; SHA256_DIGEST_LENGTH],
            policy_token: BootMetadataPolicyToken::Verified,
            generation: 7,
        };
        let bytes = record.canonical_bytes();
        assert_eq!(&bytes[0..2], &1u16.to_le_bytes());
        assert_eq!(bytes[2], BOOT_METADATA_FLAGS);
        assert_eq!(bytes[3], 8); // "verified"
        assert_eq!(&bytes[4..36], &[0xABu8; SHA256_DIGEST_LENGTH]);
        assert_eq!(&bytes[36..44], b"verified");
        assert_eq!(&bytes[44..52], &7u64.to_le_bytes());
        assert_eq!(bytes.len(), 52);
    }

    #[test]
    fn a_malformed_record_is_refused_with_its_own_reason() {
        let good = sample_record(BootMetadataPolicyToken::Verified, 1).canonical_bytes();

        // Too short: fewer bytes than the fixed overhead.
        assert_eq!(
            BootMetadata::parse(&good[..BOOT_METADATA_RECORD_OVERHEAD - 1]),
            Err(BootMetadataRefusal::TooShort)
        );

        // Unknown format version.
        let mut bytes = good.clone();
        bytes[0] = 2;
        assert_eq!(
            BootMetadata::parse(&bytes),
            Err(BootMetadataRefusal::UnsupportedVersion)
        );

        // A flag bit this format does not define.
        let mut bytes = good.clone();
        bytes[2] = 1;
        assert_eq!(BootMetadata::parse(&bytes), Err(BootMetadataRefusal::BadFlags));

        // Token length zero and past the bound.
        let mut bytes = good.clone();
        bytes[3] = 0;
        assert_eq!(BootMetadata::parse(&bytes), Err(BootMetadataRefusal::BadTokenLength));
        let mut bytes = good.clone();
        bytes[3] = (BOOT_METADATA_MAX_TOKEN_LEN + 1) as u8;
        assert_eq!(BootMetadata::parse(&bytes), Err(BootMetadataRefusal::BadTokenLength));

        // Trailing bytes: the declared token does not reach the end.
        let mut bytes = good.clone();
        bytes.push(0x00);
        assert_eq!(BootMetadata::parse(&bytes), Err(BootMetadataRefusal::BadLength));
        // Truncated bytes: the declared token runs past the end.
        assert_eq!(
            BootMetadata::parse(&good[..good.len() - 1]),
            Err(BootMetadataRefusal::BadLength)
        );

        // A token that is not one of the two canonical tokens: a nine-byte
        // token that is "verified" with an extra byte on it.
        let forged = {
            let mut out = Vec::new();
            out.extend_from_slice(&BOOT_METADATA_FORMAT_VERSION.to_le_bytes());
            out.push(BOOT_METADATA_FLAGS);
            out.push(9);
            out.extend_from_slice(&[0xCDu8; SHA256_DIGEST_LENGTH]);
            out.extend_from_slice(b"verified!");
            out.extend_from_slice(&1u64.to_le_bytes());
            out
        };
        assert_eq!(forged.len(), BOOT_METADATA_RECORD_OVERHEAD + 9);
        assert_eq!(
            BootMetadata::parse(&forged),
            Err(BootMetadataRefusal::UnknownPolicyToken)
        );
    }

    #[test]
    fn the_token_is_matched_exactly_and_not_leniently() {
        // WHY: the token travelled inside a signed record. A reader that
        // case-folded or trimmed it would accept bytes the owner did not
        // sign. The lenient profile parser (x86 `BootPolicy::parse`) exists
        // for the unsigned device-request file; the signed record does not
        // use it.
        assert_eq!(
            BootMetadataPolicyToken::parse_exact(b"verified"),
            Some(BootMetadataPolicyToken::Verified)
        );
        assert_eq!(
            BootMetadataPolicyToken::parse_exact(b"unverified-development"),
            Some(BootMetadataPolicyToken::UnverifiedDevelopment)
        );
        assert_eq!(BootMetadataPolicyToken::parse_exact(b"Verified"), None);
        assert_eq!(BootMetadataPolicyToken::parse_exact(b"VERIFIED"), None);
        assert_eq!(BootMetadataPolicyToken::parse_exact(b" verified"), None);
        assert_eq!(BootMetadataPolicyToken::parse_exact(b"verified\n"), None);
        assert_eq!(BootMetadataPolicyToken::parse_exact(b"unverified"), None);
        assert_eq!(BootMetadataPolicyToken::parse_exact(b""), None);
    }

    #[test]
    fn the_generation_floor_semantics_accept_equal_and_refuse_older() {
        // WHY these pins exist: the floor is the highest generation ever
        // accepted. The design's original "require generation > last stored"
        // would refuse the SECOND boot presenting identical legitimate
        // metadata, because the generation only advances when the owner
        // re-signs. Equal-generation acceptance is therefore explicit here,
        // in code and in tests, before any anchor is wired.
        //
        // WHY this is not wired to durable storage: no collision-free journal
        // kind exists for the floor (see `compare_boot_generation`), so the
        // boot path performs no cross-boot generation check and claims no
        // replay protection. These tests pin the semantics the follow-up
        // that lands the anchor must implement.

        // No floor yet: the first generation is accepted and becomes the floor.
        assert_eq!(
            compare_boot_generation(None, 1),
            BootGenerationVerdict::AcceptInitial
        );
        assert_eq!(ratcheted_boot_generation(None, 1), 1);

        // Equal generation: accepted explicitly, and the floor does not move.
        assert_eq!(
            compare_boot_generation(Some(5), 5),
            BootGenerationVerdict::Accept
        );
        assert_eq!(ratcheted_boot_generation(Some(5), 5), 5);

        // Greater generation: accepted, and the floor ratchets up.
        assert_eq!(
            compare_boot_generation(Some(5), 6),
            BootGenerationVerdict::Accept
        );
        assert_eq!(ratcheted_boot_generation(Some(5), 6), 6);

        // Older generation: refused as a replay.
        assert_eq!(
            compare_boot_generation(Some(5), 4),
            BootGenerationVerdict::RefuseReplay
        );
        // A refusal never moves the floor.
        assert_eq!(ratcheted_boot_generation(Some(5), 4), 5);

        // The ratchet commits upward only, across any sequence: an older
        // generation presented after the floor advanced is refused and never
        // moves the floor, and the floor ends at the highest generation ever
        // accepted.
        let mut floor: Option<u64> = None;
        for (incoming, expected) in [
            (3u64, BootGenerationVerdict::AcceptInitial),
            (3, BootGenerationVerdict::Accept),
            (9, BootGenerationVerdict::Accept),
            (2, BootGenerationVerdict::RefuseReplay),
            (9, BootGenerationVerdict::Accept),
            (10, BootGenerationVerdict::Accept),
            (1, BootGenerationVerdict::RefuseReplay),
        ] {
            assert_eq!(compare_boot_generation(floor, incoming), expected);
            if expected != BootGenerationVerdict::RefuseReplay {
                floor = Some(ratcheted_boot_generation(floor, incoming));
            }
        }
        assert_eq!(floor, Some(10));
    }
}