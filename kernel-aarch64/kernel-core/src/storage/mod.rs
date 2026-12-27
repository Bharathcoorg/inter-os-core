// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Crash-consistent persistent metadata storage, extracted from x86.
//!
//! Module-for-module this is `kernel/src/storage/`, and the three files here are
//! copies of `block.rs`, `boot_guard.rs` and `persistent.rs` that differ only in
//! the seams each file documents on itself — measured: `block.rs` is unchanged
//! (97 lines, 0 differences), `boot_guard.rs` changes the ELF machine type from a
//! x86 constant to a per-target one and the console from a macro to the core's
//! seam, and `persistent.rs` adds one device-binding slot. That is deliberate:
//! the point of extracting rather than reimplementing is that the extracted file
//! can still be diffed against the x86 original, so a fix to one can be reviewed
//! against the other.
//!
//! What the journal needs from the machine is exactly one thing, and it is not
//! the CPU: a block device to commit records to. On x86 that was
//! `crate::drivers::ATA_PRIMARY` (kernel/src/storage/persistent.rs:25, used at
//! :225 and :363), which is an ATA PIO driver at fixed port addresses from
//! kernel/src/drivers/ata.rs:12. The shared core declares
//! `persistent::bind_block_device` instead and each architecture binds its own
//! driver exactly once at boot.
//!
//! `verified.rs` (the verified-storage layer) has moved through this
//! seam: it is here as [`verified`], a port of `kernel/src/storage/verified.rs`
//! adapted to the core's `crypto::Sha256` and console seams. The x86 tree
//! still builds its own copy until the x86 switch lands, and the two are
//! kept diffable. The x86 boot integrity profile
//! (`BootPolicy` and friends) is x86-kernel policy and was deliberately not
//! ported; the core module owns the verification primitives and the
//! provisioned-root/inventory binding, and the trust anchor stays the
//! kernel-image software-trusted boundary.
//!
//! What still lives in the x86 tree and is not here, because it is not part of
//! this subsystem: `vault.rs`, `encrypted.rs`,
//! `crashdump.rs` and `filesystem.rs`. Those are the next candidates, and they
//! will move through this same seam. `interfs.rs` (the on-disk filesystem) is
//! also in the core as the shared implementation: it is pure `BlockDevice`
//! logic with no ATA or port dependency. The x86 tree still builds its own copy
//! until the `filesystem.rs` switch lands, because the core `InterFs` is generic
//! over the core `BlockDevice` trait while the x86 entry points and test mocks
//! use the x86 trait; the switch adapter (`storage::core_device`) and the
//! filesystem facades land together, and the two copies are kept diffable in the
//! meantime. The remaining x86-only pieces are the ATA-bound device entry
//! points and the vault layout.

pub mod block;
pub mod boot_guard;
pub mod interfs;
pub mod filesystem;
pub mod persistent;
pub mod verified;
pub mod virtio_blk;

pub use block::{BlockDevice, BlockDeviceError, BlockDeviceInfo, BlockDeviceKind, SECTOR_SIZE};
pub use boot_guard::{
    announce_refusal, evaluate_device_writes, evaluate_writes, parse_boot_area, refuse_notice,
    BootArea, ImageExtent, Refusal, RefusalNotice, SectorRange, WriteVerdict,
};
pub use interfs::{
    FsBackendError, FsCheckReport, FsLayout, InterFs, SpaceReport, FS_MAGIC, FS_VERSION,
    INODE_SECTORS, MAX_PATH, MIN_REGION_SECTORS,
};
pub use filesystem::{
    max_data_file_bytes, max_data_file_bytes_with_device,
    load_data_file_range_with_device, load_data_file_with_device,
    load_provision_manifest_with_device, prime_placement_with_device,
    remove_artifact_file_with_device, remove_data_file_with_device,
    reserve_artifact_file_with_device, reserve_data_file_checked_with_device,
    reserve_data_file_with_device, store_artifact_file_range_with_device,
    store_artifact_file_with_device, store_data_file_range_with_device,
    store_data_file_with_device, publish_stream_length_with_device, truncate_artifact_file_with_device,
    truncate_data_file_with_device, FilesystemLayout,
};
pub use persistent::{
    commit, commit_kind, load_latest, load_latest_kind, set_journal_auth_key, PersistentError,
    JOURNAL_MAGIC, JOURNAL_MAX_KIND, JOURNAL_MIN_KIND, JOURNAL_VERSION, SLOT_SECTORS,
    TOTAL_SLOT_COUNT,
};
pub use verified::{
    provision_root_from_boot, provisioned_root, verify_protected_metadata, verify_protected_read,
    decode_boot_generation_floor, encode_boot_generation_floor,
    BootAttestation, BootGenerationFloorRefusal, BootGenerationVerdict, BootMetadata,
    BootMetadataPolicyToken, BootMetadataRefusal, MerkleVerifier,
    StorageError, compare_boot_generation,
    ratcheted_boot_generation, BOOT_GENERATION_FLOOR_MAGIC, BOOT_GENERATION_FLOOR_RECORD_LEN,
    BOOT_GENERATION_FLOOR_VERSION, BOOT_METADATA_FLAGS, BOOT_METADATA_FORMAT_VERSION,
    BOOT_METADATA_MAX_TOKEN_LEN, BOOT_METADATA_RECORD_OVERHEAD,
};
