// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Architecture-neutral A/B OTA state machine and durable slot store.
//!
//! WHAT THIS CRATE IS FOR: the A/B update engine has two halves that used to be
//! welded together inside one architecture kernel. The half that decides *what
//! the durable state should be* — the metadata record format, the generation
//! counter, the rule for choosing between two metadata copies, the rule for
//! promoting a candidate slot, the rule for spending a boot attempt, the rule
//! for rolling back — is pure logic and belongs where a host can test it. The
//! half that *touches hardware* — the virtio-mmio transport, the eMMC
//! controller, the sector cache — belongs in the architecture kernel. This
//! crate is the first half. The x86 kernel's `kernel/src/ota.rs` is its second
//! half today, through an ATA-backed staging device; `kernel-aarch64/src/ota.rs`
//! is a separate, independent in-kernel engine that does not link this crate,
//! so it is not the second half -- making it one is open work, not history.
//!
//! WHY IT IS `no_std` AND DEPENDENCY-FREE: the state machine is linked into a
//! microkernel that has no standard library, and the repository forbids
//! third-party crates in constrained cores. The crate therefore brings its own
//! SHA-256 (`sha256.rs`, copied from the repository's
//! `kernel-aarch64/kernel-core/src/crypto/sha256.rs`) and uses `alloc` only for
//! the one buffer that has to grow with the payload.
//!
//! THE DURABILITY BOUNDARY, stated once and precisely:
//!
//! * A slot's *content* is durable when the payload sectors and the slot header
//!   sector have been written and the device has completed its flush. The
//!   header is written last and carries the payload's SHA-256, so a torn
//!   payload is detectable: reading the slot back re-hashes the bytes.
//! * The *metadata* is durable when one of the two metadata copies contains a
//!   record whose own digest verifies and whose generation is the highest
//!   among the copies that verify. A commit writes the record to the copy
//!   that does *not* hold the newest generation, so a crash during the write
//!   leaves the previous generation intact and selected.
//! * Nothing else in this crate is durable. A successful `save` is additionally
//!   confirmed by reading the record back off the device, so `Ok` means "the
//!   bytes were read back from the device", not "the write call returned".
//!
//! WHAT THIS CRATE CLAIMS ABOUT TRUST, precisely:
//!
//! * A version-1 metadata record (and slot header) carries an unkeyed SHA-256.
//!   It detects torn writes, bit rot and casual corruption. It makes no claim
//!   of authorship: anyone who can write the media can re-publish a
//!   version-1 record and its digest.
//! * A version-2 record (the *sealed* format) carries, beside that digest, a
//!   commit seal: an HMAC-SHA-256 under a key the device derives from its own
//!   seed and holds outside the OTA media (`hmac.rs`, `state.rs`,
//!   `store.rs`). A writer who can only recompute unkeyed digests cannot
//!   re-publish a sealed commit. This is the same keyed-MAC construction the
//!   repository's journal runs over a device seed — not a parallel path.
//! * Sealing is the *device's* decision, made by the kernel that holds the
//!   key; this crate neither derives keys nor decides who may trust a record.
//!   The x86 kernel seals its commits and refuses or clamps unsealed records
//!   fail-closed (`kernel/src/ota.rs`, `kernel/src/boot/mod.rs`); the host
//!   tool and the AArch64 kernel read and write version-1 records and report
//!   version-2 records as sealed-unverified. The forward-only rule — a
//!   version-1 record is never trusted as authenticated — is enforced by the
//!   kernels, and is recorded in `docs/RECOVERY_AND_UPDATES.md`.
//! * The seal is a software-backed integrity mechanism. It raises the bar
//!   from "recompute the digest" to "forge a keyed MAC under the device
//!   seed"; it cannot protect against an attacker who can read and
//!   consistently rewrite the device's own seeded storage, because that seed
//!   derives the key. That limit is the journal's own limit, and it is not
//!   claimed to be otherwise.
//!
//! The A/B layout is crash-consistent; the sealed format makes the device's
//! own commits tamper-evident against writers without the device key. It is
//! not verified boot, and nothing here attests the bytes that execute.

#![no_std]

extern crate alloc;

pub mod engine;
pub mod hmac;
pub mod package;
pub mod policy;
pub mod sha256;
pub mod state;
pub mod store;

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod fake_device;
#[cfg(test)]
mod tests;

pub use engine::OtaEngine;
pub use package::{
    build_package, package_image, verify_package, PackageError, PackageManifest,
    PACKAGE_HEADER_LEN, PACKAGE_IMAGE_OFFSET, PACKAGE_MAGIC, PACKAGE_SIGNED_LEN,
};
pub use policy::{
    account_boot_failure, accepts_version, mark_corrupted, mark_unverified, promote_to_valid,
    select_boot_slot, stage_candidate,
};
pub use sha256::{constant_time_eq_32, sha256, Sha256, SHA256_DIGEST_LENGTH};
pub use state::{
    metadata_commit_tag, verify_record_seal, MetadataRecord, OtaError, OtaState, RecordAuth,
    Slot, SlotMetadata, SlotStatus, META_MAGIC, META_RECORD_SIZE, META_TAG_DOMAIN,
    META_TAG_LEN, META_TAG_OFFSET, META_VERSION, META_VERSION_SEALED, SECTOR_SIZE,
};
pub use store::{
    verify_slot_header_seal, BlockDevice, BlockDeviceOtaStore, BlockError, Layout,
    LoadedOtaState, OtaStore, SelectedRecordTrust, SLOT_HEADER_MAGIC, SLOT_HEADER_TAG_OFFSET,
    SLOT_HEADER_VERSION, SLOT_HEADER_VERSION_SEALED,
};
