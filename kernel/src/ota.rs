// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The guest's own reading of the durable A/B media.
//!
//! WHAT THIS IS: a path from the running kernel to the media that holds the
//! update slots. The kernel opens the OTA device, reads the durable metadata
//! with the same rules the host tool uses (`crates/interos-ota`), and reports
//! what the media says -- which slot its policy would boot, and whether the
//! selected slot's bytes still hash to the digest their own header names.
//!
//! WHAT THIS IS NOT, and the line the console says out loud: the running
//! image was selected by the host before QEMU started. A kernel that starts
//! after the boot decision cannot own it -- reading the media afterwards is a
//! read-back and an attestation of the media, not a selection. The platform
//! may only claim device-side A/B selection when a pre-kernel stage reads the
//! same metadata, selects a valid slot and chainloads it; until that stage
//! exists, this module reports what the media holds and says whose decision
//! was used to boot.
//!
//! WHY THE POLICY IS NOT REIMPLEMENTED HERE: the rule that a trial slot may
//! only boot while it has attempts left, and that an unverified or corrupted
//! slot may never boot, is the rule the host tool applies and the rule the
//! durable state was written under. A second copy of it in the kernel is a
//! second answer to the same question, and the two would drift.

#[path = "boot/mod.rs"]
pub mod boot;

use crate::crypto::constant_time_eq_32;
use crate::crypto::sha256::Sha256;
use crate::drivers::ata::AtaDrive;
use crate::storage::block::{BlockDevice, BlockDeviceError};
use interos_ota::package::{
    PackageManifest, ARCH_X86_64, BOARD_X86_QEMU_PHONE, PACKAGE_HEADER_LEN,
};
use interos_ota::policy::select_boot_slot;
use interos_ota::state::{select_latest, MetadataRecord, OtaError, Slot};
use interos_ota::store::{
    verify_slot_from, BlockDevice as OtaBlockDevice, BlockError, Layout,
};

/// The sectors one cache holds.
const OTA_READ_CACHE_SECTORS: usize = 16;

/// The OTA device, presented to the durable store as a block device.
///
/// WHY AN ADAPTER AND NOT THE KERNEL'S OWN TRAIT: `crates/interos-ota` is
/// `no_std` and dependency-free on purpose, so it cannot depend on the
/// kernel's storage tree -- the kernel's tree is architecture-specific and
/// this crate is not. The four sector operations are the whole contract, and
/// this adapter is where the kernel's ATA driver meets it.
///
/// WHY THE CACHE: the store reads one sector at a time, and a boot that
/// re-hashes a whole image would then ask the transport for thirty thousand
/// single-sector commands. The adapter answers the store one sector at a time
/// while asking the driver for sixteen, which is the batch the driver
/// supports.
struct StagingDevice<'a> {
    drive: &'a mut AtaDrive,
    cache: [u8; OTA_READ_CACHE_SECTORS * 512],
    cache_start_lba: u32,
    cache_sectors: u32,
}

impl StagingDevice<'_> {
    /// Fills the cache with the sector at `lba` using PIO `read_sector`.
    ///
    /// WHY PIO AND NOT `read_multi_sector`: `ATA_STAGING` lives on the
    /// secondary IDE channel (`0x170`), whereas `AtaDrive::read_multi_sector`
    /// programs the primary-channel `BUS_MASTER` DMA engine (`BMIDE + 0`),
    /// leaving `DRQ=1` latched on the secondary drive and corrupting reads.
    fn fill(&mut self, lba: u32) -> Result<(), BlockError> {
        let total = self.drive.sector_count();
        if total == 0 || lba >= total {
            return Err(BlockError::LbaOutOfRange);
        }
        let mut sector = [0u8; 512];
        self.drive
            .read_sector(lba, &mut sector)
            .map_err(|_| BlockError::ReadError)?;
        self.cache[..512].copy_from_slice(&sector);
        self.cache_start_lba = lba;
        self.cache_sectors = 1;
        Ok(())
    }
}

impl OtaBlockDevice for StagingDevice<'_> {
    fn read_sector(&mut self, lba: u32, buf: &mut [u8; 512]) -> Result<(), BlockError> {
        if lba < self.cache_start_lba || lba >= self.cache_start_lba + self.cache_sectors {
            self.fill(lba)?;
        }
        let offset = (lba - self.cache_start_lba) as usize * 512;
        buf.copy_from_slice(&self.cache[offset..offset + 512]);
        Ok(())
    }

    fn write_sector(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), BlockError> {
        // Invalidate the read cache so subsequent read-back verification
        // reads from the device rather than stale cached bytes.
        self.cache_sectors = 0;
        self.drive
            .write_sector(lba, buf)
            .map_err(|_| BlockError::WriteError)
    }

    fn sector_count(&self) -> u32 {
        self.drive.sector_count()
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.drive.flush().map_err(|_| BlockError::FlushError)
    }
}

/// What the guest read off the durable media.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableOtaReport {
    /// Whether the media holds a committed A/B state at all.
    pub committed: bool,
    /// The slot the media's policy would boot, when one may be booted.
    pub boot_slot: Option<Slot>,
    /// Whether the selected slot's bytes still hash to the digest in its
    /// header. `None` when no slot was selected or the slot holds no image.
    pub selected_slot_verified: Option<bool>,
    /// The number of bytes the selected slot's image holds.
    pub selected_slot_bytes: u32,
    /// The digest the durable metadata names for the selected slot.
    pub selected_slot_digest: Option<[u8; 32]>,
    /// What the package in the selected slot says about itself, and whether
    /// the device accepts it.
    pub package: Option<PackageVerdict>,
    /// Whether the image the device booted from hashes to the digest the
    /// package names.
    pub running_image_matches: Option<bool>,
    /// The version each slot's metadata names.
    pub slot_versions: [u32; 2],
}

/// What the device concluded about the package in the selected slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageVerdict {
    /// The package is signed by a publisher the owner installed, and it is
    /// for this board, this architecture and a version the device accepts.
    Accepted {
        /// The publisher's public key.
        publisher_key: [u8; 32],
        /// The version the package claims.
        version: u32,
        /// The SHA-256 of the image the package carries.
        image_digest: [u8; 32],
    },
    /// The package was refused, and this is why.
    Refused(PackageRefusal),
}

/// Why a package was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageRefusal {
    /// The slot's bytes are not a package at all.
    NotAPackage,
    /// The package is for another board.
    WrongBoard,
    /// The package is for another architecture.
    WrongArchitecture,
    /// The package's version is below the floor the device accepts.
    VersionTooOld,
    /// The package's version does not match the version the media records.
    VersionMismatch,
    /// The image's bytes do not hash to the digest the package names.
    DigestMismatch,
    /// The publisher's signature does not verify.
    SignatureInvalid,
    /// The signature is good, but the device does not trust that publisher.
    PublisherNotTrusted,
}

impl PackageRefusal {
    /// The refusal, in words.
    pub fn reason(&self) -> &'static str {
        match self {
            PackageRefusal::NotAPackage => "the slot does not hold a signed package",
            PackageRefusal::WrongBoard => "the package is for another board",
            PackageRefusal::WrongArchitecture => "the package is for another architecture",
            PackageRefusal::VersionTooOld => "the package's version is below the floor this device accepts",
            PackageRefusal::VersionMismatch => "the package's version does not match the version the media records",
            PackageRefusal::DigestMismatch => "the image's bytes do not match the digest the package names",
            PackageRefusal::SignatureInvalid => "the publisher's signature does not verify",
            PackageRefusal::PublisherNotTrusted => "the device does not trust that publisher for updates",
        }
    }
}

/// Reads the durable A/B state off the OTA device.
///
/// WHY NOTHING IS WRITTEN: this runs on every boot, on media that may be
/// shared with a host tool that is mid-write. A boot-time read that can
/// modify the durable state is a boot-time race with the updater.
pub fn read_durable_state(
    drive: &mut AtaDrive,
) -> Result<DurableOtaReport, OtaError> {
    let layout = Layout::x86_phone_ota_region();
    let mut device = StagingDevice {
        drive,
        cache: [0u8; OTA_READ_CACHE_SECTORS * 512],
        cache_start_lba: 0,
        cache_sectors: 0,
    };

    let copy_a = read_metadata_copy(&mut device, layout.meta_a_lba)?;
    let copy_b = read_metadata_copy(&mut device, layout.meta_b_lba)?;
    let record = select_latest(copy_a, copy_b)?;
    let Some(record) = record else {
        return Ok(DurableOtaReport {
            committed: false,
            boot_slot: None,
            selected_slot_verified: None,
            selected_slot_bytes: 0,
            selected_slot_digest: None,
            package: None,
            running_image_matches: None,
            slot_versions: [0, 0],
        });
    };

    let state = record.state;
    let boot_slot = select_boot_slot(&state);
    let slot_versions = [state.slot_a.version, state.slot_b.version];
    let (selected_slot_verified, selected_slot_bytes, selected_slot_digest, package) = match boot_slot {
        None => (None, 0, None, None),
        Some(slot) => {
            let metadata = state.slot(slot);
            if metadata.content_len == 0 {
                (None, 0, None, None)
            } else {
                // `verify_slot_from` re-hashes the bytes it reads back and
                // compares them with the digest in the slot's own header, so
                // this is a check of the media and not a restatement of the
                // metadata.
                let verified = match verify_slot_from(&mut device, &layout, slot) {
                    Ok(Some(len)) => (true, len),
                    Ok(None) => (false, metadata.content_len),
                    Err(OtaError::SlotDigestMismatch) => (false, metadata.content_len),
                    Err(error) => return Err(error),
                };
                let verdict = verify_slot_package(
                    &mut device,
                    &layout,
                    slot,
                    metadata.version,
                );
                (
                    Some(verified.0),
                    verified.1,
                    Some(metadata.content_digest),
                    Some(verdict),
                )
            }
        }
    };

    Ok(DurableOtaReport {
        committed: true,
        boot_slot,
        selected_slot_verified,
        selected_slot_bytes,
        selected_slot_digest,
        package,
        running_image_matches: None,
        slot_versions,
    })
}

/// Verifies the package the selected slot carries.
///
/// WHY THE PACKAGE IS READ FROM THE SLOT AND NOT FROM THE METADATA: the
/// metadata says which version a slot holds; the package says who published
/// that version, for which board and architecture, and what its image hashes
/// to. A device that trusts only the metadata trusts whoever wrote the disk.
///
/// WHY THE IMAGE IS HASHED HERE AND NOT READ INTO MEMORY: the image is
/// fifteen mebibytes, and the kernel has no room for it. The bytes are
/// hashed as they come off the media.
fn verify_slot_package(
    device: &mut StagingDevice<'_>,
    layout: &Layout,
    slot: Slot,
    recorded_version: u32,
) -> PackageVerdict {
    let mut header_sector = [0u8; 512];
    if device
        .read_sector(layout.slot_payload_base(slot), &mut header_sector)
        .is_err()
    {
        return PackageVerdict::Refused(PackageRefusal::NotAPackage);
    }
    let Ok(manifest) = PackageManifest::decode(&header_sector[..]) else {
        return PackageVerdict::Refused(PackageRefusal::NotAPackage);
    };
    if manifest.board != BOARD_X86_QEMU_PHONE {
        return PackageVerdict::Refused(PackageRefusal::WrongBoard);
    }
    if manifest.architecture != ARCH_X86_64 {
        return PackageVerdict::Refused(PackageRefusal::WrongArchitecture);
    }
    // The version floor: version 0 is the empty slot on a fresh device, so a
    // package that claims it is not an update package at all.
    //
    // WHY NOT THE POLICY'S "NEWER THAN EVERYTHING" RULE: that rule belongs to
    // staging a new candidate, where it stops a downgrade. Reading a package
    // back is a different question -- and a rollback target is by definition
    // older than the trial it replaces. What the package has to agree with
    // here is the version the media itself records for the slot, which is
    // checked below.
    if manifest.version == 0 {
        return PackageVerdict::Refused(PackageRefusal::VersionTooOld);
    }
    if manifest.version != recorded_version {
        return PackageVerdict::Refused(PackageRefusal::VersionMismatch);
    }
    // The signature is checked before the trust store, because a signature
    // that does not verify says nothing about who the publisher is.
    if !crate::crypto::ed25519::verify_signature_with_key(
        &manifest.publisher_key,
        &manifest.signed_bytes(),
        &manifest.signature,
    ) {
        return PackageVerdict::Refused(PackageRefusal::SignatureInvalid);
    }
    if !crate::package::REVOCATION_REGISTRY
        .lock()
        .is_update_key_trusted(&manifest.publisher_key)
    {
        return PackageVerdict::Refused(PackageRefusal::PublisherNotTrusted);
    }
    // The image's bytes have to hash to the digest the package names.
    let image_digest = hash_slot_image(device, layout, slot, manifest.image_len);
    let Some(image_digest) = image_digest else {
        return PackageVerdict::Refused(PackageRefusal::DigestMismatch);
    };
    if !constant_time_eq_32(&image_digest, &manifest.image_digest) {
        return PackageVerdict::Refused(PackageRefusal::DigestMismatch);
    }
    PackageVerdict::Accepted {
        publisher_key: manifest.publisher_key,
        version: manifest.version,
        image_digest: manifest.image_digest,
    }
}

/// Hashes the image bytes a slot's package carries.
///
/// WHY THE HEADER IS SKIPPED BY BYTE AND NOT BY SECTOR: the package header is
/// 208 bytes, so the image begins inside the first sector of the payload. A
/// skip that counted whole sectors would hash the wrong bytes and every
/// digest would disagree with the publisher's.
fn hash_slot_image(
    device: &mut StagingDevice<'_>,
    layout: &Layout,
    slot: Slot,
    image_len: u32,
) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut sector = [0u8; 512];
    let mut lba = layout.slot_payload_base(slot);
    let mut remaining = image_len as usize;
    let mut skip = PACKAGE_HEADER_LEN;
    while remaining > 0 {
        if device.read_sector(lba, &mut sector).is_err() {
            return None;
        }
        if skip >= 512 {
            skip -= 512;
            lba += 1;
            continue;
        }
        let start = skip;
        skip = 0;
        let take = remaining.min(512 - start);
        hasher.update(&sector[start..start + take]);
        remaining -= take;
        lba += 1;
    }
    Some(hasher.finalize())
}

/// Hashes the image the device booted from, sector by sector.
///
/// WHY THE WHOLE DISK IS HASHED: the attestation the platform owes is that the
/// running image is the image the selected slot names. The running image is
/// the disk the BIOS booted, so its digest is the digest of that disk's bytes.
/// Hashing a part of it would attest to a part.
///
/// WHY THE READS ARE BATCHED: the image is fifteen mebibytes. One PIO command
/// per sector would spend the boot doing port I/O; the driver moves sixteen
/// sectors per command when the disk accepts that, and falls back to one when
/// it does not.
fn running_image_digest(drive: &mut AtaDrive) -> Result<[u8; 32], BlockDeviceError> {
    let mut hasher = Sha256::new();
    let total = drive.sector_count();
    let tail_count = total % 16;
    let aligned_total = total - tail_count;

    // Read any < 16-sector tail BEFORE `read_multi_sector` engages BUS_MASTER
    // DMA so we never issue PIO `read_sector` after DMA on `ATA_BOOT`.
    let mut tail_buf = [0u8; 15 * 512];
    for index in 0..tail_count {
        let off = index as usize * 512;
        let mut sector = [0u8; 512];
        drive.read_sector(aligned_total + index, &mut sector)?;
        tail_buf[off..off + 512].copy_from_slice(&sector);
    }

    let mut buffer = [0u8; 16 * 512];
    let mut lba = 0u32;
    while lba < aligned_total {
        match drive.read_multi_sector(lba, &mut buffer) {
            Ok(true) => hasher.update(&buffer),
            _ => {
                for index in 0..16u32 {
                    let mut sector = [0u8; 512];
                    drive.read_sector(lba + index, &mut sector)?;
                    hasher.update(&sector);
                }
            }
        }
        lba += 16;
    }

    if tail_count > 0 {
        hasher.update(&tail_buf[..tail_count as usize * 512]);
    }
    Ok(hasher.finalize())
}

/// Reads one metadata copy, treating a copy that does not verify as absent.
///
/// WHY A BAD COPY IS "ABSENT" AND NOT AN ERROR: the store keeps two copies so
/// that one torn write still leaves one readable record. A copy that fails its
/// digest check is not a record, and refusing the whole read because of it
/// would throw away the copy that is good.
fn read_metadata_copy(
    device: &mut StagingDevice<'_>,
    lba: u32,
) -> Result<Option<MetadataRecord>, OtaError> {
    let mut sector = [0u8; 512];
    device
        .read_sector(lba, &mut sector)
        .map_err(|_| OtaError::PersistenceFailed)?;
    match MetadataRecord::decode(&sector) {
        Ok(record) => Ok(Some(record)),
        Err(OtaError::MetadataCorrupt) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Runs the guest-owned durable A/B boot selection, verification, and
/// attempt-accounting stage, and logs the result in a stable greppable format.
///
/// Honest boot boundary: `bootloader` 0.11's BIOS/MBR stage loads the single
/// packaged kernel ELF from the boot disk. This guest boot stage owns the
/// durable A/B metadata read, slot selection, cryptographic verification,
/// trial attempt decrement, automatic rollback, and milestone attestation.
pub fn report_durable_ota_state() {
    let Some(mut drive) = crate::drivers::ata::ATA_STAGING.lock().take() else {
        crate::serial_println!(
            "[OTA] selected_slot=none version=0 digest=none status=no_device"
        );
        crate::serial_println!(
            "[OTA] bios_mbr_stage=bootloader_0_11_single_elf guest_boot_stage=no_staging_device"
        );
        boot::mark_milestone_processed();
        return;
    };

    let layout = Layout::x86_phone_ota_region();
    let device = StagingDevice {
        drive: &mut drive,
        cache: [0u8; OTA_READ_CACHE_SECTORS * 512],
        cache_start_lba: 0,
        cache_sectors: 0,
    };

    let outcome = boot::select_and_account_boot(
        device,
        layout,
        1,
        |pubkey, msg, sig| crate::crypto::ed25519::verify_signature_with_key(pubkey, msg, sig),
        |pubkey| {
            crate::package::REVOCATION_REGISTRY
                .lock()
                .is_update_key_trusted(pubkey)
        },
    );

    // Return the staging drive unconditionally.
    *crate::drivers::ata::ATA_STAGING.lock() = Some(drive);

    match outcome {
        Err(error) => {
            crate::serial_println!(
                "[OTA] selected_slot=none version=0 digest=none status=error detail={:?}",
                error
            );
            boot::mark_milestone_processed();
        }
        Ok(boot::BootStageOutcome::NoCommittedState) => {
            crate::serial_println!(
                "[OTA] selected_slot=none version=0 digest=none status=no_committed_state"
            );
            boot::mark_milestone_processed();
        }
        Ok(boot::BootStageOutcome::NoBootableSlot) => {
            crate::serial_println!(
                "[OTA] selected_slot=none version=0 digest=none status=no_bootable_slot"
            );
            boot::mark_milestone_processed();
        }
        Ok(boot::BootStageOutcome::Selected(sel)) => {
            if let Some((from_slot, reason)) = sel.rolled_back_from {
                crate::serial_println!(
                    "[OTA] rollback from_slot={} to_slot={} reason={}",
                    slot_name(from_slot),
                    slot_name(sel.slot),
                    reason.as_str()
                );
                if let boot::RollbackReason::VerificationFailed(refusal) = reason {
                    crate::serial_println!(
                        "[OTA] refused_slot={} refusal={}",
                        slot_name(from_slot),
                        refusal.reason()
                    );
                }
            }

            let mut digest_hex = [0u8; 64];
            let digest_str = format_digest_hex(&sel.content_digest, &mut digest_hex);
            let status_token = boot_status_token(sel.status, sel.rolled_back_from.is_some());

            crate::serial_println!(
                "[OTA] selected_slot={} version={} digest={} status={} tries_left={}",
                slot_name(sel.slot),
                sel.version,
                digest_str,
                status_token,
                sel.tries_left
            );

            if let (Some(image_len), Some(image_digest)) = (sel.image_len, sel.image_digest) {
                let taken_boot = crate::drivers::ata::ATA_BOOT.lock().take();
                if let Some(mut boot_drive) = taken_boot {
                    let boot_bytes = boot_drive.sector_count() as u64 * 512;
                    if image_len as u64 != boot_bytes {
                        *crate::drivers::ata::ATA_BOOT.lock() = Some(boot_drive);
                        crate::serial_println!("[OTA] running_image_matches=false");
                    } else {
                        let computed = running_image_digest(&mut boot_drive);
                        *crate::drivers::ata::ATA_BOOT.lock() = Some(boot_drive);
                        match computed {
                            Ok(hash) => {
                                let matches = constant_time_eq_32(&hash, &image_digest);
                                crate::serial_println!("[OTA] running_image_matches={}", matches);
                            }
                            Err(_) => {
                                crate::serial_println!("[OTA] running_image_matches=unreadable");
                            }
                        }
                    }
                }
            }

            // Only leave milestone confirmation armed when booting a Testing slot.
            if sel.status != interos_ota::state::SlotStatus::Testing {
                boot::mark_milestone_processed();
            }
        }
    }

    crate::serial_println!(
        "[OTA] bios_mbr_stage=bootloader_0_11_single_elf guest_boot_stage=active (slot selection, verification, attempt accounting, and attestation owned by kernel::ota::boot; pre-kernel BIOS chainload not implemented)"
    );
}

/// Confirms a `Testing` trial slot durably once the launcher milestone is reached.
pub fn confirm_trial_boot_on_milestone() {
    if boot::is_milestone_processed() {
        return;
    }
    boot::mark_milestone_processed();

    let Some(mut drive) = crate::drivers::ata::ATA_STAGING.lock().take() else {
        return;
    };
    let layout = Layout::x86_phone_ota_region();
    let result = {
        #[cfg(target_os = "none")]
        {
            x86_64::instructions::interrupts::without_interrupts(|| {
                let device = StagingDevice {
                    drive: &mut drive,
                    cache: [0u8; OTA_READ_CACHE_SECTORS * 512],
                    cache_start_lba: 0,
                    cache_sectors: 0,
                };
                boot::confirm_trial_boot(device, layout)
            })
        }
        #[cfg(not(target_os = "none"))]
        {
            let device = StagingDevice {
                drive: &mut drive,
                cache: [0u8; OTA_READ_CACHE_SECTORS * 512],
                cache_start_lba: 0,
                cache_sectors: 0,
            };
            boot::confirm_trial_boot(device, layout)
        }
    };
    *crate::drivers::ata::ATA_STAGING.lock() = Some(drive);

    match result {
        Ok(Some(confirmed)) => {
            let mut digest_hex = [0u8; 64];
            let digest_str = format_digest_hex(&confirmed.content_digest, &mut digest_hex);
            crate::serial_println!(
                "[OTA] confirmed_slot={} version={} digest={} status=valid",
                slot_name(confirmed.slot),
                confirmed.version,
                digest_str
            );
        }
        Ok(None) => {}
        Err(error) => {
            crate::serial_println!("[OTA] trial_confirmation_failed={:?}", error);
        }
    }
}

fn boot_status_token(status: interos_ota::state::SlotStatus, rolled_back: bool) -> &'static str {
    match (status, rolled_back) {
        (interos_ota::state::SlotStatus::Valid, true) => "rollback_valid",
        (interos_ota::state::SlotStatus::Valid, false) => "valid",
        (interos_ota::state::SlotStatus::Testing, _) => "testing",
        (interos_ota::state::SlotStatus::Unverified, _) => "unverified",
        (interos_ota::state::SlotStatus::Corrupted, _) => "corrupted",
    }
}

fn format_digest_hex<'a>(digest: &[u8; 32], out: &'a mut [u8; 64]) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    core::str::from_utf8(out).unwrap_or("invalid")
}

/// The name a slot is reported under.
fn slot_name(slot: Slot) -> &'static str {
    match slot {
        Slot::SlotA => "A",
        Slot::SlotB => "B",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use interos_ota::state::SlotStatus;

    #[test]
    fn status_tokens_and_digest_hex_are_stable() {
        assert_eq!(boot_status_token(SlotStatus::Valid, false), "valid");
        assert_eq!(boot_status_token(SlotStatus::Valid, true), "rollback_valid");
        assert_eq!(boot_status_token(SlotStatus::Testing, false), "testing");
        let mut buf = [0u8; 64];
        let hex = format_digest_hex(&[0xAB; 32], &mut buf);
        assert_eq!(hex.len(), 64);
        assert!(hex.starts_with("abab"));
    }
}
