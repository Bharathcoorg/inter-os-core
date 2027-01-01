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
use interos_ota::state::{select_latest, MetadataRecord, OtaError, Slot, SlotStatus};
use interos_ota::store::{
    verify_slot_against, BlockDevice as OtaBlockDevice, BlockDeviceOtaStore, BlockError, Layout,
    OtaStore,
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
    /// WHY PIO AND NOT THE BUS-MASTER ENGINE: `ATA_STAGING` lives on the
    /// secondary IDE channel (`0x170`), and the driver's bus-master engine
    /// belongs to the primary channel. A bus-master command issued on this
    /// channel would latch the drive in a DMA-pending state no engine will
    /// ever finish, after which the drive ignores its taskfile writes; so the
    /// drive carries `bus_master_capable = false` and every read here is
    /// program-controlled (`drivers/ata.rs`, `bus_master_capable`).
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
    /// Whether the committed metadata record this report was read from is
    /// the device's own authenticated commit: a version-2 record whose commit
    /// seal verifies under the device's key.
    ///
    /// WHY THE REPORT CARRIES IT: a report that cannot say whether its
    /// state is the device's own would present unkeyed bytes — or bytes a
    /// disk writer rewrote — in the device's voice. `false` means the media
    /// holds state this device did not authenticate, and every consumer of
    /// the report must weigh that.
    pub record_authenticated: bool,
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
    let record = select_latest(
        copy_a.as_ref().map(|c| c.record),
        copy_b.as_ref().map(|c| c.record),
    )?;
    // The selected record's publication status, answered the same way the
    // store answers it: a version-2 record is authenticated only when its
    // seal verifies under the device's key.
    let record_authenticated = selected_copy_authenticated(&record, &copy_a, &copy_b);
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
            record_authenticated: false,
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
                let verified = match verify_slot_against(&mut device, &layout, slot, metadata.content_len, &metadata.content_digest) {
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
        record_authenticated,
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

/// One metadata copy as it sits on the media: the decoded record, how it was
/// published, and the raw body bytes the digest and the commit seal cover.
struct DurableMetadataCopy {
    record: MetadataRecord,
    auth: interos_ota::state::RecordAuth,
    body: [u8; interos_ota::state::META_BODY_LEN],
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
) -> Result<Option<DurableMetadataCopy>, OtaError> {
    let mut sector = [0u8; 512];
    device
        .read_sector(lba, &mut sector)
        .map_err(|_| OtaError::PersistenceFailed)?;
    match MetadataRecord::decode_with_auth(&sector) {
        Ok((record, auth)) => {
            let mut body = [0u8; interos_ota::state::META_BODY_LEN];
            body.copy_from_slice(&sector[..interos_ota::state::META_BODY_LEN]);
            Ok(Some(DurableMetadataCopy {
                record,
                auth,
                body,
            }))
        }
        Err(OtaError::MetadataCorrupt) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether the selected record is the device's own authenticated commit.
///
/// WHY THE RAW BODY IS CARRIED: the seal covers the body exactly as it sits
/// on the media — version bytes included — so verifying it needs those bytes,
/// not a re-encoding. A version-2 record whose seal verifies under the
/// device's key is authenticated; a version-1 record, a seal that does not
/// verify, or a device with no key published is not, and the report says so.
fn selected_copy_authenticated(
    selected: &Option<MetadataRecord>,
    copy_a: &Option<DurableMetadataCopy>,
    copy_b: &Option<DurableMetadataCopy>,
) -> bool {
    let Some(record) = selected else {
        return false;
    };
    // The copy the selection came from: the first copy at the selected
    // generation. When both copies carry the same generation (a case the
    // store never produces legitimately and `select_latest` only accepts when
    // the states are identical), the conservative answer is the one this
    // function gives for copy A.
    let copy = copy_a
        .as_ref()
        .filter(|c| c.record.generation == record.generation)
        .or_else(|| copy_b.as_ref().filter(|c| c.record.generation == record.generation));
    let Some(copy) = copy else {
        return false;
    };
    let interos_ota::state::RecordAuth::Sealed(tag) = copy.auth else {
        return false;
    };
    let key = crate::storage::persistent::ota_commit_auth_key();
    if key == [0u8; 32] {
        return false;
    }
    interos_ota::state::verify_record_seal(&key, record.generation, &copy.body, &tag)
}

/// Runs the guest-owned durable A/B boot selection, verification, and
/// attempt-accounting stage, and logs the result in a stable greppable format.
///
/// Honest boot boundary: `bootloader` 0.11's BIOS/MBR stage loads the single
/// packaged kernel ELF from the boot disk. This guest boot stage owns the
/// durable A/B metadata read, slot selection, cryptographic verification,
/// trial attempt decrement, automatic rollback, and milestone attestation.
pub fn report_durable_ota_state() {
    // WHY the floor is reported here and on every boot: it is the switch
    // that decides whether classical OTA admission is staged or refused, and
    // an operator diagnosing a refused update needs the device's own answer
    // in the log, not a guess from the trust store's shape.
    let floor_token = crate::package::REVOCATION_REGISTRY
        .lock()
        .pq_admission_floor_token();
    crate::serial_println!("[OTA] admission_policy_floor={}", floor_token);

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
        device_commit_auth_key(),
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
            // WHY THE PROVENANCE RIDES ON THE SELECTION LINE: the console
            // reports two facts and must not blur them — what the media holds
            // and whether it is the device's own authenticated commit. A
            // selection read from an unkeyed record is a read-back
            // attestation, and `record_auth=unauthenticated` says so.
            let record_auth_token = if sel.record_authenticated {
                "sealed"
            } else {
                "unauthenticated"
            };

            crate::serial_println!(
                "[OTA] selected_slot={} version={} digest={} status={} tries_left={} record_auth={}",
                slot_name(sel.slot),
                sel.version,
                digest_str,
                status_token,
                sel.tries_left,
                record_auth_token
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
    let commit_auth = device_commit_auth_key();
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
                boot::confirm_trial_boot(device, layout, commit_auth)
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
            boot::confirm_trial_boot(device, layout, commit_auth)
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
        // WHY THE REFUSALS ARE NAMED: a confirmation refused because the
        // committed record is not the device's own is the forward-only rule
        // doing its job, and an operator diagnosing it needs the reason on
        // the console — not a generic failure that reads like a media fault.
        Err(boot::ConfirmRefusal::UnauthenticatedState) => {
            crate::serial_println!(
                "[OTA] trial_confirmation_refused reason=unauthenticated_state"
            );
        }
        Err(boot::ConfirmRefusal::CommitAuthUnavailable) => {
            crate::serial_println!(
                "[OTA] trial_confirmation_refused reason=commit_auth_unavailable"
            );
        }
        Err(boot::ConfirmRefusal::Media(error)) => {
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

/// Narrow error returned by kernel-mediated Ring-3 OTA operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ring3OtaError {
    NoDevice,
    NotCommitted,
    InvalidPackage,
    UntrustedPublisher,
    VersionTooOld,
    NoTrialSlot,
    NoRollbackTarget,
    PersistenceFailed,
    /// The media holds committed A/B state, but it is not the device's own
    /// authenticated commit: the record is unsealed (a version-1 legacy
    /// record) or its commit seal does not verify.
    ///
    /// WHY THIS IS A REFUSAL AND NOT A CLAMPED STATE: the forward-only rule
    /// says an unkeyed record is never trusted as authenticated. A device
    /// whose decision state is unkeyed has no authenticated update history to
    /// build on — staging on top of it would launder unauthenticated facts
    /// into a sealed commit, and confirming or rolling back on it would move
    /// the device's state on facts nobody vouched for. The device refuses
    /// every decision path on such media; the honest recovery is an operator
    /// act (re-provision or wipe the OTA region), and that is stated in
    /// `docs/RECOVERY_AND_UPDATES.md` rather than papered over.
    UnauthenticatedState,
    /// The device's commit-auth key is not published yet (the keystore has no
    /// device seed), so a sealed commit cannot be made.
    ///
    /// WHY THE COMMIT IS REFUSED RATHER THAN MADE UNSEALED: an unsealed
    /// commit is exactly what this increment refuses to produce — a record
    /// anybody who can write the media can re-publish. A device without a
    /// seed does not get an unauthenticated update path by accident.
    CommitAuthUnavailable,
}

impl Ring3OtaError {
    /// The refusal, in a stable greppable token.
    pub fn reason_token(&self) -> &'static str {
        match self {
            Ring3OtaError::NoDevice => "no_device",
            Ring3OtaError::NotCommitted => "not_committed",
            Ring3OtaError::InvalidPackage => "invalid_package",
            Ring3OtaError::UntrustedPublisher => "untrusted_publisher",
            Ring3OtaError::VersionTooOld => "version_too_old",
            Ring3OtaError::NoTrialSlot => "no_trial_slot",
            Ring3OtaError::NoRollbackTarget => "no_rollback_target",
            Ring3OtaError::PersistenceFailed => "persistence_failed",
            Ring3OtaError::UnauthenticatedState => "unauthenticated_state",
            Ring3OtaError::CommitAuthUnavailable => "commit_auth_unavailable",
        }
    }
}

/// The device's OTA commit-auth key, when the keystore has published one.
///
/// WHY THE ZERO KEY IS NOT A KEY: `ota_commit_auth_key()` answers all zeroes
/// until the keystore seeds (the same lifecycle as the journal auth key). A
/// zero key would seal every commit under published bytes — the one thing a
/// seal must never be — so the OTA paths treat "no key published" as "no
/// sealed commits" and refuse rather than downgrade.
fn device_commit_auth_key() -> Option<[u8; 32]> {
    let key = crate::storage::persistent::ota_commit_auth_key();
    if key == [0u8; 32] {
        None
    } else {
        Some(key)
    }
}

fn with_staging_device<T>(
    f: impl FnOnce(StagingDevice<'_>, Layout) -> Result<T, Ring3OtaError>,
) -> Result<T, Ring3OtaError> {
    let Some(mut drive) = crate::drivers::ata::ATA_STAGING.lock().take() else {
        return Err(Ring3OtaError::NoDevice);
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
                f(device, layout)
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
            f(device, layout)
        }
    };
    *crate::drivers::ata::ATA_STAGING.lock() = Some(drive);
    result
}

/// Reads the current durable `MetadataRecord` from an OTA block device,
/// refusing state the device did not authenticate.
///
/// WHY THE CLAMP IS HERE AND NOT ONLY IN THE CALLERS: this is the read the
/// update service reports device state from. A record that is unsealed, or
/// sealed under a seal that does not verify, is not the device's own commit —
/// reporting its facts as device state would launder unkeyed bytes into the
/// device's voice. The refusal is the honest answer: this device holds no
/// authenticated committed state.
pub fn read_ota_state_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
    commit_auth: Option<[u8; 32]>,
) -> Result<MetadataRecord, Ring3OtaError> {
    let mut store = match commit_auth {
        Some(key) => BlockDeviceOtaStore::with_commit_auth_key(device, layout, key),
        None => BlockDeviceOtaStore::new(device, layout),
    };
    let loaded = store
        .load_with_auth()
        .map_err(|_| Ring3OtaError::PersistenceFailed)?
        .ok_or(Ring3OtaError::NotCommitted)?;
    if store.tamper_detected() {
        crate::serial_println!("[OTA] tamper_detected=1 reason=commit_seal_mismatch");
    }
    if loaded.trust != interos_ota::store::SelectedRecordTrust::Authenticated {
        return Err(Ring3OtaError::UnauthenticatedState);
    }
    Ok(MetadataRecord {
        generation: store.next_generation(),
        state: loaded.state,
    })
}

/// The device's own answer to "would this device admit this package?".
///
/// WHY THE DECISION IS MADE ONCE AND ASKED TWICE: the update service runs in
/// userspace, where an ML-DSA signature cannot be verified, so it asks the
/// device whether the package it is looking at is one the device would
/// admit. The answer has to be the answer the staging path would give, or
/// the update surface would call a package available that the device then
/// refuses to stage.
fn admit_package(
    current: &interos_ota::state::OtaState,
    package: &[u8],
    expected_board: u32,
    expected_arch: u32,
    is_trusted: impl Fn(&[u8; 32]) -> bool,
) -> Result<PackageManifest, Ring3OtaError> {
    // WHY THE FLOOR IS DERIVED HERE AND NOT PASSED IN: the anti-rollback
    // floor lives in the durable state, so a caller that passed its own copy
    // could let the query and the staging path disagree about what the device
    // admits. There is one state and one floor.
    let min_version = current.version_floor.max(1);
    let manifest = interos_ota::package::verify_package(
        package,
        expected_board,
        expected_arch,
        min_version,
        |key, sig, signed| {
            crate::crypto::ed25519::verify_signature_with_key(key, signed, sig) && is_trusted(key)
        },
    )
    .map_err(|err| match err {
        interos_ota::package::PackageError::VersionTooOld { .. } => Ring3OtaError::VersionTooOld,
        interos_ota::package::PackageError::SignatureInvalid => {
            if let Ok(m) = PackageManifest::decode(package) {
                if crate::crypto::ed25519::verify_signature_with_key(
                    &m.publisher_key,
                    &m.signed_bytes(),
                    &m.signature,
                ) && !is_trusted(&m.publisher_key)
                {
                    return Ring3OtaError::UntrustedPublisher;
                }
            }
            Ring3OtaError::InvalidPackage
        }
        _ => Ring3OtaError::InvalidPackage,
    })?;

    if !interos_ota::policy::accepts_version(current, manifest.version) {
        return Err(Ring3OtaError::VersionTooOld);
    }

    // Post-quantum hybrid OTA verification: the device's durable admission
    // floor is consulted unconditionally -- a ratcheted floor (or one that
    // could not be read) requires a hybrid envelope even when no update PQ
    // root is currently trusted -- while trusted (non-revoked) update PQ
    // roots and a trailing IOSQ envelope engage the same check as the legacy
    // triggers. Never accept classical-only as a fallback when any of these
    // is in force.
    let image_end = interos_ota::package::PACKAGE_IMAGE_OFFSET
        .checked_add(manifest.image_len as usize)
        .ok_or(Ring3OtaError::InvalidPackage)?;
    let trailing = package.get(image_end..).unwrap_or(&[]);
    let require_hybrid_envelope = {
        let registry = crate::package::revocation::REVOCATION_REGISTRY.lock();
        registry.requires_hybrid_update_admission() || !trailing.is_empty()
    };
    if require_hybrid_envelope {
        let envelope = interos_pqc::SignatureEnvelope::parse(trailing)
            .map_err(|_| Ring3OtaError::InvalidPackage)?;
        let signed_digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
        let policy = crate::crypto::signature_envelope::policy_for(
            crate::crypto::signature_envelope::ArtifactClass::Update,
        );
        crate::crypto::signature_envelope::verify_package_envelope(
            crate::crypto::signature_envelope::ArtifactClass::Update,
            &policy,
            &envelope,
            &signed_digest,
            &manifest.publisher_key,
        )
        .map_err(|_| Ring3OtaError::InvalidPackage)?;
    }

    Ok(manifest)
}

/// SHA-256 of a package or of any other byte string.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    crate::crypto::sha256::Sha256::digest(data)
}

/// Asks whether the device would admit this OTA package, without staging it.
///
/// WHY THE DEVICE IS ASKED: the update service reports whether an update is
/// available before anyone applies it, and it runs in userspace where an
/// ML-DSA signature cannot be verified. The device's policy lives in the
/// kernel, so the device answers, and the answer is the same one the
/// staging path gives.
pub fn package_admitted_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
    package: &[u8],
    is_trusted: impl Fn(&[u8; 32]) -> bool,
    commit_auth: Option<[u8; 32]>,
) -> Result<u32, Ring3OtaError> {
    // WHY THE QUERY REFUSES WHEN THE DEVICE CANNOT COMMIT: the answer has to
    // be the answer the staging path would give, and staging refuses without
    // a commit-auth key (it will not write an unsealed record). A query that
    // answered "admitted" on a device that would refuse to stage is a second
    // answer to the same question, and this is the one place the two are
    // allowed to differ: the query tells the truth about the staging path.
    let commit_auth = commit_auth.ok_or(Ring3OtaError::CommitAuthUnavailable)?;
    let mut store = BlockDeviceOtaStore::with_commit_auth_key(device, layout, commit_auth);
    let current = load_authenticated_state(&mut store)?
        .unwrap_or_else(|| interos_ota::state::OtaState::initial(1));
    let manifest = admit_package(
        &current,
        package,
        DEVICE_BOARD_ID,
        DEVICE_ARCH_ID,
        is_trusted,
    )?;
    Ok(manifest.version)
}

/// Loads the committed state for a decision path, applying the forward-only
/// rule: a committed record that is not the device's own authenticated commit
/// is refused, and a seal refusal is reported rather than swallowed.
///
/// WHY THIS IS ONE FUNCTION FOR EVERY DECISION PATH: admission, staging,
/// confirmation and rollback must not be able to disagree about what counts
/// as committed state. One loader, one rule: `Ok(None)` for a genuinely fresh
/// device, `Ok(Some(state))` only for a sealed record whose seal verified,
/// `Err(UnauthenticatedState)` for anything else.
fn load_authenticated_state<D: OtaBlockDevice>(
    store: &mut BlockDeviceOtaStore<D>,
) -> Result<Option<interos_ota::state::OtaState>, Ring3OtaError> {
    let loaded = store
        .load_with_auth()
        .map_err(|_| Ring3OtaError::PersistenceFailed)?;
    if store.tamper_detected() {
        crate::serial_println!("[OTA] tamper_detected=1 reason=commit_seal_mismatch");
    }
    match loaded {
        None => Ok(None),
        Some(loaded) => {
            if loaded.trust != interos_ota::store::SelectedRecordTrust::Authenticated {
                return Err(Ring3OtaError::UnauthenticatedState);
            }
            Ok(Some(loaded.state))
        }
    }
}

/// Verifies a signed OTA package and writes it ONLY to the inactive slot on `device`,
/// then promotes that slot to `Testing` with trial attempts armed.
pub fn stage_verified_package_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
    package: &[u8],
    expected_board: u32,
    expected_arch: u32,
    is_trusted: impl Fn(&[u8; 32]) -> bool,
    commit_auth: Option<[u8; 32]>,
) -> Result<(Slot, u32), Ring3OtaError> {
    // WHY THE COMMIT IS REFUSED WITHOUT A KEY: staging writes the device's
    // durable decision state, and a decision state written unsealed is a
    // record anybody who can write the media can re-publish. The device does
    // not produce that record by accident: no commit-auth key, no commit.
    let commit_auth = commit_auth.ok_or(Ring3OtaError::CommitAuthUnavailable)?;
    let mut store = BlockDeviceOtaStore::with_commit_auth_key(device, layout, commit_auth);
    // WHY THE CLAMP IS HERE: staging on top of an unauthenticated record
    // would carry that record's facts — its version floor, its active slot,
    // its attestation — into a sealed commit, laundering unkeyed bytes into
    // the device's own authenticated history. The forward-only rule refuses
    // instead.
    let current = load_authenticated_state(&mut store)?
        .unwrap_or_else(|| interos_ota::state::OtaState::initial(1));

    let manifest = admit_package(
        &current,
        package,
        expected_board,
        expected_arch,
        is_trusted,
    )?;

    // WHY THE PACKAGE IS WRITTEN WHOLE: the media is re-read at boot and
    // verified as a package -- header, image and any envelope attached after
    // the image -- and the host stages the same bytes the boot path verifies
    // (`crates/ota-qemu-tool/src/main.rs` writes the package, not the image).
    // The staged-slot bytes and the bytes the boot path verifies are one
    // thing or nothing. A slot that held only the raw image would be refused
    // at boot with `slot does not hold a valid signed package`, which is what
    // the Ring-3 path used to publish.
    if current.active().status == SlotStatus::Testing {
        // The active slot is on a trial. Staging another candidate would
        // retire the only rollback slot until the trial is resolved, so the
        // kernel refuses the write rather than blindside the rollback path.
        return Err(Ring3OtaError::NoTrialSlot);
    }
    let target_slot = match current.active_slot {
        Slot::SlotA => Slot::SlotB,
        Slot::SlotB => Slot::SlotA,
    };

    store
        .write_slot(target_slot, package)
        .map_err(|_| Ring3OtaError::PersistenceFailed)?;

    let staged = interos_ota::policy::stage_candidate(
        &current,
        target_slot,
        manifest.version,
        package.len() as u32,
        sha256_bytes(package),
    );
    let testing = interos_ota::policy::promote_to_testing(&staged, target_slot);
    store
        .save(&testing)
        .map_err(|_| Ring3OtaError::PersistenceFailed)?;

    Ok((target_slot, manifest.version))
}

/// Confirms a `Testing` trial slot on `device`, returning `true` if a trial was promoted.
pub fn confirm_trial_boot_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
    commit_auth: Option<[u8; 32]>,
) -> Result<bool, Ring3OtaError> {
    match boot::confirm_trial_boot(device, layout, commit_auth) {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(boot::ConfirmRefusal::UnauthenticatedState) => {
            Err(Ring3OtaError::UnauthenticatedState)
        }
        Err(boot::ConfirmRefusal::CommitAuthUnavailable) => {
            Err(Ring3OtaError::CommitAuthUnavailable)
        }
        Err(_) => Err(Ring3OtaError::PersistenceFailed),
    }
}

/// Rolls back from the current active slot to the alternate `Valid` slot when permitted
/// by the anti-rollback version floor.
pub fn rollback_slot_on_device<D: OtaBlockDevice>(
    device: D,
    layout: Layout,
    commit_auth: Option<[u8; 32]>,
) -> Result<Slot, Ring3OtaError> {
    // WHY THE ROLLBACK IS REFUSED ON UNAUTHENTICATED STATE: a rollback moves
    // the device's active slot on the strength of the record it reads. On an
    // unkeyed record that strength is nobody's — the move would be taken on
    // facts a disk writer chose — and the commit that recorded it would seal
    // those facts in as the device's own. Refuse; the device does not roll
    // back on unauthenticated media.
    let commit_auth = commit_auth.ok_or(Ring3OtaError::CommitAuthUnavailable)?;
    let mut store = BlockDeviceOtaStore::with_commit_auth_key(device, layout, commit_auth);
    let current = load_authenticated_state(&mut store)?
        .ok_or(Ring3OtaError::NotCommitted)?;
    let fallback = match current.active_slot {
        Slot::SlotA => Slot::SlotB,
        Slot::SlotB => Slot::SlotA,
    };
    if !interos_ota::policy::is_bootable_against_floor(&current, fallback) {
        return Err(Ring3OtaError::NoRollbackTarget);
    }
    let demoted = interos_ota::policy::mark_unverified(&current, current.active_slot);
    let mut rolled = interos_ota::policy::promote_to_valid(&demoted, fallback);
    rolled.active_slot = fallback;
    store
        .save(&rolled)
        .map_err(|_| Ring3OtaError::PersistenceFailed)?;
    Ok(fallback)
}

/// Device-owned OTA board identity (not caller-configurable).
pub const DEVICE_BOARD_ID: u32 = BOARD_X86_QEMU_PHONE;

/// Device-owned OTA target architecture identity (not caller-configurable).
#[cfg(target_arch = "x86_64")]
pub const DEVICE_ARCH_ID: u32 = ARCH_X86_64;
#[cfg(target_arch = "aarch64")]
pub const DEVICE_ARCH_ID: u32 = interos_ota::package::ARCH_AARCH64;
#[cfg(target_arch = "riscv64")]
pub const DEVICE_ARCH_ID: u32 = interos_ota::package::ARCH_RISCV64;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
pub const DEVICE_ARCH_ID: u32 = ARCH_X86_64;

/// Ring-3 syscall backend: reads durable OTA metadata from `ATA_STAGING`.
pub fn ring3_read_ota_state() -> Result<MetadataRecord, Ring3OtaError> {
    with_staging_device(|device, layout| {
        read_ota_state_on_device(device, layout, device_commit_auth_key())
    })
}

/// Ring-3 syscall backend: verifies and stages a signed OTA package into the inactive slot
/// strictly against the device-owned board, architecture, publisher trust store, and
/// anti-rollback floor. The commit that records the staging is sealed under the
/// device's commit-auth key; a device without one refuses the stage rather than
/// writing an unauthenticated record.
pub fn ring3_stage_verified_package(package: &[u8]) -> Result<(Slot, u32), Ring3OtaError> {
    with_staging_device(|device, layout| {
        stage_verified_package_on_device(
            device,
            layout,
            package,
            DEVICE_BOARD_ID,
            DEVICE_ARCH_ID,
            |key| crate::package::REVOCATION_REGISTRY.lock().is_update_key_trusted(key),
            device_commit_auth_key(),
        )
    })
}

/// Ring-3 syscall backend: asks whether the device would admit this package.
///
/// WHY THE STAGING PATH IS NOT USED FOR THE ANSWER: staging writes to the
/// media, and a question must not change what is on the media.
pub fn ring3_package_admitted(package: &[u8]) -> Result<u32, Ring3OtaError> {
    with_staging_device(|device, layout| {
        package_admitted_on_device(
            device,
            layout,
            package,
            |key| crate::package::REVOCATION_REGISTRY.lock().is_update_key_trusted(key),
            device_commit_auth_key(),
        )
    })
}

/// Ring-3 syscall backend: confirms a `Testing` trial boot durably.
pub fn ring3_confirm_trial_boot() -> Result<bool, Ring3OtaError> {
    with_staging_device(|device, layout| {
        confirm_trial_boot_on_device(device, layout, device_commit_auth_key())
    })
}

/// Ring-3 syscall backend: rolls back to the alternate `Valid` slot.
pub fn ring3_rollback_slot() -> Result<Slot, Ring3OtaError> {
    with_staging_device(|device, layout| {
        rollback_slot_on_device(device, layout, device_commit_auth_key())
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use interos_ota::package::{build_package, PackageManifest, ARCH_X86_64, BOARD_X86_QEMU_PHONE};
    use interos_ota::state::SlotStatus;
    /// The commit-auth key these tests seal under: the device's own key in
    /// production, a fixed test key here (the keystore is not initialized in
    /// host tests, and a sealed commit needs its key).
    const TEST_COMMIT_KEY: [u8; 32] = [0x7Bu8; 32];

    struct MemBlockDev {
        sectors: Vec<[u8; 512]>,
    }

    impl MemBlockDev {
        fn new(count: usize) -> Self {
            Self {
                sectors: vec![[0u8; 512]; count],
            }
        }
    }

    impl OtaBlockDevice for &mut MemBlockDev {
        fn read_sector(&mut self, lba: u32, buf: &mut [u8; 512]) -> Result<(), BlockError> {
            let s = self.sectors.get(lba as usize).ok_or(BlockError::LbaOutOfRange)?;
            buf.copy_from_slice(s);
            Ok(())
        }

        fn write_sector(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), BlockError> {
            let s = self.sectors.get_mut(lba as usize).ok_or(BlockError::LbaOutOfRange)?;
            s.copy_from_slice(buf);
            Ok(())
        }

        fn sector_count(&self) -> u32 {
            self.sectors.len() as u32
        }

        fn flush(&mut self) -> Result<(), BlockError> {
            Ok(())
        }
    }

    fn signed_pkg(seed: &[u8; 32], version: u32, image: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let sk = ed25519_dalek::SigningKey::from_bytes(seed);
        let pk: [u8; 32] = sk.verifying_key().to_bytes();
        let mut manifest = PackageManifest::for_image(
            image,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            version,
            pk,
        );
        use ed25519_dalek::Signer;
        let sig = sk.sign(&manifest.signed_bytes());
        manifest = manifest.with_signature(sig.to_bytes());
        (build_package(&manifest, image), pk)
    }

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

    pub(crate) static OTA_TEST_MUTEX: crate::sync::Mutex<()> = crate::sync::Mutex::new(());

    #[test]
    fn ring3_ota_stage_confirm_and_rollback_cycle_works_and_refuses_untrusted() {
        let _guard = OTA_TEST_MUTEX.lock();
        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        assert_eq!(
            read_ota_state_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)),
            Err(Ring3OtaError::NotCommitted)
        );

        let seed = [0x42u8; 32];
        let (pkg_v2, pk) = signed_pkg(&seed, 2, b"interos-v2-kernel");

        // Untrusted publisher must be refused before writing slot B.
        assert_eq!(
            stage_verified_package_on_device(
                &mut dev,
                layout,
                &pkg_v2,
                BOARD_X86_QEMU_PHONE,
                ARCH_X86_64,
                |_| false
            , Some(TEST_COMMIT_KEY)),
            Err(Ring3OtaError::UntrustedPublisher)
        );

        // Trusted publisher stages slot B as Testing v2.
        let (slot, ver) = stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg_v2,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            |k| *k == pk,
        
        Some(TEST_COMMIT_KEY))
        .expect("trusted v2 package must stage");
        assert_eq!(slot, Slot::SlotB);
        assert_eq!(ver, 2);

        let rec = read_ota_state_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)).expect("state committed");
        assert_eq!(rec.state.active_slot, Slot::SlotB);
        assert_eq!(rec.state.slot_b.status, SlotStatus::Testing);
        assert_eq!(rec.state.slot_b.version, 2);

        // Rollback from Testing B returns to Valid A.
        let rolled = rollback_slot_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)).expect("rollback to A");
        assert_eq!(rolled, Slot::SlotA);
        let rec_after_rb = read_ota_state_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)).expect("state after rb");
        assert_eq!(rec_after_rb.state.active_slot, Slot::SlotA);
        assert_eq!(rec_after_rb.state.slot_b.status, SlotStatus::Unverified);

        // No valid alternate slot remains after B is Unverified -> rollback refuses.
        assert_eq!(
            rollback_slot_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)),
            Err(Ring3OtaError::NoRollbackTarget)
        );

        // Stage v3 into slot B and confirm trial boot -> Valid B.
        let (pkg_v3, _) = signed_pkg(&seed, 3, b"interos-v3-kernel");
        let (slot3, ver3) = stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg_v3,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            |k| *k == pk,
        
        Some(TEST_COMMIT_KEY))
        .expect("v3 stage");
        assert_eq!(slot3, Slot::SlotB);
        assert_eq!(ver3, 3);
        assert_eq!(confirm_trial_boot_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)), Ok(true));
        let rec_confirmed = read_ota_state_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)).expect("confirmed");
        assert_eq!(rec_confirmed.state.slot_b.status, SlotStatus::Valid);
    }

    /// The staged slot holds the package itself, not just the image bytes.
    ///
    /// WHY THIS IS PINNED: the boot stage re-reads the slot and decodes the
    /// package from the payload -- a header, then the image, then any envelope
    /// after it. A staged slot that held only the raw image would be refused
    /// at boot as `slot does not hold a valid signed package`, which is what
    /// the Ring-3 path used to publish before it wrote the package whole.
    #[test]
    fn ring3_staging_writes_the_package_at_the_slot_payload() {
        let _guard = OTA_TEST_MUTEX.lock();
        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        let seed = [0x9Au8; 32];
        let (pkg, pk) = signed_pkg(&seed, 2, b"interos-staged-package");

        let (slot, ver) = stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            |k| *k == pk,
        
        Some(TEST_COMMIT_KEY))
        .expect("trusted v2 package must stage");
        assert_eq!(slot, Slot::SlotB);
        assert_eq!(ver, 2);

        // The slot payload is the package itself: the boot stage decodes the
        // package from those bytes.
        let mut reopened = MemBlockDev { sectors: dev.sectors.clone() };
        {
            let mut store2 = BlockDeviceOtaStore::new(&mut reopened, layout);
            let staged = store2.read_slot(slot).expect("slot readable").expect("slot holds content");
            assert_eq!(staged, pkg, "the slot payload is the package itself");
        }

        let record = read_ota_state_on_device(&mut reopened, layout, Some(TEST_COMMIT_KEY)).expect("state committed");
        assert_eq!(record.state.slot(slot).content_len, pkg.len() as u32);
        assert_eq!(record.state.slot(slot).content_digest, sha256_bytes(&pkg));
    }

    #[test]
    fn ring3_ota_hybrid_pq_policy_enforces_mldsa65_and_refuses_classical_only() {
        let _guard = OTA_TEST_MUTEX.lock();
        use ed25519_dalek::{Signer, SigningKey};
        use interos_pqc::{
            mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic},
            SignatureAlgorithm, SignatureEntry, SignatureEnvelope, ML_DSA_65_SIGNATURE_LEN,
        };
        use crate::crypto::signature_envelope::key_id_for_ed25519_key;
        use crate::package::revocation::{pq_key_id, REVOCATION_REGISTRY};

        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        let ed_seed = [0x5Au8; 32];
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_pk: [u8; 32] = ed_sk.verifying_key().to_bytes();
        let ed_key_id = key_id_for_ed25519_key(&ed_pk);

        let (pq_pk, pq_sk) = ml_dsa_65_keygen(&[0x6Bu8; 32]).expect("keygen");
        let pq_id = pq_key_id(pq_pk.as_slice());

        // Provision a trusted ML-DSA-65 update root in the in-memory test registry.
        {
            use crate::package::revocation::PqTrustRoot;
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_pq_keys.insert(
                pq_id,
                PqTrustRoot {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: pq_pk.as_slice().to_vec(),
                    publisher: alloc::string::String::from("interos-ota-pq-test"),
                },
            );
        }

        let image = b"interos-pq-v2-kernel";
        let (classical_only_pkg, _) = signed_pkg(&ed_seed, 2, image);

        // Classical-only package without hybrid IOSQ envelope must fail closed.
        let res_no_pq = stage_verified_package_on_device(
            &mut dev,
            layout,
            &classical_only_pkg,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            |k| *k == ed_pk,
        
        Some(TEST_COMMIT_KEY));
        assert_eq!(res_no_pq, Err(Ring3OtaError::InvalidPackage));

        // Build valid hybrid IOSQ envelope covering Sha256(manifest.signed_bytes()).
        let manifest = PackageManifest::decode(&classical_only_pkg).expect("manifest");
        let digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
        let mut env = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed_key_id,
                    signature: vec![0u8; 64],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_id,
                    signature: vec![0u8; ML_DSA_65_SIGNATURE_LEN],
                },
            ],
        };
        let msg = env
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        env.entries[0].signature = ed_sk.sign(&msg).to_bytes().to_vec();
        env.entries[1].signature = ml_dsa_65_sign_deterministic(&pq_sk, &msg, &[])
            .expect("mldsa65 sign")
            .as_slice()
            .to_vec();
        let env_bytes = env
            .to_bytes()
            .expect("the envelope writes bytes the format allows");

        // Tamper ML-DSA-65 signature while keeping Ed25519 intact -> must fail closed.
        let mut tampered_env = env.clone();
        tampered_env.entries[1].signature[0] ^= 0xFF;
        let mut tampered_pkg = classical_only_pkg.clone();
        tampered_pkg.extend_from_slice(
            &tampered_env
                .to_bytes()
                .expect("the envelope writes bytes the format allows"),
        );
        let res_tampered = stage_verified_package_on_device(
            &mut dev,
            layout,
            &tampered_pkg,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            |k| *k == ed_pk,
        
        Some(TEST_COMMIT_KEY));
        assert_eq!(res_tampered, Err(Ring3OtaError::InvalidPackage));

        // Valid hybrid Ed25519 + ML-DSA-65 package -> staged to Slot B.
        let mut hybrid_pkg = classical_only_pkg;
        hybrid_pkg.extend_from_slice(&env_bytes);
        let (slot, ver) = stage_verified_package_on_device(
            &mut dev,
            layout,
            &hybrid_pkg,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            |k| *k == ed_pk,
        
        Some(TEST_COMMIT_KEY))
        .expect("valid hybrid pq package must stage");
        assert_eq!(slot, Slot::SlotB);
        assert_eq!(ver, 2);

        // Clean up global registry so unrelated tests remain unaffected.
        REVOCATION_REGISTRY.lock().trusted_update_pq_keys.remove(&pq_id);
    }

    #[test]
    fn the_admission_query_answers_what_the_staging_path_would_decide() {
        // WHY this matters: the update service reports whether an update is
        // available before anyone applies it, and it runs in userspace where an
        // ML-DSA signature cannot be verified. The query has to give the
        // answer the staging path would give, or the surface would call a
        // package available that the device then refuses to stage.
        let _guard = OTA_TEST_MUTEX.lock();
        use ed25519_dalek::{Signer, SigningKey};
        use interos_pqc::{
            mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic},
            SignatureAlgorithm, SignatureEntry, SignatureEnvelope, ML_DSA_65_SIGNATURE_LEN,
        };
        use crate::crypto::signature_envelope::key_id_for_ed25519_key;
        use crate::package::revocation::{pq_key_id, REVOCATION_REGISTRY};

        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        let ed_seed = [0x7Cu8; 32];
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_pk: [u8; 32] = ed_sk.verifying_key().to_bytes();
        let ed_key_id = key_id_for_ed25519_key(&ed_pk);
        let (pq_pk, pq_sk) = ml_dsa_65_keygen(&[0x7Du8; 32]).expect("keygen");
        let pq_id = pq_key_id(pq_pk.as_slice());

        {
            use crate::package::revocation::PqTrustRoot;
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_pq_keys.insert(
                pq_id,
                PqTrustRoot {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: pq_pk.as_slice().to_vec(),
                    publisher: alloc::string::String::from("interos-ota-admission-test"),
                },
            );
        }

        let image = b"interos-admission-kernel";
        let (classical_only_pkg, _) = signed_pkg(&ed_seed, 2, image);

        let manifest = PackageManifest::decode(&classical_only_pkg).expect("manifest");
        let digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
        let mut env = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed_key_id,
                    signature: vec![0u8; 64],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_id,
                    signature: vec![0u8; ML_DSA_65_SIGNATURE_LEN],
                },
            ],
        };
        let msg = env
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        env.entries[0].signature = ed_sk.sign(&msg).to_bytes().to_vec();
        env.entries[1].signature = ml_dsa_65_sign_deterministic(&pq_sk, &msg, &[])
            .expect("mldsa65 sign")
            .as_slice()
            .to_vec();
        let env_bytes = env
            .to_bytes()
            .expect("the envelope writes bytes the format allows");
        let mut hybrid_pkg = classical_only_pkg.clone();
        hybrid_pkg.extend_from_slice(&env_bytes);

        // The query refuses what the staging path refuses, and admits what it
        // admits.
        let classical_verdict = package_admitted_on_device(
            &mut dev,
            layout,
            &classical_only_pkg,
            |k| *k == ed_pk,
        
        Some(TEST_COMMIT_KEY));
        let hybrid_verdict =
            package_admitted_on_device(&mut dev, layout, &hybrid_pkg, |k| *k == ed_pk, Some(TEST_COMMIT_KEY));

        // WHY THE ROOT IS REMOVED BEFORE THE ASSERTIONS: a failed assertion
        // would otherwise leave the device's policy changed for every test
        // that runs after this one.
        REVOCATION_REGISTRY.lock().trusted_update_pq_keys.remove(&pq_id);

        assert_eq!(classical_verdict, Err(Ring3OtaError::InvalidPackage));
        assert_eq!(hybrid_verdict, Ok(2));
    }

    /// An OTA package whose envelope smuggles an extra, unverified scheme is
    /// refused on the staging path: the two genuinely good signatures do not
    /// admit the package while a third entry names a scheme the enforced
    /// policy does not permit.
    ///
    /// WHY this is the PQ-05 regression: the generic hybrid policy tolerated
    /// an extra permitted entry because only the *required* entries are
    /// verified, so this exact package would have been staged under the old
    /// `policy_for`. The enforced policy refuses it with
    /// `AlgorithmNotPermitted`, surfaced here as the staging path's own
    /// refusal.
    #[test]
    fn a_smuggled_extra_signature_entry_is_refused_on_the_ota_path() {
        let _guard = OTA_TEST_MUTEX.lock();
        use ed25519_dalek::{Signer, SigningKey};
        use interos_pqc::{
            mldsa::{ml_dsa_65_keygen, ml_dsa_65_sign_deterministic},
            SignatureAlgorithm, SignatureEntry, SignatureEnvelope, ML_DSA_65_SIGNATURE_LEN,
        };
        use crate::crypto::signature_envelope::key_id_for_ed25519_key;
        use crate::package::revocation::{pq_key_id, PqTrustRoot, REVOCATION_REGISTRY};

        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        let ed_seed = [0x8Eu8; 32];
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_pk: [u8; 32] = ed_sk.verifying_key().to_bytes();
        let ed_key_id = key_id_for_ed25519_key(&ed_pk);
        let (pq_pk, pq_sk) = ml_dsa_65_keygen(&[0x8Fu8; 32]).expect("keygen");
        let pq_id = pq_key_id(pq_pk.as_slice());

        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_keys
                .insert(ed_pk, alloc::string::String::from("smuggle-ota-ed"));
            reg.trusted_update_pq_keys.insert(
                pq_id,
                PqTrustRoot {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: pq_pk.as_slice().to_vec(),
                    publisher: alloc::string::String::from("smuggle-ota-pq"),
                },
            );
        }

        let (classical_only_pkg, _) = signed_pkg(&ed_seed, 2, b"interos-smuggle-kernel");
        let manifest = PackageManifest::decode(&classical_only_pkg).expect("manifest");
        let digest = crate::crypto::sha256::Sha256::digest(&manifest.signed_bytes());
        // A hybrid envelope whose two required signatures are genuinely good,
        // plus a third SLH-DSA entry that nobody signed.
        let mut env = SignatureEnvelope {
            payload_digest: digest,
            entries: vec![
                SignatureEntry {
                    algorithm: SignatureAlgorithm::Ed25519,
                    key_id: ed_key_id,
                    signature: vec![0u8; 64],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    key_id: pq_id,
                    signature: vec![0u8; ML_DSA_65_SIGNATURE_LEN],
                },
                SignatureEntry {
                    algorithm: SignatureAlgorithm::SlhDsa128s,
                    key_id: [0x31u8; 32],
                    signature: vec![0x5Au8; 64],
                },
            ],
        };
        let msg = env
            .signed_message()
            .expect("the envelope signs over a message it can compute");
        env.entries[0].signature = ed_sk.sign(&msg).to_bytes().to_vec();
        env.entries[1].signature = ml_dsa_65_sign_deterministic(&pq_sk, &msg, &[])
            .expect("mldsa65 sign")
            .as_slice()
            .to_vec();
        let mut pkg = classical_only_pkg;
        pkg.extend_from_slice(
            &env.to_bytes()
                .expect("the envelope writes bytes the format allows"),
        );

        let res = stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            |k| *k == ed_pk,
        
        Some(TEST_COMMIT_KEY));

        // WHY the roots are removed before the assertion: a failed assertion
        // must not leave the device's trust state changed for every test
        // that runs after this one.
        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_keys.remove(&ed_pk);
            reg.trusted_update_pq_keys.remove(&pq_id);
        }

        assert_eq!(
            res,
            Err(Ring3OtaError::InvalidPackage),
            "an envelope smuggling an unverified extra scheme must be refused, \
             not admitted on its two good signatures"
        );
    }

    /// The durable admission floor decides OTA admission: an absent floor on
    /// a fresh device admits classical (staged), a corrupt floor fails
    /// closed, a ratcheted Hybrid floor refuses classical even with no
    /// trusted root, and a revoked-only root set does not wrongly engage the
    /// legacy trigger.
    #[test]
    fn the_durable_admission_floor_decides_ota_admission() {
        let _guard = OTA_TEST_MUTEX.lock();
        use interos_pqc::{mldsa::ml_dsa_65_keygen, SignatureAlgorithm};
        use crate::package::revocation::{
            pq_key_id, PqAdmissionFloor, PqTrustRoot, RevocationReason, REVOCATION_REGISTRY,
        };

        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        let ed_seed = [0x90u8; 32];
        let (pkg, ed_pk) = signed_pkg(&ed_seed, 2, b"interos-floor-kernel");
        let (pq_pk, _) = ml_dsa_65_keygen(&[0x91u8; 32]).expect("keygen");
        let pq_id = pq_key_id(pq_pk.as_slice());

        let set_floor = |floor: PqAdmissionFloor| {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.pq_admission_floor = floor;
        };

        // 1. Absent floor, never provisioned: classical admission is staged
        //    (the seed log says so).
        set_floor(PqAdmissionFloor::Absent);
        let fresh = package_admitted_on_device(&mut dev, layout, &pkg, |k| *k == ed_pk, Some(TEST_COMMIT_KEY));

        // 2. Revoked-only root set: the raw map holds a root, but a revoked
        //    root must not wrongly engage the gate.
        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_pq_keys.insert(
                pq_id,
                PqTrustRoot {
                    algorithm: SignatureAlgorithm::MlDsa65,
                    public_key: pq_pk.as_slice().to_vec(),
                    publisher: alloc::string::String::from("floor-revoked-test"),
                },
            );
            reg.place_key_on_crl(&pq_id, RevocationReason::KeyCompromised, 90, "owner")
                .expect("the CRL has room");
        }
        let revoked_only = package_admitted_on_device(&mut dev, layout, &pkg, |k| *k == ed_pk, Some(TEST_COMMIT_KEY));

        // 3. Corrupt floor: fail closed.
        set_floor(PqAdmissionFloor::Corrupt);
        let corrupt = package_admitted_on_device(&mut dev, layout, &pkg, |k| *k == ed_pk, Some(TEST_COMMIT_KEY));

        // 4. Ratcheted Hybrid floor with no trusted root: still refuses
        //    classical -- the device moved to hybrid admission and stays.
        set_floor(PqAdmissionFloor::Set(interos_pqc::ProtectionLevel::Hybrid));
        let ratcheted = package_admitted_on_device(&mut dev, layout, &pkg, |k| *k == ed_pk, Some(TEST_COMMIT_KEY));

        // WHY the cleanup runs before the assertions: a failed assertion must
        // not leave the device's policy changed for every test after this.
        set_floor(PqAdmissionFloor::Absent);
        {
            let mut reg = REVOCATION_REGISTRY.lock();
            reg.trusted_update_pq_keys.remove(&pq_id);
            reg.revoked_keys.remove(&pq_id);
        }

        assert_eq!(fresh, Ok(2), "an un-provisioned device admits classical OTA (staged)");
        assert_eq!(
            revoked_only, Ok(2),
            "a revoked-only root set must not engage the gate"
        );
        assert_eq!(
            corrupt,
            Err(Ring3OtaError::InvalidPackage),
            "a corrupt floor fails closed"
        );
        assert_eq!(
            ratcheted,
            Err(Ring3OtaError::InvalidPackage),
            "a ratcheted Hybrid floor refuses classical even with no trusted root"
        );
    }

    // -----------------------------------------------------------------------
    // The forward-only clamp on the ring-3 decision paths.
    // -----------------------------------------------------------------------

    /// Staging on top of an unauthenticated committed record is refused: the
    /// stage would carry the record's facts — its floor, its active slot, its
    /// attestation — into a sealed commit, laundering unkeyed bytes into the
    /// device's own authenticated history.
    #[test]
    fn ring3_stage_refuses_unauthenticated_committed_state() {
        let _guard = OTA_TEST_MUTEX.lock();
        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        // Seed an UNSEALED (version-1) committed state with a keyless store:
        // the host tool's staged media, or a device that never sealed.
        {
            let mut store = BlockDeviceOtaStore::new(&mut dev, layout);
            store
                .save(&interos_ota::state::OtaState::initial(1))
                .expect("unsealed seed");
        }
        let version = u32::from_le_bytes([
            dev.sectors[2][8],
            dev.sectors[2][9],
            dev.sectors[2][10],
            dev.sectors[2][11],
        ]);
        assert_eq!(version, interos_ota::state::META_VERSION);

        let seed = [0x42u8; 32];
        let (pkg, pk) = signed_pkg(&seed, 2, b"interos-v2-kernel");
        assert_eq!(
            stage_verified_package_on_device(
                &mut dev,
                layout,
                &pkg,
                BOARD_X86_QEMU_PHONE,
                ARCH_X86_64,
                |k| *k == pk,
                Some(TEST_COMMIT_KEY),
            ),
            Err(Ring3OtaError::UnauthenticatedState),
            "staging on unauthenticated state must be refused, not laundered into a sealed commit",
        );
    }

    /// A device whose commit-auth key is not published refuses the stage
    /// rather than writing an unsealed record: the device does not produce
    /// the record this increment exists to prevent, by accident.
    #[test]
    fn ring3_stage_refuses_without_a_commit_auth_key() {
        let _guard = OTA_TEST_MUTEX.lock();
        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        let seed = [0x42u8; 32];
        let (pkg, pk) = signed_pkg(&seed, 2, b"interos-v2-kernel");
        assert_eq!(
            stage_verified_package_on_device(
                &mut dev,
                layout,
                &pkg,
                BOARD_X86_QEMU_PHONE,
                ARCH_X86_64,
                |k| *k == pk,
                None,
            ),
            Err(Ring3OtaError::CommitAuthUnavailable),
        );
        // The refusal happened before any write: the media is still empty.
        assert!(dev.sectors[2].iter().all(|b| *b == 0));
    }

    /// The admission query answers what the staging path would decide —
    /// including its refusals: a keyless device and an unauthenticated
    /// committed state both refuse the query, and a fresh device with a key
    /// answers, so the refusals are the clamp and not a query that never
    /// works.
    #[test]
    fn ring3_admission_query_refuses_unauthenticated_and_keyless_states() {
        let _guard = OTA_TEST_MUTEX.lock();
        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let seed = [0x42u8; 32];
        let (pkg, pk) = signed_pkg(&seed, 2, b"interos-v2-kernel");

        // A device with no commit-auth key cannot answer what it would stage.
        let mut dev = MemBlockDev::new(64);
        assert_eq!(
            package_admitted_on_device(&mut dev, layout, &pkg, |k| *k == pk, None),
            Err(Ring3OtaError::CommitAuthUnavailable),
        );

        // An unsealed committed state is refused: the query tells the truth
        // about the staging path.
        {
            let mut store = BlockDeviceOtaStore::new(&mut dev, layout);
            store
                .save(&interos_ota::state::OtaState::initial(1))
                .expect("unsealed seed");
        }
        assert_eq!(
            package_admitted_on_device(&mut dev, layout, &pkg, |k| *k == pk, Some(TEST_COMMIT_KEY)),
            Err(Ring3OtaError::UnauthenticatedState),
        );

        // The control: a fresh device with a key answers.
        let mut fresh = MemBlockDev::new(64);
        assert_eq!(
            package_admitted_on_device(&mut fresh, layout, &pkg, |k| *k == pk, Some(TEST_COMMIT_KEY)),
            Ok(2),
        );
    }

    /// Confirmation and rollback refuse unauthenticated state: both move the
    /// device's state on the strength of the record they read, and on an
    /// unkeyed record that strength is nobody's.
    #[test]
    fn ring3_confirm_and_rollback_refuse_unauthenticated_state() {
        let _guard = OTA_TEST_MUTEX.lock();
        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        {
            let mut store = BlockDeviceOtaStore::new(&mut dev, layout);
            let mut state = interos_ota::state::OtaState::initial(1);
            state = interos_ota::policy::stage_candidate(&state, Slot::SlotB, 2, 64, [0xAA; 32]);
            state = interos_ota::policy::promote_to_testing(&state, Slot::SlotB);
            store.save(&state).expect("unsealed seed");
        }
        assert_eq!(
            confirm_trial_boot_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)),
            Err(Ring3OtaError::UnauthenticatedState),
        );
        assert_eq!(
            rollback_slot_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY)),
            Err(Ring3OtaError::UnauthenticatedState),
        );
        assert_eq!(
            confirm_trial_boot_on_device(&mut dev, layout, None),
            Err(Ring3OtaError::CommitAuthUnavailable),
        );
    }

    /// A sealed commit is version 2 on the media, reads back authenticated
    /// under the device key, and refuses a keyless reader: the keyless reader
    /// cannot verify the seal, and a seal it cannot verify is not a seal it
    /// may believe.
    #[test]
    fn ring3_sealed_commit_is_version_2_and_reads_back_authenticated() {
        let _guard = OTA_TEST_MUTEX.lock();
        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        let seed = [0x42u8; 32];
        let (pkg, pk) = signed_pkg(&seed, 2, b"interos-v2-kernel");
        let (slot, ver) = stage_verified_package_on_device(
            &mut dev,
            layout,
            &pkg,
            BOARD_X86_QEMU_PHONE,
            ARCH_X86_64,
            |k| *k == pk,
            Some(TEST_COMMIT_KEY),
        )
        .expect("trusted v2 package must stage");
        assert_eq!(slot, Slot::SlotB);
        assert_eq!(ver, 2);

        // The media holds a version-2 (sealed) record.
        let version = u32::from_le_bytes([
            dev.sectors[2][8],
            dev.sectors[2][9],
            dev.sectors[2][10],
            dev.sectors[2][11],
        ]);
        assert_eq!(version, interos_ota::state::META_VERSION_SEALED);

        // The device reads its own commit back as authenticated.
        let rec = read_ota_state_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY))
            .expect("authenticated read");
        assert_eq!(rec.state.active_slot, Slot::SlotB);
        assert_eq!(rec.generation, 1);

        // A keyless reader cannot verify the seal and is refused.
        assert_eq!(
            read_ota_state_on_device(&mut dev, layout, None),
            Err(Ring3OtaError::UnauthenticatedState),
        );
    }

    /// A tampered sealed commit is refused, and the device falls back to the
    /// last authenticated generation: a seal that does not verify is a forged
    /// or tampered commit, not a record, and the media's older honest
    /// generation still stands.
    #[test]
    fn ring3_tampered_sealed_commit_falls_back_to_the_last_authenticated_generation() {
        let _guard = OTA_TEST_MUTEX.lock();
        let layout = Layout {
            meta_a_lba: 2,
            meta_b_lba: 3,
            slot_a_lba: 4,
            slot_b_lba: 24,
            slot_payload_sectors: 16,
        };
        let mut dev = MemBlockDev::new(64);
        {
            let mut store =
                BlockDeviceOtaStore::with_commit_auth_key(&mut dev, layout, TEST_COMMIT_KEY);
            let s1 = interos_ota::state::OtaState::initial(1);
            store.save(&s1).expect("sealed commit 1");
            let mut s2 = s1;
            s2.version_floor = 2;
            store.save(&s2).expect("sealed commit 2");
        }
        // Tamper with the NEWEST copy's seal: the body still verifies its
        // digest, so only the seal check catches the rewrite.
        for byte in dev.sectors[3][188..220].iter_mut() {
            *byte ^= 0xFF;
        }

        let rec = read_ota_state_on_device(&mut dev, layout, Some(TEST_COMMIT_KEY))
            .expect("the older authenticated generation still stands");
        assert_eq!(rec.generation, 1, "the tampered newest commit must lose");
        assert_eq!(rec.state.version_floor, 1);
    }

}
