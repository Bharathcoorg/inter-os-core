// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Where every region of a device lives, and the proof that they do not overlap.
//!
//! WHY this module exists: the boot area, the InterFS region, the storage vault
//! and the persistent journal are placed by three different modules, and the A/B
//! update region is placed by the update store. Each placement was correct on
//! its own, and nothing in the kernel proved that the four of them could not
//! end up on the same sector. A device that carried the update region on the
//! same disk as the filesystem would have two owners writing the same sector,
//! and the loser would be whichever wrote last.
//!
//! WHY the update region is placed on a device of its own: the update store
//! keeps two metadata copies and two image slots at a fixed offset, and the
//! canonical data disk reserves its first sectors for the bootloader and its
//! filesystem starts at LBA 4096. The update region therefore cannot share the
//! data disk, and this module is where that fact is stated and checked rather
//! than left to whoever adds the next region.
//!
//! WHY THE UPDATE REGION IS THE PLATFORM'S, NOT A COMPACT ONE: the region this
//! module checks is the geometry `crates/interos-ota` names for the x86 QEMU
//! phone -- metadata at 2048 and 2049, then two 16 MiB slots -- because that
//! is the geometry the host tool writes and the guest reads. A smaller region
//! would be easier to place and would prove nothing about the one in use.

use crate::storage::boot_guard::SectorRange;
use interos_ota::store::Layout as OtaLayout;

/// Sectors the persistent journal occupies at the tail of the device.
///
/// WHY it is derived from the journal's own slot count: the journal grew an
/// extension pair when a kind was added, and a hand-written literal would
/// under-reserve and let the next region be placed over a live journal.
pub const JOURNAL_RESERVED_SECTORS: u32 =
    super::persistent::SLOT_SECTORS * super::persistent::TOTAL_SLOT_COUNT;

/// The regions a data device carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceLayout {
    /// The sectors the device has.
    pub total_sectors: u32,
    /// The area the bootloader and the partition table live in.
    pub boot_area: SectorRange,
    /// The InterFS region.
    pub interfs: SectorRange,
    /// The storage vault, when the device is large enough to hold one.
    pub vault: Option<SectorRange>,
    /// The persistent metadata journal at the tail.
    pub journal: SectorRange,
}

impl DeviceLayout {
    /// The canonical layout of a data device of `total_sectors` sectors.
    ///
    /// WHY the vault decides where the filesystem ends: the vault is placed
    /// between the filesystem and the journal, so the filesystem has to stop
    /// where the vault begins. On a disk too small to hold the vault there is
    /// no vault region, and the filesystem runs to the journal.
    pub fn canonical(total_sectors: u32) -> Option<Self> {
        let base = super::filesystem::BLOCK_FS_BASE_LBA;
        let interfs_end = match super::vault::vault_base_lba(total_sectors) {
            Some(vault_base) => vault_base,
            None => total_sectors.checked_sub(JOURNAL_RESERVED_SECTORS)?,
        };
        let interfs = SectorRange::new(base, interfs_end.checked_sub(base)?)?;
        let vault = super::vault::vault_base_lba(total_sectors)
            .and_then(|vault_base| SectorRange::new(vault_base, super::vault::VAULT_TOTAL_SECTORS));
        let journal = SectorRange::new(total_sectors.checked_sub(JOURNAL_RESERVED_SECTORS)?, JOURNAL_RESERVED_SECTORS)?;
        let boot_area = SectorRange::new(0, base)?;
        Some(Self { total_sectors, boot_area, interfs, vault, journal })
    }

    /// The region an update layout occupies on a device.
    pub fn update_region(layout: &OtaLayout) -> SectorRange {
        // The layout is a set of fixed offsets, so the region it covers is the
        // span from its first metadata copy to the end of its last slot. The
        // layout's own `total_sectors` is the first sector *past* the region
        // rather than a count, so the count is the difference.
        let end = layout.total_sectors();
        let start = layout.meta_a_lba.min(end);
        SectorRange::new(start, end - start).unwrap_or(SectorRange { start: 0, end: 0 })
    }

    /// The first region of this device that `region` would overlap, if any.
    ///
    /// WHY the order: the boot area is reported first because a region that
    /// reaches into it is not merely misplaced, it would overwrite the image
    /// the device is running.
    pub fn conflict_with(&self, region: &SectorRange) -> Option<&'static str> {
        if region.end > self.total_sectors {
            return Some("the end of the device");
        }
        if self.boot_area.overlaps(region) { return Some("the boot area"); }
        if self.interfs.overlaps(region) { return Some("the filesystem region"); }
        if let Some(vault) = self.vault {
            if vault.overlaps(region) { return Some("the storage vault"); }
        }
        if self.journal.overlaps(region) { return Some("the persistent journal"); }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::filesystem::BLOCK_FS_BASE_LBA;

    /// The canonical phone data disk: 6 GiB.
    const SIX_GIB_SECTORS: u32 = 12_582_912;

    #[test]
    fn the_regions_of_the_canonical_data_disk_do_not_overlap() {
        let layout = DeviceLayout::canonical(SIX_GIB_SECTORS).expect("a layout for the canonical disk");
        assert!(!layout.boot_area.overlaps(&layout.interfs));
        assert!(!layout.boot_area.overlaps(&layout.journal));
        assert!(!layout.interfs.overlaps(&layout.journal));
        let vault = layout.vault.expect("a 6 GiB disk holds the vault");
        assert!(!layout.boot_area.overlaps(&vault));
        assert!(!layout.interfs.overlaps(&vault));
        assert!(!vault.overlaps(&layout.journal));
        // Every region stays inside the device.
        assert!(layout.journal.end <= layout.total_sectors);
        assert_eq!(layout.boot_area.start, 0);
        assert_eq!(layout.boot_area.end, BLOCK_FS_BASE_LBA);
    }

    #[test]
    fn the_update_region_cannot_share_the_data_disk() {
        let layout = DeviceLayout::canonical(SIX_GIB_SECTORS).expect("a layout for the canonical disk");
        let region = DeviceLayout::update_region(&OtaLayout::x86_phone_ota_region());
        // The update region starts inside the boot area of the data disk, so
        // placing it there would overwrite the running image.
        assert_eq!(layout.conflict_with(&region), Some("the boot area"));
        // And a region moved into the filesystem is refused as well.
        let inside_filesystem = SectorRange::new(BLOCK_FS_BASE_LBA + 16, 64).expect("a region inside the filesystem");
        assert_eq!(layout.conflict_with(&inside_filesystem), Some("the filesystem region"));
        // The journal tail is refused too.
        let inside_journal = SectorRange::new(SIX_GIB_SECTORS - 32, 32).expect("a region inside the journal");
        assert_eq!(layout.conflict_with(&inside_journal), Some("the persistent journal"));
    }

    #[test]
    fn the_update_region_is_a_region_of_its_own_device() {
        let ota = OtaLayout::x86_phone_ota_region();
        let region = DeviceLayout::update_region(&ota);
        assert_eq!(region.start, ota.meta_a_lba);
        assert_eq!(region.end, ota.slot_b_lba + 1 + ota.slot_payload_sectors);
        // The region starts a mebibyte into the disk, so the first sectors of
        // an update device -- where a partition table lives -- are never in
        // range of an update write.
        assert!(region.start >= 2048);
        // It cannot share the data disk: there the same offset is inside the
        // boot area, and the filesystem, the vault and the journal follow.
        let data = DeviceLayout::canonical(SIX_GIB_SECTORS).expect("a layout for the canonical disk");
        assert!(data.conflict_with(&region).is_some());
        // WHY THE SIZE IS ASSERTED: the platform's OTA geometry is 24 MiB per
        // slot, so the region is ~48 MiB of the disk. A region that fitted
        // inside the data disk's boot area would be a claim about a layout
        // nobody uses; this one is the geometry the host tool writes and the
        // guest reads, and it reaches past the boot area into the filesystem.
        assert_eq!(region.end - region.start, 100_356 - 2048);
        assert!(region.end > BLOCK_FS_BASE_LBA);
    }

    #[test]
    fn a_region_that_reaches_past_the_device_is_refused() {
        let layout = DeviceLayout::canonical(SIX_GIB_SECTORS).expect("a layout for the canonical disk");
        let past_the_end = SectorRange::new(SIX_GIB_SECTORS - 16, 64).expect("a region past the end");
        assert_eq!(layout.conflict_with(&past_the_end), Some("the end of the device"));
    }
}
