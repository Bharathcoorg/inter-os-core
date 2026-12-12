// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Modern virtio over PCI Express.
//!
//! Implements the transport half of virtio 1.0: capability discovery, feature
//! negotiation, queue setup and notification. The device is discovered through
//! the PCI bus walk, never by a fixed address.
//!
//! Only the modern (non-legacy, non-transitional) interface is implemented,
//! because the transition-era 0x9F00 register layout has no capability chain and
//! would need a second code path.

use core::ptr::{read_volatile, write_volatile};

use crate::pcie::{PcieDevice, PcieEcam};

/// Virtio vendor ID.
pub const VIRTIO_VENDOR: u16 = 0x1AF4;

/// PCI command register.
const PCI_COMMAND: usize = 0x04;
const PCI_CAPABILITY_POINTER: usize = 0x34;
const PCI_STATUS_CAP_LIST: u32 = 1 << 4;

const VIRTIO_PCI_CAP_ID: u8 = 0x09;
/// Capability-specific identifiers inside a virtio vendor capability.
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_BAR: u8 = 2;
const VIRTIO_PCI_CAP_ISR_BAR: u8 = 3;
/// The device-specific configuration structure, which is read-only here.
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// Feature bits. Virtio 1.0 features start at bit 32.
const VIRTIO_F_VERSION_1: u32 = 32;
const VIRTIO_F_RING_INDIRECT_DESC: u32 = 28;
const VIRTIO_F_RING_EVENT_IDX: u32 = 29;

/// The virtio 1.0 common configuration structure, laid out as the device
/// presents it in PCI capability space.
#[repr(C)]
#[derive(Default)]
pub struct VirtioPciCommonCfg {
    pub device_feature_select: u32,
    pub device_feature: u32,
    pub driver_feature_select: u32,
    pub driver_feature: u32,
    pub msix_config: u16,
    pub num_queues: u16,
    pub device_status: u8,
    pub config_generation: u8,
    pub queue_select: u16,
    pub queue_size: u16,
    pub queue_msix_vector: u16,
    pub queue_enable: u16,
    pub queue_notify_off: u16,
    pub queue_desc: u64,
    pub queue_driver: u64,
    pub queue_device: u64,
}

impl VirtioPciCommonCfg {
    pub const STATUS_ACKNOWLEDGE: u8 = 1;
    pub const STATUS_DRIVER: u8 = 2;
    pub const STATUS_DRIVER_OK: u8 = 4;
    pub const STATUS_FEATURES_OK: u8 = 8;
    pub const STATUS_FAILED: u8 = 128;
}

/// A negotiated virtio-pci device.
pub struct VirtioPciDevice {
    pub device: PcieDevice,
    pub common_cfg: *mut VirtioPciCommonCfg,
    pub notify_off_multiplier: u32,
    pub notify_bar: u64,
    pub isr_bar: u64,
    pub features: u64,
    /// Device-specific configuration space, when the device publishes a
    /// capability for it. Read-only to this driver.
    pub device_cfg: *const u8,
}

impl VirtioPciDevice {
    /// Whether a device identifier is a virtio device.
    pub fn is_virtio(device: &PcieDevice) -> bool {
        device.vendor_id == VIRTIO_VENDOR
    }

    /// Negotiates with a device found on the bus.
    ///
    /// # Safety
    /// The ECAM window must be mapped and the capability chain must be walked
    /// only through vendor capability identifiers this driver understands.
    pub unsafe fn probe(ecam: &PcieEcam, device: PcieDevice) -> Option<Self> {
        if !Self::is_virtio(&device) {
            return None;
        }
        let (bus, dev, func) = device.address();

        // Memory space must be on before the device's own configuration is
        // reachable, and the capability list must be walked only while the
        // status bit says it is still valid.
        // Command and status share the dword at 0x04. Status itself is a 16-bit
        // register at 0x06, so it must be extracted from the dword rather than
        // read as an unaligned u32.
        let command_and_status = ecam.read32(bus, dev, func, PCI_COMMAND);
        let command = command_and_status & 0xFFFF;
        let status = (command_and_status >> 16) & 0xFFFF;
        let cap_ptr = ecam.read32(bus, dev, func, PCI_CAPABILITY_POINTER) & 0xFF;
        crate::kprintln!(
            "[VIRTIO] {:04x}:{:04x} status 0x{:04X} cap_ptr 0x{:02X}",
            device.vendor_id,
            device.device_id,
            status,
            cap_ptr
        );
        ecam.write32(bus, dev, func, PCI_COMMAND, command | (1 << 1) | (1 << 2));
        if status & PCI_STATUS_CAP_LIST == 0 {
            crate::kprintln!(
                "[VIRTIO] {:04x}:{:04x} reports no capability list.",
                device.vendor_id,
                device.device_id
            );
            return None;
        }

        let mut ptr = (ecam.read32(bus, dev, func, PCI_CAPABILITY_POINTER) & 0xFF) as u8;
        let mut common_cfg: Option<*mut u8> = None;
        let mut notify_bar: Option<u64> = None;
        let mut notify_mult: u32 = 4;
        let mut isr_bar: Option<u64> = None;
        let mut device_cfg: Option<*const u8> = None;
        // A malformed chain must terminate; refuse anything unreasonably long.
        for _ in 0..48 {
            if ptr == 0 || ptr == 0xFF {
                break;
            }
            let cap_id = ecam.read8(bus, dev, func, ptr as usize);
            let next = ecam.read8(bus, dev, func, ptr as usize + 1);
            let cap_len = ecam.read8(bus, dev, func, ptr as usize + 2);
            // The virtio-specific type byte sits immediately after the generic
            // capability header, at byte 3.
            let cfg_type = ecam.read8(bus, dev, func, ptr as usize + 3);
            match cap_id {
                VIRTIO_PCI_CAP_ID => {
                    match cfg_type {
                        VIRTIO_PCI_CAP_COMMON_CFG => {
                            let bar = ecam.read8(bus, dev, func, ptr as usize + 4);
                            let offset = ecam.read32(bus, dev, func, ptr as usize + 8) as u64;
                            let length = ecam.read32(bus, dev, func, ptr as usize + 12) as u64;
                            if let Some((base, bar_size)) = Self::map_bar(ecam, bus, dev, func, bar)
                            {
                                let min_len = core::mem::size_of::<VirtioPciCommonCfg>() as u64;
                                if length >= min_len
                                    && offset
                                        .checked_add(length)
                                        .map(|end| end <= bar_size)
                                        .unwrap_or(false)
                                {
                                    common_cfg = Some(base.wrapping_add(offset) as *mut u8);
                                }
                            }
                        }
                        VIRTIO_PCI_CAP_NOTIFY_BAR => {
                            let bar = ecam.read8(bus, dev, func, ptr as usize + 4);
                            let offset = ecam.read32(bus, dev, func, ptr as usize + 8) as u64;
                            let length = ecam.read32(bus, dev, func, ptr as usize + 12) as u64;
                            if let Some((base, bar_size)) = Self::map_bar(ecam, bus, dev, func, bar)
                            {
                                if offset
                                    .checked_add(length)
                                    .map(|end| end <= bar_size)
                                    .unwrap_or(false)
                                {
                                    notify_bar = Some(base.wrapping_add(offset));
                                    notify_mult = ecam.read32(bus, dev, func, ptr as usize + 16);
                                }
                            }
                        }
                        VIRTIO_PCI_CAP_ISR_BAR => {
                            let bar = ecam.read8(bus, dev, func, ptr as usize + 4);
                            let offset = ecam.read32(bus, dev, func, ptr as usize + 8) as u64;
                            let length = ecam.read32(bus, dev, func, ptr as usize + 12) as u64;
                            if let Some((base, bar_size)) = Self::map_bar(ecam, bus, dev, func, bar)
                            {
                                if offset
                                    .checked_add(length)
                                    .map(|end| end <= bar_size)
                                    .unwrap_or(false)
                                {
                                    isr_bar = Some(base.wrapping_add(offset));
                                }
                            }
                        }
                        VIRTIO_PCI_CAP_DEVICE_CFG => {
                            let bar = ecam.read8(bus, dev, func, ptr as usize + 4);
                            let offset = ecam.read32(bus, dev, func, ptr as usize + 8) as u64;
                            let length = ecam.read32(bus, dev, func, ptr as usize + 12) as u64;
                            if let Some((base, bar_size)) = Self::map_bar(ecam, bus, dev, func, bar)
                            {
                                if offset
                                    .checked_add(length)
                                    .map(|end| end <= bar_size)
                                    .unwrap_or(false)
                                {
                                    device_cfg = Some((base.wrapping_add(offset)) as *const u8);
                                }
                            }
                        }
                        _ => {}
                    }
                    let _ = cap_len;
                }
                _ => {}
            }
            if next == 0 || next == 0xFF {
                break;
            }
            ptr = next as u8;
        }

        let common_cfg = common_cfg?;
        let notify_bar = notify_bar?;

        let cfg = &mut *(common_cfg as *mut VirtioPciCommonCfg);

        // The device must offer virtio 1.0. A transitional device needs the
        // legacy register interface instead, which this driver does not claim.
        write_volatile(&mut cfg.device_feature_select, 1);
        let high_features = read_volatile(&mut cfg.device_feature);
        if high_features & (1 << (VIRTIO_F_VERSION_1 - 32)) == 0 {
            crate::kprintln!(
                "[VIRTIO] {:04x}:{:04x} did not offer virtio 1.0 (high features 0x{:08X}).",
                device.vendor_id,
                device.device_id,
                high_features
            );
            return None;
        }
        write_volatile(&mut cfg.device_feature_select, 0);
        let low_features = read_volatile(&mut cfg.device_feature);

        // Negotiate VIRTIO_F_VERSION_1 with standard direct split virtqueues
        // so modern QEMU PCI devices (GPU, Input, Net, Blk) initialise without
        // requiring optional ring extensions that some device backends omit.
        let _optional = low_features & ((1 << VIRTIO_F_RING_INDIRECT_DESC) | (1 << VIRTIO_F_RING_EVENT_IDX));
        write_volatile(&mut cfg.driver_feature_select, 0);
        write_volatile(&mut cfg.driver_feature, 0);
        write_volatile(&mut cfg.driver_feature_select, 1);
        write_volatile(&mut cfg.driver_feature, 1 << (VIRTIO_F_VERSION_1 - 32));

        Some(Self {
            device,
            common_cfg: common_cfg as *mut VirtioPciCommonCfg,
            notify_off_multiplier: notify_mult,
            notify_bar,
            isr_bar: isr_bar.unwrap_or(notify_bar),
            features: ((high_features as u64) << 32) | low_features as u64,
            device_cfg: device_cfg.unwrap_or(core::ptr::null()),
        })
    }

    /// Reads a little-endian 32-bit field from the device-specific
    /// configuration space.
    ///
    /// Returns `None` when the device published no configuration capability, so
    /// a caller cannot read a field that does not exist.
    ///
    /// # Safety
    /// `index` must be inside the device's configuration structure, and the BAR
    /// holding it must already be mapped.
    pub unsafe fn device_config_u32(&self, index: usize) -> Option<u32> {
        if self.device_cfg.is_null() {
            return None;
        }
        let bytes = core::slice::from_raw_parts(self.device_cfg.add(index * 4), 4);
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// True when the device exposes device-specific configuration space.
    pub fn has_device_config(&self) -> bool {
        !self.device_cfg.is_null()
    }

    /// The device's status byte as it currently reads back.
    ///
    /// After a completed handshake this is ACK | DRIVER | FEATURES_OK |
    /// DRIVER_OK, which is the only way to show the device really saw every
    /// step rather than merely that the writes did not fault.
    ///
    /// # Safety
    /// The common configuration structure must be mapped.
    pub unsafe fn device_status(&self) -> u8 {
        read_volatile(&(*self.common_cfg).device_status)
    }

    /// Maps a device BAR so its registers can be reached, and returns its
    /// address.
    ///
    /// The size and the address both come from [`PcieEcam::probe_bar`], the
    /// same probe the bus enumerator uses to decide where a BAR goes, so this
    /// path cannot disagree with the assignment that was written.
    ///
    /// The mapping is idempotent: if the bus enumerator already mapped the
    /// region, the blocks are left alone and this still succeeds. That matters
    /// because the enumerator refuses to let a coarse block shadow DRAM, and
    /// repeating that check here would fail for a region it placed on purpose.
    ///
    /// Returns `None` when the BAR is not implemented, decodes port I/O, or
    /// still holds no address. Driving the device anyway would be guessing at
    /// an address.
    ///
    /// # Safety
    /// The ECAM window must be mapped. The BAR is probed and restored, so the
    /// device is left as it was found.
    pub unsafe fn map_bar(
        ecam: &PcieEcam,
        bus: u16,
        device: u8,
        function: u8,
        bar: u8,
    ) -> Option<(u64, u64)> {
        let probe = ecam.probe_bar(bus, device, function, bar as usize);
        if !probe.is_memory || probe.size == 0 || probe.size > 1024 * 1024 * 1024 {
            return None;
        }
        let base = probe.address;
        if base == 0 {
            return None;
        }

        // Round outwards to a mapping granularity the MMU can represent.
        const GRANULE: u64 = 0x20_0000;
        let map_base = base & !(GRANULE - 1);
        let map_end = (base + probe.size + GRANULE - 1) & !(GRANULE - 1);

        // Normal memory must never be shadowed, so the platform RAM range is
        // refused. A block that is already mapped is left as it is.
        const PLATFORM_RAM_LO: u64 = 0x4000_0000;
        const PLATFORM_RAM_HI: u64 = 0x8000_0000;
        if !crate::mmu::ArmMmu::map_device_blocks(
            map_base,
            map_end - map_base,
            PLATFORM_RAM_LO,
            PLATFORM_RAM_HI,
        ) {
            return None;
        }
        Some((base, probe.size))
    }

    /// Number of queues the device implements.
    pub unsafe fn queue_count(&self) -> u16 {
        read_volatile(&(*self.common_cfg).num_queues)
    }

    /// Configures a split virtqueue between `begin_init()` and `finish_init()`.
    /// Returns `Some((negotiated_size, queue_notify_off))` on success.
    pub unsafe fn setup_queue(
        &self,
        queue_idx: u16,
        requested_size: u16,
        desc_paddr: u64,
        driver_paddr: u64,
        device_paddr: u64,
    ) -> Option<(u16, u16)> {
        let cfg = &mut *self.common_cfg;
        let num_queues = read_volatile(&cfg.num_queues);
        if queue_idx >= num_queues || requested_size == 0 {
            return None;
        }
        write_volatile(&mut cfg.queue_select, queue_idx);
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        let max_size = read_volatile(&cfg.queue_size);
        if max_size == 0 {
            return None;
        }
        let actual_size = requested_size.min(max_size);
        write_volatile(&mut cfg.queue_size, actual_size);
        write_volatile(&mut cfg.queue_msix_vector, 0xFFFF);
        write_volatile(&mut cfg.queue_desc, desc_paddr);
        write_volatile(&mut cfg.queue_driver, driver_paddr);
        write_volatile(&mut cfg.queue_device, device_paddr);
        let notify_off = read_volatile(&cfg.queue_notify_off);
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        write_volatile(&mut cfg.queue_enable, 1);
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        Some((actual_size, notify_off))
    }

    /// Notifies the device that new buffers are available in `queue_idx`.
    #[inline]
    pub unsafe fn notify_queue(&self, queue_idx: u16, queue_notify_off: u16) {
        let addr = self
            .notify_bar
            .wrapping_add((queue_notify_off as u64).saturating_mul(self.notify_off_multiplier as u64));
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        write_volatile(addr as *mut u16, queue_idx);
    }

    /// Performs the virtio 1.0 initialisation handshake (through FEATURES_OK).
    pub unsafe fn begin_init(&self) -> bool {
        let cfg = &mut *self.common_cfg;
        write_volatile(&mut cfg.device_status, 0);
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        core::arch::asm!("isb", options(nostack, preserves_flags));

        let mut expected = 0u8;
        for step in [
            VirtioPciCommonCfg::STATUS_ACKNOWLEDGE,
            VirtioPciCommonCfg::STATUS_DRIVER,
        ] {
            expected |= step;
            write_volatile(&mut cfg.device_status, expected);
            if read_volatile(&mut cfg.device_status) != expected {
                return false;
            }
        }

        // Write driver features after RESET -> ACK -> DRIVER per VirtIO 1.0 §3.1.1.
        write_volatile(&mut cfg.driver_feature_select, 0);
        write_volatile(&mut cfg.driver_feature, 0);
        write_volatile(&mut cfg.driver_feature_select, 1);
        write_volatile(&mut cfg.driver_feature, 1 << (VIRTIO_F_VERSION_1 - 32));
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));

        expected |= VirtioPciCommonCfg::STATUS_FEATURES_OK;
        write_volatile(&mut cfg.device_status, expected);
        read_volatile(&mut cfg.device_status) == expected
    }

    /// Declares the driver ready after the configuration space has settled.
    ///
    /// WHY the read-modify-write: `device_status` is cumulative. Writing the
    /// `DRIVER_OK` bit on its own would clear `ACKNOWLEDGE` and `FEATURES_OK`,
    /// and a device that sees its status go backwards treats the driver as gone
    /// and resets.
    pub unsafe fn finish_init(&self) {
        let cfg = &mut *self.common_cfg;
        // Configuration can change while the driver initialises; read until the
        // generation counter is stable.
        let generation = read_volatile(&mut cfg.config_generation);
        let mut attempts = 0;
        while read_volatile(&mut cfg.config_generation) != generation && attempts < 100 {
            attempts += 1;
        }
        let status = read_volatile(&mut cfg.device_status);
        write_volatile(
            &mut cfg.device_status,
            status | VirtioPciCommonCfg::STATUS_DRIVER_OK,
        );
    }
}

unsafe impl Send for VirtioPciDevice {}

pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt"
pub const VIRTIO_MMIO_DEVICE_GPU: u32 = 16;
pub const VIRTIO_MMIO_DEVICE_INPUT: u32 = 18;
pub const VIRTIO_PCI_DEVICE_INPUT: u16 = 0x1052;

const MMIO_MAGIC_VALUE: usize = 0x000;
const MMIO_VERSION: usize = 0x004;
const MMIO_DEVICE_ID: usize = 0x008;
const MMIO_VENDOR_ID: usize = 0x00C;
const MMIO_DEVICE_FEATURES: usize = 0x010;
const MMIO_DEVICE_FEATURES_SEL: usize = 0x014;
const MMIO_DRIVER_FEATURES: usize = 0x020;
const MMIO_DRIVER_FEATURES_SEL: usize = 0x024;
const MMIO_QUEUE_SEL: usize = 0x030;
const MMIO_QUEUE_NUM_MAX: usize = 0x034;
const MMIO_QUEUE_NUM: usize = 0x038;
const MMIO_QUEUE_READY: usize = 0x044;
const MMIO_QUEUE_NOTIFY: usize = 0x050;
const MMIO_STATUS: usize = 0x070;
const MMIO_QUEUE_DESC_LOW: usize = 0x080;
const MMIO_QUEUE_DESC_HIGH: usize = 0x084;
const MMIO_QUEUE_DRIVER_LOW: usize = 0x090;
const MMIO_QUEUE_DRIVER_HIGH: usize = 0x094;
const MMIO_QUEUE_DEVICE_LOW: usize = 0x0A0;
const MMIO_QUEUE_DEVICE_HIGH: usize = 0x0A4;

/// VirtIO 1.0 modern MMIO transport (version == 2), discovered via DTB `virtio,mmio`.
pub struct VirtioMmioDevice {
    pub base: usize,
    pub device_id: u32,
    pub vendor_id: u32,
    pub features: u64,
}

impl VirtioMmioDevice {
    #[inline]
    unsafe fn r32(&self, off: usize) -> u32 {
        read_volatile((self.base + off) as *const u32)
    }

    #[inline]
    unsafe fn w32(&self, off: usize, val: u32) {
        write_volatile((self.base + off) as *mut u32, val);
    }

    /// Probes a DTB-declared `virtio,mmio` slot; rejects legacy v1 or empty slots.
    pub unsafe fn probe(base: u64) -> Option<Self> {
        if base == 0 {
            return None;
        }
        crate::mmu::ArmMmu::ensure_mapped(base, 4096);
        let b = base as usize;
        let magic = read_volatile((b + MMIO_MAGIC_VALUE) as *const u32);
        let version = read_volatile((b + MMIO_VERSION) as *const u32);
        let device_id = read_volatile((b + MMIO_DEVICE_ID) as *const u32);
        let vendor_id = read_volatile((b + MMIO_VENDOR_ID) as *const u32);
        if magic != VIRTIO_MMIO_MAGIC || version != 2 || device_id == 0 {
            return None;
        }
        write_volatile((b + MMIO_DEVICE_FEATURES_SEL) as *mut u32, 1);
        let hi = read_volatile((b + MMIO_DEVICE_FEATURES) as *const u32);
        if hi & (1 << (VIRTIO_F_VERSION_1 - 32)) == 0 {
            return None;
        }
        write_volatile((b + MMIO_DEVICE_FEATURES_SEL) as *mut u32, 0);
        let lo = read_volatile((b + MMIO_DEVICE_FEATURES) as *const u32);
        Some(Self {
            base: b,
            device_id,
            vendor_id,
            features: ((hi as u64) << 32) | lo as u64,
        })
    }

    pub unsafe fn begin_init(&self) -> bool {
        self.w32(MMIO_STATUS, 0);
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("dsb sy; isb", options(nostack, preserves_flags));

        let mut expected = VirtioPciCommonCfg::STATUS_ACKNOWLEDGE as u32;
        self.w32(MMIO_STATUS, expected);
        if self.r32(MMIO_STATUS) != expected {
            return false;
        }
        expected |= VirtioPciCommonCfg::STATUS_DRIVER as u32;
        self.w32(MMIO_STATUS, expected);
        if self.r32(MMIO_STATUS) != expected {
            return false;
        }
        self.w32(MMIO_DRIVER_FEATURES_SEL, 0);
        self.w32(MMIO_DRIVER_FEATURES, 0);
        self.w32(MMIO_DRIVER_FEATURES_SEL, 1);
        self.w32(MMIO_DRIVER_FEATURES, 1 << (VIRTIO_F_VERSION_1 - 32));
        expected |= VirtioPciCommonCfg::STATUS_FEATURES_OK as u32;
        self.w32(MMIO_STATUS, expected);
        self.r32(MMIO_STATUS) == expected
    }

    pub unsafe fn setup_queue(
        &self,
        queue_idx: u16,
        requested_size: u16,
        desc_paddr: u64,
        driver_paddr: u64,
        device_paddr: u64,
    ) -> bool {
        self.w32(MMIO_QUEUE_SEL, queue_idx as u32);
        let max_size = self.r32(MMIO_QUEUE_NUM_MAX);
        if max_size == 0 || requested_size == 0 {
            return false;
        }
        let actual = (requested_size as u32).min(max_size);
        self.w32(MMIO_QUEUE_NUM, actual);
        self.w32(MMIO_QUEUE_DESC_LOW, desc_paddr as u32);
        self.w32(MMIO_QUEUE_DESC_HIGH, (desc_paddr >> 32) as u32);
        self.w32(MMIO_QUEUE_DRIVER_LOW, driver_paddr as u32);
        self.w32(MMIO_QUEUE_DRIVER_HIGH, (driver_paddr >> 32) as u32);
        self.w32(MMIO_QUEUE_DEVICE_LOW, device_paddr as u32);
        self.w32(MMIO_QUEUE_DEVICE_HIGH, (device_paddr >> 32) as u32);
        self.w32(MMIO_QUEUE_READY, 1);
        true
    }

    #[inline]
    pub unsafe fn notify_queue(&self, queue_idx: u16) {
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
        self.w32(MMIO_QUEUE_NOTIFY, queue_idx as u32);
    }

    pub unsafe fn finish_init(&self) {
        let st = self.r32(MMIO_STATUS);
        self.w32(MMIO_STATUS, st | (VirtioPciCommonCfg::STATUS_DRIVER_OK as u32));
    }
}

// -----------------------------------------------------------------------------
// VirtIO-Input (PCI 0x1AF4:0x1052 / MMIO Device 18) Tablet & Keyboard Consumer
// -----------------------------------------------------------------------------

const INPUT_Q_SIZE: usize = 32;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputVirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct InputVirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; INPUT_Q_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputVirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct InputVirtqUsed {
    flags: u16,
    idx: u16,
    ring: [InputVirtqUsedElem; INPUT_Q_SIZE],
    avail_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioInputEvent {
    ev_type: u16,
    code: u16,
    value: u32,
}

#[repr(C, align(4096))]
struct InputQueueDma {
    desc: [InputVirtqDesc; INPUT_Q_SIZE],
    avail: InputVirtqAvail,
    _pad: [u8; 4096 - (INPUT_Q_SIZE * 16 + 6 + INPUT_Q_SIZE * 2)],
    used: InputVirtqUsed,
    events: [VirtioInputEvent; INPUT_Q_SIZE],
}

static mut INPUT_DMA: [InputQueueDma; 2] = [
    InputQueueDma {
        desc: [InputVirtqDesc {
            addr: 0,
            len: 0,
            flags: 0,
            next: 0,
        }; INPUT_Q_SIZE],
        avail: InputVirtqAvail {
            flags: 0,
            idx: 0,
            ring: [0; INPUT_Q_SIZE],
            used_event: 0,
        },
        _pad: [0; 4096 - (INPUT_Q_SIZE * 16 + 6 + INPUT_Q_SIZE * 2)],
        used: InputVirtqUsed {
            flags: 0,
            idx: 0,
            ring: [InputVirtqUsedElem { id: 0, len: 0 }; INPUT_Q_SIZE],
            avail_event: 0,
        },
        events: [VirtioInputEvent {
            ev_type: 0,
            code: 0,
            value: 0,
        }; INPUT_Q_SIZE],
    },
    InputQueueDma {
        desc: [InputVirtqDesc {
            addr: 0,
            len: 0,
            flags: 0,
            next: 0,
        }; INPUT_Q_SIZE],
        avail: InputVirtqAvail {
            flags: 0,
            idx: 0,
            ring: [0; INPUT_Q_SIZE],
            used_event: 0,
        },
        _pad: [0; 4096 - (INPUT_Q_SIZE * 16 + 6 + INPUT_Q_SIZE * 2)],
        used: InputVirtqUsed {
            flags: 0,
            idx: 0,
            ring: [InputVirtqUsedElem { id: 0, len: 0 }; INPUT_Q_SIZE],
            avail_event: 0,
        },
        events: [VirtioInputEvent {
            ev_type: 0,
            code: 0,
            value: 0,
        }; INPUT_Q_SIZE],
    },
];

enum InputTransport {
    Pci { dev: VirtioPciDevice, notify_off: u16 },
    Mmio { dev: VirtioMmioDevice },
}

struct VirtioInputSlot {
    transport: InputTransport,
    avail_idx: u16,
    last_used_idx: u16,
    abs_x: u32,
    abs_y: u32,
    touch_down: bool,
    touch_moved: bool,
    shift_held: bool,
}

unsafe impl Send for VirtioInputSlot {}

static VIRTIO_INPUTS: spin::Mutex<[Option<VirtioInputSlot>; 2]> =
    spin::Mutex::new([None, None]);

fn prepare_input_ring(slot_idx: usize) {
    unsafe {
        let dma = &mut core::ptr::addr_of_mut!(INPUT_DMA).as_mut().unwrap()[slot_idx];
        core::ptr::write_bytes(dma, 0, 1);
        for i in 0..INPUT_Q_SIZE {
            dma.desc[i] = InputVirtqDesc {
                addr: core::ptr::addr_of!(dma.events[i]) as u64,
                len: core::mem::size_of::<VirtioInputEvent>() as u32,
                flags: 2, // VIRTQ_DESC_F_WRITE
                next: 0,
            };
            dma.avail.ring[i] = i as u16;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        dma.avail.idx = INPUT_Q_SIZE as u16;
    }
}

/// Initializes a VirtIO-Input PCI device (`0x1AF4:0x1052`).
pub fn init_pci_input(dev: VirtioPciDevice) -> bool {
    let mut guard = VIRTIO_INPUTS.lock();
    let Some(slot_idx) = guard.iter().position(|s| s.is_none()) else {
        return false;
    };
    unsafe {
        if !dev.begin_init() {
            return false;
        }
        prepare_input_ring(slot_idx);
        let dma = &core::ptr::addr_of!(INPUT_DMA).as_ref().unwrap()[slot_idx];
        let desc_paddr = core::ptr::addr_of!(dma.desc) as u64;
        let driver_paddr = core::ptr::addr_of!(dma.avail) as u64;
        let device_paddr = core::ptr::addr_of!(dma.used) as u64;
        let Some((_sz, notify_off)) =
            dev.setup_queue(0, INPUT_Q_SIZE as u16, desc_paddr, driver_paddr, device_paddr)
        else {
            return false;
        };
        dev.finish_init();
        dev.notify_queue(0, notify_off);
        guard[slot_idx] = Some(VirtioInputSlot {
            transport: InputTransport::Pci { dev, notify_off },
            avail_idx: INPUT_Q_SIZE as u16,
            last_used_idx: 0,
            abs_x: 360,
            abs_y: 720,
            touch_down: false,
            touch_moved: false,
            shift_held: false,
        });
    }
    crate::kprintln!(
        "[OK] Input: VirtIO-Input PCI bound on eventq slot {}.",
        slot_idx
    );
    true
}

/// Initializes a VirtIO-Input MMIO v2 device (`device_id == 18`).
pub fn init_mmio_input(dev: VirtioMmioDevice) -> bool {
    if dev.device_id != VIRTIO_MMIO_DEVICE_INPUT {
        return false;
    }
    let mut guard = VIRTIO_INPUTS.lock();
    let Some(slot_idx) = guard.iter().position(|s| s.is_none()) else {
        return false;
    };
    unsafe {
        if !dev.begin_init() {
            return false;
        }
        prepare_input_ring(slot_idx);
        let dma = &core::ptr::addr_of!(INPUT_DMA).as_ref().unwrap()[slot_idx];
        let desc_paddr = core::ptr::addr_of!(dma.desc) as u64;
        let driver_paddr = core::ptr::addr_of!(dma.avail) as u64;
        let device_paddr = core::ptr::addr_of!(dma.used) as u64;
        if !dev.setup_queue(0, INPUT_Q_SIZE as u16, desc_paddr, driver_paddr, device_paddr) {
            return false;
        }
        dev.finish_init();
        dev.notify_queue(0);
        guard[slot_idx] = Some(VirtioInputSlot {
            transport: InputTransport::Mmio { dev },
            avail_idx: INPUT_Q_SIZE as u16,
            last_used_idx: 0,
            abs_x: 360,
            abs_y: 720,
            touch_down: false,
            touch_moved: false,
            shift_held: false,
        });
    }
    crate::kprintln!(
        "[OK] Input: VirtIO-Input MMIO bound on eventq slot {}.",
        slot_idx
    );
    true
}

fn evdev_code_to_char(code: u16, shift: bool) -> Option<u32> {
    match code {
        1 => Some(0x1B), // ESC
        14 => Some(0x08), // BACKSPACE
        15 => Some(b'\t' as u32),
        28 => Some(b'\n' as u32),
        57 => Some(b' ' as u32),
        2..=11 => {
            let unshifted = b"1234567890";
            let shifted = b"!@#$%^&*()";
            let idx = (code - 2) as usize;
            Some(if shift { shifted[idx] } else { unshifted[idx] } as u32)
        }
        12 => Some(if shift { b'_' } else { b'-' } as u32),
        13 => Some(if shift { b'+' } else { b'=' } as u32),
        16..=25 => {
            let row = b"qwertyuiop";
            let c = row[(code - 16) as usize];
            Some((if shift { c.to_ascii_uppercase() } else { c }) as u32)
        }
        30..=38 => {
            let row = b"asdfghjkl";
            let c = row[(code - 30) as usize];
            Some((if shift { c.to_ascii_uppercase() } else { c }) as u32)
        }
        44..=50 => {
            let row = b"zxcvbnm";
            let c = row[(code - 44) as usize];
            Some((if shift { c.to_ascii_uppercase() } else { c }) as u32)
        }
        51 => Some(if shift { b'<' } else { b',' } as u32),
        52 => Some(if shift { b'>' } else { b'.' } as u32),
        53 => Some(if shift { b'?' } else { b'/' } as u32),
        102 => Some(0x10004), // KEY_HOME
        103 => Some(0x10000), // KEY_UP
        108 => Some(0x10001), // KEY_DOWN
        105 => Some(0x10002), // KEY_LEFT
        106 => Some(0x10003), // KEY_RIGHT
        _ => None,
    }
}

/// Drains pending VirtIO-Input events and forwards touch/keyboard events into `input_queue`.
pub fn poll_virtio_input() {
    let Some(mut guard) = VIRTIO_INPUTS.try_lock() else {
        return;
    };
    let (fb_w, fb_h) = crate::display::framebuffer_dimensions();
    let fb_w = fb_w.max(1);
    let fb_h = fb_h.max(1);

    for slot_idx in 0..2 {
        let Some(slot) = guard[slot_idx].as_mut() else {
            continue;
        };
        unsafe {
            let dma = &mut core::ptr::addr_of_mut!(INPUT_DMA).as_mut().unwrap()[slot_idx];
            let mut reposted = false;
            loop {
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                let used_idx = read_volatile(&dma.used.idx);
                if used_idx == slot.last_used_idx {
                    break;
                }
                let u_slot = (slot.last_used_idx as usize) % INPUT_Q_SIZE;
                let desc_id = read_volatile(&dma.used.ring[u_slot].id) as usize % INPUT_Q_SIZE;
                let ev = read_volatile(&dma.events[desc_id]);
                slot.last_used_idx = slot.last_used_idx.wrapping_add(1);

                match ev.ev_type {
                    3 => {
                        // EV_ABS (0..=32767)
                        if ev.code == 0 {
                            slot.abs_x = ((ev.value as u64 * fb_w as u64) / 32768)
                                .min((fb_w - 1) as u64) as u32;
                            slot.touch_moved = true;
                        } else if ev.code == 1 {
                            slot.abs_y = ((ev.value as u64 * fb_h as u64) / 32768)
                                .min((fb_h - 1) as u64) as u32;
                            slot.touch_moved = true;
                        }
                    }
                    1 => {
                        // EV_KEY
                        if ev.code == 42 || ev.code == 54 {
                            slot.shift_held = ev.value != 0;
                        } else if ev.code == 0x110 || ev.code == 0x14A {
                            let down = ev.value != 0;
                            if down && !slot.touch_down {
                                slot.touch_down = true;
                                slot.touch_moved = false;
                                crate::input_queue::post_touch(slot.abs_x, slot.abs_y);
                            } else if !down {
                                slot.touch_down = false;
                            }
                        } else if ev.value != 0 {
                            if let Some(ch) = evdev_code_to_char(ev.code, slot.shift_held) {
                                crate::input_queue::post_key(
                                    ch,
                                    true,
                                    if slot.shift_held { 1 } else { 0 },
                                );
                            }
                        }
                    }
                    0 => {
                        // EV_SYN
                        if ev.code == 0 && slot.touch_down && slot.touch_moved {
                            slot.touch_moved = false;
                            crate::input_queue::post_touch(slot.abs_x, slot.abs_y);
                        }
                    }
                    _ => {}
                }

                let a_slot = (slot.avail_idx as usize) % INPUT_Q_SIZE;
                write_volatile(&mut dma.avail.ring[a_slot], desc_id as u16);
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                slot.avail_idx = slot.avail_idx.wrapping_add(1);
                write_volatile(&mut dma.avail.idx, slot.avail_idx);
                reposted = true;
            }
            if reposted {
                match &slot.transport {
                    InputTransport::Pci { dev, notify_off } => dev.notify_queue(0, *notify_off),
                    InputTransport::Mmio { dev } => dev.notify_queue(0),
                }
            }
        }
    }
}
