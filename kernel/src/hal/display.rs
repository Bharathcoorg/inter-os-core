// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Display and Scanout HAL Implementation
//!
//! Bridges the [`DisplayHal`] trait in `hal::traits` to [`KmsDisplayDriver`]
//! and [`DrmKmsController`] in `drivers::display` / `drivers::display_kms`,
//! enforcing truthful [`DriverKind`] provenance reporting.

use crate::drivers::display::{DisplayDriver, KmsDisplayDriver};
use crate::drivers::display_kms::DrmKmsController;
use crate::hal::traits::{DisplayHal, DriverKind};

/// [`DisplayHal`] adapter backed by [`DrmKmsController`] and [`KmsDisplayDriver`].
pub struct VirtualDisplayHal {
    controller: DrmKmsController,
    driver_kind: DriverKind,
}

impl VirtualDisplayHal {
    /// Creates a QEMU-virtualized display HAL with the given scanout dimensions.
    pub fn new_virtual_qemu(width: u32, height: u32) -> Self {
        Self::from_kms(DrmKmsController::new(width, height), DriverKind::VirtualQemu)
    }

    /// Creates a simulator-backed display HAL with the given scanout dimensions.
    pub fn new_simulator(width: u32, height: u32) -> Self {
        Self::from_kms(DrmKmsController::new(width, height), DriverKind::Simulator)
    }

    /// Creates an unattached display HAL with no display hardware present.
    pub fn new_absent() -> Self {
        Self::from_kms(DrmKmsController::new(0, 0), DriverKind::NotPresent)
    }

    fn from_kms(controller: DrmKmsController, driver_kind: DriverKind) -> Self {
        let kind = if controller.scanout_width == 0 || controller.scanout_height == 0 {
            DriverKind::NotPresent
        } else {
            driver_kind
        };
        Self {
            controller,
            driver_kind: kind,
        }
    }

    /// Returns a shared reference to the underlying [`DrmKmsController`].
    pub fn controller(&self) -> &DrmKmsController {
        &self.controller
    }

    /// Returns a mutable reference to the underlying [`DrmKmsController`].
    pub fn controller_mut(&mut self) -> &mut DrmKmsController {
        &mut self.controller
    }

    /// Returns the number of completed page flips recorded by the controller.
    pub fn flips_completed(&self) -> u64 {
        self.controller.page_flips_completed
    }
}

impl Default for VirtualDisplayHal {
    fn default() -> Self {
        Self::new_absent()
    }
}

impl DisplayHal for VirtualDisplayHal {
    fn driver_kind(&self) -> DriverKind {
        if self.controller.scanout_width == 0 || self.controller.scanout_height == 0 {
            DriverKind::NotPresent
        } else {
            self.driver_kind
        }
    }

    fn resolution(&self) -> (u32, u32) {
        if self.driver_kind() == DriverKind::NotPresent {
            return (0, 0);
        }
        (self.controller.scanout_width, self.controller.scanout_height)
    }

    fn flush_scanout(&mut self) -> Result<(), &'static str> {
        if self.driver_kind() == DriverKind::NotPresent {
            return Err("display hardware not present");
        }
        if !self.controller.powered {
            return Err("display is powered off");
        }
        let mut driver = KmsDisplayDriver::new(&mut self.controller);
        driver.composite_and_flip().map(|_| ())
    }
}

/// Lightweight [`DisplayHal`] for simple linear framebuffers without a full KMS controller.
pub struct SimpleFbDisplayHal {
    width: u32,
    height: u32,
    driver_kind: DriverKind,
    powered: bool,
    flush_count: u64,
}

impl SimpleFbDisplayHal {
    /// Creates a QEMU-virtualized simple-framebuffer display HAL.
    pub const fn new_virtual_qemu(width: u32, height: u32) -> Self {
        let kind = if width == 0 || height == 0 {
            DriverKind::NotPresent
        } else {
            DriverKind::VirtualQemu
        };
        Self {
            width,
            height,
            driver_kind: kind,
            powered: true,
            flush_count: 0,
        }
    }

    /// Creates a simulator-backed simple-framebuffer display HAL.
    pub const fn new_simulator(width: u32, height: u32) -> Self {
        let kind = if width == 0 || height == 0 {
            DriverKind::NotPresent
        } else {
            DriverKind::Simulator
        };
        Self {
            width,
            height,
            driver_kind: kind,
            powered: true,
            flush_count: 0,
        }
    }

    /// Creates an unattached simple-framebuffer display HAL.
    pub const fn new_absent() -> Self {
        Self {
            width: 0,
            height: 0,
            driver_kind: DriverKind::NotPresent,
            powered: false,
            flush_count: 0,
        }
    }

    /// Sets display power state.
    pub fn set_powered(&mut self, powered: bool) {
        self.powered = powered;
    }

    /// Returns the number of successful scanout flushes.
    pub fn flush_count(&self) -> u64 {
        self.flush_count
    }
}

impl Default for SimpleFbDisplayHal {
    fn default() -> Self {
        Self::new_absent()
    }
}

impl DisplayHal for SimpleFbDisplayHal {
    fn driver_kind(&self) -> DriverKind {
        if self.width == 0 || self.height == 0 {
            DriverKind::NotPresent
        } else {
            self.driver_kind
        }
    }

    fn resolution(&self) -> (u32, u32) {
        if self.driver_kind() == DriverKind::NotPresent {
            (0, 0)
        } else {
            (self.width, self.height)
        }
    }

    fn flush_scanout(&mut self) -> Result<(), &'static str> {
        if self.driver_kind() == DriverKind::NotPresent {
            return Err("display hardware not present");
        }
        if !self.powered {
            return Err("display is powered off");
        }
        self.flush_count = self.flush_count.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_display_reports_not_present_and_fails_flush() {
        let mut hal = VirtualDisplayHal::new_absent();
        assert_eq!(hal.driver_kind(), DriverKind::NotPresent);
        assert_eq!(hal.resolution(), (0, 0));
        assert!(hal.flush_scanout().is_err());
    }

    #[test]
    fn virtual_qemu_display_reports_resolution_and_flushes_kms() {
        let _guard = crate::framebuffer::PRESENT_TEST_LOCK.lock();
        let mut hal = VirtualDisplayHal::new_virtual_qemu(64, 64);
        assert_eq!(hal.driver_kind(), DriverKind::VirtualQemu);
        assert_eq!(hal.resolution(), (64, 64));
        assert_eq!(hal.flips_completed(), 0);

        assert!(hal.flush_scanout().is_ok());
        assert_eq!(hal.flips_completed(), 1);
    }

    #[test]
    fn simulator_display_rejects_powered_off_scanout() {
        let mut hal = SimpleFbDisplayHal::new_simulator(1080, 2400);
        assert_eq!(hal.driver_kind(), DriverKind::Simulator);
        assert_eq!(hal.resolution(), (1080, 2400));
        assert!(hal.flush_scanout().is_ok());
        assert_eq!(hal.flush_count(), 1);

        hal.set_powered(false);
        assert!(hal.flush_scanout().is_err());
        assert_eq!(hal.flush_count(), 1);
    }
}
