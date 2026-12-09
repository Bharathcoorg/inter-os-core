// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Sensor Bus & IMU HAL Implementation
//!
//! Bridges the [`SensorHal`] trait in `hal::traits` to [`SensorManager`] in
//! `crate::sensor`, enforcing truthful [`DriverKind`] provenance reporting.

use crate::hal::traits::{DriverKind, SensorHal};
use crate::sensor::{SensorManager, SENSOR_MANAGER};

/// [`SensorHal`] adapter backed by [`SensorManager`].
pub struct KernelSensorHal {
    manager: Option<SensorManager>,
    driver_kind: DriverKind,
}

impl KernelSensorHal {
    /// Creates an unattached sensor HAL with no sensor hardware present.
    pub const fn new_absent() -> Self {
        Self {
            manager: None,
            driver_kind: DriverKind::NotPresent,
        }
    }

    /// Creates a simulator-backed sensor HAL with initialized IMU and ALS state.
    pub const fn new_simulator() -> Self {
        Self {
            manager: Some(SensorManager::new()),
            driver_kind: DriverKind::Simulator,
        }
    }

    /// Creates a QEMU-virtualized sensor HAL wrapping `manager`.
    pub const fn new_virtual_qemu(manager: SensorManager) -> Self {
        Self {
            manager: Some(manager),
            driver_kind: DriverKind::VirtualQemu,
        }
    }

    /// Probes the global [`SENSOR_MANAGER`] for physical sensor hardware,
    /// returning [`DriverKind::NotPresent`] when absent.
    pub fn probe_system_bus() -> Self {
        if SENSOR_MANAGER.lock().is_hardware_present() {
            Self::new_virtual_qemu(SensorManager::new())
        } else {
            Self::new_absent()
        }
    }

    /// Returns a shared reference to the underlying [`SensorManager`], if bound.
    pub fn manager(&self) -> Option<&SensorManager> {
        self.manager.as_ref()
    }

    /// Returns a mutable reference to the underlying [`SensorManager`], if bound.
    pub fn manager_mut(&mut self) -> Option<&mut SensorManager> {
        self.manager.as_mut()
    }
}

impl Default for KernelSensorHal {
    fn default() -> Self {
        Self::new_absent()
    }
}

impl SensorHal for KernelSensorHal {
    fn driver_kind(&self) -> DriverKind {
        if self.manager.is_none() {
            DriverKind::NotPresent
        } else {
            self.driver_kind
        }
    }

    fn sample_accelerometer(&mut self) -> Result<(i32, i32, i32), &'static str> {
        if self.driver_kind() == DriverKind::NotPresent {
            return Err("sensor hardware not present");
        }
        let mgr = self
            .manager
            .as_ref()
            .ok_or("sensor hardware not present")?;
        let (accel, _) = mgr.imu.sample();
        Ok((accel.x, accel.y, accel.z))
    }

    fn sample_ambient_lux(&mut self) -> Result<u32, &'static str> {
        if self.driver_kind() == DriverKind::NotPresent {
            return Err("sensor hardware not present");
        }
        let mgr = self
            .manager
            .as_ref()
            .ok_or("sensor hardware not present")?;
        Ok(mgr.light.reading_lux())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensor::Vector3D;

    #[test]
    fn absent_sensor_reports_not_present_and_fails_closed() {
        let mut hal = KernelSensorHal::new_absent();
        assert_eq!(hal.driver_kind(), DriverKind::NotPresent);
        assert_eq!(hal.sample_accelerometer(), Err("sensor hardware not present"));
        assert_eq!(hal.sample_ambient_lux(), Err("sensor hardware not present"));

        let mut probed = KernelSensorHal::probe_system_bus();
        assert_eq!(probed.driver_kind(), DriverKind::NotPresent);
        assert!(probed.sample_accelerometer().is_err());
        assert!(probed.sample_ambient_lux().is_err());
    }

    #[test]
    fn simulator_samples_imu_and_ambient_light() {
        let mut hal = KernelSensorHal::new_simulator();
        assert_eq!(hal.driver_kind(), DriverKind::Simulator);
        assert_eq!(hal.sample_accelerometer(), Ok((0, 980, 0)));
        assert_eq!(hal.sample_ambient_lux(), Ok(450));

        let mgr = hal.manager_mut().unwrap();
        mgr.imu.update_accel(Vector3D::new(-490, 0, 848));
        mgr.light.update(12_000);

        assert_eq!(hal.sample_accelerometer(), Ok((-490, 0, 848)));
        assert_eq!(hal.sample_ambient_lux(), Ok(12_000));
    }

    #[test]
    fn virtual_qemu_reports_virtual_kind() {
        let mut mgr = SensorManager::new();
        mgr.imu.update_accel(Vector3D::new(980, 0, 0));
        mgr.light.update(85);

        let mut hal = KernelSensorHal::new_virtual_qemu(mgr);
        assert_eq!(hal.driver_kind(), DriverKind::VirtualQemu);
        assert_eq!(hal.sample_accelerometer(), Ok((980, 0, 0)));
        assert_eq!(hal.sample_ambient_lux(), Ok(85));
    }
}
