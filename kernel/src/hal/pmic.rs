// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! PMIC & Battery Fuel Gauge HAL Implementation
//!
//! Bridges the [`PmicHal`] trait in `hal::traits` to [`PmicFuelGauge`] in
//! `drivers::pmic`, enforcing truthful [`DriverKind`] provenance reporting.

use crate::drivers::pmic::{ChargingState, PmicFuelGauge};
use crate::hal::traits::{DriverKind, PmicHal};

/// [`PmicHal`] adapter backed by [`PmicFuelGauge`].
pub struct FuelGaugePmicHal {
    fuel_gauge: PmicFuelGauge,
    present_kind: DriverKind,
}

impl FuelGaugePmicHal {
    /// Creates a new PMIC HAL wrapping the given [`PmicFuelGauge`].
    ///
    /// When `!fuel_gauge.is_hardware_present()`, [`PmicHal::driver_kind`]
    /// always reports [`DriverKind::NotPresent`] regardless of `present_kind`.
    pub const fn new(fuel_gauge: PmicFuelGauge, present_kind: DriverKind) -> Self {
        Self {
            fuel_gauge,
            present_kind,
        }
    }

    /// Creates an unattached PMIC HAL with no battery hardware present.
    pub const fn new_absent() -> Self {
        Self::new(PmicFuelGauge::new(), DriverKind::Simulator)
    }

    /// Creates a simulator-backed PMIC HAL initialized with explicit telemetry.
    pub fn new_simulator(
        voltage_mv: u32,
        soc_percent: u8,
        capacity_mah: u32,
        temperature_c: i8,
        charging_state: ChargingState,
    ) -> Self {
        let mut fuel_gauge = PmicFuelGauge::new();
        fuel_gauge.set_telemetry(
            voltage_mv,
            soc_percent,
            capacity_mah,
            temperature_c,
            charging_state,
        );
        Self::new(fuel_gauge, DriverKind::Simulator)
    }

    /// Creates a QEMU-virtualized PMIC HAL initialized with explicit telemetry.
    pub fn new_virtual_qemu(
        voltage_mv: u32,
        soc_percent: u8,
        capacity_mah: u32,
        temperature_c: i8,
        charging_state: ChargingState,
    ) -> Self {
        let mut fuel_gauge = PmicFuelGauge::new();
        fuel_gauge.set_telemetry(
            voltage_mv,
            soc_percent,
            capacity_mah,
            temperature_c,
            charging_state,
        );
        Self::new(fuel_gauge, DriverKind::VirtualQemu)
    }

    /// Returns a shared reference to the underlying [`PmicFuelGauge`].
    pub fn fuel_gauge(&self) -> &PmicFuelGauge {
        &self.fuel_gauge
    }

    /// Returns a mutable reference to the underlying [`PmicFuelGauge`].
    pub fn fuel_gauge_mut(&mut self) -> &mut PmicFuelGauge {
        &mut self.fuel_gauge
    }

    /// Advances the fuel gauge coulomb counter over `delta_hours`.
    pub fn update(&mut self, current_draw_ma: f32, delta_hours: f32) {
        self.fuel_gauge.update(current_draw_ma, delta_hours);
    }
}

impl Default for FuelGaugePmicHal {
    fn default() -> Self {
        Self::new_absent()
    }
}

impl PmicHal for FuelGaugePmicHal {
    fn driver_kind(&self) -> DriverKind {
        if !self.fuel_gauge.is_hardware_present() {
            DriverKind::NotPresent
        } else {
            self.present_kind
        }
    }

    fn battery_percentage(&self) -> u8 {
        if !self.fuel_gauge.is_hardware_present() {
            return 0;
        }
        self.fuel_gauge.telemetry.soc_percent.min(100)
    }

    fn temperature_millicelsius(&self) -> i32 {
        if !self.fuel_gauge.is_hardware_present() {
            return 0;
        }
        (self.fuel_gauge.telemetry.temperature_c as i32) * 1000
    }

    fn is_charging(&self) -> bool {
        if !self.fuel_gauge.is_hardware_present() {
            return false;
        }
        matches!(
            self.fuel_gauge.telemetry.charging_state,
            ChargingState::Charging
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_hardware_reports_not_present_and_honest_zeros() {
        let mut hal = FuelGaugePmicHal::new_absent();
        assert_eq!(hal.driver_kind(), DriverKind::NotPresent);
        assert_eq!(hal.battery_percentage(), 0);
        assert_eq!(hal.temperature_millicelsius(), 0);
        assert!(!hal.is_charging());

        // Updating an absent fuel gauge must not fabricate telemetry.
        hal.update(500.0, 0.5);
        assert_eq!(hal.driver_kind(), DriverKind::NotPresent);
        assert_eq!(hal.battery_percentage(), 0);
        assert_eq!(hal.temperature_millicelsius(), 0);
        assert!(!hal.is_charging());
    }

    #[test]
    fn simulator_reports_telemetry_and_coulomb_updates() {
        let mut hal =
            FuelGaugePmicHal::new_simulator(4050, 80, 3200, 27, ChargingState::Charging);
        assert_eq!(hal.driver_kind(), DriverKind::Simulator);
        assert_eq!(hal.battery_percentage(), 80);
        assert_eq!(hal.temperature_millicelsius(), 27_000);
        assert!(hal.is_charging());

        // Charge 400 mAh (10% of 4000 mAh capacity) -> 90%.
        hal.update(800.0, 0.5);
        assert_eq!(hal.battery_percentage(), 90);
        assert!(hal.is_charging());

        // Charge another 400 mAh -> reaches 100% and transitions to Full.
        hal.update(800.0, 0.5);
        assert_eq!(hal.battery_percentage(), 100);
        assert!(!hal.is_charging());
    }

    #[test]
    fn virtual_qemu_and_negative_temperature_work() {
        let hal = FuelGaugePmicHal::new_virtual_qemu(
            3700,
            42,
            1680,
            -5,
            ChargingState::Discharging,
        );
        assert_eq!(hal.driver_kind(), DriverKind::VirtualQemu);
        assert_eq!(hal.battery_percentage(), 42);
        assert_eq!(hal.temperature_millicelsius(), -5_000);
        assert!(!hal.is_charging());
    }
}
