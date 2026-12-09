// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Capacitive Touch Input HAL Implementation (Goodix GT911)
//!
//! Bridges the `TouchInputHal` trait in `hal::traits` to the `GoodixGt911Driver`
//! over an `I2cBusAdapter`. Supports multi-touch frame decoding, slot tracking,
//! touch cancellation, and simulator-backed deterministic testing.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::drivers::touch_i2c::{
    BYTES_PER_POINT, GT911_I2C_ADDR_PRIMARY, GT911_REG_TOUCH_STATUS, GoodixGt911Driver,
    I2cBusAdapter, MemoryI2cAdapter,
};
use crate::hal::traits::{DriverKind, TouchInputHal};
use crate::input::touch::{MAX_TOUCH_SLOTS, TouchPhase, TouchPoint};

/// Goodix GT911 implementation of [`TouchInputHal`].
pub struct Gt911TouchHal<B: I2cBusAdapter + Send + Sync = MemoryI2cAdapter> {
    bus: B,
    driver: GoodixGt911Driver,
    i2c_addr: u8,
    driver_kind: DriverKind,
    initialized: bool,
    product_id: Option<[u8; 4]>,
    active_points: [Option<TouchPoint>; MAX_TOUCH_SLOTS],
    cancelled_slots: [bool; MAX_TOUCH_SLOTS],
    pending_points: VecDeque<TouchPoint>,
}

impl<B: I2cBusAdapter + Send + Sync> Gt911TouchHal<B> {
    /// Creates a new GT911 touch HAL wrapping the given I2C bus adapter.
    pub fn new(
        bus: B,
        driver_kind: DriverKind,
        i2c_addr: u8,
        touch_width: u32,
        touch_height: u32,
    ) -> Self {
        Self {
            bus,
            driver: GoodixGt911Driver::new(i2c_addr, touch_width, touch_height),
            i2c_addr,
            driver_kind,
            initialized: false,
            product_id: None,
            active_points: [None; MAX_TOUCH_SLOTS],
            cancelled_slots: [false; MAX_TOUCH_SLOTS],
            pending_points: VecDeque::new(),
        }
    }

    /// Probes the GT911 controller over I2C and records its product ID.
    pub fn init(&mut self) -> Result<[u8; 4], &'static str> {
        let id = self.driver.probe(&mut self.bus)?;
        self.product_id = Some(id);
        self.initialized = true;
        Ok(id)
    }

    /// Returns whether [`Self::init`] has succeeded.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns the probed 4-byte GT911 product ID, if initialized.
    pub fn product_id(&self) -> Option<[u8; 4]> {
        self.product_id
    }

    /// Returns a shared reference to the underlying I2C bus adapter.
    pub fn bus(&self) -> &B {
        &self.bus
    }

    /// Returns a mutable reference to the underlying I2C bus adapter.
    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    /// Returns the number of currently active touch contacts.
    pub fn active_touch_count(&self) -> usize {
        self.active_points.iter().filter(|p| p.is_some()).count()
    }

    /// Polls the GT911 status and point registers over I2C, clears the hardware
    /// ready flag, and returns all decoded multitouch events for this frame.
    pub fn poll_points(&mut self) -> Result<Vec<TouchPoint>, &'static str> {
        let mut status_buf = [0u8; 1];
        self.bus
            .read_reg16(self.i2c_addr, GT911_REG_TOUCH_STATUS, &mut status_buf)?;

        let status = status_buf[0];
        if (status & 0x80) == 0 {
            return Ok(Vec::new());
        }

        let touch_count = (status & 0x0F) as usize;
        let points_to_read = touch_count.min(MAX_TOUCH_SLOTS);
        let frame_len = 1 + (points_to_read * BYTES_PER_POINT);

        let mut frame_buf = [0u8; 1 + (MAX_TOUCH_SLOTS * BYTES_PER_POINT)];
        self.bus.read_reg16(
            self.i2c_addr,
            GT911_REG_TOUCH_STATUS,
            &mut frame_buf[..frame_len],
        )?;

        let zero_flag = [0u8; 1];
        self.bus
            .write_reg16(self.i2c_addr, GT911_REG_TOUCH_STATUS, &zero_flag)?;

        let decoded = self.driver.parse_frame(&frame_buf[..frame_len])?;
        let mut points = Vec::with_capacity(decoded.len());

        for pt in decoded {
            let slot = pt.slot as usize;
            if slot >= MAX_TOUCH_SLOTS {
                continue;
            }
            match pt.phase {
                TouchPhase::Down | TouchPhase::Move => {
                    self.cancelled_slots[slot] = false;
                    self.active_points[slot] = Some(pt);
                    points.push(pt);
                }
                TouchPhase::Up => {
                    self.active_points[slot] = None;
                    if self.cancelled_slots[slot] {
                        // Slot was already cancelled; suppress redundant Up transition.
                        self.cancelled_slots[slot] = false;
                    } else {
                        points.push(pt);
                    }
                }
                TouchPhase::Cancel => {
                    self.active_points[slot] = None;
                    self.cancelled_slots[slot] = false;
                    points.push(pt);
                }
            }
        }

        Ok(points)
    }

    /// Polls the GT911 controller and dispatches decoded multitouch events into
    /// the kernel input queue.
    pub fn poll_and_dispatch(&mut self) -> Result<usize, &'static str> {
        let points = self.poll_points()?;
        let count = points.len();
        if count > 0 {
            self.driver.dispatch_to_input_queue(&points);
        }
        Ok(count)
    }

    /// Cancels an active touch contact slot and queues a [`TouchPhase::Cancel`]
    /// event for subsequent [`TouchInputHal::poll_touch`] consumers.
    pub fn cancel_touch(&mut self, slot: u8) -> Option<TouchPoint> {
        let idx = slot as usize;
        if idx >= MAX_TOUCH_SLOTS {
            return None;
        }
        let active = self.active_points[idx].take()?;
        self.cancelled_slots[idx] = true;
        let cancelled = TouchPoint {
            slot: active.slot,
            x: active.x,
            y: active.y,
            pressure: 0,
            phase: TouchPhase::Cancel,
        };
        self.pending_points.push_back(cancelled);
        Some(cancelled)
    }

    /// Cancels all currently active touch contacts.
    pub fn cancel_all(&mut self) -> Vec<TouchPoint> {
        let mut cancelled = Vec::new();
        for slot in 0..MAX_TOUCH_SLOTS {
            if let Some(pt) = self.cancel_touch(slot as u8) {
                cancelled.push(pt);
            }
        }
        cancelled
    }
}

impl Gt911TouchHal<MemoryI2cAdapter> {
    /// Creates a simulator-backed GT911 touch HAL using [`MemoryI2cAdapter`].
    pub fn new_simulator(touch_width: u32, touch_height: u32) -> Self {
        Self::new(
            MemoryI2cAdapter::new(),
            DriverKind::Simulator,
            GT911_I2C_ADDR_PRIMARY,
            touch_width,
            touch_height,
        )
    }
}

impl Default for Gt911TouchHal<MemoryI2cAdapter> {
    fn default() -> Self {
        Self::new_simulator(1080, 2400)
    }
}

impl<B: I2cBusAdapter + Send + Sync> TouchInputHal for Gt911TouchHal<B> {
    fn driver_kind(&self) -> DriverKind {
        self.driver_kind
    }

    fn poll_touch(&mut self) -> Option<(u32, u32, bool)> {
        if self.pending_points.is_empty() {
            if let Ok(points) = self.poll_points() {
                for pt in points {
                    self.pending_points.push_back(pt);
                }
            }
        }

        self.pending_points.pop_front().map(|pt| {
            let pressed = matches!(pt.phase, TouchPhase::Down | TouchPhase::Move);
            (pt.x, pt.y, pressed)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_frame(contacts: &[(u8, u16, u16, u16)]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(1 + contacts.len() * BYTES_PER_POINT);
        frame.push(0x80 | (contacts.len() as u8 & 0x0F));
        for &(slot, x, y, size) in contacts {
            frame.push(slot);
            frame.extend_from_slice(&x.to_le_bytes());
            frame.extend_from_slice(&y.to_le_bytes());
            frame.extend_from_slice(&size.to_le_bytes());
            frame.push(0);
        }
        frame
    }

    #[test]
    fn simulator_driver_kind_and_init() {
        let mut hal = Gt911TouchHal::new_simulator(1080, 2400);
        assert_eq!(hal.driver_kind(), DriverKind::Simulator);
        assert!(!hal.is_initialized());

        let id = hal.init().expect("GT911 simulator probe should succeed");
        assert_eq!(&id, b"911\0");
        assert!(hal.is_initialized());
        assert_eq!(hal.product_id(), Some(*b"911\0"));
        assert_eq!(hal.poll_touch(), None);
    }

    #[test]
    fn touch_down_move_up_through_memory_i2c() {
        let mut hal = Gt911TouchHal::new_simulator(1080, 2400);
        hal.init().unwrap();

        // Down at (120, 340)
        hal.bus_mut()
            .set_touch_buffer(&encode_frame(&[(0, 120, 340, 48)]));
        assert_eq!(hal.poll_touch(), Some((120, 340, true)));
        assert_eq!(hal.active_touch_count(), 1);
        // Hardware ready flag was cleared, so polling again yields None.
        assert_eq!(hal.poll_touch(), None);

        // Move to (160, 380)
        hal.bus_mut()
            .set_touch_buffer(&encode_frame(&[(0, 160, 380, 52)]));
        assert_eq!(hal.poll_touch(), Some((160, 380, true)));
        assert_eq!(hal.active_touch_count(), 1);

        // Up (ready bit set, 0 active contacts)
        hal.bus_mut().set_touch_buffer(&[0x80]);
        assert_eq!(hal.poll_touch(), Some((160, 380, false)));
        assert_eq!(hal.active_touch_count(), 0);
    }

    #[test]
    fn multitouch_and_cancellation() {
        let mut hal = Gt911TouchHal::new_simulator(1080, 2400);
        hal.init().unwrap();

        // Two simultaneous fingers down in one GT911 frame.
        hal.bus_mut()
            .set_touch_buffer(&encode_frame(&[(0, 100, 200, 40), (1, 500, 600, 45)]));
        let pts = hal.poll_points().expect("multitouch poll should succeed");
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0].slot, 0);
        assert_eq!(pts[0].phase, TouchPhase::Down);
        assert_eq!(pts[1].slot, 1);
        assert_eq!(pts[1].phase, TouchPhase::Down);
        assert_eq!(hal.active_touch_count(), 2);

        // Cancel slot 0; poll_touch observes the cancellation as released (false).
        let cancelled = hal.cancel_touch(0).expect("slot 0 should be active");
        assert_eq!(cancelled.phase, TouchPhase::Cancel);
        assert_eq!(hal.active_touch_count(), 1);
        assert_eq!(hal.poll_touch(), Some((100, 200, false)));

        // Subsequent hardware release of all slots only emits Up for slot 1
        // (slot 0's redundant Up is suppressed).
        hal.bus_mut().set_touch_buffer(&[0x80]);
        let release_pts = hal.poll_points().expect("release poll should succeed");
        assert_eq!(release_pts.len(), 1);
        assert_eq!(release_pts[0].slot, 1);
        assert_eq!(release_pts[0].phase, TouchPhase::Up);
        assert_eq!(hal.active_touch_count(), 0);

        // Cancelling an inactive slot returns None; cancel_all on active slots works.
        assert_eq!(hal.cancel_touch(0), None);
        hal.bus_mut()
            .set_touch_buffer(&encode_frame(&[(0, 250, 350, 30)]));
        assert_eq!(hal.poll_points().unwrap().len(), 1);
        let all_cancelled = hal.cancel_all();
        assert_eq!(all_cancelled.len(), 1);
        assert_eq!(all_cancelled[0].phase, TouchPhase::Cancel);
        assert_eq!(hal.poll_touch(), Some((250, 350, false)));
    }
}
