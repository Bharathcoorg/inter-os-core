// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Mobile Capacitive Multi-Touch Digitizer Driver (Goodix GT911 / I2C Protocol)
//!
//! Standard mobile smartphone touch controller protocol over I2C bus.
//! Decodes up to 5 concurrent capacitive touch contacts, tracking IDs,
//! pressure readings, and touch contact areas directly into the microkernel's InputEventQueue.

use crate::input::touch::{TouchPhase, TouchPoint, MAX_TOUCH_SLOTS};
use alloc::vec::Vec;
use crate::input::{CoordinateSpace, CoordinateTransform, Point};

/// Standard Goodix GT911 I2C slave addresses (7-bit).
pub const GT911_I2C_ADDR_PRIMARY: u8 = 0x5D;
pub const GT911_I2C_ADDR_SECONDARY: u8 = 0x14;

/// Goodix GT911 Register Map (16-bit big-endian register addresses).
pub const GT911_REG_COMMAND: u16 = 0x8040;
pub const GT911_REG_CONFIG_VERSION: u16 = 0x8047;
pub const GT911_REG_PRODUCT_ID: u16 = 0x8140; // 4 bytes ASCII
pub const GT911_REG_TOUCH_STATUS: u16 = 0x814E; // Bit 7: ready, Bits 3-0: touch count
pub const GT911_REG_POINT1: u16 = 0x814F; // 8 bytes per touch point

/// Size in bytes of a single hardware touch point record in the I2C frame.
pub const BYTES_PER_POINT: usize = 8;
const GT911_MAX_CONTACTS: usize = 5;

/// Trait representing an I2C bus adapter for mobile peripheral communication.
pub trait I2cBusAdapter {
    /// Reads `len` bytes from a 16-bit register address of a 7-bit slave device.
    fn read_reg16(&mut self, addr: u8, reg: u16, buf: &mut [u8]) -> Result<(), &'static str>;
    /// Writes `len` bytes to a 16-bit register address of a 7-bit slave device.
    fn write_reg16(&mut self, addr: u8, reg: u16, data: &[u8]) -> Result<(), &'static str>;
}

/// Goodix GT911 Mobile Touchscreen Driver.
pub struct GoodixGt911Driver {
    i2c_addr: u8,
    active_slots: [bool; MAX_TOUCH_SLOTS],
    last_coords: [(u32, u32); MAX_TOUCH_SLOTS],
    touch_width: u32,
    touch_height: u32,
}

impl GoodixGt911Driver {
    pub fn new(i2c_addr: u8, touch_width: u32, touch_height: u32) -> Self {
        Self {
            i2c_addr,
            active_slots: [false; MAX_TOUCH_SLOTS],
            last_coords: [(0, 0); MAX_TOUCH_SLOTS],
            touch_width,
            touch_height,
        }
    }


    /// Verifies hardware communication and retrieves product identification.
    pub fn probe<B: I2cBusAdapter>(&self, bus: &mut B) -> Result<[u8; 4], &'static str> {
        let mut id = [0u8; 4];
        bus.read_reg16(self.i2c_addr, GT911_REG_PRODUCT_ID, &mut id)?;
        if &id == b"911\0" || &id == b"9110" || &id == b"9271" || &id == b"928\0" {
            Ok(id)
        } else {
            Err("GT911: Unrecognized product ID")
        }
    }

    /// Parses a raw touch frame buffer read from register `0x814E`.
    /// Decodes coordinates and updates internal slot state machine.
    pub fn parse_frame(&mut self, frame_data: &[u8]) -> Result<Vec<TouchPoint>, &'static str> {
        if frame_data.is_empty() {
            return Err("GT911: Empty touch frame buffer");
        }

        let status = frame_data[0];
        let is_ready = (status & 0x80) != 0;
        if !is_ready {
            return Ok(Vec::new()); // No new touch data ready
        }

        let touch_count = (status & 0x0F) as usize;
        if self.touch_width == 0 || self.touch_height == 0 {
            return Err("GT911: Invalid device geometry");
        }
        if touch_count > GT911_MAX_CONTACTS || frame_data.len() < 1 + touch_count * BYTES_PER_POINT {
            return Err("GT911: Invalid or truncated contact frame");
        }
        // Validate every record before changing any persistent contact state.
        let mut seen = [false; MAX_TOUCH_SLOTS];
        for i in 0..touch_count {
            let slot = frame_data[1 + i * BYTES_PER_POINT] as usize;
            if slot >= MAX_TOUCH_SLOTS || seen[slot] {
                return Err("GT911: Invalid or duplicate tracking ID");
            }
            seen[slot] = true;
        }
        let mut points = Vec::new();
        let mut current_frame_slots = [false; MAX_TOUCH_SLOTS];

        if touch_count > 0 {
            for i in 0..touch_count {
                let offset = 1 + (i * BYTES_PER_POINT);
                let slot = frame_data[offset] as usize;

                let raw_x = u16::from_le_bytes([frame_data[offset + 1], frame_data[offset + 2]]) as u32;
                let raw_y = u16::from_le_bytes([frame_data[offset + 3], frame_data[offset + 4]]) as u32;
                let raw_size = u16::from_le_bytes([frame_data[offset + 5], frame_data[offset + 6]]);

                // Clamp coordinates to screen dimensions
                let x = raw_x.min(self.touch_width.saturating_sub(1));
                let y = raw_y.min(self.touch_height.saturating_sub(1));
                let pressure = if raw_size > 0 { raw_size } else { 512 };

                let phase = if !self.active_slots[slot] {
                    TouchPhase::Down
                } else {
                    TouchPhase::Move
                };

                self.active_slots[slot] = true;
                self.last_coords[slot] = (x, y);
                current_frame_slots[slot] = true;

                points.push(TouchPoint {
                    slot: slot as u8,
                    x,
                    y,
                    pressure,
                    phase,
                });
            }
        }

        // Check for lifted fingers (slots active previously but missing in current frame)
        for slot in 0..MAX_TOUCH_SLOTS {
            if self.active_slots[slot] && !current_frame_slots[slot] {
                self.active_slots[slot] = false;
                let (last_x, last_y) = self.last_coords[slot];
                points.push(TouchPoint {
                    slot: slot as u8,
                    x: last_x,
                    y: last_y,
                    pressure: 0,
                    phase: TouchPhase::Up,
                });
            }
        }


        Ok(points)
    }

    fn logical_point(&self, pt: &TouchPoint) -> Option<TouchPoint> {
        let transform = CoordinateTransform::new(
            CoordinateSpace::DevicePhysical, CoordinateSpace::LogicalPortrait,
            self.touch_width, self.touch_height, 720, 1440,
        );
        let point = transform.map(Point { x: pt.x as i32, y: pt.y as i32 })?;
        Some(TouchPoint { x: point.x as u32, y: point.y as u32, ..*pt })
    }

    /// Convert physical coordinates once at the hardware boundary.
    pub fn dispatch_to_input_queue(&self, points: &[TouchPoint]) {
        for pt in points {
            if let Some(pt) = self.logical_point(pt) {
                crate::input::post_hardware_touch_event(pt.slot, pt.x, pt.y, pt.pressure, pt.phase);
            }
        }
    }

    /// Reads raw touch data directly from the physical I2C bus adapter, clears the
    /// hardware buffer ready flag, decodes multi-touch contacts, and dispatches them
    /// into the kernel's sovereign input subsystem.
    pub fn poll_and_dispatch<B: I2cBusAdapter>(&mut self, bus: &mut B) -> Result<usize, &'static str> {
        let points = self.read_contacts(bus)?;
        let count = points.len();
        self.dispatch_to_input_queue(&points);
        Ok(count)
    }

    fn read_contacts<B: I2cBusAdapter>(&mut self, bus: &mut B) -> Result<Vec<TouchPoint>, &'static str> {
        // 1. Read the touch status register (0x814E)
        let mut status_buf = [0u8; 1];
        bus.read_reg16(self.i2c_addr, GT911_REG_TOUCH_STATUS, &mut status_buf)?;

        let status = status_buf[0];
        let is_ready = (status & 0x80) != 0;
        if !is_ready {
            return Ok(Vec::new()); // Hardware frame not ready yet
        }

        let touch_count = (status & 0x0F) as usize;
        if touch_count > GT911_MAX_CONTACTS {
            bus.write_reg16(self.i2c_addr, GT911_REG_TOUCH_STATUS, &[0])?;
            return Err("GT911: Unsupported contact count");
        }
        let frame_len = 1 + touch_count * BYTES_PER_POINT;

        // 2. Read full touch status and coordinate frame from hardware
        let mut frame_buf = [0u8; 1 + (MAX_TOUCH_SLOTS * BYTES_PER_POINT)];
        bus.read_reg16(self.i2c_addr, GT911_REG_TOUCH_STATUS, &mut frame_buf[..frame_len])?;

        if frame_buf[0] & 0x8F != status & 0x8F {
            return Err("GT911: Contact frame changed during read");
        }

        // 3. Clear hardware ready flag (Write 0 to 0x814E as required by GT911 spec)
        let zero_flag = [0u8; 1];
        bus.write_reg16(self.i2c_addr, GT911_REG_TOUCH_STATUS, &zero_flag)?;

        // 4. Parse frame coordinates and track slots
        self.parse_frame(&frame_buf[..frame_len])
    }
}

/// In-memory I2C bus mock adapter used for deterministic hardware self-testing.
pub struct MemoryI2cAdapter {
    product_id: [u8; 4],
    touch_status_buffer: Vec<u8>,
}

impl MemoryI2cAdapter {
    pub fn new() -> Self {
        Self {
            product_id: *b"911\0",
            touch_status_buffer: Vec::new(),
        }
    }

    pub fn set_touch_buffer(&mut self, data: &[u8]) {
        self.touch_status_buffer = data.to_vec();
    }
}

impl I2cBusAdapter for MemoryI2cAdapter {
    fn read_reg16(&mut self, _addr: u8, reg: u16, buf: &mut [u8]) -> Result<(), &'static str> {
        match reg {
            GT911_REG_PRODUCT_ID => {
                let len = buf.len().min(4);
                buf[..len].copy_from_slice(&self.product_id[..len]);
                Ok(())
            }
            GT911_REG_TOUCH_STATUS => {
                if buf.len() > self.touch_status_buffer.len() {
                    return Err("MemoryI2c: Truncated touch frame");
                }
                let len = buf.len();
                buf.copy_from_slice(&self.touch_status_buffer[..len]);
                Ok(())
            }
            _ => Err("MemoryI2c: Unmapped register"),
        }
    }

    fn write_reg16(&mut self, _addr: u8, reg: u16, data: &[u8]) -> Result<(), &'static str> {
        if reg == GT911_REG_TOUCH_STATUS && !data.is_empty() && data[0] == 0 {
            // Host cleared touch buffer flag
            if !self.touch_status_buffer.is_empty() {
                self.touch_status_buffer[0] = 0; // Clear buffer ready bit
            }
            Ok(())
        } else {
            Ok(())
        }
    }
}

/// Exercise the mock I2C handshake and parser without injecting live UI input.
pub fn test_gt911_pipeline() {
    use crate::input::{TouchDigitizer, TouchGesture};
    let mut adapter = MemoryI2cAdapter::new();
    let mut driver = GoodixGt911Driver::new(GT911_I2C_ADDR_PRIMARY, 1080, 2400);
    assert_eq!(&driver.probe(&mut adapter).expect("Mock probe failed"), b"911\0");
    let mut down = [0u8; 1 + BYTES_PER_POINT];
    down[0] = 0x81;
    down[2..4].copy_from_slice(&540u16.to_le_bytes());
    down[4..6].copy_from_slice(&1200u16.to_le_bytes());
    adapter.set_touch_buffer(&down);
    let points = driver.read_contacts(&mut adapter).expect("Mock read failed");
    assert_eq!(points.len(), 1);
    assert_eq!(adapter.touch_status_buffer[0], 0);
    let pt = driver.logical_point(&points[0]).unwrap();
    assert_eq!((pt.x, pt.y, pt.phase), (360, 720, TouchPhase::Down));
    let mut digitizer = TouchDigitizer::new();
    assert_eq!(digitizer.update_touch(pt.slot, pt.x, pt.y, pt.pressure, pt.phase), None);

    // A malformed frame must not release an existing contact.
    assert!(driver.parse_frame(&[0x81]).is_err());
    let mut duplicate = [0u8; 1 + 2 * BYTES_PER_POINT];
    duplicate[0] = 0x82;
    assert!(driver.parse_frame(&duplicate).is_err());
    adapter.set_touch_buffer(&[0x80]);
    let released = driver.read_contacts(&mut adapter).expect("Mock release failed");
    assert_eq!(released.len(), 1);
    let pt = driver.logical_point(&released[0]).unwrap();
    assert_eq!(pt.phase, TouchPhase::Up);
    assert_eq!(digitizer.update_touch(pt.slot, pt.x, pt.y, pt.pressure, pt.phase),
        Some(TouchGesture::Tap { x: 360, y: 720 }));
    crate::serial_println!("[TEST] GT911 mock I2C handshake, contact validation and coordinate mapping passed.");
}

#[cfg(test)]
mod tests {
    #[test]
    fn mock_contact_pipeline() {
        super::test_gt911_pipeline();
    }
}
