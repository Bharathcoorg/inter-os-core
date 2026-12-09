// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Radio & Baseband HAL Implementations (Bluetooth & Cellular Modem)
//!
//! Provides [`KernelBluetoothHal`] (implementing [`BluetoothHal`]) and
//! [`KernelModemHal`] (implementing [`ModemHal`]) with explicit [`DriverKind`]
//! provenance. Absent hardware fails closed, and simulator instances never
//! fabricate cellular network registration, call success, or physical silicon.

use crate::hal::traits::{BluetoothHal, DriverKind, ModemHal};

/// Maximum HCI command parameter payload length per Bluetooth Core Spec (1-byte length).
pub const MAX_HCI_PARAM_LEN: usize = 255;

/// Maximum AT command string length accepted by [`KernelModemHal`].
pub const MAX_AT_CMD_LEN: usize = 256;

/// [`BluetoothHal`] implementation with explicit absent/simulator provenance.
pub struct KernelBluetoothHal {
    driver_kind: DriverKind,
    ready: bool,
    last_opcode: Option<u16>,
    commands_sent: u64,
}

impl KernelBluetoothHal {
    /// Creates an unattached Bluetooth HAL with no controller hardware present.
    pub const fn new_absent() -> Self {
        Self {
            driver_kind: DriverKind::NotPresent,
            ready: false,
            last_opcode: None,
            commands_sent: 0,
        }
    }

    /// Creates a deterministic software-simulator Bluetooth HAL for testing.
    pub const fn new_simulator() -> Self {
        Self {
            driver_kind: DriverKind::Simulator,
            ready: true,
            last_opcode: None,
            commands_sent: 0,
        }
    }

    /// Returns the most recently accepted HCI command opcode, if any.
    pub const fn last_opcode(&self) -> Option<u16> {
        self.last_opcode
    }

    /// Returns the total count of accepted HCI commands.
    pub const fn commands_sent(&self) -> u64 {
        self.commands_sent
    }

    /// Updates readiness state for simulator instances; no-op when hardware is absent.
    pub fn set_ready(&mut self, ready: bool) {
        if self.driver_kind != DriverKind::NotPresent {
            self.ready = ready;
        }
    }
}

impl Default for KernelBluetoothHal {
    fn default() -> Self {
        Self::new_absent()
    }
}

impl BluetoothHal for KernelBluetoothHal {
    fn driver_kind(&self) -> DriverKind {
        self.driver_kind
    }

    fn is_ready(&self) -> bool {
        self.driver_kind != DriverKind::NotPresent && self.ready
    }

    fn send_hci_cmd(&mut self, opcode: u16, params: &[u8]) -> Result<(), &'static str> {
        if self.driver_kind == DriverKind::NotPresent {
            return Err("bluetooth hardware not present");
        }
        if !self.ready {
            return Err("bluetooth controller not ready");
        }
        if opcode == 0 {
            return Err("invalid bluetooth HCI opcode");
        }
        if params.len() > MAX_HCI_PARAM_LEN {
            return Err("bluetooth HCI parameters exceed 255-byte limit");
        }

        self.last_opcode = Some(opcode);
        self.commands_sent = self.commands_sent.saturating_add(1);
        Ok(())
    }
}

/// [`ModemHal`] implementation with explicit absent/simulator provenance.
pub struct KernelModemHal {
    driver_kind: DriverKind,
    commands_sent: u64,
}

impl KernelModemHal {
    /// Creates an unattached modem HAL with no cellular baseband hardware present.
    pub const fn new_absent() -> Self {
        Self {
            driver_kind: DriverKind::NotPresent,
            commands_sent: 0,
        }
    }

    /// Creates a deterministic software-simulator modem HAL for testing.
    ///
    /// Only basic `AT` and `ATI` identification queries are answered; cellular
    /// network registration, signal telemetry, SMS, and voice calls are never fabricated.
    pub const fn new_simulator() -> Self {
        Self {
            driver_kind: DriverKind::Simulator,
            commands_sent: 0,
        }
    }

    /// Returns the total count of accepted AT commands.
    pub const fn commands_sent(&self) -> u64 {
        self.commands_sent
    }
}

impl Default for KernelModemHal {
    fn default() -> Self {
        Self::new_absent()
    }
}

impl ModemHal for KernelModemHal {
    fn driver_kind(&self) -> DriverKind {
        self.driver_kind
    }

    fn send_at_command(&mut self, cmd: &str, resp_buf: &mut [u8]) -> Result<usize, &'static str> {
        if self.driver_kind == DriverKind::NotPresent {
            return Err("cellular baseband hardware not present");
        }

        let trimmed = cmd.trim_matches(|c: char| c.is_ascii_whitespace());
        if trimmed.is_empty() {
            return Err("empty AT command");
        }
        if trimmed.len() > MAX_AT_CMD_LEN {
            return Err("AT command exceeds maximum length");
        }
        if !trimmed.as_bytes()[..2.min(trimmed.len())].eq_ignore_ascii_case(b"AT") {
            return Err("invalid AT command prefix");
        }
        if resp_buf.is_empty() {
            return Err("AT response buffer is empty");
        }

        let response: &[u8] = if trimmed.eq_ignore_ascii_case("AT") {
            b"OK\r\n"
        } else if trimmed.eq_ignore_ascii_case("ATI") {
            b"InterOS-Modem-Sim 0.1 (no cellular radio)\r\nOK\r\n"
        } else {
            return Err("cellular baseband operation not supported in simulator");
        };

        if resp_buf.len() < response.len() {
            return Err("AT response buffer too small");
        }

        resp_buf[..response.len()].copy_from_slice(response);
        self.commands_sent = self.commands_sent.saturating_add(1);
        Ok(response.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_bluetooth_reports_not_present_and_fails_closed() {
        let mut bt = KernelBluetoothHal::new_absent();
        assert_eq!(bt.driver_kind(), DriverKind::NotPresent);
        assert!(!bt.is_ready());
        bt.set_ready(true);
        assert!(!bt.is_ready());
        assert_eq!(
            bt.send_hci_cmd(0x0C03, &[]),
            Err("bluetooth hardware not present")
        );
        assert_eq!(bt.commands_sent(), 0);
    }

    #[test]
    fn simulator_bluetooth_validates_opcode_and_param_bounds() {
        let mut bt = KernelBluetoothHal::new_simulator();
        assert_eq!(bt.driver_kind(), DriverKind::Simulator);
        assert!(bt.is_ready());

        assert_eq!(
            bt.send_hci_cmd(0x0000, &[]),
            Err("invalid bluetooth HCI opcode")
        );

        let oversized = [0u8; MAX_HCI_PARAM_LEN + 1];
        assert_eq!(
            bt.send_hci_cmd(0x0C03, &oversized),
            Err("bluetooth HCI parameters exceed 255-byte limit")
        );

        let max_params = [0x11u8; MAX_HCI_PARAM_LEN];
        bt.send_hci_cmd(0x0C03, &max_params)
            .expect("valid opcode and 255-byte params should succeed");
        assert_eq!(bt.last_opcode(), Some(0x0C03));
        assert_eq!(bt.commands_sent(), 1);

        bt.set_ready(false);
        assert!(!bt.is_ready());
        assert_eq!(
            bt.send_hci_cmd(0x0C03, &[]),
            Err("bluetooth controller not ready")
        );
    }

    #[test]
    fn absent_modem_reports_not_present_and_fails_closed() {
        let mut modem = KernelModemHal::new_absent();
        assert_eq!(modem.driver_kind(), DriverKind::NotPresent);
        let mut resp = [0u8; 64];
        assert_eq!(
            modem.send_at_command("AT", &mut resp),
            Err("cellular baseband hardware not present")
        );
        assert_eq!(modem.commands_sent(), 0);
    }

    #[test]
    fn simulator_modem_answers_at_and_ati_honestly_and_rejects_cellular_claims() {
        let mut modem = KernelModemHal::new_simulator();
        assert_eq!(modem.driver_kind(), DriverKind::Simulator);

        let mut resp = [0u8; 128];
        let len = modem
            .send_at_command("AT\r\n", &mut resp)
            .expect("AT should succeed");
        assert_eq!(&resp[..len], b"OK\r\n");

        let len = modem
            .send_at_command("ATI", &mut resp)
            .expect("ATI should succeed");
        let ati_str = core::str::from_utf8(&resp[..len]).unwrap();
        assert!(ati_str.contains("InterOS-Modem-Sim"));
        assert!(ati_str.contains("no cellular radio"));
        assert_eq!(modem.commands_sent(), 2);

        // Cellular network registration and calls must never be fabricated.
        assert_eq!(
            modem.send_at_command("AT+CREG?", &mut resp),
            Err("cellular baseband operation not supported in simulator")
        );
        assert_eq!(
            modem.send_at_command("ATD1234567;", &mut resp),
            Err("cellular baseband operation not supported in simulator")
        );

        // Invalid prefix, empty command, and small buffer checks.
        assert_eq!(modem.send_at_command("", &mut resp), Err("empty AT command"));
        assert_eq!(
            modem.send_at_command("FOO", &mut resp),
            Err("invalid AT command prefix")
        );
        let mut tiny = [0u8; 2];
        assert_eq!(
            modem.send_at_command("AT", &mut tiny),
            Err("AT response buffer too small")
        );
    }
}
