// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Network Adapter HAL Implementation
//!
//! Bridges the [`NetworkHal`] trait in `hal::traits` to [`NetworkDeviceManager`]
//! in `net::device`, enforcing bounded MTU/frame validation and truthful
//! [`DriverKind`] provenance reporting.

use crate::hal::traits::{DriverKind, NetworkHal};
use crate::net::device::{NetError, NetworkDeviceManager, MAX_PACKET_SIZE};

const ETHERNET_HEADER_LEN: usize = 14;

fn map_net_error(err: NetError) -> &'static str {
    match err {
        NetError::BufferTooSmall => "network buffer too small",
        NetError::TransmitFailed => "network transmit failed",
        NetError::NoPacketAvailable => "no network packet available",
        NetError::QueueFull => "network transmit queue full",
        NetError::DeviceDown => "network device link is down",
        NetError::CapabilityDenied => "network capability denied",
        NetError::InvalidPort => "invalid network port",
        NetError::InvalidPacket => "invalid network packet",
        NetError::PortInUse => "network port in use",
        NetError::NotReady => "network device not ready",
    }
}

/// [`NetworkHal`] adapter backed by [`NetworkDeviceManager`].
pub struct KernelNetworkHal {
    manager: Option<NetworkDeviceManager>,
    driver_kind: DriverKind,
}

impl KernelNetworkHal {
    /// Creates an unattached network HAL with no network hardware present.
    pub const fn new_absent() -> Self {
        Self {
            manager: None,
            driver_kind: DriverKind::NotPresent,
        }
    }

    /// Creates a simulator-backed network HAL using the in-kernel loopback device.
    pub const fn new_simulator() -> Self {
        Self {
            manager: Some(NetworkDeviceManager::new_loopback()),
            driver_kind: DriverKind::Simulator,
        }
    }

    /// Creates a QEMU-virtualized network HAL wrapping `manager`.
    pub const fn new_virtual_qemu(manager: NetworkDeviceManager) -> Self {
        Self {
            manager: Some(manager),
            driver_kind: DriverKind::VirtualQemu,
        }
    }

    /// Returns a shared reference to the underlying [`NetworkDeviceManager`], if bound.
    pub fn manager(&self) -> Option<&NetworkDeviceManager> {
        self.manager.as_ref()
    }

    /// Returns a mutable reference to the underlying [`NetworkDeviceManager`], if bound.
    pub fn manager_mut(&mut self) -> Option<&mut NetworkDeviceManager> {
        self.manager.as_mut()
    }

    /// Returns the maximum permitted Ethernet frame length in bytes for this adapter.
    pub fn max_frame_len(&self) -> usize {
        match &self.manager {
            Some(mgr) => (mgr.info().mtu as usize)
                .saturating_add(ETHERNET_HEADER_LEN)
                .min(MAX_PACKET_SIZE),
            None => 0,
        }
    }
}

impl Default for KernelNetworkHal {
    fn default() -> Self {
        Self::new_absent()
    }
}

impl NetworkHal for KernelNetworkHal {
    fn driver_kind(&self) -> DriverKind {
        if self.manager.is_none() {
            DriverKind::NotPresent
        } else {
            self.driver_kind
        }
    }

    fn mac_address(&self) -> [u8; 6] {
        match &self.manager {
            Some(mgr) => mgr.info().mac.0,
            None => [0u8; 6],
        }
    }

    fn transmit(&mut self, packet: &[u8]) -> Result<(), &'static str> {
        if self.driver_kind() == DriverKind::NotPresent {
            return Err("network hardware not present");
        }
        if packet.is_empty() {
            return Err("empty network frame");
        }
        let max_len = self.max_frame_len();
        if packet.len() > max_len {
            return Err("network frame exceeds MTU");
        }

        let mgr = self
            .manager
            .as_mut()
            .ok_or("network hardware not present")?;
        mgr.transmit(packet).map_err(map_net_error)
    }

    fn receive(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        if self.driver_kind() == DriverKind::NotPresent {
            return Err("network hardware not present");
        }
        if buf.is_empty() {
            return Err("receive buffer is empty");
        }

        let mgr = self
            .manager
            .as_mut()
            .ok_or("network hardware not present")?;
        mgr.receive(buf).map_err(map_net_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_network_reports_not_present_and_fails_closed() {
        let mut hal = KernelNetworkHal::new_absent();
        assert_eq!(hal.driver_kind(), DriverKind::NotPresent);
        assert_eq!(hal.mac_address(), [0u8; 6]);
        assert_eq!(hal.max_frame_len(), 0);
        assert!(hal.transmit(&[0xaa; 64]).is_err());

        let mut rx = [0u8; 64];
        assert!(hal.receive(&mut rx).is_err());
    }

    #[test]
    fn simulator_roundtrips_bounded_frames_and_rejects_invalid_sizes() {
        let mut hal = KernelNetworkHal::new_simulator();
        assert_eq!(hal.driver_kind(), DriverKind::Simulator);
        assert_eq!(hal.mac_address(), [0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(hal.max_frame_len(), MAX_PACKET_SIZE);

        // Empty frame and oversized frame are rejected.
        assert_eq!(hal.transmit(&[]), Err("empty network frame"));
        let oversized = [0x55u8; MAX_PACKET_SIZE + 1];
        assert_eq!(hal.transmit(&oversized), Err("network frame exceeds MTU"));

        // Empty receive buffer and empty queue fail honestly.
        let mut empty_rx = [];
        assert_eq!(hal.receive(&mut empty_rx), Err("receive buffer is empty"));
        let mut rx = [0u8; 128];
        assert_eq!(hal.receive(&mut rx), Err("no network packet available"));

        // Valid frame roundtrip.
        let frame = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
        hal.transmit(&frame).expect("valid frame transmit should succeed");

        let mut small_rx = [0u8; 4];
        assert_eq!(hal.receive(&mut small_rx), Err("network buffer too small"));

        let len = hal.receive(&mut rx).expect("queued frame receive should succeed");
        assert_eq!(len, frame.len());
        assert_eq!(&rx[..len], &frame);
    }

    #[test]
    fn virtual_qemu_reports_virtual_kind_and_respects_link_state() {
        let mut hal = KernelNetworkHal::new_virtual_qemu(NetworkDeviceManager::new_loopback());
        assert_eq!(hal.driver_kind(), DriverKind::VirtualQemu);

        hal.manager_mut().unwrap().set_link_state(false);
        assert_eq!(hal.transmit(&[0x01; 64]), Err("network device link is down"));
        let mut rx = [0u8; 64];
        assert_eq!(hal.receive(&mut rx), Err("network device link is down"));

        hal.manager_mut().unwrap().set_link_state(true);
        hal.transmit(&[0x02; 64]).expect("link up should allow transmit");
        assert_eq!(hal.receive(&mut rx).unwrap(), 64);
    }
}
