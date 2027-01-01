// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Network Interface Controller (NIC) Device Abstraction & Loopback Controller
//!
//! Provides a unified interface for hardware Ethernet adapters and the internal loopback device.
//!
//! # Extraction status (G-1 step 1)
//!
//! The [`NetworkDevice`] trait below IS the device seam: `mac`, `transmit`,
//! `receive` and `has_packets` are the only things the protocol stack may ask
//! of a network interface, and an architecture binds its own driver — the E1000
//! on x86, a virtio-net driver on AArch64/RISC-V when networking is ported
//! there — by implementing it. The [`LoopbackDevice`] is the zero-allocation
//! software backend, extracted verbatim from the x86 kernel.
//!
//! Deliberately NOT extracted in this increment: the `E1000Device` backend and
//! its probe paths (`transmit_probe`/`receive_probe`), `attach_e1000`, the
//! `ENABLE_E1000_BINDING` regression switch, and the `NETWORK_DEVICE` /
//! `LOOPBACK_DEVICE` global statics. Those are x86 kernel instances and x86
//! driver state; the architecture kernel that binds this core owns the
//! singleton. **The seam is consumed on all three ports** — AArch64 and
//! RISC-V since increments 1d/1e (`e4659c4c` / `728cf5e8`), x86 since
//! increment 1f: the socket-table syscalls bound in G-1 step 3 (21/23/96)
//! never touch a device, but the live 22/93/95 arms and the datapath
//! bindings (`kernel-aarch64/src/net_bind.rs` and
//! `kernel-riscv64/src/net_bind.rs`, over [`super::virtio_net::VirtioNetDevice`],
//! and `kernel/src/net_bind.rs`, over the x86 E1000 adapter) do — inbound
//! UDP delivery is QEMU-proven on all three ports. x86 keeps its own E1000
//! driver outside this core (`kernel/src/net/e1000.rs`); the x86 binding
//! presents it over the seam through its own adapter.

use super::ethernet::MacAddress;

pub const MAX_PACKET_SIZE: usize = 1514;
pub const LOOPBACK_RING_SLOTS: usize = 8;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    BufferTooSmall,
    TransmitFailed,
    NoPacketAvailable,
    QueueFull,
    DeviceDown,
    CapabilityDenied,
    InvalidPort,
    InvalidPacket,
    PortInUse,
    NotReady,
}

/// Unified Network Device Driver Interface
pub trait NetworkDevice {
    fn mac(&self) -> MacAddress;
    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError>;
    fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError>;
    fn has_packets(&self) -> bool;
}

/// Fixed-capacity loopback packet buffer
#[derive(Copy, Clone)]
struct PacketSlot {
    data: [u8; MAX_PACKET_SIZE],
    len: usize,
    valid: bool,
}

/// Zero-allocation In-Kernel Loopback Network Device
pub struct LoopbackDevice {
    mac: MacAddress,
    slots: [PacketSlot; LOOPBACK_RING_SLOTS],
    read_idx: usize,
    write_idx: usize,
    count: usize,
    pub packets_transmitted: u64,
    pub packets_received: u64,
}

impl LoopbackDevice {
    pub const fn new() -> Self {
        Self {
            mac: MacAddress([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
            slots: [PacketSlot {
                data: [0u8; MAX_PACKET_SIZE],
                len: 0,
                valid: false,
            }; LOOPBACK_RING_SLOTS],
            read_idx: 0,
            write_idx: 0,
            count: 0,
            packets_transmitted: 0,
            packets_received: 0,
        }
    }
}

impl NetworkDevice for LoopbackDevice {
    fn mac(&self) -> MacAddress {
        self.mac
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if frame.len() > MAX_PACKET_SIZE {
            return Err(NetError::BufferTooSmall);
        }
        if self.count >= LOOPBACK_RING_SLOTS {
            return Err(NetError::QueueFull);
        }

        let slot = &mut self.slots[self.write_idx];
        slot.data[0..frame.len()].copy_from_slice(frame);
        slot.len = frame.len();
        slot.valid = true;

        self.write_idx = (self.write_idx + 1) % LOOPBACK_RING_SLOTS;
        self.count += 1;
        self.packets_transmitted += 1;

        Ok(())
    }

    fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError> {
        if self.count == 0 {
            return Err(NetError::NoPacketAvailable);
        }

        let slot = &mut self.slots[self.read_idx];
        if !slot.valid {
            return Err(NetError::NoPacketAvailable);
        }

        let len = slot.len;
        if out.len() < len {
            return Err(NetError::BufferTooSmall);
        }

        out[0..len].copy_from_slice(&slot.data[0..len]);
        slot.valid = false;

        self.read_idx = (self.read_idx + 1) % LOOPBACK_RING_SLOTS;
        self.count -= 1;
        self.packets_received += 1;

        Ok(len)
    }

    fn has_packets(&self) -> bool {
        self.count > 0
    }
}

/// Stable identity and capabilities advertised by a network device.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetDeviceInfo {
    pub kind: NetworkBackend,
    pub mac: MacAddress,
    pub mtu: u16,
    pub link_up: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetworkBackend {
    Loopback,
    EthernetPci,
    Wifi,
    Cellular,
}

/// Kernel-owned network-device manager. The protocol stack talks only to this
/// boundary, allowing physical NIC drivers to replace loopback without changing
/// Ethernet/IP/socket code.
///
/// WHY only the loopback variant here: the x86 original also carries an E1000
/// variant with probe paths and an `attach_e1000` switch. The E1000 driver is
/// x86 driver state (MMIO, DMA frames, the x86 physical/virtual map) and
/// stays in `kernel/src/net` outside this core — the x86 binding (increment
/// 1f) attaches its physical backend on its side of the [`NetworkDevice`]
/// seam, as every architecture binding this core does. The link-state and
/// MTU policy below is the x86 original's, unchanged.
pub enum NetworkDeviceBackend {
    Loopback(LoopbackDevice),
}

pub struct NetworkDeviceManager {
    backend: NetworkDeviceBackend,
    kind: NetworkBackend,
    mtu: u16,
    link_up: bool,
}

impl NetworkDeviceManager {
    pub const fn new_loopback() -> Self {
        Self {
            backend: NetworkDeviceBackend::Loopback(LoopbackDevice::new()),
            kind: NetworkBackend::Loopback,
            mtu: 1500,
            link_up: true,
        }
    }

    pub fn info(&self) -> NetDeviceInfo {
        NetDeviceInfo {
            kind: self.kind,
            mac: match &self.backend { NetworkDeviceBackend::Loopback(d) => d.mac() },
            mtu: self.mtu,
            link_up: self.link_up,
        }
    }

    pub fn set_link_state(&mut self, up: bool) {
        self.link_up = up;
    }

    pub fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> {
        if !self.link_up {
            return Err(NetError::DeviceDown);
        }
        if frame.len() > self.mtu as usize + 14 {
            return Err(NetError::BufferTooSmall);
        }
        match &mut self.backend { NetworkDeviceBackend::Loopback(d) => d.transmit(frame) }
    }

    pub fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError> {
        if !self.link_up {
            return Err(NetError::DeviceDown);
        }
        match &mut self.backend { NetworkDeviceBackend::Loopback(d) => d.receive(out) }
    }

    pub fn has_packets(&self) -> bool {
        match &self.backend { NetworkDeviceBackend::Loopback(d) => d.has_packets() }
    }
}

impl NetworkDevice for NetworkDeviceManager {
    fn mac(&self) -> MacAddress { self.info().mac }
    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError> { NetworkDeviceManager::transmit(self, frame) }
    fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError> { NetworkDeviceManager::receive(self, out) }
    fn has_packets(&self) -> bool {
        NetworkDeviceManager::has_packets(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_roundtrip_preserves_the_frame_and_counts_both_ends() {
        let mut device = LoopbackDevice::new();
        assert_eq!(device.mac(), MacAddress([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]));
        assert!(!device.has_packets());

        let frame = [0xA5u8; 64];
        device.transmit(&frame).unwrap();
        assert!(device.has_packets());
        assert_eq!(device.packets_transmitted, 1);

        let mut out = [0u8; 128];
        let len = device.receive(&mut out).unwrap();
        assert_eq!(len, frame.len());
        assert_eq!(&out[..len], &frame);
        assert_eq!(device.packets_received, 1);
        assert!(!device.has_packets());
        assert_eq!(
            device.receive(&mut out),
            Err(NetError::NoPacketAvailable),
            "an empty ring must refuse, not fabricate a packet"
        );
    }

    #[test]
    fn the_ring_saturates_at_its_fixed_capacity_and_never_overwrites() {
        let mut device = LoopbackDevice::new();
        for i in 0..LOOPBACK_RING_SLOTS {
            device.transmit(&[i as u8; 8]).expect("slot available");
        }
        assert_eq!(
            device.transmit(&[0xFF; 8]),
            Err(NetError::QueueFull),
            "the ring is fixed-capacity; a ninth frame must be refused"
        );
        // Draining yields the frames in transmit order, none lost, none rewritten.
        let mut out = [0u8; 8];
        for i in 0..LOOPBACK_RING_SLOTS {
            let len = device.receive(&mut out).unwrap();
            assert_eq!(len, 8);
            assert_eq!(out[0], i as u8);
        }
        assert!(!device.has_packets());
    }

    #[test]
    fn oversized_and_undersized_buffers_are_refused() {
        let mut device = LoopbackDevice::new();
        assert_eq!(
            device.transmit(&[0u8; MAX_PACKET_SIZE + 1]),
            Err(NetError::BufferTooSmall)
        );
        device.transmit(&[7u8; 32]).unwrap();
        // A receive buffer smaller than the queued frame refuses WITHOUT
        // consuming the frame: the packet survives for a later, larger read.
        assert_eq!(device.receive(&mut [0u8; 31]), Err(NetError::BufferTooSmall));
        assert!(device.has_packets());
        assert_eq!(device.receive(&mut [0u8; 32]).unwrap(), 32);
        // The maximum-size frame itself is accepted.
        assert!(device.transmit(&[3u8; MAX_PACKET_SIZE]).is_ok());
    }

    #[test]
    fn the_manager_gates_on_link_state_and_mtu() {
        let mut manager = NetworkDeviceManager::new_loopback();
        let info = manager.info();
        assert_eq!(info.kind, NetworkBackend::Loopback);
        assert_eq!(info.mtu, 1500);
        assert!(info.link_up);
        assert_eq!(info.mac, MacAddress([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]));

        // MTU policy: 14 bytes of Ethernet header on top of the MTU, exactly
        // as the x86 original gates.
        assert!(manager.transmit(&[0u8; 1500 + 14]).is_ok());
        assert_eq!(manager.transmit(&[0u8; 1500 + 15]), Err(NetError::BufferTooSmall));

        manager.set_link_state(false);
        assert!(!manager.info().link_up);
        assert_eq!(manager.transmit(&[0u8; 8]), Err(NetError::DeviceDown));
        let mut out = [0u8; 8];
        assert_eq!(manager.receive(&mut out), Err(NetError::DeviceDown));

        manager.set_link_state(true);
        // The ring still holds the MTU-sized frame from above, and the ring is
        // FIFO: it comes out first, so the 8-byte buffer must refuse it without
        // consuming it.
        let mut big = [0u8; MAX_PACKET_SIZE];
        assert_eq!(manager.receive(&mut big).unwrap(), 1500 + 14);
        assert!(manager.transmit(&[1u8; 8]).is_ok());
        assert!(manager.has_packets());
        assert_eq!(
            manager.receive(&mut out).unwrap(),
            8,
            "the trait delegation must reach the loopback backend"
        );
    }
}