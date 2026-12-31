// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! IEEE 802.3 Ethernet II Frame Framing & MAC Layer
//!
//! Pure no_std Ethernet frame parser, serializer, and MAC address representations.
//!
//! Extracted verbatim from the x86 kernel's `kernel/src/net/ethernet.rs`
//! (architecture-neutral already: no arch crate, no logging, no device state).
//! The x86 original carries no inline unit tests — its framing checks live in
//! the boot self-test in `kernel/src/net/mod.rs`; the tests below pin the same
//! codec behaviour for the shared core.

use core::fmt;

/// 48-bit Media Access Control (MAC) Address
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    pub const BROADCAST: MacAddress = MacAddress([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    pub const ZERO: MacAddress = MacAddress([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    pub const fn new(bytes: [u8; 6]) -> Self {
        MacAddress(bytes)
    }

    pub fn is_broadcast(&self) -> bool {
        self.0 == Self::BROADCAST.0
    }

    pub fn is_multicast(&self) -> bool {
        self.0[0] & 1 != 0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == Self::ZERO.0
    }

    pub fn is_unicast(&self) -> bool {
        !self.is_multicast() && !self.is_zero()
    }
}

impl fmt::Debug for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

/// Standard Ethernet Protocol Identifiers (EtherType)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum EtherType {
    Ipv4 = 0x0800,
    Arp = 0x0806,
    Ipv6 = 0x86DD,
    Unknown(u16),
}

impl From<u16> for EtherType {
    fn from(val: u16) -> Self {
        match val {
            0x0800 => EtherType::Ipv4,
            0x0806 => EtherType::Arp,
            0x86DD => EtherType::Ipv6,
            other => EtherType::Unknown(other),
        }
    }
}

impl From<EtherType> for u16 {
    fn from(ethertype: EtherType) -> Self {
        match ethertype {
            EtherType::Ipv4 => 0x0800,
            EtherType::Arp => 0x0806,
            EtherType::Ipv6 => 0x86DD,
            EtherType::Unknown(v) => v,
        }
    }
}

pub const ETHERNET_HEADER_LEN: usize = 14;

/// IEEE 802.3 Ethernet II Frame View
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthernetFrame<'a> {
    pub dst_mac: MacAddress,
    pub src_mac: MacAddress,
    pub ethertype: EtherType,
    pub payload: &'a [u8],
}

impl<'a> EthernetFrame<'a> {
    /// Parses an Ethernet II frame from a raw byte buffer.
    pub fn parse(buf: &'a [u8]) -> Result<Self, &'static str> {
        if buf.len() < ETHERNET_HEADER_LEN {
            return Err("Buffer too small for Ethernet header");
        }

        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&buf[0..6]);
        src.copy_from_slice(&buf[6..12]);

        let ethertype_raw = u16::from_be_bytes([buf[12], buf[13]]);

        Ok(EthernetFrame {
            dst_mac: MacAddress(dst),
            src_mac: MacAddress(src),
            ethertype: EtherType::from(ethertype_raw),
            payload: &buf[ETHERNET_HEADER_LEN..],
        })
    }

    /// Serializes the frame header and payload into a target destination buffer.
    pub fn serialize(&self, dst: &mut [u8]) -> Result<usize, &'static str> {
        let total_len = ETHERNET_HEADER_LEN + self.payload.len();
        if dst.len() < total_len {
            return Err("Target buffer too small for Ethernet serialization");
        }

        dst[0..6].copy_from_slice(&self.dst_mac.0);
        dst[6..12].copy_from_slice(&self.src_mac.0);
        let ethertype_bytes = u16::from(self.ethertype).to_be_bytes();
        dst[12..14].copy_from_slice(&ethertype_bytes);
        dst[ETHERNET_HEADER_LEN..total_len].copy_from_slice(self.payload);

        Ok(total_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn frame_roundtrip_preserves_addresses_ethertype_and_payload() {
        let frame = EthernetFrame {
            dst_mac: MacAddress::BROADCAST,
            src_mac: MacAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]),
            ethertype: EtherType::Arp,
            payload: b"payload-bytes",
        };
        let mut buf = [0u8; 64];
        let len = frame.serialize(&mut buf).expect("serialization succeeds");
        assert_eq!(len, ETHERNET_HEADER_LEN + frame.payload.len());

        let parsed = EthernetFrame::parse(&buf[..len]).expect("parsing succeeds");
        assert_eq!(parsed.dst_mac, MacAddress::BROADCAST);
        assert_eq!(parsed.src_mac, frame.src_mac);
        assert_eq!(parsed.ethertype, EtherType::Arp);
        assert_eq!(parsed.payload, frame.payload);
    }

    #[test]
    fn header_is_big_endian_on_the_wire() {
        let frame = EthernetFrame {
            dst_mac: MacAddress::ZERO,
            src_mac: MacAddress::ZERO,
            ethertype: EtherType::Ipv4,
            payload: &[],
        };
        let mut buf = [0u8; ETHERNET_HEADER_LEN];
        frame.serialize(&mut buf).unwrap();
        assert_eq!(&buf[12..14], &[0x08, 0x00]);
        assert_eq!(EthernetFrame::parse(&buf).unwrap().ethertype, EtherType::Ipv4);
    }

    #[test]
    fn short_buffers_are_refused_not_truncated() {
        assert_eq!(
            EthernetFrame::parse(&[0u8; ETHERNET_HEADER_LEN - 1]),
            Err("Buffer too small for Ethernet header")
        );
        let frame = EthernetFrame {
            dst_mac: MacAddress::ZERO,
            src_mac: MacAddress::ZERO,
            ethertype: EtherType::Ipv4,
            payload: &[1, 2, 3],
        };
        let mut small = [0u8; ETHERNET_HEADER_LEN];
        assert_eq!(
            frame.serialize(&mut small),
            Err("Target buffer too small for Ethernet serialization")
        );
    }

    #[test]
    fn unknown_ethertypes_survive_the_round_trip() {
        let raw: u16 = 0x1234;
        assert_eq!(EtherType::from(raw), EtherType::Unknown(0x1234));
        assert_eq!(u16::from(EtherType::Unknown(0x1234)), raw);
    }

    #[test]
    fn mac_address_predicates_match_the_ieee802_convention() {
        assert!(MacAddress::BROADCAST.is_broadcast());
        assert!(MacAddress::BROADCAST.is_multicast());
        assert!(!MacAddress::BROADCAST.is_unicast());
        assert!(MacAddress::ZERO.is_zero());
        assert!(!MacAddress::ZERO.is_unicast());
        let uni = MacAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert!(uni.is_unicast());
        assert!(!uni.is_multicast());
        let mcast = MacAddress([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]);
        assert!(mcast.is_multicast());
        assert!(!mcast.is_unicast());
        assert_eq!(format!("{:?}", MacAddress([1, 2, 3, 4, 5, 6])), "01:02:03:04:05:06");
    }
}