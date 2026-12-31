// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! UDP (User Datagram Protocol) Datagram Layer
//!
//! Complies with RFC 768. Provides connectionless datagram transport.
//!
//! Extracted verbatim from the x86 kernel's `kernel/src/net/udp.rs`
//! (architecture-neutral already). The pseudo-header checksum rules below are
//! the x86 originals: a transmitted checksum of 0x0000 is optional in IPv4
//! and skips verification, but it never skips the length checks.

pub const UDP_HEADER_LEN: usize = 8;

/// Parsed UDP Datagram View
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
    pub payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    /// Parses a UDP datagram from a byte buffer.
    pub fn parse(buf: &'a [u8]) -> Result<Self, &'static str> {
        if buf.len() < UDP_HEADER_LEN {
            return Err("Buffer too small for UDP header");
        }

        let src_port = u16::from_be_bytes([buf[0], buf[1]]);
        let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
        let length = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let checksum = u16::from_be_bytes([buf[6], buf[7]]);

        if dst_port == 0 {
            return Err("Invalid UDP destination port (zero)");
        }

        if buf.len() != length || length < UDP_HEADER_LEN {
            return Err("Invalid UDP datagram length field");
        }

        Ok(UdpDatagram {
            src_port,
            dst_port,
            length: length as u16,
            checksum,
            payload: &buf[UDP_HEADER_LEN..length],
        })
    }

    /// Serializes a UDP datagram into an output buffer.
    pub fn serialize(
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        if dst_port == 0 || payload.len() > u16::MAX as usize - UDP_HEADER_LEN {
            return Err("Invalid UDP port or payload length");
        }
        let total_len = UDP_HEADER_LEN + payload.len();
        if out.len() < total_len {
            return Err("Output buffer too small for UDP serialization");
        }

        out[0..2].copy_from_slice(&src_port.to_be_bytes());
        out[2..4].copy_from_slice(&dst_port.to_be_bytes());
        out[4..6].copy_from_slice(&(total_len as u16).to_be_bytes());
        out[6..8].copy_from_slice(&0u16.to_be_bytes()); // Checksum optional in IPv4
        out[UDP_HEADER_LEN..total_len].copy_from_slice(payload);

        Ok(total_len)
    }
}

/// Verifies RFC 768 UDP checksum against IPv4 pseudo-header.
/// If transmitted checksum is 0x0000, checksum verification is skipped (optional in IPv4).
pub fn verify_udp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_raw: &[u8]) -> bool {
    if udp_raw.len() < UDP_HEADER_LEN {
        return false;
    }
    if udp_raw.len() > u16::MAX as usize
        || u16::from_be_bytes([udp_raw[4], udp_raw[5]]) as usize != udp_raw.len() {
        return false;
    }
    let transmitted_csum = u16::from_be_bytes([udp_raw[6], udp_raw[7]]);
    if transmitted_csum == 0 {
        return true; // Optional in IPv4 RFC 768
    }
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip);
    pseudo[4..8].copy_from_slice(&dst_ip);
    pseudo[8] = 0;
    pseudo[9] = 17; // IP protocol UDP
    pseudo[10..12].copy_from_slice(&(udp_raw.len() as u16).to_be_bytes());

    let mut sum: u32 = 0;
    for chunk in pseudo.chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in udp_raw.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += word as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let computed = !sum as u16;
    computed == 0
}

#[cfg(test)]
mod length_tests {
    use super::*;
    #[test]
    fn zero_checksum_does_not_bypass_datagram_length() {
        let mut buf = [0u8; 12];
        let n = UdpDatagram::serialize(1, 2, b"abc", &mut buf).unwrap();
        assert!(UdpDatagram::parse(&buf[..n]).is_ok());
        assert!(UdpDatagram::parse(&buf).is_err());
        assert!(!verify_udp_checksum([1; 4], [2; 4], &buf));
        assert!(UdpDatagram::serialize(1, 0, b"", &mut buf).is_err());
    }
}

#[cfg(test)]
mod checksum_tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// An intentionally different way of summing the pseudo-header plus
    /// datagram (chunk iteration instead of the production loop's byte
    /// stepping), used only as an equivalence reference.
    fn reference_udp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_raw: &[u8]) -> u16 {
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src_ip);
        pseudo[4..8].copy_from_slice(&dst_ip);
        pseudo[8] = 0;
        pseudo[9] = 17;
        pseudo[10..12].copy_from_slice(&(udp_raw.len() as u16).to_be_bytes());

        let mut words: Vec<u16> = Vec::new();
        for chunk in pseudo.chunks(2) {
            words.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        let mut iter = udp_raw.iter();
        while let Some(&hi) = iter.next() {
            let lo = iter.next().copied().unwrap_or(0);
            words.push(u16::from_be_bytes([hi, lo]));
        }
        let sum: u32 = words.iter().fold(0, |acc, &w| acc.wrapping_add(w as u32));
        let folded = (sum & 0xFFFF) + (sum >> 16);
        !((folded & 0xFFFF) + (folded >> 16)) as u16
    }

    /// Builds a datagram whose checksum field is filled with a computed value,
    /// so verification has something real to check.
    fn with_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], datagram: &mut [u8]) {
        let csum = reference_udp_checksum(src_ip, dst_ip, datagram);
        // The reference already includes the (zero) checksum field in the sum,
        // which is exactly the RFC 768 construction: inserting the complement
        // makes the total fold to zero.
        datagram[6..8].copy_from_slice(&csum.to_be_bytes());
    }

    #[test]
    fn computed_checksum_verifies_and_a_flipped_bit_fails() {
        let src_ip = [10, 0, 2, 15];
        let dst_ip = [10, 0, 2, 2];
        let mut buf = [0u8; 64];
        let len = UdpDatagram::serialize(5353, 53, b"hello udp", &mut buf).unwrap();
        // Optional checksum: verifies trivially.
        assert!(verify_udp_checksum(src_ip, dst_ip, &buf[..len]));

        with_checksum(src_ip, dst_ip, &mut buf[..len]);
        let transmitted = u16::from_be_bytes([buf[6], buf[7]]);
        assert_ne!(transmitted, 0, "a computed checksum must not be the optional zero");
        assert!(verify_udp_checksum(src_ip, dst_ip, &buf[..len]));

        let mut tampered = buf;
        tampered[UDP_HEADER_LEN] ^= 0x01; // flip a payload bit
        assert!(!verify_udp_checksum(src_ip, dst_ip, &tampered[..len]));

        let mut wrong_peers = buf;
        wrong_peers[0] ^= 0x01; // flip a source-port bit
        assert!(!verify_udp_checksum(src_ip, dst_ip, &wrong_peers[..len]));
    }

    #[test]
    fn checksum_engine_matches_the_independent_reference() {
        let mut state: u32 = 0x9E37_79B9;
        for payload_len in 0..=25usize {
            let mut payload = vec![0u8; payload_len];
            for byte in payload.iter_mut() {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                *byte = (state >> 16) as u8;
            }
            let src_ip = [192, 0, 2, 1];
            let dst_ip = [198, 51, 100, 7];
            let mut buf = [0u8; 512];
            let len = UdpDatagram::serialize(1234, 53, &payload, &mut buf[..]).unwrap();
            with_checksum(src_ip, dst_ip, &mut buf[..len]);
            assert!(
                verify_udp_checksum(src_ip, dst_ip, &buf[..len]),
                "computed checksum failed verification at payload_len {payload_len}"
            );
        }
    }

    #[test]
    fn roundtrip_preserves_ports_payload_and_length() {
        let mut buf = [0u8; 64];
        let len = UdpDatagram::serialize(45000, 53, b"query", &mut buf).unwrap();
        let parsed = UdpDatagram::parse(&buf[..len]).unwrap();
        assert_eq!(parsed.src_port, 45000);
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.length, (UDP_HEADER_LEN + 5) as u16);
        assert_eq!(parsed.checksum, 0);
        assert_eq!(parsed.payload, b"query");
    }
}