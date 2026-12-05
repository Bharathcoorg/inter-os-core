// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

use interos_std::crypto::zeroize_slice;
use interos_std::keystore::KeySlot;
use interos_std::tls::handshake::HandshakeClient;
use interos_std::tls::record::RecordCipher;

#[test]
fn zeroize_slice_wipes_entire_buffer() {
    let mut buf = [0xA5u8; 64];
    zeroize_slice(&mut buf);
    assert!(buf.iter().all(|&b| b == 0));

    let mut odd = [0x5Au8; 13];
    zeroize_slice(&mut odd);
    assert!(odd.iter().all(|&b| b == 0));

    let mut empty: [u8; 0] = [];
    zeroize_slice(&mut empty);
}

#[test]
fn key_slot_zeroize_clears_key_and_bumps_generation() {
    let mut slot = KeySlot::empty();
    slot.active = true;
    slot.generation = 7;
    slot.key = [0x3Cu8; 32];

    slot.zeroize();

    assert!(!slot.active);
    assert_eq!(slot.generation, 8);
    assert!(slot.key.iter().all(|&b| b == 0));

    // Generation wraps past u16::MAX to 1 (never 0).
    slot.active = true;
    slot.generation = u16::MAX;
    slot.key = [0xFFu8; 32];

    slot.zeroize();

    assert!(!slot.active);
    assert_eq!(slot.generation, 1);
    assert!(slot.key.iter().all(|&b| b == 0));
}

#[test]
fn record_cipher_and_handshake_client_drop_use_zeroize_slice() {
    assert!(core::mem::needs_drop::<RecordCipher>());
    assert!(core::mem::needs_drop::<HandshakeClient>());

    let cipher = RecordCipher::new([0x11u8; 32], [0x22u8; 12]);
    drop(cipher);

    let mut hs = HandshakeClient::new([0x33u8; 32]);
    hs.client_handshake_traffic_secret = [0x44u8; 32];
    hs.server_handshake_traffic_secret = [0x55u8; 32];
    hs.client_application_traffic_secret = [0x66u8; 32];
    hs.server_application_traffic_secret = [0x77u8; 32];
    hs.client_handshake_key = [0x88u8; 32];
    hs.client_handshake_iv = [0x99u8; 12];
    hs.server_handshake_key = [0xAAu8; 32];
    hs.server_handshake_iv = [0xBBu8; 12];
    hs.client_application_key = [0xCCu8; 32];
    hs.client_application_iv = [0xDDu8; 12];
    hs.server_application_key = [0xEEu8; 32];
    hs.server_application_iv = [0x12u8; 12];
    drop(hs);

    let record_src = include_str!("../src/tls/record.rs");
    let record_drop_idx = record_src
        .find("impl Drop for RecordCipher")
        .expect("RecordCipher must implement Drop");
    let record_drop_body = &record_src[record_drop_idx..];
    assert!(record_drop_body.contains("zeroize_slice(&mut self.key)"));
    assert!(record_drop_body.contains("zeroize_slice(&mut self.iv)"));

    let handshake_src = include_str!("../src/tls/handshake.rs");
    let hs_drop_idx = handshake_src
        .find("impl Drop for HandshakeClient")
        .expect("HandshakeClient must implement Drop");
    let hs_drop_body = &handshake_src[hs_drop_idx..];
    assert!(hs_drop_body.contains("zeroize_slice(&mut self.client_private_key)"));
    assert!(hs_drop_body.contains("zeroize_slice(&mut self.client_handshake_traffic_secret)"));
    assert!(hs_drop_body.contains("zeroize_slice(&mut self.server_application_iv)"));
}
