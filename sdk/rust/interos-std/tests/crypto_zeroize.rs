// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

use interos_std::crypto::zeroize_slice;
use interos_std::keystore::KeySlot;
use interos_std::tls::client::{TlsClientSession, TlsConfig};
use interos_std::tls::handshake::HandshakeClient;
use interos_std::tls::record::RecordCipher;

/// Reads the bytes at `ptr` after the value that owned that memory was
/// destroyed.
///
/// WHY this is how a wipe is observed: the destructor is the only place that
/// can clear a secret, and a test that reads the source instead of the memory
/// proves only that a line of text exists. Reading the bytes the value used
/// to occupy shows what the destructor actually did to them.
fn bytes_at(ptr: *const u8, len: usize) -> Vec<u8> {
    // SAFETY: the caller keeps the memory alive with `ManuallyDrop`, so the
    // bytes are still allocated and readable as plain octets after the
    // destructor ran.
    unsafe { core::slice::from_raw_parts(ptr, len).to_vec() }
}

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
fn a_dropped_key_slot_leaves_no_key_bytes_in_memory() {
    let mut slot = core::mem::ManuallyDrop::new(KeySlot::empty());
    slot.key = [0x3Cu8; 32];
    let key_ptr = slot.key.as_ptr();

    // SAFETY: the destructor is run exactly once, by hand, and `ManuallyDrop`
    // keeps the memory from being released a second time.
    unsafe {
        core::ptr::drop_in_place(&mut *slot as *mut KeySlot);
    }

    let after = bytes_at(key_ptr, 32);
    assert!(
        after.iter().all(|&b| b == 0),
        "the key survived the drop: {after:02x?}"
    );
}

#[test]
fn a_dropped_record_cipher_leaves_no_key_or_iv_in_memory() {
    let mut cipher = core::mem::ManuallyDrop::new(RecordCipher::new([0x11u8; 32], [0x22u8; 12]));
    let size = core::mem::size_of::<RecordCipher>();
    let ptr = &*cipher as *const RecordCipher as *const u8;

    // SAFETY: the destructor is run exactly once, by hand, and `ManuallyDrop`
    // keeps the memory from being released a second time.
    unsafe {
        core::ptr::drop_in_place(&mut *cipher as *mut RecordCipher);
    }

    let after = bytes_at(ptr, size);
    assert!(
        !after.windows(32).any(|w| w.iter().all(|&b| b == 0x11)),
        "the record key survived the drop"
    );
    assert!(
        !after.windows(12).any(|w| w.iter().all(|&b| b == 0x22)),
        "the record IV survived the drop"
    );
}

#[test]
fn a_dropped_handshake_client_leaves_no_secret_in_memory() {
    let mut hs = core::mem::ManuallyDrop::new(HandshakeClient::new([0x33u8; 32]));
    hs.client_private_key = [0x33u8; 32];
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

    let private_key_ptr = hs.client_private_key.as_ptr();
    let client_secret_ptr = hs.client_handshake_traffic_secret.as_ptr();
    let server_secret_ptr = hs.server_handshake_traffic_secret.as_ptr();
    let client_app_secret_ptr = hs.client_application_traffic_secret.as_ptr();
    let server_app_secret_ptr = hs.server_application_traffic_secret.as_ptr();
    let client_key_ptr = hs.client_handshake_key.as_ptr();
    let client_iv_ptr = hs.client_handshake_iv.as_ptr();
    let server_key_ptr = hs.server_handshake_key.as_ptr();
    let server_iv_ptr = hs.server_handshake_iv.as_ptr();
    let client_app_key_ptr = hs.client_application_key.as_ptr();
    let client_app_iv_ptr = hs.client_application_iv.as_ptr();
    let server_app_key_ptr = hs.server_application_key.as_ptr();
    let server_app_iv_ptr = hs.server_application_iv.as_ptr();

    // SAFETY: the destructor is run exactly once, by hand, and `ManuallyDrop`
    // keeps the memory from being released a second time.
    unsafe {
        core::ptr::drop_in_place(&mut *hs as *mut HandshakeClient);
    }

    for (what, ptr, len) in [
        ("client private key", private_key_ptr, 32usize),
        ("client handshake traffic secret", client_secret_ptr, 32),
        ("server handshake traffic secret", server_secret_ptr, 32),
        ("client application traffic secret", client_app_secret_ptr, 32),
        ("server application traffic secret", server_app_secret_ptr, 32),
        ("client handshake key", client_key_ptr, 32),
        ("client handshake IV", client_iv_ptr, 12),
        ("server handshake key", server_key_ptr, 32),
        ("server handshake IV", server_iv_ptr, 12),
        ("client application key", client_app_key_ptr, 32),
        ("client application IV", client_app_iv_ptr, 12),
        ("server application key", server_app_key_ptr, 32),
        ("server application IV", server_app_iv_ptr, 12),
    ] {
        let after = bytes_at(ptr, len);
        assert!(
            after.iter().all(|&b| b == 0),
            "the {what} survived the drop: {after:02x?}"
        );
    }
}

#[test]
fn a_dropped_client_session_leaves_no_private_key_in_memory() {
    static ROOTS: [&[u8]; 0] = [];
    let verifier = interos_std::tls::DefaultCertVerifier::for_host("interos.org").with_roots(&ROOTS);
    let config = TlsConfig {
        server_name: Some("interos.org"),
        random: [0x55u8; 32],
        private_key: [0x77u8; 32],
        verifier: &verifier,
    };
    let mut session = core::mem::ManuallyDrop::new(TlsClientSession::new(config));
    let key_ptr = session.config.private_key.as_ptr();

    // SAFETY: the destructor is run exactly once, by hand, and `ManuallyDrop`
    // keeps the memory from being released a second time.
    unsafe {
        core::ptr::drop_in_place(&mut *session as *mut TlsClientSession);
    }

    let after = bytes_at(key_ptr, 32);
    assert!(
        after.iter().all(|&b| b == 0),
        "the client private key survived the session drop: {after:02x?}"
    );
}
