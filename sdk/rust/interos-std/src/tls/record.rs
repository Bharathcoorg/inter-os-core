// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! TLS 1.3 Record Layer (RFC 8446 Section 5)
//!
//! Provides bounded, authenticated encryption and decryption of TLS records
//! using ChaCha20-Poly1305 AEAD. Pure `#![no_std]`, zero heap allocations.

use super::TlsError;
use crate::crypto::chacha20_poly1305::{ChaCha20Poly1305, KEY_LEN, NONCE_LEN, TAG_LEN};

pub const RECORD_HEADER_LEN: usize = 5;
pub const TLS_LEGACY_VERSION: u16 = 0x0303;
pub const MAX_PLAINTEXT_LEN: usize = 16384;
pub const MAX_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + 256;

/// Maximum protected plaintext including the inner content type and padding.
/// RFC 8446 permits up to 256 bytes of ciphertext expansion.
pub const MAX_PROTECTED_LEN: usize = MAX_CIPHERTEXT_LEN - TAG_LEN;

/// Maximum whole encrypted record including the five-byte header.
pub const MAX_RECORD_WIRE_LEN: usize = RECORD_HEADER_LEN + MAX_CIPHERTEXT_LEN;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    Invalid = 0,
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}

impl TryFrom<u8> for ContentType {
    type Error = TlsError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            20 => Ok(Self::ChangeCipherSpec),
            21 => Ok(Self::Alert),
            22 => Ok(Self::Handshake),
            23 => Ok(Self::ApplicationData),
            _ => Err(TlsError::InvalidContentType),
        }
    }
}

/// Computes the 12-byte per-record nonce by XORing the IV with the 64-bit sequence number.
pub fn compute_nonce(iv: &[u8; NONCE_LEN], seq: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

/// TLS 1.3 Record Layer state machine for both sending and receiving.
pub struct RecordCipher {
    key: [u8; KEY_LEN],
    iv: [u8; NONCE_LEN],
    seq: u64,
}

impl RecordCipher {
    pub const fn new(key: [u8; KEY_LEN], iv: [u8; NONCE_LEN]) -> Self {
        Self { key, iv, seq: 0 }
    }

    pub fn sequence_number(&self) -> u64 {
        self.seq
    }

    /// Encrypts an inner TLS 1.3 plaintext record.
    ///
    /// Inner plaintext structure: `plaintext || content_type as u8`.
    /// The resulting encrypted record is written to `out` with a 5-byte header,
    /// followed by ciphertext and 16-byte Poly1305 tag.
    /// Returns the total record length in bytes.
    pub fn encrypt_record(
        &mut self,
        inner_type: ContentType,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TlsError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(TlsError::RecordTooLarge);
        }
        if !matches!(inner_type, ContentType::ApplicationData | ContentType::Handshake | ContentType::Alert) {
            return Err(TlsError::InvalidContentType);
        }
        let inner_len = plaintext.len() + 1;
        let ciphertext_len = inner_len + TAG_LEN;
        let total_record_len = RECORD_HEADER_LEN + ciphertext_len;
        if total_record_len > out.len() {
            return Err(TlsError::BufferTooSmall);
        }
        let next_seq = self.seq.checked_add(1).ok_or(TlsError::KeyDerivationError)?;
        let nonce = compute_nonce(&self.iv, self.seq);

        let (aad, body) = out[..total_record_len].split_at_mut(RECORD_HEADER_LEN);
        aad[0] = ContentType::ApplicationData as u8;
        aad[1..3].copy_from_slice(&TLS_LEGACY_VERSION.to_be_bytes());
        aad[3..5].copy_from_slice(&(ciphertext_len as u16).to_be_bytes());
        let (data, tag_out) = body.split_at_mut(inner_len);
        data[..plaintext.len()].copy_from_slice(plaintext);
        data[plaintext.len()] = inner_type as u8;
        let tag = ChaCha20Poly1305::seal_in_place(&self.key, &nonce, aad, data);
        tag_out.copy_from_slice(&tag);
        self.seq = next_seq;
        Ok(total_record_len)
    }

    /// Decrypts a TLS 1.3 record.
    ///
    /// Validates the 5-byte header, verifies the Poly1305 tag, and strips the inner ContentType byte.
    /// Returns `(ContentType, payload_length)`.
    pub fn decrypt_record<'a>(
        &mut self,
        record: &[u8],
        out: &mut [u8],
    ) -> Result<(ContentType, usize), TlsError> {
        if record.len() < RECORD_HEADER_LEN + TAG_LEN + 1 {
            return Err(TlsError::BadRecordLength);
        }

        let outer_type = record[0];
        let legacy_ver = u16::from_be_bytes([record[1], record[2]]);
        let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;

        if legacy_ver != TLS_LEGACY_VERSION {
            return Err(TlsError::InvalidRecordVersion);
        }
        if outer_type != ContentType::ApplicationData as u8 {
            return Err(TlsError::InvalidContentType);
        }
        if record.len() < RECORD_HEADER_LEN + record_len {
            return Err(TlsError::BadRecordLength);
        }
        if record_len < TAG_LEN + 1 {
            return Err(TlsError::BadRecordLength);
        }

        let ciphertext_len = record_len - TAG_LEN;
        if ciphertext_len > MAX_PROTECTED_LEN {
            return Err(TlsError::RecordTooLarge);
        }
        if ciphertext_len > out.len() {
            return Err(TlsError::BufferTooSmall);
        }

        let aad = &record[..RECORD_HEADER_LEN];
        let ciphertext = &record[RECORD_HEADER_LEN..RECORD_HEADER_LEN + ciphertext_len];
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(
            &record[RECORD_HEADER_LEN + ciphertext_len..RECORD_HEADER_LEN + record_len],
        );

        let nonce = compute_nonce(&self.iv, self.seq);
        // Refuse to reuse a record nonce (see the send path for why).
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(TlsError::KeyDerivationError)?;

        // WHY the caller's buffer is also the decryption target: an intermediate
        // frame of the reader's own would cap every record at its size, and a
        // server fills a record to the protocol limit, not to this reader's.
        ChaCha20Poly1305::decrypt(
            &self.key,
            &nonce,
            aad,
            ciphertext,
            &tag,
            &mut out[..ciphertext_len],
        )
        .map_err(|_| TlsError::DecryptionFailed)?;

        // Find the inner content type by scanning backwards past any zero padding (RFC 8446 Section 5.4)
        let mut idx = ciphertext_len;
        while idx > 0 && out[idx - 1] == 0 {
            idx -= 1;
        }
        if idx == 0 {
            return Err(TlsError::InvalidContentType);
        }

        let inner_type_byte = out[idx - 1];
        let inner_type = ContentType::try_from(inner_type_byte)?;
        if idx - 1 > MAX_PLAINTEXT_LEN { return Err(TlsError::RecordTooLarge); }
        if inner_type == ContentType::ChangeCipherSpec { return Err(TlsError::InvalidContentType); }
        Ok((inner_type, idx - 1))
    }

    /// Verifies the record already sitting in `buf` and unmasks it where it lies.
    /// Returns `(ContentType, payload_length)`, with the payload left at
    /// `buf[RECORD_HEADER_LEN..]`.
    ///
    /// WHY this exists beside `decrypt_record`: a reader that wants the whole
    /// protocol's largest record would otherwise need a wire buffer and a
    /// plaintext buffer of the same size. The tag covers the ciphertext, so the
    /// record is fully authenticated before a byte of it is turned into
    /// plaintext, and one buffer can be both.
    ///
    /// WHY the payload is not slid to the front: copying up to 16 KiB per record
    /// to make the indexing uniform costs a pass over the document for the shape
    /// of a slice.
    pub fn open_record_in_place(
        &mut self,
        buf: &mut [u8],
    ) -> Result<(ContentType, usize), TlsError> {
        if buf.len() < RECORD_HEADER_LEN + TAG_LEN + 1 {
            return Err(TlsError::BadRecordLength);
        }

        let outer_type = buf[0];
        let legacy_ver = u16::from_be_bytes([buf[1], buf[2]]);
        let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;

        if legacy_ver != TLS_LEGACY_VERSION {
            return Err(TlsError::InvalidRecordVersion);
        }
        if outer_type != ContentType::ApplicationData as u8 {
            return Err(TlsError::InvalidContentType);
        }
        if buf.len() < RECORD_HEADER_LEN + record_len {
            return Err(TlsError::BadRecordLength);
        }
        if record_len < TAG_LEN + 1 {
            return Err(TlsError::BadRecordLength);
        }

        let ciphertext_len = record_len - TAG_LEN;
        if ciphertext_len > MAX_PROTECTED_LEN {
            return Err(TlsError::RecordTooLarge);
        }

        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(
            &buf[RECORD_HEADER_LEN + ciphertext_len..RECORD_HEADER_LEN + record_len],
        );

        let nonce = compute_nonce(&self.iv, self.seq);
        // Refuse to reuse a record nonce (see the send path for why).
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(TlsError::KeyDerivationError)?;

        let (aad, body) = buf.split_at_mut(RECORD_HEADER_LEN);
        ChaCha20Poly1305::open_in_place(&self.key, &nonce, aad, &mut body[..ciphertext_len], &tag)
            .map_err(|_| TlsError::DecryptionFailed)?;

        let mut idx = ciphertext_len;
        while idx > 0 && body[idx - 1] == 0 {
            idx -= 1;
        }
        if idx == 0 {
            return Err(TlsError::InvalidContentType);
        }

        let inner_type = ContentType::try_from(body[idx - 1])?;
        if idx - 1 > MAX_PLAINTEXT_LEN { return Err(TlsError::RecordTooLarge); }
        if inner_type == ContentType::ChangeCipherSpec { return Err(TlsError::InvalidContentType); }
        Ok((inner_type, idx - 1))
    }
}

impl Drop for RecordCipher {
    fn drop(&mut self) {
        crate::crypto::zeroize_slice(&mut self.key);
        crate::crypto::zeroize_slice(&mut self.iv);
    }
}

#[cfg(test)]
mod transmit_tests {
    use super::*;

    #[test]
    fn full_tls_fragment_round_trips_without_a_small_scratch_limit() {
        let mut tx = RecordCipher::new([7; KEY_LEN], [3; NONCE_LEN]);
        let mut rx = RecordCipher::new([7; KEY_LEN], [3; NONCE_LEN]);
        let input = [0xa5; MAX_PLAINTEXT_LEN];
        let mut wire = [0; MAX_RECORD_WIRE_LEN];
        let mut out = [0; MAX_PROTECTED_LEN];
        let len = tx.encrypt_record(ContentType::ApplicationData, &input, &mut wire).unwrap();
        assert_eq!(len, RECORD_HEADER_LEN + MAX_PLAINTEXT_LEN + 1 + TAG_LEN);
        assert_eq!(rx.decrypt_record(&wire[..len], &mut out).unwrap(), (ContentType::ApplicationData, input.len()));
        assert_eq!(&out[..input.len()], &input);
        assert_eq!(tx.sequence_number(), 1);
    }

    #[test]
    fn padded_records_at_protocol_limit_are_authenticated_and_unpadded() {
        let key = [7; KEY_LEN];
        let iv = [3; NONCE_LEN];
        let mut wire = [0; MAX_RECORD_WIRE_LEN];
        wire[0] = ContentType::ApplicationData as u8;
        wire[1..3].copy_from_slice(&TLS_LEGACY_VERSION.to_be_bytes());
        wire[3..5].copy_from_slice(&(MAX_CIPHERTEXT_LEN as u16).to_be_bytes());
        let (aad, body) = wire.split_at_mut(RECORD_HEADER_LEN);
        let (inner, tag_out) = body.split_at_mut(MAX_PROTECTED_LEN);
        inner[..MAX_PLAINTEXT_LEN].fill(0x42);
        inner[MAX_PLAINTEXT_LEN] = ContentType::ApplicationData as u8;
        let tag = ChaCha20Poly1305::seal_in_place(&key, &iv, aad, inner);
        tag_out.copy_from_slice(&tag);
        let mut rx = RecordCipher::new(key, iv);
        let mut out = [0; MAX_PROTECTED_LEN];
        assert_eq!(rx.decrypt_record(&wire, &mut out).unwrap(), (ContentType::ApplicationData, MAX_PLAINTEXT_LEN));
        assert!(out[..MAX_PLAINTEXT_LEN].iter().all(|&b| b == 0x42));
        let mut rx = RecordCipher::new(key, iv);
        assert_eq!(rx.open_record_in_place(&mut wire).unwrap(), (ContentType::ApplicationData, MAX_PLAINTEXT_LEN));
    }

    #[test]
    fn failed_transmit_does_not_consume_sequence_or_expose_plaintext() {
        let mut tx = RecordCipher::new([7; KEY_LEN], [3; NONCE_LEN]);
        let mut wire = [0x55; 32];
        assert!(tx.encrypt_record(ContentType::ApplicationData, &[1; 64], &mut wire).is_err());
        assert!(tx.encrypt_record(ContentType::ChangeCipherSpec, b"bad", &mut wire).is_err());
        tx.seq = u64::MAX;
        assert!(tx.encrypt_record(ContentType::ApplicationData, b"secret", &mut wire).is_err());
        assert_eq!(wire, [0x55; 32]);
        assert_eq!(tx.sequence_number(), u64::MAX);
    }
}
