// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The per-thread privacy setting.
//!
//! WHY this lives in the platform's settings store: the setting is a
//! preference about one conversation that has to outlive the app that set
//! it, and the settings store is the one place on the device where a
//! preference is kept between runs. A flag kept in the app's own memory
//! would be forgotten the moment the app closed, and a privacy control that
//! forgets itself is not a privacy control.
//!
//! WHY the setting is per thread and not global: the design document asks
//! for a control the user can apply to one contact, and a global switch
//! would not be that control.

use interos_std as std;

/// The prefix of the settings key that holds a thread's privacy setting.
pub const PRIVACY_KEY_PREFIX: &str = "messages.privacy.v2.";
const LEGACY_KEY_PREFIX: &str = "messages.privacy.v1.";

/// The longest settings key the platform accepts.
pub const KEY_CAP: usize = 96;

/// The value stored when a thread's previews are hidden.
pub const HIDDEN_VALUE: &[u8] = b"1";

/// The value stored when a thread's previews are shown.
pub const SHOWN_VALUE: &[u8] = b"0";

/// Derive a fixed-size, collision-resistant key from the complete peer handle.
pub fn key(peer: &[u8], out: &mut [u8; KEY_CAP]) -> usize {
    let prefix = PRIVACY_KEY_PREFIX.as_bytes();
    let digest = std::crypto::Sha256::digest(peer);
    let hex = b"0123456789abcdef";
    out[..prefix.len()].copy_from_slice(prefix);
    let mut at = prefix.len();
    for byte in digest {
        out[at] = hex[(byte >> 4) as usize];
        out[at + 1] = hex[(byte & 15) as usize];
        at += 2;
    }
    at
}

/// The old key format is read only to preserve existing hidden preferences.
/// A collision in that format cannot authorize revealing a preview.
fn legacy_key(peer: &[u8], out: &mut [u8; KEY_CAP]) -> usize {
    let prefix = LEGACY_KEY_PREFIX.as_bytes();
    out[..prefix.len()].copy_from_slice(prefix);
    let mut at = prefix.len();
    for &byte in peer {
        if at == out.len() { break; }
        out[at] = match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'+' | b'.' | b'-' | b'_' => byte,
            _ => b'_',
        };
        at += 1;
    }
    at
}

fn read_preference(buf: &[u8]) -> Option<bool> {
    let key = core::str::from_utf8(buf).ok()?;
    let mut value = [0u8; 8];
    match std::settings_get(key, &mut value) {
        Ok(n) => match value.get(..n) {
            Some(SHOWN_VALUE) => Some(false),
            Some(HIDDEN_VALUE) => Some(true),
            _ => Some(true),
        },
        Err(_) => None,
    }
}

/// Read the current preference first, falling back to the legacy record only
/// until the user saves a distinct per-thread preference.
pub fn previews_hidden(peer: &[u8]) -> bool {
    let mut buf = [0u8; KEY_CAP];
    let len = key(peer, &mut buf);
    if let Some(hidden) = read_preference(&buf[..len]) { return hidden; }
    let len = legacy_key(peer, &mut buf);
    read_preference(&buf[..len]) == Some(true)
}

/// Stores whether the thread with `peer` hides its previews.
///
/// Returns whether the platform accepted the write. A refused write leaves
/// the previous value in place, so a caller that says "saved" when the write
/// was refused is wrong about a fact the user can check.
pub fn set_previews_hidden(peer: &[u8], hidden: bool) -> bool {
    let mut key_buf = [0u8; KEY_CAP];
    let key_len = key(peer, &mut key_buf);
    let Ok(key_str) = core::str::from_utf8(&key_buf[..key_len]) else {
        return false;
    };
    let value = if hidden { HIDDEN_VALUE } else { SHOWN_VALUE };
    std::settings_set(key_str, value).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_keys_are_fixed_length_deterministic_and_store_safe() {
        let mut a = [0u8; KEY_CAP];
        let mut b = [0u8; KEY_CAP];
        let n = key(b"a=b\nc", &mut a);
        assert_eq!(n, PRIVACY_KEY_PREFIX.len() + 64);
        assert_eq!(key(b"a=b\nc", &mut b), n);
        assert_eq!(&a[..n], &b[..n]);
        let text = core::str::from_utf8(&a[..n]).unwrap();
        assert!(text.starts_with(PRIVACY_KEY_PREFIX));
        assert!(text[PRIVACY_KEY_PREFIX.len()..].bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn distinct_handles_and_long_suffixes_do_not_alias() {
        let mut a = [0u8; KEY_CAP];
        let mut b = [0u8; KEY_CAP];
        let n = key(b"a=b", &mut a);
        let m = key(b"a_b", &mut b);
        assert_ne!(&a[..n], &b[..m]);
        let long_a = [b'9'; 128];
        let mut long_b = long_a;
        long_b[127] = b'8';
        let n = key(&long_a, &mut a);
        let m = key(&long_b, &mut b);
        assert_ne!(&a[..n], &b[..m]);
    }

    #[test]
    fn legacy_keys_remain_readable_for_existing_preferences() {
        let mut buf = [0u8; KEY_CAP];
        let n = legacy_key(b"+15550000", &mut buf);
        assert_eq!(&buf[..n], b"messages.privacy.v1.+15550000");
        let n = legacy_key(b"a=b\nc", &mut buf);
        assert_eq!(&buf[..n], b"messages.privacy.v1.a_b_c");
    }
}
