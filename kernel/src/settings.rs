// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Persistent system settings service & hardware capability inventory.
//!
//! Settings are authoritative kernel state mirrored to a crash-consistent ATA
//! journal. Userspace accesses them through capability-checked syscalls.
//! Includes explicit hardware availability auditing so features without physical
//! or virtual hardware report 'unavailable' rather than pretending to function.

use alloc::vec::Vec;
use spin::Mutex;

const MAX: usize = 4096;
// Journal kind 3 is reserved for publisher trust roots. Settings use the
// newly allocated kind 10 so unrelated metadata can never overwrite each other.
const KIND: u8 = 10;

/// Hardware availability status for system settings and features.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareAvailability {
    /// Hardware controller is physically present and operating.
    Available,
    /// Controller is simulated through a virtual device (e.g. QEMU).
    SimulatedVirtual,
    /// Hardware controller is not present on this platform.
    Unavailable,
}

impl HardwareAvailability {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::SimulatedVirtual => "simulated",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Standard setting category namespaces.
pub const SETTING_CATEGORIES: &[&'static str] = &[
    "wifi",
    "bluetooth",
    "cellular",
    "display",
    "sound",
    "notifications",
    "battery",
    "storage",
    "apps",
    "permissions",
    "security",
    "privacy",
    "users",
    "accessibility",
    "developer",
    "updates",
    "datetime",
    "language",
    "about",
];

/// Returns the honest hardware availability status for a setting category.
pub fn get_hardware_status(category: &str) -> HardwareAvailability {
    match category {
        "display" => HardwareAvailability::Available,     // DRM/KMS scanout 720x1440
        "storage" => HardwareAvailability::Available,     // Primary ATA + Persistent secondary ATA
        "sound" => HardwareAvailability::Available,       // PC speaker hardware timer
        "battery" => HardwareAvailability::SimulatedVirtual, // QEMU PMIC battery model
        "sensors" => HardwareAvailability::SimulatedVirtual, // QEMU virtual sensor bus
        "wifi" => HardwareAvailability::Unavailable,      // No physical Wi-Fi controller on x86 virt
        "bluetooth" => HardwareAvailability::Unavailable, // No physical BT controller on x86 virt
        "cellular" => HardwareAvailability::Unavailable,  // No physical baseband modem on x86 virt
        _ => HardwareAvailability::Available,
    }
}

pub struct SettingsStore {
    data: Vec<u8>,
    generation: u64,
    recovered: bool,
}

impl SettingsStore {
    pub const fn new() -> Self {
        Self {
            data: Vec::new(),
            generation: 0,
            recovered: false,
        }
    }

    pub fn get(&self, key: &str, out: &mut [u8]) -> usize {
        let mut pos = MAGIC.len();
        while let Some((end, name, value)) = record_at(&self.data, pos) {
            if name == key {
                let n = value.len().min(out.len());
                out[..n].copy_from_slice(&value[..n]);
                return n;
            }
            pos = end;
        }
        0
    }

    fn replacement(&self, key: &str, value: &[u8]) -> Result<Vec<u8>, ()> {
        if !self.recovered || !valid_setting(key, value) { return Err(()); }
        let mut next = Vec::new();
        next.try_reserve(MAX).map_err(|_| ())?;
        next.extend_from_slice(MAGIC);
        let mut pos = MAGIC.len();
        while pos < self.data.len() {
            let (end, name, old) = record_at(&self.data, pos).ok_or(())?;
            if name != key { append_record(&mut next, name, old)?; }
            pos = end;
        }
        append_record(&mut next, key, value)?;
        Ok(next)
    }

    pub fn set(&mut self, key: &str, value: &[u8]) -> Result<(), ()> {
        let next = self.replacement(key, value)?;
        let generation = match crate::storage::persistent::commit_kind(&next, KIND) {
            Ok(g) => g,
            Err(_) => {
                // A failed flush may leave an uncertain durable generation.
                self.recovered = false;
                return Err(());
            }
        };
        self.data = next;
        self.generation = generation;
        Ok(())
    }

    pub fn snapshot(&self, out: &mut [u8]) -> usize {
        let n = self.data.len().min(out.len());
        out[..n].copy_from_slice(&self.data[..n]);
        n
    }
}

// A length-framed format is required because settings carry binary values
// (calendar records, preferences and application state), not just text.
const MAGIC: &[u8; 4] = b"IST2";

fn valid_setting(key: &str, value: &[u8]) -> bool {
    !key.is_empty() && key.len() <= 96 && value.len() <= 512
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn record_at(data: &[u8], pos: usize) -> Option<(usize, &str, &[u8])> {
    let header = data.get(pos..pos.checked_add(3)?)?;
    let key_len = header[0] as usize;
    let value_len = u16::from_le_bytes([header[1], header[2]]) as usize;
    let start = pos.checked_add(3)?;
    let value_start = start.checked_add(key_len)?;
    let end = value_start.checked_add(value_len)?;
    let key = core::str::from_utf8(data.get(start..value_start)?).ok()?;
    let value = data.get(value_start..end)?;
    if !valid_setting(key, value) { return None; }
    Some((end, key, value))
}

fn append_record(out: &mut Vec<u8>, key: &str, value: &[u8]) -> Result<(), ()> {
    if !valid_setting(key, value) || out.len() + 3 + key.len() + value.len() > MAX {
        return Err(());
    }
    out.push(key.len() as u8);
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn decode_snapshot(data: &[u8]) -> Result<Vec<u8>, ()> {
    if data.len() > MAX { return Err(()); }
    let mut keys = alloc::collections::BTreeSet::new();
    let mut out = Vec::new();
    out.try_reserve(MAX).map_err(|_| ())?;
    out.extend_from_slice(MAGIC);
    if data.starts_with(MAGIC) {
        let mut pos = MAGIC.len();
        while pos < data.len() {
            let (end, key, value) = record_at(data, pos).ok_or(())?;
            if !keys.insert(key) { return Err(()); }
            append_record(&mut out, key, value)?;
            pos = end;
        }
    } else if !data.is_empty() {
        // Read legacy line records without dropping embedded binary bytes.
        // Legacy records already split by newlines cannot be reconstructed.
        if !data.ends_with(b"\n") { return Err(()); }
        for line in data[..data.len()-1].split(|&b| b == b'\n') {
            let eq = line.iter().position(|&b| b == b'=').ok_or(())?;
            let key = core::str::from_utf8(&line[..eq]).map_err(|_| ())?;
            if !keys.insert(key) { return Err(()); }
            append_record(&mut out, key, &line[eq+1..])?;
        }
    }
    Ok(out)
}

pub static SETTINGS: Mutex<SettingsStore> = Mutex::new(SettingsStore::new());

pub fn init() {
    let mut buf = [0u8; MAX];
    let mut s = SETTINGS.lock();
    if s.recovered { return; }
    match crate::storage::persistent::load_latest_kind(&mut buf, KIND) {
        Ok(Some((generation, len))) if len <= buf.len() => {
            match decode_snapshot(&buf[..len]) {
                Ok(data) => {
                    s.data = data;
                    s.generation = generation;
                    s.recovered = true;
                }
                Err(_) => crate::serial_println!("[SETTINGS] Invalid durable record; writes disabled"),
            }
        }
        Ok(None) => {
        let defaults = concat!(
            "power.profile=balanced\n",
            "ui.theme=interos-default\n",
            "ui.brightness.auto=true\n",
            "wifi.hardware=unavailable\n",
            "bluetooth.hardware=unavailable\n",
            "cellular.hardware=unavailable\n",
            "display.resolution=720x1440\n",
            "sound.volume=75\n",
            "notifications.dnd=false\n",
            "security.lock_timeout=30\n",
            "users.multiuser_enabled=true\n",
            "about.os_name=InterOS Core\n",
            "about.os_version=0.1.0\n"
        ).as_bytes();

        if let Ok(data) = decode_snapshot(defaults) {
        if let Ok(g) = crate::storage::persistent::commit_kind(&data, KIND) {
            s.data = data;
            s.generation = g;
            s.recovered = true;
        }
        }
        }
        _ => {
            // A failed read is not a blank disk. Preserve existing durable state.
            crate::serial_println!("[SETTINGS] Recovery failed; writes disabled");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_rejects_ambiguous_or_incomplete_records() {
        assert!(decode_snapshot(b"ui.theme=default\n").is_ok());
        assert!(decode_snapshot(b"ui.theme=a\nui.theme=b\n").is_err());
        assert!(decode_snapshot(b"ui.theme=partial").is_err());
        assert!(decode_snapshot(b"=value\n").is_err());
        assert!(decode_snapshot(b"IST2\x01\xff\x01k").is_err());
    }

    #[test]
    fn binary_values_survive_replacement_and_reload() {
        let mut s = SettingsStore::new();
        s.data = decode_snapshot(b"ui.theme=default\n").unwrap();
        s.recovered = true;
        s.data = s.replacement("calendar.events.v1", &[2, 10, 0, 13, b'=']).unwrap();
        s.data = decode_snapshot(&s.data).unwrap();
        let mut value = [0u8; 8];
        assert_eq!(s.get("calendar.events.v1", &mut value), 5);
        assert_eq!(&value[..5], &[2, 10, 0, 13, b'=']);
        assert_eq!(s.get("ui.theme", &mut value), 7);
    }

    #[test]
    fn writes_are_refused_until_recovery() {
        let mut s = SettingsStore::new();
        assert!(s.set("ui.theme", b"new").is_err());
        assert_eq!(s.generation, 0);
        assert!(s.data.is_empty());
    }
}
