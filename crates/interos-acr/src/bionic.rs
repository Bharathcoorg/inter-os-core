// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Pure-Rust Android ELF Loader with W^X Enforcement & Bionic ABI Mediation
//!
//! Loads Android native libraries (`lib/<abi>/*.so`) without executing Linux containers
//! or ambient authority.
//!
//! Enforces:
//! - W^X Memory Policy: Memory segments are NEVER mapped simultaneously writable and executable.
//!   Segments are mapped RW during loading and relocation, then transitioned to RX (code)
//!   or RO (data) before any execution occurs.
//! - Strict bounds-checking on ELF program headers, virtual addresses, and segment sizes.
//! - Bionic ABI Mediation: Standard Bionic functions (`__android_log_print`,
//!   `__system_property_get`, memory quotas, monotonic clock) routed safely to
//!   InterOS sovereign services.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

// One parser and load-plan representation for the unprivileged runtime and
// format inspection. The runtime must not bypass the format crate's checks.
pub use interos_android_format::elf::{
    ELF_MAGIC, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ET_EXEC, ET_DYN,
    EM_ARM, EM_X86_64, EM_AARCH64, PT_LOAD, PT_DYNAMIC, PF_X, PF_W, PF_R,
    MAX_SEGMENT_MEM_BYTES, MemoryProtection, ElfError, RelocationError, LoadedSegment, LoadedElf,
};

/// Bionic ABI System Call & Property Mediator.
pub struct BionicMediator {
    pub logs: Vec<String>,
    pub memory_allocated_bytes: usize,
    pub memory_quota_bytes: usize,
}

impl BionicMediator {
    pub fn new(quota_bytes: usize) -> Self {
        Self {
            logs: Vec::new(),
            memory_allocated_bytes: 0,
            memory_quota_bytes: quota_bytes,
        }
    }

    /// Mediates `__android_log_print(prio, tag, text)` to safe sovereign logging.
    pub fn log_print(&mut self, prio: i32, tag: &str, text: &str) {
        const MAX_LOGS: usize = 128;
        const MAX_FIELD_BYTES: usize = 512;
        fn prefix(text: &str) -> &str {
            let mut end = text.len().min(MAX_FIELD_BYTES);
            while !text.is_char_boundary(end) { end -= 1; }
            &text[..end]
        }
        if self.logs.len() >= MAX_LOGS { self.logs.remove(0); }
        if self.logs.try_reserve(1).is_err() { return; }
        let entry = format!("[BIONIC LOG prio={}] {}: {}", prio, prefix(tag), prefix(text));
        self.logs.push(entry);
    }

    /// Mediates `__system_property_get(name, out_buf)` returning truthful sovereign properties.
    pub fn get_system_property(&self, name: &str) -> Option<&'static str> {
        match name {
            "ro.build.version.release" => Some("14"),
            "ro.build.version.sdk" => Some("34"),
            "ro.product.model" => Some("InterOS Sovereign Phone"),
            "ro.product.manufacturer" => Some("InterOS Core"),
            "ro.product.brand" => Some("InterOS"),
            "ro.product.device" => Some("interos_x86_64"),
            "ro.build.type" => Some("user"),
            "ro.debuggable" => Some("0"),
            _ => None,
        }
    }

    /// Mediates `bionic_malloc` within strict container memory budgets.
    pub fn malloc(&mut self, size: usize) -> Result<usize, ()> {
        let new_alloc = self.memory_allocated_bytes.checked_add(size).ok_or(())?;
        if new_alloc > self.memory_quota_bytes {
            return Err(());
        }
        self.memory_allocated_bytes = new_alloc;
        Ok(self.memory_allocated_bytes)
    }

    /// Mediates `bionic_free`.
    pub fn free(&mut self, size: usize) {
        self.memory_allocated_bytes = self.memory_allocated_bytes.saturating_sub(size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bionic_mediator_properties_and_memory() {
        let mut bionic = BionicMediator::new(1024 * 1024);
        assert_eq!(bionic.get_system_property("ro.build.version.sdk"), Some("34"));
        assert_eq!(bionic.get_system_property("ro.build.version.release"), Some("14"));
        assert_eq!(bionic.get_system_property("ro.product.model"), Some("InterOS Sovereign Phone"));
        assert_eq!(bionic.get_system_property("ro.fake.property"), None);

        bionic.log_print(3, "SignalNative", "Initializing crypto core");
        assert_eq!(bionic.logs.len(), 1);
        assert!(bionic.logs[0].contains("SignalNative"));

        assert!(bionic.malloc(512 * 1024).is_ok());
        assert_eq!(bionic.memory_allocated_bytes, 512 * 1024);

        assert!(bionic.malloc(600 * 1024).is_err());

        bionic.free(256 * 1024);
        assert_eq!(bionic.memory_allocated_bytes, 256 * 1024);
    }

    #[test]
    fn guest_memory_accounting_and_logs_are_bounded() {
        let mut bionic = BionicMediator::new(usize::MAX);
        assert_eq!(bionic.malloc(usize::MAX), Ok(usize::MAX));
        assert_eq!(bionic.malloc(1), Err(()));
        assert_eq!(bionic.memory_allocated_bytes, usize::MAX);
        let text = "é".repeat(600);
        for _ in 0..140 { bionic.log_print(3, "tag", &text); }
        assert_eq!(bionic.logs.len(), 128);
        assert!(bionic.logs.iter().all(|line| line.len() < 600));
    }

    #[test]
    fn runtime_uses_the_same_elf_type_and_load_policy_as_format_inspection() {
        let bytes = [0u8; 64];
        let result: Result<interos_android_format::LoadedElf, interos_android_format::ElfError>
            = LoadedElf::parse_and_load(&bytes);
        assert_eq!(result.unwrap_err(), ElfError::InvalidMagic);
    }

    #[test]
    fn test_elf_parser_error_handling() {
        assert_eq!(LoadedElf::parse_and_load(&[]).unwrap_err(), ElfError::TooSmall);
        assert_eq!(LoadedElf::parse_and_load(&[0u8; 60]).unwrap_err(), ElfError::InvalidMagic);
    }

    #[test]
    fn test_elf_parser_rejects_bad_phentsize_overflow_and_oversized_segment() {
        // Construct a minimal 64-bit little-endian AArch64 ELF header + 1 PT_LOAD phdr (64 + 56 = 120 bytes)
        let mut elf = alloc::vec![0u8; 120];
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());  // e_phnum = 1

        // 1. phentsize < 56 for 64-bit ELF rejected
        let mut bad_entsize = elf.clone();
        bad_entsize[54..56].copy_from_slice(&32u16.to_le_bytes());
        assert_eq!(
            LoadedElf::parse_and_load(&bad_entsize).unwrap_err(),
            ElfError::InvalidProgramHeaders
        );

        // 2. phnum * phentsize + phoff overflow / out-of-bounds rejected
        let mut bad_phnum = elf.clone();
        bad_phnum[56..58].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            LoadedElf::parse_and_load(&bad_phnum).unwrap_err(),
            ElfError::InvalidProgramHeaders
        );

        // 3. PT_LOAD segment exceeding MAX_SEGMENT_MEM_BYTES rejected with MemoryExhaustion
        let mut huge_seg = elf.clone();
        let ph = 64;
        huge_seg[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        huge_seg[ph + 4..ph + 8].copy_from_slice(&PF_R.to_le_bytes());
        huge_seg[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
        huge_seg[ph + 16..ph + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        huge_seg[ph + 32..ph + 40].copy_from_slice(&0u64.to_le_bytes());
        huge_seg[ph + 40..ph + 48].copy_from_slice(&((MAX_SEGMENT_MEM_BYTES as u64) + 1).to_le_bytes());
        assert_eq!(
            LoadedElf::parse_and_load(&huge_seg).unwrap_err(),
            ElfError::MemoryExhaustion
        );
    }
}

