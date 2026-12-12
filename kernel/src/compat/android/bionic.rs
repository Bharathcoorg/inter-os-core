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

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

pub const ELFCLASS32: u8 = 1;
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1; // Little-endian

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3; // Shared object (.so)

pub const EM_ARM: u16 = 40;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

/// Absolute ceiling on the in-memory size one `PT_LOAD` segment may declare.
pub const MAX_SEGMENT_MEM_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted ratio of declared in-memory bytes to the ELF input length.
pub const MAX_SEGMENT_MEM_RATIO: usize = 100;
/// Additive slack so small legitimate segments are not refused by the ratio alone.
pub const SEGMENT_MEM_SLACK_BYTES: usize = 64 * 1024;

/// Output budget for one segment's in-memory image, derived only from the ELF
/// input length: `min(MAX_SEGMENT_MEM_BYTES, input_len *
/// MAX_SEGMENT_MEM_RATIO + SEGMENT_MEM_SLACK_BYTES)`.
/// WHY: `p_memsz` is an attacker-declared u64 in the program header and must
/// never size an allocation on its own; the budget is measured against the
/// bytes the ELF actually carries, so a tiny object that claims a huge image
/// is refused by number before any allocation is attempted.
pub fn segment_mem_limit(input_len: usize) -> usize {
    let ratio_bound = input_len
        .checked_mul(MAX_SEGMENT_MEM_RATIO)
        .and_then(|v| v.checked_add(SEGMENT_MEM_SLACK_BYTES))
        .unwrap_or(MAX_SEGMENT_MEM_BYTES);
    core::cmp::min(MAX_SEGMENT_MEM_BYTES, ratio_bound)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryProtection {
    None,
    ReadOnly,
    ReadWrite,
    ReadExecute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    TooSmall,
    InvalidMagic,
    UnsupportedClass,
    UnsupportedEndianness,
    UnsupportedMachine(u16),
    InvalidProgramHeaders,
    MemoryExhaustion,
    WxViolation,
}

/// A parsed and loaded ELF segment with its enforced memory protection state.
#[derive(Debug, Clone)]
pub struct LoadedSegment {
    pub vaddr: u64,
    pub memsz: usize,
    pub data: Vec<u8>,
    pub protection: MemoryProtection,
}

/// A loaded Android ELF shared object or executable.
#[derive(Debug, Clone)]
pub struct LoadedElf {
    pub is_64bit: bool,
    pub machine: u16,
    pub entry_point: u64,
    pub segments: Vec<LoadedSegment>,
    pub exported_symbols: BTreeMap<String, u64>,
}

impl LoadedElf {
    /// Parses and loads an Android ELF binary buffer with strict W^X policy.
    pub fn parse_and_load(elf_bytes: &[u8]) -> Result<Self, ElfError> {
        if elf_bytes.len() < 52 {
            return Err(ElfError::TooSmall);
        }

        if elf_bytes[0..4] != ELF_MAGIC {
            return Err(ElfError::InvalidMagic);
        }

        let class = elf_bytes[4];
        let endianness = elf_bytes[5];
        if endianness != ELFDATA2LSB {
            return Err(ElfError::UnsupportedEndianness);
        }

        let is_64bit = match class {
            ELFCLASS32 => false,
            ELFCLASS64 => true,
            _ => return Err(ElfError::UnsupportedClass),
        };

        let _e_type = u16::from_le_bytes([elf_bytes[16], elf_bytes[17]]);
        let e_machine = u16::from_le_bytes([elf_bytes[18], elf_bytes[19]]);

        if e_machine != EM_AARCH64 && e_machine != EM_X86_64 && e_machine != EM_ARM {
            return Err(ElfError::UnsupportedMachine(e_machine));
        }

        let (entry_point, phoff, phentsize, phnum) = if is_64bit {
            if elf_bytes.len() < 64 {
                return Err(ElfError::TooSmall);
            }
            let entry = u64::from_le_bytes(elf_bytes[24..32].try_into().unwrap());
            let off_u64 = u64::from_le_bytes(elf_bytes[32..40].try_into().unwrap());
            let off = usize::try_from(off_u64).map_err(|_| ElfError::InvalidProgramHeaders)?;
            let entsize = u16::from_le_bytes([elf_bytes[54], elf_bytes[55]]) as usize;
            let num = u16::from_le_bytes([elf_bytes[56], elf_bytes[57]]) as usize;
            (entry, off, entsize, num)
        } else {
            let entry = u32::from_le_bytes(elf_bytes[24..28].try_into().unwrap()) as u64;
            let off_u32 = u32::from_le_bytes(elf_bytes[28..32].try_into().unwrap());
            let off = usize::try_from(off_u32).map_err(|_| ElfError::InvalidProgramHeaders)?;
            let entsize = u16::from_le_bytes([elf_bytes[42], elf_bytes[43]]) as usize;
            let num = u16::from_le_bytes([elf_bytes[44], elf_bytes[45]]) as usize;
            (entry, off, entsize, num)
        };

        let min_phentsize = if is_64bit { 56 } else { 32 };
        if phentsize < min_phentsize {
            return Err(ElfError::InvalidProgramHeaders);
        }

        let ph_table_bytes = phnum
            .checked_mul(phentsize)
            .ok_or(ElfError::InvalidProgramHeaders)?;
        let ph_table_end = phoff
            .checked_add(ph_table_bytes)
            .ok_or(ElfError::InvalidProgramHeaders)?;
        if ph_table_end > elf_bytes.len() {
            return Err(ElfError::InvalidProgramHeaders);
        }

        let mut segments = Vec::new();

        // Input-derived budget for the in-memory image. Every declared
        // `p_memsz` is measured against this, and the cumulative image across
        // all segments is bounded by it too, so neither a single oversized
        // segment nor many modest ones can amplify a small ELF into an
        // arbitrary allocation.
        let mem_limit = segment_mem_limit(elf_bytes.len());
        let mut total_mem = 0usize;

        // Pass 1: Load segments into memory in RW mode (for relocations/initialization)
        for i in 0..phnum {
            let cur = i
                .checked_mul(phentsize)
                .and_then(|delta| phoff.checked_add(delta))
                .ok_or(ElfError::InvalidProgramHeaders)?;
            let cur_end = cur
                .checked_add(phentsize)
                .ok_or(ElfError::InvalidProgramHeaders)?;
            if cur_end > elf_bytes.len() {
                return Err(ElfError::InvalidProgramHeaders);
            }

            let (p_type, p_flags, p_offset_u64, p_vaddr, p_filesz_u64, p_memsz_u64) = if is_64bit {
                let p_type = u32::from_le_bytes(elf_bytes[cur..cur + 4].try_into().unwrap());
                let p_flags = u32::from_le_bytes(elf_bytes[cur + 4..cur + 8].try_into().unwrap());
                let p_offset = u64::from_le_bytes(elf_bytes[cur + 8..cur + 16].try_into().unwrap());
                let p_vaddr = u64::from_le_bytes(elf_bytes[cur + 16..cur + 24].try_into().unwrap());
                let p_filesz = u64::from_le_bytes(elf_bytes[cur + 32..cur + 40].try_into().unwrap());
                let p_memsz = u64::from_le_bytes(elf_bytes[cur + 40..cur + 48].try_into().unwrap());
                (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)
            } else {
                let p_type = u32::from_le_bytes(elf_bytes[cur..cur + 4].try_into().unwrap());
                let p_offset = u32::from_le_bytes(elf_bytes[cur + 4..cur + 8].try_into().unwrap()) as u64;
                let p_vaddr = u32::from_le_bytes(elf_bytes[cur + 8..cur + 12].try_into().unwrap()) as u64;
                let p_filesz = u32::from_le_bytes(elf_bytes[cur + 16..cur + 20].try_into().unwrap()) as u64;
                let p_memsz = u32::from_le_bytes(elf_bytes[cur + 20..cur + 24].try_into().unwrap()) as u64;
                let p_flags = u32::from_le_bytes(elf_bytes[cur + 24..cur + 28].try_into().unwrap());
                (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)
            };

            if p_type == PT_LOAD && p_memsz_u64 > 0 {
                let p_offset = usize::try_from(p_offset_u64).map_err(|_| ElfError::InvalidProgramHeaders)?;
                let p_filesz = usize::try_from(p_filesz_u64).map_err(|_| ElfError::InvalidProgramHeaders)?;
                let p_memsz = usize::try_from(p_memsz_u64).map_err(|_| ElfError::MemoryExhaustion)?;

                let file_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(ElfError::InvalidProgramHeaders)?;
                if file_end > elf_bytes.len() || p_filesz > p_memsz {
                    return Err(ElfError::InvalidProgramHeaders);
                }

                // WHY this precedes the allocation: `p_memsz` is attacker
                // declared. Refuse a segment whose in-memory image exceeds the
                // input-derived budget before `vec![0u8; p_memsz]` runs, and
                // bound the cumulative image so many segments cannot amplify
                // a small ELF into an arbitrary allocation.
                if p_memsz > mem_limit {
                    return Err(ElfError::MemoryExhaustion);
                }
                total_mem = total_mem
                    .checked_add(p_memsz)
                    .ok_or(ElfError::MemoryExhaustion)?;
                if total_mem > mem_limit {
                    return Err(ElfError::MemoryExhaustion);
                }

                // Check W^X invariant: segment MUST NOT declare both W and X
                let is_writable = (p_flags & PF_W) != 0;
                let is_executable = (p_flags & PF_X) != 0;
                if is_writable && is_executable {
                    return Err(ElfError::WxViolation);
                }

                let mut data = alloc::vec![0u8; p_memsz];
                data[..p_filesz].copy_from_slice(&elf_bytes[p_offset..file_end]);

                // Map initially as ReadWrite for loading/relocation
                let mut segment = LoadedSegment {
                    vaddr: p_vaddr,
                    memsz: p_memsz,
                    data,
                    protection: MemoryProtection::ReadWrite,
                };

                // Pass 2: Enforce final W^X protection
                if is_executable {
                    segment.protection = MemoryProtection::ReadExecute;
                } else if is_writable {
                    segment.protection = MemoryProtection::ReadWrite;
                } else {
                    segment.protection = MemoryProtection::ReadOnly;
                }

                segments.push(segment);
            }
        }

        Ok(Self {
            is_64bit,
            machine: e_machine,
            entry_point,
            segments,
            exported_symbols: BTreeMap::new(),
        })
    }
}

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
        let entry = format!("[BIONIC LOG prio={}] {}: {}", prio, tag, text);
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
        let new_alloc = self.memory_allocated_bytes.saturating_add(size);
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
    fn test_elf_parser_error_handling() {
        assert_eq!(LoadedElf::parse_and_load(&[]).unwrap_err(), ElfError::TooSmall);
        assert_eq!(LoadedElf::parse_and_load(&[0u8; 60]).unwrap_err(), ElfError::InvalidMagic);
    }

    /// Builds a minimal 64-bit little-endian ELF with one `PT_LOAD` per tuple
    /// in `segments` (`filesz`, attacker-declared `memsz`, `p_flags`). Payloads
    /// are laid out consecutively after the ELF header and program headers.
    fn build_elf(segments: &[(usize, u64, u32)]) -> Vec<u8> {
        let phnum = segments.len();
        let mut elf = Vec::new();
        // ELF header (64 bytes)
        elf.extend_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf.push(ELFCLASS64);
        elf.push(ELFDATA2LSB);
        elf.extend_from_slice(&[0u8; 10]); // e_ident padding to 16 bytes
        elf.extend_from_slice(&ET_DYN.to_le_bytes()); // e_type
        elf.extend_from_slice(&EM_X86_64.to_le_bytes()); // e_machine
        elf.extend_from_slice(&1u32.to_le_bytes()); // e_version
        elf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        elf.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
        elf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        elf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf.extend_from_slice(&(phnum as u16).to_le_bytes()); // e_phnum
        elf.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
        elf.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
        elf.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx

        // Program headers (56 bytes each); payloads follow all headers.
        let mut payload_offset = 64u64 + phnum as u64 * 56u64;
        for &(filesz, memsz, flags) in segments {
            elf.extend_from_slice(&PT_LOAD.to_le_bytes()); // p_type
            elf.extend_from_slice(&flags.to_le_bytes()); // p_flags
            elf.extend_from_slice(&payload_offset.to_le_bytes()); // p_offset
            elf.extend_from_slice(&0x1000u64.to_le_bytes()); // p_vaddr
            elf.extend_from_slice(&0x1000u64.to_le_bytes()); // p_paddr
            elf.extend_from_slice(&(filesz as u64).to_le_bytes()); // p_filesz
            elf.extend_from_slice(&memsz.to_le_bytes()); // p_memsz
            elf.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
            payload_offset += filesz as u64;
        }
        for &(filesz, _, _) in segments {
            elf.extend(core::iter::repeat(0u8).take(filesz));
        }
        elf
    }

    /// A tiny ELF that declares a huge `p_memsz` must be refused by the
    /// input-derived budget before any large allocation is attempted.
    #[test]
    fn elf_bounds_segment_memsz_budget_refuses_by_number() {
        let declared = 64u64 * 1024 * 1024;
        let elf = build_elf(&[(16, declared, PF_R)]);
        let limit = segment_mem_limit(elf.len());
        assert!(
            limit < 1024 * 1024,
            "a ~{}-byte ELF must not earn a MiB-scale budget",
            elf.len()
        );
        let err = LoadedElf::parse_and_load(&elf).unwrap_err();
        assert_eq!(err, ElfError::MemoryExhaustion);
        std::println!(
            "[ELF-BOUNDS] oversized memsz: input={} declared_memsz={} limit={}",
            elf.len(),
            declared,
            limit
        );
    }

    /// Many modest segments whose sum exceeds the budget must be refused even
    /// though each one is under the per-segment cap: the cumulative image is
    /// bounded, not just each segment.
    #[test]
    fn elf_bounds_cumulative_memsz_budget_refuses_many_segments() {
        let per = 48u64 * 1024;
        let elf = build_elf(&[(16, per, PF_R), (16, per, PF_R)]);
        let limit = segment_mem_limit(elf.len());
        assert!(per as usize <= limit, "each segment is under the per-segment cap");
        assert!((per * 2) as usize > limit, "the sum exceeds the budget");
        let err = LoadedElf::parse_and_load(&elf).unwrap_err();
        assert_eq!(err, ElfError::MemoryExhaustion);
        std::println!(
            "[ELF-BOUNDS] cumulative bomb: input={} per_segment={} total={} limit={}",
            elf.len(),
            per,
            per * 2,
            limit
        );
    }

    /// A legitimate small segment within budget must still load, with its
    /// W^X protection applied.
    #[test]
    fn elf_bounds_legitimate_segment_still_loads() {
        let elf = build_elf(&[(16, 16, PF_R)]);
        let loaded = LoadedElf::parse_and_load(&elf).expect("a small legitimate segment must load");
        assert_eq!(loaded.segments.len(), 1);
        assert_eq!(loaded.segments[0].protection, MemoryProtection::ReadOnly);
        assert_eq!(loaded.segments[0].memsz, 16);
    }

    #[test]
    fn elf_rejects_undersized_phentsize_and_phoff_overflow() {
        let mut elf = build_elf(&[(16, 16, PF_R)]);
        // Set e_phentsize (offset 54..56 in 64-bit ELF) to 32 (< 56)
        elf[54..56].copy_from_slice(&32u16.to_le_bytes());
        assert_eq!(
            LoadedElf::parse_and_load(&elf).unwrap_err(),
            ElfError::InvalidProgramHeaders
        );

        // Set valid phentsize=56, but overflowing e_phoff (offset 32..40)
        let mut elf2 = build_elf(&[(16, 16, PF_R)]);
        elf2[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
        assert_eq!(
            LoadedElf::parse_and_load(&elf2).unwrap_err(),
            ElfError::InvalidProgramHeaders
        );
    }
}

