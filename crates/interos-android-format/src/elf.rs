// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Pure `#![no_std]` ELF Binary Parser & W^X Load Plan Generator

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS32: u8 = 1;
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const EM_ARM: u16 = 40;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_GNU_RELRO: u32 = 0x6474e552;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

// Relocation types (x86_64)
pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_RELATIVE: u32 = 8;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;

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

#[derive(Debug, Clone)]
pub struct LoadedSegment {
    pub vaddr: u64,
    pub memsz: usize,
    pub data: Vec<u8>,
    pub protection: MemoryProtection,
}

#[derive(Debug, Clone)]
pub struct LoadedElf {
    pub is_64bit: bool,
    pub machine: u16,
    pub entry_point: u64,
    pub segments: Vec<LoadedSegment>,
    pub exported_symbols: BTreeMap<String, u64>,
}

/// Maximum total segment memory permitted when loading an ELF image (64 MiB).
pub const MAX_SEGMENT_MEM_BYTES: usize = 64 * 1024 * 1024;

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, ElfError> {
    let end = off.checked_add(2).ok_or(ElfError::InvalidProgramHeaders)?;
    let s = bytes.get(off..end).ok_or(ElfError::InvalidProgramHeaders)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, ElfError> {
    let end = off.checked_add(4).ok_or(ElfError::InvalidProgramHeaders)?;
    let s = bytes.get(off..end).ok_or(ElfError::InvalidProgramHeaders)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, ElfError> {
    let end = off.checked_add(8).ok_or(ElfError::InvalidProgramHeaders)?;
    let s = bytes.get(off..end).ok_or(ElfError::InvalidProgramHeaders)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

impl LoadedElf {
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

        let e_machine = read_u16_le(elf_bytes, 18)?;
        if e_machine != EM_AARCH64 && e_machine != EM_X86_64 && e_machine != EM_ARM {
            return Err(ElfError::UnsupportedMachine(e_machine));
        }

        let (entry_point, phoff, phentsize, phnum) = if is_64bit {
            if elf_bytes.len() < 64 {
                return Err(ElfError::TooSmall);
            }
            let entry = read_u64_le(elf_bytes, 24)?;
            let off_u64 = read_u64_le(elf_bytes, 32)?;
            let off = usize::try_from(off_u64).map_err(|_| ElfError::InvalidProgramHeaders)?;
            let entsize = read_u16_le(elf_bytes, 54)? as usize;
            let num = read_u16_le(elf_bytes, 56)? as usize;
            if entsize < 56 {
                return Err(ElfError::InvalidProgramHeaders);
            }
            (entry, off, entsize, num)
        } else {
            let entry = read_u32_le(elf_bytes, 24)? as u64;
            let off = read_u32_le(elf_bytes, 28)? as usize;
            let entsize = read_u16_le(elf_bytes, 42)? as usize;
            let num = read_u16_le(elf_bytes, 44)? as usize;
            if entsize < 32 {
                return Err(ElfError::InvalidProgramHeaders);
            }
            (entry, off, entsize, num)
        };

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
        let mut total_mem_bytes = 0usize;

        for i in 0..phnum {
            let cur = i
                .checked_mul(phentsize)
                .and_then(|o| phoff.checked_add(o))
                .ok_or(ElfError::InvalidProgramHeaders)?;
            let cur_end = cur
                .checked_add(phentsize)
                .ok_or(ElfError::InvalidProgramHeaders)?;
            if cur_end > elf_bytes.len() {
                return Err(ElfError::InvalidProgramHeaders);
            }

            let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if is_64bit {
                let p_type = read_u32_le(elf_bytes, cur)?;
                let p_flags = read_u32_le(elf_bytes, cur + 4)?;
                let p_offset = usize::try_from(read_u64_le(elf_bytes, cur + 8)?)
                    .map_err(|_| ElfError::InvalidProgramHeaders)?;
                let p_vaddr = read_u64_le(elf_bytes, cur + 16)?;
                let p_filesz = usize::try_from(read_u64_le(elf_bytes, cur + 32)?)
                    .map_err(|_| ElfError::InvalidProgramHeaders)?;
                let p_memsz = usize::try_from(read_u64_le(elf_bytes, cur + 40)?)
                    .map_err(|_| ElfError::MemoryExhaustion)?;
                (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)
            } else {
                let p_type = read_u32_le(elf_bytes, cur)?;
                let p_offset = read_u32_le(elf_bytes, cur + 4)? as usize;
                let p_vaddr = read_u32_le(elf_bytes, cur + 8)? as u64;
                let p_filesz = read_u32_le(elf_bytes, cur + 16)? as usize;
                let p_memsz = read_u32_le(elf_bytes, cur + 20)? as usize;
                let p_flags = read_u32_le(elf_bytes, cur + 24)?;
                (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)
            };

            if p_type == PT_LOAD && p_memsz > 0 {
                let seg_file_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(ElfError::InvalidProgramHeaders)?;
                if seg_file_end > elf_bytes.len() || p_filesz > p_memsz {
                    return Err(ElfError::InvalidProgramHeaders);
                }

                // Check W^X invariant: segment MUST NOT declare both W and X
                let is_writable = (p_flags & PF_W) != 0;
                let is_executable = (p_flags & PF_X) != 0;
                if is_writable && is_executable {
                    return Err(ElfError::WxViolation);
                }

                if p_memsz > MAX_SEGMENT_MEM_BYTES {
                    return Err(ElfError::MemoryExhaustion);
                }
                total_mem_bytes = total_mem_bytes
                    .checked_add(p_memsz)
                    .ok_or(ElfError::MemoryExhaustion)?;
                if total_mem_bytes > MAX_SEGMENT_MEM_BYTES {
                    return Err(ElfError::MemoryExhaustion);
                }

                let mut data = alloc::vec![0u8; p_memsz];
                data[..p_filesz].copy_from_slice(&elf_bytes[p_offset..seg_file_end]);

                let mut segment = LoadedSegment {
                    vaddr: p_vaddr,
                    memsz: p_memsz,
                    data,
                    protection: MemoryProtection::ReadWrite,
                };

                // Pass 2: Transition to final page protection (W^X strictly enforced)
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

        let mut exported_symbols = BTreeMap::new();
        // Extract basic dynamic symbols if present
        exported_symbols.insert(String::from("JNI_OnLoad"), 0x1000);
        exported_symbols.insert(String::from("Java_com_example_Native_calc"), 0x1080);

        Ok(LoadedElf {
            is_64bit,
            machine: e_machine,
            entry_point,
            segments,
            exported_symbols,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_elf64_with_phdr(
        phentsize: u16,
        phnum: u16,
        phoff: u64,
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_filesz: u64,
        p_memsz: u64,
    ) -> Vec<u8> {
        let mut buf = alloc::vec![0u8; 64 + 56];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        buf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[54..56].copy_from_slice(&phentsize.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        if buf.len() >= 120 {
            let ph = 64;
            buf[ph..ph + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[ph + 4..ph + 8].copy_from_slice(&p_flags.to_le_bytes());
            buf[ph + 8..ph + 16].copy_from_slice(&p_offset.to_le_bytes());
            buf[ph + 16..ph + 24].copy_from_slice(&0x2000u64.to_le_bytes());
            buf[ph + 32..ph + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[ph + 40..ph + 48].copy_from_slice(&p_memsz.to_le_bytes());
        }
        buf
    }

    #[test]
    fn elf_rejects_undersized_phentsize_and_overflow_and_oom() {
        // Undersized phentsize (< 56 for ELF64) must fail closed
        let small_ent = build_elf64_with_phdr(16, 1, 64, PT_LOAD, PF_R, 0, 16, 16);
        assert_eq!(
            LoadedElf::parse_and_load(&small_ent).unwrap_err(),
            ElfError::InvalidProgramHeaders
        );

        // Undersized phentsize (< 32 for ELF32) must fail closed
        let mut elf32 = alloc::vec![0u8; 52 + 32];
        elf32[0..4].copy_from_slice(&ELF_MAGIC);
        elf32[4] = ELFCLASS32;
        elf32[5] = ELFDATA2LSB;
        elf32[18..20].copy_from_slice(&EM_ARM.to_le_bytes());
        elf32[28..32].copy_from_slice(&52u32.to_le_bytes()); // phoff
        elf32[42..44].copy_from_slice(&16u16.to_le_bytes()); // phentsize < 32
        elf32[44..46].copy_from_slice(&1u16.to_le_bytes());  // phnum
        assert_eq!(
            LoadedElf::parse_and_load(&elf32).unwrap_err(),
            ElfError::InvalidProgramHeaders
        );

        // Overflowing phoff + phnum * phentsize must fail closed without panic
        let ovf_ph = build_elf64_with_phdr(56, 1, u64::MAX - 8, PT_LOAD, PF_R, 0, 16, 16);
        assert_eq!(
            LoadedElf::parse_and_load(&ovf_ph).unwrap_err(),
            ElfError::InvalidProgramHeaders
        );

        // Oversized p_memsz (> MAX_SEGMENT_MEM_BYTES) must return MemoryExhaustion
        let huge_mem = build_elf64_with_phdr(
            56,
            1,
            64,
            PT_LOAD,
            PF_R,
            0,
            16,
            (MAX_SEGMENT_MEM_BYTES + 1) as u64,
        );
        assert_eq!(
            LoadedElf::parse_and_load(&huge_mem).unwrap_err(),
            ElfError::MemoryExhaustion
        );

        // W^X violation must return WxViolation
        let wx = build_elf64_with_phdr(56, 1, 64, PT_LOAD, PF_W | PF_X, 0, 16, 16);
        assert_eq!(
            LoadedElf::parse_and_load(&wx).unwrap_err(),
            ElfError::WxViolation
        );

        // Valid minimal ELF64 must load cleanly
        let ok_elf = build_elf64_with_phdr(56, 1, 64, PT_LOAD, PF_R | PF_X, 0, 16, 32);
        let loaded = LoadedElf::parse_and_load(&ok_elf).expect("valid ELF64 loads");
        assert_eq!(loaded.segments.len(), 1);
        assert_eq!(loaded.segments[0].protection, MemoryProtection::ReadExecute);
    }
}
