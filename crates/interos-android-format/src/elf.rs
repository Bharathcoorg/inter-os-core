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

/// Read defined, externally visible dynamic symbols from bounded ELF section
/// tables. Sectionless images have no exports through this reader; PT_DYNAMIC
/// symbol discovery is a separate loader capability.
fn read_dynamic_exports(bytes: &[u8], is_64: bool, segments: &[LoadedSegment]) -> Result<BTreeMap<String, u64>, ElfError> {
    let mut exports = BTreeMap::new();
    let (off, entry_size, count) = if is_64 {
        (usize::try_from(read_u64_le(bytes, 40)?).map_err(|_| ElfError::InvalidProgramHeaders)?,
         read_u16_le(bytes, 58)? as usize, read_u16_le(bytes, 60)? as usize)
    } else {
        (read_u32_le(bytes, 32)? as usize, read_u16_le(bytes, 46)? as usize,
         read_u16_le(bytes, 48)? as usize)
    };
    if off == 0 && count == 0 { return Ok(exports); }
    if count == 0 || count > 4096 || entry_size < if is_64 { 64 } else { 40 } {
        return Err(ElfError::InvalidProgramHeaders);
    }
    let end = count.checked_mul(entry_size).and_then(|n| off.checked_add(n))
        .ok_or(ElfError::InvalidProgramHeaders)?;
    if end > bytes.len() { return Err(ElfError::InvalidProgramHeaders); }
    let range = |section: usize| -> Result<(usize, usize), ElfError> {
        let (start, size) = if is_64 {
            (read_u64_le(bytes, section + 24)?, read_u64_le(bytes, section + 32)?)
        } else {
            (read_u32_le(bytes, section + 16)? as u64, read_u32_le(bytes, section + 20)? as u64)
        };
        let start = usize::try_from(start).map_err(|_| ElfError::InvalidProgramHeaders)?;
        let size = usize::try_from(size).map_err(|_| ElfError::InvalidProgramHeaders)?;
        let end = start.checked_add(size).ok_or(ElfError::InvalidProgramHeaders)?;
        if end > bytes.len() { return Err(ElfError::InvalidProgramHeaders); }
        Ok((start, end))
    };
    let mut scanned = 0usize;
    for index in 0..count {
        let section = off + index * entry_size;
        if read_u32_le(bytes, section + 4)? != 11 { continue; } // SHT_DYNSYM
        let link = read_u32_le(bytes, section + if is_64 { 40 } else { 24 })? as usize;
        if link >= count { return Err(ElfError::InvalidProgramHeaders); }
        let strings_section = off + link * entry_size;
        if read_u32_le(bytes, strings_section + 4)? != 3 { return Err(ElfError::InvalidProgramHeaders); }
        let (str_start, str_end) = range(strings_section)?;
        let strings = &bytes[str_start..str_end];
        let (start, end) = range(section)?;
        let sym_size = if is_64 { 24 } else { 16 };
        let declared = if is_64 { read_u64_le(bytes, section + 56)? } else { read_u32_le(bytes, section + 36)? as u64 };
        if declared != sym_size as u64 || (end - start) % sym_size != 0 {
            return Err(ElfError::InvalidProgramHeaders);
        }
        scanned = scanned.checked_add((end - start) / sym_size).ok_or(ElfError::MemoryExhaustion)?;
        if scanned > 8192 { return Err(ElfError::MemoryExhaustion); }
        for symbol in (start..end).step_by(sym_size) {
            let name = read_u32_le(bytes, symbol)? as usize;
            let (info, other, shndx, value) = if is_64 {
                (bytes[symbol + 4], bytes[symbol + 5], read_u16_le(bytes, symbol + 6)?, read_u64_le(bytes, symbol + 8)?)
            } else {
                (bytes[symbol + 12], bytes[symbol + 13], read_u16_le(bytes, symbol + 14)?, read_u32_le(bytes, symbol + 4)? as u64)
            };
            if name == 0 || shndx == 0 || shndx as usize >= count
                || !matches!(info >> 4, 1 | 2) || !matches!(info & 15, 0 | 1 | 2)
                || !matches!(other & 3, 0 | 3) { continue; }
            let tail = strings.get(name..).ok_or(ElfError::InvalidProgramHeaders)?;
            let limit = tail.len().min(257);
            let len = tail[..limit].iter().position(|&b| b == 0)
                .ok_or(ElfError::InvalidProgramHeaders)?;
            let name = core::str::from_utf8(&tail[..len]).map_err(|_| ElfError::InvalidProgramHeaders)?;
            if name.is_empty() || !segments.iter().any(|segment| value >= segment.vaddr
                && value - segment.vaddr < segment.memsz as u64
                && (info & 15 != 2 || segment.protection == MemoryProtection::ReadExecute)) { continue; }
            if let Some(previous) = exports.insert(String::from(name), value) {
                if previous != value { return Err(ElfError::InvalidProgramHeaders); }
            }
        }
    }
    Ok(exports)
}

/// Refusals from the dependency-free ELF64 relative relocation loader.
/// The output is an owned load plan, not executable mappings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelocationError {
    Elf(ElfError),
    UnsupportedAbi,
    UnsupportedDynamicLink,
    InvalidDynamicTable,
    InvalidTarget,
    AddressOverflow,
}

impl From<ElfError> for RelocationError {
    fn from(error: ElfError) -> Self { Self::Elf(error) }
}

const MAX_RELATIVE_RELOCATIONS: usize = 65_536;
const R_AARCH64_RELATIVE: u32 = 1027;

/// Read a virtual-address interval only if it is backed by bytes in PT_LOAD.
fn elf64_file_range(bytes: &[u8], addr: u64, size: usize) -> Result<&[u8], RelocationError> {
    let phoff = usize::try_from(read_u64_le(bytes, 32)?).map_err(|_| RelocationError::AddressOverflow)?;
    let stride = read_u16_le(bytes, 54)? as usize;
    let count = read_u16_le(bytes, 56)? as usize;
    for i in 0..count {
        let ph = phoff.checked_add(i.checked_mul(stride).ok_or(RelocationError::AddressOverflow)?)
            .ok_or(RelocationError::AddressOverflow)?;
        if read_u32_le(bytes, ph)? != PT_LOAD { continue; }
        let file = read_u64_le(bytes, ph + 8)?;
        let vaddr = read_u64_le(bytes, ph + 16)?;
        let filesz = read_u64_le(bytes, ph + 32)?;
        let Some(delta) = addr.checked_sub(vaddr) else { continue; };
        if delta.checked_add(size as u64).is_none_or(|end| end > filesz) { continue; }
        let start = usize::try_from(file.checked_add(delta).ok_or(RelocationError::AddressOverflow)?)
            .map_err(|_| RelocationError::AddressOverflow)?;
        let end = start.checked_add(size).ok_or(RelocationError::AddressOverflow)?;
        return bytes.get(start..end).ok_or(RelocationError::InvalidDynamicTable);
    }
    Err(RelocationError::InvalidDynamicTable)
}

fn apply_relative_word(
    image: &mut LoadedElf, targets: &mut Vec<u64>, target: u64, bias: u64,
    addend: Option<i64>,
) -> Result<(), RelocationError> {
    if target % 8 != 0 { return Err(RelocationError::InvalidTarget); }
    if targets.len() >= MAX_RELATIVE_RELOCATIONS { return Err(RelocationError::InvalidDynamicTable); }
    targets.try_reserve(1).map_err(|_| ElfError::MemoryExhaustion)?;
    let segment = image.segments.iter_mut().find(|segment| {
        segment.protection == MemoryProtection::ReadWrite &&
        target.checked_sub(segment.vaddr).and_then(|o| o.checked_add(8))
            .is_some_and(|end| end <= segment.memsz as u64)
    }).ok_or(RelocationError::InvalidTarget)?;
    let offset = (target - segment.vaddr) as usize;
    let data = &mut segment.data[offset..offset + 8];
    let addend = match addend {
        Some(value) => value,
        None => i64::from_le_bytes(data.try_into().map_err(|_| RelocationError::InvalidTarget)?),
    };
    let value = bias.checked_add_signed(addend).ok_or(RelocationError::AddressOverflow)?;
    data.copy_from_slice(&value.to_le_bytes());
    targets.push(target);
    Ok(())
}

impl LoadedElf {
    /// Prepare a dependency-free ELF64 shared object at a page-aligned load
    /// bias. Supports ordinary x86-64/AArch64 RELA relative relocations.
    /// Supports standard ELF64 RELR compressed relative relocations as well.
    /// Dynamic symbol binding, PLT, Android APS2 and text relocations are refused.
    pub fn parse_and_relocate_relative(bytes: &[u8], bias: u64) -> Result<Self, RelocationError> {
        let mut image = Self::parse_and_load(bytes)?;
        if !image.is_64bit || !matches!(image.machine, EM_X86_64 | EM_AARCH64)
            || read_u16_le(bytes, 16)? != ET_DYN || bias % 4096 != 0 {
            return Err(RelocationError::UnsupportedAbi);
        }

        let phoff = usize::try_from(read_u64_le(bytes, 32)?).map_err(|_| RelocationError::AddressOverflow)?;
        let stride = read_u16_le(bytes, 54)? as usize;
        let count = read_u16_le(bytes, 56)? as usize;
        let mut dynamic = None;
        for i in 0..count {
            let ph = phoff.checked_add(i.checked_mul(stride).ok_or(RelocationError::AddressOverflow)?)
                .ok_or(RelocationError::AddressOverflow)?;
            if read_u32_le(bytes, ph)? != PT_DYNAMIC { continue; }
            if dynamic.is_some() { return Err(RelocationError::InvalidDynamicTable); }
            let offset = usize::try_from(read_u64_le(bytes, ph + 8)?).map_err(|_| RelocationError::AddressOverflow)?;
            let len = usize::try_from(read_u64_le(bytes, ph + 32)?).map_err(|_| RelocationError::AddressOverflow)?;
            let addr = read_u64_le(bytes, ph + 16)?;
            if len == 0 || len % 16 != 0 || len / 16 > 4096 { return Err(RelocationError::InvalidDynamicTable); }
            let raw = bytes.get(offset..offset.checked_add(len).ok_or(RelocationError::AddressOverflow)?)
                .ok_or(RelocationError::InvalidDynamicTable)?;
            let mapped = elf64_file_range(bytes, addr, len)?;
            if raw.as_ptr() != mapped.as_ptr() { return Err(RelocationError::InvalidDynamicTable); }
            dynamic = Some(raw);
        }

        if let Some(table) = dynamic {
            let (mut rela, mut relasz, mut relaent) = (None, None, None);
            let (mut relr, mut relrsz, mut relrent) = (None, None, None);
            let mut terminated = false;
            for entry in table.chunks_exact(16) {
                let tag = read_u64_le(entry, 0)?;
                let value = read_u64_le(entry, 8)?;
                match tag {
                    0 => { terminated = true; break; }
                    7 if rela.replace(value).is_none() => {}
                    8 if relasz.replace(value).is_none() => {}
                    9 if relaent.replace(value).is_none() => {}
                    35 if relrsz.replace(value).is_none() => {}
                    36 if relr.replace(value).is_none() => {}
                    37 if relrent.replace(value).is_none() => {}
                    7 | 8 | 9 | 35 | 36 | 37 => return Err(RelocationError::InvalidDynamicTable),
                    // NEEDED, REL, TEXTREL, JMPREL and Android packed
                    // relocations all require a different relocation engine.
                    1 | 17 | 18 | 19 | 22 | 23
                    | 0x6000_000f | 0x6000_0010 | 0x6000_0011 | 0x6000_0012
                    | 0x6fff_e000 | 0x6fff_e001 | 0x6fff_e003 =>
                        return Err(RelocationError::UnsupportedDynamicLink),
                    2 if value != 0 => return Err(RelocationError::UnsupportedDynamicLink),
                    30 if value & 4 != 0 => return Err(RelocationError::UnsupportedDynamicLink),
                    _ => {}
                }
            }
            if !terminated { return Err(RelocationError::InvalidDynamicTable); }
            let mut targets = Vec::new();
            match (rela, relasz, relaent) {
                (None, None, None) => {}
                (Some(addr), Some(size), Some(24)) => {
                    let size = usize::try_from(size).map_err(|_| RelocationError::AddressOverflow)?;
                    if size % 24 != 0 || size / 24 > MAX_RELATIVE_RELOCATIONS {
                        return Err(RelocationError::InvalidDynamicTable);
                    }
                    let entries = elf64_file_range(bytes, addr, size)?;
                    let expected = if image.machine == EM_X86_64 { R_X86_64_RELATIVE } else { R_AARCH64_RELATIVE };
                    // Reject duplicate targets rather than allowing one relocation
                    // to silently replace the result of another.
                    targets.try_reserve_exact(size / 24).map_err(|_| ElfError::MemoryExhaustion)?;
                    for entry in entries.chunks_exact(24) {
                        let target = read_u64_le(entry, 0)?;
                        let info = read_u64_le(entry, 8)?;
                        if info == 0 { continue; }
                        if info >> 32 != 0 || info as u32 != expected {
                            return Err(RelocationError::UnsupportedDynamicLink);
                        }
                        let addend = read_u64_le(entry, 16)? as i64;
                        apply_relative_word(&mut image, &mut targets, target, bias, Some(addend))?;
                    }
                }
                _ => return Err(RelocationError::InvalidDynamicTable),
            }
            match (relr, relrsz, relrent) {
                (None, None, None) => {}
                (Some(addr), Some(size), Some(8)) => {
                    let size = usize::try_from(size).map_err(|_| RelocationError::AddressOverflow)?;
                    if size % 8 != 0 || size / 8 > MAX_RELATIVE_RELOCATIONS {
                        return Err(RelocationError::InvalidDynamicTable);
                    }
                    let entries = elf64_file_range(bytes, addr, size)?;
                    let mut cursor = None;
                    for entry in entries.chunks_exact(8) {
                        let word = read_u64_le(entry, 0)?;
                        if word & 1 == 0 {
                            apply_relative_word(&mut image, &mut targets, word, bias, None)?;
                            cursor = Some(word.checked_add(8).ok_or(RelocationError::AddressOverflow)?);
                        } else {
                            let first = cursor.ok_or(RelocationError::InvalidDynamicTable)?;
                            for bit in 1..64 {
                                if word & (1u64 << bit) != 0 {
                                    let addr = first.checked_add((bit - 1) * 8).ok_or(RelocationError::AddressOverflow)?;
                                    apply_relative_word(&mut image, &mut targets, addr, bias, None)?;
                                }
                            }
                            cursor = Some(first.checked_add(63 * 8).ok_or(RelocationError::AddressOverflow)?);
                        }
                    }
                }
                _ => return Err(RelocationError::InvalidDynamicTable),
            }
            targets.sort_unstable();
            if targets.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(RelocationError::InvalidTarget);
            }
        }
        for segment in &mut image.segments {
            segment.vaddr = segment.vaddr.checked_add(bias).ok_or(RelocationError::AddressOverflow)?;
            segment.vaddr.checked_add(segment.memsz as u64).ok_or(RelocationError::AddressOverflow)?;
        }
        if image.entry_point != 0 {
            image.entry_point = image.entry_point.checked_add(bias).ok_or(RelocationError::AddressOverflow)?;
        }
        for value in image.exported_symbols.values_mut() {
            *value = value.checked_add(bias).ok_or(RelocationError::AddressOverflow)?;
        }
        Ok(image)
    }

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

        // Bound header scanning and pairwise load-range validation.
        if phnum > 256 { return Err(ElfError::InvalidProgramHeaders); }
        let ph_table_bytes = phnum
            .checked_mul(phentsize)
            .ok_or(ElfError::InvalidProgramHeaders)?;
        let ph_table_end = phoff
            .checked_add(ph_table_bytes)
            .ok_or(ElfError::InvalidProgramHeaders)?;
        if ph_table_end > elf_bytes.len() {
            return Err(ElfError::InvalidProgramHeaders);
        }

        let mut segments: Vec<LoadedSegment> = Vec::new();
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

            if p_type == PT_LOAD && p_filesz > p_memsz {
                return Err(ElfError::InvalidProgramHeaders);
            }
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

                let seg_end = p_vaddr.checked_add(p_memsz as u64)
                    .ok_or(ElfError::InvalidProgramHeaders)?;
                for existing in &segments {
                    let existing_end = existing.vaddr.checked_add(existing.memsz as u64)
                        .ok_or(ElfError::InvalidProgramHeaders)?;
                    if p_vaddr < existing_end && existing.vaddr < seg_end {
                        return Err(ElfError::InvalidProgramHeaders);
                    }
                    // Distinct byte ranges can still share a hardware page.
                    let page_overlap = p_vaddr / 4096 <= (existing_end - 1) / 4096
                        && existing.vaddr / 4096 <= (seg_end - 1) / 4096;
                    if page_overlap && ((is_writable && existing.protection == MemoryProtection::ReadExecute)
                        || (is_executable && existing.protection == MemoryProtection::ReadWrite)) {
                        return Err(ElfError::WxViolation);
                    }
                }
                let mut data = Vec::new();
                data.try_reserve_exact(p_memsz).map_err(|_| ElfError::MemoryExhaustion)?;
                data.resize(p_memsz, 0);
                segments.try_reserve(1).map_err(|_| ElfError::MemoryExhaustion)?;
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

        let exported_symbols = read_dynamic_exports(elf_bytes, is_64bit, &segments)?;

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

    fn relative_elf(machine: u16, flags: u32, kind: u32) -> Vec<u8> {
        let mut elf = alloc::vec![0; 0x300];
        elf[..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        for (ph, ty, size) in [(64, PT_LOAD, 0x200u64), (120, PT_DYNAMIC, 64)] {
            elf[ph..ph+4].copy_from_slice(&ty.to_le_bytes());
            elf[ph+4..ph+8].copy_from_slice(&flags.to_le_bytes());
            elf[ph+8..ph+16].copy_from_slice(&0x100u64.to_le_bytes());
            elf[ph+16..ph+24].copy_from_slice(&0x2000u64.to_le_bytes());
            elf[ph+32..ph+40].copy_from_slice(&size.to_le_bytes());
            elf[ph+40..ph+48].copy_from_slice(&size.to_le_bytes());
        }
        for (i, (tag, value)) in [(7u64, 0x2040u64), (8, 24), (9, 24), (0, 0)].into_iter().enumerate() {
            let at = 0x100 + i * 16;
            elf[at..at+8].copy_from_slice(&tag.to_le_bytes());
            elf[at+8..at+16].copy_from_slice(&value.to_le_bytes());
        }
        elf[0x140..0x148].copy_from_slice(&0x2080u64.to_le_bytes());
        elf[0x148..0x150].copy_from_slice(&(kind as u64).to_le_bytes());
        elf[0x150..0x158].copy_from_slice(&0x2090u64.to_le_bytes());
        elf
    }

    #[test]
    fn relative_relocations_write_actual_rebased_words_for_both_abis() {
        for (machine, kind) in [(EM_X86_64, R_X86_64_RELATIVE), (EM_AARCH64, R_AARCH64_RELATIVE)] {
            let elf = relative_elf(machine, PF_R | PF_W, kind);
            let image = LoadedElf::parse_and_relocate_relative(&elf, 0x100000).unwrap();
            assert_eq!(image.segments[0].vaddr, 0x102000);
            assert_eq!(&image.segments[0].data[0x80..0x88], &0x102090u64.to_le_bytes());
            assert_eq!(image.segments[0].protection, MemoryProtection::ReadWrite);
        }
    }

    #[test]
    fn relr_address_and_bitmap_relocate_implicit_addends() {
        let mut elf = relative_elf(EM_AARCH64, PF_R | PF_W, R_AARCH64_RELATIVE);
        for (i, (tag, value)) in [(36u64, 0x2040u64), (35, 16), (37, 8), (0, 0)].into_iter().enumerate() {
            let at = 0x100 + i * 16;
            elf[at..at+8].copy_from_slice(&tag.to_le_bytes());
            elf[at+8..at+16].copy_from_slice(&value.to_le_bytes());
        }
        elf[0x140..0x148].copy_from_slice(&0x2080u64.to_le_bytes());
        elf[0x148..0x150].copy_from_slice(&3u64.to_le_bytes());
        elf[0x180..0x188].copy_from_slice(&0x2090u64.to_le_bytes());
        elf[0x188..0x190].copy_from_slice(&0x20a0u64.to_le_bytes());
        let image = LoadedElf::parse_and_relocate_relative(&elf, 0x100000).unwrap();
        assert_eq!(&image.segments[0].data[0x80..0x88], &0x102090u64.to_le_bytes());
        assert_eq!(&image.segments[0].data[0x88..0x90], &0x1020a0u64.to_le_bytes());
        elf[0x140..0x148].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(LoadedElf::parse_and_relocate_relative(&elf, 0x100000).unwrap_err(), RelocationError::InvalidDynamicTable);
    }

    #[test]
    fn unsupported_or_executable_relocations_never_return_a_load_plan() {
        let elf = relative_elf(EM_X86_64, PF_R | PF_X, R_X86_64_RELATIVE);
        assert_eq!(LoadedElf::parse_and_relocate_relative(&elf, 0x100000).unwrap_err(), RelocationError::InvalidTarget);
        let elf = relative_elf(EM_X86_64, PF_R | PF_W, R_X86_64_JUMP_SLOT);
        assert_eq!(LoadedElf::parse_and_relocate_relative(&elf, 0x100000).unwrap_err(), RelocationError::UnsupportedDynamicLink);
        assert_eq!(LoadedElf::parse_and_relocate_relative(&elf, 1).unwrap_err(), RelocationError::UnsupportedAbi);
    }

    #[test]
    fn dynamic_exports_are_read_from_real_sections_not_fixture_names() {
        let mut elf = build_elf64_with_phdr(56, 1, 64, PT_LOAD, PF_R | PF_X, 0, 16, 32);
        elf.resize(512, 0);
        let sections = 128usize;
        elf[40..48].copy_from_slice(&(sections as u64).to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        let strings = sections + 64;
        elf[strings + 4..strings + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[strings + 24..strings + 32].copy_from_slice(&384u64.to_le_bytes());
        elf[strings + 32..strings + 40].copy_from_slice(&13u64.to_le_bytes());
        elf[384..397].copy_from_slice(b"\0real_export\0");
        let symbols = sections + 128;
        elf[symbols + 4..symbols + 8].copy_from_slice(&11u32.to_le_bytes());
        elf[symbols + 24..symbols + 32].copy_from_slice(&416u64.to_le_bytes());
        elf[symbols + 32..symbols + 40].copy_from_slice(&48u64.to_le_bytes());
        elf[symbols + 40..symbols + 44].copy_from_slice(&1u32.to_le_bytes());
        elf[symbols + 56..symbols + 64].copy_from_slice(&24u64.to_le_bytes());
        let sym = 440;
        elf[sym..sym + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sym + 4] = 0x12;
        elf[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes());
        elf[sym + 8..sym + 16].copy_from_slice(&0x2000u64.to_le_bytes());
        let loaded = LoadedElf::parse_and_load(&elf).unwrap();
        assert_eq!(loaded.exported_symbols.get("real_export"), Some(&0x2000));
        assert!(!loaded.exported_symbols.contains_key("JNI_OnLoad"));
        elf[sym..sym + 4].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(LoadedElf::parse_and_load(&elf).unwrap_err(), ElfError::InvalidProgramHeaders);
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
        assert!(loaded.exported_symbols.is_empty());
    }
}
