// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android APK Container Package Parser & Binary Manifest Decoder
//!
//! Provides bare-metal `no_std` PKZip container extraction, Android Binary XML
//! (AXML) manifest parsing, and zero-trust capability translation for isolated
//! Android Compatibility Runtime (ACR) containers.
//!
//! Non-Negotiable Principle #4: We innovate with Rust OS capabilities rather than copying
//! legacy ambient-authority Android or Linux architectures.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
use super::manifest::{AndroidManifest, DeclaredComponents, LauncherActivity};
use super::xml::{AxmlDocument, AxmlError};

// PKZip Magic Signatures
pub const ZIP_LOCAL_FILE_HEADER_SIG: u32 = 0x04034b50;
pub const ZIP_CENTRAL_DIR_SIG: u32 = 0x02014b50;
pub const ZIP_END_OF_CENTRAL_DIR_SIG: u32 = 0x06054b50;
pub const MAX_MEMBER_BYTES: usize = 128 * 1024 * 1024;

/// Absolute ceiling on bytes one inflated member may actually produce.
pub const MAX_INFLATED_MEMBER_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted ratio of produced output bytes to compressed input bytes.
pub const MAX_MEMBER_COMPRESSION_RATIO: usize = 100;
/// Additive slack so small legitimate members are not refused by the ratio alone.
pub const MEMBER_RATIO_SLACK_BYTES: usize = 64 * 1024;

/// Output budget for one inflated member, derived only from the compressed
/// input length: `min(MAX_INFLATED_MEMBER_BYTES, compressed_len *
/// MAX_MEMBER_COMPRESSION_RATIO + MEMBER_RATIO_SLACK_BYTES)`.
/// WHY: the central-directory `uncompressed_size` is attacker-declared and
/// must never dictate an allocation; the budget is measured against bytes the
/// archive actually carries.
pub fn member_output_limit(compressed_len: usize) -> usize {
    let ratio_bound = compressed_len
        .checked_mul(MAX_MEMBER_COMPRESSION_RATIO)
        .and_then(|v| v.checked_add(MEMBER_RATIO_SLACK_BYTES))
        .unwrap_or(MAX_INFLATED_MEMBER_BYTES);
    core::cmp::min(MAX_INFLATED_MEMBER_BYTES, ratio_bound)
}

static MEMBER_BUFFER_HIGH_WATER: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Largest member output buffer (bytes) allocated by `extract_file` since the
/// last reset. A real high-water mark of actual allocations, not a declaration.
pub fn member_buffer_high_water() -> usize {
    MEMBER_BUFFER_HIGH_WATER.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn reset_member_buffer_high_water() {
    MEMBER_BUFFER_HIGH_WATER.store(0, core::sync::atomic::Ordering::Relaxed);
}

fn record_member_buffer(bytes: usize) {
    MEMBER_BUFFER_HIGH_WATER.fetch_max(bytes, core::sync::atomic::Ordering::Relaxed);
}

// Android Binary XML (AXML) Chunk Types
pub const RES_XML_TYPE: u16 = 0x0003;
pub const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
pub const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
pub const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
pub const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
pub const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
pub const RES_XML_CDATA_TYPE: u16 = 0x0104;

/// APK container parser errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApkError {
    TooSmall,
    InvalidZipSignature,
    EndOfCentralDirectoryNotFound,
    InvalidCentralDirectory,
    MissingManifest,
    MissingDex,
    InvalidAxmlHeader,
    InvalidStringPool,
    MalformedXmlChunk,
    AmbientAuthorityViolation,
    InvalidSignature,
    MalformedSigningBlock,
    UnsupportedCompression,
    CentralDirectoryNotFound,
    TruncatedCentralDirectory,
    UnsupportedSignatureAlgorithm,
    /// The attested artifact bytes do not hash to the kernel-bound digest the
    /// audit was given. The audit refuses rather than grant from bytes it has
    /// not bound to the digest.
    DigestMismatch,
    /// A member refused against a measured output budget. `bytes` is the
    /// quantity measured (declared size, filled buffer, or produced output)
    /// and `limit` is the budget it was measured against.
    MemberTooLarge { bytes: usize, limit: usize },
    /// The container carries more DEX files than the runtime admits.
    TooManyDexFiles,
    /// The APK carries a resource table that cannot be parsed as a complete
    /// Android resource table. The artifact is refused instead of being
    /// presented as an application with no resources.
    MalformedResourceTable,
}

/// Audit decision status for Android APK packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum AcrAuditStatus {
    Approved = 0,
    AttestationFailed = 1,
    AmbientAuthorityDenied = 2,
    InvalidApkFormat = 3,
    MissingManifest = 4,
}

/// Parsed file entry within the APK ZIP container.
#[derive(Debug, Clone)]
pub struct ZipFileEntry {
    pub name: String,
    pub compression_method: u16,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub data_offset: usize,
}

/// In-memory PKZip archive reader.
pub struct ZipArchive<'a> {
    data: &'a [u8],
    pub entries: Vec<ZipFileEntry>,
}

impl<'a> ZipArchive<'a> {
    /// Parses a raw PKZip archive buffer.
    pub fn parse(data: &'a [u8]) -> Result<Self, ApkError> {
        const EOCD_MIN: usize = 22;
        const MAX_ENTRIES: usize = 4096;
        const MAX_MEMBER_BYTES: usize = 128 * 1024 * 1024;
        if data.len() < EOCD_MIN { return Err(ApkError::TooSmall); }

        // EOCD may be preceded by a comment of at most 65535 bytes. Multi-disk
        // and ZIP64 archives are explicitly unsupported rather than partially parsed.
        let search_start = data.len().saturating_sub(65535 + EOCD_MIN);
        let mut eocd = None;
        for pos in (search_start..=data.len() - EOCD_MIN).rev() {
            let signature = ZIP_END_OF_CENTRAL_DIR_SIG.to_le_bytes();
            if data.get(pos..pos + 4).map(|bytes| bytes == signature.as_slice()).unwrap_or(false) {
                eocd = Some(pos);
                break;
            }
        }
        let eocd_pos = eocd.ok_or(ApkError::EndOfCentralDirectoryNotFound)?;
        let u16_at = |p: usize| -> Result<u16, ApkError> {
            let end = p.checked_add(2).ok_or(ApkError::InvalidCentralDirectory)?;
            let b = data.get(p..end).ok_or(ApkError::InvalidCentralDirectory)?;
            Ok(u16::from_le_bytes([b[0], b[1]]))
        };
        let u32_at = |p: usize| -> Result<u32, ApkError> {
            let end = p.checked_add(4).ok_or(ApkError::InvalidCentralDirectory)?;
            let b = data.get(p..end).ok_or(ApkError::InvalidCentralDirectory)?;
            Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        let disk = u16_at(eocd_pos + 4)?;
        let cd_disk = u16_at(eocd_pos + 6)?;
        let disk_entries = u16_at(eocd_pos + 8)? as usize;
        let total_entries = u16_at(eocd_pos + 10)? as usize;
        let comment_len = u16_at(eocd_pos + 20)? as usize;
        if disk != 0 || cd_disk != 0 || disk_entries != total_entries
            || total_entries == u16::MAX as usize || total_entries > MAX_ENTRIES
        { return Err(ApkError::InvalidCentralDirectory); }
        let eocd_end = eocd_pos.checked_add(EOCD_MIN)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(ApkError::InvalidCentralDirectory)?;
        if eocd_end != data.len() { return Err(ApkError::InvalidCentralDirectory); }

        let cd_size = u32_at(eocd_pos + 12)? as usize;
        let cd_offset = u32_at(eocd_pos + 16)? as usize;
        let cd_end = cd_offset.checked_add(cd_size).ok_or(ApkError::InvalidCentralDirectory)?;
        if cd_end != eocd_pos || cd_end > data.len() {
            return Err(ApkError::InvalidCentralDirectory);
        }

        let mut entries = Vec::with_capacity(total_entries);
        let mut seen_names: BTreeSet<&'a str> = BTreeSet::new();
        let mut cursor = cd_offset;
        for _ in 0..total_entries {
            let fixed_end = cursor.checked_add(46).ok_or(ApkError::InvalidCentralDirectory)?;
            let header = data.get(cursor..fixed_end).ok_or(ApkError::InvalidCentralDirectory)?;
            if u32::from_le_bytes(header[0..4].try_into().unwrap()) != ZIP_CENTRAL_DIR_SIG {
                return Err(ApkError::InvalidCentralDirectory);
            }
            let flags = u16::from_le_bytes([header[8], header[9]]);
            let method = u16::from_le_bytes([header[10], header[11]]);
            let compressed = u32::from_le_bytes(header[20..24].try_into().unwrap());
            let uncompressed = u32::from_le_bytes(header[24..28].try_into().unwrap());
            let name_len = u16::from_le_bytes([header[28], header[29]]) as usize;
            let extra_len = u16::from_le_bytes([header[30], header[31]]) as usize;
            let comment_len = u16::from_le_bytes([header[32], header[33]]) as usize;
            let local_offset = u32::from_le_bytes(header[42..46].try_into().unwrap()) as usize;
            if flags & 0x0001 != 0 || compressed == u32::MAX || uncompressed == u32::MAX
                || uncompressed as usize > MAX_MEMBER_BYTES
            { return Err(ApkError::InvalidCentralDirectory); }

            let name_start = fixed_end;
            let name_end = name_start.checked_add(name_len).ok_or(ApkError::InvalidCentralDirectory)?;
            let record_end = name_end.checked_add(extra_len).and_then(|v| v.checked_add(comment_len))
                .ok_or(ApkError::InvalidCentralDirectory)?;
            if record_end > cd_end { return Err(ApkError::InvalidCentralDirectory); }
            let name = core::str::from_utf8(&data[name_start..name_end])
                .map_err(|_| ApkError::InvalidCentralDirectory)?;
            if name.is_empty() || name.starts_with('/') || name.contains('\\')
                || name.split('/').any(|part| part == "..")
            { return Err(ApkError::InvalidCentralDirectory); }
            // Duplicate names make get_file(name) ambiguous, so reject rather than
            // silently accepting whichever entry appears first.
            if !seen_names.insert(name) {
                return Err(ApkError::InvalidCentralDirectory);
            }

            let local_end = local_offset.checked_add(30).ok_or(ApkError::InvalidCentralDirectory)?;
            let local = data.get(local_offset..local_end).ok_or(ApkError::InvalidCentralDirectory)?;
            if u32::from_le_bytes(local[0..4].try_into().unwrap()) != ZIP_LOCAL_FILE_HEADER_SIG {
                return Err(ApkError::InvalidCentralDirectory);
            }
            let local_flags = u16::from_le_bytes([local[6], local[7]]);
            let local_method = u16::from_le_bytes([local[8], local[9]]);
            let local_name_len = u16::from_le_bytes([local[26], local[27]]) as usize;
            let local_extra_len = u16::from_le_bytes([local[28], local[29]]) as usize;
            if local_flags != flags || local_method != method {
                return Err(ApkError::InvalidCentralDirectory);
            }
            let local_name_end = local_end.checked_add(local_name_len).ok_or(ApkError::InvalidCentralDirectory)?;
            let payload_start = local_name_end.checked_add(local_extra_len).ok_or(ApkError::InvalidCentralDirectory)?;
            let local_name = data.get(local_end..local_name_end).ok_or(ApkError::InvalidCentralDirectory)?;
            if local_name != name.as_bytes() { return Err(ApkError::InvalidCentralDirectory); }
            let payload_end = payload_start.checked_add(compressed as usize).ok_or(ApkError::InvalidCentralDirectory)?;
            if payload_end > cd_offset || payload_end > data.len() {
                return Err(ApkError::InvalidCentralDirectory);
            }
            if flags & 0x0008 == 0 {
                let local_compressed = u32::from_le_bytes(local[18..22].try_into().unwrap());
                let local_uncompressed = u32::from_le_bytes(local[22..26].try_into().unwrap());
                if local_compressed != compressed || local_uncompressed != uncompressed {
                    return Err(ApkError::InvalidCentralDirectory);
                }
            }
            entries.push(ZipFileEntry {
                name: String::from(name),
                compression_method: method,
                compressed_size: compressed,
                uncompressed_size: uncompressed,
                data_offset: payload_start,
            });
            cursor = record_end;
        }
        if cursor != cd_end || entries.len() != total_entries {
            return Err(ApkError::InvalidCentralDirectory);
        }
        Ok(Self { data, entries })
    }

    /// Reads uncompressed file payload by filename.
    pub fn get_file(&self, filename: &str) -> Option<&'a [u8]> {
        for entry in &self.entries {
            if entry.name == filename && entry.compression_method == 0 {
                let end = entry.data_offset.checked_add(entry.compressed_size as usize)?;
                if end <= self.data.len() && entry.uncompressed_size == entry.compressed_size {
                    return Some(&self.data[entry.data_offset..end]);
                }
            }
        }
        None
    }

    /// Extracts a file payload by filename, decompressing raw DEFLATE streams on-demand.
    pub fn extract_file(&self, filename: &str) -> Result<Vec<u8>, ApkError> {
        self.extract_file_inner(filename, None)
    }

    /// Extracts a file payload while enforcing a caller-owned output budget.
    ///
    /// The central-directory size is attacker-declared and therefore cannot
    /// size an allocation. This method bounds the actual output buffer itself,
    /// including the inflater's initial capacity, so a caller may safely use a
    /// smaller process-specific limit than the archive-wide member ceiling.
    pub fn extract_file_with_limit(
        &self,
        filename: &str,
        max_output_bytes: usize,
    ) -> Result<Vec<u8>, ApkError> {
        self.extract_file_inner(filename, Some(max_output_bytes))
    }

    fn extract_file_inner(
        &self,
        filename: &str,
        max_output_bytes: Option<usize>,
    ) -> Result<Vec<u8>, ApkError> {
        for entry in &self.entries {
            if entry.name == filename {
                let end = entry.data_offset.checked_add(entry.compressed_size as usize)
                    .ok_or(ApkError::InvalidCentralDirectory)?;
                if end > self.data.len() {
                    return Err(ApkError::InvalidCentralDirectory);
                }
                let compressed = &self.data[entry.data_offset..end];
                if entry.compression_method == 0 {
                    if entry.uncompressed_size != entry.compressed_size || compressed.len() != entry.compressed_size as usize {
                        return Err(ApkError::InvalidCentralDirectory);
                    }
                    if let Some(limit) = max_output_bytes {
                        if compressed.len() > limit {
                            return Err(ApkError::MemberTooLarge {
                                bytes: compressed.len(),
                                limit,
                            });
                        }
                    }
                    record_member_buffer(compressed.len());
                    let mut out = Vec::with_capacity(compressed.len());
                    out.extend_from_slice(compressed);
                    return Ok(out);
                } else if entry.compression_method == 8 {
                    // WHY the declared size never sizes an allocation: it is an
                    // attacker-controlled u32. The budget comes from the compressed
                    // bytes actually present, and the buffer grows geometrically
                    // toward that budget, so a zip bomb is refused by number.
                    let archive_limit = member_output_limit(compressed.len());
                    let limit = match max_output_bytes {
                        Some(caller_limit) => core::cmp::min(archive_limit, caller_limit),
                        None => archive_limit,
                    };
                    let declared = entry.uncompressed_size as usize;
                    if declared > limit {
                        return Err(ApkError::MemberTooLarge { bytes: declared, limit });
                    }
                    let initial_cap = core::cmp::min(limit, core::cmp::max(4096, compressed.len().saturating_mul(2)));
                    match super::inflate::inflate_raw_vec_bounded(
                        compressed,
                        initial_cap,
                        limit,
                        record_member_buffer,
                    ) {
                        Ok(out) => {
                            if out.len() != declared {
                                return Err(ApkError::InvalidCentralDirectory);
                            }
                            return Ok(out);
                        }
                        Err(super::inflate::InflateError::OutputLimit) => {
                            return Err(ApkError::MemberTooLarge { bytes: limit, limit });
                        }
                        Err(_) => return Err(ApkError::UnsupportedCompression),
                    }
                } else {
                    return Err(ApkError::UnsupportedCompression);
                }
            }
        }
        Err(ApkError::MissingManifest)
    }

    /// Returns an explicit failure for an APK member that requires an unsupported decompressor.
    pub fn validate_compression(&self) -> Result<(), ApkError> {
        for entry in &self.entries {
            if entry.compression_method != 0 && entry.compression_method != 8 {
                return Err(ApkError::UnsupportedCompression);
            }
        }
        Ok(())
    }

    /// Returns the central-directory entries for direct `.so` children under
    /// `lib/<abi>/` in archive order, paired with their library filename
    /// (e.g., `"libtest.so"`).
    pub fn native_library_entries_for_abi<'b>(
        &'b self,
        abi: NativeAbi,
    ) -> Vec<(&'b ZipFileEntry, &'b str)> {
        let dir = abi.dir_name();
        let mut matched = Vec::new();
        for entry in &self.entries {
            let Some(rest) = entry.name.strip_prefix("lib/") else {
                continue;
            };
            let Some(abi_rest) = rest.strip_prefix(dir) else {
                continue;
            };
            let Some(lib_name) = abi_rest.strip_prefix('/') else {
                continue;
            };
            if lib_name.is_empty()
                || !lib_name.ends_with(".so")
                || lib_name.contains('/')
                || lib_name.contains('\\')
                || lib_name.contains("..")
                || lib_name.contains('\0')
            {
                continue;
            }
            matched.push((entry, lib_name));
        }
        matched
    }

    /// Extracts ABI-matched `lib/<abi>/*.so` members under strict per-member
    /// and aggregate byte budgets.
    pub fn extract_native_libraries_with_limits(
        &self,
        abi: NativeAbi,
        max_files: usize,
        max_member_bytes: usize,
        max_total_bytes: usize,
    ) -> Result<BTreeMap<String, Vec<u8>>, ApkError> {
        let matched = self.native_library_entries_for_abi(abi);
        if matched.len() > max_files {
            return Err(ApkError::MemberTooLarge {
                bytes: matched.len(),
                limit: max_files,
            });
        }
        let mut declared_total = 0usize;
        for (entry, _) in &matched {
            let declared = entry.uncompressed_size as usize;
            if declared > max_member_bytes {
                return Err(ApkError::MemberTooLarge {
                    bytes: declared,
                    limit: max_member_bytes,
                });
            }
            declared_total = declared_total
                .checked_add(declared)
                .ok_or(ApkError::MemberTooLarge {
                    bytes: usize::MAX,
                    limit: max_total_bytes,
                })?;
            if declared_total > max_total_bytes {
                return Err(ApkError::MemberTooLarge {
                    bytes: declared_total,
                    limit: max_total_bytes,
                });
            }
        }

        let mut libs = BTreeMap::new();
        let mut total_bytes = 0usize;
        for (entry, lib_name) in matched {
            let bytes = self.extract_file_with_limit(&entry.name, max_member_bytes)?;
            if bytes.len() > max_member_bytes {
                return Err(ApkError::MemberTooLarge {
                    bytes: bytes.len(),
                    limit: max_member_bytes,
                });
            }
            total_bytes = total_bytes
                .checked_add(bytes.len())
                .ok_or(ApkError::MemberTooLarge {
                    bytes: usize::MAX,
                    limit: max_total_bytes,
                })?;
            if total_bytes > max_total_bytes {
                return Err(ApkError::MemberTooLarge {
                    bytes: total_bytes,
                    limit: max_total_bytes,
                });
            }
            libs.insert(String::from(lib_name), bytes);
        }
        Ok(libs)
    }
}

/// A preflighted aggregate over one ZIP container's retained members.
///
/// WHY this exists: the runtime retains several classes of members (compiled
/// XML, classpath `.properties`, `resources.arsc`, ABI-matched native libs)
/// under a *combined* budget. Checking each member against its own limit and
/// then summing the retained bytes lets the sum exceed the aggregate only
/// between checks. This type does the whole preflight up front with checked
/// arithmetic, so the aggregate is known before any member is inflated, and a
/// refusal leaves the container and every counter untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggregatePreflight {
    /// Number of members included in the preflight.
    pub file_count: usize,
    /// Sum of the members' uncompressed (retained) sizes.
    pub total_uncompressed: usize,
    /// The aggregate limit the preflight was checked against.
    pub limit: usize,
}

impl AggregatePreflight {
    /// True iff the preflight passed (it would only exist if it did).
    pub fn is_within_limit(&self) -> bool {
        self.total_uncompressed <= self.limit
    }
}

/// Checked addition for the retained aggregate, with an explicit overflow
/// result. The preflight uses this so a near-`usize::MAX` sum is an error
/// rather than a wrapped total that could pass an aggregate check.
pub fn checked_add_for_aggregate(current: usize, increment: u32) -> Option<usize> {
    current.checked_add(increment as usize)
}

/// Preflights the retained aggregate of an APK without inflating any member.
///
/// `selector` decides which central-directory entries count toward the
/// aggregate (for example `res/*.xml`, `*.properties`, `resources.arsc`, and
/// `lib/<abi>/*.so`). Each selected member's declared uncompressed size is
/// checked against `max_member_bytes` and the running aggregate against
/// `max_total_bytes`, all with checked arithmetic. On any violation this
/// returns `Err` and allocates nothing; the caller then refuses the launch.
///
/// WHY declared sizes are sufficient here: the ZIP parser requires every
/// extracted size to equal its central-directory declaration, and extraction
/// is bounded by the same per-member ceiling, so the retained total is exactly
/// the sum of the declared sizes the preflight summed. The preflight is a
/// *count-then-allocate* gate: it answers "may we retain this set?" before
/// any byte is produced.
///
/// This does not replace per-member extraction limits; it adds the aggregate
/// the per-member checks cannot see.
pub fn preflight_retained_aggregate(
    zip: &ZipArchive<'_>,
    max_files: usize,
    max_member_bytes: usize,
    max_total_bytes: usize,
    selector: impl Fn(&ZipFileEntry) -> bool,
) -> Result<AggregatePreflight, ApkError> {
    let mut file_count = 0usize;
    let mut total = 0usize;
    for entry in &zip.entries {
        if !selector(entry) {
            continue;
        }
        if entry.uncompressed_size as usize > max_member_bytes {
            return Err(ApkError::MemberTooLarge {
                bytes: entry.uncompressed_size as usize,
                limit: max_member_bytes,
            });
        }
        file_count = file_count
            .checked_add(1)
            .ok_or(ApkError::MemberTooLarge {
                bytes: usize::MAX,
                limit: max_files,
            })?;
        if file_count > max_files {
            return Err(ApkError::MemberTooLarge {
                bytes: file_count,
                limit: max_files,
            });
        }
        total = match checked_add_for_aggregate(total, entry.uncompressed_size) {
            Some(value) => value,
            None => {
                return Err(ApkError::MemberTooLarge {
                    bytes: usize::MAX,
                    limit: max_total_bytes,
                })
            }
        };
        if total > max_total_bytes {
            return Err(ApkError::MemberTooLarge {
                bytes: total,
                limit: max_total_bytes,
            });
        }
    }
    Ok(AggregatePreflight {
        file_count,
        total_uncompressed: total,
        limit: max_total_bytes,
    })
}

/// Target ABI directory name inside an APK's `lib/<abi>/` hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeAbi {
    X86_64,
    Arm64V8a,
}

impl NativeAbi {
    /// Returns the compile-time target ABI for this InterOS build.
    pub const fn current() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        {
            Some(Self::X86_64)
        }
        #[cfg(target_arch = "aarch64")]
        {
            Some(Self::Arm64V8a)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            None
        }
    }

    /// Returns the APK `lib/<abi>/` subdirectory name for this ABI.
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Arm64V8a => "arm64-v8a",
        }
    }
}

/// Decodes binary `AndroidManifest.xml` into a strongly typed `AndroidManifest`.
///
/// WHY the one AXML tree parser in the tree is used here: the binary manifest
/// is read by [`AxmlDocument`], the same decoder the rest of the tree uses,
/// and the manifest model is built from that document by
/// [`AndroidManifest::from_axml_document`]. A second decoder walking the same
/// chunks could read a different subset of the same bytes -- and did: it
/// recovered the package and the permissions while never recovering the
/// declared activities, so a package parsed that way carried no launcher
/// activity at all.
pub fn decode_axml_manifest(data: &[u8]) -> Result<AndroidManifest, ApkError> {
    let document = AxmlDocument::parse(data).map_err(|error| match error {
        AxmlError::TooSmall => ApkError::TooSmall,
        AxmlError::InvalidHeader => ApkError::InvalidAxmlHeader,
        AxmlError::MalformedChunk
        | AxmlError::MalformedStringPool
        | AxmlError::UnexpectedEof
        | AxmlError::UnbalancedTags => ApkError::MalformedXmlChunk,
    })?;
    // A manifest that cannot be read as an Android manifest -- including one
    // that declares no package -- is refused here rather than repaired: an
    // application identity that was never declared must not be invented.
    AndroidManifest::from_axml_document(&document).map_err(|_| ApkError::MalformedXmlChunk)
}

/// The largest number of DEX files one container may carry.
pub const MAX_DEX_FILES: usize = 32;

/// The exact identity of one DEX member in a container.
///
/// WHY the ordinal is separate from the payload slot: `classes.dex` is
/// ordinal zero, but a container may omit `classes2.dex`. The payload slot
/// says where the bytes are held, while the ordinal preserves the member's
/// own name for callers that report or dispatch by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexFileMetadata {
    pub name: String,
    pub ordinal: u32,
    pub payload_slot: usize,
}

/// One DEX member together with the bytes the container carries for it.
#[derive(Debug, Clone, Copy)]
pub struct DexFileRef<'a> {
    pub name: &'a str,
    pub ordinal: u32,
    pub payload: &'a [u8],
}

/// Parsed Android Application Package container with security metadata.
#[derive(Debug, Clone)]
pub struct ApkPackage {
    pub manifest: AndroidManifest,
    pub has_classes_dex: bool,
    /// Exact `classes.dex` payload extracted from this APK for verified runtime binding.
    pub classes_dex: Vec<u8>,
    /// Secondary DEX payloads (classes2.dex, classes3.dex, ...) for Multidex support.
    pub secondary_dex: Vec<Vec<u8>>,
    /// The exact DEX member names and ordinals carried by this container.
    pub dex_inventory: Vec<DexFileMetadata>,
    pub is_signed: bool,
    /// Verified cryptographic signing details from APK Signing Block (v2, v3, v4).
    pub signing_details: Option<super::signing::ApkSigningDetails>,
    /// Parsed binary resource table (resources.arsc), if present.
    pub resource_table: Option<super::resources::ResourceTable>,
    pub file_count: usize,
    pub total_size_bytes: usize,
}

/// Magic footer for Android APK Signing Block (16 bytes)
pub const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

/// Block ID for APK Signature Scheme v2 (Android 7.0+)
pub const APK_SIGNATURE_SCHEME_V2_BLOCK_ID: u32 = 0x7109871a;

/// Block ID for APK Signature Scheme v3 (Android 9.0+)
pub const APK_SIGNATURE_SCHEME_V3_BLOCK_ID: u32 = 0xf05368c0;

/// Verifies whether the APK binary contains a cryptographically verified APK Signature
/// Scheme v2/v3 signing block or a valid JAR certificate chain in META-INF.
pub fn verify_apk_signature(apk_bytes: &[u8]) -> Result<(), ApkError> {
    // Delegate to the genuine APK Signing Block verifier: it enforces the
    // content-digest and the RSASSA/ECDSA signature over signed_data with the
    // certificate-bound public key. Unsigned, dummy, or tampered APKs still fail
    // closed (TooSmall / InvalidSignature / MalformedSigningBlock).
    super::signing::verify_apk_signing_block(apk_bytes).map(|_| ())
}

/// Decides whether a manifest's package name may be used as an application
/// identity and as a directory name.
///
/// WHY this is checked: the name an APK declares is the name its private
/// storage directory is made from (`/data/data/<package>`). A name carrying
/// a path separator, a parent reference or a control character would place
/// that directory outside the app's own sandbox, and two applications could
/// then be made to share one directory. The rule follows Android's own
/// package name shape: dot-separated segments, each starting with a letter
/// and holding only letters, digits and underscores.
///
/// A name of one segment is refused as well: Android requires at least two,
/// and a single segment cannot say which application owns the directory.
pub fn is_valid_package_name(name: &str) -> bool {
    const MAX_PACKAGE_NAME_BYTES: usize = 128;
    if name.is_empty() || name.len() > MAX_PACKAGE_NAME_BYTES {
        return false;
    }
    let mut segments = 0usize;
    for segment in name.split('.') {
        let mut bytes = segment.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !first.is_ascii_alphabetic() {
            return false;
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        segments += 1;
    }
    segments >= 2
}

fn secondary_dex_ordinal(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let ordinal = digits.parse::<u32>().ok()?;
    if ordinal < 2 {
        return None;
    }
    if digits != ordinal.to_string() {
        return None;
    }
    Some(ordinal)
}

impl ApkPackage {
    /// Parses an in-memory Android APK container package.
    pub fn parse(apk_bytes: &[u8]) -> Result<Self, ApkError> {
        Self::parse_with_options(apk_bytes, true, true)
    }

    /// Parses a cryptographically verified APK for an application launch while
    /// deferring resource-table preparation to the caller's bounded runtime
    /// resource path.
    ///
    /// WHY this differs from [`ApkPackage::parse`]: a launch quota must be
    /// applied before `resources.arsc` is inflated or parsed. Verifying the
    /// signature here does not require allocating the resource table.
    pub fn parse_for_verified_runtime(apk_bytes: &[u8]) -> Result<Self, ApkError> {
        Self::parse_with_options(apk_bytes, true, false)
    }

    /// Parses an APK whose cryptographic digest was already verified by `acrd`
    /// and checked against `self_id.code_digest` in `acr-app-runtime`.
    ///
    /// Skips redundant APK Signing Block re-verification to avoid duplicate
    /// multi-MiB peak heap allocations inside sandboxed app processes. Resource
    /// parsing is also deferred so the launch path can apply its process quota
    /// before inflating `resources.arsc`.
    pub fn parse_for_runtime(apk_bytes: &[u8]) -> Result<Self, ApkError> {
        Self::parse_with_options(apk_bytes, false, false)
    }

    fn parse_with_options(
        apk_bytes: &[u8],
        verify_signatures: bool,
        parse_resources: bool,
    ) -> Result<Self, ApkError> {
        let zip = ZipArchive::parse(apk_bytes)?;
        zip.validate_compression()?;
        let manifest_bytes = zip.extract_file("AndroidManifest.xml").map_err(|_| ApkError::MissingManifest)?;
        let manifest = decode_axml_manifest(&manifest_bytes)?;

        let classes_dex = zip.extract_file("classes.dex").unwrap_or_default();
        let has_classes_dex = !classes_dex.is_empty();

        // Extract every secondary multidex file while preserving its exact
        // member name and ordinal.
        //
        // WHY the scan does not stop at the first gap: a container may carry
        // `classes.dex` and `classes3.dex` without `classes2.dex`, and a
        // runtime that stopped at the gap would never reach the class the
        // application put in the third file. The compact payload list keeps
        // the old index-based API, while the inventory preserves the name the
        // container actually used.
        let mut secondary_members = Vec::new();
        for entry in &zip.entries {
            let Some(ordinal) = secondary_dex_ordinal(&entry.name) else {
                continue;
            };
            if ordinal as usize > MAX_DEX_FILES {
                return Err(ApkError::TooManyDexFiles);
            }
            let bytes = zip
                .extract_file(&entry.name)
                .map_err(|_| ApkError::InvalidCentralDirectory)?;
            if bytes.is_empty() {
                continue;
            }
            secondary_members.push((ordinal, entry.name.clone(), bytes));
        }
        secondary_members.sort_by(|left, right| left.0.cmp(&right.0));
        if secondary_members.len().saturating_add(usize::from(has_classes_dex)) > MAX_DEX_FILES {
            return Err(ApkError::TooManyDexFiles);
        }
        let mut secondary_dex = Vec::with_capacity(secondary_members.len());
        let mut dex_inventory = Vec::with_capacity(secondary_members.len() + 1);
        if has_classes_dex {
            dex_inventory.push(DexFileMetadata {
                name: String::from("classes.dex"),
                ordinal: 0,
                payload_slot: 0,
            });
        }
        for (ordinal, name, bytes) in secondary_members {
            secondary_dex.push(bytes);
            dex_inventory.push(DexFileMetadata {
                name,
                ordinal,
                payload_slot: secondary_dex.len(),
            });
        }

        // Verify APK Signing Block (v2/v3/v4). is_signed is true only on genuine
        // cryptographic verification; there is no filename/flag fallback.
        let (is_signed, signing_details) = if verify_signatures {
            match super::signing::verify_apk_signing_block(apk_bytes) {
                Ok(details) => (true, Some(details)),
                Err(_) => (false, None),
            }
        } else {
            (false, None)
        };

        // Extract and parse resources.arsc when this API promises a complete
        // package view. Runtime launch paths defer this work until their
        // process-specific resource budget can be applied. A present but
        // malformed table is never silently turned into `None`.
        let resource_table = if parse_resources
            && zip
                .entries
                .iter()
                .any(|entry| entry.name == "resources.arsc")
        {
            let resource_bytes = zip
                .extract_file("resources.arsc")
                .map_err(|_| ApkError::MalformedResourceTable)?;
            Some(
                super::resources::ResourceTable::parse(&resource_bytes)
                    .map_err(|_| ApkError::MalformedResourceTable)?,
            )
        } else {
            None
        };

        Ok(Self {
            manifest,
            has_classes_dex,
            classes_dex,
            secondary_dex,
            dex_inventory,
            is_signed,
            signing_details,
            resource_table,
            file_count: zip.entries.len(),
            total_size_bytes: apk_bytes.len(),
        })
    }

    /// Parses and cryptographically verifies an APK for installation/registration.
    ///
    /// Performs full ZIP validation, `AndroidManifest.xml` decoding, DEX inventory
    /// bounds checking, and full cryptographic APK Signing Block verification over
    /// the entire archive, while deferring full DEX decompression and
    /// `resources.arsc` parsing until runtime launch.
    pub fn parse_for_registration(apk_bytes: &[u8]) -> Result<Self, ApkError> {
        let zip = ZipArchive::parse(apk_bytes)?;
        zip.validate_compression()?;
        let manifest_bytes = zip
            .extract_file("AndroidManifest.xml")
            .map_err(|_| ApkError::MissingManifest)?;
        let manifest = decode_axml_manifest(&manifest_bytes)?;

        // Check primary and secondary DEX inventory from central directory metadata
        // without inflating multi-megabyte bytecode payloads during registration.
        let mut has_classes_dex = false;
        let mut secondary_members: Vec<(u32, String)> = Vec::new();
        for entry in &zip.entries {
            if entry.name == "classes.dex" {
                let declared = entry.uncompressed_size as usize;
                let within_budget = if entry.compression_method == 0 {
                    entry.uncompressed_size == entry.compressed_size && declared > 0
                } else {
                    declared > 0 && declared <= member_output_limit(entry.compressed_size as usize)
                };
                if within_budget {
                    has_classes_dex = true;
                }
                continue;
            }
            let Some(ordinal) = secondary_dex_ordinal(&entry.name) else {
                continue;
            };
            if ordinal as usize > MAX_DEX_FILES {
                return Err(ApkError::TooManyDexFiles);
            }
            if entry.uncompressed_size == 0 {
                continue;
            }
            let declared = entry.uncompressed_size as usize;
            if entry.compression_method == 8
                && declared > member_output_limit(entry.compressed_size as usize)
            {
                return Err(ApkError::InvalidCentralDirectory);
            }
            secondary_members.push((ordinal, entry.name.clone()));
        }
        secondary_members.sort_by(|left, right| left.0.cmp(&right.0));
        if secondary_members.len().saturating_add(usize::from(has_classes_dex)) > MAX_DEX_FILES {
            return Err(ApkError::TooManyDexFiles);
        }

        let mut dex_inventory = Vec::with_capacity(secondary_members.len() + usize::from(has_classes_dex));
        if has_classes_dex {
            dex_inventory.push(DexFileMetadata {
                name: String::from("classes.dex"),
                ordinal: 0,
                payload_slot: 0,
            });
        }
        for (idx, (ordinal, name)) in secondary_members.into_iter().enumerate() {
            dex_inventory.push(DexFileMetadata {
                name,
                ordinal,
                payload_slot: idx + 1,
            });
        }

        // Verify APK Signing Block (v2/v3/v3.1) over the ENTIRE archive.
        // Zero weakening: identical cryptographic verification to `ApkPackage::parse`.
        let (is_signed, signing_details) = match super::signing::verify_apk_signing_block(apk_bytes) {
            Ok(details) => (true, Some(details)),
            Err(_) => (false, None),
        };

        Ok(Self {
            manifest,
            has_classes_dex,
            classes_dex: Vec::new(),
            secondary_dex: Vec::new(),
            dex_inventory,
            is_signed,
            signing_details,
            resource_table: None,
            file_count: zip.entries.len(),
            total_size_bytes: apk_bytes.len(),
        })
    }

    /// Total number of DEX files present in this container (multidex count).
    pub fn multidex_count(&self) -> usize {
        if self.has_classes_dex {
            1 + self.secondary_dex.len()
        } else {
            0
        }
    }

    /// Resolves DEX bytecode by index (0 = classes.dex, 1 = classes2.dex, ...).
    pub fn get_dex_at(&self, idx: usize) -> Option<&[u8]> {
        if idx == 0 {
            if self.has_classes_dex {
                Some(&self.classes_dex)
            } else {
                None
            }
        } else {
            self.secondary_dex.get(idx - 1).map(|v| v.as_slice())
        }
    }

    /// Every DEX payload this container carries, in container order.
    ///
    /// WHY this exists: a class an application declares may live in any of the
    /// DEX files it ships, so a runtime that only ever looked at `classes.dex`
    /// could not run an application whose launcher activity was compiled into
    /// a later file. The payloads are offered in the order the container lists
    /// them, so the index of a payload is the index of the DEX file it came
    /// from.
    pub fn dex_payloads(&self) -> impl Iterator<Item = &[u8]> + '_ {
        core::iter::once(self.classes_dex.as_slice())
            .filter(|payload| !payload.is_empty())
            .chain(self.secondary_dex.iter().map(|payload| payload.as_slice()))
    }

    /// Every DEX member with the exact name and ordinal the container used.
    ///
    /// WHY the name travels with the bytes: a runtime that reports or
    /// dispatches by DEX identity must not renumber `classes3.dex` as the
    /// second file merely because `classes2.dex` is absent.
    pub fn dex_files(&self) -> impl Iterator<Item = DexFileRef<'_>> + '_ {
        self.dex_inventory.iter().filter_map(move |metadata| {
            self.dex_payload_at_slot(metadata.payload_slot)
                .map(|payload| DexFileRef {
                    name: &metadata.name,
                    ordinal: metadata.ordinal,
                    payload,
                })
        })
    }

    /// The payload carried by the DEX member with the exact ordinal.
    pub fn dex_payload_by_ordinal(&self, ordinal: u32) -> Option<&[u8]> {
        self.dex_inventory
            .iter()
            .find(|metadata| metadata.ordinal == ordinal)
            .and_then(|metadata| self.dex_payload_at_slot(metadata.payload_slot))
    }

    fn dex_payload_at_slot(&self, slot: usize) -> Option<&[u8]> {
        if slot == 0 {
            if self.has_classes_dex {
                Some(&self.classes_dex)
            } else {
                None
            }
        } else {
            self.secondary_dex.get(slot - 1).map(Vec::as_slice)
        }
    }

    /// The launcher activity this application's own manifest declares.
    ///
    /// WHY the manifest decides: an Android application says which activity
    /// the launcher starts through a `MAIN`/`LAUNCHER` intent filter. A
    /// platform that picks the entry class by convention launches an activity
    /// the application never declared.
    pub fn launcher_activity(&self) -> Option<LauncherActivity> {
        self.manifest.launcher_activity()
    }

    /// The declared activity names of this application, as the manifest spells
    /// them.
    pub fn declared_activity_names(&self) -> Vec<String> {
        self.manifest
            .activities
            .iter()
            .map(|activity| activity.name.clone())
            .collect()
    }

    /// The services, receivers and providers this application declares.
    ///
    /// WHY the package carries them: a caller asks what an APK offers before
    /// it decides anything about it, and a package that kept only its
    /// activities would make the answer impossible to give.
    pub fn declared_components(&self) -> DeclaredComponents {
        self.manifest.declared_components()
    }

    /// Translates APK manifest declared permissions into an Inter OS ACR Container Profile.
    ///
    /// WHY the forbidden list is not spelled out here: it lives in exactly one
    /// function (`forbidden_ambient_permission`), the same function the
    /// attested audit calls, so no entry point -- and no document that
    /// paraphrases it -- can drift from the platform's decision.
    pub fn audit_and_create_container(&self, _base_cap_id: u64) -> AcrContainerProfile {
        self.run_permission_audit(false)
    }

    /// Audits the manifest's declared permissions for bytes whose digest the
    /// caller has already proven against the kernel-bound code digest.
    ///
    /// WHY this exists beside [`ApkPackage::audit_and_create_container`]: the
    /// production child runtime parses with `parse_for_runtime`, which skips
    /// signing-block re-verification by design, so `is_signed` is false there
    /// even for a genuinely signed artifact. The child's bytes are not
    /// untrusted, though: the runtime verified their SHA-256 against the
    /// kernel-bound code digest, and package registration passed the kernel's
    /// full cryptographic checks. The attestation parameter is that proof --
    /// it satisfies the signature gate ONLY because the caller proved the
    /// bytes' digest against the kernel-bound code digest. Every other gate
    /// (package identity, forbidden ambient authority, DEX presence, the
    /// permission allowlist) runs identically to the unattested path.
    ///
    /// WHY both entry points share one audit core: the grants a package
    /// receives must not depend on which end of the launch path asks. The
    /// coordinator derives its registry at registration from the verified
    /// parse; the child derives its own instance grants from the same
    /// manifest bytes -- identical inputs, identical decisions, one
    /// implementation.
    /// Audits a parsed APK whose bytes the caller has already proven are the
    /// kernel-bound artifact.
    ///
    /// WHY the artifact is a parameter: the attestation must be a check, not a
    /// label. Recomputing SHA-256 over the audited bytes and comparing it with
    /// the kernel-bound digest means a caller cannot pass a digest for different
    /// bytes and obtain the signature-gate bypass. The production child has the
    /// full artifact and the kernel digest in hand at exactly this point; the
    /// audit is the last thing before grants are bound.
    ///
    /// WHY both entry points share one audit core: the grants a package
    /// receives must not depend on which end of the launch path asks. The
    /// coordinator derives its registry at registration from the verified
    /// parse; the child derives its own instance grants from the same manifest
    /// bytes -- identical inputs, identical decisions, one implementation.
    pub fn audit_permissions_with_attestation(
        &self,
        artifact: &[u8],
        kernel_verified_digest: &[u8; 32],
    ) -> Result<PermissionAudit, ApkError> {
        let computed: [u8; 32] = Sha256::digest(artifact).into();
        if computed != *kernel_verified_digest {
            return Err(ApkError::DigestMismatch);
        }
        Ok(PermissionAudit {
            profile: self.run_permission_audit(true),
            attested_code_digest: *kernel_verified_digest,
        })
    }

    /// The one permission-audit core both public entry points call.
    ///
    /// WHY the signature gate is a parameter and not a branch outside this
    /// function: the gates, the counts, the refusal shapes and the approved
    /// profile are one decision. Only the proof that satisfies the signature
    /// gate differs -- `false` demands this package's own `is_signed` flag
    /// (the registration and host paths, which verified the signing block
    /// during parse), while `true` accepts the caller's kernel-digest
    /// attestation (the child runtime path, whose bytes were digest-bound to
    /// the kernel registry).
    fn run_permission_audit(
        &self,
        kernel_attestation_proved_signature: bool,
    ) -> AcrContainerProfile {
        // WHY the package name is checked here: the name the manifest
        // declares becomes a directory the application's private files live
        // in. A name carrying a path separator or a parent reference would
        // place another application's directory -- or the platform's own --
        // inside that application's sandbox, so the identity is refused
        // before any directory is made from it.
        if !is_valid_package_name(&self.manifest.package_name) {
            return AcrContainerProfile {
                package_name: self.manifest.package_name.clone(),
                version_code: self.manifest.version_code,
                target_sdk: self.manifest.target_sdk,
                status: AcrAuditStatus::InvalidApkFormat,
                granted_caps_count: 0,
                denied_perms_count: self.manifest.permissions.len(),
                memory_quota_bytes: 0,
                granted_permissions: Vec::new(),
            };
        }

        // Verify that the APK does NOT request forbidden ambient authority
        if forbidden_ambient_permission(&self.manifest.permissions).is_some() {
            return AcrContainerProfile {
                package_name: self.manifest.package_name.clone(),
                version_code: self.manifest.version_code,
                target_sdk: self.manifest.target_sdk,
                status: AcrAuditStatus::AmbientAuthorityDenied,
                granted_caps_count: 0,
                denied_perms_count: 1,
                memory_quota_bytes: 0,
                granted_permissions: Vec::new(),
            };
        }

        if !self.has_classes_dex {
            return AcrContainerProfile {
                package_name: self.manifest.package_name.clone(),
                version_code: self.manifest.version_code,
                target_sdk: self.manifest.target_sdk,
                status: AcrAuditStatus::InvalidApkFormat,
                granted_caps_count: 0,
                denied_perms_count: self.manifest.permissions.len(),
                memory_quota_bytes: 0,
                granted_permissions: Vec::new(),
            };
        }

        if !self.is_signed && !kernel_attestation_proved_signature {
            return AcrContainerProfile {
                package_name: self.manifest.package_name.clone(),
                version_code: self.manifest.version_code,
                target_sdk: self.manifest.target_sdk,
                status: AcrAuditStatus::AttestationFailed,
                granted_caps_count: 0,
                denied_perms_count: self.manifest.permissions.len(),
                memory_quota_bytes: 0,
                granted_permissions: Vec::new(),
            };
        }

        // Map allowable permissions into unforgeable capability tokens
        let (granted_caps_count, denied_perms_count, granted_permissions) =
            map_allowlisted_permissions(&self.manifest.permissions);

        AcrContainerProfile {
            package_name: self.manifest.package_name.clone(),
            version_code: self.manifest.version_code,
            target_sdk: self.manifest.target_sdk,
            status: AcrAuditStatus::Approved,
            granted_caps_count,
            denied_perms_count,
            memory_quota_bytes: 64 * 1024 * 1024, // 64 MiB strict container ceiling
            granted_permissions,
        }
    }

    /// Extracts the raw `classes.dex` binary payload from the APK container.
    pub fn extract_dex_bytes<'a>(&self, apk_bytes: &'a [u8]) -> Result<&'a [u8], ApkError> {
        let zip = ZipArchive::parse(apk_bytes)?;
        zip.get_file("classes.dex").ok_or(ApkError::MissingDex)
    }
}

/// The platform's forbidden ambient permissions: privileges no application
/// may be granted through a manifest declaration, because each one confers
/// authority over the platform itself rather than over the declaring
/// application's own sandbox.
///
/// WHY this is one function beside the allowlist: the audit runs from two
/// entry points -- the registration/host audit over a verified parse and the
/// child runtime's attested audit over digest-bound bytes -- and a
/// forbidden-privilege list that could differ between them would be a
/// downgrade path. One list, one decision, for every end of the launch path.
fn forbidden_ambient_permission(permissions: &[String]) -> Option<&str> {
    const FORBIDDEN_AMBIENT_PERMISSIONS: [&str; 6] = [
        "android.permission.INSTALL_PACKAGES",
        "android.permission.DELETE_PACKAGES",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.DEVICE_POWER",
        "android.permission.MASTER_CLEAR",
    ];
    permissions
        .iter()
        .map(|perm| perm.as_str())
        .find(|perm| FORBIDDEN_AMBIENT_PERMISSIONS.contains(perm))
}

/// Maps the manifest's declared permissions through the platform allowlist.
///
/// Returns `(granted_caps_count, denied_perms_count, granted_permissions)`.
///
/// WHY this is one function: the allowlist is the platform's decision about
/// what a manifest declaration may become, and it must be the same decision
/// at registration and at child launch. A declaration outside the list is
/// denied and never appears in `granted_permissions`; a declaration inside
/// it is granted by name, so a service can answer whether the application
/// asked for that service at all.
fn map_allowlisted_permissions(permissions: &[String]) -> (usize, usize, Vec<String>) {
    let mut granted_caps_count = 0;
    let mut denied_perms_count = 0;
    let mut granted_permissions: Vec<String> = Vec::new();
    for perm in permissions {
        match perm.as_str() {
            "android.permission.INTERNET"
            | "android.permission.ACCESS_FINE_LOCATION"
            | "android.permission.READ_EXTERNAL_STORAGE"
            | "android.permission.WRITE_EXTERNAL_STORAGE"
            | "android.permission.CAMERA"
            | "android.permission.RECORD_AUDIO"
            | "android.permission.CALL_PHONE" => {
                granted_caps_count += 1;
                // WHY the name is kept and not only the count: a count says
                // how many permissions the application was given and not
                // which ones, and a service that answers an application
                // has to be able to say whether the application asked for
                // that service at all.
                granted_permissions.push(perm.clone());
            }
            _ => {
                denied_perms_count += 1;
            }
        }
    }
    (granted_caps_count, denied_perms_count, granted_permissions)
}

/// The outcome of a permission audit run against kernel-attested bytes.
///
/// WHY the attested digest travels with the profile: the audit's grants are
/// only as trustworthy as the proof that the audited manifest is the manifest
/// of the bytes the kernel verified. Carrying the digest beside the profile
/// binds the two together in one value, so an honest log of a granted launch
/// can name the exact kernel-bound artifact the grants were derived from.
#[derive(Debug, Clone)]
pub struct PermissionAudit {
    /// The sealed container profile: audit status, grant and denial counts,
    /// the memory quota, and the granted permission names.
    pub profile: AcrContainerProfile,
    /// The kernel-verified code digest the audited bytes were proven to be.
    pub attested_code_digest: [u8; 32],
}

/// Sealed ACR container security profile returned to Ring 3 userspace on APK audit.
#[derive(Debug, Clone)]
pub struct AcrContainerProfile {
    pub package_name: String,
    pub version_code: u32,
    pub target_sdk: u32,
    pub status: AcrAuditStatus,
    pub granted_caps_count: usize,
    pub denied_perms_count: usize,
    pub memory_quota_bytes: usize,
    /// The permissions the audit granted, by name.
    ///
    /// WHY the names travel with the counts: a count says how many
    /// permissions the application received and not which ones, and a service
    /// that answers an application has to be able to say whether the
    /// application asked for that service at all.
    pub granted_permissions: Vec<String>,
}

/// Attribute value a fixture manifest element can carry.
#[derive(Debug, Clone, Copy)]
enum FixtureAttrValue<'a> {
    Str(&'a str),
    Int(u32),
    Bool(bool),
}

/// One application component a fixture manifest declares.
///
/// WHY this exists: the fixture writer can only spell what a caller asks
/// for, and a fixture that could not declare a service, a receiver or a
/// provider could not show that the platform reads those declarations.
#[derive(Debug, Clone, Copy)]
pub enum FixtureComponent {
    Service {
        name: &'static str,
        permission: Option<&'static str>,
        exported: Option<bool>,
        intent_filter: bool,
    },
    Receiver {
        name: &'static str,
        permission: Option<&'static str>,
        exported: Option<bool>,
        intent_filter: bool,
    },
    Provider {
        name: &'static str,
        authorities: &'static str,
        read_permission: Option<&'static str>,
        write_permission: Option<&'static str>,
        exported: Option<bool>,
    },
}

/// Writes a binary Android XML (AXML) document with balanced elements.
///
/// WHY this exists: a manifest that only carries start elements cannot be read
/// as a tree, so an application that declares its launcher activity could not
/// be resolved from its own manifest. The writer emits the same chunk layout
/// the AOSP format defines -- a string pool, then start and end element
/// chunks -- so a fixture manifest is read by the production parser exactly as
/// a real one is.
struct FixtureAxmlWriter {
    strings: Vec<String>,
    string_index: BTreeMap<String, u32>,
    chunks: Vec<u8>,
    line: u32,
}

impl FixtureAxmlWriter {
    fn new() -> Self {
        Self {
            strings: Vec::new(),
            string_index: BTreeMap::new(),
            chunks: Vec::new(),
            line: 1,
        }
    }

    fn intern(&mut self, text: &str) -> u32 {
        if let Some(index) = self.string_index.get(text) {
            return *index;
        }
        let index = self.strings.len() as u32;
        self.strings.push(String::from(text));
        self.string_index.insert(String::from(text), index);
        index
    }

    fn start(&mut self, tag: &str, attributes: &[(&str, FixtureAttrValue<'_>)]) {
        self.line += 1;
        let line = self.line;
        let name_index = self.intern(tag);
        let mut encoded: Vec<(u32, u32, u8, u32)> = Vec::new();
        for (attribute_name, value) in attributes {
            let attribute_index = self.intern(attribute_name);
            match value {
                FixtureAttrValue::Str(text) => {
                    let raw_index = self.intern(text);
                    encoded.push((attribute_index, raw_index, 0x03, raw_index));
                }
                FixtureAttrValue::Int(number) => {
                    encoded.push((attribute_index, 0xFFFF_FFFF, 0x10, *number));
                }
                FixtureAttrValue::Bool(flag) => {
                    encoded.push((
                        attribute_index,
                        0xFFFF_FFFF,
                        0x12,
                        if *flag { 1 } else { 0 },
                    ));
                }
            }
        }

        self.chunks
            .extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        self.chunks.extend_from_slice(&16u16.to_le_bytes());
        self.chunks
            .extend_from_slice(&(36 + 20 * encoded.len() as u32).to_le_bytes());
        self.chunks.extend_from_slice(&line.to_le_bytes());
        self.chunks.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        self.chunks.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        self.chunks.extend_from_slice(&name_index.to_le_bytes());
        self.chunks.extend_from_slice(&20u16.to_le_bytes());
        self.chunks.extend_from_slice(&20u16.to_le_bytes());
        self.chunks.extend_from_slice(&(encoded.len() as u16).to_le_bytes());
        self.chunks.extend_from_slice(&0u16.to_le_bytes());
        self.chunks.extend_from_slice(&0u16.to_le_bytes());
        self.chunks.extend_from_slice(&0u16.to_le_bytes());
        for (attribute_index, raw_index, data_type, data) in encoded {
            self.chunks.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            self.chunks.extend_from_slice(&attribute_index.to_le_bytes());
            self.chunks.extend_from_slice(&raw_index.to_le_bytes());
            self.chunks.extend_from_slice(&8u16.to_le_bytes());
            self.chunks.extend_from_slice(&0u8.to_le_bytes());
            self.chunks.push(data_type);
            self.chunks.extend_from_slice(&data.to_le_bytes());
        }
    }

    /// Starts an element whose attribute names are owned strings.
    ///
    /// WHY this exists: a component declaration carries names the caller
    /// chose, and a writer that could only spell fixed attribute names
    /// could not declare a component the caller named.
    fn start_owned(&mut self, tag: &str, attributes: &[(String, FixtureAttrValue<'_>)]) {
        let borrowed = attributes
            .iter()
            .map(|(name, value)| (name.as_str(), *value))
            .collect::<Vec<_>>();
        self.start(tag, &borrowed);
    }

    fn end(&mut self, tag: &str) {
        self.line += 1;
        let line = self.line;
        let name_index = self.intern(tag);
        self.chunks
            .extend_from_slice(&RES_XML_END_ELEMENT_TYPE.to_le_bytes());
        self.chunks.extend_from_slice(&16u16.to_le_bytes());
        self.chunks.extend_from_slice(&24u32.to_le_bytes());
        self.chunks.extend_from_slice(&line.to_le_bytes());
        self.chunks.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        self.chunks.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        self.chunks.extend_from_slice(&name_index.to_le_bytes());
    }

    fn finish(self) -> Vec<u8> {
        let mut axml = Vec::new();
        axml.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        axml.extend_from_slice(&8u16.to_le_bytes());
        axml.extend_from_slice(&0u32.to_le_bytes());

        let pool_start = axml.len();
        axml.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        axml.extend_from_slice(&28u16.to_le_bytes());
        axml.extend_from_slice(&0u32.to_le_bytes());
        axml.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
        axml.extend_from_slice(&0u32.to_le_bytes());
        axml.extend_from_slice(&(1u32 << 8).to_le_bytes());
        let strings_data_offset = 28 + self.strings.len() * 4;
        axml.extend_from_slice(&(strings_data_offset as u32).to_le_bytes());
        axml.extend_from_slice(&0u32.to_le_bytes());

        let mut string_data = Vec::new();
        for text in &self.strings {
            axml.extend_from_slice(&(string_data.len() as u32).to_le_bytes());
            let bytes = text.as_bytes();
            string_data.push(bytes.len() as u8);
            string_data.push(bytes.len() as u8);
            string_data.extend_from_slice(bytes);
            string_data.push(0);
        }
        axml.extend_from_slice(&string_data);
        while axml.len() % 4 != 0 {
            axml.push(0);
        }
        let pool_size = (axml.len() - pool_start) as u32;
        axml[pool_start + 4..pool_start + 8].copy_from_slice(&pool_size.to_le_bytes());

        axml.extend_from_slice(&self.chunks);
        let total_size = axml.len() as u32;
        axml[4..8].copy_from_slice(&total_size.to_le_bytes());
        axml
    }
}

/// Builds a deterministic compiled layout document for runtime tests.
///
/// WHY this is a production-crate fixture helper: the runtime inflater parses
/// the same Android binary XML format as a real APK. A plain-text fixture
/// would exercise a different path and could report layout support that the
/// real resource loader does not provide.
pub fn create_test_layout_axml(root_tag: &str, child_tag: &str, child_text: &str) -> Vec<u8> {
    let mut writer = FixtureAxmlWriter::new();
    writer.start(root_tag, &[]);
    writer.start(
        child_tag,
        &[("text", FixtureAttrValue::Str(child_text))],
    );
    writer.end(child_tag);
    writer.end(root_tag);
    writer.finish()
}

/// Builds the binary manifest of a fixture APK.
///
/// WHY the launcher activity is declared here: the manifest is the only place
/// an Android application says which activity the launcher starts, so the
/// runtime resolves the entry point from this declaration rather than from a
/// platform-side guess about class names.
/// Builds the binary manifest of a fixture APK that declares components.
///
/// WHY the components are written here: an Android application says what it
/// offers in its own manifest, and a fixture that could not declare a
/// service, a receiver or a provider could never show that the platform
/// reads those declarations.
fn build_test_manifest_axml_with_components(
    package: &str,
    permissions: &[&str],
    activities: &[(&str, bool)],
    components: &[FixtureComponent],
) -> Vec<u8> {
    let mut writer = FixtureAxmlWriter::new();
    writer.start(
        "manifest",
        &[
            ("package", FixtureAttrValue::Str(package)),
            ("versionCode", FixtureAttrValue::Int(1)),
        ],
    );
    writer.start(
        "uses-sdk",
        &[("targetSdkVersion", FixtureAttrValue::Int(34))],
    );
    writer.end("uses-sdk");
    for permission in permissions {
        writer.start(
            "uses-permission",
            &[("name", FixtureAttrValue::Str(permission))],
        );
        writer.end("uses-permission");
    }
    writer.start("application", &[]);
    for (activity_name, is_launcher) in activities {
        writer.start(
            "activity",
            &[
                ("name", FixtureAttrValue::Str(activity_name)),
                ("exported", FixtureAttrValue::Bool(true)),
            ],
        );
        if *is_launcher {
            writer.start("intent-filter", &[]);
            writer.start(
                "action",
                &[(
                    "name",
                    FixtureAttrValue::Str("android.intent.action.MAIN"),
                )],
            );
            writer.end("action");
            writer.start(
                "category",
                &[(
                    "name",
                    FixtureAttrValue::Str("android.intent.category.LAUNCHER"),
                )],
            );
            writer.end("category");
            writer.end("intent-filter");
        }
        writer.end("activity");
    }
    for component in components {
        write_fixture_component(&mut writer, *component);
    }
    writer.end("application");
    writer.end("manifest");
    writer.finish()
}

/// Writes one declared component into a fixture manifest.
fn write_fixture_component(writer: &mut FixtureAxmlWriter, component: FixtureComponent) {
    match component {
        FixtureComponent::Service {
            name,
            permission,
            exported,
            intent_filter,
        } => {
            let mut attributes = alloc::vec![(String::from("name"), FixtureAttrValue::Str(name))];
            if let Some(permission) = permission {
                attributes.push((
                    String::from("permission"),
                    FixtureAttrValue::Str(permission),
                ));
            }
            if let Some(exported) = exported {
                attributes.push((String::from("exported"), FixtureAttrValue::Bool(exported)));
            }
            writer.start_owned("service", &attributes);
            if intent_filter {
                write_fixture_intent_filter(writer, "android.intent.action.SYNC");
            }
            writer.end("service");
        }
        FixtureComponent::Receiver {
            name,
            permission,
            exported,
            intent_filter,
        } => {
            let mut attributes = alloc::vec![(String::from("name"), FixtureAttrValue::Str(name))];
            if let Some(permission) = permission {
                attributes.push((
                    String::from("permission"),
                    FixtureAttrValue::Str(permission),
                ));
            }
            if let Some(exported) = exported {
                attributes.push((String::from("exported"), FixtureAttrValue::Bool(exported)));
            }
            writer.start_owned("receiver", &attributes);
            if intent_filter {
                write_fixture_intent_filter(writer, "android.intent.action.BOOT_COMPLETED");
            }
            writer.end("receiver");
        }
        FixtureComponent::Provider {
            name,
            authorities,
            read_permission,
            write_permission,
            exported,
        } => {
            let mut attributes = alloc::vec![
                (String::from("name"), FixtureAttrValue::Str(name)),
                (
                    String::from("authorities"),
                    FixtureAttrValue::Str(authorities),
                ),
            ];
            if let Some(read_permission) = read_permission {
                attributes.push((
                    String::from("readPermission"),
                    FixtureAttrValue::Str(read_permission),
                ));
            }
            if let Some(write_permission) = write_permission {
                attributes.push((
                    String::from("writePermission"),
                    FixtureAttrValue::Str(write_permission),
                ));
            }
            if let Some(exported) = exported {
                attributes.push((String::from("exported"), FixtureAttrValue::Bool(exported)));
            }
            writer.start_owned("provider", &attributes);
            writer.end("provider");
        }
    }
}

/// Writes one intent filter carrying a single action.
fn write_fixture_intent_filter(writer: &mut FixtureAxmlWriter, action: &str) {
    writer.start("intent-filter", &[]);
    writer.start("action", &[("name", FixtureAttrValue::Str(action))]);
    writer.end("action");
    writer.end("intent-filter");
}

/// Creates a deterministic, valid test APK containing binary `AndroidManifest.xml`
/// and bytecode markers for self-tests and Ring 3 verification.
pub fn create_test_apk(package: &str, permissions: &[&str]) -> Vec<u8> {
    let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
    let test_dex = super::dex::create_test_dex(
        &main_class,
        "onCreate",
        "Hello from Inter OS ACR!",
    );
    create_test_apk_with_dex(package, permissions, &test_dex)
}

/// Creates a deterministic, unsigned test APK containing binary `AndroidManifest.xml`
/// and the caller-supplied `classes.dex` payload.
pub fn create_test_apk_with_dex(package: &str, permissions: &[&str], dex_bytes: &[u8]) -> Vec<u8> {
    create_test_apk_with_dex_and_launcher(package, permissions, dex_bytes, Some(".MainActivity"))
}

/// Creates a deterministic, unsigned test APK whose manifest declares the named
/// launcher activity.
///
/// WHY the launcher is part of the manifest and not a platform guess: an
/// Android application states which activity the launcher starts through a
/// `MAIN`/`LAUNCHER` intent filter. A fixture that does not say so cannot be
/// launched the way Android launches an application, so the fixture states it.
///
/// A fixture with no launcher activity declares an application that the
/// launcher cannot start, which is what `None` produces.
pub fn create_test_apk_with_dex_and_launcher(
    package: &str,
    permissions: &[&str],
    dex_bytes: &[u8],
    launcher_activity: Option<&str>,
) -> Vec<u8> {
    create_test_apk_with_members(
        package,
        permissions,
        &[("classes.dex", dex_bytes)],
        launcher_activity,
    )
}

/// Creates a deterministic, unsigned test APK carrying the named members.
///
/// WHY the members are named here: an application may ship more than one DEX
/// file, and a fixture that could only carry `classes.dex` could never show
/// what the runtime does with a class that lives in a later file.
pub fn create_test_apk_with_members(
    package: &str,
    permissions: &[&str],
    members: &[(&str, &[u8])],
    launcher_activity: Option<&str>,
) -> Vec<u8> {
    let activities = launcher_activity
        .map(|name| alloc::vec![(name, true)])
        .unwrap_or_default();
    create_test_apk_with_members_and_activities(package, permissions, members, &activities)
}

/// Creates a deterministic, unsigned test APK whose manifest declares the
/// named activities. The boolean marks a `MAIN`/`LAUNCHER` activity.
pub fn create_test_apk_with_members_and_activities(
    package: &str,
    permissions: &[&str],
    members: &[(&str, &[u8])],
    activities: &[(&str, bool)],
) -> Vec<u8> {
    create_test_apk_with_members_activities_and_components(
        package,
        permissions,
        members,
        activities,
        &[],
    )
}

/// Creates a deterministic, unsigned test APK whose manifest declares the
/// named activities and the named components.
///
/// WHY the components are the caller's: a fixture that could not declare a
/// service, a receiver or a provider could never show that the platform
/// reads what an application declares.
pub fn create_test_apk_with_members_activities_and_components(
    package: &str,
    permissions: &[&str],
    members: &[(&str, &[u8])],
    activities: &[(&str, bool)],
    components: &[FixtureComponent],
) -> Vec<u8> {
    let mut apk = Vec::new();

    let axml = build_test_manifest_axml_with_components(package, permissions, activities, components);

    // This fixture deliberately has no signature material. Tests must not confuse
    // a filename or synthetic certificate-shaped bytes with cryptographic proof.
    let mut files: Vec<(&str, &[u8])> = Vec::with_capacity(members.len() + 1);
    files.push(("AndroidManifest.xml", &axml));
    for (name, payload) in members {
        files.push((name, payload));
    }

    let mut cd_entries = Vec::new();

    for (name, payload) in &files {
        let local_hdr_offset = apk.len() as u32;
        let name_bytes = name.as_bytes();
        let payload_len = payload.len() as u32;

        // Local file header (PK\x03\x04)
        apk.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
        apk.extend_from_slice(&20u16.to_le_bytes()); // version needed = 2.0
        apk.extend_from_slice(&0u16.to_le_bytes());  // flags
        apk.extend_from_slice(&0u16.to_le_bytes());  // compression = 0 (Stored)
        apk.extend_from_slice(&0u32.to_le_bytes());  // mod time
        apk.extend_from_slice(&0u32.to_le_bytes());  // crc32
        apk.extend_from_slice(&payload_len.to_le_bytes()); // comp size
        apk.extend_from_slice(&payload_len.to_le_bytes()); // uncomp size
        apk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        apk.extend_from_slice(&0u16.to_le_bytes());  // extra len
        apk.extend_from_slice(name_bytes);
        apk.extend_from_slice(payload);

        // Save entry info for Central Directory
        cd_entries.push((name_bytes, payload_len, local_hdr_offset));
    }

    let cd_offset = apk.len() as u32;

    // Central Directory Headers (PK\x01\x02)
    for (name_bytes, payload_len, local_hdr_offset) in &cd_entries {
        apk.extend_from_slice(&ZIP_CENTRAL_DIR_SIG.to_le_bytes());
        apk.extend_from_slice(&20u16.to_le_bytes()); // version made by
        apk.extend_from_slice(&20u16.to_le_bytes()); // version needed
        apk.extend_from_slice(&0u16.to_le_bytes());  // flags
        apk.extend_from_slice(&0u16.to_le_bytes());  // comp = 0 (Stored)
        apk.extend_from_slice(&0u32.to_le_bytes());  // mod time
        apk.extend_from_slice(&0u32.to_le_bytes());  // crc32
        apk.extend_from_slice(&payload_len.to_le_bytes()); // comp size
        apk.extend_from_slice(&payload_len.to_le_bytes()); // uncomp size
        apk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        apk.extend_from_slice(&0u16.to_le_bytes());  // extra len
        apk.extend_from_slice(&0u16.to_le_bytes());  // comment len
        apk.extend_from_slice(&0u16.to_le_bytes());  // disk start
        apk.extend_from_slice(&0u16.to_le_bytes());  // internal attr
        apk.extend_from_slice(&0u32.to_le_bytes());  // external attr
        apk.extend_from_slice(&local_hdr_offset.to_le_bytes());
        apk.extend_from_slice(name_bytes);
    }

    let cd_size = (apk.len() as u32) - cd_offset;

    // End of Central Directory Record (PK\x05\x06)
    apk.extend_from_slice(&ZIP_END_OF_CENTRAL_DIR_SIG.to_le_bytes());
    apk.extend_from_slice(&0u16.to_le_bytes()); // disk num = 0
    apk.extend_from_slice(&0u16.to_le_bytes()); // cd disk = 0
    apk.extend_from_slice(&(files.len() as u16).to_le_bytes()); // records on disk
    apk.extend_from_slice(&(files.len() as u16).to_le_bytes()); // total records
    apk.extend_from_slice(&cd_size.to_le_bytes());
    apk.extend_from_slice(&cd_offset.to_le_bytes());
    apk.extend_from_slice(&0u16.to_le_bytes()); // comment len = 0

    apk
}

/// Creates a deterministic, unsigned test APK whose manifest declares the
/// named components beside its launcher activity.
pub fn create_test_apk_with_components(
    package: &str,
    permissions: &[&str],
    dex_bytes: &[u8],
    components: &[FixtureComponent],
) -> Vec<u8> {
    create_test_apk_with_members_activities_and_components(
        package,
        permissions,
        &[("classes.dex", dex_bytes)],
        &[(".MainActivity", true)],
        components,
    )
}

/// Creates a deterministic, signed test APK whose manifest declares the
/// named components beside its launcher activity.
pub fn create_signed_test_apk_with_components(
    package: &str,
    permissions: &[&str],
    dex_bytes: &[u8],
    components: &[FixtureComponent],
) -> Vec<u8> {
    let unsigned = create_test_apk_with_components(package, permissions, dex_bytes, components);
    sign_test_apk_with_cert(&unsigned, b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2")
}

fn sign_test_apk_with_cert(unsigned_apk: &[u8], cert: &[u8]) -> Vec<u8> {
    let eocd_pos = unsigned_apk.len() - 22;
    let cd_offset = u32::from_le_bytes(unsigned_apk[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    let pre_block = &unsigned_apk[..cd_offset];
    let cd_bytes = &unsigned_apk[cd_offset..eocd_pos];
    let eocd_template = &unsigned_apk[eocd_pos..];

    let signing_block = super::signing::create_test_v2_signing_block(pre_block, cd_bytes, eocd_template, cert);

    let mut signed_apk = Vec::new();
    signed_apk.extend_from_slice(pre_block);
    signed_apk.extend_from_slice(&signing_block);
    let new_cd_offset = signed_apk.len() as u32;
    signed_apk.extend_from_slice(cd_bytes);

    signed_apk.extend_from_slice(&eocd_template[..16]);
    signed_apk.extend_from_slice(&new_cd_offset.to_le_bytes());
    signed_apk.extend_from_slice(&eocd_template[20..]);

    signed_apk
}

/// Creates a deterministically signed test APK whose `classes.dex` is the
/// caller's payload.
///
/// WHY this exists beside the unsigned builder: an application is only
/// admitted through the signed path, so a test that needs a particular DEX
/// inside a real APK needs a signed APK around it.
pub fn create_signed_test_apk_with_dex(package: &str, permissions: &[&str], dex_bytes: &[u8]) -> Vec<u8> {
    let unsigned_apk = create_test_apk_with_dex(package, permissions, dex_bytes);
    sign_test_apk_with_cert(&unsigned_apk, b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2")
}

/// Creates a deterministically signed test APK whose manifest declares the
/// named launcher activity.
pub fn create_signed_test_apk_with_dex_and_launcher(
    package: &str,
    permissions: &[&str],
    dex_bytes: &[u8],
    launcher_activity: Option<&str>,
) -> Vec<u8> {
    let unsigned_apk =
        create_test_apk_with_dex_and_launcher(package, permissions, dex_bytes, launcher_activity);
    sign_test_apk_with_cert(&unsigned_apk, b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2")
}

/// Creates a deterministically signed test APK carrying the named members.
///
/// WHY the members are the caller's: a multidex application puts some of its
/// classes in a second DEX file, and a fixture that could only carry
/// `classes.dex` could never show whether the runtime reaches that class.
pub fn create_signed_test_apk_with_members(
    package: &str,
    permissions: &[&str],
    members: &[(&str, &[u8])],
    launcher_activity: Option<&str>,
) -> Vec<u8> {
    let unsigned_apk =
        create_test_apk_with_members(package, permissions, members, launcher_activity);
    sign_test_apk_with_cert(&unsigned_apk, b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2")
}

/// Creates a deterministically signed test APK whose manifest declares the
/// named activities. The boolean marks a `MAIN`/`LAUNCHER` activity.
pub fn create_signed_test_apk_with_members_and_activities(
    package: &str,
    permissions: &[&str],
    members: &[(&str, &[u8])],
    activities: &[(&str, bool)],
) -> Vec<u8> {
    let unsigned_apk =
        create_test_apk_with_members_and_activities(package, permissions, members, activities);
    sign_test_apk_with_cert(&unsigned_apk, b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2")
}

/// Creates a deterministically signed test APK whose DEX files are numbered in
/// the order they are given: the first is `classes.dex`, the second is
/// `classes2.dex`, and so on.
pub fn create_signed_test_apk_with_multidex(
    package: &str,
    permissions: &[&str],
    dexes: &[&[u8]],
    launcher_activity: Option<&str>,
) -> Vec<u8> {
    const DEX_MEMBER_NAMES: [&str; 16] = [
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "classes4.dex",
        "classes5.dex",
        "classes6.dex",
        "classes7.dex",
        "classes8.dex",
        "classes9.dex",
        "classes10.dex",
        "classes11.dex",
        "classes12.dex",
        "classes13.dex",
        "classes14.dex",
        "classes15.dex",
        "classes16.dex",
    ];
    let mut members: Vec<(&str, &[u8])> = Vec::with_capacity(dexes.len());
    for (index, dex) in dexes.iter().enumerate() {
        let Some(name) = DEX_MEMBER_NAMES.get(index) else {
            break;
        };
        members.push((*name, dex));
    }
    create_signed_test_apk_with_members(package, permissions, &members, launcher_activity)
}

/// Creates a deterministically signed test APK containing a valid APK Signing Block v2
/// and matching Merkle-tree content digest.
pub fn create_signed_test_apk(package: &str, permissions: &[&str]) -> Vec<u8> {
    let unsigned_apk = create_test_apk(package, permissions);
    sign_test_apk_with_cert(&unsigned_apk, b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2")
}

/// Creates a deterministically signed test APK with a specific signer certificate bytes.
pub fn create_signed_test_apk_with_cert(package: &str, permissions: &[&str], cert: &[u8]) -> Vec<u8> {
    let unsigned_apk = create_test_apk(package, permissions);
    sign_test_apk_with_cert(&unsigned_apk, cert)
}

/// Creates a deterministically signed test APK whose `MainActivity.onCreate` bytecode
/// allocates a `TextView`, sets its text to `ui_text`, and calls `setContentView`.
pub fn create_signed_ui_test_apk(package: &str, permissions: &[&str], ui_text: &str) -> Vec<u8> {
    let main_class = alloc::format!("L{}/MainActivity;", package.replace('.', "/"));
    let dex_bytes = super::dex::create_ui_test_dex(&main_class, ui_text);
    let unsigned_apk = create_test_apk_with_dex(package, permissions, &dex_bytes);
    sign_test_apk_with_cert(&unsigned_apk, b"INTEROS_ACR_DETERMINISTIC_TEST_SIGNER_CERTIFICATE_V2")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apk_package_parse_and_manifest_extraction() {
        let apk_bytes = create_test_apk("org.whispersystems.signal", &["android.permission.INTERNET", "android.permission.CAMERA"]);
        let pkg = ApkPackage::parse(&apk_bytes).expect("parse valid APK");
        assert_eq!(pkg.manifest.package_name, "org.whispersystems.signal");
        assert_eq!(pkg.manifest.permissions.len(), 2);
        assert!(pkg.has_classes_dex);
        assert!(!pkg.is_signed);
        assert_eq!(pkg.file_count, 2);
    }

    #[test]
    fn test_apk_audit_unsigned_attestation_failure() {
        let apk_bytes = create_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        let pkg = ApkPackage::parse(&apk_bytes).expect("parse valid APK");
        let profile = pkg.audit_and_create_container(900);
        assert_eq!(profile.status, AcrAuditStatus::AttestationFailed);
        assert_eq!(profile.granted_caps_count, 0);
        assert_eq!(profile.denied_perms_count, 1);
    }

    #[test]
    fn test_apk_audit_ambient_authority_rejection() {
        let apk_bytes = create_test_apk("com.rogue.installer", &["android.permission.INSTALL_PACKAGES"]);
        let pkg = ApkPackage::parse(&apk_bytes).expect("parse APK with forbidden perm");
        let profile = pkg.audit_and_create_container(950);
        assert_eq!(profile.status, AcrAuditStatus::AmbientAuthorityDenied);
        assert_eq!(profile.granted_caps_count, 0);
    }

    #[test]
    fn test_apk_signature_verification_strictly_fails_closed() {
        let apk_bytes = create_test_apk("org.interos.sample", &[]);
        let sig_res = verify_apk_signature(&apk_bytes);
        assert_eq!(sig_res, Err(ApkError::InvalidSignature));

        let small = [0u8; 10];
        assert_eq!(verify_apk_signature(&small), Err(ApkError::TooSmall));
    }

    #[test]
    fn verify_apk_signature_accepts_genuinely_signed_and_rejects_tampered() {
        // Genuinely signed APK must verify Ok through the public enforcement entry.
        let signed = create_signed_test_apk("org.interos.sig", &["android.permission.INTERNET"]);
        assert_eq!(verify_apk_signature(&signed), Ok(()), "signed APK must verify");

        // A single flipped byte in the signed region must fail closed.
        let mut tampered = signed.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xFF;
        assert!(verify_apk_signature(&tampered).is_err());

        // Unsigned APK still fails closed.
        let unsigned = create_test_apk("org.interos.sig", &[]);
        assert_eq!(verify_apk_signature(&unsigned), Err(ApkError::InvalidSignature));
    }

    #[test]
    fn test_apk_audit_names_the_permissions_it_granted() {
        // WHY the names matter and not only the counts: a service that answers
        // an application has to be able to say whether the application asked
        // for it, and a count cannot say that.
        let apk_bytes = create_signed_test_apk(
            "org.interos.permissions",
            &[
                "android.permission.INTERNET",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS",
            ],
        );
        let pkg = ApkPackage::parse(&apk_bytes).expect("parse APK");
        let profile = pkg.audit_and_create_container(900);
        assert_eq!(profile.status, AcrAuditStatus::Approved);
        assert_eq!(profile.granted_caps_count, 2);
        assert_eq!(profile.denied_perms_count, 1);
        assert_eq!(
            profile.granted_permissions,
            alloc::vec![
                String::from("android.permission.INTERNET"),
                String::from("android.permission.ACCESS_FINE_LOCATION"),
            ],
            "the granted permissions are named, and the refused one is not among them"
        );
    }

    #[test]
    fn test_apk_attested_audit_grants_identically_to_signed_audit() {
        // WHY this equivalence is the contract: the coordinator derives its
        // permission registry at registration from the verified parse
        // (unattested audit), and the production child derives its own
        // instance grants from the same manifest bytes through the attested
        // audit (its parse skips signing-block re-verification because the
        // kernel already bound the bytes' digest). Identical inputs must
        // yield identical decisions -- one audit core, two entry points --
        // or the two ends of one launch would disagree about what the
        // application holds.
        let apk_bytes = create_signed_test_apk(
            "org.interos.permissions",
            &[
                "android.permission.INTERNET",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS",
            ],
        );
        let attested_digest: [u8; 32] = Sha256::digest(&apk_bytes).into();
        let signed_pkg = ApkPackage::parse(&apk_bytes).expect("parse signed APK");
        let runtime_pkg =
            ApkPackage::parse_for_runtime(&apk_bytes).expect("parse runtime APK");
        assert!(
            signed_pkg.is_signed,
            "the registration parse verifies the signing block"
        );
        assert!(
            !runtime_pkg.is_signed,
            "the runtime parse skips signing-block verification by design"
        );

        let signed_profile = signed_pkg.audit_and_create_container(900);
        let attested = runtime_pkg
            .audit_permissions_with_attestation(&apk_bytes, &attested_digest)
            .expect("the attested digest matches the audited bytes");

        // WHY the negative is here: a digest for different bytes must refuse
        // before the signature gate is satisfied. The old one-argument API
        // accepted any digest; this is the regression that closes it.
        assert_eq!(
            runtime_pkg
                .audit_permissions_with_attestation(&apk_bytes, &[0x42; 32])
                .err(),
            Some(ApkError::DigestMismatch),
            "a digest that does not match the audited bytes must refuse"
        );

        assert_eq!(signed_profile.status, AcrAuditStatus::Approved);
        assert_eq!(attested.profile.status, signed_profile.status);
        assert_eq!(
            attested.profile.granted_permissions,
            signed_profile.granted_permissions,
            "both audit ends grant exactly the same named permissions"
        );
        assert_eq!(
            attested.profile.granted_caps_count,
            signed_profile.granted_caps_count
        );
        assert_eq!(
            attested.profile.denied_perms_count,
            signed_profile.denied_perms_count
        );
        assert_eq!(
            attested.profile.memory_quota_bytes,
            signed_profile.memory_quota_bytes
        );
        assert_eq!(attested.attested_code_digest, attested_digest);
        // WHY the denied permission is asserted absent here too: a permission
        // outside the allowlist was DECLARED by the manifest and DENIED by
        // the audit; it must never appear in granted_permissions on either
        // end, however the audit was reached.
        assert!(
            !attested
                .profile
                .granted_permissions
                .iter()
                .any(|p| p == "android.permission.READ_CONTACTS"),
            "a denied permission never appears in granted_permissions"
        );
    }

    #[test]
    fn test_apk_attested_audit_forbidden_ambient_still_refuses() {
        // WHY: the attestation proves the bytes are the kernel-verified ones;
        // it is not a licence. A forbidden ambient privilege refuses the
        // whole container on the attested path exactly as it does on the
        // unattested path, and nothing is granted.
        let apk_bytes =
            create_test_apk("com.rogue.installer", &["android.permission.INSTALL_PACKAGES"]);
        let pkg = ApkPackage::parse(&apk_bytes).expect("parse APK with forbidden perm");
        let digest: [u8; 32] = Sha256::digest(&apk_bytes).into();

        let attested = pkg
            .audit_permissions_with_attestation(&apk_bytes, &digest)
            .expect("the attested digest matches the audited bytes");
        assert_eq!(attested.profile.status, AcrAuditStatus::AmbientAuthorityDenied);
        assert!(attested.profile.granted_permissions.is_empty());
        assert_eq!(attested.profile.granted_caps_count, 0);

        let profile = pkg.audit_and_create_container(950);
        assert_eq!(profile.status, AcrAuditStatus::AmbientAuthorityDenied);
        assert!(profile.granted_permissions.is_empty());
    }

    #[test]
    fn test_apk_attested_audit_keeps_identity_gate() {
        // WHY: the attested path shares the whole audit core, so the package
        // identity gate refuses a name that cannot be an application
        // identity even when the bytes carry a kernel-digest attestation.
        let apk_bytes = create_test_apk("singlesegment", &["android.permission.INTERNET"]);
        let pkg = ApkPackage::parse(&apk_bytes).expect("parse APK with invalid identity");
        let digest: [u8; 32] = Sha256::digest(&apk_bytes).into();
        let attested = pkg
            .audit_permissions_with_attestation(&apk_bytes, &digest)
            .expect("the attested digest matches the audited bytes");
        assert_eq!(attested.profile.status, AcrAuditStatus::InvalidApkFormat);
        assert!(attested.profile.granted_permissions.is_empty());
    }

    #[test]
    fn test_apk_zip_deflate_extraction() {        let apk_bytes = create_test_apk("org.interos.deflate", &["android.permission.INTERNET"]);
        let zip = ZipArchive::parse(&apk_bytes).expect("parse zip");
        let extracted = zip.extract_file("AndroidManifest.xml").expect("extract manifest");
        assert!(!extracted.is_empty());
        let missing = zip.extract_file("nonexistent.txt");
        assert_eq!(missing, Err(ApkError::MissingManifest));
    }

    #[test]
    fn test_apk_too_small_and_corrupt_rejected() {
        assert_eq!(ZipArchive::parse(&[]).err(), Some(ApkError::TooSmall));
        assert_eq!(ZipArchive::parse(&[1, 2, 3, 4]).err(), Some(ApkError::TooSmall));
        let bad = [0u8; 30];
        assert_eq!(ZipArchive::parse(&bad).err(), Some(ApkError::EndOfCentralDirectoryNotFound));
    }

    #[test]
    fn test_apk_multidex_and_signed_package() {
        let signed_apk = create_signed_test_apk("org.whispersystems.signal", &["android.permission.INTERNET"]);
        let _verify_res = crate::signing::verify_apk_signing_block(&signed_apk);
        let pkg = ApkPackage::parse(&signed_apk).expect("parse signed APK");
        assert!(pkg.is_signed);
        assert!(pkg.signing_details.is_some());
        let details = pkg.signing_details.as_ref().unwrap();
        assert_eq!(details.signers_count, 1);
        assert_eq!(pkg.multidex_count(), 1);
        assert!(pkg.get_dex_at(0).is_some());
        assert!(pkg.get_dex_at(1).is_none());
    }


    // ------------------------------------------------------------------
    // Adversarial parser-bounds tests (H6): call the real production
    // ZipArchive::extract_file / ApkPackage::parse paths.
    // ------------------------------------------------------------------

    fn put_bits(out: &mut Vec<u8>, bitpos: &mut usize, value: u32, n: u8) {
        for i in 0..n {
            let bit = (value >> i) & 1;
            let byte = *bitpos / 8;
            if out.len() <= byte { out.push(0); }
            out[byte] |= (bit as u8) << (*bitpos % 8);
            *bitpos += 1;
        }
    }

    fn rev_code(code: u32, n: u8) -> u32 {
        code.reverse_bits() >> (32 - n)
    }

    /// Hand-built RFC 1951 fixed-Huffman stream: one zero literal followed by
    /// `matches` length-258/distance-1 back-references. Produces
    /// `1 + matches * 258` bytes from roughly `matches * 13 / 8` input bytes.
    fn deflate_zero_bomb(matches: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut bp = 0usize;
        put_bits(&mut out, &mut bp, 1, 1); // BFINAL
        put_bits(&mut out, &mut bp, 1, 2); // BTYPE = fixed Huffman
        put_bits(&mut out, &mut bp, rev_code(0x30, 8), 8); // literal 0
        for _ in 0..matches {
            put_bits(&mut out, &mut bp, rev_code(0xC5, 8), 8); // symbol 285 = length 258
            put_bits(&mut out, &mut bp, 0, 5); // distance symbol 0 = distance 1
        }
        put_bits(&mut out, &mut bp, 0, 7); // end-of-block (symbol 256)
        out
    }

    fn deflate_literals(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut bp = 0usize;
        put_bits(&mut out, &mut bp, 1, 1);
        put_bits(&mut out, &mut bp, 1, 2);
        for &b in data {
            assert!(b < 144);
            put_bits(&mut out, &mut bp, rev_code(0x30 + b as u32, 8), 8);
        }
        put_bits(&mut out, &mut bp, 0, 7);
        out
    }

    struct TestMember<'a> {
        name: &'a str,
        method: u16,
        payload: &'a [u8],
        declared: u32,
    }

    fn build_zip(members: &[TestMember<'_>]) -> Vec<u8> {
        let mut apk = Vec::new();
        let mut cd = Vec::new();
        for m in members {
            let local_offset = apk.len() as u32;
            let name = m.name.as_bytes();
            apk.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
            apk.extend_from_slice(&20u16.to_le_bytes());
            apk.extend_from_slice(&0u16.to_le_bytes()); // flags
            apk.extend_from_slice(&m.method.to_le_bytes());
            apk.extend_from_slice(&0u32.to_le_bytes()); // time/date
            apk.extend_from_slice(&0u32.to_le_bytes()); // crc32
            apk.extend_from_slice(&(m.payload.len() as u32).to_le_bytes());
            apk.extend_from_slice(&m.declared.to_le_bytes());
            apk.extend_from_slice(&(name.len() as u16).to_le_bytes());
            apk.extend_from_slice(&0u16.to_le_bytes());
            apk.extend_from_slice(name);
            apk.extend_from_slice(m.payload);

            cd.extend_from_slice(&ZIP_CENTRAL_DIR_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&m.method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(m.payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&m.declared.to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name);
        }
        let cd_offset = apk.len() as u32;
        let cd_size = cd.len() as u32;
        apk.extend_from_slice(&cd);
        apk.extend_from_slice(&ZIP_END_OF_CENTRAL_DIR_SIG.to_le_bytes());
        apk.extend_from_slice(&0u16.to_le_bytes());
        apk.extend_from_slice(&0u16.to_le_bytes());
        apk.extend_from_slice(&(members.len() as u16).to_le_bytes());
        apk.extend_from_slice(&(members.len() as u16).to_le_bytes());
        apk.extend_from_slice(&cd_size.to_le_bytes());
        apk.extend_from_slice(&cd_offset.to_le_bytes());
        apk.extend_from_slice(&0u16.to_le_bytes());
        apk
    }

    fn valid_manifest_bytes() -> Vec<u8> {
        let base = create_test_apk("org.bounds.fixture", &[]);
        let zip = ZipArchive::parse(&base).expect("fixture APK must parse");
        zip.get_file("AndroidManifest.xml").expect("fixture manifest").to_vec()
    }

    #[test]
    fn apk_aggregate_preflight_accepts_at_bound_and_refuses_at_bound_plus_one() {
        // WHY: the aggregate gate is count-then-allocate. At the aggregate bound
        // it must accept; one byte more must be refused with the aggregate limit,
        // and the refusal must carry the exact measured total, not the request.
        // Two stored members of known sizes summing to exactly the aggregate.
        let a = b"a".repeat(1000);
        let b = b"b".repeat(2000);
        let aggregate = 3000usize;
        let apk = build_zip(&[
            TestMember { name: "res/layout/a.xml", method: 0, payload: &a, declared: a.len() as u32 },
            TestMember { name: "res/layout/b.xml", method: 0, payload: &b, declared: b.len() as u32 },
        ]);
        let zip = ZipArchive::parse(&apk).expect("container parses");
        let is_res_xml = |e: &ZipFileEntry| e.name.starts_with("res/") && e.name.ends_with(".xml");

        // At the bound: accepted, total == limit.
        let preflight = preflight_retained_aggregate(&zip, 16, 4096, aggregate, is_res_xml)
            .expect("aggregate at its exact bound must be accepted");
        assert_eq!(preflight.total_uncompressed, aggregate);
        assert_eq!(preflight.file_count, 2);
        assert!(preflight.is_within_limit());

        // One byte over the aggregate: refused with the exact total and limit.
        let apk_over = build_zip(&[
            TestMember { name: "res/layout/a.xml", method: 0, payload: &a, declared: a.len() as u32 },
            TestMember { name: "res/layout/b.xml", method: 0, payload: &b, declared: b.len() as u32 },
            TestMember { name: "res/layout/c.xml", method: 0, payload: b"c", declared: 1 },
        ]);
        let zip_over = ZipArchive::parse(&apk_over).expect("container parses");
        match preflight_retained_aggregate(&zip_over, 16, 4096, aggregate, is_res_xml) {
            Err(ApkError::MemberTooLarge { bytes, limit }) => {
                assert_eq!(bytes, aggregate + 1, "must report the measured aggregate, not the request");
                assert_eq!(limit, aggregate);
            }
            other => panic!("expected aggregate refusal, got {other:?}"),
        }
    }

    #[test]
    fn apk_aggregate_preflight_refuses_one_member_over_its_own_limit_before_aggregate() {
        // WHY: per-member and aggregate are distinct gates; a single member
        // over its own ceiling is refused even when the aggregate would fit.
        let manifest = valid_manifest_bytes();
        let big = b"x".repeat(5000);
        let apk = build_zip(&[
            TestMember { name: "AndroidManifest.xml", method: 0, payload: &manifest, declared: manifest.len() as u32 },
            TestMember { name: "res/layout/huge.xml", method: 0, payload: &big, declared: big.len() as u32 },
        ]);
        let zip = ZipArchive::parse(&apk).expect("container parses");
        let is_res_xml = |e: &ZipFileEntry| e.name.starts_with("res/") && e.name.ends_with(".xml");
        match preflight_retained_aggregate(&zip, 16, 4096, 100_000, is_res_xml) {
            Err(ApkError::MemberTooLarge { bytes, limit }) => {
                assert_eq!(bytes, 5000);
                assert_eq!(limit, 4096);
            }
            other => panic!("expected per-member refusal, got {other:?}"),
        }
    }

    #[test]
    fn apk_aggregate_preflight_does_not_count_non_matching_entries() {
        // WHY: the selector must scope the aggregate to the retained classes;
        // unrelated entries (e.g. a huge asset) must not trip the resource gate.
        let manifest = valid_manifest_bytes();
        let huge_asset = b"z".repeat(100_000);
        let apk = build_zip(&[
            TestMember { name: "AndroidManifest.xml", method: 0, payload: &manifest, declared: manifest.len() as u32 },
            TestMember { name: "assets/huge.bin", method: 0, payload: &huge_asset, declared: huge_asset.len() as u32 },
            TestMember { name: "res/layout/small.xml", method: 0, payload: b"<x/>", declared: 4 },
        ]);
        let zip = ZipArchive::parse(&apk).expect("container parses");
        let is_res_xml = |e: &ZipFileEntry| e.name.starts_with("res/") && e.name.ends_with(".xml");
        let preflight = preflight_retained_aggregate(&zip, 16, 4096, 100_000, is_res_xml)
            .expect("non-matching entries must not count");
        assert_eq!(preflight.total_uncompressed, 4);
        assert_eq!(preflight.file_count, 1);
    }

    #[test]
    fn apk_aggregate_preflight_checked_sum_does_not_wrap() {
        // WHY: the aggregate must use checked addition; a sum that overflows
        // usize must be an error, never a wrapped small number that would pass
        // the aggregate check. The parser refuses members whose declared size
        // exceeds the 128 MiB member ceiling, so the overflow branch is tested
        // directly on the same checked arithmetic the preflight uses.
        assert_eq!(checked_add_for_aggregate(usize::MAX - 1, 8), None);
        assert_eq!(checked_add_for_aggregate(usize::MAX - 8, 8), Some(usize::MAX));
        assert_eq!(checked_add_for_aggregate(10, 20), Some(30));

        // End-to-end: a realistic aggregate refusal (not overflow) is exact.
        let a = b"a".repeat(1000);
        let b = b"b".repeat(2000);
        let apk = build_zip(&[
            TestMember { name: "res/layout/a.xml", method: 0, payload: &a, declared: a.len() as u32 },
            TestMember { name: "res/layout/b.xml", method: 0, payload: &b, declared: b.len() as u32 },
        ]);
        let zip = ZipArchive::parse(&apk).expect("container parses");
        let is_res_xml = |e: &ZipFileEntry| e.name.starts_with("res/") && e.name.ends_with(".xml");
        // Preflight with a small aggregate: refused with the exact measured total.
        match preflight_retained_aggregate(&zip, 16, 4096, 2999, is_res_xml) {
            Err(ApkError::MemberTooLarge { bytes, limit }) => {
                assert_eq!(bytes, 3000);
                assert_eq!(limit, 2999);
            }
            other => panic!("expected aggregate refusal, got {other:?}"),
        }
    }

    #[test]
    fn apk_bounds_zip_bomb_declared_huge_refused_with_bounded_peak() {
        let bomb = deflate_zero_bomb(4096);
        // Sanity: the hand-built stream really decodes to 1 + 4096*258 bytes.
        let mut probe = alloc::vec![0u8; 1 + 4096 * 258];
        let n = super::super::inflate::inflate_raw(&bomb, &mut probe).expect("bomb stream must decode");
        assert_eq!(n, 1 + 4096 * 258);

        let manifest = valid_manifest_bytes();
        let declared = 128 * 1024 * 1024u32;
        let apk = build_zip(&[
            TestMember { name: "AndroidManifest.xml", method: 0, payload: &manifest, declared: manifest.len() as u32 },
            TestMember { name: "classes.dex", method: 8, payload: &bomb, declared },
        ]);
        let limit = member_output_limit(bomb.len());
        assert!(limit <= MAX_INFLATED_MEMBER_BYTES);
        assert!(limit < 1024 * 1024, "a ~{}-byte member must not earn a MiB-scale budget", bomb.len());

        reset_member_buffer_high_water();
        let zip = ZipArchive::parse(&apk).expect("bomb container structure is valid");
        let err = zip.extract_file("classes.dex").unwrap_err();
        assert_eq!(err, ApkError::MemberTooLarge { bytes: declared as usize, limit });
        let peak = member_buffer_high_water();
        assert!(peak <= limit, "peak member buffer {} exceeded budget {}", peak, limit);

        // Production syscall path: ApkPackage::parse must also stay bounded.
        reset_member_buffer_high_water();
        let pkg = ApkPackage::parse(&apk).expect("parse swallows a refused dex into an empty payload");
        assert!(!pkg.has_classes_dex);
        let peak = member_buffer_high_water();
        assert!(peak <= limit, "ApkPackage::parse peak {} exceeded budget {}", peak, limit);
        std::println!("[APK-BOUNDS] declared bomb: input={} compressed={} limit={} peak={}", apk.len(), bomb.len(), limit, peak);
    }

    #[test]
    fn apk_bounds_zip_bomb_lying_declared_refused_at_ratio_budget() {
        let bomb = deflate_zero_bomb(4096); // produces 1_056_769 bytes
        let manifest = valid_manifest_bytes();
        let limit = member_output_limit(bomb.len());
        // Declared below the budget so the early refusal cannot fire: the
        // inflate loop itself must hit the ratio/absolute budget.
        let declared = (limit - 1) as u32;
        let apk = build_zip(&[
            TestMember { name: "AndroidManifest.xml", method: 0, payload: &manifest, declared: manifest.len() as u32 },
            TestMember { name: "classes.dex", method: 8, payload: &bomb, declared },
        ]);
        reset_member_buffer_high_water();
        let zip = ZipArchive::parse(&apk).expect("bomb container structure is valid");
        let err = zip.extract_file("classes.dex").unwrap_err();
        assert_eq!(err, ApkError::MemberTooLarge { bytes: limit, limit });
        let peak = member_buffer_high_water();
        assert!(peak <= limit, "peak member buffer {} exceeded budget {}", peak, limit);
        assert!(peak > 0, "the inflate path must actually have allocated");
        std::println!("[APK-BOUNDS] ratio bomb: input={} compressed={} produced={} limit={} peak={}",
            apk.len(), bomb.len(), 1 + 4096 * 258, limit, peak);
    }

    #[test]
    fn apk_bounds_legitimate_deflate_member_still_extracts() {
        let payload = b"InterOS legitimate deflate member";
        let stream = deflate_literals(payload);
        let apk = build_zip(&[
            TestMember { name: "classes.dex", method: 8, payload: &stream, declared: payload.len() as u32 },
        ]);
        let zip = ZipArchive::parse(&apk).expect("legit deflate APK must parse");
        let out = zip.extract_file("classes.dex").expect("legit deflate member must extract");
        assert_eq!(out, payload);
    }

    #[test]
    fn apk_bounds_caller_owned_member_limit_applies_to_stored_and_deflated_data() {
        let payload = b"bounded runtime resource";
        let stored_apk = build_zip(&[
            TestMember {
                name: "res/layout/main.xml",
                method: 0,
                payload,
                declared: payload.len() as u32,
            },
        ]);
        let stored = ZipArchive::parse(&stored_apk).expect("stored APK must parse");
        assert_eq!(
            stored.extract_file_with_limit("res/layout/main.xml", payload.len() - 1),
            Err(ApkError::MemberTooLarge {
                bytes: payload.len(),
                limit: payload.len() - 1,
            })
        );
        assert_eq!(
            stored
                .extract_file_with_limit("res/layout/main.xml", payload.len())
                .expect("stored member at its exact limit must extract"),
            payload
        );

        let stream = deflate_literals(payload);
        let deflated_apk = build_zip(&[
            TestMember {
                name: "res/layout/main.xml",
                method: 8,
                payload: &stream,
                declared: payload.len() as u32,
            },
        ]);
        let deflated = ZipArchive::parse(&deflated_apk).expect("deflated APK must parse");
        assert_eq!(
            deflated.extract_file_with_limit("res/layout/main.xml", payload.len() - 1),
            Err(ApkError::MemberTooLarge {
                bytes: payload.len(),
                limit: payload.len() - 1,
            })
        );
        assert_eq!(
            deflated
                .extract_file_with_limit("res/layout/main.xml", payload.len())
                .expect("deflated member at its exact limit must extract"),
            payload
        );
    }

    /// The fixture manifest states the activity the launcher starts.
    ///
    /// WHY this matters: the runtime resolves the entry point from the
    /// manifest, so a manifest whose declaration cannot be read would leave
    /// the runtime guessing a class name instead.
    #[test]
    fn the_fixture_manifest_declares_its_launcher_activity() {
        let apk = create_test_apk_with_dex_and_launcher(
            "org.interos.launcher",
            &[],
            &[],
            Some(".activities.HomeActivity"),
        );
        let zip = ZipArchive::parse(&apk).expect("fixture APK must parse");
        let manifest_bytes = zip
            .extract_file("AndroidManifest.xml")
            .expect("fixture manifest must extract");
        let manifest = AndroidManifest::parse_axml(&manifest_bytes)
            .expect("fixture manifest must parse as an Android manifest");
        assert_eq!(manifest.package_name, "org.interos.launcher");
        assert_eq!(manifest.version_code, 1);
        assert_eq!(manifest.target_sdk, 34);
        let launcher = manifest
            .launcher_activity()
            .expect("the fixture declares a launcher activity");
        assert_eq!(
            launcher.class_name,
            "Lorg/interos/launcher/activities/HomeActivity;"
        );
        assert!(!launcher.via_alias);
    }

    /// A manifest with no launcher activity declares an application the
    /// launcher cannot start, and the runtime is told so rather than guessing.
    #[test]
    fn a_manifest_without_a_launcher_activity_declares_none() {
        let apk =
            create_test_apk_with_dex_and_launcher("org.interos.nolauncher", &[], &[], None);
        let zip = ZipArchive::parse(&apk).expect("fixture APK must parse");
        let manifest_bytes = zip
            .extract_file("AndroidManifest.xml")
            .expect("fixture manifest must extract");
        let manifest = AndroidManifest::parse_axml(&manifest_bytes)
            .expect("fixture manifest must parse as an Android manifest");
        assert!(manifest.launcher_activity().is_none());
    }

    /// The binary XML tree parser reads an element's own attributes.
    ///
    /// WHY this matters: the attribute array starts 16 bytes into the element
    /// chunk. Reading it from the chunk start places the first attribute over
    /// the element's name, and every manifest attribute reads back empty.
    #[test]
    fn the_axml_tree_parser_reads_element_attributes() {
        let apk = create_test_apk_with_dex_and_launcher(
            "org.interos.attributes",
            &["android.permission.INTERNET"],
            &[],
            Some(".MainActivity"),
        );
        let zip = ZipArchive::parse(&apk).expect("fixture APK must parse");
        let manifest_bytes = zip
            .extract_file("AndroidManifest.xml")
            .expect("fixture manifest must extract");
        let document = super::super::xml::AxmlDocument::parse(&manifest_bytes)
            .expect("fixture manifest must parse as binary XML");
        let root = document.root.as_ref().expect("a root element");
        assert_eq!(root.tag, "manifest");
        assert_eq!(root.get_attr_string("package"), Some("org.interos.attributes"));
        let application = root
            .children
            .iter()
            .find(|element| element.tag == "application")
            .expect("the application element");
        let activity = application
            .children
            .iter()
            .find(|element| element.tag == "activity")
            .expect("the activity element");
        assert_eq!(activity.get_attr_string("name"), Some(".MainActivity"));
        assert_eq!(activity.get_attr("exported").map(|a| a.data_type), Some(0x12));
        assert_eq!(activity.get_attr("exported").map(|a| a.data_value), Some(1));
    }

    /// The parsed package carries the activity its own manifest declares.
    ///
    /// WHY this matters: the package is what the runtime launches an
    /// application from. A package whose manifest was read by a decoder that
    /// stopped at the package name carried no activity at all, so the
    /// launcher had nothing to start and fell back to guessing a class name.
    #[test]
    fn the_parsed_package_carries_the_declared_launcher_activity() {
        let apk = create_test_apk_with_dex_and_launcher(
            "org.interos.declared",
            &["android.permission.INTERNET"],
            &[],
            Some(".activities.HomeActivity"),
        );
        let pkg = ApkPackage::parse(&apk).expect("fixture APK must parse");
        assert_eq!(pkg.manifest.package_name, "org.interos.declared");
        assert_eq!(pkg.manifest.version_code, 1);
        assert_eq!(pkg.manifest.target_sdk, 34);
        assert_eq!(pkg.manifest.permissions, alloc::vec![String::from("android.permission.INTERNET")]);
        assert_eq!(
            pkg.declared_activity_names(),
            alloc::vec![String::from(".activities.HomeActivity")]
        );
        let launcher = pkg
            .launcher_activity()
            .expect("the package's own manifest declares a launcher activity");
        assert_eq!(
            launcher.class_name,
            "Lorg/interos/declared/activities/HomeActivity;"
        );
        assert!(!launcher.via_alias);
    }

    /// A package whose manifest declares no launcher activity declares none.
    ///
    /// WHY this matters: an application the launcher cannot start must not be
    /// started through a class name the platform invented.
    #[test]
    fn a_package_without_a_declared_launcher_activity_has_none() {
        let apk = create_test_apk_with_dex_and_launcher("org.interos.undeclared", &[], &[], None);
        let pkg = ApkPackage::parse(&apk).expect("fixture APK must parse");
        assert!(pkg.launcher_activity().is_none());
        assert!(pkg.declared_activity_names().is_empty());
    }

    /// Every DEX file the container ships is offered to the runtime.
    ///
    /// WHY the gap matters: a container may carry `classes.dex` and
    /// `classes3.dex` without `classes2.dex`. A reader that stopped at the
    /// first missing file would never reach the class the application put in
    /// the third file.
    #[test]
    fn every_dex_file_is_collected_even_across_a_gap() {
        let primary = super::super::dex::create_test_dex("Lorg/interos/gap/MainActivity;", "onCreate", "primary");
        let tertiary = super::super::dex::create_test_dex("Lorg/interos/gap/OtherActivity;", "onCreate", "tertiary");
        let apk = create_test_apk_with_members(
            "org.interos.gap",
            &[],
            &[("classes.dex", &primary), ("classes3.dex", &tertiary)],
            Some(".MainActivity"),
        );
        let pkg = ApkPackage::parse(&apk).expect("fixture APK must parse");
        assert_eq!(pkg.multidex_count(), 2);
        assert_eq!(pkg.get_dex_at(0), Some(primary.as_slice()));
        assert_eq!(
            pkg.get_dex_at(1),
            Some(tertiary.as_slice()),
            "the DEX file past the gap is still read"
        );
        assert_eq!(pkg.dex_payloads().count(), 2);
        let inventory = pkg.dex_files().collect::<Vec<_>>();
        assert_eq!(inventory.len(), 2);
        assert_eq!(inventory[0].name, "classes.dex");
        assert_eq!(inventory[0].ordinal, 0);
        assert_eq!(inventory[1].name, "classes3.dex");
        assert_eq!(inventory[1].ordinal, 3);
        assert_eq!(inventory[1].payload, tertiary.as_slice());
        assert_eq!(pkg.dex_payload_by_ordinal(3), Some(tertiary.as_slice()));
        assert_eq!(pkg.dex_payload_by_ordinal(2), None);
    }

    /// The DEX files are read in the order the container numbers them.
    ///
    /// WHY the order matters: `classes10.dex` is the tenth file, not the
    /// second, and a reader that sorted the names as text would run the
    /// tenth file's classes before the second file's.
    #[test]
    fn the_dex_files_are_read_in_numeric_order() {
        let first = super::super::dex::create_test_dex("Lorg/interos/order/First;", "onCreate", "first");
        let second = super::super::dex::create_test_dex("Lorg/interos/order/Second;", "onCreate", "second");
        let tenth = super::super::dex::create_test_dex("Lorg/interos/order/Tenth;", "onCreate", "tenth");
        let apk = create_test_apk_with_members(
            "org.interos.order",
            &[],
            &[
                ("classes.dex", &first),
                ("classes2.dex", &second),
                ("classes10.dex", &tenth),
            ],
            Some(".First"),
        );
        let pkg = ApkPackage::parse(&apk).expect("fixture APK must parse");
        assert_eq!(pkg.multidex_count(), 3);
        assert_eq!(pkg.get_dex_at(0), Some(first.as_slice()));
        assert_eq!(pkg.get_dex_at(1), Some(second.as_slice()));
        assert_eq!(
            pkg.get_dex_at(2),
            Some(tenth.as_slice()),
            "classes10.dex is the tenth file and follows classes2.dex"
        );
        let names = pkg
            .dex_files()
            .map(|dex| (dex.name, dex.ordinal))
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            alloc::vec![
                ("classes.dex", 0),
                ("classes2.dex", 2),
                ("classes10.dex", 10),
            ]
        );
    }

    /// The parsed package carries the components its manifest declares.
    ///
    /// WHY this matters: the package is what a caller holds, and a package
    /// that kept only the declared activities would make the question "what
    /// does this application declare?" unanswerable.
    #[test]
    fn the_parsed_package_carries_the_declared_components() {
        let apk = create_test_apk_with_components(
            "org.interos.components",
            &[],
            &[],
            &[
                FixtureComponent::Service {
                    name: ".SyncService",
                    permission: Some("android.permission.INTERNET"),
                    exported: None,
                    intent_filter: true,
                },
                FixtureComponent::Receiver {
                    name: ".BootReceiver",
                    permission: None,
                    exported: None,
                    intent_filter: false,
                },
                FixtureComponent::Provider {
                    name: ".AppProvider",
                    authorities: "org.interos.components",
                    read_permission: Some("android.permission.READ_CONTACTS"),
                    write_permission: None,
                    exported: None,
                },
            ],
        );
        let pkg = ApkPackage::parse(&apk).expect("fixture APK must parse");
        let components = pkg.declared_components();
        assert_eq!(components.services.len(), 1);
        assert_eq!(components.receivers.len(), 1);
        assert_eq!(components.providers.len(), 1);
        assert_eq!(
            components.services[0].class_name,
            "Lorg/interos/components/SyncService;"
        );
        assert!(
            components.services[0].is_exported(),
            "a service with an intent filter and no explicit flag is exported"
        );
        assert!(
            !components.receivers[0].is_exported(),
            "a receiver without an intent filter and no explicit flag is not exported"
        );
        assert_eq!(
            components.providers[0].authorities,
            alloc::vec![String::from("org.interos.components")]
        );
        assert_eq!(
            components.find("Lorg/interos/components/AppProvider;"),
            Some(super::super::manifest::DeclaredComponent::Provider(
                components.providers[0].clone(),
            ))
        );
    }

    /// A package whose manifest declares no components declares none.
    #[test]
    fn a_package_without_declared_components_has_none() {
        let apk = create_test_apk_with_dex_and_launcher(
            "org.interos.nocomponents",
            &[],
            &[],
            Some(".MainActivity"),
        );
        let pkg = ApkPackage::parse(&apk).expect("fixture APK must parse");
        let components = pkg.declared_components();
        assert!(components.is_empty());
        assert!(components.find(".SyncService").is_none());
    }
}
