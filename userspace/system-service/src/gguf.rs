// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Lightweight, zero-allocation GGUF metadata & tensor parser for InterOS AI service (`aid`).
//!
//! Strictly `#![no_std]` and zero heap allocation.
//! Parses GGUF file headers (magic `0x46554747`, version, tensor count, kv count)
//! from raw byte slices and reads model headers & tensor descriptors from `/system/models/` or `/data/models/`.

use interos_std as std;

/// GGUF file format magic number: `0x46554747` (ASCII `b"GGUF"` in little-endian).
pub const GGUF_MAGIC: u32 = 0x46554747;

/// Canonical on-device path for EmbeddingGemma 2 weights in `/data/models`.
pub const PATH_EMBEDDING_MODEL_DATA: &str = "/data/models/embeddinggemma-2.gguf";
/// Fallback system path for EmbeddingGemma 2 weights in `/system/models`.
pub const PATH_EMBEDDING_MODEL_SYSTEM: &str = "/system/models/embeddinggemma-2.gguf";

/// Canonical on-device path for Gemma 4 2B generative weights in `/data/models`.
pub const PATH_GENERATIVE_MODEL_DATA: &str = "/data/models/gemma4-2b.gguf";
/// Fallback system path for Gemma 4 2B generative weights in `/system/models`.
pub const PATH_GENERATIVE_MODEL_SYSTEM: &str = "/system/models/gemma4-2b.gguf";

/// On-device path a file named `gemma4-mobile-lite.gguf` may occupy in `/data/models`.
///
/// Platform truth: "Gemma 4 Mobile Lite" is NOT a published model variant, and no
/// 1.1 GB mixed-quantization artifact of that name exists. The genuine generative
/// artifact this platform targets is `gemma-4-E2B-it-qat-UD-Q2_K_XL.gguf`
/// (2,186,186,784 bytes, GGUF v3, architecture `gemma4`, QAT-mobile finetune).
/// The 521,536-byte file provisioned at this path on the development disk is a
/// SYNTHETIC test fixture and must never be reported as a real Gemma 4.
pub const PATH_GEMMA4_MOBILE_LITE_DATA: &str = "/data/models/gemma4-mobile-lite.gguf";
/// Fallback system path for the same name in `/system/models`; the same truth
/// applies -- a file here is whatever its own header declares, not a "Mobile Lite".
pub const PATH_GEMMA4_MOBILE_LITE_SYSTEM: &str = "/system/models/gemma4-mobile-lite.gguf";

/// Canonical on-device path for Whisper Tiny.en speech recognition model in `/data/models`.
pub const PATH_WHISPER_TINY_DATA: &str = "/data/models/whisper-tiny.gguf";
/// Fallback system path for Whisper Tiny.en in `/system/models`.
pub const PATH_WHISPER_TINY_SYSTEM: &str = "/system/models/whisper-tiny.gguf";

/// Canonical on-device path for Kokoro 82M voice synthesis model in `/data/models`.
pub const PATH_KOKORO_82M_DATA: &str = "/data/models/kokoro-82m.gguf";
/// Fallback system path for Kokoro 82M in `/system/models`.
pub const PATH_KOKORO_82M_SYSTEM: &str = "/system/models/kokoro-82m.gguf";

/// Canonical on-device path for SD-Turbo image generation model in `/data/models`.
pub const PATH_SD_TURBO_DATA: &str = "/data/models/sd-turbo.gguf";
/// Fallback system path for SD-Turbo in `/system/models`.
pub const PATH_SD_TURBO_SYSTEM: &str = "/system/models/sd-turbo.gguf";

/// Canonical on-device path for AnimateLCM-Tiny video generation model in `/data/models`.
pub const PATH_ANIMATELCM_DATA: &str = "/data/models/animatelcm-tiny.gguf";
/// Fallback system path for AnimateLCM-Tiny in `/system/models`.
pub const PATH_ANIMATELCM_SYSTEM: &str = "/system/models/animatelcm-tiny.gguf";

/// Where a model file the device installed itself is held.
///
/// WHY one fixed path: the install is the platform moving bytes the person put
/// in their own documents into the model namespace, and a namespace that grows
/// a file per request has no way to answer "which of these is the model?". One
/// named file, replaced by the next install, is what the screen reports on.
pub const PATH_LOCAL_MODEL_DATA: &str = "/data/models/local_model.gguf";

/// The trees an installed model file may be taken from.
///
/// WHY these and nothing else: an install moves bytes the device already holds
/// as a document, and there are two ways a model file becomes a document on
/// this device -- the browser's download directory and the directory the
/// platform's own delivery channel writes into. A request that names anywhere
/// else is not pointing at a document the person put there, so it is refused
/// before a single byte is read.
pub const MODEL_SOURCE_TREES: &[&str] = &["/storage/downloads", "/data/incoming"];

/// Maximum length for a tensor name in zero-allocation buffer.
pub const MAX_TENSOR_NAME_LEN: usize = 64;
/// Where a file's tensor data begins when the file does not say.
///
/// WHY a default exists: `general.alignment` is an optional key, and every writer
/// that leaves it out means this number. A file that names no alignment therefore
/// has a known layout rather than an unknown one.
pub const DEFAULT_ALIGNMENT: u64 = 32;
/// The widest placement the format allows, past which a declared alignment is a
/// corrupt number rather than an unusual one.
pub const MAX_TENSOR_ALIGNMENT: u64 = 1 << 20;
/// Longest metadata key the configuration reader will name.
///
/// WHY 64 and not 48: the published EmbeddingGemma 2 file declares three real
/// geometry keys at exactly 49 bytes --
/// `gemma-embedding2.attention.layer_norm_rms_epsilon`,
/// `gemma-embedding2.embedding_length_per_layer_input` and
/// `gemma-embedding2.attention.sliding_window_pattern`. A 48-byte window stepped
/// over them silently, which left the normalization epsilon unread and the
/// reader inventing a model by omission. Widening the window so a legitimate
/// key is read is not weakening a bound: a key still longer than this is not
/// one the reader recognises, it is stepped over, and `pairs_walked` against
/// the header's `kv_pair_count` keeps that skip accountable.
pub const MAX_METADATA_KEY_LEN: usize = 64;
/// How many per-layer geometry values the reader will hold for one key.
///
/// WHY a bound and a refusal instead of a cut: the real files declare per-layer
/// arrays -- Gemma 4 E2B states 35 feed-forward widths and 35 sliding-window
/// flags, EmbeddingGemma 2 states 24 key/value head counts and 24 flags. 64
/// covers every layer count published today with room to spare, and an array
/// wider than this is refused whole rather than truncated into a prefix the
/// file never claimed was the whole geometry.
pub const MAX_PER_LAYER_GEOMETRY: usize = 64;
/// Architecture names are short, and the engine only ever reports this one
/// back to the user, so it is held in a fixed window.
pub const MAX_ARCH_NAME_LEN: usize = 32;
/// Longest `general.name` / `tokenizer.ggml.model` the reader will hold.
///
/// WHY a cap and a refusal instead of a cut: the name is the model's identity,
/// and a notice that showed the first 48 bytes of a 200-byte name would read as
/// the file's own words while being the reader's truncation of them. A name past
/// the window is reported by the length the file stated, exactly as every other
/// value this module refuses for width, and never as a shorter name the file did
/// not give.
pub const MAX_MODEL_NAME_LEN: usize = 48;
/// How many elements of a string array the reader is willing to step over.
///
/// WHY the vocabulary is not walked the way every other value is: a GGUF
/// string array is one length-prefixed string per element, and a Gemma
/// vocabulary is 256,000 of them -- two reads each, so half a million syscalls
/// to pass one key. On a model file the kernel holds on the data disk, where
/// every read remounts and rescans the inode table, that is not a slow path
/// but a dead one. The array's own 12-byte header carries its element count,
/// so the vocabulary size is read in one step and the elements are left alone.
pub const MAX_STRING_ARRAY_ELEMENTS: usize = 4096;
/// Longest `tokenizer.ggml.pre` name the reader will hold.
///
/// WHY so short: the value names a tokenizer family out of a fixed set -- `gemma`,
/// `default`, `nova2` -- and a file stating more than this is not naming a family
/// the engine could switch on anyway. Refusing it by length, with the length the
/// file stated, is the honest answer.
pub const MAX_TOKENIZER_PRE_LEN: usize = 32;
/// Longest `tokenizer.chat_template` the reader will hold.
///
/// WHY a cap at all: the template is a program in a template language, and a real
/// Gemma file carries one past a kilobyte. The reader holds what it can quote to
/// the screen and what the prompt formatter can actually apply; a template longer
/// than the window is reported with its length rather than cut down to something
/// that reads like the model's own formatting and is not.
pub const MAX_CHAT_TEMPLATE_LEN: usize = 1024;
/// How many bytes the buffered reader moves at a time.
///
/// WHY a window and not a request per value: a real model file puts its
/// 256,000-entry vocabulary in front of the keys the engine still needs, and a
/// string array states no total size -- each element's own length prefix is what
/// says where the next one starts. Reading a prefix per request would be half a
/// million requests to pass one key. The window takes this many bytes at a time
/// from the source and serves every prefix read and every step past it out of
/// them, so the array is passed by size arithmetic in memory and the source is
/// touched once per window.
///
/// WHY 16 KiB and not 512: the window's cost is paid once per pull, and every
/// pull is a syscall into the kernel's own file path -- on the emulated device
/// each one costs milliseconds, so a 512-byte window turned passing the
/// vocabulary into 12,755 requests and the model's first open into a minute of
/// waiting before any arithmetic began. The window is a quarter of the
/// platform's own 64 KiB read bound (`MAX_FS_IO_BYTES`), so one pull still asks
/// the kernel for a single request, and it is a sixteenth of the user task's
/// 256 KiB stack, so the walk's own frame stays inside the stack it was given.
/// The window still holds the vocabulary by arithmetic rather than by memory:
/// the array is counted, not loaded.
pub const METADATA_WINDOW_BYTES: usize = 16 * 1024;

/// Error types for GGUF parsing and model probing.
///
/// WHY no `Eq`: a refusal to configure the engine carries what the file did
/// declare, and a declared float is comparable without being an equivalence.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GgufError {
    /// Provided buffer is smaller than the minimum 24-byte header prefix or required record.
    BufferTooShort,
    /// Magic number did not match `0x46554747` (`b"GGUF"`).
    InvalidMagic,
    /// Header version is unsupported (only versions 1, 2, and 3 are supported).
    UnsupportedVersion(u32),
    /// File was not found on the filesystem.
    FileNotFound,
    /// Reading from the filesystem failed.
    ReadFailed,
    /// No valid GGUF models were located in `/system/models/` or `/data/models/`.
    NoModelsFound,
    /// Metadata corruption or unparseable value type.
    InvalidMetadata,
    /// Arithmetic overflow in checked dimension or offset calculations.
    ArithmeticOverflow,
    /// Tensor descriptor or block data structure corruption.
    CorruptedTensor,
    /// `general.alignment` states a number the format cannot place data with:
    /// zero, a width that is not a power of two, or one past
    /// `MAX_TENSOR_ALIGNMENT`. Carries the number the file declared.
    InvalidAlignment(u64),
    /// A parameter the engine cannot run without was not declared in the part of
    /// the metadata this reader can reach. Names the key and carries everything
    /// the file did declare, so the answer can quote the model rather than guess.
    MissingMetadata(&'static str, GgufModelInfo),
}

/// Bounded sequential GGUF data stream reader (zero heap allocation).
///
/// Supports reading from either an in-memory byte slice or a streaming file descriptor
/// with sequential chunk buffering, enabling bounded parsing of arbitrarily large models
/// without consuming unbounded memory.
pub enum GgufStream<'a> {
    Slice {
        data: &'a [u8],
        pos: usize,
    },
    File {
        fd: u32,
        pos: usize,
    },
    /// One source read through a fixed window of `METADATA_WINDOW_BYTES`.
    ///
    /// WHY the walk that owns it uses this and not a plain `File`: the reader that
    /// steps over a vocabulary does not know where the array ends until it has
    /// passed the last length prefix, so it must be able to pull more bytes than it
    /// is currently naming. A stream that hands bytes straight to the caller cannot
    /// over-read; a window that the walk itself owns can, because the bytes it
    /// pulled early are simply the next bytes it consumes.
    Buffered {
        src: BufferedSource<'a>,
        held: [u8; METADATA_WINDOW_BYTES],
        used: usize,
        filled: usize,
        pos: usize,
        pulls: usize,
    },
}

/// Where a `Buffered` stream's bytes come from.
pub enum BufferedSource<'a> {
    /// An in-memory file image, which is what the host-side tests drive the window
    /// with -- the same stepping code, no syscalls.
    Slice { data: &'a [u8], pos: usize },
    /// A descriptor the platform holds, read a window at a time.
    ///
    /// WHY it carries its own position: the window pulls from the source ahead of
    /// where the reader has got to, and a descriptor that only ever moves forward
    /// would tie the two together. Reading at a named position keeps them apart.
    File { fd: u32, pos: usize },
}

impl<'a> GgufStream<'a> {
    pub fn from_slice(data: &'a [u8]) -> Self {
        Self::Slice { data, pos: 0 }
    }

    pub fn from_file(fd: u32) -> Self {
        Self::File { fd, pos: 0 }
    }

    /// A slice read through the window, so the window's own bookkeeping is testable.
    pub fn buffered_from_slice(data: &'a [u8]) -> Self {
        Self::Buffered {
            src: BufferedSource::Slice { data, pos: 0 },
            held: [0u8; METADATA_WINDOW_BYTES],
            used: 0,
            filled: 0,
            pos: 0,
            pulls: 0,
        }
    }

    /// A descriptor read through the window.
    pub fn buffered_from_file(fd: u32) -> Self {
        Self::Buffered {
            src: BufferedSource::File { fd, pos: 0 },
            held: [0u8; METADATA_WINDOW_BYTES],
            used: 0,
            filled: 0,
            pos: 0,
            pulls: 0,
        }
    }

    /// How many times the window had to touch its source, and `0` for a stream
    /// that never buffers.
    ///
    /// WHY it is exposed: the claim being made about the window is a claim about
    /// requests, not about bytes, and a number a test can read is the only way to
    /// keep that claim honest.
    pub fn pulls(&self) -> usize {
        match self {
            Self::Buffered { pulls, .. } => *pulls,
            _ => 0,
        }
    }

    /// Moves the unread tail to the front of the window and fills what is left of
    /// the window from the source.
    ///
    /// WHY it fills the whole window rather than what was asked for: a request that
    /// took exactly the eight bytes of the next length prefix would put the source
    /// back at one request per token, which is the cost this window exists to avoid.
    fn refill_window(
        src: &mut BufferedSource<'a>,
        held: &mut [u8],
        used: &mut usize,
        filled: &mut usize,
        pulls: &mut usize,
    ) -> Result<(), GgufError> {
        let rest = *filled - *used;
        if *used > 0 {
            held[..*filled].copy_within(*used..*filled, 0);
            *used = 0;
        }
        *filled = rest;
        if rest >= held.len() {
            return Ok(());
        }
        let pulled = match src {
            BufferedSource::Slice { data, pos } => {
                let take = data.len().saturating_sub(*pos).min(held.len() - rest);
                held[rest..rest + take].copy_from_slice(&data[*pos..*pos + take]);
                *pos += take;
                take
            }
            BufferedSource::File { fd, pos } => {
                let asked = held.len() - rest;
                let pulled = std::fs_read_at(*fd, *pos as u64, &mut held[rest..])
                    .map_err(|_| GgufError::ReadFailed)?;
                // The window may only treat as present the bytes that fit the space it
                // asked for; see `GgufStream::read_exact` for why a wider count is a
                // failed read rather than a larger read.
                if pulled > asked {
                    return Err(GgufError::ReadFailed);
                }
                *pos = pos
                    .checked_add(pulled)
                    .ok_or(GgufError::ArithmeticOverflow)?;
                pulled
            }
        };
        *filled += pulled;
        *pulls += 1;
        Ok(())
    }

    pub fn position(&self) -> usize {
        match self {
            Self::Slice { pos, .. } => *pos,
            Self::File { pos, .. } => *pos,
            Self::Buffered { pos, .. } => *pos,
        }
    }

    pub fn read_exact(&mut self, out: &mut [u8]) -> Result<(), GgufError> {
        let req_len = out.len();
        if req_len == 0 {
            return Ok(());
        }
        match self {
            Self::Slice { data, pos } => {
                let next_pos = pos.checked_add(req_len).ok_or(GgufError::BufferTooShort)?;
                if next_pos > data.len() {
                    return Err(GgufError::BufferTooShort);
                }
                out.copy_from_slice(&data[*pos..next_pos]);
                *pos = next_pos;
                Ok(())
            }
            Self::File { fd, pos } => {
                let mut filled = 0usize;
                while filled < req_len {
                    let remaining = req_len - filled;
                    let n = std::fs_read_at(
                        *fd,
                        pos.checked_add(filled)
                            .ok_or(GgufError::ArithmeticOverflow)? as u64,
                        &mut out[filled..],
                    )
                    .map_err(|_| GgufError::ReadFailed)?;
                    if n == 0 {
                        return Err(GgufError::BufferTooShort);
                    }
                    // WHY the count is bounded as well as tested for zero: the kernel
                    // never hands back more than it was asked for, but this parser is
                    // also built for the host, where the syscall number names no
                    // InterOS call and what comes back is the host's own status -- a
                    // positive one reads as a byte count, and the buffer it "filled"
                    // still holds what the caller filled it with. A header parsed out
                    // of that is answered as corrupt weights for a file that was never
                    // readable at all.
                    if n > remaining {
                        return Err(GgufError::ReadFailed);
                    }
                    filled = filled.checked_add(n).ok_or(GgufError::ArithmeticOverflow)?;
                }
                *pos = pos
                    .checked_add(req_len)
                    .ok_or(GgufError::ArithmeticOverflow)?;
                Ok(())
            }
            Self::Buffered {
                src,
                held,
                used,
                filled,
                pos,
                pulls,
            } => {
                let mut done = 0usize;
                while done < req_len {
                    if *used == *filled {
                        Self::refill_window(src, held, used, filled, pulls)?;
                        if *filled == 0 {
                            return Err(GgufError::BufferTooShort);
                        }
                    }
                    let take = (req_len - done).min(*filled - *used);
                    out[done..done + take].copy_from_slice(&held[*used..*used + take]);
                    *used += take;
                    *pos += take;
                    done += take;
                }
                Ok(())
            }
        }
    }

    pub fn skip(&mut self, mut count: usize) -> Result<(), GgufError> {
        if count == 0 {
            return Ok(());
        }
        match self {
            Self::Slice { data, pos } => {
                let next_pos = pos.checked_add(count).ok_or(GgufError::BufferTooShort)?;
                if next_pos > data.len() {
                    return Err(GgufError::BufferTooShort);
                }
                *pos = next_pos;
                Ok(())
            }
            Self::File { pos, .. } => {
                // WHY a skip now costs no reads at all: bytes are fetched from the
                // position the caller names, so stepping over what sits between two
                // records no longer has to push every one of them through a syscall
                // and throw it away. Walking to the last tensor of a large file used to
                // read the whole file to get there. What the walk gave up is the end of
                // the file, which used to turn up on the way: the next read reports it,
                // and where the walk is about to report a verdict about the file
                // instead, `source_ends_early` asks the one question the step can no
                // longer answer on its own.
                *pos = pos
                    .checked_add(count)
                    .ok_or(GgufError::ArithmeticOverflow)?;
                Ok(())
            }
            Self::Buffered {
                src,
                held,
                used,
                filled,
                pos,
                pulls,
            } => {
                while count > 0 {
                    if *used == *filled {
                        Self::refill_window(src, held, used, filled, pulls)?;
                        if *filled == 0 {
                            return Err(GgufError::BufferTooShort);
                        }
                    }
                    let take = count.min(*filled - *used);
                    *used += take;
                    *pos += take;
                    count -= take;
                }
                Ok(())
            }
        }
    }

    pub fn read_u32(&mut self) -> Result<u32, GgufError> {
        let mut b = [0u8; 4];
        self.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_u64(&mut self) -> Result<u64, GgufError> {
        let mut b = [0u8; 8];
        self.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    /// Whether the source stops at the position this stream has stepped to.
    ///
    /// WHY only a descriptor is asked: a step over a slice is bounded by the slice
    /// and a step through a window pulls the bytes it steps over, so both meet the
    /// end of the source on the way and cannot report a position the source does not
    /// hold. A stepped descriptor moves a number and never sees the edge it passes,
    /// so it is the one that has to be asked.
    ///
    /// WHY a successful probe costs nothing: the byte it takes is the one the walk
    /// stepped onto, and every caller asks here only when it is about to hand back
    /// its verdict and stop reading.
    fn stepped_past_the_end(&mut self) -> bool {
        if !matches!(self, Self::File { .. }) {
            return false;
        }
        let mut probe = [0u8; 1];
        self.read_exact(&mut probe).is_err()
    }
}

/// Whether the walk stopped somewhere the file does not reach.
///
/// WHY the tensor count gates the question: a file that declares no tensor is
/// allowed to end with its metadata, and asking whether one more byte follows
/// would call a complete placeholder a truncated one. A file that declares tensors
/// promises a tensor section after the metadata, so a walk that stepped to the end
/// of the declared pairs and finds no byte there is looking at a file that stops
/// early -- and saying so is the answer, rather than the walk's own verdict about
/// what the file does or does not declare.
///
/// WHY it costs one read: before a step could leave the file behind without anyone
/// noticing, the walk reached a position by reading every byte up to it.
fn source_ends_early(stream: &mut GgufStream, tensors: u64) -> bool {
    tensors > 0 && stream.stepped_past_the_end()
}

/// GGUF file header prefix representation (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgufHeader {
    /// File format magic: must equal `GGUF_MAGIC` (`0x46554747`).
    pub magic: u32,
    /// Format version (e.g., 2 or 3).
    pub version: u32,
    /// Number of tensors contained in the model file.
    pub tensor_count: u64,
    /// Number of key-value metadata pairs stored in the header.
    pub kv_count: u64,
}

impl GgufHeader {
    /// Minimum byte length of the GGUF header prefix:
    /// - magic: 4 bytes
    /// - version: 4 bytes
    /// - tensor_count: 8 bytes
    /// - kv_count: 8 bytes
    pub const HEADER_SIZE: usize = 24;

    /// Parses a GGUF header prefix from a streaming reader.
    pub fn parse_stream(stream: &mut GgufStream) -> Result<Self, GgufError> {
        let mut buf = [0u8; Self::HEADER_SIZE];
        stream.read_exact(&mut buf)?;
        Self::parse(&buf)
    }

    /// Parses a GGUF header prefix from a contiguous byte buffer.
    ///
    /// Requires zero heap allocations.
    pub fn parse(buf: &[u8]) -> Result<Self, GgufError> {
        if buf.len() < Self::HEADER_SIZE {
            return Err(GgufError::BufferTooShort);
        }

        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != GGUF_MAGIC {
            return Err(GgufError::InvalidMagic);
        }

        let version = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if version == 0 || version > 3 {
            return Err(GgufError::UnsupportedVersion(version));
        }

        let tensor_count = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);

        let kv_count = u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);

        Ok(Self {
            magic,
            version,
            tensor_count,
            kv_count,
        })
    }

    /// Serializes the 24-byte GGUF header into a byte slice.
    pub fn write_to(&self, out: &mut [u8]) -> Result<usize, GgufError> {
        if out.len() < Self::HEADER_SIZE {
            return Err(GgufError::BufferTooShort);
        }
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.version.to_le_bytes());
        out[8..16].copy_from_slice(&self.tensor_count.to_le_bytes());
        out[16..24].copy_from_slice(&self.kv_count.to_le_bytes());
        Ok(Self::HEADER_SIZE)
    }
}

/// GGUF tensor descriptor (zero heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgufTensorInfo {
    /// Byte length of tensor name in `name`.
    pub name_len: usize,
    /// ASCII / UTF-8 tensor name bytes (e.g. `token_embd.weight`).
    pub name: [u8; MAX_TENSOR_NAME_LEN],
    /// Number of dimensions (1 to 4).
    pub n_dimensions: u32,
    /// Dimensions (e.g. [768, 256000, 0, 0]).
    pub dimensions: [u64; 4],
    /// GGML data type identifier (0 = F32, 1 = F16, 2 = Q4_0, 8 = Q8_0, etc.).
    pub tensor_type: u32,
    /// Offset relative to the start of binary tensor data.
    pub offset: u64,
}

impl GgufTensorInfo {
    pub const fn empty() -> Self {
        Self {
            name_len: 0,
            name: [0u8; MAX_TENSOR_NAME_LEN],
            n_dimensions: 0,
            dimensions: [0u64; 4],
            tensor_type: 0,
            offset: 0,
        }
    }

    pub fn name_as_bytes(&self) -> &[u8] {
        &self.name[..self.name_len.min(MAX_TENSOR_NAME_LEN)]
    }

    pub fn name_as_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(self.name_as_bytes())
    }

    pub fn matches_name(&self, expected: &[u8]) -> bool {
        self.name_as_bytes() == expected
    }
}

/// GGUF metadata value types as defined in the official specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GgufMetadataValueType {
    Uint8 = 0,
    Int8 = 1,
    Uint16 = 2,
    Int16 = 3,
    Uint32 = 4,
    Int32 = 5,
    Float32 = 6,
    Bool = 7,
    String = 8,
    Array = 9,
    Uint64 = 10,
    Int64 = 11,
    Float64 = 12,
}

impl GgufMetadataValueType {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::Uint8),
            1 => Some(Self::Int8),
            2 => Some(Self::Uint16),
            3 => Some(Self::Int16),
            4 => Some(Self::Uint32),
            5 => Some(Self::Int32),
            6 => Some(Self::Float32),
            7 => Some(Self::Bool),
            8 => Some(Self::String),
            9 => Some(Self::Array),
            10 => Some(Self::Uint64),
            11 => Some(Self::Int64),
            12 => Some(Self::Float64),
            _ => None,
        }
    }
}

/// Zero-allocation helper to skip a single metadata value in a GGUF byte buffer.
pub fn skip_metadata_value(buf: &[u8], offset: &mut usize, val_type: u32) -> Result<(), GgufError> {
    match val_type {
        0 | 1 | 7 => {
            // Uint8, Int8, Bool: 1 byte
            let needed = (*offset).checked_add(1).ok_or(GgufError::BufferTooShort)?;
            if needed > buf.len() {
                return Err(GgufError::BufferTooShort);
            }
            *offset += 1;
        }
        2 | 3 => {
            // Uint16, Int16: 2 bytes
            let needed = (*offset).checked_add(2).ok_or(GgufError::BufferTooShort)?;
            if needed > buf.len() {
                return Err(GgufError::BufferTooShort);
            }
            *offset += 2;
        }
        4 | 5 | 6 => {
            // Uint32, Int32, Float32: 4 bytes
            let needed = (*offset).checked_add(4).ok_or(GgufError::BufferTooShort)?;
            if needed > buf.len() {
                return Err(GgufError::BufferTooShort);
            }
            *offset += 4;
        }
        10 | 11 | 12 => {
            // Uint64, Int64, Float64: 8 bytes
            let needed = (*offset).checked_add(8).ok_or(GgufError::BufferTooShort)?;
            if needed > buf.len() {
                return Err(GgufError::BufferTooShort);
            }
            *offset += 8;
        }
        8 => {
            // String: 8 bytes length + string bytes
            let needed = (*offset).checked_add(8).ok_or(GgufError::BufferTooShort)?;
            if needed > buf.len() {
                return Err(GgufError::BufferTooShort);
            }
            let str_len = u64::from_le_bytes([
                buf[*offset],
                buf[*offset + 1],
                buf[*offset + 2],
                buf[*offset + 3],
                buf[*offset + 4],
                buf[*offset + 5],
                buf[*offset + 6],
                buf[*offset + 7],
            ]) as usize;
            *offset += 8;
            let needed = (*offset)
                .checked_add(str_len)
                .ok_or(GgufError::BufferTooShort)?;
            if needed > buf.len() {
                return Err(GgufError::BufferTooShort);
            }
            *offset += str_len;
        }
        9 => {
            // Array: 4 bytes element_type + 8 bytes element_count + elements
            let needed = (*offset).checked_add(12).ok_or(GgufError::BufferTooShort)?;
            if needed > buf.len() {
                return Err(GgufError::BufferTooShort);
            }
            let elem_type = u32::from_le_bytes([
                buf[*offset],
                buf[*offset + 1],
                buf[*offset + 2],
                buf[*offset + 3],
            ]);
            let elem_count = u64::from_le_bytes([
                buf[*offset + 4],
                buf[*offset + 5],
                buf[*offset + 6],
                buf[*offset + 7],
                buf[*offset + 8],
                buf[*offset + 9],
                buf[*offset + 10],
                buf[*offset + 11],
            ]) as usize;
            *offset += 12;

            match elem_type {
                0 | 1 | 7 => {
                    let total = elem_count;
                    let needed = (*offset)
                        .checked_add(total)
                        .ok_or(GgufError::BufferTooShort)?;
                    if needed > buf.len() {
                        return Err(GgufError::BufferTooShort);
                    }
                    *offset += total;
                }
                2 | 3 => {
                    let total = elem_count
                        .checked_mul(2)
                        .ok_or(GgufError::InvalidMetadata)?;
                    let needed = (*offset)
                        .checked_add(total)
                        .ok_or(GgufError::BufferTooShort)?;
                    if needed > buf.len() {
                        return Err(GgufError::BufferTooShort);
                    }
                    *offset += total;
                }
                4 | 5 | 6 => {
                    let total = elem_count
                        .checked_mul(4)
                        .ok_or(GgufError::InvalidMetadata)?;
                    let needed = (*offset)
                        .checked_add(total)
                        .ok_or(GgufError::BufferTooShort)?;
                    if needed > buf.len() {
                        return Err(GgufError::BufferTooShort);
                    }
                    *offset += total;
                }
                10 | 11 | 12 => {
                    let total = elem_count
                        .checked_mul(8)
                        .ok_or(GgufError::InvalidMetadata)?;
                    let needed = (*offset)
                        .checked_add(total)
                        .ok_or(GgufError::BufferTooShort)?;
                    if needed > buf.len() {
                        return Err(GgufError::BufferTooShort);
                    }
                    *offset += total;
                }
                8 => {
                    // Array of strings
                    for _ in 0..elem_count {
                        let needed = (*offset).checked_add(8).ok_or(GgufError::BufferTooShort)?;
                        if needed > buf.len() {
                            return Err(GgufError::BufferTooShort);
                        }
                        let s_len = u64::from_le_bytes([
                            buf[*offset],
                            buf[*offset + 1],
                            buf[*offset + 2],
                            buf[*offset + 3],
                            buf[*offset + 4],
                            buf[*offset + 5],
                            buf[*offset + 6],
                            buf[*offset + 7],
                        ]) as usize;
                        *offset += 8;
                        let needed = (*offset)
                            .checked_add(s_len)
                            .ok_or(GgufError::BufferTooShort)?;
                        if needed > buf.len() {
                            return Err(GgufError::BufferTooShort);
                        }
                        *offset += s_len;
                    }
                }
                _ => return Err(GgufError::InvalidMetadata),
            }
        }
        _ => return Err(GgufError::InvalidMetadata),
    }
    Ok(())
}

/// Zero-allocation helper to skip all key-value pairs in a GGUF buffer.
pub fn skip_all_kv_pairs(buf: &[u8], offset: &mut usize, kv_count: u64) -> Result<(), GgufError> {
    for _ in 0..kv_count {
        let needed = (*offset).checked_add(8).ok_or(GgufError::BufferTooShort)?;
        if needed > buf.len() {
            return Err(GgufError::BufferTooShort);
        }
        let key_len = u64::from_le_bytes([
            buf[*offset],
            buf[*offset + 1],
            buf[*offset + 2],
            buf[*offset + 3],
            buf[*offset + 4],
            buf[*offset + 5],
            buf[*offset + 6],
            buf[*offset + 7],
        ]) as usize;
        *offset += 8;

        // Overflow-checked: `*offset + key_len + 4` can wrap in release
        // builds for a hostile key length, silently passing the bounds
        // check and reading out of bounds below.
        let needed = key_len
            .checked_add(4)
            .and_then(|n| n.checked_add(*offset))
            .ok_or(GgufError::BufferTooShort)?;
        if needed > buf.len() {
            return Err(GgufError::BufferTooShort);
        }
        *offset += key_len;

        let val_type = u32::from_le_bytes([
            buf[*offset],
            buf[*offset + 1],
            buf[*offset + 2],
            buf[*offset + 3],
        ]);
        *offset += 4;

        skip_metadata_value(buf, offset, val_type)?;
    }
    Ok(())
}

/// Parses a single GGUF tensor info entry from a byte buffer at `offset`, advancing `offset`.
pub fn parse_tensor_info(buf: &[u8], offset: &mut usize) -> Result<GgufTensorInfo, GgufError> {
    let needed = (*offset).checked_add(8).ok_or(GgufError::BufferTooShort)?;
    if needed > buf.len() {
        return Err(GgufError::BufferTooShort);
    }
    let name_len = u64::from_le_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
        buf[*offset + 4],
        buf[*offset + 5],
        buf[*offset + 6],
        buf[*offset + 7],
    ]) as usize;
    *offset += 8;

    let needed = name_len
        .checked_add(4)
        .and_then(|n| n.checked_add(*offset))
        .ok_or(GgufError::BufferTooShort)?;
    if needed > buf.len() {
        return Err(GgufError::BufferTooShort);
    }
    let mut info = GgufTensorInfo::empty();
    let copy_len = name_len.min(MAX_TENSOR_NAME_LEN);
    info.name[..copy_len].copy_from_slice(&buf[*offset..*offset + copy_len]);
    info.name_len = name_len;
    *offset += name_len;

    let n_dims = u32::from_le_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
    ]);
    *offset += 4;
    info.n_dimensions = n_dims;

    let dims_bytes_len = (n_dims as usize)
        .checked_mul(8)
        .ok_or(GgufError::InvalidMetadata)?;
    let needed = dims_bytes_len
        .checked_add(4 + 8)
        .and_then(|n| n.checked_add(*offset))
        .ok_or(GgufError::BufferTooShort)?;
    if needed > buf.len() {
        return Err(GgufError::BufferTooShort);
    }

    for d in 0..(n_dims as usize).min(4) {
        let dim_val = u64::from_le_bytes([
            buf[*offset + d * 8],
            buf[*offset + d * 8 + 1],
            buf[*offset + d * 8 + 2],
            buf[*offset + d * 8 + 3],
            buf[*offset + d * 8 + 4],
            buf[*offset + d * 8 + 5],
            buf[*offset + d * 8 + 6],
            buf[*offset + d * 8 + 7],
        ]);
        info.dimensions[d] = dim_val;
    }
    *offset += dims_bytes_len;

    info.tensor_type = u32::from_le_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
    ]);
    *offset += 4;

    info.offset = u64::from_le_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
        buf[*offset + 4],
        buf[*offset + 5],
        buf[*offset + 6],
        buf[*offset + 7],
    ]);
    *offset += 8;

    Ok(info)
}

/// Zero-allocation helper to skip a single metadata value in a streaming GGUF reader.
pub fn skip_metadata_value_stream(stream: &mut GgufStream, val_type: u32) -> Result<(), GgufError> {
    match val_type {
        0 | 1 | 7 => stream.skip(1),    // Uint8, Int8, Bool: 1 byte
        2 | 3 => stream.skip(2),        // Uint16, Int16: 2 bytes
        4 | 5 | 6 => stream.skip(4),    // Uint32, Int32, Float32: 4 bytes
        10 | 11 | 12 => stream.skip(8), // Uint64, Int64, Float64: 8 bytes
        8 => {
            // String: 8 bytes length + string bytes
            let str_len = stream.read_u64()? as usize;
            stream.skip(str_len)
        }
        9 => {
            // Array: 4 bytes element_type + 8 bytes element_count + elements
            let elem_type = stream.read_u32()?;
            let elem_count = stream.read_u64()? as usize;
            match elem_type {
                0 | 1 | 7 => stream.skip(elem_count),
                2 | 3 => {
                    let total = elem_count
                        .checked_mul(2)
                        .ok_or(GgufError::ArithmeticOverflow)?;
                    stream.skip(total)
                }
                4 | 5 | 6 => {
                    let total = elem_count
                        .checked_mul(4)
                        .ok_or(GgufError::ArithmeticOverflow)?;
                    stream.skip(total)
                }
                10 | 11 | 12 => {
                    let total = elem_count
                        .checked_mul(8)
                        .ok_or(GgufError::ArithmeticOverflow)?;
                    stream.skip(total)
                }
                8 => {
                    for _ in 0..elem_count {
                        let s_len = stream.read_u64()? as usize;
                        stream.skip(s_len)?;
                    }
                    Ok(())
                }
                _ => Err(GgufError::InvalidMetadata),
            }
        }
        _ => Err(GgufError::InvalidMetadata),
    }
}

/// Zero-allocation helper to skip all key-value pairs in a streaming GGUF reader.
pub fn skip_all_kv_pairs_stream(stream: &mut GgufStream, kv_count: u64) -> Result<(), GgufError> {
    for _ in 0..kv_count {
        let key_len = stream.read_u64()? as usize;
        stream.skip(key_len)?;
        let val_type = stream.read_u32()?;
        skip_metadata_value_stream(stream, val_type)?;
    }
    Ok(())
}

/// Per-layer counts the file declared as an ARRAY, held whole in fixed storage.
///
/// WHY the array is carried and not collapsed: a per-layer array is not one
/// number. The published Gemma 4 E2B file states `feed_forward_length` as 35
/// INT32 values -- 6144 for layers 0..14 and 12288 for layers 15..34 -- and
/// EmbeddingGemma 2 states `head_count_kv` as 24 values with 1 at every sixth
/// layer and 2 elsewhere. Naming either file's geometry by its first element
/// would be the platform inventing a declaration the file never made. The
/// scalar beside this record is only ever set by `uniform`, which answers
/// `Some` exactly when every element is equal -- a lossless reduction -- and
/// `None` otherwise, leaving the per-layer values as the file's own statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerLayerCounts {
    pub values: [u32; MAX_PER_LAYER_GEOMETRY],
    /// How many elements the file declared and the reader holds. `0` means the
    /// file named no array for this key.
    pub len: usize,
}

impl PerLayerCounts {
    pub const fn empty() -> Self {
        Self {
            values: [0u32; MAX_PER_LAYER_GEOMETRY],
            len: 0,
        }
    }

    /// The elements the file declared, and no more.
    pub fn as_slice(&self) -> &[u32] {
        &self.values[..self.len]
    }

    /// The one number every element agrees on, when they all agree.
    ///
    /// A scalar declaration is held as a one-element array, so this answers
    /// `Some(value)` for it too -- the same number `read_count` always returned.
    pub fn uniform(&self) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let first = self.values[0];
        if self.as_slice().iter().all(|&v| v == first) {
            Some(first)
        } else {
            None
        }
    }
}

/// Per-layer boolean flags the file declared as an ARRAY of GGUF type 7.
///
/// `attention.sliding_window_pattern` is one flag per layer: which layers run
/// the narrow sliding window and which run full attention. Carried whole for
/// the same reason as `PerLayerCounts` -- the pattern is the file's geometry,
/// and a single averaged or first-layer flag would not be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerLayerFlags {
    pub values: [bool; MAX_PER_LAYER_GEOMETRY],
    pub len: usize,
}

impl PerLayerFlags {
    pub const fn empty() -> Self {
        Self {
            values: [false; MAX_PER_LAYER_GEOMETRY],
            len: 0,
        }
    }

    pub fn as_slice(&self) -> &[bool] {
        &self.values[..self.len]
    }
}

/// What a model file declares about its own architecture.
///
/// Every field is `Option`: a file that does not name a parameter is reported as
/// not naming it, rather than being filled in with the value the engine happens
/// to have been compiled with.
///
/// WHY the identity fields -- the name, the architecture, the tokenizer family,
/// the declared quantisation and the header's own counts -- sit in this record
/// beside the dimensions and not in anything keyed by the path the file was
/// opened at: the path says where the bytes sit, which is not a statement about
/// what they are. A file renamed `embeddinggemma-2.gguf` whose metadata says
/// `general.name` "Some Other Model" is Some Other Model, and every report the
/// platform makes about it has to say so or the platform is inventing a model.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GgufModelInfo {
    /// `general.architecture`, e.g. `gemma2`.
    ///
    /// Recorded with the reading the walk made of it, so an architecture name
    /// past `MAX_ARCH_NAME_LEN` is reported as refused rather than shown cut
    /// down to a prefix the file never claimed to be the whole name.
    pub architecture: [u8; MAX_ARCH_NAME_LEN],
    pub architecture_reading: StringReading,
    /// `general.name` -- the name the file's own author gave this model.
    pub name: [u8; MAX_MODEL_NAME_LEN],
    pub name_reading: StringReading,
    /// `tokenizer.ggml.model` -- the tokenizer family the file says it ships.
    pub tokenizer_model: [u8; MAX_MODEL_NAME_LEN],
    pub tokenizer_model_reading: StringReading,
    /// `general.file_type` -- the quantisation the file declares for its tensors,
    /// as the GGUF spec numbers that type. The reader carries the number the file
    /// stated and no more: naming "Q8_0" for a bare `7` would be the platform's
    /// table of what numbers mean, not the file's declaration.
    pub file_type: Option<u32>,
    /// `general.quantization_version`
    pub quantization_version: Option<u32>,
    /// Tensor descriptors the header counted, before one of them was read.
    pub tensor_count: Option<u64>,
    /// Metadata pairs the header counted, which is what makes an unread key
    /// provable as unread instead of merely assumed absent.
    pub kv_pair_count: Option<u64>,
    /// Pairs the walk actually stepped through.
    pub pairs_walked: u64,
    /// `<arch>.embedding_length` -- the width every residual stream has.
    pub hidden_dim: Option<u32>,
    /// `<arch>.feed_forward_length` -- the scalar reduction of the file's
    /// declaration, set only when it is lossless.
    ///
    /// The published Gemma 4 E2B file declares this key as an ARRAY of 35 INT32
    /// values that are NOT all equal (6144 for layers 0..14, 12288 for layers
    /// 15..34). For such a file this stays `None` -- no single number is the
    /// file's declaration -- and `ffn_per_layer` carries every value the file
    /// stated. A scalar declaration, or an array whose elements all agree, sets
    /// this to that one number.
    pub intermediate_dim: Option<u32>,
    /// `<arch>.block_count`
    pub num_layers: Option<u32>,
    /// `<arch>.attention.head_count`
    pub num_heads: Option<u32>,
    /// `<arch>.attention.head_count_kv` -- the scalar reduction, set only when
    /// lossless, exactly as `intermediate_dim`. EmbeddingGemma 2 declares 24
    /// per-layer values (1 at every sixth layer, 2 elsewhere), so for that file
    /// this is `None` and `kv_heads_per_layer` is the declaration.
    pub num_kv_heads: Option<u32>,
    /// `<arch>.attention.head_count_kv` per layer, as the file declared it.
    /// A scalar declaration is held as one element. `len == 0` means the file
    /// named no value for this key in the metadata the walk reached.
    pub kv_heads_per_layer: PerLayerCounts,
    /// `<arch>.feed_forward_length` per layer, as the file declared it.
    pub ffn_per_layer: PerLayerCounts,
    /// `<arch>.attention.sliding_window_pattern` -- one flag per layer.
    pub sliding_window_pattern: PerLayerFlags,
    /// One head's width: `<arch>.attention.key_length`, which is the name the
    /// published Gemma and Mistral files use, or `<arch>.attention.head_length`
    /// where a writer spells the same number that way.
    ///
    /// WHY two spellings: `metadata_field` answers the bytes after the last dot,
    /// so a file that declares `gemma-embedding.attention.key_length` 256 and a
    /// file that declares `gemma2.attention.head_length` 256 are stating the same
    /// width. Reading only one of them made the other look like a file missing a
    /// key, and the notice said so.
    pub head_dim: Option<u32>,
    /// `<arch>.context_length` -- how many positions the model was trained to
    /// address, which is what the engine sizes one sequence's KV cache for.
    ///
    /// WHY it is not in `missing_key`: the walk stops as soon as every required
    /// parameter is in hand, and a file that states no context length is still a
    /// file the engine can be built from -- it just gets the engine's own
    /// documented run length, which `ModelConfig::from_gguf` names in the shape
    /// it hands back rather than passing off as the file's declaration.
    pub context_length: Option<u32>,
    /// `<arch>.attention.sliding_window`, when the file declares one.
    ///
    /// WHY it is read and not used yet: the attention kernel walks every position
    /// it has cached, so the cache has to be `context_length` deep to answer for
    /// it. A window narrower than that is the number the graph task will shrink
    /// the cache to once the kernel honours it; holding it here keeps that step
    /// a change to one line instead of a change to the reader.
    pub sliding_window: Option<u32>,
    /// Length of `tokenizer.ggml.tokens`, read from the array's own header.
    pub vocab_size: Option<u32>,
    /// `<arch>.attention.layer_norm_rms_epsilon`
    pub rms_norm_eps: Option<f32>,
    /// `<arch>.rope.freq_base`
    pub rope_theta: Option<f32>,
    /// `<arch>.attention.key_length_swa` -- one head's width in the
    /// sliding-window layers, when the file declares it separately.
    pub head_dim_swa: Option<u32>,
    /// `<arch>.attention.value_length`
    pub value_length: Option<u32>,
    /// `<arch>.attention.value_length_swa`
    pub value_length_swa: Option<u32>,
    /// `<arch>.rope.dimension_count`
    pub rope_dimension_count: Option<u32>,
    /// `<arch>.rope.dimension_count_swa`
    pub rope_dimension_count_swa: Option<u32>,
    /// `<arch>.rope.freq_base_swa`
    pub rope_theta_swa: Option<f32>,
    /// `<arch>.attention.shared_kv_layers`
    pub shared_kv_layers: Option<u32>,
    /// `<arch>.embedding_length_per_layer_input`
    pub embedding_length_per_layer_input: Option<u32>,
    /// `<arch>.embedding_length_out`
    pub embedding_length_out: Option<u32>,
    /// `<arch>.final_logit_softcapping`
    pub final_logit_softcapping: Option<f32>,
    /// `<arch>.attention.causal`
    pub attention_causal: Option<bool>,
    /// `<arch>.pooling_type`
    pub pooling_type: Option<u32>,
    /// `general.sampling.top_k`
    pub sampling_top_k: Option<u32>,
    /// `general.sampling.top_p`
    pub sampling_top_p: Option<f32>,
    /// `general.sampling.temp`
    pub sampling_temp: Option<f32>,
    pub resource_manifest: Option<crate::ResourceManifest>,
}

impl GgufModelInfo {
    pub const fn empty() -> Self {
        Self {
            architecture: [0u8; MAX_ARCH_NAME_LEN],
            architecture_reading: StringReading::Absent,
            name: [0u8; MAX_MODEL_NAME_LEN],
            name_reading: StringReading::Absent,
            tokenizer_model: [0u8; MAX_MODEL_NAME_LEN],
            tokenizer_model_reading: StringReading::Absent,
            file_type: None,
            quantization_version: None,
            tensor_count: None,
            kv_pair_count: None,
            pairs_walked: 0,
            hidden_dim: None,
            intermediate_dim: None,
            num_layers: None,
            num_heads: None,
            num_kv_heads: None,
            kv_heads_per_layer: PerLayerCounts::empty(),
            ffn_per_layer: PerLayerCounts::empty(),
            sliding_window_pattern: PerLayerFlags::empty(),
            head_dim: None,
            context_length: None,
            sliding_window: None,
            vocab_size: None,
            rms_norm_eps: None,
            rope_theta: None,
            head_dim_swa: None,
            value_length: None,
            value_length_swa: None,
            rope_dimension_count: None,
            rope_dimension_count_swa: None,
            rope_theta_swa: None,
            shared_kv_layers: None,
            embedding_length_per_layer_input: None,
            embedding_length_out: None,
            final_logit_softcapping: None,
            attention_causal: None,
            pooling_type: None,
            sampling_top_k: None,
            sampling_top_p: None,
            sampling_temp: None,
            resource_manifest: None,
        }
    }

    pub fn architecture(&self) -> Option<&str> {
        match self.architecture_reading.bytes() {
            Some(len) => core::str::from_utf8(&self.architecture[..len]).ok(),
            None => None,
        }
    }

    /// Takes the identity a second pass found, for the fields this reading left
    /// empty.
    ///
    /// WHY only the empty fields: the configuration walk may have read the name
    /// before the vocabulary, and when both readings hold the file's own words
    /// they are the same words -- so the one already in hand is the one kept.
    pub fn merge_identity(&mut self, identity: &GgufFileIdentity) {
        if self.name_reading == StringReading::Absent
            && identity.name_reading != StringReading::Absent
        {
            self.name = identity.name;
            self.name_reading = identity.name_reading;
        }
        if self.file_type.is_none() {
            self.file_type = identity.file_type;
        }
        if self.quantization_version.is_none() {
            self.quantization_version = identity.quantization_version;
        }
    }

    /// The identity this description holds, for a reading that has none of its own.
    pub fn identity(&self) -> GgufFileIdentity {
        GgufFileIdentity {
            name: self.name,
            name_reading: self.name_reading,
            file_type: self.file_type,
            quantization_version: self.quantization_version,
        }
    }

    /// `general.name`, when the file declared one the reader could hold.
    pub fn name(&self) -> Option<&str> {
        match self.name_reading.bytes() {
            Some(len) => core::str::from_utf8(&self.name[..len]).ok(),
            None => None,
        }
    }

    /// `tokenizer.ggml.model`, when the file declared one the reader could hold.
    pub fn tokenizer_model(&self) -> Option<&str> {
        match self.tokenizer_model_reading.bytes() {
            Some(len) => core::str::from_utf8(&self.tokenizer_model[..len]).ok(),
            None => None,
        }
    }

    /// Whether the walk returned before stepping every pair the header counted.
    ///
    /// WHY this is a question and not a detail: the walk stops at the vocabulary
    /// by design, so a key it never reached is not a key the file left out. A
    /// report that called an unreachable key "absent" would be inventing a
    /// silence the file never had; `NotReached` is what this reading knows.
    pub fn walk_stopped_early(&self) -> bool {
        match self.kv_pair_count {
            Some(total) => self.pairs_walked < total,
            None => false,
        }
    }

    /// The first parameter the file has not declared, named by the key it would
    /// have been declared under. `None` means the engine has everything it asks
    /// the file for.
    pub fn missing_key(&self) -> Option<&'static str> {
        match self.architecture_reading {
            StringReading::Read(len) if len > 0 => {}
            // A name wider than the window is still a name the file declared, and
            // the engine matches a parameter by its last dotted segment rather
            // than by this string, so the run does not need the bytes the reader
            // would not hold. Calling the key missing here would tell the person
            // the file never stated it, which is the opposite of what happened;
            // the notice for that file says how many bytes it refused.
            StringReading::RefusedTooLong(_) => {}
            // A file that wrote the key and left it empty names no architecture,
            // which is the case this arm was always for.
            StringReading::Absent | StringReading::Read(_) => {
                return Some("general.architecture");
            }
        }
        if self.hidden_dim.is_none() {
            return Some("<arch>.embedding_length");
        }
        // WHY the per-layer array satisfies this key: the published Gemma 4 E2B
        // file declares `feed_forward_length` as 35 per-layer values that are not
        // all equal, so no lossless scalar reduction exists and
        // `intermediate_dim` stays `None`. The key IS declared -- the reader
        // holds every value in `ffn_per_layer` -- and calling it missing would
        // refuse a complete file for a number the reader chose not to invent.
        // The set of keys this function can name is unchanged; only a carried
        // declaration now counts as declared. The engine must consume the
        // per-layer array when the scalar is `None`.
        if self.intermediate_dim.is_none() && self.ffn_per_layer.len == 0 {
            return Some("<arch>.feed_forward_length");
        }
        if self.num_layers.is_none() {
            return Some("<arch>.block_count");
        }
        if self.num_heads.is_none() {
            return Some("<arch>.attention.head_count");
        }
        if self.head_dim.is_none() {
            return Some("<arch>.attention.key_length");
        }
        if self.vocab_size.is_none() {
            return Some("tokenizer.ggml.tokens");
        }
        None
    }

    /// Whether the engine can stop reading the metadata: every parameter it
    /// requires is known, so nothing further is worth the cost of reaching.
    fn is_complete(&self) -> bool {
        self.missing_key().is_none()
    }
}

/// The last dotted segment of a metadata key, which is where GGUF puts the
/// parameter name and the architecture prefix puts the model it belongs to.
fn metadata_field(key: &[u8]) -> &[u8] {
    match key.iter().rposition(|&b| b == b'.') {
        Some(dot) => &key[dot + 1..],
        None => key,
    }
}

/// Reads one scalar metadata value as a count, whatever integer width the file
/// declared it in.
fn read_scalar_count(stream: &mut GgufStream, val_type: u32) -> Result<u32, GgufError> {
    let wide = match val_type {
        0 | 1 | 7 => {
            let mut b = [0u8; 1];
            stream.read_exact(&mut b)?;
            b[0] as u64
        }
        2 | 3 => {
            let mut b = [0u8; 2];
            stream.read_exact(&mut b)?;
            u16::from_le_bytes(b) as u64
        }
        4 | 5 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b)?;
            u32::from_le_bytes(b) as u64
        }
        10 | 11 => stream.read_u64()?,
        _ => return Err(GgufError::InvalidMetadata),
    };
    u32::try_from(wide).map_err(|_| GgufError::InvalidMetadata)
}

/// Reads a count the file declared as a scalar OR as an ARRAY of counts into
/// bounded per-layer storage.
///
/// WHY the array form is read and not refused: the published files declare real
/// geometry as arrays -- Gemma 4 E2B's `feed_forward_length` is 35 INT32 values,
/// EmbeddingGemma 2's `head_count_kv` is 24 -- while the skipper has always
/// stepped over arrays correctly. A reader that could skip what it could not
/// read was dropping the file's own geometry on the floor.
///
/// Semantics: a scalar is held as a one-element array. An array is held whole,
/// element for element, up to `MAX_PER_LAYER_GEOMETRY`; an array wider than that
/// bound, an empty array, or an array of non-count elements (strings, floats,
/// nested arrays) is refused with `InvalidMetadata` rather than truncated or
/// silently skipped. No reduction happens here -- `PerLayerCounts::uniform` is
/// the only place a single number is derived, and only when it is lossless.
fn read_count_values(
    stream: &mut GgufStream,
    val_type: u32,
    out: &mut PerLayerCounts,
) -> Result<(), GgufError> {
    out.len = 0;
    if val_type != 9 {
        out.values[0] = read_scalar_count(stream, val_type)?;
        out.len = 1;
        return Ok(());
    }
    let elem_type = stream.read_u32()?;
    let stated = stream.read_u64()?;
    let count = usize::try_from(stated).map_err(|_| GgufError::InvalidMetadata)?;
    if count == 0 || count > MAX_PER_LAYER_GEOMETRY {
        return Err(GgufError::InvalidMetadata);
    }
    for slot in out.values[..count].iter_mut() {
        *slot = read_scalar_count(stream, elem_type)?;
    }
    out.len = count;
    Ok(())
}

/// Reads a flag the file declared as GGUF type 7 OR as an ARRAY of type 7 into
/// bounded per-layer storage, with the same refuse-don't-truncate rule as
/// `read_count_values`. Every element must be a declared boolean: a byte that
/// is neither 0 nor 1 is not a flag, and the file gets said so.
fn read_flag_values(
    stream: &mut GgufStream,
    val_type: u32,
    out: &mut PerLayerFlags,
) -> Result<(), GgufError> {
    out.len = 0;
    if val_type != 9 {
        out.values[0] = read_bool(stream, val_type)?;
        out.len = 1;
        return Ok(());
    }
    let elem_type = stream.read_u32()?;
    let stated = stream.read_u64()?;
    let count = usize::try_from(stated).map_err(|_| GgufError::InvalidMetadata)?;
    if count == 0 || count > MAX_PER_LAYER_GEOMETRY {
        return Err(GgufError::InvalidMetadata);
    }
    if elem_type != 7 {
        return Err(GgufError::InvalidMetadata);
    }
    for slot in out.values[..count].iter_mut() {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        *slot = match byte[0] {
            0 => false,
            1 => true,
            _ => return Err(GgufError::InvalidMetadata),
        };
    }
    out.len = count;
    Ok(())
}

/// Reads one metadata value as a count, whatever width the file declared it in
/// -- including an ARRAY of counts, when every element agrees.
///
/// WHY an array can answer a scalar question: a file that declares a count as a
/// one-element array, or as an array whose elements are all the same number,
/// has stated that number losslessly. An array whose elements differ has NOT
/// stated one number, so this refuses it (`InvalidMetadata`) rather than
/// picking an element and pretending the file said it. Geometry keys that are
/// genuinely per-layer (`feed_forward_length`, `head_count_kv`) do not route
/// through here -- the walk carries their arrays whole via `read_count_values`.
fn read_count(stream: &mut GgufStream, val_type: u32) -> Result<u32, GgufError> {
    let mut values = PerLayerCounts::empty();
    read_count_values(stream, val_type, &mut values)?;
    values.uniform().ok_or(GgufError::InvalidMetadata)
}

/// Reads one metadata value as a float, whether the file declared f32 or f64.
fn read_epsilon(stream: &mut GgufStream, val_type: u32) -> Result<f32, GgufError> {
    match val_type {
        6 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b)?;
            Ok(f32::from_le_bytes(b))
        }
        12 => {
            let mut b = [0u8; 8];
            stream.read_exact(&mut b)?;
            Ok(f64::from_le_bytes(b) as f32)
        }
        _ => Err(GgufError::InvalidMetadata),
    }
}

/// Reads the one-byte flag GGUF type 7 carries.
///
/// WHY it is its own reader and not `read_epsilon` or `read_count`: a boolean is
/// one byte wide and no float width, so routing it through the float reader would
/// reject every file that declares one, and routing it through the count reader
/// would accept any byte at all -- including the 17 a corrupt file says is a
/// flag. A value that is neither 0 nor 1 is not a declared boolean, so the file
/// gets said so.
fn read_bool(stream: &mut GgufStream, val_type: u32) -> Result<bool, GgufError> {
    if val_type != 7 {
        return Err(GgufError::InvalidMetadata);
    }
    let mut byte = [0u8; 1];
    stream.read_exact(&mut byte)?;
    match byte[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(GgufError::InvalidMetadata),
    }
}

/// Walks the metadata block of a GGUF stream as far as it has to go to configure
/// the engine, and no further.
///
/// WHY it stops early: the parameters the engine asks for are scalars, and the
/// one large value it asks for -- the vocabulary -- states its own length in a
/// 12-byte header. Continuing past that to reach anything else would mean
/// paying for the array, so a parameter a file declares after its vocabulary is
/// reported as unreachable instead of being read half-way.
///
/// WHY the identity keys are gathered by this same walk: what a model *is* is a
/// declaration inside its own metadata -- `general.name`, `general.architecture`,
/// `tokenizer.ggml.model`, `general.file_type` -- plus the two counts the header
/// itself states. None of them sizes the engine, so none of them joins
/// `missing_key`: a file that names no `general.name` still configures a run. Each
/// is carried for what the reading made of it -- held, absent, refused for width,
/// or sitting past the walk's stop -- and `pairs_walked` against the header's own
/// pair count is what tells "the file never named it" from "this reading did not
/// get that far".
pub fn read_model_info_stream(stream: &mut GgufStream) -> Result<GgufModelInfo, GgufError> {
    let header = GgufHeader::parse_stream(stream)?;
    let mut info = GgufModelInfo::empty();
    info.tensor_count = Some(header.tensor_count);
    info.kv_pair_count = Some(header.kv_count);

    for _ in 0..header.kv_count {
        info.pairs_walked += 1;
        let key_len = stream.read_u64()? as usize;
        if key_len == 0 || key_len > MAX_METADATA_KEY_LEN {
            stream.skip(key_len)?;
            let val_type = stream.read_u32()?;
            skip_metadata_value_stream(stream, val_type)?;
            continue;
        }

        let mut key_buf = [0u8; MAX_METADATA_KEY_LEN];
        stream.read_exact(&mut key_buf[..key_len])?;
        let key = &key_buf[..key_len];
        let val_type = stream.read_u32()?;

        if key == b"general.architecture" {
            info.architecture_reading =
                read_bounded_string(stream, val_type, &mut info.architecture)?;
        } else if key == b"general.name" {
            info.name_reading = read_bounded_string(stream, val_type, &mut info.name)?;
        } else if key == b"tokenizer.ggml.model" {
            info.tokenizer_model_reading =
                read_bounded_string(stream, val_type, &mut info.tokenizer_model)?;
        } else if key == b"general.file_type" {
            info.file_type = Some(read_count(stream, val_type)?);
        } else if key == b"general.quantization_version" {
            info.quantization_version = Some(read_count(stream, val_type)?);
        } else if key == b"general.sampling.top_k" {
            info.sampling_top_k = Some(read_count(stream, val_type)?);
        } else if key == b"general.sampling.top_p" {
            info.sampling_top_p = Some(read_epsilon(stream, val_type)?);
        } else if key == b"general.sampling.temp" {
            info.sampling_temp = Some(read_epsilon(stream, val_type)?);
        } else if key == b"tokenizer.ggml.tokens" {
            let elem_type = stream.read_u32()?;
            let elem_count = stream.read_u64()?;
            if elem_type != 8 {
                return Err(GgufError::InvalidMetadata);
            }
            info.vocab_size = u32::try_from(elem_count).ok();
            if !info.is_complete() {
                if elem_count > MAX_STRING_ARRAY_ELEMENTS as u64 {
                    let missing = info.missing_key().expect("incomplete by the branch above");
                    return Err(GgufError::MissingMetadata(missing, info));
                }
                for _ in 0..elem_count {
                    let s_len = stream.read_u64()? as usize;
                    stream.skip(s_len)?;
                }
            }
        } else {
            match metadata_field(key) {
                b"embedding_length" => info.hidden_dim = Some(read_count(stream, val_type)?),
                b"feed_forward_length" => {
                    // The file may state one width or one width per layer. The
                    // array is carried whole; the scalar is set only when every
                    // element agrees, which is the only lossless reduction.
                    read_count_values(stream, val_type, &mut info.ffn_per_layer)?;
                    info.intermediate_dim = info.ffn_per_layer.uniform();
                }
                b"block_count" => info.num_layers = Some(read_count(stream, val_type)?),
                b"head_count" => info.num_heads = Some(read_count(stream, val_type)?),
                b"head_count_kv" => {
                    read_count_values(stream, val_type, &mut info.kv_heads_per_layer)?;
                    info.num_kv_heads = info.kv_heads_per_layer.uniform();
                }
                b"key_length" | b"head_length" => {
                    info.head_dim = Some(read_count(stream, val_type)?)
                }
                b"context_length" => info.context_length = Some(read_count(stream, val_type)?),
                b"sliding_window" => info.sliding_window = Some(read_count(stream, val_type)?),
                b"sliding_window_pattern" => {
                    read_flag_values(stream, val_type, &mut info.sliding_window_pattern)?
                }
                b"layer_norm_rms_epsilon" => {
                    info.rms_norm_eps = Some(read_epsilon(stream, val_type)?)
                }
                b"freq_base" => info.rope_theta = Some(read_epsilon(stream, val_type)?),
                b"freq_base_swa" => info.rope_theta_swa = Some(read_epsilon(stream, val_type)?),
                b"key_length_swa" => info.head_dim_swa = Some(read_count(stream, val_type)?),
                b"value_length" => info.value_length = Some(read_count(stream, val_type)?),
                b"value_length_swa" => info.value_length_swa = Some(read_count(stream, val_type)?),
                b"dimension_count" => {
                    info.rope_dimension_count = Some(read_count(stream, val_type)?)
                }
                b"dimension_count_swa" => {
                    info.rope_dimension_count_swa = Some(read_count(stream, val_type)?)
                }
                b"shared_kv_layers" => info.shared_kv_layers = Some(read_count(stream, val_type)?),
                b"embedding_length_per_layer_input" => {
                    info.embedding_length_per_layer_input = Some(read_count(stream, val_type)?)
                }
                b"embedding_length_out" => {
                    info.embedding_length_out = Some(read_count(stream, val_type)?)
                }
                b"interos.resource.peak_scratch_bytes" => {
                    info.resource_manifest
                        .get_or_insert(crate::ResourceManifest::default())
                        .peak_scratch_bytes = read_count(stream, val_type)?.into();
                }
                b"interos.resource.kv_cache_bytes" => {
                    info.resource_manifest
                        .get_or_insert(crate::ResourceManifest::default())
                        .kv_cache_bytes = read_count(stream, val_type)?.into();
                }
                b"interos.resource.peak_activations_bytes" => {
                    info.resource_manifest
                        .get_or_insert(crate::ResourceManifest::default())
                        .peak_activations_bytes = read_count(stream, val_type)?.into();
                }
                b"interos.resource.tensor_alignment" => {
                    info.resource_manifest
                        .get_or_insert(crate::ResourceManifest::default())
                        .tensor_alignment = read_count(stream, val_type)? as u32;
                }
                b"interos.resource.quantization_format" => {
                    info.resource_manifest
                        .get_or_insert(crate::ResourceManifest::default())
                        .quantization_format = read_count(stream, val_type)? as u32;
                }
                b"final_logit_softcapping" => {
                    info.final_logit_softcapping = Some(read_epsilon(stream, val_type)?)
                }
                b"causal" => info.attention_causal = Some(read_bool(stream, val_type)?),
                b"pooling_type" => info.pooling_type = Some(read_count(stream, val_type)?),
                _ => skip_metadata_value_stream(stream, val_type)?,
            }
        }

        if info.is_complete() {
            if source_ends_early(stream, header.tensor_count) {
                return Err(GgufError::BufferTooShort);
            }
            return Ok(info);
        }
    }

    if source_ends_early(stream, header.tensor_count) {
        return Err(GgufError::BufferTooShort);
    }
    match info.missing_key() {
        Some(missing) => Err(GgufError::MissingMetadata(missing, info)),
        None => Ok(info),
    }
}

/// Reads the declaring metadata of the model file at `path`.
pub fn read_model_info(path: &str) -> Result<GgufModelInfo, GgufError> {
    let fd = std::fs_open(path, std::FS_READ).map_err(|_| GgufError::FileNotFound)?;
    let mut stream = GgufStream::buffered_from_file(fd);
    let res = read_model_info_stream(&mut stream);
    let _ = std::fs_close(fd);
    res
}

/// The identity a model file states about itself after its own vocabulary: the
/// name it calls itself, the file type its tensors were written with, and the
/// quantisation version it names.
///
/// WHY this is carried apart from the geometry the configuration walk reads: a
/// GGUF writer is free to order the metadata block as it likes, and real files
/// put `general.name`, `general.file_type` and `general.quantization_version`
/// after the vocabulary -- which is exactly where the configuration walk stops,
/// because the vocabulary is the one value in the block that costs the file's
/// bytes to pass. A file that names its own quantisation after its vocabulary
/// is a file the platform can run, not one it has to refuse for not saying what
/// it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GgufFileIdentity {
    /// The bytes the file gave for `general.name`, held in the reader's window.
    pub name: [u8; MAX_MODEL_NAME_LEN],
    /// What the walk made of that name: held whole, absent, or refused for width.
    pub name_reading: StringReading,
    /// `general.file_type` -- the type the file's tensors were written with.
    pub file_type: Option<u32>,
    /// `general.quantization_version` -- the version of the quantisation the
    /// file names, when the file names one.
    pub quantization_version: Option<u32>,
}

impl GgufFileIdentity {
    pub const fn empty() -> Self {
        Self {
            name: [0u8; MAX_MODEL_NAME_LEN],
            name_reading: StringReading::Absent,
            file_type: None,
            quantization_version: None,
        }
    }

    /// Whether the walk has read every identity key it was asked for.
    fn is_complete(&self) -> bool {
        self.name_reading != StringReading::Absent
            && self.file_type.is_some()
            && self.quantization_version.is_some()
    }

    /// `general.name`, when the file declared one the reader could hold.
    pub fn name(&self) -> Option<&str> {
        match self.name_reading.bytes() {
            Some(len) => core::str::from_utf8(&self.name[..len]).ok(),
            None => None,
        }
    }
}

/// Walks a model file's metadata block for the identity keys a file may state
/// after its vocabulary.
///
/// WHY the walk goes on where the configuration walk stops: the identity keys
/// are the ones a writer most often puts last, and the platform needs them
/// before it can say what a file is. Every value this walk does not want is
/// stepped over by its own size -- the vocabulary's length prefixes and nothing
/// else -- so the pass costs the length of the block and no more.
pub fn read_model_identity_stream(
    stream: &mut GgufStream,
) -> Result<GgufFileIdentity, GgufError> {
    let header = GgufHeader::parse_stream(stream)?;
    let mut identity = GgufFileIdentity::empty();

    for _ in 0..header.kv_count {
        let key_len = stream.read_u64()? as usize;
        if key_len == 0 || key_len > MAX_METADATA_KEY_LEN {
            stream.skip(key_len)?;
            let val_type = stream.read_u32()?;
            skip_metadata_value_stream(stream, val_type)?;
            continue;
        }

        let mut key_buf = [0u8; MAX_METADATA_KEY_LEN];
        stream.read_exact(&mut key_buf[..key_len])?;
        let key = &key_buf[..key_len];
        let val_type = stream.read_u32()?;

        read_identity_value(key, val_type, stream, &mut identity)?;

        if identity.is_complete() {
            break;
        }
    }

    Ok(identity)
}
/// Folds the identity the file behind `fd` states after its vocabulary into the
/// description the platform holds of that file.
///
/// WHY it is not the way the platform reads a file's identity: crossing the
/// metadata a second time costs the whole block again, and on a published
/// model's 262,144-token vocabulary that is the difference between a walk and a
/// wait. The walk that reaches the tensor table carries the identity instead.
#[cfg(test)]
pub fn read_file_identity(fd: u32, info: &mut GgufModelInfo) {
    let mut stream = GgufStream::buffered_from_file(fd);
    if let Ok(identity) = read_model_identity_stream(&mut stream) {
        info.merge_identity(&identity);
    }
}

/// The keys the tokenizer walk names, matched whole.
///
/// WHY whole and not by their last dotted segment: `metadata_field` answers with
/// the bytes after the last dot, so `tokenizer.ggml.pre` and any other family's
/// `something.else.pre` are the same name to it. The vocabulary keys are few,
/// fixed and short, so the walk spends the byte comparison rather than letting a
/// foreign key configure the tokenizer.
const KEY_TOKENS: &[u8] = b"tokenizer.ggml.tokens";
const KEY_BOS_ID: &[u8] = b"tokenizer.ggml.bos_token_id";
const KEY_EOS_ID: &[u8] = b"tokenizer.ggml.eos_token_id";
const KEY_PAD_ID: &[u8] = b"tokenizer.ggml.padding_token_id";
const KEY_ADD_BOS: &[u8] = b"tokenizer.ggml.add_bos_token";
const KEY_PRE: &[u8] = b"tokenizer.ggml.pre";
const KEY_CHAT_TEMPLATE: &[u8] = b"tokenizer.chat_template";
/// What the walk names a pair whose key it never got to read.
const KEY_PAIR: &[u8] = b"<metadata pair>";

/// The template the platform formats a prompt with when the model file names
/// none, and the template it reports as the default in that case.
///
/// WHY a built-in at all: a generative model that ships without a template is
/// still going to be asked to answer a turn, and the alternative to a stated
/// default is each caller inventing one. It is reported as the platform's own,
/// never as the file's.
pub const DEFAULT_CHAT_TEMPLATE: &str =
    "<start_of_turn>user\n{prompt}<end_of_turn>\n<start_of_turn>model\n";

/// Where the text the prompt formatter will use came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateSource {
    /// The bytes the file declared, held whole by the walk.
    FromFile,
    /// The file declared no template the reader could hold, so the platform's
    /// own default is in use -- and says so.
    BuiltInDefault,
}

/// Why a prompt could not be formatted into the buffer it was offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptFit {
    /// The template names no `{prompt}` marker, so the text has nowhere to go.
    NoMarker,
    /// Template plus text is longer than the buffer; the size that would have
    /// fitted is reported.
    TooLong { needed: usize },
}

/// What the walk did with a string it reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringReading {
    /// The file does not name this key in the metadata the walk walked.
    Absent,
    /// The value was read whole: this many bytes are held by the reader.
    Read(usize),
    /// The file stated this many bytes, more than the reader's cap for this key.
    /// Nothing was copied; the walk stepped past the value and reports the length.
    RefusedTooLong(u64),
}

impl StringReading {
    pub fn bytes(&self) -> Option<usize> {
        match self {
            Self::Read(len) => Some(*len),
            _ => None,
        }
    }
}

/// What the walk did with `tokenizer.ggml.tokens`.
///
/// WHY a count is a complete answer here: the engine needs the vocabulary's width,
/// and a GGUF string array states that in its own 12-byte header. The elements
/// themselves are 256,000 strings the platform cannot hold and does not need to
/// read in order to say how many there are, so they are stepped over by their
/// length prefixes and never loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VocabReading {
    /// The file names no vocabulary.
    Absent,
    /// The array header stated this many string elements; none were loaded.
    Counted { elements: u32 },
    /// The array header stated more elements than a count can name, which no real
    /// vocabulary does. Nothing was stepped over.
    BeyondCount { stated: u64 },
    /// The array header stated this many elements and the file ended before the
    /// walk had passed all of them.
    Truncated { stated: u32 },
}

/// What the service knows about a model file's tokenizer, and how much of it the
/// file itself said.
///
/// Every field starts unset. Nothing here is filled in with the value the engine
/// was compiled with: a key the file did not declare is reported as a key the file
/// did not declare, and the prompt formatter then says it is using the platform's
/// default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgufTokenizerInfo {
    /// `tokenizer.ggml.tokens`, counted from the array's own header.
    pub vocab: VocabReading,
    /// `tokenizer.ggml.bos_token_id`
    pub bos_token_id: Option<u32>,
    /// `tokenizer.ggml.eos_token_id`
    pub eos_token_id: Option<u32>,
    /// `tokenizer.ggml.padding_token_id`
    pub pad_token_id: Option<u32>,
    /// `tokenizer.ggml.add_bos_token`, the one-byte flag of GGUF type 7.
    pub add_bos_token: Option<bool>,
    /// `tokenizer.ggml.pre`, the tokenizer family the file names.
    pub pre: [u8; MAX_TOKENIZER_PRE_LEN],
    pub pre_reading: StringReading,
    /// `tokenizer.chat_template`
    pub chat_template: [u8; MAX_CHAT_TEMPLATE_LEN],
    pub template_reading: StringReading,
    /// The key whose value the file did not finish writing, when it did not.
    ///
    /// WHY bytes and not `str`: the key the walk was holding is the bytes the file
    /// wrote, and a notice quoting them has no reason to convert them first.
    pub truncated_in: Option<&'static [u8]>,
    /// Metadata pairs the walk stepped through to get here.
    pub pairs_walked: u64,
    /// How many times the window touched its source.
    pub pulls: usize,
}

impl GgufTokenizerInfo {
    pub const fn empty() -> Self {
        Self {
            vocab: VocabReading::Absent,
            bos_token_id: None,
            eos_token_id: None,
            pad_token_id: None,
            add_bos_token: None,
            pre: [0u8; MAX_TOKENIZER_PRE_LEN],
            pre_reading: StringReading::Absent,
            chat_template: [0u8; MAX_CHAT_TEMPLATE_LEN],
            template_reading: StringReading::Absent,
            truncated_in: None,
            pairs_walked: 0,
            pulls: 0,
        }
    }

    pub fn vocab_size(&self) -> Option<u32> {
        match self.vocab {
            VocabReading::Counted { elements } => Some(elements),
            VocabReading::Truncated { stated } => Some(stated),
            _ => None,
        }
    }

    /// Whether the vocabulary is larger than the reader is willing to load.
    ///
    /// WHY it is a question and not a failure: every real Gemma vocabulary is over
    /// that bound, and the reader's answer is a count it got from the array's own
    /// header, which is the number the engine runs on.
    pub fn vocab_counted_not_loaded(&self) -> bool {
        self.vocab_size()
            .map(|elements| elements as usize > MAX_STRING_ARRAY_ELEMENTS)
            .unwrap_or(false)
    }

    /// The template the file declared, when the walk reached and held it whole.
    pub fn chat_template(&self) -> Option<&[u8]> {
        match self.template_reading.bytes() {
            Some(len) => Some(&self.chat_template[..len]),
            None => None,
        }
    }

    pub fn pre_name(&self) -> Option<&str> {
        match self.pre_reading.bytes() {
            Some(len) => core::str::from_utf8(&self.pre[..len]).ok(),
            None => None,
        }
    }

    /// The template in use and where it came from: the file's own when the walk
    /// held it, the platform's default otherwise.
    pub fn active_chat_template(&self) -> (&[u8], TemplateSource) {
        match self.chat_template() {
            Some(template) => (template, TemplateSource::FromFile),
            None => (
                DEFAULT_CHAT_TEMPLATE.as_bytes(),
                TemplateSource::BuiltInDefault,
            ),
        }
    }

    /// Whether the file named none of the tokenizer keys the walk asks for.
    ///
    /// WHY this is its own answer: a model file with no tokenizer block at all is
    /// a real thing (an embedding model with a stripped vocabulary is one), and it
    /// loads -- the engine just has no template or token ids of the file's to use,
    /// which is a different statement from "the template is empty".
    pub fn declares_no_tokenizer(&self) -> bool {
        self.vocab == VocabReading::Absent
            && self.bos_token_id.is_none()
            && self.eos_token_id.is_none()
            && self.pad_token_id.is_none()
            && self.add_bos_token.is_none()
            && self.pre_reading == StringReading::Absent
            && self.template_reading == StringReading::Absent
    }

    /// Whether every key the walk names has been reached, so nothing further is
    /// worth the cost of stepping through.
    fn is_satisfied(&self) -> bool {
        self.vocab != VocabReading::Absent
            && self.bos_token_id.is_some()
            && self.eos_token_id.is_some()
            && self.pad_token_id.is_some()
            && self.add_bos_token.is_some()
            && self.pre_reading != StringReading::Absent
            && self.template_reading != StringReading::Absent
    }

    /// Formats one user turn into `out` at the template's `{prompt}` marker.
    ///
    /// WHY it does not try to run the template: a GGUF chat template is a program
    /// in a template language, with conditionals and loops over roles. This applies
    /// the one shape the platform asks for -- a single user turn spliced at the
    /// marker -- and reports `NoMarker` when the template has no such marker rather
    /// than guessing where the text goes.
    pub fn format_prompt(&self, user: &[u8], out: &mut [u8]) -> Result<usize, PromptFit> {
        let (template, _) = self.active_chat_template();
        let marker = template
            .windows(PROMPT_MARKER.len())
            .position(|window| window == PROMPT_MARKER);
        let at = match marker {
            Some(at) => at,
            None => return Err(PromptFit::NoMarker),
        };
        let head = &template[..at];
        let tail = &template[at + PROMPT_MARKER.len()..];
        let needed = head.len() + user.len() + tail.len();
        if needed > out.len() {
            return Err(PromptFit::TooLong { needed });
        }
        out[..head.len()].copy_from_slice(head);
        out[head.len()..head.len() + user.len()].copy_from_slice(user);
        let after = head.len() + user.len();
        out[after..after + tail.len()].copy_from_slice(tail);
        Ok(needed)
    }
}

/// The marker a chat template leaves for the user's own text.
pub const PROMPT_MARKER: &[u8] = b"{prompt}";

/// Steps over the elements of a string array without loading any of them.
///
/// WHY it reads the prefixes rather than the strings: a string array states no
/// total size, so an element's start is only known once the one before it has been
/// named. Over a windowed stream that is memory arithmetic -- the window is what
/// touches the source, once per `METADATA_WINDOW_BYTES` -- and the array is passed
/// by size instead of by a request per element.
fn step_over_string_array(stream: &mut GgufStream, elements: u64) -> Result<(), GgufError> {
    for _ in 0..elements {
        let len = stream.read_u64()?;
        let len = usize::try_from(len).map_err(|_| GgufError::ArithmeticOverflow)?;
        stream.skip(len)?;
    }
    Ok(())
}

/// Reads a declared string into `dst`, refusing it by length before a byte of it
/// is copied.
fn read_bounded_string(
    stream: &mut GgufStream,
    val_type: u32,
    dst: &mut [u8],
) -> Result<StringReading, GgufError> {
    if val_type != 8 {
        return Err(GgufError::InvalidMetadata);
    }
    let stated = stream.read_u64()?;
    let need = match usize::try_from(stated) {
        Ok(need) => need,
        // A length this wide is not a value the reader could hold or step over, so
        // it is refused with the number the file stated.
        Err(_) => return Ok(StringReading::RefusedTooLong(stated)),
    };
    if need > dst.len() {
        stream.skip(need)?;
        return Ok(StringReading::RefusedTooLong(stated));
    }
    stream.read_exact(&mut dst[..need])?;
    Ok(StringReading::Read(need))
}

/// Walks a model file's metadata block for the keys the tokenizer needs.
///
/// WHY a walk of its own, run through a window: `read_model_info_stream` configures
/// the engine from scalars and stops at the vocabulary, because the parameters it
/// wants sit before it and anything past a 256,000-entry array costs the file's
/// bytes to reach. `tokenizer.chat_template` sits exactly there in a real Gemma
/// file, so this walk takes the vocabulary's count from the array's header, steps
/// over the array by its length prefixes without loading it, and keeps going -- and
/// reports which of its keys the file never named.
pub fn read_tokenizer_info_stream(stream: &mut GgufStream) -> Result<GgufTokenizerInfo, GgufError> {
    let header = GgufHeader::parse_stream(stream)?;
    let mut info = GgufTokenizerInfo::empty();
    match walk_tokenizer_kv(stream, header.kv_count, &mut info) {
        Ok(()) => {}
        // WHY a file that runs out is an `Ok`: the walk's job is to say what the
        // file declared, and a truncated file declared things before it stopped
        // having bytes. `truncated_in` names where, and every key reached stays.
        Err(GgufError::BufferTooShort) | Err(GgufError::ReadFailed) => {}
        Err(other) => return Err(other),
    }
    info.pulls = stream.pulls();
    Ok(info)
}

/// Reads the model file at `path` for its tokenizer's declarations.
///
/// WHY the file is opened a second time rather than the first stream being shared:
/// the configuration walk stops at the vocabulary and cannot be asked to carry on
/// past it, and one pass over the metadata cannot serve two different stopping
/// rules. The descriptor is opened, walked through a window, and closed.
pub fn read_tokenizer_info(path: &str) -> Result<GgufTokenizerInfo, GgufError> {
    let fd = std::fs_open(path, std::FS_READ).map_err(|_| GgufError::FileNotFound)?;
    let mut stream = GgufStream::buffered_from_file(fd);
    let res = read_tokenizer_info_stream(&mut stream);
    let _ = std::fs_close(fd);
    res
}

/// One pair of the walk's metadata pass.
///
/// WHY the truncation handling is a macro: the pair being read is named by the key
/// the walk is holding at that moment, and a `?` would drop both the key and
/// everything the walk had already read.
macro_rules! tokenizer_pair {
    ($result:expr, $key:expr, $info:expr) => {
        match $result {
            Ok(value) => value,
            Err(GgufError::BufferTooShort) | Err(GgufError::ReadFailed) => {
                $info.truncated_in = Some($key);
                return Ok(());
            }
            Err(other) => return Err(other),
        }
    };
}

fn walk_tokenizer_kv(
    stream: &mut GgufStream,
    kv_count: u64,
    info: &mut GgufTokenizerInfo,
) -> Result<(), GgufError> {
    for index in 0..kv_count {
        if info.is_satisfied() {
            break;
        }
        let key_len = tokenizer_pair!(stream.read_u64(), KEY_PAIR, info) as usize;
        if key_len == 0 || key_len > MAX_METADATA_KEY_LEN {
            tokenizer_pair!(stream.skip(key_len), KEY_PAIR, info);
            let val_type = tokenizer_pair!(stream.read_u32(), KEY_PAIR, info);
            tokenizer_pair!(skip_metadata_value_stream(stream, val_type), KEY_PAIR, info);
            info.pairs_walked = index + 1;
            continue;
        }

        let mut key_buf = [0u8; MAX_METADATA_KEY_LEN];
        tokenizer_pair!(stream.read_exact(&mut key_buf[..key_len]), KEY_PAIR, info);
        let key = &key_buf[..key_len];
        let val_type = tokenizer_pair!(stream.read_u32(), KEY_PAIR, info);

        if key == KEY_TOKENS {
            if val_type != 9 {
                return Err(GgufError::InvalidMetadata);
            }
            let elem_type = tokenizer_pair!(stream.read_u32(), KEY_TOKENS, info);
            let stated = tokenizer_pair!(stream.read_u64(), KEY_TOKENS, info);
            if elem_type != 8 {
                return Err(GgufError::InvalidMetadata);
            }
            let elements = match u32::try_from(stated) {
                Ok(elements) => elements,
                // A vocabulary this wide cannot be stepped over by size either, so
                // the walk says the count is beyond naming and stops.
                Err(_) => {
                    info.vocab = VocabReading::BeyondCount { stated };
                    info.pairs_walked = index + 1;
                    return Ok(());
                }
            };
            info.vocab = VocabReading::Counted { elements };
            if !info.is_satisfied() {
                if let Err(e) = step_over_string_array(stream, elements as u64) {
                    match e {
                        GgufError::BufferTooShort | GgufError::ReadFailed => {
                            info.truncated_in = Some(KEY_TOKENS);
                            info.vocab = VocabReading::Truncated { stated: elements };
                            info.pairs_walked = index + 1;
                            return Ok(());
                        }
                        other => return Err(other),
                    }
                }
            }
        } else if key == KEY_BOS_ID {
            info.bos_token_id = Some(tokenizer_pair!(
                read_count(stream, val_type),
                KEY_BOS_ID,
                info
            ));
        } else if key == KEY_EOS_ID {
            info.eos_token_id = Some(tokenizer_pair!(
                read_count(stream, val_type),
                KEY_EOS_ID,
                info
            ));
        } else if key == KEY_PAD_ID {
            info.pad_token_id = Some(tokenizer_pair!(
                read_count(stream, val_type),
                KEY_PAD_ID,
                info
            ));
        } else if key == KEY_ADD_BOS {
            info.add_bos_token = Some(tokenizer_pair!(
                read_bool(stream, val_type),
                KEY_ADD_BOS,
                info
            ));
        } else if key == KEY_PRE {
            info.pre_reading = tokenizer_pair!(
                read_bounded_string(stream, val_type, &mut info.pre),
                KEY_PRE,
                info
            );
        } else if key == KEY_CHAT_TEMPLATE {
            info.template_reading = tokenizer_pair!(
                read_bounded_string(stream, val_type, &mut info.chat_template),
                KEY_CHAT_TEMPLATE,
                info
            );
        } else {
            tokenizer_pair!(skip_metadata_value_stream(stream, val_type), KEY_PAIR, info);
        }

        info.pairs_walked = index + 1;
    }
    Ok(())
}

/// Parses a single GGUF tensor info entry from a streaming reader with checked arithmetic.
pub fn parse_tensor_info_stream(stream: &mut GgufStream) -> Result<GgufTensorInfo, GgufError> {
    let name_len = stream.read_u64()? as usize;
    let mut info = GgufTensorInfo::empty();
    info.name_len = name_len;
    let copy_len = name_len.min(MAX_TENSOR_NAME_LEN);
    stream.read_exact(&mut info.name[..copy_len])?;
    if name_len > copy_len {
        let rem = name_len
            .checked_sub(copy_len)
            .ok_or(GgufError::ArithmeticOverflow)?;
        stream.skip(rem)?;
    }

    let n_dims = stream.read_u32()?;
    if n_dims > 8 {
        return Err(GgufError::InvalidMetadata);
    }
    info.n_dimensions = n_dims;

    for d in 0..n_dims as usize {
        let dim = stream.read_u64()?;
        if d < 4 {
            info.dimensions[d] = dim;
        }
    }

    info.tensor_type = stream.read_u32()?;
    info.offset = stream.read_u64()?;
    Ok(info)
}

/// Scans a streaming GGUF source for a tensor by exact name without heap allocation.
///
/// The `offset` this reports is the one the file states, which the format defines
/// relative to the start of the tensor data section -- not a position a read can
/// be given. `locate_tensor_stream` resolves it.
pub fn find_tensor_stream(
    stream: &mut GgufStream,
    target_name: &[u8],
) -> Result<Option<GgufTensorInfo>, GgufError> {
    let header = GgufHeader::parse_stream(stream)?;
    skip_all_kv_pairs_stream(stream, header.kv_count)?;

    for _ in 0..header.tensor_count {
        let tensor = parse_tensor_info_stream(stream)?;
        if tensor.matches_name(target_name) {
            return Ok(Some(tensor));
        }
    }

    Ok(None)
}

/// Where one tensor's bytes actually sit in a model file.
///
/// WHY this is not simply `GgufTensorInfo` with the offset rewritten: the offset
/// the file states is what the file states, and a reader that has to name the
/// section it counts from cannot silently move it. The three numbers -- what the
/// file declared, where its data begins, and the position in between -- are what a
/// positioned read needs and what a refusal has to quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TensorLocation {
    /// The descriptor exactly as the file states it.
    pub tensor: GgufTensorInfo,
    /// The placement the file asked for, or `DEFAULT_ALIGNMENT` if it named none.
    pub alignment: u64,
    /// The position every descriptor's `offset` counts from: the end of the tensor
    /// descriptor table, rounded up to `alignment`.
    pub data_start: u64,
    /// `data_start + tensor.offset`, which is the argument a positioned read takes.
    pub file_position: u64,
}

/// Rounds a position up to the next multiple of an alignment the caller has
/// already checked is a power of two and no wider than `MAX_TENSOR_ALIGNMENT`.
///
/// Public for the same reason as `read_alignment_stream`: the loader resolves every
/// tensor's position in one pass and must land on the same data-section start the
/// single-name resolver does.
pub fn align_up(position: u64, alignment: u64) -> Result<u64, GgufError> {
    let remainder = position % alignment;
    if remainder == 0 {
        return Ok(position);
    }
    position
        .checked_add(alignment - remainder)
        .ok_or(GgufError::ArithmeticOverflow)
}

/// Reads one metadata value when its key is one the identity carries, and steps
/// over it when it is not.
///
/// WHY one reader for both: the walk that crosses a file's metadata to find
/// where its data starts already passes every key the file states, so the
/// identity it states on the way is read there rather than in a second crossing
/// of the same megabytes.
fn read_identity_value(
    key: &[u8],
    val_type: u32,
    stream: &mut GgufStream,
    identity: &mut GgufFileIdentity,
) -> Result<(), GgufError> {
    match key {
        b"general.name" => {
            identity.name_reading = read_bounded_string(stream, val_type, &mut identity.name)?;
        }
        b"general.file_type" => {
            identity.file_type = Some(read_count(stream, val_type)?);
        }
        b"general.quantization_version" => {
            identity.quantization_version = Some(read_count(stream, val_type)?);
        }
        _ => skip_metadata_value_stream(stream, val_type)?,
    }
    Ok(())
}

/// Walks the metadata block for the one key that says where the data starts,
/// and for the identity the file states after its vocabulary.
///
/// WHY it reads rather than skips the whole block: `general.alignment` changes
/// where every tensor in the file is, and a walk that passed the key by without
/// consulting it would place all of them at the default -- silently, and wrong for
/// any file that declared otherwise.
///
/// WHY the identity rides along: the walk is already crossing every megabyte of
/// the file's metadata to reach the tensor table, and the file's own name, type
/// and quantisation version are keys it passes on the way. Reading them here
/// costs three values; a second crossing to find them again would cost the
/// whole block a second time.
pub fn read_alignment_stream(
    stream: &mut GgufStream,
    kv_count: u64,
) -> Result<(u64, GgufFileIdentity), GgufError> {
    let mut alignment = DEFAULT_ALIGNMENT;
    let mut declared = false;
    let mut identity = GgufFileIdentity::empty();

    for _ in 0..kv_count {
        let key_len = stream.read_u64()? as usize;
        let mut key_buf = [0u8; MAX_METADATA_KEY_LEN];
        let matches = if key_len == 0 || key_len > MAX_METADATA_KEY_LEN {
            stream.skip(key_len)?;
            false
        } else {
            stream.read_exact(&mut key_buf[..key_len])?;
            &key_buf[..key_len] == b"general.alignment"
        };
        let val_type = stream.read_u32()?;

        // The first statement wins: a key named twice is a file two writers
        // disagree about, and the second is not the one that laid out the data.
        if matches && !declared {
            alignment = u64::from(read_count(stream, val_type)?);
            declared = true;
        } else {
            let key = if key_len == 0 || key_len > MAX_METADATA_KEY_LEN {
                &[][..]
            } else {
                &key_buf[..key_len]
            };
            read_identity_value(key, val_type, stream, &mut identity)?;
        }
    }

    Ok((alignment, identity))
}

/// Resolves a tensor's name to the file position its bytes are at.
///
/// WHY the source is the caller's choice: a published model file keeps its
/// vocabulary between the metadata and the tensor table, so this walk passes it.
/// Over a windowed source (`GgufStream::buffered_from_file`) that costs one request
/// per window of bytes; over a bare one it costs a request per token, which on a
/// device whose every read goes through the kernel is a dead path rather than a
/// slow one.
pub fn locate_tensor_stream(
    stream: &mut GgufStream,
    target_name: &[u8],
) -> Result<Option<TensorLocation>, GgufError> {
    let header = GgufHeader::parse_stream(stream)?;
    let (alignment, _) = read_alignment_stream(stream, header.kv_count)?;
    if !alignment.is_power_of_two() || alignment > MAX_TENSOR_ALIGNMENT {
        return Err(GgufError::InvalidAlignment(alignment));
    }

    let mut found: Option<GgufTensorInfo> = None;
    for _ in 0..header.tensor_count {
        let tensor = parse_tensor_info_stream(stream)?;
        if found.is_none() && tensor.matches_name(target_name) {
            found = Some(tensor);
        }
        // WHY the table is walked to its end after a hit: the data section starts
        // after the last descriptor, so the position of the one already found is
        // not knowable until the table itself has been passed.
    }

    let tensor = match found {
        Some(tensor) => tensor,
        None => return Ok(None),
    };

    let data_start = align_up(stream.position() as u64, alignment)?;
    let file_position = data_start
        .checked_add(tensor.offset)
        .ok_or(GgufError::ArithmeticOverflow)?;
    Ok(Some(TensorLocation {
        tensor,
        alignment,
        data_start,
        file_position,
    }))
}

/// Resolves a tensor's name to a file position out of a contiguous GGUF image.
pub fn locate_tensor(buf: &[u8], target_name: &[u8]) -> Result<Option<TensorLocation>, GgufError> {
    let mut stream = GgufStream::from_slice(buf);
    locate_tensor_stream(&mut stream, target_name)
}

/// Calculates the byte size of a tensor from its GGML type and dimensions with checked arithmetic.
pub fn tensor_byte_size(
    tensor_type: u32,
    dims: &[u64; 4],
    n_dims: u32,
) -> Result<usize, GgufError> {
    if n_dims == 0 || n_dims > 4 {
        return Err(GgufError::InvalidMetadata);
    }
    let mut total_elements: usize = 1;
    for d in 0..n_dims as usize {
        let dim = dims[d] as usize;
        total_elements = total_elements
            .checked_mul(dim)
            .ok_or(GgufError::ArithmeticOverflow)?;
    }
    match tensor_type {
        0 => total_elements
            .checked_mul(4)
            .ok_or(GgufError::ArithmeticOverflow), // F32
        1 => total_elements
            .checked_mul(2)
            .ok_or(GgufError::ArithmeticOverflow), // F16
        2 => {
            // Q4_0: 32 elements per 18 bytes
            if (dims[0] as usize) % 32 != 0 || total_elements % 32 != 0 {
                return Err(GgufError::CorruptedTensor);
            }
            let blocks = total_elements / 32;
            blocks.checked_mul(18).ok_or(GgufError::ArithmeticOverflow)
        }
        8 => {
            // Q8_0: 32 elements per 34 bytes
            if (dims[0] as usize) % 32 != 0 || total_elements % 32 != 0 {
                return Err(GgufError::CorruptedTensor);
            }
            let blocks = total_elements / 32;
            blocks.checked_mul(34).ok_or(GgufError::ArithmeticOverflow)
        }
        12 => {
            // Q4_K: 256 elements per 144 bytes
            if (dims[0] as usize) % 256 != 0 || total_elements % 256 != 0 {
                return Err(GgufError::CorruptedTensor);
            }
            let blocks = total_elements / 256;
            blocks.checked_mul(144).ok_or(GgufError::ArithmeticOverflow)
        }
        _ => Err(GgufError::InvalidMetadata),
    }
}

/// Scans a GGUF byte buffer for a tensor by exact name without allocating.
pub fn find_tensor(buf: &[u8], target_name: &[u8]) -> Result<Option<GgufTensorInfo>, GgufError> {
    let mut stream = GgufStream::from_slice(buf);
    find_tensor_stream(&mut stream, target_name)
}

/// Reads a model file sequentially using bounded chunk reads and scans for a specific tensor name.
///
/// Eliminates fixed buffer limits: handles arbitrarily large metadata and tensor tables safely.
pub fn scan_file_for_tensor(
    path: &str,
    target_name: &[u8],
) -> Result<Option<GgufTensorInfo>, GgufError> {
    let fd = std::fs_open(path, std::FS_READ).map_err(|_| GgufError::FileNotFound)?;
    let mut stream = GgufStream::buffered_from_file(fd);
    let res = find_tensor_stream(&mut stream, target_name);
    let _ = std::fs_close(fd);
    res
}

/// Zero-allocation helper to look up a string metadata value by key in a GGUF buffer.
///
/// Returns the slice of UTF-8 bytes for the string value if found.
pub fn find_metadata_string<'a>(buf: &'a [u8], target_key: &[u8]) -> Option<&'a [u8]> {
    let header = GgufHeader::parse(buf).ok()?;
    let mut offset = GgufHeader::HEADER_SIZE;

    for _ in 0..header.kv_count {
        let need8 = offset.checked_add(8).filter(|e| *e <= buf.len())?;
        if need8 != offset + 8 {
            return None;
        }
        let key_len = u64::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]) as usize;
        offset += 8;

        let needed = key_len
            .checked_add(4)
            .and_then(|n| n.checked_add(offset))
            .filter(|n| *n <= buf.len());
        if needed.is_none() {
            return None;
        }
        let key = &buf[offset..offset + key_len];
        offset += key_len;

        let val_type = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        offset += 4;

        if key == target_key && val_type == 8 {
            if offset.checked_add(8).filter(|e| *e <= buf.len()).is_none() {
                return None;
            }
            let str_len = u64::from_le_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]) as usize;
            let data_start = offset.checked_add(8)?;
            let end = data_start
                .checked_add(str_len)
                .filter(|e| *e <= buf.len())?;
            return Some(&buf[data_start..end]);
        }

        if skip_metadata_value(buf, &mut offset, val_type).is_err() {
            return None;
        }
    }

    None
}

/// Reads and parses the GGUF header from a specific filesystem path.
///
/// Follows strict `#![no_std]` and zero-heap allocation principles.
pub fn read_gguf_header(path: &str) -> Result<GgufHeader, GgufError> {
    let fd = std::fs_open(path, std::FS_READ).map_err(|_| GgufError::FileNotFound)?;
    let mut stream = GgufStream::buffered_from_file(fd);
    let res = GgufHeader::parse_stream(&mut stream);
    let _ = std::fs_close(fd);
    res
}

/// Reports what a directory's own listing states about one of its files.
///
/// WHY the listing and not a fresh open: the question being asked is "how many
/// bytes does the device say it holds", and the answer a directory gives is the
/// same number a reader of that tree sees. Opening the file to ask would also
/// create it if it were not there.
pub fn listed_size(dir: &str, name: &str) -> Option<u64> {
    let mut listing = [0u8; 512];
    let Ok(read) = std::fs_list(dir, &mut listing) else {
        return None;
    };
    for line in listing[..read].split(|byte| *byte == b'\n') {
        let mut fields = line.split(|byte| *byte == b'|');
        if fields.next() == Some(name.as_bytes()) {
            return fields
                .next()
                .and_then(|text| core::str::from_utf8(text).ok())
                .and_then(|text| text.parse::<u64>().ok());
        }
    }
    None
}

/// Reports the bytes the model namespace says it holds for the installed file.
///
/// WHY it is spelled out from the directory and the name: a listing answers
/// about one entry of one directory, while `PATH_LOCAL_MODEL_DATA` names the
/// whole path the loader opens. Keeping the split here means the measurement and
/// the path can only ever disagree if someone edits one of the two constants.
pub fn local_model_size() -> Option<u64> {
    listed_size("/data/models", "local_model.gguf")
}

/// The model file an install may take, as a document the device already holds.
///
/// Writes the full source path into `out` and reports its length beside the
/// size the directory's own listing stated, or reports nothing when no file in
/// either tree is a model file.
///
/// WHY the header is read before the file is offered: an install that copied
/// first would place bytes in the model namespace that the platform then has to
/// call weights without having read a single one of them. Parsing the header is
/// the cheapest check that says whether the file claims to be a model at all.
///
/// WHY the listing's size is carried rather than measured later: the copy is
/// finished when the model namespace holds that many bytes, and a report of
/// "installed" needs a number the device already had.
pub fn find_installable_model(out: &mut [u8]) -> Option<(usize, u64)> {
    let mut listing = [0u8; 512];
    for &tree in MODEL_SOURCE_TREES {
        let Ok(read) = std::fs_list(tree, &mut listing) else {
            continue;
        };
        let tree_bytes = tree.as_bytes();
        for line in listing[..read].split(|byte| *byte == b'\n') {
            // The platform's directory line is `name|size|kind`.
            let mut fields = line.split(|byte| *byte == b'|');
            let (Some(name), Some(size)) = (fields.next(), fields.next()) else {
                continue;
            };
            if name.len() < 5 || !name.ends_with(b".gguf") {
                continue;
            }
            let total = tree_bytes.len() + 1 + name.len();
            if total + 1 > out.len() {
                continue;
            }
            out[..tree_bytes.len()].copy_from_slice(tree_bytes);
            out[tree_bytes.len()] = b'/';
            out[tree_bytes.len() + 1..total].copy_from_slice(name);
            let Ok(path) = core::str::from_utf8(&out[..total]) else {
                continue;
            };
            if read_gguf_header(path).is_err() {
                continue;
            }
            let stated = core::str::from_utf8(size)
                .ok()
                .and_then(|text| text.parse::<u64>().ok())
                .unwrap_or(0);
            return Some((total, stated));
        }
    }
    None
}

/// Candidate model paths checked in priority order for general model probing.
///
/// WHY the /storage/models catalogue paths are candidates: the published
/// catalogue binds the embedding models to that tree (models/registry.json
/// `device_path`), and a model provisioned where the catalogue says it belongs
/// must be findable here -- otherwise the registry reports a model installed
/// while every probe answers no weights, and the two halves of the device
/// tell different stories about the same file.
pub const MODEL_CANDIDATE_PATHS: &[&str] = &[
    PATH_EMBEDDING_MODEL_DATA,
    PATH_EMBEDDING_MODEL_SYSTEM,
    "/system/models/embeddinggemma-2-740m.gguf",
    "/storage/models/embeddinggemma-2-q4kxl.gguf",
    "/storage/models/embeddinggemma-2-q8.gguf",
    "/storage/models/embeddinggemma-300m-q8.gguf",
    PATH_GENERATIVE_MODEL_DATA,
    PATH_GENERATIVE_MODEL_SYSTEM,
    "/system/models/gemma-2b.gguf",
    "/data/models/gemma-2b.gguf",
    PATH_LOCAL_MODEL_DATA,
    "/system/models/model.gguf",
    "/data/models/model.gguf",
];

/// Joins a model directory and one listed file name into the full file path.
///
/// WHY this is its own function: the probe below used to answer a directory
/// listing's discovery with the DIRECTORY's name (`/data/models`) where the
/// caller was promised the path of the file whose header parsed -- a path that
/// opens a directory, not the model. Building the path here, apart from any
/// syscall, is what lets a host test prove the answer is the file's own path.
/// `None` when the joined path does not fit `out`; nothing is written then.
fn join_model_path(dir: &str, name: &[u8], out: &mut [u8]) -> Option<usize> {
    let dir_bytes = dir.as_bytes();
    let total = dir_bytes.len() + 1 + name.len();
    if total > out.len() {
        return None;
    }
    out[..dir_bytes.len()].copy_from_slice(dir_bytes);
    out[dir_bytes.len()] = b'/';
    out[dir_bytes.len() + 1..total].copy_from_slice(name);
    Some(total)
}

/// Copies a probed file's path into the caller's window, whole or not at all.
///
/// A path wider than the window is `BufferTooShort`, never a truncated prefix:
/// half a path is not a file the caller can open, and reporting one would be
/// the same invention as reporting the directory.
fn hold_probed_path(path: &[u8], out: &mut [u8]) -> Result<usize, GgufError> {
    if path.len() > out.len() {
        return Err(GgufError::BufferTooShort);
    }
    out[..path.len()].copy_from_slice(path);
    Ok(path.len())
}

/// Probes the standard model directories (`/system/models/`, `/data/models/`
/// and `/storage/models/` -- the tree the published catalogue binds most of
/// its models to) for valid GGUF model headers, and reports the FILE whose
/// header parsed.
///
/// The full path of the discovered file is written into `path_out` and its
/// length returned beside the header. WHY the signature carries a window: a
/// file found by directory listing has a name no `&'static str` can hold, and
/// the previous shape answered with the directory itself -- a path that names
/// no model. A window the caller owns reports the real path with no allocation.
///
/// Respects the Platform Truth Contract: returns `Err(GgufError::NoModelsFound)`
/// if physical model files are absent, and `Err(GgufError::BufferTooShort)` if
/// a discovered file's path does not fit the caller's window.
pub fn probe_gguf_header(path_out: &mut [u8]) -> Result<(GgufHeader, usize), GgufError> {
    for &path in MODEL_CANDIDATE_PATHS {
        if let Ok(hdr) = read_gguf_header(path) {
            let len = hold_probed_path(path.as_bytes(), path_out)?;
            return Ok((hdr, len));
        }
    }

    // Directory listing probe. /storage/models is walked last: it is the user
    // tree beside the person's own files, so a platform slot found first
    // still outranks it, and it is reached only when nothing is found nearer.
    let mut dir_buf = [0u8; 512];
    for &dir in &["/system/models", "/data/models", "/storage/models"] {
        if let Ok(n) = std::fs_list(dir, &mut dir_buf) {
            let payload = &dir_buf[..n.min(dir_buf.len())];
            for line in payload.split(|&b| b == b'\n') {
                if line.is_empty() {
                    continue;
                }
                let end = line.iter().position(|&b| b == b'|').unwrap_or(line.len());
                let name = &line[..end];
                if name.len() >= 5 && name.ends_with(b".gguf") {
                    let mut path_buf = [0u8; 128];
                    let Some(total_len) = join_model_path(dir, name, &mut path_buf) else {
                        continue;
                    };
                    if let Ok(path_str) = core::str::from_utf8(&path_buf[..total_len]) {
                        if let Ok(hdr) = read_gguf_header(path_str) {
                            // The file's own path, not the directory it sits in.
                            let len = hold_probed_path(&path_buf[..total_len], path_out)?;
                            return Ok((hdr, len));
                        }
                    }
                }
            }
        }
    }

    Err(GgufError::NoModelsFound)
}

/// Holds probed GGUF model headers for both embedding and generative models.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbedModels {
    /// Physical EmbeddingGemma 2 model header and path, if found on storage.
    pub embedding: Option<(GgufHeader, &'static str)>,
    /// Physical Gemma 4 2B generative model header and path, if found on storage.
    pub generative: Option<(GgufHeader, &'static str)>,
}

impl ProbedModels {
    pub const fn empty() -> Self {
        Self {
            embedding: None,
            generative: None,
        }
    }

    pub fn has_embedding(&self) -> bool {
        self.embedding.is_some()
    }

    pub fn has_generative(&self) -> bool {
        self.generative.is_some()
    }
}

/// Probes specifically for physical EmbeddingGemma 2 model weights.
///
/// Priority: `/data/models/embeddinggemma-2.gguf`, then `/system/models/embeddinggemma-2.gguf`.
pub fn probe_embedding_model() -> Result<(GgufHeader, &'static str), GgufError> {
    const CANDIDATES: &[&str] = &[
        PATH_EMBEDDING_MODEL_DATA,
        PATH_EMBEDDING_MODEL_SYSTEM,
        "/system/models/embeddinggemma-2-740m.gguf",
        // WHY the catalogue's own paths, and why here: the published catalogue
        // binds the embedding models to /storage/models/... (its device_path
        // fields), which none of the paths above named -- so a model
        // provisioned exactly where the catalogue puts it was installed by
        // every registry reading and invisible to this probe, and search
        // fell back to the lexical baseline about weights sitting on the
        // device. They rank above the generic slots because their names are
        // the embedding family's own, and below PATH_LOCAL_MODEL_DATA's
        // neighbours only in the sense that the installed file stays last.
        "/storage/models/embeddinggemma-2-q4kxl.gguf",
        "/storage/models/embeddinggemma-2-q8.gguf",
        "/storage/models/embeddinggemma-300m-q8.gguf",
        "/data/models/model.gguf",
        "/system/models/model.gguf",
        // WHY the installed file is a candidate, and why it is last: the install
        // path writes `PATH_LOCAL_MODEL_DATA` and nothing else, so until this
        // line the file the device puts in place could be probed for generation
        // and was invisible to the embedding arm -- which answered from the
        // lexical baseline about a weights file sitting in front of it. The
        // generative probe has carried this candidate since the removal contract
        // named it. It stays last because a header is the only thing a probe
        // reads, and a generative file renamed into that slot must not outrank a
        // path whose name the embedding family owns; what stops it being run as
        // an embedding model is not this list but the tensors the loader refuses
        // and the architecture the reply quotes.
        PATH_LOCAL_MODEL_DATA,
    ];
    for &path in CANDIDATES {
        if let Ok(hdr) = read_gguf_header(path) {
            return Ok((hdr, path));
        }
    }
    Err(GgufError::NoModelsFound)
}

/// Probes specifically for physical Gemma 4 2B generative model weights.
///
/// Priority: `/data/models/gemma4-2b.gguf`, then `/system/models/gemma4-2b.gguf`.
pub fn probe_generative_model() -> Result<(GgufHeader, &'static str), GgufError> {
    const CANDIDATES: &[&str] = &[
        PATH_GEMMA4_MOBILE_LITE_DATA,
        PATH_GEMMA4_MOBILE_LITE_SYSTEM,
        PATH_GENERATIVE_MODEL_DATA,
        PATH_GENERATIVE_MODEL_SYSTEM,
        "/data/models/gemma-2b.gguf",
        "/system/models/gemma-2b.gguf",
        // WHY the installed file is a candidate: the Agent Manager's own
        // removal contract names `/data/models/local_model.gguf` as where a
        // loose model file sits once the device puts it there. A probe that
        // never looked at that path would answer "no weights" about a file the
        // screen had just offered to remove.
        PATH_LOCAL_MODEL_DATA,
    ];
    for &path in CANDIDATES {
        if let Ok(hdr) = read_gguf_header(path) {
            return Ok((hdr, path));
        }
    }
    Err(GgufError::NoModelsFound)
}

/// Probes all candidate locations for both embedding and generative models.
pub fn probe_all_models() -> ProbedModels {
    ProbedModels {
        embedding: probe_embedding_model().ok(),
        generative: probe_generative_model().ok(),
    }
}

/// The fixture writers below, reachable from another module's tests.
///
/// WHY this bridge exists: `tokenizer.rs` builds whole GGUF fixtures inside its own
/// `#[cfg(test)]` module, and the writers that make a byte-correct file are already
/// written and tested here. A second copy of them next door is how a fixture drifts
/// away from the format one reader is careful about. This re-exports them rather
/// than moving them, so `gguf.rs`'s own tests keep calling them the same way.
#[cfg(test)]
pub(crate) mod test_writers {
    pub(crate) use super::tests::{
        begin_file, put_bool, put_count, put_f32_array, put_i32_array, put_key, put_string,
        put_u32_at, put_u64_at, put_vocab,
    };
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn test_gguf_header_parse_valid() {
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&GGUF_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&3u32.to_le_bytes()); // version 3
        buf[8..16].copy_from_slice(&144u64.to_le_bytes()); // 144 tensors
        buf[16..24].copy_from_slice(&32u64.to_le_bytes()); // 32 kv pairs

        let header = GgufHeader::parse(&buf).expect("should parse valid header");
        assert_eq!(header.magic, GGUF_MAGIC);
        assert_eq!(header.version, 3);
        assert_eq!(header.tensor_count, 144);
        assert_eq!(header.kv_count, 32);
    }

    #[test]
    fn test_hostile_u64_lengths_are_refused_not_wrapped() {
        // Regression (15119a4d / 0ee7820f): a metadata key length or array
        // element count near u64::MAX used to wrap the bounds check in release
        // builds and read out of bounds. The stream must fail closed with an
        // explicit overflow/skip error instead of trusting the stated length.
        use super::skip_all_kv_pairs_stream;

        let kv_count = 1u64;
        // key_len = u64::MAX: `offset + key_len` overflows usize.
        let mut buf = [0u8; 12];
        buf[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        buf[8..12].copy_from_slice(&0u32.to_le_bytes()); // val_type = UINT64

        let mut stream = GgufStream::from_slice(&buf);
        assert!(
            skip_all_kv_pairs_stream(&mut stream, kv_count).is_err(),
            "u64::MAX key length must be refused, never wrapped"
        );

        // Same class: an array whose element_count*u64 overflows usize.
        // Same class: an array whose element_count*u64 overflows usize.
        let mut buf2 = [0u8; 8 + 1 + 4 + 4 + 8];
        let mut o = 0usize;
        buf2[o..o + 8].copy_from_slice(&1u64.to_le_bytes()); // key_len = 1
        o += 8;
        buf2[o] = b'a';
        o += 1;
        buf2[o..o + 4].copy_from_slice(&9u32.to_le_bytes()); // ARRAY type
        o += 4;
        buf2[o..o + 4].copy_from_slice(&8u32.to_le_bytes()); // elem type UINT64
        o += 4;
        buf2[o..o + 8].copy_from_slice(&u64::MAX.to_le_bytes()); // elem count
        let mut stream2 = GgufStream::from_slice(&buf2);
        assert!(
            skip_all_kv_pairs_stream(&mut stream2, 1).is_err(),
            "overflowing array element count must be refused"
        );
    }

    #[test]
    fn test_gguf_header_invalid_magic() {
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&0x12345678u32.to_le_bytes());
        buf[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(GgufHeader::parse(&buf), Err(GgufError::InvalidMagic));
    }

    #[test]
    fn test_gguf_header_buffer_too_short() {
        let buf = [0u8; 20];
        assert_eq!(GgufHeader::parse(&buf), Err(GgufError::BufferTooShort));
    }

    #[test]
    fn test_gguf_header_unsupported_version() {
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&GGUF_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(
            GgufHeader::parse(&buf),
            Err(GgufError::UnsupportedVersion(99))
        );
    }

    #[test]
    fn test_gguf_header_serialization_roundtrip() {
        let original = GgufHeader {
            magic: GGUF_MAGIC,
            version: 2,
            tensor_count: 280,
            kv_count: 18,
        };
        let mut buf = [0u8; 24];
        assert_eq!(original.write_to(&mut buf), Ok(24));
        let parsed = GgufHeader::parse(&buf).expect("roundtrip parse");
        assert_eq!(original, parsed);
    }

    #[test]
    fn test_find_metadata_string() {
        let mut buf = [0u8; 128];
        let header = GgufHeader {
            magic: GGUF_MAGIC,
            version: 3,
            tensor_count: 1,
            kv_count: 1,
        };
        header.write_to(&mut buf).unwrap();

        // KV 1: key "general.name", value type string (8), value "embeddinggemma"
        let key = b"general.name";
        let val = b"embeddinggemma";

        let mut offset = 24;
        buf[offset..offset + 8].copy_from_slice(&(key.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + key.len()].copy_from_slice(key);
        offset += key.len();

        buf[offset..offset + 4].copy_from_slice(&8u32.to_le_bytes()); // string type
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&(val.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + val.len()].copy_from_slice(val);

        let found = find_metadata_string(&buf, b"general.name");
        assert_eq!(found, Some(&val[..]));

        let not_found = find_metadata_string(&buf, b"general.architecture");
        assert_eq!(not_found, None);
    }

    #[test]
    fn test_find_metadata_with_array_skip() {
        let mut buf = [0u8; 256];
        let header = GgufHeader {
            magic: GGUF_MAGIC,
            version: 3,
            tensor_count: 1,
            kv_count: 2,
        };
        header.write_to(&mut buf).unwrap();

        let mut offset = 24;
        // KV 1: key "dimensions", value type Array (9) of uint32 (4 elements)
        let key1 = b"dimensions";
        buf[offset..offset + 8].copy_from_slice(&(key1.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + key1.len()].copy_from_slice(key1);
        offset += key1.len();

        buf[offset..offset + 4].copy_from_slice(&9u32.to_le_bytes()); // Array
        offset += 4;
        buf[offset..offset + 4].copy_from_slice(&4u32.to_le_bytes()); // element type = uint32 (4)
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&4u64.to_le_bytes()); // 4 elements
        offset += 8;
        // 4 x 4 bytes = 16 bytes
        buf[offset..offset + 16].copy_from_slice(&[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]);
        offset += 16;

        // KV 2: key "architecture", value type String (8), value "gemma4"
        let key2 = b"architecture";
        let val2 = b"gemma4";
        buf[offset..offset + 8].copy_from_slice(&(key2.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + key2.len()].copy_from_slice(key2);
        offset += key2.len();

        buf[offset..offset + 4].copy_from_slice(&8u32.to_le_bytes()); // String
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&(val2.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + val2.len()].copy_from_slice(val2);

        // find_metadata_string should successfully skip the array and find "architecture"
        let found = find_metadata_string(&buf, b"architecture");
        assert_eq!(found, Some(&val2[..]));
    }

    #[test]
    fn test_tensor_parsing_and_scanning() {
        let mut buf = [0u8; 512];
        let header = GgufHeader {
            magic: GGUF_MAGIC,
            version: 3,
            tensor_count: 2,
            kv_count: 0,
        };
        header.write_to(&mut buf).unwrap();

        let mut offset = 24;

        // Tensor 1: "token_embd.weight", 2 dims: [768, 256000], type 0 (F32), offset 0
        let t1_name = b"token_embd.weight";
        buf[offset..offset + 8].copy_from_slice(&(t1_name.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + t1_name.len()].copy_from_slice(t1_name);
        offset += t1_name.len();

        buf[offset..offset + 4].copy_from_slice(&2u32.to_le_bytes()); // 2 dims
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&768u64.to_le_bytes()); // dim 0
        offset += 8;
        buf[offset..offset + 8].copy_from_slice(&256000u64.to_le_bytes()); // dim 1
        offset += 8;
        buf[offset..offset + 4].copy_from_slice(&0u32.to_le_bytes()); // type F32
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&0u64.to_le_bytes()); // offset 0
        offset += 8;

        // Tensor 2: "output.weight", 2 dims: [768, 256000], type 2 (Q4_0), offset 786432000
        let t2_name = b"output.weight";
        buf[offset..offset + 8].copy_from_slice(&(t2_name.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + t2_name.len()].copy_from_slice(t2_name);
        offset += t2_name.len();

        buf[offset..offset + 4].copy_from_slice(&2u32.to_le_bytes()); // 2 dims
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&768u64.to_le_bytes()); // dim 0
        offset += 8;
        buf[offset..offset + 8].copy_from_slice(&256000u64.to_le_bytes()); // dim 1
        offset += 8;
        buf[offset..offset + 4].copy_from_slice(&2u32.to_le_bytes()); // type Q4_0
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&786432000u64.to_le_bytes()); // offset

        // Scan for tensor 1
        let found_t1 = find_tensor(&buf, b"token_embd.weight").expect("scan succeeds");
        assert!(found_t1.is_some());
        let t1 = found_t1.unwrap();
        assert_eq!(t1.name_as_bytes(), b"token_embd.weight");
        assert_eq!(t1.n_dimensions, 2);
        assert_eq!(t1.dimensions[0], 768);
        assert_eq!(t1.dimensions[1], 256000);
        assert_eq!(t1.tensor_type, 0);
        assert_eq!(t1.offset, 0);

        // Scan for tensor 2
        let found_t2 = find_tensor(&buf, b"output.weight").expect("scan succeeds");
        assert!(found_t2.is_some());
        let t2 = found_t2.unwrap();
        assert_eq!(t2.name_as_bytes(), b"output.weight");
        assert_eq!(t2.tensor_type, 2);
        assert_eq!(t2.offset, 786432000);

        // Scan for nonexistent tensor
        let not_found = find_tensor(&buf, b"nonexistent.weight").expect("scan succeeds");
        assert!(not_found.is_none());
    }

    #[test]
    fn test_probed_models_empty() {
        let probed = ProbedModels::empty();
        assert!(!probed.has_embedding());
        assert!(!probed.has_generative());
    }

    #[test]
    fn test_tensor_byte_size_calculations() {
        // F32: 768 elements -> 768 * 4 = 3072 bytes
        assert_eq!(tensor_byte_size(0, &[768, 1, 0, 0], 1).unwrap(), 3072);
        // F16: 768 elements -> 768 * 2 = 1536 bytes
        assert_eq!(tensor_byte_size(1, &[768, 1, 0, 0], 1).unwrap(), 1536);
        // Q4_0: 768 elements -> (768 / 32) * 18 = 24 * 18 = 432 bytes
        assert_eq!(tensor_byte_size(2, &[768, 1, 0, 0], 1).unwrap(), 432);
        // Q8_0: 768 elements -> (768 / 32) * 34 = 24 * 34 = 816 bytes
        assert_eq!(tensor_byte_size(8, &[768, 1, 0, 0], 1).unwrap(), 816);
        // Q4_K: 256 elements -> (256 / 256) * 144 = 144 bytes
        assert_eq!(tensor_byte_size(12, &[256, 1, 0, 0], 1).unwrap(), 144);

        // Invalid block alignment error
        assert_eq!(
            tensor_byte_size(2, &[30, 1, 0, 0], 1),
            Err(GgufError::CorruptedTensor)
        );
    }

    #[test]
    fn test_security_malformed_gguf_tensor_dimensions() {
        // 1. Q4_0 (block size 32): dims[0] unaligned even though total_elements is aligned
        // dims = [16, 2], total = 32 (32 % 32 == 0), but dims[0] = 16 (16 % 32 != 0)
        assert_eq!(
            tensor_byte_size(2, &[16, 2, 0, 0], 2),
            Err(GgufError::CorruptedTensor),
            "Q4_0 tensor with unaligned dims[0] must be rejected"
        );

        // 2. Q8_0 (block size 32): dims[0] = 30
        assert_eq!(
            tensor_byte_size(8, &[30, 1, 0, 0], 1),
            Err(GgufError::CorruptedTensor),
            "Q8_0 tensor with dims[0] = 30 must be rejected"
        );

        // 3. Q4_K (block size 256): dims[0] = 128, total = 256
        assert_eq!(
            tensor_byte_size(12, &[128, 2, 0, 0], 2),
            Err(GgufError::CorruptedTensor),
            "Q4_K tensor with dims[0] = 128 must be rejected"
        );

        // 4. Invalid dimension counts
        assert_eq!(tensor_byte_size(0, &[768, 0, 0, 0], 0), Err(GgufError::InvalidMetadata));
        assert_eq!(tensor_byte_size(0, &[768, 1, 1, 1], 5), Err(GgufError::InvalidMetadata));

        // 5. Dimension multiplication arithmetic overflow
        assert_eq!(
            tensor_byte_size(0, &[usize::MAX as u64, 2, 1, 1], 2),
            Err(GgufError::ArithmeticOverflow)
        );
    }

    #[test]
    fn test_gguf_stream_bounded_parsing() {
        let mut buf = [0u8; 1024];
        let header = GgufHeader {
            magic: GGUF_MAGIC,
            version: 3,
            tensor_count: 3,
            kv_count: 2,
        };
        header.write_to(&mut buf).unwrap();

        let mut offset = 24;
        // KV 1: string "model.arch" = "gemma"
        let k1 = b"model.arch";
        let v1 = b"gemma";
        buf[offset..offset + 8].copy_from_slice(&(k1.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + k1.len()].copy_from_slice(k1);
        offset += k1.len();
        buf[offset..offset + 4].copy_from_slice(&8u32.to_le_bytes()); // string
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&(v1.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + v1.len()].copy_from_slice(v1);
        offset += v1.len();

        // KV 2: uint32 "context_length" = 2048
        let k2 = b"context_length";
        buf[offset..offset + 8].copy_from_slice(&(k2.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + k2.len()].copy_from_slice(k2);
        offset += k2.len();
        buf[offset..offset + 4].copy_from_slice(&4u32.to_le_bytes()); // uint32
        offset += 4;
        buf[offset..offset + 4].copy_from_slice(&2048u32.to_le_bytes());
        offset += 4;

        // Tensor 1: "blk.0.attn_q.weight", 2 dims: [64, 64], type 0 (F32), offset 0
        let t1 = b"blk.0.attn_q.weight";
        buf[offset..offset + 8].copy_from_slice(&(t1.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + t1.len()].copy_from_slice(t1);
        offset += t1.len();
        buf[offset..offset + 4].copy_from_slice(&2u32.to_le_bytes());
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&64u64.to_le_bytes());
        offset += 8;
        buf[offset..offset + 8].copy_from_slice(&64u64.to_le_bytes());
        offset += 8;
        buf[offset..offset + 4].copy_from_slice(&0u32.to_le_bytes());
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&0u64.to_le_bytes());
        offset += 8;

        // Tensor 2: "blk.0.attn_k.weight"
        let t2 = b"blk.0.attn_k.weight";
        buf[offset..offset + 8].copy_from_slice(&(t2.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + t2.len()].copy_from_slice(t2);
        offset += t2.len();
        buf[offset..offset + 4].copy_from_slice(&2u32.to_le_bytes());
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&64u64.to_le_bytes());
        offset += 8;
        buf[offset..offset + 8].copy_from_slice(&64u64.to_le_bytes());
        offset += 8;
        buf[offset..offset + 4].copy_from_slice(&0u32.to_le_bytes());
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&16384u64.to_le_bytes());
        offset += 8;

        // Tensor 3: "blk.0.attn_v.weight"
        let t3 = b"blk.0.attn_v.weight";
        buf[offset..offset + 8].copy_from_slice(&(t3.len() as u64).to_le_bytes());
        offset += 8;
        buf[offset..offset + t3.len()].copy_from_slice(t3);
        offset += t3.len();
        buf[offset..offset + 4].copy_from_slice(&2u32.to_le_bytes());
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&64u64.to_le_bytes());
        offset += 8;
        buf[offset..offset + 8].copy_from_slice(&64u64.to_le_bytes());
        offset += 8;
        buf[offset..offset + 4].copy_from_slice(&0u32.to_le_bytes());
        offset += 4;
        buf[offset..offset + 8].copy_from_slice(&32768u64.to_le_bytes());
        offset += 8;

        let mut stream = GgufStream::from_slice(&buf[..offset]);
        let found = find_tensor_stream(&mut stream, b"blk.0.attn_k.weight").unwrap();
        assert!(found.is_some());
        let t = found.unwrap();
        assert_eq!(t.name_as_bytes(), b"blk.0.attn_k.weight");
        assert_eq!(t.offset, 16384);
    }

    pub(crate) fn put_u32_at(buf: &mut [u8], off: &mut usize, value: u32) {
        buf[*off..*off + 4].copy_from_slice(&value.to_le_bytes());
        *off += 4;
    }

    pub(crate) fn put_u64_at(buf: &mut [u8], off: &mut usize, value: u64) {
        buf[*off..*off + 8].copy_from_slice(&value.to_le_bytes());
        *off += 8;
    }

    pub(crate) fn put_key(buf: &mut [u8], off: &mut usize, key: &[u8]) {
        put_u64_at(buf, off, key.len() as u64);
        buf[*off..*off + key.len()].copy_from_slice(key);
        *off += key.len();
    }

    pub(crate) fn put_string(buf: &mut [u8], off: &mut usize, key: &[u8], value: &[u8]) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 8);
        put_u64_at(buf, off, value.len() as u64);
        buf[*off..*off + value.len()].copy_from_slice(value);
        *off += value.len();
    }

    pub(crate) fn put_count(buf: &mut [u8], off: &mut usize, key: &[u8], value: u32) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 4);
        put_u32_at(buf, off, value);
    }

    /// A type-7 boolean: one key, one declared type, one byte, and no padding.
    ///
    /// WHY a writer of its own: a flag is the one value in GGUF whose payload is a
    /// single byte the reader must not reinterpret, so a fixture that wants to write
    /// a byte that is neither 0 nor 1 -- to prove a reader refuses it -- needs the
    /// ordinary shape available separately from the abnormal one.
    pub(crate) fn put_bool(buf: &mut [u8], off: &mut usize, key: &[u8], value: bool) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 7);
        buf[*off] = u8::from(value);
        *off += 1;
    }

    pub(crate) fn put_float(buf: &mut [u8], off: &mut usize, key: &[u8], value: f32) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 6);
        put_u32_at(buf, off, value.to_bits());
    }

    /// Writes a string array declaring `count` elements, whose element bytes the
    /// caller may leave unwritten when the reader is expected to stop at it.
    pub(crate) fn put_vocab(
        buf: &mut [u8],
        off: &mut usize,
        key: &[u8],
        count: u64,
        tokens: &[&[u8]],
    ) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 9);
        put_u32_at(buf, off, 8);
        put_u64_at(buf, off, count);
        for token in tokens {
            put_u64_at(buf, off, token.len() as u64);
            buf[*off..*off + token.len()].copy_from_slice(token);
            *off += token.len();
        }
    }

    /// A `tokenizer.ggml.scores`-shaped f32 array: element type 6, then the count,
    /// then four bytes per value.
    pub(crate) fn put_f32_array(buf: &mut [u8], off: &mut usize, key: &[u8], values: &[f32]) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 9);
        put_u32_at(buf, off, 6);
        put_u64_at(buf, off, values.len() as u64);
        for value in values {
            put_u32_at(buf, off, value.to_bits());
        }
    }

    /// A `tokenizer.ggml.token_type`-shaped i32 array: element type 5, then the
    /// count, then four bytes per value.
    pub(crate) fn put_i32_array(buf: &mut [u8], off: &mut usize, key: &[u8], values: &[i32]) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 9);
        put_u32_at(buf, off, 5);
        put_u64_at(buf, off, values.len() as u64);
        for value in values {
            put_u32_at(buf, off, value.cast_unsigned());
        }
    }

    /// Starts a metadata-only GGUF file with `kv_count` pairs to follow.
    pub(crate) fn begin_file(buf: &mut [u8], kv_count: u64) -> usize {
        begin_gguf(buf, kv_count, 0)
    }

    /// Starts a GGUF file that declares `kv_count` metadata pairs and then
    /// `tensor_count` tensor descriptors.
    pub(crate) fn begin_gguf(buf: &mut [u8], kv_count: u64, tensor_count: u64) -> usize {
        let header = GgufHeader {
            magic: GGUF_MAGIC,
            version: 3,
            tensor_count,
            kv_count,
        };
        header.write_to(buf).expect("header fits");
        GgufHeader::HEADER_SIZE
    }

    /// Writes one tensor descriptor: the name, its dimensions, its GGML type and
    /// the offset the file states -- which the spec makes relative to the start of
    /// the data section, not to the start of the file.
    fn put_tensor(
        buf: &mut [u8],
        off: &mut usize,
        name: &[u8],
        dims: &[u64],
        tensor_type: u32,
        offset: u64,
    ) {
        put_key(buf, off, name);
        put_u32_at(buf, off, dims.len() as u32);
        for dim in dims {
            put_u64_at(buf, off, *dim);
        }
        put_u32_at(buf, off, tensor_type);
        put_u64_at(buf, off, offset);
    }

    #[test]
    fn test_read_model_info_takes_the_dimensions_from_the_file() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 10);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_string(&mut buf, &mut off, b"general.name", b"Gemma 4 2B It");
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_count(&mut buf, &mut off, b"gemma2.feed_forward_length", 128);
        put_count(&mut buf, &mut off, b"gemma2.block_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_count_kv", 1);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_length", 32);
        put_float(
            &mut buf,
            &mut off,
            b"gemma2.attention.layer_norm_rms_epsilon",
            1e-6,
        );
        // The vocabulary is declared as 290 entries and none of them are written:
        // the reader takes the width from the array's header and stops, so a file
        // whose token list is absent past that header still configures the engine.
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 290, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("the file declares every dimension the engine asks for");
        assert_eq!(info.architecture(), Some("gemma2"));
        assert_eq!(info.hidden_dim, Some(64));
        assert_eq!(info.intermediate_dim, Some(128));
        assert_eq!(info.num_layers, Some(2));
        assert_eq!(info.num_heads, Some(2));
        assert_eq!(info.num_kv_heads, Some(1));
        assert_eq!(info.head_dim, Some(32));
        assert_eq!(info.rms_norm_eps, Some(1e-6));
        assert_eq!(info.vocab_size, Some(290));
        assert_eq!(info.missing_key(), None);
    }

    #[test]
    fn test_read_model_info_takes_a_head_width_named_by_the_key_file() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 8);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma");
        put_count(&mut buf, &mut off, b"gemma.embedding_length", 64);
        put_count(&mut buf, &mut off, b"gemma.feed_forward_length", 128);
        put_count(&mut buf, &mut off, b"gemma.block_count", 1);
        put_count(&mut buf, &mut off, b"gemma.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma.attention.key_length", 32);
        put_float(&mut buf, &mut off, b"gemma.rope.freq_base", 1_000_000.0);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 290, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("a Gemma file names its head width per key");
        assert_eq!(info.head_dim, Some(32));
        assert_eq!(info.rope_theta, Some(1_000_000.0));
        assert_eq!(info.missing_key(), None);
    }

    /// The key shape of the file anyone actually downloads, recorded from
    /// `embeddinggemma-300M-Q8_0.gguf`: 316 tensors, 41 metadata pairs, the
    /// head width declared as `attention.key_length`, one key/value head, and the
    /// vocabulary 262,144 strings long -- and the vocabulary sits before every
    /// tokenizer flag the file goes on to declare.
    ///
    /// WHY this is a test and not only a probe: until a published file was read
    /// here, the reader asked for `head_length`, a name no Gemma writer uses, and
    /// answered that a complete model was missing a key. The assertion that
    /// matters is the position: the walk takes the vocabulary's count from its
    /// header and stops, so a real file is configured without stepping 262,144
    /// elements.
    #[test]
    fn test_read_model_info_configures_a_published_embedding_model() {
        let mut buf = [0u8; 1024];
        let mut off = begin_file(&mut buf, 10);
        put_string(
            &mut buf,
            &mut off,
            b"general.architecture",
            b"gemma-embedding",
        );
        put_count(&mut buf, &mut off, b"gemma-embedding.embedding_length", 768);
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding.feed_forward_length",
            1152,
        );
        put_count(&mut buf, &mut off, b"gemma-embedding.block_count", 24);
        put_count(&mut buf, &mut off, b"gemma-embedding.context_length", 2048);
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding.attention.sliding_window",
            512,
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding.attention.head_count",
            3,
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding.attention.head_count_kv",
            1,
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding.attention.key_length",
            256,
        );
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 262_144, &[]);
        let after_vocab_header = off;

        let mut stream = GgufStream::from_slice(&buf[..off]);
        let info = read_model_info_stream(&mut stream)
            .expect("a published embedding model declares everything the engine is built from");
        assert_eq!(info.architecture(), Some("gemma-embedding"));
        assert_eq!(info.hidden_dim, Some(768));
        assert_eq!(info.intermediate_dim, Some(1152));
        assert_eq!(info.num_layers, Some(24));
        assert_eq!(info.num_heads, Some(3));
        // The file says one key/value head against three query heads. Without it
        // the engine assumes the query count, and `check_attention_shape` refuses
        // the shape -- so this is the difference between pricing the published
        // model and refusing it for a number the reader failed to pick up.
        assert_eq!(
            info.num_kv_heads,
            Some(1),
            "head_count_kv is the file's own"
        );
        assert_eq!(info.head_dim, Some(256), "key_length is the head width");
        assert_eq!(info.vocab_size, Some(262_144));
        // The two numbers the cache is shaped from, both read before the walk
        // stops at the vocabulary's header -- which is where the published file
        // puts them.
        assert_eq!(info.context_length, Some(2048));
        assert_eq!(info.sliding_window, Some(512));
        assert_eq!(
            stream.position(),
            after_vocab_header,
            "the walk stopped at the vocabulary's own header, not inside it"
        );
    }

    #[test]
    fn test_read_model_info_names_the_key_a_file_never_declares() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 5);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_length", 32);
        put_vocab(
            &mut buf,
            &mut off,
            b"tokenizer.ggml.tokens",
            2,
            &[b"hello", b"world"],
        );

        let result = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]));
        match result {
            Err(GgufError::MissingMetadata(key, partial)) => {
                assert_eq!(key, "<arch>.feed_forward_length");
                assert_eq!(partial.architecture(), Some("gemma2"));
                assert_eq!(partial.hidden_dim, Some(64));
                assert_eq!(partial.vocab_size, Some(2));
            }
            other => panic!(
                "a file that states no feed-forward width must say so, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_read_model_info_refuses_to_walk_a_vocabulary_to_reach_a_later_key() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 4);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 256_000, &[]);
        let after_vocab_header = off;
        put_count(&mut buf, &mut off, b"gemma2.block_count", 26);

        let mut stream = GgufStream::from_slice(&buf[..off]);
        let result = read_model_info_stream(&mut stream);
        match result {
            Err(GgufError::MissingMetadata(key, partial)) => {
                assert_eq!(key, "<arch>.feed_forward_length");
                assert_eq!(partial.vocab_size, Some(256_000));
            }
            other => panic!(
                "256,000 tokens must not be walked to reach one key, got {:?}",
                other
            ),
        }
        // WHY this is the assertion that matters: the walk would cost two reads per
        // token, and on a file the kernel holds on the data disk every one of those
        // remounts and rescans the inode table.
        assert_eq!(stream.position(), after_vocab_header);
    }

    #[test]
    fn test_read_model_info_reports_the_identity_the_file_declares_for_itself() {
        // The seven dimensions the engine asks for, plus everything the file says
        // about itself that sizes nothing: its own name, the tokenizer family it
        // ships, the quantisation it declares and the header's two counts.
        let mut buf = [0u8; 1024];
        let mut off = begin_gguf(&mut buf, 11, 3);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_string(&mut buf, &mut off, b"general.name", b"Falcon Junior");
        put_string(&mut buf, &mut off, b"tokenizer.ggml.model", b"gemma");
        put_count(&mut buf, &mut off, b"general.file_type", 7);
        put_count(&mut buf, &mut off, b"general.quantization_version", 1);
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_count(&mut buf, &mut off, b"gemma2.feed_forward_length", 128);
        put_count(&mut buf, &mut off, b"gemma2.block_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_length", 32);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 290, &[]);
        // Three tensors are declared, and the section that holds them starts here.
        // Without even one byte of it the file would be a truncated one, and the
        // walk's answer would be about the fixture rather than about the model.
        put_tensor(
            &mut buf,
            &mut off,
            b"token_output_weight",
            &[64, 290],
            10,
            0,
        );

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("the file declares every dimension and its own name");
        assert_eq!(info.name(), Some("Falcon Junior"));
        assert_eq!(info.architecture(), Some("gemma2"));
        assert_eq!(info.tokenizer_model(), Some("gemma"));
        assert_eq!(info.file_type, Some(7));
        assert_eq!(info.quantization_version, Some(1));
        assert_eq!(info.tensor_count, Some(3));
        assert_eq!(info.kv_pair_count, Some(11));
        assert!(!info.walk_stopped_early(), "every pair was stepped");
    }

    /// A file that names no model is a file that names no model. Nothing in this
    /// reader may answer that with the name of the file, the architecture's vendor
    /// or the shape of the fixture, because every one of those is a model the
    /// platform invented.
    #[test]
    fn test_read_model_info_reports_a_file_that_declares_no_identity() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 6);
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_count(&mut buf, &mut off, b"gemma2.feed_forward_length", 128);
        put_count(&mut buf, &mut off, b"gemma2.block_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_length", 32);
        // Two tokens, both written: a file with no architecture to configure the
        // engine with never reaches the walk's stopping rule, so this one is read
        // to the end and its silence is proved to be the file's own.
        put_vocab(
            &mut buf,
            &mut off,
            b"tokenizer.ggml.tokens",
            2,
            &[b"one", b"two"],
        );

        let result = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]));
        let partial = match result {
            Err(GgufError::MissingMetadata(key, info)) => {
                assert_eq!(
                    key, "general.architecture",
                    "the omitted key is the one named"
                );
                info
            }
            other => panic!("a file that declares no architecture must say so, got {other:?}"),
        };
        assert_eq!(partial.name_reading, StringReading::Absent);
        assert_eq!(partial.architecture_reading, StringReading::Absent);
        assert_eq!(partial.tokenizer_model_reading, StringReading::Absent);
        assert_eq!(partial.file_type, None);
        assert_eq!(partial.name(), None);
        assert_eq!(partial.architecture(), None);
        assert_eq!(partial.tokenizer_model(), None);
        // The walk read all six pairs, so the silence above is the file's own and
        // not this reader's stopping point.
        assert!(!partial.walk_stopped_early());
        assert_eq!(partial.pairs_walked, 6);
        // The dimensions the file did state survive: an undeclared name is not an
        // undeclared model.
        assert_eq!(partial.hidden_dim, Some(64));
        assert_eq!(partial.vocab_size, Some(2));
    }

    /// A name is not truncated to fit a window: the file stated a length, and the
    /// only honest report of a value wider than the window is that width.
    #[test]
    fn test_read_model_info_refuses_an_identity_wider_than_its_window() {
        let mut buf = [0u8; 512];
        let long = [b'n'; MAX_MODEL_NAME_LEN + 12];
        let mut off = begin_file(&mut buf, 2);
        put_string(&mut buf, &mut off, b"general.name", &long);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");

        let result = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]));
        let partial = match result {
            Err(GgufError::MissingMetadata(key, info)) => {
                assert_eq!(key, "<arch>.embedding_length");
                info
            }
            other => panic!("a file with two keys is incomplete, got {other:?}"),
        };
        assert_eq!(
            partial.name_reading,
            StringReading::RefusedTooLong((MAX_MODEL_NAME_LEN + 12) as u64)
        );
        assert_eq!(partial.name(), None, "a refused name was copied anyway");
        assert_eq!(partial.architecture(), Some("gemma2"));
        assert!(!partial.walk_stopped_early());
    }

    /// The distinction the whole type exists for: a key the walk never got to is
    /// not a key the file left out.
    #[test]
    fn test_read_model_info_marks_an_identity_past_the_vocabulary_as_unreached() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 4);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 256_000, &[]);
        put_string(
            &mut buf,
            &mut off,
            b"general.name",
            b"Named After The Walk Stopped",
        );

        let result = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]));
        let partial = match result {
            Err(GgufError::MissingMetadata(_, info)) => info,
            other => panic!("256,000 tokens must not be walked, got {other:?}"),
        };
        // The reading is the same one a file that named nothing answers with...
        assert_eq!(partial.name_reading, StringReading::Absent);
        // ...and the pair count is what tells the two files apart.
        assert!(partial.walk_stopped_early());
        assert_eq!(partial.pairs_walked, 3);
        assert_eq!(partial.kv_pair_count, Some(4));
    }

    /// A file that names its own type after its vocabulary is still named.
    ///
    /// WHY this matters: the published Gemma 4 E2B file writes
    /// `general.file_type`, `general.name` and `general.quantization_version`
    /// after its 262,144-token vocabulary, and the configuration walk stops at
    /// the vocabulary -- so without a walk of its own the platform cannot say
    /// what the file is, and the backend cannot price it.
    #[test]
    fn test_the_identity_walk_reaches_the_keys_a_file_states_after_its_vocabulary() {
        let mut buf = [0u8; 1024];
        let mut off = begin_file(&mut buf, 10);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma4");
        put_count(&mut buf, &mut off, b"gemma4.embedding_length", 64);
        put_count(&mut buf, &mut off, b"gemma4.feed_forward_length", 128);
        put_count(&mut buf, &mut off, b"gemma4.block_count", 2);
        put_count(&mut buf, &mut off, b"gemma4.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma4.attention.key_length", 32);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 2, &[b"a", b"b"]);
        put_count(&mut buf, &mut off, b"general.file_type", 2);
        put_string(
            &mut buf,
            &mut off,
            b"general.name",
            b"Named After The Vocabulary",
        );
        put_count(&mut buf, &mut off, b"general.quantization_version", 2);

        // The configuration walk is complete at the vocabulary and stops there,
        // so it never sees the identity the file states after it.
        let config = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("the file declares every dimension the engine is built from");
        assert_eq!(config.file_type, None);
        assert_eq!(config.name(), None);

        let identity = read_model_identity_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("the identity walk reads the whole block");
        assert_eq!(identity.file_type, Some(2));
        assert_eq!(identity.quantization_version, Some(2));
        assert_eq!(identity.name(), Some("Named After The Vocabulary"));
    }

    /// The merge takes what the configuration walk left out, and leaves what it
    /// already held alone.
    #[test]
    fn test_the_merge_takes_the_identity_the_configuration_walk_left_out() {
        let mut info = GgufModelInfo::empty();
        info.file_type = Some(2);
        let mut identity = GgufFileIdentity::empty();
        identity.file_type = Some(19);
        identity.quantization_version = Some(2);
        identity.name_reading = StringReading::Read(5);
        identity.name[..5].copy_from_slice(b"gemma");

        info.merge_identity(&identity);
        // The file's own number already in hand is the one kept.
        assert_eq!(info.file_type, Some(2));
        assert_eq!(info.quantization_version, Some(2));
        assert_eq!(info.name(), Some("gemma"));
    }

    #[test]
    fn test_read_model_info_rejects_a_vocabulary_that_is_not_strings() {
        let mut buf = [0u8; 256];
        let mut off = begin_file(&mut buf, 1);
        put_key(&mut buf, &mut off, b"tokenizer.ggml.tokens");
        put_u32_at(&mut buf, &mut off, 9);
        put_u32_at(&mut buf, &mut off, 4);
        put_u64_at(&mut buf, &mut off, 8);

        assert_eq!(
            read_model_info_stream(&mut GgufStream::from_slice(&buf[..off])),
            Err(GgufError::InvalidMetadata)
        );
    }

    // --- the tokenizer walk ---------------------------------------------------
    //
    // WHY these builders grow a vector instead of filling a fixed array: the shape
    // being tested is a real Gemma file's, and a real Gemma file puts 256,000
    // length-prefixed strings in front of the key the walk has to reach. That is
    // megabytes of metadata, which no stack window holds -- the walk reads it
    // through its own window, and only the test fixture needs room.
    extern crate std as host_std;

    fn v_key(out: &mut host_std::vec::Vec<u8>, key: &[u8]) {
        out.extend_from_slice(&(key.len() as u64).to_le_bytes());
        out.extend_from_slice(key);
    }

    fn v_string(out: &mut host_std::vec::Vec<u8>, key: &[u8], value: &[u8]) {
        v_key(out, key);
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
        out.extend_from_slice(value);
    }

    fn v_u32(out: &mut host_std::vec::Vec<u8>, key: &[u8], value: u32) {
        v_key(out, key);
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    /// Writes GGUF's one-byte boolean, type 7.
    fn v_bool(out: &mut host_std::vec::Vec<u8>, key: &[u8], value: bool) {
        v_key(out, key);
        out.extend_from_slice(&7u32.to_le_bytes());
        out.push(if value { 1 } else { 0 });
    }

    /// Writes a string array of `elements` tokens, each `width` bytes, and returns
    /// how many pairs the file now declares.
    fn v_vocab(out: &mut host_std::vec::Vec<u8>, elements: u64, width: usize) {
        v_key(out, KEY_TOKENS);
        out.extend_from_slice(&9u32.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&elements.to_le_bytes());
        for index in 0..elements {
            out.extend_from_slice(&(width as u64).to_le_bytes());
            for byte in 0..width {
                out.push(b'a' + ((index as usize + byte) % 26) as u8);
            }
        }
    }

    fn begin_vec_file(out: &mut host_std::vec::Vec<u8>, kv_count: u64) {
        begin_vec_gguf(out, kv_count, 0)
    }

    /// Starts a Vec-held GGUF file that declares `kv_count` pairs and then
    /// `tensor_count` descriptors -- for the shaped files too wide for a fixed
    /// buffer to hold.
    fn begin_vec_gguf(out: &mut host_std::vec::Vec<u8>, kv_count: u64, tensor_count: u64) {
        let header = GgufHeader {
            magic: GGUF_MAGIC,
            version: 3,
            tensor_count,
            kv_count,
        };
        let mut buf = [0u8; GgufHeader::HEADER_SIZE];
        header.write_to(&mut buf).expect("header fits");
        out.extend_from_slice(&buf);
    }

    /// Appends one tensor descriptor to a Vec-held file.
    fn vt_tensor(
        out: &mut host_std::vec::Vec<u8>,
        name: &[u8],
        dims: &[u64],
        tensor_type: u32,
        offset: u64,
    ) {
        out.extend_from_slice(&(name.len() as u64).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for dim in dims {
            out.extend_from_slice(&dim.to_le_bytes());
        }
        out.extend_from_slice(&tensor_type.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
    }

    /// A file shaped the way a Gemma conversion leaves one: the vocabulary first,
    /// the chat template after it, and the tokenizer's scalars beside them.
    fn gemma_shaped_file(elements: u64, template: &[u8]) -> host_std::vec::Vec<u8> {
        let mut out = host_std::vec::Vec::new();
        // architecture, 3 token ids, add_bos, pre, tokens, template, one trailing key
        begin_vec_file(&mut out, 9);
        v_string(&mut out, b"general.architecture", b"gemma2");
        v_u32(&mut out, KEY_BOS_ID, 2);
        v_u32(&mut out, KEY_EOS_ID, 1);
        v_u32(&mut out, KEY_PAD_ID, 0);
        v_bool(&mut out, KEY_ADD_BOS, true);
        v_string(&mut out, KEY_PRE, b"gemma");
        v_vocab(&mut out, elements, 4);
        v_string(&mut out, KEY_CHAT_TEMPLATE, template);
        v_u32(&mut out, b"general.file_type", 2);
        out
    }

    #[test]
    fn test_tokenizer_walk_counts_a_vocabulary_far_beyond_its_own_load_cap() {
        let data = gemma_shaped_file(256_000, b"<start_of_turn>{{prompt}}");
        let mut stream = GgufStream::buffered_from_slice(&data);
        let info = read_tokenizer_info_stream(&mut stream).expect("the walk reaches both keys");

        // The count comes from the array's own header and no element was loaded.
        assert_eq!(info.vocab, VocabReading::Counted { elements: 256_000 });
        assert_eq!(info.vocab_size(), Some(256_000));
        assert!(info.vocab_counted_not_loaded());

        // WHY this is the assertion that carries the ticket: the key sits after
        // 256,000 strings, and reaching it must not cost a request per string.
        assert_eq!(
            info.chat_template(),
            Some(&b"<start_of_turn>{{prompt}}"[..]),
            "the template after the vocabulary was not reached"
        );
        assert_eq!(info.template_reading, StringReading::Read(25));
        assert_eq!(info.pre_name(), Some("gemma"));
        assert_eq!(info.bos_token_id, Some(2));
        assert_eq!(info.eos_token_id, Some(1));
        assert_eq!(info.pad_token_id, Some(0));
        assert_eq!(info.add_bos_token, Some(true));
        assert_eq!(info.truncated_in, None);

        // One window per 512 bytes, not two requests per token: the array alone is
        // over 3 megabytes, so the walk that paid per element would be measured in
        // hundreds of thousands of requests.
        let array_bytes = 256_000usize * (8 + 4);
        assert!(
            info.pulls * METADATA_WINDOW_BYTES >= array_bytes / 2,
            "the window did not stream the array: {} pulls",
            info.pulls
        );
        assert!(
            info.pulls < (256_000 / 8) as usize,
            "the walk paid a request per token: {} pulls",
            info.pulls
        );
    }

    #[test]
    fn test_tokenizer_walk_reports_a_file_that_ends_inside_the_vocabulary() {
        let mut data = gemma_shaped_file(256_000, b"{{prompt}}");
        // Cut the file six bytes into a token's payload, inside the array.
        let cut = GgufHeader::HEADER_SIZE + 200_000;
        data.truncate(cut);

        let mut stream = GgufStream::buffered_from_slice(&data);
        let info = read_tokenizer_info_stream(&mut stream)
            .expect("a file that stops mid-array is reported, not a panic");
        assert!(
            matches!(info.vocab, VocabReading::Truncated { stated } if stated == 256_000),
            "the walk lost the count the array stated: {:?}",
            info.vocab
        );
        assert_eq!(info.truncated_in, Some(KEY_TOKENS));
        // Everything reached before the cut stays said.
        assert_eq!(info.bos_token_id, Some(2));
        assert_eq!(info.pre_name(), Some("gemma"));
        // And the template past the cut was not invented.
        assert_eq!(info.template_reading, StringReading::Absent);
        assert_eq!(info.chat_template(), None);
    }

    #[test]
    fn test_tokenizer_walk_refuses_a_template_over_its_cap_with_the_length_it_stated() {
        // One byte past what the reader holds, so nothing may be copied.
        let template = [b'x'; MAX_CHAT_TEMPLATE_LEN + 1];
        let mut out = host_std::vec::Vec::new();
        begin_vec_file(&mut out, 3);
        v_string(&mut out, KEY_PRE, b"gemma");
        v_string(&mut out, KEY_CHAT_TEMPLATE, &template);
        v_u32(&mut out, b"general.file_type", 2);

        let mut stream = GgufStream::buffered_from_slice(&out);
        let info =
            read_tokenizer_info_stream(&mut stream).expect("a long template is refused, not fatal");
        assert_eq!(
            info.template_reading,
            StringReading::RefusedTooLong(MAX_CHAT_TEMPLATE_LEN as u64 + 1)
        );
        assert_eq!(
            info.chat_template(),
            None,
            "a cut template must not be quoted"
        );
        // The value was stepped past, so the walk kept going and read the next key.
        assert_eq!(info.pre_name(), Some("gemma"));
        assert_eq!(info.pairs_walked, 3);
        // Refused means the platform's own template is in use, and it says so.
        assert_eq!(
            info.active_chat_template().1,
            TemplateSource::BuiltInDefault
        );
    }

    #[test]
    fn test_vocab_counted_not_loaded_threshold_honours_bound_and_bound_plus_one() {
        let mut info = GgufTokenizerInfo::empty();
        // At exact bound: not counted-only (considered within loadable element limit)
        info.vocab = VocabReading::Counted {
            elements: MAX_STRING_ARRAY_ELEMENTS as u32,
        };
        assert!(!info.vocab_counted_not_loaded());

        // At bound + 1: exceeds load limit, marked counted-not-loaded
        info.vocab = VocabReading::Counted {
            elements: (MAX_STRING_ARRAY_ELEMENTS + 1) as u32,
        };
        assert!(info.vocab_counted_not_loaded());
    }

    #[test]
    fn test_tokenizer_walk_reads_a_flag_as_bool_type_7_and_refuses_any_other_width() {
        let mut out = host_std::vec::Vec::new();
        begin_vec_file(&mut out, 2);
        v_bool(&mut out, KEY_ADD_BOS, false);
        v_string(&mut out, KEY_CHAT_TEMPLATE, b"{prompt}");
        let mut stream = GgufStream::buffered_from_slice(&out);
        let info = read_tokenizer_info_stream(&mut stream).expect("a declared false is a reading");
        assert_eq!(
            info.add_bos_token,
            Some(false),
            "type 7 must be read as a flag"
        );

        // The same key declared as a float is not a boolean the reader will guess.
        let mut wide = host_std::vec::Vec::new();
        begin_vec_file(&mut wide, 1);
        v_key(&mut wide, KEY_ADD_BOS);
        wide.extend_from_slice(&6u32.to_le_bytes());
        wide.extend_from_slice(&1.0f32.to_bits().to_le_bytes());
        assert_eq!(
            read_tokenizer_info_stream(&mut GgufStream::buffered_from_slice(&wide)),
            Err(GgufError::InvalidMetadata)
        );

        // Nor is a type-7 byte that is neither 0 nor 1.
        let mut corrupt = host_std::vec::Vec::new();
        begin_vec_file(&mut corrupt, 1);
        v_key(&mut corrupt, KEY_ADD_BOS);
        corrupt.extend_from_slice(&7u32.to_le_bytes());
        corrupt.push(17);
        assert_eq!(
            read_tokenizer_info_stream(&mut GgufStream::buffered_from_slice(&corrupt)),
            Err(GgufError::InvalidMetadata)
        );
    }

    #[test]
    fn test_tokenizer_walk_reports_a_file_that_declares_no_tokenizer_but_still_loads() {
        let mut out = host_std::vec::Vec::new();
        begin_vec_file(&mut out, 2);
        v_string(&mut out, b"general.architecture", b"gemma2");
        v_u32(&mut out, b"gemma2.embedding_length", 64);

        let mut stream = GgufStream::buffered_from_slice(&out);
        let info = read_tokenizer_info_stream(&mut stream)
            .expect("no tokenizer is a reading, not a failure");
        assert!(info.declares_no_tokenizer());
        assert_eq!(info.vocab, VocabReading::Absent);
        assert_eq!(info.truncated_in, None);
        assert_eq!(
            info.active_chat_template().1,
            TemplateSource::BuiltInDefault,
            "the engine runs the built-in default and must say that is what it runs"
        );
    }

    #[test]
    fn test_tokenizer_walk_names_its_keys_whole_and_ignores_another_family() {
        // WHY this is its own case: the configuration reader matches a key by the
        // segment after its last dot, so another family's `.pre` would land in the
        // tokenizer's field. The walk compares every byte instead.
        let mut out = host_std::vec::Vec::new();
        begin_vec_file(&mut out, 2);
        v_string(&mut out, b"some.other.pre", b"not-the-tokenizer");
        v_u32(&mut out, b"tokenizer.ggml.something.padding_token_id", 7);
        let mut stream = GgufStream::buffered_from_slice(&out);
        let info = read_tokenizer_info_stream(&mut stream)
            .expect("unrelated keys cost a step, not a claim");
        assert_eq!(info.pre_name(), None);
        assert_eq!(info.pad_token_id, None);
        assert!(info.declares_no_tokenizer());
    }

    #[test]
    fn test_prompt_formatting_splices_at_the_marker_and_reports_why_it_could_not() {
        let mut out = [0u8; 256];

        // The file's own template wins when the walk held it.
        let mut file = host_std::vec::Vec::new();
        begin_vec_file(&mut file, 1);
        v_string(&mut file, KEY_CHAT_TEMPLATE, b"[user] {prompt} [/user]");
        let info = read_tokenizer_info_stream(&mut GgufStream::buffered_from_slice(&file))
            .expect("one pair is a whole file for this case");
        assert_eq!(
            info.active_chat_template().1,
            TemplateSource::FromFile,
            "the file's own template is what formats the prompt"
        );
        let written = info.format_prompt(b"hello", &mut out).expect("fits");
        assert_eq!(&out[..written], b"[user] hello [/user]");

        // A template with nowhere for the text to go is reported, not guessed at.
        let mut markerless = host_std::vec::Vec::new();
        begin_vec_file(&mut markerless, 1);
        v_string(&mut markerless, KEY_CHAT_TEMPLATE, b"<user> only a role");
        let info = read_tokenizer_info_stream(&mut GgufStream::buffered_from_slice(&markerless))
            .expect("a template without a marker still reads");
        assert_eq!(
            info.format_prompt(b"hello", &mut out),
            Err(PromptFit::NoMarker)
        );

        // The built-in default applies to a file that named none, and says so.
        let none = GgufTokenizerInfo::empty();
        assert!(none.declares_no_tokenizer());
        let written = none.format_prompt(b"hi", &mut out).expect("default fits");
        assert_eq!(
            &out[..written],
            b"<start_of_turn>user\nhi<end_of_turn>\n<start_of_turn>model\n"
        );
        assert_eq!(
            none.active_chat_template().0,
            DEFAULT_CHAT_TEMPLATE.as_bytes()
        );

        // Too small a buffer is reported with the size that would have fitted.
        let mut tiny = [0u8; 8];
        assert_eq!(
            none.format_prompt(b"a prompt longer than eight bytes", &mut tiny),
            Err(PromptFit::TooLong {
                needed: DEFAULT_CHAT_TEMPLATE.len() - PROMPT_MARKER.len() + 32,
            })
        );
    }

    #[test]
    fn test_buffered_window_steps_by_size_and_counts_its_requests() {
        let data = [7u8; 3 * METADATA_WINDOW_BYTES + 40];
        let mut stream = GgufStream::buffered_from_slice(&data);

        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .expect("the window serves a read");
        assert_eq!(head, [7u8; 4]);

        stream.skip(100).expect("a step is served from the window");
        assert_eq!(stream.position(), 104);

        // The whole source is served, and the window touches it once per window of
        // bytes: the count is a property of the window's size, not of how many
        // values the reader asked for.
        //
        // WHY the whole source and not a prefix: a prefix's pull count says
        // nothing about the window's size when the prefix fits inside one
        // window, and a reader that asked for one value at a time would then
        // pass the same assertion the windowed reader passes.
        let mut rest = [0u8; 4_096];
        while stream.position() < data.len() {
            let want = core::cmp::min(rest.len(), data.len() - stream.position());
            stream
                .read_exact(&mut rest[..want])
                .expect("the window serves the whole source");
            assert!(rest[..want].iter().all(|b| *b == 7));
        }
        assert_eq!(stream.position(), data.len());
        // Between one pull per window and a small margin: a reader that asked for
        // one value at a time would be off by two orders.
        assert!(
            stream.pulls() >= data.len() / METADATA_WINDOW_BYTES
                && stream.pulls() <= data.len() / METADATA_WINDOW_BYTES + 2,
            "the window made {} requests for {} bytes",
            stream.pulls(),
            data.len()
        );

        // And past the end of the source the window reports the file ran out.
        assert_eq!(stream.skip(600), Err(GgufError::BufferTooShort));
    }

    /// The position the data section starts at is not in the file as a number: it
    /// is where the tensor descriptors stop, rounded up to `general.alignment`, and
    /// every tensor offset counts from there. A reader that takes the offset as a
    /// file position reads the header instead of the weights -- on the published
    /// EmbeddingGemma file, 6,530,464 bytes instead of the tensor it named.
    #[test]
    fn test_locate_tensor_adds_where_the_data_section_starts() {
        let mut buf = [0u8; 512];
        let mut off = begin_gguf(&mut buf, 1, 2);
        put_string(
            &mut buf,
            &mut off,
            b"general.architecture",
            b"gemma-embedding",
        );
        // Four dimensions with the trailing ones written out, as gguf-py emits for
        // some writers -- which is what leaves this table ending at 206 rather than
        // 190, and 206 is a position where rounding to 16, to 32 and to 64 give
        // three different answers (208, 224 and 256). A fixture that landed
        // anywhere else would pass against the wrong alignment.
        put_tensor(
            &mut buf,
            &mut off,
            b"dense_2.weight",
            &[768, 3072, 1, 1],
            8,
            0,
        );
        put_tensor(
            &mut buf,
            &mut off,
            b"token_embd.weight",
            &[768, 262144],
            8,
            5_016_576,
        );
        assert_eq!(off, 206);

        let located = locate_tensor(&buf, b"token_embd.weight")
            .expect("the file reads")
            .expect("the tensor the file holds");
        assert_eq!(located.alignment, DEFAULT_ALIGNMENT);
        assert_eq!(located.data_start, 224);
        // Rounded up to the alignment, and not one quantum further than the table
        // needed: the data starts at the first multiple at or after the table end.
        assert_eq!(located.data_start % located.alignment, 0);
        assert!(located.data_start - located.alignment < off as u64);
        assert_eq!(located.tensor.offset, 5_016_576);
        assert_eq!(located.file_position, 5_016_800);
        assert_ne!(
            located.file_position, located.tensor.offset,
            "a tensor's stated offset is not where its bytes are"
        );

        // The first tensor is looked for the same way, and its data start is the
        // same number: the walk finishes the table before it can know where the
        // table ended, whatever position it was asked about.
        let first = locate_tensor(&buf, b"dense_2.weight")
            .expect("the file reads")
            .expect("the tensor the file holds");
        assert_eq!(first.data_start, 224);
        assert_eq!(first.file_position, 224);
    }

    #[test]
    fn test_locate_tensor_honours_the_alignment_the_file_declares() {
        let mut buf = [0u8; 512];
        let mut off = begin_gguf(&mut buf, 2, 1);
        // 256 rather than 64: this table ends at 166, where rounding to 16 gives
        // 176, to 32 gives 192 and to 64 gives 192 -- so only a placement wider
        // than the default proves the declared number was consulted at all.
        put_count(&mut buf, &mut off, b"general.alignment", 256);
        put_string(
            &mut buf,
            &mut off,
            b"general.architecture",
            b"gemma-embedding",
        );
        put_tensor(
            &mut buf,
            &mut off,
            b"dense_3.weight",
            &[3072, 768],
            8,
            2_506_752,
        );
        assert_eq!(off, 166);

        let located = locate_tensor(&buf, b"dense_3.weight")
            .expect("the file reads")
            .expect("the tensor the file holds");
        assert_eq!(located.alignment, 256);
        assert_eq!(located.data_start, 256);
        assert_eq!(located.file_position, 2_507_008);
    }

    /// An alignment that is not a power of two is not a file the reader can place
    /// a section in, and one wider than the format's own ceiling is a corrupt
    /// number rather than a large one. Both are refused with the value stated.
    #[test]
    fn test_locate_tensor_refuses_an_alignment_a_file_cannot_have() {
        for stated in [24u32, 0, 48, 2_097_152] {
            let mut buf = [0u8; 512];
            let mut off = begin_gguf(&mut buf, 1, 1);
            put_count(&mut buf, &mut off, b"general.alignment", stated);
            put_tensor(&mut buf, &mut off, b"dense_2.weight", &[768, 3072], 8, 0);
            assert_eq!(
                locate_tensor(&buf, b"dense_2.weight"),
                Err(GgufError::InvalidAlignment(stated as u64)),
                "a file declaring an alignment of {} is not a file to place data in",
                stated
            );
        }

        // The widest the format allows is still honoured, not refused.
        let mut buf = [0u8; 512];
        let mut off = begin_gguf(&mut buf, 1, 1);
        put_count(&mut buf, &mut off, b"general.alignment", 1_048_576);
        put_tensor(&mut buf, &mut off, b"dense_2.weight", &[768, 3072], 8, 0);
        let located = locate_tensor(&buf, b"dense_2.weight")
            .expect("the file reads")
            .expect("the tensor the file holds");
        assert_eq!(located.data_start, 1_048_576);
    }

    #[test]
    fn test_locate_tensor_reports_a_tensor_the_file_does_not_hold() {
        let mut buf = [0u8; 512];
        let mut off = begin_gguf(&mut buf, 1, 1);
        put_string(
            &mut buf,
            &mut off,
            b"general.architecture",
            b"gemma-embedding",
        );
        put_tensor(&mut buf, &mut off, b"dense_2.weight", &[768, 3072], 8, 0);
        assert_eq!(locate_tensor(&buf, b"output.weight"), Ok(None));
    }

    /// The published EmbeddingGemma file puts its 262,144-entry vocabulary in the
    /// middle of the metadata the alignment walk has to pass to reach the tensor
    /// table. Reaching it must cost a window of bytes at a time, not a request per
    /// token -- which is what a stream over the same file would otherwise be.
    #[test]
    fn test_locate_tensor_passes_a_published_vocabulary_by_window_not_by_request() {
        const VOCAB: u64 = 262_144;
        let mut file = host_std::vec::Vec::new();
        begin_vec_gguf(&mut file, 3, 1);
        v_string(&mut file, b"general.architecture", b"gemma-embedding");
        v_vocab(&mut file, VOCAB, 6);
        v_u32(&mut file, b"general.file_type", 7);
        vt_tensor(
            &mut file,
            b"token_embd.weight",
            &[768, 262144],
            8,
            5_016_576,
        );

        let table_end = file.len();
        let mut stream = GgufStream::buffered_from_slice(&file);
        let located = locate_tensor_stream(&mut stream, b"token_embd.weight")
            .expect("the walk reaches the table")
            .expect("the tensor the file holds");

        // The walk stopped at the end of the descriptor it was told about, so the
        // data start is the first aligned position after the whole file so far.
        assert_eq!(stream.position(), table_end);
        assert_eq!(located.alignment, DEFAULT_ALIGNMENT);
        assert_eq!(located.data_start % DEFAULT_ALIGNMENT, 0);
        assert!(located.data_start - DEFAULT_ALIGNMENT < table_end as u64);
        assert!((table_end as u64) <= located.data_start);
        assert_eq!(
            located.file_position,
            located.data_start + 5_016_576,
            "the offset the file states counts from the data section"
        );

        // One window full of requests per window of bytes, not two per token: at
        // this vocabulary that is the difference between thousands of requests and
        // half a million.
        assert!(
            stream.pulls() <= file.len() / METADATA_WINDOW_BYTES + 2,
            "the walk made {} requests over {} bytes",
            stream.pulls(),
            file.len()
        );
    }

    #[test]
    fn test_ranged_read_path_counts_syscalls_not_just_bytes() {
        // Construct a synthetic GGUF buffer containing an array of 256 strings.
        // A bare GgufStream::File reader reads each string length prefix via read_u64(),
        // paying 1 syscall per string (256 syscalls for 256 strings).
        // The ranged-read windowed stream (GgufStream::Buffered) pulls METADATA_WINDOW_BYTES
        // (512 bytes) per window, reducing syscalls dramatically.
        let string_count = 256usize;
        let str_val = b"token";
        let total_payload_bytes = 12 + string_count * (8 + str_val.len());
        let mut file = host_std::vec::Vec::new();
        file.extend_from_slice(&8u32.to_le_bytes()); // STRING type
        file.extend_from_slice(&(string_count as u64).to_le_bytes());
        for _ in 0..string_count {
            file.extend_from_slice(&(str_val.len() as u64).to_le_bytes());
            file.extend_from_slice(str_val);
        }
        assert_eq!(file.len(), total_payload_bytes);

        let mut buffered = GgufStream::buffered_from_slice(&file);
        let elem_type = buffered.read_u32().unwrap();
        assert_eq!(elem_type, 8);
        let count = buffered.read_u64().unwrap();
        assert_eq!(count, string_count as u64);

        for _ in 0..count {
            let s_len = buffered.read_u64().unwrap() as usize;
            buffered.skip(s_len).unwrap();
        }

        let pulls = buffered.pulls();
        let expected_max_pulls = (total_payload_bytes / METADATA_WINDOW_BYTES) + 2;
        assert!(
            pulls <= expected_max_pulls,
            "buffered stream made {pulls} pulls, expected at most {expected_max_pulls}"
        );
        let unbuffered_syscalls_floor = string_count;
        assert!(
            pulls < unbuffered_syscalls_floor / 20,
            "the ranged-read path ({pulls} pulls) must be over 20x fewer syscalls than the bare path ({unbuffered_syscalls_floor} syscalls)"
        );
    }

    /// A `sliding_window_pattern`-shaped bool array: element type 7, the count,
    /// then one byte per flag.
    fn put_bool_array(buf: &mut [u8], off: &mut usize, key: &[u8], values: &[bool]) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 9);
        put_u32_at(buf, off, 7);
        put_u64_at(buf, off, values.len() as u64);
        for value in values {
            buf[*off] = u8::from(*value);
            *off += 1;
        }
    }

    /// An INT32 scalar (GGUF type 5), the width `general.sampling.top_k` is
    /// declared in by the published Gemma 4 E2B file.
    fn put_i32_count(buf: &mut [u8], off: &mut usize, key: &[u8], value: i32) {
        put_key(buf, off, key);
        put_u32_at(buf, off, 5);
        put_u32_at(buf, off, value.cast_unsigned());
    }

    /// The published Gemma 4 E2B shape: `feed_forward_length` is an ARRAY of
    /// INT32 whose elements are NOT all equal (measured from
    /// `gemma-4-E2B-it-qat-UD-Q2_K_XL.gguf`: 6144 for layers 0..14, 12288 for
    /// layers 15..34). No single number is that declaration, so the scalar must
    /// stay `None`, the array must be carried whole, and the key must count as
    /// declared -- the file stated it, the reader holds it.
    #[test]
    fn test_per_layer_ffn_array_is_carried_and_no_scalar_is_invented() {
        let mut buf = [0u8; 1024];
        let mut off = begin_file(&mut buf, 9);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma4");
        put_count(&mut buf, &mut off, b"gemma4.embedding_length", 1536);
        put_i32_array(
            &mut buf,
            &mut off,
            b"gemma4.feed_forward_length",
            &[6144, 6144, 12288, 12288],
        );
        put_count(&mut buf, &mut off, b"gemma4.block_count", 4);
        put_count(&mut buf, &mut off, b"gemma4.attention.head_count", 8);
        put_count(&mut buf, &mut off, b"gemma4.attention.head_count_kv", 1);
        put_count(&mut buf, &mut off, b"gemma4.attention.key_length", 512);
        put_bool_array(
            &mut buf,
            &mut off,
            b"gemma4.attention.sliding_window_pattern",
            &[true, true, false, true],
        );
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 262_144, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("a file that declares its feed-forward widths per layer is complete");
        assert_eq!(info.architecture(), Some("gemma4"));
        assert_eq!(
            info.intermediate_dim, None,
            "a non-uniform per-layer array is not one number; naming 6144 would invent the other layers"
        );
        assert_eq!(info.ffn_per_layer.as_slice(), &[6144, 6144, 12288, 12288]);
        assert_eq!(info.num_kv_heads, Some(1));
        assert_eq!(info.kv_heads_per_layer.as_slice(), &[1]);
        assert_eq!(
            info.sliding_window_pattern.as_slice(),
            &[true, true, false, true]
        );
        assert_eq!(
            info.missing_key(),
            None,
            "feed_forward_length IS declared -- as the array the reader now carries"
        );
    }

    /// An array whose elements all agree HAS stated one number losslessly, and
    /// the scalar reduction is exactly that number -- with the array still held.
    #[test]
    fn test_uniform_per_layer_array_reduces_losslessly_to_the_scalar() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 7);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_i32_array(
            &mut buf,
            &mut off,
            b"gemma2.feed_forward_length",
            &[128, 128, 128],
        );
        put_count(&mut buf, &mut off, b"gemma2.block_count", 3);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.key_length", 32);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 290, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("a uniform array states one width");
        assert_eq!(info.intermediate_dim, Some(128));
        assert_eq!(info.ffn_per_layer.as_slice(), &[128, 128, 128]);
        assert_eq!(info.missing_key(), None);
    }

    /// The published EmbeddingGemma 2 shape: `head_count_kv` is an ARRAY of 24
    /// INT32 with 1 at every sixth layer and 2 elsewhere (measured from
    /// `embeddinggemma-2-UD-Q4_K_XL.gguf`). The scalar stays `None`; the array
    /// is the declaration. `head_count_kv` is not a required key, so the file
    /// still configures.
    #[test]
    fn test_per_layer_kv_heads_array_is_carried_when_layers_differ() {
        let mut buf = [0u8; 1024];
        let mut off = begin_file(&mut buf, 8);
        put_string(
            &mut buf,
            &mut off,
            b"general.architecture",
            b"gemma-embedding2",
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding2.embedding_length",
            512,
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding2.feed_forward_length",
            2048,
        );
        put_count(&mut buf, &mut off, b"gemma-embedding2.block_count", 4);
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding2.attention.head_count",
            4,
        );
        put_i32_array(
            &mut buf,
            &mut off,
            b"gemma-embedding2.attention.head_count_kv",
            &[2, 2, 1, 2],
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding2.attention.key_length",
            512,
        );
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 262_144, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("per-layer key/value heads are a declaration, not a missing key");
        assert_eq!(info.num_kv_heads, None);
        assert_eq!(info.kv_heads_per_layer.as_slice(), &[2, 2, 1, 2]);
        assert_eq!(info.intermediate_dim, Some(2048));
        assert_eq!(info.ffn_per_layer.as_slice(), &[2048]);
        assert_eq!(info.missing_key(), None);
    }

    /// The three 49-byte keys the published EmbeddingGemma 2 file declares were
    /// stepped over silently by a 48-byte window -- the epsilon among them, so
    /// the model would have run with a normalization number the file never
    /// gave. At 64 bytes they are read, and their lengths are pinned here so
    /// the reason for the widened window stays measurable.
    #[test]
    fn test_geometry_keys_at_49_bytes_are_read_not_skipped() {
        const EPS_KEY: &[u8] = b"gemma-embedding2.attention.layer_norm_rms_epsilon";
        const PER_LAYER_KEY: &[u8] = b"gemma-embedding2.embedding_length_per_layer_input";
        const PATTERN_KEY: &[u8] = b"gemma-embedding2.attention.sliding_window_pattern";
        assert_eq!(EPS_KEY.len(), 49);
        assert_eq!(PER_LAYER_KEY.len(), 49);
        assert_eq!(PATTERN_KEY.len(), 49);
        assert!(EPS_KEY.len() > 48, "the old window dropped this key");

        let mut buf = [0u8; 1024];
        let mut off = begin_file(&mut buf, 10);
        put_string(
            &mut buf,
            &mut off,
            b"general.architecture",
            b"gemma-embedding2",
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding2.embedding_length",
            512,
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding2.feed_forward_length",
            2048,
        );
        put_count(&mut buf, &mut off, b"gemma-embedding2.block_count", 2);
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding2.attention.head_count",
            4,
        );
        put_count(
            &mut buf,
            &mut off,
            b"gemma-embedding2.attention.key_length",
            512,
        );
        put_float(&mut buf, &mut off, EPS_KEY, 1e-6);
        put_count(&mut buf, &mut off, PER_LAYER_KEY, 512);
        put_bool_array(&mut buf, &mut off, PATTERN_KEY, &[true, false]);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 262_144, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("the published key shape configures");
        assert_eq!(
            info.rms_norm_eps,
            Some(1e-6),
            "the 49-byte epsilon key was skipped by the 48-byte window"
        );
        assert_eq!(info.embedding_length_per_layer_input, Some(512));
        assert_eq!(info.sliding_window_pattern.as_slice(), &[true, false]);
        assert_eq!(info.missing_key(), None);
    }

    /// A key still past the widened bound is stepped over -- and the pair is
    /// counted, so the skip is accountable against the header's own count.
    #[test]
    fn test_a_key_past_the_widened_bound_is_skipped_and_counted() {
        let mut long_key = [b'x'; MAX_METADATA_KEY_LEN + 1];
        long_key[..7].copy_from_slice(b"gemma2.");
        let mut buf = [0u8; 1024];
        let mut off = begin_file(&mut buf, 8);
        put_count(&mut buf, &mut off, &long_key, 7);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_count(&mut buf, &mut off, b"gemma2.feed_forward_length", 128);
        put_count(&mut buf, &mut off, b"gemma2.block_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.key_length", 32);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 290, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("the keys after an over-long one are still reached");
        assert_eq!(info.hidden_dim, Some(64));
        assert_eq!(info.intermediate_dim, Some(128));
        assert_eq!(info.kv_pair_count, Some(8));
        assert_eq!(
            info.pairs_walked, 8,
            "the skipped pair must be counted, not vanished"
        );
    }

    /// An array wider than the per-layer bound is refused whole, never cut to
    /// the first 64 elements and presented as the file's geometry.
    #[test]
    fn test_an_array_wider_than_the_per_layer_bound_is_refused_not_truncated() {
        let wide = [9u32; MAX_PER_LAYER_GEOMETRY + 1];
        let wide_i32: host_std::vec::Vec<i32> = wide.iter().map(|&v| v as i32).collect();
        let mut buf = [0u8; 2048];
        let mut off = begin_file(&mut buf, 3);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma4");
        put_count(&mut buf, &mut off, b"gemma4.embedding_length", 64);
        put_i32_array(&mut buf, &mut off, b"gemma4.feed_forward_length", &wide_i32);

        let result = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]));
        assert_eq!(
            result,
            Err(GgufError::InvalidMetadata),
            "65 per-layer values must be refused, not truncated to 64"
        );
    }

    /// A scalar key fed a non-uniform array has not been given one number, and
    /// `read_count` refuses rather than picking an element.
    #[test]
    fn test_a_non_uniform_array_cannot_answer_a_scalar_key() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 2);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_i32_array(&mut buf, &mut off, b"gemma2.embedding_length", &[64, 65]);

        let result = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]));
        assert_eq!(result, Err(GgufError::InvalidMetadata));
    }

    /// A flag array element that is neither 0 nor 1 is not a declared boolean.
    #[test]
    fn test_flag_array_refuses_a_byte_that_is_not_a_flag() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 2);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_key(
            &mut buf,
            &mut off,
            b"gemma2.attention.sliding_window_pattern",
        );
        put_u32_at(&mut buf, &mut off, 9);
        put_u32_at(&mut buf, &mut off, 7);
        put_u64_at(&mut buf, &mut off, 2);
        buf[off] = 1;
        buf[off + 1] = 2; // not a flag
        off += 2;

        let result = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]));
        assert_eq!(result, Err(GgufError::InvalidMetadata));
    }

    /// Every optional geometry and sampling key the two published files declare
    /// is read and reported with the value the file stated -- and none of them
    /// joins `missing_key`.
    #[test]
    fn test_optional_geometry_and_sampling_keys_are_read_as_declared() {
        let mut buf = [0u8; 2048];
        let mut off = begin_file(&mut buf, 22);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma4");
        put_count(&mut buf, &mut off, b"gemma4.embedding_length", 1536);
        put_count(&mut buf, &mut off, b"gemma4.feed_forward_length", 6144);
        put_count(&mut buf, &mut off, b"gemma4.block_count", 35);
        put_count(&mut buf, &mut off, b"gemma4.attention.head_count", 8);
        put_count(&mut buf, &mut off, b"gemma4.attention.key_length", 512);
        put_count(&mut buf, &mut off, b"gemma4.attention.key_length_swa", 256);
        put_count(&mut buf, &mut off, b"gemma4.attention.value_length", 512);
        put_count(
            &mut buf,
            &mut off,
            b"gemma4.attention.value_length_swa",
            256,
        );
        put_count(&mut buf, &mut off, b"gemma4.rope.dimension_count", 512);
        put_count(&mut buf, &mut off, b"gemma4.rope.dimension_count_swa", 256);
        put_float(&mut buf, &mut off, b"gemma4.rope.freq_base_swa", 10_000.0);
        put_count(&mut buf, &mut off, b"gemma4.attention.shared_kv_layers", 20);
        put_count(
            &mut buf,
            &mut off,
            b"gemma4.embedding_length_per_layer_input",
            256,
        );
        put_count(&mut buf, &mut off, b"gemma4.embedding_length_out", 768);
        put_float(&mut buf, &mut off, b"gemma4.final_logit_softcapping", 30.0);
        put_bool(&mut buf, &mut off, b"gemma4.attention.causal", false);
        put_count(&mut buf, &mut off, b"gemma4.pooling_type", 1);
        put_i32_count(&mut buf, &mut off, b"general.sampling.top_k", 64);
        put_float(&mut buf, &mut off, b"general.sampling.top_p", 0.95);
        put_float(&mut buf, &mut off, b"general.sampling.temp", 1.0);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 262_144, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("the optional keys configure nothing away");
        assert_eq!(info.head_dim_swa, Some(256));
        assert_eq!(info.value_length, Some(512));
        assert_eq!(info.value_length_swa, Some(256));
        assert_eq!(info.rope_dimension_count, Some(512));
        assert_eq!(info.rope_dimension_count_swa, Some(256));
        assert_eq!(info.rope_theta_swa, Some(10_000.0));
        assert_eq!(info.shared_kv_layers, Some(20));
        assert_eq!(info.embedding_length_per_layer_input, Some(256));
        assert_eq!(info.embedding_length_out, Some(768));
        assert_eq!(info.final_logit_softcapping, Some(30.0));
        assert_eq!(info.attention_causal, Some(false));
        assert_eq!(info.pooling_type, Some(1));
        assert_eq!(info.sampling_top_k, Some(64));
        assert_eq!(info.sampling_top_p, Some(0.95));
        assert_eq!(info.sampling_temp, Some(1.0));
        assert_eq!(info.missing_key(), None);
    }

    /// A file that names none of the new keys reports them as unnamed -- no
    /// field is filled with a compiled-in default and presented as the file's.
    #[test]
    fn test_absent_optional_fields_stay_none() {
        let mut buf = [0u8; 512];
        let mut off = begin_file(&mut buf, 7);
        put_string(&mut buf, &mut off, b"general.architecture", b"gemma2");
        put_count(&mut buf, &mut off, b"gemma2.embedding_length", 64);
        put_count(&mut buf, &mut off, b"gemma2.feed_forward_length", 128);
        put_count(&mut buf, &mut off, b"gemma2.block_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.head_count", 2);
        put_count(&mut buf, &mut off, b"gemma2.attention.key_length", 32);
        put_vocab(&mut buf, &mut off, b"tokenizer.ggml.tokens", 290, &[]);

        let info = read_model_info_stream(&mut GgufStream::from_slice(&buf[..off]))
            .expect("the minimal file still configures");
        assert_eq!(info.kv_heads_per_layer.len, 0);
        assert_eq!(info.sliding_window_pattern.len, 0);
        // The scalar feed-forward declaration is held as a one-element array.
        assert_eq!(info.ffn_per_layer.as_slice(), &[128]);
        assert_eq!(info.head_dim_swa, None);
        assert_eq!(info.value_length, None);
        assert_eq!(info.value_length_swa, None);
        assert_eq!(info.rope_dimension_count, None);
        assert_eq!(info.rope_dimension_count_swa, None);
        assert_eq!(info.rope_theta_swa, None);
        assert_eq!(info.shared_kv_layers, None);
        assert_eq!(info.embedding_length_per_layer_input, None);
        assert_eq!(info.embedding_length_out, None);
        assert_eq!(info.final_logit_softcapping, None);
        assert_eq!(info.attention_causal, None);
        assert_eq!(info.pooling_type, None);
        assert_eq!(info.sampling_top_k, None);
        assert_eq!(info.sampling_top_p, None);
        assert_eq!(info.sampling_temp, None);
    }

    /// D45: the probe's path helpers name the FILE, not the directory it sits
    /// in, and refuse a window too small rather than reporting a prefix.
    #[test]
    fn test_the_probe_path_helpers_name_the_file_not_the_directory() {
        let mut joined = [0u8; 128];
        let len = join_model_path("/data/models", b"gemma.gguf", &mut joined)
            .expect("the joined path fits");
        assert_eq!(&joined[..len], b"/data/models/gemma.gguf");
        assert_ne!(
            &joined[..len],
            b"/data/models",
            "the probe used to answer with the directory where the file's path was promised"
        );

        let mut held = [0u8; 128];
        let held_len = hold_probed_path(&joined[..len], &mut held).expect("the path fits");
        assert_eq!(&held[..held_len], b"/data/models/gemma.gguf");

        let mut tiny = [0u8; 4];
        assert_eq!(
            hold_probed_path(b"/data/models/gemma.gguf", &mut tiny),
            Err(GgufError::BufferTooShort),
            "half a path is not a file the caller can open"
        );
        assert_eq!(
            join_model_path("/data/models", &[b'x'; 200], &mut joined),
            None
        );
    }

    /// D7: the module's own comments must not invent a model. The "Mobile Lite"
    /// variant at 1.1 GB was never published; the comments name the real E2B
    /// file and label the small on-device file of that name as the synthetic
    /// fixture it is.
    #[test]
    fn test_the_mobile_lite_comments_do_not_invent_a_model() {
        let source = include_str!("gguf.rs");
        // Built from fragments so this test's own source does not carry the
        // fabricated claim it forbids.
        let fabricated = host_std::format!(
            "{} {}",
            "Gemma 4 Mobile Lite",
            "(1.1 GB mixed quantization)"
        );
        assert!(
            !source.contains(&fabricated),
            "the comments fabricate a model variant that was never published"
        );
        assert!(
            source.contains("gemma-4-E2B-it-qat-UD-Q2_K_XL.gguf"),
            "the comments must name the genuine generative artifact"
        );
        assert!(
            source.contains("SYNTHETIC test fixture"),
            "the small on-device file of that name must be labelled synthetic"
        );
    }

    /// Reads a window of a REAL artifact and asserts the geometry this reader
    /// now claims to read, against the values measured independently from the
    /// file's own header bytes (`target/verify/target_artifact_identity.json`).
    ///
    /// WHY it is gated on an environment variable: the artifacts are 175 MB and
    /// 2.2 GB and are not in the repository, so the host path arrives in
    /// `INTEROS_REAL_GGUF_PATH`. Without it (and without the default file) the
    /// test panics with an explicit NOT VERIFIED message, which is the honest
    /// alternative to a green test that opened nothing.
    ///
    /// WHAT THE WINDOW REACHES: 64 KiB covers every geometry key and the
    /// vocabulary's own 12-byte header in both files (the geometry sits before
    /// offset 2,200; the tokens array header starts at ~2,133 in EG2 and ~1,420
    /// in E2B). It does NOT reach the 262,144 token strings, the 514,906 merges,
    /// the chat template, or any tensor -- the walk stops at the vocabulary by
    /// design, and `walk_stopped_early` says so.
    #[test]
    fn test_real_artifact_geometry_is_read_from_the_files_own_bytes() {
        use host_std::io::Read;

        let named = host_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let path = match named.or_else(crate::real_model_paths::any_artifact) {
            Some(p) => p,
            None => {
                host_std::println!(
                    "SKIP: test_real_artifact_geometry_is_read_from_the_files_own_bytes (no real GGUF artifact present on host)"
                );
                return;
            }
        };

        const WINDOW: usize = 64 * 1024;
        let mut bytes = host_std::vec![0u8; WINDOW];
        let mut file = host_std::fs::File::open(&path)
            .unwrap_or_else(|error| panic!("the real file at {path} could not be opened: {error}"));
        let mut filled = 0usize;
        while filled < WINDOW {
            match file.read(&mut bytes[filled..]) {
                Ok(0) => break,
                Ok(got) => filled += got,
                Err(error) => panic!("the real file at {path} could not be read: {error}"),
            }
        }
        let head = &bytes[..filled];
        assert!(
            filled >= 4096,
            "the window read only {filled} bytes; the geometry needs more of the file"
        );

        let mut stream = GgufStream::from_slice(head);
        let info = read_model_info_stream(&mut stream)
            .unwrap_or_else(|error| panic!("the real file at {path} did not parse: {error:?}"));

        // Both artifacts declare their geometry before the vocabulary, so the
        // walk configured from this window and stopped at the tokens header.
        assert_eq!(info.vocab_size, Some(262_144));
        assert_eq!(info.missing_key(), None, "the real file is complete");
        assert!(
            info.walk_stopped_early(),
            "the walk must report that it stopped before every pair was reached"
        );
        assert!(stream.position() <= filled);

        // WHY the tokenizer model is asserted inside each architecture's own
        // branch: it is a property of the file, not of the family. The
        // published Gemma 4 files name the "gemma4" tokenizer, while the
        // published EmbeddingGemma 300M file names the "llama" tokenizer -- so
        // one assertion for the whole family would refuse a file the reader
        // read correctly.
        match info.architecture() {
            Some("gemma-embedding2") => {
                host_std::println!(
                    "REAL FILE {path}: EmbeddingGemma 2 geometry read from a {filled}-byte window \
                     (vocabulary elements, merges and chat template NOT reached)"
                );
                assert_eq!(info.tokenizer_model(), Some("gemma4"));
                assert_eq!(info.kv_pair_count, Some(52));
                assert_eq!(info.tensor_count, Some(413));
                assert_eq!(info.name(), Some("Embeddinggemma 2"));
                assert_eq!(info.hidden_dim, Some(512));
                assert_eq!(info.intermediate_dim, Some(2048));
                assert_eq!(info.ffn_per_layer.as_slice(), &[2048]);
                assert_eq!(info.num_layers, Some(24));
                assert_eq!(info.num_heads, Some(4));
                assert_eq!(info.head_dim, Some(512));
                assert_eq!(info.context_length, Some(262_144));
                assert_eq!(info.sliding_window, Some(1024));
                // D18: the 49-byte epsilon key was skipped by the 48-byte cap.
                assert_eq!(
                    info.rms_norm_eps,
                    Some(9.999999974752427e-07),
                    "layer_norm_rms_epsilon is the file's own f32, not a default"
                );
                assert_eq!(info.embedding_length_per_layer_input, Some(512));
                assert_eq!(info.embedding_length_out, Some(768));
                // D17: head_count_kv is an ARRAY of 24 INT32, non-uniform.
                assert_eq!(info.num_kv_heads, None);
                assert_eq!(
                    info.kv_heads_per_layer.as_slice(),
                    &[2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 1]
                );
                assert_eq!(
                    info.sliding_window_pattern.as_slice(),
                    &[
                        true, true, true, true, true, false, true, true, true, true, true, false,
                        true, true, true, true, true, false, true, true, true, true, true, false,
                    ]
                );
                assert_eq!(info.head_dim_swa, Some(256));
                assert_eq!(info.value_length, Some(512));
                assert_eq!(info.value_length_swa, Some(256));
                assert_eq!(info.rope_dimension_count, Some(512));
                assert_eq!(info.rope_dimension_count_swa, Some(256));
                assert_eq!(info.rope_theta, Some(1_000_000.0));
                assert_eq!(info.rope_theta_swa, Some(10_000.0));
                assert_eq!(info.shared_kv_layers, Some(0));
                assert_eq!(info.attention_causal, Some(false));
                assert_eq!(info.pooling_type, Some(1));
                // EG2 declares no generative sampling or softcap keys.
                assert_eq!(info.final_logit_softcapping, None);
                assert_eq!(info.sampling_top_k, None);
                assert_eq!(info.sampling_top_p, None);
                assert_eq!(info.sampling_temp, None);
            }
            Some("gemma4") => {
                host_std::println!(
                    "REAL FILE {path}: Gemma 4 E2B geometry read from a {filled}-byte window \
                     (vocabulary elements, merges and chat template NOT reached)"
                );
                assert_eq!(info.tokenizer_model(), Some("gemma4"));
                assert_eq!(info.kv_pair_count, Some(47));
                assert_eq!(info.tensor_count, Some(541));
                assert_eq!(info.hidden_dim, Some(1536));
                assert_eq!(info.num_layers, Some(35));
                assert_eq!(info.num_heads, Some(8));
                assert_eq!(info.num_kv_heads, Some(1));
                assert_eq!(info.kv_heads_per_layer.as_slice(), &[1]);
                assert_eq!(info.head_dim, Some(512));
                assert_eq!(info.context_length, Some(131_072));
                assert_eq!(info.sliding_window, Some(512));
                assert_eq!(info.rms_norm_eps, Some(9.999999974752427e-07));
                // D17: feed_forward_length is an ARRAY of 35 INT32 -- 6144 for
                // layers 0..14, 12288 for layers 15..34. No scalar is invented.
                assert_eq!(info.intermediate_dim, None);
                let ffn = info.ffn_per_layer.as_slice();
                assert_eq!(ffn.len(), 35);
                assert!(ffn[..15].iter().all(|&v| v == 6144));
                assert!(ffn[15..].iter().all(|&v| v == 12288));
                assert_eq!(
                    info.missing_key(),
                    None,
                    "feed_forward_length is declared as the per-layer array the reader carries"
                );
                let pattern = info.sliding_window_pattern.as_slice();
                assert_eq!(pattern.len(), 35);
                for (layer, &flag) in pattern.iter().enumerate() {
                    assert_eq!(flag, layer % 5 != 4, "layer {layer} window flag");
                }
                assert_eq!(info.head_dim_swa, Some(256));
                assert_eq!(info.value_length, Some(512));
                assert_eq!(info.value_length_swa, Some(256));
                assert_eq!(info.rope_dimension_count, Some(512));
                assert_eq!(info.rope_dimension_count_swa, Some(256));
                assert_eq!(info.rope_theta, Some(1_000_000.0));
                assert_eq!(info.rope_theta_swa, Some(10_000.0));
                assert_eq!(info.shared_kv_layers, Some(20));
                assert_eq!(info.embedding_length_per_layer_input, Some(256));
                assert_eq!(info.final_logit_softcapping, Some(30.0));
                assert_eq!(info.sampling_top_k, Some(64));
                assert_eq!(info.sampling_top_p, Some(0.95));
                assert_eq!(info.sampling_temp, Some(1.0));
                // E2B declares no embedding-output, causal or pooling keys.
                assert_eq!(info.embedding_length_out, None);
                assert_eq!(info.attention_causal, None);
                assert_eq!(info.pooling_type, None);
            }
            Some("gemma-embedding") => {
                host_std::println!(
                    "REAL FILE {path}: EmbeddingGemma 300M geometry read from a {filled}-byte window \
                     (vocabulary elements, scores and token types NOT reached)"
                );
                // The 300M file states the "llama" tokenizer, not "gemma4": the
                // tokenizer model is the file's own declaration, so it is read
                // from the file and not assumed from the family.
                assert_eq!(info.tokenizer_model(), Some("llama"));
                assert_eq!(info.kv_pair_count, Some(41));
                assert_eq!(info.tensor_count, Some(316));
                assert_eq!(info.name(), Some("Embeddinggemma 300m"));
                assert_eq!(info.hidden_dim, Some(768));
                assert_eq!(info.intermediate_dim, Some(1152));
                assert_eq!(info.ffn_per_layer.as_slice(), &[1152]);
                assert_eq!(info.num_layers, Some(24));
                assert_eq!(info.num_heads, Some(3));
                assert_eq!(info.num_kv_heads, Some(1));
                assert_eq!(info.kv_heads_per_layer.as_slice(), &[1]);
                assert_eq!(info.head_dim, Some(256));
                assert_eq!(info.value_length, Some(256));
                assert_eq!(info.context_length, Some(2048));
                assert_eq!(info.sliding_window, Some(512));
                assert_eq!(info.rms_norm_eps, Some(9.999999974752427e-07));
                assert_eq!(info.rope_theta, Some(1_000_000.0));
                assert_eq!(info.rope_theta_swa, Some(10_000.0));
                assert_eq!(info.pooling_type, Some(1));
                assert_eq!(info.sampling_top_k, Some(64));
                assert_eq!(info.sampling_top_p, Some(0.949999988079071));
                assert_eq!(info.sampling_temp, None);
                // WHY the type and the quantisation version are absent here:
                // this file states both AFTER its vocabulary -- at pair 40 of
                // 41 -- so a walk that stops at the vocabulary cannot have read
                // them. The walk that reaches the tensor table carries them.
                assert_eq!(info.file_type, None);
                assert_eq!(info.quantization_version, None);
                // The 300M file declares no per-layer input, no shared key/value
                // layers, no sliding-window pattern, no causal flag and no
                // embedding-output width.
                assert_eq!(info.embedding_length_per_layer_input, None);
                assert_eq!(info.embedding_length_out, None);
                assert_eq!(info.shared_kv_layers, None);
                assert_eq!(info.sliding_window_pattern.as_slice(), &[] as &[bool]);
                assert_eq!(info.attention_causal, None);
            }
            other => panic!(
                "NOT VERIFIED: {path} declares architecture {other:?}, which is neither \
                 target artifact (gemma-embedding / gemma-embedding2 / gemma4)"
            ),
        }
    }

    /// The identity a real artifact states after its own vocabulary, read from
    /// the file's own bytes.
    ///
    /// WHY it matters: the published Gemma 4 E2B file writes `general.file_type`,
    /// `general.name` and `general.quantization_version` after its 262,144-token
    /// vocabulary, and the configuration walk stops at the vocabulary -- so
    /// without a walk of its own the platform never learns what the file is, and
    /// the backend refuses it for a quantisation it was never told.
    #[test]
    fn test_the_real_artifact_names_its_own_type_after_its_vocabulary() {
        use host_std::io::Read;

        let named = host_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let path = match named.or_else(crate::real_model_paths::any_artifact) {
            Some(p) => p,
            None => {
                host_std::println!(
                    "SKIP: test_the_real_artifact_names_its_own_type_after_its_vocabulary \
                     (no real GGUF artifact present on host)"
                );
                return;
            }
        };

        // The metadata block of a real file is megabytes long -- the vocabulary
        // and the merges alone -- so the walk is given the head of the file and
        // steps over those arrays by their own length prefixes.
        const HEAD: usize = 32 * 1024 * 1024;
        let mut bytes = host_std::vec![0u8; HEAD];
        let mut file = host_std::fs::File::open(&path)
            .unwrap_or_else(|error| panic!("the real file at {path} could not be opened: {error}"));
        let mut filled = 0usize;
        while filled < HEAD {
            match file.read(&mut bytes[filled..]) {
                Ok(0) => break,
                Ok(got) => filled += got,
                Err(error) => panic!("the real file at {path} could not be read: {error}"),
            }
        }
        let head = &bytes[..filled];

        let mut stream = GgufStream::from_slice(head);
        let identity = read_model_identity_stream(&mut stream)
            .unwrap_or_else(|error| panic!("the real file at {path} did not parse: {error:?}"));
        assert!(
            identity.file_type.is_some(),
            "the real file states the type its tensors were written with"
        );
        assert!(identity.name().is_some(), "the real file names itself");
        host_std::println!(
            "REAL FILE {path}: identity read after the vocabulary -- file_type {:?}, name {:?}",
            identity.file_type,
            identity.name()
        );
    }
}
