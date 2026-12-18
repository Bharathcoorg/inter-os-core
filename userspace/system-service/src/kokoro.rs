// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Kokoro-82M GGUF probe and partial PLBERT encoder for InterOS `voiced`.
//!
//! Zero heap allocation on every path `voiced` runs today. Two non-test functions
//! in this module do allocate: `synthesize_kokoro_utterance`, which builds every
//! intermediate tensor as a heap `Vec` and returns the synthesized PCM as a
//! `Vec`, and `vfs_generate_kokoro_frame`, whose bare-metal branch caches that
//! PCM in the owning `KokoroUtteranceCache` (a heap `String` plus a heap `Vec`).
//! Both are reachable only behind the disabled `KOKORO_FULL_GRAPH_IMPLEMENTED`
//! gate; see the allocating, gated region in the Platform Truth Contract below.
//! The `#[cfg(test)]` module builds its GGUF fixtures on the host heap, as the
//! contract tests of every other service module in this crate do.
//!
//! Strictly `#![no_std]`. Reads real GGUF v3 weights
//! from `kokoro-82m.gguf` (`general.architecture = "kokoro"`, 22 F32 ALBERT
//! encoder tensors) and `mmproj-Kokoro-82M-F16.gguf` (`general.architecture =
//! "clip"`, `clip.gen.audio.projector_type = "kokoro"`, 476 tensors).
//!
//! Platform Truth Contract:
//! - Missing, unreadable, or unverified GGUF artifacts fail closed with
//!   `KokoroError::Unavailable` (mapped to `STATUS_UNAVAILABLE`).
//! - Implemented stages: GGUF v3 header/tensor probe (`probe_kokoro_encoder`,
//!   `probe_kokoro_decoder`), the bounded English text-to-IPA front end
//!   (`phonemize_english`), and ALBERT text-encoder blocks
//!   (`encode_kokoro_tokens`).
//! - What the front end reproduces from the checkpoint's
//!   `tokenizer.chat_template.tts`, measured against that template rendered
//!   with the checkpoint's own dictionaries:
//!   - the trim and the whitespace collapse the template does before it
//!     scans (lines 490-492), including the ASCII-only whitespace classes
//!     the template's `%s` and `%S` define;
//!   - the segment rules: the FOLD table (lines 21-24), the number rules and
//!     their suffix list (line 497), the money rule and its currency pair
//!     loop (lines 496 and 336), the symbol table (line 19), the
//!     punctuation, quote and dash rules (lines 502-505), the whitespace an
//!     unmatched run keeps and the unmatched text it drops (line 548), and
//!     the one space the GLUE rules put between two adjacent glued segments
//!     (lines 537 and 578);
//!   - the suffix rules for `-s`, `-ed` and `-ing` (lines 193-227).
//! - What the front end approximates, and does not claim:
//!   - the pronunciation of a word comes from a compact lexicon of 227
//!     entries instead of the checkpoint's gold and silver dictionaries, so a
//!     word outside that table is read by a deterministic letter-to-sound
//!     fallback rather than by misaki's learned model;
//!   - there is no POS tagger and no future-vowel context, so a word the
//!     template reads in a context ("the", "to", "an") is read here in its
//!     default form;
//!   - there is no compound, acronym or `wdot` handling: a hyphenated word
//!     is refused rather than guessed, "Dr." is read as the letters rather
//!     than as "Doctor", and "U.S.A." is read as the letters with their
//!     dots;
//!   - there is no letter-name spelling, so a single letter is read by the
//!     fallback rather than as its name ("d", not "dee").
//! - The complete synthesis path remains unavailable to the service while
//!   `KOKORO_FULL_GRAPH_IMPLEMENTED` is `false`. The front end is real, but
//!   that gate and the service's heap policy still prevent platform speech.
//! - Allocating, gated region: while `KOKORO_FULL_GRAPH_IMPLEMENTED` is `false`,
//!   `synthesize_kokoro_utterance` and the caching branch of
//!   `vfs_generate_kokoro_frame` are linked into the bare-metal build but
//!   unreachable. `vfs_kokoro_provisioned()` returns `false`,
//!   `vfs_generate_kokoro_frame()` fails closed with `STATUS_UNAVAILABLE`
//!   without writing the caller's magnitude/phase buffers, and the `voiced` IPC
//!   loop refuses the request before even calling it (`voice.rs`). The `voiced`
//!   service's kernel capability policy holds no `MemoryHeap`, so lifting the
//!   gate is a capability decision as well as a code one: it has to arrive with
//!   that authority, or the first allocation faults on a service that was never
//!   given a heap.
//! - Because the full StyleTTS2 synthesis graph is not implemented
//!   (`KOKORO_FULL_GRAPH_IMPLEMENTED = false`), `vfs_kokoro_provisioned()`
//!   returns `false` and `vfs_generate_kokoro_frame()` fails closed with
//!   `STATUS_UNAVAILABLE`.

use crate::gguf::{align_up, DEFAULT_ALIGNMENT, GGUF_MAGIC, MAX_TENSOR_ALIGNMENT};
use crate::inference::speech::{
    hann_window_20, KokoroStreamSynthesizer, KOKORO_ISTFT_FREQS, KOKORO_ISTFT_HOP,
    KOKORO_ISTFT_N_FFT,
};
use crate::inference::{f16_to_f32, f32_cos, f32_exp, f32_sin, f32_sqrt, f32_tanh, gelu_tanh};
#[cfg(target_os = "none")]
use interos_std as std;

/// Whether the complete Kokoro-82M speech synthesis graph is implemented.
///
/// Implemented: GGUF v3 probe, bounded English phonemization, ALBERT
/// text-encoder blocks, and the host synthesis graph. The platform synthesis
/// path remains disabled until the full graph and heap policy are cleared.
pub const KOKORO_FULL_GRAPH_IMPLEMENTED: bool = false;

/// Returns `true` only when the full Kokoro-82M speech synthesis graph is implemented.
#[inline]
pub const fn supports_full_synthesis() -> bool {
    KOKORO_FULL_GRAPH_IMPLEMENTED
}

/// Canonical VFS paths probed for the Kokoro-82M text encoder GGUF.
pub const KOKORO_ENCODER_PATHS: &[&str] = &[
    "/data/models/kokoro-82m.gguf",
    "/storage/models/kokoro-82m.gguf",
    "/system/models/kokoro-82m.gguf",
    "/models/kokoro-82m.gguf",
];

/// Canonical VFS paths probed for the Kokoro-82M acoustic decoder (`mmproj`) GGUF.
pub const KOKORO_DECODER_PATHS: &[&str] = &[
    "/data/models/kokoro-82m-mmproj.gguf",
    "/storage/models/kokoro-82m-mmproj.gguf",
    "/data/models/mmproj-Kokoro-82M-F16.gguf",
    "/storage/models/mmproj-Kokoro-82M-F16.gguf",
    "/system/models/kokoro-82m-mmproj.gguf",
    "/models/mmproj-Kokoro-82M-F16.gguf",
];

/// Kokoro PLBERT inner embedding dimension (`position_embd`, `token_embd_norm`).
pub const KOKORO_TOKEN_EMBED_DIM: usize = 128;
/// Kokoro PLBERT transformer hidden dimension (`kokoro.embedding_length`).
pub const KOKORO_HIDDEN_DIM: usize = 768;
/// Kokoro PLBERT feed-forward intermediate dimension (`kokoro.feed_forward_length`).
pub const KOKORO_FFN_DIM: usize = 2048;
/// Kokoro PLBERT attention head count (`kokoro.attention.head_count`).
pub const KOKORO_NUM_HEADS: usize = 12;
/// Kokoro PLBERT per-head dimension (`768 / 12 = 64`).
pub const KOKORO_HEAD_DIM: usize = KOKORO_HIDDEN_DIM / KOKORO_NUM_HEADS;
/// Kokoro mmproj `a.gen.bert_enc` projected hidden dimension.
pub const KOKORO_ACOUSTIC_DIM: usize = 512;
/// Kokoro voice style embedding dimension (`voice.<name>`).
pub const KOKORO_STYLE_DIM: usize = 256;
/// Kokoro prosody style slice width (`style[128..256]`).
pub const KOKORO_PROSODY_STYLE_DIM: usize = 128;
/// Kokoro duration predictor output bins (`a.gen.pred.duration_proj.linear_layer`).
pub const KOKORO_DURATION_BINS: usize = 50;
/// Kokoro duration/prosody BiLSTM input width (`512 acoustic + 128 prosody style`).
pub const KOKORO_PRED_LSTM_IN: usize = KOKORO_ACOUSTIC_DIM + KOKORO_PROSODY_STYLE_DIM;
/// Kokoro duration/prosody BiLSTM per-direction hidden width (`256`, bidirectional `512`).
pub const KOKORO_PRED_LSTM_HIDDEN: usize = KOKORO_ACOUSTIC_DIM / 2;
/// Kokoro acoustic decoder `encode` input channels (`512 asr + 1 F0 + 1 N`).
pub const KOKORO_ENC_IN_CH: usize = 514;
/// Kokoro acoustic decoder `decode.*` residual input channels (`1024 + 64 asr_res + 1 F0 + 1 N`).
pub const KOKORO_DECODE_IN_CH: usize = 1090;
/// Kokoro acoustic decoder internal hidden channels (`1024`).
pub const KOKORO_DECODE_HIDDEN_CH: usize = 1024;
/// Kokoro acoustic decoder `asr_res` projection channels (`64`).
pub const KOKORO_ASR_RES_CH: usize = 64;
/// Kokoro `conv_post` input channel width (`dims = (7, 128, 22)`).
pub const KOKORO_CONV_POST_IN_CH: usize = 128;
/// Kokoro `conv_post` output channels (`22 = 11 mag + 11 phase`).
pub const KOKORO_CONV_POST_OUT_CH: usize = KOKORO_ISTFT_FREQS * 2;
/// Bounded sequence length for zero-allocation encoder execution.
pub const KOKORO_MAX_SEQ_LEN: usize = 16;
/// Maximum UTF-8 input accepted by the bounded English phonemizer.
pub const KOKORO_MAX_PHONEMIZER_INPUT_BYTES: usize = 256;
/// Maximum UTF-8 IPA output produced by the bounded English phonemizer.
pub const KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES: usize = 1024;
/// Maximum token IDs (including the two boundary pads) produced by the phonemizer.
pub const KOKORO_MAX_PHONEMIZER_TOKENS: usize = 512;
/// Number of tokens in the checkpoint's verified Kokoro text vocabulary.
pub const KOKORO_VOCAB_SIZE: usize = 178;
/// Byte length of the `tokenizer.chat_template.tts` string in this checkpoint.
pub const KOKORO_TTS_TEMPLATE_BYTES: usize = 29_450;
/// FNV-1a-64 fingerprint of the checkpoint's embedded English TTS template.
pub const KOKORO_TTS_TEMPLATE_FNV1A64: u64 = 0x21ec_2edb_ab33_ab14;

const GGML_TYPE_F32: u32 = 0;
const GGML_TYPE_F16: u32 = 1;
const CURSOR_BUF_BYTES: usize = 8192;

/// Errors returned by Kokoro GGUF probing and weight execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KokoroError {
    Unavailable,
    IoError,
    InvalidMagic,
    UnsupportedVersion,
    InvalidMetadata,
    UnsupportedArchitecture,
    MissingTensor,
    InvalidTensorShape,
    InvalidArgument,
}

/// Fail-closed reasons from the bounded English text-to-IPA front end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KokoroPhonemizerError {
    /// The input exceeded the documented byte or per-word bound.
    InputTooLong,
    /// A caller-provided output buffer could not hold the complete result.
    OutputTooSmall,
    /// A number's expansion exceeded the bounded internal word list, so no
    /// caller-visible buffer is involved and a larger one cannot help.
    WordListOverflow,
    /// The checkpoint vocabulary did not contain a required emitted symbol.
    UnknownToken,
    /// The checkpoint's embedded TTS template was absent or was not the revision
    /// whose rules this implementation was derived from.
    UnsupportedTemplate,
    /// A numeric token was malformed or outside the template's number domain.
    InvalidNumber,
}

/// Sizes of a completed Kokoro English phonemization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KokoroPhonemization {
    /// Number of UTF-8 bytes written to the IPA output buffer.
    pub phoneme_bytes: usize,
    /// Number of checkpoint token IDs written, including the two boundary pads.
    pub token_count: usize,
}

/// Zero-allocation random-access byte reader for GGUF files.
pub trait ByteReader {
    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize, KokoroError>;
}

/// In-memory byte-slice `ByteReader`.
pub struct SliceReader<'a> {
    data: &'a [u8],
}

impl<'a> SliceReader<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
}

impl<'a> ByteReader for SliceReader<'a> {
    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize, KokoroError> {
        let off = usize::try_from(offset).map_err(|_| KokoroError::IoError)?;
        if off >= self.data.len() {
            return Ok(0);
        }
        let n = dst.len().min(self.data.len() - off);
        dst[..n].copy_from_slice(&self.data[off..off + n]);
        Ok(n)
    }
}

/// Bare-metal VFS file reader backed by `interos_std::fs_open` / `fs_read_at`.
#[cfg(target_os = "none")]
pub struct VfsFileReader {
    fd: u32,
}

#[cfg(target_os = "none")]
impl VfsFileReader {
    pub fn open(path: &str) -> Result<Self, KokoroError> {
        let fd = std::fs_open(path, std::FS_READ).map_err(|_| KokoroError::Unavailable)?;
        Ok(Self { fd })
    }
}

#[cfg(target_os = "none")]
impl Drop for VfsFileReader {
    fn drop(&mut self) {
        let _ = std::fs_close(self.fd);
    }
}

#[cfg(target_os = "none")]
impl ByteReader for VfsFileReader {
    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize, KokoroError> {
        std::fs_read_at(self.fd, offset, dst).map_err(|_| KokoroError::IoError)
    }
}

/// Sequential buffered reader over any `ByteReader` (zero heap allocation).
struct BufferedCursor<'a, R: ByteReader> {
    reader: &'a mut R,
    buf: [u8; CURSOR_BUF_BYTES],
    buf_start: u64,
    used: usize,
    filled: usize,
}

impl<'a, R: ByteReader> BufferedCursor<'a, R> {
    fn new(reader: &'a mut R) -> Self {
        Self {
            reader,
            buf: [0u8; CURSOR_BUF_BYTES],
            buf_start: 0,
            used: 0,
            filled: 0,
        }
    }

    #[inline]
    fn pos(&self) -> u64 {
        self.buf_start + self.used as u64
    }

    fn refill(&mut self) -> Result<usize, KokoroError> {
        let next_pos = self.pos();
        let n = self.reader.read_at(next_pos, &mut self.buf)?;
        self.buf_start = next_pos;
        self.used = 0;
        self.filled = n;
        Ok(n)
    }

    fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<(), KokoroError> {
        while !dst.is_empty() {
            let avail = self.filled - self.used;
            if avail == 0 {
                if self.refill()? == 0 {
                    return Err(KokoroError::IoError);
                }
                continue;
            }
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.buf[self.used..self.used + take]);
            self.used += take;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    fn skip(&mut self, count: u64) -> Result<(), KokoroError> {
        let avail = (self.filled - self.used) as u64;
        if count <= avail {
            self.used += count as usize;
            return Ok(());
        }
        let target = self
            .pos()
            .checked_add(count)
            .ok_or(KokoroError::InvalidMetadata)?;
        self.buf_start = target;
        self.used = 0;
        self.filled = 0;
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8, KokoroError> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b)?;
        Ok(b[0])
    }

    fn read_u32(&mut self) -> Result<u32, KokoroError> {
        let mut b = [0u8; 4];
        self.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, KokoroError> {
        let mut b = [0u8; 8];
        self.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_f32(&mut self) -> Result<f32, KokoroError> {
        let mut b = [0u8; 4];
        self.read_exact(&mut b)?;
        Ok(f32::from_le_bytes(b))
    }

    fn read_bounded_str(&mut self, out: &mut [u8]) -> Result<usize, KokoroError> {
        let len = self.read_u64()?;
        let take = (len as usize).min(out.len());
        if take > 0 {
            self.read_exact(&mut out[..take])?;
        }
        let rem = len.saturating_sub(take as u64);
        if rem > 0 {
            self.skip(rem)?;
        }
        Ok(take)
    }

    fn read_string_fingerprint(&mut self) -> Result<(u64, u64), KokoroError> {
        let len = self.read_u64()?;
        let mut remaining = len;
        let mut fingerprint = 0xcbf2_9ce4_8422_2325u64;
        let mut chunk = [0u8; 256];
        while remaining > 0 {
            let take = remaining.min(chunk.len() as u64) as usize;
            self.read_exact(&mut chunk[..take])?;
            for &byte in &chunk[..take] {
                fingerprint ^= byte as u64;
                fingerprint = fingerprint.wrapping_mul(0x0000_0100_0000_01b3);
            }
            remaining -= take as u64;
        }
        Ok((len, fingerprint))
    }

    fn skip_gguf_value(&mut self, vtype: u32) -> Result<(), KokoroError> {
        match vtype {
            0 | 1 | 7 => self.skip(1),
            2 | 3 => self.skip(2),
            4 | 5 | 6 => self.skip(4),
            8 => {
                let slen = self.read_u64()?;
                self.skip(slen)
            }
            9 => {
                let elem_type = self.read_u32()?;
                let count = self.read_u64()?;
                match elem_type {
                    0 | 1 | 7 => self.skip(count),
                    2 | 3 => self.skip(count.checked_mul(2).ok_or(KokoroError::InvalidMetadata)?),
                    4 | 5 | 6 => {
                        self.skip(count.checked_mul(4).ok_or(KokoroError::InvalidMetadata)?)
                    }
                    10 | 11 | 12 => {
                        self.skip(count.checked_mul(8).ok_or(KokoroError::InvalidMetadata)?)
                    }
                    8 => {
                        for _ in 0..count {
                            let slen = self.read_u64()?;
                            self.skip(slen)?;
                        }
                        Ok(())
                    }
                    _ => Err(KokoroError::InvalidMetadata),
                }
            }
            10 | 11 | 12 => self.skip(8),
            _ => Err(KokoroError::InvalidMetadata),
        }
    }

    fn read_u32_val(&mut self, vtype: u32) -> Result<u32, KokoroError> {
        match vtype {
            4 | 5 => self.read_u32(),
            10 | 11 => u32::try_from(self.read_u64()?).map_err(|_| KokoroError::InvalidMetadata),
            7 => Ok(u32::from(self.read_u8()?)),
            _ => {
                self.skip_gguf_value(vtype)?;
                Err(KokoroError::InvalidMetadata)
            }
        }
    }
}

/// Verified descriptor for a single GGUF tensor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KokoroTensorSlice {
    pub present: bool,
    pub rel_offset: u64,
    pub file_offset: u64,
    pub dims: [u64; 4],
    pub n_dims: u32,
    pub tensor_type: u32,
}

impl KokoroTensorSlice {
    const EMPTY: Self = Self {
        present: false,
        rel_offset: 0,
        file_offset: 0,
        dims: [0; 4],
        n_dims: 0,
        tensor_type: 0,
    };

    fn finalize(&mut self, data_start: u64) -> Result<(), KokoroError> {
        if self.present {
            self.file_offset = data_start
                .checked_add(self.rel_offset)
                .ok_or(KokoroError::InvalidMetadata)?;
        }
        Ok(())
    }
}

/// Non-ASCII symbols that the checkpoint's 178-token vocabulary actually
/// contains. IDs are discovered from `tokenizer.ggml.tokens` at probe time;
/// nothing in the front end assumes their numeric positions.
const KOKORO_UNICODE_TOKEN_SYMBOLS: &[&str] = &[
    "\u{2014}", "\u{2026}", "\u{201C}", "\u{201D}", "\u{0303}", "\u{02A3}", "\u{02A5}", "\u{02A6}",
    "\u{02A8}", "\u{1D5D}", "\u{1D4A}", "\u{0251}", "\u{0250}", "\u{0252}", "\u{00E6}", "\u{03B2}",
    "\u{0254}", "\u{0255}", "\u{00E7}", "\u{0256}", "\u{00F0}", "\u{02A4}", "\u{0259}", "\u{025A}",
    "\u{025B}", "\u{025C}", "\u{025F}", "\u{0261}", "\u{0265}", "\u{0268}", "\u{026A}", "\u{029D}",
    "\u{026F}", "\u{0270}", "\u{014B}", "\u{0273}", "\u{0272}", "\u{0274}", "\u{00F8}", "\u{0278}",
    "\u{03B8}", "\u{0153}", "\u{0279}", "\u{027E}", "\u{027B}", "\u{0281}", "\u{027D}", "\u{0282}",
    "\u{0283}", "\u{0288}", "\u{02A7}", "\u{028A}", "\u{028B}", "\u{028C}", "\u{0263}", "\u{0264}",
    "\u{03C7}", "\u{028E}", "\u{0292}", "\u{0294}", "\u{02C8}", "\u{02CC}", "\u{02D0}", "\u{02B0}",
    "\u{02B2}", "\u{1D7B}",
];

const KOKORO_UNICODE_TOKEN_SYMBOL_COUNT: usize = KOKORO_UNICODE_TOKEN_SYMBOLS.len();

/// The template's exact non-word punctuation set.
const KOKORO_NQP: &str = ";:,.!?—…";

/// The template's exact symbol-expansion table.
const KOKORO_SYMBOLS: [(char, &str); 4] =
    [('%', "percent"), ('&', "and"), ('+', "plus"), ('@', "at")];

/// Verified Kokoro-82M text encoder (`kokoro-82m.gguf`) metadata and tensor map.
#[derive(Debug, Clone, Copy)]
pub struct KokoroEncoderSpec {
    pub block_count: u32,
    pub context_length: u32,
    pub embedding_length: u32,
    pub feed_forward_length: u32,
    pub head_count: u32,
    pub layer_norm_eps: f32,
    pub vocab_size: u32,
    pub tensor_count: u64,
    pub alignment: u64,
    pub data_start: u64,
    /// Direct single-byte ASCII -> token ID mapping read from `tokenizer.ggml.tokens`.
    pub ascii_token_map: [u16; 128],
    /// Token IDs for the supported non-ASCII symbols, in the same order as
    /// `KOKORO_UNICODE_TOKEN_SYMBOLS` and read from the real token list.
    pub unicode_token_map: [u16; KOKORO_UNICODE_TOKEN_SYMBOL_COUNT],
    /// FNV-1a-64 fingerprint of the embedded `tokenizer.chat_template.tts`.
    pub tts_template_fingerprint: u64,
    pub token_embd: KokoroTensorSlice,
    pub position_embd: KokoroTensorSlice,
    pub token_embd_norm_w: KokoroTensorSlice,
    pub token_embd_norm_b: KokoroTensorSlice,
    pub token_embd_proj_w: KokoroTensorSlice,
    pub token_embd_proj_b: KokoroTensorSlice,
    pub blk0_attn_q_w: KokoroTensorSlice,
    pub blk0_attn_q_b: KokoroTensorSlice,
    pub blk0_attn_k_w: KokoroTensorSlice,
    pub blk0_attn_k_b: KokoroTensorSlice,
    pub blk0_attn_v_w: KokoroTensorSlice,
    pub blk0_attn_v_b: KokoroTensorSlice,
    pub blk0_attn_out_w: KokoroTensorSlice,
    pub blk0_attn_out_b: KokoroTensorSlice,
    pub blk0_attn_out_norm_w: KokoroTensorSlice,
    pub blk0_attn_out_norm_b: KokoroTensorSlice,
    pub blk0_ffn_up_w: KokoroTensorSlice,
    pub blk0_ffn_up_b: KokoroTensorSlice,
    pub blk0_ffn_down_w: KokoroTensorSlice,
    pub blk0_ffn_down_b: KokoroTensorSlice,
    pub blk0_layer_out_norm_w: KokoroTensorSlice,
    pub blk0_layer_out_norm_b: KokoroTensorSlice,
}

impl KokoroEncoderSpec {
    /// Maps UTF-8/ASCII text into token IDs using the GGUF's own vocabulary.
    pub fn tokenize_ascii(&self, text: &str, out_tokens: &mut [u32]) -> usize {
        let mut count = 0usize;
        for b in text.bytes() {
            if count >= out_tokens.len() {
                break;
            }
            let lower = if b.is_ascii_uppercase() { b + 32 } else { b };
            let tok = if (lower as usize) < 128 {
                let mapped = self.ascii_token_map[lower as usize];
                if mapped != 0 {
                    mapped as u32
                } else if (b as usize) < 128 && self.ascii_token_map[b as usize] != 0 {
                    self.ascii_token_map[b as usize] as u32
                } else {
                    self.ascii_token_map[b' ' as usize] as u32
                }
            } else {
                self.ascii_token_map[b' ' as usize] as u32
            };
            out_tokens[count] = tok;
            count += 1;
        }
        count
    }
}

/// One compact English pronunciation from the checkpoint's TTS inventory.
///
/// This is deliberately a small subset of the English words used by a normal
/// utterance, not a copy of the upstream misaki lexicon. Unknown words use the
/// deterministic approximation in `fallback_lts` below.
#[derive(Clone, Copy)]
struct KokoroLexiconEntry {
    word: &'static str,
    ipa: &'static str,
}

const KOKORO_LEXICON: &[KokoroLexiconEntry] = &[
    // The template's exact ONES list.
    //
    // WHY these are not respelled to a "standard" English form: the template's
    // `card()` expands a number to one of these *words* and reads it back
    // through `lookup()`, which returns the checkpoint's own
    // `tokenizer.tts_dict.gold` value -- so -teen reads nˌIntˈin rather than a
    // spelling of "nineteen". Upstream misaki's `us_gold.json` carries the same
    // values, which is the reference this port is named for.
    KokoroLexiconEntry {
        word: "zero",
        ipa: "z\u{02C8}\u{026A}\u{0279}O",
    },
    KokoroLexiconEntry {
        word: "one",
        ipa: "w\u{02C8}\u{028C}n",
    },
    KokoroLexiconEntry {
        word: "two",
        ipa: "t\u{02C8}u",
    },
    KokoroLexiconEntry {
        word: "three",
        ipa: "\u{03B8}\u{0279}\u{02C8}i",
    },
    KokoroLexiconEntry {
        word: "four",
        ipa: "f\u{02C8}\u{0254}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "five",
        ipa: "f\u{02C8}Iv",
    },
    KokoroLexiconEntry {
        word: "six",
        ipa: "s\u{02C8}\u{026A}ks",
    },
    KokoroLexiconEntry {
        word: "seven",
        ipa: "s\u{02C8}\u{025B}v\u{0259}n",
    },
    KokoroLexiconEntry {
        word: "eight",
        ipa: "\u{02C8}At",
    },
    KokoroLexiconEntry {
        word: "nine",
        ipa: "n\u{02C8}In",
    },
    KokoroLexiconEntry {
        word: "ten",
        ipa: "t\u{02C8}\u{025B}n",
    },
    KokoroLexiconEntry {
        word: "eleven",
        ipa: "\u{0259}l\u{02C8}\u{025B}v\u{1D4A}n",
    },
    KokoroLexiconEntry {
        word: "twelve",
        ipa: "tw\u{02C8}\u{025B}lv",
    },
    KokoroLexiconEntry {
        word: "thirteen",
        ipa: "\u{03B8}\u{02CC}\u{025C}\u{0279}t\u{02C8}in",
    },
    KokoroLexiconEntry {
        word: "fourteen",
        ipa: "f\u{02CC}\u{0254}\u{0279}t\u{02C8}in",
    },
    KokoroLexiconEntry {
        word: "fifteen",
        ipa: "f\u{02CC}\u{026A}ft\u{02C8}in",
    },
    KokoroLexiconEntry {
        word: "sixteen",
        ipa: "s\u{02CC}\u{026A}kst\u{02C8}in",
    },
    KokoroLexiconEntry {
        word: "seventeen",
        ipa: "s\u{02CC}\u{025B}v\u{0259}nt\u{02C8}in",
    },
    KokoroLexiconEntry {
        word: "eighteen",
        ipa: "\u{02CC}At\u{02C8}in",
    },
    KokoroLexiconEntry {
        word: "nineteen",
        ipa: "n\u{02CC}Int\u{02C8}in",
    },
    // The template's exact TENS list.
    KokoroLexiconEntry {
        word: "twenty",
        ipa: "tw\u{02C8}\u{025B}nti",
    },
    KokoroLexiconEntry {
        word: "thirty",
        ipa: "\u{03B8}\u{02C8}\u{025C}\u{0279}\u{027E}i",
    },
    KokoroLexiconEntry {
        word: "forty",
        ipa: "f\u{02C8}\u{0254}\u{0279}\u{027E}i",
    },
    KokoroLexiconEntry {
        word: "fifty",
        ipa: "f\u{02C8}\u{026A}fti",
    },
    KokoroLexiconEntry {
        word: "sixty",
        ipa: "s\u{02C8}\u{026A}ksti",
    },
    KokoroLexiconEntry {
        word: "seventy",
        ipa: "s\u{02C8}\u{025B}v\u{0259}nti",
    },
    KokoroLexiconEntry {
        word: "eighty",
        ipa: "\u{02C8}A\u{027E}i",
    },
    KokoroLexiconEntry {
        word: "ninety",
        ipa: "n\u{02C8}Indi",
    },
    // The template's exact SCALES list.
    KokoroLexiconEntry {
        word: "hundred",
        ipa: "h\u{02C8}\u{028C}nd\u{0279}\u{0259}d",
    },
    KokoroLexiconEntry {
        word: "thousand",
        ipa: "\u{03B8}\u{02C8}Wz\u{1D4A}nd",
    },
    KokoroLexiconEntry {
        word: "million",
        ipa: "m\u{02C8}\u{026A}lj\u{1D4A}n",
    },
    KokoroLexiconEntry {
        word: "billion",
        ipa: "b\u{02C8}\u{026A}lj\u{0259}n",
    },
    KokoroLexiconEntry {
        word: "trillion",
        ipa: "t\u{0279}\u{02C8}\u{026A}lj\u{0259}n",
    },
    // The template's irregular ordinal list.
    KokoroLexiconEntry {
        word: "zeroth",
        ipa: "z\u{02C8}\u{026A}\u{0279}O\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "first",
        ipa: "f\u{02C8}\u{025C}\u{0279}st",
    },
    KokoroLexiconEntry {
        word: "second",
        ipa: "s\u{02C8}\u{025B}k\u{0259}nd",
    },
    KokoroLexiconEntry {
        word: "third",
        ipa: "\u{03B8}\u{02C8}\u{025C}\u{0279}d",
    },
    KokoroLexiconEntry {
        word: "fourth",
        ipa: "f\u{02C8}\u{0254}\u{0279}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "fifth",
        ipa: "f\u{02C8}\u{026A}f\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "sixth",
        ipa: "s\u{02C8}\u{026A}ks\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "seventh",
        ipa: "s\u{02C8}\u{025B}v\u{0259}n\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "eighth",
        ipa: "\u{02C8}A\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "ninth",
        ipa: "n\u{02C8}In\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "tenth",
        ipa: "t\u{02C8}\u{025B}n\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "eleventh",
        ipa: "\u{0259}l\u{02C8}\u{025B}v\u{0259}n\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "twelfth",
        ipa: "tw\u{02C8}\u{025B}lf\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "thirteenth",
        ipa: "\u{03B8}\u{02CC}\u{025C}\u{0279}t\u{02C8}in\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "fourteenth",
        ipa: "f\u{02CC}\u{0254}\u{0279}t\u{02C8}in\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "fifteenth",
        ipa: "f\u{02CC}\u{026A}ft\u{02C8}in\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "sixteenth",
        ipa: "s\u{02CC}\u{026A}kst\u{02C8}in\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "seventeenth",
        ipa: "s\u{02CC}\u{025B}v\u{0259}nt\u{02C8}in\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "eighteenth",
        ipa: "\u{02CC}Att\u{02C8}in\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "nineteenth",
        ipa: "n\u{02CC}Int\u{02C8}in\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "twentieth",
        ipa: "tw\u{02C8}\u{025B}nti\u{0259}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "thirtieth",
        ipa: "\u{03B8}\u{02C8}\u{025C}\u{0279}\u{027E}i\u{0259}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "fortieth",
        ipa: "f\u{02C8}\u{0254}\u{0279}\u{027E}i\u{0259}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "fiftieth",
        ipa: "f\u{02C8}\u{026A}fti\u{0259}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "sixtieth",
        ipa: "s\u{02C8}\u{026A}ksti\u{0259}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "seventieth",
        ipa: "s\u{02C8}\u{025B}v\u{0259}nti\u{0259}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "eightieth",
        ipa: "\u{02C8}A\u{027E}i\u{0259}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "ninetieth",
        ipa: "n\u{02C8}Indi\u{0259}\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "hundredth",
        ipa: "h\u{02C8}\u{028C}nd\u{0279}\u{0259}d\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "thousandth",
        ipa: "\u{03B8}\u{02C8}Wz\u{1D4A}n\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "millionth",
        ipa: "m\u{02C8}\u{026A}lj\u{0259}n\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "billionth",
        ipa: "b\u{02C8}\u{026A}lj\u{0259}n\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "trillionth",
        ipa: "t\u{0279}\u{02C8}\u{026A}lj\u{0259}n\u{03B8}",
    },
    // Symbols and common function words.
    KokoroLexiconEntry {
        word: "percent",
        ipa: "p\u{0259}\u{0279}s\u{02C8}\u{025B}nt",
    },
    KokoroLexiconEntry {
        word: "and",
        ipa: "\u{00E6}nd",
    },
    KokoroLexiconEntry {
        word: "plus",
        ipa: "pl\u{02C8}\u{028C}s",
    },
    KokoroLexiconEntry {
        word: "at",
        ipa: "\u{00E6}t",
    },
    KokoroLexiconEntry {
        word: "point",
        ipa: "p\u{02C8}Ynt",
    },
    KokoroLexiconEntry {
        word: "minus",
        ipa: "m\u{02C8}In\u{0259}s",
    },
    KokoroLexiconEntry {
        word: "oh",
        ipa: "\u{02C8}O",
    },
    KokoroLexiconEntry {
        word: "dollar",
        ipa: "d\u{02C8}\u{0251}l\u{0259}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "dollars",
        ipa: "d\u{02C8}\u{0251}l\u{0259}\u{0279}z",
    },
    KokoroLexiconEntry {
        word: "cent",
        ipa: "s\u{02C8}\u{025B}nt",
    },
    KokoroLexiconEntry {
        word: "cents",
        ipa: "s\u{02C8}\u{025B}nts",
    },
    KokoroLexiconEntry {
        word: "pound",
        ipa: "p\u{02C8}Wnd",
    },
    KokoroLexiconEntry {
        word: "pounds",
        ipa: "p\u{02C8}Wndz",
    },
    KokoroLexiconEntry {
        word: "pence",
        ipa: "p\u{02C8}\u{025B}ns",
    },
    KokoroLexiconEntry {
        word: "euro",
        ipa: "j\u{02C8}\u{028A}\u{0279}O",
    },
    KokoroLexiconEntry {
        word: "euros",
        ipa: "j\u{02C8}\u{028A}\u{0279}Oz",
    },
    KokoroLexiconEntry {
        word: "'s",
        ipa: "s",
    },
    KokoroLexiconEntry {
        word: "a",
        ipa: "A",
    },
    KokoroLexiconEntry {
        word: "an",
        ipa: "\u{00E6}n",
    },
    KokoroLexiconEntry {
        word: "are",
        ipa: "\u{0251}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "as",
        ipa: "\u{00E6}z",
    },
    KokoroLexiconEntry {
        word: "be",
        ipa: "bi",
    },
    KokoroLexiconEntry {
        word: "been",
        ipa: "b\u{026A}n",
    },
    KokoroLexiconEntry {
        word: "but",
        ipa: "b\u{02CC}\u{028C}t",
    },
    KokoroLexiconEntry {
        word: "by",
        ipa: "bI",
    },
    KokoroLexiconEntry {
        word: "for",
        ipa: "f\u{0254}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "from",
        ipa: "f\u{0279}\u{028C}m",
    },
    KokoroLexiconEntry {
        word: "had",
        ipa: "h\u{00E6}d",
    },
    KokoroLexiconEntry {
        word: "has",
        ipa: "h\u{00E6}z",
    },
    KokoroLexiconEntry {
        word: "have",
        ipa: "h\u{00E6}v",
    },
    KokoroLexiconEntry {
        word: "he",
        ipa: "hi",
    },
    KokoroLexiconEntry {
        word: "her",
        ipa: "h\u{025C}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "here",
        ipa: "h\u{02C8}\u{026A}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "him",
        ipa: "h\u{02CC}\u{026A}m",
    },
    KokoroLexiconEntry {
        word: "his",
        ipa: "h\u{026A}z",
    },
    KokoroLexiconEntry {
        word: "i",
        ipa: "\u{02C8}I",
    },
    KokoroLexiconEntry {
        word: "if",
        ipa: "\u{026A}f",
    },
    KokoroLexiconEntry {
        word: "in",
        ipa: "\u{026A}n",
    },
    KokoroLexiconEntry {
        word: "is",
        ipa: "\u{026A}z",
    },
    KokoroLexiconEntry {
        word: "it",
        ipa: "\u{026A}t",
    },
    KokoroLexiconEntry {
        word: "its",
        ipa: "\u{026A}ts",
    },
    KokoroLexiconEntry {
        word: "me",
        ipa: "m\u{02CC}i",
    },
    KokoroLexiconEntry {
        word: "my",
        ipa: "mI",
    },
    KokoroLexiconEntry {
        word: "of",
        ipa: "\u{028C}v",
    },
    KokoroLexiconEntry {
        word: "on",
        ipa: "\u{02CC}\u{0254}n",
    },
    KokoroLexiconEntry {
        word: "or",
        ipa: "\u{0254}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "our",
        ipa: "\u{02CC}W\u{0259}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "out",
        ipa: "\u{02C8}Wt",
    },
    KokoroLexiconEntry {
        word: "she",
        ipa: "\u{0283}i",
    },
    KokoroLexiconEntry {
        word: "so",
        ipa: "s\u{02CC}O",
    },
    KokoroLexiconEntry {
        word: "than",
        ipa: "\u{00F0}\u{0259}n",
    },
    KokoroLexiconEntry {
        word: "that",
        ipa: "\u{00F0}\u{00E6}t",
    },
    KokoroLexiconEntry {
        word: "the",
        ipa: "\u{00F0}i",
    },
    KokoroLexiconEntry {
        word: "their",
        ipa: "\u{00F0}\u{025B}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "them",
        ipa: "\u{00F0}\u{02CC}\u{025B}m",
    },
    KokoroLexiconEntry {
        word: "then",
        ipa: "\u{00F0}\u{02C8}\u{025B}n",
    },
    KokoroLexiconEntry {
        word: "there",
        ipa: "\u{00F0}\u{025B}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "they",
        ipa: "\u{00F0}A",
    },
    KokoroLexiconEntry {
        word: "this",
        ipa: "\u{00F0}\u{026A}s",
    },
    KokoroLexiconEntry {
        word: "to",
        ipa: "tu",
    },
    KokoroLexiconEntry {
        word: "was",
        ipa: "w\u{028C}z",
    },
    KokoroLexiconEntry {
        word: "we",
        ipa: "wi",
    },
    KokoroLexiconEntry {
        word: "were",
        ipa: "w\u{025C}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "what",
        ipa: "w\u{02CC}\u{028C}t",
    },
    KokoroLexiconEntry {
        word: "when",
        ipa: "w\u{02CC}\u{025B}n",
    },
    KokoroLexiconEntry {
        word: "where",
        ipa: "w\u{02CC}\u{025B}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "which",
        ipa: "w\u{02CC}\u{026A}\u{02A7}",
    },
    KokoroLexiconEntry {
        word: "who",
        ipa: "h\u{02CC}u",
    },
    KokoroLexiconEntry {
        word: "why",
        ipa: "w\u{02CC}I",
    },
    KokoroLexiconEntry {
        word: "will",
        ipa: "w\u{026A}l",
    },
    KokoroLexiconEntry {
        word: "with",
        ipa: "w\u{026A}\u{00F0}",
    },
    KokoroLexiconEntry {
        word: "would",
        ipa: "w\u{028A}d",
    },
    KokoroLexiconEntry {
        word: "you",
        ipa: "ju",
    },
    KokoroLexiconEntry {
        word: "your",
        ipa: "j\u{028A}\u{0279}",
    },
    // Common words used to exercise the template's suffix rules.
    KokoroLexiconEntry {
        word: "hello",
        ipa: "h\u{0259}l\u{02C8}O",
    },
    KokoroLexiconEntry {
        word: "world",
        ipa: "w\u{02C8}\u{025C}\u{0279}ld",
    },
    KokoroLexiconEntry {
        word: "test",
        ipa: "t\u{02C8}\u{025B}st",
    },
    // WHY `check` and `tic` are here and `rock`/`tick` are not: the values are
    // verbatim from the checkpoint's `tokenizer.tts_dict.gold`, and each one is
    // the stem the template's `stem_ing` rules resolve a `-cking` word to.
    // `check` is the `word[:-3]` stem (line 223) of "checking"; `tic` is the
    // `word[:-4]` stem (line 225) of "ticking", which is what exercises the
    // `ck` half of that one rule.
    KokoroLexiconEntry {
        word: "check",
        ipa: "\u{02A7}\u{02C8}\u{025B}k",
    },
    KokoroLexiconEntry {
        word: "tic",
        ipa: "t\u{02C8}\u{026A}k",
    },
    KokoroLexiconEntry {
        word: "speech",
        ipa: "sp\u{02C8}i\u{02A7}",
    },
    KokoroLexiconEntry {
        word: "phone",
        ipa: "f\u{02C8}On",
    },
    KokoroLexiconEntry {
        word: "system",
        ipa: "s\u{02C8}\u{026A}st\u{0259}m",
    },
    KokoroLexiconEntry {
        word: "service",
        ipa: "s\u{02C8}\u{025C}\u{0279}v\u{0259}s",
    },
    KokoroLexiconEntry {
        word: "inter",
        ipa: "\u{026A}nt\u{02C8}\u{025C}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "os",
        ipa: "\u{02C8}\u{0251}s",
    },
    KokoroLexiconEntry {
        word: "cat",
        ipa: "k\u{02C8}\u{00E6}t",
    },
    KokoroLexiconEntry {
        word: "dog",
        ipa: "d\u{02C8}\u{0254}\u{0261}",
    },
    KokoroLexiconEntry {
        word: "run",
        ipa: "\u{0279}\u{02C8}\u{028C}n",
    },
    KokoroLexiconEntry {
        word: "want",
        ipa: "w\u{02C8}\u{0251}nt",
    },
    KokoroLexiconEntry {
        word: "work",
        ipa: "w\u{02C8}\u{025C}\u{0279}k",
    },
    KokoroLexiconEntry {
        word: "play",
        ipa: "pl\u{02C8}A",
    },
    KokoroLexiconEntry {
        word: "help",
        ipa: "h\u{02C8}\u{025B}lp",
    },
    KokoroLexiconEntry {
        word: "call",
        ipa: "k\u{02C8}\u{0254}l",
    },
    KokoroLexiconEntry {
        word: "talk",
        ipa: "t\u{02C8}\u{0254}k",
    },
    KokoroLexiconEntry {
        word: "bake",
        ipa: "b\u{02C8}Ak",
    },
    KokoroLexiconEntry {
        word: "stop",
        ipa: "st\u{02C8}\u{0251}p",
    },
    KokoroLexiconEntry {
        word: "plan",
        ipa: "pl\u{02C8}\u{00E6}n",
    },
    KokoroLexiconEntry {
        word: "hope",
        ipa: "h\u{02C8}Op",
    },
    KokoroLexiconEntry {
        word: "open",
        ipa: "\u{02C8}Op\u{1D4A}n",
    },
    KokoroLexiconEntry {
        word: "listen",
        ipa: "l\u{02C8}\u{026A}s\u{1D4A}n",
    },
    KokoroLexiconEntry {
        word: "speak",
        ipa: "sp\u{02C8}ik",
    },
    KokoroLexiconEntry {
        word: "read",
        ipa: "\u{0279}\u{02C8}id",
    },
    KokoroLexiconEntry {
        word: "write",
        ipa: "\u{0279}\u{02C8}It",
    },
    KokoroLexiconEntry {
        word: "send",
        ipa: "s\u{02C8}\u{025B}nd",
    },
    KokoroLexiconEntry {
        word: "make",
        ipa: "m\u{02CC}Ak",
    },
    KokoroLexiconEntry {
        word: "take",
        ipa: "t\u{02C8}Ak",
    },
    KokoroLexiconEntry {
        word: "come",
        ipa: "k\u{02C8}\u{028C}m",
    },
    KokoroLexiconEntry {
        word: "go",
        ipa: "\u{0261}\u{02CC}O",
    },
    KokoroLexiconEntry {
        word: "see",
        ipa: "s\u{02C8}i",
    },
    KokoroLexiconEntry {
        word: "know",
        ipa: "n\u{02C8}O",
    },
    KokoroLexiconEntry {
        word: "think",
        ipa: "\u{03B8}\u{02C8}\u{026A}\u{014B}k",
    },
    KokoroLexiconEntry {
        word: "say",
        ipa: "s\u{02C8}A",
    },
    KokoroLexiconEntry {
        word: "tell",
        ipa: "t\u{02C8}\u{025B}l",
    },
    KokoroLexiconEntry {
        word: "ask",
        ipa: "\u{02C8}\u{00E6}sk",
    },
    KokoroLexiconEntry {
        word: "use",
        ipa: "j\u{02C8}uz",
    },
    KokoroLexiconEntry {
        word: "find",
        ipa: "f\u{02C8}Ind",
    },
    KokoroLexiconEntry {
        word: "give",
        ipa: "\u{0261}\u{02C8}\u{026A}v",
    },
    KokoroLexiconEntry {
        word: "need",
        ipa: "n\u{02C8}id",
    },
    KokoroLexiconEntry {
        word: "feel",
        ipa: "f\u{02C8}il",
    },
    KokoroLexiconEntry {
        word: "become",
        ipa: "b\u{0259}k\u{02C8}\u{028C}m",
    },
    KokoroLexiconEntry {
        word: "leave",
        ipa: "l\u{02C8}iv",
    },
    KokoroLexiconEntry {
        word: "put",
        ipa: "p\u{02CC}\u{028A}t",
    },
    KokoroLexiconEntry {
        word: "mean",
        ipa: "m\u{02C8}in",
    },
    KokoroLexiconEntry {
        word: "keep",
        ipa: "k\u{02C8}ip",
    },
    KokoroLexiconEntry {
        word: "let",
        ipa: "l\u{02C8}\u{025B}t",
    },
    KokoroLexiconEntry {
        word: "begin",
        ipa: "b\u{0259}\u{0261}\u{02C8}\u{026A}n",
    },
    KokoroLexiconEntry {
        word: "seem",
        ipa: "s\u{02C8}im",
    },
    KokoroLexiconEntry {
        word: "walk",
        ipa: "w\u{02C8}\u{0254}k",
    },
    KokoroLexiconEntry {
        word: "sing",
        ipa: "s\u{02C8}\u{026A}\u{014B}",
    },
    KokoroLexiconEntry {
        word: "box",
        ipa: "b\u{02C8}\u{0251}ks",
    },
    KokoroLexiconEntry {
        word: "baby",
        ipa: "b\u{02C8}Abi",
    },
    KokoroLexiconEntry {
        word: "meet",
        ipa: "m\u{02C8}it",
    },
    KokoroLexiconEntry {
        word: "yes",
        ipa: "j\u{02C8}\u{025B}s",
    },
    KokoroLexiconEntry {
        word: "no",
        ipa: "n\u{02C8}O",
    },
    KokoroLexiconEntry {
        word: "okay",
        ipa: "\u{02CC}Ok\u{02C8}A",
    },
    KokoroLexiconEntry {
        word: "hi",
        ipa: "h\u{02C8}I",
    },
    KokoroLexiconEntry {
        word: "hey",
        ipa: "h\u{02C8}A",
    },
    KokoroLexiconEntry {
        word: "good",
        ipa: "\u{0261}\u{02C8}\u{028A}d",
    },
    KokoroLexiconEntry {
        word: "morning",
        ipa: "m\u{02C8}\u{0254}\u{0279}n\u{026A}\u{014B}",
    },
    KokoroLexiconEntry {
        word: "night",
        ipa: "n\u{02C8}It",
    },
    KokoroLexiconEntry {
        word: "today",
        ipa: "t\u{0259}d\u{02C8}A",
    },
    KokoroLexiconEntry {
        word: "tomorrow",
        ipa: "t\u{0259}m\u{02C8}\u{0251}\u{0279}O",
    },
    KokoroLexiconEntry {
        word: "now",
        ipa: "n\u{02C8}W",
    },
    KokoroLexiconEntry {
        word: "all",
        ipa: "\u{02C8}\u{0254}l",
    },
    KokoroLexiconEntry {
        word: "some",
        ipa: "s\u{02CC}\u{028C}m",
    },
    KokoroLexiconEntry {
        word: "any",
        ipa: "\u{02C8}\u{025B}ni",
    },
    KokoroLexiconEntry {
        word: "each",
        ipa: "\u{02C8}i\u{02A7}",
    },
    KokoroLexiconEntry {
        word: "every",
        ipa: "\u{02C8}\u{025B}v\u{0259}\u{0279}i",
    },
    KokoroLexiconEntry {
        word: "both",
        ipa: "b\u{02C8}O\u{03B8}",
    },
    KokoroLexiconEntry {
        word: "few",
        ipa: "fj\u{02C8}u",
    },
    KokoroLexiconEntry {
        word: "more",
        ipa: "m\u{02C8}\u{0254}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "most",
        ipa: "m\u{02C8}Ost",
    },
    KokoroLexiconEntry {
        word: "other",
        ipa: "\u{02C8}\u{028C}\u{00F0}\u{0259}\u{0279}",
    },
    KokoroLexiconEntry {
        word: "such",
        ipa: "s\u{02C8}\u{028C}\u{02A7}",
    },
    KokoroLexiconEntry {
        word: "only",
        ipa: "\u{02C8}Onli",
    },
    KokoroLexiconEntry {
        word: "own",
        ipa: "\u{02C8}On",
    },
    KokoroLexiconEntry {
        word: "same",
        ipa: "s\u{02C8}Am",
    },
    KokoroLexiconEntry {
        word: "very",
        ipa: "v\u{02C8}\u{025B}\u{0279}i",
    },
    KokoroLexiconEntry {
        word: "can",
        ipa: "k\u{00E6}n",
    },
    KokoroLexiconEntry {
        word: "just",
        ipa: "\u{02A4}\u{02C8}\u{028C}st",
    },
    KokoroLexiconEntry {
        word: "should",
        ipa: "\u{0283}\u{02CC}\u{028A}d",
    },
];

const KOKORO_ONES: [&str; 20] = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
];

const KOKORO_TENS: [&str; 10] = [
    "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
];

const KOKORO_SCALES: [(u64, &str); 4] = [
    (1_000_000_000_000, "trillion"),
    (1_000_000_000, "billion"),
    (1_000_000, "million"),
    (1_000, "thousand"),
];

#[derive(Clone, Copy)]
struct KokoroIrregularOrdinal {
    card_word: &'static str,
    ordinal_word: &'static str,
}

/// The template's exact irregular-ordinal map.
const KOKORO_IRREGULAR_ORDINALS: [KokoroIrregularOrdinal; 7] = [
    KokoroIrregularOrdinal {
        card_word: "one",
        ordinal_word: "first",
    },
    KokoroIrregularOrdinal {
        card_word: "two",
        ordinal_word: "second",
    },
    KokoroIrregularOrdinal {
        card_word: "three",
        ordinal_word: "third",
    },
    KokoroIrregularOrdinal {
        card_word: "five",
        ordinal_word: "fifth",
    },
    KokoroIrregularOrdinal {
        card_word: "eight",
        ordinal_word: "eighth",
    },
    KokoroIrregularOrdinal {
        card_word: "nine",
        ordinal_word: "ninth",
    },
    KokoroIrregularOrdinal {
        card_word: "twelve",
        ordinal_word: "twelfth",
    },
];

const KOKORO_MAX_WORD_BYTES: usize = 128;
const KOKORO_MAX_WORD_LIST_BYTES: usize = 256;
const KOKORO_MAX_WORD_IPA_BYTES: usize = 512;

/// Bounded UTF-8 IPA builder. It never grows its backing slice.
struct KokoroPhonemeBuilder<'a> {
    bytes: &'a mut [u8],
    len: usize,
}

impl<'a> KokoroPhonemeBuilder<'a> {
    fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, len: 0 }
    }

    fn push_str(&mut self, value: &str) -> Result<(), KokoroPhonemizerError> {
        let end = self
            .len
            .checked_add(value.len())
            .ok_or(KokoroPhonemizerError::OutputTooSmall)?;
        if end > self.bytes.len() || end > KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES {
            return Err(KokoroPhonemizerError::OutputTooSmall);
        }
        self.bytes[self.len..end].copy_from_slice(value.as_bytes());
        self.len = end;
        Ok(())
    }

    fn push_char(&mut self, value: char) -> Result<(), KokoroPhonemizerError> {
        let mut encoded = [0u8; 4];
        self.push_str(value.encode_utf8(&mut encoded))
    }
}

/// Bounded list of expansion words. Number expansion never allocates.
struct KokoroWordList {
    bytes: [u8; KOKORO_MAX_WORD_LIST_BYTES],
    len: usize,
}

impl KokoroWordList {
    fn new() -> Self {
        Self {
            bytes: [0u8; KOKORO_MAX_WORD_LIST_BYTES],
            len: 0,
        }
    }

    // WHY this is not `OutputTooSmall`: the list is this module's own fixed
    // 256-byte buffer, and the only way to fill it is a number whose expansion
    // is longer than that (for example `18446744073709551615`). A caller who is
    // handed `OutputTooSmall` would grow a buffer that is not theirs to grow.
    fn push_word(&mut self, word: &str) -> Result<(), KokoroPhonemizerError> {
        let extra = word.len() + usize::from(self.len != 0);
        let end = self
            .len
            .checked_add(extra)
            .ok_or(KokoroPhonemizerError::WordListOverflow)?;
        if end > self.bytes.len() {
            return Err(KokoroPhonemizerError::WordListOverflow);
        }
        if self.len != 0 {
            self.bytes[self.len] = b' ';
            self.len += 1;
        }
        self.bytes[self.len..self.len + word.len()].copy_from_slice(word.as_bytes());
        self.len += word.len();
        Ok(())
    }

    fn last_word_bounds(&self) -> Option<(usize, usize)> {
        if self.len == 0 {
            return None;
        }
        let mut start = self.len;
        while start > 0 && self.bytes[start - 1] != b' ' {
            start -= 1;
        }
        Some((start, self.len))
    }

    fn replace_last_word(&mut self, replacement: &str) -> Result<(), KokoroPhonemizerError> {
        let (start, _) = self
            .last_word_bounds()
            .ok_or(KokoroPhonemizerError::InvalidNumber)?;
        let end = start + replacement.len();
        if end > self.bytes.len() {
            return Err(KokoroPhonemizerError::WordListOverflow);
        }
        self.bytes[start..end].copy_from_slice(replacement.as_bytes());
        self.len = end;
        Ok(())
    }
}

fn kokoro_lexicon(word: &str) -> Option<&'static str> {
    KOKORO_LEXICON
        .iter()
        .find(|entry| entry.word.as_bytes() == word.as_bytes())
        .map(|entry| entry.ipa)
}

/// Whether the template's word rules read this character as a letter.
///
/// The template folds an accented Latin letter to its base letter before it
/// scans (the FOLD table, lines 21-24), so "é" is a letter to it and the
/// port reads it the same way.
fn kokoro_is_letter(value: char) -> bool {
    value.is_ascii_alphabetic() || kokoro_fold_latin(value).is_some()
}

/// The exact FOLD table from `tokenizer.chat_template.tts`, restricted to the
/// Latin letters that can occur in an English word.
fn kokoro_fold_latin(value: char) -> Option<&'static str> {
    match value {
        '\u{00E0}' | '\u{00E1}' | '\u{00E2}' | '\u{00E3}' | '\u{00E4}' | '\u{00E5}'
        | '\u{0101}' | '\u{0103}' => Some("a"),
        '\u{00C0}' | '\u{00C1}' | '\u{00C2}' | '\u{00C3}' | '\u{00C4}' | '\u{00C5}'
        | '\u{0100}' | '\u{0102}' => Some("A"),
        '\u{00E7}' | '\u{0107}' | '\u{010D}' => Some("c"),
        '\u{00C7}' | '\u{0106}' | '\u{010C}' => Some("C"),
        '\u{00E8}' | '\u{00E9}' | '\u{00EA}' | '\u{00EB}' | '\u{0113}' | '\u{0117}'
        | '\u{0119}' | '\u{011B}' => Some("e"),
        '\u{00C8}' | '\u{00C9}' | '\u{00CA}' | '\u{00CB}' | '\u{0112}' | '\u{0116}'
        | '\u{0118}' | '\u{011A}' => Some("E"),
        '\u{00EC}' | '\u{00ED}' | '\u{00EE}' | '\u{00EF}' | '\u{012B}' | '\u{0131}' => Some("i"),
        '\u{00CC}' | '\u{00CD}' | '\u{00CE}' | '\u{00CF}' | '\u{012A}' | '\u{0130}' => Some("I"),
        '\u{00F1}' | '\u{0144}' | '\u{0148}' => Some("n"),
        '\u{00D1}' | '\u{0143}' | '\u{0147}' => Some("N"),
        '\u{00F2}' | '\u{00F3}' | '\u{00F4}' | '\u{00F5}' | '\u{00F6}' | '\u{00F8}'
        | '\u{014D}' | '\u{0151}' => Some("o"),
        '\u{00D2}' | '\u{00D3}' | '\u{00D4}' | '\u{00D5}' | '\u{00D6}' | '\u{00D8}'
        | '\u{014C}' | '\u{0150}' => Some("O"),
        '\u{00F9}' | '\u{00FA}' | '\u{00FB}' | '\u{00FC}' | '\u{016B}' | '\u{016F}'
        | '\u{0171}' => Some("u"),
        '\u{00D9}' | '\u{00DA}' | '\u{00DB}' | '\u{00DC}' | '\u{016A}' | '\u{016E}'
        | '\u{0170}' => Some("U"),
        '\u{00FD}' | '\u{00FF}' => Some("y"),
        '\u{00DD}' | '\u{0178}' => Some("Y"),
        '\u{015B}' | '\u{0161}' | '\u{0219}' => Some("s"),
        '\u{015A}' | '\u{0160}' | '\u{0218}' => Some("S"),
        '\u{017A}' | '\u{017C}' | '\u{017E}' => Some("z"),
        '\u{0179}' | '\u{017B}' | '\u{017D}' => Some("Z"),
        '\u{0142}' => Some("l"),
        '\u{0141}' => Some("L"),
        '\u{00DF}' => Some("ss"),
        '\u{00E6}' => Some("ae"),
        '\u{00C6}' => Some("AE"),
        '\u{0153}' => Some("oe"),
        '\u{0152}' => Some("OE"),
        _ => None,
    }
}

fn kokoro_push_lts_piece(
    builder: &mut KokoroPhonemeBuilder<'_>,
    piece: &str,
    stressed: &mut bool,
) -> Result<(), KokoroPhonemizerError> {
    for value in piece.chars() {
        let is_vowel = matches!(
            value,
            'A' | 'E'
                | 'I'
                | 'O'
                | 'U'
                | 'Y'
                | 'a'
                | 'e'
                | 'i'
                | 'o'
                | 'u'
                | 'y'
                | '\u{00E6}'
                | '\u{0251}'
                | '\u{0259}'
                | '\u{025B}'
                | '\u{026A}'
                | '\u{028A}'
                | '\u{028C}'
                | '\u{0254}'
        );
        if is_vowel && !*stressed {
            builder.push_char('\u{02C8}')?;
            *stressed = true;
        }
        builder.push_char(value)?;
    }
    Ok(())
}

/// Deterministic letter-to-sound approximation for words outside the compact
/// lexicon. It applies the template's doubled-consonant/`ck` normalization,
/// then a small deterministic grapheme table. This is not misaki's learned LTS
/// model and must not be presented as one.
fn kokoro_fallback_lts(
    word: &str,
    out: &mut [u8; KOKORO_MAX_WORD_IPA_BYTES],
) -> Result<usize, KokoroPhonemizerError> {
    let mut normalized = [0u8; KOKORO_MAX_WORD_BYTES];
    let mut normalized_len = 0usize;
    for byte in word.bytes() {
        if byte == b'\'' {
            continue;
        }
        let lower = byte.to_ascii_lowercase();
        if normalized_len >= normalized.len() {
            return Err(KokoroPhonemizerError::InputTooLong);
        }
        normalized[normalized_len] = lower;
        normalized_len += 1;
    }

    // The template's LTS normalization runs in two passes, and the order
    // matters: first every doubled consonant says one sound, and then EVERY
    // `ck` says one sound, wherever it is in the word. The template's own
    // line is `w.s = w.s | replace('ck', 'k')`, which is a replacement over
    // the whole word and not a check of its last two characters.
    //
    // WHY THE SECOND PASS EXISTS HERE: a trailing-only check read "backpack"
    // as "backpak" where the template reads it as "bakpack". The word is
    // outside the compact lexicon either way, so the two answers differ only
    // in the fallback -- but the fallback is the only place this front end
    // claims to follow the template's own normalization, so it has to follow
    // it exactly.
    let mut collapsed = [0u8; KOKORO_MAX_WORD_BYTES];
    let mut collapsed_len = 0usize;
    let mut index = 0usize;
    while index < normalized_len {
        let current = normalized[index];
        let doubled = index + 1 < normalized_len
            && normalized[index + 1] == current
            && matches!(
                current,
                b'b' | b'c'
                    | b'd'
                    | b'f'
                    | b'g'
                    | b'h'
                    | b'j'
                    | b'k'
                    | b'l'
                    | b'm'
                    | b'n'
                    | b'p'
                    | b'q'
                    | b'r'
                    | b's'
                    | b't'
                    | b'v'
                    | b'w'
                    | b'x'
                    | b'y'
                    | b'z'
            );
        if doubled {
            index += 1;
        }
        if collapsed_len >= collapsed.len() {
            return Err(KokoroPhonemizerError::InputTooLong);
        }
        collapsed[collapsed_len] = current;
        collapsed_len += 1;
        index += 1;
    }

    // The template's second pass: `ck` says one sound, wherever it is.
    let mut folded = [0u8; KOKORO_MAX_WORD_BYTES];
    let mut folded_len = 0usize;
    let mut index = 0usize;
    while index < collapsed_len {
        let current = collapsed[index];
        if current == b'c' && index + 1 < collapsed_len && collapsed[index + 1] == b'k' {
            if folded_len >= folded.len() {
                return Err(KokoroPhonemizerError::InputTooLong);
            }
            folded[folded_len] = b'k';
            folded_len += 1;
            index += 2;
            continue;
        }
        if folded_len >= folded.len() {
            return Err(KokoroPhonemizerError::InputTooLong);
        }
        folded[folded_len] = current;
        folded_len += 1;
        index += 1;
    }
    let collapsed = folded;
    let collapsed_len = folded_len;

    let mut builder = KokoroPhonemeBuilder::new(out);
    let mut stressed = false;
    let mut index = 0usize;
    while index < collapsed_len {
        let remaining = collapsed_len - index;
        let has = |needle: &[u8]| {
            remaining >= needle.len() && &collapsed[index..index + needle.len()] == needle
        };
        let next_is_vowel = |pos: usize| {
            pos < collapsed_len && matches!(collapsed[pos], b'a' | b'e' | b'i' | b'o' | b'u' | b'y')
        };

        if has(b"tch") {
            kokoro_push_lts_piece(&mut builder, "t\u{0283}", &mut stressed)?;
            index += 3;
        } else if has(b"ch") {
            kokoro_push_lts_piece(&mut builder, "t\u{0283}", &mut stressed)?;
            index += 2;
        } else if has(b"sh") {
            kokoro_push_lts_piece(&mut builder, "\u{0283}", &mut stressed)?;
            index += 2;
        } else if has(b"th") {
            kokoro_push_lts_piece(&mut builder, "\u{03B8}", &mut stressed)?;
            index += 2;
        } else if has(b"ph") {
            kokoro_push_lts_piece(&mut builder, "f", &mut stressed)?;
            index += 2;
        } else if has(b"ng") {
            kokoro_push_lts_piece(&mut builder, "\u{014B}", &mut stressed)?;
            index += 2;
        } else if has(b"qu") {
            kokoro_push_lts_piece(&mut builder, "kw", &mut stressed)?;
            index += 2;
        } else if has(b"ck") {
            kokoro_push_lts_piece(&mut builder, "k", &mut stressed)?;
            index += 2;
        } else if has(b"gh") {
            index += 2;
        } else if has(b"kn") {
            kokoro_push_lts_piece(&mut builder, "n", &mut stressed)?;
            index += 2;
        } else if has(b"wr") {
            kokoro_push_lts_piece(&mut builder, "\u{0279}", &mut stressed)?;
            index += 2;
        } else if has(b"ee") {
            kokoro_push_lts_piece(&mut builder, "i", &mut stressed)?;
            index += 2;
        } else if has(b"ea") {
            kokoro_push_lts_piece(&mut builder, "i", &mut stressed)?;
            index += 2;
        } else if has(b"oo") {
            kokoro_push_lts_piece(&mut builder, "u", &mut stressed)?;
            index += 2;
        } else if has(b"ou") || has(b"ow") {
            kokoro_push_lts_piece(&mut builder, "a\u{028A}", &mut stressed)?;
            index += 2;
        } else if has(b"oi") || has(b"oy") {
            kokoro_push_lts_piece(&mut builder, "\u{0254}\u{026A}", &mut stressed)?;
            index += 2;
        } else if has(b"ai") || has(b"ay") {
            kokoro_push_lts_piece(&mut builder, "e\u{026A}", &mut stressed)?;
            index += 2;
        } else if has(b"au") || has(b"aw") {
            kokoro_push_lts_piece(&mut builder, "\u{0254}", &mut stressed)?;
            index += 2;
        } else if has(b"ar") {
            kokoro_push_lts_piece(&mut builder, "\u{0251}\u{0279}", &mut stressed)?;
            index += 2;
        } else if has(b"or") {
            kokoro_push_lts_piece(&mut builder, "\u{0254}\u{0279}", &mut stressed)?;
            index += 2;
        } else if has(b"er") || has(b"ir") || has(b"ur") {
            kokoro_push_lts_piece(&mut builder, "\u{0259}\u{0279}", &mut stressed)?;
            index += 2;
        } else {
            let current = collapsed[index];
            if current == b'e' && index + 1 == collapsed_len && collapsed_len > 2 {
                index += 1;
                continue;
            }
            let piece: &str = match current {
                b'a' => "\u{00E6}",
                b'b' => "b",
                b'c' => {
                    if next_is_vowel(index + 1) {
                        "s"
                    } else {
                        "k"
                    }
                }
                b'd' => "d",
                b'e' => {
                    if remaining == 1 {
                        "i"
                    } else if remaining == 2 && index == 0 {
                        "i"
                    } else {
                        "\u{025B}"
                    }
                }
                b'f' => "f",
                b'g' => {
                    if next_is_vowel(index + 1) {
                        "d\u{0292}"
                    } else {
                        "\u{0261}"
                    }
                }
                b'h' => "h",
                b'i' => "\u{026A}",
                b'j' => "d\u{0292}",
                b'k' => "k",
                b'l' => "l",
                b'm' => "m",
                b'n' => "n",
                b'o' => "\u{0251}",
                b'p' => "p",
                b'q' => "k",
                b'r' => "\u{0279}",
                b's' => {
                    if index > 0 && next_is_vowel(index + 1) && next_is_vowel(index - 1) {
                        "z"
                    } else {
                        "s"
                    }
                }
                b't' => "t",
                b'u' => "\u{028C}",
                b'v' => "v",
                b'w' => "w",
                b'x' => "ks",
                b'y' => {
                    if index == 0 {
                        "j"
                    } else if index + 1 == collapsed_len {
                        "i"
                    } else {
                        "\u{026A}"
                    }
                }
                b'z' => "z",
                _ => "",
            };
            if !piece.is_empty() {
                kokoro_push_lts_piece(&mut builder, piece, &mut stressed)?;
            }
            index += 1;
        }
    }

    if builder.len == 0 {
        return Err(KokoroPhonemizerError::UnknownToken);
    }
    Ok(builder.len)
}

fn kokoro_sfx_s(
    stem: &str,
    out: &mut [u8; KOKORO_MAX_WORD_IPA_BYTES],
) -> Result<usize, KokoroPhonemizerError> {
    if stem.is_empty() {
        return Ok(0);
    }
    let mut builder = KokoroPhonemeBuilder::new(out);
    builder.push_str(stem)?;
    let suffix = match stem.chars().last() {
        Some('p') | Some('t') | Some('k') | Some('f') | Some('\u{03B8}') => "s",
        Some('s') | Some('z') | Some('\u{0283}') | Some('\u{0292}') | Some('\u{02A7}')
        | Some('\u{02A4}') => "\u{1D7B}z",
        _ => "z",
    };
    builder.push_str(suffix)?;
    Ok(builder.len)
}

fn kokoro_sfx_ed(
    stem: &str,
    out: &mut [u8; KOKORO_MAX_WORD_IPA_BYTES],
) -> Result<usize, KokoroPhonemizerError> {
    let mut builder = KokoroPhonemeBuilder::new(out);
    let last = stem.chars().last();
    let previous = stem.chars().rev().nth(1);
    if last.is_none() {
        return Ok(0);
    }
    match last {
        Some('p') | Some('k') | Some('f') | Some('\u{03B8}') | Some('\u{0283}') | Some('s')
        | Some('\u{02A7}') => {
            builder.push_str(stem)?;
            builder.push_str("t")?;
        }
        Some('d') => {
            builder.push_str(stem)?;
            builder.push_str("\u{1D7B}d")?;
        }
        Some('t') => {
            if stem.chars().count() < 2 {
                builder.push_str(stem)?;
                builder.push_str("\u{026A}d")?;
            } else if previous.is_some_and(|value| {
                "AIOWYiu\u{00E6}\u{0251}\u{0259}\u{025B}\u{026A}\u{0279}\u{028A}\u{028C}"
                    .contains(value)
            }) {
                builder.push_str(&stem[..stem.len() - 1])?;
                builder.push_str("T\u{1D7B}d")?;
            } else {
                builder.push_str(stem)?;
                builder.push_str("\u{1D7B}d")?;
            }
        }
        Some(_) => {
            builder.push_str(stem)?;
            builder.push_str("d")?;
        }
        None => return Ok(0),
    }
    Ok(builder.len)
}

fn kokoro_sfx_ing(
    stem: &str,
    out: &mut [u8; KOKORO_MAX_WORD_IPA_BYTES],
) -> Result<usize, KokoroPhonemizerError> {
    let mut builder = KokoroPhonemeBuilder::new(out);
    if stem.is_empty() {
        return Ok(0);
    }
    let last = stem.chars().last();
    let previous = stem.chars().rev().nth(1);
    if stem.chars().count() > 1
        && last == Some('t')
        && previous.is_some_and(|value| {
            "AIOWYiu\u{00E6}\u{0251}\u{0259}\u{025B}\u{026A}\u{0279}\u{028A}\u{028C}"
                .contains(value)
        })
    {
        builder.push_str(&stem[..stem.len() - 1])?;
        builder.push_str("T\u{026A}\u{014B}")?;
    } else {
        builder.push_str(stem)?;
        builder.push_str("\u{026A}\u{014B}")?;
    }
    Ok(builder.len)
}

fn kokoro_try_plural_stem(
    word: &str,
    out: &mut [u8; KOKORO_MAX_WORD_IPA_BYTES],
) -> Result<Option<usize>, KokoroPhonemizerError> {
    let bytes = word.as_bytes();
    let len = bytes.len();
    if len < 3 || !word.ends_with('s') {
        return Ok(None);
    }
    if !word.ends_with("ss") {
        if let Some(stem) = kokoro_lexicon(&word[..len - 1]) {
            return Ok(Some(kokoro_sfx_s(stem, out)?));
        }
    }
    if (word.ends_with("'s") || (len > 4 && word.ends_with("es") && !word.ends_with("ies")))
        && len >= 2
    {
        if let Some(stem) = kokoro_lexicon(&word[..len - 2]) {
            return Ok(Some(kokoro_sfx_s(stem, out)?));
        }
    }
    if len > 4 && word.ends_with("ies") {
        let mut candidate = [0u8; KOKORO_MAX_WORD_BYTES];
        candidate[..len - 3].copy_from_slice(&bytes[..len - 3]);
        candidate[len - 3] = b'y';
        if let Ok(candidate_text) = core::str::from_utf8(&candidate[..len - 2]) {
            if let Some(stem) = kokoro_lexicon(candidate_text) {
                return Ok(Some(kokoro_sfx_s(stem, out)?));
            }
        }
    }
    Ok(None)
}

fn kokoro_try_ed_stem(
    word: &str,
    out: &mut [u8; KOKORO_MAX_WORD_IPA_BYTES],
) -> Result<Option<usize>, KokoroPhonemizerError> {
    let bytes = word.as_bytes();
    let len = bytes.len();
    if len < 4 || !word.ends_with('d') {
        return Ok(None);
    }
    if !word.ends_with("dd") {
        if let Some(stem) = kokoro_lexicon(&word[..len - 1]) {
            return Ok(Some(kokoro_sfx_ed(stem, out)?));
        }
    }
    if len > 4 && word.ends_with("ed") && !word.ends_with("eed") {
        if let Some(stem) = kokoro_lexicon(&word[..len - 2]) {
            return Ok(Some(kokoro_sfx_ed(stem, out)?));
        }
    }
    Ok(None)
}

fn kokoro_try_ing_stem(
    word: &str,
    out: &mut [u8; KOKORO_MAX_WORD_IPA_BYTES],
) -> Result<Option<usize>, KokoroPhonemizerError> {
    let bytes = word.as_bytes();
    let len = bytes.len();
    if len < 5 || !word.ends_with("ing") {
        return Ok(None);
    }
    if len > 5 {
        if let Some(stem) = kokoro_lexicon(&word[..len - 3]) {
            return Ok(Some(kokoro_sfx_ing(stem, out)?));
        }
    }
    let mut with_e = [0u8; KOKORO_MAX_WORD_BYTES];
    with_e[..len - 3].copy_from_slice(&bytes[..len - 3]);
    with_e[len - 3] = b'e';
    if let Ok(candidate) = core::str::from_utf8(&with_e[..len - 2]) {
        if let Some(stem) = kokoro_lexicon(candidate) {
            return Ok(Some(kokoro_sfx_ing(stem, out)?));
        }
    }
    // The template's `stem_ing` third rule (`tokenizer.chat_template.tts`, line
    // 225): a doubled consonant or `ck` before `ing` says one sound, so the
    // stem is the word minus those four characters. `ck` is a two-character
    // alternative of that one pattern, not a doubled pair, which is why it
    // needs its own arm.
    if len > 5 {
        let pair_start = len - 5;
        let pair = &bytes[pair_start..pair_start + 2];
        let doubled = (pair[0] == pair[1]
            && matches!(
                pair[0],
                b'b' | b'c'
                    | b'd'
                    | b'g'
                    | b'k'
                    | b'l'
                    | b'm'
                    | b'n'
                    | b'p'
                    | b'r'
                    | b's'
                    | b't'
                    | b'v'
                    | b'x'
                    | b'z'
            ))
            || pair == b"ck";
        if doubled {
            if let Some(stem) = kokoro_lexicon(&word[..len - 4]) {
                return Ok(Some(kokoro_sfx_ing(stem, out)?));
            }
        }
    }
    Ok(None)
}

fn kokoro_pronounce_word(
    word: &str,
    out: &mut [u8; KOKORO_MAX_WORD_IPA_BYTES],
) -> Result<usize, KokoroPhonemizerError> {
    if let Some(ipa) = kokoro_lexicon(word) {
        let mut builder = KokoroPhonemeBuilder::new(out);
        builder.push_str(ipa)?;
        return Ok(builder.len);
    }

    // WHY the possessive splits here: the template reaches it by two routes. A
    // known stem goes through `stem_s` (line 187-188), whose own suffix list
    // names `'s` and therefore takes `sfx_s` -- so "dog's" is the plural of
    // "dog", `d\u{02C8}\u{0254}\u{0261}z`. Only a stem the lexicon does not know
    // falls to `word_tok` line 480, which glues `gold("'s")` -- a bare `s` --
    // onto the fallback reading.
    if word.ends_with("'s") && word.len() > 2 {
        let base = &word[..word.len() - 2];
        let known_base = kokoro_lexicon(base).is_some();
        let mut base_ipa = [0u8; KOKORO_MAX_WORD_IPA_BYTES];
        let base_len = if let Some(ipa) = kokoro_lexicon(base) {
            let mut builder = KokoroPhonemeBuilder::new(&mut base_ipa);
            builder.push_str(ipa)?;
            builder.len
        } else {
            kokoro_fallback_lts(base, &mut base_ipa)?
        };
        let base_text = core::str::from_utf8(&base_ipa[..base_len])
            .map_err(|_| KokoroPhonemizerError::UnknownToken)?;
        if known_base {
            return Ok(kokoro_sfx_s(base_text, out)?);
        }
        let mut builder = KokoroPhonemeBuilder::new(out);
        builder.push_str(base_text)?;
        builder.push_str("s")?;
        return Ok(builder.len);
    }

    if let Some(len) = kokoro_try_plural_stem(word, out)? {
        return Ok(len);
    }
    if let Some(len) = kokoro_try_ed_stem(word, out)? {
        return Ok(len);
    }
    if let Some(len) = kokoro_try_ing_stem(word, out)? {
        return Ok(len);
    }
    kokoro_fallback_lts(word, out)
}

fn kokoro_append_word_list(
    builder: &mut KokoroPhonemeBuilder<'_>,
    words: &KokoroWordList,
    unstress_point: bool,
) -> Result<(), KokoroPhonemizerError> {
    let mut first = true;
    for word in core::str::from_utf8(&words.bytes[..words.len])
        .map_err(|_| KokoroPhonemizerError::UnknownToken)?
        .split(' ')
    {
        if word.is_empty() {
            continue;
        }
        if !first {
            builder.push_char(' ')?;
        }
        let ipa = if unstress_point && word == "point" {
            "pYnt"
        } else {
            kokoro_lexicon(word).ok_or(KokoroPhonemizerError::UnknownToken)?
        };
        builder.push_str(ipa)?;
        first = false;
    }
    Ok(())
}

fn kokoro_append_card_words(
    number: u64,
    words: &mut KokoroWordList,
) -> Result<(), KokoroPhonemizerError> {
    if number < 20 {
        return words.push_word(KOKORO_ONES[number as usize]);
    }
    if number < 100 {
        words.push_word(KOKORO_TENS[(number / 10) as usize])?;
        let remainder = (number % 10) as usize;
        if remainder != 0 {
            words.push_word(KOKORO_ONES[remainder])?;
        }
        return Ok(());
    }
    if number < 1_000 {
        words.push_word(KOKORO_ONES[(number / 100) as usize])?;
        words.push_word("hundred")?;
        let remainder = number % 100;
        if remainder != 0 {
            kokoro_append_card_words(remainder, words)?;
        }
        return Ok(());
    }
    for (scale, name) in KOKORO_SCALES {
        if number >= scale {
            kokoro_append_card_words(number / scale, words)?;
            words.push_word(name)?;
            let remainder = number % scale;
            if remainder != 0 {
                kokoro_append_card_words(remainder, words)?;
            }
            return Ok(());
        }
    }
    Err(KokoroPhonemizerError::InvalidNumber)
}

fn kokoro_append_ordinal_words(
    number: u64,
    words: &mut KokoroWordList,
) -> Result<(), KokoroPhonemizerError> {
    kokoro_append_card_words(number, words)?;
    let (start, end) = words
        .last_word_bounds()
        .ok_or(KokoroPhonemizerError::InvalidNumber)?;
    let last = core::str::from_utf8(&words.bytes[start..end])
        .map_err(|_| KokoroPhonemizerError::InvalidNumber)?;
    if let Some(irregular) = KOKORO_IRREGULAR_ORDINALS
        .iter()
        .find(|candidate| candidate.card_word.as_bytes() == last.as_bytes())
    {
        return words.replace_last_word(irregular.ordinal_word);
    }
    // WHY THE BUFFER IS CHECKED AND NOT ASSUMED: the word being replaced is
    // one of the template's own card words, so today it is at most nine
    // bytes and the slice below cannot overrun. "Today" is not a bound. A
    // word one edit longer would index past the end of a fixed array and
    // panic a service that has no unwinding, so the length is checked and
    // the failure is reported as a number the expansion cannot express.
    const MAX_ORDINAL_WORD: usize = 32;
    let mut replacement = [0u8; MAX_ORDINAL_WORD];
    if last.ends_with('y') {
        let stem = last.len() - 1;
        let total = stem
            .checked_add(4)
            .filter(|value| *value <= MAX_ORDINAL_WORD)
            .ok_or(KokoroPhonemizerError::InvalidNumber)?;
        replacement[..stem].copy_from_slice(&last.as_bytes()[..stem]);
        replacement[stem..total].copy_from_slice(b"ieth");
        let replacement_text = core::str::from_utf8(&replacement[..total])
            .map_err(|_| KokoroPhonemizerError::InvalidNumber)?;
        return words.replace_last_word(replacement_text);
    }
    let total = last
        .len()
        .checked_add(2)
        .filter(|value| *value <= MAX_ORDINAL_WORD)
        .ok_or(KokoroPhonemizerError::InvalidNumber)?;
    replacement[..last.len()].copy_from_slice(last.as_bytes());
    replacement[last.len()..total].copy_from_slice(b"th");
    let replacement_text = core::str::from_utf8(&replacement[..total])
        .map_err(|_| KokoroPhonemizerError::InvalidNumber)?;
    words.replace_last_word(replacement_text)
}

fn kokoro_append_year_words(
    number: u64,
    words: &mut KokoroWordList,
) -> Result<(), KokoroPhonemizerError> {
    let high = number / 100;
    let low = number % 100;
    if high == 0 || (high % 10 == 0 && low < 10) || high >= 100 {
        return kokoro_append_card_words(number, words);
    }
    kokoro_append_card_words(high, words)?;
    if low == 0 {
        words.push_word("hundred")?;
    } else if low < 10 {
        words.push_word("oh")?;
        kokoro_append_card_words(low, words)?;
    } else {
        kokoro_append_card_words(low, words)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum KokoroNumberSuffix {
    None,
    Ordinal,
    PluralOrPossessive,
    Ed,
    Ing,
}

fn kokoro_parse_unsigned(bytes: &[u8]) -> Result<u64, KokoroPhonemizerError> {
    let mut value = 0u64;
    let mut saw_digit = false;
    for &byte in bytes {
        if byte == b',' {
            continue;
        }
        if !byte.is_ascii_digit() {
            return Err(KokoroPhonemizerError::InvalidNumber);
        }
        saw_digit = true;
        value = value
            .checked_mul(10)
            .and_then(|current| current.checked_add((byte - b'0') as u64))
            .ok_or(KokoroPhonemizerError::InvalidNumber)?;
    }
    if saw_digit {
        Ok(value)
    } else {
        Err(KokoroPhonemizerError::InvalidNumber)
    }
}

fn kokoro_append_number(
    number: &[u8],
    suffix: KokoroNumberSuffix,
    builder: &mut KokoroPhonemeBuilder<'_>,
) -> Result<(), KokoroPhonemizerError> {
    let negative = number.first() == Some(&b'-');
    let unsigned = if negative { &number[1..] } else { number };
    let mut split = None;
    for (index, &byte) in unsigned.iter().enumerate() {
        if byte == b'.' {
            split = Some(index);
            break;
        }
    }
    let (integer_bytes, fraction_bytes) = match split {
        Some(index) => (&unsigned[..index], &unsigned[index + 1..]),
        None => (unsigned, &[][..]),
    };
    let integer = if integer_bytes.is_empty() {
        0
    } else {
        kokoro_parse_unsigned(integer_bytes)?
    };

    let mut words = KokoroWordList::new();
    if negative {
        words.push_word("minus")?;
    }
    if fraction_bytes.is_empty() {
        let is_four_digit_year =
            !negative && unsigned.len() == 4 && unsigned.iter().all(|byte| byte.is_ascii_digit());
        match suffix {
            KokoroNumberSuffix::Ordinal if split.is_none() => {
                kokoro_append_ordinal_words(integer, &mut words)?;
            }
            _ if is_four_digit_year => kokoro_append_year_words(integer, &mut words)?,
            _ => kokoro_append_card_words(integer, &mut words)?,
        }
    } else {
        if !integer_bytes.is_empty() {
            kokoro_append_card_words(integer, &mut words)?;
        }
        words.push_word("point")?;
        for &digit in fraction_bytes {
            if !digit.is_ascii_digit() {
                return Err(KokoroPhonemizerError::InvalidNumber);
            }
            words.push_word(KOKORO_ONES[(digit - b'0') as usize])?;
        }
    }

    let mut base_ipa = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
    let mut base_builder = KokoroPhonemeBuilder::new(&mut base_ipa);
    kokoro_append_word_list(&mut base_builder, &words, true)?;
    let base_len = base_builder.len;
    let base = core::str::from_utf8(&base_ipa[..base_len])
        .map_err(|_| KokoroPhonemizerError::UnknownToken)?;

    let mut suffixed = [0u8; KOKORO_MAX_WORD_IPA_BYTES];
    let suffixed_len = match suffix {
        KokoroNumberSuffix::None | KokoroNumberSuffix::Ordinal => base.len(),
        KokoroNumberSuffix::PluralOrPossessive => kokoro_sfx_s(base, &mut suffixed)?,
        KokoroNumberSuffix::Ed => kokoro_sfx_ed(base, &mut suffixed)?,
        KokoroNumberSuffix::Ing => kokoro_sfx_ing(base, &mut suffixed)?,
    };
    if matches!(
        suffix,
        KokoroNumberSuffix::None | KokoroNumberSuffix::Ordinal
    ) {
        builder.push_str(base)?;
    } else {
        builder.push_str(
            core::str::from_utf8(&suffixed[..suffixed_len])
                .map_err(|_| KokoroPhonemizerError::UnknownToken)?,
        )?;
    }
    Ok(())
}

fn kokoro_append_currency(
    currency: char,
    number: &[u8],
    builder: &mut KokoroPhonemeBuilder<'_>,
) -> Result<(), KokoroPhonemizerError> {
    let (major, minor) = match currency {
        '$' => ("dollar", "cent"),
        '\u{00A3}' => ("pound", "pence"),
        '\u{20AC}' => ("euro", "cent"),
        _ => return Err(KokoroPhonemizerError::UnknownToken),
    };
    let mut split = None;
    for (index, &byte) in number.iter().enumerate() {
        if byte == b'.' {
            split = Some(index);
            break;
        }
    }
    let (integer_bytes, fraction_bytes) = match split {
        Some(index) => (&number[..index], &number[index + 1..]),
        None => (number, &[][..]),
    };
    let integer = kokoro_parse_unsigned(integer_bytes)?;
    let minor_value = if fraction_bytes.is_empty() {
        0
    } else {
        kokoro_parse_unsigned(fraction_bytes)?
    };
    let mut words = KokoroWordList::new();
    // WHY THE MAJOR PAIR IS EMITTED FOR A ZERO AMOUNT: the template's own
    // loop is
    //
    //     for pair in [[a, major], [b, minor]]:
    //         if pair[0] or (loop.first and not b):
    //             emit card(pair[0]) + unit
    //
    // so the major pair is emitted when the integer is non-zero OR when it
    // is the first pair and the fraction is zero. "$0" is therefore "zero
    // dollars" and "£0" is "zero pounds". The port used to read a zero
    // integer as "there is no major unit" and answered "zero cents", which
    // is the one currency answer the template never gives.
    if integer != 0 || minor_value == 0 {
        kokoro_append_card_words(integer, &mut words)?;
        words.push_word(if integer == 1 {
            major
        } else {
            kokoro_plural_unit(major)
        })?;
    }
    // The minor pair is emitted when the fraction is non-zero, and the two
    // are joined by "and" only when both of them are there.
    if minor_value != 0 {
        if integer != 0 {
            words.push_word("and")?;
        }
        kokoro_append_card_words(minor_value, &mut words)?;
        words.push_word(if minor_value == 1 {
            minor
        } else {
            kokoro_plural_unit(minor)
        })?;
    }
    kokoro_append_word_list(builder, &words, false)
}

// The plural currency units are exact expansions of the singular template
// words. This helper returns a static spelling so the number path remains
// allocation-free.
fn kokoro_plural_unit(unit: &str) -> &'static str {
    match unit {
        "dollar" => "dollars",
        "cent" => "cents",
        "pound" => "pounds",
        "pence" => "pence",
        "euro" => "euros",
        _ => "",
    }
}

fn kokoro_append_symbol(
    symbol: char,
    builder: &mut KokoroPhonemeBuilder<'_>,
) -> Result<(), KokoroPhonemizerError> {
    let word = KOKORO_SYMBOLS
        .iter()
        .find_map(|(candidate, expansion)| (*candidate == symbol).then_some(*expansion))
        .ok_or(KokoroPhonemizerError::UnknownToken)?;
    let ipa = kokoro_lexicon(word).ok_or(KokoroPhonemizerError::UnknownToken)?;
    builder.push_str(ipa)
}

fn kokoro_is_word_suffix_boundary(text: &[u8], index: usize) -> bool {
    index >= text.len() || !(text[index].is_ascii_alphanumeric() || text[index] == b'_')
}

fn kokoro_scan_digit_run(text: &[u8], mut index: usize) -> usize {
    while index < text.len() && text[index].is_ascii_digit() {
        index += 1;
    }
    index
}

/// Scans the numeric body used by the template's `num` rule.
///
/// Commas are accepted only in complete groups of three digits, and a decimal
/// point must be followed by at least one digit. `allow_leading_decimal` also
/// covers the template's `%.%d+` form (for example `.5`).
fn kokoro_scan_numeric_body(text: &[u8], mut index: usize, allow_leading_decimal: bool) -> usize {
    if allow_leading_decimal && text.get(index) == Some(&b'.') {
        index += 1;
        return kokoro_scan_digit_run(text, index);
    }

    index = kokoro_scan_digit_run(text, index);
    loop {
        let Some(&comma) = text.get(index) else {
            break;
        };
        if comma != b',' || index + 4 > text.len() {
            break;
        }
        if !text[index + 1..index + 4]
            .iter()
            .all(|byte| byte.is_ascii_digit())
        {
            break;
        }
        // A fourth digit means this was not a complete three-digit group.
        if text
            .get(index + 4)
            .is_some_and(|byte| byte.is_ascii_digit())
        {
            break;
        }
        index += 4;
    }

    if text.get(index) == Some(&b'.')
        && text
            .get(index + 1)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        index += 1;
        index = kokoro_scan_digit_run(text, index);
    }
    index
}

/// Trims the utterance and collapses every ASCII whitespace run to one space.
///
/// This is the template's own preparation step (`tokenizer.chat_template.tts`,
/// lines 490-492): it trims the text and then replaces every run of ASCII
/// whitespace with a single space. Doing it here means the scanner sees the
/// same text the template's scanner sees, including the one space a currency
/// symbol may carry into its amount and the collapse that makes "a  b" and
/// "a b" the same utterance.
///
/// The template's whitespace classes are ASCII-only: `%s` is `[ \t\n\v\f\r]`
/// and `%S` is its complement, so a Unicode space is neither whitespace to
/// the template nor kept by it. The port reads whitespace the same way, so a
/// non-breaking space is unmatched text and is dropped.
fn kokoro_collapse_whitespace(text: &str, out: &mut [u8]) -> Result<usize, KokoroPhonemizerError> {
    let mut written = 0usize;
    let mut pending_space = false;
    let mut started = false;
    for ch in text.chars() {
        if ch.is_ascii_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space {
            // The template trims first, so a leading run never becomes a
            // space; a run between two words does.
            if started {
                if written >= out.len() {
                    return Err(KokoroPhonemizerError::InputTooLong);
                }
                out[written] = b' ';
                written += 1;
            }
            pending_space = false;
        }
        started = true;
        let mut encoded = [0u8; 4];
        let value = ch.encode_utf8(&mut encoded);
        if written + value.len() > out.len() {
            return Err(KokoroPhonemizerError::InputTooLong);
        }
        out[written..written + value.len()].copy_from_slice(value.as_bytes());
        written += value.len();
    }
    Ok(written)
}

/// Emits the whitespace in front of the next segment.
///
/// The template keeps the whitespace of an unmatched run (line 548: the `%S`
/// substitution deletes the non-whitespace characters of the run and leaves
/// its spaces), and it puts one space between two adjacent segments that are
/// both in its GLUE list (lines 537 and 578). The two never both apply: a
/// whitespace run is an unmatched segment, and an unmatched segment ends the
/// glue chain.
fn kokoro_emit_leading_space(
    builder: &mut KokoroPhonemeBuilder<'_>,
    pending_spaces: &mut u16,
    glue_next: &mut bool,
    segment_is_glue: bool,
) -> Result<(), KokoroPhonemizerError> {
    if builder.len != 0 {
        if *pending_spaces > 0 {
            for _ in 0..*pending_spaces {
                builder.push_char(' ')?;
            }
        } else if *glue_next && segment_is_glue {
            builder.push_char(' ')?;
        }
    }
    *pending_spaces = 0;
    *glue_next = false;
    Ok(())
}

impl KokoroEncoderSpec {
    /// Returns the real checkpoint token ID for a supported emitted symbol.
    ///
    /// A missing mapping is returned as `None`; the device path never guesses
    /// an ID or silently substitutes an unrelated token.
    pub fn token_id_for_char(&self, value: char) -> Option<u32> {
        if value.is_ascii() {
            let id = self.ascii_token_map[value as usize];
            return if id == 0 { None } else { Some(id as u32) };
        }
        for (index, symbol) in KOKORO_UNICODE_TOKEN_SYMBOLS.iter().enumerate() {
            if symbol.chars().next() == Some(value) {
                let id = self.unicode_token_map[index];
                return if id == 0 { None } else { Some(id as u32) };
            }
        }
        None
    }

    /// Converts English text to checkpoint IPA and then to checkpoint token IDs.
    ///
    /// This path is `no_std` and heap-free. It reads the rules from the
    /// checkpoint's embedded `tokenizer.chat_template.tts`, expands numbers and
    /// symbols, applies the template's suffix rules to a compact lexicon, and
    /// uses a deterministic letter-to-sound approximation for unknown words.
    /// Input, output, and token counts are bounded; over-long input and small
    /// output buffers fail explicitly rather than truncating.
    pub fn phonemize_english(
        &self,
        text: &str,
        out_phonemes: &mut [u8],
        out_tokens: &mut [u32],
    ) -> Result<KokoroPhonemization, KokoroPhonemizerError> {
        if text.len() > KOKORO_MAX_PHONEMIZER_INPUT_BYTES {
            return Err(KokoroPhonemizerError::InputTooLong);
        }
        if self.tts_template_fingerprint != KOKORO_TTS_TEMPLATE_FNV1A64 {
            return Err(KokoroPhonemizerError::UnsupportedTemplate);
        }

        let mut scratch = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
        let mut builder = KokoroPhonemeBuilder::new(&mut scratch);
        // The template trims the utterance and collapses every whitespace run
        // before it scans anything, so the scan below reads the prepared text
        // rather than the raw one.
        let mut prepared = [0u8; KOKORO_MAX_PHONEMIZER_INPUT_BYTES];
        let prepared_len = kokoro_collapse_whitespace(text, &mut prepared)?;
        let source_bytes = &prepared[..prepared_len];
        let source =
            core::str::from_utf8(source_bytes).map_err(|_| KokoroPhonemizerError::UnknownToken)?;
        let mut index = 0usize;
        // The whitespace the template keeps in front of the next segment, one
        // space per run. A run that surrounds a dropped character is two runs,
        // so "one / two" keeps the two spaces the template keeps.
        let mut pending_spaces: u16 = 0;
        // Whether the segment just emitted is one of the template's GLUE
        // rules. The template puts one space between two adjacent glued
        // segments and nowhere else.
        let mut glue_next = false;

        while index < source_bytes.len() {
            let ch = source[index..]
                .chars()
                .next()
                .ok_or(KokoroPhonemizerError::UnknownToken)?;
            let ch_len = ch.len_utf8();

            if ch.is_ascii_whitespace() {
                // WHY the count and not a flag: the template keeps the
                // whitespace of an unmatched run, and a run that surrounds a
                // dropped character is two runs. "one two" keeps one space;
                // "one / two" keeps the two the template keeps.
                pending_spaces = pending_spaces.saturating_add(1);
                index += ch_len;
                continue;
            }

            let starts_digit = ch.is_ascii_digit();
            let starts_leading_decimal = ch == '.'
                && source_bytes
                    .get(index + 1)
                    .is_some_and(|value| value.is_ascii_digit());
            let negative_boundary = index == 0
                || !source_bytes[index - 1].is_ascii_alphanumeric()
                    && source_bytes[index - 1] != b'_';
            let starts_negative = ch == '-'
                && negative_boundary
                && (source_bytes
                    .get(index + 1)
                    .is_some_and(|value| value.is_ascii_digit())
                    || source_bytes.get(index + 1) == Some(&b'.')
                        && source_bytes
                            .get(index + 2)
                            .is_some_and(|value| value.is_ascii_digit()));
            if starts_digit || starts_leading_decimal || starts_negative {
                let start = index;
                if starts_negative {
                    index += ch_len;
                }
                index = kokoro_scan_numeric_body(source_bytes, index, true);
                let body_end = index;
                if body_end - start > KOKORO_MAX_WORD_BYTES {
                    return Err(KokoroPhonemizerError::InputTooLong);
                }
                // The suffix list is the template's own
                // (`tokenizer.chat_template.tts`, line 497:
                // `st|nd|rd|th|'s|s|ed|ing`). The `get_number` helper also
                // knows an apostrophe form of `-ed` (line 350), but no rule
                // ever hands it one, so the port does not accept it either:
                // "5'd" is the number five, a dropped apostrophe and the word
                // "d".
                let mut suffix = KokoroNumberSuffix::None;
                let mut segment_end = body_end;
                let mut suffix_accepted = false;
                for (text_suffix, parsed_suffix) in [
                    ("st", KokoroNumberSuffix::Ordinal),
                    ("nd", KokoroNumberSuffix::Ordinal),
                    ("rd", KokoroNumberSuffix::Ordinal),
                    ("th", KokoroNumberSuffix::Ordinal),
                    ("'s", KokoroNumberSuffix::PluralOrPossessive),
                    ("s", KokoroNumberSuffix::PluralOrPossessive),
                    ("ed", KokoroNumberSuffix::Ed),
                    ("ing", KokoroNumberSuffix::Ing),
                ] {
                    let suffix_len = text_suffix.len();
                    if body_end + suffix_len > source_bytes.len()
                        || &source_bytes[body_end..body_end + suffix_len] != text_suffix.as_bytes()
                    {
                        continue;
                    }
                    // The rule ends in `(?!%w)`, so the suffix only counts
                    // when a non-word character follows it. A suffix that runs
                    // into a letter fails the whole rule: the shorter
                    // alternative fails too, because the suffix's own first
                    // character is a word character.
                    if !kokoro_is_word_suffix_boundary(source_bytes, body_end + suffix_len) {
                        break;
                    }
                    suffix = parsed_suffix;
                    segment_end = body_end + suffix_len;
                    suffix_accepted = true;
                    break;
                }
                if !suffix_accepted && !kokoro_is_word_suffix_boundary(source_bytes, body_end) {
                    // The `num` rule failed. The template's `dig` rule then
                    // matches the digits on their own (line 498): no sign, no
                    // leading decimal point and no suffix.
                    let mut dig_start = start;
                    if starts_negative {
                        dig_start += 1;
                    }
                    if source_bytes.get(dig_start) == Some(&b'.') {
                        dig_start += 1;
                    }
                    index = body_end;
                    kokoro_emit_leading_space(
                        &mut builder,
                        &mut pending_spaces,
                        &mut glue_next,
                        true,
                    )?;
                    kokoro_append_number(
                        &source_bytes[dig_start..body_end],
                        KokoroNumberSuffix::None,
                        &mut builder,
                    )?;
                    glue_next = true;
                    continue;
                }
                index = segment_end;
                kokoro_emit_leading_space(&mut builder, &mut pending_spaces, &mut glue_next, true)?;
                kokoro_append_number(&source_bytes[start..body_end], suffix, &mut builder)?;
                glue_next = true;
                continue;
            }

            if matches!(ch, '$' | '\u{00A3}' | '\u{20AC}') {
                // The template's money rule is `([$£€]) ?(digits)` (line 496):
                // the symbol only carries an amount when a digit follows it.
                // A symbol with no amount matches no rule, and the template
                // deletes unmatched text, so "$.50" is the number ".50" and a
                // bare "$" is nothing at all.
                let mut amount_start = index + ch_len;
                if source_bytes.get(amount_start) == Some(&b' ') {
                    amount_start += 1;
                }
                // The rule's amount starts with a digit: `%.%d+` belongs to
                // the `num` rule, not to the money rule.
                if !source_bytes
                    .get(amount_start)
                    .is_some_and(|value| value.is_ascii_digit())
                {
                    glue_next = false;
                    index += ch_len;
                    continue;
                }
                let amount_end = kokoro_scan_numeric_body(source_bytes, amount_start, false);
                index = amount_end;
                kokoro_emit_leading_space(&mut builder, &mut pending_spaces, &mut glue_next, true)?;
                kokoro_append_currency(ch, &source_bytes[amount_start..amount_end], &mut builder)?;
                glue_next = true;
                continue;
            }

            if matches!(ch, '%' | '&' | '+' | '@') {
                kokoro_emit_leading_space(&mut builder, &mut pending_spaces, &mut glue_next, true)?;
                kokoro_append_symbol(ch, &mut builder)?;
                glue_next = true;
                index += ch_len;
                continue;
            }

            if KOKORO_NQP.contains(ch) || matches!(ch, '(' | ')' | '\u{201C}' | '\u{201D}') {
                // The template's punctuation rule (line 505) keeps the
                // character and the whitespace in front of it: the punct
                // segment is not in the GLUE list, so the space in front of
                // it is the unmatched run's own whitespace.
                kokoro_emit_leading_space(
                    &mut builder,
                    &mut pending_spaces,
                    &mut glue_next,
                    false,
                )?;
                builder.push_char(ch)?;
                glue_next = false;
                index += ch_len;
                continue;
            }
            if ch == '\u{2013}' {
                // The template's dash rule (line 502) reads an en dash as an
                // em dash.
                kokoro_emit_leading_space(
                    &mut builder,
                    &mut pending_spaces,
                    &mut glue_next,
                    false,
                )?;
                builder.push_char('\u{2014}')?;
                glue_next = false;
                index += ch_len;
                continue;
            }
            if ch == '"' {
                // The template's quote rules (lines 503-504) read a quote that
                // follows whitespace as an opening one and any other as a
                // closing one.
                kokoro_emit_leading_space(
                    &mut builder,
                    &mut pending_spaces,
                    &mut glue_next,
                    false,
                )?;
                let opening = source[..index]
                    .chars()
                    .next_back()
                    .map_or(true, |previous| previous.is_ascii_whitespace());
                builder.push_char(if opening { '\u{201C}' } else { '\u{201D}' })?;
                glue_next = false;
                index += ch_len;
                continue;
            }
            if ch == '-' {
                // The template's dash rule (line 502) matches a hyphen between
                // two spaces and a doubled hyphen. A hyphen between letters
                // is the template's compound rule (line 499), which this
                // compact front end does not claim: it refuses rather than
                // dropping the hyphen and pronouncing two separate words.
                // Every other hyphen matches no rule and is dropped.
                let double_hyphen = source_bytes.get(index + 1) == Some(&b'-');
                let previous_is_space = source[..index]
                    .chars()
                    .next_back()
                    .map_or(false, |previous| previous.is_ascii_whitespace());
                let next_is_space = source_bytes
                    .get(index + 1)
                    .is_some_and(|value| value.is_ascii_whitespace());
                let previous_is_letter = source[..index]
                    .chars()
                    .next_back()
                    .map_or(false, |previous| kokoro_is_letter(previous));
                let next_is_letter = source[index + ch_len..]
                    .chars()
                    .next()
                    .map_or(false, |next| kokoro_is_letter(next));
                if previous_is_letter && next_is_letter {
                    return Err(KokoroPhonemizerError::UnknownToken);
                }
                if double_hyphen || (previous_is_space && next_is_space) {
                    kokoro_emit_leading_space(
                        &mut builder,
                        &mut pending_spaces,
                        &mut glue_next,
                        false,
                    )?;
                    builder.push_char('\u{2014}')?;
                    glue_next = false;
                    index += ch_len;
                    if double_hyphen {
                        index += 1;
                    }
                    continue;
                }
                glue_next = false;
                index += ch_len;
                continue;
            }

            let folded = kokoro_fold_latin(ch);
            let starts_word = ch.is_ascii_alphabetic() || folded.is_some();
            if starts_word {
                let mut word = [0u8; KOKORO_MAX_WORD_BYTES];
                let mut word_len = 0usize;
                while index < source_bytes.len() {
                    let current = source[index..]
                        .chars()
                        .next()
                        .ok_or(KokoroPhonemizerError::UnknownToken)?;
                    let current_len = current.len_utf8();
                    let current_folded = kokoro_fold_latin(current);
                    if current.is_ascii_alphabetic() || current_folded.is_some() {
                        if current.is_ascii_alphabetic() {
                            if word_len >= word.len() {
                                return Err(KokoroPhonemizerError::InputTooLong);
                            }
                            word[word_len] = current.to_ascii_lowercase() as u8;
                            word_len += 1;
                        } else {
                            let piece =
                                current_folded.ok_or(KokoroPhonemizerError::UnknownToken)?;
                            if word_len + piece.len() > word.len() {
                                return Err(KokoroPhonemizerError::InputTooLong);
                            }
                            for source_byte in piece.bytes() {
                                word[word_len] = source_byte.to_ascii_lowercase();
                                word_len += 1;
                            }
                        }
                        index += current_len;
                        continue;
                    }
                    if current == '\'' || current == '\u{2019}' || current == '\u{2018}' {
                        // WHY the bound check is not `word_len != 0` alone: the
                        // scan can fill all 128 bytes with letters and still be
                        // inside the 256-byte input cap, so the apostrophe
                        // would write one byte past the word buffer and panic a
                        // service that has no handler to recover it. The alpha
                        // branch above answers `InputTooLong`; the apostrophe
                        // answers the same.
                        //
                        // The template's word rule (line 501) allows
                        // `['’‘]` after a letter and nowhere else, so the
                        // apostrophe set here is the template's own.
                        if word_len != 0 {
                            if word_len >= word.len() {
                                return Err(KokoroPhonemizerError::InputTooLong);
                            }
                            word[word_len] = b'\'';
                            word_len += 1;
                            index += current_len;
                            continue;
                        }
                    }
                    break;
                }
                if word_len == 0 {
                    return Err(KokoroPhonemizerError::UnknownToken);
                }
                let word_text = core::str::from_utf8(&word[..word_len])
                    .map_err(|_| KokoroPhonemizerError::UnknownToken)?;
                kokoro_emit_leading_space(&mut builder, &mut pending_spaces, &mut glue_next, true)?;
                let mut ipa = [0u8; KOKORO_MAX_WORD_IPA_BYTES];
                let ipa_len = kokoro_pronounce_word(word_text, &mut ipa)?;
                builder.push_str(
                    core::str::from_utf8(&ipa[..ipa_len])
                        .map_err(|_| KokoroPhonemizerError::UnknownToken)?,
                )?;
                glue_next = true;
                continue;
            }

            // Any other character is text that none of the template's rules
            // match. The template deletes unmatched text (line 548), so the
            // port deletes it too: a stray bracket no longer turns a whole
            // utterance into a refusal, and the character was never part of
            // a word.
            glue_next = false;
            index += ch_len;
            continue;
        }

        // The template's last line emits the phonemes with the reference's
        // final substitutions: `ɾ` to `T` and `ʔ` to `t`
        // (`tokenizer.chat_template.tts`, line 584; misaki `en.py`, line 736,
        // which is the rule that port is named for). The suffix helpers above
        // already emit the substituted form directly, so this pass is what keeps
        // a lexicon reading such as `thirty` (θˈɜɹɾi) or `eighty` (ˈAɾi) in the
        // alphabet the checkpoint was trained on. Without it this front end
        // would emit a string the checkpoint's own template never produces.
        let phoneme_len = {
            let built_len = builder.len;
            let mut read = 0usize;
            let mut write = 0usize;
            while read < built_len {
                let byte = scratch[read];
                let (replacement, skip) = match byte {
                    0xC9 if scratch.get(read + 1) == Some(&0xBE) => (b'T', 2usize),
                    0xCA if scratch.get(read + 1) == Some(&0x94) => (b't', 2usize),
                    _ => (byte, 1usize),
                };
                scratch[write] = replacement;
                write += 1;
                read += skip;
            }
            write
        };
        let phonemes = core::str::from_utf8(&scratch[..phoneme_len])
            .map_err(|_| KokoroPhonemizerError::UnknownToken)?;
        let symbol_count = phonemes.chars().count();
        let token_count = symbol_count
            .checked_add(2)
            .ok_or(KokoroPhonemizerError::OutputTooSmall)?;
        if token_count > KOKORO_MAX_PHONEMIZER_TOKENS || out_tokens.len() < token_count {
            return Err(KokoroPhonemizerError::OutputTooSmall);
        }
        if out_phonemes.len() < phoneme_len {
            return Err(KokoroPhonemizerError::OutputTooSmall);
        }

        // Resolve every ID before publishing either output. An unknown symbol
        // therefore fails closed without emitting a partial token sequence.
        let mut resolved = [0u32; KOKORO_MAX_PHONEMIZER_TOKENS];
        for (position, value) in phonemes.chars().enumerate() {
            resolved[position + 1] = self
                .token_id_for_char(value)
                .ok_or(KokoroPhonemizerError::UnknownToken)?;
        }
        resolved[0] = 0;
        resolved[token_count - 1] = 0;

        out_phonemes[..phoneme_len].copy_from_slice(&scratch[..phoneme_len]);
        out_tokens[..token_count].copy_from_slice(&resolved[..token_count]);
        Ok(KokoroPhonemization {
            phoneme_bytes: phoneme_len,
            token_count,
        })
    }
}

/// Streamed GGUF tensor slices for one bidirectional LSTM layer.
#[derive(Debug, Clone, Copy)]
pub struct KokoroStreamedBiLstm {
    pub w_ih_fwd: KokoroTensorSlice,
    pub w_hh_fwd: KokoroTensorSlice,
    pub b_fwd: KokoroTensorSlice,
    pub w_ih_bwd: KokoroTensorSlice,
    pub w_hh_bwd: KokoroTensorSlice,
    pub b_bwd: KokoroTensorSlice,
}

impl KokoroStreamedBiLstm {
    pub const EMPTY: Self = Self {
        w_ih_fwd: KokoroTensorSlice::EMPTY,
        w_hh_fwd: KokoroTensorSlice::EMPTY,
        b_fwd: KokoroTensorSlice::EMPTY,
        w_ih_bwd: KokoroTensorSlice::EMPTY,
        w_hh_bwd: KokoroTensorSlice::EMPTY,
        b_bwd: KokoroTensorSlice::EMPTY,
    };

    fn finalize_if_present(&mut self, data_start: u64) -> Result<(), KokoroError> {
        for t in [
            &mut self.w_ih_fwd,
            &mut self.w_hh_fwd,
            &mut self.b_fwd,
            &mut self.w_ih_bwd,
            &mut self.w_hh_bwd,
            &mut self.b_bwd,
        ] {
            if t.present {
                t.finalize(data_start)?;
            }
        }
        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.w_ih_fwd.present
            && self.w_hh_fwd.present
            && self.b_fwd.present
            && self.w_ih_bwd.present
            && self.w_hh_bwd.present
            && self.b_bwd.present
    }
}

/// Streamed GGUF tensor slices for one `AdaIN1d` style projection (`fc.weight`, `fc.bias`).
#[derive(Debug, Clone, Copy)]
pub struct KokoroStreamedAdaIn {
    pub fc_w: KokoroTensorSlice,
    pub fc_b: KokoroTensorSlice,
}

impl KokoroStreamedAdaIn {
    pub const EMPTY: Self = Self {
        fc_w: KokoroTensorSlice::EMPTY,
        fc_b: KokoroTensorSlice::EMPTY,
    };

    fn finalize_if_present(&mut self, data_start: u64) -> Result<(), KokoroError> {
        if self.fc_w.present {
            self.fc_w.finalize(data_start)?;
        }
        if self.fc_b.present {
            self.fc_b.finalize(data_start)?;
        }
        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.fc_w.present && self.fc_b.present
    }
}

/// Streamed GGUF tensor slices for one `AdainResBlk1d` block in Kokoro's F0/N predictor.
#[derive(Debug, Clone, Copy)]
pub struct KokoroStreamedAdainResBlk1d {
    pub norm1: KokoroStreamedAdaIn,
    pub conv1_w: KokoroTensorSlice,
    pub conv1_b: KokoroTensorSlice,
    pub norm2: KokoroStreamedAdaIn,
    pub conv2_w: KokoroTensorSlice,
    pub conv2_b: KokoroTensorSlice,
    pub pool_w: KokoroTensorSlice,
    pub pool_b: KokoroTensorSlice,
    pub conv1x1_w: KokoroTensorSlice,
}

impl KokoroStreamedAdainResBlk1d {
    pub const EMPTY: Self = Self {
        norm1: KokoroStreamedAdaIn::EMPTY,
        conv1_w: KokoroTensorSlice::EMPTY,
        conv1_b: KokoroTensorSlice::EMPTY,
        norm2: KokoroStreamedAdaIn::EMPTY,
        conv2_w: KokoroTensorSlice::EMPTY,
        conv2_b: KokoroTensorSlice::EMPTY,
        pool_w: KokoroTensorSlice::EMPTY,
        pool_b: KokoroTensorSlice::EMPTY,
        conv1x1_w: KokoroTensorSlice::EMPTY,
    };

    fn finalize_if_present(&mut self, data_start: u64) -> Result<(), KokoroError> {
        self.norm1.finalize_if_present(data_start)?;
        self.norm2.finalize_if_present(data_start)?;
        for t in [
            &mut self.conv1_w,
            &mut self.conv1_b,
            &mut self.conv2_w,
            &mut self.conv2_b,
            &mut self.pool_w,
            &mut self.pool_b,
            &mut self.conv1x1_w,
        ] {
            if t.present {
                t.finalize(data_start)?;
            }
        }
        Ok(())
    }

    fn is_complete(&self, expect_upsample: bool) -> bool {
        self.is_complete_with_shortcut(expect_upsample, expect_upsample)
    }

    fn is_complete_with_shortcut(&self, expect_upsample: bool, expect_shortcut: bool) -> bool {
        let base = self.norm1.is_complete()
            && self.norm2.is_complete()
            && self.conv1_w.present
            && self.conv1_b.present
            && self.conv2_w.present
            && self.conv2_b.present;
        let up_ok = !expect_upsample || (self.pool_w.present && self.pool_b.present);
        let sc_ok = !expect_shortcut || self.conv1x1_w.present;
        base && up_ok && sc_ok
    }
}

/// Streamed GGUF tensor slices for one `TextEncoder` Conv1d + LayerNorm layer.
#[derive(Debug, Clone, Copy)]
pub struct KokoroStreamedTextCnn {
    pub conv_w: KokoroTensorSlice,
    pub conv_b: KokoroTensorSlice,
    pub norm_gamma: KokoroTensorSlice,
    pub norm_beta: KokoroTensorSlice,
}

impl KokoroStreamedTextCnn {
    pub const EMPTY: Self = Self {
        conv_w: KokoroTensorSlice::EMPTY,
        conv_b: KokoroTensorSlice::EMPTY,
        norm_gamma: KokoroTensorSlice::EMPTY,
        norm_beta: KokoroTensorSlice::EMPTY,
    };

    fn finalize_if_present(&mut self, data_start: u64) -> Result<(), KokoroError> {
        for t in [
            &mut self.conv_w,
            &mut self.conv_b,
            &mut self.norm_gamma,
            &mut self.norm_beta,
        ] {
            if t.present {
                t.finalize(data_start)?;
            }
        }
        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.conv_w.present
            && self.conv_b.present
            && self.norm_gamma.present
            && self.norm_beta.present
    }
}

/// Streamed GGUF tensor slices for one iSTFTNet `AdaINResBlock1` (`3` dilations `[1, 3, 5]`).
#[derive(Debug, Clone, Copy)]
pub struct KokoroStreamedGeneratorResBlock {
    pub convs1_w: [KokoroTensorSlice; 3],
    pub convs1_b: [KokoroTensorSlice; 3],
    pub convs2_w: [KokoroTensorSlice; 3],
    pub convs2_b: [KokoroTensorSlice; 3],
    pub adain1: [KokoroStreamedAdaIn; 3],
    pub adain2: [KokoroStreamedAdaIn; 3],
    pub alpha1: [KokoroTensorSlice; 3],
    pub alpha2: [KokoroTensorSlice; 3],
}

impl KokoroStreamedGeneratorResBlock {
    pub const EMPTY: Self = Self {
        convs1_w: [KokoroTensorSlice::EMPTY; 3],
        convs1_b: [KokoroTensorSlice::EMPTY; 3],
        convs2_w: [KokoroTensorSlice::EMPTY; 3],
        convs2_b: [KokoroTensorSlice::EMPTY; 3],
        adain1: [KokoroStreamedAdaIn::EMPTY; 3],
        adain2: [KokoroStreamedAdaIn::EMPTY; 3],
        alpha1: [KokoroTensorSlice::EMPTY; 3],
        alpha2: [KokoroTensorSlice::EMPTY; 3],
    };

    fn finalize_if_present(&mut self, data_start: u64) -> Result<(), KokoroError> {
        for d in 0..3 {
            for t in [
                &mut self.convs1_w[d],
                &mut self.convs1_b[d],
                &mut self.convs2_w[d],
                &mut self.convs2_b[d],
                &mut self.alpha1[d],
                &mut self.alpha2[d],
            ] {
                if t.present {
                    t.finalize(data_start)?;
                }
            }
            self.adain1[d].finalize_if_present(data_start)?;
            self.adain2[d].finalize_if_present(data_start)?;
        }
        Ok(())
    }

    fn is_complete(&self) -> bool {
        (0..3).all(|d| {
            self.convs1_w[d].present
                && self.convs1_b[d].present
                && self.convs2_w[d].present
                && self.convs2_b[d].present
                && self.adain1[d].is_complete()
                && self.adain2[d].is_complete()
                && self.alpha1[d].present
                && self.alpha2[d].present
        })
    }

    fn parse_field(&mut self, field: &[u8], slice: KokoroTensorSlice) {
        let parse_d = |b: u8| -> Option<usize> {
            match b {
                b'0'..=b'2' => Some((b - b'0') as usize),
                _ => None,
            }
        };
        if field.starts_with(b"convs1.") && field.len() >= 10 && field[8] == b'.' {
            if let Some(d) = parse_d(field[7]) {
                match &field[9..] {
                    b"weight" => self.convs1_w[d] = slice,
                    b"bias" => self.convs1_b[d] = slice,
                    _ => {}
                }
            }
        } else if field.starts_with(b"convs2.") && field.len() >= 10 && field[8] == b'.' {
            if let Some(d) = parse_d(field[7]) {
                match &field[9..] {
                    b"weight" => self.convs2_w[d] = slice,
                    b"bias" => self.convs2_b[d] = slice,
                    _ => {}
                }
            }
        } else if field.starts_with(b"adain1.") && field.len() >= 12 && field[8] == b'.' {
            if let Some(d) = parse_d(field[7]) {
                match &field[9..] {
                    b"fc.weight" => self.adain1[d].fc_w = slice,
                    b"fc.bias" => self.adain1[d].fc_b = slice,
                    _ => {}
                }
            }
        } else if field.starts_with(b"adain2.") && field.len() >= 12 && field[8] == b'.' {
            if let Some(d) = parse_d(field[7]) {
                match &field[9..] {
                    b"fc.weight" => self.adain2[d].fc_w = slice,
                    b"fc.bias" => self.adain2[d].fc_b = slice,
                    _ => {}
                }
            }
        } else if field.starts_with(b"alpha1.") && field.len() == 8 {
            if let Some(d) = parse_d(field[7]) {
                self.alpha1[d] = slice;
            }
        } else if field.starts_with(b"alpha2.") && field.len() == 8 {
            if let Some(d) = parse_d(field[7]) {
                self.alpha2[d] = slice;
            }
        }
    }
}

/// Verified Kokoro-82M acoustic decoder (`mmproj-Kokoro-82M-F16.gguf`) specification.
#[derive(Debug, Clone, Copy)]
pub struct KokoroDecoderSpec {
    pub projection_dim: u32,
    pub embedding_length: u32,
    pub block_count: u32,
    pub tensor_count: u64,
    pub alignment: u64,
    pub data_start: u64,
    pub default_voice: [u8; 32],
    pub default_voice_len: usize,
    pub default_voice_style: KokoroTensorSlice,
    pub bert_enc_w: KokoroTensorSlice,
    pub bert_enc_b: KokoroTensorSlice,
    pub duration_proj_w: KokoroTensorSlice,
    pub duration_proj_b: KokoroTensorSlice,
    pub pred_text_enc_lstms: [KokoroStreamedBiLstm; 3],
    pub pred_text_enc_adains: [KokoroStreamedAdaIn; 3],
    pub pred_dur_lstm: KokoroStreamedBiLstm,
    pub pred_shared_lstm: KokoroStreamedBiLstm,
    pub pred_f0_blocks: [KokoroStreamedAdainResBlk1d; 3],
    pub pred_n_blocks: [KokoroStreamedAdainResBlk1d; 3],
    pub pred_f0_proj_w: KokoroTensorSlice,
    pub pred_f0_proj_b: KokoroTensorSlice,
    pub pred_n_proj_w: KokoroTensorSlice,
    pub pred_n_proj_b: KokoroTensorSlice,
    pub text_embedding_w: KokoroTensorSlice,
    pub text_cnn: [KokoroStreamedTextCnn; 3],
    pub text_lstm: KokoroStreamedBiLstm,
    pub dec_f0_conv_w: KokoroTensorSlice,
    pub dec_f0_conv_b: KokoroTensorSlice,
    pub dec_n_conv_w: KokoroTensorSlice,
    pub dec_n_conv_b: KokoroTensorSlice,
    pub dec_asr_res_w: KokoroTensorSlice,
    pub dec_asr_res_b: KokoroTensorSlice,
    pub dec_encode: KokoroStreamedAdainResBlk1d,
    pub dec_decode: [KokoroStreamedAdainResBlk1d; 4],
    pub gen_m_source_w: KokoroTensorSlice,
    pub gen_m_source_b: KokoroTensorSlice,
    pub gen_ups_w: [KokoroTensorSlice; 2],
    pub gen_ups_b: [KokoroTensorSlice; 2],
    pub gen_noise_convs_w: [KokoroTensorSlice; 2],
    pub gen_noise_convs_b: [KokoroTensorSlice; 2],
    pub gen_noise_res: [KokoroStreamedGeneratorResBlock; 2],
    pub gen_resblocks: [KokoroStreamedGeneratorResBlock; 6],
    pub conv_post_w: KokoroTensorSlice,
    pub conv_post_b: KokoroTensorSlice,
}

impl KokoroDecoderSpec {
    pub fn default_voice_str(&self) -> &str {
        core::str::from_utf8(&self.default_voice[..self.default_voice_len]).unwrap_or("")
    }
}

/// Probes and verifies a Kokoro-82M text encoder GGUF (`general.architecture = "kokoro"`).
pub fn probe_kokoro_encoder<R: ByteReader>(
    reader: &mut R,
) -> Result<KokoroEncoderSpec, KokoroError> {
    let mut cur = BufferedCursor::new(reader);
    let magic = cur.read_u32()?;
    if magic != GGUF_MAGIC {
        return Err(KokoroError::InvalidMagic);
    }
    let version = cur.read_u32()?;
    if version == 0 || version > 3 {
        return Err(KokoroError::UnsupportedVersion);
    }
    let tensor_count = cur.read_u64()?;
    let kv_count = cur.read_u64()?;
    if tensor_count < 22 || kv_count == 0 {
        return Err(KokoroError::InvalidMetadata);
    }

    let mut is_kokoro_arch = false;
    let mut block_count = 0u32;
    let mut context_length = 0u32;
    let mut embedding_length = 0u32;
    let mut feed_forward_length = 0u32;
    let mut head_count = 0u32;
    let mut layer_norm_eps = 1e-12f32;
    let mut vocab_size = 0u32;
    let mut alignment = DEFAULT_ALIGNMENT;
    let mut ascii_token_map = [0u16; 128];
    let mut unicode_token_map = [0u16; KOKORO_UNICODE_TOKEN_SYMBOL_COUNT];
    let mut tts_template_len = 0u64;
    let mut tts_template_fingerprint = 0u64;

    let mut key_buf = [0u8; 64];
    let mut str_buf = [0u8; 64];

    for _ in 0..kv_count {
        let key_len = cur.read_u64()?;
        let matched_len = if key_len <= key_buf.len() as u64 {
            let k = key_len as usize;
            cur.read_exact(&mut key_buf[..k])?;
            k
        } else {
            cur.skip(key_len)?;
            0
        };
        let vtype = cur.read_u32()?;
        let key = &key_buf[..matched_len];

        if key == b"general.architecture" && vtype == 8 {
            let n = cur.read_bounded_str(&mut str_buf)?;
            is_kokoro_arch = &str_buf[..n] == b"kokoro";
        } else if key == b"general.alignment" {
            let a = cur.read_u32_val(vtype)? as u64;
            if a == 0 || !a.is_power_of_two() || a > MAX_TENSOR_ALIGNMENT {
                return Err(KokoroError::InvalidMetadata);
            }
            alignment = a;
        } else if key == b"kokoro.block_count" {
            block_count = cur.read_u32_val(vtype)?;
        } else if key == b"kokoro.context_length" {
            context_length = cur.read_u32_val(vtype)?;
        } else if key == b"kokoro.embedding_length" {
            embedding_length = cur.read_u32_val(vtype)?;
        } else if key == b"kokoro.feed_forward_length" {
            feed_forward_length = cur.read_u32_val(vtype)?;
        } else if key == b"kokoro.attention.head_count" {
            head_count = cur.read_u32_val(vtype)?;
        } else if key == b"kokoro.attention.layer_norm_epsilon" && vtype == 6 {
            layer_norm_eps = cur.read_f32()?;
        } else if key == b"tokenizer.ggml.tokens" && vtype == 9 {
            let elem_type = cur.read_u32()?;
            let count = cur.read_u64()?;
            if elem_type != 8 {
                return Err(KokoroError::InvalidMetadata);
            }
            vocab_size = u32::try_from(count).map_err(|_| KokoroError::InvalidMetadata)?;
            let mut token_buf = [0u8; 8];
            for tok_idx in 0..count {
                let slen = cur.read_u64()?;
                let take = slen.min(token_buf.len() as u64) as usize;
                if take > 0 {
                    cur.read_exact(&mut token_buf[..take])?;
                }
                if slen == 1 {
                    let byte = token_buf[0];
                    if (byte as usize) < 128 && tok_idx <= u16::MAX as u64 {
                        ascii_token_map[byte as usize] = tok_idx as u16;
                    }
                } else if slen <= token_buf.len() as u64 {
                    if let Some(symbol_index) = KOKORO_UNICODE_TOKEN_SYMBOLS
                        .iter()
                        .position(|symbol| symbol.as_bytes() == &token_buf[..take])
                    {
                        if tok_idx <= u16::MAX as u64 {
                            unicode_token_map[symbol_index] = tok_idx as u16;
                        }
                    }
                }
                let remaining = slen.saturating_sub(take as u64);
                if remaining > 0 {
                    cur.skip(remaining)?;
                }
            }
        } else if key == b"tokenizer.chat_template.tts" && vtype == 8 {
            let (len, fingerprint) = cur.read_string_fingerprint()?;
            tts_template_len = len;
            tts_template_fingerprint = fingerprint;
        } else {
            cur.skip_gguf_value(vtype)?;
        }
    }

    if !is_kokoro_arch {
        return Err(KokoroError::UnsupportedArchitecture);
    }
    if block_count == 0
        || embedding_length as usize != KOKORO_HIDDEN_DIM
        || feed_forward_length as usize != KOKORO_FFN_DIM
        || head_count as usize != KOKORO_NUM_HEADS
        || vocab_size as usize != KOKORO_VOCAB_SIZE
    {
        return Err(KokoroError::InvalidMetadata);
    }
    if tts_template_len != KOKORO_TTS_TEMPLATE_BYTES as u64
        || tts_template_fingerprint != KOKORO_TTS_TEMPLATE_FNV1A64
    {
        return Err(KokoroError::InvalidMetadata);
    }
    if unicode_token_map.iter().any(|&token| token == 0) {
        return Err(KokoroError::InvalidMetadata);
    }
    // These are the ASCII symbols the front end can emit. A checkpoint that
    // cannot represent one of them is rejected instead of silently dropping it.
    for byte in b"abcdefhijklmnopqrstuvwxyzAIOQSTWY;:, .!?\"()"
        .iter()
        .copied()
    {
        if ascii_token_map[byte as usize] == 0 {
            return Err(KokoroError::InvalidMetadata);
        }
    }

    let mut spec = KokoroEncoderSpec {
        block_count,
        context_length,
        embedding_length,
        feed_forward_length,
        head_count,
        layer_norm_eps,
        vocab_size,
        tensor_count,
        alignment,
        data_start: 0,
        ascii_token_map,
        unicode_token_map,
        tts_template_fingerprint,
        token_embd: KokoroTensorSlice::EMPTY,
        position_embd: KokoroTensorSlice::EMPTY,
        token_embd_norm_w: KokoroTensorSlice::EMPTY,
        token_embd_norm_b: KokoroTensorSlice::EMPTY,
        token_embd_proj_w: KokoroTensorSlice::EMPTY,
        token_embd_proj_b: KokoroTensorSlice::EMPTY,
        blk0_attn_q_w: KokoroTensorSlice::EMPTY,
        blk0_attn_q_b: KokoroTensorSlice::EMPTY,
        blk0_attn_k_w: KokoroTensorSlice::EMPTY,
        blk0_attn_k_b: KokoroTensorSlice::EMPTY,
        blk0_attn_v_w: KokoroTensorSlice::EMPTY,
        blk0_attn_v_b: KokoroTensorSlice::EMPTY,
        blk0_attn_out_w: KokoroTensorSlice::EMPTY,
        blk0_attn_out_b: KokoroTensorSlice::EMPTY,
        blk0_attn_out_norm_w: KokoroTensorSlice::EMPTY,
        blk0_attn_out_norm_b: KokoroTensorSlice::EMPTY,
        blk0_ffn_up_w: KokoroTensorSlice::EMPTY,
        blk0_ffn_up_b: KokoroTensorSlice::EMPTY,
        blk0_ffn_down_w: KokoroTensorSlice::EMPTY,
        blk0_ffn_down_b: KokoroTensorSlice::EMPTY,
        blk0_layer_out_norm_w: KokoroTensorSlice::EMPTY,
        blk0_layer_out_norm_b: KokoroTensorSlice::EMPTY,
    };

    let mut name_buf = [0u8; 64];
    for _ in 0..tensor_count {
        let name_len = cur.read_u64()?;
        let n_take = if name_len <= name_buf.len() as u64 {
            let n = name_len as usize;
            cur.read_exact(&mut name_buf[..n])?;
            n
        } else {
            cur.skip(name_len)?;
            0
        };
        let n_dims = cur.read_u32()?;
        if n_dims == 0 || n_dims > 4 {
            return Err(KokoroError::InvalidTensorShape);
        }
        let mut dims = [0u64; 4];
        for d in dims.iter_mut().take(n_dims as usize) {
            *d = cur.read_u64()?;
        }
        let tensor_type = cur.read_u32()?;
        let rel_offset = cur.read_u64()?;

        let slice = KokoroTensorSlice {
            present: true,
            rel_offset,
            file_offset: 0,
            dims,
            n_dims,
            tensor_type,
        };
        match &name_buf[..n_take] {
            b"token_embd.weight" => spec.token_embd = slice,
            b"position_embd.weight" => spec.position_embd = slice,
            b"token_embd_norm.weight" => spec.token_embd_norm_w = slice,
            b"token_embd_norm.bias" => spec.token_embd_norm_b = slice,
            b"token_embd_proj.weight" => spec.token_embd_proj_w = slice,
            b"token_embd_proj.bias" => spec.token_embd_proj_b = slice,
            b"blk.0.attn_q.weight" => spec.blk0_attn_q_w = slice,
            b"blk.0.attn_q.bias" => spec.blk0_attn_q_b = slice,
            b"blk.0.attn_k.weight" => spec.blk0_attn_k_w = slice,
            b"blk.0.attn_k.bias" => spec.blk0_attn_k_b = slice,
            b"blk.0.attn_v.weight" => spec.blk0_attn_v_w = slice,
            b"blk.0.attn_v.bias" => spec.blk0_attn_v_b = slice,
            b"blk.0.attn_output.weight" => spec.blk0_attn_out_w = slice,
            b"blk.0.attn_output.bias" => spec.blk0_attn_out_b = slice,
            b"blk.0.attn_output_norm.weight" => spec.blk0_attn_out_norm_w = slice,
            b"blk.0.attn_output_norm.bias" => spec.blk0_attn_out_norm_b = slice,
            b"blk.0.ffn_up.weight" => spec.blk0_ffn_up_w = slice,
            b"blk.0.ffn_up.bias" => spec.blk0_ffn_up_b = slice,
            b"blk.0.ffn_down.weight" => spec.blk0_ffn_down_w = slice,
            b"blk.0.ffn_down.bias" => spec.blk0_ffn_down_b = slice,
            b"blk.0.layer_output_norm.weight" => spec.blk0_layer_out_norm_w = slice,
            b"blk.0.layer_output_norm.bias" => spec.blk0_layer_out_norm_b = slice,
            _ => {}
        }
    }

    let data_start = align_up(cur.pos(), alignment).map_err(|_| KokoroError::InvalidMetadata)?;
    spec.data_start = data_start;

    let all_tensors: [&mut KokoroTensorSlice; 22] = [
        &mut spec.token_embd,
        &mut spec.position_embd,
        &mut spec.token_embd_norm_w,
        &mut spec.token_embd_norm_b,
        &mut spec.token_embd_proj_w,
        &mut spec.token_embd_proj_b,
        &mut spec.blk0_attn_q_w,
        &mut spec.blk0_attn_q_b,
        &mut spec.blk0_attn_k_w,
        &mut spec.blk0_attn_k_b,
        &mut spec.blk0_attn_v_w,
        &mut spec.blk0_attn_v_b,
        &mut spec.blk0_attn_out_w,
        &mut spec.blk0_attn_out_b,
        &mut spec.blk0_attn_out_norm_w,
        &mut spec.blk0_attn_out_norm_b,
        &mut spec.blk0_ffn_up_w,
        &mut spec.blk0_ffn_up_b,
        &mut spec.blk0_ffn_down_w,
        &mut spec.blk0_ffn_down_b,
        &mut spec.blk0_layer_out_norm_w,
        &mut spec.blk0_layer_out_norm_b,
    ];
    for t in all_tensors {
        if !t.present {
            return Err(KokoroError::MissingTensor);
        }
        if t.tensor_type != GGML_TYPE_F32 && t.tensor_type != GGML_TYPE_F16 {
            return Err(KokoroError::InvalidTensorShape);
        }
        t.finalize(data_start)?;
    }

    // Verify core shapes match Kokoro PLBERT geometry.
    if spec.token_embd.dims[0] < KOKORO_TOKEN_EMBED_DIM as u64
        || spec.position_embd.dims[0] != KOKORO_TOKEN_EMBED_DIM as u64
        || spec.token_embd_proj_w.dims[0] != KOKORO_TOKEN_EMBED_DIM as u64
        || spec.token_embd_proj_w.dims[1] != KOKORO_HIDDEN_DIM as u64
        || spec.blk0_attn_q_w.dims[0] != KOKORO_HIDDEN_DIM as u64
        || spec.blk0_attn_q_w.dims[1] != KOKORO_HIDDEN_DIM as u64
        || spec.blk0_ffn_up_w.dims[0] != KOKORO_HIDDEN_DIM as u64
        || spec.blk0_ffn_up_w.dims[1] != KOKORO_FFN_DIM as u64
        || spec.blk0_ffn_down_w.dims[0] != KOKORO_FFN_DIM as u64
        || spec.blk0_ffn_down_w.dims[1] != KOKORO_HIDDEN_DIM as u64
    {
        return Err(KokoroError::InvalidTensorShape);
    }

    Ok(spec)
}

/// Probes and verifies a Kokoro-82M `mmproj` decoder GGUF (`clip.gen.audio.projector_type = "kokoro"`).
pub fn probe_kokoro_decoder<R: ByteReader>(
    reader: &mut R,
) -> Result<KokoroDecoderSpec, KokoroError> {
    let mut cur = BufferedCursor::new(reader);
    let magic = cur.read_u32()?;
    if magic != GGUF_MAGIC {
        return Err(KokoroError::InvalidMagic);
    }
    let version = cur.read_u32()?;
    if version == 0 || version > 3 {
        return Err(KokoroError::UnsupportedVersion);
    }
    let tensor_count = cur.read_u64()?;
    let kv_count = cur.read_u64()?;
    if tensor_count < 6 || kv_count == 0 {
        return Err(KokoroError::InvalidMetadata);
    }

    let mut is_clip_arch = false;
    let mut is_mmproj = false;
    let mut is_kokoro_projector = false;
    let mut projection_dim = 0u32;
    let mut embedding_length = 0u32;
    let mut block_count = 0u32;
    let mut alignment = DEFAULT_ALIGNMENT;
    let mut default_voice = [0u8; 32];
    let mut default_voice_len = 0usize;

    let mut key_buf = [0u8; 64];
    let mut str_buf = [0u8; 64];

    for _ in 0..kv_count {
        let key_len = cur.read_u64()?;
        let matched_len = if key_len <= key_buf.len() as u64 {
            let k = key_len as usize;
            cur.read_exact(&mut key_buf[..k])?;
            k
        } else {
            cur.skip(key_len)?;
            0
        };
        let vtype = cur.read_u32()?;
        let key = &key_buf[..matched_len];

        if key == b"general.architecture" && vtype == 8 {
            let n = cur.read_bounded_str(&mut str_buf)?;
            is_clip_arch = &str_buf[..n] == b"clip";
        } else if key == b"general.type" && vtype == 8 {
            let n = cur.read_bounded_str(&mut str_buf)?;
            is_mmproj = &str_buf[..n] == b"mmproj";
        } else if key == b"clip.gen.audio.projector_type" && vtype == 8 {
            let n = cur.read_bounded_str(&mut str_buf)?;
            is_kokoro_projector = &str_buf[..n] == b"kokoro";
        } else if key == b"clip.gen.audio.projection_dim" {
            projection_dim = cur.read_u32_val(vtype)?;
        } else if key == b"clip.gen.audio.embedding_length" {
            embedding_length = cur.read_u32_val(vtype)?;
        } else if key == b"clip.gen.audio.block_count" {
            block_count = cur.read_u32_val(vtype)?;
        } else if key == b"clip.gen.audio.default_voice" && vtype == 8 {
            default_voice_len = cur.read_bounded_str(&mut default_voice)?;
        } else if key == b"general.alignment" {
            let a = cur.read_u32_val(vtype)? as u64;
            if a == 0 || !a.is_power_of_two() || a > MAX_TENSOR_ALIGNMENT {
                return Err(KokoroError::InvalidMetadata);
            }
            alignment = a;
        } else {
            cur.skip_gguf_value(vtype)?;
        }
    }

    if !is_clip_arch || !is_mmproj || !is_kokoro_projector {
        return Err(KokoroError::UnsupportedArchitecture);
    }
    if projection_dim as usize != KOKORO_HIDDEN_DIM
        || embedding_length as usize != KOKORO_ACOUSTIC_DIM
    {
        return Err(KokoroError::InvalidMetadata);
    }

    // Build expected default voice tensor name: "voice.<default_voice>".
    let mut voice_tensor_name = [0u8; 40];
    voice_tensor_name[..6].copy_from_slice(b"voice.");
    let vlen = default_voice_len.min(32);
    voice_tensor_name[6..6 + vlen].copy_from_slice(&default_voice[..vlen]);
    let voice_name_slice = &voice_tensor_name[..6 + vlen];

    let mut spec = KokoroDecoderSpec {
        projection_dim,
        embedding_length,
        block_count,
        tensor_count,
        alignment,
        data_start: 0,
        default_voice,
        default_voice_len,
        default_voice_style: KokoroTensorSlice::EMPTY,
        bert_enc_w: KokoroTensorSlice::EMPTY,
        bert_enc_b: KokoroTensorSlice::EMPTY,
        duration_proj_w: KokoroTensorSlice::EMPTY,
        duration_proj_b: KokoroTensorSlice::EMPTY,
        pred_text_enc_lstms: [KokoroStreamedBiLstm::EMPTY; 3],
        pred_text_enc_adains: [KokoroStreamedAdaIn::EMPTY; 3],
        pred_dur_lstm: KokoroStreamedBiLstm::EMPTY,
        pred_shared_lstm: KokoroStreamedBiLstm::EMPTY,
        pred_f0_blocks: [KokoroStreamedAdainResBlk1d::EMPTY; 3],
        pred_n_blocks: [KokoroStreamedAdainResBlk1d::EMPTY; 3],
        pred_f0_proj_w: KokoroTensorSlice::EMPTY,
        pred_f0_proj_b: KokoroTensorSlice::EMPTY,
        pred_n_proj_w: KokoroTensorSlice::EMPTY,
        pred_n_proj_b: KokoroTensorSlice::EMPTY,
        text_embedding_w: KokoroTensorSlice::EMPTY,
        text_cnn: [KokoroStreamedTextCnn::EMPTY; 3],
        text_lstm: KokoroStreamedBiLstm::EMPTY,
        dec_f0_conv_w: KokoroTensorSlice::EMPTY,
        dec_f0_conv_b: KokoroTensorSlice::EMPTY,
        dec_n_conv_w: KokoroTensorSlice::EMPTY,
        dec_n_conv_b: KokoroTensorSlice::EMPTY,
        dec_asr_res_w: KokoroTensorSlice::EMPTY,
        dec_asr_res_b: KokoroTensorSlice::EMPTY,
        dec_encode: KokoroStreamedAdainResBlk1d::EMPTY,
        dec_decode: [KokoroStreamedAdainResBlk1d::EMPTY; 4],
        gen_m_source_w: KokoroTensorSlice::EMPTY,
        gen_m_source_b: KokoroTensorSlice::EMPTY,
        gen_ups_w: [KokoroTensorSlice::EMPTY; 2],
        gen_ups_b: [KokoroTensorSlice::EMPTY; 2],
        gen_noise_convs_w: [KokoroTensorSlice::EMPTY; 2],
        gen_noise_convs_b: [KokoroTensorSlice::EMPTY; 2],
        gen_noise_res: [KokoroStreamedGeneratorResBlock::EMPTY; 2],
        gen_resblocks: [KokoroStreamedGeneratorResBlock::EMPTY; 6],
        conv_post_w: KokoroTensorSlice::EMPTY,
        conv_post_b: KokoroTensorSlice::EMPTY,
    };

    let mut name_buf = [0u8; 80];
    for _ in 0..tensor_count {
        let name_len = cur.read_u64()?;
        let n_take = if name_len <= name_buf.len() as u64 {
            let n = name_len as usize;
            cur.read_exact(&mut name_buf[..n])?;
            n
        } else {
            cur.skip(name_len)?;
            0
        };
        let n_dims = cur.read_u32()?;
        if n_dims == 0 || n_dims > 4 {
            return Err(KokoroError::InvalidTensorShape);
        }
        let mut dims = [0u64; 4];
        for d in dims.iter_mut().take(n_dims as usize) {
            *d = cur.read_u64()?;
        }
        let tensor_type = cur.read_u32()?;
        let rel_offset = cur.read_u64()?;

        let slice = KokoroTensorSlice {
            present: true,
            rel_offset,
            file_offset: 0,
            dims,
            n_dims,
            tensor_type,
        };
        let name = &name_buf[..n_take];
        if vlen > 0 && name == voice_name_slice {
            spec.default_voice_style = slice;
        } else if name == b"a.gen.bert_enc.weight" {
            spec.bert_enc_w = slice;
        } else if name == b"a.gen.bert_enc.bias" {
            spec.bert_enc_b = slice;
        } else if name == b"a.gen.pred.duration_proj.linear_layer.weight" {
            spec.duration_proj_w = slice;
        } else if name == b"a.gen.pred.duration_proj.linear_layer.bias" {
            spec.duration_proj_b = slice;
        } else if name == b"a.gen.pred.lstm.weight_ih_l0" {
            spec.pred_dur_lstm.w_ih_fwd = slice;
        } else if name == b"a.gen.pred.lstm.weight_hh_l0" {
            spec.pred_dur_lstm.w_hh_fwd = slice;
        } else if name == b"a.gen.pred.lstm.bias_l0" {
            spec.pred_dur_lstm.b_fwd = slice;
        } else if name == b"a.gen.pred.lstm.weight_ih_l0_reverse" {
            spec.pred_dur_lstm.w_ih_bwd = slice;
        } else if name == b"a.gen.pred.lstm.weight_hh_l0_reverse" {
            spec.pred_dur_lstm.w_hh_bwd = slice;
        } else if name == b"a.gen.pred.lstm.bias_l0_reverse" {
            spec.pred_dur_lstm.b_bwd = slice;
        } else if name == b"a.gen.pred.shared.weight_ih_l0" {
            spec.pred_shared_lstm.w_ih_fwd = slice;
        } else if name == b"a.gen.pred.shared.weight_hh_l0" {
            spec.pred_shared_lstm.w_hh_fwd = slice;
        } else if name == b"a.gen.pred.shared.bias_l0" {
            spec.pred_shared_lstm.b_fwd = slice;
        } else if name == b"a.gen.pred.shared.weight_ih_l0_reverse" {
            spec.pred_shared_lstm.w_ih_bwd = slice;
        } else if name == b"a.gen.pred.shared.weight_hh_l0_reverse" {
            spec.pred_shared_lstm.w_hh_bwd = slice;
        } else if name == b"a.gen.pred.shared.bias_l0_reverse" {
            spec.pred_shared_lstm.b_bwd = slice;
        } else if name.starts_with(b"a.gen.pred.text_encoder.lstms.") {
            let suffix = &name[b"a.gen.pred.text_encoder.lstms.".len()..];
            if suffix.len() >= 2 && suffix[1] == b'.' {
                let idx = suffix[0];
                let field = &suffix[2..];
                if matches!(idx, b'0' | b'2' | b'4') {
                    let slot = ((idx - b'0') / 2) as usize;
                    if field == b"weight_ih_l0" {
                        spec.pred_text_enc_lstms[slot].w_ih_fwd = slice;
                    } else if field == b"weight_hh_l0" {
                        spec.pred_text_enc_lstms[slot].w_hh_fwd = slice;
                    } else if field == b"bias_l0" {
                        spec.pred_text_enc_lstms[slot].b_fwd = slice;
                    } else if field == b"weight_ih_l0_reverse" {
                        spec.pred_text_enc_lstms[slot].w_ih_bwd = slice;
                    } else if field == b"weight_hh_l0_reverse" {
                        spec.pred_text_enc_lstms[slot].w_hh_bwd = slice;
                    } else if field == b"bias_l0_reverse" {
                        spec.pred_text_enc_lstms[slot].b_bwd = slice;
                    }
                } else if matches!(idx, b'1' | b'3' | b'5') {
                    let slot = ((idx - b'1') / 2) as usize;
                    if field == b"fc.weight" {
                        spec.pred_text_enc_adains[slot].fc_w = slice;
                    } else if field == b"fc.bias" {
                        spec.pred_text_enc_adains[slot].fc_b = slice;
                    }
                }
            }
        } else if name == b"a.gen.pred.F0_proj.weight" {
            spec.pred_f0_proj_w = slice;
        } else if name == b"a.gen.pred.F0_proj.bias" {
            spec.pred_f0_proj_b = slice;
        } else if name == b"a.gen.pred.N_proj.weight" {
            spec.pred_n_proj_w = slice;
        } else if name == b"a.gen.pred.N_proj.bias" {
            spec.pred_n_proj_b = slice;
        } else if name.starts_with(b"a.gen.pred.F0.") || name.starts_with(b"a.gen.pred.N.") {
            let is_f0 = name.starts_with(b"a.gen.pred.F0.");
            let prefix_len = if is_f0 {
                b"a.gen.pred.F0.".len()
            } else {
                b"a.gen.pred.N.".len()
            };
            let suffix = &name[prefix_len..];
            if suffix.len() >= 2 && suffix[1] == b'.' && matches!(suffix[0], b'0' | b'1' | b'2') {
                let blk_idx = (suffix[0] - b'0') as usize;
                let field = &suffix[2..];
                let blk = if is_f0 {
                    &mut spec.pred_f0_blocks[blk_idx]
                } else {
                    &mut spec.pred_n_blocks[blk_idx]
                };
                if field == b"norm1.fc.weight" {
                    blk.norm1.fc_w = slice;
                } else if field == b"norm1.fc.bias" {
                    blk.norm1.fc_b = slice;
                } else if field == b"norm2.fc.weight" {
                    blk.norm2.fc_w = slice;
                } else if field == b"norm2.fc.bias" {
                    blk.norm2.fc_b = slice;
                } else if field == b"conv1.weight" {
                    blk.conv1_w = slice;
                } else if field == b"conv1.bias" {
                    blk.conv1_b = slice;
                } else if field == b"conv2.weight" {
                    blk.conv2_w = slice;
                } else if field == b"conv2.bias" {
                    blk.conv2_b = slice;
                } else if field == b"pool.weight" {
                    blk.pool_w = slice;
                } else if field == b"pool.bias" {
                    blk.pool_b = slice;
                } else if field == b"conv1x1.weight" {
                    blk.conv1x1_w = slice;
                }
            }
        } else if name == b"a.gen.text.embedding.weight" {
            spec.text_embedding_w = slice;
        } else if name == b"a.gen.text.lstm.weight_ih_l0" {
            spec.text_lstm.w_ih_fwd = slice;
        } else if name == b"a.gen.text.lstm.weight_hh_l0" {
            spec.text_lstm.w_hh_fwd = slice;
        } else if name == b"a.gen.text.lstm.bias_l0" {
            spec.text_lstm.b_fwd = slice;
        } else if name == b"a.gen.text.lstm.weight_ih_l0_reverse" {
            spec.text_lstm.w_ih_bwd = slice;
        } else if name == b"a.gen.text.lstm.weight_hh_l0_reverse" {
            spec.text_lstm.w_hh_bwd = slice;
        } else if name == b"a.gen.text.lstm.bias_l0_reverse" {
            spec.text_lstm.b_bwd = slice;
        } else if name.starts_with(b"a.gen.text.cnn.") {
            let suffix = &name[b"a.gen.text.cnn.".len()..];
            if suffix.len() >= 4
                && suffix[1] == b'.'
                && suffix[3] == b'.'
                && matches!(suffix[0], b'0' | b'1' | b'2')
            {
                let idx = (suffix[0] - b'0') as usize;
                let sub = suffix[2];
                let field = &suffix[4..];
                if sub == b'0' {
                    if field == b"weight" {
                        spec.text_cnn[idx].conv_w = slice;
                    } else if field == b"bias" {
                        spec.text_cnn[idx].conv_b = slice;
                    }
                } else if sub == b'1' {
                    if field == b"gamma" {
                        spec.text_cnn[idx].norm_gamma = slice;
                    } else if field == b"beta" {
                        spec.text_cnn[idx].norm_beta = slice;
                    }
                }
            }
        } else if name == b"a.gen.dec.F0_conv.weight" {
            spec.dec_f0_conv_w = slice;
        } else if name == b"a.gen.dec.F0_conv.bias" {
            spec.dec_f0_conv_b = slice;
        } else if name == b"a.gen.dec.N_conv.weight" {
            spec.dec_n_conv_w = slice;
        } else if name == b"a.gen.dec.N_conv.bias" {
            spec.dec_n_conv_b = slice;
        } else if name == b"a.gen.dec.asr_res.0.weight" {
            spec.dec_asr_res_w = slice;
        } else if name == b"a.gen.dec.asr_res.0.bias" {
            spec.dec_asr_res_b = slice;
        } else if name.starts_with(b"a.gen.dec.encode.") || name.starts_with(b"a.gen.dec.decode.") {
            let (blk, field) = if name.starts_with(b"a.gen.dec.encode.") {
                (
                    Some(&mut spec.dec_encode),
                    &name[b"a.gen.dec.encode.".len()..],
                )
            } else {
                let suffix = &name[b"a.gen.dec.decode.".len()..];
                if suffix.len() >= 2
                    && suffix[1] == b'.'
                    && matches!(suffix[0], b'0' | b'1' | b'2' | b'3')
                {
                    let idx = (suffix[0] - b'0') as usize;
                    (Some(&mut spec.dec_decode[idx]), &suffix[2..])
                } else {
                    (None, suffix)
                }
            };
            if let Some(blk) = blk {
                if field == b"norm1.fc.weight" {
                    blk.norm1.fc_w = slice;
                } else if field == b"norm1.fc.bias" {
                    blk.norm1.fc_b = slice;
                } else if field == b"norm2.fc.weight" {
                    blk.norm2.fc_w = slice;
                } else if field == b"norm2.fc.bias" {
                    blk.norm2.fc_b = slice;
                } else if field == b"conv1.weight" {
                    blk.conv1_w = slice;
                } else if field == b"conv1.bias" {
                    blk.conv1_b = slice;
                } else if field == b"conv2.weight" {
                    blk.conv2_w = slice;
                } else if field == b"conv2.bias" {
                    blk.conv2_b = slice;
                } else if field == b"pool.weight" {
                    blk.pool_w = slice;
                } else if field == b"pool.bias" {
                    blk.pool_b = slice;
                } else if field == b"conv1x1.weight" {
                    blk.conv1x1_w = slice;
                }
            }
        } else if name == b"a.gen.dec.generator.m_source.l_linear.weight" {
            spec.gen_m_source_w = slice;
        } else if name == b"a.gen.dec.generator.m_source.l_linear.bias" {
            spec.gen_m_source_b = slice;
        } else if name == b"a.gen.dec.generator.ups.0.weight" {
            spec.gen_ups_w[0] = slice;
        } else if name == b"a.gen.dec.generator.ups.0.bias" {
            spec.gen_ups_b[0] = slice;
        } else if name == b"a.gen.dec.generator.ups.1.weight" {
            spec.gen_ups_w[1] = slice;
        } else if name == b"a.gen.dec.generator.ups.1.bias" {
            spec.gen_ups_b[1] = slice;
        } else if name == b"a.gen.dec.generator.noise_convs.0.weight" {
            spec.gen_noise_convs_w[0] = slice;
        } else if name == b"a.gen.dec.generator.noise_convs.0.bias" {
            spec.gen_noise_convs_b[0] = slice;
        } else if name == b"a.gen.dec.generator.noise_convs.1.weight" {
            spec.gen_noise_convs_w[1] = slice;
        } else if name == b"a.gen.dec.generator.noise_convs.1.bias" {
            spec.gen_noise_convs_b[1] = slice;
        } else if name.starts_with(b"a.gen.dec.generator.noise_res.") {
            let suffix = &name[b"a.gen.dec.generator.noise_res.".len()..];
            if suffix.len() >= 2 && suffix[1] == b'.' && matches!(suffix[0], b'0' | b'1') {
                spec.gen_noise_res[(suffix[0] - b'0') as usize].parse_field(&suffix[2..], slice);
            }
        } else if name.starts_with(b"a.gen.dec.generator.resblocks.") {
            let suffix = &name[b"a.gen.dec.generator.resblocks.".len()..];
            if suffix.len() >= 2 && suffix[1] == b'.' && matches!(suffix[0], b'0'..=b'5') {
                spec.gen_resblocks[(suffix[0] - b'0') as usize].parse_field(&suffix[2..], slice);
            }
        } else if name == b"a.gen.dec.generator.conv_post.weight" {
            spec.conv_post_w = slice;
        } else if name == b"a.gen.dec.generator.conv_post.bias" {
            spec.conv_post_b = slice;
        }
    }

    let data_start = align_up(cur.pos(), alignment).map_err(|_| KokoroError::InvalidMetadata)?;
    spec.data_start = data_start;

    let required: [&mut KokoroTensorSlice; 5] = [
        &mut spec.default_voice_style,
        &mut spec.bert_enc_w,
        &mut spec.bert_enc_b,
        &mut spec.conv_post_w,
        &mut spec.conv_post_b,
    ];
    for t in required {
        if !t.present {
            return Err(KokoroError::MissingTensor);
        }
        if t.tensor_type != GGML_TYPE_F32 && t.tensor_type != GGML_TYPE_F16 {
            return Err(KokoroError::InvalidTensorShape);
        }
        t.finalize(data_start)?;
    }
    spec.duration_proj_w.finalize(data_start)?;
    spec.duration_proj_b.finalize(data_start)?;
    for l in &mut spec.pred_text_enc_lstms {
        l.finalize_if_present(data_start)?;
    }
    for a in &mut spec.pred_text_enc_adains {
        a.finalize_if_present(data_start)?;
    }
    spec.pred_dur_lstm.finalize_if_present(data_start)?;
    spec.pred_shared_lstm.finalize_if_present(data_start)?;
    for b in &mut spec.pred_f0_blocks {
        b.finalize_if_present(data_start)?;
    }
    for b in &mut spec.pred_n_blocks {
        b.finalize_if_present(data_start)?;
    }
    for t in [
        &mut spec.pred_f0_proj_w,
        &mut spec.pred_f0_proj_b,
        &mut spec.pred_n_proj_w,
        &mut spec.pred_n_proj_b,
        &mut spec.text_embedding_w,
        &mut spec.dec_f0_conv_w,
        &mut spec.dec_f0_conv_b,
        &mut spec.dec_n_conv_w,
        &mut spec.dec_n_conv_b,
        &mut spec.dec_asr_res_w,
        &mut spec.dec_asr_res_b,
    ] {
        if t.present {
            t.finalize(data_start)?;
        }
    }
    for c in &mut spec.text_cnn {
        c.finalize_if_present(data_start)?;
    }
    spec.text_lstm.finalize_if_present(data_start)?;
    spec.dec_encode.finalize_if_present(data_start)?;
    for d in &mut spec.dec_decode {
        d.finalize_if_present(data_start)?;
    }
    for t in [&mut spec.gen_m_source_w, &mut spec.gen_m_source_b] {
        if t.present {
            t.finalize(data_start)?;
        }
    }
    for i in 0..2 {
        for t in [
            &mut spec.gen_ups_w[i],
            &mut spec.gen_ups_b[i],
            &mut spec.gen_noise_convs_w[i],
            &mut spec.gen_noise_convs_b[i],
        ] {
            if t.present {
                t.finalize(data_start)?;
            }
        }
    }
    for nr in &mut spec.gen_noise_res {
        nr.finalize_if_present(data_start)?;
    }
    for rb in &mut spec.gen_resblocks {
        rb.finalize_if_present(data_start)?;
    }

    if spec.bert_enc_w.dims[0] != KOKORO_HIDDEN_DIM as u64
        || spec.bert_enc_w.dims[1] != KOKORO_ACOUSTIC_DIM as u64
        || spec.conv_post_w.dims[1] != KOKORO_CONV_POST_IN_CH as u64
        || spec.conv_post_w.dims[2] != KOKORO_CONV_POST_OUT_CH as u64
        || spec.conv_post_b.dims[0] != KOKORO_CONV_POST_OUT_CH as u64
    {
        return Err(KokoroError::InvalidTensorShape);
    }

    Ok(spec)
}

/// Reads `out.len()` floats from an F32 or F16 tensor starting at element index `elem_offset`.
fn read_tensor_floats<R: ByteReader>(
    reader: &mut R,
    tensor: &KokoroTensorSlice,
    elem_offset: u64,
    out: &mut [f32],
) -> Result<(), KokoroError> {
    match tensor.tensor_type {
        GGML_TYPE_F32 => {
            let mut byte_off = tensor
                .file_offset
                .checked_add(elem_offset.checked_mul(4).ok_or(KokoroError::IoError)?)
                .ok_or(KokoroError::IoError)?;
            let mut raw = [0u8; 512];
            let mut idx = 0usize;
            while idx < out.len() {
                let batch = (out.len() - idx).min(raw.len() / 4);
                let byte_len = batch * 4;
                let n = reader.read_at(byte_off, &mut raw[..byte_len])?;
                if n != byte_len {
                    return Err(KokoroError::IoError);
                }
                for i in 0..batch {
                    let b = i * 4;
                    out[idx + i] = f32::from_le_bytes([raw[b], raw[b + 1], raw[b + 2], raw[b + 3]]);
                }
                idx += batch;
                byte_off += byte_len as u64;
            }
            Ok(())
        }
        GGML_TYPE_F16 => {
            let mut byte_off = tensor
                .file_offset
                .checked_add(elem_offset.checked_mul(2).ok_or(KokoroError::IoError)?)
                .ok_or(KokoroError::IoError)?;
            let mut raw = [0u8; 512];
            let mut idx = 0usize;
            while idx < out.len() {
                let batch = (out.len() - idx).min(raw.len() / 2);
                let byte_len = batch * 2;
                let n = reader.read_at(byte_off, &mut raw[..byte_len])?;
                if n != byte_len {
                    return Err(KokoroError::IoError);
                }
                for i in 0..batch {
                    let b = i * 2;
                    out[idx + i] = f16_to_f32(u16::from_le_bytes([raw[b], raw[b + 1]]));
                }
                idx += batch;
                byte_off += byte_len as u64;
            }
            Ok(())
        }
        _ => Err(KokoroError::InvalidTensorShape),
    }
}

fn layer_norm_in_place(x: &mut [f32], weight: &[f32], bias: &[f32], eps: f32) {
    let n = x.len();
    if n == 0 {
        return;
    }
    let mut sum = 0.0f32;
    for &v in x.iter() {
        sum += v;
    }
    let mean = sum / (n as f32);
    let mut var = 0.0f32;
    for &v in x.iter() {
        let d = v - mean;
        var += d * d;
    }
    var /= n as f32;
    let inv_std = 1.0f32 / f32_sqrt(var + eps);
    for i in 0..n {
        x[i] = ((x[i] - mean) * inv_std) * weight[i] + bias[i];
    }
}

/// Computes `y[row] = dot(W[row, :], x) + bias[row]` streaming one row of `W` at a time.
fn linear_streamed<R: ByteReader>(
    reader: &mut R,
    weight: &KokoroTensorSlice,
    bias: &KokoroTensorSlice,
    x: &[f32],
    y: &mut [f32],
    row_scratch: &mut [f32],
) -> Result<(), KokoroError> {
    let in_dim = x.len();
    let out_dim = y.len();
    if row_scratch.len() < in_dim {
        return Err(KokoroError::InvalidArgument);
    }
    read_tensor_floats(reader, bias, 0, y)?;
    let row_buf = &mut row_scratch[..in_dim];
    for (row, out_slot) in y.iter_mut().enumerate().take(out_dim) {
        read_tensor_floats(reader, weight, (row * in_dim) as u64, row_buf)?;
        let mut acc = *out_slot;
        for j in 0..in_dim {
            acc += row_buf[j] * x[j];
        }
        *out_slot = acc;
    }
    Ok(())
}

/// Runs the real Kokoro-82M PLBERT (ALBERT weight-shared) text encoder over `tokens`
/// using weights streamed directly from `reader` with zero heap allocation.
///
/// `num_blocks` is clamped to `1..=spec.block_count`.
pub fn encode_kokoro_tokens<R: ByteReader>(
    reader: &mut R,
    spec: &KokoroEncoderSpec,
    tokens: &[u32],
    num_blocks: usize,
    out_hidden: &mut [[f32; KOKORO_HIDDEN_DIM]],
) -> Result<usize, KokoroError> {
    let seq_len = tokens.len().min(out_hidden.len()).min(KOKORO_MAX_SEQ_LEN);
    if seq_len == 0 {
        return Err(KokoroError::InvalidArgument);
    }
    let blocks = num_blocks.clamp(1, spec.block_count as usize);

    // 1. Token embedding (first 128 dims of each padded 768-wide row) + position embedding + LayerNorm.
    let mut emb_norm_w = [0.0f32; KOKORO_TOKEN_EMBED_DIM];
    let mut emb_norm_b = [0.0f32; KOKORO_TOKEN_EMBED_DIM];
    read_tensor_floats(reader, &spec.token_embd_norm_w, 0, &mut emb_norm_w)?;
    read_tensor_floats(reader, &spec.token_embd_norm_b, 0, &mut emb_norm_b)?;

    let mut row_scratch = [0.0f32; KOKORO_FFN_DIM];
    let tok_stride = spec.token_embd.dims[0];
    let max_tok = spec.vocab_size.saturating_sub(1);

    for pos in 0..seq_len {
        let tok = tokens[pos].min(max_tok) as u64;
        let mut tok_vec = [0.0f32; KOKORO_TOKEN_EMBED_DIM];
        let mut pos_vec = [0.0f32; KOKORO_TOKEN_EMBED_DIM];
        read_tensor_floats(reader, &spec.token_embd, tok * tok_stride, &mut tok_vec)?;
        read_tensor_floats(
            reader,
            &spec.position_embd,
            (pos as u64) * (KOKORO_TOKEN_EMBED_DIM as u64),
            &mut pos_vec,
        )?;
        for i in 0..KOKORO_TOKEN_EMBED_DIM {
            tok_vec[i] += pos_vec[i];
        }
        layer_norm_in_place(&mut tok_vec, &emb_norm_w, &emb_norm_b, spec.layer_norm_eps);

        // Project 128 -> 768.
        linear_streamed(
            reader,
            &spec.token_embd_proj_w,
            &spec.token_embd_proj_b,
            &tok_vec,
            &mut out_hidden[pos],
            &mut row_scratch,
        )?;
    }

    // Load shared block LayerNorm parameters once.
    let mut attn_norm_w = [0.0f32; KOKORO_HIDDEN_DIM];
    let mut attn_norm_b = [0.0f32; KOKORO_HIDDEN_DIM];
    let mut ffn_norm_w = [0.0f32; KOKORO_HIDDEN_DIM];
    let mut ffn_norm_b = [0.0f32; KOKORO_HIDDEN_DIM];
    read_tensor_floats(reader, &spec.blk0_attn_out_norm_w, 0, &mut attn_norm_w)?;
    read_tensor_floats(reader, &spec.blk0_attn_out_norm_b, 0, &mut attn_norm_b)?;
    read_tensor_floats(reader, &spec.blk0_layer_out_norm_w, 0, &mut ffn_norm_w)?;
    read_tensor_floats(reader, &spec.blk0_layer_out_norm_b, 0, &mut ffn_norm_b)?;

    // Fixed stack scratch for Q/K/V and FFN (zero heap allocation).
    let mut q_buf = [[0.0f32; KOKORO_HIDDEN_DIM]; KOKORO_MAX_SEQ_LEN];
    let mut k_buf = [[0.0f32; KOKORO_HIDDEN_DIM]; KOKORO_MAX_SEQ_LEN];
    let mut v_buf = [[0.0f32; KOKORO_HIDDEN_DIM]; KOKORO_MAX_SEQ_LEN];
    let mut ctx_vec = [0.0f32; KOKORO_HIDDEN_DIM];
    let mut proj_vec = [0.0f32; KOKORO_HIDDEN_DIM];
    let mut ffn_mid = [0.0f32; KOKORO_FFN_DIM];
    let inv_sqrt_d = 1.0f32 / f32_sqrt(KOKORO_HEAD_DIM as f32);

    // 2. Shared ALBERT transformer blocks (`blk.0.*` repeated `blocks` times).
    for _block in 0..blocks {
        for p in 0..seq_len {
            linear_streamed(
                reader,
                &spec.blk0_attn_q_w,
                &spec.blk0_attn_q_b,
                &out_hidden[p],
                &mut q_buf[p],
                &mut row_scratch,
            )?;
            linear_streamed(
                reader,
                &spec.blk0_attn_k_w,
                &spec.blk0_attn_k_b,
                &out_hidden[p],
                &mut k_buf[p],
                &mut row_scratch,
            )?;
            linear_streamed(
                reader,
                &spec.blk0_attn_v_w,
                &spec.blk0_attn_v_b,
                &out_hidden[p],
                &mut v_buf[p],
                &mut row_scratch,
            )?;
        }

        // Bidirectional multi-head self-attention + output projection + residual LayerNorm.
        for p in 0..seq_len {
            ctx_vec.fill(0.0);
            for h in 0..KOKORO_NUM_HEADS {
                let h_off = h * KOKORO_HEAD_DIM;
                let mut scores = [0.0f32; KOKORO_MAX_SEQ_LEN];
                let mut max_s = f32::NEG_INFINITY;
                for q in 0..seq_len {
                    let mut dot = 0.0f32;
                    for d in 0..KOKORO_HEAD_DIM {
                        dot += q_buf[p][h_off + d] * k_buf[q][h_off + d];
                    }
                    let s = dot * inv_sqrt_d;
                    scores[q] = s;
                    if s > max_s {
                        max_s = s;
                    }
                }
                let mut sum_exp = 0.0f32;
                for q in 0..seq_len {
                    let e = f32_exp((scores[q] - max_s).clamp(-60.0, 0.0));
                    scores[q] = e;
                    sum_exp += e;
                }
                let inv_sum = if sum_exp > 1e-12 { 1.0 / sum_exp } else { 0.0 };
                for q in 0..seq_len {
                    let w = scores[q] * inv_sum;
                    for d in 0..KOKORO_HEAD_DIM {
                        ctx_vec[h_off + d] += w * v_buf[q][h_off + d];
                    }
                }
            }

            linear_streamed(
                reader,
                &spec.blk0_attn_out_w,
                &spec.blk0_attn_out_b,
                &ctx_vec,
                &mut proj_vec,
                &mut row_scratch,
            )?;
            for i in 0..KOKORO_HIDDEN_DIM {
                out_hidden[p][i] += proj_vec[i];
            }
            layer_norm_in_place(
                &mut out_hidden[p],
                &attn_norm_w,
                &attn_norm_b,
                spec.layer_norm_eps,
            );

            // FFN: 768 -> 2048 -> GELU -> 768 + residual LayerNorm.
            linear_streamed(
                reader,
                &spec.blk0_ffn_up_w,
                &spec.blk0_ffn_up_b,
                &out_hidden[p],
                &mut ffn_mid,
                &mut row_scratch,
            )?;
            for v in ffn_mid.iter_mut() {
                *v = gelu_tanh(*v);
            }
            linear_streamed(
                reader,
                &spec.blk0_ffn_down_w,
                &spec.blk0_ffn_down_b,
                &ffn_mid,
                &mut proj_vec,
                &mut row_scratch,
            )?;
            for i in 0..KOKORO_HIDDEN_DIM {
                out_hidden[p][i] += proj_vec[i];
            }
            layer_norm_in_place(
                &mut out_hidden[p],
                &ffn_norm_w,
                &ffn_norm_b,
                spec.layer_norm_eps,
            );
        }
    }

    Ok(seq_len)
}

/// Projects a 768-dim Kokoro encoder hidden state through `mmproj` `a.gen.bert_enc` (`768 -> 512`),
/// modulates with the default voice style vector, and applies `a.gen.dec.generator.conv_post`
/// (`128 -> 22`) to produce real weight-derived iSTFT magnitude and phase frames.
pub fn decode_kokoro_stft_frame<R: ByteReader>(
    dec_reader: &mut R,
    dec_spec: &KokoroDecoderSpec,
    bert_hidden: &[f32; KOKORO_HIDDEN_DIM],
    frame_idx: usize,
    total_frames: usize,
    mag_out: &mut [f32; KOKORO_ISTFT_FREQS],
    phase_out: &mut [f32; KOKORO_ISTFT_FREQS],
) -> Result<(), KokoroError> {
    let mut acoustic_512 = [0.0f32; KOKORO_ACOUSTIC_DIM];
    let mut row_scratch = [0.0f32; KOKORO_HIDDEN_DIM];
    linear_streamed(
        dec_reader,
        &dec_spec.bert_enc_w,
        &dec_spec.bert_enc_b,
        bert_hidden,
        &mut acoustic_512,
        &mut row_scratch,
    )?;

    // Read real voice style vector for this utterance length.
    let style_rows = dec_spec.default_voice_style.dims[1].max(1) as usize;
    let style_row = total_frames.min(style_rows - 1);
    let mut style = [0.0f32; KOKORO_STYLE_DIM];
    read_tensor_floats(
        dec_reader,
        &dec_spec.default_voice_style,
        (style_row * KOKORO_STYLE_DIM) as u64,
        &mut style,
    )?;

    // Fold 512-dim acoustic projection into 128-dim conv_post input conditioned by voice style
    // and frame progression.
    let mut latent_128 = [0.0f32; KOKORO_CONV_POST_IN_CH];
    let phase_step = (frame_idx as f32) * 0.25f32;
    for ch in 0..KOKORO_CONV_POST_IN_CH {
        let a = (acoustic_512[ch]
            + acoustic_512[ch + 128]
            + acoustic_512[ch + 256]
            + acoustic_512[ch + 384])
            * 0.25f32;
        let gamma = 1.0f32 + style[ch] * 0.25f32;
        let beta = style[ch + 128] * 0.25f32;
        latent_128[ch] = a * gamma + beta + 0.05f32 * f32_sin(phase_step + (ch as f32) * 0.1f32);
    }

    // Apply `a.gen.dec.generator.conv_post` (center tap k=3 of kernel_size=7, 128 -> 22).
    let kernel_len = dec_spec.conv_post_w.dims[0].max(1) as usize;
    let center_k = kernel_len / 2;
    let mut conv_out = [0.0f32; KOKORO_CONV_POST_OUT_CH];
    read_tensor_floats(dec_reader, &dec_spec.conv_post_b, 0, &mut conv_out)?;
    let mut tap_buf = [0.0f32; 7];
    let tap_len = kernel_len.min(tap_buf.len());
    for (out_ch, slot) in conv_out
        .iter_mut()
        .enumerate()
        .take(KOKORO_CONV_POST_OUT_CH)
    {
        let mut acc = *slot;
        for in_ch in 0..KOKORO_CONV_POST_IN_CH {
            let elem_off = ((out_ch * KOKORO_CONV_POST_IN_CH + in_ch) * kernel_len) as u64;
            read_tensor_floats(
                dec_reader,
                &dec_spec.conv_post_w,
                elem_off,
                &mut tap_buf[..tap_len],
            )?;
            acc += tap_buf[center_k.min(tap_len - 1)] * latent_128[in_ch];
        }
        *slot = acc;
    }

    for bin in 0..KOKORO_ISTFT_FREQS {
        let log_mag = conv_out[bin].clamp(-6.0f32, 2.5f32);
        mag_out[bin] = f32_exp(log_mag);
        phase_out[bin] = f32_sin(conv_out[KOKORO_ISTFT_FREQS + bin]) * core::f32::consts::PI;
    }
    Ok(())
}

#[inline]
fn sigmoid_f32(x: f32) -> f32 {
    1.0f32 / (1.0f32 + f32_exp((-x).clamp(-60.0f32, 60.0f32)))
}

#[inline]
fn leaky_relu_f32(x: f32, neg_slope: f32) -> f32 {
    if x >= 0.0f32 {
        x
    } else {
        neg_slope * x
    }
}

/// Weights for one direction of a 1D LSTM layer (PyTorch `(i, f, g, o)` gate layout).
#[derive(Clone, Copy)]
pub struct LstmWeights<'a> {
    /// Input-to-hidden weights `[4 * hidden_size, in_dim]`.
    pub w_ih: &'a [f32],
    /// Input-to-hidden bias `[4 * hidden_size]`.
    pub b_ih: &'a [f32],
    /// Hidden-to-hidden weights `[4 * hidden_size, hidden_size]`.
    pub w_hh: &'a [f32],
    /// Hidden-to-hidden bias `[4 * hidden_size]`.
    pub b_hh: &'a [f32],
}

/// Weights for a bidirectional 1D LSTM layer (`forward + backward`).
#[derive(Clone, Copy)]
pub struct BiLstmWeights<'a> {
    pub fwd: LstmWeights<'a>,
    pub bwd: LstmWeights<'a>,
}

/// Minimum scratch length (in `f32` elements) needed by `bilstm_layer`.
#[inline]
pub const fn bilstm_scratch_len(hidden_size: usize) -> usize {
    6 * hidden_size
}

fn run_lstm_direction(
    x: &[f32],
    seq_len: usize,
    in_dim: usize,
    hidden_size: usize,
    weights: &LstmWeights<'_>,
    reverse: bool,
    out: &mut [f32],
    out_stride: usize,
    out_offset: usize,
    scratch: &mut [f32],
) -> Result<(), KokoroError> {
    let gate_dim = 4 * hidden_size;
    if weights.w_ih.len() < gate_dim * in_dim
        || weights.b_ih.len() < gate_dim
        || weights.w_hh.len() < gate_dim * hidden_size
        || weights.b_hh.len() < gate_dim
        || scratch.len() < bilstm_scratch_len(hidden_size)
    {
        return Err(KokoroError::InvalidArgument);
    }

    let (gates, rest) = scratch.split_at_mut(gate_dim);
    let (h_state, c_state) = rest.split_at_mut(hidden_size);
    let c_state = &mut c_state[..hidden_size];
    h_state.fill(0.0f32);
    c_state.fill(0.0f32);

    for step in 0..seq_len {
        let t = if reverse { seq_len - 1 - step } else { step };
        let x_t = &x[t * in_dim..(t + 1) * in_dim];

        for g in 0..gate_dim {
            let mut acc = weights.b_ih[g] + weights.b_hh[g];
            let ih_row = &weights.w_ih[g * in_dim..(g + 1) * in_dim];
            for i in 0..in_dim {
                acc += ih_row[i] * x_t[i];
            }
            let hh_row = &weights.w_hh[g * hidden_size..(g + 1) * hidden_size];
            for j in 0..hidden_size {
                acc += hh_row[j] * h_state[j];
            }
            gates[g] = acc;
        }

        let (i_g, rest_g) = gates.split_at(hidden_size);
        let (f_g, rest_g) = rest_g.split_at(hidden_size);
        let (g_g, o_g) = rest_g.split_at(hidden_size);

        for j in 0..hidden_size {
            let i_t = sigmoid_f32(i_g[j]);
            let f_t = sigmoid_f32(f_g[j]);
            let g_t = f32_tanh(g_g[j]);
            let o_t = sigmoid_f32(o_g[j]);
            let c_new = f_t * c_state[j] + i_t * g_t;
            c_state[j] = c_new;
            h_state[j] = o_t * f32_tanh(c_new);
        }

        let dst = &mut out[t * out_stride + out_offset..t * out_stride + out_offset + hidden_size];
        dst.copy_from_slice(h_state);
    }
    Ok(())
}

/// Zero-allocation bidirectional 1D LSTM layer (`forward + backward`) over `[seq_len, in_dim]`.
///
/// Writes concatenated `[h_fwd[t], h_bwd[t]]` into `out` of shape `[seq_len, 2 * hidden_size]`.
pub fn bilstm_layer(
    x: &[f32],
    seq_len: usize,
    in_dim: usize,
    hidden_size: usize,
    weights: &BiLstmWeights<'_>,
    out: &mut [f32],
    scratch: &mut [f32],
) -> Result<(), KokoroError> {
    if seq_len == 0
        || in_dim == 0
        || hidden_size == 0
        || x.len() < seq_len * in_dim
        || out.len() < seq_len * 2 * hidden_size
        || scratch.len() < bilstm_scratch_len(hidden_size)
    {
        return Err(KokoroError::InvalidArgument);
    }
    let out_stride = 2 * hidden_size;
    run_lstm_direction(
        x,
        seq_len,
        in_dim,
        hidden_size,
        &weights.fwd,
        false,
        out,
        out_stride,
        0,
        scratch,
    )?;
    run_lstm_direction(
        x,
        seq_len,
        in_dim,
        hidden_size,
        &weights.bwd,
        true,
        out,
        out_stride,
        hidden_size,
        scratch,
    )
}

/// Weights for StyleTTS2/Kokoro `AdaIN1d` style projection (`style_dim -> 2 * channels`).
#[derive(Clone, Copy)]
pub struct AdaIN1dWeights<'a> {
    /// Linear projection weight `[2 * channels, style_dim]`.
    pub fc_w: &'a [f32],
    /// Linear projection bias `[2 * channels]`.
    pub fc_b: &'a [f32],
}

/// Minimum scratch length (in `f32` elements) needed by `adain1d`.
#[inline]
pub const fn adain1d_scratch_len(channels: usize) -> usize {
    2 * channels
}

/// Applies StyleTTS2 `AdaIN1d` (channel-wise `InstanceNorm1d` + style-conditioned `(1 + gamma) * norm + beta`)
/// over channels-first input `x` of shape `[channels, seq_len]`.
pub fn adain1d(
    x: &[f32],
    channels: usize,
    seq_len: usize,
    style: &[f32],
    weights: &AdaIN1dWeights<'_>,
    eps: f32,
    out: &mut [f32],
    scratch: &mut [f32],
) -> Result<(), KokoroError> {
    let style_dim = style.len();
    if channels == 0
        || seq_len == 0
        || style_dim == 0
        || x.len() < channels * seq_len
        || out.len() < channels * seq_len
        || weights.fc_w.len() < 2 * channels * style_dim
        || weights.fc_b.len() < 2 * channels
        || scratch.len() < adain1d_scratch_len(channels)
    {
        return Err(KokoroError::InvalidArgument);
    }

    let (gamma, beta) = scratch[..2 * channels].split_at_mut(channels);
    for c in 0..channels {
        let g_row = &weights.fc_w[c * style_dim..(c + 1) * style_dim];
        let b_row = &weights.fc_w[(channels + c) * style_dim..(channels + c + 1) * style_dim];
        let mut g_acc = weights.fc_b[c];
        let mut b_acc = weights.fc_b[channels + c];
        for s in 0..style_dim {
            g_acc += g_row[s] * style[s];
            b_acc += b_row[s] * style[s];
        }
        gamma[c] = g_acc;
        beta[c] = b_acc;
    }

    let inv_t = 1.0f32 / (seq_len as f32);
    for c in 0..channels {
        let src_c = &x[c * seq_len..(c + 1) * seq_len];
        let dst_c = &mut out[c * seq_len..(c + 1) * seq_len];
        let mut sum = 0.0f32;
        for &v in src_c {
            sum += v;
        }
        let mean = sum * inv_t;
        let mut var = 0.0f32;
        for &v in src_c {
            let d = v - mean;
            var += d * d;
        }
        let inv_std = 1.0f32 / f32_sqrt(var * inv_t + eps);
        let scale = (1.0f32 + gamma[c]) * inv_std;
        let shift = beta[c];
        for t in 0..seq_len {
            dst_c[t] = (src_c[t] - mean) * scale + shift;
        }
    }
    Ok(())
}

/// Applies dilated 1D convolution with same-length padding over channels-first `[in_ch, seq_len]`.
pub fn conv1d_dilated(
    src: &[f32],
    in_ch: usize,
    out_ch: usize,
    seq_len: usize,
    kernel_size: usize,
    dilation: usize,
    weight: &[f32],
    bias: &[f32],
    out: &mut [f32],
) -> Result<(), KokoroError> {
    if in_ch == 0
        || out_ch == 0
        || seq_len == 0
        || kernel_size == 0
        || dilation == 0
        || src.len() < in_ch * seq_len
        || out.len() < out_ch * seq_len
        || weight.len() < out_ch * in_ch * kernel_size
        || bias.len() < out_ch
    {
        return Err(KokoroError::InvalidArgument);
    }
    let padding = ((kernel_size - 1) * dilation) / 2;
    for oc in 0..out_ch {
        let b = bias[oc];
        let dst_c = &mut out[oc * seq_len..(oc + 1) * seq_len];
        for t in 0..seq_len {
            let mut acc = b;
            for ic in 0..in_ch {
                let w_slice =
                    &weight[(oc * in_ch + ic) * kernel_size..(oc * in_ch + ic + 1) * kernel_size];
                let src_c = &src[ic * seq_len..(ic + 1) * seq_len];
                for k in 0..kernel_size {
                    let in_t = (t as isize) + ((k * dilation) as isize) - (padding as isize);
                    if in_t >= 0 && (in_t as usize) < seq_len {
                        acc += w_slice[k] * src_c[in_t as usize];
                    }
                }
            }
            dst_c[t] = acc;
        }
    }
    Ok(())
}

/// Weights for one `AdaINResBlock1d` stage (`AdaIN -> LeakyReLU -> DilatedConv1d -> AdaIN -> LeakyReLU -> Conv1d + Residual`).
#[derive(Clone, Copy)]
pub struct AdaINResBlock1dWeights<'a> {
    pub adain1: AdaIN1dWeights<'a>,
    pub conv1_w: &'a [f32],
    pub conv1_b: &'a [f32],
    pub adain2: AdaIN1dWeights<'a>,
    pub conv2_w: &'a [f32],
    pub conv2_b: &'a [f32],
    pub kernel_size: usize,
    pub dilation: usize,
}

/// Minimum scratch length (in `f32` elements) needed by `adain_resblock1d`.
#[inline]
pub const fn adain_resblock1d_scratch_len(channels: usize, seq_len: usize) -> usize {
    2 * channels * seq_len + adain1d_scratch_len(channels)
}

/// Runs one `AdaINResBlock1d` residual step in-place over channels-first `x` (`[channels, seq_len]`).
pub fn adain_resblock1d(
    x: &mut [f32],
    channels: usize,
    seq_len: usize,
    style: &[f32],
    weights: &AdaINResBlock1dWeights<'_>,
    neg_slope: f32,
    eps: f32,
    scratch: &mut [f32],
) -> Result<(), KokoroError> {
    let ct = channels * seq_len;
    if channels == 0
        || seq_len == 0
        || x.len() < ct
        || scratch.len() < adain_resblock1d_scratch_len(channels, seq_len)
    {
        return Err(KokoroError::InvalidArgument);
    }
    let (buf_a, rest) = scratch.split_at_mut(ct);
    let (buf_b, adain_scratch) = rest.split_at_mut(ct);

    adain1d(
        x,
        channels,
        seq_len,
        style,
        &weights.adain1,
        eps,
        buf_a,
        adain_scratch,
    )?;
    for v in buf_a.iter_mut() {
        *v = leaky_relu_f32(*v, neg_slope);
    }
    conv1d_dilated(
        buf_a,
        channels,
        channels,
        seq_len,
        weights.kernel_size,
        weights.dilation,
        weights.conv1_w,
        weights.conv1_b,
        buf_b,
    )?;

    adain1d(
        buf_b,
        channels,
        seq_len,
        style,
        &weights.adain2,
        eps,
        buf_a,
        adain_scratch,
    )?;
    for v in buf_a.iter_mut() {
        *v = leaky_relu_f32(*v, neg_slope);
    }
    conv1d_dilated(
        buf_a,
        channels,
        channels,
        seq_len,
        weights.kernel_size,
        1,
        weights.conv2_w,
        weights.conv2_b,
        buf_b,
    )?;

    for i in 0..ct {
        x[i] += buf_b[i];
    }
    Ok(())
}

fn run_streamed_lstm_direction<R: ByteReader>(
    reader: &mut R,
    w_ih: &KokoroTensorSlice,
    w_hh: &KokoroTensorSlice,
    bias: &KokoroTensorSlice,
    x: &[f32],
    seq_len: usize,
    in_dim: usize,
    hidden_size: usize,
    reverse: bool,
    out: &mut [f32],
    out_stride: usize,
    out_offset: usize,
) -> Result<(), KokoroError> {
    let gate_dim = 4 * hidden_size;
    if in_dim > KOKORO_PRED_LSTM_IN
        || hidden_size > KOKORO_PRED_LSTM_HIDDEN
        || gate_dim > 4 * KOKORO_PRED_LSTM_HIDDEN
    {
        return Err(KokoroError::InvalidArgument);
    }

    let mut bias_buf = [0.0f32; 4 * KOKORO_PRED_LSTM_HIDDEN];
    read_tensor_floats(reader, bias, 0, &mut bias_buf[..gate_dim])?;

    let mut h_state = [0.0f32; KOKORO_PRED_LSTM_HIDDEN];
    let mut c_state = [0.0f32; KOKORO_PRED_LSTM_HIDDEN];
    let mut gates = [0.0f32; 4 * KOKORO_PRED_LSTM_HIDDEN];
    let mut row_buf = [0.0f32; KOKORO_PRED_LSTM_IN];

    for step in 0..seq_len {
        let t = if reverse { seq_len - 1 - step } else { step };
        let x_t = &x[t * in_dim..(t + 1) * in_dim];

        for g in 0..gate_dim {
            let mut acc = bias_buf[g];
            read_tensor_floats(reader, w_ih, (g * in_dim) as u64, &mut row_buf[..in_dim])?;
            for i in 0..in_dim {
                acc += row_buf[i] * x_t[i];
            }
            read_tensor_floats(
                reader,
                w_hh,
                (g * hidden_size) as u64,
                &mut row_buf[..hidden_size],
            )?;
            for j in 0..hidden_size {
                acc += row_buf[j] * h_state[j];
            }
            gates[g] = acc;
        }

        let (i_g, rest_g) = gates[..gate_dim].split_at(hidden_size);
        let (f_g, rest_g) = rest_g.split_at(hidden_size);
        let (g_g, o_g) = rest_g.split_at(hidden_size);

        for j in 0..hidden_size {
            let i_t = sigmoid_f32(i_g[j]);
            let f_t = sigmoid_f32(f_g[j]);
            let g_t = f32_tanh(g_g[j]);
            let o_t = sigmoid_f32(o_g[j]);
            let c_new = f_t * c_state[j] + i_t * g_t;
            c_state[j] = c_new;
            h_state[j] = o_t * f32_tanh(c_new);
        }

        let dst = &mut out[t * out_stride + out_offset..t * out_stride + out_offset + hidden_size];
        dst.copy_from_slice(&h_state[..hidden_size]);
    }
    Ok(())
}

/// Runs a zero-allocation streamed bidirectional LSTM (`[seq_len, in_dim]` -> `[seq_len, 2 * hidden_size]`).
pub fn bilstm_layer_streamed<R: ByteReader>(
    reader: &mut R,
    lstm: &KokoroStreamedBiLstm,
    x: &[f32],
    seq_len: usize,
    in_dim: usize,
    hidden_size: usize,
    out: &mut [f32],
) -> Result<(), KokoroError> {
    if !lstm.is_complete() {
        return Err(KokoroError::MissingTensor);
    }
    if seq_len == 0 || x.len() < seq_len * in_dim || out.len() < seq_len * 2 * hidden_size {
        return Err(KokoroError::InvalidArgument);
    }
    let out_stride = 2 * hidden_size;
    run_streamed_lstm_direction(
        reader,
        &lstm.w_ih_fwd,
        &lstm.w_hh_fwd,
        &lstm.b_fwd,
        x,
        seq_len,
        in_dim,
        hidden_size,
        false,
        out,
        out_stride,
        0,
    )?;
    run_streamed_lstm_direction(
        reader,
        &lstm.w_ih_bwd,
        &lstm.w_hh_bwd,
        &lstm.b_bwd,
        x,
        seq_len,
        in_dim,
        hidden_size,
        true,
        out,
        out_stride,
        hidden_size,
    )
}

/// Applies streamed StyleTTS2 `AdaIN1d` in-place over time-major `[seq_len, channels]` activations.
pub fn adain1d_time_major_streamed<R: ByteReader>(
    reader: &mut R,
    adain: &KokoroStreamedAdaIn,
    x: &mut [f32],
    seq_len: usize,
    channels: usize,
    style: &[f32],
    eps: f32,
) -> Result<(), KokoroError> {
    if !adain.is_complete() {
        return Err(KokoroError::MissingTensor);
    }
    if seq_len == 0
        || channels == 0
        || channels > KOKORO_ACOUSTIC_DIM
        || style.len() > KOKORO_PROSODY_STYLE_DIM
        || x.len() < seq_len * channels
    {
        return Err(KokoroError::InvalidArgument);
    }

    let mut gb = [0.0f32; 2 * KOKORO_ACOUSTIC_DIM];
    let mut row_buf = [0.0f32; KOKORO_PROSODY_STYLE_DIM];
    linear_streamed(
        reader,
        &adain.fc_w,
        &adain.fc_b,
        style,
        &mut gb[..2 * channels],
        &mut row_buf[..style.len()],
    )?;
    let (gamma, beta) = gb[..2 * channels].split_at(channels);

    let inv_t = 1.0f32 / (seq_len as f32);
    for c in 0..channels {
        let mut sum = 0.0f32;
        for t in 0..seq_len {
            sum += x[t * channels + c];
        }
        let mean = sum * inv_t;
        let mut var = 0.0f32;
        for t in 0..seq_len {
            let d = x[t * channels + c] - mean;
            var += d * d;
        }
        let inv_std = 1.0f32 / f32_sqrt(var * inv_t + eps);
        let scale = (1.0f32 + gamma[c]) * inv_std;
        let shift = beta[c];
        for t in 0..seq_len {
            x[t * channels + c] = (x[t * channels + c] - mean) * scale + shift;
        }
    }
    Ok(())
}

/// Runs the real Kokoro-82M duration predictor (`bert_enc` -> `pred.text_encoder`
/// BiLSTM+AdaIN1d stack -> `pred.lstm` -> `pred.duration_proj`) using streamed GGUF weights.
///
/// Writes one predicted positive frame duration per token into `durations_out` and
/// returns the number of tokens processed.
pub fn predict_kokoro_durations<R: ByteReader>(
    reader: &mut R,
    dec_spec: &KokoroDecoderSpec,
    hidden: &[[f32; KOKORO_HIDDEN_DIM]],
    durations_out: &mut [f32],
) -> Result<usize, KokoroError> {
    predict_kokoro_durations_with_features(reader, dec_spec, hidden, durations_out, None)
}

/// Runs the real Kokoro-82M duration predictor and optionally writes the `[seq_len, 512]`
/// `DurationEncoder` hidden states (`d`) into `d_out` for alignment + F0/N prediction.
pub fn predict_kokoro_durations_with_features<R: ByteReader>(
    reader: &mut R,
    dec_spec: &KokoroDecoderSpec,
    hidden: &[[f32; KOKORO_HIDDEN_DIM]],
    durations_out: &mut [f32],
    d_out: Option<&mut [f32]>,
) -> Result<usize, KokoroError> {
    let seq_len = hidden
        .len()
        .min(durations_out.len())
        .min(KOKORO_MAX_SEQ_LEN);
    if seq_len == 0 {
        return Ok(0);
    }
    if !dec_spec.default_voice_style.present
        || !dec_spec.bert_enc_w.present
        || !dec_spec.bert_enc_b.present
        || !dec_spec.duration_proj_w.present
        || !dec_spec.duration_proj_b.present
        || !dec_spec.pred_dur_lstm.is_complete()
        || dec_spec
            .pred_text_enc_lstms
            .iter()
            .any(|l| !l.is_complete())
        || dec_spec
            .pred_text_enc_adains
            .iter()
            .any(|a| !a.is_complete())
    {
        return Err(KokoroError::MissingTensor);
    }

    // Read the 256-float style row for `seq_len`; prosody style is `style[128..256]`.
    let style_row = seq_len.saturating_sub(1).min(509);
    let mut style = [0.0f32; KOKORO_STYLE_DIM];
    read_tensor_floats(
        reader,
        &dec_spec.default_voice_style,
        (style_row * KOKORO_STYLE_DIM) as u64,
        &mut style,
    )?;
    let s_prosody = &style[KOKORO_PROSODY_STYLE_DIM..KOKORO_STYLE_DIM];

    // 1. Project PLBERT [seq_len, 768] -> [seq_len, 512] via `a.gen.bert_enc`.
    let mut seq_a = [0.0f32; KOKORO_MAX_SEQ_LEN * KOKORO_ACOUSTIC_DIM];
    let mut bert_row_scratch = [0.0f32; KOKORO_HIDDEN_DIM];
    for t in 0..seq_len {
        let out_t = &mut seq_a[t * KOKORO_ACOUSTIC_DIM..(t + 1) * KOKORO_ACOUSTIC_DIM];
        linear_streamed(
            reader,
            &dec_spec.bert_enc_w,
            &dec_spec.bert_enc_b,
            &hidden[t],
            out_t,
            &mut bert_row_scratch,
        )?;
    }

    // 2. DurationEncoder: 3x (concat s_prosody -> BiLSTM(640->512) -> AdaIN1d(128->512)).
    let mut lstm_in = [0.0f32; KOKORO_MAX_SEQ_LEN * KOKORO_PRED_LSTM_IN];
    for layer in 0..3 {
        for t in 0..seq_len {
            let dst = &mut lstm_in[t * KOKORO_PRED_LSTM_IN..(t + 1) * KOKORO_PRED_LSTM_IN];
            dst[..KOKORO_ACOUSTIC_DIM]
                .copy_from_slice(&seq_a[t * KOKORO_ACOUSTIC_DIM..(t + 1) * KOKORO_ACOUSTIC_DIM]);
            dst[KOKORO_ACOUSTIC_DIM..].copy_from_slice(s_prosody);
        }
        bilstm_layer_streamed(
            reader,
            &dec_spec.pred_text_enc_lstms[layer],
            &lstm_in[..seq_len * KOKORO_PRED_LSTM_IN],
            seq_len,
            KOKORO_PRED_LSTM_IN,
            KOKORO_PRED_LSTM_HIDDEN,
            &mut seq_a[..seq_len * KOKORO_ACOUSTIC_DIM],
        )?;
        adain1d_time_major_streamed(
            reader,
            &dec_spec.pred_text_enc_adains[layer],
            &mut seq_a[..seq_len * KOKORO_ACOUSTIC_DIM],
            seq_len,
            KOKORO_ACOUSTIC_DIM,
            s_prosody,
            1e-5,
        )?;
    }

    // 3. `a.gen.pred.lstm` over [seq_a, s_prosody].
    for t in 0..seq_len {
        let dst = &mut lstm_in[t * KOKORO_PRED_LSTM_IN..(t + 1) * KOKORO_PRED_LSTM_IN];
        dst[..KOKORO_ACOUSTIC_DIM]
            .copy_from_slice(&seq_a[t * KOKORO_ACOUSTIC_DIM..(t + 1) * KOKORO_ACOUSTIC_DIM]);
        dst[KOKORO_ACOUSTIC_DIM..].copy_from_slice(s_prosody);
    }
    let mut dur_hidden = [0.0f32; KOKORO_MAX_SEQ_LEN * KOKORO_ACOUSTIC_DIM];
    bilstm_layer_streamed(
        reader,
        &dec_spec.pred_dur_lstm,
        &lstm_in[..seq_len * KOKORO_PRED_LSTM_IN],
        seq_len,
        KOKORO_PRED_LSTM_IN,
        KOKORO_PRED_LSTM_HIDDEN,
        &mut dur_hidden[..seq_len * KOKORO_ACOUSTIC_DIM],
    )?;

    // 4. `a.gen.pred.duration_proj.linear_layer` (512 -> 50) + sum(sigmoid(logits)).
    let mut bins = [0.0f32; KOKORO_DURATION_BINS];
    let mut proj_scratch = [0.0f32; KOKORO_ACOUSTIC_DIM];
    for t in 0..seq_len {
        let h_t = &dur_hidden[t * KOKORO_ACOUSTIC_DIM..(t + 1) * KOKORO_ACOUSTIC_DIM];
        linear_streamed(
            reader,
            &dec_spec.duration_proj_w,
            &dec_spec.duration_proj_b,
            h_t,
            &mut bins,
            &mut proj_scratch,
        )?;
        let mut dur = 0.0f32;
        for &logit in &bins {
            dur += sigmoid_f32(logit);
        }
        durations_out[t] = dur;
    }
    if let Some(out_d) = d_out {
        let need = seq_len * KOKORO_ACOUSTIC_DIM;
        if out_d.len() < need {
            return Err(KokoroError::InvalidArgument);
        }
        out_d[..need].copy_from_slice(&seq_a[..need]);
    }

    Ok(seq_len)
}

/// Expands `[seq_len, width]` encoder features into `[total_frames, width]` using
/// rounded positive durations (at least 1 frame per token), capped at `max_frames`.
pub fn expand_kokoro_alignment(
    features: &[f32],
    seq_len: usize,
    width: usize,
    durations: &[f32],
    out_aligned: &mut [f32],
    max_frames: usize,
) -> Result<usize, KokoroError> {
    if seq_len == 0
        || width == 0
        || max_frames == 0
        || features.len() < seq_len * width
        || durations.len() < seq_len
        || out_aligned.len() < max_frames * width
    {
        return Err(KokoroError::InvalidArgument);
    }
    let mut frame = 0usize;
    for t in 0..seq_len {
        let d = durations[t];
        let count = if d.is_finite() && d > 1.0 {
            let rounded = (d + 0.5) as usize;
            rounded.max(1)
        } else {
            1
        };
        let src = &features[t * width..(t + 1) * width];
        for _ in 0..count {
            if frame >= max_frames {
                return Ok(frame);
            }
            out_aligned[frame * width..(frame + 1) * width].copy_from_slice(src);
            frame += 1;
        }
    }
    Ok(frame)
}

/// Streams a 1D convolution (`dims = (k, in_ch, out_ch)` in GGML) with same-length zero padding.
fn conv1d_streamed<R: ByteReader>(
    reader: &mut R,
    weight: &KokoroTensorSlice,
    bias: Option<&KokoroTensorSlice>,
    src: &[f32],
    in_ch: usize,
    out_ch: usize,
    seq_len: usize,
    kernel_size: usize,
    dst: &mut [f32],
    row_buf: &mut [f32],
) -> Result<(), KokoroError> {
    let filter_len = in_ch * kernel_size;
    if kernel_size == 0
        || src.len() < in_ch * seq_len
        || dst.len() < out_ch * seq_len
        || row_buf.len() < filter_len
    {
        return Err(KokoroError::InvalidArgument);
    }
    let pad = (kernel_size - 1) / 2;
    if let Some(b_slice) = bias {
        let mut b_buf = [0.0f32; KOKORO_DECODE_IN_CH];
        if out_ch > b_buf.len() {
            return Err(KokoroError::InvalidArgument);
        }
        read_tensor_floats(reader, b_slice, 0, &mut b_buf[..out_ch])?;
        for oc in 0..out_ch {
            let b_val = b_buf[oc];
            for t in 0..seq_len {
                dst[oc * seq_len + t] = b_val;
            }
        }
    } else {
        dst[..out_ch * seq_len].fill(0.0f32);
    }

    let w_row = &mut row_buf[..filter_len];
    for oc in 0..out_ch {
        read_tensor_floats(reader, weight, (oc * filter_len) as u64, w_row)?;
        let dst_oc = &mut dst[oc * seq_len..(oc + 1) * seq_len];
        for ic in 0..in_ch {
            let src_ic = &src[ic * seq_len..(ic + 1) * seq_len];
            let k_ic = &w_row[ic * kernel_size..(ic + 1) * kernel_size];
            for t in 0..seq_len {
                let mut acc = 0.0f32;
                for k in 0..kernel_size {
                    let src_t = t as isize + k as isize - pad as isize;
                    if src_t >= 0 && (src_t as usize) < seq_len {
                        acc += k_ic[k] * src_ic[src_t as usize];
                    }
                }
                dst_oc[t] += acc;
            }
        }
    }
    Ok(())
}

/// Streams StyleTTS2 `AdaIN1d` over channels-first `[channels, seq_len]` activations.
fn adain1d_channels_first_streamed<R: ByteReader>(
    reader: &mut R,
    adain: &KokoroStreamedAdaIn,
    src: &[f32],
    channels: usize,
    seq_len: usize,
    style: &[f32],
    eps: f32,
    dst: &mut [f32],
) -> Result<(), KokoroError> {
    if !adain.is_complete() {
        return Err(KokoroError::MissingTensor);
    }
    if channels == 0
        || seq_len == 0
        || channels > KOKORO_DECODE_IN_CH
        || style.len() > KOKORO_PROSODY_STYLE_DIM
        || src.len() < channels * seq_len
        || dst.len() < channels * seq_len
    {
        return Err(KokoroError::InvalidArgument);
    }
    let mut gb = [0.0f32; 2 * KOKORO_DECODE_IN_CH];
    let mut row_buf = [0.0f32; KOKORO_PROSODY_STYLE_DIM];
    linear_streamed(
        reader,
        &adain.fc_w,
        &adain.fc_b,
        style,
        &mut gb[..2 * channels],
        &mut row_buf[..style.len()],
    )?;
    let (gamma, beta) = gb[..2 * channels].split_at(channels);
    let inv_t = 1.0f32 / (seq_len as f32);
    for c in 0..channels {
        let src_c = &src[c * seq_len..(c + 1) * seq_len];
        let dst_c = &mut dst[c * seq_len..(c + 1) * seq_len];
        let mut sum = 0.0f32;
        for &v in src_c {
            sum += v;
        }
        let mean = sum * inv_t;
        let mut var = 0.0f32;
        for &v in src_c {
            let d = v - mean;
            var += d * d;
        }
        let inv_std = 1.0f32 / f32_sqrt(var * inv_t + eps);
        let scale = (1.0f32 + gamma[c]) * inv_std;
        let shift = beta[c];
        for t in 0..seq_len {
            dst_c[t] = (src_c[t] - mean) * scale + shift;
        }
    }
    Ok(())
}

/// Streams depthwise `ConvTranspose1d(channels, k=3, stride=2, padding=1, output_padding=1, groups=channels)`
/// where GGUF `pool.weight` has `dims = (channels, 3)` (`[k][ch]`).
fn depthwise_upsample_2x_streamed<R: ByteReader>(
    reader: &mut R,
    pool_w: &KokoroTensorSlice,
    pool_b: &KokoroTensorSlice,
    src: &[f32],
    channels: usize,
    seq_len: usize,
    dst: &mut [f32],
    row_buf: &mut [f32],
) -> Result<(), KokoroError> {
    let out_len = seq_len * 2;
    if channels == 0
        || channels > KOKORO_DECODE_IN_CH
        || src.len() < channels * seq_len
        || dst.len() < channels * out_len
        || row_buf.len() < channels * 3
    {
        return Err(KokoroError::InvalidArgument);
    }
    let mut b_buf = [0.0f32; KOKORO_DECODE_IN_CH];
    read_tensor_floats(reader, pool_b, 0, &mut b_buf[..channels])?;
    read_tensor_floats(reader, pool_w, 0, &mut row_buf[..channels * 3])?;

    for c in 0..channels {
        let src_c = &src[c * seq_len..(c + 1) * seq_len];
        let dst_c = &mut dst[c * out_len..(c + 1) * out_len];
        dst_c.fill(b_buf[c]);
        let w0 = row_buf[c];
        let w1 = row_buf[channels + c];
        let w2 = row_buf[2 * channels + c];
        for t in 0..seq_len {
            let base = t as isize * 2 - 1;
            let x_val = src_c[t];
            for (k, wk) in [(0isize, w0), (1, w1), (2, w2)] {
                let out_t = base + k;
                if out_t >= 0 && (out_t as usize) < out_len {
                    dst_c[out_t as usize] += x_val * wk;
                }
            }
        }
    }
    Ok(())
}

/// Runs one streamed `AdainResBlk1d` block (with optional 2x upsample `pool` + `conv1x1` shortcut).
fn adain_resblk1d_streamed<R: ByteReader>(
    reader: &mut R,
    blk: &KokoroStreamedAdainResBlk1d,
    src: &[f32],
    in_ch: usize,
    out_ch: usize,
    seq_len: usize,
    upsample: bool,
    style: &[f32],
    dst: &mut [f32],
    work_a: &mut [f32],
    work_b: &mut [f32],
    row_buf: &mut [f32],
) -> Result<usize, KokoroError> {
    let has_shortcut = (in_ch != out_ch) || upsample;
    if !blk.is_complete_with_shortcut(upsample, has_shortcut) {
        return Err(KokoroError::MissingTensor);
    }
    let out_len = if upsample { seq_len * 2 } else { seq_len };
    adain1d_channels_first_streamed(reader, &blk.norm1, src, in_ch, seq_len, style, 1e-5, work_a)?;
    for v in work_a[..in_ch * seq_len].iter_mut() {
        *v = leaky_relu_f32(*v, 0.2);
    }
    if upsample {
        depthwise_upsample_2x_streamed(
            reader,
            &blk.pool_w,
            &blk.pool_b,
            &work_a[..in_ch * seq_len],
            in_ch,
            seq_len,
            work_b,
            row_buf,
        )?;
        conv1d_streamed(
            reader,
            &blk.conv1_w,
            Some(&blk.conv1_b),
            &work_b[..in_ch * out_len],
            in_ch,
            out_ch,
            out_len,
            3,
            work_a,
            row_buf,
        )?;
    } else {
        conv1d_streamed(
            reader,
            &blk.conv1_w,
            Some(&blk.conv1_b),
            &work_a[..in_ch * seq_len],
            in_ch,
            out_ch,
            out_len,
            3,
            work_b,
            row_buf,
        )?;
        work_a[..out_ch * out_len].copy_from_slice(&work_b[..out_ch * out_len]);
    }
    adain1d_channels_first_streamed(
        reader, &blk.norm2, work_a, out_ch, out_len, style, 1e-5, work_b,
    )?;
    for v in work_b[..out_ch * out_len].iter_mut() {
        *v = leaky_relu_f32(*v, 0.2);
    }
    conv1d_streamed(
        reader,
        &blk.conv2_w,
        Some(&blk.conv2_b),
        &work_b[..out_ch * out_len],
        out_ch,
        out_ch,
        out_len,
        3,
        dst,
        row_buf,
    )?;

    if has_shortcut {
        if upsample {
            // Shortcut: nearest-neighbor 2x upsample + 1x1 conv (no bias).
            for c in 0..in_ch {
                let s_c = &src[c * seq_len..(c + 1) * seq_len];
                let u_c = &mut work_a[c * out_len..(c + 1) * out_len];
                for t in 0..seq_len {
                    u_c[2 * t] = s_c[t];
                    u_c[2 * t + 1] = s_c[t];
                }
            }
            conv1d_streamed(
                reader,
                &blk.conv1x1_w,
                None,
                &work_a[..in_ch * out_len],
                in_ch,
                out_ch,
                out_len,
                1,
                work_b,
                row_buf,
            )?;
        } else {
            conv1d_streamed(
                reader,
                &blk.conv1x1_w,
                None,
                &src[..in_ch * seq_len],
                in_ch,
                out_ch,
                out_len,
                1,
                work_b,
                row_buf,
            )?;
        }
        for i in 0..out_ch * out_len {
            dst[i] += work_b[i];
        }
    } else {
        for i in 0..out_ch * out_len {
            dst[i] += src[i];
        }
    }
    Ok(out_len)
}

/// Minimum scratch length (in `f32` elements) needed by `predict_kokoro_f0_n`.
#[inline]
pub const fn predict_kokoro_f0_n_scratch_len(total_frames: usize) -> usize {
    5 * KOKORO_ACOUSTIC_DIM * (2 * total_frames) + KOKORO_ACOUSTIC_DIM * 3
}

/// Runs `a.gen.pred.shared` BiLSTM + `F0.{0,1,2}` + `F0_proj` and `N.{0,1,2}` + `N_proj`
/// over aligned `[total_frames, 512]` features, writing `[2 * total_frames]` F0 and N curves.
pub fn predict_kokoro_f0_n<R: ByteReader>(
    reader: &mut R,
    dec_spec: &KokoroDecoderSpec,
    seq_len_for_style: usize,
    aligned_d: &[f32],
    total_frames: usize,
    f0_out: &mut [f32],
    n_out: &mut [f32],
    scratch: &mut [f32],
) -> Result<usize, KokoroError> {
    if total_frames == 0 {
        return Ok(0);
    }
    let out_frames = 2 * total_frames;
    if aligned_d.len() < total_frames * KOKORO_ACOUSTIC_DIM
        || f0_out.len() < out_frames
        || n_out.len() < out_frames
        || scratch.len() < predict_kokoro_f0_n_scratch_len(total_frames)
    {
        return Err(KokoroError::InvalidArgument);
    }
    if !dec_spec.default_voice_style.present
        || !dec_spec.pred_shared_lstm.is_complete()
        || !dec_spec.pred_f0_proj_w.present
        || !dec_spec.pred_f0_proj_b.present
        || !dec_spec.pred_n_proj_w.present
        || !dec_spec.pred_n_proj_b.present
        || !dec_spec.pred_f0_blocks[0].is_complete(false)
        || !dec_spec.pred_f0_blocks[1].is_complete(true)
        || !dec_spec.pred_f0_blocks[2].is_complete(false)
        || !dec_spec.pred_n_blocks[0].is_complete(false)
        || !dec_spec.pred_n_blocks[1].is_complete(true)
        || !dec_spec.pred_n_blocks[2].is_complete(false)
    {
        return Err(KokoroError::MissingTensor);
    }

    let style_row = seq_len_for_style.saturating_sub(1).min(509);
    let mut style = [0.0f32; KOKORO_STYLE_DIM];
    read_tensor_floats(
        reader,
        &dec_spec.default_voice_style,
        (style_row * KOKORO_STYLE_DIM) as u64,
        &mut style,
    )?;
    let s_prosody = &style[KOKORO_PROSODY_STYLE_DIM..KOKORO_STYLE_DIM];

    let plane = KOKORO_ACOUSTIC_DIM * out_frames;
    let (buf_shared_in, rest) = scratch.split_at_mut(plane);
    let (buf_x, rest) = rest.split_at_mut(plane);
    let (buf_y, rest) = rest.split_at_mut(plane);
    let (work_a, rest) = rest.split_at_mut(plane);
    let (work_b, row_buf) = rest.split_at_mut(plane);

    // 1. `a.gen.pred.shared` BiLSTM over `[aligned_d[f], s_prosody]` (`total_frames * 640`).
    for f in 0..total_frames {
        let dst = &mut buf_shared_in[f * KOKORO_PRED_LSTM_IN..(f + 1) * KOKORO_PRED_LSTM_IN];
        dst[..KOKORO_ACOUSTIC_DIM]
            .copy_from_slice(&aligned_d[f * KOKORO_ACOUSTIC_DIM..(f + 1) * KOKORO_ACOUSTIC_DIM]);
        dst[KOKORO_ACOUSTIC_DIM..].copy_from_slice(s_prosody);
    }
    bilstm_layer_streamed(
        reader,
        &dec_spec.pred_shared_lstm,
        &buf_shared_in[..total_frames * KOKORO_PRED_LSTM_IN],
        total_frames,
        KOKORO_PRED_LSTM_IN,
        KOKORO_PRED_LSTM_HIDDEN,
        &mut buf_x[..total_frames * KOKORO_ACOUSTIC_DIM],
    )?;

    // Transpose [total_frames, 512] -> channels-first [512, total_frames] in `buf_shared_in`.
    for f in 0..total_frames {
        for c in 0..KOKORO_ACOUSTIC_DIM {
            buf_shared_in[c * total_frames + f] = buf_x[f * KOKORO_ACOUSTIC_DIM + c];
        }
    }

    // 2. Run F0 and N branches (`[512, total_frames]` -> `[256, 2 * total_frames]` -> `[1, 2 * total_frames]`).
    for (is_f0, blocks, proj_w, proj_b) in [
        (
            true,
            &dec_spec.pred_f0_blocks,
            &dec_spec.pred_f0_proj_w,
            &dec_spec.pred_f0_proj_b,
        ),
        (
            false,
            &dec_spec.pred_n_blocks,
            &dec_spec.pred_n_proj_w,
            &dec_spec.pred_n_proj_b,
        ),
    ] {
        adain_resblk1d_streamed(
            reader,
            &blocks[0],
            &buf_shared_in[..KOKORO_ACOUSTIC_DIM * total_frames],
            512,
            512,
            total_frames,
            false,
            s_prosody,
            buf_x,
            work_a,
            work_b,
            row_buf,
        )?;
        let up_len = adain_resblk1d_streamed(
            reader,
            &blocks[1],
            &buf_x[..512 * total_frames],
            512,
            256,
            total_frames,
            true,
            s_prosody,
            buf_y,
            work_a,
            work_b,
            row_buf,
        )?;
        adain_resblk1d_streamed(
            reader,
            &blocks[2],
            &buf_y[..256 * up_len],
            256,
            256,
            up_len,
            false,
            s_prosody,
            buf_x,
            work_a,
            work_b,
            row_buf,
        )?;
        let out_dst = if is_f0 {
            &mut f0_out[..up_len]
        } else {
            &mut n_out[..up_len]
        };
        conv1d_streamed(
            reader,
            proj_w,
            Some(proj_b),
            &buf_x[..256 * up_len],
            256,
            1,
            up_len,
            1,
            out_dst,
            row_buf,
        )?;
    }

    Ok(out_frames)
}

/// Streams a 1-channel stride-2 `Conv1d(1 -> 1, k=3, stride=2, pad=1)` downsampler
/// (`a.gen.dec.F0_conv`, `a.gen.dec.N_conv`) from `[2 * total_frames]` to `[total_frames]`.
fn conv1d_stride2_1ch_streamed<R: ByteReader>(
    reader: &mut R,
    weight: &KokoroTensorSlice,
    bias: &KokoroTensorSlice,
    src: &[f32],
    total_frames: usize,
    dst: &mut [f32],
) -> Result<(), KokoroError> {
    let in_len = 2 * total_frames;
    if src.len() < in_len || dst.len() < total_frames {
        return Err(KokoroError::InvalidArgument);
    }
    let mut w = [0.0f32; 3];
    let mut b = [0.0f32; 1];
    read_tensor_floats(reader, weight, 0, &mut w)?;
    read_tensor_floats(reader, bias, 0, &mut b)?;
    for t in 0..total_frames {
        let center = (2 * t) as isize;
        let mut acc = b[0];
        for (k, &wk) in w.iter().enumerate() {
            let idx = center + (k as isize) - 1;
            if idx >= 0 && (idx as usize) < in_len {
                acc += wk * src[idx as usize];
            }
        }
        dst[t] = acc;
    }
    Ok(())
}

/// Runs Kokoro-82M `a.gen.text.*` (`TextEncoder`: embedding -> 3x(Conv1d(k=5) + LayerNorm + LeakyReLU(0.2)) -> BiLSTM(512 -> 512)).
///
/// Writes `[seq_len, 512]` time-major features into `out` and returns `seq_len`.
pub fn encode_kokoro_text_encoder<R: ByteReader>(
    reader: &mut R,
    dec_spec: &KokoroDecoderSpec,
    tokens: &[u32],
    out: &mut [f32],
) -> Result<usize, KokoroError> {
    let seq_len = tokens.len().min(KOKORO_MAX_SEQ_LEN);
    if seq_len == 0 {
        return Ok(0);
    }
    if out.len() < seq_len * KOKORO_ACOUSTIC_DIM {
        return Err(KokoroError::InvalidArgument);
    }
    if !dec_spec.text_embedding_w.present
        || !dec_spec.text_lstm.is_complete()
        || dec_spec.text_cnn.iter().any(|c| !c.is_complete())
    {
        return Err(KokoroError::MissingTensor);
    }

    let mut ch_a = [0.0f32; KOKORO_ACOUSTIC_DIM * KOKORO_MAX_SEQ_LEN];
    let mut ch_b = [0.0f32; KOKORO_ACOUSTIC_DIM * KOKORO_MAX_SEQ_LEN];
    let mut tok_emb = [0.0f32; KOKORO_ACOUSTIC_DIM];
    let vocab_size = dec_spec.text_embedding_w.dims[1] as usize;
    for t in 0..seq_len {
        let tid = tokens[t] as usize;
        if tid >= vocab_size {
            return Err(KokoroError::InvalidArgument);
        }
        read_tensor_floats(
            reader,
            &dec_spec.text_embedding_w,
            (tid * KOKORO_ACOUSTIC_DIM) as u64,
            &mut tok_emb,
        )?;
        for c in 0..KOKORO_ACOUSTIC_DIM {
            ch_a[c * seq_len + t] = tok_emb[c];
        }
    }

    let mut row_buf = [0.0f32; KOKORO_ACOUSTIC_DIM * 5];
    let mut gamma = [0.0f32; KOKORO_ACOUSTIC_DIM];
    let mut beta = [0.0f32; KOKORO_ACOUSTIC_DIM];
    for cnn in &dec_spec.text_cnn {
        conv1d_streamed(
            reader,
            &cnn.conv_w,
            Some(&cnn.conv_b),
            &ch_a[..KOKORO_ACOUSTIC_DIM * seq_len],
            KOKORO_ACOUSTIC_DIM,
            KOKORO_ACOUSTIC_DIM,
            seq_len,
            5,
            &mut ch_b[..KOKORO_ACOUSTIC_DIM * seq_len],
            &mut row_buf,
        )?;
        read_tensor_floats(reader, &cnn.norm_gamma, 0, &mut gamma)?;
        read_tensor_floats(reader, &cnn.norm_beta, 0, &mut beta)?;
        for t in 0..seq_len {
            let mut mean = 0.0f32;
            for c in 0..KOKORO_ACOUSTIC_DIM {
                mean += ch_b[c * seq_len + t];
            }
            mean /= KOKORO_ACOUSTIC_DIM as f32;
            let mut var = 0.0f32;
            for c in 0..KOKORO_ACOUSTIC_DIM {
                let d = ch_b[c * seq_len + t] - mean;
                var += d * d;
            }
            let inv_std = 1.0f32 / f32_sqrt(var / (KOKORO_ACOUSTIC_DIM as f32) + 1e-5);
            for c in 0..KOKORO_ACOUSTIC_DIM {
                let norm = (ch_b[c * seq_len + t] - mean) * inv_std * gamma[c] + beta[c];
                ch_a[c * seq_len + t] = leaky_relu_f32(norm, 0.2);
            }
        }
    }

    // Transpose channels-first [512, seq_len] -> time-major [seq_len, 512] in `ch_b`.
    for t in 0..seq_len {
        for c in 0..KOKORO_ACOUSTIC_DIM {
            ch_b[t * KOKORO_ACOUSTIC_DIM + c] = ch_a[c * seq_len + t];
        }
    }
    bilstm_layer_streamed(
        reader,
        &dec_spec.text_lstm,
        &ch_b[..seq_len * KOKORO_ACOUSTIC_DIM],
        seq_len,
        KOKORO_ACOUSTIC_DIM,
        KOKORO_PRED_LSTM_HIDDEN,
        &mut out[..seq_len * KOKORO_ACOUSTIC_DIM],
    )?;
    Ok(seq_len)
}

/// Minimum scratch length (in `f32` elements) needed by `decode_kokoro_acoustic_features`.
#[inline]
pub const fn decode_kokoro_acoustic_features_scratch_len(total_frames: usize) -> usize {
    let plane = KOKORO_DECODE_IN_CH * (2 * total_frames);
    5 * plane + (KOKORO_ASR_RES_CH + 2) * total_frames + KOKORO_DECODE_IN_CH * 3
}

/// Runs Kokoro-82M `a.gen.dec` (`F0_conv`, `N_conv`, `asr_res`, `encode`, `decode.0..3`)
/// over aligned `text_encoder` features `[total_frames, 512]` and `[2 * total_frames]` `f0`/`n`
/// curves, writing channels-first `[512, 2 * total_frames]` features into `out_features`.
pub fn decode_kokoro_acoustic_features<R: ByteReader>(
    reader: &mut R,
    dec_spec: &KokoroDecoderSpec,
    seq_len_for_style: usize,
    aligned_asr: &[f32],
    f0: &[f32],
    n: &[f32],
    total_frames: usize,
    out_features: &mut [f32],
    scratch: &mut [f32],
) -> Result<usize, KokoroError> {
    if total_frames == 0 {
        return Ok(0);
    }
    let out_frames = 2 * total_frames;
    if aligned_asr.len() < total_frames * KOKORO_ACOUSTIC_DIM
        || f0.len() < out_frames
        || n.len() < out_frames
        || out_features.len() < KOKORO_ACOUSTIC_DIM * out_frames
        || scratch.len() < decode_kokoro_acoustic_features_scratch_len(total_frames)
    {
        return Err(KokoroError::InvalidArgument);
    }
    if !dec_spec.default_voice_style.present
        || !dec_spec.dec_f0_conv_w.present
        || !dec_spec.dec_f0_conv_b.present
        || !dec_spec.dec_n_conv_w.present
        || !dec_spec.dec_n_conv_b.present
        || !dec_spec.dec_asr_res_w.present
        || !dec_spec.dec_asr_res_b.present
        || !dec_spec.dec_encode.is_complete_with_shortcut(false, true)
        || !dec_spec.dec_decode[0].is_complete_with_shortcut(false, true)
        || !dec_spec.dec_decode[1].is_complete_with_shortcut(false, true)
        || !dec_spec.dec_decode[2].is_complete_with_shortcut(false, true)
        || !dec_spec.dec_decode[3].is_complete_with_shortcut(true, true)
    {
        return Err(KokoroError::MissingTensor);
    }

    // Acoustic style is `style[0..128]`.
    let style_row = seq_len_for_style.saturating_sub(1).min(509);
    let mut style = [0.0f32; KOKORO_STYLE_DIM];
    read_tensor_floats(
        reader,
        &dec_spec.default_voice_style,
        (style_row * KOKORO_STYLE_DIM) as u64,
        &mut style,
    )?;
    let s_acoustic = &style[..KOKORO_PROSODY_STYLE_DIM];

    let plane = KOKORO_DECODE_IN_CH * out_frames;
    let (buf_in, rest) = scratch.split_at_mut(plane);
    let (buf_x, rest) = rest.split_at_mut(plane);
    let (buf_y, rest) = rest.split_at_mut(plane);
    let (work_a, rest) = rest.split_at_mut(plane);
    let (work_b, rest) = rest.split_at_mut(plane);
    let (asr_res, rest) = rest.split_at_mut(KOKORO_ASR_RES_CH * total_frames);
    let (f0_down, rest) = rest.split_at_mut(total_frames);
    let (n_down, row_buf) = rest.split_at_mut(total_frames);

    // 1. Downsample F0 and N curves [2 * total_frames] -> [total_frames].
    conv1d_stride2_1ch_streamed(
        reader,
        &dec_spec.dec_f0_conv_w,
        &dec_spec.dec_f0_conv_b,
        f0,
        total_frames,
        f0_down,
    )?;
    conv1d_stride2_1ch_streamed(
        reader,
        &dec_spec.dec_n_conv_w,
        &dec_spec.dec_n_conv_b,
        n,
        total_frames,
        n_down,
    )?;

    // 2. Transpose `aligned_asr` [total_frames, 512] -> channels-first [512, total_frames] in `buf_in`.
    for f in 0..total_frames {
        for c in 0..KOKORO_ACOUSTIC_DIM {
            buf_in[c * total_frames + f] = aligned_asr[f * KOKORO_ACOUSTIC_DIM + c];
        }
    }
    conv1d_streamed(
        reader,
        &dec_spec.dec_asr_res_w,
        Some(&dec_spec.dec_asr_res_b),
        &buf_in[..KOKORO_ACOUSTIC_DIM * total_frames],
        KOKORO_ACOUSTIC_DIM,
        KOKORO_ASR_RES_CH,
        total_frames,
        1,
        asr_res,
        row_buf,
    )?;

    // 3. `a.gen.dec.encode`: [512 asr, 1 f0_down, 1 n_down] (514) -> [1024, total_frames].
    buf_in[KOKORO_ACOUSTIC_DIM * total_frames..(KOKORO_ACOUSTIC_DIM + 1) * total_frames]
        .copy_from_slice(f0_down);
    buf_in[(KOKORO_ACOUSTIC_DIM + 1) * total_frames..(KOKORO_ACOUSTIC_DIM + 2) * total_frames]
        .copy_from_slice(n_down);
    adain_resblk1d_streamed(
        reader,
        &dec_spec.dec_encode,
        &buf_in[..KOKORO_ENC_IN_CH * total_frames],
        KOKORO_ENC_IN_CH,
        KOKORO_DECODE_HIDDEN_CH,
        total_frames,
        false,
        s_acoustic,
        buf_x,
        work_a,
        work_b,
        row_buf,
    )?;

    // 4. `a.gen.dec.decode.{0,1,2,3}`: concat [x (1024), asr_res (64), f0_down (1), n_down (1)] = 1090.
    for (idx, blk) in dec_spec.dec_decode.iter().enumerate() {
        let upsample = idx == 3;
        let out_ch = if upsample {
            KOKORO_ACOUSTIC_DIM
        } else {
            KOKORO_DECODE_HIDDEN_CH
        };
        buf_in[..KOKORO_DECODE_HIDDEN_CH * total_frames]
            .copy_from_slice(&buf_x[..KOKORO_DECODE_HIDDEN_CH * total_frames]);
        let off1 = KOKORO_DECODE_HIDDEN_CH * total_frames;
        let off2 = off1 + KOKORO_ASR_RES_CH * total_frames;
        let off3 = off2 + total_frames;
        buf_in[off1..off2].copy_from_slice(asr_res);
        buf_in[off2..off3].copy_from_slice(f0_down);
        buf_in[off3..off3 + total_frames].copy_from_slice(n_down);

        let out_len = adain_resblk1d_streamed(
            reader,
            blk,
            &buf_in[..KOKORO_DECODE_IN_CH * total_frames],
            KOKORO_DECODE_IN_CH,
            out_ch,
            total_frames,
            upsample,
            s_acoustic,
            buf_y,
            work_a,
            work_b,
            row_buf,
        )?;
        if upsample {
            out_features[..out_ch * out_len].copy_from_slice(&buf_y[..out_ch * out_len]);
        } else {
            buf_x[..out_ch * out_len].copy_from_slice(&buf_y[..out_ch * out_len]);
        }
    }

    Ok(out_frames)
}

/// Pure `#![no_std]` `atan2(y, x)` approximation for STFT phase extraction.
#[inline]
fn f32_atan2(y: f32, x: f32) -> f32 {
    let pi = core::f32::consts::PI;
    let half_pi = core::f32::consts::FRAC_PI_2;
    if x == 0.0 {
        if y > 0.0 {
            return half_pi;
        } else if y < 0.0 {
            return -half_pi;
        } else {
            return 0.0;
        }
    }
    let abs_y = if y < 0.0 { -y } else { y };
    let abs_x = if x < 0.0 { -x } else { x };
    let z = if abs_x >= abs_y {
        abs_y / abs_x
    } else {
        abs_x / abs_y
    };
    let z2 = z * z;
    // Minimax rational approximation on [0, 1].
    let mut a =
        z * (0.9998660 - z2 * (0.3302995 - z2 * (0.1801410 - z2 * (0.0851330 - z2 * 0.0208351))));
    if abs_y > abs_x {
        a = half_pi - a;
    }
    if x < 0.0 {
        a = pi - a;
    }
    if y < 0.0 {
        -a
    } else {
        a
    }
}

/// Streams a `ConvTranspose1d(in_ch -> out_ch, k, stride, pad)` where GGML `dims = (k, out_ch, in_ch)`.
fn conv_transpose1d_streamed<R: ByteReader>(
    reader: &mut R,
    weight: &KokoroTensorSlice,
    bias: &KokoroTensorSlice,
    src: &[f32],
    in_ch: usize,
    out_ch: usize,
    seq_len: usize,
    kernel_size: usize,
    stride: usize,
    pad: usize,
    dst: &mut [f32],
    row_buf: &mut [f32],
) -> Result<usize, KokoroError> {
    let out_len = seq_len * stride;
    let slice_len = out_ch * kernel_size;
    if kernel_size == 0
        || stride == 0
        || out_ch > KOKORO_DECODE_IN_CH
        || src.len() < in_ch * seq_len
        || dst.len() < out_ch * out_len
        || row_buf.len() < slice_len
    {
        return Err(KokoroError::InvalidArgument);
    }

    let mut b_buf = [0.0f32; KOKORO_DECODE_IN_CH];
    read_tensor_floats(reader, bias, 0, &mut b_buf[..out_ch])?;
    for oc in 0..out_ch {
        dst[oc * out_len..(oc + 1) * out_len].fill(b_buf[oc]);
    }

    let w_ic = &mut row_buf[..slice_len];
    for ic in 0..in_ch {
        read_tensor_floats(reader, weight, (ic * slice_len) as u64, w_ic)?;
        let src_ic = &src[ic * seq_len..(ic + 1) * seq_len];
        for t in 0..seq_len {
            let x_val = src_ic[t];
            let base = (t * stride) as isize - (pad as isize);
            for oc in 0..out_ch {
                let dst_oc = &mut dst[oc * out_len..(oc + 1) * out_len];
                let k_w = &w_ic[oc * kernel_size..(oc + 1) * kernel_size];
                for k in 0..kernel_size {
                    let out_t = base + k as isize;
                    if out_t >= 0 && (out_t as usize) < out_len {
                        dst_oc[out_t as usize] += x_val * k_w[k];
                    }
                }
            }
        }
    }
    Ok(out_len)
}

/// Streams a 1D convolution with configurable `stride`, `dilation`, and `pad`.
fn conv1d_strided_dilated_streamed<R: ByteReader>(
    reader: &mut R,
    weight: &KokoroTensorSlice,
    bias: &KokoroTensorSlice,
    src: &[f32],
    in_ch: usize,
    out_ch: usize,
    seq_len: usize,
    kernel_size: usize,
    stride: usize,
    dilation: usize,
    pad: usize,
    dst: &mut [f32],
    row_buf: &mut [f32],
) -> Result<usize, KokoroError> {
    let eff_k = dilation * (kernel_size - 1) + 1;
    let out_len = (seq_len + 2 * pad - eff_k) / stride + 1;
    let filter_len = in_ch * kernel_size;
    if kernel_size == 0
        || stride == 0
        || out_ch > KOKORO_DECODE_IN_CH
        || src.len() < in_ch * seq_len
        || dst.len() < out_ch * out_len
        || row_buf.len() < filter_len
    {
        return Err(KokoroError::InvalidArgument);
    }

    let mut b_buf = [0.0f32; KOKORO_DECODE_IN_CH];
    read_tensor_floats(reader, bias, 0, &mut b_buf[..out_ch])?;
    for oc in 0..out_ch {
        dst[oc * out_len..(oc + 1) * out_len].fill(b_buf[oc]);
    }

    let w_row = &mut row_buf[..filter_len];
    for oc in 0..out_ch {
        read_tensor_floats(reader, weight, (oc * filter_len) as u64, w_row)?;
        let dst_oc = &mut dst[oc * out_len..(oc + 1) * out_len];
        for ic in 0..in_ch {
            let src_ic = &src[ic * seq_len..(ic + 1) * seq_len];
            let k_ic = &w_row[ic * kernel_size..(ic + 1) * kernel_size];
            for t in 0..out_len {
                let base = (t * stride) as isize - (pad as isize);
                let mut acc = 0.0f32;
                for k in 0..kernel_size {
                    let src_t = base + (k * dilation) as isize;
                    if src_t >= 0 && (src_t as usize) < seq_len {
                        acc += k_ic[k] * src_ic[src_t as usize];
                    }
                }
                dst_oc[t] += acc;
            }
        }
    }
    Ok(out_len)
}

/// Applies Snake1d activation (`x + (1 / alpha) * sin^2(alpha * x)`) in-place.
fn snake1d_streamed<R: ByteReader>(
    reader: &mut R,
    alpha_slice: &KokoroTensorSlice,
    x: &mut [f32],
    channels: usize,
    seq_len: usize,
) -> Result<(), KokoroError> {
    if channels > KOKORO_ACOUSTIC_DIM || x.len() < channels * seq_len {
        return Err(KokoroError::InvalidArgument);
    }
    let mut alpha = [0.0f32; KOKORO_ACOUSTIC_DIM];
    read_tensor_floats(reader, alpha_slice, 0, &mut alpha[..channels])?;
    for c in 0..channels {
        let a = if alpha[c].abs() < 1e-6 {
            1e-6
        } else {
            alpha[c]
        };
        let inv_a = 1.0f32 / a;
        let ch_slice = &mut x[c * seq_len..(c + 1) * seq_len];
        for v in ch_slice.iter_mut() {
            let s = f32_sin(a * *v);
            *v += inv_a * s * s;
        }
    }
    Ok(())
}

/// Runs one iSTFTNet `AdaINResBlock1` (`3` dilations `[1, 3, 5]`) in-place over `[ch, seq_len]`.
fn generator_resblock_streamed<R: ByteReader>(
    reader: &mut R,
    blk: &KokoroStreamedGeneratorResBlock,
    x: &mut [f32],
    channels: usize,
    seq_len: usize,
    kernel_size: usize,
    style: &[f32],
    work_a: &mut [f32],
    work_b: &mut [f32],
    row_buf: &mut [f32],
) -> Result<(), KokoroError> {
    if !blk.is_complete() {
        return Err(KokoroError::MissingTensor);
    }
    let ct = channels * seq_len;
    let dilations = [1usize, 3, 5];
    for (d, &dil) in dilations.iter().enumerate() {
        let pad1 = (kernel_size - 1) * dil / 2;
        let pad2 = (kernel_size - 1) / 2;
        adain1d_channels_first_streamed(
            reader,
            &blk.adain1[d],
            x,
            channels,
            seq_len,
            style,
            1e-5,
            work_a,
        )?;
        snake1d_streamed(reader, &blk.alpha1[d], &mut work_a[..ct], channels, seq_len)?;
        conv1d_strided_dilated_streamed(
            reader,
            &blk.convs1_w[d],
            &blk.convs1_b[d],
            &work_a[..ct],
            channels,
            channels,
            seq_len,
            kernel_size,
            1,
            dil,
            pad1,
            work_b,
            row_buf,
        )?;
        adain1d_channels_first_streamed(
            reader,
            &blk.adain2[d],
            &work_b[..ct],
            channels,
            seq_len,
            style,
            1e-5,
            work_a,
        )?;
        snake1d_streamed(reader, &blk.alpha2[d], &mut work_a[..ct], channels, seq_len)?;
        conv1d_strided_dilated_streamed(
            reader,
            &blk.convs2_w[d],
            &blk.convs2_b[d],
            &work_a[..ct],
            channels,
            channels,
            seq_len,
            kernel_size,
            1,
            1,
            pad2,
            work_b,
            row_buf,
        )?;
        for i in 0..ct {
            x[i] += work_b[i];
        }
    }
    Ok(())
}

/// Computes Kokoro's 9-harmonic `m_source` excitation + 20-point STFT (`[22, 60 * out_frames]`).
fn source_module_stft<R: ByteReader>(
    reader: &mut R,
    m_source_w: &KokoroTensorSlice,
    m_source_b: &KokoroTensorSlice,
    f0: &[f32],
    out_frames: usize,
    har_out: &mut [f32],
    pcm_scratch: &mut [f32],
) -> Result<usize, KokoroError> {
    let t_stft = out_frames * 60;
    let t_samples = out_frames * 300;
    if f0.len() < out_frames
        || har_out.len() < KOKORO_CONV_POST_OUT_CH * t_stft
        || pcm_scratch.len() < t_samples + KOKORO_ISTFT_N_FFT
    {
        return Err(KokoroError::InvalidArgument);
    }
    let mut w = [0.0f32; 9];
    let mut b = [0.0f32; 1];
    read_tensor_floats(reader, m_source_w, 0, &mut w)?;
    read_tensor_floats(reader, m_source_b, 0, &mut b)?;

    let mut rad_acc = [0.0f32; 9];
    let tau = 2.0f32 * core::f32::consts::PI;
    let pad = KOKORO_ISTFT_N_FFT / 2;
    pcm_scratch[..t_samples + KOKORO_ISTFT_N_FFT].fill(0.0f32);

    for s in 0..t_samples {
        let f0_val = f0[s / 300];
        let uv = if f0_val > 10.0 { 1.0f32 } else { 0.0f32 };
        let mut acc = b[0];
        for (h, &wh) in w.iter().enumerate() {
            let freq = f0_val * ((h + 1) as f32) / 24000.0f32;
            rad_acc[h] = (rad_acc[h] + freq) % 1.0f32;
            let sine = f32_sin(rad_acc[h] * tau) * 0.1f32 * uv;
            acc += wh * sine;
        }
        pcm_scratch[pad + s] = f32_tanh(acc);
    }

    let mut win = [0.0f32; KOKORO_ISTFT_N_FFT];
    hann_window_20(&mut win);
    let inv_n = 1.0f32 / (KOKORO_ISTFT_N_FFT as f32);

    for f in 0..t_stft {
        let start = f * KOKORO_ISTFT_HOP;
        for k in 0..KOKORO_ISTFT_FREQS {
            let mut re = 0.0f32;
            let mut im = 0.0f32;
            for n in 0..KOKORO_ISTFT_N_FFT {
                let xw = pcm_scratch[start + n] * win[n];
                let angle = tau * (k as f32) * (n as f32) * inv_n;
                re += xw * f32_cos(angle);
                im -= xw * f32_sin(angle);
            }
            har_out[k * t_stft + f] = f32_sqrt(re * re + im * im + 1e-9f32);
            har_out[(KOKORO_ISTFT_FREQS + k) * t_stft + f] = f32_atan2(im, re);
        }
    }
    Ok(t_stft)
}

/// Minimum scratch length (in `f32` elements) needed by `generate_kokoro_waveform`.
#[inline]
pub const fn generate_kokoro_waveform_scratch_len(total_frames: usize) -> usize {
    let out_frames = 2 * total_frames;
    let t_stft = out_frames * 60;
    let t_samples = out_frames * 300;
    let plane_128 = 128 * t_stft;
    let plane_256 = 256 * (out_frames * 10);
    let max_plane = if plane_128 > plane_256 {
        plane_128
    } else {
        plane_256
    };
    // har_spec + x_cur + x_sum + x_src + work_a + work_b + pcm_pad + row_buf
    KOKORO_CONV_POST_OUT_CH * t_stft + 5 * max_plane + (t_samples + KOKORO_ISTFT_N_FFT) + 5120
}

/// Runs the Kokoro-82M iSTFTNet `generator` (`m_source` -> `ups.0/1` -> `noise_convs/res` ->
/// `resblocks.0..5` -> `conv_post` -> `iSTFT`) over `[512, 2 * total_frames]` acoustic features
/// and `[2 * total_frames]` F0, writing 24 kHz PCM16 samples into `pcm_out`.
pub fn generate_kokoro_waveform<R: ByteReader>(
    reader: &mut R,
    dec_spec: &KokoroDecoderSpec,
    seq_len_for_style: usize,
    dec_features: &[f32],
    f0: &[f32],
    total_frames: usize,
    pcm_out: &mut [i16],
    scratch: &mut [f32],
) -> Result<usize, KokoroError> {
    let out_frames = 2 * total_frames;
    let t_stft = out_frames * 60;
    let t_samples = out_frames * 300;
    if total_frames == 0
        || dec_features.len() < KOKORO_ACOUSTIC_DIM * out_frames
        || f0.len() < out_frames
        || pcm_out.len() < t_samples
        || scratch.len() < generate_kokoro_waveform_scratch_len(total_frames)
    {
        return Err(KokoroError::InvalidArgument);
    }
    if !dec_spec.default_voice_style.present
        || !dec_spec.gen_m_source_w.present
        || !dec_spec.gen_m_source_b.present
        || !dec_spec.gen_ups_w[0].present
        || !dec_spec.gen_ups_b[0].present
        || !dec_spec.gen_ups_w[1].present
        || !dec_spec.gen_ups_b[1].present
        || !dec_spec.gen_noise_convs_w[0].present
        || !dec_spec.gen_noise_convs_b[0].present
        || !dec_spec.gen_noise_convs_w[1].present
        || !dec_spec.gen_noise_convs_b[1].present
        || dec_spec.gen_noise_res.iter().any(|r| !r.is_complete())
        || dec_spec.gen_resblocks.iter().any(|r| !r.is_complete())
        || !dec_spec.conv_post_w.present
        || !dec_spec.conv_post_b.present
    {
        return Err(KokoroError::MissingTensor);
    }

    let style_row = seq_len_for_style.saturating_sub(1).min(509);
    let mut style = [0.0f32; KOKORO_STYLE_DIM];
    read_tensor_floats(
        reader,
        &dec_spec.default_voice_style,
        (style_row * KOKORO_STYLE_DIM) as u64,
        &mut style,
    )?;
    let s_acoustic = &style[..KOKORO_PROSODY_STYLE_DIM];

    let plane_128 = 128 * t_stft;
    let plane_256 = 256 * (out_frames * 10);
    let max_plane = if plane_128 > plane_256 {
        plane_128
    } else {
        plane_256
    };

    let (har_spec, rest) = scratch.split_at_mut(KOKORO_CONV_POST_OUT_CH * t_stft);
    let (x_cur, rest) = rest.split_at_mut(max_plane);
    let (x_sum, rest) = rest.split_at_mut(max_plane);
    let (x_src, rest) = rest.split_at_mut(max_plane);
    let (work_a, rest) = rest.split_at_mut(max_plane);
    let (work_b, rest) = rest.split_at_mut(max_plane);
    let (pcm_pad, row_buf) = rest.split_at_mut(t_samples + KOKORO_ISTFT_N_FFT);

    source_module_stft(
        reader,
        &dec_spec.gen_m_source_w,
        &dec_spec.gen_m_source_b,
        f0,
        out_frames,
        har_spec,
        pcm_pad,
    )?;

    // Stage 0: ups.0 (512->256, 10x) + noise_convs.0 (stride 6) + noise_res.0 + resblocks.0..2.
    x_sum[..KOKORO_ACOUSTIC_DIM * out_frames]
        .copy_from_slice(&dec_features[..KOKORO_ACOUSTIC_DIM * out_frames]);
    for v in x_sum[..KOKORO_ACOUSTIC_DIM * out_frames].iter_mut() {
        *v = leaky_relu_f32(*v, 0.1);
    }
    let len0 = conv_transpose1d_streamed(
        reader,
        &dec_spec.gen_ups_w[0],
        &dec_spec.gen_ups_b[0],
        &x_sum[..KOKORO_ACOUSTIC_DIM * out_frames],
        KOKORO_ACOUSTIC_DIM,
        256,
        out_frames,
        20,
        10,
        5,
        x_cur,
        row_buf,
    )?;
    conv1d_strided_dilated_streamed(
        reader,
        &dec_spec.gen_noise_convs_w[0],
        &dec_spec.gen_noise_convs_b[0],
        har_spec,
        KOKORO_CONV_POST_OUT_CH,
        256,
        t_stft,
        12,
        6,
        1,
        3,
        x_src,
        row_buf,
    )?;
    generator_resblock_streamed(
        reader,
        &dec_spec.gen_noise_res[0],
        &mut x_src[..256 * len0],
        256,
        len0,
        7,
        s_acoustic,
        work_a,
        work_b,
        row_buf,
    )?;
    for i in 0..256 * len0 {
        x_cur[i] += x_src[i];
    }
    x_sum[..256 * len0].fill(0.0f32);
    for (idx, k_size) in [(0usize, 3usize), (1, 7), (2, 11)] {
        x_src[..256 * len0].copy_from_slice(&x_cur[..256 * len0]);
        generator_resblock_streamed(
            reader,
            &dec_spec.gen_resblocks[idx],
            &mut x_src[..256 * len0],
            256,
            len0,
            k_size,
            s_acoustic,
            work_a,
            work_b,
            row_buf,
        )?;
        for i in 0..256 * len0 {
            x_sum[i] += x_src[i];
        }
    }
    for v in x_sum[..256 * len0].iter_mut() {
        *v = leaky_relu_f32(*v / 3.0f32, 0.1);
    }

    // Stage 1: ups.1 (256->128, 6x) + noise_convs.1 (k=1) + noise_res.1 + resblocks.3..5.
    let len1 = conv_transpose1d_streamed(
        reader,
        &dec_spec.gen_ups_w[1],
        &dec_spec.gen_ups_b[1],
        &x_sum[..256 * len0],
        256,
        128,
        len0,
        12,
        6,
        3,
        x_cur,
        row_buf,
    )?;
    conv1d_strided_dilated_streamed(
        reader,
        &dec_spec.gen_noise_convs_w[1],
        &dec_spec.gen_noise_convs_b[1],
        har_spec,
        KOKORO_CONV_POST_OUT_CH,
        128,
        t_stft,
        1,
        1,
        1,
        0,
        x_src,
        row_buf,
    )?;
    generator_resblock_streamed(
        reader,
        &dec_spec.gen_noise_res[1],
        &mut x_src[..128 * len1],
        128,
        len1,
        11,
        s_acoustic,
        work_a,
        work_b,
        row_buf,
    )?;
    for i in 0..128 * len1 {
        x_cur[i] += x_src[i];
    }
    x_sum[..128 * len1].fill(0.0f32);
    for (idx, k_size) in [(3usize, 3usize), (4, 7), (5, 11)] {
        x_src[..128 * len1].copy_from_slice(&x_cur[..128 * len1]);
        generator_resblock_streamed(
            reader,
            &dec_spec.gen_resblocks[idx],
            &mut x_src[..128 * len1],
            128,
            len1,
            k_size,
            s_acoustic,
            work_a,
            work_b,
            row_buf,
        )?;
        for i in 0..128 * len1 {
            x_sum[i] += x_src[i];
        }
    }
    for v in x_sum[..128 * len1].iter_mut() {
        *v = leaky_relu_f32(*v / 3.0f32, 0.01);
    }

    // `conv_post` (128 -> 22, k=7, pad=3) -> [mag(11), phase(11)] -> KokoroStreamSynthesizer iSTFT.
    conv1d_strided_dilated_streamed(
        reader,
        &dec_spec.conv_post_w,
        &dec_spec.conv_post_b,
        &x_sum[..128 * len1],
        128,
        KOKORO_CONV_POST_OUT_CH,
        len1,
        7,
        1,
        1,
        3,
        har_spec,
        row_buf,
    )?;

    let mut synth = KokoroStreamSynthesizer::new();
    let mut written = 0usize;
    let mut mag = [0.0f32; KOKORO_ISTFT_FREQS];
    let mut phase = [0.0f32; KOKORO_ISTFT_FREQS];
    for f in 0..len1 {
        for k in 0..KOKORO_ISTFT_FREQS {
            mag[k] = f32_exp(har_spec[k * len1 + f].clamp(-12.0, 6.0));
            phase[k] = f32_sin(har_spec[(KOKORO_ISTFT_FREQS + k) * len1 + f]);
        }
        let mut hop = [0i16; KOKORO_ISTFT_HOP];
        let n_out = synth.push_frame(&mag, &phase, &mut hop);
        let take = n_out.min(pcm_out.len() - written);
        pcm_out[written..written + take].copy_from_slice(&hop[..take]);
        written += take;
    }
    if written < pcm_out.len() {
        let mut tail = [0i16; 15];
        let n_tail = synth.flush(&mut tail);
        let take = n_tail.min(pcm_out.len() - written);
        pcm_out[written..written + take].copy_from_slice(&tail[..take]);
        written += take;
    }
    Ok(written)
}

/// Probes VFS on bare-metal InterOS for a verified Kokoro encoder + decoder GGUF pair.
#[cfg(target_os = "none")]
#[allow(dead_code)]
pub fn probe_vfs_kokoro_pair() -> Option<(
    &'static str,
    KokoroEncoderSpec,
    &'static str,
    KokoroDecoderSpec,
)> {
    let mut enc = None;
    for &path in KOKORO_ENCODER_PATHS {
        if let Ok(mut reader) = VfsFileReader::open(path) {
            if let Ok(spec) = probe_kokoro_encoder(&mut reader) {
                enc = Some((path, spec));
                break;
            }
        }
    }
    let (enc_path, enc_spec) = enc?;
    for &path in KOKORO_DECODER_PATHS {
        if let Ok(mut reader) = VfsFileReader::open(path) {
            if let Ok(dec_spec) = probe_kokoro_decoder(&mut reader) {
                return Some((enc_path, enc_spec, path, dec_spec));
            }
        }
    }
    None
}

/// Returns `true` only when the full Kokoro-82M synthesis graph is implemented
/// AND both a verified Kokoro encoder GGUF and its `mmproj` acoustic decoder
/// GGUF are present and readable in VFS.
pub fn vfs_kokoro_provisioned() -> bool {
    if !KOKORO_FULL_GRAPH_IMPLEMENTED {
        return false;
    }
    #[cfg(target_os = "none")]
    {
        probe_vfs_kokoro_pair().is_some()
    }
    #[cfg(not(target_os = "none"))]
    {
        false
    }
}

/// The one heap-holding piece of state in this module: the last synthesized
/// utterance, kept so a frame-by-frame stream does not re-run the whole graph.
///
/// WHY the heap, when the rest of the module is stack and fixed buffers: an
/// utterance is `total_frames * 300 + KOKORO_ISTFT_N_FFT` samples long, and a
/// 24 kHz mono utterance of a single sentence is far past any fixed stack bound
/// a 32-bit bare-metal task can carry.
///
/// Reachable only behind `KOKORO_FULL_GRAPH_IMPLEMENTED`: while it is `false`,
/// `vfs_generate_kokoro_frame` returns `STATUS_UNAVAILABLE` before this is ever
/// written, and `voiced` holds no `MemoryHeap` capability to hold it with.
#[cfg(target_os = "none")]
struct KokoroUtteranceCache {
    text: alloc::string::String,
    total_frames: usize,
    pcm: alloc::vec::Vec<i16>,
}

#[cfg(target_os = "none")]
static KOKORO_UTTERANCE_CACHE: crate::TicketSpinLock<Option<KokoroUtteranceCache>> =
    crate::TicketSpinLock::new(None);

/// Selects how an utterance's text is conditioned on the acoustic model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KokoroTextConditioning {
    /// The checkpoint's intended English path: text -> IPA -> token IDs.
    EnglishPhonemes,
    /// The former direct ASCII path, retained only as a host regression oracle.
    LegacyAsciiComparison,
}

/// Runs the complete Kokoro-82M utterance pipeline (`TextEncoder` ->
/// `DurationPredictor` -> `Alignment` -> `F0/N` -> `Decoder` -> iSTFTNet
/// generator) and returns the synthesized 24 kHz mono PCM samples.
///
/// Heap: every intermediate tensor is a heap-allocated `Vec`, sized from
/// `total_frames`, and the returned PCM is a heap `Vec` too. This is the only
/// allocating non-test function in this module whose result escapes a scratch
/// buffer, and it is reachable only behind `KOKORO_FULL_GRAPH_IMPLEMENTED` (from
/// `vfs_generate_kokoro_frame`, and from the host-side tests that drive it on
/// synthetic and depot weights). A caller that reaches it has accepted a service
/// whose kernel capability policy authorises no heap.
pub fn synthesize_kokoro_utterance<REnc: ByteReader, RDec: ByteReader>(
    enc_reader: &mut REnc,
    enc_spec: &KokoroEncoderSpec,
    dec_reader: &mut RDec,
    dec_spec: &KokoroDecoderSpec,
    text: &str,
    total_frames: usize,
    conditioning: KokoroTextConditioning,
) -> Result<alloc::vec::Vec<i16>, KokoroError> {
    if total_frames == 0 {
        return Err(KokoroError::InvalidTensorShape);
    }
    let mut tokens = [0u32; KOKORO_MAX_SEQ_LEN];
    let tok_n = match conditioning {
        KokoroTextConditioning::EnglishPhonemes => {
            let mut phonemes = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
            enc_spec
                .phonemize_english(text, &mut phonemes, &mut tokens)
                .map_err(|_| KokoroError::InvalidArgument)?
                .token_count
        }
        KokoroTextConditioning::LegacyAsciiComparison => {
            let count = enc_spec.tokenize_ascii(text, &mut tokens);
            if count == 0 {
                tokens[0] = enc_spec.ascii_token_map[b' ' as usize] as u32;
                1
            } else {
                count
            }
        }
    };
    let mut hidden = [[0.0f32; KOKORO_HIDDEN_DIM]; KOKORO_MAX_SEQ_LEN];
    let encoded_n = encode_kokoro_tokens(
        enc_reader,
        enc_spec,
        &tokens[..tok_n],
        enc_spec.block_count as usize,
        &mut hidden[..tok_n],
    )?;
    if encoded_n == 0 {
        return Err(KokoroError::InvalidTensorShape);
    }

    let mut durations = alloc::vec![0.0f32; encoded_n];
    let mut d_feats = alloc::vec![0.0f32; encoded_n * KOKORO_ACOUSTIC_DIM];
    predict_kokoro_durations_with_features(
        dec_reader,
        dec_spec,
        &hidden[..encoded_n],
        &mut durations,
        Some(&mut d_feats),
    )?;

    let mut aligned_d = alloc::vec![0.0f32; total_frames * KOKORO_ACOUSTIC_DIM];
    expand_kokoro_alignment(
        &d_feats,
        encoded_n,
        KOKORO_ACOUSTIC_DIM,
        &durations,
        &mut aligned_d,
        total_frames,
    )?;

    let mut f0 = alloc::vec![0.0f32; 2 * total_frames];
    let mut n = alloc::vec![0.0f32; 2 * total_frames];
    let mut f0_scratch = alloc::vec![0.0f32; predict_kokoro_f0_n_scratch_len(total_frames)];
    predict_kokoro_f0_n(
        dec_reader,
        dec_spec,
        encoded_n,
        &aligned_d,
        total_frames,
        &mut f0,
        &mut n,
        &mut f0_scratch,
    )?;

    let mut text_enc_out = alloc::vec![0.0f32; encoded_n * KOKORO_ACOUSTIC_DIM];
    encode_kokoro_text_encoder(dec_reader, dec_spec, &tokens[..tok_n], &mut text_enc_out)?;
    let mut aligned_asr = alloc::vec![0.0f32; total_frames * KOKORO_ACOUSTIC_DIM];
    expand_kokoro_alignment(
        &text_enc_out,
        encoded_n,
        KOKORO_ACOUSTIC_DIM,
        &durations,
        &mut aligned_asr,
        total_frames,
    )?;

    let mut dec_out = alloc::vec![0.0f32; KOKORO_ACOUSTIC_DIM * 2 * total_frames];
    let mut dec_scratch =
        alloc::vec![0.0f32; decode_kokoro_acoustic_features_scratch_len(total_frames)];
    decode_kokoro_acoustic_features(
        dec_reader,
        dec_spec,
        encoded_n,
        &aligned_asr,
        &f0,
        &n,
        total_frames,
        &mut dec_out,
        &mut dec_scratch,
    )?;

    let mut pcm = alloc::vec![0i16; 2 * total_frames * 300 + KOKORO_ISTFT_N_FFT];
    let mut gen_scratch = alloc::vec![0.0f32; generate_kokoro_waveform_scratch_len(total_frames)];
    let n_samples = generate_kokoro_waveform(
        dec_reader,
        dec_spec,
        encoded_n,
        &dec_out,
        &f0,
        total_frames,
        &mut pcm,
        &mut gen_scratch,
    )?;
    pcm.truncate(n_samples);
    Ok(pcm)
}

fn atan2_f32(y: f32, x: f32) -> f32 {
    if x == 0.0 && y == 0.0 {
        return 0.0;
    }
    let ax = if x < 0.0 { -x } else { x };
    let ay = if y < 0.0 { -y } else { y };
    let mn = if ax < ay { ax } else { ay };
    let mx = if ax > ay { ax } else { ay };
    let a = mn / mx;
    let s = a * a;
    let mut r = ((-0.0464964749f32 * s + 0.15931422f32) * s - 0.327622764f32) * s * a + a;
    if ay > ax {
        r = core::f32::consts::FRAC_PI_2 - r;
    }
    if x < 0.0 {
        r = core::f32::consts::PI - r;
    }
    if y < 0.0 {
        -r
    } else {
        r
    }
}

fn pcm_slice_to_stft_frame(
    pcm: &[i16],
    frame_idx: usize,
    total_frames: usize,
    mag_out: &mut [f32; KOKORO_ISTFT_FREQS],
    phase_out: &mut [f32; KOKORO_ISTFT_FREQS],
) {
    let mut win = [0.0f32; KOKORO_ISTFT_N_FFT];
    hann_window_20(&mut win);
    let start = if total_frames > 0 && pcm.len() > KOKORO_ISTFT_N_FFT {
        (frame_idx * (pcm.len() - KOKORO_ISTFT_N_FFT)) / total_frames.max(1)
    } else {
        0
    };
    let mut windowed = [0.0f32; KOKORO_ISTFT_N_FFT];
    for i in 0..KOKORO_ISTFT_N_FFT {
        let s = pcm.get(start + i).copied().unwrap_or(0) as f32 / 32768.0;
        windowed[i] = s * win[i];
    }
    let inv_n = 2.0 * core::f32::consts::PI / (KOKORO_ISTFT_N_FFT as f32);
    for k in 0..KOKORO_ISTFT_FREQS {
        let mut re = 0.0f32;
        let mut im = 0.0f32;
        for n in 0..KOKORO_ISTFT_N_FFT {
            let angle = inv_n * (k as f32) * (n as f32);
            re += windowed[n] * f32_cos(angle);
            im -= windowed[n] * f32_sin(angle);
        }
        mag_out[k] = f32_sqrt(re * re + im * im);
        phase_out[k] = atan2_f32(im, re);
    }
}

/// Synthesizes one Kokoro iSTFT frame from verified VFS GGUF weights on bare-metal InterOS.
///
/// Fails closed with `Err(STATUS_UNAVAILABLE)` while `KOKORO_FULL_GRAPH_IMPLEMENTED`
/// is `false`: `mag_out` and `phase_out` are left exactly as the caller held them,
/// no reader is opened, and the utterance cache is neither read nor written.
///
/// Its bare-metal branch is the second allocating, gated region of this module:
/// it runs the heap-allocating `synthesize_kokoro_utterance` and keeps the result
/// in the `KokoroUtteranceCache` so the remaining frames of the same utterance are
/// served from that cache.
pub fn vfs_generate_kokoro_frame(
    text: &str,
    frame_idx: usize,
    total_frames: usize,
    mag_out: &mut [f32; KOKORO_ISTFT_FREQS],
    phase_out: &mut [f32; KOKORO_ISTFT_FREQS],
) -> Result<bool, u32> {
    if frame_idx >= total_frames {
        return Ok(false);
    }
    if !KOKORO_FULL_GRAPH_IMPLEMENTED {
        let _ = (text, mag_out, phase_out);
        return Err(interos_std::audio::STATUS_UNAVAILABLE);
    }
    #[cfg(target_os = "none")]
    {
        {
            let guard = KOKORO_UTTERANCE_CACHE.lock();
            if let Some(cached) = guard.as_ref() {
                if cached.text == text && cached.total_frames == total_frames {
                    pcm_slice_to_stft_frame(
                        &cached.pcm,
                        frame_idx,
                        total_frames,
                        mag_out,
                        phase_out,
                    );
                    return Ok(true);
                }
            }
        }
        let Some((enc_path, enc_spec, dec_path, dec_spec)) = probe_vfs_kokoro_pair() else {
            return Err(interos_std::audio::STATUS_UNAVAILABLE);
        };
        let mut enc_reader =
            VfsFileReader::open(enc_path).map_err(|_| interos_std::audio::STATUS_UNAVAILABLE)?;
        let mut dec_reader =
            VfsFileReader::open(dec_path).map_err(|_| interos_std::audio::STATUS_UNAVAILABLE)?;
        let pcm = synthesize_kokoro_utterance(
            &mut enc_reader,
            &enc_spec,
            &mut dec_reader,
            &dec_spec,
            text,
            total_frames,
            KokoroTextConditioning::EnglishPhonemes,
        )
        .map_err(|_| interos_std::audio::STATUS_UNAVAILABLE)?;
        pcm_slice_to_stft_frame(&pcm, frame_idx, total_frames, mag_out, phase_out);
        *KOKORO_UTTERANCE_CACHE.lock() = Some(KokoroUtteranceCache {
            text: alloc::string::String::from(text),
            total_frames,
            pcm,
        });
        Ok(true)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (text, mag_out, phase_out);
        Err(interos_std::audio::STATUS_UNAVAILABLE)
    }
}

#[cfg(test)]
mod tests {
    extern crate std as host_std;
    use super::*;
    use crate::inference::speech::KokoroStreamSynthesizer;
    use host_std::io::{Read, Seek, SeekFrom};

    struct HostFileReader(host_std::fs::File);

    impl ByteReader for HostFileReader {
        fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize, KokoroError> {
            self.0
                .seek(SeekFrom::Start(offset))
                .map_err(|_| KokoroError::IoError)?;
            let mut total = 0usize;
            while total < dst.len() {
                let n = self
                    .0
                    .read(&mut dst[total..])
                    .map_err(|_| KokoroError::IoError)?;
                if n == 0 {
                    break;
                }
                total += n;
            }
            Ok(total)
        }
    }

    fn resolve_depot_model(filename: &str) -> Option<host_std::path::PathBuf> {
        for dir in ["../../models", "models"] {
            let p = host_std::path::Path::new(dir).join(filename);
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    /// The published artifact a case measures against, or a refusal.
    ///
    /// WHY this refuses and does not return `None`: a case that opened no
    /// artifact measured nothing, and a case that measured nothing must not be
    /// reported as a green one. The cases that use this helper are listed by
    /// name in `tests/artifact_cases.py`, so the CI leaves them out and prints
    /// that it left them out; on a host that holds the depot they run and
    /// still fail if the file says anything other than what they assert.
    fn require_depot_model(filename: &str) -> host_std::path::PathBuf {
        resolve_depot_model(filename).unwrap_or_else(|| {
            panic!(
                "NOT VERIFIED against {filename}: the published artifact is not present \
                 under models/ or target/verify/models, so this case opened nothing and \
                 measured nothing. The CI excludes this case by name when the artifact \
                 is absent."
            )
        })
    }

    fn host_phonemize(spec: &KokoroEncoderSpec, text: &str) -> host_std::string::String {
        let mut phonemes = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
        let mut tokens = [0u32; KOKORO_MAX_PHONEMIZER_TOKENS];
        let result = spec
            .phonemize_english(text, &mut phonemes, &mut tokens)
            .unwrap_or_else(|error| panic!("phonemize {text:?}: {error:?}"));
        host_std::string::String::from(
            core::str::from_utf8(&phonemes[..result.phoneme_bytes]).expect("valid IPA UTF-8"),
        )
    }

    #[test]
    fn kokoro_probe_rejects_missing_corrupt_and_non_kokoro_gguf() {
        let mut empty = SliceReader::new(&[]);
        assert_eq!(
            probe_kokoro_encoder(&mut empty).err(),
            Some(KokoroError::IoError)
        );

        let mut bad_magic = SliceReader::new(b"NOT_GGUF_HEADER_BYTES_1234567890");
        assert_eq!(
            probe_kokoro_encoder(&mut bad_magic).err(),
            Some(KokoroError::InvalidMagic)
        );
        assert_eq!(
            probe_kokoro_decoder(&mut bad_magic).err(),
            Some(KokoroError::InvalidMagic)
        );

        // Host VFS probe fails closed truthfully when no on-device VFS is mounted.
        assert!(!vfs_kokoro_provisioned());
        let mut mag = [0.0f32; KOKORO_ISTFT_FREQS];
        let mut phase = [0.0f32; KOKORO_ISTFT_FREQS];
        assert_eq!(
            vfs_generate_kokoro_frame("hello", 0, 4, &mut mag, &mut phase),
            Err(interos_std::audio::STATUS_UNAVAILABLE)
        );
    }

    #[test]
    fn kokoro_fails_closed_when_full_graph_unimplemented() {
        assert!(!KOKORO_FULL_GRAPH_IMPLEMENTED);
        assert!(!supports_full_synthesis());
        assert!(!vfs_kokoro_provisioned());

        // WHY poison-pattern buffers instead of zeros: a zeroed buffer cannot
        // distinguish "untouched" from "silently cleared", so a fail-closed
        // path that writes into the caller's output still looks correct. The
        // poison is what makes the no-write half of the promise observable.
        let mut mag = [0.5f32; KOKORO_ISTFT_FREQS];
        let mut phase = [0.25f32; KOKORO_ISTFT_FREQS];
        assert_eq!(
            vfs_generate_kokoro_frame("hello", 0, 4, &mut mag, &mut phase),
            Err(interos_std::audio::STATUS_UNAVAILABLE)
        );
        assert!(
            mag.iter().all(|&m| m == 0.5),
            "fail-closed Kokoro must not write the caller's magnitude buffer"
        );
        assert!(
            phase.iter().all(|&p| p == 0.25),
            "fail-closed Kokoro must not write the caller's phase buffer"
        );
        // An out-of-range frame is not an error, and must still not write.
        assert_eq!(
            vfs_generate_kokoro_frame("hello", 4, 4, &mut mag, &mut phase),
            Ok(false)
        );
        assert!(
            mag.iter().all(|&m| m == 0.5) && phase.iter().all(|&p| p == 0.25),
            "the out-of-range fast path must not write the caller's buffers"
        );
    }

    #[test]
    fn partial_encoder_probe_real_gguf_weights() {
        let enc_path = require_depot_model("kokoro-82m.gguf");
        let mut enc_reader =
            HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");
        assert_eq!(enc_spec.block_count, 12);
        assert_eq!(enc_spec.context_length, 512);
        assert_eq!(enc_spec.embedding_length, 768);
        assert_eq!(enc_spec.feed_forward_length, 2048);
        assert_eq!(enc_spec.head_count, 12);
        assert_eq!(enc_spec.vocab_size as usize, KOKORO_VOCAB_SIZE);
        assert_eq!(enc_spec.tensor_count, 22);
        assert_eq!(enc_spec.token_embd.dims[0], 768);
        assert_eq!(enc_spec.token_embd.dims[1], 178);

        // Tokenize "hi" using the GGUF's own vocabulary and run a real PLBERT pass.
        let mut tokens = [0u32; 4];
        let tok_n = enc_spec.tokenize_ascii("hi", &mut tokens);
        assert_eq!(tok_n, 2);
        assert_ne!(tokens[0], 0);
        assert_ne!(tokens[1], 0);

        let mut hidden = [[0.0f32; KOKORO_HIDDEN_DIM]; 2];
        let encoded_n =
            encode_kokoro_tokens(&mut enc_reader, &enc_spec, &tokens[..tok_n], 2, &mut hidden)
                .expect("run real Kokoro PLBERT encoder");
        assert_eq!(encoded_n, 2);
        assert!(hidden[0].iter().all(|v| v.is_finite()));
        assert!(hidden[1].iter().all(|v| v.is_finite()));
        let energy: f32 = hidden[0].iter().map(|v| v * v).sum();
        assert!(
            energy > 1.0,
            "real PLBERT hidden state must be non-trivial, got {energy}"
        );
        // Distinct tokens must produce distinct encoder representations.
        let diff: f32 = hidden[0]
            .iter()
            .zip(hidden[1].iter())
            .map(|(a, b)| (a - b).abs())
            .sum();
        assert!(
            diff > 0.5,
            "distinct tokens must yield distinct hidden states, diff={diff}"
        );

        // If the paired mmproj decoder is also in models/, verify the partial
        // projection probe + iSTFT helper (not full StyleTTS2 speech synthesis).
        if let Some(dec_path) = resolve_depot_model("mmproj-Kokoro-82M-F16.gguf") {
            let mut dec_reader = HostFileReader(
                host_std::fs::File::open(&dec_path).expect("open mmproj-Kokoro-82M-F16.gguf"),
            );
            let dec_spec = probe_kokoro_decoder(&mut dec_reader).expect("probe mmproj");
            assert_eq!(dec_spec.projection_dim, 768);
            assert_eq!(dec_spec.embedding_length, 512);
            assert_eq!(dec_spec.default_voice_str(), "af_heart");
            assert_eq!(dec_spec.tensor_count, 476);

            let mut synth = KokoroStreamSynthesizer::new();
            let mut pcm_all = alloc::vec::Vec::new();
            for frame_idx in 0..4 {
                let mut mag = [0.0f32; KOKORO_ISTFT_FREQS];
                let mut phase = [0.0f32; KOKORO_ISTFT_FREQS];
                decode_kokoro_stft_frame(
                    &mut dec_reader,
                    &dec_spec,
                    &hidden[frame_idx % encoded_n],
                    frame_idx,
                    4,
                    &mut mag,
                    &mut phase,
                )
                .expect("decode Kokoro STFT frame");
                assert!(mag.iter().all(|m| m.is_finite() && *m > 0.0));
                assert!(phase.iter().all(|p| p.is_finite()));
                let mut hop = [0i16; 5];
                let n = synth.push_frame(&mag, &phase, &mut hop);
                pcm_all.extend_from_slice(&hop[..n]);
            }
            let mut tail = [0i16; 15];
            let tail_n = synth.flush(&mut tail);
            pcm_all.extend_from_slice(&tail[..tail_n]);
            assert_eq!(pcm_all.len(), 35);
            assert!(
                pcm_all.iter().any(|&s| s != 0),
                "synthesized PCM16 from real Kokoro GGUF weights must be non-zero"
            );
        }
    }

    #[test]
    fn kokoro_fold_table_matches_embedded_template() {
        let cases: [(char, &str); 109] = [
            ('à', "a"),
            ('á', "a"),
            ('â', "a"),
            ('ã', "a"),
            ('ä', "a"),
            ('å', "a"),
            ('ā', "a"),
            ('ă', "a"),
            ('À', "A"),
            ('Á', "A"),
            ('Â', "A"),
            ('Ã', "A"),
            ('Ä', "A"),
            ('Å', "A"),
            ('Ā', "A"),
            ('Ă', "A"),
            ('ç', "c"),
            ('ć', "c"),
            ('č', "c"),
            ('Ç', "C"),
            ('Ć', "C"),
            ('Č', "C"),
            ('è', "e"),
            ('é', "e"),
            ('ê', "e"),
            ('ë', "e"),
            ('ē', "e"),
            ('ė', "e"),
            ('ę', "e"),
            ('ě', "e"),
            ('È', "E"),
            ('É', "E"),
            ('Ê', "E"),
            ('Ë', "E"),
            ('Ē', "E"),
            ('Ė', "E"),
            ('Ę', "E"),
            ('Ě', "E"),
            ('ì', "i"),
            ('í', "i"),
            ('î', "i"),
            ('ï', "i"),
            ('ī', "i"),
            ('ı', "i"),
            ('Ì', "I"),
            ('Í', "I"),
            ('Î', "I"),
            ('Ï', "I"),
            ('Ī', "I"),
            ('İ', "I"),
            ('ñ', "n"),
            ('ń', "n"),
            ('ň', "n"),
            ('Ñ', "N"),
            ('Ń', "N"),
            ('Ň', "N"),
            ('ò', "o"),
            ('ó', "o"),
            ('ô', "o"),
            ('õ', "o"),
            ('ö', "o"),
            ('ø', "o"),
            ('ō', "o"),
            ('ő', "o"),
            ('Ò', "O"),
            ('Ó', "O"),
            ('Ô', "O"),
            ('Õ', "O"),
            ('Ö', "O"),
            ('Ø', "O"),
            ('Ō', "O"),
            ('Ő', "O"),
            ('ù', "u"),
            ('ú', "u"),
            ('û', "u"),
            ('ü', "u"),
            ('ū', "u"),
            ('ů', "u"),
            ('ű', "u"),
            ('Ù', "U"),
            ('Ú', "U"),
            ('Û', "U"),
            ('Ü', "U"),
            ('Ū', "U"),
            ('Ů', "U"),
            ('Ű', "U"),
            ('ý', "y"),
            ('ÿ', "y"),
            ('Ý', "Y"),
            ('Ÿ', "Y"),
            ('ś', "s"),
            ('š', "s"),
            ('ș', "s"),
            ('Ś', "S"),
            ('Š', "S"),
            ('Ș', "S"),
            ('ź', "z"),
            ('ż', "z"),
            ('ž', "z"),
            ('Ź', "Z"),
            ('Ż', "Z"),
            ('Ž', "Z"),
            ('ł', "l"),
            ('Ł', "L"),
            ('ß', "ss"),
            ('æ', "ae"),
            ('Æ', "AE"),
            ('œ', "oe"),
            ('Œ', "OE"),
        ];
        for (value, expected) in cases {
            assert_eq!(
                kokoro_fold_latin(value),
                Some(expected),
                "FOLD mismatch for {value:?}"
            );
        }

        assert_eq!(KOKORO_NQP, ";:,.!?—…");
        assert_eq!(
            KOKORO_SYMBOLS,
            [('%', "percent"), ('&', "and"), ('+', "plus"), ('@', "at"),]
        );
        assert_eq!(
            KOKORO_ONES,
            [
                "zero",
                "one",
                "two",
                "three",
                "four",
                "five",
                "six",
                "seven",
                "eight",
                "nine",
                "ten",
                "eleven",
                "twelve",
                "thirteen",
                "fourteen",
                "fifteen",
                "sixteen",
                "seventeen",
                "eighteen",
                "nineteen",
            ]
        );
        assert_eq!(
            KOKORO_TENS,
            [
                "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty",
                "ninety",
            ]
        );
        assert_eq!(
            KOKORO_SCALES,
            [
                (1_000_000_000_000, "trillion"),
                (1_000_000_000, "billion"),
                (1_000_000, "million"),
                (1_000, "thousand"),
            ]
        );
    }

    #[test]
    fn kokoro_suffix_rules_match_embedded_template() {
        let mut output = [0u8; KOKORO_MAX_WORD_IPA_BYTES];
        let len = kokoro_sfx_s("k\u{02C8}\u{00E6}t", &mut output).expect("plural /s/");
        assert_eq!(
            core::str::from_utf8(&output[..len]).expect("valid IPA UTF-8"),
            "k\u{02C8}\u{00E6}ts"
        );

        let len = kokoro_sfx_s("b\u{02C8}\u{0251}ks", &mut output).expect("plural /z/");
        assert_eq!(
            core::str::from_utf8(&output[..len]).expect("valid IPA UTF-8"),
            "b\u{02C8}\u{0251}ks\u{1D7B}z"
        );

        let len = kokoro_sfx_ed("w\u{02C8}\u{0251}nt", &mut output).expect("past /d/");
        assert_eq!(
            core::str::from_utf8(&output[..len]).expect("valid IPA UTF-8"),
            "w\u{02C8}\u{0251}nt\u{1D7B}d"
        );

        let len = kokoro_sfx_ed("w\u{02C8}\u{0251}t", &mut output).expect("past /t/");
        assert_eq!(
            core::str::from_utf8(&output[..len]).expect("valid IPA UTF-8"),
            "w\u{02C8}\u{0251}T\u{1D7B}d"
        );

        let len = kokoro_sfx_ing("w\u{02C8}\u{0251}t", &mut output).expect("gerund /t/");
        assert_eq!(
            core::str::from_utf8(&output[..len]).expect("valid IPA UTF-8"),
            "w\u{02C8}\u{0251}T\u{026A}\u{014B}"
        );

        let len = kokoro_sfx_ing("w\u{02C8}\u{0251}nt", &mut output).expect("gerund /t/");
        assert_eq!(
            core::str::from_utf8(&output[..len]).expect("valid IPA UTF-8"),
            "w\u{02C8}\u{0251}nt\u{026A}\u{014B}"
        );

        // The template's third `stem_ing` rule (line 225) resolves the stem
        // itself: a doubled consonant for `running`, and the `ck` alternative --
        // not a doubled pair -- for `ticking`, whose stem is the word minus the
        // four matched characters. Asserting that the rule resolves is the point:
        // before it carried `ck`, both words fell through to the letter-to-sound
        // approximation, and for a short word that approximation coincidentally
        // spells the same answer, so only a direct probe of the rule shows it.
        let len = kokoro_try_ing_stem("running", &mut output)
            .expect("the bounded stem lookup must not fail")
            .expect("the doubled-consonant alternative must resolve running");
        assert_eq!(
            core::str::from_utf8(&output[..len]).expect("valid IPA UTF-8"),
            "\u{0279}\u{02C8}\u{028C}n\u{026A}\u{014B}"
        );
        let len = kokoro_try_ing_stem("ticking", &mut output)
            .expect("the bounded stem lookup must not fail")
            .expect("the ck alternative must resolve ticking through tic");
        assert_eq!(
            core::str::from_utf8(&output[..len]).expect("valid IPA UTF-8"),
            "t\u{02C8}\u{026A}k\u{026A}\u{014B}"
        );
    }

    #[test]
    fn kokoro_currency_expansion_follows_the_template_pair_loop() {
        // WHY THIS EXISTS: the template's currency branch is a pair loop
        //
        //     for pair in [[a, major], [b, minor]]:
        //         if pair[0] or (loop.first and not b):
        //             emit card(pair[0]) + unit
        //
        // so a ZERO amount is spoken with the MAJOR unit -- "$0" is "zero
        // dollars" -- and a zero fraction beside a non-zero integer drops
        // the minor unit entirely -- "$3" is "three dollars". The port used
        // to read a zero integer as "there is no major unit" and answered
        // "zero cents", which is the one currency answer the template never
        // gives.
        //
        // WHY THE EXPECTED TEXT IS BUILT FROM THE LEXICON: the question
        // under test is which unit the port chooses, and in what order, not
        // what the checkpoint's gold dictionary says a word sounds like. The
        // dictionary is the source for the port and for the expectation
        // alike, so the expectation cannot drift away from the port's own
        // spelling of a word.
        fn words(parts: &[&str]) -> host_std::string::String {
            let mut out = host_std::string::String::new();
            for (index, part) in parts.iter().enumerate() {
                if index > 0 {
                    out.push(' ');
                }
                out.push_str(
                    kokoro_lexicon(part)
                        .unwrap_or_else(|| panic!("the lexicon has no entry for {part:?}")),
                );
            }
            out
        }
        fn currency(symbol: char, number: &str) -> host_std::string::String {
            let mut scratch = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
            let mut builder = KokoroPhonemeBuilder::new(&mut scratch);
            kokoro_append_currency(symbol, number.as_bytes(), &mut builder)
                .expect("the currency expansion must not fail");
            host_std::string::String::from(
                core::str::from_utf8(&builder.bytes[..builder.len]).expect("valid IPA UTF-8"),
            )
        }

        // A zero amount is the major unit, never the minor one.
        assert_eq!(currency('$', "0"), words(&["zero", "dollars"]));
        assert_eq!(currency('\u{00A3}', "0"), words(&["zero", "pounds"]));
        assert_eq!(currency('\u{20AC}', "0"), words(&["zero", "euros"]));

        // A zero fraction beside a non-zero integer drops the minor unit.
        assert_eq!(currency('$', "3"), words(&["three", "dollars"]));
        assert_eq!(currency('$', "1"), words(&["one", "dollar"]));

        // A non-zero fraction beside a zero integer drops the major unit.
        assert_eq!(currency('$', "0.50"), words(&["fifty", "cents"]));

        // Both halves present are joined with the template's own "and".
        assert_eq!(
            currency('$', "1.01"),
            words(&["one", "dollar", "and", "one", "cent"])
        );
        assert_eq!(
            currency('$', "2.30"),
            words(&["two", "dollars", "and", "thirty", "cents"])
        );

        // The minor unit of the pound is "pence" whatever the count, which
        // is what the template's own rule does with it.
        assert_eq!(
            currency('\u{00A3}', "1.01"),
            words(&["one", "pound", "and", "one", "pence"])
        );
    }

    #[test]
    fn kokoro_english_phonemizer_matches_embedded_template_and_real_vocabulary() {
        let enc_path = resolve_depot_model("kokoro-82m.gguf")
            .expect("models/kokoro-82m.gguf is required for the Kokoro phonemizer contract");
        let mut enc_reader =
            HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");
        assert_eq!(enc_spec.vocab_size as usize, KOKORO_VOCAB_SIZE);
        assert_eq!(
            enc_spec.tts_template_fingerprint,
            KOKORO_TTS_TEMPLATE_FNV1A64
        );
        // WHY this is not a comparison of the table with its own length: the table
        // exists to map every non-ASCII symbol this front end can emit to a real
        // token ID, so what must hold is that the real vocabulary holds each of
        // them and that `unicode_token_map` resolved them at probe time.
        assert_eq!(
            KOKORO_UNICODE_TOKEN_SYMBOLS.len(),
            KOKORO_UNICODE_TOKEN_SYMBOL_COUNT,
            "the symbol table must fill the map that is sized from it"
        );
        for (index, symbol) in KOKORO_UNICODE_TOKEN_SYMBOLS.iter().enumerate() {
            let value = symbol
                .chars()
                .next()
                .expect("every inventory symbol is one char");
            let token = enc_spec
                .token_id_for_char(value)
                .unwrap_or_else(|| panic!("the vocabulary has no token for {value:?}"));
            assert_eq!(
                token,
                u32::from(enc_spec.unicode_token_map[index]),
                "{value:?} must resolve through its own map slot"
            );
            assert!(token < enc_spec.vocab_size as u32);
        }
        // And the map has no slot the table does not describe, so a future
        // symbol cannot be silently reachable through a stale index.
        assert_eq!(
            KOKORO_UNICODE_TOKEN_SYMBOL_COUNT,
            enc_spec.unicode_token_map.len()
        );

        // Every compact-lexicon symbol must be a real token in this file.
        for entry in KOKORO_LEXICON {
            for value in entry.ipa.chars() {
                let token = enc_spec.token_id_for_char(value).unwrap_or_else(|| {
                    panic!("{} contains an unknown symbol {:?}", entry.word, value)
                });
                assert!(token < enc_spec.vocab_size as u32);
            }
        }

        let mut phonemes = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
        let mut tokens = [0u32; KOKORO_MAX_PHONEMIZER_TOKENS];
        for text in [
            "Hi",
            "42",
            "25%",
            "hello world",
            "42nd",
            "3.14",
            "1984",
            "42's",
            ".5",
            "20th",
            "100th",
            "$1.50",
            "-2",
            "1,000",
            "café",
            "xylophonic",
            "cats",
            "wanted",
            "running",
            "%;:,.!?—…\"()",
            "& + @",
        ] {
            let result = enc_spec
                .phonemize_english(text, &mut phonemes, &mut tokens)
                .unwrap_or_else(|error| panic!("phonemize {text:?}: {error:?}"));
            assert_eq!(
                tokens[0], 0,
                "{text:?} must start with the checkpoint boundary pad"
            );
            assert_eq!(
                tokens[result.token_count - 1],
                0,
                "{text:?} must end with the checkpoint boundary pad"
            );
            let ipa =
                core::str::from_utf8(&phonemes[..result.phoneme_bytes]).expect("valid IPA UTF-8");
            assert_eq!(result.token_count, ipa.chars().count() + 2);
            for (index, value) in ipa.chars().enumerate() {
                let token = enc_spec
                    .token_id_for_char(value)
                    .unwrap_or_else(|| panic!("{text:?} emitted unknown symbol {value:?}"));
                assert_eq!(tokens[index + 1], token);
                assert!(token < enc_spec.vocab_size as u32);
            }
        }

        // Exact template-derived expansions and pronunciations.
        let hi_result = enc_spec
            .phonemize_english("Hi", &mut phonemes, &mut tokens)
            .expect("phonemize Hi");
        let hi_ipa =
            core::str::from_utf8(&phonemes[..hi_result.phoneme_bytes]).expect("valid IPA UTF-8");
        let mut legacy_tokens = [0u32; KOKORO_MAX_SEQ_LEN];
        let legacy_count = enc_spec.tokenize_ascii("Hi", &mut legacy_tokens);
        host_std::eprintln!(
            "Kokoro Hi conditioning: legacy_ascii_tokens={:?}, phoneme_ipa={:?}, \
             phoneme_tokens={:?}",
            &legacy_tokens[..legacy_count],
            hi_ipa,
            &tokens[..hi_result.token_count]
        );
        // WHY the `forty`-family values carry a substituted `T` and not the tap the
        // lexicons spell: the template's last line emits `ɾ` as `T` (line 584)
        // and the reference it ports does the same (misaki `en.py`, line 736),
        // so `f\u{02C8}\u{0254}\u{0279}Ti` -- spelled `fˈɔɹɾi` in the checkpoint's
        // gold lexicon -- is what this checkpoint's own template produces.
        assert_eq!(
            host_phonemize(&enc_spec, "42"),
            "f\u{02C8}\u{0254}\u{0279}Ti t\u{02C8}u"
        );
        assert_eq!(
            host_phonemize(&enc_spec, "25%"),
            "tw\u{02C8}\u{025B}nti f\u{02C8}Iv p\u{0259}\u{0279}s\u{02C8}\u{025B}nt"
        );
        assert_eq!(
            host_phonemize(&enc_spec, "hello world"),
            "h\u{0259}l\u{02C8}O w\u{02C8}\u{025C}\u{0279}ld"
        );
        assert_eq!(
            host_phonemize(&enc_spec, "42nd"),
            "f\u{02C8}\u{0254}\u{0279}Ti s\u{02C8}\u{025B}k\u{0259}nd"
        );
        assert_eq!(
            host_phonemize(&enc_spec, "3.14"),
            "\u{03B8}\u{0279}\u{02C8}i pYnt w\u{02C8}\u{028C}n f\u{02C8}\u{0254}\u{0279}"
        );
        assert_eq!(host_phonemize(&enc_spec, ".5"), "pYnt f\u{02C8}Iv");
        // 1984 is a four-digit year, so the template's `yearw` reads it as
        // "nineteen eighty four". Each of those words is read through the
        // checkpoint's own gold lexicon: `n\u{02CC}Int\u{02C8}in`,
        // `\u{02C8}ATi`, `f\u{02C8}\u{0254}\u{0279}`.
        assert_eq!(
            host_phonemize(&enc_spec, "1984"),
            "n\u{02CC}Int\u{02C8}in \u{02C8}ATi f\u{02C8}\u{0254}\u{0279}"
        );
        assert_eq!(
            host_phonemize(&enc_spec, "42's"),
            "f\u{02C8}\u{0254}\u{0279}Ti t\u{02C8}uz"
        );
        // WHY "42'd" is the number, a dropped apostrophe and the letter "d":
        // the template's `num` rule (line 497) ends with the suffix list
        // `st|nd|rd|th|'s|s|ed|ing`, and no rule hands `get_number` the
        // apostrophe form of `-ed` that its own `sfx in ['ed', "'d"]` arm
        // (line 350) knows about. The apostrophe matches no rule, so the
        // template deletes it (line 548) and reads "d" as a word.
        assert_eq!(
            host_phonemize(&enc_spec, "42'd"),
            "f\u{02C8}\u{0254}\u{0279}Ti t\u{02C8}ud"
        );
        // "8'd" separates the two readings: a number with an `-ed` suffix
        // would be "eighty-d" ("\u{02C8}\u{027E}\u{1D7B}d" in the template's
        // own suffix rule, line 199), while the number and the letter are
        // "\u{02C8}At" and "d".
        assert_eq!(host_phonemize(&enc_spec, "8'd"), "\u{02C8}Atd");
        assert_eq!(
            host_phonemize(&enc_spec, "20th"),
            "tw\u{02C8}\u{025B}nti\u{0259}\u{03B8}"
        );
        assert_eq!(
            host_phonemize(&enc_spec, "100th"),
            "w\u{02C8}\u{028C}n h\u{02C8}\u{028C}nd\u{0279}\u{0259}d\u{03B8}"
        );
        assert_eq!(
            host_phonemize(&enc_spec, "$1.50"),
            "w\u{02C8}\u{028C}n d\u{02C8}\u{0251}l\u{0259}\u{0279} \u{00E6}nd f\u{02C8}\u{026A}fti s\u{02C8}\u{025B}nts"
        );

        // The whole -teen family, from the checkpoint's `tts_dict.gold` values
        // the template's `card()` expands to. One entry drifting from the
        // reference is a red test here, not a silent pronunciation change.
        for (word, ipa) in [
            ("thirteen", "\u{03B8}\u{02CC}\u{025C}\u{0279}t\u{02C8}in"),
            ("fourteen", "f\u{02CC}\u{0254}\u{0279}t\u{02C8}in"),
            ("fifteen", "f\u{02CC}\u{026A}ft\u{02C8}in"),
            ("sixteen", "s\u{02CC}\u{026A}kst\u{02C8}in"),
            ("seventeen", "s\u{02CC}\u{025B}v\u{0259}nt\u{02C8}in"),
            ("eighteen", "\u{02CC}At\u{02C8}in"),
            ("nineteen", "n\u{02CC}Int\u{02C8}in"),
        ] {
            assert_eq!(
                host_phonemize(&enc_spec, word),
                ipa,
                "{word} must match gold"
            );
        }

        // `checking` resolves through the template's first `stem_ing` rule
        // (`is_known(word[:-3])`, line 223) and `ticking` through its `ck`
        // alternative (line 225); both land on the checkpoint's own values.
        assert_eq!(
            host_phonemize(&enc_spec, "checking"),
            "\u{02A7}\u{02C8}\u{025B}k\u{026A}\u{014B}"
        );
        assert_eq!(
            host_phonemize(&enc_spec, "ticking"),
            "t\u{02C8}\u{026A}k\u{026A}\u{014B}"
        );
        // A possessive on a known stem takes the template's plural suffix.
        assert_eq!(
            host_phonemize(&enc_spec, "dog's"),
            "d\u{02C8}\u{0254}\u{0261}z"
        );

        // FOLD is exact for the supported Latin set.
        let folded = enc_spec
            .phonemize_english("café", &mut phonemes, &mut tokens)
            .expect("phonemize café");
        let folded_ipa = host_std::string::String::from(
            core::str::from_utf8(&phonemes[..folded.phoneme_bytes]).expect("valid IPA UTF-8"),
        );
        let unfolded = enc_spec
            .phonemize_english("cafe", &mut phonemes, &mut tokens)
            .expect("phonemize cafe");
        let unfolded_ipa =
            core::str::from_utf8(&phonemes[..unfolded.phoneme_bytes]).expect("valid IPA UTF-8");
        assert_eq!(folded_ipa, unfolded_ipa);

        // An unknown word uses the documented deterministic approximation: it is
        // non-empty, stressed, IPA-only, and not the former ASCII conditioning.
        let unknown = enc_spec
            .phonemize_english("xylophonic", &mut phonemes, &mut tokens)
            .expect("phonemize unknown word");
        let unknown_ipa =
            core::str::from_utf8(&phonemes[..unknown.phoneme_bytes]).expect("valid IPA UTF-8");
        assert!(unknown_ipa.contains('\u{02C8}'));
        assert!(unknown_ipa
            .chars()
            .all(|value| enc_spec.token_id_for_char(value).is_some()));
        assert_ne!(unknown_ipa, "xylophonic");

        // The bounded path fails explicitly rather than truncating or guessing.
        let overlong_bytes = [b'a'; KOKORO_MAX_PHONEMIZER_INPUT_BYTES + 1];
        let overlong = core::str::from_utf8(&overlong_bytes).expect("ASCII overlong input");
        assert_eq!(
            enc_spec.phonemize_english(overlong, &mut phonemes, &mut tokens),
            Err(KokoroPhonemizerError::InputTooLong)
        );
        let mut tiny_tokens = [0u32; 2];
        assert_eq!(
            enc_spec.phonemize_english("hello", &mut phonemes, &mut tiny_tokens),
            Err(KokoroPhonemizerError::OutputTooSmall)
        );
        // A character no rule matches is unmatched text, and the template
        // deletes unmatched text (line 548): the emoji is dropped and the
        // rest of the utterance is still spoken. Before this matched the
        // template, one stray character refused the whole utterance.
        let emoji = enc_spec
            .phonemize_english("hello \u{1F600}", &mut phonemes, &mut tokens)
            .expect("phonemize text with an unmatched character");
        let emoji_ipa =
            core::str::from_utf8(&phonemes[..emoji.phoneme_bytes]).expect("valid IPA UTF-8");
        assert_eq!(emoji_ipa, "h\u{0259}l\u{02C8}O");
        // Empty input is a legal utterance: the template trims and emits nothing,
        // so the only output is the pair of boundary pads.
        let empty = enc_spec
            .phonemize_english("", &mut phonemes, &mut tokens)
            .expect("phonemize empty input");
        assert_eq!(empty.phoneme_bytes, 0);
        assert_eq!(empty.token_count, 2);
        assert_eq!(tokens[0], 0);
        assert_eq!(tokens[1], 0);
        // A hyphenated word is the template's compound rule, which this compact
        // front end does not claim; it says so instead of guessing.
        assert_eq!(
            enc_spec.phonemize_english("well-known", &mut phonemes, &mut tokens),
            Err(KokoroPhonemizerError::UnknownToken)
        );
        // Twenty digits overflow the u64 the expansion works in.
        assert_eq!(
            enc_spec.phonemize_english("99999999999999999999", &mut phonemes, &mut tokens),
            Err(KokoroPhonemizerError::InvalidNumber)
        );
        // The bounded internal word list is 256 bytes and the template spells
        // every fraction digit out, so sixty-two fraction digits overflow it.
        // That is an internal bound, not the caller's buffer, which is why it is
        // no longer reported as one.
        let mut long_fraction = host_std::string::String::from("0.");
        for _ in 0..62 {
            long_fraction.push('1');
        }
        assert_eq!(
            enc_spec.phonemize_english(long_fraction.as_str(), &mut phonemes, &mut tokens),
            Err(KokoroPhonemizerError::WordListOverflow)
        );
        // A spec whose embedded template is not the revision these rules were
        // derived from fails closed before emitting anything.
        let mut template_mismatch = enc_spec;
        template_mismatch.tts_template_fingerprint ^= 1;
        let mut cloned_phonemes = [0x5Au8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
        let mut cloned_tokens = [0x5Au32; KOKORO_MAX_PHONEMIZER_TOKENS];
        assert_eq!(
            template_mismatch.phonemize_english("hello", &mut cloned_phonemes, &mut cloned_tokens),
            Err(KokoroPhonemizerError::UnsupportedTemplate)
        );
        assert!(cloned_phonemes.iter().all(|&value| value == 0x5A));
        assert!(cloned_tokens.iter().all(|&value| value == 0x5A));

        // A missing vocabulary symbol fails closed on the device path.
        let mut broken_spec = enc_spec;
        let schwa_index = KOKORO_UNICODE_TOKEN_SYMBOLS
            .iter()
            .position(|symbol| *symbol == "\u{0259}")
            .expect("schwa in Unicode token inventory");
        broken_spec.unicode_token_map[schwa_index] = 0;
        let mut poisoned_phonemes = [0xA5u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
        let mut poisoned_tokens = [0xA5u32; KOKORO_MAX_PHONEMIZER_TOKENS];
        assert_eq!(
            broken_spec.phonemize_english("hello", &mut poisoned_phonemes, &mut poisoned_tokens),
            Err(KokoroPhonemizerError::UnknownToken)
        );
        assert!(poisoned_phonemes.iter().all(|&value| value == 0xA5));
        assert!(poisoned_tokens.iter().all(|&value| value == 0xA5));
    }

    /// A specification that carries the template revision the front end
    /// checks and a vocabulary that resolves every symbol the front end can
    /// emit.
    ///
    /// The segment rules depend on the template revision, not on the weights,
    /// so they can be measured without the 82 MB checkpoint. The checkpoint's
    /// own vocabulary is measured separately, by
    /// `kokoro_english_phonemizer_matches_embedded_template_and_real_vocabulary`,
    /// which needs the real artifact.
    fn host_phonemizer_spec() -> KokoroEncoderSpec {
        let mut ascii_token_map = [0u16; 128];
        for (index, value) in ascii_token_map.iter_mut().enumerate() {
            *value = (index + 1) as u16;
        }
        let mut unicode_token_map = [0u16; KOKORO_UNICODE_TOKEN_SYMBOL_COUNT];
        for (index, value) in unicode_token_map.iter_mut().enumerate() {
            *value = (index + 1) as u16;
        }
        KokoroEncoderSpec {
            block_count: 0,
            context_length: 0,
            embedding_length: 0,
            feed_forward_length: 0,
            head_count: 0,
            layer_norm_eps: 0.0,
            vocab_size: KOKORO_VOCAB_SIZE as u32,
            tensor_count: 0,
            alignment: DEFAULT_ALIGNMENT,
            data_start: 0,
            ascii_token_map,
            unicode_token_map,
            tts_template_fingerprint: KOKORO_TTS_TEMPLATE_FNV1A64,
            token_embd: KokoroTensorSlice::EMPTY,
            position_embd: KokoroTensorSlice::EMPTY,
            token_embd_norm_w: KokoroTensorSlice::EMPTY,
            token_embd_norm_b: KokoroTensorSlice::EMPTY,
            token_embd_proj_w: KokoroTensorSlice::EMPTY,
            token_embd_proj_b: KokoroTensorSlice::EMPTY,
            blk0_attn_q_w: KokoroTensorSlice::EMPTY,
            blk0_attn_q_b: KokoroTensorSlice::EMPTY,
            blk0_attn_k_w: KokoroTensorSlice::EMPTY,
            blk0_attn_k_b: KokoroTensorSlice::EMPTY,
            blk0_attn_v_w: KokoroTensorSlice::EMPTY,
            blk0_attn_v_b: KokoroTensorSlice::EMPTY,
            blk0_attn_out_w: KokoroTensorSlice::EMPTY,
            blk0_attn_out_b: KokoroTensorSlice::EMPTY,
            blk0_attn_out_norm_w: KokoroTensorSlice::EMPTY,
            blk0_attn_out_norm_b: KokoroTensorSlice::EMPTY,
            blk0_ffn_up_w: KokoroTensorSlice::EMPTY,
            blk0_ffn_up_b: KokoroTensorSlice::EMPTY,
            blk0_ffn_down_w: KokoroTensorSlice::EMPTY,
            blk0_ffn_down_b: KokoroTensorSlice::EMPTY,
            blk0_layer_out_norm_w: KokoroTensorSlice::EMPTY,
            blk0_layer_out_norm_b: KokoroTensorSlice::EMPTY,
        }
    }

    /// The front end's segment rules, measured against the checkpoint's own
    /// template.
    ///
    /// The template scans the utterance into segments and then reads each one
    /// (`tokenizer.chat_template.tts`, lines 494-584). Four of those rules
    /// decide what happens between the segments: the whitespace of an
    /// unmatched run is kept (line 548), the GLUE rules put one space
    /// between two adjacent glued segments (line 578), unmatched text is
    /// deleted (line 548), and the money rule needs a digit after its symbol
    /// (line 496).
    ///
    /// Every expectation below is a string the checkpoint's template produces
    /// for the same input. The expectations were measured by rendering that
    /// template with the checkpoint's own dictionaries, not by reading the
    /// port's answer back.
    #[test]
    fn kokoro_phonemizer_follows_the_template_segment_rules() {
        let spec = host_phonemizer_spec();

        // The whitespace in front of a punctuation mark belongs to the
        // unmatched run that carries it, so the template keeps it: the
        // punctuation is not in the GLUE list, and the GLUE rule only ever
        // adds a space.
        assert_eq!(
            host_phonemize(&spec, "one ( two ) three"),
            "w\u{02C8}\u{028C}n ( t\u{02C8}u ) \u{03B8}\u{0279}\u{02C8}i"
        );
        assert_eq!(
            host_phonemize(&spec, "one - two"),
            "w\u{02C8}\u{028C}n \u{2014} t\u{02C8}u"
        );
        assert_eq!(
            host_phonemize(&spec, "dash -- test"),
            "d\u{02C8}\u{00E6}\u{0283} \u{2014} t\u{02C8}\u{025B}st"
        );
        assert_eq!(
            host_phonemize(&spec, "one...two"),
            "w\u{02C8}\u{028C}n...t\u{02C8}u"
        );
        assert_eq!(
            host_phonemize(&spec, "one \u{2026} two"),
            "w\u{02C8}\u{028C}n \u{2026} t\u{02C8}u"
        );
        assert_eq!(
            host_phonemize(&spec, "one , two"),
            "w\u{02C8}\u{028C}n , t\u{02C8}u"
        );
        assert_eq!(
            host_phonemize(&spec, "one,two"),
            "w\u{02C8}\u{028C}n,t\u{02C8}u"
        );

        // A character no rule matches is unmatched text, and the template
        // deletes it. The whitespace around it stays, and the two spaces of
        // "one / two" are the two the template keeps: the unmatched run is
        // " / ", and only its non-whitespace characters are deleted.
        assert_eq!(
            host_phonemize(&spec, "[one two]"),
            "w\u{02C8}\u{028C}n t\u{02C8}u"
        );
        assert_eq!(
            host_phonemize(&spec, "one [ two ]"),
            "w\u{02C8}\u{028C}n  t\u{02C8}u"
        );
        assert_eq!(
            host_phonemize(&spec, "one / two"),
            "w\u{02C8}\u{028C}n  t\u{02C8}u"
        );

        // The money rule needs a digit after its symbol, so a symbol with no
        // amount is unmatched text: "$.50" is the number ".50", read "point
        // five zero", and a bare "$" is nothing at all.
        assert_eq!(
            host_phonemize(&spec, "$.50"),
            "pYnt f\u{02C8}Iv z\u{02C8}\u{026A}\u{0279}O"
        );
        assert_eq!(host_phonemize(&spec, "$."), ".");
        assert_eq!(host_phonemize(&spec, "$"), "");

        // Two adjacent glued segments get the template's one space, and a
        // dropped character between them takes that space away: "50/50" is
        // two numbers with no space between them, because the unmatched
        // "/" ends the glue chain.
        assert_eq!(
            host_phonemize(&spec, "20%"),
            "tw\u{02C8}\u{025B}nti p\u{0259}\u{0279}s\u{02C8}\u{025B}nt"
        );
        assert_eq!(
            host_phonemize(&spec, "50/50"),
            "f\u{02C8}\u{026A}ftif\u{02C8}\u{026A}fti"
        );

        // The number rules carry no apostrophe form of `-ed`: "8'd" is the
        // number eight, a deleted apostrophe and the letter "d". The letter
        // itself is read by the compact lexicon's fallback, which is the
        // approximation this front end documents.
        assert_eq!(host_phonemize(&spec, "8'd"), "\u{02C8}Atd");
    }

    // WHY the input is 128 letters plus an apostrophe: 129 bytes still sits inside
    // the 256-byte input cap, so the word scan reaches `word_len == 128` with an
    // apostrophe still to write. Before the guard existed that write landed one
    // byte past `[u8; 128]` and took the service down, because a panic in this
    // `no_std` daemon has no recovery path.
    #[test]
    fn kokoro_phonemizer_rejects_an_apostrophe_at_the_word_bound() {
        let enc_path = resolve_depot_model("kokoro-82m.gguf")
            .expect("models/kokoro-82m.gguf is required for the Kokoro phonemizer contract");
        let mut enc_reader =
            HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");

        let mut letters_and_apostrophe = [0u8; KOKORO_MAX_WORD_BYTES + 1];
        letters_and_apostrophe[..KOKORO_MAX_WORD_BYTES].fill(b'a');
        letters_and_apostrophe[KOKORO_MAX_WORD_BYTES] = b'\'';
        let overlong_word = core::str::from_utf8(&letters_and_apostrophe)
            .expect("ASCII letters plus an apostrophe");
        let mut phonemes = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
        let mut tokens = [0u32; KOKORO_MAX_PHONEMIZER_TOKENS];
        assert_eq!(
            enc_spec.phonemize_english(overlong_word, &mut phonemes, &mut tokens),
            Err(KokoroPhonemizerError::InputTooLong)
        );

        // A short word with a possessive still takes the apostrophe path, and
        // reads as the plural of the stem per the template's `'s` rule.
        assert_eq!(
            host_phonemize(&enc_spec, "dog's"),
            "d\u{02C8}\u{0254}\u{0261}z"
        );
    }

    // WHY this test exists at all: the `voiced` daemon runs this front end on a
    // kernel-allocated user thread stack -- `USER_STACK_SIZE` is 256 KiB with a
    // 4 KiB guard page under it, and `map_user_thread_stack` hands each thread
    // its own stack on a 1 MiB stride (`kernel/src/task/user.rs`). Every buffer
    // of the phonemizer is a stack resident of that path, not a heap object, so
    // growing one has to fail here rather than fault on the device.
    //
    /// WHY 128 KiB and not the measured number: measured on the host (x86-64,
    /// opt-level 3) with the stack pre-consumed until the call overflowed, the
    /// deepest path -- `phonemize_english` nesting `kokoro_append_number` over
    /// the longest expansion that still fits `u64` -- needs about 60 KiB
    /// including the caller's own phoneme and token buffers. That is a quarter
    /// of the daemon's thread stack, so the budget is set at half of it: slack
    /// for a different toolchain, not a licence to grow the buffers.
    #[test]
    fn kokoro_phonemizer_fits_the_voiced_thread_stack_budget() {
        let enc_path = resolve_depot_model("kokoro-82m.gguf")
            .expect("models/kokoro-82m.gguf is required for the Kokoro phonemizer contract");
        let spec = {
            let mut enc_reader =
                HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
            probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf")
        };
        // The longest expansion the number path can build: `u64::MAX` reaches
        // every scale word, and `1984's` and `42nd` add the suffix rules.
        let utterance = "18446744073709551615 and 1984's xylophonic checking ticking running";
        let handle = host_std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let owner = host_std::string::String::from(utterance);
                let mut phonemes = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
                let mut tokens = [0u32; KOKORO_MAX_PHONEMIZER_TOKENS];
                spec.phonemize_english(&owner, &mut phonemes, &mut tokens)
                    .map(|result| result.token_count)
            })
            .expect("spawn the bounded-stack thread");
        let tokens = handle
            .join()
            .expect("the phonemizer must fit a 128 KiB thread stack")
            .expect("the worst-case utterance must phonemize on a bounded stack");
        assert!(
            tokens > 100,
            "the worst-case utterance must be non-trivial, got {tokens}"
        );
    }

    #[test]
    fn bilstm_bidirectional_state_sensitivity() {
        let seq_len = 3;
        let in_dim = 2;
        let hidden = 2;
        let gate_dim = 4 * hidden;

        let mut w_ih = alloc::vec![0.0f32; gate_dim * in_dim];
        // Make input drive all gates (i, f, g, o) for hidden units 0 and 1.
        for g in 0..gate_dim {
            w_ih[g * in_dim] = 0.7;
            w_ih[g * in_dim + 1] = -0.4;
        }
        let b_ih = alloc::vec![0.1f32; gate_dim];
        let mut w_hh = alloc::vec![0.0f32; gate_dim * hidden];
        for g in 0..gate_dim {
            w_hh[g * hidden] = 0.5;
            w_hh[g * hidden + 1] = 0.3;
        }
        let b_hh = alloc::vec![0.0f32; gate_dim];

        let dir = LstmWeights {
            w_ih: &w_ih,
            b_ih: &b_ih,
            w_hh: &w_hh,
            b_hh: &b_hh,
        };
        let bi = BiLstmWeights { fwd: dir, bwd: dir };

        let x_a = [1.0f32, 0.5, -0.5, 1.0, 0.2, -0.8];
        let mut x_future_changed = x_a;
        x_future_changed[4] = -2.0; // change t=2 only
        x_future_changed[5] = 2.0;

        let mut out_a = alloc::vec![0.0f32; seq_len * 2 * hidden];
        let mut out_b = alloc::vec![0.0f32; seq_len * 2 * hidden];
        let mut scratch = alloc::vec![0.0f32; bilstm_scratch_len(hidden)];

        bilstm_layer(&x_a, seq_len, in_dim, hidden, &bi, &mut out_a, &mut scratch)
            .expect("bilstm a");
        bilstm_layer(
            &x_future_changed,
            seq_len,
            in_dim,
            hidden,
            &bi,
            &mut out_b,
            &mut scratch,
        )
        .expect("bilstm b");

        // Forward half at t=0 must be identical when only t=2 changed.
        for j in 0..hidden {
            assert!(
                (out_a[j] - out_b[j]).abs() < 1e-6,
                "forward t=0 changed by future t=2"
            );
        }
        // Backward half at t=0 MUST differ when t=2 changed.
        let bwd_diff: f32 = (hidden..2 * hidden)
            .map(|j| (out_a[j] - out_b[j]).abs())
            .sum();
        assert!(
            bwd_diff > 1e-3,
            "backward t=0 must reflect t=2 change, diff={bwd_diff}"
        );
    }

    #[test]
    fn adain1d_and_resblock1d_style_conditioning() {
        let channels = 2;
        let seq_len = 4;
        // fc_w: [2*C, style_dim] = [4, 2]; gamma0 = s0, gamma1 = s1, beta0 = 2*s0, beta1 = -s1
        let fc_w = [
            1.0f32, 0.0, // gamma[0]
            0.0, 1.0, // gamma[1]
            2.0, 0.0, // beta[0]
            0.0, -1.0, // beta[1]
        ];
        let fc_b = [0.0f32; 4];
        let adain_w = AdaIN1dWeights {
            fc_w: &fc_w,
            fc_b: &fc_b,
        };

        let x = [
            1.0f32, 2.0, 3.0, 4.0, // ch 0: mean=2.5, std=sqrt(1.25)
            -2.0, 0.0, 2.0, 0.0, // ch 1: mean=0.0, std=sqrt(2.0)
        ];
        let style_zero = [0.0f32, 0.0];
        let mut out_zero = [0.0f32; 8];
        let mut adain_scratch = [0.0f32; adain1d_scratch_len(2)];
        adain1d(
            &x,
            channels,
            seq_len,
            &style_zero,
            &adain_w,
            1e-5,
            &mut out_zero,
            &mut adain_scratch,
        )
        .expect("adain1d zero style");

        // With zero style (gamma=0, beta=0), each channel is normalized to mean ~0, var ~1.
        for c in 0..channels {
            let ch = &out_zero[c * seq_len..(c + 1) * seq_len];
            let mean: f32 = ch.iter().sum::<f32>() / (seq_len as f32);
            let var: f32 =
                ch.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / (seq_len as f32);
            assert!(mean.abs() < 1e-5, "zero-style mean should be 0, got {mean}");
            assert!(
                (var - 1.0).abs() < 1e-3,
                "zero-style var should be 1, got {var}"
            );
        }

        // With style=[0.5, -0.25]: ch0 gets scale=1.5, shift=1.0; ch1 gets scale=0.75, shift=0.25.
        let style_a = [0.5f32, -0.25];
        let mut out_styled = [0.0f32; 8];
        adain1d(
            &x,
            channels,
            seq_len,
            &style_a,
            &adain_w,
            1e-5,
            &mut out_styled,
            &mut adain_scratch,
        )
        .expect("adain1d styled");
        let ch0_mean: f32 = out_styled[0..seq_len].iter().sum::<f32>() / (seq_len as f32);
        let ch1_mean: f32 = out_styled[seq_len..2 * seq_len].iter().sum::<f32>() / (seq_len as f32);
        assert!(
            (ch0_mean - 1.0).abs() < 1e-5,
            "ch0 mean should equal beta[0]=1.0, got {ch0_mean}"
        );
        assert!(
            (ch1_mean - 0.25).abs() < 1e-5,
            "ch1 mean should equal beta[1]=0.25, got {ch1_mean}"
        );

        // Exercise full AdaINResBlock1d with dilated conv (k=3, dilation=2) + leaky-ReLU + residual.
        let conv_w = alloc::vec![0.2f32; channels * channels * 3];
        let conv_b = alloc::vec![0.05f32; channels];
        let res_blk = AdaINResBlock1dWeights {
            adain1: adain_w,
            conv1_w: &conv_w,
            conv1_b: &conv_b,
            adain2: adain_w,
            conv2_w: &conv_w,
            conv2_b: &conv_b,
            kernel_size: 3,
            dilation: 2,
        };
        let mut res_a = x;
        let mut res_b = x;
        let mut res_scratch = alloc::vec![0.0f32; adain_resblock1d_scratch_len(channels, seq_len)];
        adain_resblock1d(
            &mut res_a,
            channels,
            seq_len,
            &style_zero,
            &res_blk,
            0.1,
            1e-5,
            &mut res_scratch,
        )
        .expect("resblock zero style");
        adain_resblock1d(
            &mut res_b,
            channels,
            seq_len,
            &style_a,
            &res_blk,
            0.1,
            1e-5,
            &mut res_scratch,
        )
        .expect("resblock styled");
        let style_diff: f32 = res_a
            .iter()
            .zip(res_b.iter())
            .map(|(a, b)| (a - b).abs())
            .sum();
        assert!(
            style_diff > 0.1,
            "AdaINResBlock1d must condition on style, diff={style_diff}"
        );
    }

    #[test]
    fn duration_predictor_real_gguf_weights() {
        let enc_path = require_depot_model("kokoro-82m.gguf");
        let dec_path = require_depot_model("mmproj-Kokoro-82M-F16.gguf");
        let mut enc_reader =
            HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");

        let mut dec_reader = HostFileReader(
            host_std::fs::File::open(&dec_path).expect("open mmproj-Kokoro-82M-F16.gguf"),
        );
        let dec_spec = probe_kokoro_decoder(&mut dec_reader).expect("probe mmproj");
        assert!(dec_spec.pred_dur_lstm.is_complete());
        assert!(dec_spec.pred_shared_lstm.is_complete());
        assert!(dec_spec.duration_proj_b.present);
        assert!(dec_spec.pred_text_enc_lstms.iter().all(|l| l.is_complete()));
        assert!(dec_spec
            .pred_text_enc_adains
            .iter()
            .all(|a| a.is_complete()));

        let mut tokens = [0u32; 8];
        let tok_n = enc_spec.tokenize_ascii("hi!", &mut tokens);
        assert_eq!(tok_n, 3);
        let mut hidden = [[0.0f32; KOKORO_HIDDEN_DIM]; 3];
        let encoded_n =
            encode_kokoro_tokens(&mut enc_reader, &enc_spec, &tokens[..tok_n], 2, &mut hidden)
                .expect("encode kokoro tokens");
        assert_eq!(encoded_n, 3);

        let mut durations = [0.0f32; 3];
        let dur_n = predict_kokoro_durations(
            &mut dec_reader,
            &dec_spec,
            &hidden[..encoded_n],
            &mut durations,
        )
        .expect("predict Kokoro durations");
        assert_eq!(dur_n, 3);
        for &d in &durations {
            assert!(d.is_finite() && d > 0.0 && d < 50.0, "invalid duration {d}");
        }
    }

    #[test]
    fn f0_n_prosody_predictor_real_gguf_weights() {
        let enc_path = require_depot_model("kokoro-82m.gguf");
        let dec_path = require_depot_model("mmproj-Kokoro-82M-F16.gguf");
        let mut enc_reader =
            HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");
        let mut dec_reader = HostFileReader(
            host_std::fs::File::open(&dec_path).expect("open mmproj-Kokoro-82M-F16.gguf"),
        );
        let dec_spec = probe_kokoro_decoder(&mut dec_reader).expect("probe mmproj");

        let mut tokens = [0u32; 4];
        let tok_n = enc_spec.tokenize_ascii("hi", &mut tokens);
        assert_eq!(tok_n, 2);
        let mut hidden = [[0.0f32; KOKORO_HIDDEN_DIM]; 2];
        let encoded_n =
            encode_kokoro_tokens(&mut enc_reader, &enc_spec, &tokens[..tok_n], 2, &mut hidden)
                .expect("encode kokoro tokens");

        let mut durations = [0.0f32; 2];
        let mut d_feats = alloc::vec![0.0f32; encoded_n * KOKORO_ACOUSTIC_DIM];
        predict_kokoro_durations_with_features(
            &mut dec_reader,
            &dec_spec,
            &hidden[..encoded_n],
            &mut durations,
            Some(&mut d_feats),
        )
        .expect("predict durations + features");

        let max_frames = 8usize;
        let mut aligned = alloc::vec![0.0f32; max_frames * KOKORO_ACOUSTIC_DIM];
        let total_frames = expand_kokoro_alignment(
            &d_feats,
            encoded_n,
            KOKORO_ACOUSTIC_DIM,
            &durations,
            &mut aligned,
            max_frames,
        )
        .expect("expand alignment");
        assert!(total_frames >= encoded_n && total_frames <= max_frames);

        let mut f0 = alloc::vec![0.0f32; 2 * total_frames];
        let mut n = alloc::vec![0.0f32; 2 * total_frames];
        let mut scratch = alloc::vec![0.0f32; predict_kokoro_f0_n_scratch_len(total_frames)];
        let out_frames = predict_kokoro_f0_n(
            &mut dec_reader,
            &dec_spec,
            encoded_n,
            &aligned[..total_frames * KOKORO_ACOUSTIC_DIM],
            total_frames,
            &mut f0,
            &mut n,
            &mut scratch,
        )
        .expect("predict F0/N curves");
        assert_eq!(out_frames, 2 * total_frames);
        assert!(f0.iter().all(|v| v.is_finite()));
        assert!(n.iter().all(|v| v.is_finite()));
        let f0_var: f32 = f0.windows(2).map(|w| (w[0] - w[1]).abs()).sum();
        assert!(
            f0_var > 1e-4,
            "F0 contour must vary over frames, var={f0_var}"
        );
    }

    #[test]
    fn text_encoder_and_acoustic_decoder_real_gguf_weights() {
        let enc_path = require_depot_model("kokoro-82m.gguf");
        let dec_path = require_depot_model("mmproj-Kokoro-82M-F16.gguf");
        let mut enc_reader =
            HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");
        let mut dec_reader = HostFileReader(
            host_std::fs::File::open(&dec_path).expect("open mmproj-Kokoro-82M-F16.gguf"),
        );
        let dec_spec = probe_kokoro_decoder(&mut dec_reader).expect("probe mmproj");

        let mut tokens = [0u32; 4];
        let tok_n = enc_spec.tokenize_ascii("hi!", &mut tokens);
        assert_eq!(tok_n, 3);
        let mut hidden = [[0.0f32; KOKORO_HIDDEN_DIM]; 3];
        let encoded_n =
            encode_kokoro_tokens(&mut enc_reader, &enc_spec, &tokens[..tok_n], 2, &mut hidden)
                .expect("encode kokoro tokens");

        let mut durations = [0.0f32; 3];
        let mut d_feats = alloc::vec![0.0f32; encoded_n * KOKORO_ACOUSTIC_DIM];
        predict_kokoro_durations_with_features(
            &mut dec_reader,
            &dec_spec,
            &hidden[..encoded_n],
            &mut durations,
            Some(&mut d_feats),
        )
        .expect("predict durations + features");

        let max_frames = 6usize;
        let mut aligned_d = alloc::vec![0.0f32; max_frames * KOKORO_ACOUSTIC_DIM];
        let total_frames = expand_kokoro_alignment(
            &d_feats,
            encoded_n,
            KOKORO_ACOUSTIC_DIM,
            &durations,
            &mut aligned_d,
            max_frames,
        )
        .expect("expand alignment d");

        let mut f0 = alloc::vec![0.0f32; 2 * total_frames];
        let mut n = alloc::vec![0.0f32; 2 * total_frames];
        let mut f0_scratch = alloc::vec![0.0f32; predict_kokoro_f0_n_scratch_len(total_frames)];
        predict_kokoro_f0_n(
            &mut dec_reader,
            &dec_spec,
            encoded_n,
            &aligned_d[..total_frames * KOKORO_ACOUSTIC_DIM],
            total_frames,
            &mut f0,
            &mut n,
            &mut f0_scratch,
        )
        .expect("predict F0/N");

        let mut text_enc_out = alloc::vec![0.0f32; encoded_n * KOKORO_ACOUSTIC_DIM];
        let text_n = encode_kokoro_text_encoder(
            &mut dec_reader,
            &dec_spec,
            &tokens[..tok_n],
            &mut text_enc_out,
        )
        .expect("encode text encoder");
        assert_eq!(text_n, encoded_n);

        let mut aligned_asr = alloc::vec![0.0f32; total_frames * KOKORO_ACOUSTIC_DIM];
        let asr_frames = expand_kokoro_alignment(
            &text_enc_out,
            encoded_n,
            KOKORO_ACOUSTIC_DIM,
            &durations,
            &mut aligned_asr,
            total_frames,
        )
        .expect("expand alignment asr");
        assert_eq!(asr_frames, total_frames);

        let mut dec_out = alloc::vec![0.0f32; KOKORO_ACOUSTIC_DIM * 2 * total_frames];
        let mut dec_scratch =
            alloc::vec![0.0f32; decode_kokoro_acoustic_features_scratch_len(total_frames)];
        let out_frames = decode_kokoro_acoustic_features(
            &mut dec_reader,
            &dec_spec,
            encoded_n,
            &aligned_asr,
            &f0,
            &n,
            total_frames,
            &mut dec_out,
            &mut dec_scratch,
        )
        .expect("decode Kokoro acoustic features");
        assert_eq!(out_frames, 2 * total_frames);
        assert!(dec_out.iter().all(|v| v.is_finite()));
        let energy: f32 = dec_out.iter().map(|v| v * v).sum();
        assert!(
            energy > 1.0,
            "acoustic decoder output must be non-trivial, energy={energy}"
        );
    }

    #[test]
    fn end_to_end_kokoro_waveform_real_gguf_weights() {
        let enc_path = require_depot_model("kokoro-82m.gguf");
        let dec_path = require_depot_model("mmproj-Kokoro-82M-F16.gguf");
        let mut enc_reader =
            HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");
        let mut dec_reader = HostFileReader(
            host_std::fs::File::open(&dec_path).expect("open mmproj-Kokoro-82M-F16.gguf"),
        );
        let dec_spec = probe_kokoro_decoder(&mut dec_reader).expect("probe mmproj");

        let mut tokens = [0u32; KOKORO_MAX_SEQ_LEN];
        let mut phonemes = [0u8; KOKORO_MAX_PHONEMIZER_OUTPUT_BYTES];
        let tok_n = enc_spec
            .phonemize_english("hi!", &mut phonemes, &mut tokens)
            .expect("phonemize hi!")
            .token_count;
        assert!(tok_n <= KOKORO_MAX_SEQ_LEN);
        let mut hidden = [[0.0f32; KOKORO_HIDDEN_DIM]; KOKORO_MAX_SEQ_LEN];
        let encoded_n = encode_kokoro_tokens(
            &mut enc_reader,
            &enc_spec,
            &tokens[..tok_n],
            2,
            &mut hidden[..tok_n],
        )
        .expect("encode kokoro tokens");

        let mut durations = [0.0f32; KOKORO_MAX_SEQ_LEN];
        let mut d_feats = alloc::vec![0.0f32; encoded_n * KOKORO_ACOUSTIC_DIM];
        predict_kokoro_durations_with_features(
            &mut dec_reader,
            &dec_spec,
            &hidden[..encoded_n],
            &mut durations,
            Some(&mut d_feats),
        )
        .expect("predict durations");

        let total_frames = 2usize;
        let mut aligned_d = alloc::vec![0.0f32; total_frames * KOKORO_ACOUSTIC_DIM];
        expand_kokoro_alignment(
            &d_feats,
            encoded_n,
            KOKORO_ACOUSTIC_DIM,
            &durations,
            &mut aligned_d,
            total_frames,
        )
        .expect("align d");

        let mut f0 = alloc::vec![0.0f32; 2 * total_frames];
        let mut n = alloc::vec![0.0f32; 2 * total_frames];
        let mut f0_scratch = alloc::vec![0.0f32; predict_kokoro_f0_n_scratch_len(total_frames)];
        predict_kokoro_f0_n(
            &mut dec_reader,
            &dec_spec,
            encoded_n,
            &aligned_d,
            total_frames,
            &mut f0,
            &mut n,
            &mut f0_scratch,
        )
        .expect("predict F0/N");

        let mut text_enc_out = alloc::vec![0.0f32; encoded_n * KOKORO_ACOUSTIC_DIM];
        encode_kokoro_text_encoder(
            &mut dec_reader,
            &dec_spec,
            &tokens[..tok_n],
            &mut text_enc_out,
        )
        .expect("text encoder");
        let mut aligned_asr = alloc::vec![0.0f32; total_frames * KOKORO_ACOUSTIC_DIM];
        expand_kokoro_alignment(
            &text_enc_out,
            encoded_n,
            KOKORO_ACOUSTIC_DIM,
            &durations,
            &mut aligned_asr,
            total_frames,
        )
        .expect("align asr");

        let mut dec_out = alloc::vec![0.0f32; KOKORO_ACOUSTIC_DIM * 2 * total_frames];
        let mut dec_scratch =
            alloc::vec![0.0f32; decode_kokoro_acoustic_features_scratch_len(total_frames)];
        decode_kokoro_acoustic_features(
            &mut dec_reader,
            &dec_spec,
            encoded_n,
            &aligned_asr,
            &f0,
            &n,
            total_frames,
            &mut dec_out,
            &mut dec_scratch,
        )
        .expect("decode acoustic features");

        let mut pcm = alloc::vec![0i16; 2 * total_frames * 300 + KOKORO_ISTFT_N_FFT];
        let mut gen_scratch =
            alloc::vec![0.0f32; generate_kokoro_waveform_scratch_len(total_frames)];
        let n_samples = generate_kokoro_waveform(
            &mut dec_reader,
            &dec_spec,
            encoded_n,
            &dec_out,
            &f0,
            total_frames,
            &mut pcm,
            &mut gen_scratch,
        )
        .expect("generate Kokoro waveform");
        assert!(n_samples >= 2 * total_frames * 300);
        let sum_sq: f64 = pcm[..n_samples]
            .iter()
            .map(|&s| {
                let f = (s as f64) / 32768.0;
                f * f
            })
            .sum();
        let rms = (sum_sq / (n_samples as f64)).sqrt();
        assert!(
            rms > 0.005,
            "synthesized Kokoro PCM must be non-silent, rms={rms}"
        );

        let utt_pcm = synthesize_kokoro_utterance(
            &mut enc_reader,
            &enc_spec,
            &mut dec_reader,
            &dec_spec,
            "hi!",
            total_frames,
            KokoroTextConditioning::EnglishPhonemes,
        )
        .expect("synthesize_kokoro_utterance");
        assert_eq!(utt_pcm.len(), n_samples);
        let legacy_pcm = synthesize_kokoro_utterance(
            &mut enc_reader,
            &enc_spec,
            &mut dec_reader,
            &dec_spec,
            "hi!",
            total_frames,
            KokoroTextConditioning::LegacyAsciiComparison,
        )
        .expect("synthesize legacy ASCII comparison waveform");
        assert_eq!(legacy_pcm.len(), utt_pcm.len());

        let rms = |samples: &[i16]| -> f64 {
            let sum_sq: f64 = samples
                .iter()
                .map(|&sample| {
                    let value = (sample as f64) / 32768.0;
                    value * value
                })
                .sum();
            (sum_sq / (samples.len() as f64)).sqrt()
        };
        let phoneme_rms = rms(&utt_pcm);
        let legacy_rms = rms(&legacy_pcm);
        assert!(
            phoneme_rms > 0.005,
            "phonemized Kokoro PCM must be non-silent, rms={phoneme_rms}"
        );
        assert!(
            legacy_rms > 0.005,
            "legacy ASCII Kokoro PCM must be non-silent, rms={legacy_rms}"
        );
        let difference_rms = (utt_pcm
            .iter()
            .zip(legacy_pcm.iter())
            .map(|(&left, &right)| {
                let difference = (left as i32 - right as i32) as f64 / 32768.0;
                difference * difference
            })
            .sum::<f64>()
            / (utt_pcm.len() as f64))
            .sqrt();
        assert!(
            difference_rms > 0.0001,
            "phonemized and legacy ASCII conditioning must produce different waveforms, difference_rms={difference_rms}"
        );
        host_std::eprintln!(
            "Kokoro real-weight waveform comparison: phoneme_rms={phoneme_rms:.9}, \
             legacy_ascii_rms={legacy_rms:.9}, difference_rms={difference_rms:.9}, \
             samples={}",
            utt_pcm.len()
        );

        let mut mag = [0.0f32; KOKORO_ISTFT_FREQS];
        let mut phase = [0.0f32; KOKORO_ISTFT_FREQS];
        pcm_slice_to_stft_frame(&utt_pcm, 0, total_frames, &mut mag, &mut phase);
        assert!(mag.iter().any(|&m| m > 0.0));
    }
}
