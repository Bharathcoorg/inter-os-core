// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Whisper GGUF probe and partial conv-stem helper for InterOS `voiced`.
//!
//! Zero heap allocation on every path `voiced` runs today. One non-test function
//! in this module does allocate -- `transcribe_whisper_mels_streamed_auto`, which
//! sizes and zero-fills the scratch buffer it is handed -- and it is reachable
//! only behind the disabled `WHISPER_FULL_GRAPH_IMPLEMENTED` gate; see the
//! allocating, gated region in the Platform Truth Contract below. The
//! `#[cfg(test)]` module builds its GGUF fixtures on the host heap, as the
//! contract tests of every other service module in this crate do.
//!
//! Strictly `#![no_std]`. Verifies real Whisper GGUF artifacts
//! (`general.architecture = "whisper"`, `whisper.mel_bins = 80`,
//! encoder conv stem + decoder token embeddings) from VFS, rejecting legacy
//! GGML binaries (`models/ggml-tiny.en.bin`, magic `0x67676d6c`) and absent files
//! truthfully with `STATUS_UNAVAILABLE`.
//!
//! Platform Truth Contract:
//! - What the reachable model-backed function is: `decode_whisper_mels_with_gguf`
//!   averages every mel frame into one mean frame, runs conv1 and conv2 taking
//!   only the centre kernel tap, and scores that vector against the first
//!   `min(inline_token_count, vocab_size)` rows of
//!   `decoder.token_embedding.weight`. No positional embedding, no transformer,
//!   no sequence, no decode loop -- it is a projection, not transcription.
//! - What the gated graph is: the full encoder-decoder transformer
//!   (`transcribe_whisper_mels_streamed` and the streamed block helpers) is
//!   written and unit-tested end to end against a synthetic full-graph GGUF, and
//!   is unreachable while `WHISPER_FULL_GRAPH_IMPLEMENTED` is `false`. Standing
//!   between it and a real transcript is not the constant alone: there is no
//!   verified Whisper GGUF artifact in the depot, nothing its output has ever
//!   been compared against, only the first 64 vocabulary tokens carry text, the
//!   `voiced` IPC loop hands the graph at most 8 mel frames where Whisper's
//!   window is 30 s, and `voiced` holds no `MemoryHeap`.
//!   `docs/WHISPER_GAP_ANALYSIS.md` numbers all of it.
//! - Repository artifact note: `models/ggml-tiny.en.bin` is a legacy GGML
//!   binary (`LEGACY_GGML_MAGIC = 0x67676d6c`), not a verified Whisper GGUF.
//! - Allocating, gated region: while `WHISPER_FULL_GRAPH_IMPLEMENTED` is `false`,
//!   `transcribe_whisper_mels_streamed_auto` is linked into the bare-metal build
//!   but unreachable. `vfs_whisper_provisioned()` and `vfs_decode_whisper_mels()`
//!   fail closed with `STATUS_UNAVAILABLE` without opening a reader, allocating
//!   scratch, or overwriting the caller's text buffer, and the `voiced` IPC loop
//!   refuses the request before even calling them (`voice.rs`). The `voiced`
//!   service's kernel capability policy holds no `MemoryHeap`, so lifting the
//!   gate is a capability decision as well as a code one: it has to arrive with
//!   that authority, or the first allocation faults on a service that was never
//!   given a heap.
//! - Because `WHISPER_FULL_GRAPH_IMPLEMENTED` is `false`, `vfs_whisper_provisioned()`
//!   returns `false` and `vfs_decode_whisper_mels()` fails closed with
//!   `STATUS_UNAVAILABLE`.

use crate::gguf::{align_up, DEFAULT_ALIGNMENT, GGUF_MAGIC, MAX_TENSOR_ALIGNMENT};
use crate::inference::speech::WHISPER_N_MELS;
use crate::inference::{f16_to_f32, f32_cos, f32_exp, f32_ln, f32_sin, f32_sqrt, gelu_tanh};
use super::kokoro::{ByteReader, KokoroError, SliceReader};
#[cfg(target_os = "none")]
use super::kokoro::VfsFileReader;

/// Whether the complete Whisper encoder-decoder transformer transcription graph is
/// wired to the device's VFS entry points and reachable by the `voiced` daemon.
///
/// The graph itself is written and unit-tested behind this gate, so the constant is
/// not a claim that the code is missing -- it is a claim that the platform does not
/// run it. What it withholds is not only code: no verified Whisper GGUF artifact
/// exists in the depot (`models/ggml-tiny.en.bin` is a legacy GGML binary), nothing
/// this graph produces has been compared against a real Whisper output, the inline
/// vocabulary carries text for the first 64 tokens only, the `voiced` IPC loop
/// supplies at most 8 mel frames where the graph expects a 30 s window, and
/// `voiced` holds no `MemoryHeap` capability for the scratch the streamed path
/// allocates. Each of those has to arrive with the gate; see
/// `docs/WHISPER_GAP_ANALYSIS.md`.
pub const WHISPER_FULL_GRAPH_IMPLEMENTED: bool = false;

/// Returns `true` only when the full Whisper transcription graph is implemented.
#[inline]
pub const fn supports_full_transcription() -> bool {
    WHISPER_FULL_GRAPH_IMPLEMENTED
}

/// Canonical VFS paths probed for a verified Whisper GGUF speech recognition model.
pub const WHISPER_GGUF_PATHS: &[&str] = &[
    "/data/models/whisper-tiny.gguf",
    "/storage/models/whisper-tiny.gguf",
    "/system/models/whisper-tiny.gguf",
    "/models/whisper-tiny.gguf",
    "/data/models/whisper-tiny-en.gguf",
    "/storage/models/whisper-tiny-en.gguf",
];

/// Legacy whisper.cpp GGML magic (`b"lmgg"` little-endian `0x67676d6c`).
pub const LEGACY_GGML_MAGIC: u32 = 0x6767_6d6c;

const GGML_TYPE_F32: u32 = 0;
const GGML_TYPE_F16: u32 = 1;
const CURSOR_BUF_BYTES: usize = 8192;
const MAX_WHISPER_EMBED_DIM: usize = 512;
const MAX_INLINE_VOCAB_TOKENS: usize = 64;
const MAX_TOKEN_TEXT_BYTES: usize = 16;

/// Maximum encoder audio context length in OpenAI Whisper (`1500` frames = 30s at 50Hz).
pub const WHISPER_MAX_AUDIO_CTX: usize = 1500;
/// OpenAI Whisper tiny model embedding dimension (`d_model = 384`).
pub const WHISPER_TINY_D_MODEL: usize = 384;
/// OpenAI Whisper End-Of-Transcript (`<|endoftext|>`) token ID.
pub const WHISPER_EOT_TOKEN: u32 = 50257;
/// Maximum Whisper transformer layers supported by `WhisperModelSpec` (tiny=4, base=6, small=12).
pub const WHISPER_MAX_LAYERS: usize = 12;

/// Errors returned by Whisper GGUF probing and decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhisperError {
    Unavailable,
    LegacyGgmlFormat,
    InvalidMagic,
    UnsupportedVersion,
    InvalidMetadata,
    UnsupportedArchitecture,
    MissingTensor,
    InvalidTensorShape,
    IoError,
}

impl From<KokoroError> for WhisperError {
    fn from(err: KokoroError) -> Self {
        match err {
            KokoroError::Unavailable => Self::Unavailable,
            KokoroError::InvalidMagic => Self::InvalidMagic,
            KokoroError::UnsupportedVersion => Self::UnsupportedVersion,
            KokoroError::InvalidMetadata => Self::InvalidMetadata,
            KokoroError::UnsupportedArchitecture => Self::UnsupportedArchitecture,
            KokoroError::MissingTensor => Self::MissingTensor,
            KokoroError::InvalidTensorShape => Self::InvalidTensorShape,
            KokoroError::IoError | KokoroError::InvalidArgument => Self::IoError,
        }
    }
}

/// Verified descriptor for a Whisper GGUF tensor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WhisperTensorSlice {
    pub present: bool,
    pub rel_offset: u64,
    pub file_offset: u64,
    pub dims: [u64; 4],
    pub n_dims: u32,
    pub tensor_type: u32,
}

impl WhisperTensorSlice {
    const EMPTY: Self = Self {
        present: false,
        rel_offset: 0,
        file_offset: 0,
        dims: [0; 4],
        n_dims: 0,
        tensor_type: 0,
    };

    fn finalize(&mut self, data_start: u64) -> Result<(), WhisperError> {
        if self.present {
            self.file_offset = data_start
                .checked_add(self.rel_offset)
                .ok_or(WhisperError::InvalidMetadata)?;
        }
        Ok(())
    }
}

/// Streamed GGUF tensor slices for one multi-head attention sublayer (`key` bias is optional in Whisper).
#[derive(Debug, Clone, Copy)]
pub struct WhisperStreamedMha {
    pub q_w: WhisperTensorSlice,
    pub q_b: WhisperTensorSlice,
    pub k_w: WhisperTensorSlice,
    pub v_w: WhisperTensorSlice,
    pub v_b: WhisperTensorSlice,
    pub out_w: WhisperTensorSlice,
    pub out_b: WhisperTensorSlice,
}

impl WhisperStreamedMha {
    pub const EMPTY: Self = Self {
        q_w: WhisperTensorSlice::EMPTY,
        q_b: WhisperTensorSlice::EMPTY,
        k_w: WhisperTensorSlice::EMPTY,
        v_w: WhisperTensorSlice::EMPTY,
        v_b: WhisperTensorSlice::EMPTY,
        out_w: WhisperTensorSlice::EMPTY,
        out_b: WhisperTensorSlice::EMPTY,
    };

    fn finalize_if_present(&mut self, data_start: u64) -> Result<(), WhisperError> {
        for t in [
            &mut self.q_w,
            &mut self.q_b,
            &mut self.k_w,
            &mut self.v_w,
            &mut self.v_b,
            &mut self.out_w,
            &mut self.out_b,
        ] {
            if t.present {
                t.finalize(data_start)?;
            }
        }
        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.q_w.present
            && self.q_b.present
            && self.k_w.present
            && self.v_w.present
            && self.v_b.present
            && self.out_w.present
            && self.out_b.present
    }

    fn parse_field(&mut self, field: &[u8], slice: WhisperTensorSlice) {
        match field {
            b"query.weight" => self.q_w = slice,
            b"query.bias" => self.q_b = slice,
            b"key.weight" => self.k_w = slice,
            b"value.weight" => self.v_w = slice,
            b"value.bias" => self.v_b = slice,
            b"out.weight" => self.out_w = slice,
            b"out.bias" => self.out_b = slice,
            _ => {}
        }
    }
}

/// Streamed GGUF tensor slices for one Whisper encoder transformer block.
#[derive(Debug, Clone, Copy)]
pub struct WhisperStreamedEncoderBlock {
    pub attn_ln_w: WhisperTensorSlice,
    pub attn_ln_b: WhisperTensorSlice,
    pub attn: WhisperStreamedMha,
    pub mlp_ln_w: WhisperTensorSlice,
    pub mlp_ln_b: WhisperTensorSlice,
    pub mlp_fc1_w: WhisperTensorSlice,
    pub mlp_fc1_b: WhisperTensorSlice,
    pub mlp_fc2_w: WhisperTensorSlice,
    pub mlp_fc2_b: WhisperTensorSlice,
}

impl WhisperStreamedEncoderBlock {
    pub const EMPTY: Self = Self {
        attn_ln_w: WhisperTensorSlice::EMPTY,
        attn_ln_b: WhisperTensorSlice::EMPTY,
        attn: WhisperStreamedMha::EMPTY,
        mlp_ln_w: WhisperTensorSlice::EMPTY,
        mlp_ln_b: WhisperTensorSlice::EMPTY,
        mlp_fc1_w: WhisperTensorSlice::EMPTY,
        mlp_fc1_b: WhisperTensorSlice::EMPTY,
        mlp_fc2_w: WhisperTensorSlice::EMPTY,
        mlp_fc2_b: WhisperTensorSlice::EMPTY,
    };

    fn finalize_if_present(&mut self, data_start: u64) -> Result<(), WhisperError> {
        for t in [
            &mut self.attn_ln_w,
            &mut self.attn_ln_b,
            &mut self.mlp_ln_w,
            &mut self.mlp_ln_b,
            &mut self.mlp_fc1_w,
            &mut self.mlp_fc1_b,
            &mut self.mlp_fc2_w,
            &mut self.mlp_fc2_b,
        ] {
            if t.present {
                t.finalize(data_start)?;
            }
        }
        self.attn.finalize_if_present(data_start)
    }

    fn is_complete(&self) -> bool {
        self.attn_ln_w.present
            && self.attn_ln_b.present
            && self.attn.is_complete()
            && self.mlp_ln_w.present
            && self.mlp_ln_b.present
            && self.mlp_fc1_w.present
            && self.mlp_fc1_b.present
            && self.mlp_fc2_w.present
            && self.mlp_fc2_b.present
    }

    fn parse_field(&mut self, field: &[u8], slice: WhisperTensorSlice) {
        if let Some(sub) = field.strip_prefix(b"attn.") {
            self.attn.parse_field(sub, slice);
        } else {
            match field {
                b"attn_ln.weight" => self.attn_ln_w = slice,
                b"attn_ln.bias" => self.attn_ln_b = slice,
                b"mlp_ln.weight" => self.mlp_ln_w = slice,
                b"mlp_ln.bias" => self.mlp_ln_b = slice,
                b"mlp.0.weight" => self.mlp_fc1_w = slice,
                b"mlp.0.bias" => self.mlp_fc1_b = slice,
                b"mlp.2.weight" => self.mlp_fc2_w = slice,
                b"mlp.2.bias" => self.mlp_fc2_b = slice,
                _ => {}
            }
        }
    }
}

/// Streamed GGUF tensor slices for one Whisper decoder transformer block.
#[derive(Debug, Clone, Copy)]
pub struct WhisperStreamedDecoderBlock {
    pub attn_ln_w: WhisperTensorSlice,
    pub attn_ln_b: WhisperTensorSlice,
    pub self_attn: WhisperStreamedMha,
    pub cross_attn_ln_w: WhisperTensorSlice,
    pub cross_attn_ln_b: WhisperTensorSlice,
    pub cross_attn: WhisperStreamedMha,
    pub mlp_ln_w: WhisperTensorSlice,
    pub mlp_ln_b: WhisperTensorSlice,
    pub mlp_fc1_w: WhisperTensorSlice,
    pub mlp_fc1_b: WhisperTensorSlice,
    pub mlp_fc2_w: WhisperTensorSlice,
    pub mlp_fc2_b: WhisperTensorSlice,
}

impl WhisperStreamedDecoderBlock {
    pub const EMPTY: Self = Self {
        attn_ln_w: WhisperTensorSlice::EMPTY,
        attn_ln_b: WhisperTensorSlice::EMPTY,
        self_attn: WhisperStreamedMha::EMPTY,
        cross_attn_ln_w: WhisperTensorSlice::EMPTY,
        cross_attn_ln_b: WhisperTensorSlice::EMPTY,
        cross_attn: WhisperStreamedMha::EMPTY,
        mlp_ln_w: WhisperTensorSlice::EMPTY,
        mlp_ln_b: WhisperTensorSlice::EMPTY,
        mlp_fc1_w: WhisperTensorSlice::EMPTY,
        mlp_fc1_b: WhisperTensorSlice::EMPTY,
        mlp_fc2_w: WhisperTensorSlice::EMPTY,
        mlp_fc2_b: WhisperTensorSlice::EMPTY,
    };

    fn finalize_if_present(&mut self, data_start: u64) -> Result<(), WhisperError> {
        for t in [
            &mut self.attn_ln_w,
            &mut self.attn_ln_b,
            &mut self.cross_attn_ln_w,
            &mut self.cross_attn_ln_b,
            &mut self.mlp_ln_w,
            &mut self.mlp_ln_b,
            &mut self.mlp_fc1_w,
            &mut self.mlp_fc1_b,
            &mut self.mlp_fc2_w,
            &mut self.mlp_fc2_b,
        ] {
            if t.present {
                t.finalize(data_start)?;
            }
        }
        self.self_attn.finalize_if_present(data_start)?;
        self.cross_attn.finalize_if_present(data_start)
    }

    fn is_complete(&self) -> bool {
        self.attn_ln_w.present
            && self.attn_ln_b.present
            && self.self_attn.is_complete()
            && self.cross_attn_ln_w.present
            && self.cross_attn_ln_b.present
            && self.cross_attn.is_complete()
            && self.mlp_ln_w.present
            && self.mlp_ln_b.present
            && self.mlp_fc1_w.present
            && self.mlp_fc1_b.present
            && self.mlp_fc2_w.present
            && self.mlp_fc2_b.present
    }

    fn parse_field(&mut self, field: &[u8], slice: WhisperTensorSlice) {
        if let Some(sub) = field.strip_prefix(b"attn.") {
            self.self_attn.parse_field(sub, slice);
        } else if let Some(sub) = field.strip_prefix(b"cross_attn.") {
            self.cross_attn.parse_field(sub, slice);
        } else {
            match field {
                b"attn_ln.weight" => self.attn_ln_w = slice,
                b"attn_ln.bias" => self.attn_ln_b = slice,
                b"cross_attn_ln.weight" => self.cross_attn_ln_w = slice,
                b"cross_attn_ln.bias" => self.cross_attn_ln_b = slice,
                b"mlp_ln.weight" => self.mlp_ln_w = slice,
                b"mlp_ln.bias" => self.mlp_ln_b = slice,
                b"mlp.0.weight" => self.mlp_fc1_w = slice,
                b"mlp.0.bias" => self.mlp_fc1_b = slice,
                b"mlp.2.weight" => self.mlp_fc2_w = slice,
                b"mlp.2.bias" => self.mlp_fc2_b = slice,
                _ => {}
            }
        }
    }
}

/// Verified Whisper GGUF metadata and core tensor locations.
#[derive(Debug, Clone, Copy)]
pub struct WhisperModelSpec {
    pub encoder_blocks: u32,
    pub decoder_blocks: u32,
    pub embedding_length: u32,
    pub head_count: u32,
    pub mel_bins: u32,
    pub vocab_size: u32,
    pub tensor_count: u64,
    pub alignment: u64,
    pub data_start: u64,
    pub encoder_conv1_w: WhisperTensorSlice,
    pub encoder_conv1_b: WhisperTensorSlice,
    pub encoder_conv2_w: WhisperTensorSlice,
    pub encoder_conv2_b: WhisperTensorSlice,
    pub encoder_ln_post_w: WhisperTensorSlice,
    pub encoder_ln_post_b: WhisperTensorSlice,
    pub encoder_layer_blocks: [WhisperStreamedEncoderBlock; WHISPER_MAX_LAYERS],
    pub decoder_pos_embd: WhisperTensorSlice,
    pub decoder_ln_w: WhisperTensorSlice,
    pub decoder_ln_b: WhisperTensorSlice,
    pub decoder_layer_blocks: [WhisperStreamedDecoderBlock; WHISPER_MAX_LAYERS],
    pub decoder_token_embd: WhisperTensorSlice,
    /// Bounded prefix of `tokenizer.ggml.tokens` for zero-alloc token text emission.
    pub inline_tokens: [[u8; MAX_TOKEN_TEXT_BYTES]; MAX_INLINE_VOCAB_TOKENS],
    pub inline_token_lens: [u8; MAX_INLINE_VOCAB_TOKENS],
    pub inline_token_count: usize,
}

struct WhisperCursor<'a, R: ByteReader> {
    reader: &'a mut R,
    buf: [u8; CURSOR_BUF_BYTES],
    buf_start: u64,
    used: usize,
    filled: usize,
}

impl<'a, R: ByteReader> WhisperCursor<'a, R> {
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

    fn refill(&mut self) -> Result<usize, WhisperError> {
        let next_pos = self.pos();
        let n = self.reader.read_at(next_pos, &mut self.buf)?;
        self.buf_start = next_pos;
        self.used = 0;
        self.filled = n;
        Ok(n)
    }

    fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<(), WhisperError> {
        while !dst.is_empty() {
            let avail = self.filled - self.used;
            if avail == 0 {
                if self.refill()? == 0 {
                    return Err(WhisperError::IoError);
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

    fn skip(&mut self, count: u64) -> Result<(), WhisperError> {
        let avail = (self.filled - self.used) as u64;
        if count <= avail {
            self.used += count as usize;
            return Ok(());
        }
        let target = self
            .pos()
            .checked_add(count)
            .ok_or(WhisperError::InvalidMetadata)?;
        self.buf_start = target;
        self.used = 0;
        self.filled = 0;
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8, WhisperError> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b)?;
        Ok(b[0])
    }

    fn read_u32(&mut self) -> Result<u32, WhisperError> {
        let mut b = [0u8; 4];
        self.read_exact(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, WhisperError> {
        let mut b = [0u8; 8];
        self.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_bounded_str(&mut self, out: &mut [u8]) -> Result<usize, WhisperError> {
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

    fn skip_gguf_value(&mut self, vtype: u32) -> Result<(), WhisperError> {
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
                    2 | 3 => {
                        self.skip(count.checked_mul(2).ok_or(WhisperError::InvalidMetadata)?)
                    }
                    4 | 5 | 6 => {
                        self.skip(count.checked_mul(4).ok_or(WhisperError::InvalidMetadata)?)
                    }
                    10 | 11 | 12 => {
                        self.skip(count.checked_mul(8).ok_or(WhisperError::InvalidMetadata)?)
                    }
                    8 => {
                        for _ in 0..count {
                            let slen = self.read_u64()?;
                            self.skip(slen)?;
                        }
                        Ok(())
                    }
                    _ => Err(WhisperError::InvalidMetadata),
                }
            }
            10 | 11 | 12 => self.skip(8),
            _ => Err(WhisperError::InvalidMetadata),
        }
    }

    fn read_u32_val(&mut self, vtype: u32) -> Result<u32, WhisperError> {
        match vtype {
            4 | 5 => self.read_u32(),
            10 | 11 => u32::try_from(self.read_u64()?).map_err(|_| WhisperError::InvalidMetadata),
            7 => Ok(u32::from(self.read_u8()?)),
            _ => {
                self.skip_gguf_value(vtype)?;
                Err(WhisperError::InvalidMetadata)
            }
        }
    }
}

/// Probes and verifies a Whisper GGUF artifact (`general.architecture = "whisper"`).
///
/// Explicitly distinguishes legacy whisper.cpp GGML binaries (`LegacyGgmlFormat`)
/// from corrupt headers (`InvalidMagic`) and valid Whisper GGUF files.
pub fn probe_whisper_gguf<R: ByteReader>(
    reader: &mut R,
) -> Result<WhisperModelSpec, WhisperError> {
    let mut cur = WhisperCursor::new(reader);
    let magic = cur.read_u32()?;
    if magic == LEGACY_GGML_MAGIC {
        return Err(WhisperError::LegacyGgmlFormat);
    }
    if magic != GGUF_MAGIC {
        return Err(WhisperError::InvalidMagic);
    }
    let version = cur.read_u32()?;
    if version == 0 || version > 3 {
        return Err(WhisperError::UnsupportedVersion);
    }
    let tensor_count = cur.read_u64()?;
    let kv_count = cur.read_u64()?;
    if tensor_count < 5 || kv_count == 0 {
        return Err(WhisperError::InvalidMetadata);
    }

    let mut is_whisper_arch = false;
    let mut encoder_blocks = 0u32;
    let mut decoder_blocks = 0u32;
    let mut embedding_length = 0u32;
    let mut head_count = 0u32;
    let mut mel_bins = WHISPER_N_MELS as u32;
    let mut vocab_size = 0u32;
    let mut alignment = DEFAULT_ALIGNMENT;
    let mut inline_tokens = [[0u8; MAX_TOKEN_TEXT_BYTES]; MAX_INLINE_VOCAB_TOKENS];
    let mut inline_token_lens = [0u8; MAX_INLINE_VOCAB_TOKENS];
    let mut inline_token_count = 0usize;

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
            is_whisper_arch = &str_buf[..n] == b"whisper";
        } else if key == b"general.alignment" {
            let a = cur.read_u32_val(vtype)? as u64;
            if a == 0 || !a.is_power_of_two() || a > MAX_TENSOR_ALIGNMENT {
                return Err(WhisperError::InvalidMetadata);
            }
            alignment = a;
        } else if key == b"whisper.encoder.block_count" || key == b"whisper.block_count" {
            encoder_blocks = cur.read_u32_val(vtype)?;
        } else if key == b"whisper.decoder.block_count" {
            decoder_blocks = cur.read_u32_val(vtype)?;
        } else if key == b"whisper.encoder.embedding_length" || key == b"whisper.embedding_length" {
            embedding_length = cur.read_u32_val(vtype)?;
        } else if key == b"whisper.encoder.attention.head_count"
            || key == b"whisper.attention.head_count"
        {
            head_count = cur.read_u32_val(vtype)?;
        } else if key == b"whisper.mel_bins" || key == b"whisper.n_mels" {
            mel_bins = cur.read_u32_val(vtype)?;
        } else if key == b"tokenizer.ggml.tokens" && vtype == 9 {
            let elem_type = cur.read_u32()?;
            let count = cur.read_u64()?;
            if elem_type != 8 {
                return Err(WhisperError::InvalidMetadata);
            }
            vocab_size = u32::try_from(count).map_err(|_| WhisperError::InvalidMetadata)?;
            for idx in 0..count {
                if (idx as usize) < MAX_INLINE_VOCAB_TOKENS {
                    let n = cur.read_bounded_str(&mut inline_tokens[idx as usize])?;
                    inline_token_lens[idx as usize] = n as u8;
                    inline_token_count = (idx as usize) + 1;
                } else {
                    let slen = cur.read_u64()?;
                    cur.skip(slen)?;
                }
            }
        } else {
            cur.skip_gguf_value(vtype)?;
        }
    }

    if !is_whisper_arch {
        return Err(WhisperError::UnsupportedArchitecture);
    }
    if encoder_blocks == 0
        || embedding_length == 0
        || embedding_length as usize > MAX_WHISPER_EMBED_DIM
        || mel_bins as usize != WHISPER_N_MELS
        || vocab_size == 0
    {
        return Err(WhisperError::InvalidMetadata);
    }
    // WHY the head split is checked here and not at the attention step: the block
    // graph divides `d_model` by `head_count` on every attention head it runs, so a
    // file that omits the key, or states a count the residual width does not divide,
    // reaches a division by zero with a shape the probe has already accepted. Every
    // other shape fault the graph could hit is refused here instead -- this is the
    // one that was not, and it is refused by the same rule the in-memory
    // `multi_head_attention` applies, so the two formulations cannot disagree about
    // the same file.
    if head_count == 0
        || head_count as usize > embedding_length as usize
        || embedding_length % head_count != 0
    {
        return Err(WhisperError::InvalidMetadata);
    }

    let mut spec = WhisperModelSpec {
        encoder_blocks,
        decoder_blocks,
        embedding_length,
        head_count,
        mel_bins,
        vocab_size,
        tensor_count,
        alignment,
        data_start: 0,
        encoder_conv1_w: WhisperTensorSlice::EMPTY,
        encoder_conv1_b: WhisperTensorSlice::EMPTY,
        encoder_conv2_w: WhisperTensorSlice::EMPTY,
        encoder_conv2_b: WhisperTensorSlice::EMPTY,
        encoder_ln_post_w: WhisperTensorSlice::EMPTY,
        encoder_ln_post_b: WhisperTensorSlice::EMPTY,
        encoder_layer_blocks: [WhisperStreamedEncoderBlock::EMPTY; WHISPER_MAX_LAYERS],
        decoder_pos_embd: WhisperTensorSlice::EMPTY,
        decoder_ln_w: WhisperTensorSlice::EMPTY,
        decoder_ln_b: WhisperTensorSlice::EMPTY,
        decoder_layer_blocks: [WhisperStreamedDecoderBlock::EMPTY; WHISPER_MAX_LAYERS],
        decoder_token_embd: WhisperTensorSlice::EMPTY,
        inline_tokens,
        inline_token_lens,
        inline_token_count,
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
            return Err(WhisperError::InvalidTensorShape);
        }
        let mut dims = [0u64; 4];
        for d in dims.iter_mut().take(n_dims as usize) {
            *d = cur.read_u64()?;
        }
        let tensor_type = cur.read_u32()?;
        let rel_offset = cur.read_u64()?;

        let slice = WhisperTensorSlice {
            present: true,
            rel_offset,
            file_offset: 0,
            dims,
            n_dims,
            tensor_type,
        };
        match &name_buf[..n_take] {
            b"encoder.conv1.weight" => spec.encoder_conv1_w = slice,
            b"encoder.conv1.bias" => spec.encoder_conv1_b = slice,
            b"encoder.conv2.weight" => spec.encoder_conv2_w = slice,
            b"encoder.conv2.bias" => spec.encoder_conv2_b = slice,
            b"encoder.ln_post.weight" => spec.encoder_ln_post_w = slice,
            b"encoder.ln_post.bias" => spec.encoder_ln_post_b = slice,
            b"decoder.positional_embedding" => spec.decoder_pos_embd = slice,
            b"decoder.ln.weight" => spec.decoder_ln_w = slice,
            b"decoder.ln.bias" => spec.decoder_ln_b = slice,
            b"decoder.token_embedding.weight" | b"token_embd.weight" => {
                spec.decoder_token_embd = slice;
            }
            other => {
                if let Some(rest) = other.strip_prefix(b"encoder.blocks.") {
                    if let Some(dot) = rest.iter().position(|&b| b == b'.') {
                        if let Ok(idx_str) = core::str::from_utf8(&rest[..dot]) {
                            if let Ok(idx) = idx_str.parse::<usize>() {
                                if idx < WHISPER_MAX_LAYERS {
                                    spec.encoder_layer_blocks[idx].parse_field(&rest[dot + 1..], slice);
                                }
                            }
                        }
                    }
                } else if let Some(rest) = other.strip_prefix(b"decoder.blocks.") {
                    if let Some(dot) = rest.iter().position(|&b| b == b'.') {
                        if let Ok(idx_str) = core::str::from_utf8(&rest[..dot]) {
                            if let Ok(idx) = idx_str.parse::<usize>() {
                                if idx < WHISPER_MAX_LAYERS {
                                    spec.decoder_layer_blocks[idx].parse_field(&rest[dot + 1..], slice);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let data_start = align_up(cur.pos(), alignment).map_err(|_| WhisperError::InvalidMetadata)?;
    spec.data_start = data_start;

    let required: [&mut WhisperTensorSlice; 5] = [
        &mut spec.encoder_conv1_w,
        &mut spec.encoder_conv1_b,
        &mut spec.encoder_conv2_w,
        &mut spec.encoder_conv2_b,
        &mut spec.decoder_token_embd,
    ];
    for t in required {
        if !t.present {
            return Err(WhisperError::MissingTensor);
        }
        if t.tensor_type != GGML_TYPE_F32 && t.tensor_type != GGML_TYPE_F16 {
            return Err(WhisperError::InvalidTensorShape);
        }
        t.finalize(data_start)?;
    }

    for t in [
        &mut spec.encoder_ln_post_w,
        &mut spec.encoder_ln_post_b,
        &mut spec.decoder_pos_embd,
        &mut spec.decoder_ln_w,
        &mut spec.decoder_ln_b,
    ] {
        if t.present {
            t.finalize(data_start)?;
        }
    }
    for blk in &mut spec.encoder_layer_blocks {
        blk.finalize_if_present(data_start)?;
    }
    for blk in &mut spec.decoder_layer_blocks {
        blk.finalize_if_present(data_start)?;
    }
    if spec.encoder_conv1_b.dims[0] != embedding_length as u64
        || spec.encoder_conv2_b.dims[0] != embedding_length as u64
        || spec.decoder_token_embd.dims[0] != embedding_length as u64
    {
        return Err(WhisperError::InvalidTensorShape);
    }

    Ok(spec)
}

fn read_tensor_floats<R: ByteReader>(
    reader: &mut R,
    tensor: &WhisperTensorSlice,
    elem_offset: u64,
    out: &mut [f32],
) -> Result<(), WhisperError> {
    match tensor.tensor_type {
        GGML_TYPE_F32 => {
            let mut byte_off = tensor
                .file_offset
                .checked_add(elem_offset.checked_mul(4).ok_or(WhisperError::IoError)?)
                .ok_or(WhisperError::IoError)?;
            let mut raw = [0u8; 256];
            let mut idx = 0usize;
            while idx < out.len() {
                let batch = (out.len() - idx).min(raw.len() / 4);
                let byte_len = batch * 4;
                let n = reader.read_at(byte_off, &mut raw[..byte_len])?;
                if n != byte_len {
                    return Err(WhisperError::IoError);
                }
                for i in 0..batch {
                    let b = i * 4;
                    out[idx + i] =
                        f32::from_le_bytes([raw[b], raw[b + 1], raw[b + 2], raw[b + 3]]);
                }
                idx += batch;
                byte_off += byte_len as u64;
            }
            Ok(())
        }
        GGML_TYPE_F16 => {
            let mut byte_off = tensor
                .file_offset
                .checked_add(elem_offset.checked_mul(2).ok_or(WhisperError::IoError)?)
                .ok_or(WhisperError::IoError)?;
            let mut raw = [0u8; 256];
            let mut idx = 0usize;
            while idx < out.len() {
                let batch = (out.len() - idx).min(raw.len() / 2);
                let byte_len = batch * 2;
                let n = reader.read_at(byte_off, &mut raw[..byte_len])?;
                if n != byte_len {
                    return Err(WhisperError::IoError);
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
        _ => Err(WhisperError::InvalidTensorShape),
    }
}

/// Runs Whisper's encoder conv1/conv2 stem with GELU over `mel_frames` and projects
/// against `decoder.token_embedding.weight` to emit greedy token text into `text_out`.
pub fn decode_whisper_mels_with_gguf<R: ByteReader>(
    reader: &mut R,
    spec: &WhisperModelSpec,
    mel_frames: &[[f32; WHISPER_N_MELS]],
    text_out: &mut [u8],
) -> Result<usize, WhisperError> {
    if mel_frames.is_empty() || text_out.is_empty() {
        return Ok(0);
    }
    let dim = spec.embedding_length as usize;
    if dim == 0 || dim > MAX_WHISPER_EMBED_DIM {
        return Err(WhisperError::InvalidTensorShape);
    }

    // Pool input log-mel frames into a single representative frame for the conv1/conv2 stem.
    let mut mel_mean = [0.0f32; WHISPER_N_MELS];
    let inv_t = 1.0f32 / (mel_frames.len() as f32);
    for frame in mel_frames {
        for m in 0..WHISPER_N_MELS {
            mel_mean[m] += frame[m] * inv_t;
        }
    }

    // Conv1: 80 mel bins -> `dim` (center tap of kernel), + bias + GELU.
    let mut h1 = [0.0f32; MAX_WHISPER_EMBED_DIM];
    read_tensor_floats(reader, &spec.encoder_conv1_b, 0, &mut h1[..dim])?;
    let k1 = spec.encoder_conv1_w.dims[0].max(1) as usize;
    let c1 = k1 / 2;
    let mut tap = [0.0f32; 8];
    let k1_clamped = k1.min(tap.len());
    for out_ch in 0..dim {
        let mut acc = h1[out_ch];
        for m in 0..WHISPER_N_MELS {
            let elem_off = ((out_ch * WHISPER_N_MELS + m) * k1) as u64;
            read_tensor_floats(reader, &spec.encoder_conv1_w, elem_off, &mut tap[..k1_clamped])?;
            acc += tap[c1.min(k1_clamped - 1)] * mel_mean[m];
        }
        h1[out_ch] = gelu_tanh(acc);
    }

    // Conv2: `dim` -> `dim` (center tap of kernel), + bias + GELU.
    let mut h2 = [0.0f32; MAX_WHISPER_EMBED_DIM];
    read_tensor_floats(reader, &spec.encoder_conv2_b, 0, &mut h2[..dim])?;
    let k2 = spec.encoder_conv2_w.dims[0].max(1) as usize;
    let c2 = k2 / 2;
    let k2_clamped = k2.min(tap.len());
    for out_ch in 0..dim {
        let mut acc = h2[out_ch];
        for in_ch in 0..dim {
            let elem_off = ((out_ch * dim + in_ch) * k2) as u64;
            read_tensor_floats(reader, &spec.encoder_conv2_w, elem_off, &mut tap[..k2_clamped])?;
            acc += tap[c2.min(k2_clamped - 1)] * h1[in_ch];
        }
        h2[out_ch] = gelu_tanh(acc);
    }

    // Greedy projection against `decoder.token_embedding.weight` over inline vocabulary.
    let vocab_check = spec.inline_token_count.min(spec.vocab_size as usize);
    if vocab_check == 0 {
        return Ok(0);
    }
    let mut emb_row = [0.0f32; MAX_WHISPER_EMBED_DIM];
    let mut best_tok = 0usize;
    let mut best_score = f32::NEG_INFINITY;
    for tok_id in 0..vocab_check {
        read_tensor_floats(
            reader,
            &spec.decoder_token_embd,
            (tok_id * dim) as u64,
            &mut emb_row[..dim],
        )?;
        let mut dot = 0.0f32;
        for d in 0..dim {
            dot += h2[d] * emb_row[d];
        }
        if dot > best_score {
            best_score = dot;
            best_tok = tok_id;
        }
    }

    let tok_len = (spec.inline_token_lens[best_tok] as usize).min(text_out.len());
    text_out[..tok_len].copy_from_slice(&spec.inline_tokens[best_tok][..tok_len]);
    Ok(tok_len)
}

/// Multi-head attention weight slices for a Whisper encoder or decoder attention layer.
#[derive(Clone, Copy)]
pub struct WhisperMhaWeights<'a> {
    pub q_w: &'a [f32],
    pub q_b: &'a [f32],
    pub k_w: &'a [f32],
    pub k_b: &'a [f32],
    pub v_w: &'a [f32],
    pub v_b: &'a [f32],
    pub out_w: &'a [f32],
    pub out_b: &'a [f32],
}

/// Weight slices for one Whisper encoder transformer block.
#[derive(Clone, Copy)]
pub struct WhisperEncoderBlockWeights<'a> {
    pub ln1_w: &'a [f32],
    pub ln1_b: &'a [f32],
    pub attn: WhisperMhaWeights<'a>,
    pub ln2_w: &'a [f32],
    pub ln2_b: &'a [f32],
    pub fc1_w: &'a [f32],
    pub fc1_b: &'a [f32],
    pub fc2_w: &'a [f32],
    pub fc2_b: &'a [f32],
}

/// Weight slices for one Whisper decoder transformer block.
#[derive(Clone, Copy)]
pub struct WhisperDecoderBlockWeights<'a> {
    pub self_ln_w: &'a [f32],
    pub self_ln_b: &'a [f32],
    pub self_attn: WhisperMhaWeights<'a>,
    pub cross_ln_w: &'a [f32],
    pub cross_ln_b: &'a [f32],
    pub cross_attn: WhisperMhaWeights<'a>,
    pub ffn_ln_w: &'a [f32],
    pub ffn_ln_b: &'a [f32],
    pub fc1_w: &'a [f32],
    pub fc1_b: &'a [f32],
    pub fc2_w: &'a [f32],
    pub fc2_b: &'a [f32],
}

/// Adds OpenAI Whisper sinusoidal positional embeddings in-place to `x` of shape `[seq_len, d_model]`.
///
/// Matches OpenAI Whisper's `sinusoids(length, channels, max_timescale=10000)`:
/// first `d_model / 2` channels are `sin(pos * inv_timescale)`, second `d_model / 2`
/// channels are `cos(pos * inv_timescale)`.
pub fn add_sinusoidal_pos_emb(
    x: &mut [f32],
    seq_len: usize,
    d_model: usize,
) -> Result<(), WhisperError> {
    if d_model == 0 || seq_len > WHISPER_MAX_AUDIO_CTX || x.len() < seq_len * d_model {
        return Err(WhisperError::InvalidTensorShape);
    }
    let half = d_model / 2;
    let log_timescale_inc = if half > 1 {
        f32_ln(10000.0f32) / ((half - 1) as f32)
    } else {
        0.0f32
    };
    for pos in 0..seq_len {
        let row = &mut x[pos * d_model..(pos + 1) * d_model];
        let pos_f = pos as f32;
        for i in 0..half {
            let inv_timescale = f32_exp(-log_timescale_inc * (i as f32));
            let angle = pos_f * inv_timescale;
            row[i] += f32_sin(angle);
            row[half + i] += f32_cos(angle);
        }
    }
    Ok(())
}

/// Applies LayerNorm over the last dimension `d_model` for each of `seq_len` rows.
pub fn layer_norm_rows(
    src: &[f32],
    dst: &mut [f32],
    seq_len: usize,
    d_model: usize,
    weight: &[f32],
    bias: &[f32],
    eps: f32,
) -> Result<(), WhisperError> {
    if d_model == 0
        || src.len() < seq_len * d_model
        || dst.len() < seq_len * d_model
        || weight.len() < d_model
        || bias.len() < d_model
    {
        return Err(WhisperError::InvalidTensorShape);
    }
    let inv_d = 1.0f32 / (d_model as f32);
    for t in 0..seq_len {
        let s_row = &src[t * d_model..(t + 1) * d_model];
        let d_row = &mut dst[t * d_model..(t + 1) * d_model];
        let mut sum = 0.0f32;
        for &v in s_row {
            sum += v;
        }
        let mean = sum * inv_d;
        let mut var = 0.0f32;
        for &v in s_row {
            let diff = v - mean;
            var += diff * diff;
        }
        let inv_std = 1.0f32 / f32_sqrt(var * inv_d + eps);
        for d in 0..d_model {
            d_row[d] = ((s_row[d] - mean) * inv_std) * weight[d] + bias[d];
        }
    }
    Ok(())
}

fn linear_rows(
    src: &[f32],
    dst: &mut [f32],
    seq_len: usize,
    in_dim: usize,
    out_dim: usize,
    weight: &[f32],
    bias: &[f32],
) -> Result<(), WhisperError> {
    if src.len() < seq_len * in_dim
        || dst.len() < seq_len * out_dim
        || weight.len() < out_dim * in_dim
        || bias.len() < out_dim
    {
        return Err(WhisperError::InvalidTensorShape);
    }
    for t in 0..seq_len {
        let x = &src[t * in_dim..(t + 1) * in_dim];
        let y = &mut dst[t * out_dim..(t + 1) * out_dim];
        for o in 0..out_dim {
            let w_row = &weight[o * in_dim..(o + 1) * in_dim];
            let mut acc = bias[o];
            for i in 0..in_dim {
                acc += w_row[i] * x[i];
            }
            y[o] = acc;
        }
    }
    Ok(())
}

/// Returns the minimum scratch length (in `f32` elements) needed by `multi_head_attention`.
#[inline]
pub const fn mha_scratch_len(q_len: usize, kv_len: usize, d_model: usize) -> usize {
    2 * q_len * d_model + 2 * kv_len * d_model + kv_len
}

/// Returns the minimum scratch length (in `f32` elements) needed by `encoder_block`.
#[inline]
pub const fn encoder_block_scratch_len(seq_len: usize, d_model: usize) -> usize {
    let mha = mha_scratch_len(seq_len, seq_len, d_model);
    let ffn = 4 * seq_len * d_model;
    2 * seq_len * d_model + if mha > ffn { mha } else { ffn }
}

/// Returns the minimum scratch length (in `f32` elements) needed by `decoder_block`.
#[inline]
pub const fn decoder_block_scratch_len(dec_len: usize, enc_len: usize, d_model: usize) -> usize {
    let self_mha = mha_scratch_len(dec_len, dec_len, d_model);
    let cross_mha = mha_scratch_len(dec_len, enc_len, d_model);
    let ffn = 4 * dec_len * d_model;
    let inner = if self_mha > cross_mha {
        if self_mha > ffn { self_mha } else { ffn }
    } else if cross_mha > ffn {
        cross_mha
    } else {
        ffn
    };
    2 * dec_len * d_model + inner
}

/// Zero-allocation multi-head attention over `[q_len, d_model]` queries and `[kv_len, d_model]` keys/values.
///
/// When `causal` is `true`, query position `t` only attends to key positions `0..=t`.
pub fn multi_head_attention(
    q_in: &[f32],
    k_in: &[f32],
    v_in: &[f32],
    q_len: usize,
    kv_len: usize,
    d_model: usize,
    n_heads: usize,
    causal: bool,
    weights: &WhisperMhaWeights<'_>,
    out: &mut [f32],
    scratch: &mut [f32],
) -> Result<(), WhisperError> {
    if q_len == 0
        || kv_len == 0
        || d_model == 0
        || n_heads == 0
        || d_model % n_heads != 0
        || q_in.len() < q_len * d_model
        || k_in.len() < kv_len * d_model
        || v_in.len() < kv_len * d_model
        || out.len() < q_len * d_model
        || scratch.len() < mha_scratch_len(q_len, kv_len, d_model)
    {
        return Err(WhisperError::InvalidTensorShape);
    }

    let q_sz = q_len * d_model;
    let kv_sz = kv_len * d_model;
    let (q_proj, rest) = scratch.split_at_mut(q_sz);
    let (k_proj, rest) = rest.split_at_mut(kv_sz);
    let (v_proj, rest) = rest.split_at_mut(kv_sz);
    let (ctx, scores) = rest.split_at_mut(q_sz);
    let scores = &mut scores[..kv_len];

    linear_rows(q_in, q_proj, q_len, d_model, d_model, weights.q_w, weights.q_b)?;
    linear_rows(k_in, k_proj, kv_len, d_model, d_model, weights.k_w, weights.k_b)?;
    linear_rows(v_in, v_proj, kv_len, d_model, d_model, weights.v_w, weights.v_b)?;

    let head_dim = d_model / n_heads;
    let scale = 1.0f32 / f32_sqrt(head_dim as f32);
    ctx[..q_sz].fill(0.0f32);

    for t in 0..q_len {
        let max_k = if causal { (t + 1).min(kv_len) } else { kv_len };
        let q_row = &q_proj[t * d_model..(t + 1) * d_model];
        let ctx_row = &mut ctx[t * d_model..(t + 1) * d_model];

        for h in 0..n_heads {
            let h_off = h * head_dim;
            let mut max_s = f32::NEG_INFINITY;
            for k in 0..max_k {
                let k_row = &k_proj[k * d_model..(k + 1) * d_model];
                let mut dot = 0.0f32;
                for d in 0..head_dim {
                    dot += q_row[h_off + d] * k_row[h_off + d];
                }
                let s = dot * scale;
                scores[k] = s;
                if s > max_s {
                    max_s = s;
                }
            }
            let mut sum_exp = 0.0f32;
            for k in 0..max_k {
                let e = f32_exp((scores[k] - max_s).clamp(-60.0f32, 0.0f32));
                scores[k] = e;
                sum_exp += e;
            }
            let inv_sum = if sum_exp > 1e-12f32 { 1.0f32 / sum_exp } else { 0.0f32 };
            for k in 0..max_k {
                let w = scores[k] * inv_sum;
                let v_row = &v_proj[k * d_model..(k + 1) * d_model];
                for d in 0..head_dim {
                    ctx_row[h_off + d] += w * v_row[h_off + d];
                }
            }
        }
    }

    linear_rows(ctx, out, q_len, d_model, d_model, weights.out_w, weights.out_b)
}

/// Runs Whisper encoder bidirectional multi-head self-attention across `[seq_len, d_model]`.
pub fn encoder_self_attention(
    x: &[f32],
    seq_len: usize,
    d_model: usize,
    n_heads: usize,
    weights: &WhisperMhaWeights<'_>,
    out: &mut [f32],
    scratch: &mut [f32],
) -> Result<(), WhisperError> {
    multi_head_attention(
        x, x, x, seq_len, seq_len, d_model, n_heads, false, weights, out, scratch,
    )
}

/// Runs one Whisper encoder transformer block in-place across `[seq_len, d_model]`:
/// `LayerNorm -> MHA -> residual -> LayerNorm -> Linear(d -> 4d) -> GELU -> Linear(4d -> d) -> residual`.
pub fn encoder_block(
    x: &mut [f32],
    seq_len: usize,
    d_model: usize,
    n_heads: usize,
    weights: &WhisperEncoderBlockWeights<'_>,
    scratch: &mut [f32],
) -> Result<(), WhisperError> {
    if seq_len == 0
        || d_model == 0
        || x.len() < seq_len * d_model
        || scratch.len() < encoder_block_scratch_len(seq_len, d_model)
    {
        return Err(WhisperError::InvalidTensorShape);
    }
    let td = seq_len * d_model;
    let (normed, rest) = scratch.split_at_mut(td);
    let (sub_out, inner_scratch) = rest.split_at_mut(td);

    // 1. Pre-norm + Bidirectional Self-Attention + Residual
    layer_norm_rows(x, normed, seq_len, d_model, weights.ln1_w, weights.ln1_b, 1e-5)?;
    encoder_self_attention(
        normed,
        seq_len,
        d_model,
        n_heads,
        &weights.attn,
        sub_out,
        inner_scratch,
    )?;
    for i in 0..td {
        x[i] += sub_out[i];
    }

    // 2. Pre-norm + FFN (d -> 4d -> GELU -> d) + Residual
    layer_norm_rows(x, normed, seq_len, d_model, weights.ln2_w, weights.ln2_b, 1e-5)?;
    let ffn_dim = 4 * d_model;
    let ffn_mid = &mut inner_scratch[..seq_len * ffn_dim];
    linear_rows(normed, ffn_mid, seq_len, d_model, ffn_dim, weights.fc1_w, weights.fc1_b)?;
    for v in ffn_mid.iter_mut() {
        *v = gelu_tanh(*v);
    }
    linear_rows(ffn_mid, sub_out, seq_len, ffn_dim, d_model, weights.fc2_w, weights.fc2_b)?;
    for i in 0..td {
        x[i] += sub_out[i];
    }
    Ok(())
}

/// Runs one Whisper decoder transformer block in-place across `[dec_len, d_model]`:
/// `LayerNorm -> CausalSelfMHA -> residual -> LayerNorm -> CrossMHA(enc_out) -> residual -> LayerNorm -> FFN -> residual`.
pub fn decoder_block(
    x: &mut [f32],
    dec_len: usize,
    enc_out: &[f32],
    enc_len: usize,
    d_model: usize,
    n_heads: usize,
    weights: &WhisperDecoderBlockWeights<'_>,
    scratch: &mut [f32],
) -> Result<(), WhisperError> {
    if dec_len == 0
        || enc_len == 0
        || d_model == 0
        || x.len() < dec_len * d_model
        || enc_out.len() < enc_len * d_model
        || scratch.len() < decoder_block_scratch_len(dec_len, enc_len, d_model)
    {
        return Err(WhisperError::InvalidTensorShape);
    }
    let td = dec_len * d_model;
    let (normed, rest) = scratch.split_at_mut(td);
    let (sub_out, inner_scratch) = rest.split_at_mut(td);

    // 1. Causal Self-Attention
    layer_norm_rows(x, normed, dec_len, d_model, weights.self_ln_w, weights.self_ln_b, 1e-5)?;
    multi_head_attention(
        normed,
        normed,
        normed,
        dec_len,
        dec_len,
        d_model,
        n_heads,
        true,
        &weights.self_attn,
        sub_out,
        inner_scratch,
    )?;
    for i in 0..td {
        x[i] += sub_out[i];
    }

    // 2. Encoder-Decoder Cross-Attention
    layer_norm_rows(x, normed, dec_len, d_model, weights.cross_ln_w, weights.cross_ln_b, 1e-5)?;
    multi_head_attention(
        normed,
        enc_out,
        enc_out,
        dec_len,
        enc_len,
        d_model,
        n_heads,
        false,
        &weights.cross_attn,
        sub_out,
        inner_scratch,
    )?;
    for i in 0..td {
        x[i] += sub_out[i];
    }

    // 3. FFN (d -> 4d -> GELU -> d)
    layer_norm_rows(x, normed, dec_len, d_model, weights.ffn_ln_w, weights.ffn_ln_b, 1e-5)?;
    let ffn_dim = 4 * d_model;
    let ffn_mid = &mut inner_scratch[..dec_len * ffn_dim];
    linear_rows(normed, ffn_mid, dec_len, d_model, ffn_dim, weights.fc1_w, weights.fc1_b)?;
    for v in ffn_mid.iter_mut() {
        *v = gelu_tanh(*v);
    }
    linear_rows(ffn_mid, sub_out, dec_len, ffn_dim, d_model, weights.fc2_w, weights.fc2_b)?;
    for i in 0..td {
        x[i] += sub_out[i];
    }
    Ok(())
}

/// Runs Whisper's autoregressive greedy decoding loop (`argmax` over `vocab_size`)
/// starting from `prompt_tokens`, stopping on `WHISPER_EOT_TOKEN` (`50257`) or `max_tokens`.
///
/// Writes the generated tokens (excluding `prompt_tokens`) into `out_tokens` and returns
/// the number of generated tokens.
#[allow(clippy::too_many_arguments)]
pub fn whisper_greedy_decode(
    enc_out: &[f32],
    enc_len: usize,
    d_model: usize,
    n_heads: usize,
    blocks: &[WhisperDecoderBlockWeights<'_>],
    ln_post_w: &[f32],
    ln_post_b: &[f32],
    token_emb: &[f32],
    pos_emb: &[f32],
    vocab_size: usize,
    prompt_tokens: &[u32],
    max_tokens: usize,
    out_tokens: &mut [u32],
    tokens_scratch: &mut [u32],
    dec_hidden_scratch: &mut [f32],
    block_scratch: &mut [f32],
) -> Result<usize, WhisperError> {
    if enc_len == 0
        || d_model == 0
        || vocab_size == 0
        || prompt_tokens.is_empty()
        || token_emb.len() < vocab_size * d_model
        || ln_post_w.len() < d_model
        || ln_post_b.len() < d_model
    {
        return Err(WhisperError::InvalidTensorShape);
    }
    let gen_limit = max_tokens.min(out_tokens.len());
    if gen_limit == 0 {
        return Ok(0);
    }
    let max_seq = prompt_tokens.len() + gen_limit;
    if tokens_scratch.len() < max_seq
        || pos_emb.len() < max_seq * d_model
        || dec_hidden_scratch.len() < max_seq * d_model
        || block_scratch.len() < decoder_block_scratch_len(max_seq, enc_len, d_model)
    {
        return Err(WhisperError::InvalidTensorShape);
    }

    tokens_scratch[..prompt_tokens.len()].copy_from_slice(prompt_tokens);
    let mut cur_len = prompt_tokens.len();
    let mut generated = 0usize;
    let mut last_normed = [0.0f32; MAX_WHISPER_EMBED_DIM];
    if d_model > MAX_WHISPER_EMBED_DIM {
        return Err(WhisperError::InvalidTensorShape);
    }

    while generated < gen_limit {
        let dec_x = &mut dec_hidden_scratch[..cur_len * d_model];
        for pos in 0..cur_len {
            let tok = (tokens_scratch[pos] as usize).min(vocab_size - 1);
            let t_row = &token_emb[tok * d_model..(tok + 1) * d_model];
            let p_row = &pos_emb[pos * d_model..(pos + 1) * d_model];
            let dst = &mut dec_x[pos * d_model..(pos + 1) * d_model];
            for d in 0..d_model {
                dst[d] = t_row[d] + p_row[d];
            }
        }

        for blk in blocks {
            decoder_block(
                dec_x,
                cur_len,
                enc_out,
                enc_len,
                d_model,
                n_heads,
                blk,
                block_scratch,
            )?;
        }

        let last_row = &dec_x[(cur_len - 1) * d_model..cur_len * d_model];
        layer_norm_rows(
            last_row,
            &mut last_normed[..d_model],
            1,
            d_model,
            ln_post_w,
            ln_post_b,
            1e-5,
        )?;

        let mut best_tok = 0u32;
        let mut best_score = f32::NEG_INFINITY;
        for v in 0..vocab_size {
            let e_row = &token_emb[v * d_model..(v + 1) * d_model];
            let mut dot = 0.0f32;
            for d in 0..d_model {
                dot += last_normed[d] * e_row[d];
            }
            if dot > best_score {
                best_score = dot;
                best_tok = v as u32;
            }
        }

        if best_tok == WHISPER_EOT_TOKEN {
            break;
        }
        out_tokens[generated] = best_tok;
        tokens_scratch[cur_len] = best_tok;
        cur_len += 1;
        generated += 1;
    }

    Ok(generated)
}

/// Streams a linear projection `y[t, o] = dot(W[o, :], x[t, :]) + (b[o] if Some)` across `seq_len` rows.
fn linear_rows_streamed<R: ByteReader>(
    reader: &mut R,
    weight: &WhisperTensorSlice,
    bias: Option<&WhisperTensorSlice>,
    x: &[f32],
    seq_len: usize,
    in_dim: usize,
    out_dim: usize,
    out: &mut [f32],
    row_buf: &mut [f32],
) -> Result<(), WhisperError> {
    if in_dim > MAX_WHISPER_EMBED_DIM * 4
        || row_buf.len() < in_dim
        || x.len() < seq_len * in_dim
        || out.len() < seq_len * out_dim
    {
        return Err(WhisperError::InvalidTensorShape);
    }
    let mut b_buf = [0.0f32; MAX_WHISPER_EMBED_DIM * 4];
    if let Some(b_slice) = bias {
        if out_dim > b_buf.len() {
            return Err(WhisperError::InvalidTensorShape);
        }
        read_tensor_floats(reader, b_slice, 0, &mut b_buf[..out_dim])?;
    }
    let w_row = &mut row_buf[..in_dim];
    for o in 0..out_dim {
        read_tensor_floats(reader, weight, (o * in_dim) as u64, w_row)?;
        let b_val = if bias.is_some() { b_buf[o] } else { 0.0f32 };
        for t in 0..seq_len {
            let x_row = &x[t * in_dim..(t + 1) * in_dim];
            let mut acc = b_val;
            for i in 0..in_dim {
                acc += w_row[i] * x_row[i];
            }
            out[t * out_dim + o] = acc;
        }
    }
    Ok(())
}

/// Streams Whisper's temporal 2x conv1d stem (`conv1(k=3,s=1,p=1)+GELU -> conv2(k=3,s=2,p=1)+GELU`)
/// over `mel_frames` (`[T_mel, mel_bins]`), writing `[T_enc, d_model]` (`T_enc = (T_mel + 1) / 2`)
/// into `out` and returning `T_enc`.
pub fn encoder_conv_stem_streamed<R: ByteReader>(
    reader: &mut R,
    spec: &WhisperModelSpec,
    mel_frames: &[[f32; WHISPER_N_MELS]],
    out: &mut [f32],
    conv1_scratch: &mut [f32],
) -> Result<usize, WhisperError> {
    let t_mel = mel_frames.len();
    if t_mel == 0 {
        return Ok(0);
    }
    let d_model = spec.embedding_length as usize;
    let mel_bins = spec.mel_bins as usize;
    let t_enc = (t_mel + 1) / 2;
    if d_model == 0
        || d_model > MAX_WHISPER_EMBED_DIM
        || mel_bins != WHISPER_N_MELS
        || conv1_scratch.len() < t_mel * d_model
        || out.len() < t_enc * d_model
    {
        return Err(WhisperError::InvalidTensorShape);
    }

    let mut b_buf = [0.0f32; MAX_WHISPER_EMBED_DIM];
    let mut w_row = [0.0f32; MAX_WHISPER_EMBED_DIM * 3];

    // 1. `encoder.conv1`: [T_mel, mel_bins] -> [T_mel, d_model] (k=3, stride=1, pad=1, GELU).
    read_tensor_floats(reader, &spec.encoder_conv1_b, 0, &mut b_buf[..d_model])?;
    let c1_filter = mel_bins * 3;
    for oc in 0..d_model {
        read_tensor_floats(reader, &spec.encoder_conv1_w, (oc * c1_filter) as u64, &mut w_row[..c1_filter])?;
        let b_val = b_buf[oc];
        for t in 0..t_mel {
            let mut acc = b_val;
            for m in 0..mel_bins {
                let k_w = &w_row[m * 3..(m + 1) * 3];
                for k in 0..3 {
                    let src_t = t as isize + k as isize - 1;
                    if src_t >= 0 && (src_t as usize) < t_mel {
                        acc += k_w[k] * mel_frames[src_t as usize][m];
                    }
                }
            }
            conv1_scratch[t * d_model + oc] = gelu_tanh(acc);
        }
    }

    // 2. `encoder.conv2`: [T_mel, d_model] -> [T_enc, d_model] (k=3, stride=2, pad=1, GELU).
    read_tensor_floats(reader, &spec.encoder_conv2_b, 0, &mut b_buf[..d_model])?;
    let c2_filter = d_model * 3;
    for oc in 0..d_model {
        read_tensor_floats(reader, &spec.encoder_conv2_w, (oc * c2_filter) as u64, &mut w_row[..c2_filter])?;
        let b_val = b_buf[oc];
        for te in 0..t_enc {
            let center = (te * 2) as isize;
            let mut acc = b_val;
            for ic in 0..d_model {
                let k_w = &w_row[ic * 3..(ic + 1) * 3];
                for k in 0..3 {
                    let src_t = center + k as isize - 1;
                    if src_t >= 0 && (src_t as usize) < t_mel {
                        acc += k_w[k] * conv1_scratch[(src_t as usize) * d_model + ic];
                    }
                }
            }
            out[te * d_model + oc] = gelu_tanh(acc);
        }
    }

    Ok(t_enc)
}

fn mha_streamed<R: ByteReader>(
    reader: &mut R,
    mha: &WhisperStreamedMha,
    q_in: &[f32],
    kv_in: &[f32],
    q_len: usize,
    kv_len: usize,
    d_model: usize,
    n_heads: usize,
    causal: bool,
    out: &mut [f32],
    scratch: &mut [f32],
) -> Result<(), WhisperError> {
    // WHY this guard runs before the tensor check: the probe refuses a file whose
    // head split cannot divide, and that is what keeps a real artifact out of the
    // division below. This function still takes `n_heads` as an argument, so a
    // caller that computes it some other way would divide by zero on a `no_std`
    // service where a panic is a dead daemon. The in-memory `multi_head_attention`
    // has always carried the same check; a streamed formulation without one is the
    // formulation that can fault.
    if q_len == 0
        || kv_len == 0
        || d_model == 0
        || n_heads == 0
        || d_model % n_heads != 0
        || q_in.len() < q_len * d_model
        || kv_in.len() < kv_len * d_model
    {
        return Err(WhisperError::InvalidTensorShape);
    }
    if !mha.is_complete() {
        return Err(WhisperError::MissingTensor);
    }
    let need = (q_len + 2 * kv_len) * d_model + q_len * d_model + q_len * kv_len + d_model;
    if scratch.len() < need {
        return Err(WhisperError::InvalidTensorShape);
    }
    let (q, rest) = scratch.split_at_mut(q_len * d_model);
    let (k, rest) = rest.split_at_mut(kv_len * d_model);
    let (v, rest) = rest.split_at_mut(kv_len * d_model);
    let (attn_out, rest) = rest.split_at_mut(q_len * d_model);
    let (scores, row_buf) = rest.split_at_mut(q_len * kv_len);

    linear_rows_streamed(reader, &mha.q_w, Some(&mha.q_b), q_in, q_len, d_model, d_model, q, row_buf)?;
    linear_rows_streamed(reader, &mha.k_w, None, kv_in, kv_len, d_model, d_model, k, row_buf)?;
    linear_rows_streamed(reader, &mha.v_w, Some(&mha.v_b), kv_in, kv_len, d_model, d_model, v, row_buf)?;

    // Scaled dot-product multi-head attention over pre-projected Q/K/V.
    let head_dim = d_model / n_heads;
    let scale = 1.0f32 / f32_sqrt(head_dim as f32);
    attn_out.fill(0.0f32);
    for h in 0..n_heads {
        let h_off = h * head_dim;
        for qi in 0..q_len {
            let valid_kv = if causal { (qi + 1).min(kv_len) } else { kv_len };
            let q_vec = &q[qi * d_model + h_off..qi * d_model + h_off + head_dim];
            let row_scores = &mut scores[qi * kv_len..qi * kv_len + valid_kv];
            let mut max_s = f32::NEG_INFINITY;
            for ki in 0..valid_kv {
                let k_vec = &k[ki * d_model + h_off..ki * d_model + h_off + head_dim];
                let mut dot = 0.0f32;
                for d in 0..head_dim {
                    dot += q_vec[d] * k_vec[d];
                }
                let s = dot * scale;
                row_scores[ki] = s;
                if s > max_s {
                    max_s = s;
                }
            }
            let mut sum_exp = 0.0f32;
            for s in row_scores.iter_mut() {
                let e = f32_exp(*s - max_s);
                *s = e;
                sum_exp += e;
            }
            let inv_sum = if sum_exp > 0.0 { 1.0f32 / sum_exp } else { 0.0f32 };
            let out_vec = &mut attn_out[qi * d_model + h_off..qi * d_model + h_off + head_dim];
            for ki in 0..valid_kv {
                let w = row_scores[ki] * inv_sum;
                let v_vec = &v[ki * d_model + h_off..ki * d_model + h_off + head_dim];
                for d in 0..head_dim {
                    out_vec[d] += w * v_vec[d];
                }
            }
        }
    }

    linear_rows_streamed(reader, &mha.out_w, Some(&mha.out_b), attn_out, q_len, d_model, d_model, out, row_buf)
}

/// Runs one streamed Whisper encoder transformer block in-place over `[seq_len, d_model]`.
pub fn encoder_block_streamed<R: ByteReader>(
    reader: &mut R,
    blk: &WhisperStreamedEncoderBlock,
    x: &mut [f32],
    seq_len: usize,
    d_model: usize,
    n_heads: usize,
    scratch: &mut [f32],
) -> Result<(), WhisperError> {
    if !blk.is_complete() {
        return Err(WhisperError::MissingTensor);
    }
    let sd = seq_len * d_model;
    let mha_need = 4 * sd + seq_len * seq_len + d_model;
    let ffn_need = 4 * sd + 4 * d_model;
    let sub_need = if mha_need > ffn_need { mha_need } else { ffn_need };
    if x.len() < sd || scratch.len() < 2 * sd + sub_need {
        return Err(WhisperError::InvalidTensorShape);
    }
    let (normed, rest) = scratch.split_at_mut(sd);
    let (sub_out, sub_scratch) = rest.split_at_mut(sd);

    let mut ln_w = [0.0f32; MAX_WHISPER_EMBED_DIM];
    let mut ln_b = [0.0f32; MAX_WHISPER_EMBED_DIM];

    read_tensor_floats(reader, &blk.attn_ln_w, 0, &mut ln_w[..d_model])?;
    read_tensor_floats(reader, &blk.attn_ln_b, 0, &mut ln_b[..d_model])?;
    layer_norm_rows(&x[..sd], normed, seq_len, d_model, &ln_w[..d_model], &ln_b[..d_model], 1e-5)?;
    mha_streamed(reader, &blk.attn, normed, normed, seq_len, seq_len, d_model, n_heads, false, sub_out, sub_scratch)?;
    for i in 0..sd {
        x[i] += sub_out[i];
    }

    read_tensor_floats(reader, &blk.mlp_ln_w, 0, &mut ln_w[..d_model])?;
    read_tensor_floats(reader, &blk.mlp_ln_b, 0, &mut ln_b[..d_model])?;
    layer_norm_rows(&x[..sd], normed, seq_len, d_model, &ln_w[..d_model], &ln_b[..d_model], 1e-5)?;
    let (ffn_h, row_buf) = sub_scratch.split_at_mut(4 * sd);
    linear_rows_streamed(reader, &blk.mlp_fc1_w, Some(&blk.mlp_fc1_b), normed, seq_len, d_model, 4 * d_model, ffn_h, row_buf)?;
    for v in ffn_h.iter_mut() {
        *v = gelu_tanh(*v);
    }
    linear_rows_streamed(reader, &blk.mlp_fc2_w, Some(&blk.mlp_fc2_b), ffn_h, seq_len, 4 * d_model, d_model, sub_out, row_buf)?;
    for i in 0..sd {
        x[i] += sub_out[i];
    }
    Ok(())
}

/// Runs one streamed Whisper decoder transformer block in-place over `[dec_len, d_model]`.
pub fn decoder_block_streamed<R: ByteReader>(
    reader: &mut R,
    blk: &WhisperStreamedDecoderBlock,
    x: &mut [f32],
    enc_out: &[f32],
    dec_len: usize,
    enc_len: usize,
    d_model: usize,
    n_heads: usize,
    scratch: &mut [f32],
) -> Result<(), WhisperError> {
    if !blk.is_complete() {
        return Err(WhisperError::MissingTensor);
    }
    let dd = dec_len * d_model;
    let self_need = 4 * dd + dec_len * dec_len + d_model;
    let cross_need = (2 * dec_len + 2 * enc_len) * d_model + dec_len * enc_len + d_model;
    let ffn_need = 4 * dd + 4 * d_model;
    let sub_need = self_need.max(cross_need).max(ffn_need);
    if x.len() < dd || enc_out.len() < enc_len * d_model || scratch.len() < 2 * dd + sub_need {
        return Err(WhisperError::InvalidTensorShape);
    }
    let (normed, rest) = scratch.split_at_mut(dd);
    let (sub_out, sub_scratch) = rest.split_at_mut(dd);

    let mut ln_w = [0.0f32; MAX_WHISPER_EMBED_DIM];
    let mut ln_b = [0.0f32; MAX_WHISPER_EMBED_DIM];

    read_tensor_floats(reader, &blk.attn_ln_w, 0, &mut ln_w[..d_model])?;
    read_tensor_floats(reader, &blk.attn_ln_b, 0, &mut ln_b[..d_model])?;
    layer_norm_rows(&x[..dd], normed, dec_len, d_model, &ln_w[..d_model], &ln_b[..d_model], 1e-5)?;
    mha_streamed(reader, &blk.self_attn, normed, normed, dec_len, dec_len, d_model, n_heads, true, sub_out, sub_scratch)?;
    for i in 0..dd {
        x[i] += sub_out[i];
    }

    read_tensor_floats(reader, &blk.cross_attn_ln_w, 0, &mut ln_w[..d_model])?;
    read_tensor_floats(reader, &blk.cross_attn_ln_b, 0, &mut ln_b[..d_model])?;
    layer_norm_rows(&x[..dd], normed, dec_len, d_model, &ln_w[..d_model], &ln_b[..d_model], 1e-5)?;
    mha_streamed(reader, &blk.cross_attn, normed, enc_out, dec_len, enc_len, d_model, n_heads, false, sub_out, sub_scratch)?;
    for i in 0..dd {
        x[i] += sub_out[i];
    }

    read_tensor_floats(reader, &blk.mlp_ln_w, 0, &mut ln_w[..d_model])?;
    read_tensor_floats(reader, &blk.mlp_ln_b, 0, &mut ln_b[..d_model])?;
    layer_norm_rows(&x[..dd], normed, dec_len, d_model, &ln_w[..d_model], &ln_b[..d_model], 1e-5)?;
    let (ffn_h, row_buf) = sub_scratch.split_at_mut(4 * dd);
    linear_rows_streamed(reader, &blk.mlp_fc1_w, Some(&blk.mlp_fc1_b), normed, dec_len, d_model, 4 * d_model, ffn_h, row_buf)?;
    for v in ffn_h.iter_mut() {
        *v = gelu_tanh(*v);
    }
    linear_rows_streamed(reader, &blk.mlp_fc2_w, Some(&blk.mlp_fc2_b), ffn_h, dec_len, 4 * d_model, d_model, sub_out, row_buf)?;
    for i in 0..dd {
        x[i] += sub_out[i];
    }
    Ok(())
}

/// Runs the full streamed Whisper encoder-decoder transformer over `mel_frames`,
/// greedily decoding up to `max_tokens` and emitting token text into `text_out`.
pub fn transcribe_whisper_mels_streamed<R: ByteReader>(
    reader: &mut R,
    spec: &WhisperModelSpec,
    mel_frames: &[[f32; WHISPER_N_MELS]],
    prompt_tokens: &[u32],
    eot_token: u32,
    max_tokens: usize,
    out_tokens: &mut [u32],
    text_out: &mut [u8],
    scratch: &mut [f32],
) -> Result<(usize, usize), WhisperError> {
    let enc_layers = spec.encoder_blocks as usize;
    let dec_layers = spec.decoder_blocks as usize;
    let d_model = spec.embedding_length as usize;
    let n_heads = spec.head_count as usize;
    let vocab_size = spec.vocab_size as usize;
    if enc_layers == 0
        || dec_layers == 0
        || enc_layers > WHISPER_MAX_LAYERS
        || dec_layers > WHISPER_MAX_LAYERS
        || d_model == 0
        || d_model > MAX_WHISPER_EMBED_DIM
        || prompt_tokens.is_empty()
    {
        return Err(WhisperError::InvalidMetadata);
    }
    if !spec.encoder_ln_post_w.present
        || !spec.encoder_ln_post_b.present
        || !spec.decoder_pos_embd.present
        || !spec.decoder_ln_w.present
        || !spec.decoder_ln_b.present
        || spec.encoder_layer_blocks[..enc_layers].iter().any(|b| !b.is_complete())
        || spec.decoder_layer_blocks[..dec_layers].iter().any(|b| !b.is_complete())
    {
        return Err(WhisperError::MissingTensor);
    }

    let t_mel = mel_frames.len();
    let t_enc = (t_mel + 1) / 2;
    let max_dec = (prompt_tokens.len() + max_tokens).min(64);
    let enc_need = t_enc * d_model;
    let dec_need = max_dec * d_model;
    let blk_need = 4 * enc_need.max(dec_need) + (2 * dec_need + 2 * enc_need) + dec_need.max(enc_need) + 4 * d_model;
    if scratch.len() < enc_need + dec_need + blk_need.max(t_mel * d_model) {
        return Err(WhisperError::InvalidTensorShape);
    }
    let (enc_out, rest) = scratch.split_at_mut(enc_need);
    let (dec_hidden, blk_scratch) = rest.split_at_mut(dec_need);

    let enc_len = encoder_conv_stem_streamed(reader, spec, mel_frames, enc_out, blk_scratch)?;
    add_sinusoidal_pos_emb(enc_out, enc_len, d_model)?;
    for l in 0..enc_layers {
        encoder_block_streamed(reader, &spec.encoder_layer_blocks[l], enc_out, enc_len, d_model, n_heads, blk_scratch)?;
    }
    let mut ln_w = [0.0f32; MAX_WHISPER_EMBED_DIM];
    let mut ln_b = [0.0f32; MAX_WHISPER_EMBED_DIM];
    read_tensor_floats(reader, &spec.encoder_ln_post_w, 0, &mut ln_w[..d_model])?;
    read_tensor_floats(reader, &spec.encoder_ln_post_b, 0, &mut ln_b[..d_model])?;
    layer_norm_rows(enc_out, &mut blk_scratch[..enc_len * d_model], enc_len, d_model, &ln_w[..d_model], &ln_b[..d_model], 1e-5)?;
    enc_out[..enc_len * d_model].copy_from_slice(&blk_scratch[..enc_len * d_model]);

    let mut tok_buf = [0u32; 64];
    let mut cur_len = prompt_tokens.len().min(64);
    tok_buf[..cur_len].copy_from_slice(&prompt_tokens[..cur_len]);
    let mut generated = 0usize;
    let mut text_written = 0usize;
    let mut row_buf = [0.0f32; MAX_WHISPER_EMBED_DIM];

    while generated < max_tokens && generated < out_tokens.len() && cur_len < 64 {
        for pos in 0..cur_len {
            let tid = tok_buf[pos] as usize;
            if tid >= vocab_size {
                return Err(WhisperError::InvalidTensorShape);
            }
            let dst = &mut dec_hidden[pos * d_model..(pos + 1) * d_model];
            read_tensor_floats(reader, &spec.decoder_token_embd, (tid * d_model) as u64, dst)?;
            read_tensor_floats(reader, &spec.decoder_pos_embd, (pos * d_model) as u64, &mut row_buf[..d_model])?;
            for i in 0..d_model {
                dst[i] += row_buf[i];
            }
        }
        for l in 0..dec_layers {
            decoder_block_streamed(
                reader,
                &spec.decoder_layer_blocks[l],
                &mut dec_hidden[..cur_len * d_model],
                enc_out,
                cur_len,
                enc_len,
                d_model,
                n_heads,
                blk_scratch,
            )?;
        }
        read_tensor_floats(reader, &spec.decoder_ln_w, 0, &mut ln_w[..d_model])?;
        read_tensor_floats(reader, &spec.decoder_ln_b, 0, &mut ln_b[..d_model])?;
        layer_norm_rows(
            &dec_hidden[..cur_len * d_model],
            &mut blk_scratch[..cur_len * d_model],
            cur_len,
            d_model,
            &ln_w[..d_model],
            &ln_b[..d_model],
            1e-5,
        )?;
        dec_hidden[..cur_len * d_model].copy_from_slice(&blk_scratch[..cur_len * d_model]);

        let last_h = &dec_hidden[(cur_len - 1) * d_model..cur_len * d_model];
        let mut best_tok = 0u32;
        let mut best_logit = f32::NEG_INFINITY;
        for vid in 0..vocab_size {
            read_tensor_floats(reader, &spec.decoder_token_embd, (vid * d_model) as u64, &mut row_buf[..d_model])?;
            let mut dot = 0.0f32;
            for i in 0..d_model {
                dot += last_h[i] * row_buf[i];
            }
            if dot > best_logit {
                best_logit = dot;
                best_tok = vid as u32;
            }
        }
        out_tokens[generated] = best_tok;
        generated += 1;
        if best_tok == eot_token {
            break;
        }
        if (best_tok as usize) < spec.inline_token_count {
            let tlen = spec.inline_token_lens[best_tok as usize] as usize;
            let piece = &spec.inline_tokens[best_tok as usize][..tlen];
            let copy_len = piece.len().min(text_out.len().saturating_sub(text_written));
            text_out[text_written..text_written + copy_len].copy_from_slice(&piece[..copy_len]);
            text_written += copy_len;
        }
        tok_buf[cur_len] = best_tok;
        cur_len += 1;
    }

    Ok((generated, text_written))
}

/// Probes VFS on bare-metal InterOS for a verified Whisper GGUF artifact.
#[cfg(target_os = "none")]
#[allow(dead_code)]
pub fn probe_vfs_whisper_gguf() -> Option<(&'static str, WhisperModelSpec)> {
    for &path in WHISPER_GGUF_PATHS {
        if let Ok(mut reader) = VfsFileReader::open(path) {
            if let Ok(spec) = probe_whisper_gguf(&mut reader) {
                return Some((path, spec));
            }
        }
    }
    None
}

/// Returns `true` only when the full Whisper encoder-decoder transformer graph
/// is implemented AND a verified Whisper GGUF artifact is present and readable in VFS.
pub fn vfs_whisper_provisioned() -> bool {
    if !WHISPER_FULL_GRAPH_IMPLEMENTED {
        return false;
    }
    #[cfg(target_os = "none")]
    {
        probe_vfs_whisper_gguf().is_some()
    }
    #[cfg(not(target_os = "none"))]
    {
        false
    }
}

/// The exact number of `f32` scratch slots the full streamed pipeline needs.
///
/// WHAT it is for: this computes the size only, so a caller that owns a
/// statically sized buffer can ask for the length without running the graph,
/// and so `transcribe_whisper_mels_streamed_auto` knows what to allocate. It
/// does no I/O and allocates nothing itself.
pub fn transcribe_whisper_mels_scratch_len(
    spec: &WhisperModelSpec,
    t_mel: usize,
    prompt_len: usize,
    max_tokens: usize,
) -> usize {
    let d_model = spec.embedding_length as usize;
    let t_enc = (t_mel + 1) / 2;
    let max_dec = (prompt_len + max_tokens).min(64);
    let enc_need = t_enc * d_model;
    let dec_need = max_dec * d_model;
    let blk_need = 4 * enc_need.max(dec_need) + (2 * dec_need + 2 * enc_need) + dec_need.max(enc_need) + 4 * d_model;
    enc_need + dec_need + blk_need.max(t_mel * d_model)
}

/// Runs the complete streamed Whisper encoder-decoder pipeline with automatic
/// scratch sizing and standard Whisper SOT/EOT token selection.
///
/// Allocates the scratch buffer it is handed on the heap, unlike the
/// caller-supplied `transcribe_whisper_mels_streamed` it wraps. It is the only
/// allocating non-test function in this module and is reachable only behind
/// `WHISPER_FULL_GRAPH_IMPLEMENTED`, so a heap-holding caller is a caller that
/// has accepted the graph is still unimplemented.
pub fn transcribe_whisper_mels_streamed_auto<R: ByteReader>(
    reader: &mut R,
    spec: &WhisperModelSpec,
    mel_frames: &[[f32; WHISPER_N_MELS]],
    text_out: &mut [u8],
) -> Result<usize, WhisperError> {
    if mel_frames.is_empty() || text_out.is_empty() {
        return Ok(0);
    }
    let vocab_size = spec.vocab_size as usize;
    let sot = if vocab_size > 50258 { 50258u32 } else { 0u32 };
    let eot = if vocab_size > 50257 {
        50257u32
    } else {
        vocab_size.saturating_sub(1) as u32
    };
    let max_ctx = (spec.decoder_pos_embd.dims[1] as usize)
        .saturating_sub(1)
        .max(1);
    let max_tokens = 32usize.min(max_ctx);
    let need = transcribe_whisper_mels_scratch_len(spec, mel_frames.len(), 1, max_tokens);
    let mut scratch = alloc::vec![0.0f32; need];
    let mut out_tokens = [0u32; 32];
    let (_, n_bytes) = transcribe_whisper_mels_streamed(
        reader,
        spec,
        mel_frames,
        &[sot],
        eot,
        max_tokens,
        &mut out_tokens,
        text_out,
        &mut scratch,
    )?;
    Ok(n_bytes)
}

/// Runs Whisper mel-spectrogram decoding on the VFS-provisioned Whisper GGUF model.
///
/// Fails closed with `STATUS_UNAVAILABLE` until `WHISPER_FULL_GRAPH_IMPLEMENTED`
/// is enabled after full real-model ASR verification: no reader is opened, no
/// scratch is allocated, and `text_out` is left exactly as the caller held it.
pub fn vfs_decode_whisper_mels(
    mel_frames: &[[f32; WHISPER_N_MELS]],
    _flushed: bool,
    text_out: &mut [u8],
) -> Result<usize, u32> {
    if !WHISPER_FULL_GRAPH_IMPLEMENTED {
        let _ = (mel_frames, text_out);
        return Err(interos_std::audio::STATUS_UNAVAILABLE);
    }
    #[cfg(target_os = "none")]
    {
        let Some((path, spec)) = probe_vfs_whisper_gguf() else {
            return Err(interos_std::audio::STATUS_UNAVAILABLE);
        };
        let mut reader =
            VfsFileReader::open(path).map_err(|_| interos_std::audio::STATUS_UNAVAILABLE)?;
        transcribe_whisper_mels_streamed_auto(&mut reader, &spec, mel_frames, text_out)
            .map_err(|_| interos_std::audio::STATUS_UNAVAILABLE)
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (mel_frames, text_out);
        Err(interos_std::audio::STATUS_UNAVAILABLE)
    }
}

/// Helper to probe a raw slice directly (convenience for callers/tests).
pub fn probe_whisper_slice(data: &[u8]) -> Result<WhisperModelSpec, WhisperError> {
    let mut reader = SliceReader::new(data);
    probe_whisper_gguf(&mut reader)
}

#[cfg(test)]
mod tests {
    extern crate std as host_std;
    use super::*;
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

    fn push_str(buf: &mut alloc::vec::Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }

    /// Builds a minimal valid Whisper GGUF v3 fixture in memory for deterministic testing.
    fn build_synthetic_whisper_gguf(dim: usize, tokens: &[&str]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::new();
        out.extend_from_slice(&GGUF_MAGIC.to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes()); // version 3
        out.extend_from_slice(&5u64.to_le_bytes()); // 5 tensors
        out.extend_from_slice(&7u64.to_le_bytes()); // 7 KV pairs

        // 1. general.architecture = "whisper"
        push_str(&mut out, "general.architecture");
        out.extend_from_slice(&8u32.to_le_bytes());
        push_str(&mut out, "whisper");

        // 2. whisper.encoder.block_count = 4
        push_str(&mut out, "whisper.encoder.block_count");
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());

        // 3. whisper.decoder.block_count = 4
        push_str(&mut out, "whisper.decoder.block_count");
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());

        // 4. whisper.encoder.embedding_length = dim
        push_str(&mut out, "whisper.encoder.embedding_length");
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&(dim as u32).to_le_bytes());

        // 4b. whisper.attention.head_count = 2. WHY the fixture states it: the
        // attention step divides the residual width by the head count, so a file
        // that omits the key reaches a division by zero with a shape the probe has
        // already accepted. The fixture carries it because the real format does,
        // and the count has to divide `dim`.
        push_str(&mut out, "whisper.attention.head_count");
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());

        // 5. whisper.mel_bins = 80
        push_str(&mut out, "whisper.mel_bins");
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&(WHISPER_N_MELS as u32).to_le_bytes());

        // 6. tokenizer.ggml.tokens
        push_str(&mut out, "tokenizer.ggml.tokens");
        out.extend_from_slice(&9u32.to_le_bytes());
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&(tokens.len() as u64).to_le_bytes());
        for t in tokens {
            push_str(&mut out, t);
        }

        // Tensor data payloads (all F32, kernel_size=1 for compact fixture).
        let conv1_w_len = dim * WHISPER_N_MELS * 4;
        let conv1_b_len = dim * 4;
        let conv2_w_len = dim * dim * 4;
        let conv2_b_len = dim * 4;
        let tok_emb_len = tokens.len() * dim * 4;

        let off0 = 0u64;
        let off1 = off0 + conv1_w_len as u64;
        let off2 = off1 + conv1_b_len as u64;
        let off3 = off2 + conv2_w_len as u64;
        let off4 = off3 + conv2_b_len as u64;

        let tensors: [(&str, &[u64], u64); 5] = [
            ("encoder.conv1.weight", &[1, WHISPER_N_MELS as u64, dim as u64], off0),
            ("encoder.conv1.bias", &[dim as u64], off1),
            ("encoder.conv2.weight", &[1, dim as u64, dim as u64], off2),
            ("encoder.conv2.bias", &[dim as u64], off3),
            ("decoder.token_embedding.weight", &[dim as u64, tokens.len() as u64], off4),
        ];
        for (name, dims, off) in tensors {
            push_str(&mut out, name);
            out.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            for &d in dims {
                out.extend_from_slice(&d.to_le_bytes());
            }
            out.extend_from_slice(&GGML_TYPE_F32.to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
        }

        // Pad to 32-byte alignment.
        while out.len() % 32 != 0 {
            out.push(0);
        }

        // conv1.weight: positive weights so non-zero mel input activates channel 0.
        for out_ch in 0..dim {
            for _m in 0..WHISPER_N_MELS {
                let w = if out_ch == 0 { 0.05f32 } else { 0.0f32 };
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        // conv1.bias
        for _ in 0..dim {
            out.extend_from_slice(&0.1f32.to_le_bytes());
        }
        // conv2.weight: identity
        for out_ch in 0..dim {
            for in_ch in 0..dim {
                let w = if out_ch == in_ch { 1.0f32 } else { 0.0f32 };
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        // conv2.bias
        for _ in 0..dim {
            out.extend_from_slice(&0.0f32.to_le_bytes());
        }
        // decoder.token_embedding.weight: token 1 ("hello") aligns strongly with channel 0.
        for tok_idx in 0..tokens.len() {
            for d in 0..dim {
                let w = if tok_idx == 1 && d == 0 {
                    5.0f32
                } else {
                    -0.5f32
                };
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        assert_eq!(
            out.len() % 1,
            0
        );
        let _ = tok_emb_len;
        out
    }

    #[test]
    fn whisper_probe_rejects_missing_corrupt_and_legacy_ggml_binary() {
        assert_eq!(probe_whisper_slice(&[]).err(), Some(WhisperError::IoError));
        assert_eq!(
            probe_whisper_slice(b"BAD_MAGIC_BYTES_0000000000000000").err(),
            Some(WhisperError::InvalidMagic)
        );
        assert_eq!(
            probe_whisper_slice(&LEGACY_GGML_MAGIC.to_le_bytes()).err(),
            Some(WhisperError::LegacyGgmlFormat)
        );

        // Host VFS probe fails closed truthfully when no Whisper GGUF is mounted.
        assert!(!vfs_whisper_provisioned());
        let mut text = [0u8; 32];
        assert_eq!(
            vfs_decode_whisper_mels(&[[0.0f32; WHISPER_N_MELS]], true, &mut text),
            Err(interos_std::audio::STATUS_UNAVAILABLE)
        );

        // If depot holds legacy `models/ggml-tiny.en.bin`, verify it is truthfully rejected as LegacyGgmlFormat.
        for dir in ["../../models", "models"] {
            let p = host_std::path::Path::new(dir).join("ggml-tiny.en.bin");
            if p.exists() {
                let mut reader = HostFileReader(host_std::fs::File::open(&p).expect("open ggml-tiny.en.bin"));
                assert_eq!(
                    probe_whisper_gguf(&mut reader).err(),
                    Some(WhisperError::LegacyGgmlFormat)
                );
            }
        }
    }

    #[test]
    fn whisper_fails_closed_until_full_graph_implemented() {
        assert!(!WHISPER_FULL_GRAPH_IMPLEMENTED);
        assert!(!supports_full_transcription());
        assert!(!vfs_whisper_provisioned());

        // WHY a poison-pattern buffer instead of zeros: a zeroed buffer cannot
        // tell "untouched" from "silently cleared", so a fail-closed path that
        // writes into the caller's transcript buffer still looks correct. The
        // poison is what makes the no-write half of the promise observable.
        let mut text = [0xA5u8; 32];
        assert_eq!(
            vfs_decode_whisper_mels(&[[1.0f32; WHISPER_N_MELS]; 4], true, &mut text),
            Err(interos_std::audio::STATUS_UNAVAILABLE)
        );
        assert!(
            text.iter().all(|&b| b == 0xA5),
            "fail-closed Whisper must not write the caller's text buffer"
        );
        // Empty input and an empty buffer both answer 0 without writing.
        let mut empty_out = [0xA5u8; 0];
        assert_eq!(
            vfs_decode_whisper_mels(&[], false, &mut empty_out),
            Err(interos_std::audio::STATUS_UNAVAILABLE)
        );
    }

    #[test]
    fn partial_conv_stem_probe_synthetic_whisper_gguf() {
        // Exercises only the GGUF probe and partial pooled-mean conv1/conv2 stem helper,
        // NOT full Whisper encoder-decoder transformer transcription.
        let gguf = build_synthetic_whisper_gguf(8, &["<pad>", "hello", "world"]);
        let mut reader = SliceReader::new(&gguf);
        let spec = probe_whisper_gguf(&mut reader).expect("probe synthetic whisper GGUF");
        assert_eq!(spec.encoder_blocks, 4);
        assert_eq!(spec.decoder_blocks, 4);
        assert_eq!(spec.embedding_length, 8);
        assert_eq!(spec.mel_bins, WHISPER_N_MELS as u32);
        assert_eq!(spec.vocab_size, 3);

        let mels = [[1.0f32; WHISPER_N_MELS]; 2];
        let mut out = [0u8; 32];
        let len = decode_whisper_mels_with_gguf(&mut reader, &spec, &mels, &mut out)
            .expect("decode whisper mels");
        assert_eq!(&out[..len], b"hello");
    }

    /// Rewrites the `whisper.attention.head_count` value in a built fixture.
///
/// WHY the value is patched rather than a fixture rebuilt per case: the refusal
/// under test is about one number, and a fixture that could omit the key, state a
/// count the residual width does not divide, and state a count wider than the
/// width is three fixtures where one byte patch over a known offset is exact.
fn patch_head_count(gguf: &mut [u8], value: u32) {
    let key = b"whisper.attention.head_count";
    let at = gguf
        .windows(key.len())
        .position(|window| window == key)
        .expect("the fixture states a head count");
    // After the key: its u64 length is before it, its u32 type and u32 value
    // follow it.
    let value_at = at + key.len() + 4 /* GGML type word */;
    gguf[value_at..value_at + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn whisper_probe_refuses_a_head_count_the_residual_width_cannot_split() {
    /// The attention step divides the residual width by the head count, so a file
    /// that omits the key, states a count the width does not divide, or states a
    /// count wider than the width reaches a division by zero with a shape the
    /// probe has already accepted. It is refused here instead, by the rule the
    /// in-memory `multi_head_attention` applies, so the two formulations cannot
    /// disagree about the same file.
    let base = build_synthetic_whisper_gguf(8, &["<pad>", "hello", "world"]);
    // The fixture as built probes, so each case below is one changed number.
    assert!(probe_whisper_gguf(&mut SliceReader::new(&base)).is_ok());

    for bad in [0u32, 3, 9] {
        let mut gguf = base.clone();
        patch_head_count(&mut gguf, bad);
        assert_eq!(
            probe_whisper_gguf(&mut SliceReader::new(&gguf)).err(),
            Some(WhisperError::InvalidMetadata),
            "head_count = {bad} must be refused by the probe, not reached by the attention step"
        );
    }
}

#[test]
fn whisper_mha_streamed_refuses_a_head_count_it_cannot_split() {
    /// The probe is the gate that keeps a real artifact out of the division; this
    /// is the belt under it. `mha_streamed` takes `n_heads` as an argument, so a
    /// caller that computes it some other way would divide by zero on a service
    /// where a panic is a dead daemon -- which is why the guard reads its
    /// arguments before it looks at the tensors.
    let gguf = build_synthetic_whisper_gguf(8, &["<pad>", "hello", "world"]);
    let mut reader = SliceReader::new(&gguf);
    let spec = probe_whisper_gguf(&mut reader).expect("probe synthetic whisper GGUF");
    let d_model = spec.embedding_length as usize;
    let mha = WhisperStreamedMha::EMPTY;

    let seq_len = 1usize;
    let x = alloc::vec![0.0f32; seq_len * d_model];
    let mut out = alloc::vec![0.0f32; seq_len * d_model];
    let mut scratch = alloc::vec![0.0f32; mha_scratch_len(seq_len, seq_len, d_model)];
    for n_heads in [0usize, 3, 9] {
        assert_eq!(
            mha_streamed(
                &mut reader,
                &mha,
                &x,
                &x,
                seq_len,
                seq_len,
                d_model,
                n_heads,
                false,
                &mut out,
                &mut scratch,
            ),
            Err(WhisperError::InvalidTensorShape),
            "n_heads = {n_heads} must be refused before the head split, not divided by"
        );
    }
}

fn make_identity_matrix(d: usize, scale: f32) -> alloc::vec::Vec<f32> {
        let mut w = alloc::vec![0.0f32; d * d];
        for i in 0..d {
            w[i * d + i] = scale;
        }
        w
    }

    #[test]
    fn whisper_sinusoidal_pos_emb_matches_formula_and_tiny_dims() {
        let mut x = alloc::vec![0.0f32; 4 * WHISPER_TINY_D_MODEL];
        add_sinusoidal_pos_emb(&mut x, 4, WHISPER_TINY_D_MODEL).expect("add sinusoidal pos emb");

        // At pos=0: sin(0)=0 for first half, cos(0)=1 for second half.
        let half = WHISPER_TINY_D_MODEL / 2;
        for i in 0..half {
            assert!(x[i].abs() < 1e-6, "pos=0 sin channel {i} should be 0, got {}", x[i]);
            assert!((x[half + i] - 1.0).abs() < 1e-6, "pos=0 cos channel {i} should be 1, got {}", x[half + i]);
        }

        // Distinct positions produce distinct embeddings.
        let pos1 = &x[WHISPER_TINY_D_MODEL..2 * WHISPER_TINY_D_MODEL];
        let pos2 = &x[2 * WHISPER_TINY_D_MODEL..3 * WHISPER_TINY_D_MODEL];
        let diff: f32 = pos1.iter().zip(pos2.iter()).map(|(a, b)| (a - b).abs()).sum();
        assert!(diff > 1.0, "distinct positions must differ, diff={diff}");

        // Rejects seq_len > WHISPER_MAX_AUDIO_CTX (1500).
        let mut small = [0.0f32; 4];
        assert_eq!(
            add_sinusoidal_pos_emb(&mut small, WHISPER_MAX_AUDIO_CTX + 1, 4).err(),
            Some(WhisperError::InvalidTensorShape)
        );
    }

    #[test]
    fn whisper_causal_mask_prevents_future_leakage() {
        let d = 4;
        let n_heads = 2;
        let seq_len = 2;
        let eye = make_identity_matrix(d, 1.0);
        let zeros = alloc::vec![0.0f32; d];
        let weights = WhisperMhaWeights {
            q_w: &eye,
            q_b: &zeros,
            k_w: &eye,
            k_b: &zeros,
            v_w: &eye,
            v_b: &zeros,
            out_w: &eye,
            out_b: &zeros,
        };

        let in_a = [1.0f32, 0.0, 0.0, 0.0, 0.0, 5.0, 0.0, 0.0];
        let in_b = [1.0f32, 0.0, 0.0, 0.0, 0.0, -5.0, 3.0, 2.0];
        let mut out_a = [0.0f32; 8];
        let mut out_b = [0.0f32; 8];
        let mut scratch = alloc::vec![0.0f32; mha_scratch_len(seq_len, seq_len, d)];

        multi_head_attention(&in_a, &in_a, &in_a, seq_len, seq_len, d, n_heads, true, &weights, &mut out_a, &mut scratch)
            .expect("causal mha a");
        multi_head_attention(&in_b, &in_b, &in_b, seq_len, seq_len, d, n_heads, true, &weights, &mut out_b, &mut scratch)
            .expect("causal mha b");

        // Position 0 must be identical regardless of future token at position 1.
        for i in 0..d {
            assert!((out_a[i] - out_b[i]).abs() < 1e-6, "future token leaked into pos 0 at {i}");
        }
        // Position 1 must differ because its own input changed.
        let pos1_diff: f32 = out_a[d..2 * d].iter().zip(out_b[d..2 * d].iter()).map(|(a, b)| (a - b).abs()).sum();
        assert!(pos1_diff > 1.0, "pos 1 should reflect changed token, diff={pos1_diff}");
    }

    #[test]
    fn whisper_encoder_and_decoder_preserve_temporal_order() {
        let d = 4;
        let n_heads = 2;
        let seq_len = 2;
        let ones = alloc::vec![1.0f32; d];
        let zeros = alloc::vec![0.0f32; d];
        let mut q_w = make_identity_matrix(d, 1.0);
        q_w[1] = 0.5;
        let k_w = make_identity_matrix(d, 1.0);
        let v_w = make_identity_matrix(d, 1.0);
        let out_w = make_identity_matrix(d, 1.0);
        let fc1_w = alloc::vec![0.25f32; 4 * d * d];
        let fc1_b = alloc::vec![0.0f32; 4 * d];
        let fc2_w = alloc::vec![0.25f32; d * 4 * d];
        let fc2_b = alloc::vec![0.0f32; d];

        let mha = WhisperMhaWeights {
            q_w: &q_w,
            q_b: &zeros,
            k_w: &k_w,
            k_b: &zeros,
            v_w: &v_w,
            v_b: &zeros,
            out_w: &out_w,
            out_b: &zeros,
        };
        let enc_blk = WhisperEncoderBlockWeights {
            ln1_w: &ones,
            ln1_b: &zeros,
            attn: mha,
            ln2_w: &ones,
            ln2_b: &zeros,
            fc1_w: &fc1_w,
            fc1_b: &fc1_b,
            fc2_w: &fc2_w,
            fc2_b: &fc2_b,
        };
        let dec_blk = WhisperDecoderBlockWeights {
            self_ln_w: &ones,
            self_ln_b: &zeros,
            self_attn: mha,
            cross_ln_w: &ones,
            cross_ln_b: &zeros,
            cross_attn: mha,
            ffn_ln_w: &ones,
            ffn_ln_b: &zeros,
            fc1_w: &fc1_w,
            fc1_b: &fc1_b,
            fc2_w: &fc2_w,
            fc2_b: &fc2_b,
        };

        let frame_a = [2.0f32, -1.0, 0.5, 0.0];
        let frame_b = [-1.5f32, 3.0, -0.5, 1.0];

        let mut enc_ab = [frame_a[0], frame_a[1], frame_a[2], frame_a[3], frame_b[0], frame_b[1], frame_b[2], frame_b[3]];
        let mut enc_ba = [frame_b[0], frame_b[1], frame_b[2], frame_b[3], frame_a[0], frame_a[1], frame_a[2], frame_a[3]];
        add_sinusoidal_pos_emb(&mut enc_ab, seq_len, d).unwrap();
        add_sinusoidal_pos_emb(&mut enc_ba, seq_len, d).unwrap();

        let mut enc_scratch = alloc::vec![0.0f32; encoder_block_scratch_len(seq_len, d)];
        encoder_block(&mut enc_ab, seq_len, d, n_heads, &enc_blk, &mut enc_scratch).unwrap();
        encoder_block(&mut enc_ba, seq_len, d, n_heads, &enc_blk, &mut enc_scratch).unwrap();

        let enc_diff: f32 = enc_ab.iter().zip(enc_ba.iter()).map(|(a, b)| (a - b).abs()).sum();
        assert!(enc_diff > 1e-2, "encoder [A, B] vs [B, A] must differ, diff={enc_diff}");

        let mut dec_ab = [0.5f32, 1.0, -0.5, 0.0, -0.5, 0.0, 1.0, 0.5];
        let mut dec_ba = dec_ab;
        let mut dec_scratch = alloc::vec![0.0f32; decoder_block_scratch_len(seq_len, seq_len, d)];
        decoder_block(&mut dec_ab, seq_len, &enc_ab, seq_len, d, n_heads, &dec_blk, &mut dec_scratch).unwrap();
        decoder_block(&mut dec_ba, seq_len, &enc_ba, seq_len, d, n_heads, &dec_blk, &mut dec_scratch).unwrap();

        let dec_diff: f32 = dec_ab.iter().zip(dec_ba.iter()).map(|(a, b)| (a - b).abs()).sum();
        assert!(dec_diff > 1e-3, "decoder must be sensitive to encoder temporal order, diff={dec_diff}");
    }

    #[test]
    fn whisper_greedy_decode_terminates_on_eot_and_respects_max_tokens() {
        let d = 4;
        let n_heads = 2;
        let enc_len = 2;
        let vocab_size = (WHISPER_EOT_TOKEN as usize) + 1;

        let ones = alloc::vec![1.0f32; d];
        let zeros = alloc::vec![0.0f32; d];
        let eye = make_identity_matrix(d, 1.0);
        let zero_mat = alloc::vec![0.0f32; d * d];
        let fc1_w = alloc::vec![0.0f32; 4 * d * d];
        let fc1_b = alloc::vec![0.0f32; 4 * d];
        let fc2_w = alloc::vec![0.0f32; d * 4 * d];
        let fc2_b = alloc::vec![0.0f32; d];

        let zero_mha = WhisperMhaWeights {
            q_w: &zero_mat,
            q_b: &zeros,
            k_w: &zero_mat,
            k_b: &zeros,
            v_w: &zero_mat,
            v_b: &zeros,
            out_w: &eye,
            out_b: &zeros,
        };
        let dec_blk = WhisperDecoderBlockWeights {
            self_ln_w: &ones,
            self_ln_b: &zeros,
            self_attn: zero_mha,
            cross_ln_w: &ones,
            cross_ln_b: &zeros,
            cross_attn: zero_mha,
            ffn_ln_w: &ones,
            ffn_ln_b: &zeros,
            fc1_w: &fc1_w,
            fc1_b: &fc1_b,
            fc2_w: &fc2_w,
            fc2_b: &fc2_b,
        };

        // Token 0 (SOT) -> predicts Token 1; Token 1 -> predicts EOT (50257).
        let mut token_emb = alloc::vec![0.0f32; vocab_size * d];
        // Token 0 embedding: [1, -1, 0, 0] -> normalized -> [+1, -1, 0, 0]
        token_emb[0] = 1.0;
        token_emb[1] = -1.0;
        // Token 1 embedding: [1, -1, 0, 0] -> Wait, make token 1 distinct so it maps to EOT!
        // Token 0: [2, 0, -2, 0] -> norm is [1, 0, -1, 0], aligns with Token 1's [3, 0, -3, 0]?
        // Better: Token 0 = [2, 1, -1, -2]; Token 1 = [2, 1, -1, -2] won't distinguish.
        // Instead, Token 0 = [2, 0, -1, -1] (mean=0, norm=[+1.41, 0, -0.71, -0.71]).
        // Token 1 = [1.41, 0, -0.71, -0.71]? No, if Token 1 = [-2, 0, 1, 1], then:
        //   At step 0 (input Token 0 = [2, 0, -1, -1]): dot with Token 1 [-2,0,1,1] is negative!
        // Let's make Token 0 = [2, 0, -1, -1], Token 1 = [3, 1, -2, -2], EOT = [-1, 3, -1, -1]:
        //   Norm(Token 0) ~ [1.63, 0, -0.82, -0.82]:
        //     dot(Norm(T0), T0) = 3.26 + 0 + 0.82 + 0.82 = 4.90
        //     dot(Norm(T0), T1) = 4.89 + 0 + 1.64 + 1.64 = 8.17 (highest!)
        //     dot(Norm(T0), EOT) = -1.63 + 0 + 0.82 + 0.82 = 0.01
        //   Norm(Token 1) = [3, 1, -2, -2] -> mean=0, var=(9+1+4+4)/4=4.5, std=2.12 -> [1.41, 0.47, -0.94, -0.94]:
        //     Wait: dot(Norm(T1), T1) = 4.24+0.47+1.88+1.88 = 8.47, so EOT needs larger magnitude along Norm(T1)!
        //     Make EOT = [10, 10, -10, -10]:
        //     dot(Norm(T0), EOT) = 16.3 + 0 + 8.2 + 8.2 = 32.7 (oops, would hit EOT at step 0!).
        //     Make EOT = [-2, 10, -4, -4]:
        //     dot(Norm(T0), EOT) = -3.26 + 0 + 3.28 + 3.28 = 3.30 (< 8.17, so T1 wins at step 0!)
        //     dot(Norm(T1), EOT) = -2.82 + 4.71 + 3.76 + 3.76 = 9.41 (> 8.47, so EOT wins at step 1!)
        token_emb[0..4].copy_from_slice(&[2.0, 0.0, -1.0, -1.0]);
        token_emb[4..8].copy_from_slice(&[3.0, 1.0, -2.0, -2.0]);
        let eot_off = (WHISPER_EOT_TOKEN as usize) * d;
        token_emb[eot_off..eot_off + 4].copy_from_slice(&[-2.0, 10.0, -4.0, -4.0]);

        let enc_out = alloc::vec![0.0f32; enc_len * d];
        let pos_emb = alloc::vec![0.0f32; 8 * d];
        let mut out_tokens = [0u32; 6];
        let mut tokens_scratch = [0u32; 8];
        let mut dec_hidden_scratch = alloc::vec![0.0f32; 8 * d];
        let mut block_scratch = alloc::vec![0.0f32; decoder_block_scratch_len(8, enc_len, d)];

        let n = whisper_greedy_decode(
            &enc_out,
            enc_len,
            d,
            n_heads,
            &[dec_blk],
            &ones,
            &zeros,
            &token_emb,
            &pos_emb,
            vocab_size,
            &[0],
            6,
            &mut out_tokens,
            &mut tokens_scratch,
            &mut dec_hidden_scratch,
            &mut block_scratch,
        )
        .expect("greedy decode with EOT");
        assert_eq!(n, 1, "should generate [1] then stop on EOT=50257");
        assert_eq!(out_tokens[0], 1);

        // Also verify max_tokens=0 bound returns 0.
        let n0 = whisper_greedy_decode(
            &enc_out,
            enc_len,
            d,
            n_heads,
            &[dec_blk],
            &ones,
            &zeros,
            &token_emb,
            &pos_emb,
            vocab_size,
            &[0],
            0,
            &mut out_tokens,
            &mut tokens_scratch,
            &mut dec_hidden_scratch,
            &mut block_scratch,
        )
        .expect("greedy decode max_tokens=0");
        assert_eq!(n0, 0);
    }

    fn build_full_synthetic_whisper_gguf(
        dim: usize,
        tokens: &[&str],
        eot_id: usize,
    ) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec::Vec::new();
        let mel_bins = WHISPER_N_MELS;
        let vocab_size = tokens.len();

        // Collect (name, dims, data)
        let mut tensors: alloc::vec::Vec<(&str, alloc::vec::Vec<u64>, alloc::vec::Vec<f32>)> =
            alloc::vec::Vec::new();

        tensors.push(("encoder.conv1.weight", alloc::vec![3, mel_bins as u64, dim as u64], alloc::vec![0.02f32; dim * mel_bins * 3]));
        tensors.push(("encoder.conv1.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("encoder.conv2.weight", alloc::vec![3, dim as u64, dim as u64], alloc::vec![0.02f32; dim * dim * 3]));
        tensors.push(("encoder.conv2.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("encoder.ln_post.weight", alloc::vec![dim as u64], alloc::vec![1.0f32; dim]));
        tensors.push(("encoder.ln_post.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));

        let eye = make_identity_matrix(dim, 0.5);
        tensors.push(("encoder.blocks.0.attn_ln.weight", alloc::vec![dim as u64], alloc::vec![1.0f32; dim]));
        tensors.push(("encoder.blocks.0.attn_ln.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("encoder.blocks.0.attn.query.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("encoder.blocks.0.attn.query.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("encoder.blocks.0.attn.key.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("encoder.blocks.0.attn.value.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("encoder.blocks.0.attn.value.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("encoder.blocks.0.attn.out.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("encoder.blocks.0.attn.out.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("encoder.blocks.0.mlp_ln.weight", alloc::vec![dim as u64], alloc::vec![1.0f32; dim]));
        tensors.push(("encoder.blocks.0.mlp_ln.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("encoder.blocks.0.mlp.0.weight", alloc::vec![dim as u64, (4 * dim) as u64], alloc::vec![0.05f32; 4 * dim * dim]));
        tensors.push(("encoder.blocks.0.mlp.0.bias", alloc::vec![(4 * dim) as u64], alloc::vec![0.0f32; 4 * dim]));
        tensors.push(("encoder.blocks.0.mlp.2.weight", alloc::vec![(4 * dim) as u64, dim as u64], alloc::vec![0.05f32; 4 * dim * dim]));
        tensors.push(("encoder.blocks.0.mlp.2.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));

        tensors.push(("decoder.positional_embedding", alloc::vec![dim as u64, 16], alloc::vec![0.0f32; 16 * dim]));
        tensors.push(("decoder.ln.weight", alloc::vec![dim as u64], alloc::vec![1.0f32; dim]));
        tensors.push(("decoder.ln.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));

        tensors.push(("decoder.blocks.0.attn_ln.weight", alloc::vec![dim as u64], alloc::vec![1.0f32; dim]));
        tensors.push(("decoder.blocks.0.attn_ln.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.attn.query.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("decoder.blocks.0.attn.query.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.attn.key.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("decoder.blocks.0.attn.value.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("decoder.blocks.0.attn.value.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.attn.out.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("decoder.blocks.0.attn.out.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.cross_attn_ln.weight", alloc::vec![dim as u64], alloc::vec![1.0f32; dim]));
        tensors.push(("decoder.blocks.0.cross_attn_ln.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.cross_attn.query.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("decoder.blocks.0.cross_attn.query.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.cross_attn.key.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("decoder.blocks.0.cross_attn.value.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("decoder.blocks.0.cross_attn.value.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.cross_attn.out.weight", alloc::vec![dim as u64, dim as u64], eye.clone()));
        tensors.push(("decoder.blocks.0.cross_attn.out.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.mlp_ln.weight", alloc::vec![dim as u64], alloc::vec![1.0f32; dim]));
        tensors.push(("decoder.blocks.0.mlp_ln.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));
        tensors.push(("decoder.blocks.0.mlp.0.weight", alloc::vec![dim as u64, (4 * dim) as u64], alloc::vec![0.05f32; 4 * dim * dim]));
        tensors.push(("decoder.blocks.0.mlp.0.bias", alloc::vec![(4 * dim) as u64], alloc::vec![0.0f32; 4 * dim]));
        tensors.push(("decoder.blocks.0.mlp.2.weight", alloc::vec![(4 * dim) as u64, dim as u64], alloc::vec![0.05f32; 4 * dim * dim]));
        tensors.push(("decoder.blocks.0.mlp.2.bias", alloc::vec![dim as u64], alloc::vec![0.0f32; dim]));

        let mut tok_emb = alloc::vec![0.0f32; vocab_size * dim];
        for v in 0..vocab_size {
            for d in 0..dim {
                tok_emb[v * dim + d] = if v == eot_id { -2.0 } else if d == 0 { (v as f32) + 1.0 } else { 0.1 };
            }
        }
        tensors.push(("decoder.token_embedding.weight", alloc::vec![dim as u64, vocab_size as u64], tok_emb));

        buf.extend_from_slice(&GGUF_MAGIC.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
        buf.extend_from_slice(&7u64.to_le_bytes());

        let push_kv_str = |b: &mut alloc::vec::Vec<u8>, k: &str, v: &str| {
            push_str(b, k);
            b.extend_from_slice(&8u32.to_le_bytes());
            push_str(b, v);
        };
        let push_kv_u32 = |b: &mut alloc::vec::Vec<u8>, k: &str, v: u32| {
            push_str(b, k);
            b.extend_from_slice(&4u32.to_le_bytes());
            b.extend_from_slice(&v.to_le_bytes());
        };
        push_kv_str(&mut buf, "general.architecture", "whisper");
        push_kv_u32(&mut buf, "whisper.encoder.block_count", 1);
        push_kv_u32(&mut buf, "whisper.decoder.block_count", 1);
        push_kv_u32(&mut buf, "whisper.embedding_length", dim as u32);
        push_kv_u32(&mut buf, "whisper.attention.head_count", 2);
        push_kv_u32(&mut buf, "whisper.mel_bins", mel_bins as u32);
        push_str(&mut buf, "tokenizer.ggml.tokens");
        buf.extend_from_slice(&9u32.to_le_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes());
        buf.extend_from_slice(&(vocab_size as u64).to_le_bytes());
        for tok in tokens {
            push_str(&mut buf, tok);
        }

        let mut offset = 0u64;
        for (name, dims, data) in &tensors {
            push_str(&mut buf, name);
            buf.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            for d in dims {
                buf.extend_from_slice(&d.to_le_bytes());
            }
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&offset.to_le_bytes());
            offset += (data.len() * 4) as u64;
        }
        while buf.len() % 32 != 0 {
            buf.push(0);
        }
        for (_, _, data) in &tensors {
            for &v in data {
                buf.extend_from_slice(&v.to_le_bytes());
            }
        }
        buf
    }

    #[test]
    fn temporal_conv_stem_downsamples_2x_and_preserves_order() {
        let gguf = build_full_synthetic_whisper_gguf(8, &["<|sot|>", "hi", "<|eot|>"], 2);
        let mut reader = SliceReader::new(&gguf);
        let spec = probe_whisper_gguf(&mut reader).expect("probe synthetic whisper");
        let mel_a = [[0.25f32; WHISPER_N_MELS]; 6];
        let mut mel_b = mel_a;
        mel_b[5] = [1.5f32; WHISPER_N_MELS];

        let mut out_a = [0.0f32; 3 * 8];
        let mut out_b = [0.0f32; 3 * 8];
        let mut scratch = [0.0f32; 6 * 8];
        let enc_a = encoder_conv_stem_streamed(&mut reader, &spec, &mel_a, &mut out_a, &mut scratch)
            .expect("conv stem a");
        let enc_b = encoder_conv_stem_streamed(&mut reader, &spec, &mel_b, &mut out_b, &mut scratch)
            .expect("conv stem b");
        assert_eq!(enc_a, 3);
        assert_eq!(enc_b, 3);
        // Frame 0 only sees t=0..1, so frame 0 must match while frame 2 differs.
        let diff0: f32 = (0..8).map(|d| (out_a[d] - out_b[d]).abs()).sum();
        let diff2: f32 = (0..8).map(|d| (out_a[16 + d] - out_b[16 + d]).abs()).sum();
        assert!(diff0 < 1e-6, "frame 0 should be unaffected by frame 5, diff0={diff0}");
        assert!(diff2 > 1e-2, "frame 2 should reflect frame 5, diff2={diff2}");
    }

    #[test]
    fn streamed_whisper_full_transformer_synthetic_gguf() {
        let gguf = build_full_synthetic_whisper_gguf(8, &["<|sot|>", "hello", " world", "<|eot|>"], 3);
        let mut reader = SliceReader::new(&gguf);
        let spec = probe_whisper_gguf(&mut reader).expect("probe full synthetic whisper");
        assert!(spec.encoder_layer_blocks[0].is_complete());
        assert!(spec.decoder_layer_blocks[0].is_complete());

        let mels = [[0.4f32; WHISPER_N_MELS]; 4];
        let mut out_tokens = [0u32; 4];
        let mut text_out = [0u8; 64];
        let mut scratch = alloc::vec![0.0f32; 4096];
        let (n_tok, n_bytes) = transcribe_whisper_mels_streamed(
            &mut reader,
            &spec,
            &mels,
            &[0],
            3,
            4,
            &mut out_tokens,
            &mut text_out,
            &mut scratch,
        )
        .expect("transcribe full synthetic whisper");
        assert!(n_tok >= 1 && n_tok <= 4);
        assert!(n_bytes > 0);
        let text = core::str::from_utf8(&text_out[..n_bytes]).expect("utf8 text");
        assert!(!text.is_empty());

        let mut auto_buf = [0u8; 64];
        let auto_bytes =
            transcribe_whisper_mels_streamed_auto(&mut reader, &spec, &mels, &mut auto_buf)
                .expect("auto streamed whisper");
        assert!(auto_bytes >= n_bytes);
        assert_eq!(&auto_buf[..n_bytes], &text_out[..n_bytes]);
    }
}
