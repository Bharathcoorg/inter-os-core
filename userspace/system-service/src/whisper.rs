// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Zero-allocation Whisper GGUF probe and partial conv-stem helper for InterOS `voiced`.
//!
//! Strictly `#![no_std]` and zero heap allocation. Verifies real Whisper GGUF
//! artifacts (`general.architecture = "whisper"`, `whisper.mel_bins = 80`,
//! encoder conv stem + decoder token embeddings) from VFS, rejecting legacy
//! GGML binaries (`models/ggml-tiny.en.bin`, magic `0x67676d6c`) and absent files
//! truthfully with `STATUS_UNAVAILABLE`.
//!
//! Platform Truth Contract:
//! - Missing: full temporal 2x conv1d over the sequence, sinusoidal positional
//!   embeddings, encoder transformer layers, decoder transformer layers with
//!   causal self-attention + cross-attention, and autoregressive decoding loop
//!   (`decode_whisper_mels_with_gguf` only pools mel frames into a mean frame
//!   and projects against `decoder.token_embedding.weight`).
//! - Repository artifact note: `models/ggml-tiny.en.bin` is a legacy GGML
//!   binary (`LEGACY_GGML_MAGIC = 0x67676d6c`), not a verified Whisper GGUF.
//! - Because `WHISPER_FULL_GRAPH_IMPLEMENTED` is `false`, `vfs_whisper_provisioned()`
//!   returns `false` and `vfs_decode_whisper_mels()` fails closed with
//!   `STATUS_UNAVAILABLE`.

use crate::gguf::{align_up, DEFAULT_ALIGNMENT, GGUF_MAGIC, MAX_TENSOR_ALIGNMENT};
use crate::inference::speech::WHISPER_N_MELS;
use crate::inference::{f16_to_f32, f32_cos, f32_exp, f32_ln, f32_sin, f32_sqrt, gelu_tanh};
use super::kokoro::{ByteReader, KokoroError, SliceReader};
#[cfg(target_os = "none")]
use super::kokoro::VfsFileReader;

/// Whether the complete Whisper encoder-decoder transformer transcription graph is implemented.
///
/// Missing stages: temporal 2x conv1d, sinusoidal positional embeddings,
/// encoder transformer layers, decoder transformer layers with causal
/// self-attention + cross-attention, and autoregressive decoding loop.
/// Additionally, `models/ggml-tiny.en.bin` is a legacy GGML binary.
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
            b"decoder.token_embedding.weight" | b"token_embd.weight" => {
                spec.decoder_token_embd = slice;
            }
            _ => {}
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

/// Decodes Whisper log-mel frames using a verified Whisper GGUF in VFS on bare-metal InterOS.
///
/// Fails closed with `Err(STATUS_UNAVAILABLE)` while `WHISPER_FULL_GRAPH_IMPLEMENTED`
/// is `false`.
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
        decode_whisper_mels_with_gguf(&mut reader, &spec, mel_frames, text_out)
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
        out.extend_from_slice(&6u64.to_le_bytes()); // 6 KV pairs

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

        let mut text = [0u8; 32];
        assert_eq!(
            vfs_decode_whisper_mels(&[[1.0f32; WHISPER_N_MELS]; 4], true, &mut text),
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
}
