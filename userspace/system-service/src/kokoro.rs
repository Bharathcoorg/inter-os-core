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
//!   `probe_kokoro_decoder`) and ALBERT text-encoder blocks (`encode_kokoro_tokens`).
//! - Not yet implemented: phonemizer, duration/prosody predictor, BiLSTM,
//!   AdaIN ResBlocks, and full iSTFT waveform decoder (`decode_kokoro_stft_frame`
//!   only performs a condensed `a.gen.bert_enc` + `conv_post` center-tap probe).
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
use crate::inference::{f16_to_f32, f32_cos, f32_exp, f32_sin, f32_sqrt, f32_tanh, gelu_tanh};
use crate::inference::speech::{
    hann_window_20, KokoroStreamSynthesizer, KOKORO_ISTFT_FREQS, KOKORO_ISTFT_HOP,
    KOKORO_ISTFT_N_FFT,
};
#[cfg(target_os = "none")]
use interos_std as std;

/// Whether the complete Kokoro-82M speech synthesis graph is implemented.
///
/// Implemented: GGUF v3 probe (`probe_kokoro_encoder`, `probe_kokoro_decoder`)
/// and ALBERT text-encoder blocks (`encode_kokoro_tokens`).
/// Not yet implemented: phonemizer, duration/prosody predictor, BiLSTM,
/// AdaIN ResBlocks, and full iSTFT waveform decoder.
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
            for tok_idx in 0..count {
                let slen = cur.read_u64()?;
                if slen == 1 {
                    let b = cur.read_u8()?;
                    if (b as usize) < 128 && tok_idx <= u16::MAX as u64 {
                        ascii_token_map[b as usize] = tok_idx as u16;
                    }
                } else {
                    cur.skip(slen)?;
                }
            }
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
        || vocab_size == 0
    {
        return Err(KokoroError::InvalidMetadata);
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
            if suffix.len() >= 4 && suffix[1] == b'.' && suffix[3] == b'.' && matches!(suffix[0], b'0' | b'1' | b'2') {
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
                (Some(&mut spec.dec_encode), &name[b"a.gen.dec.encode.".len()..])
            } else {
                let suffix = &name[b"a.gen.dec.decode.".len()..];
                if suffix.len() >= 2 && suffix[1] == b'.' && matches!(suffix[0], b'0' | b'1' | b'2' | b'3') {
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
    for (out_ch, slot) in conv_out.iter_mut().enumerate().take(KOKORO_CONV_POST_OUT_CH) {
        let mut acc = *slot;
        for in_ch in 0..KOKORO_CONV_POST_IN_CH {
            let elem_off = ((out_ch * KOKORO_CONV_POST_IN_CH + in_ch) * kernel_len) as u64;
            read_tensor_floats(dec_reader, &dec_spec.conv_post_w, elem_off, &mut tap_buf[..tap_len])?;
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
                let w_slice = &weight[(oc * in_ch + ic) * kernel_size..(oc * in_ch + ic + 1) * kernel_size];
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

    adain1d(x, channels, seq_len, style, &weights.adain1, eps, buf_a, adain_scratch)?;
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

    adain1d(buf_b, channels, seq_len, style, &weights.adain2, eps, buf_a, adain_scratch)?;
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
            read_tensor_floats(reader, w_hh, (g * hidden_size) as u64, &mut row_buf[..hidden_size])?;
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
    if seq_len == 0
        || x.len() < seq_len * in_dim
        || out.len() < seq_len * 2 * hidden_size
    {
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
    let seq_len = hidden.len().min(durations_out.len()).min(KOKORO_MAX_SEQ_LEN);
    if seq_len == 0 {
        return Ok(0);
    }
    if !dec_spec.default_voice_style.present
        || !dec_spec.bert_enc_w.present
        || !dec_spec.bert_enc_b.present
        || !dec_spec.duration_proj_w.present
        || !dec_spec.duration_proj_b.present
        || !dec_spec.pred_dur_lstm.is_complete()
        || dec_spec.pred_text_enc_lstms.iter().any(|l| !l.is_complete())
        || dec_spec.pred_text_enc_adains.iter().any(|a| !a.is_complete())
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
    adain1d_channels_first_streamed(reader, &blk.norm2, work_a, out_ch, out_len, style, 1e-5, work_b)?;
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
        (true, &dec_spec.pred_f0_blocks, &dec_spec.pred_f0_proj_w, &dec_spec.pred_f0_proj_b),
        (false, &dec_spec.pred_n_blocks, &dec_spec.pred_n_proj_w, &dec_spec.pred_n_proj_b),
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
        let out_dst = if is_f0 { &mut f0_out[..up_len] } else { &mut n_out[..up_len] };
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
        let out_ch = if upsample { KOKORO_ACOUSTIC_DIM } else { KOKORO_DECODE_HIDDEN_CH };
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
    let z = if abs_x >= abs_y { abs_y / abs_x } else { abs_x / abs_y };
    let z2 = z * z;
    // Minimax rational approximation on [0, 1].
    let mut a = z * (0.9998660 - z2 * (0.3302995 - z2 * (0.1801410 - z2 * (0.0851330 - z2 * 0.0208351))));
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
        let a = if alpha[c].abs() < 1e-6 { 1e-6 } else { alpha[c] };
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
        adain1d_channels_first_streamed(reader, &blk.adain1[d], x, channels, seq_len, style, 1e-5, work_a)?;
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
        adain1d_channels_first_streamed(reader, &blk.adain2[d], &work_b[..ct], channels, seq_len, style, 1e-5, work_a)?;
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
    let max_plane = if plane_128 > plane_256 { plane_128 } else { plane_256 };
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
    let max_plane = if plane_128 > plane_256 { plane_128 } else { plane_256 };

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
pub fn probe_vfs_kokoro_pair() -> Option<(&'static str, KokoroEncoderSpec, &'static str, KokoroDecoderSpec)> {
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
) -> Result<alloc::vec::Vec<i16>, KokoroError> {
    if total_frames == 0 {
        return Err(KokoroError::InvalidTensorShape);
    }
    let mut tokens = [0u32; KOKORO_MAX_SEQ_LEN];
    let mut tok_n = enc_spec.tokenize_ascii(text, &mut tokens);
    if tok_n == 0 {
        tokens[0] = enc_spec.ascii_token_map[b' ' as usize] as u32;
        tok_n = 1;
    }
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

    #[test]
    fn kokoro_probe_rejects_missing_corrupt_and_non_kokoro_gguf() {
        let mut empty = SliceReader::new(&[]);
        assert_eq!(probe_kokoro_encoder(&mut empty).err(), Some(KokoroError::IoError));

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
        let Some(enc_path) = resolve_depot_model("kokoro-82m.gguf") else {
            return;
        };
        let mut enc_reader = HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");
        assert_eq!(enc_spec.block_count, 12);
        assert_eq!(enc_spec.context_length, 512);
        assert_eq!(enc_spec.embedding_length, 768);
        assert_eq!(enc_spec.feed_forward_length, 2048);
        assert_eq!(enc_spec.head_count, 12);
        assert_eq!(enc_spec.vocab_size, 178);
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
        let encoded_n = encode_kokoro_tokens(&mut enc_reader, &enc_spec, &tokens[..tok_n], 2, &mut hidden)
            .expect("run real Kokoro PLBERT encoder");
        assert_eq!(encoded_n, 2);
        assert!(hidden[0].iter().all(|v| v.is_finite()));
        assert!(hidden[1].iter().all(|v| v.is_finite()));
        let energy: f32 = hidden[0].iter().map(|v| v * v).sum();
        assert!(energy > 1.0, "real PLBERT hidden state must be non-trivial, got {energy}");
        // Distinct tokens must produce distinct encoder representations.
        let diff: f32 = hidden[0]
            .iter()
            .zip(hidden[1].iter())
            .map(|(a, b)| (a - b).abs())
            .sum();
        assert!(diff > 0.5, "distinct tokens must yield distinct hidden states, diff={diff}");

        // If the paired mmproj decoder is also in models/, verify the partial
        // projection probe + iSTFT helper (not full StyleTTS2 speech synthesis).
        if let Some(dec_path) = resolve_depot_model("mmproj-Kokoro-82M-F16.gguf") {
            let mut dec_reader =
                HostFileReader(host_std::fs::File::open(&dec_path).expect("open mmproj-Kokoro-82M-F16.gguf"));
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

        bilstm_layer(&x_a, seq_len, in_dim, hidden, &bi, &mut out_a, &mut scratch).expect("bilstm a");
        bilstm_layer(&x_future_changed, seq_len, in_dim, hidden, &bi, &mut out_b, &mut scratch).expect("bilstm b");

        // Forward half at t=0 must be identical when only t=2 changed.
        for j in 0..hidden {
            assert!((out_a[j] - out_b[j]).abs() < 1e-6, "forward t=0 changed by future t=2");
        }
        // Backward half at t=0 MUST differ when t=2 changed.
        let bwd_diff: f32 = (hidden..2 * hidden).map(|j| (out_a[j] - out_b[j]).abs()).sum();
        assert!(bwd_diff > 1e-3, "backward t=0 must reflect t=2 change, diff={bwd_diff}");
    }

    #[test]
    fn adain1d_and_resblock1d_style_conditioning() {
        let channels = 2;
        let seq_len = 4;
        // fc_w: [2*C, style_dim] = [4, 2]; gamma0 = s0, gamma1 = s1, beta0 = 2*s0, beta1 = -s1
        let fc_w = [
            1.0f32, 0.0, // gamma[0]
            0.0, 1.0,    // gamma[1]
            2.0, 0.0,    // beta[0]
            0.0, -1.0,   // beta[1]
        ];
        let fc_b = [0.0f32; 4];
        let adain_w = AdaIN1dWeights { fc_w: &fc_w, fc_b: &fc_b };

        let x = [
            1.0f32, 2.0, 3.0, 4.0, // ch 0: mean=2.5, std=sqrt(1.25)
            -2.0, 0.0, 2.0, 0.0,   // ch 1: mean=0.0, std=sqrt(2.0)
        ];
        let style_zero = [0.0f32, 0.0];
        let mut out_zero = [0.0f32; 8];
        let mut adain_scratch = [0.0f32; adain1d_scratch_len(2)];
        adain1d(&x, channels, seq_len, &style_zero, &adain_w, 1e-5, &mut out_zero, &mut adain_scratch)
            .expect("adain1d zero style");

        // With zero style (gamma=0, beta=0), each channel is normalized to mean ~0, var ~1.
        for c in 0..channels {
            let ch = &out_zero[c * seq_len..(c + 1) * seq_len];
            let mean: f32 = ch.iter().sum::<f32>() / (seq_len as f32);
            let var: f32 = ch.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / (seq_len as f32);
            assert!(mean.abs() < 1e-5, "zero-style mean should be 0, got {mean}");
            assert!((var - 1.0).abs() < 1e-3, "zero-style var should be 1, got {var}");
        }

        // With style=[0.5, -0.25]: ch0 gets scale=1.5, shift=1.0; ch1 gets scale=0.75, shift=0.25.
        let style_a = [0.5f32, -0.25];
        let mut out_styled = [0.0f32; 8];
        adain1d(&x, channels, seq_len, &style_a, &adain_w, 1e-5, &mut out_styled, &mut adain_scratch)
            .expect("adain1d styled");
        let ch0_mean: f32 = out_styled[0..seq_len].iter().sum::<f32>() / (seq_len as f32);
        let ch1_mean: f32 = out_styled[seq_len..2 * seq_len].iter().sum::<f32>() / (seq_len as f32);
        assert!((ch0_mean - 1.0).abs() < 1e-5, "ch0 mean should equal beta[0]=1.0, got {ch0_mean}");
        assert!((ch1_mean - 0.25).abs() < 1e-5, "ch1 mean should equal beta[1]=0.25, got {ch1_mean}");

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
        adain_resblock1d(&mut res_a, channels, seq_len, &style_zero, &res_blk, 0.1, 1e-5, &mut res_scratch)
            .expect("resblock zero style");
        adain_resblock1d(&mut res_b, channels, seq_len, &style_a, &res_blk, 0.1, 1e-5, &mut res_scratch)
            .expect("resblock styled");
        let style_diff: f32 = res_a.iter().zip(res_b.iter()).map(|(a, b)| (a - b).abs()).sum();
        assert!(style_diff > 0.1, "AdaINResBlock1d must condition on style, diff={style_diff}");
    }

    #[test]
    fn duration_predictor_real_gguf_weights() {
        let Some(enc_path) = resolve_depot_model("kokoro-82m.gguf") else {
            return;
        };
        let Some(dec_path) = resolve_depot_model("mmproj-Kokoro-82M-F16.gguf") else {
            return;
        };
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
        assert!(dec_spec.pred_text_enc_adains.iter().all(|a| a.is_complete()));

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
        let Some(enc_path) = resolve_depot_model("kokoro-82m.gguf") else {
            return;
        };
        let Some(dec_path) = resolve_depot_model("mmproj-Kokoro-82M-F16.gguf") else {
            return;
        };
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
        assert!(f0_var > 1e-4, "F0 contour must vary over frames, var={f0_var}");
    }

    #[test]
    fn text_encoder_and_acoustic_decoder_real_gguf_weights() {
        let Some(enc_path) = resolve_depot_model("kokoro-82m.gguf") else {
            return;
        };
        let Some(dec_path) = resolve_depot_model("mmproj-Kokoro-82M-F16.gguf") else {
            return;
        };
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
        assert!(energy > 1.0, "acoustic decoder output must be non-trivial, energy={energy}");
    }

    #[test]
    fn end_to_end_kokoro_waveform_real_gguf_weights() {
        let Some(enc_path) = resolve_depot_model("kokoro-82m.gguf") else {
            return;
        };
        let Some(dec_path) = resolve_depot_model("mmproj-Kokoro-82M-F16.gguf") else {
            return;
        };
        let mut enc_reader =
            HostFileReader(host_std::fs::File::open(&enc_path).expect("open kokoro-82m.gguf"));
        let enc_spec = probe_kokoro_encoder(&mut enc_reader).expect("probe kokoro-82m.gguf");
        let mut dec_reader = HostFileReader(
            host_std::fs::File::open(&dec_path).expect("open mmproj-Kokoro-82M-F16.gguf"),
        );
        let dec_spec = probe_kokoro_decoder(&mut dec_reader).expect("probe mmproj");

        let mut tokens = [0u32; 4];
        let tok_n = enc_spec.tokenize_ascii("hi!", &mut tokens);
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
        encode_kokoro_text_encoder(&mut dec_reader, &dec_spec, &tokens[..tok_n], &mut text_enc_out)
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
        let mut gen_scratch = alloc::vec![0.0f32; generate_kokoro_waveform_scratch_len(total_frames)];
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
        assert!(rms > 0.005, "synthesized Kokoro PCM must be non-silent, rms={rms}");

        let utt_pcm = synthesize_kokoro_utterance(
            &mut enc_reader,
            &enc_spec,
            &mut dec_reader,
            &dec_spec,
            "hi!",
            total_frames,
        )
        .expect("synthesize_kokoro_utterance");
        assert_eq!(utt_pcm.len(), n_samples);
        let mut mag = [0.0f32; KOKORO_ISTFT_FREQS];
        let mut phase = [0.0f32; KOKORO_ISTFT_FREQS];
        pcm_slice_to_stft_frame(&utt_pcm, 0, total_frames, &mut mag, &mut phase);
        assert!(mag.iter().any(|&m| m > 0.0));
    }
}
