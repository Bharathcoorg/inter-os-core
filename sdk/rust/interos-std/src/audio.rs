// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Audio Capture and Voice Speech IPC Wire Contract (`audiod` / `voiced`)
//!
//! WHAT THIS MODULE IS FOR: `#![no_std]`, zero-heap-allocation IPC message
//! tags, bounded (`<= 64` byte) request/response wire layouts, and explicit
//! capability-handle guards shared between Ring-3 clients, `audiod`
//! (`ServiceId::Audio`), and `voiced` (`ServiceId::Voice`).
//!
//! ZERO AMBIENT AUTHORITY: Every privileged audio-capture, voice-service, and
//! PCM-playback operation carries explicit generation-counted `CapHandle`s
//! obtained via [`crate::capability_handle`] and verified by receivers against
//! the kernel-authenticated IPC sender via [`crate::appmcp_authorize`]. Zero or
//! unauthorized handles fail closed.

/// ABI version for the audio capture and voice service IPC contract.
pub const VOICE_ABI_VERSION: u16 = 1;

/// Service ID for the system audio manager (`audiod`, Service #7).
pub const SERVICE_AUDIO: u8 = 7;

/// Virtual TaskId alias for IPC routing to `audiod` (Service #7).
pub const SERVICE_AUDIO_TASK_ID: u64 = 0xFFFF_0007;

/// Service ID for the system voice / speech service (`voiced`, Service #15).
pub const SERVICE_VOICE: u8 = 15;

/// Virtual TaskId alias for IPC routing to `voiced` (Service #15).
pub const SERVICE_VOICE_TASK_ID: u64 = 0xFFFF_000F;

/// IPC message type for Whisper streaming speech recognition (`WhisperFrameStreamer`):
/// `0x5641_5352` (ASCII `b"VASR"`).
pub const MSG_TYPE_VOICE_ASR: u32 = 0x5641_5352;

/// IPC message type for Kokoro streaming speech synthesis (`KokoroStreamSynthesizer`):
/// `0x5654_5453` (ASCII `b"VTTS"`).
pub const MSG_TYPE_VOICE_TTS: u32 = 0x5654_5453;

/// IPC message type for voice activity detection probes and state notices:
/// `0x5656_4144` (ASCII `b"VVAD"`).
pub const MSG_TYPE_VOICE_VAD: u32 = 0x5656_4144;

/// IPC message type for live microphone PCM16 audio capture control and chunks:
/// `0x4143_4150` (ASCII `b"ACAP"`).
pub const MSG_TYPE_AUDIO_CAPTURE: u32 = 0x4143_4150;

/// IPC message type for audio playback / AC'97 stream control notices:
/// `0x4150_4C59` (ASCII `b"APLY"`).
pub const MSG_TYPE_AUDIO_PLAYBACK: u32 = 0x4150_4C59;

/// Whisper 16 kHz PCM16 streaming constants matching `WhisperFrameStreamer`.
pub const WHISPER_SAMPLE_RATE_HZ: u32 = 16_000;
pub const WHISPER_N_FFT: usize = 400;
pub const WHISPER_HOP_LENGTH: usize = 160;
pub const WHISPER_N_MELS: usize = 80;

/// Kokoro 24 kHz iSTFTNet streaming constants matching `KokoroStreamSynthesizer`.
pub const KOKORO_SAMPLE_RATE_HZ: u32 = 24_000;
pub const KOKORO_ISTFT_N_FFT: usize = 20;
pub const KOKORO_ISTFT_HOP: usize = 5;
pub const KOKORO_ISTFT_FREQS: usize = 11;

/// AC'97 controller native hardware output sample rate (48 kHz stereo PCM16).
pub const AC97_NATIVE_SAMPLE_RATE_HZ: u32 = 48_000;

/// Status codes carried by audio/voice IPC responses (aligned with `ai::STATUS_*`).
pub const STATUS_SUCCESS: u32 = crate::ai::STATUS_SUCCESS;
pub const STATUS_UNAVAILABLE: u32 = crate::ai::STATUS_UNAVAILABLE;
pub const STATUS_ERROR: u32 = crate::ai::STATUS_ERROR;
pub const STATUS_UNSUPPORTED: u32 = crate::ai::STATUS_UNSUPPORTED;
pub const STATUS_CANCELLED: u32 = crate::ai::STATUS_CANCELLED;
pub const STATUS_PERMISSION_DENIED: u32 = 6;
pub const STATUS_INVALID_ARGUMENTS: u32 = 7;

/// Kernel `Rights` bitmask constants matching `kernel::capability::Rights`.
pub const CAP_RIGHT_READ: u64 = 1 << 0;
pub const CAP_RIGHT_WRITE: u64 = 1 << 1;
pub const CAP_RIGHT_INVOKE: u64 = 1 << 5;

/// Voice ASR/TTS request flags.
pub const VOICE_FLAG_FLUSH: u8 = 1 << 0;
pub const VOICE_FLAG_VAD_REQUIRED: u8 = 1 << 1;
pub const VOICE_FLAG_CAPTURE_MIC: u8 = 1 << 2;
pub const VOICE_FLAG_STREAM_TO_AC97: u8 = 1 << 3;

/// Sentinel indicating no shared-memory pipe is attached.
pub const NO_SHM_PIPE: u32 = crate::ai::NO_ANSWER_PIPE;

/// Operations supported over `MSG_TYPE_AUDIO_CAPTURE`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCaptureOp {
    Start = 1,
    Stop = 2,
    ReadFrame = 3,
    Status = 4,
}

impl AudioCaptureOp {
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            1 => Some(Self::Start),
            2 => Some(Self::Stop),
            3 => Some(Self::ReadFrame),
            4 => Some(Self::Status),
            _ => None,
        }
    }
}

/// Operations supported over `MSG_TYPE_VOICE_ASR` / `MSG_TYPE_VOICE_TTS` / `MSG_TYPE_VOICE_VAD`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceOp {
    AsrStream = 1,
    AsrFlush = 2,
    TtsSynthesize = 3,
    TtsFlush = 4,
    VadProbe = 5,
}

impl VoiceOp {
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            1 => Some(Self::AsrStream),
            2 => Some(Self::AsrFlush),
            3 => Some(Self::TtsSynthesize),
            4 => Some(Self::TtsFlush),
            5 => Some(Self::VadProbe),
            _ => None,
        }
    }
}

/// Resolves the caller's explicit generation-counted `AudioCapture` handle.
pub fn audio_capture_handle() -> Result<u64, i64> {
    crate::capability_handle(crate::cap_type::AUDIO_CAPTURE, 0)
}

/// Resolves the caller's explicit generation-counted `VoiceService` handle.
pub fn voice_service_handle() -> Result<u64, i64> {
    crate::capability_handle(crate::cap_type::VOICE_SERVICE, 0)
}

/// Resolves the caller's explicit generation-counted `AudioStream` handle.
pub fn audio_stream_handle() -> Result<u64, i64> {
    crate::capability_handle(crate::cap_type::AUDIO_STREAM, 0)
}

/// Verifies that an explicit capability handle is non-zero before dispatch.
#[inline]
pub const fn verify_explicit_handle(cap_handle: u64) -> bool {
    cap_handle != 0
}

/// Asks the kernel whether `sender_task_id` genuinely holds `AudioCapture`
/// (`Rights::READ | Rights::INVOKE`) via `cap_handle`.
pub fn authorize_audio_capture_sender(sender_task_id: u64, cap_handle: u64) -> bool {
    if !verify_explicit_handle(cap_handle) {
        return false;
    }
    crate::appmcp_authorize(
        sender_task_id,
        cap_handle,
        crate::cap_type::AUDIO_CAPTURE,
        CAP_RIGHT_READ | CAP_RIGHT_INVOKE,
        0,
    )
    .is_ok()
}

/// Asks the kernel whether `sender_task_id` genuinely holds `VoiceService`
/// (`Rights::INVOKE`) via `cap_handle`.
pub fn authorize_voice_service_sender(sender_task_id: u64, cap_handle: u64) -> bool {
    if !verify_explicit_handle(cap_handle) {
        return false;
    }
    crate::appmcp_authorize(
        sender_task_id,
        cap_handle,
        crate::cap_type::VOICE_SERVICE,
        CAP_RIGHT_INVOKE,
        0,
    )
    .is_ok()
}

/// Asks the kernel whether `sender_task_id` genuinely holds `AudioStream`
/// (`Rights::WRITE`) via `cap_handle`.
pub fn authorize_audio_stream_sender(sender_task_id: u64, cap_handle: u64) -> bool {
    if !verify_explicit_handle(cap_handle) {
        return false;
    }
    crate::appmcp_authorize(
        sender_task_id,
        cap_handle,
        crate::cap_type::AUDIO_STREAM,
        CAP_RIGHT_WRITE,
        0,
    )
    .is_ok()
}

/// Maximum inline PCM16 payload bytes carried in an [`AudioCaptureResponse`].
pub const AUDIO_CAPTURE_INLINE_MAX_BYTES: usize = 40;

/// Bounded 24-byte IPC request for live microphone audio capture.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioCaptureRequest {
    pub cap_handle: u64,
    pub op: u8,
    pub channels: u8,
    pub bits_per_sample: u16,
    pub sample_rate_hz: u32,
    pub frame_samples: u32,
    pub sequence: u32,
}

impl AudioCaptureRequest {
    pub const WIRE_LEN: usize = 24;

    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        if out.len() < Self::WIRE_LEN {
            return 0;
        }
        out[0..8].copy_from_slice(&self.cap_handle.to_le_bytes());
        out[8] = self.op;
        out[9] = self.channels;
        out[10..12].copy_from_slice(&self.bits_per_sample.to_le_bytes());
        out[12..16].copy_from_slice(&self.sample_rate_hz.to_le_bytes());
        out[16..20].copy_from_slice(&self.frame_samples.to_le_bytes());
        out[20..24].copy_from_slice(&self.sequence.to_le_bytes());
        Self::WIRE_LEN
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let op = bytes[8];
        AudioCaptureOp::from_u8(op)?;
        let channels = bytes[9];
        if channels != 1 && channels != 2 {
            return None;
        }
        let bits_per_sample = u16::from_le_bytes([bytes[10], bytes[11]]);
        if bits_per_sample != 16 {
            return None;
        }
        let sample_rate_hz = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if sample_rate_hz == 0 || sample_rate_hz > 192_000 {
            return None;
        }
        Some(Self {
            cap_handle: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            op,
            channels,
            bits_per_sample,
            sample_rate_hz,
            frame_samples: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            sequence: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        })
    }
}

/// Bounded 60-byte IPC response carrying capture status and optional inline PCM16 samples.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioCaptureResponse {
    pub status: u32,
    pub sample_rate_hz: u32,
    pub samples_captured: u32,
    pub sequence: u32,
    pub vad_active: u8,
    pub inline_pcm16_bytes: u8,
    pub reserved: u16,
    pub inline_pcm16: [u8; AUDIO_CAPTURE_INLINE_MAX_BYTES],
}

impl AudioCaptureResponse {
    pub const WIRE_LEN: usize = 20 + AUDIO_CAPTURE_INLINE_MAX_BYTES;

    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        let pcm_len = self.inline_pcm16_bytes as usize;
        if out.len() < Self::WIRE_LEN
            || pcm_len > AUDIO_CAPTURE_INLINE_MAX_BYTES
            || pcm_len % 2 != 0
        {
            return 0;
        }
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.sample_rate_hz.to_le_bytes());
        out[8..12].copy_from_slice(&self.samples_captured.to_le_bytes());
        out[12..16].copy_from_slice(&self.sequence.to_le_bytes());
        out[16] = self.vad_active;
        out[17] = self.inline_pcm16_bytes;
        out[18..20].copy_from_slice(&self.reserved.to_le_bytes());
        out[20..Self::WIRE_LEN].copy_from_slice(&self.inline_pcm16);
        Self::WIRE_LEN
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let inline_pcm16_bytes = bytes[17];
        if inline_pcm16_bytes as usize > AUDIO_CAPTURE_INLINE_MAX_BYTES
            || inline_pcm16_bytes % 2 != 0
        {
            return None;
        }
        let mut inline_pcm16 = [0u8; AUDIO_CAPTURE_INLINE_MAX_BYTES];
        inline_pcm16.copy_from_slice(&bytes[20..Self::WIRE_LEN]);
        Some(Self {
            status: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            sample_rate_hz: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            samples_captured: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            sequence: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            vad_active: bytes[16],
            inline_pcm16_bytes,
            reserved: u16::from_le_bytes([bytes[18], bytes[19]]),
            inline_pcm16,
        })
    }
}

// Compile-time guarantees: all IPC wire structures fit within IPC_MAX_PAYLOAD (64 bytes).
const _: () = assert!(AudioCaptureRequest::WIRE_LEN <= crate::IPC_MAX_PAYLOAD);
const _: () = assert!(AudioCaptureResponse::WIRE_LEN <= crate::IPC_MAX_PAYLOAD);

/// Maximum inline UTF-8 transcript bytes carried in a [`VoiceAsrResponse`].
pub const VOICE_ASR_INLINE_TEXT_MAX: usize = 40;

/// Bounded 36-byte IPC request for Whisper streaming ASR (`WhisperFrameStreamer`),
/// including optional SHM `pipe_id`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceAsrRequest {
    pub voice_cap_handle: u64,
    pub capture_cap_handle: u64,
    pub op: u8,
    pub flags: u8,
    pub reserved: u16,
    pub sample_rate_hz: u32,
    pub sample_count: u32,
    pub sequence: u32,
    pub pipe_id: u32,
}

impl VoiceAsrRequest {
    pub const WIRE_LEN: usize = 36;

    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        if out.len() < Self::WIRE_LEN {
            return 0;
        }
        out[0..8].copy_from_slice(&self.voice_cap_handle.to_le_bytes());
        out[8..16].copy_from_slice(&self.capture_cap_handle.to_le_bytes());
        out[16] = self.op;
        out[17] = self.flags;
        out[18..20].copy_from_slice(&self.reserved.to_le_bytes());
        out[20..24].copy_from_slice(&self.sample_rate_hz.to_le_bytes());
        out[24..28].copy_from_slice(&self.sample_count.to_le_bytes());
        out[28..32].copy_from_slice(&self.sequence.to_le_bytes());
        out[32..36].copy_from_slice(&self.pipe_id.to_le_bytes());
        Self::WIRE_LEN
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let op = bytes[16];
        match VoiceOp::from_u8(op)? {
            VoiceOp::AsrStream | VoiceOp::AsrFlush | VoiceOp::VadProbe => {}
            _ => return None,
        }
        Some(Self {
            voice_cap_handle: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            capture_cap_handle: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
            ]),
            op,
            flags: bytes[17],
            reserved: u16::from_le_bytes([bytes[18], bytes[19]]),
            sample_rate_hz: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            sample_count: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            sequence: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            pipe_id: u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
        })
    }
}

/// Bounded 64-byte IPC response from `voiced` Whisper streaming ASR.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceAsrResponse {
    pub status: u32,
    pub mel_frames_emitted: u32,
    pub vad_start_sample: u32,
    pub vad_end_sample: u32,
    pub sequence: u32,
    pub text_len: u8,
    pub flushed: u8,
    pub reserved: u16,
    pub text_inline: [u8; VOICE_ASR_INLINE_TEXT_MAX],
}

impl VoiceAsrResponse {
    pub const WIRE_LEN: usize = 24 + VOICE_ASR_INLINE_TEXT_MAX;

    pub fn text_str(&self) -> &str {
        self.text_inline
            .get(..self.text_len as usize)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        let tlen = self.text_len as usize;
        if out.len() < Self::WIRE_LEN
            || tlen > VOICE_ASR_INLINE_TEXT_MAX
            || core::str::from_utf8(&self.text_inline[..tlen]).is_err()
        {
            return 0;
        }
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.mel_frames_emitted.to_le_bytes());
        out[8..12].copy_from_slice(&self.vad_start_sample.to_le_bytes());
        out[12..16].copy_from_slice(&self.vad_end_sample.to_le_bytes());
        out[16..20].copy_from_slice(&self.sequence.to_le_bytes());
        out[20] = self.text_len;
        out[21] = self.flushed;
        out[22..24].copy_from_slice(&self.reserved.to_le_bytes());
        out[24..Self::WIRE_LEN].copy_from_slice(&self.text_inline);
        Self::WIRE_LEN
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let text_len = bytes[20];
        let tlen = text_len as usize;
        if tlen > VOICE_ASR_INLINE_TEXT_MAX
            || core::str::from_utf8(&bytes[24..24 + tlen]).is_err()
        {
            return None;
        }
        let mut text_inline = [0u8; VOICE_ASR_INLINE_TEXT_MAX];
        text_inline.copy_from_slice(&bytes[24..Self::WIRE_LEN]);
        Some(Self {
            status: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            mel_frames_emitted: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            vad_start_sample: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            vad_end_sample: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            sequence: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            text_len,
            flushed: bytes[21],
            reserved: u16::from_le_bytes([bytes[22], bytes[23]]),
            text_inline,
        })
    }
}

/// Maximum inline UTF-8 synthesis text bytes carried in a [`VoiceTtsRequest`].
pub const VOICE_TTS_INLINE_TEXT_MAX: usize = 32;

/// Bounded 64-byte IPC request for Kokoro streaming TTS (`KokoroStreamSynthesizer`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceTtsRequest {
    pub voice_cap_handle: u64,
    pub audio_cap_handle: u64,
    pub op: u8,
    pub flags: u8,
    pub text_len: u8,
    pub reserved: u8,
    pub sample_rate_hz: u32,
    pub frame_count: u32,
    pub sequence: u32,
    pub text_inline: [u8; VOICE_TTS_INLINE_TEXT_MAX],
}

impl VoiceTtsRequest {
    pub const WIRE_LEN: usize = 32 + VOICE_TTS_INLINE_TEXT_MAX;

    pub fn text_str(&self) -> &str {
        self.text_inline
            .get(..self.text_len as usize)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        let tlen = self.text_len as usize;
        if out.len() < Self::WIRE_LEN
            || tlen > VOICE_TTS_INLINE_TEXT_MAX
            || core::str::from_utf8(&self.text_inline[..tlen]).is_err()
        {
            return 0;
        }
        out[0..8].copy_from_slice(&self.voice_cap_handle.to_le_bytes());
        out[8..16].copy_from_slice(&self.audio_cap_handle.to_le_bytes());
        out[16] = self.op;
        out[17] = self.flags;
        out[18] = self.text_len;
        out[19] = self.reserved;
        out[20..24].copy_from_slice(&self.sample_rate_hz.to_le_bytes());
        out[24..28].copy_from_slice(&self.frame_count.to_le_bytes());
        out[28..32].copy_from_slice(&self.sequence.to_le_bytes());
        out[32..Self::WIRE_LEN].copy_from_slice(&self.text_inline);
        Self::WIRE_LEN
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let op = bytes[16];
        match VoiceOp::from_u8(op)? {
            VoiceOp::TtsSynthesize | VoiceOp::TtsFlush => {}
            _ => return None,
        }
        let text_len = bytes[18];
        let tlen = text_len as usize;
        if tlen > VOICE_TTS_INLINE_TEXT_MAX
            || core::str::from_utf8(&bytes[32..32 + tlen]).is_err()
        {
            return None;
        }
        let mut text_inline = [0u8; VOICE_TTS_INLINE_TEXT_MAX];
        text_inline.copy_from_slice(&bytes[32..Self::WIRE_LEN]);
        Some(Self {
            voice_cap_handle: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            audio_cap_handle: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
            ]),
            op,
            flags: bytes[17],
            text_len,
            reserved: bytes[19],
            sample_rate_hz: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            frame_count: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            sequence: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            text_inline,
        })
    }
}

/// Bounded 24-byte IPC response from `voiced` Kokoro streaming TTS.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceTtsResponse {
    pub status: u32,
    pub pcm_samples_synthesized: u32,
    pub sample_rate_hz: u32,
    pub sequence: u32,
    pub flushed: u8,
    pub playback_started: u8,
    pub reserved: u16,
    pub pipe_id: u32,
}

impl VoiceTtsResponse {
    pub const WIRE_LEN: usize = 24;

    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        if out.len() < Self::WIRE_LEN {
            return 0;
        }
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.pcm_samples_synthesized.to_le_bytes());
        out[8..12].copy_from_slice(&self.sample_rate_hz.to_le_bytes());
        out[12..16].copy_from_slice(&self.sequence.to_le_bytes());
        out[16] = self.flushed;
        out[17] = self.playback_started;
        out[18..20].copy_from_slice(&self.reserved.to_le_bytes());
        out[20..24].copy_from_slice(&self.pipe_id.to_le_bytes());
        Self::WIRE_LEN
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            status: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            pcm_samples_synthesized: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            sample_rate_hz: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            sequence: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            flushed: bytes[16],
            playback_started: bytes[17],
            reserved: u16::from_le_bytes([bytes[18], bytes[19]]),
            pipe_id: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        })
    }
}

const _: () = assert!(VoiceAsrRequest::WIRE_LEN <= crate::IPC_MAX_PAYLOAD);
const _: () = assert!(VoiceAsrResponse::WIRE_LEN <= crate::IPC_MAX_PAYLOAD);
const _: () = assert!(VoiceTtsRequest::WIRE_LEN <= crate::IPC_MAX_PAYLOAD);
const _: () = assert!(VoiceTtsResponse::WIRE_LEN <= crate::IPC_MAX_PAYLOAD);

/// Validates an [`AudioCaptureRequest`] against explicit capability authorization
/// and PCM16 parameters, failing closed on zero handles or denied senders.
pub fn validate_audio_capture_request(
    req: &AudioCaptureRequest,
    sender_authorized: bool,
) -> Result<(), u32> {
    if !verify_explicit_handle(req.cap_handle) || !sender_authorized {
        return Err(STATUS_PERMISSION_DENIED);
    }
    if AudioCaptureOp::from_u8(req.op).is_none()
        || (req.channels != 1 && req.channels != 2)
        || req.bits_per_sample != 16
        || req.sample_rate_hz == 0
        || req.sample_rate_hz > 192_000
    {
        return Err(STATUS_INVALID_ARGUMENTS);
    }
    Ok(())
}

/// Validates a [`VoiceAsrRequest`] against explicit `VoiceService` and
/// optional `AudioCapture` capability authorization.
pub fn validate_voice_asr_request(
    req: &VoiceAsrRequest,
    voice_authorized: bool,
    capture_authorized: bool,
) -> Result<(), u32> {
    if !verify_explicit_handle(req.voice_cap_handle) || !voice_authorized {
        return Err(STATUS_PERMISSION_DENIED);
    }
    if (req.flags & VOICE_FLAG_CAPTURE_MIC) != 0
        && (!verify_explicit_handle(req.capture_cap_handle) || !capture_authorized)
    {
        return Err(STATUS_PERMISSION_DENIED);
    }
    match VoiceOp::from_u8(req.op) {
        Some(VoiceOp::AsrStream | VoiceOp::AsrFlush | VoiceOp::VadProbe) => {}
        _ => return Err(STATUS_INVALID_ARGUMENTS),
    }
    if req.sample_rate_hz != WHISPER_SAMPLE_RATE_HZ {
        return Err(STATUS_UNSUPPORTED);
    }
    Ok(())
}

/// Validates a [`VoiceTtsRequest`] against explicit `VoiceService` and
/// optional `AudioStream` capability authorization.
pub fn validate_voice_tts_request(
    req: &VoiceTtsRequest,
    voice_authorized: bool,
    stream_authorized: bool,
) -> Result<(), u32> {
    if !verify_explicit_handle(req.voice_cap_handle) || !voice_authorized {
        return Err(STATUS_PERMISSION_DENIED);
    }
    if (req.flags & VOICE_FLAG_STREAM_TO_AC97) != 0
        && (!verify_explicit_handle(req.audio_cap_handle) || !stream_authorized)
    {
        return Err(STATUS_PERMISSION_DENIED);
    }
    match VoiceOp::from_u8(req.op) {
        Some(VoiceOp::TtsSynthesize | VoiceOp::TtsFlush) => {}
        _ => return Err(STATUS_INVALID_ARGUMENTS),
    }
    if req.sample_rate_hz != KOKORO_SAMPLE_RATE_HZ
        && req.sample_rate_hz != AC97_NATIVE_SAMPLE_RATE_HZ
    {
        return Err(STATUS_UNSUPPORTED);
    }
    if req.text_len as usize > VOICE_TTS_INLINE_TEXT_MAX {
        return Err(STATUS_INVALID_ARGUMENTS);
    }
    Ok(())
}

/// Sends an [`AudioCaptureRequest`] to `voiced` (`SERVICE_VOICE_TASK_ID`).
/// Fails closed with `Err(-1)` when `cap_handle == 0` or parameters are invalid.
pub fn send_audio_capture_request(req: &AudioCaptureRequest) -> Result<(), i64> {
    if validate_audio_capture_request(req, true).is_err() {
        return Err(-1);
    }
    let mut wire = [0u8; AudioCaptureRequest::WIRE_LEN];
    let len = req.to_bytes(&mut wire);
    if len == 0 {
        return Err(-3);
    }
    crate::ipc_send(SERVICE_VOICE_TASK_ID, MSG_TYPE_AUDIO_CAPTURE, &wire[..len])
}

/// Sends a [`VoiceAsrRequest`] to `voiced` (`SERVICE_VOICE_TASK_ID`).
/// Fails closed with `Err(-1)` when required `CapHandle`s are missing/zero.
pub fn send_voice_asr_request(req: &VoiceAsrRequest) -> Result<(), i64> {
    let capture_ok = (req.flags & VOICE_FLAG_CAPTURE_MIC) == 0
        || verify_explicit_handle(req.capture_cap_handle);
    if validate_voice_asr_request(req, true, capture_ok).is_err() {
        return Err(-1);
    }
    let mut wire = [0u8; VoiceAsrRequest::WIRE_LEN];
    let len = req.to_bytes(&mut wire);
    if len == 0 {
        return Err(-3);
    }
    crate::ipc_send(SERVICE_VOICE_TASK_ID, MSG_TYPE_VOICE_ASR, &wire[..len])
}

/// Sends a [`VoiceTtsRequest`] to `voiced` (`SERVICE_VOICE_TASK_ID`).
/// Fails closed with `Err(-1)` when required `CapHandle`s are missing/zero.
pub fn send_voice_tts_request(req: &VoiceTtsRequest) -> Result<(), i64> {
    let stream_ok = (req.flags & VOICE_FLAG_STREAM_TO_AC97) == 0
        || verify_explicit_handle(req.audio_cap_handle);
    if validate_voice_tts_request(req, true, stream_ok).is_err() {
        return Err(-1);
    }
    let mut wire = [0u8; VoiceTtsRequest::WIRE_LEN];
    let len = req.to_bytes(&mut wire);
    if len == 0 {
        return Err(-3);
    }
    crate::ipc_send(SERVICE_VOICE_TASK_ID, MSG_TYPE_VOICE_TTS, &wire[..len])
}

/// Kernel syscall error codes returned by `AudioCapture*` syscalls.
pub const SYSCALL_PERMISSION_DENIED: i64 = -1;
pub const SYSCALL_INVALID_ARGUMENTS: i64 = -3;
pub const SYSCALL_ENODEV: i64 = -19;
pub const SYSCALL_NOT_READY: i64 = -30;
pub const SYSCALL_UNAVAILABLE: i64 = -32;

/// Maps a raw `AudioCapture*` syscall return code onto the audio IPC status space.
/// Absent hardware (`-32` / `-19` `-ENODEV`) and unready streams (`-30`) fail closed
/// as [`STATUS_UNAVAILABLE`].
pub const fn map_capture_syscall_error(ret: i64) -> u32 {
    match ret {
        SYSCALL_PERMISSION_DENIED => STATUS_PERMISSION_DENIED,
        SYSCALL_INVALID_ARGUMENTS | -31 => STATUS_INVALID_ARGUMENTS,
        SYSCALL_UNAVAILABLE | SYSCALL_ENODEV | SYSCALL_NOT_READY => STATUS_UNAVAILABLE,
        _ => STATUS_ERROR,
    }
}

/// Opens the kernel AC'97 PCM-in capture stream using an explicit `AudioCapture` handle.
/// Fails closed on a zero handle before issuing a syscall.
pub fn kernel_audio_capture_open(cap_handle: u64) -> Result<u32, u32> {
    if !verify_explicit_handle(cap_handle) {
        return Err(STATUS_PERMISSION_DENIED);
    }
    crate::audio_capture_open(cap_handle, crate::AUDIO_CAPTURE_FORMAT_NATIVE)
        .map_err(map_capture_syscall_error)
}

/// Reads captured 16-bit stereo 48 kHz PCM bytes using an explicit `AudioCapture` handle.
/// Fails closed on a zero handle or non-frame-aligned output slice.
pub fn kernel_audio_capture_read(cap_handle: u64, out_pcm: &mut [u8]) -> Result<usize, u32> {
    if !verify_explicit_handle(cap_handle) {
        return Err(STATUS_PERMISSION_DENIED);
    }
    if out_pcm.is_empty() || out_pcm.len() % 4 != 0 {
        return Err(STATUS_INVALID_ARGUMENTS);
    }
    crate::audio_capture_read(cap_handle, out_pcm).map_err(map_capture_syscall_error)
}

/// Queries the kernel AC'97 capture status using an explicit `AudioCapture` handle.
pub fn kernel_audio_capture_status(cap_handle: u64) -> Result<crate::AudioCaptureStatus, u32> {
    if !verify_explicit_handle(cap_handle) {
        return Err(STATUS_PERMISSION_DENIED);
    }
    crate::audio_capture_status(cap_handle).map_err(map_capture_syscall_error)
}

/// Closes the kernel AC'97 capture stream using an explicit `AudioCapture` handle.
pub fn kernel_audio_capture_close(cap_handle: u64) -> Result<(), u32> {
    if !verify_explicit_handle(cap_handle) {
        return Err(STATUS_PERMISSION_DENIED);
    }
    crate::audio_capture_close(cap_handle).map_err(map_capture_syscall_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_and_audio_message_tags_match_ascii_contract() {
        assert_eq!(&MSG_TYPE_VOICE_ASR.to_be_bytes(), b"VASR");
        assert_eq!(&MSG_TYPE_VOICE_TTS.to_be_bytes(), b"VTTS");
        assert_eq!(&MSG_TYPE_VOICE_VAD.to_be_bytes(), b"VVAD");
        assert_eq!(&MSG_TYPE_AUDIO_CAPTURE.to_be_bytes(), b"ACAP");
        assert_eq!(&MSG_TYPE_AUDIO_PLAYBACK.to_be_bytes(), b"APLY");
        assert_eq!(SERVICE_AUDIO, 7);
        assert_eq!(SERVICE_AUDIO_TASK_ID, 0xFFFF_0007);
        assert_eq!(SERVICE_VOICE, 15);
        assert_eq!(SERVICE_VOICE_TASK_ID, 0xFFFF_000F);
    }

    #[test]
    fn audio_capture_wire_round_trips_and_rejects_malformed_inputs() {
        let req = AudioCaptureRequest {
            cap_handle: 0x0001_0000_0002,
            op: AudioCaptureOp::ReadFrame as u8,
            channels: 1,
            bits_per_sample: 16,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            frame_samples: WHISPER_HOP_LENGTH as u32,
            sequence: 7,
        };
        let mut req_wire = [0u8; AudioCaptureRequest::WIRE_LEN];
        assert_eq!(req.to_bytes(&mut req_wire), AudioCaptureRequest::WIRE_LEN);
        assert_eq!(AudioCaptureRequest::from_bytes(&req_wire), Some(req));
        assert_eq!(AudioCaptureRequest::from_bytes(&req_wire[..23]), None);

        let mut bad_channels = req_wire;
        bad_channels[9] = 6;
        assert_eq!(AudioCaptureRequest::from_bytes(&bad_channels), None);

        let mut bad_bits = req_wire;
        bad_bits[10..12].copy_from_slice(&24u16.to_le_bytes());
        assert_eq!(AudioCaptureRequest::from_bytes(&bad_bits), None);

        let mut resp = AudioCaptureResponse {
            status: STATUS_SUCCESS,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            samples_captured: 4,
            sequence: 7,
            vad_active: 1,
            inline_pcm16_bytes: 8,
            reserved: 0,
            inline_pcm16: [0u8; AUDIO_CAPTURE_INLINE_MAX_BYTES],
        };
        resp.inline_pcm16[..8].copy_from_slice(&[1, 0, 2, 0, 3, 0, 4, 0]);
        let mut resp_wire = [0u8; AudioCaptureResponse::WIRE_LEN];
        assert_eq!(resp.to_bytes(&mut resp_wire), AudioCaptureResponse::WIRE_LEN);
        assert_eq!(AudioCaptureResponse::from_bytes(&resp_wire), Some(resp));

        // Odd PCM16 byte count or out-of-bounds length must be refused.
        let mut odd_pcm = resp;
        odd_pcm.inline_pcm16_bytes = 5;
        assert_eq!(odd_pcm.to_bytes(&mut resp_wire), 0);
        resp_wire[17] = 42;
        assert_eq!(AudioCaptureResponse::from_bytes(&resp_wire), None);
    }

    #[test]
    fn voice_asr_and_tts_wire_round_trips_and_rejects_invalid_utf8() {
        let asr_req = VoiceAsrRequest {
            voice_cap_handle: 0x0002_0000_0001,
            capture_cap_handle: 0x0002_0000_0002,
            op: VoiceOp::AsrStream as u8,
            flags: VOICE_FLAG_CAPTURE_MIC | VOICE_FLAG_VAD_REQUIRED,
            reserved: 0,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            sample_count: WHISPER_N_FFT as u32,
            sequence: 11,
            pipe_id: NO_SHM_PIPE,
        };
        let mut asr_wire = [0u8; VoiceAsrRequest::WIRE_LEN];
        assert_eq!(asr_req.to_bytes(&mut asr_wire), VoiceAsrRequest::WIRE_LEN);
        assert_eq!(VoiceAsrRequest::from_bytes(&asr_wire), Some(asr_req));

        let mut asr_resp = VoiceAsrResponse {
            status: STATUS_SUCCESS,
            mel_frames_emitted: 3,
            vad_start_sample: 160,
            vad_end_sample: 560,
            sequence: 11,
            text_len: 5,
            flushed: 1,
            reserved: 0,
            text_inline: [0u8; VOICE_ASR_INLINE_TEXT_MAX],
        };
        asr_resp.text_inline[..5].copy_from_slice(b"hello");
        let mut asr_resp_wire = [0u8; VoiceAsrResponse::WIRE_LEN];
        assert_eq!(asr_resp.to_bytes(&mut asr_resp_wire), VoiceAsrResponse::WIRE_LEN);
        let parsed_asr = VoiceAsrResponse::from_bytes(&asr_resp_wire).expect("valid asr resp");
        assert_eq!(parsed_asr.text_str(), "hello");

        asr_resp_wire[24] = 0xFF;
        assert_eq!(VoiceAsrResponse::from_bytes(&asr_resp_wire), None);

        let mut tts_req = VoiceTtsRequest {
            voice_cap_handle: 0x0003_0000_0001,
            audio_cap_handle: 0x0003_0000_0002,
            op: VoiceOp::TtsSynthesize as u8,
            flags: VOICE_FLAG_STREAM_TO_AC97 | VOICE_FLAG_FLUSH,
            text_len: 4,
            reserved: 0,
            sample_rate_hz: KOKORO_SAMPLE_RATE_HZ,
            frame_count: 16,
            sequence: 12,
            text_inline: [0u8; VOICE_TTS_INLINE_TEXT_MAX],
        };
        tts_req.text_inline[..4].copy_from_slice(b"test");
        let mut tts_wire = [0u8; VoiceTtsRequest::WIRE_LEN];
        assert_eq!(tts_req.to_bytes(&mut tts_wire), VoiceTtsRequest::WIRE_LEN);
        let parsed_tts = VoiceTtsRequest::from_bytes(&tts_wire).expect("valid tts req");
        assert_eq!(parsed_tts.text_str(), "test");

        let tts_resp = VoiceTtsResponse {
            status: STATUS_SUCCESS,
            pcm_samples_synthesized: 95,
            sample_rate_hz: KOKORO_SAMPLE_RATE_HZ,
            sequence: 12,
            flushed: 1,
            playback_started: 1,
            reserved: 0,
            pipe_id: NO_SHM_PIPE,
        };
        let mut tts_resp_wire = [0u8; VoiceTtsResponse::WIRE_LEN];
        assert_eq!(tts_resp.to_bytes(&mut tts_resp_wire), VoiceTtsResponse::WIRE_LEN);
        assert_eq!(VoiceTtsResponse::from_bytes(&tts_resp_wire), Some(tts_resp));
    }

    #[test]
    fn capability_boundaries_enforce_granted_and_denied_cases() {
        // AudioCapture: granted with non-zero handle and authorized sender.
        let cap_req = AudioCaptureRequest {
            cap_handle: 0x0001_0000_0005,
            op: AudioCaptureOp::ReadFrame as u8,
            channels: 1,
            bits_per_sample: 16,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            frame_samples: WHISPER_HOP_LENGTH as u32,
            sequence: 1,
        };
        assert_eq!(validate_audio_capture_request(&cap_req, true), Ok(()));
        // Denied when sender lacks kernel authorization or handle is 0.
        assert_eq!(
            validate_audio_capture_request(&cap_req, false),
            Err(STATUS_PERMISSION_DENIED)
        );
        let zero_cap_req = AudioCaptureRequest { cap_handle: 0, ..cap_req };
        assert_eq!(
            validate_audio_capture_request(&zero_cap_req, true),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(send_audio_capture_request(&zero_cap_req), Err(-1));

        // Voice ASR: granted when VoiceService + AudioCapture are authorized.
        let asr_req = VoiceAsrRequest {
            voice_cap_handle: 0x0001_0000_0009,
            capture_cap_handle: 0x0001_0000_000A,
            op: VoiceOp::AsrStream as u8,
            flags: VOICE_FLAG_CAPTURE_MIC,
            reserved: 0,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            sample_count: WHISPER_N_FFT as u32,
            sequence: 2,
            pipe_id: NO_SHM_PIPE,
        };
        assert_eq!(validate_voice_asr_request(&asr_req, true, true), Ok(()));
        // Denied if VoiceService is missing/unauthorized.
        assert_eq!(
            validate_voice_asr_request(&asr_req, false, true),
            Err(STATUS_PERMISSION_DENIED)
        );
        // Denied if mic capture is requested without AudioCapture authorization or handle.
        assert_eq!(
            validate_voice_asr_request(&asr_req, true, false),
            Err(STATUS_PERMISSION_DENIED)
        );
        let asr_missing_mic_handle = VoiceAsrRequest {
            capture_cap_handle: 0,
            ..asr_req
        };
        assert_eq!(
            validate_voice_asr_request(&asr_missing_mic_handle, true, true),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(send_voice_asr_request(&asr_missing_mic_handle), Err(-1));
        // Granted without AudioCapture when feeding pre-captured frames (no VOICE_FLAG_CAPTURE_MIC).
        let asr_buffer_only = VoiceAsrRequest {
            capture_cap_handle: 0,
            flags: VOICE_FLAG_FLUSH,
            ..asr_req
        };
        assert_eq!(
            validate_voice_asr_request(&asr_buffer_only, true, false),
            Ok(())
        );
        // Unsupported sample rate rejected.
        let asr_bad_rate = VoiceAsrRequest {
            sample_rate_hz: 44_100,
            ..asr_buffer_only
        };
        assert_eq!(
            validate_voice_asr_request(&asr_bad_rate, true, false),
            Err(STATUS_UNSUPPORTED)
        );

        // Voice TTS: granted when VoiceService + AudioStream are authorized.
        let tts_req = VoiceTtsRequest {
            voice_cap_handle: 0x0001_0000_000B,
            audio_cap_handle: 0x0001_0000_000C,
            op: VoiceOp::TtsSynthesize as u8,
            flags: VOICE_FLAG_STREAM_TO_AC97,
            text_len: 0,
            reserved: 0,
            sample_rate_hz: KOKORO_SAMPLE_RATE_HZ,
            frame_count: 8,
            sequence: 3,
            text_inline: [0u8; VOICE_TTS_INLINE_TEXT_MAX],
        };
        assert_eq!(validate_voice_tts_request(&tts_req, true, true), Ok(()));
        // Denied if VoiceService or AudioStream is missing when AC'97 playback is requested.
        assert_eq!(
            validate_voice_tts_request(&tts_req, false, true),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(
            validate_voice_tts_request(&tts_req, true, false),
            Err(STATUS_PERMISSION_DENIED)
        );
        let tts_missing_stream_handle = VoiceTtsRequest {
            audio_cap_handle: 0,
            ..tts_req
        };
        assert_eq!(
            validate_voice_tts_request(&tts_missing_stream_handle, true, true),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(send_voice_tts_request(&tts_missing_stream_handle), Err(-1));
        // Granted without AudioStream when synthesizing PCM without AC'97 playback.
        let tts_synth_only = VoiceTtsRequest {
            audio_cap_handle: 0,
            flags: VOICE_FLAG_FLUSH,
            ..tts_req
        };
        assert_eq!(
            validate_voice_tts_request(&tts_synth_only, true, false),
            Ok(())
        );
    }

    #[test]
    fn kernel_audio_capture_syscalls_and_guards_fail_closed() {
        assert_eq!(crate::SyscallNumber::AudioCaptureOpen as u64, 182);
        assert_eq!(crate::SyscallNumber::AudioCaptureRead as u64, 183);
        assert_eq!(crate::SyscallNumber::AudioCaptureStatus as u64, 184);
        assert_eq!(crate::SyscallNumber::AudioCaptureClose as u64, 185);
        assert_eq!(crate::cap_type::AUDIO_CAPTURE, 35);

        // Zero CapHandle must fail closed locally before any syscall.
        let mut pcm = [0xAAu8; 32];
        assert_eq!(kernel_audio_capture_open(0), Err(STATUS_PERMISSION_DENIED));
        assert_eq!(kernel_audio_capture_read(0, &mut pcm), Err(STATUS_PERMISSION_DENIED));
        assert!(pcm.iter().all(|&b| b == 0xAA), "denied capture must not modify buffer");
        assert_eq!(kernel_audio_capture_status(0), Err(STATUS_PERMISSION_DENIED));
        assert_eq!(kernel_audio_capture_close(0), Err(STATUS_PERMISSION_DENIED));

        assert_eq!(crate::audio_capture_open(0, crate::AUDIO_CAPTURE_FORMAT_NATIVE), Err(-1));
        assert_eq!(crate::audio_capture_read(0, &mut pcm), Err(-1));
        assert_eq!(crate::audio_capture_status(0), Err(-1));
        assert_eq!(crate::audio_capture_close(0), Err(-1));

        // Unaligned / empty read buffers are rejected before issuing a syscall.
        let valid_handle = 0x0001_0000_0023;
        assert_eq!(kernel_audio_capture_read(valid_handle, &mut []), Err(STATUS_INVALID_ARGUMENTS));
        assert_eq!(
            kernel_audio_capture_read(valid_handle, &mut [0u8; 6]),
            Err(STATUS_INVALID_ARGUMENTS)
        );

        // Syscall error mapping for capability denial and absent hardware.
        assert_eq!(map_capture_syscall_error(SYSCALL_PERMISSION_DENIED), STATUS_PERMISSION_DENIED);
        assert_eq!(map_capture_syscall_error(SYSCALL_UNAVAILABLE), STATUS_UNAVAILABLE);
        assert_eq!(map_capture_syscall_error(SYSCALL_ENODEV), STATUS_UNAVAILABLE);
        assert_eq!(map_capture_syscall_error(SYSCALL_NOT_READY), STATUS_UNAVAILABLE);
        assert_eq!(map_capture_syscall_error(SYSCALL_INVALID_ARGUMENTS), STATUS_INVALID_ARGUMENTS);
    }

    #[test]
    fn audio_capture_status_record_decodes_authorized_and_absent_states() {
        let mut record = [0u8; crate::AUDIO_CAPTURE_STATUS_BYTES];
        record[0..8].copy_from_slice(&2048u64.to_le_bytes()); // frames_captured
        record[8..16].copy_from_slice(&512u64.to_le_bytes()); // frames_read
        record[16..24].copy_from_slice(&1536u64.to_le_bytes()); // queued_frames
        record[24..28].copy_from_slice(&1u32.to_le_bytes()); // overruns
        record[28..32].copy_from_slice(&0b111u32.to_le_bytes()); // present | running | open
        record[32..36].copy_from_slice(&16_384u32.to_le_bytes()); // capacity_frames
        record[36..40].copy_from_slice(&48_000u32.to_le_bytes()); // sample_rate

        let decoded = crate::decode_audio_capture_status(&record).expect("valid status record");
        assert!(decoded.device_present);
        assert!(decoded.device_running);
        assert!(decoded.stream_open);
        assert_eq!(decoded.frames_captured, 2048);
        assert_eq!(decoded.frames_read, 512);
        assert_eq!(decoded.queued_frames, 1536);
        assert_eq!(decoded.overruns, 1);
        assert_eq!(decoded.capacity_frames, 16_384);
        assert_eq!(decoded.sample_rate, 48_000);

        // Short records fail closed.
        assert_eq!(crate::decode_audio_capture_status(&record[..39]), Err(-3));
    }
}
