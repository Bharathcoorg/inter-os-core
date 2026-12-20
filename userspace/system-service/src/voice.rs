// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Capability-checked voice and audio IPC dispatch (`voiced`).
//!
//! Strictly `#![no_std]`, zero heap allocation: the kernel capability policy
//! grants `ServiceId::Voice` no `MemoryHeap` (granting one is a pending
//! capability decision -- `docs/SPEECH_RECOGNITION.md` gap 6), and does grant
//! it read-only `FileSystemRead`, precisely so the ASR/TTS paths can stream
//! the verified GGUF weights from the model depot without write or heap
//! authority (`kernel/src/services.rs`, `ServiceId::Voice` policy). Every
//! request carrying `AudioCapture`, `VoiceService`, or `AudioStream` handles
//! is authenticated against the kernel-reported `sender_task_id` via
//! `interos_std::audio::authorize_*`, and missing models or hardware fail
//! closed with `STATUS_UNAVAILABLE` rather than fabricating audio or
//! transcripts.

#[path = "kokoro.rs"]
pub mod kokoro;
#[path = "whisper.rs"]
pub mod whisper;

use crate::inference::speech::{
    detect_voice_activity, pcm16_to_f32_normalized, resample_linear, KokoroStreamSynthesizer,
    WhisperFrameStreamer, KOKORO_ISTFT_FREQS, KOKORO_ISTFT_HOP, KOKORO_ISTFT_N_FFT,
    KOKORO_SAMPLE_RATE, WHISPER_HOP_LENGTH, WHISPER_N_MELS,
};
use interos_std as std;
#[cfg(target_os = "none")]
use std::audio::{
    audio_capture_handle, authorize_audio_capture_sender, authorize_audio_stream_sender,
    authorize_voice_service_sender, kernel_audio_capture_close, kernel_audio_capture_open,
    kernel_audio_capture_read, kernel_audio_capture_status, map_capture_syscall_error,
};
use std::audio::{
    validate_audio_capture_request, validate_voice_asr_request, validate_voice_tts_request,
    verify_explicit_handle, AudioCaptureOp, AudioCaptureRequest, AudioCaptureResponse,
    VoiceAsrRequest, VoiceAsrResponse, VoiceOp, VoiceTtsRequest, VoiceTtsResponse,
    AC97_NATIVE_SAMPLE_RATE_HZ, AUDIO_CAPTURE_INLINE_MAX_BYTES, KOKORO_SAMPLE_RATE_HZ,
    MSG_TYPE_AUDIO_CAPTURE, MSG_TYPE_AUDIO_PLAYBACK, MSG_TYPE_VOICE_ASR, MSG_TYPE_VOICE_TTS,
    MSG_TYPE_VOICE_VAD, NO_SHM_PIPE, SERVICE_VOICE, STATUS_ERROR, STATUS_INVALID_ARGUMENTS,
    STATUS_PERMISSION_DENIED, STATUS_SUCCESS, STATUS_UNAVAILABLE, STATUS_UNSUPPORTED,
    VOICE_ASR_INLINE_TEXT_MAX, VOICE_FLAG_CAPTURE_MIC, VOICE_FLAG_FLUSH,
    VOICE_FLAG_STREAM_TO_AC97, VOICE_FLAG_VAD_REQUIRED, WHISPER_SAMPLE_RATE_HZ,
};

/// Bounded 16 kHz PCM16 scratch buffer capacity (640 samples = 40 ms).
pub const ASR_PCM_SCRATCH_MAX: usize = 640;

/// Bounded Whisper log-mel batch capacity per IPC call.
pub const ASR_MEL_FRAMES_MAX: usize = 8;

/// Bounded Kokoro 24 kHz mono PCM16 batch capacity per stream flush.
pub const TTS_PCM_24K_BATCH_MAX: usize = 120;

/// Bounded 48 kHz mono/stereo scratch capacity matching `TTS_PCM_24K_BATCH_MAX`.
pub const TTS_PCM_48K_BATCH_MAX: usize = TTS_PCM_24K_BATCH_MAX * 2;

/// Persistent zero-allocation state owned by the `voiced` service loop.
pub struct VoiceServiceState {
    pub asr_streamer: WhisperFrameStreamer,
    pub tts_synthesizer: KokoroStreamSynthesizer,
    pub capture_active: bool,
    pub capture_sample_rate_hz: u32,
    pub capture_channels: u8,
    asr_pcm_scratch: [i16; ASR_PCM_SCRATCH_MAX],
    asr_f32_scratch: [f32; ASR_PCM_SCRATCH_MAX],
    asr_mel_frames: [[f32; WHISPER_N_MELS]; ASR_MEL_FRAMES_MAX],
    tts_pcm_24k: [i16; TTS_PCM_24K_BATCH_MAX],
    tts_f32_24k: [f32; TTS_PCM_24K_BATCH_MAX],
    tts_f32_48k: [f32; TTS_PCM_48K_BATCH_MAX],
    tts_stereo_48k_bytes: [u8; TTS_PCM_48K_BATCH_MAX * 4],
}

impl VoiceServiceState {
    /// Initializes a clean voice/audio service state without heap allocation.
    pub fn new() -> Self {
        Self {
            asr_streamer: WhisperFrameStreamer::new(),
            tts_synthesizer: KokoroStreamSynthesizer::new(),
            capture_active: false,
            capture_sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            capture_channels: 1,
            asr_pcm_scratch: [0i16; ASR_PCM_SCRATCH_MAX],
            asr_f32_scratch: [0.0f32; ASR_PCM_SCRATCH_MAX],
            asr_mel_frames: [[0.0f32; WHISPER_N_MELS]; ASR_MEL_FRAMES_MAX],
            tts_pcm_24k: [0i16; TTS_PCM_24K_BATCH_MAX],
            tts_f32_24k: [0.0f32; TTS_PCM_24K_BATCH_MAX],
            tts_f32_48k: [0.0f32; TTS_PCM_48K_BATCH_MAX],
            tts_stereo_48k_bytes: [0u8; TTS_PCM_48K_BATCH_MAX * 4],
        }
    }
}

/// Platform boundary for capability verification, audio hardware I/O, IPC replies,
/// and provisioned speech model execution.
pub trait VoicePlatform {
    fn authorize_voice_service(&self, sender_task_id: u64, cap_handle: u64) -> bool;
    fn authorize_audio_capture(&self, sender_task_id: u64, cap_handle: u64) -> bool;
    fn authorize_audio_stream(&self, sender_task_id: u64, cap_handle: u64) -> bool;
    fn send_ipc(&mut self, target_task_id: u64, msg_type: u32, payload: &[u8]) -> Result<(), i64>;

    fn capture_available(&self) -> bool;
    fn start_capture(
        &mut self,
        cap_handle: u64,
        sample_rate_hz: u32,
        channels: u8,
    ) -> Result<(), u32>;
    fn stop_capture(&mut self, cap_handle: u64) -> Result<(), u32>;
    fn read_capture_pcm16(
        &mut self,
        cap_handle: u64,
        sample_rate_hz: u32,
        channels: u8,
        out_pcm16: &mut [i16],
    ) -> Result<usize, u32>;

    fn whisper_provisioned(&self) -> bool;
    fn read_asr_input_pcm16(
        &mut self,
        req: &VoiceAsrRequest,
        out_pcm16: &mut [i16],
    ) -> Result<usize, u32>;
    fn decode_whisper_mels(
        &mut self,
        mel_frames: &[[f32; WHISPER_N_MELS]],
        flushed: bool,
        text_out: &mut [u8],
    ) -> Result<usize, u32>;

    fn kokoro_provisioned(&self) -> bool;
    fn generate_kokoro_frame(
        &mut self,
        text: &str,
        frame_idx: usize,
        total_frames: usize,
        mag_out: &mut [f32; KOKORO_ISTFT_FREQS],
        phase_out: &mut [f32; KOKORO_ISTFT_FREQS],
    ) -> Result<bool, u32>;

    fn write_ac97_pcm16(
        &mut self,
        audio_cap_handle: u64,
        sample_rate_hz: u32,
        pcm16_mono: &[i16],
        f32_src_scratch: &mut [f32],
        f32_48k_scratch: &mut [f32],
        stereo_48k_bytes: &mut [u8],
    ) -> Result<usize, u32>;

    /// Optional hook allowing callers/tests to inspect synthesized 24 kHz PCM16 batches.
    fn on_tts_pcm16_chunk(&mut self, _sample_rate_hz: u32, _pcm16: &[i16]) {}
}

/// Bounded 48 kHz stereo PCM-in bounce chunk size (1920 frames = 40 ms = 640 samples at 16 kHz).
const CAPTURE_BOUNCE_FRAMES: usize = 1920;
const CAPTURE_BOUNCE_BYTES: usize = CAPTURE_BOUNCE_FRAMES * 4;

trait KernelCaptureOps {
    fn resolve_handle(&self) -> Result<u64, u32>;
    fn status(&self, service_cap_handle: u64) -> Result<std::AudioCaptureStatus, u32>;
    fn open(&mut self, service_cap_handle: u64) -> Result<u32, u32>;
    fn read(&mut self, service_cap_handle: u64, out_pcm: &mut [u8]) -> Result<usize, u32>;
    fn close(&mut self, service_cap_handle: u64) -> Result<(), u32>;
}

#[cfg(target_os = "none")]
struct SyscallCaptureOps;

#[cfg(target_os = "none")]
impl KernelCaptureOps for SyscallCaptureOps {
    fn resolve_handle(&self) -> Result<u64, u32> {
        let handle = audio_capture_handle().map_err(map_capture_syscall_error)?;
        if !verify_explicit_handle(handle) {
            return Err(STATUS_PERMISSION_DENIED);
        }
        Ok(handle)
    }

    fn status(&self, service_cap_handle: u64) -> Result<std::AudioCaptureStatus, u32> {
        kernel_audio_capture_status(service_cap_handle)
    }

    fn open(&mut self, service_cap_handle: u64) -> Result<u32, u32> {
        kernel_audio_capture_open(service_cap_handle)
    }

    fn read(&mut self, service_cap_handle: u64, out_pcm: &mut [u8]) -> Result<usize, u32> {
        kernel_audio_capture_read(service_cap_handle, out_pcm)
    }

    fn close(&mut self, service_cap_handle: u64) -> Result<(), u32> {
        kernel_audio_capture_close(service_cap_handle)
    }
}

#[cfg(not(target_os = "none"))]
struct HostUnavailableCaptureOps;

#[cfg(not(target_os = "none"))]
impl KernelCaptureOps for HostUnavailableCaptureOps {
    fn resolve_handle(&self) -> Result<u64, u32> {
        Err(STATUS_UNAVAILABLE)
    }

    fn status(&self, _service_cap_handle: u64) -> Result<std::AudioCaptureStatus, u32> {
        Err(STATUS_UNAVAILABLE)
    }

    fn open(&mut self, _service_cap_handle: u64) -> Result<u32, u32> {
        Err(STATUS_UNAVAILABLE)
    }

    fn read(&mut self, _service_cap_handle: u64, _out_pcm: &mut [u8]) -> Result<usize, u32> {
        Err(STATUS_UNAVAILABLE)
    }

    fn close(&mut self, _service_cap_handle: u64) -> Result<(), u32> {
        Err(STATUS_UNAVAILABLE)
    }
}

fn kernel_capture_available_with<O: KernelCaptureOps>(ops: &O) -> bool {
    let Ok(service_handle) = ops.resolve_handle() else {
        return false;
    };
    match ops.status(service_handle) {
        Ok(status) => status.device_present,
        Err(_) => false,
    }
}

fn kernel_start_capture_with<O: KernelCaptureOps>(
    ops: &mut O,
    cap_handle: u64,
    sample_rate_hz: u32,
    channels: u8,
) -> Result<(), u32> {
    if !verify_explicit_handle(cap_handle) {
        return Err(STATUS_PERMISSION_DENIED);
    }
    if (channels != 1 && channels != 2) || sample_rate_hz == 0 || sample_rate_hz > 192_000 {
        return Err(STATUS_INVALID_ARGUMENTS);
    }
    let service_handle = ops.resolve_handle()?;
    let status = ops.status(service_handle)?;
    if !status.device_present {
        return Err(STATUS_UNAVAILABLE);
    }
    ops.open(service_handle).map(|_| ())
}

fn kernel_stop_capture_with<O: KernelCaptureOps>(
    ops: &mut O,
    cap_handle: u64,
) -> Result<(), u32> {
    if !verify_explicit_handle(cap_handle) {
        return Err(STATUS_PERMISSION_DENIED);
    }
    let service_handle = ops.resolve_handle()?;
    ops.close(service_handle)
}

fn kernel_read_capture_pcm16_with<O: KernelCaptureOps>(
    ops: &mut O,
    cap_handle: u64,
    sample_rate_hz: u32,
    channels: u8,
    out_pcm16: &mut [i16],
) -> Result<usize, u32> {
    if !verify_explicit_handle(cap_handle) {
        return Err(STATUS_PERMISSION_DENIED);
    }
    if (channels != 1 && channels != 2) || sample_rate_hz == 0 || sample_rate_hz > 192_000 {
        return Err(STATUS_INVALID_ARGUMENTS);
    }
    let ch = channels as usize;
    let total_want_out_frames = out_pcm16.len() / ch;
    if total_want_out_frames == 0 {
        return Ok(0);
    }
    let service_handle = ops.resolve_handle()?;
    let status = ops.status(service_handle)?;
    if !status.device_present || !status.stream_open {
        return Err(STATUS_UNAVAILABLE);
    }

    let mut raw_buf = [0u8; CAPTURE_BOUNCE_BYTES];
    let mut written_samples = 0usize;
    while written_samples / ch < total_want_out_frames {
        let remaining_out_frames = total_want_out_frames - (written_samples / ch);
        let want_in_frames = ((remaining_out_frames as u64)
            .saturating_mul(AC97_NATIVE_SAMPLE_RATE_HZ as u64))
        .div_ceil(sample_rate_hz as u64)
        .min(CAPTURE_BOUNCE_FRAMES as u64) as usize;
        if want_in_frames == 0 {
            break;
        }
        let ask_bytes = want_in_frames * 4;
        let read_bytes = match ops.read(service_handle, &mut raw_buf[..ask_bytes]) {
            Ok(n) => n.min(ask_bytes),
            Err(err) => {
                if written_samples == 0 {
                    return Err(err);
                }
                break;
            }
        };
        let aligned_bytes = read_bytes - (read_bytes % 4);
        if aligned_bytes == 0 {
            break;
        }
        let produced = decode_48k_stereo_bytes_to_pcm16(
            &raw_buf[..aligned_bytes],
            sample_rate_hz,
            channels,
            &mut out_pcm16[written_samples..],
        );
        if produced == 0 {
            break;
        }
        written_samples += produced;
        if read_bytes < ask_bytes {
            break;
        }
    }
    Ok(written_samples)
}

#[inline]
fn read_stereo_frame_i16(raw: &[u8], frame_idx: usize) -> (i16, i16) {
    let off = frame_idx * 4;
    let left = i16::from_le_bytes([raw[off], raw[off + 1]]);
    let right = i16::from_le_bytes([raw[off + 2], raw[off + 3]]);
    (left, right)
}

/// Converts captured AC'97 48 kHz stereo PCM16 bytes (`[L_lo, L_hi, R_lo, R_hi]`)
/// into `out_pcm16` at `(sample_rate_hz, channels)` without heap allocation.
pub fn decode_48k_stereo_bytes_to_pcm16(
    raw_48k_stereo: &[u8],
    sample_rate_hz: u32,
    channels: u8,
    out_pcm16: &mut [i16],
) -> usize {
    let in_frames = raw_48k_stereo.len() / 4;
    if in_frames == 0 || sample_rate_hz == 0 || (channels != 1 && channels != 2) {
        return 0;
    }
    let ch = channels as usize;
    let max_out_frames = out_pcm16.len() / ch;
    if max_out_frames == 0 {
        return 0;
    }

    if sample_rate_hz == AC97_NATIVE_SAMPLE_RATE_HZ {
        let frames = in_frames.min(max_out_frames);
        if channels == 2 {
            for i in 0..frames {
                let (l, r) = read_stereo_frame_i16(raw_48k_stereo, i);
                out_pcm16[i * 2] = l;
                out_pcm16[i * 2 + 1] = r;
            }
        } else {
            for i in 0..frames {
                let (l, r) = read_stereo_frame_i16(raw_48k_stereo, i);
                out_pcm16[i] = ((l as i32 + r as i32) / 2) as i16;
            }
        }
        return frames * ch;
    }

    let expected = ((in_frames as u64) * (sample_rate_hz as u64)) / (AC97_NATIVE_SAMPLE_RATE_HZ as u64);
    let out_frames = (expected as usize).min(max_out_frames);
    if out_frames == 0 {
        return 0;
    }
    let ratio = (AC97_NATIVE_SAMPLE_RATE_HZ as f32) / (sample_rate_hz as f32);
    let max_idx = in_frames - 1;
    for i in 0..out_frames {
        let src_pos = (i as f32) * ratio;
        let idx0 = (src_pos as usize).min(max_idx);
        let idx1 = (idx0 + 1).min(max_idx);
        let frac = src_pos - (idx0 as f32);
        let (l0, r0) = read_stereo_frame_i16(raw_48k_stereo, idx0);
        let (l1, r1) = read_stereo_frame_i16(raw_48k_stereo, idx1);
        if channels == 1 {
            let m0 = (l0 as f32 + r0 as f32) * 0.5f32;
            let m1 = (l1 as f32 + r1 as f32) * 0.5f32;
            let interp = m0 * (1.0f32 - frac) + m1 * frac;
            out_pcm16[i] = interp.clamp(-32768.0f32, 32767.0f32) as i16;
        } else {
            let l = (l0 as f32) * (1.0f32 - frac) + (l1 as f32) * frac;
            let r = (r0 as f32) * (1.0f32 - frac) + (r1 as f32) * frac;
            out_pcm16[i * 2] = l.clamp(-32768.0f32, 32767.0f32) as i16;
            out_pcm16[i * 2 + 1] = r.clamp(-32768.0f32, 32767.0f32) as i16;
        }
    }
    out_frames * ch
}

/// Real kernel-backed `VoicePlatform` for `voiced` on InterOS.
///
/// Respects the Platform Truth Contract: microphone capture is wired to
/// `interos_std::audio::kernel_audio_capture_*` using `voiced`'s `AudioCapture`
/// handle, and missing hardware, denied capabilities, or unprovisioned
/// Whisper/Kokoro runtimes fail closed honestly without fabricating audio or text.
pub struct KernelVoicePlatform;

impl VoicePlatform for KernelVoicePlatform {
    fn authorize_voice_service(&self, sender_task_id: u64, cap_handle: u64) -> bool {
        #[cfg(target_os = "none")]
        {
            authorize_voice_service_sender(sender_task_id, cap_handle)
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (sender_task_id, cap_handle);
            false
        }
    }

    fn authorize_audio_capture(&self, sender_task_id: u64, cap_handle: u64) -> bool {
        #[cfg(target_os = "none")]
        {
            authorize_audio_capture_sender(sender_task_id, cap_handle)
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (sender_task_id, cap_handle);
            false
        }
    }

    fn authorize_audio_stream(&self, sender_task_id: u64, cap_handle: u64) -> bool {
        #[cfg(target_os = "none")]
        {
            authorize_audio_stream_sender(sender_task_id, cap_handle)
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (sender_task_id, cap_handle);
            false
        }
    }

    fn send_ipc(&mut self, target_task_id: u64, msg_type: u32, payload: &[u8]) -> Result<(), i64> {
        if target_task_id == 0 {
            return Err(-1);
        }
        #[cfg(target_os = "none")]
        {
            std::ipc_send(target_task_id, msg_type, payload)
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (msg_type, payload);
            Err(-1)
        }
    }

    fn capture_available(&self) -> bool {
        #[cfg(target_os = "none")]
        {
            kernel_capture_available_with(&SyscallCaptureOps)
        }
        #[cfg(not(target_os = "none"))]
        {
            kernel_capture_available_with(&HostUnavailableCaptureOps)
        }
    }

    fn start_capture(
        &mut self,
        cap_handle: u64,
        sample_rate_hz: u32,
        channels: u8,
    ) -> Result<(), u32> {
        #[cfg(target_os = "none")]
        {
            let mut ops = SyscallCaptureOps;
            kernel_start_capture_with(&mut ops, cap_handle, sample_rate_hz, channels)
        }
        #[cfg(not(target_os = "none"))]
        {
            let mut ops = HostUnavailableCaptureOps;
            kernel_start_capture_with(&mut ops, cap_handle, sample_rate_hz, channels)
        }
    }

    fn stop_capture(&mut self, cap_handle: u64) -> Result<(), u32> {
        #[cfg(target_os = "none")]
        {
            let mut ops = SyscallCaptureOps;
            kernel_stop_capture_with(&mut ops, cap_handle)
        }
        #[cfg(not(target_os = "none"))]
        {
            let mut ops = HostUnavailableCaptureOps;
            kernel_stop_capture_with(&mut ops, cap_handle)
        }
    }

    fn read_capture_pcm16(
        &mut self,
        cap_handle: u64,
        sample_rate_hz: u32,
        channels: u8,
        out_pcm16: &mut [i16],
    ) -> Result<usize, u32> {
        #[cfg(target_os = "none")]
        {
            let mut ops = SyscallCaptureOps;
            kernel_read_capture_pcm16_with(
                &mut ops,
                cap_handle,
                sample_rate_hz,
                channels,
                out_pcm16,
            )
        }
        #[cfg(not(target_os = "none"))]
        {
            let mut ops = HostUnavailableCaptureOps;
            kernel_read_capture_pcm16_with(
                &mut ops,
                cap_handle,
                sample_rate_hz,
                channels,
                out_pcm16,
            )
        }
    }

    fn whisper_provisioned(&self) -> bool {
        if !whisper::WHISPER_FULL_GRAPH_IMPLEMENTED {
            return false;
        }
        whisper::vfs_whisper_provisioned()
    }

    fn read_asr_input_pcm16(
        &mut self,
        req: &VoiceAsrRequest,
        out_pcm16: &mut [i16],
    ) -> Result<usize, u32> {
        if (req.flags & VOICE_FLAG_CAPTURE_MIC) != 0 {
            return self.read_capture_pcm16(
                req.capture_cap_handle,
                req.sample_rate_hz,
                1,
                out_pcm16,
            );
        }
        Err(STATUS_UNAVAILABLE)
    }

    fn decode_whisper_mels(
        &mut self,
        mel_frames: &[[f32; WHISPER_N_MELS]],
        flushed: bool,
        text_out: &mut [u8],
    ) -> Result<usize, u32> {
        if !whisper::WHISPER_FULL_GRAPH_IMPLEMENTED {
            let _ = (mel_frames, flushed, text_out);
            return Err(STATUS_UNAVAILABLE);
        }
        whisper::vfs_decode_whisper_mels(mel_frames, flushed, text_out)
    }

    fn kokoro_provisioned(&self) -> bool {
        if !kokoro::KOKORO_FULL_GRAPH_IMPLEMENTED {
            return false;
        }
        kokoro::vfs_kokoro_provisioned()
    }

    fn generate_kokoro_frame(
        &mut self,
        text: &str,
        frame_idx: usize,
        total_frames: usize,
        mag_out: &mut [f32; KOKORO_ISTFT_FREQS],
        phase_out: &mut [f32; KOKORO_ISTFT_FREQS],
    ) -> Result<bool, u32> {
        if frame_idx >= total_frames {
            return Ok(false);
        }
        if !kokoro::KOKORO_FULL_GRAPH_IMPLEMENTED {
            let _ = (text, mag_out, phase_out);
            return Err(STATUS_UNAVAILABLE);
        }
        kokoro::vfs_generate_kokoro_frame(text, frame_idx, total_frames, mag_out, phase_out)
    }

    fn write_ac97_pcm16(
        &mut self,
        audio_cap_handle: u64,
        sample_rate_hz: u32,
        pcm16_mono: &[i16],
        f32_src_scratch: &mut [f32],
        f32_48k_scratch: &mut [f32],
        stereo_48k_bytes: &mut [u8],
    ) -> Result<usize, u32> {
        if pcm16_mono.is_empty() {
            return Ok(0);
        }
        #[cfg(target_os = "none")]
        {
            let status = match std::audio_stream_status(audio_cap_handle) {
                Ok(s) => s,
                Err(-1) => return Err(STATUS_PERMISSION_DENIED),
                Err(_) => return Err(STATUS_UNAVAILABLE),
            };
            if !status.device_present {
                return Err(STATUS_UNAVAILABLE);
            }
            if !status.stream_open {
                match std::audio_stream_open(audio_cap_handle, std::AUDIO_STREAM_FORMAT_NATIVE) {
                    Ok(_) => {}
                    Err(-1) => return Err(STATUS_PERMISSION_DENIED),
                    Err(_) => return Err(STATUS_UNAVAILABLE),
                }
            }
            let byte_len = encode_mono_pcm16_to_48k_stereo_bytes(
                sample_rate_hz,
                pcm16_mono,
                f32_src_scratch,
                f32_48k_scratch,
                stereo_48k_bytes,
            );
            if byte_len == 0 {
                return Err(STATUS_INVALID_ARGUMENTS);
            }
            match std::audio_stream_write(audio_cap_handle, &stereo_48k_bytes[..byte_len]) {
                Ok(written) => Ok(written),
                Err(-1) => Err(STATUS_PERMISSION_DENIED),
                Err(_) => Err(STATUS_UNAVAILABLE),
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (
                audio_cap_handle,
                sample_rate_hz,
                f32_src_scratch,
                f32_48k_scratch,
                stereo_48k_bytes,
            );
            Err(STATUS_UNAVAILABLE)
        }
    }
}

/// Resamples mono PCM16 audio (`24_000` Hz Kokoro or `48_000` Hz) into interleaved
/// 48 kHz stereo PCM16 bytes (`[L_lo, L_hi, R_lo, R_hi]`) suitable for
/// `interos_std::audio_stream_write` without heap allocation.
pub fn encode_mono_pcm16_to_48k_stereo_bytes(
    src_rate_hz: u32,
    pcm16_mono: &[i16],
    f32_src_scratch: &mut [f32],
    f32_48k_scratch: &mut [f32],
    stereo_48k_bytes: &mut [u8],
) -> usize {
    if pcm16_mono.is_empty()
        || src_rate_hz == 0
        || f32_src_scratch.len() < pcm16_mono.len()
        || f32_48k_scratch.is_empty()
        || stereo_48k_bytes.len() < 4
    {
        return 0;
    }
    let src_count = pcm16_to_f32_normalized(pcm16_mono, f32_src_scratch);
    let max_frames = f32_48k_scratch.len().min(stereo_48k_bytes.len() / 4);
    let out_frames = resample_linear(
        &f32_src_scratch[..src_count],
        src_rate_hz as usize,
        AC97_NATIVE_SAMPLE_RATE_HZ as usize,
        &mut f32_48k_scratch[..max_frames],
    );
    for i in 0..out_frames {
        let clamped = f32_48k_scratch[i].clamp(-1.0f32, 1.0f32);
        let sample = (clamped * 32767.0f32).clamp(-32768.0f32, 32767.0f32) as i16;
        let le = sample.to_le_bytes();
        let off = i * 4;
        stereo_48k_bytes[off] = le[0];
        stereo_48k_bytes[off + 1] = le[1];
        stereo_48k_bytes[off + 2] = le[0];
        stereo_48k_bytes[off + 3] = le[1];
    }
    out_frames * 4
}

/// Returns the largest byte prefix length `<= max_bytes` on a UTF-8 char boundary.
fn utf8_prefix_len(bytes: &[u8], max_bytes: usize) -> usize {
    let mut end = bytes.len().min(max_bytes);
    while end > 0 && core::str::from_utf8(&bytes[..end]).is_err() {
        end -= 1;
    }
    end
}

fn empty_capture_response(status: u32, sample_rate_hz: u32, sequence: u32) -> AudioCaptureResponse {
    AudioCaptureResponse {
        status,
        sample_rate_hz,
        samples_captured: 0,
        sequence,
        vad_active: 0,
        inline_pcm16_bytes: 0,
        reserved: 0,
        inline_pcm16: [0u8; AUDIO_CAPTURE_INLINE_MAX_BYTES],
    }
}

fn send_capture_reply<P: VoicePlatform>(
    platform: &mut P,
    sender_task_id: u64,
    resp: &AudioCaptureResponse,
    tx_buf: &mut [u8],
) {
    let len = resp.to_bytes(tx_buf);
    if sender_task_id != 0 && len > 0 {
        let _ = platform.send_ipc(sender_task_id, MSG_TYPE_AUDIO_CAPTURE, &tx_buf[..len]);
    }
}

fn empty_asr_response(status: u32, sequence: u32) -> VoiceAsrResponse {
    VoiceAsrResponse {
        status,
        mel_frames_emitted: 0,
        vad_start_sample: 0,
        vad_end_sample: 0,
        sequence,
        text_len: 0,
        flushed: 0,
        reserved: 0,
        text_inline: [0u8; VOICE_ASR_INLINE_TEXT_MAX],
    }
}

fn send_asr_reply<P: VoicePlatform>(
    platform: &mut P,
    sender_task_id: u64,
    msg_type: u32,
    resp: &VoiceAsrResponse,
    tx_buf: &mut [u8],
) {
    let len = resp.to_bytes(tx_buf);
    if sender_task_id != 0 && len > 0 {
        let _ = platform.send_ipc(sender_task_id, msg_type, &tx_buf[..len]);
    }
}

fn empty_tts_response(
    status: u32,
    sample_rate_hz: u32,
    sequence: u32,
) -> VoiceTtsResponse {
    VoiceTtsResponse {
        status,
        pcm_samples_synthesized: 0,
        sample_rate_hz,
        sequence,
        flushed: 0,
        playback_started: 0,
        reserved: 0,
        pipe_id: NO_SHM_PIPE,
    }
}

fn send_tts_reply<P: VoicePlatform>(
    platform: &mut P,
    sender_task_id: u64,
    resp: &VoiceTtsResponse,
    tx_buf: &mut [u8],
) {
    let len = resp.to_bytes(tx_buf);
    if sender_task_id != 0 && len > 0 {
        let _ = platform.send_ipc(sender_task_id, MSG_TYPE_VOICE_TTS, &tx_buf[..len]);
    }
}

/// Handles `MSG_TYPE_AUDIO_CAPTURE` (`AudioCaptureRequest` -> `AudioCaptureResponse`)
/// with explicit `AudioCapture` capability verification and zero-allocation buffering.
pub fn handle_audio_capture_ipc<P: VoicePlatform>(
    state: &mut VoiceServiceState,
    platform: &mut P,
    sender_task_id: u64,
    payload: &[u8],
    tx_buf: &mut [u8],
) -> AudioCaptureResponse {
    if sender_task_id == 0 {
        let resp = empty_capture_response(STATUS_PERMISSION_DENIED, 0, 0);
        let _ = resp.to_bytes(tx_buf);
        return resp;
    }

    let Some(req) = AudioCaptureRequest::from_bytes(payload) else {
        let resp = empty_capture_response(STATUS_INVALID_ARGUMENTS, 0, 0);
        send_capture_reply(platform, sender_task_id, &resp, tx_buf);
        return resp;
    };

    let authorized = platform.authorize_audio_capture(sender_task_id, req.cap_handle);
    if let Err(err_status) = validate_audio_capture_request(&req, authorized) {
        let resp = empty_capture_response(err_status, req.sample_rate_hz, req.sequence);
        send_capture_reply(platform, sender_task_id, &resp, tx_buf);
        return resp;
    }

    let op = match AudioCaptureOp::from_u8(req.op) {
        Some(op) => op,
        None => {
            let resp =
                empty_capture_response(STATUS_INVALID_ARGUMENTS, req.sample_rate_hz, req.sequence);
            send_capture_reply(platform, sender_task_id, &resp, tx_buf);
            return resp;
        }
    };

    let resp = match op {
        AudioCaptureOp::Start => match platform.start_capture(
            req.cap_handle,
            req.sample_rate_hz,
            req.channels,
        ) {
            Ok(()) => {
                state.capture_active = true;
                state.capture_sample_rate_hz = req.sample_rate_hz;
                state.capture_channels = req.channels;
                empty_capture_response(STATUS_SUCCESS, req.sample_rate_hz, req.sequence)
            }
            Err(status) => {
                state.capture_active = false;
                empty_capture_response(status, req.sample_rate_hz, req.sequence)
            }
        },
        AudioCaptureOp::Stop => match platform.stop_capture(req.cap_handle) {
            Ok(()) => {
                state.capture_active = false;
                empty_capture_response(STATUS_SUCCESS, req.sample_rate_hz, req.sequence)
            }
            Err(status) => {
                state.capture_active = false;
                empty_capture_response(status, req.sample_rate_hz, req.sequence)
            }
        },
        AudioCaptureOp::Status => {
            if platform.capture_available() {
                let rate = if state.capture_active {
                    state.capture_sample_rate_hz
                } else {
                    req.sample_rate_hz
                };
                empty_capture_response(STATUS_SUCCESS, rate, req.sequence)
            } else {
                empty_capture_response(STATUS_UNAVAILABLE, req.sample_rate_hz, req.sequence)
            }
        }
        AudioCaptureOp::ReadFrame => {
            if req.frame_samples == 0 {
                empty_capture_response(STATUS_INVALID_ARGUMENTS, req.sample_rate_hz, req.sequence)
            } else if !platform.capture_available() {
                empty_capture_response(STATUS_UNAVAILABLE, req.sample_rate_hz, req.sequence)
            } else {
                let want = (req.frame_samples as usize).min(state.asr_pcm_scratch.len());
                match platform.read_capture_pcm16(
                    req.cap_handle,
                    req.sample_rate_hz,
                    req.channels,
                    &mut state.asr_pcm_scratch[..want],
                ) {
                    Ok(read_count) => {
                        let bounded = read_count.min(want);
                        let norm_n = pcm16_to_f32_normalized(
                            &state.asr_pcm_scratch[..bounded],
                            &mut state.asr_f32_scratch[..bounded],
                        );
                        let vad_active = if norm_n >= WHISPER_HOP_LENGTH {
                            let min_frames = if norm_n >= WHISPER_HOP_LENGTH + WHISPER_HOP_LENGTH / 2 {
                                2
                            } else {
                                1
                            };
                            u8::from(
                                detect_voice_activity(
                                    &state.asr_f32_scratch[..norm_n],
                                    WHISPER_HOP_LENGTH,
                                    WHISPER_HOP_LENGTH / 2,
                                    0.03,
                                    min_frames,
                                )
                                .is_some(),
                            )
                        } else if norm_n > 0 {
                            let mut sum_sq = 0.0f32;
                            for &s in &state.asr_f32_scratch[..norm_n] {
                                sum_sq += s * s;
                            }
                            let rms = crate::inference::f32_sqrt(sum_sq / (norm_n as f32));
                            u8::from(rms >= 0.03)
                        } else {
                            0
                        };
                        let inline_samples = bounded.min(AUDIO_CAPTURE_INLINE_MAX_BYTES / 2);
                        let mut inline_pcm16 = [0u8; AUDIO_CAPTURE_INLINE_MAX_BYTES];
                        for (i, &sample) in
                            state.asr_pcm_scratch[..inline_samples].iter().enumerate()
                        {
                            let le = sample.to_le_bytes();
                            inline_pcm16[i * 2] = le[0];
                            inline_pcm16[i * 2 + 1] = le[1];
                        }
                        AudioCaptureResponse {
                            status: STATUS_SUCCESS,
                            sample_rate_hz: req.sample_rate_hz,
                            samples_captured: bounded as u32,
                            sequence: req.sequence,
                            vad_active,
                            inline_pcm16_bytes: (inline_samples * 2) as u8,
                            reserved: 0,
                            inline_pcm16,
                        }
                    }
                    Err(status) => {
                        empty_capture_response(status, req.sample_rate_hz, req.sequence)
                    }
                }
            }
        }
    };

    send_capture_reply(platform, sender_task_id, &resp, tx_buf);
    resp
}

/// Handles `MSG_TYPE_VOICE_ASR` and `MSG_TYPE_VOICE_VAD` (`VoiceAsrRequest` -> `VoiceAsrResponse`)
/// with `VoiceService` (+ optional `AudioCapture`) capability checks and
/// `WhisperFrameStreamer` log-mel streaming.
pub fn handle_voice_asr_ipc<P: VoicePlatform>(
    state: &mut VoiceServiceState,
    platform: &mut P,
    sender_task_id: u64,
    msg_type: u32,
    payload: &[u8],
    tx_buf: &mut [u8],
) -> VoiceAsrResponse {
    if sender_task_id == 0 {
        let resp = empty_asr_response(STATUS_PERMISSION_DENIED, 0);
        let _ = resp.to_bytes(tx_buf);
        return resp;
    }

    let Some(req) = VoiceAsrRequest::from_bytes(payload) else {
        let resp = empty_asr_response(STATUS_INVALID_ARGUMENTS, 0);
        send_asr_reply(platform, sender_task_id, msg_type, &resp, tx_buf);
        return resp;
    };

    let op = match VoiceOp::from_u8(req.op) {
        Some(op) => op,
        None => {
            let resp = empty_asr_response(STATUS_INVALID_ARGUMENTS, req.sequence);
            send_asr_reply(platform, sender_task_id, msg_type, &resp, tx_buf);
            return resp;
        }
    };

    if msg_type == MSG_TYPE_VOICE_VAD && op != VoiceOp::VadProbe {
        let resp = empty_asr_response(STATUS_INVALID_ARGUMENTS, req.sequence);
        send_asr_reply(platform, sender_task_id, msg_type, &resp, tx_buf);
        return resp;
    }

    let voice_authorized = platform.authorize_voice_service(sender_task_id, req.voice_cap_handle);
    let capture_authorized = if (req.flags & VOICE_FLAG_CAPTURE_MIC) != 0 {
        platform.authorize_audio_capture(sender_task_id, req.capture_cap_handle)
    } else {
        false
    };

    if let Err(err_status) = validate_voice_asr_request(&req, voice_authorized, capture_authorized)
    {
        let resp = empty_asr_response(err_status, req.sequence);
        send_asr_reply(platform, sender_task_id, msg_type, &resp, tx_buf);
        return resp;
    }

    if op == VoiceOp::VadProbe {
        let read_res =
            platform.read_asr_input_pcm16(&req, &mut state.asr_pcm_scratch);
        let resp = match read_res {
            Ok(count) => {
                let n = pcm16_to_f32_normalized(
                    &state.asr_pcm_scratch[..count.min(state.asr_pcm_scratch.len())],
                    &mut state.asr_f32_scratch,
                );
                let (vad_start, vad_end) = detect_voice_activity(
                    &state.asr_f32_scratch[..n],
                    WHISPER_HOP_LENGTH,
                    WHISPER_HOP_LENGTH / 2,
                    0.03,
                    2,
                )
                .unwrap_or((0, 0));
                VoiceAsrResponse {
                    status: STATUS_SUCCESS,
                    mel_frames_emitted: 0,
                    vad_start_sample: vad_start as u32,
                    vad_end_sample: vad_end as u32,
                    sequence: req.sequence,
                    text_len: 0,
                    flushed: 0,
                    reserved: 0,
                    text_inline: [0u8; VOICE_ASR_INLINE_TEXT_MAX],
                }
            }
            Err(status) => empty_asr_response(status, req.sequence),
        };
        send_asr_reply(platform, sender_task_id, msg_type, &resp, tx_buf);
        return resp;
    }

    // Fail closed if Whisper ASR weights/runtime are not provisioned.
    if !platform.whisper_provisioned() {
        state.asr_streamer.reset();
        let resp = empty_asr_response(STATUS_UNAVAILABLE, req.sequence);
        send_asr_reply(platform, sender_task_id, msg_type, &resp, tx_buf);
        return resp;
    }

    let need_input = op == VoiceOp::AsrStream
        || req.sample_count > 0
        || (req.flags & VOICE_FLAG_CAPTURE_MIC) != 0;

    let mut vad_start = 0usize;
    let mut vad_end = 0usize;
    let mut emitted_frames = 0usize;
    let mut stored_frames = 0usize;
    let mut skip_push_for_silence = false;

    if need_input {
        let max_want = if req.sample_count > 0 {
            (req.sample_count as usize).min(state.asr_pcm_scratch.len())
        } else {
            state.asr_pcm_scratch.len()
        };
        let count = match platform.read_asr_input_pcm16(&req, &mut state.asr_pcm_scratch[..max_want]) {
            Ok(n) => n.min(max_want),
            Err(status) => {
                let resp = empty_asr_response(status, req.sequence);
                send_asr_reply(platform, sender_task_id, msg_type, &resp, tx_buf);
                return resp;
            }
        };
        let norm_n = pcm16_to_f32_normalized(
            &state.asr_pcm_scratch[..count],
            &mut state.asr_f32_scratch[..count],
        );
        let vad_span = detect_voice_activity(
            &state.asr_f32_scratch[..norm_n],
            WHISPER_HOP_LENGTH,
            WHISPER_HOP_LENGTH / 2,
            0.03,
            2,
        );
        if let Some((s, e)) = vad_span {
            vad_start = s;
            vad_end = e;
        } else if (req.flags & VOICE_FLAG_VAD_REQUIRED) != 0 {
            skip_push_for_silence = true;
        }

        if !skip_push_for_silence {
            let speech_slice = if (req.flags & VOICE_FLAG_VAD_REQUIRED) != 0 {
                &state.asr_f32_scratch[vad_start..vad_end]
            } else {
                &state.asr_f32_scratch[..norm_n]
            };
            let frames_buf = &mut state.asr_mel_frames;
            emitted_frames += state.asr_streamer.push_samples(speech_slice, |mel| {
                if stored_frames < frames_buf.len() {
                    frames_buf[stored_frames] = *mel;
                    stored_frames += 1;
                }
            });
        }
    }

    let do_flush = op == VoiceOp::AsrFlush || (req.flags & VOICE_FLAG_FLUSH) != 0;
    let flushed = u8::from(do_flush);
    if do_flush && state.asr_streamer.buffered_samples() > 0 {
        let frames_buf = &mut state.asr_mel_frames;
        emitted_frames += state.asr_streamer.flush(|mel| {
            if stored_frames < frames_buf.len() {
                frames_buf[stored_frames] = *mel;
                stored_frames += 1;
            }
        });
    }

    let mut text_inline = [0u8; VOICE_ASR_INLINE_TEXT_MAX];
    let mut text_len = 0u8;
    let mut status = STATUS_SUCCESS;

    if stored_frames > 0 {
        let mut raw_text = [0u8; VOICE_ASR_INLINE_TEXT_MAX];
        match platform.decode_whisper_mels(
            &state.asr_mel_frames[..stored_frames],
            do_flush,
            &mut raw_text,
        ) {
            Ok(decoded_len) => {
                let bounded = decoded_len.min(raw_text.len());
                let valid_len = utf8_prefix_len(&raw_text[..bounded], VOICE_ASR_INLINE_TEXT_MAX);
                text_inline[..valid_len].copy_from_slice(&raw_text[..valid_len]);
                text_len = valid_len as u8;
            }
            Err(err_status) => {
                status = err_status;
                emitted_frames = 0;
            }
        }
    }

    let resp = VoiceAsrResponse {
        status,
        mel_frames_emitted: emitted_frames as u32,
        vad_start_sample: vad_start as u32,
        vad_end_sample: vad_end as u32,
        sequence: req.sequence,
        text_len,
        flushed,
        reserved: 0,
        text_inline,
    };
    send_asr_reply(platform, sender_task_id, msg_type, &resp, tx_buf);
    resp
}

/// Handles `MSG_TYPE_VOICE_TTS` (`VoiceTtsRequest` -> `VoiceTtsResponse`)
/// with `VoiceService` (+ optional `AudioStream`) capability checks and
/// `KokoroStreamSynthesizer` overlap-add streaming.
pub fn handle_voice_tts_ipc<P: VoicePlatform>(
    state: &mut VoiceServiceState,
    platform: &mut P,
    sender_task_id: u64,
    payload: &[u8],
    tx_buf: &mut [u8],
) -> VoiceTtsResponse {
    if sender_task_id == 0 {
        let resp = empty_tts_response(STATUS_PERMISSION_DENIED, 0, 0);
        let _ = resp.to_bytes(tx_buf);
        return resp;
    }

    let Some(req) = VoiceTtsRequest::from_bytes(payload) else {
        let resp = empty_tts_response(STATUS_INVALID_ARGUMENTS, 0, 0);
        send_tts_reply(platform, sender_task_id, &resp, tx_buf);
        return resp;
    };

    let voice_authorized = platform.authorize_voice_service(sender_task_id, req.voice_cap_handle);
    let stream_authorized = if (req.flags & VOICE_FLAG_STREAM_TO_AC97) != 0 {
        platform.authorize_audio_stream(sender_task_id, req.audio_cap_handle)
    } else {
        false
    };

    if let Err(err_status) = validate_voice_tts_request(&req, voice_authorized, stream_authorized) {
        let resp = empty_tts_response(err_status, req.sample_rate_hz, req.sequence);
        send_tts_reply(platform, sender_task_id, &resp, tx_buf);
        return resp;
    }

    let op = match VoiceOp::from_u8(req.op) {
        Some(op) => op,
        None => {
            let resp = empty_tts_response(STATUS_INVALID_ARGUMENTS, req.sample_rate_hz, req.sequence);
            send_tts_reply(platform, sender_task_id, &resp, tx_buf);
            return resp;
        }
    };

    if op == VoiceOp::TtsSynthesize && req.frame_count == 0 && req.text_len == 0 {
        let resp = empty_tts_response(STATUS_INVALID_ARGUMENTS, req.sample_rate_hz, req.sequence);
        send_tts_reply(platform, sender_task_id, &resp, tx_buf);
        return resp;
    }

    // Fail closed if Kokoro TTS weights/runtime are not provisioned.
    if !platform.kokoro_provisioned() {
        state.tts_synthesizer.reset();
        let resp = empty_tts_response(STATUS_UNAVAILABLE, req.sample_rate_hz, req.sequence);
        send_tts_reply(platform, sender_task_id, &resp, tx_buf);
        return resp;
    }

    let stream_to_ac97 = (req.flags & VOICE_FLAG_STREAM_TO_AC97) != 0;
    let mut batch_len = 0usize;
    let mut total_samples_24k = 0usize;
    let mut playback_started = 0u8;
    let mut flushed = 0u8;

    let flush_batch = |batch_len: &mut usize,
                       playback_started: &mut u8,
                       state: &mut VoiceServiceState,
                       platform: &mut P|
     -> Result<(), u32> {
        if *batch_len == 0 {
            return Ok(());
        }
        let pcm_slice = &state.tts_pcm_24k[..*batch_len];
        platform.on_tts_pcm16_chunk(KOKORO_SAMPLE_RATE as u32, pcm_slice);
        if stream_to_ac97 {
            let written = platform.write_ac97_pcm16(
                req.audio_cap_handle,
                KOKORO_SAMPLE_RATE_HZ,
                pcm_slice,
                &mut state.tts_f32_24k,
                &mut state.tts_f32_48k,
                &mut state.tts_stereo_48k_bytes,
            )?;
            if written > 0 {
                *playback_started = 1;
            }
        }
        *batch_len = 0;
        Ok(())
    };

    if op == VoiceOp::TtsSynthesize {
        let max_frames = if req.frame_count > 0 {
            req.frame_count as usize
        } else {
            256
        };
        let text = req.text_str();
        for frame_idx in 0..max_frames {
            let mut mag = [0.0f32; KOKORO_ISTFT_FREQS];
            let mut phase = [0.0f32; KOKORO_ISTFT_FREQS];
            match platform.generate_kokoro_frame(text, frame_idx, max_frames, &mut mag, &mut phase)
            {
                Ok(true) => {
                    let mut hop_out = [0i16; KOKORO_ISTFT_HOP];
                    let n = state
                        .tts_synthesizer
                        .push_frame(&mag, &phase, &mut hop_out);
                    state.tts_pcm_24k[batch_len..batch_len + n].copy_from_slice(&hop_out[..n]);
                    batch_len += n;
                    total_samples_24k += n;

                    if batch_len + KOKORO_ISTFT_N_FFT > state.tts_pcm_24k.len() {
                        if let Err(err_status) = flush_batch(
                            &mut batch_len,
                            &mut playback_started,
                            state,
                            platform,
                        ) {
                            state.tts_synthesizer.reset();
                            let resp = empty_tts_response(
                                err_status,
                                req.sample_rate_hz,
                                req.sequence,
                            );
                            send_tts_reply(platform, sender_task_id, &resp, tx_buf);
                            return resp;
                        }
                    }
                }
                Ok(false) => break,
                Err(err_status) => {
                    state.tts_synthesizer.reset();
                    let resp = empty_tts_response(err_status, req.sample_rate_hz, req.sequence);
                    send_tts_reply(platform, sender_task_id, &resp, tx_buf);
                    return resp;
                }
            }
        }
    }

    if op == VoiceOp::TtsFlush || (req.flags & VOICE_FLAG_FLUSH) != 0 {
        let mut tail_out = [0i16; KOKORO_ISTFT_N_FFT - KOKORO_ISTFT_HOP];
        let tail_n = state.tts_synthesizer.flush(&mut tail_out);
        if tail_n > 0 {
            if batch_len + tail_n > state.tts_pcm_24k.len() {
                if let Err(err_status) =
                    flush_batch(&mut batch_len, &mut playback_started, state, platform)
                {
                    state.tts_synthesizer.reset();
                    let resp = empty_tts_response(err_status, req.sample_rate_hz, req.sequence);
                    send_tts_reply(platform, sender_task_id, &resp, tx_buf);
                    return resp;
                }
            }
            state.tts_pcm_24k[batch_len..batch_len + tail_n].copy_from_slice(&tail_out[..tail_n]);
            batch_len += tail_n;
            total_samples_24k += tail_n;
        }
        flushed = 1;
    }

    if let Err(err_status) = flush_batch(&mut batch_len, &mut playback_started, state, platform) {
        state.tts_synthesizer.reset();
        let resp = empty_tts_response(err_status, req.sample_rate_hz, req.sequence);
        send_tts_reply(platform, sender_task_id, &resp, tx_buf);
        return resp;
    }

    let reported_samples = if stream_to_ac97 && req.sample_rate_hz == AC97_NATIVE_SAMPLE_RATE_HZ {
        total_samples_24k.saturating_mul(2)
    } else {
        total_samples_24k
    };
    let reported_rate = if stream_to_ac97 && req.sample_rate_hz == AC97_NATIVE_SAMPLE_RATE_HZ {
        AC97_NATIVE_SAMPLE_RATE_HZ
    } else {
        KOKORO_SAMPLE_RATE_HZ
    };

    let resp = VoiceTtsResponse {
        status: STATUS_SUCCESS,
        pcm_samples_synthesized: reported_samples as u32,
        sample_rate_hz: reported_rate,
        sequence: req.sequence,
        flushed,
        playback_started,
        reserved: 0,
        pipe_id: NO_SHM_PIPE,
    };
    send_tts_reply(platform, sender_task_id, &resp, tx_buf);
    resp
}

/// Top-level IPC dispatcher for `voiced` (`ServiceId::Voice`, #15).
///
/// Returns `true` if `msg_type` was handled by the voice/audio subsystem.
pub fn handle_voice_ipc<P: VoicePlatform>(
    state: &mut VoiceServiceState,
    platform: &mut P,
    sender_task_id: u64,
    msg_type: u32,
    payload: &[u8],
    tx_buf: &mut [u8],
) -> bool {
    match msg_type {
        MSG_TYPE_AUDIO_CAPTURE => {
            let _ = handle_audio_capture_ipc(state, platform, sender_task_id, payload, tx_buf);
            true
        }
        MSG_TYPE_VOICE_ASR | MSG_TYPE_VOICE_VAD => {
            let _ =
                handle_voice_asr_ipc(state, platform, sender_task_id, msg_type, payload, tx_buf);
            true
        }
        MSG_TYPE_VOICE_TTS => {
            let _ = handle_voice_tts_ipc(state, platform, sender_task_id, payload, tx_buf);
            true
        }
        MSG_TYPE_AUDIO_PLAYBACK => {
            if sender_task_id != 0 && tx_buf.len() >= 4 {
                tx_buf[..4].copy_from_slice(&STATUS_UNSUPPORTED.to_le_bytes());
                let _ = platform.send_ipc(sender_task_id, MSG_TYPE_AUDIO_PLAYBACK, &tx_buf[..4]);
            }
            true
        }
        _ => false,
    }
}

/// Registered voice/speech service entrypoint (`voiced`, Service #15).
///
/// Enforces explicit `CapHandle` verification via `interos_std::audio`, runs
/// zero-allocation `WhisperFrameStreamer` and `KokoroStreamSynthesizer` loops,
/// and reports `STATUS_UNAVAILABLE` whenever hardware or weights are absent.
pub fn run_voice() -> ! {
    let _ = std::log("[voiced] userspace voice & audio service online.");
    crate::set_liveness_service_id(SERVICE_VOICE);

    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();

    let mut state = VoiceServiceState::new();
    let mut platform = KernelVoicePlatform;
    let mut rx_buf = [0u8; 256];
    let mut tx_buf = [0u8; 256];

    loop {
        let _ = std::service_heartbeat(SERVICE_VOICE);
        if ipc_slot.is_some() {
            while let Ok((sender_task_id, msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                if sender_task_id == 0 {
                    continue;
                }
                if !handle_voice_ipc(
                    &mut state,
                    &mut platform,
                    sender_task_id,
                    msg_type,
                    &rx_buf[..len],
                    &mut tx_buf,
                ) && tx_buf.len() >= 4
                {
                    tx_buf[..4].copy_from_slice(&STATUS_ERROR.to_le_bytes());
                    let _ = std::ipc_send(sender_task_id, msg_type, &tx_buf[..4]);
                }
            }
        }
        if has_epoll {
            let _ = std::event_poll(std::EVENT_IPC_MSG | std::EVENT_TIMER_TICK, 50);
        } else {
            std::yield_now();
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std as host_std;
    use super::*;
    use crate::inference::f32_sin;
    use crate::inference::speech::KOKORO_ISTFT_FREQS;
    use std::audio::{
        VOICE_TTS_INLINE_TEXT_MAX,
    };

    struct SentMessage {
        target: u64,
        msg_type: u32,
        payload: alloc::vec::Vec<u8>,
    }

    struct MockVoicePlatform {
        authorized_voice: Option<(u64, u64)>,
        authorized_capture: Option<(u64, u64)>,
        authorized_stream: Option<(u64, u64)>,
        capture_device_present: bool,
        whisper_ready: bool,
        kokoro_ready: bool,
        ac97_device_present: bool,
        capture_pcm_source: alloc::vec::Vec<i16>,
        capture_cursor: usize,
        asr_pcm_source: alloc::vec::Vec<i16>,
        asr_cursor: usize,
        decoded_transcript: &'static [u8],
        mel_frames_seen: usize,
        /// How many times `decode_whisper_mels` was entered.
        decode_calls: usize,
        /// The `mel_frames.len()` of every decode entry, in order -- lets a
        /// test pin that each decode saw exactly one IPC call's frames.
        decode_batches: alloc::vec::Vec<usize>,
        /// The largest single decode batch seen.
        max_decode_batch: usize,
        /// The `flushed` argument of the most recent decode entry.
        last_decode_flushed: Option<bool>,
        synthesized_pcm_24k: alloc::vec::Vec<i16>,
        ac97_bytes_written: usize,
        sent: alloc::vec::Vec<SentMessage>,
    }

    impl MockVoicePlatform {
        fn new() -> Self {
            Self {
                authorized_voice: None,
                authorized_capture: None,
                authorized_stream: None,
                capture_device_present: false,
                whisper_ready: false,
                kokoro_ready: false,
                ac97_device_present: false,
                capture_pcm_source: alloc::vec::Vec::new(),
                capture_cursor: 0,
                asr_pcm_source: alloc::vec::Vec::new(),
                asr_cursor: 0,
                decoded_transcript: b"",
                mel_frames_seen: 0,
                decode_calls: 0,
                decode_batches: alloc::vec::Vec::new(),
                max_decode_batch: 0,
                last_decode_flushed: None,
                synthesized_pcm_24k: alloc::vec::Vec::new(),
                ac97_bytes_written: 0,
                sent: alloc::vec::Vec::new(),
            }
        }
    }

    impl VoicePlatform for MockVoicePlatform {
        fn authorize_voice_service(&self, sender_task_id: u64, cap_handle: u64) -> bool {
            cap_handle != 0 && self.authorized_voice == Some((sender_task_id, cap_handle))
        }

        fn authorize_audio_capture(&self, sender_task_id: u64, cap_handle: u64) -> bool {
            cap_handle != 0 && self.authorized_capture == Some((sender_task_id, cap_handle))
        }

        fn authorize_audio_stream(&self, sender_task_id: u64, cap_handle: u64) -> bool {
            cap_handle != 0 && self.authorized_stream == Some((sender_task_id, cap_handle))
        }

        fn send_ipc(
            &mut self,
            target_task_id: u64,
            msg_type: u32,
            payload: &[u8],
        ) -> Result<(), i64> {
            self.sent.push(SentMessage {
                target: target_task_id,
                msg_type,
                payload: payload.to_vec(),
            });
            Ok(())
        }

        fn capture_available(&self) -> bool {
            self.capture_device_present
        }

        fn start_capture(
            &mut self,
            _cap_handle: u64,
            _sample_rate_hz: u32,
            _channels: u8,
        ) -> Result<(), u32> {
            if self.capture_device_present {
                self.capture_cursor = 0;
                Ok(())
            } else {
                Err(STATUS_UNAVAILABLE)
            }
        }

        fn stop_capture(&mut self, _cap_handle: u64) -> Result<(), u32> {
            if self.capture_device_present {
                Ok(())
            } else {
                Err(STATUS_UNAVAILABLE)
            }
        }

        fn read_capture_pcm16(
            &mut self,
            _cap_handle: u64,
            _sample_rate_hz: u32,
            _channels: u8,
            out_pcm16: &mut [i16],
        ) -> Result<usize, u32> {
            if !self.capture_device_present {
                return Err(STATUS_UNAVAILABLE);
            }
            let avail = self.capture_pcm_source.len().saturating_sub(self.capture_cursor);
            let n = avail.min(out_pcm16.len());
            out_pcm16[..n]
                .copy_from_slice(&self.capture_pcm_source[self.capture_cursor..self.capture_cursor + n]);
            self.capture_cursor += n;
            Ok(n)
        }

        fn whisper_provisioned(&self) -> bool {
            self.whisper_ready
        }

        fn read_asr_input_pcm16(
            &mut self,
            req: &VoiceAsrRequest,
            out_pcm16: &mut [i16],
        ) -> Result<usize, u32> {
            if (req.flags & VOICE_FLAG_CAPTURE_MIC) != 0 {
                return self.read_capture_pcm16(
                    req.capture_cap_handle,
                    req.sample_rate_hz,
                    1,
                    out_pcm16,
                );
            }
            if self.asr_pcm_source.is_empty() {
                return Err(STATUS_UNAVAILABLE);
            }
            let avail = self.asr_pcm_source.len().saturating_sub(self.asr_cursor);
            let n = avail.min(out_pcm16.len());
            out_pcm16[..n]
                .copy_from_slice(&self.asr_pcm_source[self.asr_cursor..self.asr_cursor + n]);
            self.asr_cursor += n;
            Ok(n)
        }

        fn decode_whisper_mels(
            &mut self,
            mel_frames: &[[f32; WHISPER_N_MELS]],
            flushed: bool,
            text_out: &mut [u8],
        ) -> Result<usize, u32> {
            if !self.whisper_ready {
                return Err(STATUS_UNAVAILABLE);
            }
            self.decode_calls += 1;
            self.decode_batches.push(mel_frames.len());
            self.max_decode_batch = self.max_decode_batch.max(mel_frames.len());
            self.last_decode_flushed = Some(flushed);
            self.mel_frames_seen += mel_frames.len();
            let n = self.decoded_transcript.len().min(text_out.len());
            text_out[..n].copy_from_slice(&self.decoded_transcript[..n]);
            Ok(n)
        }

        fn kokoro_provisioned(&self) -> bool {
            self.kokoro_ready
        }

        fn generate_kokoro_frame(
            &mut self,
            _text: &str,
            frame_idx: usize,
            total_frames: usize,
            mag_out: &mut [f32; KOKORO_ISTFT_FREQS],
            phase_out: &mut [f32; KOKORO_ISTFT_FREQS],
        ) -> Result<bool, u32> {
            if !self.kokoro_ready {
                return Err(STATUS_UNAVAILABLE);
            }
            if frame_idx >= total_frames {
                return Ok(false);
            }
            mag_out.fill(0.0);
            phase_out.fill(0.0);
            mag_out[2] = 2.5;
            phase_out[2] = (frame_idx as f32) * core::f32::consts::PI;
            Ok(true)
        }

        fn write_ac97_pcm16(
            &mut self,
            _audio_cap_handle: u64,
            sample_rate_hz: u32,
            pcm16_mono: &[i16],
            f32_src_scratch: &mut [f32],
            f32_48k_scratch: &mut [f32],
            stereo_48k_bytes: &mut [u8],
        ) -> Result<usize, u32> {
            if !self.ac97_device_present {
                return Err(STATUS_UNAVAILABLE);
            }
            let bytes = encode_mono_pcm16_to_48k_stereo_bytes(
                sample_rate_hz,
                pcm16_mono,
                f32_src_scratch,
                f32_48k_scratch,
                stereo_48k_bytes,
            );
            self.ac97_bytes_written += bytes;
            Ok(bytes)
        }

        fn on_tts_pcm16_chunk(&mut self, _sample_rate_hz: u32, pcm16: &[i16]) {
            self.synthesized_pcm_24k.extend_from_slice(pcm16);
        }
    }

    fn voiced_16khz_pcm(samples: usize) -> alloc::vec::Vec<i16> {
        let mut out = alloc::vec![0i16; samples];
        for (i, slot) in out.iter_mut().enumerate() {
            let s = f32_sin(2.0 * core::f32::consts::PI * 1000.0 * (i as f32) / 16_000.0);
            *slot = (s * 16384.0) as i16;
        }
        out
    }

    #[test]
    fn authorized_audio_capture_and_voice_asr_tts_roundtrip() {
        let sender = 42u64;
        let voice_cap = 0x0001_0000_0010u64;
        let capture_cap = 0x0001_0000_0020u64;
        let stream_cap = 0x0001_0000_0030u64;

        let mut state = VoiceServiceState::new();
        let mut platform = MockVoicePlatform::new();
        platform.authorized_voice = Some((sender, voice_cap));
        platform.authorized_capture = Some((sender, capture_cap));
        platform.authorized_stream = Some((sender, stream_cap));
        platform.capture_device_present = true;
        platform.whisper_ready = true;
        platform.kokoro_ready = true;
        platform.ac97_device_present = true;
        platform.capture_pcm_source = voiced_16khz_pcm(800);
        platform.decoded_transcript = b"open settings";

        let mut tx_buf = [0u8; 256];

        // 1. Authorized AudioCapture Start -> ReadFrame -> Stop
        let cap_start = AudioCaptureRequest {
            cap_handle: capture_cap,
            op: AudioCaptureOp::Start as u8,
            channels: 1,
            bits_per_sample: 16,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            frame_samples: 20,
            sequence: 1,
        };
        let mut cap_wire = [0u8; AudioCaptureRequest::WIRE_LEN];
        assert_eq!(cap_start.to_bytes(&mut cap_wire), AudioCaptureRequest::WIRE_LEN);
        assert!(handle_voice_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_AUDIO_CAPTURE,
            &cap_wire,
            &mut tx_buf
        ));
        let start_msg = platform.sent.last().unwrap();
        assert_eq!(start_msg.target, sender);
        assert_eq!(start_msg.msg_type, MSG_TYPE_AUDIO_CAPTURE);
        let start_reply = AudioCaptureResponse::from_bytes(&start_msg.payload).unwrap();
        assert_eq!(start_reply.status, STATUS_SUCCESS);
        assert!(state.capture_active);

        let cap_read = AudioCaptureRequest {
            op: AudioCaptureOp::ReadFrame as u8,
            frame_samples: 200,
            sequence: 2,
            ..cap_start
        };
        cap_read.to_bytes(&mut cap_wire);
        assert!(handle_voice_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_AUDIO_CAPTURE,
            &cap_wire,
            &mut tx_buf
        ));
        let read_msg = platform.sent.last().unwrap();
        assert_eq!(read_msg.target, sender);
        assert_eq!(read_msg.msg_type, MSG_TYPE_AUDIO_CAPTURE);
        let read_reply = AudioCaptureResponse::from_bytes(&read_msg.payload).unwrap();
        assert_eq!(read_reply.status, STATUS_SUCCESS);
        assert_eq!(read_reply.samples_captured, 200);
        assert_eq!(read_reply.vad_active, 1);
        assert_eq!(read_reply.inline_pcm16_bytes as usize, AUDIO_CAPTURE_INLINE_MAX_BYTES);

        // 2. Authorized VoiceASR streaming (chunk 1 buffers <400 samples, chunk 2 + flush emits mel frames)
        let asr_stream = VoiceAsrRequest {
            voice_cap_handle: voice_cap,
            capture_cap_handle: capture_cap,
            op: VoiceOp::AsrStream as u8,
            flags: VOICE_FLAG_CAPTURE_MIC | VOICE_FLAG_VAD_REQUIRED,
            reserved: 0,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            sample_count: 240,
            sequence: 10,
            pipe_id: NO_SHM_PIPE,
        };
        let mut asr_wire = [0u8; VoiceAsrRequest::WIRE_LEN];
        asr_stream.to_bytes(&mut asr_wire);
        assert!(handle_voice_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_VOICE_ASR,
            &asr_wire,
            &mut tx_buf
        ));
        let asr_msg_1 = platform.sent.last().unwrap();
        assert_eq!(asr_msg_1.target, sender);
        assert_eq!(asr_msg_1.msg_type, MSG_TYPE_VOICE_ASR);
        let asr_r1 = VoiceAsrResponse::from_bytes(&asr_msg_1.payload).unwrap();
        assert_eq!(asr_r1.status, STATUS_SUCCESS);
        assert_eq!(asr_r1.mel_frames_emitted, 0);
        assert!(asr_r1.vad_end_sample > asr_r1.vad_start_sample);

        let asr_flush = VoiceAsrRequest {
            op: VoiceOp::AsrFlush as u8,
            flags: VOICE_FLAG_CAPTURE_MIC | VOICE_FLAG_VAD_REQUIRED | VOICE_FLAG_FLUSH,
            sample_count: 360,
            sequence: 11,
            ..asr_stream
        };
        asr_flush.to_bytes(&mut asr_wire);
        assert!(handle_voice_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_VOICE_ASR,
            &asr_wire,
            &mut tx_buf
        ));
        let asr_r2 = VoiceAsrResponse::from_bytes(&platform.sent.last().unwrap().payload).unwrap();
        assert_eq!(asr_r2.status, STATUS_SUCCESS);
        assert_eq!(asr_r2.flushed, 1);
        assert!(asr_r2.mel_frames_emitted >= 2);
        assert_eq!(asr_r2.text_str(), "open settings");
        assert!(platform.mel_frames_seen >= 2);

        // 3. Authorized VoiceVAD probe
        let vad_req = VoiceAsrRequest {
            op: VoiceOp::VadProbe as u8,
            flags: VOICE_FLAG_CAPTURE_MIC,
            sample_count: 160,
            sequence: 12,
            ..asr_stream
        };
        platform.capture_cursor = 0;
        vad_req.to_bytes(&mut asr_wire);
        assert!(handle_voice_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_VOICE_VAD,
            &asr_wire,
            &mut tx_buf
        ));
        let vad_msg = platform.sent.last().unwrap();
        assert_eq!(vad_msg.target, sender);
        assert_eq!(vad_msg.msg_type, MSG_TYPE_VOICE_VAD);
        let vad_resp = VoiceAsrResponse::from_bytes(&vad_msg.payload).unwrap();
        assert_eq!(vad_resp.status, STATUS_SUCCESS);
        assert_eq!(vad_resp.mel_frames_emitted, 0);
        assert!(vad_resp.vad_end_sample >= 160);

        // 4. Authorized VoiceTTS streaming with KokoroStreamSynthesizer + AC'97 48 kHz stereo output
        let mut tts_req = VoiceTtsRequest {
            voice_cap_handle: voice_cap,
            audio_cap_handle: stream_cap,
            op: VoiceOp::TtsSynthesize as u8,
            flags: VOICE_FLAG_STREAM_TO_AC97 | VOICE_FLAG_FLUSH,
            text_len: 5,
            reserved: 0,
            sample_rate_hz: KOKORO_SAMPLE_RATE_HZ,
            frame_count: 6,
            sequence: 20,
            text_inline: [0u8; VOICE_TTS_INLINE_TEXT_MAX],
        };
        tts_req.text_inline[..5].copy_from_slice(b"hello");
        let mut tts_wire = [0u8; VoiceTtsRequest::WIRE_LEN];
        tts_req.to_bytes(&mut tts_wire);
        assert!(handle_voice_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_VOICE_TTS,
            &tts_wire,
            &mut tx_buf
        ));
        let tts_msg = platform.sent.last().unwrap();
        assert_eq!(tts_msg.target, sender);
        assert_eq!(tts_msg.msg_type, MSG_TYPE_VOICE_TTS);
        let tts_resp = VoiceTtsResponse::from_bytes(&tts_msg.payload).unwrap();
        assert_eq!(tts_resp.status, STATUS_SUCCESS);
        assert_eq!(tts_resp.sample_rate_hz, KOKORO_SAMPLE_RATE_HZ);
        assert_eq!(tts_resp.pcm_samples_synthesized, 45);
        assert_eq!(tts_resp.flushed, 1);
        assert_eq!(tts_resp.playback_started, 1);
        assert_eq!(platform.synthesized_pcm_24k.len(), 45);
        assert!(platform.synthesized_pcm_24k.iter().any(|&s| s.abs() > 1000));
        // 45 samples at 24 kHz -> 90 stereo frames at 48 kHz -> 360 bytes.
        assert_eq!(platform.ac97_bytes_written, 360);
    }

    #[test]
    fn asr_stream_stores_at_most_one_window_per_call_and_flush_flag_reaches_the_platform() {
        // WHAT this pins, honestly: (1) the decoder only ever sees ONE IPC
        // call's mel frames -- consecutive calls are independent fragments,
        // and no decode batch exceeds ASR_MEL_FRAMES_MAX; (2) the collection
        // closure's silent-drop guard for frames past the window is latent
        // today, because a call pushes at most ASR_PCM_SCRATCH_MAX = 640
        // samples, which the streamer turns into at most 4 frames plus at
        // most 1 flush frame -- so every call's emitted count equals its
        // stored count and nothing is dropped yet; the guard becomes live the
        // moment either bound grows, and the response's mel_frames_emitted
        // would then start counting frames the decoder never saw; (3) the
        // wire's flush intent (VoiceOp::AsrFlush / VOICE_FLAG_FLUSH) arrives
        // at the platform's decode entry as `flushed` -- the voice.rs half of
        // the plumbing whose far end (the VFS entry dropping `_flushed`, and
        // the fail-closed answer being identical for flushed true/false) is
        // pinned in whisper.rs's
        // `whisper_fails_closed_until_full_graph_implemented`. What a flush
        // should MEAN is an open maintainer decision, recorded in
        // `docs/SPEECH_RECOGNITION.md` gap 7 -- not implemented here.
        let sender = 42u64;
        let voice_cap = 0x0001_0000_0010u64;

        let mut state = VoiceServiceState::new();
        let mut platform = MockVoicePlatform::new();
        platform.authorized_voice = Some((sender, voice_cap));
        platform.whisper_ready = true;
        platform.decoded_transcript = b"frag";
        // Five calls' worth of 1 kHz speech-like PCM at the per-call cap.
        platform.asr_pcm_source = voiced_16khz_pcm(5 * ASR_PCM_SCRATCH_MAX);

        let mut req = VoiceAsrRequest {
            voice_cap_handle: voice_cap,
            capture_cap_handle: 0,
            op: VoiceOp::AsrStream as u8,
            // No VAD flag: the VAD span is computed but not used to slice, so
            // every normalized sample of the call is pushed -- the frame
            // counts below are exact and deterministic.
            flags: 0,
            reserved: 0,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            sample_count: ASR_PCM_SCRATCH_MAX as u32,
            sequence: 1,
            pipe_id: NO_SHM_PIPE,
        };
        let mut wire = [0u8; VoiceAsrRequest::WIRE_LEN];
        let mut tx_buf = [0u8; 256];

        // WHY [2, 4, 4, 4, 4, 1]: the streamer's ring is 400 samples with a
        // 160-sample hop, so the first 640-sample call from empty emits 2
        // frames and leaves 320 buffered; every later 640-sample call emits 4
        // and re-buffers 320; the flush call zero-pads the 320-sample tail and
        // emits exactly 1. Aggregate 19 frames -- more than one 8-frame
        // window -- while no single call ever exceeds 4.
        let expected_batches = [2usize, 4, 4, 4, 4, 1];
        let mut total_emitted = 0usize;

        for (idx, &expected) in expected_batches.iter().enumerate() {
            let flushing = idx == expected_batches.len() - 1;
            req.op = if flushing { VoiceOp::AsrFlush as u8 } else { VoiceOp::AsrStream as u8 };
            req.flags = if flushing { VOICE_FLAG_FLUSH } else { 0 };
            req.sample_count = if flushing { 0 } else { ASR_PCM_SCRATCH_MAX as u32 };
            req.sequence = (idx + 1) as u32;
            req.to_bytes(&mut wire);
            let resp = handle_voice_asr_ipc(
                &mut state,
                &mut platform,
                sender,
                MSG_TYPE_VOICE_ASR,
                &wire,
                &mut tx_buf,
            );
            assert_eq!(resp.status, STATUS_SUCCESS);
            assert_eq!(resp.sequence, req.sequence);
            assert_eq!(resp.text_len, 4, "the mock transcript is copied per call");
            assert_eq!(resp.text_str(), "frag");
            assert_eq!(
                resp.flushed,
                u8::from(flushing),
                "the response echoes the wire's flush intent"
            );
            assert_eq!(
                resp.mel_frames_emitted as usize, expected,
                "call {idx} emits exactly its streamer's frames"
            );
            total_emitted += resp.mel_frames_emitted as usize;

            if flushing {
                // The flush intent reached the platform's decode entry.
                assert_eq!(platform.last_decode_flushed, Some(true));
            } else {
                assert_eq!(platform.last_decode_flushed, Some(false));
            }
        }

        // Aggregate frames exceed one bounded window ...
        assert!(total_emitted > ASR_MEL_FRAMES_MAX);
        // ... yet the decoder saw exactly one call's frames per entry, never
        // more than the window, and nothing was accumulated across calls.
        assert_eq!(platform.decode_batches, expected_batches);
        assert!(platform.max_decode_batch <= ASR_MEL_FRAMES_MAX);
        assert_eq!(platform.decode_calls, expected_batches.len());
        // Today emitted == stored on every call (the drop guard is latent):
        // the response counter and the decoder's input agree frame for frame.
        assert_eq!(platform.mel_frames_seen, total_emitted);
    }

    #[test]
    fn unauthorized_sender_and_missing_capabilities_fail_closed() {
        let authorized_sender = 42u64;
        let rogue_sender = 99u64;
        let voice_cap = 0x0001_0000_0010u64;
        let capture_cap = 0x0001_0000_0020u64;
        let stream_cap = 0x0001_0000_0030u64;

        let mut state = VoiceServiceState::new();
        let mut platform = MockVoicePlatform::new();
        platform.authorized_voice = Some((authorized_sender, voice_cap));
        platform.authorized_capture = Some((authorized_sender, capture_cap));
        platform.authorized_stream = Some((authorized_sender, stream_cap));
        platform.capture_device_present = true;
        platform.whisper_ready = true;
        platform.kokoro_ready = true;
        platform.ac97_device_present = true;
        platform.capture_pcm_source = voiced_16khz_pcm(640);
        platform.decoded_transcript = b"should never leak";

        let mut tx_buf = [0u8; 256];

        // Anonymous sender (task_id = 0) rejected without sending IPC reply.
        let cap_req = AudioCaptureRequest {
            cap_handle: capture_cap,
            op: AudioCaptureOp::ReadFrame as u8,
            channels: 1,
            bits_per_sample: 16,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            frame_samples: 160,
            sequence: 1,
        };
        let mut cap_wire = [0u8; AudioCaptureRequest::WIRE_LEN];
        cap_req.to_bytes(&mut cap_wire);
        let anon_resp = handle_audio_capture_ipc(&mut state, &mut platform, 0, &cap_wire, &mut tx_buf);
        assert_eq!(anon_resp.status, STATUS_PERMISSION_DENIED);
        assert!(platform.sent.is_empty());

        // Rogue sender attempting AudioCapture with forged handle.
        let rogue_cap = handle_audio_capture_ipc(
            &mut state,
            &mut platform,
            rogue_sender,
            &cap_wire,
            &mut tx_buf,
        );
        assert_eq!(rogue_cap.status, STATUS_PERMISSION_DENIED);
        assert_eq!(rogue_cap.samples_captured, 0);

        // Authorized VoiceService caller attempting mic ASR without AudioCapture grant.
        let asr_missing_cap = VoiceAsrRequest {
            voice_cap_handle: voice_cap,
            capture_cap_handle: 0xDEAD_BEEF,
            op: VoiceOp::AsrStream as u8,
            flags: VOICE_FLAG_CAPTURE_MIC | VOICE_FLAG_FLUSH,
            reserved: 0,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            sample_count: 400,
            sequence: 2,
            pipe_id: NO_SHM_PIPE,
        };
        let mut asr_wire = [0u8; VoiceAsrRequest::WIRE_LEN];
        asr_missing_cap.to_bytes(&mut asr_wire);
        let asr_denied = handle_voice_asr_ipc(
            &mut state,
            &mut platform,
            authorized_sender,
            MSG_TYPE_VOICE_ASR,
            &asr_wire,
            &mut tx_buf,
        );
        assert_eq!(asr_denied.status, STATUS_PERMISSION_DENIED);
        assert_eq!(asr_denied.text_len, 0);
        assert_eq!(platform.mel_frames_seen, 0);

        // Authorized VoiceService caller attempting AC'97 TTS playback without AudioStream grant.
        let mut tts_missing_stream = VoiceTtsRequest {
            voice_cap_handle: voice_cap,
            audio_cap_handle: 0xBAD_CA9,
            op: VoiceOp::TtsSynthesize as u8,
            flags: VOICE_FLAG_STREAM_TO_AC97 | VOICE_FLAG_FLUSH,
            text_len: 2,
            reserved: 0,
            sample_rate_hz: KOKORO_SAMPLE_RATE_HZ,
            frame_count: 4,
            sequence: 3,
            text_inline: [0u8; VOICE_TTS_INLINE_TEXT_MAX],
        };
        tts_missing_stream.text_inline[..2].copy_from_slice(b"hi");
        let mut tts_wire = [0u8; VoiceTtsRequest::WIRE_LEN];
        tts_missing_stream.to_bytes(&mut tts_wire);
        let tts_denied = handle_voice_tts_ipc(
            &mut state,
            &mut platform,
            authorized_sender,
            &tts_wire,
            &mut tx_buf,
        );
        assert_eq!(tts_denied.status, STATUS_PERMISSION_DENIED);
        assert_eq!(tts_denied.playback_started, 0);
        assert_eq!(platform.ac97_bytes_written, 0);
    }

    #[test]
    fn malformed_payloads_and_unprovisioned_models_or_devices_fail_closed() {
        let sender = 42u64;
        let voice_cap = 0x0001_0000_0010u64;
        let capture_cap = 0x0001_0000_0020u64;
        let stream_cap = 0x0001_0000_0030u64;

        let mut state = VoiceServiceState::new();
        let mut platform = MockVoicePlatform::new();
        platform.authorized_voice = Some((sender, voice_cap));
        platform.authorized_capture = Some((sender, capture_cap));
        platform.authorized_stream = Some((sender, stream_cap));
        // Hardware & models deliberately unprovisioned (Platform Truth Contract).
        let mut tx_buf = [0u8; 256];

        // 1. Truncated / malformed wire payloads return STATUS_INVALID_ARGUMENTS.
        let bad_cap = handle_audio_capture_ipc(&mut state, &mut platform, sender, &[1, 2, 3], &mut tx_buf);
        assert_eq!(bad_cap.status, STATUS_INVALID_ARGUMENTS);

        let bad_asr = handle_voice_asr_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_VOICE_ASR,
            &[0u8; 12],
            &mut tx_buf,
        );
        assert_eq!(bad_asr.status, STATUS_INVALID_ARGUMENTS);

        let bad_tts = handle_voice_tts_ipc(&mut state, &mut platform, sender, &[0u8; 20], &mut tx_buf);
        assert_eq!(bad_tts.status, STATUS_INVALID_ARGUMENTS);

        // Sending AsrStream over MSG_TYPE_VOICE_VAD is rejected as invalid arguments.
        let asr_on_vad = VoiceAsrRequest {
            voice_cap_handle: voice_cap,
            capture_cap_handle: 0,
            op: VoiceOp::AsrStream as u8,
            flags: 0,
            reserved: 0,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            sample_count: 400,
            sequence: 1,
            pipe_id: NO_SHM_PIPE,
        };
        let mut asr_wire = [0u8; VoiceAsrRequest::WIRE_LEN];
        asr_on_vad.to_bytes(&mut asr_wire);
        let vad_mismatch = handle_voice_asr_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_VOICE_VAD,
            &asr_wire,
            &mut tx_buf,
        );
        assert_eq!(vad_mismatch.status, STATUS_INVALID_ARGUMENTS);

        // 2. Unprovisioned capture hardware returns STATUS_UNAVAILABLE with zero samples.
        let cap_read = AudioCaptureRequest {
            cap_handle: capture_cap,
            op: AudioCaptureOp::ReadFrame as u8,
            channels: 1,
            bits_per_sample: 16,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            frame_samples: 160,
            sequence: 2,
        };
        let mut cap_wire = [0u8; AudioCaptureRequest::WIRE_LEN];
        cap_read.to_bytes(&mut cap_wire);
        let cap_unavail =
            handle_audio_capture_ipc(&mut state, &mut platform, sender, &cap_wire, &mut tx_buf);
        assert_eq!(cap_unavail.status, STATUS_UNAVAILABLE);
        assert_eq!(cap_unavail.samples_captured, 0);
        assert_eq!(cap_unavail.inline_pcm16_bytes, 0);

        // 3. Unprovisioned Whisper model returns STATUS_UNAVAILABLE with empty transcript.
        let asr_unavail_req = VoiceAsrRequest {
            flags: VOICE_FLAG_FLUSH,
            sequence: 3,
            ..asr_on_vad
        };
        asr_unavail_req.to_bytes(&mut asr_wire);
        let asr_unavail = handle_voice_asr_ipc(
            &mut state,
            &mut platform,
            sender,
            MSG_TYPE_VOICE_ASR,
            &asr_wire,
            &mut tx_buf,
        );
        assert_eq!(asr_unavail.status, STATUS_UNAVAILABLE);
        assert_eq!(asr_unavail.mel_frames_emitted, 0);
        assert_eq!(asr_unavail.text_len, 0);

        // 4. Unprovisioned Kokoro model returns STATUS_UNAVAILABLE with zero PCM samples.
        let mut tts_req = VoiceTtsRequest {
            voice_cap_handle: voice_cap,
            audio_cap_handle: stream_cap,
            op: VoiceOp::TtsSynthesize as u8,
            flags: VOICE_FLAG_STREAM_TO_AC97 | VOICE_FLAG_FLUSH,
            text_len: 4,
            reserved: 0,
            sample_rate_hz: KOKORO_SAMPLE_RATE_HZ,
            frame_count: 6,
            sequence: 4,
            text_inline: [0u8; VOICE_TTS_INLINE_TEXT_MAX],
        };
        tts_req.text_inline[..4].copy_from_slice(b"test");
        let mut tts_wire = [0u8; VoiceTtsRequest::WIRE_LEN];
        tts_req.to_bytes(&mut tts_wire);
        let tts_unavail =
            handle_voice_tts_ipc(&mut state, &mut platform, sender, &tts_wire, &mut tx_buf);
        assert_eq!(tts_unavail.status, STATUS_UNAVAILABLE);
        assert_eq!(tts_unavail.pcm_samples_synthesized, 0);
        assert_eq!(tts_unavail.playback_started, 0);
        assert!(platform.synthesized_pcm_24k.is_empty());

        // 5. Real KernelVoicePlatform fails closed on host without executing syscalls.
        let mut kernel_plat = KernelVoicePlatform;
        assert!(!kernel_plat.capture_available());
        assert_eq!(
            kernel_plat.start_capture(0, WHISPER_SAMPLE_RATE_HZ, 1),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(
            kernel_plat.start_capture(capture_cap, WHISPER_SAMPLE_RATE_HZ, 1),
            Err(STATUS_UNAVAILABLE)
        );
        let mut host_pcm = [0x5555i16; 16];
        assert_eq!(
            kernel_plat.read_capture_pcm16(0, WHISPER_SAMPLE_RATE_HZ, 1, &mut host_pcm),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(
            kernel_plat.read_capture_pcm16(capture_cap, WHISPER_SAMPLE_RATE_HZ, 1, &mut host_pcm),
            Err(STATUS_UNAVAILABLE)
        );
        assert!(host_pcm.iter().all(|&s| s == 0x5555));
        assert_eq!(kernel_plat.stop_capture(0), Err(STATUS_PERMISSION_DENIED));
        assert_eq!(kernel_plat.stop_capture(capture_cap), Err(STATUS_UNAVAILABLE));

        let kernel_asr = handle_voice_asr_ipc(
            &mut state,
            &mut kernel_plat,
            sender,
            MSG_TYPE_VOICE_ASR,
            &asr_wire,
            &mut tx_buf,
        );
        assert_eq!(kernel_asr.status, STATUS_PERMISSION_DENIED);
    }

    struct FakeKernelCaptureOps {
        handle_result: Result<u64, u32>,
        device_present: bool,
        stream_open: bool,
        status_override_err: Option<u32>,
        open_override_err: Option<u32>,
        read_override_err: Option<u32>,
        close_override_err: Option<u32>,
        dma_48k_stereo: alloc::vec::Vec<u8>,
        dma_cursor: usize,
        open_calls: usize,
        read_calls: usize,
        close_calls: usize,
    }

    impl FakeKernelCaptureOps {
        fn new(service_handle: u64) -> Self {
            Self {
                handle_result: Ok(service_handle),
                device_present: false,
                stream_open: false,
                status_override_err: None,
                open_override_err: None,
                read_override_err: None,
                close_override_err: None,
                dma_48k_stereo: alloc::vec::Vec::new(),
                dma_cursor: 0,
                open_calls: 0,
                read_calls: 0,
                close_calls: 0,
            }
        }

        fn push_48k_stereo_frames(&mut self, frames: &[(i16, i16)]) {
            for &(l, r) in frames {
                self.dma_48k_stereo.extend_from_slice(&l.to_le_bytes());
                self.dma_48k_stereo.extend_from_slice(&r.to_le_bytes());
            }
        }
    }

    impl KernelCaptureOps for FakeKernelCaptureOps {
        fn resolve_handle(&self) -> Result<u64, u32> {
            self.handle_result
        }

        fn status(&self, service_cap_handle: u64) -> Result<std::AudioCaptureStatus, u32> {
            if service_cap_handle == 0 {
                return Err(STATUS_PERMISSION_DENIED);
            }
            if let Some(err) = self.status_override_err {
                return Err(err);
            }
            if !self.device_present {
                return Err(STATUS_UNAVAILABLE);
            }
            let queued = self.dma_48k_stereo.len().saturating_sub(self.dma_cursor) / 4;
            Ok(std::AudioCaptureStatus {
                device_present: self.device_present,
                device_running: self.stream_open,
                stream_open: self.stream_open,
                frames_captured: (self.dma_48k_stereo.len() / 4) as u64,
                frames_read: (self.dma_cursor / 4) as u64,
                queued_frames: queued as u64,
                overruns: 0,
                capacity_frames: 16_384,
                sample_rate: AC97_NATIVE_SAMPLE_RATE_HZ,
            })
        }

        fn open(&mut self, service_cap_handle: u64) -> Result<u32, u32> {
            self.open_calls += 1;
            if service_cap_handle == 0 {
                return Err(STATUS_PERMISSION_DENIED);
            }
            if let Some(err) = self.open_override_err {
                return Err(err);
            }
            if !self.device_present {
                return Err(STATUS_UNAVAILABLE);
            }
            self.stream_open = true;
            Ok(1)
        }

        fn read(&mut self, service_cap_handle: u64, out_pcm: &mut [u8]) -> Result<usize, u32> {
            self.read_calls += 1;
            if service_cap_handle == 0 {
                return Err(STATUS_PERMISSION_DENIED);
            }
            if let Some(err) = self.read_override_err {
                return Err(err);
            }
            if !self.device_present || !self.stream_open {
                return Err(STATUS_UNAVAILABLE);
            }
            let avail = self.dma_48k_stereo.len().saturating_sub(self.dma_cursor);
            let n = avail.min(out_pcm.len());
            let aligned = n - (n % 4);
            out_pcm[..aligned]
                .copy_from_slice(&self.dma_48k_stereo[self.dma_cursor..self.dma_cursor + aligned]);
            self.dma_cursor += aligned;
            Ok(aligned)
        }

        fn close(&mut self, service_cap_handle: u64) -> Result<(), u32> {
            self.close_calls += 1;
            if service_cap_handle == 0 {
                return Err(STATUS_PERMISSION_DENIED);
            }
            if let Some(err) = self.close_override_err {
                return Err(err);
            }
            if !self.device_present {
                return Err(STATUS_UNAVAILABLE);
            }
            self.stream_open = false;
            Ok(())
        }
    }

    struct WiredKernelCapturePlatform {
        authorized_capture: Option<(u64, u64)>,
        ops: FakeKernelCaptureOps,
        sent: alloc::vec::Vec<SentMessage>,
    }

    impl VoicePlatform for WiredKernelCapturePlatform {
        fn authorize_voice_service(&self, _sender_task_id: u64, _cap_handle: u64) -> bool {
            false
        }

        fn authorize_audio_capture(&self, sender_task_id: u64, cap_handle: u64) -> bool {
            cap_handle != 0 && self.authorized_capture == Some((sender_task_id, cap_handle))
        }

        fn authorize_audio_stream(&self, _sender_task_id: u64, _cap_handle: u64) -> bool {
            false
        }

        fn send_ipc(
            &mut self,
            target_task_id: u64,
            msg_type: u32,
            payload: &[u8],
        ) -> Result<(), i64> {
            self.sent.push(SentMessage {
                target: target_task_id,
                msg_type,
                payload: payload.to_vec(),
            });
            Ok(())
        }

        fn capture_available(&self) -> bool {
            kernel_capture_available_with(&self.ops)
        }

        fn start_capture(
            &mut self,
            cap_handle: u64,
            sample_rate_hz: u32,
            channels: u8,
        ) -> Result<(), u32> {
            kernel_start_capture_with(&mut self.ops, cap_handle, sample_rate_hz, channels)
        }

        fn stop_capture(&mut self, cap_handle: u64) -> Result<(), u32> {
            kernel_stop_capture_with(&mut self.ops, cap_handle)
        }

        fn read_capture_pcm16(
            &mut self,
            cap_handle: u64,
            sample_rate_hz: u32,
            channels: u8,
            out_pcm16: &mut [i16],
        ) -> Result<usize, u32> {
            kernel_read_capture_pcm16_with(
                &mut self.ops,
                cap_handle,
                sample_rate_hz,
                channels,
                out_pcm16,
            )
        }

        fn whisper_provisioned(&self) -> bool {
            false
        }

        fn read_asr_input_pcm16(
            &mut self,
            _req: &VoiceAsrRequest,
            _out_pcm16: &mut [i16],
        ) -> Result<usize, u32> {
            Err(STATUS_UNAVAILABLE)
        }

        fn decode_whisper_mels(
            &mut self,
            _mel_frames: &[[f32; WHISPER_N_MELS]],
            _flushed: bool,
            _text_out: &mut [u8],
        ) -> Result<usize, u32> {
            Err(STATUS_UNAVAILABLE)
        }

        fn kokoro_provisioned(&self) -> bool {
            false
        }

        fn generate_kokoro_frame(
            &mut self,
            _text: &str,
            _frame_idx: usize,
            _total_frames: usize,
            _mag_out: &mut [f32; KOKORO_ISTFT_FREQS],
            _phase_out: &mut [f32; KOKORO_ISTFT_FREQS],
        ) -> Result<bool, u32> {
            Err(STATUS_UNAVAILABLE)
        }

        fn write_ac97_pcm16(
            &mut self,
            _audio_cap_handle: u64,
            _sample_rate_hz: u32,
            _pcm16_mono: &[i16],
            _f32_src_scratch: &mut [f32],
            _f32_48k_scratch: &mut [f32],
            _stereo_48k_bytes: &mut [u8],
        ) -> Result<usize, u32> {
            Err(STATUS_UNAVAILABLE)
        }
    }

    #[test]
    fn kernel_capture_status_open_read_close_transitions_and_resampling() {
        let caller_cap = 0x0001_0000_0077u64;
        let service_cap = 0x0002_0000_0035u64;
        let mut ops = FakeKernelCaptureOps::new(service_cap);
        let mut pcm_out = [0x7F7Fi16; 160];

        // 1. Absent capture hardware fails closed on status/open/read/close.
        assert!(!kernel_capture_available_with(&ops));
        assert_eq!(
            kernel_start_capture_with(&mut ops, caller_cap, WHISPER_SAMPLE_RATE_HZ, 1),
            Err(STATUS_UNAVAILABLE)
        );
        assert_eq!(
            kernel_read_capture_pcm16_with(
                &mut ops,
                caller_cap,
                WHISPER_SAMPLE_RATE_HZ,
                1,
                &mut pcm_out
            ),
            Err(STATUS_UNAVAILABLE)
        );
        assert!(pcm_out.iter().all(|&s| s == 0x7F7F));
        assert_eq!(kernel_stop_capture_with(&mut ops, caller_cap), Err(STATUS_UNAVAILABLE));

        // 2. Present hardware reports available, but read before open fails closed.
        ops.device_present = true;
        assert!(kernel_capture_available_with(&ops));
        assert_eq!(
            kernel_read_capture_pcm16_with(
                &mut ops,
                caller_cap,
                WHISPER_SAMPLE_RATE_HZ,
                1,
                &mut pcm_out
            ),
            Err(STATUS_UNAVAILABLE)
        );
        assert_eq!(ops.read_calls, 0);

        // 3. Open -> empty DMA returns 0 samples honestly (no fabricated audio).
        assert_eq!(
            kernel_start_capture_with(&mut ops, caller_cap, WHISPER_SAMPLE_RATE_HZ, 1),
            Ok(())
        );
        assert!(ops.stream_open);
        assert_eq!(ops.open_calls, 1);
        assert_eq!(
            kernel_read_capture_pcm16_with(
                &mut ops,
                caller_cap,
                WHISPER_SAMPLE_RATE_HZ,
                1,
                &mut pcm_out
            ),
            Ok(0)
        );

        // 4. Push 48 kHz stereo voiced frames and read back downsampled 16 kHz mono PCM16.
        let mut frames_48k = alloc::vec::Vec::new();
        for i in 0..600 {
            let s = f32_sin(2.0 * core::f32::consts::PI * 1000.0 * (i as f32) / 48_000.0);
            let sample = (s * 16_000.0) as i16;
            frames_48k.push((sample, sample));
        }
        ops.push_48k_stereo_frames(&frames_48k);
        let mut mono_16k = [0i16; 200];
        let n_16k = kernel_read_capture_pcm16_with(
            &mut ops,
            caller_cap,
            WHISPER_SAMPLE_RATE_HZ,
            1,
            &mut mono_16k,
        )
        .expect("read 16k mono");
        assert_eq!(n_16k, 200);
        assert!(mono_16k.iter().any(|&s| s.abs() > 10_000));

        // 5. Native 48 kHz stereo read preserves exact L/R PCM16 values.
        ops.push_48k_stereo_frames(&[(1234, -5678), (4321, -8765)]);
        let mut stereo_48k = [0i16; 4];
        let n_48k = kernel_read_capture_pcm16_with(
            &mut ops,
            caller_cap,
            AC97_NATIVE_SAMPLE_RATE_HZ,
            2,
            &mut stereo_48k,
        )
        .expect("read 48k stereo");
        assert_eq!(n_48k, 4);
        assert_eq!(stereo_48k, [1234, -5678, 4321, -8765]);

        // 6. Close transitions stream_open=false and subsequent reads fail closed.
        assert_eq!(kernel_stop_capture_with(&mut ops, caller_cap), Ok(()));
        assert!(!ops.stream_open);
        assert_eq!(ops.close_calls, 2);
        assert_eq!(
            kernel_read_capture_pcm16_with(
                &mut ops,
                caller_cap,
                WHISPER_SAMPLE_RATE_HZ,
                1,
                &mut pcm_out
            ),
            Err(STATUS_UNAVAILABLE)
        );
    }

    #[test]
    fn kernel_capture_capability_denied_and_ipc_transitions_fail_closed() {
        let sender = 55u64;
        let caller_cap = 0x0001_0000_0088u64;
        let service_cap = 0x0002_0000_0035u64;

        // Zero handle fails closed before touching kernel ops or output buffer.
        let mut ops = FakeKernelCaptureOps::new(service_cap);
        ops.device_present = true;
        ops.stream_open = true;
        let mut pcm_out = [0x1122i16; 16];
        assert_eq!(
            kernel_start_capture_with(&mut ops, 0, WHISPER_SAMPLE_RATE_HZ, 1),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(kernel_stop_capture_with(&mut ops, 0), Err(STATUS_PERMISSION_DENIED));
        assert_eq!(
            kernel_read_capture_pcm16_with(&mut ops, 0, WHISPER_SAMPLE_RATE_HZ, 1, &mut pcm_out),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert!(pcm_out.iter().all(|&s| s == 0x1122));
        assert_eq!(ops.open_calls, 0);
        assert_eq!(ops.read_calls, 0);
        assert_eq!(ops.close_calls, 0);

        // Invalid channels / rate fail with STATUS_INVALID_ARGUMENTS.
        assert_eq!(
            kernel_start_capture_with(&mut ops, caller_cap, WHISPER_SAMPLE_RATE_HZ, 3),
            Err(STATUS_INVALID_ARGUMENTS)
        );
        assert_eq!(
            kernel_read_capture_pcm16_with(&mut ops, caller_cap, 0, 1, &mut pcm_out),
            Err(STATUS_INVALID_ARGUMENTS)
        );

        // Missing/revoked service AudioCapture capability fails closed with PermissionDenied.
        ops.handle_result = Err(STATUS_PERMISSION_DENIED);
        assert!(!kernel_capture_available_with(&ops));
        assert_eq!(
            kernel_start_capture_with(&mut ops, caller_cap, WHISPER_SAMPLE_RATE_HZ, 1),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(
            kernel_read_capture_pcm16_with(
                &mut ops,
                caller_cap,
                WHISPER_SAMPLE_RATE_HZ,
                1,
                &mut pcm_out
            ),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(
            kernel_stop_capture_with(&mut ops, caller_cap),
            Err(STATUS_PERMISSION_DENIED)
        );

        // Kernel syscall PermissionDenied propagates cleanly on open/read/close.
        ops.handle_result = Ok(service_cap);
        ops.open_override_err = Some(STATUS_PERMISSION_DENIED);
        assert_eq!(
            kernel_start_capture_with(&mut ops, caller_cap, WHISPER_SAMPLE_RATE_HZ, 1),
            Err(STATUS_PERMISSION_DENIED)
        );
        ops.open_override_err = None;
        ops.read_override_err = Some(STATUS_PERMISSION_DENIED);
        assert_eq!(
            kernel_read_capture_pcm16_with(
                &mut ops,
                caller_cap,
                WHISPER_SAMPLE_RATE_HZ,
                1,
                &mut pcm_out
            ),
            Err(STATUS_PERMISSION_DENIED)
        );
        ops.read_override_err = None;
        ops.close_override_err = Some(STATUS_PERMISSION_DENIED);
        assert_eq!(
            kernel_stop_capture_with(&mut ops, caller_cap),
            Err(STATUS_PERMISSION_DENIED)
        );

        // End-to-end IPC dispatch over WiredKernelCapturePlatform: Status -> Start -> ReadFrame -> Stop.
        let mut state = VoiceServiceState::new();
        let mut platform = WiredKernelCapturePlatform {
            authorized_capture: Some((sender, caller_cap)),
            ops: FakeKernelCaptureOps::new(service_cap),
            sent: alloc::vec::Vec::new(),
        };
        let mut tx_buf = [0u8; 256];
        let mut wire = [0u8; AudioCaptureRequest::WIRE_LEN];

        let status_req = AudioCaptureRequest {
            cap_handle: caller_cap,
            op: AudioCaptureOp::Status as u8,
            channels: 1,
            bits_per_sample: 16,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            frame_samples: 0,
            sequence: 1,
        };
        status_req.to_bytes(&mut wire);
        assert_eq!(
            handle_audio_capture_ipc(&mut state, &mut platform, sender, &wire, &mut tx_buf).status,
            STATUS_UNAVAILABLE
        );

        platform.ops.device_present = true;
        assert_eq!(
            handle_audio_capture_ipc(&mut state, &mut platform, sender, &wire, &mut tx_buf).status,
            STATUS_SUCCESS
        );

        let start_req = AudioCaptureRequest {
            op: AudioCaptureOp::Start as u8,
            sequence: 2,
            ..status_req
        };
        start_req.to_bytes(&mut wire);
        assert_eq!(
            handle_audio_capture_ipc(&mut state, &mut platform, sender, &wire, &mut tx_buf).status,
            STATUS_SUCCESS
        );
        assert!(state.capture_active);

        let mut voiced_48k = alloc::vec::Vec::new();
        for i in 0..600 {
            let s = f32_sin(2.0 * core::f32::consts::PI * 1000.0 * (i as f32) / 48_000.0);
            let sample = (s * 16_000.0) as i16;
            voiced_48k.push((sample, sample));
        }
        platform.ops.push_48k_stereo_frames(&voiced_48k);
        let read_req = AudioCaptureRequest {
            op: AudioCaptureOp::ReadFrame as u8,
            frame_samples: 200,
            sequence: 3,
            ..status_req
        };
        read_req.to_bytes(&mut wire);
        let read_resp =
            handle_audio_capture_ipc(&mut state, &mut platform, sender, &wire, &mut tx_buf);
        assert_eq!(read_resp.status, STATUS_SUCCESS);
        assert_eq!(read_resp.samples_captured, 200);
        assert_eq!(read_resp.vad_active, 1);

        let stop_req = AudioCaptureRequest {
            op: AudioCaptureOp::Stop as u8,
            sequence: 4,
            ..status_req
        };
        stop_req.to_bytes(&mut wire);
        assert_eq!(
            handle_audio_capture_ipc(&mut state, &mut platform, sender, &wire, &mut tx_buf).status,
            STATUS_SUCCESS
        );
        assert!(!state.capture_active);
        assert!(!platform.ops.stream_open);
    }

    #[test]
    fn kernel_voice_platform_model_and_pcm_in_boundary_checks() {
        let mut kernel_plat = KernelVoicePlatform;
        assert!(!kernel_plat.whisper_provisioned());
        assert!(!kernel_plat.kokoro_provisioned());

        let mut text_out = [0u8; 32];
        assert_eq!(
            kernel_plat.decode_whisper_mels(&[[0.0f32; WHISPER_N_MELS]], true, &mut text_out),
            Err(STATUS_UNAVAILABLE)
        );

        let mut mag = [0.0f32; KOKORO_ISTFT_FREQS];
        let mut phase = [0.0f32; KOKORO_ISTFT_FREQS];
        assert_eq!(
            kernel_plat.generate_kokoro_frame("hello", 0, 4, &mut mag, &mut phase),
            Err(STATUS_UNAVAILABLE)
        );
        // Out-of-range frame index cleanly signals end-of-stream (`Ok(false)`).
        assert_eq!(
            kernel_plat.generate_kokoro_frame("hello", 4, 4, &mut mag, &mut phase),
            Ok(false)
        );

        // `read_asr_input_pcm16` with VOICE_FLAG_CAPTURE_MIC enforces explicit capture handle
        // before hitting unavailable host capture ops.
        let mut pcm_buf = [0i16; 32];
        let mic_zero_cap = VoiceAsrRequest {
            voice_cap_handle: 0x0001_0000_0010,
            capture_cap_handle: 0,
            op: VoiceOp::VadProbe as u8,
            flags: VOICE_FLAG_CAPTURE_MIC,
            reserved: 0,
            sample_rate_hz: WHISPER_SAMPLE_RATE_HZ,
            sample_count: 32,
            sequence: 1,
            pipe_id: NO_SHM_PIPE,
        };
        assert_eq!(
            kernel_plat.read_asr_input_pcm16(&mic_zero_cap, &mut pcm_buf),
            Err(STATUS_PERMISSION_DENIED)
        );
        let mic_valid_cap = VoiceAsrRequest {
            capture_cap_handle: 0x0001_0000_0020,
            ..mic_zero_cap
        };
        assert_eq!(
            kernel_plat.read_asr_input_pcm16(&mic_valid_cap, &mut pcm_buf),
            Err(STATUS_UNAVAILABLE)
        );
        let no_mic = VoiceAsrRequest {
            flags: 0,
            ..mic_valid_cap
        };
        assert_eq!(
            kernel_plat.read_asr_input_pcm16(&no_mic, &mut pcm_buf),
            Err(STATUS_UNAVAILABLE)
        );

        // PCM-in buffer boundary cases: empty buffer and 1-sample stereo buffer return Ok(0)
        // without touching kernel capture ops.
        let mut ops = FakeKernelCaptureOps::new(0x0002_0000_0035);
        ops.device_present = true;
        ops.stream_open = true;
        let mut empty_pcm = [0i16; 0];
        assert_eq!(
            kernel_read_capture_pcm16_with(
                &mut ops,
                0x0001_0000_0020,
                WHISPER_SAMPLE_RATE_HZ,
                1,
                &mut empty_pcm
            ),
            Ok(0)
        );
        let mut single_stereo = [0i16; 1];
        assert_eq!(
            kernel_read_capture_pcm16_with(
                &mut ops,
                0x0001_0000_0020,
                AC97_NATIVE_SAMPLE_RATE_HZ,
                2,
                &mut single_stereo
            ),
            Ok(0)
        );
        assert_eq!(ops.read_calls, 0);
    }

    #[test]
    fn kernel_voice_platform_fails_closed_when_full_graphs_unimplemented() {
        assert!(!kokoro::KOKORO_FULL_GRAPH_IMPLEMENTED);
        assert!(!whisper::WHISPER_FULL_GRAPH_IMPLEMENTED);

        let mut kernel_plat = KernelVoicePlatform;
        assert!(!kernel_plat.kokoro_provisioned());
        assert!(!kernel_plat.whisper_provisioned());

        let mut text_out = [0xAAu8; 32];
        assert_eq!(
            kernel_plat.decode_whisper_mels(&[[1.0f32; WHISPER_N_MELS]; 4], true, &mut text_out),
            Err(STATUS_UNAVAILABLE)
        );
        // Must not overwrite output buffer on fail-closed unavailable error.
        assert!(text_out.iter().all(|&b| b == 0xAA));

        let mut mag = [0.0f32; KOKORO_ISTFT_FREQS];
        let mut phase = [0.0f32; KOKORO_ISTFT_FREQS];
        assert_eq!(
            kernel_plat.generate_kokoro_frame("hello", 0, 4, &mut mag, &mut phase),
            Err(STATUS_UNAVAILABLE)
        );
        assert!(mag.iter().all(|&m| m == 0.0));
        assert!(phase.iter().all(|&p| p == 0.0));
    }

    #[test]
    fn ac97_capture_capability_checks_and_resampling_work_cleanly() {
        let mut ops = FakeKernelCaptureOps::new(0x0002_0000_0040);
        // Device absent -> capture_available is false and start fails with STATUS_UNAVAILABLE.
        assert!(!kernel_capture_available_with(&ops));
        assert_eq!(
            kernel_start_capture_with(&mut ops, 0x0001_0000_0020, WHISPER_SAMPLE_RATE_HZ, 1),
            Err(STATUS_UNAVAILABLE)
        );
        // Zero capability handle is rejected with STATUS_PERMISSION_DENIED before device check.
        assert_eq!(
            kernel_start_capture_with(&mut ops, 0, WHISPER_SAMPLE_RATE_HZ, 1),
            Err(STATUS_PERMISSION_DENIED)
        );
        assert_eq!(
            kernel_stop_capture_with(&mut ops, 0),
            Err(STATUS_PERMISSION_DENIED)
        );
        let mut out = [0i16; 32];
        assert_eq!(
            kernel_read_capture_pcm16_with(&mut ops, 0, WHISPER_SAMPLE_RATE_HZ, 1, &mut out),
            Err(STATUS_PERMISSION_DENIED)
        );

        // Device present -> open, read resampled 48 kHz -> 16 kHz mono, and close succeed.
        ops.device_present = true;
        assert!(kernel_capture_available_with(&ops));
        assert_eq!(
            kernel_start_capture_with(&mut ops, 0x0001_0000_0020, WHISPER_SAMPLE_RATE_HZ, 1),
            Ok(())
        );
        assert!(ops.stream_open);

        // Push 60 stereo frames at 48 kHz (L=1000, R=3000 -> mono=2000) -> 20 frames at 16 kHz.
        let mut frames = alloc::vec::Vec::new();
        for _ in 0..60 {
            frames.push((1000i16, 3000i16));
        }
        ops.push_48k_stereo_frames(&frames);

        let mut mono_16k = [0i16; 20];
        let n = kernel_read_capture_pcm16_with(
            &mut ops,
            0x0001_0000_0020,
            WHISPER_SAMPLE_RATE_HZ,
            1,
            &mut mono_16k,
        )
        .expect("read resampled 16 kHz mono PCM16");
        assert_eq!(n, 20);
        assert!(mono_16k.iter().all(|&s| (s - 2000).abs() <= 1));

        // Direct 48 kHz stereo passthrough check.
        let mut raw_stereo = [0u8; 8];
        raw_stereo[0..2].copy_from_slice(&1234i16.to_le_bytes());
        raw_stereo[2..4].copy_from_slice(&(-5678i16).to_le_bytes());
        raw_stereo[4..6].copy_from_slice(&4321i16.to_le_bytes());
        raw_stereo[6..8].copy_from_slice(&(-8765i16).to_le_bytes());
        let mut stereo_out = [0i16; 4];
        assert_eq!(
            decode_48k_stereo_bytes_to_pcm16(&raw_stereo, AC97_NATIVE_SAMPLE_RATE_HZ, 2, &mut stereo_out),
            4
        );
        assert_eq!(stereo_out, [1234, -5678, 4321, -8765]);

        assert_eq!(kernel_stop_capture_with(&mut ops, 0x0001_0000_0020), Ok(()));
        assert!(!ops.stream_open);
    }
}
