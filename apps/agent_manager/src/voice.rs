// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Voice and audio service probing over `interos_std::audio` IPC.
//!
//! WHAT THIS MODULE IS FOR: measuring whether `voiced` (Service #15) and
//! `audiod` (Service #7) are running in the service registry, whether this
//! app holds explicit capability handles (`VoiceService`, `AudioCapture`,
//! `AudioStream`), and sending bounded `VoiceAsrRequest` / `VoiceTtsRequest`
//! probes without ambient authority or fabricated speech state.
//!
//! Strictly `#![no_std]`, zero heap allocation.

use interos_std as std;

use crate::{ProbeStatus, ServiceRegistry, ServiceState};

/// Where a voice ASR or TTS probe stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VoiceEndpointState {
    Idle,
    Awaiting {
        sequence: u32,
        sent_at_tick: u64,
        deadline: u64,
    },
    /// The service answered the probe.
    ///
    /// WHY `count` decides what the answer is worth: this app's probes carry no
    /// speech -- the ASR probe sends no samples and the TTS probe sends no text
    /// -- so a SUCCESS reply that names zero mel frames or zero PCM samples
    /// says only that the service answered. The counts the reply carries are
    /// the evidence that the pipeline did work, and a count of zero is the
    /// evidence that it did none.
    Responded {
        count: u32,
        extra: u32,
        reply_ticks: u64,
    },
    Denied {
        reason: &'static str,
    },
    Unavailable {
        reason: &'static str,
    },
    NoReply {
        reply_ticks: u64,
    },
    Unreadable {
        reply_ticks: u64,
    },
}

impl VoiceEndpointState {
    pub const fn chip_label(self) -> &'static str {
        match self {
            Self::Idle => "ASK",
            Self::Awaiting { .. } => "WAITING",
            // WHY an answered zero-work probe is not ONLINE: the chip is the
            // word for a pipeline the probe saw do work, and a SUCCESS reply
            // that carried no frames and no samples is the service answering,
            // not the pipeline running. ONLINE would paint a decode that
            // decoded nothing and a synthesis that synthesised nothing as a
            // verified runtime.
            Self::Responded { count: 0, .. } => "ANSWERED",
            Self::Responded { .. } => "ONLINE",
            Self::Denied { .. } => "DENIED",
            Self::Unavailable { .. } => "UNAVAILABLE",
            Self::NoReply { .. } => "NO REPLY",
            Self::Unreadable { .. } => "UNREADABLE",
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            Self::Idle => "Not probed yet. Tap row or button to query voiced.",
            Self::Awaiting { .. } => "Voice probe sent: waiting for voiced response.",
            // WHY the zero-work reply has its own sentence: the probe carries no
            // speech, so the platform's SUCCESS with zero frames and zero
            // samples says the service answered and nothing more. A sentence
            // claiming a verified runtime would be the app's wish for the
            // pipeline, not what the reply held.
            Self::Responded {
                count: 0,
                extra: _,
                reply_ticks: _,
            } => "voiced answered. The probe carried no speech to decode or synthesise, so the reply verifies no runtime work.",
            Self::Responded { .. } => "voiced answered and verified speech pipeline runtime.",
            Self::Denied { reason } => reason,
            Self::Unavailable { reason } => reason,
            Self::NoReply { .. } => "voiced sent no reply within wait.",
            Self::Unreadable { .. } => "voiced sent a reply this app could not parse.",
        }
    }

    pub const fn is_awaiting(self) -> bool {
        matches!(self, Self::Awaiting { .. })
    }
}

/// Snapshot of voice/audio service states, explicit capability handles, and
/// interactive ASR/TTS probe outcomes.
#[derive(Clone, Copy, Debug)]
pub struct VoiceProbe {
    pub registry_ok: bool,
    pub voice_service: Option<ServiceState>,
    pub audio_service: Option<ServiceState>,
    pub voice_cap_held: bool,
    pub capture_cap_held: bool,
    pub stream_cap_held: bool,
    pub next_sequence: u32,
    pub asr: VoiceEndpointState,
    pub tts: VoiceEndpointState,
}

impl VoiceProbe {
    pub const fn empty() -> Self {
        Self {
            registry_ok: false,
            voice_service: None,
            audio_service: None,
            voice_cap_held: false,
            capture_cap_held: false,
            stream_cap_held: false,
            next_sequence: 1,
            asr: VoiceEndpointState::Idle,
            tts: VoiceEndpointState::Idle,
        }
    }

    /// Probes the kernel capability handles and service registry snapshot.
    pub fn measure(services: &ServiceRegistry) -> Self {
        let mut out = Self::empty();
        out.refresh_snapshot(
            services,
            std::audio::voice_service_handle().is_ok(),
            std::audio::audio_capture_handle().is_ok(),
            std::audio::audio_stream_handle().is_ok(),
        );
        out
    }

    /// Updates service states and capability flags while preserving probe history.
    pub fn refresh_snapshot(
        &mut self,
        services: &ServiceRegistry,
        voice_cap_held: bool,
        capture_cap_held: bool,
        stream_cap_held: bool,
    ) {
        self.registry_ok = services.status == ProbeStatus::Listed;
        self.voice_service = services
            .find(std::audio::SERVICE_VOICE)
            .map(|entry| entry.state);
        self.audio_service = services
            .find(std::audio::SERVICE_AUDIO)
            .map(|entry| entry.state);
        self.voice_cap_held = voice_cap_held;
        self.capture_cap_held = capture_cap_held;
        self.stream_cap_held = stream_cap_held;
    }

    pub const fn is_awaiting(&self) -> bool {
        self.asr.is_awaiting() || self.tts.is_awaiting()
    }

    pub fn service_label(registry_ok: bool, state: Option<ServiceState>) -> &'static str {
        if !registry_ok {
            return "registry unavailable";
        }
        match state {
            Some(s) => s.as_str(),
            None => "not registered",
        }
    }

    /// Checks fail-closed preconditions and constructs a `VoiceAsrRequest` probe
    /// (`VoiceOp::AsrFlush`) when `voiced` is running and `VoiceService` is held.
    pub fn prepare_asr_probe(
        &mut self,
        services: &ServiceRegistry,
        voice_cap: Result<u64, i64>,
        capture_cap: Result<u64, i64>,
        stream_cap: Result<u64, i64>,
    ) -> Result<std::audio::VoiceAsrRequest, VoiceEndpointState> {
        self.refresh_snapshot(
            services,
            matches!(voice_cap, Ok(h) if std::audio::verify_explicit_handle(h)),
            matches!(capture_cap, Ok(h) if std::audio::verify_explicit_handle(h)),
            matches!(stream_cap, Ok(h) if std::audio::verify_explicit_handle(h)),
        );
        if let Err(err) = check_voice_service_ready(services) {
            self.asr = err;
            return Err(err);
        }
        let voice_cap_handle = match voice_cap {
            Ok(h) if std::audio::verify_explicit_handle(h) => h,
            _ => {
                let err = VoiceEndpointState::Denied {
                    reason: "Missing VoiceService capability handle (fail-closed).",
                };
                self.asr = err;
                return Err(err);
            }
        };
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1).max(1);
        Ok(std::audio::VoiceAsrRequest {
            voice_cap_handle,
            capture_cap_handle: capture_cap.ok().filter(|&h| h != 0).unwrap_or(0),
            op: std::audio::VoiceOp::AsrFlush as u8,
            flags: std::audio::VOICE_FLAG_FLUSH,
            reserved: 0,
            sample_rate_hz: std::audio::WHISPER_SAMPLE_RATE_HZ,
            sample_count: 0,
            sequence: seq,
            pipe_id: std::audio::NO_SHM_PIPE,
        })
    }

    /// Checks fail-closed preconditions and constructs a `VoiceTtsRequest` probe
    /// (`VoiceOp::TtsFlush`) when `voiced` is running and `VoiceService` is held.
    pub fn prepare_tts_probe(
        &mut self,
        services: &ServiceRegistry,
        voice_cap: Result<u64, i64>,
        capture_cap: Result<u64, i64>,
        stream_cap: Result<u64, i64>,
    ) -> Result<std::audio::VoiceTtsRequest, VoiceEndpointState> {
        self.refresh_snapshot(
            services,
            matches!(voice_cap, Ok(h) if std::audio::verify_explicit_handle(h)),
            matches!(capture_cap, Ok(h) if std::audio::verify_explicit_handle(h)),
            matches!(stream_cap, Ok(h) if std::audio::verify_explicit_handle(h)),
        );
        if let Err(err) = check_voice_service_ready(services) {
            self.tts = err;
            return Err(err);
        }
        let voice_cap_handle = match voice_cap {
            Ok(h) if std::audio::verify_explicit_handle(h) => h,
            _ => {
                let err = VoiceEndpointState::Denied {
                    reason: "Missing VoiceService capability handle (fail-closed).",
                };
                self.tts = err;
                return Err(err);
            }
        };
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1).max(1);
        Ok(std::audio::VoiceTtsRequest {
            voice_cap_handle,
            audio_cap_handle: stream_cap.ok().filter(|&h| h != 0).unwrap_or(0),
            op: std::audio::VoiceOp::TtsFlush as u8,
            flags: std::audio::VOICE_FLAG_FLUSH,
            text_len: 0,
            reserved: 0,
            sample_rate_hz: std::audio::KOKORO_SAMPLE_RATE_HZ,
            frame_count: 0,
            sequence: seq,
            text_inline: [0u8; std::audio::VOICE_TTS_INLINE_TEXT_MAX],
        })
    }

    pub fn mark_asr_sent(&mut self, sequence: u32, now: u64, timeout_ticks: u64) {
        self.asr = VoiceEndpointState::Awaiting {
            sequence,
            sent_at_tick: now,
            deadline: now.saturating_add(timeout_ticks),
        };
    }

    pub fn mark_tts_sent(&mut self, sequence: u32, now: u64, timeout_ticks: u64) {
        self.tts = VoiceEndpointState::Awaiting {
            sequence,
            sent_at_tick: now,
            deadline: now.saturating_add(timeout_ticks),
        };
    }

    pub fn mark_asr_send_failed(&mut self) {
        self.asr = VoiceEndpointState::Unavailable {
            reason: "voiced refused or could not receive the ASR IPC message.",
        };
    }

    pub fn mark_tts_send_failed(&mut self) {
        self.tts = VoiceEndpointState::Unavailable {
            reason: "voiced refused or could not receive the TTS IPC message.",
        };
    }

    /// Consumes a `MSG_TYPE_VOICE_ASR` / `MSG_TYPE_VOICE_VAD` payload.
    pub fn record_asr_reply(&mut self, bytes: &[u8], now: u64) -> bool {
        let VoiceEndpointState::Awaiting {
            sequence,
            sent_at_tick,
            ..
        } = self.asr
        else {
            return false;
        };
        let reply_ticks = now.wrapping_sub(sent_at_tick);
        let Some(resp) = std::audio::VoiceAsrResponse::from_bytes(bytes) else {
            self.asr = VoiceEndpointState::Unreadable { reply_ticks };
            return true;
        };
        if resp.sequence != sequence {
            return false;
        }
        self.asr = map_asr_status(resp.status, resp.mel_frames_emitted, resp.text_len as u32, reply_ticks);
        true
    }

    /// Consumes a `MSG_TYPE_VOICE_TTS` payload.
    pub fn record_tts_reply(&mut self, bytes: &[u8], now: u64) -> bool {
        let VoiceEndpointState::Awaiting {
            sequence,
            sent_at_tick,
            ..
        } = self.tts
        else {
            return false;
        };
        let reply_ticks = now.wrapping_sub(sent_at_tick);
        let Some(resp) = std::audio::VoiceTtsResponse::from_bytes(bytes) else {
            self.tts = VoiceEndpointState::Unreadable { reply_ticks };
            return true;
        };
        if resp.sequence != sequence {
            return false;
        }
        self.tts = map_tts_status(
            resp.status,
            resp.pcm_samples_synthesized,
            resp.sample_rate_hz,
            reply_ticks,
        );
        true
    }

    /// Expires any in-flight voice probes whose deadline has elapsed.
    pub fn expire_if_due(&mut self, now: u64) -> bool {
        let mut changed = false;
        if let VoiceEndpointState::Awaiting {
            sent_at_tick,
            deadline,
            ..
        } = self.asr
        {
            if now >= deadline {
                self.asr = VoiceEndpointState::NoReply {
                    reply_ticks: now.wrapping_sub(sent_at_tick),
                };
                changed = true;
            }
        }
        if let VoiceEndpointState::Awaiting {
            sent_at_tick,
            deadline,
            ..
        } = self.tts
        {
            if now >= deadline {
                self.tts = VoiceEndpointState::NoReply {
                    reply_ticks: now.wrapping_sub(sent_at_tick),
                };
                changed = true;
            }
        }
        changed
    }
}

fn check_voice_service_ready(services: &ServiceRegistry) -> Result<(), VoiceEndpointState> {
    if services.status == ProbeStatus::Refused {
        return Err(VoiceEndpointState::Unavailable {
            reason: "Service registry unavailable; cannot verify voiced.",
        });
    }
    match services.find(std::audio::SERVICE_VOICE) {
        None => Err(VoiceEndpointState::Unavailable {
            reason: "Voice service (voiced) is not registered.",
        }),
        Some(entry) if entry.state == ServiceState::Running => Ok(()),
        Some(entry) => Err(VoiceEndpointState::Unavailable {
            reason: match entry.state {
                ServiceState::Declared => "Voice service (voiced) is declared but not started.",
                ServiceState::Starting => "Voice service (voiced) is still starting.",
                ServiceState::Stopped => "Voice service (voiced) is stopped.",
                ServiceState::Failed => "Voice service (voiced) is reported failed.",
                ServiceState::Unknown => "Voice service (voiced) is in an unknown state.",
                ServiceState::Running => unreachable!(),
            },
        }),
    }
}

fn map_asr_status(status: u32, mel_frames: u32, text_len: u32, reply_ticks: u64) -> VoiceEndpointState {
    match status {
        std::audio::STATUS_SUCCESS => VoiceEndpointState::Responded {
            count: mel_frames,
            extra: text_len,
            reply_ticks,
        },
        std::audio::STATUS_UNAVAILABLE => VoiceEndpointState::Unavailable {
            reason: "voiced: Whisper ASR weights or runtime unavailable.",
        },
        std::audio::STATUS_PERMISSION_DENIED => VoiceEndpointState::Denied {
            reason: "voiced refused ASR probe: VoiceService capability denied.",
        },
        std::audio::STATUS_UNSUPPORTED => VoiceEndpointState::Unavailable {
            reason: "voiced: Whisper ASR sample rate or format unsupported.",
        },
        std::audio::STATUS_CANCELLED => VoiceEndpointState::Unavailable {
            reason: "voiced: ASR probe cancelled.",
        },
        _ => VoiceEndpointState::Unavailable {
            reason: "voiced returned an error for ASR probe.",
        },
    }
}

fn map_tts_status(status: u32, pcm_samples: u32, sample_rate_hz: u32, reply_ticks: u64) -> VoiceEndpointState {
    match status {
        std::audio::STATUS_SUCCESS => VoiceEndpointState::Responded {
            count: pcm_samples,
            extra: sample_rate_hz,
            reply_ticks,
        },
        std::audio::STATUS_UNAVAILABLE => VoiceEndpointState::Unavailable {
            reason: "voiced: Kokoro TTS weights or runtime unavailable.",
        },
        std::audio::STATUS_PERMISSION_DENIED => VoiceEndpointState::Denied {
            reason: "voiced refused TTS probe: VoiceService capability denied.",
        },
        std::audio::STATUS_UNSUPPORTED => VoiceEndpointState::Unavailable {
            reason: "voiced: Kokoro TTS sample rate or format unsupported.",
        },
        std::audio::STATUS_CANCELLED => VoiceEndpointState::Unavailable {
            reason: "voiced: TTS probe cancelled.",
        },
        _ => VoiceEndpointState::Unavailable {
            reason: "voiced returned an error for TTS probe.",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServiceEntry, MAX_SERVICES};

    fn registry_with(entries: &[ServiceEntry]) -> ServiceRegistry {
        let mut buf = [ServiceEntry {
            id: 0,
            state: ServiceState::Unknown,
            abi_version: 0,
            age_ticks: 0,
            failures: 0,
        }; MAX_SERVICES];
        for (i, e) in entries.iter().enumerate() {
            buf[i] = *e;
        }
        ServiceRegistry {
            status: ProbeStatus::Listed,
            count: entries.len() as u8,
            highest_id: entries.iter().map(|e| e.id).max().unwrap_or(0),
            entries: buf,
        }
    }

    fn running_voice_registry() -> ServiceRegistry {
        registry_with(&[
            ServiceEntry {
                id: std::audio::SERVICE_AUDIO,
                state: ServiceState::Running,
                abi_version: 1,
                age_ticks: 10,
                failures: 0,
            },
            ServiceEntry {
                id: std::audio::SERVICE_VOICE,
                state: ServiceState::Running,
                abi_version: 1,
                age_ticks: 10,
                failures: 0,
            },
        ])
    }

    #[test]
    fn fails_closed_when_registry_refused_or_voiced_unavailable() {
        let refused_reg = ServiceRegistry {
            status: ProbeStatus::Refused,
            count: 0,
            highest_id: 0,
            entries: [ServiceEntry {
                id: 0,
                state: ServiceState::Unknown,
                abi_version: 0,
                age_ticks: 0,
                failures: 0,
            }; MAX_SERVICES],
        };
        let mut probe = VoiceProbe::empty();
        let res = probe.prepare_asr_probe(&refused_reg, Ok(1), Err(-1), Err(-1));
        assert!(matches!(res, Err(VoiceEndpointState::Unavailable { .. })));

        let absent_reg = registry_with(&[]);
        let res = probe.prepare_asr_probe(&absent_reg, Ok(1), Err(-1), Err(-1));
        assert!(matches!(res, Err(VoiceEndpointState::Unavailable { .. })));
        assert_eq!(probe.asr.chip_label(), "UNAVAILABLE");

        let stopped_reg = registry_with(&[ServiceEntry {
            id: std::audio::SERVICE_VOICE,
            state: ServiceState::Stopped,
            abi_version: 1,
            age_ticks: 0,
            failures: 0,
        }]);
        let res = probe.prepare_tts_probe(&stopped_reg, Ok(1), Err(-1), Err(-1));
        assert!(matches!(res, Err(VoiceEndpointState::Unavailable { .. })));
        assert_eq!(probe.tts.chip_label(), "UNAVAILABLE");
    }

    #[test]
    fn fails_closed_when_voice_capability_handle_is_missing_or_zero() {
        let reg = running_voice_registry();
        let mut probe = VoiceProbe::empty();

        let missing = probe.prepare_asr_probe(&reg, Err(-1), Err(-1), Err(-1));
        assert!(matches!(missing, Err(VoiceEndpointState::Denied { .. })));
        assert_eq!(probe.asr.chip_label(), "DENIED");
        assert!(!probe.voice_cap_held);

        let zero_handle = probe.prepare_tts_probe(&reg, Ok(0), Err(-1), Err(-1));
        assert!(matches!(zero_handle, Err(VoiceEndpointState::Denied { .. })));
        assert_eq!(probe.tts.chip_label(), "DENIED");
    }

    #[test]
    fn prepares_valid_requests_and_handles_replies_and_timeouts() {
        let reg = running_voice_registry();
        let mut probe = VoiceProbe::empty();

        let asr_req = probe
            .prepare_asr_probe(&reg, Ok(0x1001), Ok(0x1002), Err(-1))
            .expect("valid ASR request");
        assert_eq!(asr_req.op, std::audio::VoiceOp::AsrFlush as u8);
        assert_eq!(asr_req.sample_rate_hz, std::audio::WHISPER_SAMPLE_RATE_HZ);
        assert!(probe.voice_cap_held);
        assert!(probe.capture_cap_held);
        assert!(!probe.stream_cap_held);
        assert!(std::audio::validate_voice_asr_request(&asr_req, true, true).is_ok());

        probe.mark_asr_sent(asr_req.sequence, 100, 500);
        assert!(probe.is_awaiting());
        assert_eq!(probe.asr.chip_label(), "WAITING");

        // Sequence mismatch is ignored.
        let wrong_seq = std::audio::VoiceAsrResponse {
            status: std::audio::STATUS_SUCCESS,
            mel_frames_emitted: 0,
            vad_start_sample: 0,
            vad_end_sample: 0,
            sequence: asr_req.sequence + 9,
            text_len: 0,
            flushed: 1,
            reserved: 0,
            text_inline: [0; std::audio::VOICE_ASR_INLINE_TEXT_MAX],
        };
        let mut wire = [0u8; std::audio::VoiceAsrResponse::WIRE_LEN];
        wrong_seq.to_bytes(&mut wire);
        assert!(!probe.record_asr_reply(&wire, 120));
        assert!(probe.asr.is_awaiting());

        // Matching sequence with STATUS_UNAVAILABLE reports honest unavailable feedback.
        let unavail = std::audio::VoiceAsrResponse {
            status: std::audio::STATUS_UNAVAILABLE,
            sequence: asr_req.sequence,
            ..wrong_seq
        };
        unavail.to_bytes(&mut wire);
        assert!(probe.record_asr_reply(&wire, 125));
        assert_eq!(probe.asr.chip_label(), "UNAVAILABLE");

        // TTS probe round-trip and timeout transition.
        let tts_req = probe
            .prepare_tts_probe(&reg, Ok(0x1001), Err(-1), Ok(0x1003))
            .expect("valid TTS request");
        assert!(std::audio::validate_voice_tts_request(&tts_req, true, true).is_ok());
        probe.mark_tts_sent(tts_req.sequence, 200, 50);
        assert!(!probe.expire_if_due(249));
        assert!(probe.expire_if_due(250));
        assert_eq!(probe.tts.chip_label(), "NO REPLY");
    }

    #[test]
    fn malformed_voice_reply_transitions_to_unreadable() {
        let reg = running_voice_registry();
        let mut probe = VoiceProbe::empty();
        let req = probe
            .prepare_asr_probe(&reg, Ok(0x1001), Err(-1), Err(-1))
            .expect("valid ASR request");
        probe.mark_asr_sent(req.sequence, 10, 100);
        assert!(probe.record_asr_reply(&[0u8; 8], 20));
        assert_eq!(probe.asr.chip_label(), "UNREADABLE");
    }

    #[test]
    fn a_success_reply_that_carried_no_work_is_not_a_verified_runtime() {
        // WHAT THIS IS FOR: the probes send no speech -- the ASR probe names
        // zero samples and no pipe, the TTS probe zero text and zero frames --
        // so a SUCCESS reply with zero counts is the service answering, and a
        // chip of ONLINE beside a detail that claimed a verified runtime was
        // the app's wish for the pipeline rather than what the reply held.
        let reg = running_voice_registry();
        let mut probe = VoiceProbe::empty();

        let asr_req = probe
            .prepare_asr_probe(&reg, Ok(0x1001), Ok(0x1002), Err(-1))
            .expect("valid ASR request");
        probe.mark_asr_sent(asr_req.sequence, 10, 500);
        let asr_zero = std::audio::VoiceAsrResponse {
            status: std::audio::STATUS_SUCCESS,
            mel_frames_emitted: 0,
            vad_start_sample: 0,
            vad_end_sample: 0,
            sequence: asr_req.sequence,
            text_len: 0,
            flushed: 1,
            reserved: 0,
            text_inline: [0; std::audio::VOICE_ASR_INLINE_TEXT_MAX],
        };
        let mut wire = [0u8; std::audio::VoiceAsrResponse::WIRE_LEN];
        asr_zero.to_bytes(&mut wire);
        assert!(probe.record_asr_reply(&wire, 40));
        assert_eq!(
            probe.asr.chip_label(),
            "ANSWERED",
            "a decode that produced no frames is not an ONLINE pipeline"
        );
        assert_eq!(
            probe.asr.detail(),
            "voiced answered. The probe carried no speech to decode or synthesise, so the reply verifies no runtime work."
        );

        let tts_req = probe
            .prepare_tts_probe(&reg, Ok(0x1001), Err(-1), Ok(0x1003))
            .expect("valid TTS request");
        probe.mark_tts_sent(tts_req.sequence, 50, 500);
        let tts_zero = std::audio::VoiceTtsResponse {
            status: std::audio::STATUS_SUCCESS,
            pcm_samples_synthesized: 0,
            sample_rate_hz: std::audio::KOKORO_SAMPLE_RATE_HZ,
            sequence: tts_req.sequence,
            flushed: 1,
            playback_started: 0,
            reserved: 0,
            pipe_id: 0,
        };
        let mut tts_wire = [0u8; std::audio::VoiceTtsResponse::WIRE_LEN];
        tts_zero.to_bytes(&mut tts_wire);
        assert!(probe.record_tts_reply(&tts_wire, 80));
        assert_eq!(
            probe.tts.chip_label(),
            "ANSWERED",
            "a synthesis that produced no samples is not an ONLINE pipeline"
        );

        // A reply that names work the service actually did is the one an
        // ONLINE chip and a verified-runtime sentence are allowed to describe.
        let mut probe = VoiceProbe::empty();
        let req = probe
            .prepare_tts_probe(&reg, Ok(0x1001), Err(-1), Ok(0x1003))
            .expect("valid TTS request");
        probe.mark_tts_sent(req.sequence, 50, 500);
        let tts_work = std::audio::VoiceTtsResponse {
            pcm_samples_synthesized: 2_048,
            sequence: req.sequence,
            ..tts_zero
        };
        tts_work.to_bytes(&mut tts_wire);
        assert!(probe.record_tts_reply(&tts_wire, 80));
        assert_eq!(probe.tts.chip_label(), "ONLINE");
        assert_eq!(
            probe.tts.detail(),
            "voiced answered and verified speech pipeline runtime."
        );
    }
}
