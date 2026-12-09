// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Audio Output & Codec HAL Implementation
//!
//! Bridges the [`AudioHal`] trait in `hal::traits` to [`Ac97Controller`] in
//! `drivers::audio` and PCM synthesis in `audio::pcm`, enforcing volume
//! clamping and truthful [`DriverKind`] provenance reporting.

use alloc::vec;

use crate::audio::pcm::{PcmBuffer, PcmChannels, PcmFormat, PcmSampleRate, PcmStream};
use crate::drivers::audio::{Ac97Controller, Ac97Error, PortAc97Io};
use crate::hal::traits::{AudioHal, DriverKind};

fn map_ac97_error(err: Ac97Error) -> &'static str {
    match err {
        Ac97Error::Unavailable => "AC97 audio controller unavailable",
        Ac97Error::RegisterMismatch => "AC97 register mismatch",
        Ac97Error::DmaUnavailable => "AC97 DMA memory unavailable",
        Ac97Error::InvalidDescriptor => "AC97 invalid DMA descriptor",
    }
}

/// [`AudioHal`] adapter wrapping [`Ac97Controller`] or a deterministic simulator.
pub struct KernelAudioHal {
    ac97: Option<Ac97Controller<PortAc97Io>>,
    driver_kind: DriverKind,
    volume_percent: u8,
    last_tone: Option<(u32, u32)>,
    tones_played: u64,
}

impl KernelAudioHal {
    /// Creates an unattached audio HAL with no audio hardware present.
    pub const fn new_absent() -> Self {
        Self {
            ac97: None,
            driver_kind: DriverKind::NotPresent,
            volume_percent: 0,
            last_tone: None,
            tones_played: 0,
        }
    }

    /// Creates a simulator-backed audio HAL for deterministic testing.
    pub const fn new_simulator() -> Self {
        Self {
            ac97: None,
            driver_kind: DriverKind::Simulator,
            volume_percent: 80,
            last_tone: None,
            tones_played: 0,
        }
    }

    /// Wraps an initialized QEMU AC'97 controller.
    ///
    /// If the controller is not ready, [`AudioHal::driver_kind`] reports
    /// [`DriverKind::NotPresent`].
    pub fn new_virtual_qemu(controller: Ac97Controller<PortAc97Io>) -> Self {
        let kind = if controller.is_ready() {
            DriverKind::VirtualQemu
        } else {
            DriverKind::NotPresent
        };
        Self {
            ac97: Some(controller),
            driver_kind: kind,
            volume_percent: 100,
            last_tone: None,
            tones_played: 0,
        }
    }

    /// Probes the PCI bus for a QEMU AC'97 controller, falling back honestly
    /// to [`DriverKind::NotPresent`] when absent.
    pub fn probe_virtual_qemu() -> Self {
        match Ac97Controller::probe() {
            Ok(controller) => Self::new_virtual_qemu(controller),
            Err(_) => Self::new_absent(),
        }
    }

    /// Returns the last clamped volume percentage (`0..=100`).
    pub fn volume(&self) -> u8 {
        self.volume_percent
    }

    /// Returns the last `(frequency_hz, duration_ms)` dispatched via `play_tone`.
    pub fn last_tone(&self) -> Option<(u32, u32)> {
        self.last_tone
    }

    /// Returns the total number of tones successfully dispatched.
    pub fn tones_played(&self) -> u64 {
        self.tones_played
    }
}

impl Default for KernelAudioHal {
    fn default() -> Self {
        Self::new_absent()
    }
}

impl AudioHal for KernelAudioHal {
    fn driver_kind(&self) -> DriverKind {
        if self.driver_kind == DriverKind::VirtualQemu
            && !self.ac97.as_ref().is_some_and(|c| c.is_ready())
        {
            DriverKind::NotPresent
        } else {
            self.driver_kind
        }
    }

    fn play_tone(&mut self, frequency_hz: u32, duration_ms: u32) -> Result<(), &'static str> {
        if self.driver_kind() == DriverKind::NotPresent {
            return Err("audio hardware not present");
        }
        if frequency_hz == 0 || duration_ms == 0 {
            return Err("invalid tone parameters");
        }

        let format = PcmFormat {
            sample_rate: PcmSampleRate::Hz48000,
            channels: PcmChannels::Stereo,
            bits_per_sample: 16,
        };
        let clamped_ms = duration_ms.min(2000);
        let pcm = PcmBuffer::generate_sine(frequency_hz, clamped_ms, format, 8192);

        if let Some(ref mut ac97) = self.ac97 {
            let mut bytes = vec![0u8; pcm.byte_len()];
            pcm.encode_le(&mut bytes)?;
            let mut stream = PcmStream::new(format, pcm.frame_count().max(1))
                .map_err(|_| "failed to allocate PCM stream")?;
            stream
                .write_bytes(&bytes)
                .map_err(|_| "failed to write PCM bytes")?;
            ac97.pump(&mut stream).map_err(map_ac97_error)?;
        }

        self.last_tone = Some((frequency_hz, duration_ms));
        self.tones_played = self.tones_played.saturating_add(1);
        Ok(())
    }

    fn set_volume(&mut self, percent: u8) {
        let clamped = percent.min(100);
        if let Some(ref mut ac97) = self.ac97 {
            if ac97.is_ready() {
                self.volume_percent = ac97.set_master_volume(clamped);
                return;
            }
        }
        self.volume_percent = clamped;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_audio_reports_not_present_and_rejects_tone() {
        let mut hal = KernelAudioHal::new_absent();
        assert_eq!(hal.driver_kind(), DriverKind::NotPresent);
        assert_eq!(hal.play_tone(440, 100), Err("audio hardware not present"));
        assert_eq!(hal.tones_played(), 0);

        hal.set_volume(150);
        assert_eq!(hal.volume(), 100);
    }

    #[test]
    fn simulator_audio_clamps_volume_and_dispatches_tone() {
        let mut hal = KernelAudioHal::new_simulator();
        assert_eq!(hal.driver_kind(), DriverKind::Simulator);

        hal.set_volume(200);
        assert_eq!(hal.volume(), 100);
        hal.set_volume(42);
        assert_eq!(hal.volume(), 42);

        assert_eq!(hal.play_tone(440, 50), Ok(()));
        assert_eq!(hal.last_tone(), Some((440, 50)));
        assert_eq!(hal.tones_played(), 1);
    }

    #[test]
    fn simulator_audio_rejects_zero_frequency_or_duration() {
        let mut hal = KernelAudioHal::new_simulator();
        assert_eq!(hal.play_tone(0, 100), Err("invalid tone parameters"));
        assert_eq!(hal.play_tone(440, 0), Err("invalid tone parameters"));
        assert_eq!(hal.tones_played(), 0);
    }
}
