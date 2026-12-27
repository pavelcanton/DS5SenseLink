#![deny(unsafe_code)]

//! Click-proof DualSense microphone DSP (100 Hz Butterworth HPF + look-ahead RMS gate + +12 dB soft-clip).

use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;
use serde::{Deserialize, Serialize};

use crate::biquad::BiquadFilter;
use crate::error::AudioError;

const MAX_MIC_SAMPLE_RATE: u32 = 768_000;
const MAX_DELAY_SAMPLES: usize = 153_600; // 200 ms @ 768 kHz
const MAX_HOP_SAMPLES: usize = 76_800; // 100 ms @ 768 kHz
const SILENCE_DB: f64 = -120.0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MicDspConfig {
    pub sample_rate: u32,
    pub hpf_cutoff_hz: f64,
    pub hop_ms: f64,
    pub lookahead_ms: f64,
    pub attack_open_ms: f64,
    pub release_ms: f64,
    pub open_threshold_db: f64,
    pub close_threshold_db: f64,
    pub closed_floor_db: f64,
    pub boost_db: f64,
    pub enabled: bool,
}

impl Default for MicDspConfig {
    fn default() -> Self {
        Self {
            sample_rate: USB_AUDIO_SAMPLE_RATE,
            hpf_cutoff_hz: 100.0,
            hop_ms: 5.0,
            lookahead_ms: 30.0,
            attack_open_ms: 20.0,
            release_ms: 100.0,
            open_threshold_db: -38.0,
            close_threshold_db: -44.0,
            closed_floor_db: -30.0,
            boost_db: 12.0,
            enabled: true,
        }
    }
}

impl MicDspConfig {
    /// Strictly validates finiteness and safe physical ranges across `sample_rate` and all 9 float
    /// fields (`SEC-013`), preventing OOM delay allocations and NaN gate bypasses.
    pub fn validate(&self) -> Result<(), AudioError> {
        if self.sample_rate == 0 || self.sample_rate > MAX_MIC_SAMPLE_RATE {
            return Err(AudioError::InvalidConfig("invalid mic sample_rate".into()));
        }
        let sr = f64::from(self.sample_rate);
        if !self.hpf_cutoff_hz.is_finite()
            || self.hpf_cutoff_hz < 10.0
            || self.hpf_cutoff_hz > sr * 0.45
        {
            return Err(AudioError::InvalidConfig("invalid hpf_cutoff_hz".into()));
        }
        let _ = BiquadFilter::butterworth_coeffs(self.hpf_cutoff_hz, self.sample_rate, true)?;

        if !self.hop_ms.is_finite() || !(1.0..=100.0).contains(&self.hop_ms) {
            return Err(AudioError::InvalidConfig("hop_ms out of range".into()));
        }
        if !self.lookahead_ms.is_finite() || !(0.0..=200.0).contains(&self.lookahead_ms) {
            return Err(AudioError::InvalidConfig(
                "lookahead_ms out of range".into(),
            ));
        }
        if !self.attack_open_ms.is_finite() || !(0.5..=2000.0).contains(&self.attack_open_ms) {
            return Err(AudioError::InvalidConfig(
                "attack_open_ms out of range".into(),
            ));
        }
        if !self.release_ms.is_finite() || !(5.0..=5000.0).contains(&self.release_ms) {
            return Err(AudioError::InvalidConfig("release_ms out of range".into()));
        }
        if !self.open_threshold_db.is_finite()
            || !(-120.0..=0.0).contains(&self.open_threshold_db)
            || !self.close_threshold_db.is_finite()
            || !(-120.0..=0.0).contains(&self.close_threshold_db)
        {
            return Err(AudioError::InvalidConfig(
                "gate thresholds must be finite in -120..=0 dBFS".into(),
            ));
        }
        if self.close_threshold_db > self.open_threshold_db {
            return Err(AudioError::InvalidConfig(
                "close_threshold_db must be <= open_threshold_db".into(),
            ));
        }
        if !self.closed_floor_db.is_finite() || !(-120.0..=0.0).contains(&self.closed_floor_db) {
            return Err(AudioError::InvalidConfig(
                "closed_floor_db must be finite in -120..=0 dB".into(),
            ));
        }
        if !self.boost_db.is_finite() || !(-120.0..=60.0).contains(&self.boost_db) {
            return Err(AudioError::InvalidConfig(
                "boost_db must be finite in -120..=60 dB".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MicDspTelemetry {
    pub input_rms_db: f64,
    pub output_rms_db: f64,
    pub gate_gain_db: f64,
    pub gate_open: bool,
    pub peak_level: f32,
}

impl Default for MicDspTelemetry {
    fn default() -> Self {
        Self {
            input_rms_db: SILENCE_DB,
            output_rms_db: SILENCE_DB,
            gate_gain_db: 0.0,
            gate_open: false,
            peak_level: 0.0,
        }
    }
}

pub fn db_to_linear(db: f64) -> f64 {
    if !db.is_finite() {
        return 0.0;
    }
    10.0_f64.powf(db.clamp(-120.0, 120.0) / 20.0)
}

pub fn linear_to_db(amp: f64) -> f64 {
    if !amp.is_finite() {
        return SILENCE_DB;
    }
    20.0 * amp.abs().max(1e-6).log10()
}

pub struct MicDspProcessor {
    config: MicDspConfig,
    hpf: BiquadFilter,
    delay_line: Vec<f32>,
    delay_samples: usize,
    delay_idx: usize,
    detector_open: bool,
    hold_remaining: usize,
    gate_open: bool,
    gate_gain: f64,
    closed_floor_lin: f64,
    boost_lin: f64,
    attack_step: f64,
    release_step: f64,
    hop_samples: usize,
    hop_accum: usize,
    hop_energy: f64,
}

impl MicDspProcessor {
    pub fn new(config: MicDspConfig) -> Result<Self, AudioError> {
        config.validate()?;
        let hpf = BiquadFilter::butterworth_highpass(config.hpf_cutoff_hz, config.sample_rate)?;
        let sr = f64::from(config.sample_rate);

        let raw_delay = (config.lookahead_ms * sr / 1000.0).round();
        if !raw_delay.is_finite() || raw_delay < 0.0 || raw_delay > (MAX_DELAY_SAMPLES as f64) {
            return Err(AudioError::InvalidConfig(
                "mic look-ahead delay exceeds sample cap".into(),
            ));
        }
        let delay_samples = raw_delay as usize;

        let raw_hop = (config.hop_ms * sr / 1000.0).round();
        if !raw_hop.is_finite() || raw_hop < 1.0 || raw_hop > (MAX_HOP_SAMPLES as f64) {
            return Err(AudioError::InvalidConfig(
                "mic hop window exceeds sample cap".into(),
            ));
        }
        let hop_samples = raw_hop as usize;

        let closed_floor_lin = db_to_linear(config.closed_floor_db).min(1.0);
        let boost_lin = db_to_linear(config.boost_db);
        let attack_samples = (config.attack_open_ms * sr / 1000.0).max(1.0);
        let release_samples = (config.release_ms * sr / 1000.0).max(1.0);
        let span = (1.0 - closed_floor_lin).max(1e-6);

        Ok(Self {
            config,
            hpf,
            delay_line: vec![0.0; delay_samples],
            delay_samples,
            delay_idx: 0,
            detector_open: false,
            hold_remaining: 0,
            gate_open: false,
            gate_gain: closed_floor_lin,
            closed_floor_lin,
            boost_lin,
            attack_step: span / attack_samples,
            release_step: span / release_samples,
            hop_samples,
            hop_accum: 0,
            hop_energy: 0.0,
        })
    }

    pub fn process_in_place(&mut self, samples: &mut [f32]) -> MicDspTelemetry {
        if samples.is_empty() {
            return if self.config.enabled {
                MicDspTelemetry {
                    input_rms_db: SILENCE_DB,
                    output_rms_db: SILENCE_DB,
                    gate_gain_db: linear_to_db(self.gate_gain),
                    gate_open: self.gate_open,
                    peak_level: 0.0,
                }
            } else {
                MicDspTelemetry {
                    input_rms_db: SILENCE_DB,
                    output_rms_db: SILENCE_DB,
                    gate_gain_db: 0.0,
                    gate_open: true,
                    peak_level: 0.0,
                }
            };
        }

        let mut in_sq = 0.0f64;
        let mut out_sq = 0.0f64;
        let mut peak = 0.0f32;

        if !self.config.enabled {
            for s in samples.iter_mut() {
                let raw = if s.is_finite() {
                    (*s).clamp(-1.0, 1.0)
                } else {
                    0.0
                };
                *s = raw;
                in_sq += f64::from(raw) * f64::from(raw);
                peak = peak.max(raw.abs());
            }
            let n = samples.len() as f64;
            let rms_db = linear_to_db((in_sq / n).sqrt());
            return MicDspTelemetry {
                input_rms_db: rms_db,
                output_rms_db: rms_db,
                gate_gain_db: 0.0,
                gate_open: true,
                peak_level: peak,
            };
        }

        for s in samples.iter_mut() {
            let raw = if s.is_finite() {
                (*s).clamp(-1.0, 1.0)
            } else {
                0.0
            };
            in_sq += f64::from(raw) * f64::from(raw);

            let filtered = self.hpf.process_sample(f64::from(raw));
            self.hop_energy += filtered * filtered;
            self.hop_accum += 1;
            if self.hop_accum >= self.hop_samples {
                let rms_db = linear_to_db((self.hop_energy / (self.hop_accum as f64)).sqrt());
                if !self.detector_open && rms_db >= self.config.open_threshold_db {
                    self.detector_open = true;
                    self.hold_remaining = self.delay_samples;
                } else if self.detector_open {
                    if rms_db >= self.config.close_threshold_db {
                        self.hold_remaining = self.delay_samples;
                    } else {
                        self.detector_open = false;
                    }
                }
                self.hop_energy = 0.0;
                self.hop_accum = 0;
            }

            if !self.detector_open && self.hold_remaining > 0 {
                self.hold_remaining -= 1;
            }
            self.gate_open = self.detector_open || self.hold_remaining > 0;

            if self.gate_open {
                self.gate_gain = (self.gate_gain + self.attack_step).min(1.0);
            } else {
                self.gate_gain = (self.gate_gain - self.release_step).max(self.closed_floor_lin);
            }

            let delayed = if self.delay_samples == 0 {
                filtered as f32
            } else {
                let d = self.delay_line[self.delay_idx];
                self.delay_line[self.delay_idx] = filtered as f32;
                self.delay_idx = (self.delay_idx + 1) % self.delay_samples;
                d
            };

            let boosted = f64::from(delayed) * self.gate_gain * self.boost_lin;
            let soft = boosted.tanh() as f32;
            *s = soft;
            out_sq += f64::from(soft) * f64::from(soft);
            peak = peak.max(soft.abs());
        }

        let n = samples.len() as f64;
        MicDspTelemetry {
            input_rms_db: linear_to_db((in_sq / n).sqrt()),
            output_rms_db: linear_to_db((out_sq / n).sqrt()),
            gate_gain_db: linear_to_db(self.gate_gain),
            gate_open: self.gate_open,
            peak_level: peak,
        }
    }
}
