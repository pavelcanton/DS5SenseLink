#![deny(unsafe_code)]

//! Click-proof DualSense microphone DSP (100 Hz Butterworth HPF + look-ahead RMS gate + +12 dB soft-clip).

use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;
use serde::{Deserialize, Serialize};

use crate::biquad::BiquadFilter;
use crate::error::AudioError;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    pub fn validate(&self) -> Result<(), AudioError> {
        if self.sample_rate == 0 || self.sample_rate > 768_000 {
            return Err(AudioError::InvalidConfig("invalid mic sample_rate".into()));
        }
        if !self.hpf_cutoff_hz.is_finite()
            || self.hpf_cutoff_hz < 10.0
            || self.hpf_cutoff_hz >= f64::from(self.sample_rate) / 2.0
        {
            return Err(AudioError::InvalidConfig("invalid hpf_cutoff_hz".into()));
        }
        if self.close_threshold_db > self.open_threshold_db {
            return Err(AudioError::InvalidConfig(
                "close_threshold_db must be <= open_threshold_db".into(),
            ));
        }
        if self.closed_floor_db > 0.0 || !(-120.0..=120.0).contains(&self.boost_db) {
            return Err(AudioError::InvalidConfig(
                "invalid gate floor or boost_db".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct MicDspTelemetry {
    pub input_rms_db: f64,
    pub output_rms_db: f64,
    pub gate_gain_db: f64,
    pub gate_open: bool,
    pub peak_level: f32,
}

pub fn db_to_linear(db: f64) -> f64 {
    if !db.is_finite() {
        return 0.0;
    }
    let val = 10.0_f64.powf(db.clamp(-120.0, 120.0) / 20.0);
    if val < 1e-30 { 0.0 } else { val }
}

pub fn linear_to_db(amp: f64) -> f64 {
    if !amp.is_finite() {
        return -120.0;
    }
    20.0 * amp.abs().max(1e-6).log10()
}

pub struct MicDspProcessor {
    config: MicDspConfig,
    hpf: BiquadFilter,
    delay_line: Vec<f32>,
    delay_idx: usize,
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
        let delay_len = ((config.lookahead_ms * sr / 1000.0).round() as usize).max(1);
        let hop_samples = ((config.hop_ms * sr / 1000.0).round() as usize).max(1);
        let closed_floor_lin = db_to_linear(config.closed_floor_db).min(1.0);
        let boost_lin = db_to_linear(config.boost_db);
        let attack_samples = (config.attack_open_ms * sr / 1000.0).max(1.0);
        let release_samples = (config.release_ms * sr / 1000.0).max(1.0);
        let span = (1.0 - closed_floor_lin).max(1e-6);

        Ok(Self {
            config,
            hpf,
            delay_line: vec![0.0; delay_len],
            delay_idx: 0,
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
            return MicDspTelemetry::default();
        }
        let mut in_sq = 0.0f64;
        let mut out_sq = 0.0f64;
        let mut peak = 0.0f32;

        for s in samples.iter_mut() {
            let raw = if s.is_finite() {
                (*s).clamp(-1.0, 1.0)
            } else {
                0.0
            };
            in_sq += f64::from(raw) * f64::from(raw);
            if !self.config.enabled {
                *s = raw;
                out_sq += f64::from(raw) * f64::from(raw);
                peak = peak.max(raw.abs());
                continue;
            }
            let filtered = self.hpf.process_sample(f64::from(raw));
            self.hop_energy += filtered * filtered;
            self.hop_accum += 1;
            if self.hop_accum >= self.hop_samples {
                let rms_db = linear_to_db((self.hop_energy / (self.hop_accum as f64)).sqrt());
                if !self.gate_open && rms_db >= self.config.open_threshold_db {
                    self.gate_open = true;
                } else if self.gate_open && rms_db < self.config.close_threshold_db {
                    self.gate_open = false;
                }
                self.hop_energy = 0.0;
                self.hop_accum = 0;
            }

            if self.gate_open {
                self.gate_gain = (self.gate_gain + self.attack_step).min(1.0);
            } else {
                self.gate_gain = (self.gate_gain - self.release_step).max(self.closed_floor_lin);
            }

            let delayed = self.delay_line[self.delay_idx];
            self.delay_line[self.delay_idx] = filtered as f32;
            self.delay_idx = (self.delay_idx + 1) % self.delay_line.len();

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
