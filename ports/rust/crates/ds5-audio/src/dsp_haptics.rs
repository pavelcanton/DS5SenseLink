#![deny(unsafe_code)]

//! Zero-alloc Audio-to-Haptics crossover (v0.8.3 parity + Studio DSP v2 3-band EQ / Sub-Harmonic / VCM Limiter),
//! Rumble-to-VCM 60/160 Hz synthesis, 4-ch 0x0033 PCM16 packer, and BT 3 kHz TLV-0x12 encoder.

use std::f64::consts::TAU;

use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;
use serde::{Deserialize, Serialize};

use crate::biquad::BiquadFilter;
use crate::error::AudioError;

pub const HEAVY_RUMBLE_HZ: f64 = 60.0;
pub const LIGHT_RUMBLE_HZ: f64 = 160.0;
pub const BT_HAPTICS_CHUNK_FRAMES: usize = 512;
pub const BT_HAPTICS_TLV_BYTES: usize = 64;

const TRANSIENT_FAST_TAU_S: f64 = 0.002;
const TRANSIENT_SLOW_TAU_S: f64 = 0.045;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HapticsMode {
    #[default]
    Standard,
    TransientCenterDuck,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HapticsConfig {
    #[serde(default = "default_sample_rate")]
    pub sample_rate: u32,
    #[serde(default = "default_crossover_hz")]
    pub crossover_hz: f64,
    #[serde(default = "default_haptics_gain")]
    pub haptics_gain: f64,
    #[serde(default = "default_speaker_gain")]
    pub speaker_passthrough_gain: f64,
    #[serde(default = "default_rumble_gain")]
    pub rumble_vcm_gain: f64,
    #[serde(default = "default_true")]
    pub audio_to_haptics_enabled: bool,
    #[serde(default = "default_true")]
    pub rumble_to_vcm_enabled: bool,
    #[serde(default)]
    pub haptics_mode: HapticsMode,
    #[serde(default = "default_center_duck")]
    pub center_duck_strength: f64,
    #[serde(default = "default_transient_boost")]
    pub transient_boost: f64,
    // Additive Studio DSP v2 & QW-FEAT-01 controls (neutral/bypassed by default for exact v0.8.3 parity)
    #[serde(default)]
    pub dsp_v2_enabled: bool,
    #[serde(default)]
    pub hpf_subsonic_enabled: bool,
    #[serde(default = "default_hpf_cutoff_hz")]
    pub hpf_cutoff_hz: f64,
    #[serde(default)]
    pub eq_sub_db: f64,
    #[serde(default)]
    pub eq_punch_db: f64,
    #[serde(default)]
    pub eq_texture_db: f64,
    #[serde(default)]
    pub sub_harmonic_mix: f64,
    #[serde(default = "default_true")]
    pub vcm_limiter_enabled: bool,
}

fn default_hpf_cutoff_hz() -> f64 {
    28.0
}

fn default_sample_rate() -> u32 {
    USB_AUDIO_SAMPLE_RATE
}
fn default_crossover_hz() -> f64 {
    160.0
}
fn default_haptics_gain() -> f64 {
    1.25
}
fn default_speaker_gain() -> f64 {
    1.0
}
fn default_rumble_gain() -> f64 {
    0.85
}
fn default_true() -> bool {
    true
}
fn default_center_duck() -> f64 {
    0.65
}
fn default_transient_boost() -> f64 {
    0.50
}

impl Default for HapticsConfig {
    fn default() -> Self {
        Self {
            sample_rate: USB_AUDIO_SAMPLE_RATE,
            crossover_hz: 160.0,
            haptics_gain: 1.25,
            speaker_passthrough_gain: 1.0,
            rumble_vcm_gain: 0.85,
            audio_to_haptics_enabled: true,
            rumble_to_vcm_enabled: true,
            haptics_mode: HapticsMode::Standard,
            center_duck_strength: 0.65,
            transient_boost: 0.50,
            dsp_v2_enabled: false,
            hpf_subsonic_enabled: false,
            hpf_cutoff_hz: 28.0,
            eq_sub_db: 0.0,
            eq_punch_db: 0.0,
            eq_texture_db: 0.0,
            sub_harmonic_mix: 0.0,
            vcm_limiter_enabled: true,
        }
    }
}

impl HapticsConfig {
    pub fn validate(&self) -> Result<(), AudioError> {
        if !(321..=768_000).contains(&self.sample_rate) {
            return Err(AudioError::InvalidConfig("sample_rate out of range".into()));
        }
        if !self.crossover_hz.is_finite()
            || !(40.0..=500.0).contains(&self.crossover_hz)
            || self.crossover_hz >= f64::from(self.sample_rate) / 2.0
        {
            return Err(AudioError::InvalidConfig(
                "crossover_hz out of range".into(),
            ));
        }
        if !self.hpf_cutoff_hz.is_finite()
            || !(15.0..=60.0).contains(&self.hpf_cutoff_hz)
            || self.hpf_cutoff_hz >= self.crossover_hz
        {
            return Err(AudioError::InvalidConfig(
                "hpf_cutoff_hz out of range".into(),
            ));
        }
        if !self.haptics_gain.is_finite() || !(0.0..=4.0).contains(&self.haptics_gain) {
            return Err(AudioError::InvalidConfig(
                "haptics_gain out of range".into(),
            ));
        }
        if !self.speaker_passthrough_gain.is_finite()
            || !(0.0..=2.0).contains(&self.speaker_passthrough_gain)
        {
            return Err(AudioError::InvalidConfig(
                "speaker_passthrough_gain out of range".into(),
            ));
        }
        if !self.rumble_vcm_gain.is_finite() || !(0.0..=2.0).contains(&self.rumble_vcm_gain) {
            return Err(AudioError::InvalidConfig(
                "rumble_vcm_gain out of range".into(),
            ));
        }
        if !self.center_duck_strength.is_finite()
            || !(0.0..=1.0).contains(&self.center_duck_strength)
        {
            return Err(AudioError::InvalidConfig(
                "center_duck_strength out of range".into(),
            ));
        }
        if !self.transient_boost.is_finite() || !(0.0..=2.0).contains(&self.transient_boost) {
            return Err(AudioError::InvalidConfig(
                "transient_boost out of range".into(),
            ));
        }
        for (name, val) in [
            ("eq_sub_db", self.eq_sub_db),
            ("eq_punch_db", self.eq_punch_db),
            ("eq_texture_db", self.eq_texture_db),
        ] {
            if !val.is_finite() || !(-12.0..=12.0).contains(&val) {
                return Err(AudioError::InvalidConfig(format!("{name} out of range")));
            }
        }
        if !self.sub_harmonic_mix.is_finite() || !(0.0..=1.0).contains(&self.sub_harmonic_mix) {
            return Err(AudioError::InvalidConfig(
                "sub_harmonic_mix out of range".into(),
            ));
        }
        Ok(())
    }
}

pub struct RumbleToVcmSynthesizer {
    sample_rate: u32,
    phase_heavy: f64,
    phase_light: f64,
}

impl RumbleToVcmSynthesizer {
    pub fn new(sample_rate: u32) -> Result<Self, AudioError> {
        if !(321..=768_000).contains(&sample_rate) {
            return Err(AudioError::InvalidConfig(
                "invalid rumble synth sample_rate".into(),
            ));
        }
        Ok(Self {
            sample_rate,
            phase_heavy: 0.0,
            phase_light: 0.0,
        })
    }

    pub fn reset(&mut self) {
        self.phase_heavy = 0.0;
        self.phase_light = 0.0;
    }

    /// Add 60 Hz heavy + 160 Hz light rumble oscillation directly into planar VCM output slices.
    pub fn synthesize_add(
        &mut self,
        left_motor: u8,
        right_motor: u8,
        gain: f64,
        out_l: &mut [f32],
        out_r: &mut [f32],
    ) {
        let n = out_l.len().min(out_r.len());
        if n == 0 || (left_motor == 0 && right_motor == 0) || !gain.is_finite() || gain <= 0.0 {
            return;
        }
        let amp_h = (f64::from(left_motor) / 255.0) * gain;
        let amp_l = (f64::from(right_motor) / 255.0) * gain;
        let sr = f64::from(self.sample_rate);
        let inc_h = TAU * HEAVY_RUMBLE_HZ / sr;
        let inc_l = TAU * LIGHT_RUMBLE_HZ / sr;

        for i in 0..n {
            let hv = self.phase_heavy.sin() * amp_h;
            let lt = self.phase_light.sin() * amp_l;
            out_l[i] = (f64::from(out_l[i]) + hv * 0.9 + lt * 0.25).clamp(-1.0, 1.0) as f32;
            out_r[i] = (f64::from(out_r[i]) + hv * 0.35 + lt * 0.9).clamp(-1.0, 1.0) as f32;
            self.phase_heavy = (self.phase_heavy + inc_h) % TAU;
            self.phase_light = (self.phase_light + inc_l) % TAU;
        }
    }
}

pub struct AudioToHapticsProcessor {
    config: HapticsConfig,
    hpf_l: BiquadFilter,
    hpf_r: BiquadFilter,
    lpf_l: BiquadFilter,
    lpf_r: BiquadFilter,
    // Studio DSP v2 & QW-FEAT-01 3-band VCM peaking EQ (Sub 55 Hz / Punch 120 Hz / Crisp 260 Hz)
    eq_sub_l: BiquadFilter,
    eq_sub_r: BiquadFilter,
    eq_punch_l: BiquadFilter,
    eq_punch_r: BiquadFilter,
    eq_tex_l: BiquadFilter,
    eq_tex_r: BiquadFilter,
    // Sub-harmonic synthesizer (flip-flop zero-crossing octave divider + 75 Hz LPF)
    sub_lpf: BiquadFilter,
    sub_prev_sign: bool,
    sub_flip: f64,
    sub_env: f64,
    // Transient shaper envelopes
    env_fast: f64,
    env_slow: f64,
    alpha_fast: f64,
    alpha_slow: f64,
}

impl AudioToHapticsProcessor {
    pub fn new(config: HapticsConfig) -> Result<Self, AudioError> {
        config.validate()?;
        let sr = config.sample_rate;
        let hpf_l = BiquadFilter::butterworth_highpass(config.hpf_cutoff_hz, sr)?;
        let hpf_r = BiquadFilter::butterworth_highpass(config.hpf_cutoff_hz, sr)?;
        let lpf_l = BiquadFilter::butterworth_lowpass(config.crossover_hz, sr)?;
        let lpf_r = BiquadFilter::butterworth_lowpass(config.crossover_hz, sr)?;
        let eq_sub_l = BiquadFilter::peaking_eq(55.0, 1.0, config.eq_sub_db, sr)?;
        let eq_sub_r = BiquadFilter::peaking_eq(55.0, 1.0, config.eq_sub_db, sr)?;
        let eq_punch_l = BiquadFilter::peaking_eq(120.0, 1.1, config.eq_punch_db, sr)?;
        let eq_punch_r = BiquadFilter::peaking_eq(120.0, 1.1, config.eq_punch_db, sr)?;
        let eq_tex_l = BiquadFilter::peaking_eq(260.0, 1.2, config.eq_texture_db, sr)?;
        let eq_tex_r = BiquadFilter::peaking_eq(260.0, 1.2, config.eq_texture_db, sr)?;
        let sub_lpf = BiquadFilter::butterworth_lowpass(75.0, sr)?;

        let dt = 1.0 / f64::from(sr);
        let alpha_fast = 1.0 - (-dt / TRANSIENT_FAST_TAU_S).exp();
        let alpha_slow = 1.0 - (-dt / TRANSIENT_SLOW_TAU_S).exp();

        Ok(Self {
            config,
            hpf_l,
            hpf_r,
            lpf_l,
            lpf_r,
            eq_sub_l,
            eq_sub_r,
            eq_punch_l,
            eq_punch_r,
            eq_tex_l,
            eq_tex_r,
            sub_lpf,
            sub_prev_sign: false,
            sub_flip: 1.0,
            sub_env: 0.0,
            env_fast: 0.0,
            env_slow: 0.0,
            alpha_fast,
            alpha_slow,
        })
    }

    pub fn config(&self) -> &HapticsConfig {
        &self.config
    }

    pub fn reset(&mut self) {
        self.hpf_l.reset();
        self.hpf_r.reset();
        self.lpf_l.reset();
        self.lpf_r.reset();
        self.eq_sub_l.reset();
        self.eq_sub_r.reset();
        self.eq_punch_l.reset();
        self.eq_punch_r.reset();
        self.eq_tex_l.reset();
        self.eq_tex_r.reset();
        self.sub_lpf.reset();
        self.env_fast = 0.0;
        self.env_slow = 0.0;
        self.sub_env = 0.0;
    }

    /// Zero-allocation planar processing writing stereo VCM haptics into `out_l` / `out_r`.
    pub fn process_block(
        &mut self,
        in_l: &[f32],
        in_r: &[f32],
        out_l: &mut [f32],
        out_r: &mut [f32],
    ) {
        let n = in_l.len().min(in_r.len()).min(out_l.len()).min(out_r.len());
        if !self.config.audio_to_haptics_enabled {
            out_l[..n].fill(0.0);
            out_r[..n].fill(0.0);
            return;
        }
        let is_duck = self.config.haptics_mode == HapticsMode::TransientCenterDuck;
        let duck_keep = 1.0 - self.config.center_duck_strength;
        let boost = self.config.transient_boost;
        let hgain = self.config.haptics_gain;
        let v2 = self.config.dsp_v2_enabled;
        let hpf_on = self.config.hpf_subsonic_enabled;
        let eq_on = v2
            || self.config.eq_sub_db.abs() >= 1e-3
            || self.config.eq_punch_db.abs() >= 1e-3
            || self.config.eq_texture_db.abs() >= 1e-3;
        let sub_mix = if v2 {
            self.config.sub_harmonic_mix
        } else {
            0.0
        };
        let limiter = v2 && self.config.vcm_limiter_enabled;

        for i in 0..n {
            let mut rl = if in_l[i].is_finite() {
                f64::from(in_l[i]).clamp(-1.0, 1.0)
            } else {
                0.0
            };
            let mut rr = if in_r[i].is_finite() {
                f64::from(in_r[i]).clamp(-1.0, 1.0)
            } else {
                0.0
            };

            let mut eff_gain = hgain;
            if is_duck {
                let dm = 0.5 * (rl + rr) * duck_keep;
                let side = 0.5 * (rl - rr);
                rl = dm + side;
                rr = dm - side;
                let en = rl.abs().max(rr.abs());
                self.env_fast += self.alpha_fast * (en - self.env_fast);
                self.env_slow += self.alpha_slow * (en - self.env_slow);
                let tr = ((self.env_fast - self.env_slow) * 4.0).clamp(0.0, 2.0);
                if tr > 0.0 {
                    eff_gain = hgain * (1.0 + boost * tr);
                }
            }

            let mut vl = self.lpf_l.process_sample(rl) * eff_gain;
            let mut vr = self.lpf_r.process_sample(rr) * eff_gain;

            if hpf_on {
                vl = self.hpf_l.process_sample(vl);
                vr = self.hpf_r.process_sample(vr);
            }

            if eq_on {
                vl = self.eq_tex_l.process_sample(
                    self.eq_punch_l
                        .process_sample(self.eq_sub_l.process_sample(vl)),
                );
                vr = self.eq_tex_r.process_sample(
                    self.eq_punch_r
                        .process_sample(self.eq_sub_r.process_sample(vr)),
                );
            }

            if v2 && sub_mix > 0.0 {
                let mono = 0.5 * (vl + vr);
                let sign = mono >= 0.0;
                if sign && !self.sub_prev_sign {
                    self.sub_flip = -self.sub_flip;
                }
                self.sub_prev_sign = sign;
                self.sub_env += self.alpha_slow * (mono.abs() - self.sub_env);
                let sub = self.sub_lpf.process_sample(self.sub_flip * self.sub_env) * sub_mix;
                vl += sub;
                vr += sub;
            }

            if limiter {
                // Studio DSP v2 smooth soft-clipping saturator protecting VCM coils
                vl = (vl * 1.15).tanh();
                vr = (vr * 1.15).tanh();
            } else {
                // 1:1 v0.8.3 Standard VCM soft-limiter (`math.tanh`)
                vl = vl.tanh();
                vr = vr.tanh();
            }

            out_l[i] = vl as f32;
            out_r[i] = vr as f32;
        }
    }
}

/// Encode 512 stereo VCM frames @ 48 kHz into a 64-byte BT 0x32 TLV 0x12 payload (32 stereo int8 @ 3 kHz).
pub fn encode_bt_haptics_tlv(
    vcm_l: &[f32],
    vcm_r: &[f32],
) -> Result<[u8; BT_HAPTICS_TLV_BYTES], AudioError> {
    if vcm_l.len() != BT_HAPTICS_CHUNK_FRAMES || vcm_r.len() != BT_HAPTICS_CHUNK_FRAMES {
        return Err(AudioError::InvalidConfig(format!(
            "BT haptics TLV expects {} frames, got ({}, {})",
            BT_HAPTICS_CHUNK_FRAMES,
            vcm_l.len(),
            vcm_r.len()
        )));
    }
    let mut out = [0u8; BT_HAPTICS_TLV_BYTES];
    let scale = 127.0 / 16.0;
    for slot in 0..32 {
        let base = slot * 16;
        let mut sum_l = 0.0f64;
        let mut sum_r = 0.0f64;
        for j in 0..16 {
            let lv = if vcm_l[base + j].is_finite() {
                f64::from(vcm_l[base + j]).clamp(-1.0, 1.0)
            } else {
                0.0
            };
            let rv = if vcm_r[base + j].is_finite() {
                f64::from(vcm_r[base + j]).clamp(-1.0, 1.0)
            } else {
                0.0
            };
            sum_l += lv;
            sum_r += rv;
        }
        let ql = (sum_l * scale).round().clamp(-127.0, 127.0) as i8;
        let qr = (sum_r * scale).round().clamp(-127.0, 127.0) as i8;
        out[slot * 2] = ql as u8;
        out[slot * 2 + 1] = qr as u8;
    }
    Ok(out)
}

/// Zero-allocation packer writing 4-channel interleaved 16-bit PCM `[FL, FR, VCM_L, VCM_R]`
/// (channel mask `0x0033`) into `out`, returning the number of `i16` samples written (`n * 4`).
pub fn pack_4ch_usb_pcm16_into(
    spk_l: &[f32],
    spk_r: &[f32],
    vcm_l: &[f32],
    vcm_r: &[f32],
    speaker_gain: f32,
    out: &mut [i16],
) -> usize {
    let n = spk_l
        .len()
        .min(spk_r.len())
        .min(vcm_l.len())
        .min(vcm_r.len())
        .min(out.len() / 4);
    let g = if speaker_gain.is_finite() && speaker_gain > 0.0 {
        speaker_gain.min(1.0)
    } else {
        0.0
    };
    for i in 0..n {
        let base = i * 4;
        out[base] = to_i16(spk_l[i] * g);
        out[base + 1] = to_i16(spk_r[i] * g);
        out[base + 2] = to_i16(vcm_l[i]);
        out[base + 3] = to_i16(vcm_r[i]);
    }
    n * 4
}

/// Pack 4-channel interleaved 16-bit PCM `[FL, FR, VCM_L, VCM_R]` (channel mask `0x0033`).
pub fn pack_4ch_usb_pcm16(
    spk_l: &[f32],
    spk_r: &[f32],
    vcm_l: &[f32],
    vcm_r: &[f32],
    speaker_gain: f32,
) -> Vec<i16> {
    let n = spk_l
        .len()
        .min(spk_r.len())
        .min(vcm_l.len())
        .min(vcm_r.len());
    let mut out = vec![0i16; n * 4];
    let written = pack_4ch_usb_pcm16_into(spk_l, spk_r, vcm_l, vcm_r, speaker_gain, &mut out);
    out.truncate(written);
    out
}

#[inline]
fn to_i16(v: f32) -> i16 {
    if !v.is_finite() {
        return 0;
    }
    (v.clamp(-1.0, 1.0) * 32767.0)
        .round()
        .clamp(-32768.0, 32767.0) as i16
}
