#![deny(unsafe_code)]

//! Direct-Form II Transposed 2nd-order IIR biquad filters (Butterworth LPF/HPF & Peaking EQ).

use std::f64::consts::{PI, SQRT_2};

use crate::error::AudioError;

const MAX_SAMPLE_RATE: u32 = 768_000;
const MAX_PEAKING_Q: f64 = 64.0;
const DENORMAL_FLUSH: f64 = 1e-20;
const STATE_BOUND: f64 = 1e100;

#[derive(Debug, Clone, Copy)]
pub struct BiquadFilter {
    b0: f64,
    b1: f64,
    b2: f64,
    a1: f64,
    a2: f64,
    z1: f64,
    z2: f64,
}

impl BiquadFilter {
    pub fn from_coeffs(b0: f64, b1: f64, b2: f64, a1: f64, a2: f64) -> Self {
        Self {
            b0,
            b1,
            b2,
            a1,
            a2,
            z1: 0.0,
            z2: 0.0,
        }
    }

    pub fn bypass() -> Self {
        Self::from_coeffs(1.0, 0.0, 0.0, 0.0, 0.0)
    }

    pub fn reset(&mut self) {
        self.z1 = 0.0;
        self.z2 = 0.0;
    }

    /// Compute exact 2nd-order Butterworth DF-II-T coefficients `(b0, b1, b2, a1, a2)` matching
    /// v0.8.3's half-angle bilinear form.
    pub fn butterworth_coeffs(
        cutoff_hz: f64,
        sample_rate: u32,
        highpass: bool,
    ) -> Result<[f64; 5], AudioError> {
        if sample_rate == 0 || sample_rate > MAX_SAMPLE_RATE {
            return Err(AudioError::InvalidConfig(format!(
                "invalid sample_rate: {sample_rate}"
            )));
        }
        let sr = f64::from(sample_rate);
        if !cutoff_hz.is_finite() || cutoff_hz <= 0.0 || cutoff_hz >= sr / 2.0 {
            return Err(AudioError::InvalidConfig(format!(
                "cutoff_hz out of range: {cutoff_hz}"
            )));
        }
        let ratio = cutoff_hz / sr;
        let s = (PI * ratio).sin();
        let c = (PI * (0.5 - ratio)).sin();
        let alpha = SQRT_2 * s * c;
        let a0 = 1.0 + alpha;
        let a1 = (-2.0 * (c * c - s * s)) / a0;
        let a2 = (1.0 - alpha) / a0;
        let b0 = if highpass { c * c } else { s * s } / a0;
        let b1 = if highpass { -2.0 * b0 } else { 2.0 * b0 };
        let b2 = b0;

        if !(b0.is_finite()
            && a1.is_finite()
            && a2.is_finite()
            && b0 > 0.0
            && s * s >= 1e-11
            && c * c >= 1e-11
            && (1.0 + a1 + a2) > 0.0
            && (1.0 - a1 + a2) > 0.0
            && a2.abs() < 1.0
            && a1.abs() < 1.0 + a2)
        {
            return Err(AudioError::InvalidConfig(format!(
                "singular Butterworth filter at {cutoff_hz} Hz / {sample_rate} Hz"
            )));
        }
        Ok([b0, b1, b2, a1, a2])
    }

    pub fn butterworth_highpass(cutoff_hz: f64, sample_rate: u32) -> Result<Self, AudioError> {
        let [b0, b1, b2, a1, a2] = Self::butterworth_coeffs(cutoff_hz, sample_rate, true)?;
        Ok(Self::from_coeffs(b0, b1, b2, a1, a2))
    }

    pub fn butterworth_lowpass(cutoff_hz: f64, sample_rate: u32) -> Result<Self, AudioError> {
        let [b0, b1, b2, a1, a2] = Self::butterworth_coeffs(cutoff_hz, sample_rate, false)?;
        Ok(Self::from_coeffs(b0, b1, b2, a1, a2))
    }

    /// Audio EQ Cookbook peaking EQ biquad for Studio DSP v2 3-band VCM shaping.
    /// Validates `sample_rate`, `center_hz`, `q`, finiteness of `gain_db`, and Jury stability
    /// (`|a2| < 1.0` and `|a1| < 1.0 + a2`) strictly BEFORE early unity bypass (`MATH-003`).
    pub fn peaking_eq(
        center_hz: f64,
        q: f64,
        gain_db: f64,
        sample_rate: u32,
    ) -> Result<Self, AudioError> {
        if sample_rate == 0 || sample_rate > MAX_SAMPLE_RATE {
            return Err(AudioError::InvalidConfig("invalid sample_rate".into()));
        }
        if !gain_db.is_finite() {
            return Err(AudioError::InvalidConfig(
                "non-finite peaking EQ gain_db".into(),
            ));
        }
        let sr = f64::from(sample_rate);
        if !center_hz.is_finite()
            || center_hz <= 5.0
            || center_hz >= sr * 0.48
            || !q.is_finite()
            || q <= 0.1
            || q > MAX_PEAKING_Q
        {
            return Err(AudioError::InvalidConfig(
                "invalid peaking EQ parameters".into(),
            ));
        }
        let clamped_db = gain_db.clamp(-12.0, 12.0);
        let a = 10.0_f64.powf(clamped_db / 40.0);
        let w0 = 2.0 * PI * center_hz / sr;
        let cos_w0 = w0.cos();
        let alpha = w0.sin() / (2.0 * q);
        let a0 = 1.0 + alpha / a;
        if !a0.is_finite() || a0 <= 0.0 {
            return Err(AudioError::InvalidConfig(
                "singular peaking EQ denominator".into(),
            ));
        }
        let b0 = (1.0 + alpha * a) / a0;
        let b1 = (-2.0 * cos_w0) / a0;
        let b2 = (1.0 - alpha * a) / a0;
        let a1 = (-2.0 * cos_w0) / a0;
        let a2 = (1.0 - alpha / a) / a0;
        if !(b0.is_finite()
            && b1.is_finite()
            && b2.is_finite()
            && a1.is_finite()
            && a2.is_finite()
            && a2.abs() < 1.0
            && a1.abs() < 1.0 + a2)
        {
            return Err(AudioError::InvalidConfig(
                "unstable peaking EQ poles failed Jury stability".into(),
            ));
        }
        if gain_db.abs() < 1e-3 {
            return Ok(Self::bypass());
        }
        Ok(Self::from_coeffs(b0, b1, b2, a1, a2))
    }

    #[inline]
    pub fn process_sample(&mut self, input: f64) -> f64 {
        if !input.is_finite() || input.abs() > STATE_BOUND {
            self.z1 = 0.0;
            self.z2 = 0.0;
            return 0.0;
        }
        let x = input;
        let y = self.b0 * x + self.z1;
        let next_z1 = self.b1 * x - self.a1 * y + self.z2;
        let next_z2 = self.b2 * x - self.a2 * y;
        if !y.is_finite()
            || !next_z1.is_finite()
            || !next_z2.is_finite()
            || y.abs() > STATE_BOUND
            || next_z1.abs() > STATE_BOUND
            || next_z2.abs() > STATE_BOUND
        {
            self.z1 = 0.0;
            self.z2 = 0.0;
            return 0.0;
        }
        self.z1 = if next_z1.abs() < DENORMAL_FLUSH {
            0.0
        } else {
            next_z1
        };
        self.z2 = if next_z2.abs() < DENORMAL_FLUSH {
            0.0
        } else {
            next_z2
        };
        if y.abs() < DENORMAL_FLUSH { 0.0 } else { y }
    }
}
