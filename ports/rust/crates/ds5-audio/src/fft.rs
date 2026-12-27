#![deny(unsafe_code)]

//! Pre-allocated zero-alloc 4096-point (`11.72 Hz/bin` @ 48 kHz) Hann-windowed 16-band
//! logarithmic FFT spectrum analyzer aligned with GUI `BAND_LABELS` (`25 Hz .. 2.4 kHz`, `MATH-006`).

use std::f32::consts::TAU;
use std::sync::Arc;

use rustfft::num_complex::Complex;
use rustfft::{Fft, FftPlanner};

const FFT_LEN: usize = 4096;

/// Exact bin intervals `[lo, hi)` at `48_000 / 4096 = 11.71875 Hz/bin` bounded by geometric
/// midpoints between GUI `BAND_LABELS`:
/// `["25", "40", "63", "85", "110", "140", "180", "220", "280", "350", "450", "600", "800", "1.1k", "1.6k", "2.4k"]`.
const BAND_RANGES: [(usize, usize); 16] = [
    (1, 3),     // ~25 Hz   (11.7..35.2 Hz)
    (3, 5),     // ~40 Hz   (35.2..58.6 Hz)
    (5, 7),     // ~63 Hz   (58.6..82.0 Hz)
    (7, 9),     // ~85 Hz   (82.0..105.5 Hz)
    (9, 11),    // ~110 Hz  (105.5..128.9 Hz)
    (11, 14),   // ~140 Hz  (128.9..164.1 Hz)
    (14, 17),   // ~180 Hz  (164.1..199.2 Hz)
    (17, 22),   // ~220 Hz  (199.2..257.8 Hz)
    (22, 27),   // ~280 Hz  (257.8..316.4 Hz)
    (27, 34),   // ~350 Hz  (316.4..398.4 Hz)
    (34, 45),   // ~450 Hz  (398.4..527.3 Hz)
    (45, 60),   // ~600 Hz  (527.3..703.1 Hz)
    (60, 80),   // ~800 Hz  (703.1..937.5 Hz)
    (80, 114),  // ~1.1 kHz (937.5..1335.9 Hz)
    (114, 168), // ~1.6 kHz (1335.9..1968.8 Hz)
    (168, 290), // ~2.4 kHz (1968.8..3398.4 Hz)
];

pub struct SpectrumAnalyzer16 {
    fft: Arc<dyn Fft<f32>>,
    window: Box<[f32; FFT_LEN]>,
    history: Box<[f32; FFT_LEN]>,
    write_pos: usize,
    filled: usize,
    buf: Box<[Complex<f32>; FFT_LEN]>,
    scratch: Vec<Complex<f32>>,
}

impl Default for SpectrumAnalyzer16 {
    fn default() -> Self {
        Self::new()
    }
}

impl SpectrumAnalyzer16 {
    pub fn new() -> Self {
        let mut planner = FftPlanner::<f32>::new();
        let fft = planner.plan_fft_forward(FFT_LEN);
        let scratch = vec![Complex::new(0.0, 0.0); fft.get_inplace_scratch_len()];
        let mut window = vec![0.0f32; FFT_LEN].into_boxed_slice();
        for (i, w) in window.iter_mut().enumerate() {
            *w = 0.5 * (1.0 - (TAU * (i as f32) / ((FFT_LEN - 1) as f32)).cos());
        }
        // Infallible length match via TryInto on fixed-len vecs
        let window: Box<[f32; FFT_LEN]> = window
            .try_into()
            .unwrap_or_else(|_| Box::new([0.0; FFT_LEN]));
        let history = Box::new([0.0f32; FFT_LEN]);
        let buf = Box::new([Complex::new(0.0, 0.0); FFT_LEN]);
        Self {
            fft,
            window,
            history,
            write_pos: 0,
            filled: 0,
            buf,
            scratch,
        }
    }

    pub fn reset(&mut self) {
        self.history.fill(0.0);
        self.write_pos = 0;
        self.filled = 0;
    }

    /// Append `mono` samples into the pre-allocated 4096-sample ring buffer and compute 16
    /// normalized logarithmic bands `[0.0..=1.0]` with zero heap allocations.
    pub fn analyze(&mut self, mono: &[f32]) -> [f32; 16] {
        if mono.is_empty() && self.filled == 0 {
            return [0.0; 16];
        }

        let tail = if mono.len() > FFT_LEN {
            &mono[mono.len() - FFT_LEN..]
        } else {
            mono
        };
        for &s in tail {
            let clean = if s.is_finite() {
                s.clamp(-1.0, 1.0)
            } else {
                0.0
            };
            self.history[self.write_pos] = clean;
            self.write_pos = (self.write_pos + 1) % FFT_LEN;
        }
        self.filled = (self.filled + tail.len()).min(FFT_LEN);

        let active = self.filled;
        if active == 0 {
            return [0.0; 16];
        }

        if active == FFT_LEN {
            let start = self.write_pos;
            for i in 0..FFT_LEN {
                let sample = self.history[(start + i) % FFT_LEN];
                self.buf[i] = Complex::new(sample * self.window[i], 0.0);
            }
        } else {
            let denom = active.saturating_sub(1).max(1) as f32;
            let start = (self.write_pos + FFT_LEN - active) % FFT_LEN;
            for i in 0..active {
                let sample = self.history[(start + i) % FFT_LEN];
                let w = if active > 1 {
                    0.5 * (1.0 - (TAU * (i as f32) / denom).cos())
                } else {
                    1.0
                };
                self.buf[i] = Complex::new(sample * w, 0.0);
            }
            for c in &mut self.buf[active..FFT_LEN] {
                *c = Complex::new(0.0, 0.0);
            }
        }

        self.fft
            .process_with_scratch(&mut *self.buf, &mut self.scratch);

        // Coherent Hann amplitude gain for real sinusoid is `active * 0.25`.
        let norm = ((active as f32) * 0.25).max(1.0);
        let mut bands = [0.0f32; 16];
        for (idx, &(lo, hi)) in BAND_RANGES.iter().enumerate() {
            let mut peak_mag = 0.0f32;
            for c in &self.buf[lo..hi] {
                let mag = (c.re * c.re + c.im * c.im).sqrt() / norm;
                if mag > peak_mag {
                    peak_mag = mag;
                }
            }
            bands[idx] = (peak_mag.ln_1p() * 1.45).clamp(0.0, 1.0);
        }
        bands
    }
}
