#![deny(unsafe_code)]

//! Pre-allocated zero-alloc 256-point Hann-windowed 16-band FFT spectrum analyzer for GUI telemetry.

use std::f32::consts::TAU;
use std::sync::Arc;

use rustfft::num_complex::Complex;
use rustfft::{Fft, FftPlanner};

const FFT_LEN: usize = 256;

pub struct SpectrumAnalyzer16 {
    fft: Arc<dyn Fft<f32>>,
    window: [f32; FFT_LEN],
    buf: [Complex<f32>; FFT_LEN],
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
        let window = std::array::from_fn(|i| {
            0.5 * (1.0 - (TAU * (i as f32) / ((FFT_LEN - 1) as f32)).cos())
        });
        Self {
            fft,
            window,
            buf: [Complex::new(0.0, 0.0); FFT_LEN],
            scratch,
        }
    }

    /// Analyze up to 256 mono samples without heap allocations and return 16 normalized bands `[0.0..=1.0]`.
    pub fn analyze(&mut self, mono: &[f32]) -> [f32; 16] {
        for i in 0..FFT_LEN {
            let s = mono.get(i).copied().unwrap_or(0.0);
            let clean = if s.is_finite() {
                s.clamp(-1.0, 1.0)
            } else {
                0.0
            };
            self.buf[i] = Complex::new(clean * self.window[i], 0.0);
        }
        self.fft
            .process_with_scratch(&mut self.buf, &mut self.scratch);

        // 16 quasi-logarithmic bands spanning DC..Nyquist (focused on haptic/low-mid resolution).
        const BAND_RANGES: [(usize, usize); 16] = [
            (1, 2),
            (2, 3),
            (3, 4),
            (4, 5),
            (5, 7),
            (7, 9),
            (9, 12),
            (12, 16),
            (16, 22),
            (22, 30),
            (30, 42),
            (42, 56),
            (56, 74),
            (74, 94),
            (94, 112),
            (112, 128),
        ];

        let mut bands = [0.0f32; 16];
        for (idx, &(lo, hi)) in BAND_RANGES.iter().enumerate() {
            let mut sum = 0.0f32;
            let count = (hi - lo).max(1) as f32;
            for c in &self.buf[lo..hi] {
                sum += (c.re * c.re + c.im * c.im).sqrt() / (FFT_LEN as f32 * 0.25);
            }
            let avg = sum / count;
            bands[idx] = (avg.ln_1p() * 1.4).clamp(0.0, 1.0);
        }
        bands
    }
}
