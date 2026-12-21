#![deny(unsafe_code)]

//! Zero-drift exact-rational streaming stereo linear resampler.

use crate::error::AudioError;

const MAX_RATE: u32 = 768_000;
const MAX_UPSAMPLE_RATIO: u32 = 1024;

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = b;
        b = a % b;
        a = t;
    }
    a.max(1)
}

pub struct StereoLinearResampler {
    src_rate: u32,
    dst_rate: u32,
    step_num: i64,
    step_den: i64,
    inv_den: f64,
    phase_num: i64,
    prev_l: f32,
    prev_r: f32,
    has_prev: bool,
}

impl StereoLinearResampler {
    pub fn new(src_rate: u32, dst_rate: u32) -> Result<Self, AudioError> {
        if src_rate == 0 || dst_rate == 0 || src_rate > MAX_RATE || dst_rate > MAX_RATE {
            return Err(AudioError::InvalidConfig("invalid resampler rate".into()));
        }
        if u64::from(dst_rate) > u64::from(src_rate) * u64::from(MAX_UPSAMPLE_RATIO) {
            return Err(AudioError::InvalidConfig(
                "upsampling ratio exceeds 1024x".into(),
            ));
        }
        let g = gcd(u64::from(src_rate), u64::from(dst_rate));
        let step_num = (u64::from(src_rate) / g) as i64;
        let step_den = (u64::from(dst_rate) / g) as i64;
        Ok(Self {
            src_rate,
            dst_rate,
            step_num,
            step_den,
            inv_den: 1.0 / (step_den as f64),
            phase_num: 0,
            prev_l: 0.0,
            prev_r: 0.0,
            has_prev: false,
        })
    }

    pub fn rates(&self) -> (u32, u32) {
        (self.src_rate, self.dst_rate)
    }

    pub fn reset(&mut self) {
        self.phase_num = 0;
        self.prev_l = 0.0;
        self.prev_r = 0.0;
        self.has_prev = false;
    }

    pub fn process(&mut self, in_l: &[f32], in_r: &[f32]) -> (Vec<f32>, Vec<f32>) {
        let n_in = in_l.len().min(in_r.len());
        let est =
            ((n_in as u64 * u64::from(self.dst_rate)) / u64::from(self.src_rate) + 4) as usize;
        let mut out_l = Vec::with_capacity(est);
        let mut out_r = Vec::with_capacity(est);
        self.process_into(in_l, in_r, &mut out_l, &mut out_r);
        (out_l, out_r)
    }

    pub fn process_into(
        &mut self,
        in_l: &[f32],
        in_r: &[f32],
        out_l: &mut Vec<f32>,
        out_r: &mut Vec<f32>,
    ) {
        let n_in = in_l.len().min(in_r.len());
        if n_in == 0 {
            return;
        }
        if self.src_rate == self.dst_rate {
            out_l.extend(in_l[..n_in].iter().map(|&v| clamp_unit(v)));
            out_r.extend(in_r[..n_in].iter().map(|&v| clamp_unit(v)));
            return;
        }

        let mut pos_num = self.phase_num;
        let max_num = ((n_in - 1) as i64) * self.step_den;
        let first_l = clamp_unit(in_l[0]);
        let first_r = clamp_unit(in_r[0]);

        if self.has_prev {
            while pos_num < 0 {
                let frac = ((pos_num + self.step_den) as f64 * self.inv_den) as f32;
                out_l.push(self.prev_l + (first_l - self.prev_l) * frac);
                out_r.push(self.prev_r + (first_r - self.prev_r) * frac);
                pos_num += self.step_num;
            }
        }
        while pos_num <= max_num {
            let lo = (pos_num / self.step_den) as usize;
            let rem = pos_num % self.step_den;
            let l0 = clamp_unit(in_l[lo]);
            let r0 = clamp_unit(in_r[lo]);
            if rem == 0 {
                out_l.push(l0);
                out_r.push(r0);
            } else {
                let frac = (rem as f64 * self.inv_den) as f32;
                let l1 = clamp_unit(in_l[lo + 1]);
                let r1 = clamp_unit(in_r[lo + 1]);
                out_l.push(l0 + (l1 - l0) * frac);
                out_r.push(r0 + (r1 - r0) * frac);
            }
            pos_num += self.step_num;
        }
        self.phase_num = pos_num - (n_in as i64) * self.step_den;
        self.prev_l = clamp_unit(in_l[n_in - 1]);
        self.prev_r = clamp_unit(in_r[n_in - 1]);
        self.has_prev = true;
    }
}

#[inline]
fn clamp_unit(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}
