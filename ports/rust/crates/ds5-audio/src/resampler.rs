#![deny(unsafe_code)]

//! Zero-drift exact-rational streaming stereo linear resampler, fixed-capacity RT stereo
//! ring buffer (`PERF-006`), and normalized multi-channel surround downmixer (`SEC-014`/`HW-005`).

use std::f32::consts::FRAC_1_SQRT_2;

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

/// Pre-allocated fixed-capacity stereo ring buffer eliminating `Vec::drain` $O(N)$ shifts
/// and heap allocations on MMCSS Pro Audio RT threads (`PERF-006`, `CONCURRENCY-004`).
pub(crate) struct FixedStereoRing {
    buf_l: Box<[f32]>,
    buf_r: Box<[f32]>,
    head: usize,
    len: usize,
}

impl FixedStereoRing {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buf_l: vec![0.0; cap].into_boxed_slice(),
            buf_r: vec![0.0; cap].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(crate) fn push_pair(&mut self, l: f32, r: f32) {
        let cap = self.buf_l.len();
        if self.len == cap {
            // Bounded RT queue: overwrite oldest unread sample rather than growing heap.
            self.buf_l[self.head] = l;
            self.buf_r[self.head] = r;
            self.head = (self.head + 1) % cap;
        } else {
            let tail = (self.head + self.len) % cap;
            self.buf_l[tail] = l;
            self.buf_r[tail] = r;
            self.len += 1;
        }
    }

    pub(crate) fn pop_into(&mut self, out_l: &mut [f32], out_r: &mut [f32]) -> usize {
        let take = self.len.min(out_l.len()).min(out_r.len());
        if take == 0 {
            return 0;
        }
        let cap = self.buf_l.len();
        let first = take.min(cap - self.head);
        out_l[..first].copy_from_slice(&self.buf_l[self.head..self.head + first]);
        out_r[..first].copy_from_slice(&self.buf_r[self.head..self.head + first]);
        let rem = take - first;
        if rem > 0 {
            out_l[first..take].copy_from_slice(&self.buf_l[..rem]);
            out_r[first..take].copy_from_slice(&self.buf_r[..rem]);
        }
        self.head = (self.head + take) % cap;
        self.len -= take;
        if self.len == 0 {
            self.head = 0;
        }
        take
    }
}

/// Peak-safe normalized ITU-R BS.775 stereo downmixer preserving Center (`ch[2]`),
/// LFE subwoofer bass (`ch[3]`), and Rear/Side surround channels (`ch[4..8]`).
#[inline]
pub(crate) fn downmix_frame_to_stereo(frame: &[f32]) -> (f32, f32) {
    #[inline]
    fn clean(v: f32) -> f32 {
        if v.is_finite() {
            v.clamp(-1.0, 1.0)
        } else {
            0.0
        }
    }

    let k = FRAC_1_SQRT_2;
    match frame.len() {
        0 => (0.0, 0.0),
        1 => {
            let m = clean(frame[0]);
            (m, m)
        }
        2 => (clean(frame[0]), clean(frame[1])),
        3 => {
            // 2.1 / 3.0 [FL, FR, FC_or_LFE]
            let norm = 1.0 / (1.0 + k);
            let mid = k * clean(frame[2]);
            (
                ((clean(frame[0]) + mid) * norm).clamp(-1.0, 1.0),
                ((clean(frame[1]) + mid) * norm).clamp(-1.0, 1.0),
            )
        }
        4 => {
            // Quad [FL, FR, BL, BR]
            let norm = 1.0 / (1.0 + k);
            (
                ((clean(frame[0]) + k * clean(frame[2])) * norm).clamp(-1.0, 1.0),
                ((clean(frame[1]) + k * clean(frame[3])) * norm).clamp(-1.0, 1.0),
            )
        }
        5 => {
            // 5.0 [FL, FR, FC, BL, BR]
            let norm = 1.0 / (1.0 + 2.0 * k);
            let fc = k * clean(frame[2]);
            (
                ((clean(frame[0]) + fc + k * clean(frame[3])) * norm).clamp(-1.0, 1.0),
                ((clean(frame[1]) + fc + k * clean(frame[4])) * norm).clamp(-1.0, 1.0),
            )
        }
        6 => {
            // 5.1 SMPTE [FL, FR, FC, LFE, BL, BR]
            let norm = 1.0 / (1.0 + 3.0 * k);
            let center_lfe = k * (clean(frame[2]) + clean(frame[3]));
            (
                ((clean(frame[0]) + center_lfe + k * clean(frame[4])) * norm).clamp(-1.0, 1.0),
                ((clean(frame[1]) + center_lfe + k * clean(frame[5])) * norm).clamp(-1.0, 1.0),
            )
        }
        7 => {
            // 6.1 [FL, FR, FC, LFE, BC, SL, SR]
            let norm = 1.0 / (1.0 + 3.0 * k + 0.5);
            let mid = k * (clean(frame[2]) + clean(frame[3])) + 0.5 * clean(frame[4]);
            (
                ((clean(frame[0]) + mid + k * clean(frame[5])) * norm).clamp(-1.0, 1.0),
                ((clean(frame[1]) + mid + k * clean(frame[6])) * norm).clamp(-1.0, 1.0),
            )
        }
        _ => {
            // 7.1+ SMPTE [FL, FR, FC, LFE, BL, BR, SL, SR, ...]
            let norm = 1.0 / (1.0 + 4.0 * k);
            let center_lfe = k * (clean(frame[2]) + clean(frame[3]));
            let l = clean(frame[0]) + center_lfe + k * (clean(frame[4]) + clean(frame[6]));
            let r = clean(frame[1]) + center_lfe + k * (clean(frame[5]) + clean(frame[7]));
            ((l * norm).clamp(-1.0, 1.0), (r * norm).clamp(-1.0, 1.0))
        }
    }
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
        self.process_with_sink(in_l, in_r, |l, r| {
            out_l.push(l);
            out_r.push(r);
        });
    }

    /// Zero-allocation RT streaming resample directly into a fixed-capacity stereo ring buffer.
    pub(crate) fn process_into_ring(
        &mut self,
        in_l: &[f32],
        in_r: &[f32],
        ring: &mut FixedStereoRing,
    ) {
        self.process_with_sink(in_l, in_r, |l, r| ring.push_pair(l, r));
    }

    /// Drain the final fractional interpolation tail at end-of-stream (`MATH-008`) and reset state.
    pub fn flush_into(&mut self, out_l: &mut Vec<f32>, out_r: &mut Vec<f32>) {
        if self.src_rate != self.dst_rate && self.has_prev {
            while self.phase_num < 0 {
                out_l.push(self.prev_l);
                out_r.push(self.prev_r);
                self.phase_num += self.step_num;
            }
        }
        self.reset();
    }

    /// Drain and return any remaining fractional tail frames at end-of-stream (`MATH-008`).
    pub fn flush(&mut self) -> (Vec<f32>, Vec<f32>) {
        let cap = if self.has_prev && self.phase_num < 0 {
            ((-self.phase_num) / self.step_num + 2) as usize
        } else {
            0
        };
        let mut out_l = Vec::with_capacity(cap);
        let mut out_r = Vec::with_capacity(cap);
        self.flush_into(&mut out_l, &mut out_r);
        (out_l, out_r)
    }

    fn process_with_sink<F: FnMut(f32, f32)>(&mut self, in_l: &[f32], in_r: &[f32], mut emit: F) {
        let n_in = in_l.len().min(in_r.len());
        if n_in == 0 {
            return;
        }
        if self.src_rate == self.dst_rate {
            for i in 0..n_in {
                emit(clamp_unit(in_l[i]), clamp_unit(in_r[i]));
            }
            return;
        }

        let mut pos_num = self.phase_num;
        let max_num = ((n_in - 1) as i64) * self.step_den;
        let first_l = clamp_unit(in_l[0]);
        let first_r = clamp_unit(in_r[0]);

        if self.has_prev {
            while pos_num < 0 {
                let frac = ((pos_num + self.step_den) as f64 * self.inv_den) as f32;
                emit(
                    self.prev_l + (first_l - self.prev_l) * frac,
                    self.prev_r + (first_r - self.prev_r) * frac,
                );
                pos_num += self.step_num;
            }
        }
        while pos_num <= max_num {
            let lo = (pos_num / self.step_den) as usize;
            let rem = pos_num % self.step_den;
            let l0 = clamp_unit(in_l[lo]);
            let r0 = clamp_unit(in_r[lo]);
            if rem == 0 {
                emit(l0, r0);
            } else {
                let frac = (rem as f64 * self.inv_den) as f32;
                let l1 = clamp_unit(in_l[lo + 1]);
                let r1 = clamp_unit(in_r[lo + 1]);
                emit(l0 + (l1 - l0) * frac, r0 + (r1 - r0) * frac);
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
