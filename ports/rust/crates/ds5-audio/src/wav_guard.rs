#![deny(unsafe_code)]

//! Strict RIFF/WAVE prevalidation & bounded 48 kHz PCM decoder (SEC-007).
//! Rejects non-WAVE RIFF containers (AVI/WEBP), malformed chunks, and upsampling DoS payloads.

use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;

use crate::error::AudioError;
use crate::resampler::StereoLinearResampler;

pub const MAX_WAV_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_WAV_RESAMPLED_FRAMES: usize = (USB_AUDIO_SAMPLE_RATE as usize) * 15;

const WAV_FMT_PCM: u16 = 0x0001;
const WAV_FMT_IEEE_FLOAT: u16 = 0x0003;
const WAV_FMT_EXTENSIBLE: u16 = 0xFFFE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedWavMeta {
    pub format_tag: u16,
    pub channels: u16,
    pub sample_rate: u32,
    pub bits_per_sample: u16,
    pub data_offset: usize,
    pub data_len: usize,
    pub estimated_48k_frames: usize,
}

/// Strictly validates a RIFF/WAVE container and verifies that resampling to 48 kHz
/// stays within `max_48k_frames` (SEC-007).
pub fn validate_wav_container(
    raw: &[u8],
    max_48k_frames: usize,
) -> Result<ValidatedWavMeta, AudioError> {
    if raw.len() < 44 || raw.len() > MAX_WAV_BYTES {
        return Err(AudioError::InvalidConfig(
            "WAV payload empty, truncated, or exceeds byte cap".into(),
        ));
    }
    if &raw[0..4] != b"RIFF" || &raw[8..12] != b"WAVE" {
        return Err(AudioError::InvalidConfig(
            "non-WAVE RIFF container rejected".into(),
        ));
    }
    let cap_frames = max_48k_frames.min(MAX_WAV_RESAMPLED_FRAMES);
    let mut pos = 12usize;
    let mut fmt_meta: Option<(u16, u16, u32, u16)> = None;
    let mut data_span: Option<(usize, usize)> = None;

    while pos + 8 <= raw.len() {
        let id = &raw[pos..pos + 4];
        let size =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        pos += 8;
        if size > raw.len().saturating_sub(pos) {
            return Err(AudioError::InvalidConfig(
                "truncated WAV chunk beyond buffer".into(),
            ));
        }
        if id == b"fmt " && size >= 16 {
            let tag = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
            let ch = u16::from_le_bytes([raw[pos + 2], raw[pos + 3]]);
            let sr = u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]);
            let bits = u16::from_le_bytes([raw[pos + 14], raw[pos + 15]]);
            if !matches!(tag, WAV_FMT_PCM | WAV_FMT_IEEE_FLOAT | WAV_FMT_EXTENSIBLE)
                || !(1..=8).contains(&ch)
                || !(8_000..=192_000).contains(&sr)
                || !matches!(bits, 16 | 32)
            {
                return Err(AudioError::InvalidConfig(
                    "unsupported WAV format/channels/sample_rate/bits".into(),
                ));
            }
            fmt_meta = Some((tag, ch, sr, bits));
        } else if id == b"data" {
            data_span = Some((pos, size));
        }
        let step = size
            .checked_add(size & 1)
            .ok_or_else(|| AudioError::InvalidConfig("WAV chunk size overflow".into()))?;
        pos = pos.saturating_add(step);
    }

    let (format_tag, channels, sample_rate, bits_per_sample) =
        fmt_meta.ok_or_else(|| AudioError::InvalidConfig("WAV missing fmt chunk".into()))?;
    let (data_offset, data_len) =
        data_span.ok_or_else(|| AudioError::InvalidConfig("WAV missing data chunk".into()))?;
    let bytes_per_frame = usize::from(channels) * usize::from(bits_per_sample / 8);
    if bytes_per_frame == 0 || data_len < bytes_per_frame {
        return Err(AudioError::InvalidConfig(
            "WAV data chunk has zero complete frames".into(),
        ));
    }
    let src_frames = data_len / bytes_per_frame;
    let est_48k = ((src_frames as u128) * u128::from(USB_AUDIO_SAMPLE_RATE))
        .div_ceil(u128::from(sample_rate));
    if est_48k > cap_frames as u128 {
        return Err(AudioError::InvalidConfig(format!(
            "WAV resampled length {est_48k} exceeds 48 kHz frame cap {cap_frames}"
        )));
    }
    Ok(ValidatedWavMeta {
        format_tag,
        channels,
        sample_rate,
        bits_per_sample,
        data_offset,
        data_len,
        estimated_48k_frames: est_48k as usize,
    })
}

/// Decodes and resamples a validated PCM16/F32 WAV payload to bounded 48 kHz stereo buffers.
pub fn decode_wav_to_48k_stereo(
    raw: &[u8],
    max_48k_frames: usize,
) -> Result<(Vec<f32>, Vec<f32>), AudioError> {
    let meta = validate_wav_container(raw, max_48k_frames)?;
    let ch = usize::from(meta.channels);
    let bytes_per_sample = usize::from(meta.bits_per_sample / 8);
    let bytes_per_frame = ch * bytes_per_sample;
    let src_frames = meta.data_len / bytes_per_frame;
    let data = &raw[meta.data_offset..meta.data_offset + src_frames * bytes_per_frame];

    let mut left = Vec::with_capacity(src_frames);
    let mut right = Vec::with_capacity(src_frames);
    for frame in 0..src_frames {
        let base = frame * bytes_per_frame;
        let (l, r) = match (meta.format_tag, meta.bits_per_sample) {
            (WAV_FMT_IEEE_FLOAT, 32) => {
                let l = f32::from_le_bytes([
                    data[base],
                    data[base + 1],
                    data[base + 2],
                    data[base + 3],
                ]);
                let r = if ch >= 2 {
                    f32::from_le_bytes([
                        data[base + 4],
                        data[base + 5],
                        data[base + 6],
                        data[base + 7],
                    ])
                } else {
                    l
                };
                (l, r)
            }
            (_, 16) => {
                let l = f32::from(i16::from_le_bytes([data[base], data[base + 1]])) / 32768.0;
                let r = if ch >= 2 {
                    f32::from(i16::from_le_bytes([data[base + 2], data[base + 3]])) / 32768.0
                } else {
                    l
                };
                (l, r)
            }
            _ => {
                return Err(AudioError::InvalidConfig(
                    "unsupported WAV sample encoding".into(),
                ));
            }
        };
        left.push(if l.is_finite() {
            l.clamp(-1.0, 1.0)
        } else {
            0.0
        });
        right.push(if r.is_finite() {
            r.clamp(-1.0, 1.0)
        } else {
            0.0
        });
    }

    let mut resampler = StereoLinearResampler::new(meta.sample_rate, USB_AUDIO_SAMPLE_RATE)?;
    let (mut ol, mut or) = resampler.process(&left, &right);
    let cap = max_48k_frames.min(MAX_WAV_RESAMPLED_FRAMES);
    ol.truncate(cap);
    or.truncate(cap);
    Ok((ol, or))
}
