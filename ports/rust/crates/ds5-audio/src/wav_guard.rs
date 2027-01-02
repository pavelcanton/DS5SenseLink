#![deny(unsafe_code)]

//! Strict RIFF/WAVE prevalidation & bounded 48 kHz PCM/Float decoder (`SEC-007`, `SEC-014`, `PROTO-008`, `MATH-008`).
//! Rejects non-WAVE RIFF containers (AVI/WEBP), malformed/duplicate chunks, mismatched RIFF sizes,
//! invalid `WAVEFORMATEXTENSIBLE` SubFormat GUIDs, and upsampling DoS payloads, while folding
//! `3..=8` surround channels (including Center & LFE subwoofer bass) cleanly into stereo.

use ds5_protocol::constants::USB_AUDIO_SAMPLE_RATE;

use crate::error::AudioError;
use crate::resampler::{StereoLinearResampler, downmix_frame_to_stereo};

pub const MAX_WAV_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_WAV_RESAMPLED_FRAMES: usize = (USB_AUDIO_SAMPLE_RATE as usize) * 15;

const WAV_FMT_PCM: u16 = 0x0001;
const WAV_FMT_IEEE_FLOAT: u16 = 0x0003;
const WAV_FMT_EXTENSIBLE: u16 = 0xFFFE;

// KSDATAFORMAT_SUBTYPE_PCM: 00000001-0000-0010-8000-00aa00389b71
const KSDATAFORMAT_SUBTYPE_PCM_LE: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];
// KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: 00000003-0000-0010-8000-00aa00389b71
const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_LE: [u8; 16] = [
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WavEncoding {
    Pcm8,
    Pcm16,
    Pcm24,
    Pcm32,
    Float32,
}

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

fn parse_fmt_chunk(chunk: &[u8]) -> Result<(u16, u16, u32, u16, WavEncoding), AudioError> {
    if chunk.len() < 16 {
        return Err(AudioError::InvalidConfig(
            "malformed WAV fmt chunk (< 16 bytes)".into(),
        ));
    }
    let tag = u16::from_le_bytes([chunk[0], chunk[1]]);
    let ch = u16::from_le_bytes([chunk[2], chunk[3]]);
    let sr = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
    let block_align = u16::from_le_bytes([chunk[12], chunk[13]]);
    let bits = u16::from_le_bytes([chunk[14], chunk[15]]);

    if !(1..=8).contains(&ch) || !(8_000..=192_000).contains(&sr) {
        return Err(AudioError::InvalidConfig(
            "unsupported WAV channels or sample_rate".into(),
        ));
    }

    let is_float = match tag {
        WAV_FMT_PCM => false,
        WAV_FMT_IEEE_FLOAT => true,
        WAV_FMT_EXTENSIBLE => {
            if chunk.len() < 40 {
                return Err(AudioError::InvalidConfig(
                    "WAVEFORMATEXTENSIBLE fmt chunk must be >= 40 bytes".into(),
                ));
            }
            let cb_size = u16::from_le_bytes([chunk[16], chunk[17]]);
            if cb_size < 22 || 18usize.saturating_add(usize::from(cb_size)) > chunk.len() {
                return Err(AudioError::InvalidConfig(
                    "invalid WAVEFORMATEXTENSIBLE cbSize".into(),
                ));
            }
            let valid_bits = u16::from_le_bytes([chunk[18], chunk[19]]);
            if valid_bits == 0 || valid_bits > bits {
                return Err(AudioError::InvalidConfig(
                    "WAVEFORMATEXTENSIBLE wValidBitsPerSample out of range".into(),
                ));
            }
            let subformat = &chunk[24..40];
            if subformat == KSDATAFORMAT_SUBTYPE_PCM_LE {
                false
            } else if subformat == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT_LE {
                if valid_bits != bits {
                    return Err(AudioError::InvalidConfig(
                        "WAVEFORMATEXTENSIBLE float wValidBitsPerSample mismatch".into(),
                    ));
                }
                true
            } else {
                return Err(AudioError::InvalidConfig(
                    "unsupported WAVEFORMATEXTENSIBLE SubFormat GUID".into(),
                ));
            }
        }
        _ => {
            return Err(AudioError::InvalidConfig(format!(
                "unsupported WAV format tag 0x{tag:04X}"
            )));
        }
    };

    let encoding = match (is_float, bits) {
        (false, 8) => WavEncoding::Pcm8,
        (false, 16) => WavEncoding::Pcm16,
        (false, 24) => WavEncoding::Pcm24,
        (false, 32) => WavEncoding::Pcm32,
        (true, 32) => WavEncoding::Float32,
        _ => {
            return Err(AudioError::InvalidConfig(format!(
                "invalid WAV encoding combination (float={is_float}, bits={bits})"
            )));
        }
    };

    let expected_align = ch
        .checked_mul(bits / 8)
        .ok_or_else(|| AudioError::InvalidConfig("WAV block_align overflow".into()))?;
    if block_align == 0 || block_align != expected_align {
        return Err(AudioError::InvalidConfig(format!(
            "WAV nBlockAlign mismatch: got {block_align}, expected {expected_align}"
        )));
    }

    Ok((tag, ch, sr, bits, encoding))
}

fn validate_wav_internal(
    raw: &[u8],
    max_48k_frames: usize,
) -> Result<(ValidatedWavMeta, WavEncoding), AudioError> {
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
    let riff_size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let expected_len = 8usize
        .checked_add(riff_size)
        .ok_or_else(|| AudioError::InvalidConfig("RIFF size overflow".into()))?;
    if riff_size < 36 || expected_len != raw.len() {
        return Err(AudioError::InvalidConfig(
            "RIFF chunkSize mismatch or trailing garbage bytes".into(),
        ));
    }

    let cap_frames = max_48k_frames.min(MAX_WAV_RESAMPLED_FRAMES);
    let mut pos = 12usize;
    let mut fmt_meta: Option<(u16, u16, u32, u16, WavEncoding)> = None;
    let mut data_span: Option<(usize, usize)> = None;

    while pos < raw.len() {
        if raw.len() - pos < 8 {
            return Err(AudioError::InvalidConfig(
                "truncated RIFF subchunk header or trailing garbage".into(),
            ));
        }
        let id = &raw[pos..pos + 4];
        let size =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        pos += 8;
        let rem = raw.len() - pos;
        if size > rem {
            return Err(AudioError::InvalidConfig(
                "truncated WAV chunk beyond buffer".into(),
            ));
        }
        let step = size
            .checked_add(size & 1)
            .ok_or_else(|| AudioError::InvalidConfig("WAV chunk size overflow".into()))?;
        if step > rem {
            return Err(AudioError::InvalidConfig(
                "WAV odd-sized chunk missing required RIFF pad byte".into(),
            ));
        }

        if id == b"fmt " {
            if fmt_meta.is_some() {
                return Err(AudioError::InvalidConfig(
                    "duplicate WAV fmt chunk rejected".into(),
                ));
            }
            fmt_meta = Some(parse_fmt_chunk(&raw[pos..pos + size])?);
        } else if id == b"data" {
            if data_span.is_some() {
                return Err(AudioError::InvalidConfig(
                    "duplicate WAV data chunk rejected".into(),
                ));
            }
            data_span = Some((pos, size));
        }
        pos += step;
    }

    let (format_tag, channels, sample_rate, bits_per_sample, encoding) =
        fmt_meta.ok_or_else(|| AudioError::InvalidConfig("WAV missing fmt chunk".into()))?;
    let (data_offset, data_len) =
        data_span.ok_or_else(|| AudioError::InvalidConfig("WAV missing data chunk".into()))?;
    let bytes_per_frame = usize::from(channels) * usize::from(bits_per_sample / 8);
    if bytes_per_frame == 0 || data_len < bytes_per_frame || !data_len.is_multiple_of(bytes_per_frame)
    {
        return Err(AudioError::InvalidConfig(
            "WAV data chunk empty or contains misaligned partial frame".into(),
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
    Ok((
        ValidatedWavMeta {
            format_tag,
            channels,
            sample_rate,
            bits_per_sample,
            data_offset,
            data_len,
            estimated_48k_frames: est_48k as usize,
        },
        encoding,
    ))
}

/// Strictly validates a RIFF/WAVE container and verifies that resampling to 48 kHz
/// stays within `max_48k_frames` (`SEC-007`, `SEC-014`, `PROTO-008`).
pub fn validate_wav_container(
    raw: &[u8],
    max_48k_frames: usize,
) -> Result<ValidatedWavMeta, AudioError> {
    validate_wav_internal(raw, max_48k_frames).map(|(meta, _)| meta)
}

#[inline]
fn decode_sample(bytes: &[u8], encoding: WavEncoding) -> f32 {
    let v = match encoding {
        WavEncoding::Pcm8 => (f32::from(bytes[0]) - 128.0) / 128.0,
        WavEncoding::Pcm16 => f32::from(i16::from_le_bytes([bytes[0], bytes[1]])) / 32_768.0,
        WavEncoding::Pcm24 => {
            let signed = i32::from_le_bytes([0, bytes[0], bytes[1], bytes[2]]) >> 8;
            (signed as f32) / 8_388_608.0
        }
        WavEncoding::Pcm32 => {
            (i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as f64 / 2_147_483_648.0)
                as f32
        }
        WavEncoding::Float32 => f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
    };
    if v.is_finite() {
        v.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

/// Decodes, downmixes (`1..=8` channels including Center/LFE), and resamples (with tail flush)
/// any validated WAV payload to bounded 48 kHz stereo buffers.
pub fn decode_wav_to_48k_stereo(
    raw: &[u8],
    max_48k_frames: usize,
) -> Result<(Vec<f32>, Vec<f32>), AudioError> {
    let (meta, encoding) = validate_wav_internal(raw, max_48k_frames)?;
    let ch = usize::from(meta.channels);
    let bytes_per_sample = usize::from(meta.bits_per_sample / 8);
    let bytes_per_frame = ch * bytes_per_sample;
    let src_frames = meta.data_len / bytes_per_frame;
    let data = &raw[meta.data_offset..meta.data_offset + src_frames * bytes_per_frame];

    let mut left = Vec::with_capacity(src_frames);
    let mut right = Vec::with_capacity(src_frames);
    let mut ch_scratch = [0.0f32; 8];

    for frame_bytes in data.chunks_exact(bytes_per_frame) {
        for (c, sample_bytes) in frame_bytes.chunks_exact(bytes_per_sample).enumerate() {
            ch_scratch[c] = decode_sample(sample_bytes, encoding);
        }
        let (l, r) = downmix_frame_to_stereo(&ch_scratch[..ch]);
        left.push(l);
        right.push(r);
    }

    let mut resampler = StereoLinearResampler::new(meta.sample_rate, USB_AUDIO_SAMPLE_RATE)?;
    let (mut ol, mut or) = resampler.process(&left, &right);
    resampler.flush_into(&mut ol, &mut or);
    let cap = max_48k_frames.min(MAX_WAV_RESAMPLED_FRAMES);
    ol.truncate(cap);
    or.truncate(cap);
    Ok((ol, or))
}
