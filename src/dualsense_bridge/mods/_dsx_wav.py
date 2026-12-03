"""Bounded RIFF/WAVE header prevalidation for DSX Type 10 Base64 haptic audio (Layer 3)."""

from __future__ import annotations

import struct

MAX_DSX_WAV_RESAMPLED_FRAMES: int = 48_000
_MIN_DSX_WAV_SAMPLE_RATE: int = 8_000
_MAX_DSX_WAV_SAMPLE_RATE: int = 192_000
_DSX_WAV_TARGET_SAMPLE_RATE: int = 48_000
_MAX_DSX_WAV_CHANNELS: int = 32
WAV_FMT_PCM: int = 0x0001
WAV_FMT_IEEE_FLOAT: int = 0x0003
WAV_FMT_EXTENSIBLE: int = 0xFFFE
EXTENSIBLE_SUBFORMATS: dict[bytes, int] = {
    bytes.fromhex("0100000000001000800000aa00389b71"): WAV_FMT_PCM,
    bytes.fromhex("0300000000001000800000aa00389b71"): WAV_FMT_IEEE_FLOAT,
}


def find_wav_chunks(raw: bytes) -> tuple[bytes, int]:
    fmt_chunk: bytes | None = None
    data_len: int | None = None
    offset = 12
    total = len(raw)
    while offset + 8 <= total:
        fourcc = raw[offset : offset + 4]
        chunk_size = struct.unpack_from("<I", raw, offset + 4)[0]
        payload_start = offset + 8
        payload_end = payload_start + chunk_size
        if fourcc == b"data":
            data_len = min(total, payload_end) - payload_start
        elif payload_end > total:
            break
        elif fourcc == b"fmt ":
            fmt_chunk = raw[payload_start:payload_end]
        if fmt_chunk is not None and data_len is not None:
            return fmt_chunk, data_len
        offset = payload_end + (chunk_size & 1)
    raise ValueError("Invalid WAV audio payload: missing fmt or data chunk")


def _resolve_extensible_fmt(fmt_chunk: bytes, fmt_tag: int, bits: int) -> tuple[int, int]:
    if fmt_tag != WAV_FMT_EXTENSIBLE:
        return fmt_tag, bits
    if len(fmt_chunk) < 40:
        raise ValueError("Invalid WAV audio payload: truncated WAVEFORMATEXTENSIBLE fmt chunk")
    cb_size, valid_bits = struct.unpack_from("<HH", fmt_chunk, 16)
    if cb_size < 22 or 18 + cb_size > len(fmt_chunk):
        raise ValueError(f"Invalid WAV audio payload: bad WAVEFORMATEXTENSIBLE cbSize {cb_size}")
    return EXTENSIBLE_SUBFORMATS.get(fmt_chunk[24:40], 0), valid_bits


def validate_wav_fmt_header(fmt_chunk: bytes, data_len: int) -> None:
    if len(fmt_chunk) < 16:
        raise ValueError("Invalid WAV audio payload: truncated fmt chunk")
    fmt_tag, channels, sample_rate, _byte_rate, block_align, bits = struct.unpack_from(
        "<HHIIHH", fmt_chunk, 0
    )
    eff_tag, valid_bits = _resolve_extensible_fmt(fmt_chunk, fmt_tag, bits)
    if eff_tag not in (WAV_FMT_PCM, WAV_FMT_IEEE_FLOAT):
        raise ValueError(f"Invalid WAV audio payload: unsupported format tag 0x{fmt_tag:04X}")
    if not 1 <= channels <= _MAX_DSX_WAV_CHANNELS:
        raise ValueError(f"Invalid WAV channel count: {channels}")
    if not _MIN_DSX_WAV_SAMPLE_RATE <= sample_rate <= _MAX_DSX_WAV_SAMPLE_RATE:
        raise ValueError(
            f"Invalid WAV sample rate {sample_rate}: expected "
            f"[{_MIN_DSX_WAV_SAMPLE_RATE}, {_MAX_DSX_WAV_SAMPLE_RATE}] Hz"
        )
    is_float = eff_tag == WAV_FMT_IEEE_FLOAT
    if bits not in ((32,) if is_float else (8, 16, 24, 32)):
        raise ValueError(f"Unsupported WAV bit depth: {bits}-bit")
    if fmt_tag == WAV_FMT_EXTENSIBLE:
        if is_float and valid_bits != bits:
            raise ValueError(
                f"Invalid WAV audio payload: float wValidBitsPerSample {valid_bits} != {bits}"
            )
        if not 1 <= valid_bits <= bits:
            raise ValueError(
                f"Invalid WAV audio payload: wValidBitsPerSample {valid_bits} not in [1, {bits}]"
            )
    expected_align = channels * (bits // 8)
    if block_align != expected_align:
        raise ValueError(
            f"Invalid WAV audio payload: nBlockAlign {block_align} != {expected_align}"
        )
    num_frames = data_len // block_align
    if num_frames * _DSX_WAV_TARGET_SAMPLE_RATE > MAX_DSX_WAV_RESAMPLED_FRAMES * sample_rate:
        raise ValueError(
            f"WAV audio payload exceeds {MAX_DSX_WAV_RESAMPLED_FRAMES} resampled 48kHz frame cap"
        )


def prevalidate_wav_bytes(raw: bytes) -> None:
    if not raw.startswith(b"RIFF"):
        return
    if len(raw) < 12 or raw[8:12] != b"WAVE":
        raise ValueError("Invalid WAV audio payload: malformed RIFF/WAVE header")
    fmt_chunk, data_len = find_wav_chunks(raw)
    validate_wav_fmt_header(fmt_chunk, data_len)
