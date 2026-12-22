"""Audio endpoint enumeration, Win10 19045 loopback detection, and safe WAV/PCM decode."""

from __future__ import annotations

import array
import base64
import binascii
import ctypes
import math
import struct
import sys
from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.audio.wasapi_com import _load_system_dll
from dualsense_bridge.protocol.constants import (
    USB_AUDIO_CHANNEL_MASK,
    USB_AUDIO_OUT_CHANNELS,
    USB_AUDIO_SAMPLE_RATE,
)

WIN11_PROCESS_LOOPBACK_MIN_BUILD: int = 20348
MAX_BASE64_AUDIO_BYTES: int = 262_144  # 256 KiB hard safety cap
MAX_WAV_RESAMPLED_FRAMES: int = 480_000  # 10.0 s @ 48 kHz cap (2x 5s burst cap; blocks 1 kHz DoS)

_U8_VAL_LUT: tuple[float, ...] = tuple((b - 128) / 128.0 for b in range(256))
_U8_MONO_LUT: tuple[tuple[float, float], ...] = tuple((v, v) for v in _U8_VAL_LUT)
_INV_I16: float = 1.0 / 32768.0
_INV_I24: float = 1.0 / 8_388_608.0
_INV_I32: float = 1.0 / 2_147_483_648.0
_WAV_FMT_PCM: int = 0x0001
_WAV_FMT_IEEE_FLOAT: int = 0x0003
_WAV_FMT_EXTENSIBLE: int = 0xFFFE
_KSDATAFORMAT_PCM_GUID: bytes = bytes.fromhex("0100000000001000800000aa00389b71")
_KSDATAFORMAT_FLOAT_GUID: bytes = bytes.fromhex("0300000000001000800000aa00389b71")
_EXTENSIBLE_SUBFORMATS: dict[bytes, int] = {
    _KSDATAFORMAT_PCM_GUID: _WAV_FMT_PCM,
    _KSDATAFORMAT_FLOAT_GUID: _WAV_FMT_IEEE_FLOAT,
}
_MIN_WAV_SAMPLE_RATE: int = 1_000
_MAX_WAV_SAMPLE_RATE: int = 768_000
_MAX_WAV_CHANNELS: int = 32
_CENTER_WEIGHT: float = math.sqrt(0.5)
_LEFT_SPEAKER_MASK: int = (
    0x0000_0001 | 0x0000_0010 | 0x0000_0040 | 0x0000_0200 | 0x0000_1000 | 0x0000_8000
)
_RIGHT_SPEAKER_MASK: int = (
    0x0000_0002 | 0x0000_0020 | 0x0000_0080 | 0x0000_0400 | 0x0000_4000 | 0x0002_0000
)
_DEFAULT_CHANNEL_MASKS: dict[int, int] = {
    3: 0x0007,  # FL, FR, FC
    4: 0x0033,  # FL, FR, BL, BR
    5: 0x0037,  # FL, FR, FC, BL, BR
    6: 0x003F,  # FL, FR, FC, LFE, BL, BR
    7: 0x070F,  # FL, FR, FC, LFE, BC, SL, SR
    8: 0x063F,  # FL, FR, FC, LFE, BL, BR, SL, SR
}

LoopbackMode = Literal["process_loopback", "system_loopback_fallback", "unavailable"]


@dataclass(frozen=True, slots=True)
class LoopbackCapability:
    """Detected OS audio loopback capability (Win10 19045 vs Win11 20348+ aware)."""

    os_build: int
    mode: LoopbackMode
    process_loopback_supported: bool
    warning: str | None


@dataclass(frozen=True, slots=True)
class AudioEndpointInfo:
    """Enumerated Windows audio playback or capture endpoint."""

    device_id: int
    name: str
    direction: Literal["output", "input"]
    channels: int
    is_dualsense: bool


@dataclass(frozen=True, slots=True)
class PcmAudioBuffer:
    """Decoded PCM/float audio payload normalized into stereo float frames."""

    sample_rate: int
    channels: int
    stereo_frames: tuple[tuple[float, float], ...]


def get_windows_build_number() -> int:
    """Return Windows build number (0 on non-Windows platforms)."""
    if sys.platform != "win32":
        return 0
    return int(sys.getwindowsversion().build)


def detect_loopback_capability(os_build: int | None = None) -> LoopbackCapability:
    """Determine whether per-process WASAPI loopback is supported on this OS build."""
    if os_build is not None and (isinstance(os_build, bool) or not isinstance(os_build, int)):
        raise ValueError(f"os_build must be an integer or None, got {os_build!r}")
    build = get_windows_build_number() if os_build is None else os_build
    if build <= 0:
        return LoopbackCapability(
            os_build=build,
            mode="unavailable",
            process_loopback_supported=False,
            warning="Захват звука WASAPI недоступен на этой платформе (требуется Windows).",
        )
    if build >= WIN11_PROCESS_LOOPBACK_MIN_BUILD:
        return LoopbackCapability(
            os_build=build,
            mode="process_loopback",
            process_loopback_supported=True,
            warning=None,
        )
    return LoopbackCapability(
        os_build=build,
        mode="system_loopback_fallback",
        process_loopback_supported=False,
        warning=(
            f"Windows сборки {build} (< {WIN11_PROCESS_LOOPBACK_MIN_BUILD}) не поддерживает "
            "изолированный захват процесса WASAPI. Используется системный захват звука "
            "(звуки Discord и браузера тоже могут передаваться в виброотдачу)."
        ),
    )


def decode_base64_audio(
    b64_data: str,
    *,
    max_bytes: int = MAX_BASE64_AUDIO_BYTES,
    default_sample_rate: int = USB_AUDIO_SAMPLE_RATE,
) -> PcmAudioBuffer:
    """Safely decode a base64 WAV (8/16/24/32-bit PCM, 32-bit IEEE float,
    WAVEFORMATEXTENSIBLE, and multi-channel stereo downmix) or raw 16-bit stereo PCM.
    """
    if not isinstance(b64_data, str):
        raise ValueError(f"b64_data must be a str, got {type(b64_data).__name__}")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError(f"max_bytes must be a positive integer, got {max_bytes!r}")
    if (
        isinstance(default_sample_rate, bool)
        or not isinstance(default_sample_rate, int)
        or not _MIN_WAV_SAMPLE_RATE <= default_sample_rate <= _MAX_WAV_SAMPLE_RATE
    ):
        raise ValueError(
            f"default_sample_rate must be an integer in "
            f"[{_MIN_WAV_SAMPLE_RATE}, {_MAX_WAV_SAMPLE_RATE}], got {default_sample_rate!r}"
        )
    if len(b64_data) > max_bytes * 4:
        raise ValueError(f"Base64 audio payload exceeds safety limit ({max_bytes} decoded bytes)")
    compact = "".join(b64_data.split())
    if not compact:
        raise ValueError("Empty base64 audio payload")
    # Pre-check encoded length before allocating decoded buffer
    if len(compact) > (max_bytes * 4 // 3) + 16:
        raise ValueError(f"Base64 audio payload exceeds safety limit ({max_bytes} decoded bytes)")
    try:
        raw = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Malformed base64 audio payload") from exc
    if len(raw) > max_bytes:
        raise ValueError(f"Decoded audio payload exceeds safety limit ({len(raw)} > {max_bytes})")
    if raw.startswith(b"RIFF"):
        if len(raw) < 12 or raw[8:12] != b"WAVE":
            raise ValueError("Invalid WAV audio payload: malformed RIFF/WAVE header")
        return _decode_wav_bytes(raw)
    return _decode_raw_pcm(raw, sample_rate=default_sample_rate, channels=2, sampwidth=2)


def _parse_wav_chunks(raw: bytes) -> tuple[bytes, bytes]:
    fmt_chunk: bytes | None = None
    data_chunk: bytes | None = None
    offset = 12
    total = len(raw)
    while offset + 8 <= total:
        fourcc = raw[offset : offset + 4]
        chunk_size = struct.unpack_from("<I", raw, offset + 4)[0]
        payload_start = offset + 8
        payload_end = payload_start + chunk_size
        if fourcc == b"data":
            data_chunk = raw[payload_start : min(total, payload_end)]
        elif payload_end > total:
            break
        elif fourcc == b"fmt ":
            fmt_chunk = raw[payload_start:payload_end]
        if fmt_chunk is not None and data_chunk is not None:
            return fmt_chunk, data_chunk
        offset = payload_end + (chunk_size & 1)
    raise ValueError("Invalid WAV audio payload: missing fmt or data chunk")


def _parse_extensible_fmt(fmt_chunk: bytes) -> tuple[int, int, int]:
    if len(fmt_chunk) < 40:
        raise ValueError("Invalid WAV audio payload: truncated WAVEFORMATEXTENSIBLE fmt chunk")
    cb_size, valid_bits, channel_mask = struct.unpack_from("<HHI", fmt_chunk, 16)
    if cb_size < 22 or 18 + cb_size > len(fmt_chunk):
        raise ValueError(f"Invalid WAV audio payload: bad WAVEFORMATEXTENSIBLE cbSize {cb_size}")
    eff_tag = _EXTENSIBLE_SUBFORMATS.get(fmt_chunk[24:40], 0)
    return eff_tag, valid_bits, channel_mask


def _validate_wav_bits(fmt_tag: int, is_float: bool, bits: int, valid_bits: int) -> None:
    allowed_bits = (32,) if is_float else (8, 16, 24, 32)
    if bits not in allowed_bits:
        raise ValueError(f"Unsupported WAV bit depth: {bits}-bit")
    if fmt_tag != _WAV_FMT_EXTENSIBLE:
        return
    if is_float and valid_bits != bits:
        raise ValueError(
            f"Invalid WAV audio payload: float wValidBitsPerSample {valid_bits} != {bits}"
        )
    if not 1 <= valid_bits <= bits:
        raise ValueError(
            f"Invalid WAV audio payload: wValidBitsPerSample {valid_bits} not in [1, {bits}]"
        )


def _parse_wav_fmt(fmt_chunk: bytes) -> tuple[int, int, int, bool, int, int]:
    if len(fmt_chunk) < 16:
        raise ValueError("Invalid WAV audio payload: truncated fmt chunk")
    fmt_tag, channels, sample_rate, _byte_rate, block_align, bits = struct.unpack_from(
        "<HHIIHH", fmt_chunk, 0
    )
    if fmt_tag == _WAV_FMT_EXTENSIBLE:
        eff_tag, valid_bits, channel_mask = _parse_extensible_fmt(fmt_chunk)
    else:
        eff_tag, valid_bits, channel_mask = fmt_tag, bits, 0
    if eff_tag not in (_WAV_FMT_PCM, _WAV_FMT_IEEE_FLOAT):
        raise ValueError(f"Invalid WAV audio payload: unsupported format tag 0x{fmt_tag:04X}")
    if not 1 <= channels <= _MAX_WAV_CHANNELS:
        raise ValueError(f"Invalid WAV channel count: {channels}")
    if not _MIN_WAV_SAMPLE_RATE <= sample_rate <= _MAX_WAV_SAMPLE_RATE:
        raise ValueError(f"Invalid WAV sample rate: {sample_rate}")
    is_float = eff_tag == _WAV_FMT_IEEE_FLOAT
    _validate_wav_bits(fmt_tag, is_float, bits, valid_bits)
    expected_align = channels * (bits // 8)
    if block_align != expected_align:
        raise ValueError(
            f"Invalid WAV audio payload: nBlockAlign {block_align} != {expected_align}"
        )
    return channels, sample_rate, bits, is_float, valid_bits, channel_mask


def _decode_wav_bytes(raw: bytes) -> PcmAudioBuffer:
    fmt_chunk, data_chunk = _parse_wav_chunks(raw)
    channels, sample_rate, bits, is_float, valid_bits, channel_mask = _parse_wav_fmt(fmt_chunk)
    block_align = channels * (bits // 8)
    num_frames = len(data_chunk) // block_align
    if num_frames * USB_AUDIO_SAMPLE_RATE > MAX_WAV_RESAMPLED_FRAMES * sample_rate:
        raise ValueError(
            f"WAV audio payload exceeds {MAX_WAV_RESAMPLED_FRAMES} resampled 48kHz frame cap"
        )
    return _decode_raw_pcm(
        data_chunk,
        sample_rate=sample_rate,
        channels=channels,
        sampwidth=bits // 8,
        is_float=is_float,
        valid_bits=valid_bits,
        channel_mask=channel_mask,
    )


def _decode_24bit_samples(data: bytes, mask: int = -1) -> list[float]:
    inv24 = _INV_I24
    out: list[float] = []
    append_v = out.append
    for i in range(0, len(data), 3):
        raw_u = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16)
        signed = raw_u - 0x1000000 if raw_u >= 0x800000 else raw_u
        append_v((signed & mask) * inv24 if mask != -1 else signed * inv24)
    return out


def _decode_pcm_samples(
    data: bytes, sampwidth: int, is_float: bool, valid_bits: int = 0
) -> list[float]:
    if is_float:
        f_arr = array.array("f")
        f_arr.frombytes(data)
        if sys.byteorder != "little":
            f_arr.byteswap()
        isfinite = math.isfinite
        return [
            (1.0 if s > 1.0 else (-1.0 if s < -1.0 else s)) if isfinite(s) else 0.0 for s in f_arr
        ]
    bits = sampwidth * 8
    mask = ~((1 << (bits - valid_bits)) - 1) if 0 < valid_bits < bits else -1
    if sampwidth == 2:
        h_arr = array.array("h")
        h_arr.frombytes(data)
        if sys.byteorder != "little":
            h_arr.byteswap()
        inv16 = _INV_I16
        return [(s & mask) * inv16 for s in h_arr] if mask != -1 else [s * inv16 for s in h_arr]
    if sampwidth == 3:
        return _decode_24bit_samples(data, mask)
    i_arr = array.array("i")
    i_arr.frombytes(data)
    if sys.byteorder != "little":
        i_arr.byteswap()
    inv32 = _INV_I32
    return [(s & mask) * inv32 for s in i_arr] if mask != -1 else [s * inv32 for s in i_arr]


def _build_downmix_weights(channels: int, channel_mask: int) -> tuple[tuple[float, float], ...]:
    mask = (
        channel_mask
        if channel_mask > 0 and channel_mask.bit_count() == channels
        else _DEFAULT_CHANNEL_MASKS.get(channels, 0)
    )
    raw: list[tuple[float, float]] = []
    if mask:
        rem = mask
        while rem:
            bit = rem & -rem
            rem ^= bit
            if bit & _LEFT_SPEAKER_MASK:
                raw.append((1.0, 0.0))
            elif bit & _RIGHT_SPEAKER_MASK:
                raw.append((0.0, 1.0))
            else:
                raw.append((_CENTER_WEIGHT, _CENTER_WEIGHT))
    else:
        for idx in range(channels):
            if channels % 2 == 1 and idx == channels - 1:
                raw.append((_CENTER_WEIGHT, _CENTER_WEIGHT))
            elif idx % 2 == 0:
                raw.append((1.0, 0.0))
            else:
                raw.append((0.0, 1.0))
    scale = max(sum(w[0] for w in raw), sum(w[1] for w in raw))
    inv = 1.0 / scale if scale > 0.0 else 0.0
    return tuple((wl * inv, wr * inv) for wl, wr in raw)


def _fold_channels_to_stereo(
    vals: list[float], channels: int, channel_mask: int = 0
) -> tuple[tuple[float, float], ...]:
    if channels == 1:
        return tuple(zip(vals, vals, strict=True))
    if channels == 2 and (channel_mask in (0, 0x0003) or channel_mask.bit_count() != 2):
        return tuple(zip(vals[0::2], vals[1::2], strict=True))
    weights = _build_downmix_weights(channels, channel_mask)
    l_w = tuple(w[0] for w in weights)
    r_w = tuple(w[1] for w in weights)
    out: list[tuple[float, float]] = []
    append_f = out.append
    for i in range(0, len(vals), channels):
        sl = sr = 0.0
        for c in range(channels):
            v = vals[i + c]
            sl += v * l_w[c]
            sr += v * r_w[c]
        sl = 1.0 if sl > 1.0 else (-1.0 if sl < -1.0 else sl)
        sr = 1.0 if sr > 1.0 else (-1.0 if sr < -1.0 else sr)
        append_f((sl, sr))
    return tuple(out)


def _decode_raw_pcm(
    raw: bytes,
    *,
    sample_rate: int,
    channels: int,
    sampwidth: int,
    is_float: bool = False,
    valid_bits: int = 0,
    channel_mask: int = 0,
) -> PcmAudioBuffer:
    frame_bytes = channels * sampwidth
    usable_len = (len(raw) // frame_bytes) * frame_bytes
    if usable_len == 0:
        return PcmAudioBuffer(sample_rate=sample_rate, channels=channels, stereo_frames=())
    data = raw if usable_len == len(raw) else raw[:usable_len]

    if sampwidth == 1:
        if 0 < valid_bits < 8:
            u8_mask = (0xFF << (8 - valid_bits)) & 0xFF
            data = bytes(b & u8_mask for b in data)
        if channels == 1:
            stereo = tuple(map(_U8_MONO_LUT.__getitem__, data))
        else:
            stereo = _fold_channels_to_stereo(
                list(map(_U8_VAL_LUT.__getitem__, data)), channels, channel_mask
            )
        return PcmAudioBuffer(sample_rate=sample_rate, channels=channels, stereo_frames=stereo)

    vals = _decode_pcm_samples(data, sampwidth, is_float, valid_bits)
    stereo = _fold_channels_to_stereo(vals, channels, channel_mask)
    return PcmAudioBuffer(sample_rate=sample_rate, channels=channels, stereo_frames=stereo)


class _WaveOutCapsW(ctypes.Structure):
    _fields_ = [
        ("wMid", ctypes.c_uint16),
        ("wPid", ctypes.c_uint16),
        ("vDriverVersion", ctypes.c_uint32),
        ("szPname", ctypes.c_wchar * 32),
        ("dwFormats", ctypes.c_uint32),
        ("wChannels", ctypes.c_uint16),
        ("wReserved1", ctypes.c_uint16),
        ("dwSupport", ctypes.c_uint32),
    ]


class _WaveInCapsW(ctypes.Structure):
    _fields_ = [
        ("wMid", ctypes.c_uint16),
        ("wPid", ctypes.c_uint16),
        ("vDriverVersion", ctypes.c_uint32),
        ("szPname", ctypes.c_wchar * 32),
        ("dwFormats", ctypes.c_uint32),
        ("wChannels", ctypes.c_uint16),
        ("wReserved1", ctypes.c_uint16),
    ]


def _is_dualsense_audio_name(
    name: str, *, channels: int = 0, direction: str = "output"
) -> bool:
    from dualsense_bridge.audio._com_primitives import is_dualsense_audio_name

    return is_dualsense_audio_name(name, channels=channels, direction=direction)


def _load_winmm() -> Any:
    winmm = _load_system_dll("winmm")
    winmm.waveOutGetNumDevs.argtypes = []
    winmm.waveOutGetNumDevs.restype = ctypes.c_uint
    winmm.waveOutGetDevCapsW.argtypes = [
        ctypes.c_size_t,
        ctypes.POINTER(_WaveOutCapsW),
        ctypes.c_uint,
    ]
    winmm.waveOutGetDevCapsW.restype = ctypes.c_uint
    winmm.waveInGetNumDevs.argtypes = []
    winmm.waveInGetNumDevs.restype = ctypes.c_uint
    winmm.waveInGetDevCapsW.argtypes = [
        ctypes.c_size_t,
        ctypes.POINTER(_WaveInCapsW),
        ctypes.c_uint,
    ]
    winmm.waveInGetDevCapsW.restype = ctypes.c_uint
    return winmm


def enumerate_winmm_audio_devices() -> list[AudioEndpointInfo]:
    """Enumerate Windows audio playback and capture endpoints via winmm.dll (non-admin)."""
    if sys.platform != "win32":
        return []
    winmm = _load_winmm()
    endpoints: list[AudioEndpointInfo] = []

    num_out = int(winmm.waveOutGetNumDevs())
    for dev_id in range(num_out):
        caps = _WaveOutCapsW()
        if winmm.waveOutGetDevCapsW(dev_id, ctypes.byref(caps), ctypes.sizeof(caps)) == 0:
            name = caps.szPname.strip()
            endpoints.append(
                AudioEndpointInfo(
                    device_id=dev_id,
                    name=name,
                    direction="output",
                    channels=int(caps.wChannels),
                    is_dualsense=_is_dualsense_audio_name(
                        name, channels=int(caps.wChannels), direction="output"
                    ),
                )
            )

    num_in = int(winmm.waveInGetNumDevs())
    for dev_id in range(num_in):
        in_caps = _WaveInCapsW()
        if winmm.waveInGetDevCapsW(dev_id, ctypes.byref(in_caps), ctypes.sizeof(in_caps)) == 0:
            name = in_caps.szPname.strip()
            endpoints.append(
                AudioEndpointInfo(
                    device_id=dev_id,
                    name=name,
                    direction="input",
                    channels=int(in_caps.wChannels),
                    is_dualsense=_is_dualsense_audio_name(
                        name, channels=int(in_caps.wChannels), direction="input"
                    ),
                )
            )
    return endpoints


def build_wave_format_extensible_4ch(
    sample_rate: int = USB_AUDIO_SAMPLE_RATE,
) -> bytes:
    """Build Windows WAVEFORMATEXTENSIBLE header bytes for 4-ch 48kHz 16-bit DualSense UAC."""
    channels = USB_AUDIO_OUT_CHANNELS
    bits_per_sample = 16
    block_align = channels * (bits_per_sample // 8)
    if (
        isinstance(sample_rate, bool)
        or not isinstance(sample_rate, int)
        or sample_rate <= 0
        or sample_rate * block_align > 0xFFFF_FFFF
    ):
        raise ValueError(f"Invalid sample_rate for WAVEFORMATEXTENSIBLE: {sample_rate}")
    avg_bytes_per_sec = sample_rate * block_align
    # KSDATAFORMAT_SUBTYPE_PCM GUID: 00000001-0000-0010-8000-00aa00389b71
    pcm_guid = bytes.fromhex("0100000000001000800000aa00389b71")
    return (
        struct.pack(
            "<HHIIHHHHI",
            0xFFFE,  # WAVE_FORMAT_EXTENSIBLE
            channels,
            sample_rate,
            avg_bytes_per_sec,
            block_align,
            bits_per_sample,
            22,  # cbSize
            bits_per_sample,  # wValidBitsPerSample
            USB_AUDIO_CHANNEL_MASK,  # 0x0033 = FL|FR|BL|BR
        )
        + pcm_guid
    )
