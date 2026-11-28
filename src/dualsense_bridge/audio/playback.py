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
from typing import Literal

from dualsense_bridge.protocol.constants import (
    USB_AUDIO_CHANNEL_MASK,
    USB_AUDIO_OUT_CHANNELS,
    USB_AUDIO_SAMPLE_RATE,
)

WIN11_PROCESS_LOOPBACK_MIN_BUILD: int = 20348
MAX_BASE64_AUDIO_BYTES: int = 262_144  # 256 KiB hard safety cap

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
    build = get_windows_build_number() if os_build is None else os_build
    if build <= 0:
        return LoopbackCapability(
            os_build=build,
            mode="unavailable",
            process_loopback_supported=False,
            warning="Non-Windows platform detected; WASAPI loopback unavailable.",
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
            f"Windows build {build} (< {WIN11_PROCESS_LOOPBACK_MIN_BUILD}) does not support "
            "AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK. Using system-wide WASAPI loopback "
            "fallback (Discord/browser audio may also trigger Audio-to-Haptics)."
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
    if max_bytes <= 0:
        raise ValueError(f"max_bytes must be positive, got {max_bytes}")
    if default_sample_rate <= 0:
        raise ValueError(f"default_sample_rate must be positive, got {default_sample_rate}")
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
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WAVE":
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


def _decode_wav_bytes(raw: bytes) -> PcmAudioBuffer:
    fmt_chunk, data_chunk = _parse_wav_chunks(raw)
    if len(fmt_chunk) < 16:
        raise ValueError("Invalid WAV audio payload: truncated fmt chunk")
    fmt_tag, channels, sample_rate, _byte_rate, _block_align, bits = struct.unpack_from(
        "<HHIIHH", fmt_chunk, 0
    )
    eff_tag = (
        _EXTENSIBLE_SUBFORMATS.get(fmt_chunk[24:40], 0)
        if fmt_tag == _WAV_FMT_EXTENSIBLE
        else fmt_tag
    )
    if eff_tag not in (_WAV_FMT_PCM, _WAV_FMT_IEEE_FLOAT):
        raise ValueError(f"Invalid WAV audio payload: unsupported format tag 0x{fmt_tag:04X}")
    if channels <= 0:
        raise ValueError(f"Invalid WAV channel count: {channels}")
    if sample_rate <= 0:
        raise ValueError(f"Invalid WAV sample rate: {sample_rate}")
    is_float = eff_tag == _WAV_FMT_IEEE_FLOAT
    valid_bits = (32,) if is_float else (8, 16, 24, 32)
    if bits not in valid_bits:
        raise ValueError(f"Unsupported WAV bit depth: {bits}-bit")
    return _decode_raw_pcm(
        data_chunk,
        sample_rate=sample_rate,
        channels=channels,
        sampwidth=bits // 8,
        is_float=is_float,
    )


def _decode_24bit_samples(data: bytes) -> list[float]:
    inv24 = _INV_I24
    out: list[float] = []
    append_v = out.append
    for i in range(0, len(data), 3):
        raw_u = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16)
        append_v((raw_u - 0x1000000 if raw_u >= 0x800000 else raw_u) * inv24)
    return out


def _decode_pcm_samples(data: bytes, sampwidth: int, is_float: bool) -> list[float]:
    if is_float:
        f_arr = array.array("f")
        f_arr.frombytes(data)
        if sys.byteorder != "little":
            f_arr.byteswap()
        isfinite = math.isfinite
        return [
            (1.0 if s > 1.0 else (-1.0 if s < -1.0 else s)) if isfinite(s) else 0.0 for s in f_arr
        ]
    if sampwidth == 2:
        h_arr = array.array("h")
        h_arr.frombytes(data)
        if sys.byteorder != "little":
            h_arr.byteswap()
        inv16 = _INV_I16
        return [s * inv16 for s in h_arr]
    if sampwidth == 3:
        return _decode_24bit_samples(data)
    i_arr = array.array("i")
    i_arr.frombytes(data)
    if sys.byteorder != "little":
        i_arr.byteswap()
    inv32 = _INV_I32
    return [s * inv32 for s in i_arr]


def _fold_channels_to_stereo(vals: list[float], channels: int) -> tuple[tuple[float, float], ...]:
    if channels == 1:
        return tuple(zip(vals, vals, strict=True))
    if channels == 2:
        return tuple(zip(vals[0::2], vals[1::2], strict=True))
    inv_l = 1.0 / ((channels + 1) // 2)
    inv_r = 1.0 / (channels // 2)
    return tuple(
        (
            sum(vals[i : i + channels : 2]) * inv_l,
            sum(vals[i + 1 : i + channels : 2]) * inv_r,
        )
        for i in range(0, len(vals), channels)
    )


def _decode_raw_pcm(
    raw: bytes,
    *,
    sample_rate: int,
    channels: int,
    sampwidth: int,
    is_float: bool = False,
) -> PcmAudioBuffer:
    frame_bytes = channels * sampwidth
    usable_len = (len(raw) // frame_bytes) * frame_bytes
    if usable_len == 0:
        return PcmAudioBuffer(sample_rate=sample_rate, channels=channels, stereo_frames=())
    data = raw if usable_len == len(raw) else raw[:usable_len]

    if sampwidth == 1:
        if channels == 1:
            stereo = tuple(map(_U8_MONO_LUT.__getitem__, data))
        else:
            stereo = _fold_channels_to_stereo(list(map(_U8_VAL_LUT.__getitem__, data)), channels)
        return PcmAudioBuffer(sample_rate=sample_rate, channels=channels, stereo_frames=stereo)

    vals = _decode_pcm_samples(data, sampwidth, is_float)
    stereo = _fold_channels_to_stereo(vals, channels)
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


def _is_dualsense_audio_name(name: str) -> bool:
    lower = name.lower()
    return "dualsense" in lower or "wireless controller" in lower


def _load_winmm() -> ctypes.WinDLL:
    winmm = ctypes.WinDLL("winmm", use_last_error=True)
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
                    is_dualsense=_is_dualsense_audio_name(name),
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
                    is_dualsense=_is_dualsense_audio_name(name),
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
    if sample_rate <= 0 or sample_rate * block_align > 0xFFFF_FFFF:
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
