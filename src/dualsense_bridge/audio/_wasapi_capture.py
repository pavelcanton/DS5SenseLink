"""WASAPI audio client activation, capture draining, and format validation (Layer 1)."""

from __future__ import annotations

import array
import contextlib
import ctypes
import functools
import logging
import math
import struct
import sys
import threading
import time
from collections.abc import Callable, Iterator
from ctypes import wintypes
from dataclasses import asdict, dataclass, replace
from typing import Any, Literal, Protocol, runtime_checkable

from dualsense_bridge.audio._com_primitives import (
    _INVALIDATED_HRESULTS,
    _MAX_RENDER_CHANNELS,
    _MAX_RENDER_SAMPLE_RATE,
    _MIN_RENDER_SAMPLE_RATE,
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_E_DEVICE_INVALIDATED,
    AUDCLNT_S_BUFFER_EMPTY,
    AUDCLNT_SHAREMODE_SHARED,
    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    CLSCTX_ALL,
    COINIT_MULTITHREADED,
    DEVICE_STATE_ACTIVE,
    E_CAPTURE,
    IID_IAUDIO_CLIENT,
    IID_IAUDIO_CLIENT3,
    IID_IAUDIO_ENDPOINT_VOLUME,
    KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    KSDATAFORMAT_SUBTYPE_PCM,
    RPC_E_CHANGED_MODE,
    WAIT_FAILED,
    WAVE_FORMAT_EXTENSIBLE,
    WAVE_FORMAT_IEEE_FLOAT,
    WAVE_FORMAT_PCM,
    ComGuid,
    DualSenseEndpointVolumeInfo,
    RenderSampleFormat,
    WasapiDeviceInvalidatedError,
    WasapiRenderFormat,
    WaveFormatEx,
    _hr_failed,
    _raise_wasapi_hr,
    _validate_volume_fix_args,
    _vtable_func,
    com_release,
    sanitize_audio_error,
)

_logger = logging.getLogger(__name__)

_MAX_CAPTURE_WAIT_TIMEOUT_MS: int = 60_000
_MAX_CAPTURE_PACKETS_PER_READ: int = 64
_MAX_CAPTURE_FRAMES_PER_READ: int = 16_384
_MAX_CAPTURE_PACKET_FRAMES: int = 48_000
_MAX_CONSECUTIVE_ZERO_FRAME_PACKETS: int = 2
_UNPACK_512_F32 = struct.Struct("<1024f")


def _activate_audio_client(dev_ptr: int) -> int:
    client_ptr = ctypes.c_void_p()
    activate = _vtable_func(
        dev_ptr,
        3,
        ctypes.c_long,
        ctypes.POINTER(ComGuid),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    )
    hr = int(
        activate(
            dev_ptr, ctypes.byref(IID_IAUDIO_CLIENT), CLSCTX_ALL, None, ctypes.byref(client_ptr)
        )
    )
    if _hr_failed(hr) or not client_ptr.value:
        com_release(int(client_ptr.value) if client_ptr.value else None)
        _raise_wasapi_hr("IMMDevice::Activate(IAudioClient)", hr)
    return int(client_ptr.value)


def _get_audio_service(client_ptr: int, riid: ComGuid) -> int:
    svc_ptr = ctypes.c_void_p()
    get_svc = _vtable_func(
        client_ptr, 14, ctypes.c_long, ctypes.POINTER(ComGuid), ctypes.POINTER(ctypes.c_void_p)
    )
    hr = int(get_svc(client_ptr, ctypes.byref(riid), ctypes.byref(svc_ptr)))
    if _hr_failed(hr) or not svc_ptr.value:
        com_release(int(svc_ptr.value) if svc_ptr.value else None)
        _raise_wasapi_hr("IAudioClient::GetService", hr)
    return int(svc_ptr.value)


def _init_wasapi_client(
    client_ptr: int, stream_flags: int, fmt_ptr: Any, duration_100ns: int = 200_000
) -> None:
    init_fn = _vtable_func(
        client_ptr,
        3,
        ctypes.c_long,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    hr = int(
        init_fn(
            client_ptr, AUDCLNT_SHAREMODE_SHARED, stream_flags, duration_100ns, 0, fmt_ptr, None
        )
    )
    if _hr_failed(hr):
        _raise_wasapi_hr("IAudioClient::Initialize", hr)


def _select_ac3_period(def_p: int, fund_p: int, min_p: int, max_p: int) -> int:
    period = min_p
    if fund_p > 0 and period % fund_p != 0:
        aligned = period + (fund_p - (period % fund_p))
        if max_p == 0 or aligned <= max_p:
            return aligned
        return def_p if def_p > 0 else period
    return period


def _init_ac3_shared_period(ac3_ptr: int, stream_flags: int, fmt_ptr: Any) -> int | None:
    u32p = ctypes.POINTER(wintypes.UINT)
    get_per = _vtable_func(ac3_ptr, 18, ctypes.c_long, ctypes.c_void_p, u32p, u32p, u32p, u32p)
    def_p, fund_p, min_p, max_p = (
        wintypes.UINT(0),
        wintypes.UINT(0),
        wintypes.UINT(0),
        wintypes.UINT(0),
    )
    hr_per = int(
        get_per(
            ac3_ptr,
            fmt_ptr,
            ctypes.byref(def_p),
            ctypes.byref(fund_p),
            ctypes.byref(min_p),
            ctypes.byref(max_p),
        )
    )
    if _hr_failed(hr_per) or min_p.value == 0:
        return None
    period = _select_ac3_period(
        int(def_p.value), int(fund_p.value), int(min_p.value), int(max_p.value)
    )
    init3 = _vtable_func(
        ac3_ptr,
        20,
        ctypes.c_long,
        wintypes.DWORD,
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    hr_init = int(init3(ac3_ptr, stream_flags, period, fmt_ptr, None))
    if _hr_failed(hr_init):
        if (hr_init & 0xFFFFFFFF) in _INVALIDATED_HRESULTS:
            _raise_wasapi_hr("IAudioClient3::InitializeSharedAudioStream", hr_init)
        return None
    return period


def _try_init_wasapi_client3(client_ptr: int, stream_flags: int, fmt_ptr: Any) -> int | None:
    """Opt-in IAudioClient3 low-latency render init (slots 18/20); returns period frames or None."""
    if stream_flags & AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM:
        raise ValueError("IAudioClient3 render must never set AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM")
    ac3_out = ctypes.c_void_p()
    try:
        qi_fn = _vtable_func(
            client_ptr, 0, ctypes.c_long, ctypes.POINTER(ComGuid), ctypes.POINTER(ctypes.c_void_p)
        )
        hr_qi = int(qi_fn(client_ptr, ctypes.byref(IID_IAUDIO_CLIENT3), ctypes.byref(ac3_out)))
    except OSError:
        return None
    if _hr_failed(hr_qi) or not ac3_out.value:
        com_release(int(ac3_out.value) if ac3_out.value else None)
        return None
    ac3_ptr = int(ac3_out.value)
    try:
        return _init_ac3_shared_period(ac3_ptr, stream_flags, fmt_ptr)
    except OSError as exc:
        if isinstance(exc, WasapiDeviceInvalidatedError):
            raise
        return None
    finally:
        com_release(ac3_ptr)


def build_capture_float32_format(sample_rate: int = 48_000, channels: int = 2) -> WaveFormatEx:
    """Build packed 18-byte WAVEFORMATEX for 2-ch 48kHz IEEE float32 loopback capture."""
    if (
        isinstance(sample_rate, bool)
        or not isinstance(sample_rate, int)
        or not _MIN_RENDER_SAMPLE_RATE <= sample_rate <= _MAX_RENDER_SAMPLE_RATE
    ):
        raise ValueError(
            f"sample_rate must be an int in "
            f"[{_MIN_RENDER_SAMPLE_RATE}, {_MAX_RENDER_SAMPLE_RATE}], got {sample_rate!r}"
        )
    if (
        isinstance(channels, bool)
        or not isinstance(channels, int)
        or not 1 <= channels <= _MAX_RENDER_CHANNELS
    ):
        raise ValueError(
            f"channels must be an int in [1, {_MAX_RENDER_CHANNELS}], got {channels!r}"
        )
    bits = 32
    block_align = channels * (bits // 8)
    return WaveFormatEx(
        wFormatTag=WAVE_FORMAT_IEEE_FLOAT,
        nChannels=channels,
        nSamplesPerSec=sample_rate,
        nAvgBytesPerSec=sample_rate * block_align,
        nBlockAlign=block_align,
        wBitsPerSample=bits,
        cbSize=0,
    )


@functools.lru_cache(maxsize=32)
def _get_f32_unpacker(n_floats: int) -> struct.Struct:
    return struct.Struct(f"<{n_floats}f")


def unpack_capture_float32_planar(
    raw: bytes,
) -> tuple[tuple[float, ...] | list[float], tuple[float, ...] | list[float]]:
    """Unpack interleaved 2-ch float32 loopback PCM into planar (left, right) sequences."""
    usable = (len(raw) // 8) * 8
    if usable == 0:
        return (), ()
    if usable == 4096:
        vals = _UNPACK_512_F32.unpack_from(raw, 0)
        return vals[0::2], vals[1::2]
    if usable <= 16384:
        vals = _get_f32_unpacker(usable // 4).unpack_from(raw, 0)
        return vals[0::2], vals[1::2]
    arr = array.array("f")
    arr.frombytes(memoryview(raw)[:usable])
    if sys.byteorder != "little":
        arr.byteswap()
    return arr[0::2].tolist(), arr[1::2].tolist()


def unpack_capture_float32_stereo(raw: bytes) -> list[tuple[float, float]]:
    """Unpack interleaved 2-ch float32 loopback PCM into stereo float tuples."""
    left, right = unpack_capture_float32_planar(raw)
    return list(zip(left, right, strict=True)) if left else []


def _validate_capture_timeout_ms(timeout_ms: object) -> int:
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
        raise ValueError(f"timeout_ms must be an int, got {type(timeout_ms).__name__}")
    if timeout_ms > _MAX_CAPTURE_WAIT_TIMEOUT_MS:
        raise ValueError(
            f"timeout_ms must be <= {_MAX_CAPTURE_WAIT_TIMEOUT_MS}, got {timeout_ms}"
        )
    return max(1, timeout_ms)


def _drain_capture_packet(
    cap_ptr: int | None,
    get_buf: Any,
    rel_buf: Any,
    out: list[tuple[float, float]],
    *,
    label: str,
) -> bool:
    if not cap_ptr:
        return False
    data_ptr, frames, flags = ctypes.c_void_p(), wintypes.UINT(0), wintypes.DWORD(0)
    hr = int(
        get_buf(
            cap_ptr,
            ctypes.byref(data_ptr),
            ctypes.byref(frames),
            ctypes.byref(flags),
            None,
            None,
        )
    )
    if _hr_failed(hr):
        _raise_wasapi_hr(f"{label} GetBuffer", hr)
    if (hr & 0xFFFFFFFF) == AUDCLNT_S_BUFFER_EMPTY:
        return False
    hr_rel = 0
    try:
        n = int(frames.value)
        if n > _MAX_CAPTURE_PACKET_FRAMES:
            raise OSError(f"{label} GetBuffer returned corrupt frame count: {n}")
        if n > 0:
            if (int(flags.value) & AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                out.extend([(0.0, 0.0)] * n)
            else:
                out.extend(unpack_capture_float32_stereo(ctypes.string_at(data_ptr.value, n * 8)))
    finally:
        hr_rel = int(rel_buf(cap_ptr, frames.value))
    if _hr_failed(hr_rel):
        _raise_wasapi_hr(f"{label} ReleaseBuffer", hr_rel)
    return True


def _drain_capture_packet_planar(
    cap_ptr: int | None,
    get_buf: Any,
    rel_buf: Any,
    out_l: list[float],
    out_r: list[float],
    *,
    label: str,
) -> bool:
    if not cap_ptr:
        return False
    data_ptr, frames, flags = ctypes.c_void_p(), wintypes.UINT(0), wintypes.DWORD(0)
    hr = int(
        get_buf(
            cap_ptr,
            ctypes.byref(data_ptr),
            ctypes.byref(frames),
            ctypes.byref(flags),
            None,
            None,
        )
    )
    if _hr_failed(hr):
        _raise_wasapi_hr(f"{label} GetBuffer", hr)
    if (hr & 0xFFFFFFFF) == AUDCLNT_S_BUFFER_EMPTY:
        return False
    hr_rel = 0
    try:
        n = int(frames.value)
        if n > _MAX_CAPTURE_PACKET_FRAMES:
            raise OSError(f"{label} GetBuffer returned corrupt frame count: {n}")
        if n > 0:
            if (int(flags.value) & AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                zeros = [0.0] * n
                out_l.extend(zeros)
                out_r.extend(zeros)
            else:
                pl, pr = unpack_capture_float32_planar(ctypes.string_at(data_ptr.value, n * 8))
                out_l.extend(pl)
                out_r.extend(pr)
    finally:
        hr_rel = int(rel_buf(cap_ptr, frames.value))
    if _hr_failed(hr_rel):
        _raise_wasapi_hr(f"{label} ReleaseBuffer", hr_rel)
    return True


def _prepare_capture_drain(
    cap_ptr: int | None, event: int | None, k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]],
    timeout_ms: object, is_closing: Callable[[], bool] | None,
) -> tuple[Any, Any, Any] | None:
    safe_timeout = _validate_capture_timeout_ms(timeout_ms)
    if not cap_ptr or not event or not k32:
        return None
    wait_rc = k32.WaitForSingleObject(event, safe_timeout)
    if is_closing is not None and is_closing():
        return None
    if wait_rc is not None and (int(wait_rc) & 0xFFFFFFFF) == WAIT_FAILED:
        raise WasapiDeviceInvalidatedError(
            "WASAPI capture WaitForSingleObject failed (WAIT_FAILED)",
            hresult=AUDCLNT_E_DEVICE_INVALIDATED,
        )
    fns = get_vtable()
    return None if None in fns else fns


def _next_capture_pkt_ok(
    cap_ptr: int | None, get_next: Any, pkt_len: wintypes.UINT, cur_len: int,
    next_pkt_label: str, is_closing: Callable[[], bool] | None,
) -> bool:
    if is_closing is not None and is_closing():
        return False
    hr_next = int(get_next(cap_ptr, ctypes.byref(pkt_len)))
    if _hr_failed(hr_next):
        _raise_wasapi_hr(next_pkt_label, hr_next)
    pkt_n = int(pkt_len.value)
    if pkt_n == 0:
        return False
    return not (
        cur_len
        and pkt_n <= _MAX_CAPTURE_PACKET_FRAMES
        and cur_len + pkt_n > _MAX_CAPTURE_FRAMES_PER_READ
    )


def _read_capture_stereo_planar(
    cap_ptr: int | None, event: int | None, k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]], *,
    timeout_ms: object, label: str, next_pkt_label: str,
    is_closing: Callable[[], bool] | None = None,
) -> tuple[list[float], list[float]]:
    fns = _prepare_capture_drain(cap_ptr, event, k32, get_vtable, timeout_ms, is_closing)
    if fns is None:
        return [], []
    get_next, get_buf, rel_buf = fns
    out_l: list[float] = []
    out_r: list[float] = []
    pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
    while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out_l) < _MAX_CAPTURE_FRAMES_PER_READ:
        if not _next_capture_pkt_ok(
            cap_ptr, get_next, pkt_len, len(out_l), next_pkt_label, is_closing
        ):
            break
        before = len(out_l)
        if not _drain_capture_packet_planar(cap_ptr, get_buf, rel_buf, out_l, out_r, label=label):
            break
        packets += 1
        zero_streak = (zero_streak + 1) if len(out_l) == before else 0
        if zero_streak >= _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS:
            break
    return out_l, out_r


def _read_capture_stereo_frames(
    cap_ptr: int | None, event: int | None, k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]], *,
    timeout_ms: object, label: str, next_pkt_label: str,
    is_closing: Callable[[], bool] | None = None,
) -> list[tuple[float, float]]:
    fns = _prepare_capture_drain(cap_ptr, event, k32, get_vtable, timeout_ms, is_closing)
    if fns is None:
        return []
    get_next, get_buf, rel_buf = fns
    out: list[tuple[float, float]] = []
    pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
    while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out) < _MAX_CAPTURE_FRAMES_PER_READ:
        if not _next_capture_pkt_ok(
            cap_ptr, get_next, pkt_len, len(out), next_pkt_label, is_closing
        ):
            break
        before = len(out)
        if not _drain_capture_packet(cap_ptr, get_buf, rel_buf, out, label=label):
            break
        packets += 1
        zero_streak = (zero_streak + 1) if len(out) == before else 0
        if zero_streak >= _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS:
            break
    return out


def _resolve_render_sample_format(
    tag: int, bits: int, subformat_bytes: bytes | None
) -> RenderSampleFormat:
    float_sub = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.to_bytes()
    pcm_sub = KSDATAFORMAT_SUBTYPE_PCM.to_bytes()
    if tag == WAVE_FORMAT_IEEE_FLOAT or (
        tag == WAVE_FORMAT_EXTENSIBLE and subformat_bytes == float_sub
    ):
        if bits != 32:
            raise ValueError(f"Unsupported IEEE float bit depth: {bits}")
        return "float32"
    if tag == WAVE_FORMAT_PCM or (tag == WAVE_FORMAT_EXTENSIBLE and subformat_bytes == pcm_sub):
        if bits != 16:
            raise ValueError(f"Unsupported PCM bit depth for render: {bits}")
        return "pcm16"
    raise ValueError(f"Unsupported DualSense WASAPI mix format tag: 0x{tag:04X}")


def inspect_render_mix_format(
    wfx: WaveFormatEx, subformat_bytes: bytes | None = None
) -> WasapiRenderFormat:
    """Validate DualSense render mix format: require 4..32 channels, detect float32 vs pcm16."""
    channels = int(wfx.nChannels)
    if channels < 4:
        raise ValueError(
            f"DualSense WASAPI render requires native >= 4 channels, got {channels} "
            "(refusing AUTOCONVERTPCM downmix)."
        )
    if channels > _MAX_RENDER_CHANNELS:
        raise ValueError(
            f"Unsupported WASAPI render channel count: {channels} (max {_MAX_RENDER_CHANNELS})"
        )
    sample_rate = int(wfx.nSamplesPerSec)
    if not _MIN_RENDER_SAMPLE_RATE <= sample_rate <= _MAX_RENDER_SAMPLE_RATE:
        raise ValueError(f"Invalid WASAPI render sample rate: {sample_rate}")
    bits = int(wfx.wBitsPerSample)
    sample_fmt = _resolve_render_sample_format(int(wfx.wFormatTag), bits, subformat_bytes)
    expected_align = channels * (bits // 8)
    actual_align = int(wfx.nBlockAlign)
    if actual_align != expected_align:
        raise ValueError(
            f"Invalid WASAPI render nBlockAlign: {actual_align} != {expected_align}"
        )
    return WasapiRenderFormat(
        channels=channels,
        sample_rate=sample_rate,
        bits_per_sample=bits,
        sample_format=sample_fmt,
    )


class _DeniedPidCache:
    """Bounded per-PID E_ACCESSDENIED (PPL) deny cache preventing loopback retry storms."""

    def __init__(self, *, ttl_s: float = 60.0, max_entries: int = 256) -> None:
        self._lock = threading.Lock()
        self._ttl_s = max(1.0, float(ttl_s))
        self._max_entries = max(1, int(max_entries))
        self._entries: dict[int, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [pid for pid, exp in self._entries.items() if exp <= now]
        for pid in expired:
            self._entries.pop(pid, None)

    def record(self, pid: int | None, *, now: float | None = None) -> None:
        if pid is None or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._prune_locked(ts)
            if len(self._entries) >= self._max_entries and pid not in self._entries:
                oldest = min(self._entries, key=self._entries.__getitem__)
                self._entries.pop(oldest, None)
            self._entries[pid] = ts + self._ttl_s

    def is_denied(self, pid: int | None, *, now: float | None = None) -> bool:
        if pid is None or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return False
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            exp = self._entries.get(pid)
            if exp is None:
                return False
            if exp <= ts:
                self._entries.pop(pid, None)
                return False
            return True

    def snapshot(self, *, now: float | None = None) -> frozenset[int]:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._prune_locked(ts)
            return frozenset(self._entries)

    def clear(self, pid: int | None = None) -> None:
        with self._lock:
            if pid is None:
                self._entries.clear()
            else:
                self._entries.pop(pid, None)


_MAX_CAPTURE_UNWRAP_DEPTH: int = 16


def _extract_capture_pid(obj: object) -> int | None:
    seen: set[int] = set()
    cur: object = obj
    for _ in range(_MAX_CAPTURE_UNWRAP_DEPTH):
        if cur is None or (obj_id := id(cur)) in seen:
            return None
        seen.add(obj_id)
        raw = getattr(cur, "target_pid", None)
        if raw is None:
            raw = getattr(cur, "_target_pid", None)
        if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
            return raw
        if (cur := getattr(cur, "_inner", None)) is None:
            return None
    return None


def _open_capture_with_deny_guard(
    cap_factory: Callable[[], Any] | None,
    default_factory: Callable[[], Any] | None,
    denied_pids: _DeniedPidCache,
    fallback_cls: Callable[[], Any],
    on_attempt_pid: Callable[[int | None], None],
) -> tuple[Any, bool]:
    """Open capture source, falling back immediately if target PID is in deny cache."""
    is_custom = cap_factory is not default_factory
    fac_pid = _extract_capture_pid(cap_factory) if is_custom else None
    if is_custom and denied_pids.is_denied(fac_pid):
        on_attempt_pid(None)
        cap = default_factory() if default_factory else fallback_cls()
        cap.open()
        return cap, True
    cap = cap_factory() if cap_factory else fallback_cls()
    cap_pid = _extract_capture_pid(cap) if is_custom else None
    if is_custom and denied_pids.is_denied(cap_pid):
        on_attempt_pid(None)
        cap = default_factory() if default_factory else fallback_cls()
        cap.open()
        return cap, True
    on_attempt_pid(cap_pid)
    cap.open()
    return cap, False


_StereoFrames = list[tuple[float, float]]
LiveSinkMode = Literal["auto", "usb_4ch", "bt_0x32", "mock"]
ResolvedSinkMode = Literal["usb_4ch", "bt_0x32", "mock"]


class CaptureSource(Protocol):
    """Abstract stereo 48 kHz capture source for live WASAPI or mock testing."""

    @property
    def endpoint_name(self) -> str: ...
    def open(self) -> None: ...
    def read_stereo_frames(self, timeout_ms: int = 10) -> _StereoFrames: ...
    def close(self) -> None: ...


class UsbRenderSink(Protocol):
    """Abstract 4-ch DualSense render sink."""

    @property
    def endpoint_name(self) -> str: ...
    def open(self) -> object: ...
    def write_frames(
        self, stereo_frames: _StereoFrames, vcm_frames: _StereoFrames, *, speaker_gain: float = 0.0
    ) -> int: ...
    def close(self) -> None: ...


@runtime_checkable
class BtHapticsSink(Protocol):
    """Structural protocol for Bluetooth 0x32 prime + haptics TLV delivery."""

    def prime_bt_audio(self) -> bytes: ...
    def send_bt_haptics(self, tlv_64b: bytes) -> bytes: ...


@dataclass(frozen=True, slots=True)
class LiveHapticsStatus:
    """Immutable status snapshot of the live Audio-to-Haptics worker."""

    running: bool = False
    paused: bool = False
    pause_reason: str = ""
    reconnecting: bool = False
    sink_mode: ResolvedSinkMode = "mock"
    capture_endpoint: str = ""
    render_endpoint: str = ""
    rms_left: float = 0.0
    rms_right: float = 0.0
    peak_left: float = 0.0
    peak_right: float = 0.0
    frames_processed: int = 0
    bt_packets_sent: int = 0
    mmcss_active: bool = False
    last_error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _SessionCtx:
    gen: int | None
    stop: threading.Event
    reconfig: threading.Event
    wake: threading.Event


_VALID_LIVE_SINK_MODES: frozenset[str] = frozenset({"auto", "usb_4ch", "bt_0x32", "mock"})


def _validate_live_start_args(sink_mode: object, connected: object, bt_sink: object) -> None:
    if not isinstance(sink_mode, str) or sink_mode not in _VALID_LIVE_SINK_MODES:
        raise ValueError(f"Unsupported sink_mode: {sink_mode!r}")
    if not isinstance(connected, bool):
        raise ValueError(f"connected must be a bool, got {type(connected).__name__}")
    if sink_mode == "bt_0x32" and bt_sink is None:
        raise ValueError("bt_0x32 mode requires a connected Bluetooth DualSense transport")


def _resolve_render_sample_rate(usb_render: object) -> int:
    raw = getattr(getattr(usb_render, "render_format", None), "sample_rate", 48_000)
    ok = (
        isinstance(raw, int)
        and not isinstance(raw, bool)
        and _MIN_RENDER_SAMPLE_RATE <= raw <= _MAX_RENDER_SAMPLE_RATE
    )
    return raw if ok else 48_000


def _close_live_one(obj: CaptureSource | UsbRenderSink | None, label: str, log: Any) -> None:
    if obj is not None:
        try:
            obj.close()
        except (OSError, RuntimeError) as exc:
            log.debug("%s close failed: %s", label, exc)


def _close_live_backends(
    cap: CaptureSource | None, usb_render: UsbRenderSink | None, log: Any
) -> None:
    try:
        _close_live_one(usb_render, "USB render", log)
    finally:
        _close_live_one(cap, "Capture", log)


def _write_planar_usb(
    usb_render: UsbRenderSink,
    write_pl: Callable[..., int],
    vl: list[float],
    vr: list[float],
    in_l: Any,
    in_r: Any,
    spk_gain: float,
    render_cls: type[Any],
) -> int:
    if spk_gain > 0.0 and isinstance(usb_render, render_cls):
        return int(
            usb_render.write_frames_planar(
                vl, vr, stereo_l=in_l, stereo_r=in_r, speaker_gain=spk_gain
            )
        )
    return int(write_pl(vl, vr))


def _zero_meters(st: LiveHapticsStatus) -> LiveHapticsStatus:
    return replace(st, rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0)


def _emit_access_denied(
    denied_pids: _DeniedPidCache,
    denied_pid: int | None,
    denied_cb: Callable[[int | None, str], None] | None,
    safe_err: str,
    log: Any,
) -> None:
    denied_pids.record(denied_pid)
    if denied_cb is not None:
        with contextlib.suppress(Exception):
            denied_cb(denied_pid, safe_err)
    log.warning("Process loopback denied (PID=%s), fallback: %s", denied_pid, safe_err)


def _open_usb_render_sink(
    usb_render_factory: Callable[[], UsbRenderSink] | None,
    render_cls: Callable[[], UsbRenderSink],
    is_paused: Callable[[], bool],
    ctx: _SessionCtx,
    log: Any,
) -> tuple[UsbRenderSink | None, str]:
    render: UsbRenderSink = usb_render_factory() if usb_render_factory else render_cls()
    try:
        render.open()
        if is_paused() or ctx.stop.is_set() or ctx.reconfig.is_set():
            _close_live_backends(None, render, log)
            return None, "DualSense 4-ch WASAPI (Yielded)"
        return render, render.endpoint_name or "DualSense 4-ch WASAPI"
    except BaseException:
        _close_live_backends(None, render, log)
        raise



_VOL_EPSILON: float = 1e-4


def _activate_dev_volume_hr(
    dev_ptr: int, resolver: Callable[..., Any], releaser: Callable[[int | None], None]
) -> tuple[int | None, int]:
    vol_out = ctypes.c_void_p()
    act = resolver(
        dev_ptr, 3, ctypes.c_long, ctypes.POINTER(ComGuid),
        wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    )
    hr = int(
        act(
            dev_ptr, ctypes.byref(IID_IAUDIO_ENDPOINT_VOLUME), CLSCTX_ALL,
            None, ctypes.byref(vol_out),
        )
    )
    if _hr_failed(hr) or not vol_out.value:
        if vol_out.value:
            releaser(int(vol_out.value))
        return None, hr
    return int(vol_out.value), hr


def _activate_dev_volume(
    dev_ptr: int, resolver: Callable[..., Any], releaser: Callable[[int | None], None]
) -> int | None:
    vol_ptr, _hr = _activate_dev_volume_hr(dev_ptr, resolver, releaser)
    return vol_ptr


def _read_vol_pair(vol_ptr: int, resolver: Callable[..., Any]) -> tuple[float | None, bool | None]:
    lvl, muted_val = ctypes.c_float(0.0), wintypes.BOOL(0)
    get_vol = resolver(vol_ptr, 9, ctypes.c_long, ctypes.POINTER(ctypes.c_float))
    get_mute = resolver(vol_ptr, 15, ctypes.c_long, ctypes.POINTER(wintypes.BOOL))
    vol_s: float | None = None
    if not _hr_failed(int(get_vol(vol_ptr, ctypes.byref(lvl)))):
        raw = float(lvl.value)
        vol_s = max(0.0, min(1.0, raw)) if math.isfinite(raw) else None
    hr_m = int(get_mute(vol_ptr, ctypes.byref(muted_val)))
    muted: bool | None = bool(muted_val.value) if not _hr_failed(hr_m) else None
    return vol_s, muted


def _describe_dualsense_item(
    ole32: Any,
    dev_addr: int,
    hr_item: int,
    describe_fn: Callable[[Any, int], Any],
    scrub_label_fn: Callable[[str], str],
) -> str | None:
    if _hr_failed(hr_item):
        return None
    desc = describe_fn(ole32, dev_addr)
    if not getattr(desc, "is_dualsense", False):
        return None
    return scrub_label_fn(str(getattr(desc, "friendly_name", "")))


def _iter_dualsense_flow_devices(
    ole32: Any,
    flow: int,
    resolver: Callable[..., Any],
    releaser: Callable[[int | None], None],
    enum_creator: Callable[[Any], int],
    describe_fn: Callable[[Any, int], Any],
    scrub_label_fn: Callable[[str], str],
) -> Iterator[tuple[int, str]]:
    enum_ptr: int | None = None
    coll_ptr = ctypes.c_void_p()
    try:
        enum_ptr = enum_creator(ole32)
        enum_fn = resolver(
            enum_ptr, 3, ctypes.c_long, ctypes.c_int, wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        )
        hr = int(enum_fn(enum_ptr, flow, DEVICE_STATE_ACTIVE, ctypes.byref(coll_ptr)))
        if _hr_failed(hr) or not coll_ptr.value:
            return
        coll_val, count = int(coll_ptr.value), wintypes.UINT(0)
        get_count = resolver(coll_val, 3, ctypes.c_long, ctypes.POINTER(wintypes.UINT))
        get_item = resolver(
            coll_val, 4, ctypes.c_long, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p)
        )
        if _hr_failed(int(get_count(coll_val, ctypes.byref(count)))):
            return
        for idx in range(int(count.value)):
            dev_ptr = ctypes.c_void_p()
            hr_item = int(get_item(coll_val, idx, ctypes.byref(dev_ptr)))
            if not dev_ptr.value:
                continue
            dev_addr = int(dev_ptr.value)
            try:
                label = _describe_dualsense_item(
                    ole32, dev_addr, hr_item, describe_fn, scrub_label_fn
                )
                if label is not None:
                    yield dev_addr, label
            finally:
                releaser(dev_addr)
    finally:
        releaser(int(coll_ptr.value) if coll_ptr.value else None)
        releaser(enum_ptr)


def _inspect_dualsense_capture_impl(
    *,
    platform_name: str,
    ole32_loader: Callable[[], Any],
    enum_creator: Callable[[Any], int],
    describe_fn: Callable[[Any, int], Any],
    scrub_label_fn: Callable[[str], str],
    resolver: Callable[..., Any] = _vtable_func,
    releaser: Callable[[int | None], None] = com_release,
) -> tuple[DualSenseEndpointVolumeInfo, ...]:
    if platform_name != "win32":
        return ()
    ole32 = ole32_loader()
    init_hr = int(ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
    should_uninit = not _hr_failed(init_hr)
    if not should_uninit and (init_hr & 0xFFFFFFFF) != RPC_E_CHANGED_MODE:
        return ()
    results: list[DualSenseEndpointVolumeInfo] = []
    try:
        for dev_addr, label in _iter_dualsense_flow_devices(
            ole32, E_CAPTURE, resolver, releaser, enum_creator, describe_fn, scrub_label_fn
        ):
            vol_ptr = _activate_dev_volume(dev_addr, resolver, releaser)
            if vol_ptr is None:
                results.append(DualSenseEndpointVolumeInfo(label, "capture", None, None))
                continue
            try:
                vol_s, muted = _read_vol_pair(vol_ptr, resolver)
                results.append(DualSenseEndpointVolumeInfo(label, "capture", vol_s, muted))
            finally:
                releaser(vol_ptr)
    except OSError as exc:
        _logger.debug("DualSense capture endpoint probe degraded: %s", sanitize_audio_error(exc))
    finally:
        if should_uninit:
            ole32.CoUninitialize()
    return tuple(results)


def _apply_endpoint_fix(
    vol_ptr: int, target_scalar: float, unmute: bool, resolver: Callable[..., Any]
) -> tuple[bool, list[str]]:
    vol_s, muted = _read_vol_pair(vol_ptr, resolver)
    changed = False
    errors: list[str] = []
    if unmute and muted is not False:
        set_mute = resolver(vol_ptr, 14, ctypes.c_long, wintypes.BOOL, ctypes.c_void_p)
        hr_m = int(set_mute(vol_ptr, wintypes.BOOL(0), None))
        if _hr_failed(hr_m):
            errors.append(f"SetMute failed: 0x{hr_m & 0xFFFFFFFF:08X}")
        else:
            changed = True
    target_f32 = float(ctypes.c_float(target_scalar).value)
    if vol_s is None or (vol_s + _VOL_EPSILON) < target_f32:
        set_vol = resolver(vol_ptr, 7, ctypes.c_long, ctypes.c_float, ctypes.c_void_p)
        hr_v = int(set_vol(vol_ptr, ctypes.c_float(target_scalar), None))
        if _hr_failed(hr_v):
            errors.append(f"SetMasterVolumeLevelScalar failed: 0x{hr_v & 0xFFFFFFFF:08X}")
        else:
            changed = True
    return changed, errors


def _apply_flow_volume_fix(
    ole32: Any, flow: int, clamped: float, do_unmute: bool,
    resolver: Callable[..., Any], releaser: Callable[[int | None], None],
    enum_creator: Callable[[Any], int], describe_fn: Callable[[Any, int], Any],
    scrub_label_fn: Callable[[str], str],
) -> tuple[int, int, list[str]]:
    found = updated = 0
    errors: list[str] = []
    for dev_addr, _label in _iter_dualsense_flow_devices(
        ole32, flow, resolver, releaser, enum_creator, describe_fn, scrub_label_fn
    ):
        found += 1
        vol_ptr, hr_act = _activate_dev_volume_hr(dev_addr, resolver, releaser)
        if vol_ptr is None:
            code = (hr_act & 0xFFFFFFFF) if _hr_failed(hr_act) else 0x80004003
            errors.append(f"IMMDevice::Activate(IAudioEndpointVolume) failed: 0x{code:08X}")
            continue
        try:
            ep_changed, ep_errors = _apply_endpoint_fix(vol_ptr, clamped, do_unmute, resolver)
            updated += int(ep_changed)
            errors.extend(ep_errors)
        finally:
            releaser(vol_ptr)
    return found, updated, errors


def _set_dualsense_volume_impl(
    direction: Literal["render", "capture"], *, target_scalar: float, unmute: bool,
    platform_name: str, ole32_loader: Callable[[], Any], enum_creator: Callable[[Any], int],
    describe_fn: Callable[[Any, int], Any], scrub_label_fn: Callable[[str], str],
    resolver: Callable[..., Any] = _vtable_func,
    releaser: Callable[[int | None], None] = com_release,
) -> dict[str, object]:
    flow, clamped = _validate_volume_fix_args(direction, target_scalar, unmute)
    if platform_name != "win32":
        return {"ok": False, "found": 0, "updated": 0, "changed": False, "error": "Windows only"}
    ole32 = ole32_loader()
    init_hr = int(ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
    should_uninit = not _hr_failed(init_hr)
    if not should_uninit and (init_hr & 0xFFFFFFFF) != RPC_E_CHANGED_MODE:
        return {"ok": False, "found": 0, "updated": 0, "changed": False, "error": "COM init failed"}
    try:
        found, updated, errors = _apply_flow_volume_fix(
            ole32, flow, clamped, unmute, resolver, releaser,
            enum_creator, describe_fn, scrub_label_fn,
        )
        err_msg = sanitize_audio_error("; ".join(errors)) if errors else None
        return {
            "ok": found > 0 and not errors, "found": found,
            "updated": updated, "changed": updated > 0, "error": err_msg,
        }
    except OSError as exc:
        return {
            "ok": False, "found": 0, "updated": 0,
            "changed": False, "error": sanitize_audio_error(exc),
        }
    finally:
        if should_uninit:
            ole32.CoUninitialize()
