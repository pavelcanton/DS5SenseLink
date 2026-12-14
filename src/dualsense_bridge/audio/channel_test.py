"""DualSense 4-ch USB WASAPI & BT 0x32 isolated channel test & bounded burst playback (Layer 1)."""

from __future__ import annotations

import logging
import math
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.audio.haptics import BT_HAPTICS_DECIMATION, encode_bt_haptics_tlv
from dualsense_bridge.audio.live_stream import (
    BT_HAPTICS_CADENCE_S,
    BT_HAPTICS_CHUNK_FRAMES,
    BtHapticsSink,
    UsbRenderSink,
)
from dualsense_bridge.audio.resampler import StereoLinearResampler
from dualsense_bridge.audio.wasapi_com import (
    _MAX_RENDER_SAMPLE_RATE,
    _MIN_RENDER_SAMPLE_RATE,
    sanitize_audio_error,
)
from dualsense_bridge.audio.wasapi_ctypes import Win32WasapiDualSenseRender
from dualsense_bridge.protocol.constants import USB_AUDIO_SAMPLE_RATE

logger = logging.getLogger(__name__)

ChannelTestTarget = Literal[
    "vcm_left",
    "vcm_right",
    "vcm_both",
    "usb_speaker_left",
    "usb_speaker_right",
]

VALID_CHANNEL_TEST_TARGETS: frozenset[str] = frozenset(
    {
        "vcm_left",
        "vcm_right",
        "vcm_both",
        "usb_speaker_left",
        "usb_speaker_right",
    }
)

MAX_BURST_PLAYBACK_SECONDS: float = 5.0

_USB_ONLY_TARGETS: frozenset[str] = frozenset({"usb_speaker_left", "usb_speaker_right"})
_DEFAULT_FREQUENCIES_HZ: dict[str, float] = {
    "vcm_left": 90.0,
    "vcm_right": 140.0,
    "vcm_both": 110.0,
    "usb_speaker_left": 440.0,
    "usb_speaker_right": 523.25,
}
_MIN_DURATION_MS: int = 50
_MAX_DURATION_MS: int = 2000
_MIN_GAIN: float = 0.05
_MAX_GAIN: float = 1.0
_MIN_FREQ_HZ: float = 20.0
_MAX_FREQ_HZ: float = 4000.0
_MIN_SAMPLE_RATE: int = 8_000
_MAX_SAMPLE_RATE: int = 192_000
_FADE_MS: float = 15.0
_USB_BURST_CHUNK_FRAMES: int = 2048
_USB_STALL_SLEEP_S: float = 0.004
_USB_DEADLINE_SLACK_S: float = 1.5
_DEFAULT_USB_STALL_TIMEOUT_S: float = 0.4
_BT_TLV_NYQUIST_HZ: float = USB_AUDIO_SAMPLE_RATE / (2.0 * BT_HAPTICS_DECIMATION)


def _require_strict_int(name: str, value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer (not {type(value).__name__})")
    if not low <= value <= high:
        raise ValueError(f"{name} must be in [{low}, {high}], got {value}")
    return value


def _require_strict_float(name: str, value: object, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric (not {type(value).__name__})")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(val) or not low <= val <= high:
        raise ValueError(f"{name} must be finite in [{low}, {high}], got {value!r}")
    return val


def _validate_channel_test_params(
    target: object,
    duration_ms: object,
    frequency_hz: object,
    gain: object,
    sample_rate: object,
) -> tuple[ChannelTestTarget, int, float, float, int]:
    if not isinstance(target, str) or target not in VALID_CHANNEL_TEST_TARGETS:
        raise ValueError(f"Unsupported channel test target: {target!r}")
    sr = _require_strict_int("sample_rate", sample_rate, _MIN_SAMPLE_RATE, _MAX_SAMPLE_RATE)
    dur = _require_strict_int("duration_ms", duration_ms, _MIN_DURATION_MS, _MAX_DURATION_MS)
    gn = _require_strict_float("gain", gain, _MIN_GAIN, _MAX_GAIN)
    raw_freq = _DEFAULT_FREQUENCIES_HZ[target] if frequency_hz is None else frequency_hz
    freq = _require_strict_float("frequency_hz", raw_freq, _MIN_FREQ_HZ, _MAX_FREQ_HZ)
    nyquist = sr / 2.0
    if freq >= nyquist:
        raise ValueError(f"frequency_hz ({freq}) must be strictly below Nyquist ({nyquist})")
    validated_target: ChannelTestTarget = target  # type: ignore[assignment]
    return validated_target, dur, freq, gn, sr


def _build_faded_sine(
    n_frames: int, frequency_hz: float, gain: float, sample_rate: int
) -> list[float]:
    fade_frames = min(round(sample_rate * _FADE_MS / 1000.0), n_frames // 2)
    fade_denom = max(1, fade_frames - 1)
    omega = 2.0 * math.pi * frequency_hz / sample_rate
    sin, cos, pi = math.sin, math.cos, math.pi
    out: list[float] = []
    append_s = out.append
    for idx in range(n_frames):
        tail = n_frames - 1 - idx
        if idx == 0 or tail == 0:
            append_s(0.0)
            continue
        if idx < fade_frames:
            env = 0.5 * (1.0 - cos(pi * idx / fade_denom))
        elif tail < fade_frames:
            env = 0.5 * (1.0 - cos(pi * tail / fade_denom))
        else:
            env = 1.0
        val = gain * env * sin(omega * idx)
        append_s(0.0 if val == 0.0 else val)
    return out


def generate_channel_test_frames(
    target: ChannelTestTarget,
    *,
    duration_ms: int = 350,
    frequency_hz: float | None = None,
    gain: float = 0.6,
    sample_rate: int = USB_AUDIO_SAMPLE_RATE,
) -> tuple[list[tuple[float, float]], list[tuple[float, float]]]:
    """Generate click-free Hann-faded isolated speaker & VCM stereo frames for a test target."""
    tgt, dur, freq, gn, sr = _validate_channel_test_params(
        target, duration_ms, frequency_hz, gain, sample_rate
    )
    n_frames = max(2, round(sr * dur / 1000.0))
    mono = _build_faded_sine(n_frames, freq, gn, sr)
    silent = [(0.0, 0.0)] * n_frames
    if tgt == "vcm_left":
        return silent, [(s, 0.0) for s in mono]
    if tgt == "vcm_right":
        return silent, [(0.0, s) for s in mono]
    if tgt == "vcm_both":
        return silent, [(s, s) for s in mono]
    if tgt == "usb_speaker_left":
        return [(s, 0.0) for s in mono], silent
    return [(0.0, s) for s in mono], silent


def _sleep_interruptible(delay_s: float, cancel_event: threading.Event | None) -> bool:
    if delay_s <= 0.0:
        return cancel_event is not None and cancel_event.is_set()
    if cancel_event is not None:
        return cancel_event.wait(delay_s)
    threading.Event().wait(delay_s)
    return False


def _extract_render_sample_rate(render: UsbRenderSink) -> int:
    raw = getattr(getattr(render, "render_format", None), "sample_rate", USB_AUDIO_SAMPLE_RATE)
    if (
        isinstance(raw, int)
        and not isinstance(raw, bool)
        and _MIN_RENDER_SAMPLE_RATE <= raw <= _MAX_RENDER_SAMPLE_RATE
    ):
        return raw
    return USB_AUDIO_SAMPLE_RATE


def _require_positive_finite(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive finite number, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"{name} must be positive and finite, got {value!r}")
    return val


def _compute_usb_tail_cap_s(render: UsbRenderSink, dst_rate: int) -> float:
    raw_buf = getattr(render, "buffer_frames", None)
    if raw_buf is None:
        raw_buf = getattr(render, "_buf_frames", 0)
    if isinstance(raw_buf, int) and not isinstance(raw_buf, bool) and raw_buf > 0:
        return min(0.10, raw_buf / max(1, dst_rate))
    if isinstance(render, Win32WasapiDualSenseRender):
        return 0.03
    return 0.0


def _resample_frames(
    frames: list[tuple[float, float]], src_rate: int, dst_rate: int
) -> list[tuple[float, float]]:
    resampler = StereoLinearResampler(src_rate, dst_rate)
    out = resampler.process(frames)
    out.extend(resampler.flush())
    return out


def _write_usb_chunks_bounded(
    render: UsbRenderSink,
    stereo: list[tuple[float, float]],
    vcm: list[tuple[float, float]],
    *,
    speaker_gain: float,
    deadline: float,
    cancel_event: threading.Event | None,
    stall_timeout_s: float,
) -> int:
    total = min(len(stereo), len(vcm))
    if total == 0:
        return 0
    last_progress = time.monotonic()
    offset = 0
    while offset < total:
        if (cancel_event is not None and cancel_event.is_set()) or time.monotonic() >= deadline:
            break
        end = min(total, offset + _USB_BURST_CHUNK_FRAMES)
        wrote = render.write_frames(stereo[offset:end], vcm[offset:end], speaker_gain=speaker_gain)
        if wrote > 0:
            offset += min(wrote, end - offset)
            last_progress = time.monotonic()
            continue
        if time.monotonic() - last_progress >= stall_timeout_s:
            break
        if _sleep_interruptible(_USB_STALL_SLEEP_S, cancel_event):
            break
    return offset


def _drain_usb_tail(
    render: UsbRenderSink,
    written: int,
    dst_rate: int,
    *,
    start_s: float,
    deadline: float,
    cancel_event: threading.Event | None,
) -> None:
    if written <= 0 or (cancel_event is not None and cancel_event.is_set()):
        return
    tail_cap_s = _compute_usb_tail_cap_s(render, dst_rate)
    if tail_cap_s <= 0.0:
        return
    now = time.monotonic()
    remaining_audio_s = max(0.0, written / max(1, dst_rate) - max(0.0, now - start_s))
    remaining_deadline_s = max(0.0, deadline - now)
    drain_s = min(remaining_audio_s, tail_cap_s, remaining_deadline_s)
    if drain_s > 0.0:
        _sleep_interruptible(drain_s, cancel_event)


def _validate_usb_burst_args(
    speaker_gain: object,
    source_sample_rate: object,
    stall_timeout_s: object,
    max_wall_seconds: object,
    drain_tail: object,
) -> tuple[float, int, float, float | None]:
    validated_gain = _require_strict_float("speaker_gain", speaker_gain, 0.0, 1.0)
    sr = _require_strict_int(
        "source_sample_rate", source_sample_rate, _MIN_SAMPLE_RATE, _MAX_SAMPLE_RATE
    )
    validated_stall = _require_positive_finite("stall_timeout_s", stall_timeout_s)
    validated_wall = (
        None
        if max_wall_seconds is None
        else _require_positive_finite("max_wall_seconds", max_wall_seconds)
    )
    if not isinstance(drain_tail, bool):
        raise ValueError(f"drain_tail must be bool, got {type(drain_tail).__name__}")
    return validated_gain, sr, validated_stall, validated_wall


def _stream_usb_burst(
    render: UsbRenderSink,
    st: list[tuple[float, float]],
    vcm: list[tuple[float, float]],
    *,
    sr: int,
    speaker_gain: float,
    validated_wall: float | None,
    validated_stall: float,
    cancel_event: threading.Event | None,
    drain_tail: bool,
) -> tuple[int, str]:
    render.open()
    endpoint = render.endpoint_name or "DualSense 4-ch WASAPI"
    dst_rate = _extract_render_sample_rate(render)
    if dst_rate != sr:
        st = _resample_frames(st, sr, dst_rate)
        vcm = _resample_frames(vcm, sr, dst_rate)
    audio_dur = min(len(st), len(vcm)) / max(1, dst_rate)
    default_wall = min(MAX_BURST_PLAYBACK_SECONDS, audio_dur) + _USB_DEADLINE_SLACK_S
    wall_cap = max(0.05, default_wall if validated_wall is None else validated_wall)
    start_s = time.monotonic()
    deadline = start_s + wall_cap
    written = _write_usb_chunks_bounded(
        render,
        st,
        vcm,
        speaker_gain=speaker_gain,
        deadline=deadline,
        cancel_event=cancel_event,
        stall_timeout_s=validated_stall,
    )
    if drain_tail:
        _drain_usb_tail(
            render,
            written,
            dst_rate,
            start_s=start_s,
            deadline=deadline,
            cancel_event=cancel_event,
        )
    return written, endpoint


def play_usb_4ch_burst(
    stereo_frames: Sequence[tuple[float, float]],
    vcm_frames: Sequence[tuple[float, float]],
    *,
    speaker_gain: float = 0.0,
    source_sample_rate: int = USB_AUDIO_SAMPLE_RATE,
    usb_render_factory: Callable[[], UsbRenderSink] | None = None,
    cancel_event: threading.Event | None = None,
    max_wall_seconds: float | None = None,
    stall_timeout_s: float = _DEFAULT_USB_STALL_TIMEOUT_S,
    drain_tail: bool = True,
) -> tuple[int, str]:
    """Play a bounded 4-ch WASAPI burst with guaranteed close() and optional resampling."""
    validated_gain, sr, validated_stall, validated_wall = _validate_usb_burst_args(
        speaker_gain, source_sample_rate, stall_timeout_s, max_wall_seconds, drain_tail
    )
    max_in = round(sr * MAX_BURST_PLAYBACK_SECONDS)
    n_in = min(len(stereo_frames), len(vcm_frames), max_in)
    if n_in <= 0 or (cancel_event is not None and cancel_event.is_set()):
        return 0, ""
    render: UsbRenderSink = (
        usb_render_factory() if usb_render_factory is not None else Win32WasapiDualSenseRender()
    )
    try:
        return _stream_usb_burst(
            render,
            list(stereo_frames[:n_in]),
            list(vcm_frames[:n_in]),
            sr=sr,
            speaker_gain=validated_gain,
            validated_wall=validated_wall,
            validated_stall=validated_stall,
            cancel_event=cancel_event,
            drain_tail=drain_tail,
        )
    finally:
        try:
            render.close()
        except (OSError, RuntimeError) as exc:
            logger.debug("USB 4-ch burst render close failed: %s", exc)


def _validate_bt_burst_args(
    bt_pace: object, max_wall_seconds: object
) -> tuple[bool, float | None]:
    if not isinstance(bt_pace, bool):
        raise ValueError(f"bt_pace must be bool, got {type(bt_pace).__name__}")
    validated_wall = (
        None
        if max_wall_seconds is None
        else _require_positive_finite("max_wall_seconds", max_wall_seconds)
    )
    return bt_pace, validated_wall


def play_bt_0x32_burst(
    vcm_frames: Sequence[tuple[float, float]],
    bt_sink: BtHapticsSink,
    *,
    cancel_event: threading.Event | None = None,
    bt_pace: bool = True,
    max_wall_seconds: float | None = None,
) -> int:
    """Prime BT audio and transmit bounded 512-frame VCM chunks over BT 0x32 TLV 0x12."""
    pace_ok, validated_wall = _validate_bt_burst_args(bt_pace, max_wall_seconds)
    if len(vcm_frames) == 0 or (cancel_event is not None and cancel_event.is_set()):
        return 0
    max_frames = round(USB_AUDIO_SAMPLE_RATE * MAX_BURST_PLAYBACK_SECONDS)
    frames = list(vcm_frames[:max_frames])
    if not frames:
        return 0
    audio_dur = len(frames) / USB_AUDIO_SAMPLE_RATE
    default_wall = min(MAX_BURST_PLAYBACK_SECONDS, audio_dur) + _USB_DEADLINE_SLACK_S
    wall_cap = max(0.05, default_wall if validated_wall is None else validated_wall)
    deadline = time.monotonic() + wall_cap
    bt_sink.prime_bt_audio()
    if (cancel_event is not None and cancel_event.is_set()) or time.monotonic() >= deadline:
        return 0
    packets_sent = 0
    next_tick = time.perf_counter()
    for start in range(0, len(frames), BT_HAPTICS_CHUNK_FRAMES):
        if (cancel_event is not None and cancel_event.is_set()) or time.monotonic() >= deadline:
            break
        chunk = frames[start : start + BT_HAPTICS_CHUNK_FRAMES]
        if len(chunk) < BT_HAPTICS_CHUNK_FRAMES:
            chunk = chunk + [(0.0, 0.0)] * (BT_HAPTICS_CHUNK_FRAMES - len(chunk))
        if pace_ok and packets_sent > 0:
            rem_wall = max(0.0, deadline - time.monotonic())
            delay = min(BT_HAPTICS_CADENCE_S, next_tick - time.perf_counter(), rem_wall)
            if _sleep_interruptible(delay, cancel_event) or time.monotonic() >= deadline:
                break
        bt_sink.send_bt_haptics(encode_bt_haptics_tlv(chunk))
        packets_sent += 1
        next_tick = max(next_tick + BT_HAPTICS_CADENCE_S, time.perf_counter())
    return packets_sent


@dataclass(frozen=True, slots=True)
class _BurstParams:
    target: ChannelTestTarget
    usb_only: bool
    duration_ms: int
    frequency_hz: float
    gain: float


def _burst_result(
    params: _BurstParams,
    *,
    played: bool,
    backend: str,
    frames_played: int = 0,
    bt_packets_sent: int = 0,
    endpoint: str = "",
    reason: str = "",
) -> dict[str, Any]:
    return {
        "target": params.target,
        "played": played,
        "backend": backend,
        "usb_only": params.usb_only,
        "duration_ms": params.duration_ms,
        "frequency_hz": params.frequency_hz,
        "gain": params.gain,
        "frames_played": frames_played,
        "bt_packets_sent": bt_packets_sent,
        "endpoint": endpoint,
        "reason": reason,
    }


def _dispatch_usb_channel_test(
    params: _BurstParams,
    speaker_frames: list[tuple[float, float]],
    vcm_frames: list[tuple[float, float]],
    *,
    usb_render_factory: Callable[[], UsbRenderSink] | None,
    cancel_event: threading.Event | None,
) -> dict[str, Any]:
    try:
        written, endpoint = play_usb_4ch_burst(
            speaker_frames,
            vcm_frames,
            speaker_gain=1.0 if params.usb_only else 0.0,
            usb_render_factory=usb_render_factory,
            cancel_event=cancel_event,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        return _burst_result(
            params, played=False, backend="usb_4ch_unavailable", reason=sanitize_audio_error(exc)
        )
    if written <= 0:
        return _burst_result(
            params,
            played=False,
            backend="usb_4ch_unavailable",
            endpoint=endpoint,
            reason="4-канальный USB-выход WASAPI не принял кадры (буфер остановлен или отменён).",
        )
    return _burst_result(
        params, played=True, backend="usb_4ch", frames_played=written, endpoint=endpoint
    )


def _dispatch_bt_channel_test(
    params: _BurstParams,
    vcm_frames: list[tuple[float, float]],
    *,
    bt_sink: BtHapticsSink | None,
    bt_pace: bool,
    cancel_event: threading.Event | None,
) -> dict[str, Any]:
    if bt_sink is None:
        return _burst_result(
            params,
            played=False,
            backend="bt_0x32_unavailable",
            reason="Канал Bluetooth-виброотдачи (0x32) сейчас недоступен.",
        )
    try:
        sent = play_bt_0x32_burst(
            vcm_frames, bt_sink, cancel_event=cancel_event, bt_pace=bt_pace
        )
    except (OSError, RuntimeError, ValueError) as exc:
        return _burst_result(
            params, played=False, backend="bt_0x32_unavailable", reason=sanitize_audio_error(exc)
        )
    frames_played = min(len(vcm_frames), sent * BT_HAPTICS_CHUNK_FRAMES) if sent > 0 else 0
    return _burst_result(
        params,
        played=sent > 0,
        backend="bt_0x32" if sent > 0 else "bt_0x32_unavailable",
        frames_played=frames_played,
        bt_packets_sent=sent,
        endpoint="DualSense BT 0x32 (3 kHz TLV)" if sent > 0 else "",
        reason="" if sent > 0 else "Не удалось отправить пакеты Bluetooth-виброотдачи (0x32).",
    )


def _check_channel_test_availability(
    params: _BurstParams, *, connection_mode: str, connected: bool, yield_active: bool
) -> dict[str, Any] | None:
    if yield_active:
        return _burst_result(
            params,
            played=False,
            backend="yielded",
            reason="Управление HID и 4-канальный звук временно уступлены активной игре или моду.",
        )
    if params.usb_only and (not connected or connection_mode != "usb"):
        return _burst_result(
            params,
            played=False,
            backend="usb_only_unavailable",
            reason=(
                "Тест динамика контроллера (L/R) работает только при подключении DualSense по "
                "USB-C (недоступно по Bluetooth, в демо-режиме или при отключённом контроллере)."
            ),
        )
    if not connected:
        return _burst_result(
            params,
            played=False,
            backend="disconnected",
            reason="Контроллер DualSense не подключён.",
        )
    return None


def _validate_burst_request(
    target: ChannelTestTarget,
    connection_mode: str,
    duration_ms: int,
    frequency_hz: float | None,
    gain: float,
    bt_pace: bool,
) -> _BurstParams:
    if not isinstance(bt_pace, bool):
        raise ValueError(f"bt_pace must be bool, got {type(bt_pace).__name__}")
    tgt, dur, freq, gn, _sr = _validate_channel_test_params(
        target, duration_ms, frequency_hz, gain, USB_AUDIO_SAMPLE_RATE
    )
    if (
        connection_mode == "bluetooth"
        and tgt not in _USB_ONLY_TARGETS
        and freq >= _BT_TLV_NYQUIST_HZ
    ):
        raise ValueError(
            f"frequency_hz ({freq}) must be strictly below Bluetooth 0x32 3 kHz TLV "
            f"Nyquist ({_BT_TLV_NYQUIST_HZ} Hz)"
        )
    return _BurstParams(tgt, tgt in _USB_ONLY_TARGETS, dur, freq, gn)


def run_channel_test_burst(
    target: ChannelTestTarget,
    *,
    connection_mode: str,
    connected: bool,
    yield_active: bool = False,
    bt_sink: BtHapticsSink | None = None,
    usb_render_factory: Callable[[], UsbRenderSink] | None = None,
    duration_ms: int = 350,
    frequency_hz: float | None = None,
    gain: float = 0.6,
    bt_pace: bool = True,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Execute an isolated VCM or USB speaker channel test with graceful transport fallbacks."""
    params = _validate_burst_request(
        target, connection_mode, duration_ms, frequency_hz, gain, bt_pace
    )
    blocked = _check_channel_test_availability(
        params, connection_mode=connection_mode, connected=connected, yield_active=yield_active
    )
    if blocked is not None:
        return blocked
    if connection_mode not in ("usb", "bluetooth"):
        return _burst_result(
            params,
            played=False,
            backend="mock",
            reason="Активен демо-режим; подключите DualSense для тактильной проверки.",
        )
    if connection_mode == "bluetooth" and bt_sink is None:
        return _dispatch_bt_channel_test(
            params, [], bt_sink=None, bt_pace=bt_pace, cancel_event=cancel_event
        )
    speaker_frames, vcm_frames = generate_channel_test_frames(
        params.target,
        duration_ms=params.duration_ms,
        frequency_hz=params.frequency_hz,
        gain=params.gain,
        sample_rate=USB_AUDIO_SAMPLE_RATE,
    )
    if connection_mode == "usb":
        return _dispatch_usb_channel_test(
            params, speaker_frames, vcm_frames,
            usb_render_factory=usb_render_factory, cancel_event=cancel_event,
        )
    return _dispatch_bt_channel_test(
        params, vcm_frames, bt_sink=bt_sink, bt_pace=bt_pace, cancel_event=cancel_event
    )
