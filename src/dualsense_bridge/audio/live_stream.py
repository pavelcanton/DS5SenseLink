"""Live Dual-Mode Audio-to-Haptics worker: USB 4-ch WASAPI + BT 0x32 TLV + Mock (Layer 1)."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import math
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import Any, Literal, Protocol, runtime_checkable

from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    encode_bt_haptics_tlv,
)
from dualsense_bridge.audio.wasapi_com import (
    enter_pro_audio_mmcss,
    enumerate_wasapi_render_endpoints,
    leave_pro_audio_mmcss,
)
from dualsense_bridge.audio.wasapi_ctypes import (
    WasapiDeviceInvalidatedError,
    Win32WasapiDualSenseRender,
    Win32WasapiLoopbackCapture,
)

logger = logging.getLogger(__name__)

LiveSinkMode = Literal["auto", "usb_4ch", "bt_0x32", "mock"]
ResolvedSinkMode = Literal["usb_4ch", "bt_0x32", "mock"]
BT_HAPTICS_CHUNK_FRAMES: int = 512
BT_HAPTICS_CADENCE_S: float = BT_HAPTICS_CHUNK_FRAMES / 48_000.0  # 10.667 ms
_BT_MAX_PENDING_FRAMES: int = 2048  # 42.67 ms bounded queue to prevent latency buildup
_USB_WRITE_MAX_RETRIES: int = 5
_USB_MAX_PENDING_FRAMES: int = 4800  # 100 ms bounded queue to prevent latency buildup
_RECONNECT_BACKOFF_MIN_S: float = 0.5
_RECONNECT_BACKOFF_MAX_S: float = 2.0
_FINITE_BOUND: float = 1.79e308

_RECOVERABLE_ERROR_MARKERS: tuple[str, ...] = (
    "88890004",
    "88890010",
    "win32 error 6",
    "win32 error 31",
    "win32 error 55",
    "win32 error 433",
    "win32 error 1167",
    "hid device is not open",
)


@contextlib.contextmanager
def _high_res_timer_scope(period_ms: int = 1) -> Iterator[bool]:
    """Acquire Windows 1ms timer resolution ONLY while the live audio worker loop runs."""
    if sys.platform != "win32":
        yield False
        return
    acquired = False
    winmm: Any = None
    try:
        winmm = ctypes.WinDLL("winmm", use_last_error=True)
        winmm.timeBeginPeriod.argtypes = [ctypes.c_uint]
        winmm.timeBeginPeriod.restype = ctypes.c_uint
        winmm.timeEndPeriod.argtypes = [ctypes.c_uint]
        winmm.timeEndPeriod.restype = ctypes.c_uint
        acquired = int(winmm.timeBeginPeriod(period_ms)) == 0
    except OSError as exc:
        logger.debug("winmm.timeBeginPeriod(%d) unavailable: %s", period_ms, exc)
    try:
        yield acquired
    finally:
        if acquired and winmm is not None:
            with contextlib.suppress(OSError):
                winmm.timeEndPeriod(period_ms)


def _is_recoverable_device_error(exc: BaseException) -> bool:
    if isinstance(exc, WasapiDeviceInvalidatedError):
        return True
    if not isinstance(exc, OSError):
        return False
    msg = str(exc).lower()
    return any(marker in msg for marker in _RECOVERABLE_ERROR_MARKERS)


class CaptureSource(Protocol):
    """Abstract stereo 48 kHz capture source for live WASAPI or mock testing."""

    @property
    def endpoint_name(self) -> str: ...
    def open(self) -> None: ...
    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]: ...
    def close(self) -> None: ...


class UsbRenderSink(Protocol):
    """Abstract 4-ch DualSense render sink."""

    @property
    def endpoint_name(self) -> str: ...
    def open(self) -> object: ...
    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int: ...
    def close(self) -> None: ...


@runtime_checkable
class BtHapticsSink(Protocol):
    """Structural protocol for Bluetooth 0x32 prime + haptics TLV delivery (no transport import)."""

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
        return {
            "running": self.running, "paused": self.paused, "pause_reason": self.pause_reason,
            "reconnecting": self.reconnecting, "sink_mode": self.sink_mode,
            "capture_endpoint": self.capture_endpoint, "render_endpoint": self.render_endpoint,
            "rms_left": self.rms_left, "rms_right": self.rms_right,
            "peak_left": self.peak_left, "peak_right": self.peak_right,
            "frames_processed": self.frames_processed, "bt_packets_sent": self.bt_packets_sent,
            "mmcss_active": self.mmcss_active, "last_error": self.last_error,
        }


class MockLoopbackCapture:
    """Deterministic synthetic low-frequency game audio generator for hardware-free testing."""

    def __init__(self, *, frame_count: int = BT_HAPTICS_CHUNK_FRAMES) -> None:
        self._frame_count = frame_count
        self._phase = 0.0
        self._open = False

    @property
    def endpoint_name(self) -> str:
        return "Mock System Loopback (48 kHz Stereo)"

    def open(self) -> None:
        self._open = True

    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        if not self._open:
            return []
        time.sleep(max(0.002, min(0.012, timeout_ms / 1000.0)))
        out: list[tuple[float, float]] = []
        inc_l = 2.0 * math.pi * 68.0 / 48_000.0
        ratio, sin, ph, wrap = 104.0 / 68.0, math.sin, self._phase, 2.0 * math.pi * 1000.0
        append_f = out.append
        for _ in range(self._frame_count):
            env = 0.35 + 0.25 * sin(ph * 0.05)
            append_f((env * sin(ph), env * sin(ph * ratio)))
            ph = (ph + inc_l) % wrap
        self._phase = ph
        return out

    def close(self) -> None:
        self._open = False


def _compute_rms_peak(frames: list[tuple[float, float]]) -> tuple[float, float, float, float]:
    n = len(frames)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    sum_l = sum_r = peak_l = peak_r = 0.0
    bound = _FINITE_BOUND
    for raw_l, raw_r in frames:
        lv = raw_l if -bound < raw_l < bound else 0.0
        rv = raw_r if -bound < raw_r < bound else 0.0
        al = -lv if lv < 0.0 else lv
        ar = -rv if rv < 0.0 else rv
        sum_l += lv * lv
        sum_r += rv * rv
        if al > peak_l:
            peak_l = al
        if ar > peak_r:
            peak_r = ar
    return (
        round(math.sqrt(sum_l / n), 4),
        round(math.sqrt(sum_r / n), 4),
        round(peak_l, 4),
        round(peak_r, 4),
    )


def resample_stereo_linear(
    frames: list[tuple[float, float]], src_rate: int, dst_rate: int
) -> list[tuple[float, float]]:
    """Linearly resample stereo float frames when render endpoint rate differs from 48 kHz."""
    n_in = len(frames)
    if n_in == 0:
        return []
    bound = _FINITE_BOUND
    clean_l = [
        (1.0 if lv > 1.0 else (-1.0 if lv < -1.0 else lv)) if -bound < lv < bound else 0.0
        for lv, _ in frames
    ]
    clean_r = [
        (1.0 if rv > 1.0 else (-1.0 if rv < -1.0 else rv)) if -bound < rv < bound else 0.0
        for _, rv in frames
    ]
    if src_rate <= 0 or dst_rate <= 0 or src_rate == dst_rate:
        return list(zip(clean_l, clean_r, strict=True))
    n_out = max(1, round(n_in * dst_rate / src_rate))
    ratio, last_idx = src_rate / dst_rate, n_in - 1
    out: list[tuple[float, float]] = []
    append_f = out.append
    for i in range(n_out):
        pos = i * ratio
        lo = min(int(pos), last_idx)
        hi = lo + 1 if lo < last_idx else last_idx
        frac = pos - lo
        l0, r0 = clean_l[lo], clean_r[lo]
        append_f((l0 + (clean_l[hi] - l0) * frac, r0 + (clean_r[hi] - r0) * frac))
    return out


class LiveAudioHapticsWorker:
    """Thread-safe live Audio-to-Haptics controller with USB 4-ch, BT 0x32, and Mock sinks."""

    _reconnect_backoff_min_s: float = _RECONNECT_BACKOFF_MIN_S
    _reconnect_backoff_max_s: float = _RECONNECT_BACKOFF_MAX_S

    def __init__(
        self,
        *,
        config: HapticsConfig | None = None,
        capture_factory: Callable[[], CaptureSource] | None = None,
        usb_render_factory: Callable[[], UsbRenderSink] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._config = config or HapticsConfig()
        self._processor = AudioToHapticsProcessor(self._config)
        self._capture_factory = capture_factory
        self._usb_render_factory = usb_render_factory
        self._stop_event = threading.Event()
        self._reconfig_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._bt_sink: BtHapticsSink | None = None
        self._requested_sink_mode: LiveSinkMode = "auto"
        self._active_mode: ResolvedSinkMode = "mock"
        self._connection_mode: str = "mock"
        self._transport_connected: bool = True
        self._paused = False
        self._pause_reason = ""
        self._reconnecting = False
        self._bt_primed = False
        self._bt_pending: list[tuple[float, float]] = []
        self._usb_pending_stereo: list[tuple[float, float]] = []
        self._usb_pending_vcm: list[tuple[float, float]] = []
        self._next_bt_tick = 0.0
        self._status = LiveHapticsStatus()

    def get_status(self) -> LiveHapticsStatus:
        with self._lock:
            return self._status

    def update_config(self, config: HapticsConfig) -> None:
        with self._lock:
            self._config = config
            self._processor = AudioToHapticsProcessor(config)

    def _clear_pending_locked(self) -> None:
        self._bt_primed = False
        self._bt_pending.clear()
        self._usb_pending_stereo.clear()
        self._usb_pending_vcm.clear()

    def _effective_pause_locked(self) -> tuple[bool, str]:
        if self._paused:
            return True, self._pause_reason
        if self._reconnecting:
            return True, "device_reconnecting"
        return False, ""

    def set_paused(self, paused: bool, reason: str = "") -> LiveHapticsStatus:
        """Pause/resume live render & BT TX (used automatically during native_usb_yield)."""
        with self._lock:
            self._paused = paused
            self._pause_reason = reason if paused else ""
            if paused:
                self._clear_pending_locked()
            eff_paused, eff_reason = self._effective_pause_locked()
            st = self._status
            self._status = replace(
                st,
                paused=eff_paused,
                pause_reason=eff_reason,
                reconnecting=self._reconnecting,
                rms_left=0.0 if eff_paused else st.rms_left,
                rms_right=0.0 if eff_paused else st.rms_right,
                peak_left=0.0 if eff_paused else st.peak_left,
                peak_right=0.0 if eff_paused else st.peak_right,
            )
            return self._status

    def reconfigure_transport(
        self, *, connection_mode: str, bt_sink: BtHapticsSink | None, connected: bool
    ) -> LiveHapticsStatus:
        """Update active transport state for hot-plug reconnect and USB <-> BT handoff."""
        with self._lock:
            prev_mode, prev_bt = self._active_mode, self._bt_sink
            self._connection_mode = connection_mode
            self._bt_sink = bt_sink
            self._transport_connected = connected
            if not self._status.running or self._requested_sink_mode == "mock":
                return self._status
            if not connected:
                self._reconnecting = True
                self._clear_pending_locked()
                eff_paused, eff_reason = self._effective_pause_locked()
                self._status = replace(
                    self._status,
                    paused=eff_paused, pause_reason=eff_reason, reconnecting=True,
                    rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0,
                )
                self._reconfig_event.set()
                self._wake_event.set()
                return self._status

            new_mode = self._resolve_sink_mode(self._requested_sink_mode, connection_mode, bt_sink)
            if new_mode != prev_mode or bt_sink is not prev_bt or self._reconnecting:
                self._active_mode = new_mode
                self._clear_pending_locked()
                self._reconfig_event.set()
                self._wake_event.set()
            return self._status

    def _resolve_sink_mode(
        self, requested: LiveSinkMode, connection_mode: str, bt_sink: BtHapticsSink | None
    ) -> ResolvedSinkMode:
        if requested != "auto":
            return requested
        if connection_mode == "usb":
            if self._usb_render_factory is not None:
                return "usb_4ch"
            with contextlib.suppress(OSError):
                if any(ep.is_dualsense for ep in enumerate_wasapi_render_endpoints()):
                    return "usb_4ch"
        if connection_mode == "bluetooth" and bt_sink is not None:
            return "bt_0x32"
        return "mock"

    def _stop_locked(self) -> LiveHapticsStatus:
        self._stop_event.set()
        self._wake_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.5)
        self._thread = None
        with self._lock:
            self._reconnecting = False
            self._clear_pending_locked()
            self._status = LiveHapticsStatus(
                running=False,
                paused=self._paused,
                pause_reason=self._pause_reason,
                reconnecting=False,
                sink_mode=self._status.sink_mode,
                frames_processed=self._status.frames_processed,
                bt_packets_sent=self._status.bt_packets_sent,
                last_error=self._status.last_error,
            )
            return self._status

    def start(
        self,
        *,
        sink_mode: LiveSinkMode = "auto",
        connection_mode: str = "mock",
        bt_sink: BtHapticsSink | None = None,
    ) -> LiveHapticsStatus:
        """Start the live background Audio-to-Haptics worker thread (serialized)."""
        with self._lifecycle_lock:
            self._stop_locked()
            resolved = self._resolve_sink_mode(sink_mode, connection_mode, bt_sink)
            if resolved == "bt_0x32" and bt_sink is None:
                raise ValueError("bt_0x32 mode requires a connected Bluetooth DualSense transport")
            self._stop_event.clear()
            self._reconfig_event.clear()
            self._wake_event.clear()
            with self._lock:
                self._requested_sink_mode = sink_mode
                self._active_mode = resolved
                self._connection_mode = connection_mode
                self._bt_sink = bt_sink
                self._transport_connected = True
                self._reconnecting = False
                self._clear_pending_locked()
                self._status = LiveHapticsStatus(
                    running=True, paused=self._paused, pause_reason=self._pause_reason,
                    reconnecting=False, sink_mode=resolved,
                )
            self._thread = threading.Thread(
                target=self._run_worker,
                args=(resolved,),
                name="dualsense-live-haptics",
                daemon=True,
            )
            self._thread.start()
            return self.get_status()

    def stop(self) -> LiveHapticsStatus:
        """Stop the live worker thread and release WASAPI/MMCSS resources cleanly."""
        with self._lifecycle_lock:
            return self._stop_locked()

    def _is_paused(self) -> bool:
        with self._lock:
            return self._paused

    def _open_backends(
        self, mode: ResolvedSinkMode
    ) -> tuple[CaptureSource, UsbRenderSink | None, str]:
        if mode == "mock":
            cap: CaptureSource = (
                self._capture_factory() if self._capture_factory else MockLoopbackCapture()
            )
            cap.open()
            return cap, None, "Mock 4-ch VCM Sink"
        cap = self._capture_factory() if self._capture_factory else Win32WasapiLoopbackCapture()
        cap.open()
        try:
            if mode == "usb_4ch":
                if self._is_paused():
                    return cap, None, "DualSense 4-ch WASAPI (Yielded)"
                render: UsbRenderSink = (
                    self._usb_render_factory()
                    if self._usb_render_factory
                    else Win32WasapiDualSenseRender()
                )
                render.open()
                return cap, render, render.endpoint_name or "DualSense 4-ch WASAPI"
            bt_sink = self._bt_sink
            if bt_sink is None:
                raise RuntimeError("bt_0x32 mode requires a Bluetooth DualSense transport")
            if not self._is_paused():
                bt_sink.prime_bt_audio()
                with self._lock:
                    self._bt_primed = True
                self._next_bt_tick = time.perf_counter()
            return cap, None, "DualSense BT 0x32 (3 kHz TLV)"
        except Exception:
            try:
                cap.close()
            except (OSError, RuntimeError) as close_exc:
                logger.debug("Capture cleanup after backend open error failed: %s", close_exc)
            raise

    def _close_backends(self, cap: CaptureSource | None, usb_render: UsbRenderSink | None) -> None:
        if usb_render is not None:
            try:
                usb_render.close()
            except (OSError, RuntimeError) as exc:
                logger.debug("USB render close failed: %s", exc)
        if cap is not None:
            try:
                cap.close()
            except (OSError, RuntimeError) as exc:
                logger.debug("Capture close failed: %s", exc)

    def _pop_bt_chunk(self) -> list[tuple[float, float]] | None:
        with self._lock:
            if self._paused or len(self._bt_pending) < BT_HAPTICS_CHUNK_FRAMES:
                return None
            chunk = self._bt_pending[:BT_HAPTICS_CHUNK_FRAMES]
            del self._bt_pending[:BT_HAPTICS_CHUNK_FRAMES]
            return chunk

    def _emit_bt_chunks(self, vcm: list[tuple[float, float]]) -> int:
        bt_sink = self._bt_sink
        if bt_sink is None:
            return 0
        with self._lock:
            if self._paused:
                return 0
            need_prime = not self._bt_primed
            self._bt_pending.extend(vcm)
            if len(self._bt_pending) > _BT_MAX_PENDING_FRAMES:
                del self._bt_pending[: len(self._bt_pending) - _BT_MAX_PENDING_FRAMES]
        if need_prime:
            bt_sink.prime_bt_audio()
            with self._lock:
                if not self._paused:
                    self._bt_primed = True
            self._next_bt_tick = time.perf_counter()
        sent = 0
        while not self._stop_event.is_set() and not self._reconfig_event.is_set():
            chunk = self._pop_bt_chunk()
            if chunk is None:
                break
            now = time.perf_counter()
            if self._next_bt_tick > now:
                time.sleep(min(BT_HAPTICS_CADENCE_S, self._next_bt_tick - now))
                now = time.perf_counter()
            if self._stop_event.is_set() or self._is_paused() or self._reconfig_event.is_set():
                break
            self._next_bt_tick += BT_HAPTICS_CADENCE_S
            if now - self._next_bt_tick > BT_HAPTICS_CADENCE_S * 3.0:
                self._next_bt_tick = now + BT_HAPTICS_CADENCE_S
            bt_sink.send_bt_haptics(encode_bt_haptics_tlv(chunk))
            sent += 1
        return sent

    def _write_usb_render(
        self,
        usb_render: UsbRenderSink,
        stereo: list[tuple[float, float]],
        vcm: list[tuple[float, float]],
        speaker_gain: float,
    ) -> int:
        render_fmt = getattr(usb_render, "render_format", None)
        dst_rate = int(getattr(render_fmt, "sample_rate", 48_000) or 48_000)
        if dst_rate != 48_000:
            stereo = resample_stereo_linear(stereo, 48_000, dst_rate)
            vcm = resample_stereo_linear(vcm, 48_000, dst_rate)
        with self._lock:
            if self._usb_pending_vcm:
                stereo = self._usb_pending_stereo + stereo
                vcm = self._usb_pending_vcm + vcm
                self._usb_pending_stereo.clear()
                self._usb_pending_vcm.clear()
        total, offset, stalls = min(len(stereo), len(vcm)), 0, 0
        while offset < total and not self._stop_event.is_set() and not self._is_paused():
            wrote = usb_render.write_frames(
                stereo[offset:total], vcm[offset:total], speaker_gain=speaker_gain
            )
            if wrote > 0:
                offset += min(wrote, total - offset)
                stalls = 0
            else:
                stalls += 1
                if stalls >= _USB_WRITE_MAX_RETRIES:
                    break
                time.sleep(0.002)
        if offset < total:
            with self._lock:
                if not self._paused:
                    keep = min(total - offset, _USB_MAX_PENDING_FRAMES)
                    start_idx = total - keep
                    self._usb_pending_stereo = list(stereo[start_idx:total])
                    self._usb_pending_vcm = list(vcm[start_idx:total])
        return offset

    def _reset_silence_meters(self) -> None:
        with self._lock:
            st = self._status
            if st.rms_left or st.rms_right or st.peak_left or st.peak_right:
                self._status = replace(
                    st, rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0
                )

    def _process_batch(
        self,
        stereo: list[tuple[float, float]],
        mode: ResolvedSinkMode,
        usb_render: UsbRenderSink | None,
    ) -> None:
        with self._lock:
            if self._paused:
                return
            proc = self._processor
            speaker_gain = 0.0  # Keep internal mono speaker muted during Audio-to-Haptics
        vcm = proc.process_to_vcm_stereo(stereo)
        rms_l, rms_r, peak_l, peak_r = _compute_rms_peak(vcm)
        bt_sent_delta = 0
        frames_delta = len(vcm)
        if mode == "usb_4ch" and usb_render is not None:
            frames_delta = self._write_usb_render(usb_render, stereo, vcm, speaker_gain)
        elif mode == "bt_0x32":
            bt_sent_delta = self._emit_bt_chunks(vcm)
        with self._lock:
            eff_paused, eff_reason = self._effective_pause_locked()
            st = self._status
            self._status = replace(
                st,
                paused=eff_paused,
                pause_reason=eff_reason,
                reconnecting=self._reconnecting,
                sink_mode=mode,
                rms_left=0.0 if eff_paused else rms_l,
                rms_right=0.0 if eff_paused else rms_r,
                peak_left=0.0 if eff_paused else peak_l,
                peak_right=0.0 if eff_paused else peak_r,
                frames_processed=st.frames_processed + frames_delta,
                bt_packets_sent=st.bt_packets_sent + bt_sent_delta,
                last_error=None,
            )

    def _record_worker_error(self, mode: ResolvedSinkMode, error_msg: str) -> None:
        logger.warning("Live Audio-to-Haptics worker (%s) stopped on error: %s", mode, error_msg)
        with self._lock:
            self._reconnecting = False
            self._status = replace(
                self._status,
                running=False, paused=self._paused, pause_reason=self._pause_reason,
                reconnecting=False, sink_mode=mode, mmcss_active=False,
                rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0,
                last_error=error_msg,
            )

    def _enter_reconnecting(
        self, mode: ResolvedSinkMode, error_msg: str | None, mmcss_active: bool
    ) -> None:
        with self._lock:
            self._reconnecting = True
            self._clear_pending_locked()
            eff_paused, eff_reason = self._effective_pause_locked()
            self._status = replace(
                self._status,
                running=True, paused=eff_paused, pause_reason=eff_reason, reconnecting=True,
                sink_mode=mode, mmcss_active=mmcss_active,
                rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0,
                last_error=error_msg,
            )

    def _wait_backoff(self, duration_s: float) -> None:
        self._wake_event.clear()
        if not self._stop_event.is_set() and not self._reconfig_event.is_set():
            self._wake_event.wait(timeout=duration_s)

    def _sync_usb_render_for_pause(
        self, mode: ResolvedSinkMode, usb_render: UsbRenderSink | None
    ) -> UsbRenderSink | None:
        if self._is_paused():
            if usb_render is not None:
                try:
                    usb_render.close()
                except (OSError, RuntimeError) as exc:
                    logger.debug("USB render close on pause failed: %s", exc)
            return None
        if mode == "usb_4ch" and usb_render is None:
            usb_render = (
                self._usb_render_factory()
                if self._usb_render_factory
                else Win32WasapiDualSenseRender()
            )
            usb_render.open()
            with self._lock:
                self._status = replace(
                    self._status,
                    render_endpoint=usb_render.endpoint_name or "DualSense 4-ch WASAPI",
                )
        return usb_render

    def _stream_until_event(
        self, cap: CaptureSource, usb_render: UsbRenderSink | None, mode: ResolvedSinkMode
    ) -> UsbRenderSink | None:
        while not self._stop_event.is_set() and not self._reconfig_event.is_set():
            usb_render = self._sync_usb_render_for_pause(mode, usb_render)
            if self._is_paused():
                time.sleep(0.025)
                continue
            stereo = cap.read_stereo_frames(timeout_ms=10)
            if stereo:
                self._process_batch(stereo, mode, usb_render)
            else:
                self._reset_silence_meters()
        return usb_render

    def _should_wait_for_hardware(self, mode: ResolvedSinkMode) -> bool:
        with self._lock:
            if self._requested_sink_mode == "mock":
                return False
            if not self._transport_connected:
                return True
            return mode == "bt_0x32" and self._bt_sink is None

    def _run_session_cycle(
        self, mode: ResolvedSinkMode, mmcss_active: bool, backoff_s: float
    ) -> tuple[bool, float]:
        """Run one open -> stream -> close cycle; return (keep_running, next_backoff_s)."""
        cap: CaptureSource | None = None
        usb_render: UsbRenderSink | None = None
        try:
            cap, usb_render, render_label = self._open_backends(mode)
            with self._lock:
                self._reconnecting = False
                eff_paused, eff_reason = self._effective_pause_locked()
                self._status = replace(
                    self._status,
                    running=True, paused=eff_paused, pause_reason=eff_reason, reconnecting=False,
                    sink_mode=mode, capture_endpoint=cap.endpoint_name,
                    render_endpoint=render_label, mmcss_active=mmcss_active, last_error=None,
                )
            usb_render = self._stream_until_event(cap, usb_render, mode)
            return True, self._reconnect_backoff_min_s
        except (OSError, RuntimeError, ValueError) as exc:
            if not (
                _is_recoverable_device_error(exc)
                or self._reconnecting
                or not self._transport_connected
            ):
                self._record_worker_error(mode, str(exc))
                return False, backoff_s
            logger.warning(
                "Live Audio-to-Haptics (%s) lost device, reconnecting in %.1fs: %s",
                mode, backoff_s, exc,
            )
            self._enter_reconnecting(mode, str(exc), mmcss_active)
            self._wait_backoff(backoff_s)
            return True, min(backoff_s * 2.0, self._reconnect_backoff_max_s)
        finally:
            self._close_backends(cap, usb_render)

    def _worker_loop(self, initial_mode: ResolvedSinkMode, mmcss_active: bool) -> None:
        mode: ResolvedSinkMode = initial_mode
        backoff_s = self._reconnect_backoff_min_s
        while not self._stop_event.is_set():
            if self._reconfig_event.is_set():
                self._reconfig_event.clear()
                with self._lock:
                    mode = self._active_mode
                backoff_s = self._reconnect_backoff_min_s
            if self._should_wait_for_hardware(mode):
                self._enter_reconnecting(mode, None, mmcss_active)
                self._wait_backoff(backoff_s)
                continue
            keep_running, backoff_s = self._run_session_cycle(mode, mmcss_active, backoff_s)
            if not keep_running:
                return

    def _run_worker(self, initial_mode: ResolvedSinkMode) -> None:
        mmcss_handle = enter_pro_audio_mmcss()
        try:
            with _high_res_timer_scope(1):
                self._worker_loop(initial_mode, mmcss_handle is not None)
        finally:
            leave_pro_audio_mmcss(mmcss_handle)
