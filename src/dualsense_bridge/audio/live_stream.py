"""Live Dual-Mode Audio-to-Haptics worker: USB 4-ch WASAPI + BT 0x32 TLV + Mock (Layer 1)."""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from typing import Literal, Protocol, runtime_checkable

from dualsense_bridge.audio import _win32_timer as _wt
from dualsense_bridge.audio import haptics as _hap
from dualsense_bridge.audio import resampler as _res
from dualsense_bridge.audio import wasapi_com as _wc
from dualsense_bridge.audio import wasapi_ctypes as _wct
from dualsense_bridge.audio.haptics import AudioToHapticsProcessor, HapticsConfig

MockLoopbackCapture = _hap.MockLoopbackCapture
Win32WasapiDualSenseRender = _wct.Win32WasapiDualSenseRender
Win32WasapiLoopbackCapture = _wct.Win32WasapiLoopbackCapture
encode_bt_haptics_tlv, _compute_rms_peak = _hap.encode_bt_haptics_tlv, _hap._compute_rms_peak
_apply_vcm_post_mixer = _hap._apply_vcm_post_mixer
StereoLinearResampler = _res.StereoLinearResampler
resample_stereo_linear = _res.resample_stereo_linear
_RECOVERABLE_ERROR_MARKERS = _wc._RECOVERABLE_ERROR_MARKERS
_high_res_timer_scope = _wt._high_res_timer_scope
_is_recoverable_device_error = _wc._is_recoverable_device_error
enter_pro_audio_mmcss, leave_pro_audio_mmcss = _wc.enter_pro_audio_mmcss, _wc.leave_pro_audio_mmcss
enumerate_wasapi_render_endpoints = _wc.enumerate_wasapi_render_endpoints
sanitize_audio_error = _wc.sanitize_audio_error

logger = logging.getLogger(__name__)
_Stereo = list[tuple[float, float]]
_VcmPostMixer = Callable[[_Stereo], _Stereo]
_VcmPlanarMixer = Callable[[list[float], list[float]], tuple[list[float], list[float]]]
LiveSinkMode = Literal["auto", "usb_4ch", "bt_0x32", "mock"]
ResolvedSinkMode = Literal["usb_4ch", "bt_0x32", "mock"]
_VALID_LIVE_SINK_MODES: frozenset[str] = frozenset({"auto", "usb_4ch", "bt_0x32", "mock"})
BT_HAPTICS_CHUNK_FRAMES: int = 512
BT_HAPTICS_CADENCE_S: float = BT_HAPTICS_CHUNK_FRAMES / 48_000.0  # 10.667 ms
_BT_MAX_PENDING_FRAMES, _USB_WRITE_MAX_RETRIES, _USB_MAX_PENDING_FRAMES = 2048, 5, 4800
_RECONNECT_BACKOFF_MIN_S, _RECONNECT_BACKOFF_MAX_S = 0.5, 2.0
class CaptureSource(Protocol):
    """Abstract stereo 48 kHz capture source for live WASAPI or mock testing."""
    @property
    def endpoint_name(self) -> str: ...
    def open(self) -> None: ...
    def read_stereo_frames(self, timeout_ms: int = 10) -> _Stereo: ...
    def close(self) -> None: ...
class UsbRenderSink(Protocol):
    """Abstract 4-ch DualSense render sink."""
    @property
    def endpoint_name(self) -> str: ...
    def open(self) -> object: ...
    def write_frames(
        self, stereo_frames: _Stereo, vcm_frames: _Stereo, *, speaker_gain: float = 0.0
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
        return asdict(self)
@dataclass(frozen=True, slots=True)
class _SessionCtx:
    gen: int | None
    stop: threading.Event
    reconfig: threading.Event
    wake: threading.Event
class LiveAudioHapticsWorker:
    """Thread-safe live Audio-to-Haptics controller with USB 4-ch, BT 0x32, and Mock sinks."""
    _reconnect_backoff_min_s = _RECONNECT_BACKOFF_MIN_S
    _reconnect_backoff_max_s = _RECONNECT_BACKOFF_MAX_S
    def __init__(
        self, *, config: HapticsConfig | None = None,
        capture_factory: Callable[[], CaptureSource] | None = None,
        usb_render_factory: Callable[[], UsbRenderSink] | None = None,
        vcm_post_mixer: _VcmPostMixer | None = None, trusted_vcm_post_mixer: bool = False,
        vcm_planar_mixer: _VcmPlanarMixer | None = None,
    ) -> None:
        if vcm_post_mixer is not None and not callable(vcm_post_mixer):
            raise TypeError("vcm_post_mixer must be callable or None")
        self._lock, self._lifecycle_lock = threading.Lock(), threading.Lock()
        self._config = config or HapticsConfig()
        self._processor = AudioToHapticsProcessor(self._config)
        self._capture_factory = self._default_capture_factory = capture_factory
        self._usb_render_factory, self._vcm_post_mixer = usb_render_factory, vcm_post_mixer
        self._vcm_post_mixer_trusted = bool(trusted_vcm_post_mixer and vcm_post_mixer is not None)
        self._vcm_planar_mixer = vcm_planar_mixer if self._vcm_post_mixer_trusted else None
        ev = threading.Event
        self._stop_event, self._reconfig_event, self._wake_event = ev(), ev(), ev()
        self._thread: threading.Thread | None = None
        self._generation = self._transport_version = 0
        self._bt_sink: BtHapticsSink | None = None
        self._requested_sink_mode: LiveSinkMode = "auto"
        self._active_mode: ResolvedSinkMode = "mock"
        self._connection_mode, self._transport_connected = "mock", True
        self._paused, self._pause_reason = False, ""
        self._reconnecting = self._bt_primed = False
        self._bt_pending, self._usb_pending_stereo = _Stereo(), _Stereo()
        self._usb_pending_vcm = _Stereo()
        self._usb_stereo_resampler: StereoLinearResampler | None = None
        self._usb_vcm_resampler: StereoLinearResampler | None = None
        self._next_bt_tick, self._status = 0.0, LiveHapticsStatus()
    def get_status(self) -> LiveHapticsStatus:
        with self._lock:
            return self._status
    def update_config(self, config: HapticsConfig) -> None:
        with self._lock:
            self._config, self._processor = config, AudioToHapticsProcessor(config)
    def set_vcm_post_mixer(
        self, mixer: _VcmPostMixer | None, *, trusted: bool = False,
        planar_mixer: _VcmPlanarMixer | None = None,
    ) -> None:
        """Install or clear a thread-safe VCM post-mix callback (e.g., trigger detents)."""
        if mixer is not None and not callable(mixer):
            raise TypeError("vcm_post_mixer must be callable or None")
        with self._lock:
            tr = bool(trusted and mixer is not None)
            self._vcm_post_mixer, self._vcm_post_mixer_trusted = mixer, tr
            self._vcm_planar_mixer = planar_mixer if tr else None
    def set_capture_factory(self, factory: Callable[[], CaptureSource] | None) -> None:
        """Replace capture_factory (None restores default) and hot-reconfigure if running."""
        if factory is not None and not callable(factory):
            raise TypeError("capture_factory must be callable or None")
        with self._lock:
            self._capture_factory = self._default_capture_factory if factory is None else factory
            if self._status.running:
                self._signal_reconfig_locked()
    def _clear_pending_locked(self) -> None:
        self._bt_primed = False
        self._bt_pending.clear()
        self._usb_pending_stereo.clear()
        self._usb_pending_vcm.clear()
        self._usb_stereo_resampler = self._usb_vcm_resampler = None
        self._processor = AudioToHapticsProcessor(self._config)
    def _signal_reconfig_locked(self) -> None:
        self._clear_pending_locked()
        self._reconfig_event.set()
        self._wake_event.set()
    def _effective_pause_locked(self) -> tuple[bool, str]:
        return (True, self._pause_reason) if self._paused else (
            (True, "device_reconnecting") if self._reconnecting else (False, "")
        )
    def set_paused(self, paused: bool, reason: str = "") -> LiveHapticsStatus:
        """Pause/resume live render & BT TX (used automatically during native_usb_yield)."""
        with self._lock:
            self._paused, self._pause_reason = paused, (reason if paused else "")
            if paused:
                self._clear_pending_locked()
            self._wake_event.set()
            ep, er = self._effective_pause_locked()
            st = self._status
            self._status = replace(
                st, paused=ep, pause_reason=er, reconnecting=self._reconnecting,
                rms_left=0.0 if ep else st.rms_left, rms_right=0.0 if ep else st.rms_right,
                peak_left=0.0 if ep else st.peak_left, peak_right=0.0 if ep else st.peak_right,
            )
            return self._status
    def _default_ctx(self) -> _SessionCtx:
        return _SessionCtx(None, self._stop_event, self._reconfig_event, self._wake_event)
    def _is_stale_gen_locked(self, gen: int | None) -> bool:
        return gen is not None and gen != self._generation
    def reconfigure_transport(
        self, *, connection_mode: str, bt_sink: BtHapticsSink | None, connected: bool
    ) -> LiveHapticsStatus:
        """Update active transport state for hot-plug reconnect and USB <-> BT handoff."""
        with self._lock:
            self._transport_version += 1
            ver = self._transport_version
            if not self._status.running or self._requested_sink_mode == "mock":
                self._connection_mode, self._bt_sink = connection_mode, bt_sink
                self._transport_connected = connected
                return self._status
            if not connected:
                self._connection_mode, self._bt_sink = connection_mode, bt_sink
                self._transport_connected, self._reconnecting = False, True
                self._signal_reconfig_locked()
                ep, er = self._effective_pause_locked()
                self._status = replace(
                    self._status, paused=ep, pause_reason=er, reconnecting=True,
                    rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0)
                return self._status
            requested, gen = self._requested_sink_mode, self._generation
        new_mode = self._resolve_sink_mode(requested, connection_mode, bt_sink)
        with self._lock:
            if self._transport_version != ver:
                return self._status
            prev_mode, prev_bt = self._active_mode, self._bt_sink
            if requested == "auto" and connection_mode == "usb" and new_mode == "mock":
                new_mode = "usb_4ch"
            self._connection_mode, self._bt_sink, self._transport_connected = (
                connection_mode, bt_sink, True)
            if self._generation != gen or not self._status.running:
                return self._status
            if new_mode != prev_mode or bt_sink is not prev_bt or self._reconnecting:
                self._active_mode = new_mode
                self._signal_reconfig_locked()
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
        return "bt_0x32" if (connection_mode == "bluetooth" and bt_sink is not None) else "mock"
    def _stop_locked(self) -> LiveHapticsStatus:
        with self._lock:
            stop_evt, wake_evt = self._stop_event, self._wake_event
        stop_evt.set()
        wake_evt.set()
        if (thread := self._thread) is not None and thread.is_alive():
            thread.join(timeout=1.5)
            if thread.is_alive():
                logger.warning("Live Audio-to-Haptics worker join(1.5s) timed out; gen invalidated")
        self._thread = None
        with self._lock:
            self._generation += 1
            self._reconnecting = False
            self._clear_pending_locked()
            st = self._status
            self._status = LiveHapticsStatus(
                running=False, paused=self._paused, pause_reason=self._pause_reason,
                sink_mode=st.sink_mode, frames_processed=st.frames_processed,
                bt_packets_sent=st.bt_packets_sent, last_error=st.last_error,
            )
            return self._status
    def _resolve_start_mode(
        self, mode: LiveSinkMode, conn: str, bt: BtHapticsSink | None, ok: bool
    ) -> ResolvedSinkMode:
        res = "mock" if (mode == "auto" and not ok) else self._resolve_sink_mode(mode, conn, bt)
        return "usb_4ch" if (mode == "auto" and conn == "usb" and ok and res == "mock") else res
    def _commit_start_locked(self, mode: LiveSinkMode, res: ResolvedSinkMode) -> _SessionCtx:
        self._generation += 1
        self._transport_version += 1
        ev = threading.Event
        ctx = _SessionCtx(self._generation, ev(), ev(), ev())
        self._stop_event, self._reconfig_event, self._wake_event = ctx.stop, ctx.reconfig, ctx.wake
        self._requested_sink_mode, self._active_mode = mode, res
        self._reconnecting = mode != "mock" and not self._transport_connected
        self._clear_pending_locked()
        ep, er = self._effective_pause_locked()
        self._status = LiveHapticsStatus(
            running=True, paused=ep, pause_reason=er, reconnecting=self._reconnecting,
            sink_mode=res)
        return ctx
    def _resolve_start(
        self, mode: LiveSinkMode, conn: str, bt_sink: BtHapticsSink | None, ok: bool
    ) -> tuple[ResolvedSinkMode, _SessionCtx]:
        cur_conn, cur_bt, cur_ok, raced, attempt = conn, bt_sink, ok, False, 0
        with self._lock:
            start_ver = self._transport_version
        while True:
            resolved = self._resolve_start_mode(mode, cur_conn, cur_bt, cur_ok)
            with self._lock:
                unchanged = self._transport_version == start_ver
                if not unchanged and attempt < 3:
                    cur_conn, cur_bt = self._connection_mode, self._bt_sink
                    cur_ok, start_ver = self._transport_connected, self._transport_version
                    raced, attempt = True, attempt + 1
                    continue
                if not raced and unchanged:
                    self._connection_mode, self._bt_sink = cur_conn, cur_bt
                    self._transport_connected = cur_ok
                return resolved, self._commit_start_locked(mode, resolved)
    def _launch_worker_thread(
        self, resolved: ResolvedSinkMode, ctx: _SessionCtx
    ) -> LiveHapticsStatus:
        thread = threading.Thread(
            target=self._run_worker, args=(resolved, ctx),
            name="dualsense-live-haptics", daemon=True,
        )
        try:
            thread.start()
        except BaseException:
            ctx.stop.set()
            ctx.wake.set()
            with self._lock:
                if self._generation == ctx.gen:
                    self._status = replace(self._status, running=False)
            raise
        self._thread = thread
        return self.get_status()
    def start(
        self, *, sink_mode: LiveSinkMode = "auto", connection_mode: str = "mock",
        bt_sink: BtHapticsSink | None = None, connected: bool = True,
    ) -> LiveHapticsStatus:
        """Start the live background Audio-to-Haptics worker thread (serialized)."""
        if not isinstance(sink_mode, str) or sink_mode not in _VALID_LIVE_SINK_MODES:
            raise ValueError(f"Unsupported sink_mode: {sink_mode!r}")
        if not isinstance(connected, bool):
            raise ValueError(f"connected must be a bool, got {type(connected).__name__}")
        if sink_mode == "bt_0x32" and bt_sink is None:
            raise ValueError("bt_0x32 mode requires a connected Bluetooth DualSense transport")
        with self._lifecycle_lock:
            self._stop_locked()
            res, ctx = self._resolve_start(sink_mode, connection_mode, bt_sink, connected)
            return self._launch_worker_thread(res, ctx)
    def stop(self) -> LiveHapticsStatus:
        """Stop the live worker thread and release WASAPI/MMCSS resources cleanly."""
        with self._lifecycle_lock:
            return self._stop_locked()
    def _is_paused(self) -> bool:
        with self._lock:
            return self._paused
    def _prime_bt_sink(self, bt_sink: BtHapticsSink, ctx: _SessionCtx) -> bool:
        if ctx.stop.is_set() or ctx.reconfig.is_set():
            return False
        bt_sink.prime_bt_audio()
        with self._lock:
            if (not self._is_stale_gen_locked(ctx.gen) and not self._paused
                    and not self._reconnecting and self._bt_sink is bt_sink
                    and not ctx.stop.is_set() and not ctx.reconfig.is_set()):
                self._bt_primed, self._next_bt_tick = True, time.perf_counter()
                return True
        return False
    def _open_usb_render(self, ctx: _SessionCtx) -> tuple[UsbRenderSink | None, str]:
        render: UsbRenderSink = (
            self._usb_render_factory() if self._usb_render_factory else Win32WasapiDualSenseRender()
        )
        try:
            render.open()
            if self._is_paused() or ctx.stop.is_set() or ctx.reconfig.is_set():
                self._close_backends(None, render)
                return None, "DualSense 4-ch WASAPI (Yielded)"
            return render, render.endpoint_name or "DualSense 4-ch WASAPI"
        except BaseException:
            self._close_backends(None, render)
            raise
    def _open_backends(
        self, mode: ResolvedSinkMode, ctx: _SessionCtx | None = None
    ) -> tuple[CaptureSource, UsbRenderSink | None, str]:
        c = ctx or self._default_ctx()
        with self._lock:
            cap_factory = self._capture_factory
        if mode == "mock":
            cap: CaptureSource = cap_factory() if cap_factory else MockLoopbackCapture()
            cap.open()
            return cap, None, "Mock 4-ch VCM Sink"
        cap = cap_factory() if cap_factory else Win32WasapiLoopbackCapture()
        cap.open()
        try:
            if mode == "usb_4ch":
                if self._is_paused():
                    return cap, None, "DualSense 4-ch WASAPI (Yielded)"
                return cap, *self._open_usb_render(c)
            with self._lock:
                bt_sink, should_prime = self._bt_sink, not self._paused and not self._reconnecting
            if bt_sink is None:
                raise RuntimeError("bt_0x32 mode requires a Bluetooth DualSense transport")
            if should_prime:
                self._prime_bt_sink(bt_sink, c)
            return cap, None, "DualSense BT 0x32 (3 kHz TLV)"
        except BaseException:
            self._close_backends(cap, None)
            raise
    @staticmethod
    def _close_one(obj: CaptureSource | UsbRenderSink | None, label: str) -> None:
        if obj is not None:
            try:
                obj.close()
            except (OSError, RuntimeError) as exc:
                logger.debug("%s close failed: %s", label, exc)
    def _close_backends(self, cap: CaptureSource | None, usb_render: UsbRenderSink | None) -> None:
        try:
            self._close_one(usb_render, "USB render")
        finally:
            self._close_one(cap, "Capture")
    def _can_send_bt_locked(self, bt_sink: BtHapticsSink, gen: int | None) -> bool:
        return (not self._is_stale_gen_locked(gen) and not self._paused
                and not self._reconnecting and self._bt_sink is bt_sink and self._bt_primed)
    def _pop_bt_chunk(
        self, bt_sink: BtHapticsSink, gen: int | None = None
    ) -> tuple[_Stereo, float] | None:
        with self._lock:
            if (not self._can_send_bt_locked(bt_sink, gen)
                    or len(self._bt_pending) < BT_HAPTICS_CHUNK_FRAMES):
                return None
            chunk = self._bt_pending[:BT_HAPTICS_CHUNK_FRAMES]
            del self._bt_pending[:BT_HAPTICS_CHUNK_FRAMES]
            return chunk, self._next_bt_tick
    def _emit_bt_chunks(self, vcm: _Stereo, ctx: _SessionCtx | None = None) -> int:
        c = ctx or self._default_ctx()
        with self._lock:
            if (self._is_stale_gen_locked(c.gen) or self._paused
                    or self._reconnecting or self._bt_sink is None):
                return 0
            bt_sink, need_prime = self._bt_sink, not self._bt_primed
            self._bt_pending.extend(vcm)
            if len(self._bt_pending) > _BT_MAX_PENDING_FRAMES:
                del self._bt_pending[: len(self._bt_pending) - _BT_MAX_PENDING_FRAMES]
        if need_prime and not self._prime_bt_sink(bt_sink, c):
            return 0
        sent = 0
        while not c.stop.is_set() and not c.reconfig.is_set():
            if (popped := self._pop_bt_chunk(bt_sink, c.gen)) is None:
                break
            chunk, next_tick = popped
            if next_tick > (now := time.perf_counter()):
                time.sleep(min(BT_HAPTICS_CADENCE_S, next_tick - now))
                now = time.perf_counter()
            with self._lock:
                if (c.stop.is_set() or c.reconfig.is_set()
                        or not self._can_send_bt_locked(bt_sink, c.gen)):
                    break
                nxt = self._next_bt_tick + BT_HAPTICS_CADENCE_S
                self._next_bt_tick = (
                    now + BT_HAPTICS_CADENCE_S if now - nxt > BT_HAPTICS_CADENCE_S * 3.0 else nxt)
            bt_sink.send_bt_haptics(encode_bt_haptics_tlv(chunk))
            sent += 1
        return sent
    def _resample_usb_pair(
        self, dst_rate: int, stereo: _Stereo, vcm: _Stereo, gen: int | None = None
    ) -> tuple[_Stereo, _Stereo]:
        with self._lock:
            if self._is_stale_gen_locked(gen):
                return [], []
            st_res, vcm_res = self._usb_stereo_resampler, self._usb_vcm_resampler
            if st_res is None or vcm_res is None or st_res.dst_rate != dst_rate:
                st_res = StereoLinearResampler(48_000, dst_rate)
                vcm_res = StereoLinearResampler(48_000, dst_rate)
                self._usb_stereo_resampler, self._usb_vcm_resampler = st_res, vcm_res
        return st_res.process(stereo), vcm_res.process(vcm)
    def _write_usb_render(
        self, usb_render: UsbRenderSink, stereo: _Stereo, vcm: _Stereo,
        speaker_gain: float, ctx: _SessionCtx | None = None,
    ) -> int:
        c = ctx or self._default_ctx()
        raw = getattr(getattr(usb_render, "render_format", None), "sample_rate", 48_000)
        lo_sr, hi_sr = _wc._MIN_RENDER_SAMPLE_RATE, _wc._MAX_RENDER_SAMPLE_RATE
        ok_sr = isinstance(raw, int) and not isinstance(raw, bool) and lo_sr <= raw <= hi_sr
        dst_rate = raw if ok_sr else 48_000
        if dst_rate != 48_000:
            stereo, vcm = self._resample_usb_pair(dst_rate, stereo, vcm, c.gen)
        with self._lock:
            if self._is_stale_gen_locked(c.gen):
                return 0
            if self._usb_pending_vcm:
                stereo, vcm = self._usb_pending_stereo + stereo, self._usb_pending_vcm + vcm
                self._usb_pending_stereo.clear()
                self._usb_pending_vcm.clear()
        total, offset, stalls = min(len(stereo), len(vcm)), 0, 0
        while offset < total and not (c.stop.is_set() or c.reconfig.is_set() or self._is_paused()):
            wrote = usb_render.write_frames(
                stereo[offset:total], vcm[offset:total], speaker_gain=speaker_gain)
            if wrote > 0:
                offset, stalls = offset + min(wrote, total - offset), 0
            else:
                stalls += 1
                if getattr(usb_render, "event_driven", False) or stalls >= _USB_WRITE_MAX_RETRIES:
                    break
                time.sleep(0.002)
        if offset < total:
            self._save_usb_pending(stereo, vcm, offset, total, c)
        return offset
    def _save_usb_pending(
        self, stereo: _Stereo, vcm: _Stereo, offset: int, total: int, ctx: _SessionCtx
    ) -> None:
        with self._lock:
            if not (self._is_stale_gen_locked(ctx.gen) or self._paused or self._reconnecting
                    or ctx.reconfig.is_set() or ctx.stop.is_set()):
                start_idx = total - min(total - offset, _USB_MAX_PENDING_FRAMES)
                self._usb_pending_stereo = list(stereo[start_idx:total])
                self._usb_pending_vcm = list(vcm[start_idx:total])
    def _reset_silence_meters(self, gen: int | None = None) -> None:
        with self._lock:
            st = self._status
            if not self._is_stale_gen_locked(gen) and (
                st.rms_left or st.rms_right or st.peak_left or st.peak_right
            ):
                self._status = replace(
                    st, rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0)
    def _render_silent_post_mix(self, gen: int | None) -> tuple[_Stereo, _Stereo] | None:
        with self._lock:
            if self._is_stale_gen_locked(gen) or self._paused or self._vcm_post_mixer is None:
                return None
            post_mix, trusted = self._vcm_post_mixer, self._vcm_post_mixer_trusted
        silent = [(0.0, 0.0)] * BT_HAPTICS_CHUNK_FRAMES
        mixed = _apply_vcm_post_mixer(post_mix, silent, trusted=trusted)
        if (trusted and mixed is silent) or not any(a or b for a, b in mixed):
            return None
        return (silent, mixed)
    def _commit_batch_status(
        self, mode: ResolvedSinkMode, rms_l: float, rms_r: float, peak_l: float, peak_r: float,
        frames_delta: int, bt_sent_delta: int, gen: int | None,
    ) -> None:
        with self._lock:
            if self._is_stale_gen_locked(gen):
                return
            ep, er = self._effective_pause_locked()
            st = self._status
            self._status = replace(
                st, paused=ep, pause_reason=er, reconnecting=self._reconnecting, sink_mode=mode,
                rms_left=0.0 if ep else rms_l, rms_right=0.0 if ep else rms_r,
                peak_left=0.0 if ep else peak_l, peak_right=0.0 if ep else peak_r,
                frames_processed=st.frames_processed + frames_delta,
                bt_packets_sent=st.bt_packets_sent + bt_sent_delta,
                last_error=st.last_error if self._reconnecting else None,
            )
    def _try_usb_planar_batch(
        self, cap: CaptureSource, usb_render: UsbRenderSink, ctx: _SessionCtx
    ) -> tuple[bool, bool]:
        if (io_pair := _hap._resolve_planar_usb_io(cap, usb_render)) is None:
            return False, False
        read_pl, write_pl = io_pair
        with self._lock:
            if (self._is_stale_gen_locked(ctx.gen) or self._paused or self._usb_pending_vcm
                    or (self._vcm_post_mixer is not None and self._vcm_planar_mixer is None)):
                return False, False
            proc, pl_mix = self._processor, self._vcm_planar_mixer
        in_l, in_r = read_pl(timeout_ms=10)
        if ctx.stop.is_set() or ctx.reconfig.is_set() or not in_l:
            return True, False
        vl, vr, rl, rr, pl, pr = _hap._run_planar_dsp_and_meters(proc, in_l, in_r, pl_mix)
        total, offset = len(vl), int(write_pl(vl, vr))
        if offset < total:
            offset += self._write_usb_render(
                usb_render, list(zip(in_l[offset:total], in_r[offset:total], strict=True)),
                list(zip(vl[offset:total], vr[offset:total], strict=True)), 0.0, ctx,
            )
        self._commit_batch_status("usb_4ch", rl, rr, pl, pr, offset, 0, ctx.gen)
        return True, True
    def _process_batch(
        self, stereo: _Stereo, mode: ResolvedSinkMode, usb_render: UsbRenderSink | None,
        ctx: _SessionCtx | None = None, *, premixed_vcm: _Stereo | None = None,
    ) -> None:
        c = ctx or self._default_ctx()
        if mode == "usb_4ch" and usb_render is None:
            return
        with self._lock:
            if self._is_stale_gen_locked(c.gen) or self._paused:
                return
            proc, pm, tr = self._processor, self._vcm_post_mixer, self._vcm_post_mixer_trusted
        vcm = (
            premixed_vcm if premixed_vcm is not None
            else _apply_vcm_post_mixer(pm, proc.process_to_vcm_stereo(stereo), trusted=tr)
        )
        rms_l, rms_r, peak_l, peak_r = _compute_rms_peak(vcm)
        bt_d, fr_d = 0, len(vcm)
        if mode == "usb_4ch" and usb_render is not None:
            fr_d = self._write_usb_render(usb_render, stereo, vcm, 0.0, c)
        elif mode == "bt_0x32":
            bt_d = self._emit_bt_chunks(vcm, c)
        self._commit_batch_status(mode, rms_l, rms_r, peak_l, peak_r, fr_d, bt_d, c.gen)
    def _record_worker_error(
        self, mode: ResolvedSinkMode, error_msg: str, gen: int | None = None
    ) -> None:
        safe_msg = sanitize_audio_error(error_msg)
        logger.warning("Live Audio-to-Haptics worker (%s) stopped on error: %s", mode, safe_msg)
        with self._lock:
            if not self._is_stale_gen_locked(gen):
                self._reconnecting = False
                self._status = replace(
                    self._status, running=False, paused=self._paused,
                    pause_reason=self._pause_reason, reconnecting=False, sink_mode=mode,
                    mmcss_active=False, rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0,
                    last_error=safe_msg)
    def _enter_reconnecting(
        self, mode: ResolvedSinkMode, error_msg: str | None, mmcss_active: bool,
        gen: int | None = None,
    ) -> None:
        safe_msg = None if error_msg is None else sanitize_audio_error(error_msg)
        with self._lock:
            if not self._is_stale_gen_locked(gen):
                self._reconnecting = True
                self._clear_pending_locked()
                ep, er = self._effective_pause_locked()
                self._status = replace(
                    self._status, running=True, paused=ep, pause_reason=er, reconnecting=True,
                    sink_mode=mode, mmcss_active=mmcss_active, rms_left=0.0, rms_right=0.0,
                    peak_left=0.0, peak_right=0.0, last_error=safe_msg)
    def _wait_backoff(self, duration_s: float, ctx: _SessionCtx | None = None) -> None:
        c = ctx or self._default_ctx()
        c.wake.clear()
        if not c.stop.is_set() and not c.reconfig.is_set():
            c.wake.wait(timeout=duration_s)
    def _sync_usb_render_for_pause(
        self, mode: ResolvedSinkMode, usb_render: UsbRenderSink | None, ctx: _SessionCtx
    ) -> tuple[UsbRenderSink | None, bool]:
        if self._is_paused():
            if usb_render is not None:
                self._close_backends(None, usb_render)
            return None, True
        if mode == "usb_4ch" and usb_render is None:
            usb_render, label = self._open_usb_render(ctx)
            if usb_render is None:
                return None, True
            try:
                with self._lock:
                    if not self._is_stale_gen_locked(ctx.gen):
                        self._status = replace(self._status, render_endpoint=label)
            except BaseException:
                self._close_backends(None, usb_render)
                raise
        return usb_render, False
    def _flush_bt_tail_on_silence(self, mode: ResolvedSinkMode, ctx: _SessionCtx) -> None:
        if mode != "bt_0x32":
            return
        with self._lock:
            rem = len(self._bt_pending)
            if (self._is_stale_gen_locked(ctx.gen) or self._paused or self._reconnecting
                    or self._bt_sink is None or not 0 < rem < BT_HAPTICS_CHUNK_FRAMES):
                return
            pad = [(0.0, 0.0)] * (BT_HAPTICS_CHUNK_FRAMES - rem)
        if (sent := self._emit_bt_chunks(pad, ctx)) > 0:
            with self._lock:
                if not self._is_stale_gen_locked(ctx.gen):
                    self._status = replace(
                        self._status, bt_packets_sent=self._status.bt_packets_sent + sent)
    def _handle_empty_capture(
        self, t0: float, next_silent: float, mode: ResolvedSinkMode,
        usb_render: UsbRenderSink | None, ctx: _SessionCtx,
    ) -> float:
        now = time.monotonic()
        if now - t0 < 0.002 and not (ctx.stop.is_set() or ctx.reconfig.is_set()):
            ctx.wake.wait(timeout=0.005)
            now = time.monotonic()
        if next_silent > now and not (ctx.stop.is_set() or ctx.reconfig.is_set()):
            ctx.wake.wait(timeout=min(BT_HAPTICS_CADENCE_S, next_silent - now))
        if ctx.stop.is_set() or ctx.reconfig.is_set():
            return next_silent
        if (det := self._render_silent_post_mix(ctx.gen)) is not None:
            self._process_batch(det[0], mode, usb_render, ctx, premixed_vcm=det[1])
            return time.monotonic() + BT_HAPTICS_CADENCE_S
        self._flush_bt_tail_on_silence(mode, ctx)
        self._reset_silence_meters(ctx.gen)
        return 0.0
    def _stream_until_event(
        self, cap: CaptureSource, usb_render: UsbRenderSink | None,
        mode: ResolvedSinkMode, ctx: _SessionCtx,
    ) -> UsbRenderSink | None:
        next_silent = 0.0
        try:
            while not ctx.stop.is_set() and not ctx.reconfig.is_set():
                usb_render, paused = self._sync_usb_render_for_pause(mode, usb_render, ctx)
                if paused:
                    break
                t0 = time.monotonic()
                handled, had_audio = (
                    self._try_usb_planar_batch(cap, usb_render, ctx)
                    if (mode == "usb_4ch" and usb_render is not None)
                    else (False, False)
                )
                if handled:
                    if ctx.stop.is_set() or ctx.reconfig.is_set():
                        break
                    next_silent = 0.0 if had_audio else self._handle_empty_capture(
                        t0, next_silent, mode, usb_render, ctx)
                    continue
                stereo = cap.read_stereo_frames(timeout_ms=10)
                if ctx.stop.is_set() or ctx.reconfig.is_set():
                    break
                if stereo:
                    self._process_batch(stereo, mode, usb_render, ctx)
                    next_silent = 0.0
                else:
                    next_silent = self._handle_empty_capture(t0, next_silent, mode, usb_render, ctx)
            return usb_render
        except BaseException:
            self._close_backends(None, usb_render)
            raise
    def _should_wait_for_hardware(self, mode: ResolvedSinkMode) -> bool:
        with self._lock:
            if self._requested_sink_mode == "mock":
                return False
            usb_wait = (mode == "usb_4ch" and not self._usb_render_factory
                        and self._connection_mode != "usb")
            return (not self._transport_connected or usb_wait
                    or (mode == "bt_0x32" and self._bt_sink is None))
    def _run_session_cycle(
        self, mode: ResolvedSinkMode, mmcss_active: bool, backoff_s: float, ctx: _SessionCtx
    ) -> tuple[bool, float]:
        """Run one open -> stream -> close cycle; return (keep_running, next_backoff_s)."""
        cap: CaptureSource | None = None
        usb_render: UsbRenderSink | None = None
        try:
            cap, usb_render, render_label = self._open_backends(mode, ctx)
            with self._lock:
                hw_disc = self._requested_sink_mode != "mock" and not self._transport_connected
                if (self._is_stale_gen_locked(ctx.gen) or hw_disc
                        or ctx.reconfig.is_set() or ctx.stop.is_set()):
                    return True, self._reconnect_backoff_min_s
                self._reconnecting = False
                ep, er = self._effective_pause_locked()
                self._status = replace(
                    self._status, running=True, paused=ep, pause_reason=er, reconnecting=False,
                    sink_mode=mode, capture_endpoint=cap.endpoint_name,
                    render_endpoint=render_label, mmcss_active=mmcss_active, last_error=None)
            active_render, usb_render = usb_render, None
            usb_render = self._stream_until_event(cap, active_render, mode, ctx)
            return True, self._reconnect_backoff_min_s
        except (OSError, RuntimeError, ValueError) as exc:
            if ctx.stop.is_set():
                return False, backoff_s
            if ctx.reconfig.is_set():
                return True, self._reconnect_backoff_min_s
            safe_err = sanitize_audio_error(exc)
            with self._lock:
                ppl_fb = (self._capture_factory is not self._default_capture_factory
                          and _wc._is_access_denied_error(exc))
                if ppl_fb:
                    self._capture_factory = self._default_capture_factory
                hw_disc = self._requested_sink_mode != "mock" and not self._transport_connected
                should_recover = _is_recoverable_device_error(exc) or self._reconnecting or hw_disc
            if ppl_fb:
                logger.warning("Process loopback denied, falling back to system: %s", safe_err)
                return True, self._reconnect_backoff_min_s
            if not should_recover:
                self._record_worker_error(mode, safe_err, ctx.gen)
                return False, backoff_s
            logger.warning("Live A2H (%s) lost device, retry %.1fs: %s", mode, backoff_s, safe_err)
            self._enter_reconnecting(mode, safe_err, mmcss_active, ctx.gen)
            self._wait_backoff(backoff_s, ctx)
            return True, min(backoff_s * 2.0, self._reconnect_backoff_max_s)
        finally:
            self._close_backends(cap, usb_render)
    def _wait_paused(self, mode: ResolvedSinkMode, mmcss_active: bool, ctx: _SessionCtx) -> None:
        with self._lock:
            if not self._paused or self._is_stale_gen_locked(ctx.gen):
                return
            ctx.wake.clear()
            ep, er = self._effective_pause_locked()
            st = self._status
            yld = mode == "usb_4ch" and er == "native_usb_yield"
            lbl = "DualSense 4-ch WASAPI (Yielded)" if yld else st.render_endpoint
            self._status = replace(
                st, running=True, paused=ep, pause_reason=er, reconnecting=self._reconnecting,
                sink_mode=mode, render_endpoint=lbl, mmcss_active=mmcss_active,
                rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0)
        if not ctx.stop.is_set() and not ctx.reconfig.is_set():
            ctx.wake.wait()
    def _worker_loop(
        self, initial_mode: ResolvedSinkMode, mmcss_active: bool, ctx: _SessionCtx
    ) -> None:
        mode, backoff_s = initial_mode, self._reconnect_backoff_min_s
        while not ctx.stop.is_set():
            if ctx.reconfig.is_set():
                with self._lock:
                    ctx.reconfig.clear()
                    ctx.wake.clear()
                    mode = self._active_mode
                backoff_s = self._reconnect_backoff_min_s
            if self._is_paused():
                self._wait_paused(mode, mmcss_active, ctx)
                continue
            if self._should_wait_for_hardware(mode):
                self._enter_reconnecting(mode, None, mmcss_active, ctx.gen)
                self._wait_backoff(backoff_s, ctx)
                continue
            keep_running, backoff_s = self._run_session_cycle(mode, mmcss_active, backoff_s, ctx)
            if not keep_running:
                return
    def _run_worker(self, initial_mode: ResolvedSinkMode, ctx: _SessionCtx) -> None:
        mmcss_handle = enter_pro_audio_mmcss()
        try:
            with _high_res_timer_scope(1):
                self._worker_loop(initial_mode, mmcss_handle is not None, ctx)
        except Exception as exc:
            with self._lock:
                mode = self._active_mode
            if not ctx.stop.is_set():
                self._record_worker_error(mode, f"{type(exc).__name__}: {exc}", ctx.gen)
        finally:
            leave_pro_audio_mmcss(mmcss_handle)
