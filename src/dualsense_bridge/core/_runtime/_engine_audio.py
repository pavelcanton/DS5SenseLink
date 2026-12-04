"""Internal engine audio/haptics/mic-DSP/channel-test/A2T coordinator (Layer 3)."""

from __future__ import annotations

import contextlib
import logging
import math
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from dualsense_bridge.audio.channel_test import (
    MAX_BURST_PLAYBACK_SECONDS,
    ChannelTestTarget,
    play_bt_0x32_burst,
    play_usb_4ch_burst,
    run_channel_test_burst,
)
from dualsense_bridge.audio.dsp import ClickProofMicDsp, MicDspConfig, MicDspTelemetry
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    HapticsMode,
    encode_bt_haptics_tlv,
)
from dualsense_bridge.audio.live_stream import (
    BtHapticsSink,
    CaptureSource,
    LiveAudioHapticsWorker,
    LiveHapticsStatus,
    LiveSinkMode,
    UsbRenderSink,
)
from dualsense_bridge.audio.playback import (
    LoopbackCapability,
    decode_base64_audio,
    detect_loopback_capability,
)
from dualsense_bridge.audio.resampler import StereoLinearResampler
from dualsense_bridge.core._runtime._snapshot import (
    SnapshotOutputCache,
    _finite_float,
    audio_trigger_status_copy,
    haptics_config_to_dict,
    loopback_to_dict,
    mic_config_to_dict,
    mic_telemetry_to_dict,
)
from dualsense_bridge.core.audio_trigger import (
    A2TReleaseHoldGate,
    AudioToTriggerEngine,
    _resolve_timestamp,
    _sanitize_audio_level,
    _sanitize_trigger_axis,
)
from dualsense_bridge.core.profiles import CommandArbiter
from dualsense_bridge.protocol import constants as _proto_const
from dualsense_bridge.protocol.constants import (
    AUDIO_CONTROL2_DEFAULT,
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
    USB_AUDIO_SAMPLE_RATE,
)
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport

logger = logging.getLogger(__name__)

_MAX_PLAYBACK_FRAMES_48K: int = int(round(USB_AUDIO_SAMPLE_RATE * MAX_BURST_PLAYBACK_SECONDS))


def _validate_rumble_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int (not {type(value).__name__})")
    return value


class _CoalescedBurstRunner:
    """Single-slot non-blocking background runner for bounded DSX Type 10 haptic bursts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._pending_job: Callable[[threading.Event], object] | None = None
        self._current_cancel = threading.Event()
        self._stopping = False

    def submit(self, job: Callable[[threading.Event], object]) -> bool:
        """Cancel any in-flight burst and coalesce this job into the single worker slot."""
        with self._lock:
            if self._stopping:
                return False
            self._pending_job = job
            self._current_cancel.set()
            if self._thread is None or not self._thread.is_alive():
                th = threading.Thread(
                    target=self._run_loop, name="dualsense-haptic-burst", daemon=True
                )
                self._thread = th
                try:
                    th.start()
                except BaseException:
                    self._thread, self._pending_job = None, None
                    raise
            return True

    def cancel_active(self, *, wait_s: float = 0.0) -> None:
        """Abort any queued or in-flight burst without shutting down future submissions."""
        with self._lock:
            self._pending_job = None
            self._current_cancel.set()
            thread = self._thread
        if wait_s > 0.0 and thread is not None and thread.is_alive():
            thread.join(timeout=wait_s)

    def begin_stop(self) -> None:
        """Reject new submissions and cancel any active burst immediately."""
        with self._lock:
            self._stopping = True
            self._pending_job = None
            self._current_cancel.set()

    def finish_stop(self, *, timeout_s: float = 1.5) -> None:
        """Join the background worker thread, detach if timed out, and reset stopping flag."""
        with self._lock:
            thread = self._thread
        try:
            if thread is not None and thread.is_alive():
                thread.join(timeout=timeout_s)
                if thread.is_alive():
                    logger.warning(
                        "Haptic burst worker join(%.1fs) timed out; detaching", timeout_s
                    )
        finally:
            with self._lock:
                if self._thread is thread:
                    self._thread = None
                self._stopping = False

    def stop(self, *, timeout_s: float = 1.5) -> None:
        """Cancel any active burst and join the background worker thread cleanly."""
        self.begin_stop()
        self.finish_stop(timeout_s=timeout_s)

    def _next_job_or_clear(
        self, cur: threading.Thread
    ) -> tuple[Callable[[threading.Event], object], threading.Event] | None:
        with self._lock:
            if self._stopping or self._pending_job is None:
                if self._thread is cur:
                    self._thread = None
                return None
            job = self._pending_job
            self._pending_job = None
            cancel_evt = threading.Event()
            self._current_cancel = cancel_evt
            return job, cancel_evt

    def _run_loop(self) -> None:
        cur = threading.current_thread()
        try:
            while True:
                item = self._next_job_or_clear(cur)
                if item is None:
                    return
                job, cancel_evt = item
                try:
                    job(cancel_evt)
                except (OSError, RuntimeError, ValueError) as exc:
                    logger.debug("Haptic burst playback failed: %s", type(exc).__name__)
        finally:
            with self._lock:
                if self._thread is cur:
                    self._thread = None


def _prepare_48k_frames(
    raw_frames: Sequence[tuple[float, float]], sample_rate: int
) -> tuple[list[tuple[float, float]], bool]:
    if not raw_frames:
        return [], False
    if sample_rate == USB_AUDIO_SAMPLE_RATE:
        capped = len(raw_frames) > _MAX_PLAYBACK_FRAMES_48K
        return list(raw_frames[:_MAX_PLAYBACK_FRAMES_48K]), capped
    max_src = max(1, math.floor(sample_rate * MAX_BURST_PLAYBACK_SECONDS))
    src_capped = len(raw_frames) > max_src
    src_slice = raw_frames[:max_src] if src_capped else raw_frames
    resampler = StereoLinearResampler(sample_rate, USB_AUDIO_SAMPLE_RATE)
    out = resampler.process(src_slice)
    out.extend(resampler.flush())
    out_capped = len(out) > _MAX_PLAYBACK_FRAMES_48K
    if out_capped:
        out = out[:_MAX_PLAYBACK_FRAMES_48K]
    return out, (src_capped or out_capped)


class EngineAudioCoordinator:
    """Owns haptics DSP, mic DSP, channel tests, DSX Type 10 bursts, and A2T recoil."""

    def __init__(
        self,
        *,
        os_build: int | None = None,
        usb_render_factory: Callable[[], UsbRenderSink] | None = None,
    ) -> None:
        self._haptics_dsp_lock = threading.RLock()
        self._mic_dsp_lock = threading.Lock()
        self._haptics = AudioToHapticsProcessor(HapticsConfig())
        self._mic_dsp = ClickProofMicDsp(MicDspConfig())
        self._loopback: LoopbackCapability = detect_loopback_capability(os_build)
        self._loopback_dict = loopback_to_dict(self._loopback)
        self._haptics_cfg_dict = haptics_config_to_dict(self._haptics.config)
        self._mic_cfg_dict = mic_config_to_dict(self._mic_dsp.config)
        self._last_haptic_vcm_rms: tuple[float, float] = (0.0, 0.0)
        self._last_bt_haptics_hex = ""
        self._last_mic_telemetry = MicDspTelemetry(-120.0, -120.0, -30.0, False, 0.0)
        self._usb_render_factory = usb_render_factory
        self._burst_runner = _CoalescedBurstRunner()
        self._playback_lock = threading.Lock()
        self._channel_test_lock = self._playback_lock
        self._channel_state_lock = threading.Lock()
        self._channel_test_cancel: threading.Event | None = None
        self._channel_test_idle = threading.Event()
        self._channel_test_idle.set()
        self._active_channel_tests = 0
        self._stopping_channel_tests = False
        self._audio_trigger = AudioToTriggerEngine()
        self._last_a2t_live_frames: int = 0
        self.a2t_hold = A2TReleaseHoldGate()

    @property
    def haptics_config(self) -> HapticsConfig:
        with self._haptics_dsp_lock:
            return self._haptics.config

    @property
    def mic_dsp_config(self) -> MicDspConfig:
        with self._mic_dsp_lock:
            return self._mic_dsp.config

    @property
    def audio_trigger_enabled(self) -> bool:
        return self._audio_trigger.config.enabled

    def _cancel_active_channel_test(self) -> None:
        with self._channel_state_lock:
            if self._channel_test_cancel is not None:
                self._channel_test_cancel.set()

    def begin_stop(self) -> None:
        with self._channel_state_lock:
            self._stopping_channel_tests = True
            if self._channel_test_cancel is not None:
                self._channel_test_cancel.set()
        self._burst_runner.begin_stop()

    def finish_stop(self) -> None:
        try:
            self._burst_runner.finish_stop()
            self._channel_test_idle.wait(timeout=1.5)
        finally:
            with self._channel_state_lock:
                self._stopping_channel_tests = False

    def stop(self) -> None:
        self.begin_stop()
        self.finish_stop()

    def cancel_active_burst(self) -> None:
        self._cancel_active_channel_test()
        self._burst_runner.cancel_active()

    def on_enter_yield(self, arbiter: CommandArbiter) -> None:
        """Clear AUDIO_TRIGGER layer/status and cancel in-flight bursts when entering yield."""
        arbiter.clear_layer("AUDIO_TRIGGER")
        self._audio_trigger.clear_active()
        self.a2t_hold.clear()
        self.cancel_active_burst()

    def reset_live_a2t_cursor(self) -> None:
        self._last_a2t_live_frames = 0

    def mute_usb_speaker_for_haptics(
        self, transport: ControllerTransport, *, connection_mode: ConnectionMode,
        yield_active: bool, is_yielding: Callable[[], bool] | None = None,
        flush_lock: threading.Lock | None = None, headphones_connected: bool = False,
    ) -> None:
        if connection_mode != "usb" or yield_active:
            return
        cmd_kw: dict[str, Any] = {
            "speaker_volume": 0,
            "audio_control": AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
            "audio_control2": AUDIO_CONTROL2_DEFAULT,
            "preserve_audio_haptics": True,
        }
        if headphones_connected:
            cmd_kw["headphone_volume"] = 0x7F
            mute_cls = getattr(_proto_const, "MuteControl", None)
            if mute_cls is not None and hasattr(OutputCommand, "mute_control"):
                cmd_kw["mute_control"] = mute_cls.SPEAKER_MUTE
        mute_cmd = OutputCommand(**cmd_kw)
        lock_ctx = flush_lock if flush_lock is not None else contextlib.nullcontext()
        with lock_ctx:
            if yield_active or (is_yielding is not None and is_yielding()):
                return
            try:
                transport.send_output(mute_cmd)
            except (OSError, RuntimeError) as exc:
                logger.debug("USB speaker mute command skipped: %s", type(exc).__name__)

    def sync_headphones_routing(
        self, live_haptics: LiveAudioHapticsWorker, transport: ControllerTransport, *,
        headphones_connected: bool, connection_mode: ConnectionMode, yield_active: bool,
        is_yielding: Callable[[], bool] | None = None, flush_lock: threading.Lock | None = None,
    ) -> None:
        """Route 3.5mm stereo headset cleanly while keeping mono speaker muted (W2-BUG-03)."""
        setter = getattr(live_haptics, "set_headphones_connected", None)
        if callable(setter):
            with contextlib.suppress(Exception):
                setter(bool(headphones_connected))
        if connection_mode == "usb" and not yield_active and live_haptics.get_status().running:
            self.mute_usb_speaker_for_haptics(
                transport, connection_mode=connection_mode, yield_active=yield_active,
                is_yielding=is_yielding, flush_lock=flush_lock,
                headphones_connected=headphones_connected,
            )

    def notify_live_haptics_transport(
        self, live_haptics: LiveAudioHapticsWorker, transport: ControllerTransport,
        *, connection_mode: ConnectionMode, is_mock: bool = False,
    ) -> None:
        reconfig = getattr(live_haptics, "reconfigure_transport", None)
        if not callable(reconfig):
            return
        connected = transport.is_connected
        eff_mode: ConnectionMode = "mock" if is_mock else connection_mode
        bt_sink: BtHapticsSink | None = (
            transport
            if (not is_mock and connected and isinstance(transport, BtHapticsSink))
            else None
        )
        reconfig(connection_mode=eff_mode, bt_sink=bt_sink, connected=connected)

    def start_live_haptics(
        self, live_haptics: LiveAudioHapticsWorker, transport: ControllerTransport,
        *, sink_mode: LiveSinkMode, connection_mode: ConnectionMode,
        yield_active: bool, yield_reason: str, is_mock: bool = False,
        is_yielding: Callable[[], bool] | None = None, flush_lock: threading.Lock | None = None,
        headphones_connected: bool = False,
    ) -> LiveHapticsStatus:
        if is_mock and sink_mode == "usb_4ch":
            raise ValueError("usb_4ch mode requires a connected USB DualSense transport")
        self.reset_live_a2t_cursor()
        set_hp = getattr(live_haptics, "set_headphones_connected", None)
        if callable(set_hp):
            set_hp(bool(headphones_connected))
        connected = transport.is_connected
        eff_mode: ConnectionMode = "mock" if (is_mock and sink_mode == "auto") else connection_mode
        live_yield = yield_active or (is_yielding is not None and is_yielding())
        if not is_mock and connected and sink_mode in ("auto", "usb_4ch"):
            self.mute_usb_speaker_for_haptics(
                transport, connection_mode=eff_mode, yield_active=live_yield,
                is_yielding=is_yielding, flush_lock=flush_lock,
                headphones_connected=bool(headphones_connected),
            )
        bt_sink: BtHapticsSink | None = (
            transport
            if (not is_mock and connected and isinstance(transport, BtHapticsSink))
            else None
        )
        live_yield = yield_active or (is_yielding is not None and is_yielding())
        restore_reason = yield_reason if live_yield else ""
        if not connected and not is_mock and sink_mode != "mock":
            pre_reason = yield_reason if live_yield else "device_reconnecting"
            live_haptics.set_paused(True, reason=pre_reason)
            try:
                live_haptics.start(sink_mode=sink_mode, connection_mode=eff_mode, bt_sink=None)
                reconfig = getattr(live_haptics, "reconfigure_transport", None)
                if callable(reconfig):
                    reconfig(connection_mode=eff_mode, bt_sink=None, connected=False)
            finally:
                live_haptics.set_paused(live_yield, reason=restore_reason)
            return live_haptics.get_status()
        live_haptics.set_paused(live_yield, reason=restore_reason)
        return live_haptics.start(sink_mode=sink_mode, connection_mode=eff_mode, bt_sink=bt_sink)

    def get_audio_trigger_snapshot(
        self, *, connection_mode: str, now: float | None = None
    ) -> dict[str, Any]:
        return audio_trigger_status_copy(
            self.get_audio_trigger_status(connection_mode=connection_mode, now=now)
        )

    def update_haptics_config(self, config: HapticsConfig) -> HapticsConfig:
        with self._haptics_dsp_lock:
            self._haptics = AudioToHapticsProcessor(config)
            self._haptics_cfg_dict = haptics_config_to_dict(config)
        return config

    def configure_haptics(
        self, *, crossover_hz: float | None = None, haptics_gain: float | None = None,
        speaker_passthrough_gain: float | None = None, rumble_vcm_gain: float | None = None,
        audio_to_haptics_enabled: bool | None = None, rumble_to_vcm_enabled: bool | None = None,
        haptics_mode: HapticsMode | None = None, center_duck_strength: float | None = None,
        transient_boost: float | None = None,
        apply_fn: Callable[[HapticsConfig], HapticsConfig] | None = None,
    ) -> HapticsConfig:
        """Update any subset of HapticsConfig fields while preserving omitted values."""
        with self._haptics_dsp_lock:
            c = self._haptics.config
            cfg = HapticsConfig(
                sample_rate=c.sample_rate,
                crossover_hz=c.crossover_hz if crossover_hz is None else crossover_hz,
                haptics_gain=c.haptics_gain if haptics_gain is None else haptics_gain,
                speaker_passthrough_gain=(
                    c.speaker_passthrough_gain if speaker_passthrough_gain is None
                    else speaker_passthrough_gain
                ),
                rumble_vcm_gain=c.rumble_vcm_gain if rumble_vcm_gain is None else rumble_vcm_gain,
                audio_to_haptics_enabled=(
                    c.audio_to_haptics_enabled if audio_to_haptics_enabled is None
                    else audio_to_haptics_enabled
                ),
                rumble_to_vcm_enabled=(
                    c.rumble_to_vcm_enabled if rumble_to_vcm_enabled is None
                    else rumble_to_vcm_enabled
                ),
                haptics_mode=c.haptics_mode if haptics_mode is None else haptics_mode,
                center_duck_strength=(
                    c.center_duck_strength if center_duck_strength is None else center_duck_strength
                ),
                transient_boost=c.transient_boost if transient_boost is None else transient_boost,
            )
            return apply_fn(cfg) if apply_fn is not None else self.update_haptics_config(cfg)

    def apply_capture_factory(
        self, live_haptics: LiveAudioHapticsWorker,
        capture_factory: Callable[[], CaptureSource] | None,
    ) -> None:
        """Hot-switch capture_factory on live_haptics when supported."""
        setter = getattr(live_haptics, "set_capture_factory", None)
        if callable(setter):
            setter(capture_factory)

    def update_mic_dsp_config(self, config: MicDspConfig) -> MicDspConfig:
        with self._mic_dsp_lock:
            self._mic_dsp = ClickProofMicDsp(config)
            self._mic_cfg_dict = mic_config_to_dict(config)
        return config

    def _run_haptics_with_vcm(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> tuple[dict[str, Any], list[tuple[float, float]], list[tuple[float, float]]]:
        rl = _validate_rumble_int("rumble_left", rumble_left)
        rr = _validate_rumble_int("rumble_right", rumble_right)
        frames = list(stereo_frames) if stereo_frames else [(0.0, 0.0)] * 512
        with self._haptics_dsp_lock:
            vcm, pcm_4ch = self._haptics.process_to_vcm_and_4ch_pcm16(
                frames, rumble_left=rl, rumble_right=rr
            )
            rms_l = math.sqrt(sum(s[0] * s[0] for s in vcm) / max(1, len(vcm)))
            rms_r = math.sqrt(sum(s[1] * s[1] for s in vcm) / max(1, len(vcm)))
            rms_pair = (round(_finite_float(rms_l), 4), round(_finite_float(rms_r), 4))
            self._last_haptic_vcm_rms = rms_pair
            bt_tlv_hex = ""
            if len(vcm) >= 512:
                bt_tlv_hex = encode_bt_haptics_tlv(vcm[:512]).hex()
                self._last_bt_haptics_hex = bt_tlv_hex
        telemetry: dict[str, Any] = {
            "frames_processed": len(frames),
            "pcm_4ch_bytes": len(pcm_4ch),
            "vcm_rms_left": rms_pair[0],
            "vcm_rms_right": rms_pair[1],
            "bt_tlv_0x12_hex": bt_tlv_hex,
            "loopback_mode": self._loopback.mode,
        }
        return telemetry, frames, vcm

    def run_haptics_pipeline(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> dict[str, Any]:
        """Run stereo frames + rumble through 4-ch PCM & BT 3kHz TLV in one pass."""
        telemetry, _frames, _vcm = self._run_haptics_with_vcm(
            stereo_frames, rumble_left=rumble_left, rumble_right=rumble_right
        )
        return telemetry

    def _make_usb_burst_job(
        self, stereo_frames: list[tuple[float, float]], vcm_frames: list[tuple[float, float]],
        factory: Callable[[], UsbRenderSink] | None, is_yielding: Callable[[], bool] | None,
    ) -> Callable[[threading.Event], object]:
        def _job(cancel: threading.Event) -> object:
            with self._playback_lock:
                if cancel.is_set() or (is_yielding is not None and is_yielding()):
                    return None
                return play_usb_4ch_burst(
                    stereo_frames, vcm_frames, speaker_gain=0.0,
                    usb_render_factory=factory, cancel_event=cancel,
                )
        return _job

    def _make_bt_burst_job(
        self, vcm_frames: list[tuple[float, float]], sink: BtHapticsSink,
        is_yielding: Callable[[], bool] | None,
    ) -> Callable[[threading.Event], object]:
        def _job(cancel: threading.Event) -> object:
            with self._playback_lock:
                if cancel.is_set() or (is_yielding is not None and is_yielding()):
                    return None
                return play_bt_0x32_burst(vcm_frames, sink, cancel_event=cancel)
        return _job

    def _dispatch_type10_playback(
        self, stereo_frames: list[tuple[float, float]], vcm_frames: list[tuple[float, float]],
        *, connected: bool, yield_active: bool, connection_mode: str, is_mock: bool,
        bt_sink: BtHapticsSink | None, is_yielding: Callable[[], bool] | None = None,
    ) -> tuple[bool, str, int]:
        if yield_active or (is_yielding is not None and is_yielding()):
            return False, "yielded", 0
        if not connected:
            return False, "disconnected", 0
        if not stereo_frames or not vcm_frames:
            return False, "empty", 0
        if connection_mode == "usb":
            if is_mock and self._usb_render_factory is None:
                return False, "mock", 0
            self._cancel_active_channel_test()
            job = self._make_usb_burst_job(
                stereo_frames, vcm_frames, self._usb_render_factory, is_yielding
            )
            submitted = self._burst_runner.submit(job)
            return (True, "usb_4ch", len(vcm_frames)) if submitted else (False, "stopping", 0)
        if connection_mode == "bluetooth":
            if is_mock:
                return False, "mock", 0
            if bt_sink is None:
                return False, "bt_0x32_unavailable", 0
            self._cancel_active_channel_test()
            submitted = self._burst_runner.submit(
                self._make_bt_burst_job(vcm_frames, bt_sink, is_yielding)
            )
            return (True, "bt_0x32", len(vcm_frames)) if submitted else (False, "stopping", 0)
        return False, "mock", 0

    def process_base64_haptic_audio(
        self, b64_payload: str, *, connected: bool, yield_active: bool, connection_mode: str,
        is_mock: bool, bt_sink: BtHapticsSink | None,
        is_yielding: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Decode base64 WAV/PCM (DSX Type 10), run DSP, and dispatch bounded live playback."""
        decoded = decode_base64_audio(b64_payload)
        frames_48k, capped = _prepare_48k_frames(decoded.stereo_frames, decoded.sample_rate)
        telemetry, _padded_frames, vcm = self._run_haptics_with_vcm(frames_48k)
        played, backend, playback_frames = self._dispatch_type10_playback(
            frames_48k, vcm if frames_48k else [], connected=connected, yield_active=yield_active,
            connection_mode=connection_mode, is_mock=is_mock, bt_sink=bt_sink,
            is_yielding=is_yielding,
        )
        telemetry.update(
            played=played, playback_backend=backend,
            playback_frames=playback_frames, playback_capped=capped,
        )
        return telemetry

    def run_mic_dsp_test(self, samples: Sequence[float]) -> dict[str, Any]:
        """Process mono 48kHz samples through Click-Proof Mic DSP and report telemetry."""
        with self._mic_dsp_lock:
            out, telemetry = self._mic_dsp.process(samples)
            self._last_mic_telemetry = telemetry
            lookahead = self._mic_dsp.lookahead_samples
        return {
            "telemetry": mic_telemetry_to_dict(telemetry),
            "lookahead_samples": lookahead,
            "sample_count": len(out),
            "preview": [round(_finite_float(s), 4) for s in out[:64]],
        }

    def _enter_channel_test(self) -> bool:
        with self._channel_state_lock:
            if self._stopping_channel_tests:
                return False
            self._active_channel_tests += 1
            self._channel_test_idle.clear()
            return True

    def _exit_channel_test(self, cancel_evt: threading.Event | None) -> None:
        with self._channel_state_lock:
            if cancel_evt is not None and self._channel_test_cancel is cancel_evt:
                self._channel_test_cancel = None
            self._active_channel_tests = max(0, self._active_channel_tests - 1)
            if self._active_channel_tests == 0:
                self._channel_test_idle.set()

    def run_channel_test(
        self, target: ChannelTestTarget, *, connection_mode: str, connected: bool,
        yield_active: bool, is_mock: bool, bt_sink: BtHapticsSink | None,
        duration_ms: int = 350, gain: float = 0.6, frequency_hz: float | None = None,
        is_yielding: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Run an isolated speaker or VCM channel test serialized against Type 10 bursts."""
        effective_mode = (
            "mock"
            if (is_mock and (connection_mode != "usb" or self._usb_render_factory is None))
            else connection_mode
        )
        if not self._enter_channel_test():
            return {"target": target, "played": False, "backend": "stopping", "reason": "Stopping."}
        cancel_evt: threading.Event | None = None
        try:
            self._cancel_active_channel_test()
            self._burst_runner.cancel_active(wait_s=0.2)
            with self._playback_lock:
                cancel_evt = threading.Event()
                with self._channel_state_lock:
                    if self._stopping_channel_tests:
                        return {
                            "target": target, "played": False, "backend": "stopping",
                            "reason": "Stopping.",
                        }
                    self._channel_test_cancel = cancel_evt
                live_yield = yield_active or (is_yielding is not None and is_yielding())
                return run_channel_test_burst(
                    target, connection_mode=effective_mode, connected=connected,
                    yield_active=live_yield, bt_sink=bt_sink,
                    usb_render_factory=self._usb_render_factory, duration_ms=duration_ms,
                    frequency_hz=frequency_hz, gain=gain, cancel_event=cancel_evt,
                )
        finally:
            self._exit_channel_test(cancel_evt)

    def get_audio_trigger_status(
        self, *, connection_mode: str, now: float | None = None
    ) -> dict[str, Any]:
        return self._audio_trigger.get_status(connection_mode=connection_mode, now=now)
    def update_audio_trigger_config(
        self, patch: Mapping[str, Any], *, connection_mode: str, now: float | None = None,
    ) -> dict[str, Any]:
        return self._audio_trigger.update_config(patch, connection_mode=connection_mode, now=now)
    def evaluate_audio_trigger_sample(
        self, rms: float, peak: float, *, connection_mode: str, yield_active: bool,
        now: float | None = None, l2: int | float = 0, r2: int | float = 0,
    ) -> tuple[OutputCommand | None, float, dict[str, Any]]:
        if yield_active:
            _sanitize_audio_level("rms", rms)
            _sanitize_audio_level("peak", peak)
            _sanitize_trigger_axis("l2", l2)
            _sanitize_trigger_axis("r2", r2)
            return None, 0.0, self._audio_trigger.get_status(
                connection_mode=connection_mode, now=now)
        return self._audio_trigger.evaluate_sample(
            rms, peak, connection_mode=connection_mode, now=now, l2=l2, r2=r2)
    def evaluate_live_status_for_a2t(
        self, live_status: LiveHapticsStatus, *, connection_mode: str, yield_active: bool,
        now: float | None = None, l2: int = 0, r2: int = 0,
    ) -> tuple[OutputCommand | None, float, dict[str, Any] | None]:
        """Feed live loopback RMS/peak into A2T once per newly processed batch."""
        if yield_active or not self._audio_trigger.config.enabled:
            return None, 0.0, None
        if not live_status.running or live_status.paused or live_status.reconnecting:
            return None, 0.0, None
        frames_done = live_status.frames_processed
        if frames_done == 0 or frames_done == self._last_a2t_live_frames:
            return None, 0.0, None
        self._last_a2t_live_frames = frames_done
        rms = max(_finite_float(live_status.rms_left), _finite_float(live_status.rms_right))
        peak = max(_finite_float(live_status.peak_left), _finite_float(live_status.peak_right))
        return self._audio_trigger.evaluate_sample(
            rms, peak, connection_mode=connection_mode, now=now, l2=l2, r2=r2)
    def process_type10_for_transport(
        self, b64_payload: str, transport: ControllerTransport, *, connection_mode: str,
        yield_active: bool, is_mock: bool, is_yielding: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        bt_sink = transport if (not is_mock and isinstance(transport, BtHapticsSink)) else None
        return self.process_base64_haptic_audio(
            b64_payload, connected=transport.is_connected, yield_active=yield_active,
            connection_mode=connection_mode, is_mock=is_mock, bt_sink=bt_sink,
            is_yielding=is_yielding)
    def run_channel_test_for_transport(
        self, target: ChannelTestTarget, transport: ControllerTransport, *, connection_mode: str,
        yield_active: bool, is_mock: bool, duration_ms: int = 350, gain: float = 0.6,
        frequency_hz: float | None = None, is_yielding: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        bt_sink = transport if (not is_mock and isinstance(transport, BtHapticsSink)) else None
        return self.run_channel_test(
            target, connection_mode=connection_mode, connected=transport.is_connected,
            yield_active=yield_active, is_mock=is_mock, bt_sink=bt_sink,
            duration_ms=duration_ms, gain=gain, frequency_hz=frequency_hz, is_yielding=is_yielding)
    def update_audio_trigger_layer(
        self, arbiter: CommandArbiter, patch: Mapping[str, Any], *, connection_mode: str,
        flush_cb: Callable[[str], object], now: float | None = None,
        policy_lock: threading.RLock | None = None, l2: int = 0, r2: int = 0,
    ) -> dict[str, Any]:
        lock_ctx = policy_lock if policy_lock is not None else contextlib.nullcontext()
        with lock_ctx:
            ts, prev_cfg = _resolve_timestamp(now), self._audio_trigger.config
            had_layer = "AUDIO_TRIGGER" in arbiter.resolve(now=ts).active_layers
            status = self.update_audio_trigger_config(
                patch, connection_mode=connection_mode, now=ts)
            if not status["config"]["enabled"]:
                eff_gate = prev_cfg.release_safe_gate or bool(
                    status["config"]["release_safe_gate"])
                all_def = self.a2t_hold.defer_on_disable(
                    had_layer=had_layer, eff_gate=eff_gate, l2=l2, r2=r2)
                arbiter.clear_layer("AUDIO_TRIGGER")
                if (prev_cfg.enabled or had_layer) and not all_def:
                    flush_cb("audio_trigger_disabled")
            return status
    def evaluate_audio_trigger_layer(
        self, arbiter: CommandArbiter, rms: float, peak: float, *, connection_mode: str,
        yield_active: bool, flush_cb: Callable[[str], object], now: float | None = None,
        is_yielding: Callable[[], bool] | None = None,
        policy_lock: threading.RLock | None = None,
        l2: int | float = 0, r2: int | float = 0,
    ) -> dict[str, Any]:
        ts = _resolve_timestamp(now)
        _sanitize_audio_level("rms", rms)
        _sanitize_audio_level("peak", peak)
        _sanitize_trigger_axis("l2", l2)
        _sanitize_trigger_axis("r2", r2)
        lock_ctx = policy_lock if policy_lock is not None else contextlib.nullcontext()
        with lock_ctx:
            if yield_active or (is_yielding is not None and is_yielding()):
                arbiter.clear_layer("AUDIO_TRIGGER")
                self._audio_trigger.clear_active()
                self.a2t_hold.clear()
                return {**self.get_audio_trigger_status(
                    connection_mode=connection_mode, now=ts), "triggered": False}
            cmd, ttl_s, status = self.evaluate_audio_trigger_sample(
                rms, peak, connection_mode=connection_mode, yield_active=False, now=ts,
                l2=l2, r2=r2)
            if cmd is not None:
                style = str(status["config"]["effect_style"])
                self.a2t_hold.record_fire(
                    cmd, release_safe_gate=bool(status["config"]["release_safe_gate"]))
                arbiter.set_layer(
                    "AUDIO_TRIGGER", cmd, label=f"audio_trigger:{style}", ttl_seconds=ttl_s, now=ts)
                flush_cb(f"audio_trigger:{style}")
            return {**status, "triggered": cmd is not None}
    def feed_live_audio_trigger(
        self, arbiter: CommandArbiter, live_status: LiveHapticsStatus, *, connection_mode: str,
        yield_active: bool, now: float | None = None,
        is_yielding: Callable[[], bool] | None = None,
        policy_lock: threading.RLock | None = None, l2: int = 0, r2: int = 0,
    ) -> bool:
        lock_ctx = policy_lock if policy_lock is not None else contextlib.nullcontext()
        with lock_ctx:
            live_yield = yield_active or (is_yielding is not None and is_yielding())
            cmd, ttl_s, status = self.evaluate_live_status_for_a2t(
                live_status, connection_mode=connection_mode, yield_active=live_yield, now=now,
                l2=l2, r2=r2)
            if cmd is None or status is None:
                return False
            style = str(status["config"]["effect_style"])
            self.a2t_hold.record_fire(
                cmd, release_safe_gate=bool(status["config"]["release_safe_gate"]))
            arbiter.set_layer(
                "AUDIO_TRIGGER", cmd, label=f"audio_trigger:{style}", ttl_seconds=ttl_s, now=now)
            return True
    def serialize_audio_snapshot(
        self, cache: SnapshotOutputCache, live_status: LiveHapticsStatus
    ) -> dict[str, Any]:
        """Build the snapshot['audio'] dictionary with zero mutable cache leakage."""
        with self._haptics_dsp_lock:
            haptics_cfg, bt_hex = dict(self._haptics_cfg_dict), self._last_bt_haptics_hex
            vcm_rms = [
                _finite_float(self._last_haptic_vcm_rms[0]),
                _finite_float(self._last_haptic_vcm_rms[1]),
            ]
        with self._mic_dsp_lock:
            mic_cfg = dict(self._mic_cfg_dict)
            mic_tel = mic_telemetry_to_dict(self._last_mic_telemetry)
        return {
            "loopback": dict(self._loopback_dict), "haptics_config": haptics_cfg,
            "vcm_rms": vcm_rms, "last_bt_tlv_0x12_hex": bt_hex,
            "live_haptics": cache.serialize_live_haptics(live_status),
            "mic_dsp_config": mic_cfg, "mic_telemetry": mic_tel,
        }
