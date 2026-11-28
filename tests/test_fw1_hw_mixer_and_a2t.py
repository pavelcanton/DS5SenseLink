"""Hard-oracle tests for Feature Wave 1 Track 1: Hardware Mixer, Channel Tests, Type 10, & A2T."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import math
import pathlib
import struct
import threading
import time
import wave
from dataclasses import dataclass
from typing import Any

import pytest
from pydantic import ValidationError

from dualsense_bridge.audio.channel_test import (
    MAX_BURST_PLAYBACK_SECONDS,
    VALID_CHANNEL_TEST_TARGETS,
    ChannelTestTarget,
    generate_channel_test_frames,
    play_bt_0x32_burst,
    play_usb_4ch_burst,
    run_channel_test_burst,
)
from dualsense_bridge.audio.haptics import encode_bt_haptics_tlv
from dualsense_bridge.audio.live_stream import LiveHapticsStatus
from dualsense_bridge.core.audio_trigger import (
    AUDIO_TRIGGER_BADGES,
    AudioToTriggerEngine,
    AudioTriggerConfig,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector
from dualsense_bridge.core.profiles import (
    _PRIORITY_ORDER,
    CommandArbiter,
    ProfileConfigModel,
    ProfileStore,
    TriggerConfigModel,
)
from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_OUTPUT,
    BT_HAPTICS_TLV_PAYLOAD_SIZE,
    DUALSENSE_PID,
    SONY_VID,
    USB_AUDIO_SAMPLE_RATE,
    LedBrightness,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import verify_bt_crc32
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport

_DANGEROUS_OPCODES: frozenset[int] = frozenset({0xFC, 0xFD, 0xFE})

# ---------------------------------------------------------------------------
# Test doubles & helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _StaticProbe:
    exe: str | None

    def get_foreground_exe(self) -> str | None:
        return self.exe


@dataclass(frozen=True)
class _FakeRenderFormat:
    sample_rate: int = USB_AUDIO_SAMPLE_RATE


class _FakeUsbRenderSink:
    """Deterministic in-memory 4-ch WASAPI sink double."""

    def __init__(
        self,
        *,
        sample_rate: int = USB_AUDIO_SAMPLE_RATE,
        endpoint_name: str = "DualSense Wireless Controller (4ch Test)",
        fail_on_open: Exception | None = None,
        fail_on_write_call: int | None = None,
        stall_forever: bool = False,
        max_chunk: int | None = None,
        on_write_hook: Any = None,
    ) -> None:
        self.render_format = _FakeRenderFormat(sample_rate=sample_rate)
        self._endpoint_name = endpoint_name
        self._fail_on_open = fail_on_open
        self._fail_on_write_call = fail_on_write_call
        self._stall_forever = stall_forever
        self._max_chunk = max_chunk
        self._on_write_hook = on_write_hook
        self.open_count = 0
        self.close_count = 0
        self.write_calls = 0
        self.stereo_written: list[tuple[float, float]] = []
        self.vcm_written: list[tuple[float, float]] = []
        self.speaker_gains: list[float] = []
        self.closed_event = threading.Event()

    @property
    def endpoint_name(self) -> str:
        return self._endpoint_name

    def open(self) -> None:
        self.open_count += 1
        if self._fail_on_open is not None:
            raise self._fail_on_open

    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        self.write_calls += 1
        if self._on_write_hook is not None:
            self._on_write_hook(self.write_calls)
        if self._fail_on_write_call is not None and self.write_calls >= self._fail_on_write_call:
            raise OSError("Simulated WASAPI AUDCLNT_E_DEVICE_INVALIDATED")
        if self._stall_forever:
            return 0
        n = min(len(stereo_frames), len(vcm_frames))
        if self._max_chunk is not None:
            n = min(n, self._max_chunk)
        self.stereo_written.extend(stereo_frames[:n])
        self.vcm_written.extend(vcm_frames[:n])
        self.speaker_gains.append(speaker_gain)
        return n

    def close(self) -> None:
        self.close_count += 1
        self.closed_event.set()


class _FakeBtSink:
    """In-memory Bluetooth 0x32 haptic sink double."""

    def __init__(self, *, fail_on_send: Exception | None = None, on_send: Any = None) -> None:
        self.prime_count = 0
        self.tlvs: list[bytes] = []
        self._fail_on_send = fail_on_send
        self._on_send = on_send
        self.done_event = threading.Event()

    def prime_bt_audio(self) -> bytes:
        self.prime_count += 1
        return b"\x32" * 142

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        if self._fail_on_send is not None:
            raise self._fail_on_send
        self.tlvs.append(bytes(tlv_64b))
        if self._on_send is not None:
            self._on_send(len(self.tlvs))
        return b"\x32" * 142


class _StubPhysicalTransport:
    """Minimal non-mock transport supporting USB or Bluetooth + BtHapticsSink."""

    def __init__(self, mode: ConnectionMode, *, connected: bool = True) -> None:
        self._mode = mode
        self._connected = connected
        self._info = DeviceInfo(
            path=f"hid://stub/{mode}",
            vid=SONY_VID,
            pid=DUALSENSE_PID,
            product_name=f"DualSense Stub ({mode})",
            connection_mode=mode,
            serial="STUB-0001",
        )
        self.outputs: list[OutputCommand] = []
        self.prime_count = 0
        self.bt_tlvs: list[bytes] = []
        self.bt_sent_event = threading.Event()

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        return self._connected

    def open(self) -> None:
        self._connected = True

    def close(self) -> None:
        self._connected = False

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        del timeout_ms
        return InputState() if self._connected else None

    def send_output(self, command: OutputCommand) -> bytes:
        if not self._connected:
            raise OSError("disconnected")
        self.outputs.append(command)
        if self._mode == "bluetooth":
            return build_bt_output_report(command)
        return build_usb_output_report(command)

    def prime_bt_audio(self) -> bytes:
        self.prime_count += 1
        return b"\x32" * 142

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        self.bt_tlvs.append(bytes(tlv_64b))
        self.bt_sent_event.set()
        return b"\x32" * 142


class _FakeLiveHapticsWorker:
    """Stub live loopback worker with controllable LiveHapticsStatus."""

    def __init__(self) -> None:
        self.status = LiveHapticsStatus(running=False)
        self.paused = False

    def get_status(self) -> LiveHapticsStatus:
        return self.status

    def set_paused(self, paused: bool, *, reason: str = "") -> None:
        self.paused = paused
        self.status = LiveHapticsStatus(
            running=self.status.running,
            paused=paused,
            pause_reason=reason if paused else "",
            frames_processed=self.status.frames_processed,
            rms_left=self.status.rms_left,
            rms_right=self.status.rms_right,
            peak_left=self.status.peak_left,
            peak_right=self.status.peak_right,
        )

    def update_config(self, config: Any) -> None:
        del config

    def start(self, **_kwargs: Any) -> LiveHapticsStatus:
        return self.status

    def stop(self) -> LiveHapticsStatus:
        return self.status


def _make_wav_b64(
    sample_rate: int,
    n_frames: int,
    *,
    freq_hz: float = 100.0,
    amp: float = 0.6,
    channels: int = 2,
) -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        pcm = bytearray()
        for i in range(n_frames):
            raw_val = amp * 32767.0 * math.sin(2.0 * math.pi * freq_hz * i / sample_rate)
            sample = int(max(-32767, min(32767, round(raw_val))))
            if channels == 2:
                pcm.extend(struct.pack("<hh", sample, sample))
            else:
                pcm.extend(struct.pack("<h", sample))
        wf.writeframes(bytes(pcm))
    return base64.b64encode(buf.getvalue()).decode("ascii")


# ---------------------------------------------------------------------------
# 1. Profile hardware mixer fields & CommandArbiter priority order
# ---------------------------------------------------------------------------


_HW_FIELD_BOUNDS: list[tuple[str, int, int]] = [
    ("speaker_volume", 0, 255),
    ("headphone_volume", 0, 127),
    ("mic_volume", 0, 64),
    ("audio_control", 0, 255),
    ("audio_control2", 0, 255),
    ("led_brightness", 0, 2),
    ("motor_power_reduction", 0, 255),
]


@pytest.mark.parametrize(("field_name", "lo", "hi"), _HW_FIELD_BOUNDS)
def test_profile_hw_fields_exact_bounds(field_name: str, lo: int, hi: int) -> None:
    p_lo = ProfileConfigModel(id="bound_lo", name="Lo", **{field_name: lo})  # type: ignore[arg-type]
    p_hi = ProfileConfigModel(id="bound_hi", name="Hi", **{field_name: hi})  # type: ignore[arg-type]
    assert getattr(p_lo, field_name) == lo
    assert getattr(p_hi, field_name) == hi
    p_lo.to_output_command()
    p_hi.to_output_command()

    for bad in (lo - 1, hi + 1):
        with pytest.raises(ValidationError):
            ProfileConfigModel(id="bad", name="Bad", **{field_name: bad})  # type: ignore[arg-type]


@pytest.mark.parametrize(("field_name", "_lo", "_hi"), _HW_FIELD_BOUNDS)
@pytest.mark.parametrize("bad_value", [True, False, 1.0, 1.5, "1", "", [1]])
def test_profile_hw_fields_reject_bool_float_str(
    field_name: str, _lo: int, _hi: int, bad_value: object
) -> None:
    with pytest.raises(ValidationError):
        ProfileConfigModel(id="bad_type", name="BadType", **{field_name: bad_value})  # type: ignore[arg-type]
    if isinstance(bad_value, (bool, float, str)):
        payload = json.dumps({"id": "bad_json", "name": "BadJson", field_name: bad_value})
        with pytest.raises(ValidationError):
            ProfileConfigModel.model_validate_json(payload)


def test_legacy_json_profile_backwards_compatibility_and_store_roundtrip(
    tmp_path: pathlib.Path,
) -> None:
    legacy_json = {
        "id": "legacy_fps",
        "name": "Legacy FPS",
        "description": "Pre-FW1 profile without hardware mixer fields",
        "left_trigger": {"mode": "feedback", "position": 2, "strength": 5},
        "right_trigger": {"mode": "weapon", "position": 2, "end_position": 6, "strength": 7},
        "lightbar_rgb": [255, 0, 64],
        "player_leds": 4,
        "mute_led": 1,
        "preserve_audio_haptics": True,
    }
    (tmp_path / "legacy_fps.json").write_text(json.dumps(legacy_json), encoding="utf-8")

    store = ProfileStore(tmp_path)
    loaded = store.get("legacy_fps")
    for name, _lo, _hi in _HW_FIELD_BOUNDS:
        assert getattr(loaded, name) is None
    cmd = loaded.to_output_command()
    assert cmd.led_brightness == LedBrightness.HIGH
    assert cmd.speaker_volume is None
    assert cmd.headphone_volume is None
    assert cmd.mic_volume is None
    assert cmd.audio_control is None
    assert cmd.audio_control2 is None
    assert cmd.motor_power_reduction is None

    hw_profile = ProfileConfigModel(
        id="hw_mixer_pro",
        name="HW Mixer Pro",
        speaker_volume=180,
        headphone_volume=127,
        mic_volume=64,
        audio_control=0x24,
        audio_control2=0x08,
        led_brightness=2,
        motor_power_reduction=0x33,
    )
    store.save(hw_profile)
    reloaded = ProfileStore(tmp_path).get("hw_mixer_pro")
    assert reloaded == hw_profile


def test_profile_hw_fields_wire_bytes_usb_0x02_and_bt_0x31() -> None:
    profile = ProfileConfigModel(
        id="wire_check",
        name="Wire Check",
        speaker_volume=0x9A,
        headphone_volume=0x7F,
        mic_volume=0x40,
        audio_control=0x21,
        audio_control2=0x07,
        led_brightness=int(LedBrightness.LOW),
        motor_power_reduction=0x44,
    )
    cmd = profile.to_output_command()
    assert cmd.led_brightness == LedBrightness.LOW

    usb = build_usb_output_report(cmd)
    assert len(usb) == 48 and usb[0] == 0x02
    assert usb[1] & int(ValidFlag0.HEADPHONE_VOLUME)
    assert usb[1] & int(ValidFlag0.SPEAKER_VOLUME)
    assert usb[1] & int(ValidFlag0.MIC_VOLUME)
    assert usb[1] & int(ValidFlag0.AUDIO_CONTROL)
    assert usb[2] & int(ValidFlag1.MOTOR_POWER_REDUCTION)
    assert usb[2] & int(ValidFlag1.AUDIO_CONTROL2)
    assert usb[1 + 38] & int(ValidFlag2.LED_BRIGHTNESS_CONTROL)
    assert usb[1 + 4] == 0x7F
    assert usb[1 + 5] == 0x9A
    assert usb[1 + 6] == 0x40
    assert usb[1 + 7] == 0x21
    assert usb[1 + 36] == 0x44
    assert usb[1 + 37] == 0x07
    assert usb[1 + 42] == int(LedBrightness.LOW)

    bt = build_bt_output_report(cmd, seq=3)
    assert len(bt) == 78 and bt[0] == 0x31 and verify_bt_crc32(bt, BT_CRC_SEED_OUTPUT)
    assert bt[3] == usb[1]
    assert bt[4] == usb[2]
    assert bt[3 + 4] == 0x7F
    assert bt[3 + 5] == 0x9A
    assert bt[3 + 6] == 0x40
    assert bt[3 + 7] == 0x21
    assert bt[3 + 36] == 0x44
    assert bt[3 + 37] == 0x07
    assert bt[3 + 42] == int(LedBrightness.LOW)


def test_command_arbiter_priority_order_with_audio_trigger() -> None:
    assert _PRIORITY_ORDER == (
        "MOD_UDP",
        "MANUAL_LAB",
        "TELEMETRY",
        "AUDIO_TRIGGER",
        "GAME_PROFILE",
        "DEFAULT",
    )
    arbiter = CommandArbiter(
        ProfileConfigModel(id="base", name="Base", speaker_volume=99, led_brightness=1)
    )
    e_game = TriggerEffect(mode="feedback", position=1, strength=2)
    e_a2t = TriggerEffect(mode="weapon", position=2, end_position=6, strength=6)
    e_tel = TriggerEffect(mode="vibration", position=3, strength=5, frequency=25)
    e_man = TriggerEffect(mode="bow", position=1, end_position=7, strength=4, snap_force=5)
    e_mod = TriggerEffect(mode="feedback", position=4, strength=8)

    arbiter.set_layer("GAME_PROFILE", OutputCommand(right_trigger=e_game), now=10.0)
    assert arbiter.resolve(now=10.0).command.right_trigger == e_game

    arbiter.set_layer(
        "AUDIO_TRIGGER", OutputCommand(right_trigger=e_a2t), ttl_seconds=0.5, now=10.0
    )
    res_a2t = arbiter.resolve(now=10.1)
    assert res_a2t.active_source == "AUDIO_TRIGGER"
    assert res_a2t.command.right_trigger == e_a2t
    assert res_a2t.command.speaker_volume == 99
    assert res_a2t.command.led_brightness == LedBrightness.MEDIUM

    arbiter.set_layer("TELEMETRY", OutputCommand(right_trigger=e_tel), now=10.1)
    assert arbiter.resolve(now=10.1).command.right_trigger == e_tel

    arbiter.set_layer("MANUAL_LAB", OutputCommand(right_trigger=e_man), now=10.1)
    assert arbiter.resolve(now=10.1).command.right_trigger == e_man

    arbiter.set_layer("MOD_UDP", OutputCommand(right_trigger=e_mod), now=10.1)
    res_all = arbiter.resolve(now=10.1)
    assert res_all.active_source == "MOD_UDP"
    assert res_all.command.right_trigger == e_mod
    assert res_all.active_layers == _PRIORITY_ORDER

    # After AUDIO_TRIGGER TTL expires, clearing top layers falls back cleanly to GAME_PROFILE
    for layer in ("MOD_UDP", "MANUAL_LAB", "TELEMETRY"):
        arbiter.clear_layer(layer)
    res_expired = arbiter.resolve(now=10.6)
    assert res_expired.active_source == "GAME_PROFILE"
    assert res_expired.command.right_trigger == e_game


# ---------------------------------------------------------------------------
# 2. Channel test generator & bounded USB / BT burst playback
# ---------------------------------------------------------------------------


def _rms(samples: list[float]) -> float:
    return math.sqrt(sum(x * x for x in samples) / max(1, len(samples)))


@pytest.mark.parametrize(
    ("target", "expect_active"),
    [
        ("vcm_left", "vcm_l"),
        ("vcm_right", "vcm_r"),
        ("vcm_both", "vcm_both"),
        ("usb_speaker_left", "spk_l"),
        ("usb_speaker_right", "spk_r"),
    ],
)
def test_generate_channel_test_frames_isolation_and_hann_zero_endpoints(
    target: ChannelTestTarget, expect_active: str
) -> None:
    assert MAX_BURST_PLAYBACK_SECONDS == 5.0
    assert target in VALID_CHANNEL_TEST_TARGETS
    spk, vcm = generate_channel_test_frames(target, duration_ms=200, gain=0.8, sample_rate=48_000)
    expected_n = round(48_000 * 200 / 1000)
    assert len(spk) == expected_n and len(vcm) == expected_n

    # Start and end samples must be strictly 0.0 on EVERY channel (click-free Hann envelope)
    assert spk[0] == (0.0, 0.0) and spk[-1] == (0.0, 0.0)
    assert vcm[0] == (0.0, 0.0) and vcm[-1] == (0.0, 0.0)

    spk_l = [s[0] for s in spk]
    spk_r = [s[1] for s in spk]
    vcm_l = [v[0] for v in vcm]
    vcm_r = [v[1] for v in vcm]
    max_abs = lambda xs: max(abs(x) for x in xs)  # noqa: E731

    if expect_active == "vcm_l":
        assert max_abs(spk_l) == 0.0 and max_abs(spk_r) == 0.0 and max_abs(vcm_r) == 0.0
        assert _rms(vcm_l) > 0.3 and max_abs(vcm_l) <= 0.8 + 1e-9
    elif expect_active == "vcm_r":
        assert max_abs(spk_l) == 0.0 and max_abs(spk_r) == 0.0 and max_abs(vcm_l) == 0.0
        assert _rms(vcm_r) > 0.3 and max_abs(vcm_r) <= 0.8 + 1e-9
    elif expect_active == "vcm_both":
        assert max_abs(spk_l) == 0.0 and max_abs(spk_r) == 0.0
        assert vcm_l == vcm_r and _rms(vcm_l) > 0.3
    elif expect_active == "spk_l":
        assert max_abs(vcm_l) == 0.0 and max_abs(vcm_r) == 0.0 and max_abs(spk_r) == 0.0
        assert _rms(spk_l) > 0.3
    else:
        assert max_abs(vcm_l) == 0.0 and max_abs(vcm_r) == 0.0 and max_abs(spk_l) == 0.0
        assert _rms(spk_r) > 0.3


@pytest.mark.parametrize(
    "kwargs",
    [
        {"target": "invalid_target"},
        {"target": "vcm_left", "duration_ms": True},
        {"target": "vcm_left", "duration_ms": 49},
        {"target": "vcm_left", "duration_ms": 2001},
        {"target": "vcm_left", "duration_ms": 250.5},
        {"target": "vcm_left", "gain": False},
        {"target": "vcm_left", "gain": float("nan")},
        {"target": "vcm_left", "gain": float("inf")},
        {"target": "vcm_left", "gain": 0.04},
        {"target": "vcm_left", "gain": 1.01},
        {"target": "vcm_left", "frequency_hz": True},
        {"target": "vcm_left", "frequency_hz": float("nan")},
        {"target": "vcm_left", "frequency_hz": float("-inf")},
        {"target": "vcm_left", "frequency_hz": 19.9},
        {"target": "vcm_left", "frequency_hz": 4000.1},
        {"target": "vcm_left", "sample_rate": 8_000, "frequency_hz": 4000.0},
        {"target": "vcm_left", "sample_rate": 7_999},
        {"target": "vcm_left", "sample_rate": 192_001},
        {"target": "vcm_left", "sample_rate": True},
    ],
)
def test_generate_channel_test_frames_rejects_invalid_inputs(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        generate_channel_test_frames(**kwargs)


def test_play_usb_4ch_burst_resampling_close_on_error_and_stall_protection() -> None:
    spk, vcm = generate_channel_test_frames("usb_speaker_left", duration_ms=100, sample_rate=48_000)

    # Non-48kHz render sink (44.1 kHz) resamples cleanly and always closes
    sink_44k = _FakeUsbRenderSink(sample_rate=44_100)
    written, endpoint = play_usb_4ch_burst(
        spk, vcm, speaker_gain=1.0, usb_render_factory=lambda: sink_44k
    )
    assert endpoint == sink_44k.endpoint_name
    assert sink_44k.open_count == 1 and sink_44k.close_count == 1
    assert 4350 <= written <= 4460
    assert all(g == 1.0 for g in sink_44k.speaker_gains)

    # Guaranteed close() even when write_frames raises midway
    sink_fail = _FakeUsbRenderSink(fail_on_write_call=2, max_chunk=512)
    with pytest.raises(OSError, match="DEVICE_INVALIDATED"):
        play_usb_4ch_burst(spk, vcm, speaker_gain=0.0, usb_render_factory=lambda: sink_fail)
    assert sink_fail.open_count == 1 and sink_fail.close_count == 1

    # Guaranteed close() even when open() raises
    sink_open_err = _FakeUsbRenderSink(fail_on_open=RuntimeError("COM init failed"))
    with pytest.raises(RuntimeError, match="COM init failed"):
        play_usb_4ch_burst(spk, vcm, usb_render_factory=lambda: sink_open_err)
    assert sink_open_err.close_count == 1

    # Stalled WASAPI buffer exits cleanly within stall_timeout_s instead of hanging
    sink_stall = _FakeUsbRenderSink(stall_forever=True)
    t0 = time.monotonic()
    wrote_stall, _ = play_usb_4ch_burst(
        spk, vcm, usb_render_factory=lambda: sink_stall, stall_timeout_s=0.03
    )
    assert wrote_stall == 0
    assert time.monotonic() - t0 < 0.5
    assert sink_stall.close_count == 1


def test_play_bt_0x32_burst_zero_pads_partial_final_chunk_and_respects_cancel() -> None:
    frames = [(0.5, -0.25)] * 700  # 512 + 188 partial -> must pad 324 zero frames
    bt_sink = _FakeBtSink()
    sent = play_bt_0x32_burst(frames, bt_sink, bt_pace=False)
    assert sent == 2
    assert bt_sink.prime_count == 1
    assert len(bt_sink.tlvs) == 2
    assert all(len(t) == BT_HAPTICS_TLV_PAYLOAD_SIZE for t in bt_sink.tlvs)
    expected_tail = encode_bt_haptics_tlv(frames[512:] + [(0.0, 0.0)] * (512 - 188))
    assert bt_sink.tlvs[1] == expected_tail

    # Cancel event stops mid-burst cleanly
    cancel = threading.Event()
    bt_cancel_sink = _FakeBtSink(on_send=lambda count: cancel.set() if count == 1 else None)
    sent_canceled = play_bt_0x32_burst(
        [(0.4, 0.4)] * 2048, bt_cancel_sink, cancel_event=cancel, bt_pace=False
    )
    assert sent_canceled == 1


def test_run_channel_test_burst_transport_matrix_and_yield_suppression() -> None:
    usb_sink = _FakeUsbRenderSink()
    bt_sink = _FakeBtSink()

    # Yield suppression NEVER touches USB or BT sinks
    res_yield = run_channel_test_burst(
        "usb_speaker_left",
        connection_mode="usb",
        connected=True,
        yield_active=True,
        usb_render_factory=lambda: usb_sink,
        bt_sink=bt_sink,
    )
    assert res_yield["played"] is False and res_yield["backend"] == "yielded"
    assert res_yield["usb_only"] is True
    assert usb_sink.open_count == 0 and bt_sink.prime_count == 0

    # usb_speaker_* rejected gracefully on BT, Mock, and disconnected
    for mode, conn in (("bluetooth", True), ("mock", True), ("usb", False)):
        res_u = run_channel_test_burst(
            "usb_speaker_right", connection_mode=mode, connected=conn, bt_sink=bt_sink
        )
        assert res_u["played"] is False
        assert res_u["backend"] == "usb_only_unavailable"
        assert res_u["usb_only"] is True
    assert bt_sink.prime_count == 0

    # Connected USB plays usb_speaker_left with speaker_gain=1.0 and vcm_left with speaker_gain=0.0
    sink_spk = _FakeUsbRenderSink()
    res_spk = run_channel_test_burst(
        "usb_speaker_left",
        connection_mode="usb",
        connected=True,
        duration_ms=100,
        usb_render_factory=lambda: sink_spk,
    )
    assert res_spk["played"] is True and res_spk["backend"] == "usb_4ch"
    assert res_spk["usb_only"] is True and res_spk["frames_played"] == 4800
    assert sink_spk.speaker_gains and all(g == 1.0 for g in sink_spk.speaker_gains)

    sink_vcm = _FakeUsbRenderSink()
    res_vcm_usb = run_channel_test_burst(
        "vcm_left",
        connection_mode="usb",
        connected=True,
        duration_ms=100,
        usb_render_factory=lambda: sink_vcm,
    )
    assert res_vcm_usb["played"] is True and res_vcm_usb["backend"] == "usb_4ch"
    assert res_vcm_usb["usb_only"] is False
    assert sink_vcm.speaker_gains and all(g == 0.0 for g in sink_vcm.speaker_gains)

    # Connected BT plays vcm_both via BT 0x32
    res_vcm_bt = run_channel_test_burst(
        "vcm_both",
        connection_mode="bluetooth",
        connected=True,
        duration_ms=60,
        bt_sink=bt_sink,
        bt_pace=False,
    )
    assert res_vcm_bt["played"] is True and res_vcm_bt["backend"] == "bt_0x32"
    assert res_vcm_bt["bt_packets_sent"] == math.ceil((48_000 * 60 / 1000) / 512)

    # Graceful fallbacks for mock / disconnected / unavailable sinks
    res_mock_ch = run_channel_test_burst("vcm_left", connection_mode="mock", connected=True)
    assert res_mock_ch["backend"] == "mock"
    res_disc_ch = run_channel_test_burst("vcm_left", connection_mode="usb", connected=False)
    assert res_disc_ch["backend"] == "disconnected"
    res_nobt_ch = run_channel_test_burst(
        "vcm_left", connection_mode="bluetooth", connected=True, bt_sink=None
    )
    assert res_nobt_ch["backend"] == "bt_0x32_unavailable"
    err_sink = _FakeUsbRenderSink(fail_on_open=OSError("no endpoint"))
    assert (
        run_channel_test_burst(
            "vcm_left", connection_mode="usb", connected=True, usb_render_factory=lambda: err_sink
        )["backend"]
        == "usb_4ch_unavailable"
    )


# ---------------------------------------------------------------------------
# 3. DSX Type 10 process_base64_haptic_audio live playback & safety caps
# ---------------------------------------------------------------------------


def test_dsx_type10_usb_bt_live_dispatch_5s_cap_fallbacks_and_stop(
    tmp_path: pathlib.Path,
) -> None:
    wav_48k_512 = _make_wav_b64(48_000, 512, freq_hz=120.0, amp=0.7)

    # 1. Mock fallback preserves all 6 legacy keys + adds 4 playback keys
    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng_mock = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path)
    res_mock = eng_mock.process_base64_haptic_audio(wav_48k_512)
    for key in (
        "frames_processed",
        "pcm_4ch_bytes",
        "vcm_rms_left",
        "vcm_rms_right",
        "bt_tlv_0x12_hex",
        "loopback_mode",
    ):
        assert key in res_mock
    assert res_mock["frames_processed"] == 512
    assert res_mock["played"] is False and res_mock["playback_backend"] == "mock"
    assert res_mock["playback_frames"] == 0 and res_mock["playback_capped"] is False

    # 2. Disconnected fallback
    mock_tx.close()
    res_disc = eng_mock.process_base64_haptic_audio(wav_48k_512)
    assert res_disc["played"] is False and res_disc["playback_backend"] == "disconnected"
    asyncio.run(eng_mock.stop())

    # 3. Live USB 4-ch dispatch via injected sink + 5s cap on low-SR WAV (8 kHz, 7s -> 5s cap)
    usb_sink = _FakeUsbRenderSink()
    usb_tx = _StubPhysicalTransport("usb", connected=True)
    eng_usb = DualSenseWorkbenchEngine(
        usb_tx, profile_dir=tmp_path, usb_render_factory=lambda: usb_sink
    )
    wav_8k_7s = _make_wav_b64(8_000, 56_000, freq_hz=90.0, amp=0.5, channels=1)
    res_cap = eng_usb.process_base64_haptic_audio(wav_8k_7s)
    assert res_cap["played"] is True and res_cap["playback_backend"] == "usb_4ch"
    assert res_cap["playback_capped"] is True
    assert res_cap["playback_frames"] <= int(USB_AUDIO_SAMPLE_RATE * MAX_BURST_PLAYBACK_SECONDS)
    assert res_cap["frames_processed"] <= int(USB_AUDIO_SAMPLE_RATE * MAX_BURST_PLAYBACK_SECONDS)
    assert usb_sink.closed_event.wait(timeout=3.0)
    assert usb_sink.open_count == 1 and usb_sink.close_count == 1
    assert usb_sink.speaker_gains and all(g == 0.0 for g in usb_sink.speaker_gains)
    asyncio.run(eng_usb.stop())

    # 4. Live BT 0x32 dispatch
    bt_tx = _StubPhysicalTransport("bluetooth", connected=True)
    eng_bt = DualSenseWorkbenchEngine(bt_tx, profile_dir=tmp_path)
    res_bt = eng_bt.process_base64_haptic_audio(wav_48k_512)
    assert res_bt["played"] is True and res_bt["playback_backend"] == "bt_0x32"
    assert res_bt["playback_frames"] == 512
    assert bt_tx.bt_sent_event.wait(timeout=2.0)
    assert bt_tx.prime_count == 1 and len(bt_tx.bt_tlvs) == 1
    asyncio.run(eng_bt.stop())

    # 5. Yield suppression blocks Type 10 hardware playback
    yield_sink = _FakeUsbRenderSink()
    det = GameDetector(probe=_StaticProbe("Spider-Man.exe"))
    eng_yield = DualSenseWorkbenchEngine(
        _StubPhysicalTransport("usb", connected=True),
        profile_dir=tmp_path,
        game_detector=det,
        usb_render_factory=lambda: yield_sink,
    )
    eng_yield.tick(poll_game=True)
    assert eng_yield.is_yielding_hid is True
    res_yield = eng_yield.process_base64_haptic_audio(wav_48k_512)
    assert res_yield["played"] is False and res_yield["playback_backend"] == "yielded"
    assert yield_sink.open_count == 0
    asyncio.run(eng_yield.stop())


def test_dsx_type10_burst_coalescing_cancellation_and_clean_stop(
    tmp_path: pathlib.Path,
) -> None:
    started_first = threading.Event()
    sinks: list[_FakeUsbRenderSink] = []

    def factory() -> _FakeUsbRenderSink:
        idx = len(sinks)
        if idx == 0:
            sink = _FakeUsbRenderSink(
                stall_forever=True, on_write_hook=lambda _c: started_first.set()
            )
        else:
            sink = _FakeUsbRenderSink(stall_forever=True)
        sinks.append(sink)
        return sink

    eng = DualSenseWorkbenchEngine(
        _StubPhysicalTransport("usb", connected=True),
        profile_dir=tmp_path,
        usb_render_factory=factory,
    )
    wav_payload = _make_wav_b64(48_000, 1024)
    eng.process_base64_haptic_audio(wav_payload)
    assert started_first.wait(timeout=2.0)

    # Submitting a second burst cancels the first in-flight burst cleanly
    eng.process_base64_haptic_audio(wav_payload)
    assert sinks[0].closed_event.wait(timeout=2.0)
    assert sinks[0].close_count == 1

    # engine.stop() cancels the second burst and joins worker cleanly
    asyncio.run(eng.stop())
    assert eng._audio._burst_runner._thread is None
    if len(sinks) >= 2:
        assert sinks[1].close_count == 1


# ---------------------------------------------------------------------------
# 4. Opt-in Audio-to-Trigger (A2T) engine & workbench integration
# ---------------------------------------------------------------------------


def test_audio_trigger_config_strict_validation() -> None:
    cfg = AudioTriggerConfig()
    assert cfg.enabled is False
    assert cfg.target == "r2" and cfg.effect_style == "recoil_kick"

    updated = cfg.with_patch({"enabled": True, "target": "both", "strength": 8, "bt_max_hz": 5.0})
    assert updated.enabled is True and updated.target == "both" and updated.bt_max_hz == 5.0

    for bad_patch in (
        {"unknown_key": 1},
        {123: True},
        {"enabled": 1},
        {"target": "invalid"},
        {"effect_style": "unofficial_hack"},
        {"threshold": True},
        {"threshold": float("nan")},
        {"threshold": 0.01},
        {"threshold": 0.99},
        {"transient_delta": float("inf")},
        {"transient_delta": -0.01},
        {"transient_delta": 0.85},
        {"strength": True},
        {"strength": 0},
        {"strength": 9},
        {"cooldown_ms": 49},
        {"cooldown_ms": 2001},
        {"pulse_ms": 59},
        {"pulse_ms": 1001},
        {"bt_max_hz": 0.5},
        {"bt_max_hz": 10.5},
    ):
        with pytest.raises(ValueError):
            cfg.with_patch(bad_patch)  # type: ignore[arg-type]


def test_audio_trigger_opt_in_ema_convergence_gunshot_and_official_opcodes() -> None:
    a2t = AudioToTriggerEngine()
    # Strictly opt-in: loud transient does NOT fire while enabled=False
    cmd_off, ttl_off, st_off = a2t.evaluate_sample(0.6, 0.95, connection_mode="usb", now=1.0)
    assert cmd_off is None and ttl_off == 0.0 and st_off["pulse_count"] == 0
    assert st_off["badges"] == list(AUDIO_TRIGGER_BADGES)

    a2t.reset()
    a2t.update_config({"enabled": True, "threshold": 0.35, "transient_delta": 0.12}, now=1.0)

    # Steady music / engine drone at peak=0.50 converges EMA -> zero spasms after warmup!
    t = 1.0
    for _ in range(25):
        a2t.evaluate_sample(0.35, 0.50, connection_mode="usb", now=t)
        t += 0.25
    steady_pulses_before = a2t.get_status(connection_mode="usb", now=t)["pulse_count"]
    for _ in range(40):
        cmd_s, _, _ = a2t.evaluate_sample(0.35, 0.50, connection_mode="usb", now=t)
        assert cmd_s is None
        t += 0.25
    assert a2t.get_status(connection_mode="usb", now=t)["pulse_count"] == steady_pulses_before

    # Explosion/gunshot spike above converged music floor fires cleanly!
    cmd_gun, ttl_gun, st_gun = a2t.evaluate_sample(0.6, 0.90, connection_mode="usb", now=t)
    assert cmd_gun is not None
    assert ttl_gun == pytest.approx(0.22)
    assert st_gun["active"] is True and st_gun["pulse_count"] == steady_pulses_before + 1

    # Verify ALL 3 effect styles emit ONLY official opcodes (0x21/0x25/0x26), NEVER 0xFC-0xFE
    expected_opcodes = {
        "recoil_kick": 0x25,
        "vibration_burst": 0x26,
        "heavy_wall": 0x21,
    }
    for style, expected_op in expected_opcodes.items():
        for target in ("r2", "l2", "both"):
            eng_style = AudioToTriggerEngine(
                AudioTriggerConfig(enabled=True, effect_style=style, target=target, strength=7)  # type: ignore[arg-type]
            )
            cmd, _, _ = eng_style.evaluate_sample(0.5, 0.9, connection_mode="usb", now=5.0)
            assert cmd is not None and cmd.allow_unofficial_triggers is False
            if target in ("r2", "both"):
                assert cmd.right_trigger is not None
                raw_r = cmd.right_trigger.encode(allow_unofficial=False)
                assert raw_r[0] == expected_op and raw_r[0] not in _DANGEROUS_OPCODES
            else:
                assert cmd.right_trigger is None
            if target in ("l2", "both"):
                assert cmd.left_trigger is not None
                raw_l = cmd.left_trigger.encode(allow_unofficial=False)
                assert raw_l[0] == expected_op and raw_l[0] not in _DANGEROUS_OPCODES
            else:
                assert cmd.left_trigger is None


def test_audio_trigger_cooldown_bt_usb_rate_limits_nan_and_clock_backwards() -> None:
    # Cooldown vs BT 10 Hz hard cap
    a2t = AudioToTriggerEngine(
        AudioTriggerConfig(
            enabled=True, threshold=0.3, transient_delta=0.0, cooldown_ms=50, bt_max_hz=10.0
        )
    )
    # t=10.00 fires
    cmd0, _, _ = a2t.evaluate_sample(0.5, 0.8, connection_mode="bluetooth", now=10.00)
    assert cmd0 is not None
    # t=10.03 blocked by 50ms cooldown (NOT rate limiter)
    cmd_cd, _, st_cd = a2t.evaluate_sample(0.5, 0.8, connection_mode="bluetooth", now=10.03)
    assert cmd_cd is None and st_cd["rate_limited_count"] == 0
    # t=10.06 passes 50ms cooldown, blocked by BT 10 Hz (100ms min interval) -> rate_limited_count++
    cmd_rl, _, st_rl = a2t.evaluate_sample(0.5, 0.8, connection_mode="bluetooth", now=10.06)
    assert cmd_rl is None and st_rl["rate_limited_count"] == 1

    # Hard BT <= 10 Hz window invariant over a 1.0s burst storm
    a2t_bt = AudioToTriggerEngine(
        AudioTriggerConfig(
            enabled=True, threshold=0.3, transient_delta=0.0, cooldown_ms=50, bt_max_hz=10.0
        )
    )
    bt_fires = 0
    for i in range(40):  # 40 samples spaced 25ms apart across [0.0, 0.975s]
        cmd, _, _ = a2t_bt.evaluate_sample(0.5, 0.9, connection_mode="bluetooth", now=i * 0.025)
        if cmd is not None:
            bt_fires += 1
    st_bt = a2t_bt.get_status(connection_mode="bluetooth", now=0.99)
    assert bt_fires <= 10 and st_bt["rate_limited_count"] > 0 and st_bt["max_hz"] == 10.0

    # USB allows > 10 Hz and caps <= 30 Hz
    a2t_usb = AudioToTriggerEngine(
        AudioTriggerConfig(
            enabled=True, threshold=0.3, transient_delta=0.0, cooldown_ms=50, bt_max_hz=5.0
        )
    )
    usb_fires = 0
    for i in range(40):
        cmd, _, _ = a2t_usb.evaluate_sample(0.5, 0.9, connection_mode="usb", now=i * 0.025)
        if cmd is not None:
            usb_fires += 1
    assert 15 <= usb_fires <= 30
    assert a2t_usb.get_status(connection_mode="usb", now=1.0)["max_hz"] == 30.0

    # NaN / Inf never poison EMA floor; bool raises ValueError
    with pytest.raises(ValueError):
        a2t_usb.evaluate_sample(True, 0.5, now=2.0)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        a2t_usb.evaluate_sample(0.2, False, now=2.0)  # type: ignore[arg-type]
    cmd_nan, _, st_nan = a2t_usb.evaluate_sample(float("nan"), float("inf"), now=2.0)
    assert cmd_nan is None and math.isfinite(st_nan["ema_floor"])
    assert st_nan["last_rms"] == 0.0 and st_nan["last_peak"] == 0.0

    # Backwards clock jump does not permanently lock out firing
    cmd_back, _, st_back = a2t_usb.evaluate_sample(0.5, 0.9, connection_mode="usb", now=0.5)
    assert cmd_back is not None and st_back["active"] is True


def test_engine_a2t_ttl_disable_yield_live_feed_and_snapshot(tmp_path: pathlib.Path) -> None:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    fake_live = _FakeLiveHapticsWorker()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path, live_haptics=fake_live)  # type: ignore[arg-type]

    # Profile with hardware fields appears in snapshot['output']
    hw_prof = ProfileConfigModel(
        id="snap_hw",
        name="Snap HW",
        speaker_volume=120,
        headphone_volume=80,
        mic_volume=32,
        audio_control=0x15,
        audio_control2=0x03,
        led_brightness=1,
        motor_power_reduction=0x22,
        right_trigger=TriggerConfigModel(mode="off"),
    )
    eng.save_custom_profile(hw_prof)
    eng.select_profile("snap_hw", now=1.0)

    snap0 = eng.get_snapshot(now=1.0)
    assert snap0["output"]["speaker_volume"] == 120
    assert snap0["output"]["headphone_volume"] == 80
    assert snap0["output"]["mic_volume"] == 32
    assert snap0["output"]["audio_control"] == 0x15
    assert snap0["output"]["audio_control2"] == 0x03
    assert snap0["output"]["led_brightness"] == 1
    assert snap0["output"]["motor_power_reduction"] == 0x22
    assert snap0["audio_trigger"]["config"]["enabled"] is False
    # Snapshot audio_trigger copy is isolated from internal engine state
    snap0["audio_trigger"]["config"]["enabled"] = True
    assert eng.get_audio_trigger_status(now=1.0)["config"]["enabled"] is False

    # Enable A2T and trigger sample -> sets AUDIO_TRIGGER layer with TTL auto-release
    eng.update_audio_trigger_config({"enabled": True, "pulse_ms": 200, "strength": 7}, now=2.0)
    ev = eng.evaluate_audio_trigger_sample(0.5, 0.9, now=2.0)
    assert ev["triggered"] is True
    assert eng.get_snapshot(now=2.05)["arbitration"]["active_source"] == "AUDIO_TRIGGER"
    assert eng.get_snapshot(now=2.05)["output"]["right_trigger"]["mode"] == "weapon"

    # TTL expires cleanly on tick()
    snap_after = eng.tick(now=2.25, poll_game=False)
    assert snap_after["arbitration"]["active_source"] == "DEFAULT"
    assert snap_after["output"]["right_trigger"]["mode"] == "off"

    # Disabling A2T immediately clears active AUDIO_TRIGGER layer and flushes
    eng.evaluate_audio_trigger_sample(0.5, 0.95, now=3.0)
    assert eng.get_snapshot(now=3.05)["arbitration"]["active_source"] == "AUDIO_TRIGGER"
    tx_before = len(tx.sent_reports)
    st_off = eng.update_audio_trigger_config({"enabled": False}, now=3.06)
    assert st_off["config"]["enabled"] is False
    assert len(tx.sent_reports) == tx_before + 1
    assert eng.get_snapshot(now=3.06)["arbitration"]["active_source"] == "DEFAULT"

    # Automatic live loopback feed in engine.tick() with frames_processed deduplication
    eng.update_audio_trigger_config(
        {"enabled": True, "threshold": 0.35, "transient_delta": 0.0, "cooldown_ms": 50}, now=4.0
    )
    fake_live.status = LiveHapticsStatus(
        running=True, paused=False, frames_processed=512, rms_left=0.4, peak_left=0.85
    )
    snap_live1 = eng.tick(now=4.0, poll_game=False)
    assert snap_live1["arbitration"]["active_source"] == "AUDIO_TRIGGER"
    pulses_1 = snap_live1["audio_trigger"]["pulse_count"]
    # Same frames_processed on next tick must NOT re-feed idle duplicate frame
    snap_idle = eng.tick(now=4.5, poll_game=False)
    assert snap_idle["audio_trigger"]["pulse_count"] == pulses_1
    # Advancing frames_processed feeds next batch and fires again
    fake_live.status = LiveHapticsStatus(
        running=True, paused=False, frames_processed=1024, rms_right=0.5, peak_right=0.9
    )
    snap_live2 = eng.tick(now=4.6, poll_game=False)
    assert snap_live2["audio_trigger"]["pulse_count"] == pulses_1 + 1

    # Yield suppression blocks evaluate_audio_trigger_sample & clears active AUDIO_TRIGGER
    det = GameDetector(probe=_StaticProbe("Spider-Man.exe"))
    usb_tx = _StubPhysicalTransport("usb", connected=True)
    eng_y = DualSenseWorkbenchEngine(usb_tx, profile_dir=tmp_path, game_detector=det)
    eng_y.update_audio_trigger_config({"enabled": True}, now=10.0)
    eng_y.evaluate_audio_trigger_sample(0.5, 0.9, now=10.0)
    assert eng_y.get_snapshot(now=10.05)["arbitration"]["active_source"] == "AUDIO_TRIGGER"
    eng_y.tick(now=10.06, poll_game=True)
    assert eng_y.is_yielding_hid is True
    assert "AUDIO_TRIGGER" not in eng_y.get_snapshot(now=10.06)["arbitration"]["active_layers"]
    out_count_before = len(usb_tx.outputs)
    ev_y = eng_y.evaluate_audio_trigger_sample(0.5, 0.95, now=10.5)
    assert ev_y["triggered"] is False and len(usb_tx.outputs) == out_count_before


def test_engine_run_channel_test_end_to_end(tmp_path: pathlib.Path) -> None:
    usb_sink = _FakeUsbRenderSink()
    usb_tx = _StubPhysicalTransport("usb", connected=True)
    eng = DualSenseWorkbenchEngine(
        usb_tx, profile_dir=tmp_path, usb_render_factory=lambda: usb_sink
    )
    res_usb = eng.run_channel_test("usb_speaker_right", duration_ms=60, gain=0.5)
    assert res_usb["played"] is True and res_usb["backend"] == "usb_4ch"
    assert res_usb["usb_only"] is True and usb_sink.close_count == 1

    # Mock transport without usb_render_factory returns graceful mock / usb_only_unavailable
    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng_m = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path)
    assert eng_m.run_channel_test("vcm_left", duration_ms=60)["backend"] == "mock"
    res_m_spk = eng_m.run_channel_test("usb_speaker_left", duration_ms=60)
    assert res_m_spk["played"] is False and res_m_spk["backend"] == "usb_only_unavailable"

