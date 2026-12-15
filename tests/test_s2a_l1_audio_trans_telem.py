"""Stage 2A Lane L1_AUDIO_TRANS_TELEM Tier-1 regression tests (19 P1 specs).

Covers:
  BUG-026, BUG-027, BUG-028, BUG-029, BUG-030, BUG-063,
  CONCURRENCY-005, CONCURRENCY-006, CONCURRENCY-007, CONCURRENCY-024,
  CONCURRENCY-025, CONCURRENCY-040, CONCURRENCY-041,
  SEC-014, MATH-003, MATH-004, PERF-009, PROTO-003, PROTO-008.
"""

from __future__ import annotations

import asyncio
import ctypes
import gc
import math
import socket
import struct
import threading
import time
import weakref
from collections.abc import Callable, Sequence
from ctypes import wintypes
from types import SimpleNamespace
from typing import Any, overload

import pytest

from dualsense_bridge.audio import _com_primitives as cp
from dualsense_bridge.audio import _session_probe as sp
from dualsense_bridge.audio import _wasapi_capture as wcap
from dualsense_bridge.audio import _win32_timer as wt
from dualsense_bridge.audio import channel_test as ct
from dualsense_bridge.audio import dsp
from dualsense_bridge.audio import haptics as hap
from dualsense_bridge.audio import live_stream as ls
from dualsense_bridge.audio import process_loopback as pl
from dualsense_bridge.audio import wasapi_com as wc
from dualsense_bridge.audio import wasapi_ctypes as wct
from dualsense_bridge.telemetry import parsers as tp
from dualsense_bridge.telemetry import receivers as tr
from dualsense_bridge.transport import _win32_enum as we

_WFN = ctypes.WINFUNCTYPE
_VP = ctypes.c_void_p
_LONG = ctypes.c_long
_INT = ctypes.c_int
_UINT = wintypes.UINT
_ULONG = wintypes.ULONG
_DWORD = wintypes.DWORD
_LPCWSTR = wintypes.LPCWSTR
_P = ctypes.POINTER


# ---------------------------------------------------------------------------
# Shared lightweight test doubles & real in-memory COM vtable helpers
# ---------------------------------------------------------------------------


class _ComObjectBox:
    """Real in-memory ctypes COM object layout (pointer-to-vtable) for zero-stub tests."""

    def __init__(self, slots: dict[int, Any], size: int = 16) -> None:
        self._callbacks: list[Any] = []
        vtable_arr = (_VP * size)()
        for idx, cb in slots.items():
            self._callbacks.append(cb)
            vtable_arr[idx] = ctypes.cast(cb, _VP).value
        self._vtable = vtable_arr
        self._cell = _VP(ctypes.addressof(self._vtable))
        self.ptr: int = ctypes.addressof(self._cell)


def _make_stub_ole32(
    *,
    co_init_hr: int = 0,
    on_init: Callable[[], None] | None = None,
    on_uninit: Callable[[], None] | None = None,
) -> SimpleNamespace:
    def _co_init(_res: Any, _flags: int) -> int:
        if on_init is not None:
            on_init()
        return co_init_hr

    def _co_uninit() -> None:
        if on_uninit is not None:
            on_uninit()

    return SimpleNamespace(
        CoInitializeEx=_co_init,
        CoUninitialize=_co_uninit,
        CoTaskMemFree=lambda _ptr: None,
        PropVariantClear=lambda _pv: 0,
    )


def _encode_f1_header(
    *,
    packet_format: int,
    packet_id: int,
    player_car_index: int = 0,
    session_uid: int = 0x1020304050607080,
    frame_identifier: int = 100,
) -> bytes:
    buf = bytearray(29)
    struct.pack_into(
        "<H4xBQ4xI4xB",
        buf,
        0,
        packet_format,
        packet_id,
        session_uid,
        frame_identifier,
        player_car_index,
    )
    return bytes(buf)


def _encode_f1_packet6(
    *,
    packet_format: int = 2026,
    player_car_index: int = 0,
    speed_kmh: int = 310,
    throttle: float = 0.9,
    brake: float = 0.0,
    gear: int = 7,
    rpm: int = 12_000,
    rev_pct: int = 92,
    session_uid: int = 0x1020304050607080,
    frame_identifier: int = 101,
) -> bytes:
    is_2026 = packet_format >= 2026
    cars = 24 if is_2026 else 22
    stride = 59 if is_2026 else 60
    buf = bytearray(29 + cars * stride + 3)
    buf[0:29] = _encode_f1_header(
        packet_format=packet_format,
        packet_id=6,
        player_car_index=player_car_index,
        session_uid=session_uid,
        frame_identifier=frame_identifier,
    )
    off = 29 + player_car_index * stride
    struct.pack_into("<H3fxbHxB", buf, off, speed_kmh, throttle, 0.0, brake, gear, rpm, rev_pct)
    return bytes(buf)


def _encode_f1_packet7(
    *,
    packet_format: int,
    player_car_index: int,
    max_rpm: int,
    network_paused: int,
    ers_deployed: float = 0.0,
    session_uid: int = 0x1020304050607080,
    frame_identifier: int = 100,
) -> bytes:
    is_2026 = packet_format >= 2026
    cars = 24 if is_2026 else 22
    stride = 59 if is_2026 else 55
    buf = bytearray(29 + cars * stride)
    buf[0:29] = _encode_f1_header(
        packet_format=packet_format,
        packet_id=7,
        player_car_index=player_car_index,
        session_uid=session_uid,
        frame_identifier=frame_identifier,
    )
    off = 29 + player_car_index * stride
    struct.pack_into("<H", buf, off + 17, max_rpm)
    if is_2026:
        struct.pack_into("<f", buf, off + 54, ers_deployed)
        buf[off + 58] = network_paused
    else:
        buf[off + 54] = network_paused
    return bytes(buf)


def _encode_f1_packet13(
    *,
    packet_format: int = 2024,
    player_car_index: int = 0,
    slip_fl: float = 0.8,
    slip_fr: float = 0.8,
    session_uid: int = 0x1020304050607080,
    frame_identifier: int = 102,
) -> bytes:
    buf = bytearray(29 + 96)
    buf[0:29] = _encode_f1_header(
        packet_format=packet_format,
        packet_id=13,
        player_car_index=player_car_index,
        session_uid=session_uid,
        frame_identifier=frame_identifier,
    )
    struct.pack_into(
        "<8f", buf, 29 + 64, 0.0, 0.0, slip_fl, slip_fr, 0.0, 0.0, 0.0, 0.0
    )
    return bytes(buf)


def _encode_ac_physics_frame(packet_id: int, speed_kmh: float = 150.0) -> bytes:
    buf = bytearray(800)
    struct.pack_into("<i2f4x2i4xf", buf, 0, packet_id, 0.7, 0.0, 4, 6500, speed_kmh)
    struct.pack_into("<i", buf, 588, 8000)
    return bytes(buf)


# ---------------------------------------------------------------------------
# BUG-026: Win32 error 258 (WAIT_TIMEOUT) classified as recoverable
# ---------------------------------------------------------------------------


class _Win258Error(OSError):
    def __init__(self, msg: str) -> None:
        super().__init__(msg)
        self.winerror = 258


def test_bug_026_bt_writefile_wait_timeout_258_recoverable() -> None:
    err_msg = OSError("HID WriteFile failed (Win32 error 258, wrote 0/142)")
    assert cp._is_recoverable_device_error(err_msg) is True
    assert cp._is_recoverable_device_error(OSError("[WinError 258] The wait operation timed out"))
    assert cp._is_recoverable_device_error(_Win258Error("overlapped write timed out")) is True

    reopened_evt = threading.Event()
    open_calls = [0]

    class _BurstCap:
        @property
        def endpoint_name(self) -> str:
            return "Stub Loopback"

        def open(self) -> None:
            open_calls[0] += 1
            if open_calls[0] >= 2:
                reopened_evt.set()

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            return [(0.5, -0.5)] * 512

        def close(self) -> None:
            pass

    class _Timeout258BtSink:
        def prime_bt_audio(self) -> bytes:
            return b"\x32"

        def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
            raise OSError("HID WriteFile failed (Win32 error 258, wrote 0/142)")

    worker = ls.LiveAudioHapticsWorker(capture_factory=_BurstCap)
    worker._reconnect_backoff_min_s = 0.01
    worker._reconnect_backoff_max_s = 0.02
    worker.start(
        sink_mode="bt_0x32",
        connection_mode="bluetooth",
        bt_sink=_Timeout258BtSink(),
        connected=True,
    )
    try:
        assert reopened_evt.wait(timeout=1.5), (
            f"Worker died instead of reconnecting on Win32 error 258: {worker.get_status()}"
        )
        st = worker.get_status()
        assert st.running is True
    finally:
        worker.stop()


# ---------------------------------------------------------------------------
# BUG-027: Per-endpoint OSError isolation, ole32_loader guard, GetCount cap
# ---------------------------------------------------------------------------


def test_bug_027_volume_isolation_ole32_guard_and_count_cap() -> None:
    vol_state: dict[int, float] = {0x4001: 0.0, 0x4003: 0.1}
    mute_state: dict[int, bool] = {0x4001: True, 0x4003: True}
    dev_ptrs = (0x3001, 0x3002, 0x3003)
    fake_ole32 = _make_stub_ole32()

    def _fake_desc(_ole: Any, dev: int) -> wc.WasapiEndpointDescriptor:
        return wc.WasapiEndpointDescriptor(
            f"ep-{dev:x}",
            f"Microphone (DualSense {dev:x})",
            r"USB\VID_054C&PID_0CE6\0001",
            is_dualsense=True,
            channels=2,
        )

    def _fake_vtable(ptr: int, slot: int, *_sig: object) -> Callable[..., int]:
        if ptr == 0x1000 and slot == 3:
            def _enum(_p: int, _f: int, _m: int, out_p: Any) -> int:
                out_p._obj.value = 0x2000
                return 0
            return _enum
        if ptr == 0x2000 and slot == 3:
            def _cnt(_p: int, out_c: Any) -> int:
                out_c._obj.value = len(dev_ptrs)
                return 0
            return _cnt
        if ptr == 0x2000 and slot == 4:
            def _item(_p: int, idx: int, out_d: Any) -> int:
                out_d._obj.value = dev_ptrs[idx]
                return 0
            return _item
        if ptr in dev_ptrs and slot == 3:
            def _act(p: int, _iid: Any, _cls: int, _par: Any, out_v: Any) -> int:
                if p == 0x3002:
                    raise OSError("dev2 null vtable")
                out_v._obj.value = p + 0x1000
                return 0
            return _act
        if ptr in vol_state and slot == 9:
            def _get_vol(p: int, out_f: Any) -> int:
                out_f._obj.value = vol_state[p]
                return 0
            return _get_vol
        if ptr in vol_state and slot == 15:
            def _get_mute(p: int, out_b: Any) -> int:
                out_b._obj.value = 1 if mute_state[p] else 0
                return 0
            return _get_mute
        if ptr in vol_state and slot == 14:
            def _set_mute(p: int, val: Any, _ctx: Any) -> int:
                mute_state[p] = bool(val.value)
                return 0
            return _set_mute
        if ptr in vol_state and slot == 7:
            def _set_vol(p: int, val: Any, _ctx: Any) -> int:
                vol_state[p] = float(val.value)
                return 0
            return _set_vol
        return lambda *_a: 0

    # (1) Sibling OSError on dev2 must preserve dev1 mutation AND still process dev3
    res = wcap._set_dualsense_volume_impl(
        "capture",
        target_scalar=0.85,
        unmute=True,
        platform_name="win32",
        ole32_loader=lambda: fake_ole32,
        enum_creator=lambda _ole: 0x1000,
        describe_fn=_fake_desc,
        scrub_label_fn=lambda s: s,
        resolver=_fake_vtable,
        releaser=lambda _p: None,
    )
    assert res["ok"] is False
    assert res["found"] == 3
    assert res["updated"] == 2
    assert res["changed"] is True
    assert "dev2 null vtable" in str(res["error"])
    assert vol_state[0x4001] == pytest.approx(0.85, abs=1e-4) and mute_state[0x4001] is False
    assert vol_state[0x4003] == pytest.approx(0.85, abs=1e-4) and mute_state[0x4003] is False

    # (2) Single hot-unplugged item raising OSError in describe_fn must not discard siblings
    def _flaky_desc(_ole: Any, dev: int) -> wc.WasapiEndpointDescriptor:
        if dev == 0x3002:
            raise OSError("hot unplugged")
        return _fake_desc(_ole, dev)

    eps = wcap._inspect_dualsense_capture_impl(
        platform_name="win32",
        ole32_loader=lambda: fake_ole32,
        enum_creator=lambda _ole: 0x1000,
        describe_fn=_flaky_desc,
        scrub_label_fn=lambda s: s,
        resolver=_fake_vtable,
        releaser=lambda _p: None,
    )
    assert len(eps) == 2

    # (3) ole32_loader raising OSError degrades gracefully without escaping
    def _fail_ole32() -> Any:
        raise OSError("WinDLL unavailable")

    assert (
        wc.inspect_dualsense_capture_endpoints(_platform="win32", _ole32_loader=_fail_ole32) == ()
    )
    vol_fail = wc.set_dualsense_endpoint_volume(
        "capture", _platform="win32", _ole32_loader=_fail_ole32
    )
    assert vol_fail["ok"] is False and vol_fail["changed"] is False
    assert "WinDLL unavailable" in str(vol_fail["error"])
    snap = wc.inspect_audio_routing(_ole32_loader=_fail_ole32)
    assert snap.probe_available is False

    # (4) Bogus GetCount() above cap is bounded safely
    item_calls = [0]

    def _huge_count_vtable(ptr: int, slot: int, *_sig: object) -> Callable[..., int]:
        if ptr == 0x1000 and slot == 3:
            def _enum(_p: int, _f: int, _m: int, out_p: Any) -> int:
                out_p._obj.value = 0x2000
                return 0
            return _enum
        if ptr == 0x2000 and slot == 3:
            def _cnt(_p: int, out_c: Any) -> int:
                out_c._obj.value = 1_000_000
                return 0
            return _cnt
        if ptr == 0x2000 and slot == 4:
            def _item(_p: int, idx: int, out_d: Any) -> int:
                item_calls[0] += 1
                if item_calls[0] > 1024:
                    raise RuntimeError("unbounded GetCount loop")
                out_d._obj.value = 0
                return 0
            return _item
        return lambda *_a: 0

    bounded_eps = wcap._inspect_dualsense_capture_impl(
        platform_name="win32",
        ole32_loader=lambda: fake_ole32,
        enum_creator=lambda _ole: 0x1000,
        describe_fn=_fake_desc,
        scrub_label_fn=lambda s: s,
        resolver=_huge_count_vtable,
        releaser=lambda _p: None,
    )
    assert bounded_eps == ()
    assert 0 < item_calls[0] <= 256


# ---------------------------------------------------------------------------
# BUG-028: play_bt_0x32_burst deadline, bool check, cancel-before-slice, ValueError catch
# ---------------------------------------------------------------------------


class _TrackingFrameSeq(Sequence[tuple[float, float]]):
    def __init__(self, n: int) -> None:
        self._n = n
        self.getitem_calls = 0

    def __len__(self) -> int:
        return self._n

    @overload
    def __getitem__(self, index: int) -> tuple[float, float]: ...
    @overload
    def __getitem__(self, index: slice) -> Sequence[tuple[float, float]]: ...

    def __getitem__(
        self, index: int | slice
    ) -> tuple[float, float] | Sequence[tuple[float, float]]:
        self.getitem_calls += 1
        if isinstance(index, slice):
            start, stop, step = index.indices(self._n)
            return [(0.1, 0.1) for _ in range(start, stop, step)]
        return (0.1, 0.1)


def test_bug_028_bt_burst_deadline_cancel_bool_and_valueerror_fallback() -> None:
    class _ValErrBtSink:
        def prime_bt_audio(self) -> bytes:
            raise ValueError("bad bt sink state")

        def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
            return tlv_64b

    # (a) ValueError from bt_sink must return graceful bt_0x32_unavailable dict
    res = ct.run_channel_test_burst(
        "vcm_left",
        connection_mode="bluetooth",
        connected=True,
        bt_sink=_ValErrBtSink(),
        bt_pace=False,
    )
    assert res["played"] is False
    assert res["backend"] == "bt_0x32_unavailable"
    assert "bad bt sink state" in res["reason"]

    # (b) Pre-set cancel_event must return 0 WITHOUT slicing vcm_frames
    cancel = threading.Event()
    cancel.set()
    seq = _TrackingFrameSeq(240_000)

    class _OkBtSink:
        def prime_bt_audio(self) -> bytes:
            return b"\x32"

        def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
            return tlv_64b

    assert ct.play_bt_0x32_burst(seq, _OkBtSink(), cancel_event=cancel, bt_pace=False) == 0
    assert seq.getitem_calls == 0

    # (c) Non-bool bt_pace must raise ValueError
    bad_pace: Any = "invalid"
    with pytest.raises(ValueError, match="bt_pace"):
        ct.play_bt_0x32_burst([(0.1, 0.1)] * 512, _OkBtSink(), bt_pace=bad_pace)

    # (d) Slow sink exceeding max_wall_seconds must abort early
    wait_evt = threading.Event()

    class _SlowBtSink:
        def __init__(self) -> None:
            self.sent = 0

        def prime_bt_audio(self) -> bytes:
            return b"\x32"

        def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
            wait_evt.wait(0.04)
            self.sent += 1
            return tlv_64b

    slow = _SlowBtSink()
    t0 = time.monotonic()
    sent = ct.play_bt_0x32_burst(
        [(0.2, 0.2)] * (512 * 20), slow, bt_pace=False, max_wall_seconds=0.10
    )
    elapsed = time.monotonic() - t0
    assert 0 < sent < 20
    assert elapsed < 0.60


# ---------------------------------------------------------------------------
# BUG-029: PID poison on hot-switch, _reconnecting custom/fatal loop, USB pending flush
# ---------------------------------------------------------------------------


def test_bug_029_live_stream_pid_poison_custom_reconnect_and_usb_flush() -> None:
    # (a) M6B-02: hot-switch clears stale _last_capture_pid so previous PID is never poisoned
    opened_a = threading.Event()
    fallback_opened = threading.Event()
    denied_events: list[tuple[int | None, str]] = []
    idle_wait = threading.Event()

    class _CapPid1111:
        target_pid = 1111

        @property
        def endpoint_name(self) -> str:
            return "PID 1111"

        def open(self) -> None:
            opened_a.set()

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            idle_wait.wait(0.004)
            return []

        def close(self) -> None:
            pass

    class _FallbackCap:
        @property
        def endpoint_name(self) -> str:
            return "Default Fallback"

        def open(self) -> None:
            fallback_opened.set()

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            idle_wait.wait(0.004)
            return []

        def close(self) -> None:
            pass

    class _SimpleUsbSink:
        @property
        def endpoint_name(self) -> str:
            return "Stub USB"

        def open(self) -> None:
            pass

        def write_frames(
            self,
            stereo_frames: list[tuple[float, float]],
            vcm_frames: list[tuple[float, float]],
            *,
            speaker_gain: float = 0.0,
        ) -> int:
            return len(vcm_frames)

        def close(self) -> None:
            pass

    def _failing_factory_b() -> ls.CaptureSource:
        raise PermissionError("ActivateAsync failed: 0x80070005")

    w1 = ls.LiveAudioHapticsWorker(
        capture_factory=_FallbackCap, usb_render_factory=_SimpleUsbSink
    )
    w1._reconnect_backoff_min_s = 0.01
    w1._reconnect_backoff_max_s = 0.02
    w1.set_on_capture_access_denied(lambda pid, err: denied_events.append((pid, err)))
    w1.set_capture_factory(_CapPid1111)
    w1.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
    try:
        assert opened_a.wait(timeout=2.0)
        w1.set_capture_factory(_failing_factory_b)
        assert fallback_opened.wait(timeout=2.0)
        assert w1.is_pid_denied(1111) is False
        assert all(pid != 1111 for pid, _ in denied_events)
    finally:
        w1.stop()

    # (b) M6B-08 & W1B-M6A-002: permanent custom capture error & fatal 2ch sink ValueError
    #     must NOT loop forever while _reconnecting is True and transport is connected
    fb2_opened = threading.Event()
    custom_attempts = [0]

    class _FlakyThenUnsupportedCap:
        @property
        def endpoint_name(self) -> str:
            return "Custom Broken"

        def open(self) -> None:
            custom_attempts[0] += 1
            if custom_attempts[0] == 1:
                raise wc.WasapiDeviceInvalidatedError(
                    "transient", hresult=wc.AUDCLNT_E_DEVICE_INVALIDATED
                )
            raise pl.ProcessLoopbackUnsupportedError("Need Win build >= 20348")

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            return []

        def close(self) -> None:
            pass

    class _Fb2Cap(_FallbackCap):
        def open(self) -> None:
            fb2_opened.set()

    w2 = ls.LiveAudioHapticsWorker(capture_factory=_Fb2Cap, usb_render_factory=_SimpleUsbSink)
    w2._reconnect_backoff_min_s = 0.01
    w2._reconnect_backoff_max_s = 0.02
    w2.set_capture_factory(_FlakyThenUnsupportedCap)
    w2.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
    try:
        assert fb2_opened.wait(timeout=2.0), (
            f"Worker stuck retrying broken custom capture: attempts={custom_attempts[0]}"
        )
        assert custom_attempts[0] == 2
        assert w2._capture_factory is w2._default_capture_factory
    finally:
        w2.stop()

    # Fatal 2-ch sink ValueError during reconnect open must stop fatally (keep=False)
    w_fatal = ls.LiveAudioHapticsWorker(
        capture_factory=_FallbackCap, usb_render_factory=_SimpleUsbSink
    )
    w_fatal._reconnecting = True
    w_fatal._transport_connected = True
    w_fatal._requested_sink_mode = "usb_4ch"
    ctx_f = w_fatal._default_ctx()
    keep_fatal, _ = w_fatal._handle_session_error(
        ValueError("DualSense WASAPI render requires native >= 4 channels, got 2"),
        "usb_4ch",
        False,
        0.02,
        ctx_f,
        from_capture=False,
    )
    assert keep_fatal is False
    assert w_fatal.get_status().running is False

    # (c) W1B-M6A-003: residual _usb_pending_vcm/_usb_pending_stereo flushed during silence
    drained_evt = threading.Event()
    total_written = [0]
    write_calls = [0]

    class _PartialEventDrivenUsbSink:
        event_driven = True

        @property
        def endpoint_name(self) -> str:
            return "Partial Event-Driven USB"

        def open(self) -> None:
            pass

        def write_frames(
            self,
            stereo_frames: list[tuple[float, float]],
            vcm_frames: list[tuple[float, float]],
            *,
            speaker_gain: float = 0.0,
        ) -> int:
            write_calls[0] += 1
            if write_calls[0] == 1:
                wrote = min(200, len(vcm_frames))
            elif write_calls[0] == 2:
                wrote = 0
            else:
                wrote = len(vcm_frames)
            total_written[0] += wrote
            if total_written[0] >= 512:
                drained_evt.set()
            return wrote

        def close(self) -> None:
            pass

    class _OneShotCap:
        def __init__(self) -> None:
            self._emitted = False

        @property
        def endpoint_name(self) -> str:
            return "One-Shot Capture"

        def open(self) -> None:
            pass

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            if not self._emitted:
                self._emitted = True
                return [(0.4, -0.4)] * 512
            idle_wait.wait(0.004)
            return []

        def close(self) -> None:
            pass

    w3 = ls.LiveAudioHapticsWorker(
        capture_factory=_OneShotCap, usb_render_factory=_PartialEventDrivenUsbSink
    )
    w3.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
    try:
        assert drained_evt.wait(timeout=2.0), (
            f"USB pending tail stayed stranded: written={total_written[0]}, "
            f"pending={len(w3._usb_pending_vcm)}"
        )
        # Wait briefly for status commit after write_frames returns
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and w3.get_status().frames_processed < 512:
            idle_wait.wait(0.005)
        assert total_written[0] == 512
        assert w3.get_status().frames_processed == 512
        assert len(w3._usb_pending_vcm) == 0
        assert len(w3._usb_pending_stereo) == 0
    finally:
        w3.stop()


# ---------------------------------------------------------------------------
# BUG-030: _pick_capture_device preserves Core Audio invalidation HRESULTs
# ---------------------------------------------------------------------------


def test_bug_030_loopback_pick_device_invalidation_hresult_recoverable() -> None:
    stub_ole = _make_stub_ole32()
    for hr_val in (wc.AUDCLNT_E_SERVICE_NOT_RUNNING, wc.E_NOTFOUND):
        signed_hr = hr_val - 0x100000000 if hr_val >= 0x80000000 else hr_val

        def _make_enum(code: int) -> _ComObjectBox:
            def _rel(_this: int) -> int:
                return 0

            def _get_def(_this: int, _flow: int, _role: int, out_p: Any) -> int:
                out_p.contents.value = 0
                return code

            def _get_dev(_this: int, _ep_id: Any, out_p: Any) -> int:
                out_p.contents.value = 0
                return code

            return _ComObjectBox(
                {
                    2: _WFN(_ULONG, _VP)(_rel),
                    4: _WFN(_LONG, _VP, _INT, _INT, _P(_VP))(_get_def),
                    5: _WFN(_LONG, _VP, _LPCWSTR, _P(_VP))(_get_dev),
                }
            )

        enum_box = _make_enum(signed_hr)
        cap = wct.Win32WasapiLoopbackCapture()
        with pytest.raises(wc.WasapiDeviceInvalidatedError) as exc_info:
            cap._pick_capture_device(stub_ole, enum_box.ptr)
        assert exc_info.value.hresult == hr_val
        assert "loop guard" in str(exc_info.value)
        assert cp._is_recoverable_device_error(exc_info.value) is True
        kind = wt._classify_live_error(
            exc_info.value,
            False,
            True,
            cp._is_access_denied_error,
            cp._is_recoverable_device_error,
            False,
            False,
        )
        assert kind == "recover"


# ---------------------------------------------------------------------------
# BUG-063: TelemetryManager._poll_loop releases sockets & SHM on external cancel/crash
# ---------------------------------------------------------------------------


def test_bug_063_telemetry_poll_loop_external_cancel_and_crash_cleanup() -> None:
    async def _run_cancel_scenario() -> None:
        mgr = tr.TelemetryManager(forza_port=0, f1_port=0, beamng_port=0, codemasters_port=0)
        await mgr.start(poll_hz=60.0)
        socks = list(mgr._sockets.values())
        assert len(socks) == 4
        forza_port = mgr.bound_ports["forza"]
        assert forza_port > 0
        task = mgr._task
        assert task is not None
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert mgr.is_running is False
        assert mgr.bound_ports == {}
        assert all(s.fileno() == -1 for s in socks)
        assert all(not v.is_mapped for v in mgr._shm_views.values())

        rebind = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            rebind.bind(("127.0.0.1", forza_port))
        finally:
            rebind.close()

    async def _run_crash_scenario() -> None:
        class _CrashingManager(tr.TelemetryManager):
            async def _run_poll_ticks(
                self, interval_s: float, run_gen: int | None = None
            ) -> None:
                raise RuntimeError("simulated poll failure")

        mgr = _CrashingManager(forza_port=0, f1_port=-1, beamng_port=-1, codemasters_port=-1)
        await mgr.start(poll_hz=60.0)
        socks = list(mgr._sockets.values())
        forza_port = mgr.bound_ports["forza"]
        task = mgr._task
        assert task is not None
        with pytest.raises(RuntimeError, match="simulated poll failure"):
            await task

        assert mgr.is_running is False
        assert mgr.bound_ports == {}
        assert all(s.fileno() == -1 for s in socks)

        rebind = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            rebind.bind(("127.0.0.1", forza_port))
        finally:
            rebind.close()

    asyncio.run(_run_cancel_scenario())
    asyncio.run(_run_crash_scenario())


# ---------------------------------------------------------------------------
# CONCURRENCY-005: WASAPI open() vs concurrent close() zero UAF / zero leaks
# ---------------------------------------------------------------------------


def test_concurrency_005_wasapi_open_close_race_no_uaf_or_leaks() -> None:
    # (a) Win32ProcessLoopbackCapture.open() racing with close() mid-activation
    entered_act = threading.Event()
    release_act = threading.Event()
    co_inits: list[int] = []
    co_uninits: list[int] = []
    released_ptrs: list[int] = []
    stopped_ptrs: list[int] = []
    closed_handles: list[int] = []

    ole_obj = _make_stub_ole32(
        on_init=lambda: co_inits.append(threading.get_ident()),
        on_uninit=lambda: co_uninits.append(threading.get_ident()),
    )

    def _close_k32_handle(h: int) -> int:
        closed_handles.append(int(h))
        return 1

    k32_obj = SimpleNamespace(
        CreateEventW=lambda *_a: 0x7777,
        SetEvent=lambda _h: 1,
        WaitForSingleObject=lambda _h, _t: 0,
        CloseHandle=_close_k32_handle,
    )

    def _activate_async(_dev: Any, _iid: Any, _pv: Any, handler_ptr: int, out_op: Any) -> int:
        out_op._obj.value = 0x9001
        entered_act.set()
        release_act.wait(timeout=3.0)
        pl._thunk_complete(handler_ptr, 0x9001)
        return 0

    mm_obj = SimpleNamespace(ActivateAudioInterfaceAsync=_activate_async)

    def _pl_vtable(ptr: int, slot: int, *_sig: object) -> Callable[..., int]:
        if ptr == 0x9001 and slot == 3:
            def _get_res(_p: int, out_hr: Any, out_unk: Any) -> int:
                out_hr._obj.value = 0
                out_unk._obj.value = 0x6001
                return 0
            return _get_res
        if ptr == 0x6001 and slot == 0:
            def _qi(_p: int, _iid: Any, out_c: Any) -> int:
                out_c._obj.value = 0x7001
                return 0
            return _qi
        if ptr == 0x7001 and slot == 14:
            def _get_svc(_p: int, _iid: Any, out_s: Any) -> int:
                out_s._obj.value = 0x8001
                return 0
            return _get_svc
        if ptr == 0x7001 and slot == 11:
            def _stop(p: int) -> int:
                stopped_ptrs.append(p)
                return 0
            return _stop
        return lambda *_a: 0

    cap = pl.Win32ProcessLoopbackCapture(
        1234,
        os_build=22631,
        _platform="win32",
        _ole32_loader=lambda: ole_obj,
        _k32_loader=lambda: k32_obj,
        _mmdevapi_loader=lambda: mm_obj,
        _vtable_resolver=_pl_vtable,
        _releaser=lambda p: released_ptrs.append(int(p)) if p else None,
    )

    open_exc: list[BaseException] = []
    open_tid: list[int] = []

    def _do_open() -> None:
        open_tid.append(threading.get_ident())
        try:
            cap.open()
        except BaseException as exc:
            open_exc.append(exc)

    t_open = threading.Thread(target=_do_open)
    t_open.start()
    assert entered_act.wait(timeout=2.0)
    cap.close()
    release_act.set()
    t_open.join(timeout=3.0)
    assert not t_open.is_alive()

    assert cap._client is None
    assert cap._capture is None
    assert cap._event is None
    assert cap._closing is True
    assert len(co_inits) == 1
    assert co_uninits == open_tid
    # Every COM pointer created during aborted open must be released
    if 0x7001 in released_ptrs:
        assert released_ptrs.count(0x7001) == 1
    if 0x8001 in released_ptrs:
        assert released_ptrs.count(0x8001) == 1
    if 0x7777 in closed_handles:
        assert closed_handles.count(0x7777) == 1

    # (b) Win32WasapiDualSenseRender._open_candidate_device() racing with close() inside Start()
    entered_start = threading.Event()
    release_start = threading.Event()
    ren_events: list[str] = []
    wfx = cp.WaveFormatEx(
        wFormatTag=cp.WAVE_FORMAT_IEEE_FLOAT,
        nChannels=4,
        nSamplesPerSec=48_000,
        nAvgBytesPerSec=48_000 * 16,
        nBlockAlign=16,
        wBitsPerSample=32,
        cbSize=0,
    )

    def _rel_render(_p: Any) -> int:
        ren_events.append("rel_render")
        return 0

    render_box = _ComObjectBox(
        {
            2: _WFN(_ULONG, _VP)(_rel_render),
            3: _WFN(_LONG, _VP, _UINT, _P(_VP))(lambda *_a: 0),
            4: _WFN(_LONG, _VP, _UINT, _DWORD)(lambda *_a: 0),
        }
    )

    def _cli_qi(_p: int, _iid: Any, out_p: Any) -> int:
        out_p.contents.value = 0
        return -0x7FFF_BFFE

    def _cli_get_mix(_p: int, out_p: Any) -> int:
        out_p.contents.value = ctypes.addressof(wfx)
        return 0

    def _cli_get_buf_sz(_p: int, out_u: Any) -> int:
        out_u.contents.value = 480
        return 0

    def _cli_get_svc(_p: int, _iid: Any, out_p: Any) -> int:
        out_p.contents.value = render_box.ptr
        return 0

    def _cli_start(_p: int) -> int:
        ren_events.append("start")
        entered_start.set()
        release_start.wait(timeout=3.0)
        return 0

    def _rel_client(_p: Any) -> int:
        ren_events.append("rel_client")
        return 0

    def _stop_client(_p: Any) -> int:
        ren_events.append("stop_client")
        return 0

    client_box = _ComObjectBox(
        {
            0: _WFN(_LONG, _VP, _P(cp.ComGuid), _P(_VP))(_cli_qi),
            2: _WFN(_ULONG, _VP)(_rel_client),
            3: _WFN(_LONG, _VP, _INT, _DWORD, ctypes.c_int64, ctypes.c_int64, _VP, _VP)(
                lambda *_a: 0
            ),
            4: _WFN(_LONG, _VP, _P(_UINT))(_cli_get_buf_sz),
            6: _WFN(_LONG, _VP, _P(_UINT))(lambda *_a: 0),
            8: _WFN(_LONG, _VP, _P(_VP))(_cli_get_mix),
            10: _WFN(_LONG, _VP)(_cli_start),
            11: _WFN(_LONG, _VP)(_stop_client),
            13: _WFN(_LONG, _VP, _VP)(lambda *_a: 0),
            14: _WFN(_LONG, _VP, _P(cp.ComGuid), _P(_VP))(_cli_get_svc),
        }
    )

    def _dev_act(_p: int, _iid: Any, _cls: int, _par: Any, out_p: Any) -> int:
        out_p.contents.value = client_box.ptr
        return 0

    dev_box = _ComObjectBox(
        {
            2: _WFN(_ULONG, _VP)(lambda _p: 0),
            3: _WFN(_LONG, _VP, _P(cp.ComGuid), _DWORD, _VP, _P(_VP))(_dev_act),
        }
    )

    def _enum_get_dev(_p: int, _ep_id: Any, out_p: Any) -> int:
        out_p.contents.value = dev_box.ptr
        return 0

    enum_box = _ComObjectBox(
        {
            2: _WFN(_ULONG, _VP)(lambda _p: 0),
            5: _WFN(_LONG, _VP, _LPCWSTR, _P(_VP))(_enum_get_dev),
        }
    )

    ren_closed_evts: list[int] = []
    ren = wct.Win32WasapiDualSenseRender()
    ren._ole32 = _make_stub_ole32()
    def _ren_close_handle(h: int) -> int:
        ren_closed_evts.append(int(h))
        return 1

    ren._k32 = SimpleNamespace(
        CreateEventW=lambda *_a: 0x8888,
        SetEvent=lambda _h: 1,
        CloseHandle=_ren_close_handle,
    )
    ep = wc.WasapiEndpointDescriptor(
        "{ep-ds}", "Speakers (DualSense)", r"USB\VID_054C&PID_0CE6\1", True, 4
    )

    ren_open_exc: list[BaseException] = []

    def _do_ren_open() -> None:
        try:
            ren._open_candidate_device(enum_box.ptr, ep)
        except BaseException as exc:
            ren_open_exc.append(exc)

    t_ren = threading.Thread(target=_do_ren_open)
    t_ren.start()
    assert entered_start.wait(timeout=2.0)
    ren.close()
    release_start.set()
    t_ren.join(timeout=3.0)
    assert not t_ren.is_alive()

    assert ren._closing is True
    assert ren._client is None
    assert ren._render is None
    assert ren._event is None
    assert ren.endpoint_name == ""
    assert ren_closed_evts == [0x8888]
    assert "stop_client" in ren_events
    assert ren_events.count("rel_client") == 1
    assert ren_events.count("rel_render") == 1
    assert ren_events.index("stop_client") < ren_events.index("rel_client")


# ---------------------------------------------------------------------------
# CONCURRENCY-006: SetEvent inside _io_cond, multi-reader wake, cross-thread CoUninit
# ---------------------------------------------------------------------------


def test_concurrency_006_wasapi_close_setevent_order_multireader_and_coinit() -> None:
    # (a) Cross-thread close() must NOT clear _co_init; subsequent owning-thread close() balances
    co_inits: list[int] = []
    co_uninits: list[int] = []
    ole_obj = _make_stub_ole32(
        on_init=lambda: co_inits.append(threading.get_ident()),
        on_uninit=lambda: co_uninits.append(threading.get_ident()),
    )
    k32_stub = SimpleNamespace(
        CreateEventW=lambda *_a: 0x5555,
        SetEvent=lambda _h: 1,
        WaitForSingleObject=lambda _h, _t: 0,
        CloseHandle=lambda _h: 1,
    )

    def _imm_activate(_d: Any, _i: Any, _pv: Any, h_ptr: int, out_op: Any) -> int:
        out_op._obj.value = 0x9100
        pl._thunk_complete(h_ptr, 0x9100)
        return 0

    def _pl_vt(ptr: int, slot: int, *_sig: object) -> Callable[..., int]:
        if ptr == 0x9100 and slot == 3:
            def _gr(_p: int, out_hr: Any, out_u: Any) -> int:
                out_hr._obj.value = 0
                out_u._obj.value = 0x6100
                return 0
            return _gr
        if ptr == 0x6100 and slot == 0:
            def _qi(_p: int, _i: Any, out_c: Any) -> int:
                out_c._obj.value = 0x7100
                return 0
            return _qi
        if ptr == 0x7100 and slot == 14:
            def _gs(_p: int, _i: Any, out_s: Any) -> int:
                out_s._obj.value = 0x8100
                return 0
            return _gs
        return lambda *_a: 0

    cap = pl.Win32ProcessLoopbackCapture(
        4242,
        os_build=22631,
        _platform="win32",
        _ole32_loader=lambda: ole_obj,
        _k32_loader=lambda: k32_stub,
        _mmdevapi_loader=lambda: SimpleNamespace(ActivateAudioInterfaceAsync=_imm_activate),
        _vtable_resolver=_pl_vt,
        _releaser=lambda _p: None,
    )
    cap.open()
    assert len(co_inits) == 1 and len(co_uninits) == 0

    t_other = threading.Thread(target=cap.close)
    t_other.start()
    t_other.join(timeout=2.0)
    assert not t_other.is_alive()
    assert len(co_uninits) == 0

    cap.close()
    assert co_uninits == [threading.get_ident()]
    cap.close()
    assert len(co_uninits) == 1

    # (b) Real Win32 auto-reset event with 2 concurrent readers must wake promptly (< 0.25s)
    real_k32 = cp._bind_kernel32_events()
    real_evt = int(real_k32.CreateEventW(None, False, False, None))
    assert real_evt > 0
    cap_box = _ComObjectBox({2: _WFN(_ULONG, _VP)(lambda _this: 0)})
    cap_multi = wct.Win32WasapiLoopbackCapture()
    cap_multi._capture = cap_box.ptr
    cap_multi._event = real_evt
    cap_multi._k32 = real_k32
    def _fn_get_next(_p: Any, out_n: Any) -> int:
        out_n._obj.value = 0
        return 0

    cap_multi._fn_get_next = _fn_get_next
    cap_multi._fn_get_buf = lambda *_a: 0
    cap_multi._fn_rel_buf = lambda *_a: 0

    readers_ready = threading.Barrier(3, timeout=2.0)
    reader_errs: list[BaseException] = []

    def _reader() -> None:
        try:
            readers_ready.wait()
            cap_multi.read_stereo_frames(timeout_ms=2000)
        except BaseException as exc:
            reader_errs.append(exc)

    r1 = threading.Thread(target=_reader)
    r2 = threading.Thread(target=_reader)
    r1.start()
    r2.start()
    readers_ready.wait()
    wait_poll = threading.Event()
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        with cap_multi._io_cond:
            if cap_multi._io_inflight == 2:
                break
        wait_poll.wait(0.002)
    t0 = time.monotonic()
    cap_multi.close()
    close_elapsed = time.monotonic() - t0
    r1.join(timeout=2.0)
    r2.join(timeout=2.0)
    assert not r1.is_alive() and not r2.is_alive()
    assert not reader_errs
    assert close_elapsed < 0.25, f"Multi-reader auto-reset close stalled for {close_elapsed:.3f}s"

    # (c) Concurrent close() must NEVER invoke SetEvent after CloseHandle on same handle
    def _check_concurrent_close_order(cls: type[Any]) -> None:
        obj: Any = cls()
        events_log: list[tuple[str, int]] = []
        evt_in_set = threading.Event()
        evt_go = threading.Event()
        first_set = [True]

        def _set_event(h: int) -> int:
            if first_set[0]:
                first_set[0] = False
                evt_in_set.set()
                evt_go.wait(timeout=1.0)
            events_log.append(("SetEvent", int(h)))
            return 1

        def _close_handle(h: int) -> int:
            events_log.append(("CloseHandle", int(h)))
            return 1

        obj._event = 0x1A4
        obj._k32 = SimpleNamespace(SetEvent=_set_event, CloseHandle=_close_handle)

        t_a = threading.Thread(target=obj.close)
        t_a.start()
        t_b = threading.Thread(target=obj.close)
        if evt_in_set.wait(timeout=0.05):
            t_b.start()
            t_b.join(timeout=0.05)
            evt_go.set()
        else:
            t_b.start()
        t_a.join(timeout=2.0)
        t_b.join(timeout=2.0)
        assert not t_a.is_alive() and not t_b.is_alive()
        close_indices = [i for i, (op, _) in enumerate(events_log) if op == "CloseHandle"]
        set_indices = [i for i, (op, _) in enumerate(events_log) if op == "SetEvent"]
        assert len(close_indices) == 1
        assert all(si < close_indices[0] for si in set_indices), (
            f"SetEvent after CloseHandle in {cls.__name__}: {events_log}"
        )

    for cls in (wct.Win32WasapiLoopbackCapture, wct.Win32WasapiDualSenseRender):
        _check_concurrent_close_order(cls)


# ---------------------------------------------------------------------------
# CONCURRENCY-007: sync_high_res_timer_1ms atomic 1-arg & isolated 2-arg
# ---------------------------------------------------------------------------


def test_concurrency_007_sync_high_res_timer_1ms_atomic_and_2arg_isolated() -> None:
    # Ensure baseline timer state is clean before testing
    wt._cleanup_high_res_timer_at_exit()
    calls: list[tuple[str, int]] = []

    def _time_begin(ms: int) -> int:
        calls.append(("begin", int(ms)))
        return 0

    def _time_end(ms: int) -> int:
        calls.append(("end", int(ms)))
        return 0

    fake_winmm = SimpleNamespace(
        timeBeginPeriod=_time_begin,
        timeEndPeriod=_time_end,
    )
    fake_k32 = SimpleNamespace(
        GetCurrentProcess=lambda: 1,
        GetProcessInformation=lambda *_a: 0,
        SetProcessInformation=lambda *_a: 1,
    )

    def _loader(name: str) -> Any:
        return fake_winmm if name == "winmm" else fake_k32

    try:
        # (a) 6 concurrent 1-arg True calls must yield _TIMER_REFCOUNT == 1
        barrier = threading.Barrier(6, timeout=2.0)
        results: list[bool] = []
        errs: list[BaseException] = []

        def _worker() -> None:
            try:
                barrier.wait()
                results.append(wt.sync_high_res_timer_1ms(True, _dll_loader=_loader))
            except BaseException as exc:
                errs.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=3.0)
            assert not th.is_alive()

        assert not errs and results == [True] * 6
        assert wt._TIMER_REFCOUNT == 1
        assert wt.sync_high_res_timer_1ms(False) is False
        assert wt._TIMER_REFCOUNT == 0
        assert calls == [("begin", 1), ("end", 1)]

        # (b) Interleaved 1-arg + 2-arg must NOT clobber _SYNC_TIMER_HELD or leak refcount
        calls.clear()
        assert wt.sync_high_res_timer_1ms(True, _dll_loader=_loader) is True
        assert wt.sync_high_res_timer_1ms(True, False, _dll_loader=_loader) is True
        assert wt._TIMER_REFCOUNT == 2
        assert wt.sync_high_res_timer_1ms(False, True) is False
        assert wt._TIMER_REFCOUNT == 1
        assert wt.sync_high_res_timer_1ms(False) is False
        assert wt._TIMER_REFCOUNT == 0
        assert calls == [("begin", 1), ("end", 1)]

        # (c) 2-arg acquire followed by 1-arg False must NOT drop 2-arg refcount prematurely
        calls.clear()
        assert wt.sync_high_res_timer_1ms(True, False, _dll_loader=_loader) is True
        assert wt.sync_high_res_timer_1ms(False) is False
        assert wt._TIMER_REFCOUNT == 1
        assert calls == [("begin", 1)]
        assert wt.sync_high_res_timer_1ms(False, True) is False
        assert wt._TIMER_REFCOUNT == 0
        assert calls == [("begin", 1), ("end", 1)]
    finally:
        wt._cleanup_high_res_timer_at_exit()


# ---------------------------------------------------------------------------
# CONCURRENCY-024: DefaultAudioHijackWatcher start/stop race & ExitStack unreg
# ---------------------------------------------------------------------------


def test_concurrency_024_hijack_watcher_serialized_start_stop_and_exitstack() -> None:
    def _make_com_env() -> tuple[Any, Callable[..., Callable[..., int]], list[int], list[int]]:
        reg_calls: list[int] = []
        unreg_calls: list[int] = []

        def _co_create(_c: Any, _o: Any, _ctx: int, _i: Any, out_p: Any) -> int:
            out_p._obj.value = 0x5000
            return 0

        ole = SimpleNamespace(
            CoInitializeEx=lambda *_a: 0,
            CoUninitialize=lambda: None,
            CoCreateInstance=_co_create,
        )

        def _res(ptr: int, slot: int, *_sig: object) -> Callable[..., int]:
            if ptr == 0x5000 and slot == 6:
                def _reg(_p: int, cb_ptr: int) -> int:
                    reg_calls.append(int(cb_ptr))
                    return 0
                return _reg
            if ptr == 0x5000 and slot == 7:
                def _unreg(_p: int, cb_ptr: int) -> int:
                    unreg_calls.append(int(cb_ptr))
                    return 0
                return _unreg
            return lambda *_a: 0

        return ole, _res, reg_calls, unreg_calls

    # (a) Concurrent start() must share one session and return True for BOTH callers
    ole1, res1, reg1, unreg1 = _make_com_env()
    paused_evt = threading.Event()
    resume_evt = threading.Event()
    first_call = [True]

    class _PausedStartWatcher(sp.DefaultAudioHijackWatcher):
        def _create_or_get_session(
            self, on_change: Callable[[str], None] | None
        ) -> tuple[sp._WatcherSession | None, sp._WatcherSession | None]:
            out = super()._create_or_get_session(on_change)
            if first_call[0]:
                first_call[0] = False
                paused_evt.set()
                resume_evt.wait(timeout=3.0)
            return out

    w1 = _PausedStartWatcher(
        _platform="win32",
        _ole32_loader=lambda: ole1,
        _vtable_resolver=res1,
        _releaser=lambda _p: None,
    )
    t1_ret: list[bool] = []
    t1 = threading.Thread(target=lambda: t1_ret.append(w1.start()))
    t1.start()
    try:
        assert paused_evt.wait(timeout=2.0)
        t2_ok = w1.start()
        resume_evt.set()
        t1.join(timeout=3.0)
        assert not t1.is_alive()
        assert t1_ret == [True]
        assert t2_ok is True
        assert len(reg1) == 1
    finally:
        w1.stop()
    assert len(unreg1) == 1

    # (b) stop() racing with start() must never allow a thread to register AFTER stop() returns
    ole2, res2, reg2, unreg2 = _make_com_env()
    paused2 = threading.Event()
    resume2 = threading.Event()
    first2 = [True]
    stop_completed = threading.Event()
    reg_after_stop: list[bool] = []

    def _res2_wrapped(ptr: int, slot: int, *sig: object) -> Callable[..., int]:
        fn = res2(ptr, slot, *sig)
        if ptr == 0x5000 and slot == 6:
            def _checked_reg(p: int, cb_ptr: int) -> int:
                if stop_completed.is_set():
                    reg_after_stop.append(True)
                return fn(p, cb_ptr)
            return _checked_reg
        return fn

    class _PausedStopWatcher(sp.DefaultAudioHijackWatcher):
        def _create_or_get_session(
            self, on_change: Callable[[str], None] | None
        ) -> tuple[sp._WatcherSession | None, sp._WatcherSession | None]:
            out = super()._create_or_get_session(on_change)
            if first2[0]:
                first2[0] = False
                paused2.set()
                resume2.wait(timeout=3.0)
            return out

    w2 = _PausedStopWatcher(
        _platform="win32",
        _ole32_loader=lambda: ole2,
        _vtable_resolver=_res2_wrapped,
        _releaser=lambda _p: None,
    )
    t_s = threading.Thread(target=w2.start)
    t_s.start()
    assert paused2.wait(timeout=2.0)
    w2.stop()
    stop_completed.set()
    resume2.set()
    t_s.join(timeout=3.0)
    assert not t_s.is_alive()
    assert reg_after_stop == []
    assert len(unreg2) == len(reg2)


# ---------------------------------------------------------------------------
# CONCURRENCY-025: _transport_version skew, post-stop clobber, _handle_session_error TOCTOU
# ---------------------------------------------------------------------------


def test_concurrency_025_live_stream_transport_version_and_session_error_toctou() -> None:
    class _StubBtSink:
        def prime_bt_audio(self) -> bytes:
            return b"\x32"

        def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
            return tlv_64b

    bt = _StubBtSink()

    # (a) M6B-01 Probe 7: concurrent reconfigure_transport(bluetooth) + _consume_reconfig
    a_entered = threading.Event()
    a_release = threading.Event()
    b_entered = threading.Event()
    b_release = threading.Event()
    pause_a = [True]
    pause_b = [True]

    class _RacyWorker(ls.LiveAudioHapticsWorker):
        def _resolve_sink_mode(
            self,
            requested: ls.LiveSinkMode,
            connection_mode: str,
            bt_sink: ls.BtHapticsSink | None,
        ) -> ls.ResolvedSinkMode:
            if pause_a[0]:
                pause_a[0] = False
                a_entered.set()
                a_release.wait(timeout=3.0)
            return super()._resolve_sink_mode(requested, connection_mode, bt_sink)

        def _resolve_start_mode(
            self,
            mode: ls.LiveSinkMode,
            conn: str,
            bt_sink: ls.BtHapticsSink | None,
            ok: bool,
        ) -> ls.ResolvedSinkMode:
            res = super()._resolve_start_mode(mode, conn, bt_sink, ok)
            if pause_b[0]:
                pause_b[0] = False
                b_entered.set()
                b_release.wait(timeout=3.0)
            return res

    w = _RacyWorker()
    ctx = w._commit_start_locked("auto", "usb_4ch")
    w._connection_mode = "usb"
    w._transport_connected = True
    w._needs_mode_resolve = True
    ctx.reconfig.set()

    t_a = threading.Thread(
        target=lambda: w.reconfigure_transport(
            connection_mode="bluetooth", bt_sink=bt, connected=True
        )
    )
    t_b = threading.Thread(target=lambda: w._consume_reconfig(ctx))
    t_a.start()
    assert a_entered.wait(timeout=2.0)
    t_b.start()
    assert b_entered.wait(timeout=2.0)
    a_release.set()
    t_a.join(timeout=2.0)
    b_release.set()
    t_b.join(timeout=2.0)
    assert not t_a.is_alive() and not t_b.is_alive()

    if ctx.reconfig.is_set():
        w._consume_reconfig(ctx)

    assert w._connection_mode == "bluetooth"
    assert w._active_mode == "bt_0x32"
    assert w._should_wait_for_hardware("bt_0x32") is False

    # (b) M6B-01 sub-probe: stale reconfigure_transport finishing after stop() must NOT clobber
    s_entered = threading.Event()
    s_release = threading.Event()
    pause_s = [True]

    class _PostStopWorker(ls.LiveAudioHapticsWorker):
        def _resolve_sink_mode(
            self,
            requested: ls.LiveSinkMode,
            connection_mode: str,
            bt_sink: ls.BtHapticsSink | None,
        ) -> ls.ResolvedSinkMode:
            if pause_s[0]:
                pause_s[0] = False
                s_entered.set()
                s_release.wait(timeout=3.0)
            return super()._resolve_sink_mode(requested, connection_mode, bt_sink)

    w_stop = _PostStopWorker()
    w_stop._commit_start_locked("auto", "usb_4ch")
    w_stop._connection_mode = "usb"
    w_stop._bt_sink = None
    w_stop._transport_connected = True

    t_reconf = threading.Thread(
        target=lambda: w_stop.reconfigure_transport(
            connection_mode="bluetooth", bt_sink=bt, connected=True
        )
    )
    t_reconf.start()
    assert s_entered.wait(timeout=2.0)
    w_stop.stop()
    s_release.set()
    t_reconf.join(timeout=2.0)
    assert not t_reconf.is_alive()
    assert w_stop.get_status().running is False
    assert w_stop._connection_mode == "usb"
    assert w_stop._bt_sink is None

    # (c) M6B-03: _handle_session_error must re-check reconfig under lock & keep new factory
    class _DummyCap:
        @property
        def endpoint_name(self) -> str:
            return "Dummy"

        def open(self) -> None:
            pass

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            return []

        def close(self) -> None:
            pass

    def _default_fac() -> ls.CaptureSource:
        return _DummyCap()

    def _old_fac() -> ls.CaptureSource:
        return _DummyCap()

    def _new_fac() -> ls.CaptureSource:
        return _DummyCap()

    w_err = ls.LiveAudioHapticsWorker(capture_factory=_default_fac)
    ctx_e = w_err._commit_start_locked("usb_4ch", "usb_4ch")
    w_err._capture_factory = _old_fac

    switched = [False]

    class _ReconfigOnStrError(RuntimeError):
        def __str__(self) -> str:
            if not switched[0]:
                switched[0] = True
                w_err.set_capture_factory(_new_fac)
            return "custom capture died"

    keep, _ = w_err._handle_session_error(
        _ReconfigOnStrError(), "usb_4ch", False, 0.05, ctx_e, from_capture=True
    )
    assert keep is True
    assert w_err._capture_factory is _new_fac


# ---------------------------------------------------------------------------
# CONCURRENCY-040: TelemetryManager F1 assembler & SHM polling state serialization
# ---------------------------------------------------------------------------


def test_concurrency_040_telemetry_f1_assembler_and_shm_lock_safety() -> None:
    # (a) SHM polling state vs concurrent _cleanup_resources()
    entered_shm = threading.Event()
    release_shm = threading.Event()
    ac_raw = _encode_ac_physics_frame(packet_id=42)

    def _gated_shm(name: str, _size: int) -> bytes | None:
        if name == tr.AC_SHM_NAME:
            entered_shm.set()
            release_shm.wait(timeout=3.0)
            return ac_raw
        return None

    mgr = tr.TelemetryManager(
        forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1, shm_reader=_gated_shm
    )
    t_poll = threading.Thread(target=mgr.poll_once)
    t_poll.start()
    assert entered_shm.wait(timeout=2.0)

    t_clean = threading.Thread(target=mgr._cleanup_resources)
    t_clean.start()
    t_clean.join(timeout=0.05)
    release_shm.set()
    t_poll.join(timeout=2.0)
    t_clean.join(timeout=2.0)
    assert not t_poll.is_alive() and not t_clean.is_alive()
    assert mgr._last_shm_advance_ts == {}
    assert mgr._last_ac_pkt_id == {"ac_acc": -1, "ac_evo": -1}

    # (b) F1TelemetryAssembler mid-ingest vs concurrent _cleanup_resources()
    entered_f1 = threading.Event()
    release_f1 = threading.Event()
    gate_armed = [False]

    class _GatedF1Assembler(tp.F1TelemetryAssembler):
        def _sync_session(self, hdr: tp.F1PacketHeader) -> bool:
            ok = super()._sync_session(hdr)
            if gate_armed[0]:
                gate_armed[0] = False
                entered_f1.set()
                release_f1.wait(timeout=3.0)
            return ok

    mgr_f1 = tr.TelemetryManager(forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1)
    mgr_f1._f1_assembler = _GatedF1Assembler()
    p6 = _encode_f1_packet6(packet_format=2024, frame_identifier=100)
    p13 = _encode_f1_packet13(packet_format=2024, frame_identifier=101, slip_fl=0.8, slip_fr=0.8)
    assert mgr_f1.ingest_raw_udp("f1", p6) is not None

    gate_armed[0] = True
    f1_errs: list[BaseException] = []

    def _run_f1_ingest() -> None:
        try:
            mgr_f1.ingest_raw_udp("f1", p13)
        except BaseException as exc:
            f1_errs.append(exc)

    t_ing = threading.Thread(target=_run_f1_ingest)
    t_ing.start()
    assert entered_f1.wait(timeout=2.0)
    t_cln = threading.Thread(target=mgr_f1._cleanup_resources)
    t_cln.start()
    t_cln.join(timeout=0.05)
    release_f1.set()
    t_ing.join(timeout=2.0)
    t_cln.join(timeout=2.0)
    assert not t_ing.is_alive() and not t_cln.is_alive()
    assert f1_errs == [], f"F1 concurrent cleanup raised: {f1_errs}"
    assert mgr_f1._f1_assembler._slip_front == 0.0
    assert mgr_f1._f1_assembler._slip_rear == 0.0
    assert mgr_f1._f1_assembler._slip_frame_id is None


# ---------------------------------------------------------------------------
# CONCURRENCY-041: DeviceArrivalWatcher deferred drain add-after-start & callback containment
# ---------------------------------------------------------------------------


def test_concurrency_041_arrival_watcher_deferred_drain_race_and_start_failure() -> None:
    next_h = [100]
    unreg_handles: list[int] = []

    def _reg(_flt: Any, _ctx: Any, _cb: Any, out_ptr: Any) -> int:
        next_h[0] += 1
        ctypes.cast(out_ptr, _P(_VP)).contents.value = next_h[0]
        return 0

    def _unreg(h: int) -> int:
        unreg_handles.append(int(h))
        return 0

    fake_cfg = SimpleNamespace(CM_Register_Notification=_reg, CM_Unregister_Notification=_unreg)

    # (a) Every thread added to _deferred_threads MUST already be started (never join-before-start)
    unstarted_adds: list[bool] = []

    class _CheckedThreadSet(set[threading.Thread]):
        def add(self, element: threading.Thread) -> None:
            started = getattr(element, "_started", None)
            if started is not None and not started.is_set():
                unstarted_adds.append(True)
            super().add(element)

    watcher = we.DeviceArrivalWatcher(_platform="win32", _cfgmgr32_loader=lambda: fake_cfg)
    watcher._deferred_threads = _CheckedThreadSet()
    assert watcher.start(lambda _k: watcher.stop()) is True
    assert watcher._on_cm_notify(101, we._CM_TAG_HID, we._CM_NOTIFY_ACTION_ARRIVAL, None, 0) == 0
    watcher.stop()
    assert unstarted_adds == [], (
        "Unstarted thread was published to _deferred_threads before start()"
    )
    assert sorted(unreg_handles) == [101, 102]

    # (b) Scheduling failure (RuntimeError) inside _on_cm_notify must NOT escape callback
    #     and subsequent stop() must still cleanly unregister pending handles
    unreg2: list[int] = []
    next_h2 = [200]

    def _reg2(_flt: Any, _ctx: Any, _cb: Any, out_ptr: Any) -> int:
        next_h2[0] += 1
        ctypes.cast(out_ptr, _P(_VP)).contents.value = next_h2[0]
        return 0

    def _unreg2(h: int) -> int:
        unreg2.append(int(h))
        return 0

    cfg2 = SimpleNamespace(CM_Register_Notification=_reg2, CM_Unregister_Notification=_unreg2)

    class _FailingSpawnWatcher(we.DeviceArrivalWatcher):
        def _schedule_deferred_drain(self, expected_gen: int) -> None:
            raise RuntimeError("can't start new thread")

    w2 = _FailingSpawnWatcher(_platform="win32", _cfgmgr32_loader=lambda: cfg2)
    assert w2.start(lambda _k: w2.stop()) is True
    rc = w2._on_cm_notify(201, we._CM_TAG_HID, we._CM_NOTIFY_ACTION_ARRIVAL, None, 0)
    assert rc == 0
    assert len(w2._deferred_threads) == 0
    w2.stop()
    assert sorted(unreg2) == [201, 202]


# ---------------------------------------------------------------------------
# SEC-014: DeviceArrivalWatcher quarantines trampoline when CM_Unregister_Notification fails
# ---------------------------------------------------------------------------


def test_sec_014_arrival_watcher_quarantines_trampoline_on_unreg_failure() -> None:
    quarantined_tokens: list[int] = []
    try:
        # (1) stop() with CR_FAILURE (0x13) keeps trampoline alive & pinned
        h_seq = [300]

        def _reg_ok(_flt: Any, _ctx: Any, _cb: Any, out_ptr: Any) -> int:
            h_seq[0] += 1
            ctypes.cast(out_ptr, _P(_VP)).contents.value = h_seq[0]
            return 0

        cfg_fail_rc = SimpleNamespace(
            CM_Register_Notification=_reg_ok,
            CM_Unregister_Notification=lambda _h: 0x13,
        )
        w1: we.DeviceArrivalWatcher | None = we.DeviceArrivalWatcher(
            _platform="win32", _cfgmgr32_loader=lambda: cfg_fail_rc
        )
        assert w1 is not None and w1.start(lambda _e: None) is True
        cb_w1 = weakref.ref(w1._cb_ref)
        tok1 = list(w1._pinned_tokens.values())
        quarantined_tokens.extend(tok1)
        w1.stop()
        w1 = None
        gc.collect()
        assert cb_w1() is not None
        assert all(t in we._CM_ACTIVE_TRAMPOLINES for t in tok1)

        # (2) stop() with OSError keeps trampoline alive & pinned
        def _unreg_oserror(_h: int) -> int:
            raise OSError("cfgmgr32 unavailable")

        cfg_err = SimpleNamespace(
            CM_Register_Notification=_reg_ok,
            CM_Unregister_Notification=_unreg_oserror,
        )
        w2: we.DeviceArrivalWatcher | None = we.DeviceArrivalWatcher(
            _platform="win32", _cfgmgr32_loader=lambda: cfg_err
        )
        assert w2 is not None and w2.start(lambda _e: None) is True
        cb_w2 = weakref.ref(w2._cb_ref)
        tok2 = list(w2._pinned_tokens.values())
        quarantined_tokens.extend(tok2)
        w2.stop()
        w2 = None
        gc.collect()
        assert cb_w2() is not None
        assert all(t in we._CM_ACTIVE_TRAMPOLINES for t in tok2)

        # (3) _abort_registration with CR_FAILURE (0x13) on handle 1 keeps trampoline pinned
        reg_calls = [0]
        captured_cb: list[Any] = []

        def _reg_partial(_flt: Any, _ctx: Any, cb: Any, out_ptr: Any) -> int:
            reg_calls[0] += 1
            if reg_calls[0] == 1:
                captured_cb.append(cb)
                ctypes.cast(out_ptr, _P(_VP)).contents.value = 901
                return 0
            return 0x13

        before_tokens = set(we._CM_ACTIVE_TRAMPOLINES)
        cfg_partial = SimpleNamespace(
            CM_Register_Notification=_reg_partial,
            CM_Unregister_Notification=lambda _h: 0x13,
        )
        w3: we.DeviceArrivalWatcher | None = we.DeviceArrivalWatcher(
            _platform="win32", _cfgmgr32_loader=lambda: cfg_partial
        )
        assert w3 is not None and w3.start(lambda _e: None) is False
        cb_w3 = weakref.ref(captured_cb[0])
        captured_cb.clear()
        added_tokens = set(we._CM_ACTIVE_TRAMPOLINES) - before_tokens
        quarantined_tokens.extend(added_tokens)
        w3 = None
        gc.collect()
        assert cb_w3() is not None
        assert len(added_tokens) == 1

        # (4) Clean CR_SUCCESS (0) unpins trampoline completely
        cfg_ok = SimpleNamespace(
            CM_Register_Notification=_reg_ok,
            CM_Unregister_Notification=lambda _h: 0,
        )
        w4: we.DeviceArrivalWatcher | None = we.DeviceArrivalWatcher(
            _platform="win32", _cfgmgr32_loader=lambda: cfg_ok
        )
        assert w4 is not None and w4.start(lambda _e: None) is True
        cb_w4 = weakref.ref(w4._cb_ref)
        tok4 = list(w4._pinned_tokens.values())
        w4.stop()
        w4 = None
        gc.collect()
        assert cb_w4() is None
        assert all(t not in we._CM_ACTIVE_TRAMPOLINES for t in tok4)
    finally:
        with we._CM_REGISTRY_LOCK:
            for tok in quarantined_tokens:
                we._CM_ACTIVE_TRAMPOLINES.pop(tok, None)


# ---------------------------------------------------------------------------
# MATH-003: RumbleToVcmSynthesizer num_frames upper bound & atomic phase preservation
# ---------------------------------------------------------------------------


def test_math_003_rumble_synth_num_frames_bound_and_phase_atomic() -> None:
    for sr in (321, 376, 480, 1000, 48_000):
        synth = hap.RumbleToVcmSynthesizer(sr)
        seed = synth.synthesize(16, 140, 90)
        assert len(seed) == 16
        ph_h, ph_l = synth._phase_heavy, synth._phase_light
        assert math.isfinite(ph_h) and math.isfinite(ph_l)

        for bad_n in (768_001, 10**9, int(1.79e308), 10**400):
            with pytest.raises(ValueError, match="num_frames"):
                synth.synthesize(bad_n, 0, 0)
            assert synth._phase_heavy == ph_h
            assert synth._phase_light == ph_l

        followup = synth.synthesize(16, 200, 200)
        assert len(followup) == 16
        for lv, rv in followup:
            assert math.isfinite(lv) and -1.0 <= lv <= 1.0
            assert math.isfinite(rv) and -1.0 <= rv <= 1.0


# ---------------------------------------------------------------------------
# MATH-004: Untrusted VCM mixers reject NaN / +Inf / -Inf and preserve finite values
# ---------------------------------------------------------------------------


def test_math_004_vcm_mixers_reject_nan_inf_and_keep_finite() -> None:
    base_vl, base_vr = [0.25, -0.25], [0.5, -0.5]
    base_st = [(0.25, 0.5), (-0.25, -0.5)]

    for bad in (float("nan"), float("inf"), float("-inf")):
        def _bad_planar(
            _l: list[float], _r: list[float], *, v: float = bad
        ) -> tuple[list[float], list[float]]:
            return ([v, 0.0], [0.0, 0.0])

        def _bad_post(
            _v: list[tuple[float, float]], *, v: float = bad
        ) -> list[tuple[float, float]]:
            return [(v, 0.0), (0.0, 0.0)]

        def _bad_worker_post(
            _v: list[tuple[float, float]], *, v: float = bad
        ) -> list[tuple[float, float]]:
            return [(v, v)] * ls.BT_HAPTICS_CHUNK_FRAMES

        out_l, out_r = hap._apply_vcm_planar_mixer(_bad_planar, base_vl, base_vr)
        assert out_l == base_vl and out_r == base_vr

        out_st = hap._apply_vcm_post_mixer(_bad_post, base_st, trusted=False)
        assert out_st == base_st

        worker = ls.LiveAudioHapticsWorker(
            vcm_post_mixer=_bad_worker_post,
            trusted_vcm_post_mixer=False,
        )
        assert worker._render_silent_post_mix(None) is None

    # Finite additive mixing above 1.0 remains accepted
    ok_l, ok_r = hap._apply_vcm_planar_mixer(
        lambda _l, _r: ([1.25, -1.5], [0.75, -0.75]), base_vl, base_vr
    )
    assert ok_l == [1.25, -1.5] and ok_r == [0.75, -0.75]
    ok_st = hap._apply_vcm_post_mixer(
        lambda _v: [(1.25, -1.5), (0.5, -0.5)], base_st, trusted=False
    )
    assert ok_st == [(1.25, -1.5), (0.5, -0.5)]


# ---------------------------------------------------------------------------
# PERF-009: Single-pass process_to_vcm_and_4ch_pcm16 & preallocated Mic DSP
# ---------------------------------------------------------------------------


def test_perf_009_single_pass_vcm_and_4ch_pcm16_and_mic_dsp() -> None:
    sine_480 = [(0.6 * math.sin(i * 0.07), 0.6 * math.cos(i * 0.09)) for i in range(480)]
    odd_7 = [(0.2 * i - 0.5, -0.15 * i + 0.3) for i in range(7)]
    adversarial: list[Any] = [
        (float("nan"), float("inf")),
        (float("-inf"), 2.5),
        (10**400, -(10**400)),
        (0.0, -0.0),
        (1.0, -1.0),
    ]

    # (a) Bit-exact equivalence between process_to_vcm_and_4ch_pcm16 and two-pass
    cases: list[tuple[hap.HapticsConfig, list[Any], int, int]] = [
        (hap.HapticsConfig(speaker_passthrough_gain=1.0), sine_480, 0, 0),
        (hap.HapticsConfig(speaker_passthrough_gain=0.0), sine_480, 0, 0),
        (hap.HapticsConfig(speaker_passthrough_gain=0.5), sine_480, 180, 90),
        (
            hap.HapticsConfig(
                haptics_mode="transient_center_duck", speaker_passthrough_gain=1.25
            ),
            sine_480,
            120,
            80,
        ),
        (hap.HapticsConfig(audio_to_haptics_enabled=False), sine_480, 120, 60),
        (hap.HapticsConfig(speaker_passthrough_gain=1.0), odd_7, 0, 0),
        (hap.HapticsConfig(speaker_passthrough_gain=1.0), [], 0, 0),
        (hap.HapticsConfig(speaker_passthrough_gain=1.0), adversarial, 0, 0),
        (hap.HapticsConfig(speaker_passthrough_gain=0.5), adversarial, 0, 0),
    ]
    for cfg, frames, rl, rr in cases:
        p_ref = hap.AudioToHapticsProcessor(cfg)
        p_opt = hap.AudioToHapticsProcessor(cfg)
        for _ in range(3):
            ref_vcm = p_ref.process_to_vcm_stereo(frames, rumble_left=rl, rumble_right=rr)
            ref_pcm = hap.pack_4ch_pcm16(frames, ref_vcm, cfg.speaker_passthrough_gain)
            opt_vcm, opt_pcm = p_opt.process_to_vcm_and_4ch_pcm16(
                frames, rumble_left=rl, rumble_right=rr
            )
            assert opt_vcm == ref_vcm
            assert opt_pcm == ref_pcm

    # (b) Deterministic structural single-pass proof (gain=0.0, 0.5, 1.0, standard + duck)
    # Proves fused unit path executes with 0 pack_4ch_pcm16, 0 general fallback, 0 Python scaling
    fused_cases: tuple[tuple[hap.HapticsMode, float, int, int], ...] = (
        ("standard", 0.0, 0, 0),
        ("standard", 0.5, 0, 0),
        ("standard", 0.5, 180, 90),
        ("standard", 1.0, 0, 0),
        ("transient_center_duck", 0.5, 120, 80),
        ("transient_center_duck", 1.0, 120, 80),
    )
    for mode, gain, rl, rr in fused_cases:
        proc = hap.AudioToHapticsProcessor(
            hap.HapticsConfig(haptics_mode=mode, speaker_passthrough_gain=gain)
        )
        counts = {"unit": 0, "general": 0, "pack": 0, "scale": 0}
        orig_unit = proc._run_fused_4ch_unit
        orig_gen = proc._run_fused_4ch_general
        orig_pack = hap.pack_4ch_pcm16
        orig_scale = dsp._scale_speaker_pair

        def _wrap_unit(*a: Any, _f: Any = orig_unit, _c: dict[str, int] = counts, **kw: Any) -> Any:
            _c["unit"] += 1
            return _f(*a, **kw)

        def _wrap_gen(*a: Any, _f: Any = orig_gen, _c: dict[str, int] = counts, **kw: Any) -> Any:
            _c["general"] += 1
            return _f(*a, **kw)

        def _wrap_pack(*a: Any, _f: Any = orig_pack, _c: dict[str, int] = counts, **kw: Any) -> Any:
            _c["pack"] += 1
            return _f(*a, **kw)

        def _wrap_sc(*a: Any, _f: Any = orig_scale, _c: dict[str, int] = counts, **kw: Any) -> Any:
            _c["scale"] += 1
            return _f(*a, **kw)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(proc, "_run_fused_4ch_unit", _wrap_unit)
            mp.setattr(proc, "_run_fused_4ch_general", _wrap_gen)
            mp.setattr(hap, "pack_4ch_pcm16", _wrap_pack)
            mp.setattr(hap, "_scale_speaker_pair", _wrap_sc)
            vcm_out, pcm_out = proc.process_to_vcm_and_4ch_pcm16(
                sine_480, rumble_left=rl, rumble_right=rr
            )
        assert len(vcm_out) == 480 and len(pcm_out) == 480 * 8
        assert counts == {"unit": 1, "general": 0, "pack": 0, "scale": 0}

    # (c) Real-time latency budget sanity check (50 x 10ms = 500ms audio must finish well < 500ms)
    for bench_gain in (0.5, 1.0):
        bench_cfg = hap.HapticsConfig(haptics_mode="standard", speaker_passthrough_gain=bench_gain)
        p_rt = hap.AudioToHapticsProcessor(bench_cfg)
        t0 = time.perf_counter()
        for _ in range(50):
            p_rt.process_to_vcm_and_4ch_pcm16(sine_480)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, f"gain={bench_gain}: 500ms audio took {elapsed * 1000:.1f}ms"

    # (c) Mic DSP numerical accuracy & bounded latency
    mic = dsp.ClickProofMicDsp()
    mono_480 = [0.25 * math.sin(2.0 * math.pi * 440.0 * i / 48_000.0) for i in range(480)]
    out_mic, telem = mic.process(mono_480)
    assert len(out_mic) == 480
    assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for x in out_mic)
    assert math.isfinite(telem.output_rms_db) and 0.0 <= telem.peak_level <= 1.0


# ---------------------------------------------------------------------------
# PROTO-003: F1 2026 Packet 7 (CarStatusData) 59-byte stride (1445B, +58 paused)
# ---------------------------------------------------------------------------


def test_proto_003_f1_2026_packet7_car_status_59b_stride() -> None:
    # (a) Car 0 with ers_deployed=100.1 (byte[+54]=0x33 != 0) and net_paused=0 at +58
    asm = tp.F1TelemetryAssembler()
    p7_car0 = _encode_f1_packet7(
        packet_format=2026,
        player_car_index=0,
        max_rpm=13_099,
        network_paused=0,
        ers_deployed=100.1,
        frame_identifier=100,
    )
    assert len(p7_car0) == 1445
    assert p7_car0[29 + 54] != 0
    assert asm.ingest(p7_car0) is None

    p6_car0 = _encode_f1_packet6(
        packet_format=2026, player_car_index=0, speed_kmh=310, rpm=12_000, frame_identifier=101
    )
    f6 = asm.ingest(p6_car0)
    assert f6 is not None
    assert f6.is_race_on is True
    assert f6.speed_kmh == 310.0
    assert f6.max_rpm == 13_099.0

    # (b) Car 1 and Car 23 read exact m_maxRPM at +17 and m_networkPaused at +58
    for idx, rpm_val in ((1, 13_099), (23, 14_250)):
        asm_i = tp.F1TelemetryAssembler()
        p7_i = _encode_f1_packet7(
            packet_format=2026,
            player_car_index=idx,
            max_rpm=rpm_val,
            network_paused=1,
            ers_deployed=0.0,
            frame_identifier=200,
        )
        res_i = asm_i.ingest(p7_i)
        assert res_i is not None
        assert res_i.is_race_on is False
        assert res_i.max_rpm == float(rpm_val)

    # (c) Truncated 1444-byte and legacy 1349-byte 2026 Packet 7 rejected
    asm_t = tp.F1TelemetryAssembler()
    assert asm_t.ingest(p7_car0[:-1]) is None
    assert asm_t.ingest(p7_car0[:1349]) is None

    # (d) Legacy 2023-2025 55-byte stride (1239B, +54 paused) preserved
    asm_24 = tp.F1TelemetryAssembler()
    p7_24 = _encode_f1_packet7(
        packet_format=2024, player_car_index=5, max_rpm=11_800, network_paused=1
    )
    assert len(p7_24) == 1239
    assert asm_24.ingest(p7_24[:-1]) is None
    res_24 = asm_24.ingest(p7_24)
    assert res_24 is not None
    assert res_24.is_race_on is False
    assert res_24.max_rpm == 11_800.0


# ---------------------------------------------------------------------------
# PROTO-008: BT 0x32 channel test enforces 1500 Hz TLV Nyquist limit
# ---------------------------------------------------------------------------


def test_proto_008_bt_channel_test_enforces_1500hz_tlv_nyquist() -> None:
    class _RecBtSink:
        def __init__(self) -> None:
            self.pkts: list[bytes] = []

        def prime_bt_audio(self) -> bytes:
            return b"\x32"

        def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
            self.pkts.append(tlv_64b)
            return tlv_64b

    class _RecUsbSink:
        @property
        def endpoint_name(self) -> str:
            return "Stub USB 4ch"

        def open(self) -> None:
            pass

        def write_frames(
            self,
            stereo_frames: list[tuple[float, float]],
            vcm_frames: list[tuple[float, float]],
            *,
            speaker_gain: float = 0.0,
        ) -> int:
            return len(vcm_frames)

        def close(self) -> None:
            pass

    # (a) BT 0x32 must reject frequency_hz >= 1500.0 Hz with ValueError
    for bad_freq in (1500.0, 2000.0, 2900.0, 3000.0, 4000.0):
        sink = _RecBtSink()
        with pytest.raises(ValueError, match="1500"):
            ct.run_channel_test_burst(
                "vcm_left",
                connection_mode="bluetooth",
                connected=True,
                bt_sink=sink,
                duration_ms=100,
                frequency_hz=bad_freq,
                gain=1.0,
                bt_pace=False,
            )
        assert sink.pkts == []

    # (b) BT 0x32 accepts frequency_hz < 1500.0 Hz with non-zero TLV output
    for ok_freq in (90.0, 1400.0):
        sink_ok = _RecBtSink()
        res_bt = ct.run_channel_test_burst(
            "vcm_left",
            connection_mode="bluetooth",
            connected=True,
            bt_sink=sink_ok,
            duration_ms=120,
            frequency_hz=ok_freq,
            gain=1.0,
            bt_pace=False,
        )
        assert res_bt["played"] is True and res_bt["backend"] == "bt_0x32"
        assert len(sink_ok.pkts) >= 4
        mid_samples = struct.unpack("<64b", sink_ok.pkts[len(sink_ok.pkts) // 2])
        assert max(abs(s) for s in mid_samples) > 0

    # (c) USB 4-ch continues to allow frequencies up to 4000.0 Hz
    usb_targets: tuple[ct.ChannelTestTarget, ...] = ("vcm_left", "usb_speaker_left")
    for tgt in usb_targets:
        res_usb = ct.run_channel_test_burst(
            tgt,
            connection_mode="usb",
            connected=True,
            usb_render_factory=_RecUsbSink,
            duration_ms=60,
            frequency_hz=3000.0,
            gain=0.6,
        )
        assert res_usb["played"] is True and res_usb["backend"] == "usb_4ch"
