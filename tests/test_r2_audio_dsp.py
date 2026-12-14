"""Stage 2 adversarial hard-oracle suite for audio/ DSP, COM, WASAPI, and live streaming."""

from __future__ import annotations

import ast
import base64
import ctypes
import gc
import math
import os
import pathlib
import random
import statistics
import struct
import sys
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from typing import Any, TypeVar

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import channel_test as ct
from dualsense_bridge.audio import endpoint_volume as ev
from dualsense_bridge.audio import live_stream as ls
from dualsense_bridge.audio import playback as pb
from dualsense_bridge.audio import process_loopback as pl
from dualsense_bridge.audio import wasapi_com as wc
from dualsense_bridge.audio import wasapi_ctypes as wct
from dualsense_bridge.audio.dsp import (
    BiquadFilter,
    ClickProofMicDsp,
    MicDspConfig,
    MicDspTelemetry,
    db_to_linear,
    linear_to_db,
)
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    RumbleToVcmSynthesizer,
    encode_bt_haptics_tlv,
    pack_4ch_pcm16,
    resample_16_to_15,
)
from dualsense_bridge.audio.resampler import StereoLinearResampler, resample_stereo_linear

_MIN_NORMAL_F64: float = sys.float_info.min
_LONG, _INT, _ULONG, _UINT, _DWORD, _VOIDP = (
    ctypes.c_long,
    ctypes.c_int,
    wintypes.ULONG,
    wintypes.UINT,
    wintypes.DWORD,
    ctypes.c_void_p,
)
_P, _WFN = ctypes.POINTER, ctypes.WINFUNCTYPE
_E_FAIL, _E_OOM_S, _E_OOM_U = -0x7FFF_BFFB, -0x7FF8_FFF2, 0x8007_000E
_Frames = list[tuple[float, float]]
_T = TypeVar("_T")


def _const(val: _T) -> Callable[[], _T]:
    return lambda: val


def _is_sub(v: float) -> bool:
    return v != 0.0 and abs(v) < _MIN_NORMAL_F64


def _gphase(samples: list[float], freq_hz: float, sr: int) -> float:
    w = 2.0 * math.pi * freq_hz / sr
    re_s = sum(s * math.cos(w * i) for i, s in enumerate(samples))
    im_s = sum(-s * math.sin(w * i) for i, s in enumerate(samples))
    return math.atan2(im_s, re_s)


def _ang_diff(a: float, b: float) -> float:
    return abs((a - b + math.pi) % (2.0 * math.pi) - math.pi)


def _rms(samples: list[float]) -> float:
    return math.sqrt(sum(s * s for s in samples) / max(1, len(samples)))


def _max_frame_diff(a: _Frames, b: _Frames) -> float:
    assert len(a) == len(b)
    return max(
        (abs(x[0] - y[0]) + abs(x[1] - y[1]) for x, y in zip(a, b, strict=True)), default=0.0
    )


def _set_ptr(out_pp: Any, ptr: int, hr: int = 0) -> int:
    ctypes.cast(out_pp, _P(_VOIDP)).contents.value = ptr
    return hr


def _set_f32(out_p: Any, val: float, hr: int = 0) -> int:
    ctypes.cast(out_p, _P(ctypes.c_float)).contents.value = val
    return hr


def _set_bool(out_p: Any, val: bool, hr: int = 0) -> int:
    ctypes.cast(out_p, _P(wintypes.BOOL)).contents.value = 1 if val else 0
    return hr


def _make_wav(
    *,
    fmt_tag: int = 1,
    ch: int = 2,
    sr: int = 48_000,
    bits: int = 16,
    data: bytes = b"\x00\x00\x00\x00",
    extra: bytes = b"",
    pre: bytes = b"",
    data_first: bool = False,
) -> bytes:
    align = ch * (bits // 8)
    fb = struct.pack("<HHIIHH", fmt_tag, ch, sr, sr * align, align, bits) + extra
    fc = b"fmt " + struct.pack("<I", len(fb)) + fb + (b"\x00" * (len(fb) & 1))
    dc = b"data" + struct.pack("<I", len(data)) + data + (b"\x00" * (len(data) & 1))
    body = pre + ((dc + fc) if data_first else (fc + dc))
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WAVE" + body


def _ext_extra(valid_bits: int, mask: int, is_float: bool = False) -> bytes:
    guid = pb._KSDATAFORMAT_FLOAT_GUID if is_float else pb._KSDATAFORMAT_PCM_GUID
    return struct.pack("<HHI", 22, valid_bits, mask) + guid


@allow_mock("WAIVER-036")
def _wait_until(pred: Callable[[], bool], timeout_s: float = 2.0) -> bool:
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.005)
    return pred()


class _MemComObj:
    """Real-memory ctypes COM object tracking AddRef/Release counts."""

    def __init__(
        self,
        tracker: list[_MemComObj],
        slots: dict[int, tuple[Any, Any]],
        *,
        release_hook: Callable[[_MemComObj], None] | None = None,
        max_slot: int = 20,
    ) -> None:
        self.refcount = 1
        self._cbs: list[Any] = []
        self._vt = (_VOIDP * max_slot)()

        def _addref(_s: int) -> int:
            self.refcount += 1
            return self.refcount

        def _release(_s: int) -> int:
            self.refcount -= 1
            if release_hook is not None:
                release_hook(self)
            return max(0, self.refcount)

        merged: dict[int, tuple[Any, Any]] = {
            1: (_WFN(_ULONG, _VOIDP), _addref),
            2: (_WFN(_ULONG, _VOIDP), _release),
        }
        merged.update(slots)
        for idx, (proto, fn) in merged.items():
            cb = proto(fn)
            self._cbs.append(cb)
            self._vt[idx] = ctypes.cast(cb, _VOIDP).value
        self._cell = _VOIDP(ctypes.addressof(self._vt))
        self.ptr: int = ctypes.addressof(self._cell)
        tracker.append(self)


class _FakeOle32:
    """Instrumented ole32 stub tracking CoInit/CoUninit per thread and CoTaskMem."""

    def __init__(self, *, coinit_hr: int = 0, uninit_exc: Exception | None = None) -> None:
        self.coinit_hr: int | Callable[[], int] = coinit_hr
        self.uninit_exc = uninit_exc
        self.coinit_calls = self.couninit_calls = self.cocreate_calls = 0
        self.coinit_by_tid: dict[int, int] = {}
        self.live_mem: dict[int, Any] = {}
        self.enum_factory: Callable[[], int] | None = None
        self.cocreate_hr: int = 0
        self._lock = threading.Lock()
        self.CoInitializeEx = self._co_init
        self.CoUninitialize = self._co_uninit
        self.CoCreateInstance = self._co_create
        self.CoTaskMemFree = self._co_free
        self.PropVariantClear = self._pv_clear

    def alloc_struct(self, obj: Any) -> int:
        addr = ctypes.addressof(obj)
        with self._lock:
            self.live_mem[addr] = obj
        return addr

    def _co_init(self, _res: Any, _flags: int) -> int:
        with self._lock:
            self.coinit_calls += 1
            hr = self.coinit_hr() if callable(self.coinit_hr) else self.coinit_hr
            if not wc._hr_failed(hr):
                tid = threading.get_ident()
                self.coinit_by_tid[tid] = self.coinit_by_tid.get(tid, 0) + 1
            return int(hr)

    def _co_uninit(self) -> None:
        with self._lock:
            self.couninit_calls += 1
            tid = threading.get_ident()
            self.coinit_by_tid[tid] = self.coinit_by_tid.get(tid, 0) - 1
            exc = self.uninit_exc
        if exc is not None:
            raise exc

    def _co_create(self, _c: Any, _o: Any, _x: int, _i: Any, out_pp: Any) -> int:
        with self._lock:
            self.cocreate_calls += 1
        ptr = self.enum_factory() if self.enum_factory is not None else 0
        if ptr:
            _set_ptr(out_pp, ptr)
        return int(self.cocreate_hr)

    def _co_free(self, ptr: Any) -> None:
        addr = int(ptr.value or 0) if isinstance(ptr, ctypes.c_void_p) else int(ptr or 0)
        with self._lock:
            self.live_mem.pop(addr, None)

    def _pv_clear(self, pv_ptr: Any) -> int:
        pv = ctypes.cast(pv_ptr, _P(wc.PropVariant)).contents
        if pv.pwszVal:
            self._co_free(pv.pwszVal)
            pv.pwszVal = 0
        pv.vt = 0
        return 0


class _FakeK32:
    """Instrumented kernel32 event stub."""

    def __init__(self) -> None:
        self._next_h = 0x5000
        self.open_handles: set[int] = set()
        self.CreateEventW = self._create_evt
        self.WaitForSingleObject = self._wait_obj
        self.CloseHandle = self._close_h

    def _create_evt(self, *_args: Any) -> int:
        self._next_h += 1
        self.open_handles.add(self._next_h)
        return self._next_h

    def _wait_obj(self, _h: int, _ms: int) -> int:
        return 0

    def _close_h(self, h: int) -> int:
        self.open_handles.discard(int(h))
        return 1


class _ScriptCapture:
    """Scripted CaptureSource with open hook & close tracking."""

    def __init__(
        self,
        batches: list[_Frames],
        *,
        open_hook: Callable[[], None] | None = None,
        repeat_empty: bool = True,
    ) -> None:
        self._batches, self._open_hook, self._repeat_empty = list(batches), open_hook, repeat_empty
        self.open_count = self.close_count = self._idx = 0

    @property
    def endpoint_name(self) -> str:
        return "Scripted Loopback"

    def open(self) -> None:
        self.open_count += 1
        if self._open_hook is not None:
            self._open_hook()

    @allow_mock("WAIVER-036")
    def read_stereo_frames(self, timeout_ms: int = 10) -> _Frames:
        _ = timeout_ms
        if self._idx < len(self._batches):
            out = self._batches[self._idx]
            self._idx += 1
            return out
        time.sleep(0.002)
        return [] if self._repeat_empty else [(0.2, -0.2)] * 64

    def close(self) -> None:
        self.close_count += 1


class _ScriptUsbRender:
    """Scripted UsbRenderSink with configurable sample rate & fault injection."""

    def __init__(
        self,
        *,
        sample_rate: int = 48_000,
        name_exc: Exception | None = None,
        open_exc: Exception | None = None,
    ) -> None:
        self.render_format = wc.WasapiRenderFormat(4, sample_rate, 32, "float32")
        self._name_exc, self._open_exc = name_exc, open_exc
        self.open_count = self.close_count = self.frames_written = 0

    @property
    def endpoint_name(self) -> str:
        if self._name_exc is not None:
            raise self._name_exc
        return "DualSense Wireless Controller"

    def open(self) -> wc.WasapiRenderFormat:
        self.open_count += 1
        if self._open_exc is not None:
            raise self._open_exc
        return self.render_format

    def write_frames(
        self, stereo_frames: _Frames, vcm_frames: _Frames, *, speaker_gain: float = 0.0
    ) -> int:
        _ = speaker_gain
        n = min(len(stereo_frames), len(vcm_frames))
        self.frames_written += n
        return n

    def close(self) -> None:
        self.close_count += 1


class _ScriptBtSink:
    """Thread-safe BtHapticsSink recorder."""

    def __init__(self, on_send: Callable[[bytes], None] | None = None) -> None:
        self.primes = 0
        self.payloads: list[bytes] = []
        self._on_send = on_send
        self._lock = threading.Lock()

    def prime_bt_audio(self) -> bytes:
        with self._lock:
            self.primes += 1
        return b"\x32"

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        with self._lock:
            self.payloads.append(tlv_64b)
        if self._on_send is not None:
            self._on_send(tlv_64b)
        return tlv_64b


def _build_capture_com(
    tracker: list[_MemComObj], pkt_seq: Callable[[], int], get_buf_fn: Any
) -> tuple[_MemComObj, _MemComObj, list[int]]:
    rel_frames: list[int] = []

    def _get_next(_s: int, p_len: Any) -> int:
        ctypes.cast(p_len, _P(_UINT)).contents.value = int(pkt_seq())
        return 0

    def _rel_buf(_s: int, n_f: int) -> int:
        rel_frames.append(int(n_f))
        return 0

    cap_o = _MemComObj(
        tracker,
        {
            3: (_WFN(_LONG, _VOIDP, _P(_VOIDP), _P(_UINT), _P(_DWORD), _VOIDP, _VOIDP), get_buf_fn),
            4: (_WFN(_LONG, _VOIDP, _UINT), _rel_buf),
            5: (_WFN(_LONG, _VOIDP, _P(_UINT)), _get_next),
        },
    )
    cli_o = _MemComObj(
        tracker,
        {
            10: (_WFN(_LONG, _VOIDP), lambda _s: 0),
            11: (_WFN(_LONG, _VOIDP), lambda _s: 0),
            14: (
                _WFN(_LONG, _VOIDP, _P(wc.ComGuid), _P(_VOIDP)),
                lambda _s, _i, p: _set_ptr(p, cap_o.ptr),
            ),
        },
    )
    return cli_o, cap_o, rel_frames


def _check_t2_cfg_and_standard() -> None:
    bad: list[dict[str, Any]] = [
        {"sample_rate": 400, "crossover_hz": 199.9999},
        {"sample_rate": 1000, "crossover_hz": 499.9999},
        {"sample_rate": 48000.5},
        {"sample_rate": True},
        {"haptics_gain": True},
        {"crossover_hz": True},
        {"speaker_passthrough_gain": 10**400},
        {"rumble_vcm_gain": True},
        {"audio_to_haptics_enabled": "no"},
        {"rumble_to_vcm_enabled": 1},
    ]
    for kw in bad:
        with pytest.raises(ValueError):
            HapticsConfig(**kw)
    with pytest.raises(ValueError):
        RumbleToVcmSynthesizer(48000.5)  # type: ignore[arg-type]
    tox = [(float("nan"), float("inf")), (float("-inf"), 1e-320), (0.6, -0.4), (-0.9, 0.8)] * 16
    p1 = AudioToHapticsProcessor(HapticsConfig(haptics_mode="standard"))
    p2 = AudioToHapticsProcessor(
        HapticsConfig(haptics_mode="standard", center_duck_strength=1.0, transient_boost=2.0)
    )
    assert p1.process_to_vcm_stereo(tox, rumble_left=90, rumble_right=40) == (
        p2.process_to_vcm_stereo(tox, rumble_left=90, rumble_right=40)
    )


@pytest.mark.unit
def test_r2_t2_impulse_step_phase_chunk_continuity_symmetry_and_config_singularity() -> None:
    """Catches P1-2 singularity, P2-1 strict cfg, P2-5 subnormals, T2 invariants & <2ms latency."""
    _check_t2_cfg_and_standard()
    rng = random.Random(202604)  # noqa: S311
    sig = [(rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0)) for _ in range(1024)]
    cfg = HapticsConfig(
        haptics_mode="transient_center_duck", center_duck_strength=0.65, transient_boost=0.8
    )
    mono = AudioToHapticsProcessor(cfg).process_to_vcm_stereo(sig)
    cp, chunked, pos = AudioToHapticsProcessor(cfg), [], 0
    for sz in (1, 7, 13, 127, 480, 396):
        chunked.extend(cp.process_to_vcm_stereo(sig[pos : pos + sz]))
        pos += sz
    assert chunked == mono
    out_p = AudioToHapticsProcessor(cfg).process_to_vcm_stereo(sig[:200])
    assert AudioToHapticsProcessor(cfg).process_to_vcm_stereo([(-a, -b) for a, b in sig[:200]]) == [
        (-a, -b) for a, b in out_p
    ]
    assert AudioToHapticsProcessor(cfg).process_to_vcm_stereo([(b, a) for a, b in sig[:200]]) == [
        (b, a) for a, b in out_p
    ]
    imp = AudioToHapticsProcessor(cfg).process_to_vcm_stereo([(1.0, -1.0)] + [(0.0, 0.0)] * 4799)
    assert imp[-1] == (0.0, 0.0) and not any(_is_sub(a) or _is_sub(b) for a, b in imp)
    for m in ("standard", "transient_center_duck"):
        assert (
            AudioToHapticsProcessor(HapticsConfig(haptics_mode=m)).process_to_vcm_stereo(
                [(1e-320, -1e-320)] * 32
            )
            == [(0.0, 0.0)] * 32
        )
    st_step = [(0.3, -0.3)] * 4800
    st_out = AudioToHapticsProcessor(cfg).process_to_vcm_stereo(st_step)
    assert _rms([a for a, _ in st_out[240:960]]) > _rms([a for a, _ in st_out[-480:]]) * 1.2
    mono_st = [(0.3, 0.3)] * 960
    c_duck = HapticsConfig(haptics_mode="transient_center_duck", center_duck_strength=1.0)
    assert all(
        f == (0.0, 0.0) for f in AudioToHapticsProcessor(c_duck).process_to_vcm_stereo(mono_st)
    )
    side_80 = [
        (
            0.3 * math.sin(2.0 * math.pi * 80.0 * i / 48_000),
            -0.3 * math.sin(2.0 * math.pi * 80.0 * i / 48_000),
        )
        for i in range(4800)
    ]
    std_80 = AudioToHapticsProcessor(HapticsConfig(haptics_mode="standard")).process_to_vcm_stereo(
        side_80
    )
    t2_80 = AudioToHapticsProcessor(
        HapticsConfig(haptics_mode="transient_center_duck", transient_boost=0.0)
    ).process_to_vcm_stereo(side_80)
    p_std = _gphase([a for a, _ in std_80[1200:]], 80.0, 48_000)
    p_t2 = _gphase([a for a, _ in t2_80[1200:]], 80.0, 48_000)
    assert _ang_diff(p_std, p_t2) < 1e-9
    bp, bf, ta, tr = AudioToHapticsProcessor(cfg), side_80[:480], [], []
    for _ in range(40):
        t0 = time.perf_counter()
        bp.process_to_vcm_stereo(bf)
        ta.append((time.perf_counter() - t0) * 1000.0)
        t0 = time.perf_counter()
        bp.process_to_vcm_stereo(bf, rumble_left=180, rumble_right=120)
        tr.append((time.perf_counter() - t0) * 1000.0)
    lim = 2.0 if sys.gettrace() is None else 25.0
    assert statistics.median(ta) < lim and statistics.median(tr) < lim


@pytest.mark.unit
def test_r2_mic_dsp_lookahead_hold_short_transient_click_freedom_and_bypass_parity() -> None:
    """Catches P1-5 lookahead hold chop, P2-1 config types, P2-3 empty bypass, P2-5 subnormals."""
    bad_mic_cfgs: tuple[dict[str, Any], ...] = (
        {"sample_rate": 48000.5},
        {"hop_ms": True},
        {"enabled": "no"},
        {"boost_db": 10**400},
    )
    for kw in bad_mic_cfgs:
        with pytest.raises(ValueError):
            MicDspConfig(**kw)
    with pytest.raises(ValueError):
        BiquadFilter.butterworth_lowpass(100.0, 48000.5)  # type: ignore[arg-type]
    cfg = MicDspConfig(lookahead_ms=30.0, release_ms=10.0)
    ref_cfg = MicDspConfig(
        lookahead_ms=30.0, release_ms=10.0, open_threshold_db=-120.0, close_threshold_db=-125.0
    )
    for n in (240, 480):
        burst = [0.5 * math.sin(2.0 * math.pi * 1000.0 * i / 48_000) for i in range(n)] + [
            0.0
        ] * 4800
        got, _ = ClickProofMicDsp(cfg).process(burst)
        ref, _ = ClickProofMicDsp(ref_cfg).process(burst)
        assert _rms(got[1440 : 1440 + n]) >= 0.85 * _rms(ref[1440 : 1440 + n])
    speech = [0.4 * math.sin(2.0 * math.pi * 1000.0 * i / 48_000) for i in range(2400)] + [
        0.0
    ] * 4800
    gt, _ = ClickProofMicDsp(cfg).process(speech)
    rt, _ = ClickProofMicDsp(ref_cfg).process(speech)
    assert 20.0 * math.log10(max(_rms(gt[3120:3840]), 1e-12) / _rms(rt[3120:3840])) > -1.0
    g0 = ClickProofMicDsp(MicDspConfig(lookahead_ms=0.0, release_ms=10.0))
    assert g0.process([0.4 * math.sin(2.0 * math.pi * 500.0 * i / 48_000) for i in range(960)])[
        1
    ].gate_open
    assert not g0.process([0.0] * 960)[1].gate_open
    s200 = (
        [0.0] * 480
        + [0.3 * math.sin(2.0 * math.pi * 200.0 * i / 48_000) for i in range(2400)]
        + [0.0] * 3600
    )
    mono_out, _ = ClickProofMicDsp(MicDspConfig()).process(s200)
    sd, sout = ClickProofMicDsp(MicDspConfig()), []
    for sample in s200:
        sout.extend(sd.process([sample])[0])
    assert sout == pytest.approx(mono_out, abs=1e-12)
    assert max(abs(mono_out[i] - mono_out[i - 1]) for i in range(1, len(mono_out))) < 0.15
    assert ClickProofMicDsp(MicDspConfig(enabled=False)).process([]) == (
        [],
        MicDspTelemetry(-120.0, -120.0, 0.0, True, 0.0),
    )
    assert BiquadFilter.butterworth_highpass(100.0, 48_000).process_sample(1e-320) == 0.0
    assert ClickProofMicDsp().process([1e-320] * 32)[0] == [0.0] * 32


@pytest.mark.unit
def test_r2_resampler_16_to_15_cross_chunk_continuity_phase_drift_and_odd_tiny_buffers() -> None:
    """Catches P2-1 float-rate TypeError, phase drift, and toxic carryover boundaries."""
    for a, b in ((48000.0, 44100), (48000, 44100.5), (48000.0, 48000.0)):
        with pytest.raises(ValueError):
            StereoLinearResampler(a, b)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            resample_stereo_linear([(0.1, -0.1)], a, b)  # type: ignore[arg-type]
    sig = [
        (
            0.7 * math.sin(2.0 * math.pi * 137.0 * i / 48_000),
            0.6 * math.sin(2.0 * math.pi * 211.0 * i / 48_000),
        )
        for i in range(20 * 512)
    ]
    res, st_out, b16 = StereoLinearResampler(512, 480), [], []
    for blk in range(20):
        part = sig[blk * 512 : (blk + 1) * 512]
        st_out.extend(res.process(part))
        b16.extend(resample_16_to_15(part))
    st_out.extend(res.flush())
    mono = resample_stereo_linear(sig, 512, 480)
    assert len(st_out) == len(b16) == len(mono) == 9600
    assert _max_frame_diff(st_out, mono) < 1e-12 and _max_frame_diff(st_out, b16) < 1e-12
    assert (
        _ang_diff(
            _gphase([x[0] for x in st_out], 137.0, 45_000),
            _gphase([x[0] for x in mono], 137.0, 45_000),
        )
        < 1e-4
    )
    tox = [
        (float("nan"), float("inf")),
        (float("-inf"), 1e308),
        (-1e308, 1e-320),
        (0.5, -0.5),
    ] * 256
    pat = (0, 1, 0, 2, 3, 1, 5, 7, 11, 13, 0, 17)
    for sr, dr in (
        (512, 480),
        (48_000, 44_100),
        (44_100, 48_000),
        (96_000, 44_100),
        (48_000, 3_000),
    ):
        r, out, idx, pi = StereoLinearResampler(sr, dr), [], 0, 0
        while idx < len(tox):
            sz = pat[pi % len(pat)]
            out.extend(r.process(tox[idx : idx + sz]))
            idx, pi = idx + sz, pi + 1
        out.extend(r.flush())
        assert r.flush() == [] and _max_frame_diff(out, resample_stereo_linear(tox, sr, dr)) < 1e-12
        assert all(
            math.isfinite(x) and math.isfinite(y) and -1.0 <= x <= 1.0 and -1.0 <= y <= 1.0
            for x, y in out
        )
        r.reset()
        assert r.process([(0.25, -0.25), (0.25, -0.25)]) or r.flush()


def _check_wav_fuzz_and_validation() -> None:
    rng = random.Random(9911)  # noqa: S311
    base = bytearray(_make_wav(ch=2, bits=16, data=b"\x10\x20\x30\x40"))
    for _ in range(200):
        mut = bytearray(base)
        for _ in range(rng.randint(1, 5)):
            mut[rng.randrange(len(mut))] = rng.randrange(256)
        try:
            res = pb.decode_base64_audio(base64.b64encode(bytes(mut)).decode("ascii"))
            assert all(
                math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 and -1.0 <= b <= 1.0
                for a, b in res.stereo_frames
            )
        except ValueError:
            pass
    t0 = time.perf_counter()
    with pytest.raises(ValueError, match="safety limit"):
        pb.decode_base64_audio(" " * 2_000_000, max_bytes=128)
    assert (time.perf_counter() - t0) < 0.1
    bad_calls: tuple[Callable[[], Any], ...] = (
        lambda: pb.decode_base64_audio(b"AAAA"),  # type: ignore[arg-type]
        lambda: pb.decode_base64_audio("AAAA", max_bytes=128.0),  # type: ignore[arg-type]
        lambda: pb.decode_base64_audio("AAAA", default_sample_rate=48000.5),  # type: ignore[arg-type]
        lambda: pb.decode_base64_audio("AAAA", default_sample_rate=500),
        lambda: pb.decode_base64_audio("AAAA", default_sample_rate=10_000_000),
        lambda: pb.build_wave_format_extensible_4ch(48000.5),  # type: ignore[arg-type]
    )
    for fn in bad_calls:
        with pytest.raises(ValueError):
            fn()


@pytest.mark.unit
def test_r2_wav_multichannel_unit_bound_malformed_riff_fuzz_and_whitespace_bomb() -> None:
    """Catches P1-4 multichannel downmix overshoot and P2-1/P2-4 whitespace bomb & strict checks."""
    for ch in range(3, 33):
        for raw in (
            _make_wav(ch=ch, bits=16, data=struct.pack(f"<{ch}h", *([-32768] * ch))),
            _make_wav(fmt_tag=3, ch=ch, bits=32, data=struct.pack(f"<{ch}f", *([1.0] * ch))),
        ):
            fs = pb.decode_base64_audio(base64.b64encode(raw).decode("ascii")).stereo_frames
            assert all(-1.0 <= a <= 1.0 and -1.0 <= b <= 1.0 for a, b in fs)
    for mask, ch in ((0x000D, 3), (0x000F, 4), (0x003F, 6), (0x063F, 8), (0xFFFF_FFFF, 32)):
        w = _make_wav(
            fmt_tag=0xFFFE,
            ch=ch,
            bits=16,
            data=struct.pack(f"<{ch}h", *([-32768] * ch)),
            extra=_ext_extra(16, mask),
        )
        fs = pb.decode_base64_audio(base64.b64encode(w).decode("ascii")).stereo_frames
        assert all(-1.0 <= a <= 1.0 and -1.0 <= b <= 1.0 for a, b in fs)
    assert (
        len(
            pb.decode_base64_audio(
                base64.b64encode(_make_wav(data_first=True)).decode("ascii")
            ).stereo_frames
        )
        == 1
    )
    for bad_w in (
        _make_wav(data_first=True)[:-10],
        _make_wav(pre=b"JUNK\xff\xff\xff\xff"),
        b"RIFF\x24\x00\x00\x00WAVEJUNK\x03\x00\x00\x00abc",
    ):
        with pytest.raises(ValueError):
            pb.decode_base64_audio(base64.b64encode(bad_w).decode("ascii"))
    odd_ok = _make_wav(pre=b"JUNK" + struct.pack("<I", 3) + b"abc\x00")
    assert len(pb.decode_base64_audio(base64.b64encode(odd_ok).decode("ascii")).stereo_frames) == 1
    w20 = _make_wav(
        fmt_tag=0xFFFE, ch=1, bits=24, data=b"\x0f\x00\x40", extra=_ext_extra(20, 0x0004)
    )
    assert pb.decode_base64_audio(base64.b64encode(w20).decode("ascii")).stereo_frames[0][
        0
    ] == pytest.approx(0.5, abs=1e-12)
    w4 = _make_wav(fmt_tag=0xFFFE, ch=1, bits=8, data=bytes([0x8F]), extra=_ext_extra(4, 0x0004))
    assert pb.decode_base64_audio(base64.b64encode(w4).decode("ascii")).stereo_frames[0][0] == 0.0
    tox_f = struct.pack(
        "<8f", float("nan"), float("inf"), float("-inf"), 3.4e38, -3.4e38, 1e-40, -0.0, 0.5
    )
    tf = pb.decode_base64_audio(
        base64.b64encode(_make_wav(fmt_tag=3, ch=2, bits=32, data=tox_f)).decode("ascii")
    ).stereo_frames
    assert all(
        math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 and -1.0 <= b <= 1.0
        for a, b in tf
    )
    _check_wav_fuzz_and_validation()


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_r2_channel_test_5s_cap_resampling_speaker_gain_validation_and_bt_pacing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches P2-2 bad speaker_gain before factory & Smell-2 wasted synth on blocked runs."""
    for s_sr, d_sr, exp_n in ((44_100, 48_000, 240_000), (48_000, 96_000, 480_000)):
        sink = _ScriptUsbRender(sample_rate=d_sr)
        frames = [(0.2, -0.2)] * (8 * s_sr)
        wrote, _ = ct.play_usb_4ch_burst(
            frames,
            frames,
            source_sample_rate=s_sr,
            usb_render_factory=_const(sink),
            drain_tail=False,
        )
        assert wrote == exp_n and sink.close_count == 1
    bt_cap = _ScriptBtSink()
    assert ct.play_bt_0x32_burst([(0.3, -0.3)] * 384_000, bt_cap, bt_pace=False) == 469
    assert all(len(p) == 64 for p in bt_cap.payloads)
    f_calls = [0]

    def _boom() -> _ScriptUsbRender:
        f_calls[0] += 1
        return _ScriptUsbRender()

    bad_gains: tuple[Any, ...] = (float("nan"), True, -0.1, 1.5, "loud", 10**400)
    for bad_g in bad_gains:
        with pytest.raises(ValueError):
            ct.play_usb_4ch_burst(
                [(0.1, 0.1)], [(0.1, 0.1)], speaker_gain=bad_g, usb_render_factory=_boom
            )
    assert f_calls[0] == 0
    vclock, tx_t = [0.0], []
    monkeypatch.setattr(time, "perf_counter", lambda: vclock[0])
    def _vsleep(d: float, cancel: threading.Event | None) -> bool:
        if cancel is not None and cancel.is_set():
            return True
        vclock[0] += max(0.0, d) + 0.0015
        return False

    monkeypatch.setattr(ct, "_sleep_interruptible", _vsleep)
    ps = _ScriptBtSink(on_send=lambda _b: tx_t.append(vclock[0]))
    assert ct.play_bt_0x32_burst([(0.2, -0.2)] * (512 * 10), ps, bt_pace=True) == 10
    assert max(abs(t - i * ls.BT_HAPTICS_CADENCE_S) for i, t in enumerate(tx_t)) < 0.003
    cancel = threading.Event()
    assert (
        ct.play_bt_0x32_burst(
            [(0.2, -0.2)] * 2560,
            _ScriptBtSink(on_send=lambda _b: cancel.set()),
            cancel_event=cancel,
        )
        == 1
    )
    gen_n, real_gen = [0], ct.generate_channel_test_frames

    def _spy_gen(*a: Any, **k: Any) -> tuple[_Frames, _Frames]:
        gen_n[0] += 1
        return real_gen(*a, **k)

    monkeypatch.setattr(ct, "generate_channel_test_frames", _spy_gen)
    blocked_cases: tuple[dict[str, Any], ...] = (
        {"target": "vcm_left", "connection_mode": "usb", "connected": True, "yield_active": True},
        {"target": "vcm_left", "connection_mode": "usb", "connected": False},
        {"target": "usb_speaker_left", "connection_mode": "bluetooth", "connected": True},
        {"target": "vcm_left", "connection_mode": "mock", "connected": True},
        {"target": "vcm_left", "connection_mode": "bluetooth", "connected": True, "bt_sink": None},
    )
    for kw in blocked_cases:
        assert ct.run_channel_test_burst(**kw)["played"] is False
    assert gen_n[0] == 0
    with pytest.raises(ValueError):
        ct.run_channel_test_burst("bad_target", connection_mode="mock", connected=False)  # type: ignore[arg-type]


def _verify_fail_out_ptrs(tracker: list[_MemComObj], ole: _FakeOle32) -> None:
    leaked_enum = _MemComObj(tracker, {})
    ole.enum_factory, ole.cocreate_hr = (lambda: leaked_enum.ptr), _E_FAIL
    with pytest.raises(OSError):
        wc._create_device_enumerator(ole)
    assert leaked_enum.refcount == 0
    l_cli, l_st = _MemComObj(tracker, {}), _MemComObj(tracker, {})
    dev_f = _MemComObj(
        tracker,
        {
            3: (
                _WFN(_LONG, _VOIDP, _P(wc.ComGuid), _DWORD, _VOIDP, _P(_VOIDP)),
                lambda _s, _i, _c, _p, op: _set_ptr(op, l_cli.ptr, _E_FAIL),
            ),
            4: (
                _WFN(_LONG, _VOIDP, _DWORD, _P(_VOIDP)),
                lambda _s, _m, op: _set_ptr(op, l_st.ptr, _E_FAIL),
            ),
            5: (
                _WFN(_LONG, _VOIDP, _P(_VOIDP)),
                lambda _s, op: _set_ptr(
                    op, ole.alloc_struct(ctypes.create_unicode_buffer("x")), _E_FAIL
                ),
            ),
        },
    )
    with pytest.raises(OSError):
        wc._activate_audio_client(dev_f.ptr)
    assert wc._describe_imm_device(ole, dev_f.ptr).endpoint_id == ""
    wc.com_release(dev_f.ptr)
    l_svc = _MemComObj(tracker, {})
    cli_f = _MemComObj(
        tracker,
        {
            8: (
                _WFN(_LONG, _VOIDP, _P(_VOIDP)),
                lambda _s, op: _set_ptr(op, ole.alloc_struct(wc.WaveFormatEx()), _E_OOM_U),
            ),
            14: (
                _WFN(_LONG, _VOIDP, _P(wc.ComGuid), _P(_VOIDP)),
                lambda _s, _i, op: _set_ptr(op, l_svc.ptr, _E_OOM_U),
            ),
        },
    )
    with pytest.raises(OSError):
        wc._get_audio_service(cli_f.ptr, wc.IID_IAUDIO_RENDER_CLIENT)
    with pytest.raises(OSError):
        wct._extract_mix_format(cli_f.ptr, ole)
    wc.com_release(cli_f.ptr)
    assert not ole.live_mem and all(o.refcount == 0 for o in tracker)


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_r2_wasapi_com_coinit_fatal_unsigned_hr_and_close_exception_leak_oracle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches P1-2 close() COM/handle/CoUninit leaks, P1-3 unchecked CoInit, P2-3 fail out-ptrs."""
    monkeypatch.setattr(sys, "platform", "win32")
    for bad_hr in (_E_OOM_S, _E_OOM_U):
        ole = _FakeOle32(coinit_hr=bad_hr)
        monkeypatch.setattr(wc, "_load_ole32", lambda o=ole: o)
        monkeypatch.setattr(wct, "_load_ole32", lambda o=ole: o)
        monkeypatch.setattr(wct, "_bind_kernel32_events", _FakeK32)
        for fn in (
            wc.enumerate_wasapi_render_endpoints,
            wct.Win32WasapiLoopbackCapture().open,
            wct.Win32WasapiDualSenseRender().open,
        ):
            with pytest.raises(OSError, match="CoInitializeEx failed: 0x8007000E"):
                fn()
        assert ole.cocreate_calls == 0 and ole.couninit_calls == 0
    tracker: list[_MemComObj] = []
    for exc_cls in (RuntimeError, ValueError):
        ole_c, k32_c = _FakeOle32(), _FakeK32()
        cli_c, cap_c, _ = _build_capture_com(tracker, lambda: 0, lambda *_a: 0)
        cap = wct.Win32WasapiLoopbackCapture()
        cap._ole32, cap._k32, cap._co_init = ole_c, k32_c, True
        cap._client, cap._capture, cap._event = cli_c.ptr, cap_c.ptr, k32_c.CreateEventW()

        def _vt_fault(p: int, s: int, r: Any, *a: Any, e: type[Exception] = exc_cls) -> Any:
            if s == 11:

                def _stop(_ptr: int) -> int:
                    raise e("stop")

                return _stop
            return wc._vtable_func(p, s, r, *a)

        monkeypatch.setattr(wct, "_vtable_func", _vt_fault)
        if exc_cls is RuntimeError:
            with pytest.raises(RuntimeError):
                cap.close()
        else:
            cap.close()
        assert cli_c.refcount == 0 and cap_c.refcount == 0 and not k32_c.open_handles
        assert ole_c.couninit_calls == 1 and cap._client is None and cap._capture is None
    ole_r = _FakeOle32(uninit_exc=OSError("uninit boom"))
    cli_r, ren_r = (
        _MemComObj(tracker, {11: (_WFN(_LONG, _VOIDP), lambda _s: 0)}),
        _MemComObj(tracker, {}),
    )
    ren = wct.Win32WasapiDualSenseRender()
    ren._ole32, ren._co_init, ren._client, ren._render = ole_r, True, cli_r.ptr, ren_r.ptr
    monkeypatch.setattr(wct, "_vtable_func", wc._vtable_func)
    with pytest.raises(OSError, match="uninit boom"):
        ren.close()
    ren.close()
    assert ole_r.couninit_calls == 1 and cli_r.refcount == 0 and ren_r.refcount == 0
    _verify_fail_out_ptrs(tracker, _FakeOle32())


def _check_resurrection_and_reentrant(tracker: list[_MemComObj]) -> None:
    for _ in range(15):
        h = pl.ComActivationCompletionHandler()
        ptr = h.com_ptr
        out_p = _VOIDP(0)

        def _race(p: int = ptr, op: ctypes.c_void_p = out_p) -> None:
            for _ in range(10):
                rc = pl._thunk_addref(p)
                if rc > 0:
                    pl._thunk_release(p)
                if pl._thunk_qi(p, ctypes.addressof(pl.IID_IUNKNOWN), ctypes.addressof(op)) == 0:
                    pl._thunk_release(p)

        ts = [threading.Thread(target=_race) for _ in range(3)]
        for t in ts:
            t.start()
        h.release()
        for t in ts:
            t.join(timeout=2.0)
        assert h.refcount == 0 and h._add_ref() == 0 and ptr not in pl._PINNED_HANDLERS
    u1, u2 = _MemComObj(tracker, {}), _MemComObj(tracker, {})
    h_re = pl.ComActivationCompletionHandler()

    def _op2_res(_s: int, hp: Any, up: Any) -> int:
        ctypes.cast(hp, _P(_LONG)).contents.value = 0
        return _set_ptr(up, u2.ptr, 0)

    op2 = _MemComObj(tracker, {3: (_WFN(_LONG, _VOIDP, _P(_LONG), _P(_VOIDP)), _op2_res)})

    def _op1_res(_s: int, hp: Any, up: Any) -> int:
        h_re._activate_completed(op2.ptr)
        ctypes.cast(hp, _P(_LONG)).contents.value = 0
        return _set_ptr(up, u1.ptr, 0)

    op1 = _MemComObj(tracker, {3: (_WFN(_LONG, _VOIDP, _P(_LONG), _P(_VOIDP)), _op1_res)})
    assert h_re._activate_completed(op1.ptr) == 0
    ok_re, hr_re, win_u = h_re.take_result()
    assert ok_re and hr_re == 0 and win_u == u2.ptr and u1.refcount == 0
    wc.com_release(win_u)
    assert h_re.release() == 0
    wc.com_release(op1.ptr)
    wc.com_release(op2.ptr)


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_r2_process_loopback_build_boundary_baseexception_c_abi_and_resurrection_race(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches P0-1 BaseException WINFUNCTYPE UB, P1-4 resurrection race, & Win10 fail-closed."""

    def _never() -> Any:
        raise AssertionError("DLL loader must not run on unsupported build")

    for plat in ("win32", "linux"):
        for bld in (0, 19044, 19045, 20347, 20348, 22000, 22631, 26100):
            exp = (plat == "win32") and (bld >= 20348)
            assert pl.is_process_loopback_supported(bld, platform=plat) is exp
            if not exp:
                cap = pl.Win32ProcessLoopbackCapture(
                    1234,
                    os_build=bld,
                    _platform=plat,
                    _ole32_loader=_never,
                    _k32_loader=_never,
                    _mmdevapi_loader=_never,
                )
                with pytest.raises(pl.ProcessLoopbackUnsupportedError):
                    cap.open()
    h = pl.ComActivationCompletionHandler()
    vt = ctypes.cast(h.com_ptr, _P(_VOIDP)).contents.value
    assert vt
    fn_qi = _WFN(_LONG, _VOIDP, _VOIDP, _VOIDP)(ctypes.cast(vt, _P(_VOIDP))[0])
    fn_add = _WFN(_ULONG, _VOIDP)(ctypes.cast(vt, _P(_VOIDP))[1])
    fn_rel = _WFN(_ULONG, _VOIDP)(ctypes.cast(vt, _P(_VOIDP))[2])
    fn_cmp = _WFN(_LONG, _VOIDP, _VOIDP)(ctypes.cast(vt, _P(_VOIDP))[3])
    out_pp = _VOIDP(0xDEAD)
    with monkeypatch.context() as mp:
        mp.setattr(pl, "_lookup_handler", lambda _p: (_ for _ in ()).throw(KeyboardInterrupt()))
        assert (
            int(fn_qi(h.com_ptr, ctypes.addressof(pl.IID_IUNKNOWN), ctypes.byref(out_pp)))
            == _E_FAIL
        )
        assert (
            out_pp.value in (0, None)
            and int(fn_add(h.com_ptr)) == 0
            and int(fn_rel(h.com_ptr)) == 0
        )
        assert int(fn_cmp(h.com_ptr, 0)) == _E_FAIL

    class _BoomIids:
        def __contains__(self, _item: object) -> bool:
            raise KeyboardInterrupt("iid lookup abort")

    out_pp.value = 0xBEEF
    with monkeypatch.context() as mp:
        mp.setattr(pl, "_SUPPORTED_HANDLER_IIDS", _BoomIids())
        assert (
            int(fn_qi(h.com_ptr, ctypes.addressof(pl.IID_IUNKNOWN), ctypes.byref(out_pp)))
            == _E_FAIL
        )
        assert out_pp.value in (0, None)
    assert h.release() == 0
    gc.collect()
    assert h._add_ref() == 0 and pl._thunk_addref(h.com_ptr) == 0
    assert (
        pl._thunk_qi(h.com_ptr, ctypes.addressof(pl.IID_IUNKNOWN), ctypes.addressof(out_pp))
        == _E_FAIL
    )
    tracker: list[_MemComObj] = []
    unk_ki = _MemComObj(tracker, {})

    def _ki_resolver(_p: int, slot: int, *_a: Any) -> Any:
        if slot == 3:

            def _get_res(_op: int, hr_p: Any, unk_pp: Any) -> int:
                ctypes.cast(hr_p, _P(_LONG)).contents.value = 0
                _set_ptr(unk_pp, unk_ki.ptr)
                raise KeyboardInterrupt("async abort")

            return _get_res
        return wc._vtable_func(_p, slot, *_a)

    h_ki = pl.ComActivationCompletionHandler(_vtable_resolver=_ki_resolver)
    assert int(fn_cmp(h_ki.com_ptr, 0x1234)) == _E_FAIL
    assert (
        h_ki.event.is_set() and unk_ki.refcount == 0 and h_ki.take_result() == (True, _E_FAIL, None)
    )
    assert h_ki.release() == 0
    _check_resurrection_and_reentrant(tracker)
    assert all(o.refcount == 0 for o in tracker)


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_r2_ctypes_abi_struct_layout_and_render_mix_format_memmove_bounds_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches P0-2 nBlockAlign heap overrun & unbounded channels/sample_rate + 11 struct ABIs."""
    psz = ctypes.sizeof(_VOIDP)
    specs: tuple[tuple[type[ctypes.Structure], int, int, dict[str, int]], ...] = (
        (wc.ComGuid, 16, 4, {"Data1": 0, "Data2": 4, "Data3": 6, "Data4": 8}),
        (wc.PropertyKey, 20, 4, {"fmtid": 0, "pid": 16}),
        (wc.PropVariant, 8 + 2 * psz, psz, {"vt": 0, "pwszVal": 8, "_pad": 8 + psz}),
        (
            wc.WaveFormatEx,
            18,
            1,
            {
                "wFormatTag": 0,
                "nChannels": 2,
                "nSamplesPerSec": 4,
                "nBlockAlign": 12,
                "wBitsPerSample": 14,
                "cbSize": 16,
            },
        ),
        (
            wc.WaveFormatExtensible,
            40,
            1,
            {"Format": 0, "wValidBitsPerSample": 18, "dwChannelMask": 20, "SubFormat": 24},
        ),
        (
            pl.AudioClientProcessLoopbackParams,
            8,
            4,
            {"TargetProcessId": 0, "ProcessLoopbackMode": 4},
        ),
        (pl.AudioClientActivationParams, 12, 4, {"ActivationType": 0, "ProcessLoopbackParams": 4}),
        (pl.BlobPropVariant, 8 + 2 * psz, psz, {"vt": 0, "cbSize": 8, "pBlobData": 8 + psz}),
        (
            pl.ProcessEntry32W,
            568 if psz == 8 else 556,
            psz,
            {"dwSize": 0, "th32ProcessID": 8, "szExeFile": 44 if psz == 8 else 36},
        ),
        (
            pb._WaveOutCapsW,
            84,
            4,
            {"wMid": 0, "szPname": 8, "dwFormats": 72, "wChannels": 76, "dwSupport": 80},
        ),
        (pb._WaveInCapsW, 80, 4, {"wMid": 0, "szPname": 8, "dwFormats": 72, "wChannels": 76}),
    )
    for cls, sz, align, offs in specs:
        assert ctypes.sizeof(cls) == sz and ctypes.alignment(cls) == align
        for fld, off in offs.items():
            assert getattr(cls, fld).offset == off
    for bad_wfx in (
        wc.WaveFormatEx(wc.WAVE_FORMAT_IEEE_FLOAT, 4, 48_000, 0, 2, 32, 0),
        wc.WaveFormatEx(wc.WAVE_FORMAT_IEEE_FLOAT, 4, 48_000, 0, 20, 32, 0),
        wc.WaveFormatEx(wc.WAVE_FORMAT_PCM, 4, 48_000, 0, 16, 16, 0),
        wc.WaveFormatEx(wc.WAVE_FORMAT_IEEE_FLOAT, 33, 48_000, 0, 132, 32, 0),
        wc.WaveFormatEx(wc.WAVE_FORMAT_IEEE_FLOAT, 4, 10_000_000, 0, 16, 32, 0),
        wc.WaveFormatEx(wc.WAVE_FORMAT_IEEE_FLOAT, 4, 4_000, 0, 16, 32, 0),
    ):
        with pytest.raises(ValueError):
            wc.inspect_render_mix_format(bad_wfx)
    tracker: list[_MemComObj] = []
    ole, bad_hdr = _FakeOle32(), wc.WaveFormatEx(wc.WAVE_FORMAT_IEEE_FLOAT, 4, 48_000, 0, 2, 32, 0)
    cli = _MemComObj(
        tracker,
        {
            8: (
                _WFN(_LONG, _VOIDP, _P(_VOIDP)),
                lambda _s, op: _set_ptr(op, ole.alloc_struct(bad_hdr)),
            )
        },
    )
    dev = _MemComObj(
        tracker,
        {
            3: (
                _WFN(_LONG, _VOIDP, _P(wc.ComGuid), _DWORD, _VOIDP, _P(_VOIDP)),
                lambda _s, _i, _c, _p, op: _set_ptr(op, cli.ptr),
            )
        },
    )
    enum = _MemComObj(
        tracker,
        {
            5: (
                _WFN(_LONG, _VOIDP, wintypes.LPCWSTR, _P(_VOIDP)),
                lambda _s, _id, op: _set_ptr(op, dev.ptr),
            )
        },
    )
    ole.enum_factory = lambda: enum.ptr
    monkeypatch.setattr(wct, "_load_ole32", lambda: ole)
    monkeypatch.setattr(
        wct,
        "enumerate_wasapi_render_endpoints",
        lambda: [wc.WasapiEndpointDescriptor("ep1", "DS", "vid_054c&pid_0ce6", True)],
    )
    with pytest.raises(ValueError, match="nBlockAlign"):
        wct.Win32WasapiDualSenseRender().open()
    assert not ole.live_mem and all(o.refcount == 0 for o in tracker)
    w, huge_s = ls.LiveAudioHapticsWorker(), _ScriptUsbRender(sample_rate=10_000_000)
    assert w._write_usb_render(huge_s, [(0.2, -0.2)] * 64, [(0.2, -0.2)] * 64, 0.0) == 64


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_r2_wasapi_capture_zero_frame_s_ok_spin_and_corrupt_packet_size_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches P1-5 infinite 0-frame S_OK spin, unbounded drain, and corrupt frames.value OOM."""
    raw_480 = ctypes.create_string_buffer(struct.pack("<960f", *([0.25, -0.25] * 480)), 480 * 8)
    for is_proc in (False, True):
        tracker: list[_MemComObj] = []
        mode = ["zero"]

        def _get_buf(
            _s: int, dp: Any, fp: Any, flp: Any, _p1: Any, _p2: Any, m: list[str] = mode
        ) -> int:
            n_f = 0 if m[0] == "zero" else (480 if m[0] == "runaway" else 0x1000_0000)
            ctypes.cast(fp, _P(_UINT)).contents.value = n_f
            _set_ptr(dp, 0 if n_f == 0 else ctypes.addressof(raw_480))
            ctypes.cast(flp, _P(_DWORD)).contents.value = 0
            return 0

        cli, cap_c, rels = _build_capture_com(tracker, lambda: 480, _get_buf)
        k32, ole = _FakeK32(), _FakeOle32()
        cap: Any = (
            pl.Win32ProcessLoopbackCapture(42, _platform="win32")
            if is_proc
            else wct.Win32WasapiLoopbackCapture()
        )
        cap._ole32, cap._k32, cap._co_init = ole, k32, True
        cap._client, cap._capture, cap._event = cli.ptr, cap_c.ptr, k32.CreateEventW()
        t0 = time.perf_counter()
        assert (
            cap.read_stereo_frames() == [] and (time.perf_counter() - t0) < 0.1 and rels == [0, 0]
        )
        mode[0] = "runaway"
        rels.clear()
        got = cap.read_stereo_frames()
        assert 0 < len(got) <= 16_384 and len(rels) == 34
        mode[0] = "corrupt"
        rels.clear()
        with monkeypatch.context() as mp:
            mp.setattr(
                ctypes, "string_at", lambda *_a: (_ for _ in ()).throw(AssertionError("string_at"))
            )
            with pytest.raises(OSError, match="corrupt frame count"):
                cap.read_stereo_frames()
        assert rels == [0x1000_0000]
        cap.close()
        assert (
            cli.refcount == 0
            and cap_c.refcount == 0
            and not k32.open_handles
            and ole.couninit_calls == 1
        )


def _run_live_stream_fuzz_storm(bt: _ScriptBtSink) -> None:
    all_c: list[_ScriptCapture] = []
    all_r: list[_ScriptUsbRender] = []

    def _mk_c() -> _ScriptCapture:
        c = _ScriptCapture([[(0.2, -0.2)] * 64])
        all_c.append(c)
        return c

    def _mk_r() -> _ScriptUsbRender:
        r = _ScriptUsbRender()
        all_r.append(r)
        return r

    wf = ls.LiveAudioHapticsWorker(capture_factory=_mk_c, usb_render_factory=_mk_r)
    wf._reconnect_backoff_min_s = 0.005
    errs: list[BaseException] = []

    def _hammer(tid: int) -> None:
        rng = random.Random(700 + tid)  # noqa: S311
        try:
            for _ in range(38):
                op = rng.randrange(6)
                if op == 0:
                    wf.start(sink_mode="usb_4ch", connection_mode="usb")
                elif op == 1:
                    wf.stop()
                elif op == 2:
                    wf.reconfigure_transport(
                        connection_mode=rng.choice(["usb", "bluetooth"]),
                        bt_sink=bt,
                        connected=rng.choice([True, False]),
                    )
                elif op == 3:
                    wf.set_paused(rng.choice([True, False]), reason="fuzz")
                elif op == 4:
                    wf.set_capture_factory(None)
                else:
                    wf.update_config(HapticsConfig(haptics_gain=rng.uniform(0.5, 1.5)))
        except BaseException as exc:
            errs.append(exc)

    ths = [threading.Thread(target=_hammer, args=(i,)) for i in range(4)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=5.0)
        assert not t.is_alive()
    wf.stop()
    assert not errs and not [
        t for t in threading.enumerate() if t.name == "dualsense-live-haptics" and t.is_alive()
    ]
    assert all(c.open_count == c.close_count for c in all_c) and all(
        r.open_count == r.close_count for r in all_r
    )


@pytest.mark.unit
def test_r2_live_stream_concurrent_hotswap_reconfig_start_stop_and_open_leak_races() -> None:
    """Catches P1-1 mid-open hot-swap death, P1-7b stale DSP state, P1-8 leaks, P2-2 bad start."""
    ent, rel = threading.Event(), threading.Event()

    def _block_open() -> None:
        ent.set()
        rel.wait(2.0)

    c1, c2 = (
        _ScriptCapture([[(0.3, -0.3)] * 128], open_hook=_block_open),
        _ScriptCapture([[(0.3, -0.3)] * 128], repeat_empty=False),
    )
    caps, usb_ok, bt = iter([c1, c2]), _ScriptUsbRender(), _ScriptBtSink()
    w = ls.LiveAudioHapticsWorker(
        capture_factory=lambda: next(caps, c2), usb_render_factory=lambda: usb_ok
    )
    w._reconnect_backoff_min_s = 0.01
    w.start(sink_mode="auto", connection_mode="bluetooth", bt_sink=bt)
    assert ent.wait(2.0)
    w.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
    rel.set()
    assert _wait_until(lambda: w.get_status().sink_mode == "usb_4ch" and usb_ok.frames_written > 0)
    assert w.get_status().running and w.get_status().last_error is None
    with pytest.raises(ValueError):
        w.start(sink_mode="bt_0x32", bt_sink=None)
    with pytest.raises(ValueError):
        w.start(sink_mode="bogus")  # type: ignore[arg-type]
    assert w.get_status().running and w.get_status().sink_mode == "usb_4ch"
    te, tr = threading.Event(), threading.Event()

    def _to_open() -> None:
        te.set()
        tr.wait(2.0)
        raise TimeoutError("act")

    cap_good = _ScriptCapture([[(0.4, -0.4)] * 128], repeat_empty=False)
    w.set_capture_factory(lambda: _ScriptCapture([], open_hook=_to_open))
    assert te.wait(2.0)
    w.set_capture_factory(lambda: cap_good)
    tr.set()
    assert _wait_until(lambda: cap_good.open_count >= 1 and w.get_status().running)
    w.update_config(HapticsConfig(haptics_mode="transient_center_duck"))
    w._processor.process_to_vcm_stereo([(0.8, -0.8)] * 128)
    assert w._processor._lpf_left._z1 != 0.0 and w._processor._env_fast != 0.0
    w.set_paused(True, reason="yield")
    assert w._processor._lpf_left._z1 == 0.0 and w._processor._env_fast == 0.0
    w.stop()
    r1, r2 = (
        _ScriptUsbRender(name_exc=RuntimeError("n1")),
        _ScriptUsbRender(name_exc=RuntimeError("n2")),
    )
    wl = ls.LiveAudioHapticsWorker(
        capture_factory=lambda: _ScriptCapture([]), usb_render_factory=lambda: r1
    )
    with pytest.raises(RuntimeError, match="n1"):
        wl._open_backends("usb_4ch")
    assert r1.open_count == 1 and r1.close_count == 1
    wl._usb_render_factory = lambda: r2
    with pytest.raises(RuntimeError, match="n2"):
        wl._sync_usb_render_for_pause("usb_4ch", None, wl._default_ctx())
    assert r2.open_count == 1 and r2.close_count == 1
    _run_live_stream_fuzz_storm(bt)


@allow_mock("WAIVER-036", "WAIVER-037")
@pytest.mark.unit
def test_r2_bt_0x32_erratic_cadence_480f_tail_flush_and_silent_post_mix_framing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches P1-7a in-place/malformed mixer, P1-7c cross-gen tick race, P1-7d 480f tail flush."""
    monkeypatch.setattr(time, "sleep", lambda _d: None)
    for batches, exp_pkts in (
        ([[(0.6, -0.6)] * 480, [], []], 1),
        ([[(0.5, -0.5)] * n for n in (1, 13, 199, 299)] + [[]], 1),
        ([[(0.5, -0.5)] * 480, [(0.5, -0.5)] * 480, []], 2),
        ([[(0.7, -0.7)] * 3000], 4),
    ):
        bt, cap = _ScriptBtSink(), _ScriptCapture(batches)
        w = ls.LiveAudioHapticsWorker(capture_factory=_const(cap))
        w.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=bt)
        assert _wait_until(lambda b=bt, n=exp_pkts: len(b.payloads) >= n)  # type: ignore[misc]
        time.sleep(0.01)
        st = w.stop()
        assert len(bt.payloads) == exp_pkts and st.bt_packets_sent == exp_pkts
        assert all(len(p) == 64 for p in bt.payloads) and w._bt_pending == []

    def _inplace(vcm: _Frames) -> _Frames:
        vcm[0] = (0.9, -0.9)
        return vcm

    det = ls.LiveAudioHapticsWorker(vcm_post_mixer=_inplace)._render_silent_post_mix(None)
    assert det is not None and det[0][0] == (0.0, 0.0) and det[1][0] == (0.9, -0.9)

    def _bad_none(_v: _Frames) -> Any:
        return [None] * 512

    def _bad_tuple(_v: _Frames) -> Any:
        return [(0.5,)] * 512

    def _bad_mut(v: _Frames) -> Any:
        v_any: list[Any] = v
        v_any[0] = None
        return v_any

    for bm in (_bad_none, _bad_tuple, _bad_mut):
        assert ls.LiveAudioHapticsWorker(vcm_post_mixer=bm)._render_silent_post_mix(None) is None
        orig = [(0.25, -0.25)] * 512
        assert ls._apply_vcm_post_mixer(bm, orig) == orig
    wg, btg = ls.LiveAudioHapticsWorker(), _ScriptBtSink()
    wg._generation, wg._bt_sink, wg._bt_primed, wg._next_bt_tick = 2, btg, True, 999.0
    s_ctx = ls._SessionCtx(1, threading.Event(), threading.Event(), threading.Event())
    assert (
        wg._emit_bt_chunks([(0.5, -0.5)] * 512, s_ctx) == 0
        and wg._next_bt_tick == 999.0
        and not btg.payloads
    )


def _run_endpoint_volume_stress() -> None:
    s_track: list[_MemComObj] = []
    vol_s, mm_s, op_n, fail_on = [0.5], [False], [0], [True]
    lk = threading.Lock()
    ole = _FakeOle32()
    ole.coinit_hr = lambda: ev.RPC_E_CHANGED_MODE if (op_n[0] % 7 == 0) else 0

    def _make_enum() -> int:
        with lk:
            op_n[0] += 1
            mode = op_n[0] % 5 if fail_on[0] else 0

        def _get_def(_s: int, _f: int, _r: int, op: Any) -> int:
            if mode == 2:
                return ev.E_NOTFOUND

            def _act(_s2: int, _i: Any, _c: int, _p: Any, vop: Any) -> int:
                def _gv(_s3: int, p: Any) -> int:
                    return wc.AUDCLNT_E_DEVICE_INVALIDATED if mode == 1 else _set_f32(p, vol_s[0])

                def _sv(_s3: int, v: float, _g: Any) -> int:
                    vol_s[0] = float(v)
                    return 0

                def _sm(_s3: int, m: int, _g: Any) -> int:
                    mm_s[0] = bool(m)
                    return 0

                vo = _MemComObj(
                    s_track,
                    {
                        7: (_WFN(_LONG, _VOIDP, ctypes.c_float, _VOIDP), _sv),
                        9: (_WFN(_LONG, _VOIDP, _P(ctypes.c_float)), _gv),
                        14: (_WFN(_LONG, _VOIDP, wintypes.BOOL, _VOIDP), _sm),
                        15: (
                            _WFN(_LONG, _VOIDP, _P(wintypes.BOOL)),
                            lambda _a, p: _set_bool(p, mm_s[0]),
                        ),
                    },
                )
                return _set_ptr(vop, vo.ptr)

            do = _MemComObj(
                s_track,
                {3: (_WFN(_LONG, _VOIDP, _P(wc.ComGuid), _DWORD, _VOIDP, _P(_VOIDP)), _act)},
            )
            return _set_ptr(op, do.ptr)

        return _MemComObj(s_track, {4: (_WFN(_LONG, _VOIDP, _INT, _INT, _P(_VOIDP)), _get_def)}).ptr

    ole.enum_factory = _make_enum
    cs = ev.WindowsEndpointVolumeController(_platform="win32", _ole32_loader=lambda: ole)
    errs: list[BaseException] = []

    def _worker(tid: int) -> None:
        try:
            for k in range(50):
                m = (tid + k) % 4
                if m == 0:
                    cs.step_master_volume(0.02)
                elif m == 1:
                    cs.toggle_master_mute()
                elif m == 2:
                    cs.toggle_mic_mute()
                else:
                    cs.get_status()
        except BaseException as exc:
            errs.append(exc)

    ths = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout=5.0)
    fail_on[0] = False
    rec = cs.get_status()
    assert not errs and rec.available and rec.last_error is None
    assert all(b == 0 for b in ole.coinit_by_tid.values()) and all(o.refcount == 0 for o in s_track)


@pytest.mark.unit
def test_r2_endpoint_volume_com_disconnect_release_fault_stress_and_zero_sendinput() -> None:
    """Catches P1-6 release fault abort, P2-3 leaked out-ptrs, stress leaks, and ZERO SendInput."""
    for rel_exc in (RuntimeError("rel boom"), ctypes.ArgumentError("bad arg")):
        tr: list[_MemComObj] = []
        ole = _FakeOle32()
        order: list[str] = []
        vol = _MemComObj(
            tr,
            {9: (_WFN(_LONG, _VOIDP, _P(ctypes.c_float)), lambda _s, p: _set_f32(p, 0.5))},
        )
        dev = _MemComObj(
            tr,
            {
                3: (
                    _WFN(_LONG, _VOIDP, _P(wc.ComGuid), _DWORD, _VOIDP, _P(_VOIDP)),
                    lambda _s, _i, _c, _p, op, vp=vol.ptr: _set_ptr(op, vp),
                )
            },
        )
        enum = _MemComObj(
            tr,
            {
                4: (
                    _WFN(_LONG, _VOIDP, _INT, _INT, _P(_VOIDP)),
                    lambda _s, _f, _r, op, dp=dev.ptr: _set_ptr(op, dp),
                )
            },
        )
        ole.enum_factory = _const(enum.ptr)

        def _rel_spy(
            ptr: int | None,
            v: _MemComObj = vol,
            d: _MemComObj = dev,
            en: _MemComObj = enum,
            e: Exception = rel_exc,
            ord_log: list[str] = order,
        ) -> None:
            if ptr == v.ptr:
                ord_log.append("vol")
                wc.com_release(ptr)
                raise e
            if ptr == d.ptr:
                ord_log.append("dev")
            elif ptr == en.ptr:
                ord_log.append("enum")
            wc.com_release(ptr)

        ctrl = ev.WindowsEndpointVolumeController(
            _platform="win32", _ole32_loader=_const(ole), _releaser=_rel_spy
        )
        assert ctrl.get_master_volume() == pytest.approx(0.5)
        assert order == ["vol", "dev", "enum"] and ole.couninit_calls == 1
        assert all(o.refcount == 0 for o in tr)
    tf: list[_MemComObj] = []
    for hr_e in (_E_FAIL, wc.AUDCLNT_E_DEVICE_INVALIDATED, ev.E_NOTFOUND):
        ld, lv = _MemComObj(tf, {}), _MemComObj(tf, {})
        en1 = _MemComObj(
            tf,
            {
                4: (
                    _WFN(_LONG, _VOIDP, _INT, _INT, _P(_VOIDP)),
                    lambda _s, _f, _r, op, p=ld.ptr, h=hr_e: _set_ptr(op, p, h),
                )
            },
        )
        of = _FakeOle32()
        of.enum_factory = _const(en1.ptr)
        cf = ev.WindowsEndpointVolumeController(_platform="win32", _ole32_loader=_const(of))
        assert cf.get_master_volume() == 0.0 and ld.refcount == 0
        dv2 = _MemComObj(
            tf,
            {
                3: (
                    _WFN(_LONG, _VOIDP, _P(wc.ComGuid), _DWORD, _VOIDP, _P(_VOIDP)),
                    lambda _s, _i, _c, _p, op, p=lv.ptr, h=hr_e: _set_ptr(op, p, h),
                )
            },
        )
        en2 = _MemComObj(
            tf,
            {
                4: (
                    _WFN(_LONG, _VOIDP, _INT, _INT, _P(_VOIDP)),
                    lambda _s, _f, _r, op, p=dv2.ptr: _set_ptr(op, p),
                )
            },
        )
        of.enum_factory = _const(en2.ptr)
        assert cf.get_master_volume() == 0.0 and lv.refcount == 0 and dv2.refcount == 0
    _run_endpoint_volume_stress()
    forbidden = ("SendInput", "keybd_event", "user32", "VK_VOLUME")
    for pyf in pathlib.Path("src/dualsense_bridge/audio").glob("*.py"):
        for node in ast.walk(ast.parse(pyf.read_text(encoding="utf-8"))):
            txt = (
                getattr(node, "id", "")
                or getattr(node, "attr", "")
                or (
                    node.value
                    if isinstance(node, ast.Constant) and isinstance(node.value, str)
                    else ""
                )
            )
            assert not any(tok.lower() in txt.lower() for tok in forbidden), (
                f"Forbidden {txt!r} in {pyf.name}"
            )


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_r2_auto_usb_replug_no_mock_downgrade_bool_guards_and_e2e_dsp_pipeline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catches P2-1 auto USB replug downgrade, P2-4 os_build bool, & validates E2E DSP chain."""
    for bad_b in (True, False, 22631.0, "22631"):
        with pytest.raises(ValueError):
            pb.detect_loopback_capability(os_build=bad_b)  # type: ignore[arg-type]
    ds_ep = wc.WasapiEndpointDescriptor(
        "ep-ds", "DualSense Wireless Controller", "usb#vid_054c&pid_0ce6", True
    )
    enum_seq: list[list[wc.WasapiEndpointDescriptor]] = [[ds_ep], [], [], [ds_ep], [ds_ep]]
    e_idx = [0]

    def _fake_enum() -> list[wc.WasapiEndpointDescriptor]:
        i = min(e_idx[0], len(enum_seq) - 1)
        e_idx[0] += 1
        return enum_seq[i]

    renders: list[_ScriptUsbRender] = []

    class _FakeWin32Render(_ScriptUsbRender):
        def open(self) -> wc.WasapiRenderFormat:
            if not any(e.is_dualsense for e in _fake_enum()):
                raise OSError("No active DualSense WASAPI render endpoint")
            return super().open()

    def _mk_ren() -> _FakeWin32Render:
        r = _FakeWin32Render()
        renders.append(r)
        return r

    monkeypatch.setattr(ls, "enumerate_wasapi_render_endpoints", _fake_enum)
    monkeypatch.setattr(ls, "Win32WasapiDualSenseRender", _mk_ren)
    w = ls.LiveAudioHapticsWorker(
        capture_factory=lambda: _ScriptCapture([[(0.3, -0.3)] * 128], repeat_empty=False)
    )
    w._reconnect_backoff_min_s = 0.01
    w.start(sink_mode="auto", connection_mode="usb")
    assert _wait_until(
        lambda: (
            w.get_status().sink_mode == "usb_4ch"
            and bool(renders)
            and renders[-1].frames_written > 0
        )
    )
    w.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
    assert _wait_until(lambda: w.get_status().reconnecting)
    w.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
    assert _wait_until(
        lambda: (
            w.get_status().sink_mode == "usb_4ch"
            and not w.get_status().reconnecting
            and e_idx[0] >= 4
        )
    )
    w.stop()
    f32: list[float] = []
    for i in range(600):
        fl = (
            float("nan")
            if i == 0
            else (
                float("inf")
                if i == 1
                else (1e-320 if i == 2 else 0.7 * math.sin(2.0 * math.pi * 90.0 * i / 44_100))
            )
        )
        fr = -5.0 if i == 3 else (-0.6 * math.sin(2.0 * math.pi * 140.0 * i / 44_100))
        f32.extend([fl, fr, 0.2, 0.4 * math.sin(2.0 * math.pi * 60.0 * i / 44_100), 0.1, -0.1])
    wav = _make_wav(
        fmt_tag=0xFFFE,
        ch=6,
        sr=44_100,
        bits=32,
        data=struct.pack(f"<{len(f32)}f", *f32),
        extra=_ext_extra(32, 0x003F, is_float=True),
    )
    dec = pb.decode_base64_audio(base64.b64encode(wav).decode("ascii"))
    res, st48 = StereoLinearResampler(dec.sample_rate, 48_000), []
    for i in range(0, len(dec.stereo_frames), 7):
        st48.extend(res.process(dec.stereo_frames[i : i + 7]))
    st48.extend(res.flush())
    vcm = AudioToHapticsProcessor(
        HapticsConfig(haptics_mode="transient_center_duck")
    ).process_to_vcm_stereo(st48, rumble_left=180, rumble_right=120)
    assert all(
        math.isfinite(a)
        and math.isfinite(b)
        and -1.0 <= a <= 1.0
        and -1.0 <= b <= 1.0
        and not _is_sub(a)
        and not _is_sub(b)
        for a, b in vcm
    )
    assert any(abs(a) > 0.05 or abs(b) > 0.05 for a, b in vcm)
    assert len(pack_4ch_pcm16(st48, vcm, 0.5)) == len(vcm) * 8
    assert (
        len(
            wct.pack_render_frames(
                st48, vcm, wc.WasapiRenderFormat(6, 48_000, 32, "float32"), speaker_gain=0.5
            )
        )
        == len(vcm) * 24
    )
    tlv = encode_bt_haptics_tlv(vcm[:512])
    assert len(tlv) == 64 and any(b != 0 for b in struct.unpack("<64b", tlv))


# =============================================================================
# Wave 1 Audio Hardening Regression Suite (F-01 .. F-12)
# =============================================================================


class _SpyDllFn:
    def __init__(self, ret: Any = 0) -> None:
        self._ret = ret
        self.argtypes: list[Any] = []
        self.restype: Any = None

    def __call__(self, *_a: Any) -> Any:
        return self._ret


class _SpyDll:
    def __getattr__(self, _name: str) -> _SpyDllFn:
        fn = _SpyDllFn(1)
        setattr(self, _name, fn)
        return fn


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_w1_f01_system32_dll_hardening_and_caching(monkeypatch: pytest.MonkeyPatch) -> None:
    """F-01: Every WinDLL call uses LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800) & caches unpatched."""
    seen: list[tuple[str, dict[str, Any]]] = []

    def _spy_windll(name: str, **kwargs: Any) -> _SpyDll:
        seen.append((name, dict(kwargs)))
        return _SpyDll()

    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setattr(ctypes, "WinDLL", _spy_windll)
        wc._load_ole32()
        wc._bind_kernel32_events()
        with wc._high_res_timer_scope(1):
            pass
        wc.enter_pro_audio_mmcss()
        wc.leave_pro_audio_mmcss(1)
        pl._load_mmdevapi()
        pl._bind_kernel32_toolhelp()
        pb._load_winmm()

    expected_dlls = ["ole32", "kernel32", "winmm", "avrt", "avrt", "mmdevapi", "kernel32", "winmm"]
    assert [name for name, _ in seen] == expected_dlls
    assert all(
        kw.get("winmode") == wc.LOAD_LIBRARY_SEARCH_SYSTEM32
        and kw.get("use_last_error") is True
        for _, kw in seen
    )

    with monkeypatch.context() as mp:
        mp.setattr(ctypes, "WinDLL", None, raising=False)
        with pytest.raises(OSError, match="WinDLL unavailable"):
            wc._load_system_dll("ole32")

    if sys.platform == "win32":
        d1 = wc._load_system_dll("kernel32")
        d2 = wc._load_system_dll("kernel32")
        assert d1 is d2


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_w1_f02_recoverable_usb_endpoint_absence_and_symmetric_wait_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-02: Transient DualSense USB endpoint absence recovers; fatal errors stay fatal."""
    assert wc._is_recoverable_device_error(
        wc.WasapiDeviceInvalidatedError("ep", hresult=wc.AUDCLNT_E_ENDPOINT_CREATE_FAILED)
    )
    assert wc._is_recoverable_device_error(
        wc.WasapiDeviceInvalidatedError("nf", hresult=wc.E_NOTFOUND)
    )
    assert wc._is_recoverable_device_error(OSError("endpoint 0x8889000F"))
    assert wc._is_recoverable_device_error(OSError("missing 0x80070490"))
    assert wc._is_recoverable_device_error(
        OSError("No active DualSense WASAPI render endpoint (VID_054C&PID_0CE6/0DF2)")
    )
    assert not wc._is_recoverable_device_error(OSError("Access denied"))
    assert not wc._is_recoverable_device_error(OSError("render open boom"))
    assert not wc._is_recoverable_device_error(RuntimeError("render open boom"))

    ole = _FakeOle32()
    tracker: list[_MemComObj] = []
    enum_o = _MemComObj(tracker, {})
    ole.enum_factory = _const(enum_o.ptr)
    with monkeypatch.context() as mp:
        mp.setattr(wct, "_load_ole32", _const(ole))
        mp.setattr(wct, "enumerate_wasapi_render_endpoints", list)
        with pytest.raises(wc.WasapiDeviceInvalidatedError, match="No active DualSense") as ei:
            wct.Win32WasapiDualSenseRender().open()
        assert ei.value.hresult == wc.E_NOTFOUND
    assert enum_o.refcount == 0 and ole.couninit_calls == 1

    # Yield-resume transient E_NOTFOUND / ENDPOINT_CREATE_FAILED recovers without dying
    attempts = [0]
    sinks: list[_ScriptUsbRender] = []

    def _flaky_sink() -> _ScriptUsbRender:
        idx = attempts[0]
        attempts[0] += 1
        err: Exception | None = None
        if idx == 0:
            err = wc.WasapiDeviceInvalidatedError(
                "No active DualSense WASAPI render endpoint", hresult=wc.E_NOTFOUND
            )
        elif idx == 1:
            err = wc.WasapiDeviceInvalidatedError(
                "create failed", hresult=wc.AUDCLNT_E_ENDPOINT_CREATE_FAILED
            )
        s = _ScriptUsbRender(open_exc=err)
        sinks.append(s)
        return s

    w = ls.LiveAudioHapticsWorker(
        capture_factory=lambda: _ScriptCapture([[(0.3, -0.3)] * 64], repeat_empty=False),
        usb_render_factory=_flaky_sink,
    )
    w._reconnect_backoff_min_s = 0.01
    w._reconnect_backoff_max_s = 0.02
    w.set_paused(True, reason="native_usb_yield")
    w.start(sink_mode="usb_4ch", connection_mode="usb")
    assert _wait_until(lambda: w.get_status().running and w.get_status().paused)
    w.set_paused(False)
    assert _wait_until(lambda: len(sinks) >= 3 and sinks[-1].frames_written > 0)
    assert w.get_status().running and not w.get_status().reconnecting
    w.stop()

    # Fatal "Access denied" still stops the worker
    w_fatal = ls.LiveAudioHapticsWorker(
        capture_factory=lambda: _ScriptCapture([], repeat_empty=True),
        usb_render_factory=lambda: _ScriptUsbRender(open_exc=OSError("Access denied")),
    )
    w_fatal.start(sink_mode="usb_4ch", connection_mode="usb")
    assert _wait_until(lambda: not w_fatal.get_status().running)
    assert w_fatal.get_status().last_error == "Access denied"
    w_fatal.stop()

    # Symmetric _should_wait_for_hardware guard for usb_4ch
    w_guard = ls.LiveAudioHapticsWorker()
    w_guard._requested_sink_mode = "usb_4ch"
    w_guard._transport_connected = True
    w_guard._connection_mode = "bluetooth"
    assert w_guard._should_wait_for_hardware("usb_4ch") is True
    w_guard._connection_mode = "usb"
    assert w_guard._should_wait_for_hardware("usb_4ch") is False
    w_guard._connection_mode = "bluetooth"
    w_guard._usb_render_factory = _ScriptUsbRender
    assert w_guard._should_wait_for_hardware("usb_4ch") is False


@allow_mock("WAIVER-036")
@pytest.mark.unit
def test_w1_f03_capture_timeout_validation_wait_failed_and_empty_read_throttle() -> None:
    """F-03: Strict timeout_ms DWORD guard, WAIT_FAILED invalidation, & MMCSS anti-spin."""
    for cap_obj in (wct.Win32WasapiLoopbackCapture(), pl.Win32ProcessLoopbackCapture(100)):
        for bad_t in (0xFFFFFFFF, 1 << 32, 60_001, True, False, 1.5, "10"):
            with pytest.raises(ValueError, match="timeout_ms"):
                cap_obj.read_stereo_frames(timeout_ms=bad_t)  # type: ignore[arg-type]

    # WAIT_FAILED raises WasapiDeviceInvalidatedError; None return stays mock-compatible; <=0 -> 1
    tracker: list[_MemComObj] = []
    for is_proc in (False, True):
        cli, cap_c, _ = _build_capture_com(tracker, lambda: 0, lambda *_a: 0)
        seen_t: list[int] = []
        rc_box: list[Any] = [wc.WAIT_FAILED]
        k32 = _FakeK32()

        def _wait(_h: int, ms: int, box: list[Any] = rc_box, log: list[int] = seen_t) -> Any:
            log.append(ms)
            return box[0]

        k32_dyn: Any = k32
        k32_dyn.WaitForSingleObject = _wait
        ole = _FakeOle32()
        cap: Any = (
            pl.Win32ProcessLoopbackCapture(101, _platform="win32")
            if is_proc
            else wct.Win32WasapiLoopbackCapture()
        )
        cap._ole32, cap._k32, cap._co_init = ole, k32, True
        cap._client, cap._capture, cap._event = cli.ptr, cap_c.ptr, k32.CreateEventW()
        with pytest.raises(wc.WasapiDeviceInvalidatedError) as ei:
            cap.read_stereo_frames(timeout_ms=10)
        assert ei.value.hresult == wc.AUDCLNT_E_DEVICE_INVALIDATED
        rc_box[0] = None
        assert cap.read_stereo_frames(timeout_ms=0) == []
        assert cap.read_stereo_frames(timeout_ms=-5) == []
        assert seen_t[-2:] == [1, 1]
        cap.close()

    # Fast empty-read capture does NOT spin (>1000 iter/50ms) and paces silent post-mix detents
    read_count = [0]

    class _InstantEmptyCap(_ScriptCapture):
        def read_stereo_frames(self, timeout_ms: int = 10) -> _Frames:
            _ = timeout_ms
            read_count[0] += 1
            return []

    mix_count = [0]

    def _detent_mix(vcm: _Frames) -> _Frames:
        mix_count[0] += 1
        vcm[0] = (0.5, -0.5)
        return vcm

    w = ls.LiveAudioHapticsWorker(
        capture_factory=lambda: _InstantEmptyCap([]), vcm_post_mixer=_detent_mix
    )
    w.start(sink_mode="mock")
    time.sleep(0.055)
    # Trigger a reconfig so _worker_loop clears ctx.wake alongside ctx.reconfig
    w.set_capture_factory(lambda: _InstantEmptyCap([]))
    time.sleep(0.055)
    w.stop()
    assert read_count[0] < 60, f"Empty-read capture spun too fast: {read_count[0]}"
    assert 1 <= mix_count[0] <= 14, f"Silent post-mix blasted too fast: {mix_count[0]}"


@pytest.mark.unit
def test_w1_f04_deferred_com_activation_caller_thread_and_error_cleanup() -> None:
    """F-04: GetActivateResult runs on caller thread (not OS MTA callback thread) + zero leaks."""
    with pytest.raises(ValueError, match="defer_result_read"):
        pl.ComActivationCompletionHandler(defer_result_read=1)  # type: ignore[arg-type]

    tracker: list[_MemComObj] = []
    # Standalone read_deferred_result: null op, failed act_hr with leaked unk, BaseException leak
    h_std = pl.ComActivationCompletionHandler(defer_result_read=True)
    assert h_std.read_deferred_result(0) == (pl._E_POINTER, None)
    leaked_a = _MemComObj(tracker, {})

    def _fail_act_with_unk(_s: int, hp: Any, up: Any) -> int:
        ctypes.cast(hp, _P(_LONG)).contents.value = _E_FAIL
        return _set_ptr(up, leaked_a.ptr, 0)

    op_fail = _MemComObj(
        tracker, {3: (_WFN(_LONG, _VOIDP, _P(_LONG), _P(_VOIDP)), _fail_act_with_unk)}
    )
    assert h_std.read_deferred_result(op_fail.ptr) == (_E_FAIL, None)
    assert leaked_a.refcount == 0
    wc.com_release(op_fail.ptr)
    assert h_std.release() == 0

    leaked_ki = _MemComObj(tracker, {})

    def _ki_res(_p: int, slot: int, *_a: Any) -> Any:
        if slot == 3:
            def _fn(_op: int, hp: Any, up: Any) -> int:
                ctypes.cast(hp, _P(_LONG)).contents.value = 0
                _set_ptr(up, leaked_ki.ptr)
                raise KeyboardInterrupt("deferred abort")

            return _fn
        return wc._vtable_func(_p, slot, *_a)

    h_ki = pl.ComActivationCompletionHandler(_vtable_resolver=_ki_res, defer_result_read=True)
    with pytest.raises(KeyboardInterrupt, match="deferred abort"):
        h_ki.read_deferred_result(0x1234)
    assert leaked_ki.refcount == 0 and h_ki.release() == 0

    # Verify Win32ProcessLoopbackCapture calls GetActivateResult on CALLER thread, not callback!
    caller_tid = threading.get_ident()
    callback_tids: list[int] = []
    get_res_tids: list[int] = []
    cli_o, cap_o, _ = _build_capture_com(tracker, lambda: 0, lambda *_a: 0)
    init_fn = _WFN(
        _LONG, _VOIDP, _INT, _DWORD, ctypes.c_int64, ctypes.c_int64, _VOIDP, _VOIDP
    )
    guid_fn = _WFN(_LONG, _VOIDP, _P(wc.ComGuid), _P(_VOIDP))
    cli_init_o = _MemComObj(
        tracker,
        {
            3: (init_fn, lambda *_a: 0),
            10: (_WFN(_LONG, _VOIDP), lambda _s: 0),
            11: (_WFN(_LONG, _VOIDP), lambda _s: 0),
            13: (_WFN(_LONG, _VOIDP, _VOIDP), lambda _s, _e: 0),
            14: (guid_fn, lambda _s, _i, p: _set_ptr(p, cap_o.ptr)),
        },
    )
    unk_o = _MemComObj(
        tracker,
        {0: (guid_fn, lambda _s, _i, p: _set_ptr(p, cli_init_o.ptr))},
    )

    def _get_res(_s: int, hp: Any, up: Any) -> int:
        get_res_tids.append(threading.get_ident())
        ctypes.cast(hp, _P(_LONG)).contents.value = 0
        return _set_ptr(up, unk_o.ptr, 0)

    op_o = _MemComObj(tracker, {3: (_WFN(_LONG, _VOIDP, _P(_LONG), _P(_VOIDP)), _get_res)})
    bg_threads: list[threading.Thread] = []

    def _act_async(_dev: str, _riid: Any, _pv: Any, h_ptr: int, out_op: Any) -> int:
        _set_ptr(out_op, op_o.ptr)
        wc._vtable_func(h_ptr, 1, _ULONG)(h_ptr)
        wc._vtable_func(op_o.ptr, 1, _ULONG)(op_o.ptr)

        def _bg() -> None:
            callback_tids.append(threading.get_ident())
            try:
                wc._vtable_func(h_ptr, 3, _LONG, _VOIDP)(h_ptr, op_o.ptr)
            finally:
                wc._vtable_func(op_o.ptr, 2, _ULONG)(op_o.ptr)
                wc._vtable_func(h_ptr, 2, _ULONG)(h_ptr)

        t = threading.Thread(target=_bg, daemon=True)
        bg_threads.append(t)
        t.start()
        return 0

    ole, k32 = _FakeOle32(), _FakeK32()
    mm = type("_MM", (), {"ActivateAudioInterfaceAsync": staticmethod(_act_async)})()
    with pl.Win32ProcessLoopbackCapture(
        4242, os_build=26300, _platform="win32",
        _ole32_loader=_const(ole), _k32_loader=_const(k32), _mmdevapi_loader=_const(mm),
    ) as cap:
        cap.open()
    for t in bg_threads:
        t.join(timeout=2.0)
    wc.com_release(cli_o.ptr)
    assert callback_tids and callback_tids[0] != caller_tid
    assert get_res_tids == [caller_tid]
    assert all(o.refcount == 0 for o in tracker)


@allow_mock("WAIVER-038")
@pytest.mark.unit
@pytest.mark.skipif(sys.platform != "win32", reason="Windows 11 live Core Audio smoke test")
def test_w1_f04_live_win11_mta_sta_process_loopback_and_endpoint_volume() -> None:
    """F-04 Live Win11: Process loopback works on BOTH MTA & STA threads + EndpointVolume."""
    if not pl.is_process_loopback_supported():
        pytest.skip("Host Windows build < 20348")
    errs: list[tuple[str, BaseException]] = []

    def _run_apartment(label: str, coinit_flag: int) -> None:
        ole32 = wc._load_ole32()
        hr = int(ole32.CoInitializeEx(None, coinit_flag))
        try:
            with pl.Win32ProcessLoopbackCapture(os.getpid()) as cap:
                cap.open()
                frames = cap.read_stereo_frames(timeout_ms=15)
                assert isinstance(frames, list)
        except BaseException as exc:
            errs.append((label, exc))
        finally:
            if not wc._hr_failed(hr):
                ole32.CoUninitialize()

    for lbl, flag in (("MTA", wc.COINIT_MULTITHREADED), ("STA", 0x2)):
        th = threading.Thread(target=_run_apartment, args=(lbl, flag))
        th.start()
        th.join(timeout=5.0)
        assert not th.is_alive()
    assert not errs, f"Live Win11 apartment failures: {errs}"

    st = ev.WindowsEndpointVolumeController().get_status()
    assert st.backend == "windows_core_audio"
    assert isinstance(st.to_dict(), dict)


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_w1_f05_cleanup_fault_isolation_baseexception_and_argumenterror(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-05: Fault in releasing resource A never skips resource B or leaves handler pinned."""
    # 1. com_release suppresses non-OSError/ValueError exceptions (RuntimeError, ArgumentError)
    for exc in (RuntimeError("com rel"), ctypes.ArgumentError("bad ptr")):
        with monkeypatch.context() as mp:
            mp.setattr(wc, "_vtable_func", lambda *_a, e=exc: (_ for _ in ()).throw(e))
            wc.com_release(0x1234)

    # 2. _close_backends isolates usb_render.close() ArgumentError/KeyboardInterrupt from cap.close
    for exc_obj in (ctypes.ArgumentError("arg"), KeyboardInterrupt("kb")):
        cap = _ScriptCapture([])
        ren = _ScriptUsbRender()
        def _raise_close(err: BaseException = exc_obj) -> None:
            raise err

        ren_dyn: Any = ren
        ren_dyn.close = _raise_close
        w = ls.LiveAudioHapticsWorker()
        with pytest.raises(type(exc_obj)):
            w._close_backends(cap, ren)
        assert cap.close_count == 1

    # 3. _activate_loopback_client & _stop_and_release_com isolate BaseException & unpin handler
    tracker: list[_MemComObj] = []
    u_a, u_b = _MemComObj(tracker, {}), _MemComObj(tracker, {})
    rel_seen: list[int | None] = []

    def _ki_releaser(ptr: int | None) -> None:
        rel_seen.append(ptr)
        if ptr == u_a.ptr:
            wc.com_release(ptr)
            raise KeyboardInterrupt("release A abort")
        wc.com_release(ptr)

    cap_pl = pl.Win32ProcessLoopbackCapture(777, _releaser=_ki_releaser)
    h = pl.ComActivationCompletionHandler(_releaser=_ki_releaser)
    with pytest.raises(KeyboardInterrupt, match="release A abort"):
        cap_pl._cleanup_activation(h, u_a.ptr, u_b.ptr)
    assert u_a.refcount == 0 and u_b.refcount == 0 and h.refcount == 0
    with pl._PIN_LOCK:
        assert h.com_ptr not in pl._PINNED_HANDLERS

    c1, c2 = _MemComObj(tracker, {}), _MemComObj(tracker, {})

    def _ki_stop_rel(ptr: int | None) -> None:
        if ptr == c2.ptr:
            wc.com_release(ptr)
            raise KeyboardInterrupt("cap rel abort")
        wc.com_release(ptr)

    cap_pl2 = pl.Win32ProcessLoopbackCapture(778, _releaser=_ki_stop_rel)
    with pytest.raises(KeyboardInterrupt, match="cap rel abort"):
        cap_pl2._stop_and_release_com(c1.ptr, c2.ptr)
    assert c1.refcount == 0 and c2.refcount == 0


@pytest.mark.unit
def test_w1_f06_com_thread_affinity_couninit_guard_and_context_managers() -> None:
    """F-06: Cross-thread close() never calls CoUninitialize() on wrong thread; `with` closes."""
    tracker: list[_MemComObj] = []

    def _close_in_other_thread(obj: Any) -> None:
        err: list[BaseException] = []

        def _bg() -> None:
            try:
                obj.close()
            except BaseException as exc:
                err.append(exc)

        t = threading.Thread(target=_bg)
        t.start()
        t.join(timeout=2.0)
        assert not err

    # 1. Win32WasapiLoopbackCapture cross-thread close + context manager
    ole1, k32_1 = _FakeOle32(), _FakeK32()
    cli1, cap1, _ = _build_capture_com(tracker, lambda: 0, lambda *_a: 0)
    c_wasapi = wct.Win32WasapiLoopbackCapture()
    c_wasapi._ole32, c_wasapi._k32, c_wasapi._co_init = ole1, k32_1, True
    c_wasapi._co_init_tid = threading.get_ident()
    c_wasapi._client, c_wasapi._capture, c_wasapi._event = cli1.ptr, cap1.ptr, k32_1.CreateEventW()
    _close_in_other_thread(c_wasapi)
    assert ole1.couninit_calls == 0 and c_wasapi._co_init
    assert c_wasapi._co_init_tid == threading.get_ident()
    assert cli1.refcount == 0 and cap1.refcount == 0 and not k32_1.open_handles
    c_wasapi.close()
    assert ole1.couninit_calls == 1 and not c_wasapi._co_init and c_wasapi._co_init_tid is None

    with wct.Win32WasapiLoopbackCapture() as ctx_cap:
        assert isinstance(ctx_cap, wct.Win32WasapiLoopbackCapture)

    # 2. Win32WasapiDualSenseRender cross-thread close + context manager
    ole2 = _FakeOle32()
    cli2 = _MemComObj(tracker, {11: (_WFN(_LONG, _VOIDP), lambda _s: 0)})
    ren2 = _MemComObj(tracker, {})
    r_wasapi = wct.Win32WasapiDualSenseRender()
    r_wasapi._ole32, r_wasapi._co_init = ole2, True
    r_wasapi._co_init_tid = threading.get_ident()
    r_wasapi._client, r_wasapi._render = cli2.ptr, ren2.ptr
    _close_in_other_thread(r_wasapi)
    assert ole2.couninit_calls == 0 and r_wasapi._co_init
    assert r_wasapi._co_init_tid == threading.get_ident()
    assert cli2.refcount == 0 and ren2.refcount == 0
    r_wasapi.close()
    assert ole2.couninit_calls == 1 and not r_wasapi._co_init and r_wasapi._co_init_tid is None

    with wct.Win32WasapiDualSenseRender() as ctx_ren:
        assert isinstance(ctx_ren, wct.Win32WasapiDualSenseRender)

    # 3. Win32ProcessLoopbackCapture cross-thread close
    ole3, k32_3 = _FakeOle32(), _FakeK32()
    cli3, cap3, _ = _build_capture_com(tracker, lambda: 0, lambda *_a: 0)
    c_proc = pl.Win32ProcessLoopbackCapture(505, _platform="win32")
    c_proc._ole32, c_proc._k32, c_proc._co_init = ole3, k32_3, True
    c_proc._co_init_tid = threading.get_ident()
    c_proc._client, c_proc._capture, c_proc._event = cli3.ptr, cap3.ptr, k32_3.CreateEventW()
    _close_in_other_thread(c_proc)
    assert ole3.couninit_calls == 0 and c_proc._co_init
    assert c_proc._co_init_tid == threading.get_ident()
    assert cli3.refcount == 0 and cap3.refcount == 0 and not k32_3.open_handles
    c_proc.close()
    assert ole3.couninit_calls == 1 and not c_proc._co_init and c_proc._co_init_tid is None


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_w1_f07_pack_render_strict_validation_and_memmove_exact_size_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-07: pack_render_frames validates channels/format/gain; write_frames checks exact bytes."""
    st = [(0.5, -0.5)]
    vcm = [(0.25, -0.25)]
    for bad_ch in (True, False, 3, 33, 4.5):
        with pytest.raises(ValueError, match=">= 4 channels"):
            wct.pack_render_frames(
                st, vcm, wc.WasapiRenderFormat(bad_ch, 48_000, 32, "float32")  # type: ignore[arg-type]
            )
    for bad_fmt in ("int24", "", "u8"):
        with pytest.raises(ValueError, match="sample_format"):
            wct.pack_render_frames(
                st, vcm, wc.WasapiRenderFormat(4, 48_000, 16, bad_fmt)  # type: ignore[arg-type]
            )
    for bad_gain in (True, False, "0.5", 10**400):
        with pytest.raises(ValueError, match="speaker_gain"):
            wct.pack_render_frames(
                st, vcm, wc.WasapiRenderFormat(4, 48_000, 32, "float32"),
                speaker_gain=bad_gain,  # type: ignore[arg-type]
            )
    # Valid gain > 1.0 stays accepted; <= 0 or non-finite clamps to 0.0
    ok_hi = wct.pack_render_frames(
        [(0.5, -0.5)], [(0.25, -0.25)], wc.WasapiRenderFormat(4, 48_000, 32, "float32"),
        speaker_gain=2.0,
    )
    assert struct.unpack("<4f", ok_hi) == pytest.approx((1.0, -1.0, 0.25, -0.25))
    nan_g = wct.pack_render_frames(
        [(0.5, -0.5)], [(0.25, -0.25)], wc.WasapiRenderFormat(4, 48_000, 16, "pcm16"),
        speaker_gain=float("nan"),
    )
    assert struct.unpack("<4h", nan_g)[:2] == (0, 0)

    # write_frames rejects payload byte mismatch BEFORE ctypes.memmove & releases 0 frames
    released: list[int] = []
    dst_buf = ctypes.create_string_buffer(64)
    ren = wct.Win32WasapiDualSenseRender()
    ren._client = 1
    ren._render = 2
    ren._buf_frames = 64
    ren._fmt = wc.WasapiRenderFormat(4, 48_000, 16, "float32")  # 16-bit vs float32 mismatch!
    def _fake_pad(_c: int, pad_p: Any) -> int:
        ctypes.cast(pad_p, _P(_UINT)).contents.value = 0
        return 0

    def _fake_rel(_r: int, n: int, _f: int) -> int:
        released.append(int(n))
        return 0

    ren._fn_get_pad = _fake_pad
    ren._fn_get_buf = lambda _r, _n, dp: _set_ptr(dp, ctypes.addressof(dst_buf), 0)
    ren._fn_rel_buf = _fake_rel
    with monkeypatch.context() as mp:
        mp.setattr(
            ctypes, "memmove", lambda *_a: (_ for _ in ()).throw(AssertionError("memmove called"))
        )
        with pytest.raises(OSError, match="payload byte mismatch"):
            ren.write_frames(st, vcm, speaker_gain=0.5)
    assert released == [0]


@allow_mock("WAIVER-036", "WAIVER-037")
@pytest.mark.unit
def test_w1_f08_start_concurrent_reconfigure_race_and_connected_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-08: Concurrent reconfigure_transport during start() is preserved; connected=False waits."""
    w_bad = ls.LiveAudioHapticsWorker()
    for bad_conn in (1, 0, "true", None):
        with pytest.raises(ValueError, match="connected"):
            w_bad.start(sink_mode="mock", connected=bad_conn)  # type: ignore[arg-type]

    # 1. start(connected=False) starts in reconnecting without opening hardware, wakes on reconnect
    caps: list[_ScriptCapture] = []
    rens: list[_ScriptUsbRender] = []

    def _mk_c() -> _ScriptCapture:
        c = _ScriptCapture([[(0.3, -0.3)] * 64], repeat_empty=False)
        caps.append(c)
        return c

    def _mk_r() -> _ScriptUsbRender:
        r = _ScriptUsbRender()
        rens.append(r)
        return r

    w1 = ls.LiveAudioHapticsWorker(capture_factory=_mk_c, usb_render_factory=_mk_r)
    w1._reconnect_backoff_min_s = 0.01
    st0 = w1.start(sink_mode="usb_4ch", connection_mode="usb", connected=False)
    assert st0.running and st0.reconnecting and st0.paused
    assert st0.pause_reason == "device_reconnecting"
    time.sleep(0.03)
    assert not caps and not rens
    w1.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
    assert _wait_until(lambda: bool(rens) and rens[-1].frames_written > 0)
    w1.stop()

    # 2. Concurrent reconfigure_transport(connected=False) inside start()'s _resolve_sink_mode
    in_enum = threading.Event()
    go_enum = threading.Event()
    caps2: list[_ScriptCapture] = []

    with monkeypatch.context() as mp:
        def _mk_c2() -> _ScriptCapture:
            c2 = _ScriptCapture([])
            caps2.append(c2)
            return c2

        w2 = ls.LiveAudioHapticsWorker(capture_factory=_mk_c2)
        w2._reconnect_backoff_min_s = 0.01
        orig_r2 = w2._resolve_sink_mode

        def _slow_r2(req: Any, conn: str, bt_s: Any) -> Any:
            in_enum.set()
            go_enum.wait(2.0)
            return orig_r2(req, conn, bt_s)

        mp.setattr(w2, "_resolve_sink_mode", _slow_r2)
        starter = threading.Thread(
            target=lambda: w2.start(sink_mode="auto", connection_mode="usb", connected=True)
        )
        starter.start()
        assert in_enum.wait(2.0)
        w2.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
        go_enum.set()
        starter.join(timeout=2.0)
        time.sleep(0.03)
        st2 = w2.get_status()
        assert st2.running and st2.reconnecting and st2.pause_reason == "device_reconnecting"
        assert not caps2
        w2.stop()

    # 3. Concurrent reconfigure_transport(bluetooth, connected=True) during start() derives bt_0x32
    in_enum2 = threading.Event()
    go_enum2 = threading.Event()
    bt = _ScriptBtSink()

    with monkeypatch.context() as mp:
        w3 = ls.LiveAudioHapticsWorker(
            capture_factory=lambda: _ScriptCapture([[(0.4, -0.4)] * 512], repeat_empty=False)
        )
        w3._reconnect_backoff_min_s = 0.01
        orig_r3 = w3._resolve_sink_mode
        r3_called = [False]

        def _slow_r3(req: Any, conn: str, bt_s: Any) -> Any:
            if not r3_called[0]:
                r3_called[0] = True
                in_enum2.set()
                go_enum2.wait(2.0)
            return orig_r3(req, conn, bt_s)

        mp.setattr(w3, "_resolve_sink_mode", _slow_r3)
        starter2 = threading.Thread(
            target=lambda: w3.start(sink_mode="auto", connection_mode="usb", connected=True)
        )
        starter2.start()
        assert in_enum2.wait(2.0)
        w3.reconfigure_transport(connection_mode="bluetooth", bt_sink=bt, connected=True)
        go_enum2.set()
        starter2.join(timeout=2.0)
        assert _wait_until(lambda: w3.get_status().sink_mode == "bt_0x32" and bool(bt.payloads))
        w3.stop()

    # 4 & 5. Production (usb_render_factory=None) BT->USB and connected=False->USB start() races
    ds_ep = [wc.WasapiEndpointDescriptor("ep1", "DualSense", "vid_054c&pid_0ce6", True)]
    for init_conn, init_bt, init_ok in (("bluetooth", _ScriptBtSink(), True), ("usb", None, False)):
        in_hook = threading.Event()
        go_hook = threading.Event()
        hooked = [False]
        with monkeypatch.context() as mp:
            mp.setattr(ls, "enumerate_wasapi_render_endpoints", lambda eps=ds_ep: list(eps))
            mp.setattr(ls, "Win32WasapiDualSenseRender", _ScriptUsbRender)
            w_p = ls.LiveAudioHapticsWorker(
                capture_factory=lambda: _ScriptCapture([[(0.3, -0.3)] * 64], repeat_empty=False)
            )
            w_p._reconnect_backoff_min_s = 0.01
            orig_resolve = w_p._resolve_start_mode

            def _slow_start_resolve(
                mode: ls.LiveSinkMode,
                conn: str,
                b: ls.BtHapticsSink | None,
                ok: bool,
                fn: Any = orig_resolve,
                ev_in: threading.Event = in_hook,
                ev_go: threading.Event = go_hook,
                flag: list[bool] = hooked,
            ) -> ls.ResolvedSinkMode:
                if not flag[0]:
                    flag[0] = True
                    ev_in.set()
                    ev_go.wait(2.0)
                return fn(mode, conn, b, ok)  # type: ignore[no-any-return]

            w_dyn: Any = w_p
            w_dyn._resolve_start_mode = _slow_start_resolve
            th = threading.Thread(
                target=lambda c=init_conn, b=init_bt, k=init_ok, wrk=w_p: wrk.start(
                    sink_mode="auto", connection_mode=c, bt_sink=b, connected=k
                )
            )
            th.start()
            assert in_hook.wait(2.0)
            w_p.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
            go_hook.set()
            th.join(timeout=2.0)
            st_p = w_p.get_status()
            assert st_p.sink_mode == "usb_4ch" and w_p._active_mode == "usb_4ch"
            assert not st_p.reconnecting
            w_p.stop()


@pytest.mark.unit
def test_w1_f09_unified_768khz_render_sample_rate_resampling() -> None:
    """F-09: 384 kHz and 768 kHz render endpoints resample cleanly in live_stream & channel_test."""
    src = [(0.25, -0.25)] * 100
    for hi_sr, mult in ((384_000, 8), (768_000, 16)):
        sink_ls = _ScriptUsbRender(sample_rate=hi_sr)
        w = ls.LiveAudioHapticsWorker()
        wrote_ls = w._write_usb_render(sink_ls, src, src, 0.0)
        assert wrote_ls >= (len(src) - 1) * mult

        sink_ct = _ScriptUsbRender(sample_rate=hi_sr)
        wrote_ct, _ = ct.play_usb_4ch_burst(
            src,
            src,
            source_sample_rate=48_000,
            usb_render_factory=_const(sink_ct),
            drain_tail=False,
        )
        assert wrote_ct == len(src) * mult

    # > 768 kHz falls back cleanly to 48 kHz in channel_test as well
    sink_over = _ScriptUsbRender(sample_rate=768_001)
    wrote_over, _ = ct.play_usb_4ch_burst(
        src, src, source_sample_rate=48_000, usb_render_factory=_const(sink_over), drain_tail=False
    )
    assert wrote_over == len(src)


@pytest.mark.unit
def test_w1_f10_deslop_buffer_frames_biquad_public_api_and_ast_zero_field_leak() -> None:
    """F-10: buffer_frames property, BiquadFilter public API, zero field-leak in haptics.py."""
    ren = wct.Win32WasapiDualSenseRender()
    assert ren.buffer_frames == 0
    ren._buf_frames = 960
    assert ren.buffer_frames == 960
    assert ct._compute_usb_tail_cap_s(ren, 48_000) == pytest.approx(0.02)

    class _PubBufSink(_ScriptUsbRender):
        buffer_frames = 4800

    assert ct._compute_usb_tail_cap_s(_PubBufSink(), 48_000) == pytest.approx(0.10)
    ren._buf_frames = 0
    assert ct._compute_usb_tail_cap_s(ren, 48_000) == pytest.approx(0.03)

    # Public BiquadFilter API & endpoint_volume public validator aliases
    coeffs = BiquadFilter.butterworth_coeffs(160.0, 48_000, highpass=False)
    assert coeffs == BiquadFilter._butterworth_coeffs(160.0, 48_000, highpass=False)
    lpf_l = BiquadFilter.butterworth_lowpass(160.0, 48_000)
    lpf_r = BiquadFilter.butterworth_lowpass(160.0, 48_000)
    assert lpf_l.coefficients == coeffs and lpf_l.state == (0.0, 0.0)
    lpf_l.set_state(0.1, -0.2)
    assert lpf_l.state == (0.1, -0.2)
    lpf_l.reset()
    out_pair = BiquadFilter.filter_stereo_pair(lpf_l, lpf_r, [(0.5, -0.5)] * 16)
    assert len(out_pair) == 16 and lpf_l.state != (0.0, 0.0)
    assert ev.validate_bool("flag", True) is True
    assert ev.validate_finite_float("val", 0.5) == 0.5
    assert {"validate_bool", "validate_finite_float"}.issubset(set(ev.__all__))

    # AST check: ZERO private BiquadFilter attribute access in haptics.py (CWD-independent)
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    forbidden_attrs = {"_b0", "_b1", "_b2", "_a1", "_a2", "_z1", "_z2", "_butterworth_coeffs"}
    hap_tree = ast.parse(
        (repo_root / "src/dualsense_bridge/audio/haptics.py").read_text(encoding="utf-8")
    )
    leaked = [
        node.attr
        for node in ast.walk(hap_tree)
        if isinstance(node, ast.Attribute) and node.attr in forbidden_attrs
    ]
    assert not leaked, f"Private BiquadFilter attributes leaked in haptics.py: {leaked}"

    # AST check: process_loopback.py does not import wasapi_ctypes
    pl_tree = ast.parse(
        (repo_root / "src/dualsense_bridge/audio/process_loopback.py").read_text(encoding="utf-8")
    )
    pl_mods = {
        node.module or ""
        for node in ast.walk(pl_tree)
        if isinstance(node, ast.ImportFrom)
    }
    assert "dualsense_bridge.audio.wasapi_ctypes" not in pl_mods


@pytest.mark.unit
def test_w1_f11_sharp_edges_numeric_hygiene_and_subnormal_flush() -> None:
    """F-11: Strict bool/overflow/upsample/format guards, NaN motor -> 0, zero subnormals."""
    # resampler.py bool rejection + upsample ratio cap + huge int ValueError
    for a, b in ((True, 48_000), (48_000, False)):
        with pytest.raises(ValueError):
            resample_stereo_linear([(0.1, -0.1)], a, b)
        with pytest.raises(ValueError):
            resample_stereo_linear([], a, b)
    for bad_sr, bad_dr in ((1, 768_000), (48_000, 768_001), (48_000, 10**400), (10**400, 48_000)):
        with pytest.raises(ValueError):
            StereoLinearResampler(bad_sr, bad_dr)

    # dsp.py Butterworth sample_rate upper bound + huge ints + db_to_linear/linear_to_db overflow
    for bad_cf, bad_sr in ((100.0, 768_001), (100.0, 10**400), (10**400, 48_000)):
        with pytest.raises(ValueError):
            BiquadFilter.butterworth_lowpass(bad_cf, bad_sr)
    assert db_to_linear(10**400) == 1e300
    assert db_to_linear(-(10**400)) == 0.0
    assert db_to_linear(-6300.0) == 0.0 and not _is_sub(db_to_linear(-6300.0))
    assert linear_to_db(10**400) == -120.0

    # haptics.py upper caps + motor/gain validation + NaN motor silence + zero subnormals
    with pytest.raises(ValueError):
        HapticsConfig(speaker_passthrough_gain=1e308)
    with pytest.raises(ValueError):
        HapticsConfig(rumble_vcm_gain=1e308)
    max_cfg = HapticsConfig(speaker_passthrough_gain=16.0, rumble_vcm_gain=16.0)
    assert max_cfg.rumble_vcm_gain == 16.0

    synth = RumbleToVcmSynthesizer(48_000)
    assert synth.synthesize(16, float("nan"), 0) == [(0.0, 0.0)] * 16  # type: ignore[arg-type]
    assert synth.synthesize(16, 0, float("inf")) == [(0.0, 0.0)] * 16  # type: ignore[arg-type]
    assert synth.synthesize(16, -5, -1) == [(0.0, 0.0)] * 16
    bad_synth_calls: tuple[Callable[[], Any], ...] = (
        lambda: synth.synthesize(True, 100, 100),
        lambda: synth.synthesize(8, True, 0),
        lambda: synth.synthesize(8, 10**400, 0),
        lambda: synth.synthesize(8, 100, 100, gain=True),
        lambda: synth.synthesize(8, 100, 100, gain=10**400),
    )
    for bad_call in bad_synth_calls:
        with pytest.raises(ValueError):
            bad_call()

    tiny_r = synth.synthesize(32, 255, 255, gain=1e-305)
    assert all(not _is_sub(a) and not _is_sub(b) for a, b in tiny_r)
    for mode in ("standard", "transient_center_duck"):
        p_tiny = AudioToHapticsProcessor(HapticsConfig(haptics_mode=mode, haptics_gain=1e-305))
        out_tiny = p_tiny.process_to_vcm_stereo([(0.5, -0.5)] * 32)
        assert all(not _is_sub(a) and not _is_sub(b) for a, b in out_tiny)

    # wasapi_com.py build_capture_float32_format validation
    for sr, ch in ((0, 2), (48_000, 0), (True, 2), (48_000, True), (768_001, 2), (48_000, 33)):
        with pytest.raises(ValueError):
            wc.build_capture_float32_format(sr, ch)

    # pack_4ch_pcm16 strict speaker_passthrough_gain validation (parity with pack_render_frames)
    bad_p4_gains: tuple[Any, ...] = (True, False, "0.5", None, 10**400)
    for bad_g in bad_p4_gains:
        with pytest.raises(ValueError, match="speaker_passthrough_gain"):
            pack_4ch_pcm16([(0.5, -0.5)], [(0.25, -0.25)], speaker_passthrough_gain=bad_g)
    ok_p4 = pack_4ch_pcm16([(0.5, -0.5)], [(0.25, -0.25)], speaker_passthrough_gain=2.0)
    assert struct.unpack("<4h", ok_p4)[:2] == (32767, -32767)
    nan_p4 = pack_4ch_pcm16([(0.5, -0.5)], [(0.25, -0.25)], speaker_passthrough_gain=float("nan"))
    assert struct.unpack("<4h", nan_p4)[:2] == (0, 0)


@pytest.mark.unit
def test_w1_f12_zero_pii_sanitize_audio_error_and_wiring() -> None:
    """F-12: sanitize_audio_error scrubs paths/spaces/UNC/POSIX/PnP/MAC/BiDi, preserves prose."""
    cases: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
        (
            r"Load C:\Users\John Doe\AppData\Local\foo.dll failed",
            ("John", "Doe", "AppData", "foo.dll"),
            ("<path>", "Load", "failed"),
        ),
        (
            r'Open "C:\Users\John Doe\my audio.wav" error',
            ("John", "Doe", "my audio.wav"),
            ('"<path>"', "Open", "error"),
        ),
        (
            r"Share \\fileserver\user share\John Doe\clip.dll offline",
            ("fileserver", "John", "clip.dll"),
            ("<path>", "Share", "offline"),
        ),
        (
            "Posix /Users/John Doe/Library/a.so and /home/jane doe/cfg.ini",
            ("John", "jane", "a.so", "cfg.ini"),
            ("<path>", "Posix"),
        ),
        (
            r"PnP HID#VID_054C&PID_0CE6#7&1234 USB#VID_054C&PID_0DF2#1 BTHENUM\Dev_1234",
            ("VID_054C", "BTHENUM", "1234"),
            ("<path>", "PnP"),
        ),
        (
            "MAC AA:BB:CC:DD:EE:FF link_aa-bb-cc-dd-ee-ff_err",
            ("AA:BB", "aa-bb"),
            ("<mac>", "MAC"),
        ),
        (
            r"Failed at C:\Program Files (x86)\MyApp\alice_secret.dll now",
            ("Program", "Files", "(x86)", "MyApp", "alice_secret.dll"),
            ("Failed at <path> now",),
        ),
        (
            r"Failed at C:\Users\Alice (Work)\foo.dll now",
            ("Alice", "Work", "foo.dll"),
            ("Failed at <path> now",),
        ),
        (
            r"err_C:\Users\Alice\secret.dll failed",
            ("Alice", "secret.dll"),
            ("err_<path> failed",),
        ),
        (
            r"PnP SWD\MMDEVAPI\{0.0.0.00000000}.{1234} BTHLEDEVICE\Dev_1 HDAUDIO\FUNC_01",
            ("SWD", "MMDEVAPI", "BTHLEDEVICE", "HDAUDIO", "FUNC_01"),
            ("<path>", "PnP"),
        ),
        (
            "BT aabbccddeeff and aabb.ccdd.eeff and DEV_AABBCCDDEEFF",
            ("aabbccddeeff", "aabb.ccdd.eeff", "AABBCCDDEEFF"),
            ("BT <mac> and <mac> and DEV_<mac>",),
        ),
        (
            "ctrl\x00\x1f\x7f\x85\u061c\u200b\u200e\u200f\u2028\u2029\u202e\u2066\ufeffclean\u2069",
            (
                "\x00", "\x1f", "\x7f", "\x85", "\u061c", "\u200b", "\u200e",
                "\u200f", "\u2028", "\u2029", "\u202e", "\u2066", "\u2069", "\ufeff",
            ),
            ("ctrl", "clean"),
        ),
    )
    for raw, forbidden, required in cases:
        got = wc.sanitize_audio_error(raw)
        for tok in forbidden:
            assert tok not in got, f"PII/ctrl {tok!r} leaked in {got!r}"
        for tok in required:
            assert tok in got, f"Expected {tok!r} missing in {got!r}"

    # Outer prose parentheses stay intact around scrubbed paths
    assert wc.sanitize_audio_error(r"Check (see C:\foo.dll) ok") == "Check (see <path>) ok"
    assert (
        wc.sanitize_audio_error(r"Check (see C:\Users\Alice (Work)\foo.dll) ok")
        == "Check (see <path>) ok"
    )
    assert wc.sanitize_audio_error(" \x00\u202e ", fallback="Safe fallback") == "Safe fallback"
    for normal in (
        "render open boom",
        "IAudioClient::Initialize failed: 0x88890004",
        "UUID 550e8400-e29b-41d4-a716-446655440000 HR 0x88890004",
        "No active DualSense WASAPI render endpoint (VID_054C&PID_0CE6/0DF2)",
        "Access denied",
    ):
        assert wc.sanitize_audio_error(normal) == normal

    # ReDoS timing guard (< 50ms on 5k-char adversarial strings)
    for adv in (
        "C:\\" + "a " * 2500,
        "C:\\" + "(x) " * 1250,
        "aabbccddeeff " * 400,
    ):
        t_start = time.perf_counter()
        _ = wc.sanitize_audio_error(adv)
        assert time.perf_counter() - t_start < 0.05

    # Wired in endpoint_volume, live_stream, and channel_test
    pii_msg = r"Fail C:\Users\John Doe\AppData\ds.dll AA:BB:CC:DD:EE:FF"
    ev_clean = ev._sanitize_error_text(pii_msg)
    assert "John" not in ev_clean and "AA:BB" not in ev_clean

    w = ls.LiveAudioHapticsWorker()
    w._record_worker_error("usb_4ch", pii_msg)
    assert "John" not in (w.get_status().last_error or "")
    w._enter_reconnecting("usb_4ch", pii_msg, False)
    assert "John" not in (w.get_status().last_error or "")

    r_usb = ct.run_channel_test_burst(
        "vcm_left", connection_mode="usb", connected=True,
        usb_render_factory=lambda: _ScriptUsbRender(open_exc=OSError(pii_msg)),
        duration_ms=60,
    )
    assert not r_usb["played"] and "John" not in r_usb["reason"] and "AA:BB" not in r_usb["reason"]

    class _FailBt(_ScriptBtSink):
        def prime_bt_audio(self) -> bytes:
            raise OSError(pii_msg)

    r_bt = ct.run_channel_test_burst(
        "vcm_left", connection_mode="bluetooth", connected=True,
        bt_sink=_FailBt(), bt_pace=False, duration_ms=60,
    )
    assert not r_bt["played"] and "John" not in r_bt["reason"] and "AA:BB" not in r_bt["reason"]


@allow_mock("WAIVER-037")
@pytest.mark.unit
def test_w1_channel_test_and_endpoint_volume_branch_completeness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cover channel_test targets/tails/stalls/cancels and endpoint_volume mock/win32 paths."""
    # 1. channel_test: all 5 targets + validation edge cases + USB stall/tail/close/cancel + BT
    for tgt in ("vcm_left", "vcm_right", "vcm_both", "usb_speaker_left", "usb_speaker_right"):
        spk, vcm = ct.generate_channel_test_frames(tgt, duration_ms=50, gain=0.5)
        assert len(spk) == len(vcm) == 2400 and spk[0] == (0.0, 0.0) and vcm[0] == (0.0, 0.0)
        assert spk[-1] == (0.0, 0.0) and vcm[-1] == (0.0, 0.0)

    bad_ct_calls: tuple[Callable[[], Any], ...] = (
        lambda: ct.generate_channel_test_frames("vcm_left", duration_ms=True),
        lambda: ct.generate_channel_test_frames("vcm_left", duration_ms=10),
        lambda: ct.generate_channel_test_frames(
            "vcm_left", sample_rate=8_000, frequency_hz=4_000.0
        ),
        lambda: ct.play_usb_4ch_burst([(0.1, 0.1)], [(0.1, 0.1)], stall_timeout_s=True),
        lambda: ct.play_usb_4ch_burst([(0.1, 0.1)], [(0.1, 0.1)], stall_timeout_s=10**400),
        lambda: ct.play_usb_4ch_burst([(0.1, 0.1)], [(0.1, 0.1)], stall_timeout_s=0.0),
        lambda: ct.play_usb_4ch_burst([(0.1, 0.1)], [(0.1, 0.1)], drain_tail="yes"),  # type: ignore[arg-type]
        lambda: ct.play_usb_4ch_burst([(0.1, 0.1)], [(0.1, 0.1)], max_wall_seconds=-1.0),
    )
    for bad_call in bad_ct_calls:
        with pytest.raises(ValueError):
            bad_call()

    assert ct.play_usb_4ch_burst([], []) == (0, "")
    cancel_pre = threading.Event()
    cancel_pre.set()
    assert ct.play_usb_4ch_burst([(0.1, 0.1)], [(0.1, 0.1)], cancel_event=cancel_pre) == (0, "")
    assert ct.play_bt_0x32_burst([], _ScriptBtSink()) == 0
    assert ct.play_bt_0x32_burst([(0.1, 0.1)], _ScriptBtSink(), cancel_event=cancel_pre) == 0

    class _CancelOnPrimeBt(_ScriptBtSink):
        def prime_bt_audio(self) -> bytes:
            cancel_prime.set()
            return super().prime_bt_audio()

    cancel_prime = threading.Event()
    assert ct.play_bt_0x32_burst(
        [(0.1, 0.1)] * 512, _CancelOnPrimeBt(), cancel_event=cancel_prime
    ) == 0

    class _StallCloseSink(_ScriptUsbRender):
        buffer_frames = 960

        def write_frames(
            self, stereo_frames: _Frames, vcm_frames: _Frames, *, speaker_gain: float = 0.0
        ) -> int:
            _ = stereo_frames, vcm_frames, speaker_gain
            return 0

        def close(self) -> None:
            super().close()
            raise OSError("close err")

    r_stall = ct.run_channel_test_burst(
        "usb_speaker_left", connection_mode="usb", connected=True, duration_ms=50,
        usb_render_factory=_StallCloseSink,
    )
    assert not r_stall["played"] and r_stall["backend"] == "usb_4ch_unavailable"

    class _TailOkSink(_ScriptUsbRender):
        buffer_frames = 480

    r_ok_usb = ct.run_channel_test_burst(
        "vcm_both", connection_mode="usb", connected=True, duration_ms=50,
        usb_render_factory=_TailOkSink,
    )
    assert r_ok_usb["played"] and r_ok_usb["backend"] == "usb_4ch"
    r_ok_bt = ct.run_channel_test_burst(
        "vcm_right", connection_mode="bluetooth", connected=True, duration_ms=50,
        bt_sink=_ScriptBtSink(), bt_pace=False,
    )
    assert r_ok_bt["played"] and r_ok_bt["backend"] == "bt_0x32"
    assert ct._sleep_interruptible(0.0, None) is False
    assert ct._sleep_interruptible(0.0, cancel_pre) is True

    # 2. endpoint_volume: MockAudioEndpointController + WindowsEndpointVolumeController edges
    m_on = ev.MockAudioEndpointController(master_volume=0.4, master_muted=False, mic_muted=True)
    assert m_on.get_master_volume() == pytest.approx(0.4)
    assert m_on.set_master_volume(1.5) == 1.0
    assert m_on.step_master_volume(-0.25) == pytest.approx(0.75)
    assert m_on.get_master_mute() is False and m_on.set_master_mute(True) is True
    assert m_on.toggle_master_mute() is False
    assert m_on.get_mic_mute() is True and m_on.set_mic_mute(False) is False
    assert m_on.toggle_mic_mute() is True
    assert m_on.get_status().to_dict()["available"] is True

    m_off = ev.MockAudioEndpointController(render_available=False, capture_available=False)
    assert m_off.get_master_volume() == 0.0 and m_off.get_master_mute() is False
    assert m_off.get_mic_mute() is False and m_off.get_status().available is False

    for bad_ev in (
        lambda: ev.validate_bool("b", 1),
        lambda: ev.validate_finite_float("f", True),
        lambda: ev.validate_finite_float("f", 10**400),
        lambda: ev.validate_finite_float("f", float("nan")),
    ):
        with pytest.raises(ValueError):
            bad_ev()

    c_lin = ev.WindowsEndpointVolumeController(_platform="linux")
    assert c_lin.get_master_volume() == 0.0 and c_lin.set_master_volume(0.5) == 0.0
    assert c_lin.get_master_mute() is False and c_lin.set_master_mute(True) is False
    assert c_lin.get_mic_mute() is False and c_lin.set_mic_mute(True) is False
    assert c_lin.get_status().available is False

    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "linux")
        assert isinstance(
            ev.create_default_audio_endpoint_controller(), ev.MockAudioEndpointController
        )
        mp.setattr(sys, "platform", "win32")
        assert isinstance(
            ev.create_default_audio_endpoint_controller(), ev.WindowsEndpointVolumeController
        )

    ole_bad = _FakeOle32(coinit_hr=_E_OOM_S)
    c_bad = ev.WindowsEndpointVolumeController(_platform="win32", _ole32_loader=_const(ole_bad))
    assert c_bad.get_master_volume() == 0.0 and "0x8007000E" in (c_bad._last_error or "")
    c_bad._release_ptr(0)
    custom_rel: list[int] = []

    def _custom_rel_fn(p: int) -> int:
        custom_rel.append(p)
        return 0

    c_vrel = ev.WindowsEndpointVolumeController(
        _platform="win32",
        _vtable_resolver=lambda _p, _s, *_a: _custom_rel_fn,
    )
    c_vrel._release_ptr(0x5555)
    assert custom_rel == [0x5555]
