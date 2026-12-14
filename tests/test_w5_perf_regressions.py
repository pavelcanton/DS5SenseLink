"""Wave 5 Track 1 (PERF-01..PERF-09) performance & safety invariant regression suite."""

from __future__ import annotations

import ctypes
import math
import struct
import subprocess
import sys
from ctypes import wintypes
from typing import Any
from unittest.mock import patch

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge import cli
from dualsense_bridge.audio import wasapi_com as wc
from dualsense_bridge.audio import wasapi_ctypes as wct
from dualsense_bridge.audio.haptics import AudioToHapticsProcessor, HapticsConfig
from dualsense_bridge.core.game_detector import GameDetector
from dualsense_bridge.core.health_bench import ControllerHealthBench
from dualsense_bridge.core.trigger_detents import (
    _DECAY_MULT,
    TriggerDetentConfig,
    TriggerVcmDetentSynthesizer,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    validate_raw_trigger_block,
)
from dualsense_bridge.telemetry.models import TelemetryFrame
from dualsense_bridge.telemetry.receivers import (
    _SHM_UNCHANGED,
    _PersistentWin32ShmView,
)
from dualsense_bridge.transport._win32_enum import (
    _is_known_non_sony_hid_path,
    _query_hid_device_info,
)
from dualsense_bridge.transport._win32_session import (
    _HidSession,
    _session_read_raw,
    _session_write_raw,
)


@pytest.mark.unit
def test_w5_perf01_dsp_nonfinite_parity_and_detent_phasor() -> None:
    """PERF-01: +-inf/NaN -> 0.0 parity across fused DSP, render packers, and detent phasor."""
    cfg = HapticsConfig()
    p_planar = AudioToHapticsProcessor(cfg)
    p_stereo = AudioToHapticsProcessor(cfg)
    samples = [
        (0.25, -0.25),
        (float("inf"), float("-inf")),
        (float("nan"), 0.5),
        (-2.0, 2.0),
        (0.1, -0.1),
    ]
    vl, vr = p_planar.process_to_vcm_planar([a for a, _ in samples], [b for _, b in samples])
    stereo_out = p_stereo.process_to_vcm_stereo(samples)
    assert len(vl) == len(stereo_out)
    for idx, (sl, sr) in enumerate(stereo_out):
        assert math.isfinite(vl[idx]) and math.isfinite(vr[idx])
        assert vl[idx] == pytest.approx(sl, abs=1e-12)
        assert vr[idx] == pytest.approx(sr, abs=1e-12)

    # Render packers preserve +-inf/NaN -> 0.0
    fmt_f32 = wct.WasapiRenderFormat(4, 48_000, 32, "float32")
    fmt_i16 = wct.WasapiRenderFormat(4, 48_000, 16, "pcm16")
    raw_f32 = wct.pack_render_frames(
        [(float("inf"), float("-inf"))], [(float("nan"), float("inf"))], fmt_f32, speaker_gain=0.5
    )
    assert struct.unpack("<4f", raw_f32) == (0.0, 0.0, 0.0, 0.0)
    raw_i16 = wct.pack_render_frames(
        [(float("inf"), float("-inf"))], [(float("nan"), float("-inf"))], fmt_i16, speaker_gain=0.5
    )
    assert struct.unpack("<4h", raw_i16) == (0, 0, 0, 0)

    # Detent phasor idle identity fast-path & damped phasor parity vs exact exp*sin
    det = TriggerVcmDetentSynthesizer(
        TriggerDetentConfig(
            enabled=True,
            detent_positions=(128,),
            pulse_hz=120.0,
            pulse_ms=12.0,
            strength=0.7,
        )
    )
    idle_vcm = [(0.1, -0.1)] * 64
    assert det.mix_into_vcm(idle_vcm) is idle_vcm  # trusted idle zero-copy identity

    det.ingest_input(InputState(l2=0, r2=0), now=1.0)
    det.ingest_input(InputState(l2=200, r2=0), now=1.05)
    out = det.mix_into_vcm([(0.0, 0.0)] * 256, sample_rate=48_000)
    decay = _DECAY_MULT / 0.012
    max_err = max(
        abs(
            out[i][0]
            - math.tanh(
                0.7
                * math.exp(-decay * (i / 48_000.0))
                * math.sin(2.0 * math.pi * 120.0 * (i / 48_000.0))
            )
        )
        for i in range(256)
    )
    assert max_err < 1e-12

    # High sample rate (>96kHz) fallback still produces finite exact wave
    det_hi = TriggerVcmDetentSynthesizer(
        TriggerDetentConfig(enabled=True, detent_positions=(128,), pulse_hz=120.0)
    )
    det_hi.ingest_input(InputState(l2=0, r2=0), now=2.0)
    det_hi.ingest_input(InputState(l2=200, r2=0), now=2.05)
    hi_out = det_hi.mix_into_vcm([(0.0, 0.0)] * 32, sample_rate=192_000)
    assert all(math.isfinite(a) and math.isfinite(b) for a, b in hi_out)
    assert any(abs(a) > 0.05 for a, _ in hi_out)


@pytest.mark.unit
def test_w5_perf05_trigger_opcode_firewall_preserved_with_cache() -> None:
    """PERF-05: Trigger Opcode Firewall blocks 0xFC..0xFE & legacy opcodes even with LRU cache."""
    # Warm LRU cache with safe presets first
    for effect in TRIGGER_PRESETS.values():
        block = effect.encode()
        assert len(block) == 11
    assert (
        TRIGGER_PRESETS["heavy_rifle"].encode() == TRIGGER_PRESETS["heavy_rifle"].encode()
    )
    # Raw forbidden opcodes (252, 253, 254 and legacy 0x01/0x02/0x06) MUST raise ValueError
    for bad_op in (0x01, 0x02, 0x06, 252, 253, 254):
        raw = bytes([bad_op]) + bytes(10)
        with pytest.raises(ValueError):
            validate_raw_trigger_block(raw)
        cmd = OutputCommand(right_trigger=TriggerEffect(mode="off"))
        # Inject raw trigger block via official build functions
        usb_pkt = build_usb_output_report(cmd)
        bt_pkt = build_bt_output_report(cmd)
        assert len(usb_pkt) == 48 and len(bt_pkt) == 78


@allow_mock("WAIVER-114")
@pytest.mark.unit
def test_w5_perf03_uaf_irp_quarantine_replaces_reusable_buffers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PERF-03: Reusable session I/O buffers are detached and replaced on orphaned IRP."""
    import dualsense_bridge.transport._win32_session as ws

    session = _HidSession(
        handle=10, read_event=11, write_event=12, hid=None, kernel32=object(),
        get_last_error=lambda: 0,
    )
    orphaned_calls: list[str] = []

    def _ok_io(**kwargs: Any) -> tuple[bool, int, int, bool]:
        buf = kwargs["pinned_buf"]
        buf[0] = 0x01
        return True, len(buf), 0, False

    monkeypatch.setattr(ws, "_execute_overlapped_io", _ok_io)
    raw1, disc1 = _session_read_raw(session, 64, 5, on_orphan=lambda: orphaned_calls.append("r"))
    assert raw1 is not None and not disc1
    buf_before = session.read_buf
    ol_before = session.read_ol
    # Normal second read reuses exact buffer & OVERLAPPED
    raw2, _ = _session_read_raw(session, 64, 5, on_orphan=lambda: orphaned_calls.append("r"))
    assert raw2 is not None and session.read_buf is buf_before and session.read_ol is ol_before

    # Simulated orphan detaches read_buf/read_ol so kernel DMA can never alias reused memory
    def _orphan_io(**kwargs: Any) -> tuple[bool, int, int, bool]:
        kwargs["on_orphan"]()
        return False, 0, 995, False

    monkeypatch.setattr(ws, "_execute_overlapped_io", _orphan_io)
    _session_read_raw(session, 64, 5, on_orphan=lambda: orphaned_calls.append("r"))
    assert orphaned_calls == ["r"]
    assert session.read_buf is None and session.read_ol is None

    # Next read allocates a brand-new buffer distinct from the orphaned one
    monkeypatch.setattr(ws, "_execute_overlapped_io", _ok_io)
    _session_read_raw(session, 64, 5, on_orphan=lambda: None)
    assert session.read_buf is not None and session.read_buf is not buf_before

    # Same quarantine replacement check for write_buf / write_ol
    ok_w1, _, _ = _session_write_raw(session, b"\x02" + bytes(47), 48, on_orphan=lambda: None)
    assert ok_w1 is True
    wbuf_before = session.write_buf
    monkeypatch.setattr(ws, "_execute_overlapped_io", _orphan_io)
    ok_w2, err_w2, _ = _session_write_raw(
        session, b"\x02" + bytes(47), 48, on_orphan=lambda: orphaned_calls.append("w")
    )
    assert ok_w2 is False and err_w2 == 995
    assert session.write_buf is None and session.write_ol is None
    monkeypatch.setattr(ws, "_execute_overlapped_io", _ok_io)
    _session_write_raw(session, b"\x02" + bytes(47), 48, on_orphan=lambda: None)
    assert session.write_buf is not None and session.write_buf is not wbuf_before


@pytest.mark.unit
def test_w5_perf04_health_bench_deterministic_exact_cache() -> None:
    """PERF-04: health_bench exact cache has 0 staleness and isolates caller mutation."""
    bench = ControllerHealthBench(window_size=64)
    bench.record_sample(InputState(lx=128, ly=128, sensor_timestamp=10_000), host_monotonic_s=1.0)
    m1 = bench.get_metrics()
    assert m1["sample_count"] == 1
    m1["sample_count"] = 999  # Mutating returned copy must not poison cache
    m2 = bench.get_metrics()
    assert m2["sample_count"] == 1
    # Immediate next sample invalidates exact cache with zero wall-clock delay
    bench.record_sample(InputState(lx=255, ly=128, sensor_timestamp=13_000), host_monotonic_s=1.001)
    m3 = bench.get_metrics()
    assert m3["sample_count"] == 2
    assert m3["sticks"]["left"]["sectors_covered"] >= 1


@allow_mock("WAIVER-114")
@pytest.mark.unit
def test_w5_perf02_ecoqos_refcount_teardown(monkeypatch: pytest.MonkeyPatch) -> None:
    """PERF-02: Refcounted 1ms timer + Win11 EcoQoS opt-out transitions cleanly 0->1->2->1->0."""
    monkeypatch.setattr(sys, "platform", "win32")
    events: list[tuple[str, int]] = []

    class _FakeWinmm:
        class _Fn:
            def __init__(self, tag: str) -> None:
                self._tag = tag
                self.argtypes: list[Any] = []
                self.restype: Any = None

            def __call__(self, p: int) -> int:
                events.append((self._tag, int(p)))
                return 0

        def __init__(self) -> None:
            self.timeBeginPeriod = self._Fn("begin")
            self.timeEndPeriod = self._Fn("end")

    class _FakeK32:
        class _GetProc:
            argtypes: list[Any] = []
            restype: Any = None

            def __call__(self) -> int:
                return 0xCAFE

        class _SetInfo:
            argtypes: list[Any] = []
            restype: Any = None

            def __call__(self, _h: Any, info_cls: int, state_ptr: Any, _sz: int) -> bool:
                st_cls = wc._ProcessPowerThrottlingState
                st = ctypes.cast(state_ptr, ctypes.POINTER(st_cls)).contents
                events.append((f"power_{info_cls}", int(st.ControlMask)))
                return True

        def __init__(self) -> None:
            self.GetCurrentProcess = self._GetProc()
            self.SetProcessInformation = self._SetInfo()

    fake_winmm, fake_k32 = _FakeWinmm(), _FakeK32()
    monkeypatch.setattr(wc, "_TIMER_REFCOUNT", 0)
    monkeypatch.setattr(wc, "_TIMER_WINMM_DLL", None)
    monkeypatch.setattr(wc, "_TIMER_K32_DLL", None)
    monkeypatch.setattr(wc, "_TIMER_POWER_OPTED_OUT", False)
    monkeypatch.setattr(
        wc, "_load_system_dll", lambda name: fake_winmm if name == "winmm" else fake_k32
    )
    assert wc.acquire_high_res_timer_1ms() is True
    assert wc.acquire_high_res_timer_1ms() is True
    assert events == [("begin", 1), ("power_4", 0x4)]
    wc.release_high_res_timer_1ms()
    assert events == [("begin", 1), ("power_4", 0x4)]  # refcount 2->1 keeps active
    wc.release_high_res_timer_1ms()
    assert events == [("begin", 1), ("power_4", 0x4), ("power_4", 0), ("end", 1)]


@allow_mock("WAIVER-114")
@pytest.mark.unit
def test_w5_perf07_lazy_cli_imports_monkeypatches_and_lazy_catalog() -> None:
    """PERF-07: cli import defers heavy modules, preserves seams, and GAME_CATALOG is lazy."""
    probe_code = (
        "import sys, dualsense_bridge.cli\n"
        "heavy = ('multiprocessing', 'asyncio', 'webbrowser', 'aiohttp', 'pydantic',\n"
        "         'dualsense_bridge.audio', 'dualsense_bridge.doctor',\n"
        "         'dualsense_bridge.transport')\n"
        "loaded = [m for m in heavy if m in sys.modules]\n"
        "assert not loaded, f'Eagerly imported: {loaded}'\n"
    )
    res = subprocess.run(  # noqa: S603
        [sys.executable, "-c", probe_code], capture_output=True, text=True, check=False, timeout=15
    )
    assert res.returncode == 0, res.stderr

    # Verify CLI monkeypatch seams resolve cleanly
    with patch("dualsense_bridge.cli.asyncio.run", side_effect=lambda c: c.close()):
        assert cli.main(["serve", "--mock", "--no-browser", "--udp-port", "0"]) == 0
    with (
        patch(
            "dualsense_bridge.web._client_discovery.launch_chromium_app_window",
            return_value=False,
        ),
        patch("dualsense_bridge.cli.webbrowser.open") as mock_open,
    ):
        cli._announce_server_ready("127.0.0.1", 8765, "DS5", open_browser=True)
        mock_open.assert_called_once_with("http://127.0.0.1:8765")

    # Fresh subprocess verifies core/__init__ + game_detector keep GAME_CATALOG truly lazy
    lazy_cat_code = (
        "import dualsense_bridge.core.game_detector as gd\n"
        "assert 'GAME_CATALOG' not in gd.__dict__\n"
        "assert gd._load_bundled_game_catalog.cache_info().currsize == 0\n"
        "cat = gd.GAME_CATALOG\n"
        "assert len(cat) >= 50 and gd._load_bundled_game_catalog.cache_info().currsize == 1\n"
        "from dualsense_bridge.core import GAME_CATALOG as CORE_CAT\n"
        "assert CORE_CAT == cat\n"
    )
    res_cat = subprocess.run(  # noqa: S603
        [sys.executable, "-c", lazy_cat_code],
        capture_output=True, text=True, check=False, timeout=15,
    )
    assert res_cat.returncode == 0, res_cat.stderr

    # Verify GameDetector accepts explicit empty catalog without forcing bundled load
    class _NullProbe:
        def get_foreground_exe(self) -> str | None:
            return None

    det_empty = GameDetector(probe=_NullProbe(), catalog=())
    assert det_empty.catalog == ()
    import dualsense_bridge.core.game_detector as gd

    assert len(gd.GAME_CATALOG) >= 50


@allow_mock("WAIVER-114")
@pytest.mark.unit
def test_w5_perf08_hid_vid_filter_unrolled_telemetry_and_shm_precheck(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PERF-08: VID filter preserves synthetic paths; unrolled TelemetryFrame & SHM pre-check."""
    assert _is_known_non_sony_hid_path(r"\\?\hid#vid_046d&pid_c52b#1") is True
    assert _is_known_non_sony_hid_path(r"\\?\hid#{00001124}_vid&0002045e_pid&02e0") is True
    assert _is_known_non_sony_hid_path(r"\\?\hid#vid_054c&pid_0ce6#1") is False
    assert _is_known_non_sony_hid_path(r"\\?\hid#{00001124}_vid&0002054c_pid&0df2") is False
    assert _is_known_non_sony_hid_path(r"\\?\hid#fail_prep") is False

    create_calls: list[str] = []

    class _SpyK32:
        def CreateFileW(self, path: str, *_a: Any) -> int:  # noqa: N802
            create_calls.append(path)
            return 0

    fake_hid: Any = object()
    spy_k32: Any = _SpyK32()
    _query_hid_device_info(r"\\?\hid#vid_046d&pid_c52b#skip", fake_hid, spy_k32)
    _query_hid_device_info(r"\\?\hid#fail_prep", fake_hid, spy_k32)
    assert create_calls == [r"\\?\hid#fail_prep"]

    # Unrolled TelemetryFrame validation & NaN/Inf/-0.0/overflow sanitization
    f = TelemetryFrame(
        source="forza",
        speed_kmh=float("nan"),
        rpm=float("inf"),
        max_rpm=float("-inf"),
        impact_g=-0.0,
        throttle=float("nan"),
        brake=float("inf"),
        brake_pressure=-0.0,
        wheel_slip_front=1.8,
        wheel_slip_rear=-0.5,
        kerb_vibration=10**400,
    )
    assert f.speed_kmh == 0.0 and f.rpm == 0.0 and f.max_rpm == 8000.0
    assert math.copysign(1.0, f.impact_g) > 0.0 and math.copysign(1.0, f.brake_pressure) > 0.0
    assert f.throttle == 0.0 and f.brake == 0.0 and f.wheel_slip_front == 1.0
    assert f.wheel_slip_rear == 0.0 and f.kerb_vibration == 0.0
    with pytest.raises(ValueError):
        TelemetryFrame(source="bad_sim")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        TelemetryFrame(source="forza", gear=True)
    with pytest.raises(TypeError):
        TelemetryFrame(source="forza", abs_active=1)  # type: ignore[arg-type]

    # Zero-copy Win32 SHM counter pre-check
    backing = ctypes.create_string_buffer(800)
    struct.pack_into("<i", backing, 0, 42)
    addr = ctypes.addressof(backing)

    class _FakeShmK32:
        def OpenFileMappingW(self, *_a: Any) -> int:  # noqa: N802
            return 0x101

        def MapViewOfFile(self, *_a: Any) -> int:  # noqa: N802
            return addr

        def UnmapViewOfFile(self, *_a: Any) -> bool:  # noqa: N802
            return True

        def CloseHandle(self, *_a: Any) -> bool:  # noqa: N802
            return True

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        "dualsense_bridge.telemetry.receivers._get_kernel32_shm", lambda: _FakeShmK32()
    )
    view = _PersistentWin32ShmView(r"Local\acpmf_physics", 800, seqlock_slice=(0, 4))
    try:
        assert view.read_if_changed(42, now=1.0) is _SHM_UNCHANGED
        struct.pack_into("<i", backing, 0, 43)
        raw = view.read_if_changed(42, now=1.1)
        assert isinstance(raw, bytes) and len(raw) == 800
        assert int.from_bytes(raw[:4], "little", signed=True) == 43
    finally:
        view.close()


@allow_mock("WAIVER-114")
@pytest.mark.unit
def test_w5_perf09_iaudioclient3_opt_in_release_and_three_tier_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PERF-09: IAudioClient3 low-latency opt-in, COM release, padding cap & 3-tier fallback."""
    monkeypatch.setattr(sys, "platform", "win32")
    _wfn = ctypes.WINFUNCTYPE
    _long, _vp, _dw, _u32, _i64 = (
        ctypes.c_long, ctypes.c_void_p, wintypes.DWORD, wintypes.UINT, ctypes.c_int64
    )
    _p = ctypes.POINTER
    _e_fail = -0x7FFF_BFFB
    _e_noiface = -0x7FFF_BFFE

    class _Obj:
        def __init__(self, slots: dict[int, tuple[Any, Any]], n_slots: int = 24) -> None:
            self.refcount = 1
            self._cbs: list[Any] = []
            self._vt = (ctypes.c_void_p * n_slots)()
            rel = _wfn(wintypes.ULONG, _vp)(self._rel)
            self._cbs.append(rel)
            self._vt[2] = ctypes.cast(rel, _vp).value
            for idx, (proto, fn) in slots.items():
                cb = proto(fn)
                self._cbs.append(cb)
                self._vt[idx] = ctypes.cast(cb, _vp).value
            self._cell = _vp(ctypes.addressof(self._vt))
            self.ptr = ctypes.addressof(self._cell)

        def _rel(self, _s: int) -> int:
            self.refcount -= 1
            return max(0, self.refcount)

    mix_fmt = wc.WaveFormatExtensible(
        Format=wc.WaveFormatEx(wc.WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 768_000, 16, 32, 22),
        wValidBitsPerSample=32, dwChannelMask=0x0033, SubFormat=wc.KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    )
    mix_buf = ctypes.create_string_buffer(bytes(mix_fmt), ctypes.sizeof(mix_fmt))
    ren_buf = ctypes.create_string_buffer(4096 * 16)

    @allow_mock("WAIVER-114")
    def _run_scenario(
        *, ac3_mode: str, ev_init_ok: bool
    ) -> tuple[wct.Win32WasapiDualSenseRender, dict[str, Any]]:
        state: dict[str, Any] = {
            "objs": [], "events": set(), "next_evt": 0x9000, "flags": [], "ac3_flags": [],
            "padding": 0, "buf_frames": 1056, "wait_calls": 0,
        }

        class _Ole:
            def CoInitializeEx(self, *_a: Any) -> int:  # noqa: N802
                return 0

            def CoUninitialize(self) -> None:  # noqa: N802
                pass

            def CoTaskMemFree(self, _p: Any) -> None:  # noqa: N802
                pass

        class _K32:
            def CreateEventW(self, *_a: Any) -> int:  # noqa: N802
                state["next_evt"] += 1
                state["events"].add(state["next_evt"])
                return int(state["next_evt"])

            def WaitForSingleObject(self, h: int, _ms: int) -> int:  # noqa: N802
                state["wait_calls"] += 1
                state["padding"] = 0
                return 0 if h in state["events"] else 0xFFFFFFFF

            def CloseHandle(self, h: int) -> bool:  # noqa: N802
                state["events"].discard(h)
                return True

        def _make_render_svc() -> _Obj:
            def _gb(_s: int, _n: int, pp: Any) -> int:
                ctypes.cast(pp, _p(_vp)).contents.value = ctypes.addressof(ren_buf)
                return 0

            obj = _Obj({
                3: (_wfn(_long, _vp, _u32, _p(_vp)), _gb),
                4: (_wfn(_long, _vp, _u32, _dw), lambda _s, _n, _f: 0),
            })
            state["objs"].append(obj)
            return obj

        def _make_client() -> _Obj:
            def _qi(_s: int, riid_p: Any, out_pp: Any) -> int:
                if ac3_mode == "none":
                    return _e_noiface
                riid = ctypes.cast(riid_p, _p(wc.ComGuid)).contents.to_bytes()
                if riid != wc.IID_IAUDIO_CLIENT3.to_bytes():
                    return _e_noiface

                def _get_per(_s2: int, _f: Any, d: Any, fu: Any, mn: Any, mx: Any) -> int:
                    ctypes.cast(d, _p(_u32)).contents.value = 480
                    ctypes.cast(fu, _p(_u32)).contents.value = 40
                    ctypes.cast(mn, _p(_u32)).contents.value = 280
                    ctypes.cast(mx, _p(_u32)).contents.value = 960
                    return 0

                def _init3(_s2: int, fl: int, per: int, _f: Any, _g: Any) -> int:
                    state["ac3_flags"].append((int(fl), int(per)))
                    return 0 if ac3_mode == "ok" else _e_fail

                ac3 = _Obj({
                    18: (_wfn(_long, _vp, _vp, _p(_u32), _p(_u32), _p(_u32), _p(_u32)), _get_per),
                    20: (_wfn(_long, _vp, _dw, _u32, _vp, _vp), _init3),
                })
                state["objs"].append(ac3)
                ctypes.cast(out_pp, _p(_vp)).contents.value = ac3.ptr
                return 0

            def _init(_s: int, _sh: int, fl: int, _d: int, _p2: int, _f: Any, _g: Any) -> int:
                state["flags"].append(int(fl))
                if (fl & wc.AUDCLNT_STREAMFLAGS_EVENTCALLBACK) and not ev_init_ok:
                    return _e_fail
                return 0

            def _gbs(_s: int, out_p: Any) -> int:
                ctypes.cast(out_p, _p(_u32)).contents.value = state["buf_frames"]
                return 0

            def _gpad(_s: int, out_p: Any) -> int:
                ctypes.cast(out_p, _p(_u32)).contents.value = state["padding"]
                return 0

            def _gmix(_s: int, out_pp: Any) -> int:
                ctypes.cast(out_pp, _p(_vp)).contents.value = ctypes.addressof(mix_buf)
                return 0

            def _gsvc(_s: int, _r: Any, out_pp: Any) -> int:
                ctypes.cast(out_pp, _p(_vp)).contents.value = _make_render_svc().ptr
                return 0

            cli_obj = _Obj({
                0: (_wfn(_long, _vp, _p(wc.ComGuid), _p(_vp)), _qi),
                3: (_wfn(_long, _vp, ctypes.c_int, _dw, _i64, _i64, _vp, _vp), _init),
                4: (_wfn(_long, _vp, _p(_u32)), _gbs),
                6: (_wfn(_long, _vp, _p(_u32)), _gpad),
                8: (_wfn(_long, _vp, _p(_vp)), _gmix),
                10: (_wfn(_long, _vp), lambda _s: 0),
                11: (_wfn(_long, _vp), lambda _s: 0),
                13: (_wfn(_long, _vp, _vp), lambda _s, _e: 0),
                14: (_wfn(_long, _vp, _p(wc.ComGuid), _p(_vp)), _gsvc),
            })
            state["objs"].append(cli_obj)
            return cli_obj

        def _make_dev() -> _Obj:
            def _act(_s: int, _i: Any, _c: int, _p2: Any, out_pp: Any) -> int:
                ctypes.cast(out_pp, _p(_vp)).contents.value = _make_client().ptr
                return 0

            dev = _Obj({3: (_wfn(_long, _vp, _p(wc.ComGuid), _dw, _vp, _p(_vp)), _act)})
            state["objs"].append(dev)
            return dev

        def _get_dev(_s: int, _id: Any, pp: Any) -> int:
            ctypes.cast(pp, _p(_vp)).contents.value = _make_dev().ptr
            return 0

        enum_obj = _Obj({5: (_wfn(_long, _vp, wintypes.LPCWSTR, _p(_vp)), _get_dev)})
        state["objs"].append(enum_obj)
        ds_ep = wc.WasapiEndpointDescriptor("{ds}", "DualSense", r"USB\VID_054C&PID_0CE6", True)
        monkeypatch.setattr(wct, "_load_ole32", _Ole)
        monkeypatch.setattr(wct, "_bind_kernel32_events", _K32)
        monkeypatch.setattr(wct, "_create_device_enumerator", lambda _o: enum_obj.ptr)
        monkeypatch.setattr(wct, "enumerate_wasapi_render_endpoints", lambda: [ds_ep])
        ren = wct.Win32WasapiDualSenseRender()
        ren.open()
        return ren, state

    # Tier 1: IAudioClient3 low-latency opt-in (280f period, padding capped to 560f)
    ren1, st1 = _run_scenario(ac3_mode="ok", ev_init_ok=True)
    assert ren1.event_driven is True and ren1.period_frames == 280
    assert st1["ac3_flags"] == [(wc.AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 280)]
    assert (st1["ac3_flags"][0][0] & wc.AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM) == 0
    st1["padding"] = 560  # At cap -> triggers WFSO wake which resets padding to 0
    wrote1 = ren1.write_frames([(0.0, 0.0)] * 600, [(0.1, -0.1)] * 600)
    assert st1["wait_calls"] == 1 and wrote1 == 560
    ren1.close()
    assert not st1["events"] and all(o.refcount == 0 for o in st1["objs"])

    # Tier 2: IAudioClient3 init fails -> fallback to IAudioClient(EVENTCALLBACK), ~20ms SR cap
    ren2, st2 = _run_scenario(ac3_mode="fail", ev_init_ok=True)
    assert ren2.event_driven is True and ren2.period_frames == 0
    assert st2["flags"] == [wc.AUDCLNT_STREAMFLAGS_EVENTCALLBACK]
    wrote2 = ren2.write_frames([(0.0, 0.0)] * 1200, [(0.1, -0.1)] * 1200)
    assert wrote2 == 960
    ren2.close()
    assert not st2["events"] and all(o.refcount == 0 for o in st2["objs"])

    # Tier 3: EVENTCALLBACK fails -> fallback to legacy flags=0
    ren3, st3 = _run_scenario(ac3_mode="none", ev_init_ok=False)
    assert ren3.event_driven is False and ren3.period_frames == 0
    assert st3["flags"] == [wc.AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0]
    ren3.close()
    assert not st3["events"] and all(o.refcount == 0 for o in st3["objs"])
