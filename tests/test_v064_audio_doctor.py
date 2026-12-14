"""Wave 4A Track 1 (v0.6.4) unit, regression, security & concurrency tests.

Covers: CJ-08, CJ-18, CJ-24, CJ-35, CJ-40, CJ-41, CJ-42, W2-BUG-03,
T1-HW-01 (dongle doctor audit), T1-HW-06 (0% mic probe/check), T1-WIN-05
(Zero-PII export & allowlisted actions), and T1-UX-04 (RU microcopy).
"""

from __future__ import annotations

import ast
import ctypes
import dataclasses
import json
import os
import pathlib
import sys
import threading
import time
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import _wasapi_capture as wcap
from dualsense_bridge.audio import _win32_timer as wt
from dualsense_bridge.audio import endpoint_volume as ev
from dualsense_bridge.audio import live_stream as ls
from dualsense_bridge.audio import process_loopback as pl
from dualsense_bridge.audio import wasapi_com as wc
from dualsense_bridge.audio import wasapi_ctypes as wct
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.doctor import (
    ALLOWED_DOCTOR_ACTIONS,
    DiagnosticItem,
    DiagnosticReport,
    WindowsSystemProbe,
    audit_dualsense_mic_zero_volume,
    build_doctor_export_bundle,
    execute_doctor_action,
    run_conflict_checks,
    run_diagnostics,
)
from dualsense_bridge.doctor import actions as doc_actions
from dualsense_bridge.doctor import checks as doc_checks
from dualsense_bridge.doctor import conflicts as doc_conflicts
from dualsense_bridge.protocol.reports import DS5DongleSnapshot
from dualsense_bridge.transport._win32_enum import DongleProbeStatus
from dualsense_bridge.transport.base import DeviceInfo

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


# =============================================================================
# CJ-08: Explicit Process Loopback Mode (include_tree vs exclude_tree)
# =============================================================================


class TestCJ08ProcessLoopbackMode:
    def test_explicit_mode_include_and_exclude(self) -> None:
        inc = pl.Win32ProcessLoopbackCapture(1234, mode="include_tree")
        assert inc.target_pid == 1234
        assert inc.include_tree is True
        assert inc.loopback_mode == "include_tree"
        assert "tree" in inc.endpoint_name and "exclude" not in inc.endpoint_name

        exc = pl.Win32ProcessLoopbackCapture(5678, mode="exclude_tree")
        assert exc.target_pid == 5678
        assert exc.include_tree is False
        assert exc.loopback_mode == "exclude_tree"
        assert "exclude-tree" in exc.endpoint_name

    def test_legacy_include_tree_flag_and_wire_params(self) -> None:
        legacy_exc = pl.Win32ProcessLoopbackCapture(42, include_tree=False)
        assert legacy_exc.loopback_mode == "exclude_tree"
        assert legacy_exc.include_tree is False

        assert pl.PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE == 0
        assert pl.PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE == 1
        captured_modes: list[int] = []

        def _activate(_dev: Any, _iid: Any, pv_ptr: Any, _cb: Any, _op: Any) -> int:
            pv = pv_ptr._obj
            act = pl.AudioClientActivationParams.from_address(int(pv.pBlobData))
            captured_modes.append(int(act.ProcessLoopbackParams.ProcessLoopbackMode))
            return -2147024891  # E_ACCESSDENIED to abort immediately after inspecting blob

        fake_mm = SimpleNamespace(ActivateAudioInterfaceAsync=_activate)
        for cap_obj in (
            pl.Win32ProcessLoopbackCapture(42, mode="include_tree"),
            pl.Win32ProcessLoopbackCapture(42, mode="exclude_tree"),
        ):
            with pytest.raises(OSError):
                cap_obj._activate_loopback_client(fake_mm)
        assert captured_modes == [0, 1]

    def test_conflicting_and_invalid_arguments_rejected(self) -> None:
        with pytest.raises(ValueError, match="Conflicting"):
            pl.Win32ProcessLoopbackCapture(42, mode="include_tree", include_tree=False)
        with pytest.raises(ValueError, match="Conflicting"):
            pl.Win32ProcessLoopbackCapture(42, mode="exclude_tree", include_tree=True)
        with pytest.raises(ValueError):
            pl.Win32ProcessLoopbackCapture(42, mode="only_pid")  # type: ignore[arg-type]
        for bad in (None, 1, 0, "false"):
            with pytest.raises(ValueError):
                pl.Win32ProcessLoopbackCapture(42, include_tree=bad)  # type: ignore[arg-type]


# =============================================================================
# CJ-18: release_high_res_timer_1ms Lock Race & Frozen Timer API
# =============================================================================


class TestCJ18TimerLockRace:
    @allow_mock("WAIVER-068")
    def test_release_teardown_runs_strictly_inside_timer_lock(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        begin_count = 0
        end_count = 0
        lock_violations: list[str] = []

        def _time_begin(_ms: int) -> int:
            nonlocal begin_count
            if not wt._TIMER_LOCK.locked():
                lock_violations.append("timeBeginPeriod")
            begin_count += 1
            return 0

        def _time_end(_ms: int) -> int:
            nonlocal end_count
            if not wt._TIMER_LOCK.locked():
                lock_violations.append("timeEndPeriod")
            end_count += 1
            return 0

        def _set_proc_info(*_args: object) -> int:
            if not wt._TIMER_LOCK.locked():
                lock_violations.append("SetProcessInformation")
            return 1

        fake_winmm = SimpleNamespace(
            timeBeginPeriod=MagicMock(side_effect=_time_begin),
            timeEndPeriod=MagicMock(side_effect=_time_end),
        )
        fake_k32 = SimpleNamespace(
            GetCurrentProcess=MagicMock(return_value=1),
            SetProcessInformation=MagicMock(side_effect=_set_proc_info),
        )

        def _fake_loader(name: str) -> Any:
            return fake_winmm if name == "winmm" else fake_k32

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(wt, "_TIMER_REFCOUNT", 0)
        monkeypatch.setattr(wt, "_TIMER_WINMM_DLL", None)
        monkeypatch.setattr(wt, "_TIMER_K32_DLL", None)
        monkeypatch.setattr(wt, "_TIMER_POWER_OPTED_OUT", False)
        monkeypatch.setattr(wt, "_load_system_dll", _fake_loader)

        errors: list[BaseException] = []
        barrier = threading.Barrier(12)

        def _worker() -> None:
            try:
                barrier.wait(timeout=3.0)
                for _ in range(40):
                    assert wt.acquire_high_res_timer_1ms() is True
                    wt.release_high_res_timer_1ms()
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
            assert not t.is_alive()

        assert not errors
        assert not lock_violations
        assert wt._TIMER_REFCOUNT == 0
        assert begin_count > 0
        assert begin_count == end_count

    @allow_mock("WAIVER-068")
    def test_sync_1arg_2arg_and_scope_contracts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        acquired = 0
        released = 0

        def _acq(*, _dll_loader: Any = None) -> bool:
            nonlocal acquired
            acquired += 1
            return True

        def _rel() -> None:
            nonlocal released
            released += 1

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(wt, "acquire_high_res_timer_1ms", _acq)
        monkeypatch.setattr(wt, "release_high_res_timer_1ms", _rel)

        assert wt.sync_high_res_timer_1ms(True) is True
        assert wt.sync_high_res_timer_1ms(False) is False
        assert wt.sync_high_res_timer_1ms(True, False) is True
        assert wt.sync_high_res_timer_1ms(False, True) is False
        with wt.high_res_timer_scope(enabled=False) as active_off:
            assert active_off is False
        with wt.high_res_timer_scope(enabled=True) as active_on:
            assert active_on is True
        assert acquired == 3 and released == 3


# =============================================================================
# CJ-24: Package DAG (0 Cycles), Monolith Caps & Deslop AST Guards
# =============================================================================


def _assert_package_acyclic(pkg: str) -> None:
    pkg_dir = REPO_ROOT / "src" / "dualsense_bridge" / pkg
    graph: dict[str, set[str]] = {}
    prefix = f"dualsense_bridge.{pkg}"
    for py in sorted(pkg_dir.glob("*.py")):
        mod = prefix if py.name == "__init__.py" else f"{prefix}.{py.stem}"
        tree = ast.parse(py.read_text(encoding="utf-8"))
        deps: set[str] = set()

        def _walk(node: ast.AST, out: set[str] = deps) -> None:
            if (
                isinstance(node, ast.If)
                and isinstance(node.test, ast.Name)
                and node.test.id == "TYPE_CHECKING"
            ):
                return
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith(prefix):
                out.add(node.module)
            for child in ast.iter_child_nodes(node):
                _walk(child, out)

        _walk(tree)
        graph[mod] = deps

    visited: set[str] = set()
    stack: set[str] = set()

    def _dfs(u: str) -> None:
        visited.add(u)
        stack.add(u)
        for v in graph.get(u, ()):
            if v == u:
                continue
            assert v not in stack, f"Import cycle detected in {pkg}: {u} -> {v}"
            if v not in visited:
                _dfs(v)
        stack.remove(u)

    for m in graph:
        if m not in visited:
            _dfs(m)


class TestCJ24ArchitectureAndCycles:
    def test_zero_runtime_cycles_in_audio_and_doctor(self) -> None:
        checked = 0
        for pkg in ("audio", "doctor"):
            _assert_package_acyclic(pkg)
            checked += 1
        assert checked == 2

    def test_loc_caps_function_limits_and_layer_isolation(self) -> None:
        src = REPO_ROOT / "src" / "dualsense_bridge"
        assert len((src / "audio" / "wasapi_com.py").read_text("utf-8").splitlines()) < 600
        assert len((src / "audio" / "live_stream.py").read_text("utf-8").splitlines()) < 791
        assert len((src / "audio" / "endpoint_volume.py").read_text("utf-8").splitlines()) < 420

        branch_nodes = (
            ast.If, ast.For, ast.AsyncFor, ast.While,
            ast.With, ast.AsyncWith, ast.Try, ast.Match,
        )

        def _max_depth(node: ast.AST, depth: int = 0) -> int:
            best = depth
            for child in ast.iter_child_nodes(node):
                inc = 1 if isinstance(child, branch_nodes) else 0
                best = max(best, _max_depth(child, depth + inc))
            return best

        for sub in ("protocol", "audio", "doctor"):
            for py in sorted((src / sub).glob("*.py")):
                text = py.read_text(encoding="utf-8")
                loc = len(text.splitlines())
                assert loc <= 1000, f"{py.name} is {loc}L > 1000L"
                tree = ast.parse(text)
                for node in ast.walk(tree):
                    assert not isinstance(node, ast.Assert), f"assert in {py}:{node.lineno}"
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        span = (node.end_lineno or node.lineno) - node.lineno + 1
                        assert span < 50, f"{py.name}:{node.name} is {span}L >= 50L"
                        assert _max_depth(node) <= 4, f"{py.name}:{node.name} depth > 4"

        for doc_mod in ("models.py", "conflicts.py", "report_export.py", "actions.py"):
            tree = ast.parse((src / "doctor" / doc_mod).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    assert not node.module.startswith("dualsense_bridge.core")

        ev_tree = ast.parse((src / "audio" / "endpoint_volume.py").read_text(encoding="utf-8"))
        ev_imps = {
            n.module
            for n in ast.walk(ev_tree)
            if isinstance(n, ast.ImportFrom)
            and n.module
            and n.module.startswith("dualsense_bridge")
        }
        assert ev_imps == {"dualsense_bridge.audio.wasapi_com"}


# =============================================================================
# CJ-35: WAIT_FAILED Recovery in Win32WasapiDualSenseRender
# =============================================================================


class TestCJ35WaitFailedRecovery:
    @allow_mock("WAIVER-068")
    def test_wait_failed_raises_device_invalidated_error(self) -> None:
        render = wct.Win32WasapiDualSenseRender()
        render._event_driven = True
        render._event = 1234
        render._client = 5678
        render._buf_frames = 480
        render._period_frames = 240

        def _fake_pad(_cli: int, out_pad: Any) -> int:
            out_pad._obj.value = 480
            return 0

        render._fn_get_pad = _fake_pad
        fake_k32 = MagicMock()
        fake_k32.WaitForSingleObject.return_value = wc.WAIT_FAILED
        render._k32 = fake_k32

        with pytest.raises(wc.WasapiDeviceInvalidatedError) as exc_info:
            render._acquire_render_avail_frames(64)
        assert exc_info.value.hresult == wc.AUDCLNT_E_DEVICE_INVALIDATED
        assert wc._is_recoverable_device_error(exc_info.value) is True


# =============================================================================
# CJ-40: E_ACCESSDENIED Per-PID Deny Cache & Callback
# =============================================================================


class _DeniedPidCapture:
    def __init__(self, pid: int, open_counter: list[int]) -> None:
        self.target_pid = pid
        self._open_counter = open_counter

    @property
    def endpoint_name(self) -> str:
        return f"Process Loopback (PID {self.target_pid}, tree)"

    def open(self) -> None:
        self._open_counter.append(self.target_pid)
        raise OSError("ActivateAudioInterfaceAsync failed: E_ACCESSDENIED (0x80070005)")

    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        return []

    def close(self) -> None:
        pass


class _StubOkCapture:
    def __init__(self) -> None:
        self.opened = 0

    @property
    def endpoint_name(self) -> str:
        return "System Loopback Fallback"

    def open(self) -> None:
        self.opened += 1

    @allow_mock("WAIVER-067")
    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        time.sleep(0.005)
        return [(0.1, -0.1)] * 64

    def close(self) -> None:
        pass


class _StubUsbRender:
    def __init__(self) -> None:
        self.gains: list[float] = []
        self.opened = 0

    @property
    def endpoint_name(self) -> str:
        return "DualSense 4-ch Stub"

    def open(self) -> None:
        self.opened += 1

    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        self.gains.append(speaker_gain)
        return len(vcm_frames)

    def close(self) -> None:
        pass


class TestCJ40AccessDeniedPidCache:
    @allow_mock("WAIVER-067", "WAIVER-068")
    def test_denied_pid_cached_callback_fired_and_no_retry_storm(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ls, "enter_pro_audio_mmcss", lambda: None)
        monkeypatch.setattr(ls, "leave_pro_audio_mmcss", lambda _h: None)

        denied_opens: list[int] = []
        callbacks: list[tuple[int | None, str]] = []
        fallback_cap = _StubOkCapture()
        usb_sink = _StubUsbRender()

        worker = ls.LiveAudioHapticsWorker(
            capture_factory=lambda: fallback_cap,
            usb_render_factory=lambda: usb_sink,
        )
        worker._reconnect_backoff_min_s = 0.01
        worker._reconnect_backoff_max_s = 0.02
        worker.set_on_capture_access_denied(lambda pid, err: callbacks.append((pid, err)))
        worker.set_capture_factory(lambda: _DeniedPidCapture(4242, denied_opens))

        worker.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
        try:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not worker.is_pid_denied(4242):
                time.sleep(0.01)
            assert worker.is_pid_denied(4242) is True
            assert 4242 in worker.get_denied_pids()
            assert len(denied_opens) == 1
            assert len(callbacks) == 1 and callbacks[0][0] == 4242

            # Re-targeting the same denied PID must skip open() immediately (zero retry storm)
            worker.set_capture_factory(lambda: _DeniedPidCapture(4242, denied_opens))
            time.sleep(0.08)
            assert len(denied_opens) == 1
            assert fallback_cap.opened >= 1
        finally:
            worker.stop()

        worker.clear_denied_pids(4242)
        assert worker.is_pid_denied(4242) is False

    def test_denied_pid_cache_ttl_expiry(self) -> None:
        cache = wcap._DeniedPidCache(ttl_s=30.0)
        cache.record(999, now=100.0)
        assert cache.is_denied(999, now=100.0) is True
        assert cache.is_denied(999, now=129.9) is True
        assert cache.is_denied(999, now=130.1) is False
        assert cache.snapshot(now=130.1) == frozenset()


# =============================================================================
# W2-BUG-03: 3.5mm Headset-Aware USB Audio Routing
# =============================================================================


class TestW2Bug03HeadphonesAudioRouting:
    def test_pack_render_planar_f32_headset_vs_vcm_only(self) -> None:
        vcm_l, vcm_r = [0.25, -0.25], [0.5, -0.5]
        st_l, st_r = [0.8, -0.8], [0.4, -0.4]

        raw_vcm = wct.pack_render_planar_f32(None, None, vcm_l, vcm_r, 4)
        vals_vcm = ctypes.cast(
            ctypes.c_char_p(raw_vcm), ctypes.POINTER(ctypes.c_float * 8)
        ).contents
        assert vals_vcm[0] == pytest.approx(0.0)
        assert vals_vcm[1] == pytest.approx(0.0)
        assert vals_vcm[2] == pytest.approx(0.25)
        assert vals_vcm[3] == pytest.approx(0.5)

        raw_hp = wct.pack_render_planar_f32(st_l, st_r, vcm_l, vcm_r, 4, speaker_gain=0.5)
        vals_hp = ctypes.cast(
            ctypes.c_char_p(raw_hp), ctypes.POINTER(ctypes.c_float * 8)
        ).contents
        assert vals_hp[0] == pytest.approx(0.4)
        assert vals_hp[1] == pytest.approx(0.2)
        assert vals_hp[2] == pytest.approx(0.25)
        assert vals_hp[3] == pytest.approx(0.5)

    def test_worker_gates_speaker_gain_on_headphones_connected(self) -> None:
        usb_sink = _StubUsbRender()
        worker = ls.LiveAudioHapticsWorker(
            config=HapticsConfig(speaker_passthrough_gain=0.75),
            usb_render_factory=lambda: usb_sink,
        )
        stereo = [(0.5, -0.5)] * 16
        assert worker.headphones_connected is False
        worker._process_batch(stereo, "usb_4ch", usb_sink)
        assert usb_sink.gains == [0.0]

        worker.set_headphones_connected(True)
        assert worker.headphones_connected is True
        worker._process_batch(stereo, "usb_4ch", usb_sink)
        assert usb_sink.gains == [0.0, 0.75]

        worker.set_headphones_connected(False)
        worker._process_batch(stereo, "usb_4ch", usb_sink)
        assert usb_sink.gains == [0.0, 0.75, 0.0]


# =============================================================================
# CJ-42: WASAPI GetMixFormat() Channels vs winmm 31-Char Truncation
# =============================================================================


class TestCJ42WinmmTruncationAndChannels:
    @allow_mock("WAIVER-068")
    def test_dualsense_2ch_long_name_never_falsely_assumed_4ch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        long_name = "Speakers (2- DualSense Wireless Controller Long Name)"
        assert len(long_name) > 31

        # Case 1: WASAPI reports exact mix format channels=2 -> MUST stay 2
        monkeypatch.setattr(doc_checks, "enumerate_winmm_audio_devices", lambda: [])
        monkeypatch.setattr(
            doc_checks,
            "enumerate_wasapi_render_endpoints",
            lambda: [
                wc.WasapiEndpointDescriptor(
                    endpoint_id="{0.0.0.00000000}.{11111111-1111-1111-1111-111111111111}",
                    friendly_name=long_name,
                    instance_id=r"USB\VID_054C&PID_0CE6\0001",
                    is_dualsense=True,
                    channels=2,
                )
            ],
        )
        eps = WindowsSystemProbe().list_audio_endpoints()
        assert len(eps) == 1 and eps[0].is_dualsense is True and eps[0].channels == 2

        # Case 2: WASAPI channels=0 AND winmm absent -> conservative fallback 2 (never fake 4)
        monkeypatch.setattr(
            doc_checks,
            "enumerate_wasapi_render_endpoints",
            lambda: [
                wc.WasapiEndpointDescriptor(
                    endpoint_id="{0.0.0.00000000}.{22222222-2222-2222-2222-222222222222}",
                    friendly_name=long_name,
                    instance_id=r"USB\VID_054C&PID_0CE6\0001",
                    is_dualsense=True,
                    channels=0,
                )
            ],
        )
        eps_fallback = WindowsSystemProbe().list_audio_endpoints()
        assert eps_fallback[0].channels == 2

        # Case 3: WASAPI channels=0 AND winmm has truncated 31-char name with 4ch -> matches 4
        monkeypatch.setattr(
            doc_checks,
            "enumerate_winmm_audio_devices",
            lambda: [
                AudioEndpointInfo(
                    device_id=0, name=long_name[:31], direction="output",
                    channels=4, is_dualsense=True,
                )
            ],
        )
        eps_winmm = WindowsSystemProbe().list_audio_endpoints()
        assert eps_winmm[0].channels == 4


# =============================================================================
# CJ-41, T1-HW-01 & T1-HW-06: 7 Conflict Checks, Dongle Audit & 0% Mic Probe
# =============================================================================


class _StubSystemProbe:
    def get_os_build(self) -> int:
        return 22631

    def is_tcp_port_listening(self, port: int) -> bool:
        return False

    def is_udp_port_available(self, port: int) -> bool:
        return True

    def query_service(self, name: str) -> doc_checks.ServiceRecord:
        return doc_checks.ServiceRecord(name=name, installed=False)

    def has_active_bluetooth_radio(self) -> bool:
        return True

    def list_dualsense_hid(self) -> list[DeviceInfo]:
        return []

    def list_audio_endpoints(self) -> list[AudioEndpointInfo]:
        return []


class _StubConflictProbe:
    def __init__(
        self,
        *,
        audio: wc.AudioRoutingSnapshot | Exception | None = None,
        exes: frozenset[str] | Exception = frozenset(),
        steam_root: pathlib.Path | Exception | None = None,
        dongle: DongleProbeStatus | Exception | None = None,
        mic: tuple[ev.DualSenseEndpointVolumeInfo, ...] | Exception = (),
    ) -> None:
        self._audio = audio if audio is not None else wc.AudioRoutingSnapshot(probe_available=True)
        self._exes = exes
        self._steam_root = steam_root
        self._dongle = dongle if dongle is not None else DongleProbeStatus(connection_kind="none")
        self._mic = mic

    def inspect_audio_routing(self) -> wc.AudioRoutingSnapshot:
        if isinstance(self._audio, Exception):
            raise self._audio
        return self._audio

    def list_running_process_names(self) -> frozenset[str]:
        if isinstance(self._exes, Exception):
            raise self._exes
        return self._exes

    def find_steam_root(self) -> pathlib.Path | None:
        if isinstance(self._steam_root, Exception):
            raise self._steam_root
        return self._steam_root

    def probe_ds5_dongle(self) -> DongleProbeStatus:
        if isinstance(self._dongle, Exception):
            raise self._dongle
        return self._dongle

    def inspect_dualsense_mic(self) -> tuple[ev.DualSenseEndpointVolumeInfo, ...]:
        if isinstance(self._mic, Exception):
            raise self._mic
        return self._mic


class TestCJ41AndHardwareDoctorChecks:
    def test_run_conflict_checks_wires_all_7_and_diagnostics_14(self) -> None:
        probe = _StubConflictProbe(
            exes=frozenset({"skif.exe", "explorer.exe"}),
            mic=(ev.DualSenseEndpointVolumeInfo("DualSense Mic", "capture", 0.0, False),),
        )
        items = run_conflict_checks(probe)
        assert [i.code for i in items] == [
            "AUDIO_DEFAULT_HIJACK",
            "DUALSENSE_HAPTICS_ENDPOINT_HEALTH",
            "STEAM_INPUT_CONFLICT",
            "COMPETING_HID_APPS",
            "DS5_DONGLE_READINESS",
            "SPECIAL_K_PADWAVE_CONFLICT",
            "DUALSENSE_MIC_ZERO_VOLUME",
        ]
        by_code = {i.code: i for i in items}
        assert by_code["SPECIAL_K_PADWAVE_CONFLICT"].level == "warn"
        assert by_code["DUALSENSE_MIC_ZERO_VOLUME"].level == "warn"

        rep = run_diagnostics(probe=_StubSystemProbe(), conflict_probe=probe)
        assert len(rep.items) == 14

    def test_all_7_conflict_checks_isolate_raising_probes_zero_pii(self) -> None:
        err_probe = _StubConflictProbe(
            audio=RuntimeError(r"COM fail at C:\Users\Bob\secret.dll"),
            exes=RuntimeError("snap fail"),
            steam_root=RuntimeError("reg fail"),
            dongle=RuntimeError("hid fail"),
            mic=RuntimeError("mic fail"),
        )
        items = run_conflict_checks(err_probe)
        assert len(items) == 7
        assert all(i.level == "warn" for i in items)
        assert "Bob" not in json.dumps([dataclasses.asdict(i) for i in items])

    def test_dongle_telemetry_warning_and_ok_audits(self) -> None:
        st = DongleProbeStatus(connection_kind="usb_or_dongle", dualsense_usb_count=1)
        warn_snap = DS5DongleSnapshot(
            detected=True, feature_0xf8_supported=True, firmware_version="0.7.0",
            config_version=5, rssi_dbm=-82, lock_volume=1, trigger_reduce=2,
            warnings=("DONGLE_OUTDATED_FW", "DONGLE_LOCK_VOLUME", "DONGLE_TRIGGER_REDUCE",
                      "DONGLE_WEAK_RSSI"),
        )
        warn_item = doc_conflicts.check_ds5_dongle_readiness(st, dongle_telemetry=warn_snap)
        assert warn_item.level == "warn"
        assert "lock_volume" in warn_item.summary
        assert warn_item.details is not None and "dongle_telemetry" in warn_item.details

        ok_snap = DS5DongleSnapshot(
            detected=True, feature_0xf8_supported=True, firmware_version="0.8.0",
            config_version=5, rssi_dbm=-54, lock_volume=0, trigger_reduce=0, warnings=(),
        )
        ok_item = doc_conflicts.check_ds5_dongle_readiness(st, dongle_telemetry=ok_snap)
        assert ok_item.level == "ok" and "0.8.0" in ok_item.summary and "-54" in ok_item.summary

    def test_mic_zero_volume_audit_states_and_com_probe(self) -> None:
        assert audit_dualsense_mic_zero_volume(()).level == "info"
        assert audit_dualsense_mic_zero_volume(
            (ev.DualSenseEndpointVolumeInfo("DualSense Mic", "capture", 0.0, False),)
        ).level == "warn"
        assert audit_dualsense_mic_zero_volume(
            (ev.DualSenseEndpointVolumeInfo("DualSense Mic", "capture", 0.85, True),)
        ).level == "warn"
        assert audit_dualsense_mic_zero_volume(
            (ev.DualSenseEndpointVolumeInfo("DualSense Mic", "capture", 0.80, False),)
        ).level == "ok"

        # Non-Windows returns cleanly without COM calls
        assert ev.inspect_dualsense_capture_endpoints(_platform="linux") == ()
        res_linux = ev.set_dualsense_endpoint_volume("capture", _platform="linux")
        assert res_linux["ok"] is False and res_linux["changed"] is False
        with pytest.raises(ValueError):
            ev.set_dualsense_endpoint_volume("invalid")  # type: ignore[arg-type]

    @allow_mock("WAIVER-068")
    def test_com_capture_probe_and_volume_fix_mock_vtable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vol_state = [0.0]
        mute_state = [True]

        fake_ole32 = SimpleNamespace(
            CoInitializeEx=lambda *_a: 0,
            CoUninitialize=lambda: None,
        )

        monkeypatch.setattr(wc, "_create_device_enumerator", lambda _ole: 0x1000)

        def _fake_describe(_ole: Any, _dev: int) -> wc.WasapiEndpointDescriptor:
            return wc.WasapiEndpointDescriptor(
                "ep1", "Microphone (DualSense Wireless Controller)",
                r"USB\VID_054C&PID_0CE6\0001", is_dualsense=True, channels=2,
            )

        def _fake_vtable(ptr: int, slot: int, *_sig: object) -> Callable[..., int]:
            if ptr == 0x1000 and slot == 3:
                def _enum(_p: int, _f: int, _m: int, out_p: Any) -> int:
                    out_p._obj.value = 0x2000
                    return 0
                return _enum
            if ptr == 0x2000 and slot == 3:
                def _cnt(_p: int, out_c: Any) -> int:
                    out_c._obj.value = 1
                    return 0
                return _cnt
            if ptr == 0x2000 and slot == 4:
                def _item(_p: int, _i: int, out_d: Any) -> int:
                    out_d._obj.value = 0x3000
                    return 0
                return _item
            if ptr == 0x3000 and slot == 3:
                def _act(_p: int, _iid: Any, _cls: int, _par: Any, out_v: Any) -> int:
                    out_v._obj.value = 0x4000
                    return 0
                return _act
            if ptr == 0x4000 and slot == 9:
                def _get_vol(_p: int, out_f: Any) -> int:
                    out_f._obj.value = vol_state[0]
                    return 0
                return _get_vol
            if ptr == 0x4000 and slot == 15:
                def _get_mute(_p: int, out_b: Any) -> int:
                    out_b._obj.value = 1 if mute_state[0] else 0
                    return 0
                return _get_mute
            if ptr == 0x4000 and slot == 14:
                def _set_mute(_p: int, val: Any, _ctx: Any) -> int:
                    mute_state[0] = bool(val.value)
                    return 0
                return _set_mute
            if ptr == 0x4000 and slot == 7:
                def _set_vol(_p: int, val: Any, _ctx: Any) -> int:
                    vol_state[0] = float(val.value)
                    return 0
                return _set_vol
            return lambda *_a: 0

        eps = ev.inspect_dualsense_capture_endpoints(
            _platform="win32", _ole32_loader=lambda: fake_ole32, _vtable_resolver=_fake_vtable,
            _releaser=lambda _p: None, _describe_fn=_fake_describe,
        )
        assert len(eps) == 1 and eps[0].volume_scalar == pytest.approx(0.0) and eps[0].muted is True

        fix = ev.set_dualsense_endpoint_volume(
            "capture", target_scalar=0.80, unmute=True, _platform="win32",
            _ole32_loader=lambda: fake_ole32, _vtable_resolver=_fake_vtable,
            _releaser=lambda _p: None, _describe_fn=_fake_describe,
        )
        assert fix["ok"] is True and fix["changed"] is True
        assert vol_state[0] == pytest.approx(0.80, abs=1e-4) and mute_state[0] is False


# =============================================================================
# T1-WIN-05: Zero-PII Export Bundle & Strictly Allowlisted Doctor Actions
# =============================================================================


class _FakeSecretStr:
    def __init__(self, raw: str) -> None:
        self._raw = raw

    def get_secret_value(self) -> str:
        return self._raw

    def __str__(self) -> str:
        return self._raw


class TestT1Win05ExportAndActions:
    def test_build_doctor_export_bundle_zero_pii_and_markdown_structure(self) -> None:
        report = DiagnosticReport(
            os_build=22631,
            recommended_usbip_port=3241,
            items=(
                DiagnosticItem(code="CHECK_OK", title="OK Check", level="ok", summary="All good"),
                DiagnosticItem(code="CHECK_INFO", title="Info", level="info", summary="Info note"),
                DiagnosticItem(
                    code="DUALSENSE_MIC_ZERO_VOLUME",
                    title="DualSense Mic | Check",
                    level="warn",
                    summary=r"Issue at C:\Users\Alice\audio.dll token=ghp_supersecret12345",
                    recommendation="Raise gain to 80% for MAC AA:BB:CC:DD:EE:FF",
                    details={"raw_path": r"\\SERVER\Share\file.txt"},
                ),
                DiagnosticItem(
                    code="CHECK_ERR", title="Err", level="error", summary="Failed",
                    recommendation="Fix error",
                ),
            ),
        )
        bundle = build_doctor_export_bundle(
            report,
            app_version="0.6.4",
            os_build=22631,
            device_meta={
                "bdm_revision": "BDM-050",
                "firmware_version": "0520",
                "detected": False,
                "is_edge": False,
                "lock_volume": 0,
                "mac_address": "11:22:33:44:55:66",
                "bt_mac": "AABBCCDDEEFF",
                "device_mac": "112233445566",
                "serial_number": "SN999888777",
                "api_key": _FakeSecretStr("sk-topsecret9999"),
                "my_apikey": "SUPER_SECRET_KEY_1234",
                "authorization": "RAW_AUTH_CRED_5678",
                "install_dir": r"D:\Games\SecretGame",
                "target_dir": r"D:\TargetDir",
                "staged_path": r"C:\Temp\mod.zip",
                "backup_dir": r"C:\Backups\mod",
                "device_path": r"\\?\hid#vid_054c&pid_0ce6#abc",
                "nested": {
                    "secret_token": _FakeSecretStr("Bearer xyz987"),
                    "bt_mac": "FFEEDDCCBBAA",
                },
            },
        )
        assert set(bundle.keys()) == {"markdown", "json", "generated_at"}
        md = str(bundle["markdown"])
        js_text = json.dumps(bundle["json"])

        assert "## DS5SenseLink System Doctor Report" in md
        assert "`0.6.4`" in md and "`22631`" in md and "BDM-050" in md
        assert "`ok=1, info=1, warn=1, error=1`" in md
        assert "- **detected:** `False`" in md
        assert "- **is_edge:** `False`" in md
        assert "- **lock_volume:** `0`" in md
        assert "### Diagnostic Checks" in md and "### Recommended Actions" in md
        for leak in (
            "Alice", "ghp_supersecret12345", "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66",
            "AABBCCDDEEFF", "112233445566", "FFEEDDCCBBAA", "SUPER_SECRET_KEY_1234",
            "RAW_AUTH_CRED_5678", "SecretGame", "TargetDir", "mod.zip", "Backups",
            "SN999888777", "sk-topsecret9999", "xyz987", r"\\SERVER\Share",
        ):
            assert leak not in md, f"PII leak {leak!r} in markdown"
            assert leak not in js_text, f"PII leak {leak!r} in json"

    @allow_mock("WAIVER-068")
    def test_execute_doctor_action_allowlist_r05_and_volume_fixes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert len(ALLOWED_DOCTOR_ACTIONS) == 6
        with pytest.raises(ValueError, match="Unsupported doctor action"):
            execute_doctor_action("run_arbitrary_shell")  # type: ignore[arg-type]

        opened_uris: list[str] = []
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(os, "startfile", opened_uris.append, raising=False)

        for act, exp_uri in (
            ("open_windows_sound", "ms-settings:sound"),
            ("open_windows_bluetooth", "ms-settings:bluetooth"),
            ("open_windows_startup", "ms-settings:startupapps"),
        ):
            res = execute_doctor_action(act)  # type: ignore[arg-type]
            assert res["ok"] is True and res["changed"] is False and res["action"] == act
            assert opened_uris[-1] == exp_uri

        # R-05: open_steam_game_properties MUST NEVER call os.startfile("steam://...")
        opened_uris.clear()
        bad_res = execute_doctor_action("open_steam_game_properties", steam_app_id=999999999)
        assert bad_res["ok"] is False and not opened_uris
        none_res = execute_doctor_action("open_steam_game_properties", steam_app_id=None)
        assert none_res["ok"] is False and not opened_uris

        ok_steam = execute_doctor_action(
            "open_steam_game_properties",
            steam_app_id=1817070,
            catalog_games=({"steam_app_id": 1817070, "title": "Marvel's Spider-Man Remastered"},),
        )
        assert ok_steam["ok"] is True and ok_steam["changed"] is False
        assert "1817070" in str(ok_steam["message_ru"])
        assert not opened_uris

        # fix_dualsense_haptics_volume & fix_dualsense_mic_gain delegate to COM helper
        calls: list[tuple[str, float, bool]] = []

        def _fake_set_vol(
            direction: str, *, target_scalar: float = 0.85, unmute: bool = True
        ) -> dict[str, object]:
            calls.append((direction, target_scalar, unmute))
            return {"ok": True, "found": 1, "updated": 1, "changed": True, "error": None}

        monkeypatch.setattr(doc_actions, "set_dualsense_endpoint_volume", _fake_set_vol)
        r_hap = execute_doctor_action("fix_dualsense_haptics_volume")
        r_mic = execute_doctor_action("fix_dualsense_mic_gain")
        assert r_hap["ok"] is True and r_hap["changed"] is True
        assert r_mic["ok"] is True and r_mic["changed"] is True
        assert calls == [("render", 0.85, True), ("capture", 0.80, True)]



# =============================================================================
# Court 4A Hardening Regressions (#487, #488, #489)
# =============================================================================


class TestCourt4AHardeningRegressions:
    def test_overflow_and_bool_guards_on_volume_and_planar_packer(self) -> None:
        with pytest.raises(ValueError, match="float range"):
            ev.set_dualsense_endpoint_volume("capture", target_scalar=10**400)
        with pytest.raises(ValueError):
            ev.set_dualsense_endpoint_volume("capture", target_scalar=True)

        with pytest.raises(ValueError, match="float range"):
            wct.pack_render_planar_f32([0.1], [0.1], [0.2], [0.2], 4, speaker_gain=10**400)
        with pytest.raises(ValueError, match="numeric"):
            wct.pack_render_planar_f32([0.1], [0.1], [0.2], [0.2], 4, speaker_gain=True)
        with pytest.raises(ValueError):
            wct.pack_render_planar_f32([0.1], [0.1], [0.2], [0.2], True)

    @allow_mock("WAIVER-068")
    def test_isolated_3method_stub_probe_never_hits_live_hardware(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _forbid() -> Any:
            raise AssertionError("Live Windows HID/COM probe must NOT run on isolated stub!")

        monkeypatch.setattr(doc_conflicts, "probe_ds5_dongle_status", _forbid)
        monkeypatch.setattr(doc_conflicts, "inspect_dualsense_capture_endpoints", _forbid)

        class _Minimal3MethodProbe:
            def inspect_audio_routing(self) -> wc.AudioRoutingSnapshot:
                return wc.AudioRoutingSnapshot(probe_available=True)

            def list_running_process_names(self) -> frozenset[str]:
                return frozenset({"explorer.exe"})

            def find_steam_root(self) -> pathlib.Path | None:
                return None

        items = run_conflict_checks(_Minimal3MethodProbe())
        assert len(items) == 7
        by_code = {i.code: i for i in items}
        # BUG-058: valid 3-method stub without optional dongle/mic probes reports info, not warn
        assert by_code["DS5_DONGLE_READINESS"].level == "info"
        assert by_code["DUALSENSE_MIC_ZERO_VOLUME"].level == "info"

        # Real WindowsConflictProbe implements both methods cleanly
        real_probe = doc_conflicts.WindowsConflictProbe()
        assert callable(real_probe.probe_ds5_dongle)
        assert callable(real_probe.inspect_dualsense_mic)

    def test_open_capture_source_does_not_clobber_concurrent_set_capture_factory(self) -> None:
        default_cap = _StubOkCapture()
        replacement_cap = _StubOkCapture()

        def _def_factory() -> _StubOkCapture:
            return default_cap

        def _new_factory() -> _StubOkCapture:
            return replacement_cap

        worker = ls.LiveAudioHapticsWorker(capture_factory=_def_factory)
        worker._denied_pids.record(7777)

        def _racy_denied_factory() -> _DeniedPidCapture:
            # Simulate concurrent set_capture_factory() arriving before revert lock
            worker.set_capture_factory(_new_factory)
            return _DeniedPidCapture(7777, [])

        worker.set_capture_factory(_racy_denied_factory)
        cap = worker._open_capture_source("usb_4ch")
        assert cap is default_cap
        assert worker._capture_factory is _new_factory
