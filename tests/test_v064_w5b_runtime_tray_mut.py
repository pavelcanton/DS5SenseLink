"""Wave 5B Track 1 regression tests (Fixes 1-12) and AST mutation-killing tests (22 mutants)."""

from __future__ import annotations

import asyncio
import ctypes
import getpass
import pathlib
import socket
import struct
import sys
import threading
import time
import weakref
from ctypes import wintypes
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge import _cli_runtime as cr
from dualsense_bridge import cli as cli_mod
from dualsense_bridge.audio import _session_probe as sp
from dualsense_bridge.audio import live_stream as ls
from dualsense_bridge.audio import wasapi_com as wc
from dualsense_bridge.core import audio_trigger as a2t_mod
from dualsense_bridge.core import health_bench as hb
from dualsense_bridge.core import profiles as prof_mod
from dualsense_bridge.core import win32_tray as wt
from dualsense_bridge.core._runtime import _auto_chains as ac
from dualsense_bridge.core._runtime import _easy_prefs as ep
from dualsense_bridge.core._runtime import _pii as pii_mod
from dualsense_bridge.core._runtime import _power_events as pe
from dualsense_bridge.core._runtime import _process_follow as pf
from dualsense_bridge.core._runtime import _tray_icon as ti
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import ForegroundProcess
from dualsense_bridge.doctor import conflicts as dc
from dualsense_bridge.protocol.reports import DS5DongleSnapshot
from dualsense_bridge.telemetry import dsu_server as dsu
from dualsense_bridge.transport import _win32_api as wapi
from dualsense_bridge.transport import _win32_enum as wenum
from dualsense_bridge.transport import _win32_session as wsess
from dualsense_bridge.transport import base as tbase
from dualsense_bridge.transport import win32_hid as whid
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport

# =============================================================================
# PART 1: Wave 5B Track 1 Bug Fix Regressions (Fixes 1-12)
# =============================================================================


class TestFix01PowerEventsAndEngineSuspend:
    def test_stop_pins_cb_and_params_until_after_unregister(self) -> None:
        cb_alive_during_unreg: list[bool] = []
        params_alive_during_unreg: list[bool] = []
        cb_weak: list[weakref.ref[Any]] = []
        params_weak: list[weakref.ref[Any]] = []

        def _reg(_flags: int, _params: Any, out_h: Any) -> int:
            out_h._obj.value = 9001
            return 0

        def _unreg(_handle: Any) -> int:
            assert watcher._cb_ref is None and watcher._params_ref is None
            cb_alive_during_unreg.append(cb_weak[0]() is not None)
            params_alive_during_unreg.append(params_weak[0]() is not None)
            return 0

        dll = SimpleNamespace(
            PowerRegisterSuspendResumeNotification=_reg,
            PowerUnregisterSuspendResumeNotification=_unreg,
        )
        watcher = pe.Win32PowerEventsWatcher(_powrprof=dll)
        assert watcher.start() is True
        cb_weak.append(weakref.ref(watcher._cb_ref))
        params_weak.append(weakref.ref(watcher._params_ref))
        watcher.stop()
        assert cb_alive_during_unreg == [True]
        assert params_alive_during_unreg == [True]
        assert watcher.is_registered is False

    def test_start_racing_with_stop_unregisters_without_storing_handle(self) -> None:
        unregistered: list[int] = []
        params_seen: list[Any] = []

        def _reg(_flags: int, params: Any, out_h: Any) -> int:
            params_seen.append(weakref.ref(params._obj))
            watcher.stop()
            out_h._obj.value = 4242
            return 0

        def _unreg(handle: Any) -> int:
            assert params_seen[0]() is not None
            unregistered.append(int(handle.value))
            return 0

        dll = SimpleNamespace(
            PowerRegisterSuspendResumeNotification=_reg,
            PowerUnregisterSuspendResumeNotification=_unreg,
        )
        watcher = pe.Win32PowerEventsWatcher(_powrprof=dll)
        assert watcher.start() is False
        assert watcher.is_registered is False
        assert unregistered == [4242]

    def test_apply_engine_suspend_uses_disarm_for_suspend_under_flush_lock(
        self, tmp_path: pathlib.Path
    ) -> None:
        tx = MockDualSenseTransport()
        tx.open()
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p")
        before = len(tx.sent_reports)
        done = threading.Event()

        def _do_suspend() -> None:
            pe.apply_engine_suspend(eng)
            done.set()

        with eng._flush_lock:
            th = threading.Thread(target=_do_suspend, daemon=True)
            th.start()
            assert not done.wait(timeout=0.05)
            assert len(tx.sent_reports) == before
        assert done.wait(timeout=1.5)
        th.join(timeout=1.5)
        assert len(tx.sent_reports) == before + 1
        # Respects yield_active=True (sends zero reports)
        eng._yield_active = True
        assert eng.disarm_for_suspend() is False
        assert len(tx.sent_reports) == before + 1


class TestFix02CliAutostartAndWindowedGuard:
    def test_autostart_on_port_3240_returns_exit_2_no_unhandled_exc(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = cli_mod.main(["autostart", "on", "--port", "3240"])
        captured = capsys.readouterr()
        assert rc == 2
        assert "ERROR:" in captured.err
        assert "3240" in captured.err

    @allow_mock("WAIVER-078")
    def test_run_autostart_cli_catches_oserror_and_scrubs_pii(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch(
            "dualsense_bridge.core._runtime._easy_preset.set_autostart_enabled",
            side_effect=OSError(r"Registry failed at C:\Users\SecretAlice\Run"),
        ):
            rc = cr.run_autostart_cli("on", port=8765)
        err_txt = capsys.readouterr().err
        assert rc == 1
        assert "ERROR:" in err_txt
        assert "SecretAlice" not in err_txt

    @allow_mock("WAIVER-078")
    def test_cli_main_top_level_catches_valueerror_and_exception_scrubbed(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch.object(
            cli_mod, "_cmd_probe_hid", side_effect=ValueError(r"bad C:\Users\SecretBob\x")
        ):
            assert cli_mod.main(["probe-hid"]) == 2
        err_v = capsys.readouterr().err
        assert "ERROR:" in err_v and "SecretBob" not in err_v

        with patch.object(
            cli_mod, "_cmd_probe_hid", side_effect=RuntimeError(r"crash C:\Users\SecretBob\y")
        ):
            assert cli_mod.main(["probe-hid"]) == 1
        err_r = capsys.readouterr().err
        assert "ERROR:" in err_r and "SecretBob" not in err_r

    @allow_mock("WAIVER-078")
    def test_run_serve_always_releases_mutex_when_teardown_raises_cancelled(self) -> None:
        released: list[bool] = []
        fake_mutex = SimpleNamespace(already_running=False, release=lambda: released.append(True))

        async def _boom_teardown(*_a: Any, **_kw: Any) -> None:
            raise asyncio.CancelledError

        async def _fake_setup(**_kw: Any) -> tuple[Any, Any, Any, Any]:
            return None, None, None, None

        with (
            patch.object(cr, "acquire_serve_mutex", return_value=(fake_mutex, False)),
            patch.object(cli_mod, "_setup_serve_runtime", side_effect=_fake_setup),
            patch.object(cli_mod, "_teardown_serve", side_effect=_boom_teardown),
            pytest.raises(asyncio.CancelledError),
        ):
            asyncio.run(
                cli_mod._run_serve(
                    host="127.0.0.1", port=8765, udp_port=0,
                    prefer_mock=True, wire_mode="usb", open_browser=False,
                )
            )
        assert released == [True]


class TestFix03And04Win32TrayShowtipKeyboardAndIdlePoll:
    def test_nif_showtip_present_in_build_nid(self) -> None:
        assert wt.NIF_SHOWTIP == 0x00000080
        be = wt.Win32TrayBackend()
        nid = be._build_nid("DualSense Bridge", hwnd=0x10)
        assert (nid.uFlags & wt.NIF_SHOWTIP) == wt.NIF_SHOWTIP
        assert nid.uFlags == (wt.NIF_MESSAGE | wt.NIF_ICON | wt.NIF_TIP | wt.NIF_SHOWTIP)

    @allow_mock("WAIVER-078")
    def test_nin_select_keyselect_settingchange_and_update_state_short_circuit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        opened: list[str] = []
        nid_ops: list[tuple[int, Any]] = []
        light_flag = [False]
        monkeypatch.setattr(ti, "detect_taskbar_light_theme", lambda: light_flag[0])

        icon_seq = [100]

        def _create_icon(*_a: Any) -> int:
            icon_seq[0] += 1
            return icon_seq[0]

        def _notify_icon(op: int, nid_p: Any) -> int:
            nid_ops.append((op, nid_p._obj.hIcon))
            return 1

        u32 = SimpleNamespace(
            CreateIconFromResourceEx=_create_icon,
            LoadIconW=lambda *_a: 99,
            DestroyIcon=lambda *_a: 1,
            PostQuitMessage=lambda *_a: None,
            DefWindowProcW=lambda *_a: 0,
        )
        s32 = SimpleNamespace(Shell_NotifyIconW=_notify_icon)
        libs = wt.Win32TrayLibs(u32, s32, SimpleNamespace())
        be = wt.Win32TrayBackend(libs=libs)
        be._callbacks = wt.TrayCallbacks(on_open_ui=lambda: opened.append("open"))
        be._state_getter = lambda: wt.TrayState(connected=True, connection_mode="usb")
        be._hwnd, be._icon_added = 0x55, True

        # NIN_SELECT and NIN_KEYSELECT open dashboard
        be._last_lclick_ts = -10.0
        assert be._handle_tray_msg(libs, wt.WM_TRAY_CALLBACK, wt.NIN_SELECT) is True
        assert opened == ["open"]
        be._last_lclick_ts = -10.0
        assert be._handle_tray_msg(libs, wt.WM_TRAY_CALLBACK, wt.NIN_KEYSELECT) is True
        assert opened == ["open", "open"]

        # WM_SETTINGCHANGE refreshes icon via NIM_MODIFY (never NIM_ADD) for new light theme
        assert be._handle_tray_msg(libs, wt.WM_SETTINGCHANGE, 0) is True
        light_flag[0] = True
        assert be._handle_tray_msg(libs, wt.WM_SETTINGCHANGE, 0) is True
        assert [op for op, _ in nid_ops] == [wt.NIM_MODIFY, wt.NIM_MODIFY]
        assert nid_ops[0][1] != nid_ops[1][1]

        # WindowsTrayController.update_state short-circuits identical state
        null_be = wt.NullTrayBackend()
        s0 = wt.TrayState(connected=True, connection_mode="usb", battery_percent=80)
        ctrl = wt.WindowsTrayController(initial_state=s0, backend=null_be)
        assert ctrl.start() is True
        try:
            assert len(null_be.state_updates) == 1
            ctrl.update_state(s0)
            ctrl.update_state(
                wt.TrayState(connected=True, connection_mode="usb", battery_percent=80)
            )
            assert len(null_be.state_updates) == 1  # Zero idle churn!
            s1 = wt.TrayState(connected=True, connection_mode="usb", battery_percent=75)
            ctrl.update_state(s1)
            assert len(null_be.state_updates) == 2
        finally:
            ctrl.stop()


class TestFix05LiveStreamCustomCaptureFallback:
    @allow_mock("WAIVER-077", "WAIVER-078")
    @pytest.mark.parametrize(
        "exc",
        [
            TimeoutError("ActivateAudioInterfaceAsync timed out"),
            OSError("ActivateAudioInterfaceAsync failed: 0x80070057 (E_INVALIDARG)"),
            OSError("ActivateAudioInterfaceAsync failed: 0x80004005 (E_FAIL)"),
        ],
    )
    def test_custom_capture_non_access_denied_error_reverts_to_default_and_stays_alive(
        self, monkeypatch: pytest.MonkeyPatch, exc: Exception
    ) -> None:
        monkeypatch.setattr(ls, "enter_pro_audio_mmcss", lambda: None)
        monkeypatch.setattr(ls, "leave_pro_audio_mmcss", lambda _h: None)

        class _OkCap:
            endpoint_name = "System Loopback"
            opened = 0

            def open(self) -> None:
                self.opened += 1

            @allow_mock("WAIVER-077")
            def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
                _ = timeout_ms
                time.sleep(0.005)
                return [(0.1, 0.1)] * 16

            def close(self) -> None:
                return None

        class _FailingCustomCap:
            endpoint_name = "Exited Game PID 9999"
            target_pid = 9999

            def open(self) -> None:
                raise exc

            def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
                _ = timeout_ms
                return []

            def close(self) -> None:
                return None

        class _OkSink:
            endpoint_name = "DualSense 4-ch"

            def open(self) -> None:
                return None

            def write_frames(
                self,
                stereo_frames: list[tuple[float, float]],
                vcm_frames: list[tuple[float, float]],
                *,
                speaker_gain: float = 0.0,
            ) -> int:
                _ = (vcm_frames, speaker_gain)
                return len(stereo_frames)

            def close(self) -> None:
                return None

        default_cap = _OkCap()
        worker = ls.LiveAudioHapticsWorker(
            capture_factory=lambda: default_cap,
            usb_render_factory=lambda: _OkSink(),
        )
        worker._reconnect_backoff_min_s = 0.01
        worker.set_capture_factory(lambda: _FailingCustomCap())
        worker.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
        try:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and default_cap.opened == 0:
                time.sleep(0.01)
            st = worker.get_status()
            assert st.running is True
            assert default_cap.opened >= 1
            assert worker.is_pid_denied(9999) is False
        finally:
            worker.stop()


class TestFix06AudioTriggerDeadConfigResolution:
    def test_require_ads_l2_with_target_both_gates_only_r2_and_skips_l2_mid_pull(self) -> None:
        cfg = a2t_mod.AudioTriggerConfig(
            enabled=True,
            target="both",
            threshold=0.2,
            transient_delta=0.05,
            release_safe_gate=True,
            require_ads_l2=True,
        )
        eng = a2t_mod.AudioToTriggerEngine(cfg)
        eng.evaluate_sample(0.05, 0.05, connection_mode="usb", now=1.0, l2=0, r2=0)
        # No ADS -> blocked
        cmd_no_ads, _, _ = eng.evaluate_sample(0.8, 0.9, connection_mode="usb", now=1.2, l2=0, r2=0)
        assert cmd_no_ads is None
        # ADS held + R2 held -> R2 gear-gated
        cmd_r2_held, _, st_r2 = eng.evaluate_sample(
            0.8, 0.9, connection_mode="usb", now=1.4, l2=150, r2=20
        )
        assert cmd_r2_held is None and st_r2["gear_gated_count"] == 1
        # ADS held + R2 released -> fires ONLY R2 (never swaps L2 mid-pull!)
        cmd_ok, _, _ = eng.evaluate_sample(0.85, 0.95, connection_mode="usb", now=1.6, l2=150, r2=0)
        assert cmd_ok is not None
        assert cmd_ok.left_trigger is None
        assert cmd_ok.right_trigger is not None

    def test_target_l2_require_ads_and_release_safe_gate_rejected_unless_gate_disabled(
        self,
    ) -> None:
        with pytest.raises(ValueError, match="target='l2'"):
            a2t_mod.AudioTriggerConfig(
                enabled=True, target="l2", require_ads_l2=True, release_safe_gate=True
            )
        # Disabling release_safe_gate explicitly allows it
        cfg_unsafe = a2t_mod.AudioTriggerConfig(
            enabled=True, target="l2", require_ads_l2=True, release_safe_gate=False
        )
        assert cfg_unsafe.target == "l2"


class TestFix07HidSemTimeoutStreakLocking:
    @allow_mock("WAIVER-078")
    def test_read_and_write_streaks_isolated_and_write_streak_mutated_under_write_lock(
        self,
    ) -> None:
        sess = wsess._HidSession(
            handle=1, read_event=2, write_event=3,
            hid=SimpleNamespace(), kernel32=SimpleNamespace(), get_last_error=lambda: 0,
        )
        assert wsess._record_io_outcome(sess, ok=False, err=121, is_read=True) is False
        assert wsess._record_io_outcome(sess, ok=False, err=121, is_read=True) is False
        assert sess.read_sem_timeout_streak == 2
        assert sess.write_sem_timeout_streak == 0
        assert sess.sem_timeout_streak == 2
        # Write success must NOT clear read streak
        assert wsess._record_io_outcome(sess, ok=True, err=0, is_read=False) is False
        assert sess.read_sem_timeout_streak == 2
        # Setter sets both for backward compat
        sess.sem_timeout_streak = 0
        assert sess.read_sem_timeout_streak == 0 and sess.write_sem_timeout_streak == 0

        # _execute_write must call _record_io_outcome while holding session.write_lock
        dev = DeviceInfo(
            path=r"\\?\hid#vid_054c&pid_0ce6", vid=0x054C, pid=0x0CE6,
            product_name="DualSense", connection_mode="usb",
        )
        tx = whid.Win32HidTransport(dev)
        tx._session = sess
        lock_states: list[bool] = []
        orig_rec = wsess._record_io_outcome

        def _spy_rec(s: wsess._HidSession, *, ok: bool, err: int, is_read: bool = True) -> bool:
            lock_states.append(s.write_lock.locked())
            return orig_rec(s, ok=ok, err=err, is_read=is_read)

        with (
            patch.object(whid, "_session_write_raw", return_value=(False, 121, "sem timeout")),
            patch.object(whid, "_record_io_outcome", side_effect=_spy_rec),
            pytest.raises(OSError, match="sem timeout"),
        ):
            tx._execute_write(lambda _s, _p: b"\x02" + b"\x00" * 47)
        assert lock_states == [True]
        assert sess.write_sem_timeout_streak == 1


class TestFix08ProcessFollowIgnoredExe:
    def test_dualsensebridge_exe_ignored(self) -> None:
        assert "dualsensebridge.exe" in pf.IGNORED_NON_GAME_EXES
        af = pf.ProcessLoopbackAutoFollower(
            supported=True,
            os_build=26100,
            config=pf.AutoFollowConfig(
                enabled=True, match_mode="all_non_ignored", focus_debounce_s=0
            ),
            pid_alive_fn=lambda _p: True,
        )
        fg = ForegroundProcess(pid=4242, exe_name="DualSenseBridge.exe")
        dec = af.evaluate(fg, None, now=1.0)
        assert dec.action == "noop"


class TestFix09HijackWatcherLifecycleRace:
    @allow_mock("WAIVER-078")
    def test_stop_in_callback_then_restart_uses_fresh_session_events(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reg_ptrs: list[int] = []
        fake_ole = SimpleNamespace(
            CoInitializeEx=lambda _r, _m: 0,
            CoUninitialize=lambda: None,
        )

        def _vt(_ptr: int, slot: int, *_a: object) -> Any:
            if slot == 6:
                def _reg(_p: int, c_ptr: int) -> int:
                    reg_ptrs.append(c_ptr)
                    return 0
                return _reg
            return lambda *_args: 0

        monkeypatch.setattr(wc, "_create_device_enumerator", lambda _o: 100)
        hw = sp.DefaultAudioHijackWatcher(
            _platform="win32",
            _ole32_loader=lambda: fake_ole,
            _vtable_resolver=_vt,
            _releaser=lambda _p: None,
        )
        assert hw.start(lambda _k: hw.stop()) is True
        old_stop_evt = hw._stop_evt
        assert old_stop_evt is not None
        sp._sig(reg_ptrs[0], "default_device_changed")
        assert old_stop_evt.is_set()
        # Immediate restart spawns a fresh session with a distinct stop_evt
        assert hw.start(None) is True
        assert hw._stop_evt is not None and hw._stop_evt is not old_stop_evt
        assert old_stop_evt.is_set()
        hw.stop()

    @allow_mock("WAIVER-078")
    def test_stop_concurrent_with_slow_start_returns_false(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        entered = threading.Event()
        release = threading.Event()
        fake_ole = SimpleNamespace(CoInitializeEx=lambda _r, _m: 0, CoUninitialize=lambda: None)

        def _slow_ole() -> Any:
            entered.set()
            release.wait(timeout=2.0)
            return fake_ole

        monkeypatch.setattr(wc, "_create_device_enumerator", lambda _o: 100)
        hw = sp.DefaultAudioHijackWatcher(
            _platform="win32",
            _ole32_loader=_slow_ole,
            _vtable_resolver=lambda *_a: (lambda *_x: 0),
            _releaser=lambda _p: None,
        )
        out: list[bool] = []
        t = threading.Thread(target=lambda: out.append(hw.start(None)), daemon=True)
        t.start()
        assert entered.wait(timeout=1.5)
        hw.stop()
        release.set()
        t.join(timeout=2.0)
        assert out == [False]


class TestFix10PiiAmbiguousEnglishWordsGuard:
    @allow_mock("WAIVER-078")
    @pytest.mark.parametrize("word", ["Will", "Link", "Mark", "Grace", "Max", "Page"])
    def test_ambiguous_words_preserved_lowercase_but_scrubbed_capitalized_and_in_paths(
        self, monkeypatch: pytest.MonkeyPatch, word: str
    ) -> None:
        monkeypatch.setenv("USERNAME", word)
        monkeypatch.setenv("USER", word)
        monkeypatch.setenv("COMPUTERNAME", "RIG-99")
        monkeypatch.setenv("HOSTNAME", "RIG-99")
        monkeypatch.setenv("USERDOMAIN", "WORKGROUP")
        monkeypatch.setattr(getpass, "getuser", lambda: word)
        monkeypatch.setattr(socket, "gethostname", lambda: "RIG-99")
        low = word.lower()
        prose = f"Status {low} check ok"
        assert pii_mod.scrub_local_identity(prose) == prose
        cap_out = pii_mod.scrub_local_identity(f"Owner {word} on RIG-99")
        assert word not in cap_out and "RIG-99" not in cap_out
        # Health bench passport preserves lowercase English words while scrubbing paths & TitleCase
        pass_prose = hb._scrub_passport_text(f"Signal {low} stays under max 0.05")
        assert low in pass_prose and "max" in pass_prose
        pass_path = hb._scrub_passport_text(rf"Failed C:\Users\{word}\cfg.json for {word}")
        assert word not in pass_path and "<path>" in pass_path


class TestFix11EasyPrefsCorruptBackup:
    def test_corrupt_easy_prefs_backed_up_before_overwrite_only_on_write(
        self, tmp_path: pathlib.Path
    ) -> None:
        prefs_file = tmp_path / "easy_prefs.json"
        bak_file = tmp_path / "easy_prefs.json.corrupt.bak"
        corrupt_raw = b"{not valid json!!!"
        prefs_file.write_bytes(corrupt_raw)
        store = ep.EasyPrefsStore(prefs_file)
        # Read-only load() must NOT write .corrupt.bak
        assert store.load()["easy_mode"] is None
        assert not bak_file.exists()
        # Write backs up original corrupt bytes before overwriting
        store.save_chords_enabled(True)
        assert bak_file.exists() and bak_file.read_bytes() == corrupt_raw
        assert store.load()["chords_enabled"] is True
        # Subsequent clean write does NOT overwrite backup
        bak_file.unlink()
        store.save_chords_enabled(False)
        assert not bak_file.exists()


class TestFix12DeadCodeProfileCloneToctouAndDsuEmptyMac:
    def test_dead_fallback_parsers_removed_and_canonical_decoders_used(self) -> None:
        assert not hasattr(whid, "_FallbackDS5DongleSnapshot")
        assert not hasattr(tbase, "_BDM_REV_MAP")
        info = DeviceInfo(
            path="mock://1", vid=0x054C, pid=0x0CE6, product_name="DualSense",
            connection_mode="usb", hardware_info="0x00000600", update_version="0x0224",
        )
        rev = tbase.decode_device_board_revision(info)
        assert rev is not None and rev["bdm_revision"] == "BDM-040"
        assert isinstance(whid.Win32HidTransport(info).ds5_dongle_snapshot, DS5DongleSnapshot)

    def test_profile_store_clone_concurrent_same_dst_id_has_zero_toctou(
        self, tmp_path: pathlib.Path
    ) -> None:
        store = prof_mod.ProfileStore(tmp_path / "profiles")
        barrier = threading.Barrier(6)
        ok_count = 0
        exists_count = 0
        lock = threading.Lock()

        def _worker() -> None:
            nonlocal ok_count, exists_count
            barrier.wait()
            try:
                store.clone("default", "race_copy")
                with lock:
                    ok_count += 1
            except FileExistsError:
                with lock:
                    exists_count += 1

        threads = [threading.Thread(target=_worker) for _ in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=3.0)
        assert ok_count == 1 and exists_count == 5

    def test_dsu_flags_0x02_unmatched_mac_does_not_register_client(self) -> None:
        srv = dsu.DsuMotionServer()
        spoof_mac = b"\xAA\xBB\xCC\xDD\xEE\xFF"
        payload = struct.pack("<BB6s", 0x02, 0, spoof_mac)
        replies = srv._handle_pad_subscribe(payload, ("127.0.0.1", 41234))
        assert replies == []
        assert len(srv._clients) == 0
        assert srv.get_status()["clients_rejected"] == 0


# =============================================================================
# PART 2: ALL 17 AST Mutation-Killing Tests for core/_runtime/_auto_chains.py
# =============================================================================


class TestAutoChainsAstMutationKillers:
    def test_m17_sanitize_game_id_exact_64_chars(self) -> None:
        exact_64 = "g" * 64
        assert ac._sanitize_game_id(exact_64) == exact_64
        with pytest.raises(ValueError):
            ac._sanitize_game_id("g" * 65)

    def test_m18_device_matches_identity_serial_only_returns_bool(self) -> None:
        dev = DeviceInfo(
            path="p1", vid=0x054C, pid=0x0CE6, product_name="DS",
            connection_mode="usb", serial="ser-1234", mac_address="",
        )
        assert ac._device_matches_identity(dev, cur_mac="", cur_ser="SER-1234") is True
        assert ac._device_matches_identity(dev, cur_mac="", cur_ser="OTHER") is False

    def test_m19_filter_hotplug_candidates_single_mac_or_single_serial(self) -> None:
        d1 = DeviceInfo(
            path="p1", vid=0x054C, pid=0x0CE6, product_name="DS",
            connection_mode="usb", serial="SER-1", mac_address="AA:BB:CC:DD:EE:01",
        )
        d2 = DeviceInfo(
            path="p2", vid=0x054C, pid=0x0CE6, product_name="DS",
            connection_mode="usb", serial="SER-2", mac_address="AA:BB:CC:DD:EE:02",
        )
        assert ac.filter_hotplug_candidates([d1, d2], preferred_serial="SER-1") == [d1]
        assert ac.filter_hotplug_candidates([d1, d2], preferred_mac="AA:BB:CC:DD:EE:02") == [d2]

    def test_m20_start_live_haptics_auto_propagates_auto_true(
        self, tmp_path: pathlib.Path
    ) -> None:
        calls: list[tuple[str, bool]] = []

        class _FakeEng:
            def start_live_haptics(self, mode: str, *, _auto: bool = False) -> Any:
                calls.append((mode, _auto))
                return SimpleNamespace(running=True)

        chains = ac.AutoAutomationChains(_FakeEng(), prefs_path=tmp_path / "p.json")
        chains._start_live_haptics_auto(is_mock=False)
        chains._start_live_haptics_auto(is_mock=True)
        assert calls == [("auto", True), ("mock", True)]

    def test_m21_evaluate_p1_haptics_exact_idle_pause_boundary(
        self, tmp_path: pathlib.Path
    ) -> None:
        pauses: list[tuple[bool, str]] = []
        lh = SimpleNamespace(
            get_status=lambda: SimpleNamespace(running=True, paused=False, pause_reason=""),
            set_paused=lambda p, reason="": pauses.append((p, reason)),
        )
        chains = ac.AutoAutomationChains(
            SimpleNamespace(_live_haptics=lh), prefs_path=tmp_path / "p.json", idle_pause_s=15.0
        )
        chains._haptics_auto_owned = True
        assert chains.evaluate_p1_haptics(
            active_game=None, yield_active=False, connected=True,
            is_mock=False, idle_s=14.99, auto_adapt=True, eco_active=False,
        ) == "steady"
        assert chains.evaluate_p1_haptics(
            active_game=None, yield_active=False, connected=True,
            is_mock=False, idle_s=15.0, auto_adapt=True, eco_active=False,
        ) == "auto_paused"
        assert pauses == [(True, "idle")]

    def test_m22_pick_session_rejects_non_matching_exe_when_g_exes_non_empty(self) -> None:
        sess_other = sp.ActiveAudioSession(
            pid=900, exe_name="random_app.exe", peak=0.8, muted=False
        )
        game = SimpleNamespace(exe_names=("cyberpunk2077.exe",))
        picked = ac.AutoAutomationChains._pick_session(
            [sess_other], fg_pid=999, fg_exe="other.exe", active_game=game
        )
        assert picked is None

    def test_m23_maybe_clear_stale_f7_returns_new_pid_on_concurrent_change(
        self, tmp_path: pathlib.Path
    ) -> None:
        cleared: list[Any] = []
        eng = SimpleNamespace(
            configure_process_loopback=lambda pid, **_kw: cleared.append(pid),
        )
        chains = ac.AutoAutomationChains(
            eng, prefs_path=tmp_path / "p.json", session_lister=lambda **_kw: ()
        )
        chains._last_f7_pid = 111

        def _racy_alive(_pid: int) -> bool:
            chains._last_f7_pid = 222
            return False

        chains._pid_alive_fn = _racy_alive
        assert chains._maybe_clear_stale_f7(active_game=None) == 222
        assert cleared == []

    def test_m24_evaluate_p2_audio_session_exact_2s_interval_boundary(
        self, tmp_path: pathlib.Path
    ) -> None:
        probed: list[float] = []
        configured: list[int | None] = []
        sess = sp.ActiveAudioSession(pid=555, exe_name="game.exe", peak=0.5, muted=False)
        eng = SimpleNamespace(
            _live_haptics=SimpleNamespace(get_status=lambda: SimpleNamespace(running=True)),
            configure_process_loopback=lambda pid, **_kw: configured.append(pid),
        )

        def _lister(**_kw: Any) -> tuple[sp.ActiveAudioSession, ...]:
            probed.append(1.0)
            return (sess,)

        chains = ac.AutoAutomationChains(
            eng, prefs_path=tmp_path / "p.json", session_lister=_lister
        )
        chains._last_sess_ts = 100.0
        assert chains.evaluate_p2_audio_session(
            active_game=None, fg_pid=555, fg_exe="game.exe",
            yield_active=False, is_mock=False, now=101.99,
        ) is None
        assert probed == []
        assert chains.evaluate_p2_audio_session(
            active_game=None, fg_pid=555, fg_exe="game.exe",
            yield_active=False, is_mock=False, now=102.0,
        ) == 555
        assert len(probed) == 1 and configured == [555]

    def test_m25_maybe_scan_secondary_pads_exact_8s_interval_boundary(
        self, tmp_path: pathlib.Path
    ) -> None:
        scans: list[int] = []
        eng = SimpleNamespace(scan_controllers=lambda: scans.append(1))
        chains = ac.AutoAutomationChains(eng, prefs_path=tmp_path / "p.json")
        chains._last_t3_ts = 50.0
        assert not chains.maybe_scan_secondary_pads(yield_active=False, is_mock=False, now=57.99)
        assert chains.maybe_scan_secondary_pads(yield_active=False, is_mock=False, now=58.0) is True
        assert scans == [1]

    @allow_mock("WAIVER-078")
    def test_m26_m27_m28_m29_evaluate_usb_after_bt_audio_boundaries_and_4ch(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        notifs: list[tuple[str, str]] = []

        def _notify(t: str, m: str, **_kw: Any) -> bool:
            notifs.append((t, m))
            return True

        chains = ac.AutoAutomationChains(
            SimpleNamespace(),
            prefs_path=tmp_path / "p.json",
            tray_notifier=_notify,
        )
        # M26: disconnect / BT return clears _usb_after_bt_locked=False
        chains._bt_promoted_ts = 10.0
        chains._usb_after_bt_locked = True
        assert chains.evaluate_usb_after_bt_audio(
            connection_mode="bluetooth", connected=True, is_mock=False, now=20.0
        ) is False
        assert chains._usb_after_bt_locked is False

        # M27: exact 8.0s delay boundary triggers evaluation
        empty_snap = SimpleNamespace(probe_available=True, dualsense_render_endpoints=())
        monkeypatch.setattr(wc, "inspect_audio_routing", lambda: empty_snap)
        chains.mark_bt_promoted_to_usb(now=100.0)
        assert chains.evaluate_usb_after_bt_audio(
            connection_mode="usb", connected=True, is_mock=False, now=107.99
        ) is False
        assert chains.evaluate_usb_after_bt_audio(
            connection_mode="usb", connected=True, is_mock=False, now=108.0
        ) is True
        assert len(notifs) == 1

        # M28: exact 60.0s window boundary STILL evaluates
        chains._notified_keys.clear()
        chains.mark_bt_promoted_to_usb(now=200.0)
        assert chains.evaluate_usb_after_bt_audio(
            connection_mode="usb", connected=True, is_mock=False, now=260.0
        ) is True
        chains.mark_bt_promoted_to_usb(now=300.0)
        assert chains.evaluate_usb_after_bt_audio(
            connection_mode="usb", connected=True, is_mock=False, now=360.01
        ) is False

        # M29: exact channels == 4 DualSense USB endpoint passes cleanly!
        ep_4ch = SimpleNamespace(is_dualsense=True, channels=4)
        ok_snap = SimpleNamespace(probe_available=True, dualsense_render_endpoints=(ep_4ch,))
        monkeypatch.setattr(wc, "inspect_audio_routing", lambda: ok_snap)
        chains.mark_bt_promoted_to_usb(now=400.0)
        assert chains.evaluate_usb_after_bt_audio(
            connection_mode="usb", connected=True, is_mock=False, now=410.0
        ) is False
        assert chains._usb_after_bt_locked is False

    @allow_mock("WAIVER-078")
    def test_m30_m31_evaluate_debounced_conflicts_exact_10s_and_non_hijack_warn(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[int] = []
        notifs: list[str] = []
        steam_warn = SimpleNamespace(
            code="STEAM_INPUT_CONFLICT", title="Steam", level="warn",
            summary="s", recommendation="r",
        )
        ok_item = SimpleNamespace(
            code="SPECIAL_K_OK", title="SK", level="ok", summary="ok", recommendation="",
        )

        def _fake_checks(*_a: Any, **_kw: Any) -> list[Any]:
            calls.append(1)
            return [steam_warn]

        def _notify(title: str, _msg: str, **_kw: Any) -> bool:
            notifs.append(title)
            return True

        monkeypatch.setattr(dc, "run_conflict_checks", _fake_checks)
        monkeypatch.setattr(dc, "check_special_k_padwave_conflicts", lambda **_kw: ok_item)
        chains = ac.AutoAutomationChains(
            SimpleNamespace(),
            prefs_path=tmp_path / "p.json",
            tray_notifier=_notify,
        )
        chains._last_conflict_ts = 200.0
        # M30: exact 10.0s boundary runs checks (9.99s debounced)
        chains.evaluate_debounced_conflicts(now=209.99)
        assert calls == []
        res = chains.evaluate_debounced_conflicts(now=210.0)
        assert len(calls) == 1 and res["warn_count"] == 1
        # M31: non-hijack warn must NOT trigger hijack tray toast!
        assert notifs == []

    def test_m33_try_promote_bt_to_usb_includes_bt_path_in_exclude_paths(
        self, tmp_path: pathlib.Path
    ) -> None:
        bt_info = DeviceInfo(
            path=r"\\?\hid#bt_pad", vid=0x054C, pid=0x0CE6, product_name="DS",
            connection_mode="bluetooth", serial="SN123", mac_address="AA:BB:CC:DD:EE:FF",
        )
        usb_info = DeviceInfo(
            path=r"\\?\hid#usb_pad", vid=0x054C, pid=0x0CE6, product_name="DS",
            connection_mode="usb", serial="SN123", mac_address="AA:BB:CC:DD:EE:FF",
        )
        recorded_kw: list[dict[str, Any]] = []

        async def _reconn(**kw: Any) -> bool:
            recorded_kw.append(kw)
            return True

        host = SimpleNamespace(
            _transport=SimpleNamespace(device_info=bt_info),
            _try_hotplug_reconnect=_reconn,
        )
        chains = ac.AutoAutomationChains(
            host, prefs_path=tmp_path / "p.json", hid_enumerator=lambda: [usb_info]
        )
        asyncio.run(ac._try_promote_bt_to_usb(host, chains, now=10.0))
        assert recorded_kw and r"\\?\hid#bt_pad" in recorded_kw[0]["exclude_paths"]

    @allow_mock("WAIVER-078")
    def test_m34_on_engine_tick_treats_pid_zero_as_none(self, tmp_path: pathlib.Path) -> None:
        seen_pids: list[int | None] = []
        tx = SimpleNamespace(is_connected=True, device_info=DeviceInfo(
            path="p", vid=0x054C, pid=0x0CE6, product_name="DS", connection_mode="usb",
        ))
        easy = SimpleNamespace(
            poll_pending_release=lambda: None,
            get_state=lambda: SimpleNamespace(auto_adapt=True, preset="auto"),
        )
        pol = SimpleNamespace(
            active_game=None, yield_active=False, effective_connection_mode=lambda _t: "usb",
        )
        host = SimpleNamespace(
            _transport=tx,
            _policy=pol,
            _detector=SimpleNamespace(last_foreground=SimpleNamespace(exe_name="g.exe", pid=0)),
            _last_input_rx_monotonic=None,
            is_mock=False,
            _explicit_mock=False,
            _easy_ctrl=easy,
        )
        chains = ac.AutoAutomationChains(host, prefs_path=tmp_path / "p.json")
        host._auto_chains = chains
        with (
            patch.object(chains, "evaluate_usb_after_bt_audio", return_value=False),
            patch.object(chains, "evaluate_p1_haptics", return_value="steady"),
            patch.object(
                chains, "evaluate_p2_audio_session",
                side_effect=lambda **kw: seen_pids.append(kw["fg_pid"]),
            ),
            patch.object(chains, "evaluate_p3_telemetry_and_dsu", new=AsyncMock()),
        ):
            asyncio.run(ac.on_engine_tick(host, detect_counter=30))
        assert seen_pids == [None]


# =============================================================================
# PART 3: ALL 5 AST Mutation-Killing Tests for transport/win32_hid.py + Siblings
# =============================================================================


class TestWin32HidAstMutationKillers:
    def test_m63_poll_wait_overlapped_io_returns_hard_win32_error_immediately(self) -> None:
        k32 = SimpleNamespace(
            WaitForSingleObject=lambda _e, _ms: wapi._WAIT_OBJECT_0,
            GetOverlappedResult=lambda _h, _ol, _tr, _w: 0,
        )
        ol = wapi._Overlapped()
        xfer = wintypes.DWORD(0)
        res, wait_err = wapi._poll_wait_overlapped_io(
            1, k32, 2, 10, ctypes.byref(ol), xfer, lambda: 1167
        )
        assert res == (False, 0, 1167) and wait_err == 0
        # ERROR_IO_INCOMPLETE (996) returns None so caller reaps
        res_inc, err_inc = wapi._poll_wait_overlapped_io(
            1, k32, 2, 10, ctypes.byref(ol), xfer, lambda: wapi._ERROR_IO_INCOMPLETE
        )
        assert res_inc is None and err_inc == wapi._ERROR_IO_INCOMPLETE

    def test_m65_dongle_probe_status_to_public_dict(self) -> None:
        st = wenum.DongleProbeStatus(
            connection_kind="usb_or_dongle",
            dualsense_usb_count=1,
            dualsense_bt_count=2,
            pico_bootsel_detected=True,
            pico_usb_detected=False,
        )
        assert st.to_public_dict() == {
            "connection_kind": "usb_or_dongle",
            "dualsense_usb_count": 1,
            "dualsense_bt_count": 2,
            "pico_bootsel_detected": True,
            "pico_usb_detected": False,
        }

    @allow_mock("WAIVER-078")
    def test_m66_scan_usb_interface_markers_exact_512_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen_idx: list[int] = []

        def _enum_iface(_d: Any, _i: Any, _g: Any, idx: int, _if: Any) -> int:
            seen_idx.append(int(idx))
            return 1

        fake_setupapi = SimpleNamespace(
            SetupDiGetClassDevsW=lambda *_a: 1234,
            SetupDiEnumDeviceInterfaces=_enum_iface,
            SetupDiDestroyDeviceInfoList=lambda _d: 1,
        )
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(
            wenum, "_get_cached_win32_hid_libs",
            lambda: SimpleNamespace(setupapi=fake_setupapi),
        )
        monkeypatch.setattr(wenum, "_extract_interface_path", lambda *_a: "")
        assert wenum._scan_usb_interface_markers() == ()
        assert len(seen_idx) == 512 and seen_idx[-1] == 511

    def test_m67_wait_session_cancels_zero_active_cancels_does_not_wait(self) -> None:
        wait_calls: list[float | None] = []

        class _SpyCond(threading.Condition):
            def wait(self, timeout: float | None = None) -> bool:
                wait_calls.append(timeout)
                return super().wait(timeout=0.001)

        sess = wsess._HidSession(
            handle=1, read_event=2, write_event=3,
            hid=SimpleNamespace(), kernel32=SimpleNamespace(),
            get_last_error=lambda: 0, active_cancels=0,
        )
        wsess._wait_session_cancels(sess, _SpyCond(), timeout_s=0.05)
        assert wait_calls == []

    def test_m72_quarantine_orphaned_session_no_duplicate_and_skips_reaped(self) -> None:
        dev = DeviceInfo(
            path=r"\\?\hid#vid_054c&pid_0ce6", vid=0x054C, pid=0x0CE6,
            product_name="DS", connection_mode="usb",
        )
        tx = whid.Win32HidTransport(dev)
        sess_unreaped = wsess._HidSession(
            handle=1, read_event=2, write_event=3,
            hid=SimpleNamespace(), kernel32=SimpleNamespace(), get_last_error=lambda: 0,
        )
        tx._quarantine_orphaned_session(sess_unreaped, "read_event")
        tx._quarantine_orphaned_session(sess_unreaped, "read_event")
        assert tx._retiring_sessions == [sess_unreaped]

        sess_reaped = wsess._HidSession(
            handle=4, read_event=5, write_event=6,
            hid=SimpleNamespace(), kernel32=SimpleNamespace(), get_last_error=lambda: 0,
            closed_slots={"handle", "read_event", "write_event"},
        )
        tx._quarantine_orphaned_session(sess_reaped, "read_event")
        assert sess_reaped not in tx._retiring_sessions
