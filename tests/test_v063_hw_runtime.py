"""v0.6.3 hardware-arrival runtime, audio/loopback, Easy Preset, and Zero-PII tests."""

from __future__ import annotations

import asyncio
import ctypes
import json
import logging
import pathlib
import threading
import time
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge import _cli_runtime
from dualsense_bridge.audio import endpoint_volume as _ep_vol
from dualsense_bridge.audio import wasapi_ctypes as _wc_mod
from dualsense_bridge.audio._session_probe import ActiveAudioSession
from dualsense_bridge.audio.wasapi_com import WasapiEndpointDescriptor, WasapiRenderFormat
from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime import _easy_preset as _ep
from dualsense_bridge.core._runtime import _hid_async as _hid_async
from dualsense_bridge.core._runtime import _process_follow as _pf
from dualsense_bridge.core._runtime import _trigger_rules as _tr
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import ForegroundProcess, GameDetector, GameMetadata
from dualsense_bridge.core.hardware_deck import HardwareControlDeck, HardwareDeckConfig
from dualsense_bridge.core.win32_tray import NullTrayBackend
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.transport._win32_enum import probe_ds5_dongle_status
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport


class _FakePhysicalTransport:
    """Minimal non-mock physical ControllerTransport test double."""

    def __init__(self, device: DeviceInfo) -> None:
        self._info = device
        self._connected = False
        self.sent: list[OutputCommand] = []
        self.close_calls = 0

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
        self.close_calls += 1

    def read_input(self, timeout_ms: int = 10) -> InputState | None:
        del timeout_ms
        return None

    def read_latest_input(self, timeout_ms: int = 10, max_drain: int = 32) -> InputState | None:
        del timeout_ms, max_drain
        return None

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def send_output(self, command: OutputCommand) -> bytes:
        self.sent.append(command)
        return b"\x02" + bytes(47)


class _FakeAudioEndpoint(_ep_vol.MockAudioEndpointController):
    """Distinct AudioEndpointController subclass verifying hot-plug endpoint upgrade."""


def _make_usb_dev(path: str = r"\\?\hid#vid_054c&pid_0ce6#ds5_1") -> DeviceInfo:
    return DeviceInfo(
        path=path,
        vid=0x054C,
        pid=0x0CE6,
        product_name="DualSense Wireless Controller",
        connection_mode="usb",
    )


def _make_game(game_id: str = "rdr2", exe: str = "rdr2.exe") -> GameMetadata:
    return GameMetadata(
        game_id=game_id,
        title="Test Game",
        exe_names=(exe,),
        profile_id="default",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        passthrough_mode="profile",
    )


# ---------------------------------------------------------------------------
# Spec #1 & #5: Standby -> Hot-Plug watcher bring-up + HardwareControlDeck audio upgrade
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-065")
@pytest.mark.unit
def test_spec1_and_spec5_standby_hotplug_brings_up_watchers_and_upgrades_audio_endpoint(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Standby starts mock-safe; hot-plug starts watchers, sets hijack wakeup & upgrades audio."""
    watcher_starts: list[int] = []
    upgraded_ep = _FakeAudioEndpoint(master_volume=0.77)

    monkeypatch.setattr(
        _ep_vol,
        "create_default_audio_endpoint_controller",
        lambda: upgraded_ep,
    )

    @allow_mock("WAIVER-065")
    async def _run() -> None:
        standby_tx = MockDualSenseTransport()
        standby_tx.open()
        eng = DualSenseWorkbenchEngine(
            standby_tx, profile_dir=tmp_path / "prof", explicit_mock=False
        )
        assert eng._custom_ep is False
        assert isinstance(eng._fw2._audio_endpoint, _ep_vol.MockAudioEndpointController)
        chains = eng.get_auto_chains()
        monkeypatch.setattr(chains, "start_watchers", lambda: watcher_starts.append(1))

        # CJ-12: Cold Standby (explicit_mock=False) MUST start watchers on engine start
        _ac.on_engine_start(eng)
        assert watcher_starts == [1]

        # Hot-plug physical DualSense arrival via try_hotplug_reconnect
        usb_dev = _make_usb_dev()
        eng._running = True
        ok = await _hid_async.try_hotplug_reconnect(
            eng,
            lambda: [usb_dev],
            _FakePhysicalTransport,
        )
        assert ok is True
        assert eng.is_mock is False
        assert watcher_starts == [1, 1]
        assert chains._hijack_wakeup.is_set() is True
        assert eng._fw2._audio_endpoint is upgraded_ep
        assert eng._fw2._hardware_deck._audio is upgraded_ep

        # Calling on_hotplug_connected while stopping is a no-op
        eng._stopping = True
        chains._hijack_wakeup.clear()
        _ac.on_hotplug_connected(eng)
        assert chains._hijack_wakeup.is_set() is False
        eng._stopping = False
        await eng.stop()

    asyncio.run(_run())


@allow_mock("WAIVER-065")
@pytest.mark.unit
def test_spec5_custom_endpoint_preserved_and_upgrade_failure_safe(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Injected custom audio endpoint is never replaced; upgrade errors fail closed."""
    custom_ep = _ep_vol.MockAudioEndpointController(master_volume=0.33)
    phys_tx = _FakePhysicalTransport(_make_usb_dev())
    phys_tx.open()
    eng_custom = DualSenseWorkbenchEngine(
        phys_tx,
        profile_dir=tmp_path / "prof_c",
        explicit_mock=False,
        audio_endpoint_controller=custom_ep,
    )
    assert eng_custom._custom_ep is True
    chains_c = eng_custom.get_auto_chains()
    monkeypatch.setattr(chains_c, "start_watchers", lambda: None)
    monkeypatch.setattr(
        _ep_vol,
        "create_default_audio_endpoint_controller",
        lambda: _FakeAudioEndpoint(master_volume=0.99),
    )
    _ac.on_hotplug_connected(eng_custom)
    assert eng_custom._fw2._audio_endpoint is custom_ep

    # Upgrade OSError is safely suppressed on default-endpoint engine
    phys_tx2 = _FakePhysicalTransport(_make_usb_dev(r"\\?\hid#vid_054c&pid_0ce6#ds5_2"))
    phys_tx2.open()
    standby = MockDualSenseTransport()
    standby.open()
    eng_err = DualSenseWorkbenchEngine(standby, profile_dir=tmp_path / "prof_e")
    eng_err._swap_transport(phys_tx2)
    chains_e = eng_err.get_auto_chains()
    monkeypatch.setattr(chains_e, "start_watchers", lambda: None)

    def _boom() -> _ep_vol.AudioEndpointController:
        raise OSError("COM init failed")

    monkeypatch.setattr(_ep_vol, "create_default_audio_endpoint_controller", _boom)
    orig_ep = eng_err._fw2._audio_endpoint
    _ac.on_hotplug_connected(eng_err)
    assert eng_err._fw2._audio_endpoint is orig_ep

    # HardwareControlDeck.set_audio_controller validates type and clears cached status
    deck = HardwareControlDeck(custom_ep, HardwareDeckConfig(enabled=True))
    deck.sync_audio_state(now=1.0)
    assert deck._st.audio_status is not None
    with pytest.raises(TypeError, match="audio_controller"):
        deck.set_audio_controller("bad")  # type: ignore[arg-type]
    new_ep = _FakeAudioEndpoint(master_volume=0.8)
    deck.set_audio_controller(new_ep)
    assert deck._audio is new_ep
    assert deck._st.sync_ts is None
    assert deck._st.audio_status is None


# ---------------------------------------------------------------------------
# Spec #2: P2 Auto-Audio Session dead-PID clear & manual-pin non-hijack
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec2_p2_audio_session_no_manual_pin_hijack_and_dead_pid_clear(
    tmp_path: pathlib.Path,
) -> None:
    """P2 uses _from_auto_follow=True, honors manual pins, avoids loading flap, clears dead PID."""
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "p2", os_build=26100, explicit_mock=True
    )
    eng.start_live_haptics("mock")
    try:
        sessions_active: list[ActiveAudioSession] = [
            ActiveAudioSession(pid=4242, exe_name="rdr2.exe", peak=0.45, muted=False)
        ]
        sessions_all: list[ActiveAudioSession] = list(sessions_active)
        alive_pids: set[int] = {4242}

        def _lister(*, min_peak: float = 0.005) -> tuple[ActiveAudioSession, ...]:
            return tuple(sessions_all if min_peak <= 0.0 else sessions_active)

        chains = _ac.AutoAutomationChains(
            eng,
            prefs_path=tmp_path / "prefs.json",
            session_lister=_lister,
            pid_alive_fn=lambda pid: pid in alive_pids,
            allow_mock=True,
        )
        game = _make_game()

        # 1. P2 attaches PID 4242 WITHOUT triggering auto_follow_manual_override!
        attached = chains.evaluate_p2_audio_session(
            active_game=game, fg_pid=4242, fg_exe="rdr2.exe",
            yield_active=False, is_mock=False, now=10.0,
        )
        assert attached == 4242
        pl_st = eng.get_process_loopback_status()
        assert pl_st["target_pid"] == 4242
        assert pl_st["auto_follow_manual_override"] is False

        # 2. Quiet loading screen (peak=0.0): active_game present & PID alive -> NO flapping!
        sessions_active.clear()
        kept_game = chains.evaluate_p2_audio_session(
            active_game=game, fg_pid=4242, fg_exe="rdr2.exe",
            yield_active=False, is_mock=False, now=15.0,
        )
        assert kept_game == 4242
        assert eng.get_process_loopback_status()["target_pid"] == 4242

        # 3. Unlisted quiet screen (active_game=None) but session exists at min_peak=0.0 -> kept!
        kept_sess = chains.evaluate_p2_audio_session(
            active_game=None, fg_pid=4242, fg_exe="rdr2.exe",
            yield_active=False, is_mock=False, now=20.0,
        )
        assert kept_sess == 4242
        assert eng.get_process_loopback_status()["target_pid"] == 4242

        # 4. Dead PID -> clears _last_f7_pid & resets Process Loopback to None!
        alive_pids.clear()
        cleared = chains.evaluate_p2_audio_session(
            active_game=game, fg_pid=None, fg_exe=None,
            yield_active=False, is_mock=False, now=25.0,
        )
        assert cleared is None
        assert chains._last_f7_pid is None
        pl_cleared = eng.get_process_loopback_status()
        assert pl_cleared["target_pid"] is None
        assert pl_cleared["auto_follow_manual_override"] is False

        # 5. Exited game with no session at min_peak=0.0 (even if pid_alive returns True) -> clears!
        alive_pids.add(5555)
        sessions_active[:] = [
            ActiveAudioSession(pid=5555, exe_name="indie.exe", peak=0.3, muted=False)
        ]
        sessions_all[:] = list(sessions_active)
        assert chains.evaluate_p2_audio_session(
            active_game=None, fg_pid=5555, fg_exe="indie.exe",
            yield_active=False, is_mock=False, now=30.0,
        ) == 5555
        sessions_active.clear()
        sessions_all.clear()
        assert chains.evaluate_p2_audio_session(
            active_game=None, fg_pid=None, fg_exe=None,
            yield_active=False, is_mock=False, now=35.0,
        ) is None
        assert eng.get_process_loopback_status()["target_pid"] is None

        # 6. Manual pin MUST NOT be hijacked by P2!
        eng.configure_process_loopback(9999, include_tree=True)
        assert eng.get_process_loopback_status()["auto_follow_manual_override"] is True
        sessions_active[:] = [
            ActiveAudioSession(pid=7777, exe_name="rdr2.exe", peak=0.8, muted=False)
        ]
        res_manual = chains.evaluate_p2_audio_session(
            active_game=game, fg_pid=7777, fg_exe="rdr2.exe",
            yield_active=False, is_mock=False, now=40.0,
        )
        assert res_manual is None
        assert eng.get_process_loopback_status()["target_pid"] == 9999
    finally:
        eng.stop_live_haptics()


# ---------------------------------------------------------------------------
# Spec #3: GameDetector.last_foreground cache & real PID capture with auto_follow=False
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec3_game_detector_last_foreground_cache_and_pid_guard(tmp_path: pathlib.Path) -> None:
    """GameDetector caches last_foreground; engine captures real PID even with auto_follow=False."""
    class _ExeOnlyProbe:
        def __init__(self) -> None:
            self.exe: str | None = "RDR2.EXE"

        def get_foreground_exe(self) -> str | None:
            return self.exe

    class _PidProbe:
        def __init__(self) -> None:
            self.proc: ForegroundProcess | None = ForegroundProcess(pid=8080, exe_name="RDR2.EXE")

        def get_foreground_exe(self) -> str | None:
            return self.proc.exe_name if self.proc else None

        def get_foreground_process(self) -> ForegroundProcess | None:
            return self.proc

    game = _make_game()
    det_exe = GameDetector(probe=_ExeOnlyProbe(), catalog=(game,))
    assert det_exe.last_foreground is None
    assert det_exe.detect_active_game() == ("rdr2.exe", game)
    assert det_exe.last_foreground == ForegroundProcess(pid=0, exe_name="rdr2.exe")

    det_exe._probe.exe = None  # type: ignore[attr-defined]
    assert det_exe.detect_active_game() == (None, None)
    assert det_exe.last_foreground is None

    # With _PidProbe, engine.tick() captures real PID even when auto_follow is OFF!
    probe = _PidProbe()
    det_pid = GameDetector(probe=probe, catalog=(game,))
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "fg", game_detector=det_pid, os_build=26100, explicit_mock=True
    )
    assert eng.get_process_loopback_status()["auto_follow"] is False
    eng.tick(poll_game=True)
    assert det_pid.last_foreground == ForegroundProcess(pid=8080, exe_name="rdr2.exe")

    # Invalid PID / None clears last_foreground
    probe.proc = ForegroundProcess(pid=0, exe_name="rdr2.exe")
    assert det_pid.detect_active_game_process() == (None, None)
    assert det_pid.last_foreground is None

    # fg_pid=0 guard in _pick_session never matches by PID=0 (matches by exe instead)
    sess_zero = ActiveAudioSession(pid=0, exe_name="other.exe", peak=0.9, muted=False)
    sess_real = ActiveAudioSession(pid=5151, exe_name="rdr2.exe", peak=0.5, muted=False)
    picked = _ac.AutoAutomationChains._pick_session(
        (sess_zero, sess_real), fg_pid=0, fg_exe="rdr2.exe", active_game=game
    )
    assert picked == sess_real


# ---------------------------------------------------------------------------
# Spec #4: direct_hid_yield_games persistence helpers on AutoAutomationChains
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec4_direct_hid_yield_games_persistence_roundtrip_and_preservation(
    tmp_path: pathlib.Path,
) -> None:
    """get_persisted_direct_hid_yield_games is read-only; persist merges preserving other keys."""
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p4", explicit_mock=True)
    prefs_file = tmp_path / "easy_prefs.json"
    chains = _ac.AutoAutomationChains(eng, prefs_path=prefs_file)

    # Read-only when missing: zero disk writes!
    assert chains.get_persisted_direct_hid_yield_games() == frozenset()
    assert not prefs_file.exists()

    # Pre-seed both dismissed_mod_hints and dismissed_mod_suggestions
    prefs_file.write_text(
        json.dumps({"dismissed_mod_hints": ["elden_ring"], "dismissed_mod_suggestions": ["gow"]}),
        encoding="utf-8",
    )
    chains.persist_direct_hid_yield_games(["  RDR2 ", "cyberpunk_2077", "rdr2", "", "../evil"])
    assert chains.get_persisted_direct_hid_yield_games() == frozenset({"cyberpunk_2077", "rdr2"})

    raw = json.loads(prefs_file.read_text(encoding="utf-8"))
    assert raw["direct_hid_yield_games"] == ["cyberpunk_2077", "rdr2"]
    assert raw["dismissed_mod_hints"] == ["elden_ring"]
    assert raw["dismissed_mod_suggestions"] == ["gow"]

    # dismiss_mod_suggestion preserves direct_hid_yield_games too!
    chains.dismiss_mod_suggestion("tlou_part1")
    raw2 = json.loads(prefs_file.read_text(encoding="utf-8"))
    assert raw2["direct_hid_yield_games"] == ["cyberpunk_2077", "rdr2"]
    assert "tlou_part1" in raw2["dismissed_mod_suggestions"]

    # Clearing writes empty list while preserving dismissed keys
    chains.persist_direct_hid_yield_games(())
    assert chains.get_persisted_direct_hid_yield_games() == frozenset()
    assert json.loads(prefs_file.read_text(encoding="utf-8"))["dismissed_mod_hints"] == [
        "elden_ring"
    ]

    # Corrupt file fails closed to empty frozenset without writing
    prefs_file.write_text("{corrupt", encoding="utf-8")
    assert chains.get_persisted_direct_hid_yield_games() == frozenset()


# ---------------------------------------------------------------------------
# Spec #6: _win32_enum.py Pico non-BOOTSEL fix
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec6_pico_non_bootsel_not_classified_as_pico_bootsel() -> None:
    """Non-BOOTSEL Pico USB sets pico_usb_detected=True without connection_kind='pico_bootsel'."""
    st_cdc = probe_ds5_dongle_status(
        hid_devices=[],
        usb_markers=[r"\\?\usb#vid_2e8a&pid_0005#serial123"],
        bootsel_volume_detected=False,
    )
    assert st_cdc.connection_kind == "none"
    assert st_cdc.pico_usb_detected is True
    assert st_cdc.pico_bootsel_detected is False

    # Actual BOOTSEL PID or mounted RPI-RP2 volume still classifies as pico_bootsel
    st_boot = probe_ds5_dongle_status(
        hid_devices=[],
        usb_markers=[r"\\?\usb#vid_2e8a&pid_000f#rp2350"],
        bootsel_volume_detected=False,
    )
    assert st_boot.connection_kind == "pico_bootsel"
    assert st_boot.pico_bootsel_detected is True
    assert st_boot.pico_usb_detected is True

    # USB and BT DualSense counts still retain strict priority over pico_bootsel
    usb_dev = _make_usb_dev()
    bt_dev = DeviceInfo(r"\\?\hid#bt#1", 0x054C, 0x0CE6, "DS5 BT", "bluetooth")
    st_usb = probe_ds5_dongle_status(
        hid_devices=[usb_dev], usb_markers=[], bootsel_volume_detected=True
    )
    assert st_usb.connection_kind == "usb_or_dongle" and st_usb.pico_bootsel_detected is True
    st_bt = probe_ds5_dongle_status(
        hid_devices=[bt_dev], usb_markers=[], bootsel_volume_detected=True
    )
    assert st_bt.connection_kind == "bluetooth" and st_bt.pico_bootsel_detected is True


# ---------------------------------------------------------------------------
# Spec #7: OverflowError -> ValueError float validation parity
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec7_huge_int_overflow_raises_value_error(tmp_path: pathlib.Path) -> None:
    """10**400 raises clean ValueError (never OverflowError) across runtime validators."""
    huge = 10**400

    with pytest.raises(ValueError, match="float range"):
        _tr.ReactiveTriggerConfig(min_bt_interval_s=huge)
    with pytest.raises(ValueError, match="float range"):
        _tr.ReactiveTriggerEngine().evaluate(InputState(), now=huge)

    with pytest.raises(ValueError, match="float range"):
        _pf.AutoFollowConfig(focus_debounce_s=huge)
    with pytest.raises(ValueError, match="float range"):
        _pf.ProcessLoopbackAutoFollower(supported=True).evaluate(None, None, now=huge)

    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "ov", explicit_mock=True)
    easy = _ep.EasyPresetController(eng)
    with pytest.raises(ValueError, match="float range"):
        easy.run_feel_test(now=huge)


# ---------------------------------------------------------------------------
# Spec #10, #12 & #17: EasyPreset R2 mid-pull guard, Standby feel test & non-blocking VCM tap
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec10_r2_mid_pull_defers_auto_adapt_false(tmp_path: pathlib.Path) -> None:
    """auto_adapt=False is deferred whenever r2 >= 16 and flushed only once R2 < 16."""
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "r2", explicit_mock=True)
    easy = _ep.EasyPresetController(eng)

    # Hold R2 >= 16 and disable auto_adapt -> must NOT call set_auto_profile_enabled(False) yet!
    eng.set_mock_input(r2=48)
    writes_before = len(tx.sent_reports)
    st = easy.apply_preset(auto_adapt=False)
    assert st["r2_deferred"] is True
    assert easy.get_status()["r2_deferred"] is True
    assert eng._policy.auto_profile_enabled is True
    assert len(tx.sent_reports) == writes_before
    assert easy.poll_pending_release() is False
    assert eng._policy.auto_profile_enabled is True

    # Release R2 below 16 -> poll_pending_release flushes auto_adapt=False cleanly
    eng.set_mock_input(r2=0)
    assert easy.poll_pending_release() is True
    assert easy.get_status()["r2_deferred"] is False
    assert eng._policy.auto_profile_enabled is False

    # Re-enable, hold R2, request auto_adapt=False, then cancel with auto_adapt=True before release
    easy.apply_preset(auto_adapt=True)
    assert eng._policy.auto_profile_enabled is True
    eng.set_mock_input(r2=32)
    assert easy.apply_preset("auto", auto_adapt=False)["r2_deferred"] is True
    assert eng._policy.auto_profile_enabled is True
    easy.apply_preset(auto_adapt=True)
    eng.set_mock_input(r2=0)
    easy.poll_pending_release()
    assert eng._policy.auto_profile_enabled is True

    # Wave-2 Court #406: auto_adapt=False with r2>=16 emits ZERO HID writes in EVERY active preset
    for active_preset in _ep.EASY_PRESET_ORDER:
        eng.set_mock_input(r2=0)
        easy.apply_preset(active_preset, auto_adapt=True)
        assert eng._policy.auto_profile_enabled is True
        eng.set_mock_input(r2=200)
        tx_before = len(tx.sent_reports)
        res = easy.apply_preset(auto_adapt=False)
        assert len(tx.sent_reports) - tx_before == 0, f"{active_preset} flushed HID mid-pull!"
        assert res["r2_deferred"] is True
        assert easy.get_status()["r2_deferred"] is True
        assert eng._policy.auto_profile_enabled is True
        assert easy.poll_pending_release() is False
        eng.set_mock_input(r2=0)
        assert easy.poll_pending_release() is True
        assert easy.get_status()["r2_deferred"] is False
        assert eng._policy.auto_profile_enabled is False


@allow_mock("WAIVER-065")
@pytest.mark.unit
def test_spec12_run_feel_test_standby_guard_and_real_hw_played_propagation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Feel test returns no_controller before cooldown in Standby and propagates HW played=False."""
    # 1. Standby (is_mock=True, explicit_mock=False) -> no_controller, zero cooldown consumed!
    standby_tx = MockDualSenseTransport()
    standby_tx.open()
    eng_sb = DualSenseWorkbenchEngine(
        standby_tx, profile_dir=tmp_path / "sb", explicit_mock=False
    )
    easy_sb = _ep.EasyPresetController(eng_sb, feel_test_cooldown_s=10.0)
    r_sb = easy_sb.run_feel_test(now=100.0)
    assert r_sb == {
        "ok": False, "triggered": False, "reason": "no_controller", "preset": "auto",
    }
    assert easy_sb._last_feel_ts < 0.0  # Cooldown NOT consumed!

    # 2. Swap to real physical transport -> immediately fires without false cooldown!
    phys_tx = _FakePhysicalTransport(_make_usb_dev())
    phys_tx.open()
    eng_sb._swap_transport(phys_tx)
    results: list[dict[str, Any] | Exception] = [
        {"played": True},
        {"played": False, "reason": "WASAPI endpoint busy"},
        OSError("audio failure"),
    ]

    def _fake_ct(*_a: Any, **_kw: Any) -> dict[str, Any]:
        nxt = results.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    monkeypatch.setattr(eng_sb, "run_channel_test", _fake_ct)
    r_ok = easy_sb.run_feel_test(now=100.1)
    assert r_ok == {"ok": True, "triggered": True, "reason": "ok", "preset": "auto"}

    r_busy = easy_sb.run_feel_test(now=115.0)
    assert r_busy == {
        "ok": False, "triggered": False, "reason": "WASAPI endpoint busy", "preset": "auto",
    }

    r_err = easy_sb.run_feel_test(now=130.0)
    assert r_err == {"ok": False, "triggered": False, "reason": "unavailable", "preset": "auto"}

    # Disconnected physical transport -> no_controller
    phys_tx.close()
    assert easy_sb.run_feel_test(now=150.0)["reason"] == "no_controller"

    # 3. explicit_mock=True -> returns triggered=True, reason="ok"
    em_tx = MockDualSenseTransport()
    em_tx.open()
    eng_em = DualSenseWorkbenchEngine(em_tx, profile_dir=tmp_path / "em", explicit_mock=True)
    easy_em = _ep.EasyPresetController(eng_em)
    assert easy_em.run_feel_test(now=10.0) == {
        "ok": True, "triggered": True, "reason": "ok", "preset": "auto",
    }


@allow_mock("WAIVER-064", "WAIVER-065")
@pytest.mark.unit
def test_spec17_vcm_tap_non_blocking_single_flight(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real HW mode-switch VCM tap runs in single-flight daemon thread without blocking caller."""
    phys_tx = _FakePhysicalTransport(_make_usb_dev())
    phys_tx.open()
    eng = DualSenseWorkbenchEngine(phys_tx, profile_dir=tmp_path / "vcm", explicit_mock=False)
    started = threading.Event()
    release = threading.Event()
    calls: list[int] = []

    def _slow_ct(*_a: Any, **_kw: Any) -> dict[str, Any]:
        calls.append(1)
        started.set()
        release.wait(timeout=2.0)
        return {"played": True}

    monkeypatch.setattr(eng, "run_channel_test", _slow_ct)
    easy = _ep.EasyPresetController(eng)

    t0 = time.monotonic()
    easy.apply_preset("fps")
    elapsed = time.monotonic() - t0
    assert elapsed < 0.25
    assert started.wait(timeout=1.0) is True
    assert easy._vcm_tap_busy is True

    # Rapid second preset switch while busy MUST skip duplicate VCM tap (single-flight!)
    easy.apply_preset("race")
    assert len(calls) == 1

    release.set()
    deadline = time.monotonic() + 1.0
    while easy._vcm_tap_busy and time.monotonic() < deadline:
        time.sleep(0.01)
    assert easy._vcm_tap_busy is False

    # Next switch after completion fires a fresh tap
    started.clear()
    easy.apply_preset("story")
    assert started.wait(timeout=1.0) is True
    assert len(calls) == 2

    # Standby (is_mock=True, explicit_mock=False) skips VCM tap completely
    sb_tx = MockDualSenseTransport()
    sb_tx.open()
    eng_sb = DualSenseWorkbenchEngine(sb_tx, profile_dir=tmp_path / "vcm_sb", explicit_mock=False)
    sb_calls: list[int] = []
    monkeypatch.setattr(eng_sb, "run_channel_test", lambda *_a, **_kw: sb_calls.append(1))
    _ep.EasyPresetController(eng_sb).apply_preset("fps")
    assert sb_calls == []


# ---------------------------------------------------------------------------
# Spec #15: Wire set_tray_notifier on startup and clear on teardown
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec15_tray_notifier_wired_on_start_and_cleared_on_teardown(
    tmp_path: pathlib.Path,
) -> None:
    """start_tray_controller wires AutoAutomationChains tray notifier; teardown clears it."""
    async def _run() -> None:
        tx = MockDualSenseTransport()
        tx.open()
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "tray", explicit_mock=True)
        backend = NullTrayBackend()
        shutdown = asyncio.Event()
        tray, tray_task, bg_tasks = await _cli_runtime.start_tray_controller(
            eng,
            "http://127.0.0.1:8765",
            shutdown,
            asyncio.get_running_loop(),
            open_url=lambda _u: None,
            backend=backend,
        )
        assert tray is not None
        chains = eng.get_auto_chains()
        assert chains._tray_notifier == tray.show_notification
        assert chains._notify_tray("test:k", "Title", "Body") is True
        assert len(backend.notifications) == 1

        await _cli_runtime.teardown_serve(
            None, None, eng, tx, tray_task=tray_task, tray=tray, tray_bg_tasks=bg_tasks
        )
        assert chains._tray_notifier is None

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #16: Yield-active USB unplug detection via passive hid_enumerator
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec16_yield_active_usb_unplug_detected_passively_on_hid_removal(
    tmp_path: pathlib.Path,
) -> None:
    """On hid_removal while yield_active, close transport passively only when its path vanishes."""
    async def _run() -> None:
        usb_dev = _make_usb_dev(r"\\?\hid#vid_054c&pid_0ce6#unplug_test")
        phys_tx = _FakePhysicalTransport(usb_dev)
        phys_tx.open()
        eng = DualSenseWorkbenchEngine(phys_tx, profile_dir=tmp_path / "unplug")
        eng._yield_active = True

        present_devices: list[DeviceInfo] = [usb_dev]
        chains = _ac.AutoAutomationChains(
            eng,
            prefs_path=tmp_path / "prefs_u.json",
            hid_enumerator=lambda: list(present_devices),
        )

        # 1. hid_arrival while yielding -> does NOT close transport
        chains._on_device_event("hid_arrival")
        await _ac._handle_hotplug_signal(eng, chains, now=1.0)
        assert phys_tx.is_connected is True and phys_tx.close_calls == 0

        # 2. hid_removal while device path is STILL enumerated (another HID removed) -> stays open!
        chains._on_device_event("hid_removal")
        await _ac._handle_hotplug_signal(eng, chains, now=2.0)
        assert phys_tx.is_connected is True and phys_tx.close_calls == 0

        # 3. hid_removal after device path vanished -> passively closes transport with 0 HID writes!
        present_devices.clear()
        chains._on_device_event("hid_removal")
        await _ac._handle_hotplug_signal(eng, chains, now=3.0)
        assert phys_tx.is_connected is False
        assert phys_tx.close_calls == 1
        assert phys_tx.sent == []

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Spec #18: Zero-PII WASAPI endpoint GUID fallback scrub
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-065")
@pytest.mark.unit
def test_spec18_wasapi_empty_friendly_name_never_leaks_endpoint_guid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Empty friendly_name falls back to static Zero-PII labels instead of MMDevice GUID."""
    endpoint_guid = "{0.0.0.00000000}.{11223344-5566-7788-99aa-bbccddeeff00}"

    # 1. Loopback default-device path with empty friendly_name
    def _vt_loopback(ptr: int, slot: int, _rt: Any, *_at: Any) -> Any:
        if ptr == 100 and slot == 4:
            def _get_def(_p: int, _fl: int, _r: int, out: Any) -> int:
                ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p)).contents.value = 200
                return 0
            return _get_def
        if ptr == 100 and slot == 5:
            def _get_dev(_p: int, _eid: str, out: Any) -> int:
                ctypes.cast(out, ctypes.POINTER(ctypes.c_void_p)).contents.value = 300
                return 0
            return _get_dev
        raise AssertionError(f"Unexpected vtable call: {ptr}:{slot}")

    monkeypatch.setattr(_wc_mod, "_vtable_func", _vt_loopback)
    monkeypatch.setattr(_wc_mod, "com_release", lambda _p: None)
    monkeypatch.setattr(
        _wc_mod,
        "_describe_imm_device",
        lambda _ole, _dev: WasapiEndpointDescriptor(
            endpoint_id=endpoint_guid,
            friendly_name="",
            instance_id=r"HDAUDIO\FUNC_01&VEN_10EC",
            is_dualsense=False,
        ),
    )
    cap1 = _wc_mod.Win32WasapiLoopbackCapture()
    assert cap1._pick_capture_device(object(), 100) == 200
    assert cap1.endpoint_name == "System Loopback Endpoint"
    assert endpoint_guid not in cap1.endpoint_name

    # 2. Loopback fallback enumeration path (when default device is DualSense)
    monkeypatch.setattr(
        _wc_mod,
        "_describe_imm_device",
        lambda _ole, _dev: WasapiEndpointDescriptor(
            endpoint_id="{ds}", friendly_name="DualSense", instance_id="VID_054C&PID_0CE6",
            is_dualsense=True,
        ),
    )
    monkeypatch.setattr(
        _wc_mod,
        "enumerate_wasapi_render_endpoints",
        lambda: [
            WasapiEndpointDescriptor(
                endpoint_id=endpoint_guid,
                friendly_name="   ",
                instance_id=r"HDAUDIO\FUNC_01&VEN_10EC",
                is_dualsense=False,
            )
        ],
    )
    cap2 = _wc_mod.Win32WasapiLoopbackCapture()
    assert cap2._pick_capture_device(object(), 100) == 300
    assert cap2.endpoint_name == "System Loopback Endpoint"
    assert endpoint_guid not in cap2.endpoint_name

    # 3. DualSense 4-ch render path with empty friendly_name
    ren = _wc_mod.Win32WasapiDualSenseRender()
    ren._ole32 = type("_Ole", (), {"CoTaskMemFree": staticmethod(lambda _p: None)})()
    monkeypatch.setattr(ren, "_get_device_ptr", lambda _e, _id: 400)
    monkeypatch.setattr(_wc_mod, "_activate_audio_client", lambda _d: 500)
    monkeypatch.setattr(
        _wc_mod,
        "_extract_mix_format",
        lambda _c, _o: (600, WasapiRenderFormat(48_000, 4, 32, "float32")),
    )
    monkeypatch.setattr(ren, "_init_render_client", lambda _d, _c, _m: (500, None, 0, False))
    monkeypatch.setattr(ren, "_read_render_buffer_size", lambda _c: 960)
    monkeypatch.setattr(_wc_mod, "_get_audio_service", lambda _c, _iid: 700)
    monkeypatch.setattr(
        ren, "_resolve_render_vtable", lambda _c, _r: (object(), object(), object())
    )
    monkeypatch.setattr(_wc_mod, "_vtable_func", lambda _p, _s, _rt, *_at: (lambda _ptr: 0))
    ep_ds = WasapiEndpointDescriptor(
        endpoint_id=endpoint_guid,
        friendly_name="",
        instance_id="VID_054C&PID_0CE6",
        is_dualsense=True,
    )
    ren._open_candidate_device(100, ep_ds)
    assert ren.endpoint_name == "DualSense 4-ch WASAPI"
    assert endpoint_guid not in ren.endpoint_name


# ---------------------------------------------------------------------------
# Spec #19: Zero-PII DSX UDP non-loopback peer IP masking
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_spec19_dsx_udp_masks_non_loopback_peer_ip(
    tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Non-loopback peer IPs are masked to '<non-loopback>' in recent_events and logs."""
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "dsx", explicit_mock=True)
    srv = DsxUdpServer(eng, host="127.0.0.1", port=0)

    with caplog.at_level(logging.WARNING, logger="dualsense_bridge.mods.dsx_udp"):
        assert srv.handle_datagram(b"{}", ("203.0.113.42", 55555)) is None
        assert srv.handle_datagram(b"{}", ("2001:db8::99", 55556, 0, 0)) is None

    stats = srv.get_stats()
    assert stats["packets_rejected"] == 2
    assert len(stats["recent_events"]) == 2
    for ev in stats["recent_events"]:
        assert ev["peer"] == "<non-loopback>"
        assert ev["errors"] == ["Rejected non-loopback DSX UDP peer: <non-loopback>"]

    dump = json.dumps(stats) + "\n" + caplog.text
    for secret in ("203.0.113.42", "2001:db8::99", "55555", "55556"):
        assert secret not in dump
