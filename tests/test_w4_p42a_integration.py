"""Cross-lane integration & Court Round-1 regression tests for Wave 4 Phase 4.2A."""

from __future__ import annotations

import asyncio
import io
import pathlib
import threading
import types
import zipfile
from typing import Any

import pytest

from dualsense_bridge import _cli_runtime
from dualsense_bridge.audio._com_primitives import _is_recoverable_device_error
from dualsense_bridge.core._runtime import _easy_preset, _snapshot
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import CommandArbiter, merge_output_commands
from dualsense_bridge.doctor._scrub import scrub_pii_text
from dualsense_bridge.mods import _installer_archive
from dualsense_bridge.protocol.constants import TriggerOpcode
from dualsense_bridge.protocol.reports import (
    DS5DongleSnapshot,
    OutputCommand,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect, UnsafeTriggerOpcodeError
from dualsense_bridge.telemetry.receivers import TelemetryManager
from dualsense_bridge.transport._win32_enum import DeviceArrivalWatcher
from dualsense_bridge.transport.mock import MockDualSenseTransport


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.mark.unit
def test_p42a_hw003_orphan_backup_survives_locked_unreferenced_restore_failure(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HW-003: failed restore of unreferenced preserved backup MUST NOT delete backup_dir."""
    target_root = tmp_path / "game"
    target_root.mkdir()
    (target_root / "mod.dll").write_bytes(b"vanilla-dll")
    (target_root / "extra.ini").write_bytes(b"corrupted-ini")

    backup_dir = tmp_path / "backups" / "mod_a"
    backup_files = backup_dir / "files"
    backup_files.mkdir(parents=True)
    preserved_extra = backup_files / "extra.ini"
    preserved_extra.write_bytes(b"vanilla-extra-ini")

    zip_path = tmp_path / "mod.zip"
    zip_path.write_bytes(_make_zip_bytes({"mod.dll": b"modded-dll"}))
    manifest_path = tmp_path / "manifests" / "mod_a.json"
    manifest_path.parent.mkdir(parents=True)

    orig_restore = _installer_archive._atomic_restore_backup_file

    def _failing_restore(
        bkp: pathlib.Path,
        troot: pathlib.Path,
        rel: pathlib.Path,
        target: pathlib.Path,
    ) -> None:
        if target.name == "extra.ini":
            raise PermissionError("WinError 32 simulated lock on extra.ini")
        orig_restore(bkp, troot, rel, target)

    monkeypatch.setattr(_installer_archive, "_atomic_restore_backup_file", _failing_restore)

    with pytest.raises(PermissionError, match="extra.ini"):
        _installer_archive._run_install_transaction_impl(
            "mod_a",
            zip_path,
            "0" * 64,
            target_root,
            backup_dir,
            backup_files,
            manifest_path,
            max_uncompressed_bytes=1024 * 1024,
            preserved_backups={"extra.ini": pathlib.Path("extra.ini")},
        )

    assert preserved_extra.exists()
    assert preserved_extra.read_bytes() == b"vanilla-extra-ini"
    assert (target_root / "mod.dll").read_bytes() == b"vanilla-dll"


@pytest.mark.unit
def test_p42a_hw001_bug038_easy_preset_and_playground_mid_pull_extended_opcode(
    tmp_path: pathlib.Path,
) -> None:
    """HW-001 x BUG-038: mid-pull hold preserves authorized 0x22 trigger without crashing."""
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p", explicit_mock=True)
    now = 1000.0
    bow_r2 = TriggerEffect(
        mode="bow", position=2, end_position=6, strength=5, snap_force=4
    )
    assert bow_r2.encode(allow_unofficial=True)[0] == int(TriggerOpcode.BOW)
    eng._arbiter.set_layer(
        "GAME_PROFILE",
        OutputCommand(right_trigger=bow_r2, allow_unofficial_triggers=True),
        label="profile:bow_adventure",
        now=now,
    )
    eng.flush_output(now=now, note="bow_active")
    eng.set_mock_input(l2=0, r2=220)

    ctrl = _easy_preset.EasyPresetController(eng, clock=lambda: now)
    assert getattr(eng, "_easy_ctrl", None) is ctrl

    res_fps = ctrl.apply_preset("fps", now=now + 1.0)
    assert res_fps["preset"] == "fps"
    assert res_fps["r2_deferred"] is True
    assert eng._last_sent_command is not None
    assert eng._last_sent_command.right_trigger == bow_r2

    res_pg = ctrl.run_feel_playground("abs_brake", now=now + 2.0)
    assert res_pg["active"] is True
    assert res_pg["r2_deferred"] is True
    assert eng._last_sent_command.right_trigger == bow_r2

    assert ctrl._fire_hid_rumble_fallback(0.45, now=now + 2.5) is True
    res_rain = ctrl.run_feel_playground("rain_vcm", now=now + 3.0)
    assert res_rain["active"] is True

    # Non-held side must STILL reject unauthorized unofficial opcodes!
    with pytest.raises(UnsafeTriggerOpcodeError):
        _easy_preset.EasyPresetController._build_trigger_command(
            left_trigger=bow_r2,
            right_trigger=bow_r2,
            left_held=False,
            right_held=True,
        )

    # Releasing R2 below threshold applies deferred official preset trigger safely.
    eng.set_mock_input(l2=0, r2=0)
    ctrl.apply_preset("fps", now=now + 4.0)
    assert eng._last_sent_command.right_trigger is not None
    assert eng._last_sent_command.right_trigger != bow_r2
    eng._last_sent_command.right_trigger.encode(allow_unofficial=False)


@pytest.mark.unit
def test_p42a_proto008_bug038_haptic_lpf_tristate_merge_and_arbiter() -> None:
    """PROTO-008 x BUG-038: tri-state haptic_lpf=False survives merge and arbiter resolution."""
    m1 = merge_output_commands(OutputCommand(), OutputCommand(haptic_lpf=False))
    assert m1.haptic_lpf is False
    m2 = merge_output_commands(OutputCommand(haptic_lpf=True), OutputCommand(haptic_lpf=False))
    assert m2.haptic_lpf is False
    m3 = merge_output_commands(OutputCommand(haptic_lpf=True), OutputCommand(haptic_lpf=None))
    assert m3.haptic_lpf is True

    arb = CommandArbiter()
    arb.set_layer("DEFAULT", OutputCommand(haptic_lpf=True), label="default", now=10.0)
    arb.set_layer("MANUAL_LAB", OutputCommand(haptic_lpf=False), label="manual", now=10.0)
    resolved = arb.resolve(now=10.0).command
    assert resolved.haptic_lpf is False
    wire = build_usb_output_report(resolved)
    assert (wire[2] & 0x20) != 0
    assert wire[40] == 0x00


@pytest.mark.unit
def test_p42a_bug038_merge_output_commands_blocks_unauthorized_unofficial_override() -> None:
    """BUG-038 negative criteria: official-only override cannot smuggle unofficial right_trigger."""
    bow = TriggerEffect(mode="bow", position=2, end_position=6, strength=5, snap_force=4)
    base = OutputCommand(left_trigger=bow, allow_unofficial_triggers=True)
    override = OutputCommand(right_trigger=bow, allow_unofficial_triggers=False)
    merged = merge_output_commands(base, override)
    assert merged.allow_unofficial_triggers is False
    with pytest.raises(UnsafeTriggerOpcodeError):
        build_usb_output_report(merged)

    # Merging an official right_trigger onto an authorized unofficial left_trigger stays allowed.
    official = TriggerEffect(mode="feedback", position=2, strength=4)
    ok_merged = merge_output_commands(
        base, OutputCommand(right_trigger=official, allow_unofficial_triggers=False)
    )
    assert ok_merged.allow_unofficial_triggers is True
    assert len(build_usb_output_report(ok_merged)) == 48


@pytest.mark.unit
def test_p42a_hw004_bug023_snapshot_default_dongle_keys_match_to_public_dict() -> None:
    """HW-004 x BUG-023: _DEFAULT_DONGLE_PUBLIC matches DS5DongleSnapshot.to_public_dict()."""
    pub = DS5DongleSnapshot().to_public_dict()
    assert set(_snapshot._DEFAULT_DONGLE_PUBLIC.keys()) == set(pub.keys())
    assert _snapshot._DEFAULT_DONGLE_PUBLIC["feature_0xf7_supported"] is False
    assert _snapshot._DEFAULT_DONGLE_PUBLIC["feature_0xf9_supported"] is False


@pytest.mark.unit
def test_p42a_nits_tray_late_start_mac_scrub_winerror_regex_cm_guard() -> None:
    """Verify all Phase 4.2A Court Round-1 nits."""
    # 1. Late tray start stops even if _stop_requested was already True.
    class _LateTray:
        def __init__(self) -> None:
            self._stop_requested = True
            self.is_running = True
            self.stop_calls = 0

        def stop(self) -> None:
            self.stop_calls += 1

    async def _run_late_tray() -> int:
        tray: Any = _LateTray()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bool] = loop.create_future()
        loop.call_later(0.05, fut.set_result, True)
        await _cli_runtime.cleanup_aborted_tray_start(tray, fut)
        await asyncio.sleep(0.08)
        return int(tray.stop_calls)

    assert asyncio.run(_run_late_tray()) >= 2

    # 2. Multi-segment compact MAC scrubbing.
    scrubbed = scrub_pii_text('{"device_bt_mac": "AABBCCDDEEFF", "my_ctrl_mac": "001122334455"}')
    assert "AABBCCDDEEFF" not in scrubbed
    assert "001122334455" not in scrubbed

    # 3. [WinError N] regex match without prefix collision.
    assert _is_recoverable_device_error(OSError("[WinError 1167] The device is not connected"))
    assert not _is_recoverable_device_error(OSError("[WinError 11670] unrelated error"))

    # 4. DeviceArrivalWatcher._drain_stale_handles skips unregister inside CM callback thread.
    unreg_calls: list[int] = []

    def _unreg(h: int) -> int:
        unreg_calls.append(h)
        return 0

    watcher = DeviceArrivalWatcher(_platform="win32")
    watcher._stopped = True
    watcher._handles = [1234]
    watcher._active_cfg = types.SimpleNamespace(CM_Unregister_Notification=_unreg)
    watcher._callback_tids.add(threading.get_ident())
    watcher._drain_stale_handles()
    assert unreg_calls == []
    assert watcher._handles == [1234]
    watcher._callback_tids.discard(threading.get_ident())
    watcher._drain_stale_handles()
    assert unreg_calls == [1234]


@pytest.mark.unit
def test_p42a_bug057_telemetry_cross_loop_open_sockets_invalidation_no_deadlock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BUG-057: cross-loop stop() during _open_udp_sockets() must not self-deadlock _state_lock."""
    mgr = TelemetryManager(forza_port=0, f1_port=-1, beamng_port=-1, codemasters_port=-1)
    entered_open = threading.Event()
    resume_open = threading.Event()
    orig_open = mgr._open_udp_sockets

    def _paused_open(allowed: frozenset[str] | None = None) -> Any:
        res = orig_open(allowed)
        entered_open.set()
        assert resume_open.wait(timeout=3.0)
        return res

    monkeypatch.setattr(mgr, "_open_udp_sockets", _paused_open)
    start_errors: list[BaseException] = []

    def _run_start() -> None:
        try:
            asyncio.run(mgr.start(poll_hz=30.0))
        except BaseException as exc:
            start_errors.append(exc)

    th = threading.Thread(target=_run_start, name="t-telemetry-start-race", daemon=True)
    th.start()
    assert entered_open.wait(timeout=3.0)

    # Cross-loop stop() advances _lifecycle_gen while start() is paused in _open_udp_sockets()
    asyncio.run(mgr.stop())
    resume_open.set()
    th.join(timeout=3.0)
    assert not th.is_alive(), "TelemetryManager._spawn_poll_task deadlocked on _state_lock!"
    assert start_errors == []
    # _state_lock must remain free and manager stopped with 0 leaked sockets
    assert mgr._state_lock.acquire(timeout=1.0)
    mgr._state_lock.release()
    assert mgr.is_running is False
    assert mgr.bound_ports == {}

