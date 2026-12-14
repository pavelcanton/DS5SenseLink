"""Comprehensive Wave 5 Track 2 feature, security, coverage, and hygiene test suite.

Covers:
- FEAT-01: Pre-flight PC conflict & Win11 audio-hijack auditor (Layer 2b, Zero-PII)
- FEAT-02: Win11 Zero-Touch F7 Game-Follow per-process WASAPI auto-attach
- FEAT-03: Stdlib-only headless local CLI remote (`dualsense-bridge ctl`)
- FEAT-04: Decoded trigger feedback, safe release-gated ADS L2->R2, Returnal 2-stage preset
- FEAT-05: Per-profile `haptics_dsp` override + low-battery tactile heartbeat
- Wave 5 architecture, AST/LOC, Layer DAG, Zero-PII, and Trigger Opcode Firewall guards
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import ctypes
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import threading
import types
from collections.abc import Iterator
from dataclasses import asdict, replace
from typing import Any, Literal

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge import cli
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.audio.process_loopback import ProcessLoopbackUnsupportedError
from dualsense_bridge.audio.wasapi_com import (
    AudioEndpointRoutingInfo,
    AudioRoutingSnapshot,
    inspect_audio_routing,
)
from dualsense_bridge.core._runtime._process_follow import (
    IGNORED_NON_GAME_EXES,
    AutoFollowConfig,
    ProcessLoopbackAutoFollower,
    _MockProcessLoopbackCapture,
    is_win32_pid_alive,
)
from dualsense_bridge.core._runtime._trigger_rules import (
    LowBatteryHeartbeatPulse,
    ReactiveTriggerConfig,
    ReactiveTriggerEngine,
    _validate_level_opt,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import (
    ForegroundProcess,
    GameDetector,
    GameMetadata,
    WindowsProcessProbe,
)
from dualsense_bridge.core.power_guardian import (
    PowerGuardian,
    PowerGuardianConfig,
)
from dualsense_bridge.core.profiles import (
    HapticsDspOverrideModel,
    ProfileConfigModel,
    ProfileStore,
    TriggerConfigModel,
)
from dualsense_bridge.core.recipes import decode_recipe, encode_triggers_recipe
from dualsense_bridge.doctor.checks import ServiceRecord, run_diagnostics
from dualsense_bridge.doctor.conflicts import (
    WindowsConflictProbe,
    _bind_toolhelp_kernel32,
    _is_unsafe_reparse_or_symlink,
    _list_safe_steam_userdata_dirs,
    _load_native_usb_steam_games,
    _merge_override_state,
    _parse_steam_config_vdf,
    _read_steam_registry_path,
    _safe_read_vdf_text,
    audit_audio_default_hijack,
    audit_competing_hid_apps,
    audit_dualsense_haptics_health,
    audit_steam_input_conflicts,
    run_conflict_checks,
)
from dualsense_bridge.protocol.constants import TriggerOpcode
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    UnsafeTriggerOpcodeError,
    decode_trigger_feedback,
    decode_trigger_feedback_pair,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.client import (
    FORBIDDEN_PORT,
    BridgeLocalClient,
    ClientTransportError,
    ClientValidationError,
    _decode_json_body,
    _format_host_header,
    build_validated_trigger_payload,
    strip_csrf_tokens,
    validate_local_port,
    validate_loopback_host,
    validate_request_path,
    validate_timeout,
)
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


# =============================================================================
# Shared deterministic fakes
# =============================================================================


class _FakeConflictProbe:
    def __init__(
        self,
        *,
        audio: AudioRoutingSnapshot | Exception | None = None,
        exes: frozenset[str] | Exception = frozenset(),
        steam_root: pathlib.Path | Exception | None = None,
    ) -> None:
        self._audio = audio
        self._exes = exes
        self._steam_root = steam_root

    def inspect_audio_routing(self) -> AudioRoutingSnapshot:
        if isinstance(self._audio, Exception):
            raise self._audio
        if self._audio is None:
            return AudioRoutingSnapshot(probe_available=True)
        return self._audio

    def list_running_process_names(self) -> frozenset[str]:
        if isinstance(self._exes, Exception):
            raise self._exes
        return self._exes

    def find_steam_root(self) -> pathlib.Path | None:
        if isinstance(self._steam_root, Exception):
            raise self._steam_root
        return self._steam_root


class _FakeFgProbe:
    def __init__(self, fg: ForegroundProcess | None = None) -> None:
        self.fg: ForegroundProcess | None = fg

    def get_foreground_exe(self) -> str | None:
        return self.fg.exe_name if self.fg is not None else None

    def get_foreground_process(self) -> ForegroundProcess | None:
        return self.fg


class _StubSystemProbe:
    """Minimal SystemProbe stub matching existing 7-item doctor contract."""

    def get_os_build(self) -> int:
        return 26300

    def is_tcp_port_listening(self, port: int) -> bool:
        return False

    def is_udp_port_available(self, port: int) -> bool:
        return True

    def query_service(self, name: str) -> ServiceRecord:
        return ServiceRecord(name=name, installed=False)

    def has_active_bluetooth_radio(self) -> bool:
        return True

    def list_dualsense_hid(self) -> list[DeviceInfo]:
        return []

    def list_audio_endpoints(self) -> list[AudioEndpointInfo]:
        return []


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
        return port if port != FORBIDDEN_PORT else _free_loopback_port()


def _details_dict(item: Any) -> dict[str, Any]:
    assert isinstance(item.details, dict)
    return dict(item.details)


@contextlib.contextmanager
def _live_bridge_server(tmp_path: pathlib.Path) -> Iterator[tuple[int, DualSenseWorkbenchEngine]]:
    """Run real local aiohttp Bridge web server in a background thread on 127.0.0.1:<free>."""
    transport = MockDualSenseTransport()
    transport.open()
    engine = DualSenseWorkbenchEngine(
        transport=transport,
        profile_dir=tmp_path / "profiles",
    )
    app = create_web_app(engine)
    ready = threading.Event()
    stop_evt: list[asyncio.Event] = []
    loop_holder: list[asyncio.AbstractEventLoop] = []
    port_holder: list[int] = []
    err_holder: list[BaseException] = []

    def _run() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_holder.append(loop)
        ev = asyncio.Event()
        stop_evt.append(ev)

        async def _serve() -> None:
            runner = web.AppRunner(app)
            await runner.setup()
            try:
                site = web.TCPSite(runner, "127.0.0.1", 0)
                await site.start()
                srv: Any = site._server
                assert srv is not None and srv.sockets
                port_holder.append(int(srv.sockets[0].getsockname()[1]))
                ready.set()
                await ev.wait()
            finally:
                await runner.cleanup()

        try:
            loop.run_until_complete(_serve())
        except BaseException as exc:  # pragma: no cover - surfaced to caller
            err_holder.append(exc)
            ready.set()
        finally:
            loop.close()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    ready.wait(timeout=5.0)
    if err_holder:
        raise err_holder[0]
    try:
        yield port_holder[0], engine
    finally:
        if loop_holder and stop_evt:
            loop_holder[0].call_soon_threadsafe(stop_evt[0].set)
        thread.join(timeout=5.0)
        asyncio.run(engine.stop())


# =============================================================================
# FEAT-01: Pre-Flight PC Conflict & Win11 Audio-Hijack Auditor
# =============================================================================


def test_feat01_audio_default_hijack_and_haptics_health() -> None:
    unavail = AudioRoutingSnapshot(probe_available=False)
    assert audit_audio_default_hijack(unavail).level == "info"
    assert audit_dualsense_haptics_health(unavail).level == "info"

    main_spk = AudioEndpointRoutingInfo(
        label="Realtek Speakers", is_dualsense=False, channels=2, channel_mask=0x0003
    )
    ds_healthy = AudioEndpointRoutingInfo(
        label="Speakers (Wireless Controller)",
        is_dualsense=True,
        channels=4,
        channel_mask=0x0033,
        muted=False,
        volume_scalar=0.85,
    )
    ds_zero_mask = replace(ds_healthy, channel_mask=0x0000)

    clean_snap = AudioRoutingSnapshot(
        probe_available=True,
        default_render_console=main_spk,
        default_render_comms=main_spk,
        default_capture_console=None,
        default_capture_comms=main_spk,
        dualsense_render_endpoints=(ds_healthy, ds_zero_mask),
    )
    hi_ok = audit_audio_default_hijack(clean_snap)
    hi_ok_d = _details_dict(hi_ok)
    assert hi_ok.level == "ok"
    assert hi_ok_d["hijacked_roles"] == []
    assert hi_ok_d["roles"]["capture_console"] is None

    hp_ok = audit_dualsense_haptics_health(clean_snap)
    assert hp_ok.level == "ok"
    assert len(_details_dict(hp_ok)["endpoints"]) == 2

    no_ds_snap = AudioRoutingSnapshot(probe_available=True, dualsense_render_endpoints=())
    assert audit_dualsense_haptics_health(no_ds_snap).level == "info"

    ds_broken_2ch = AudioEndpointRoutingInfo(
        label="DualSense Wireless Controller",
        is_dualsense=True,
        channels=2,
        channel_mask=0x0003,
        muted=True,
        volume_scalar=0.25,
    )
    ds_bad_mask = AudioEndpointRoutingInfo(
        label="DualSense Edge",
        is_dualsense=True,
        channels=4,
        channel_mask=0x000F,
        muted=False,
        volume_scalar=0.90,
    )
    hijacked_snap = AudioRoutingSnapshot(
        probe_available=True,
        default_render_console=ds_broken_2ch,
        default_capture_comms=ds_bad_mask,
        dualsense_render_endpoints=(ds_broken_2ch, ds_bad_mask),
    )
    hi_warn = audit_audio_default_hijack(hijacked_snap)
    assert hi_warn.level == "warn"
    assert _details_dict(hi_warn)["hijacked_roles"] == ["render_console", "capture_comms"]

    hp_warn = audit_dualsense_haptics_health(hijacked_snap)
    assert hp_warn.level == "warn"
    rows = _details_dict(hp_warn)["endpoints"]
    issues = {i for row in rows for i in row["issues"]}
    assert issues == {"channels_lt_4", "unexpected_channel_mask", "muted", "low_volume"}


@allow_mock("WAIVER-113")
def test_feat01_steam_vdf_parser_reparse_bounds_and_zero_pii(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert audit_steam_input_conflicts(None).level == "info"

    cfg_vdf = (
        "\ufeff// header comment\n"
        '"InstallConfigStore"\n{\n'
        '  "Software" { "Valve" { "Steam" {\n'
        '    "AccountName" "secret_user_123"\n'
        '    "PersonaName" "MyRealName"\n'
        '    "EscapedVal" "hello \\"world\\""\n'
        '    "UnclosedKey" "UnclosedVal\n'
        "    UnquotedKey unquoted_val//inline\n"
        "    SteamController_PSSupport 2\n"
        "  }}}\n"
        "}\n}\n"
    )
    assert _parse_steam_config_vdf(cfg_vdf) == "2"
    assert _parse_steam_config_vdf('"empty" { "k" "v" } // eof no nl') is None
    assert _parse_steam_config_vdf('"SteamController_PSSupport" "eof_unclosed') == "eof_unclosed"
    assert _details_dict(
        audit_steam_input_conflicts(tmp_path / "no_cfg_steam")
    )["global_ps_support"] == "blocked_reparse"

    catalog = _load_native_usb_steam_games()
    assert len(catalog) >= 10
    target_app_id = sorted(catalog)[0]
    other_app_id = sorted(catalog)[1]

    steam_root = tmp_path / "Steam"
    (steam_root / "config").mkdir(parents=True)
    (steam_root / "config" / "config.vdf").write_text(cfg_vdf, encoding="utf-8")
    userdata = steam_root / "userdata"
    userdata.mkdir()
    (userdata / "not_numeric").mkdir()
    (userdata / "999999").write_text("file_not_dir", encoding="utf-8")
    for idx in range(18):
        u = userdata / f"{100000 + idx}"
        (u / "config").mkdir(parents=True)
        if idx == 0:
            lc = (
                '"UserLocalConfigStore"\n{\n'
                '  "friends" { "PersonaName" "TopSecretPII" }\n'
                '  "Software" { "Valve" { "Steam" { "apps" {\n'
                f'    "{target_app_id}" {{ "UseSteamControllerConfig" "2" }}\n'
                f'    "{other_app_id}" {{ "UseSteamControllerConfig" "1" }}\n'
                '    "not_an_id" { "UseSteamControllerConfig" "2" }\n'
                '    "999999999" { "UseSteamControllerConfig" "2" }\n'
                "  }}}}\n}\n"
            )
            (u / "config" / "localconfig.vdf").write_text(lc, encoding="utf-8")
        elif idx == 1:
            lc = (
                '"UserLocalConfigStore" { "apps" {'
                f' "{target_app_id}" {{ "UseSteamControllerConfig" "0" }}'
                " } }\n"
            )
            (u / "config" / "localconfig.vdf").write_text(lc, encoding="utf-8")

    assert len(_list_safe_steam_userdata_dirs(steam_root)) == 16

    item = audit_steam_input_conflicts(steam_root)
    item_d = _details_dict(item)
    assert item.level == "warn"
    assert item_d["global_ps_support"] == "enabled_all"
    conflicts: list[dict[str, Any]] = item_d["conflicts"]
    assert len(conflicts) == 2
    by_app = {c["steam_app_id"]: c for c in conflicts}
    assert by_app[target_app_id]["detected_state"] == "per_game_forced_enabled"
    assert by_app[other_app_id]["detected_state"] == "global_forced_enabled"
    for row in conflicts:
        assert set(row.keys()) == {
            "game_id",
            "title",
            "steam_app_id",
            "detected_state",
            "recommended_state",
        }
    serialized = json.dumps(asdict(item))
    for forbidden in ("secret_user_123", "MyRealName", "TopSecretPII", "100000", str(tmp_path)):
        assert forbidden not in serialized

    (steam_root / "config" / "config.vdf").write_text(
        '"InstallConfigStore" { "SteamController_PSSupport" "0" }', encoding="utf-8"
    )
    (userdata / "100000" / "config" / "localconfig.vdf").write_text(
        f'"UserLocalConfigStore" {{ "apps" {{ "{target_app_id}" {{ '
        '"UseSteamControllerConfig" "0" } } }',
        encoding="utf-8",
    )
    clean_item = audit_steam_input_conflicts(steam_root)
    assert clean_item.level == "ok"
    assert _details_dict(clean_item)["global_ps_support"] == "disabled"

    (steam_root / "config" / "config.vdf").write_text(
        '"InstallConfigStore" { "SteamController_PSSupport" "1" }', encoding="utf-8"
    )
    assert _details_dict(audit_steam_input_conflicts(steam_root))["global_ps_support"] == (
        "enabled_without_support"
    )
    (steam_root / "config" / "config.vdf").write_text(
        '"InstallConfigStore" { "SteamController_PSSupport" "9" }', encoding="utf-8"
    )
    assert _details_dict(audit_steam_input_conflicts(steam_root))["global_ps_support"] == "unknown"
    assert _merge_override_state("0", "1") == "1"
    assert _merge_override_state("0", "0") == "0"
    assert _merge_override_state("2", "0") == "2"

    # Reparse / symlink / oversized VDF fail-closed guards
    assert _is_unsafe_reparse_or_symlink(tmp_path / "does_not_exist") is True

    fake_stat_lnk = types.SimpleNamespace(
        st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0, st_file_attributes=0
    )
    monkeypatch.setattr(os, "lstat", lambda _p: fake_stat_lnk)
    assert _is_unsafe_reparse_or_symlink(steam_root) is True
    assert _details_dict(audit_steam_input_conflicts(steam_root))["global_ps_support"] == (
        "blocked_reparse"
    )
    assert _safe_read_vdf_text(steam_root, ("config", "config.vdf")) is None
    assert _list_safe_steam_userdata_dirs(steam_root) == []

    fake_stat_reparse = types.SimpleNamespace(
        st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0xA0000003, st_file_attributes=0x0400
    )
    monkeypatch.setattr(os, "lstat", lambda _p: fake_stat_reparse)
    assert _is_unsafe_reparse_or_symlink(steam_root) is True

    fake_stat_attr_only = types.SimpleNamespace(
        st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0, st_file_attributes=0x0400
    )
    monkeypatch.setattr(os, "lstat", lambda _p: fake_stat_attr_only)
    assert _is_unsafe_reparse_or_symlink(steam_root) is True

    monkeypatch.undo()
    monkeypatch.setattr(os.path, "isjunction", lambda _p: True, raising=False)
    assert _is_unsafe_reparse_or_symlink(steam_root) is True
    monkeypatch.undo()

    import dualsense_bridge.doctor.conflicts as conf_mod

    # scandir OSError & unsafe userdata child skipped
    monkeypatch.setattr(os, "scandir", lambda _p: (_ for _ in ()).throw(OSError("denied")))
    assert _list_safe_steam_userdata_dirs(steam_root) == []
    monkeypatch.undo()
    monkeypatch.setattr(
        conf_mod,
        "_is_unsafe_reparse_or_symlink",
        lambda p: p.name == "100000",
    )
    assert all(d.name != "100000" for d in _list_safe_steam_userdata_dirs(steam_root))
    monkeypatch.undo()

    # SEC-030: os.open OSError & mid-read growth exceeding _MAX_VDF_BYTES
    orig_os_open = os.open
    monkeypatch.setattr(os, "open", lambda *_a, **_kw: (_ for _ in ()).throw(OSError()))
    assert _safe_read_vdf_text(steam_root, ("config", "config.vdf")) is None
    monkeypatch.setattr(os, "open", orig_os_open)

    monkeypatch.setattr(conf_mod, "_MAX_VDF_BYTES", 8)
    assert _safe_read_vdf_text(steam_root, ("config", "config.vdf")) is None
    assert _safe_read_vdf_text(steam_root, ("config",)) is None
    fake_small_stat = types.SimpleNamespace(
        st_mode=stat.S_IFREG | 0o644, st_size=4, st_reparse_tag=0, st_file_attributes=0
    )
    monkeypatch.setattr(os, "lstat", lambda _p: fake_small_stat)
    assert _safe_read_vdf_text(steam_root, ("config", "config.vdf")) is None
    monkeypatch.undo()

    _load_native_usb_steam_games.cache_clear()
    monkeypatch.setattr(conf_mod, "load_json_resource", lambda _n: {"bad": True})
    assert _load_native_usb_steam_games() == {}
    _load_native_usb_steam_games.cache_clear()
    monkeypatch.undo()


@allow_mock("WAIVER-113")
def test_feat01_competing_hid_apps_probe_and_doctor_integration(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    warn_item = audit_competing_hid_apps(
        frozenset({"DS4Windows.exe", "steam.exe", "PlayStationAccessories.exe", "  "})
    )
    assert warn_item.level == "warn"
    assert _details_dict(warn_item)["warn_apps"] == ["ds4windows.exe"]
    assert _details_dict(warn_item)["info_apps"] == ["playstationaccessories.exe"]

    info_item = audit_competing_hid_apps(frozenset({"PlayStationAccessories.exe", "steam.exe"}))
    assert info_item.level == "info"
    assert _details_dict(info_item)["warn_apps"] == []

    ok_item = audit_competing_hid_apps(frozenset({"steam.exe", "explorer.exe"}))
    assert ok_item.level == "ok"

    items_ok = run_conflict_checks(_FakeConflictProbe(exes=frozenset({"explorer.exe"})))
    assert len(items_ok) == 7
    legacy_codes = [
        "AUDIO_DEFAULT_HIJACK",
        "DUALSENSE_HAPTICS_ENDPOINT_HEALTH",
        "STEAM_INPUT_CONFLICT",
        "COMPETING_HID_APPS",
    ]
    assert [i.code for i in items_ok[:4]] == legacy_codes

    items_err = run_conflict_checks(
        _FakeConflictProbe(
            audio=RuntimeError(r"COM error at C:\Users\Alice\secret.dll"),
            exes=RuntimeError("snap fail"),
            steam_root=RuntimeError("reg fail"),
        )
    )
    assert all(i.level == "warn" for i in items_err[:4])
    assert "Alice" not in json.dumps([asdict(i) for i in items_err])

    rep_legacy = run_diagnostics(probe=_StubSystemProbe())
    assert len(rep_legacy.items) == 7
    rep_full = run_diagnostics(
        probe=_StubSystemProbe(),
        conflict_probe=_FakeConflictProbe(exes=frozenset({"dsx.exe"})),
    )
    assert len(rep_full.items) == 14
    assert any(i.code == "COMPETING_HID_APPS" and i.level == "warn" for i in rep_full.items)

    import dualsense_bridge.doctor.conflicts as conf_mod

    probe = WindowsConflictProbe()
    monkeypatch.setattr(
        conf_mod, "inspect_audio_routing", lambda: AudioRoutingSnapshot(probe_available=False)
    )
    assert probe.inspect_audio_routing().probe_available is False

    monkeypatch.setattr(sys, "platform", "linux")
    assert probe.list_running_process_names() == frozenset()
    assert _read_steam_registry_path() is None
    monkeypatch.undo()

    class _FakeK32:
        def __init__(self, entries: list[str], *, handle: int = 123, fail: bool = False) -> None:
            self._entries = entries
            self._idx = 0
            self._handle = handle
            self._fail = fail
            self.closed = False
            self.CreateToolhelp32Snapshot = self._snap
            self.Process32FirstW = self._first
            self.Process32NextW = self._next
            self.CloseHandle = self._close

        def _snap(self, _flags: int, _pid: int) -> int:
            if self._fail:
                raise OSError("boom")
            return self._handle

        def _first(self, _h: int, entry_ptr: Any) -> int:
            if not self._entries:
                return 0
            entry_ptr._obj.szExeFile = self._entries[0]
            self._idx = 1
            return 1

        def _next(self, _h: int, entry_ptr: Any) -> int:
            if self._idx >= len(self._entries):
                return 0
            entry_ptr._obj.szExeFile = self._entries[self._idx]
            self._idx += 1
            return 1

        def _close(self, _h: int) -> int:
            self.closed = True
            return 1

    fake_k32 = _FakeK32(["DS4Windows.exe", "", "explorer.exe"])
    monkeypatch.setattr(conf_mod, "_bind_toolhelp_kernel32", lambda: fake_k32)
    assert probe.list_running_process_names() == frozenset({"ds4windows.exe", "explorer.exe"})
    assert fake_k32.closed is True

    monkeypatch.setattr(conf_mod, "_bind_toolhelp_kernel32", lambda: _FakeK32([], handle=-1))
    assert probe.list_running_process_names() == frozenset()

    monkeypatch.setattr(conf_mod, "_bind_toolhelp_kernel32", lambda: _FakeK32([], fail=True))
    assert probe.list_running_process_names() == frozenset()

    monkeypatch.delattr(ctypes, "WinDLL", raising=False)
    with pytest.raises(OSError):
        _bind_toolhelp_kernel32()
    monkeypatch.undo()

    # Bind helper with synthetic WinDLL binds all 4 prototypes cleanly
    def _fake_windll(_name: str, **_kw: Any) -> Any:
        return types.SimpleNamespace(
            CreateToolhelp32Snapshot=types.SimpleNamespace(),
            Process32FirstW=types.SimpleNamespace(),
            Process32NextW=types.SimpleNamespace(),
            CloseHandle=types.SimpleNamespace(),
        )

    monkeypatch.setattr(ctypes, "WinDLL", _fake_windll)
    bound_k32 = _bind_toolhelp_kernel32()
    assert bound_k32.CloseHandle.restype is not None
    monkeypatch.undo()

    steam_dir = tmp_path / "FakeSteam"
    steam_dir.mkdir()

    class _FakeRegKey:
        def __init__(self, val: str) -> None:
            self.val = val

        def __enter__(self) -> _FakeRegKey:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    calls: list[int] = [0]

    def _fake_open(_h: int, _sub: str) -> _FakeRegKey:
        calls[0] += 1
        if calls[0] == 1:
            raise OSError("missing")
        if calls[0] == 2:
            return _FakeRegKey(str(tmp_path / "missing_dir"))
        return _FakeRegKey(str(steam_dir))

    fake_winreg = types.SimpleNamespace(
        HKEY_CURRENT_USER=1,
        HKEY_LOCAL_MACHINE=2,
        OpenKey=_fake_open,
        QueryValueEx=lambda k, _v: (k.val, 1),
    )
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
    assert probe.find_steam_root() == steam_dir
    monkeypatch.setattr(fake_winreg, "OpenKey", lambda _h, _s: (_ for _ in ()).throw(OSError()))
    assert probe.find_steam_root() is None
    monkeypatch.undo()

    monkeypatch.setattr(sys, "platform", "linux")
    assert inspect_audio_routing().probe_available is False
    monkeypatch.undo()


# =============================================================================
# FEAT-02: Win11 Zero-Touch F7 Game-Follow Per-Process WASAPI Auto-Attach
# =============================================================================


@allow_mock("WAIVER-113")
def test_feat02_auto_follow_state_machine_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = AutoFollowConfig(enabled=True, match_mode="all_non_ignored", focus_debounce_s=1.0)
    assert cfg.to_dict()["match_mode"] == "all_non_ignored"

    bad_configs: tuple[dict[str, Any], ...] = (
        {"enabled": "yes"},
        {"match_mode": "wildcard"},
        {"focus_debounce_s": True},
        {"focus_debounce_s": -0.5},
        {"focus_debounce_s": 12.0},
        {"focus_debounce_s": float("nan")},
        {"sticky_on_alt_tab": 1},
        {"fallback_to_system_on_exit": 0},
    )
    for bad_kw in bad_configs:
        with pytest.raises(ValueError):
            AutoFollowConfig(**bad_kw)

    f_win10 = ProcessLoopbackAutoFollower(
        supported=False, os_build=19045, config=AutoFollowConfig(enabled=True)
    )
    assert f_win10.enabled is False
    assert f_win10.evaluate(ForegroundProcess(100, "RDR2.exe"), None).reason == "unsupported_os"
    with pytest.raises(ProcessLoopbackUnsupportedError):
        f_win10.set_enabled(True)
    with pytest.raises(ProcessLoopbackUnsupportedError):
        f_win10.update_config({"enabled": True})

    alive_pids: set[int] = {4242, 5151}
    follower = ProcessLoopbackAutoFollower(
        supported=True,
        os_build=26300,
        config=AutoFollowConfig(enabled=False, focus_debounce_s=1.5),
        pid_alive_fn=lambda pid: pid in alive_pids,
    )
    game = GameMetadata(
        exe_names=("rdr2.exe",),
        title="Red Dead Redemption 2",
        profile_id="fps_tactical",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        game_id="rdr2",
    )
    fg_game = ForegroundProcess(4242, "RDR2.exe")
    fg_discord = ForegroundProcess(999, "discord.exe")

    assert follower.evaluate(fg_game, game, now=1.0).reason == "disabled"
    assert follower.set_enabled(True) is False
    assert follower.enabled is True
    assert follower.config.enabled is True

    assert follower.evaluate(fg_game, game, yield_active=True, now=2.0).reason == "yield_active"

    d1 = follower.evaluate(fg_game, game, now=10.0)
    assert d1.action == "noop" and d1.reason == "debouncing"
    d2 = follower.evaluate(fg_game, game, now=11.0)
    assert d2.action == "noop" and d2.reason == "debouncing"

    d3 = follower.evaluate(fg_game, game, now=11.6)
    assert d3.action == "attach" and d3.target_pid == 4242 and d3.target_exe == "rdr2.exe"
    assert follower.evaluate(fg_game, game, now=12.0).reason == "already_attached"
    st = follower.get_status()
    assert st["auto_follow_active"] is True and st["auto_follow_attached_pid"] == 4242

    assert "discord.exe" in IGNORED_NON_GAME_EXES
    assert follower.evaluate(fg_discord, None, now=13.0).reason == "sticky"
    assert follower.evaluate(None, None, now=13.5).reason == "sticky"

    alive_pids.discard(4242)
    d_exit = follower.evaluate(fg_discord, None, now=14.0)
    assert d_exit.action == "fallback_system" and d_exit.reason == "process_exited"

    fg_indie = ForegroundProcess(5151, "MyIndieGame.exe")
    assert follower.evaluate(fg_indie, None, now=20.0).reason == "ignored"
    follower.update_config(
        {
            "match_mode": "all_non_ignored",
            "focus_debounce_s": 0.0,
            "sticky_on_alt_tab": False,
            "fallback_to_system_on_exit": True,
        }
    )
    with pytest.raises(ValueError):
        follower.update_config({"bogus_key": True})
    d_indie = follower.evaluate(fg_indie, None, now=21.0)
    assert d_indie.action == "attach" and d_indie.target_pid == 5151

    d_tab = follower.evaluate(ForegroundProcess(777, "chrome.exe"), None, now=22.0)
    assert d_tab.action == "fallback_system" and d_tab.reason == "alt_tab_fallback"

    assert follower.evaluate(fg_indie, None, now=23.0).action == "attach"
    # Dead PID with fallback_to_system_on_exit=False clears attach without fallback
    follower.update_config({"fallback_to_system_on_exit": False})
    alive_pids.discard(5151)
    assert follower.evaluate(None, None, now=23.5).action == "noop"
    alive_pids.add(5151)
    assert follower.evaluate(fg_indie, None, now=23.6).action == "attach"
    assert follower.set_enabled(False) is True
    assert follower.set_enabled(True) is False
    follower.on_manual_configure(8888)
    assert follower.evaluate(fg_indie, None, now=24.0).reason == "manual_pin_override"
    assert follower.set_enabled(False) is False
    follower.on_manual_configure(None)
    follower.set_enabled(True)
    follower.set_supported(False, 19045)
    assert follower.enabled is False

    assert is_win32_pid_alive(0) is False
    assert is_win32_pid_alive(True) is False
    monkeypatch.setattr(sys, "platform", "linux")
    assert is_win32_pid_alive(4242) is True
    monkeypatch.undo()
    monkeypatch.delattr(ctypes, "WinDLL", raising=False)
    assert is_win32_pid_alive(4242) is True
    monkeypatch.undo()
    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: (_ for _ in ()).throw(OSError()))
    assert is_win32_pid_alive(4242) is True
    monkeypatch.undo()
    assert is_win32_pid_alive(os.getpid()) is True
    assert is_win32_pid_alive(999_999_991) is False

    mock_cap = _MockProcessLoopbackCapture(4242)
    assert "4242" in mock_cap.endpoint_name


@allow_mock("WAIVER-113")
def test_feat02_ppl_fallback_and_engine_api_integration(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _get_pid(_hwnd: int, pid_ptr: Any) -> int:
        pid_ptr._obj.value = 7777
        return 1

    def _first(_snap: int, entry_ptr: Any) -> int:
        entry_ptr._obj.th32ProcessID = 7777
        entry_ptr._obj.szExeFile = "VALORANT.exe"
        return 1

    fake_user32 = types.SimpleNamespace(
        GetForegroundWindow=lambda: 1001,
        GetWindowThreadProcessId=_get_pid,
    )
    fake_k32_ppl = types.SimpleNamespace(
        OpenProcess=lambda _acc, _inh, _pid: 0,
        CloseHandle=lambda _h: 1,
        CreateToolhelp32Snapshot=lambda _f, _p: 55,
        Process32FirstW=_first,
        Process32NextW=lambda _s, _e: 0,
    )
    probe = WindowsProcessProbe(libs=(fake_user32, fake_k32_ppl))
    fg = probe.get_foreground_process()
    assert fg == ForegroundProcess(pid=7777, exe_name="valorant.exe")

    fg_probe = _FakeFgProbe(ForegroundProcess(4242, "Cyberpunk2077.exe"))
    detector = GameDetector(probe=fg_probe)
    tx_f2 = MockDualSenseTransport()
    tx_f2.open()
    engine = DualSenseWorkbenchEngine(
        transport=tx_f2,
        game_detector=detector,
        profile_dir=tmp_path / "profiles",
    )
    try:
        # Exercise both need_profile=False/need_follow=False and need_profile=True/need_follow=False
        engine.set_auto_profile_enabled(False)
        engine.tick(now=98.0, poll_game=True)
        engine.set_auto_profile_enabled(True)
        engine.tick(now=99.0, poll_game=True)

        engine._fw3._process_loopback_supported = True
        engine._fw3._auto_follow.set_supported(True, 26300)
        engine._fw3._auto_follow._pid_alive_fn = lambda pid: pid == 4242
        engine._fw3._auto_follow.update_config({"focus_debounce_s": 0.0})

        st = engine.configure_process_loopback(None, auto_follow=True)
        assert st["auto_follow"] is True

        engine.tick(now=100.0, poll_game=True)
        st2 = engine.get_process_loopback_status()
        assert st2["auto_follow_active"] is True
        assert st2["target_pid"] == 4242
        assert st2["target_exe"] == "cyberpunk2077.exe"

        # Second tick while attached hits noop branch cleanly
        engine.tick(now=100.5, poll_game=True)

        engine._fw3._auto_follow._pid_alive_fn = lambda _pid: False
        fg_probe.fg = ForegroundProcess(100, "explorer.exe")
        engine.tick(now=101.0, poll_game=True)
        st3 = engine.get_process_loopback_status()
        assert st3["target_pid"] is None
        assert st3["auto_follow_reason"] == "process_exited"

        async def _check_http() -> None:
            app = create_web_app(engine)
            async with TestClient(TestServer(app)) as tc:
                s_resp = await tc.get("/api/state")
                csrf = (await s_resp.json())["data"]["csrf_token"]
                resp = await tc.post(
                    "/api/audio/process-loopback",
                    json={"target_pid": None, "auto_follow": False},
                    headers={"X-CSRF-Token": csrf},
                )
                assert resp.status == 200
                body = await resp.json()
                assert body["data"]["process_loopback"]["auto_follow"] is False

        asyncio.run(_check_http())
    finally:
        asyncio.run(engine.stop())


# =============================================================================
# FEAT-03: Stdlib-Only Headless Local CLI Remote (`dualsense-bridge ctl`)
# =============================================================================


def test_feat03_ctl_validation_security_and_stdlib_cold_import() -> None:
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_host("LOCALHOST") == "localhost"
    assert validate_loopback_host("::1") == "::1"
    assert validate_loopback_host("0:0:0:0:0:0:0:1") == "::1"
    for bad_host in (
        123,
        "",
        "127.0.0.1\r\n",
        "fe80::1%eth0",
        "127.0.0.2",
        "::ffff:127.0.0.1",
        "192.168.1.50",
        "0.0.0.0",
        "example.com",
    ):
        with pytest.raises(ClientValidationError):
            validate_loopback_host(bad_host)

    assert validate_local_port(8765) == 8765
    for bad_port in (True, 0, -1, 70000, FORBIDDEN_PORT):
        with pytest.raises(ClientValidationError):
            validate_local_port(bad_port)

    assert validate_timeout(2.5) == 2.5
    for bad_t in (True, "2", 0.01, 60.0, float("nan")):
        with pytest.raises(ClientValidationError):
            validate_timeout(bad_t)

    assert _format_host_header("127.0.0.1", 8765) == "127.0.0.1:8765"
    assert _format_host_header("::1", 8765) == "[::1]:8765"
    with pytest.raises(ClientTransportError):
        _decode_json_body(b"not-json", 200)
    with pytest.raises(ClientTransportError):
        _decode_json_body(b"[1, 2]", 200)

    stripped = strip_csrf_tokens(
        {"csrf_token": "abc", "nested": [{"X-CSRF-Token": "xyz", "ok": True}]}
    )
    assert stripped == {"nested": [{"ok": True}]}

    p_preset = build_validated_trigger_payload(preset="returnal_dual_stage")
    assert p_preset["mode"] == "feedback"
    assert len(p_preset["zones"]) == 10
    p_zones = build_validated_trigger_payload(mode="feedback", zones_csv="0,1,2,3,4,5,6,7,8,8")
    assert p_zones["zones"] == [0, 1, 2, 3, 4, 5, 6, 7, 8, 8]
    bad_trigs: tuple[dict[str, Any], ...] = (
        {"preset": "does_not_exist"},
        {},
        {"mode": "0xFC"},
        {"mode": "continuous"},
        {"mode": "feedback", "zones_csv": "1,2,3"},
        {"mode": "feedback", "zones_csv": "0,1,2,3,4,5,6,7,8,x"},
        {"mode": "feedback", "zones_csv": "0,1,2,3,4,5,6,7,8,9"},
        {"mode": "weapon", "position": 99, "end_position": 6, "strength": 5},
    )
    for bad_kw in bad_trigs:
        with pytest.raises(ClientValidationError):
            build_validated_trigger_payload(**bad_kw)

    c = BridgeLocalClient("127.0.0.1", 8765, 1.0)
    assert "BridgeLocalClient" in repr(c)
    with pytest.raises(ClientValidationError):
        c.select_profile("   ")
    with pytest.raises(ClientValidationError):
        c.apply_trigger("center", p_preset)
    with pytest.raises(ClientValidationError):
        c.disarm_triggers("all")
    with pytest.raises(ClientValidationError):
        c.apply_recipe("   ")
    with pytest.raises(ClientValidationError):
        c.start_haptics("invalid_sink")
    with pytest.raises(ClientValidationError):
        c.start_dsu("127.0.0.1", FORBIDDEN_PORT)
    with pytest.raises(ClientValidationError):
        c.select_slot(4)
    with pytest.raises(ClientValidationError):
        c.select_slot(True)

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, dualsense_bridge.cli as cli, dualsense_bridge.web.client as wc; "
                "cli.build_parser(); "
                "assert 'aiohttp' not in sys.modules, 'aiohttp eagerly imported'; "
                "assert 'pydantic' not in sys.modules, 'pydantic eagerly imported'; "
                "print('COLD_OK')"
            ),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=True,
    )
    assert "COLD_OK" in proc.stdout


@allow_mock("WAIVER-113")
def test_feat03_ctl_live_server_end_to_end_and_error_paths(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    recipe = encode_triggers_recipe(
        TriggerConfigModel(mode="weapon", position=2, end_position=6, strength=6),
        TriggerConfigModel(mode="feedback", position=1, strength=5),
        name="CLI Test Recipe",
    )
    free_dsu_port = _free_loopback_port()

    with _live_bridge_server(tmp_path) as (port, engine):
        p = str(port)
        assert cli.main(["ctl", "--port", p, "status"]) == 0
        out = capsys.readouterr().out
        assert "Battery:" in out and "csrf_token" not in out

        assert cli.main(["ctl", "--port", p, "status", "--json"]) == 0
        out_json = capsys.readouterr().out
        assert "csrf_token" not in out_json
        assert "arbitration" in json.loads(out_json)

        assert cli.main(["ctl", "--port", p, "battery"]) == 0
        assert "Battery:" in capsys.readouterr().out
        assert cli.main(["ctl", "--port", p, "battery", "--json"]) == 0
        assert "battery_percent" in json.loads(capsys.readouterr().out)

        assert cli.main(["ctl", "--port", p, "profile", "list"]) == 0
        assert "default" in capsys.readouterr().out
        alt_prof = next((pr.id for pr in engine.list_profiles() if pr.id != "default"), "default")
        assert cli.main(["ctl", "--port", p, "profile", "select", alt_prof, "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True

        assert (
            cli.main(
                [
                    "ctl", "--port", p, "trigger", "apply",
                    "--side", "right", "--preset", "returnal_dual_stage", "--json",
                ]
            )
            == 0
        )
        assert json.loads(capsys.readouterr().out)["ok"] is True
        assert (
            cli.main(
                [
                    "ctl", "--port", p, "trigger", "apply",
                    "--side", "left", "--mode", "feedback",
                    "--zones", "0,0,2,4,6,8,6,4,2,0",
                ]
            )
            == 0
        )
        capsys.readouterr()
        assert cli.main(["ctl", "--port", p, "trigger", "disarm", "--side", "both", "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["disarmed"] == ["left", "right"]

        assert (
            cli.main(
                ["ctl", "--port", p, "recipe", "apply", recipe, "--save-as", "cli_saved_prof"]
            )
            == 0
        )
        capsys.readouterr()
        assert any(prof.id == "cli_saved_prof" for prof in engine.list_profiles())

        assert cli.main(["ctl", "--port", p, "haptics", "start", "--sink", "mock"]) == 0
        capsys.readouterr()
        assert cli.main(["ctl", "--port", p, "haptics", "stop"]) == 0
        capsys.readouterr()

        assert cli.main(["ctl", "--port", p, "yield", "on"]) == 0
        assert cli.main(["ctl", "--port", p, "yield", "off"]) == 0
        assert cli.main(["ctl", "--port", p, "yield", "on", "--game", "rdr2"]) == 0
        capsys.readouterr()

        assert (
            cli.main(
                [
                    "ctl", "--port", p, "dsu", "start",
                    "--bind-host", "127.0.0.1", "--dsu-port", str(free_dsu_port),
                ]
            )
            == 0
        )
        assert cli.main(["ctl", "--port", p, "dsu", "stop"]) == 0
        capsys.readouterr()
        assert cli.main(["ctl", "--port", p, "dsu", "start", "--dsu-port", "3240"]) == 2
        capsys.readouterr()

        assert cli.main(["ctl", "--port", p, "bt-disconnect"]) == 1
        assert "BT disconnect FAILED:" in capsys.readouterr().out
        slot_cmd = ["ctl", "--port", p, "slot", "select", "1", "--profile", alt_prof]
        assert cli.main(slot_cmd) == 0
        assert cli.main(["ctl", "--port", p, "slot", "select", "0"]) == 0
        capsys.readouterr()

        # Oversized response cap in BridgeLocalClient
        import dualsense_bridge.web.client as client_mod

        client = BridgeLocalClient("127.0.0.1", port)
        monkeypatch.setattr(client_mod, "_MAX_RESPONSE_BYTES", 4)
        with pytest.raises(ClientTransportError):
            client.get("/api/state")
        monkeypatch.undo()
        client._csrf_token = "stale" + "-invalid-csrf"
        res = client.post("/api/profiles/select", {"profile_id": "default"})
        assert res["ok"] is True

        with pytest.raises(ClientTransportError):
            client.select_profile("nonexistent_profile_xyz_999")
        with pytest.raises(ClientTransportError):
            client.get("/api/nonexistent_endpoint_xyz")

        monkeypatch.setattr(client, "_raw_request", lambda *_a, **_kw: (500, {"ok": False}))
        client._csrf_token = None
        with pytest.raises(ClientTransportError):
            client._fetch_csrf_token()
        monkeypatch.setattr(client, "_raw_request", lambda *_a, **_kw: (200, {"data": {}}))
        with pytest.raises(ClientTransportError):
            client._fetch_csrf_token()
        monkeypatch.undo()

    assert cli.main(["ctl", "--host", "192.168.1.9", "status"]) == 2
    assert cli.main(["ctl", "--port", "3240", "status"]) == 2
    assert cli.main(["ctl", "trigger", "apply", "--mode", "0xFC"]) == 2
    dead_port = _free_loopback_port()
    assert cli.main(["ctl", "--port", str(dead_port), "--timeout", "0.2", "status"]) == 3
    capsys.readouterr()


# =============================================================================
# FEAT-04: Decoded Trigger Feedback + Release-Gated ADS L2->R2 + Returnal Preset
# =============================================================================


def test_feat04_decoded_feedback_and_returnal_preset() -> None:
    assert decode_trigger_feedback(0x00).motor_status == "idle"
    assert decode_trigger_feedback(0x03, "feedback").motor_status == "standby"
    assert decode_trigger_feedback(0x03, "feedback").motor_active is False
    assert decode_trigger_feedback(0x10, "feedback").motor_status == "resisting"
    assert decode_trigger_feedback(0x10, "feedback").motor_active is True
    assert decode_trigger_feedback(0x14, "feedback").motor_status == "resisting"
    assert decode_trigger_feedback(0x03, "weapon").motor_status == "weapon_ready"
    assert decode_trigger_feedback(0x13, "weapon").motor_status == "weapon_wall"
    assert decode_trigger_feedback(0x25, "weapon").motor_status == "weapon_fired"
    assert decode_trigger_feedback(0x00, "vibration").motor_status == "standby"
    assert decode_trigger_feedback(0x14, "vibration").motor_status == "vibrating"
    assert decode_trigger_feedback(0x00, "bow").motor_status == "idle"
    assert decode_trigger_feedback(0x13, "bow").motor_status == "active"
    assert decode_trigger_feedback(0x72, "feedback").motor_status == "state_0x7"

    fb = decode_trigger_feedback(0x2F, "weapon")
    assert fb.stop_location == 9 and fb.motor_active is False and fb.motor_status == "weapon_fired"
    assert fb.to_dict()["raw_byte"] == 0x2F

    for bad in (True, -1, 256, "0x20"):
        with pytest.raises((ValueError, TypeError)):
            decode_trigger_feedback(bad)  # type: ignore[arg-type]

    pair = decode_trigger_feedback_pair(0x14, 0x25, l2_mode="feedback", r2_mode="weapon")
    assert pair["left"]["motor_status"] == "resisting"
    assert pair["right"]["motor_status"] == "weapon_fired"

    ret = TRIGGER_PRESETS["returnal_dual_stage"]
    assert ret.mode == "feedback"
    assert ret.zones == (0, 0, 2, 5, 8, 1, 1, 5, 7, 8)
    raw_bytes = ret.encode()
    assert raw_bytes[0] == int(TriggerOpcode.FEEDBACK)
    assert len(raw_bytes) == 11


def test_feat04_reactive_ads_release_gate_hysteresis_and_engine_api(
    tmp_path: pathlib.Path,
) -> None:
    bad_cfgs: tuple[dict[str, Any], ...] = (
        {"enabled": "yes"},
        {"ads_l2_threshold": 10},
        {"ads_l2_threshold": 80, "ads_l2_release_threshold": 80},
        {"r2_release_gate": 0},
        {"min_bt_interval_s": 0.05},
        {"min_bt_interval_s": float("nan")},
        {"disarmed_r2_mode": "invalid"},
    )
    for bad_kw in bad_cfgs:
        with pytest.raises(ValueError):
            ReactiveTriggerConfig(**bad_kw)
    with pytest.raises(UnsafeTriggerOpcodeError):
        ReactiveTriggerConfig(armed_r2_preset="0xFC_factory_cal")

    rte = ReactiveTriggerEngine()
    assert rte.enabled is False and rte.config.enabled is False
    assert rte.evaluate(InputState(l2=200, r2=0), now=1.0).changed is False

    st, changed = rte.update_config(
        {
            "enabled": True,
            "ads_l2_threshold": 96,
            "ads_l2_release_threshold": 64,
            "r2_release_gate": 16,
            "armed_r2_preset": "returnal_dual_stage",
            "disarmed_r2_mode": "off",
            "min_bt_interval_s": 0.12,
        }
    )
    assert st["enabled"] is True and changed is True
    with pytest.raises(ValueError):
        rte.update_config({"unknown_field": 1})

    # CRITICAL HARDWARE SAFETY: L2 pulled while R2 >= 16 -> DEFERRED, zero mid-pull swap!
    s_defer = rte.evaluate(InputState(l2=180, r2=40), now=10.0)
    assert s_defer.changed is False
    assert s_defer.armed is False
    assert s_defer.deferred_mid_pull is True
    assert rte.get_status()["deferred_mid_pull_count"] == 1
    assert rte.get_status()["pending_release_gate"] is True

    s_arm = rte.evaluate(InputState(l2=180, r2=5), now=10.1)
    assert s_arm.changed is True and s_arm.armed is True
    assert s_arm.right_effect == TRIGGER_PRESETS["returnal_dual_stage"]

    s_hold = rte.evaluate(InputState(l2=80, r2=0), now=10.5)
    assert s_hold.changed is False and s_hold.armed is True

    s_rl = rte.evaluate(InputState(l2=10, r2=0), now=10.15)
    assert s_rl.changed is False and s_rl.rate_limited is True and s_rl.armed is True

    s_disarm = rte.evaluate(InputState(l2=10, r2=0), now=10.30)
    assert s_disarm.changed is True and s_disarm.armed is False
    assert s_disarm.right_effect == TriggerEffect(mode="off")

    base_cmd = OutputCommand()
    assert rte.apply_overlay(base_cmd).right_trigger == TriggerEffect(mode="off")
    s_yld = rte.evaluate(InputState(l2=200, r2=0), yield_active=True, now=11.0)
    assert s_yld.changed is True and s_yld.right_effect is None
    assert rte.reset() is False

    rte.update_config({"disarmed_r2_mode": "inherit"})
    assert rte.apply_overlay(base_cmd) == base_cmd
    rte.update_config({"enabled": False})
    assert rte.apply_overlay(base_cmd) == base_cmd

    transport = MockDualSenseTransport()
    transport.open()
    engine = DualSenseWorkbenchEngine(
        transport=transport,
        profile_dir=tmp_path / "profiles",
    )
    try:
        transport.set_simulated_input(l2=200, r2=0)
        engine.update_reactive_triggers_config({"enabled": True, "armed_r2_preset": "heavy_rifle"})
        engine.tick(now=50.0, poll_game=False)
        snap = engine.get_snapshot()
        assert "trigger_feedback" in snap
        assert "left" in snap["trigger_feedback"] and "right" in snap["trigger_feedback"]
        assert snap["reactive_triggers"]["armed"] is True

        async def _check_api() -> None:
            app = create_web_app(engine)
            async with TestClient(TestServer(app)) as tc:
                g = await tc.get("/api/triggers/reactive")
                assert g.status == 200
                assert (await g.json())["data"]["reactive_triggers"]["enabled"] is True

                csrf = (await (await tc.get("/api/state")).json())["data"]["csrf_token"]
                p_ok = await tc.post(
                    "/api/triggers/reactive",
                    json={"enabled": False, "armed_r2_preset": "returnal_dual_stage"},
                    headers={"X-CSRF-Token": csrf},
                )
                assert p_ok.status == 200
                assert (await p_ok.json())["data"]["reactive_triggers"]["enabled"] is False

                p_bad = await tc.post(
                    "/api/triggers/reactive",
                    json={"armed_r2_preset": "evil_0xFC"},
                    headers={"X-CSRF-Token": csrf},
                )
                assert p_bad.status == 400

        asyncio.run(_check_api())
    finally:
        asyncio.run(engine.stop())


# =============================================================================
# FEAT-05: Per-Profile `haptics_dsp` Override + Low-Battery Tactile Heartbeat
# =============================================================================


def test_feat05_profile_haptics_dsp_override_and_baseline_restore(
    tmp_path: pathlib.Path,
) -> None:
    ov = HapticsDspOverrideModel(
        haptics_mode="transient_center_duck",
        haptics_gain=1.6,
        center_duck_strength=0.75,
        transient_boost=1.4,
    )
    base = HapticsConfig()
    merged = ov.apply_to(base)
    assert merged.haptics_mode == "transient_center_duck"
    assert merged.haptics_gain == pytest.approx(1.6)
    assert merged.center_duck_strength == pytest.approx(0.75)
    assert merged.crossover_hz == base.crossover_hz

    for bad_payload in (
        {"eq_low_db": 3.0},
        {"low_band": 1.0, "mid_band": 1.0, "high_band": 1.0},
        {"haptics_gain": True},
        {"haptics_gain": 99.0},
        {"haptics_mode": "invalid_mode"},
        {"crossover_hz": float("nan")},
    ):
        with pytest.raises(ValidationError):
            HapticsDspOverrideModel.model_validate(bad_payload)

    legacy = ProfileConfigModel.model_validate(
        {
            "id": "legacy_prof",
            "name": "Legacy",
            "left_trigger": {"mode": "off"},
            "right_trigger": {"mode": "off"},
        }
    )
    assert legacy.haptics_dsp is None

    code = encode_triggers_recipe(TriggerConfigModel(mode="off"), TriggerConfigModel(mode="off"))
    assert decode_recipe(code).left_trigger.mode == "off"

    prof_dir = tmp_path / "profiles"
    store = ProfileStore(prof_dir)
    dsp_prof = ProfileConfigModel(
        id="t2_action",
        name="T2 Action",
        haptics_dsp=HapticsDspOverrideModel(
            haptics_mode="transient_center_duck", haptics_gain=1.8, center_duck_strength=0.7
        ),
    )
    store.save(dsp_prof)
    tx_f5 = MockDualSenseTransport()
    tx_f5.open()
    engine = DualSenseWorkbenchEngine(
        transport=tx_f5,
        profile_dir=prof_dir,
    )
    try:
        orig_gain = engine._audio.haptics_config.haptics_gain
        orig_mode = engine._audio.haptics_config.haptics_mode

        engine.select_profile("t2_action")
        assert engine._audio.haptics_config.haptics_mode == "transient_center_duck"
        assert engine._audio.haptics_config.haptics_gain == pytest.approx(1.8)

        engine.select_profile("default")
        assert engine._audio.haptics_config.haptics_mode == orig_mode
        assert engine._audio.haptics_config.haptics_gain == pytest.approx(orig_gain)

        engine.select_profile("t2_action")
        engine.update_haptics_config(replace(engine._audio.haptics_config, haptics_gain=1.25))
        engine.select_profile("default")
        assert engine._audio.haptics_config.haptics_gain == pytest.approx(1.25)

        async def _check_save() -> None:
            app = create_web_app(engine)
            async with TestClient(TestServer(app)) as tc:
                csrf = (await (await tc.get("/api/state")).json())["data"]["csrf_token"]
                ok_resp = await tc.post(
                    "/api/profiles/save",
                    json={
                        "id": "custom_dsp_api",
                        "name": "Custom DSP",
                        "left_trigger": {"mode": "off"},
                        "right_trigger": {"mode": "off"},
                        "haptics_dsp": {
                            "haptics_mode": "transient_center_duck",
                            "haptics_gain": 1.5,
                        },
                    },
                    headers={"X-CSRF-Token": csrf},
                )
                assert ok_resp.status == 200
                bad_resp = await tc.post(
                    "/api/profiles/save",
                    json={
                        "id": "bad_dsp_api",
                        "name": "Bad DSP",
                        "left_trigger": {"mode": "off"},
                        "right_trigger": {"mode": "off"},
                        "haptics_dsp": {"eq_band_3": 99},
                    },
                    headers={"X-CSRF-Token": csrf},
                )
                assert bad_resp.status == 400

        asyncio.run(_check_save())
    finally:
        asyncio.run(engine.stop())


def test_feat05_low_battery_tactile_heartbeat_and_validation(tmp_path: pathlib.Path) -> None:
    pg = PowerGuardian(PowerGuardianConfig(low_battery_heartbeat_enabled=True))

    def _ev(
        pct: int,
        status: Literal["discharging", "charging", "full", "error", "unknown"] = "discharging",
        *,
        now: float,
        usb: bool = False,
    ) -> int | None:
        st = InputState(battery_percent=pct, battery_status=status, usb_power=usb)
        dec = pg.evaluate(st, connection_mode="bluetooth", connected=True, now=now)
        return dec.low_battery_heartbeat_tier

    assert _ev(20, now=1.0) is None
    assert _ev(10, now=2.0) == 10
    assert _ev(8, now=3.0) is None  # debounced
    assert _ev(5, now=4.0) == 5
    assert _ev(4, now=5.0) is None  # debounced
    assert _ev(8, "charging", now=6.0, usb=True) is None  # charging resets latches
    assert _ev(10, now=7.0) == 10
    assert _ev(25, now=8.0) is None  # hysteresis climb >= 20 resets tier 10 (BUG-052)
    assert _ev(10, now=9.0) == 10

    pg.update_config({"low_battery_heartbeat_enabled": False})
    assert _ev(5, now=10.0) is None

    hb = LowBatteryHeartbeatPulse()
    assert hb.tick(None, now=1.0) is False
    assert hb.tick(10, now=10.0) is True
    cmd_beat1 = hb.apply_overlay(OutputCommand())
    assert (cmd_beat1.motor_left, cmd_beat1.motor_right) == (64, 96)
    assert cmd_beat1.enable_rumble is True and cmd_beat1.preserve_audio_haptics is True

    active_rumble = OutputCommand(motor_left=40, motor_right=0)
    assert hb.apply_overlay(active_rumble) == active_rumble

    assert hb.tick(None, now=10.15) is True
    assert hb.apply_overlay(OutputCommand()).motor_left == 0
    assert hb.tick(None, now=10.26) is True
    assert hb.apply_overlay(OutputCommand()).motor_right == 96
    assert hb.tick(None, now=10.40) is True
    assert hb.apply_overlay(OutputCommand()).motor_left == 0

    assert hb.tick(5, now=20.0) is True
    cmd_t5 = hb.apply_overlay(OutputCommand())
    assert (cmd_t5.motor_left, cmd_t5.motor_right) == (96, 128)
    assert hb.tick(None, now=19.0) is True
    assert hb.tick(5, now=30.0) is True
    assert hb.tick(None, now=30.05, yield_active=True) is True
    assert hb.tick(5, now=40.0) is True
    assert hb.reset() is True
    assert hb.get_status()["pulses_triggered"] == 4

    assert _validate_level_opt(None) is None
    assert _validate_level_opt(0.5, require=True) == pytest.approx(0.5)
    for bad_lvl, req in (
        (None, True),
        (True, False),
        ("0.5", False),
        (10**400, False),
        (float("nan"), False),
        (1.5, False),
    ):
        with pytest.raises(ValueError):
            _validate_level_opt(bad_lvl, require=req)  # type: ignore[arg-type]

    engine = DualSenseWorkbenchEngine(
        transport=MockDualSenseTransport(),
        profile_dir=tmp_path / "profiles",
    )
    try:
        async def _check_pg_api() -> None:
            app = create_web_app(engine)
            async with TestClient(TestServer(app)) as tc:
                csrf = (await (await tc.get("/api/state")).json())["data"]["csrf_token"]
                assert engine.get_power_guardian_status()["config"][
                    "low_battery_heartbeat_enabled"
                ] is False
                resp_on = await tc.post(
                    "/api/power-guardian/config",
                    json={"low_battery_heartbeat_enabled": True},
                    headers={"X-CSRF-Token": csrf},
                )
                assert resp_on.status == 200
                data_on = (await resp_on.json())["data"]["power_guardian"]
                assert data_on["config"]["low_battery_heartbeat_enabled"] is True
                resp = await tc.post(
                    "/api/power-guardian/config",
                    json={"low_battery_heartbeat_enabled": False},
                    headers={"X-CSRF-Token": csrf},
                )
                assert resp.status == 200
                data = (await resp.json())["data"]["power_guardian"]
                assert data["config"]["low_battery_heartbeat_enabled"] is False
                assert "heartbeat" in data

        asyncio.run(_check_pg_api())
    finally:
        asyncio.run(engine.stop())


# =============================================================================
# Wave 5 Architecture, AST, LOC, Layer DAG & Security Hygiene Guards
# =============================================================================


def test_wave5_architecture_ast_loc_and_security_hygiene() -> None:
    src_root = REPO_ROOT / "src" / "dualsense_bridge"

    assert len(list((src_root / "core").glob("*.py"))) == 19
    static_dir = src_root / "web" / "static"
    static_entries = list(static_dir.iterdir())
    w4b_js_bundle = ("ru_errors.js", "dualsense_svg.js", "visual_widgets.js")
    present_w4b = sum((static_dir / name).is_file() for name in w4b_js_bundle)
    assert present_w4b in (0, 3), f"Partial Wave-4B JS bundle: {present_w4b}/3"
    expected_static = 24 if present_w4b == 3 else 21
    assert len(static_entries) == expected_static and all(p.is_file() for p in static_entries)

    loc_caps = {
        "cli.py": 699,
        "core/engine.py": 679,
        "core/power_guardian.py": 480,
        "core/_runtime/_snapshot.py": 419,
        "core/_runtime/_fw2_runtime.py": 419,
        "core/_runtime/_fw3_runtime.py": 419,
        "web/server.py": 719,
        "web/routes_fw3.py": 479,
        "web/static/pro_lab_ui.js": 560,
        "web/static/overlay.js": 799,
    }
    for rel, cap in loc_caps.items():
        loc = len((src_root / rel).read_text(encoding="utf-8").splitlines())
        assert loc <= cap, f"{rel} exceeded cap {cap}: {loc}L"

    conflicts_tree = ast.parse((src_root / "doctor" / "conflicts.py").read_text(encoding="utf-8"))
    for node in ast.walk(conflicts_tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("dualsense_bridge.core")
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("dualsense_bridge.core")

    checked_py = (
        "audio/wasapi_com.py",
        "doctor/conflicts.py",
        "doctor/checks.py",
        "core/game_detector.py",
        "core/profiles.py",
        "core/power_guardian.py",
        "core/engine.py",
        "core/_runtime/_process_follow.py",
        "core/_runtime/_trigger_rules.py",
        "core/_runtime/_snapshot.py",
        "core/_runtime/_fw2_runtime.py",
        "core/_runtime/_fw3_runtime.py",
        "protocol/triggers.py",
        "web/client.py",
        "web/routes_fw2.py",
        "web/routes_fw3.py",
        "web/server.py",
        "cli.py",
    )

    branch_nodes = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.With,
        ast.AsyncWith,
        ast.Try,
        ast.Match,
    )

    def _max_depth(node: ast.AST, depth: int = 0) -> int:
        best = depth
        for child in ast.iter_child_nodes(node):
            inc = isinstance(child, branch_nodes)
            best = max(best, _max_depth(child, depth + (1 if inc else 0)))
        return best

    for rel in checked_py:
        text = (src_root / rel).read_text(encoding="utf-8")
        assert "IPolicyConfig" not in text, f"Forbidden undocumented IPolicyConfig in {rel}"
        if rel.startswith("web/"):
            assert "type: ignore" not in text, f"Forbidden type: ignore in {rel}"
        tree = ast.parse(text, filename=rel)
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"assert in {rel}:{node.lineno}"
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                flen = (node.end_lineno or node.lineno) - node.lineno + 1
                assert flen < 50, f"{rel}:{node.lineno} {node.name} has {flen}L >= 50L"
                assert _max_depth(node) <= 4, f"{rel}:{node.lineno} {node.name} depth > 4"


# =============================================================================
# Round 2 Adversarial Audit Regressions (FIX-01..FIX-06)
# =============================================================================


@allow_mock("WAIVER-113")
def test_round2_fix01_to_fix06_regressions(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # FIX-01: low_battery_heartbeat_enabled is opt-in (False) by default
    assert PowerGuardianConfig().low_battery_heartbeat_enabled is False

    # FIX-02: finite non-bool now validation in _trigger_rules & _process_follow
    rte = ReactiveTriggerEngine(ReactiveTriggerConfig(enabled=True))
    hb = LowBatteryHeartbeatPulse()
    follower = ProcessLoopbackAutoFollower(
        supported=True, os_build=26300, config=AutoFollowConfig(enabled=True)
    )
    for bad_now in (True, "1.0", float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            rte.evaluate(InputState(), now=bad_now)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            hb.tick(10, now=bad_now)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            follower.evaluate(None, None, now=bad_now)  # type: ignore[arg-type]

    # FIX-03: Unofficial presets (bow_draw, horse_gallop, smg_burst) fail closed + apply_overlay
    for unoff in ("bow_draw", "horse_gallop", "smg_burst"):
        if unoff in TRIGGER_PRESETS:
            with pytest.raises(UnsafeTriggerOpcodeError):
                ReactiveTriggerConfig(armed_r2_preset=unoff)
    rte._active_overlay = TriggerEffect(mode="bow", position=2, end_position=6, strength=5)
    strict_cmd = OutputCommand(allow_unofficial_triggers=False)
    assert rte.apply_overlay(strict_cmd) == strict_cmd

    # FIX-02 (priority arbitration + yield/transport reset) & FIX-03 HTTP 400 & FIX-04 & FIX-05
    prof_dir = tmp_path / "r2_profiles"
    store = ProfileStore(prof_dir)
    game_dsp = ProfileConfigModel(
        id="cp77_dsp",
        name="CP77 DSP",
        haptics_dsp=HapticsDspOverrideModel(
            haptics_mode="transient_center_duck", haptics_gain=1.9
        ),
    )
    store.save(game_dsp)
    custom_game = GameMetadata(
        exe_names=("cp77_dsp_test.exe",),
        title="CP77 DSP Test",
        profile_id="cp77_dsp",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        game_id="cp77_dsp_test",
    )
    fg_probe = _FakeFgProbe(ForegroundProcess(4242, "cp77_dsp_test.exe"))
    detector = GameDetector(catalog=(custom_game,), probe=fg_probe)
    tx1 = MockDualSenseTransport()
    tx1.open()
    engine = DualSenseWorkbenchEngine(
        transport=tx1, game_detector=detector, profile_dir=prof_dir
    )
    try:
        # FIX-04: auto-profile applies game haptics_dsp, then disabling auto-profile restores base!
        orig_gain = engine._audio.haptics_config.haptics_gain
        engine.tick(now=10.0, poll_game=True)
        assert engine._audio.haptics_config.haptics_gain == pytest.approx(1.9)
        engine.set_auto_profile_enabled(False)
        assert engine._audio.haptics_config.haptics_gain == pytest.approx(orig_gain)

        # FIX-02: reactive overlay applies on DEFAULT but NEVER clobbers MANUAL_LAB or MOD_UDP
        tx1.set_simulated_input(l2=200, r2=0)
        engine.update_reactive_triggers_config({"enabled": True, "armed_r2_preset": "heavy_rifle"})
        engine.tick(now=20.0, poll_game=False)
        assert engine.get_snapshot()["reactive_triggers"]["armed"] is True
        assert engine.get_snapshot()["output"]["right_trigger"]["mode"] == "weapon"

        manual_eff = TriggerEffect(mode="feedback", position=1, strength=3)
        engine.apply_trigger("right", manual_eff, source="MANUAL_LAB", now=21.0)
        snap_manual = engine.get_snapshot(now=21.0)
        assert snap_manual["arbitration"]["active_source"] == "MANUAL_LAB"
        assert snap_manual["output"]["right_trigger"]["mode"] == "feedback"

        mod_eff = TriggerEffect(mode="vibration", position=2, strength=4)
        engine.apply_mod_command(OutputCommand(right_trigger=mod_eff), ttl_seconds=5.0, now=22.0)
        snap_mod = engine.get_snapshot(now=22.0)
        assert snap_mod["arbitration"]["active_source"] == "MOD_UDP"
        assert snap_mod["output"]["right_trigger"]["mode"] == "vibration"

        engine.reset_mod_override(now=23.0)
        engine.clear_manual_override(now=23.0)
        assert engine.get_snapshot(now=23.0)["output"]["right_trigger"]["mode"] == "weapon"

        # FIX-02: _on_enter_yield() & _swap_transport() reset reactive triggers cleanly
        engine._on_enter_yield()
        assert engine.get_reactive_triggers_status()["armed"] is False

        engine.tick(now=25.0, poll_game=False)
        assert engine.get_reactive_triggers_status()["armed"] is True
        tx2 = MockDualSenseTransport()
        tx2.open()
        engine._swap_transport(tx2)
        assert engine.get_reactive_triggers_status()["armed"] is False

        # FIX-05: configure_process_loopback(None, auto_follow=False) clears manual pin override
        engine._fw3._process_loopback_supported = True
        engine._fw3._auto_follow.set_supported(True, 26300)
        st_pin = engine.configure_process_loopback(4242)
        assert st_pin["auto_follow_manual_override"] is True
        st_clr = engine.configure_process_loopback(None, auto_follow=False)
        assert st_clr["auto_follow_manual_override"] is False

        # FIX-03 HTTP 400 on unofficial preset via /api/triggers/reactive
        async def _check_unoff_http() -> None:
            app = create_web_app(engine)
            async with TestClient(TestServer(app)) as tc:
                csrf = (await (await tc.get("/api/state")).json())["data"]["csrf_token"]
                r_bad = await tc.post(
                    "/api/triggers/reactive",
                    json={"armed_r2_preset": "bow_draw"},
                    headers={"X-CSRF-Token": csrf},
                )
                assert r_bad.status == 400

        asyncio.run(_check_unoff_http())
    finally:
        asyncio.run(engine.stop())

    # FIX-06: Fail-closed request path validation before opening any HTTPConnection
    assert validate_request_path("/api/state") == "/api/state"
    client = BridgeLocalClient("127.0.0.1", 8765)
    opened = False

    def _forbid_conn(*_a: Any, **_kw: Any) -> Any:
        nonlocal opened
        opened = True
        raise AssertionError("HTTPConnection must not be opened for invalid paths")

    import http.client as hc

    monkeypatch.setattr(hc, "HTTPConnection", _forbid_conn)
    for bad_path in (
        123,
        "",
        "api/state",
        "//evil.local/api",
        "/api/state HTTP/1.1\r\nX-Injected: 1",
        "/api/state\x00",
        "/api/state\x7f",
        "/api/state with space",
    ):
        with pytest.raises(ClientValidationError):
            validate_request_path(bad_path)
        if isinstance(bad_path, str):
            with pytest.raises(ClientValidationError):
                client.get(bad_path)
    assert opened is False

