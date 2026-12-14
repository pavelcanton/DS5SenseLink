"""Round 2 Track 3 adversarial security, fault-isolation & ops test suite."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import threading
import time
import types
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from aiohttp import web
from scripts import build_exe, check_catalog_updates
from tests._waiver_helpers import allow_mock

from dualsense_bridge import cli, paths
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.doctor import _scrub as doctor_scrub
from dualsense_bridge.doctor import _win32_net as win32_net
from dualsense_bridge.doctor import checks as doctor_checks
from dualsense_bridge.transport.base import DeviceInfo

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


class _ExplodingProbe:
    """Stub probe whose methods raise targeted exceptions on demand."""

    def __init__(self, **errs: BaseException) -> None:
        self._errs = errs
        self.udp_calls: list[int] = []

    def _hit(self, key: str, default: Any) -> Any:
        if key in self._errs:
            raise self._errs[key]
        return default

    def get_os_build(self) -> int: return int(self._hit("os_err", 22631))
    def is_tcp_port_listening(self, _port: int) -> bool: return bool(self._hit("tcp_err", False))
    def is_udp_port_available(self, port: int) -> bool:
        self.udp_calls.append(port)
        return bool(self._hit("udp_err", True))

    def query_service(self, name: str) -> doctor_checks.ServiceRecord:
        self._hit("svc_err", None)
        return doctor_checks.ServiceRecord(name=name, installed=False)

    def has_active_bluetooth_radio(self) -> bool: return bool(self._hit("bt_err", True))
    def list_dualsense_hid(self) -> list[DeviceInfo]:
        self._hit("hid_err", None)
        return []

    def list_audio_endpoints(self) -> list[AudioEndpointInfo]: return []


def _sample_mod(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": "demo_mod", "name": "Demo Mod", "tier": "github_release", "category": "Game Mod",
        "games": ["rdr2"], "repo": "example-org/demo-mod", "version": "v1.0.0", "license": "MIT",
        "stars": 5, "trust": "community", "bridge_mode": "dsx_udp", "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/example-org/demo-mod/releases/tags/v1.0.0",
        "page_url": "https://github.com/example-org/demo-mod/releases/tag/v1.0.0", "notes": "Test",
    }
    return {**row, **overrides}


def _sample_game(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": "demo_game", "title": "Demo Game", "exe_names": ["DemoGame.exe"],
        "profile_id": "default", "category": "Action", "native_dualsense_usb": False,
        "native_dualsense_bt": False, "passthrough_mode": "profile",
    }
    return {**row, **overrides}


@allow_mock("WAIVER-046")
def _assert_win32_udp_fallback_exclusive(
    probe: doctor_checks.WindowsSystemProbe, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform != "win32" or not hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        return
    seen_opts: list[tuple[int, int, int]] = []
    orig_so = socket.socket.setsockopt

    def _spy(self: socket.socket, lvl: int, opt: int, val: Any) -> None:
        if isinstance(val, int):
            seen_opts.append((lvl, opt, val))
        orig_so(self, lvl, opt, val)

    monkeypatch.setattr(doctor_checks, "_query_windows_udp_loopback_bound_ports", lambda: None)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tmp_sock:
        tmp_sock.bind(("127.0.0.1", 0))
        free_port = int(tmp_sock.getsockname()[1])
    with patch.object(socket.socket, "setsockopt", _spy):
        assert probe.is_udp_port_available(free_port) is True
    assert (socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1) in seen_opts
    monkeypatch.undo()


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_doctor_port_3240_never_binds_on_udp_fallback_and_rejects_dsx_3240(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = doctor_checks.WindowsSystemProbe()
    monkeypatch.setattr(
        doctor_checks, "_query_windows_udp_loopback_bound_ports",
        lambda: (_ for _ in ()).throw(OSError("udp table unavailable")),
    )
    with patch.object(socket.socket, "bind", side_effect=AssertionError("Must never bind 3240")):
        for bad in (3240, True, 0, -1, 65536):
            assert probe.is_udp_port_available(bad) is False
        monkeypatch.setattr(sys, "platform", "linux")
        assert probe.is_udp_port_available(3240) is False
    monkeypatch.undo()
    _assert_win32_udp_fallback_exclusive(probe, monkeypatch)
    stub = _ExplodingProbe()
    for bad_port in (3240, True, -1, 65536):
        assert doctor_checks._check_dsx_udp_port(stub, bad_port).level == "error"
    assert doctor_checks._check_dsx_udp_port(stub, 0).level == "info" and stub.udp_calls == []


def _scrub_samples_batch() -> list[tuple[str, tuple[str, ...]]]:
    return [
        (r"C:\Users\TestUser\OneDrive - Contoso Corp\secret.docx", ("TestUser", "Contoso")),
        ('"C:\\Users\\O\'Connor\\Documents\\cfg.json"', ("Connor", "cfg.json")),
        ("'C:\\Users\\TestUser\\sub\"dir\\note.txt'", ("TestUser", "note.txt")),
        (r"Error at C:\Users\O'Connor\secret.log", ("Connor", "secret.log")),
        (r"File C:\Users\Smith, John\Docs\plan.txt", ("Smith", "John", "plan.txt")),
        ("file://corp-nas.invalid/share/TestUser/doc.txt", ("corp-nas.invalid", "TestUser")),
        ("file:///C:/Users/TestUser/doc.txt", ("TestUser", "doc.txt")),
        (r"C:\\Users\\TestUser\\AppData\\cfg.json", ("TestUser", "AppData", "cfg.json")),
        (r"\\\\corp-nas.invalid\\home\\TestUser\\a.txt", ("corp-nas.invalid", "TestUser")),
        ("/mnt/c/Users/TestUser/Downloads/mod.zip", ("TestUser", "mod.zip")),
        ("~/Downloads/secret.zip", ("Downloads", "secret.zip")),
        ("%HOMEDRIVE% %USERDNSDOMAIN% %LOGONSERVER%", ("HOMEDRIVE", "USERDNSDOMAIN", "LOGON")),
        ("MAC aa:bb:cc:dd:ee:ff and 11-22-33-44-55-66", ("aa:bb:cc", "dd:ee:ff", "11-22-33")),
        ("Dot MAC aabb.ccdd.eeff.", ("aabb.ccdd.eeff",)),
        ("Bearer synth_tok_99 serial=SN9876 api_key=K_9", ("synth_tok", "SN9876", "K_9")),
        ("v6 fe80::1a2b:3c4d:5e6f:7890. 2001:db8::42. fe80::1%eth0.", ("fe80::", "2001:db8::42")),
        ("v4 10.0.1.25 192.168.1.50 172.16.4.8 169.254.1.2", ("10.0.1.25", "192.168.1.50")),
        ("Host MOCKBOARD-PC domain CONTOSO user TestUser", ("MOCKBOARD-PC", "CONTOSO", "TestUser")),
        ("Home /srv/custom_test_home/OneDrive (Work)/doc.txt", ("custom_test_home", "(Work)")),
    ]


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_scrub_blocks_onedrive_hyphen_apostrophe_file_uri_escaped_inline_mac_and_active_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for k, v in (("COMPUTERNAME", "MOCKBOARD-PC"), ("USERDOMAIN", "CONTOSO")):
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("USERNAME", "TestUser")
    monkeypatch.setattr(
        pathlib.Path, "home", classmethod(lambda cls: pathlib.Path("/srv/custom_test_home"))
    )
    for raw, forbidden in _scrub_samples_batch():
        cleaned = doctor_scrub._scrub_pii_text(raw)
        for tok in forbidden:
            assert tok not in cleaned, f"{tok!r} leaked in {cleaned!r} from {raw!r}"
    assert doctor_scrub._scrub_pii_text(r"Error at C:\Users\TestUser, retrying") == "Error at <path>, retrying"  # noqa: E501
    assert doctor_scrub._scrub_pii_text("Failed on 2001:db8::42. Err fe80::1%eth0. aabb.ccdd.eeff.") == "Failed on <ip>. Err <ip>. <mac>."  # noqa: E501
    preserved = "http://127.0.0.1:8765 http://[::1]:8765 0.0.0.0 v0.9.8.1 drv 18.25.35.984"
    assert doctor_scrub._scrub_pii_text(preserved) == preserved
    monkeypatch.setenv("USERNAME", "Admin")
    assert doctor_scrub._scrub_pii_text("Bridge admin mode") == "Bridge admin mode"
    cyc: dict[str, Any] = {
        "mac": ["AA:BB:CC:DD:EE:FF"], "api_key": ("tok_1",),
        "raw": b"C:\\Users\\TestUser\\x", "paths": {r"C:\Users\TestUser\a.txt"},
    }
    cyc["self"] = cyc["branch"] = cyc
    sv = doctor_scrub._scrub_diag_value(cyc)
    assert sv["mac"] == ["AA:BB:CC:**:**:**"] and sv["api_key"] == "[REDACTED]"
    assert sv["self"] == "[REDACTED]" and sv["branch"] == "[REDACTED]"
    assert sv["raw"] == "<path>" and sv["paths"] == ["<path>"] and "TestUser" not in json.dumps(sv)
    monkeypatch.setenv("SYSTEMROOT", r"C:\WinCustom")
    monkeypatch.setenv("WINDIR", r"C:\WinAlt")
    exe_fn = doctor_scrub._extract_service_executable
    assert exe_fn(r"%SystemRoot%\System32\d.sys") == r"C:\WinCustom\System32\d.sys"
    assert exe_fn(r"%WinDir%\System32\s.exe") == r"C:\WinAlt\System32\s.exe"
    assert exe_fn(r"\\?\C:\App\s.exe") == r"C:\App\s.exe"
    t0 = time.monotonic()
    _ = doctor_scrub._scrub_pii_text("C:\\Users\\" + "word, " * 300 + "tail")
    assert time.monotonic() - t0 < 0.2


@allow_mock("WAIVER-046")
def _assert_tcp_table_and_inf_hardening(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert win32_net._try_query_windows_tcp_listener_ports(999) is None
    probe = doctor_checks.WindowsSystemProbe()
    assert not probe.is_tcp_port_listening(True) and not probe.is_tcp_port_listening(70000)
    for bad_svc in ("", "a\\b", "a/b", "../x", "svc\x00x", " lead"):
        assert probe.query_service(bad_svc).installed is False
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(doctor_checks, "_try_query_windows_tcp_listener_ports", lambda _f: None)
    monkeypatch.setattr(probe, "query_service", lambda n: doctor_checks.ServiceRecord(n, False))
    port_item, rec = doctor_checks._check_port_3240_and_rudesktop(probe)
    assert rec == 3241 and port_item.level == "warn"
    assert port_item.details is not None and port_item.details["tcp_probe_failed"] is True
    monkeypatch.undo()
    with patch.object(pathlib.Path, "exists", side_effect=AssertionError("Must not stat UNC")):
        for u in (r"\\attacker.invalid\sh\d.sys", r"\/attacker.invalid\sh\d.sys", r"/\attacker.invalid/sh/d.sys"):  # noqa: E501
            assert doctor_checks._parse_driver_inf_version(u) == (None, None)
    drv_dir = tmp_path / "drv"
    drv_dir.mkdir()
    (drv_dir / "usbip2_ude.inf").write_text(
        "[Version]\n; DriverVer = 01/01/2000,0.0.0.1\n  DriverVer = 9/27/2026,0.9.8.1\n", "utf-8"
    )
    assert doctor_checks._parse_driver_inf_version(str(drv_dir / "usbip2_ude.sys")) == (
        "9/27/2026", "0.9.8.1",
    )
    monkeypatch.setattr(pathlib.Path, "is_symlink", lambda _self: True)
    assert doctor_checks._read_inf_text(drv_dir / "usbip2_ude.inf") is None
    monkeypatch.undo()
    cap_dir = tmp_path / "cap_infs"
    cap_dir.mkdir()
    for idx in range(70):
        (cap_dir / f"{idx:03d}_empty.inf").write_text("[Version]\nClass=USB\n", encoding="utf-8")
    (cap_dir / "099_late.inf").write_text("DriverVer = 09/27/2026,0.9.8.1\n", encoding="utf-8")
    assert doctor_checks._parse_driver_inf_version(str(cap_dir / "driver.sys")) == (None, None)


@allow_mock("WAIVER-046")
def _assert_cli_doctor_cp1252_and_sync_scrub(monkeypatch: pytest.MonkeyPatch) -> None:
    @allow_mock("WAIVER-046")
    def _wrap() -> tuple[io.BytesIO, io.TextIOWrapper]:
        buf = io.BytesIO()
        w = io.TextIOWrapper(buf, encoding="cp1252", errors="strict")
        monkeypatch.setattr(sys, "stdout", w)
        return buf, w

    b1, w1 = _wrap()
    with patch("dualsense_bridge.cli.run_diagnostics", side_effect=RuntimeError(r"C:\Users\TestUser")):  # noqa: E501
        assert cli._cmd_doctor(as_json=True) == 1
    w1.flush()
    err_json = json.loads(b1.getvalue().decode("cp1252"))
    assert err_json["has_errors"] is True and "TestUser" not in err_json["error"]
    b2, w2 = _wrap()
    uni = doctor_checks.DiagnosticReport(
        22631, 3241, (doctor_checks.DiagnosticItem("UNI", "Динамики DualSense 🎮", "ok", "OK ✓"),),
    )
    with patch("dualsense_bridge.cli.run_diagnostics", return_value=uni):
        assert cli._cmd_doctor(as_json=False) == 0
    w2.flush()
    assert "DualSense" in b2.getvalue().decode("cp1252")
    b3, w3 = _wrap()

    async def _leaky_sync(self: Any) -> dict[str, object]:
        return {
            "path": r"C:\Users\TestUser\synced.json", "api_key": "synth_secret_val",
            "games_total": 1, "games_user": 0, "mods_total": 1, "mods_user": 0,
        }

    with patch("dualsense_bridge.core.catalog_sync.CatalogManager.sync_from_github", _leaky_sync):
        assert cli._cmd_sync_catalogs(as_json=True) == 0
    w3.flush()
    sync_doc = json.loads(b3.getvalue().decode("cp1252"))
    assert "TestUser" not in json.dumps(sync_doc) and sync_doc["api_key"] == "[REDACTED]"


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_doctor_fault_isolation_tcp_table_failure_not_ok_inf_comments_unc_and_cp1252_text(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _assert_tcp_table_and_inf_hardening(tmp_path, monkeypatch)
    bad_probe = _ExplodingProbe(
        **{
            k: RuntimeError(rf"C:\Users\TestUser\{k}")
            for k in ("os_err", "tcp_err", "svc_err", "bt_err", "hid_err", "udp_err")
        }
    )
    rep = doctor_checks.run_diagnostics(bad_probe)
    assert len(rep.items) == 7 and rep.warning_count >= 6
    assert "TestUser" not in json.dumps(rep.to_dict())
    with pytest.raises(KeyboardInterrupt):
        doctor_checks.run_diagnostics(_ExplodingProbe(bt_err=KeyboardInterrupt()))
    _assert_cli_doctor_cp1252_and_sync_scrub(monkeypatch)


@allow_mock("WAIVER-046")
def _make_fake_tcp_site(sockname: tuple[str, int]) -> type:
    fake_sock = MagicMock()
    fake_sock.getsockname.return_value = sockname
    fake_server = types.SimpleNamespace(sockets=[fake_sock])

    class _FakeSite:
        def __init__(self, _runner: Any, host: str, port: int) -> None:
            self.host, self.port, self._server = host, port, fake_server

        async def start(self) -> None: return None

    return _FakeSite


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_cli_serve_rejects_udp_dsu_collision_non_loopback_localhost_and_ephemeral_3240(
    capsys: pytest.CaptureFixture[str],
) -> None:
    argv = ["serve", "--udp-port", "7777", "--dsu-port", "7777", "--mock", "--no-browser"]
    with patch("dualsense_bridge.cli.open_transport") as mock_open:
        rc = cli.main(argv)
    assert rc == 2 and mock_open.call_count == 0 and "7777" in capsys.readouterr().err
    for good_sn in (("127.0.0.1", 18765), ("::1", 18765), ("::ffff:127.0.0.1", 18765)):
        site_obj: Any = _make_fake_tcp_site(good_sn)(None, "localhost", 0)
        assert cli._verify_bound_sockets(site_obj, 0) == 18765
    bad_cases: list[tuple[tuple[str, int], type[Exception]]] = [
        (("192.168.1.50", 8765), cli._HostValidationError),
        (("::ffff:10.0.0.9", 8765), cli._HostValidationError),
        (("127.0.0.1", 3240), cli._PortValidationError),
    ]
    for sockname, expected_exc in bad_cases:
        fake_runner = MagicMock()
        fake_runner.setup, fake_runner.cleanup = AsyncMock(), AsyncMock()
        with (
            patch.object(web, "AppRunner", return_value=fake_runner),
            patch.object(web, "TCPSite", _make_fake_tcp_site(sockname)),
            pytest.raises(expected_exc),
        ):
            asyncio.run(cli._run_serve(
                host="localhost", port=0, udp_port=0, prefer_mock=True,
                wire_mode="usb", open_browser=False,
            ))
        fake_runner.cleanup.assert_awaited_once()


@allow_mock("WAIVER-046")
async def _run_tray_cancel_oracle() -> list[bool]:
    started_evt, release_evt, stopped = threading.Event(), threading.Event(), []

    class _SlowTray:
        last_error, is_running = "", True
        def __init__(self, **_kw: Any) -> None: ...
        def start(self) -> bool:
            started_evt.set()
            release_evt.wait(timeout=2.0)
            return True
        def stop(self) -> None: stopped.append(True)

    eng = MagicMock()
    eng.get_snapshot.return_value = {
        "connected": True, "arbitration": {"connection_mode": "usb", "label": "Default"},
        "input": {"battery_percent": 100, "battery_status": "full"},
        "audio": {"live_haptics": {"running": False}},
    }
    loop = asyncio.get_running_loop()
    with patch("dualsense_bridge.core.win32_tray.WindowsTrayController", _SlowTray):
        task = asyncio.create_task(
            cli._start_tray_controller(eng, "http://127.0.0.1:8765", asyncio.Event(), loop)
        )
        await asyncio.to_thread(started_evt.wait, 2.0)
        task.cancel()
        release_evt.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    return stopped


@allow_mock("WAIVER-046")
async def _run_teardown_cancel_and_lazy_oracle() -> None:
    async def _boom() -> None: raise RuntimeError(r"bg fail C:\Users\TestUser\bg")
    async def _wait_forever() -> None: await asyncio.Event().wait()

    done_task = asyncio.create_task(_boom())
    await asyncio.sleep(0)
    slow_task = asyncio.create_task(_wait_forever())
    runner, eng = MagicMock(), MagicMock()
    runner.cleanup, eng.stop = AsyncMock(), AsyncMock()

    async def _outer() -> None:
        await cli._teardown_serve(
            runner, None, eng, None, tray_task=slow_task, tray_bg_tasks={done_task}
        )

    outer_task = asyncio.create_task(_outer())
    await asyncio.sleep(0)
    outer_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await outer_task
    runner.cleanup.assert_awaited_once()
    eng.stop.assert_awaited_once()
    r_ki, dsx_lazy = MagicMock(), MagicMock()
    r_ki.cleanup = AsyncMock(side_effect=KeyboardInterrupt)
    dsx_lazy.stop = MagicMock(side_effect=AssertionError("Must not instantiate dsx.stop"))
    with pytest.raises(KeyboardInterrupt):
        await cli._teardown_serve(r_ki, dsx_lazy, None, None)


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_cli_tray_cancel_during_start_non_bind_oserror_and_teardown_cancel_preservation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert asyncio.run(_run_tray_cancel_oracle()) == [True]
    argv = ["serve", "--tray", "--port", "0", "--udp-port", "0", "--mock", "--no-browser"]
    with patch(
        "dualsense_bridge.cli._start_tray_controller",
        side_effect=OSError(r"Tray denied C:\Users\TestUser\icon.ico"),
    ):
        assert cli.main(argv) == 1
    err = capsys.readouterr().err
    assert "DS5SenseLink failed to start:" in err
    assert "Could not bind Web UI" not in err and "TestUser" not in err
    asyncio.run(_run_teardown_cancel_and_lazy_oracle())
    assert "TestUser" not in capsys.readouterr().err
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    with (
        patch("multiprocessing.freeze_support") as mock_freeze,
        patch("dualsense_bridge.cli._cmd_doctor", return_value=0),
    ):
        assert cli.main(["doctor"]) == 0
        mock_freeze.assert_called_once()


@allow_mock("WAIVER-046")
def _assert_meipass_and_frozen_fallbacks(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    for bad_mei in (
        r"\\attacker.invalid\mei", r"\/attacker.invalid\mei", r"\\?\C:\mei",
        r"\??\C:\mei", "rel/mei", "C:rel", "C:\\bad\nmei",
    ):
        monkeypatch.setattr(sys, "_MEIPASS", bad_mei, raising=False)
        assert paths._meipass_path() is None
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path / "mei_oserr"), raising=False)
    monkeypatch.setattr(pathlib.Path, "resolve", lambda _s: (_ for _ in ()).throw(OSError("bad")))
    assert paths._meipass_path() is None
    assert paths._is_protected_system_dir("/tmp/ok", tmp_path / "ok") is False
    monkeypatch.undo()
    monkeypatch.delenv(paths.ENV_DATA_DIR, raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    fake_home = tmp_path / "SafeHome"
    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda cls: fake_home))
    for bad_local in (r"\\attacker.invalid\share", r"C:\Windows\System32"):
        monkeypatch.setenv("LOCALAPPDATA", bad_local)
        assert paths.user_data_dir(create=False) == (fake_home / ".dualsense_bridge").resolve()


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_paths_blocks_unc_device_namespace_admin_shares_relative_junction_and_extended_reserved_names(  # noqa: E501
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_targets = (
        r"\\attacker.invalid\share\data", r"\\attacker.invalid\C$\data",
        "//attacker.invalid/share/data", r"\/attacker.invalid\share\sub",
        r"/\127.0.0.1/C$/Windows", r"\\?\C:\Users\TestUser\data", r"\\.\COM1",
        r"\??\C:\Users\TestUser\data", "/??/C:/Users/TestUser/data", r"C:relative\dir",
        r"C:\safe\..\escape", r"C:\safe\bad.\sub", r"C:\safe\bad \sub", r"C:\safe\CONIN$\sub",
        r"C:\safe\CONOUT$\sub", r"C:\safe\CLOCK$.txt\sub", r"C:\safe\COM0\sub",
        r"C:\safe\LPT0\sub", "C:\\safe\\COM\u00b9\\sub", "C:\\safe\\LPT\u00b3\\sub",
    )
    with (
        patch.object(os, "lstat", side_effect=AssertionError("Must not lstat invalid path")),
        patch.object(pathlib.Path, "expanduser", side_effect=AssertionError("Must not expand")),
    ):
        for bad in bad_targets:
            with pytest.raises(ValueError):
                paths._validate_user_data_target(bad)
    monkeypatch.setenv("USERPROFILE", r"\\attacker.invalid\share")
    monkeypatch.setenv("HOME", r"\\attacker.invalid\share")
    with (
        patch.object(os, "lstat", side_effect=AssertionError("Must not lstat expanded UNC")),
        pytest.raises(ValueError),
    ):
        paths._validate_user_data_target("~/sub")
    monkeypatch.undo()
    bad_files = ("CONIN$", "CONOUT$", "CLOCK$.json", "COM0.json", "LPT0", "COM\u00b2.json", "a<b")
    for bad_name in bad_files:
        with pytest.raises(ValueError, match="Invalid bundled data filename"):
            paths.data_file(bad_name)
    monkeypatch.setattr(paths, "_is_symlink_or_reparse_point", lambda _p: True)
    with pytest.raises(ValueError, match="Invalid bundled data filename"):
        paths.data_file("games_catalog.json")
    monkeypatch.undo()
    cwd_dir = tmp_path / "junc_cwd"
    cwd_dir.mkdir()
    monkeypatch.chdir(cwd_dir)
    monkeypatch.setattr(paths, "_is_symlink_or_reparse_point", lambda p: p == cwd_dir)
    with pytest.raises(ValueError, match="symlink or junction"):
        paths._validate_user_data_target("nested_sub")
    monkeypatch.undo()
    _assert_meipass_and_frozen_fallbacks(tmp_path, monkeypatch)


async def _stream_handler(request: web.Request) -> web.StreamResponse:
    resp = web.StreamResponse(status=200, headers={"Content-Type": "application/json"})
    await resp.prepare(request)
    if request.path == "/oversized":
        for _ in range(20):
            with contextlib.suppress(ConnectionResetError, OSError):
                await resp.write(b"A" * 32_768)
                await asyncio.sleep(0)
        return resp
    payload = json.dumps({"tag_name": "v2.5.0", "blob": "X" * 100_000}).encode("utf-8")
    for off in range(0, len(payload), 16_384):
        await resp.write(payload[off : off + 16_384])
        await asyncio.sleep(0)
    await resp.write_eof()
    return resp


@allow_mock("WAIVER-046")
@pytest.mark.integration
def test_catalog_updater_live_chunked_stream_reassembly_and_size_cap() -> None:
    async def _run() -> None:
        app = web.Application()
        app.router.add_get("/chunked", _stream_handler)
        app.router.add_get("/oversized", _stream_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            port = cli._resolve_bound_port(site, 0)
            read_fn = check_catalog_updates._read_bounded_response
            async with aiohttp.ClientSession(trust_env=False) as sess:
                async with sess.get(f"http://127.0.0.1:{port}/chunked") as r_ok:
                    raw = await read_fn(r_ok.content, 512 * 1024)
                    assert raw is not None
                    parsed = json.loads(raw.decode("utf-8"))
                    assert parsed["tag_name"] == "v2.5.0" and len(parsed["blob"]) == 100_000
                async with sess.get(f"http://127.0.0.1:{port}/oversized") as r_big:
                    assert await read_fn(r_big.content, 65_536) is None
        finally:
            await runner.cleanup()

    asyncio.run(_run())
    seen_trust: list[bool | None] = []

    class _SpySession:
        def __init__(self, **kw: Any) -> None:
            seen_trust.append(kw.get("trust_env"))

        async def __aenter__(self) -> _SpySession:
            return self

        async def __aexit__(self, *_a: object) -> None:
            return None

    url = "https://api.github.com/repos/example-org/demo-mod/releases/latest"
    with (
        patch.object(aiohttp, "ClientSession", _SpySession),
        patch.object(check_catalog_updates, "_fetch_with_session", AsyncMock(return_value=None)),
    ):
        asyncio.run(check_catalog_updates._fetch_releases_batch_async([url]))
        check_catalog_updates._default_github_fetch(url)
    assert seen_trust == [False, False]


@allow_mock("WAIVER-046")
def _assert_updater_url_namespace_and_md(monkeypatch: pytest.MonkeyPatch) -> None:
    cu = check_catalog_updates
    for bad_api in (
        "https://api.github.com:/repos/o/r/releases/latest",
        "https://api.github.com/repos/o/r/releases/latest?",
        "https://api.github.com/repos/o/r/releases/latest#",
    ):
        with pytest.raises(ValueError):
            cu._validate_github_api_url(bad_api)
    lower_url = "https://github.com/o/r/releases/tag/v1.0%2bbuild1"
    canon = cu._validate_release_page_url(lower_url, "o", "r", "v1.0+build1", "v1.0%2Bbuild1")
    assert canon == "https://github.com/o/r/releases/tag/v1.0%2Bbuild1"
    u1 = "https://api.github.com/repos/o/r/releases/tags/v1?x=1"
    u2 = "https://api.github.com/repos/o/r/releases/tags/a/../b"
    assert cu._parse_pinned_tag_url(_sample_mod(release_api_url=u1)) is None
    assert cu._parse_pinned_tag_url(_sample_mod(release_api_url=u2)) is None
    assert cu._is_matching_tag_namespace("pkg/v1.0.0", "pkg/v2.0.0") is True
    assert cu._is_matching_tag_namespace("pkg/v1.0.0", "pkg/sub/v2.0.0") is False
    esc = cu._escape_md('<img src="x"> *b* _i_ ~s~ &')
    assert "&lt;img src=&quot;x&quot;&gt;" in esc and "&amp;" in esc and r"\*b\*" in esc
    assert cu._md_code_span("v2`b|x") == r"``v2`b\|x``" and cu._md_code_span("`a`") == "`` `a` ``"
    assert cu._safe_md_url("javascript:alert(1)") == "#"
    assert cu._safe_md_url("http://github.com/o/r") == "#"
    assert "%3C" in cu._safe_md_url('https://github.com/o/r/<>"`\\')
    monkeypatch.setenv("GITHUB_TOKEN", "bad\r\nX-Evil: 1")
    with pytest.raises(ValueError, match="control characters"):
        cu._build_github_headers()
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    from dualsense_bridge import __version__

    assert cu._build_github_headers()["User-Agent"].endswith(f"/{__version__}")


@allow_mock("WAIVER-046")
def _assert_updater_schema_and_atomic_writes(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cu, cat_dir = check_catalog_updates, tmp_path / "cats"
    cat_dir.mkdir()
    dups = [_sample_game(id="g1", exe_names=["A.exe"]), _sample_game(id="g2", exe_names=["a.exe"])]
    (cat_dir / "games_catalog.json").write_text(json.dumps(dups), "utf-8")
    (cat_dir / "mods_catalog.json").write_text(json.dumps([_sample_mod()]), "utf-8")
    guide = cat_dir / "buyers_guide.json"
    guide.write_text('{"revisions":[{}],"connection_plans":[{}]}', "utf-8")
    with pytest.raises(ValueError, match="Duplicate exe_name"):
        cu.validate_all_bundled_catalogs(cat_dir)
    (cat_dir / "games_catalog.json").write_text(json.dumps([_sample_game()]), "utf-8")
    (cat_dir / "mods_catalog.json").write_text(json.dumps([_sample_mod(repo="other/wrong")]), "utf-8")  # noqa: E501
    with pytest.raises(ValueError, match="Mismatched repo"):
        cu.validate_all_bundled_catalogs(cat_dir)
    (cat_dir / "mods_catalog.json").write_text(json.dumps([_sample_mod()]), "utf-8")
    guide.write_text('{"revisions":["x"],"connection_plans":[{}]}', "utf-8")
    with pytest.raises(ValueError, match="Invalid buyers_guide"):
        cu.validate_all_bundled_catalogs(cat_dir)
    mods_file = tmp_path / "mods.json"
    mods_file.write_text(json.dumps(["bad", _sample_mod(repo="other/wrong")]), "utf-8")
    assert cu.check_mods_updates(
        mods_file, fetcher=lambda _u: {"tag_name": "v2.0.0"}, verify_repo=True
    ) == []
    fsync_calls: list[int] = []
    orig_fsync = os.fsync

    def _spy_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        orig_fsync(fd)

    monkeypatch.setattr(os, "fsync", _spy_fsync)
    out_file = tmp_path / "atomic.txt"
    cu._atomic_write_text(out_file, "a\nb\n")
    assert fsync_calls and out_file.read_bytes() == b"a\nb\n"
    monkeypatch.undo()
    monkeypatch.setattr(cu, "_is_symlink_or_junction", lambda _p: True)
    with pytest.raises(ValueError, match="symlink or junction"):
        cu._atomic_write_text(out_file, "x")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    with pytest.raises(ValueError, match="symlink or junction"):
        cu._write_github_output(True, 1)
    monkeypatch.undo()
    monkeypatch.setattr(os, "environ", {"GITHUB_OUTPUT": "bad\x00out"})
    with pytest.raises(ValueError, match="NUL"):
        cu._write_github_output(True, 1)


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_catalog_updater_429_strict_json_atomic_fsync_url_nested_namespace_and_md_html_backticks(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _assert_updater_url_namespace_and_md(monkeypatch)

    class _Resp:
        @allow_mock("WAIVER-046")
        def __init__(self, status: int, body: bytes = b"{}") -> None:
            self.status, self.content_length = status, len(body)
            self.content = types.SimpleNamespace(read=AsyncMock(return_value=body))

        async def __aenter__(self) -> _Resp:
            return self

        async def __aexit__(self, *_a: object) -> None:
            return None

    api_url = "https://api.github.com/repos/example-org/demo-mod/releases/latest"
    sess_429: Any = types.SimpleNamespace(get=lambda *_a, **_kw: _Resp(429))
    with pytest.raises(check_catalog_updates.GitHubApiError):
        asyncio.run(check_catalog_updates._fetch_with_session(sess_429, api_url))
    sess_nan: Any = types.SimpleNamespace(get=lambda *_a, **_kw: _Resp(200, b'{"stars": NaN}'))
    assert asyncio.run(check_catalog_updates._fetch_with_session(sess_nan, api_url)) is None
    _assert_updater_schema_and_atomic_writes(tmp_path, monkeypatch)


@allow_mock("WAIVER-046")
def _assert_build_exe_kill_and_scrub(tk: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_proc = MagicMock()
    fake_proc.pid, fake_proc.poll.return_value = 99999, None
    fake_proc.wait.side_effect = subprocess.TimeoutExpired("x", 5)
    fake_proc.stdout, fake_proc.stderr = MagicMock(), MagicMock()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(build_exe, "_resolve_taskkill_path", lambda: tk)
    with patch("subprocess.run", side_effect=OSError("taskkill denied")):
        build_exe._terminate_process(fake_proc)
    fake_proc.kill.assert_called_once()
    fake_proc.stdout.close.assert_called_once()
    fake_proc.stderr.close.assert_called_once()
    monkeypatch.undo()
    hung = MagicMock()
    hung.communicate.side_effect = subprocess.TimeoutExpired("exe", 1)
    with (
        patch.object(build_exe, "_spawn_server_process", return_value=hung),
        patch.object(build_exe, "_terminate_process") as mock_term,
        pytest.raises(subprocess.TimeoutExpired),
    ):
        build_exe._run_cli_cmd(tk, ("--version",), {}, timeout_s=0.1)
    mock_term.assert_called_once_with(hung)
    for bad_port in (3240, 65536):
        p_bad = MagicMock()
        p_bad.stdout = io.StringIO(f"Workbench running at http://127.0.0.1:{bad_port}\n")
        p_bad.stderr, p_bad.poll.return_value = None, 0
        with pytest.raises(AssertionError, match="invalid/reserved port"):
            build_exe._wait_for_server_url(p_bad, timeout_s=2.0)
    monkeypatch.setattr(
        pathlib.Path, "home", classmethod(lambda cls: pathlib.Path("/srv/test_home"))
    )
    ex = build_exe._scrub_excerpt(
        r"Err C:\Users\O'Connor\OneDrive - Contoso\f.txt file://corp-nas.invalid/a %USERPROFILE% "
        r"//corp-nas.invalid/sh/x aabb.ccdd.eeff. /srv/test_home/OneDrive (Work)/p.json"
    )
    for tok in ("Connor", "Contoso", "corp-nas.invalid", "USERPROFILE", "aabb.ccdd.eeff"):
        assert tok not in ex, f"{tok!r} leaked in {ex!r}"
    assert "test_home" not in ex


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_build_exe_blocks_unc_taskkill_symlink_icon_junction_artifact_scrub_and_kill_fallback(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for bad_root in (
        r"\\attacker.invalid\win", "//attacker.invalid/win", r"\??\C:\Win", "C:\\bad\nw", "rel\\w",
    ):
        monkeypatch.setenv("SYSTEMROOT", bad_root)
        assert build_exe._resolve_taskkill_path() is None
    monkeypatch.undo()
    fake_win = tmp_path / "FakeWin"
    tk = fake_win / "System32" / "taskkill.exe"
    tk.parent.mkdir(parents=True)
    tk.write_bytes(b"MZ")
    monkeypatch.setenv("SYSTEMROOT", str(fake_win))
    for target in (fake_win, tk.parent, tk):
        monkeypatch.setattr(build_exe, "_is_symlink_or_junction", lambda p, t=target: p == t)
        assert build_exe._resolve_taskkill_path() is None
    monkeypatch.undo()
    anc = tmp_path / "junc_parent"
    anc.mkdir()
    monkeypatch.setattr(build_exe, "_is_symlink_or_junction", lambda p: p == anc)
    with pytest.raises(ValueError, match="symlink or junction"):
        build_exe._validate_repo_artifact(
            anc / "DualSenseBridge.exe", expected_suffix=".exe", require_repo_root=False
        )
    with pytest.raises(ValueError, match="symlink or junction"):
        build_exe.generate_app_icon(anc / "app.ico")
    monkeypatch.undo()
    with patch("os.replace", side_effect=OSError("disk full")), pytest.raises(OSError):
        build_exe.generate_app_icon(tmp_path / "clean.ico")
    assert list(tmp_path.glob("*.tmp")) == []
    _assert_build_exe_kill_and_scrub(tk, monkeypatch)


@allow_mock("WAIVER-046")
def _exec_spec(
    monkeypatch: pytest.MonkeyPatch, *, mode: str = "onefile", root: pathlib.Path = REPO_ROOT
) -> dict[str, Any]:
    spec_src = (REPO_ROOT / "dualsense_bridge.spec").read_text(encoding="utf-8")
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setenv("DUALSENSE_BUILD_MODE", mode)
    seen_filters: list[Callable[[str], bool]] = []

    def _fake_collect(pkg: str, *, filter: Callable[[str], bool] | None = None) -> list[str]:
        if filter is not None:
            seen_filters.append(filter)
        return [pkg]

    ns: dict[str, Any] = {
        "SPECPATH": str(root),
        "Analysis": lambda *_a, **kw: types.SimpleNamespace(
            pure=[], scripts=[], binaries=[], datas=kw["datas"]
        ),
        "PYZ": lambda *_a, **_kw: object(), "EXE": lambda *_a, **_kw: object(),
        "COLLECT": lambda *_a, **_kw: object(),
    }
    mods = {
        "PyInstaller": types.ModuleType("PyInstaller"),
        "PyInstaller.utils": types.ModuleType("PyInstaller.utils"),
        "PyInstaller.utils.hooks": types.SimpleNamespace(collect_submodules=_fake_collect),
    }
    with patch.dict(sys.modules, mods):
        exec(compile(spec_src, "dualsense_bridge.spec", "exec"), ns)  # noqa: S102
    ns["_seen_filters"] = seen_filters
    return ns


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_spec_and_workflows_sha_pins_excludes_mode_validation_and_empty_js_guard(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ns = _exec_spec(monkeypatch, mode="onefile")
    assert ns["_parse_version_tuple"]("99999.1.2.3") == (65535, 1, 2, 3)
    filt = ns["_seen_filters"][0]
    assert filt("aiohttp.web") and not filt("aiohttp.pytest_plugin") and not filt("aiohttp.test_utils")  # noqa: E501
    assert '"dualsense_bridge.audio.resampler"' not in (REPO_ROOT / "dualsense_bridge.spec").read_text("utf-8")  # noqa: E501
    with pytest.raises(ValueError, match="Unsupported DUALSENSE_BUILD_MODE"):
        _exec_spec(monkeypatch, mode="invalid_mode")
    bad_root = tmp_path / "bad_repo"
    (bad_root / "src" / "dualsense_bridge" / "web" / "static").mkdir(parents=True)
    (bad_root / "src" / "dualsense_bridge" / "data").mkdir(parents=True)
    init_py = bad_root / "src" / "dualsense_bridge" / "__init__.py"
    init_py.write_text("# no version\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="__version__"):
        _exec_spec(monkeypatch, root=bad_root)
    init_py.write_text('__version__ = "0.5.0"\n', encoding="utf-8")
    with pytest.raises(RuntimeError, match="No Web UI static assets"):
        _exec_spec(monkeypatch, root=bad_root)
    monkeypatch.setattr(pathlib.Path, "is_symlink", lambda _self: True)
    with pytest.raises(ValueError, match="symlink or junction"):
        _exec_spec(monkeypatch, mode="onefile")
    monkeypatch.undo()
    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    upd = (REPO_ROOT / ".github" / "workflows" / "update-catalogs.yml").read_text("utf-8")
    for wf in (ci, upd):
        refs = re.findall(r"^\s*uses:\s*([^\s#]+)", wf, re.MULTILINE)
        assert refs and all(re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$", r) for r in refs)  # noqa: E501
    assert "shell: pwsh" in ci and "if (-not $files)" in ci and "exit 1" in ci
    assert "Get-ChildItem -File src/dualsense_bridge/web/static/*.js" in ci
    assert "shell: bash" in upd and "^[1-9][0-9]*$" in upd
    assert "^[0-9a-f]{40}$" in upd and "^[0-9]+$" in upd
    assert "gh pr list --head chore/catalog-updates --state open --base main" in upd


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_wave3_cli_zero_pii_wasapi_instance_and_terminal_sanitization(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from dualsense_bridge.audio.wasapi_com import WasapiEndpointDescriptor

    # _format_safe_wasapi_instance extracts VID/PID only; never leaks serial tail or BT MAC
    assert (
        cli._format_safe_wasapi_instance(r"{2}.USB\VID_054C&PID_0CE6&MI_00\7&1a2b3c4d&0&0000")
        == "VID_054C&PID_0CE6"
    )
    assert (
        cli._format_safe_wasapi_instance(r"BTHENUM\DEV_112233445566\7&1234&0&Bluetooth")
        == "<redacted>"
    )
    assert cli._format_safe_wasapi_instance("") == "<redacted>"

    # _public_device_dict handles both DeviceInfo and fallback duck-typed objects
    dirty_dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#serial99",
        vid=0x054C,
        pid=0x0CE6,
        product_name="DualSense\x1b[31m\r\nC:\\Users\\Alice\\pad",
        connection_mode="bluetooth",
        serial="RAW_SN_999",
        mac_address="AA:BB:CC:DD:EE:FF",
        firmware_version="0x0520",
    )
    pub = cli._public_device_dict(dirty_dev)
    assert pub["serial"] == "<redacted>" and pub["mac_address"] == "AA:BB:CC:**:**:FF"

    class _BadToPublic:
        vid = 0x054C
        pid = 0x0CE6
        product_name = "Duck\x1b[32mPad"
        connection_mode = "usb"
        serial = "DUCK_SN_42"
        mac_address = "11:22:33:44:55:66"

        def to_public_dict(self) -> object:
            return None

    fallback_pub = cli._public_device_dict(_BadToPublic())
    assert fallback_pub["product_name"] == "DuckPad"
    assert fallback_pub["serial"] == "<redacted>"
    assert fallback_pub["mac_address"] == "11:22:33:**:**:66"

    fake_wasapi = [
        WasapiEndpointDescriptor(
            endpoint_id="{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}",
            friendly_name="Speakers\x1b[31m (DualSense)",
            instance_id=r"{2}.USB\VID_054C&PID_0CE6&MI_00\SERIALTAIL999",
            is_dualsense=True,
        ),
        WasapiEndpointDescriptor(
            endpoint_id="{0.0.0.00000000}.{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
            friendly_name="",
            instance_id=r"BTHENUM\DEV_112233445566\7&1234",
            is_dualsense=True,
        ),
    ]
    with (
        patch("dualsense_bridge.cli.enumerate_dualsense_hid_devices", return_value=[dirty_dev]),
        patch("dualsense_bridge.cli.enumerate_wasapi_render_endpoints", return_value=fake_wasapi),
        patch("dualsense_bridge.cli.enumerate_winmm_audio_devices", return_value=[]),
    ):
        assert cli._cmd_probe_hid() == 0
    out = capsys.readouterr().out
    assert "AA:BB:CC:**:**:FF" in out and "VID_054C&PID_0CE6" in out
    assert "Unnamed WASAPI Endpoint" in out and "instance=<redacted>" in out
    for leaked in ("RAW_SN_999", "DD:EE:FF", "SERIALTAIL999", "112233445566", "Alice", "\x1b[31m"):
        assert leaked not in out

    # _announce_server_ready sanitizes product_name
    url = cli._announce_server_ready(
        "127.0.0.1", 8765, "Pad\x1b[31m C:\\Users\\Alice\\x", open_browser=False
    )
    assert url == "http://127.0.0.1:8765"
    ready_out = capsys.readouterr().out
    assert "Alice" not in ready_out and "\x1b[31m" not in ready_out


@allow_mock("WAIVER-046")
@pytest.mark.unit
def test_wave3_catalog_script_ci_workflows_and_docs_hardening(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. check_catalog_updates: no '~' in _SAFE_TAG_RE, casefold dupes, fail-closed, scrubbed err
    with pytest.raises(ValueError, match="Unsafe release tag"):
        check_catalog_updates._validate_release_tag("v1.0~beta")

    with pytest.raises(ValueError, match="Duplicate game id"):
        check_catalog_updates._validate_games_catalog([
            _sample_game(id="RDR2", exe_names=["a.exe"]),
            _sample_game(id="rdr2", exe_names=["b.exe"]),
        ])
    with pytest.raises(ValueError, match="Duplicate mod id"):
        check_catalog_updates._validate_mods_catalog([
            _sample_mod(id="Demo_Mod"),
            _sample_mod(id="demo_mod"),
        ])

    # Fail-closed lstat & ancestor symlink guard in _atomic_write_text / _write_github_output
    monkeypatch.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
    assert check_catalog_updates._is_symlink_or_junction(tmp_path / "x.txt") is True
    with pytest.raises(ValueError, match="symlink or junction"):
        check_catalog_updates._atomic_write_text(tmp_path / "out.json", "{}")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "gh_out.txt"))
    with pytest.raises(ValueError, match="symlink or junction"):
        check_catalog_updates._write_github_output(True, 1)
    monkeypatch.undo()

    # Stderr exception scrubbing in check_mods_updates & main
    bad_mods = tmp_path / "mods.json"
    bad_mods.write_text(json.dumps([_sample_mod()]), encoding="utf-8")
    check_catalog_updates.check_mods_updates(
        bad_mods,
        fetcher=lambda _u: (_ for _ in ()).throw(
            RuntimeError(r"boom at C:\Users\SecretBob\x token=ghp_secret1234")
        ),
    )
    err1 = capsys.readouterr().err
    assert "SecretBob" not in err1 and "ghp_secret1234" not in err1

    monkeypatch.setattr(
        check_catalog_updates,
        "validate_all_bundled_catalogs",
        lambda: (_ for _ in ()).throw(ValueError(r"bad C:\Users\SecretBob\catalog.json")),
    )
    assert check_catalog_updates.main([]) == 1
    assert "SecretBob" not in capsys.readouterr().err
    monkeypatch.undo()

    # 2. CI workflows upgraded to node24 SHAs, deduplicated fuzz, probe-hid, SAST, catalog pytest
    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    upd = (REPO_ROOT / ".github" / "workflows" / "update-catalogs.yml").read_text("utf-8")
    for sha in (
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    ):
        assert sha in ci and sha in upd
    assert "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1" in ci
    assert "python run.py probe-hid" in ci
    assert "tests/test_fuzz_properties.py" not in ci
    assert "semgrep --error --config p/security-audit --config p/secrets --config p/github-actions" in ci  # noqa: E501
    assert "--require-hashes -r requirements.lock" in upd and "--no-deps -e ." in upd
    assert "python -m pytest -q --no-cov tests/test_catalog_sync.py" in upd

    # 3. Repository docs updated and synced
    win11_doc = (REPO_ROOT / "docs" / "WIN11_MIGRATION_AND_SETUP.md").read_text(encoding="utf-8")
    assert "26H2" in win11_doc and "26300" in win11_doc and "059bbb4d" not in win11_doc
    buyers_doc = (REPO_ROOT / "docs" / "BUYERS_GUIDE.md").read_text(encoding="utf-8")
    assert "WIN11_MIGRATION_AND_SETUP.md" in buyers_doc and "26300" in buyers_doc
    eco_doc = (REPO_ROOT / "docs" / "ECOSYSTEM_RESEARCH.md").read_text(encoding="utf-8")
    for token in ("v2.4.1", "v0.10.0-alpha.1", "DualSenseClient/DS5Dongle", "26300"):
        assert token in eco_doc
    arch_doc = (REPO_ROOT / "docs" / "ARCHITECTURE_AND_ROADMAP.md").read_text(encoding="utf-8")
    for token in ("core/_runtime/", "_win32_sess", "protocol/", "26300"):
        assert token in arch_doc


@pytest.mark.unit
def test_wave3_cli_tray_helpers_and_deferred_cancel(capsys: pytest.CaptureFixture[str]) -> None:
    @allow_mock("WAIVER-046")
    async def _run() -> None:
        loop = asyncio.get_running_loop()
        shutdown = asyncio.Event()
        bg_tasks: set[asyncio.Task[None]] = set()
        engine = MagicMock()
        engine.get_snapshot.return_value = {
            "connected": True,
            "arbitration": {"connection_mode": "usb", "label": "Default"},
            "input": {"battery_percent": 80, "battery_status": "charging"},
            "audio": {"live_haptics": {"running": False}},
            "power_guardian": {"eco_active": True},
        }
        engine.get_live_haptics_status.return_value = types.SimpleNamespace(running=False)
        engine.get_power_guardian_status.return_value = {
            "config": {"auto_eco_throttle_enabled": False}
        }
        state = cli._build_tray_state(engine)
        assert state.connected is True and state.battery_percent == 80 and state.eco_active is True

        with (
            patch(
                "dualsense_bridge.web._client_discovery.launch_chromium_app_window",
                return_value=False,
            ),
            patch("dualsense_bridge.cli.webbrowser.open"),
        ):
            cbs = cli._make_tray_callbacks(
                engine, "http://127.0.0.1:8765", shutdown, loop, bg_tasks
            )
            for cb in (
                cbs.on_open_ui,
                cbs.on_toggle_live_haptics,
                cbs.on_toggle_eco,
                cbs.on_disconnect_bt,
            ):
                assert cb is not None
                cb()
            await asyncio.sleep(0.05)
            assert cbs.on_quit is not None
            cbs.on_quit()
            await asyncio.sleep(0.02)
        assert shutdown.is_set()
        engine.start_live_haptics.assert_called_once_with("auto")
        engine.update_power_guardian_config.assert_called_once_with(
            {"auto_eco_throttle_enabled": True}
        )
        engine.disconnect_bluetooth.assert_called_once()

        # _tray_refresh_loop exits cleanly once shutdown is set
        fake_tray = MagicMock()
        fake_tray.is_running = True
        await cli._tray_refresh_loop(fake_tray, engine, shutdown)

        # _start_tray_controller handles failed start cleanly with PII scrub
        fail_tray = MagicMock()
        fail_tray.start.return_value = False
        fail_tray.last_error = r"tray fail C:\Users\SecretBob\x"
        with patch(
            "dualsense_bridge.core.win32_tray.WindowsTrayController", return_value=fail_tray
        ):
            res = await cli._start_tray_controller(
                engine, "http://127.0.0.1:8765", asyncio.Event(), loop
            )
        assert res[0] is None and res[1] is None
        assert "SecretBob" not in capsys.readouterr().err

        # _cancel_tasks_deferred handles already-failed done task and cancelled pending task
        async def _boom() -> None:
            raise RuntimeError(r"bg err C:\Users\SecretBob\y")

        async def _sleep() -> None:
            await asyncio.sleep(10)

        t_boom = asyncio.create_task(_boom())
        t_sleep = asyncio.create_task(_sleep())
        await asyncio.sleep(0.02)
        cancelled = await cli._cancel_tasks_deferred([t_boom, t_sleep], None)
        assert cancelled is None
        assert "SecretBob" not in capsys.readouterr().err

    asyncio.run(_run())


@pytest.mark.unit
def test_wave3_scrub_redos_linear_and_quoted_json_pnp_hwid_bypasses() -> None:
    # R1-07: Strictly linear O(n) runtime on adversarial URL/secret/PnP payloads
    adversarial_inputs = (
        "A" * 8000,
        "https://" + "a" * 8000,
        "https://" + "a" * 4000 + ":" + "b" * 4000 + "@",
        "https://" + "a:" * 3000 + " x@y",
        'password="' + "a" * 8000,
        "USB#VID_054C&PID_0CE6" + "&A" * 2000,
    )
    for payload in adversarial_inputs:
        t0 = time.monotonic()
        _ = doctor_scrub.scrub_pii_text(payload)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"Scrubber took {elapsed_ms:.1f}ms on len={len(payload)}"

    # R1-08: Quoted values with spaces/commas, JSON KVs, quoted Authorization headers
    quoted_kv = 'password="my secret pass" token="abc,def" serial=\'SN 12345\''
    out_qkv = doctor_scrub.scrub_pii_text(quoted_kv)
    for leaked in ("my secret pass", "abc,def", "SN 12345"):
        assert leaked not in out_qkv
    assert out_qkv == 'password="[REDACTED]" token="[REDACTED]" serial=\'[REDACTED]\''

    json_secrets = (
        '{"serial": "SN998877", "token": "mysecret123", "password": "hunter2", '
        '"Authorization": "Basic dXNlcjpwYXNz"}'
    )
    out_json = doctor_scrub.scrub_pii_text(json_secrets)
    for leaked in ("SN998877", "mysecret123", "hunter2", "dXNlcjpwYXNz"):
        assert leaked not in out_json
    parsed = json.loads(out_json)
    assert parsed == {
        "serial": "[REDACTED]",
        "token": "[REDACTED]",
        "password": "[REDACTED]",
        "Authorization": "[REDACTED]",
    }

    sq_auth = "{'Authorization': 'Bearer super_secret_99'}"
    assert doctor_scrub.scrub_pii_text(sq_auth) == "{'Authorization': '[REDACTED]'}"

    # Safe literal placeholders preserved even when quoted
    safe_json = '{"serial": "n/a", "token": "<redacted>", "password": "[REDACTED]"}'
    assert doctor_scrub.scrub_pii_text(safe_json) == safe_json
    safe_sq = "serial='n/a' token='<redacted>'"
    assert doctor_scrub.scrub_pii_text(safe_sq) == safe_sq

    # R1-08: Win32 '#' & '\' delimiters for BTHENUM/BTHLE/HID/USB with &REV_/&MI_/&COL suffixes
    hwid_cases = [
        (r"BTHENUM#DEV_AABBCCDDEEFF#8&12345678", "<device-id>", ("AABBCCDDEEFF", "12345678")),
        (r"BTHLE#DEV_112233445566#7&abcd", "<device-id>", ("112233445566", "abcd")),
        (
            r"BTHENUM\{00001124-0000-1000-8000-00805f9b34fb}_VID&0002054c_PID&0ce6\8&1&112233445566",
            "<device-id>",
            ("112233445566",),
        ),
        (
            r"HID\VID_054C&PID_0CE6\7&1a2b3c4d&0&0000",
            r"HID\VID_054C&PID_0CE6\<redacted>",
            ("1a2b3c4d",),
        ),
        (
            r"HID#VID_054C&PID_0CE6#7&1a2b3c4d&0&0000",
            r"HID\VID_054C&PID_0CE6\<redacted>",
            ("1a2b3c4d",),
        ),
        (
            r"USB\VID_054C&PID_0CE6&REV_0100\7&1a2b3c4d&0&0000",
            r"USB\VID_054C&PID_0CE6&REV_0100\<redacted>",
            ("1a2b3c4d",),
        ),
        (
            r"HID#VID_054C&PID_0CE6&MI_03&COL01#8&deadbeef&0&0000",
            r"HID\VID_054C&PID_0CE6&MI_03&COL01\<redacted>",
            ("deadbeef",),
        ),
    ]
    for raw, expected, forbidden in hwid_cases:
        cleaned = doctor_scrub.scrub_pii_text(raw)
        assert cleaned == expected, f"Expected {expected!r}, got {cleaned!r} for {raw!r}"
        for tok in forbidden:
            assert tok not in cleaned
