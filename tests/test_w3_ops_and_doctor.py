"""Wave 3 Ops & Doctor hard-oracle test suite covering F1..F15."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import importlib.util
import io
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time
import types
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from scripts import build_exe, check_catalog_updates
from tests._waiver_helpers import allow_mock

from dualsense_bridge import cli, paths
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.doctor import _scrub as doctor_scrub
from dualsense_bridge.doctor import checks as doctor_checks
from dualsense_bridge.doctor.checks import (
    DiagnosticItem,
    DiagnosticReport,
    ServiceRecord,
    WindowsSystemProbe,
    _check_dualsense_hardware,
    _check_usbip_driver,
    _parse_driver_inf_version,
    _query_windows_tcp_listener_ports,
    _scrub_diag_value,
    _scrub_pii_text,
    run_diagnostics,
)
from dualsense_bridge.transport.base import DeviceInfo

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


class _StubProbe:
    def __init__(
        self,
        *,
        os_build: int = 22631,
        port_3240: bool = False,
        services: dict[str, ServiceRecord] | None = None,
        bt_active: bool = True,
        hid_devices: list[DeviceInfo] | None = None,
        audio_endpoints: list[AudioEndpointInfo] | None = None,
        hid_error: Exception | None = None,
        audio_error: Exception | None = None,
        udp_free: bool = True,
    ) -> None:
        self._os_build = os_build
        self._port_3240 = port_3240
        self._services = services or {}
        self._bt_active = bt_active
        self._hid_devices = hid_devices or []
        self._audio_endpoints = audio_endpoints or []
        self._hid_error = hid_error
        self._audio_error = audio_error
        self._udp_free = udp_free

    def get_os_build(self) -> int:
        return self._os_build

    def is_tcp_port_listening(self, port: int) -> bool:
        return self._port_3240 if port == 3240 else False

    def is_udp_port_available(self, _port: int) -> bool:
        return self._udp_free

    def query_service(self, name: str) -> ServiceRecord:
        return self._services.get(name, ServiceRecord(name=name, installed=False))

    def has_active_bluetooth_radio(self) -> bool:
        return self._bt_active

    def list_dualsense_hid(self) -> list[DeviceInfo]:
        if self._hid_error is not None:
            raise self._hid_error
        return list(self._hid_devices)

    def list_audio_endpoints(self) -> list[AudioEndpointInfo]:
        if self._audio_error is not None:
            raise self._audio_error
        return list(self._audio_endpoints)


def _make_github_mod(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": "sample_mod",
        "name": "Sample Mod",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["rdr2"],
        "repo": "owner/sample-mod",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 10,
        "trust": "community",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/owner/sample-mod/releases/tags/v1.0.0",
        "page_url": "https://github.com/owner/sample-mod/releases/tag/v1.0.0",
        "notes": "Test mod",
    }
    row.update(overrides)
    return row


def _const_fetcher(payload: dict[str, Any]) -> check_catalog_updates.ReleaseFetcher:
    def _fetch(_url: str) -> dict[str, Any]:
        return payload

    return _fetch


# ---------------------------------------------------------------------------
# F1 [P0] Port 3240 Rejection, Bounds, Alt-Port Skip & IPv6 Bracket Formatting
# ---------------------------------------------------------------------------


class TestF1Port3240AndBoundsOracle:
    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    @pytest.mark.parametrize("bad_port", ["3240", "-1", "-42", "65536", "70000"])
    def test_cli_rejects_reserved_and_oob_tcp_ports_before_open_transport(
        self, bad_port: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch("dualsense_bridge.cli.open_transport") as mock_open:
            rc = cli.main(["serve", "--port", bad_port, "--mock", "--no-browser"])
        assert rc == 2
        mock_open.assert_not_called()
        err = capsys.readouterr().err
        assert "3240" in err
        assert "loopback" not in err.lower()

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    @pytest.mark.parametrize("bad_udp", ["3240", "-1", "-42", "65536", "99999"])
    def test_cli_rejects_reserved_and_oob_udp_ports_before_open_transport(
        self, bad_udp: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch("dualsense_bridge.cli.open_transport") as mock_open:
            rc = cli.main(["serve", "--udp-port", bad_udp, "--mock", "--no-browser"])
        assert rc == 2
        mock_open.assert_not_called()
        err = capsys.readouterr().err
        assert "3240" in err
        assert "loopback" not in err.lower()

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    @pytest.mark.parametrize(
        ("port", "udp_port"),
        [(3240, 0), (-1, 0), (65536, 0), (8765, 3240), (8765, -5), (8765, 65536)],
    )
    def test_run_serve_direct_rejects_bad_ports_before_open_transport(
        self, port: int, udp_port: int
    ) -> None:
        with (
            patch("dualsense_bridge.cli.open_transport") as mock_open,
            pytest.raises(ValueError),
        ):
            asyncio.run(
                cli._run_serve(
                    host="127.0.0.1",
                    port=port,
                    udp_port=udp_port,
                    prefer_mock=True,
                    wire_mode="usb",
                    open_browser=False,
                )
            )
        mock_open.assert_not_called()

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_alt_port_skips_3240_and_ipv6_bind_error_uses_brackets(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch("dualsense_bridge.cli._run_serve", side_effect=OSError("port busy")):
            rc = cli.main(
                ["serve", "--port", "3239", "--udp-port", "0", "--mock", "--no-browser"]
            )
        assert rc == 1
        err_3239 = capsys.readouterr().err
        assert "--port 3241" in err_3239
        assert "--port 3240" not in err_3239

        with patch("dualsense_bridge.cli._run_serve", side_effect=OSError("address in use")):
            rc_v6 = cli.main(
                [
                    "serve",
                    "--host",
                    "::1",
                    "--port",
                    "8765",
                    "--udp-port",
                    "0",
                    "--mock",
                    "--no-browser",
                ]
            )
        assert rc_v6 == 1
        err_v6 = capsys.readouterr().err
        assert "http://[::1]:8765" in err_v6
        assert "http://::1:8765" not in err_v6


# ---------------------------------------------------------------------------
# F2 [P1] Uniform PII/Path Scrubbing, MAC OUI Masking, cp1252 & error_count
# ---------------------------------------------------------------------------


class TestF2ScrubbingJsonAndErrorCountOracle:
    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_scrub_pii_text_handles_nt_spaced_unix_env_and_home_paths(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert _scrub_pii_text is doctor_scrub._scrub_pii_text
        assert _scrub_diag_value is doctor_scrub._scrub_diag_value
        monkeypatch.setattr(
            pathlib.Path,
            "home",
            classmethod(lambda cls: pathlib.Path("/srv/secret_alice_home")),
        )
        samples: list[tuple[str, tuple[str, ...]]] = [
            (
                r"\Device\HarddiskVolume3\Users\Alice Smith\AppData\tool.exe",
                ("Alice", "Smith", "Device"),
            ),
            (
                r"\SystemRoot\System32\DriverStore\FileRepository\usbip2\usbip2_ude.sys",
                ("SystemRoot", "usbip2_ude.sys"),
            ),
            (r"\??\C:\Users\Alice\driver.sys", ("Alice", "driver.sys")),
            (r"\\?\C:\Users\Alice Smith\file.txt", ("Alice", "Smith")),
            (r"\\.\pipe\alice_local_pipe", ("alice_local_pipe",)),
            (r"C:\Users\Alice Smith\Downloads\tool.exe", ("Alice", "Smith", "tool.exe")),
            (r"C:\Users\Alice Smith", ("Alice", "Smith")),
            ("C:/Users/Alice Smith/Downloads/tool.exe", ("Alice", "Smith", "tool.exe")),
            ("/home/alice smith/bin", ("alice", "smith")),
            ("/Users/Alice Smith/Library/app.log", ("Alice", "Smith")),
            (
                "%COMPUTERNAME% %USERDOMAIN% %ONEDRIVE% %ONEDRIVECONSUMER% "
                "%ONEDRIVECOMMERCIAL% %PUBLIC% %PROGRAMDATA% %SYSTEMROOT% %WINDIR%",
                (
                    "COMPUTERNAME",
                    "USERDOMAIN",
                    "ONEDRIVE",
                    "PUBLIC",
                    "PROGRAMDATA",
                    "SYSTEMROOT",
                    "WINDIR",
                ),
            ),
            (
                "Profile stored in /srv/secret_alice_home/config.json",
                ("secret_alice_home", "config.json"),
            ),
        ]
        for raw, forbidden_tokens in samples:
            cleaned = _scrub_pii_text(raw)
            for token in forbidden_tokens:
                assert token not in cleaned, f"{token!r} leaked in {cleaned!r} from {raw!r}"

        # Edge cases: home() RuntimeError, short home (<4), empty MAC, \??\UNC\, empty exe
        monkeypatch.setattr(
            pathlib.Path,
            "home",
            classmethod(lambda cls: (_ for _ in ()).throw(RuntimeError("no home"))),
        )
        assert _scrub_pii_text("plain text") == "plain text"
        monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda cls: pathlib.Path("/a")))
        assert _scrub_pii_text("keep /a text") == "keep /a text"
        assert doctor_scrub.mask_mac_address("") == ""
        assert doctor_scrub._extract_service_executable('""') == ""
        assert (
            doctor_scrub._extract_service_executable(r"\??\UNC\srv\share\drv.sys")
            == r"\\srv\share\drv.sys"
        )

        # Linear-time check against backtracking
        start = time.monotonic()
        _ = _scrub_pii_text("C:\\Users\\" + "word " * 400 + "tail")
        _ = _scrub_pii_text("C:\\Users\\" + "(grp) " * 300 + "tail.txt")
        assert time.monotonic() - start < 0.2

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_r2_a1_a2_parenthesized_spaced_paths_and_malformed_quotes_in_doctor(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # R2-A1: parenthesized folders, spaced filenames, and prose parens framing
        cases: list[tuple[str, tuple[str, ...]]] = [
            (
                r"C:\Program Files (x86)\RuDesktop\usbipd.exe server",
                ("Program Files", "(x86)", "RuDesktop", "usbipd.exe"),
            ),
            (
                r"C:\Users\Alice (Work)\RuDesktop\usbipd.exe server",
                ("Alice", "(Work)", "usbipd.exe"),
            ),
            (
                r"C:\Users\Alice\OneDrive (Personal)\Documents\secret.txt",
                ("Alice", "(Personal)", "Documents", "secret.txt"),
            ),
            (
                r"C:\Users\Alice\file with spaces.txt",
                ("Alice", "with", "spaces.txt"),
            ),
            (r"C:\Users\Alice\file(1).txt", ("Alice", "file", "(1).txt")),
        ]
        for raw, forbidden in cases:
            cleaned = _scrub_pii_text(raw)
            for tok in forbidden:
                assert tok not in cleaned, f"{tok!r} leaked in {cleaned!r}"

        framed = _scrub_pii_text(
            r"TCP port 3240 occupied (C:\Program Files (x86)\RuDesktop\usbipd.exe). Keep safe."
        )
        assert framed == "TCP port 3240 occupied (<path>). Keep safe."

        # R2-A2: empty leading quotes and unclosed leading quote never leak CLI args
        assert doctor_scrub._extract_service_executable('"" --token=secret123') == ""
        assert (
            doctor_scrub._extract_service_executable(
                r'"C:\Users\Alice\usbipd.exe --token=secret123'
            )
            == r"C:\Users\Alice\usbipd.exe"
        )

        # End-to-end doctor text + JSON with parenthesized path & malformed quoted ImagePath
        for bad_img in (
            r"C:\Program Files (x86)\RuDesktop\usbipd.exe server",
            '"" --token=secret123',
            r'"C:\Users\Alice (Work)\RuDesktop\usbipd.exe --token=secret123',
        ):
            rep = run_diagnostics(
                _StubProbe(
                    port_3240=True,
                    services={"usbipd": ServiceRecord("usbipd", True, image_path=bad_img)},
                )
            )
            with patch("dualsense_bridge.cli.run_diagnostics", return_value=rep):
                assert cli.main(["doctor"]) == 0
                txt = capsys.readouterr().out
                assert cli.main(["doctor", "--json"]) == 0
                js = capsys.readouterr().out
            for out in (txt, js):
                for tok in ("(x86)", "(Work)", "Alice", "secret123", "--token"):
                    assert tok not in out, f"{tok!r} leaked for {bad_img!r}"

    @pytest.mark.unit
    def test_scrub_diag_value_handles_pathlike_and_masks_mac_in_to_dict_only(self) -> None:
        usb_dev = DeviceInfo(
            path=r"\\?\hid#vid_054c",
            vid=0x054C,
            pid=0x0CE6,
            product_name="DualSense",
            connection_mode="usb",
            mac_address="AA:BB:CC:DD:EE:FF",
        )
        item_hw = _check_dualsense_hardware(
            _StubProbe(
                hid_devices=[usb_dev],
                audio_endpoints=[AudioEndpointInfo(0, "DualSense", "output", 4, True)],
            )
        )
        assert item_hw.details is not None
        raw_devices = item_hw.details["devices"]
        assert isinstance(raw_devices, list)
        assert raw_devices[0]["mac_address"] == "AA:BB:CC:DD:EE:FF"

        path_item = DiagnosticItem(
            code="PATH_TEST",
            title="Path Test",
            level="info",
            summary="Check path detail",
            details={
                "local_path": pathlib.Path(r"C:\Users\Alice Smith\Downloads\cfg.json"),
                "dash_mac": {"mac_address": "aa-bb-cc-dd-ee-ff"},
                "weird_mac": {"mac_address": "not-a-mac"},
            },
        )
        report = DiagnosticReport(22631, 3241, (item_hw, path_item))
        as_dict = report.to_dict()
        dumped = json.dumps(as_dict, ensure_ascii=True)
        assert "DD:EE:FF" not in dumped
        assert "dd-ee-ff" not in dumped
        assert "AA:BB:CC:**:**:**" in dumped
        assert "Alice" not in dumped and "Smith" not in dumped
        assert "[REDACTED]" in dumped

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_doctor_text_and_json_strip_service_cli_args_scrub_pii_and_count_errors(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        probe = _StubProbe(
            port_3240=True,
            services={
                "usbipd": ServiceRecord(
                    name="usbipd",
                    installed=True,
                    image_path=(
                        r'"C:\Users\Alice Smith\RuDesktop\usbipd.exe" '
                        r"--user=Alice --token=supersecret999"
                    ),
                ),
                "usbip2_ude": ServiceRecord(
                    name="usbip2_ude",
                    installed=True,
                    image_path=r'"C:\Users\Alice Smith\drv\usbip2_ude.sys" --secret=tok123',
                    driver_date="09/27/2026",
                    driver_version="0.9.8.1",
                ),
            },
        )
        diag = run_diagnostics(probe)
        err_items = (
            *diag.items,
            DiagnosticItem(
                "E1",
                r"Err C:\Users\Alice Smith",
                "error",
                "Fail 1",
                r"Fix C:\Users\Alice\a",
            ),
            DiagnosticItem("E2", "Err 2", "error", "Fail 2"),
            DiagnosticItem("E3", "Err 3", "error", "Fail 3"),
        )
        rep = DiagnosticReport(22631, 3241, err_items)
        assert rep.error_count == 3

        with patch("dualsense_bridge.cli.run_diagnostics", return_value=rep):
            assert cli.main(["doctor"]) == 1
            text_out = capsys.readouterr().out
            assert "RuDesktop" in text_out
            assert "Errors: 3" in text_out
            for secret in ("Alice", "Smith", "supersecret999", "tok123", "--token"):
                assert secret not in text_out

            assert cli.main(["doctor", "--json"]) == 1
            json_out = capsys.readouterr().out
            parsed = json.loads(json_out)
            assert parsed["error_count"] == 3
            for secret in ("Alice", "Smith", "supersecret999", "tok123", "--token"):
                assert secret not in json_out

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_cp1252_stdout_handles_non_ascii_doctor_and_sync_json(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cyr_report = DiagnosticReport(
            os_build=22631,
            recommended_usbip_port=3241,
            items=(
                DiagnosticItem(
                    code="DUALSENSE_HARDWARE",
                    title="Динамики (DualSense)",
                    level="ok",
                    summary="Найден контроллер Динамики (DualSense)",
                    details={"endpoint": "Динамики (DualSense)"},
                ),
            ),
        )
        buf = io.BytesIO()
        cp1252_out = io.TextIOWrapper(buf, encoding="cp1252", errors="strict")
        monkeypatch.setattr(sys, "stdout", cp1252_out)
        with patch("dualsense_bridge.cli.run_diagnostics", return_value=cyr_report):
            assert cli._cmd_doctor(as_json=True) == 0
        cp1252_out.flush()
        decoded = json.loads(buf.getvalue().decode("cp1252"))
        assert decoded["items"][0]["title"] == "Динамики (DualSense)"

        buf2 = io.BytesIO()
        cp1252_out2 = io.TextIOWrapper(buf2, encoding="cp1252", errors="strict")
        monkeypatch.setattr(sys, "stdout", cp1252_out2)

        async def _fake_sync(self: Any) -> dict[str, object]:
            return {
                "status": "Синхронизировано",
                "games_total": 1,
                "games_user": 0,
                "mods_total": 1,
                "mods_user": 0,
            }

        with patch(
            "dualsense_bridge.core.catalog_sync.CatalogManager.sync_from_github",
            _fake_sync,
        ):
            assert cli._cmd_sync_catalogs(as_json=True) == 0
        cp1252_out2.flush()
        decoded2 = json.loads(buf2.getvalue().decode("cp1252"))
        assert decoded2["status"] == "Синхронизировано"


# ---------------------------------------------------------------------------
# F3, F4, F5 [P1] CLI Sanitization, Startup Errors, Teardown, Browser, KI, run.py
# ---------------------------------------------------------------------------


class TestF3F4F5CliLifecycleAndEntrypointOracle:
    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_cli_scrubs_errors_and_scopes_startup_oserror_vs_bind_error(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # 1. sync-catalogs PermissionError scrubs user path
        async def _perm_sync(self: Any) -> dict[str, object]:
            raise PermissionError(
                13, "Permission denied", r"C:\Users\Alice Smith\AppData\synced.tmp"
            )

        with patch(
            "dualsense_bridge.core.catalog_sync.CatalogManager.sync_from_github",
            _perm_sync,
        ):
            assert cli.main(["sync-catalogs"]) == 1
        err_sync = capsys.readouterr().err
        assert "Alice" not in err_sync and "Smith" not in err_sync and "<path>" in err_sync

        # 2. Startup OSError from _build_engine does NOT falsely report port-busy
        with patch(
            "dualsense_bridge.cli._build_engine",
            side_effect=PermissionError(13, "Denied", r"C:\Users\Alice Smith\profiles\p.json"),
        ):
            rc = cli.main(
                ["serve", "--port", "0", "--udp-port", "0", "--mock", "--no-browser"]
            )
            assert rc == 1
        err_start = capsys.readouterr().err
        assert "DS5SenseLink failed to start:" in err_start
        assert "Could not bind Web UI" not in err_start
        assert "already be in use" not in err_start
        assert "Alice" not in err_start and "Smith" not in err_start

        # 3. Unrelated ValueError does NOT emit loopback hint
        with patch(
            "dualsense_bridge.cli._run_serve",
            side_effect=ValueError(r"Invalid config at C:\Users\Alice\cfg.json"),
        ):
            assert cli.main(["serve", "--mock", "--no-browser"]) == 2
        err_val = capsys.readouterr().err
        assert "loopback" not in err_val.lower()
        assert "Alice" not in err_val

        # 4. trigger-test & probe-hid error sanitization
        assert cli.main(["trigger-test", "--preset", r"C:\Users\Alice\bad", "--mock"]) == 2
        assert "Alice" not in capsys.readouterr().err
        with patch(
            "dualsense_bridge.cli.open_transport",
            side_effect=OSError(r"Denied C:\Users\Alice\hid"),
        ):
            assert cli.main(["trigger-test", "--preset", "heavy_rifle", "--mock"]) == 1
        assert "Alice" not in capsys.readouterr().err
        with patch(
            "dualsense_bridge.cli.enumerate_dualsense_hid_devices",
            side_effect=OSError(r"Denied C:\Users\Alice\hid"),
        ):
            assert cli.main(["probe-hid"]) == 1
        assert "Alice" not in capsys.readouterr().err

        # 5. probe-hid winmm OSError warns cleanly with scrubbed path
        with (
            patch("dualsense_bridge.cli.enumerate_dualsense_hid_devices", return_value=[]),
            patch("dualsense_bridge.cli.enumerate_wasapi_render_endpoints", return_value=[]),
            patch(
                "dualsense_bridge.cli.enumerate_winmm_audio_devices",
                side_effect=OSError(r"Denied C:\Users\Alice\winmm"),
            ),
        ):
            assert cli.main(["probe-hid"]) == 0
        err_winmm = capsys.readouterr().err
        assert "winmm audio enumeration unavailable" in err_winmm
        assert "Alice" not in err_winmm

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_transport_closed_on_build_engine_failure_and_isolated_teardown(self) -> None:
        fake_transport = MagicMock()
        with (
            patch("dualsense_bridge.cli.open_transport", return_value=fake_transport),
            patch("dualsense_bridge.cli._build_engine", side_effect=RuntimeError("build_fail")),
            pytest.raises(RuntimeError, match="build_fail"),
        ):
            asyncio.run(
                cli._run_serve(
                    host="127.0.0.1",
                    port=0,
                    udp_port=0,
                    prefer_mock=True,
                    wire_mode="usb",
                    open_browser=False,
                )
            )
        fake_transport.close.assert_called_once()

        # Isolated teardown: runner, dsx, engine all fail -> all run + transport.close
        runner = MagicMock()
        runner.cleanup = AsyncMock(side_effect=RuntimeError("runner_boom"))
        dsx = MagicMock()
        dsx.stop = AsyncMock(side_effect=RuntimeError("dsx_boom"))
        engine = MagicMock()
        engine.stop = AsyncMock(side_effect=RuntimeError("engine_boom"))
        transport = MagicMock()

        asyncio.run(cli._teardown_serve(runner, dsx, engine, transport))
        runner.cleanup.assert_awaited_once()
        dsx.stop.assert_awaited_once()
        engine.stop.assert_awaited_once()
        transport.close.assert_called_once()

    @allow_mock("WAIVER-090")
    @pytest.mark.integration
    def test_webbrowser_open_failure_does_not_crash_running_server_and_dualsense_mock_env(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # 1. DUALSENSE_MOCK=1 honored in _run_serve_cli without --mock
        captured: dict[str, Any] = {}

        async def _capture_serve(**kwargs: Any) -> None:
            captured.update(kwargs)

        monkeypatch.setenv("DUALSENSE_MOCK", "1")
        with patch("dualsense_bridge.cli._run_serve", side_effect=_capture_serve):
            assert cli.main(["serve", "--no-browser"]) == 0
        assert captured["prefer_mock"] is True

        # 2. Live server survives webbrowser.open OSError and serves /api/state
        captured_err_chunks: list[str] = []

        @allow_mock("WAIVER-090")
        async def _live_check() -> None:
            with (
                patch(
                    "dualsense_bridge.web._client_discovery.launch_chromium_app_window",
                    return_value=False,
                ),
                patch(
                    "dualsense_bridge.cli.webbrowser.open",
                    side_effect=OSError(r"Missing browser at C:\Users\Alice\browser.exe"),
                ),
            ):
                task = asyncio.create_task(
                    cli._run_serve(
                        host="127.0.0.1",
                        port=0,
                        udp_port=0,
                        prefer_mock=True,
                        wire_mode="usb",
                        open_browser=True,
                    )
                )
                try:
                    bound_port = 0
                    for _ in range(60):
                        snap = capsys.readouterr()
                        captured_err_chunks.append(snap.err)
                        match = re.search(r"http://127\.0\.0\.1:(\d+)", snap.out)
                        if match:
                            bound_port = int(match.group(1))
                            break
                        await asyncio.sleep(0.05)
                    assert bound_port > 0
                    async with (
                        aiohttp.ClientSession() as session,
                        session.get(f"http://127.0.0.1:{bound_port}/api/state") as resp,
                    ):
                        assert resp.status == 200
                finally:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task

        asyncio.run(_live_check())
        captured_err_chunks.append(capsys.readouterr().err)
        err = "".join(captured_err_chunks)
        assert "Could not open browser automatically" in err
        assert "Alice" not in err

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_keyboard_interrupt_returns_130_and_run_py_hygiene(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with patch("dualsense_bridge.cli.run_diagnostics", side_effect=KeyboardInterrupt):
            assert cli.main(["doctor"]) == 130
        with patch(
            "dualsense_bridge.cli.enumerate_dualsense_hid_devices",
            side_effect=KeyboardInterrupt,
        ):
            assert cli.main(["probe-hid"]) == 130
        with patch("dualsense_bridge.cli.open_transport", side_effect=KeyboardInterrupt):
            assert cli.main(["trigger-test", "--mock"]) == 130
        with patch(
            "dualsense_bridge.core.catalog_sync.CatalogManager.sync_from_github",
            side_effect=KeyboardInterrupt,
        ):
            assert cli.main(["sync-catalogs"]) == 130

        # Load run.py with sys.frozen=True -> calls freeze_support and does not mutate sys.path
        run_path = REPO_ROOT / "run.py"
        spec = importlib.util.spec_from_file_location("run_frozen_probe", run_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        orig_path = list(sys.path)
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        with patch("multiprocessing.freeze_support") as mock_freeze:
            spec.loader.exec_module(mod)
            mock_freeze.assert_called_once()
        assert sys.path == orig_path
        with patch.object(mod, "main", side_effect=KeyboardInterrupt):
            assert mod._entry() == 130


# ---------------------------------------------------------------------------
# F6 & F7 [P2/P3] INF Parser, Unknown Driver Date, UDP Exclusive, HID/Audio, BT
# ---------------------------------------------------------------------------


class TestF6F7DriverInfAndProbesOracle:
    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_extract_service_executable_and_utf16_inf_parser_and_unknown_date(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        win_root = tmp_path / "WinRoot"
        drv_dir = win_root / "System32" / "drivers"
        drv_dir.mkdir(parents=True)
        monkeypatch.setenv("SYSTEMROOT", str(win_root))

        assert doctor_scrub._extract_service_executable(
            r'"\??\C:\Program Files\App\drv.sys" --arg=1'
        ) == r"C:\Program Files\App\drv.sys"
        assert doctor_scrub._extract_service_executable(
            r"system32\drivers\usbip2_ude.sys --flag \evil\dir"
        ) == str(win_root / "system32" / "drivers" / "usbip2_ude.sys")

        # Non-.sys skipped even when .inf exists alongside
        (drv_dir / "00_other.inf").write_text(
            "[Version]\nDriverVer = 01/01/2020,1.0.0.0\n", encoding="utf-8"
        )
        assert _parse_driver_inf_version(str(drv_dir / "service.exe")) == (None, None)

        # Prefers <sys_stem>.inf and parses UTF-16 LE WITH BOM
        target_inf = drv_dir / "usbip2_ude.inf"
        target_inf.write_bytes(
            "[Version]\nDriverVer = 09/27/2026,0.9.8.1\n".encode("utf-16")
        )
        assert _parse_driver_inf_version(r"system32\drivers\usbip2_ude.sys") == (
            "09/27/2026",
            "0.9.8.1",
        )

        # UTF-16 LE WITHOUT BOM also parses cleanly
        target_inf.write_bytes(
            "[Version]\nDriverVer = 09/28/2026,0.9.8.2\n".encode("utf-16-le")
        )
        assert _parse_driver_inf_version(str(drv_dir / "usbip2_ude.sys")) == (
            "09/28/2026",
            "0.9.8.2",
        )

        # Oversized INF (> 256 KiB) is skipped -> falls back to 00_other.inf
        target_inf.write_bytes(b"A" * (256 * 1024 + 10))
        assert _parse_driver_inf_version(str(drv_dir / "usbip2_ude.sys")) == (
            "01/01/2020",
            "1.0.0.0",
        )

        # glob() PermissionError caught gracefully
        monkeypatch.setattr(
            pathlib.Path,
            "glob",
            lambda self, pat: (_ for _ in ()).throw(PermissionError("denied")),
        )
        assert _parse_driver_inf_version(str(drv_dir / "usbip2_ude.sys")) == (None, None)
        monkeypatch.undo()

        # Unknown driver_date emits level="info" (never false "ok")
        unknown_item = _check_usbip_driver(
            _StubProbe(
                services={
                    "usbip2_ude": ServiceRecord(
                        name="usbip2_ude",
                        installed=True,
                        image_path=r'"C:\Windows\System32\drivers\usbip2_ude.sys" --tok=secret',
                        driver_date=None,
                    )
                }
            )
        )
        assert unknown_item.level == "info"
        assert unknown_item.details is not None
        assert "--tok" not in str(unknown_item.details["image_path"])

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_udp_exclusive_win32_tcp_cap_audio_outputs_resilience_and_bt_handles(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        probe = WindowsSystemProbe()
        # Out-of-range UDP ports rejected
        assert probe.is_udp_port_available(0) is False
        assert probe.is_udp_port_available(-1) is False
        assert probe.is_udp_port_available(65536) is False
        assert probe.is_udp_port_available(True) is False

        # R2-A3: Win32 UDP check is 100% passive via GetExtendedUdpTable (0 active binds!)
        # Flags 0.0.0.0 and 127.0.0.1, ignores 127.0.0.2!
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock_any,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock_lo1,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock_lo2,
        ):
            sock_any.bind(("0.0.0.0", 0))
            sock_lo1.bind(("127.0.0.1", 0))
            sock_lo2.bind(("127.0.0.2", 0))
            p_any = int(sock_any.getsockname()[1])
            p_lo1 = int(sock_lo1.getsockname()[1])
            p_lo2 = int(sock_lo2.getsockname()[1])
            with patch.object(
                socket.socket, "bind", side_effect=AssertionError("Must not call active bind")
            ):
                assert probe.is_udp_port_available(p_any) is False
                assert probe.is_udp_port_available(p_lo1) is False
                assert probe.is_udp_port_available(p_lo2) is True
        assert probe.is_udp_port_available(p_any) is True

        # Fallback to 127.0.0.1 bind when GetExtendedUdpTable fails or on non-win32
        monkeypatch.setattr(
            doctor_checks,
            "_query_windows_udp_loopback_bound_ports",
            lambda: (_ for _ in ()).throw(OSError("udp table unavailable")),
        )
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fb_sock:
            fb_sock.bind(("127.0.0.1", 0))
            fb_port = int(fb_sock.getsockname()[1])
            assert probe.is_udp_port_available(fb_port) is False
        assert probe.is_udp_port_available(fb_port) is True
        monkeypatch.undo()

        monkeypatch.setattr(sys, "platform", "linux")
        assert doctor_checks._query_windows_udp_loopback_bound_ports() is None
        assert probe.is_udp_port_available(p_any) is True
        monkeypatch.undo()

        # R2-A5: Signed -1 handle rejected alongside unsigned INVALID_HANDLE_VALUE
        assert doctor_checks._is_valid_win_handle(-1) is False
        assert doctor_checks._is_valid_win_handle(ctypes.c_void_p(-1).value) is False
        assert doctor_checks._is_valid_win_handle(0) is False
        assert doctor_checks._is_valid_win_handle(0x44) is True

        # TCP listener table size cap (> 64 MiB rejected safely)
        class _HugeSizeDll:
            def GetExtendedTcpTable(  # noqa: N802
                self, _buf: Any, sz_ptr: Any, *_a: Any
            ) -> int:
                ctypes.cast(sz_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = (
                    65 * 1024 * 1024
                )
                return doctor_checks._ERROR_INSUFFICIENT_BUFFER

        assert (
            _query_windows_tcp_listener_ports(
                doctor_checks._AF_INET, iphlpapi=_HugeSizeDll()
            )
            == set()
        )

        # list_audio_endpoints resilience on winmm OSError and WASAPI RuntimeError
        monkeypatch.setattr(
            doctor_checks,
            "enumerate_winmm_audio_devices",
            lambda: (_ for _ in ()).throw(OSError("winmm fail")),
        )
        monkeypatch.setattr(
            doctor_checks,
            "enumerate_wasapi_render_endpoints",
            lambda: (_ for _ in ()).throw(RuntimeError("wasapi com fail")),
        )
        assert probe.list_audio_endpoints() == []
        monkeypatch.undo()

        # _check_dualsense_hardware OSError resilience & audio_outputs counts ONLY outputs
        degraded = _check_dualsense_hardware(
            _StubProbe(hid_error=OSError(r"HID denied at C:\Users\Alice\dev"))
        )
        assert degraded.level == "warn"
        assert "Alice" not in degraded.summary

        no_dev = _check_dualsense_hardware(
            _StubProbe(
                hid_devices=[],
                audio_endpoints=[
                    AudioEndpointInfo(0, "Speakers", "output", 2, False),
                    AudioEndpointInfo(1, "Mic 1", "input", 1, False),
                    AudioEndpointInfo(2, "Mic 2", "input", 1, False),
                ],
            )
        )
        assert no_dev.details is not None and no_dev.details["audio_outputs"] == 1

        # Bluetooth INVALID_HANDLE_VALUE and CloseHandle guarantee when FindRadioClose fails
        if sys.platform == "win32":
            invalid_h = ctypes.c_void_p(-1).value
            closed_radio: list[int] = []
            closed_find: list[int] = []

            def _record_radio(h: Any) -> bool:
                closed_radio.append(int(h.value))
                return True

            def _record_find(h: Any) -> bool:
                closed_find.append(int(h))
                return True

            def _find_invalid(_p: Any, rptr: Any) -> Any:
                ctypes.cast(rptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = invalid_h
                return invalid_h

            k32 = types.SimpleNamespace(CloseHandle=_record_radio)
            bth_inv = types.SimpleNamespace(
                BluetoothFindFirstRadio=_find_invalid,
                BluetoothFindRadioClose=_record_find,
            )
            monkeypatch.setattr(
                ctypes, "WinDLL", lambda n, **_kw: bth_inv if n == "BluetoothAPIs" else k32
            )
            assert probe.has_active_bluetooth_radio() is False
            assert closed_find == [] and closed_radio == []

            def _find_ok(_p: Any, rptr: Any) -> int:
                ctypes.cast(rptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x55
                return 0x44

            bth_err_close = types.SimpleNamespace(
                BluetoothFindFirstRadio=_find_ok,
                BluetoothFindRadioClose=lambda _h: (_ for _ in ()).throw(OSError("close fail")),
            )
            monkeypatch.setattr(
                ctypes, "WinDLL", lambda n, **_kw: bth_err_close if n == "BluetoothAPIs" else k32
            )
            assert probe.has_active_bluetooth_radio() is True
            assert closed_radio == [0x55]


# ---------------------------------------------------------------------------
# F8 [P2] paths.py Hardening
# ---------------------------------------------------------------------------


class TestF8PathsHardeningOracle:
    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_meipass_whitespace_bytes_and_nul_return_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        for bad_mei in ("   ", "", "C:\\bad\x00mei"):
            monkeypatch.setattr(sys, "_MEIPASS", bad_mei, raising=False)
            assert paths._meipass_path() is None

        class _BytesPathLike:
            def __fspath__(self) -> bytes:
                return b"C:\\mei"

        monkeypatch.setattr(sys, "_MEIPASS", _BytesPathLike(), raising=False)
        assert paths._meipass_path() is None

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "bad_name",
        [
            "CON",
            "con.json",
            "PRN",
            "AUX.txt",
            "NUL",
            "COM1",
            "COM9.json",
            "LPT1",
            "LPT9.dat",
            "games_catalog.json:ads",
            "C:games_catalog.json",
            "trailing.",
            "trailing ",
            " leading.json",
            "\tleading.json",
            "\nfoo.json",
            "foo\t.json",
            "foo\x7f.json",
        ],
    )
    def test_data_file_rejects_ads_reserved_and_trailing_chars(self, bad_name: str) -> None:
        with pytest.raises(ValueError, match="Invalid bundled data filename"):
            paths.data_file(bad_name)

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    @pytest.mark.parametrize(
        "bad_dir",
        [
            "C:\\Windows",
            "C:\\Windows\\System32",
            "C:\\Program Files\\DualSense",
            "C:\\Program Files (x86)\\DualSense",
            "C:\\ProgramData\\DualSense",
            "C:\\",
            "/",
            "/etc",
            "/etc/dualsense",
            "/usr/local",
            "/bin",
            "/sbin",
            "/System/Library",
        ],
    )
    def test_user_data_dir_rejects_protected_roots(
        self, bad_dir: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(paths.ENV_DATA_DIR, bad_dir)
        with pytest.raises(ValueError):
            paths.user_data_dir(create=False)

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_user_data_dir_rejects_nul_regular_file_symlink_reparse_and_survives_missing_home(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for illegal in (
            "C:\\bad\x00dir",
            "   ",
            "C:\\bad|dir",
            "C:\\bad<dir",
            "C:\\bad>dir",
            "C:\\bad?dir",
            "C:\\bad*dir",
            'C:\\bad"dir',
            "C:\\bad\ndir",
            "C:\\foo:ads",
            "foo:ads",
        ):
            with pytest.raises(ValueError):
                paths._validate_user_data_target(illegal)

        # R2-A4: expanduser RuntimeError wrapped cleanly as ValueError
        monkeypatch.setenv(paths.ENV_DATA_DIR, "~/ds5")
        monkeypatch.setattr(
            pathlib.Path,
            "expanduser",
            lambda _self: (_ for _ in ()).throw(RuntimeError("no home")),
        )
        with pytest.raises(ValueError, match="Could not expand"):
            paths.user_data_dir(create=False)
        monkeypatch.undo()

        regular_file = tmp_path / "not_a_dir.txt"
        regular_file.write_text("x", encoding="utf-8")
        monkeypatch.setenv(paths.ENV_DATA_DIR, str(regular_file))
        with pytest.raises(ValueError, match="regular file"):
            paths.user_data_dir(create=False)

        # R2-A4: OneDrive cloud reparse tag (0x9000001A) allowed; symlink/mount-point tags blocked
        fake_reparse = tmp_path / "reparse_dir"
        fake_reparse.mkdir()
        monkeypatch.setattr(
            os,
            "lstat",
            lambda _p: types.SimpleNamespace(st_file_attributes=0x0400, st_reparse_tag=0x9000001A),
        )
        assert paths._is_symlink_or_reparse_point(fake_reparse) is False
        monkeypatch.setattr(
            os,
            "lstat",
            lambda _p: types.SimpleNamespace(st_file_attributes=0x0400, st_reparse_tag=0xA000000C),
        )
        assert paths._is_symlink_or_reparse_point(fake_reparse) is True
        monkeypatch.setattr(
            os,
            "lstat",
            lambda _p: types.SimpleNamespace(st_file_attributes=0x0400, st_reparse_tag=0xA0000003),
        )
        assert paths._is_symlink_or_reparse_point(fake_reparse) is True
        monkeypatch.undo()

        # Ancestor symlink/junction component rejected even when leaf does not exist
        ancestor_link = tmp_path / "evil_link"
        ancestor_link.mkdir()
        monkeypatch.setattr(
            paths,
            "_is_symlink_or_reparse_point",
            lambda p: p == ancestor_link,
        )
        monkeypatch.setenv(paths.ENV_DATA_DIR, str(ancestor_link / "nested" / "subdir"))
        with pytest.raises(ValueError, match="symlink or junction"):
            paths.user_data_dir(create=False)
        monkeypatch.undo()

        # Reparse detection: is_symlink, isjunction, and lstat fallback without st_reparse_tag
        monkeypatch.setattr(pathlib.Path, "is_symlink", lambda _self: True)
        assert paths._is_symlink_or_reparse_point(fake_reparse) is True
        monkeypatch.undo()
        if hasattr(os.path, "isjunction"):
            monkeypatch.setattr(os.path, "isjunction", lambda _p: True)
            assert paths._is_symlink_or_reparse_point(fake_reparse) is True
            monkeypatch.undo()
        monkeypatch.setattr(
            os,
            "lstat",
            lambda _p: types.SimpleNamespace(st_file_attributes=0x0400),
        )
        assert paths._is_symlink_or_reparse_point(fake_reparse) is True
        monkeypatch.undo()
        assert paths._is_symlink_or_reparse_point(tmp_path / "does_not_exist_dir") is False

        monkeypatch.delenv("PROGRAMW6432", raising=False)
        assert paths._is_protected_system_dir("/tmp/safe_dir", tmp_path / "safe_dir") is False
        monkeypatch.undo()

        monkeypatch.setenv(paths.ENV_DATA_DIR, str(fake_reparse))
        monkeypatch.setattr(paths, "_is_symlink_or_reparse_point", lambda _p: True)
        with pytest.raises(ValueError, match="symlink"):
            paths.user_data_dir(create=False)
        monkeypatch.undo()

        # Protected via dynamic SYSTEMROOT env match
        fake_sysroot = tmp_path / "CustomSysRoot"
        fake_sysroot.mkdir()
        monkeypatch.setenv("SYSTEMROOT", str(fake_sysroot))
        monkeypatch.setenv(paths.ENV_DATA_DIR, str(fake_sysroot / "sub"))
        with pytest.raises(ValueError, match="protected system directory"):
            paths.user_data_dir(create=False)
        monkeypatch.undo()

        # default_*_dir() do NOT implicitly create directory on disk
        uncreated = tmp_path / "never_mkdir"
        monkeypatch.setenv(paths.ENV_DATA_DIR, str(uncreated))
        assert paths.default_profiles_dir() == uncreated.resolve() / "profiles"
        assert paths.default_mods_staging_dir() == uncreated.resolve() / "downloads" / "mods"
        assert paths.default_mods_backup_dir() == uncreated.resolve() / "downloads" / "backups"
        assert paths.default_catalogs_dir() == uncreated.resolve() / "catalogs"
        assert not uncreated.exists()

        # Frozen mode survives unset LOCALAPPDATA + RuntimeError from Path.home()
        monkeypatch.delenv(paths.ENV_DATA_DIR, raising=False)
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.delenv("LOCALAPPDATA", raising=False)
        monkeypatch.setattr(
            pathlib.Path,
            "home",
            classmethod(lambda cls: (_ for _ in ()).throw(RuntimeError("no home"))),
        )
        fake_appdata = tmp_path / "RoamingAppData"
        monkeypatch.setenv("APPDATA", str(fake_appdata))
        expected_roam = (fake_appdata / paths.APP_DATA_DIR_NAME).resolve()
        assert paths.user_data_dir(create=False) == expected_roam

        monkeypatch.delenv("APPDATA", raising=False)
        resolved_tmp = paths.user_data_dir(create=False)
        assert resolved_tmp.parent == pathlib.Path(tempfile.gettempdir()).resolve()
        assert resolved_tmp.name.startswith(f"{paths.APP_DATA_DIR_NAME}_")


# ---------------------------------------------------------------------------
# F9, F10, F11, F12 [P1/P2] scripts/check_catalog_updates.py Hard Oracles
# ---------------------------------------------------------------------------


class TestF9ToF12CatalogUpdaterOracle:
    @pytest.mark.unit
    def test_monorepo_tags_never_cross_contaminate(self, tmp_path: pathlib.Path) -> None:
        mods_file = tmp_path / "mods_catalog.json"
        skyrim = _make_github_mod(
            id="pkg_skyrim",
            name="Skyrim Adapter",
            repo="osyka-yuri/InputNextAdapters",
            version="skyrim-se/v0.1.0",
            release_api_url=(
                "https://api.github.com/repos/osyka-yuri/InputNextAdapters"
                "/releases/tags/skyrim-se/v0.1.0"
            ),
            page_url=(
                "https://github.com/osyka-yuri/InputNextAdapters"
                "/releases/tag/skyrim-se/v0.1.0"
            ),
        )
        fallout = _make_github_mod(
            id="pkg_fallout",
            name="Fallout Adapter",
            repo="osyka-yuri/InputNextAdapters",
            version="fallout4/v0.1.0",
            release_api_url=(
                "https://api.github.com/repos/osyka-yuri/InputNextAdapters"
                "/releases/tags/fallout4/v0.1.0"
            ),
            page_url=(
                "https://github.com/osyka-yuri/InputNextAdapters"
                "/releases/tag/fallout4/v0.1.0"
            ),
        )
        flat = _make_github_mod(
            id="flat_mod",
            name="Flat Mod",
            repo="owner/flat",
            version="v1.0.0",
            release_api_url="https://api.github.com/repos/owner/flat/releases/tags/v1.0.0",
            page_url="https://github.com/owner/flat/releases/tag/v1.0.0",
        )
        mods_file.write_text(json.dumps([skyrim, fallout, flat]), encoding="utf-8")

        def _fake_fetch(url: str) -> dict[str, Any] | None:
            if "InputNextAdapters" in url:
                return {
                    "tag_name": "fallout4/v0.2.0",
                    "html_url": (
                        "https://github.com/osyka-yuri/InputNextAdapters"
                        "/releases/tag/fallout4/v0.2.0"
                    ),
                    "assets": [{"name": "fallout4-mod.zip"}],
                }
            return {
                "tag_name": "pkg-a/v2.0.0",
                "html_url": "https://github.com/owner/flat/releases/tag/pkg-a/v2.0.0",
                "assets": [{"name": "pkg-a.zip"}],
            }

        changes = check_catalog_updates.check_mods_updates(
            mods_file, fetcher=_fake_fetch, write=True
        )
        assert [c.mod_id for c in changes] == ["pkg_fallout"]
        persisted = json.loads(mods_file.read_text(encoding="utf-8"))
        assert persisted[0]["version"] == "skyrim-se/v0.1.0"
        assert persisted[1]["version"] == "fallout4/v0.2.0"
        assert persisted[2]["version"] == "v1.0.0"

    @pytest.mark.unit
    def test_primary_asset_ranking_and_sha256_cleared_warning(self, tmp_path: pathlib.Path) -> None:
        sha_sym = "1" * 64
        sha_x86 = "2" * 64
        sha_x64 = "3" * 64
        sha_cn = "4" * 64
        sha_sum = "5" * 64
        release = {
            "assets": [
                {"name": "SHA256SUMS", "digest": f"sha256:{sha_sum}"},
                {"name": "mod-symbols.zip", "digest": f"sha256:{sha_sym}"},
                {"name": "mod-x86.zip", "digest": f"sha256:{sha_x86}"},
                {"name": "mod-x64-cn.zip", "digest": f"sha256:{sha_cn}"},
                {"name": "mod-x64.zip", "digest": f"sha256:{sha_x64}"},
            ]
        }
        assert check_catalog_updates._extract_asset_sha256(release, "zip") == sha_x64

        # Existing pinned_sha256 cleared -> tracked & warned in PR summary
        mods_file = tmp_path / "mods_catalog.json"
        mods_file.write_text(
            json.dumps([_make_github_mod(pinned_sha256="a" * 64)]), encoding="utf-8"
        )
        changes = check_catalog_updates.check_mods_updates(
            mods_file,
            fetcher=lambda _u: {
                "tag_name": "v2.0.0",
                "html_url": "https://github.com/owner/sample-mod/releases/tag/v2.0.0",
                "assets": [{"name": "mod-x64.zip"}],
            },
            write=False,
        )
        assert len(changes) == 1 and changes[0].sha256_cleared is True
        summary = check_catalog_updates.format_pr_summary(changes)
        assert "CLEARED" in summary and "WARNING" in summary

    @pytest.mark.unit
    def test_rejects_phishing_html_url_and_tag_markdown_injection(
        self, tmp_path: pathlib.Path
    ) -> None:
        mods_file = tmp_path / "mods_catalog.json"
        mods_file.write_text(json.dumps([_make_github_mod()]), encoding="utf-8")

        bad_payloads: list[dict[str, Any]] = [
            {
                "tag_name": "v2.0.0",
                "html_url": "https://evil.example/owner/sample-mod/releases/tag/v2.0.0",
            },
            {
                "tag_name": "v2.0.0",
                "html_url": "https://github.com/other/repo/releases/tag/v2.0.0",
            },
            {
                "tag_name": "v2.0.0",
                "html_url": "https://user:pass@github.com/owner/sample-mod/releases/tag/v2.0.0",
            },
            {
                "tag_name": "v2.0.0",
                "html_url": "https://github.com:8443/owner/sample-mod/releases/tag/v2.0.0",
            },
            {
                "tag_name": "v2.0.0",
                "html_url": "https://github.com/owner/sample-mod/releases/tag/v2.0.0?x=1",
            },
            {
                "tag_name": "v2.0.0",
                "html_url": "https://github.com/owner/sample-mod/releases/tag/v2.0.0;evil=1",
            },
            {"tag_name": None, "html_url": None},
            {"tag_name": 123, "html_url": None},
            {"tag_name": "v2.0.0", "html_url": 123},
            {"tag_name": "v2`|INJECT|[phish](https://evil.example)#"},
            {"tag_name": "../v2.0.0"},
            {"tag_name": "v2.0.0?foo=bar"},
            {"tag_name": "v2.0.0\n|evil|"},
            {"tag_name": "/v2.0.0"},
        ]
        for payload in bad_payloads:
            changes = check_catalog_updates.check_mods_updates(
                mods_file, fetcher=_const_fetcher(payload), write=False
            )
            assert changes == [], f"Poisoned release payload was accepted: {payload!r}"

        # R2-B5: 2-run idempotency for SemVer '+' build-metadata tag (v1.0+build1 -> v1.0%2Bbuild1)
        plus_payload: dict[str, Any] = {
            "tag_name": "v1.0+build1",
            "html_url": "https://github.com/owner/sample-mod/releases/tag/v1.0%2Bbuild1",
            "assets": [{"name": "mod.zip"}],
        }
        run1 = check_catalog_updates.check_mods_updates(
            mods_file, fetcher=_const_fetcher(plus_payload), write=True
        )
        assert len(run1) == 1 and run1[0].new_version == "v1.0+build1"
        run2 = check_catalog_updates.check_mods_updates(
            mods_file, fetcher=_const_fetcher(plus_payload), write=True
        )
        assert run2 == []

        # Markdown escaping prevents table/link breakout
        evil_change = check_catalog_updates.ModUpdateChange(
            mod_id="id`|x",
            name="Mod [evil](https://x) | `code`\nnext",
            old_version="v1|a",
            new_version="v2`b",
            new_page_url="https://github.com/owner/repo/releases/tag/v2(1)",
            new_sha256=None,
        )
        md = check_catalog_updates.format_pr_summary([evil_change])
        data_row = [ln for ln in md.splitlines() if ln.startswith("| **")][0]
        assert "\n" not in data_row
        assert "[evil](https://x)" not in data_row
        assert "%281%29" in data_row

    @pytest.mark.unit
    @pytest.mark.parametrize(
        "bad_api_url",
        [
            "http://api.github.com/repos/o/r/releases/latest",
            "https://api.github.com:8443/repos/o/r/releases/latest",
            "https://user:pass@api.github.com/repos/o/r/releases/latest",
            "https://api.github.com/repos/../user/releases/latest",
            "https://api.github.com/repos/./r/releases/latest",
            "https://api.github.com/repos/o/r/releases/latest?per_page=1",
            "https://api.github.com/repos/o/r/releases/latest#frag",
            "https://api.github.com/repos/o/r/releases/latest;evil=1",
            r"https://api.github.com/repos/o\r/releases/latest",
            "https://api.github.com/repos/o/r/releases/latest\nX: 1",
            "https://api.github.com/user",
        ],
    )
    def test_strict_github_api_url_guard_blocks_all_bypass_vectors(self, bad_api_url: str) -> None:
        with pytest.raises(ValueError):
            check_catalog_updates._default_github_fetch(bad_api_url)

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_http_403_fails_nonzero_without_token_leak_and_atomic_write_and_validation(
        self,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # 1. HTTP 403 raises GitHubApiError and never leaks GITHUB_TOKEN
        sample_gh_env_val = "ghp_syntheticOracleMarker987654321"
        monkeypatch.setenv("GITHUB_TOKEN", sample_gh_env_val)

        class _FakeResp:
            @allow_mock("WAIVER-090")
            def __init__(
                self, status: int, body: bytes = b"{}", content_length: int | None = None
            ) -> None:
                self.status = status
                self.content_length = content_length
                self.content = types.SimpleNamespace(read=AsyncMock(return_value=body))

            async def __aenter__(self) -> _FakeResp:
                return self

            async def __aexit__(self, *_a: object) -> None:
                return None

        url = "https://api.github.com/repos/owner/repo/releases/latest"
        sess_403 = types.SimpleNamespace(get=lambda *_a, **_kw: _FakeResp(403))
        with pytest.raises(check_catalog_updates.GitHubApiError):
            asyncio.run(
                check_catalog_updates._fetch_with_session(sess_403, url)  # type: ignore[arg-type]
            )
        err_403 = capsys.readouterr().err
        assert "HTTP 403" in err_403 and sample_gh_env_val not in err_403

        # Oversized & invalid UTF-8 return None cleanly
        sess_big = types.SimpleNamespace(
            get=lambda *_a, **_kw: _FakeResp(200, b"{}", content_length=600_000)
        )
        res_big = asyncio.run(
            check_catalog_updates._fetch_with_session(sess_big, url)  # type: ignore[arg-type]
        )
        assert res_big is None

        sess_bad = types.SimpleNamespace(
            get=lambda *_a, **_kw: _FakeResp(200, b"\xff\xfe\xfa")
        )
        res_bad = asyncio.run(
            check_catalog_updates._fetch_with_session(sess_bad, url)  # type: ignore[arg-type]
        )
        assert res_bad is None
        assert sample_gh_env_val not in capsys.readouterr().err

        # main() exits 1 on GitHubApiError
        with (
            patch.object(check_catalog_updates, "validate_all_bundled_catalogs"),
            patch.object(
                check_catalog_updates,
                "check_mods_updates",
                side_effect=check_catalog_updates.GitHubApiError("HTTP 403"),
            ),
        ):
            assert check_catalog_updates.main([]) == 1

        # 2. _atomic_write_text cleans up temp file on replace failure
        target = tmp_path / "out.json"
        with (
            patch("os.replace", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            check_catalog_updates._atomic_write_text(target, "hello")
        assert list(tmp_path.glob("*.tmp")) == []

        # 3. validate_all_bundled_catalogs rejects empty/duplicate/missing connection_plans
        bad_dir = tmp_path / "bad_data"
        bad_dir.mkdir()
        (bad_dir / "games_catalog.json").write_text("[]", encoding="utf-8")
        (bad_dir / "mods_catalog.json").write_text("[]", encoding="utf-8")
        (bad_dir / "buyers_guide.json").write_text('{"revisions": [{}]}', encoding="utf-8")
        with pytest.raises(ValueError, match="non-empty"):
            check_catalog_updates.validate_all_bundled_catalogs(bad_dir)


# ---------------------------------------------------------------------------
# F13 [P1/P2] scripts/build_exe.py Deadlock, Containment, Flags & Lazy aiohttp
# ---------------------------------------------------------------------------


class TestF13BuildExeHardeningOracle:
    @pytest.mark.integration
    def test_wait_for_server_url_never_hangs_on_timeout_and_drains_64k_stderr(self) -> None:
        # 1. Silent sleeper process MUST time out quickly (no proc.stderr.read() deadlock!)
        sleeper = build_exe._spawn_server_process(
            [sys.executable, "-c", "import time; time.sleep(60)"], dict(os.environ)
        )
        t0 = time.monotonic()
        try:
            with pytest.raises(AssertionError, match="did not report a bound URL"):
                build_exe._wait_for_server_url(sleeper, timeout_s=0.5)
            assert time.monotonic() - t0 < 2.5
        finally:
            build_exe._terminate_process(sleeper)
        assert sleeper.stdout is not None and sleeper.stdout.closed
        assert sleeper.stderr is not None and sleeper.stderr.closed

        # 2. Child emitting 64 KiB on stderr BEFORE printing URL on stdout MUST NOT deadlock
        noisy_code = (
            "import sys, time\n"
            "sys.stderr.write(('E' * 255 + '\\n') * 260)\n"
            "sys.stderr.flush()\n"
            "print('Workbench running at http://127.0.0.1:18765 (Mock)', flush=True)\n"
            "time.sleep(10)\n"
        )
        noisy = build_exe._spawn_server_process(
            [sys.executable, "-c", noisy_code], dict(os.environ)
        )
        try:
            url, _lines = build_exe._wait_for_server_url(noisy, timeout_s=5.0)
            assert url == "http://127.0.0.1:18765"
        finally:
            build_exe._terminate_process(noisy)

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_containment_flags_env_scrubbing_and_lazy_aiohttp(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Mutually exclusive --skip-smoke and --smoke-only rejected with exit code 2
        with pytest.raises(SystemExit) as exc_me:
            build_exe.build_arg_parser().parse_args(["--skip-smoke", "--smoke-only"])
        assert exc_me.value.code == 2

        # _isolated_smoke_env sets DUALSENSE_MOCK=1
        env = build_exe._isolated_smoke_env(tmp_path)
        assert env["DUALSENSE_MOCK"] == "1"
        assert env["DUALSENSE_NO_BROWSER"] == "1"
        assert env["DUALSENSE_NO_PAUSE"] == "1"

        # Path containment rejects outside-repo .exe and non-.exe
        outside_exe = tmp_path / "Evil.exe"
        outside_exe.write_bytes(b"MZ")
        with pytest.raises(ValueError, match="escapes repository root"):
            build_exe.run_smoke_tests(outside_exe)
        with pytest.raises(ValueError, match=r"\.exe"):
            build_exe.run_smoke_tests(REPO_ROOT / "README.md")

        # _resolve_taskkill_path rejects relative SYSTEMROOT
        monkeypatch.setenv("SYSTEMROOT", "relative\\win")
        assert build_exe._resolve_taskkill_path() is None
        monkeypatch.undo()

        # _display_path & _scrub_excerpt hide local spaced/parenthesized paths, MAC, and serial
        assert build_exe._display_path(build_exe.DIST_ONEFILE) == "dist/DS5SenseLink.exe"
        scrubbed = build_exe._scrub_excerpt(
            r"Error in C:\Users\Alice Smith\Documents\secret.txt "
            r"(C:\Program Files (x86)\App\tool.exe) MAC=AA:BB:CC:DD:EE:FF serial=SN123456"
        )
        for leaked in ("Alice", "Smith", "secret.txt", "(x86)", "DD:EE:FF", "SN123456"):
            assert leaked not in scrubbed, f"{leaked!r} leaked in {scrubbed!r}"
        assert "(<path>)" in scrubbed

        # Lazy aiohttp: scripts/build_exe.py imports cleanly when aiohttp is blocked!
        lazy_probe = (
            "import sys\n"
            "class _BlockAio:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name.split('.')[0] == 'aiohttp':\n"
            "            raise ModuleNotFoundError('Blocked aiohttp', name='aiohttp')\n"
            "        return None\n"
            "sys.meta_path.insert(0, _BlockAio())\n"
            "import scripts.build_exe as be\n"
            "assert be.build_arg_parser() is not None\n"
        )
        res = subprocess.run(  # noqa: S603
            [sys.executable, "-c", lazy_probe],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        assert res.returncode == 0, res.stderr

        # main() handles KeyboardInterrupt -> 130, RuntimeError & aiohttp.ClientError -> 1 cleanly
        with patch.object(build_exe, "build_executable", side_effect=KeyboardInterrupt):
            assert build_exe.main(["--skip-smoke"]) == 130
        with patch.object(build_exe, "run_smoke_tests", side_effect=RuntimeError("boom")):
            assert build_exe.main(["--smoke-only"]) == 1
        with patch.object(
            build_exe, "run_smoke_tests", side_effect=aiohttp.ClientError("ws boom")
        ):
            assert build_exe.main(["--smoke-only"]) == 1


# ---------------------------------------------------------------------------
# F14 & F15 [P1/P2/P3] GitHub Workflows & Issue Templates Security Oracles
# ---------------------------------------------------------------------------


class TestF14F15GithubWorkflowsAndTemplatesOracle:
    @pytest.mark.unit
    def test_workflows_enforce_least_privilege_timeouts_no_expr_in_run_and_no_tmp(self) -> None:
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        upd_text = (REPO_ROOT / ".github" / "workflows" / "update-catalogs.yml").read_text(
            encoding="utf-8"
        )

        for name, text in (("ci.yml", ci_text), ("update-catalogs.yml", upd_text)):
            assert re.search(r"^permissions:\s*\{\}\s*$", text, re.MULTILINE), (
                f"{name} must set top-level permissions: {{}}"
            )
            assert "timeout-minutes:" in text, f"{name} missing timeout-minutes"
            assert "persist-credentials: false" in text, (
                f"{name} missing persist-credentials: false"
            )
            assert "persist-credentials: true" not in text, f"{name} must not persist credentials"
            assert "/tmp/" not in text, f"{name} must not hardcode /tmp/"

            # Extract every `run:` scalar (single-line or block) and verify zero `${{` inside!
            lines = text.splitlines()
            idx = 0
            while idx < len(lines):
                m_run = re.match(r"^(\s*)run:\s*(.*)$", lines[idx])
                if m_run:
                    indent = len(m_run.group(1))
                    rest = m_run.group(2).strip()
                    if rest in ("|", ">", "|-", ">-"):
                        idx += 1
                        while idx < len(lines):
                            cur = lines[idx]
                            if cur.strip() and (len(cur) - len(cur.lstrip())) <= indent:
                                break
                            assert "${{" not in cur, (
                                f"Unquoted expression injection in {name} run block: {cur!r}"
                            )
                            idx += 1
                        continue
                    assert "${{" not in rest, f"Expression in {name} run line: {lines[idx]!r}"
                idx += 1

        # Specific checks for ci.yml
        assert "cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}" in ci_text
        assert "python run.py --version" in ci_text
        assert "python run.py doctor --json" in ci_text
        assert "validate_all_bundled_catalogs" in ci_text

        # Specific checks for update-catalogs.yml
        assert "RUNNER_TEMP" in upd_text
        assert "UPDATE_COUNT: ${{ steps.check.outputs.update_count }}" in upd_text
        assert "set -euo pipefail" in upd_text
        assert "gh auth setup-git" in upd_text
        assert (
            "+refs/heads/chore/catalog-updates:refs/remotes/origin/chore/catalog-updates"
            in upd_text
        )
        assert "git ls-remote --heads origin refs/heads/chore/catalog-updates" in upd_text
        assert "gh pr list --head chore/catalog-updates --state open" in upd_text
        assert "gh pr view" not in upd_text
        assert "--force-with-lease=" in upd_text
        assert "validate_all_bundled_catalogs" in upd_text
        assert upd_text.count("--title") >= 2

    @pytest.mark.unit
    def test_issue_templates_updated_version_pii_guidance_and_rar_support(self) -> None:
        bug_md = (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.md").read_text(
            encoding="utf-8"
        )
        assert "v0.2.0-beta" not in bug_md
        assert "v0.8.2" in bug_md
        assert "DS5SenseLink.exe doctor --json" in bug_md
        lower_bug = bug_md.lower()
        for token in ("personal file paths", "usernames", "mac address", "serial", "api keys"):
            assert token in lower_bug, f"Missing PII redaction guidance token {token!r}"

        mod_md = (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "game_or_mod_request.md").read_text(
            encoding="utf-8"
        )
        assert ".rar" in mod_md

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_wave3_paths_non_ascii_ads_meipass_fail_closed_and_zero_pii_data_file(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import stat

        # Public aliases exported alongside _ names
        assert paths.is_symlink_or_reparse_point is paths._is_symlink_or_reparse_point
        assert paths.is_windows_reserved_filename is paths._is_windows_reserved_filename

        # Non-ASCII drive-letter ADS bypasses blocked
        for bad_non_ascii in ("\u03b1:secret_ads", "\u00e9:\\foo\\bar"):
            assert paths._has_invalid_windows_path_syntax(bad_non_ascii) is True
            with pytest.raises(ValueError):
                paths._validate_user_data_target(bad_non_ascii)

        # _meipass_path rejects ADS, illegal chars, '..', reserved names, control chars
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        for bad_mei in (
            r"C:\Temp\mei:ads",
            r"C:\Temp\bad<dir",
            r"C:\Temp\..\evil",
            r"C:\Temp\CON",
            "\nC:\\Temp\\mei",
        ):
            monkeypatch.setattr(sys, "_MEIPASS", bad_mei, raising=False)
            assert paths._meipass_path() is None
        monkeypatch.undo()

        # data_file raises Zero-PII ValueError without interpolating untrusted filename
        untrusted_filename = "../C:\\Users\\SecretAlice\\creds.json"
        with pytest.raises(ValueError) as exc_info:
            paths.data_file(untrusted_filename)
        assert str(exc_info.value) == "Invalid bundled data filename"
        assert "SecretAlice" not in str(exc_info.value)

        monkeypatch.setattr(paths, "_is_symlink_or_reparse_point", lambda _p: True)
        with pytest.raises(ValueError) as exc_sym:
            paths.data_file("games_catalog.json")
        assert str(exc_sym.value) == "Invalid bundled data filename"
        monkeypatch.undo()

        # Fail-closed _is_symlink_or_reparse_point across is_symlink/isjunction/lstat
        target = tmp_path / "probe_dir"
        target.mkdir()

        monkeypatch.setattr(
            pathlib.Path, "is_symlink", lambda _s: (_ for _ in ()).throw(FileNotFoundError())
        )
        assert paths._is_symlink_or_reparse_point(target) is False
        monkeypatch.setattr(
            pathlib.Path, "is_symlink", lambda _s: (_ for _ in ()).throw(PermissionError("denied"))
        )
        assert paths._is_symlink_or_reparse_point(target) is True
        monkeypatch.undo()

        if hasattr(os.path, "isjunction"):
            monkeypatch.setattr(
                os.path, "isjunction", lambda _p: (_ for _ in ()).throw(FileNotFoundError())
            )
            assert paths._is_symlink_or_reparse_point(target) is False
            monkeypatch.setattr(
                os.path, "isjunction", lambda _p: (_ for _ in ()).throw(PermissionError("denied"))
            )
            assert paths._is_symlink_or_reparse_point(target) is True
            monkeypatch.undo()

        monkeypatch.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(NotADirectoryError()))
        assert paths._is_symlink_or_reparse_point(target) is False
        monkeypatch.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("e")))
        assert paths._is_symlink_or_reparse_point(target) is True
        monkeypatch.setattr(
            os, "lstat", lambda _p: types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
        )
        assert paths._is_symlink_or_reparse_point(target) is True
        monkeypatch.setattr(
            os,
            "lstat",
            lambda _p: types.SimpleNamespace(
                st_mode=0, st_reparse_tag=0xA000001D, st_file_attributes=0x0400
            ),
        )
        assert paths._is_symlink_or_reparse_point(target) is True
        monkeypatch.setattr(
            os,
            "lstat",
            lambda _p: types.SimpleNamespace(
                st_mode=0, st_reparse_tag=0, st_file_attributes=0x0400
            ),
        )
        assert paths._is_symlink_or_reparse_point(target) is True

    @allow_mock("WAIVER-090")
    @pytest.mark.unit
    def test_wave3_scrub_nested_secrets_hwids_paths_and_ambiguous_identity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import getpass
        import socket

        # 1. Nested dict / list / tuple sensitive keys redacted before container recursion
        nested = {
            "api_key": {"raw": "sk-proj-secret123456"},
            "token": ["ghp_abcdef12345678"],
            "secret": None,
            "nested": {"password": {"val": "hunter2"}},
        }
        scrubbed = doctor_scrub.scrub_diag_value(nested)
        redacted_marker = "[REDACTED]"
        assert scrubbed["api_key"] == redacted_marker
        assert scrubbed["token"] == redacted_marker
        assert scrubbed["secret"] is None
        assert scrubbed["nested"]["password"] == redacted_marker

        # 2. Expanded KV secrets, Auth headers, known tokens, URL creds, HW IDs, paths
        cases = [
            (
                "Authorization: Basic dXNlcjpwYXNz Authorization: Token tok_99",
                ("dXNlcjpwYXNz", "tok_99"),
            ),
            (
                "ghp_1234abcd gho_1234abcd ghs_1234abcd ghu_1234abcd ghr_1234abcd "
                "github_pat_11AA_test sk-proj-abc123456",
                ("ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_", "sk-proj-"),
            ),
            (
                "https://alice:hunter2@github.com/org/repo",
                ("alice:hunter2", "hunter2"),
            ),
            (
                "password: secret123 passwd=p99 access_token=a1 refresh_token=r2 "
                "auth_token=t3 client_secret=c4 private_key=k5 api-key=k6 secret=s7&keep=ok",
                ("secret123", "p99", "a1", "r2", "t3", "c4", "k5", "k6", "s7"),
            ),
            (
                r"BTHENUM\DEV_112233445566\7&1234 BTHLE\DEV_aabbccddeeff\x",
                ("112233445566", "aabbccddeeff"),
            ),
            (
                r"{2}.USB\VID_054C&PID_0CE6&MI_00\7&1a2b3c4d&0&0000",
                ("1a2b3c4d",),
            ),
            (
                "{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}",
                ("11111111-2222",),
            ),
            (
                r"\/corp-nas\share\secret.txt /\corp-nas/share/secret2.txt",
                ("corp-nas", "secret.txt", "secret2.txt"),
            ),
            ("d:users/alice/secret.txt", ("alice", "secret.txt")),
            (r"'C:\Users\O'Connor\secret.txt'", ("Connor", "secret.txt")),
            (r"C:\Users\Smith,John\Docs\secret.txt", ("Smith", "John", "secret.txt")),
            (r"C:\Users\Alice in Wonderland", ("Alice", "Wonderland")),
        ]
        for raw, forbidden in cases:
            out = doctor_scrub.scrub_pii_text(raw)
            for tok in forbidden:
                assert tok not in out, f"{tok!r} leaked in {out!r} from {raw!r}"

        # Safe placeholders & non-path prose preserved
        assert doctor_scrub.scrub_pii_text("serial=n/a token=<redacted> secret=[REDACTED]") == (
            "serial=n/a token=<redacted> secret=[REDACTED]"
        )
        assert "&keep=ok" in doctor_scrub.scrub_pii_text("secret=s7&keep=ok")
        assert doctor_scrub.scrub_pii_text(
            r"{2}.USB\VID_054C&PID_0CE6&MI_00\7&1a2b3c4d&0&0000"
        ) == r"USB\VID_054C&PID_0CE6&MI_00\<redacted>"
        assert (
            doctor_scrub.scrub_pii_text("https://alice:hunter2@github.com/org/repo")
            == "https://<redacted>@github.com/org/repo"
        )
        assert (
            doctor_scrub.scrub_pii_text(r"Error at C:\Users\Alice in logs")
            == "Error at <path> in logs"
        )
        assert (
            doctor_scrub.scrub_pii_text(r"See C:\Users\Alice and C:\Users\Bob")
            == "See <path> and <path>"
        )

        # 3. Local identity parity: 3-char 'Tom' scrubbed; ambiguous 'Will' preserves lowercase
        monkeypatch.setenv("USERNAME", "Will")
        monkeypatch.setenv("USER", "Tom")
        monkeypatch.setenv("COMPUTERNAME", "WILL-PC")
        monkeypatch.setenv("HOSTNAME", "LABBOX")
        monkeypatch.setenv("USERDOMAIN", "CONTOSO")
        monkeypatch.setattr(getpass, "getuser", lambda: "Will")
        monkeypatch.setattr(socket, "gethostname", lambda: "WILL-PC")
        monkeypatch.setattr(
            pathlib.Path, "home", classmethod(lambda cls: pathlib.Path("/home/Will"))
        )
        assert (
            doctor_scrub.scrub_pii_text("This will fail on port 3241.")
            == "This will fail on port 3241."
        )
        assert doctor_scrub.scrub_pii_text("Will's DualSense") == "<user>'s DualSense"
        assert doctor_scrub.scrub_pii_text("Host WILL-PC and LABBOX") == "Host <host> and <host>"
        assert doctor_scrub.scrub_pii_text("Owner Tom connected") == "Owner <user> connected"
        # Non-lowercase WILL outside hostname also scrubbed
        monkeypatch.setenv("COMPUTERNAME", "OTHERBOX")
        monkeypatch.setattr(socket, "gethostname", lambda: "OTHERBOX")
        assert doctor_scrub.scrub_pii_text("WILL-PC") == "<user>-PC"
