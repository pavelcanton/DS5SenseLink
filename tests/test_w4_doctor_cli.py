"""Wave 4.2A Disjoint Parallel TDD Suite for lane42e_doctor_cli.

Covers all 9 Spec IDs:
- BUG-008: run_autostart_cli() port validation & mutation error checks
- BUG-049: Steam VDF multi-line quoted strings & _MAX_VDF_DEPTH overflow tracking
- SEC-010: Doctor Zero-PII scrubber gaps (JSON MACs, compound keys, BT PNP, URLs, Mapping/mv)
- SEC-009: build_doctor_export_bundle() cycle/depth/raw-key/set/Markdown injection guards
- SEC-011: Steam registry/VDF pre-syscall UNC/junction guards & run_diagnostics(catalog_games)
- BUG-050: Doctor net/INF/UDP-IPv6/ConflictProbe-NaN/service-exe/actions error handling
- BUG-010: SingleInstanceMutex ERROR_ACCESS_DENIED, handoff backoff retry, tray abort cleanup
- HW-005:  Hard-block TCP port 3240 in _cli_runtime HTTP probe & single-instance handoff
- HW-007:  Block ancestor NTFS junctions & verify open fd in doctor/checks.py INF reader
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import ctypes
import http.client
import http.server
import inspect
import json
import os
import pathlib
import socket
import sys
import threading
import time
import types
from collections.abc import Callable
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge import _cli_runtime, cli
from dualsense_bridge.audio.endpoint_volume import DualSenseEndpointVolumeInfo
from dualsense_bridge.audio.wasapi_com import AudioEndpointRoutingInfo, AudioRoutingSnapshot
from dualsense_bridge.core._runtime import _easy_preset as easy_preset_mod
from dualsense_bridge.core.win32_tray import (
    NullTrayBackend,
    TrayCallbacks,
    TrayState,
    WindowsTrayController,
)
from dualsense_bridge.doctor import _scrub, _win32_net, actions, checks, conflicts, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport, ServiceRecord
from dualsense_bridge.transport._win32_enum import DongleProbeStatus


def _create_ntfs_junction(link_path: pathlib.Path, target_path: pathlib.Path) -> None:
    import _winapi

    _winapi.CreateJunction(str(target_path), str(link_path))
    isjunction = getattr(os.path, "isjunction", None)
    assert callable(isjunction) and isjunction(link_path)


class _CustomSecretBox:
    def __init__(self, secret: str) -> None:
        self._secret = secret

    def __str__(self) -> str:
        return self._secret

    def __repr__(self) -> str:
        return f"_CustomSecretBox({self._secret!r})"


# =============================================================================
# BUG-008: run_autostart_cli() port validation & HKCU mutation verification
# =============================================================================


@allow_mock("WAIVER-099")
@pytest.mark.unit
def test_bug_008_autostart_cli_port_validation_and_mutation_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        easy_preset_mod,
        "get_autostart_audit",
        lambda: {
            "enabled": False,
            "disabled_in_task_manager": False,
            "stale_path": False,
            "port": None,
        },
    )

    # (1) Invalid/reserved ports rejected with exit code 2 across all actions including status
    for bad_str in ("-1", "0", "3240", "70000"):
        rc = cli.main(["autostart", "status", "--port", bad_str, "--json"])
        assert rc == 2, f"Expected rc==2 for autostart status --port {bad_str}, got {rc}"
        err_text = capsys.readouterr().err
        assert "ERROR:" in err_text

    bad_bool_port: Any = True
    assert _cli_runtime.run_autostart_cli("status", port=bad_bool_port) == 2
    assert "ERROR:" in capsys.readouterr().err

    # Valid status on default port 8765 continues returning 0 with valid JSON & text
    assert cli.main(["autostart", "status", "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["enabled"] is False
    assert cli.main(["autostart", "status"]) == 0
    assert "Autostart: OFF" in capsys.readouterr().out

    # (2a) 'on' returning False (e.g. PermissionError swallowed) -> exit 1 + stderr ERROR
    monkeypatch.setattr(easy_preset_mod, "set_autostart_enabled", lambda _en, port=8765: False)
    rc_on_fail = _cli_runtime.run_autostart_cli("on", port=8765, as_json=True)
    assert rc_on_fail == 1
    captured = capsys.readouterr()
    assert "ERROR:" in captured.err
    assert captured.out == ""

    # (2b) 'on' raising PermissionError with local path -> exit 1 + scrubbed stderr ERROR
    def _raise_perm(_en: bool, port: int = 8765) -> bool:
        del port
        raise PermissionError(r"Access denied at C:\Users\Alice\hkcu.dat")

    monkeypatch.setattr(easy_preset_mod, "set_autostart_enabled", _raise_perm)
    assert _cli_runtime.run_autostart_cli("on", port=8765) == 1
    perm_err = capsys.readouterr().err
    assert "ERROR:" in perm_err and "Alice" not in perm_err

    # (2c) 'off' when DeleteValue fails and audit still says enabled=True -> exit 1 + stderr ERROR
    monkeypatch.setattr(easy_preset_mod, "set_autostart_enabled", lambda _en, port=8765: False)
    monkeypatch.setattr(
        easy_preset_mod,
        "get_autostart_audit",
        lambda: {
            "enabled": True,
            "disabled_in_task_manager": False,
            "stale_path": False,
            "port": 8765,
        },
    )
    assert _cli_runtime.run_autostart_cli("off", port=8765) == 1
    assert "ERROR:" in capsys.readouterr().err

    # (2d) Non-Windows 'on'/'off' -> exit 1 + stderr ERROR, while 'status' -> exit 0
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        easy_preset_mod,
        "get_autostart_audit",
        lambda: {
            "enabled": False,
            "disabled_in_task_manager": False,
            "stale_path": False,
            "port": None,
        },
    )
    assert _cli_runtime.run_autostart_cli("on", port=8765) == 1
    assert "ERROR:" in capsys.readouterr().err
    assert _cli_runtime.run_autostart_cli("off", port=8765) == 1
    assert "ERROR:" in capsys.readouterr().err
    assert _cli_runtime.run_autostart_cli("status", port=8765, as_json=True) == 0


# =============================================================================
# BUG-049: Steam VDF multi-line quoted values & >32 depth overflow tracking
# =============================================================================


@pytest.mark.unit
def test_bug_049_steam_vdf_multiline_quotes_and_depth_overflow(tmp_path: pathlib.Path) -> None:
    cfg_multiline = (
        '"InstallConfigStore"\r\n'
        "{\r\n"
        '  "Software"\r\n'
        "  {\r\n"
        '    "Broadcast" "first line\r\nsecond line"\r\n'
        '    "Notes" "line1\n{\\"nested\\": \\"val\\"}\nline3"\r\n'
        '    "SteamController_PSSupport" "2"\r\n'
        "  }\r\n"
        "}\r\n"
    )
    assert conflicts._parse_steam_config_vdf(cfg_multiline) == "2"

    lc_multiline = (
        '"UserLocalConfigStore"\n'
        "{\n"
        '  "Broadcast" "line one\nclosing on next line"\n'
        '  "Notes" "has escaped \\"quote\\"\nand two words"\n'
        '  "apps"\n'
        "  {\n"
        '    "1817070"\n'
        "    {\n"
        '      "UseSteamControllerConfig" "2"\n'
        "    }\n"
        "  }\n"
        "}\n"
    )
    assert conflicts._parse_steam_localconfig_vdf(lc_multiline, frozenset({1817070})) == {
        1817070: "2"
    }

    # Deep >32 nested sibling block must not underflow stack for subsequent target app
    depth = 36
    deep_open = "".join(f'"lvl{i}" {{\n' for i in range(depth))
    deep_close = "}\n" * depth
    lc_deep = (
        '"UserLocalConfigStore"\n'
        "{\n"
        '  "apps"\n'
        "  {\n"
        '    "999"\n'
        "    {\n"
        f"{deep_open}"
        '      "UseSteamControllerConfig" "2"\n'
        f"{deep_close}"
        "    }\n"
        '    "1817070"\n'
        "    {\n"
        '      "UseSteamControllerConfig" "2"\n'
        "    }\n"
        "  }\n"
        "}\n"
    )
    assert conflicts._parse_steam_localconfig_vdf(lc_deep, frozenset({1817070})) == {1817070: "2"}

    cfg_deep = (
        '"InstallConfigStore"\n'
        "{\n"
        '  "Deep"\n'
        "  {\n"
        f"{deep_open}"
        '    "k" "v"\n'
        f"{deep_close}"
        "  }\n"
        '  "SteamController_PSSupport" "2"\n'
        "}\n"
    )
    assert conflicts._parse_steam_config_vdf(cfg_deep) == "2"

    # End-to-end audit_steam_input_conflicts on real local temp Steam folder
    steam_dir = tmp_path / "Steam"
    (steam_dir / "config").mkdir(parents=True)
    (steam_dir / "userdata" / "123456" / "config").mkdir(parents=True)
    (steam_dir / "config" / "config.vdf").write_text(cfg_multiline, encoding="utf-8")
    (steam_dir / "userdata" / "123456" / "config" / "localconfig.vdf").write_text(
        lc_deep, encoding="utf-8"
    )
    item = conflicts.audit_steam_input_conflicts(
        steam_dir,
        catalog_games=[
            {
                "id": "spiderman",
                "title": "Spider-Man",
                "steam_app_id": 1817070,
                "native_dualsense_usb": True,
            }
        ],
    )
    assert item.level == "warn"
    assert item.details is not None
    assert item.details["global_ps_support"] == "enabled_all"
    conflict_rows = item.details["conflicts"]
    assert isinstance(conflict_rows, list)
    assert any(r["steam_app_id"] == 1817070 for r in conflict_rows)

    # Negative criteria: malformed/unterminated quote terminates cleanly at EOF
    malformed = '"InstallConfigStore" { "Broken" "unterminated\nline2\nstill open'
    assert conflicts._parse_steam_config_vdf(malformed) is None


# =============================================================================
# SEC-010: Doctor Zero-PII scrubber comprehensive redaction
# =============================================================================


@pytest.mark.unit
def test_sec_010_doctor_zero_pii_scrubber_comprehensive() -> None:
    leaks_and_inputs: list[tuple[str, tuple[str, ...]]] = [
        ('{"mac": "AABBCCDDEEFF"}', ("AABBCCDDEEFF",)),
        ('{"mac_address": "112233445566"}', ("112233445566",)),
        ('{"bt_mac": "FFEEDDCCBBAA"}', ("FFEEDDCCBBAA",)),
        ('{"device_mac": "001122334455"}', ("001122334455",)),
        ("csrf_token=LiveCsrfToken998877", ("LiveCsrfToken998877",)),
        ('{"csrf_token": "LiveCsrfToken998877"}', ("LiveCsrfToken998877",)),
        ("serial_number=SN999888777", ("SN999888777",)),
        ('{"device_serial": "DEVSER776655"}', ("DEVSER776655",)),
        ("secret_token=topsecret999", ("topsecret999",)),
        ("db_password=hunter2_secret", ("hunter2_secret",)),
        ("my_apikey=SUPER_SECRET_KEY_1234", ("SUPER_SECRET_KEY_1234",)),
        ("github_token=rawtoken_abcdef1234", ("rawtoken_abcdef1234",)),
        (
            'Authorization: Digest username="alice", realm="api", response="deadbeef9988"',
            ("alice", "deadbeef9988"),
        ),
        ("Authorization: ApiKey custom_api_secret_123", ("custom_api_secret_123",)),
        (
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIA99887766/20261204",
            ("AKIA99887766",),
        ),
        (
            r"HID\{00001124-0000-1000-8000-00805f9b34fb}_VID&0002054C_PID&0CE6\9&AABBCCDDEEFF&0&0000",
            ("AABBCCDDEEFF", "00001124"),
        ),
        (r"BTH\MS_BTHBRB\7&12345678&0&1", ("MS_BTHBRB", "12345678")),
        (r"BTHHFENUM\BthHFPAudio\8&AABBCCDDEEFF&0&97", ("BthHFPAudio", "AABBCCDDEEFF")),
        ("https://my_pat_token_999@github.com/org/repo", ("my_pat_token_999",)),
        ("https://alice:p@ssword123@example.com/api", ("alice", "ssword123")),
        ('{"password": "abc\\"TAIL_LEAK_999"}', ("abc", "TAIL_LEAK_999")),
        ('{"csrf_token": "tok\\"TAIL_CSRF_888"}', ("TAIL_CSRF_888",)),
    ]
    for raw, forbidden in leaks_and_inputs:
        cleaned = _scrub.scrub_pii_text(raw)
        for tok in forbidden:
            assert tok not in cleaned, f"{tok!r} leaked in {cleaned!r} from {raw!r}"

    # MappingProxyType, UserDict, memoryview, cookie & credential keys
    payload = {
        "proxy": types.MappingProxyType(
            {
                "token": "PROXY_SECRET_XYZ",
                "path": r"C:\Users\Alice\secret.txt",
                "mac_address": "AA:BB:CC:DD:EE:FF",
            }
        ),
        "userdict": collections.UserDict({"password": "UD_SECRET_42"}),
        "buf": memoryview(b"C:\\Users\\Alice\\csrf_token=MEMVIEW_SECRET_9"),
        "cookie": "sid=LEAKED_COOKIE_VAL",
        "credential": "LEAKED_CRED_VAL",
    }
    scrubbed = _scrub.scrub_diag_value(payload)
    dumped = json.dumps(scrubbed, allow_nan=False)
    for leak in (
        "PROXY_SECRET_XYZ",
        "Alice",
        "DD:EE:FF",
        "UD_SECRET_42",
        "MEMVIEW_SECRET_9",
        "LEAKED_COOKIE_VAL",
        "LEAKED_CRED_VAL",
    ):
        assert leak not in dumped, f"{leak!r} leaked in {dumped!r}"
    assert scrubbed["cookie"] == "[REDACTED]"
    assert scrubbed["credential"] == "[REDACTED]"

    # Negative criteria: benign diagnostic strings remain uncorrupted
    benign = "DualSense Bridge v0.6.4 VID_054C&PID_0CE6 error=0x80070005 serial=n/a http://127.0.0.1:8765"
    assert _scrub.scrub_pii_text(benign) == benign


# =============================================================================
# SEC-009: build_doctor_export_bundle() cycles, depth, raw-keys, sets, MD inj
# =============================================================================


@pytest.mark.unit
def test_sec_009_report_export_cycles_depth_raw_keys_sets_and_md_injection() -> None:
    report = DiagnosticReport(
        os_build=26100,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="OK_CHK", title="OK", level="ok", summary="Clean"),),
    )

    # Cyclic dict + cyclic list
    cyclic_dict: dict[str, object] = {"safe": "ok"}
    cyclic_dict["self"] = cyclic_dict
    cyclic_list: list[object] = []
    cyclic_list.append(cyclic_list)

    # 1200-deep nested mapping
    deep_root: dict[str, object] = {}
    cur = deep_root
    for _ in range(1200):
        nxt: dict[str, object] = {}
        cur["child"] = nxt
        cur = nxt

    meta: dict[str, object] = {
        "cyclic_dict": cyclic_dict,
        "cyclic_list": cyclic_list,
        "deep": deep_root,
        r"C:\Users\Alice\api_key": "RAW_OPAQUE_SECRET_999",
        r"%LOCALAPPDATA%\secret": "RAW_LOCAL_SECRET_888",
        "frozen_secrets": frozenset([_CustomSecretBox("FROZEN_SECRET_4242")]),
        "set_secrets": {_CustomSecretBox("SET_SECRET_7777")},
        "safe\n### Injected Heading": "val`break`|col",
        "nan_val": float("nan"),
        "inf_val": float("inf"),
    }
    bundle = report_export.build_doctor_export_bundle(
        report, app_version="0.6.4", os_build=26100, device_meta=meta
    )
    js_text = json.dumps(bundle["json"], allow_nan=False)
    md_text = str(bundle["markdown"])

    for leak in (
        "RAW_OPAQUE_SECRET_999",
        "RAW_LOCAL_SECRET_888",
        "FROZEN_SECRET_4242",
        "SET_SECRET_7777",
        "Alice",
    ):
        assert leak not in js_text, f"{leak!r} leaked in export JSON"
        assert leak not in md_text, f"{leak!r} leaked in export Markdown"

    assert "\n### Injected Heading" not in md_text
    assert "### Injected Heading" not in md_text


# =============================================================================
# SEC-011: Steam registry/VDF pre-syscall UNC/junction guards & catalog_games
# =============================================================================


@allow_mock("WAIVER-099")
@pytest.mark.unit
def test_sec_011_steam_registry_unc_junction_and_catalog_games_forwarding(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import winreg

    # (1a) UNC, NT device, and control-char paths rejected with ZERO exists()/lstat() syscalls
    unsafe_paths = (
        r"\\attacker.invalid\share\Steam",
        "//attacker.invalid/share/Steam",
        r"\??\C:\Steam",
        r"\\?\C:\Steam",
        "C:\\Steam\x00evil",
    )
    def _forbid_exists(_self: object) -> bool:
        raise AssertionError("Must not call exists() on unsafe path")

    def _forbid_lstat(_p: object) -> os.stat_result:
        raise AssertionError("Must not call lstat() on unsafe path")

    for unsafe_str in unsafe_paths:

        class _FakeRegKey:
            def __enter__(self) -> _FakeRegKey:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

        def _query_unsafe(_k: object, _v: object, val: str = unsafe_str) -> tuple[str, int]:
            return val, 1

        with monkeypatch.context() as mp:
            mp.setattr(sys, "platform", "win32")
            mp.setattr(winreg, "OpenKey", lambda *_a, **_kw: _FakeRegKey())
            mp.setattr(winreg, "QueryValueEx", _query_unsafe)
            mp.setattr(pathlib.Path, "exists", _forbid_exists)
            mp.setattr(os, "lstat", _forbid_lstat)
            assert conflicts._read_steam_registry_path() is None
            unsafe_path = pathlib.Path(unsafe_str)
            assert conflicts._safe_read_vdf_text(unsafe_path, ("config", "config.vdf")) is None
            res_item = conflicts.audit_steam_input_conflicts(unsafe_path)
            assert res_item.level == "warn"

    # (1b) HKCU real NTFS junction falls through to clean HKLM Steam dir
    outside = tmp_path / "outside_steam"
    outside.mkdir()
    hkcu_junc = tmp_path / "hkcu_steam_junc"
    _create_ntfs_junction(hkcu_junc, outside)
    hklm_clean = tmp_path / "hklm_steam_clean"
    hklm_clean.mkdir()

    reg_values: dict[tuple[int, str, str], str] = {
        (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"): str(hkcu_junc),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"): str(
            hklm_clean
        ),
    }

    class _MapKey:
        def __init__(self, hive: int, subkey: str) -> None:
            self.hive = hive
            self.subkey = subkey

        def __enter__(self) -> _MapKey:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    def _fake_open(hive: int, subkey: str) -> _MapKey:
        return _MapKey(hive, subkey)

    def _fake_query(key: _MapKey, val_name: str) -> tuple[str, int]:
        lookup = (key.hive, key.subkey, val_name)
        if lookup not in reg_values:
            raise FileNotFoundError(val_name)
        return reg_values[lookup], 1

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(winreg, "OpenKey", _fake_open)
    monkeypatch.setattr(winreg, "QueryValueEx", _fake_query)
    assert conflicts._read_steam_registry_path() == hklm_clean

    # Valid local HKCU Steam install still discovered cleanly
    hkcu_clean = tmp_path / "hkcu_steam_clean"
    hkcu_clean.mkdir()
    reg_values[(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath")] = str(hkcu_clean)
    assert conflicts._read_steam_registry_path() == hkcu_clean
    monkeypatch.undo()

    # (2) run_diagnostics() accepts and forwards catalog_games to run_conflict_checks()
    sig = inspect.signature(checks.run_diagnostics)
    assert "catalog_games" in sig.parameters

    steam_dir = tmp_path / "steam_custom_cat"
    (steam_dir / "config").mkdir(parents=True)
    (steam_dir / "userdata" / "42" / "config").mkdir(parents=True)
    (steam_dir / "config" / "config.vdf").write_text(
        '"InstallConfigStore" { "SteamController_PSSupport" "1" }\n', encoding="utf-8"
    )
    (steam_dir / "userdata" / "42" / "config" / "localconfig.vdf").write_text(
        '"UserLocalConfigStore" { "apps" { "9990123" { "UseSteamControllerConfig" "2" } } }\n',
        encoding="utf-8",
    )

    class _StubSysProbe:
        def get_os_build(self) -> int:
            return 26100

        def is_tcp_port_listening(self, _port: int) -> bool:
            return False

        def is_udp_port_available(self, _port: int) -> bool:
            return True

        def query_service(self, name: str) -> ServiceRecord:
            return ServiceRecord(name=name, installed=False)

        def has_active_bluetooth_radio(self) -> bool:
            return True

        def list_dualsense_hid(self) -> list[Any]:
            return []

        def list_audio_endpoints(self) -> list[Any]:
            return []

    class _StubConfProbe:
        def inspect_audio_routing(self) -> AudioRoutingSnapshot:
            return AudioRoutingSnapshot(probe_available=True)

        def list_running_process_names(self) -> frozenset[str]:
            return frozenset()

        def find_steam_root(self) -> pathlib.Path | None:
            return steam_dir

        def probe_ds5_dongle(self) -> DongleProbeStatus:
            return DongleProbeStatus(connection_kind="none")

        def inspect_dualsense_mic(self) -> tuple[DualSenseEndpointVolumeInfo, ...]:
            return ()

    run_diag_fn: Callable[..., DiagnosticReport] = checks.run_diagnostics
    report = run_diag_fn(
        probe=_StubSysProbe(),
        conflict_probe=_StubConfProbe(),
        catalog_games=[
            {
                "id": "synced_custom_game",
                "title": "Synced Custom Game",
                "steam_app_id": 9990123,
                "native_dualsense_usb": True,
            }
        ],
    )
    steam_item = next(i for i in report.items if i.code == "STEAM_INPUT_CONFLICT")
    assert steam_item.level == "warn"
    assert steam_item.details is not None
    rows = steam_item.details["conflicts"]
    assert isinstance(rows, list) and any(r["steam_app_id"] == 9990123 for r in rows)


# =============================================================================
# BUG-050: Doctor net, INF direct probe, IPv6 UDP, Protocol/NaN, exe, actions
# =============================================================================


@allow_mock("WAIVER-099")
@pytest.mark.unit
def test_bug_050_doctor_probes_net_inf_protocol_nan_exe_and_actions(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (1a) IPv4-only host: AF_INET empty / ERROR_NO_DATA (232) & AF_INET6 ERROR_NOT_SUPPORTED (50)
    def _make_ipv4_only_dll(v4_rc: int, v6_rc: int) -> Any:
        def _get_tcp_table(
            buf: Any, size_ptr: Any, _order: bool, family: int, _cls: int, _res: int
        ) -> int:
            rc = v4_rc if family == _win32_net._AF_INET else v6_rc
            if rc != 0:
                return rc
            if buf is None:
                ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 4
                return _win32_net._ERROR_INSUFFICIENT_BUFFER
            ctypes.memset(buf, 0, 4)
            ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 4
            return 0

        return types.SimpleNamespace(GetExtendedTcpTable=_get_tcp_table)

    probe = checks.WindowsSystemProbe()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(probe, "query_service", lambda n: ServiceRecord(name=n, installed=False))
    for v4_rc, v6_rc in ((0, 50), (0, 232), (232, 50)):
        monkeypatch.setattr(
            _win32_net, "_get_iphlpapi", lambda a=v4_rc, b=v6_rc: _make_ipv4_only_dll(a, b)
        )
        item, _rec = checks._check_port_3240_and_rudesktop(probe)
        assert item.level == "ok", f"False warn for v4={v4_rc}, v6={v6_rc}: {item}"
    monkeypatch.undo()

    # (1b) No unlocked shared _last_tcp_probe_failed race across concurrent threads
    race_probe = checks.WindowsSystemProbe()
    barrier = threading.Barrier(2)
    t1_failed: list[bool] = []
    orig_try = checks._try_query_windows_tcp_listener_ports

    def _per_thread_try(family: int, *, iphlpapi: Any = None) -> set[int] | None:
        del family, iphlpapi
        if threading.current_thread().name == "t1_fail":
            return None
        return set()

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(checks, "_try_query_windows_tcp_listener_ports", _per_thread_try)

    def _run_t1() -> None:
        race_probe.is_tcp_port_listening(3240)
        barrier.wait(timeout=2.0)
        # Wait for t2 to finish its succeeding probe before checking t1's flag
        barrier.wait(timeout=2.0)
        t1_failed.append(bool(race_probe._last_tcp_probe_failed))

    def _run_t2() -> None:
        barrier.wait(timeout=2.0)
        race_probe.is_tcp_port_listening(3240)
        barrier.wait(timeout=2.0)

    th1 = threading.Thread(target=_run_t1, name="t1_fail")
    th2 = threading.Thread(target=_run_t2, name="t2_ok")
    th1.start()
    th2.start()
    th1.join(timeout=3.0)
    th2.join(timeout=3.0)
    assert t1_failed == [True], "Thread 2 clobbered Thread 1's _last_tcp_probe_failed flag"
    monkeypatch.setattr(checks, "_try_query_windows_tcp_listener_ports", orig_try)
    monkeypatch.undo()

    # (1c) Reject non-int/bool ports cleanly & reject bool own_dsx_port=True
    bad_str_port: Any = "3240"
    assert probe.is_tcp_port_listening(bad_str_port) is False
    assert probe.is_udp_port_available(bad_str_port) is False
    bad_own: Any = True

    class _FreeUdpProbe:
        def get_os_build(self) -> int:
            return 26100

        def is_tcp_port_listening(self, _p: int) -> bool:
            return False

        def is_udp_port_available(self, _p: int) -> bool:
            return False

        def query_service(self, name: str) -> ServiceRecord:
            return ServiceRecord(name=name, installed=False)

        def has_active_bluetooth_radio(self) -> bool:
            return True

        def list_dualsense_hid(self) -> list[Any]:
            return []

        def list_audio_endpoints(self) -> list[Any]:
            return []

    udp_item = checks._check_dsx_udp_port(_FreeUdpProbe(), udp_port=1, own_dsx_port=bad_own)
    assert udp_item.details is not None
    assert udp_item.details["owned_by_self"] is False
    assert udp_item.level == "warn"

    # (2) Direct sys_path.with_suffix(".inf") probed before 64-file glob cap
    crowded = tmp_path / "crowded_infs"
    crowded.mkdir()
    for idx in range(66):
        (crowded / f"a_{idx:03d}_other.inf").write_text(
            "[Version]\nDriverVer = 01/01/2020,1.0.0.0\n", encoding="utf-8"
        )
    (crowded / "zzz_usbip2_ude.inf").write_text(
        "[Version]\nDriverVer = 09/27/2026,0.9.8.1\n", encoding="utf-8"
    )
    assert checks._parse_driver_inf_version(str(crowded / "zzz_usbip2_ude.sys")) == (
        "09/27/2026",
        "0.9.8.1",
    )

    # (3) IPv6 ::1 bound UDP socket detected by WindowsSystemProbe.is_udp_port_available
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6_sock:
        v6_sock.bind(("::1", 0))
        v6_port = int(v6_sock.getsockname()[1])
        assert checks.WindowsSystemProbe().is_udp_port_available(v6_port) is False
    assert checks.WindowsSystemProbe().is_udp_port_available(v6_port) is True

    # (4) ConflictProbe declares probe_ds5_dongle & inspect_dualsense_mic; NaN volume_scalar safe
    assert hasattr(conflicts.ConflictProbe, "probe_ds5_dongle")
    assert hasattr(conflicts.ConflictProbe, "inspect_dualsense_mic")
    nan_ep = AudioEndpointRoutingInfo(
        label="DualSense",
        is_dualsense=True,
        channels=4,
        channel_mask=0x0033,
        muted=False,
        volume_scalar=float("nan"),
    )
    hap_item = conflicts.audit_dualsense_haptics_health(
        AudioRoutingSnapshot(probe_available=True, dualsense_render_endpoints=(nan_ep,))
    )
    json.dumps(hap_item.details, allow_nan=False)
    mic_item = conflicts.audit_dualsense_mic_zero_volume(
        (DualSenseEndpointVolumeInfo("DualSense Mic", "capture", float("nan"), False),)
    )
    json.dumps(mic_item.details, allow_nan=False)

    # (5) _extract_service_executable stops before CLI flags/URLs & keeps Program Files spaces
    assert (
        _scrub.extract_service_executable(
            r"C:\Program Files\App\service --url https://example.com"
        )
        == r"C:\Program Files\App\service"
    )
    assert (
        _scrub.extract_service_executable(
            r"C:\Windows\System32\svchost -k netsvcs -p C:\Users\AliceSmith\plugin.dll"
        )
        == r"C:\Windows\System32\svchost"
    )
    assert (
        _scrub.extract_service_executable(r"C:\Program Files\RuDesktop\usbipd --port 3240")
        == r"C:\Program Files\RuDesktop\usbipd"
    )
    assert (
        _scrub.extract_service_executable(r"C:\Program Files (x86)\RuDesktop\usbipd.exe server")
        == r"C:\Program Files (x86)\RuDesktop\usbipd.exe"
    )

    # (6) _run_volume_fix_action catches (OSError, RuntimeError) and scrubs PII
    def _boom_vol(*_a: object, **_kw: object) -> dict[str, object]:
        raise OSError(r"COM init failed at C:\Users\Alice\ole32.dll")

    monkeypatch.setattr(actions, "set_dualsense_endpoint_volume", _boom_vol)
    for act in ("fix_dualsense_mic_gain", "fix_dualsense_haptics_volume"):
        res = actions.execute_doctor_action(act)
        assert res["ok"] is False and res["changed"] is False and res["action"] == act
        assert "Alice" not in str(res["message_ru"])


# =============================================================================
# BUG-010: SingleInstanceMutex UAC mismatch, handoff retry & tray abort cleanup
# =============================================================================


@allow_mock("WAIVER-098")
@pytest.mark.unit
def test_bug_010_mutex_access_denied_handoff_retry_and_tray_abort_cleanup(
    tmp_path: pathlib.Path,
) -> None:
    # (1) CreateMutexW returning NULL/0 with ERROR_ACCESS_DENIED (5) -> already_running=True, False
    fake_k32 = types.SimpleNamespace(
        CreateMutexW=lambda _sa, _own, _nm: 0,
        CloseHandle=lambda _h: 1,
    )
    mutex_denied = _cli_runtime.SingleInstanceMutex(
        data_dir=tmp_path,
        _kernel32=fake_k32,
        _get_last_error=lambda: 5,
        _platform="win32",
    )
    assert mutex_denied.acquire() is False
    assert mutex_denied.already_running is True

    # (2) Cold-start handoff race: Instance A acquires mutex, binds HTTP + runtime.json after 250ms
    class _StateHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b'{"ok": true, "data": {"arbitration": {}}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return None

    mutex_a = _cli_runtime.SingleInstanceMutex(data_dir=tmp_path)
    assert mutex_a.acquire() is True
    server_holder: list[http.server.HTTPServer] = []
    bound_port_holder: list[int] = []

    @allow_mock("WAIVER-098")
    def _delayed_instance_a() -> None:
        time.sleep(0.25)
        srv = http.server.HTTPServer(("127.0.0.1", 0), _StateHandler)
        port = int(srv.server_address[1])
        bound_port_holder.append(port)
        server_holder.append(srv)
        _cli_runtime.write_runtime_state("127.0.0.1", port, data_dir=tmp_path)
        srv.serve_forever(poll_interval=0.05)

    srv_thread = threading.Thread(target=_delayed_instance_a, daemon=True)
    srv_thread.start()
    opened: list[str] = []
    try:
        m_b, handed_off = _cli_runtime.acquire_serve_mutex(
            "127.0.0.1",
            19876,
            open_browser=True,
            open_url=opened.append,
            data_dir=tmp_path,
        )
        assert m_b is not None and m_b.already_running is True
        assert handed_off is True
        assert bound_port_holder and opened == [f"http://127.0.0.1:{bound_port_holder[0]}"]
    finally:
        if server_holder:
            server_holder[0].shutdown()
            server_holder[0].server_close()
        srv_thread.join(timeout=2.0)
        mutex_a.release()

    # (3) cleanup_aborted_tray_start(): immediate off-loop stop, loop stays responsive, no leak
    init_entered = threading.Event()
    init_release = threading.Event()
    entered_msg_loop = threading.Event()
    stop_thread_ids: list[int] = []

    class _SlowInitBackend(NullTrayBackend):
        def initialize(
            self,
            state: TrayState,
            callbacks: TrayCallbacks,
            state_getter: Callable[[], TrayState],
        ) -> bool:
            init_entered.set()
            init_release.wait(timeout=4.0)
            return super().initialize(state, callbacks, state_getter)

        def run_message_loop(self) -> None:
            entered_msg_loop.set()
            super().run_message_loop()

    backend = _SlowInitBackend()

    class _TrackedTrayController(WindowsTrayController):
        def stop(self) -> None:
            stop_thread_ids.append(threading.get_ident())
            super().stop()

    tracked_tray = _TrackedTrayController(
        backend=backend, start_timeout_s=3.5, stop_timeout_s=3.5
    )
    loop_thread_id: list[int] = []
    loop_ticks: list[int] = []

    async def _run_abort_scenario() -> None:
        loop_thread_id.append(threading.get_ident())
        loop = asyncio.get_running_loop()
        start_fut: asyncio.Future[bool] = loop.run_in_executor(None, tracked_tray.start)
        assert await asyncio.to_thread(init_entered.wait, 2.0)

        async def _heartbeat() -> None:
            for i in range(5):
                loop_ticks.append(i)
                await asyncio.sleep(0.02)

        hb_task = asyncio.create_task(_heartbeat())

        @allow_mock("WAIVER-098")
        def _release_later() -> None:
            time.sleep(0.25)
            init_release.set()

        threading.Thread(target=_release_later, daemon=True).start()
        await _cli_runtime.cleanup_aborted_tray_start(tracked_tray, start_fut)
        await hb_task

    asyncio.run(_run_abort_scenario())
    assert stop_thread_ids, "tray.stop() was never signaled"
    assert loop_thread_id and all(tid != loop_thread_id[0] for tid in stop_thread_ids), (
        "tray.stop() ran synchronously on the asyncio event loop thread!"
    )
    assert len(loop_ticks) == 5
    assert not entered_msg_loop.is_set(), "Aborted tray entered run_message_loop()"
    assert tracked_tray.is_running is False
    assert backend.cleaned_up is True

    # Early loop-close case: initialize() finishes only AFTER cleanup returns & loop closes
    init_entered_2 = threading.Event()
    init_release_2 = threading.Event()
    entered_msg_loop_2 = threading.Event()

    class _PostCloseInitBackend(NullTrayBackend):
        def initialize(
            self,
            state: TrayState,
            callbacks: TrayCallbacks,
            state_getter: Callable[[], TrayState],
        ) -> bool:
            init_entered_2.set()
            init_release_2.wait(timeout=4.0)
            return super().initialize(state, callbacks, state_getter)

        def run_message_loop(self) -> None:
            entered_msg_loop_2.set()
            super().run_message_loop()

    backend_2 = _PostCloseInitBackend()
    tray_2 = WindowsTrayController(backend=backend_2, start_timeout_s=3.5, stop_timeout_s=3.5)

    async def _run_close_before_init_finishes() -> None:
        loop = asyncio.get_running_loop()
        start_fut: asyncio.Future[bool] = loop.run_in_executor(None, tray_2.start)
        assert await asyncio.to_thread(init_entered_2.wait, 2.0)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(
                _cli_runtime.cleanup_aborted_tray_start(tray_2, start_fut), timeout=0.15
            )

    asyncio.run(_run_close_before_init_finishes())
    # Loop is now closed; release slow initialize() and verify tray shuts down cleanly
    init_release_2.set()
    deadline = time.monotonic() + 2.0
    while not backend_2.cleaned_up and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not entered_msg_loop_2.is_set()
    assert tray_2.is_running is False
    assert backend_2.cleaned_up is True


# =============================================================================
# HW-005: Hard-block reserved TCP port 3240 in _cli_runtime HTTP probes
# =============================================================================


@allow_mock("WAIVER-099")
@pytest.mark.unit
def test_hw_005_hard_block_port_3240_in_cli_runtime_probes(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    http_calls: list[tuple[str, int]] = []

    class _SpyHTTPConnection:
        def __init__(self, host: str, port: int, timeout: float = 1.5) -> None:
            del timeout
            http_calls.append((host, port))
            raise AssertionError(f"Must never instantiate HTTPConnection({host!r}, {port})")

    monkeypatch.setattr(http.client, "HTTPConnection", _SpyHTTPConnection)
    for host in ("127.0.0.1", "::1", "localhost"):
        assert _cli_runtime.probe_existing_bridge_instance(host, 3240) is False
        assert (
            _cli_runtime.handoff_to_running_instance(
                host, 3240, open_browser=False, open_url=lambda _u: None, data_dir=tmp_path
            )
            is False
        )
        assert (
            _cli_runtime.handle_double_click_serve_error(
                OSError("address in use"),
                host,
                3240,
                open_browser=False,
                open_url=lambda _u: None,
            )
            is False
        )
    assert http_calls == []


# =============================================================================
# HW-007: Block ancestor NTFS junctions & verify open fd in INF reader
# =============================================================================


@pytest.mark.unit
def test_hw_007_block_ancestor_ntfs_junctions_and_verify_inf_fd(
    tmp_path: pathlib.Path,
) -> None:
    outside = tmp_path / "outside_target"
    (outside / "nested").mkdir(parents=True)
    inf_body = "[Version]\nDriverVer = 01/15/2025,1.2.3.4\n"
    (outside / "usbip2_ude.inf").write_text(inf_body, encoding="utf-8")
    (outside / "nested" / "usbip2_ude.inf").write_text(inf_body, encoding="utf-8")

    # Parent NTFS junction
    parent_junc = tmp_path / "parent_junc"
    _create_ntfs_junction(parent_junc, outside)
    assert checks._parse_driver_inf_version(str(parent_junc / "usbip2_ude.sys")) == (None, None)
    assert checks._read_inf_text(parent_junc / "usbip2_ude.inf") is None

    # Grandparent NTFS junction
    gp_junc = tmp_path / "gp_junc"
    _create_ntfs_junction(gp_junc, outside)
    assert checks._parse_driver_inf_version(str(gp_junc / "nested" / "usbip2_ude.sys")) == (
        None,
        None,
    )
    assert checks._read_inf_text(gp_junc / "nested" / "usbip2_ude.inf") is None

    # Positive control: real local DriverStore-like directory parses cleanly
    real_drv = tmp_path / "real_driver_store"
    real_drv.mkdir()
    (real_drv / "usbip2_ude.inf").write_text(inf_body, encoding="utf-8")
    assert checks._parse_driver_inf_version(str(real_drv / "usbip2_ude.sys")) == (
        "01/15/2025",
        "1.2.3.4",
    )
