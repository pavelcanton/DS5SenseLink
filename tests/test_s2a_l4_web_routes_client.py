"""Stage 2A Tier-1 regression tests for lane L4_WEB_ROUTES_CLIENT (16 specs, zero mocks)."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import ctypes
import http.server
import io
import json
import os
import pathlib
import shutil
import statistics
import sys
import threading
import time
import zipfile
from collections.abc import Iterator
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.doctor.report_export import build_doctor_export_bundle
from dualsense_bridge.mods.catalog import ModBridgeMode, ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _client_discovery as cdisc
from dualsense_bridge.web import _easy_models as easy_models
from dualsense_bridge.web import routes_easy, routes_features, routes_mods
from dualsense_bridge.web.client import (
    BridgeLocalClient,
    ClientTransportError,
    ClientValidationError,
)
from dualsense_bridge.web.server import create_web_app

WORKTREE_ROOT = pathlib.Path(__file__).resolve().parents[1]


@contextlib.contextmanager
def _exclusive_win32_lock(path: pathlib.Path) -> Iterator[None]:
    """Hold an exclusive Win32 CreateFileW(dwShareMode=0) handle to trigger real WinError 32."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    handle = k32.CreateFileW(str(path), 0xC0000000, 0, None, 3, 0x80, None)
    invalid = ctypes.c_void_p(-1).value
    assert handle not in (None, 0, invalid), f"CreateFileW lock failed for {path}"
    try:
        yield
    finally:
        k32.CloseHandle(handle)


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, content in files.items():
            zf.writestr(rel, content)
    return buf.getvalue()


def _make_mod_entry(
    mod_id: str,
    *,
    games: tuple[str, ...],
    bridge_mode: ModBridgeMode = "direct_hid_yield",
    requires: tuple[str, ...] = (),
) -> ModCatalogEntry:
    return ModCatalogEntry(
        id=mod_id,
        name=f"Mod {mod_id}",
        tier="github_release",
        category="Adaptive Triggers",
        repo=f"example/{mod_id}",
        version="1.0.0",
        license="MIT",
        trust="community",
        bridge_mode=bridge_mode,
        asset_type="zip",
        release_api_url=f"https://api.github.com/repos/example/{mod_id}/releases/latest",
        page_url=f"https://github.com/example/{mod_id}",
        stars=10,
        games=games,
        requires=requires,
        requires_manual_exec=False,
    )


async def _csrf_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    body = await resp.json()
    token = str(body["data"]["csrf_token"])
    origin = f"http://{client.host}:{client.port}"
    return {
        "Origin": origin,
        "X-CSRF-Token": token,
        "Content-Type": "application/json",
    }


def _make_isolated_engine(
    data_dir: pathlib.Path,
    *,
    engine_cls: type[DualSenseWorkbenchEngine] = DualSenseWorkbenchEngine,
) -> DualSenseWorkbenchEngine:
    tx = MockDualSenseTransport()
    tx.open()
    return engine_cls(tx, profile_dir=data_dir / "profiles", explicit_mock=True)


def _create_win_junction(link_path: pathlib.Path, target_path: pathlib.Path) -> None:
    if sys.platform == "win32":
        import _winapi

        create_junc = getattr(_winapi, "CreateJunction", None)
        if callable(create_junc):
            create_junc(str(target_path), str(link_path))
            return
    os.symlink(target_path, link_path, target_is_directory=True)


def _remove_win_junction(link_path: pathlib.Path) -> None:
    if link_path.exists() or os.path.lexists(link_path):
        try:
            os.rmdir(link_path)
        except OSError:
            link_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# BUG-008: ctl doctor plain output schema mismatch
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug008_ctl_doctor_plain_output_parses_export_and_fallback_schemas() -> None:
    """BUG-008: format_ctl_human_output('doctor', ...) parses export & fallback schemas."""
    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem("OS_BUILD", "Windows 11", "ok", "Build 22631 OK"),
            DiagnosticItem("HID_ACCESS", "HID Device", "ok", "HID ready"),
            DiagnosticItem("AUDIO_INFO", "Audio", "info", "48 kHz detected"),
            DiagnosticItem(
                "PORT_3240_CONFLICT",
                "Port 3240",
                "warn",
                "RuDesktop listening on 3240",
                recommendation="Use 3241",
            ),
            DiagnosticItem(
                "DRIVER_BROKEN",
                "Driver",
                "error",
                "Driver missing",
                recommendation="Reinstall driver",
            ),
        ),
    )
    export_bundle = build_doctor_export_bundle(
        report,
        app_version="0.8.1",
        os_build=22631,
        device_meta={"connected": False, "is_mock": True},
    )
    export_bundle["app_version"] = "0.8.1"
    export_bundle["format"] = "json"

    plain_export = cdisc.format_ctl_human_output("doctor", export_bundle)
    assert "unknown (0)" not in plain_export
    assert "v0.8.1" in plain_export
    assert "(5)" in plain_export
    assert "[warn] PORT_3240_CONFLICT: RuDesktop listening on 3240" in plain_export
    assert "[error] DRIVER_BROKEN: Driver missing" in plain_export

    fallback_doc = report.to_dict()
    plain_fallback = cdisc.format_ctl_human_output("doctor", fallback_doc)
    assert "unknown (0)" not in plain_fallback
    assert "(5)" in plain_fallback
    assert "[warn] PORT_3240_CONFLICT: RuDesktop listening on 3240" in plain_fallback
    assert "[error] DRIVER_BROKEN: Driver missing" in plain_fallback


# ---------------------------------------------------------------------------
# BUG-009: write_backup_file_safe creates missing parent dirs & blocks junctions
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug009_write_backup_file_safe_creates_missing_parent_dirs(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-009: write_backup_file_safe must create missing parents after validating ancestors."""
    missing_nested = tmp_path / "new_parent" / "sub_level" / "backup.json"
    assert not missing_nested.parent.exists()
    assert cdisc._is_reparse_or_symlink(missing_nested.parent) is False

    written = cdisc.write_backup_file_safe(missing_nested, {"schema_version": 1, "ok": True})
    assert written == missing_nested
    assert missing_nested.is_file()
    assert cdisc.read_backup_file_safe(missing_nested) == {"schema_version": 1, "ok": True}

    # Existing junction ancestor must STILL be rejected even when child dir does not exist
    real_target = tmp_path / "real_target"
    real_target.mkdir()
    junc_dir = tmp_path / "junc_parent"
    _create_win_junction(junc_dir, real_target)
    try:
        junc_dest = junc_dir / "nested_new" / "escape.json"
        with pytest.raises(ClientValidationError):
            cdisc.write_backup_file_safe(junc_dest, {"escape": True})
        assert not (real_target / "nested_new").exists()
    finally:
        _remove_win_junction(junc_dir)


# ---------------------------------------------------------------------------
# SEC-011: Backup file helpers block NTFS ADS, reserved names, trailing dot/space
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_sec011_backup_helpers_block_ads_reserved_names_and_bad_segments(
    tmp_path: pathlib.Path,
) -> None:
    """SEC-011: write/read_backup_file_safe must reject ADS, reserved DOS names & trailing dots."""
    carrier = tmp_path / "carrier.json"
    carrier.write_text('{"clean": true}\n', encoding="utf-8")

    # Real NTFS ADS on Windows
    ads_read_path = pathlib.Path(f"{carrier}:hidden_stream")
    ads_write_path = pathlib.Path(f"{carrier}:write_stream")
    if sys.platform == "win32":
        with open(str(ads_read_path), "w", encoding="utf-8") as fh:
            fh.write('{"from_ads": 42}')

    with pytest.raises(ClientValidationError):
        cdisc.read_backup_file_safe(ads_read_path)
    with pytest.raises(ClientValidationError):
        cdisc.write_backup_file_safe(ads_write_path, {"ads": 1})

    # Reserved DOS device names, trailing dots/spaces, UNC/device, drive-relative
    bad_targets = [
        tmp_path / "CON.json",
        tmp_path / "NUL.json",
        tmp_path / "PRN.txt",
        tmp_path / "AUX",
        tmp_path / "COM1.json",
        tmp_path / "LPT9.bak",
        tmp_path / "trail.json.",
        tmp_path / "trail.json ",
        pathlib.Path(r"\\server\share\bak.json"),
        pathlib.Path(r"\\.\CON"),
        pathlib.Path("C:drive_rel.json"),
        pathlib.Path("relative.json:stream"),
    ]
    for bad in bad_targets:
        with pytest.raises(ClientValidationError):
            cdisc.write_backup_file_safe(bad, {"ok": True})
        with pytest.raises(ClientValidationError):
            cdisc.read_backup_file_safe(bad)

    # Confirm no reserved or orphan .tmp files were created inside tmp_path
    created_names = {p.name for p in tmp_path.iterdir()}
    assert created_names == {"carrier.json"}


# ---------------------------------------------------------------------------
# SEC-031: open_ui_url enforces loopback allowlist & port 3240 block on all paths
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_sec031_open_ui_url_enforces_loopback_allowlist_and_blocks_port_3240() -> None:
    """SEC-031: open_ui_url refuses non-loopback, non-http, and port 3240 before fallback."""
    opened: list[str] = []
    forbidden_urls = (
        "http://127.0.0.1:3240/",
        "http://localhost:3240/index.html",
        "https://evil.example/phish",
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
        "http://user:pass@127.0.0.1:8765/",
    )
    for mode in ("app_window", "browser"):
        for bad_url in forbidden_urls:
            with pytest.raises(ClientValidationError):
                cdisc.open_ui_url(bad_url, ui_open_mode=mode, open_browser=opened.append)
    assert opened == []

    # Valid loopback URL in browser mode still invokes open_browser
    cdisc.open_ui_url("http://127.0.0.1:8765/", ui_open_mode="browser", open_browser=opened.append)
    assert opened == ["http://127.0.0.1:8765/"]


# ---------------------------------------------------------------------------
# BUG-066: is_update_available SemVer pre-release ordering & >4300-digit safety
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug066_is_update_available_prerelease_and_huge_digits() -> None:
    """BUG-066: pre-release downgrades must return False and >4300-digit tokens must not crash."""
    assert easy_models.is_update_available("2.0.0", "1.0.0-beta") is False
    assert easy_models.is_update_available("1.2.0", "1.2.0-rc1") is False
    assert easy_models.is_update_available("1.2.0", "1.2.0-alpha.1") is False
    assert easy_models.is_update_available("1.2.0-rc2", "1.2.0-rc1") is False
    assert easy_models.is_update_available("1.2.0-rc1", "1.2.0") is True
    assert easy_models.is_update_available("1.2.0-alpha", "1.2.0-beta") is True
    assert easy_models.is_update_available("1.2.0-beta.2", "1.2.0-beta.10") is True
    assert easy_models.is_update_available("1.2.0+build.1", "1.2.0+build.2") is False

    huge = "1" * 4500
    assert easy_models.is_update_available(huge, "2") is False
    assert easy_models.is_update_available(f"r{huge}", "r2") is False
    assert easy_models.is_update_available(f"1.0.0-{huge}", "1.0.0-1") is False


# ---------------------------------------------------------------------------
# Real local loopback HTTP server fixture helper for client.py specs (BUG-067, HW-008)
# ---------------------------------------------------------------------------


class _LocalBridgeStubServer:
    """Real stdlib 127.0.0.1:0 HTTP server recording requests for zero-mock client tests."""

    def __init__(self, *, fail_left_trigger: bool = False) -> None:
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self._lock = threading.Lock()
        self.fail_left_trigger = fail_left_trigger
        owner = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                with owner._lock:
                    owner.requests.append(("GET", self.path, None))
                body = json.dumps(
                    {"ok": True, "data": {"csrf_token": "tok_test_123", "connected": True}}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                parsed = json.loads(raw.decode("utf-8"))
                with owner._lock:
                    owner.requests.append(("POST", self.path, parsed))
                if (
                    owner.fail_left_trigger
                    and self.path == "/api/triggers"
                    and parsed.get("side") == "left"
                ):
                    self.connection.close()
                    return
                body = json.dumps({"ok": True, "data": {"applied": parsed}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _LocalBridgeStubServer:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5.0)


# ---------------------------------------------------------------------------
# BUG-067: BridgeLocalClient per-request timeout validation
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug067_client_per_request_timeout_validates_strictly() -> None:
    """BUG-067: per-request timeout overrides must validate type, finiteness, and [0.1, 30.0]."""
    with _LocalBridgeStubServer() as srv:
        client = BridgeLocalClient("127.0.0.1", srv.port, timeout=2.0)
        bad_timeouts: tuple[Any, ...] = (
            float("inf"),
            float("-inf"),
            float("nan"),
            -10.0,
            0.0,
            0.05,
            99999.0,
            True,
            False,
            "2.0",
            10**400,
        )
        for bad in bad_timeouts:
            with pytest.raises(ClientValidationError):
                client.get("/api/state", timeout=bad)
            with pytest.raises(ClientValidationError):
                client.get_status(timeout=bad)
        # Zero requests should have reached the server for invalid timeouts
        assert srv.requests == []

        # Valid timeout succeeds
        st = client.get_status(timeout=1.5)
        assert st["connected"] is True
        assert len(srv.requests) == 1


# ---------------------------------------------------------------------------
# HW-008: BridgeLocalClient.apply_trigger firewall & disarm_triggers('both') resilience
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_hw008_client_apply_trigger_firewall_and_disarm_both_resilience() -> None:
    """HW-008: apply_trigger enforces opcode firewall; disarm_triggers always tries right."""
    with _LocalBridgeStubServer(fail_left_trigger=True) as srv:
        client = BridgeLocalClient("127.0.0.1", srv.port, timeout=2.0)

        bad_triggers: tuple[Any, ...] = (
            {"mode": "0xfc_calibrate", "raw": 252},
            {"mode": "0xfe_debug"},
            {"mode": "weapon", "position": 0, "strength": 8},
            {"mode": "feedback", "position": 2, "strength": 4, "extra_bad": 1},
            {"mode": "feedback", "strength": True},
            "not-a-dict",
        )
        for bad in bad_triggers:
            with pytest.raises(ClientValidationError):
                client.apply_trigger("right", bad)
        # No HTTP calls should have been sent for blocked trigger payloads
        assert srv.requests == []

        # disarm_triggers('both'): left transport fails, right MUST still be disarmed
        with pytest.raises(ClientTransportError):
            client.disarm_triggers("both")

        trigger_posts = [
            payload
            for method, path, payload in srv.requests
            if method == "POST" and path == "/api/triggers" and isinstance(payload, dict)
        ]
        sides_posted = [p["side"] for p in trigger_posts]
        assert "left" in sides_posted
        assert "right" in sides_posted
        right_post = next(p for p in trigger_posts if p["side"] == "right")
        assert right_post["trigger"]["mode"] == "off"


# ---------------------------------------------------------------------------
# BUG-014: Smart-install reinstall must NOT uninstall pre-existing mod on yield failure
# ---------------------------------------------------------------------------


class _ArmableYieldFailEngine(DualSenseWorkbenchEngine):
    """Real engine subclass that fails toggle_direct_hid_yield_game once armed."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fail_yield = False

    def toggle_direct_hid_yield_game(self, game_id: str, enabled: bool) -> dict[str, Any]:
        if self.fail_yield:
            raise RuntimeError("simulated yield activation failure")
        return super().toggle_direct_hid_yield_game(game_id, enabled)


@pytest.mark.unit
def test_bug014_smart_install_reinstall_preserves_existing_mod_on_yield_failure(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-014: Reinstalling an installed mod (update=false) keeps it if yield fails."""
    data_dir = tmp_path / "data"
    games_vault = tmp_path / "GamesVault"
    game_dir = games_vault / "RDR2"
    game_dir.mkdir(parents=True)
    (game_dir / "RDR2.exe").write_bytes(b"MZ")

    entry = _make_mod_entry("rdr2_yield_mod", games=("rdr2",), bridge_mode="direct_hid_yield")
    catalog = ModCatalog([entry])
    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    mgr.add_user_scan_dir(str(games_vault))
    dl = ModDownloader(catalog, staging_root=data_dir / "staging")
    inst = ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")

    inst.stage_local_zip("rdr2_yield_mod", "mod.zip", _make_zip_bytes({"ds5_mod.asi": b"v1"}))
    inst.install_staged_zip("rdr2_yield_mod", game_dir, game_id="rdr2")
    assert (game_dir / "ds5_mod.asi").is_file()
    assert len(inst.list_installed()) == 1

    eng = _make_isolated_engine(data_dir, engine_cls=_ArmableYieldFailEngine)
    assert isinstance(eng, _ArmableYieldFailEngine)
    eng.fail_yield = True
    app = create_web_app(
        eng,
        mod_catalog=catalog,
        mod_downloader=dl,
        mod_installer=inst,
        catalog_manager=mgr,
    )
    catalog.update_entries([entry])

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            resp = await client.post(
                "/api/mods/smart-install",
                json={"game_id": "rdr2", "mod_id": "rdr2_yield_mod", "update": False},
                headers=hdrs,
            )
            assert resp.status == 503

    asyncio.run(_run())
    # Pre-existing mod MUST still be installed and its file MUST still exist!
    assert len(inst.list_installed()) == 1
    assert (game_dir / "ds5_mod.asi").is_file()


# ---------------------------------------------------------------------------
# BUG-015: Yield persistence propagates OSError (HTTP 503) & list_installed fails closed
# ---------------------------------------------------------------------------


class _FailListOnDemandInstaller(ModInstaller):
    """Real ModInstaller subclass whose list_installed raises OSError when armed."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fail_list = False

    def list_installed(self) -> list[dict[str, object]]:
        if self.fail_list:
            raise OSError("transient disk error listing manifests")
        return super().list_installed()


@pytest.mark.unit
def test_bug015_yield_persistence_returns_503_and_cleanup_fails_closed(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-015: Yield write failure returns 503 + rollback; list_installed error keeps yield."""
    data_dir = tmp_path / "data"
    eng = _make_isolated_engine(data_dir)
    # Create a directory at easy_prefs.json so atomic write raises PermissionError/OSError!
    prefs_path = eng.get_easy_prefs_store().path
    prefs_path.parent.mkdir(parents=True, exist_ok=True)
    prefs_path.mkdir()

    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    dl = ModDownloader(ModCatalog(), staging_root=data_dir / "staging")
    inst = ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")
    app = create_web_app(
        eng, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr
    )

    async def _run_write_fail() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            r1 = await client.post(
                "/api/easy/games/cyberpunk_2077/yield",
                json={"enabled": True},
                headers=hdrs,
            )
            assert r1.status == 503
            y1 = eng.get_snapshot()["arbitration"]["direct_hid_yield_games"]
            assert "cyberpunk_2077" not in y1

            r2 = await client.post(
                "/api/connection/policy",
                json={
                    "toggle_direct_hid_game": "cyberpunk_2077",
                    "toggle_direct_hid_enabled": True,
                },
                headers=hdrs,
            )
            assert r2.status == 503
            y2 = eng.get_snapshot()["arbitration"]["direct_hid_yield_games"]
            assert "cyberpunk_2077" not in y2

    asyncio.run(_run_write_fail())

    # Part 2: Fail-closed yield cleanup when installer.list_installed() raises OSError
    data2 = tmp_path / "data2"
    game_dir = tmp_path / "GameDir"
    game_dir.mkdir()
    m1 = _make_mod_entry("ymod_1", games=("test_game",), bridge_mode="direct_hid_yield")
    m2 = _make_mod_entry("ymod_2", games=("test_game",), bridge_mode="direct_hid_yield")
    cat2 = ModCatalog([m1, m2])
    dl2 = ModDownloader(cat2, staging_root=data2 / "staging")
    inst2 = _FailListOnDemandInstaller(
        staging_root=data2 / "staging", backup_root=data2 / "backups"
    )
    inst2.stage_local_zip("ymod_1", "m1.zip", _make_zip_bytes({"a.asi": b"1"}))
    inst2.stage_local_zip("ymod_2", "m2.zip", _make_zip_bytes({"b.asi": b"2"}))
    inst2.install_staged_zip("ymod_1", game_dir, game_id="test_game")
    inst2.install_staged_zip("ymod_2", game_dir, game_id="test_game")

    eng2 = _make_isolated_engine(data2)
    eng2.toggle_direct_hid_yield_game("test_game", True)
    mgr2 = CatalogManager(catalogs_dir=data2 / "catalogs")
    app2 = create_web_app(
        eng2, mod_catalog=cat2, mod_downloader=dl2, mod_installer=inst2, catalog_manager=mgr2
    )
    cat2.update_entries([m1, m2])

    inst2.uninstall_mod("ymod_1")
    inst2.fail_list = True
    routes_mods._clear_yield_after_uninstall(app2, inst2, cat2, {"test_game"})
    assert "test_game" in eng2.get_snapshot()["arbitration"]["direct_hid_yield_games"]

    # Also verify _rollback_game_and_clear_yield fails closed if list_installed raises
    class _RbOkListFailInstaller(_FailListOnDemandInstaller):
        def rollback_game_mods(self, game_id: str, *, force: bool = False) -> dict[str, Any]:
            _ = force
            return {"game_id": game_id, "rolled_back": [], "failed": [], "restored_files": 0}

    inst3 = _RbOkListFailInstaller(
        staging_root=data2 / "staging", backup_root=data2 / "backups"
    )
    inst3.fail_list = True
    app3 = create_web_app(
        eng2, mod_catalog=cat2, mod_downloader=dl2, mod_installer=inst3, catalog_manager=mgr2
    )
    cat2.update_entries([m1, m2])
    rb_res = routes_features._rollback_game_and_clear_yield(app3, "test_game")
    assert rb_res["yield_cleared"] is False
    assert "test_game" in eng2.get_snapshot()["arbitration"]["direct_hid_yield_games"]

    inst2.fail_list = False
    assert routes_mods._collect_installed_yield_games(inst2, cat2) == {"test_game"}
    inst2.fail_list = True
    with pytest.raises(OSError):
        routes_mods._collect_installed_yield_games(inst2, cat2)


# ---------------------------------------------------------------------------
# BUG-016: Connection policy flags auto_profile_enabled & force_override_native persist
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug016_connection_policy_flags_persist_across_restart(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-016: auto_profile_enabled and force_override_native must survive engine restart."""
    data_dir = tmp_path / "data"
    eng1 = _make_isolated_engine(data_dir)
    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    dl = ModDownloader(ModCatalog(), staging_root=data_dir / "staging")
    inst = ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")
    app = create_web_app(eng1, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            resp = await client.post(
                "/api/connection/policy",
                json={"auto_profile_enabled": False, "force_override_native": True},
                headers=hdrs,
            )
            assert resp.status == 200
            data = (await resp.json())["data"]
            assert data["auto_profile_enabled"] is False
            assert data["force_override_native"] is True

    asyncio.run(_run())

    # Cold restart with fresh engine pointing at same data_dir
    eng2 = _make_isolated_engine(data_dir)
    arb2 = eng2.get_snapshot()["arbitration"]
    assert arb2["auto_profile_enabled"] is False
    assert arb2["force_override_native"] is True

    # WinError 32 on easy_prefs.json during /api/connection/policy must also roll back settings.json
    if sys.platform == "win32":
        app2 = create_web_app(eng2, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr)

        async def _run_lock_rb() -> None:
            async with TestClient(TestServer(app2)) as client:
                hdrs = await _csrf_headers(client)
                r_seed = await client.post(
                    "/api/easy/preset", json={"preset": "auto", "auto_adapt": False}, headers=hdrs
                )
                assert r_seed.status == 200
                ep_path = eng2.get_easy_prefs_store().path
                assert ep_path.is_file()
                with _exclusive_win32_lock(ep_path):
                    r_fail = await client.post(
                        "/api/connection/policy",
                        json={"force_override_native": False, "auto_profile_enabled": True},
                        headers=hdrs,
                    )
                    assert r_fail.status == 503

        asyncio.run(_run_lock_rb())
        eng3 = _make_isolated_engine(data_dir)
        arb3 = eng3.get_snapshot()["arbitration"]
        assert arb3["force_override_native"] is True
        assert arb3["auto_profile_enabled"] is False


# ---------------------------------------------------------------------------
# BUG-017: chords_enabled dual-store persistence consistency across restart & reset
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug017_chords_enabled_persists_in_both_stores_and_survives_reset(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-017: /api/easy/preset syncs settings.json; /api/settings/reset clears easy_prefs."""
    data_dir = tmp_path / "data"
    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    dl = ModDownloader(ModCatalog(), staging_root=data_dir / "staging")
    inst = ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")

    async def _run_session(eng: DualSenseWorkbenchEngine, action: str) -> dict[str, Any]:
        app = create_web_app(eng, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr)
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            if action == "seed_true":
                r = await client.post(
                    "/api/hardware-deck/config", json={"chords_enabled": True}, headers=hdrs
                )
            elif action == "easy_false":
                r = await client.post(
                    "/api/easy/preset", json={"chords_enabled": False}, headers=hdrs
                )
            elif action == "easy_true":
                r = await client.post(
                    "/api/easy/preset", json={"chords_enabled": True}, headers=hdrs
                )
            elif action == "reset":
                r = await client.post("/api/settings/reset", json={}, headers=hdrs)
            else:
                r = await client.get("/api/easy/status")
            assert r.status == 200
            return dict(await r.json())

    # 1. Seed settings.json with chords_enabled=True, then toggle False via /api/easy/preset
    eng1 = _make_isolated_engine(data_dir)
    asyncio.run(_run_session(eng1, "seed_true"))
    asyncio.run(_run_session(eng1, "easy_false"))

    # Cold restart MUST retain chords_enabled=False
    eng2 = _make_isolated_engine(data_dir)
    assert eng2.get_hardware_deck_status()["config"]["chords_enabled"] is False

    # 2. Toggle True via /api/easy/preset -> cold restart MUST retain True
    asyncio.run(_run_session(eng2, "easy_true"))
    eng3 = _make_isolated_engine(data_dir)
    assert eng3.get_hardware_deck_status()["config"]["chords_enabled"] is True

    # 3. Reset settings -> restart + GET /api/easy/status MUST NOT resurrect chords_enabled=True
    asyncio.run(_run_session(eng3, "reset"))
    eng4 = _make_isolated_engine(data_dir)
    assert eng4.get_hardware_deck_status()["config"]["chords_enabled"] is False
    easy_st = asyncio.run(_run_session(eng4, "status"))
    assert easy_st["data"]["easy"]["chords_enabled"] is False
    assert eng4.get_hardware_deck_status()["config"]["chords_enabled"] is False

    # 4. WinError 32 dual-store rollback + concurrent /api/hardware-deck/config vs /api/easy/preset
    if sys.platform == "win32":
        asyncio.run(_run_session(eng4, "easy_true"))
        app4 = create_web_app(eng4, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr)

        async def _run_dual_store_checks() -> None:
            async with TestClient(TestServer(app4)) as client:
                hdrs = await _csrf_headers(client)
                r_seed = await client.post(
                    "/api/easy/preset", json={"preset": "auto", "auto_adapt": True}, headers=hdrs
                )
                assert r_seed.status == 200
                ep_path = eng4.get_easy_prefs_store().path
                sp_path = data_dir / "settings.json"
                assert ep_path.is_file() and sp_path.is_file()

                with _exclusive_win32_lock(ep_path):
                    r1 = await client.post(
                        "/api/easy/preset", json={"chords_enabled": False}, headers=hdrs
                    )
                    r2 = await client.post(
                        "/api/hardware-deck/config", json={"chords_enabled": False}, headers=hdrs
                    )
                    assert r1.status == 503 and r2.status == 503
                assert eng4.get_hardware_deck_status()["config"]["chords_enabled"] is True
                cold_a = _make_isolated_engine(data_dir)
                assert cold_a.get_hardware_deck_status()["config"]["chords_enabled"] is True

                with _exclusive_win32_lock(sp_path):
                    r3 = await client.post(
                        "/api/easy/preset", json={"auto_adapt": False}, headers=hdrs
                    )
                    assert r3.status == 503
                assert eng4.get_snapshot()["arbitration"]["auto_profile_enabled"] is True
                assert eng4.get_easy_controller().get_state().auto_adapt is True
                cold_b = _make_isolated_engine(data_dir)
                assert cold_b.get_easy_controller().get_state().auto_adapt is True

                # Concurrent chords toggles across both endpoints must never desync live vs stores
                for idx in range(6):
                    v1 = bool(idx % 2)
                    resps = await asyncio.gather(
                        client.post(
                            "/api/hardware-deck/config", json={"chords_enabled": v1}, headers=hdrs
                        ),
                        client.post(
                            "/api/easy/preset", json={"chords_enabled": not v1}, headers=hdrs
                        ),
                    )
                    assert all(r.status == 200 for r in resps)
                    live_c = bool(eng4.get_hardware_deck_status()["config"]["chords_enabled"])
                    ep_c = bool(eng4.get_easy_prefs_store().load().get("chords_enabled"))
                    disk_c = bool(
                        json.loads(sp_path.read_text(encoding="utf-8"))
                        .get("hardware_deck", {})
                        .get("chords_enabled")
                    )
                    assert live_c == ep_c == disk_c

        asyncio.run(_run_dual_store_checks())


# ---------------------------------------------------------------------------
# BUG-068: Prepare-for-Online rollback-game rolls back empty-game_id multi-game mods
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug068_rollback_game_matches_empty_game_id_multigame_mods(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-068: /api/mods/rollback-game rolls back multi-game mods installed via target_dir."""
    data_dir = tmp_path / "data"
    game_dir = tmp_path / "MultiGameDir"
    game_dir.mkdir()
    entry = _make_mod_entry(
        "multi_y", games=("game_a", "game_b"), bridge_mode="direct_hid_yield"
    )
    catalog = ModCatalog([entry])
    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    dl = ModDownloader(catalog, staging_root=data_dir / "staging")
    inst = ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")
    inst.stage_local_zip("multi_y", "multi.zip", _make_zip_bytes({"multi.asi": b"payload"}))
    eng = _make_isolated_engine(data_dir)
    app = create_web_app(
        eng, mod_catalog=catalog, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr
    )
    catalog.update_entries([entry])

    async def _run() -> dict[str, Any]:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            r_inst = await client.post(
                "/api/mods/install",
                json={"mod_id": "multi_y", "target_dir": str(game_dir)},
                headers=hdrs,
            )
            assert r_inst.status == 200
            assert "game_a" in eng.get_snapshot()["arbitration"]["direct_hid_yield_games"]
            assert (game_dir / "multi.asi").is_file()

            r_rb = await client.post(
                "/api/mods/rollback-game",
                json={"game_id": "game_a"},
                headers=hdrs,
            )
            assert r_rb.status == 200
            return dict(await r_rb.json())

    body = asyncio.run(_run())
    assert "multi_y" in body["rolled_back"]
    assert body["yield_cleared"] is True
    assert inst.list_installed() == []
    assert not (game_dir / "multi.asi").exists()
    assert "game_a" not in eng.get_snapshot()["arbitration"]["direct_hid_yield_games"]


# ---------------------------------------------------------------------------
# BUG-069: Connection policy rollback + serialization & Haptics/Mic-DSP omission preservation
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug069_policy_rollback_and_audio_omission_preservation(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-069: Policy rollback on RuntimeError; mic-dsp & haptics preserve omitted fields."""
    data_dir = tmp_path / "data"
    eng = _make_isolated_engine(data_dir, engine_cls=_ArmableYieldFailEngine)
    assert isinstance(eng, _ArmableYieldFailEngine)
    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    dl = ModDownloader(ModCatalog(), staging_root=data_dir / "staging")
    inst = ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")
    app = create_web_app(eng, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)

            # Part A: RuntimeError during toggle must roll back force_override_native
            eng.fail_yield = True
            r_pol = await client.post(
                "/api/connection/policy",
                json={
                    "force_override_native": True,
                    "toggle_direct_hid_game": "rdr2",
                    "toggle_direct_hid_enabled": True,
                },
                headers=hdrs,
            )
            assert r_pol.status == 503
            assert eng.get_snapshot()["arbitration"]["force_override_native"] is False
            eng.fail_yield = False

            # Part B: POST /api/audio/mic-dsp preserves omitted closed_floor_db
            r_m1 = await client.post(
                "/api/audio/mic-dsp",
                json={"closed_floor_db": -55.0, "boost_db": 18.0, "hpf_cutoff_hz": 140.0},
                headers=hdrs,
            )
            assert r_m1.status == 200
            r_m2 = await client.post(
                "/api/audio/mic-dsp",
                json={
                    "enabled": True,
                    "hpf_cutoff_hz": 140.0,
                    "open_threshold_db": -38.0,
                    "close_threshold_db": -44.0,
                    "boost_db": 18.0,
                    "run_test_signal": True,
                },
                headers=hdrs,
            )
            assert r_m2.status == 200
            mic_cfg = eng.get_snapshot()["audio"]["mic_dsp_config"]
            assert mic_cfg["closed_floor_db"] == pytest.approx(-55.0)

            # Part C: POST /api/audio/haptics preserves omitted crossover_hz/gains
            r_h1 = await client.post(
                "/api/audio/haptics",
                json={"crossover_hz": 280.0, "haptics_gain": 2.4, "rumble_vcm_gain": 1.3},
                headers=hdrs,
            )
            assert r_h1.status == 200
            r_h2 = await client.post(
                "/api/audio/haptics",
                json={"haptics_mode": "transient_center_duck"},
                headers=hdrs,
            )
            assert r_h2.status == 200
            hap_cfg = eng.get_snapshot()["audio"]["haptics_config"]
            assert hap_cfg["haptics_mode"] == "transient_center_duck"
            assert hap_cfg["crossover_hz"] == pytest.approx(280.0)
            assert hap_cfg["haptics_gain"] == pytest.approx(2.4)
            assert hap_cfg["rumble_vcm_gain"] == pytest.approx(1.3)

            # Concurrency check: concurrent HTTP policy requests produce coherent state
            r_c1, r_c2 = await asyncio.gather(
                client.post(
                    "/api/connection/policy",
                    json={"force_override_native": True, "auto_profile_enabled": False},
                    headers=hdrs,
                ),
                client.post(
                    "/api/connection/policy",
                    json={"force_override_native": False, "auto_profile_enabled": True},
                    headers=hdrs,
                ),
            )
            assert r_c1.status == 200 and r_c2.status == 200

    asyncio.run(_run())
    arb = eng.get_snapshot()["arbitration"]
    # Serialized pairs must be coherent: either (True, False) or (False, True), never torn!
    assert (arb["force_override_native"], arb["auto_profile_enabled"]) in (
        (True, False),
        (False, True),
    )


# ---------------------------------------------------------------------------
# BUG-070: Partial direct_hid_yield toggles revert on failed multi-game mod install
# ---------------------------------------------------------------------------


class _FailOnSpecificGameYieldEngine(DualSenseWorkbenchEngine):
    """Real engine subclass failing toggle_direct_hid_yield_game on one specific game_id."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fail_on_game: str = ""

    def toggle_direct_hid_yield_game(self, game_id: str, enabled: bool) -> dict[str, Any]:
        if enabled and game_id == self.fail_on_game:
            raise RuntimeError(f"simulated toggle failure for {game_id}")
        return super().toggle_direct_hid_yield_game(game_id, enabled)


@pytest.mark.unit
def test_bug070_partial_yield_toggles_revert_after_failed_multigame_install(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-070: Failed multi-game yield toggle reverts newly enabled games, keeping prior ones."""
    data_dir = tmp_path / "data"
    game_dir = tmp_path / "MultiGame"
    game_dir.mkdir()
    entry = _make_mod_entry(
        "multi_y",
        games=("game_pre", "game_a", "game_b"),
        bridge_mode="direct_hid_yield",
    )
    catalog = ModCatalog([entry])
    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    dl = ModDownloader(catalog, staging_root=data_dir / "staging")
    inst = ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")
    inst.stage_local_zip("multi_y", "multi.zip", _make_zip_bytes({"multi.asi": b"x"}))

    eng = _make_isolated_engine(data_dir, engine_cls=_FailOnSpecificGameYieldEngine)
    assert isinstance(eng, _FailOnSpecificGameYieldEngine)
    eng.toggle_direct_hid_yield_game("game_pre", True)
    eng.fail_on_game = "game_b"
    app = create_web_app(
        eng, mod_catalog=catalog, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr
    )
    catalog.update_entries([entry])

    async def _run() -> None:
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            resp = await client.post(
                "/api/mods/install",
                json={"mod_id": "multi_y", "target_dir": str(game_dir)},
                headers=hdrs,
            )
            assert resp.status == 503

    asyncio.run(_run())
    assert inst.list_installed() == []
    yield_games = set(eng.get_snapshot()["arbitration"]["direct_hid_yield_games"])
    assert "game_a" not in yield_games
    assert "game_b" not in yield_games
    assert "game_pre" in yield_games


# ---------------------------------------------------------------------------
# CONCURRENCY-043: CancelledError drains in-flight install & RuntimeError doesn't abort rollback
# ---------------------------------------------------------------------------


class _CoordinatedBundleInstaller(ModInstaller):
    """Real ModInstaller subclass synchronizing mid-flight install and fault-injecting rollback."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.pause_mod_id: str = ""
        self.on_paused: Any = None
        self.release_evt = threading.Event()
        self.fail_install_mod_id: str = ""
        self.fail_uninstall_mod_id: str = ""

    def install_staged_zip(self, mod_id: str, target_game_dir: pathlib.Path, **kwargs: Any) -> Any:
        if mod_id == self.fail_install_mod_id:
            raise OSError(f"simulated install failure for {mod_id}")
        if mod_id == self.pause_mod_id:
            if callable(self.on_paused):
                self.on_paused()
            self.release_evt.wait(timeout=5.0)
        return super().install_staged_zip(mod_id, target_game_dir, **kwargs)

    def uninstall_mod(self, mod_id: str, *, force: bool = False) -> dict[str, object]:
        if mod_id == self.fail_uninstall_mod_id:
            raise RuntimeError(f"simulated rollback error for {mod_id}")
        return super().uninstall_mod(mod_id, force=force)


@pytest.mark.unit
def test_concurrency043_bundle_cancel_drains_inflight_and_rollback_survives_runtime_error(
    tmp_path: pathlib.Path,
) -> None:
    """CONCURRENCY-043: Cancel drains in-flight mod; RuntimeError does not abort rollback."""
    # Part A: CancelledError while main_mod is mid-flight inside install_staged_zip
    data_a = tmp_path / "data_a"
    gdir_a = tmp_path / "GameA"
    gdir_a.mkdir()
    dep = _make_mod_entry("dep_mod", games=("game_a",), bridge_mode="game_asset")
    main = _make_mod_entry(
        "main_mod", games=("game_a",), bridge_mode="game_asset", requires=("dep_mod",)
    )
    cat_a = ModCatalog([dep, main])
    dl_a = ModDownloader(cat_a, staging_root=data_a / "staging")
    inst_a = _CoordinatedBundleInstaller(
        staging_root=data_a / "staging", backup_root=data_a / "backups"
    )
    inst_a.stage_local_zip("dep_mod", "dep.zip", _make_zip_bytes({"dep.dll": b"d"}))
    inst_a.stage_local_zip("main_mod", "main.zip", _make_zip_bytes({"main.asi": b"m"}))
    eng_a = _make_isolated_engine(data_a)
    mgr_a = CatalogManager(catalogs_dir=data_a / "catalogs")
    app_a = create_web_app(
        eng_a, mod_catalog=cat_a, mod_downloader=dl_a, mod_installer=inst_a, catalog_manager=mgr_a
    )
    cat_a.update_entries([dep, main])

    async def _run_cancel() -> None:
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        inst_a.pause_mod_id = "main_mod"
        inst_a.on_paused = lambda: loop.call_soon_threadsafe(started.set)

        task = asyncio.create_task(
            routes_mods._install_bundle_steps(app_a, "main_mod", gdir_a, game_id="game_a")
        )
        await asyncio.wait_for(started.wait(), timeout=5.0)
        task.cancel()
        inst_a.release_evt.set()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_run_cancel())
    assert inst_a.list_installed() == []
    assert not (gdir_a / "dep.dll").exists()
    assert not (gdir_a / "main.asi").exists()

    # Part B: RuntimeError uninstalling dep_2 must NOT abort uninstall of dep_1
    data_b = tmp_path / "data_b"
    gdir_b = tmp_path / "GameB"
    gdir_b.mkdir()
    d1 = _make_mod_entry("dep_1", games=("game_b",), bridge_mode="game_asset")
    d2 = _make_mod_entry(
        "dep_2", games=("game_b",), bridge_mode="game_asset", requires=("dep_1",)
    )
    top = _make_mod_entry(
        "top_mod", games=("game_b",), bridge_mode="game_asset", requires=("dep_2",)
    )
    cat_b = ModCatalog([d1, d2, top])
    dl_b = ModDownloader(cat_b, staging_root=data_b / "staging")
    inst_b = _CoordinatedBundleInstaller(
        staging_root=data_b / "staging", backup_root=data_b / "backups"
    )
    inst_b.stage_local_zip("dep_1", "d1.zip", _make_zip_bytes({"d1.dll": b"1"}))
    inst_b.stage_local_zip("dep_2", "d2.zip", _make_zip_bytes({"d2.dll": b"2"}))
    inst_b.stage_local_zip("top_mod", "top.zip", _make_zip_bytes({"top.asi": b"3"}))
    inst_b.fail_install_mod_id = "top_mod"
    inst_b.fail_uninstall_mod_id = "dep_2"
    eng_b = _make_isolated_engine(data_b)
    mgr_b = CatalogManager(catalogs_dir=data_b / "catalogs")
    app_b = create_web_app(
        eng_b, mod_catalog=cat_b, mod_downloader=dl_b, mod_installer=inst_b, catalog_manager=mgr_b
    )
    cat_b.update_entries([d1, d2, top])

    async def _run_rb_err() -> None:
        with pytest.raises(OSError):
            await routes_mods._install_bundle_steps(app_b, "top_mod", gdir_b, game_id="game_b")

    asyncio.run(_run_rb_err())
    remaining_ids = {str(r["mod_id"]) for r in inst_b.list_installed()}
    assert "dep_1" not in remaining_ids
    assert not (gdir_b / "d1.dll").exists()

    # Part C: Cancellation during OSError rollback completes rollback AND propagates CancelledError
    data_c = tmp_path / "data_c"
    gdir_c = tmp_path / "GameC"
    gdir_c.mkdir()
    c1 = _make_mod_entry("c_dep", games=("game_c",), bridge_mode="game_asset")
    c2 = _make_mod_entry("c_top", games=("game_c",), bridge_mode="game_asset", requires=("c_dep",))
    cat_c = ModCatalog([c1, c2])
    dl_c = ModDownloader(cat_c, staging_root=data_c / "staging")

    class _PauseRollbackInstaller(_CoordinatedBundleInstaller):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.on_rb_entered: Any = None
            self.rb_release = threading.Event()

        def uninstall_mod(self, mod_id: str, *, force: bool = False) -> dict[str, object]:
            if callable(self.on_rb_entered):
                self.on_rb_entered()
            self.rb_release.wait(timeout=5.0)
            return super().uninstall_mod(mod_id, force=force)

    inst_c = _PauseRollbackInstaller(
        staging_root=data_c / "staging", backup_root=data_c / "backups"
    )
    inst_c.stage_local_zip("c_dep", "c1.zip", _make_zip_bytes({"c1.dll": b"1"}))
    inst_c.stage_local_zip("c_top", "c2.zip", _make_zip_bytes({"c2.asi": b"2"}))
    inst_c.fail_install_mod_id = "c_top"
    eng_c = _make_isolated_engine(data_c)
    mgr_c = CatalogManager(catalogs_dir=data_c / "catalogs")
    app_c = create_web_app(
        eng_c, mod_catalog=cat_c, mod_downloader=dl_c, mod_installer=inst_c, catalog_manager=mgr_c
    )
    cat_c.update_entries([c1, c2])

    async def _run_cancel_mid_rb() -> None:
        loop = asyncio.get_running_loop()
        entered_rb = asyncio.Event()
        inst_c.on_rb_entered = lambda: loop.call_soon_threadsafe(entered_rb.set)
        task = asyncio.create_task(
            routes_mods._install_bundle_steps(app_c, "c_top", gdir_c, game_id="game_c")
        )
        await asyncio.wait_for(entered_rb.wait(), timeout=5.0)
        task.cancel()
        inst_c.rb_release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert task.cancelled()

    asyncio.run(_run_cancel_mid_rb())
    assert inst_c.list_installed() == []
    assert not (gdir_c / "c1.dll").exists()

    # Part D: Cancelling _activate_smart_yield mid-flight drains, reverts yield & uninstalls fresh
    data_d = tmp_path / "data_d"
    gdir_d = tmp_path / "GameD"
    gdir_d.mkdir()
    y_ent = _make_mod_entry("smart_y", games=("game_d",), bridge_mode="direct_hid_yield")
    inst_d = ModInstaller(staging_root=data_d / "staging", backup_root=data_d / "backups")
    inst_d.stage_local_zip("smart_y", "sy.zip", _make_zip_bytes({"sy.asi": b"y"}))
    inst_d.install_staged_zip("smart_y", gdir_d, game_id="game_d")

    class _SlowYieldEngine(DualSenseWorkbenchEngine):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.on_toggle_in: Any = None
            self.toggle_release = threading.Event()

        def toggle_direct_hid_yield_game(self, game_id: str, enabled: bool) -> dict[str, Any]:
            if enabled and callable(self.on_toggle_in):
                self.on_toggle_in()
                self.toggle_release.wait(timeout=5.0)
            return super().toggle_direct_hid_yield_game(game_id, enabled)

    eng_d = _make_isolated_engine(data_d, engine_cls=_SlowYieldEngine)
    assert isinstance(eng_d, _SlowYieldEngine)

    async def _run_cancel_smart_y() -> None:
        loop = asyncio.get_running_loop()
        entered_y = asyncio.Event()
        eng_d.on_toggle_in = lambda: loop.call_soon_threadsafe(entered_y.set)
        task = asyncio.create_task(
            routes_easy._activate_smart_yield(
                eng_d, inst_d, y_ent, "game_d", fresh_install=True
            )
        )
        await asyncio.wait_for(entered_y.wait(), timeout=5.0)
        task.cancel()
        eng_d.toggle_release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert task.cancelled()

    asyncio.run(_run_cancel_smart_y())
    assert inst_d.list_installed() == []
    assert "game_d" not in eng_d.get_snapshot()["arbitration"]["direct_hid_yield_games"]


# ---------------------------------------------------------------------------
# PERF-006: /api/easy/status single to_thread hop & cached scan dirs (< 15ms at 32 dirs)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_perf006_easy_status_single_thread_hop_and_fast_32_scan_dirs(
    tmp_path: pathlib.Path,
) -> None:
    """PERF-006: /api/easy/status must use <= 1 to_thread hop and stay fast with 32 scan dirs."""
    # Structural check: _collect_easy_status_fields must NOT do 10 sequential asyncio.to_thread hops
    easy_src = (WORKTREE_ROOT / "src" / "dualsense_bridge" / "web" / "routes_easy.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(easy_src)
    fn_node = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "_collect_easy_status_fields"
    )
    to_thread_calls = sum(
        1
        for sub in ast.walk(fn_node)
        if isinstance(sub, ast.Attribute) and sub.attr == "to_thread"
    )
    assert to_thread_calls <= 1, f"Expected <=1 to_thread hop, got {to_thread_calls}"

    # Real runtime benchmark with 32 custom scan directories + cache freshness verification
    data_dir = tmp_path / "data"
    scan_dirs: list[pathlib.Path] = []
    for idx in range(32):
        d = tmp_path / f"GamesLib_{idx:02d}"
        d.mkdir()
        scan_dirs.append(d)

    mgr = CatalogManager(catalogs_dir=data_dir / "catalogs")
    mgr.set_user_scan_dirs([str(d) for d in scan_dirs])
    eng = _make_isolated_engine(data_dir)
    dl = ModDownloader(ModCatalog(), staging_root=data_dir / "staging")
    inst = ModInstaller(staging_root=data_dir / "staging", backup_root=data_dir / "backups")
    app = create_web_app(eng, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr)

    async def _run() -> list[float]:
        samples_ms: list[float] = []
        async with TestClient(TestServer(app)) as client:
            hdrs = await _csrf_headers(client)
            # Warmup 1 request
            r0 = await client.get("/api/easy/status")
            assert r0.status == 200
            assert (await r0.json())["data"]["scan_dirs_count"] == 32

            for _ in range(10):
                t0 = time.perf_counter()
                r = await client.get("/api/easy/status")
                dt_ms = (time.perf_counter() - t0) * 1000.0
                assert r.status == 200
                body = await r.json()
                assert body["data"]["scan_dirs_count"] == 32
                samples_ms.append(dt_ms)

            # Cache invalidation on DELETE /api/easy/scan-dirs
            r_del = await client.delete(
                "/api/easy/scan-dirs",
                json={"path": str(scan_dirs[-1])},
                headers=hdrs,
            )
            assert r_del.status == 200
            r_after_del = await client.get("/api/easy/status")
            assert (await r_after_del.json())["data"]["scan_dirs_count"] == 31

            # Cache invalidation when a directory is removed externally from disk
            scan_dirs[-2].rmdir()
            r_after_rmdir = await client.get("/api/easy/status")
            assert (await r_after_rmdir.json())["data"]["scan_dirs_count"] == 30
        return samples_ms

    latencies_ms = asyncio.run(_run())
    median_ms = statistics.median(latencies_ms)
    assert median_ms < 15.0, f"/api/easy/status median {median_ms:.2f} ms >= 15.0 ms"

    # Security: replacing a cached scan dir's ancestor with an NTFS junction must invalidate cache
    if sys.platform == "win32":
        import _winapi

        j_data = tmp_path / "j_data"
        vault = tmp_path / "j_vault"
        parent_dir = vault / "games_parent"
        leaf_dir = parent_dir / "MyGame"
        leaf_dir.mkdir(parents=True)
        outside_dir = tmp_path / "j_outside"
        (outside_dir / "MyGame").mkdir(parents=True)

        j_mgr = CatalogManager(catalogs_dir=j_data / "catalogs")
        j_mgr.set_user_scan_dirs([str(leaf_dir)])
        j_eng = _make_isolated_engine(j_data)
        j_dl = ModDownloader(ModCatalog(), staging_root=j_data / "staging")
        j_inst = ModInstaller(staging_root=j_data / "staging", backup_root=j_data / "backups")
        j_app = create_web_app(
            j_eng, mod_downloader=j_dl, mod_installer=j_inst, catalog_manager=j_mgr
        )

        async def _run_junc_check() -> None:
            async with TestClient(TestServer(j_app)) as client:
                r_warm = await client.get("/api/easy/status")
                assert r_warm.status == 200
                assert (await r_warm.json())["data"]["scan_dirs_count"] == 1
                shutil.rmtree(parent_dir)
                _winapi.CreateJunction(str(outside_dir), str(parent_dir))
                try:
                    r_st = await client.get("/api/easy/status")
                    assert r_st.status == 200
                    assert (await r_st.json())["data"]["scan_dirs_count"] == 0
                    r_dirs = await client.get("/api/easy/scan-dirs")
                    assert r_dirs.status == 200
                    assert (await r_dirs.json())["data"]["dirs"] == []
                finally:
                    os.rmdir(parent_dir)

        asyncio.run(_run_junc_check())
