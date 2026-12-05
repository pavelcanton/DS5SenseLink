"""Web REST routes for Pro settings reset, Zero-PII Config Backup & Support Bundle (Layer 4)."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Sequence
from typing import Annotated, Any

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, ValidationError, model_validator

from dualsense_bridge import __version__
from dualsense_bridge.core._runtime._config_backup import (
    BackupImportMode,
    ConfigBackupService,
)
from dualsense_bridge.core._runtime._easy_prefs import (
    DEFAULT_GLOBAL_HOTKEYS,
    DEFAULT_UI_OPEN_MODE,
    HOTKEY_ACTIONS,
    UiOpenMode,
)
from dualsense_bridge.core._runtime._pro_settings import snapshot_engine_pro_settings
from dualsense_bridge.core.win32_tray import build_tray_state
from dualsense_bridge.doctor.checks import run_diagnostics
from dualsense_bridge.doctor.report_export import build_support_bundle
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.protocol.triggers import UnsafeTriggerOpcodeError
from dualsense_bridge.web._client_discovery import find_chromium_app_browser
from dualsense_bridge.web.http_utils import (
    StrictBool,
    StrictOptBool,
    compat_ok_json,
    error_response_for,
    parse_json_object,
    reject_null_fields,
    require_empty_json_object,
    strict_json_response,
    strict_str,
)
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY
from dualsense_bridge.web.routes_live import APP_DSX_KEY, APP_ENGINE_KEY

APP_TRAY_KEY: web.AppKey[Any] = web.AppKey("tray", Any)

_WEB_APP_MANIFEST_BODY: str = json.dumps(
    {
        "name": "DS5SenseLink",
        "short_name": "DS5SenseLink",
        "description": (
            "Local-first DualSense PC Workbench for adaptive triggers, audio haptics and DSX"
        ),
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#0b1120",
        "theme_color": "#0b1120",
        "icons": [{"src": "/static/favicon.svg", "sizes": "any", "type": "image/svg+xml"}],
    },
    separators=(",", ":"),
)


async def _handle_web_manifest(_request: web.Request) -> web.Response:
    return web.Response(
        text=_WEB_APP_MANIFEST_BODY,
        content_type="application/manifest+json",
        charset="utf-8",
        headers={"Cache-Control": "no-cache"},
    )


def _get_tray_from_app(app: web.Application) -> Any:
    raw = app.get(APP_TRAY_KEY)
    return raw[0] if isinstance(raw, list) and raw else raw


class DesktopPrefsRequest(BaseModel):
    """Strict request schema for POST /api/desktop-prefs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ui_open_mode: Annotated[UiOpenMode, BeforeValidator(strict_str)] | None = None
    global_hotkeys_enabled: StrictOptBool = None
    global_hotkey_bindings: dict[str, Annotated[str, BeforeValidator(strict_str)]] | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)

    @model_validator(mode="after")
    def _require_non_empty(self) -> DesktopPrefsRequest:
        if (
            self.ui_open_mode is None
            and self.global_hotkeys_enabled is None
            and self.global_hotkey_bindings is None
        ):
            raise ValueError("At least one desktop_prefs field must be provided")
        return self


class ConfigImportRequest(BaseModel):
    """Strict request schema for POST /api/config/import."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bundle: dict[str, Any]
    mode: Annotated[BackupImportMode, BeforeValidator(strict_str)] = "merge"
    dry_run: StrictBool = False


def _host_os_build() -> int:
    getver = getattr(sys, "getwindowsversion", None)
    return int(getver().build) if (sys.platform == "win32" and callable(getver)) else 0


def _running_dsx_port(app: web.Application) -> int | None:
    dsx = app.get(APP_DSX_KEY)
    return dsx.bound_port if isinstance(dsx, DsxUdpServer) and dsx.is_running else None


def _build_support_bundle_sync(
    engine: Any, own_port: int | None, *, catalog_games: Sequence[Any] | None = None
) -> dict[str, object]:
    snap = engine.get_snapshot()
    arb = snap.get("arbitration", {}) if isinstance(snap, dict) else {}
    inp = snap.get("input", {}) if isinstance(snap, dict) else {}
    standby = bool(snap.get("is_mock", False)) and snap.get("explicit_mock") is False
    conn_mode = (
        "none"
        if standby
        else (arb.get("connection_mode", "unknown") if isinstance(arb, dict) else "")
    )
    device_meta: dict[str, object] = {
        "connected": False if standby else bool(snap.get("connected", False)),
        "is_mock": bool(snap.get("is_mock", False)),
        "connection_mode": conn_mode,
        "battery_percent": (
            None if standby else (inp.get("battery_percent") if isinstance(inp, dict) else None)
        ),
        "board_revision": snap.get("board_revision"),
        "ds5_dongle": snap.get("ds5_dongle"),
    }
    runtime_summary: dict[str, object] = {
        "default_profile_id": getattr(engine, "default_profile_id", "default"),
        "active_source": arb.get("active_source") if isinstance(arb, dict) else None,
        "yield_active": bool(arb.get("yield_active", False)) if isinstance(arb, dict) else False,
        "pro_settings": snapshot_engine_pro_settings(engine),
    }
    dongle_tel = getattr(engine, "dongle_telemetry", None)
    report = run_diagnostics(
        own_dsx_port=own_port, catalog_games=catalog_games, dongle_telemetry=dongle_tel
    )
    return build_support_bundle(
        report,
        app_version=__version__,
        os_build=_host_os_build(),
        device_meta=device_meta,
        runtime_summary=runtime_summary,
    )


async def _handle_settings_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        settings = await asyncio.to_thread(snapshot_engine_pro_settings, engine)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(settings=settings)


async def _handle_settings_reset(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
        settings = await asyncio.to_thread(engine.reset_pro_settings)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(reset=True, settings=settings)


async def _handle_config_export(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    mgr = request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        svc = ConfigBackupService(engine, mgr)
        bundle = await asyncio.to_thread(svc.export_bundle)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": bundle})


async def _handle_config_import(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    mgr = request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        raw = await parse_json_object(request)
        req = ConfigImportRequest.model_validate(raw)
        svc = ConfigBackupService(engine, mgr)
        res = await asyncio.to_thread(
            svc.import_bundle, req.bundle, mode=req.mode, dry_run=req.dry_run
        )
    except (
        ValidationError,
        UnsafeTriggerOpcodeError,
        ValueError,
        UnicodeDecodeError,
        RecursionError,
    ) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": res})


async def _handle_doctor_bundle(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    mgr = request.app.get(APP_CATALOG_MANAGER_KEY)
    if request.query:
        return error_response_for(ValueError("Unexpected query parameter"), status=400)
    try:
        games = mgr.games if mgr is not None else None
        bundle = await asyncio.to_thread(
            _build_support_bundle_sync,
            engine,
            _running_dsx_port(request.app),
            catalog_games=games,
        )
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": bundle})


def _collect_desktop_prefs_sync(
    engine: Any, tray: Any, *, wait_hotkey_sync: bool = False
) -> dict[str, Any]:
    prefs = engine.get_easy_prefs_store().get_desktop_prefs()
    tray_active = bool(tray is not None and getattr(tray, "is_running", False))
    hk_status: dict[str, str] = dict.fromkeys(HOTKEY_ACTIONS, "disabled")
    if tray is not None and callable(get_st := getattr(tray, "get_hotkey_status", None)):
        raw_st = get_st(wait_s=0.15) if wait_hotkey_sync else get_st()
        if isinstance(raw_st, dict):
            hk_status = {str(k): str(v) for k, v in raw_st.items()}
    return {
        "desktop_prefs": prefs,
        "hotkey_status": hk_status,
        "tray_active": tray_active,
        "chromium_available": bool(find_chromium_app_browser()),
        "defaults": {
            "ui_open_mode": DEFAULT_UI_OPEN_MODE,
            "global_hotkeys_enabled": False,
            "global_hotkey_bindings": dict(DEFAULT_GLOBAL_HOTKEYS),
        },
    }


def _apply_desktop_prefs_sync(
    engine: Any, tray: Any, req: DesktopPrefsRequest
) -> dict[str, Any]:
    engine.get_easy_prefs_store().save_desktop_prefs(
        ui_open_mode=req.ui_open_mode,
        global_hotkeys_enabled=req.global_hotkeys_enabled,
        global_hotkey_bindings=req.global_hotkey_bindings,
    )
    if tray is not None and getattr(tray, "is_running", False):
        tray.update_state(build_tray_state(engine))
    return _collect_desktop_prefs_sync(engine, tray, wait_hotkey_sync=True)


async def _handle_desktop_prefs_get(request: web.Request) -> web.Response:
    if request.query:
        return error_response_for(ValueError("Unexpected query parameter"), status=400)
    engine = request.app[APP_ENGINE_KEY]
    tray = _get_tray_from_app(request.app)
    try:
        payload = await asyncio.to_thread(_collect_desktop_prefs_sync, engine, tray)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(**payload)


async def _handle_desktop_prefs_post(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    tray = _get_tray_from_app(request.app)
    try:
        req = DesktopPrefsRequest.model_validate(await parse_json_object(request))
        payload = await asyncio.to_thread(_apply_desktop_prefs_sync, engine, tray, req)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(**payload)


def register_ops_routes(app: web.Application) -> None:
    """Attach FEAT-001 settings reset, FEAT-002 support bundle, FEAT-003 backup & desktop prefs."""
    app[APP_TRAY_KEY] = [None]
    app.router.add_get("/manifest.webmanifest", _handle_web_manifest)
    app.router.add_get("/api/settings", _handle_settings_get)
    app.router.add_post("/api/settings/reset", _handle_settings_reset)
    app.router.add_get("/api/config/export", _handle_config_export)
    app.router.add_post("/api/config/import", _handle_config_import)
    app.router.add_get("/api/doctor/bundle", _handle_doctor_bundle)
    app.router.add_get("/api/desktop-prefs", _handle_desktop_prefs_get)
    app.router.add_post("/api/desktop-prefs", _handle_desktop_prefs_post)


__all__ = ["APP_TRAY_KEY", "ConfigImportRequest", "DesktopPrefsRequest", "register_ops_routes"]
