"""Web REST routes for Pro settings reset, Zero-PII Config Backup & Support Bundle (Layer 4)."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Sequence
from typing import Annotated, Any

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, ValidationError

from dualsense_bridge import __version__
from dualsense_bridge.core._runtime._config_backup import (
    BackupImportMode,
    ConfigBackupService,
)
from dualsense_bridge.core._runtime._pro_settings import snapshot_engine_pro_settings
from dualsense_bridge.doctor.checks import run_diagnostics
from dualsense_bridge.doctor.report_export import build_support_bundle
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.protocol.triggers import UnsafeTriggerOpcodeError
from dualsense_bridge.web.http_utils import (
    StrictBool,
    compat_ok_json,
    error_response_for,
    parse_json_object,
    require_empty_json_object,
    strict_json_response,
    strict_str,
)
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY
from dualsense_bridge.web.routes_live import APP_DSX_KEY, APP_ENGINE_KEY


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


def register_ops_routes(app: web.Application) -> None:
    """Attach FEAT-001 settings reset, FEAT-002 support bundle & FEAT-003 backup routes."""
    app.router.add_get("/api/settings", _handle_settings_get)
    app.router.add_post("/api/settings/reset", _handle_settings_reset)
    app.router.add_get("/api/config/export", _handle_config_export)
    app.router.add_post("/api/config/import", _handle_config_import)
    app.router.add_get("/api/doctor/bundle", _handle_doctor_bundle)


__all__ = ["ConfigImportRequest", "register_ops_routes"]
