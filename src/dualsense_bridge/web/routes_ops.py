"""Web REST routes for Pro settings reset, Zero-PII Config Backup & Support Bundle (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
from collections.abc import Mapping, Sequence
from typing import Annotated, Any

from aiohttp import web
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

import dualsense_bridge.core._runtime._easy_prefs as _ep
import dualsense_bridge.core._runtime._pro_settings as _ps
import dualsense_bridge.web.http_utils as _hu
import dualsense_bridge.web.routes_live as _rl
from dualsense_bridge import __version__
from dualsense_bridge.core._runtime._config_backup import BackupImportMode, ConfigBackupService
from dualsense_bridge.core._runtime._easy_prefs import UiOpenMode
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.win32_tray import build_tray_state
from dualsense_bridge.doctor.checks import run_diagnostics
from dualsense_bridge.doctor.report_export import build_support_bundle
from dualsense_bridge.legal import format_legal_bundle_text, load_legal_documents
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.protocol.triggers import UnsafeTriggerOpcodeError
from dualsense_bridge.transport.base import ConnectionMode
from dualsense_bridge.web._client_discovery import find_chromium_app_browser
from dualsense_bridge.web.http_utils import StrictBool, StrictOptBool
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY

DEFAULT_GLOBAL_HOTKEYS, DEFAULT_UI_OPEN_MODE = _ep.DEFAULT_GLOBAL_HOTKEYS, _ep.DEFAULT_UI_OPEN_MODE
HOTKEY_ACTIONS = _ep.HOTKEY_ACTIONS
apply_pro_settings_live = _ps.apply_pro_settings_live
resolve_engine_settings_store = _ps.resolve_engine_settings_store
snapshot_engine_pro_settings = _ps.snapshot_engine_pro_settings
compat_ok_json, error_response_for = _hu.compat_ok_json, _hu.error_response_for
parse_json_object, reject_null_fields = _hu.parse_json_object, _hu.reject_null_fields
require_empty_json_object, strict_json_response = (
    _hu.require_empty_json_object, _hu.strict_json_response,
)
strict_optional_str, strict_str = _hu.strict_optional_str, _hu.strict_str
validate_catalog_id, validate_str_list = _hu.validate_catalog_id, _hu.validate_str_list
APP_DSX_KEY, APP_ENGINE_KEY = _rl.APP_DSX_KEY, _rl.APP_ENGINE_KEY
DualStoreSnapshot = _rl.DualStoreSnapshot
get_policy_lock, restore_dual_stores, snapshot_dual_stores = (
    _rl.get_policy_lock, _rl.restore_dual_stores, _rl.snapshot_dual_stores,
)

APP_TRAY_KEY: web.AppKey[Any] = web.AppKey("tray", Any)

_WEB_APP_MANIFEST_BODY: str = json.dumps({
    "name": "DS5SenseLink", "short_name": "DS5SenseLink",
    "description": (
        "Local-first DualSense PC Workbench for adaptive triggers, audio haptics and DSX"
    ),
    "start_url": "/", "scope": "/", "display": "standalone",
    "background_color": "#0b1120", "theme_color": "#0b1120",
    "icons": [{"src": "/static/favicon.svg", "sizes": "any", "type": "image/svg+xml"}],
}, separators=(",", ":"))
async def _handle_web_manifest(_request: web.Request) -> web.Response:
    return web.Response(
        text=_WEB_APP_MANIFEST_BODY, content_type="application/manifest+json",
        charset="utf-8", headers={"Cache-Control": "no-cache"})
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
    hid_blk = bool(engine.is_hid_open_blocked()) if hasattr(
        engine, "is_hid_open_blocked") else False
    report = run_diagnostics(
        own_dsx_port=own_port, catalog_games=catalog_games, dongle_telemetry=dongle_tel,
        hid_open_blocked=hid_blk,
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


def _rollback_pro_reset(
    engine: Any,
    prior_settings: dict[str, Any] | None,
    prior_baselines: dict[str, Any],
    disk_snap: DualStoreSnapshot,
) -> None:
    if prior_settings is not None:
        with contextlib.suppress(OSError, ValueError, RuntimeError, AttributeError):
            apply_pro_settings_live(engine, prior_settings, select_default=True, flush=True)
    _ps.restore_engine_baselines(engine, prior_baselines)
    restore_dual_stores(disk_snap)


def _reset_pro_settings_and_easy_chords(engine: Any) -> dict[str, Any]:
    with get_policy_lock(engine):
        prior_settings: dict[str, Any] | None = None
        with contextlib.suppress(OSError, ValueError, RuntimeError, AttributeError):
            prior_settings = snapshot_engine_pro_settings(engine)
        prior_baselines = _ps.snapshot_engine_baselines(engine)
        disk_snap = snapshot_dual_stores(engine)
        try:
            settings: dict[str, Any] = engine.reset_pro_settings()
            get_store = getattr(engine, "get_easy_prefs_store", None)
            if callable(get_store):
                clear_chords = getattr(get_store(), "clear_chords_enabled", None)
                if callable(clear_chords):
                    clear_chords()
        except BaseException:
            _rollback_pro_reset(engine, prior_settings, prior_baselines, disk_snap)
            raise
        return settings


async def _handle_settings_reset(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
        settings = await asyncio.to_thread(_reset_pro_settings_and_easy_chords, engine)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(reset=True, settings=settings)


async def _handle_config_export(request: web.Request) -> web.Response:
    engine, mgr = request.app[APP_ENGINE_KEY], request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        bundle = await asyncio.to_thread(ConfigBackupService(engine, mgr).export_bundle)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": bundle})
async def _handle_config_import(request: web.Request) -> web.Response:
    engine, mgr = request.app[APP_ENGINE_KEY], request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        req = ConfigImportRequest.model_validate(await parse_json_object(request))
        res = await asyncio.to_thread(
            ConfigBackupService(engine, mgr).import_bundle,
            req.bundle, mode=req.mode, dry_run=req.dry_run)
    except (ValidationError, UnsafeTriggerOpcodeError, ValueError, UnicodeDecodeError,
            RecursionError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": res})
async def _handle_doctor_bundle(request: web.Request) -> web.Response:
    engine, mgr = request.app[APP_ENGINE_KEY], request.app.get(APP_CATALOG_MANAGER_KEY)
    if request.query:
        return error_response_for(ValueError("Unexpected query parameter"), status=400)
    try:
        games = mgr.games if mgr is not None else None
        bundle = await asyncio.to_thread(
            _build_support_bundle_sync, engine, _running_dsx_port(request.app), catalog_games=games)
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


class ConnectionPolicyRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    force_override_native: StrictOptBool = None
    auto_profile_enabled: StrictOptBool = None
    simulated_connection_mode: Annotated[
        ConnectionMode | None, BeforeValidator(strict_optional_str)
    ] = None
    direct_hid_yield_games: list[str] | None = Field(default=None, max_length=64)
    toggle_direct_hid_game: str | None = Field(default=None, min_length=1, max_length=64)
    toggle_direct_hid_enabled: StrictOptBool = None

    @model_validator(mode="before")
    @classmethod
    def _reject_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)

    @field_validator("toggle_direct_hid_game", mode="before")
    @classmethod
    def _val_toggle_game(cls, value: Any) -> str | None:
        if value is None:
            return None
        return validate_catalog_id(value, field_name="toggle_direct_hid_game")

    @field_validator("direct_hid_yield_games", mode="before")
    @classmethod
    def _val_yield_games(cls, value: Any) -> list[str] | None:
        if value is None:
            return None
        items = validate_str_list(
            value, field_name="direct_hid_yield_games", min_items=0, max_items=64, max_item_len=64
        )
        return [validate_catalog_id(item, field_name="direct_hid_yield_games") for item in items]

    @model_validator(mode="after")
    def _val_toggle_pair(self) -> ConnectionPolicyRequest:
        if (self.toggle_direct_hid_game is None) != (self.toggle_direct_hid_enabled is None):
            raise ValueError(
                "toggle_direct_hid_game and toggle_direct_hid_enabled must be provided together"
            )
        return self


def _collect_legal_notices_sync() -> dict[str, str]:
    docs = load_legal_documents()
    return {
        "license": docs.get("LICENSE", ""),
        "notice": docs.get("NOTICE", ""),
        "third_party_licenses": docs.get("THIRD_PARTY_LICENSES.txt", ""),
        "combined": format_legal_bundle_text(docs),
    }


async def _handle_legal_notices(request: web.Request) -> web.Response:
    if request.query:
        return error_response_for(ValueError("Unexpected query parameter"), status=400)
    try:
        payload = await asyncio.to_thread(_collect_legal_notices_sync)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(**payload)


def persist_direct_hid_yield_games(engine: Any, snap: Mapping[str, Any] | None = None) -> None:
    """Persist current engine Direct-HID yield games to easy_prefs (propagates OSError)."""
    if snap is not None and "direct_hid_yield_games" in snap:
        games: Any = snap.get("direct_hid_yield_games", ())
    else:
        src = snap if snap is not None else engine.get_snapshot()
        arb = src.get("arbitration", {}) if isinstance(src, Mapping) else {}
        games = arb.get("direct_hid_yield_games", ()) if isinstance(arb, Mapping) else ()
    if not isinstance(games, (list, tuple, set, frozenset)):
        return
    get_chains = getattr(engine, "get_auto_chains", None)
    chains = get_chains() if callable(get_chains) else None
    if chains is not None and callable(
        persist := getattr(chains, "persist_direct_hid_yield_games", None)
    ):
        persist(games)
        return
    get_store = getattr(engine, "get_easy_prefs_store", None)
    if callable(get_store):
        get_store().save_direct_hid_yield_games(games)


def snapshot_engine_yield_folded(engine: Any) -> frozenset[str]:
    get_snap = getattr(engine, "get_snapshot", None)
    snap = get_snap() if callable(get_snap) else {}
    arb = snap.get("arbitration", {}) if isinstance(snap, Mapping) else {}
    raw = arb.get("direct_hid_yield_games", ()) if isinstance(arb, Mapping) else ()
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(str(g).strip().casefold() for g in raw if isinstance(g, str) and g.strip())


def toggle_and_persist_yield_game(engine: Any, game_id: str, enabled: bool) -> dict[str, Any]:
    """Toggle a single game's Direct-HID yield & persist atomically with rollback on error."""
    with get_policy_lock(engine):
        was_enabled = game_id.strip().casefold() in snapshot_engine_yield_folded(engine)
        toggled = False
        try:
            snap: dict[str, Any] = engine.toggle_direct_hid_yield_game(game_id, enabled)
            toggled = True
            persist_direct_hid_yield_games(engine, snap)
        except BaseException:
            if toggled and was_enabled != enabled:
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    engine.toggle_direct_hid_yield_game(game_id, was_enabled)
            raise
        return snap


def clear_yield_games_atomic(engine: Any, to_clear: Sequence[str]) -> bool:
    """Disable & persist a list of Direct-HID yield games atomically, rolling back on error."""
    if not to_clear:
        return False
    with get_policy_lock(engine):
        snap: Any = None
        toggled: list[str] = []
        try:
            for gid in to_clear:
                snap = engine.toggle_direct_hid_yield_game(gid, False)
                toggled.append(gid)
            persist_direct_hid_yield_games(engine, snap)
        except BaseException:
            for gid in reversed(toggled):
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    engine.toggle_direct_hid_yield_game(gid, True)
            raise
        return True


async def await_shielded_drain(fut: asyncio.Future[Any]) -> None:
    """Await a shielded cleanup task to completion, never swallowing cancellation."""
    if fut.done():
        return
    try:
        await asyncio.shield(fut)
    except asyncio.CancelledError:
        await await_shielded_drain(fut)
        raise


async def _rollback_fresh_install_body(
    inst: Any, mod_id: str, inst_task: asyncio.Future[Any]
) -> None:
    installed = False
    with contextlib.suppress(Exception):
        installed = (await inst_task) is not None
    if installed:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(inst.uninstall_mod, mod_id)


async def install_staged_zip_shielded(
    inst: Any, mod_id: str, target_dir: Any, *, game_id: str, expected_zip_sha256: str | None
) -> Any:
    """Run install_staged_zip shielded; drain and uninstall fresh mod on cancellation/abort."""
    inst_task: asyncio.Future[Any] = asyncio.ensure_future(
        asyncio.to_thread(
            inst.install_staged_zip, mod_id, target_dir,
            game_id=game_id, expected_zip_sha256=expected_zip_sha256,
        )
    )
    try:
        return await asyncio.shield(inst_task)
    except BaseException:
        failed_already = (
            inst_task.done() and not inst_task.cancelled() and inst_task.exception() is not None
        )
        if not failed_already:
            rb = asyncio.create_task(_rollback_fresh_install_body(inst, mod_id, inst_task))
            await await_shielded_drain(rb)
        raise


async def rollback_smart_yield(
    engine: Any, inst: Any, mod_id: str, game_id: str,
    prior_y: frozenset[str], y_task: asyncio.Future[Any], *, fresh_install: bool,
) -> None:
    """Drain in-flight smart-install yield toggle, revert newly added yield, uninstall fresh mod."""
    y_ok = False
    with contextlib.suppress(Exception):
        await y_task
        y_ok = True
    if y_ok:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(revert_yield_games_sync, engine, [game_id], prior_y)
    if fresh_install:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(inst.uninstall_mod, mod_id)


def revert_yield_games_sync(
    engine: Any, targets: Sequence[str], prior_folded: frozenset[str]
) -> None:
    """Best-effort rollback of newly added Direct-HID yield games."""
    to_revert = [gid for gid in targets if gid.strip().casefold() not in prior_folded]
    if not to_revert:
        return
    with get_policy_lock(engine):
        snap: Any = None
        for gid in reversed(to_revert):
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                snap = engine.toggle_direct_hid_yield_game(gid, False)
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            persist_direct_hid_yield_games(engine, snap)


def sync_auto_profile_to_settings(engine: Any, auto_v: bool) -> None:
    """Persist Easy Mode auto_profile_enabled into settings.json['connection_policy']."""
    persist = getattr(engine, "persist_pro_feature_config", None)
    if not callable(persist):
        return
    existing: dict[str, Any] = {}
    with contextlib.suppress(OSError, ValueError, RuntimeError):
        loaded = resolve_engine_settings_store(engine).load().get("connection_policy")
        if isinstance(loaded, dict):
            existing = dict(loaded)
    arb = engine.get_snapshot().get("arbitration", {})
    force_val = (
        bool(arb["force_override_native"])
        if isinstance(arb, Mapping) and "force_override_native" in arb
        else bool(existing.get("force_override_native", False))
    )
    persist(
        "connection_policy",
        {**existing, "auto_profile_enabled": auto_v, "force_override_native": force_val},
    )


def _persist_connection_policy_flags(
    engine: DualSenseWorkbenchEngine, arb: dict[str, Any], req: ConnectionPolicyRequest
) -> None:
    persist = getattr(engine, "persist_pro_feature_config", None)
    if callable(persist):
        existing: dict[str, Any] = {}
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            loaded = resolve_engine_settings_store(engine).load().get("connection_policy")
            if isinstance(loaded, dict):
                existing = dict(loaded)
        auto_val = (
            bool(arb["auto_profile_enabled"])
            if "auto_profile_enabled" in arb
            else (
                req.auto_profile_enabled
                if req.auto_profile_enabled is not None
                else bool(existing.get("auto_profile_enabled", True))
            )
        )
        force_val = (
            bool(arb["force_override_native"])
            if "force_override_native" in arb
            else (
                req.force_override_native
                if req.force_override_native is not None
                else bool(existing.get("force_override_native", False))
            )
        )
        persist(
            "connection_policy",
            {**existing, "auto_profile_enabled": auto_val, "force_override_native": force_val},
        )
    if req.auto_profile_enabled is not None and callable(
        get_store := getattr(engine, "get_easy_prefs_store", None)
    ):
        store = get_store()
        has_snap = hasattr(store, "snapshot_raw_bytes")
        raw_ep = store.snapshot_raw_bytes() if has_snap else None
        em = store.load().get("easy_mode") if (not has_snap or raw_ep is not None) else None
        if isinstance(em, dict) and em.get("auto_adapt") != req.auto_profile_enabled:
            store.save_easy_mode(
                preset=str(em["preset"]),
                trigger_strength_pct=int(em["trigger_strength_pct"]),
                haptics_strength_pct=int(em["haptics_strength_pct"]),
                auto_adapt=req.auto_profile_enabled,
                prev_eco_throttle=em.get("prev_eco_throttle"),
                prev_pg_enabled=em.get("prev_pg_enabled"),
            )


def _snapshot_policy_prior(
    engine: DualSenseWorkbenchEngine, req: ConnectionPolicyRequest
) -> tuple[bool | None, ConnectionMode | None, list[str] | None, bool | None]:
    prior_arb = engine.get_snapshot().get("arbitration", {})
    p_force = (
        prior_arb.get("force_override_native") if req.force_override_native is not None else None
    )
    p_mode: ConnectionMode | None = (
        prior_arb.get("connection_mode") if req.simulated_connection_mode is not None else None
    )
    need_games = req.direct_hid_yield_games is not None or req.toggle_direct_hid_game is not None
    p_games: list[str] | None = (
        list(prior_arb.get("direct_hid_yield_games", ())) if need_games else None
    )
    p_auto = (
        prior_arb.get("auto_profile_enabled") if req.auto_profile_enabled is not None else None
    )
    return p_force, p_mode, p_games, p_auto


def _rollback_connection_policy(
    engine: DualSenseWorkbenchEngine,
    *,
    prior_force: bool | None,
    prior_mode: ConnectionMode | None,
    prior_games: list[str] | None,
    prior_auto: bool | None,
    did_auto: bool,
    persisted_yield: bool,
    disk_snap: DualStoreSnapshot | None = None,
) -> None:
    if prior_force is not None or prior_mode is not None or prior_games is not None:
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            engine.set_connection_policy(
                force_override_native=prior_force,
                simulated_connection_mode=prior_mode,
                direct_hid_yield_games=prior_games,
            )
    if did_auto and prior_auto is not None:
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            engine.set_auto_profile_enabled(prior_auto)
    if persisted_yield and prior_games is not None:
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            persist_direct_hid_yield_games(engine, {"direct_hid_yield_games": prior_games})
    if disk_snap is not None:
        restore_dual_stores(disk_snap)


def _apply_connection_policy(
    engine: DualSenseWorkbenchEngine, req: ConnectionPolicyRequest
) -> dict[str, Any]:
    with get_policy_lock(engine):
        prior_force, prior_mode, prior_games, prior_auto = _snapshot_policy_prior(engine, req)
        disk_snap = snapshot_dual_stores(engine)
        did_auto, persisted_yield = False, False
        try:
            arb = engine.set_connection_policy(
                force_override_native=req.force_override_native,
                simulated_connection_mode=req.simulated_connection_mode,
                direct_hid_yield_games=req.direct_hid_yield_games,
            )
            if req.toggle_direct_hid_game is not None and req.toggle_direct_hid_enabled is not None:
                toggled = engine.toggle_direct_hid_yield_game(
                    req.toggle_direct_hid_game, req.toggle_direct_hid_enabled
                )
                arb = (
                    toggled["arbitration"]
                    if isinstance(toggled.get("arbitration"), dict)
                    else toggled
                )
            if req.auto_profile_enabled is not None:
                engine.set_auto_profile_enabled(req.auto_profile_enabled)
                did_auto = True
                arb = engine.get_snapshot()["arbitration"]
            if req.direct_hid_yield_games is not None or req.toggle_direct_hid_game is not None:
                persist_direct_hid_yield_games(engine, arb)
                persisted_yield = True
            if req.auto_profile_enabled is not None or req.force_override_native is not None:
                _persist_connection_policy_flags(engine, arb, req)
        except BaseException:
            _rollback_connection_policy(
                engine,
                prior_force=prior_force,
                prior_mode=prior_mode,
                prior_games=prior_games,
                prior_auto=prior_auto,
                did_auto=did_auto,
                persisted_yield=persisted_yield,
                disk_snap=disk_snap,
            )
            raise
        return arb


async def _handle_connection_policy(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ConnectionPolicyRequest.model_validate(
            await parse_json_object(request, allow_empty=True)
        )
        arb = await asyncio.to_thread(_apply_connection_policy, engine, req)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": arb})


class DsxConfigRequest(BaseModel):
    """Strict request schema for POST /api/dsx/config (QWF-03 configurable UDP lease TTL)."""
    model_config = ConfigDict(frozen=True, extra="forbid")
    ttl_seconds: float
    @model_validator(mode="before")
    @classmethod
    def _reject_nulls_and_bools(cls, data: Any) -> Any:
        cleaned = reject_null_fields(data)
        if isinstance(cleaned, Mapping) and "ttl_seconds" in cleaned:
            raw = cleaned["ttl_seconds"]
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                raise ValueError("ttl_seconds must be a finite number")
        return cleaned
def _apply_dsx_config_sync(engine: Any, dsx: DsxUdpServer | None, ttl: float) -> dict[str, Any]:
    from dualsense_bridge.mods._dsx_codec import _validate_ttl_seconds
    validated = _validate_ttl_seconds(ttl)
    with get_policy_lock(engine):
        prev_ttl = float(dsx.ttl_seconds if dsx is not None else engine.get_dsx_ttl_seconds())
        disk_snap = snapshot_dual_stores(engine)
        try:
            if dsx is not None:
                dsx.set_ttl_seconds(validated)
            engine.set_dsx_ttl_seconds(validated)
            engine.persist_pro_feature_config("dsx_udp", {"ttl_seconds": validated})
        except BaseException:
            if dsx is not None:
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    dsx.set_ttl_seconds(prev_ttl)
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                engine.set_dsx_ttl_seconds(prev_ttl)
            restore_dual_stores(disk_snap)
            raise
        stats = (dsx.get_stats() if dsx is not None
                 else {"running": False, "ttl_seconds": validated, "sticky_ttl": validated == 0.0})
        return {"ttl_seconds": validated, "sticky_ttl": validated == 0.0, "stats": stats}
async def _handle_dsx_config(request: web.Request) -> web.Response:
    engine, dsx = request.app[APP_ENGINE_KEY], request.app.get(APP_DSX_KEY)
    try:
        req = DsxConfigRequest.model_validate(await parse_json_object(request))
        data = await asyncio.to_thread(_apply_dsx_config_sync, engine, dsx, req.ttl_seconds)
    except (ValidationError, ValueError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return strict_json_response({"ok": True, "data": data})
def register_ops_routes(app: web.Application) -> None:
    """Attach FEAT-001 settings reset, FEAT-002 support bundle, backup, prefs & legal notices."""
    app[APP_TRAY_KEY] = [None]
    app.router.add_get("/manifest.webmanifest", _handle_web_manifest)
    app.router.add_get("/api/legal/notices", _handle_legal_notices)
    app.router.add_get("/api/settings", _handle_settings_get)
    app.router.add_post("/api/settings/reset", _handle_settings_reset)
    app.router.add_get("/api/config/export", _handle_config_export)
    app.router.add_post("/api/config/import", _handle_config_import)
    app.router.add_get("/api/doctor/bundle", _handle_doctor_bundle)
    app.router.add_get("/api/desktop-prefs", _handle_desktop_prefs_get)
    app.router.add_post("/api/desktop-prefs", _handle_desktop_prefs_post)
    app.router.add_post("/api/connection/policy", _handle_connection_policy)
    app.router.add_post("/api/dsx/config", _handle_dsx_config)
__all__ = [
    "APP_TRAY_KEY", "ConfigImportRequest", "ConnectionPolicyRequest", "DesktopPrefsRequest",
    "DsxConfigRequest", "DualStoreSnapshot", "await_shielded_drain", "clear_yield_games_atomic",
    "get_policy_lock", "install_staged_zip_shielded", "persist_direct_hid_yield_games",
    "register_ops_routes", "restore_dual_stores", "revert_yield_games_sync",
    "rollback_smart_yield", "snapshot_dual_stores", "snapshot_engine_yield_folded",
    "sync_auto_profile_to_settings", "toggle_and_persist_yield_game",
]
