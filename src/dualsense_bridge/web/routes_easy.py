"""Web REST routes for Simple («Простой») Mode & Plug-and-Play automation (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import time
import zipfile
import zlib
from collections.abc import Mapping
from typing import Any

from aiohttp import ClientError, web
from pydantic import ValidationError

import dualsense_bridge.web._easy_models as _em
import dualsense_bridge.web.http_utils as _hu
import dualsense_bridge.web.routes_catalog as _rc
import dualsense_bridge.web.routes_live as _rl
import dualsense_bridge.web.routes_mods as _rm
import dualsense_bridge.web.routes_ops as _ro
from dualsense_bridge.core._runtime._auto_chains import AutoAutomationChains
from dualsense_bridge.core._runtime._easy_preset import (
    EasyPresetController,
    get_autostart_audit,
    get_autostart_enabled,
    set_autostart_enabled,
)
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.game_scanner import scan_installed_games, validate_safe_scan_dir
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry, sanitize_mod_id
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.web.routes_fw2 import apply_chords_enabled_sync

APP_CATALOG_MANAGER_KEY = _rc.APP_CATALOG_MANAGER_KEY
APP_ENGINE_KEY, APP_UNKNOWN_TRACKER_KEY = _rl.APP_ENGINE_KEY, _rl.APP_UNKNOWN_TRACKER_KEY
def _parse_force_conflicts(request: web.Request) -> bool:
    if set(request.query.keys()) - {"force_conflicts"}:
        raise ValueError("Unexpected query parameter")
    vals = request.query.getall("force_conflicts", [])
    if len(vals) > 1:
        raise ValueError("Duplicate query parameter: force_conflicts")
    low = vals[0].strip().lower() if vals else "0"
    if low in ("1", "true", "0", "false"):
        return low in ("1", "true")
    raise ValueError("force_conflicts must be 0, 1, true, or false")
def _read_autostart_audit() -> dict[str, object]:
    audit = dict(get_autostart_audit())
    audit["enabled"] = bool(get_autostart_enabled())
    return audit
def _resolve_status_conflicts(
    engine: Any, chains: AutoAutomationChains, mgr: CatalogManager, *,
    force: bool = False, explicit_mock: bool = False,
) -> dict[str, object]:
    raw = (
        chains.get_cached_conflicts() if (engine.is_mock and explicit_mock)
        else chains.evaluate_debounced_conflicts(
            now=time.monotonic(), force=force, catalog_games=mgr.games))
    return _em.format_conflicts(raw, mgr.games)
def _collect_easy_status_sync(app: web.Application, force_c: bool) -> dict[str, object]:
    engine, mgr = app[APP_ENGINE_KEY], app[APP_CATALOG_MANAGER_KEY]
    easy_ctrl, chains = engine.get_easy_controller(), engine.get_auto_chains()
    cat, inst = app[_rm.APP_MOD_CATALOG_KEY], app[_rm.APP_MOD_INSTALLER_KEY]
    snap = engine.get_snapshot()
    d_tel = snap.get("ds5_dongle") if isinstance(snap.get("ds5_dongle"), Mapping) else None
    dongle = _em.build_dongle_payload(cat, telemetry=d_tel)
    exp = bool(snap.get("explicit_mock", False))
    conflicts = _resolve_status_conflicts(engine, chains, mgr, force=force_c, explicit_mock=exp)
    audit, scan_dirs = _read_autostart_audit(), _rc.get_cached_user_scan_dirs(app, mgr)
    ignored = engine.get_easy_prefs_store().get_ignored_exes()
    arb = snap.get("arbitration", {})
    fg_exe = arb.get("foreground_exe") if isinstance(arb, Mapping) else None
    active_gid = arb.get("active_game_id") if isinstance(arb, Mapping) else None
    inst_ids = frozenset(str(r.get("mod_id", "")) for r in inst.list_installed())
    sugg_raw = chains.get_active_mod_suggestion()
    if isinstance(active_gid, str) and active_gid and (
        sugg_raw is None or sugg_raw.get("game_id") != active_gid
    ):
        active_game = next((g for g in mgr.games if g.game_id == active_gid), None)
        sugg_raw = chains.evaluate_mod_suggestion(
            active_game=active_game, mod_catalog=cat, installed_mod_ids=inst_ids)
    unknown = app[APP_UNKNOWN_TRACKER_KEY].observe(fg_exe, active_gid, extra_ignored=ignored)
    return {
        "easy": _em.build_easy_payload(engine, easy_ctrl, snapshot=snap), "dongle": dongle,
        "is_mock": bool(snap.get("is_mock", engine.is_mock)), "explicit_mock": exp,
        "connected": bool(snap.get("connected", False)), "conflicts": conflicts,
        "autostart": audit, "autostart_enabled": bool(audit["enabled"]),
        "board_revision": snap.get("board_revision"),
        "manual_pause": bool(snap.get("manual_pause", False)),
        "dock_sleep_active": bool(snap.get("dock_sleep_active", False)),
        "ignored_exes": list(ignored), "unknown_game_candidate": unknown,
        "mod_suggestion": _em.format_mod_suggestion(sugg_raw, cat, inst_ids),
        "scan_dirs_count": len(scan_dirs)}
async def _collect_easy_status_fields(request: web.Request, force_c: bool) -> dict[str, object]:
    return await asyncio.to_thread(_collect_easy_status_sync, request.app, force_c)
async def _handle_easy_status(request: web.Request) -> web.Response:
    try:
        force_c = _parse_force_conflicts(request)
    except ValueError as exc:
        return _hu.error_response_for(exc, status=400)
    try:
        return _hu.compat_ok_json(**(await _collect_easy_status_fields(request, force_c)))
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
def _apply_easy_preset_sync(
    engine: Any, req: _em.EasyPresetRequest, auto_v: bool | None
) -> dict[str, object]:
    with _ro.get_policy_lock(engine):
        easy_ctrl: EasyPresetController = engine.get_easy_controller()
        vals = (req.preset, req.trigger_strength, req.haptics_strength, auto_v)
        if any(v is not None for v in vals):
            easy_ctrl.apply_preset(
                req.preset, trigger_strength_pct=req.trigger_strength,
                haptics_strength_pct=req.haptics_strength, auto_adapt=auto_v)
            if auto_v is not None:
                _ro.sync_auto_profile_to_settings(engine, auto_v)
        if req.chords_enabled is not None:
            apply_chords_enabled_sync(engine, req.chords_enabled)
        return _em.build_easy_payload(engine, easy_ctrl)
async def _handle_easy_preset(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = _em.EasyPresetRequest.model_validate(await _hu.parse_json_object(request))
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return _hu.error_response_for(exc, status=400)
    auto_v = req.auto_profile_enabled if req.auto_profile_enabled is not None else req.auto_adapt
    try:
        easy_payload = await asyncio.to_thread(_apply_easy_preset_sync, engine, req, auto_v)
    except (ValueError, OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=400 if isinstance(exc, ValueError) else 503)
    return _hu.compat_ok_json(easy=easy_payload)
async def _handle_easy_feel_test(request: web.Request) -> web.Response:
    try:
        await _hu.require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return _hu.error_response_for(exc, status=400)
    try:
        eng = request.app[APP_ENGINE_KEY]
        easy_ctrl: EasyPresetController = await asyncio.to_thread(eng.get_easy_controller)
        res = await asyncio.to_thread(easy_ctrl.run_feel_test)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    fired = bool(res.get("triggered", False))
    return _hu.compat_ok_json(
        fired=fired, triggered=fired, reason=str(res.get("reason", "ok")),
        preset=str(res.get("preset", easy_ctrl.get_state().preset)))
async def _handle_easy_games_smart(request: web.Request) -> web.Response:
    try:
        games, count = await asyncio.to_thread(
            _em.collect_smart_games, request.app, request.app[APP_ENGINE_KEY])
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(games=games, scan_dirs_count=count)
async def _handle_easy_learn_game(request: web.Request) -> web.Response:
    mgr, tracker = request.app[APP_CATALOG_MANAGER_KEY], request.app[APP_UNKNOWN_TRACKER_KEY]
    try:
        req = _em.LearnGameRequest.model_validate(await _hu.parse_json_object(request))
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return _hu.error_response_for(exc, status=400)
    mode = req.resolved_mode
    if mode == "ignore":
        try:
            store = request.app[APP_ENGINE_KEY].get_easy_prefs_store()
            await asyncio.to_thread(store.add_ignored_exe, req.exe_name)
        except ValueError as exc:
            return _hu.error_response_for(exc, status=400)
        except OSError as exc:
            return _hu.error_response_for(exc, status=503)
        tracker.mark_learned(req.exe_name, ignored=True)
        return _hu.compat_ok_json(learned=True, ignored=True, exe_name=req.exe_name, mode=mode)
    prof, pt_mode, native_usb, cat_name = _em.LEARN_MODE_SPECS[mode]
    payload: dict[str, Any] = {
        "title": req.title or pathlib.Path(req.exe_name).stem, "exe_names": [req.exe_name],
        "profile_id": prof, "passthrough_mode": pt_mode,
        "native_dualsense_usb": native_usb, "category": cat_name}
    try:
        saved = await asyncio.to_thread(mgr.upsert_user_game, payload)
    except (ValidationError, ValueError) as exc:
        return _hu.error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    tracker.mark_learned(req.exe_name, ignored=False)
    return _hu.compat_ok_json(learned=True, ignored=False, mode=mode, game=saved)
async def _handle_easy_dismiss_mod_hint(request: web.Request) -> web.Response:
    try:
        req = _em.DismissModHintRequest.model_validate(await _hu.parse_json_object(request))
        eng = request.app[APP_ENGINE_KEY]
        chains: AutoAutomationChains = await asyncio.to_thread(eng.get_auto_chains)
        await asyncio.to_thread(chains.dismiss_mod_suggestion, req.game_id)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return _hu.error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(dismissed=True, game_id=req.game_id)
async def _handle_easy_autostart_get(request: web.Request) -> web.Response:
    del request
    try:
        return _hu.compat_ok_json(**(await asyncio.to_thread(_read_autostart_audit)))
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
async def _handle_easy_autostart_post(request: web.Request) -> web.Response:
    try:
        req = _em.AutostartRequest.model_validate(await _hu.parse_json_object(request))
        bound = _hu._expected_server_port(request)
        d_port = bound if isinstance(bound, int) and 1 <= bound <= 65535 and bound != 3240 else 8765
        enabled = await asyncio.to_thread(
            set_autostart_enabled, req.enabled, port=d_port if req.port is None else req.port)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return _hu.error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(enabled=bool(enabled))
async def _handle_scan_dirs_get(request: web.Request) -> web.Response:
    mgr = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        dirs = await asyncio.to_thread(_rc.get_cached_user_scan_dirs, request.app, mgr)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(dirs=[_em.public_scan_dir(d) for d in dirs])
_validate_easy_scan_dir = validate_safe_scan_dir
async def _handle_scan_dirs_post(request: web.Request) -> web.Response:
    mgr = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        req = _em.ScanDirAddRequest.model_validate(await _hu.parse_json_object(request))
        await asyncio.to_thread(validate_safe_scan_dir, req.path)
        dirs = await asyncio.to_thread(mgr.add_user_scan_dir, req.path)
        _rc.invalidate_scan_dirs_cache(request.app)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return _hu.error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(dirs=[_em.public_scan_dir(d) for d in dirs])
def _delete_scan_dir_sync(mgr: CatalogManager, req: _em.ScanDirDeleteRequest) -> list[str]:
    if req.id is not None:
        match = next((d for d in mgr.list_user_scan_dirs() if _em.scan_dir_id(d) == req.id), None)
        if match is None:
            raise KeyError("Scan directory not found")
        return mgr.remove_user_scan_dir(match)
    return mgr.remove_user_scan_dir(req.path or "")
async def _handle_scan_dirs_delete(request: web.Request) -> web.Response:
    mgr = request.app[APP_CATALOG_MANAGER_KEY]
    try:
        req = _em.ScanDirDeleteRequest.model_validate(await _hu.parse_json_object(request))
        dirs = await asyncio.to_thread(_delete_scan_dir_sync, mgr, req)
        _rc.invalidate_scan_dirs_cache(request.app)
    except KeyError as exc:
        return _hu.error_response_for(exc, status=404)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return _hu.error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(dirs=[_em.public_scan_dir(d) for d in dirs])

def _resolve_server_game_dir(mgr: CatalogManager, game_id: str) -> pathlib.Path:
    installed = scan_installed_games(catalog=mgr.games, user_scan_dirs=mgr.list_user_scan_dirs())
    matched = next((g for g in installed if g.game_id == game_id), None)
    if matched is None:
        raise FileNotFoundError(f"Installed game not found: {game_id}")
    return pathlib.Path(matched.install_dir)
async def _run_smart_install(
    entry: ModCatalogEntry, req: _em.SmartModInstallRequest, target_dir: pathlib.Path,
    dl: ModDownloader, inst: ModInstaller, cat: ModCatalog,
) -> tuple[dict[str, object], str, bool]:
    already = any(r.get("mod_id") == entry.id for r in await asyncio.to_thread(inst.list_installed))
    if already and req.update and entry.tier == "github_release":
        rec = await inst.atomic_update_mod(
            entry.id, dl, target_game_dir=target_dir, game_id=req.game_id, catalog=cat)
        return rec.to_public_dict(), "updated", False
    if not any(r.get("mod_id") == entry.id for r in await asyncio.to_thread(dl.list_staged)):
        if entry.tier != "github_release":
            raise ValueError("NexusMods mod must be staged via .zip drop-in before installing")
        await dl.download_mod(entry.id)
    if already:
        rec = await inst.atomic_reinstall_staged_zip(
            entry.id, target_dir, game_id=req.game_id,
            expected_zip_sha256=entry.pinned_sha256, catalog=cat)
        return rec.to_public_dict(), ("updated" if req.update else "installed"), False
    rec = await asyncio.to_thread(
        inst.install_staged_zip, entry.id, target_dir,
        game_id=req.game_id, expected_zip_sha256=entry.pinned_sha256)
    return rec.to_public_dict(), "installed", True


async def _activate_smart_yield(
    engine: Any, inst: ModInstaller, entry: ModCatalogEntry, game_id: str, *, fresh_install: bool
) -> None:
    try:
        await asyncio.to_thread(_ro.toggle_and_persist_yield_game, engine, game_id, True)
    except BaseException:
        if fresh_install:
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                await asyncio.shield(asyncio.to_thread(inst.uninstall_mod, entry.id))
        raise
async def _handle_mods_smart_install(request: web.Request) -> web.Response:
    engine, mgr = request.app[APP_ENGINE_KEY], request.app[APP_CATALOG_MANAGER_KEY]
    cat, dl = request.app[_rm.APP_MOD_CATALOG_KEY], request.app[_rm.APP_MOD_DOWNLOADER_KEY]
    inst = request.app[_rm.APP_MOD_INSTALLER_KEY]
    try:
        req = _em.SmartModInstallRequest.model_validate(await _hu.parse_json_object(request))
        entry = await asyncio.to_thread(cat.get, req.mod_id)
        if not entry.games or req.game_id not in entry.games:
            raise ValueError(f"Mod {entry.id} does not target game {req.game_id}")
        if (entry.bridge_mode == "hardware_dongle" or entry.requires_manual_exec
                or entry.asset_type.lower() != "zip"):
            raise ValueError(f"Mod {entry.id} requires manual installation")
        tdir = await asyncio.to_thread(_resolve_server_game_dir, mgr, req.game_id)
        pub, status, fresh = await _run_smart_install(entry, req, tdir, dl, inst, cat)
        yield_on = entry.bridge_mode == "direct_hid_yield"
        if yield_on:
            await _activate_smart_yield(engine, inst, entry, req.game_id, fresh_install=fresh)
    except (KeyError, FileNotFoundError) as exc:
        return _hu.error_response_for(exc, status=404)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return _hu.error_response_for(exc, status=400)
    except (zipfile.BadZipFile, zlib.error, NotImplementedError):
        return _hu.error_json("Invalid or corrupted ZIP archive", status=400)
    except TimeoutError:
        return _hu.error_json(
            "Upstream download request timed out", status=504, error_code="UPSTREAM_TIMEOUT")
    except ClientError as exc:
        return _hu.error_response_for(exc, status=502)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(**pub, status=status, direct_hid_yield_enabled=yield_on)

async def _handle_mods_health(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    if set(request.query.keys()) - {"mod_id"}:
        return _hu.error_json("Unexpected query parameter", status=400)
    mids = request.query.getall("mod_id", [])
    if len(mids) > 1:
        return _hu.error_json("Duplicate query parameter: mod_id", status=400)
    try:
        mod_id = sanitize_mod_id(mids[0]) if mids else None
        arb = (await asyncio.to_thread(engine.get_snapshot)).get("arbitration", {})
        y_games = arb.get("direct_hid_yield_games", []) if isinstance(arb, Mapping) else []
        statuses = await asyncio.to_thread(
            request.app[_rm.APP_MOD_INSTALLER_KEY].verify_installed_health,
            mod_id, catalog=request.app[_rm.APP_MOD_CATALOG_KEY],
            direct_hid_yield_games=y_games, dsx_udp_running=_em.dsx_is_running(request.app))
    except ValueError as exc:
        return _hu.error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(items=[s.to_public_dict() for s in statuses])

async def _handle_mods_updates(request: web.Request) -> web.Response:
    try:
        items = await asyncio.to_thread(
            _em.collect_mod_updates,
            request.app[_rm.APP_MOD_CATALOG_KEY], request.app[_rm.APP_MOD_INSTALLER_KEY])
    except (OSError, RuntimeError) as exc:
        return _hu.error_response_for(exc, status=503)
    return _hu.compat_ok_json(items=items)
def register_easy_routes(app: web.Application) -> None:
    """Attach Simple-mode Plug-and-Play & smart Mod Hub routes to the local aiohttp app."""
    app[APP_UNKNOWN_TRACKER_KEY] = _em.UnknownGameTracker()
    routes = (
        ("GET", "/api/easy/status", _handle_easy_status),
        ("POST", "/api/easy/preset", _handle_easy_preset),
        ("POST", "/api/easy/feel-test", _handle_easy_feel_test),
        ("GET", "/api/easy/games/smart", _handle_easy_games_smart),
        ("POST", "/api/easy/learn-game", _handle_easy_learn_game),
        ("POST", "/api/easy/dismiss-mod-hint", _handle_easy_dismiss_mod_hint),
        ("GET", "/api/easy/autostart", _handle_easy_autostart_get),
        ("POST", "/api/easy/autostart", _handle_easy_autostart_post),
        ("GET", "/api/easy/scan-dirs", _handle_scan_dirs_get),
        ("POST", "/api/easy/scan-dirs", _handle_scan_dirs_post),
        ("DELETE", "/api/easy/scan-dirs", _handle_scan_dirs_delete),
        ("POST", "/api/mods/smart-install", _handle_mods_smart_install),
        ("GET", "/api/mods/health", _handle_mods_health),
        ("GET", "/api/mods/updates", _handle_mods_updates))
    for method, path, fn in routes:
        app.router.add_route(method, path, fn)
__all__ = ["APP_UNKNOWN_TRACKER_KEY", "register_easy_routes"]
