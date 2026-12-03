"""Web REST routes for Feature Wave 2: Hardware Deck, Power Guardian, LED, Health Lab & DSU."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import sys
from typing import Annotated, Any, Literal

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

import dualsense_bridge.web.routes_mods as _rm
from dualsense_bridge import __version__
from dualsense_bridge.core._runtime._easy_preset import PlaygroundSensation
from dualsense_bridge.core.hardware_deck import DeckAction
from dualsense_bridge.core.health_bench import ActuatorBenchStep
from dualsense_bridge.core.led_effects import DynamicLightbarMode
from dualsense_bridge.doctor.actions import DoctorActionId, execute_doctor_action
from dualsense_bridge.doctor.checks import run_diagnostics
from dualsense_bridge.doctor.report_export import build_doctor_export_bundle
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.telemetry.dsu_server import (
    DSU_DEFAULT_HOST,
    DSU_DEFAULT_PORT,
    DSU_FORBIDDEN_PORT,
)
from dualsense_bridge.web.http_utils import (
    StrictBool,
    StrictInt,
    StrictOptBool,
    StrictOptFloat,
    StrictOptInt,
    compat_ok_json,
    error_json,
    error_response_for,
    parse_json_object,
    reject_null_fields,
    require_empty_json_object,
    strict_optional_str,
    strict_str,
    validate_catalog_id,
    validate_safe_text,
)
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY

DeckDirectAction = Literal[
    "toggle_mic_mute", "toggle_master_mute", "volume_up", "volume_down", "set_volume"
]


def _validate_dsu_host(value: Any) -> str:
    clean = validate_safe_text(
        value, field_name="host", min_len=1, max_len=64, require_non_blank=True
    ).strip()
    if "%" in clean:
        raise ValueError("DSU host must not contain an IPv6 zone identifier")
    if clean.lower() == "localhost":
        return clean
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError("DSU host must be a loopback address") from exc
    if not ip.is_loopback or getattr(ip, "ipv4_mapped", None) is not None:
        raise ValueError("DSU host must be a loopback address")
    return clean


class HardwareDeckConfigPatchRequest(BaseModel):
    """Strict partial-patch request for Hardware Mute & Edge Control Deck config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictOptBool = None
    mute_short_action: Annotated[DeckAction | None, BeforeValidator(strict_optional_str)] = None
    mute_long_action: Annotated[DeckAction | None, BeforeValidator(strict_optional_str)] = None
    mute_long_press_ms: StrictOptInt = Field(default=None, ge=300, le=3000)
    sync_mute_led: StrictOptBool = None
    edge_fn_volume_enabled: StrictOptBool = None
    edge_fn_vol_step: StrictOptFloat = Field(default=None, ge=0.01, le=0.25)
    edge_paddle_left_action: Annotated[
        DeckAction | None, BeforeValidator(strict_optional_str)
    ] = None
    edge_paddle_right_action: Annotated[
        DeckAction | None, BeforeValidator(strict_optional_str)
    ] = None
    chords_enabled: StrictOptBool = None

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


class HardwareDeckActionRequest(BaseModel):
    """Strict request for direct Hardware Deck Core Audio actions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action: Annotated[DeckDirectAction, BeforeValidator(strict_str)]
    level: StrictOptFloat = Field(default=None, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _check_level_rules(self) -> HardwareDeckActionRequest:
        if self.action == "set_volume" and self.level is None:
            raise ValueError("level is required when action is 'set_volume'")
        if self.action in ("toggle_mic_mute", "toggle_master_mute") and self.level is not None:
            raise ValueError(f"level is not allowed when action is '{self.action}'")
        if (
            self.action in ("volume_up", "volume_down")
            and self.level is not None
            and self.level <= 0.0
        ):
            raise ValueError("level step must be > 0.0")
        return self


class PowerGuardianConfigPatchRequest(BaseModel):
    """Strict partial-patch request for Power Guardian config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictOptBool = None
    idle_trigger_disarm_enabled: StrictOptBool = None
    idle_disarm_seconds: StrictOptFloat = Field(default=None, ge=10.0, le=7200.0)
    auto_eco_throttle_enabled: StrictOptBool = None
    eco_battery_threshold_pct: StrictOptInt = Field(default=None, ge=5, le=50)
    eco_hysteresis_pct: StrictOptInt = Field(default=None, ge=5, le=25)
    eco_motor_power_reduction: StrictOptInt = Field(default=None, ge=0, le=255)
    battery_fuel_bar_enabled: StrictOptBool = None
    auto_bt_disconnect_minutes: StrictOptInt = Field(default=None, ge=0, le=180)
    low_battery_heartbeat_enabled: StrictOptBool = None

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)

    @model_validator(mode="after")
    def _check_disconnect_minutes(self) -> PowerGuardianConfigPatchRequest:
        mins = self.auto_bt_disconnect_minutes
        if mins is not None and mins != 0 and mins < 5:
            raise ValueError("auto_bt_disconnect_minutes must be 0 or in [5, 180]")
        return self


class LedEffectsConfigPatchRequest(BaseModel):
    """Strict partial-patch request for Dynamic Lightbar config."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    mode: Annotated[DynamicLightbarMode | None, BeforeValidator(strict_optional_str)] = None
    brightness: StrictOptFloat = Field(default=None, ge=0.1, le=1.0)
    bt_max_hz: StrictOptFloat = Field(default=None, ge=1.0, le=10.0)
    usb_max_hz: StrictOptFloat = Field(default=None, ge=1.0, le=60.0)
    min_channel_delta: StrictOptInt = Field(default=None, ge=1, le=32)

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


class ActuatorBenchRequest(BaseModel):
    """Strict request for read-only-safe Controller Health Lab actuator bench."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    step: Annotated[ActuatorBenchStep, BeforeValidator(strict_str)]


class DsuStartRequest(BaseModel):
    """Strict request for starting or reconfiguring the loopback DSU Motion UDP server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    host: Annotated[str, BeforeValidator(_validate_dsu_host)] = Field(
        default=DSU_DEFAULT_HOST, min_length=1, max_length=64
    )
    port: StrictInt = Field(default=DSU_DEFAULT_PORT, ge=1, le=65535)

    @model_validator(mode="after")
    def _reject_forbidden_port(self) -> DsuStartRequest:
        if self.port == DSU_FORBIDDEN_PORT:
            raise ValueError(
                f"Port {DSU_FORBIDDEN_PORT} is forbidden (reserved for local USB/IP services)"
            )
        return self


async def _handle_hardware_deck_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return compat_ok_json(hardware_deck=engine.get_hardware_deck_status())


async def _handle_hardware_deck_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = HardwareDeckConfigPatchRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            engine.update_hardware_deck_config, req.model_dump(exclude_none=True)
        )
        if req.chords_enabled is not None:
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                await asyncio.to_thread(
                    engine.get_easy_prefs_store().save_chords_enabled, req.chords_enabled
                )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(hardware_deck=status)


async def _handle_hardware_deck_action(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = HardwareDeckActionRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            engine.execute_hardware_deck_action, req.action, level=req.level
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(hardware_deck=status)


async def _handle_power_guardian_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return compat_ok_json(
        power_guardian=engine.get_power_guardian_status(),
        led_effects=engine.get_led_effects_status(),
    )


async def _handle_power_guardian_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = PowerGuardianConfigPatchRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            engine.update_power_guardian_config, req.model_dump(exclude_none=True)
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(power_guardian=status)


async def _handle_power_guardian_disconnect_bt(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        result = await asyncio.to_thread(engine.disconnect_bluetooth)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(result=result)


async def _handle_led_effects_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = LedEffectsConfigPatchRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            engine.update_led_effects_config, req.model_dump(exclude_none=True)
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(led_effects=status)


async def _handle_health_lab_summary(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return compat_ok_json(health_lab=engine.get_health_lab_summary())


async def _handle_health_lab_reset(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        summary = await asyncio.to_thread(engine.reset_health_lab)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(health_lab=summary)


async def _handle_health_lab_actuator_bench(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = ActuatorBenchRequest.model_validate(await parse_json_object(request))
        await asyncio.to_thread(engine.apply_actuator_bench, req.step)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(step=req.step)


async def _handle_health_lab_passport(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        passport, markdown = await asyncio.to_thread(engine.export_health_passport)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(passport=passport, markdown=markdown)


async def _handle_dsu_status(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    return compat_ok_json(dsu=engine.get_dsu_status())


async def _handle_dsu_start(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = DsuStartRequest.model_validate(await parse_json_object(request))
        status = await engine.start_dsu(host=req.host, port=req.port)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(dsu=status)


async def _handle_dsu_stop(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        await require_empty_json_object(request)
    except (ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    try:
        status = await engine.stop_dsu()
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(dsu=status)


class DoctorActionRequest(BaseModel):
    """Strict allowlisted request for guided System Doctor repair actions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action: Annotated[DoctorActionId, BeforeValidator(strict_str)]
    steam_app_id: StrictOptInt = Field(default=None, ge=1, le=999_999_999)

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)

    @model_validator(mode="after")
    def _check_steam_app_id(self) -> DoctorActionRequest:
        if self.action == "open_steam_game_properties" and self.steam_app_id is None:
            raise ValueError("steam_app_id is required for open_steam_game_properties")
        if self.action != "open_steam_game_properties" and self.steam_app_id is not None:
            raise ValueError("steam_app_id is only allowed for open_steam_game_properties")
        return self


class MockModeRequest(BaseModel):
    """Strict request for unified Simple/Pro/Overlay Demo-Mock mode toggle."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictBool


class BridgePauseRequest(BaseModel):
    """Strict request for manual Bridge HID pause (disarms triggers & pauses haptics)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    paused: StrictBool


def _host_os_build() -> int:
    getver = getattr(sys, "getwindowsversion", None)
    if sys.platform == "win32" and callable(getver):
        return int(getver().build)
    return 0


def _running_dsx_port(app: web.Application) -> int | None:
    for val in app.values():
        if isinstance(val, DsxUdpServer) and val.is_running:
            return val.bound_port
    return None


def _parse_doctor_export_format(request: web.Request) -> str:
    if set(request.query.keys()) - {"format"}:
        raise ValueError("Unexpected query parameter for /api/doctor/export")
    vals = request.query.getall("format", [])
    if len(vals) > 1:
        raise ValueError("Duplicate query parameter: format")
    fmt = vals[0].strip().lower() if vals else "json"
    if fmt not in ("json", "markdown"):
        raise ValueError("format must be 'json' or 'markdown'")
    return fmt


def _build_doctor_export_sync(
    engine: Any, own_port: int | None
) -> dict[str, object]:
    snap = engine.get_snapshot()
    arb = snap.get("arbitration", {}) if isinstance(snap, dict) else {}
    inp = snap.get("input", {}) if isinstance(snap, dict) else {}
    device_meta: dict[str, object] = {
        "connected": bool(snap.get("connected", False)),
        "is_mock": bool(snap.get("is_mock", False)),
        "connection_mode": arb.get("connection_mode", "unknown") if isinstance(arb, dict) else "",
        "battery_percent": inp.get("battery_percent") if isinstance(inp, dict) else None,
        "board_revision": snap.get("board_revision"),
        "ds5_dongle": snap.get("ds5_dongle"),
    }
    report = run_diagnostics(own_dsx_port=own_port)
    bundle = build_doctor_export_bundle(
        report, app_version=__version__, os_build=_host_os_build(), device_meta=device_meta
    )
    bundle["app_version"] = __version__
    return bundle


async def _handle_doctor_export(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        _parse_doctor_export_format(request)
    except ValueError as exc:
        return error_response_for(exc, status=400)
    try:
        bundle = await asyncio.to_thread(
            _build_doctor_export_sync, engine, _running_dsx_port(request.app)
        )
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(**bundle)


async def _handle_doctor_action(request: web.Request) -> web.Response:
    mgr = request.app.get(APP_CATALOG_MANAGER_KEY)
    try:
        req = DoctorActionRequest.model_validate(await parse_json_object(request))
        catalog_games = mgr.games if mgr is not None else ()
        res = await asyncio.to_thread(
            execute_doctor_action,
            req.action,
            steam_app_id=req.steam_app_id,
            catalog_games=catalog_games,
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    if req.action == "open_steam_game_properties" and not bool(res.get("ok")):
        return error_json(
            str(res.get("message_ru") or "Steam App ID not found in catalog"),
            status=400,
            error_code="UNKNOWN_STEAM_APP_ID",
        )
    return compat_ok_json(
        action=str(res.get("action", req.action)),
        changed=bool(res.get("changed", False)),
        message_ru=str(res.get("message_ru", "")),
        succeeded=bool(res.get("ok", True)),
    )


async def _handle_mock_mode(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = MockModeRequest.model_validate(await parse_json_object(request))
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    if not engine.is_mock:
        return error_json(
            "Mock mode toggle is unavailable while physical hardware is connected",
            status=409,
            error_code="MOCK_MODE_CONFLICT",
        )
    try:
        res = await asyncio.to_thread(engine.set_explicit_mock, req.enabled)
    except RuntimeError as exc:
        return error_response_for(exc, status=409, error_code="MOCK_MODE_CONFLICT")
    except OSError as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(
        is_mock=bool(res.get("is_mock", True)),
        explicit_mock=bool(res.get("explicit_mock", req.enabled)),
    )


async def _handle_bridge_pause(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = BridgePauseRequest.model_validate(await parse_json_object(request))
        res = await asyncio.to_thread(engine.set_manual_pause, req.paused)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(
        manual_pause=bool(res.get("manual_pause", req.paused)),
        yield_active=bool(res.get("yield_active", False)),
        yield_reason=str(res.get("yield_reason", "")),
    )


class FeelPlaygroundRequest(BaseModel):
    """Strict request for POST /api/easy/feel-playground (official opcodes only, 6s TTL)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    sensation: Annotated[PlaygroundSensation, BeforeValidator(strict_str)]


class GameYieldRequest(BaseModel):
    """Strict request for POST /api/easy/games/{game_id}/yield."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: StrictBool


async def _handle_easy_feel_playground(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = FeelPlaygroundRequest.model_validate(await parse_json_object(request))
        res = await asyncio.to_thread(
            engine.get_easy_controller().run_feel_playground, req.sensation
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(**res)


async def _handle_easy_game_yield(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        gid = validate_catalog_id(request.match_info.get("game_id", ""), field_name="game_id")
        req = GameYieldRequest.model_validate(await parse_json_object(request))
        snap = await asyncio.to_thread(engine.toggle_direct_hid_yield_game, gid, req.enabled)
        await asyncio.to_thread(_rm.persist_direct_hid_yield_games, engine, snap)
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    arb = snap.get("arbitration", {}) if isinstance(snap, dict) else {}
    y_games = list(arb.get("direct_hid_yield_games", ())) if isinstance(arb, dict) else []
    return compat_ok_json(game_id=gid, enabled=req.enabled, direct_hid_yield_games=y_games)


async def _handle_easy_ignored_app_delete(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    raw_exe = request.match_info.get("exe", "").strip()
    try:
        remaining = await asyncio.to_thread(
            engine.get_easy_prefs_store().remove_ignored_exe, raw_exe
        )
    except ValueError as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    for val in request.app.values():
        unignore = getattr(val, "unignore", None)
        if callable(unignore):
            unignore(raw_exe)
    return compat_ok_json(ignored_exes=list(remaining))


def register_fw2_routes(app: web.Application) -> None:
    """Attach Feature Wave 2 + Doctor export/action + Mock/Pause + Easy sub-routes."""
    app.router.add_get("/api/hardware-deck", _handle_hardware_deck_get)
    app.router.add_post("/api/hardware-deck/config", _handle_hardware_deck_config)
    app.router.add_post("/api/hardware-deck/action", _handle_hardware_deck_action)
    app.router.add_get("/api/power-guardian", _handle_power_guardian_get)
    app.router.add_post("/api/power-guardian/config", _handle_power_guardian_config)
    app.router.add_post("/api/power-guardian/disconnect-bt", _handle_power_guardian_disconnect_bt)
    app.router.add_post("/api/led-effects/config", _handle_led_effects_config)
    app.router.add_get("/api/health-lab/summary", _handle_health_lab_summary)
    app.router.add_post("/api/health-lab/reset", _handle_health_lab_reset)
    app.router.add_post("/api/health-lab/actuator-bench", _handle_health_lab_actuator_bench)
    app.router.add_get("/api/health-lab/passport", _handle_health_lab_passport)
    app.router.add_get("/api/dsu/status", _handle_dsu_status)
    app.router.add_post("/api/dsu/start", _handle_dsu_start)
    app.router.add_post("/api/dsu/stop", _handle_dsu_stop)
    app.router.add_get("/api/doctor/export", _handle_doctor_export)
    app.router.add_post("/api/doctor/action", _handle_doctor_action)
    app.router.add_post("/api/mock/mode", _handle_mock_mode)
    app.router.add_post("/api/easy/mode", _handle_mock_mode)
    app.router.add_post("/api/bridge/pause", _handle_bridge_pause)
    app.router.add_post("/api/easy/pause", _handle_bridge_pause)
    app.router.add_post("/api/easy/feel-playground", _handle_easy_feel_playground)
    app.router.add_post("/api/easy/games/{game_id}/yield", _handle_easy_game_yield)
    app.router.add_delete("/api/easy/ignored-apps/{exe}", _handle_easy_ignored_app_delete)


__all__ = ["register_fw2_routes"]
