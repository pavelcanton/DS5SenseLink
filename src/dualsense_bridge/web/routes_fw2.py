"""Web REST routes for Feature Wave 2: Hardware Deck, Power Guardian, LED, Health Lab & DSU."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
from collections.abc import Mapping
from dataclasses import replace
from typing import Annotated, Any, Literal

from aiohttp import web
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

import dualsense_bridge.core._runtime._pro_settings as _ps
import dualsense_bridge.telemetry.dsu_server as _dsu
import dualsense_bridge.web.http_utils as _hu
import dualsense_bridge.web.routes_ops as _ro
from dualsense_bridge.core.hardware_deck import DeckAction
from dualsense_bridge.core.health_bench import ActuatorBenchStep
from dualsense_bridge.core.led_effects import DynamicLightbarMode
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY

DSU_DEFAULT_HOST, DSU_DEFAULT_PORT, DSU_FORBIDDEN_PORT = (
    _dsu.DSU_DEFAULT_HOST, _dsu.DSU_DEFAULT_PORT, _dsu.DSU_FORBIDDEN_PORT,
)
compat_ok_json, error_response_for = _hu.compat_ok_json, _hu.error_response_for
parse_json_object, reject_null_fields = _hu.parse_json_object, _hu.reject_null_fields
require_empty_json_object, strict_optional_str = (
    _hu.require_empty_json_object, _hu.strict_optional_str,
)
strict_str, validate_safe_text = _hu.strict_str, _hu.validate_safe_text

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

    enabled: _hu.StrictOptBool = None
    mute_short_action: Annotated[DeckAction | None, BeforeValidator(strict_optional_str)] = None
    mute_long_action: Annotated[DeckAction | None, BeforeValidator(strict_optional_str)] = None
    mute_long_press_ms: _hu.StrictOptInt = Field(default=None, ge=300, le=3000)
    sync_mute_led: _hu.StrictOptBool = None
    edge_fn_volume_enabled: _hu.StrictOptBool = None
    edge_fn_vol_step: _hu.StrictOptFloat = Field(default=None, ge=0.01, le=0.25)
    edge_paddle_left_action: Annotated[
        DeckAction | None, BeforeValidator(strict_optional_str)
    ] = None
    edge_paddle_right_action: Annotated[
        DeckAction | None, BeforeValidator(strict_optional_str)
    ] = None
    chords_enabled: _hu.StrictOptBool = None

    @model_validator(mode="before")
    @classmethod
    def _no_nulls(cls, data: Any) -> Any:
        return reject_null_fields(data)


class HardwareDeckActionRequest(BaseModel):
    """Strict request for direct Hardware Deck Core Audio actions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action: Annotated[DeckDirectAction, BeforeValidator(strict_str)]
    level: _hu.StrictOptFloat = Field(default=None, ge=0.0, le=1.0)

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

    enabled: _hu.StrictOptBool = None
    idle_trigger_disarm_enabled: _hu.StrictOptBool = None
    idle_disarm_seconds: _hu.StrictOptFloat = Field(default=None, ge=10.0, le=7200.0)
    auto_eco_throttle_enabled: _hu.StrictOptBool = None
    eco_battery_threshold_pct: _hu.StrictOptInt = Field(default=None, ge=5, le=50)
    eco_hysteresis_pct: _hu.StrictOptInt = Field(default=None, ge=5, le=25)
    eco_motor_power_reduction: _hu.StrictOptInt = Field(default=None, ge=0, le=255)
    battery_fuel_bar_enabled: _hu.StrictOptBool = None
    auto_bt_disconnect_minutes: _hu.StrictOptInt = Field(default=None, ge=0, le=180)
    low_battery_heartbeat_enabled: _hu.StrictOptBool = None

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
    brightness: _hu.StrictOptFloat = Field(default=None, ge=0.1, le=1.0)
    bt_max_hz: _hu.StrictOptFloat = Field(default=None, ge=1.0, le=10.0)
    usb_max_hz: _hu.StrictOptFloat = Field(default=None, ge=1.0, le=60.0)
    min_channel_delta: _hu.StrictOptInt = Field(default=None, ge=1, le=32)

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
    port: _hu.StrictInt = Field(default=DSU_DEFAULT_PORT, ge=1, le=65535)

    @model_validator(mode="after")
    def _reject_forbidden_port(self) -> DsuStartRequest:
        if self.port == DSU_FORBIDDEN_PORT:
            raise ValueError(
                f"Port {DSU_FORBIDDEN_PORT} is forbidden (reserved for local USB/IP services)"
            )
        return self


def _apply_hardware_deck_config_sync(
    engine: Any, patch: dict[str, Any], chords_enabled: bool | None
) -> dict[str, Any]:
    """Atomically update & persist hardware_deck config + easy_prefs chords under policy lock."""
    with _ro.get_policy_lock(engine):
        raw_prior = engine.get_hardware_deck_status().get("config", {})
        prior_cfg = dict(raw_prior) if isinstance(raw_prior, Mapping) else {}
        disk_snap = _ro.snapshot_dual_stores(engine)
        status: dict[str, Any] = engine.update_hardware_deck_config(patch)
        try:
            if isinstance(cfg := status.get("config"), dict) and callable(
                persist := getattr(engine, "persist_pro_feature_config", None)
            ):
                persist("hardware_deck", cfg)
            if chords_enabled is not None and callable(
                get_store := getattr(engine, "get_easy_prefs_store", None)
            ):
                get_store().save_chords_enabled(chords_enabled)
        except BaseException:
            if prior_cfg:
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    engine.update_hardware_deck_config(prior_cfg)
            _ro.restore_dual_stores(disk_snap)
            raise
        return status


def apply_chords_enabled_sync(engine: Any, enabled: bool) -> None:
    """Update & persist hardware-deck chords_enabled to settings.json and easy_prefs.json."""
    _apply_hardware_deck_config_sync(engine, {"chords_enabled": enabled}, enabled)


def _rollback_easy_preset(
    engine: Any, easy_ctrl: Any, prior_easy: Any, prior_auto: bool | None,
    prior_hd: dict[str, Any], disk_snap: _ro.DualStoreSnapshot, *,
    restore_easy: bool, restore_chords: bool,
) -> None:
    if restore_easy:
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            easy_ctrl.apply_preset(
                prior_easy.preset,
                trigger_strength_pct=prior_easy.trigger_strength_pct,
                haptics_strength_pct=prior_easy.haptics_strength_pct,
                auto_adapt=prior_easy.auto_adapt,
            )
        if isinstance(prior_auto, bool):
            with contextlib.suppress(OSError, ValueError, RuntimeError):
                engine.set_auto_profile_enabled(prior_auto)
    if restore_chords and prior_hd:
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            engine.update_hardware_deck_config(prior_hd)
    _ro.restore_dual_stores(disk_snap)


def apply_easy_preset_sync(engine: Any, req: Any, auto_v: bool | None) -> Any:
    """Atomically apply Easy preset + auto_adapt + chords_enabled across both stores."""
    with _ro.get_policy_lock(engine):
        easy_ctrl = engine.get_easy_controller()
        disk_snap = _ro.snapshot_dual_stores(engine)
        prior_easy = easy_ctrl.get_state()
        arb = engine.get_snapshot().get("arbitration", {})
        prior_auto = arb.get("auto_profile_enabled") if isinstance(arb, Mapping) else None
        raw_hd = (
            engine.get_hardware_deck_status().get("config", {})
            if req.chords_enabled is not None
            else {}
        )
        prior_hd = dict(raw_hd) if isinstance(raw_hd, Mapping) else {}
        has_easy = any(
            v is not None for v in (req.preset, req.trigger_strength, req.haptics_strength, auto_v)
        )
        try:
            if has_easy:
                easy_ctrl.apply_preset(
                    req.preset, trigger_strength_pct=req.trigger_strength,
                    haptics_strength_pct=req.haptics_strength, auto_adapt=auto_v)
                if auto_v is not None:
                    _ro.sync_auto_profile_to_settings(engine, auto_v)
            if req.chords_enabled is not None:
                apply_chords_enabled_sync(engine, req.chords_enabled)
        except BaseException:
            _rollback_easy_preset(
                engine, easy_ctrl, prior_easy, prior_auto, prior_hd, disk_snap,
                restore_easy=has_easy, restore_chords=(req.chords_enabled is not None),
            )
            raise
        return easy_ctrl


async def _handle_hardware_deck_get(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        st = await asyncio.to_thread(engine.get_hardware_deck_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(hardware_deck=st)


async def _handle_hardware_deck_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = HardwareDeckConfigPatchRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            _apply_hardware_deck_config_sync,
            engine,
            req.model_dump(exclude_none=True),
            req.chords_enabled,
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
    try:
        pg = await asyncio.to_thread(engine.get_power_guardian_status)
        led = await asyncio.to_thread(engine.get_led_effects_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(power_guardian=pg, led_effects=led)


def _snapshot_fw2_overlay(engine: Any) -> Any:
    fw2 = getattr(engine, "_fw2", None)
    if fw2 is None or not hasattr(fw2, "_lock") or not hasattr(fw2, "_ov"):
        return None
    with fw2._lock:
        return replace(fw2._ov)


def _restore_fw2_overlay(engine: Any, prior_ov: Any) -> None:
    if prior_ov is None:
        return
    fw2 = getattr(engine, "_fw2", None)
    if fw2 is not None and hasattr(fw2, "_lock") and hasattr(fw2, "_ov"):
        with fw2._lock:
            fw2._ov = prior_ov
        if not getattr(engine, "is_yielding_hid", False) and callable(
            flush_fn := getattr(engine, "_flush_output_safe", None)
        ):
            with contextlib.suppress(OSError, RuntimeError):
                flush_fn(note="fw2_rollback")


def _apply_power_guardian_config_sync(engine: Any, patch: dict[str, Any]) -> dict[str, Any]:
    with _ro.get_policy_lock(engine):
        raw_prior = engine.get_power_guardian_status().get("config", {})
        prior_cfg = dict(raw_prior) if isinstance(raw_prior, Mapping) else {}
        prior_ov, disk_snap = _snapshot_fw2_overlay(engine), _ro.snapshot_dual_stores(engine)
        status: dict[str, Any] = engine.update_power_guardian_config(patch)
        try:
            if isinstance(cfg := status.get("config"), dict) and callable(
                persist := getattr(engine, "persist_pro_feature_config", None)
            ):
                persist("power_guardian", cfg)
        except BaseException:
            if prior_cfg:
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    engine.update_power_guardian_config(prior_cfg)
            _restore_fw2_overlay(engine, prior_ov)
            _ro.restore_dual_stores(disk_snap)
            raise
        return status


def _apply_led_effects_config_sync(engine: Any, patch: dict[str, Any]) -> dict[str, Any]:
    with _ro.get_policy_lock(engine):
        raw_prior = engine.get_led_effects_status().get("config", {})
        prior_cfg = dict(raw_prior) if isinstance(raw_prior, Mapping) else {}
        prior_base = _ps.snapshot_engine_baselines(engine)
        prior_ov, disk_snap = _snapshot_fw2_overlay(engine), _ro.snapshot_dual_stores(engine)
        status: dict[str, Any] = engine.update_led_effects_config(patch)
        try:
            if isinstance(cfg := status.get("config"), dict) and callable(
                persist := getattr(engine, "persist_pro_feature_config", None)
            ):
                persist("led_effects", cfg)
        except BaseException:
            if prior_cfg:
                with contextlib.suppress(OSError, ValueError, RuntimeError):
                    engine.update_led_effects_config(prior_cfg)
            _ps.restore_engine_baselines(engine, prior_base)
            _restore_fw2_overlay(engine, prior_ov)
            _ro.restore_dual_stores(disk_snap)
            raise
        return status


async def _handle_power_guardian_config(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        req = PowerGuardianConfigPatchRequest.model_validate(await parse_json_object(request))
        status = await asyncio.to_thread(
            _apply_power_guardian_config_sync, engine, req.model_dump(exclude_none=True)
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
            _apply_led_effects_config_sync, engine, req.model_dump(exclude_none=True)
        )
    except (ValidationError, ValueError, UnicodeDecodeError) as exc:
        return error_response_for(exc, status=400)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(led_effects=status)


async def _handle_health_lab_summary(request: web.Request) -> web.Response:
    engine = request.app[APP_ENGINE_KEY]
    try:
        hl = await asyncio.to_thread(engine.get_health_lab_summary)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(health_lab=hl)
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
    try:
        dsu = await asyncio.to_thread(engine.get_dsu_status)
    except (OSError, RuntimeError) as exc:
        return error_response_for(exc, status=503)
    return compat_ok_json(dsu=dsu)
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


def register_fw2_routes(app: web.Application) -> None:
    """Attach Feature Wave 2 routes (Hardware Deck, Power Guardian, LED, Health Lab, DSU)."""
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


__all__ = ["register_fw2_routes"]
