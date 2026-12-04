"""Shareable compact, deterministic, security-hardened DSB1: trigger & profile recipes (Layer 3)."""

from __future__ import annotations

import base64
import json
import re
import struct
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from types import MappingProxyType
from typing import Any

from pydantic import ValidationError

from dualsense_bridge.core._runtime._profile_overrides import (
    HapticsDspOverrideModel,
    ReactiveTriggersOverrideModel,
    TriggerDetentsOverrideModel,
    validate_opt_led_mode,
)
from dualsense_bridge.core.led_effects import DynamicLightbarMode
from dualsense_bridge.core.profiles import (
    ProfileConfigModel,
    TriggerConfigModel,
    sanitize_profile_id,
)

RECIPE_PREFIX: str = "DSB1:"
RECIPE_V2_PREFIX: str = "DSB2:"
RECIPE_SCHEMA_VERSION: int = 1
RECIPE_V2_SCHEMA_VERSION: int = 2
MAX_RECIPE_CHARS: int = 2048
MAX_DECOMPRESSED_BYTES: int = 8192
MAX_JSON_DEPTH: int = 6

_DEFAULT_RGB: tuple[int, int, int] = (0, 112, 243)
_DEFAULT_PLAYER_LEDS: int = 0x04
_DEFAULT_MUTE_LED: int = 0
_DEFAULT_AUDIO_HAPTICS: bool = True

_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")
_EMPTY_EXTRAS: Mapping[str, int] = MappingProxyType({})
_TRIGGER_DEFAULTS: Mapping[str, Any] = MappingProxyType(TriggerConfigModel().model_dump())
_ALLOWED_TRIGGER_KEYS: frozenset[str] = frozenset(TriggerConfigModel.model_fields.keys())
_OPTIONAL_MIXER_BOUNDS: Mapping[str, tuple[int, int]] = MappingProxyType(
    {
        "speaker_volume": (0, 255),
        "headphone_volume": (0, 127),
        "mic_volume": (0, 64),
        "audio_control": (0, 255),
        "audio_control2": (0, 255),
        "led_brightness": (0, 2),
        "motor_power_reduction": (0, 255),
    }
)
_REQUIRED_TOP_KEYS: frozenset[str] = frozenset({"v", "n", "l", "r"})
_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {"v", "n", "d", "l", "r", "rgb", "pl", "ml", "ah", *_OPTIONAL_MIXER_BOUNDS}
)
_V2_EXTRA_TOP_KEYS: frozenset[str] = frozenset({"hd", "rt", "td", "lm"})
_ALLOWED_V2_TOP_KEYS: frozenset[str] = _ALLOWED_TOP_KEYS | _V2_EXTRA_TOP_KEYS


class RecipeValidationError(ValueError):
    """Raised when a shareable DSB1: recipe code or input payload fails validation."""


@dataclass(frozen=True, slots=True)
class DecodedRecipe:
    """Validated immutable decoded DualSense Bridge shareable recipe."""

    name: str
    description: str
    left_trigger: TriggerConfigModel
    right_trigger: TriggerConfigModel
    lightbar_rgb: tuple[int, int, int]
    player_leds: int
    mute_led: int
    preserve_audio_haptics: bool
    extras: Mapping[str, int] = field(default_factory=lambda: _EMPTY_EXTRAS)
    haptics_dsp: HapticsDspOverrideModel | None = None
    reactive_triggers: ReactiveTriggersOverrideModel | None = None
    trigger_detents: TriggerDetentsOverrideModel | None = None
    led_mode: DynamicLightbarMode | None = None
    schema_version: int = RECIPE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        valid = _validate_extras(self.extras, allow_enum=False)
        object.__setattr__(self, "extras", MappingProxyType(valid) if valid else _EMPTY_EXTRAS)

    def to_profile(
        self,
        profile_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> ProfileConfigModel:
        """Materialize a validated ProfileConfigModel with forward-compatible mixer & v2 extras."""
        if not isinstance(profile_id, str):
            raise RecipeValidationError(
                f"profile_id must be a string, got {type(profile_id).__name__}"
            )
        try:
            safe_id = sanitize_profile_id(profile_id)
        except ValueError as exc:
            raise RecipeValidationError(str(exc)) from exc
        resolved_name = self.name if name is None else _validate_text("name", name, 1, 80)
        resolved_desc = (
            self.description
            if description is None
            else _validate_text("description", description, 0, 240)
        )
        kwargs: dict[str, Any] = {
            "id": safe_id,
            "name": resolved_name,
            "description": resolved_desc,
            "left_trigger": self.left_trigger,
            "right_trigger": self.right_trigger,
            "lightbar_rgb": self.lightbar_rgb,
            "player_leds": self.player_leds,
            "mute_led": self.mute_led,
            "preserve_audio_haptics": self.preserve_audio_haptics,
            "haptics_dsp": self.haptics_dsp,
            "reactive_triggers": self.reactive_triggers,
            "trigger_detents": self.trigger_detents,
            "led_mode": self.led_mode,
        }
        supported_fields = ProfileConfigModel.model_fields
        for key, value in self.extras.items():
            if key in _OPTIONAL_MIXER_BOUNDS and key in supported_fields:
                kwargs[key] = value
        try:
            profile = ProfileConfigModel(**kwargs)
            profile.to_output_command()
        except (ValidationError, ValueError, TypeError) as exc:
            raise RecipeValidationError(f"Failed to materialize recipe profile: {exc}") from exc
        return profile

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary dictionary."""
        out: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "left_trigger": self.left_trigger.model_dump(mode="json"),
            "right_trigger": self.right_trigger.model_dump(mode="json"),
            "lightbar_rgb": list(self.lightbar_rgb),
            "player_leds": self.player_leds,
            "mute_led": self.mute_led,
            "preserve_audio_haptics": self.preserve_audio_haptics,
            "extras": dict(self.extras),
            "schema_version": self.schema_version,
        }
        if self.haptics_dsp is not None:
            out["haptics_dsp"] = self.haptics_dsp.model_dump(mode="json", exclude_none=True)
        if self.reactive_triggers is not None:
            out["reactive_triggers"] = self.reactive_triggers.model_dump(
                mode="json", exclude_none=True
            )
        if self.trigger_detents is not None:
            out["trigger_detents"] = self.trigger_detents.model_dump(mode="json", exclude_none=True)
        if self.led_mode is not None:
            out["led_mode"] = self.led_mode
        return out


def _require_strict_int(label: str, value: Any, low: int, high: int) -> int:
    if type(value) is not int:
        raise RecipeValidationError(f"{label} must be an integer, got {type(value).__name__}")
    if not low <= value <= high:
        raise RecipeValidationError(f"{label} must be in [{low}, {high}], got {value}")
    return value


def _require_encode_int(label: str, value: Any, low: int, high: int) -> int:
    if type(value) is int:
        int_val = value
    elif isinstance(value, IntEnum) and not isinstance(value, bool):
        int_val = int(value)
    else:
        raise RecipeValidationError(f"{label} must be an integer, got {type(value).__name__}")
    if not low <= int_val <= high:
        raise RecipeValidationError(f"{label} must be in [{low}, {high}], got {int_val}")
    return int_val


_EXTRA_DISALLOWED_CPS: frozenset[int] = frozenset({0x061C, 0x200B, 0x200E, 0x200F, ord("\ufeff")})


def _is_disallowed_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        cp < 0x20
        or cp == 0x7F
        or 0x80 <= cp <= 0x9F
        or 0xD800 <= cp <= 0xDFFF
        or 0x2028 <= cp <= 0x202E
        or 0x2066 <= cp <= 0x2069
        or cp in _EXTRA_DISALLOWED_CPS
    )


def _validate_text(label: str, value: Any, min_stripped_len: int, max_len: int) -> str:
    if not isinstance(value, str):
        raise RecipeValidationError(f"{label} must be a string, got {type(value).__name__}")
    if any(_is_disallowed_char(ch) for ch in value):
        raise RecipeValidationError(
            f"{label} contains disallowed control, bidi, separator, or surrogate characters"
        )
    if len(value) > max_len or len(value.strip()) < min_stripped_len:
        raise RecipeValidationError(
            f"{label} length must be in [{min_stripped_len}, {max_len}]"
        )
    return value


def _validate_rgb(value: Any, *, expect_list: bool) -> tuple[int, int, int]:
    expected_type = list if expect_list else tuple
    if not isinstance(value, expected_type) or len(value) != 3:
        raise RecipeValidationError(
            f"lightbar_rgb must be a 3-element {expected_type.__name__} of ints"
        )
    r = _require_strict_int("lightbar_rgb[0]", value[0], 0, 255)
    g = _require_strict_int("lightbar_rgb[1]", value[1], 0, 255)
    b = _require_strict_int("lightbar_rgb[2]", value[2], 0, 255)
    return (r, g, b)


def _validate_extras(raw: Any, *, allow_enum: bool) -> dict[str, int]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise RecipeValidationError("extras must be a mapping of hardware mixer fields to ints")
    checker = _require_encode_int if allow_enum else _require_strict_int
    validated: dict[str, int] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or key not in _OPTIONAL_MIXER_BOUNDS:
            raise RecipeValidationError(f"Unknown hardware mixer key: {key!r}")
        low, high = _OPTIONAL_MIXER_BOUNDS[key]
        validated[key] = checker(key, val, low, high)
    return validated


def _validate_trigger_zones(side: str, val: Any) -> None:
    if val is None:
        return
    if not isinstance(val, list) or len(val) != 10:
        raise RecipeValidationError(f"{side}.zones must be a list of 10 integers")
    for idx, zone in enumerate(val):
        _require_strict_int(f"{side}.zones[{idx}]", zone, 0, 8)


def _validate_trigger_dict(side: str, raw: Any) -> TriggerConfigModel:
    if not isinstance(raw, dict):
        raise RecipeValidationError(f"{side} trigger must be a JSON object")
    unknown = set(raw.keys()) - _ALLOWED_TRIGGER_KEYS
    if unknown:
        raise RecipeValidationError(f"Unknown keys in {side} trigger: {sorted(unknown)}")
    for key, val in raw.items():
        if key == "mode":
            if type(val) is not str:
                raise RecipeValidationError(f"{side}.mode must be a string")
            continue
        if key == "zones":
            _validate_trigger_zones(side, val)
            continue
        if type(val) is not int:
            raise RecipeValidationError(
                f"{side}.{key} must be an integer, got {type(val).__name__}"
            )
    try:
        model = TriggerConfigModel.model_validate(raw)
        model.to_effect()
    except (ValidationError, ValueError, TypeError) as exc:
        raise RecipeValidationError(f"Invalid {side} trigger: {exc}") from exc
    return model


def _validate_trigger_model(side: str, trigger: Any) -> TriggerConfigModel:
    if not isinstance(trigger, TriggerConfigModel):
        raise RecipeValidationError(
            f"{side} trigger must be TriggerConfigModel, got {type(trigger).__name__}"
        )
    try:
        trigger.to_effect()
    except (ValueError, TypeError) as exc:
        raise RecipeValidationError(f"Invalid {side} trigger: {exc}") from exc
    return trigger


def _compact_trigger(trigger: TriggerConfigModel) -> dict[str, Any]:
    dumped = trigger.model_dump()
    return {key: val for key, val in dumped.items() if val != _TRIGGER_DEFAULTS[key]}


def _frame_and_encode(payload: dict[str, Any], *, prefix: str = RECIPE_PREFIX) -> str:
    try:
        raw_json = json.dumps(
            payload,
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RecipeValidationError(f"Failed to serialize recipe payload: {exc}") from exc
    if len(raw_json) > MAX_DECOMPRESSED_BYTES:
        raise RecipeValidationError(
            f"Serialized recipe ({len(raw_json)}B) exceeds {MAX_DECOMPRESSED_BYTES}B limit"
        )
    crc = zlib.crc32(raw_json) & 0xFFFFFFFF
    framed = struct.pack(">I", crc) + zlib.compress(raw_json, level=9)
    encoded = prefix + base64.urlsafe_b64encode(framed).rstrip(b"=").decode("ascii")
    if len(encoded) > MAX_RECIPE_CHARS:
        raise RecipeValidationError(
            f"Encoded recipe ({len(encoded)} chars) exceeds {MAX_RECIPE_CHARS} char limit"
        )
    return encoded


_HD_SHORT: dict[str, str] = {
    "crossover_hz": "ch", "haptics_gain": "hg", "speaker_passthrough_gain": "sp",
    "rumble_vcm_gain": "rv", "audio_to_haptics_enabled": "ae", "rumble_to_vcm_enabled": "re",
    "haptics_mode": "hm", "center_duck_strength": "cd", "transient_boost": "tb",
}
_RT_SHORT: dict[str, str] = {
    "enabled": "en", "ads_l2_threshold": "lt", "ads_l2_release_threshold": "lr",
    "r2_release_gate": "rg", "armed_r2_preset": "pr", "disarmed_r2_mode": "dm",
    "min_bt_interval_s": "iv",
}
_TD_SHORT: dict[str, str] = {
    "enabled": "en", "detent_positions": "dp", "hysteresis": "hy", "strength": "st",
    "pulse_ms": "pm", "pulse_hz": "hz", "fire_on_release": "fr", "cooldown_ms": "cm",
}
_HD_EXPAND: dict[str, str] = {v: k for k, v in _HD_SHORT.items()}
_RT_EXPAND: dict[str, str] = {v: k for k, v in _RT_SHORT.items()}
_TD_EXPAND: dict[str, str] = {v: k for k, v in _TD_SHORT.items()}


def _remap_keys(raw: Any, mapping: Mapping[str, str]) -> Any:
    if not isinstance(raw, dict):
        return raw
    out: dict[str, Any] = {}
    for key, val in raw.items():
        mapped = mapping.get(key, key)
        if mapped in out:
            raise RecipeValidationError(f"Duplicate override key: {mapped!r}")
        out[mapped] = val
    return out


def _collect_v2_fields(
    haptics_dsp: HapticsDspOverrideModel | None,
    reactive_triggers: ReactiveTriggersOverrideModel | None,
    trigger_detents: TriggerDetentsOverrideModel | None,
    led_mode: DynamicLightbarMode | None,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if haptics_dsp is not None:
        if not isinstance(haptics_dsp, HapticsDspOverrideModel):
            raise RecipeValidationError("haptics_dsp must be HapticsDspOverrideModel or None")
        if dumped := haptics_dsp.model_dump(mode="json", exclude_none=True):
            out["hd"] = _remap_keys(dumped, _HD_SHORT)
    if reactive_triggers is not None:
        if not isinstance(reactive_triggers, ReactiveTriggersOverrideModel):
            raise RecipeValidationError(
                "reactive_triggers must be ReactiveTriggersOverrideModel or None"
            )
        if dumped := reactive_triggers.model_dump(mode="json", exclude_none=True):
            out["rt"] = _remap_keys(dumped, _RT_SHORT)
    if trigger_detents is not None:
        if not isinstance(trigger_detents, TriggerDetentsOverrideModel):
            raise RecipeValidationError(
                "trigger_detents must be TriggerDetentsOverrideModel or None"
            )
        if dumped := trigger_detents.model_dump(mode="json", exclude_none=True):
            out["td"] = _remap_keys(dumped, _TD_SHORT)
    if led_mode is not None:
        try:
            out["lm"] = validate_opt_led_mode(led_mode)
        except ValueError as exc:
            raise RecipeValidationError(str(exc)) from exc
    return out


def encode_triggers_recipe(
    left: TriggerConfigModel,
    right: TriggerConfigModel,
    *,
    name: str = "Shared Recipe",
    description: str = "",
    lightbar_rgb: tuple[int, int, int] = _DEFAULT_RGB,
    player_leds: int = _DEFAULT_PLAYER_LEDS,
    mute_led: int = _DEFAULT_MUTE_LED,
    preserve_audio_haptics: bool = _DEFAULT_AUDIO_HAPTICS,
    extras: Mapping[str, int] | None = None,
    haptics_dsp: HapticsDspOverrideModel | None = None,
    reactive_triggers: ReactiveTriggersOverrideModel | None = None,
    trigger_detents: TriggerDetentsOverrideModel | None = None,
    led_mode: DynamicLightbarMode | None = None,
) -> str:
    """Validate and encode triggers + optional overrides into DSB1: (legacy) or DSB2: code."""
    left_m = _validate_trigger_model("left", left)
    right_m = _validate_trigger_model("right", right)
    clean_name = _validate_text("name", name, 1, 80)
    clean_desc = _validate_text("description", description, 0, 240)
    rgb = _validate_rgb(lightbar_rgb, expect_list=False)
    pl = _require_encode_int("player_leds", player_leds, 0, 0x1F)
    ml = _require_encode_int("mute_led", mute_led, 0, 2)
    if type(preserve_audio_haptics) is not bool:
        raise RecipeValidationError("preserve_audio_haptics must be a bool")
    valid_extras = _validate_extras(extras, allow_enum=True)
    v2_fields = _collect_v2_fields(haptics_dsp, reactive_triggers, trigger_detents, led_mode)
    is_v2 = bool(v2_fields)
    payload: dict[str, Any] = {
        "v": RECIPE_V2_SCHEMA_VERSION if is_v2 else RECIPE_SCHEMA_VERSION,
        "n": clean_name,
        "l": _compact_trigger(left_m),
        "r": _compact_trigger(right_m),
    }
    if clean_desc:
        payload["d"] = clean_desc
    if rgb != _DEFAULT_RGB:
        payload["rgb"] = list(rgb)
    if pl != _DEFAULT_PLAYER_LEDS:
        payload["pl"] = pl
    if ml != _DEFAULT_MUTE_LED:
        payload["ml"] = ml
    if preserve_audio_haptics is not _DEFAULT_AUDIO_HAPTICS:
        payload["ah"] = preserve_audio_haptics
    payload.update(valid_extras)
    payload.update(v2_fields)
    return _frame_and_encode(payload, prefix=(RECIPE_V2_PREFIX if is_v2 else RECIPE_PREFIX))


def encode_profile_recipe(profile: ProfileConfigModel) -> str:
    """Validate and encode a ProfileConfigModel into a deterministic DSB1:/DSB2: recipe code."""
    if not isinstance(profile, ProfileConfigModel):
        raise RecipeValidationError(
            f"profile must be ProfileConfigModel, got {type(profile).__name__}"
        )
    extras: dict[str, int] = {}
    for key in _OPTIONAL_MIXER_BOUNDS:
        val = getattr(profile, key, None)
        if val is not None:
            low, high = _OPTIONAL_MIXER_BOUNDS[key]
            extras[key] = _require_encode_int(key, val, low, high)
    return encode_triggers_recipe(
        profile.left_trigger,
        profile.right_trigger,
        name=profile.name,
        description=profile.description,
        lightbar_rgb=profile.lightbar_rgb,
        player_leds=profile.player_leds,
        mute_led=profile.mute_led,
        preserve_audio_haptics=profile.preserve_audio_haptics,
        extras=extras or None,
        haptics_dsp=profile.haptics_dsp,
        reactive_triggers=profile.reactive_triggers,
        trigger_detents=profile.trigger_detents,
        led_mode=profile.led_mode,
    )


def _decode_and_decompress(code: Any) -> tuple[int, bytes]:
    if not isinstance(code, str):
        raise RecipeValidationError(f"Recipe code must be a string, got {type(code).__name__}")
    if len(code) > MAX_RECIPE_CHARS * 2:
        raise RecipeValidationError("Recipe code exceeds maximum input length")
    stripped = code.lstrip("\ufeff").strip()
    if stripped.startswith(RECIPE_PREFIX):
        expected_ver, prefix = RECIPE_SCHEMA_VERSION, RECIPE_PREFIX
    elif stripped.startswith(RECIPE_V2_PREFIX):
        expected_ver, prefix = RECIPE_V2_SCHEMA_VERSION, RECIPE_V2_PREFIX
    else:
        raise RecipeValidationError(
            f"Recipe code must start with {RECIPE_PREFIX!r} or {RECIPE_V2_PREFIX!r}"
        )
    if len(stripped) > MAX_RECIPE_CHARS:
        raise RecipeValidationError(f"Recipe code must be <= {MAX_RECIPE_CHARS} chars")
    body = stripped[len(prefix) :]
    if not body or _B64URL_RE.fullmatch(body) is None or len(body) % 4 == 1:
        raise RecipeValidationError("Recipe code contains invalid base64url body")
    try:
        padded = body + ("=" * (-len(body) % 4))
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except ValueError as exc:
        raise RecipeValidationError(f"Failed to decode base64url payload: {exc}") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != body:
        raise RecipeValidationError("Non-canonical base64url encoding rejected")
    if len(raw) < 6:
        raise RecipeValidationError("Recipe binary payload is truncated")
    expected_crc = struct.unpack_from(">I", raw, 0)[0]
    raw_json = _bounded_zlib_decompress(raw[4:])
    if (zlib.crc32(raw_json) & 0xFFFFFFFF) != expected_crc:
        raise RecipeValidationError("Recipe CRC-32 integrity check failed")
    return expected_ver, raw_json


def _bounded_zlib_decompress(compressed: bytes) -> bytes:
    try:
        decomp = zlib.decompressobj()
        raw_json = decomp.decompress(compressed, MAX_DECOMPRESSED_BYTES + 1)
        if len(raw_json) > MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
            raise RecipeValidationError("Recipe exceeds maximum decompressed byte budget")
        tail = decomp.flush()
        if len(raw_json) + len(tail) > MAX_DECOMPRESSED_BYTES:
            raise RecipeValidationError("Recipe exceeds maximum decompressed byte budget")
        raw_json += tail
        if not decomp.eof or decomp.unused_data:
            raise RecipeValidationError("Truncated or trailing garbage in zlib stream")
    except zlib.error as exc:
        raise RecipeValidationError(f"Corrupt compressed recipe payload: {exc}") from exc
    return raw_json


def _reject_json_constant(token: str) -> Any:
    raise RecipeValidationError(f"Non-finite JSON constant rejected: {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise RecipeValidationError(f"Duplicate JSON key rejected: {key!r}")
        result[key] = val
    return result


def _check_json_depth(value: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            raise RecipeValidationError(f"Recipe JSON exceeds max nesting depth of {max_depth}")
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list):
            children = item
        else:
            children = ()
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))


def _parse_strict_json(raw_json: bytes) -> dict[str, Any]:
    try:
        text = raw_json.decode("utf-8-sig")
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except RecipeValidationError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise RecipeValidationError(f"Malformed recipe JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RecipeValidationError("Recipe JSON root must be an object")
    _check_json_depth(parsed)
    return parsed


def _decode_v2_overrides(
    payload: dict[str, Any],
) -> tuple[
    HapticsDspOverrideModel | None,
    ReactiveTriggersOverrideModel | None,
    TriggerDetentsOverrideModel | None,
    DynamicLightbarMode | None,
]:
    try:
        hd = (
            HapticsDspOverrideModel.model_validate(_remap_keys(payload["hd"], _HD_EXPAND))
            if "hd" in payload and payload["hd"] is not None
            else None
        )
        rt = (
            ReactiveTriggersOverrideModel.model_validate(_remap_keys(payload["rt"], _RT_EXPAND))
            if "rt" in payload and payload["rt"] is not None
            else None
        )
        td = (
            TriggerDetentsOverrideModel.model_validate(_remap_keys(payload["td"], _TD_EXPAND))
            if "td" in payload and payload["td"] is not None
            else None
        )
        lm = validate_opt_led_mode(payload["lm"]) if "lm" in payload else None
    except (ValidationError, ValueError, TypeError) as exc:
        raise RecipeValidationError(f"Invalid DSB2 override field: {exc}") from exc
    return hd, rt, td, lm


def _validate_recipe_envelope(code: str) -> tuple[int, dict[str, Any]]:
    expected_ver, raw_json = _decode_and_decompress(code)
    payload = _parse_strict_json(raw_json)
    keys = set(payload.keys())
    allowed = (
        _ALLOWED_V2_TOP_KEYS if expected_ver == RECIPE_V2_SCHEMA_VERSION else _ALLOWED_TOP_KEYS
    )
    if unknown := (keys - allowed):
        raise RecipeValidationError(f"Unknown keys in recipe payload: {sorted(unknown)}")
    if missing := (_REQUIRED_TOP_KEYS - keys):
        raise RecipeValidationError(f"Missing required keys in recipe payload: {sorted(missing)}")
    raw_version = payload["v"]
    if type(raw_version) is not int or raw_version != expected_ver:
        raise RecipeValidationError(f"Unsupported recipe schema version: {raw_version!r}")
    return expected_ver, payload


def decode_recipe(code: str) -> DecodedRecipe:
    """Strictly decode, integrity-check, and validate a DSB1: or DSB2: shareable recipe code."""
    expected_ver, payload = _validate_recipe_envelope(code)
    name = _validate_text("n", payload["n"], 1, 80)
    desc = _validate_text("d", payload["d"], 0, 240) if "d" in payload else ""
    left = _validate_trigger_dict("left", payload["l"])
    right = _validate_trigger_dict("right", payload["r"])
    rgb = _validate_rgb(payload["rgb"], expect_list=True) if "rgb" in payload else _DEFAULT_RGB
    pl = (
        _require_strict_int("pl", payload["pl"], 0, 0x1F)
        if "pl" in payload
        else _DEFAULT_PLAYER_LEDS
    )
    ml = _require_strict_int("ml", payload["ml"], 0, 2) if "ml" in payload else _DEFAULT_MUTE_LED
    ah = payload.get("ah", _DEFAULT_AUDIO_HAPTICS)
    if type(ah) is not bool:
        raise RecipeValidationError(f"ah must be a bool, got {type(ah).__name__}")
    raw_extras = {k: payload[k] for k in _OPTIONAL_MIXER_BOUNDS if k in payload}
    valid_extras = _validate_extras(raw_extras, allow_enum=False)
    hd, rt, td, lm = (
        _decode_v2_overrides(payload)
        if expected_ver == RECIPE_V2_SCHEMA_VERSION
        else (None, None, None, None)
    )
    return DecodedRecipe(
        name=name,
        description=desc,
        left_trigger=left,
        right_trigger=right,
        lightbar_rgb=rgb,
        player_leds=pl,
        mute_led=ml,
        preserve_audio_haptics=ah,
        extras=MappingProxyType(valid_extras) if valid_extras else _EMPTY_EXTRAS,
        haptics_dsp=hd,
        reactive_triggers=rt,
        trigger_detents=td,
        led_mode=lm,
        schema_version=expected_ver,
    )
