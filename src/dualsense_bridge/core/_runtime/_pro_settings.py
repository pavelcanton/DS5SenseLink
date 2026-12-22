"""Unified atomic persistence for all 10 Pro runtime subsystems (settings.json, Layer 3)."""

from __future__ import annotations

import contextlib
import math
import pathlib
import threading
from collections.abc import Mapping
from dataclasses import asdict
from typing import Any

from dualsense_bridge.audio.dsp import MicDspConfig
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime._backup_journal import recover_pending_backup_journal
from dualsense_bridge.core._runtime._process_follow import AutoFollowConfig
from dualsense_bridge.core._runtime._trigger_rules import ReactiveTriggerConfig
from dualsense_bridge.core.audio_trigger import AudioTriggerConfig
from dualsense_bridge.core.hardware_deck import HardwareDeckConfig
from dualsense_bridge.core.led_effects import DynamicLightbarConfig
from dualsense_bridge.core.power_guardian import PowerGuardianConfig
from dualsense_bridge.core.profiles import sanitize_profile_id
from dualsense_bridge.core.trigger_detents import TriggerDetentConfig
from dualsense_bridge.paths import default_profiles_dir, user_data_dir

SETTINGS_SCHEMA_VERSION: int = 1
_MAX_SETTINGS_BYTES: int = 131_072
_lock_for_path = _fg.lock_for_path

PRO_SUBSYSTEM_KEYS: frozenset[str] = frozenset(
    {
        "power_guardian",
        "led_effects",
        "hardware_deck",
        "audio_trigger",
        "trigger_detents",
        "reactive_triggers",
        "auto_follow",
        "haptics",
        "mic_dsp",
        "connection_policy",
        "dsx_udp",
    }
)
_CONNECTION_POLICY_FIELDS: frozenset[str] = frozenset(
    {
        "auto_profile_enabled",
        "force_override_native",
        "sticky_on_alt_tab",
        "focus_debounce_s",
    }
)
_ALLOWED_ROOT_KEYS: frozenset[str] = frozenset(
    {"schema_version", "default_profile_id", *PRO_SUBSYSTEM_KEYS}
)
_FORBIDDEN_SECRET_TOKENS: tuple[str, ...] = (
    "nexus_api_key",
    "api_key",
    "mac_address",
    "bt_mac",
    "serial",
    "password",
    "secret",
    "token",
    "user_scan_dirs",
)
_HAPTICS_FIELDS: frozenset[str] = frozenset(
    {
        "crossover_hz",
        "haptics_gain",
        "speaker_passthrough_gain",
        "rumble_vcm_gain",
        "audio_to_haptics_enabled",
        "rumble_to_vcm_enabled",
        "haptics_mode",
        "center_duck_strength",
        "transient_boost",
    }
)
_MIC_DSP_FIELDS: frozenset[str] = frozenset(
    {
        "enabled",
        "hpf_cutoff_hz",
        "hop_ms",
        "lookahead_ms",
        "attack_open_ms",
        "release_ms",
        "open_threshold_db",
        "close_threshold_db",
        "closed_floor_db",
        "boost_db",
    }
)


def _is_forbidden_key(raw_k: str) -> bool:
    low = raw_k.strip().lower()
    return any(tok in low for tok in _FORBIDDEN_SECRET_TOKENS)


def _reject_forbidden_keys(mapping: Mapping[str, Any], *, label: str) -> None:
    """Iteratively reject forbidden secret/PII keys across nested mappings and sequences."""
    stack: list[tuple[Any, int]] = [(mapping, 0)]
    visited = 0
    while stack:
        cur, depth = stack.pop()
        if depth > 16 or visited > 4096:
            raise ValueError(f"{label} nesting or size exceeds safety cap")
        visited += 1
        if isinstance(cur, (list, tuple)):
            stack.extend((it, depth + 1) for it in cur if isinstance(it, (Mapping, list, tuple)))
            continue
        if not isinstance(cur, Mapping):
            continue
        for raw_k, val in cur.items():
            if not isinstance(raw_k, str):
                raise ValueError(f"{label} keys must be strings")
            if _is_forbidden_key(raw_k):
                raise ValueError(f"Refusing forbidden secret or PII key in {label}: {raw_k!r}")
            if isinstance(val, (Mapping, list, tuple)):
                stack.append((val, depth + 1))


def _default_connection_policy_dict() -> dict[str, Any]:
    return {
        "auto_profile_enabled": True,
        "force_override_native": False,
        "sticky_on_alt_tab": True,
        "focus_debounce_s": 1.5,
    }


def _validate_connection_policy_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    _reject_forbidden_keys(raw, label="connection_policy")
    unknown = sorted(set(raw) - _CONNECTION_POLICY_FIELDS)
    if unknown:
        raise ValueError(f"Unknown connection_policy fields: {', '.join(unknown)}")
    merged = _default_connection_policy_dict() | dict(raw)
    for bkey in ("auto_profile_enabled", "force_override_native", "sticky_on_alt_tab"):
        if type(merged[bkey]) is not bool:
            raise ValueError(f"connection_policy.{bkey} must be bool")
    deb = merged["focus_debounce_s"]
    if isinstance(deb, bool) or not isinstance(deb, (int, float)):
        raise ValueError("connection_policy.focus_debounce_s must be numeric")
    try:
        fdeb = float(deb)
    except OverflowError as exc:
        raise ValueError("connection_policy.focus_debounce_s numeric overflow") from exc
    if not math.isfinite(fdeb) or not (0.0 <= fdeb <= 10.0):
        raise ValueError("connection_policy.focus_debounce_s must be finite in [0.0, 10.0]")
    merged["focus_debounce_s"] = round(fdeb, 3)
    return merged


def _validate_haptics_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    _reject_forbidden_keys(raw, label="haptics")
    filtered = {k: v for k, v in raw.items() if k != "sample_rate"}
    unknown = sorted(set(filtered) - _HAPTICS_FIELDS)
    if unknown:
        raise ValueError(f"Unknown haptics fields: {', '.join(unknown)}")
    cfg = HapticsConfig(**(asdict(HapticsConfig()) | filtered))
    return {k: getattr(cfg, k) for k in sorted(_HAPTICS_FIELDS)}


def _validate_mic_dsp_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    _reject_forbidden_keys(raw, label="mic_dsp")
    filtered = {k: v for k, v in raw.items() if k != "sample_rate"}
    unknown = sorted(set(filtered) - _MIC_DSP_FIELDS)
    if unknown:
        raise ValueError(f"Unknown mic_dsp fields: {', '.join(unknown)}")
    cfg = MicDspConfig(**(asdict(MicDspConfig()) | filtered))
    return {k: getattr(cfg, k) for k in sorted(_MIC_DSP_FIELDS)}


def _validate_auto_follow_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    _reject_forbidden_keys(raw, label="auto_follow")
    base = AutoFollowConfig().to_dict()
    unknown = sorted(set(raw) - set(base))
    if unknown:
        raise ValueError(f"Unknown auto_follow fields: {', '.join(unknown)}")
    return AutoFollowConfig(**(base | dict(raw))).to_dict()


def _validate_reactive_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    _reject_forbidden_keys(raw, label="reactive_triggers")
    base = ReactiveTriggerConfig().to_dict()
    unknown = sorted(set(raw) - set(base))
    if unknown:
        raise ValueError(f"Unknown reactive_triggers fields: {', '.join(unknown)}")
    return ReactiveTriggerConfig(**(base | dict(raw))).to_dict()


def _validate_dsx_ttl_seconds(val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"dsx_udp.ttl_seconds must be a finite number, got {val!r}")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise ValueError("dsx_udp.ttl_seconds numeric overflow") from exc
    if not math.isfinite(fval) or fval < 0.0 or fval > 86_400.0 or (0.0 < fval < 1e-3):
        raise ValueError(f"dsx_udp.ttl_seconds must be 0 or in [0.001, 86400.0], got {val!r}")
    return 0.0 if fval == 0.0 else fval


def _validate_dsx_udp_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    _reject_forbidden_keys(raw, label="dsx_udp")
    unknown = sorted(set(raw) - {"ttl_seconds"})
    if unknown:
        raise ValueError(f"Unknown dsx_udp fields: {', '.join(unknown)}")
    return {"ttl_seconds": _validate_dsx_ttl_seconds(raw.get("ttl_seconds", 5.0))}


def validate_subsystem_config(section: str, raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate one Pro subsystem mapping against its domain config & Trigger Opcode Firewall."""
    if section not in PRO_SUBSYSTEM_KEYS:
        raise ValueError(f"Unsupported Pro settings section: {section!r}")
    if not isinstance(raw, Mapping):
        raise ValueError(f"{section} config must be a mapping")
    _reject_forbidden_keys(raw, label=section)
    if section == "power_guardian":
        return PowerGuardianConfig().with_patch(raw).to_dict()
    if section == "led_effects":
        return DynamicLightbarConfig().with_patch(raw).to_dict()
    if section == "hardware_deck":
        return HardwareDeckConfig().with_patch(raw).to_dict()
    if section == "audio_trigger":
        return AudioTriggerConfig().with_patch(raw).to_dict()
    if section == "trigger_detents":
        return TriggerDetentConfig().with_patch(raw).to_dict()
    if section == "reactive_triggers":
        return _validate_reactive_dict(raw)
    if section == "auto_follow":
        return _validate_auto_follow_dict(raw)
    if section == "haptics":
        return _validate_haptics_dict(raw)
    if section == "connection_policy":
        return _validate_connection_policy_dict(raw)
    if section == "dsx_udp":
        return _validate_dsx_udp_dict(raw)
    return _validate_mic_dsp_dict(raw)


def default_pro_settings_document() -> dict[str, Any]:
    """Return canonical factory defaults preserving all opt-in safety flags."""
    return {
        "schema_version": SETTINGS_SCHEMA_VERSION,
        "default_profile_id": "default",
        "power_guardian": PowerGuardianConfig().to_dict(),
        "led_effects": DynamicLightbarConfig().to_dict(),
        "hardware_deck": HardwareDeckConfig().to_dict(),
        "audio_trigger": AudioTriggerConfig().to_dict(),
        "trigger_detents": TriggerDetentConfig().to_dict(),
        "reactive_triggers": ReactiveTriggerConfig().to_dict(),
        "auto_follow": AutoFollowConfig().to_dict(),
        "haptics": {k: getattr(HapticsConfig(), k) for k in sorted(_HAPTICS_FIELDS)},
        "mic_dsp": {k: getattr(MicDspConfig(), k) for k in sorted(_MIC_DSP_FIELDS)},
        "connection_policy": _default_connection_policy_dict(),
        "dsx_udp": {"ttl_seconds": 5.0},
    }


def validate_settings_document(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Strictly validate a complete or partial settings.json document (fail-closed)."""
    if not isinstance(raw, Mapping):
        raise ValueError("settings document must be a JSON object")
    _reject_forbidden_keys(raw, label="settings")
    unknown = sorted(k for k in raw if k not in _ALLOWED_ROOT_KEYS)
    if unknown:
        raise ValueError(f"Unknown settings.json keys: {', '.join(unknown)}")
    out: dict[str, Any] = {"schema_version": SETTINGS_SCHEMA_VERSION}
    if "schema_version" in raw:
        ver = raw["schema_version"]
        if type(ver) is not int or ver != SETTINGS_SCHEMA_VERSION:
            raise ValueError(f"Unsupported settings schema_version: {ver!r}")
    if "default_profile_id" in raw:
        out["default_profile_id"] = sanitize_profile_id(str(raw["default_profile_id"]))
    for key in sorted(PRO_SUBSYSTEM_KEYS):
        if key in raw:
            val = raw[key]
            if not isinstance(val, Mapping):
                raise ValueError(f"settings.{key} must be a JSON object")
            out[key] = validate_subsystem_config(key, val)
    return out


def _known_fields_by_section() -> dict[str, frozenset[str]]:
    defaults = default_pro_settings_document()
    return {
        key: frozenset(defaults[key].keys())
        for key in PRO_SUBSYSTEM_KEYS
        if isinstance(defaults.get(key), Mapping)
    }


def _strip_forbidden_value(val: Any, *, depth: int, budget: list[int]) -> Any:
    if depth > 12 or budget[0] <= 0:
        return None
    budget[0] -= 1
    if isinstance(val, Mapping):
        out: dict[str, Any] = {}
        for raw_k, sub_v in val.items():
            if not isinstance(raw_k, str) or _is_forbidden_key(raw_k):
                continue
            out[raw_k] = _strip_forbidden_value(sub_v, depth=depth + 1, budget=budget)
        return out
    if isinstance(val, list):
        return [_strip_forbidden_value(item, depth=depth + 1, budget=budget) for item in val]
    if isinstance(val, tuple):
        return [_strip_forbidden_value(item, depth=depth + 1, budget=budget) for item in val]
    if isinstance(val, float) and not math.isfinite(val):
        return None
    return val


def _strip_forbidden_extra(extra: Mapping[str, Any]) -> dict[str, Any]:
    cleaned = _strip_forbidden_value(extra, depth=0, budget=[4096])
    return _fg.sanitize_json_extra_utf8(cleaned) if isinstance(cleaned, dict) else {}


def _serialize_bounded_settings(payload: Mapping[str, Any]) -> str:
    """Validate depth <= 12, reject NaN/Inf/surrogates, and enforce <= 128 KiB UTF-8 payload."""
    return _fg.encode_bounded_json(
        dict(payload),
        max_bytes=_MAX_SETTINGS_BYTES,
        max_depth=12,
        label="settings.json",
        sort_keys=True,
        trailing_newline=True,
    )


def _sanitize_tolerant_subsystem(
    key: str,
    raw_sec: Any,
    known_fields: frozenset[str],
    *,
    is_future: bool,
    out: dict[str, Any],
    extras: dict[str, Any],
) -> None:
    if not isinstance(raw_sec, Mapping):
        if is_future and raw_sec is not None:
            safe_raw = _strip_forbidden_value(raw_sec, depth=0, budget=[4096])
            if safe_raw is not None:
                extras[key] = safe_raw
        return
    k_sec, e_sec = _fg.split_known_and_extra_fields(raw_sec, known_fields)
    try:
        out[key] = validate_subsystem_config(key, k_sec)
    except (ValueError, TypeError, OverflowError):
        if is_future:
            safe_sec = _strip_forbidden_extra(raw_sec)
            if safe_sec:
                extras[key] = safe_sec
        return
    safe_e = _strip_forbidden_extra(e_sec)
    if safe_e:
        extras[key] = safe_e


def _sanitize_tolerant_doc_with_extras(
    parsed: object,
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    if not isinstance(parsed, dict):
        return {}, {}, True
    known_root, raw_root_extra = _fg.split_known_and_extra_fields(parsed, _ALLOWED_ROOT_KEYS)
    extras: dict[str, Any] = _strip_forbidden_extra(raw_root_extra)
    raw_sv = known_root.get("schema_version")
    is_future = (
        isinstance(raw_sv, int)
        and not isinstance(raw_sv, bool)
        and raw_sv > SETTINGS_SCHEMA_VERSION
    )
    if is_future:
        extras["schema_version"] = raw_sv
    out: dict[str, Any] = {}
    if "default_profile_id" in known_root and isinstance(known_root["default_profile_id"], str):
        try:
            out["default_profile_id"] = sanitize_profile_id(known_root["default_profile_id"])
        except ValueError:
            if is_future:
                safe_dp = _strip_forbidden_value(
                    known_root["default_profile_id"], depth=0, budget=[64]
                )
                if isinstance(safe_dp, str):
                    extras["default_profile_id"] = safe_dp
    sec_known = _known_fields_by_section()
    for key in sorted(PRO_SUBSYSTEM_KEYS):
        if key in known_root:
            _sanitize_tolerant_subsystem(
                key, known_root[key], sec_known[key], is_future=is_future, out=out, extras=extras
            )
    return out, extras, False


class ProSettingsStore:
    """Thread-safe atomic JSON store for all 10 Pro subsystems at user_data_dir()/settings.json."""

    def __init__(self, path: pathlib.Path | None = None) -> None:
        self._path = path
        self._swept = False
        self._recovered_journal = False

    def _maybe_recover_journal(self) -> None:
        if self._recovered_journal:
            return
        self._recovered_journal = True
        recover_pending_backup_journal(self.path.parent)

    @property
    def path(self) -> pathlib.Path:
        if self._path is not None:
            return self._path
        return user_data_dir(create=False) / "settings.json"

    @property
    def _bak_path(self) -> pathlib.Path:
        return self.path.with_name(f"{self.path.name}.bak")

    @property
    def _lock(self) -> threading.Lock:
        return _lock_for_path(self.path)

    def _read_single_json_locked(
        self, target: pathlib.Path
    ) -> tuple[dict[str, Any] | None, dict[str, Any], bool]:
        if _fg.has_symlink_or_mount_ancestor(target) or _fg.is_symlink_or_reparse(target):
            return None, {}, False
        if not target.exists():
            return None, {}, False
        try:
            raw = _fg.read_bounded_regular_text(target, max_bytes=_MAX_SETTINGS_BYTES)
            parsed = _fg.loads_strict_json(raw, max_depth=12)
        except FileNotFoundError:
            return None, {}, False
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None, {}, True
        doc, extras, invalid = _sanitize_tolerant_doc_with_extras(parsed)
        return (None, {}, True) if invalid else (doc, extras, False)

    def _read_doc_with_recovery_locked(self) -> tuple[dict[str, Any], dict[str, Any], bool]:
        target = self.path
        if not self._swept:
            self._swept = True
            _fg.sweep_orphan_tmp_files(target.parent)
        doc, extras, corrupt = self._read_single_json_locked(target)
        if doc is not None:
            return doc, extras, False
        if not corrupt:
            return {}, {}, False
        _fg.quarantine_corrupt_file(target, max_bytes=_MAX_SETTINGS_BYTES * 2, deduplicate=True)
        bak_doc, bak_extras, bak_corrupt = self._read_single_json_locked(self._bak_path)
        if bak_doc is not None and not bak_corrupt:
            with contextlib.suppress(OSError, ValueError):
                bak_sv = bak_extras.get("schema_version")
                ver = (
                    bak_sv
                    if isinstance(bak_sv, int)
                    and not isinstance(bak_sv, bool)
                    and bak_sv > SETTINGS_SCHEMA_VERSION
                    else SETTINGS_SCHEMA_VERSION
                )
                merged = _fg.merge_preserved_extra(
                    {"schema_version": ver, **bak_doc}, bak_extras
                )
                _fg.atomic_write_text(target, _serialize_bounded_settings(merged))
            return bak_doc, bak_extras, False
        return {}, {}, True

    def _write_doc_locked(
        self, doc: dict[str, Any], *, extras: Mapping[str, Any] | None = None
    ) -> None:
        target = self.path
        _fg.refuse_symlink_or_reparse(target.parent, label="settings directory")
        _fg.refuse_symlink_or_reparse(target, label="settings.json")
        _fg.refuse_symlink_or_reparse(self._bak_path, label="settings.json.bak")
        safe_extras = _strip_forbidden_extra(extras) if extras else None
        extra_sv = safe_extras.get("schema_version") if safe_extras else None
        ver = (
            extra_sv
            if isinstance(extra_sv, int)
            and not isinstance(extra_sv, bool)
            and extra_sv > SETTINGS_SCHEMA_VERSION
            else SETTINGS_SCHEMA_VERSION
        )
        payload = _fg.merge_preserved_extra({"schema_version": ver, **doc}, safe_extras)
        serialized = _serialize_bounded_settings(payload)
        if target.exists():
            with contextlib.suppress(OSError, ValueError, UnicodeDecodeError):
                prev_raw = _fg.read_bounded_regular_bytes(target, max_bytes=_MAX_SETTINGS_BYTES)
                prev_parsed = _fg.loads_strict_json(prev_raw.decode("utf-8-sig"), max_depth=12)
                if isinstance(prev_parsed, dict):
                    _fg.atomic_write_bytes(self._bak_path, prev_raw)
        _fg.atomic_write_text(target, serialized)

    def load(self) -> dict[str, Any]:
        """Load persisted validated Pro settings (empty dict on clean install)."""
        self._maybe_recover_journal()
        with self._lock:
            doc, _extras, _corrupt = self._read_doc_with_recovery_locked()
            return dict(doc)

    def effective_schema_version(self) -> int:
        """Return preserved on-disk schema_version when > current, else SETTINGS_SCHEMA_VERSION."""
        self._maybe_recover_journal()
        with self._lock:
            doc, extras, _corrupt = self._read_single_json_locked(self.path)
            if doc is None:
                return SETTINGS_SCHEMA_VERSION
            sv = extras.get("schema_version")
            if isinstance(sv, int) and not isinstance(sv, bool) and sv > SETTINGS_SCHEMA_VERSION:
                return sv
            return SETTINGS_SCHEMA_VERSION

    def save_subsystem(self, section: str, config: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and atomically persist one Pro subsystem config."""
        clean = validate_subsystem_config(section, config)
        self._maybe_recover_journal()
        with self._lock:
            doc, extras, _ = self._read_doc_with_recovery_locked()
            doc[section] = clean
            self._write_doc_locked(doc, extras=extras)
            return dict(clean)

    def save_default_profile(self, profile_id: str) -> str:
        """Validate and atomically persist default_profile_id."""
        safe_id = sanitize_profile_id(profile_id)
        self._maybe_recover_journal()
        with self._lock:
            doc, extras, _ = self._read_doc_with_recovery_locked()
            doc["default_profile_id"] = safe_id
            self._write_doc_locked(doc, extras=extras)
            return safe_id

    def save_snapshot(
        self, raw: Mapping[str, Any], *, preserve_extras: bool = False
    ) -> dict[str, Any]:
        """Strictly validate and atomically persist a full/partial settings snapshot."""
        clean = validate_settings_document(raw)
        self._maybe_recover_journal()
        with self._lock:
            extras: dict[str, Any] | None = None
            if preserve_extras:
                _doc, extras, _corrupt = self._read_doc_with_recovery_locked()
            self._write_doc_locked(
                {k: v for k, v in clean.items() if k != "schema_version"},
                extras=extras,
            )
            return dict(clean)

    def merge_snapshot(
        self, raw: Mapping[str, Any], *, preserve_extras: bool = True
    ) -> dict[str, Any]:
        """Strictly validate and atomically merge a partial settings snapshot under self._lock."""
        clean = validate_settings_document(raw)
        incoming = {k: v for k, v in clean.items() if k != "schema_version"}
        self._maybe_recover_journal()
        with self._lock:
            doc, extras, _corrupt = self._read_doc_with_recovery_locked()
            merged = {**doc, **incoming}
            self._write_doc_locked(merged, extras=(extras if preserve_extras else None))
            return dict(merged)

    def snapshot_raw_files(self) -> tuple[bytes | None, bytes | None]:
        """Capture exact raw bytes (or None if absent) of settings.json and settings.json.bak."""
        with self._lock:
            _fg.refuse_symlink_or_reparse(self.path, label="settings.json")
            _fg.refuse_symlink_or_reparse(self._bak_path, label="settings.json.bak")
            main_raw = (
                _fg.read_bounded_regular_bytes(self.path, max_bytes=_MAX_SETTINGS_BYTES)
                if self.path.exists()
                else None
            )
            bak_raw = (
                _fg.read_bounded_regular_bytes(self._bak_path, max_bytes=_MAX_SETTINGS_BYTES)
                if self._bak_path.exists()
                else None
            )
            return main_raw, bak_raw

    def restore_raw_files(self, main_raw: bytes | None, bak_raw: bytes | None) -> None:
        """Restore exact prior bytes (or unlink if previously absent) for rollback atomicity."""
        with self._lock:
            _fg.refuse_symlink_or_reparse(self.path, label="settings.json")
            _fg.refuse_symlink_or_reparse(self._bak_path, label="settings.json.bak")
            if main_raw is None:
                if self.path.exists():
                    _fg.unlink_with_retry(self.path, missing_ok=True)
            else:
                _fg.atomic_write_bytes(self.path, main_raw)
            if bak_raw is None:
                if self._bak_path.exists():
                    _fg.unlink_with_retry(self._bak_path, missing_ok=True)
            else:
                _fg.atomic_write_bytes(self._bak_path, bak_raw)

    def reset(self) -> dict[str, Any]:
        """Atomically reset settings.json to safe factory defaults."""
        defaults = default_pro_settings_document()
        with self._lock:
            self._write_doc_locked({k: v for k, v in defaults.items() if k != "schema_version"})
            return dict(defaults)


def resolve_engine_settings_store(engine: Any) -> ProSettingsStore:
    """Resolve the canonical ProSettingsStore bound to engine (isolated when profile_dir custom)."""
    existing = getattr(engine, "_pro_settings_store", None)
    if isinstance(existing, ProSettingsStore):
        return existing
    prof_store = getattr(engine, "_profiles", None)
    pdir = getattr(prof_store, "_dir", None)
    if isinstance(pdir, pathlib.Path):
        with contextlib.suppress(OSError):
            if pdir.resolve() != default_profiles_dir().resolve():
                store = ProSettingsStore(pdir.parent / "settings.json")
                engine._pro_settings_store = store
                return store
    store = ProSettingsStore()
    engine._pro_settings_store = store
    return store


def _apply_haptics_and_mic(engine: Any, doc: Mapping[str, Any]) -> None:
    if isinstance(raw_h := doc.get("haptics"), Mapping):
        with contextlib.suppress(ValueError, TypeError):
            h_cfg = HapticsConfig(**(asdict(HapticsConfig()) | dict(raw_h)))
            engine._audio.update_haptics_config(h_cfg)
            engine._live_haptics.update_config(h_cfg)
            engine._haptics_baseline = None
    if isinstance(raw_m := doc.get("mic_dsp"), Mapping):
        with contextlib.suppress(ValueError, TypeError):
            m_cfg = MicDspConfig(**(asdict(MicDspConfig()) | dict(raw_m)))
            engine._audio.update_mic_dsp_config(m_cfg)


def _apply_connection_policy_cfg(engine: Any, cp: Mapping[str, Any], *, flush: bool) -> None:
    with contextlib.suppress(ValueError, RuntimeError, TypeError, OverflowError):
        pol = getattr(engine, "_policy", None)
        if "auto_profile_enabled" in cp and type(cp["auto_profile_enabled"]) is bool:
            pol_auto = None if flush else getattr(pol, "set_auto_profile_enabled", None)
            if callable(pol_auto):
                pol_auto(cp["auto_profile_enabled"])
            else:
                engine.set_auto_profile_enabled(cp["auto_profile_enabled"])
        pol_kwargs: dict[str, Any] = {}
        if "force_override_native" in cp and type(cp["force_override_native"]) is bool:
            pol_kwargs["force_override_native"] = cp["force_override_native"]
        if pol is not None and hasattr(pol, "sticky_on_alt_tab"):
            if "sticky_on_alt_tab" in cp and type(cp["sticky_on_alt_tab"]) is bool:
                pol_kwargs["sticky_on_alt_tab"] = cp["sticky_on_alt_tab"]
            if (
                "focus_debounce_s" in cp
                and not isinstance(cp["focus_debounce_s"], bool)
                and isinstance(cp["focus_debounce_s"], (int, float))
                and math.isfinite(float(cp["focus_debounce_s"]))
            ):
                pol_kwargs["focus_debounce_s"] = float(cp["focus_debounce_s"])
        if not pol_kwargs:
            return
        pol_apply = None if flush else getattr(pol, "apply_connection_policy", None)
        if callable(pol_apply):
            pol_apply(
                getattr(engine, "_transport", None),
                force_override_native=pol_kwargs.get("force_override_native"),
                simulated_connection_mode=None,
                direct_hid_yield_games=None,
                force_profile_games=None,
                sticky_on_alt_tab=pol_kwargs.get("sticky_on_alt_tab"),
                focus_debounce_s=pol_kwargs.get("focus_debounce_s"),
                now=None,
            )
        else:
            engine.set_connection_policy(**pol_kwargs)


_ENGINE_BASELINE_ATTRS: tuple[str, ...] = (
    "_haptics_baseline", "_led_mode_baseline", "_detents_baseline", "_reactive_baseline",
)


def snapshot_engine_baselines(engine: Any) -> dict[str, Any]:
    """Capture engine profile-override baseline markers for atomic rollback."""
    return {a: getattr(engine, a) for a in _ENGINE_BASELINE_ATTRS if hasattr(engine, a)}


def restore_engine_baselines(engine: Any, baselines: Mapping[str, Any]) -> None:
    """Restore previously captured engine baseline markers on rollback."""
    for attr in _ENGINE_BASELINE_ATTRS:
        if attr in baselines:
            with contextlib.suppress(AttributeError):
                setattr(engine, attr, baselines[attr])


def _apply_subsystem_configs(engine: Any, doc: Mapping[str, Any], *, flush: bool = True) -> None:
    if isinstance(pg := doc.get("power_guardian"), Mapping):
        with contextlib.suppress(ValueError, RuntimeError):
            engine._fw2.update_power_guardian_config(pg)
    if isinstance(led := doc.get("led_effects"), Mapping):
        with contextlib.suppress(ValueError, RuntimeError):
            engine._fw2.update_led_effects_config(led)
            engine._led_mode_baseline = None
    if isinstance(dk := doc.get("hardware_deck"), Mapping):
        with contextlib.suppress(ValueError, RuntimeError):
            engine._fw2.update_hardware_deck_config(dk)
    if isinstance(a2t := doc.get("audio_trigger"), Mapping):
        with contextlib.suppress(ValueError, RuntimeError):
            upd_a2t = getattr(engine, "update_audio_trigger_config", None)
            if flush and callable(upd_a2t):
                upd_a2t(dict(a2t))
            else:
                mode = str(getattr(engine, "effective_connection_mode", "mock"))
                engine._audio.update_audio_trigger_config(a2t, connection_mode=mode)
                if a2t.get("enabled") is False and (arb := getattr(engine, "_arbiter", None)):
                    arb.clear_layer("AUDIO_TRIGGER")
    if isinstance(td := doc.get("trigger_detents"), Mapping):
        with contextlib.suppress(ValueError, RuntimeError):
            engine._fw3.update_trigger_detents_config(td)
            engine._detents_baseline = None
    if isinstance(rt := doc.get("reactive_triggers"), Mapping):
        with contextlib.suppress(ValueError, RuntimeError):
            engine._reactive_triggers.update_config(rt)
            engine._reactive_baseline = None
    if isinstance(af := doc.get("auto_follow"), Mapping):
        with contextlib.suppress(ValueError, RuntimeError):
            engine._fw3.update_auto_follow_config(af)
    if isinstance(cp := doc.get("connection_policy"), Mapping):
        _apply_connection_policy_cfg(engine, cp, flush=flush)
    if isinstance(dsx_cfg := doc.get("dsx_udp"), Mapping) and "ttl_seconds" in dsx_cfg:
        ttl_val = float(dsx_cfg["ttl_seconds"])
        engine._dsx_ttl_seconds = ttl_val
        setter = getattr(engine, "_dsx_ttl_setter", None)
        if callable(setter):
            with contextlib.suppress(ValueError, RuntimeError):
                setter(ttl_val)


def apply_pro_settings_live(
    engine: Any, doc: Mapping[str, Any], *, select_default: bool = True, flush: bool = True
) -> None:
    """Apply validated Pro subsystem configs + optional default_profile_id into live engine."""
    _apply_haptics_and_mic(engine, doc)
    _apply_subsystem_configs(engine, doc, flush=flush)
    if select_default:
        pid = doc.get("default_profile_id")
        if not isinstance(pid, str) or not pid:
            pid = getattr(engine, "default_profile_id", "default")
        if isinstance(pid, str) and pid:
            with contextlib.suppress(KeyError, ValueError, RuntimeError):
                prof = engine._profiles.get(pid)
                with engine._policy.lock:
                    engine._arbiter.select_default_profile(
                        prof.to_output_command(), label=prof.id
                    )
                    engine._default_profile_id = prof.id
                    engine._fw3.sync_primary_slot_profile(prof.id)
                    engine._sync_profile_haptics_dsp(prof)
    if flush:
        tx = getattr(engine, "_transport", None)
        flush_safe = getattr(engine, "_flush_output_safe", None)
        if tx is not None and getattr(tx, "is_connected", False) and callable(flush_safe):
            flush_safe(note="pro_settings_live")


def hydrate_pro_settings(engine: Any) -> dict[str, Any]:
    """Hydrate all 10 validated Pro subsystem configs + default_profile_id into engine."""
    try:
        doc = resolve_engine_settings_store(engine).load()
    except (OSError, ValueError, RuntimeError):
        return {}
    if not doc:
        return {}
    apply_pro_settings_live(engine, doc)
    return doc


def _snapshot_connection_policy(engine: Any) -> dict[str, Any]:
    pol = getattr(engine, "_policy", None)
    pol_lock = getattr(pol, "lock", None)
    with pol_lock if pol_lock is not None else contextlib.nullcontext():
        return {
            "auto_profile_enabled": bool(
                getattr(pol, "auto_profile_enabled", getattr(pol, "_auto_profile_enabled", True))
            ),
            "force_override_native": bool(
                getattr(pol, "force_override_native", getattr(pol, "_force_override_native", False))
            ),
            "sticky_on_alt_tab": bool(
                getattr(pol, "sticky_on_alt_tab", getattr(pol, "_sticky_on_alt_tab", True))
            ),
            "focus_debounce_s": float(
                getattr(pol, "focus_debounce_s", getattr(pol, "_focus_debounce_s", 1.5))
            ),
        }


def snapshot_engine_pro_settings(engine: Any) -> dict[str, Any]:
    """Build a validated Zero-PII Pro settings snapshot from live engine baselines."""
    h_base = getattr(engine, "_haptics_baseline", None)
    h_cfg = h_base if h_base is not None else engine._audio.haptics_config
    m_cfg = engine._audio.mic_dsp_config
    led_cfg = dict(engine._fw2.get_led_effects_status()["config"])
    led_base = getattr(engine, "_led_mode_baseline", None)
    if isinstance(led_base, str) and led_base:
        led_cfg["mode"] = led_base
    det_base = getattr(engine, "_detents_baseline", None)
    td_cfg = (
        dict(det_base.to_dict())
        if det_base is not None and hasattr(det_base, "to_dict")
        else dict(engine._fw3.get_trigger_detents_status()["config"])
    )
    rt_base = getattr(engine, "_reactive_baseline", None)
    rt_cfg = (
        dict(rt_base.to_dict())
        if rt_base is not None and hasattr(rt_base, "to_dict")
        else dict(engine._reactive_triggers.get_status()["config"])
    )
    schema_ver = SETTINGS_SCHEMA_VERSION
    with contextlib.suppress(OSError, ValueError, RuntimeError, AttributeError):
        schema_ver = resolve_engine_settings_store(engine).effective_schema_version()
    return {
        "schema_version": schema_ver,
        "default_profile_id": engine.default_profile_id,
        "power_guardian": dict(engine._fw2.get_power_guardian_status()["config"]),
        "led_effects": led_cfg,
        "hardware_deck": dict(engine._fw2.get_hardware_deck_status()["config"]),
        "audio_trigger": dict(engine.get_audio_trigger_status()["config"]),
        "trigger_detents": td_cfg,
        "reactive_triggers": rt_cfg,
        "auto_follow": dict(engine._fw3.get_auto_follow_config()),
        "haptics": {k: getattr(h_cfg, k) for k in sorted(_HAPTICS_FIELDS)},
        "mic_dsp": {k: getattr(m_cfg, k) for k in sorted(_MIC_DSP_FIELDS)},
        "connection_policy": _snapshot_connection_policy(engine),
        "dsx_udp": {"ttl_seconds": float(getattr(engine, "_dsx_ttl_seconds", 5.0))},
    }


def reset_engine_pro_settings(engine: Any) -> dict[str, Any]:
    """Reset all 10 Pro subsystems + default_profile_id to safe defaults and persist atomically."""
    defaults = default_pro_settings_document()
    _apply_haptics_and_mic(engine, defaults)
    _apply_subsystem_configs(engine, defaults)
    with engine._policy.lock, contextlib.suppress(KeyError, ValueError):
        prof = engine._profiles.get("default")
        engine._arbiter.select_default_profile(prof.to_output_command(), label=prof.id)
        engine._default_profile_id = prof.id
        engine._fw3.sync_primary_slot_profile(prof.id)
        engine._sync_profile_haptics_dsp(prof)
    with contextlib.suppress(OSError, ValueError, RuntimeError):
        engine.get_easy_prefs_store().clear_pro_features()
    engine._flush_output_safe(note="settings_reset")
    return resolve_engine_settings_store(engine).reset()


class _ProSettingsEngineMixin:
    """Engine-level Pro settings persistence, reset, auto-follow & recipe override facade."""

    def get_auto_follow_config(self: Any) -> dict[str, Any]:
        """Return validated public Auto-Follow configuration dictionary."""
        res: dict[str, Any] = self._fw3.get_auto_follow_config()
        return res

    def persist_pro_feature_config(self: Any, section: str, config: dict[str, Any]) -> None:
        """Persist one validated Pro subsystem config to settings.json & legacy easy_prefs."""
        from dualsense_bridge.core._runtime._easy_prefs import _PRO_FEATURE_SECTIONS

        resolve_engine_settings_store(self).save_subsystem(section, config)
        if section in _PRO_FEATURE_SECTIONS:
            self.get_easy_prefs_store().save_pro_feature_config(section, config)

    def persist_default_profile(self: Any, profile_id: str) -> None:
        """Persist default_profile_id atomically in settings.json."""
        resolve_engine_settings_store(self).save_default_profile(profile_id)

    def reset_pro_settings(self: Any) -> dict[str, Any]:
        """Reset all 11 Pro subsystems and default_profile_id to safe defaults."""
        return reset_engine_pro_settings(self)

    def apply_recipe_overrides(self: Any, source: Any) -> None:
        """Apply optional DSB2 behavioral overrides (haptics/reactive/detents/LED) live."""
        with self._policy.lock:
            self._sync_profile_haptics_dsp(source)
        self._flush_output_safe(note="recipe_overrides")

    def get_dsx_ttl_seconds(self: Any) -> float:
        return float(getattr(self, "_dsx_ttl_seconds", 5.0))

    def set_dsx_ttl_seconds(self: Any, ttl_seconds: float) -> None:
        clean = _validate_dsx_ttl_seconds(ttl_seconds)
        setter = getattr(self, "_dsx_ttl_setter", None)
        if callable(setter):
            setter(clean)
        self._dsx_ttl_seconds = clean

    def bind_dsx_server(self: Any, dsx_server: Any) -> None:
        if callable(on_chg := getattr(dsx_server, "on_active_game_changed", None)):
            self.add_active_game_listener(on_chg)
        if callable(set_ttl := getattr(dsx_server, "set_ttl_seconds", None)):
            self._dsx_ttl_setter = set_ttl
            self._dsx_ttl_seconds = float(getattr(dsx_server, "ttl_seconds", 5.0))

    def is_hid_open_blocked(self: Any) -> bool:
        if not self.is_mock or bool(getattr(self, "_explicit_mock", False)):
            return False
        if "_hid_open_blocked" in self.__dict__:
            return bool(self._hid_open_blocked)
        return bool(getattr(getattr(self, "_transport", None), "_hid_open_blocked", False))


__all__ = [
    "PRO_SUBSYSTEM_KEYS",
    "SETTINGS_SCHEMA_VERSION",
    "ProSettingsStore",
    "_ProSettingsEngineMixin",
    "apply_pro_settings_live",
    "default_pro_settings_document",
    "hydrate_pro_settings",
    "reset_engine_pro_settings",
    "resolve_engine_settings_store",
    "snapshot_engine_pro_settings",
    "validate_settings_document",
    "validate_subsystem_config",
]
