"""Stdlib-only headless local CLI remote for DS5SenseLink (Layer 4, `ds5-senselink ctl`).

STRICT SECURITY & PERFORMANCE INVARIANTS:
- 100% Python stdlib + Layer 0 `protocol.triggers` ONLY (zero `aiohttp`/`pydantic` import).
- Strict loopback host allowlist (`127.0.0.1`, `localhost`, `::1`); zero external sockets.
- Port 3240 (RuDesktop / USB-IP) hard-blocked for both server and DSU targets.
- Automatic `GET /api/state` CSRF handshake with matching `Host` and `Origin` headers.
- Recursively strips `csrf_token` from all returned/printed payloads.
- Enforces Trigger Opcode Firewall (blocks 0xFC-0xFE & deprecated/unknown modes) client-side.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import sys
import time
from collections.abc import Callable
from typing import Any

import dualsense_bridge.web._client_discovery as _cd
from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    UnsafeTriggerOpcodeError,
)
from dualsense_bridge.web._client_discovery import ClientHttpError as ClientHttpError
from dualsense_bridge.web._client_discovery import ClientTransportError as ClientTransportError
from dualsense_bridge.web._client_discovery import ClientValidationError as ClientValidationError

DEFAULT_BRIDGE_HOST, DEFAULT_BRIDGE_PORT = _cd.DEFAULT_BRIDGE_HOST, _cd.DEFAULT_BRIDGE_PORT
DEFAULT_TIMEOUT_S, FORBIDDEN_PORT = _cd.DEFAULT_TIMEOUT_S, _cd.FORBIDDEN_PORT
LOOPBACK_HOSTS, _REDACTED_KEYS = _cd.LOOPBACK_HOSTS, _cd._REDACTED_KEYS
_OVERLAY_ALLOWLIST, _OVERLAY_DEFAULTS = _cd._OVERLAY_ALLOWLIST, _cd._OVERLAY_DEFAULTS
_format_host_header = _cd._format_host_header
_has_unsafe_path_component, _is_reparse_or_symlink = (
    _cd._has_unsafe_path_component, _cd._is_reparse_or_symlink,
)
_resolve_trigger_mode, _trigger_effect_to_payload = (
    _cd._resolve_trigger_mode, _cd._trigger_effect_to_payload,
)
_validate_finite_range, _validate_trigger_dict_client = (
    _cd._validate_finite_range, _cd._validate_trigger_dict_client,
)
add_ctl_backup_parser, build_overlay_url = _cd.add_ctl_backup_parser, _cd.build_overlay_url
discover_runtime_endpoint, dispatch_backup_ctl = (
    _cd.discover_runtime_endpoint, _cd.dispatch_backup_ctl,
)
format_ctl_human_output, is_cold_standby_state = (
    _cd.format_ctl_human_output, _cd.is_cold_standby_state,
)
strip_csrf_tokens, validate_local_port = _cd.strip_csrf_tokens, _cd.validate_local_port
validate_loopback_host, validate_request_path, validate_timeout = (
    _cd.validate_loopback_host, _cd.validate_request_path, _cd.validate_timeout,
)

_REEXPORTS = (
    _OVERLAY_ALLOWLIST, _OVERLAY_DEFAULTS, _REDACTED_KEYS, _has_unsafe_path_component,
    _is_reparse_or_symlink,
)

_MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024
_EASY_PRESETS: tuple[str, ...] = ("auto", "fps", "race", "story", "eco")


def _parse_zones_csv(raw: str) -> tuple[int, ...]:
    parts = [tok.strip() for tok in raw.split(",")]
    if len(parts) != 10:
        raise ClientValidationError("--zones must contain exactly 10 comma-separated ints (0..8)")
    out: list[int] = []
    for tok in parts:
        if not tok.isascii() or not tok.isdigit():
            raise ClientValidationError(f"Invalid zone value {tok!r}; expected integer 0..8")
        val = int(tok)
        if not 0 <= val <= 8:
            raise ClientValidationError(f"Zone value {val} out of range [0, 8]")
        out.append(val)
    return tuple(out)


def build_validated_trigger_payload(
    *,
    preset: str | None = None,
    mode: str | None = None,
    position: int = 0,
    end_position: int = 6,
    strength: int = 0,
    snap_force: int = 4,
    frequency: int = 20,
    zones_csv: str | None = None,
) -> dict[str, Any]:
    """Validate trigger parameters client-side through TriggerEffect & Opcode Firewall."""
    if preset is not None:
        key = preset.strip()
        if key not in TRIGGER_PRESETS:
            valid = ", ".join(sorted(TRIGGER_PRESETS))
            raise ClientValidationError(f"Unknown preset {preset!r}. Valid presets: {valid}")
        eff = TRIGGER_PRESETS[key]
    else:
        if mode is None:
            raise ClientValidationError("Provide either --preset <name> or --mode <mode>")
        valid_mode = _resolve_trigger_mode(mode)
        zones = _parse_zones_csv(zones_csv) if zones_csv is not None else None
        try:
            eff = TriggerEffect(
                mode=valid_mode, position=position, end_position=end_position,
                strength=strength, snap_force=snap_force, frequency=frequency, zones=zones,
            )
        except (UnsafeTriggerOpcodeError, ValueError, TypeError) as exc:
            raise ClientValidationError(str(exc)) from exc
    try:
        eff.encode()
    except (UnsafeTriggerOpcodeError, ValueError) as exc:
        raise ClientValidationError(str(exc)) from exc
    return _trigger_effect_to_payload(eff)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _decode_json_body(raw: bytes, status: int) -> dict[str, Any]:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ClientTransportError(f"Invalid JSON from Bridge (HTTP {status})") from exc
    if not isinstance(parsed, dict):
        raise ClientTransportError(f"Unexpected JSON payload from Bridge (HTTP {status})")
    return parsed


class BridgeLocalClient:
    """Stdlib-only loopback REST client with automatic CSRF handshake and zero token leaks."""

    def __init__(
        self,
        host: str = DEFAULT_BRIDGE_HOST,
        port: int = DEFAULT_BRIDGE_PORT,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        self.host: str = ""
        self.port: int = DEFAULT_BRIDGE_PORT
        self.timeout: float = validate_timeout(timeout)
        self._host_header: str = ""
        self._origin: str = ""
        self._csrf_token: str | None = None
        self._set_endpoint(host, port)

    def _set_endpoint(self, host: str, port: int) -> None:
        self.host = validate_loopback_host(host)
        self.port = validate_local_port(port)
        self._host_header = _format_host_header(self.host, self.port)
        self._origin = f"http://{self._host_header}"
        self._csrf_token = None

    def _try_rediscover_endpoint(
        self, resolver: Callable[[], tuple[str, int] | None] | None
    ) -> bool:
        if resolver is None:
            return False
        found = resolver()
        if found is None:
            return False
        try:
            new_host = validate_loopback_host(found[0])
            new_port = validate_local_port(found[1])
        except ClientValidationError:
            return False
        if (new_host, new_port) == (self.host, self.port):
            return False
        self._set_endpoint(new_host, new_port)
        return True

    def __repr__(self) -> str:
        return f"BridgeLocalClient(host={self.host!r}, port={self.port}, timeout={self.timeout})"

    def _raw_request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        csrf_token: str | None = None,
        timeout: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        clean_path = validate_request_path(path)
        headers: dict[str, str] = {
            "Host": self._host_header, "Origin": self._origin,
            "Accept": "application/json", "Connection": "close",
        }
        body_bytes: bytes | None = None
        if payload is not None:
            try:
                body_bytes = json.dumps(payload, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
                raise ClientValidationError(f"Invalid JSON request payload: {exc}") from exc
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body_bytes))
        if csrf_token is not None:
            headers["X-CSRF-Token"] = csrf_token
        eff_timeout = self.timeout if timeout is None else validate_timeout(timeout)
        conn = http.client.HTTPConnection(self.host, self.port, timeout=eff_timeout)
        try:
            conn.request(method, clean_path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise ClientTransportError("Bridge response exceeded 2 MiB safety cap")
            return int(resp.status), _decode_json_body(raw, int(resp.status))
        except (OSError, http.client.HTTPException) as exc:
            raise ClientTransportError(
                f"Cannot reach DS5SenseLink at {self._origin}: {type(exc).__name__}"
            ) from exc
        finally:
            conn.close()

    def _fetch_csrf_token(self) -> str:
        status, doc = self._raw_request("GET", "/api/state")
        if status >= 400 or doc.get("ok") is False:
            err = str(doc.get("error") or f"HTTP {status}")
            raise ClientHttpError(f"Bridge CSRF handshake failed: {err}", status=status)
        data = doc.get("data")
        token = data.get("csrf_token") if isinstance(data, dict) else None
        if (
            not isinstance(token, str)
            or not token.strip()
            or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in token)
        ):
            raise ClientTransportError("Bridge /api/state did not return a valid CSRF token")
        self._csrf_token = token
        return token

    def get(self, path: str, *, timeout: float | None = None) -> dict[str, Any]:
        """Perform GET against local Bridge and return response with csrf_token stripped."""
        status, doc = (
            self._raw_request("GET", path)
            if timeout is None
            else self._raw_request("GET", path, timeout=timeout)
        )
        if status >= 400 or doc.get("ok") is False:
            err = str(doc.get("error") or f"HTTP {status}")
            raise ClientHttpError(f"GET {path} failed ({status}): {err}", status=status)
        cleaned: dict[str, Any] = strip_csrf_tokens(doc)
        return cleaned

    def post(self, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Perform CSRF-authenticated POST against local Bridge, retrying once on 403 refresh."""
        body = {} if payload is None else payload
        token = self._csrf_token or self._fetch_csrf_token()
        status, doc = self._raw_request("POST", path, body, csrf_token=token)
        if status == 403:
            self._csrf_token = None
            token = self._fetch_csrf_token()
            status, doc = self._raw_request("POST", path, body, csrf_token=token)
        if status >= 400 or doc.get("ok") is False:
            err = str(doc.get("error") or f"HTTP {status}")
            raise ClientHttpError(f"POST {path} failed ({status}): {err}", status=status)
        cleaned: dict[str, Any] = strip_csrf_tokens(doc)
        return cleaned

    def get_status(self, *, timeout: float | None = None) -> dict[str, Any]:
        doc = self.get("/api/state") if timeout is None else self.get("/api/state", timeout=timeout)
        data = doc.get("data")
        return data if isinstance(data, dict) else doc

    def get_battery(self) -> dict[str, Any]:
        state = self.get_status()
        if is_cold_standby_state(state):
            return {
                "connected": False,
                "connection_mode": "none",
                "battery_percent": None,
                "battery_status": "unknown",
                "usb_power": False,
            }
        inp, dev = _as_dict(state.get("input")), _as_dict(state.get("device"))
        return {
            "connected": bool(state.get("connected", False)),
            "connection_mode": dev.get("connection_mode", "unknown"),
            "battery_percent": inp.get("battery_percent"),
            "battery_status": inp.get("battery_status", "unknown"),
            "usb_power": bool(inp.get("usb_power", False)),
        }

    def list_profiles(self) -> list[dict[str, Any]]:
        doc = self.get("/api/profiles")
        profs = _as_dict(doc.get("data")).get("profiles")
        return profs if isinstance(profs, list) else []

    def select_profile(self, profile_id: str) -> dict[str, Any]:
        cleaned = profile_id.strip()
        if not cleaned:
            raise ClientValidationError("profile_id must be non-empty")
        return self.post("/api/profiles/select", {"profile_id": cleaned})

    def apply_trigger(self, side: str, trigger: dict[str, Any]) -> dict[str, Any]:
        if side not in ("left", "right"):
            raise ClientValidationError(f"side must be 'left' or 'right', got {side!r}")
        validated = _validate_trigger_dict_client(trigger)
        return self.post("/api/triggers", {"side": side, "trigger": validated})

    def disarm_triggers(self, side: str = "both") -> dict[str, Any]:
        if side not in ("left", "right", "both"):
            raise ClientValidationError(f"side must be 'left', 'right', or 'both', got {side!r}")
        sides = ("left", "right") if side == "both" else (side,)
        off_payload = build_validated_trigger_payload(mode="off")
        results: dict[str, Any] = {}
        errors: dict[str, ClientTransportError] = {}
        for s in sides:
            try:
                results[s] = self.apply_trigger(s, off_payload).get("data", {})
            except ClientTransportError as exc:
                errors[s] = exc
        if errors:
            first = next(iter(errors.values()))
            failed = ", ".join(errors)
            msg = f"Failed to disarm trigger(s) [{failed}]: {first}"
            if all(isinstance(e, ClientHttpError) for e in errors.values()) and isinstance(
                first, ClientHttpError
            ):
                raise ClientHttpError(msg, status=first.status) from first
            raise ClientTransportError(msg) from first
        return {"ok": True, "disarmed": list(sides), "results": results}

    def apply_recipe(self, code: str, *, save_as: str | None = None) -> dict[str, Any]:
        cleaned = code.strip()
        if not cleaned:
            raise ClientValidationError("Recipe code must be non-empty")
        payload: dict[str, Any] = {"code": cleaned, "apply_now": True}
        if save_as is not None and save_as.strip():
            payload["save_as_profile_id"] = save_as.strip()
        return self.post("/api/profiles/import-recipe", payload)

    def start_haptics(self, sink_mode: str = "auto") -> dict[str, Any]:
        if sink_mode not in ("auto", "usb_4ch", "bt_0x32", "mock"):
            raise ClientValidationError(f"Invalid sink_mode: {sink_mode!r}")
        return self.post("/api/audio/live/start", {"sink_mode": sink_mode})

    def stop_haptics(self) -> dict[str, Any]:
        return self.post("/api/audio/live/stop", {})

    def toggle_haptics(self, sink_mode: str = "auto") -> dict[str, Any]:
        st = self.get_status()
        running = bool(_as_dict(_as_dict(st.get("audio")).get("live_haptics")).get("running"))
        return self.stop_haptics() if running else self.start_haptics(sink_mode)

    def set_bridge_pause(self, paused: bool) -> dict[str, Any]:
        return self.post("/api/bridge/pause", {"paused": bool(paused)})

    def toggle_bridge_pause(self) -> dict[str, Any]:
        st = self.get_status()
        cur = bool(st.get("manual_pause", _as_dict(st.get("arbitration")).get("manual_pause")))
        return self.set_bridge_pause(not cur)

    def cycle_easy_preset(self, *, prev: bool = False) -> dict[str, Any]:
        cur = "auto"
        with contextlib.suppress(ClientTransportError):
            doc = self.get("/api/easy/status")
            easy = _as_dict(_as_dict(doc.get("data")).get("easy"))
            cur = str(easy.get("preset") or "auto").strip().lower()
        idx = _EASY_PRESETS.index(cur) if cur in _EASY_PRESETS else 0
        nxt = _EASY_PRESETS[(idx - 1 if prev else idx + 1) % len(_EASY_PRESETS)]
        return self.set_easy_preset(nxt)

    def wait_ready(
        self, *, wait_timeout: float = 10.0, poll_interval_s: float = 0.2,
        endpoint_resolver: Callable[[], tuple[str, int] | None] | None = None,
    ) -> dict[str, Any]:
        limit = _validate_finite_range(wait_timeout, label="wait_timeout", lo=0.1, hi=120.0)
        interval = _validate_finite_range(
            poll_interval_s, label="poll_interval_s", lo=0.02, hi=5.0
        )
        deadline = time.monotonic() + limit
        while True:
            rem = max(0.1, deadline - time.monotonic())
            try:
                return self.get_status(timeout=min(self.timeout, rem))
            except ClientHttpError as exc:
                if 400 <= exc.status < 500 or time.monotonic() >= deadline:
                    raise
                time.sleep(min(interval, max(0.02, deadline - time.monotonic())))
            except ClientTransportError:
                if time.monotonic() >= deadline:
                    raise
                if self._try_rediscover_endpoint(endpoint_resolver):
                    continue
                time.sleep(min(interval, max(0.02, deadline - time.monotonic())))
                self._try_rediscover_endpoint(endpoint_resolver)

    def get_doctor(self, *, markdown: bool = False, bundle: bool = False) -> dict[str, Any]:
        if bundle:
            return self.get_doctor_bundle()
        fmt = "markdown" if markdown else "json"
        try:
            doc = self.get(f"/api/doctor/export?format={fmt}")
            data = doc.get("data")
            return data if isinstance(data, dict) else doc
        except ClientHttpError as exc:
            if exc.status != 404:
                raise
            doc = self.get("/api/doctor")
            data = doc.get("data")
            return data if isinstance(data, dict) else doc

    def get_doctor_bundle(self) -> dict[str, Any]:
        doc = self.get("/api/doctor/bundle")
        data = doc.get("data")
        return data if isinstance(data, dict) else doc

    def export_config_backup(self) -> dict[str, Any]:
        doc = self.get("/api/config/export")
        data = doc.get("data")
        return data if isinstance(data, dict) else doc

    def import_config_backup(
        self, bundle: dict[str, Any], *, mode: str = "merge", dry_run: bool = False
    ) -> dict[str, Any]:
        if mode not in ("merge", "replace"):
            raise ClientValidationError(f"mode must be 'merge' or 'replace', got {mode!r}")
        doc = self.post(
            "/api/config/import", {"bundle": bundle, "mode": mode, "dry_run": bool(dry_run)}
        )
        data = doc.get("data")
        return data if isinstance(data, dict) else doc

    def set_yield(self, enabled: bool, *, game_id: str | None = None) -> dict[str, Any]:
        if game_id is not None:
            cleaned = game_id.strip()
            if not cleaned:
                raise ClientValidationError("game_id must not be blank")
            return self.post(
                "/api/connection/policy",
                {
                    "toggle_direct_hid_game": cleaned,
                    "toggle_direct_hid_enabled": bool(enabled),
                },
            )
        return self.post("/api/connection/policy", {"force_override_native": not bool(enabled)})

    def start_dsu(self, host: str = "127.0.0.1", port: int = 26760) -> dict[str, Any]:
        valid_host = validate_loopback_host(host, label="DSU host")
        valid_port = validate_local_port(port, label="DSU port")
        return self.post("/api/dsu/start", {"host": valid_host, "port": valid_port})

    def stop_dsu(self) -> dict[str, Any]:
        return self.post("/api/dsu/stop", {})

    def disconnect_bt(self) -> dict[str, Any]:
        return self.post("/api/power-guardian/disconnect-bt", {})

    def shutdown(self) -> dict[str, Any]:
        """Request graceful Bridge shutdown over local CSRF-protected POST /api/shutdown."""
        return self.post("/api/shutdown", {})

    def select_slot(self, slot_id: int, *, profile_id: str | None = None) -> dict[str, Any]:
        if isinstance(slot_id, bool) or not isinstance(slot_id, int) or not 0 <= slot_id <= 3:
            raise ClientValidationError(f"slot_id must be in 0..3, got {slot_id!r}")
        res = self.post("/api/controllers/active-slot", {"slot_id": slot_id})
        if profile_id is not None and profile_id.strip():
            return self.post(
                "/api/controllers/slot-profile",
                {"slot_id": slot_id, "profile_id": profile_id.strip()},
            )
        return res

    def set_easy_preset(
        self,
        preset: str,
        *,
        trigger_strength: int | None = None,
        haptics_strength: int | None = None,
    ) -> dict[str, Any]:
        cleaned = preset.strip().lower()
        if cleaned not in _EASY_PRESETS:
            raise ClientValidationError(
                f"Invalid easy preset {preset!r}; expected: {', '.join(_EASY_PRESETS)}"
            )
        payload: dict[str, Any] = {"preset": cleaned}
        for name, val in (
            ("trigger_strength", trigger_strength),
            ("haptics_strength", haptics_strength),
        ):
            if val is not None:
                if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val <= 100:
                    raise ClientValidationError(f"{name} must be an int in 0..100, got {val!r}")
                payload[name] = val
        return self.post("/api/easy/preset", payload)


def _build_common_ctl_parent() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--host", default=argparse.SUPPRESS, help="Bridge loopback host")
    parent.add_argument("--port", type=int, default=argparse.SUPPRESS, help="Bridge HTTP port")
    parent.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="HTTP timeout (s)")
    parent.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="JSON output"
    )
    parent.add_argument(
        "--soft-fail", action="store_true", default=argparse.SUPPRESS,
        help="Exit 0 instead of 3 when DS5SenseLink is not running",
    )
    return parent


def _add_ctl_trigger_and_profile_parsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser], common: argparse.ArgumentParser,
) -> None:
    p_prof = sub.add_parser("profile", parents=[common], help="List or select profiles")
    ps = p_prof.add_subparsers(dest="ctl_action", required=True)
    ps.add_parser("list", parents=[common], help="List available profiles")
    ps.add_parser("select", parents=[common], help="Select active profile").add_argument(
        "profile_id", help="Profile ID to activate")
    p_trig = sub.add_parser("trigger", parents=[common], help="Apply or disarm triggers")
    ts = p_trig.add_subparsers(dest="ctl_action", required=True)
    p_ta = ts.add_parser("apply", parents=[common], help="Apply safe trigger preset or mode")
    p_ta.add_argument("--side", choices=("left", "right"), default="right")
    p_ta.add_argument("--preset", default=None, help="Preset name from TRIGGER_PRESETS")
    p_ta.add_argument("--mode", default=None, help="Trigger mode (off/feedback/weapon/...)")
    p_ta.add_argument("--position", type=int, default=0)
    p_ta.add_argument("--end-position", type=int, default=6)
    p_ta.add_argument("--strength", type=int, default=0)
    p_ta.add_argument("--snap-force", type=int, default=4)
    p_ta.add_argument("--frequency", type=int, default=20)
    p_ta.add_argument("--zones", default=None, help="10 comma-separated forces (0..8)")
    p_td = ts.add_parser("disarm", parents=[common], help="Disarm triggers (mode=off)")
    p_td.add_argument("--side", choices=("left", "right", "both"), default="both")
    p_easy = sub.add_parser("easy", parents=[common], help="Control Simple-mode Feel presets")
    es = p_easy.add_subparsers(dest="ctl_action", required=True)
    p_ep = es.add_parser("preset", parents=[common], help="Switch Simple-mode Feel preset")
    p_ep.add_argument("preset", choices=_EASY_PRESETS, help="Feel preset (auto/fps/race/story/eco)")
    p_ep.add_argument("--triggers", type=int, default=None, help="Trigger strength 0..100")
    p_ep.add_argument("--haptics", type=int, default=None, help="Haptics strength 0..100")
    es.add_parser("cycle", parents=[common], help="Cycle Simple-mode Feel preset").add_argument(
        "--prev", action="store_true", help="Cycle backwards")
def _add_ctl_power_user_parsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser], common: argparse.ArgumentParser,
) -> None:
    sub.add_parser("pause", parents=[common], help="Pause Bridge HID output & disarm triggers")
    sub.add_parser("resume", parents=[common], help="Resume Bridge HID output")
    sub.add_parser("toggle-pause", parents=[common], help="Toggle manual Bridge pause")
    p_wr = sub.add_parser("wait-ready", parents=[common], help="Wait until local Bridge responds")
    p_wr.add_argument("--wait-timeout", type=float, default=10.0, help="Max wait seconds")
    p_ov = sub.add_parser("overlay-url", parents=[common], help="Build OBS /overlay URL")
    p_ov.add_argument("--layout", default="full", choices=_OVERLAY_ALLOWLIST["layout"])
    p_ov.add_argument("--theme", default="dark", choices=_OVERLAY_ALLOWLIST["theme"])
    p_ov.add_argument("--blur", default="1", choices=_OVERLAY_ALLOWLIST["blur"])
    p_ov.add_argument("--opacity", default="90", choices=_OVERLAY_ALLOWLIST["opacity"])
    p_ov.add_argument("--scale", default="100", choices=_OVERLAY_ALLOWLIST["scale"])
    p_ov.add_argument("--hide-offline", default="0", choices=_OVERLAY_ALLOWLIST["hide_offline"])
    p_ov.add_argument("--show", default=None, help="CSV: triggers,haptics,gyro,battery,pad")
    p_ov.add_argument("--show-exe", default="0", choices=_OVERLAY_ALLOWLIST["show_exe"])
    p_ov.add_argument("--lang", default="en", choices=_OVERLAY_ALLOWLIST["lang"])
    p_doc = sub.add_parser("doctor", parents=[common], help="Fetch System Doctor export")
    p_doc.add_argument("--markdown", action="store_true", help="Print Zero-PII Markdown report")
    p_doc.add_argument("--bundle", action="store_true", help="Print Zero-PII Support Bundle JSON")
    add_ctl_backup_parser(sub, common)
    sub.add_parser("stop", parents=[common], help="Gracefully stop the running local Bridge")
    sub.add_parser("shutdown", parents=[common], help="Gracefully shut down the running Bridge")
def _add_ctl_runtime_parsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser], common: argparse.ArgumentParser,
) -> None:
    p_rec = sub.add_parser("recipe", parents=[common], help="Apply DSB1: trigger recipe")
    rs = p_rec.add_subparsers(dest="ctl_action", required=True)
    p_ra = rs.add_parser("apply", parents=[common], help="Apply DSB1: recipe code now")
    p_ra.add_argument("code", help="DSB1:... recipe string")
    p_ra.add_argument("--save-as", default=None, help="Optional profile ID to save recipe as")
    p_hap = sub.add_parser("haptics", parents=[common], help="Control live Audio-to-Haptics")
    hs = p_hap.add_subparsers(dest="ctl_action", required=True)
    p_hs = hs.add_parser("start", parents=[common], help="Start live Audio-to-Haptics")
    p_hs.add_argument("--sink", choices=("auto", "usb_4ch", "bt_0x32", "mock"), default="auto")
    hs.add_parser("stop", parents=[common], help="Stop live Audio-to-Haptics")
    p_ht = hs.add_parser("toggle", parents=[common], help="Toggle live Audio-to-Haptics")
    p_ht.add_argument("--sink", choices=("auto", "usb_4ch", "bt_0x32", "mock"), default="auto")
    p_yld = sub.add_parser("yield", parents=[common], help="Toggle native USB / Direct-HID yield")
    ys = p_yld.add_subparsers(dest="ctl_action", required=True)
    for act in ("on", "off"):
        ys.add_parser(act, parents=[common], help=f"Turn yield {act}").add_argument(
            "--game", default=None, help="Optional Direct-HID game ID to toggle")
    p_dsu = sub.add_parser("dsu", parents=[common], help="Control DSU motion UDP server")
    ds = p_dsu.add_subparsers(dest="ctl_action", required=True)
    p_ds = ds.add_parser("start", parents=[common], help="Start DSU motion UDP server")
    p_ds.add_argument("--bind-host", default="127.0.0.1", help="Loopback bind host")
    p_ds.add_argument("--dsu-port", type=int, default=26760, help="DSU UDP port (not 3240)")
    ds.add_parser("stop", parents=[common], help="Stop DSU motion UDP server")


def register_ctl_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register `dualsense-bridge ctl` and all headless remote subcommands."""
    common = _build_common_ctl_parent()
    p_ctl = subparsers.add_parser("ctl", help="Headless local CLI remote for a running Bridge")
    p_ctl.add_argument("--host", default=None, help="Loopback host (default auto/127.0.0.1)")
    p_ctl.add_argument("--port", type=int, default=None, help="Bridge HTTP port (default auto)")
    p_ctl.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="Timeout seconds")
    p_ctl.add_argument("--json", action="store_true", help="Print strict JSON output")
    p_ctl.add_argument(
        "--soft-fail", action="store_true", help="Exit 0 when Bridge is unreachable"
    )
    sub = p_ctl.add_subparsers(dest="ctl_group", required=True)
    sub.add_parser("status", parents=[common], help="Show Bridge controller & runtime status")
    sub.add_parser("battery", parents=[common], help="Show controller battery level & status")
    _add_ctl_trigger_and_profile_parsers(sub, common)
    _add_ctl_runtime_parsers(sub, common)
    sub.add_parser("bt-disconnect", parents=[common], help="Request Bluetooth controller sleep")
    p_slot = sub.add_parser("slot", parents=[common], help="Select active controller slot (0..3)")
    ss = p_slot.add_subparsers(dest="ctl_action", required=True)
    p_ss = ss.add_parser("select", parents=[common], help="Select active controller slot")
    p_ss.add_argument("slot_id", type=int, help="Controller slot index (0..3)")
    p_ss.add_argument("--profile", default=None, help="Optional profile ID for this slot")
    _add_ctl_power_user_parsers(sub, common)


def _build_wait_rediscover(args: Any) -> Callable[[], tuple[str, int] | None] | None:
    raw_host, raw_port = getattr(args, "host", None), getattr(args, "port", None)
    if raw_port is not None:
        return None
    def _resolve() -> tuple[str, int] | None:
        found = discover_runtime_endpoint()
        if found is None:
            return None
        return (found[0] if raw_host is None else str(raw_host), found[1])
    return _resolve
def _dispatch_power_ctl(client: BridgeLocalClient, grp: str, act: str, args: Any) -> Any:
    if grp == "haptics":
        if act == "toggle":
            return client.toggle_haptics(getattr(args, "sink", "auto"))
        return client.start_haptics(args.sink) if act == "start" else client.stop_haptics()
    if grp == "easy":
        if act == "cycle":
            return client.cycle_easy_preset(prev=bool(getattr(args, "prev", False)))
        return client.set_easy_preset(
            args.preset, trigger_strength=args.triggers, haptics_strength=args.haptics
        )
    if grp == "pause":
        return client.set_bridge_pause(True)
    if grp == "resume":
        return client.set_bridge_pause(False)
    if grp == "toggle-pause":
        return client.toggle_bridge_pause()
    if grp == "wait-ready":
        return client.wait_ready(
            wait_timeout=float(getattr(args, "wait_timeout", 10.0)),
            endpoint_resolver=_build_wait_rediscover(args),
        )
    if grp == "overlay-url":
        url = build_overlay_url(
            client.host, client.port, layout=args.layout, theme=args.theme, blur=args.blur,
            opacity=args.opacity, scale=args.scale, hide_offline=args.hide_offline, lang=args.lang,
            show=getattr(args, "show", None), show_exe=getattr(args, "show_exe", "0"),
        )
        return {"url": url}
    if grp == "doctor":
        return client.get_doctor(
            markdown=bool(getattr(args, "markdown", False)),
            bundle=bool(getattr(args, "bundle", False)),
        )
    if grp == "backup":
        return dispatch_backup_ctl(client, act, args)
    if grp in ("stop", "shutdown"):
        return client.shutdown()
    raise ClientValidationError(f"Unsupported ctl command: {grp}")


def _dispatch_ctl(client: BridgeLocalClient, args: argparse.Namespace) -> Any:
    grp, act = str(args.ctl_group), str(getattr(args, "ctl_action", ""))
    if grp == "status":
        return client.get_status()
    if grp == "battery":
        return client.get_battery()
    if grp == "profile":
        return client.list_profiles() if act == "list" else client.select_profile(args.profile_id)
    if grp == "trigger":
        if act == "disarm":
            return client.disarm_triggers(args.side)
        trig = build_validated_trigger_payload(
            preset=args.preset, mode=args.mode, position=args.position,
            end_position=args.end_position, strength=args.strength,
            snap_force=args.snap_force, frequency=args.frequency, zones_csv=args.zones,
        )
        return client.apply_trigger(args.side, trig)
    if grp == "recipe":
        return client.apply_recipe(args.code, save_as=args.save_as)
    if grp == "yield":
        return client.set_yield(act == "on", game_id=args.game)
    if grp == "dsu":
        return (
            client.start_dsu(args.bind_host, args.dsu_port)
            if act == "start"
            else client.stop_dsu()
        )
    if grp == "bt-disconnect":
        return client.disconnect_bt()
    if grp == "slot":
        return client.select_slot(args.slot_id, profile_id=args.profile)
    return _dispatch_power_ctl(client, grp, act, args)


def _format_human_output(group: str, result: Any, *, args: Any = None) -> str:
    return format_ctl_human_output(group, result, args=args)


def _safe_write(text: str, *, file: Any = None, flush: bool = False) -> None:
    stream = sys.stdout if file is None else file
    if stream is None or getattr(stream, "closed", False):
        return
    try:
        print(text, file=stream, flush=flush)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "ascii"
        safe = text.encode(enc, errors="replace").decode(enc, errors="replace")
        with contextlib.suppress(OSError):
            print(safe, file=stream, flush=flush)
    except OSError:
        return


def _resolve_ctl_host_port(args: argparse.Namespace) -> tuple[str, int]:
    raw_host = getattr(args, "host", None)
    raw_port = getattr(args, "port", None)
    if raw_host is None or raw_port is None:
        discovered = discover_runtime_endpoint()
        if discovered is not None:
            return (
                discovered[0] if raw_host is None else str(raw_host),
                discovered[1] if raw_port is None else int(raw_port),
            )
    return (
        DEFAULT_BRIDGE_HOST if raw_host is None else str(raw_host),
        DEFAULT_BRIDGE_PORT if raw_port is None else int(raw_port),
    )


def _emit_ctl_error(exc: BaseException, *, as_json: bool) -> None:
    if as_json:
        _safe_write(json.dumps({"ok": False, "error": str(exc)}, indent=2, allow_nan=False))
    else:
        _safe_write(f"ERROR: {exc}", file=sys.stderr, flush=True)
def _ctl_bt_disconnect_failed(group: str, result: Any) -> bool:
    if group != "bt-disconnect" or not isinstance(result, dict):
        return False
    inner = result.get("result") if isinstance(result.get("result"), dict) else None
    data_d = result.get("data")
    if inner is None and isinstance(data_d, dict) and isinstance(data_d.get("result"), dict):
        inner = data_d["result"]
    return isinstance(inner, dict) and inner.get("ok") is False
def run_ctl_command(args: argparse.Namespace) -> int:
    """Execute a parsed `dualsense-bridge ctl` command with clean exit codes (0/2/3)."""
    as_json, soft_fail = bool(getattr(args, "json", False)), bool(getattr(args, "soft_fail", False))
    try:
        host, port = _resolve_ctl_host_port(args)
        client = BridgeLocalClient(host=host, port=port, timeout=args.timeout)
        result = strip_csrf_tokens(_dispatch_ctl(client, args))
    except ClientValidationError as exc:
        _emit_ctl_error(exc, as_json=as_json)
        return 2
    except ClientHttpError as exc:
        _emit_ctl_error(exc, as_json=as_json)
        return 3
    except ClientTransportError as exc:
        if soft_fail:
            if as_json:
                _safe_write(json.dumps(
                    {"ok": False, "soft_failed": True, "error": str(exc)},
                    indent=2, allow_nan=False))
            return 0
        _emit_ctl_error(exc, as_json=as_json)
        return 3
    grp = str(args.ctl_group)
    _safe_write(
        json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False) if as_json
        else _format_human_output(grp, result, args=args))
    return 1 if _ctl_bt_disconnect_failed(grp, result) else 0


__all__ = [
    "DEFAULT_BRIDGE_HOST", "DEFAULT_BRIDGE_PORT", "FORBIDDEN_PORT", "LOOPBACK_HOSTS",
    "BridgeLocalClient", "ClientHttpError", "ClientTransportError", "ClientValidationError",
    "_format_host_header", "build_overlay_url", "build_validated_trigger_payload",
    "discover_runtime_endpoint", "register_ctl_subparser", "run_ctl_command",
    "strip_csrf_tokens", "validate_local_port", "validate_loopback_host",
    "validate_request_path", "validate_timeout",
]
