"""Stdlib-only headless local CLI remote for DualSense Bridge (Layer 4, `dualsense-bridge ctl`).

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
import ipaddress
import json
import math
import sys
from typing import Any

from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    TriggerModeName,
    UnsafeTriggerOpcodeError,
)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
FORBIDDEN_PORT: int = 3240
DEFAULT_BRIDGE_HOST: str = "127.0.0.1"
DEFAULT_BRIDGE_PORT: int = 8765
DEFAULT_TIMEOUT_S: float = 3.0
_MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024
_VALID_MODES: tuple[TriggerModeName, ...] = (
    "off",
    "feedback",
    "weapon",
    "vibration",
    "bow",
    "galloping",
    "machine",
)
_REDACTED_KEYS: frozenset[str] = frozenset({"csrf_token", "x-csrf-token"})
_EASY_PRESETS: tuple[str, ...] = ("auto", "fps", "race", "story", "eco")


class ClientValidationError(ValueError):
    """Raised on invalid host, port 3240, or Trigger Opcode Firewall violation (exit 2)."""


class ClientTransportError(RuntimeError):
    """Raised when local Bridge server is unreachable or returns an HTTP/API error (exit 3)."""


def validate_loopback_host(host: object, *, label: str = "host") -> str:
    """Enforce strict loopback-only host allowlist (127.0.0.1, localhost, ::1)."""
    if not isinstance(host, str):
        raise ClientValidationError(f"{label} must be a string, got {type(host).__name__}")
    if any(ord(c) < 0x20 or c in "\r\n\t" for c in host):
        raise ClientValidationError(f"Invalid {label}: {host!r}")
    cleaned = host.strip().lower()
    if not cleaned or "%" in cleaned or any(c.isspace() for c in cleaned):
        raise ClientValidationError(f"Invalid {label}: {host!r}")
    if cleaned in LOOPBACK_HOSTS:
        return cleaned
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ClientValidationError(
            f"Refusing non-loopback {label} {host!r}; allowed: 127.0.0.1, localhost, ::1"
        ) from exc
    if not ip.is_loopback or getattr(ip, "ipv4_mapped", None) is not None:
        raise ClientValidationError(
            f"Refusing non-loopback {label} {host!r}; allowed: 127.0.0.1, localhost, ::1"
        )
    normalized = str(ip)
    if normalized not in LOOPBACK_HOSTS:
        raise ClientValidationError(
            f"Refusing {label} {host!r}; allowed: 127.0.0.1, localhost, ::1"
        )
    return normalized


def validate_local_port(port: object, *, label: str = "port") -> int:
    """Validate TCP/UDP port in 1..65535 and hard-block reserved USB/IP port 3240."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ClientValidationError(f"Invalid {label} {port!r}: expected 1..65535 (not 3240)")
    if port == FORBIDDEN_PORT:
        raise ClientValidationError(
            f"{label} {FORBIDDEN_PORT} is hard-blocked (reserved for local USB/IP / RuDesktop)"
        )
    return port


def validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ClientValidationError(f"Invalid timeout: {timeout!r}")
    val = float(timeout)
    if not math.isfinite(val) or not 0.1 <= val <= 30.0:
        raise ClientValidationError(f"timeout must be in [0.1, 30.0], got {timeout!r}")
    return val


def strip_csrf_tokens(value: Any) -> Any:
    """Recursively strip csrf_token keys from any returned or printed structure."""
    if isinstance(value, dict):
        return {
            k: strip_csrf_tokens(v)
            for k, v in value.items()
            if str(k).lower() not in _REDACTED_KEYS
        }
    if isinstance(value, list):
        return [strip_csrf_tokens(item) for item in value]
    return value


def validate_request_path(path: object) -> str:
    """Enforce relative, control-character-free API paths before opening local sockets."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in path)
    ):
        raise ClientValidationError(f"Invalid request path: {path!r}")
    return path


def _format_host_header(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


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


def _resolve_trigger_mode(raw: str) -> TriggerModeName:
    cleaned = raw.strip().lower()
    for mode in _VALID_MODES:
        if cleaned == mode:
            return mode
    raise ClientValidationError(
        f"Trigger Opcode Firewall blocked mode {raw!r}; allowed: {', '.join(_VALID_MODES)}"
    )


def _trigger_effect_to_payload(eff: TriggerEffect) -> dict[str, Any]:
    return {
        "mode": eff.mode,
        "position": eff.position,
        "end_position": eff.end_position,
        "strength": eff.strength,
        "snap_force": eff.snap_force,
        "frequency": eff.frequency,
        "first_foot": eff.first_foot,
        "second_foot": eff.second_foot,
        "amplitude_a": eff.amplitude_a,
        "amplitude_b": eff.amplitude_b,
        "period": eff.period,
        "zones": list(eff.zones) if eff.zones is not None else None,
    }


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
        self.host: str = validate_loopback_host(host)
        self.port: int = validate_local_port(port)
        self.timeout: float = validate_timeout(timeout)
        self._host_header: str = _format_host_header(self.host, self.port)
        self._origin: str = f"http://{self._host_header}"
        self._csrf_token: str | None = None

    def __repr__(self) -> str:
        return f"BridgeLocalClient(host={self.host!r}, port={self.port}, timeout={self.timeout})"

    def _raw_request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        csrf_token: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        clean_path = validate_request_path(path)
        headers: dict[str, str] = {
            "Host": self._host_header,
            "Origin": self._origin,
            "Accept": "application/json",
            "Connection": "close",
        }
        body_bytes: bytes | None = None
        if payload is not None:
            body_bytes = json.dumps(payload, allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body_bytes))
        if csrf_token is not None:
            headers["X-CSRF-Token"] = csrf_token
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, clean_path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise ClientTransportError("Bridge response exceeded 2 MiB safety cap")
            return int(resp.status), _decode_json_body(raw, int(resp.status))
        except (OSError, http.client.HTTPException) as exc:
            raise ClientTransportError(
                f"Cannot reach DualSense Bridge at {self._origin}: {type(exc).__name__}"
            ) from exc
        finally:
            conn.close()

    def _fetch_csrf_token(self) -> str:
        status, doc = self._raw_request("GET", "/api/state")
        if status >= 400 or doc.get("ok") is False:
            err = str(doc.get("error") or f"HTTP {status}")
            raise ClientTransportError(f"Bridge CSRF handshake failed: {err}")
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

    def get(self, path: str) -> dict[str, Any]:
        """Perform GET against local Bridge and return response with csrf_token stripped."""
        status, doc = self._raw_request("GET", path)
        if status >= 400 or doc.get("ok") is False:
            err = str(doc.get("error") or f"HTTP {status}")
            raise ClientTransportError(f"GET {path} failed ({status}): {err}")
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
            raise ClientTransportError(f"POST {path} failed ({status}): {err}")
        cleaned: dict[str, Any] = strip_csrf_tokens(doc)
        return cleaned

    def get_status(self) -> dict[str, Any]:
        doc = self.get("/api/state")
        data = doc.get("data")
        return data if isinstance(data, dict) else doc

    def get_battery(self) -> dict[str, Any]:
        state = self.get_status()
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
        return self.post("/api/triggers", {"side": side, "trigger": trigger})

    def disarm_triggers(self, side: str = "both") -> dict[str, Any]:
        if side not in ("left", "right", "both"):
            raise ClientValidationError(f"side must be 'left', 'right', or 'both', got {side!r}")
        sides = ("left", "right") if side == "both" else (side,)
        off_payload = build_validated_trigger_payload(mode="off")
        results = {s: self.apply_trigger(s, off_payload).get("data", {}) for s in sides}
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

    def set_yield(self, enabled: bool, *, game_id: str | None = None) -> dict[str, Any]:
        if game_id is not None and game_id.strip():
            return self.post(
                "/api/connection/policy",
                {
                    "toggle_direct_hid_game": game_id.strip(),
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
    return parent


def _add_ctl_trigger_and_profile_parsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    common: argparse.ArgumentParser,
) -> None:
    p_prof = sub.add_parser("profile", parents=[common], help="List or select profiles")
    ps = p_prof.add_subparsers(dest="ctl_action", required=True)
    ps.add_parser("list", parents=[common], help="List available profiles")
    p_psel = ps.add_parser("select", parents=[common], help="Select active profile")
    p_psel.add_argument("profile_id", help="Profile ID to activate")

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


def register_ctl_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register `dualsense-bridge ctl` and all headless remote subcommands."""
    common = _build_common_ctl_parent()
    p_ctl = subparsers.add_parser("ctl", help="Headless local CLI remote for a running Bridge")
    p_ctl.add_argument("--host", default=DEFAULT_BRIDGE_HOST, help="Loopback host (127.0.0.1)")
    p_ctl.add_argument("--port", type=int, default=DEFAULT_BRIDGE_PORT, help="Bridge HTTP port")
    p_ctl.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="Timeout seconds")
    p_ctl.add_argument("--json", action="store_true", help="Print strict JSON output")
    sub = p_ctl.add_subparsers(dest="ctl_group", required=True)
    sub.add_parser("status", parents=[common], help="Show Bridge controller & runtime status")
    sub.add_parser("battery", parents=[common], help="Show controller battery level & status")
    _add_ctl_trigger_and_profile_parsers(sub, common)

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

    p_yld = sub.add_parser("yield", parents=[common], help="Toggle native USB / Direct-HID yield")
    ys = p_yld.add_subparsers(dest="ctl_action", required=True)
    for act in ("on", "off"):
        py = ys.add_parser(act, parents=[common], help=f"Turn yield {act}")
        py.add_argument("--game", default=None, help="Optional Direct-HID game ID to toggle")

    p_dsu = sub.add_parser("dsu", parents=[common], help="Control DSU motion UDP server")
    ds = p_dsu.add_subparsers(dest="ctl_action", required=True)
    p_ds = ds.add_parser("start", parents=[common], help="Start DSU motion UDP server")
    p_ds.add_argument("--bind-host", default="127.0.0.1", help="Loopback bind host")
    p_ds.add_argument("--dsu-port", type=int, default=26760, help="DSU UDP port (not 3240)")
    ds.add_parser("stop", parents=[common], help="Stop DSU motion UDP server")

    sub.add_parser("bt-disconnect", parents=[common], help="Request Bluetooth controller sleep")
    p_slot = sub.add_parser("slot", parents=[common], help="Select active controller slot (0..3)")
    ss = p_slot.add_subparsers(dest="ctl_action", required=True)
    p_ss = ss.add_parser("select", parents=[common], help="Select active controller slot")
    p_ss.add_argument("slot_id", type=int, help="Controller slot index (0..3)")
    p_ss.add_argument("--profile", default=None, help="Optional profile ID for this slot")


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
    if grp == "haptics":
        return client.start_haptics(args.sink) if act == "start" else client.stop_haptics()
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
    if grp == "easy":
        return client.set_easy_preset(
            args.preset, trigger_strength=args.triggers, haptics_strength=args.haptics
        )
    raise ClientValidationError(f"Unsupported ctl command: {grp}")


def _format_human_output(group: str, result: Any) -> str:
    if group == "status" and isinstance(result, dict):
        dev = _as_dict(result.get("device"))
        arb = _as_dict(result.get("arbitration"))
        inp = _as_dict(result.get("input"))
        name = dev.get("product_name", "DualSense")
        mode = arb.get("connection_mode", dev.get("connection_mode", "unknown"))
        bat = inp.get("battery_percent", "?")
        src = arb.get("active_source", "DEFAULT")
        lbl = arb.get("label", "default")
        yld = "YIELD" if arb.get("yield_active") else "ACTIVE"
        return f"{name} ({mode}) | Battery: {bat}% | Source: {src}:{lbl} | {yld}"
    if group == "battery" and isinstance(result, dict):
        pct = result.get("battery_percent")
        pct_s = f"{pct}%" if pct is not None else "n/a"
        return (
            f"Battery: {pct_s} ({result.get('battery_status', 'unknown')}, "
            f"mode={result.get('connection_mode', 'unknown')})"
        )
    if group == "profile" and isinstance(result, list):
        lines = [f"{p.get('id', '?')}: {p.get('name', '')}" for p in result if isinstance(p, dict)]
        return "\n".join(lines) if lines else "No profiles found."
    return json.dumps(result, indent=2, ensure_ascii=True)


def _safe_write(text: str, *, file: Any = None, flush: bool = False) -> None:
    stream = sys.stdout if file is None else file
    if stream is None or getattr(stream, "closed", False):
        return
    with contextlib.suppress(OSError):
        print(text, file=stream, flush=flush)


def run_ctl_command(args: argparse.Namespace) -> int:
    """Execute a parsed `dualsense-bridge ctl` command with clean exit codes (0/2/3)."""
    try:
        client = BridgeLocalClient(host=args.host, port=args.port, timeout=args.timeout)
        result = strip_csrf_tokens(_dispatch_ctl(client, args))
    except ClientValidationError as exc:
        _safe_write(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 2
    except ClientTransportError as exc:
        _safe_write(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 3
    if bool(getattr(args, "json", False)):
        _safe_write(json.dumps(result, indent=2, ensure_ascii=True))
    else:
        _safe_write(_format_human_output(str(args.ctl_group), result))
    return 0


__all__ = [
    "DEFAULT_BRIDGE_HOST",
    "DEFAULT_BRIDGE_PORT",
    "FORBIDDEN_PORT",
    "LOOPBACK_HOSTS",
    "BridgeLocalClient",
    "ClientTransportError",
    "ClientValidationError",
    "build_validated_trigger_payload",
    "register_ctl_subparser",
    "run_ctl_command",
    "strip_csrf_tokens",
    "validate_local_port",
    "validate_loopback_host",
    "validate_request_path",
]
