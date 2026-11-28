"""Shared HTTP security, JSON parsing, strict validation, and sanitization helpers (Layer 4)."""

from __future__ import annotations

import json
import logging
import math
import pathlib
import re
import secrets
import zipfile
from typing import Annotated, Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import web
from pydantic import BeforeValidator, ValidationError

from dualsense_bridge.core.profiles import TriggerConfigModel

_LOGGER = logging.getLogger(__name__)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_JSON_BODY_BYTES = 512_000
_MAX_JSON_DEPTH = 64
CSRF_TOKEN_HEADER = "X-CSRF-Token"  # noqa: S105
APP_CSRF_TOKEN_KEY: web.AppKey[str] = web.AppKey("csrf_token", str)

_LOCAL_HOST_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?\Z", re.ASCII)
_SAFE_CATALOG_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}\Z", re.ASCII)
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
    | {f"COM{s}" for s in ("\u00b9", "\u00b2", "\u00b3")}
    | {f"LPT{s}" for s in ("\u00b9", "\u00b2", "\u00b3")}
)
_CSP_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
    "base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'"
)
_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), hid=()"

_BEARER_RE = re.compile(r"(?i)\bBearer[ \t]++[^\s'\",;)]++")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(csrf_token|api_key|apikey|nexus_api_key)[ \t]*+=[ \t]*+['\"]?+[^\s'\",;&})>]++"
)
_WIN_TAIL = r"[^\r\n'\",;:|<>?*\s]*+(?:[ ]++(?![A-Za-z]:)[^\r\n'\",;:|<>?*\s]++)*+"
_PATH_SCRUB_RE = re.compile(
    r"(https?://[^\s'\"<>]++)"
    r"|file://[^\s'\"<>|;,?*]++"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n'\",;:|<>?*\s]++\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]++)"
    + _WIN_TAIL
    + r"|\\\\[^\\\r\n'\",;:|<>?*\s]++\\"
    + _WIN_TAIL
    + r"|(?<![A-Za-z0-9_:])//[^/\s'\"<>|;,?*]++/[^\s'\"<>|;,?*]*+"
    + r"|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|/(?!/)|(?=[A-Za-z0-9_.-]))"
    + _WIN_TAIL
    + r"|(?<![A-Za-z0-9_./:-])/(?:[A-Za-z0-9._-]++/)++[A-Za-z0-9._-]*+"
)
_EXCEPTION_MESSAGES: tuple[tuple[type[BaseException], str], ...] = (
    (FileNotFoundError, "Requested resource not found"),
    (PermissionError, "Filesystem permission denied"),
    (OSError, "System I/O operation failed"),
    (json.JSONDecodeError, "Malformed JSON request body"),
    (RecursionError, "Invalid JSON payload"),
    (UnicodeDecodeError, "Request body must be valid UTF-8"),
    (UnicodeEncodeError, "Request contains unsupported characters"),
    (zipfile.BadZipFile, "Invalid or corrupted ZIP archive"),
    (aiohttp.ClientError, "Upstream download request failed"),
    (KeyError, "Requested item not found"),
)

_TRIGGER_ALLOWED_KEYS: frozenset[str] = frozenset(TriggerConfigModel.model_fields.keys())
_PROFILE_REQ_INTS: tuple[str, ...] = ("player_leds", "mute_led")
_PROFILE_OPT_INTS: tuple[str, ...] = (
    "speaker_volume", "headphone_volume", "mic_volume", "audio_control",
    "audio_control2", "led_brightness", "motor_power_reduction",
)
_PROFILE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "id", "name", "description", "left_trigger", "right_trigger",
        "lightbar_rgb", "preserve_audio_haptics", *_PROFILE_REQ_INTS, *_PROFILE_OPT_INTS,
    }
)
_RECORDING_ALLOWED_KEYS: frozenset[str] = frozenset({"name", "frames"})
_RECORDING_FRAME_KEYS: frozenset[str] = frozenset(
    {
        "offset_ms", "left_trigger", "right_trigger",
        "motor_left", "motor_right", "lightbar_rgb", "note",
    }
)
_CATALOG_GAME_OPT_TEXT: tuple[tuple[str, int], ...] = (
    ("profile_id", 48), ("category", 64), ("passthrough_mode", 32),
)
_CATALOG_GAME_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "id", "title", "exe_names", "profile_id", "category", "native_dualsense_usb",
        "native_dualsense_bt", "passthrough_mode", "telemetry_source",
        "recommended_mods", "steam_app_id", "notes",
    }
)
_CATALOG_MOD_REQ_TEXT: tuple[tuple[str, int], ...] = (
    ("name", 160), ("tier", 32), ("category", 64), ("repo", 160), ("version", 64),
    ("license", 64), ("trust", 32), ("bridge_mode", 32), ("asset_type", 16),
    ("release_api_url", 2048), ("page_url", 2048),
)
_CATALOG_MOD_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "id", "games", "stars", "sha256_asset_pattern", "pinned_sha256",
        "requires_manual_exec", "notes", *(name for name, _limit in _CATALOG_MOD_REQ_TEXT),
    }
)


class UnsupportedMediaTypeError(Exception):
    """Raised when a JSON endpoint receives a non-JSON Content-Type."""


class PayloadTooLargeError(ValueError):
    """Raised when a JSON request body exceeds the maximum allowed byte cap (HTTP 413)."""


def error_json(message: str, status: int = 400) -> web.Response:
    """Build a uniform JSON error envelope with no-store caching."""
    return web.json_response(
        {"ok": False, "error": message}, status=status, headers={"Cache-Control": "no-store"}
    )


def error_response_for(exc: BaseException, *, status: int = 400) -> web.Response:
    """Build a sanitized JSON error response, preserving HTTP 413 for oversized bodies."""
    http_status = 413 if isinstance(exc, PayloadTooLargeError) else status
    return error_json(sanitize_error_message(exc), status=http_status)


def _replace_path_match(match: re.Match[str]) -> str:
    return match.group(1) or "<path>"


def _scrub_paths(text: str) -> str:
    redacted = _BEARER_RE.sub("Bearer <redacted>", text)
    redacted = _SECRET_KV_RE.sub(r"\1=<redacted>", redacted)
    cleaned = _PATH_SCRUB_RE.sub(_replace_path_match, redacted)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").strip()
    return (cleaned[:277] + "...") if len(cleaned) > 280 else cleaned


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors(include_url=False, include_context=False, include_input=False)[:5]:
        loc = ".".join(str(piece) for piece in err.get("loc", ()))
        msg = _scrub_paths(str(err.get("msg", "invalid value")))
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "Validation error: " + "; ".join(parts) if parts else "Validation error"


def sanitize_error_message(exc: BaseException, *, default: str = "Invalid request") -> str:
    """Convert an exception to a safe client-facing message without secrets or host paths."""
    if isinstance(exc, ValidationError):
        return _format_validation_error(exc)
    for exc_type, message in _EXCEPTION_MESSAGES:
        if isinstance(exc, exc_type):
            return message
    return _scrub_paths(str(exc)) or default


def _single_header(request: web.Request, name: str) -> tuple[str | None, bool]:
    values = request.headers.getall(name, [])
    if len(values) > 1:
        return None, True
    return (values[0] if values else None), False


def _parse_local_host_port(host_header: str | None) -> tuple[bool, int | None]:
    if not host_header or any(ch in host_header for ch in "\r\n\t "):
        return False, None
    match = _LOCAL_HOST_RE.match(host_header.lower())
    if match is None:
        return False, None
    port_str = match.group(1)
    if port_str is None:
        return True, None
    port = int(port_str)
    return (True, port) if 1 <= port <= 65535 else (False, None)


def _is_local_host(host_header: str | None) -> bool:
    ok, _port = _parse_local_host_port(host_header)
    return ok


def _socket_server_port(request: web.Request) -> int | None:
    if request.transport is not None:
        sockname: Any = request.transport.get_extra_info("sockname")
        if isinstance(sockname, tuple) and len(sockname) >= 2 and isinstance(sockname[1], int):
            return sockname[1]
    return None


def _expected_server_port(request: web.Request) -> int | None:
    sock_port = _socket_server_port(request)
    return sock_port if sock_port is not None else request.url.port


def _is_local_origin(origin: str | None, request: web.Request) -> bool:
    if origin is None:
        return True
    if not origin or any(ch.isspace() or ord(ch) < 32 or ch in "?#;" for ch in origin):
        return False
    try:
        parsed = urlparse(origin)
        origin_port = parsed.port
    except ValueError:
        return False
    req_scheme = (request.scheme or "http").lower()
    if (
        parsed.scheme != req_scheme
        or parsed.scheme not in ("http", "https")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.hostname not in LOOPBACK_HOSTS
        or not _is_local_host(parsed.netloc)
        or any((parsed.path, parsed.params, parsed.query, parsed.fragment))
    ):
        return False
    effective_port = (
        origin_port if origin_port is not None else (443 if parsed.scheme == "https" else 80)
    )
    server_port = _expected_server_port(request)
    if server_port is not None and effective_port != server_port:
        return False
    host_port = request.url.port
    return not (host_port is not None and effective_port != host_port)


def _apply_security_headers(response: web.StreamResponse, *, is_api: bool = False) -> None:
    if response.prepared:
        return
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = _CSP_POLICY
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = _PERMISSIONS_POLICY
    if is_api or response.status >= 400:
        response.headers["Cache-Control"] = "no-store"


def _check_host_and_path(request: web.Request) -> web.Response | None:
    host_val, host_dup = _single_header(request, "Host")
    ok_host, explicit_port = (False, None) if host_dup else _parse_local_host_port(host_val)
    if not ok_host:
        return error_json("Forbidden Host header", status=403)
    sock_port = _socket_server_port(request)
    if sock_port is not None:
        default_port = 443 if (request.scheme or "http").lower() == "https" else 80
        effective_port = explicit_port if explicit_port is not None else default_port
        if effective_port != sock_port:
            return error_json("Forbidden Host header", status=403)
    if "\x00" in request.path or "\x00" in request.raw_path or "%00" in request.raw_path.lower():
        return error_json("Invalid request path", status=400)
    return None


def _check_origin_and_fetch_site(request: web.Request, *, enforce: bool) -> web.Response | None:
    origin_val, origin_dup = _single_header(request, "Origin")
    if origin_dup:
        return error_json("Forbidden cross-origin request", status=403)
    sfs_val, sfs_dup = _single_header(request, "Sec-Fetch-Site")
    if sfs_dup:
        return error_json("Forbidden cross-site request", status=403)
    if not enforce:
        return None
    if not _is_local_origin(origin_val, request):
        return error_json("Forbidden cross-origin request", status=403)
    if sfs_val is not None and sfs_val.lower() not in ("same-origin", "none"):
        return error_json("Forbidden cross-site request", status=403)
    return None


def _check_csrf_token(request: web.Request, *, enforce: bool) -> web.Response | None:
    provided, csrf_dup = _single_header(request, CSRF_TOKEN_HEADER)
    if csrf_dup:
        return error_json("Invalid or missing CSRF token", status=403)
    if not enforce:
        return None
    expected = request.app[APP_CSRF_TOKEN_KEY]
    if not provided or not secrets.compare_digest(provided, expected):
        return error_json("Invalid or missing CSRF token", status=403)
    return None


def _check_request_security(request: web.Request) -> web.Response | None:
    denied = _check_host_and_path(request)
    if denied is not None:
        return denied
    method = request.method.upper()
    is_state_changing = method not in ("GET", "HEAD", "OPTIONS")
    is_api = request.path == "/api" or request.path.startswith("/api/")
    enforce_origin = is_state_changing or request.path == "/ws" or is_api
    denied = _check_origin_and_fetch_site(request, enforce=enforce_origin)
    if denied is not None:
        return denied
    return _check_csrf_token(request, enforce=is_state_changing)


@web.middleware
async def _security_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
    is_api = request.path == "/api" or request.path.startswith("/api/")
    denied = _check_request_security(request)
    if denied is not None:
        _apply_security_headers(denied, is_api=is_api)
        return denied
    try:
        response: web.StreamResponse = await handler(request)
    except UnsupportedMediaTypeError as exc:
        response = error_json(str(exc), status=415)
    except web.HTTPRequestEntityTooLarge:
        response = error_json("Request body exceeds safety limit", status=413)
    except web.HTTPException as exc:
        _apply_security_headers(exc, is_api=is_api)
        raise
    except Exception as exc:
        _LOGGER.warning(
            "Unhandled request error on %s %s: %s",
            request.method.upper(),
            _scrub_paths(request.path),
            sanitize_error_message(exc),
        )
        response = error_json("Internal server error", status=500)
    _apply_security_headers(response, is_api=is_api)
    return response


def safe_static_file_response(base_dir: pathlib.Path, filename: str) -> web.StreamResponse:
    """Serve a confined regular file from base_dir, rejecting symlinks and path escapes."""
    if not filename or any(tok in filename for tok in ("/", "\\", "..", "\x00")):
        return error_json("Requested resource not found", status=404)
    try:
        resolved_base = base_dir.resolve(strict=True)
        candidate = base_dir / filename
        if candidate.is_symlink():
            return error_json("Requested resource not found", status=404)
        resolved_target = candidate.resolve(strict=True)
        if not resolved_target.is_relative_to(resolved_base) or not resolved_target.is_file():
            return error_json("Requested resource not found", status=404)
    except OSError:
        return error_json("Requested resource not found", status=404)
    return web.FileResponse(resolved_target)


def _validate_json_charset(raw_content_type: str) -> None:
    for param in raw_content_type.split(";")[1:]:
        key, sep, val = param.partition("=")
        if sep and key.strip().lower() == "charset":
            cleaned = val.strip().strip('"').lower()
            if cleaned not in ("utf-8", "utf8"):
                raise UnsupportedMediaTypeError("Content-Type charset must be utf-8")


def require_json_content_type(request: web.Request) -> None:
    """Reject missing, duplicate, non-JSON, or non-UTF-8 Content-Type headers (HTTP 415)."""
    ct_values = request.headers.getall("Content-Type", [])
    if len(ct_values) != 1 or (request.content_type or "").lower() != "application/json":
        raise UnsupportedMediaTypeError("Content-Type must be application/json")
    _validate_json_charset(ct_values[0])


async def read_json_text(request: web.Request) -> str:
    """Validate JSON Content-Type, stream-enforce 512 KiB cap, and decode UTF-8 text."""
    require_json_content_type(request)
    if request.content_length is not None and request.content_length > MAX_JSON_BODY_BYTES:
        raise PayloadTooLargeError("Request body exceeds 512 KiB limit")
    if "read" in vars(request):
        raw = await request.read()
        if len(raw) > MAX_JSON_BODY_BYTES:
            raise PayloadTooLargeError("Request body exceeds 512 KiB limit")
        return raw.decode("utf-8")
    buf = bytearray()
    async for chunk in request.content.iter_chunked(65_536):
        if len(buf) + len(chunk) > MAX_JSON_BODY_BYTES:
            raise PayloadTooLargeError("Request body exceeds 512 KiB limit")
        buf.extend(chunk)
    return bytes(buf).decode("utf-8")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {token}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("JSON float overflow is not allowed")
    return value


def _check_no_surrogate(value: Any) -> None:
    if isinstance(value, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise ValueError("JSON payload contains invalid Unicode surrogate")


def _push_json_children(node: Any, depth: int, stack: list[tuple[Any, int]]) -> None:
    if isinstance(node, dict):
        for key, val in node.items():
            _check_no_surrogate(key)
            _check_no_surrogate(val)
            if isinstance(val, (dict, list)):
                stack.append((val, depth + 1))
    elif isinstance(node, list):
        for item in node:
            _check_no_surrogate(item)
            if isinstance(item, (dict, list)):
                stack.append((item, depth + 1))


def _validate_json_tree(root: Any, *, max_depth: int = _MAX_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("Invalid JSON payload")
        _push_json_children(node, depth, stack)


async def parse_json_object(request: web.Request, *, allow_empty: bool = False) -> dict[str, Any]:
    """Parse a bounded, strict finite-JSON object body after verifying Content-Type."""
    text = await read_json_text(request)
    if allow_empty and not text.strip():
        return {}
    try:
        data: Any = json.loads(
            text, parse_constant=_reject_json_constant, parse_float=_parse_finite_float
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError("Invalid JSON payload") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON request body must be an object")
    _validate_json_tree(data)
    return data


async def require_empty_json_object(request: web.Request) -> None:
    """Enforce application/json with an empty body or empty JSON object {}."""
    body = await parse_json_object(request, allow_empty=True)
    if body:
        raise ValueError("Request body must be an empty JSON object")


def is_disallowed_text_char(ch: str) -> bool:
    """Return True if ch is a control, C1, surrogate, line-separator, or bidi character."""
    cp = ord(ch)
    return (
        cp < 0x20
        or cp == 0x7F
        or 0x80 <= cp <= 0x9F
        or 0xD800 <= cp <= 0xDFFF
        or 0x2028 <= cp <= 0x202E
        or 0x2066 <= cp <= 0x2069
    )


def strict_str(value: Any, *, field_name: str = "value") -> str:
    if type(value) is not str:
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}")
    return value


def strict_optional_str(value: Any, *, field_name: str = "value") -> str | None:
    return None if value is None else strict_str(value, field_name=field_name)


def validate_safe_text(
    value: Any,
    *,
    field_name: str,
    min_len: int = 0,
    max_len: int | None = None,
    require_non_blank: bool = False,
) -> str:
    """Validate a required string with length bounds and zero control/bidi/surrogate chars."""
    text = strict_str(value, field_name=field_name)
    if any(is_disallowed_text_char(ch) for ch in text):
        raise ValueError(
            f"{field_name} contains disallowed control, bidi, separator, or surrogate characters"
        )
    if require_non_blank and not text.strip():
        raise ValueError(f"{field_name} must not be blank")
    if len(text) < min_len:
        raise ValueError(f"{field_name} must be at least {min_len} characters")
    if max_len is not None and len(text) > max_len:
        raise ValueError(f"{field_name} exceeds maximum length of {max_len}")
    return text


def validate_safe_optional_text(
    value: Any,
    *,
    field_name: str,
    require_non_blank: bool = False,
    max_len: int | None = None,
) -> str | None:
    if value is None:
        return None
    return validate_safe_text(
        value, field_name=field_name, require_non_blank=require_non_blank, max_len=max_len
    )


def strict_int(value: Any, *, field_name: str = "value") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, got {type(value).__name__}")
    return value


def strict_optional_int(value: Any, *, field_name: str = "value") -> int | None:
    return None if value is None else strict_int(value, field_name=field_name)


def strict_float(value: Any, *, field_name: str = "value") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be numeric, got {type(value).__name__}")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be finite")
    return num


def strict_optional_float(value: Any, *, field_name: str = "value") -> float | None:
    return None if value is None else strict_float(value, field_name=field_name)


def strict_bool(value: Any, *, field_name: str = "value") -> bool:
    if type(value) is not bool:
        raise ValueError(f"{field_name} must be a bool, got {type(value).__name__}")
    return value


def strict_optional_bool(value: Any, *, field_name: str = "value") -> bool | None:
    return None if value is None else strict_bool(value, field_name=field_name)


def _validate_zones_strict(zones: Any) -> None:
    if zones is None:
        return
    if not isinstance(zones, list) or len(zones) != 10:
        raise ValueError("trigger.zones must be a list of 10 integers")
    for idx, item in enumerate(zones):
        strict_int(item, field_name=f"trigger.zones[{idx}]")


def validate_trigger_dict_strict(value: Any) -> Any:
    """Validate a TriggerConfigModel dict with strict int/str types and forbidden extra keys."""
    if value is None or isinstance(value, TriggerConfigModel):
        return value
    if not isinstance(value, dict):
        raise ValueError(f"trigger must be a JSON object, got {type(value).__name__}")
    for key, item in value.items():
        if key not in _TRIGGER_ALLOWED_KEYS:
            raise ValueError(f"Unknown trigger field: {key}")
        if key == "mode":
            strict_str(item, field_name="trigger.mode")
        elif key == "zones":
            _validate_zones_strict(item)
        else:
            strict_int(item, field_name=f"trigger.{key}")
    return value


def validate_rgb_strict(value: Any) -> tuple[int, int, int] | None:
    """Validate an optional 3-channel RGB tuple/list of strict ints in [0, 255]."""
    if value is None:
        return None
    if not isinstance(value, (list, tuple)) or len(value) != 3:
        raise ValueError("lightbar_rgb must be a 3-element list/tuple of ints in 0..255")
    channels = tuple(strict_int(c, field_name=f"lightbar_rgb[{i}]") for i, c in enumerate(value))
    if any(not 0 <= c <= 255 for c in channels):
        raise ValueError("lightbar_rgb channels must be in 0..255")
    return (channels[0], channels[1], channels[2])


def validate_extras_strict(value: Any) -> dict[str, int] | None:
    """Validate an optional dict mapping string keys to strict integer values."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("extras must be a JSON object mapping mixer keys to integers")
    cleaned: dict[str, int] = {}
    for key, item in value.items():
        strict_str(key, field_name="extras key")
        cleaned[key] = strict_int(item, field_name=f"extras.{key}")
    return cleaned


StrictInt = Annotated[int, BeforeValidator(strict_int)]
StrictOptInt = Annotated[int | None, BeforeValidator(strict_optional_int)]
StrictFloat = Annotated[float, BeforeValidator(strict_float)]
StrictOptFloat = Annotated[float | None, BeforeValidator(strict_optional_float)]
StrictBool = Annotated[bool, BeforeValidator(strict_bool)]
StrictOptBool = Annotated[bool | None, BeforeValidator(strict_optional_bool)]
StrictStr = Annotated[str, BeforeValidator(strict_str)]
StrictOptStr = Annotated[str | None, BeforeValidator(strict_optional_str)]
StrictRgb = Annotated[tuple[int, int, int] | None, BeforeValidator(validate_rgb_strict)]
StrictTrigger = Annotated[TriggerConfigModel, BeforeValidator(validate_trigger_dict_strict)]


def validate_catalog_id(raw_id: str, *, field_name: str = "id") -> str:
    """Validate a catalog game/mod ID against safe charset and Windows reserved device names."""
    text = validate_safe_text(raw_id, field_name=field_name, min_len=1, max_len=64)
    cleaned = text.strip()
    stem = cleaned.split(":", 1)[0].rstrip(" .").split(".", 1)[0].rstrip(" .").upper()
    if not _SAFE_CATALOG_ID_RE.match(cleaned) or stem in _WIN_RESERVED_NAMES:
        raise ValueError(
            f"Invalid {field_name}: must match ^[a-zA-Z0-9_-]{{1,64}}$ and not be reserved"
        )
    return cleaned


def _reject_unknown_keys(data: dict[str, Any], allowed: frozenset[str], label: str) -> None:
    unknown = sorted(set(data.keys()) - allowed)
    if unknown:
        raise ValueError(f"Unexpected {label} field(s): {', '.join(unknown[:5])}")


def _validate_str_list(
    value: Any, *, field_name: str, min_items: int, max_items: int, max_item_len: int
) -> list[str]:
    if not isinstance(value, list) or not min_items <= len(value) <= max_items:
        raise ValueError(f"{field_name} must be a list of {min_items} to {max_items} strings")
    return [
        validate_safe_text(
            item,
            field_name=f"{field_name}[{idx}]",
            min_len=1,
            max_len=max_item_len,
            require_non_blank=True,
        )
        for idx, item in enumerate(value)
    ]


def _check_present_ints(data: dict[str, Any], keys: tuple[str, ...], *, optional: bool) -> None:
    fn = strict_optional_int if optional else strict_int
    for key in keys:
        if key in data:
            fn(data[key], field_name=key)


def _check_present_bools(data: dict[str, Any], keys: tuple[str, ...]) -> None:
    for key in keys:
        if key in data:
            strict_bool(data[key], field_name=key)


def _check_optional_catalog_id(data: dict[str, Any]) -> None:
    if "id" in data:
        raw_id = strict_str(data["id"], field_name="id")
        if raw_id.strip():
            validate_catalog_id(raw_id, field_name="id")


def validate_profile_dict_strict(data: dict[str, Any]) -> dict[str, Any]:
    """Strictly pre-validate POST /api/profiles/save payloads before ProfileConfigModel."""
    _reject_unknown_keys(data, _PROFILE_ALLOWED_KEYS, "profile")
    validate_safe_text(
        data.get("id"), field_name="id", min_len=1, max_len=48, require_non_blank=True
    )
    validate_safe_text(
        data.get("name"), field_name="name", min_len=1, max_len=80, require_non_blank=True
    )
    if "description" in data:
        validate_safe_text(data["description"], field_name="description", max_len=240)
    for key in ("left_trigger", "right_trigger"):
        if key in data:
            if data[key] is None:
                raise ValueError(f"{key} must not be null")
            validate_trigger_dict_strict(data[key])
    if "lightbar_rgb" in data:
        if data["lightbar_rgb"] is None:
            raise ValueError("lightbar_rgb must not be null")
        validate_rgb_strict(data["lightbar_rgb"])
    _check_present_bools(data, ("preserve_audio_haptics",))
    _check_present_ints(data, _PROFILE_REQ_INTS, optional=False)
    _check_present_ints(data, _PROFILE_OPT_INTS, optional=True)
    return data


def _validate_recording_frame_dict(frame: Any, idx: int) -> None:
    if not isinstance(frame, dict):
        raise ValueError(f"frames[{idx}] must be a JSON object")
    _reject_unknown_keys(frame, _RECORDING_FRAME_KEYS, f"frames[{idx}]")
    strict_int(frame.get("offset_ms"), field_name=f"frames[{idx}].offset_ms")
    _check_present_ints(frame, ("motor_left", "motor_right"), optional=False)
    for key in ("left_trigger", "right_trigger"):
        if key in frame:
            if frame[key] is None:
                raise ValueError(f"frames[{idx}].{key} must not be null")
            validate_trigger_dict_strict(frame[key])
    if "lightbar_rgb" in frame:
        validate_rgb_strict(frame["lightbar_rgb"])
    if "note" in frame:
        validate_safe_text(frame["note"], field_name=f"frames[{idx}].note", max_len=240)


def validate_recording_dict_strict(data: dict[str, Any]) -> dict[str, Any]:
    """Strictly pre-validate POST /api/recorder/import payloads before TriggerRecording."""
    _reject_unknown_keys(data, _RECORDING_ALLOWED_KEYS, "recording")
    validate_safe_text(
        data.get("name"), field_name="name", min_len=1, max_len=64, require_non_blank=True
    )
    if "frames" in data:
        frames = data["frames"]
        if not isinstance(frames, list) or len(frames) > 5000:
            raise ValueError("frames must be a list of at most 5000 recording frames")
        for idx, frame in enumerate(frames):
            _validate_recording_frame_dict(frame, idx)
    return data


def _check_game_optional_fields(data: dict[str, Any]) -> None:
    for key, limit in _CATALOG_GAME_OPT_TEXT:
        if key in data:
            validate_safe_text(
                data[key], field_name=key, min_len=1, max_len=limit, require_non_blank=True
            )
    _check_present_bools(data, ("native_dualsense_usb", "native_dualsense_bt"))
    if "telemetry_source" in data:
        validate_safe_optional_text(
            data["telemetry_source"], field_name="telemetry_source", max_len=32
        )
    if "recommended_mods" in data:
        _validate_str_list(
            data["recommended_mods"],
            field_name="recommended_mods",
            min_items=0,
            max_items=16,
            max_item_len=64,
        )
    _check_present_ints(data, ("steam_app_id",), optional=True)
    if "notes" in data:
        validate_safe_text(data["notes"], field_name="notes", max_len=500)


def validate_catalog_game_dict_strict(data: dict[str, Any]) -> dict[str, Any]:
    """Strictly pre-validate POST /api/catalog/games payloads before GameCatalogEntry."""
    _reject_unknown_keys(data, _CATALOG_GAME_ALLOWED_KEYS, "game")
    _check_optional_catalog_id(data)
    validate_safe_text(
        data.get("title"), field_name="title", min_len=1, max_len=120, require_non_blank=True
    )
    _validate_str_list(
        data.get("exe_names"), field_name="exe_names", min_items=1, max_items=16, max_item_len=132
    )
    _check_game_optional_fields(data)
    return data


def validate_catalog_mod_dict_strict(data: dict[str, Any]) -> dict[str, Any]:
    """Strictly pre-validate POST /api/catalog/mods payloads before ModCatalogEntry."""
    _reject_unknown_keys(data, _CATALOG_MOD_ALLOWED_KEYS, "mod")
    _check_optional_catalog_id(data)
    for key, limit in _CATALOG_MOD_REQ_TEXT:
        validate_safe_text(
            data.get(key), field_name=key, min_len=1, max_len=limit, require_non_blank=True
        )
    strict_int(data.get("stars"), field_name="stars")
    if "games" in data:
        _validate_str_list(
            data["games"], field_name="games", min_items=0, max_items=128, max_item_len=64
        )
    for key, limit in (("sha256_asset_pattern", 128), ("pinned_sha256", 64)):
        if key in data:
            validate_safe_optional_text(
                data[key], field_name=key, require_non_blank=True, max_len=limit
            )
    _check_present_bools(data, ("requires_manual_exec",))
    if "notes" in data:
        validate_safe_text(data["notes"], field_name="notes", max_len=1000)
    return data
