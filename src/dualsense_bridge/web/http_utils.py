"""Shared HTTP security, JSON parsing, strict validation, and sanitization helpers (Layer 4)."""

from __future__ import annotations

import json
import logging
import math
import pathlib
import re
import secrets
import ssl
import threading
import zipfile
import zlib
from collections.abc import Mapping
from typing import Annotated, Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import http_exceptions, web, web_protocol
from pydantic import BeforeValidator, ValidationError

from dualsense_bridge.core.profiles import TriggerConfigModel
from dualsense_bridge.doctor._scrub import (
    _ANSI_ESC_RE,
    _EMAIL_PII_RE,
    _KNOWN_TOKEN_RE,
    scrub_hw_net_and_env_pii,
)
from dualsense_bridge.paths import is_symlink_or_reparse_point, is_windows_reserved_filename

_LOGGER = logging.getLogger(__name__)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_JSON_BODY_BYTES = 512_000
_MAX_JSON_DEPTH = 64
CSRF_TOKEN_HEADER = "X-CSRF-Token"  # noqa: S105
APP_CSRF_TOKEN_KEY: web.AppKey[str] = web.AppKey("csrf_token", str)

_LOCAL_HOST_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::([1-9]\d{0,4}))?\Z", re.ASCII)
_SAFE_CATALOG_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}\Z", re.ASCII)
_EXTRA_DISALLOWED_CPS: frozenset[int] = frozenset({0x061C, 0x200B, 0x200E, 0x200F, ord("\ufeff")})
_DISALLOWED_TEXT_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]"
)
_CSP_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'"
)
_PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), hid=()"

_REDACTED_KEY_NAMES = (
    r"x-csrf-token|x-api-key|csrf_token|api_key|apikey|nexus_api_key"
    r"|access_token|refresh_token|client_secret|private_key|passwd"
    r"|authorization|set-cookie|cookie|serial_number|serial|mac_address|mac|token|password|secret"
)
_AUTH_TOKEN_RE = re.compile(r"(?i)\b(Bearer|Basic)[ \t]++[^\s'\",;)]++")
_SECRET_KV_RE = re.compile(
    rf"(?i)(['\"]?+\b(?:{_REDACTED_KEY_NAMES})\b['\"]?+[ \t]*+[:=][ \t]*+)"
    r"(?:\"[^\"\r\n]*+\"|'[^'\r\n]*+'|['\"]?+"
    r"(?:<(?:path|redacted|mac|ip|user|host|email)>(?=[^\s'\",;&})>]))*+"
    r"(?!<(?:path|redacted|mac|ip|user|host|email)>(?=$|[\s'\",;&})>]))[^\s'\",;&})>]++)"
)
MOCK_STATE_LOCK = threading.Lock()
_MAC_RE = re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")
_URL_USERINFO_RE = re.compile(r"((?i:(?:https?|wss?|ftps?|socks5?)://))[^/\s'\"<>@]++@")
_WIN_SEG = r"(?:[^\r\n'\",;:|<>?*\s]++|'(?=[^\r\n'\",;:|<>?*\s]))++"
_WIN_STOP = (
    r"(?![(\[\{'\"]*+(?:[A-Za-z]:|[A-Za-z][A-Za-z0-9+.-]*+://|[\{\[]['\"]"
    r"|[A-Za-z0-9_.-]{1,48}['\"]?+[ \t]*+="
    rf"|(?i:{_REDACTED_KEY_NAMES})\b['\"]?+[ \t]*+[:=]|(?i:Bearer|Basic)[ \t]"
    r"|[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){4}\b"
    r"|(?:[0-9A-Fa-f]{1,4}:){2}[0-9A-Fa-f:]|[0-9A-Fa-f]{0,4}::[0-9A-Fa-f:%]))"
)
_WIN_TAIL = rf"(?:{_WIN_SEG})?+(?:[ ]++{_WIN_STOP}{_WIN_SEG})*+"
_POSIX_WORD = r"(?:[A-Za-z0-9._-]++|'(?=[A-Za-z0-9._-]))++"
_POSIX_DIR = rf"{_POSIX_WORD}(?:[ ]++{_POSIX_WORD})*+/"
_PATH_SCRUB_RE = re.compile(
    r"((?i:(?:https?|wss?|ftps?|socks5?)://)[^\s'\"<>]++)"
    r"|(?i:file://)(?:/?+[A-Za-z]:[\\/]|/++|(?=\S))"
    + _WIN_TAIL
    + r"|\\\\[?.]\\(?:UNC\\[^\\\r\n'\",;:|<>?*\s]++\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]++)"
    + _WIN_TAIL
    + r"|\\\\[^\\\r\n'\",;:|<>?*\s]++\\"
    + _WIN_TAIL
    + r"|(?<![A-Za-z0-9_:])//[^/\s'\"<>|;,?*]++/"
    + _WIN_TAIL
    + r"|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|/(?!/)|(?=[A-Za-z0-9_.-]))"
    + _WIN_TAIL
    + rf"|(?<![A-Za-z0-9_./:-])/(?:{_POSIX_DIR})++[A-Za-z0-9._-]*+"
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
    (zlib.error, "Invalid or corrupted ZIP archive"),
    (aiohttp.ClientError, "Upstream download request failed"),
    (KeyError, "Requested item not found"),
)
_PAYLOAD_READ_ERRORS: tuple[type[BaseException], ...] = (
    web_protocol.RequestPayloadError,
    http_exceptions.HttpProcessingError,
    aiohttp.ClientPayloadError,
)

_TRIGGER_ALLOWED_KEYS: frozenset[str] = frozenset(TriggerConfigModel.model_fields.keys())
class UnsupportedMediaTypeError(Exception):
    """Raised when a JSON endpoint receives a non-JSON Content-Type."""
class PayloadTooLargeError(ValueError):
    """Raised when a JSON request body exceeds the maximum allowed byte cap (HTTP 413)."""
def _strict_json_dumps(data: Any) -> str:
    return json.dumps(data, allow_nan=False)
def strict_json_response(
    data: Any, *, status: int = 200, headers: Mapping[str, str] | None = None
) -> web.Response:
    """Return strict RFC 8259 JSON response rejecting NaN/Infinity values."""
    return web.json_response(data, status=status, headers=headers, dumps=_strict_json_dumps)
def compat_ok_json(**fields: Any) -> web.Response:
    """Return dual-envelope JSON supporting top-level keys and window.DSB.apiJson (data)."""
    return strict_json_response({"ok": True, **fields, "data": dict(fields)})
_STATUS_ERROR_CODES: dict[int, str] = {
    400: "BAD_REQUEST", 403: "FORBIDDEN", 404: "NOT_FOUND", 409: "CONFLICT",
    413: "PAYLOAD_TOO_LARGE", 415: "UNSUPPORTED_MEDIA_TYPE", 500: "INTERNAL_ERROR",
    502: "UPSTREAM_ERROR", 503: "SERVICE_UNAVAILABLE", 504: "UPSTREAM_TIMEOUT",
}
_MSG_ERROR_CODES: tuple[tuple[str, str], ...] = (
    ("csrf", "CSRF_INVALID"), ("cross-origin", "ORIGIN_FORBIDDEN"),
    ("cross-site", "ORIGIN_FORBIDDEN"), ("host header", "HOST_FORBIDDEN"),
    ("duplicate json", "DUPLICATE_JSON_KEY"), ("3240", "PORT_FORBIDDEN"),
    ("rudesktop", "PORT_FORBIDDEN"), ("only active in --mock", "MOCK_ONLY"),
    ("only available in mock", "MOCK_ONLY"),
    ("unavailable in mock", "HARDWARE_REQUIRED"),
    ("hardware connected", "MOCK_MODE_CONFLICT"), ("real hardware", "MOCK_MODE_CONFLICT"),
    ("mock transport", "MOCK_MODE_CONFLICT"), ("unsafe url", "UNSAFE_URL"),
    ("non-allowlisted", "UNSAFE_URL"), ("must target api.github.com", "UNSAFE_URL"),
    ("program files", "PROTECTED_PROGRAM_FILES"), ("protected", "PROTECTED_PATH"),
    ("sha-256", "SHA256_MISMATCH"), ("must be staged", "MOD_NOT_STAGED"),
    ("corrupted zip", "INVALID_ZIP"), ("invalid zip", "INVALID_ZIP"), ("zip-slip", "INVALID_ZIP"),
    ("zip archive", "INVALID_ZIP"), ("not a zip", "INVALID_ZIP"),
    ("manual installation", "MANUAL_INSTALL_REQUIRED"),
    ("already installed", "MOD_ALREADY_INSTALLED"),
    ("built-in profile", "PROFILE_BUILTIN_PROTECTED"),
    ("profile already exists", "PROFILE_ALREADY_EXISTS"),
    ("profile not found", "PROFILE_NOT_FOUND"),
    ("scan directory not found", "SCAN_DIR_NOT_FOUND"),
    ("game not found", "GAME_NOT_FOUND"), ("unknown mod_id", "MOD_NOT_FOUND"),
    ("mod not found", "MOD_NOT_FOUND"), ("steam_app_id", "UNKNOWN_STEAM_APP_ID"),
    ("steam app id", "UNKNOWN_STEAM_APP_ID"), ("rate limit", "RATE_LIMITED"),
    ("corrupt backup", "BACKUP_CORRUPT"), ("validation error", "VALIDATION_ERROR"),
)
def _infer_error_code(message: str, status: int) -> str:
    if status in (413, 415):
        return _STATUS_ERROR_CODES[status]
    low = message.lower()
    for token, code in _MSG_ERROR_CODES:
        if token in low:
            return code
    return _STATUS_ERROR_CODES.get(status, f"HTTP_{status}")
def error_json(
    message: str, status: int = 400, *, error_code: str | None = None
) -> web.Response:
    """Build a uniform JSON error envelope with error_code and no-store caching."""
    code = error_code or _infer_error_code(message, status)
    return strict_json_response(
        {"ok": False, "error": message, "error_code": code},
        status=status, headers={"Cache-Control": "no-store"},
    )
def error_response_for(
    exc: BaseException, *, status: int = 400, error_code: str | None = None
) -> web.Response:
    """Build a sanitized JSON error response, preserving HTTP 413 for oversized bodies."""
    http_status = 413 if isinstance(exc, PayloadTooLargeError) else status
    return error_json(sanitize_error_message(exc), status=http_status, error_code=error_code)
def _replace_path_match(match: re.Match[str]) -> str:
    url = match.group(1)
    return _URL_USERINFO_RE.sub(r"\1<redacted>@", url) if url else "<path>"
def _scrub_paths(text: str) -> str:
    no_ansi = _ANSI_ESC_RE.sub("", text) if ("\x1b" in text or "\x9d" in text) else text
    red = _PATH_SCRUB_RE.sub(_replace_path_match, no_ansi)
    red = _AUTH_TOKEN_RE.sub(r"\1 <redacted>", red)
    red = _MAC_RE.sub("<mac>", _SECRET_KV_RE.sub(r"\1<redacted>", red))
    red = _KNOWN_TOKEN_RE.sub("<redacted>", scrub_hw_net_and_env_pii(red))
    if "@" in red:
        red = _EMAIL_PII_RE.sub("<email>", red)
    cleaned = _DISALLOWED_TEXT_RE.sub(" ", red).strip()
    return (cleaned[:277] + "...") if len(cleaned) > 280 else cleaned
def _sanitize_log_route(path: str) -> str:
    return "".join(" " if ord(ch) < 0x20 or ord(ch) == 0x7F else ch for ch in path)[:120]
def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors(include_url=False, include_context=False, include_input=False)[:5]:
        loc = ".".join(_scrub_paths(str(piece)) for piece in err.get("loc", ()))
        msg = _scrub_paths(str(err.get("msg", "invalid value")))
        parts.append(f"{loc}: {msg}" if loc else msg)
    return _scrub_paths("Validation error: " + "; ".join(parts)) if parts else "Validation error"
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
    return (None, True) if len(values) > 1 else ((values[0] if values else None), False)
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
def _request_scheme(request: web.Request) -> str:
    if request.transport is None:
        return (request.scheme or "http").lower()
    sslctx = request.transport.get_extra_info("sslcontext")
    return "https" if isinstance(sslctx, ssl.SSLContext) else "http"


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
    req_scheme = _request_scheme(request)
    if (
        parsed.scheme != req_scheme or parsed.scheme not in ("http", "https")
        or parsed.username is not None or parsed.password is not None
        or parsed.hostname not in LOOPBACK_HOSTS or not _is_local_host(parsed.netloc)
        or any((parsed.path, parsed.params, parsed.query, parsed.fragment))
    ):
        return False
    req_host = (request.url.host or "").lower()
    if req_host and parsed.hostname != req_host:
        return False
    eff_port = origin_port if origin_port is not None else (443 if parsed.scheme == "https" else 80)
    server_port = _expected_server_port(request)
    if server_port is not None and eff_port != server_port:
        return False
    host_port = request.url.port
    return not (host_port is not None and eff_port != host_port)


def _is_local_referer(referer: str | None, request: web.Request) -> bool:
    if referer is None:
        return True
    if not referer or any(ch.isspace() or is_disallowed_text_char(ch) for ch in referer):
        return False
    try:
        p = urlparse(referer)
    except ValueError:
        return False
    return bool(p.scheme and p.netloc) and _is_local_origin(f"{p.scheme}://{p.netloc}", request)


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
    if not request.raw_path.startswith("/"):
        return error_json("Invalid request target", status=400)
    host_val, host_dup = _single_header(request, "Host")
    ok_host, explicit_port = (False, None) if host_dup else _parse_local_host_port(host_val)
    if not ok_host:
        return error_json("Forbidden Host header", status=403)
    sock_port = _socket_server_port(request)
    if sock_port is not None:
        default_port = 443 if _request_scheme(request) == "https" else 80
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
    ref_val, ref_dup = _single_header(request, "Referer")
    if ref_dup or not _is_local_referer(ref_val, request):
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


def _finalize_error_connection(request: web.Request, response: web.StreamResponse) -> None:
    if response.prepared:
        return
    has_payload_err = request.content.exception() is not None
    unread_err = response.status >= 400 and not request.content.at_eof()
    if has_payload_err or response.status == 413 or unread_err:
        response.force_close()
    if has_payload_err or unread_err:
        request.content.feed_eof()


@web.middleware
async def _security_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
    is_api = request.path == "/api" or request.path.startswith("/api/")
    denied = _check_request_security(request)
    if denied is not None:
        _finalize_error_connection(request, denied)
        _apply_security_headers(denied, is_api=is_api)
        return denied
    try:
        response: web.StreamResponse = await handler(request)
    except UnsupportedMediaTypeError as exc:
        response = error_json(sanitize_error_message(exc), status=415)
    except web.HTTPRequestEntityTooLarge:
        response = error_json("Request body exceeds safety limit", status=413)
    except (web_protocol.RequestPayloadError, aiohttp.ClientPayloadError):
        response = error_json("Invalid request body encoding", status=400)
    except web.HTTPException as exc:
        if not is_api:
            _finalize_error_connection(request, exc)
            _apply_security_headers(exc, is_api=False)
            raise
        fallback = _scrub_paths(exc.reason) or "Request failed"
        response = error_json(sanitize_error_message(exc, default=fallback), status=exc.status)
        for hdr in ("Allow", "Retry-After"):
            if hdr in exc.headers:
                response.headers[hdr] = exc.headers[hdr]
    except Exception as exc:
        _LOGGER.warning(
            "Unhandled request error on %s %s: %s",
            request.method.upper(), _sanitize_log_route(request.path), sanitize_error_message(exc),
        )
        response = error_json("Internal server error", status=500)
    _finalize_error_connection(request, response)
    _apply_security_headers(response, is_api=is_api)
    return response


_STATIC_CONTENT_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml; charset=utf-8",
    ".json": "application/json; charset=utf-8", ".ico": "image/x-icon",
}
def _parse_safe_static_segments(filename: str) -> tuple[str, ...] | None:
    if (not filename or any(t in filename for t in ("\\", "..", "\x00", ":"))
            or filename.startswith("/") or filename.endswith("/")
            or any(is_disallowed_text_char(ch) for ch in filename)):
        return None
    segs = tuple(filename.split("/"))
    if not (1 <= len(segs) <= 2) or any(
        not s or s in (".", "..") or s != s.rstrip(" .") or is_windows_reserved_filename(s)
        for s in segs
    ):
        return None
    return segs
def safe_static_file_response(base_dir: pathlib.Path, filename: str) -> web.StreamResponse:
    """Serve a confined flat or 1-level nested file from base_dir (rejecting escapes/symlinks)."""
    segs = _parse_safe_static_segments(filename)
    if segs is None:
        return error_json("Requested resource not found", status=404)
    try:
        resolved_base, cursor = base_dir.resolve(strict=True), base_dir
        for seg in segs:
            cursor = cursor / seg
            if is_symlink_or_reparse_point(cursor):
                return error_json("Requested resource not found", status=404)
        resolved_target = cursor.resolve(strict=True)
        if (not resolved_target.is_relative_to(resolved_base) or not resolved_target.is_file()
                or resolved_target.relative_to(resolved_base).as_posix() != filename):
            return error_json("Requested resource not found", status=404)
    except OSError:
        return error_json("Requested resource not found", status=404)
    headers: dict[str, str] = {"Cache-Control": "no-cache"}
    if (ct := _STATIC_CONTENT_TYPES.get(resolved_target.suffix.lower())) is not None:
        headers["Content-Type"] = ct
    return web.FileResponse(resolved_target, headers=headers)
def _validate_json_charset(raw_content_type: str) -> None:
    for param in raw_content_type.split(";")[1:]:
        key, sep, val = param.partition("=")
        if (
            sep and key.strip().lower() == "charset"
            and val.strip().strip('"').lower() not in ("utf-8", "utf8")
        ):
            raise UnsupportedMediaTypeError("Content-Type charset must be utf-8")
def require_json_content_type(request: web.Request) -> None:
    """Reject missing, duplicate, non-JSON, or non-UTF-8 Content-Type headers (HTTP 415)."""
    ct_values = request.headers.getall("Content-Type", [])
    if len(ct_values) != 1 or (request.content_type or "").lower() != "application/json":
        raise UnsupportedMediaTypeError("Content-Type must be application/json")
    _validate_json_charset(ct_values[0])
async def _stream_bounded_body(request: web.Request) -> bytes:
    if "read" in vars(request):
        raw = await request.read()
        if len(raw) > MAX_JSON_BODY_BYTES:
            raise PayloadTooLargeError("Request body exceeds 512 KiB limit")
        return raw
    buf = bytearray()
    async for chunk in request.content.iter_chunked(65_536):
        if len(buf) + len(chunk) > MAX_JSON_BODY_BYTES:
            raise PayloadTooLargeError("Request body exceeds 512 KiB limit")
        buf.extend(chunk)
    return bytes(buf)


async def read_json_text(request: web.Request) -> str:
    """Validate JSON Content-Type, stream-enforce 512 KiB cap, and decode UTF-8 text."""
    require_json_content_type(request)
    if request.content_length is not None and request.content_length > MAX_JSON_BODY_BYTES:
        raise PayloadTooLargeError("Request body exceeds 512 KiB limit")
    try:
        raw = await _stream_bounded_body(request)
    except _PAYLOAD_READ_ERRORS as exc:
        raise ValueError("Invalid request body encoding") from exc
    return raw.decode("utf-8-sig")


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


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("Duplicate JSON object key is not allowed")
        out[key] = val
    return out


async def parse_json_object(request: web.Request, *, allow_empty: bool = False) -> dict[str, Any]:
    """Parse a bounded, strict finite-JSON object body after verifying Content-Type."""
    text = await read_json_text(request)
    if allow_empty and not text.strip():
        return {}
    try:
        data: Any = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        if "Duplicate JSON" in str(exc):
            raise ValueError("Duplicate JSON object key is not allowed") from exc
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
        cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF
        or 0x2028 <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 or cp in _EXTRA_DISALLOWED_CPS
    )


def strict_str(value: Any, *, field_name: str = "value") -> str:
    if type(value) is not str:
        raise ValueError(f"{field_name} must be a string, got {type(value).__name__}")
    return value


def strict_optional_str(value: Any, *, field_name: str = "value") -> str | None:
    return None if value is None else strict_str(value, field_name=field_name)


def validate_safe_text(
    value: Any, *, field_name: str, min_len: int = 0, max_len: int | None = None,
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
    value: Any, *, field_name: str, require_non_blank: bool = False, max_len: int | None = None,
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
    try:
        num = float(value)
    except OverflowError as exc:
        raise ValueError(f"{field_name} exceeds float range") from exc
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
    cleaned = validate_safe_text(raw_id, field_name=field_name, min_len=1, max_len=64).strip()
    if not _SAFE_CATALOG_ID_RE.match(cleaned) or is_windows_reserved_filename(cleaned):
        raise ValueError(
            f"Invalid {field_name}: must match ^[a-zA-Z0-9_-]{{1,64}}$ and not be reserved")
    return cleaned
def reject_null_fields(data: Any) -> Any:
    """Reject non-object payloads and explicit null field values in JSON patch models."""
    if not isinstance(data, dict):
        raise ValueError("JSON request body must be an object")
    for key, item in data.items():
        if item is None:
            raise ValueError(f"{key} must not be null")
    return data
def reject_unknown_keys(data: dict[str, Any], allowed: frozenset[str], label: str) -> None:
    """Raise ValueError if any unexpected keys appear in data."""
    unknown = sorted(set(data.keys()) - allowed)
    if unknown:
        raise ValueError(f"Unexpected {label} field(s): {', '.join(unknown[:5])}")
def validate_str_list(
    value: Any, *, field_name: str, min_items: int, max_items: int, max_item_len: int
) -> list[str]:
    """Validate a bounded list of non-blank safe strings."""
    if not isinstance(value, list) or not min_items <= len(value) <= max_items:
        raise ValueError(f"{field_name} must be a list of {min_items} to {max_items} strings")
    return [validate_safe_text(
        item, field_name=f"{field_name}[{idx}]", min_len=1, max_len=max_item_len,
        require_non_blank=True) for idx, item in enumerate(value)]
def check_present_ints(data: dict[str, Any], keys: tuple[str, ...], *, optional: bool) -> None:
    """Validate all present integer fields in data against strict int or optional int."""
    fn = strict_optional_int if optional else strict_int
    for key in keys:
        if key in data:
            fn(data[key], field_name=key)
def check_present_bools(data: dict[str, Any], keys: tuple[str, ...]) -> None:
    """Validate all present boolean fields in data against exact bool."""
    for key in keys:
        if key in data:
            strict_bool(data[key], field_name=key)
