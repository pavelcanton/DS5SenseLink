"""Shared HTTP security, JSON parsing, and error-sanitization helpers (Layer 4)."""

from __future__ import annotations

import json
import re
import zipfile
from typing import Any

import aiohttp
from aiohttp import web
from pydantic import ValidationError

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_JSON_BODY_BYTES = 512_000
CSRF_TOKEN_HEADER = "X-CSRF-Token"  # noqa: S105
APP_CSRF_TOKEN_KEY: web.AppKey[str] = web.AppKey("csrf_token", str)

_WIN_PATH_RE = re.compile(
    r"(?:\\\\[?.]\\(?:UNC\\[^\\\r\n'\",;:|<>?*]+\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]+)"
    r"|[A-Za-z]:(?:\\|/(?!/))"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:/"
    r"|[A-Za-z]:[^\\/\r\n'\",;:|<>?*\s]+\\"
    r"|\\\\[^\\\r\n'\",;:|<>?*\s]+\\)"
    r"(?:(?:(?![A-Za-z]:(?:[\\/]|[^\\/\r\n'\",;:|<>?*\s]+\\))[^\r\n'\",;:|<>?*])*"
    r"(?![A-Za-z]:(?:[\\/]|[^\\/\r\n'\",;:|<>?*\s]+\\))[^\r\n'\",;:|<>?*\s])?"
)


class UnsupportedMediaTypeError(Exception):
    """Raised when a JSON endpoint receives a non-JSON Content-Type."""


class PayloadTooLargeError(ValueError):
    """Raised when a JSON request body exceeds the maximum allowed byte cap (HTTP 413)."""


def error_json(message: str, status: int = 400) -> web.Response:
    """Build a uniform JSON error envelope."""
    return web.json_response({"ok": False, "error": message}, status=status)


def error_response_for(exc: BaseException, *, status: int = 400) -> web.Response:
    """Build a sanitized JSON error response, preserving HTTP 413 for oversized bodies."""
    http_status = 413 if isinstance(exc, PayloadTooLargeError) else status
    return error_json(sanitize_error_message(exc), status=http_status)


def _scrub_paths(text: str) -> str:
    cleaned = _WIN_PATH_RE.sub("<path>", text).replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > 280:
        return cleaned[:277] + "..."
    return cleaned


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
    if isinstance(exc, FileNotFoundError):
        return "Requested resource not found"
    if isinstance(exc, PermissionError):
        return "Filesystem permission denied"
    if isinstance(exc, OSError):
        return "System I/O operation failed"
    if isinstance(exc, json.JSONDecodeError):
        return "Malformed JSON request body"
    if isinstance(exc, RecursionError):
        return "Invalid JSON payload"
    if isinstance(exc, UnicodeDecodeError):
        return "Request body must be valid UTF-8"
    if isinstance(exc, zipfile.BadZipFile):
        return "Invalid or corrupted ZIP archive"
    if isinstance(exc, aiohttp.ClientError):
        return "Upstream download request failed"
    if isinstance(exc, KeyError):
        return "Requested item not found"
    scrubbed = _scrub_paths(str(exc))
    return scrubbed or default


def require_json_content_type(request: web.Request) -> None:
    """Reject non-JSON Content-Type headers on JSON POST endpoints (HTTP 415)."""
    if "Content-Type" not in request.headers or (request.content_type or "").lower() != (
        "application/json"
    ):
        raise UnsupportedMediaTypeError("Content-Type must be application/json")


async def read_json_text(request: web.Request) -> str:
    """Validate JSON Content-Type, enforce body size cap, and decode UTF-8 text."""
    require_json_content_type(request)
    if request.content_length is not None and request.content_length > MAX_JSON_BODY_BYTES:
        raise PayloadTooLargeError("Request body exceeds 512 KiB limit")
    raw = await request.read()
    if len(raw) > MAX_JSON_BODY_BYTES:
        raise PayloadTooLargeError("Request body exceeds 512 KiB limit")
    return raw.decode("utf-8")


async def parse_json_object(request: web.Request, *, allow_empty: bool = False) -> dict[str, Any]:
    """Parse a bounded JSON object request body after verifying Content-Type."""
    text = await read_json_text(request)
    if allow_empty and not text.strip():
        return {}
    try:
        data: Any = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError("Invalid JSON payload") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON request body must be an object")
    return data
