"""Bundled read-only JSON catalogs (Layer 0 — games, mods, buyer's guide)."""

from __future__ import annotations

import copy
import functools
import json
import pathlib
import re
from importlib import resources
from typing import Any

from dualsense_bridge.paths import data_file

_SAFE_JSON_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.json$")
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
    | {f"COM{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
    | {f"LPT{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
)


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant in bundled catalog: {token}")


def _validate_catalog_filename(filename: str) -> str:
    if not isinstance(filename, str):
        raise ValueError(f"Invalid bundled data filename: {filename!r}")
    if (
        not filename
        or ".." in filename
        or "/" in filename
        or "\\" in filename
        or ":" in filename
        or not _SAFE_JSON_BASENAME_RE.fullmatch(filename)
    ):
        raise ValueError(f"Invalid bundled data filename: {filename!r}")
    stem = filename.split(".", 1)[0].rstrip(" .").upper()
    if stem in _WIN_RESERVED_NAMES:
        raise ValueError(f"Reserved OS filename rejected: {filename!r}")
    return filename


def _loads_bundled_json(raw_text: str) -> Any:
    try:
        return json.loads(raw_text, parse_constant=_reject_nonfinite)
    except RecursionError as exc:
        raise ValueError("Bundled JSON exceeds parser nesting limit") from exc


@functools.lru_cache(maxsize=8)
def _load_json_path_cached(resolved_path: pathlib.Path) -> Any:
    return _loads_bundled_json(resolved_path.read_text(encoding="utf-8"))


def load_json_resource(filename: str) -> Any:
    """Load and parse a bundled UTF-8 JSON catalog file, returning an isolated deep copy."""
    safe_name = _validate_catalog_filename(filename)
    resolved = data_file(safe_name)
    if resolved.is_file():
        return copy.deepcopy(_load_json_path_cached(resolved))
    resource = resources.files("dualsense_bridge.data").joinpath(safe_name)
    return copy.deepcopy(_loads_bundled_json(resource.read_text(encoding="utf-8")))


__all__ = ["load_json_resource"]
