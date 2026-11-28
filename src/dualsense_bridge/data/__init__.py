"""Bundled read-only JSON catalogs (Layer 0 — games, mods, buyer's guide)."""

from __future__ import annotations

import copy
import functools
import json
import pathlib
from importlib import resources
from typing import Any

from dualsense_bridge.paths import data_file


@functools.lru_cache(maxsize=8)
def _load_json_path_cached(resolved_path: pathlib.Path) -> Any:
    return json.loads(resolved_path.read_text(encoding="utf-8"))


def load_json_resource(filename: str) -> Any:
    """Load and parse a bundled UTF-8 JSON catalog file, returning an isolated deep copy."""
    resolved = data_file(filename)
    if resolved.is_file():
        return copy.deepcopy(_load_json_path_cached(resolved))
    resource = resources.files("dualsense_bridge.data").joinpath(filename)
    return copy.deepcopy(json.loads(resource.read_text(encoding="utf-8")))


__all__ = ["load_json_resource"]
