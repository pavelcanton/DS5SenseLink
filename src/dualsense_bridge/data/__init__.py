"""Bundled read-only JSON catalogs (Layer 0 — games, mods, buyer's guide)."""

from __future__ import annotations

import copy
import functools
import json
from importlib import resources
from typing import Any


@functools.lru_cache(maxsize=8)
def _load_json_cached(filename: str) -> Any:
    data_file = resources.files("dualsense_bridge.data").joinpath(filename)
    return json.loads(data_file.read_text(encoding="utf-8"))


def load_json_resource(filename: str) -> Any:
    """Load and parse a bundled UTF-8 JSON catalog file, returning an isolated deep copy."""
    return copy.deepcopy(_load_json_cached(filename))


__all__ = ["load_json_resource"]
