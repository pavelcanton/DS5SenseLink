"""Application core: profiles, arbitration, recorder, game detector/scanner & engine (Layer 3)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.core.game_detector import GAME_CATALOG, GameDetector
    from dualsense_bridge.core.game_scanner import InstalledGame, scan_installed_games
    from dualsense_bridge.core.profiles import (
        BUILTIN_PROFILES,
        CommandArbiter,
        ProfileConfigModel,
        TriggerConfigModel,
    )

_LAZY_EXPORTS: dict[str, str] = {
    "DualSenseWorkbenchEngine": "dualsense_bridge.core.engine",
    "GAME_CATALOG": "dualsense_bridge.core.game_detector",
    "GameDetector": "dualsense_bridge.core.game_detector",
    "InstalledGame": "dualsense_bridge.core.game_scanner",
    "scan_installed_games": "dualsense_bridge.core.game_scanner",
    "BUILTIN_PROFILES": "dualsense_bridge.core.profiles",
    "CommandArbiter": "dualsense_bridge.core.profiles",
    "ProfileConfigModel": "dualsense_bridge.core.profiles",
    "TriggerConfigModel": "dualsense_bridge.core.profiles",
}


def __getattr__(name: str) -> Any:
    mod_name = _LAZY_EXPORTS.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    val = getattr(importlib.import_module(mod_name), name)
    globals()[name] = val
    return val


__all__ = [
    "BUILTIN_PROFILES",
    "GAME_CATALOG",
    "CommandArbiter",
    "DualSenseWorkbenchEngine",
    "GameDetector",
    "InstalledGame",
    "ProfileConfigModel",
    "TriggerConfigModel",
    "scan_installed_games",
]
