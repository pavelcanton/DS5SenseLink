"""Application core: profiles, arbitration, recorder, game detector/scanner & engine (Layer 3)."""

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GAME_CATALOG, GameDetector
from dualsense_bridge.core.game_scanner import InstalledGame, scan_installed_games
from dualsense_bridge.core.profiles import (
    BUILTIN_PROFILES,
    CommandArbiter,
    ProfileConfigModel,
    TriggerConfigModel,
)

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
