"""Audio DSP, Audio-to-Haptics (4-ch 0x0033 + BT 0x32), Rumble-to-VCM, and Mic DSP (Layer 1)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from dualsense_bridge.audio.dsp import ClickProofMicDsp, MicDspConfig
    from dualsense_bridge.audio.haptics import AudioToHapticsProcessor, HapticsConfig
    from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker, LiveHapticsStatus
    from dualsense_bridge.audio.playback import decode_base64_audio, detect_loopback_capability

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AudioToHapticsProcessor": ("dualsense_bridge.audio.haptics", "AudioToHapticsProcessor"),
    "ClickProofMicDsp": ("dualsense_bridge.audio.dsp", "ClickProofMicDsp"),
    "HapticsConfig": ("dualsense_bridge.audio.haptics", "HapticsConfig"),
    "LiveAudioHapticsWorker": ("dualsense_bridge.audio.live_stream", "LiveAudioHapticsWorker"),
    "LiveHapticsStatus": ("dualsense_bridge.audio.live_stream", "LiveHapticsStatus"),
    "MicDspConfig": ("dualsense_bridge.audio.dsp", "MicDspConfig"),
    "decode_base64_audio": ("dualsense_bridge.audio.playback", "decode_base64_audio"),
    "detect_loopback_capability": (
        "dualsense_bridge.audio.playback",
        "detect_loopback_capability",
    ),
}

__all__ = [
    "AudioToHapticsProcessor",
    "ClickProofMicDsp",
    "HapticsConfig",
    "LiveAudioHapticsWorker",
    "LiveHapticsStatus",
    "MicDspConfig",
    "decode_base64_audio",
    "detect_loopback_capability",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    value = getattr(importlib.import_module(mod_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
