"""Audio DSP, Audio-to-Haptics (4-ch 0x0033 + BT 0x32), Rumble-to-VCM, and Mic DSP (Layer 1)."""

from dualsense_bridge.audio.dsp import ClickProofMicDsp, MicDspConfig
from dualsense_bridge.audio.haptics import AudioToHapticsProcessor, HapticsConfig
from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker, LiveHapticsStatus
from dualsense_bridge.audio.playback import decode_base64_audio, detect_loopback_capability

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
