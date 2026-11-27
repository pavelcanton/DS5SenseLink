"""Audio-to-Haptics crossover (4-ch 0x0033), Rumble-to-VCM 60/160Hz, and BT 3kHz TLV-0x12."""

from __future__ import annotations

import math
import struct
from collections.abc import Sequence
from dataclasses import dataclass

from dualsense_bridge.audio.dsp import BiquadFilter
from dualsense_bridge.protocol.constants import (
    BT_HAPTICS_TLV_PAYLOAD_SIZE,
    USB_AUDIO_SAMPLE_RATE,
)

HEAVY_RUMBLE_HZ: float = 60.0
LIGHT_RUMBLE_HZ: float = 160.0
BT_HAPTICS_DECIMATION: int = 16  # 48 kHz -> 3 kHz
BT_HAPTICS_STEREO_SAMPLES: int = 32  # 32 stereo int8 = 64 bytes per TLV 0x12


def _clamp_int16(value: float) -> int:
    if not math.isfinite(value):
        return 0
    scaled = round(max(-1.0, min(1.0, value)) * 32767.0)
    return max(-32768, min(32767, scaled))


def _clamp_int8(value: float) -> int:
    if not math.isfinite(value):
        return 0
    scaled = round(max(-1.0, min(1.0, value)) * 127.0)
    return max(-128, min(127, scaled))


@dataclass(frozen=True, slots=True)
class HapticsConfig:
    """Immutable configuration for Audio-to-Haptics and Rumble-to-VCM synthesis."""

    sample_rate: int = USB_AUDIO_SAMPLE_RATE
    crossover_hz: float = 160.0
    haptics_gain: float = 1.25
    speaker_passthrough_gain: float = 1.0
    rumble_vcm_gain: float = 0.85
    audio_to_haptics_enabled: bool = True
    rumble_to_vcm_enabled: bool = True

    def __post_init__(self) -> None:
        if self.sample_rate <= 0:
            raise ValueError(f"sample_rate must be positive, got {self.sample_rate}")
        if not math.isfinite(self.crossover_hz) or not 40.0 <= self.crossover_hz <= 500.0:
            raise ValueError(f"crossover_hz must be in [40, 500], got {self.crossover_hz}")
        if self.crossover_hz >= self.sample_rate / 2.0:
            raise ValueError(
                f"crossover_hz ({self.crossover_hz}) must be < Nyquist ({self.sample_rate / 2.0})"
            )
        if not math.isfinite(self.haptics_gain) or not 0.0 <= self.haptics_gain <= 4.0:
            raise ValueError(f"haptics_gain must be in [0.0, 4.0], got {self.haptics_gain}")
        if not math.isfinite(self.speaker_passthrough_gain) or self.speaker_passthrough_gain < 0.0:
            raise ValueError(
                f"speaker_passthrough_gain must be finite >= 0, got {self.speaker_passthrough_gain}"
            )
        if not math.isfinite(self.rumble_vcm_gain) or self.rumble_vcm_gain < 0.0:
            raise ValueError(f"rumble_vcm_gain must be finite >= 0, got {self.rumble_vcm_gain}")


class RumbleToVcmSynthesizer:
    """Synthesizes smooth 60 Hz (heavy) + 160 Hz (light) dual-band VCM audio from rumble."""

    def __init__(self, sample_rate: int = USB_AUDIO_SAMPLE_RATE) -> None:
        if sample_rate <= 0:
            raise ValueError(f"sample_rate must be positive, got {sample_rate}")
        self._sample_rate = sample_rate
        self._phase_heavy: float = 0.0
        self._phase_light: float = 0.0

    def reset(self) -> None:
        """Reset oscillator phase."""
        self._phase_heavy = 0.0
        self._phase_light = 0.0

    def synthesize(
        self,
        num_frames: int,
        left_motor: int,
        right_motor: int,
        gain: float = 0.85,
    ) -> list[tuple[float, float]]:
        """Generate stereo VCM float frames in [-1.0, 1.0] for (left_heavy, right_light)."""
        if num_frames <= 0:
            return []
        safe_gain = gain if math.isfinite(gain) else 0.0
        amp_heavy = (max(0, min(255, left_motor)) / 255.0) * safe_gain
        amp_light = (max(0, min(255, right_motor)) / 255.0) * safe_gain
        inc_heavy = 2.0 * math.pi * HEAVY_RUMBLE_HZ / self._sample_rate
        inc_light = 2.0 * math.pi * LIGHT_RUMBLE_HZ / self._sample_rate

        frames: list[tuple[float, float]] = []
        for _ in range(num_frames):
            heavy = math.sin(self._phase_heavy) * amp_heavy
            light = math.sin(self._phase_light) * amp_light
            # Asymmetric blend gives distinct heavy-left / crisp-right VCM feel
            vcm_l = math.tanh(heavy * 0.90 + light * 0.25)
            vcm_r = math.tanh(heavy * 0.35 + light * 0.90)
            frames.append((vcm_l, vcm_r))
            self._phase_heavy = (self._phase_heavy + inc_heavy) % (2.0 * math.pi)
            self._phase_light = (self._phase_light + inc_light) % (2.0 * math.pi)
        return frames


class AudioToHapticsProcessor:
    """Converts stereo 48 kHz audio + rumble into 4-ch 0x0033 (Speaker L/R + VCM L/R) PCM."""

    def __init__(self, config: HapticsConfig | None = None) -> None:
        self._config = config or HapticsConfig()
        self._lpf_left = BiquadFilter.butterworth_lowpass(
            self._config.crossover_hz, self._config.sample_rate
        )
        self._lpf_right = BiquadFilter.butterworth_lowpass(
            self._config.crossover_hz, self._config.sample_rate
        )
        self._rumble_synth = RumbleToVcmSynthesizer(self._config.sample_rate)

    @property
    def config(self) -> HapticsConfig:
        """Return immutable haptics configuration."""
        return self._config

    def reset(self) -> None:
        """Reset crossover filters and VCM oscillators."""
        self._lpf_left.reset()
        self._lpf_right.reset()
        self._rumble_synth.reset()

    def process_to_vcm_stereo(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> list[tuple[float, float]]:
        """Extract VCM L/R float frames from stereo audio plus optional Rumble-to-VCM mix."""
        rumble_frames = (
            self._rumble_synth.synthesize(
                len(stereo_frames), rumble_left, rumble_right, self._config.rumble_vcm_gain
            )
            if self._config.rumble_to_vcm_enabled and (rumble_left > 0 or rumble_right > 0)
            else [(0.0, 0.0)] * len(stereo_frames)
        )
        vcm_out: list[tuple[float, float]] = []
        for (raw_l, raw_r), (rum_l, rum_r) in zip(stereo_frames, rumble_frames, strict=True):
            if self._config.audio_to_haptics_enabled:
                in_l = raw_l if math.isfinite(raw_l) else 0.0
                in_r = raw_r if math.isfinite(raw_r) else 0.0
                bass_l = self._lpf_left.process_sample(in_l) * self._config.haptics_gain
                bass_r = self._lpf_right.process_sample(in_r) * self._config.haptics_gain
            else:
                bass_l = 0.0
                bass_r = 0.0
            vcm_out.append((math.tanh(bass_l + rum_l), math.tanh(bass_r + rum_r)))
        return vcm_out

    def process_to_vcm_and_4ch_pcm16(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> tuple[list[tuple[float, float]], bytes]:
        """Single-pass Audio-to-Haptics returning both VCM stereo floats and 4-ch 0x0033 PCM16."""
        vcm_frames = self.process_to_vcm_stereo(
            stereo_frames, rumble_left=rumble_left, rumble_right=rumble_right
        )
        pcm = pack_4ch_pcm16(stereo_frames, vcm_frames, self._config.speaker_passthrough_gain)
        return vcm_frames, pcm

    def process_to_4ch_pcm16(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> bytes:
        """Produce 4-ch interleaved 16-bit PCM (FL, FR, VCM_L, VCM_R; mask 0x0033)."""
        _, pcm = self.process_to_vcm_and_4ch_pcm16(
            stereo_frames, rumble_left=rumble_left, rumble_right=rumble_right
        )
        return pcm


def pack_4ch_pcm16(
    stereo_frames: Sequence[tuple[float, float]],
    vcm_frames: Sequence[tuple[float, float]],
    speaker_passthrough_gain: float = 1.0,
) -> bytes:
    """Interleave speaker stereo and VCM stereo float frames into 4-ch 16-bit PCM (0x0033)."""
    out = bytearray(len(stereo_frames) * 8)
    for idx, ((sp_l, sp_r), (v_l, v_r)) in enumerate(zip(stereo_frames, vcm_frames, strict=True)):
        struct.pack_into(
            "<4h",
            out,
            idx * 8,
            _clamp_int16(sp_l * speaker_passthrough_gain),
            _clamp_int16(sp_r * speaker_passthrough_gain),
            _clamp_int16(v_l),
            _clamp_int16(v_r),
        )
    return bytes(out)


def encode_bt_haptics_tlv(vcm_stereo_48k: Sequence[tuple[float, float]]) -> bytes:
    """Decimate 512 stereo 48 kHz frames (16:1) into 64-byte BT TLV 0x12 (32 stereo int8 @ 3kHz)."""
    expected_frames = BT_HAPTICS_DECIMATION * BT_HAPTICS_STEREO_SAMPLES  # 512
    if len(vcm_stereo_48k) != expected_frames:
        raise ValueError(
            f"encode_bt_haptics_tlv expects exactly {expected_frames} stereo frames, "
            f"got {len(vcm_stereo_48k)}"
        )
    out = bytearray(BT_HAPTICS_TLV_PAYLOAD_SIZE)
    for i in range(BT_HAPTICS_STEREO_SAMPLES):
        start = i * BT_HAPTICS_DECIMATION
        chunk = vcm_stereo_48k[start : start + BT_HAPTICS_DECIMATION]
        avg_l = sum(frame[0] for frame in chunk) / BT_HAPTICS_DECIMATION
        avg_r = sum(frame[1] for frame in chunk) / BT_HAPTICS_DECIMATION
        struct.pack_into("<2b", out, i * 2, _clamp_int8(avg_l), _clamp_int8(avg_r))
    return bytes(out)


def _clamp_unit_sample(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return max(-1.0, min(1.0, value))


def resample_16_to_15(
    stereo_512: Sequence[tuple[float, float]],
) -> list[tuple[float, float]]:
    """Linearly resample 512 stereo frames to 480 stereo frames (exact 16:15 = 512/480 grid)."""
    if len(stereo_512) != 512:
        raise ValueError(f"resample_16_to_15 expects exactly 512 frames, got {len(stereo_512)}")
    out: list[tuple[float, float]] = []
    step = 512.0 / 480.0
    for idx in range(480):
        pos = idx * step
        lo = int(pos)
        hi = min(lo + 1, 511)
        frac = pos - lo
        l0_raw, r0_raw = stereo_512[lo]
        l1_raw, r1_raw = stereo_512[hi]
        l0 = _clamp_unit_sample(l0_raw)
        r0 = _clamp_unit_sample(r0_raw)
        l1 = _clamp_unit_sample(l1_raw)
        r1 = _clamp_unit_sample(r1_raw)
        out.append((l0 + (l1 - l0) * frac, r0 + (r1 - r0) * frac))
    return out
