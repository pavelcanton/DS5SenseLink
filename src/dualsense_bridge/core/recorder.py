"""Trigger Lab & Haptics session recorder and replayer (Layer 3)."""

from __future__ import annotations

import json
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from dualsense_bridge.core.profiles import TriggerConfigModel
from dualsense_bridge.protocol.reports import OutputCommand

MAX_RECORDING_FRAMES: int = 5000
MAX_RECORDING_OFFSET_MS: int = 600_000  # 10 minutes max per recording timeline
MAX_REPLAY_CUMULATIVE_SLEEP_S: float = 600.0  # 10 minutes hard wall-clock sleep cap


class RecordingFrame(BaseModel):
    """Single immutable timestamped frame captured in Trigger Lab."""

    model_config = ConfigDict(frozen=True)

    offset_ms: int = Field(ge=0, le=MAX_RECORDING_OFFSET_MS)
    left_trigger: TriggerConfigModel = Field(default_factory=TriggerConfigModel)
    right_trigger: TriggerConfigModel = Field(default_factory=TriggerConfigModel)
    motor_left: int = Field(default=0, ge=0, le=255)
    motor_right: int = Field(default=0, ge=0, le=255)
    lightbar_rgb: tuple[int, int, int] | None = None
    note: str = ""

    @field_validator("lightbar_rgb")
    @classmethod
    def _validate_rgb(cls, value: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
        if value is not None and any(not 0 <= c <= 255 for c in value):
            raise ValueError("RGB channels must be in [0, 255]")
        return value

    def to_output_command(self) -> OutputCommand:
        return OutputCommand(
            left_trigger=self.left_trigger.to_effect(),
            right_trigger=self.right_trigger.to_effect(),
            motor_left=self.motor_left,
            motor_right=self.motor_right,
            enable_rumble=(self.motor_left > 0 or self.motor_right > 0),
            lightbar_rgb=self.lightbar_rgb,
        )


class TriggerRecording(BaseModel):
    """Serializable Trigger Lab session recording."""

    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1, max_length=64)
    frames: tuple[RecordingFrame, ...] = Field(default=(), max_length=MAX_RECORDING_FRAMES)

    @model_validator(mode="after")
    def _validate_monotonic_offsets(self) -> TriggerRecording:
        prev = -1
        for idx, frame in enumerate(self.frames):
            if frame.offset_ms < prev:
                raise ValueError(
                    f"Recording frame {idx} offset_ms ({frame.offset_ms}) must be >= "
                    f"previous frame offset_ms ({prev})"
                )
            prev = frame.offset_ms
        return self

    @property
    def duration_ms(self) -> int:
        return self.frames[-1].offset_ms if self.frames else 0

    def to_json(self) -> str:
        return self.model_dump_json(indent=2)

    @classmethod
    def from_json(cls, raw_json: str) -> TriggerRecording:
        try:
            data: Any = json.loads(raw_json)
        except RecursionError as exc:
            raise ValueError("Recording JSON exceeds maximum nesting depth") from exc
        recording = cls.model_validate(data)
        # Validate every trigger frame against the opcode firewall eagerly
        for frame in recording.frames:
            frame.to_output_command()
        return recording


class SessionRecorder:
    """Captures Trigger Lab output command sequences into immutable TriggerRecordings."""

    def __init__(self, max_frames: int = 2000) -> None:
        self._max_frames = max(1, min(MAX_RECORDING_FRAMES, max_frames))
        self._recording = False
        self._name = "untitled"
        self._started_at: float = 0.0
        self._frames: list[RecordingFrame] = []
        self._last_completed: TriggerRecording | None = None

    @property
    def is_recording(self) -> bool:
        return self._recording

    @property
    def frame_count(self) -> int:
        return len(self._frames)

    @property
    def last_recording(self) -> TriggerRecording | None:
        return self._last_completed

    def start(self, name: str = "session", *, now: float | None = None) -> None:
        self._name = name.strip()[:64] or "session"
        self._started_at = time.monotonic() if now is None else now
        self._frames = []
        self._recording = True

    def capture(
        self, command: OutputCommand, *, note: str = "", now: float | None = None
    ) -> RecordingFrame | None:
        if not self._recording or len(self._frames) >= self._max_frames:
            return None
        ts = time.monotonic() if now is None else now
        offset_ms = min(MAX_RECORDING_OFFSET_MS, max(0, round((ts - self._started_at) * 1000.0)))
        if self._frames and offset_ms < self._frames[-1].offset_ms:
            offset_ms = self._frames[-1].offset_ms
        frame = RecordingFrame(
            offset_ms=offset_ms,
            left_trigger=(
                TriggerConfigModel.from_effect(command.left_trigger)
                if command.left_trigger is not None
                else TriggerConfigModel()
            ),
            right_trigger=(
                TriggerConfigModel.from_effect(command.right_trigger)
                if command.right_trigger is not None
                else TriggerConfigModel()
            ),
            motor_left=command.motor_left,
            motor_right=command.motor_right,
            lightbar_rgb=command.lightbar_rgb,
            note=note,
        )
        self._frames.append(frame)
        return frame

    def stop(self) -> TriggerRecording:
        self._recording = False
        rec = TriggerRecording(name=self._name, frames=tuple(self._frames))
        self._last_completed = rec
        return rec

    def load(self, recording: TriggerRecording) -> TriggerRecording:
        for frame in recording.frames:
            frame.to_output_command()
        self._last_completed = recording
        return recording
