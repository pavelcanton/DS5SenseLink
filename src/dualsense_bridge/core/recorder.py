"""Trigger Lab & Haptics session recorder and replayer (Layer 3)."""

from __future__ import annotations

import asyncio
import math
import threading
import time
import uuid
from collections.abc import Awaitable, Callable

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from dualsense_bridge.core._runtime._fs_guard import loads_strict_json
from dualsense_bridge.core.profiles import TriggerConfigModel, _is_disallowed_profile_char
from dualsense_bridge.protocol.reports import OutputCommand

MAX_RECORDING_FRAMES: int = 5000
MAX_RECORDING_OFFSET_MS: int = 600_000  # 10 minutes max per recording timeline
MAX_REPLAY_CUMULATIVE_SLEEP_S: float = 600.0  # 10 minutes hard wall-clock sleep cap
MAX_RECORDING_JSON_BYTES: int = 2 * 1024 * 1024  # 2 MiB serialized JSON cap
_MAX_RECORDING_JSON_DEPTH: int = 16


def _require_strict_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    return value


def _validate_recorder_now(now: object) -> float:
    if now is None:
        return time.monotonic()
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be numeric or None, got {type(now).__name__}")
    try:
        val = float(now)
    except OverflowError as exc:
        raise ValueError("now exceeds float range") from exc
    if not math.isfinite(val):
        raise ValueError(f"now must be finite, got {now!r}")
    return val


def validate_replay_speed(speed: object) -> float:
    """Validate replay speed: rejects bool/non-numeric, clamps non-finite to 1.0."""
    if isinstance(speed, bool) or not isinstance(speed, (int, float)):
        raise ValueError(f"speed must be numeric (not {type(speed).__name__})")
    try:
        val = float(speed)
    except OverflowError:
        val = 1.0
    safe_speed = val if math.isfinite(val) else 1.0
    return max(0.1, min(10.0, safe_speed))


class RecordingFrame(BaseModel):
    """Single immutable timestamped frame captured in Trigger Lab."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    offset_ms: int = Field(ge=0, le=MAX_RECORDING_OFFSET_MS)
    left_trigger: TriggerConfigModel = Field(default_factory=TriggerConfigModel)
    right_trigger: TriggerConfigModel = Field(default_factory=TriggerConfigModel)
    motor_left: int = Field(default=0, ge=0, le=255)
    motor_right: int = Field(default=0, ge=0, le=255)
    lightbar_rgb: tuple[int, int, int] | None = None
    note: str = Field(default="", max_length=256)

    @field_validator("offset_ms", "motor_left", "motor_right", mode="before")
    @classmethod
    def _validate_int_fields(cls, value: object) -> int:
        return _require_strict_int("Recording frame field", value)

    @field_validator("lightbar_rgb", mode="before")
    @classmethod
    def _validate_rgb(cls, value: object) -> tuple[int, int, int] | None:
        if value is None:
            return None
        if not isinstance(value, (list, tuple)) or len(value) != 3:
            raise ValueError("RGB must be a 3-element tuple/list of ints in [0, 255]")
        c0 = _require_strict_int("lightbar_rgb[0]", value[0])
        c1 = _require_strict_int("lightbar_rgb[1]", value[1])
        c2 = _require_strict_int("lightbar_rgb[2]", value[2])
        if any(not 0 <= c <= 255 for c in (c0, c1, c2)):
            raise ValueError("RGB channels must be in [0, 255]")
        return (c0, c1, c2)

    @field_validator("note")
    @classmethod
    def _validate_note(cls, value: str) -> str:
        if any(_is_disallowed_profile_char(ch) for ch in value):
            raise ValueError("note must not contain control, BiDi, or surrogate characters")
        return value

    @model_validator(mode="after")
    def _validate_triggers_firewall(self) -> RecordingFrame:
        self.left_trigger.to_effect()
        self.right_trigger.to_effect()
        return self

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

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    frames: tuple[RecordingFrame, ...] = Field(default=(), max_length=MAX_RECORDING_FRAMES)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not value.strip() or any(_is_disallowed_profile_char(ch) for ch in value):
            raise ValueError("name must be non-empty without control, BiDi, or surrogate chars")
        return value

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
        if not isinstance(raw_json, str):
            raise ValueError(f"Recording JSON must be a str, got {type(raw_json).__name__}")
        if (
            len(raw_json) > MAX_RECORDING_JSON_BYTES
            or len(raw_json.encode("utf-8")) > MAX_RECORDING_JSON_BYTES
        ):
            raise ValueError(
                f"Recording JSON exceeds {MAX_RECORDING_JSON_BYTES}-byte safety cap"
            )
        data = loads_strict_json(raw_json, max_depth=_MAX_RECORDING_JSON_DEPTH)
        recording = cls.model_validate(data)
        for frame in recording.frames:
            frame.to_output_command()
        return recording


class SessionRecorder:
    """Thread-safe capturer of Trigger Lab output sequences into immutable TriggerRecordings."""

    def __init__(self, max_frames: int = 2000) -> None:
        if isinstance(max_frames, bool) or not isinstance(max_frames, int) or max_frames < 1:
            raise ValueError(f"max_frames must be an int >= 1, got {max_frames!r}")
        self._lock = threading.Lock()
        self._max_frames = min(MAX_RECORDING_FRAMES, max_frames)
        self._recording = False
        self._name = "untitled"
        self._started_at: float = 0.0
        self._frames: list[RecordingFrame] = []
        self._last_completed: TriggerRecording | None = None

    @property
    def is_recording(self) -> bool:
        with self._lock:
            return self._recording

    @property
    def frame_count(self) -> int:
        with self._lock:
            return len(self._frames)

    @property
    def last_recording(self) -> TriggerRecording | None:
        with self._lock:
            return self._last_completed

    def start(self, name: str = "session", *, now: float | None = None) -> str:
        if not isinstance(name, str):
            raise ValueError(f"Recording name must be a str, got {type(name).__name__}")
        if any(_is_disallowed_profile_char(ch) for ch in name):
            raise ValueError("Recording name must not contain control, BiDi, or surrogate chars")
        ts = _validate_recorder_now(now)
        cleaned = name.strip()[:64] or "session"
        with self._lock:
            self._name = cleaned
            self._started_at = ts
            self._frames = []
            self._recording = True
        return cleaned

    def capture(
        self, command: OutputCommand, *, note: str = "", now: float | None = None
    ) -> RecordingFrame | None:
        ts = _validate_recorder_now(now)
        safe_note = (
            "".join(ch for ch in note if not _is_disallowed_profile_char(ch))[:256]
            if isinstance(note, str)
            else ""
        )
        with self._lock:
            if not self._recording or len(self._frames) >= self._max_frames:
                return None
            delta_ms = (ts - self._started_at) * 1000.0
            if not math.isfinite(delta_ms):
                offset_ms = MAX_RECORDING_OFFSET_MS if delta_ms > 0 else 0
            else:
                offset_ms = min(MAX_RECORDING_OFFSET_MS, max(0, round(delta_ms)))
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
                note=safe_note,
            )
            self._frames.append(frame)
            return frame

    def stop(self) -> TriggerRecording:
        with self._lock:
            if not self._recording:
                return TriggerRecording(name=self._name, frames=())
            self._recording = False
            frames = tuple(self._frames)
            self._frames = []
            rec = TriggerRecording(name=self._name, frames=frames)
            self._last_completed = rec
            return rec

    def load(self, recording: TriggerRecording) -> TriggerRecording:
        if not isinstance(recording, TriggerRecording):
            raise ValueError(f"Expected TriggerRecording, got {type(recording).__name__}")
        for frame in recording.frames:
            frame.to_output_command()
        with self._lock:
            self._last_completed = recording
            return recording


async def replay_recording_frames(
    recording: TriggerRecording,
    *,
    speed: float,
    is_yielding: Callable[[], bool],
    apply_frame: Callable[[OutputCommand, str], Awaitable[None]],
    cleanup: Callable[[str], Awaitable[None]],
) -> int:
    """Replay recording frames sequentially with BaseException-safe cleanup."""
    clamped_speed = validate_replay_speed(speed)
    total_sleep_s = recording.duration_ms / 1000.0 / clamped_speed
    if total_sleep_s > MAX_REPLAY_CUMULATIVE_SLEEP_S:
        raise ValueError(
            f"Replay duration ({total_sleep_s:.1f}s) exceeds cap "
            f"({MAX_REPLAY_CUMULATIVE_SLEEP_S:.0f}s); increase replay speed"
        )
    if is_yielding():
        return 0
    label = f"replay:{recording.name}:{uuid.uuid4().hex[:8]}"
    prev_ms = 0
    played = 0
    applied_any = False
    try:
        for frame in recording.frames:
            delta_s = max(0.0, (frame.offset_ms - prev_ms) / 1000.0) / clamped_speed
            if delta_s > 0:
                await asyncio.sleep(delta_s)
            if is_yielding():
                break
            prev_ms = frame.offset_ms
            applied_any = True
            await apply_frame(frame.to_output_command(), label)
            played += 1
        return played
    finally:
        if applied_any:
            await cleanup(label)


class RecordingReplayer:
    """Serialized, stop-cancellable replay coordinator for TriggerRecording playback."""

    def __init__(self) -> None:
        self._state_lock = threading.Lock()
        self._lock = asyncio.Lock()
        self._lock_loop: asyncio.AbstractEventLoop | None = None
        self._tasks: set[asyncio.Task[object]] = set()

    def _ensure_loop_lock(self, loop: asyncio.AbstractEventLoop) -> asyncio.Lock:
        with self._state_lock:
            prev = self._lock_loop
            if prev is None:
                self._lock_loop = loop
            elif prev is not loop and (prev.is_closed() or not self._lock.locked()):
                self._lock = asyncio.Lock()
                self._lock_loop = loop
            return self._lock

    async def cancel_all(self) -> None:
        """Cancel and await all active replay tasks (called on engine stop)."""
        loop = asyncio.get_running_loop()
        current = asyncio.current_task()
        while True:
            snapshot = list(self._tasks)
            tasks: list[asyncio.Task[object]] = []
            for task in snapshot:
                task_loop = task.get_loop()
                if task.done() or task_loop.is_closed() or task_loop is not loop:
                    self._tasks.discard(task)
                elif task is not current:
                    tasks.append(task)
            if not tasks:
                self._ensure_loop_lock(loop)
                return
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for task in tasks:
                if task.done():
                    self._tasks.discard(task)

    async def replay(
        self,
        recording: TriggerRecording | None,
        *,
        speed: float,
        is_yielding: Callable[[], bool],
        set_manual_layer: Callable[[OutputCommand, str], None],
        clear_manual_if_label: Callable[[str], bool],
        are_motors_active: Callable[[], bool],
        flush_async: Callable[[str], Awaitable[bytes]],
        flush_async_safe: Callable[[str], Awaitable[bytes]],
        flush_sync_safe: Callable[[str], bytes],
    ) -> int:
        """Replay recording frames into MANUAL_LAB with BaseException-safe motor cleanup."""
        validate_replay_speed(speed)
        if recording is None or not recording.frames:
            return 0
        lock = self._ensure_loop_lock(asyncio.get_running_loop())
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)

        async def _apply(cmd: OutputCommand, label: str) -> None:
            set_manual_layer(cmd, label)
            await flush_async(label)

        async def _cleanup(label: str) -> None:
            _ = are_motors_active
            if not clear_manual_if_label(label) or is_yielding():
                return
            try:
                await flush_async_safe(f"{label}:stop")
            except BaseException:
                flush_sync_safe(f"{label}:stop")
                raise

        try:
            async with lock:
                return await replay_recording_frames(
                    recording, speed=speed, is_yielding=is_yielding,
                    apply_frame=_apply, cleanup=_cleanup,
                )
        finally:
            if task is not None:
                self._tasks.discard(task)
