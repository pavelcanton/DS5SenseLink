"""Hardware Mute Button & DualSense Edge Control Deck coordinator (Layer 3)."""

from __future__ import annotations

import logging
import math
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from typing import Any, Literal

from dualsense_bridge.audio.endpoint_volume import (
    AudioEndpointController,
    EndpointVolumeStatus,
    _validate_bool,
    _validate_finite_float,
)
from dualsense_bridge.core._runtime._pii import scrub_local_identity
from dualsense_bridge.doctor._scrub import _scrub_pii_text
from dualsense_bridge.protocol.constants import MuteLedMode
from dualsense_bridge.protocol.edge import (
    EdgeTelemetryState,
    decode_edge_telemetry,
    is_mute_button_pressed,
)
from dualsense_bridge.protocol.reports import InputState

logger = logging.getLogger(__name__)
DeckAction = Literal[
    "none", "toggle_mic_mute", "toggle_master_mute", "cycle_profile", "toggle_live_haptics"
]
_ACTION_MAP: dict[str, DeckAction] = {
    "none": "none", "toggle_mic_mute": "toggle_mic_mute", "cycle_profile": "cycle_profile",
    "toggle_master_mute": "toggle_master_mute", "toggle_live_haptics": "toggle_live_haptics",
}
VALID_DECK_ACTIONS: frozenset[str] = frozenset(_ACTION_MAP)
_DPAD_UP, _DPAD_DOWN, _EPS_S = frozenset({0, 1, 7}), frozenset({3, 4, 5}), 1e-9
_ERR_FB, _ANSI_RE = "Hardware deck error", re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff\ufeff]+")
_SEG, _OCT = r"(?:[^\s/\\]+(?:[ \t]+[^\s/\\]+){0,2}[\\/])", r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_QPATH_RE = re.compile(
    r"""(?i)(?P<q>["'])(?:file://|(?:\$\{?HOME\}?|~[^\s/\\'"]*)[\\/])[^\r\n"']+(?P=q)""")
_SER_RE = re.compile(
    r"(?i)(?<![a-z0-9])(?:serial(?:[_ -]?(?:no|num|number))?|s/n|sn)\s*[:=#]\s*"
    r"['\"]?[^\s\"'<>|,;)]+['\"]?")
_ERR_PATS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(
        rf"(?i)(?:file://[^\s\"'<>|,;)]+|(?<![a-z0-9_])(?:~[^\s/\\]*|\$\{{?HOME\}}?)[\\/]"
        rf"{_SEG}*[^\s\"'<>|,;)]+|(?<![a-z0-9])(?:hid|usb|bth|bthenum)[#\\][^\s\"'<>|,;)]+"
        r"|(?<![a-z0-9_])/dev/[^\s\"'<>|,;)]+)"), "<path>"),
    (re.compile(
        rf"(?<![0-9])(?<![0-9]\.)(?:{_OCT}\.){{3}}{_OCT}(?::\d{{1,5}})?(?![0-9])(?!\.[0-9])"),
        "<ip>"),
    (re.compile(
        r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"),
        "<email>"),
    (re.compile(
        r"(?<![0-9A-Fa-f])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|"
        r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|[0-9A-Fa-f]{12})(?![0-9A-Fa-f])"), "<mac>"),
)
def _scrub_err(val: object) -> str:
    raw = val if isinstance(val, str) else str(val)
    text = _SER_RE.sub("<redacted>", _CTRL_RE.sub(" ", _ANSI_RE.sub(" ", raw)))
    text = _scrub_pii_text(_QPATH_RE.sub(r"\g<q><path>\g<q>", text))
    for pat, repl in _ERR_PATS:
        text = pat.sub(repl, text)
    cleaned = " ".join(scrub_local_identity(text, "<redacted>").split())
    return cleaned[:180] if cleaned else _ERR_FB
def _req_int(name: str, val: object, low: int, high: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not low <= val <= high:
        raise ValueError(f"{name} must be an int in [{low}, {high}], got {val!r}")
    return val
def _req_float(
    name: str, val: object, *, low: float | None = None, high: float | None = None
) -> float:
    out = _validate_finite_float(name, val)
    if (low is not None and out < low) or (high is not None and out > high):
        raise ValueError(f"{name} out of range, got {val!r}")
    return out
def _req_action(name: str, val: object) -> DeckAction:
    if not isinstance(val, str) or val not in _ACTION_MAP:
        raise ValueError(f"{name} must be one of {sorted(VALID_DECK_ACTIONS)}")
    return _ACTION_MAP[val]
def _validate_explicit_ts(now: float | None) -> float | None:
    if now is None:
        return None
    ts = _req_float("now", now)
    if not math.isfinite(ts + 0.001) or (ts + 0.001) <= ts:
        raise ValueError(f"now must be a finite timestamp with ms precision, got {now!r}")
    return ts


@dataclass(frozen=True, slots=True)
class HardwareDeckConfig:
    """Validated immutable configuration for the hardware mute & DualSense Edge deck."""
    enabled: bool = False
    mute_short_action: DeckAction = "toggle_mic_mute"
    mute_long_action: DeckAction = "toggle_master_mute"
    mute_long_press_ms: int = 750
    sync_mute_led: bool = True
    edge_fn_volume_enabled: bool = True
    edge_fn_vol_step: float = 0.05
    edge_paddle_left_action: DeckAction = "none"
    edge_paddle_right_action: DeckAction = "none"
    def __post_init__(self) -> None:
        for k in ("enabled", "sync_mute_led", "edge_fn_volume_enabled"):
            _validate_bool(k, getattr(self, k))
        for k in ("mute_short_action", "mute_long_action",
                  "edge_paddle_left_action", "edge_paddle_right_action"):
            _req_action(k, getattr(self, k))
        _req_int("mute_long_press_ms", self.mute_long_press_ms, 300, 3000)
        step = _req_float("edge_fn_vol_step", self.edge_fn_vol_step, low=0.01, high=0.25)
        object.__setattr__(self, "edge_fn_vol_step", step)
    def to_dict(self) -> dict[str, Any]:
        """Return a strict JSON-serializable dictionary representation."""
        return asdict(self)
    def with_patch(self, patch: Mapping[str, Any]) -> HardwareDeckConfig:
        """Return a validated copy updated with patch keys (strictly rejects unknown keys)."""
        if not isinstance(patch, Mapping):
            raise ValueError("patch must be a mapping")
        unknown = sorted(str(k) for k in patch if not isinstance(k, str) or k not in _CONFIG_KEYS)
        if unknown:
            raise ValueError(f"Unknown hardware_deck config field(s): {', '.join(unknown)}")
        return HardwareDeckConfig(**(self.to_dict() | dict(patch)))

_CONFIG_KEYS: frozenset[str] = frozenset(f.name for f in fields(HardwareDeckConfig))

@dataclass(frozen=True, slots=True)
class DeckTickResult:
    """Immutable per-tick result of hardware mute and Edge control deck evaluation."""
    actions_fired: tuple[str, ...] = ()
    desired_mute_led: MuteLedMode | None = None
    edge: EdgeTelemetryState = field(default_factory=EdgeTelemetryState)
    master_volume: float | None = None
    master_muted: bool | None = None
    mic_muted: bool | None = None
    error: str | None = None
    def to_dict(self) -> dict[str, Any]:
        """Return a strict JSON-serializable dictionary representation."""
        led = None if self.desired_mute_led is None else int(self.desired_mute_led)
        return {
            "actions_fired": list(self.actions_fired), "desired_mute_led": led,
            "edge": self.edge.to_dict(), "master_volume": self.master_volume,
            "master_muted": self.master_muted, "mic_muted": self.mic_muted, "error": self.error,
        }

@dataclass(slots=True)
class _TickExec:
    fired: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    obs_vol: float | None = None
    obs_m: bool | None = None
    obs_mic: bool | None = None
    synced: EndpointVolumeStatus | None = None

@dataclass(slots=True)
class _DeckState:
    prev_mute: bool = False
    mute_at: float | None = None
    mute_long_fired: bool = False
    prev_p_l: bool = False
    prev_p_r: bool = False
    p_l_ts: float | None = None
    p_r_ts: float | None = None
    fn_vol_ts: float | None = None
    tick_ts: float | None = None
    sync_ts: float | None = None
    audio_gen: int = 0
    committed_gen: int = 0
    edge: EdgeTelemetryState = field(default_factory=EdgeTelemetryState)
    audio_status: EndpointVolumeStatus | None = None
    master_volume: float | None = None
    master_muted: bool | None = None
    mic_muted: bool | None = None
    action_count: int = 0
    last_actions: tuple[str, ...] = ()
    error_count: int = 0
    last_error: str | None = None

class HardwareControlDeck:
    """Thread-safe mute-button and DualSense Edge deck without lock-held external I/O."""
    def __init__(
        self, audio_controller: AudioEndpointController, config: HardwareDeckConfig | None = None,
        on_cycle_profile: Callable[[], Any] | None = None,
        on_toggle_live_haptics: Callable[[], Any] | None = None, *,
        audio_poll_interval_s: float = 0.25, paddle_debounce_s: float = 0.08,
        fn_volume_repeat_s: float = 0.18,
    ) -> None:
        if not isinstance(audio_controller, AudioEndpointController):
            raise TypeError(f"audio_controller invalid: {type(audio_controller).__name__}")
        if config is not None and not isinstance(config, HardwareDeckConfig):
            raise TypeError(f"config invalid: {type(config).__name__}")
        cbs = (on_cycle_profile, on_toggle_live_haptics)
        if any(cb is not None and not callable(cb) for cb in cbs):
            raise TypeError("Deck callbacks must be callable or None")
        self._poll_s = _req_float("audio_poll_interval_s", audio_poll_interval_s, low=0.0)
        self._debounce_s = _req_float("paddle_debounce_s", paddle_debounce_s, low=0.0)
        self._fn_repeat_s = _req_float("fn_volume_repeat_s", fn_volume_repeat_s, low=0.0)
        self._audio, self._on_cycle = audio_controller, on_cycle_profile
        self._on_haptics, self._lock = on_toggle_live_haptics, threading.Lock()
        self._config, self._st, self._epoch = config or HardwareDeckConfig(), _DeckState(), 0
    @property
    def config(self) -> HardwareDeckConfig:
        with self._lock:
            return self._config
    def reset(self) -> None:
        """Reset all runtime hold timers, debounce timestamps, and cached telemetry."""
        with self._lock:
            self._epoch, self._st = self._epoch + 1, _DeckState()
    def update_config(
        self, patch_or_config: HardwareDeckConfig | Mapping[str, Any]
    ) -> HardwareDeckConfig:
        """Validate and atomically update deck configuration."""
        with self._lock:
            if isinstance(patch_or_config, HardwareDeckConfig):
                new_cfg = patch_or_config
            elif isinstance(patch_or_config, Mapping):
                new_cfg = self._config.with_patch(patch_or_config)
            else:
                raise ValueError(f"Invalid config update type: {type(patch_or_config).__name__}")
            was_on, self._config = self._config.enabled, new_cfg
            if not new_cfg.enabled:
                self._st.mute_at, self._st.fn_vol_ts, self._st.mute_long_fired = None, None, False
            elif not was_on:
                self._st.sync_ts = None
            return new_cfg

    def _plan_mute_locked(
        self, cfg: HardwareDeckConfig, mute_down: bool, ts: float, ops: list[tuple[str, float]]
    ) -> None:
        st, long_s, was_down = self._st, cfg.mute_long_press_ms / 1000.0, self._st.prev_mute
        st.prev_mute = mute_down
        if mute_down and st.mute_at is None:
            if not was_down:
                st.mute_at, st.mute_long_fired = ts, False
        elif mute_down and st.mute_at is not None:
            if not st.mute_long_fired and (ts - st.mute_at) >= long_s - _EPS_S:
                st.mute_long_fired = True
                if cfg.mute_long_action != "none":
                    ops.append((cfg.mute_long_action, 0.0))
        elif st.mute_at is not None:
            held_s, was_long = ts - st.mute_at, st.mute_long_fired
            st.mute_at, st.mute_long_fired = None, False
            act = cfg.mute_long_action if held_s >= long_s - _EPS_S else cfg.mute_short_action
            if not was_long and act != "none":
                ops.append((act, 0.0))

    def _plan_edge_locked(
        self, cfg: HardwareDeckConfig, state: InputState, edge: EdgeTelemetryState, ts: float,
        ops: list[tuple[str, float]],
    ) -> None:
        st = self._st
        if not edge.is_edge:
            st.prev_p_l = st.prev_p_r = False
            return
        if cfg.edge_fn_volume_enabled and (edge.fn_left or edge.fn_right):
            step = (
                ("volume_up", cfg.edge_fn_vol_step) if state.dpad in _DPAD_UP
                else (("volume_down", -cfg.edge_fn_vol_step) if state.dpad in _DPAD_DOWN else None)
            )
            if step and (st.fn_vol_ts is None or (ts - st.fn_vol_ts) >= self._fn_repeat_s - _EPS_S):
                st.fn_vol_ts = ts
                ops.append(step)
        for down, pk, tk, act in (
            (edge.paddle_left, "prev_p_l", "p_l_ts", cfg.edge_paddle_left_action),
            (edge.paddle_right, "prev_p_r", "p_r_ts", cfg.edge_paddle_right_action),
        ):
            last_ts: float | None = getattr(st, tk)
            ready = last_ts is None or (ts - last_ts) >= self._debounce_s - _EPS_S
            if down and not getattr(st, pk) and act != "none" and ready:
                ops.append((act, 0.0))
                setattr(st, tk, ts)
            setattr(st, pk, down)

    def _dispatch_op(self, name: str, delta: float, acc: _TickExec) -> None:
        if delta != 0.0:
            acc.obs_vol = self._audio.step_master_volume(delta)
            return
        if name == "toggle_mic_mute":
            acc.obs_mic = self._audio.toggle_mic_mute()
        elif name == "toggle_master_mute":
            acc.obs_m = self._audio.toggle_master_mute()
        elif name == "cycle_profile" and self._on_cycle is not None:
            self._on_cycle()
        elif name == "toggle_live_haptics" and self._on_haptics is not None:
            self._on_haptics()

    def _poll_status_unlocked(self) -> tuple[EndpointVolumeStatus | None, str | None]:
        try:
            st = self._audio.get_status()
            if st.last_error is not None:
                st = replace(st, last_error=_scrub_err(st.last_error))
            return st, None
        except Exception as exc:
            msg = _scrub_err(exc)
            logger.warning("Hardware deck audio status sync failed: %s", msg)
            return None, msg

    def _exec_unlocked(self, ops: list[tuple[str, float]], sync: bool) -> _TickExec:
        acc = _TickExec()
        for name, delta in ops:
            try:
                self._dispatch_op(name, delta, acc)
                acc.fired.append(name)
            except Exception as exc:
                msg = _scrub_err(exc)
                logger.warning("Hardware deck action %s failed: %s", name, msg)
                acc.errors.append(msg)
        if sync:
            acc.synced, err = self._poll_status_unlocked()
            if err is not None:
                acc.errors.append(err)
        return acc

    def _mute_led_locked(self) -> MuteLedMode | None:
        if not self._config.enabled or not self._config.sync_mute_led:
            return None
        if self._st.mic_muted:
            return MuteLedMode.ON
        return MuteLedMode.PULSE if self._st.master_muted else MuteLedMode.OFF
    def _apply_status_locked(self, status: EndpointVolumeStatus) -> None:
        st = self._st
        st.audio_status, st.master_volume = status, status.master_volume
        st.master_muted, st.mic_muted = status.master_muted, status.mic_muted
    def _apply_obs_locked(self, acc: _TickExec) -> None:
        if acc.synced is not None:
            self._apply_status_locked(acc.synced)
            return
        st = self._st
        st.master_volume = st.master_volume if acc.obs_vol is None else acc.obs_vol
        st.master_muted = st.master_muted if acc.obs_m is None else acc.obs_m
        st.mic_muted = st.mic_muted if acc.obs_mic is None else acc.obs_mic
        if st.audio_status is not None:
            err = acc.errors[-1] if acc.errors else st.audio_status.last_error
            st.audio_status = replace(
                st.audio_status, master_volume=st.master_volume or 0.0,
                master_muted=bool(st.master_muted), mic_muted=bool(st.mic_muted), last_error=err,
            )
    def sync_audio_state(self, *, now: float | None = None) -> EndpointVolumeStatus | None:
        """Immediately poll audio endpoint status without holding the internal lock."""
        exp_ts = _validate_explicit_ts(now)
        with self._lock:
            ts, epoch = time.monotonic() if exp_ts is None else exp_ts, self._epoch
            self._st.audio_gen += 1
            gen = self._st.audio_gen
        status, err = self._poll_status_unlocked()
        with self._lock:
            if epoch != self._epoch:
                return status
            st, fresh = self._st, gen >= self._st.committed_gen
            if status is None:
                st.error_count += 1
                if fresh:
                    st.committed_gen, st.last_error = gen, err
                    if st.audio_status is not None:
                        st.audio_status = replace(st.audio_status, last_error=err)
            elif fresh:
                st.committed_gen, st.sync_ts, st.last_error = gen, ts, status.last_error
                self._apply_status_locked(status)
        return status
    def _plan_tick_locked(
        self, state: InputState, edge: EdgeTelemetryState, mute_down: bool, exp_ts: float | None
    ) -> tuple[bool, list[tuple[str, float]], bool, int, int]:
        st = self._st
        st.edge = edge
        if not self._config.enabled:
            st.mute_at, st.fn_vol_ts, st.mute_long_fired = None, None, False
            st.prev_mute, st.prev_p_l, st.prev_p_r = mute_down, edge.paddle_left, edge.paddle_right
            return False, [], False, self._epoch, 0
        ts = time.monotonic() if exp_ts is None else exp_ts
        if st.tick_ts is not None and ts < st.tick_ts:
            for attr in ("mute_at", "fn_vol_ts", "p_l_ts", "p_r_ts"):
                if (val := getattr(st, attr)) is not None and val > ts:
                    setattr(st, attr, ts)
        st.tick_ts = ts
        ops: list[tuple[str, float]] = []
        self._plan_mute_locked(self._config, mute_down, ts, ops)
        self._plan_edge_locked(self._config, state, edge, ts, ops)
        audio_op = any(d != 0.0 or n in ("toggle_mic_mute", "toggle_master_mute") for n, d in ops)
        due = st.sync_ts is None or ts < st.sync_ts or (ts - st.sync_ts) >= self._poll_s - _EPS_S
        sync = audio_op or due
        gen = (st.audio_gen + 1) if sync else 0
        if sync:
            st.sync_ts, st.audio_gen = ts, gen
        return True, ops, sync, self._epoch, gen
    def _commit_tick(
        self, edge: EdgeTelemetryState, acc: _TickExec, epoch: int, gen: int
    ) -> DeckTickResult:
        with self._lock:
            st = self._st
            if epoch == self._epoch:
                fresh = gen > 0 and gen >= st.committed_gen
                if fresh:
                    st.committed_gen = gen
                    self._apply_obs_locked(acc)
                if acc.fired:
                    st.action_count += len(acc.fired)
                    st.last_actions = tuple(acc.fired)
                if acc.errors:
                    st.error_count += len(acc.errors)
                    st.last_error = acc.errors[-1] if (gen == 0 or fresh) else st.last_error
                elif fresh and acc.synced is not None:
                    st.last_error = acc.synced.last_error
            return DeckTickResult(
                tuple(acc.fired), self._mute_led_locked(), edge, st.master_volume,
                st.master_muted, st.mic_muted, acc.errors[-1] if acc.errors else None,
            )
    def process_input(
        self, state: InputState, *, pid: int,
        raw_report: bytes | bytearray | memoryview | None = None, now: float | None = None,
    ) -> DeckTickResult:
        """Process one controller input frame and execute any triggered deck actions."""
        if not isinstance(state, InputState):
            raise TypeError(f"state must be InputState, got {type(state).__name__}")
        exp_ts = _validate_explicit_ts(now)
        edge = decode_edge_telemetry(state, pid=pid, raw_report=raw_report)
        mute_down = is_mute_button_pressed(state)
        with self._lock:
            enabled, ops, sync, epoch, gen = self._plan_tick_locked(state, edge, mute_down, exp_ts)
            if not enabled:
                s = self._st
                return DeckTickResult((), None, edge, s.master_volume, s.master_muted, s.mic_muted)
        return self._commit_tick(edge, self._exec_unlocked(ops, sync), epoch, gen)
    def get_status(self) -> dict[str, Any]:
        """Return a strict JSON-serializable snapshot of hardware deck state (zero PII)."""
        with self._lock:
            st, led = self._st, self._mute_led_locked()
            audio = st.audio_status.to_dict() if st.audio_status else {
                "backend": "unknown", "available": False, "render_available": False,
                "capture_available": False, "master_volume": st.master_volume or 0.0,
                "master_muted": bool(st.master_muted), "mic_muted": bool(st.mic_muted),
                "last_error": st.last_error,
            }
            return {
                "config": self._config.to_dict(), "edge": st.edge.to_dict(), "audio": audio,
                "desired_mute_led": None if led is None else int(led),
                "master_volume": st.master_volume, "master_muted": st.master_muted,
                "mic_muted": st.mic_muted, "mute_button_held": st.mute_at is not None,
                "action_count": st.action_count, "last_actions": list(st.last_actions),
                "error_count": st.error_count, "last_error": st.last_error,
            }
__all__ = [
    "VALID_DECK_ACTIONS", "DeckAction", "DeckTickResult",
    "HardwareControlDeck", "HardwareDeckConfig",
]
