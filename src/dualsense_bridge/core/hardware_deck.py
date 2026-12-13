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

from dualsense_bridge.audio import endpoint_volume as _ev
from dualsense_bridge.audio.endpoint_volume import AudioEndpointController, EndpointVolumeStatus
from dualsense_bridge.core._runtime._easy_preset import plan_p10_chords
from dualsense_bridge.core._runtime._pii import SERIAL_KV_RE, scrub_local_identity
from dualsense_bridge.doctor import scrub_pii_text
from dualsense_bridge.protocol import edge as _edge
from dualsense_bridge.protocol.constants import MuteLedMode
from dualsense_bridge.protocol.edge import EdgeTelemetryState
from dualsense_bridge.protocol.reports import InputState

logger = logging.getLogger(__name__)
DeckAction = Literal[
    "none", "toggle_mic_mute", "toggle_master_mute", "cycle_profile", "toggle_live_haptics"]
_ACTION_MAP: dict[str, DeckAction] = {
    "none": "none", "toggle_mic_mute": "toggle_mic_mute", "cycle_profile": "cycle_profile",
    "toggle_master_mute": "toggle_master_mute", "toggle_live_haptics": "toggle_live_haptics"}
VALID_DECK_ACTIONS: frozenset[str] = frozenset(_ACTION_MAP)
_DPAD_UP, _DPAD_DOWN, _EPS_S = frozenset({0, 1, 7}), frozenset({3, 4, 5}), 1e-9
_ERR_FB, _ANSI_RE = "Hardware deck error", re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff\ufeff]+")
_SEG, _OCT = r"(?:[^\s/\\]+(?:[ \t]+[^\s/\\]+){0,2}[\\/])", r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_QPATH_RE = re.compile(
    r"""(?i)(?P<q>["'])(?:file://|(?:\$\{?HOME\}?|~[^\s/\\'"]*)[\\/])[^\r\n"']+(?P=q)""")
_ERR_PATS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(rf"(?i)(?:file://[^\s\"'<>|,;)]+|(?<![a-z0-9_])(?:~[^\s/\\]*|\$\{{?HOME\}}?)[\\/]"
                rf"{_SEG}*[^\s\"'<>|,;)]+|(?<![a-z0-9])(?:hid|usb|bth|bthenum)[#\\][^\s\"'<>|,;)]+"
                r"|(?<![a-z0-9_])/dev/[^\s\"'<>|,;)]+)"), "<path>"),
    (re.compile(rf"(?<![0-9])(?<![0-9]\.)(?:{_OCT}\.){{3}}{_OCT}(?::\d{{1,5}})?"
                r"(?![0-9])(?!\.[0-9])"), "<ip>"),
    (re.compile(r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
                r"(?![A-Za-z0-9])"), "<email>"),
    (re.compile(r"(?<![0-9A-Fa-f])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|"
                r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|[0-9A-Fa-f]{12})(?![0-9A-Fa-f])"), "<mac>"))
def _scrub_err(val: object) -> str:
    raw = val if isinstance(val, str) else str(val)
    text = SERIAL_KV_RE.sub("<redacted>", _CTRL_RE.sub(" ", _ANSI_RE.sub(" ", raw)))
    text = SERIAL_KV_RE.sub("<redacted>", scrub_pii_text(_QPATH_RE.sub(r"\g<q><path>\g<q>", text)))
    for pat, repl in _ERR_PATS:
        text = pat.sub(repl, text)
    cleaned = " ".join(scrub_local_identity(text, "<redacted>").split())
    return cleaned[:180] if cleaned else _ERR_FB
def _req_int(name: str, val: object, low: int, high: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not low <= val <= high:
        raise ValueError(f"{name} must be an int in [{low}, {high}], got {val!r}")
    return val
def _req_float(name: str, val: object, *, low: float | None = None,
               high: float | None = None) -> float:
    out = _ev._validate_finite_float(name, val)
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
    if not math.isfinite((ts := _req_float("now", now)) + 0.001) or (ts + 0.001) <= ts:
        raise ValueError(f"now must be a finite timestamp with ms precision, got {now!r}")
    return ts
@dataclass(frozen=True, slots=True)
class HardwareDeckConfig:
    enabled: bool = False
    mute_short_action: DeckAction = "toggle_mic_mute"
    mute_long_action: DeckAction = "toggle_master_mute"
    mute_long_press_ms: int = 750
    sync_mute_led: bool = True
    edge_fn_volume_enabled: bool = True
    edge_fn_vol_step: float = 0.05
    edge_paddle_left_action: DeckAction = "none"
    edge_paddle_right_action: DeckAction = "none"
    chords_enabled: bool = False
    def __post_init__(self) -> None:
        for k in ("enabled", "sync_mute_led", "edge_fn_volume_enabled", "chords_enabled"):
            _ev._validate_bool(k, getattr(self, k))
        for k in ("mute_short_action", "mute_long_action",
                  "edge_paddle_left_action", "edge_paddle_right_action"):
            _req_action(k, getattr(self, k))
        _req_int("mute_long_press_ms", self.mute_long_press_ms, 300, 3000)
        v = _req_float("edge_fn_vol_step", self.edge_fn_vol_step, low=0.01, high=0.25)
        object.__setattr__(self, "edge_fn_vol_step", v)
    def to_dict(self) -> dict[str, Any]: return asdict(self)
    def with_patch(self, patch: Mapping[str, Any]) -> HardwareDeckConfig:
        if not isinstance(patch, Mapping):
            raise ValueError("patch must be a mapping")
        if bad := sorted(str(k) for k in patch if not isinstance(k, str) or k not in _CONFIG_KEYS):
            raise ValueError(f"Unknown hardware_deck config field(s): {', '.join(bad)}")
        return HardwareDeckConfig(**(self.to_dict() | dict(patch)))
_CONFIG_KEYS: frozenset[str] = frozenset(f.name for f in fields(HardwareDeckConfig))
@dataclass(frozen=True, slots=True)
class DeckTickResult:
    actions_fired: tuple[str, ...] = ()
    desired_mute_led: MuteLedMode | None = None
    edge: EdgeTelemetryState = field(default_factory=EdgeTelemetryState)
    master_volume: float | None = None
    master_muted: bool | None = None
    mic_muted: bool | None = None
    error: str | None = None
    def to_dict(self) -> dict[str, Any]:
        led = None if self.desired_mute_led is None else int(self.desired_mute_led)
        return {"actions_fired": list(self.actions_fired), "desired_mute_led": led,
                "edge": self.edge.to_dict(), "master_volume": self.master_volume,
                "master_muted": self.master_muted, "mic_muted": self.mic_muted, "error": self.error}
_Cb0 = Callable[[], Any] | None
_Cb1 = Callable[[int], Any] | None
_ExecSnap = tuple[AudioEndpointController, float, _Cb0, _Cb0, _Cb1, _Cb1, _Cb0]
_Plan = tuple[bool, list[tuple[str, float]], bool, int, int, int]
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
    chord_dpad: int = 8
    chord_touch: bool = False
    chord_opt_at: float | None = None
    chord_opt_fired: bool = False
    chord_rep_ts: float | None = None
    tick_ts: float | None = None
    sync_ts: float | None = None
    audio_gen: int = 0
    committed_gen: int = 0
    mut_gen: int = 0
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
    def __init__(self, audio_controller: AudioEndpointController,
                 config: HardwareDeckConfig | None = None, on_cycle_profile: _Cb0 = None,
                 on_toggle_live_haptics: _Cb0 = None, *, on_cycle_easy_mode: _Cb1 = None,
                 on_adjust_haptics: _Cb1 = None, on_request_bt_disconnect: _Cb0 = None,
                 audio_poll_interval_s: float = 0.25, paddle_debounce_s: float = 0.08,
                 fn_volume_repeat_s: float = 0.18) -> None:
        if not isinstance(audio_controller, AudioEndpointController):
            raise TypeError(f"audio_controller invalid: {type(audio_controller).__name__}")
        if config is not None and not isinstance(config, HardwareDeckConfig):
            raise TypeError(f"config invalid: {type(config).__name__}")
        cbs = (on_cycle_profile, on_toggle_live_haptics, on_cycle_easy_mode,
               on_adjust_haptics, on_request_bt_disconnect)
        if any(cb is not None and not callable(cb) for cb in cbs):
            raise TypeError("Deck callbacks must be callable or None")
        self._poll_s = _req_float("audio_poll_interval_s", audio_poll_interval_s, low=0.0)
        self._debounce_s = _req_float("paddle_debounce_s", paddle_debounce_s, low=0.0)
        self._fn_repeat_s = _req_float("fn_volume_repeat_s", fn_volume_repeat_s, low=0.0)
        self._audio, self._on_cycle, self._on_haptics = audio_controller, cbs[0], cbs[1]
        self._on_easy_mode, self._on_haptics_gain, self._on_bt_disc = cbs[2], cbs[3], cbs[4]
        self._lock, self._config, self._st, self._epoch = (
            threading.Lock(), config or HardwareDeckConfig(), _DeckState(), 0)
    def set_chord_callbacks(
        self, *, on_cycle_easy_mode: _Cb1 = None, on_adjust_haptics: _Cb1 = None,
        on_request_bt_disconnect: _Cb0 = None) -> None:
        cbs = (on_cycle_easy_mode, on_adjust_haptics, on_request_bt_disconnect)
        if any(cb is not None and not callable(cb) for cb in cbs):
            raise TypeError("Chord callbacks must be callable or None")
        with self._lock:
            self._on_easy_mode, self._on_haptics_gain, self._on_bt_disc = cbs
    def set_audio_controller(self, controller: AudioEndpointController) -> None:
        if not isinstance(controller, AudioEndpointController):
            raise TypeError(f"audio_controller invalid: {type(controller).__name__}")
        with self._lock:
            self._epoch, self._audio, st = self._epoch + 1, controller, self._st
            st.sync_ts = st.audio_status = st.master_volume = st.master_muted = st.mic_muted = None
            st.last_error, st.audio_gen, st.committed_gen, st.mut_gen = None, 0, 0, 0
    @property
    def config(self) -> HardwareDeckConfig:
        with self._lock:
            return self._config
    def reset(self) -> None:
        with self._lock:
            self._epoch, self._st = self._epoch + 1, _DeckState()
    def _clear_chords_locked(self) -> None:
        st = self._st
        st.chord_dpad, st.chord_touch, st.chord_opt_at = 8, False, None
        st.chord_opt_fired, st.chord_rep_ts = False, None
    def update_config(self, patch_or_config: HardwareDeckConfig | Mapping[str, Any]
                      ) -> HardwareDeckConfig:
        with self._lock:
            p = patch_or_config
            new_cfg = (p if isinstance(p, HardwareDeckConfig) else
                       self._config.with_patch(p) if isinstance(p, Mapping) else None)
            if new_cfg is None:
                raise ValueError(f"Invalid config update type: {type(p).__name__}")
            was_on, self._config = self._config.enabled, new_cfg
            if not new_cfg.enabled:
                self._st.mute_at, self._st.fn_vol_ts, self._st.mute_long_fired = None, None, False
            elif not was_on:
                self._st.sync_ts = None
            if not new_cfg.chords_enabled:
                self._clear_chords_locked()
            return new_cfg
    def _plan_mute_locked(self, cfg: HardwareDeckConfig, mute_down: bool, ts: float,
                          ops: list[tuple[str, float]]) -> None:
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
    def _plan_edge_locked(self, cfg: HardwareDeckConfig, state: InputState,
                          edge: EdgeTelemetryState, ts: float, ops: list[tuple[str, float]]
                          ) -> None:
        st = self._st
        if not edge.is_edge:
            st.prev_p_l = st.prev_p_r = False
            return
        if cfg.edge_fn_volume_enabled and (edge.fn_left or edge.fn_right):
            up, dn = state.dpad in _DPAD_UP, state.dpad in _DPAD_DOWN
            step = ("volume_up", cfg.edge_fn_vol_step) if up else (
                ("volume_down", -cfg.edge_fn_vol_step) if dn else None)
            if step and (st.fn_vol_ts is None or (ts - st.fn_vol_ts) >= self._fn_repeat_s - _EPS_S):
                st.fn_vol_ts = ts
                ops.append(step)
        for down, pk, tk, act in (
            (edge.paddle_left, "prev_p_l", "p_l_ts", cfg.edge_paddle_left_action),
            (edge.paddle_right, "prev_p_r", "p_r_ts", cfg.edge_paddle_right_action)):
            last_ts: float | None = getattr(st, tk)
            if down and not getattr(st, pk) and act != "none" and (
                last_ts is None or (ts - last_ts) >= self._debounce_s - _EPS_S):
                ops.append((act, 0.0))
                setattr(st, tk, ts)
            setattr(st, pk, down)
    def _dispatch_op(self, name: str, delta: float, acc: _TickExec, snap: _ExecSnap) -> None:
        audio, vol_step, on_cycle, on_hap, on_easy, on_gain, on_bt = snap
        if name in ("volume_up", "volume_down"):
            acc.obs_vol = audio.step_master_volume(delta)
            return
        if name == "toggle_mic_mute":
            acc.obs_mic = audio.toggle_mic_mute()
            return
        if name == "toggle_master_mute":
            acc.obs_m = audio.toggle_master_mute()
            return
        if name in ("chord_haptics_up", "chord_haptics_down"):
            if on_gain is not None:
                on_gain(int(delta))
            else:
                acc.obs_vol = audio.step_master_volume(vol_step if delta > 0 else -vol_step)
            return
        if name.endswith(("_mode_prev", "_mode_next")):
            if on_easy is not None:
                on_easy(-1 if name.endswith("prev") else 1)
            return
        if (cb := (on_cycle if name == "cycle_profile" else on_bt
                   if name == "chord_bt_disconnect" else on_hap)) is not None:
            cb()
    def _poll_status_unlocked(self, audio: AudioEndpointController
                              ) -> tuple[EndpointVolumeStatus | None, str | None]:
        try:
            st = audio.get_status()
            err = _scrub_err(st.last_error) if st.last_error else None
            return (replace(st, last_error=err) if st.last_error else st), None
        except Exception as exc:
            logger.warning("Hardware deck audio status sync failed: %s", msg := _scrub_err(exc))
            return None, msg
    def _exec_unlocked(self, ops: list[tuple[str, float]], sync: bool, s: _ExecSnap,
                       ep: int = 0, mgen: int = 0, gen: int = 0) -> tuple[_TickExec, int]:
        acc = _TickExec()
        for name, delta in ops:
            try:
                self._dispatch_op(name, delta, acc, s)
                acc.fired.append(name)
            except Exception as exc:
                logger.warning("Hardware deck action %s failed: %s", name, msg := _scrub_err(exc))
                acc.errors.append(msg)
        if mgen > 0 and (acc.obs_vol, acc.obs_m, acc.obs_mic) != (None, None, None):
            with self._lock:
                if ep == self._epoch and mgen == self._st.mut_gen:
                    self._st.audio_gen = gen = self._st.audio_gen + 1
        if sync:
            acc.synced, err = self._poll_status_unlocked(s[0])
            if err is not None:
                acc.errors.append(err)
        return acc, gen
    def _mute_led_locked(self) -> MuteLedMode | None:
        if not self._config.enabled or not self._config.sync_mute_led:
            return None
        return (MuteLedMode.ON if self._st.mic_muted
                else (MuteLedMode.PULSE if self._st.master_muted else MuteLedMode.OFF))
    def _apply_obs_locked(self, acc: _TickExec) -> None:
        st = self._st
        if (s := acc.synced) is not None:
            st.audio_status, st.master_volume, st.master_muted, st.mic_muted = (
                s, s.master_volume, s.master_muted, s.mic_muted)
            return
        st.master_volume = st.master_volume if acc.obs_vol is None else acc.obs_vol
        st.master_muted = st.master_muted if acc.obs_m is None else acc.obs_m
        st.mic_muted = st.mic_muted if acc.obs_mic is None else acc.obs_mic
        if st.audio_status is not None:
            err = acc.errors[-1] if acc.errors else st.audio_status.last_error
            st.audio_status = replace(st.audio_status, master_volume=st.master_volume or 0.0,
                master_muted=bool(st.master_muted), mic_muted=bool(st.mic_muted), last_error=err)
    def sync_audio_state(self, *, now: float | None = None) -> EndpointVolumeStatus | None:
        exp_ts = _validate_explicit_ts(now)
        with self._lock:
            ts = time.monotonic() if exp_ts is None else exp_ts
            epoch, audio, gen = self._epoch, self._audio, self._st.audio_gen + 1
            self._st.audio_gen = gen
        status, err = self._poll_status_unlocked(audio)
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
                st.audio_status, st.master_volume, st.master_muted, st.mic_muted = (
                    status, status.master_volume, status.master_muted, status.mic_muted)
        return status
    def _plan_tick_locked(self, state: InputState, edge: EdgeTelemetryState, mute_down: bool,
                          exp_ts: float | None) -> _Plan:
        st, cfg, self._st.edge = self._st, self._config, edge
        if not (cfg.enabled or cfg.chords_enabled):
            st.mute_at, st.fn_vol_ts, st.mute_long_fired = None, None, False
            st.prev_mute, st.prev_p_l, st.prev_p_r = mute_down, edge.paddle_left, edge.paddle_right
            self._clear_chords_locked()
            return False, [], False, self._epoch, 0, 0
        ts = time.monotonic() if exp_ts is None else exp_ts
        if st.tick_ts is not None and ts < st.tick_ts:
            for a in ("mute_at", "fn_vol_ts", "p_l_ts", "p_r_ts", "chord_opt_at", "chord_rep_ts"):
                if (val := getattr(st, a)) is not None and val > ts:
                    setattr(st, a, ts)
        st.tick_ts, ops = ts, list[tuple[str, float]]()
        if cfg.chords_enabled:
            plan_p10_chords(st, state, edge, mute_down, ts, self._fn_repeat_s, ops)
        if cfg.enabled:
            self._plan_mute_locked(cfg, mute_down, ts, ops)
            self._plan_edge_locked(cfg, state, edge, ts, ops)
        else:
            st.prev_mute, st.prev_p_l, st.prev_p_r = mute_down, edge.paddle_left, edge.paddle_right
            if not mute_down:
                st.mute_at, st.mute_long_fired = None, False
        audio_op = any(
            n in ("volume_up", "volume_down", "toggle_mic_mute", "toggle_master_mute")
            or (n in ("chord_haptics_up", "chord_haptics_down") and self._on_haptics_gain is None)
            for n, _ in ops)
        sync = audio_op or (cfg.enabled and (
            st.sync_ts is None or ts < st.sync_ts or (ts - st.sync_ts) >= self._poll_s - _EPS_S))
        gen, mut_gen = ((st.audio_gen + 1) if sync else 0), ((st.mut_gen + 1) if audio_op else 0)
        if sync:
            st.sync_ts, st.audio_gen = ts, gen
        if audio_op:
            st.mut_gen = mut_gen
        return True, ops, sync, self._epoch, gen, mut_gen
    def _commit_tick(self, edge: EdgeTelemetryState, acc: _TickExec, ep: int,
                     gen: int) -> DeckTickResult:
        with self._lock:
            st = self._st
            if ep == self._epoch:
                if fresh := (gen > 0 and gen >= st.committed_gen):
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
                st.master_muted, st.mic_muted, acc.errors[-1] if acc.errors else None)
    def process_input(self, state: InputState, *, pid: int,
                      raw_report: bytes | bytearray | memoryview | None = None,
                      now: float | None = None, yield_active: bool = False) -> DeckTickResult:
        if not isinstance(state, InputState):
            raise TypeError(f"state must be InputState, got {type(state).__name__}")
        exp_ts, mute_down = _validate_explicit_ts(now), _edge.is_mute_button_pressed(state)
        edge = _edge.decode_edge_telemetry(state, pid=pid, raw_report=raw_report)
        with self._lock:
            s = self._st
            if yield_active:
                s.edge, s.prev_mute, s.prev_p_l, s.prev_p_r = (
                    edge, mute_down, edge.paddle_left, edge.paddle_right)
                s.mute_at, s.mute_long_fired, s.fn_vol_ts = None, False, None
                self._clear_chords_locked()
                return DeckTickResult((), None, edge, s.master_volume, s.master_muted, s.mic_muted)
            ok, ops, sync, ep, gen, mgen = self._plan_tick_locked(state, edge, mute_down, exp_ts)
            if not ok:
                return DeckTickResult((), None, edge, s.master_volume, s.master_muted, s.mic_muted)
            snap: _ExecSnap = (self._audio, self._config.edge_fn_vol_step, self._on_cycle,
                self._on_haptics, self._on_easy_mode, self._on_haptics_gain, self._on_bt_disc)
        acc, eff_gen = self._exec_unlocked(ops, sync, snap, ep, mgen, gen)
        return self._commit_tick(edge, acc, ep, eff_gen)
    def get_status(self) -> dict[str, Any]:
        with self._lock:
            st, led = self._st, self._mute_led_locked()
            audio = st.audio_status.to_dict() if st.audio_status else {
                "backend": "unknown", "available": False, "render_available": False,
                "capture_available": False, "master_volume": st.master_volume or 0.0,
                "master_muted": bool(st.master_muted), "mic_muted": bool(st.mic_muted),
                "last_error": st.last_error}
            return {
                "config": self._config.to_dict(), "edge": st.edge.to_dict(), "audio": audio,
                "desired_mute_led": None if led is None else int(led),
                "master_volume": st.master_volume, "master_muted": st.master_muted,
                "mic_muted": st.mic_muted, "mute_button_held": st.mute_at is not None,
                "action_count": st.action_count, "last_actions": list(st.last_actions),
                "error_count": st.error_count, "last_error": st.last_error}
__all__ = ["VALID_DECK_ACTIONS", "DeckAction", "DeckTickResult",
           "HardwareControlDeck", "HardwareDeckConfig"]
