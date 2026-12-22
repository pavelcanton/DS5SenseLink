"""Yield-policy state machine & strict engine input validators (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from dualsense_bridge.core._runtime._easy_prefs import _MAX_ID_ITEMS, _sanitize_id
from dualsense_bridge.core._runtime._process_follow import is_win32_pid_alive
from dualsense_bridge.core.game_detector import GameMetadata
from dualsense_bridge.core.profiles import (
    _PRIORITY_ORDER,
    CommandArbiter,
    PrioritySource,
    ProfileStore,
)
from dualsense_bridge.protocol.triggers import TriggerSide
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport
from dualsense_bridge.transport.mock import MockDualSenseTransport

logger = logging.getLogger(__name__)

_MAX_POLL_HZ: float = 240.0


def validate_bool(name: str, value: object) -> bool:
    """Require a strict Python bool (rejects ints, strings, and other truthy values)."""
    if type(value) is not bool:
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def validate_now(now: object) -> float | None:
    """Validate optional monotonic timestamp as finite non-bool float."""
    if now is None:
        return None
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be numeric or None, got {type(now).__name__}")
    try:
        val = float(now)
    except OverflowError as exc:
        raise ValueError("now value exceeds float range") from exc
    if not math.isfinite(val):
        raise ValueError(f"now must be finite, got {now!r}")
    return val


def validate_ttl(ttl_seconds: object) -> float | None:
    """Validate optional arbitration TTL as finite non-bool float >= 0."""
    if ttl_seconds is None:
        return None
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
        raise ValueError(f"ttl_seconds must be numeric or None, got {type(ttl_seconds).__name__}")
    try:
        val = float(ttl_seconds)
    except OverflowError as exc:
        raise ValueError("ttl_seconds exceeds float range") from exc
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"ttl_seconds must be finite and >= 0, got {ttl_seconds!r}")
    return val


def validate_poll_hz(poll_hz: object) -> float:
    """Validate polling frequency as finite non-bool float in (0, 240]."""
    if isinstance(poll_hz, bool) or not isinstance(poll_hz, (int, float)):
        raise ValueError(f"poll_hz must be numeric, got {type(poll_hz).__name__}")
    try:
        val = float(poll_hz)
    except OverflowError as exc:
        raise ValueError("poll_hz exceeds float range") from exc
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_POLL_HZ:
        raise ValueError(f"poll_hz must be finite in (0, {_MAX_POLL_HZ}], got {poll_hz!r}")
    return val


def validate_trigger_side(side: object) -> TriggerSide:
    """Require trigger side to be strictly 'left' or 'right'."""
    if side == "left":
        return "left"
    if side == "right":
        return "right"
    raise ValueError(f"side must be 'left' or 'right', got {side!r}")


def validate_priority_source(source: object) -> PrioritySource:
    """Require source to be one of the defined PrioritySource layers."""
    if isinstance(source, str) and source in _PRIORITY_ORDER:
        for item in _PRIORITY_ORDER:
            if item == source:
                return item
    raise ValueError(f"Invalid priority source: {source!r}")


def validate_connection_mode(mode: object) -> ConnectionMode:
    """Require connection mode to be strictly 'usb', 'bluetooth', or 'mock'."""
    if mode == "usb":
        return "usb"
    if mode == "bluetooth":
        return "bluetooth"
    if mode == "mock":
        return "mock"
    raise ValueError(f"connection_mode must be 'usb', 'bluetooth', or 'mock', got {mode!r}")


def _validate_game_id_set(name: str, games: object) -> frozenset[str]:
    if isinstance(games, (str, bytes, bytearray, Mapping)) or not isinstance(games, Iterable):
        raise ValueError(f"{name} must be a sequence of game ID strings")
    cleaned: set[str] = set()
    for item in games:
        if not isinstance(item, str):
            raise ValueError(f"{name} items must be strings, got {type(item).__name__}")
        if item.strip():
            cleaned.add(_sanitize_id(item))
            if len(cleaned) > _MAX_ID_ITEMS:
                raise ValueError(f"{name} cannot exceed {_MAX_ID_ITEMS} entries")
    return frozenset(cleaned)


def validate_direct_hid_yield_games(games: object) -> frozenset[str]:
    """Validate iterable of game IDs, strictly rejecting bare str/bytes/mapping objects."""
    return _validate_game_id_set("direct_hid_yield_games", games)


def validate_force_profile_games(games: object) -> frozenset[str]:
    """Validate iterable of game IDs forced to keep bridge profiles active."""
    return _validate_game_id_set("force_profile_games", games)


def validate_focus_debounce_s(value: object) -> float:
    """Validate Alt-Tab focus debounce seconds as finite non-bool float in [0.0, 10.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"focus_debounce_s must be numeric, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError("focus_debounce_s exceeds float range") from exc
    if not math.isfinite(val) or val < 0.0 or val > 10.0:
        raise ValueError(f"focus_debounce_s must be finite in [0.0, 10.0], got {value!r}")
    return val


class YieldPolicyController:
    """Thread-safe controller for native-USB & Direct-HID mod yield policy and game profiles.

    Lock hierarchy invariant: `_policy_lock` -> `_flush_lock` -> leaf locks (never invert).
    """

    def __init__(
        self,
        *,
        flush_lock: threading.Lock,
        profiles: ProfileStore,
        arbiter: CommandArbiter,
        on_enter_yield: Callable[[], object],
        set_live_paused: Callable[[bool, str], object],
        is_live_running: Callable[[], bool],
        mute_usb_speaker: Callable[[], object],
        pid_alive_fn: Callable[[int], bool] | None = None,
        on_exit_yield: Callable[[float | None], object] | None = None,
        wire_io_lock: threading.Lock | None = None,
    ) -> None:
        self._policy_lock = threading.RLock()
        self._flush_lock = flush_lock
        self._wire_io_lock = wire_io_lock
        self._profiles = profiles
        self._arbiter = arbiter
        self._on_enter_yield = on_enter_yield
        self._on_exit_yield = on_exit_yield
        self._set_live_paused = set_live_paused
        self._is_live_running = is_live_running
        self._mute_usb_speaker = mute_usb_speaker
        self._pid_alive_fn: Callable[[int], bool] = pid_alive_fn or is_win32_pid_alive
        self._auto_profile_enabled = True
        self._force_override_native = False
        self._simulated_connection_mode: ConnectionMode | None = None
        self._direct_hid_yield_games: frozenset[str] = frozenset()
        self._force_profile_games: frozenset[str] = frozenset()
        self._sticky_on_alt_tab = True
        self._focus_debounce_s = 1.5
        self._active_game: GameMetadata | None = None
        self._active_game_pid: int | None = None
        self._revert_pending_since: float | None = None
        self._foreground_exe: str | None = None
        self._yield_active = False
        self._yield_reason = ""
        self._manual_pause = False
        self._game_change_listeners: list[Callable[[str | None, str | None], Any]] = []

    def add_active_game_listener(self, cb: Callable[[str | None, str | None], Any]) -> None:
        with self._policy_lock:
            if cb not in self._game_change_listeners:
                self._game_change_listeners.append(cb)

    @property
    def lock(self) -> threading.RLock:
        return self._policy_lock

    @property
    def manual_pause(self) -> bool:
        return self._manual_pause

    @property
    def auto_profile_enabled(self) -> bool:
        return self._auto_profile_enabled

    @property
    def active_game(self) -> GameMetadata | None:
        return self._active_game

    @property
    def yield_active(self) -> bool:
        return self._yield_active

    def is_yielding(self) -> bool:
        return self._yield_active

    @property
    def yield_reason(self) -> str:
        return self._yield_reason

    @property
    def direct_hid_yield_games(self) -> frozenset[str]:
        return self._direct_hid_yield_games

    @property
    def force_profile_games(self) -> frozenset[str]:
        return self._force_profile_games

    @property
    def force_override_native(self) -> bool:
        return self._force_override_native

    @property
    def sticky_on_alt_tab(self) -> bool:
        return self._sticky_on_alt_tab

    @property
    def focus_debounce_s(self) -> float:
        return self._focus_debounce_s

    def set_pid_alive_fn(self, fn: Callable[[int], bool]) -> None:
        """Replace PID liveness probe (used for deterministic testing)."""
        with self._policy_lock:
            self._pid_alive_fn = fn

    def force_set_yield_active(self, active: bool) -> None:
        """Internal test-shim setter preserving _policy_lock -> _flush_lock serialization."""
        with self._policy_lock, self._flush_lock:
            self._yield_active = active

    def effective_connection_mode(self, transport: ControllerTransport) -> ConnectionMode:
        """Return effective connection mode ('usb', 'bluetooth', or 'mock')."""
        mode = transport.device_info.connection_mode
        if mode != "mock":
            return mode
        return self._simulated_connection_mode or "mock"

    def compute_yield_decision(
        self, game: GameMetadata | None, *, connection_mode: ConnectionMode
    ) -> tuple[bool, str]:
        """Compute (should_yield, reason) for a foreground game and connection mode."""
        with self._policy_lock:
            if self._manual_pause:
                return True, "manual_pause"
            if game is None or self._force_override_native:
                return False, ""
            gid = game.game_id.strip().casefold()
            if gid in self._force_profile_games:
                return False, ""
            if (
                game.passthrough_mode == "direct_hid_mod_yield"
                or gid in self._direct_hid_yield_games
            ):
                return True, "direct_hid_mod_yield"
            if (
                game.passthrough_mode == "native_usb_yield" or game.native_dualsense_usb
            ) and connection_mode == "usb":
                return True, "native_usb_yield"
            if game.native_dualsense_bt and connection_mode == "bluetooth":
                return True, "native_bt_yield"
            return False, ""

    def _apply_game_profile_layer(self, game: GameMetadata | None, *, now: float | None) -> None:
        if game is None:
            self._arbiter.clear_layer("GAME_PROFILE")
            return
        try:
            profile = self._profiles.get(game.profile_id)
            self._arbiter.set_layer(
                "GAME_PROFILE",
                profile.to_output_command(),
                label=profile.id,
                explicit_led_brightness=(profile.led_brightness is not None),
                now=now,
            )
        except (KeyError, ValueError) as exc:
            logger.debug(
                "Clearing GAME_PROFILE for %s (%r): %s",
                game.game_id,
                game.profile_id,
                type(exc).__name__,
            )
            self._arbiter.clear_layer("GAME_PROFILE")

    def apply_yield_and_game_layer(
        self,
        game: GameMetadata | None,
        *,
        connection_mode: ConnectionMode,
        now: float | None,
        defer_speaker_mute: bool = False,
    ) -> tuple[bool, bool]:
        """Apply yield state & GAME_PROFILE atomically; return (changed, needs_deferred_mute)."""
        needs_deferred_mute = False
        with self._policy_lock:
            was_yielding = self._yield_active
            should_yield, reason = self.compute_yield_decision(
                game, connection_mode=connection_mode
            )
            yield_changed = should_yield != was_yielding or reason != self._yield_reason
            with self._flush_lock:
                self._yield_active = should_yield
                self._yield_reason = reason
            if yield_changed:
                if was_yielding and not should_yield and self._is_live_running():
                    if defer_speaker_mute:
                        needs_deferred_mute = True
                    else:
                        self._mute_usb_speaker()
                        self._set_live_paused(should_yield, reason)
                else:
                    self._set_live_paused(should_yield, reason)
            if should_yield:
                self._arbiter.clear_layer("GAME_PROFILE")
                self._arbiter.clear_layer("TELEMETRY")
                self._on_enter_yield()
                return yield_changed, False
            if was_yielding and self._on_exit_yield is not None:
                self._on_exit_yield(now)
            self._apply_game_profile_layer(game, now=now)
            return True, needs_deferred_mute

    def reapply_active_game(
        self, *, connection_mode: ConnectionMode, now: float | None,
        defer_speaker_mute: bool = False,
    ) -> tuple[bool, bool]:
        """Re-apply yield and GAME_PROFILE for current active_game atomically under _policy_lock."""
        with self._policy_lock:
            return self.apply_yield_and_game_layer(
                self._active_game,
                connection_mode=connection_mode,
                now=now,
                defer_speaker_mute=defer_speaker_mute,
            )

    def _resolve_sticky_game_locked(
        self, game: GameMetadata | None, fg_pid: int | None, *, now: float | None
    ) -> GameMetadata | None:
        if game is not None:
            self._revert_pending_since = None
            self._active_game_pid = fg_pid if (fg_pid is not None and fg_pid > 0) else None
            return game
        if self._active_game is None or self._active_game_pid is None:
            self._revert_pending_since = None
            self._active_game_pid = None
            return None
        if not bool(self._pid_alive_fn(self._active_game_pid)):
            self._revert_pending_since = None
            self._active_game_pid = None
            return None
        if self._sticky_on_alt_tab:
            self._revert_pending_since = None
            return self._active_game
        if self._focus_debounce_s <= 0.0:
            self._revert_pending_since = None
            self._active_game_pid = None
            return None
        ts = time.monotonic() if now is None else now
        if self._revert_pending_since is None:
            self._revert_pending_since = ts
            return self._active_game
        if (ts - self._revert_pending_since) < self._focus_debounce_s:
            return self._active_game
        self._revert_pending_since = None
        self._active_game_pid = None
        return None

    def sync_foreground_game(
        self,
        exe: str | None,
        game: GameMetadata | None,
        *,
        connection_mode: ConnectionMode,
        now: float | None,
        defer_speaker_mute: bool = False,
        fg_pid: int | None = None,
    ) -> tuple[bool, bool]:
        """Update foreground game state and apply yield/profile changes if needed."""
        clean_now = validate_now(now)
        transition: tuple[str | None, str | None] | None = None
        listeners: tuple[Callable[[str | None, str | None], Any], ...] = ()
        with self._policy_lock:
            if not self._auto_profile_enabled:
                return False, False
            self._foreground_exe = exe
            eff_game = self._resolve_sticky_game_locked(game, fg_pid, now=clean_now)
            should_yield, reason = self.compute_yield_decision(
                eff_game, connection_mode=connection_mode
            )
            unchanged = (
                eff_game == self._active_game
                and should_yield == self._yield_active
                and reason == self._yield_reason
            )
            if unchanged:
                return False, False
            if eff_game != self._active_game:
                prev_gid = self._active_game.game_id if self._active_game else None
                next_gid = eff_game.game_id if eff_game else None
                if prev_gid != next_gid and self._game_change_listeners:
                    transition, listeners = (prev_gid, next_gid), tuple(self._game_change_listeners)
                self._arbiter.clear_layer("TELEMETRY")
            self._active_game = eff_game
            result = self.apply_yield_and_game_layer(
                eff_game,
                connection_mode=connection_mode,
                now=clean_now,
                defer_speaker_mute=defer_speaker_mute,
            )
        if transition is not None:
            for cb in listeners:
                with contextlib.suppress(Exception):
                    cb(transition[0], transition[1])
        return result

    @staticmethod
    def _validate_policy_patch(
        *,
        force_override_native: bool | None,
        simulated_connection_mode: ConnectionMode | None,
        direct_hid_yield_games: Iterable[str] | None,
        force_profile_games: Iterable[str] | None,
        sticky_on_alt_tab: bool | None,
        focus_debounce_s: float | None,
    ) -> tuple[frozenset[str] | None, frozenset[str] | None, ConnectionMode | None, float | None]:
        if force_override_native is not None:
            validate_bool("force_override_native", force_override_native)
        if sticky_on_alt_tab is not None:
            validate_bool("sticky_on_alt_tab", sticky_on_alt_tab)
        clean_deb = (
            validate_focus_debounce_s(focus_debounce_s) if focus_debounce_s is not None else None
        )
        clean_games = (
            validate_direct_hid_yield_games(direct_hid_yield_games)
            if direct_hid_yield_games is not None else None
        )
        clean_force = (
            validate_force_profile_games(force_profile_games)
            if force_profile_games is not None else None
        )
        clean_mode = (
            validate_connection_mode(simulated_connection_mode)
            if simulated_connection_mode is not None else None
        )
        return clean_games, clean_force, clean_mode, clean_deb

    def update_connection_policy(
        self,
        transport: ControllerTransport,
        *,
        force_override_native: bool | None,
        simulated_connection_mode: ConnectionMode | None,
        direct_hid_yield_games: Iterable[str] | None,
        force_profile_games: Iterable[str] | None = None,
        sticky_on_alt_tab: bool | None = None,
        focus_debounce_s: float | None = None,
    ) -> bool:
        """Validate and update policy flags; return True if simulated wire mode changed."""
        clean_games, clean_force, clean_mode, clean_deb = self._validate_policy_patch(
            force_override_native=force_override_native,
            simulated_connection_mode=simulated_connection_mode,
            direct_hid_yield_games=direct_hid_yield_games,
            force_profile_games=force_profile_games,
            sticky_on_alt_tab=sticky_on_alt_tab,
            focus_debounce_s=focus_debounce_s,
        )
        with self._policy_lock:
            if force_override_native is not None:
                self._force_override_native = force_override_native
            if clean_games is not None:
                self._direct_hid_yield_games = clean_games
            if clean_force is not None:
                self._force_profile_games = clean_force
            if sticky_on_alt_tab is not None:
                self._sticky_on_alt_tab = sticky_on_alt_tab
                if sticky_on_alt_tab:
                    self._revert_pending_since = None
            if clean_deb is not None:
                self._focus_debounce_s = clean_deb
            mode_changed = False
            if clean_mode is not None and isinstance(transport, MockDualSenseTransport):
                self._simulated_connection_mode = clean_mode
                if clean_mode in ("usb", "bluetooth"):
                    transport.set_wire_mode(clean_mode)
                mode_changed = True
            return mode_changed

    def apply_connection_policy(
        self,
        transport: ControllerTransport,
        *,
        force_override_native: bool | None,
        simulated_connection_mode: ConnectionMode | None,
        direct_hid_yield_games: Iterable[str] | None,
        now: float | None,
        force_profile_games: Iterable[str] | None = None,
        sticky_on_alt_tab: bool | None = None,
        focus_debounce_s: float | None = None,
    ) -> bool:
        """Atomically update connection policy and reapply active_game under _policy_lock."""
        with self._policy_lock:
            mode_changed = self.update_connection_policy(
                transport,
                force_override_native=force_override_native,
                simulated_connection_mode=simulated_connection_mode,
                direct_hid_yield_games=direct_hid_yield_games,
                force_profile_games=force_profile_games,
                sticky_on_alt_tab=sticky_on_alt_tab,
                focus_debounce_s=focus_debounce_s,
            )
            self.apply_yield_and_game_layer(
                self._active_game,
                connection_mode=self.effective_connection_mode(transport),
                now=now,
            )
            return mode_changed

    def toggle_direct_hid_yield_game(self, game_id: str, enabled: bool) -> None:
        """Add or remove a single game ID in the immutable Direct-HID yield set."""
        if not isinstance(game_id, str):
            raise ValueError(f"game_id must be a string, got {type(game_id).__name__}")
        flag = validate_bool("enabled", enabled)
        if not game_id.strip():
            return
        cleaned = _sanitize_id(game_id)
        with self._policy_lock:
            if flag:
                nxt = self._direct_hid_yield_games | {cleaned}
                if len(nxt) > _MAX_ID_ITEMS:
                    raise ValueError(
                        f"direct_hid_yield_games cannot exceed {_MAX_ID_ITEMS} entries"
                    )
                self._direct_hid_yield_games = nxt
                self._force_profile_games = self._force_profile_games - {cleaned}
            else:
                self._direct_hid_yield_games = self._direct_hid_yield_games - {cleaned}

    def apply_toggle_direct_hid_yield_game(
        self, game_id: str, enabled: bool, *, transport: ControllerTransport
    ) -> None:
        """Atomically toggle Direct-HID yield game and reapply active_game under _policy_lock."""
        with self._policy_lock:
            self.toggle_direct_hid_yield_game(game_id, enabled)
            self.apply_yield_and_game_layer(
                self._active_game,
                connection_mode=self.effective_connection_mode(transport),
                now=None,
            )

    def toggle_force_profile_game(self, game_id: str, enabled: bool) -> None:
        """Add or remove a single game ID in the immutable force-profile set."""
        if not isinstance(game_id, str):
            raise ValueError(f"game_id must be a string, got {type(game_id).__name__}")
        flag = validate_bool("enabled", enabled)
        if not game_id.strip():
            return
        cleaned = _sanitize_id(game_id)
        with self._policy_lock:
            if flag:
                nxt = self._force_profile_games | {cleaned}
                if len(nxt) > _MAX_ID_ITEMS:
                    raise ValueError(f"force_profile_games cannot exceed {_MAX_ID_ITEMS} entries")
                self._force_profile_games = nxt
                self._direct_hid_yield_games = self._direct_hid_yield_games - {cleaned}
            else:
                self._force_profile_games = self._force_profile_games - {cleaned}

    def apply_toggle_force_profile_game(
        self, game_id: str, enabled: bool, *, transport: ControllerTransport
    ) -> None:
        """Atomically toggle force-profile game and reapply active_game under _policy_lock."""
        with self._policy_lock:
            self.toggle_force_profile_game(game_id, enabled)
            self.apply_yield_and_game_layer(
                self._active_game,
                connection_mode=self.effective_connection_mode(transport),
                now=None,
            )

    def set_manual_pause(
        self,
        paused: bool,
        *,
        connection_mode: ConnectionMode,
        now: float | None = None,
        disarm_cb: Callable[[], object] | None = None,
    ) -> bool:
        """Toggle manual bridge pause (yields HID, disarms 0x05, pauses Live Haptics)."""
        flag = validate_bool("paused", paused)
        with self._policy_lock:
            changed = flag != self._manual_pause
            if flag and not self._manual_pause:
                io_ctx = (
                    self._wire_io_lock
                    if (disarm_cb is not None and self._wire_io_lock is not None)
                    else contextlib.nullcontext()
                )
                with io_ctx, self._flush_lock:
                    if disarm_cb is not None and not self._yield_active:
                        disarm_cb()
                    self._manual_pause = True
                    self._yield_active = True
                    self._yield_reason = "manual_pause"
                self._set_live_paused(True, "manual_pause")
                self._arbiter.clear_layer("GAME_PROFILE")
                self._arbiter.clear_layer("TELEMETRY")
                self._on_enter_yield()
                return True
            self._manual_pause = flag
            self.apply_yield_and_game_layer(
                self._active_game, connection_mode=connection_mode, now=now,
            )
            return changed

    def set_auto_profile_enabled(self, enabled: bool) -> bool:
        """Enable or disable automatic foreground profile & yield handling."""
        flag = validate_bool("enabled", enabled)
        with self._policy_lock:
            self._auto_profile_enabled = flag
            if flag:
                return False
            self._arbiter.clear_layer("GAME_PROFILE")
            self._active_game = None
            self._active_game_pid = None
            self._revert_pending_since = None
            if self._yield_active and not self._manual_pause:
                with self._flush_lock:
                    self._yield_active = False
                    self._yield_reason = ""
                if self._on_exit_yield is not None:
                    self._on_exit_yield(None)
                if self._is_live_running():
                    self._mute_usb_speaker()
                self._set_live_paused(False, "")
            return True

    def snapshot_meta(self, *, connection_mode: ConnectionMode) -> dict[str, Any]:
        """Return a coherent arbitration metadata snapshot dict under _policy_lock."""
        with self._policy_lock:
            return {
                "auto_profile_enabled": self._auto_profile_enabled,
                "foreground_exe": self._foreground_exe,
                "active_game": self._active_game,
                "connection_mode": connection_mode,
                "yield_active": self._yield_active,
                "yield_reason": self._yield_reason,
                "manual_pause": self._manual_pause,
                "force_override_native": self._force_override_native,
                "direct_hid_yield_games": self._direct_hid_yield_games,
                "force_profile_games": self._force_profile_games,
                "sticky_on_alt_tab": self._sticky_on_alt_tab,
                "focus_debounce_s": self._focus_debounce_s,
            }


_Fut = asyncio.Future[bytes]
_OptF = float | None


def _task_dead_or_foreign(task: asyncio.Task[Any] | None, loop: asyncio.AbstractEventLoop) -> bool:
    return (
        task is None or task.done()
        or (tlp := task.get_loop()).is_closed() or tlp is not loop
    )


async def _cancel_task_safely(task: asyncio.Task[Any] | None) -> None:
    if _task_dead_or_foreign(task, asyncio.get_running_loop()) or task is None:
        return
    cur = asyncio.current_task()
    base_canc = cur.cancelling() if cur is not None else 0
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        if not task.cancelled() or (cur is not None and cur.cancelling() > base_canc):
            raise


def _cancel_waiters(waiters: list[_Fut]) -> None:
    for fut in waiters:
        if not fut.get_loop().is_closed() and not fut.done():
            fut.cancel()


def _resolve_waiters(
    waiters: list[_Fut], *, raw: bytes | None = None, exc: Exception | None = None
) -> None:
    for fut in waiters:
        if fut.get_loop().is_closed() or fut.done():
            continue
        if exc is not None:
            fut.set_exception(exc)
        elif raw is not None:
            fut.set_result(raw)


class CoalescedAsyncFlusher:
    def __init__(self, flush_fn: Callable[..., bytes]) -> None:
        self._flush_fn, self._pending, self._waiters = flush_fn, None, list[_Fut]()
        self._task: asyncio.Task[None] | None = None

    _pending: tuple[_OptF, str, bool] | None

    def _harvest_task_exc(self, task: asyncio.Task[Any]) -> None:
        if task.done() and not task.cancelled():
            with contextlib.suppress(BaseException):
                _ = task.exception()

    def _on_task_done(self, task: asyncio.Task[None]) -> None:
        if self._task is task:
            self._task = None
        self._harvest_task_exc(task)

    def _reset_foreign_state(self, loop: asyncio.AbstractEventLoop) -> None:
        old_task, old_waiters = self._task, self._waiters
        self._task, self._pending, self._waiters = None, None, []
        if old_task is not None:
            self._harvest_task_exc(old_task)
        for fut in old_waiters:
            flp = fut.get_loop()
            if flp.is_closed() or fut.done():
                continue
            if flp is loop:
                fut.cancel()
            else:
                with contextlib.suppress(RuntimeError):
                    flp.call_soon_threadsafe(fut.cancel)

    def _enqueue(
        self, loop: asyncio.AbstractEventLoop, *, now: _OptF, note: str,
        record: bool, fut: _Fut | None,
    ) -> None:
        task = self._task
        if task is not None and (task.get_loop().is_closed() or task.get_loop() is not loop):
            self._reset_foreign_state(loop)
        elif task is not None and task.done():
            self._harvest_task_exc(task)
            self._task = None
        if self._pending is not None:
            prev_now, _, prev_rec = self._pending
            now, record = (now if now is not None else prev_now), (prev_rec and record)
        self._pending = (now, note, record)
        if fut is not None:
            self._waiters.append(fut)
        if self._task is None:
            new_task = loop.create_task(self._drain())
            new_task.add_done_callback(self._on_task_done)
            self._task = new_task

    async def flush(self, *, now: _OptF = None, note: str = "", record: bool = True) -> bytes:
        loop = asyncio.get_running_loop()
        fut: _Fut = loop.create_future()
        self._enqueue(loop, now=now, note=note, record=record, fut=fut)
        return await fut

    def schedule_background(self, *, note: str, record: bool = True) -> bool:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        self._enqueue(loop, now=None, note=note, record=record, fut=None)
        return True

    async def _invoke_flush(self, now: _OptF, note: str, record: bool) -> bytes:
        return (
            await asyncio.to_thread(self._flush_fn, now=now, note=note) if record
            else await asyncio.to_thread(self._flush_fn, now=now, note=note, record=False)
        )

    async def _drain(self) -> None:
        current, waiters = asyncio.current_task(), list[_Fut]()
        try:
            while self._pending is not None:
                next_now, next_note, next_record = self._pending
                waiters, self._pending, self._waiters = self._waiters, None, []
                try:
                    raw = await self._invoke_flush(next_now, next_note, next_record)
                except Exception as exc:
                    if not waiters:
                        logger.debug("Bg HID flush (%s) skipped: %s", next_note, type(exc).__name__)
                    _resolve_waiters(waiters, exc=exc)
                else:
                    _resolve_waiters(waiters, raw=raw)
                waiters = []
        except BaseException:
            self._pending, pending_waiters, self._waiters = None, self._waiters, []
            _cancel_waiters(waiters + pending_waiters)
            raise
        finally:
            if self._task is current:
                self._task = None

    async def cancel_all(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            self._pending, waiters, self._waiters = None, self._waiters, []
            _cancel_waiters(waiters)
            if (task := self._task) is None or _task_dead_or_foreign(task, loop):
                if task is not None:
                    self._harvest_task_exc(task)
                self._task = None
                if not self._waiters:
                    return
                continue
            hid_mod = sys.modules.get("dualsense_bridge.core._runtime._hid_async")
            cancel_fn = getattr(hid_mod, "cancel_task_safely", _cancel_task_safely)
            await cancel_fn(task)
            if self._task is task:
                self._task = None
