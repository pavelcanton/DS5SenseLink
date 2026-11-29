"""Yield-policy state machine & strict engine input validators (Layer 3)."""

from __future__ import annotations

import logging
import math
import threading
from collections.abc import Callable, Iterable, Mapping
from typing import Any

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


def validate_direct_hid_yield_games(games: object) -> frozenset[str]:
    """Validate iterable of game IDs, strictly rejecting bare str/bytes/mapping objects."""
    if isinstance(games, (str, bytes, bytearray, Mapping)) or not isinstance(games, Iterable):
        raise ValueError("direct_hid_yield_games must be a sequence of game ID strings")
    cleaned: set[str] = set()
    for item in games:
        if not isinstance(item, str):
            raise ValueError(
                f"direct_hid_yield_games items must be strings, got {type(item).__name__}"
            )
        stripped = item.strip()
        if stripped:
            cleaned.add(stripped)
    return frozenset(cleaned)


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
    ) -> None:
        self._policy_lock = threading.RLock()
        self._flush_lock = flush_lock
        self._profiles = profiles
        self._arbiter = arbiter
        self._on_enter_yield = on_enter_yield
        self._set_live_paused = set_live_paused
        self._is_live_running = is_live_running
        self._mute_usb_speaker = mute_usb_speaker
        self._auto_profile_enabled = True
        self._force_override_native = False
        self._simulated_connection_mode: ConnectionMode | None = None
        self._direct_hid_yield_games: frozenset[str] = frozenset()
        self._active_game: GameMetadata | None = None
        self._foreground_exe: str | None = None
        self._yield_active = False
        self._yield_reason = ""

    @property
    def lock(self) -> threading.RLock:
        return self._policy_lock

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
            if game is None or self._force_override_native:
                return False, ""
            if (
                game.passthrough_mode == "direct_hid_mod_yield"
                or game.game_id in self._direct_hid_yield_games
            ):
                return True, "direct_hid_mod_yield"
            if (
                game.passthrough_mode == "native_usb_yield" or game.native_dualsense_usb
            ) and connection_mode == "usb":
                return True, "native_usb_yield"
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
            if should_yield:
                self._arbiter.clear_layer("GAME_PROFILE")
                self._arbiter.clear_layer("TELEMETRY")
                self._on_enter_yield()
                return yield_changed, False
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

    def sync_foreground_game(
        self,
        exe: str | None,
        game: GameMetadata | None,
        *,
        connection_mode: ConnectionMode,
        now: float | None,
        defer_speaker_mute: bool = False,
    ) -> tuple[bool, bool]:
        """Update foreground game state and apply yield/profile changes if needed."""
        with self._policy_lock:
            if not self._auto_profile_enabled:
                return False, False
            self._foreground_exe = exe
            should_yield, reason = self.compute_yield_decision(
                game, connection_mode=connection_mode
            )
            unchanged = (
                game == self._active_game
                and should_yield == self._yield_active
                and reason == self._yield_reason
            )
            if unchanged:
                return False, False
            if game != self._active_game:
                self._arbiter.clear_layer("TELEMETRY")
            self._active_game = game
            return self.apply_yield_and_game_layer(
                game,
                connection_mode=connection_mode,
                now=now,
                defer_speaker_mute=defer_speaker_mute,
            )

    def update_connection_policy(
        self,
        transport: ControllerTransport,
        *,
        force_override_native: bool | None,
        simulated_connection_mode: ConnectionMode | None,
        direct_hid_yield_games: Iterable[str] | None,
    ) -> bool:
        """Validate and update policy flags; return True if simulated wire mode changed."""
        if force_override_native is not None:
            validate_bool("force_override_native", force_override_native)
        clean_games = (
            validate_direct_hid_yield_games(direct_hid_yield_games)
            if direct_hid_yield_games is not None
            else None
        )
        clean_mode = (
            validate_connection_mode(simulated_connection_mode)
            if simulated_connection_mode is not None
            else None
        )
        with self._policy_lock:
            if force_override_native is not None:
                self._force_override_native = force_override_native
            if clean_games is not None:
                self._direct_hid_yield_games = clean_games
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
    ) -> bool:
        """Atomically update connection policy and reapply active_game under _policy_lock."""
        with self._policy_lock:
            mode_changed = self.update_connection_policy(
                transport,
                force_override_native=force_override_native,
                simulated_connection_mode=simulated_connection_mode,
                direct_hid_yield_games=direct_hid_yield_games,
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
        cleaned = game_id.strip()
        if not cleaned:
            return
        with self._policy_lock:
            if flag:
                self._direct_hid_yield_games = self._direct_hid_yield_games | {cleaned}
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

    def set_auto_profile_enabled(self, enabled: bool) -> bool:
        """Enable or disable automatic foreground profile & yield handling."""
        flag = validate_bool("enabled", enabled)
        with self._policy_lock:
            self._auto_profile_enabled = flag
            if flag:
                return False
            self._arbiter.clear_layer("GAME_PROFILE")
            self._active_game = None
            if self._yield_active:
                with self._flush_lock:
                    self._yield_active = False
                    self._yield_reason = ""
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
                "force_override_native": self._force_override_native,
                "direct_hid_yield_games": self._direct_hid_yield_games,
            }
