"""Win11 Zero-Touch F7 Game-Follow per-process WASAPI auto-attach (Layer 3 runtime)."""

from __future__ import annotations

import contextlib
import ctypes
import math
import sys
import threading
import time
from collections.abc import Callable, Mapping
from ctypes import wintypes
from dataclasses import dataclass, replace
from typing import Any, Literal, Protocol

from dualsense_bridge.audio.live_stream import MockLoopbackCapture
from dualsense_bridge.audio.process_loopback import (
    MIN_PROCESS_LOOPBACK_BUILD,
    ProcessLoopbackUnsupportedError,
)
from dualsense_bridge.core.game_detector import ForegroundProcess, GameMetadata

AutoFollowMatchMode = Literal["catalog_games", "all_non_ignored"]
AutoFollowAction = Literal["noop", "attach", "fallback_system"]

_LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
_TH32CS_SNAPPROCESS: int = 0x00000002
_INVALID_HANDLE_VALUE: int | None = ctypes.c_void_p(-1).value
_MAX_SNAP_PROCS: int = 4096

IGNORED_NON_GAME_EXES: frozenset[str] = frozenset(
    {
        "applicationframehost.exe",
        "battle.net.exe",
        "beservice.exe",
        "brave.exe",
        "chrome.exe",
        "cmd.exe",
        "code.exe",
        "discord.exe",
        "dualsense-bridge.exe",
        "dwm.exe",
        "eadesktop.exe",
        "ealauncher.exe",
        "easyanticheat.exe",
        "easyanticheat_eos.exe",
        "epicgameslauncher.exe",
        "explorer.exe",
        "firefox.exe",
        "galaxyclient.exe",
        "goglauncher.exe",
        "lockapp.exe",
        "msedge.exe",
        "opera.exe",
        "playnite.desktopapp.exe",
        "playnite.fullscreenapp.exe",
        "powershell.exe",
        "pwsh.exe",
        "python.exe",
        "pythonw.exe",
        "searchhost.exe",
        "shellexperiencehost.exe",
        "start_protected_game.exe",
        "startmenuexperiencehost.exe",
        "steam.exe",
        "steamwebhelper.exe",
        "taskmgr.exe",
        "ubisoftconnect.exe",
        "upc.exe",
        "vgc.exe",
        "windowsterminal.exe",
    }
)


class _SnapProcEntry32W(ctypes.Structure):
    """Win32 PROCESSENTRY32W for zero-OpenProcess PPL-safe PID liveness verification."""

    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def _req_bool(name: str, val: object) -> bool:
    if type(val) is not bool:
        raise ValueError(f"{name} must be a bool, got {type(val).__name__}")
    return val


def _req_debounce(val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"focus_debounce_s must be numeric, got {type(val).__name__}")
    try:
        num = float(val)
    except OverflowError as exc:
        raise ValueError("focus_debounce_s numeric value exceeds float range") from exc
    if not math.isfinite(num) or not 0.0 <= num <= 10.0:
        raise ValueError(f"focus_debounce_s must be in [0.0, 10.0], got {val!r}")
    return num


def _req_now(now: float | None) -> float:
    if now is None:
        return time.monotonic()
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be a finite numeric timestamp, got {type(now).__name__}")
    try:
        ts = float(now)
    except OverflowError as exc:
        raise ValueError("now numeric value exceeds float range") from exc
    if not math.isfinite(ts):
        raise ValueError(f"now must be finite, got {now!r}")
    return ts


def _req_match_mode(val: object) -> AutoFollowMatchMode:
    if val == "catalog_games":
        return "catalog_games"
    if val == "all_non_ignored":
        return "all_non_ignored"
    raise ValueError(f"match_mode must be 'catalog_games' or 'all_non_ignored', got {val!r}")


@dataclass(frozen=True, slots=True)
class AutoFollowConfig:
    """Immutable configuration for Win11 F7 automatic game-follow loopback capture."""

    enabled: bool = False
    match_mode: AutoFollowMatchMode = "catalog_games"
    focus_debounce_s: float = 1.5
    sticky_on_alt_tab: bool = True
    fallback_to_system_on_exit: bool = True

    def __post_init__(self) -> None:
        _req_bool("enabled", self.enabled)
        _req_match_mode(self.match_mode)
        _req_debounce(self.focus_debounce_s)
        _req_bool("sticky_on_alt_tab", self.sticky_on_alt_tab)
        _req_bool("fallback_to_system_on_exit", self.fallback_to_system_on_exit)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "match_mode": self.match_mode,
            "focus_debounce_s": self.focus_debounce_s,
            "sticky_on_alt_tab": self.sticky_on_alt_tab,
            "fallback_to_system_on_exit": self.fallback_to_system_on_exit,
        }


@dataclass(frozen=True, slots=True)
class AutoFollowDecision:
    """Deterministic state transition emitted by ProcessLoopbackAutoFollower."""

    action: AutoFollowAction = "noop"
    target_pid: int | None = None
    target_exe: str = ""
    reason: str = ""


def is_win32_pid_alive(pid: int) -> bool:
    """Return True if numeric PID exists in Win32 Toolhelp32 snapshot (PPL-safe, no OpenProcess)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if sys.platform != "win32":
        return True
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        return True
    k32: Any = None
    snap: Any = None
    try:
        k32 = windll_cls("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_SnapProcEntry32W)]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_SnapProcEntry32W)]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = wintypes.BOOL
        snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if not snap or int(snap) in (-1, _INVALID_HANDLE_VALUE):
            return True
        entry = _SnapProcEntry32W()
        entry.dwSize = ctypes.sizeof(_SnapProcEntry32W)
        ok = bool(k32.Process32FirstW(snap, ctypes.byref(entry)))
        steps = 0
        while ok and steps < _MAX_SNAP_PROCS:
            if int(entry.th32ProcessID) == pid:
                return True
            steps += 1
            ok = bool(k32.Process32NextW(snap, ctypes.byref(entry)))
        return False
    except OSError:
        return True
    finally:
        valid_h = snap and int(snap) not in (-1, _INVALID_HANDLE_VALUE)
        if k32 is not None and valid_h:
            with contextlib.suppress(OSError):
                k32.CloseHandle(snap)


class ProcessLoopbackAutoFollower:
    """Deterministic Win11 F7 game-follow state machine with debounce, sticky & exit fallback."""

    def __init__(
        self,
        *,
        supported: bool,
        os_build: int = 0,
        config: AutoFollowConfig | None = None,
        pid_alive_fn: Callable[[int], bool] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._supported = bool(supported)
        self._os_build = int(os_build)
        cfg = config or AutoFollowConfig()
        if cfg.enabled and not self._supported:
            cfg = replace(cfg, enabled=False)
        self._config = cfg
        self._pid_alive_fn: Callable[[int], bool] = pid_alive_fn or is_win32_pid_alive
        self._manual_pin_pid: int | None = None
        self._attached_pid: int | None = None
        self._attached_exe: str = ""
        self._pending_pid: int | None = None
        self._pending_exe: str = ""
        self._pending_since: float | None = None
        self._last_reason: str = "idle"

    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._supported and self._config.enabled

    @property
    def config(self) -> AutoFollowConfig:
        with self._lock:
            return self._config

    def set_supported(self, supported: bool, os_build: int | None = None) -> None:
        with self._lock:
            self._supported = bool(supported)
            if os_build is not None:
                self._os_build = int(os_build)
            if not self._supported and self._config.enabled:
                self._config = replace(self._config, enabled=False)

    def _clear_pending_locked(self) -> None:
        self._pending_pid = None
        self._pending_exe = ""
        self._pending_since = None

    def set_enabled(self, enabled: bool) -> bool:
        """Enable or disable auto-follow; returns True if an auto-attached stream should reset."""
        flag = _req_bool("auto_follow", enabled)
        with self._lock:
            if flag and not self._supported:
                raise ProcessLoopbackUnsupportedError(
                    f"Auto-Follow requires Win11 build >= {MIN_PROCESS_LOOPBACK_BUILD} "
                    f"(current: {self._os_build})"
                )
            self._config = replace(self._config, enabled=flag)
            self._clear_pending_locked()
            if flag:
                self._last_reason = "enabled"
                return False
            should_reset = self._attached_pid is not None and self._manual_pin_pid is None
            self._attached_pid = None
            self._attached_exe = ""
            self._last_reason = "disabled"
            return should_reset

    def update_config(self, patch: Mapping[str, Any]) -> AutoFollowConfig:
        allowed = {
            "enabled",
            "match_mode",
            "focus_debounce_s",
            "sticky_on_alt_tab",
            "fallback_to_system_on_exit",
        }
        unknown = set(patch) - allowed
        if unknown:
            raise ValueError(f"Unknown AutoFollowConfig fields: {sorted(unknown)}")
        with self._lock:
            nxt = AutoFollowConfig(
                enabled=_req_bool("enabled", patch["enabled"])
                if "enabled" in patch else self._config.enabled,
                match_mode=_req_match_mode(patch["match_mode"])
                if "match_mode" in patch else self._config.match_mode,
                focus_debounce_s=_req_debounce(patch["focus_debounce_s"])
                if "focus_debounce_s" in patch else self._config.focus_debounce_s,
                sticky_on_alt_tab=_req_bool("sticky_on_alt_tab", patch["sticky_on_alt_tab"])
                if "sticky_on_alt_tab" in patch else self._config.sticky_on_alt_tab,
                fallback_to_system_on_exit=_req_bool(
                    "fallback_to_system_on_exit", patch["fallback_to_system_on_exit"]
                )
                if "fallback_to_system_on_exit" in patch
                else self._config.fallback_to_system_on_exit,
            )
            if nxt.enabled and not self._supported:
                raise ProcessLoopbackUnsupportedError(
                    f"Auto-Follow requires Win11 build >= {MIN_PROCESS_LOOPBACK_BUILD} "
                    f"(current: {self._os_build})"
                )
            self._config = nxt
            self._clear_pending_locked()
            if not nxt.enabled:
                self._attached_pid = None
                self._attached_exe = ""
                self._last_reason = "disabled"
            return self._config

    def on_manual_configure(self, target_pid: int | None) -> None:
        """Record manual PID pin (overrides auto-follow) or clear pin when target_pid is None."""
        with self._lock:
            self._manual_pin_pid = target_pid
            self._attached_pid = None
            self._attached_exe = ""
            self._clear_pending_locked()
            self._last_reason = "manual_pin" if target_pid is not None else "manual_cleared"

    def _is_candidate_eligible_locked(
        self, fg: ForegroundProcess | None, matched_game: GameMetadata | None
    ) -> tuple[int, str] | None:
        if fg is None or fg.pid <= 0:
            return None
        exe = fg.exe_name.strip().lower()
        if not exe or exe in IGNORED_NON_GAME_EXES:
            return None
        if self._config.match_mode == "catalog_games" and matched_game is None:
            return None
        return fg.pid, exe

    def _handle_ineligible_locked(self, *, commit: bool = True) -> AutoFollowDecision:
        self._clear_pending_locked()
        if self._attached_pid is not None and not self._config.sticky_on_alt_tab:
            if commit:
                self._attached_pid = None
                self._attached_exe = ""
                self._last_reason = "alt_tab_fallback"
            return AutoFollowDecision("fallback_system", None, "", "alt_tab_fallback")
        self._last_reason = "sticky" if self._attached_pid is not None else "ignored"
        return AutoFollowDecision("noop", reason=self._last_reason)

    def _check_exited_locked(self, *, commit: bool) -> AutoFollowDecision | None:
        if self._attached_pid is None or self._pid_alive_fn(self._attached_pid):
            return None
        self._clear_pending_locked()
        if self._config.fallback_to_system_on_exit:
            if commit:
                self._attached_pid, self._attached_exe = None, ""
                self._last_reason = "process_exited"
            return AutoFollowDecision("fallback_system", None, "", "process_exited")
        self._attached_pid, self._attached_exe = None, ""
        return None

    def commit_decision(self, dec: AutoFollowDecision) -> None:
        """Commit an attach or fallback_system decision after backend apply succeeds."""
        with self._lock:
            self._clear_pending_locked()
            if dec.action == "attach":
                self._attached_pid, self._attached_exe = dec.target_pid, dec.target_exe
                self._last_reason = dec.reason
            elif dec.action == "fallback_system":
                self._attached_pid, self._attached_exe = None, ""
                self._last_reason = dec.reason

    def rollback_pending(self, reason: str = "apply_failed") -> None:
        """Clear pending debounce state after a failed backend configure without mutating attach."""
        with self._lock:
            self._clear_pending_locked()
            self._last_reason = reason

    def evaluate(
        self,
        fg: ForegroundProcess | None,
        matched_game: GameMetadata | None,
        *,
        yield_active: bool = False,
        now: float | None = None,
        commit: bool = True,
    ) -> AutoFollowDecision:
        """Evaluate foreground process state and return a deterministic attach/fallback action."""
        ts = _req_now(now)
        with self._lock:
            if not self._supported:
                return AutoFollowDecision("noop", reason="unsupported_os")
            if not self._config.enabled:
                self._clear_pending_locked()
                return AutoFollowDecision("noop", reason="disabled")
            if self._manual_pin_pid is not None:
                self._clear_pending_locked()
                return AutoFollowDecision("noop", reason="manual_pin_override")
            if yield_active:
                self._clear_pending_locked()
                self._last_reason = "yield_active"
                return AutoFollowDecision("noop", reason="yield_active")
            if (exited := self._check_exited_locked(commit=commit)) is not None:
                return exited
            cand = self._is_candidate_eligible_locked(fg, matched_game)
            if cand is None:
                return self._handle_ineligible_locked(commit=commit)
            pid, exe = cand
            if (pid, exe) == (self._attached_pid, self._attached_exe):
                self._clear_pending_locked()
                return AutoFollowDecision("noop", reason="already_attached")
            if (pid, exe) != (self._pending_pid, self._pending_exe):
                self._pending_pid, self._pending_exe, self._pending_since = pid, exe, ts
            elapsed = ts - (self._pending_since if self._pending_since is not None else ts)
            if elapsed < self._config.focus_debounce_s:
                self._last_reason = "debouncing"
                return AutoFollowDecision("noop", reason="debouncing")
            if commit:
                self._attached_pid, self._attached_exe = pid, exe
                self._clear_pending_locked()
                self._last_reason = "auto_attached"
            return AutoFollowDecision(
                "attach", target_pid=pid, target_exe=exe, reason="auto_attached"
            )

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            active = bool(
                self._supported
                and self._config.enabled
                and self._attached_pid is not None
                and self._manual_pin_pid is None
            )
            return {
                "auto_follow": self._config.enabled,
                "auto_follow_active": active,
                "auto_follow_mode": self._config.match_mode,
                "auto_follow_manual_override": self._manual_pin_pid is not None,
                "auto_follow_attached_pid": self._attached_pid,
                "auto_follow_attached_exe": self._attached_exe,
                "auto_follow_reason": self._last_reason,
                "auto_follow_config": self._config.to_dict(),
            }


class _FollowEngineHost(Protocol):
    _detector: Any
    _policy: Any
    _profiles: Any
    _default_profile_id: str
    _fw3: Any
    _audio: Any
    _live_haptics: Any
    _haptics_baseline: Any

    @property
    def is_mock(self) -> bool: ...
    @property
    def effective_connection_mode(self) -> Any: ...


class _MockProcessLoopbackCapture(MockLoopbackCapture):
    def __init__(self, target_pid: int) -> None:
        super().__init__()
        self._proc_label = f"Mock Process Loopback (PID {target_pid})"

    @property
    def endpoint_name(self) -> str:
        return self._proc_label


def _apply_auto_follow_step(
    host: _FollowEngineHost,
    fg: ForegroundProcess | None,
    game: GameMetadata | None,
    *,
    now: float | None,
) -> None:
    af = host._fw3._auto_follow
    af.set_supported(host._fw3._process_loopback_supported, host._fw3._os_build)
    dec = af.evaluate(fg, game, yield_active=host._policy.yield_active, now=now, commit=False)
    if dec.action == "noop":
        return
    target_pid = dec.target_pid if dec.action == "attach" else None
    try:
        host._fw3.configure_process_loopback(
            target_pid, include_tree=True, is_mock=lambda: host.is_mock,
            apply_factory_cb=lambda f: host._audio.apply_capture_factory(host._live_haptics, f),
            _from_auto_follow=True, _exe_override=dec.target_exe,
        )
    except (ProcessLoopbackUnsupportedError, OSError, RuntimeError, ValueError):
        af.rollback_pending("apply_failed")
        return
    af.commit_decision(dec)


class _ProcessFollowEngineMixin:
    """Engine mixin connecting GameDetector foreground PID polling to F7 Auto-Follow."""

    def _poll_game_and_auto_follow(
        self: _FollowEngineHost,
        *,
        now: float | None,
        poll_game: bool,
        defer_speaker_mute: bool,
    ) -> tuple[bool, bool]:
        if not poll_game:
            return False, False
        need_profile = bool(self._policy.auto_profile_enabled)
        need_follow = bool(
            self._fw3._process_loopback_supported and self._fw3._auto_follow.enabled
        )
        if not need_profile and not need_follow:
            return False, False
        fg: ForegroundProcess | None = None
        detect_proc = getattr(self._detector, "detect_active_game_process", None)
        if callable(detect_proc):
            fg, game = detect_proc()
            exe: str | None = fg.exe_name if fg is not None else None
        else:
            exe, game = self._detector.detect_active_game()
        changed, needs_mute = False, False
        if need_profile:
            changed, needs_mute = self._policy.sync_foreground_game(
                exe, game, connection_mode=self.effective_connection_mode,
                now=now, defer_speaker_mute=defer_speaker_mute,
            )
            if changed:
                _sync_game_profile_haptics(self, game)
        if need_follow:
            _apply_auto_follow_step(self, fg, game, now=now)
        return changed, needs_mute

    def _sync_profile_haptics_dsp(self: _FollowEngineHost, profile: Any) -> None:
        override = getattr(profile, "haptics_dsp", None)
        if override is not None:
            if self._haptics_baseline is None:
                self._haptics_baseline = self._audio.haptics_config
            target = override.apply_to(self._haptics_baseline)
            updated = self._audio.update_haptics_config(target)
            self._live_haptics.update_config(updated)
        elif self._haptics_baseline is not None:
            restored = self._audio.update_haptics_config(self._haptics_baseline)
            self._haptics_baseline = None
            self._live_haptics.update_config(restored)

    def _restore_default_profile_haptics_dsp(self: _FollowEngineHost) -> None:
        with self._policy.lock, contextlib.suppress(KeyError, ValueError):
            prof = self._profiles.get(self._default_profile_id)
            _ProcessFollowEngineMixin._sync_profile_haptics_dsp(self, prof)


def _sync_game_profile_haptics(host: _FollowEngineHost, game: GameMetadata | None) -> None:
    prof_id = (
        game.profile_id
        if (game is not None and not host._policy.yield_active)
        else host._default_profile_id
    )
    with contextlib.suppress(KeyError, ValueError):
        prof = host._profiles.get(prof_id)
        _ProcessFollowEngineMixin._sync_profile_haptics_dsp(host, prof)


__all__ = [
    "IGNORED_NON_GAME_EXES",
    "AutoFollowAction",
    "AutoFollowConfig",
    "AutoFollowDecision",
    "AutoFollowMatchMode",
    "ProcessLoopbackAutoFollower",
    "_ProcessFollowEngineMixin",
    "is_win32_pid_alive",
]
