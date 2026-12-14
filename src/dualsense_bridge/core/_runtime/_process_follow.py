"""Win11 Zero-Touch F7 Game-Follow per-process WASAPI auto-attach (Layer 3 runtime)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import math
import pathlib
import sys
import threading
import time
from collections.abc import Callable, Collection, Mapping
from ctypes import wintypes
from dataclasses import dataclass, replace
from typing import Any, Literal, Protocol

from dualsense_bridge.audio.live_stream import CaptureSource, MockLoopbackCapture
from dualsense_bridge.audio.process_loopback import (
    MIN_PROCESS_LOOPBACK_BUILD,
    ProcessLoopbackUnsupportedError,
)
from dualsense_bridge.core.game_detector import ForegroundProcess, GameMetadata
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect

AutoFollowMatchMode = Literal["catalog_games", "all_non_ignored"]
AutoFollowAction = Literal["noop", "attach", "fallback_system"]

_LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
_TH32CS_SNAPPROCESS: int = 0x00000002
_INVALID_HANDLE_VALUE: int | None = ctypes.c_void_p(-1).value
_MAX_SNAP_PROCS: int = 4096

IGNORED_NON_GAME_EXES: frozenset[str] = frozenset({
    "applicationframehost.exe", "battle.net.exe", "beservice.exe", "brave.exe",
    "chrome.exe", "cmd.exe", "code.exe", "discord.exe",
    "ds5-senselink.exe", "ds5senselink.exe", "dualsense-bridge.exe", "dualsensebridge.exe",
    "dwm.exe", "eadesktop.exe", "ealauncher.exe", "easyanticheat.exe",
    "easyanticheat_eos.exe", "epicgameslauncher.exe", "explorer.exe", "firefox.exe",
    "galaxyclient.exe", "goglauncher.exe", "lockapp.exe", "msedge.exe",
    "opera.exe", "playnite.desktopapp.exe", "playnite.fullscreenapp.exe", "powershell.exe",
    "pwsh.exe", "python.exe", "pythonw.exe", "searchhost.exe",
    "shellexperiencehost.exe", "start_protected_game.exe", "startmenuexperiencehost.exe",
    "steam.exe", "steamwebhelper.exe", "taskmgr.exe", "ubisoftconnect.exe",
    "upc.exe", "vgc.exe", "windowsterminal.exe",
})


class _SnapProcEntry32W(ctypes.Structure):
    """Win32 PROCESSENTRY32W for pure Toolhelp32 PPL-safe PID liveness verification."""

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


_K32_CACHE_LOCK = threading.Lock()
_K32_CACHE: tuple[Any, Any] | None = None


def _get_cached_kernel32() -> Any | None:
    global _K32_CACHE
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        return None
    with _K32_CACHE_LOCK:
        if _K32_CACHE is not None and _K32_CACHE[0] is windll_cls:
            return _K32_CACHE[1]
    k32 = windll_cls("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_SnapProcEntry32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_SnapProcEntry32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    with _K32_CACHE_LOCK:
        _K32_CACHE = (windll_cls, k32)
    return k32


def is_win32_pid_alive(pid: int) -> bool:
    """Return True if numeric PID exists in Win32 Toolhelp32 snapshot (PPL-safe, handle-free)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if sys.platform != "win32":
        return True
    k32: Any = None
    snap: Any = None
    try:
        k32 = _get_cached_kernel32()
        if k32 is None:
            return True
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
        self._denied_pids: dict[int, float] = {}
        self._extra_ignored_fn: Callable[[], Collection[str]] | None = None
        self._on_pid_denied_cb: Callable[[int], None] | None = None
        self._state_gen: int = 0

    @property
    def state_gen(self) -> int:
        with self._lock:
            return self._state_gen

    def set_ignored_exes_provider(self, fn: Callable[[], Collection[str]] | None) -> None:
        with self._lock:
            self._extra_ignored_fn = fn

    def set_on_pid_denied_callback(self, fn: Callable[[int], None] | None) -> None:
        with self._lock:
            self._on_pid_denied_cb = fn

    def mark_pid_access_denied(self, pid: int | None, *, now: float | None = None) -> None:
        """Record a PPL/E_ACCESSDENIED PID so Auto-Follow never storms retries against it."""
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return
        ts = _req_now(now)
        with self._lock:
            self._state_gen += 1
            if len(self._denied_pids) >= 256:
                oldest = min(self._denied_pids, key=lambda k: self._denied_pids[k])
                del self._denied_pids[oldest]
            self._denied_pids[pid] = ts
            if self._attached_pid == pid:
                self._attached_pid = None
                self._attached_exe = ""
            if self._pending_pid == pid:
                self._clear_pending_locked()
            self._last_reason = "ppl_access_denied"
            cb = self._on_pid_denied_cb
        if cb is not None:
            with contextlib.suppress(Exception):
                cb(pid)

    def is_pid_denied(self, pid: int, *, now: float | None = None) -> bool:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return False
        ts = _req_now(now)
        with self._lock:
            recorded = self._denied_pids.get(pid)
            if recorded is None:
                return False
            if (ts - recorded) > 300.0:
                del self._denied_pids[pid]
                return False
            return True

    def sync_external_attach(self, pid: int | None, exe: str = "") -> None:
        """Sync attached PID state when coordinated externally (single F7 arbiter)."""
        with self._lock:
            self._state_gen += 1
            self._attached_pid = pid
            self._attached_exe = exe.strip().lower() if pid is not None else ""
            self._clear_pending_locked()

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
            self._state_gen += 1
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
            self._state_gen += 1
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
            self._state_gen += 1
            self._manual_pin_pid = target_pid
            self._attached_pid = None
            self._attached_exe = ""
            self._clear_pending_locked()
            self._last_reason = "manual_pin" if target_pid is not None else "manual_cleared"

    def clear_manual_pin_if_matches(self, target_pid: int) -> bool:
        """Atomically clear manual pin only if currently pinned to target_pid."""
        with self._lock:
            if self._manual_pin_pid != target_pid:
                return False
            self._state_gen += 1
            self._manual_pin_pid = None
            self._attached_pid, self._attached_exe = None, ""
            self._clear_pending_locked()
            self._last_reason = "manual_cleared"
            return True

    def _is_candidate_eligible_locked(
        self, fg: ForegroundProcess | None, matched_game: GameMetadata | None, *, now: float
    ) -> tuple[int, str] | None:
        if fg is None or fg.pid <= 0:
            return None
        denied_ts = self._denied_pids.get(fg.pid)
        if denied_ts is not None:
            if (now - denied_ts) <= 300.0:
                return None
            del self._denied_pids[fg.pid]
        exe = fg.exe_name.strip().lower()
        if not exe or exe in IGNORED_NON_GAME_EXES:
            return None
        if self._extra_ignored_fn is not None:
            with contextlib.suppress(Exception):
                if exe in {str(x).strip().lower() for x in self._extra_ignored_fn()}:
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

    def _decision_valid_locked(
        self, dec: AutoFollowDecision, expected_gen: int | None, ts: float | None
    ) -> bool:
        if expected_gen is not None and expected_gen != self._state_gen:
            return False
        if not self._supported or not self._config.enabled or self._manual_pin_pid is not None:
            return False
        if dec.action == "attach":
            if dec.target_pid is None:
                return False
            denied_ts = self._denied_pids.get(dec.target_pid)
            if denied_ts is not None:
                if ts is None or (ts - denied_ts) <= 300.0:
                    return False
                del self._denied_pids[dec.target_pid]
            return True
        return dec.action == "fallback_system"

    def can_commit_decision(
        self, dec: AutoFollowDecision, *, expected_gen: int | None = None, now: float | None = None
    ) -> bool:
        """Return True iff decision & generation are still valid for commit."""
        ts = _req_now(now) if now is not None else None
        with self._lock:
            ok = self._decision_valid_locked(dec, expected_gen, ts)
            if not ok:
                self._clear_pending_locked()
            return ok

    def commit_decision(
        self,
        dec: AutoFollowDecision,
        *,
        expected_gen: int | None = None,
        now: float | None = None,
    ) -> bool:
        """Commit an attach or fallback_system decision iff state/generation still valid."""
        ts = _req_now(now) if now is not None else None
        with self._lock:
            if not self._decision_valid_locked(dec, expected_gen, ts):
                self._clear_pending_locked()
                return False
            self._clear_pending_locked()
            if dec.action == "attach" and dec.target_pid is not None:
                self._attached_pid, self._attached_exe = dec.target_pid, dec.target_exe
            else:
                self._attached_pid, self._attached_exe = None, ""
            self._last_reason = dec.reason
            return True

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
            cand = self._is_candidate_eligible_locked(fg, matched_game, now=ts)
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
                "auto_follow_denied_pids": sorted(self._denied_pids),
                "auto_follow_config": self._config.to_dict(),
            }


class _FollowEngineHost(Protocol):
    _detector: Any
    _policy: Any
    _profiles: Any
    _arbiter: Any
    _default_profile_id: str
    _fw3: Any
    _audio: Any
    _live_haptics: Any
    _haptics_baseline: Any
    _transport: Any
    _latest_input: Any
    _last_sent_command: OutputCommand | None
    _motors_active: bool
    _explicit_mock: bool
    _flush_lock: threading.Lock
    _probe_in_flight: bool
    _last_discovery_monotonic: float

    @property
    def is_mock(self) -> bool: ...
    @property
    def effective_connection_mode(self) -> Any: ...
    def _flush_output_safe(self, *, now: float | None = None, note: str = "") -> bytes: ...
    def _record_yield_wiretap(self, *, now: float | None = None) -> None: ...
    def get_easy_prefs_store(self) -> Any: ...


class _MockProcessLoopbackCapture(MockLoopbackCapture):
    def __init__(self, target_pid: int) -> None:
        super().__init__()
        self._proc_label = f"Mock Process Loopback (PID {target_pid})"

    @property
    def endpoint_name(self) -> str:
        return self._proc_label


def require_int_range(name: str, val: object, lo: int, hi: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < lo:
        raise ValueError(f"{name} must be an int >= {lo}, got {val!r}")
    if hi is not None and val > hi:
        raise ValueError(f"{name} must be <= {hi}, got {val!r}")
    return val


def resolve_os_build(os_build: int | None, platform: str) -> int:
    if os_build is not None:
        return require_int_range("os_build", os_build, 0)
    if platform == "win32" and callable(getver := getattr(sys, "getwindowsversion", None)):
        return int(getver().build)
    return 0


class TrackedProcessCapture:
    """Wrapper tracking process loopback errors & PPL E_ACCESSDENIED fallback."""

    def __init__(
        self,
        inner: CaptureSource,
        gen: int,
        set_err: Callable[[int, str | None], None],
        scrub_fn: Callable[[BaseException], str],
        on_denied: Callable[[int], None] | None = None,
    ) -> None:
        self._inner = inner
        self._gen = gen
        self._set_err = set_err
        self._scrub = scrub_fn
        self._on_denied = on_denied

    @property
    def endpoint_name(self) -> str:
        return self._inner.endpoint_name

    def _call(self, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except Exception as exc:
            self._set_err(self._gen, self._scrub(exc))
            if self._on_denied is not None and is_access_denied_error(exc):
                self._on_denied(self._gen)
            raise

    def open(self) -> None:
        self._call(self._inner.open)
        self._set_err(self._gen, None)

    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        out: list[tuple[float, float]] = self._call(
            lambda: self._inner.read_stereo_frames(timeout_ms)
        )
        return out

    def close(self) -> None:
        self._inner.close()


def is_access_denied_error(exc: BaseException) -> bool:
    """Return True if an exception indicates Win32/COM E_ACCESSDENIED (0x80070005 / PPL)."""
    if isinstance(exc, PermissionError):
        return True
    winerr = getattr(exc, "winerror", None)
    if winerr in (5, -2147024891, 0x80070005):
        return True
    msg = str(exc).lower()
    return "0x80070005" in msg or "e_accessdenied" in msg or "access denied" in msg


def _sync_chains_f7_pid(host: Any, pid: int | None) -> None:
    chains = getattr(host, "_auto_chains", None)
    if chains is not None and hasattr(chains, "sync_f7_pid"):
        with contextlib.suppress(Exception):
            chains.sync_f7_pid(pid)


def _apply_auto_follow_step(
    host: _FollowEngineHost, fg: ForegroundProcess | None, game: GameMetadata | None,
    *, now: float | None,
) -> None:
    af = host._fw3._auto_follow
    af.set_supported(host._fw3._process_loopback_supported, host._fw3._os_build)
    gen = af.state_gen
    dec = af.evaluate(fg, game, yield_active=host._policy.yield_active, now=now, commit=False)
    if dec.action == "noop":
        return
    target_pid = dec.target_pid if dec.action == "attach" else None
    try:
        st, _ = host._fw3.configure_process_loopback(
            target_pid, include_tree=True, is_mock=lambda: host.is_mock,
            apply_factory_cb=lambda f: host._audio.apply_capture_factory(host._live_haptics, f),
            _from_auto_follow=True, _exe_override=dec.target_exe,
            _expected_af_gen=gen, _af_decision=dec, _af_now=now,
        )
    except (ProcessLoopbackUnsupportedError, OSError, RuntimeError, ValueError):
        af.rollback_pending("apply_failed")
        return
    if st.get("auto_follow_attached_pid") == target_pid and af.state_gen == gen:
        _sync_chains_f7_pid(host, target_pid)


def _probe_foreground_snapshot(
    detector: Any,
) -> tuple[ForegroundProcess | None, str | None, GameMetadata | None]:
    detect_proc = getattr(detector, "detect_active_game_process", None)
    if callable(detect_proc):
        fg, game = detect_proc()
        return fg, (fg.exe_name if fg is not None else None), game
    exe, game = detector.detect_active_game()
    return None, exe, game


def _apply_foreground_snapshot(
    host: _FollowEngineHost,
    fg: ForegroundProcess | None,
    exe: str | None,
    game: GameMetadata | None,
    *,
    need_profile: bool,
    need_follow: bool,
    now: float | None,
    defer_speaker_mute: bool,
) -> tuple[bool, bool]:
    changed, needs_mute = False, False
    if need_profile:
        fg_pid = fg.pid if (fg is not None and fg.pid > 0) else None
        changed, needs_mute = host._policy.sync_foreground_game(
            exe, game, connection_mode=host.effective_connection_mode,
            now=now, defer_speaker_mute=defer_speaker_mute, fg_pid=fg_pid,
        )
        if changed:
            _sync_game_profile_haptics(host, game)
    if need_follow:
        _apply_auto_follow_step(host, fg, game, now=now)
    return changed, needs_mute


def _disarm_host_for_manual_pause(host: _FollowEngineHost) -> None:
    tx = host._transport
    fw2 = getattr(host, "_fw2", None)
    if (
        getattr(tx, "is_connected", False)
        and not host._policy.yield_active
        and not getattr(host, "_suspended", False)
        and not bool(fw2 is not None and getattr(fw2, "dock_sleep_active", False))
    ):
        off = TriggerEffect(mode="off")
        cmd = OutputCommand(
            left_trigger=off, right_trigger=off,
            enable_rumble=bool(getattr(host, "_motors_active", False)),
        )
        with contextlib.suppress(OSError, RuntimeError):
            tx.send_output(cmd)
            if hasattr(host, "_motors_active"):
                host._motors_active = False
            if hasattr(host, "_last_sent_command"):
                host._last_sent_command = cmd


def finalize_pl_auto_follow_state(
    coord: Any, gen: int, pid: int | None, af: bool | None, from_af: bool,
    af_gen: int | None, af_dec: Any, af_now: float | None,
) -> None:
    if from_af and af_gen is not None and af_dec is not None:
        coord._auto_follow.commit_decision(af_dec, expected_gen=af_gen, now=af_now)
    if af is not None:
        coord._auto_follow.set_enabled(af)
    if not from_af:
        with coord._lock:
            still_target = coord._active_pgen == gen and coord._ppid == pid
        if still_target:
            coord._auto_follow.on_manual_configure(pid)


class _ProcessFollowEngineMixin:
    """Engine mixin connecting GameDetector foreground PID polling to F7 Auto-Follow."""

    def _need_game_poll(self: _FollowEngineHost) -> tuple[bool, bool]:
        need_profile = bool(self._policy.auto_profile_enabled)
        need_follow = bool(
            self._fw3._process_loopback_supported and self._fw3._auto_follow.enabled
        )
        return need_profile, need_follow

    def _poll_game_and_auto_follow(
        self: _FollowEngineHost,
        *,
        now: float | None,
        poll_game: bool,
        defer_speaker_mute: bool,
    ) -> tuple[bool, bool]:
        if not poll_game:
            return False, False
        need_profile, need_follow = _ProcessFollowEngineMixin._need_game_poll(self)
        if not need_profile and not need_follow:
            return False, False
        fg, exe, game = _probe_foreground_snapshot(self._detector)
        return _apply_foreground_snapshot(
            self, fg, exe, game, need_profile=need_profile, need_follow=need_follow,
            now=now, defer_speaker_mute=defer_speaker_mute,
        )

    async def _poll_game_step_async(
        self: _FollowEngineHost, *, now: float | None = None, defer_speaker_mute: bool = True
    ) -> tuple[bool, bool]:
        """Single-flight coalesced asyncio.to_thread foreground probe & F7 step (zero stall)."""
        need_profile, need_follow = _ProcessFollowEngineMixin._need_game_poll(self)
        if not need_profile and not need_follow:
            return False, False
        if getattr(self, "_probe_in_flight", False):
            return False, False
        self._probe_in_flight = True
        try:
            fg, exe, game = await asyncio.to_thread(_probe_foreground_snapshot, self._detector)
            changed, needs_mute = _apply_foreground_snapshot(
                self, fg, exe, game, need_profile=need_profile, need_follow=False,
                now=now, defer_speaker_mute=defer_speaker_mute,
            )
            if need_follow:
                await asyncio.to_thread(_apply_auto_follow_step, self, fg, game, now=now)
            return changed, needs_mute
        finally:
            self._probe_in_flight = False

    def set_manual_pause(
        self: _FollowEngineHost, paused: bool, *, now: float | None = None
    ) -> dict[str, Any]:
        """Toggle manual bridge pause (disarms 0x05, yields HID, pauses Live Haptics)."""
        self._policy.set_manual_pause(
            paused, connection_mode=self.effective_connection_mode, now=now,
            disarm_cb=lambda: _disarm_host_for_manual_pause(self),
        )
        _sync_game_profile_haptics(self, self._policy.active_game)
        if self._policy.yield_active:
            self._record_yield_wiretap(now=now)
        else:
            self._flush_output_safe(now=now, note="manual_resume")
        return {
            "manual_pause": self._policy.manual_pause,
            "yield_active": self._policy.yield_active,
            "yield_reason": self._policy.yield_reason,
        }

    def set_explicit_mock(self: _FollowEngineHost, enabled: bool) -> dict[str, Any]:
        """Toggle unified Demo-Mock mode cleanly when running on Mock transport."""
        flag = _req_bool("enabled", enabled)
        if not self.is_mock:
            raise RuntimeError("Mock mode toggle requires Mock transport (hardware connected)")
        self._explicit_mock = flag
        if callable(sync_slot := getattr(self, "_sync_fw3_primary_slot", None)):
            sync_slot(self._transport, self._latest_input)
        chains = getattr(self, "_auto_chains", None)
        if flag:
            if chains is not None and hasattr(chains, "stop_watchers"):
                chains.stop_watchers()
        else:
            self._last_discovery_monotonic = 0.0
            if chains is not None and hasattr(chains, "start_watchers"):
                chains.start_watchers()
        return {"is_mock": self.is_mock, "explicit_mock": self._explicit_mock}

    def get_easy_prefs_store(self: _FollowEngineHost) -> Any:
        """Return the canonical EasyPrefsStore bound to this engine (shared path & lock)."""
        from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore
        from dualsense_bridge.paths import default_profiles_dir

        chains = getattr(self, "_auto_chains", None)
        if chains is not None and hasattr(chains, "_prefs_store"):
            return chains._prefs_store()
        prof_store = getattr(self, "_profiles", None)
        pdir = getattr(prof_store, "_dir", None)
        if isinstance(pdir, pathlib.Path):
            with contextlib.suppress(OSError):
                if pdir.resolve() != default_profiles_dir().resolve():
                    return EasyPrefsStore(pdir.parent / "easy_prefs.json")
        return EasyPrefsStore()

    def _sync_profile_haptics_dsp(self: _FollowEngineHost, profile: Any) -> None:
        override = getattr(profile, "haptics_dsp", None)
        dsp_lock = getattr(self._audio, "_haptics_dsp_lock", None)
        lock_ctx = dsp_lock if dsp_lock is not None else contextlib.nullcontext()
        with lock_ctx:
            if override is not None:
                base = self._haptics_baseline
                if base is None:
                    base = self._audio.haptics_config
                    self._haptics_baseline = base
                target = override.apply_to(base)
                updated = self._audio.update_haptics_config(target)
                self._live_haptics.update_config(updated)
            else:
                base = self._haptics_baseline
                if base is not None:
                    self._haptics_baseline = None
                    restored = self._audio.update_haptics_config(base)
                    self._live_haptics.update_config(restored)
        from dualsense_bridge.core._runtime._profile_overrides import (
            sync_profile_behavioral_overrides,
        )
        sync_profile_behavioral_overrides(self, profile)

    def _restore_default_profile_haptics_dsp(self: _FollowEngineHost) -> None:
        with self._policy.lock, contextlib.suppress(KeyError, ValueError):
            prof = self._profiles.get(self._default_profile_id)
            _ProcessFollowEngineMixin._sync_profile_haptics_dsp(self, prof)

    def update_haptics_config(self: _FollowEngineHost, config: Any) -> Any:
        dsp_lock = getattr(self._audio, "_haptics_dsp_lock", None)
        lock_ctx = dsp_lock if dsp_lock is not None else contextlib.nullcontext()
        with lock_ctx:
            updated = self._audio.update_haptics_config(config)
            self._haptics_baseline = None
            self._live_haptics.update_config(updated)
        return updated

    def _poll_easy_pending_no_flush(self: _FollowEngineHost, *, now: float | None = None) -> bool:
        easy_ctrl = getattr(self, "_easy_ctrl", None)
        if easy_ctrl is not None and callable(
            poll_rel := getattr(easy_ctrl, "poll_pending_release", None)
        ):
            try:
                return bool(poll_rel(now=now, flush=False))
            except TypeError:
                return bool(poll_rel(now=now))
        return False
    @property
    def is_auto_profile_enabled(self: _FollowEngineHost) -> bool:
        return bool(self._policy.auto_profile_enabled)
    @property
    def default_profile_id(self: _FollowEngineHost) -> str:
        with self._policy.lock:
            return self._default_profile_id
    def get_profile(self: _FollowEngineHost, profile_id: str) -> Any:
        return self._profiles.get(profile_id)
    def profile_origin(self: _FollowEngineHost, profile_id: str) -> Any:
        return self._profiles.profile_origin(profile_id)
    def clone_profile(
        self: _FollowEngineHost, source_id: str, new_id: str, *, name: str | None = None
    ) -> Any:
        return self._profiles.clone(source_id, new_id, name=name)
    def delete_custom_profile(self: _FollowEngineHost, profile_id: str) -> bool:
        need_flush = False
        with self._policy.lock:
            self._profiles.delete_custom(profile_id)
            if self._default_profile_id == profile_id:
                fb = self._profiles.get("default")
                self._arbiter.select_default_profile(fb.to_output_command(), label=fb.id)
                self._default_profile_id = fb.id
                self._fw3.sync_primary_slot_profile(fb.id)
                need_flush = True
            ag = self._policy.active_game
            if ag is not None and ag.profile_id == profile_id:
                self._arbiter.clear_layer("GAME_PROFILE")
                need_flush = True
            if need_flush:
                _sync_game_profile_haptics(self, ag)
        if need_flush:
            self._flush_output_safe(note="profile:default")
        return True
    def reset_builtin_profile(self: _FollowEngineHost, profile_id: str) -> Any:
        need_flush = False
        with self._policy.lock:
            prof = self._profiles.reset_builtin(profile_id)
            if self._default_profile_id == prof.id:
                self._arbiter.select_default_profile(prof.to_output_command(), label=prof.id)
                need_flush = True
            ag = self._policy.active_game
            if ag is not None and ag.profile_id == prof.id and not self._policy.yield_active:
                self._arbiter.set_layer("GAME_PROFILE", prof.to_output_command(), label=prof.id)
                need_flush = True
            if need_flush:
                _sync_game_profile_haptics(self, ag)
        if need_flush:
            self._flush_output_safe(note=f"profile:{prof.id}")
        return prof


def _sync_game_profile_haptics(host: _FollowEngineHost, _game: GameMetadata | None) -> None:
    from dualsense_bridge.core._runtime._profile_overrides import sync_effective_profile_overrides

    with host._policy.lock:
        sync_effective_profile_overrides(host)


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
