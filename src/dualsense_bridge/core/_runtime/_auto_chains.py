"""P1-P4 zero-touch Plug-and-Play automation chains & watcher lifecycle (Layer 3)."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import pathlib
import re
import threading
import time
from collections.abc import Callable, Collection, Sequence
from typing import Any

from dualsense_bridge.audio import _session_probe as _sp
from dualsense_bridge.audio import endpoint_volume as _ep_vol
from dualsense_bridge.audio import wasapi_com as _wcom
from dualsense_bridge.core._runtime import _easy_preset as _ep
from dualsense_bridge.core._runtime import _power_events as _pe
from dualsense_bridge.core._runtime import _process_follow as _pf
from dualsense_bridge.core._runtime._easy_prefs import (
    _MAX_ID_ITEMS,
    EasyPrefsStore,
    _sanitize_id,
)
from dualsense_bridge.doctor import conflicts as _dc
from dualsense_bridge.paths import default_catalogs_dir, default_profiles_dir
from dualsense_bridge.transport._win32_enum import DeviceArrivalWatcher
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.win32_hid import enumerate_dualsense_hid_devices

EasyPresetController = _ep.EasyPresetController
get_autostart_enabled, set_autostart_enabled = _ep.get_autostart_enabled, _ep.set_autostart_enabled

logger = logging.getLogger(__name__)
_IDLE_PAUSE_S, _CONFLICT_DEBOUNCE_S, _SESS_INTERVAL_S, _T3_INTERVAL_S = 15.0, 10.0, 2.0, 8.0
_USB_AFTER_BT_DELAY_S, _USB_AFTER_BT_WINDOW_S = 8.0, 60.0
_HEX_STRIP_RE = re.compile(r"[^0-9A-Fa-f]")
_Dict = dict[str, object]
EMULATOR_EXES: frozenset[str] = frozenset({
    "cemu.exe", "dolphin.exe", "ryujinx.exe", "yuzu.exe", "eden.exe", "citron.exe", "rpcs3.exe"})
_TELEMETRY_EXE_TO_SOURCE: dict[str, str] = {
    "forzahorizon5.exe": "forza", "forza_gaming.desktop.x64_release_final.exe": "forza",
    "forzamotorsport7.exe": "forza", "f1_23.exe": "f1", "f1_24.exe": "f1", "f1_25.exe": "f1",
    "f1_26.exe": "f1", "beamng.drive.x64.exe": "beamng", "beamng.drive.exe": "beamng",
    "dirtrally2.exe": "codemasters", "wrc.exe": "codemasters", "acs.exe": "ac_acc",
    "ac2-win64-shipping.exe": "ac_acc", "assettocorsaevo.exe": "ac_evo",
    "eurotrucks2.exe": "scs", "amtrucks.exe": "scs"}
_TELEMETRY_HINTS = (
    ("forza", "forza"), ("f1_", "f1"), ("beamng", "beamng"), ("dirt", "codemasters"),
    ("wrc", "codemasters"), ("ac_evo", "ac_evo"), ("assetto", "ac_acc"),
    ("euro_truck", "scs"), ("ats", "scs"), ("ets2", "scs"))
_IGNORED_AUDIO_EXES = frozenset({
    "explorer.exe", "discord.exe", "spotify.exe", "chrome.exe", "msedge.exe",
    "firefox.exe", "obs64.exe", "steam.exe", "steamwebhelper.exe"})
def _low(val: Any) -> str:
    return str(val or "").strip().lower()
def _game_id_of(game: Any) -> str:
    return _low(getattr(game, "game_id", "") or getattr(game, "id", ""))
def resolve_telemetry_source(active_game: Any, fg_exe: str | None) -> str | None:
    """Resolve the single racing telemetry source for an active racing sim, or None."""
    if (exe := _low(fg_exe)) in _TELEMETRY_EXE_TO_SOURCE:
        return _TELEMETRY_EXE_TO_SOURCE[exe]
    if active_game is None:
        return None
    if tsrc := _low(getattr(active_game, "telemetry_source", "")):
        return tsrc
    exes = getattr(active_game, "exe_names", ()) or getattr(active_game, "executables", ())
    if found := next((_TELEMETRY_EXE_TO_SOURCE[k] for e in exes
                      if (k := _low(e)) in _TELEMETRY_EXE_TO_SOURCE), None):
        return found
    if getattr(active_game, "passthrough_mode", "") == "telemetry":
        return next((src for pfx, src in _TELEMETRY_HINTS if pfx in _game_id_of(active_game)), None)
    return None
def is_emulator_active(
    active_game: Any, fg_exe: str | None, running_exes: frozenset[str] | None = None
) -> bool:
    """Return True if a supported motion-DSU emulator is active."""
    return bool(
        (active_game is not None and getattr(active_game, "passthrough_mode", "") == "dsu")
        or _low(fg_exe) in EMULATOR_EXES
        or (running_exes and any(_low(e) in EMULATOR_EXES for e in running_exes)))
def _sanitize_game_id(raw: object) -> str:
    return _sanitize_id(raw)


def _req_finite_float(
    name: str, value: object, *, min_v: float | None = None, max_v: float | None = None
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} exceeds float range") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if min_v is not None and val < min_v:
        raise ValueError(f"{name} must be >= {min_v}, got {value!r}")
    if max_v is not None and val > max_v:
        raise ValueError(f"{name} must be <= {max_v}, got {value!r}")
    return val


def _is_af_pid_denied(af: Any, pid: int, now: float | None) -> bool:
    if af is None or not callable(fn := getattr(af, "is_pid_denied", None)):
        return False
    try:
        return bool(fn(pid, now=now))
    except TypeError:
        return bool(fn(pid))


def _norm_id_hex(val: str) -> str:
    return _HEX_STRIP_RE.sub("", val or "").upper()


def _device_matches_identity(dev: DeviceInfo, *, cur_mac: str, cur_ser: str) -> bool:
    d_mac = _norm_id_hex(dev.mac_address)
    d_ser_raw = (dev.serial or "").strip().upper()
    d_ser_hex = _norm_id_hex(dev.serial)
    if cur_mac and (d_mac == cur_mac or d_ser_hex == cur_mac):
        return True
    return bool(cur_ser and (d_ser_raw == cur_ser or (len(cur_ser) == 12 and d_mac == cur_ser)))


def filter_hotplug_candidates(
    devices: Sequence[DeviceInfo],
    *,
    require_mode: str | None = None,
    exclude_paths: Collection[str] = (),
    preferred_serial: str = "",
    preferred_mac: str = "",
) -> list[DeviceInfo]:
    """Filter enumerated HID devices by mode, excluded paths, and optional MAC/serial match."""
    excl = {(p or "").lower() for p in exclude_paths if p}
    cands = [
        d for d in devices
        if (require_mode is None or d.connection_mode == require_mode)
        and (d.path or "").lower() not in excl
    ]
    cur_mac = _norm_id_hex(preferred_mac)
    cur_ser = (preferred_serial or "").strip().upper()
    if cur_mac or cur_ser:
        return [d for d in cands if _device_matches_identity(d, cur_mac=cur_mac, cur_ser=cur_ser)]
    return cands


def _serialize_conflict_item(item: Any) -> _Dict:
    row: _Dict = {
        "code": item.code,
        "title": item.title,
        "level": item.level,
        "summary": item.summary,
        "recommendation": item.recommendation,
    }
    if item.code == "STEAM_INPUT_CONFLICT" and item.level == "warn":
        det = getattr(item, "details", None)
        confs = det.get("conflicts") if isinstance(det, dict) else None
        if isinstance(confs, list):
            for entry in confs:
                aid = entry.get("steam_app_id") if isinstance(entry, dict) else None
                if isinstance(aid, int) and not isinstance(aid, bool) and aid > 0:
                    row["steam_app_id"] = aid
                    row["action_uri"] = f"steam://nav/games/details/{aid}"
                    break
    elif item.code == "AUDIO_DEFAULT_HIJACK" and item.level == "warn":
        row["action_uri"] = "ms-settings:sound"
    return row


def _dedupe_conflict_items(items: Sequence[Any]) -> list[Any]:
    seen: set[str] = set()
    out: list[Any] = []
    for item in items:
        code = str(getattr(item, "code", ""))
        if code and code in seen:
            continue
        if code:
            seen.add(code)
        out.append(item)
    return out
class AutoAutomationChains:
    """Zero-touch Plug-and-Play coordinator for P1-P4 & proactive P5 mod suggestions."""
    def __init__(
        self, engine: Any, *, prefs_path: pathlib.Path | None = None,
        tray_notifier: Callable[..., bool] | None = None,
        session_lister: Callable[..., tuple[_sp.ActiveAudioSession, ...]] | None = None,
        conflict_probe: _dc.BaseConflictProbe | None = None,
        hid_enumerator: Callable[[], Sequence[DeviceInfo]] | None = None,
        pid_alive_fn: Callable[[int], bool] | None = None,
        idle_pause_s: float = _IDLE_PAUSE_S, allow_mock: bool = False,
    ) -> None:
        self._engine, self._prefs_path, self._tray_notifier = engine, prefs_path, tray_notifier
        self._session_lister = session_lister or _sp.list_active_audio_sessions
        self._conflict_probe, self._hid_enumerator = (
            conflict_probe, hid_enumerator or enumerate_dualsense_hid_devices)
        self._pid_alive_fn = pid_alive_fn
        self._idle_pause_s = _req_finite_float(
            "idle_pause_s", idle_pause_s, min_v=1.0, max_v=86400.0
        )
        self.allow_mock = bool(allow_mock)
        self._lock = threading.Lock()
        self._haptics_auto_owned = self._manual_haptics_override = self._dsu_auto_started = False
        self._last_f7_pid: int | None = None
        self._telemetry_auto_source: str | None = None
        self._runtime_gen: int = 0
        self._last_sess_ts: float | None = None
        self._last_t3_ts: float | None = None
        self._last_conflict_ts: float | None = None
        self._hotplug_wakeup, self._hijack_wakeup = threading.Event(), threading.Event()
        self._hid_removal_pending = threading.Event()
        self._watchers: list[Any] = []
        self._watchers_starting = False
        self._watchers_wanted = False
        self._watchers_gen = 0
        self._notified_keys: set[str] = set()
        self._in_flight_notify_keys: set[str] = set()
        self._store: EasyPrefsStore | None = None
        self._dismissed_mod_suggestions: set[str] = set(
            self._prefs_store().get_dismissed_mod_suggestions()
        )
        self._cached_conflicts: _Dict = {"ready": True, "ok_count": 0, "warn_count": 0, "items": []}
        self._active_mod_suggestion: _Dict | None = None
        self._bt_promoted_ts: float | None = None
        self._usb_after_bt_locked: bool = False

    def _prefs_file(self) -> pathlib.Path:
        return self._prefs_path or (default_catalogs_dir() / "easy_prefs.json")

    def _prefs_store(self) -> EasyPrefsStore:
        target = self._prefs_file()
        store = self._store
        if store is None or store.path != target:
            store = EasyPrefsStore(target)
            self._store = store
        return store

    def sync_f7_pid(self, pid: int | None) -> None:
        self._set_flag(_last_f7_pid=pid)

    def mark_bt_promoted_to_usb(self, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else _req_finite_float("now", now)
        self._set_flag(_bt_promoted_ts=ts, _usb_after_bt_locked=False)

    def _start_live_haptics_auto(self, is_mock: bool) -> Any:
        mode = "mock" if is_mock else "auto"
        try:
            return self._engine.start_live_haptics(mode, _auto=True)
        except TypeError:
            return self._engine.start_live_haptics(mode)
    def _set_flag(self, **kw: Any) -> None:
        with self._lock:
            for k, v in kw.items():
                setattr(self, k, v)
    def set_tray_notifier(self, fn: Callable[..., bool] | None) -> None:
        self._set_flag(_tray_notifier=fn)
    def _notify_tray(
        self, key: str, title: str, message: str, *, level: str = "info", dedupe: bool = True
    ) -> bool:
        track = dedupe and not key.startswith("battery:")
        with self._lock:
            if (fn := self._tray_notifier) is None:
                return False
            if track and (key in self._notified_keys or key in self._in_flight_notify_keys):
                return False
            if track:
                self._in_flight_notify_keys.add(key)
        delivered = False
        try:
            with contextlib.suppress(Exception):
                delivered = bool(fn(title, message, level=level))
        finally:
            if track:
                with self._lock:
                    self._in_flight_notify_keys.discard(key)
                    if delivered:
                        self._notified_keys.add(key)
        return delivered
    def notify_manual_haptics(self, *, running: bool) -> None:
        self._set_flag(_manual_haptics_override=True, _haptics_auto_owned=False)
        logger.debug("Manual haptics override active (running=%s)", running)
    def reset_manual_haptics_override(self) -> None:
        self._set_flag(_manual_haptics_override=False)
    def reset_runtime_flags(self) -> None:
        with self._lock:
            self._runtime_gen += 1
            self._haptics_auto_owned = False
            self._dsu_auto_started = False
            self._telemetry_auto_source = None
            self._last_f7_pid = None
            self._bt_promoted_ts = None
            self._usb_after_bt_locked = False
            self._hotplug_wakeup.clear()
            self._hijack_wakeup.clear()
            self._hid_removal_pending.clear()
    def _on_f7_pid_denied(self, pid: int) -> None:
        with self._lock:
            if self._last_f7_pid == pid:
                self._last_f7_pid = None
    def _skip_mock(self, is_mock: bool) -> bool:
        return is_mock and not self.allow_mock
    def _evaluate_p1_locked(
        self, *, active_game: Any, yield_active: bool, connected: bool,
        clean_idle_s: float, auto_adapt: bool, eco_active: bool,
        manual_override: bool, owned: bool,
    ) -> str | None:
        lh = self._engine._live_haptics
        pol = getattr(self._engine, "_policy", None)
        fw2 = getattr(self._engine, "_fw2", None)
        live_yield = bool(yield_active) or bool(
            pol is not None
            and (getattr(pol, "yield_active", False) or getattr(pol, "manual_pause", False))
        )
        st = lh.get_status()
        if live_yield:
            if st.running and not st.paused:
                _pe.reconcile_engine_live_haptics_pause_locked(self._engine, st)
                if not lh.get_status().paused:
                    lh.set_paused(True, reason="native_usb_yield")
            return "yield_paused"
        if not auto_adapt or manual_override:
            return "skipped"
        is_idle = active_game is None and clean_idle_s >= self._idle_pause_s
        if eco_active or not connected or is_idle:
            if owned and st.running and not st.paused:
                lh.set_paused(True, reason="idle")
                return "auto_paused"
            return "idle_noop"
        if bool(getattr(self._engine, "_suspended", False)) or bool(
            fw2 is not None and getattr(fw2, "dock_sleep_active", False)
        ):
            if st.running:
                _pe.reconcile_engine_live_haptics_pause_locked(self._engine, st)
            return "steady"
        if active_game is not None and not st.running:
            return None
        if (
            active_game is not None and owned and st.paused
            and st.pause_reason in (
                "idle", "auto", "native_usb_yield", "native_bt_yield", "direct_hid_mod_yield"
            )
        ):
            lh.set_paused(False, reason="")
            _pe.reconcile_engine_live_haptics_pause_locked(self._engine)
            return "auto_resumed"
        return "steady"

    def evaluate_p1_haptics(
        self, *, active_game: Any, yield_active: bool, connected: bool,
        is_mock: bool, idle_s: float, auto_adapt: bool, eco_active: bool,
    ) -> str:
        clean_idle_s = _req_finite_float("idle_s", idle_s, min_v=0.0)
        with self._lock:
            skip_mock = self._skip_mock(is_mock)
            manual_override = self._manual_haptics_override
            owned = self._haptics_auto_owned
        if skip_mock:
            return "skipped"
        pol = getattr(self._engine, "_policy", None)
        with getattr(pol, "lock", contextlib.nullcontext()):
            decision = self._evaluate_p1_locked(
                active_game=active_game, yield_active=yield_active, connected=connected,
                clean_idle_s=clean_idle_s, auto_adapt=auto_adapt, eco_active=eco_active,
                manual_override=manual_override, owned=owned,
            )
        if decision is not None:
            return decision
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            res = self._start_live_haptics_auto(is_mock)
            if bool(getattr(res, "running", False)):
                self._set_flag(_haptics_auto_owned=True)
                return "auto_started"
            return "start_failed"
        return "steady"
    @staticmethod
    def _pick_session(
        sessions: Sequence[_sp.ActiveAudioSession], *,
        fg_pid: int | None, fg_exe: str | None, active_game: Any = None,
        extra_ignored: Collection[str] = (),
    ) -> _sp.ActiveAudioSession | None:
        ignored = _IGNORED_AUDIO_EXES | frozenset(_low(e) for e in extra_ignored if _low(e))
        un = [s for s in sessions if not s.muted and s.exe_name.lower() not in ignored]
        low, exes = _low(fg_exe), getattr(active_game, "exe_names", ()) or getattr(
            active_game, "executables", ())
        g_exes = frozenset(_low(e) for e in exes)
        return (
            next((s for s in un if fg_pid is not None and fg_pid > 0 and s.pid == fg_pid), None)
            or next((s for s in un if low and s.exe_name.lower() == low), None)
            or next((s for s in un if g_exes and s.exe_name.lower() in g_exes), None))
    def _is_manual_loopback_pinned(self) -> bool:
        get_pl = getattr(self._engine, "get_process_loopback_status", None)
        if callable(get_pl):
            with contextlib.suppress(Exception):
                st = get_pl()
                if isinstance(st, dict):
                    return bool(st.get("auto_follow_manual_override", False))
        return False
    def _get_auto_follower(self) -> Any:
        fw3 = getattr(self._engine, "_fw3", None)
        return getattr(fw3, "_auto_follow", None) if fw3 is not None else None
    def _is_process_loopback_supported(self) -> bool:
        fw3 = getattr(self._engine, "_fw3", None)
        if fw3 is not None and getattr(fw3, "_process_loopback_supported", True) is False:
            return False
        get_pl = getattr(self._engine, "get_process_loopback_status", None)
        if callable(get_pl):
            with contextlib.suppress(Exception):
                st = get_pl()
                if isinstance(st, dict) and st.get("supported") is False:
                    return False
        return True
    def _maybe_clear_stale_f7(self, active_game: Any, *, now: float | None = None) -> int | None:
        with self._lock:
            prev_pid = self._last_f7_pid
        if prev_pid is None:
            return None
        af = self._get_auto_follower()
        pid_denied = _is_af_pid_denied(af, prev_pid, now)
        alive_fn = self._pid_alive_fn or _pf.is_win32_pid_alive
        if not pid_denied and alive_fn(prev_pid) and (
            active_game is not None
            or any(s.pid == prev_pid for s in self._session_lister(min_peak=0.0))
        ):
            return prev_pid
        with self._lock:
            if self._last_f7_pid != prev_pid:
                return self._last_f7_pid
            self._last_f7_pid = None
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            self._engine.configure_process_loopback(None, _from_auto_follow=True)
        if af is not None and hasattr(af, "sync_external_attach"):
            af.sync_external_attach(None)
        return None
    def evaluate_p2_audio_session(
        self, *, active_game: Any, fg_pid: int | None, fg_exe: str | None,
        yield_active: bool, is_mock: bool, now: float, auto_adapt: bool = True,
    ) -> int | None:
        ts = _req_finite_float("now", now)
        if not self._is_process_loopback_supported():
            return None
        af = self._get_auto_follower()
        if af is not None and getattr(af, "enabled", False):
            st_af = af.get_status() if hasattr(af, "get_status") else {}
            att = st_af.get("auto_follow_attached_pid")
            self._set_flag(_last_f7_pid=att if isinstance(att, int) else None)
            return att if isinstance(att, int) else None
        if (not auto_adapt or yield_active or self._skip_mock(is_mock)
                or not self._engine._live_haptics.get_status().running
                or self._is_manual_loopback_pinned()):
            return None
        with self._lock:
            if self._manual_haptics_override:
                return None
            if self._last_sess_ts is not None and (ts - self._last_sess_ts) < _SESS_INTERVAL_S:
                return self._last_f7_pid
            self._last_sess_ts = ts
        extra_ign: Collection[str] = ()
        with contextlib.suppress(Exception):
            extra_ign = self._prefs_store().get_ignored_exes()
        chosen = self._pick_session(
            self._session_lister(min_peak=0.005),
            fg_pid=fg_pid, fg_exe=fg_exe, active_game=active_game, extra_ignored=extra_ign,
        )
        denied = chosen is not None and _is_af_pid_denied(af, chosen.pid, ts)
        if chosen is None or denied:
            return self._maybe_clear_stale_f7(active_game, now=ts)
        with self._lock:
            if chosen.pid == self._last_f7_pid:
                return chosen.pid
        try:
            self._engine.configure_process_loopback(
                chosen.pid, include_tree=True, _from_auto_follow=True)
        except (OSError, RuntimeError, ValueError):
            with self._lock:
                return self._last_f7_pid
        with self._lock:
            self._last_f7_pid = chosen.pid
        if af is not None and hasattr(af, "sync_external_attach"):
            af.sync_external_attach(chosen.pid, chosen.exe_name)
        return chosen.pid
    @staticmethod
    def should_promote_bt_to_usb(
        current_mode: str,
        hid_devices: Sequence[DeviceInfo],
        *,
        current_serial: str = "",
        current_mac: str = "",
        secondary_paths: Collection[str] = (),
    ) -> bool:
        if current_mode != "bluetooth":
            return False
        sec_low = {(p or "").lower() for p in secondary_paths if p}
        usb_cands = [
            d for d in hid_devices
            if d.connection_mode == "usb" and (d.path or "").lower() not in sec_low
        ]
        if not usb_cands:
            return False
        cur_mac, cur_ser = _norm_id_hex(current_mac), (current_serial or "").strip().upper()
        if not cur_mac and not cur_ser:
            return True
        return any(_device_matches_identity(d, cur_mac=cur_mac, cur_ser=cur_ser) for d in usb_cands)
    def maybe_scan_secondary_pads(
        self, *, yield_active: bool, is_mock: bool, now: float, force: bool = False
    ) -> bool:
        ts = _req_finite_float("now", now)
        if yield_active or (is_mock and not self.allow_mock):
            return False
        with self._lock:
            if (
                not force
                and self._last_t3_ts is not None
                and (ts - self._last_t3_ts) < _T3_INTERVAL_S
            ):
                return False
            self._last_t3_ts = ts
        with contextlib.suppress(OSError, RuntimeError):
            self._engine.scan_controllers()
            return True
        return False
    async def _sync_p3_telemetry(
        self, src: str | None, gen: int, cur_tel: str | None
    ) -> None:
        if src is not None and src != cur_tel:
            if cur_tel is None and self._engine.get_telemetry_status().get("running"):
                return
            await self._engine._telemetry.start(sources=frozenset({src}))
            with self._lock:
                stale = self._runtime_gen != gen
                if not stale:
                    self._telemetry_auto_source = src
            if stale:
                await self._engine.stop_telemetry()
            return
        if src is None and cur_tel is not None:
            await self._engine.stop_telemetry()
            with self._lock:
                if self._runtime_gen == gen:
                    self._telemetry_auto_source = None

    async def _sync_p3_dsu(self, emu: bool, gen: int, cur_dsu: bool, dsu_port: int) -> None:
        if emu and not cur_dsu and not self._engine.get_dsu_status().get("running"):
            await self._engine.start_dsu(host="127.0.0.1", port=dsu_port)
            with self._lock:
                stale_dsu = self._runtime_gen != gen
                if not stale_dsu:
                    self._dsu_auto_started = True
            if stale_dsu:
                await self._engine.stop_dsu()
            return
        if not emu and cur_dsu:
            await self._engine.stop_dsu()
            with self._lock:
                if self._runtime_gen == gen:
                    self._dsu_auto_started = False

    async def evaluate_p3_telemetry_and_dsu(
        self, *, active_game: Any, fg_exe: str | None,
        running_exes: frozenset[str] | None = None, auto_adapt: bool = True, dsu_port: int = 26760,
    ) -> _Dict:
        """P3: Bind ONLY active racing sim telemetry port & auto-start/stop DSU on emulators."""
        src = resolve_telemetry_source(active_game, fg_exe) if auto_adapt else None
        with self._lock:
            gen, cur_tel = self._runtime_gen, self._telemetry_auto_source
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            await self._sync_p3_telemetry(src, gen, cur_tel)
        emu = is_emulator_active(active_game, fg_exe, running_exes) if auto_adapt else False
        with self._lock:
            cur_dsu = self._dsu_auto_started
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            await self._sync_p3_dsu(emu, gen, cur_dsu, dsu_port)
        with self._lock:
            return {"telemetry_source": self._telemetry_auto_source,
                    "dsu_auto_started": self._dsu_auto_started}
    def evaluate_usb_after_bt_audio(
        self, *, connection_mode: str, connected: bool, is_mock: bool, now: float
    ) -> bool:
        """T1-HW-06: detect missing 4ch USB audio 8s after BT->USB swap (quiet tray alert)."""
        ts = _req_finite_float("now", now)
        with self._lock:
            promoted_ts = self._bt_promoted_ts
        if promoted_ts is None or is_mock or not connected or connection_mode != "usb":
            if not connected or connection_mode != "usb":
                self._set_flag(_bt_promoted_ts=None, _usb_after_bt_locked=False)
            return False
        elapsed = ts - promoted_ts
        if elapsed < _USB_AFTER_BT_DELAY_S:
            return False
        if elapsed > _USB_AFTER_BT_WINDOW_S:
            self._set_flag(_bt_promoted_ts=None)
            return self._usb_after_bt_locked
        try:
            snap = _wcom.inspect_audio_routing()
            eps = (
                snap.dualsense_render_endpoints
                if getattr(snap, "probe_available", False)
                else _wcom.enumerate_wasapi_render_endpoints()
            )
            has_4ch = any(
                getattr(ep, "is_dualsense", False) and int(getattr(ep, "channels", 0) or 0) >= 4
                for ep in eps
            )
        except (OSError, RuntimeError):
            return False
        if has_4ch:
            self._set_flag(_bt_promoted_ts=None, _usb_after_bt_locked=False)
            return False
        self._set_flag(_bt_promoted_ts=None, _usb_after_bt_locked=True)
        self._notify_tray(
            "usb_after_bt:audio_locked",
            "4-канальный звук DualSense не появился после Bluetooth",
            "Удерживайте кнопку PS 10 секунд для сброса радио и переподключите кабель USB-C.",
            level="warn",
        )
        return True

    def _live_dongle_telemetry(self) -> Any:
        tel = getattr(self._engine, "dongle_telemetry", None)
        return tel if tel is not None else getattr(
            getattr(self._engine, "_transport", None), "ds5_dongle_snapshot", None)

    def _is_hid_open_blocked(self) -> bool:
        eng = self._engine
        if callable(fn := getattr(eng, "is_hid_open_blocked", None)):
            return bool(fn())
        if not getattr(eng, "is_mock", False) or bool(getattr(eng, "_explicit_mock", False)):
            return False
        if "_hid_open_blocked" in getattr(eng, "__dict__", {}):
            return bool(eng._hid_open_blocked)
        return bool(getattr(getattr(eng, "_transport", None), "_hid_open_blocked", False))

    def _filter_cached_conflicts(self, raw: _Dict) -> _Dict:
        orig = raw.get("items")
        if self._is_hid_open_blocked() or not isinstance(orig, list):
            return raw
        items = [
            i for i in orig if not (isinstance(i, dict) and i.get("code") == "HID_OPEN_BLOCKED")
        ]
        if len(items) == len(orig):
            return raw
        w = sum(1 for i in items if isinstance(i, dict) and i.get("level") in ("warn", "error"))
        ok = sum(1 for i in items if isinstance(i, dict) and i.get("level") == "ok")
        return {"ready": w == 0, "warn_count": w, "items": items, "ok_count": ok}

    def evaluate_debounced_conflicts(
        self, *, now: float, force: bool = False, catalog_games: Sequence[Any] | None = None
    ) -> _Dict:
        """P4: Debounced Win11 conflict & hijack summary + deduped quiet tray alert."""
        ts = _req_finite_float("now", now)
        cached_hit: _Dict | None = None
        with self._lock:
            if (not force and self._last_conflict_ts is not None
                    and (ts - self._last_conflict_ts) < _CONFLICT_DEBOUNCE_S):
                cached_hit = dict(self._cached_conflicts)
            else:
                self._last_conflict_ts = ts
                usb_bt_locked = self._usb_after_bt_locked
        if cached_hit is not None:
            return self._filter_cached_conflicts(cached_hit)
        raw_items = list(_dc.run_conflict_checks(
            self._conflict_probe, catalog_games=catalog_games,
            dongle_telemetry=self._live_dongle_telemetry(),
            hid_open_blocked=self._is_hid_open_blocked(),
        ))
        out_items = [_serialize_conflict_item(i) for i in _dedupe_conflict_items(raw_items)]
        if usb_bt_locked and not any(x["code"] == "USB_AFTER_BT_AUDIO_LOCKED" for x in out_items):
            out_items.append({
                "code": "USB_AFTER_BT_AUDIO_LOCKED", "level": "warn",
                "title": "USB-аудио заблокировано после Bluetooth",
                "summary": "После переключения с Bluetooth на USB-C не найден 4-канальный звук.",
                "recommendation": "Удерживайте PS 10 сек до выключения и подключите USB-C снова.",
            })
        warn_cnt = sum(1 for i in out_items if i["level"] in ("warn", "error"))
        summary: _Dict = {
            "ready": warn_cnt == 0, "warn_count": warn_cnt, "items": out_items,
            "ok_count": sum(1 for i in out_items if i["level"] == "ok"),
        }
        if any(i["code"] == "AUDIO_DEFAULT_HIJACK" and i["level"] == "warn" for i in out_items):
            self._notify_tray(
                "hijack:default_audio", "DualSense перехватил звук Windows",
                "Выберите основные наушники/колонки в настройках звука Windows.", level="warn")
        self._set_flag(_cached_conflicts=summary)
        return dict(summary)
    def get_cached_conflicts(self) -> _Dict:
        with self._lock:
            snap = dict(self._cached_conflicts)
        return self._filter_cached_conflicts(snap)
    def evaluate_mod_suggestion(
        self, *, active_game: Any, mod_catalog: Any, installed_mod_ids: frozenset[str]
    ) -> _Dict | None:
        """P5: Suggest uninstalled recommended DualSense mod once per session unless dismissed."""
        gid = _game_id_of(active_game) if active_game is not None else ""
        with self._lock:
            skip = (not gid or getattr(active_game, "native_dualsense_usb", False)
                    or gid in self._dismissed_mod_suggestions)
        mods = ([] if skip else sorted((
            m for m in mod_catalog.list_entries(game_id=gid)
            if m.id not in installed_mod_ids
            and bool(getattr(m, "recommended", False))
            and getattr(m, "role", "") not in ("loader_dependency", "hardware_firmware")
            and not bool(getattr(m, "requires_manual_exec", False))
            and getattr(m, "bridge_mode", "") != "hardware_dongle"
        ), key=lambda m: str(m.id)))
        title = str(getattr(active_game, "title", gid)) if mods else ""
        sugg: _Dict | None = (None if not mods else {
            "game_id": gid, "game_title": title, "mods": [
                {"id": m.id, "name": m.name, "tier": m.tier, "bridge_mode": m.bridge_mode}
                for m in mods]})
        self._set_flag(_active_mod_suggestion=sugg)
        if sugg is not None:
            self._notify_tray(
                f"mod:{gid}", f"DualSense-мод для {title}",
                f"Доступен мод ({mods[0].name}). Откройте DS5SenseLink для установки.")
        return sugg
    def get_active_mod_suggestion(self) -> _Dict | None:
        with self._lock:
            return None if (s := self._active_mod_suggestion) is None else dict(s)
    def dismiss_mod_suggestion(self, game_id: str) -> bool:
        gid = _sanitize_game_id(game_id)
        with self._lock:
            candidate = self._dismissed_mod_suggestions | {gid}
            if len(candidate) > _MAX_ID_ITEMS:
                raise ValueError(
                    f"dismissed_mod_suggestions cannot exceed {_MAX_ID_ITEMS} entries"
                )
            self._prefs_store().save_dismissed_mod_suggestions(candidate)
            self._dismissed_mod_suggestions = candidate
            if self._active_mod_suggestion and self._active_mod_suggestion.get("game_id") == gid:
                self._active_mod_suggestion = None
        return True
    def get_dismissed_mod_suggestions(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._dismissed_mod_suggestions)
    def get_persisted_direct_hid_yield_games(self) -> frozenset[str]:
        """Read persisted Direct-HID yield game IDs from easy_prefs.json (read-only)."""
        with self._lock:
            return self._prefs_store().get_direct_hid_yield_games()
    def persist_direct_hid_yield_games(self, games: Collection[str]) -> None:
        """Atomically persist direct_hid_yield_games into easy_prefs.json preserving other keys."""
        with self._lock:
            self._prefs_store().save_direct_hid_yield_games(games)
    def _on_device_event(self, event: str) -> None:
        with self._lock:
            if event == "hid_removal":
                self._hid_removal_pending.set()
            self._hotplug_wakeup.set()
    def _consume_hotplug_signal(self) -> tuple[bool, bool]:
        with self._lock:
            if not self._hotplug_wakeup.is_set():
                return False, False
            self._hotplug_wakeup.clear()
            hid_removed = self._hid_removal_pending.is_set()
            self._hid_removal_pending.clear()
            return True, hid_removed
    def _consume_hijack_signal(self) -> bool:
        with self._lock:
            if not self._hijack_wakeup.is_set():
                return False
            self._hijack_wakeup.clear()
            return True
    @staticmethod
    def _stop_watcher_pair(watchers: tuple[Any, ...]) -> None:
        for w in watchers:
            with contextlib.suppress(Exception):
                w.stop()

    def _run_start_watchers_loop(self) -> None:
        while True:
            with self._lock:
                if not self._watchers_wanted or self._watchers:
                    self._watchers_starting = False
                    return
                gen = self._watchers_gen
            dw, hw = DeviceArrivalWatcher(), _sp.DefaultAudioHijackWatcher()
            started: list[Any] = []
            try:
                dw.start(self._on_device_event)
                started.append(dw)
                hw.start(lambda _k: self._hijack_wakeup.set())
                started.append(hw)
            except BaseException:
                with self._lock:
                    self._watchers_starting = False
                self._stop_watcher_pair(tuple(reversed(started)))
                raise
            with self._lock:
                if self._watchers_gen == gen and self._watchers_wanted and not self._watchers:
                    self._watchers = [dw, hw]
                    self._watchers_starting = False
                    return
                retry = self._watchers_wanted and not self._watchers
                if not retry:
                    self._watchers_starting = False
            self._stop_watcher_pair((hw, dw))
            if not retry:
                return
    def start_watchers(self) -> None:
        with self._lock:
            self._watchers_wanted = True
            if self._watchers or self._watchers_starting:
                return
            self._watchers_starting = True
        self._run_start_watchers_loop()
    def stop_watchers(self) -> None:
        with self._lock:
            self._watchers_wanted = False
            self._watchers_gen += 1
            ws, self._watchers = self._watchers, []
        for w in ws:
            with contextlib.suppress(Exception):
                w.stop()
_PNP_INIT_LOCK = threading.Lock()
def _secondary_slot_paths(host: Any) -> set[str]:
    mp = getattr(getattr(host, "_fw3", None), "_multi_pad", None)
    if mp is None:
        return set()
    getter = getattr(mp, "get_secondary_device_paths", None)
    if callable(getter):
        with contextlib.suppress(Exception):
            return set(getter())
    return set()
def _resolve_host_prefs_path(host: Any) -> pathlib.Path | None:
    prof_store = getattr(host, "_profiles", None)
    pdir = (
        getattr(prof_store, "_dir", None)
        or getattr(prof_store, "_directory", None)
        or getattr(prof_store, "directory", None)
    )
    if isinstance(pdir, pathlib.Path):
        with contextlib.suppress(OSError):
            if pdir.resolve() != default_profiles_dir().resolve():
                return pdir.parent / "easy_prefs.json"
    return None
def ensure_pnp_controllers(host: Any) -> tuple[EasyPresetController, AutoAutomationChains]:
    """Lazily attach EasyPresetController and AutoAutomationChains onto engine host."""
    chains = getattr(host, "_auto_chains", None)
    easy = getattr(host, "_easy_ctrl", None)
    if chains is not None and easy is not None:
        return easy, chains
    with _PNP_INIT_LOCK:
        chains = getattr(host, "_auto_chains", None)
        if chains is None:
            chains = AutoAutomationChains(host, prefs_path=_resolve_host_prefs_path(host))
            host._auto_chains = chains
        easy = getattr(host, "_easy_ctrl", None)
        if easy is None:
            easy = EasyPresetController(host, prefs_store=chains._prefs_store())
            host._easy_ctrl = easy
            af = getattr(getattr(host, "_fw3", None), "_auto_follow", None)
            if af is not None and hasattr(af, "set_ignored_exes_provider"):
                af.set_ignored_exes_provider(lambda: chains._prefs_store().get_ignored_exes())
            if af is not None and hasattr(af, "set_on_pid_denied_callback"):
                af.set_on_pid_denied_callback(chains._on_f7_pid_denied)
    return easy, chains
def on_engine_start(host: Any) -> None:
    if not getattr(host, "_explicit_mock", False):
        ensure_pnp_controllers(host)[1].start_watchers()
def on_hotplug_connected(host: Any) -> None:
    """Start watchers, trigger hijack re-check, and upgrade mock audio endpoint on HW arrival."""
    if (getattr(host, "_stopping", False) or getattr(host, "_explicit_mock", False)
            or getattr(host, "is_mock", False)):
        return
    chains = ensure_pnp_controllers(host)[1]
    chains.start_watchers()
    chains._hijack_wakeup.set()
    fw2 = getattr(host, "_fw2", None)
    ep = getattr(fw2, "_audio_endpoint", None) if fw2 is not None else None
    if (fw2 is not None and not getattr(host, "_custom_ep", False)
            and isinstance(ep, _ep_vol.MockAudioEndpointController)):
        with contextlib.suppress(OSError, RuntimeError):
            fw2.set_audio_endpoint(_ep_vol.create_default_audio_endpoint_controller())
def on_engine_stop(host: Any) -> None:
    if (chains := getattr(host, "_auto_chains", None)) is not None:
        chains.stop_watchers()
        chains.reset_runtime_flags()
def _check_yield_unplug_sync(host: Any, chains: AutoAutomationChains) -> None:
    tx = host._transport
    cur_path = (getattr(getattr(tx, "device_info", None), "path", "") or "").lower()
    if not cur_path or not tx.is_connected:
        return
    try:
        devs = chains._hid_enumerator()
    except (OSError, RuntimeError):
        return
    if any((d.path or "").lower() == cur_path for d in devs):
        return
    with host._flush_lock:
        if host._transport is tx and tx.is_connected:
            with contextlib.suppress(OSError, RuntimeError):
                tx.close()
async def _try_promote_bt_to_usb(
    host: Any, chains: AutoAutomationChains, now: float
) -> None:
    info = getattr(host._transport, "device_info", None)
    cur_path = (getattr(info, "path", "") or "")
    cur_ser = (getattr(info, "serial", "") or "")
    cur_mac = (getattr(info, "mac_address", "") or "")
    if cur_ser.startswith("MOCK-"):
        cur_ser, cur_mac = "", ""
    devs = await asyncio.to_thread(chains._hid_enumerator)
    sec_paths = _secondary_slot_paths(host)
    if not chains.should_promote_bt_to_usb(
        "bluetooth", devs,
        current_serial=cur_ser, current_mac=cur_mac, secondary_paths=sec_paths,
    ):
        return
    exclude = ({cur_path} if cur_path else set()) | sec_paths
    try:
        ok = await host._try_hotplug_reconnect(
            require_mode="usb", exclude_paths=exclude,
            preferred_serial=cur_ser, preferred_mac=cur_mac,
        )
    except TypeError:
        ok = await host._try_hotplug_reconnect()
    if ok:
        chains.mark_bt_promoted_to_usb(now)
async def _handle_hotplug_signal(
    host: Any, chains: AutoAutomationChains, now: float, *, hid_removed: bool | None = None
) -> None:
    if hid_removed is None:
        _, hid_removed = chains._consume_hotplug_signal()
    host._last_discovery_monotonic = 0.0
    if (hid_removed and host._policy.yield_active and not host.is_mock
            and host._transport.is_connected):
        await asyncio.to_thread(_check_yield_unplug_sync, host, chains)
    mode = host._policy.effective_connection_mode(host._transport)
    if host._transport.is_connected and mode == "bluetooth":
        await _try_promote_bt_to_usb(host, chains, now)
    await asyncio.to_thread(chains.maybe_scan_secondary_pads,
                            yield_active=host._policy.yield_active, is_mock=host.is_mock, now=now,
                            force=True)
async def on_engine_tick(host: Any, detect_counter: int) -> None:
    easy, chains = ensure_pnp_controllers(host)
    easy.poll_pending_release()
    is_mock = bool(getattr(host, "is_mock", False))
    if getattr(host, "_explicit_mock", False):
        return
    now = time.monotonic()
    wakeup, hid_removed = chains._consume_hotplug_signal()
    if wakeup:
        await _handle_hotplug_signal(host, chains, now, hid_removed=hid_removed)
    if chains._consume_hijack_signal():
        await asyncio.to_thread(chains.evaluate_debounced_conflicts, now=now, force=True)
    if detect_counter % 30 != 0:
        return
    if is_mock and not chains.allow_mock:
        await asyncio.to_thread(chains.evaluate_debounced_conflicts, now=now)
        return
    st, pol, fg = easy.get_state(), host._policy, getattr(host._detector, "last_foreground", None)
    if not is_mock and host._transport.is_connected and not pol.yield_active:
        poll_dongle = getattr(host._transport, "poll_ds5_dongle_telemetry", None)
        if callable(poll_dongle):
            await asyncio.to_thread(poll_dongle, now=now)
    fg_exe, last_rx = getattr(fg, "exe_name", None), host._last_input_rx_monotonic
    raw_pid = getattr(fg, "pid", None)
    fg_pid = (
        raw_pid
        if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0
        else None
    )
    mode = pol.effective_connection_mode(host._transport)
    await asyncio.to_thread(
        chains.evaluate_usb_after_bt_audio,
        connection_mode=mode, connected=host._transport.is_connected, is_mock=is_mock, now=now,
    )
    if detect_counter > 0:
        await asyncio.to_thread(chains.evaluate_debounced_conflicts, now=now)
    eff_adapt = bool(st.auto_adapt and getattr(pol, "auto_profile_enabled", True))
    await asyncio.to_thread(
        chains.evaluate_p1_haptics, active_game=pol.active_game, yield_active=pol.yield_active,
        is_mock=is_mock, connected=host._transport.is_connected,
        idle_s=(now - last_rx) if last_rx else 0.0, auto_adapt=eff_adapt,
        eco_active=(st.preset == "eco"))
    await asyncio.to_thread(
        chains.evaluate_p2_audio_session, active_game=pol.active_game, fg_exe=fg_exe,
        fg_pid=fg_pid, yield_active=pol.yield_active, is_mock=is_mock,
        now=now, auto_adapt=eff_adapt)
    await chains.evaluate_p3_telemetry_and_dsu(
        active_game=pol.active_game, fg_exe=fg_exe, auto_adapt=eff_adapt)
def disarm_multi_pad_secondary_slots(multi_pad: Any) -> None:
    """Send best-effort 0x05 + (0,0) disarm to connected secondary slots before shutdown."""
    from dualsense_bridge.protocol.reports import OutputCommand
    from dualsense_bridge.protocol.triggers import TriggerEffect

    disarm_cmd = OutputCommand(
        left_trigger=TriggerEffect(mode="off"), right_trigger=TriggerEffect(mode="off"),
        motor_left=0, motor_right=0, enable_rumble=True, preserve_audio_haptics=True,
    )
    for slot in multi_pad.get_status().get("slots", ()):
        sid = int(slot.get("slot_id", 0))
        if sid >= 1 and bool(slot.get("connected", False)):
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                multi_pad.apply_slot_output(sid, disarm_cmd)


__all__ = [
    "EMULATOR_EXES", "AutoAutomationChains", "ensure_pnp_controllers", "get_autostart_enabled",
    "is_emulator_active", "on_engine_start", "on_engine_stop", "on_engine_tick",
    "on_hotplug_connected", "resolve_telemetry_source", "set_autostart_enabled"]
