"""Pure Layer-3 PnP autostart, hotplug filtering, conflict & secondary-pad disarm helpers."""
from __future__ import annotations

import contextlib
import logging
import math
import os
import pathlib
import re
import sys
from collections.abc import Callable, Collection, Sequence
from dataclasses import replace
from typing import Any

from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.protocol.edge import EdgeTelemetryState
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import DeviceInfo

logger = logging.getLogger(__name__)
_Dict = dict[str, object]

AUTOSTART_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
STARTUP_APPROVED_REG_PATH = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
)
AUTOSTART_VALUE_NAME, _FORBIDDEN_AUTOSTART_PORT = "DualSenseBridge", 3240
_PORT_ARG_RE = re.compile(r"--port\s+(\d{1,5})")
_HEX_STRIP_RE = re.compile(r"[^0-9A-Fa-f]")
_DPAD_LEFT, _DPAD_RIGHT, _BTN1_OPT, _BTN2_TOUCH = 6, 2, 0x20, 0x02
_CHORD_BT_HOLD_S, _EPS_S = 1.5, 1e-9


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


def disarm_multi_pad_secondary_slots(multi_pad: Any) -> None:
    """Send best-effort 0x05 + (0,0) disarm to connected secondary slots before shutdown."""
    disarm_cmd = OutputCommand(
        left_trigger=TriggerEffect(mode="off"), right_trigger=TriggerEffect(mode="off"),
        motor_left=0, motor_right=0, enable_rumble=True, preserve_audio_haptics=True,
    )
    for slot in multi_pad.get_status().get("slots", ()):
        sid = int(slot.get("slot_id", 0))
        if sid >= 1 and bool(slot.get("connected", False)):
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                multi_pad.apply_slot_output(sid, disarm_cmd)


def _validate_autostart_executable(raw: str) -> str:
    if not raw or '"' in raw or any(
        (cp := ord(ch)) < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF
        or cp in (0x061C, 0x200B, 0x200E, 0x200F, 0xFEFF)
        or 0x2028 <= cp <= 0x202E or 0x2066 <= cp <= 0x2069
        for ch in raw
    ):
        raise ValueError("Invalid executable path for autostart")
    exe = raw.strip()
    norm = exe.replace("\\", "/")
    segs = [s for s in norm.split("/")[1:] if s]
    if (
        not exe or len(exe) > 512 or norm.startswith(("//", "/??/")) or exe.endswith(("\\", "/"))
        or len(exe) < 4 or not (exe[0].isascii() and exe[0].isalpha() and exe[1] == ":")
        or exe[2] not in ("\\", "/") or ":" in exe[2:] or ".." in norm.split("/")
        or any(c in "*?<>|" for c in exe[2:]) or not exe.casefold().endswith(".exe")
        or any(_fg.is_windows_reserved_name(s) or s.endswith((" ", ".")) for s in segs)
    ):
        raise ValueError("Autostart executable must be an absolute local .exe file path")
    return exe


def build_autostart_command(
    *, port: int = 8765, executable: str | None = None, frozen: bool | None = None
) -> str:
    """Build a safe HKCU\\...\\Run tray launch command (blocks reserved USB/IP port 3240)."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Autostart port must be int in [1, 65535], got {port!r}")
    if port == _FORBIDDEN_AUTOSTART_PORT:
        raise ValueError("Port 3240 is reserved for local USB/IP")
    exe = _validate_autostart_executable(sys.executable if executable is None else str(executable))
    is_frz = bool(getattr(sys, "frozen", False)) if frozen is None else bool(frozen)
    return (
        f'"{exe}" serve --tray --minimized --port {port}'
        if is_frz
        else f'"{exe}" -m dualsense_bridge serve --tray --minimized --port {port}'
    )


def _load_winreg(_winreg_mod: Any = None) -> Any:
    if _winreg_mod is not None:
        return _winreg_mod
    import winreg
    return winreg


def get_autostart_enabled(*, _platform: str | None = None, _winreg_mod: Any = None) -> bool:
    """Return True iff DualSenseBridge autostart entry exists in HKCU\\...\\Run."""
    if (sys.platform if _platform is None else _platform) != "win32":
        return False
    wr = _load_winreg(_winreg_mod)
    try:
        with wr.OpenKey(wr.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, wr.KEY_READ) as key:
            val, _ = wr.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            return bool(isinstance(val, str) and val.strip())
    except OSError:
        return False


def set_autostart_enabled(
    enabled: bool,
    *,
    port: int = 8765,
    executable: str | None = None,
    _platform: str | None = None,
    _winreg_mod: Any = None,
) -> bool:
    """Enable or disable HKCU\\...\\Run tray autostart (propagates registry OSError)."""
    if type(enabled) is not bool:
        raise ValueError(f"enabled must be a bool, got {type(enabled).__name__}")
    cmd = build_autostart_command(port=port, executable=executable) if enabled else ""
    if (sys.platform if _platform is None else _platform) != "win32":
        return False
    wr = _load_winreg(_winreg_mod)
    try:
        if enabled:
            with wr.CreateKey(wr.HKEY_CURRENT_USER, AUTOSTART_REG_PATH) as key:
                wr.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, wr.REG_SZ, cmd)
            return True
        try:
            with (
                wr.OpenKey(wr.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, wr.KEY_SET_VALUE) as key,
                contextlib.suppress(FileNotFoundError),
            ):
                wr.DeleteValue(key, AUTOSTART_VALUE_NAME)
        except FileNotFoundError:
            return False
        return False
    except OSError as exc:
        logger.warning("Autostart registry update failed (%s)", type(exc).__name__)
        raise


def _extract_autostart_exe_and_port(cmd: str) -> tuple[str, int | None]:
    stripped = cmd.strip()
    if stripped.startswith('"'):
        end_q = stripped.find('"', 1)
        exe = stripped[1:end_q].strip() if end_q > 1 else ""
    else:
        exe = stripped.split(" ", 1)[0].strip()
    port_val: int | None = None
    if (m := _PORT_ARG_RE.search(stripped)) is not None:
        cand = int(m[1])
        if 1 <= cand <= 65535 and cand != _FORBIDDEN_AUTOSTART_PORT:
            port_val = cand
    return exe, port_val


def get_autostart_audit(
    *, executable: str | None = None, _platform: str | None = None, _winreg_mod: Any = None
) -> dict[str, object]:
    """Read-only audit of HKCU Run + StartupApproved\\Run (NEVER mutates StartupApproved)."""
    result: dict[str, object] = {
        "enabled": False, "disabled_in_task_manager": False, "stale_path": False, "port": None,
    }
    if (sys.platform if _platform is None else _platform) != "win32":
        return result
    wr = _load_winreg(_winreg_mod)
    raw_cmd = ""
    try:
        with wr.OpenKey(wr.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, wr.KEY_READ) as key:
            val, _ = wr.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            if isinstance(val, str) and val.strip():
                raw_cmd = val.strip()
    except OSError:
        return result
    if not raw_cmd:
        return result
    result["enabled"] = True
    cmd_exe, port_val = _extract_autostart_exe_and_port(raw_cmd)
    result["port"] = port_val
    cur_exe = (sys.executable if executable is None else str(executable)).strip()
    try:
        safe_exe = _validate_autostart_executable(cmd_exe) if cmd_exe else ""
    except ValueError:
        safe_exe = ""
    if not safe_exe:
        result["stale_path"] = True
    else:
        try:
            exists = pathlib.Path(safe_exe).exists()
        except OSError:
            exists = False
        mismatch = bool(
            cur_exe
            and os.path.normpath(safe_exe).casefold() != os.path.normpath(cur_exe).casefold()
        )
        result["stale_path"] = (not exists) or mismatch
    try:
        with wr.OpenKey(wr.HKEY_CURRENT_USER, STARTUP_APPROVED_REG_PATH, 0, wr.KEY_READ) as key:
            raw_bin, _ = wr.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            if isinstance(raw_bin, (bytes, bytearray)) and len(raw_bin) >= 1:
                result["disabled_in_task_manager"] = bool(raw_bin[0] & 0x01)
    except OSError:
        pass
    return result


def _require_pct(name: str, val: object) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 100):
        raise ValueError(f"{name} must be an int in [0, 100], got {val!r}")
    return val


def _require_bool(name: str, val: object) -> bool:
    if type(val) is not bool:
        raise ValueError(f"{name} must be a bool, got {type(val).__name__}")
    return val


def _scale_force(raw: int, factor: float) -> int:
    return 0 if raw <= 0 else max(1, min(8, round(raw * factor)))


def scale_trigger_effect(effect: TriggerEffect, strength_pct: int) -> TriggerEffect:
    """Scale an official TriggerEffect by [0..100]% (0%->off; ALWAYS allow_unofficial=False)."""
    if not isinstance(effect, TriggerEffect):
        raise TypeError(f"Expected TriggerEffect, got {type(effect).__name__}")
    pct = _require_pct("strength_pct", strength_pct)
    effect.encode(allow_unofficial=False)
    if pct == 0 or effect.mode == "off":
        return TriggerEffect(mode="off")
    factor = pct / 100.0
    scaled = (
        replace(effect, zones=tuple(_scale_force(z, factor) for z in effect.zones))
        if (effect.mode in ("feedback", "vibration") and effect.zones is not None)
        else replace(effect, strength=_scale_force(effect.strength, factor))
    )
    scaled.encode(allow_unofficial=False)
    return scaled


def _validate_now(now: float | None, clock: Callable[[], float]) -> float:
    if now is None:
        return float(clock())
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be finite numeric or None, got {now!r}")
    try:
        ts = float(now)
    except OverflowError as exc:
        raise ValueError("now numeric value exceeds float range") from exc
    if not math.isfinite(ts):
        raise ValueError(f"now must be finite numeric or None, got {now!r}")
    return ts


def _deferral_reason(l2_down: bool, r2_down: bool, *, default: str) -> str:
    if l2_down and r2_down:
        return "trigger_deferred"
    if l2_down:
        return "l2_deferred"
    if r2_down:
        return "r2_deferred"
    return default


def plan_p10_chords(
    st: Any, state: InputState, edge: EdgeTelemetryState, mute_down: bool,
    ts: float, fn_repeat_s: float, ops: list[tuple[str, float]],
) -> None:
    """Plan opt-in P10 Mute-hold & Edge Fn+D-Pad chords (zero OS input, zero mute bleed)."""
    dpad = state.dpad
    if not mute_down:
        st.chord_opt_at, st.chord_opt_fired = None, False
        st.chord_touch, st.chord_rep_ts = False, None
        if edge.is_edge and (edge.fn_left or edge.fn_right):
            if dpad in (_DPAD_LEFT, _DPAD_RIGHT) and st.chord_dpad != dpad:
                ops.append(("edge_fn_mode_prev" if dpad == _DPAD_LEFT
                            else "edge_fn_mode_next", 0.0))
            st.chord_dpad = dpad
        else:
            st.chord_dpad = 8
        return
    hit = False
    if dpad in (_DPAD_LEFT, _DPAD_RIGHT) and st.chord_dpad != dpad:
        hit = True
        ops.append(("chord_mode_prev" if dpad == _DPAD_LEFT else "chord_mode_next", 0.0))
    elif dpad in (0, 4) and (st.chord_dpad != dpad or st.chord_rep_ts is None
                             or (ts - st.chord_rep_ts) >= fn_repeat_s - _EPS_S):
        hit, st.chord_rep_ts = True, ts
        ops.append(("chord_haptics_up", 10.0) if dpad == 0 else ("chord_haptics_down", -10.0))
    touch = bool(state.buttons_2 & _BTN2_TOUCH)
    if touch and not st.chord_touch:
        hit = True
        ops.append(("chord_toggle_haptics", 0.0))
    if state.buttons_1 & _BTN1_OPT:
        hit = True
        if st.chord_opt_at is None:
            st.chord_opt_at, st.chord_opt_fired = ts, False
        elif not st.chord_opt_fired and (ts - st.chord_opt_at) >= _CHORD_BT_HOLD_S - _EPS_S:
            st.chord_opt_fired = True
            ops.append(("chord_bt_disconnect", 0.0))
    else:
        st.chord_opt_at, st.chord_opt_fired = None, False
    if hit:
        st.mute_long_fired = True
        st.mute_at = ts if st.mute_at is None else st.mute_at
    st.chord_dpad, st.chord_touch = dpad, touch


__all__ = [
    "AUTOSTART_REG_PATH",
    "AUTOSTART_VALUE_NAME",
    "STARTUP_APPROVED_REG_PATH",
    "_dedupe_conflict_items",
    "_deferral_reason",
    "_device_matches_identity",
    "_extract_autostart_exe_and_port",
    "_load_winreg",
    "_norm_id_hex",
    "_require_bool",
    "_require_pct",
    "_scale_force",
    "_serialize_conflict_item",
    "_validate_autostart_executable",
    "_validate_now",
    "build_autostart_command",
    "disarm_multi_pad_secondary_slots",
    "filter_hotplug_candidates",
    "get_autostart_audit",
    "get_autostart_enabled",
    "plan_p10_chords",
    "scale_trigger_effect",
    "set_autostart_enabled",
]
