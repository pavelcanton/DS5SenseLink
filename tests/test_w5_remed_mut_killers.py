"""Zero-mock mutation-killer tests for power_guardian.py and doctor/_scrub.py."""

from __future__ import annotations

import os
import pathlib
import re
import types
from typing import Any

import pytest

from dualsense_bridge.core.power_guardian import (
    PowerGuardian,
    PowerGuardianConfig,
    Win32BtDisconnectOps,
)
from dualsense_bridge.doctor import _scrub
from dualsense_bridge.mods._http_safe import _prepare_request_headers, is_global_ip_address
from dualsense_bridge.protocol.reports import InputState, TouchPoint, compute_ds5_dongle_warnings


@pytest.mark.unit
def test_w5r1_power_guardian_int_range_and_stick_delta_killers() -> None:
    """Kill boundary mutants on _require_int_in_range (L51) and _STICK_DELTA (L197-198)."""
    # Exact inclusive low/high bounds in PowerGuardianConfig (L51 LtE->Lt)
    cfg_lo = PowerGuardianConfig(
        eco_battery_threshold_pct=5,
        eco_hysteresis_pct=5,
        eco_motor_power_reduction=0,
    )
    cfg_hi = PowerGuardianConfig(
        eco_battery_threshold_pct=50,
        eco_hysteresis_pct=25,
        eco_motor_power_reduction=0xFF,
    )
    assert cfg_lo.eco_battery_threshold_pct == 5
    assert cfg_lo.eco_hysteresis_pct == 5
    assert cfg_lo.eco_motor_power_reduction == 0
    assert cfg_hi.eco_battery_threshold_pct == 50
    assert cfg_hi.eco_hysteresis_pct == 25
    assert cfg_hi.eco_motor_power_reduction == 0xFF

    # Exact _STICK_DELTA (12) on lx, ly, rx, ry must each trigger user_active=True
    pg = PowerGuardian(PowerGuardianConfig(enabled=True, idle_disarm_seconds=60.0))
    base = InputState(lx=128, ly=128, rx=128, ry=128)
    d0 = pg.evaluate(base, connection_mode="usb", connected=True, now=10.0)
    assert d0.user_active is False and d0.idle_seconds == 0.0

    # +11 (< 12) stays idle on all 4 axes
    sub_delta = InputState(lx=139, ly=139, rx=139, ry=139)
    d_idle = pg.evaluate(sub_delta, connection_mode="usb", connected=True, now=20.0)
    assert d_idle.user_active is False and d_idle.idle_seconds == 10.0

    # Exact +12 on ly (kills M0018 L197)
    d_ly = pg.evaluate(
        InputState(lx=128, ly=140, rx=128, ry=128),
        connection_mode="usb",
        connected=True,
        now=30.0,
    )
    assert d_ly.user_active is True and d_ly.idle_seconds == 0.0

    # Exact +12 on rx (kills M0019 L198)
    d_rx = pg.evaluate(
        InputState(lx=128, ly=140, rx=140, ry=128),
        connection_mode="usb",
        connected=True,
        now=40.0,
    )
    assert d_rx.user_active is True and d_rx.idle_seconds == 0.0

    # Exact +12 on ry (kills M0020 L198)
    d_ry = pg.evaluate(
        InputState(lx=128, ly=140, rx=140, ry=140),
        connection_mode="usb",
        connected=True,
        now=50.0,
    )
    assert d_ry.user_active is True and d_ry.idle_seconds == 0.0


@pytest.mark.unit
def test_w5r1_scrub_boundary_mutation_killers() -> None:
    """Kill surviving mutants in doctor/_scrub.py (L209, L227, L229, L259, L278, L282, L337)."""
    # L209 And->Or: backslash without JSON escape marker must return False
    assert _scrub._has_json_esc(r"C:\Program Files\App") is False
    assert _scrub._has_json_esc("plain text without slashes") is False
    assert _scrub._has_json_esc(r"line1\nline2") is True

    # L227 And->Or & L229 Eq->NotEq: backslash parity at start of string
    assert _scrub._preceded_by_odd_bs(r"\\", 1) is True
    assert _scrub._preceded_by_odd_bs(r"\a", 1) is True
    assert _scrub._preceded_by_odd_bs(r"\\a", 2) is False
    assert _scrub._preceded_by_odd_bs("abc", 0) is False

    # L259 And->Or: cold _HOME_PATTERNS_CACHE (None) must populate cleanly
    prev_cache = _scrub._HOME_PATTERNS_CACHE
    try:
        _scrub._HOME_PATTERNS_CACHE = None
        pats = _scrub._get_home_patterns()
        assert len(pats) >= 1
    finally:
        _scrub._HOME_PATTERNS_CACHE = prev_cache

    # L282 And->Or: forward-slash home path on Windows must still be scrubbed
    home_raw = str(pathlib.Path.home()).rstrip("\\/")
    if len(home_raw) >= 4 and "\\" in home_raw:
        home_fwd = home_raw.replace("\\", "/")
        scrubbed_fwd = _scrub._scrub_home_dir(f"open {home_fwd}/secret.log failed")
        assert "<path>" in scrubbed_fwd and home_fwd.lower() not in scrubbed_fwd.lower()

    # L278 Lt->LtE: 4-character home path (e.g. C:\a) must be scrubbed (not skipped by <= 4)
    prev_up = os.environ.get("USERPROFILE")
    prev_home = os.environ.get("HOME")
    prev_cache2 = _scrub._HOME_PATTERNS_CACHE
    try:
        os.environ["USERPROFILE"] = r"C:\a"
        os.environ["HOME"] = r"C:\a"
        _scrub._HOME_PATTERNS_CACHE = None
        if len(str(pathlib.Path.home()).rstrip("\\/")) == 4:
            res_short = _scrub._scrub_home_dir(r"cfg C:\a\data.json ok")
            assert res_short == "cfg <path> ok"
    finally:
        if prev_up is None:
            os.environ.pop("USERPROFILE", None)
        else:
            os.environ["USERPROFILE"] = prev_up
        if prev_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = prev_home
        _scrub._HOME_PATTERNS_CACHE = prev_cache2

    # L337 Lt->LtE: empty text (cursor == n == 0) must not enter loop or index text[0]
    assert _scrub._scrub_prefix_values("", re.compile(r"$"), use_sep_scan=False) == ""

    # L310 And->Or: angle URL without '>' must still redact credentials (not slice body[:-1])
    assert _scrub.scrub_pii_text("<https://example.comx@host.test") == "<https://<redacted>@host.test"

    # L415 Lt->LtE: _advance_quote_state with end == len(text) must not index text[end]
    assert _scrub._advance_quote_state("abc", 0, 3, (None, "", -1)) == (None, "", -1)


@pytest.mark.unit
def test_w5r1_power_guardian_full_77_mutant_killers() -> None:
    """Kill all 13 remaining non-equivalent mutants in core/power_guardian.py (75/77 raw)."""
    # M0043 L126 LtE->Lt: exact upper bound idle_disarm_seconds == 7200.0 allowed
    cfg_max = PowerGuardianConfig(idle_disarm_seconds=7200.0)
    assert cfg_max.idle_disarm_seconds == 7200.0

    # M0054 L300 Gt->GtE: auto_bt_disconnect_minutes=0 (disabled) must NEVER emit disconnect
    pg_bt0 = PowerGuardian(PowerGuardianConfig(enabled=True, auto_bt_disconnect_minutes=0))
    d_bt0 = pg_bt0.evaluate(InputState(), connection_mode="bluetooth", connected=True, now=10.0)
    assert d_bt0.should_disconnect_bt is False
    d_bt1 = pg_bt0.evaluate(InputState(), connection_mode="bluetooth", connected=True, now=9999.0)
    assert d_bt1.should_disconnect_bt is False

    # M0060 / M0062 L193 NotEq->Eq: identical active TouchPoint must stay idle; deltas wake
    pg_tp = PowerGuardian(PowerGuardianConfig(enabled=True, idle_disarm_seconds=60.0))
    tp_a = TouchPoint(active=True, contact_id=3, x=100, y=200)
    tp_same = TouchPoint(active=True, contact_id=3, x=100, y=200)
    assert pg_tp.evaluate(
        InputState(touch_0=tp_a), connection_mode="usb", connected=True, now=1.0
    ).idle_seconds == 0.0
    d_same = pg_tp.evaluate(
        InputState(touch_0=tp_same), connection_mode="usb", connected=True, now=11.0
    )
    assert d_same.user_active is False and d_same.idle_seconds == 10.0
    assert pg_tp.evaluate(
        InputState(touch_0=TouchPoint(active=True, contact_id=4, x=100, y=200)),
        connection_mode="usb",
        connected=True,
        now=21.0,
    ).user_active is True
    assert pg_tp.evaluate(
        InputState(touch_0=TouchPoint(active=True, contact_id=4, x=100, y=205)),
        connection_mode="usb",
        connected=True,
        now=31.0,
    ).user_active is True

    # M0047 L239 Or->And: disabling auto_eco_throttle_enabled while enabled=True clears eco
    pg_eco = PowerGuardian(
        PowerGuardianConfig(
            enabled=True, auto_eco_throttle_enabled=True, eco_battery_threshold_pct=20
        )
    )
    d_eco = pg_eco.evaluate(
        InputState(battery_percent=15, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=5.0,
    )
    assert d_eco.eco_active is True
    st_eco = pg_eco.update_config({"auto_eco_throttle_enabled": False})
    assert st_eco["eco_active"] is False
    assert st_eco["last_decision"]["eco_active"] is False

    # M0032/M0033/M0034/M0035/M0036/M0051/M0052: low-battery heartbeat exact bounds & resets
    pg_hb = PowerGuardian(
        PowerGuardianConfig(enabled=True, low_battery_heartbeat_enabled=True)
    )
    assert pg_hb.evaluate(
        InputState(battery_percent=5, battery_status="unknown"),
        connection_mode="bluetooth",
        connected=True,
        now=1.0,
    ).low_battery_heartbeat_tier is None
    assert pg_hb.evaluate(
        InputState(battery_percent=80, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=2.0,
    ).low_battery_heartbeat_tier is None
    # Exact 15% triggers tier 10 once, repeat returns None (kills M0052, M0036)
    assert pg_hb.evaluate(
        InputState(battery_percent=15, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=3.0,
    ).low_battery_heartbeat_tier == 10
    assert pg_hb.evaluate(
        InputState(battery_percent=15, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=4.0,
    ).low_battery_heartbeat_tier is None
    # Exact 20% resets _hb_10 so 15% triggers tier 10 again (kills M0033)
    assert pg_hb.evaluate(
        InputState(battery_percent=20, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=5.0,
    ).low_battery_heartbeat_tier is None
    assert pg_hb.evaluate(
        InputState(battery_percent=15, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=6.0,
    ).low_battery_heartbeat_tier == 10
    # Exact 5% triggers tier 5 once, repeat returns None (kills M0051, M0035)
    assert pg_hb.evaluate(
        InputState(battery_percent=5, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=7.0,
    ).low_battery_heartbeat_tier == 5
    assert pg_hb.evaluate(
        InputState(battery_percent=5, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=8.0,
    ).low_battery_heartbeat_tier is None
    # Exact 10% resets _hb_5 so 5% triggers tier 5 again (kills M0034)
    assert pg_hb.evaluate(
        InputState(battery_percent=10, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=9.0,
    ).low_battery_heartbeat_tier is None
    assert pg_hb.evaluate(
        InputState(battery_percent=5, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=10.0,
    ).low_battery_heartbeat_tier == 5

    # M0039 L400 And->Or: find_next_radio ok=False with stray handle must close handle & return None
    closed_handles: list[int] = []

    def _find_next_radio(_fh: Any, radio_ptr: Any) -> int:
        radio_ptr._obj.value = 0x1234
        return 0

    def _close_handle(handle: Any) -> int:
        closed_handles.append(int(handle.value))
        return 1

    ops = Win32BtDisconnectOps(
        bthprops=types.SimpleNamespace(BluetoothFindNextRadio=_find_next_radio),
        kernel32=types.SimpleNamespace(CloseHandle=_close_handle),
        get_last_error=lambda: 259,
    )
    rh, err = ops.find_next_radio(0x5678)
    assert rh is None and err == 259
    assert closed_handles == [0x1234]


@pytest.mark.unit
def test_w5r1_http_safe_and_reports_remaining_mutant_killers() -> None:
    """Kill remaining mutants in mods/_http_safe.py (L68, L202, L210) and reports.py (L906)."""
    # _http_safe.py L68: 6to4 IPv6 embedding public vs private IPv4 (2002::/16)
    assert is_global_ip_address("2002:0101:0101::1") is False  # 6to4 is_global=False in stdlib
    assert is_global_ip_address("2002:0a00:0001::1") is False  # 6to4 private 10.0.0.1

    # _http_safe.py L202 & L210: non-str key/val rejected; explicit Accept-Encoding preserved
    bad_key_hdrs: Any = {123: "val"}
    with pytest.raises(ValueError, match="unsafe HTTP request header"):
        _prepare_request_headers(bad_key_hdrs)
    bad_val_hdrs: Any = {"X-Test": 123}
    with pytest.raises(ValueError, match="unsafe HTTP request header"):
        _prepare_request_headers(bad_val_hdrs)
    assert _prepare_request_headers({"X-Test": "ok"})["Accept-Encoding"] == "identity"
    preserved = _prepare_request_headers({"accept-encoding": "gzip"})
    assert preserved == {"accept-encoding": "gzip"}

    # protocol/reports.py L906 And->Or: lock_volume=None must NOT crash or emit warning
    assert compute_ds5_dongle_warnings(lock_volume=None) == ()
    assert compute_ds5_dongle_warnings(lock_volume=0) == ()
    assert compute_ds5_dongle_warnings(lock_volume=1) == ("DONGLE_LOCK_VOLUME",)
