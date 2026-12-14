"""Zero-mock mutation-killer tests for power_guardian.py and doctor/_scrub.py."""

from __future__ import annotations

import os
import pathlib
import re

import pytest

from dualsense_bridge.core.power_guardian import PowerGuardian, PowerGuardianConfig
from dualsense_bridge.doctor import _scrub
from dualsense_bridge.protocol.reports import InputState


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
