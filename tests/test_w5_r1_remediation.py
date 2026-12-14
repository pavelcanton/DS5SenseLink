"""Wave 5 R1 Remediation TDD suite: health_bench cache perf & AST mutation killers."""

from __future__ import annotations

import pytest
from aiohttp.test_utils import make_mocked_request
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import haptics
from dualsense_bridge.core import health_bench
from dualsense_bridge.core._runtime._config_backup import _diff_id_sets
from dualsense_bridge.doctor import _scrub
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.web import http_utils


@allow_mock("WAIVER-115")
@pytest.mark.unit
def test_w5_r1_health_bench_evaluate_summary_caches_scrub_and_invalidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """W5-6-PERF-001: evaluate_summary caches scrubbed advice, returns copies, & invalidates."""
    bench = health_bench.ControllerHealthBench()
    calls = 0
    orig_scrub = health_bench._scrub_passport_text

    def _counting_scrub(value: str, *, max_len: int = 160) -> str:
        nonlocal calls
        calls += 1
        return orig_scrub(value, max_len=max_len)

    monkeypatch.setattr(health_bench, "_scrub_passport_text", _counting_scrub)

    m1, g1, a1 = bench.evaluate_summary(connection_mode="usb")
    first_calls = calls
    assert first_calls > 0 and g1 == "insufficient_data" and len(a1) >= 1

    # Repeated calls with same state hit cache (0 additional scrub calls)
    for _ in range(10):
        m2, g2, a2 = bench.evaluate_summary(connection_mode="usb")
        assert g2 == g1 and a2 == a1 and m2 == m1
    assert calls == first_calls

    # Returned copies must be isolated from internal cache
    a1.append("mutated_caller_list")
    m1["sample_count"] = 9999
    m3, _g3, a3 = bench.evaluate_summary(connection_mode="usb")
    assert "mutated_caller_list" not in a3
    assert m3["sample_count"] == 0

    # Changing USERNAME env invalidates scrub cache cleanly
    monkeypatch.setenv("USERNAME", "DistinctTestUser42")
    _m4, _g4, _a4 = bench.evaluate_summary(connection_mode="usb")
    assert calls > first_calls

    # Recording a sample updates metrics & invalidates summary cache
    prev_calls = calls
    bench.record_sample(InputState(sensor_timestamp=1000), host_monotonic_s=1.0)
    m5, _g5, _a5 = bench.evaluate_summary(connection_mode="usb")
    assert m5["sample_count"] == 1
    # Advice text is unchanged (0/20 intervals), so advice scrub cache avoids re-scrubbing
    assert calls == prev_calls

    bench.reset()
    m6, _g6, _a6 = bench.evaluate_summary(connection_mode="usb")
    assert m6["sample_count"] == 0


@pytest.mark.unit
def test_w5_r1_mutation_killers_config_diff_sec_fetch_site_mac_ipv6_and_clamps() -> None:
    """Kill all 6 AST mutation survivors from W5-8 (CFG-05, WEB-03, SCR-01/03, HAP-01/02)."""
    # MUT-CFG-05: _diff_id_sets removed only populated on mode == 'replace'
    d_rep = _diff_id_sets({"old_a", "keep"}, {"keep", "new_b"}, mode="replace")
    d_mrg = _diff_id_sets({"old_a", "keep"}, {"keep", "new_b"}, mode="merge")
    assert d_rep == {"added": ["new_b"], "updated": ["keep"], "removed": ["old_a"]}
    assert d_mrg == {"added": ["new_b"], "updated": ["keep"], "removed": []}

    # MUT-WEB-03: _check_origin_and_fetch_site enforces Sec-Fetch-Site allowlist
    req_ok1 = make_mocked_request(
        "POST",
        "/api/state",
        headers={
            "Host": "127.0.0.1",
            "Origin": "http://127.0.0.1",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    req_ok2 = make_mocked_request(
        "POST",
        "/api/state",
        headers={
            "Host": "127.0.0.1",
            "Origin": "http://127.0.0.1",
            "Sec-Fetch-Site": "none",
        },
    )
    req_bad = make_mocked_request(
        "POST",
        "/api/state",
        headers={
            "Host": "127.0.0.1",
            "Origin": "http://127.0.0.1",
            "Sec-Fetch-Site": "cross-site",
        },
    )
    assert http_utils._check_origin_and_fetch_site(req_ok1, enforce=True) is None
    assert http_utils._check_origin_and_fetch_site(req_ok2, enforce=True) is None
    err = http_utils._check_origin_and_fetch_site(req_bad, enforce=True)
    assert err is not None and err.status == 403

    # MUT-SCR-01: mask_mac_address masks valid MAC & fail-closed redacts non-MAC
    assert _scrub.mask_mac_address("AA:BB:CC:DD:EE:FF") == "AA:BB:CC:**:**:**"
    assert _scrub.mask_mac_address("not-a-mac-address") == "[REDACTED]"

    # MUT-SCR-03: IPv6 loopback (::1) & unspecified (::) preserved; global IPv6 redacted
    assert "::1" in _scrub.scrub_pii_text("bound on ::1 port 8765")
    assert " :: " in _scrub.scrub_pii_text("listen :: ok")
    red = _scrub.scrub_pii_text("peer 2001:db8:85a3::8a2e:370:7334 connected")
    assert "2001:db8" not in red and "<ip>" in red

    # MUT-HAP-01 & MUT-HAP-02: _clamp_int16 & _clamp_int8 boundary checks
    assert haptics._clamp_int16(0.5) == 16384
    assert haptics._clamp_int16(2.0) == 32767
    assert haptics._clamp_int16(-2.0) == -32767
    assert haptics._clamp_int8(0.5) == 64
    assert haptics._clamp_int8(2.0) == 127
    assert haptics._clamp_int8(-2.0) == -127
