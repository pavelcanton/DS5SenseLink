"""Stage 2A P41B_DOCTOR_PII Round 49 1:1 disjoint TDD regression tests (zero mocks)."""

from __future__ import annotations

import time

from dualsense_bridge.doctor import _scrub
from dualsense_bridge.web.http_utils import sanitize_error_message


def test_p41b_r49_perf_002_linear_ipv6_colon_hex_and_hid_dump_no_backtracking() -> None:
    """PERF-002: Long colon-hex dumps & DualSense 64-byte HID logs scrub linearly (< 50ms)."""
    aa_48k = "AA:" * 16_000
    t0 = time.perf_counter()
    _ = _scrub.scrub_hw_net_and_env_pii(aa_48k)
    dt_hw = time.perf_counter() - t0
    assert dt_hw < 0.03, f"scrub_hw_net_and_env_pii regressed on 48KB colon-hex: {dt_hw:.4f}s"

    t1 = time.perf_counter()
    _ = sanitize_error_message(ValueError(aa_48k))
    dt_err = time.perf_counter() - t1
    assert dt_err < 0.04, f"sanitize_error_message exceeded 40ms on 48KB colon-hex: {dt_err:.4f}s"

    hid_line = ":".join(f"{i:02x}" for i in range(64)) + "\n"
    hid_128k = hid_line * 680
    t2 = time.perf_counter()
    _ = _scrub.scrub_pii_text(hid_128k)
    dt_hid = time.perf_counter() - t2
    assert dt_hid < 0.20, f"128KiB 64-byte HID hex dump stalled: {dt_hid:.4f}s"

    quad_50k = "2001:" * 10_000
    t3 = time.perf_counter()
    _ = _scrub.scrub_hw_net_and_env_pii(quad_50k)
    dt_quad = time.perf_counter() - t3
    assert dt_quad < 0.03, f"4-hex colon flood stalled: {dt_quad:.4f}s"


def test_p41b_r49_sec_004_ipv6_still_scrubbed_adjacent_to_long_colon_hex_dumps() -> None:
    """SEC-004: IPv6 addresses adjacent to or following long colon-hex dumps still scrub cleanly."""
    dump = ":".join(f"{i:02x}" for i in range(64))
    sample = f"HID_RAW {dump} peer=2001:db8:1:2:3:4:5:6:8080 next=fe80::1%eth0"
    out = _scrub.scrub_pii_text(sample)
    assert "2001:db8" not in out and "fe80::1" not in out
    assert "peer=<ip>:8080" in out and "next=<ip>" in out

    joined = ("AA:" * 40) + "2001:db8::1"
    out_joined = _scrub.scrub_pii_text(joined)
    assert "2001:db8::1" not in out_joined and "<ip>" in out_joined

    assert _scrub.scrub_pii_text("2001:db8:1:2:3:4:5:6:aa:bb:cc:dd:ee:ff:8080") == "<ip>:<mac>:8080"
    assert _scrub.scrub_pii_text("aa:bb:cc:dd:ee:ff:2001:db8:1:2:3:4:5:6") == "<mac>:<ip>"
