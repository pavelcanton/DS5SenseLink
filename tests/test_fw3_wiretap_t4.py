"""Hard-oracle tests for Feature Wave 3 Track 2: F8 BridgeWiretap & T4 Trigger VCM Detents."""

from __future__ import annotations

import ast
import json
import math
import pathlib
import random
import threading
import time
from typing import Any, cast

import pytest

from dualsense_bridge.core import trigger_detents, wiretap
from dualsense_bridge.core.trigger_detents import (
    DetentTickResult,
    TriggerDetentConfig,
    TriggerVcmDetentSynthesizer,
)
from dualsense_bridge.core.wiretap import (
    VALID_WIRETAP_CHANNELS,
    BridgeWiretap,
    WiretapEvent,
    _finite_float,
    _scrub_wiretap_text,
)
from dualsense_bridge.protocol.constants import (
    BT_HAPTICS_TLV_PAYLOAD_SIZE,
    BT_SPEAKER_OPUS_PAYLOAD_SIZE,
    USB_AUDIO_SAMPLE_RATE,
    LedBrightness,
    MuteLedMode,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_audio_sync,
    build_bt_haptics_report,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect

pytestmark = pytest.mark.unit

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
_WIRETAP_PATH = _REPO_ROOT / "src" / "dualsense_bridge" / "core" / "wiretap.py"
_DETENTS_PATH = _REPO_ROOT / "src" / "dualsense_bridge" / "core" / "trigger_detents.py"
_ALLOWED_SECTIONS: frozenset[str] = frozenset(
    {
        "report_id",
        "valid_flags",
        "rumble",
        "audio_mixer",
        "triggers_r2",
        "triggers_l2",
        "leds",
        "bt_crc32",
        "other",
    }
)


def _oracle_damped_sinusoid(
    amplitude: float,
    pulse_hz: float,
    pulse_ms: float,
    sample_index: int,
    sample_rate: int = USB_AUDIO_SAMPLE_RATE,
) -> float:
    """Independent first-principles VCM micro-detent waveform oracle."""
    duration_s = pulse_ms / 1000.0
    t = sample_index / sample_rate
    if t >= duration_s - 1e-12:
        return 0.0
    decay = 5.0 / duration_s
    return math.tanh(amplitude * math.exp(-decay * t) * math.sin(2.0 * math.pi * pulse_hz * t))


def _ast_max_nesting(node: ast.AST, depth: int = 0) -> int:
    control_nodes = (
        ast.If,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.With,
        ast.AsyncWith,
        ast.Try,
        ast.Match,
    )
    best = depth
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        next_depth = depth + 1 if isinstance(child, control_nodes) else depth
        best = max(best, _ast_max_nesting(child, next_depth))
    return best


# =============================================================================
# 1. F8 BRIDGE WIRETAP (core/wiretap.py)
# =============================================================================


class TestBridgeWiretap:
    def test_disabled_fast_path_toggle_and_clear_preserves_monotonic_seq(self) -> None:
        wt = BridgeWiretap(max_events=20, enabled=False)
        assert wt.is_enabled is False

        # O(1) disabled fast path ignores all channels (even with unvalidated/mutable inputs)
        buf = bytearray(build_usb_output_report(OutputCommand()))
        snap_before = bytes(buf)
        assert wt.record_arbitration(
            source="profile",
            label="FPS",
            l2_mode="off",
            r2_mode="weapon",
            motor_left=0,
            motor_right=0,
            lightbar_rgb=None,
            yield_active=False,
            now=1.0,
        ) is None
        assert wt.record_hid_output(buf, wire_mode="usb", now=1.1) is None
        assert wt.record_dsx_packet(
            instruction_count=2, instruction_types=[1, 2], applied=2, errors=0, now=1.2
        ) is None
        assert bytes(buf) == snap_before
        st = wt.get_status()
        assert st == {
            "enabled": False,
            "max_events": 20,
            "buffered_count": 0,
            "latest_seq": 0,
            "counts_by_channel": {"arbitration": 0, "hid_diff": 0, "dsx_packet": 0},
            "dropped_total": 0,
        }

        # Enable -> emits; disable -> clears dedup baselines; re-enable -> fresh baseline emits
        assert wt.set_enabled(True) is True
        assert wt.is_enabled is True
        e1 = wt.record_arbitration(
            source="profile",
            label="FPS",
            l2_mode="off",
            r2_mode="weapon",
            motor_left=10,
            motor_right=20,
            lightbar_rgb=(1, 2, 3),
            yield_active=False,
            now=2.0,
        )
        assert e1 is not None and e1.seq == 1
        assert wt.record_arbitration(
            source="profile",
            label="FPS",
            l2_mode="off",
            r2_mode="weapon",
            motor_left=10,
            motor_right=20,
            lightbar_rgb=(1, 2, 3),
            yield_active=False,
            now=2.1,
        ) is None

        assert wt.set_enabled(False) is False
        assert wt.set_enabled(True) is True
        e2 = wt.record_arbitration(
            source="profile",
            label="FPS",
            l2_mode="off",
            r2_mode="weapon",
            motor_left=10,
            motor_right=20,
            lightbar_rgb=(1, 2, 3),
            yield_active=False,
            now=3.0,
        )
        assert e2 is not None and e2.seq == 2

        # clear() resets buffer/counts/dropped/baselines while preserving monotonic _seq
        wt.clear()
        st_cleared = wt.get_status()
        assert st_cleared["buffered_count"] == 0
        assert st_cleared["dropped_total"] == 0
        assert st_cleared["counts_by_channel"] == {
            "arbitration": 0,
            "hid_diff": 0,
            "dsx_packet": 0,
        }
        assert st_cleared["latest_seq"] == 2
        e3 = wt.record_arbitration(
            source="profile",
            label="FPS",
            l2_mode="off",
            r2_mode="weapon",
            motor_left=10,
            motor_right=20,
            lightbar_rgb=(1, 2, 3),
            yield_active=False,
            now=4.0,
        )
        assert e3 is not None and e3.seq == 3

    def test_ring_buffer_eviction_dropped_total_and_pagination(self) -> None:
        wt = BridgeWiretap(max_events=10, enabled=True)
        for i in range(18):
            if i % 3 == 0:
                wt.record_arbitration(
                    source="profile",
                    label=f"L{i}",
                    l2_mode="off",
                    r2_mode="off",
                    motor_left=i,
                    motor_right=0,
                    lightbar_rgb=None,
                    yield_active=False,
                    now=10.0 + i,
                )
            elif i % 3 == 1:
                pkt = bytearray(build_usb_output_report(OutputCommand(motor_left=i)))
                wt.record_hid_output(pkt, wire_mode="usb", now=10.0 + i)
            else:
                wt.record_dsx_packet(
                    instruction_count=1,
                    instruction_types=[i],
                    applied=1,
                    errors=0,
                    now=10.0 + i,
                )

        status = wt.get_status()
        assert status["buffered_count"] == 10
        assert status["dropped_total"] == 8
        assert status["latest_seq"] == 18
        assert status["counts_by_channel"] == {
            "arbitration": 6,
            "hid_diff": 6,
            "dsx_packet": 6,
        }
        assert sum(status["counts_by_channel"].values()) == (
            status["buffered_count"] + status["dropped_total"]
        )

        # since_seq == 0 returns latest `limit` events in chronological order
        latest3 = wt.get_events(limit=3)
        assert [e["seq"] for e in latest3] == [16, 17, 18]
        # since_seq > 0 returns FIRST `limit` matching events after since_seq
        after10 = wt.get_events(since_seq=10, limit=3)
        assert [e["seq"] for e in after10] == [11, 12, 13]
        # channel filter + limit == 0
        dsx_only = wt.get_events(channel="dsx_packet", since_seq=0, limit=50)
        assert all(e["channel"] == "dsx_packet" for e in dsx_only)
        assert [e["seq"] for e in dsx_only] == [9, 12, 15, 18]
        assert wt.get_events(limit=0) == []

    def test_arbitration_dedup_emits_on_every_single_tracked_field_change(self) -> None:
        wt = BridgeWiretap(max_events=50, enabled=True)
        base: dict[str, Any] = {
            "source": "profile",
            "label": "Default",
            "l2_mode": "off",
            "r2_mode": "off",
            "motor_left": 0,
            "motor_right": 0,
            "lightbar_rgb": (10, 20, 30),
            "yield_active": False,
        }
        first = wt.record_arbitration(**base)
        assert first is not None and first.seq == 1
        assert wt.record_arbitration(**base) is None

        mutations: list[tuple[str, Any]] = [
            ("source", "dsx"),
            ("label", "Game"),
            ("l2_mode", "feedback"),
            ("r2_mode", "weapon"),
            ("motor_left", 64),
            ("motor_right", 128),
            ("lightbar_rgb", (255, 0, 128)),
            ("lightbar_rgb", None),
            ("yield_active", True),
        ]
        cur = dict(base)
        for idx, (field, new_val) in enumerate(mutations, start=2):
            cur[field] = new_val
            ev = wt.record_arbitration(**cur, now=float(idx))
            assert ev is not None, f"Changing {field!r} -> {new_val!r} must emit"
            assert ev.seq == idx
            assert wt.record_arbitration(**cur, now=float(idx) + 0.1) is None

    def test_hid_usb_and_bt_exact_byte_diff_sections_and_layout_switches(self) -> None:
        wt = BridgeWiretap(max_events=100, enabled=True)

        # --- USB 0x02 (48B, common_offset = 1) ---
        base_cmd = OutputCommand()
        usb_base = bytearray(build_usb_output_report(base_cmd))
        ev0 = wt.record_hid_output(usb_base, wire_mode="usb", note="initial", now=1.0)
        assert ev0 is not None
        assert ev0.details["baseline"] is True
        assert ev0.details["diffs"] == [] and ev0.details["total_changed_bytes"] == 0
        # Identical packet -> skipped
        assert wt.record_hid_output(memoryview(usb_base), wire_mode="usb", now=1.1) is None
        # Mutating caller buffer after recording MUST NOT corrupt baseline!
        usb_base[45] = 0xAA
        assert (
            wt.record_hid_output(build_usb_output_report(base_cmd), wire_mode="usb", now=1.2)
            is None
        )

        rich_cmd = OutputCommand(
            left_trigger=TriggerEffect(mode="feedback", position=2, strength=5),
            right_trigger=TriggerEffect(mode="weapon", position=2, end_position=6, strength=6),
            motor_left=90,
            motor_right=45,
            enable_rumble=True,
            preserve_audio_haptics=True,
            headphone_volume=80,
            speaker_volume=120,
            mic_volume=32,
            audio_control=0x20,
            audio_control2=0x01,
            motor_power_reduction=0x11,
            mute_led=MuteLedMode.ON,
            lightbar_fade_out=True,
            led_brightness=LedBrightness.LOW,
            player_leds=0x05,
            lightbar_rgb=(11, 22, 33),
        )
        usb_rich = build_usb_output_report(rich_cmd)
        ev_usb = wt.record_hid_output(usb_rich, wire_mode="usb", now=2.0)
        assert ev_usb is not None and ev_usb.details["baseline"] is False
        by_off = {d["offset"]: d for d in ev_usb.details["diffs"]}
        assert by_off[1]["section"] == "valid_flags"  # common[0]
        assert by_off[2]["section"] == "valid_flags"  # common[1]
        assert by_off[3]["section"] == "rumble"  # common[2]
        assert by_off[4]["section"] == "rumble"  # common[3]
        assert by_off[5]["section"] == "audio_mixer"  # common[4]
        assert by_off[6]["section"] == "audio_mixer"  # common[5]
        assert by_off[7]["section"] == "audio_mixer"  # common[6]
        assert by_off[8]["section"] == "audio_mixer"  # common[7]
        assert by_off[9]["section"] == "leds"  # common[8] mute_led
        assert by_off[11]["section"] == "triggers_r2"  # common[10]
        assert by_off[22]["section"] == "triggers_l2"  # common[21]
        assert by_off[37]["section"] == "rumble"  # common[36] motor_power_reduction
        assert by_off[38]["section"] == "audio_mixer"  # common[37] audio_control2
        assert by_off[39]["section"] == "valid_flags"  # common[38] flag2
        assert by_off[42]["section"] == "leds"  # common[41] lightbar_setup
        assert by_off[43]["section"] == "leds"  # common[42] led_brightness
        assert by_off[44]["section"] == "leds"  # common[43] player_leds
        assert by_off[45]["section"] == "leds"  # common[44] R
        assert by_off[46]["section"] == "leds"  # common[45] G
        assert by_off[47]["section"] == "leds"  # common[46] B
        assert by_off[45]["old"] == "0x00" and by_off[45]["new"] == "0x0B"
        assert all(d["section"] in _ALLOWED_SECTIONS for d in ev_usb.details["diffs"])

        # --- BT 0x31 unsized (78B, common_offset = 3) ---
        bt31_a = build_bt_output_report(base_cmd, seq=0, report_id=0x31)
        bt31_b = build_bt_output_report(
            OutputCommand(lightbar_rgb=(255, 128, 64), motor_left=77, enable_rumble=True),
            seq=1,
            report_id=0x31,
        )
        assert wt.record_hid_output(bt31_a, wire_mode="bluetooth", now=3.0) is not None
        ev_bt31 = wt.record_hid_output(bt31_b, wire_mode="bluetooth", now=3.1)
        assert ev_bt31 is not None
        bt31_map = {d["offset"]: d["section"] for d in ev_bt31.details["diffs"]}
        assert bt31_map[1] == "other"  # seq byte
        assert bt31_map[3] == "valid_flags"  # common[0]
        assert bt31_map[4] == "valid_flags"  # common[1]
        assert bt31_map[6] == "rumble"  # common[3] motor_left
        assert bt31_map[47] == "leds"  # common[44] R
        assert bt31_map[48] == "leds"  # common[45] G
        assert bt31_map[49] == "leds"  # common[46] B
        for crc_off in range(74, 78):
            if crc_off in bt31_map:
                assert bt31_map[crc_off] == "bt_crc32"
        assert any(off >= 74 for off in bt31_map)

        # --- BT 0x32 haptics TLV (142B) & BT 0x36 sized state + audio/haptics/opus (398B) ---
        hap_a = build_bt_haptics_report(0, 1, bytes(BT_HAPTICS_TLV_PAYLOAD_SIZE))
        hap_b = build_bt_haptics_report(1, 2, bytes([0x55]) * BT_HAPTICS_TLV_PAYLOAD_SIZE)
        assert wt.record_hid_output(hap_a, wire_mode="bluetooth", now=4.0) is not None
        ev_hap = wt.record_hid_output(hap_b, wire_mode="bluetooth", now=4.1)
        assert ev_hap is not None
        assert ev_hap.details["truncated"] is True
        assert len(ev_hap.details["diffs"]) == 32
        assert ev_hap.details["total_changed_bytes"] >= 66  # seq + counter + 64B + crc
        assert any(d["section"] == "audio_mixer" for d in ev_hap.details["diffs"])

        # Layout switch back to unchanged bt31_b MUST emit (report_id/length changed), then skip
        ev_sw = wt.record_hid_output(bt31_b, wire_mode="bluetooth", now=4.2)
        assert ev_sw is not None and ev_sw.details["layout_changed"] is True
        assert ev_sw.details["total_changed_bytes"] == 0
        assert wt.record_hid_output(bt31_b, wire_mode="bluetooth", now=4.3) is None

        # BT 0x36 with audio_sync + sized state TLV + haptics + speaker opus
        bt36_a = build_bt_output_report(
            base_cmd,
            seq=0,
            report_id=0x36,
            audio_sync=build_bt_audio_sync(1),
            haptics_tlv_64b=bytes(BT_HAPTICS_TLV_PAYLOAD_SIZE),
            speaker_opus_200b=bytes(BT_SPEAKER_OPUS_PAYLOAD_SIZE),
            include_state=True,
        )
        bt36_b = build_bt_output_report(
            OutputCommand(right_trigger=TriggerEffect(mode="feedback", position=1, strength=4)),
            seq=0,
            report_id=0x36,
            audio_sync=build_bt_audio_sync(2),
            haptics_tlv_64b=bytes([0x01]) + bytes(BT_HAPTICS_TLV_PAYLOAD_SIZE - 1),
            speaker_opus_200b=bytes([0x02]) + bytes(BT_SPEAKER_OPUS_PAYLOAD_SIZE - 1),
            include_state=True,
        )
        assert wt.record_hid_output(bt36_a, wire_mode="bt", now=5.0) is not None
        ev_bt36 = wt.record_hid_output(bt36_b, wire_mode="bt", now=5.1)
        assert ev_bt36 is not None
        bt36_secs = {d["offset"]: d["section"] for d in ev_bt36.details["diffs"]}
        assert bt36_secs[10] == "audio_mixer"  # audio_sync counter byte
        assert bt36_secs[13] == "valid_flags"  # sized state common[0]
        assert bt36_secs[23] == "triggers_r2"  # sized state common[10]
        assert bt36_secs[78] == "audio_mixer"  # haptics payload byte 0
        assert bt36_secs[144] == "audio_mixer"  # speaker opus payload byte 0
        assert any(off >= 394 and sec == "bt_crc32" for off, sec in bt36_secs.items())

        # --- BT 0x31 sized TLV (78B, buf[2] == 0x90 -> common_offset = 4) ---
        bt31_sz_a = bytearray(78)
        bt31_sz_a[0], bt31_sz_a[2], bt31_sz_a[3] = 0x31, 0x90, 63
        bt31_sz_b = bytearray(bt31_sz_a)
        bt31_sz_b[4] = 0x05  # common[0] valid_flags
        bt31_sz_b[48] = 0xFF  # common[44] leds R
        bt31_sz_b[77] = 0xAB  # bt_crc32
        assert wt.record_hid_output(bt31_sz_a, wire_mode="bt_sz", now=5.5) is not None
        ev_bt31_sz = wt.record_hid_output(bt31_sz_b, wire_mode="bt_sz", now=5.6)
        assert ev_bt31_sz is not None
        sz_secs = {d["offset"]: d["section"] for d in ev_bt31_sz.details["diffs"]}
        assert sz_secs == {4: "valid_flags", 48: "leds", 77: "bt_crc32"}

        # --- BT 0x39 (547B with 0x16 headset TLV + speaker + state + CRC32) ---
        bt39_a = build_bt_output_report(
            base_cmd,
            seq=0,
            report_id=0x39,
            audio_sync=build_bt_audio_sync(1),
            speaker_opus_200b=bytes(BT_SPEAKER_OPUS_PAYLOAD_SIZE),
            headset_opus_200b=bytes(BT_SPEAKER_OPUS_PAYLOAD_SIZE),
            include_state=True,
        )
        bt39_b = build_bt_output_report(
            OutputCommand(left_trigger=TriggerEffect(mode="feedback", position=1, strength=3)),
            seq=0,
            report_id=0x39,
            audio_sync=build_bt_audio_sync(1),
            speaker_opus_200b=bytes(BT_SPEAKER_OPUS_PAYLOAD_SIZE),
            headset_opus_200b=bytes([0x09]) + bytes(BT_SPEAKER_OPUS_PAYLOAD_SIZE - 1),
            include_state=True,
        )
        assert len(bt39_a) == 547
        assert wt.record_hid_output(bt39_a, wire_mode="bt39", now=6.0) is not None
        ev_bt39 = wt.record_hid_output(bt39_b, wire_mode="bt39", now=6.1)
        assert ev_bt39 is not None
        bt39_secs = {d["offset"]: d["section"] for d in ev_bt39.details["diffs"]}
        assert bt39_secs[13] == "valid_flags"  # sized state common[0]
        assert bt39_secs[34] == "triggers_l2"  # sized state common[21]
        assert bt39_secs[280] == "audio_mixer"  # 0x16 headset TLV payload byte 0
        assert any(off >= 543 and sec == "bt_crc32" for off, sec in bt39_secs.items())

        # --- Truncated BT 0x31 (50..53B) MUST NOT clobber trailing 4B bt_crc32 with leds ---
        for trunc_len in (50, 51, 52, 53):
            tr_a = bytearray(trunc_len)
            tr_a[0], tr_a[2] = 0x31, 0x10
            tr_b = bytearray(tr_a)
            tr_b[3] = 0x01  # common[0] valid_flags
            for crc_i in range(trunc_len - 4, trunc_len):
                tr_b[crc_i] = 0xEE
            mode_k = f"bt_tr_{trunc_len}"
            wt.record_hid_output(tr_a, wire_mode=mode_k, now=7.0)
            ev_tr = wt.record_hid_output(tr_b, wire_mode=mode_k, now=7.1)
            assert ev_tr is not None
            tr_secs = {d["offset"]: d["section"] for d in ev_tr.details["diffs"]}
            assert tr_secs[3] == "valid_flags"
            for crc_i in range(trunc_len - 4, trunc_len):
                assert tr_secs[crc_i] == "bt_crc32"

    def test_hid_short_empty_unknown_and_bounded_caches_under_fuzz(self) -> None:
        wt = BridgeWiretap(max_events=50, enabled=True)
        # Empty 0-byte packet
        ev_empty = wt.record_hid_output(b"", wire_mode="usb", now=1.0)
        assert ev_empty is not None
        assert ev_empty.details["report_id"] is None and ev_empty.details["length"] == 0
        assert wt.record_hid_output(b"", wire_mode="usb", now=1.1) is None

        # Unknown report ID & short packets (1B, 4B BT, 5B BT, malformed TLV)
        assert wt.record_hid_output(b"\x99\x01\x02", wire_mode="unknown", now=2.0) is not None
        ev_unk = wt.record_hid_output(b"\x88\x01\x03", wire_mode="unknown", now=2.1)
        assert ev_unk is not None
        unk_map = {d["offset"]: d["section"] for d in ev_unk.details["diffs"]}
        assert unk_map == {0: "report_id", 2: "other"}

        # 4B BT (no CRC because len < 5) vs 5B BT (trailing 4B CRC)
        wt.record_hid_output(b"\x31\x00\x00\x00", wire_mode="bluetooth", now=3.0)
        ev_4b = wt.record_hid_output(b"\x31\x00\x00\x01", wire_mode="bluetooth", now=3.1)
        assert ev_4b is not None and ev_4b.details["diffs"][0]["section"] == "other"

        wt.record_hid_output(b"\x31\x00\x00\x00\x00", wire_mode="bluetooth", now=3.2)
        ev_5b = wt.record_hid_output(b"\x31\x00\x00\x00\x01", wire_mode="bluetooth", now=3.3)
        assert ev_5b is not None and ev_5b.details["diffs"][0]["section"] == "bt_crc32"

        # Duplicate state TLV in crafted BT packet (keeps first common_offset) + bad len TLV
        crafted_a = bytearray(130)
        crafted_a[0] = 0x32
        crafted_a[2], crafted_a[3] = 0x90, 47  # first state TLV
        crafted_a[51], crafted_a[52] = 0x90, 47  # second state TLV
        crafted_a[100], crafted_a[101] = 0x91, 200  # overflows body -> stops cleanly
        crafted_b = bytearray(crafted_a)
        crafted_b[4] = 0x01  # first state common[0]
        crafted_b[53] = 0x01  # second state byte -> other
        wt.record_hid_output(crafted_a, wire_mode="bt", now=4.0)
        ev_dup = wt.record_hid_output(crafted_b, wire_mode="bt", now=4.1)
        assert ev_dup is not None
        dup_map = {d["offset"]: d["section"] for d in ev_dup.details["diffs"]}
        assert dup_map[4] == "valid_flags" and dup_map[53] == "other"

        # Fuzz 60 distinct lengths and 60 distinct wire_modes -> caches MUST stay <= 16
        for i in range(60):
            wt.record_hid_output(bytes([0x02] + [i & 0xFF] * (i + 1)), wire_mode=f"mode_{i}")
        assert len(wt._hid_baselines) <= 16
        assert len(wt._hid_last_meta) <= 16

    def test_dsx_cap_pii_scrubbing_copy_isolation_and_json_safety(self) -> None:
        wt = BridgeWiretap(max_events=50, enabled=True)

        # DSX 16-type exact boundary vs 17+ truncation
        ev16 = wt.record_dsx_packet(
            instruction_count=16,
            instruction_types=list(range(16)),
            applied=16,
            errors=0,
            now=1.0,
        )
        assert ev16 is not None
        assert ev16.details["types_truncated"] is False
        assert ev16.details["instruction_types"] == list(range(16))

        poison_note = (
            r"peer 192.168.1.42 127.0.0.1:6969 ::1 fe80::1 [2001:db8::1] [2001:db8::1]:6969 "
            r"::ffff:10.0.0.5 2001:0db8:0000:0000:0000:ff00:0042:8329 "
            r"AA:BB:CC:DD:EE:FF 11-22-33-44-55-66 mac=AABBCCDDEEFF "
            r"C:\Users\Alice\secret.txt \\FILESRV\share\priv /Users/bob/key /home/carol/id "
            r"%USERPROFILE%\cfg file:///tmp/a ~/priv $HOME/tok ${HOME}/k "
            "ctrl\x00\x07\x1b\r\n\t\x7fend"
        )
        ev17 = wt.record_dsx_packet(
            instruction_count=20,
            instruction_types=list(range(20)),
            applied=18,
            errors=2,
            note=poison_note,
            now=2.0,
        )
        assert ev17 is not None
        assert ev17.details["types_truncated"] is True
        assert ev17.details["instruction_types"] == list(range(16))
        assert len(ev17.details["note"]) <= 256
        assert len(ev17.summary) <= 256

        # Test PII scrubbing on individual tokens (so truncation doesn't mask anything!)
        tokens_and_expected = [
            ("192.168.1.42", "<ip>"),
            ("127.0.0.1:6969", "<ip>"),
            ("::1", "<ip>"),
            ("fe80::1", "<ip>"),
            ("[2001:db8::1]", "<ip>"),
            ("[2001:db8::1]:6969", "<ip>"),
            ("::ffff:10.0.0.5", "<ip>"),
            ("2001:0db8:0000:0000:0000:ff00:0042:8329", "<ip>"),
            ("AA:BB:CC:DD:EE:FF", "<mac>"),
            ("11-22-33-44-55-66", "<mac>"),
            ("mac=AABBCCDDEEFF", "<mac>"),
            ("mac_address=AABBCCDDEEFF", "<mac>"),
            ("mac='AABBCCDDEEFF'", "<mac>"),
            ('mac="AABBCCDDEEFF"', "<mac>"),
            ("mac:AA:BB:CC:DD:EE:FF", "<mac>"),
            ("2001:db8:aa:bb:cc:dd:ee:ff", "<ip>"),
            ("[2001:db8:aa:bb:cc:dd:ee:ff]:6969", "<ip>"),
            ("11:22:33:44:55:66:77:88", "<ip>"),
            ("[fe80::aa:bb:cc:dd:ee:ff]:6969", "<ip>"),
            ("::1:2:3:4:5:6:7", "<ip>"),
            ("1::2:3:4:5:6:7", "<ip>"),
            ("[::1:2:3:4:5:6:7]:6969", "<ip>"),
            (r"C:\Users\Alice\secret.txt", "<path>"),
            (r"\\FILESRV\share\priv", "<path>"),
            ("/Users/bob/key", "<path>"),
            ("/home/carol/id", "<path>"),
            (r"%USERPROFILE%\cfg", "<path>"),
            ("file:///C:/Users/Alice/x", "<path>"),
            ("~/secret/key", "<path>"),
            ('"~/My Secret/key.pem"', "<path>"),
            ("'$HOME/My Dir/tok.json'", "<path>"),
            ('"${HOME}/My Folder/cfg"', "<path>"),
            ("$HOME/tok", "<path>"),
            ("${HOME}/k", "<path>"),
        ]
        for raw_tok, expected_placeholder in tokens_and_expected:
            scrubbed = _scrub_wiretap_text(f"prefix {raw_tok} suffix")
            assert expected_placeholder in scrubbed, f"{raw_tok!r} -> {scrubbed!r}"
            assert raw_tok not in scrubbed, f"PII leaked: {raw_tok!r} in {scrubbed!r}"

        # Sentence-ending/leading-dot IPv4 & ip:port scrubbed while 5-octet version chains intact!
        assert _scrub_wiretap_text("Connected to 192.168.1.42.") == "Connected to <ip>."
        assert _scrub_wiretap_text("Peer 192.168.1.42, 10.0.0.1.") == "Peer <ip>, <ip>."
        assert _scrub_wiretap_text("Peer 192.168.1.42:6969.") == "Peer <ip>."
        assert _scrub_wiretap_text(".192.168.1.42") == ".<ip>"
        assert _scrub_wiretap_text("version 1.2.3.4.5 ok") == "version 1.2.3.4.5 ok"
        # IPv6 with 6 consecutive 2-hex groups MUST NOT be partially mangled into <mac>
        assert _scrub_wiretap_text("peer 2001:db8:aa:bb:cc:dd:ee:ff done") == "peer <ip> done"
        assert _scrub_wiretap_text("peer [2001:db8:aa:bb:cc:dd:ee:ff]:6969") == "peer <ip>"
        assert _scrub_wiretap_text("peer 11:22:33:44:55:66:77:88 done") == "peer <ip> done"
        assert _scrub_wiretap_text("peer [fe80::aa:bb:cc:dd:ee:ff]:6969") == "peer <ip>"
        assert _scrub_wiretap_text("peer ::1:2:3:4:5:6:7 done") == "peer <ip> done"
        assert _scrub_wiretap_text('open "~/My Secret/key.pem" ok') == 'open "<path>" ok'
        # Colon-adjacent MACs MUST scrub cleanly (regression guard for Round 2 P1)
        assert _scrub_wiretap_text("AA:BB:CC:DD:EE:FF: disconnected") == "<mac>: disconnected"
        assert _scrub_wiretap_text("peer:AA:BB:CC:DD:EE:FF") == "peer:<mac>"
        assert _scrub_wiretap_text("bt:AA:BB:CC:DD:EE:FF") == "bt:<mac>"
        assert _scrub_wiretap_text("AA-BB-CC-DD-EE-FF: disconnected") == "<mac>: disconnected"
        assert _scrub_wiretap_text("mac:AA:BB:CC:DD:EE:FF") == "<mac>"
        assert _scrub_wiretap_text("mac=AA:BB:CC:DD:EE:FF") == "<mac>"

        # Hot-path throughput oracle: 100x 32-diff HID outputs + get_events(100) without regex stall
        perf_wt = BridgeWiretap(max_events=100, enabled=True)
        perf_wt.record_hid_output(bytes([0x02] + [0] * 47), wire_mode="usb", now=0.0)
        t0 = time.perf_counter()
        for idx in range(1, 101):
            val = idx & 0xFF
            perf_wt.record_hid_output(
                bytes([0x02] + [val] * 40 + [0] * 7), wire_mode="usb", now=float(idx)
            )
        events_100 = perf_wt.get_events(limit=100)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert len(events_100) == 100
        assert all(e["details"]["truncated"] is True for e in events_100)
        assert elapsed_ms < 150.0, f"Hot-path wiretap stall: {elapsed_ms:.1f} ms (>= 150 ms)"

        # Direct WiretapEvent construction MUST scrub summary AND details strings!
        direct_pii = WiretapEvent(
            seq=77,
            timestamp_s=1.0,
            channel="dsx_packet",
            summary="From 192.168.1.42. mac_address=AABBCCDDEEFF",
            details={"msg": "peer [fe80::aa:bb:cc:dd:ee:ff]:6969", "p": ['"~/My Secret/key.pem"']},
        )
        assert direct_pii.summary == "From <ip>. <mac>"
        assert direct_pii.details == {"msg": "peer <ip>", "p": ['"<path>"']}
        direct_pii.details["post_mut"] = "10.0.0.9."
        assert direct_pii.to_dict()["details"]["post_mut"] == "<ip>."

        # Control chars stripped & length capped <= 256
        long_ctrl = "abc\x00\x0b\x1f\x7f" + ("Z" * 400)
        scrubbed_long = _scrub_wiretap_text(long_ctrl)
        assert len(scrubbed_long) == 256 and scrubbed_long.endswith("...")
        assert all(ord(c) >= 32 and ord(c) != 127 for c in scrubbed_long)

        # Deep copy-isolation on WiretapEvent, get_events(), and get_status()
        ev_arb = wt.record_arbitration(
            source="profile",
            label="Racing",
            l2_mode="off",
            r2_mode="feedback",
            motor_left=5,
            motor_right=6,
            lightbar_rgb=(1, 2, 3),
            yield_active=False,
            now=3.0,
        )
        assert ev_arb is not None
        ev_arb.details["motor_left"] = 999
        ev_arb.details["lightbar_rgb"].append(999)
        ev_arb.details["nan_attack"] = float("nan")
        ev_arb.details["obj_attack"] = object()
        # to_dict() MUST still produce strict JSON-safe deep copy!
        d_from_mut = ev_arb.to_dict()
        json.dumps(d_from_mut, allow_nan=False)
        assert d_from_mut["details"]["nan_attack"] == 0.0

        # Internal ring buffer MUST remain completely untouched!
        fetched = wt.get_events(channel="arbitration")
        assert len(fetched) == 1
        assert fetched[0]["details"]["motor_left"] == 5
        assert fetched[0]["details"]["lightbar_rgb"] == [1, 2, 3]
        fetched[0]["details"]["lightbar_rgb"].append(777)
        assert wt.get_events(channel="arbitration")[0]["details"]["lightbar_rgb"] == [1, 2, 3]

        st1 = wt.get_status()
        st1["counts_by_channel"]["arbitration"] = 9999
        assert wt.get_status()["counts_by_channel"]["arbitration"] == 1

        # Direct WiretapEvent construction with non-finite timestamp & details isolation
        raw_d: dict[str, Any] = {"nested": [float("inf"), (1, float("-inf"))]}
        direct_ev = WiretapEvent(
            seq=99, timestamp_s=float("nan"), channel="dsx_packet", summary="ok", details=raw_d
        )
        raw_d["nested"].append("mutated")
        assert direct_ev.timestamp_s == 0.0
        assert direct_ev.details["nested"] == [0.0, [1, 0.0]]
        json.dumps(direct_ev.to_dict(), allow_nan=False)
        assert _finite_float(True) == 0.0 and _finite_float(10**400) == 0.0

    def test_validation_errors_and_multithreaded_concurrency(self) -> None:
        # Constructor & toggle validation
        for bad_max in (True, False, 9, 501, "100", 10.5):
            with pytest.raises(ValueError):
                BridgeWiretap(max_events=cast(Any, bad_max))
        for bad_en in (1, 0, "true", None):
            with pytest.raises(ValueError):
                BridgeWiretap(enabled=cast(Any, bad_en))

        wt = BridgeWiretap(max_events=50, enabled=True)
        with pytest.raises(ValueError):
            wt.set_enabled(cast(Any, 1))
        with pytest.raises(ValueError):
            WiretapEvent(
                seq=1, timestamp_s=1.0, channel="arbitration", summary="x", details=cast(Any, [])
            )

        # record_arbitration invalid args
        arb_ok: dict[str, Any] = {
            "source": "s",
            "label": "l",
            "l2_mode": "off",
            "r2_mode": "off",
            "motor_left": 0,
            "motor_right": 0,
            "lightbar_rgb": None,
            "yield_active": False,
        }
        for bad_kw in (
            {"source": 123},
            {"label": None},
            {"motor_left": True},
            {"motor_left": -1},
            {"motor_right": 256},
            {"lightbar_rgb": [1, 2, 3]},
            {"lightbar_rgb": (1, 2)},
            {"lightbar_rgb": (1, True, 3)},
            {"lightbar_rgb": (1, 2, 300)},
            {"yield_active": 1},
            {"now": True},
            {"now": float("nan")},
            {"now": float("inf")},
            {"now": 10**400},
        ):
            with pytest.raises(ValueError):
                wt.record_arbitration(**(arb_ok | bad_kw))

        # record_hid_output invalid args
        mv_2d = memoryview(bytearray(4)).cast("B", shape=(2, 2))
        mv_u16 = memoryview(bytearray(4)).cast("H")
        for bad_buf in ("not-bytes", 123, [1, 2], mv_2d, mv_u16):
            with pytest.raises(ValueError):
                wt.record_hid_output(cast(Any, bad_buf), wire_mode="usb")
        with pytest.raises(ValueError):
            wt.record_hid_output(b"\x02", wire_mode=cast(Any, 42))
        with pytest.raises(ValueError):
            wt.record_hid_output(b"\x02", wire_mode="usb", note=cast(Any, 99))

        # record_dsx_packet invalid args
        for bad_dsx in (
            {"instruction_count": -1, "instruction_types": [], "applied": 0, "errors": 0},
            {"instruction_count": True, "instruction_types": [], "applied": 0, "errors": 0},
            {"instruction_count": 1, "instruction_types": "123", "applied": 0, "errors": 0},
            {"instruction_count": 1, "instruction_types": b"\x01", "applied": 0, "errors": 0},
            {"instruction_count": 1, "instruction_types": [True], "applied": 0, "errors": 0},
            {"instruction_count": 1, "instruction_types": [1], "applied": -1, "errors": 0},
            {"instruction_count": 1, "instruction_types": [1], "applied": 0, "errors": -1},
        ):
            with pytest.raises(ValueError):
                wt.record_dsx_packet(**cast(dict[str, Any], bad_dsx))

        # get_events invalid args
        for bad_ge in (
            {"channel": "invalid"},
            {"channel": 123},
            {"since_seq": -1},
            {"since_seq": True},
            {"limit": -1},
            {"limit": False},
        ):
            with pytest.raises(ValueError):
                wt.get_events(**cast(dict[str, Any], bad_ge))

        # Multi-threaded concurrency stress (writers + readers + toggles)
        errors: list[Exception] = []
        stop_evt = threading.Event()

        def _writer(tid: int) -> None:
            try:
                for i in range(80):
                    wt.record_arbitration(
                        source=f"t{tid}",
                        label=f"lbl{i}",
                        l2_mode="off",
                        r2_mode="weapon",
                        motor_left=i & 0xFF,
                        motor_right=tid & 0xFF,
                        lightbar_rgb=(tid, i & 0xFF, 0),
                        yield_active=bool(i % 2),
                    )
                    wt.record_hid_output(
                        bytes([0x02, i & 0xFF] + [0] * 46), wire_mode="usb"
                    )
                    wt.record_dsx_packet(
                        instruction_count=2,
                        instruction_types=[1, i],
                        applied=2,
                        errors=0,
                    )
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def _reader() -> None:
            try:
                while not stop_evt.is_set():
                    evs = wt.get_events(limit=50)
                    seqs = [e["seq"] for e in evs]
                    assert seqs == sorted(seqs)
                    json.dumps(evs, allow_nan=False)
                    json.dumps(wt.get_status(), allow_nan=False)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def _toggler() -> None:
            try:
                for i in range(40):
                    wt.set_enabled(bool(i % 2))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [
            threading.Thread(target=_writer, args=(0,)),
            threading.Thread(target=_writer, args=(1,)),
            threading.Thread(target=_reader),
            threading.Thread(target=_toggler),
        ]
        for th in threads:
            th.start()
        for th in threads[:2]:
            th.join(timeout=5.0)
        threads[3].join(timeout=5.0)
        stop_evt.set()
        threads[2].join(timeout=5.0)
        assert not errors
        assert VALID_WIRETAP_CHANNELS == ("arbitration", "hid_diff", "dsx_packet")


# =============================================================================
# 2. T4 TRIGGER-SYNCHRONIZED VCM MICRO-DETENTS (core/trigger_detents.py)
# =============================================================================


class TestTriggerVcmDetents:
    def test_config_validation_boundaries_and_with_patch(self) -> None:
        cfg = TriggerDetentConfig()
        assert cfg.enabled is False
        assert cfg.detent_positions == (96, 176)
        assert cfg.hysteresis == 8
        assert cfg.strength == 0.65
        assert cfg.pulse_ms == 12.0
        assert cfg.pulse_hz == 180.0
        assert cfg.fire_on_release is False
        assert cfg.cooldown_ms == 25.0

        # Exact min/max boundary acceptance + int->float normalization + list->tuple in with_patch
        cfg_min = TriggerDetentConfig(
            enabled=True,
            detent_positions=(16,),
            hysteresis=2,
            strength=0.05,
            pulse_ms=4,
            pulse_hz=60,
            fire_on_release=True,
            cooldown_ms=10,
        )
        assert type(cfg_min.pulse_ms) is float and type(cfg_min.pulse_hz) is float
        assert type(cfg_min.cooldown_ms) is float
        cfg_max = TriggerDetentConfig(
            enabled=True,
            detent_positions=(16, 28, 40, 52, 64, 76, 88, 245),
            hysteresis=32,
            strength=1,
            pulse_ms=30.0,
            pulse_hz=320.0,
            fire_on_release=False,
            cooldown_ms=250.0,
        )
        assert type(cfg_max.strength) is float and len(cfg_max.detent_positions) == 8

        patched = cfg.with_patch({"enabled": True, "detent_positions": [50, 120, 200]})
        assert patched.enabled is True and patched.detent_positions == (50, 120, 200)
        d = patched.to_dict()
        json.dumps(d, allow_nan=False)
        d["detent_positions"].append(999)
        assert patched.detent_positions == (50, 120, 200)

        # Invalid patches
        with pytest.raises(ValueError, match="mapping"):
            cfg.with_patch(cast(Any, [("enabled", True)]))
        with pytest.raises(ValueError, match="Unknown"):
            cfg.with_patch({"unknown_key": 1})
        with pytest.raises(ValueError, match="Unknown"):
            cfg.with_patch(cast(Any, {123: True}))

        # Strict rejection of every invalid boundary / type / bool / non-finite
        bad_configs: list[dict[str, Any]] = [
            {"enabled": 1},
            {"fire_on_release": 0},
            {"detent_positions": ()},
            {"detent_positions": (16, 28, 40, 52, 64, 76, 88, 100, 112)},  # 9 entries
            {"detent_positions": (15,)},
            {"detent_positions": (246,)},
            {"detent_positions": (True, 100)},
            {"detent_positions": (100, 100)},  # duplicate
            {"detent_positions": (150, 100)},  # unsorted
            {"detent_positions": (100, 111)},  # spacing 11 < 12
            {"detent_positions": "96,176"},
            {"detent_positions": {96, 176}},
            {"hysteresis": True},
            {"hysteresis": 1},
            {"hysteresis": 33},
            {"strength": True},
            {"strength": 0.04},
            {"strength": 1.01},
            {"strength": float("nan")},
            {"strength": float("inf")},
            {"strength": 10**400},
            {"pulse_ms": 3.9},
            {"pulse_ms": 30.1},
            {"pulse_hz": 59.9},
            {"pulse_hz": 320.1},
            {"cooldown_ms": 9.9},
            {"cooldown_ms": 250.1},
        ]
        for kwargs in bad_configs:
            with pytest.raises(ValueError):
                TriggerDetentConfig(**kwargs)

    def test_schmitt_hysteresis_anti_chatter_and_enable_live_mid_hold_guards(self) -> None:
        synth = TriggerVcmDetentSynthesizer(
            TriggerDetentConfig(
                enabled=False,
                detent_positions=(96, 176),
                hysteresis=8,
                cooldown_ms=25.0,
            )
        )

        # 1. Enable-mid-hold zero-phantom-click oracle
        r_dis = synth.ingest_input(InputState(l2=140, r2=200), now=1.0)
        assert isinstance(r_dis, DetentTickResult) and r_dis.enabled is False
        assert r_dis.left_fired == () and r_dis.right_fired == ()
        json.dumps(r_dis.to_dict(), allow_nan=False)

        synth.update_config({"enabled": True})
        r_hold = synth.ingest_input(InputState(l2=140, r2=200), now=1.1)
        assert r_hold.left_fired == () and r_hold.right_fired == ()
        # Pushing L2 past next detent (176) fires 176 cleanly
        r_next = synth.ingest_input(InputState(l2=180, r2=200), now=1.2)
        assert r_next.left_fired == (176,) and r_next.right_fired == ()

        # 2. Live config update mid-hold: detent_positions change syncs armed -> zero phantom click
        synth.update_config({"detent_positions": [60, 140, 210]})
        assert synth.ingest_input(InputState(l2=180, r2=200), now=1.3).left_fired == ()
        assert synth.ingest_input(InputState(l2=210, r2=200), now=1.4).left_fired == (210,)

        # Non-position live update preserves Schmitt hysteresis state
        synth.reset()
        synth.update_config(
            TriggerDetentConfig(enabled=True, detent_positions=(96, 176), hysteresis=8)
        )
        # 3. Schmitt hysteresis anti-chatter torture around 96 +/- hysteresis (re-arm <= 88)
        assert synth.ingest_input(InputState(l2=95), now=2.0).left_fired == ()
        assert synth.ingest_input(InputState(l2=96), now=2.05).left_fired == (96,)
        # Oscillating 89..105 across 20 ticks (well past cooldown) MUST NEVER re-fire!
        for step, val in enumerate([95, 96, 90, 96, 89, 100, 89, 96, 92, 99], start=1):
            t_step = 2.1 + step * 0.05
            if step == 5:
                # Live strength update mid-hysteresis must NOT re-arm detent 96!
                synth.update_config({"strength": 0.8})
            assert synth.ingest_input(InputState(l2=val), now=t_step).left_fired == ()
        # Dropping to exact re-arm threshold (96 - 8 == 88) re-arms; next >= 96 fires!
        assert synth.ingest_input(InputState(l2=88), now=3.0).left_fired == ()
        assert synth.ingest_input(InputState(l2=96), now=3.1).left_fired == (96,)

        # Disabling clears active pulses (both with and without detent_positions change)
        assert synth.get_status()["active_left_pulses"] >= 1
        synth.update_config({"enabled": False})
        assert synth.get_status()["active_left_pulses"] == 0
        synth.update_config({"enabled": False, "detent_positions": (80, 160)})
        assert synth.render_vcm_frames(16) == [(0.0, 0.0)] * 16

    def test_waveform_oracle_phase_continuity_release_ratio_and_stereo_isolation(self) -> None:
        cfg = TriggerDetentConfig(
            enabled=True,
            detent_positions=(100,),
            hysteresis=10,
            strength=0.8,
            pulse_ms=12.0,
            pulse_hz=180.0,
            fire_on_release=True,
            cooldown_ms=25.0,
        )
        synth_single = TriggerVcmDetentSynthesizer(cfg)
        synth_chunked = TriggerVcmDetentSynthesizer(cfg)

        # Left-only press click -> stereo isolation (ch1 == 0.0) & exact mathematical oracle
        res_l = synth_single.ingest_input(InputState(l2=100, r2=0), now=1.0)
        assert res_l.left_fired == (100,) and res_l.right_fired == ()
        synth_chunked.ingest_input(InputState(l2=100, r2=0), now=1.0)

        total_samples = 576  # 12.0 ms @ 48_000 Hz
        single_frames = synth_single.render_vcm_frames(total_samples, sample_rate=48_000)
        chunked_frames: list[tuple[float, float]] = []
        for chunk in (1, 17, 100, 200, 258):
            chunked_frames.extend(synth_chunked.render_vcm_frames(chunk, sample_rate=48_000))

        assert len(single_frames) == total_samples
        assert single_frames == chunked_frames  # bit-exact chunk continuity!
        for idx, (lv, rv) in enumerate(single_frames):
            expected_l = _oracle_damped_sinusoid(0.8, 180.0, 12.0, idx, 48_000)
            assert math.isclose(lv, expected_l, abs_tol=1e-12)
            assert rv == 0.0  # strict right-channel silence!
        # Pulse pruned cleanly after exact duration
        assert synth_single.get_status()["active_left_pulses"] == 0
        assert synth_chunked.get_status()["active_left_pulses"] == 0
        assert synth_single.render_vcm_frames(8) == [(0.0, 0.0)] * 8

        # Right-only press click -> strict left-channel silence (ch0 == 0.0)
        res_r = synth_single.ingest_input(InputState(l2=100, r2=100), now=1.01)
        assert res_r.right_fired == (100,) and res_r.left_fired == ()
        r_frames = synth_single.render_vcm_frames(64, sample_rate=48_000)
        assert all(lv == 0.0 for lv, _ in r_frames)
        assert any(abs(rv) > 0.1 for _, rv in r_frames)
        # Sample-rate switch mid-pulse continues smoothly (short chunk + finish) without NaN/crash
        r_frames_44k_a = synth_single.render_vcm_frames(16, sample_rate=44_100)
        r_frames_44k_b = synth_single.render_vcm_frames(1000, sample_rate=44_100)
        assert all(
            math.isfinite(x) and -1.0 <= x <= 1.0
            for pair in (*r_frames_44k_a, *r_frames_44k_b)
            for x in pair
        )
        assert synth_single.get_status()["active_right_pulses"] == 0

        # Release click oracle: exact 0.7 * strength amplitude ratio!
        res_rel = synth_single.ingest_input(InputState(l2=90, r2=100), now=2.0)
        assert res_rel.left_release_fired == (100,) and res_rel.right_release_fired == ()
        rel_frames = synth_single.render_vcm_frames(total_samples, sample_rate=48_000)
        for idx, (lv, rv) in enumerate(rel_frames):
            expected_rel = _oracle_damped_sinusoid(0.8 * 0.7, 180.0, 12.0, idx, 48_000)
            assert math.isclose(lv, expected_rel, abs_tol=1e-12)
            assert rv == 0.0
        # Verify un-clipped peak ratio matches exact 0.7
        peak_press = max(abs(math.atanh(lv)) for lv, _ in single_frames)
        peak_rel = max(abs(math.atanh(lv)) for lv, _ in rel_frames)
        assert math.isclose(peak_rel / peak_press, 0.7, rel_tol=1e-9)

    def test_cooldown_backward_clock_4pulse_cap_mix_and_reset(self) -> None:
        cfg = TriggerDetentConfig(
            enabled=True,
            detent_positions=(60, 120),
            hysteresis=10,
            strength=0.7,
            pulse_ms=20.0,
            pulse_hz=150.0,
            cooldown_ms=25.0,
        )
        synth = TriggerVcmDetentSynthesizer(cfg)

        # Simultaneous L2 & R2 press fires both independently; fast jump across 60 & 120 in 1 tick
        # fires 60 and suppresses 120 via per-trigger cooldown while disarming both!
        r1 = synth.ingest_input(InputState(l2=200, r2=65), now=10.0)
        assert r1.left_fired == (60,) and r1.right_fired == (60,)
        # Holding at 200 after cooldown does NOT fire 120 (already disarmed!)
        assert synth.ingest_input(InputState(l2=200, r2=65), now=10.05).left_fired == ()

        # Cooldown suppresses < 25ms, allows >= 25ms, and backward clock jump recovers cleanly
        synth.reset()
        assert synth.ingest_input(InputState(l2=60), now=5.000).left_fired == (60,)
        synth.ingest_input(InputState(l2=40), now=5.010)  # re-arm
        assert synth.ingest_input(InputState(l2=60), now=5.020).left_fired == ()  # 20ms < 25ms
        synth.ingest_input(InputState(l2=40), now=5.022)
        assert synth.ingest_input(InputState(l2=60), now=5.025).left_fired == (60,)  # exact 25ms
        # Backward clock jump (4.5 < 5.025) safely clears last_fire_ts so cooldown never wedges!
        synth.ingest_input(InputState(l2=40), now=4.400)
        assert synth.ingest_input(InputState(l2=60), now=4.500).left_fired == (60,)

        # 4-pulse cap eviction without rendering
        synth.reset()
        t = 1.0
        for _ in range(6):
            synth.ingest_input(InputState(l2=60), now=t)
            synth.ingest_input(InputState(l2=40), now=t + 0.01)
            t += 0.05
        st = synth.get_status()
        assert st["left_clicks"] == 6
        assert st["active_left_pulses"] == 4
        # Soft-clipping holds [-1.0, 1.0] even with 4 overlapping max pulses
        stacked = synth.render_vcm_frames(128)
        assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for p in stacked for x in p)

        # mix_into_vcm zero-copy fast paths (idle, disabled, empty)
        synth.reset()
        base_list = [(0.2, -0.3), (0.4, -0.5)]
        assert synth.mix_into_vcm(base_list) is base_list  # zero-copy when idle!
        base_tuple = ((0.2, -0.3), (0.4, -0.5))
        mixed_tup = synth.mix_into_vcm(base_tuple)
        assert isinstance(mixed_tup, list) and mixed_tup == list(base_tuple)
        empty_list: list[tuple[float, float]] = []
        assert synth.mix_into_vcm(empty_list) is empty_list
        assert synth.mix_into_vcm(()) == []
        assert synth.render_vcm_frames(0) == []

        # mix_into_vcm additive soft-clamp + NaN/Inf/overflow resilience + silence equivalence
        synth_a = TriggerVcmDetentSynthesizer(cfg)
        synth_b = TriggerVcmDetentSynthesizer(cfg)
        synth_a.ingest_input(InputState(l2=60), now=1.0)
        synth_b.ingest_input(InputState(l2=60), now=1.0)
        ref = synth_a.render_vcm_frames(32)
        mixed_zero = synth_b.mix_into_vcm([(0.0, 0.0)] * 32)
        assert mixed_zero == ref

        synth_b.ingest_input(InputState(l2=0), now=1.05)
        synth_b.ingest_input(InputState(l2=60, r2=60), now=1.1)
        poison_base: list[tuple[float, float]] = [
            (float("nan"), float("inf")),
            (float("-inf"), cast(Any, 10**400)),
            (50.0, -50.0),
            (0.25, -0.25),
        ]
        mixed_safe = synth_b.mix_into_vcm(poison_base)
        assert len(mixed_safe) == 4
        assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for p in mixed_safe for x in p)
        assert mixed_safe[2][0] > 0.99 and mixed_safe[2][1] < -0.99

        # reset() clears everything cleanly
        synth_b.reset()
        st_rst = synth_b.get_status()
        assert st_rst["left_clicks"] == 0 and st_rst["right_clicks"] == 0
        assert st_rst["active_left_pulses"] == 0 and st_rst["active_right_pulses"] == 0

    def test_validation_errors_concurrency_and_fuzz_invariants(self) -> None:
        with pytest.raises(ValueError):
            TriggerVcmDetentSynthesizer(cast(Any, "bad"))
        synth = TriggerVcmDetentSynthesizer(TriggerDetentConfig(enabled=True))
        assert synth.config.enabled is True
        with pytest.raises(ValueError):
            synth.update_config(cast(Any, 123))
        with pytest.raises(ValueError):
            synth.ingest_input(cast(Any, {}))
        for bad_now in (True, "1.0", float("nan"), float("inf"), 1e20, 10**400):
            with pytest.raises(ValueError):
                synth.ingest_input(InputState(), now=cast(Any, bad_now))
        # Default monotonic clock works cleanly
        assert synth.ingest_input(InputState(l2=100)).left_fired == (96,)

        for bad_n in (-1, True, 1.5, "10"):
            with pytest.raises(ValueError):
                synth.render_vcm_frames(cast(Any, bad_n))
        for bad_sr in (999, 768_001, True, 48000.0):
            with pytest.raises(ValueError):
                synth.render_vcm_frames(10, sample_rate=cast(Any, bad_sr))

        for bad_seq in ("abc", b"123", bytearray(4), 42):
            with pytest.raises(ValueError):
                synth.mix_into_vcm(cast(Any, bad_seq))
        # Malformed frame elements raise ValueError WITHOUT advancing/corrupting active pulses
        pulses_before = synth.get_status()["active_left_pulses"]
        assert pulses_before == 1
        for bad_frames in ([("bad", 0.0)], [(True, 0.0)], [(0.0,)], ["ab"]):
            with pytest.raises(ValueError):
                synth.mix_into_vcm(cast(Any, bad_frames))
        assert synth.get_status()["active_left_pulses"] == pulses_before
        assert trigger_detents._soft_clip(float("nan")) == 0.0

        # Fuzz property test across 500 randomized trigger ticks
        rng = random.Random(20261129)  # noqa: S311
        fuzz_synth = TriggerVcmDetentSynthesizer(
            TriggerDetentConfig(
                enabled=True,
                detent_positions=(48, 96, 152, 210),
                hysteresis=10,
                fire_on_release=True,
                cooldown_ms=15.0,
            )
        )
        t_cur = 0.0
        for _ in range(500):
            t_cur += rng.uniform(-0.005, 0.04)
            if t_cur < 0.0:
                t_cur = 0.0
            res = fuzz_synth.ingest_input(
                InputState(l2=rng.randint(0, 255), r2=rng.randint(0, 255)), now=t_cur
            )
            assert 0 <= res.active_left_pulses <= 4
            assert 0 <= res.active_right_pulses <= 4
            frames = fuzz_synth.render_vcm_frames(rng.choice([0, 16, 48, 96]))
            assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for pair in frames for x in pair)

        # Multi-threaded concurrency stress
        errs: list[Exception] = []
        stop = threading.Event()
        conc = TriggerVcmDetentSynthesizer(TriggerDetentConfig(enabled=True, fire_on_release=True))

        def _input_worker() -> None:
            try:
                for i in range(150):
                    val = 220 if (i % 2 == 0) else 0
                    conc.ingest_input(InputState(l2=val, r2=255 - val))
                    if i % 30 == 0:
                        conc.update_config({"strength": 0.5 if (i % 60 == 0) else 0.9})
                    if i % 75 == 0:
                        conc.reset()
            except Exception as exc:  # pragma: no cover
                errs.append(exc)

        def _audio_worker() -> None:
            try:
                while not stop.is_set():
                    out = conc.render_vcm_frames(48)
                    assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for p in out for x in p)
                    mixed = conc.mix_into_vcm([(0.1, -0.1)] * 16)
                    assert all(math.isfinite(x) and -1.0 <= x <= 1.0 for p in mixed for x in p)
                    json.dumps(conc.get_status(), allow_nan=False)
            except Exception as exc:  # pragma: no cover
                errs.append(exc)

        t_in = threading.Thread(target=_input_worker)
        t_au = threading.Thread(target=_audio_worker)
        t_in.start()
        t_au.start()
        t_in.join(timeout=5.0)
        stop.set()
        t_au.join(timeout=5.0)
        assert not errs


# =============================================================================
# 3. AST / ECC / SAFETY / LAYER-3 DAG ORACLE TESTS
# =============================================================================


class TestAstEccAndSafetyGuards:
    def test_line_counts_function_lengths_nesting_and_zero_asserts(self) -> None:
        limits = [
            (_WIRETAP_PATH, 420),
            (_DETENTS_PATH, 380),
        ]
        for path, max_lines in limits:
            source = path.read_text(encoding="utf-8")
            lines = source.splitlines()
            assert len(lines) < max_lines, (
                f"{path.name} has {len(lines)} lines (limit < {max_lines})"
            )
            tree = ast.parse(source, filename=str(path))

            # 0 runtime assert statements in src/
            asserts = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
            assert asserts == [], f"Runtime assert found in {path.name}: {asserts}"

            # Every function/method < 50 lines and nesting depth <= 4
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    assert node.end_lineno is not None
                    fn_len = node.end_lineno - node.lineno + 1
                    assert fn_len < 50, f"{path.name}:{node.name} is {fn_len} lines (limit < 50)"
                    depth = _ast_max_nesting(node)
                    assert depth <= 4, f"{path.name}:{node.name} nesting {depth} > 4"

    def test_layer3_dag_and_pure_audio_safety_firewall(self) -> None:
        # Verify strict allowed internal imports (no higher layers, no circular deps)
        allowed_wiretap = {
            "dualsense_bridge.core._runtime._pii",
            "dualsense_bridge.doctor._scrub",
            "dualsense_bridge.protocol.constants",
        }
        allowed_detents = {
            "dualsense_bridge.protocol.constants",
            "dualsense_bridge.protocol.reports",
        }
        for path, allowed in ((_WIRETAP_PATH, allowed_wiretap), (_DETENTS_PATH, allowed_detents)):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("dualsense_bridge"):
                            assert alias.name in allowed, f"Forbidden import {alias.name}"
                elif (
                    isinstance(node, ast.ImportFrom)
                    and node.module
                    and node.module.startswith("dualsense_bridge")
                ):
                    assert node.module in allowed, f"Forbidden import {node.module}"

        # trigger_detents.py MUST be pure audio synthesis ONLY: zero 0xFC..0xFE, HID, or SendInput
        detents_src = _DETENTS_PATH.read_text(encoding="utf-8")
        detents_tree = ast.parse(detents_src, filename=str(_DETENTS_PATH))
        for forbidden_token in (
            "SendInput",
            "WriteFile",
            "Win32HidTransport",
            "OutputCommand",
            "TriggerEffect",
            "send_output",
            "0xFC",
            "0xFD",
            "0xFE",
            "0xfc",
            "0xfd",
            "0xfe",
        ):
            assert forbidden_token not in detents_src, (
                f"Forbidden token {forbidden_token!r} in detents"
            )
        for node in ast.walk(detents_tree):
            if isinstance(node, ast.Constant) and type(node.value) is int:
                assert node.value not in (0xFC, 0xFD, 0xFE), f"Forbidden opcode {node.value:#x}"

        # Verify __all__ exports load cleanly
        assert set(wiretap.__all__) == {
            "VALID_WIRETAP_CHANNELS",
            "BridgeWiretap",
            "HidByteSection",
            "WiretapChannel",
            "WiretapEvent",
        }
        assert set(trigger_detents.__all__) == {
            "DetentTickResult",
            "TriggerDetentConfig",
            "TriggerVcmDetentSynthesizer",
        }
