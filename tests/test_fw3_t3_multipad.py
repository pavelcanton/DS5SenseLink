"""Hard-oracle unit & concurrency tests for FW3 T3 Multi-Controller Support (multi_pad.py)."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

import pytest

from dualsense_bridge.core.multi_pad import (
    BT_BANDWIDTH_ADVISORY,
    MAX_CONTROLLER_SLOTS,
    SLOT_DEFAULT_RGB,
    SLOT_PLAYER_LED_MASKS,
    ControllerSlotSnapshot,
    MultiControllerHub,
    compute_device_key,
    scrub_slot_error,
)
from dualsense_bridge.core.profiles import BUILTIN_PROFILES
from dualsense_bridge.protocol.constants import (
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    SONY_VID,
    TriggerOpcode,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect, UnsafeTriggerOpcodeError
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo


def _make_dev(
    idx: int,
    *,
    mode: ConnectionMode = "usb",
    edge: bool = False,
    path: str | None = None,
    mac: str = "",
    serial: str = "",
) -> DeviceInfo:
    pid = DUALSENSE_EDGE_PID if edge else DUALSENSE_PID
    name = "DualSense Edge Wireless Controller" if edge else "DualSense Wireless Controller"
    dev_path = path if path is not None else (
        rf"\\?\hid#vid_054c&pid_{pid:04x}#7&pad{idx:04x}&0&0000"
    )
    return DeviceInfo(
        path=dev_path,
        vid=SONY_VID,
        pid=pid,
        product_name=name,
        connection_mode=mode,
        serial=serial or f"SN-TEST-{idx:04d}",
        mac_address=mac or f"AA:BB:CC:DD:EE:{idx:02X}",
    )


class _FakeTransport:
    """Deterministic controllable ControllerTransport with real wire encoding & lock-free checks."""

    def __init__(
        self,
        info: DeviceInfo,
        *,
        assert_unlocked_lock: threading.Lock | None = None,
        fail_open: OSError | None = None,
        fail_read: OSError | None = None,
        fail_write: OSError | None = None,
        fail_close: OSError | None = None,
        fail_first_write: OSError | None = None,
        silent_disconnect_on_read: bool = False,
        inputs: list[InputState | None] | None = None,
        open_started: threading.Event | None = None,
        open_release: threading.Event | None = None,
        read_started: threading.Event | None = None,
        read_release: threading.Event | None = None,
    ) -> None:
        self._info = info
        self._assert_unlocked = assert_unlocked_lock
        self.fail_open = fail_open
        self.fail_read = fail_read
        self.fail_write = fail_write
        self.fail_close = fail_close
        self.fail_first_write = fail_first_write
        self.silent_disconnect_on_read = silent_disconnect_on_read
        self._inputs: deque[InputState | None] = deque(inputs or [])
        self._open_started = open_started
        self._open_release = open_release
        self._read_started = read_started
        self._read_release = read_release
        self._connected = False
        self._bt_seq = 0
        self.open_count = 0
        self.close_count = 0
        self.read_count = 0
        self.write_count = 0
        self.sent_commands: list[OutputCommand] = []
        self.sent_raw: list[bytes] = []

    def _verify_hub_unlocked(self, op: str) -> None:
        if self._assert_unlocked is not None:
            acquired = self._assert_unlocked.acquire(blocking=False)
            assert acquired, f"MultiControllerHub._lock MUST NOT be held during {op}()"
            self._assert_unlocked.release()

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        self._verify_hub_unlocked("is_connected")
        return self._connected

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def open(self) -> None:
        self._verify_hub_unlocked("open")
        self.open_count += 1
        if self._open_started is not None:
            self._open_started.set()
        if self._open_release is not None:
            assert self._open_release.wait(timeout=3.0), "Timed out waiting for open_release"
        if self.fail_open is not None:
            raise self.fail_open
        self._connected = True

    def close(self) -> None:
        self._verify_hub_unlocked("close")
        self.close_count += 1
        self._connected = False
        if self.fail_close is not None:
            raise self.fail_close

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        del timeout_ms
        self._verify_hub_unlocked("read_input")
        self.read_count += 1
        if self._read_started is not None:
            self._read_started.set()
        if self._read_release is not None:
            assert self._read_release.wait(timeout=3.0), "Timed out waiting for read_release"
        if self.fail_read is not None:
            raise self.fail_read
        if self.silent_disconnect_on_read:
            self._connected = False
            return None
        if self._inputs:
            return self._inputs.popleft()
        return None

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        del max_drain
        return self.read_input(timeout_ms=timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        self._verify_hub_unlocked("send_output")
        self.write_count += 1
        if self.fail_first_write is not None and self.write_count == 1:
            raise self.fail_first_write
        if self.fail_write is not None:
            raise self.fail_write
        if self._info.connection_mode == "bluetooth":
            raw = build_bt_output_report(command, seq=self._bt_seq)
            self._bt_seq = (self._bt_seq + 1) & 0x0F
        else:
            raw = build_usb_output_report(command)
        self.sent_commands.append(command)
        self.sent_raw.append(raw)
        return raw


@dataclass(frozen=True, slots=True)
class _RogueTrigger(TriggerEffect):
    """Subclass emitting a raw dangerous 0xFC opcode block to test validate_raw_trigger_block."""

    raw_opcode: int = 0xFC

    def encode(self, *, allow_unofficial: bool = True) -> bytes:
        del allow_unofficial
        return bytes([self.raw_opcode] + [0] * 10)


# =============================================================================
# 1. CONSTANTS, 4-PAD MIX, SLOT 0 ISOLATION & PLAYER LEDS / DEFAULT RGBS
# =============================================================================


def test_constants_and_four_simultaneous_pads_mixed_wire_verification() -> None:
    assert MAX_CONTROLLER_SLOTS == 4
    assert SLOT_PLAYER_LED_MASKS == (0x04, 0x0A, 0x15, 0x1B)
    assert SLOT_DEFAULT_RGB == (
        (0, 112, 243),
        (239, 68, 68),
        (34, 197, 94),
        (234, 179, 8),
    )

    created: dict[str, _FakeTransport] = {}
    hub: MultiControllerHub

    def factory(info: DeviceInfo) -> _FakeTransport:
        assert hub._lock.acquire(blocking=False), "transport_factory called while holding _lock!"
        hub._lock.release()
        tx = _FakeTransport(info, assert_unlocked_lock=hub._lock)
        created[info.path] = tx
        return tx

    hub = MultiControllerHub(transport_factory=factory)

    p0 = _make_dev(0, mode="usb", edge=False)
    p1 = _make_dev(1, mode="bluetooth", edge=True)
    p2 = _make_dev(2, mode="usb", edge=False)
    p3 = _make_dev(3, mode="usb", edge=True)
    empty_path_dev = _make_dev(99, path="")

    # Update Slot 0 (primary) — hub MUST NOT open a second handle for p0 even when
    # primary_device_path=""!
    hub.update_primary_slot(
        device_info=p0,
        connected=True,
        input_state=InputState(battery_percent=85, battery_status="charging"),
        profile_id="fps_shooter",
    )

    # Pass duplicates + empty path + all 4 pads
    snaps = hub.sync_discovered_devices([p0, p1, p1, empty_path_dev, p2, p3])
    assert len(snaps) == 4
    assert p0.path not in created
    assert set(created) == {p1.path, p2.path, p3.path}

    # Verify Slot 0 metadata
    assert snaps[0].slot_id == 0
    assert snaps[0].is_primary is True
    assert snaps[0].connected is True
    assert snaps[0].device_key == compute_device_key(p0.path)
    assert snaps[0].pid == DUALSENSE_PID
    assert snaps[0].battery_percent == 85
    assert snaps[0].battery_status == "charging"
    assert snaps[0].player_led_mask == 0x04
    assert snaps[0].profile_id == "fps_shooter"
    assert snaps[0].last_error is None

    # Verify Slots 1..3 LED masks, default RGBs, PIDs, and REAL wire report bytes!
    for slot_id, dev in ((1, p1), (2, p2), (3, p3)):
        snap = snaps[slot_id]
        assert snap.slot_id == slot_id
        assert snap.is_primary is False
        assert snap.connected is True
        assert snap.device_key == compute_device_key(dev.path)
        assert snap.pid == dev.pid
        assert snap.connection_mode == dev.connection_mode
        assert snap.player_led_mask == SLOT_PLAYER_LED_MASKS[slot_id]
        assert snap.last_error is None

        tx = created[dev.path]
        assert tx.open_count == 1
        assert len(tx.sent_commands) == 1
        cmd = tx.sent_commands[0]
        assert cmd.player_leds == SLOT_PLAYER_LED_MASKS[slot_id]
        assert cmd.lightbar_rgb == SLOT_DEFAULT_RGB[slot_id]
        assert cmd.preserve_audio_haptics is True

        raw = tx.sent_raw[0]
        common_off = 3 if dev.connection_mode == "bluetooth" else 1
        assert raw[0] == (0x31 if dev.connection_mode == "bluetooth" else 0x02)
        assert raw[common_off + 1] & int(ValidFlag1.PLAYER_INDICATORS)
        assert raw[common_off + 1] & int(ValidFlag1.LIGHTBAR)
        assert (raw[common_off + 43] & 0x1F) == SLOT_PLAYER_LED_MASKS[slot_id]
        assert tuple(raw[common_off + 44 : common_off + 47]) == SLOT_DEFAULT_RGB[slot_id]

    hub.close_all()


def test_auto_assign_player_leds_false_skips_initial_output() -> None:
    created: dict[str, _FakeTransport] = {}
    hub = MultiControllerHub(
        transport_factory=lambda info: created.setdefault(info.path, _FakeTransport(info)),
        auto_assign_player_leds=False,
    )
    p0, p1 = _make_dev(0), _make_dev(1)
    snaps = hub.sync_discovered_devices([p0, p1], primary_device_path=p0.path)
    assert snaps[1].connected is True
    assert created[p1.path].open_count == 1
    assert created[p1.path].write_count == 0
    # Explicit profile selection with auto_assign_player_leds=False preserves profile's player_leds
    snap = hub.select_slot_profile(1, "racing_sim")
    assert snap.player_led_mask == BUILTIN_PROFILES["racing_sim"].player_leds
    # apply_slot_output with player_leds=None does not override LEDs
    assert hub.apply_slot_output(1, OutputCommand(lightbar_rgb=(1, 2, 3), player_leds=None)) is True
    assert created[p1.path].sent_commands[-1].player_leds is None
    hub.close_all()


# =============================================================================
# 2. HOTPLUG STABILITY, OVERFLOW, PROMOTION TO PRIMARY & MAX_SLOTS=1
# =============================================================================


def test_hotplug_slot_stability_overflow_and_primary_promotion() -> None:
    created: list[_FakeTransport] = []
    by_path: dict[str, list[_FakeTransport]] = {}

    def factory(info: DeviceInfo) -> _FakeTransport:
        tx = _FakeTransport(info)
        created.append(tx)
        by_path.setdefault(info.path, []).append(tx)
        return tx

    hub = MultiControllerHub(transport_factory=factory)
    p0, p1, p2, p3, p4, p5 = (_make_dev(i) for i in range(6))

    # Overflow beyond 4 pads safely ignored
    snaps = hub.sync_discovered_devices([p0, p1, p2, p3, p4, p5], primary_device_path=p0.path)
    assert [s.device_key for s in snaps[1:]] == [
        compute_device_key(p1.path),
        compute_device_key(p2.path),
        compute_device_key(p3.path),
    ]
    assert p4.path not in by_path and p5.path not in by_path

    # Unplug Slot 1 (p1) -> Slots 2 & 3 MUST keep their exact IDs and open transports!
    snaps = hub.sync_discovered_devices([p0, p2, p3], primary_device_path=p0.path)
    assert by_path[p1.path][0].close_count == 1
    assert snaps[1].connected is False
    assert snaps[1].device_key == ""
    assert snaps[2].device_key == compute_device_key(p2.path)
    assert snaps[3].device_key == compute_device_key(p3.path)
    assert by_path[p2.path][0].open_count == 1
    assert by_path[p3.path][0].open_count == 1

    # Plug in new pad p4 -> takes lowest free slot (Slot 1), Slots 2 & 3 unchanged
    snaps = hub.sync_discovered_devices([p0, p2, p3, p4], primary_device_path=p0.path)
    assert snaps[1].device_key == compute_device_key(p4.path)
    assert snaps[1].connected is True
    assert snaps[1].player_led_mask == SLOT_PLAYER_LED_MASKS[1]
    assert snaps[2].device_key == compute_device_key(p2.path)
    assert snaps[3].device_key == compute_device_key(p3.path)

    # Promote secondary pad p2 (Slot 2) to primary Slot 0 -> old Slot 2 handle closed cleanly!
    hub.update_primary_slot(device_info=p2, connected=True, input_state=None, profile_id="default")
    snaps = hub.sync_discovered_devices([p2, p3, p4])
    assert by_path[p2.path][0].close_count == 1
    assert snaps[0].device_key == compute_device_key(p2.path)
    assert snaps[1].device_key == compute_device_key(p4.path)
    assert snaps[2].connected is False and snaps[2].device_key == ""
    assert snaps[3].device_key == compute_device_key(p3.path)

    hub.close_all()


def test_max_slots_one_never_opens_secondary_handles() -> None:
    opened: list[DeviceInfo] = []
    hub = MultiControllerHub(
        max_slots=1,
        transport_factory=lambda info: (opened.append(info), _FakeTransport(info))[1],
    )
    p0, p1 = _make_dev(0), _make_dev(1)
    hub.update_primary_slot(device_info=p0, connected=True, input_state=None, profile_id="default")
    snaps = hub.sync_discovered_devices([p0, p1])
    assert len(snaps) == 1
    assert snaps[0].is_primary is True
    assert opened == []


# =============================================================================
# 3. YIELD MODE & PREFERRED SLOT RESTORATION
# =============================================================================


def test_yield_mode_closes_all_secondary_handles_and_restores_exact_slots() -> None:
    transports: list[_FakeTransport] = []
    fail_first_close = {"armed": True}

    def factory(info: DeviceInfo) -> _FakeTransport:
        close_err = None
        if info.path.endswith("pad0001&0&0000") and fail_first_close["armed"]:
            fail_first_close["armed"] = False
            close_err = OSError(f"close failed on {info.path}")
        tx = _FakeTransport(info, fail_close=close_err)
        transports.append(tx)
        return tx

    hub = MultiControllerHub(transport_factory=factory)
    p0, p1, p2, p3 = (_make_dev(i) for i in range(4))
    hub.update_primary_slot(device_info=p0, connected=True, input_state=None, profile_id="default")
    hub.sync_discovered_devices([p0, p1, p2, p3])
    hub.select_slot_profile(1, "fps_shooter")
    hub.select_slot_profile(2, "racing_sim")

    # Enter yield: even though Slot 1 close() raises OSError, Slots 2 & 3 MUST close too!
    snaps = hub.sync_discovered_devices([p0, p1, p2, p3], yield_active=True)
    assert all(tx.close_count == 1 for tx in transports)
    assert snaps[0].connected is True
    assert [s.connected for s in snaps[1:]] == [False, False, False]
    assert snaps[1].profile_id == "fps_shooter"
    assert snaps[2].profile_id == "racing_sim"
    assert hub.get_status()["connected_count"] == 1

    # Exit yield with REVERSED enumeration order: pads MUST re-acquire exact same slot IDs!
    snaps = hub.sync_discovered_devices([p0, p3, p2, p1], yield_active=False)
    assert [s.connected for s in snaps] == [True, True, True, True]
    assert snaps[1].device_key == compute_device_key(p1.path)
    assert snaps[2].device_key == compute_device_key(p2.path)
    assert snaps[3].device_key == compute_device_key(p3.path)
    assert snaps[1].profile_id == "fps_shooter"
    assert snaps[2].profile_id == "racing_sim"
    # Verify Slot 1 reopened with fps_shooter right_trigger weapon and Slot 1 LED mask 0x0A
    reopened_p1 = [t for t in transports if t.device_info.path == p1.path][-1]
    assert reopened_p1.sent_commands[0].right_trigger is not None
    assert reopened_p1.sent_commands[0].right_trigger.mode == "weapon"
    assert reopened_p1.sent_commands[0].player_leds == SLOT_PLAYER_LED_MASKS[1]

    # Yield with Slot 1 promoted to primary clears Slot 1 device assignment cleanly
    snaps = hub.sync_discovered_devices(
        [p1, p2, p3], primary_device_path=p1.path, yield_active=True
    )
    assert snaps[1].device_key == ""
    assert snaps[2].device_key == compute_device_key(p2.path)

    # Yield with no primary connected exercises empty primary_path yield branch cleanly
    hub.update_primary_slot(
        device_info=None, connected=False, input_state=None, profile_id="default"
    )
    snaps_empty_p = hub.sync_discovered_devices([], yield_active=True)
    assert snaps_empty_p[0].connected is False

    # After close_all(), preferred slots still restore p2->2 and p3->3 on re-sync!
    hub.close_all()
    snaps = hub.sync_discovered_devices([p1, p3, p2], primary_device_path=p1.path)
    assert snaps[2].device_key == compute_device_key(p2.path)
    assert snaps[3].device_key == compute_device_key(p3.path)
    hub.close_all()


# =============================================================================
# 4. PER-SLOT FAULT ISOLATION & CLOSE_ALL IDEMPOTENCE
# =============================================================================


def test_fault_isolation_across_open_init_read_write_and_close_all() -> None:
    p0, p1, p2, p3 = (_make_dev(i) for i in range(4))
    tx_map: dict[str, _FakeTransport] = {}
    p1_open_should_fail = {"flag": True}
    p2_init_write_should_fail = {"flag": True}

    def factory(info: DeviceInfo) -> _FakeTransport:
        if info.path == p1.path and p1_open_should_fail["flag"]:
            tx = _FakeTransport(info, fail_open=OSError("Win32 error 5 on open"))
        elif info.path == p2.path and p2_init_write_should_fail["flag"]:
            tx = _FakeTransport(info, fail_first_write=OSError("Win32 error 31 on init write"))
        else:
            tx = _FakeTransport(
                info,
                inputs=[InputState(lx=200, battery_percent=65, battery_status="discharging")],
            )
        tx_map[info.path] = tx
        return tx

    hub = MultiControllerHub(transport_factory=factory)
    hub.update_primary_slot(device_info=p0, connected=True, input_state=None, profile_id="default")

    # Slot 1 fails open(), Slot 2 fails initial send_output(), Slot 3 succeeds!
    snaps = hub.sync_discovered_devices([p0, p1, p2, p3])
    assert snaps[0].connected is True
    assert snaps[1].connected is False and snaps[1].last_error is not None
    assert tx_map[p1.path].close_count == 1  # No leaked handle on open failure
    assert snaps[2].connected is False and snaps[2].last_error is not None
    assert tx_map[p2.path].close_count == 1  # No leaked handle on init write failure
    assert snaps[3].connected is True and snaps[3].last_error is None

    # Retry succeeds and clears last_error on Slots 1 and 2
    p1_open_should_fail["flag"] = False
    p2_init_write_should_fail["flag"] = False
    snaps = hub.sync_discovered_devices([p0, p1, p2, p3])
    assert all(s.connected and s.last_error is None for s in snaps)

    # Configure polling behaviors:
    # Slot 1: returns valid InputState; Slot 2: raises OSError; Slot 3: Win32 silent disconnect
    tx1, tx2, tx3 = tx_map[p1.path], tx_map[p2.path], tx_map[p3.path]
    tx2.fail_read = OSError("HID ReadFile Win32 error 1167")
    tx3._inputs.clear()
    tx3.silent_disconnect_on_read = True

    polled = hub.poll_secondary_inputs(timeout_ms=2)
    assert list(polled) == [1]
    assert polled[1].lx == 200
    status = hub.get_status()
    assert status["slots"][0]["connected"] is True
    assert status["slots"][1]["connected"] is True
    assert status["slots"][1]["battery_percent"] == 65
    assert status["slots"][2]["connected"] is False
    assert "1167" in status["slots"][2]["last_error"]
    assert tx2.close_count == 1
    assert status["slots"][3]["connected"] is False
    assert status["slots"][3]["last_error"] == "Controller disconnected"
    assert tx3.close_count == 1

    # Normal read timeout (None while still connected) keeps Slot 1 connected
    assert hub.poll_secondary_inputs(timeout_ms=0) == {}
    assert hub.get_status()["slots"][1]["connected"] is True

    # Write failure on Slot 1 isolates fault, closes handle, returns False
    tx1.fail_write = OSError("HID WriteFile failed")
    assert hub.apply_slot_output(1, OutputCommand(lightbar_rgb=(1, 2, 3))) is False
    assert tx1.close_count == 1
    assert hub.get_status()["slots"][1]["connected"] is False
    assert hub.get_status()["slots"][1]["last_error"] is not None

    # select_slot_profile write failure isolates fault & returns updated disconnected snapshot
    snaps = hub.sync_discovered_devices([p0, p1, p2, p3])
    assert all(s.connected for s in snaps)
    tx_map[p2.path].fail_write = OSError("profile flush error")
    bad_snap = hub.select_slot_profile(2, "racing_sim")
    assert bad_snap.connected is False
    assert bad_snap.profile_id == "racing_sim"
    assert bad_snap.last_error is not None
    assert hub.get_status()["slots"][1]["connected"] is True
    assert hub.get_status()["slots"][3]["connected"] is True

    # close_all() closes EVERY remaining transport even when one close() raises OSError,
    # never touches Slot 0, and is idempotent!
    tx_map[p1.path].fail_close = OSError("close exploded")
    p3_tx = tx_map[p3.path]
    hub.close_all()
    assert tx_map[p1.path].close_count == 1
    assert p3_tx.close_count == 1
    assert hub.get_status()["slots"][0]["connected"] is True
    assert hub.get_status()["connected_count"] == 1
    hub.close_all()  # Idempotent second call
    assert p3_tx.close_count == 1


# =============================================================================
# 5. LOCK-FREE I/O, CONCURRENCY RACES & MULTITHREADED STRESS TEST
# =============================================================================


def test_lock_free_io_during_open_poll_write_profile_and_close() -> None:
    hub: MultiControllerHub
    profile_calls = 0

    def lookup(pid: str) -> OutputCommand:
        nonlocal profile_calls
        profile_calls += 1
        assert hub._lock.acquire(blocking=False), "profile_lookup called while holding _lock!"
        hub._lock.release()
        return BUILTIN_PROFILES.get(pid, BUILTIN_PROFILES["default"]).to_output_command()

    def factory(info: DeviceInfo) -> _FakeTransport:
        assert hub._lock.acquire(blocking=False), "transport_factory called while holding _lock!"
        hub._lock.release()
        return _FakeTransport(
            info,
            assert_unlocked_lock=hub._lock,
            inputs=[InputState(rx=210, battery_percent=70, battery_status="discharging")],
        )

    hub = MultiControllerHub(transport_factory=factory, profile_lookup=lookup)
    p0, p1 = _make_dev(0), _make_dev(1)
    hub.sync_discovered_devices([p0, p1], primary_device_path=p0.path)
    assert hub.poll_secondary_inputs(timeout_ms=1)[1].rx == 210
    assert hub.apply_slot_output(1, OutputCommand(lightbar_rgb=(10, 20, 30))) is True
    assert hub.select_slot_profile(1, "fps_shooter").connected is True
    hub.close_all()
    assert profile_calls >= 2


def test_concurrent_open_vs_close_all_yield_duplicate_sync_and_vanish_no_leaks() -> None:
    p0, p1 = _make_dev(0), _make_dev(1)

    # Race A: close_all() arrives while Slot 1 open() is blocked AND Slot 2 is queued ->
    # Slot 1 MUST be closed (0 leaks) AND Slot 2 hits pre-factory epoch abort!
    started_a, release_a = threading.Event(), threading.Event()
    p2_a = _make_dev(2)
    tx_a = _FakeTransport(p1, open_started=started_a, open_release=release_a)
    tx_a2 = _FakeTransport(p2_a)
    hub_a = MultiControllerHub(
        transport_factory=lambda info: tx_a if info.path == p1.path else tx_a2
    )
    t = threading.Thread(
        target=hub_a.sync_discovered_devices, args=([p0, p1, p2_a],),
        kwargs={"primary_device_path": p0.path},
    )
    t.start()
    assert started_a.wait(timeout=2.0)
    # Concurrent duplicate sync while Slot 1 is mid-open MUST NOT double-open p1!
    hub_a.sync_discovered_devices([p0, p1, p2_a], primary_device_path=p0.path)
    assert tx_a.open_count == 1
    hub_a.close_all()
    release_a.set()
    t.join(timeout=3.0)
    assert tx_a.close_count == 1
    assert tx_a2.open_count == 0
    assert hub_a.get_status()["slots"][1]["connected"] is False

    # Race B: device vanishes mid-open -> tx MUST be closed & slot cleared cleanly
    started_b, release_b = threading.Event(), threading.Event()
    tx_b = _FakeTransport(p1, open_started=started_b, open_release=release_b)
    hub_b = MultiControllerHub(transport_factory=lambda _: tx_b)
    t2 = threading.Thread(
        target=hub_b.sync_discovered_devices, args=([p0, p1],),
        kwargs={"primary_device_path": p0.path},
    )
    t2.start()
    assert started_b.wait(timeout=2.0)
    hub_b.sync_discovered_devices([p0], primary_device_path=p0.path)
    release_b.set()
    t2.join(timeout=3.0)
    assert tx_b.close_count == 1
    assert hub_b.get_status()["slots"][1]["connected"] is False
    assert hub_b.get_status()["slots"][1]["device_key"] == ""

    # Race C: stale poll failure MUST NOT clobber a newly opened transport in same slot
    r_started, r_release = threading.Event(), threading.Event()
    p2 = _make_dev(2)
    tx_old = _FakeTransport(
        p1,
        fail_read=OSError("old handle died"),
        read_started=r_started,
        read_release=r_release,
    )
    tx_new = _FakeTransport(p2)
    hub_c = MultiControllerHub(
        transport_factory=lambda info: tx_old if info.path == p1.path else tx_new
    )
    hub_c.sync_discovered_devices([p0, p1], primary_device_path=p0.path)
    poller = threading.Thread(target=hub_c.poll_secondary_inputs, args=(1,))
    poller.start()
    assert r_started.wait(timeout=2.0)
    # Swap Slot 1 from p1 -> p2 while old read is in flight
    hub_c.sync_discovered_devices([p0, p2], primary_device_path=p0.path)
    r_release.set()
    poller.join(timeout=3.0)
    slot1 = hub_c.get_status()["slots"][1]
    assert slot1["connected"] is True
    assert slot1["device_key"] == compute_device_key(p2.path)
    assert slot1["last_error"] is None
    hub_c.close_all()


def test_multithreaded_stress_zero_exceptions_and_zero_leaked_handles() -> None:
    live_lock = threading.Lock()
    live_transports: set[_FakeTransport] = set()
    errors: list[BaseException] = []

    class _TrackedTransport(_FakeTransport):
        def open(self) -> None:
            super().open()
            with live_lock:
                live_transports.add(self)

        def close(self) -> None:
            try:
                super().close()
            finally:
                with live_lock:
                    live_transports.discard(self)

    hub = MultiControllerHub(
        transport_factory=lambda info: _TrackedTransport(
            info, inputs=[InputState(lx=140, battery_percent=80, battery_status="discharging")]
        )
    )
    pads = [_make_dev(i, mode=("bluetooth" if i % 2 else "usb")) for i in range(4)]
    hub.update_primary_slot(
        device_info=pads[0], connected=True, input_state=None, profile_id="default"
    )
    stop = threading.Event()

    def _run_safe(fn: Any) -> None:
        try:
            while not stop.is_set():
                fn()
        except BaseException as exc:  # pragma: no cover - test failure collector
            errors.append(exc)

    toggle = {"n": 0}

    def sync_worker() -> None:
        toggle["n"] += 1
        n = toggle["n"]
        if n % 7 == 0:
            hub.sync_discovered_devices(pads, yield_active=True)
        elif n % 5 == 0:
            hub.sync_discovered_devices([pads[0], pads[2], pads[3]])
        else:
            hub.sync_discovered_devices(pads)

    threads = [
        threading.Thread(target=_run_safe, args=(sync_worker,)),
        threading.Thread(target=_run_safe, args=(lambda: hub.poll_secondary_inputs(0),)),
        threading.Thread(
            target=_run_safe,
            args=(lambda: hub.apply_slot_output(1, OutputCommand(lightbar_rgb=(5, 6, 7))),),
        ),
        threading.Thread(
            target=_run_safe,
            args=(lambda: hub.select_slot_profile(2, "racing_sim"),),
        ),
        threading.Thread(target=_run_safe, args=(hub.get_status,)),
        threading.Thread(target=_run_safe, args=(hub.get_dsu_slot_states,)),
    ]
    for th in threads:
        th.start()
    time.sleep(0.18)
    stop.set()
    for th in threads:
        th.join(timeout=3.0)
    hub.close_all()

    assert errors == []
    with live_lock:
        assert live_transports == set(), f"Leaked open transports: {len(live_transports)}"


# =============================================================================
# 6. ZERO-PII TORTURE TEST
# =============================================================================


def test_zero_pii_torture_across_status_snapshots_errors_and_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    raw_hid = r"\\?\hid#vid_054c&pid_0ce6#7&1234abcd&0&0000"
    raw_mac = "AA:BB:CC:DD:EE:FF"
    raw_serial = "SN-SECRET-9999"
    raw_fs = r"C:\Users\Victim\secret"
    raw_unc = r"\\fileserver\private\dump.bin"
    raw_pipe = r"\\.\pipe\dualsense_secret"

    assert compute_device_key("") == ""
    expected_key = hashlib.sha256(raw_hid.encode("utf-8")).hexdigest()[:12]
    assert compute_device_key(raw_hid) == expected_key

    toxic_dev = _make_dev(
        1, mode="bluetooth", path=raw_hid, mac=raw_mac, serial=raw_serial
    )
    toxic_msg = (
        f"Open failed {raw_hid!r} path={raw_hid.upper()} mac={raw_mac} "
        f"compact={raw_mac.replace(':', '').lower()} dash=aa-bb-cc-dd-ee-ff "
        f"serial={raw_serial.lower()} fs={raw_fs} unc={raw_unc} pipe={raw_pipe} "
        f"inst=hid#vid_054c&pid_0df2#9&beef\r\n\x00\x1b[31m\u202eEND"
    )

    hub = MultiControllerHub(
        transport_factory=lambda info: _FakeTransport(
            info,
            fail_open=OSError(toxic_msg),
            fail_close=OSError(f"close {raw_hid} {raw_mac} {raw_serial}"),
        )
    )
    with caplog.at_level(logging.DEBUG, logger="dualsense_bridge.core.multi_pad"):
        snaps = hub.sync_discovered_devices([toxic_dev])

    status = hub.get_status()
    serialized = json.dumps(status)
    snap_dict = snaps[1].to_dict()
    last_err = snaps[1].last_error or ""
    all_text = "\n".join([serialized, json.dumps(snap_dict), last_err, caplog.text])
    lower_all = all_text.lower()

    forbidden_substrings = (
        raw_hid.lower(),
        "1234abcd",
        "vid_054c",
        raw_mac.lower(),
        "aa-bb-cc-dd-ee-ff",
        "aabbccddeeff",
        raw_serial.lower(),
        raw_fs.lower(),
        "victim",
        "fileserver",
        "dualsense_secret",
        "9&beef",
        "\r",
        "\x00",
        "\x1b",
        "\u202e",
    )
    for secret in forbidden_substrings:
        assert secret not in lower_all, f"PII leaked ({secret!r}) in output!"
    for forbidden_key in ("path", "mac_address", "serial"):
        assert forbidden_key not in snap_dict
    assert snap_dict["device_key"] == expected_key

    # Direct scrub_slot_error edge cases: empty OSError, length bound, compact MAC token, str input
    assert scrub_slot_error(OSError()) == "OSError"
    long_scrubbed = scrub_slot_error("A" * 500)
    assert len(long_scrubbed) <= 200 and long_scrubbed.endswith("...")
    compact_scrubbed = scrub_slot_error(
        "peer AA:BB:CC:DD:EE:FF failed", sensitive_tokens=["AABBCCDDEEFF", "", "  "]
    )
    assert "AA:BB" not in compact_scrubbed
    assert "[redacted]" in compact_scrubbed


# =============================================================================
# 7. BLUETOOTH BANDWIDTH WARNING BOUNDARIES
# =============================================================================


def test_bt_bandwidth_warning_exact_boundaries() -> None:
    assert "0x32" in BT_BANDWIDTH_ADVISORY
    assert "3 kHz" in BT_BANDWIDTH_ADVISORY
    assert "USB-C" in BT_BANDWIDTH_ADVISORY
    assert "Slot 0" in BT_BANDWIDTH_ADVISORY

    hub = MultiControllerHub(transport_factory=lambda info: _FakeTransport(info))
    u0 = _make_dev(0, mode="usb")
    u1 = _make_dev(1, mode="usb")
    u2 = _make_dev(2, mode="usb")
    b0 = _make_dev(10, mode="bluetooth")
    b1 = _make_dev(11, mode="bluetooth")
    b2 = _make_dev(12, mode="bluetooth")
    m0 = _make_dev(20, mode="mock")
    m1 = _make_dev(21, mode="mock")

    # 0 BT (all USB)
    hub.update_primary_slot(device_info=u0, connected=True, input_state=None, profile_id="default")
    hub.sync_discovered_devices([u0, u1, u2])
    st = hub.get_status()
    assert (st["bt_connected_count"], st["bt_bandwidth_warning"], st["bt_bandwidth_advisory"]) == (
        0, False, "",
    )

    # 1 BT (+ USB pads) -> no warning
    hub.sync_discovered_devices([u0, b1, u2])
    st = hub.get_status()
    assert st["bt_connected_count"] == 1
    assert st["bt_bandwidth_warning"] is False
    assert st["bt_bandwidth_advisory"] == ""

    # 2 BT (Slot 1 + Slot 2, Slot 0 USB) -> warning True
    hub.sync_discovered_devices([u0, b1, b2])
    st = hub.get_status()
    assert st["bt_connected_count"] == 2
    assert st["bt_bandwidth_warning"] is True
    assert st["bt_bandwidth_advisory"] == BT_BANDWIDTH_ADVISORY

    # 2 BT (Slot 0 + Slot 1) -> warning True
    hub.update_primary_slot(device_info=b0, connected=True, input_state=None, profile_id="default")
    hub.sync_discovered_devices([b0, b1, u2])
    st = hub.get_status()
    assert st["bt_connected_count"] == 2 and st["bt_bandwidth_warning"] is True

    # 3 BT -> warning True
    hub.sync_discovered_devices([b0, b1, b2])
    st = hub.get_status()
    assert st["bt_connected_count"] == 3 and st["bt_bandwidth_warning"] is True

    # Yield disconnects secondary BT pads -> only Slot 0 BT remains -> warning False!
    hub.sync_discovered_devices([b0, b1, b2], yield_active=True)
    st = hub.get_status()
    assert st["bt_connected_count"] == 1 and st["bt_bandwidth_warning"] is False

    # Disconnected Slot 0 BT + 1 connected BT + mock pads -> mock & disconnected don't count!
    hub.update_primary_slot(device_info=b0, connected=False, input_state=None, profile_id="default")
    hub.sync_discovered_devices([b1, m0, m1])
    st = hub.get_status()
    assert st["bt_connected_count"] == 1
    assert st["connected_count"] == 3
    assert st["bt_bandwidth_warning"] is False
    hub.close_all()


# =============================================================================
# 8. OPCODE FIREWALL & WIRE-LEVEL AUDIO-HAPTICS GUARD
# =============================================================================


def test_opcode_firewall_and_wire_audio_haptics_coexistence() -> None:
    tx_map: dict[str, _FakeTransport] = {}
    hub = MultiControllerHub(
        transport_factory=lambda info: tx_map.setdefault(info.path, _FakeTransport(info)),
        allow_unofficial_triggers=False,
    )
    p0 = _make_dev(0, mode="usb")
    p1_usb = _make_dev(1, mode="usb")
    p2_bt = _make_dev(2, mode="bluetooth")
    hub.sync_discovered_devices([p0, p1_usb, p2_bt], primary_device_path=p0.path)

    # Official modes pass on left & right triggers
    official_effects = (
        TriggerEffect(mode="off"),
        TriggerEffect(mode="feedback", position=2, strength=6),
        TriggerEffect(mode="weapon", position=2, end_position=5, strength=7),
        TriggerEffect(mode="vibration", position=3, strength=5, frequency=25),
    )
    for eff in official_effects:
        assert hub.apply_slot_output(1, OutputCommand(left_trigger=eff, right_trigger=eff)) is True

    # Unofficial modes blocked by default even if command.allow_unofficial_triggers=True
    unofficial_effects = (
        TriggerEffect(mode="bow", position=1, end_position=6, strength=5, snap_force=6),
        TriggerEffect(mode="galloping", position=1, end_position=7, frequency=10),
        TriggerEffect(mode="machine", position=1, end_position=7, frequency=20),
    )
    for eff in unofficial_effects:
        with pytest.raises(UnsafeTriggerOpcodeError):
            hub.apply_slot_output(
                1, OutputCommand(right_trigger=eff, allow_unofficial_triggers=True)
            )

    # select_slot_profile blocks unofficial builtin profile BEFORE mutating slot.profile_id!
    with pytest.raises(UnsafeTriggerOpcodeError):
        hub.select_slot_profile(1, "bow_adventure")
    assert hub.get_status()["slots"][1]["profile_id"] == "default"

    # preserve_audio_haptics=True FORCED on USB and BT raw wire bytes even if caller passes False!
    rumble_cmd = OutputCommand(
        enable_rumble=True,
        motor_left=180,
        motor_right=95,
        preserve_audio_haptics=False,
        player_leds=None,
    )
    assert hub.apply_slot_output(1, rumble_cmd) is True
    assert hub.apply_slot_output(2, rumble_cmd) is True

    usb_raw = tx_map[p1_usb.path].sent_raw[-1]
    assert usb_raw[0] == 0x02
    assert (usb_raw[1] & int(ValidFlag0.COMPATIBLE_VIBRATION | ValidFlag0.HAPTICS_SELECT)) == 0x03
    assert (usb_raw[39] & int(ValidFlag2.COMPATIBLE_VIBRATION2)) == 0x04
    assert (usb_raw[44] & 0x1F) == SLOT_PLAYER_LED_MASKS[1]

    bt_raw = tx_map[p2_bt.path].sent_raw[-1]
    assert bt_raw[0] == 0x31
    assert (bt_raw[3] & int(ValidFlag0.COMPATIBLE_VIBRATION | ValidFlag0.HAPTICS_SELECT)) == 0x03
    assert (bt_raw[41] & int(ValidFlag2.COMPATIBLE_VIBRATION2)) == 0x04
    assert (bt_raw[46] & 0x1F) == SLOT_PLAYER_LED_MASKS[2]

    # Explicit player_leds updates cached mask; Slot 0 & disconnected Slot 3 return False
    assert hub.apply_slot_output(1, OutputCommand(player_leds=0x1F)) is True
    assert hub.get_status()["slots"][1]["player_led_mask"] == 0x1F
    assert hub.apply_slot_output(0, OutputCommand(lightbar_rgb=(1, 2, 3))) is False
    assert hub.apply_slot_output(3, OutputCommand(lightbar_rgb=(1, 2, 3))) is False

    # Hub with allow_unofficial_triggers=True permits bow, STILL blocks cmd flag=False & 0xFC..0xFE
    hub_u = MultiControllerHub(
        transport_factory=lambda info: _FakeTransport(info),
        allow_unofficial_triggers=True,
    )
    hub_u.sync_discovered_devices([p0, p1_usb], primary_device_path=p0.path)
    bow = TriggerEffect(mode="bow", position=1, end_position=6, strength=5, snap_force=6)
    assert hub_u.apply_slot_output(
        1, OutputCommand(right_trigger=bow, allow_unofficial_triggers=True)
    )
    with pytest.raises(UnsafeTriggerOpcodeError):
        hub_u.apply_slot_output(
            1, OutputCommand(right_trigger=bow, allow_unofficial_triggers=False)
        )
    for bad_op in (0xFC, 0xFD, 0xFE, 0x01, 0x02, 0x06, 0x11, 0x12):
        with pytest.raises(UnsafeTriggerOpcodeError):
            hub_u.apply_slot_output(1, OutputCommand(left_trigger=_RogueTrigger(raw_opcode=bad_op)))
    assert TriggerOpcode.BOW == 0x22
    hub.close_all()
    hub_u.close_all()


# =============================================================================
# 9. DSU SNAPSHOT, PROFILE SELECTION, ACTIVE SLOT & STRICT VALIDATION
# =============================================================================


def test_dsu_slot_states_profile_selection_and_active_slot() -> None:
    tx_map: dict[str, _FakeTransport] = {}
    hub = MultiControllerHub(
        transport_factory=lambda info: tx_map.setdefault(
            info.path,
            _FakeTransport(info, inputs=[InputState(lx=42, gyro=(10, 20, 30))]),
        )
    )
    p0 = _make_dev(0, mode="usb")
    p1 = _make_dev(1, mode="bluetooth")
    p0_inp = InputState(ry=222, accel=(1, 2, 3))
    hub.update_primary_slot(
        device_info=p0, connected=True, input_state=p0_inp, profile_id="default"
    )
    hub.sync_discovered_devices([p0, p1])

    # Before poll: Slot 1 returns default InputState; Slot 0 returns p0_inp; disconnected excluded
    dsu_before = hub.get_dsu_slot_states()
    assert set(dsu_before) == {0, 1}
    assert dsu_before[0] == (p0_inp, "usb", True)
    assert dsu_before[1] == (InputState(), "bluetooth", True)

    # After poll: Slot 1 reflects latest polled InputState
    hub.poll_secondary_inputs(timeout_ms=1)
    dsu_after = hub.get_dsu_slot_states()
    assert dsu_after[1] == (InputState(lx=42, gyro=(10, 20, 30)), "bluetooth", True)

    # Slot 0 select_slot_profile records cleanly without touching any transport
    s0_snap = hub.select_slot_profile(0, "bow_adventure")
    assert s0_snap.profile_id == "bow_adventure"
    assert p0.path not in tx_map

    # Secondary unknown-but-valid profile falls back to safe default slot command
    s1_custom = hub.select_slot_profile(1, "user_custom_01")
    assert s1_custom.profile_id == "user_custom_01"
    assert tx_map[p1.path].sent_commands[-1].lightbar_rgb == SLOT_DEFAULT_RGB[1]
    assert tx_map[p1.path].sent_commands[-1].player_leds == SLOT_PLAYER_LED_MASKS[1]

    # Disconnected secondary slot records profile without I/O and applies when connected later
    s2_disc = hub.select_slot_profile(2, "racing_sim")
    assert s2_disc.connected is False and s2_disc.profile_id == "racing_sim"

    # Active slot switching
    assert hub.get_status()["active_slot"] == 0
    assert hub.set_active_slot(2) == 2
    assert hub.get_status()["active_slot"] == 2
    hub.close_all()


def test_strict_input_validation_all_boundaries() -> None:
    # max_slots validation
    for bad_max in (0, -1, 5, True, False, "2", 2.5):
        with pytest.raises(ValueError):
            MultiControllerHub(max_slots=bad_max)  # type: ignore[arg-type]

    # Constructor TypeErrors
    with pytest.raises(TypeError):
        MultiControllerHub(auto_assign_player_leds=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        MultiControllerHub(allow_unofficial_triggers="no")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        MultiControllerHub(transport_factory="not_callable")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        MultiControllerHub(profile_lookup=123)  # type: ignore[arg-type]

    hub = MultiControllerHub(max_slots=3, transport_factory=lambda info: _FakeTransport(info))

    # update_primary_slot validation
    with pytest.raises(TypeError):
        hub.update_primary_slot(
            device_info="bad", connected=True, input_state=None, profile_id="default"  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        hub.update_primary_slot(
            device_info=None, connected=1, input_state=None, profile_id="default"  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError):
        hub.update_primary_slot(
            device_info=None, connected=True, input_state="bad", profile_id="default"  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError):
        hub.update_primary_slot(
            device_info=None, connected=True, input_state=None, profile_id="../evil"
        )

    # sync_discovered_devices validation
    for bad_devs in ("abc", b"abc", 123, ["not_a_device"]):
        with pytest.raises(TypeError):
            hub.sync_discovered_devices(bad_devs)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        hub.sync_discovered_devices([], primary_device_path=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        hub.sync_discovered_devices([], yield_active=1)  # type: ignore[arg-type]

    # poll_secondary_inputs validation
    for bad_timeout in (-1, True, False, "1", 1.5):
        with pytest.raises(ValueError):
            hub.poll_secondary_inputs(timeout_ms=bad_timeout)  # type: ignore[arg-type]

    # slot_id & profile_id validation (max_slots=3 -> valid slots 0, 1, 2)
    for bad_slot in (-1, 3, True, False, "1"):
        with pytest.raises(ValueError):
            hub.set_active_slot(bad_slot)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            hub.select_slot_profile(bad_slot, "default")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            hub.apply_slot_output(bad_slot, OutputCommand())  # type: ignore[arg-type]

    for bad_pid in ("", "../escape", "CON", "aux", "bad\x00name", 123):
        with pytest.raises(ValueError):
            hub.select_slot_profile(1, bad_pid)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        hub.apply_slot_output(1, "not_a_command")  # type: ignore[arg-type]

    # profile_lookup returning wrong type
    bad_hub = MultiControllerHub(
        transport_factory=lambda info: _FakeTransport(info),
        profile_lookup=lambda _: "not_a_cmd",  # type: ignore[arg-type,return-value]
    )
    with pytest.raises(TypeError):
        bad_hub.select_slot_profile(1, "default")

    # PII helpers type validation
    with pytest.raises(TypeError):
        compute_device_key(123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        scrub_slot_error(123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        scrub_slot_error("err", sensitive_tokens="bare_str_rejected")
    # Non-string elements in sensitive_tokens are ignored safely
    assert scrub_slot_error("plain error", sensitive_tokens=[123, "secret"]) == "plain error"  # type: ignore[list-item]
    snap = ControllerSlotSnapshot(
        0, True, "", "", 0, "usb", False, 0, "unknown", 0x04, "default", None
    )
    assert isinstance(snap, ControllerSlotSnapshot)
