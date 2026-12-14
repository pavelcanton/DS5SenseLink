"""Wave 4.2A TDD test suite for protocol and transport fixes (lane42a_proto_transport)."""

from __future__ import annotations

import ctypes
import gc
import math
import struct
import threading
import weakref
from types import SimpleNamespace
from typing import Any, cast

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.protocol.calibration import (
    DEFAULT_ACCEL_SCALE_G_PER_LSB,
    DEFAULT_GYRO_SCALE_DPS_PER_LSB,
    ImuCalibration,
    calibrate_input_state,
)
from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_OUTPUT,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
    FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
    SONY_VID,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import verify_bt_crc32, write_bt_crc32_into
from dualsense_bridge.protocol.reports import (
    DS5DongleSnapshot,
    InputState,
    OutputCommand,
    build_bt_audio_sync,
    build_bt_output_report,
    build_common_output_payload,
    build_usb_output_report,
    compute_ds5_dongle_warnings,
    decode_board_revision,
    parse_ds5_dongle_config,
    parse_usb_input_report,
)
from dualsense_bridge.protocol.triggers import decode_trigger_feedback
from dualsense_bridge.transport import _win32_api as wapi
from dualsense_bridge.transport import _win32_enum as wenum
from dualsense_bridge.transport import win32_hid as whid
from dualsense_bridge.transport._win32_session import _HidSession
from dualsense_bridge.transport.base import DeviceInfo


def _make_fake_hid_caps(feature_report_ids: tuple[int, ...]) -> Any:
    """Fake hid.dll exposing HidD_GetPreparsedData / HidP_GetCaps / HidP_GetValueCaps."""

    def _get_pp(_handle: int, pp_out: Any) -> int:
        pp_out._obj.value = 0xCAFE
        return 1

    def _free_pp(_pp: Any) -> int:
        return 1

    def _get_caps(_pp: Any, caps_ptr: Any) -> int:
        caps_ptr._obj.NumberFeatureValueCaps = len(feature_report_ids)
        return wapi._HIDP_STATUS_SUCCESS

    def _get_val_caps(
        report_type: int, arr: Any, length_ptr: Any, _pp: Any
    ) -> int:
        assert report_type == wapi._HIDP_FEATURE_REPORT
        count = min(int(length_ptr._obj.value), len(feature_report_ids))
        for idx in range(count):
            arr[idx].ReportID = feature_report_ids[idx]
        length_ptr._obj.value = count
        return wapi._HIDP_STATUS_SUCCESS

    return SimpleNamespace(
        HidD_GetPreparsedData=_get_pp,
        HidD_FreePreparsedData=_free_pp,
        HidP_GetCaps=_get_caps,
        HidP_GetValueCaps=_get_val_caps,
    )


def _set_void_out(out_ptr: Any, value: int) -> None:
    ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = value


# ---------------------------------------------------------------------------
# 1. PROTO-002 / PROTO-001 (W1C-1b-HW-004): DualSense Edge board revision
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_edge_board_revision_unconditional_improved_rumble_and_no_advisory() -> None:
    edge_versions = (
        0x0000,
        0x0109,
        0x0114,
        0x0125,
        0x0144,
        0x0151,
        0x0165,
        0x0206,
        0x0223,
        0x0224,
    )
    for upd_ver in edge_versions:
        info = decode_board_revision(0x00000300, DUALSENSE_EDGE_PID, update_version=upd_ver)
        assert info.is_edge is True
        assert info.bdm_revision == "DualSense Edge"
        assert info.player_led_layout == "full"
        assert info.supports_improved_rumble is True, f"Edge 0x{upd_ver:04X} must support v2"
        assert info.firmware_advisory is None, f"Edge 0x{upd_ver:04X} must have no advisory"

    std_zero = decode_board_revision(0x00000300, DUALSENSE_PID, update_version=0x0000)
    assert std_zero.is_edge is False
    assert std_zero.supports_improved_rumble is False
    assert std_zero.firmware_advisory is None

    std_old = decode_board_revision(0x00000300, DUALSENSE_PID, update_version=0x0223)
    assert std_old.supports_improved_rumble is False
    assert std_old.firmware_advisory is not None
    assert "PlayStation Accessories" in std_old.firmware_advisory

    std_new = decode_board_revision(0x00000300, DUALSENSE_PID, update_version=0x0224)
    assert std_new.supports_improved_rumble is True
    assert std_new.firmware_advisory is None


# ---------------------------------------------------------------------------
# 2. PROTO-001 (M2B-001): Mode-dependent trigger feedback nibble decoder
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_decode_trigger_feedback_mode_dependent_nibbles_and_bounds() -> None:
    # Feedback mode: hi=0 -> standby/idle (motor_active=False), hi=1 -> resisting (True)
    fb_00 = decode_trigger_feedback(0x00, "feedback")
    assert fb_00.stop_location == 0
    assert fb_00.motor_active is False
    assert fb_00.motor_status in ("idle", "standby")

    fb_05 = decode_trigger_feedback(0x05, "feedback")
    assert fb_05.stop_location == 5
    assert fb_05.motor_active is False
    assert fb_05.motor_status == "standby"

    fb_10 = decode_trigger_feedback(0x10, "feedback")
    assert fb_10.stop_location == 0
    assert fb_10.motor_active is True
    assert fb_10.motor_status == "resisting"

    fb_15 = decode_trigger_feedback(0x15, "feedback")
    assert fb_15.stop_location == 5
    assert fb_15.motor_active is True
    assert fb_15.motor_status == "resisting"

    # Weapon mode: hi=0 ready (False), hi=1 wall (True), hi=2 fired (False)
    wp_03 = decode_trigger_feedback(0x03, "weapon")
    assert wp_03.stop_location == 3
    assert wp_03.motor_active is False
    assert wp_03.motor_status == "weapon_ready"

    wp_13 = decode_trigger_feedback(0x13, "weapon")
    assert wp_13.stop_location == 3
    assert wp_13.motor_active is True
    assert wp_13.motor_status == "weapon_wall"

    for raw_b, expected_stop in ((0x20, 0), (0x21, 1), (0x25, 5), (0x2F, 9)):
        wp_fired = decode_trigger_feedback(raw_b, "weapon")
        assert wp_fired.stop_location == expected_stop
        assert wp_fired.motor_active is False
        assert wp_fired.motor_status == "weapon_fired"

    # Vibration mode: hi=0 standby (False), hi=1 vibrating (True); no dead hi==0x4 branch
    vb_00 = decode_trigger_feedback(0x00, "vibration")
    assert vb_00.stop_location == 0
    assert vb_00.motor_active is False
    assert vb_00.motor_status == "standby"

    vb_14 = decode_trigger_feedback(0x14, "vibration")
    assert vb_14.stop_location == 4
    assert vb_14.motor_active is True
    assert vb_14.motor_status == "vibrating"

    vb_44 = decode_trigger_feedback(0x44, "vibration")
    assert vb_44.motor_status != "vibrating"
    assert vb_44.motor_active is False

    # Off mode
    off_00 = decode_trigger_feedback(0x00, "off")
    assert off_00.stop_location == 0
    assert off_00.motor_active is False
    assert off_00.motor_status == "idle"

    off_05 = decode_trigger_feedback(0x05, "off")
    assert off_05.stop_location == 5
    assert off_05.motor_active is False
    assert off_05.motor_status == "idle"

    # Exhaustive determinism across all 256 byte values and modes
    for mode in ("off", "feedback", "weapon", "vibration", "bow", "galloping", "machine", "other"):
        for byte_val in range(256):
            st = decode_trigger_feedback(byte_val, mode)
            assert 0 <= st.stop_location <= 9
            assert st.raw_byte == byte_val

    for bad_val in (-1, 256):
        with pytest.raises(ValueError):
            decode_trigger_feedback(bad_val)
    with pytest.raises(TypeError):
        decode_trigger_feedback(cast(Any, True))


# ---------------------------------------------------------------------------
# 3. PROTO-003 (M2B-003, M2B-004): SemVer + strict warnings + CRC32 TOCTOU
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_semver_prerelease_build_metadata_and_strict_warning_types() -> None:
    # Pre-releases below final 0.8.0 MUST trigger DONGLE_OUTDATED_FW
    for old_fw in ("0.8.0-rc1", "v0.8.0-beta.2+build42", "0.7.9+build1", "v0.7.5+gabcdef"):
        warns = compute_ds5_dongle_warnings(firmware_version=old_fw)
        assert "DONGLE_OUTDATED_FW" in warns, f"{old_fw!r} must trigger DONGLE_OUTDATED_FW"

    # Final 0.8.0 with +build metadata or newer versions MUST NOT trigger DONGLE_OUTDATED_FW
    for ok_fw in ("0.8.0", "0.8.0+build1", "v0.8.0+20261203", "0.8.1", "0.8.1-rc1"):
        warns = compute_ds5_dongle_warnings(firmware_version=ok_fw)
        assert "DONGLE_OUTDATED_FW" not in warns, f"{ok_fw!r} must not trigger outdated warning"

    # Strict type rejection: bool on int params and non-str firmware_version
    for param in ("rssi_dbm", "lock_volume", "trigger_reduce", "mic_select", "speaker_select"):
        with pytest.raises((TypeError, ValueError)):
            compute_ds5_dongle_warnings(**cast(dict[str, Any], {param: True}))
        with pytest.raises((TypeError, ValueError)):
            compute_ds5_dongle_warnings(**cast(dict[str, Any], {param: False}))

    for bad_fw in (None, 80, b"0.8.0", ["0.8.0"]):
        with pytest.raises((TypeError, ValueError)):
            compute_ds5_dongle_warnings(firmware_version=cast(Any, bad_fw))


@pytest.mark.unit
def test_write_bt_crc32_into_concurrent_mutation_and_resize_zero_toctou() -> None:
    buf = bytearray(65536)
    buf[0] = 0x31
    stop_evt = threading.Event()
    resize_blocked = [0]

    def _mutator() -> None:
        val = 0
        while not stop_evt.is_set():
            val = (val + 1) & 0xFF
            try:
                buf[1] = val
                buf[32768] = val ^ 0xAA
            except IndexError:
                pass
            try:
                buf.pop()
                buf.append(val)
            except (BufferError, IndexError):
                resize_blocked[0] += 1

    thread = threading.Thread(target=_mutator, daemon=True)
    thread.start()
    mismatches = 0
    errors: list[BaseException] = []
    try:
        for _ in range(400):
            try:
                out = write_bt_crc32_into(buf, BT_CRC_SEED_OUTPUT)
            except BaseException as exc:
                errors.append(exc)
                break
            if not verify_bt_crc32(out, seed=BT_CRC_SEED_OUTPUT):
                mismatches += 1
                break
    finally:
        stop_evt.set()
        thread.join(timeout=2.0)

    assert errors == [], f"Unexpected error during concurrent write_bt_crc32_into: {errors}"
    assert mismatches == 0, "CRC mismatch under concurrent bytearray mutation"
    assert resize_blocked[0] > 0, "Expected memoryview pin to block concurrent bytearray resize"


# ---------------------------------------------------------------------------
# 4. SEC-001 (P0): DeviceArrivalWatcher concurrent stop() / _drain_stale_handles() UAF
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_sec001_concurrent_stop_and_drain_never_unpins_active_trampoline() -> None:
    def _run_race(*, via_drain: bool) -> None:
        entered_unreg = threading.Event()
        release_unreg = threading.Event()
        unreg_calls: list[int] = []
        next_h = [500]

        def _reg(_flt: Any, _ctx: Any, _cb: Any, out_ptr: Any) -> int:
            next_h[0] += 1
            _set_void_out(out_ptr, next_h[0])
            return 0

        def _unreg(handle: int) -> int:
            unreg_calls.append(int(handle))
            if len(unreg_calls) == 1:
                entered_unreg.set()
                assert release_unreg.wait(timeout=3.0)
            return 0

        fake_cfg = SimpleNamespace(
            CM_Register_Notification=_reg,
            CM_Unregister_Notification=_unreg,
        )
        watcher = wenum.DeviceArrivalWatcher(
            _platform="win32", _cfgmgr32_loader=lambda: fake_cfg
        )
        assert watcher.start(lambda _ev: None) is True
        cb_weak = weakref.ref(watcher._cb_ref)

        if via_drain:
            with watcher._lock:
                watcher._stopped = True
                watcher._on_event = None
            t1 = threading.Thread(target=watcher._drain_stale_handles, daemon=True)
        else:
            t1 = threading.Thread(target=watcher.stop, daemon=True)
        t1.start()
        assert entered_unreg.wait(timeout=2.0)

        # Racing stop() on Thread 2 must neither deadlock nor unpin Thread 1's trampoline!
        t2 = threading.Thread(target=watcher.stop, daemon=True)
        t2.start()
        t2.join(timeout=2.0)
        assert not t2.is_alive(), "Concurrent stop() deadlocked while unregister in flight"

        gc.collect()
        assert cb_weak() is not None, "WINFUNCTYPE trampoline UAF while unregister in flight!"
        assert len(watcher._pinned_cbs) >= 1

        release_unreg.set()
        t1.join(timeout=2.0)
        assert not t1.is_alive()
        assert sorted(unreg_calls) == [501, 502]
        assert watcher._pinned_cbs == {}
        assert watcher._cb_ref is None

        gc.collect()
        assert cb_weak() is None

    _run_race(via_drain=False)
    _run_race(via_drain=True)


# ---------------------------------------------------------------------------
# 5. BUG-002 (P1): Module-level GC root, deferred unreg, concurrent start, BaseException
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug002_in_callback_stop_gc_root_and_deferred_off_callback_unreg() -> None:
    entered_unreg = threading.Event()
    release_unreg = threading.Event()
    all_unreg_done = threading.Event()
    unreg_tids: list[int] = []
    unreg_handles: list[int] = []
    next_h = [600]

    def _reg(_flt: Any, _ctx: Any, _cb: Any, out_ptr: Any) -> int:
        next_h[0] += 1
        _set_void_out(out_ptr, next_h[0])
        return 0

    def _unreg(handle: int) -> int:
        unreg_tids.append(threading.get_ident())
        unreg_handles.append(int(handle))
        if len(unreg_handles) == 1:
            entered_unreg.set()
            assert release_unreg.wait(timeout=3.0)
        if len(unreg_handles) == 2:
            all_unreg_done.set()
        return 0

    fake_cfg = SimpleNamespace(
        CM_Register_Notification=_reg,
        CM_Unregister_Notification=_unreg,
    )
    watcher: wenum.DeviceArrivalWatcher | None = wenum.DeviceArrivalWatcher(
        _platform="win32", _cfgmgr32_loader=lambda: fake_cfg
    )
    assert watcher is not None
    cb_tid = [0]

    def _on_ev(_kind: str) -> None:
        cb_tid[0] = threading.get_ident()
        assert watcher is not None
        watcher.stop()
        assert unreg_handles == [], "Must never unregister synchronously inside CM callback"

    assert watcher.start(_on_ev) is True
    cb_weak = weakref.ref(watcher._cb_ref)
    watcher._on_cm_notify(601, wenum._CM_TAG_HID, wenum._CM_NOTIFY_ACTION_ARRIVAL, None, 0)

    # Drop strong reference immediately and force cyclic GC before deferred unreg finishes
    watcher = None
    gc.collect()

    assert entered_unreg.wait(timeout=2.0), "Deferred off-callback unregistration did not run"
    gc.collect()
    assert cb_weak() is not None, "Cyclic GC freed active WINFUNCTYPE trampoline before unreg!"
    assert unreg_tids[0] != cb_tid[0], "Deferred unregistration ran on callback thread"

    release_unreg.set()
    assert all_unreg_done.wait(timeout=2.0)
    assert sorted(unreg_handles) == [601, 602]

    # Wait briefly for deferred worker to finish unpinning module-level registry
    deadline_evt = threading.Event()
    for _ in range(50):
        gc.collect()
        if cb_weak() is None:
            break
        deadline_evt.wait(0.01)
    assert cb_weak() is None, "Module-level registry leaked trampoline after unregister"


@pytest.mark.unit
def test_bug002_concurrent_start_failing_loader_and_base_exception_rollback() -> None:
    # (a) Barrier-synchronized concurrent start() + start() must not leak handles
    barrier = threading.Barrier(2, timeout=3.0)
    live_handles: set[int] = set()
    double_unreg = [0]
    next_h = [700]
    cfg_lock = threading.Lock()

    def _reg(_flt: Any, _ctx: Any, _cb: Any, out_ptr: Any) -> int:
        with cfg_lock:
            next_h[0] += 1
            h = next_h[0]
            live_handles.add(h)
        _set_void_out(out_ptr, h)
        return 0

    def _unreg(handle: int) -> int:
        with cfg_lock:
            if int(handle) in live_handles:
                live_handles.remove(int(handle))
            else:
                double_unreg[0] += 1
        return 0

    fake_cfg = SimpleNamespace(
        CM_Register_Notification=_reg,
        CM_Unregister_Notification=_unreg,
    )

    def _barrier_loader() -> Any:
        barrier.wait()
        return fake_cfg

    watcher = wenum.DeviceArrivalWatcher(
        _platform="win32", _cfgmgr32_loader=_barrier_loader
    )
    results: list[bool] = []
    t1 = threading.Thread(target=lambda: results.append(watcher.start(lambda _e: None)))
    t2 = threading.Thread(target=lambda: results.append(watcher.start(lambda _e: None)))
    t1.start()
    t2.start()
    t1.join(timeout=3.0)
    t2.join(timeout=3.0)
    assert not t1.is_alive() and not t2.is_alive()
    assert any(results)
    assert len(live_handles) == 2, f"Expected exactly 2 live handles, got {live_handles}"
    assert double_unreg[0] == 0
    watcher.stop()
    assert live_handles == set()
    assert watcher._pinned_cbs == {}

    # (b) Failing concurrent _cfg_loader() must NOT clobber an already-live watcher
    loader_ready = threading.Event()
    allow_fail = threading.Event()
    loader_calls = [0]

    def _racy_loader() -> Any:
        with cfg_lock:
            loader_calls[0] += 1
            call_num = loader_calls[0]
        if call_num == 1:
            loader_ready.set()
            assert allow_fail.wait(timeout=3.0)
            raise OSError("transient cfgmgr32 failure")
        return fake_cfg

    w2 = wenum.DeviceArrivalWatcher(_platform="win32", _cfgmgr32_loader=_racy_loader)
    fail_res: list[bool] = []
    t_fail = threading.Thread(target=lambda: fail_res.append(w2.start(lambda _e: None)))
    t_fail.start()
    assert loader_ready.wait(timeout=2.0)

    seen_events: list[str] = []
    assert w2.start(seen_events.append) is True
    live_before = list(w2._handles)
    assert len(live_before) == 2

    allow_fail.set()
    t_fail.join(timeout=2.0)
    assert fail_res == [False]
    assert w2._stopped is False, "Failed concurrent _cfg_loader() clobbered live watcher!"
    assert w2._handles == live_before
    w2._on_cm_notify(live_before[0], wenum._CM_TAG_HID, wenum._CM_NOTIFY_ACTION_ARRIVAL, None, 0)
    assert seen_events == ["hid_arrival"]
    w2.stop()
    assert live_handles == set()

    # (c) BaseException (KeyboardInterrupt) on 2nd registration rolls back handle #1 + unpins
    ki_unreg: list[int] = []
    ki_calls = [0]

    def _ki_reg(_flt: Any, _ctx: Any, _cb: Any, out_ptr: Any) -> int:
        ki_calls[0] += 1
        if ki_calls[0] == 1:
            _set_void_out(out_ptr, 801)
            return 0
        raise KeyboardInterrupt("simulated ctrl-c")

    def _ki_unreg(handle: int) -> int:
        ki_unreg.append(int(handle))
        return 0

    w_ki = wenum.DeviceArrivalWatcher(
        _platform="win32",
        _cfgmgr32_loader=lambda: SimpleNamespace(
            CM_Register_Notification=_ki_reg,
            CM_Unregister_Notification=_ki_unreg,
        ),
    )
    with pytest.raises(KeyboardInterrupt):
        w_ki.start(lambda _e: None)
    assert ki_unreg == [801], "BaseException leaked handle #1"
    assert w_ki._pinned_cbs == {}
    assert w_ki._cb_ref is None


# ---------------------------------------------------------------------------
# 6. BUG-003 (P2): _bind_cfgmgr32() process-wide lru_cache
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-106")
@pytest.mark.unit
def test_bug003_bind_cfgmgr32_lru_cache_and_no_cached_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_clear = getattr(wenum._bind_cfgmgr32, "cache_clear", None)
    assert callable(cache_clear), "_bind_cfgmgr32 must be decorated with @functools.lru_cache"
    cache_clear()

    load_calls = [0]

    def _fake_windll(_name: str, **_kw: Any) -> Any:
        load_calls[0] += 1
        return SimpleNamespace(
            CM_Register_Notification=SimpleNamespace(argtypes=None, restype=None),
            CM_Unregister_Notification=SimpleNamespace(argtypes=None, restype=None),
        )

    try:
        monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
        with pytest.raises(OSError, match="WinDLL"):
            wenum._bind_cfgmgr32()

        # Failure must NOT be cached: restoring WinDLL must succeed and then cache identity
        monkeypatch.setattr(ctypes, "WinDLL", _fake_windll, raising=False)
        first = wenum._bind_cfgmgr32()
        second = wenum._bind_cfgmgr32()
        assert first is second
        assert load_calls[0] == 1
    finally:
        cache_clear()


# ---------------------------------------------------------------------------
# 7, 8, 12. BUG-004 + HW-004 + PROTO-007: DS5Dongle caps gating, 2B 0xF9, quarantine & guard
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-106")
@pytest.mark.unit
def test_hw004_proto007_individual_feature_caps_fail_closed_and_2byte_0xf9(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#dongle",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name="DualSense",
        connection_mode="usb",
    )

    # (a) Descriptor advertises ONLY 0xF8 -> ZERO 0xF7/0xF9 IOCTLs & ZERO 1Hz 0xF9 polls!
    hid_f8_only = _make_fake_hid_caps((0x05, 0x09, 0x20, 0xF8))
    tx1 = whid.Win32HidTransport(dev)
    sess1 = _HidSession(
        handle=11,
        read_event=12,
        write_event=13,
        hid=hid_f8_only,
        kernel32=SimpleNamespace(),
        get_last_error=lambda: 0,
        published=True,
    )
    io_ids: list[tuple[int, int]] = []

    def _fake_open_f8(_s: Any, rid: int, min_len: int, **_kw: Any) -> bytes | None:
        io_ids.append((rid, min_len))
        if rid == FEATURE_REPORT_DS5_DONGLE_VERSION_ID:
            return bytes([0xF8]) + b"0.8.0\x00"
        return None

    monkeypatch.setattr(tx1, "_get_open_feature_report", _fake_open_f8)
    snap1 = tx1._probe_open_ds5_dongle(sess1, feat_cap=64, is_bt=False)
    assert [rid for rid, _ml in io_ids] == [0xF8]
    assert snap1.detected is True
    assert snap1.feature_0xf8_supported is True
    assert getattr(snap1, "feature_0xf7_supported", None) is False
    assert getattr(snap1, "feature_0xf9_supported", None) is False

    tx1._session = sess1
    tx1._ds5_dongle = snap1
    tx1._last_dongle_poll_ts = 0.0
    poll_ids: list[tuple[int, int]] = []

    def _rec_poll(rid: int, min_len: int) -> bytes | None:
        poll_ids.append((rid, min_len))
        return bytes([0xF9, (-55) & 0xFF])

    monkeypatch.setattr(tx1, "_get_feature_report_overlapped", _rec_poll)
    tx1.poll_ds5_dongle_telemetry(now=50.0)
    assert poll_ids == [], "1Hz 0xF9 polling must be disabled when feature_0xf9_supported=False"

    # (b) Descriptor advertises 0xF7/0xF8/0xF9, but all reads fail -> detected=False & poll off
    hid_all = _make_fake_hid_caps((0x05, 0x09, 0x20, 0xF7, 0xF8, 0xF9))
    tx2 = whid.Win32HidTransport(dev)
    sess2 = _HidSession(
        handle=21,
        read_event=22,
        write_event=23,
        hid=hid_all,
        kernel32=SimpleNamespace(),
        get_last_error=lambda: 0,
        published=True,
    )
    monkeypatch.setattr(tx2, "_get_open_feature_report", lambda *_a, **_kw: None)
    snap2 = tx2._probe_open_ds5_dongle(sess2, feat_cap=64, is_bt=False)
    assert snap2.detected is False
    tx2._session = sess2
    tx2._ds5_dongle = snap2
    tx2._last_dongle_poll_ts = 0.0
    poll_ids2: list[int] = []

    def _rec_poll2(rid: int, _ml: int) -> None:
        poll_ids2.append(rid)
        return None

    monkeypatch.setattr(tx2, "_get_feature_report_overlapped", _rec_poll2)
    tx2.poll_ds5_dongle_telemetry(now=50.0)
    assert poll_ids2 == [], "Polling must be disabled when probe failed (detected=False)"

    # (c) 2-byte RSSI-only Feature 0xF9 (b"\xf9\xb0" = -80 dBm) succeeds in probe AND 1Hz poll!
    tx3 = whid.Win32HidTransport(dev)
    sess3 = _HidSession(
        handle=31,
        read_event=32,
        write_event=33,
        hid=hid_all,
        kernel32=SimpleNamespace(),
        get_last_error=lambda: 0,
        published=True,
    )
    probe_min_lens: dict[int, int] = {}

    def _fake_open_2b(_s: Any, rid: int, min_len: int, **_kw: Any) -> bytes | None:
        probe_min_lens[rid] = min_len
        raw_map: dict[int, bytes] = {
            FEATURE_REPORT_DS5_DONGLE_VERSION_ID: bytes([0xF8]) + b"0.8.0\x00",
            FEATURE_REPORT_DS5_DONGLE_CONFIG_ID: bytes([0xF7, 5]) + bytes(23),
            FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID: b"\xf9\xb0",  # -80 dBm, 2B!
        }
        raw = raw_map.get(rid)
        return wenum._verify_feature_bytes(raw, rid, min_len, is_bt=False)

    monkeypatch.setattr(tx3, "_get_open_feature_report", _fake_open_2b)
    snap3 = tx3._probe_open_ds5_dongle(sess3, feat_cap=64, is_bt=False)
    assert probe_min_lens[0xF9] == 2
    assert snap3.detected is True
    assert snap3.rssi_dbm == -80
    assert "DONGLE_WEAK_RSSI" in snap3.warnings
    assert getattr(snap3, "feature_0xf7_supported", None) is True
    assert getattr(snap3, "feature_0xf9_supported", None) is True

    tx3._session = sess3
    tx3._ds5_dongle = snap3
    tx3._last_dongle_poll_ts = 10.0
    poll_min_lens: list[int] = []

    def _fake_poll_2b(rid: int, min_len: int) -> bytes | None:
        poll_min_lens.append(min_len)
        return wenum._verify_feature_bytes(b"\xf9\xc8", rid, min_len, is_bt=False)  # -56 dBm

    monkeypatch.setattr(tx3, "_get_feature_report_overlapped", _fake_poll_2b)
    snap3_fresh = tx3.poll_ds5_dongle_telemetry(now=12.0)
    assert poll_min_lens == [2]
    assert snap3_fresh.rssi_dbm == -56
    assert "DONGLE_WEAK_RSSI" not in snap3_fresh.warnings


@allow_mock("WAIVER-106")
@pytest.mark.unit
def test_bug004_quarantine_resets_ds5_dongle_and_poll_guards_session_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#qguard",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name="DualSense",
        connection_mode="usb",
    )
    tx = whid.Win32HidTransport(dev)
    sess1 = _HidSession(
        handle=41,
        read_event=42,
        write_event=43,
        hid=SimpleNamespace(),
        kernel32=SimpleNamespace(),
        get_last_error=lambda: 0,
        published=True,
    )
    active_snap = DS5DongleSnapshot(
        detected=True,
        feature_0xf8_supported=True,
        firmware_version="0.8.0",
        rssi_dbm=-50,
    )
    tx._session = sess1
    tx._ds5_dongle = active_snap

    # (a) Quarantine resets _ds5_dongle cleanly
    tx._quarantine_orphaned_session(sess1, "write_event")
    assert tx.ds5_dongle_snapshot == DS5DongleSnapshot()
    assert tx.ds5_dongle_snapshot.detected is False

    # (b) Paused 0xF9 poll cannot overwrite a reopened session's DS5DongleSnapshot
    sess_old = _HidSession(
        handle=51,
        read_event=52,
        write_event=53,
        hid=SimpleNamespace(),
        kernel32=SimpleNamespace(),
        get_last_error=lambda: 0,
        published=True,
    )
    sess_new = _HidSession(
        handle=61,
        read_event=62,
        write_event=63,
        hid=SimpleNamespace(),
        kernel32=SimpleNamespace(),
        get_last_error=lambda: 0,
        published=True,
    )
    snap_kwargs: dict[str, Any] = {
        "detected": True,
        "feature_0xf8_supported": True,
        "firmware_version": "0.8.0",
        "rssi_dbm": -50,
    }
    if hasattr(DS5DongleSnapshot(), "feature_0xf9_supported"):
        snap_kwargs["feature_0xf9_supported"] = True
    snap_old = DS5DongleSnapshot(**snap_kwargs)
    snap_new_kw = dict(snap_kwargs)
    snap_new_kw["firmware_version"] = "0.8.1"
    snap_new_kw["rssi_dbm"] = -42
    snap_new = DS5DongleSnapshot(**snap_new_kw)

    tx._session = sess_old
    tx._ds5_dongle = snap_old
    tx._last_dongle_poll_ts = 0.0

    entered_poll = threading.Event()
    release_poll = threading.Event()

    def _paused_poll(_rid: int, _min_len: int) -> bytes:
        entered_poll.set()
        assert release_poll.wait(timeout=3.0)
        return bytes([0xF9, (-95) & 0xFF, 0x83])

    monkeypatch.setattr(tx, "_get_feature_report_overlapped", _paused_poll)
    th = threading.Thread(
        target=lambda: tx.poll_ds5_dongle_telemetry(now=10.0), daemon=True
    )
    th.start()
    assert entered_poll.wait(timeout=2.0)

    # Swap to reopened session while poll is mid-flight
    with tx._state_lock:
        tx._session = sess_new
        tx._ds5_dongle = snap_new
    release_poll.set()
    th.join(timeout=2.0)

    assert tx.ds5_dongle_snapshot == snap_new
    assert tx.ds5_dongle_snapshot.rssi_dbm == -42


# ---------------------------------------------------------------------------
# 10. PROTO-002 (W1C-2a::PROTO-001): 24-byte DS5Dongle Config_body in 0xF7
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto002_ds5_dongle_config_24b_body_and_fail_closed() -> None:
    # Exact 25-byte report (1B ReportID 0xF7 + 24B packed Config_body: <Bf19B)
    body_24 = bytearray(struct.pack("<Bf19B", 5, 1.0, *([0] * 19)))
    assert len(body_24) == 24
    body_24[15] = 2  # mic_select
    body_24[16] = 3  # speaker_select
    body_24[18] = 4  # trigger_reduce
    body_24[19] = 1  # lock_volume

    raw_25 = bytes([0xF7]) + bytes(body_24)
    raw_64 = raw_25 + bytes(64 - len(raw_25))
    for raw in (raw_25, raw_64):
        parsed = parse_ds5_dongle_config(raw)
        assert parsed == {
            "config_version": 5,
            "mic_select": 2,
            "speaker_select": 3,
            "trigger_reduce": 4,
            "lock_volume": 1,
        }

    # 24-byte report (23B body) MUST fail closed
    short_24 = parse_ds5_dongle_config(bytes([0xF7]) + bytes(body_24[:23]))
    assert short_24 == {
        "config_version": 5,
        "lock_volume": None,
        "trigger_reduce": None,
        "mic_select": None,
        "speaker_select": None,
    }

    # Wrong config_version != 5 MUST fail closed
    bad_ver_body = bytearray(body_24)
    bad_ver_body[0] = 4
    bad_ver = parse_ds5_dongle_config(bytes([0xF7]) + bytes(bad_ver_body))
    assert bad_ver["lock_volume"] is None and bad_ver["mic_select"] is None


# ---------------------------------------------------------------------------
# 11. PROTO-003 (W1C-2a::PROTO-002): Mutually exclusive v1/v2 rumble & idle audio restore
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto003_mutually_exclusive_rumble_flags_and_idle_audio_haptics_restore() -> None:
    # BUG-005: Idle with preserve_audio_haptics True or None sends v2 stop frame (0x02 / 0x04, 0,0)
    # so firmware actively halts motors without disabling audio haptics.
    for preserve in (True, None):
        cmd_idle = OutputCommand(
            enable_rumble=True,
            motor_left=0,
            motor_right=0,
            preserve_audio_haptics=preserve,
        )
        usb = build_usb_output_report(cmd_idle)
        assert (usb[1] & 0x03) == int(ValidFlag0.HAPTICS_SELECT)
        assert (usb[39] & 0x04) == int(ValidFlag2.COMPATIBLE_VIBRATION2)
        assert usb[3] == 0 and usb[4] == 0

        # Active v2 rumble -> flag0: HAPTICS_SELECT(0x02) ONLY, flag2: COMPATIBLE_VIBRATION2(0x04)
        for ml, mr in ((120, 0), (0, 80), (200, 150)):
            cmd_v2 = OutputCommand(
                enable_rumble=True,
                motor_left=ml,
                motor_right=mr,
                preserve_audio_haptics=preserve,
            )
            usb_v2 = build_usb_output_report(cmd_v2)
            assert (usb_v2[1] & 0x03) == int(ValidFlag0.HAPTICS_SELECT)
            assert (usb_v2[39] & 0x04) == int(ValidFlag2.COMPATIBLE_VIBRATION2)
            assert usb_v2[3] == mr and usb_v2[4] == ml

    # Legacy v1 rumble (preserve_audio_haptics=False) -> flag0: 0x03, flag2: 0x00
    for ml, mr, en in ((120, 0, False), (0, 80, False), (0, 0, True), (200, 150, True)):
        cmd_v1 = OutputCommand(
            enable_rumble=en,
            motor_left=ml,
            motor_right=mr,
            preserve_audio_haptics=False,
        )
        usb_v1 = build_usb_output_report(cmd_v1)
        assert (usb_v1[1] & 0x03) == 0x03
        assert (usb_v1[39] & 0x04) == 0x00
        assert usb_v1[3] == mr and usb_v1[4] == ml

    # Exhaustive invariant check across every combination
    for preserve in (True, False, None):
        for en in (True, False):
            for ml in (0, 64):
                for mr in (0, 96):
                    payload = build_common_output_payload(
                        OutputCommand(
                            enable_rumble=en,
                            motor_left=ml,
                            motor_right=mr,
                            preserve_audio_haptics=preserve,
                        )
                    )
                    f0, f2 = payload[0], payload[38]
                    assert not ((f0 & 0x01) and (f2 & 0x04))
                    if f0 & 0x02:
                        assert bool(f0 & 0x01) ^ bool(f2 & 0x04)


# ---------------------------------------------------------------------------
# 13. PROTO-008 + BUG-004#4: Tri-state OutputCommand.haptic_lpf (bool | None)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto008_tristate_output_command_haptic_lpf() -> None:
    default_cmd = OutputCommand()
    assert cast(object, default_cmd.haptic_lpf) is None
    default_usb = build_usb_output_report(default_cmd)
    assert (default_usb[2] & int(ValidFlag1.HAPTIC_LPF)) == 0
    assert default_usb[40] == 0x00

    none_usb = build_usb_output_report(OutputCommand(haptic_lpf=cast(Any, None)))
    assert (none_usb[2] & int(ValidFlag1.HAPTIC_LPF)) == 0
    assert none_usb[40] == 0x00

    on_usb = build_usb_output_report(OutputCommand(haptic_lpf=True))
    assert (on_usb[2] & int(ValidFlag1.HAPTIC_LPF)) == int(ValidFlag1.HAPTIC_LPF)
    assert on_usb[40] == 0x01

    off_usb = build_usb_output_report(OutputCommand(haptic_lpf=False))
    assert (off_usb[2] & int(ValidFlag1.HAPTIC_LPF)) == int(ValidFlag1.HAPTIC_LPF)
    assert off_usb[40] == 0x00

    bad_vals: tuple[object, ...] = (1, 0, "true", [])
    for bad in bad_vals:
        with pytest.raises(TypeError, match="haptic_lpf"):
            OutputCommand(haptic_lpf=cast(Any, bad))


# ---------------------------------------------------------------------------
# 14. PROTO-010 (W1C-2a::PROTO-006): Reject sized TLVs on BT 0x31; signed int8 temp
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto010_bt_0x31_rejects_sized_audio_tlvs_and_keeps_signed_int8_temp() -> None:
    cmd = OutputCommand(lightbar_rgb=(10, 20, 30))
    sync = build_bt_audio_sync(1)
    hap = bytes([0x11] * 64)
    opus = bytes([0x22] * 200)

    for inc_state in (False, True):
        for tlv_kw in (
            {"audio_sync": sync},
            {"haptics_tlv_64b": hap},
            {"speaker_opus_200b": opus},
            {"headset_opus_200b": opus},
        ):
            with pytest.raises(ValueError, match="0x32"):
                build_bt_output_report(
                    cmd,
                    report_id=0x31,
                    include_state=inc_state,
                    **cast(dict[str, Any], tlv_kw),
                )

    # 0x31 state-only and 0x32/0x36/0x39 sized TLVs remain valid
    r31 = build_bt_output_report(cmd, seq=2, report_id=0x31, include_state=True)
    assert len(r31) == 78 and verify_bt_crc32(r31, seed=BT_CRC_SEED_OUTPUT)
    r32 = build_bt_output_report(
        cmd, seq=3, report_id=0x32, audio_sync=sync, haptics_tlv_64b=hap, include_state=False
    )
    assert len(r32) == 142 and verify_bt_crc32(r32, seed=BT_CRC_SEED_OUTPUT)
    r36 = build_bt_output_report(
        cmd, seq=4, report_id=0x36, speaker_opus_200b=opus, include_state=True
    )
    assert len(r36) == 398 and verify_bt_crc32(r36, seed=BT_CRC_SEED_OUTPUT)
    r39 = build_bt_output_report(
        cmd, seq=5, report_id=0x39, headset_opus_200b=opus, include_state=False
    )
    assert len(r39) == 547 and verify_bt_crc32(r39, seed=BT_CRC_SEED_OUTPUT)

    # Signed int8 temperature (-40 C = 0xD8 at common[31] -> USB byte 32) MUST stay signed
    raw_usb = bytearray(64)
    raw_usb[0] = 0x01
    raw_usb[32] = (-40) & 0xFF
    parsed_in = parse_usb_input_report(bytes(raw_usb))
    assert parsed_in.temperature == -40


# ---------------------------------------------------------------------------
# 15. MATH-006 (W1C3-008): Guard oversized IMU int overflow & strict sensor_timestamp
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_math006_calibrate_input_state_overflow_guard_and_strict_timestamp() -> None:
    huge_state = InputState(
        gyro=(10**400, 16, -(10**400)),
        accel=(10**400, 8192, -(10**400)),
        sensor_timestamp=300,
    )
    sample = calibrate_input_state(huge_state)
    assert sample.gyro_dps == (0.0, 16 * DEFAULT_GYRO_SCALE_DPS_PER_LSB, 0.0)
    assert sample.accel_g == (0.0, 8192 * DEFAULT_ACCEL_SCALE_G_PER_LSB, 0.0)
    assert sample.sensor_timestamp_us == 100
    assert all(math.isfinite(v) for v in (*sample.gyro_dps, *sample.accel_g))

    # Strict sensor_timestamp validation: reject bool, float, NaN, Inf, str, None
    for bad_ts in (True, False, 1.5, float("nan"), float("inf"), float("-inf"), "300", None):
        bad_state = InputState(sensor_timestamp=cast(Any, bad_ts))
        with pytest.raises((TypeError, ValueError)):
            calibrate_input_state(bad_state)

    # Exact IEEE math preserved for valid int16 samples with custom ImuCalibration
    cal = ImuCalibration(
        gyro_bias=(0.0, 0.0, 0.0),
        gyro_scale=(0.0625, 0.0625, 0.0625),
        accel_bias=(10.0, -20.0, 0.0),
        accel_scale=(1.0 / 8192.0, 1.0 / 8192.0, 1.0 / 8192.0),
        is_valid=True,
        speed_2x=1080,
    )
    ok_state = InputState(gyro=(32, -64, 128), accel=(8202, -8212, 4096), sensor_timestamp=900)
    ok_sample = calibrate_input_state(ok_state, cal)
    assert ok_sample.calibrated is True
    assert ok_sample.gyro_dps == (2.0, -4.0, 8.0)
    assert ok_sample.accel_g == (1.0, -1.0, 0.5)
    assert ok_sample.sensor_timestamp_us == 300
