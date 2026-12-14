"""Wave 4A Builder 2 — v0.6.4 multi-threaded & async concurrency chaos stress tests."""

from __future__ import annotations

import pathlib
import struct
import threading
import time
import zlib
from types import SimpleNamespace
from typing import Any

from tests._waiver_helpers import allow_mock

from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore
from dualsense_bridge.core._runtime._easy_preset import EasyPresetController
from dualsense_bridge.core._runtime._power_events import Win32PowerEventsWatcher
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.multi_pad import MultiControllerHub
from dualsense_bridge.core.profiles import ProfileStore
from dualsense_bridge.protocol.constants import DUALSENSE_PID, SONY_VID
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.telemetry.dsu_server import (
    DSU_MSG_PAD_DATA,
    DSU_MSG_PORTS_INFO,
    DsuMotionServer,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport


def _dsu_packet(msg_type: int, payload: bytes, client_id: int) -> bytes:
    hdr0 = struct.pack("<4sHHII", b"DSUC", 1001, len(payload) + 4, 0, client_id)
    body = struct.pack("<I", msg_type) + payload
    crc = zlib.crc32(hdr0 + body) & 0xFFFFFFFF
    return struct.pack("<4sHHII", b"DSUC", 1001, len(payload) + 4, crc, client_id) + body


def test_chaos_easy_prefs_concurrent_atomic_rw(tmp_path: pathlib.Path) -> None:
    store = EasyPrefsStore(tmp_path / "easy_prefs.json")
    errors: list[BaseException] = []
    barrier = threading.Barrier(6)

    def _writer(tid: int) -> None:
        try:
            barrier.wait(timeout=10.0)
            for i in range(25):
                store.save_easy_mode(
                    preset=("auto", "fps", "race", "story", "eco")[i % 5],
                    trigger_strength_pct=50 + (i % 50),
                    haptics_strength_pct=40 + (i % 60),
                    auto_adapt=(i % 2 == 0),
                )
                store.add_ignored_exe(f"app_{tid}_{i % 4}.exe")
                store.save_direct_hid_yield_games({f"game_{i % 3}"})
                _ = store.load()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_writer, args=(t,)) for t in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=60.0)
        assert not th.is_alive()
    assert errors == []
    final = store.load()
    assert isinstance(final["easy_mode"], dict)
    leftovers = list(tmp_path.glob("*.tmp"))
    assert leftovers == []


def test_chaos_dsu_4slot_concurrent_push_and_subscribe() -> None:
    srv = DsuMotionServer()
    errors: list[BaseException] = []
    stop = threading.Event()

    def _producer(slot: int) -> None:
        try:
            i = 0
            while not stop.is_set() and i < 120:
                st = InputState(
                    lx=(i + slot * 17) & 0xFF,
                    gyro=(slot * 100 + i, -i, i),
                    sensor_timestamp=i * 2000,
                )
                srv.push_input_state(st, connection_mode="usb", connected=True, slot_id=slot)
                i += 1
        except BaseException as exc:
            errors.append(exc)

    def _client(cid: int) -> None:
        try:
            for j in range(60):
                p1 = _dsu_packet(DSU_MSG_PORTS_INFO, struct.pack("<I4B", 4, 0, 1, 2, 3), cid)
                replies1 = srv._handle_datagram(p1, ("127.0.0.1", 50000 + cid))
                assert len(replies1) == 4
                slot = j % 4
                p2 = _dsu_packet(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 1, slot, b"\x00" * 6), cid)
                replies2 = srv._handle_datagram(p2, ("127.0.0.1", 50000 + cid))
                assert len(replies2) == 1
                assert replies2[0][20] == slot
        except BaseException as exc:
            errors.append(exc)

    threads = [
        *[threading.Thread(target=_producer, args=(s,)) for s in range(4)],
        *[threading.Thread(target=_client, args=(c,)) for c in range(3)],
    ]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=10.0)
        assert not th.is_alive()
    stop.set()
    assert errors == []


def test_chaos_multi_pad_secondary_poll_vs_yield_eviction() -> None:
    created: list[MockDualSenseTransport] = []

    def _factory(_dev: DeviceInfo) -> MockDualSenseTransport:
        tx = MockDualSenseTransport()
        tx.set_simulated_input(lx=190, r2=88)
        created.append(tx)
        return tx

    dev1 = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#pad_a",
        vid=SONY_VID, pid=DUALSENSE_PID, product_name="DualSense", connection_mode="usb",
    )
    dev2 = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#pad_b",
        vid=SONY_VID, pid=DUALSENSE_PID, product_name="DualSense", connection_mode="usb",
    )
    hub = MultiControllerHub(transport_factory=_factory)
    errors: list[BaseException] = []
    stop = threading.Event()

    def _poller() -> None:
        try:
            while not stop.is_set():
                hub.poll_secondary_inputs(timeout_ms=1)
                _ = hub.get_dsu_slot_states()
        except BaseException as exc:
            errors.append(exc)

    def _churner() -> None:
        try:
            for i in range(40):
                yield_on = (i % 3 == 0)
                devs = [dev1] if i % 2 == 0 else [dev1, dev2]
                hub.sync_discovered_devices(
                    devs, primary_device_path=r"\\?\hid#primary", yield_active=yield_on,
                )
        except BaseException as exc:
            errors.append(exc)

    p1 = threading.Thread(target=_poller)
    c1 = threading.Thread(target=_churner)
    p1.start()
    c1.start()
    c1.join(timeout=10.0)
    stop.set()
    p1.join(timeout=10.0)
    hub.close_all()
    assert errors == []
    assert all(not tx.is_connected for tx in created)


def test_chaos_engine_pause_snapshot_preset_and_playground(tmp_path: pathlib.Path) -> None:
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles")
    eng.set_explicit_mock(True)
    ctrl = EasyPresetController(eng, prefs_store=EasyPrefsStore(tmp_path / "prefs.json"))
    errors: list[BaseException] = []
    barrier = threading.Barrier(4)

    def _pause_loop() -> None:
        try:
            barrier.wait(timeout=10.0)
            for i in range(40):
                eng.set_manual_pause(i % 2 == 0)
        except BaseException as exc:
            errors.append(exc)

    def _preset_loop() -> None:
        try:
            barrier.wait(timeout=10.0)
            for i in range(30):
                ctrl.apply_preset(("auto", "fps", "eco")[i % 3], haptics_strength_pct=50 + i % 40)
                ctrl.poll_pending_release()
        except BaseException as exc:
            errors.append(exc)

    def _playground_loop() -> None:
        try:
            barrier.wait(timeout=10.0)
            for i in range(25):
                sens: Any = ("weapon", "bow_ramp", "abs_brake", "stop")[i % 4]
                ctrl.run_feel_playground(sens)
        except BaseException as exc:
            errors.append(exc)

    def _snapshot_loop() -> None:
        try:
            barrier.wait(timeout=10.0)
            for _ in range(60):
                snap = eng.get_snapshot()
                assert "manual_pause" in snap and "ds5_dongle" in snap
        except BaseException as exc:
            errors.append(exc)

    threads = [
        threading.Thread(target=fn)
        for fn in (_pause_loop, _preset_loop, _playground_loop, _snapshot_loop)
    ]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=60.0)
        assert not th.is_alive()
    eng.set_manual_pause(False)
    assert errors == []


@allow_mock("WAIVER-069")
def test_chaos_power_events_rapid_storm_and_mid_storm_stop() -> None:
    counts = {"suspend": 0, "resume": 0}
    lock = threading.Lock()
    def _reg(_f: int, _p: Any, out: Any) -> int:
        out._obj.value = 9001
        return 0

    powrprof = SimpleNamespace(
        PowerRegisterSuspendResumeNotification=_reg,
        PowerUnregisterSuspendResumeNotification=lambda _h: 0,
    )

    def _inc(key: str) -> None:
        with lock:
            counts[key] += 1

    watcher = Win32PowerEventsWatcher(
        on_suspend=lambda: _inc("suspend"),
        on_resume=lambda: _inc("resume"),
        resume_debounce_s=0.02,
        _powrprof=powrprof,
    )
    assert watcher.start() is True
    errors: list[BaseException] = []

    def _hammer() -> None:
        try:
            for _ in range(40):
                watcher.handle_power_event(0x0004)
                watcher.handle_power_event(0x0012)
                watcher.handle_power_event(0x0007)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_hammer) for _ in range(4)]
    for th in threads:
        th.start()
    time.sleep(0.03)
    watcher.stop()
    for th in threads:
        th.join(timeout=5.0)
        assert not th.is_alive()
    assert errors == []
    assert counts["suspend"] >= 1


def test_chaos_profile_store_concurrent_clone_reset_delete(tmp_path: pathlib.Path) -> None:
    store = ProfileStore(tmp_path / "profiles")
    errors: list[BaseException] = []
    barrier = threading.Barrier(4)

    def _worker(tid: int) -> None:
        try:
            barrier.wait(timeout=10.0)
            for i in range(15):
                cid = f"custom_{tid}_{i}"
                store.clone("default", cid, name=f"Clone {tid}-{i}")
                assert store.profile_origin(cid) == "custom"
                assert store.delete_custom(cid) is True
            # Built-in must always stay protected
            p = store.get("default")
            store.save(p.model_copy(update={"name": f"Tmp {tid}"}))
            store.reset_builtin("default")
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(t,)) for t in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=60.0)
        assert not th.is_alive()
    assert errors == []
    assert store.profile_origin("default") == "builtin"


def test_j1b_easy_prefs_distinct_instances_shared_lock_zero_lost_updates(
    tmp_path: pathlib.Path,
) -> None:
    prefs_file = tmp_path / "shared_easy_prefs.json"
    s1 = EasyPrefsStore(prefs_file)
    s2 = EasyPrefsStore(prefs_file)
    assert s1 is not s2
    assert s1._lock is s2._lock

    errors: list[BaseException] = []
    for round_idx in range(25):
        barrier = threading.Barrier(2)

        def _write_easy(r: int = round_idx, b: threading.Barrier = barrier) -> None:
            try:
                b.wait(timeout=10.0)
                s1.save_easy_mode(
                    preset="fps", trigger_strength_pct=70 + (r % 20),
                    haptics_strength_pct=80, auto_adapt=True,
                )
            except BaseException as exc:
                errors.append(exc)

        def _write_dismissed(r: int = round_idx, b: threading.Barrier = barrier) -> None:
            try:
                b.wait(timeout=10.0)
                s2.save_dismissed_mod_suggestions([f"game_{r}", "rdr2"])
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_write_easy)
        t2 = threading.Thread(target=_write_dismissed)
        t1.start()
        t2.start()
        t1.join(timeout=30.0)
        t2.join(timeout=30.0)
        assert errors == []
        snap = EasyPrefsStore(prefs_file).load()
        assert snap["easy_mode"] is not None and snap["easy_mode"]["preset"] == "fps"
        assert "rdr2" in snap["dismissed_mod_suggestions"]
