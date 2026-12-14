"""Adversarial regression suite for Round 2 Wave B Track 2 (`core/` Wave 1-3 subsystems)."""

from __future__ import annotations

import base64
import getpass
import json
import logging
import socket
import struct
import sys
import threading
import time
import zlib
from dataclasses import replace
from typing import Any, cast

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio.endpoint_volume import (
    EndpointVolumeStatus,
    MockAudioEndpointController,
)
from dualsense_bridge.core.audio_trigger import AudioToTriggerEngine, AudioTriggerConfig
from dualsense_bridge.core.hardware_deck import HardwareControlDeck, HardwareDeckConfig
from dualsense_bridge.core.health_bench import (
    ControllerHealthBench,
    _normalize_stick_axis,
    _scrub_passport_text,
    format_passport_markdown,
)
from dualsense_bridge.core.led_effects import DynamicLightbarConfig, DynamicLightbarController
from dualsense_bridge.core.multi_pad import MultiControllerHub, scrub_slot_error
from dualsense_bridge.core.power_guardian import Win32BtDisconnectOps
from dualsense_bridge.core.profiles import BUILTIN_PROFILES, TriggerConfigModel
from dualsense_bridge.core.recipes import (
    RECIPE_PREFIX,
    DecodedRecipe,
    RecipeValidationError,
    decode_recipe,
    encode_triggers_recipe,
)
from dualsense_bridge.core.trigger_detents import TriggerDetentConfig, TriggerVcmDetentSynthesizer
from dualsense_bridge.core.win32_tray import (
    WM_CONTEXTMENU,
    WM_LBUTTONDBLCLK,
    WM_RBUTTONUP,
    WM_TRAY_CALLBACK,
    WM_TRAY_UPDATE,
    TrayCallbacks,
    TrayState,
    Win32TrayBackend,
    Win32TrayLibs,
    WindowsTrayController,
    format_tray_tooltip,
)
from dualsense_bridge.core.wiretap import BridgeWiretap, WiretapEvent, _scrub_wiretap_text
from dualsense_bridge.protocol.calibration import (
    build_feature_calibration_report,
    parse_feature_calibration,
)
from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID, DUALSENSE_PID, SONY_VID
from dualsense_bridge.protocol.edge import DS_BUTTONS2_MUTE, EDGE_BUTTONS2_PADDLE_RIGHT
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.transport.base import DeviceInfo

pytestmark = pytest.mark.unit


# ---------------------------------------------------------------------------
# Local synthetic fakes (strictly zero real PII)
# ---------------------------------------------------------------------------


def _craft_dsb1(raw_json: bytes, *, compressed: bytes | None = None) -> str:
    crc = zlib.crc32(raw_json) & 0xFFFFFFFF
    body = zlib.compress(raw_json, level=9) if compressed is None else compressed
    framed = struct.pack(">I", crc) + body
    return RECIPE_PREFIX + base64.urlsafe_b64encode(framed).rstrip(b"=").decode("ascii")


class _TrackingUser32:
    def __init__(self, *, quit_exc: BaseException | None = None) -> None:
        self.quit_calls: list[int] = []
        self.created_menus: list[int] = []
        self.destroyed_menus: list[int] = []
        self.open_menus: set[int] = set()
        self._next_menu = 500
        self._quit_exc = quit_exc

    def RegisterWindowMessageW(self, _name: Any) -> int:  # noqa: N802
        return 0xC001

    def RegisterClassExW(self, _wc: Any) -> int:  # noqa: N802
        return 1

    def UnregisterClassW(self, _cls: Any, _inst: Any) -> int:  # noqa: N802
        return 1

    def CreateWindowExW(self, *_args: Any) -> int:  # noqa: N802
        return 0x1001

    def DestroyWindow(self, _hwnd: Any) -> int:  # noqa: N802
        return 1

    def LoadIconW(self, _inst: Any, _name: Any) -> int:  # noqa: N802
        return 0x2001

    def DefWindowProcW(self, _h: Any, _m: int, _w: int, _l: int) -> int:  # noqa: N802
        return 0

    def PostQuitMessage(self, code: int) -> None:  # noqa: N802
        self.quit_calls.append(code)
        if self._quit_exc is not None:
            raise self._quit_exc

    def PostMessageW(self, *_args: Any) -> int:  # noqa: N802
        return 1

    def CreatePopupMenu(self) -> int:  # noqa: N802
        self._next_menu += 1
        self.created_menus.append(self._next_menu)
        self.open_menus.add(self._next_menu)
        return self._next_menu

    def DestroyMenu(self, hmenu: int) -> int:  # noqa: N802
        self.destroyed_menus.append(hmenu)
        self.open_menus.discard(hmenu)
        return 1

    def AppendMenuW(self, *_args: Any) -> int:  # noqa: N802
        return 1

    def GetCursorPos(self, *_args: Any) -> int:  # noqa: N802
        return 1

    def SetForegroundWindow(self, *_args: Any) -> int:  # noqa: N802
        return 1

    def TrackPopupMenuEx(self, *_args: Any) -> int:  # noqa: N802
        return 0


class _DummyShell32:
    def Shell_NotifyIconW(self, _op: int, _nid: Any) -> int:  # noqa: N802
        return 1


class _DummyKernel32:
    def GetModuleHandleW(self, _name: Any) -> int:  # noqa: N802
        return 0x400000


class _MockSecondaryTransport:
    def __init__(self, info: DeviceInfo) -> None:
        self._info = info
        self._connected = False
        self.open_count = 0
        self.close_count = 0
        self.sent_commands: list[OutputCommand] = []

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def write_count(self) -> int:
        return len(self.sent_commands)

    def open(self) -> None:
        self._connected = True
        self.open_count += 1

    def close(self) -> None:
        self._connected = False
        self.close_count += 1

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def read_input(self, timeout_ms: int = 20) -> InputState | None:
        _ = timeout_ms
        return None

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        _ = (timeout_ms, max_drain)
        return None

    def send_output(self, command: OutputCommand) -> bytes:
        self.sent_commands.append(command)
        return b"\x02" + bytes(47)


def _pad_dev(idx: int, *, path: str | None = None) -> DeviceInfo:
    default_path = rf"\\?\hid#vid_054c&pid_0ce6#7&pad{idx:04d}&0&0000#{{4d1e55b2}}"
    return DeviceInfo(
        path=default_path if path is None else path,
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name=f"DualSense Pad {idx}",
        connection_mode="usb",
    )


# ---------------------------------------------------------------------------
# 1. audio_trigger.py (F1, F2, F3)
# ---------------------------------------------------------------------------


def test_a2t_bt_rate_guard_mode_aliases_rejects_unknown_and_strict_init() -> None:
    cfg = AudioTriggerConfig(
        enabled=True,
        threshold=0.3,
        transient_delta=0.0,
        cooldown_ms=50,
        bt_max_hz=10.0,
    )
    for mode_variant in ("bluetooth", "bt", "BT", "Bluetooth", " bluetooth "):
        eng = AudioToTriggerEngine(cfg)
        fires = 0
        for i in range(40):
            cmd, _, _ = eng.evaluate_sample(
                0.5, 0.9, connection_mode=mode_variant, now=i * 0.025
            )
            if cmd is not None:
                fires += 1
        assert fires <= 10, f"Mode {mode_variant!r} bypassed BT <= 10 Hz ({fires} fires)"
        assert eng.get_status(connection_mode=mode_variant, now=0.99)["max_hz"] == 10.0
        assert eng.update_config({}, connection_mode=mode_variant, now=0.99)["max_hz"] == 10.0

    eng_bad = AudioToTriggerEngine(cfg)
    for bad_mode in ("wifi", "", "   ", 123, None):
        with pytest.raises(ValueError):
            eng_bad.evaluate_sample(0.5, 0.9, connection_mode=cast(Any, bad_mode), now=1.0)
        with pytest.raises(ValueError):
            eng_bad.get_status(connection_mode=cast(Any, bad_mode), now=1.0)
        with pytest.raises(ValueError):
            eng_bad.update_config({}, connection_mode=cast(Any, bad_mode), now=1.0)

    bad_cfgs: tuple[object, ...] = ({}, [], "bad", 123)
    for bad_cfg in bad_cfgs:
        with pytest.raises(ValueError):
            AudioToTriggerEngine(config=cast(Any, bad_cfg))


def test_a2t_backward_clock_jitter_sawtooth_and_concurrent_monotonic_no_bt_burst() -> None:
    cfg = AudioTriggerConfig(
        enabled=True,
        threshold=0.3,
        transient_delta=0.0,
        cooldown_ms=50,
        bt_max_hz=10.0,
    )
    # (a) Monotonic backward stepping across 30 ms must fire at most once
    eng_back = AudioToTriggerEngine(cfg)
    back_fires = sum(
        1
        for i in range(30)
        if eng_back.evaluate_sample(
            0.5, 0.9, connection_mode="bluetooth", now=10.000 - i * 0.001
        )[0]
        is not None
    )
    assert back_fires <= 1

    # (b) Oscillating/sawtooth timestamps (10.00, 10.20, 10.19 .. 10.11) must stay <= 2 fires
    eng_saw = AudioToTriggerEngine(cfg)
    saw_ts = [10.00, 10.20, *[10.20 - i * 0.01 for i in range(1, 10)]]
    saw_fires = sum(
        1
        for t in saw_ts
        if eng_saw.evaluate_sample(0.5, 0.9, connection_mode="bluetooth", now=t)[0] is not None
    )
    assert saw_fires <= 2

    # (c) Concurrent lock-held time.monotonic() under 8 threads over 0.15s never bursts > 10 Hz
    eng_conc = AudioToTriggerEngine(cfg)
    stop_at = time.monotonic() + 0.15
    errors: list[Exception] = []

    def _worker() -> None:
        try:
            while time.monotonic() < stop_at:
                eng_conc.evaluate_sample(0.5, 0.9, connection_mode="bt", now=None)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=3.0)
    assert not errors
    assert eng_conc.get_status(connection_mode="bt")["pulse_count"] <= 3


# ---------------------------------------------------------------------------
# 2. trigger_detents.py (F18, F19, F20)
# ---------------------------------------------------------------------------


def test_trigger_detents_backward_jitter_hysteresis_live_update_and_input_bounds() -> None:
    # (a) Backward clock jitter across 20 ms must NOT bypass 25 ms cooldown
    synth = TriggerVcmDetentSynthesizer(
        TriggerDetentConfig(
            enabled=True,
            detent_positions=(96, 176),
            hysteresis=8,
            cooldown_ms=25.0,
        )
    )
    fires = 0
    for i in range(10):
        t_press = 5.000 - i * 0.002
        t_rel = t_press - 0.001
        if synth.ingest_input(InputState(l2=100), now=t_press).left_fired:
            fires += 1
        synth.ingest_input(InputState(l2=0), now=t_rel)
    assert fires <= 1

    # (b) Live detent_positions update preserves Schmitt armed state for unchanged positions
    synth.reset()
    assert synth.ingest_input(InputState(l2=96), now=1.00).left_fired == (96,)
    assert synth.ingest_input(InputState(l2=92), now=1.05).left_fired == ()
    synth.update_config({"detent_positions": (96, 180)})
    assert synth.ingest_input(InputState(l2=96), now=1.10).left_fired == ()
    assert synth.ingest_input(InputState(l2=180), now=1.15).left_fired == (180,)
    assert synth.ingest_input(InputState(l2=88), now=1.20).left_fired == ()
    assert synth.ingest_input(InputState(l2=96), now=1.25).left_fired == (96,)

    # (c) Strict l2/r2 validation rejects non-finite, bool, and overflow values
    for bad_val in (float("inf"), float("-inf"), float("nan"), True, False, 10**400):
        with pytest.raises(ValueError):
            synth.ingest_input(InputState(l2=cast(Any, bad_val)), now=2.0)
        with pytest.raises(ValueError):
            synth.ingest_input(InputState(r2=cast(Any, bad_val)), now=2.0)

    # (d) render_vcm_frames caps num_frames at _MAX_SR (768_000)
    with pytest.raises(ValueError):
        synth.render_vcm_frames(10_000_000)
    with pytest.raises(ValueError):
        synth.render_vcm_frames(768_001)
    assert synth.render_vcm_frames(0) == []


# ---------------------------------------------------------------------------
# 3. wiretap.py (F13, F14, F15)
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-042")
def test_wiretap_pii_keys_hid_serials_spaced_paths_bytes_and_cycles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("USERNAME", "TestUser")
    monkeypatch.setenv("COMPUTERNAME", "MOCKBOARD")
    monkeypatch.setattr(getpass, "getuser", lambda: "TestUser")
    monkeypatch.setattr(socket, "gethostname", lambda: "MOCKBOARD")

    # (a) PII dict keys + nested bytes/bytearray/memoryview scrubbing
    ev = WiretapEvent(
        seq=1,
        timestamp_s=1.0,
        channel="dsx_packet",
        summary="Key & bytes audit",
        details={
            r"C:\Users\TestUser\k.txt": 1,
            "192.168.1.42": 2,
            "AA:BB:CC:DD:EE:FF": 3,
            "raw_b": b"hid#vid_054c&pid_0ce6#7&1234abcd",
            "raw_ba": bytearray(b"serial=SN-TEST-9999"),
            "raw_mv": memoryview(b"user_test@example.com MOCKBOARD"),
        },
    )
    serialized = json.dumps(ev.to_dict(), allow_nan=False)
    for leak in (
        "TestUser",
        "MOCKBOARD",
        "192.168.1.42",
        "AA:BB:CC",
        "1234abcd",
        "SN-TEST-9999",
        "user_test@example.com",
    ):
        assert leak not in serialized, f"Wiretap leaked {leak!r} in {serialized!r}"

    # (b) Individual bypass tokens via _scrub_wiretap_text & record_dsx_packet
    wt = BridgeWiretap(max_events=20, enabled=True)
    bypasses = (
        (
            r"BTHENUM\{00001124-0000-1000-8000-00805f9b34fb}\7&1234ABCD&0&AABBCCDDEEFF_C0",
            "1234ABCD",
        ),
        ("/dev/hidraw0", "hidraw0"),
        ("S/N:SN-TEST-9999", "SN-TEST-9999"),
        ("serial_no=SN-TEST-1122", "SN-TEST-1122"),
        ("peer AABBCCDDEEFF AABB.CCDD.EEFF", "AABB"),
        ("~TestUser/secret.txt", "secret.txt"),
        ("~/My Documents/secret.txt", "Documents"),
        ("$HOME/My Folder/secret.key", "Folder"),
        (r"\Users\TestUser\secret.txt", "secret.txt"),
        ("user_test@example.com", "example.com"),
        ("host MOCKBOARD user TestUser", "MOCKBOARD"),
        ("ansi \x1b[31m\u202e\u200f\u061c\ud800clean", "\u202e"),
    )
    for raw, forbidden in bypasses:
        cleaned = _scrub_wiretap_text(raw)
        assert forbidden not in cleaned, f"Leaked {forbidden!r} from {raw!r} -> {cleaned!r}"
        assert "\ud800" not in cleaned and "\x1b" not in cleaned
        cleaned.encode("utf-8")
        ev_dsx = wt.record_dsx_packet(
            instruction_count=1, instruction_types=[1], applied=1, errors=0, note=raw
        )
        assert ev_dsx is not None
        dumped = json.dumps(ev_dsx.to_dict(), allow_nan=False)
        dumped.encode("utf-8")
        assert forbidden not in dumped

    # (c) Self-referential dict, deep nesting, and non-cyclic DAG handling
    cyc: dict[str, Any] = {"ok": 1}
    cyc["self"] = cyc
    shared = [1, 2]
    deep: Any = "leaf"
    for _ in range(200):
        deep = [deep]
    ev_cyc = WiretapEvent(
        seq=2,
        timestamp_s=2.0,
        channel="dsx_packet",
        summary="cycle",
        details={"cyc": cyc, "deep": deep, "a": shared, "b": shared},
    )
    out = ev_cyc.to_dict()
    json.dumps(out, allow_nan=False)
    assert out["details"]["cyc"]["self"] == "<cycle>"
    assert out["details"]["a"] == [1, 2] and out["details"]["b"] == [1, 2]
    assert "<truncated>" in json.dumps(out["details"]["deep"])


def test_wiretap_bounded_hid_report_and_dsx_types_dos_cap() -> None:
    wt = BridgeWiretap(max_events=20, enabled=True)
    with pytest.raises(ValueError, match="4096B"):
        wt.record_hid_output(bytes(100_000), wire_mode="usb")
    with pytest.raises(ValueError, match="4096B"):
        wt.record_hid_output(bytearray(4097), wire_mode="usb")

    ok_bt = wt.record_hid_output(bytes(547), wire_mode="bluetooth", now=1.0)
    assert ok_bt is not None and ok_bt.details["length"] == 547

    t0 = time.perf_counter()
    ev = wt.record_dsx_packet(
        instruction_count=100_000,
        instruction_types=range(100_000),
        applied=16,
        errors=0,
        now=2.0,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert ev is not None
    assert elapsed_ms < 50.0, f"Oversized instruction_types stall: {elapsed_ms:.1f} ms"
    assert ev.details["instruction_types"] == list(range(16))
    assert ev.details["types_truncated"] is True


# ---------------------------------------------------------------------------
# 4. health_bench.py (F16, F17)
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-042")
def test_health_bench_zero_pii_quoted_serials_hid_paths_ips_and_bidi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("USERNAME", "TestUser")
    monkeypatch.setenv("COMPUTERNAME", "MOCKBOARD")
    monkeypatch.setattr(getpass, "getuser", lambda: "TestUser")
    monkeypatch.setattr(socket, "gethostname", lambda: "MOCKBOARD")

    bench = ControllerHealthBench(window_size=32)
    cal = parse_feature_calibration(build_feature_calibration_report())
    samples = (
        ('serial="SN-TEST-9999" serial_no=SN-TEST-1122', ("SN-TEST-9999", "SN-TEST-1122")),
        ('mac="AABBCCDDEEFF" mac_address=AABBCCDDEEFF', ("AABBCCDDEEFF",)),
        ("bare AABBCCDDEEFF cisco AABB.CCDD.EEFF", ("AABBCCDDEEFF", "AABB.CCDD.EEFF")),
        (r"hid#vid_054c&pid_0ce6#7&1234abcd&0&0000 /dev/hidraw0", ("1234abcd", "hidraw0")),
        (
            r"BTHENUM\{00001124-0000-1000-8000-00805f9b34fb}\7&1234ABCD&0&AABBCCDDEEFF",
            ("1234ABCD",),
        ),
        (
            "ip 192.168.1.42 ipv6 fe80::1 user_test@example.com",
            ("192.168.1.42", "fe80::1", "example"),
        ),
        (
            r"~TestUser/secret.txt ~/My Secret/key.pem \Users\TestUser\secret.txt",
            ("TestUser", "Secret", "key.pem"),
        ),
        (
            '"~/My Secret Dir/key.pem" "$HOME/My Private/tok.json"',
            ("Secret Dir", "My Private", "tok.json"),
        ),
        (
            "bidi \x1b[31m\u202e\u200f\u061c\ud800clean",
            ("\u202e", "\u200f", "\u061c", "\ud800", "\x1b"),
        ),
    )
    for raw, leaks in samples:
        direct = _scrub_passport_text(raw, max_len=240)
        passport = bench.export_passport(
            device_model=raw,
            connection_mode="usb",
            firmware_hex=raw,
            calibration=cal,
            battery_percent=80,
            battery_status=raw,
        )
        md = format_passport_markdown(passport)
        combined = direct + "\n" + json.dumps(passport) + "\n" + md
        combined.encode("utf-8")
        for leak in leaks:
            assert leak not in combined, f"Passport leaked {leak!r} from {raw!r} -> {direct!r}"


def test_health_bench_nan_inf_overflow_stick_isolation_and_concurrent_monotonic() -> None:
    bench = ControllerHealthBench(window_size=64)

    # (a) Non-finite / bool / overflow stick & timestamp inputs rejected without poisoning state
    for bad_state in (
        InputState(lx=cast(Any, float("nan")), ly=cast(Any, float("nan"))),
        InputState(rx=cast(Any, float("inf")), ry=cast(Any, float("-inf"))),
        InputState(lx=cast(Any, True)),
        InputState(lx=cast(Any, 10**400)),
        InputState(sensor_timestamp=cast(Any, True)),
        InputState(sensor_timestamp=cast(Any, float("nan"))),
    ):
        with pytest.raises(ValueError):
            bench.record_sample(bad_state, host_monotonic_s=1.0)

    with pytest.raises(ValueError):
        bench.record_sample(InputState(), host_monotonic_s=cast(Any, 10**400))

    m0 = bench.get_metrics()
    assert m0["sample_count"] == 0
    assert m0["sticks"]["left"]["sectors_covered"] == 0
    assert m0["sticks"]["left"]["sector_radii"] == [0.0] * 36
    assert m0["sticks"]["left"]["snapback_count"] == 0

    # (b) Direct _normalize_stick_axis defense-in-depth & _safe_num overflow safety
    for bad_axis in (float("nan"), float("inf"), float("-inf"), 10**400, True):
        assert _normalize_stick_axis(cast(Any, bad_axis)) == 0.0
    md_ovf = format_passport_markdown(
        {
            "grade": "good",
            "controller": {"battery_percent": 10**400},
            "metrics": {"polling": {"effective_hz": 10**400}},
        }
    )
    assert "0.0 Hz" in md_ovf and "0%" in md_ovf

    # (c) Multi-threaded concurrent record_sample(..., host_monotonic_s=None)
    errors: list[Exception] = []

    def _worker(tid: int) -> None:
        try:
            for i in range(60):
                ts_val = (tid * 1000 + i) * 12000
                bench.record_sample(
                    InputState(lx=128 + (i % 10), ly=128, sensor_timestamp=ts_val),
                    host_monotonic_s=None,
                    connection_mode="usb",
                )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(k,)) for k in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=5.0)
    assert not errors
    json.dumps(bench.get_metrics(), allow_nan=False)


# ---------------------------------------------------------------------------
# 5. recipes.py (F21, F22)
# ---------------------------------------------------------------------------


def test_recipes_extras_hijack_guard_bidi_invisible_names_and_json_extremes() -> None:
    # (a) DecodedRecipe rejects non-mixer hijack keys & to_profile enforces allowlist
    with pytest.raises(RecipeValidationError):
        DecodedRecipe(
            name="Legit",
            description="",
            left_trigger=TriggerConfigModel(),
            right_trigger=TriggerConfigModel(),
            lightbar_rgb=(0, 112, 243),
            player_leds=4,
            mute_led=0,
            preserve_audio_haptics=True,
            extras=cast(Any, {"id": "hijacked_id", "name": "Evil"}),
        )

    clean_rec = DecodedRecipe(
        name="Legit",
        description="Safe",
        left_trigger=TriggerConfigModel(),
        right_trigger=TriggerConfigModel(),
        lightbar_rgb=(0, 112, 243),
        player_leds=4,
        mute_led=0,
        preserve_audio_haptics=True,
    )
    object.__setattr__(clean_rec, "extras", {"id": "hijacked_id", "name": "Evil"})
    prof = clean_rec.to_profile("trusted_id")
    assert prof.id == "trusted_id" and prof.name == "Legit"

    # (b) Reject bidi controls and invisible blank names in encode and decode
    for bad_ch in ("\u061c", "\u200e", "\u200f", "\u200b", "\ufeff"):
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(TriggerConfigModel(), TriggerConfigModel(), name=bad_ch)
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(
                TriggerConfigModel(), TriggerConfigModel(), name="OK", description=f"a{bad_ch}b"
            )
        raw_bad = json.dumps(
            {"v": 1, "n": bad_ch, "l": {}, "r": {}}, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        with pytest.raises(RecipeValidationError):
            decode_recipe(_craft_dsb1(raw_bad))

    # (c) Crafted JSON extremes: 4000-deep arrays, 5000-digit int, 1e309 overflow, zlib FDICT
    extremes = (
        _craft_dsb1((b"[" * 4000) + (b"]" * 4000)),
        _craft_dsb1(b'{"v":1,"n":"Big","l":{},"r":{},"pl":' + (b"9" * 5000) + b"}"),
        _craft_dsb1(b'{"v":1,"n":"Inf","l":{},"r":{},"pl":1e309}'),
        _craft_dsb1(b'{"v":1,"n":"Dict","l":{},"r":{}}', compressed=b"\x78\xbb\x01\x02\x03\x04"),
    )
    t0 = time.perf_counter()
    for code in extremes:
        with pytest.raises(RecipeValidationError):
            decode_recipe(code)
    assert (time.perf_counter() - t0) < 0.2


# ---------------------------------------------------------------------------
# 6. win32_tray.py (F4, F5, F6, F7, F8)
# ---------------------------------------------------------------------------


def test_win32_tray_wndproc_catches_base_exception_system_exit() -> None:
    u32 = _TrackingUser32()
    libs = Win32TrayLibs(user32=u32, shell32=_DummyShell32(), kernel32=_DummyKernel32())
    be = Win32TrayBackend(libs=libs)
    assert be.initialize(
        TrayState(),
        TrayCallbacks(on_open_ui=lambda: sys.exit(0)),
        lambda: (_ for _ in ()).throw(KeyboardInterrupt("ctrl-c")),
    )
    assert be._wndproc(0x1001, WM_TRAY_CALLBACK, 0, WM_LBUTTONDBLCLK) == 0
    assert be._wndproc(0x1001, WM_TRAY_UPDATE, 0, 0) == 0
    assert u32.quit_calls == [0, 0]

    # Even if PostQuitMessage itself raises BaseException, _wndproc still returns 0 safely
    u32_bad = _TrackingUser32(quit_exc=KeyboardInterrupt("nested"))
    be_bad = Win32TrayBackend(
        libs=Win32TrayLibs(user32=u32_bad, shell32=_DummyShell32(), kernel32=_DummyKernel32())
    )
    assert be_bad.initialize(TrayState(), TrayCallbacks(on_open_ui=lambda: sys.exit(1)), TrayState)
    assert be_bad._wndproc(0x1001, WM_TRAY_CALLBACK, 0, WM_LBUTTONDBLCLK) == 0
    be.cleanup()
    be_bad.cleanup()


def test_win32_tray_context_menu_state_getter_failure_zero_hmenu_leak() -> None:
    u32 = _TrackingUser32()
    libs = Win32TrayLibs(user32=u32, shell32=_DummyShell32(), kernel32=_DummyKernel32())
    be = Win32TrayBackend(libs=libs)
    assert be.initialize(TrayState(), TrayCallbacks(), TrayState)

    def _boom_runtime() -> TrayState:
        raise RuntimeError("boom")

    def _boom_ki() -> TrayState:
        raise KeyboardInterrupt("stop")

    be._state_getter = _boom_runtime
    assert be._wndproc(0x1001, WM_TRAY_CALLBACK, 0, WM_RBUTTONUP) == 0
    be._state_getter = _boom_ki
    assert be._wndproc(0x1001, WM_TRAY_CALLBACK, 0, WM_CONTEXTMENU) == 0
    assert u32.created_menus == [] and len(u32.open_menus) == 0
    be.cleanup()


@allow_mock("WAIVER-041")
def test_win32_tray_start_during_stop_race_nonfinite_timeouts_and_tooltip_pii() -> None:
    cleanup_entered = threading.Event()
    release_cleanup = threading.Event()

    class _SlowCleanupBackend:
        def __init__(self) -> None:
            self.init_calls = 0
            self.cleanup_calls = 0
            self._stop = threading.Event()
            self._pause_first = True

        def initialize(self, _s: TrayState, _cb: TrayCallbacks, _g: Any) -> bool:
            self.init_calls += 1
            self._stop.clear()
            return True

        def run_message_loop(self) -> None:
            self._stop.wait(timeout=3.0)

        def update_tooltip(self, _tip: str, _st: TrayState) -> None:
            return None

        def request_close(self) -> None:
            self._stop.set()

        def cleanup(self) -> None:
            self._stop.set()
            self.cleanup_calls += 1
            if self._pause_first:
                self._pause_first = False
                cleanup_entered.set()
                release_cleanup.wait(timeout=3.0)

    # (a) start() racing with stop()'s cleanup() waits and restarts cleanly
    be = _SlowCleanupBackend()
    ctrl = WindowsTrayController(backend=be, start_timeout_s=2.0, stop_timeout_s=2.0)
    assert ctrl.start() is True
    t_stop = threading.Thread(target=ctrl.stop)
    t_stop.start()
    assert cleanup_entered.wait(timeout=2.0)
    start_res: list[bool] = []
    t_start = threading.Thread(target=lambda: start_res.append(ctrl.start()))
    t_start.start()
    time.sleep(0.03)
    assert be.init_calls == 1
    release_cleanup.set()
    t_stop.join(timeout=2.0)
    t_start.join(timeout=2.0)
    assert start_res == [True] and ctrl.is_running is True and be.init_calls == 2
    ctrl.stop()
    assert ctrl.is_running is False

    # (b) start() with short timeout during stalled cleanup returns False (never True while dying)
    cleanup_entered.clear()
    release_cleanup.clear()
    be2 = _SlowCleanupBackend()
    ctrl2 = WindowsTrayController(backend=be2, start_timeout_s=0.05, stop_timeout_s=2.0)
    assert ctrl2.start() is True
    t_stop2 = threading.Thread(target=ctrl2.stop)
    t_stop2.start()
    assert cleanup_entered.wait(timeout=2.0)
    assert ctrl2.start() is False
    release_cleanup.set()
    t_stop2.join(timeout=2.0)
    assert ctrl2.is_running is False

    # (c) Non-finite, bool, overflow, and non-numeric timeouts rejected; huge finite clamped
    for bad_to in (float("inf"), float("-inf"), float("nan"), True, False, 10**400, "1.0"):
        with pytest.raises(ValueError):
            WindowsTrayController(start_timeout_s=cast(Any, bad_to))
        with pytest.raises(ValueError):
            WindowsTrayController(stop_timeout_s=cast(Any, bad_to))

    be_huge = _SlowCleanupBackend()
    be_huge._pause_first = False
    ctrl_huge = WindowsTrayController(backend=be_huge, start_timeout_s=1e20, stop_timeout_s=1e20)
    assert ctrl_huge.start() is True
    ctrl_huge.stop()

    # (d) Tooltip PII & bidi hardening
    raw_lbl = (
        "Game 192.168.1.42 serial=SN-TEST-9999 hid#vid_054c&pid_0ce6#7&1234abcd "
        "file:///tmp/secret \u202e\u200f\u061c\u200b\ufeffSafe"
    )
    tip = format_tray_tooltip(TrayState(connected=False, active_label=raw_lbl))
    for leak in (
        "192.168.1.42", "SN-TEST-9999", "1234abcd", "tmp/secret",
        "\u202e", "\u200f", "\u061c", "\u200b", "\ufeff",
    ):
        assert leak not in tip, f"Tooltip leaked {leak!r} in {tip!r}"
    assert "Safe" in tip


# ---------------------------------------------------------------------------
# 7. hardware_deck.py (F9)
# ---------------------------------------------------------------------------


def test_hardware_deck_error_scrubbing_spaced_paths_home_and_adjacent_mac(
    caplog: pytest.LogCaptureFixture,
) -> None:
    payload = (
        r"Fail C:\Users\Test User\My Docs\cfg.json "
        r"\\MOCKBOARD\Private Share\TestUser\a.log ~/priv/tok "
        r"~/My Secret Dir/tok.txt %USERPROFILE%\a BT_AA:BB:CC:DD:EE:FF_pad "
        r"AABBCCDDEEFF AABB.CCDD.EEFF serial=SN-TEST-9999 192.168.1.42 "
        "hid#vid_054c&pid_0ce6#7&1234abcd \x1b[31m\u202e"
    )

    class _DirtyAudio(MockAudioEndpointController):
        def get_status(self) -> EndpointVolumeStatus:
            st = super().get_status()
            return EndpointVolumeStatus(
                st.backend, st.available, st.render_available, st.capture_available,
                st.master_volume, st.master_muted, st.mic_muted, payload,
            )

        def toggle_mic_mute(self) -> bool:
            raise RuntimeError(payload)

    def _boom_haptics() -> None:
        raise RuntimeError("\x00\u202e\u200f   ")

    deck = HardwareControlDeck(
        _DirtyAudio(),
        HardwareDeckConfig(enabled=True, edge_paddle_right_action="toggle_live_haptics"),
        on_toggle_live_haptics=_boom_haptics,
    )
    with caplog.at_level(logging.WARNING, logger="dualsense_bridge.core.hardware_deck"):
        deck.sync_audio_state(now=1.0)
        deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=2.0)
        res = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=2.1)
        res_empty = deck.process_input(
            InputState(buttons_2=EDGE_BUTTONS2_PADDLE_RIGHT), pid=DUALSENSE_EDGE_PID, now=3.0
        )

    assert res.error is not None and "<path>" in res.error and "<mac>" in res.error
    assert res_empty.error == "Hardware deck error"
    combined = (
        (res.error or "") + "\n" + (deck.get_status()["last_error"] or "") + "\n" + caplog.text
    )
    for leak in (
        "Test User", "My Docs", "cfg.json", "MOCKBOARD", "Private Share", "TestUser",
        "priv/tok", "My Secret Dir", "USERPROFILE", "AA:BB:CC", "AABBCCDDEEFF",
        "AABB.CCDD.EEFF", "SN-TEST-9999", "192.168.1.42", "1234abcd", "\x1b", "\u202e",
    ):
        assert leak not in combined, f"HardwareControlDeck leaked {leak!r}"


# ---------------------------------------------------------------------------
# 8. multi_pad.py (F10, F11, F12)
# ---------------------------------------------------------------------------


def test_multi_pad_case_insensitive_windows_hid_path_slot0_isolation() -> None:
    created: list[_MockSecondaryTransport] = []

    def _make_tx(info: DeviceInfo) -> _MockSecondaryTransport:
        tx = _MockSecondaryTransport(info)
        created.append(tx)
        return tx

    hub = MultiControllerHub(transport_factory=_make_tx)
    p0, p1 = _pad_dev(0), _pad_dev(1)
    p1_upper = replace(p1, path=p1.path.upper())

    hub.update_primary_slot(device_info=p0, connected=True, input_state=None, profile_id="default")
    snaps = hub.sync_discovered_devices(
        [p0, p1, p1_upper], primary_device_path=p0.path.upper()
    )
    assert len(created) == 1
    assert created[0].device_info.path.casefold() == p1.path.casefold()
    assert snaps[1].connected is True and snaps[2].connected is False and snaps[2].device_key == ""

    # Slot 0 isolation also holds without explicit primary_device_path when case differs
    p0_upper = replace(p0, path=p0.path.upper())
    snaps2 = hub.sync_discovered_devices([p0_upper, p1_upper])
    assert len(created) == 1
    assert snaps2[1].connected is True and snaps2[2].connected is False

    # Yield promotion with uppercase primary_device_path clears Slot 1 cleanly
    snaps_y = hub.sync_discovered_devices(
        [p1_upper], primary_device_path=p1.path.upper(), yield_active=True
    )
    assert snaps_y[1].device_key == "" and created[0].close_count == 1
    hub.close_all()


def test_multi_pad_auto_leds_false_applies_preselected_and_yield_profile() -> None:
    by_open: list[_MockSecondaryTransport] = []

    def _factory(info: DeviceInfo) -> _MockSecondaryTransport:
        tx = _MockSecondaryTransport(info)
        by_open.append(tx)
        return tx

    p0, p1 = _pad_dev(0), _pad_dev(1)

    # Default profile still produces 0 writes when auto_assign_player_leds=False
    hub_def = MultiControllerHub(transport_factory=_factory, auto_assign_player_leds=False)
    hub_def.sync_discovered_devices([p0, p1], primary_device_path=p0.path)
    assert by_open[-1].write_count == 0
    hub_def.close_all()

    # Pre-selected non-default profile applied on first open AND after yield resume
    by_open.clear()
    hub = MultiControllerHub(transport_factory=_factory, auto_assign_player_leds=False)
    hub.select_slot_profile(1, "racing_sim")
    snaps = hub.sync_discovered_devices([p0, p1], primary_device_path=p0.path)
    assert snaps[1].connected is True and snaps[1].profile_id == "racing_sim"
    assert len(by_open) == 1 and by_open[0].write_count == 1
    expected_cmd = BUILTIN_PROFILES["racing_sim"].to_output_command()
    assert by_open[0].sent_commands[0].right_trigger == expected_cmd.right_trigger
    assert by_open[0].sent_commands[0].player_leds == expected_cmd.player_leds

    hub.sync_discovered_devices([p0, p1], primary_device_path=p0.path, yield_active=True)
    hub.sync_discovered_devices([p0, p1], primary_device_path=p0.path, yield_active=False)
    assert len(by_open) == 2 and by_open[1].write_count == 1
    assert by_open[1].sent_commands[0].right_trigger == expected_cmd.right_trigger
    assert by_open[1].sent_commands[0].player_leds == expected_cmd.player_leds
    hub.close_all()


# ---------------------------------------------------------------------------
# 9. power_guardian.py (F23)
# ---------------------------------------------------------------------------


def test_power_guardian_find_next_radio_closes_leaked_handle_on_false() -> None:
    events: list[Any] = []

    class _LeakyBthProps:
        def BluetoothFindNextRadio(self, _find_h: Any, radio_ptr: Any) -> int:  # noqa: N802
            radio_ptr._obj.value = 0x888
            return 0

    class _TrackingKernel32:
        def CloseHandle(self, handle: Any) -> int:  # noqa: N802
            events.append(("close_handle", int(handle.value)))
            return 1

    def _get_err() -> int:
        events.append("get_last_error")
        return 259

    ops = Win32BtDisconnectOps(
        bthprops=_LeakyBthProps(), kernel32=_TrackingKernel32(), get_last_error=_get_err
    )
    assert ops.find_next_radio(0x777) == (None, 259)
    assert events == ["get_last_error", ("close_handle", 0x888)]


# ---------------------------------------------------------------------------
# 10. Cross-module PII parity (F12) & led_effects.py 1s sliding window (F24)
# ---------------------------------------------------------------------------


def test_multi_pad_pii_scrubbing_tilde_home_dotmac_and_led_effects_1s_window_cap() -> None:
    # (a) multi_pad.scrub_slot_error parity for tilde, $HOME, dot-MAC, sn=, IPv4, email
    raw_err = (
        r"Err ~/secret/creds.txt ~/My Secret/creds.txt $HOME/private ${HOME}/key "
        r"AABB.CCDD.EEFF sn=SN-TEST-9999 192.168.1.42 user_test@example.com "
        "\\\\MOCKBOARD\\share\\fw.bin S/N:SN-TEST-8888 \ud800surrogate"
    )
    scrubbed = scrub_slot_error(raw_err)
    scrubbed.encode("utf-8")
    for leak in (
        "creds.txt", "My Secret", "private", "HOME", "AABB.CCDD.EEFF",
        "SN-TEST-9999", "SN-TEST-8888", "192.168.1.42", "user_test@example.com", "MOCKBOARD",
        "\ud800",
    ):
        assert leak not in scrubbed, f"scrub_slot_error leaked {leak!r} in {scrubbed!r}"

    # (b) led_effects 1.0 s sliding window enforces BT <= 10 Hz even under 0.1 - 5e-10 spacing
    ctrl = DynamicLightbarController(
        DynamicLightbarConfig(mode="audio_reactive", bt_max_hz=10.0, min_channel_delta=1)
    )
    step = 0.1 - 5e-10
    emitted = 0
    for i in range(11):
        peak = 1.0 if (i % 2 == 0) else 0.0
        res = ctrl.tick(
            battery_percent=80,
            battery_status="discharging",
            audio_rms=peak,
            audio_peak=peak,
            connection_mode="bluetooth",
            now=i * step,
        )
        if res.should_emit:
            emitted += 1
    assert emitted == 10
    assert ctrl.get_status()["rate_limited_count"] >= 1
    # Once t >= 1.0 s (oldest emit aged out), next tick emits cleanly
    res_next = ctrl.tick(
        battery_percent=80,
        battery_status="discharging",
        audio_rms=1.0,
        audio_peak=1.0,
        connection_mode="bluetooth",
        now=1.0,
    )
    assert res_next.should_emit is True


@allow_mock("WAIVER-041")
def test_win32_tray_t1_exit_t2_restart_interleaving_and_timeout_retry_recovery() -> None:
    # (a) Deterministic T1 exit / T2 restart interleaving: _ready_event.set() MUST stay lock-held
    t1_loop_release = threading.Event()
    t1_cleanup_entered = threading.Event()
    t1_cleanup_release = threading.Event()
    t2_init_entered = threading.Event()
    t2_init_release = threading.Event()
    t2_loop_release = threading.Event()

    class _LockSpyEvent(threading.Event):
        def __init__(self, lock: threading.Lock) -> None:
            super().__init__()
            self._lock = lock
            self.unlocked_sets: list[int] = []

        def set(self) -> None:
            if not self._lock.locked():
                self.unlocked_sets.append(threading.get_ident())
                t2_init_entered.wait(timeout=0.5)
            super().set()

    class _InterleaveBackend:
        def __init__(self) -> None:
            self.init_calls = 0

        def initialize(self, _s: TrayState, _cb: TrayCallbacks, _g: Any) -> bool:
            self.init_calls += 1
            if self.init_calls == 2:
                t2_init_entered.set()
                t2_init_release.wait(timeout=3.0)
            return True

        def run_message_loop(self) -> None:
            if self.init_calls == 1:
                t1_loop_release.wait(timeout=3.0)
            else:
                t2_loop_release.wait(timeout=3.0)

        def update_tooltip(self, _tip: str, _st: TrayState) -> None:
            return None

        def request_close(self) -> None:
            t1_loop_release.set()
            t2_loop_release.set()

        def cleanup(self) -> None:
            if self.init_calls == 1:
                t1_cleanup_entered.set()
                t1_cleanup_release.wait(timeout=3.0)

    ctrl = WindowsTrayController(
        backend=_InterleaveBackend(), start_timeout_s=2.0, stop_timeout_s=2.0
    )
    spy_evt = _LockSpyEvent(ctrl._lock)
    ctrl._ready_event = spy_evt

    assert ctrl.start() is True
    t1 = ctrl._thread
    assert t1 is not None
    t1_loop_release.set()
    assert t1_cleanup_entered.wait(timeout=2.0)

    start2_res: list[bool] = []
    t_start2 = threading.Thread(target=lambda: start2_res.append(ctrl.start()))
    t_start2.start()
    time.sleep(0.02)
    t1_cleanup_release.set()
    assert t2_init_entered.wait(timeout=2.0)
    t1.join(timeout=2.0)
    assert not t1.is_alive()
    time.sleep(0.03)
    assert t_start2.is_alive() and start2_res == []

    t2_init_release.set()
    t_start2.join(timeout=2.0)
    assert start2_res == [True] and ctrl.is_running is True
    assert spy_evt.unlocked_sets == []
    ctrl.stop()
    assert ctrl.is_running is False

    # (b) Immediate retry after a timed-out start() joins aborting T1 and recovers cleanly
    init1_entered = threading.Event()
    init1_release = threading.Event()
    t1_cleaned = threading.Event()

    class _TimeoutRetryBackend:
        def __init__(self) -> None:
            self.init_calls = 0
            self.cleanup_calls = 0
            self._stop = threading.Event()

        def initialize(self, _s: TrayState, _cb: TrayCallbacks, _g: Any) -> bool:
            self.init_calls += 1
            if self.init_calls == 1:
                init1_entered.set()
                init1_release.wait(timeout=3.0)
            self._stop.clear()
            return True

        def run_message_loop(self) -> None:
            self._stop.wait(timeout=3.0)

        def update_tooltip(self, _tip: str, _st: TrayState) -> None:
            return None

        def request_close(self) -> None:
            self._stop.set()

        def cleanup(self) -> None:
            self._stop.set()
            self.cleanup_calls += 1
            if self.cleanup_calls == 1:
                t1_cleaned.set()

    be_r = _TimeoutRetryBackend()
    ctrl_r = WindowsTrayController(backend=be_r, start_timeout_s=0.15, stop_timeout_s=2.0)
    assert ctrl_r.start() is False
    assert ctrl_r.last_error == "Tray startup timed out"
    assert init1_entered.is_set() and not t1_cleaned.is_set()

    retry_res: list[bool] = []
    t_retry = threading.Thread(target=lambda: retry_res.append(ctrl_r.start()))
    t_retry.start()
    time.sleep(0.02)
    init1_release.set()
    t_retry.join(timeout=2.0)
    assert retry_res == [True] and ctrl_r.is_running is True
    assert be_r.init_calls == 2 and be_r.cleanup_calls == 1
    ctrl_r.stop()
    assert ctrl_r.is_running is False and be_r.cleanup_calls == 2


@allow_mock("WAIVER-041", "WAIVER-042")
def test_win32_tray_spawn_stop_race_and_thread_start_error_never_wedge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # (a) Concurrent stop() right after _wait_or_spawn never wedges _starting=True/_thread=None
    init_entered = threading.Event()
    init_release = threading.Event()

    class _GatedBackend:
        def __init__(self) -> None:
            self.init_calls = 0
            self.cleanup_calls = 0
            self.pause_first = True
            self._stop = threading.Event()

        def initialize(self, _s: TrayState, _cb: TrayCallbacks, _g: Any) -> bool:
            self.init_calls += 1
            if self.pause_first:
                self.pause_first = False
                init_entered.set()
                init_release.wait(timeout=3.0)
            self._stop.clear()
            return True

        def run_message_loop(self) -> None:
            self._stop.wait(timeout=3.0)

        def update_tooltip(self, _tip: str, _st: TrayState) -> None:
            return None

        def request_close(self) -> None:
            self._stop.set()

        def cleanup(self) -> None:
            self._stop.set()
            self.cleanup_calls += 1

    be = _GatedBackend()
    ctrl = WindowsTrayController(backend=be, start_timeout_s=2.0, stop_timeout_s=2.0)
    orig_wait_or_spawn = ctrl._wait_or_spawn
    stop_thread_holder: list[threading.Thread] = []
    ident_at_spawn: list[int | None] = []

    def _hooked_wait_or_spawn(deadline: float) -> str:
        res = orig_wait_or_spawn(deadline)
        if not stop_thread_holder:
            with ctrl._lock:
                ident_at_spawn.append(None if ctrl._thread is None else ctrl._thread.ident)
            t_stop = threading.Thread(target=ctrl.stop)
            stop_thread_holder.append(t_stop)
            t_stop.start()
        return res

    monkeypatch.setattr(ctrl, "_wait_or_spawn", _hooked_wait_or_spawn)
    r1_box: list[bool] = []
    t_s1 = threading.Thread(target=lambda: r1_box.append(ctrl.start()))
    t_s1.start()
    assert init_entered.wait(timeout=2.0)
    time.sleep(0.02)
    init_release.set()
    t_s1.join(timeout=2.0)
    stop_thread_holder[0].join(timeout=2.0)

    assert len(ident_at_spawn) == 1 and ident_at_spawn[0] is not None
    assert r1_box == [False]
    assert ctrl._starting is False and ctrl._thread is None and ctrl.is_running is False
    assert be.init_calls == 1 and be.cleanup_calls == 1

    # Subsequent start() succeeds cleanly (proves zero permanent wedge)
    monkeypatch.setattr(ctrl, "_wait_or_spawn", orig_wait_or_spawn)
    assert ctrl.start() is True and ctrl.is_running is True
    ctrl.stop()
    assert ctrl.is_running is False

    # (b) Thread.start() raising RuntimeError leaves controller unwedged for next start()
    be2 = _GatedBackend()
    be2.pause_first = False
    ctrl2 = WindowsTrayController(backend=be2, start_timeout_s=2.0, stop_timeout_s=2.0)
    orig_thread_start = threading.Thread.start
    fail_once = {"armed": True}

    def _flaky_thread_start(self_t: threading.Thread) -> None:
        if fail_once["armed"] and self_t.name == "tray-pump":
            fail_once["armed"] = False
            raise RuntimeError("can't start new thread")
        orig_thread_start(self_t)

    monkeypatch.setattr(threading.Thread, "start", _flaky_thread_start)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        ctrl2.start()
    assert ctrl2._starting is False and ctrl2._thread is None and ctrl2.is_running is False

    assert ctrl2.start() is True and ctrl2.is_running is True
    ctrl2.stop()
    assert ctrl2.is_running is False


@allow_mock("WAIVER-042")
def test_w3_fix05_hardware_deck_email_ansi_and_local_identity_scrubbing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import pathlib
    import socket

    from dualsense_bridge.core._runtime import _pii
    from dualsense_bridge.core.hardware_deck import _scrub_err

    monkeypatch.setenv("USERNAME", "Bob")
    monkeypatch.setenv("USER", "Bob")
    monkeypatch.setenv("COMPUTERNAME", "DEVBOX-RIG-99")
    monkeypatch.setenv("HOSTNAME", "DEVBOX-RIG-99")
    monkeypatch.setenv("USERDOMAIN", "PC1")
    monkeypatch.setattr(getpass, "getuser", lambda: "Bob")
    monkeypatch.setattr(socket, "gethostname", lambda: "DEVBOX-RIG-99")

    raw = (
        "\x1b[31mRED\x1b[0m audio fault for Bob on DEVBOX-RIG-99 "
        "contact alice.smith@corp.example.com"
    )
    cleaned = _scrub_err(raw)
    assert "RED" in cleaned
    assert "<email>" in cleaned
    assert "<user>" in cleaned and "<host>" in cleaned
    for leaked in (
        "Bob", "DEVBOX-RIG-99", "DEVBOX", "alice.smith@corp.example.com", "\x1b", "[31m",
    ):
        assert leaked not in cleaned, f"Leaked {leaked!r} in {cleaned!r}"

    # Direct _pii coverage: empty string, OSError from OS identity hooks, and empty identity set
    assert _pii.scrub_local_identity("") == ""
    for k in ("USERNAME", "USER", "COMPUTERNAME", "HOSTNAME", "USERDOMAIN"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(getpass, "getuser", lambda: (_ for _ in ()).throw(OSError("no user")))
    monkeypatch.setattr(
        socket, "gethostname", lambda: (_ for _ in ()).throw(RuntimeError("no host"))
    )
    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda _cls: pathlib.Path("")))
    assert _pii.get_local_identity_re() is None
    assert _pii.scrub_local_identity("hello world") == "hello world"
