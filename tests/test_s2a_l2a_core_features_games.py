"""Stage 2A Tier-1 regression tests for lane L2A_CORE_FEATURES_GAMES."""

from __future__ import annotations

import asyncio
import ctypes
import pathlib
import threading
import time
import types
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from dualsense_bridge.audio.endpoint_volume import EndpointVolumeStatus
from dualsense_bridge.core import (
    _launcher_scanners as launcher_scanners,
)
from dualsense_bridge.core import (
    _scan_policy as scan_policy,
)
from dualsense_bridge.core import (
    catalog_sync,
    game_detector,
    game_scanner,
)
from dualsense_bridge.core.audio_trigger import (
    A2TReleaseHoldGate,
    AudioToTriggerEngine,
    AudioTriggerConfig,
)
from dualsense_bridge.core.game_detector import (
    GameCatalogEntry,
    GameMetadata,
    list_running_process_candidates,
)
from dualsense_bridge.core.hardware_deck import HardwareControlDeck, HardwareDeckConfig
from dualsense_bridge.core.health_bench import ControllerHealthBench
from dualsense_bridge.core.led_effects import DynamicLightbarConfig, DynamicLightbarController
from dualsense_bridge.core.multi_pad import MultiControllerHub
from dualsense_bridge.core.power_guardian import PowerGuardian, PowerGuardianConfig
from dualsense_bridge.core.profiles import CommandArbiter
from dualsense_bridge.core.recorder import (
    RecordingFrame,
    RecordingReplayer,
    SessionRecorder,
    TriggerRecording,
)
from dualsense_bridge.protocol.constants import DUALSENSE_PID, SONY_VID, MuteLedMode
from dualsense_bridge.protocol.edge import DS_BUTTONS2_MUTE
from dualsense_bridge.protocol.reports import _BAT_LUT, InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import DeviceInfo


def _make_pad_device(idx: int) -> DeviceInfo:
    return DeviceInfo(
        path=rf"\\?\hid#vid_054c&pid_0ce6#7&pad{idx:02d}&0&0000",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name=f"DualSense Pad {idx}",
        connection_mode="usb",
        serial=f"SN-PAD-{idx:04d}",
        mac_address=f"AA:BB:CC:DD:EE:{idx:02X}",
    )


def _make_toolhelp_kernel32(entries: list[tuple[int, str]]) -> types.SimpleNamespace:
    """In-memory Win32 Toolhelp32 snapshot provider populating real ProcessEntry32W structs."""
    idx = [0]

    def _create_snap(_flags: int, _pid: int) -> int:
        idx[0] = 0
        return 42

    def _write_entry(pe_ptr: Any) -> int:
        if idx[0] >= len(entries):
            return 0
        pid, name = entries[idx[0]]
        idx[0] += 1
        gd_any: Any = game_detector
        entry = ctypes.cast(pe_ptr, ctypes.POINTER(gd_any._ProcessEntry32W)).contents
        entry.th32ProcessID = pid
        entry.th32ParentProcessID = 1
        entry.szExeFile = name
        return 1

    return types.SimpleNamespace(
        CreateToolhelp32Snapshot=_create_snap,
        Process32FirstW=lambda _snap, pe_ptr: _write_entry(pe_ptr),
        Process32NextW=lambda _snap, pe_ptr: _write_entry(pe_ptr),
        CloseHandle=lambda _handle: 1,
    )


class _InMemoryPadTransport:
    """Concrete ControllerTransport recording wire commands and concurrency overlap."""

    def __init__(
        self,
        info: DeviceInfo,
        *,
        on_open: Callable[[_InMemoryPadTransport], None] | None = None,
        on_send: Callable[[_InMemoryPadTransport, OutputCommand], None] | None = None,
    ) -> None:
        self._info = info
        self._connected = False
        self._on_open = on_open
        self._on_send = on_send
        self._state_lock = threading.Lock()
        self.sent_commands: list[OutputCommand] = []
        self.close_count = 0
        self.active_sends = 0
        self.max_overlap = 0

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def open(self) -> None:
        if self._on_open is not None:
            self._on_open(self)
        self._connected = True

    def close(self) -> None:
        self._connected = False
        self.close_count += 1

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        _ = timeout_ms
        return None

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        _ = timeout_ms, max_drain
        return None

    def send_output(self, command: OutputCommand) -> bytes:
        with self._state_lock:
            self.active_sends += 1
            if self.active_sends > self.max_overlap:
                self.max_overlap = self.active_sends
            self.sent_commands.append(command)
        try:
            if self._on_send is not None:
                self._on_send(self, command)
            return b"\x02"
        finally:
            with self._state_lock:
                self.active_sends -= 1


class _ControlledAudioEndpoint:
    """Thread-safe AudioEndpointController with barrier hook before mic mute flip."""

    def __init__(
        self,
        *,
        entered_toggle: threading.Event,
        release_toggle: threading.Event,
    ) -> None:
        self._lock = threading.Lock()
        self._master_volume = 0.5
        self._master_muted = False
        self._mic_muted = False
        self._entered_toggle = entered_toggle
        self._release_toggle = release_toggle

    def get_master_volume(self) -> float:
        with self._lock:
            return self._master_volume

    def set_master_volume(self, level: float) -> float:
        with self._lock:
            self._master_volume = max(0.0, min(1.0, float(level)))
            return self._master_volume

    def step_master_volume(self, delta: float) -> float:
        with self._lock:
            self._master_volume = max(0.0, min(1.0, self._master_volume + float(delta)))
            return self._master_volume

    def get_master_mute(self) -> bool:
        with self._lock:
            return self._master_muted

    def set_master_mute(self, muted: bool) -> bool:
        with self._lock:
            self._master_muted = bool(muted)
            return self._master_muted

    def toggle_master_mute(self) -> bool:
        with self._lock:
            self._master_muted = not self._master_muted
            return self._master_muted

    def get_mic_mute(self) -> bool:
        with self._lock:
            return self._mic_muted

    def set_mic_mute(self, muted: bool) -> bool:
        with self._lock:
            self._mic_muted = bool(muted)
            return self._mic_muted

    def toggle_mic_mute(self) -> bool:
        self._entered_toggle.set()
        assert self._release_toggle.wait(timeout=3.0)
        with self._lock:
            self._mic_muted = not self._mic_muted
            return self._mic_muted

    def get_status(self) -> EndpointVolumeStatus:
        with self._lock:
            return EndpointVolumeStatus(
                backend="windows_core_audio",
                available=True,
                render_available=True,
                capture_available=True,
                master_volume=self._master_volume,
                master_muted=self._master_muted,
                mic_muted=self._mic_muted,
                last_error=None,
            )


class _SyntheticInterrupt(BaseException):
    """Non-CancelledError BaseException simulating KeyboardInterrupt during cleanup."""


def _wait_until_monotonic(deadline: float) -> None:
    gate = threading.Event()
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return
        gate.wait(min(rem, 0.01))


@pytest.mark.unit
def test_s2a_bug032_xbox_xml_and_steam_dedup(tmp_path: pathlib.Path) -> None:
    """BUG-032: Xbox XML parser handles quoted '>', CDATA, PIs, entities; Steam dedup upgrades."""
    parse_xml = launcher_scanners._parse_xbox_game_config_exes

    xml_quoted_gt = (
        '<Game><ExecutableList>'
        '<Executable OverrideDisplayName="A > B" Name="Game.exe" />'
        "</ExecutableList></Game>"
    )
    assert parse_xml(xml_quoted_gt) == ["game.exe"]

    xml_fake_in_attr = '<Game><Other Note="foo > <Executable Name=\'gta5.exe\'/>" /></Game>'
    assert parse_xml(xml_fake_in_attr) == []

    xml_cdata = '<Game><Desc><![CDATA[<Executable Name="rdr2.exe"/>]]></Desc></Game>'
    assert parse_xml(xml_cdata) == []

    xml_pi = '<?meta x > <Executable Name="witcher3.exe"/> ?><Game/>'
    assert parse_xml(xml_pi) == []

    xml_char_ref = (
        '<Game><ExecutableList>'
        '<Executable Name="Dead&#x20;Space.exe" />'
        '<Executable Name="R&amp;C&#32;Rift.exe" />'
        "</ExecutableList></Game>"
    )
    assert parse_xml(xml_char_ref) == ["dead space.exe", "r&c rift.exe"]

    assert parse_xml('<!DOCTYPE foo><Executable Name="rdr2.exe"/>') == []
    assert parse_xml('<!ENTITY x "y"><Executable Name="rdr2.exe"/>') == []

    # Steam multi-library: stale empty ACF in lib1 must be upgraded by real install in lib2
    acf_text = '"AppState"\n{\n\t"appid"\t"1174180"\n\t"installdir"\t"RDR2"\n}\n'
    lib1 = tmp_path / "SteamLib1"
    lib2 = tmp_path / "SteamLib2"
    (lib1 / "steamapps" / "common" / "RDR2").mkdir(parents=True)
    (lib1 / "steamapps" / "appmanifest_1174180.acf").write_text(acf_text, encoding="utf-8")
    (lib2 / "steamapps" / "common" / "RDR2").mkdir(parents=True)
    (lib2 / "steamapps" / "appmanifest_1174180.acf").write_text(acf_text, encoding="utf-8")
    (lib2 / "steamapps" / "common" / "RDR2" / "RDR2.exe").write_bytes(b"MZ")

    steam_hits = launcher_scanners.scan_steam_libraries(steam_roots=[lib1, lib2])
    assert len(steam_hits) == 1
    assert steam_hits[0].game_id == "rdr2"
    assert steam_hits[0].exe_found == "RDR2.exe"
    assert (
        pathlib.Path(steam_hits[0].install_dir).resolve()
        == (lib2 / "steamapps" / "common" / "RDR2").resolve()
    )

    # Empty ACF in lib1 upgraded by common/ fallback (no ACF) in lib3
    lib3 = tmp_path / "SteamLib3"
    (lib3 / "steamapps" / "common" / "RDR2").mkdir(parents=True)
    (lib3 / "steamapps" / "common" / "RDR2" / "RDR2.exe").write_bytes(b"MZ")
    fallback_hits = launcher_scanners.scan_steam_libraries(steam_roots=[lib1, lib3])
    assert len(fallback_hits) == 1
    assert fallback_hits[0].game_id == "rdr2"
    assert fallback_hits[0].exe_found == "RDR2.exe"
    assert (
        pathlib.Path(fallback_hits[0].install_dir).resolve()
        == (lib3 / "steamapps" / "common" / "RDR2").resolve()
    )

    # Overridden user exe mapping same RDR2.exe must not double-emit ACF-claimed Steam folder
    bundled_rdr2 = GameMetadata(
        game_id="rdr2",
        title="Red Dead Redemption 2",
        exe_names=("RDR2.exe",),
        profile_id="default",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        steam_app_id=1174180,
    )
    user_rdr2 = GameMetadata(
        game_id="user_game_my_rdr2",
        title="My RDR2",
        exe_names=("RDR2.exe",),
        profile_id="default",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        steam_app_id=None,
    )
    override_hits = launcher_scanners.scan_steam_libraries(
        catalog=(bundled_rdr2, user_rdr2), steam_roots=[lib2]
    )
    assert [(h.game_id, h.exe_found) for h in override_hits] == [("rdr2", "RDR2.exe")]

    # Duplicate Steam ACF across two libraries must still claim second folder for fallback
    lib4 = tmp_path / "SteamLib4"
    (lib4 / "steamapps" / "common" / "RDR2Copy").mkdir(parents=True)
    (lib4 / "steamapps" / "common" / "RDR2Copy" / "RDR2.exe").write_bytes(b"MZ")
    (lib4 / "steamapps" / "appmanifest_1174180.acf").write_text(
        '"AppState"\n{\n  "appid" "1174180"\n  "installdir" "RDR2Copy"\n}\n',
        encoding="utf-8",
    )
    dup_hits = launcher_scanners.scan_steam_libraries(
        catalog=(bundled_rdr2, user_rdr2), steam_roots=[lib2, lib4]
    )
    assert [(h.game_id, h.exe_found) for h in dup_hits] == [("rdr2", "RDR2.exe")]


@pytest.mark.unit
def test_s2a_bug047_running_candidates_unicode_and_dotdot() -> None:
    """BUG-047: list_running_process_candidates rejects '..' names and admits Cyrillic .exes."""
    k32 = _make_toolhelp_kernel32(
        [
            (100, "foo..bar.exe"),
            (101, "a..exe"),
            (102, "\u0418\u0433\u0440\u0430.exe"),
            (103, "\u041c\u0430\u0444\u0438\u044f2.exe"),
            (104, "ValidGame.exe"),
        ]
    )
    cands = list_running_process_candidates(libs=(None, k32), _platform="win32")
    names = [c["exe_name"] for c in cands]
    assert "foo..bar.exe" not in names
    assert "a..exe" not in names
    assert "\u0438\u0433\u0440\u0430.exe" in names
    assert "\u043c\u0430\u0444\u0438\u044f2.exe" in names
    assert "validgame.exe" in names
    for idx, cand in enumerate(cands):
        entry = GameCatalogEntry(
            id=f"cand_{idx}",
            title=cand["title_hint"],
            exe_names=(cand["exe_name"],),
        )
        assert entry.exe_names == (cand["exe_name"],)


@pytest.mark.unit
def test_s2a_bug048_custom_scanner_bfs_cache_wingdk_and_roots(tmp_path: pathlib.Path) -> None:
    """BUG-048: fair BFS prevents budget starvation, cache serves budget=0, WinGDK & roots."""
    # (a) 520 direct subdirs in AAA_BigGame must not starve ZZZ_Cyberpunk or ZZZ_Pack/RDR2
    root1 = tmp_path / "VaultFlat"
    for i in range(520):
        (root1 / "AAA_BigGame" / f"s{i:03d}").mkdir(parents=True)
    (root1 / "ZZZ_Cyberpunk" / "bin" / "x64").mkdir(parents=True)
    (root1 / "ZZZ_Cyberpunk" / "bin" / "x64" / "Cyberpunk2077.exe").write_bytes(b"MZ")
    (root1 / "ZZZ_Pack" / "RDR2").mkdir(parents=True)
    (root1 / "ZZZ_Pack" / "RDR2" / "RDR2.exe").write_bytes(b"MZ")
    hits1 = game_scanner.scan_custom_dirs([root1])
    assert {g.game_id for g in hits1} == {"cyberpunk_2077", "rdr2"}

    # (b) 25x22 nested subdirs in AAA_BigFolder must not starve Cyberpunk/Returnal/RDR2
    root2 = tmp_path / "VaultNested"
    for i in range(25):
        for j in range(22):
            (root2 / "AAA_BigFolder" / f"s{i:02d}" / f"t{j:02d}").mkdir(parents=True)
    (root2 / "Cyberpunk 2077" / "bin" / "x64").mkdir(parents=True)
    (root2 / "Cyberpunk 2077" / "bin" / "x64" / "Cyberpunk2077.exe").write_bytes(b"MZ")
    ret_dir = root2 / "Returnal" / "Returnal" / "Binaries" / "Win64"
    ret_dir.mkdir(parents=True)
    (ret_dir / "Returnal-Win64-Shipping.exe").write_bytes(b"MZ")
    (root2 / "RDR2").mkdir(parents=True)
    (root2 / "RDR2" / "RDR2.exe").write_bytes(b"MZ")
    hits2 = game_scanner.scan_custom_dirs([root2])
    assert {g.game_id for g in hits2} == {"cyberpunk_2077", "rdr2", "returnal"}

    # (c) _DirScanCache.resolve_layout_dirs must serve already-cached dirs when remaining == 0
    croot = tmp_path / "CacheRoot"
    (croot / "bin" / "x64").mkdir(parents=True)
    from dualsense_bridge.core._scan_policy import _DirScanCache

    cache = _DirScanCache(2)
    cache.scan(croot)
    cache.scan(croot / "bin")
    assert cache.remaining == 0
    assert cache.resolve_layout_dirs(croot, ("bin", "*")) == [croot / "bin" / "x64"]

    # (d) Content/bin/* and depth-4 Binaries/WinGDK layouts
    root3 = tmp_path / "VaultLayouts"
    (root3 / "Cyberpunk2077" / "Content" / "bin" / "x64").mkdir(parents=True)
    (root3 / "Cyberpunk2077" / "Content" / "bin" / "x64" / "Cyberpunk2077.exe").write_bytes(b"MZ")
    st2_dir = root3 / "MyGame" / "Stalker2" / "Binaries" / "WinGDK"
    st2_dir.mkdir(parents=True)
    (st2_dir / "Stalker2-Win64-Shipping.exe").write_bytes(b"MZ")
    hits3 = game_scanner.scan_custom_dirs([root3])
    assert {"cyberpunk_2077", "stalker_2"} <= {g.game_id for g in hits3}

    # (d2) Wildcard starvation: AAA_BigBin/bin/d000..d519 and AAA_BigXbox/Content/s000..s519
    # must not starve sibling ZZZ_RDR2/RDR2.exe or ZZZ_Cyberpunk/bin/x64/Cyberpunk2077.exe
    root_wc = tmp_path / "VaultWildcardFair"
    for i in range(520):
        (root_wc / "AAA_BigBin" / "bin" / f"d{i:03d}").mkdir(parents=True)
        (root_wc / "AAA_BigXbox" / "Content" / f"s{i:03d}" / "Binaries" / "Win64").mkdir(
            parents=True
        )
    (root_wc / "ZZZ_RDR2").mkdir(parents=True)
    (root_wc / "ZZZ_RDR2" / "RDR2.exe").write_bytes(b"MZ")
    (root_wc / "ZZZ_Cyberpunk" / "bin" / "x64").mkdir(parents=True)
    (root_wc / "ZZZ_Cyberpunk" / "bin" / "x64" / "Cyberpunk2077.exe").write_bytes(b"MZ")
    hits_wc = game_scanner.scan_custom_dirs([root_wc])
    assert {"rdr2", "cyberpunk_2077"} <= {g.game_id for g in hits_wc}

    # (e) _resolve_custom_install_root: conditional UE depth-4 & 6 real catalog binary subdirs
    root4 = tmp_path / "VaultRoots"
    no_engine = root4 / "RPGs" / "MyUEGame" / "Binaries" / "Win64"
    no_engine.mkdir(parents=True)
    got_no_eng = game_scanner._resolve_custom_install_root(root4, no_engine)
    assert got_no_eng == root4 / "RPGs" / "MyUEGame"

    with_engine = root4 / "WithEngine" / "Stalker2" / "Binaries" / "WinGDK"
    (root4 / "WithEngine" / "Engine").mkdir(parents=True)
    with_engine.mkdir(parents=True)
    assert game_scanner._resolve_custom_install_root(root4, with_engine) == root4 / "WithEngine"

    real_layouts = (
        ("Euro Truck Simulator 2", ("bin", "win_x64")),
        ("American Truck Simulator", ("bin", "win_x64")),
        ("The Witcher 3", ("bin", "x64_dx12")),
        ("KingdomCome2", ("Bin", "Win64MasterMasterSteamPGO")),
        ("BeamNG.drive", ("Bin64",)),
        ("Call of Duty", ("_retail_",)),
    )
    for game_dir, tail in real_layouts:
        leaf = root4.joinpath(game_dir, *tail)
        leaf.mkdir(parents=True, exist_ok=True)
        resolved = game_scanner._resolve_custom_install_root(root4, leaf)
        assert resolved == root4 / game_dir, f"Expected {game_dir}, got {resolved}"


@pytest.mark.unit
def test_s2a_bug049_health_bench_resets_timing_on_mode_change() -> None:
    """BUG-049: ControllerHealthBench clears timing deques on USB <-> Bluetooth mode transition."""
    bench = ControllerHealthBench(window_size=512)
    sensor_ts = 0
    host_s = 10.0
    for _ in range(150):
        bench.record_sample(
            InputState(sensor_timestamp=sensor_ts),
            host_monotonic_s=host_s,
            connection_mode="usb",
        )
        sensor_ts += 3000
        host_s += 0.001

    sensor_ts += 3_000_000
    host_s += 1.0
    for _ in range(100):
        bench.record_sample(
            InputState(sensor_timestamp=sensor_ts),
            host_monotonic_s=host_s,
            connection_mode="bluetooth",
        )
        sensor_ts += 12000
        host_s += 0.004

    metrics, grade, _advice = bench.evaluate_summary(connection_mode="bluetooth")
    polling = metrics["polling"]
    assert polling["intervals"] == 99
    assert polling["effective_hz"] == 250.0
    assert polling["rf_drop_count"] == 0
    assert polling["rf_drop_pct"] == 0.0
    assert grade != "degraded"


@pytest.mark.unit
def test_s2a_bug050_led_effects_expiry_and_clear_flash_reset_rgb() -> None:
    """BUG-050: has_active_flash() expiry and clear_flash() reset _last_emitted_rgb."""
    led = DynamicLightbarController(
        DynamicLightbarConfig(mode="battery", brightness=1.0, min_channel_delta=4)
    )
    led.trigger_mode_flash("race", duration_s=0.05)
    t_flash = led.tick(battery_percent=40, battery_status="discharging")
    assert t_flash.should_emit is True

    _wait_until_monotonic(time.monotonic() + 0.08)
    assert led.has_active_flash() is False
    assert led.get_status()["last_rgb"] is None

    t_restore = led.tick(battery_percent=40, battery_status="discharging")
    assert t_restore.should_emit is True
    assert t_restore.rgb == (255, 165, 0)
    assert led.get_status()["delta_suppressed_count"] == 0

    static_led = DynamicLightbarController(DynamicLightbarConfig(mode="static"))
    static_led.trigger_mode_flash("fps", duration_s=0.4, now=10.0)
    assert static_led.tick(battery_percent=80, battery_status="discharging", now=10.0).should_emit
    static_led.clear_flash()
    assert static_led.get_status()["last_rgb"] is None

    bat_led = DynamicLightbarController(
        DynamicLightbarConfig(mode="battery", brightness=1.0, min_channel_delta=16)
    )
    bat_led.trigger_mode_flash("fps", duration_s=0.4, now=10.0)
    assert bat_led.tick(battery_percent=15, battery_status="discharging", now=10.0).should_emit
    bat_led.clear_flash()
    assert bat_led.get_status()["last_rgb"] is None
    restored = bat_led.tick(battery_percent=15, battery_status="discharging", now=10.5)
    assert restored.should_emit is True
    assert restored.rgb == (255, 24, 16)


@pytest.mark.unit
def test_s2a_bug051_multipad_survives_deleted_or_invalid_slot_profile() -> None:
    """BUG-051: deleted/invalid slot profile must not crash sync or abort Slots 2..3."""
    p0, p1, p2 = _make_pad_device(0), _make_pad_device(1), _make_pad_device(2)
    store: dict[str, OutputCommand] = {
        "default": OutputCommand(lightbar_rgb=(10, 20, 30)),
        "custom_gone": OutputCommand(lightbar_rgb=(200, 50, 50)),
    }

    def _lookup(pid: str) -> OutputCommand:
        if pid not in store:
            raise KeyError(f"Profile not found: {pid}")
        return store[pid]

    txs: dict[str, _InMemoryPadTransport] = {}
    hub = MultiControllerHub(
        transport_factory=lambda info: txs.setdefault(info.path, _InMemoryPadTransport(info)),
        profile_lookup=_lookup,
    )
    hub.select_slot_profile(1, "custom_gone")
    del store["custom_gone"]

    snaps = hub.sync_discovered_devices([p0, p1, p2], primary_device_path=p0.path)
    assert snaps[2].connected is True
    assert snaps[1].connected is True
    assert snaps[1].profile_id == "default"
    hub.close_all()

    # Even if profile_lookup raises TypeError for every profile on Slot 1, Slot 2 still connects
    broken_calls = {"n": 0}
    txs2: dict[str, _InMemoryPadTransport] = {}

    def _broken_lookup(pid: str) -> OutputCommand:
        broken_calls["n"] += 1
        if broken_calls["n"] == 1:
            raise ValueError(f"Bad profile {pid} at C:\\Users\\Alice\\secret.json")
        return OutputCommand(lightbar_rgb=(1, 2, 3))

    hub2 = MultiControllerHub(
        transport_factory=lambda info: txs2.setdefault(info.path, _InMemoryPadTransport(info)),
        profile_lookup=_broken_lookup,
    )
    snaps2 = hub2.sync_discovered_devices([p0, p1, p2], primary_device_path=p0.path)
    assert snaps2[1].connected is False
    assert snaps2[1].last_error is not None
    assert "alice" not in snaps2[1].last_error.lower()
    assert txs2[p1.path].close_count == 1
    assert snaps2[2].connected is True
    hub2.close_all()


@pytest.mark.unit
def test_s2a_bug052_power_guardian_heartbeat_reaches_hardware_lut() -> None:
    """BUG-052: low-battery heartbeat warning tier must fire on real DualSense _BAT_LUT levels."""
    discharging_pcts = sorted(
        {pct for _raw, pct, st in _BAT_LUT if st == "discharging"}, reverse=True
    )
    assert discharging_pcts == [100, 95, 85, 75, 65, 55, 45, 35, 25, 15, 5]

    pg = PowerGuardian(PowerGuardianConfig(low_battery_heartbeat_enabled=True))
    fired: list[tuple[int, int]] = []
    t = 1.0
    for pct in discharging_pcts:
        dec = pg.evaluate(
            InputState(battery_percent=pct, battery_status="discharging"),
            connection_mode="bluetooth",
            connected=True,
            now=t,
        )
        t += 1.0
        if dec.low_battery_heartbeat_tier is not None:
            fired.append((pct, dec.low_battery_heartbeat_tier))
    assert fired == [(15, 10), (5, 5)]

    # Bounce 5 -> 15 does not re-fire tier 10; climbing to 25 resets tier 10 latch
    d_bounce = pg.evaluate(
        InputState(battery_percent=15, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=20.0,
    )
    assert d_bounce.low_battery_heartbeat_tier is None
    d_climb = pg.evaluate(
        InputState(battery_percent=25, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=21.0,
    )
    assert d_climb.low_battery_heartbeat_tier is None
    d_retrigger = pg.evaluate(
        InputState(battery_percent=15, battery_status="discharging"),
        connection_mode="bluetooth",
        connected=True,
        now=22.0,
    )
    assert d_retrigger.low_battery_heartbeat_tier == 10


@pytest.mark.unit
def test_s2a_bug054_session_recorder_idle_stop_preserves_last_recording() -> None:
    """BUG-054: SessionRecorder.stop() when idle must not overwrite last_recording."""
    rec = SessionRecorder()
    rec.start("important", now=1.0)
    rec.capture(OutputCommand(motor_left=100), note="hit", now=1.1)
    first = rec.stop()
    assert len(first.frames) == 1
    assert rec.last_recording == first

    _second = rec.stop()
    assert rec.last_recording is not None
    assert rec.last_recording == first
    assert len(rec.last_recording.frames) == 1

    rec2 = SessionRecorder()
    rec2.load(first)
    _idle = rec2.stop()
    assert rec2.last_recording == first


@pytest.mark.unit
def test_s2a_concurrency017_multipad_io_lock_and_open_profile_gen() -> None:
    """CONCURRENCY-017: apply_slot_output uses _slot_io_locks & open tracks profile_gen."""
    p0, p1 = _make_pad_device(0), _make_pad_device(1)

    # Part A: apply_slot_output serializes with concurrent apply_slot_output & select_slot_profile
    in_send_a = threading.Event()
    release_send_a = threading.Event()

    def _on_send_a(_tx: _InMemoryPadTransport, cmd: OutputCommand) -> None:
        if cmd.player_leds == 0x01:
            in_send_a.set()
            assert release_send_a.wait(timeout=3.0)

    tx_a = _InMemoryPadTransport(p1, on_send=_on_send_a)
    hub_a = MultiControllerHub(transport_factory=lambda _: tx_a)
    hub_a.sync_discovered_devices([p0, p1], primary_device_path=p0.path)

    th_a = threading.Thread(
        target=hub_a.apply_slot_output, args=(1, OutputCommand(player_leds=0x01))
    )
    th_a.start()
    assert in_send_a.wait(timeout=2.0)

    th_b = threading.Thread(
        target=hub_a.apply_slot_output, args=(1, OutputCommand(player_leds=0x1F))
    )
    th_b.start()
    _wait_until_monotonic(time.monotonic() + 0.04)
    release_send_a.set()
    th_a.join(timeout=3.0)
    th_b.join(timeout=3.0)

    assert tx_a.max_overlap == 1
    wire_leds = [c.player_leds for c in tx_a.sent_commands if c.player_leds is not None]
    assert hub_a.get_status()["slots"][1]["player_led_mask"] == wire_leds[-1]
    hub_a.close_all()

    # Part B: Same-ID profile edit re-selected during _apply_and_commit_open must not be dropped
    rgb_table: dict[str, tuple[int, int, int]] = {"fps": (10, 20, 30)}
    reselected = {"done": False}

    def _on_send_b(_tx: _InMemoryPadTransport, _cmd: OutputCommand) -> None:
        if not reselected["done"]:
            reselected["done"] = True
            rgb_table["fps"] = (200, 100, 50)
            hub_b.select_slot_profile(1, "fps")

    tx_b = _InMemoryPadTransport(p1, on_send=_on_send_b)
    hub_b = MultiControllerHub(
        transport_factory=lambda _: tx_b,
        profile_lookup=lambda pid: OutputCommand(lightbar_rgb=rgb_table[pid]),
    )
    hub_b.select_slot_profile(1, "fps")
    snaps_b = hub_b.sync_discovered_devices([p0, p1], primary_device_path=p0.path)
    assert snaps_b[1].connected is True
    assert [c.lightbar_rgb for c in tx_b.sent_commands] == [(10, 20, 30), (200, 100, 50)]
    hub_b.close_all()

    # Part C: Explicit select_slot_profile(1, 'default') during open with auto_leds=False
    # must still transmit the profile command.
    open_entered = threading.Event()
    open_release = threading.Event()

    def _on_open_c(_tx: _InMemoryPadTransport) -> None:
        open_entered.set()
        assert open_release.wait(timeout=3.0)

    tx_c = _InMemoryPadTransport(p1, on_open=_on_open_c)
    hub_c = MultiControllerHub(
        transport_factory=lambda _: tx_c,
        auto_assign_player_leds=False,
    )
    th_c = threading.Thread(
        target=hub_c.sync_discovered_devices,
        args=([p0, p1],),
        kwargs={"primary_device_path": p0.path},
    )
    th_c.start()
    assert open_entered.wait(timeout=2.0)
    hub_c.select_slot_profile(1, "default")
    open_release.set()
    th_c.join(timeout=3.0)
    assert len(tx_c.sent_commands) == 1
    hub_c.close_all()

    # Part D: 4 rapid profile switches during open must all drain so hardware matches p4
    rapid_rgb = {
        "p1": (1, 2, 1),
        "p2": (1, 2, 2),
        "p3": (1, 2, 3),
        "p4": (1, 2, 4),
    }
    next_pids = ["p2", "p3", "p4"]

    def _on_send_d(_tx: _InMemoryPadTransport, _cmd: OutputCommand) -> None:
        if next_pids:
            hub_d.select_slot_profile(1, next_pids.pop(0))

    tx_d = _InMemoryPadTransport(p1, on_send=_on_send_d)
    hub_d = MultiControllerHub(
        transport_factory=lambda _: tx_d,
        profile_lookup=lambda pid: OutputCommand(lightbar_rgb=rapid_rgb[pid]),
    )
    hub_d.select_slot_profile(1, "p1")
    snaps_d = hub_d.sync_discovered_devices([p0, p1], primary_device_path=p0.path)
    assert snaps_d[1].connected is True
    assert snaps_d[1].profile_id == "p4"
    assert [c.lightbar_rgb for c in tx_d.sent_commands] == [
        (1, 2, 1),
        (1, 2, 2),
        (1, 2, 3),
        (1, 2, 4),
    ]
    hub_d.close_all()


@pytest.mark.unit
def test_s2a_concurrency035_hardware_deck_sync_vs_mutation_race() -> None:
    """CONCURRENCY-035: read-only sync_audio_state must not discard concurrent mute mutation."""
    entered = threading.Event()
    release = threading.Event()
    audio = _ControlledAudioEndpoint(entered_toggle=entered, release_toggle=release)
    deck = HardwareControlDeck(
        audio,
        HardwareDeckConfig(enabled=True, sync_mute_led=True),
        audio_poll_interval_s=60.0,
    )
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=1.0)

    holder: list[Any] = []
    th = threading.Thread(
        target=lambda: holder.append(
            deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=1.1)
        )
    )
    th.start()
    assert entered.wait(timeout=2.0)

    # Read-only sync runs while process_input is paused BEFORE mutating audio endpoint
    pre_sync = deck.sync_audio_state(now=1.15)
    assert pre_sync is not None and pre_sync.mic_muted is False

    release.set()
    th.join(timeout=3.0)
    assert len(holder) == 1
    res = holder[0]
    assert audio.get_status().mic_muted is True
    assert res.actions_fired == ("toggle_mic_mute",)
    assert res.mic_muted is True
    assert res.desired_mute_led == MuteLedMode.ON
    status = deck.get_status()
    assert status["mic_muted"] is True
    assert status["desired_mute_led"] == int(MuteLedMode.ON)

    # Part 2: Overlapping mutating process_input calls finishing out of plan order
    ent2 = threading.Event()
    rel2 = threading.Event()
    audio2 = _ControlledAudioEndpoint(entered_toggle=ent2, release_toggle=rel2)
    deck2 = HardwareControlDeck(
        audio2,
        HardwareDeckConfig(enabled=True, sync_mute_led=True, mute_long_press_ms=600),
        audio_poll_interval_s=60.0,
    )
    deck2.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=1.0)
    holder2: list[Any] = []
    th1 = threading.Thread(
        target=lambda: holder2.append(
            deck2.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=1.1)
        )
    )
    th1.start()
    assert ent2.wait(timeout=2.0)

    # Second concurrent mutating call (long-press master mute) completes BEFORE th1 finishes
    deck2.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=2.0)
    res_master = deck2.process_input(
        InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=2.8
    )
    assert res_master.actions_fired == ("toggle_master_mute",)
    assert deck2.get_status()["master_muted"] is True

    rel2.set()
    th1.join(timeout=3.0)
    assert len(holder2) == 1
    st2 = deck2.get_status()
    assert st2["master_muted"] is True
    assert st2["mic_muted"] is True
    assert st2["desired_mute_led"] == int(MuteLedMode.ON)


@pytest.mark.unit
def test_s2a_concurrency037_replayer_cross_loop_after_closed_loop() -> None:
    """CONCURRENCY-037: RecordingReplayer recovers across event loops after prior loop closes."""
    replayer = RecordingReplayer()
    long_rec = TriggerRecording(
        name="long_abandoned",
        frames=(
            RecordingFrame(offset_ms=0, motor_left=100),
            RecordingFrame(offset_ms=500, motor_left=0),
        ),
    )
    short_rec = TriggerRecording(
        name="short_fresh",
        frames=(RecordingFrame(offset_ms=0, motor_left=50),),
    )

    # Start replay on loop1, wait until replay holds _lock, then close loop1 abruptly
    loop1 = asyncio.new_event_loop()
    try:
        entered_replay = asyncio.Event()

        async def _abandoned_flush(_label: str) -> bytes:
            entered_replay.set()
            return b""

        async def _noop_async(_label: str) -> bytes:
            return b""

        async def _spawn_and_enter() -> asyncio.Task[int]:
            task = asyncio.create_task(
                replayer.replay(
                    long_rec,
                    speed=1.0,
                    is_yielding=lambda: False,
                    set_manual_layer=lambda _cmd, _lbl: None,
                    clear_manual_if_label=lambda _lbl: True,
                    are_motors_active=lambda: False,
                    flush_async=_abandoned_flush,
                    flush_async_safe=_noop_async,
                    flush_sync_safe=lambda _lbl: b"",
                )
            )
            await entered_replay.wait()
            return task

        _abandoned_task = loop1.run_until_complete(_spawn_and_enter())
    finally:
        loop1.close()

    # On fresh loop2, cancel_all() and replay() must recover and never deadlock
    loop2 = asyncio.new_event_loop()
    try:
        async def _noop_async2(_label: str) -> bytes:
            return b""

        async def _recover_and_replay() -> int:
            await replayer.cancel_all()
            assert not replayer._lock.locked()
            return await asyncio.wait_for(
                replayer.replay(
                    short_rec,
                    speed=1.0,
                    is_yielding=lambda: False,
                    set_manual_layer=lambda _cmd, _lbl: None,
                    clear_manual_if_label=lambda _lbl: True,
                    are_motors_active=lambda: False,
                    flush_async=_noop_async2,
                    flush_async_safe=_noop_async2,
                    flush_sync_safe=lambda _lbl: b"",
                ),
                timeout=1.0,
            )

        played = loop2.run_until_complete(_recover_and_replay())
        assert played == 1
    finally:
        loop2.close()


@pytest.mark.unit
def test_s2a_sec025_game_detector_blocks_zwsp_bom_and_bidi_marks() -> None:
    """SEC-025: game_detector rejects U+061C, U+200B, U+200E, U+200F, U+FEFF & bidi/controls."""
    forbidden = (
        "\u061c",
        "\u200b",
        "\u200e",
        "\u200f",
        "\ufeff",
        "\x00",
        "\x7f",
        "\x85",
        "\u202e",
        "\u2066",
    )
    for ch in forbidden:
        assert game_detector._has_disallowed_control_char(f"abc{ch}def") is True
        assert scan_policy._has_control_chars(f"abc{ch}def") is True
        with pytest.raises(ValidationError):
            GameCatalogEntry(id="g1", title=ch, exe_names=("game.exe",))
        with pytest.raises(ValidationError):
            GameCatalogEntry(
                id="g1", title="Clean Title", notes=f"bad{ch}", exe_names=("game.exe",)
            )
        with pytest.raises(ValueError):
            catalog_sync._parse_buyers_guide(
                {
                    "revisions": [{"id": "bdm-030", "note": f"ok{ch}bad"}],
                    "connection_plans": [{"id": "usb"}],
                }
            )
    assert (
        launcher_scanners._parse_xbox_game_config_exes(
            '<Game><Executable Name="game&#x200b;.exe"/></Game>'
        )
        == []
    )


@pytest.mark.unit
def test_s2a_hw004_a2t_release_hold_promotes_displaced_trigger() -> None:
    """HW-004: A2TReleaseHoldGate preserves pulled L2 trigger when next pulse omits left_trigger."""
    off = TriggerEffect(mode="off")

    # Scenario 1: live enable require_ads_l2=True while L2=120 before Pulse 1 TTL expires
    eng1 = AudioToTriggerEngine(
        AudioTriggerConfig(
            enabled=True,
            target="both",
            effect_style="recoil_kick",
            threshold=0.3,
            transient_delta=0.05,
            cooldown_ms=50,
            pulse_ms=500,
            release_safe_gate=True,
            require_ads_l2=False,
        )
    )
    gate1 = A2TReleaseHoldGate()
    arb1 = CommandArbiter()
    arb1.set_layer("DEFAULT", OutputCommand(left_trigger=off, right_trigger=off))

    cmd1, ttl1, _ = eng1.evaluate_sample(0.2, 0.9, now=1.0, l2=0, r2=0)
    assert cmd1 is not None and cmd1.left_trigger is not None and cmd1.right_trigger is not None
    gate1.record_fire(cmd1, release_safe_gate=True)
    arb1.set_layer("AUDIO_TRIGGER", cmd1, ttl_seconds=ttl1, now=1.0)
    res1 = arb1.resolve(now=1.0)
    gate1.sync_gate(res1.active_layers, l2=0, r2=0, yield_active=False)

    eng1.update_config({"require_ads_l2": True}, now=1.1)
    cmd2, ttl2, _ = eng1.evaluate_sample(0.2, 0.95, now=1.2, l2=120, r2=0)
    assert cmd2 is not None and cmd2.left_trigger is None and cmd2.right_trigger is not None
    gate1.record_fire(cmd2, release_safe_gate=True)
    arb1.set_layer("AUDIO_TRIGGER", cmd2, ttl_seconds=ttl2, now=1.2)
    res2 = arb1.resolve(now=1.2)
    gate1.sync_gate(res2.active_layers, l2=120, r2=0, yield_active=False)

    assert gate1.has_hold() is True
    eff_pulled = gate1.apply_hold(
        res2.command, active_source=res2.active_source, yield_active=False
    )
    assert eff_pulled.left_trigger is not None and eff_pulled.left_trigger.mode == "weapon"
    assert eff_pulled.right_trigger is not None and eff_pulled.right_trigger.mode == "weapon"

    assert gate1.should_flush_release(0, 0) is True
    assert gate1.sync_gate(res2.active_layers, l2=0, r2=0, yield_active=False) is True
    assert gate1.has_hold() is False
    eff_released = gate1.apply_hold(
        res2.command, active_source=res2.active_source, yield_active=False
    )
    assert eff_released.left_trigger is not None and eff_released.left_trigger.mode == "off"

    # Scenario 2: live switch target 'l2' -> 'r2' while L2=120 before Pulse 1 TTL expires
    eng2 = AudioToTriggerEngine(
        AudioTriggerConfig(
            enabled=True,
            target="l2",
            effect_style="recoil_kick",
            threshold=0.3,
            transient_delta=0.05,
            cooldown_ms=50,
            pulse_ms=500,
            release_safe_gate=True,
        )
    )
    gate2 = A2TReleaseHoldGate()
    arb2 = CommandArbiter()
    arb2.set_layer("DEFAULT", OutputCommand(left_trigger=off, right_trigger=off))

    c_l2, t_l2, _ = eng2.evaluate_sample(0.2, 0.9, now=1.0, l2=0, r2=0)
    assert c_l2 is not None and c_l2.left_trigger is not None
    gate2.record_fire(c_l2, release_safe_gate=True)
    arb2.set_layer("AUDIO_TRIGGER", c_l2, ttl_seconds=t_l2, now=1.0)
    eng2.update_config({"target": "r2"}, now=1.1)
    c_r2, t_r2, _ = eng2.evaluate_sample(0.2, 0.95, now=1.2, l2=120, r2=0)
    assert c_r2 is not None and c_r2.left_trigger is None and c_r2.right_trigger is not None
    gate2.record_fire(c_r2, release_safe_gate=True)
    arb2.set_layer("AUDIO_TRIGGER", c_r2, ttl_seconds=t_r2, now=1.2)
    r_sw = arb2.resolve(now=1.2)
    gate2.sync_gate(r_sw.active_layers, l2=120, r2=0, yield_active=False)
    assert gate2.has_hold() is True
    eff_sw = gate2.apply_hold(r_sw.command, active_source=r_sw.active_source, yield_active=False)
    assert eff_sw.left_trigger is not None and eff_sw.left_trigger.mode == "weapon"


@pytest.mark.unit
def test_s2a_hw007_replayer_cleanup_sync_fallback_on_base_exception() -> None:
    """HW-007: RecordingReplayer cleanup runs sync motor-stop fallback on BaseException."""
    replayer = RecordingReplayer()
    rec = TriggerRecording(
        name="motor_cleanup",
        frames=(RecordingFrame(offset_ms=0, motor_left=200),),
    )
    sync_calls: list[str] = []

    async def _flush_ok(_label: str) -> bytes:
        return b""

    async def _flush_boom(_label: str) -> bytes:
        raise _SyntheticInterrupt("keyboard-interrupt-sim")

    def _sync_stop(label: str) -> bytes:
        sync_calls.append(label)
        return b""

    async def _run() -> None:
        await replayer.replay(
            rec,
            speed=1.0,
            is_yielding=lambda: False,
            set_manual_layer=lambda _cmd, _lbl: None,
            clear_manual_if_label=lambda _lbl: True,
            are_motors_active=lambda: True,
            flush_async=_flush_ok,
            flush_async_safe=_flush_boom,
            flush_sync_safe=_sync_stop,
        )

    with pytest.raises(_SyntheticInterrupt):
        asyncio.run(_run())
    assert len(sync_calls) == 1
    assert sync_calls[0].endswith(":stop")
