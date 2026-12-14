# ruff: noqa: S311
"""Wave 3 Hardcore Adversarial QA: Hypothesis Fuzz, Concurrency Chaos & Live Edge E2E (v0.6.0)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import hashlib
import io
import json
import os
import pathlib
import random
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import patch

import pytest
from aiohttp import web
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio._session_probe import ActiveAudioSession
from dualsense_bridge.core._runtime._auto_chains import AutoAutomationChains
from dualsense_bridge.core._runtime._easy_preset import (
    EASY_PRESET_ORDER,
    EasyPresetController,
    scale_trigger_effect,
)
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector
from dualsense_bridge.core.game_scanner import scan_custom_dirs, validate_safe_scan_dir
from dualsense_bridge.mods._http_safe import HttpResponseData
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader, match_nexus_mod_id_from_filename
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.protocol.constants import (
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    OFFICIAL_TRIGGER_OPCODES,
)
from dualsense_bridge.protocol.reports import (
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    UnsafeTriggerOpcodeError,
    validate_trigger_opcode,
)
from dualsense_bridge.telemetry.receivers import TelemetryManager
from dualsense_bridge.transport._win32_enum import (
    CM_NOTIFY_FILTER_BYTES,
    DeviceArrivalWatcher,
    DongleProbeStatus,
)
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _easy_models, routes_easy
from dualsense_bridge.web._easy_models import (
    AutostartRequest,
    DismissModHintRequest,
    EasyPresetRequest,
    LearnGameRequest,
    ScanDirAddRequest,
    ScanDirDeleteRequest,
    SmartModInstallRequest,
)
from dualsense_bridge.web.http_utils import sanitize_error_message
from dualsense_bridge.web.routes_easy import APP_UNKNOWN_TRACKER_KEY
from dualsense_bridge.web.routes_mods import APP_MOD_CATALOG_KEY
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

# =============================================================================
# 1. Hypothesis Property-Based Fuzzing (scale_trigger_effect, Nexus, Scan/Easy)
# =============================================================================


@st.composite
def _official_trigger_strategy(draw: st.DrawFn) -> TriggerEffect:
    kind = draw(
        st.sampled_from(
            ["off", "feedback_scalar", "feedback_zones", "weapon", "vib_scalar", "vib_zones"]
        )
    )
    if kind == "off":
        return TriggerEffect(mode="off")
    if kind == "feedback_scalar":
        return TriggerEffect(
            mode="feedback",
            position=draw(st.integers(0, 9)),
            strength=draw(st.integers(0, 8)),
        )
    if kind == "feedback_zones":
        zones = tuple(draw(st.lists(st.integers(0, 8), min_size=10, max_size=10)))
        return TriggerEffect(mode="feedback", zones=zones)
    if kind == "weapon":
        strength = draw(st.integers(0, 8))
        if strength == 0:
            return TriggerEffect(
                mode="weapon",
                position=draw(st.integers(0, 9)),
                end_position=draw(st.integers(0, 9)),
                strength=0,
            )
        pos = draw(st.integers(2, 7))
        end = draw(st.integers(pos + 1, 8))
        return TriggerEffect(mode="weapon", position=pos, end_position=end, strength=strength)
    if kind == "vib_scalar":
        return TriggerEffect(
            mode="vibration",
            position=draw(st.integers(0, 9)),
            strength=draw(st.integers(0, 8)),
            frequency=draw(st.integers(0, 255)),
        )
    zones = tuple(draw(st.lists(st.integers(0, 8), min_size=10, max_size=10)))
    return TriggerEffect(
        mode="vibration", zones=zones, frequency=draw(st.integers(0, 255))
    )


@st.composite
def _active_unofficial_trigger_strategy(draw: st.DrawFn) -> TriggerEffect:
    kind = draw(st.sampled_from(["bow", "galloping", "machine"]))
    if kind == "bow":
        pos = draw(st.integers(0, 7))
        end = draw(st.integers(pos + 1, 8))
        return TriggerEffect(
            mode="bow",
            position=pos,
            end_position=end,
            strength=draw(st.integers(1, 8)),
            snap_force=draw(st.integers(1, 8)),
        )
    if kind == "galloping":
        pos = draw(st.integers(0, 8))
        end = draw(st.integers(pos + 1, 9))
        f1 = draw(st.integers(0, 6))
        f2 = draw(st.integers(f1 + 1, 7))
        return TriggerEffect(
            mode="galloping",
            position=pos,
            end_position=end,
            first_foot=f1,
            second_foot=f2,
            frequency=draw(st.integers(1, 255)),
        )
    pos = draw(st.integers(0, 8))
    end = draw(st.integers(pos + 1, 9))
    amp_a = draw(st.integers(1, 7))
    amp_b = draw(st.integers(0, 7))
    return TriggerEffect(
        mode="machine",
        position=pos,
        end_position=end,
        amplitude_a=amp_a,
        amplitude_b=amp_b,
        frequency=draw(st.integers(1, 255)),
        period=draw(st.integers(0, 255)),
    )


_BAD_STRENGTHS: st.SearchStrategy[Any] = st.one_of(
    st.booleans(),
    st.integers(min_value=-500, max_value=-1),
    st.integers(min_value=101, max_value=500),
    st.floats(allow_nan=True, allow_infinity=True),
    st.sampled_from([float("nan"), float("inf"), float("-inf"), "50", None, [50], {"v": 50}]),
)


@pytest.mark.unit
@settings(deadline=None, max_examples=120, derandomize=True)
@given(
    official=_official_trigger_strategy(),
    unofficial=_active_unofficial_trigger_strategy(),
    pct=st.integers(min_value=0, max_value=100),
    bad_pct=_BAD_STRENGTHS,
    raw_op=st.one_of(
        st.integers(min_value=-256, max_value=512),
        st.sampled_from([0xFC, 0xFD, 0xFE, 0x01, 0x02, 0x06, 0x22, 0x23, 0x27]),
    ),
)
def test_v06_fuzz_scale_trigger_effect_firewall_and_wire_safety(
    official: TriggerEffect,
    unofficial: TriggerEffect,
    pct: int,
    bad_pct: Any,
    raw_op: int,
) -> None:
    """Property fuzz scale_trigger_effect: allow_unofficial=False ALWAYS holds & 0%->off."""
    # 1. Invalid strength_pct (bool, OOB, float/NaN/Inf, str, None) ALWAYS fails closed
    with pytest.raises(ValueError):
        scale_trigger_effect(official, bad_pct)

    # 2. Pre-warming allow_unofficial=True cache MUST NOT bypass scale_trigger_effect firewall!
    assert len(unofficial.encode(allow_unofficial=True)) == 11
    with pytest.raises(UnsafeTriggerOpcodeError):
        scale_trigger_effect(unofficial, pct)

    # 3. Official effect scaling: 0% -> off, 1..100% -> valid official HID bytes only
    scaled = scale_trigger_effect(official, pct)
    raw_block = scaled.encode(allow_unofficial=False)
    assert len(raw_block) == 11
    assert raw_block[0] in OFFICIAL_TRIGGER_OPCODES
    assert raw_block[0] not in DANGEROUS_TRIGGER_OPCODES
    assert raw_block[0] not in DEPRECATED_TRIGGER_OPCODES
    if pct == 0 or official.mode == "off":
        assert scaled == TriggerEffect(mode="off")
        assert raw_block[0] == 0x05
    elif official.mode in ("feedback", "vibration") and official.zones is not None:
        assert scaled.zones is not None and len(scaled.zones) == 10
        assert all(0 <= z <= orig for z, orig in zip(scaled.zones, official.zones, strict=True))
    else:
        assert 0 <= scaled.strength <= official.strength

    # 4. Both USB 0x02 (48B) & BT 0x31 (78B) reports carry only official safe trigger opcodes
    cmd = OutputCommand(
        left_trigger=scaled, right_trigger=scaled, allow_unofficial_triggers=False
    )
    usb = build_usb_output_report(cmd)
    bt = build_bt_output_report(cmd, seq=3)
    assert len(usb) == 48 and len(bt) == 78
    assert usb[11] in OFFICIAL_TRIGGER_OPCODES and usb[22] in OFFICIAL_TRIGGER_OPCODES
    assert bt[13] in OFFICIAL_TRIGGER_OPCODES and bt[24] in OFFICIAL_TRIGGER_OPCODES

    # 5. Direct opcode firewall under allow_unofficial=False hard-blocks 0xFC..0xFE & unofficial
    if raw_op in OFFICIAL_TRIGGER_OPCODES:
        validate_trigger_opcode(raw_op, allow_unofficial=False)
    else:
        with pytest.raises(UnsafeTriggerOpcodeError):
            validate_trigger_opcode(raw_op, allow_unofficial=False)


@pytest.mark.unit
def test_v06_scale_trigger_effect_bad_types_and_zoned_vibration_regression() -> None:
    """Explicitly guard non-TriggerEffect types and zoned vibration scaling."""
    for bad_eff in (None, "weapon", 0xFC, {"mode": "off"}, bytes(11)):
        with pytest.raises(TypeError):
            scale_trigger_effect(bad_eff, 50)  # type: ignore[arg-type]

    # Regression: official zoned vibration MUST scale zones, not leave them unscaled
    vz = TriggerEffect(mode="vibration", zones=(0, 2, 4, 6, 8, 8, 6, 4, 2, 0), frequency=28)
    half = scale_trigger_effect(vz, 50)
    assert half.mode == "vibration"
    assert half.zones == (0, 1, 2, 3, 4, 4, 3, 2, 1, 0)
    assert half.encode(allow_unofficial=False)[0] == 0x26

    # Regression: unofficial trigger at 0% MUST STILL raise UnsafeTriggerOpcodeError
    for eff in (
        TriggerEffect(mode="bow", position=1, end_position=7, strength=6, snap_force=5),
        TriggerEffect(mode="galloping", position=2, end_position=7, frequency=12),
        TriggerEffect(mode="machine", position=2, end_position=7, amplitude_a=4, frequency=20),
    ):
        with pytest.raises(UnsafeTriggerOpcodeError):
            scale_trigger_effect(eff, 0)


_BUNDLED_MOD_CATALOG = ModCatalog()
_BUNDLED_NEXUS_IDS = frozenset(m.id for m in _BUNDLED_MOD_CATALOG.list_entries(tier="nexusmods"))
_KNOWN_NEXUS_NUMS = ("660", "4156", "66165", "104")
_UNSAFE_UNICODE_CHARS = (
    "\x00", "\x07", "\x1f", "\x7f", "\x85", "\x9f",
    "\ud800", "\udfff", "\u2028", "\u2029", "\u202e", "\u202a", "\u2066", "\u200e", "\u061c",
)

_ADV_NEXUS_FILENAMES = st.one_of(
    st.text(max_size=120),
    st.builds(
        lambda pfx, ch, nid, tail: f"{pfx}{ch}-{nid}-{tail}.zip",
        pfx=st.text(alphabet="abcRDR2_ -Кириллица🔥", min_size=0, max_size=24),
        ch=st.sampled_from(_UNSAFE_UNICODE_CHARS),
        nid=st.sampled_from(_KNOWN_NEXUS_NUMS),
        tail=st.sampled_from(["1-0", "2-1-1700000000", "v1.2"]),
    ),
    st.builds(
        lambda a, b, c: f"SomeMod-{a}-{b}-{c}.zip",
        a=st.sampled_from(["999999", "660", "4156", "104", "12345"]),
        b=st.sampled_from(["660", "4156", "104", "1", "2"]),
        c=st.sampled_from(["1-0", "104", "660", "1700000000", "v2_1"]),
    ),
    st.builds(
        lambda ext: f"RDR2 PS Icons-660-1-2{ext}",
        ext=st.sampled_from([".exe", ".rar", ".7z", ".zip.exe", ".zip ", ""]),
    ),
    st.builds(
        lambda n: ("x-" * n) + "660-1-0.zip",
        n=st.integers(min_value=260, max_value=400),
    ),
)


@pytest.mark.unit
@settings(deadline=None, max_examples=150, derandomize=True)
@given(filename=_ADV_NEXUS_FILENAMES)
def test_v06_fuzz_nexus_filename_matcher_linear_zero_fp(filename: str) -> None:
    """Property fuzz match_nexus_mod_id_from_filename: linear O(N), zero crashes, zero FP."""
    t0 = time.perf_counter()
    res = match_nexus_mod_id_from_filename(filename, _BUNDLED_MOD_CATALOG)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.05, f"Slow Nexus match ({elapsed:.4f}s) on len={len(filename)}"

    if res is not None:
        assert res in _BUNDLED_NEXUS_IDS
        assert len(filename) <= 512
        assert not any(c in filename for c in _UNSAFE_UNICODE_CHARS)
        base = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
        assert base.lower().endswith(".zip")

    # Unsafe chars, huge strings (>512), non-.zip ALWAYS fail closed to None
    if len(filename) > 512 or any(c in filename for c in _UNSAFE_UNICODE_CHARS):
        assert res is None
    if not filename.replace("\\", "/").rsplit("/", 1)[-1].strip().lower().endswith(".zip"):
        assert res is None


@pytest.mark.unit
def test_v06_nexus_filename_matcher_redos_and_non_string_edges() -> None:
    """Verify 50k-char ReDoS torture strings and non-str inputs return None in < 50ms."""
    for bad_obj in (None, 660, b"Mod-660-1-0.zip", ["Mod-660-1-0.zip"]):
        assert match_nexus_mod_id_from_filename(bad_obj, _BUNDLED_MOD_CATALOG) is None  # type: ignore[arg-type]

    for bomb in (
        "a-" * 25_000 + "660-1-0.zip",
        "-" * 50_000 + ".zip",
        "Mod-" + "1-" * 20_000 + "660.zip",
    ):
        t0 = time.perf_counter()
        assert match_nexus_mod_id_from_filename(bomb, _BUNDLED_MOD_CATALOG) is None
        assert (time.perf_counter() - t0) < 0.05

    # Colliding catalog IDs in tail MUST return None (zero false positives)
    assert (
        match_nexus_mod_id_from_filename(
            "OtherMod-999999-1-660-1700000000.zip", _BUNDLED_MOD_CATALOG
        )
        is None
    )
    assert (
        match_nexus_mod_id_from_filename("DualSense-660-4156-1-0.zip", _BUNDLED_MOD_CATALOG) is None
    )
    assert (
        match_nexus_mod_id_from_filename("RDR2 PS Icons-660-1-2.zip", _BUNDLED_MOD_CATALOG)
        == "nexus_rdr2_ps_icons"
    )


_ADV_SCAN_PATHS: st.SearchStrategy[Any] = st.one_of(
    st.text(max_size=80),
    st.sampled_from(
        [
            "",
            "   ",
            "relative/games",
            "C:Games",
            r"C:\\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Program Files (x86)\Game",
            r"C:\ProgramData",
            r"C:\Users",
            r"C:\$Recycle.Bin",
            r"C:\System Volume Information",
            r"C:\Recovery",
            r"C:\Boot",
            r"\\evil.local\share\games",
            "//evil.local/share/games",
            r"\\?\UNC\evil.local\share",
            r"\??\C:\Games",
            r"C:\Games\..\Windows",
            r"C:\Games\foo:ads",
            r"C:\Games\CON",
            r"C:\Games\NUL",
            r"C:\Games\COM1",
            "C:\\Games\\LPT\u00b9",
            "C:\\Games\\bad<pipe>|dir",
            "C:\\Games\\rlo\u202egames",
            "C:\\Games\\surr\ud800dir",
            "C:\\Games\\nul\x00dir",
            "C:\\Users\\AliceSecret\\AppData\\Roaming\\Games",
            12345,
            True,
            None,
        ]
    ),
)

_PII_MARKER = r"C:\Users\AliceSecret\PrivateToken"
_FUZZ_VALUES: st.SearchStrategy[Any] = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-1000, max_value=70_000),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=40),
    st.sampled_from(
        [
            "auto", "fps", "race", "story", "eco", "native_usb", "ignore",
            "ValidGame.exe", "../evil.exe", "CON.exe", "rdr2", "oldkrab_rdr2_dualsense",
            "dir_" + "a" * 16, 3240, float("nan"), float("inf"),
            f"{_PII_MARKER} Bearer secret_tok_999 AA:BB:CC:DD:EE:FF",
            "bad\u202erlo.exe", "bad\x00nul", "bad\ud800surr",
            ["nested"], {"k": "v"},
        ]
    ),
)


def _assert_zero_pii_error(exc: BaseException) -> None:
    msg = sanitize_error_message(exc)
    assert isinstance(msg, str) and len(msg) <= 280
    for forbidden in (
        "AliceSecret",
        "PrivateToken",
        "secret_tok_999",
        "AA:BB:CC:DD:EE:FF",
        "\x00",
        "\u202e",
        "\ud800",
    ):
        assert forbidden not in msg, f"PII/control char leaked in sanitized error: {msg!r}"
    assert not re.search(r"(?i)[A-Z]:\\Users\\", msg), f"Windows user path leaked: {msg!r}"


@allow_mock("WAIVER-084")
@pytest.mark.unit
@settings(deadline=None, max_examples=120, derandomize=True)
@given(raw_path=_ADV_SCAN_PATHS)
def test_v06_fuzz_validate_safe_scan_dir_fail_closed_and_no_smb_egress(raw_path: Any) -> None:
    """Property fuzz validate_safe_scan_dir: fail-closed, zero SMB egress, Zero-PII."""
    orig_exists = pathlib.Path.exists
    orig_resolve = pathlib.Path.resolve

    def _guard_exists(self: pathlib.Path, **kw: Any) -> bool:
        assert "evil.local" not in str(self).lower(), f"SMB egress on exists({self})"
        return orig_exists(self, **kw)

    def _guard_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
        assert "evil.local" not in str(self).lower(), f"SMB egress on resolve({self})"
        return orig_resolve(self, strict=strict)

    with (
        patch.object(pathlib.Path, "exists", _guard_exists),
        patch.object(pathlib.Path, "resolve", _guard_resolve),
    ):
        try:
            resolved = validate_safe_scan_dir(raw_path)
        except ValueError as exc:
            _assert_zero_pii_error(exc)
            return
        # If any path happened to exist and pass, it MUST be a real local non-root directory
        assert resolved.is_absolute() and resolved.is_dir() and resolved != resolved.parent
        assert not str(resolved).replace("/", "\\").startswith("\\\\")


@pytest.mark.unit
@settings(deadline=None, max_examples=120, derandomize=True)
@given(
    preset_payload=st.dictionaries(
        st.sampled_from([
            "preset", "trigger_strength", "haptics_strength",
            "auto_profile_enabled", "auto_adapt", "chords_enabled", "extra_evil",
        ]),
        _FUZZ_VALUES,
        max_size=5,
    ),
    learn_payload=st.dictionaries(
        st.sampled_from(["exe_name", "mode", "choice", "title", "extra_evil"]),
        _FUZZ_VALUES,
        max_size=5,
    ),
    scan_payload=st.dictionaries(
        st.sampled_from(["path", "id", "extra_evil"]),
        _FUZZ_VALUES,
        max_size=3,
    ),
    smart_payload=st.dictionaries(
        st.sampled_from(["game_id", "mod_id", "update", "target_dir", "extra_evil"]),
        _FUZZ_VALUES,
        max_size=4,
    ),
    aux_payload=st.dictionaries(
        st.sampled_from(["game_id", "enabled", "port", "extra_evil"]),
        _FUZZ_VALUES,
        max_size=4,
    ),
)
def test_v06_fuzz_easy_pydantic_models_fail_closed_zero_pii(
    preset_payload: dict[str, Any],
    learn_payload: dict[str, Any],
    scan_payload: dict[str, Any],
    smart_payload: dict[str, Any],
    aux_payload: dict[str, Any],
) -> None:
    """Property fuzz all /api/easy/* Pydantic models: strict fail-closed & Zero-PII errors."""
    # 1. EasyPresetRequest
    try:
        ep = EasyPresetRequest.model_validate(preset_payload)
        assert "extra_evil" not in preset_payload
        if ep.preset is not None:
            assert ep.preset in EASY_PRESET_ORDER
        if ep.trigger_strength is not None:
            assert type(ep.trigger_strength) is int and 0 <= ep.trigger_strength <= 100
        if ep.haptics_strength is not None:
            assert type(ep.haptics_strength) is int and 0 <= ep.haptics_strength <= 100
    except ValidationError as exc:
        _assert_zero_pii_error(exc)

    # 2. LearnGameRequest
    try:
        lg = LearnGameRequest.model_validate(learn_payload)
        assert "extra_evil" not in learn_payload
        assert lg.exe_name.lower().endswith(".exe")
        assert "/" not in lg.exe_name and "\\" not in lg.exe_name and ".." not in lg.exe_name
        assert lg.resolved_mode in {"fps", "race", "story", "native_usb", "ignore"}
    except ValidationError as exc:
        _assert_zero_pii_error(exc)

    # 3. ScanDirAddRequest & ScanDirDeleteRequest
    for cls in (ScanDirAddRequest, ScanDirDeleteRequest):
        try:
            sd = cls.model_validate(scan_payload)
            assert "extra_evil" not in scan_payload
            if isinstance(sd, ScanDirAddRequest):
                assert ".." not in sd.path.replace("\\", "/").split("/")
                assert not sd.path.replace("\\", "/").startswith(("//", "/??/"))
            else:
                assert (sd.id is None) != (sd.path is None)
        except ValidationError as exc:
            _assert_zero_pii_error(exc)

    # 4. SmartModInstallRequest (SmartInstallRequest)
    try:
        sm = SmartModInstallRequest.model_validate(smart_payload)
        assert "target_dir" not in smart_payload and "extra_evil" not in smart_payload
        assert type(sm.update) is bool
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", sm.game_id)
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", sm.mod_id)
    except ValidationError as exc:
        _assert_zero_pii_error(exc)

    # 5. DismissModHintRequest & AutostartRequest
    try:
        dm = DismissModHintRequest.model_validate(aux_payload)
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", dm.game_id)
    except ValidationError as exc:
        _assert_zero_pii_error(exc)

    try:
        au = AutostartRequest.model_validate(aux_payload)
        assert type(au.enabled) is bool
        assert au.port != 3240
    except ValidationError as exc:
        _assert_zero_pii_error(exc)


# =============================================================================
# 2. Multi-Threaded / Async Concurrency & Chaos Tests
# =============================================================================


class _YieldAuditMockTransport(MockDualSenseTransport):
    """Mock transport auditing that ZERO HID writes occur while yield_active=True."""

    def __init__(self) -> None:
        super().__init__(wire_mode="usb")
        self.yield_checker: Any = lambda: False
        self.writes_while_yielding: int = 0
        self.unsafe_opcodes_seen: int = 0
        self.total_writes: int = 0

    def send_output(self, command: OutputCommand) -> bytes:
        if self.yield_checker():
            self.writes_while_yielding += 1
        raw = super().send_output(command)
        self.total_writes += 1
        if len(raw) == 48:
            flag0 = raw[1]
            bad_ops = DANGEROUS_TRIGGER_OPCODES | DEPRECATED_TRIGGER_OPCODES
            if (flag0 & 0x04) and raw[11] in bad_ops:
                self.unsafe_opcodes_seen += 1
            if (flag0 & 0x08) and raw[22] in bad_ops:
                self.unsafe_opcodes_seen += 1
        return raw


class _FakeConflictProbe:
    def inspect_audio_routing(self) -> Any:
        return None

    def find_steam_root(self) -> pathlib.Path | None:
        return None

    def list_running_process_names(self) -> frozenset[str]:
        return frozenset({"explorer.exe"})


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.integration
def test_v06_chaos_easy_preset_feel_test_yield_r2_auto_chains_and_device_watcher(
    tmp_path: pathlib.Path,
) -> None:
    """Multi-threaded/async chaos: EasyPreset, FeelTest, yield, R2>=16, P1-P4 & DeviceWatcher."""
    # --- Part A: Engine + EasyPresetController + AutoAutomationChains P1-P4 chaos ---
    tx = _YieldAuditMockTransport()
    tx.open()
    tm = TelemetryManager(forza_port=0, f1_port=0, beamng_port=0, codemasters_port=0)
    eng = DualSenseWorkbenchEngine(
        tx,
        profile_dir=tmp_path / "chaos_prof",
        telemetry_manager=tm,
        os_build=26100,
        explicit_mock=True,
    )
    tx.yield_checker = lambda: eng.is_yielding_hid
    easy = EasyPresetController(eng, feel_test_cooldown_s=0.005)
    chains = AutoAutomationChains(
        eng,
        prefs_path=tmp_path / "chaos_prefs.json",
        session_lister=lambda **_kw: (
            ActiveAudioSession(pid=4242, exe_name="rdr2.exe", peak=0.5, muted=False),
        ),
        conflict_probe=_FakeConflictProbe(),
        allow_mock=True,
    )
    mod_cat = ModCatalog()
    game_rdr2 = next(g for g in eng.game_catalog if g.game_id == "rdr2")
    game_fh5 = next(g for g in eng.game_catalog if g.game_id == "forza_horizon_5")
    dsu_port = _find_free_udp_port()

    # Deterministic R2 >= 16 mid-pull deferral & release flush oracle before chaos storm
    eng.set_mock_input(r2=48)
    st_mid = easy.apply_preset("fps", trigger_strength_pct=85)
    assert st_mid["r2_deferred"] is True
    assert easy.poll_pending_release() is False
    assert easy.run_feel_test()["reason"] == "r2_pressed"
    eng.set_mock_input(r2=0)
    assert easy.poll_pending_release() is True
    assert easy.get_status()["r2_deferred"] is False

    # Deterministic yield supremacy oracle before chaos storm
    eng._yield_active = True
    writes_snap = tx.total_writes
    easy.apply_preset("story", trigger_strength_pct=90)
    assert easy.run_feel_test()["reason"] == "yield_active"
    assert tx.total_writes == writes_snap and tx.writes_while_yielding == 0
    eng._yield_active = False

    stop_evt = threading.Event()
    errors: list[str] = []

    def _run_guarded(name: str, fn: Any) -> None:
        try:
            fn()
        except BaseException as exc:  # pragma: no cover - asserted empty below
            errors.append(f"{name}: {type(exc).__name__}: {exc}")

    def _w_presets() -> None:
        rng = random.Random(20261130)
        for i in range(140):
            if stop_evt.is_set():
                break
            easy.apply_preset(
                rng.choice(EASY_PRESET_ORDER),
                trigger_strength_pct=rng.choice((0, 25, 50, 80, 100)),
                haptics_strength_pct=rng.choice((0, 40, 75, 100)),
            )
            if i % 3 == 0:
                easy.cycle_preset(1 if i % 2 == 0 else -1)
            if i % 4 == 0:
                easy.adjust_haptics_strength(10 if i % 8 == 0 else -10)
            easy.poll_pending_release()

    @allow_mock("WAIVER-083")
    def _w_feel_test() -> None:
        for _ in range(120):
            if stop_evt.is_set():
                break
            res = easy.run_feel_test()
            assert res["reason"] in ("ok", "cooldown", "yield_active", "r2_pressed")
            time.sleep(0.002)

    @allow_mock("WAIVER-083")
    def _w_yield_r2() -> None:
        for i in range(160):
            if stop_evt.is_set():
                break
            eng._yield_active = (i % 2 == 0)
            eng.set_mock_input(r2=(0, 15, 16, 128, 255)[i % 5])
            time.sleep(0.001)
        eng._yield_active = False
        eng.set_mock_input(r2=0)

    def _w_p1_p2_p4() -> None:
        for i in range(80):
            if stop_evt.is_set():
                break
            now = 100.0 + i * 0.5
            yld = eng.is_yielding_hid
            chains.evaluate_p1_haptics(
                active_game=(game_rdr2 if i % 2 == 0 else None),
                yield_active=yld,
                connected=True,
                is_mock=True,
                idle_s=(20.0 if i % 3 == 0 else 0.0),
                auto_adapt=True,
                eco_active=(i % 7 == 0),
            )
            chains.evaluate_p2_audio_session(
                active_game=game_rdr2,
                fg_pid=4242,
                fg_exe="rdr2.exe",
                yield_active=yld,
                is_mock=True,
                now=now,
                auto_adapt=True,
            )
            chains.evaluate_debounced_conflicts(now=now, force=(i % 10 == 0))
            chains.evaluate_mod_suggestion(
                active_game=game_rdr2,
                mod_catalog=mod_cat,
                installed_mod_ids=frozenset(),
            )
            if i == 40:
                chains.dismiss_mod_suggestion("rdr2")

    async def _run_chaos() -> None:
        workers = [
            threading.Thread(target=_run_guarded, args=(nm, fn), daemon=True)
            for nm, fn in (
                ("presets", _w_presets),
                ("feel_test", _w_feel_test),
                ("yield_r2", _w_yield_r2),
                ("p1_p2_p4", _w_p1_p2_p4),
            )
        ]
        for th in workers:
            th.start()
        try:
            for step in range(18):
                mode = step % 3
                if mode == 0:
                    await chains.evaluate_p3_telemetry_and_dsu(
                        active_game=game_fh5,
                        fg_exe="ForzaHorizon5.exe",
                        auto_adapt=True,
                        dsu_port=dsu_port,
                    )
                elif mode == 1:
                    await chains.evaluate_p3_telemetry_and_dsu(
                        active_game=None,
                        fg_exe="cemu.exe",
                        auto_adapt=True,
                        dsu_port=dsu_port,
                    )
                else:
                    await chains.evaluate_p3_telemetry_and_dsu(
                        active_game=None,
                        fg_exe=None,
                        auto_adapt=True,
                        dsu_port=dsu_port,
                    )
                await asyncio.sleep(0.01)
        finally:
            stop_evt.set()
            for th in workers:
                th.join(timeout=10.0)
                assert not th.is_alive(), f"Deadlock detected in worker thread {th.name}"
            await chains.evaluate_p3_telemetry_and_dsu(
                active_game=None, fg_exe=None, auto_adapt=True, dsu_port=dsu_port
            )
            await eng.stop()

    asyncio.run(_run_chaos())
    assert errors == [], f"Chaos worker exceptions: {errors}"
    assert tx.writes_while_yielding == 0, (
        f"Yield supremacy violated: {tx.writes_while_yielding} HID writes while yield_active=True"
    )
    assert tx.unsafe_opcodes_seen == 0

    # --- Part B: DeviceArrivalWatcher start/stop + re-entrant callback race ---
    assert CM_NOTIFY_FILTER_BYTES == 416
    cfg_lock = threading.Lock()
    next_handle = [1000]
    live_handles: set[int] = set()
    double_unregisters = [0]
    unregisters_in_callback = [0]
    in_cb_tids: set[int] = set()
    latest_cb: list[tuple[Any, int]] = []

    class _ConcurrentFakeCfgMgr:
        @allow_mock("WAIVER-083")
        def CM_Register_Notification(  # noqa: N802
            self, p_filter: Any, p_ctx: int, p_cb: Any, p_out: Any
        ) -> int:
            sz = int(ctypes.cast(p_filter, ctypes.POINTER(ctypes.c_uint32)).contents.value)
            assert sz == CM_NOTIFY_FILTER_BYTES
            with cfg_lock:
                next_handle[0] += 1
                h = next_handle[0]
                live_handles.add(h)
                latest_cb[:] = [(p_cb, int(p_ctx or 0))]
            time.sleep(0.0005)
            ctypes.cast(p_out, ctypes.POINTER(ctypes.c_void_p)).contents.value = h
            return 0

        def CM_Unregister_Notification(self, handle: int) -> int:  # noqa: N802
            tid = threading.get_ident()
            with cfg_lock:
                if tid in in_cb_tids:
                    unregisters_in_callback[0] += 1
                if int(handle) in live_handles:
                    live_handles.remove(int(handle))
                else:
                    double_unregisters[0] += 1
            return 0

    fake_cfg = _ConcurrentFakeCfgMgr()
    watcher = DeviceArrivalWatcher(_platform="win32", _cfgmgr32_loader=lambda: fake_cfg)
    dw_errors: list[str] = []

    def _dw_worker(wid: int) -> None:
        try:
            for i in range(60):
                if (wid + i) % 3 == 0:
                    def _cb(_kind: str, _reenter: bool = (i % 2 == 0)) -> None:
                        if _reenter:
                            watcher.stop()
                    watcher.start(_cb)
                elif (wid + i) % 3 == 1:
                    watcher.stop()
                else:
                    with cfg_lock:
                        pair = latest_cb[0] if latest_cb else None
                    if pair is not None:
                        cb_fn, ctx_tag = pair
                        tid = threading.get_ident()
                        with cfg_lock:
                            in_cb_tids.add(tid)
                        try:
                            cb_fn(0, ctx_tag, 0, 0, 0)
                        finally:
                            with cfg_lock:
                                in_cb_tids.discard(tid)
        except BaseException as exc:  # pragma: no cover
            dw_errors.append(f"dw-{wid}: {type(exc).__name__}: {exc}")

    dw_threads = [threading.Thread(target=_dw_worker, args=(k,), daemon=True) for k in range(6)]
    for th in dw_threads:
        th.start()
    for th in dw_threads:
        th.join(timeout=10.0)
        assert not th.is_alive(), "Deadlock in DeviceArrivalWatcher start/stop race"
    watcher.stop()

    assert dw_errors == [], f"DeviceArrivalWatcher race errors: {dw_errors}"
    assert live_handles == set(), f"Stale CM handles leaked: {live_handles}"
    assert double_unregisters[0] == 0, f"Double unregisters: {double_unregisters[0]}"
    assert unregisters_in_callback[0] == 0, "Unregistered CM handle inside callback!"
    assert watcher._handles == [] and watcher._pinned_cbs == {}


def _make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, body in files.items():
            zf.writestr(rel, body)
    return buf.getvalue()


@pytest.mark.integration
def test_v06_chaos_concurrent_atomic_update_health_and_uninstall_no_resurrection(
    tmp_path: pathlib.Path,
) -> None:
    """Concurrent atomic_update_mod + verify_installed_health + uninstall_mod: 0 resurrection."""
    staging = tmp_path / "staging"
    backups = tmp_path / "backups"
    game_dir = tmp_path / "Games" / "ChaosModGame"
    game_dir.mkdir(parents=True)
    (game_dir / "orig.ini").write_bytes(b"PRE_MOD_ORIGINAL")

    zip_v1 = _make_zip({"orig.ini": b"V1_INI", "v1_only.txt": b"V1"})
    zip_v2 = _make_zip({"orig.ini": b"V2_INI", "v2_only.txt": b"V2"})
    sha_v2 = hashlib.sha256(zip_v2).hexdigest()

    rel_url = "https://api.github.com/repos/owner/chaos-mod/releases/latest"
    dl_url = "https://objects.githubusercontent.com/bucket/chaos_v2.zip"
    entry = ModCatalogEntry.model_validate(
        {
            "id": "chaos_mod",
            "name": "Chaos Mod",
            "tier": "github_release",
            "category": "Game Mod",
            "games": ["rdr2"],
            "repo": "owner/chaos-mod",
            "version": "v2.0.0",
            "license": "MIT",
            "stars": 10,
            "trust": "verified",
            "bridge_mode": "dsx_udp",
            "asset_type": "zip",
            "release_api_url": rel_url,
            "page_url": "https://github.com/owner/chaos-mod/releases",
        }
    )
    cat = ModCatalog([entry])
    inst = ModInstaller(staging_root=staging, backup_root=backups)

    class _GatedFetcher:
        def __init__(self, *, fail_http: bool = False) -> None:
            self.fail_http = fail_http
            self.entered = asyncio.Event()
            self.release = asyncio.Event()

        async def get(
            self, url: str, *, headers: dict[str, str], max_bytes: int
        ) -> HttpResponseData:
            del headers, max_bytes
            if url == rel_url:
                self.entered.set()
                await self.release.wait()
                if self.fail_http:
                    return HttpResponseData(500, {}, b"boom")
                payload = json.dumps(
                    {
                        "tag_name": "v2.0.0",
                        "assets": [
                            {
                                "name": "chaos_v2.zip",
                                "browser_download_url": dl_url,
                                "digest": f"sha256:{sha_v2}",
                            }
                        ],
                    }
                ).encode("utf-8")
                return HttpResponseData(200, {}, payload)
            return HttpResponseData(200, {}, zip_v2)

    async def _run_mid_download_race(fail_http: bool) -> None:
        inst.stage_local_zip("chaos_mod", "v1.zip", zip_v1)
        inst.install_staged_zip("chaos_mod", game_dir, version="v1.0.0", game_id="rdr2")
        fetcher = _GatedFetcher(fail_http=fail_http)
        dl = ModDownloader(cat, staging_root=staging, fetcher=fetcher)
        upd_task = asyncio.create_task(inst.atomic_update_mod("chaos_mod", dl, catalog=cat))
        await asyncio.wait_for(fetcher.entered.wait(), timeout=3.0)
        # Concurrent uninstall WHILE update download is in-flight!
        un_res = await asyncio.to_thread(inst.uninstall_mod, "chaos_mod")
        assert un_res["mod_id"] == "chaos_mod"
        # Concurrent health check during window MUST NOT crash or return corrupt manifest
        assert inst.verify_installed_health(catalog=cat) == []
        fetcher.release.set()
        with pytest.raises((FileNotFoundError, OSError)):
            await upd_task
        # ZERO resurrection of v1 or v2; original pre-mod file strictly restored!
        assert inst.list_installed() == []
        assert inst.verify_installed_health(catalog=cat) == []
        assert (game_dir / "orig.ini").read_bytes() == b"PRE_MOD_ORIGINAL"
        assert not (game_dir / "v1_only.txt").exists()
        assert not (game_dir / "v2_only.txt").exists()
        assert list(backups.glob(".update_tx_*")) == []

    # Race 1A (download succeeds with v2) & Race 1B (download fails with HTTP 500)
    asyncio.run(_run_mid_download_race(fail_http=False))
    asyncio.run(_run_mid_download_race(fail_http=True))

    # Race 2: Multi-round chaos storm with concurrent health-checker thread
    health_stop = threading.Event()
    health_errors: list[str] = []
    health_polls = [0]

    def _health_hammer() -> None:
        try:
            while not health_stop.is_set():
                statuses = inst.verify_installed_health(catalog=cat)
                for st_item in statuses:
                    assert st_item.mod_id == "chaos_mod"
                    assert st_item.healthy is True, f"Phantom/corrupt health: {st_item}"
                inst.list_installed()
                health_polls[0] += 1
        except BaseException as exc:  # pragma: no cover
            health_errors.append(f"{type(exc).__name__}: {exc}")

    class _FastChaosFetcher:
        def __init__(self, fail: bool) -> None:
            self.fail = fail

        async def get(
            self, url: str, *, headers: dict[str, str], max_bytes: int
        ) -> HttpResponseData:
            del headers, max_bytes
            await asyncio.sleep(0.004)
            if url == rel_url:
                if self.fail:
                    return HttpResponseData(500, {}, b"err")
                return HttpResponseData(
                    200,
                    {},
                    json.dumps(
                        {
                            "tag_name": "v2.0.0",
                            "assets": [
                                {
                                    "name": "chaos_v2.zip",
                                    "browser_download_url": dl_url,
                                    "digest": f"sha256:{sha_v2}",
                                }
                            ],
                        }
                    ).encode("utf-8"),
                )
            return HttpResponseData(200, {}, zip_v2)

    async def _run_storm() -> None:
        h_thread = threading.Thread(target=_health_hammer, daemon=True)
        h_thread.start()
        try:
            for r in range(10):
                inst.stage_local_zip("chaos_mod", "v1.zip", zip_v1)
                inst.install_staged_zip("chaos_mod", game_dir, version="v1.0.0", game_id="rdr2")
                dl = ModDownloader(
                    cat, staging_root=staging, fetcher=_FastChaosFetcher(fail=(r % 2 == 1))
                )

                async def _do_uninstall(delay: float) -> bool:
                    await asyncio.sleep(delay)
                    try:
                        await asyncio.to_thread(inst.uninstall_mod, "chaos_mod")
                        return True
                    except FileNotFoundError:
                        return False

                upd_t = asyncio.create_task(inst.atomic_update_mod("chaos_mod", dl, catalog=cat))
                un_t = asyncio.create_task(_do_uninstall(0.001 * (r % 5)))
                upd_res, un_ok = await asyncio.gather(upd_t, un_t, return_exceptions=True)

                # Inspect on-disk manifest consistency after every round
                mf_path = backups / "chaos_mod" / "install_manifest.json"
                if mf_path.is_file():
                    parsed = json.loads(mf_path.read_text(encoding="utf-8"))
                    assert parsed["mod_id"] == "chaos_mod"
                    assert inst.verify_installed_health("chaos_mod", catalog=cat)[0].healthy is True
                    # Clean up for next round
                    inst.uninstall_mod("chaos_mod")
                else:
                    assert (game_dir / "orig.ini").read_bytes() == b"PRE_MOD_ORIGINAL"
                    assert not (game_dir / "v1_only.txt").exists()
                    assert not (game_dir / "v2_only.txt").exists()
                assert un_ok in (True, False)
                assert upd_res is not None
                assert list(backups.glob(".update_tx_*")) == []
        finally:
            health_stop.set()
            h_thread.join(timeout=8.0)
            assert not h_thread.is_alive()

    asyncio.run(_run_storm())
    assert health_errors == [], f"Health hammer errors: {health_errors}"
    assert health_polls[0] > 0
    assert inst.list_installed() == []
    assert (game_dir / "orig.ini").read_bytes() == b"PRE_MOD_ORIGINAL"


# =============================================================================
# 3. Full End-to-End Novice-to-Pro Live Edge Playwright Journey (ZERO stubs!)
# =============================================================================


@dataclass
class _LiveJourneyServer:
    base_url: str
    port: int
    app: web.Application
    engine: DualSenseWorkbenchEngine
    mgr: CatalogManager
    prefs_path: pathlib.Path


class _FixedProbe:
    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


@allow_mock("WAIVER-084")
@contextlib.contextmanager
def _live_journey_server(
    tmp_path: pathlib.Path, *, fg_exe: str | None = None
) -> Iterator[_LiveJourneyServer]:
    ready = threading.Event()
    stop_evt: asyncio.Event | None = None
    loop_box: list[asyncio.AbstractEventLoop] = []
    srv_box: list[_LiveJourneyServer] = []
    err_box: list[BaseException] = []
    prefs_path = tmp_path / "easy_prefs.json"

    def _runner() -> None:
        nonlocal stop_evt
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_box.append(loop)
        stop_evt = asyncio.Event()

        async def _main() -> None:
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            det = GameDetector(probe=_FixedProbe(fg_exe))
            engine = DualSenseWorkbenchEngine(
                mock, profile_dir=tmp_path / "profiles", game_detector=det, explicit_mock=True
            )
            engine.get_auto_chains()._prefs_path = prefs_path
            cat = ModCatalog()
            dl = ModDownloader(cat, staging_root=tmp_path / "staging")
            inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
            mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
            app = create_web_app(
                engine, mod_catalog=cat, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr
            )
            await engine.start(poll_hz=25.0)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            sockets = getattr(site._server, "sockets", None)
            assert sockets
            port = int(sockets[0].getsockname()[1])
            srv_box.append(
                _LiveJourneyServer(
                    f"http://127.0.0.1:{port}", port, app, engine, mgr, prefs_path
                )
            )
            ready.set()
            assert stop_evt is not None
            await stop_evt.wait()
            await runner.cleanup()
            await engine.stop()

        try:
            loop.run_until_complete(_main())
        except BaseException as exc:  # pragma: no cover
            err_box.append(exc)
            ready.set()
        finally:
            loop.close()

    with (
        patch.object(routes_easy, "get_autostart_enabled", return_value=False),
        patch.object(routes_easy, "set_autostart_enabled", side_effect=lambda en, **_kw: bool(en)),
        patch.object(
            _easy_models,
            "probe_ds5_dongle_status",
            return_value=DongleProbeStatus(connection_kind="usb_or_dongle", dualsense_usb_count=1),
        ),
    ):
        th = threading.Thread(target=_runner, daemon=True)
        th.start()
        assert ready.wait(timeout=10.0), "Live journey server failed to start"
        if err_box:
            raise err_box[0]
        try:
            yield srv_box[0]
        finally:
            if loop_box and stop_evt is not None:
                loop_box[0].call_soon_threadsafe(stop_evt.set)
            th.join(timeout=8.0)


@allow_mock("WAIVER-083")
def _wait_until(pred: Any, *, timeout_s: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return bool(pred())


def _run_ctl_easy_preset(port: int, preset: str) -> dict[str, Any]:
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(REPO_ROOT / "run.py"),
            "ctl",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "easy",
            "preset",
            preset,
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(REPO_ROOT),
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"ctl easy preset {preset} failed: {proc.stderr}\n{proc.stdout}"
    parsed: dict[str, Any] = json.loads(proc.stdout)
    return parsed


@allow_mock("WAIVER-084", "WAIVER-085")
@pytest.mark.e2e
def test_v06_e2e_novice_to_pro_live_edge_journey(tmp_path: pathlib.Path) -> None:
    """Full Novice->Pro live Edge E2E (ZERO /api/easy/* stubs, ZERO console/page/CSP/HTTP errs)."""
    pw_sync = pytest.importorskip("playwright.sync_api")

    # Prepare a real standalone local game folder on disk for Custom Folder discovery
    standalone_vault = tmp_path / "StandaloneVault"
    rdr2_dir = standalone_vault / "RDR2"
    rdr2_dir.mkdir(parents=True)
    (rdr2_dir / "RDR2.exe").write_bytes(b"MZ")

    def _custom_only_scan(*, catalog: Any = None, user_scan_dirs: Any = None, **_kw: Any) -> Any:
        return scan_custom_dirs(user_scan_dirs or (), catalog=catalog)

    with (
        patch.object(_easy_models, "scan_installed_games", side_effect=_custom_only_scan),
        patch.object(routes_easy, "scan_installed_games", side_effect=_custom_only_scan),
        _live_journey_server(tmp_path, fg_exe="IndieDrift.exe") as srv,
        pw_sync.sync_playwright() as p,
    ):
        # Prime real Unknown Game candidate (> 5s elapsed) & real Proactive DualSense Mod Offer
        rdr2_meta = next(g for g in srv.mgr.games if g.game_id == "rdr2")
        srv.engine.get_auto_chains().evaluate_mod_suggestion(
            active_game=rdr2_meta,
            mod_catalog=srv.app[APP_MOD_CATALOG_KEY],
            installed_mod_ids=frozenset(),
        )
        srv.engine.tick(poll_game=True)
        tracker = srv.app[APP_UNKNOWN_TRACKER_KEY]
        tracker.observe("IndieDrift.exe", None, now=0.0)
        tracker._since = time.monotonic() - 12.0

        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()
            errors: list[str] = []
            page.on(
                "console",
                lambda m: (
                    errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None
                ),
            )
            page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
            page.on("requestfailed", lambda r: errors.append(f"reqfailed: {r.url}:{r.failure}"))
            page.on(
                "response",
                lambda r: errors.append(f"http{r.status}: {r.url}") if r.status >= 400 else None,
            )
            page.add_init_script(
                "window.__csp = [];"
                "document.addEventListener('securitypolicyviolation',"
                "(e) => window.__csp.push(e.violatedDirective + ':' + e.blockedURI));"
            )

            # 1. Fresh Start -> default Simple mode & Dark theme (zero stubs!)
            page.goto(srv.base_url, wait_until="networkidle")
            page.wait_for_timeout(300)
            assert page.get_attribute("html", "data-ui-mode") == "simple"
            assert page.get_attribute("html", "data-theme") == "dark"
            assert page.is_visible("#easy-root")
            assert not page.is_visible(".tabs")
            assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")

            # 2. Add & verify Standalone Custom Local Game Folder (Zero-PII leaf label only!)
            page.click("#easy-btn-scan-dirs")
            assert page.is_visible("#easy-scan-dirs-drawer")
            page.fill("#easy-scan-dir-input", str(standalone_vault))
            page.click("#easy-btn-scan-dir-add")
            page.wait_for_selector('#easy-games-list [data-game-id="rdr2"]', timeout=5000)
            scan_txt = page.text_content("#easy-scan-dirs-list") or ""
            assert "StandaloneVault" in scan_txt and str(tmp_path) not in scan_txt
            assert "Red Dead Redemption 2" in (page.text_content("#easy-games-list") or "")

            # 3. Proactive DualSense Mod Offer & Dismiss persistence across fresh page load
            # (Before learning IndieDrift.exe so active_gid stays None during rdr2 offer)
            assert page.is_visible("#easy-mod-offer-banner")
            assert "Доступен DualSense-мод" in (page.text_content("#easy-offer-title") or "")
            page.click("#easy-btn-offer-dismiss")
            page.wait_for_selector("#easy-mod-offer-banner", state="hidden", timeout=5000)
            assert "rdr2" in srv.engine.get_auto_chains().get_dismissed_mod_suggestions()
            assert srv.prefs_path.is_file()
            assert "rdr2" in json.loads(srv.prefs_path.read_text(encoding="utf-8")).get(
                "dismissed_mod_suggestions", []
            )
            fresh_page = ctx.new_page()
            fresh_page.on("pageerror", lambda e: errors.append(f"fresh.pageerror: {e}"))
            fresh_page.on(
                "response",
                lambda r: errors.append(f"fresh.http{r.status}: {r.url}")
                if r.status >= 400
                else None,
            )
            fresh_page.goto(srv.base_url, wait_until="networkidle")
            fresh_page.wait_for_timeout(200)
            assert not fresh_page.is_visible("#easy-mod-offer-banner")
            fresh_page.close()

            # 4. Unknown Game 1-click Learn -> persists & hot-reloads GameDetector
            page.wait_for_selector("#easy-unknown-game-banner", state="visible", timeout=5000)
            assert "indiedrift.exe" in (page.text_content("#easy-unknown-exe") or "").lower()
            page.click('#easy-unknown-game-banner button[data-learn-choice="race"]')
            page.wait_for_selector("#easy-unknown-game-banner", state="hidden", timeout=5000)
            assert any(
                "indiedrift.exe" in (e.lower() for e in g.exe_names)
                for g in srv.engine.game_catalog
            )

            # 5. Preset switch (fps + sliders + Feel Test)
            page.click("#easy-tile-fps")
            page.wait_for_function(
                "() => document.getElementById('easy-tile-fps')"
                "?.getAttribute('aria-pressed') === 'true'",
                timeout=5000,
            )
            page.fill("#easy-slider-triggers", "70")
            page.dispatch_event("#easy-slider-triggers", "input")
            page.fill("#easy-slider-haptics", "60")
            page.dispatch_event("#easy-slider-haptics", "input")
            assert _wait_until(
                lambda: (
                    (s := srv.engine.get_easy_controller().get_state()).preset == "fps"
                    and s.trigger_strength_pct == 70
                    and s.haptics_strength_pct == 60
                )
            )
            page.click("#easy-btn-feel-test")
            assert _wait_until(lambda: srv.engine.get_easy_controller()._last_feel_ts > 0.0)

            # 6. Dark <-> Light theme toggle & persistence
            page.click("#easy-theme-toggle")
            page.wait_for_timeout(100)
            assert page.get_attribute("html", "data-theme") == "light"
            assert page.evaluate("() => localStorage.getItem('dsb_theme')") == "light"
            page.click("#easy-theme-toggle")
            page.wait_for_timeout(100)
            assert page.get_attribute("html", "data-theme") == "dark"
            page.click("#easy-theme-toggle")
            page.wait_for_timeout(100)
            assert page.get_attribute("html", "data-theme") == "light"

            # 7. Couch Mode (P10/P11) strictly OFF by default
            assert "выкл" in (page.text_content("#easy-btn-couch") or "")
            assert not page.is_visible("#easy-couch-panel")
            c0: dict[str, Any] = page.evaluate("() => window.DSB_EASY.getState()")
            assert c0["chordsEnabled"] is False and c0["couchNavEnabled"] is False
            assert srv.engine.get_hardware_deck_status()["config"]["chords_enabled"] is False

            # 8. Open '🛋️ Управление с дивана' guide -> enable -> !document.hasFocus() blocks nav
            page.click("#easy-btn-couch")
            assert page.is_visible("#easy-couch-panel")
            assert "Mute + D-Pad" in (page.text_content("#easy-couch-panel") or "")
            page.check("#easy-chk-couch-chords")
            assert _wait_until(
                lambda: srv.engine.get_hardware_deck_status()["config"]["chords_enabled"] is True
            )
            assert "вкл" in (page.text_content("#easy-btn-couch") or "")

            page.check("#easy-chk-couch-nav")
            page.evaluate("() => { document.hasFocus = () => true; }")
            page.evaluate(
                "() => window.DSB_EASY.onSnapshot({"
                "connected: true, input: { dpad: 2, buttons_0: 0, buttons_1: 0, lx: 128, ly: 128 },"
                "output: {}, arbitration: {}})"
            )
            assert page.evaluate("() => document.querySelectorAll('.gp-focus').length") == 1
            page.evaluate("() => { document.hasFocus = () => false; }")
            page.wait_for_timeout(200)
            page.evaluate(
                "() => window.DSB_EASY.onSnapshot({"
                "connected: true,"
                "input: { dpad: 2, buttons_0: 0x20, buttons_1: 0, lx: 255, ly: 128 },"
                "output: {}, arbitration: {}})"
            )
            assert page.evaluate("() => document.querySelectorAll('.gp-focus').length") == 0

            # 9. Seamless Простой -> Pro preserving all 9 Pro tabs & live WS (ZERO page reload!)
            page.evaluate("() => { window.__journeySentinel = 'alive-v06'; }")
            page.click("#easy-mode-pro")
            page.wait_for_timeout(160)
            assert page.get_attribute("html", "data-ui-mode") == "pro"
            assert page.evaluate("() => window.__journeySentinel") == "alive-v06"
            assert not page.is_visible("#easy-root")
            assert page.is_visible(".tabs")
            for tab_id in (
                "overview", "triggers", "audio", "telemetry",
                "profiles", "mods", "dsx", "guide", "doctor",
            ):
                assert page.is_visible(f"#tab-btn-{tab_id}")
            page.click("#tab-btn-triggers")
            assert page.get_attribute("#tab-btn-triggers", "aria-selected") == "true"
            # Verify live WebSocket is delivering live snapshots into Pro UI
            page.wait_for_function(
                "() => Boolean(window.DSB_API && window.DSB_API.getLastSnapshot && "
                "window.DSB_API.getLastSnapshot())",
                timeout=5000,
            )

            # 10. Real `ctl easy preset story` CLI live sync (Pro WS + Simple UI sync!)
            ctl_res = _run_ctl_easy_preset(srv.port, "story")
            assert ctl_res["ok"] is True
            assert ctl_res["data"]["easy"]["preset"] == "story"
            assert srv.engine.get_easy_controller().get_state().preset == "story"
            page.wait_for_function(
                "() => (window.DSB_API?.getLastSnapshot?.()?.arbitration?.label || '') "
                "=== 'easy:story'",
                timeout=5000,
            )

            # Switch back Pro -> Простой (zero reload) -> live synced to 'story' ("Сюжет")!
            page.click("#easy-mode-simple")
            page.wait_for_function(
                "() => document.getElementById('easy-tile-story')"
                "?.getAttribute('aria-pressed') === 'true'",
                timeout=5000,
            )
            assert page.evaluate("() => window.__journeySentinel") == "alive-v06"
            assert "Сюжет" in (page.text_content("#easy-active-preset-badge") or "")

            # Verify live background poll sync in Simple mode (`ctl easy preset eco`)
            ctl_eco = _run_ctl_easy_preset(srv.port, "eco")
            assert ctl_eco["ok"] is True and ctl_eco["data"]["easy"]["preset"] == "eco"
            page.wait_for_function(
                "() => document.getElementById('easy-tile-eco')"
                "?.getAttribute('aria-pressed') === 'true'",
                timeout=6000,
            )
            assert "Эко" in (page.text_content("#easy-active-preset-badge") or "")

            # 11. Zero console / page / CSP / network errors!
            csp = page.evaluate("() => window.__csp || []")
            assert csp == [], f"CSP violations: {csp}"
            assert errors == [], f"Live Edge runtime/network errors: {errors}"
            ctx.close()
        finally:
            browser.close()



# =============================================================================
# 4. Supreme Court P1 Regressions: JS Nexus Matcher & ModInstaller Update Races
# =============================================================================


@pytest.mark.unit
def test_v06_regression_js_nexus_matcher_parity_and_explicit_dropdown_priority() -> None:
    """P1-1: easy_games_ui.js Nexus matcher mirrors Python tail parser & honors explicit select."""
    cat = ModCatalog()
    smart_mods = [
        {
            "id": m.id,
            "name": m.name,
            "tier": "tier2_nexus" if m.tier == "nexusmods" else "tier1_auto",
            "catalog_tier": m.tier,
            "page_url": m.page_url,
        }
        for m in cat.list_entries()
    ]
    cases = [
        ("RandomMod-10-1-0.zip", None),
        ("Patch-11-2-0.zip", None),
        ("SomeMod-66-1-0.zip", None),
        ("OtherMod-41-1-0.zip", None),
        ("Cyberpunk-2077-DualSense-4156-1-0-1700000000.zip", "nexus_cp2077_4156"),
        ("RDR2-PS-Icons-660-1-0.zip", "nexus_rdr2_ps_icons"),
        ("DualSense-660-4156-1-0.zip", None),
        ("Evil\u202eMod-660-1-0.zip", None),
        ("Bad\x00Mod-660-1-0.zip", None),
        ("NotAZip-660-1-0.rar", None),
        (("A" * 510) + "-660-1-0.zip", None),
    ]
    for fname, expected in cases:
        assert match_nexus_mod_id_from_filename(fname, cat) == expected

    js_path = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static" / "easy_games_ui.js"
    payload = json.dumps({"jsPath": str(js_path), "mods": smart_mods, "cases": cases})
    node_script = r"""
const fs = require("fs"), vm = require("vm");
const data = JSON.parse(fs.readFileSync(0, "utf8"));
const byId = new Map();
function mkNode(tag) {
  const ls = new Map(), attrs = new Map(), cls = new Set();
  const n = {
    tagName: String(tag).toUpperCase(), children: [], value: "", textContent: "",
    className: "", checked: false, disabled: false, hidden: false, files: [],
    classList: {
      add: (c) => cls.add(c), remove: (c) => cls.delete(c),
      toggle: (c, f) => {
        const on = f === undefined ? !cls.has(c) : Boolean(f);
        if (on) cls.add(c); else cls.delete(c);
        return on;
      },
      contains: (c) => cls.has(c),
    },
    setAttribute: (k, v) => { attrs.set(k, String(v)); if (k === "id") byId.set(String(v), n); },
    getAttribute: (k) => attrs.get(k) ?? null,
    append: (...ks) => {
      ks.forEach((c) => {
        n.children.push(c);
        if (n.tagName === "SELECT" && !n.value && c && c.value) n.value = c.value;
      });
    },
    replaceChildren: (...ks) => {
      n.children = [];
      if (n.tagName === "SELECT") n.value = "";
      n.append(...ks);
    },
    addEventListener: (ev, fn) => { const a = ls.get(ev) || []; a.push(fn); ls.set(ev, a); },
    _emit: (ev, e = {}) => (ls.get(ev) || []).forEach((fn) => fn(e)),
  };
  return n;
}
const uploads = [];
class FakeFormData {
  constructor() { this.fields = {}; }
  append(k, v) { this.fields[k] = typeof v === "string" ? v : (v && v.name) || ""; }
}
const ctx = {
  URL, FormData: FakeFormData, console, setTimeout, clearTimeout,
  navigator: {},
  document: { getElementById: (id) => byId.get(id) || null, createElement: mkNode },
  window: {},
};
ctx.window = ctx;
ctx.DSB = { setText: (n, t) => { if (n) n.textContent = String(t); } };
ctx.DSB_API = {
  showAlert: () => {},
  apiJson: async (url) => {
    if (url === "/api/easy/games/smart") {
      const cp = data.mods.filter((m) => m.id === "nexus_cp2077_4156");
      const r2 = data.mods.filter((m) => m.id === "nexus_rdr2_ps_icons");
      return {
        games: [
          { game_id: "cyberpunk2077", name: "Cyberpunk 2077", mods: cp },
          { game_id: "rdr2", name: "RDR2", mods: r2 },
        ],
      };
    }
    return { items: [], dirs: [] };
  },
  fetchWithCsrf: async (url, buildInit) => {
    const init = buildInit("tok");
    uploads.push({ url, fields: init.body.fields });
    return { ok: true, data: { sha256: "abcdef0123456789" } };
  },
};
vm.runInNewContext(fs.readFileSync(data.jsPath, "utf8"), ctx);
const api = ctx.window.DSB_EASY_GAMES;
const out = {
  parity: [], dup: {}, gh: null, loneSurrogate: null, uploads: [], autoRejectStatus: "",
};
const mId = (fn, list) => (api.matchNexusModByFilename(fn, list) || {}).id || null;
for (const [fname] of data.cases) {
  out.parity.push([fname, mId(fname, data.mods)]);
}
const dupMods = [
  {
    id: "dup_cp_777", name: "Cyberpunk Adaptive Triggers", catalog_tier: "nexusmods",
    page_url: "https://www.nexusmods.com/cyberpunk2077/mods/777",
  },
  {
    id: "dup_w3_777", name: "Witcher Adaptive Triggers", catalog_tier: "nexusmods",
    page_url: "https://www.nexusmods.com/witcher3/mods/777",
  },
];
out.dup.ambiguous = mId("DualSense-777-1-0.zip", dupMods);
out.dup.bySlug = mId("cyberpunk2077-DualSense-777-1-0.zip", dupMods);
out.dup.byName = mId("Witcher-777-1-0.zip", dupMods);
const ghOnly = [{
  id: "gh_fake_660", name: "GH Mod", tier: "tier1_auto", catalog_tier: "github_release",
  page_url: "https://www.nexusmods.com/reddeadredemption2/mods/660",
}];
out.gh = mId("RDR2-PS-Icons-660-1-0.zip", ghOnly);
out.loneSurrogate = mId("RDR2-\uD800-660-1-0.zip", data.mods);

(async () => {
  api.mount(mkNode("div"));
  await api.refresh();
  const sel = byId.get("easy-nexus-mod-select");
  const inp = byId.get("easy-nexus-file");
  const st = byId.get("easy-nexus-status");
  // 1) Explicit dropdown selection MUST override filename match
  sel.value = "nexus_cp2077_4156";
  inp.files = [{ name: "RDR2-PS-Icons-660-1-0.zip" }];
  inp._emit("change");
  await new Promise((r) => setTimeout(r, 25));
  // 2) Auto mode uses right-to-left matcher
  sel.value = "auto";
  inp.files = [{ name: "Cyberpunk-2077-DualSense-4156-1-0-1700000000.zip" }];
  inp._emit("change");
  await new Promise((r) => setTimeout(r, 25));
  // 3) Auto mode rejects prefix false positive without uploading
  sel.value = "auto";
  inp.files = [{ name: "RandomMod-10-1-0.zip" }];
  inp._emit("change");
  await new Promise((r) => setTimeout(r, 25));
  out.uploads = uploads;
  out.autoRejectStatus = st.textContent;
  process.stdout.write(JSON.stringify(out));
})();
"""
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable is required"
    proc = subprocess.run(  # noqa: S603
        [node_exe, "-e", node_script],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=True,
    )
    res = json.loads(proc.stdout)
    for (fname, expected), (js_name, js_hit) in zip(cases, res["parity"], strict=True):
        assert js_name == fname
        assert js_hit == expected, f"JS mismatch for {fname!r}: got {js_hit!r}, want {expected!r}"
    assert res["dup"] == {
        "ambiguous": None,
        "bySlug": "dup_cp_777",
        "byName": "dup_w3_777",
    }
    assert res["gh"] is None
    assert res["loneSurrogate"] is None
    assert len(res["uploads"]) == 2
    assert res["uploads"][0]["url"] == "/api/mods/upload-zip"
    assert res["uploads"][0]["fields"]["mod_id"] == "nexus_cp2077_4156"
    assert res["uploads"][1]["fields"]["mod_id"] == "nexus_cp2077_4156"
    assert "Не удалось определить мод" in res["autoRejectStatus"]


@allow_mock("WAIVER-084")
@pytest.mark.integration
def test_v06_regression_atomic_update_post_commit_cancel_no_resurrection_or_clobber(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-2 PoC A: post-commit CancelledError never resurrects v1 or clobbers v2."""
    zip_v1 = _make_zip({"orig.ini": b"V1_INI", "v1_only.txt": b"V1"})
    zip_v2 = _make_zip({"orig.ini": b"V2_INI", "v2_only.txt": b"V2"})
    sha_v2 = hashlib.sha256(zip_v2).hexdigest()
    mod_id = "poc_a_mod"
    rel_url = "https://api.github.com/repos/owner/poc-a/releases/latest"
    dl_url = "https://objects.githubusercontent.com/bucket/poc_a_v2.zip"
    entry = ModCatalogEntry.model_validate(
        {
            "id": mod_id,
            "name": "PoC A Mod",
            "tier": "github_release",
            "category": "Game Mod",
            "games": ["rdr2"],
            "repo": "owner/poc-a",
            "version": "v2.0.0",
            "license": "MIT",
            "stars": 10,
            "trust": "verified",
            "bridge_mode": "dsx_udp",
            "asset_type": "zip",
            "release_api_url": rel_url,
            "page_url": "https://github.com/owner/poc-a/releases",
        }
    )
    cat = ModCatalog([entry])

    class _OkV2Fetcher:
        async def get(
            self, url: str, *, headers: dict[str, str], max_bytes: int
        ) -> HttpResponseData:
            del headers, max_bytes
            if url == rel_url:
                body = json.dumps(
                    {
                        "tag_name": "v2.0.0",
                        "assets": [
                            {
                                "name": "poc_a_v2.zip",
                                "browser_download_url": dl_url,
                                "digest": f"sha256:{sha_v2}",
                            }
                        ],
                    }
                ).encode("utf-8")
                return HttpResponseData(200, {}, body)
            return HttpResponseData(200, {}, zip_v2)

    @allow_mock("WAIVER-084")
    async def _run_case(label: str, *, concurrent_uninstall: bool) -> None:
        case_dir = tmp_path / label
        staging, backups = case_dir / "staging", case_dir / "backups"
        game_dir = case_dir / "Games" / "PoCAGame"
        game_dir.mkdir(parents=True)
        (game_dir / "orig.ini").write_bytes(b"PRE_MOD_ORIGINAL")
        inst = ModInstaller(staging_root=staging, backup_root=backups)
        inst.stage_local_zip(mod_id, "v1.zip", zip_v1)
        inst.install_staged_zip(mod_id, game_dir, version="v1.0.0", game_id="rdr2")

        dl = ModDownloader(cat, staging_root=staging, fetcher=_OkV2Fetcher())
        loop = asyncio.get_running_loop()
        orig_install = inst.install_staged_zip
        task_ref: list[asyncio.Task[Any]] = []
        cancel_done = threading.Event()

        def _wrapped_install(*args: Any, **kwargs: Any) -> Any:
            rec = orig_install(*args, **kwargs)
            if concurrent_uninstall:
                inst.uninstall_mod(mod_id)

            def _do_cancel() -> None:
                task_ref[0].cancel()
                cancel_done.set()

            loop.call_soon_threadsafe(_do_cancel)
            assert cancel_done.wait(timeout=3.0)
            return rec

        monkeypatch.setattr(inst, "install_staged_zip", _wrapped_install)
        upd_task = asyncio.create_task(inst.atomic_update_mod(mod_id, dl, catalog=cat))
        task_ref.append(upd_task)
        try:
            with pytest.raises(asyncio.CancelledError):
                await upd_task
        finally:
            monkeypatch.undo()

        if concurrent_uninstall:
            assert inst.list_installed() == []
            assert (game_dir / "orig.ini").read_bytes() == b"PRE_MOD_ORIGINAL"
            assert not (game_dir / "v1_only.txt").exists()
            assert not (game_dir / "v2_only.txt").exists()
        else:
            installed = inst.list_installed()
            assert len(installed) == 1 and installed[0]["version"] == "v2.0.0"
            assert (game_dir / "orig.ini").read_bytes() == b"V2_INI"
            assert (game_dir / "v2_only.txt").read_bytes() == b"V2"
            assert not (game_dir / "v1_only.txt").exists()
            health = inst.verify_installed_health(catalog=cat)
            assert len(health) == 1 and health[0].healthy is True
        assert list(backups.glob(".update_tx_*")) == []
        assert inst._active_update_tokens == {}
        assert inst._aborted_update_tokens == set()
        assert inst._committed_update_tokens == set()

        # Stale/inactive _update_tx_token must also fail closed
        with pytest.raises(RuntimeError, match="no longer active"):
            inst.install_staged_zip(
                mod_id, game_dir, _update_tx_token="stale_tx_999"  # noqa: S106
            )

    asyncio.run(_run_case("with_uninstall", concurrent_uninstall=True))
    asyncio.run(_run_case("without_uninstall", concurrent_uninstall=False))


@pytest.mark.integration
def test_v06_regression_atomic_update_blocks_concurrent_install_staged_zip(
    tmp_path: pathlib.Path,
) -> None:
    """P1-2 PoC B: concurrent install_staged_zip during active update fails closed (0 orphans)."""
    staging, backups = tmp_path / "staging", tmp_path / "backups"
    game_dir = tmp_path / "Games" / "PoCBGame"
    game_dir.mkdir(parents=True)
    (game_dir / "orig.ini").write_bytes(b"PRE_MOD_ORIGINAL")

    zip_v1 = _make_zip({"orig.ini": b"V1_INI", "v1_only.txt": b"V1"})
    zip_side = _make_zip({"orig.ini": b"SIDE_INI", "side_only.txt": b"SIDE"})
    mod_id = "poc_b_mod"
    rel_url = "https://api.github.com/repos/owner/poc-b/releases/latest"
    entry = ModCatalogEntry.model_validate(
        {
            "id": mod_id,
            "name": "PoC B Mod",
            "tier": "github_release",
            "category": "Game Mod",
            "games": ["rdr2"],
            "repo": "owner/poc-b",
            "version": "v2.0.0",
            "license": "MIT",
            "stars": 10,
            "trust": "verified",
            "bridge_mode": "dsx_udp",
            "asset_type": "zip",
            "release_api_url": rel_url,
            "page_url": "https://github.com/owner/poc-b/releases",
        }
    )
    cat = ModCatalog([entry])
    inst = ModInstaller(staging_root=staging, backup_root=backups)
    inst.stage_local_zip(mod_id, "v1.zip", zip_v1)
    inst.install_staged_zip(mod_id, game_dir, version="v1.0.0", game_id="rdr2")

    class _GatedFailFetcher:
        def __init__(self) -> None:
            self.entered = asyncio.Event()
            self.release = asyncio.Event()

        async def get(
            self, url: str, *, headers: dict[str, str], max_bytes: int
        ) -> HttpResponseData:
            del url, headers, max_bytes
            self.entered.set()
            await self.release.wait()
            return HttpResponseData(500, {}, b"boom")

    async def _run() -> None:
        fetcher = _GatedFailFetcher()
        dl = ModDownloader(cat, staging_root=staging, fetcher=fetcher)
        upd_task = asyncio.create_task(inst.atomic_update_mod(mod_id, dl, catalog=cat))
        await asyncio.wait_for(fetcher.entered.wait(), timeout=3.0)

        # Concurrent stage_local_zip & install_staged_zip during update MUST fail closed!
        with pytest.raises(RuntimeError, match="update is currently in progress"):
            inst.stage_local_zip(mod_id, "side.zip", zip_side)
        with pytest.raises(RuntimeError, match="update is currently in progress"):
            inst.install_staged_zip(mod_id, game_dir, version="v9.9.9", game_id="rdr2")
        assert not (game_dir / "side_only.txt").exists()
        # CJ-32 download-first: working v1 mod stays installed & untouched until download succeeds!
        assert [m["mod_id"] for m in inst.list_installed()] == [mod_id]
        assert (game_dir / "orig.ini").read_bytes() == b"V1_INI"

        # Release failing download -> atomic rollback restores v1 cleanly with 0 orphans!
        fetcher.release.set()
        with pytest.raises(OSError, match="HTTP 500"):
            await upd_task

    asyncio.run(_run())
    assert (game_dir / "orig.ini").read_bytes() == b"V1_INI"
    assert (game_dir / "v1_only.txt").read_bytes() == b"V1"
    assert not (game_dir / "side_only.txt").exists()
    health = inst.verify_installed_health(catalog=cat)
    assert len(health) == 1 and health[0].healthy is True
    assert list(backups.glob(".update_tx_*")) == []
    assert inst._active_update_tokens == {}
    assert inst._aborted_update_tokens == set()
    assert inst._committed_update_tokens == set()

    # Post-rollback lifecycle stays unlocked: uninstall & fresh install succeed
    inst.uninstall_mod(mod_id)
    assert (game_dir / "orig.ini").read_bytes() == b"PRE_MOD_ORIGINAL"
    inst.stage_local_zip(mod_id, "v1.zip", zip_v1)
    rec = inst.install_staged_zip(mod_id, game_dir, version="v1.0.0", game_id="rdr2")
    assert rec.mod_id == mod_id
