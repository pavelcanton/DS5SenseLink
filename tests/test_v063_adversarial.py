"""Wave-3 Hardcore Adversarial QA: Version Bump, Hypothesis Fuzz, Chaos & Live Edge E2E (v0.6.3)."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import pathlib
import re
import threading
import zipfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from unittest.mock import patch

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__
from dualsense_bridge.audio import endpoint_volume as _ep_vol
from dualsense_bridge.audio._session_probe import ActiveAudioSession
from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime import _easy_preset as _ep
from dualsense_bridge.core._runtime import _process_follow as _pf
from dualsense_bridge.core._runtime import _trigger_rules as _tr
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import ForegroundProcess, GameMetadata
from dualsense_bridge.core.game_scanner import scan_custom_dirs
from dualsense_bridge.core.profiles import (
    CommandArbiter,
    HapticsDspOverrideModel,
    ProfileConfigModel,
)
from dualsense_bridge.mods._installer_paths import validate_safe_game_dir
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry, sanitize_mod_id
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.paths import ENV_DATA_DIR, user_data_dir
from dualsense_bridge.protocol.constants import OFFICIAL_TRIGGER_OPCODES
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _easy_models, routes_easy, routes_mods
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"
UF2_V080_FILENAME = "ds5-bridge-v0.8.0.uf2"
UF2_V080_SHA256 = "f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441"
HEALTH_BENCH_IDS: tuple[str, ...] = (
    "btn-health-off",
    "btn-health-l2",
    "btn-health-r2",
    "btn-health-both",
    "btn-health-rl",
    "btn-health-rr",
)


def _make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, body in files.items():
            zf.writestr(rel, body)
    return buf.getvalue()


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    c = hex_color.strip().lstrip("#")
    return (int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16))


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    def _lum(rgb: tuple[int, int, int]) -> float:
        def _lin(ch: int) -> float:
            s = ch / 255.0
            return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4

        return 0.2126 * _lin(rgb[0]) + 0.7152 * _lin(rgb[1]) + 0.0722 * _lin(rgb[2])

    l1, l2 = _lum(fg), _lum(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.unit
def test_v063_version_bump_and_static_architecture_invariants() -> None:
    """Verify v0.6.4 version bump across files plus strict LOC/AST/layout caps."""
    assert __version__ == "0.8.1"
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.8.1"' in pyproject
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    html_lines = html.splitlines()
    assert len(html_lines) < 795
    assert "v0.8.1" in html
    bug_tpl = (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.md").read_text(
        encoding="utf-8"
    )
    assert "v0.8.1" in bug_tpl and "v0.5.0" not in bug_tpl
    core_py = list((REPO_ROOT / "src" / "dualsense_bridge" / "core").glob("*.py"))
    assert len(core_py) == 19
    static_entries = list(STATIC_DIR.iterdir())
    assert len(static_entries) == 24 and all(p.is_file() for p in static_entries)
    for py_path in (REPO_ROOT / "src" / "dualsense_bridge").rglob("*.py"):
        src = py_path.read_text(encoding="utf-8")
        assert not re.search(r"^\s*assert\b", src, flags=re.MULTILINE), py_path.name
    for web_py in (REPO_ROOT / "src" / "dualsense_bridge" / "web").glob("*.py"):
        assert "type: ignore" not in web_py.read_text(encoding="utf-8"), web_py.name


# =============================================================================
# 1. Hypothesis Property-Based Fuzzing: Extreme Numbers, Catalog IDs & Paths
# =============================================================================

_OVERFLOW_NONFINITE: st.SearchStrategy[Any] = st.one_of(
    st.integers(min_value=10**309, max_value=10**400),
    st.integers(min_value=-(10**400), max_value=-(10**309)),
    st.sampled_from([float("nan"), float("inf"), float("-inf"), True, False]),
)

_EXTREME_OOB_NUMS: st.SearchStrategy[Any] = st.one_of(
    st.integers(min_value=10**308, max_value=10**400),
    st.integers(min_value=-(10**400), max_value=-1),
    st.floats(min_value=1000.0, allow_nan=False, allow_infinity=True),
    st.floats(max_value=-1e-6, allow_nan=False, allow_infinity=True),
    st.sampled_from([float("nan"), float("inf"), float("-inf"), 1e308, -1e308, True, False]),
)


@pytest.mark.unit
@settings(deadline=None, max_examples=120, derandomize=True)
@given(bad_oob=_EXTREME_OOB_NUMS, bad_ts=_OVERFLOW_NONFINITE)
def test_v063_fuzz_extreme_numbers_profiles_triggers_easy_and_process_follow(
    bad_oob: Any, bad_ts: Any
) -> None:
    """Fuzz huge ints (10**308..10**400), NaN/Inf & extreme floats: NEVER OverflowError."""
    # 1. ProfileConfigModel + HapticsDspOverrideModel
    for dsp_field in (
        "crossover_hz",
        "haptics_gain",
        "speaker_passthrough_gain",
        "rumble_vcm_gain",
        "center_duck_strength",
        "transient_boost",
    ):
        with pytest.raises((ValidationError, ValueError)):
            ProfileConfigModel.model_validate(
                {"id": "fuzz_prof", "name": "Fuzz", "haptics_dsp": {dsp_field: bad_oob}}
            )
        with pytest.raises((ValidationError, ValueError)):
            HapticsDspOverrideModel.model_validate({dsp_field: bad_oob})

    arb = CommandArbiter()
    with pytest.raises(ValueError):
        arb.update_layer("MANUAL_LAB", OutputCommand(), now=bad_ts)
    with pytest.raises(ValueError):
        arb.update_layer("MANUAL_LAB", OutputCommand(), ttl_seconds=bad_ts)

    # 2. _trigger_rules: ReactiveTriggerConfig, ReactiveTriggerEngine, HeartbeatPulse & level
    with pytest.raises(ValueError):
        _tr.ReactiveTriggerConfig(min_bt_interval_s=bad_oob)
    rt = _tr.ReactiveTriggerEngine()
    with pytest.raises(ValueError):
        rt.update_config({"min_bt_interval_s": bad_oob})
    with pytest.raises(ValueError):
        rt.evaluate(InputState(), now=bad_ts)
    with pytest.raises(ValueError):
        _tr.LowBatteryHeartbeatPulse().tick(10, now=bad_ts)
    with pytest.raises(ValueError):
        _tr._validate_level_opt(bad_oob, require=True)

    # 3. _easy_preset: cooldown, apply_preset, poll_pending_release, feel_test, adjust, scale
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, explicit_mock=True)
    with pytest.raises(ValueError):
        _ep.EasyPresetController(eng, feel_test_cooldown_s=bad_ts)
    easy = _ep.EasyPresetController(eng)
    with pytest.raises(ValueError):
        easy.apply_preset(trigger_strength_pct=bad_oob)
    with pytest.raises(ValueError):
        easy.apply_preset(haptics_strength_pct=bad_oob)
    with pytest.raises(ValueError):
        easy.apply_preset("fps", now=bad_ts)
    assert easy.get_state().preset == "auto"  # State NOT mutated before rejecting invalid now!
    with pytest.raises(ValueError):
        easy.poll_pending_release(now=bad_ts)
    with pytest.raises(ValueError):
        easy.run_feel_test(now=bad_ts)
    with pytest.raises(ValueError):
        _ep.scale_trigger_effect(TriggerEffect(mode="feedback", position=2, strength=4), bad_oob)
    if not isinstance(bad_ts, int) or isinstance(bad_ts, bool):
        with pytest.raises(ValueError):
            easy.adjust_haptics_strength(bad_ts)
        with pytest.raises(ValueError):
            easy.cycle_preset(bad_ts)

    # 4. _process_follow: AutoFollowConfig, update_config & evaluate
    with pytest.raises(ValueError):
        _pf.AutoFollowConfig(focus_debounce_s=bad_oob)
    af = _pf.ProcessLoopbackAutoFollower(supported=True, os_build=26100)
    with pytest.raises(ValueError):
        af.update_config({"focus_debounce_s": bad_oob})
    with pytest.raises(ValueError):
        af.evaluate(ForegroundProcess(pid=1234, exe_name="rdr2.exe"), None, now=bad_ts)


@allow_mock("WAIVER-060")
@pytest.mark.e2e
def test_v063_http_extreme_huge_ints_and_nonfinite_always_400_never_500(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live HTTP POST endpoints with 10**308..10**400 & NaN/Inf JSON return HTTP 400, NEVER 500."""
    monkeypatch.setenv(ENV_DATA_DIR, str(tmp_path / "data"))

    async def _run() -> None:
        tx = MockDualSenseTransport()
        tx.open()
        eng = DualSenseWorkbenchEngine(
            tx, profile_dir=tmp_path / "data" / "profiles", explicit_mock=True
        )
        app = create_web_app(eng)
        client: TestClient[Any, Any] = TestClient(TestServer(app))
        await client.start_server()
        try:
            st_r = await client.get("/api/state")
            token = str((await st_r.json())["data"]["csrf_token"])
            hdrs = {
                CSRF_TOKEN_HEADER: token,
                "Origin": f"http://127.0.0.1:{client.server.port}",
                "Content-Type": "application/json",
            }
            huge = str(10**400)
            p_base = '{"id":"p1","name":"P","haptics_dsp":'
            cases = (
                ("/api/profiles/save", f'{p_base}{{"crossover_hz":{huge}}}}}'),
                ("/api/profiles/save", f'{p_base}{{"haptics_gain":NaN}}}}'),
                ("/api/profiles/save", f'{p_base}{{"transient_boost":-{huge}}}}}'),
                ("/api/triggers/reactive", f'{{"min_bt_interval_s":{huge}}}'),
                ("/api/triggers/reactive", '{"min_bt_interval_s":Infinity}'),
                ("/api/easy/preset", f'{{"trigger_strength":{huge}}}'),
                ("/api/easy/preset", f'{{"haptics_strength":-{huge}}}'),
                ("/api/audio/process-loopback", f'{{"target_pid":{huge}}}'),
            )
            for path, raw_body in cases:
                resp = await client.post(path, data=raw_body.encode("utf-8"), headers=hdrs)
                assert resp.status == 400, f"Expected 400 on {path}, got {resp.status}"
        finally:
            await client.close()
            await eng.stop()

    asyncio.run(_run())


_CATALOG_FOR_FUZZ = ModCatalog(
    [
        *ModCatalog().list_entries(),
        ModCatalogEntry(
            id="custom_pinned_zip",
            name="Pinned ZIP Test",
            tier="github_release",
            category="Game Mod",
            games=("rdr2",),
            repo="Test/pinned-zip",
            version="v1.0.0",
            license="MIT",
            stars=5,
            trust="verified",
            bridge_mode="dsx_udp",
            asset_type="zip",
            release_api_url="https://api.github.com/repos/Test/pinned-zip/releases/tags/v1.0.0",
            page_url="https://github.com/Test/pinned-zip/releases/tag/v1.0.0",
            pinned_sha256="a" * 64,
            requires_manual_exec=False,
        ),
        ModCatalogEntry(
            id="custom_non_zip_mod",
            name="Non-ZIP Asset Test",
            tier="github_release",
            category="Game Mod",
            games=("rdr2",),
            repo="Test/non-zip",
            version="v1.0.0",
            license="MIT",
            stars=3,
            trust="community",
            bridge_mode="dsx_udp",
            asset_type="7z",
            release_api_url="https://api.github.com/repos/Test/non-zip/releases/tags/v1.0.0",
            page_url="https://github.com/Test/non-zip/releases/tag/v1.0.0",
            requires_manual_exec=False,
        ),
    ]
)

_TARGET_MOD_IDS: tuple[str, ...] = (
    "awalol_ds5dongle",
    "tpetsas_control",
    "tpetsas_dead_space",
    "custom_non_zip_mod",
    "custom_pinned_zip",
    "oldkrab_rdr2_dualsense",
    "nexus_rdr2_ps_icons",
)
_WS_PAD = ("", " ", "  ", "\u00a0", "\u2003", "\u3000")
_EVIL_CHARS = (
    "\x00", "\x07", "\x1f", "\x7f", "\x85", "\x9f", "\n", "\r", "\t",
    "\u202e", "\u202a", "\u2066", "\u200e", "\u200f", "\u061c", "\u200b", "\ufeff",
    "\u00df", "\u212a", "\u017f", "\u0130",
)


@st.composite
def _mod_id_variant_strategy(draw: st.DrawFn) -> tuple[str, str]:
    base = draw(st.sampled_from(_TARGET_MOD_IDS))
    flips = draw(st.lists(st.booleans(), min_size=len(base), max_size=len(base)))
    cased = "".join(ch.upper() if fl else ch.lower() for ch, fl in zip(base, flips, strict=True))
    left_pad = draw(st.sampled_from(_WS_PAD))
    right_pad = draw(st.sampled_from(_WS_PAD))
    variant = f"{left_pad}{cased}{right_pad}"
    if draw(st.booleans()):
        evil = draw(st.sampled_from(_EVIL_CHARS))
        pos = draw(st.integers(min_value=0, max_value=len(variant)))
        variant = variant[:pos] + evil + variant[pos:]
    return base, variant


@pytest.mark.unit
@settings(deadline=None, max_examples=180, derandomize=True)
@given(pair=_mod_id_variant_strategy())
def test_v063_fuzz_catalog_mod_id_variants_never_bypass_guards(pair: tuple[str, str]) -> None:
    """Mixed-case, whitespace, BiDi & control-char mod_ids NEVER bypass catalog guards."""
    canonical_id, raw_id = pair
    canonical = _CATALOG_FOR_FUZZ.get(canonical_id)
    is_restricted = (
        canonical.bridge_mode == "hardware_dongle"
        or canonical.requires_manual_exec
        or canonical.asset_type.lower() != "zip"
    )
    try:
        sanitized = sanitize_mod_id(raw_id)
    except ValueError:
        # Disallowed control/BiDi/non-ASCII syntax is rejected at sanitize_mod_id boundary!
        assert routes_mods._lookup_catalog_entry(_CATALOG_FOR_FUZZ, raw_id) is None
        return

    # Valid syntax: _lookup_catalog_entry MUST ALWAYS resolve the canonical entry
    found = routes_mods._lookup_catalog_entry(_CATALOG_FOR_FUZZ, raw_id)
    assert found is not None and found.id == canonical_id

    if is_restricted or sanitized != canonical_id:
        with pytest.raises(ValueError):
            routes_mods._validate_catalog_zip_entry(_CATALOG_FOR_FUZZ, raw_id)
        with pytest.raises(ValueError):
            ModInstaller._assert_auto_updatable(raw_id, _CATALOG_FOR_FUZZ)
    else:
        validated = routes_mods._validate_catalog_zip_entry(_CATALOG_FOR_FUZZ, raw_id)
        assert validated is not None and validated.id == canonical_id
        assert validated.pinned_sha256 == canonical.pinned_sha256
        ModInstaller._assert_auto_updatable(raw_id, _CATALOG_FOR_FUZZ)


_SAFE_SEG = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
    min_size=1,
    max_size=12,
)


@pytest.mark.unit
@settings(deadline=None, max_examples=100, derandomize=True)
@given(
    segs=st.lists(_SAFE_SEG, min_size=0, max_size=4),
    use_fwd=st.booleans(),
    add_dot=st.booleans(),
    flip_locallow=st.booleans(),
)
def test_v063_fuzz_validate_safe_game_dir_blocks_user_data_and_locallow(
    segs: list[str], use_fwd: bool, add_dot: bool, flip_locallow: bool
) -> None:
    """Random paths under user_data_dir() & AppData\\LocalLow are ALWAYS rejected."""
    sep = "/" if use_fwd else "\\"
    tail_parts = ([".", *segs] if add_dot else list(segs))
    data_root = user_data_dir(create=False)
    cand_data = str(data_root) + (sep + sep.join(tail_parts) if tail_parts else "")
    with pytest.raises(ValueError):
        validate_safe_game_dir(pathlib.Path(cand_data))

    up = os.environ.get("USERPROFILE", "").strip()
    if up:
        ll = "APPDATA\\locallow" if flip_locallow else "AppData\\LocalLow"
        cand_ll = f"{up}{sep}{ll.replace(chr(92), sep)}" + (
            sep + sep.join(tail_parts) if tail_parts else ""
        )
        with pytest.raises(ValueError):
            validate_safe_game_dir(pathlib.Path(cand_ll))
        with pytest.raises(ValueError):
            routes_easy._validate_easy_scan_dir(cand_ll)


@allow_mock("WAIVER-060")
@pytest.mark.unit
def test_v063_existing_protected_dirs_and_whitespace_case_regression(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Existing dirs inside DUALSENSE_DATA_DIR / LocalLow fail as protected (not missing)."""
    custom_data = tmp_path / "CustomDataRoot"
    nested_data = custom_data / "mods" / "nested"
    nested_data.mkdir(parents=True)
    monkeypatch.setenv(ENV_DATA_DIR, str(custom_data))
    with pytest.raises(ValueError, match="protected"):
        validate_safe_game_dir(nested_data)

    fake_up = tmp_path / "FakeProfile"
    nested_ll = fake_up / "AppData" / "LocalLow" / "Studio" / "Game"
    nested_ll.mkdir(parents=True)
    monkeypatch.setenv("USERPROFILE", str(fake_up))
    with pytest.raises(ValueError, match="protected"):
        validate_safe_game_dir(nested_ll)

    # Regression for whitespace-padded mixed-case catalog bypass in _assert_auto_updatable
    for spoof in ("  AWALOL_DS5DONGLE  ", "\u00a0TPETSAS_CONTROL ", "  OLDKRAB_RDR2_DUALSENSE  "):
        with pytest.raises(ValueError):
            ModInstaller._assert_auto_updatable(spoof, _CATALOG_FOR_FUZZ)
        with pytest.raises(ValueError):
            routes_mods._validate_catalog_zip_entry(_CATALOG_FOR_FUZZ, spoof)


# =============================================================================
# 2. Multi-Threaded Chaos & Race Stress (ThreadPoolExecutor + Barrier)
# =============================================================================


class _AuditMockTransport(MockDualSenseTransport):
    """Mock transport auditing yield supremacy, opcode safety & write counts."""

    def __init__(self) -> None:
        super().__init__(wire_mode="usb")
        self.yield_checker: Any = lambda: False
        self.audit_lock = threading.Lock()
        self.total_writes = 0
        self.writes_while_yielding = 0
        self.unsafe_opcodes_seen = 0

    def send_output(self, command: OutputCommand) -> bytes:
        raw = super().send_output(command)
        with self.audit_lock:
            self.total_writes += 1
            if self.yield_checker():
                self.writes_while_yielding += 1
            if raw[11] not in OFFICIAL_TRIGGER_OPCODES or raw[22] not in OFFICIAL_TRIGGER_OPCODES:
                self.unsafe_opcodes_seen += 1
        return raw


@pytest.mark.integration
def test_v063_chaos_easy_preset_r2_threshold_and_yield_race(tmp_path: pathlib.Path) -> None:
    """Concurrent apply_preset(auto_adapt) + poll_pending_release + r2 across 16 + yield."""
    tx = _AuditMockTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "r2_chaos", explicit_mock=True)
    tx.yield_checker = lambda: eng.is_yielding_hid
    easy = _ep.EasyPresetController(eng, feel_test_cooldown_s=0.01)
    rt = _tr.ReactiveTriggerEngine(_tr.ReactiveTriggerConfig(enabled=True, r2_release_gate=16))

    # Phase 1: Strictly held r2 >= 16 -> ZERO HID flushes under 6-thread concurrent hammer!
    eng.set_mock_input(r2=16)
    writes_before = tx.total_writes
    b1 = threading.Barrier(6, timeout=10.0)

    def _p1_adapt(wid: int) -> None:
        b1.wait()
        for i in range(60):
            easy.apply_preset(auto_adapt=((i + wid) % 2 == 0))
            easy.poll_pending_release()

    def _p1_r2_high() -> None:
        b1.wait()
        for i in range(90):
            eng.set_mock_input(r2=(16, 17, 64, 200, 255)[i % 5])

    def _p1_yield() -> None:
        b1.wait()
        for i in range(90):
            eng._yield_active = (i % 2 == 0)
        eng._yield_active = False

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [
            pool.submit(_p1_adapt, 0),
            pool.submit(_p1_adapt, 1),
            pool.submit(_p1_adapt, 2),
            pool.submit(_p1_adapt, 3),
            pool.submit(_p1_r2_high),
            pool.submit(_p1_yield),
        ]
        for fut in futs:
            fut.result(timeout=15.0)
    assert tx.total_writes == writes_before, (
        f"r2 >= 16 flush violation: {tx.total_writes - writes_before} HID writes!"
    )
    assert tx.writes_while_yielding == 0

    # Phase 2: Free-running oscillation across threshold 16 + presets + poll + yield + RT rules
    b2 = threading.Barrier(6, timeout=10.0)
    rt_midpull_violations = [0]

    def _p2_adapt_and_presets(wid: int) -> None:
        b2.wait()
        for i in range(80):
            if i % 3 == 0:
                easy.apply_preset(auto_adapt=((i + wid) % 2 == 0))
            else:
                easy.apply_preset(
                    _ep.EASY_PRESET_ORDER[(i + wid) % len(_ep.EASY_PRESET_ORDER)],
                    auto_adapt=(i % 2 == 0),
                )

    def _p2_poll() -> None:
        b2.wait()
        for _ in range(160):
            easy.poll_pending_release()

    def _p2_r2_osc() -> None:
        b2.wait()
        for i in range(160):
            r2_val = (0, 15, 16, 17, 128, 255)[i % 6]
            eng.set_mock_input(r2=r2_val)
            step = rt.evaluate(
                InputState(l2=200 if i % 2 == 0 else 0, r2=r2_val),
                yield_active=eng.is_yielding_hid,
                now=100.0 + i * 0.2,
            )
            if step.changed and r2_val >= 16 and not eng.is_yielding_hid:
                rt_midpull_violations[0] += 1

    def _p2_yield_toggle() -> None:
        b2.wait()
        for i in range(160):
            eng._yield_active = (i % 2 == 0)
        eng._yield_active = False

    def _p2_reader() -> None:
        b2.wait()
        for _ in range(80):
            easy.get_status()
            eng.get_snapshot()

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs2 = [
            pool.submit(_p2_adapt_and_presets, 0),
            pool.submit(_p2_adapt_and_presets, 1),
            pool.submit(_p2_poll),
            pool.submit(_p2_r2_osc),
            pool.submit(_p2_yield_toggle),
            pool.submit(_p2_reader),
        ]
        for fut in futs2:
            fut.result(timeout=15.0)

    eng._yield_active = False
    eng.set_mock_input(r2=0)
    easy.poll_pending_release()
    assert easy.get_status()["r2_deferred"] is False
    assert tx.writes_while_yielding == 0
    assert tx.unsafe_opcodes_seen == 0
    assert rt_midpull_violations[0] == 0


@pytest.mark.integration
def test_v063_chaos_prefs_concurrent_yield_persist_and_dismiss(tmp_path: pathlib.Path) -> None:
    """Concurrent persist_direct_hid_yield_games + dismiss + get_persisted: 0 lost keys."""
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "prefs_prof", explicit_mock=True)
    prefs_path = tmp_path / "easy_prefs.json"
    chains = _ac.AutoAutomationChains(eng, prefs_path=prefs_path, allow_mock=True)

    barrier = threading.Barrier(6, timeout=10.0)
    expected_dismissed = {f"game_{i}" for i in range(40)}

    def _w_yield(seed_games: tuple[str, ...]) -> None:
        barrier.wait()
        for k in range(30):
            chains.persist_direct_hid_yield_games((*seed_games, f"tmp_y_{k % 3}"))

    def _w_dismiss(start: int, stop: int) -> None:
        barrier.wait()
        for i in range(start, stop):
            assert chains.dismiss_mod_suggestion(f"game_{i}") is True

    def _r_reader() -> None:
        barrier.wait()
        for _ in range(80):
            got = chains.get_persisted_direct_hid_yield_games()
            assert isinstance(got, frozenset)
            assert isinstance(chains.get_dismissed_mod_suggestions(), frozenset)

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [
            pool.submit(_w_yield, ("rdr2", "control")),
            pool.submit(_w_yield, ("rdr2", "cyberpunk_2077")),
            pool.submit(_w_dismiss, 0, 20),
            pool.submit(_w_dismiss, 20, 40),
            pool.submit(_r_reader),
            pool.submit(_r_reader),
        ]
        for fut in futs:
            fut.result(timeout=15.0)

    chains.persist_direct_hid_yield_games({"rdr2", "control"})
    raw = json.loads(prefs_path.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    assert set(raw["dismissed_mod_suggestions"]) == expected_dismissed
    assert set(raw["direct_hid_yield_games"]) == {"rdr2", "control"}
    assert chains.get_persisted_direct_hid_yield_games() == frozenset({"rdr2", "control"})
    assert list(tmp_path.glob("*.tmp")) == []


@pytest.mark.integration
def test_v063_chaos_stage_local_zip_and_list_staged_windows_lock_race(
    tmp_path: pathlib.Path,
) -> None:
    """Concurrent stage_local_zip + list_staged never hits Windows os.replace PermissionError."""
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "st")
    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    zbytes = _make_zip({"ps5_icons/btn.txt": b"v063-race"})
    inst.stage_local_zip("nexus_rdr2_ps_icons", "icons.zip", zbytes)
    barrier = threading.Barrier(4, timeout=10.0)

    def _writer() -> None:
        barrier.wait()
        for _ in range(40):
            rec = inst.stage_local_zip("nexus_rdr2_ps_icons", "icons.zip", zbytes)
            assert rec.mod_id == "nexus_rdr2_ps_icons"

    def _reader() -> None:
        barrier.wait()
        for _ in range(80):
            rows = dl.list_staged()
            assert all(isinstance(r, dict) for r in rows)

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(_writer),
            pool.submit(_writer),
            pool.submit(_reader),
            pool.submit(_reader),
        ]
        for fut in futs:
            fut.result(timeout=15.0)
    assert any(r.get("mod_id") == "nexus_rdr2_ps_icons" for r in dl.list_staged())


class _FakePhysicalTransport:
    """Thread-safe non-mock physical transport test double auditing yield writes."""

    def __init__(self, device: DeviceInfo) -> None:
        self._info = device
        self._lock = threading.Lock()
        self._connected = True
        self.yield_checker: Any = lambda: False
        self.writes_while_yielding = 0
        self.close_calls = 0

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        with self._lock:
            return self._connected

    def open(self) -> None:
        with self._lock:
            self._connected = True

    def close(self) -> None:
        with self._lock:
            self._connected = False
            self.close_calls += 1

    def read_input(self, timeout_ms: int = 10) -> InputState | None:
        del timeout_ms
        return None

    def read_latest_input(self, timeout_ms: int = 10, max_drain: int = 32) -> InputState | None:
        del timeout_ms, max_drain
        return None

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def send_output(self, command: OutputCommand) -> bytes:
        del command
        with self._lock:
            if self.yield_checker():
                self.writes_while_yielding += 1
        return b"\x02" + bytes(47)


@allow_mock("WAIVER-060")
@pytest.mark.integration
def test_v063_chaos_hotplug_p2_audio_session_and_yield_hid_removal(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent on_hotplug_connected + P2 audio session + hid_removal during yield."""
    usb_dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#chaos_v063",
        vid=0x054C,
        pid=0x0CE6,
        product_name="DualSense Wireless Controller",
        connection_mode="usb",
    )
    phys_tx = _FakePhysicalTransport(usb_dev)
    eng = DualSenseWorkbenchEngine(
        phys_tx,
        profile_dir=tmp_path / "hp_prof",
        os_build=26100,
        explicit_mock=False,
        audio_endpoint_controller=_ep_vol.MockAudioEndpointController(master_volume=0.5),
    )
    eng._custom_ep = False
    phys_tx.yield_checker = lambda: eng.is_yielding_hid
    eng.start_live_haptics("mock")

    state_lock = threading.Lock()
    sessions: list[ActiveAudioSession] = [
        ActiveAudioSession(pid=4242, exe_name="rdr2.exe", peak=0.45, muted=False)
    ]
    alive_pids: set[int] = {4242}
    present_devs: list[DeviceInfo] = [usb_dev]

    def _lister(*, min_peak: float = 0.005) -> tuple[ActiveAudioSession, ...]:
        del min_peak
        with state_lock:
            return tuple(sessions)

    def _alive(pid: int) -> bool:
        with state_lock:
            return pid in alive_pids

    def _enum() -> list[DeviceInfo]:
        with state_lock:
            return list(present_devs)

    chains = _ac.AutoAutomationChains(
        eng,
        prefs_path=tmp_path / "hp_prefs.json",
        session_lister=_lister,
        pid_alive_fn=_alive,
        hid_enumerator=_enum,
        allow_mock=True,
    )
    eng_any: Any = eng
    eng_any._auto_chains = chains
    monkeypatch.setattr(chains, "start_watchers", lambda: None)
    monkeypatch.setattr(
        _ep_vol,
        "create_default_audio_endpoint_controller",
        lambda: _ep_vol.MockAudioEndpointController(master_volume=0.75),
    )
    game = GameMetadata(
        game_id="rdr2",
        title="RDR2",
        exe_names=("rdr2.exe",),
        profile_id="rdr2_western",
        native_dualsense_usb=False,
        native_dualsense_bt=False,
        notes="",
        passthrough_mode="profile",
    )

    barrier = threading.Barrier(5, timeout=10.0)

    def _w_hotplug() -> None:
        barrier.wait()
        for _ in range(50):
            _ac.on_hotplug_connected(eng)

    def _w_p2() -> None:
        barrier.wait()
        for i in range(48):
            phase = i % 4
            if phase == 0:
                with state_lock:
                    alive_pids.add(4242)
                    sessions[:] = [
                        ActiveAudioSession(pid=4242, exe_name="rdr2.exe", peak=0.5, muted=False)
                    ]
                chains.evaluate_p2_audio_session(
                    active_game=game, fg_pid=4242, fg_exe="rdr2.exe",
                    yield_active=eng.is_yielding_hid, is_mock=False, now=10.0 + i * 3.0,
                )
            elif phase == 1:
                with state_lock:
                    alive_pids.clear()
                    sessions.clear()
                chains.evaluate_p2_audio_session(
                    active_game=game, fg_pid=None, fg_exe=None,
                    yield_active=eng.is_yielding_hid, is_mock=False, now=10.0 + i * 3.0,
                )
            elif phase == 2:
                eng.configure_process_loopback(9999, include_tree=True)
            else:
                eng.configure_process_loopback(None)

    def _w_hid_removal() -> None:
        barrier.wait()
        loop = asyncio.new_event_loop()
        try:
            for i in range(30):
                with state_lock:
                    present_devs[:] = [] if (i % 2 == 0) else [usb_dev]
                chains._on_device_event("hid_removal")
                loop.run_until_complete(_ac._handle_hotplug_signal(eng, chains, now=50.0 + i))
                if not phys_tx.is_connected:
                    phys_tx.open()
        finally:
            loop.close()

    def _w_yield() -> None:
        barrier.wait()
        for i in range(80):
            eng._yield_active = (i % 2 == 0)
        eng._yield_active = False

    def _w_snap() -> None:
        barrier.wait()
        for _ in range(60):
            eng.get_snapshot()
            eng.get_process_loopback_status()

    try:
        with ThreadPoolExecutor(max_workers=5) as pool:
            futs = [
                pool.submit(_w_hotplug),
                pool.submit(_w_p2),
                pool.submit(_w_hid_removal),
                pool.submit(_w_yield),
                pool.submit(_w_snap),
            ]
            for fut in futs:
                fut.result(timeout=15.0)

        # Deterministic post-chaos verification of P2 + yield hid_removal state machine
        eng._yield_active = False
        eng.configure_process_loopback(None)
        chains._last_f7_pid = None
        with state_lock:
            alive_pids.clear()
            alive_pids.add(4242)
            sessions[:] = [
                ActiveAudioSession(pid=4242, exe_name="rdr2.exe", peak=0.6, muted=False)
            ]
        assert chains.evaluate_p2_audio_session(
            active_game=game, fg_pid=4242, fg_exe="rdr2.exe",
            yield_active=False, is_mock=False, now=500.0,
        ) == 4242
        assert eng.get_process_loopback_status()["auto_follow_manual_override"] is False

        with state_lock:
            alive_pids.clear()
            sessions.clear()
        assert chains.evaluate_p2_audio_session(
            active_game=game, fg_pid=None, fg_exe=None,
            yield_active=False, is_mock=False, now=505.0,
        ) is None
        assert eng.get_process_loopback_status()["target_pid"] is None

        eng.configure_process_loopback(9999, include_tree=True)
        with state_lock:
            alive_pids.add(4242)
            sessions[:] = [
                ActiveAudioSession(pid=4242, exe_name="rdr2.exe", peak=0.8, muted=False)
            ]
        assert chains.evaluate_p2_audio_session(
            active_game=game, fg_pid=4242, fg_exe="rdr2.exe",
            yield_active=False, is_mock=False, now=510.0,
        ) is None
        assert eng.get_process_loopback_status()["target_pid"] == 9999

        # Passive unplug during yield_active=True closes transport cleanly with 0 HID writes
        phys_tx.open()
        eng._yield_active = True
        with state_lock:
            present_devs.clear()
        chains._on_device_event("hid_removal")
        asyncio.run(_ac._handle_hotplug_signal(eng, chains, now=520.0))
        assert phys_tx.is_connected is False
        assert phys_tx.writes_while_yielding == 0
    finally:
        eng._yield_active = False
        eng.stop_live_haptics()


# =============================================================================
# 3. Full Cross-Track Live Headless Edge E2E (UNSTUBBED Standby->Pro Mock->Demo)
# =============================================================================


@dataclass
class _UnstubbedStandbyServer:
    base_url: str
    engine: DualSenseWorkbenchEngine


def _attach_e2e_collectors(page: Any) -> list[str]:
    errs: list[str] = []
    page.on(
        "console",
        lambda m: errs.append(f"console.{m.type}: {m.text}") if m.type == "error" else None,
    )
    page.on("pageerror", lambda e: errs.append(f"pageerror: {e}"))
    page.on("requestfailed", lambda r: errs.append(f"reqfailed: {r.url}"))
    page.on(
        "response",
        lambda r: errs.append(f"http{r.status}: {r.url}") if r.status >= 400 else None,
    )
    page.add_init_script(
        "window.__csp = [];"
        "document.addEventListener('securitypolicyviolation',"
        "(e) => window.__csp.push(e.violatedDirective + ':' + e.blockedURI));"
    )
    return errs


def _assert_no_overflow(page: Any, label: str) -> None:
    metrics: dict[str, int] = page.evaluate(
        "() => ({sw: document.documentElement.scrollWidth, iw: window.innerWidth})"
    )
    assert metrics["sw"] <= metrics["iw"] + 1, f"Horizontal overflow in {label}: {metrics}"


@allow_mock("WAIVER-060")
@contextlib.contextmanager
def _unstubbed_standby_server(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[_UnstubbedStandbyServer]:
    data_dir = tmp_path / "isolated_data"
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv(ENV_DATA_DIR, str(data_dir))
    ready = threading.Event()
    stop_evt: asyncio.Event | None = None
    loop_box: list[asyncio.AbstractEventLoop] = []
    srv_box: list[_UnstubbedStandbyServer] = []
    err_box: list[BaseException] = []

    def _custom_only_scan(*, catalog: Any = None, user_scan_dirs: Any = None, **_kw: Any) -> Any:
        return scan_custom_dirs(user_scan_dirs or (), catalog=catalog)

    def _runner() -> None:
        nonlocal stop_evt
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_box.append(loop)
        stop_evt = asyncio.Event()

        async def _main() -> None:
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            engine = DualSenseWorkbenchEngine(mock, explicit_mock=False)
            app = create_web_app(engine)
            await engine.start(poll_hz=25.0)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            sockets = getattr(site._server, "sockets", None)
            assert sockets
            port = int(sockets[0].getsockname()[1])
            srv_box.append(_UnstubbedStandbyServer(f"http://127.0.0.1:{port}", engine))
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
        patch.object(_easy_models, "scan_installed_games", side_effect=_custom_only_scan),
        patch.object(routes_easy, "scan_installed_games", side_effect=_custom_only_scan),
    ):
        th = threading.Thread(target=_runner, daemon=True)
        th.start()
        assert ready.wait(timeout=10.0), "Unstubbed Standby server failed to start"
        if err_box:
            raise err_box[0]
        try:
            yield srv_box[0]
        finally:
            if loop_box and stop_evt is not None:
                loop_box[0].call_soon_threadsafe(stop_evt.set)
            th.join(timeout=8.0)


def _verify_overlay_standby(ctx: Any, base_url: str) -> None:
    ov = ctx.new_page()
    ov_errs = _attach_e2e_collectors(ov)
    ov.goto(f"{base_url}/overlay", wait_until="networkidle")
    ov.wait_for_function(
        "() => document.getElementById('ov-ws-dot')?.classList.contains('dot-offline')",
        timeout=5000,
    )
    ov.wait_for_timeout(180)
    assert ov.text_content("#ov-conn") == "OFFLINE"
    assert ov.get_attribute("#ov-conn", "data-conn") == "offline"
    assert ov.text_content("#ov-battery") == "BAT —"
    assert ov.get_attribute("#ov-lb-fill", "fill") == "#334155"
    assert ov.text_content("#ov-l2-val") == "0%"
    assert ov.text_content("#ov-r2-val") == "0%"
    assert not ov.evaluate("() => window.__csp || []")
    assert not ov_errs, f"/overlay errors: {ov_errs}"
    ov.close()


def _verify_simple_standby(page: Any, upload_hits: list[int]) -> None:
    # 1. #pill-ws connected (.pill-ok) AND hidden in Simple Mode
    page.wait_for_function(
        "() => document.getElementById('pill-ws')?.classList.contains('pill-ok')",
        timeout=5000,
    )
    assert not page.is_visible("#pill-ws"), "#pill-ws must be hidden in Simple Mode when .pill-ok"
    _assert_no_overflow(page, "simple-standby")

    # 2. Live #easy-btn-probe-dongle -> real /api/easy/status contract (UF2 v0.8.0 + SHA-256)
    with page.expect_response(
        lambda r: r.url.endswith("/api/easy/status") and r.request.method == "GET",
        timeout=5000,
    ) as st_info:
        page.click("#easy-btn-probe-dongle")
    st_json = st_info.value.json()
    dongle = st_json["data"]["dongle"]
    assert dongle["uf2_filename"] == UF2_V080_FILENAME
    assert dongle["uf2_sha256"] == UF2_V080_SHA256
    page.wait_for_function(
        "() => (document.getElementById('easy-dongle-checked')?.textContent || '')"
        ".includes('Проверено в')",
        timeout=5000,
    )

    # 3. Live #easy-btn-feel-test -> honest Russian no_controller warn toast
    page.click("#easy-btn-feel-test")
    page.wait_for_function(
        "() => (document.getElementById('banner-alert-text')?.textContent || '')"
        ".includes('Подключите DualSense')",
        timeout=5000,
    )
    assert (
        page.text_content("#banner-alert-text")
        == "Подключите DualSense, чтобы проверить отдачу в руках."
    )
    assert "alert-warn" in (page.get_attribute("#banner-alert", "class") or "")

    # 4. + Своя игра add -> visible with 'Вручную' badge & DualSenseBridge.exe ctl -> Удалить
    page.click("#easy-btn-add-game")
    page.fill("#easy-cg-title", "Adversarial Racer")
    page.fill("#easy-cg-exe", "AdvRacer.exe")
    page.select_option("#easy-cg-preset", "racing_sim")
    page.click("#easy-cg-submit")
    card_sel = '#easy-games-list article.list-item:has-text("Adversarial Racer")'
    page.wait_for_selector(card_sel, timeout=5000)
    card_txt = page.text_content(card_sel) or ""
    assert "Вручную" in card_txt, f"Expected 'Вручную' badge in card: {card_txt!r}"
    ctl_cmd = page.get_attribute(f"{card_sel} button[data-ctl-cmd]", "data-ctl-cmd") or ""
    assert ctl_cmd.startswith("DS5SenseLink.exe ctl easy preset "), ctl_cmd
    page.click(f"{card_sel} button[data-delete-game]")
    page.wait_for_selector("#dsb-confirm-dialog[open]", timeout=3000)
    page.click("#dsb-confirm-ok")
    page.wait_for_selector(card_sel, state="detached", timeout=5000)

    # 5. Nexus Dropzone populated from /api/mods/catalog with 0 scanned games + re-select x2
    page.wait_for_function(
        "() => (document.getElementById('easy-nexus-mod-select')?.options?.length || 0) > 1",
        timeout=5000,
    )
    nx_vals: list[str] = page.evaluate(
        "() => Array.from(document.getElementById('easy-nexus-mod-select').options)"
        ".map((o) => o.value)"
    )
    assert "nexus_rdr2_ps_icons" in nx_vals and "nexus_cp2077_4156" in nx_vals
    zip_bytes = _make_zip({"ps5_icons/adv.txt": b"v063-adv-zip"})
    zip_payload = {
        "name": "RDR2-PS-Icons-660-1-0.zip",
        "mimeType": "application/zip",
        "buffer": zip_bytes,
    }
    for hit_idx in (1, 2):
        if hit_idx == 2:
            page.evaluate(
                "() => { document.getElementById('easy-nexus-status').textContent = 'waiting'; }"
            )
        page.set_input_files("#easy-nexus-file", zip_payload)
        page.wait_for_function(
            "() => (document.getElementById('easy-nexus-status')?.textContent || '')"
            ".includes('Архив принят')",
            timeout=5000,
        )
        assert page.evaluate("() => document.getElementById('easy-nexus-file').value") == ""
        assert len(upload_hits) == hit_idx and upload_hits[-1] == 200


def _verify_pro_standby_mock_and_simple_demo(page: Any) -> None:
    # 1. Pro Standby: 0 REST flickers on #btn-fw3-mp-scan & Health Lab, 6 #btn-health-* disabled
    page.click("#easy-mode-pro")
    page.wait_for_timeout(200)
    _assert_no_overflow(page, "pro-standby")
    page.evaluate(
        """() => {
            window.__mpFl = [];
            window.__hlFl = [];
            new MutationObserver(() => {
                const t = document.getElementById('fw3-multipad-card')?.textContent || '';
                if (t.includes('1/4') || t.includes('Mock') || t.includes('90%')) {
                    window.__mpFl.push(t);
                }
            }).observe(document.getElementById('fw3-multipad-card'),
                { subtree: true, childList: true, characterData: true });
            new MutationObserver(() => {
                const t = document.getElementById('health-imu-badge')?.textContent || '';
                if (t.includes('Активна')) window.__hlFl.push(t);
            }).observe(document.getElementById('health-imu-badge'),
                { subtree: true, childList: true, characterData: true });
        }"""
    )
    page.click("#btn-fw3-mp-scan")
    page.wait_for_timeout(250)
    assert page.evaluate("() => window.__mpFl") == []
    assert "0/4" in (page.text_content("#fw3-mp-conn-badge") or "")

    page.click("#tab-btn-doctor")
    page.wait_for_timeout(150)
    for bid in HEALTH_BENCH_IDS:
        assert page.is_disabled(f"#{bid}"), f"#{bid} must be disabled in Pro Standby"
    page.click("#btn-health-reset")
    page.wait_for_timeout(250)
    assert page.evaluate("() => window.__hlFl") == []
    assert page.text_content("#health-imu-badge") == "IMU 0x05: Стандарт"

    # 2. Tab 3 Audio / Channel Test Russian standby wording (0 "mock" leak!)
    page.click("#tab-btn-audio")
    page.wait_for_timeout(150)
    page.click("#btn-ch-vcm_left")
    page.wait_for_function(
        "() => (document.getElementById('channel-test-result')?.textContent || '')"
        ".includes('DualSense не подключён')",
        timeout=5000,
    )
    assert (
        page.text_content("#channel-test-result")
        == "DualSense не подключён — тест канала недоступен в режиме ожидания."
    )
    page.click("#btn-live-start")
    page.wait_for_function(
        "() => (document.getElementById('banner-alert-text')?.textContent || '')"
        ".includes('ожидание DualSense')",
        timeout=5000,
    )
    assert "mock" not in (page.text_content("#banner-alert-text") or "").lower()
    page.click("#btn-live-stop")
    page.wait_for_timeout(120)

    # 3. Tab 2 Light Theme #curve-canvas & .painter-canvas contrast >= 4.5:1
    page.click("#easy-theme-toggle")
    page.click("#tab-btn-triggers")
    page.wait_for_timeout(180)
    assert page.get_attribute("html", "data-theme") == "light"
    _assert_no_overflow(page, "pro-light-tab2")
    bg_imgs: dict[str, str] = page.evaluate(
        """() => ({
            curve: getComputedStyle(document.getElementById('curve-canvas')).backgroundImage,
            painter: getComputedStyle(document.querySelector('.painter-canvas')).backgroundImage,
        })"""
    )
    axis_rgb = _hex_to_rgb("#334155")
    for key, bg_img in bg_imgs.items():
        stops = re.findall(r"rgb\(\s*(\d+),\s*(\d+),\s*(\d+)\s*\)", bg_img)
        assert len(stops) >= 2, f"Expected Light gradient stops on {key}: {bg_img!r}"
        for r_s, g_s, b_s in stops:
            ratio = _contrast_ratio(axis_rgb, (int(r_s), int(g_s), int(b_s)))
            assert ratio >= 4.5, f"Light {key} contrast {ratio:.2f} < 4.5"

    # 4. Click #pro-btn-enable-mock -> full interactive Pro Mock activates!
    page.click("#tab-btn-overview")
    page.wait_for_selector("#pro-btn-enable-mock", state="visible", timeout=5000)
    page.click("#pro-btn-enable-mock")
    page.wait_for_function(
        "() => (document.getElementById('pill-device')?.textContent || '').includes('MOCK')",
        timeout=5000,
    )
    assert page.text_content("#pill-device") == "Связь: MOCK"
    assert "Батарея: 90%" in (page.text_content("#pill-battery") or "")
    assert "1/4" in (page.text_content("#fw3-mp-conn-badge") or "")
    _assert_no_overflow(page, "pro-mock-overview")
    page.click("#tab-btn-doctor")
    page.wait_for_timeout(150)
    for bid in HEALTH_BENCH_IDS:
        assert not page.is_disabled(f"#{bid}"), f"#{bid} must be enabled in Pro Mock"

    # 5. Exit Pro Mock on Tab 1 (CJ-02 unified mode) -> Simple Demo activates and cleanly exits
    page.click("#tab-btn-overview")
    page.wait_for_selector("#btn-pro-mock-exit", state="visible", timeout=5000)
    page.click("#btn-pro-mock-exit")
    page.wait_for_selector("#pro-btn-enable-mock", state="visible", timeout=5000)
    page.click("#easy-mode-simple")
    page.wait_for_selector("#easy-btn-demo-mock", state="visible", timeout=5000)
    page.click("#easy-btn-demo-mock")
    assert page.text_content("#easy-live-conn-badge") == "Демо-режим (без геймпада)"
    assert page.is_visible("#easy-demo-bar")
    page.locator("#easy-demo-l2").fill("200")
    page.locator("#easy-demo-l2").dispatch_event("input")
    page.click("#easy-demo-btn-press")
    assert page.text_content("#easy-l2-pct") != "0%"
    _assert_no_overflow(page, "simple-demo")
    page.click("#easy-demo-exit")
    assert page.text_content("#easy-live-conn-badge") == "Ожидание геймпада"
    assert page.text_content("#easy-l2-pct") == "0%"


@allow_mock("WAIVER-060", "WAIVER-061")
@pytest.mark.e2e
def test_v063_e2e_unstubbed_standby_pro_mock_and_simple_demo(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """UNSTUBBED Live Edge E2E: Simple Standby -> /overlay -> Pro Standby -> Pro Mock -> Demo."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _unstubbed_standby_server(tmp_path, monkeypatch) as srv, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1366, "height": 900})
            _verify_overlay_standby(ctx, srv.base_url)

            page = ctx.new_page()
            errors = _attach_e2e_collectors(page)
            upload_hits: list[int] = []
            page.on(
                "response",
                lambda r: (
                    upload_hits.append(r.status)
                    if r.url.endswith("/api/mods/upload-zip") and r.request.method == "POST"
                    else None
                ),
            )
            page.goto(srv.base_url, wait_until="networkidle")
            _verify_simple_standby(page, upload_hits)
            _verify_pro_standby_mock_and_simple_demo(page)

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Unstubbed Live Edge E2E errors: {errors}"
            ctx.close()
        finally:
            browser.close()
