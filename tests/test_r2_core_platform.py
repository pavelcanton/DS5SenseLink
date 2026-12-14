"""Wave C Track 1 (R2) adversarial security, concurrency & invariant test suite.

Covers all arbitrated fixes F1-F12 across core platform, profile store, arbiter,
catalog sync, filesystem guards, yield policy, broadcaster, recorder, scanner & data loader.
Uses strictly generic placeholders (TestUser / MOCKBOARD) with zero PII.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import pathlib
import stat
import threading
import time
import types
from collections.abc import AsyncIterator
from typing import Any

import aiohttp
import pytest
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__
from dualsense_bridge import data as data_mod
from dualsense_bridge.core import game_scanner as gs
from dualsense_bridge.core._runtime import _fs_guard as fg
from dualsense_bridge.core._runtime._subscribers import SnapshotBroadcaster
from dualsense_bridge.core._runtime._yield_policy import (
    YieldPolicyController,
    validate_direct_hid_yield_games,
)
from dualsense_bridge.core.catalog_sync import (
    DEFAULT_CATALOG_SYNC_BASE,
    MAX_CATALOG_JSON_BYTES,
    CatalogManager,
    _default_https_fetcher,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import (
    GAME_CATALOG,
    GameCatalogEntry,
    GameDetector,
    GameMetadata,
    WindowsProcessProbe,
)
from dualsense_bridge.core.profiles import (
    CommandArbiter,
    ProfileConfigModel,
    ProfileStore,
    merge_output_commands,
)
from dualsense_bridge.core.recorder import (
    MAX_RECORDING_JSON_BYTES,
    RecordingFrame,
    SessionRecorder,
    TriggerRecording,
)
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.protocol.constants import LedBrightness
from dualsense_bridge.protocol.reports import OutputCommand, build_usb_output_report
from dualsense_bridge.protocol.triggers import TriggerEffect, UnsafeTriggerOpcodeError
from dualsense_bridge.transport.mock import MockDualSenseTransport


def _sample_game(**overrides: Any) -> dict[str, Any]:
    return {
        "id": "custom_r2_game", "title": "TestUser R2 Game",
        "exe_names": ["TestUserGame.exe"], "profile_id": "default",
        "passthrough_mode": "profile", **overrides,
    }


def _sample_mod(**overrides: Any) -> dict[str, Any]:
    return {
        "id": "custom_r2_mod", "name": "TestUser R2 Mod", "tier": "github_release",
        "category": "Game Mod", "games": ["custom_r2_game"],
        "repo": "example-user/testuser-ds5-mod", "version": "v1.0.0", "license": "MIT",
        "stars": 1, "trust": "community", "bridge_mode": "dsx_udp", "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/example-user/testuser-ds5-mod/releases/latest",
        "page_url": "https://github.com/example-user/testuser-ds5-mod/releases",
        "notes": "Test fixture", **overrides,
    }


def _make_fake_stat(
    *,
    mode: int = stat.S_IFREG,
    reparse_tag: int = 0,
    file_attrs: int = 0,
    size: int = 16,
    dev: int = 1,
    ino: int = 1,
) -> Any:
    return types.SimpleNamespace(
        st_mode=mode, st_reparse_tag=reparse_tag, st_file_attributes=file_attrs,
        st_size=size, st_dev=dev, st_ino=ino,
    )


def _snapshot_tree(root: pathlib.Path) -> tuple[list[str], dict[str, bytes]]:
    entries = sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))
    contents = {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*")) if p.is_file()
    }
    return entries, contents


class _FakeStreamContent:
    def __init__(self, chunks: list[bytes], *, fail_after_cap: bool = False) -> None:
        self._chunks, self._fail_after_cap = chunks, fail_after_cap

    async def iter_chunked(self, _chunk_size: int) -> AsyncIterator[bytes]:
        for idx, chunk in enumerate(self._chunks):
            if self._fail_after_cap and idx >= 2:
                raise AssertionError("Stream kept reading after exceeding cap")
            yield chunk


class _FakeHttpResp:
    def __init__(self, content: _FakeStreamContent, *, status: int = 200) -> None:
        self.status, self.content_length, self.content = status, None, content

    async def __aenter__(self) -> _FakeHttpResp:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None


class _FakeHttpSession:
    def __init__(self, resp: _FakeHttpResp, captured: dict[str, Any], **kw: Any) -> None:
        self._resp, self._captured = resp, captured
        self._captured["session_kwargs"] = kw

    async def __aenter__(self) -> _FakeHttpSession:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None

    def get(self, url: str, **kw: Any) -> _FakeHttpResp:
        self._captured["url"], self._captured["get_kwargs"] = url, kw
        return self._resp


@allow_mock("WAIVER-043")
def _install_lstat_reparse_stub(
    monkeypatch: pytest.MonkeyPatch, overrides: dict[pathlib.Path, Any], egress_hits: list[str]
) -> None:
    real_lstat, real_stat, real_open = os.lstat, os.stat, os.open

    def _guard(p: Any) -> None:
        if "mockboard" in str(p).lower():
            egress_hits.append(str(p))

    def _fake_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
        _guard(p)
        key = pathlib.Path(os.path.abspath(p))
        if key in overrides:
            val = overrides[key]
            if isinstance(val, BaseException):
                raise val
            return val
        return real_lstat(p, *args, **kwargs)

    def _wrap(fn: Any) -> Any:
        def _inner(p: Any, *args: Any, **kwargs: Any) -> Any:
            _guard(p)
            return fn(p, *args, **kwargs)
        return _inner

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(os, "stat", _wrap(real_stat))
    monkeypatch.setattr(os, "open", _wrap(real_open))


def _assert_unc_and_junction_blocked(
    junc: pathlib.Path, outside: pathlib.Path, egress_hits: list[str]
) -> None:
    for root in (pathlib.Path(r"\\MOCKBOARD\share"), junc):
        with pytest.raises(ValueError):
            ProfileStore(root / "profiles" if root == junc else root)
        mgr = CatalogManager(catalogs_dir=root / "catalogs" if root == junc else root)
        with pytest.raises(ValueError):
            mgr.upsert_user_game(_sample_game())
        with pytest.raises(ValueError):
            fg.atomic_write_text(root / "sub" / "f.json", "{}")
        with pytest.raises(ValueError):
            fg.read_bounded_regular_bytes(root / "sub" / "f.json", max_bytes=1024)
    assert egress_hits == []
    assert list(junc.rglob("*")) == [] and list(outside.rglob("*")) == []


@allow_mock("WAIVER-043")
@pytest.mark.unit
def test_r2_fs_guard_reparse_tags_fail_closed_relative_ancestor_unc_ads_and_exclusive_tmp(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catch F3: reparse-tag bypass, fail-open OSError, relative ancestor, UNC egress & ADS."""
    safe, outside, junc = tmp_path / "safe", tmp_path / "outside", tmp_path / "junc"
    for d in (safe, outside, junc):
        d.mkdir()
    probe = safe / "probe.json"
    probe.write_text("{}", encoding="utf-8")

    egress_hits: list[str] = []
    overrides: dict[pathlib.Path, Any] = {
        pathlib.Path(os.path.abspath(junc)): _make_fake_stat(
            mode=stat.S_IFDIR, reparse_tag=0xA0000003, file_attrs=0x0400
        )
    }
    _install_lstat_reparse_stub(monkeypatch, overrides, egress_hits)

    for tag, expected in ((0xA000001D, True), (0x9000001A, False), (0x80000017, False)):
        overrides[pathlib.Path(os.path.abspath(probe))] = _make_fake_stat(
            reparse_tag=tag, file_attrs=0x0400
        )
        assert fg.is_symlink_or_reparse(probe) is expected
        assert fg.has_symlink_or_mount_ancestor(probe) is expected

    overrides[pathlib.Path(os.path.abspath(probe))] = PermissionError("denied")
    assert fg.is_symlink_or_reparse(probe) is True
    assert fg.has_symlink_or_mount_ancestor(probe) is True
    assert fg.is_symlink_or_reparse(safe / "missing.json") is False
    assert fg.has_symlink_or_mount_ancestor(safe / "missing.json") is False

    monkeypatch.chdir(tmp_path)
    assert fg.has_symlink_or_mount_ancestor(pathlib.Path("junc")) is True
    assert fg.has_symlink_or_mount_ancestor(pathlib.Path("junc/sub")) is True
    assert fg.has_reparse_segment(safe, outside) is True
    _assert_unc_and_junction_blocked(junc, outside, egress_hits)

    for reserved in ("CON:stream", "NUL:$DATA", "COM1:ads", "LPT\u00b2:x"):
        assert fg.is_windows_reserved_name(reserved) is True
    assert fg.is_windows_reserved_name(None) is False and fg.is_windows_reserved_name(123) is False
    with pytest.raises(ValueError):
        fg.atomic_write_text(safe / "CON.json", "{}")
    with pytest.raises(ValueError):
        fg.atomic_write_text(safe / "ads:stream", "{}")
    assert list(safe.glob("*.tmp")) == []


def _assert_epic_launch_exe_and_readonly(tmp_path: pathlib.Path) -> None:
    manifests, game_dir = tmp_path / "epic_manifests", tmp_path / "epic_aw2"
    manifests.mkdir()
    game_dir.mkdir()
    (manifests / "bad.item").write_text(
        json.dumps({"InstallLocation": str(game_dir), "LaunchExecutable": "../../AlanWake2.exe"}),
        encoding="utf-8",
    )
    before = _snapshot_tree(game_dir)
    assert gs.scan_epic_manifests(GAME_CATALOG, manifests_dir=manifests) == []

    (manifests / "bad.item").unlink()
    (manifests / "good.item").write_text(
        json.dumps({"InstallLocation": str(game_dir), "LaunchExecutable": "AlanWake2.exe "}),
        encoding="utf-8",
    )
    hits = gs.scan_epic_manifests(GAME_CATALOG, manifests_dir=manifests)
    assert len(hits) == 1 and hits[0].game_id == "alan_wake_2"
    assert hits[0].exe_found == "AlanWake2.exe" and _snapshot_tree(game_dir) == before


@allow_mock("WAIVER-043")
@pytest.mark.unit
def test_r2_game_scanner_vdf_redos_linear_time_drive_root_fanout_cap_and_epic_launch_exe(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catch F2+F8: O(N^2) VDF ReDoS, comment quote desync, drive-root scan, fan-out & Epic."""
    poison = r'\"' * 50_000
    steam_root = tmp_path / "steam"
    (steam_root / "steamapps").mkdir(parents=True)
    (steam_root / "steamapps" / "libraryfolders.vdf").write_text(poison, encoding="utf-8")

    t0 = time.perf_counter()
    assert gs._parse_top_level_vdf_kv(poison) == {}
    assert gs._parse_steam_library_dirs(steam_root) == [steam_root]
    assert (time.perf_counter() - t0) < 0.5

    commented = '"AppState"\n{\n // odd " quote\n "appid" "1091500"\n "installdir" "CP77"\n}'
    parsed = gs._parse_top_level_vdf_kv(commented)
    assert parsed["appid"] == "1091500" and parsed["installdir"] == "CP77"

    scandir_calls, real_scandir = 0, os.scandir

    def _spy_scandir(path: Any = ".") -> Any:
        nonlocal scandir_calls
        scandir_calls += 1
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _spy_scandir)
    assert gs._resolve_local_dir("C:\\") is None
    assert gs._resolve_local_dir(r"\??\UNC\MOCKBOARD\share") is None
    assert gs.scan_epic_manifests(GAME_CATALOG, manifests_dir=pathlib.Path("C:\\")) == []
    assert scandir_calls == 0

    fanout = tmp_path / "fanout"
    fanout.mkdir()
    for i in range(600):
        (fanout / f"d{i:03d}").mkdir()
    assert len(gs._resolve_safe_layout_dirs(fanout, ("*",))) <= gs._MAX_LAYOUT_SCAN_DIRS
    scandir_calls = 0
    gs._resolve_safe_layout_dirs(fanout, ("*", "*", "Win64"))
    assert scandir_calls <= gs._MAX_LAYOUT_SCAN_DIRS

    assert gs._validate_steam_installdir("CON") is None
    assert gs._validate_steam_installdir("sub/NUL") is None
    _assert_epic_launch_exe_and_readonly(tmp_path)


def _assert_remote_case_collision_rejected(tmp_path: pathlib.Path) -> None:
    base_games = json.dumps(load_json_resource("games_catalog.json")).encode()
    base_mods = json.dumps(load_json_resource("mods_catalog.json")).encode()
    base_guide = json.dumps(load_json_resource("buyers_guide.json")).encode()
    dup_mods = json.dumps([_sample_mod(id="DupMod"), _sample_mod(id="dupmod")]).encode()
    dup_games = json.dumps([
        _sample_game(id="DupGame", exe_names=["Dup1.exe"]),
        _sample_game(id="dupgame", exe_names=["Dup2.exe"]),
    ]).encode()

    async def _fetch_dup_mods(url: str, _max: int) -> bytes:
        if url.endswith("mods_catalog.json"):
            return dup_mods
        return base_games if url.endswith("games_catalog.json") else base_guide

    async def _fetch_dup_games(url: str, _max: int) -> bytes:
        if url.endswith("games_catalog.json"):
            return dup_games
        return base_mods if url.endswith("mods_catalog.json") else base_guide

    for fetcher in (_fetch_dup_mods, _fetch_dup_games):
        sync_mgr = CatalogManager(catalogs_dir=tmp_path, fetcher=fetcher)
        with pytest.raises(ValueError):
            asyncio.run(sync_mgr.sync_from_github())
    assert not (tmp_path / "synced_mods.json").exists()
    assert not (tmp_path / "synced_games.json").exists()


@pytest.mark.unit
def test_r2_catalog_case_colliding_mod_and_game_id_never_poisons_disk_or_bricks_startup(
    tmp_path: pathlib.Path,
) -> None:
    """Catch F1: case-colliding mod/game IDs poisoning user/synced JSON and bricking ModCatalog."""
    mod_catalog, detector = ModCatalog(), GameDetector()
    mgr = CatalogManager(
        catalogs_dir=tmp_path,
        on_games_changed=detector.update_catalog,
        on_mods_changed=mod_catalog.update_entries,
    )

    with pytest.raises(ValueError):
        mgr.upsert_user_mod(_sample_mod(id="AWALOL_DS5DONGLE"))
    assert not (tmp_path / "user_mods.json").exists()

    mgr.upsert_user_mod(_sample_mod(id="CustomMod"))
    with pytest.raises(ValueError):
        mgr.upsert_user_mod(_sample_mod(id="custommod"))
    mgr.upsert_user_game(_sample_game(id="CustomGame", exe_names=["CustomGame.exe"]))
    with pytest.raises(ValueError):
        mgr.upsert_user_game(_sample_game(id="customgame", exe_names=["CustomGame2.exe"]))
    with pytest.raises(ValueError):
        mgr.upsert_user_game(_sample_game(id="TLOU_PART_1", exe_names=["CustomGame3.exe"]))

    _assert_remote_case_collision_rejected(tmp_path)
    mgr.upsert_user_game(_sample_game(id="FollowUpGame", exe_names=["FollowUp.exe"]))
    mgr.reset_synced()
    ModCatalog().update_entries(CatalogManager(catalogs_dir=tmp_path).mods)


@allow_mock("WAIVER-043")
def _run_fetcher_with_chunks(
    monkeypatch: pytest.MonkeyPatch, chunks: list[bytes], *, fail_after_cap: bool = False
) -> tuple[bytes, dict[str, Any]]:
    captured: dict[str, Any] = {}
    resp = _FakeHttpResp(_FakeStreamContent(chunks, fail_after_cap=fail_after_cap))
    monkeypatch.setattr(
        aiohttp, "ClientSession", lambda **kw: _FakeHttpSession(resp, captured, **kw)
    )
    url = f"{DEFAULT_CATALOG_SYNC_BASE}/games_catalog.json"
    return asyncio.run(_default_https_fetcher(url, MAX_CATALOG_JSON_BYTES)), captured


@allow_mock("WAIVER-043")
@pytest.mark.unit
def test_r2_catalog_chunked_stream_cap_surrogate_guide_and_delete_game_hardening(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catch F9: chunked cap check before extend, surrogate/invalid guide & delete_user_game."""
    half = MAX_CATALOG_JSON_BYTES // 2
    body, captured = _run_fetcher_with_chunks(monkeypatch, [b"a" * half, b"b" * half])
    assert len(body) == MAX_CATALOG_JSON_BYTES
    assert captured["get_kwargs"]["allow_redirects"] is False
    assert captured["get_kwargs"]["auto_decompress"] is False
    assert captured["session_kwargs"]["trust_env"] is False
    hdrs = captured["session_kwargs"]["headers"]
    assert hdrs["Accept-Encoding"] == "identity"
    assert hdrs["User-Agent"] == f"DS5SenseLink-CatalogSync/{__version__}"

    with pytest.raises(ValueError, match="512 KiB"):
        _run_fetcher_with_chunks(
            monkeypatch, [b"a" * MAX_CATALOG_JSON_BYTES, b"x", b"y"], fail_after_cap=True
        )

    base_games = json.dumps(load_json_resource("games_catalog.json")).encode("utf-8")
    base_mods = json.dumps(load_json_resource("mods_catalog.json")).encode("utf-8")
    bad_guides = (
        b'{"revisions": [{"name": "\\ud800"}], "connection_plans": [{"id": "usb"}]}',
        b'{"revisions": [], "connection_plans": [{"id": "usb"}]}',
        b'{"revisions": [123], "connection_plans": [{"id": "usb"}]}',
    )
    for bad_raw in bad_guides:
        async def _bad_guide_fetch(url: str, _max: int, payload: bytes = bad_raw) -> bytes:
            if url.endswith("games_catalog.json"):
                return base_games
            return base_mods if url.endswith("mods_catalog.json") else payload

        sync_mgr = CatalogManager(catalogs_dir=tmp_path, fetcher=_bad_guide_fetch)
        with pytest.raises(ValueError):
            asyncio.run(sync_mgr.sync_from_github())
        assert not (tmp_path / "synced_buyers_guide.json").exists()

    mgr = CatalogManager(catalogs_dir=tmp_path)
    mgr.upsert_user_game(_sample_game(id="my_game", exe_names=["MyGame.exe"]))
    for bad_id in (None, 123, "my_game\n", "CON"):
        with pytest.raises(ValueError):
            mgr.delete_user_game(bad_id)  # type: ignore[arg-type]
    assert any(g.game_id == "my_game" for g in mgr.games)


@pytest.mark.unit
def test_r2_profile_store_windows_case_collision_and_file_as_dir_rejection(
    tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Catch F5: Windows case-colliding profile IDs overwriting disk & regular file as dir."""
    pdir = tmp_path / "profiles"
    store = ProfileStore(pdir)
    store.save(
        ProfileConfigModel(id="TestUser_Lab", name="TestUser Lab V1", lightbar_rgb=(10, 20, 30))
    )

    with pytest.raises(ValueError):
        store.save(ProfileConfigModel(id="testuser_lab", name="Collision", lightbar_rgb=(1, 1, 1)))
    with pytest.raises(ValueError):
        store.save(ProfileConfigModel(id="DEFAULT", name="Shadow", lightbar_rgb=(2, 2, 2)))

    with caplog.at_level("WARNING", logger="dualsense_bridge.core.profiles"):
        reloaded = ProfileStore(pdir)
    assert reloaded.get("TestUser_Lab").lightbar_rgb == (10, 20, 30)
    assert not [r for r in caplog.records if "Skipping invalid disk profile" in r.message]

    pdir2 = tmp_path / "profiles_shadow"
    pdir2.mkdir()
    (pdir2 / "DEFAULT.json").write_text(
        json.dumps({"id": "DEFAULT", "name": "Shadowed", "lightbar_rgb": [9, 9, 9]}),
        encoding="utf-8",
    )
    store2 = ProfileStore(pdir2)
    assert store2.get("default").lightbar_rgb == (0, 112, 243)
    with pytest.raises(KeyError):
        store2.get("DEFAULT")

    regular_file = tmp_path / "not_a_dir.json"
    regular_file.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        ProfileStore(regular_file)


def _assert_arbiter_cascade_ttls() -> None:
    arb = CommandArbiter()
    layers: tuple[tuple[Any, tuple[int, int, int], float], ...] = (
        ("GAME_PROFILE", (1, 1, 1), 5.0), ("AUDIO_TRIGGER", (2, 2, 2), 4.0),
        ("TELEMETRY", (3, 3, 3), 3.0), ("MANUAL_LAB", (4, 4, 4), 2.0),
        ("MOD_UDP", (5, 5, 5), 1.0),
    )
    for src, rgb, ttl in layers:
        arb.set_layer(src, OutputCommand(lightbar_rgb=rgb), ttl_seconds=ttl, now=100.0)

    expected = (
        (100.5, "MOD_UDP", (5, 5, 5), 6), (101.0, "MANUAL_LAB", (4, 4, 4), 5),
        (102.0, "TELEMETRY", (3, 3, 3), 4), (103.0, "AUDIO_TRIGGER", (2, 2, 2), 3),
        (104.0, "GAME_PROFILE", (1, 1, 1), 2), (105.0, "DEFAULT", (0, 112, 243), 1),
    )
    for ts, src_name, rgb, count in expected:
        res = arb.resolve(now=ts)
        assert res.active_source == src_name and res.command.lightbar_rgb == rgb
        assert len(res.active_layers) == count


def _assert_explicit_led_wire_bit() -> None:
    base = OutputCommand(led_brightness=LedBrightness.LOW)
    m1 = merge_output_commands(
        base, OutputCommand(led_brightness=LedBrightness.HIGH, explicit_led_brightness=True)
    )
    m2 = merge_output_commands(
        base, OutputCommand(led_brightness=LedBrightness.HIGH), explicit_led_brightness=True
    )
    arb, arb2 = CommandArbiter(), CommandArbiter()
    arb.set_layer("DEFAULT", base)
    arb.set_layer(
        "MANUAL_LAB", OutputCommand(led_brightness=LedBrightness.HIGH), explicit_led_brightness=True
    )
    arb2.set_layer("DEFAULT", base)
    arb2.update_layer(
        "MANUAL_LAB", OutputCommand(led_brightness=LedBrightness.HIGH, explicit_led_brightness=True)
    )
    for cmd in (m1, m2, arb.resolve().command, arb2.resolve().command):
        assert cmd.player_leds is None and cmd.led_brightness == LedBrightness.HIGH
        assert (build_usb_output_report(cmd)[39] & 0x01) == 0x01


@pytest.mark.unit
def test_r2_arbiter_6_layer_full_cascade_explicit_led_wire_bit_and_unofficial_firewall() -> None:
    """Catch F6: 6-layer cascade, explicit_led_brightness wire bit & unofficial trigger firewall."""
    _assert_arbiter_cascade_ttls()
    _assert_explicit_led_wire_bit()

    bow = TriggerEffect(mode="bow", position=1, end_position=6, strength=5, snap_force=6)
    gallop = TriggerEffect(
        mode="galloping", position=2, end_position=7, first_foot=2, second_foot=5, frequency=10
    )
    machine = TriggerEffect(
        mode="machine", position=2, end_position=7, amplitude_a=3, amplitude_b=6,
        frequency=20, period=3,
    )
    feedback = TriggerEffect(mode="feedback", position=2, strength=4)

    arb = CommandArbiter()
    for illegal in (bow, gallop, machine):
        with pytest.raises(UnsafeTriggerOpcodeError):
            arb.set_layer("AUDIO_TRIGGER", OutputCommand(left_trigger=illegal))
        with pytest.raises(UnsafeTriggerOpcodeError):
            arb.update_layer("AUDIO_TRIGGER", OutputCommand(right_trigger=illegal))

    arb.set_layer("DEFAULT", OutputCommand(right_trigger=bow, allow_unofficial_triggers=True))
    arb.set_layer(
        "AUDIO_TRIGGER", OutputCommand(left_trigger=feedback, allow_unofficial_triggers=False)
    )
    assert len(build_usb_output_report(arb.resolve().command)) == 48

    bad_cmd = OutputCommand(left_trigger=bow, allow_unofficial_triggers=False)
    with pytest.raises(UnsafeTriggerOpcodeError):
        arb.set_layer("MANUAL_LAB", bad_cmd)
    with pytest.raises(UnsafeTriggerOpcodeError):
        arb.select_default_profile(bad_cmd, label="illegal")


def _run_barrier_disable_race(tmp_path: pathlib.Path) -> None:
    entered, disabled = threading.Barrier(2), threading.Barrier(2)

    class _BarrierProbe:
        def get_foreground_exe(self) -> str | None:
            entered.wait(timeout=5.0)
            disabled.wait(timeout=5.0)
            return "tlou-i.exe"

    engine = DualSenseWorkbenchEngine(
        MockDualSenseTransport(), profile_dir=tmp_path / "profiles",
        game_detector=GameDetector(probe=_BarrierProbe()), explicit_mock=True,
    )
    engine.set_connection_policy(simulated_connection_mode="usb")
    errors: list[BaseException] = []

    def _disabler() -> None:
        try:
            entered.wait(timeout=5.0)
            engine.set_auto_profile_enabled(False)
            disabled.wait(timeout=5.0)
        except BaseException as exc:
            errors.append(exc)

    t = threading.Thread(target=_disabler)
    t.start()
    try:
        engine.tick(now=10.0)
    finally:
        t.join(timeout=5.0)
    assert errors == []
    arb_snap = engine.get_snapshot()["arbitration"]
    assert arb_snap["yield_active"] is False and arb_snap["active_game"] is None


@pytest.mark.unit
def test_r2_yield_policy_auto_profile_disable_toctou_cross_telemetry_clear_and_dict_rejection(
    tmp_path: pathlib.Path,
) -> None:
    """Catch F4: stuck-yield TOCTOU on disable, Forza->F1_25 telemetry bleed & dict rejection."""
    _run_barrier_disable_race(tmp_path)

    arbiter = CommandArbiter()
    policy = YieldPolicyController(
        flush_lock=threading.Lock(), profiles=ProfileStore(tmp_path / "p2"), arbiter=arbiter,
        on_enter_yield=lambda: None, set_live_paused=lambda _p, _r: None,
        is_live_running=lambda: False, mute_usb_speaker=lambda: None,
    )
    det = GameDetector()
    forza = det.get_by_id("forza_horizon_5")
    f1_25, tlou1 = det.get_by_id("f1_25"), det.get_by_id("tlou_part_1")
    assert forza is not None and f1_25 is not None and tlou1 is not None

    policy.sync_foreground_game("forzahorizon5.exe", forza, connection_mode="usb", now=1.0)
    arbiter.set_layer("TELEMETRY", OutputCommand(lightbar_rgb=(255, 0, 0)), ttl_seconds=None)
    assert "TELEMETRY" in arbiter.resolve().active_layers
    policy.sync_foreground_game("f1_25.exe", f1_25, connection_mode="usb", now=2.0)
    assert "TELEMETRY" not in arbiter.resolve().active_layers
    policy.set_auto_profile_enabled(False)
    res = policy.sync_foreground_game("tlou-i.exe", tlou1, connection_mode="usb", now=3.0)
    assert res == (False, False) and policy.yield_active is False
    with pytest.raises(ValueError):
        validate_direct_hid_yield_games({"tlou_part_1": False})


def _assert_off_loop_broadcast_stress() -> None:
    stress_b = SnapshotBroadcaster(maxsize=2)
    q_off = stress_b.subscribe()
    errors: list[BaseException] = []
    barrier = threading.Barrier(4)

    def _spammer(tid: int) -> None:
        try:
            barrier.wait(timeout=5.0)
            for i in range(100):
                stress_b.broadcast({"t": tid, "i": i})
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_spammer, args=(n,)) for n in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=5.0)
    assert errors == [] and q_off.qsize() <= 2


@allow_mock("WAIVER-043")
def _assert_closed_loop_pruned_without_deepcopy(monkeypatch: pytest.MonkeyPatch) -> None:
    closed_b = SnapshotBroadcaster(maxsize=4)
    loop = asyncio.new_event_loop()
    try:
        async def _sub_in_loop() -> asyncio.Queue[dict[str, Any]]:
            return closed_b.subscribe()

        loop.run_until_complete(_sub_in_loop())
    finally:
        loop.close()

    deepcopy_calls, real_deepcopy = 0, copy.deepcopy

    def _spy_deepcopy(obj: Any) -> Any:
        nonlocal deepcopy_calls
        deepcopy_calls += 1
        return real_deepcopy(obj)

    monkeypatch.setattr(copy, "deepcopy", _spy_deepcopy)
    closed_b.broadcast({"k": "v"})
    assert deepcopy_calls == 0 and len(closed_b) == 0


@allow_mock("WAIVER-043")
@pytest.mark.unit
def test_r2_subscribers_maxsize_bounds_sync_subscribe_async_wakeup_and_off_loop_concurrency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catch F7: bad maxsize, sync-subscribe wakeup stall, off-loop race & closed-loop deepcopy."""
    for bad in (0, -1, True, False, "16"):
        with pytest.raises(ValueError):
            SnapshotBroadcaster(maxsize=bad)  # type: ignore[arg-type]

    broadcaster = SnapshotBroadcaster(maxsize=4)
    sync_q = broadcaster.subscribe()
    payload_src: dict[str, Any] = {"nested": [1, 2]}
    ready = threading.Event()

    async def _consumer() -> dict[str, Any]:
        task = asyncio.create_task(sync_q.get())
        await asyncio.sleep(0)
        ready.set()
        return await asyncio.wait_for(task, timeout=2.0)

    def _worker() -> None:
        assert ready.wait(timeout=2.0)
        broadcaster.broadcast(payload_src)
        payload_src["nested"].append(999)

    w = threading.Thread(target=_worker)
    w.start()
    try:
        received = asyncio.run(_consumer())
    finally:
        w.join(timeout=2.0)
    assert received == {"nested": [1, 2]}
    broadcaster.unsubscribe(sync_q)

    _assert_off_loop_broadcast_stress()
    _assert_closed_loop_pruned_without_deepcopy(monkeypatch)


@pytest.mark.unit
def test_r2_recorder_control_bidi_whitespace_rejection_and_utf8_byte_cap() -> None:
    """Catch F10: blank/control/BiDi recording names & notes, and >2 MiB ASCII/UTF-8 payloads."""
    for bad_name in ("   ", "\x00", "a\r\nb", "a\x85b", "rtl\u202e", "ls\u2028"):
        with pytest.raises(ValidationError):
            TriggerRecording(name=bad_name)

    for bad_note in ("\x00", "line\r\nbreak", "nel\x85", "bidi\u202e", "ls\u2028", "lri\u2066"):
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, note=bad_note)

    rec = SessionRecorder()
    with pytest.raises(ValueError):
        rec.start("bad\u202e\x00")
    assert rec.start("   ", now=1.0) == "session"
    frame = rec.capture(OutputCommand(), note="clean\u202e\x00note", now=1.1)
    assert frame is not None and frame.note == "cleannote"

    ascii_over = " " * (MAX_RECORDING_JSON_BYTES + 1)
    utf8_over = "\u00e9" * (MAX_RECORDING_JSON_BYTES // 2 + 16)
    assert len(utf8_over) < MAX_RECORDING_JSON_BYTES
    assert len(utf8_over.encode("utf-8")) > MAX_RECORDING_JSON_BYTES
    with pytest.raises(ValueError):
        TriggerRecording.from_json(ascii_over)
    with pytest.raises(ValueError):
        TriggerRecording.from_json(utf8_over)


def _make_fake_win32_libs(image_path: str) -> tuple[Any, Any]:
    def _get_pid(_hwnd: int, pid_ptr: Any) -> int:
        pid_ptr._obj.value = 1234
        return 1

    exe_name = pathlib.PureWindowsPath(image_path).name

    def _first(_snap: int, entry_ptr: Any) -> int:
        entry_ptr._obj.th32ProcessID = 1234
        entry_ptr._obj.szExeFile = exe_name
        return 1

    user32 = types.SimpleNamespace(
        GetForegroundWindow=lambda: 42, GetWindowThreadProcessId=_get_pid
    )
    kernel32 = types.SimpleNamespace(
        CreateToolhelp32Snapshot=lambda _f, _p: 99,
        Process32FirstW=_first,
        Process32NextW=lambda _s, _e: 0,
        CloseHandle=lambda _h: 1,
    )
    return user32, kernel32


@allow_mock("WAIVER-043")
def _assert_data_loader_depth_and_isolation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = load_json_resource("buyers_guide.json")
    original["revisions"].append({"mutated": True})
    fresh_revs = load_json_resource("buyers_guide.json")["revisions"]
    assert all("mutated" not in item for item in fresh_revs)

    def _boom_loads(*_a: Any, **_kw: Any) -> Any:
        raise RecursionError("max depth")

    data_mod._load_json_path_cached.cache_clear()
    monkeypatch.setattr(json, "loads", _boom_loads)
    with pytest.raises(ValueError, match="nesting limit"):
        load_json_resource("buyers_guide.json")
    monkeypatch.setattr(data_mod, "data_file", lambda _name: tmp_path / "missing.json")
    with pytest.raises(ValueError, match="nesting limit"):
        load_json_resource("buyers_guide.json")
    data_mod._load_json_path_cached.cache_clear()


@allow_mock("WAIVER-043")
@pytest.mark.unit
def test_r2_game_catalog_entry_immutability_bidi_degenerate_exe_and_data_loader_depth(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Catch F11+F12: mutable catalog lists, BiDi/degenerate exe, Windows path & RecursionError."""
    entry = GameCatalogEntry.model_validate(
        {
            "id": "imm_game", "title": "Immutable Game",
            "exe_names": ["ImmGame.exe"], "recommended_mods": ["mod_a"],
        }
    )
    assert isinstance(entry.exe_names, tuple) and isinstance(entry.recommended_mods, tuple)

    for bad_payload in (
        {"id": "g1", "title": "Bad Exe", "exe_names": [". .exe"]},
        {"id": "g1", "title": "BiDi\u202eTitle", "exe_names": ["Valid.exe"]},
        {"id": "g1", "title": "Valid", "exe_names": ["Valid.exe"], "notes": "sep\u2028here"},
        {"id": "g1", "title": "Valid", "exe_names": ["Valid.exe"], "notes": "par\u2029here"},
    ):
        with pytest.raises(ValidationError):
            GameCatalogEntry.model_validate(bad_payload)

    meta = GameMetadata(
        game_id="mut_game", title="Mut", exe_names=("MutGame.exe",),
        profile_id="default", native_dualsense_usb=False, native_dualsense_bt=False, notes="",
    )
    mutable_list: list[GameMetadata] = [meta]
    det = GameDetector(catalog=())
    det.update_catalog(mutable_list)
    mutable_list.clear()
    assert len(det.catalog) == 1 and det.get_by_id("mut_game") == meta

    probe = WindowsProcessProbe(
        libs=_make_fake_win32_libs(r"C:\Program Files\TestGame\Cyberpunk2077.exe")
    )
    assert probe.get_foreground_exe() == "cyberpunk2077.exe"
    _assert_data_loader_depth_and_isolation(tmp_path, monkeypatch)


@allow_mock("WAIVER-043")
@pytest.mark.unit
def test_w3_fix02_game_detector_win32_fg_libs_winmode(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes

    from dualsense_bridge.core import game_detector as gd

    calls: list[tuple[str, bool, int]] = []

    class _DummyFn:
        argtypes: Any = None
        restype: Any = None

    class _DummyDll:
        def __getattr__(self, item: str) -> Any:
            fn = _DummyFn()
            setattr(self, item, fn)
            return fn

    def _fake_win_dll(name: str, *, use_last_error: bool = False, winmode: int = 0) -> Any:
        calls.append((name, use_last_error, winmode))
        return _DummyDll()

    gd._get_win32_fg_libs.cache_clear()
    try:
        monkeypatch.setattr(ctypes, "WinDLL", _fake_win_dll, raising=False)
        u32, k32 = gd._get_win32_fg_libs()
        assert u32 is not None and k32 is not None
        assert calls == [
            ("user32", True, 0x00000800),
            ("kernel32", True, 0x00000800),
        ]
    finally:
        gd._get_win32_fg_libs.cache_clear()


@pytest.mark.unit
def test_w3_fix03_ntfs_ads_and_trailing_dot_space_guards(tmp_path: pathlib.Path) -> None:
    normal = tmp_path / "normal.json"
    assert fg._has_ads_segment(normal) is False
    assert fg.is_symlink_or_reparse(normal) is False
    fg.atomic_write_bytes(normal, b'{"ok":true}')
    assert fg.read_bounded_regular_bytes(normal, max_bytes=128) == b'{"ok":true}'

    ads_paths = (
        pathlib.Path("C:file.txt"),
        pathlib.Path(r"C:\dir\target.json:hidden"),
        pathlib.Path("target.json:hidden"),
        pathlib.Path(r"dir:ads\file.json"),
        tmp_path / "target.json:hidden",
        tmp_path / "dir:ads" / "file.json",
    )
    for bad in ads_paths:
        assert fg._has_ads_segment(bad) is True, f"ADS not detected: {bad!r}"
        assert fg.is_symlink_or_reparse(bad) is True
        assert fg.has_symlink_or_mount_ancestor(bad) is True
        with pytest.raises(ValueError):
            fg.refuse_symlink_or_reparse(bad)
        with pytest.raises(ValueError):
            fg.read_bounded_regular_bytes(bad, max_bytes=128)
        with pytest.raises(ValueError):
            fg.atomic_write_bytes(bad, b"x")

    assert fg.has_reparse_segment(tmp_path, pathlib.Path("target.json:hidden")) is True
    assert fg.has_reparse_segment(tmp_path, pathlib.Path("dir:ads") / "file.json") is True

    # Trailing dots/spaces & empty filename refused BEFORE creating any temp file
    for bad_dest in (
        tmp_path / "profile.json.",
        tmp_path / "profile.json ",
        tmp_path / "...",
        tmp_path / " . ",
        pathlib.Path(tmp_path.anchor),
    ):
        with pytest.raises(ValueError):
            fg.atomic_write_bytes(bad_dest, b"{}")
    assert list(tmp_path.rglob("*.tmp")) == []


@allow_mock("WAIVER-043")
@pytest.mark.unit
def test_w3_fix10_fs_guard_hardening_coverage(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "data.json"
    target.write_bytes(b"hello")
    subdir = tmp_path / "sub"
    subdir.mkdir()

    # 1. _stat_is_symlink_or_reparse S_ISLNK branch + is_symlink True / FNF / fail-closed OSError
    assert fg._stat_is_symlink_or_reparse(_make_fake_stat(mode=stat.S_IFLNK)) is True
    monkeypatch.setattr(pathlib.Path, "is_symlink", lambda _self: True)
    assert fg.is_symlink_or_reparse(target) is True
    monkeypatch.setattr(
        pathlib.Path, "is_symlink", lambda _self: (_ for _ in ()).throw(FileNotFoundError())
    )
    assert fg.is_symlink_or_reparse(target) is False
    monkeypatch.setattr(
        pathlib.Path, "is_symlink", lambda _self: (_ for _ in ()).throw(PermissionError("denied"))
    )
    assert fg.is_symlink_or_reparse(target) is True
    monkeypatch.undo()

    # 2. has_symlink_or_mount_ancestor UNC/empty parts + has_reparse_segment root short-circuit
    monkeypatch.setattr(os.path, "abspath", lambda _p: r"\\SERVER\Share\file.json")
    assert fg.has_symlink_or_mount_ancestor(pathlib.Path("rel.json")) is True
    monkeypatch.setattr(os.path, "abspath", lambda _p: "")
    assert fg.has_symlink_or_mount_ancestor(pathlib.Path("rel.json")) is False
    monkeypatch.undo()

    monkeypatch.setattr(fg, "is_symlink_or_reparse", lambda p: p == tmp_path)
    assert fg.has_reparse_segment(tmp_path, pathlib.Path("data.json")) is True
    monkeypatch.undo()

    # 3. _lstat_regular_bounded: non-regular dir + second-lstat symlink race
    with pytest.raises(ValueError, match="non-regular"):
        fg.read_bounded_regular_bytes(subdir, max_bytes=1024)
    orig_lstat = os.lstat
    lstat_calls = {"n": 0}

    def _race_lstat(p: Any) -> Any:
        if pathlib.Path(os.path.abspath(p)) == target:
            lstat_calls["n"] += 1
            if lstat_calls["n"] >= 3:
                return _make_fake_stat(mode=stat.S_IFLNK)
        return orig_lstat(p)

    monkeypatch.setattr(os, "lstat", _race_lstat)
    with pytest.raises(ValueError, match="symlink or junction"):
        fg.read_bounded_regular_bytes(target, max_bytes=1024)
    monkeypatch.undo()

    # 4. read_bounded_regular_bytes: fd-verified non-regular, dev/ino swap, fstat oversize,
    #    fd close on BaseException, and concurrent file growth > max_bytes
    real_st = os.lstat(target)
    closed_fds: list[int] = []
    orig_close = os.close

    def _spy_close(fd: int) -> None:
        closed_fds.append(fd)
        orig_close(fd)

    monkeypatch.setattr(os, "close", _spy_close)
    monkeypatch.setattr(
        os, "fstat", lambda _fd: _make_fake_stat(mode=stat.S_IFDIR)
    )
    with pytest.raises(ValueError, match="non-regular"):
        fg.read_bounded_regular_bytes(target, max_bytes=1024)
    assert len(closed_fds) == 1

    monkeypatch.setattr(
        os,
        "fstat",
        lambda _fd: _make_fake_stat(
            mode=stat.S_IFREG,
            dev=(real_st.st_dev or 1) + 99,
            ino=(real_st.st_ino or 1) + 99,
            size=5,
        ),
    )
    with pytest.raises(OSError, match="replaced concurrently"):
        fg.read_bounded_regular_bytes(target, max_bytes=1024)
    after_replace_closes = len(closed_fds)
    assert after_replace_closes >= 2

    monkeypatch.setattr(
        os,
        "fstat",
        lambda _fd: _make_fake_stat(
            mode=stat.S_IFREG, dev=real_st.st_dev, ino=real_st.st_ino, size=9999
        ),
    )
    with pytest.raises(ValueError, match="exceeds"):
        fg.read_bounded_regular_bytes(target, max_bytes=10)
    assert len(closed_fds) == after_replace_closes + 1

    monkeypatch.setattr(os, "fstat", lambda _fd: real_st)
    monkeypatch.setattr(
        os, "fdopen", lambda _fd, _mode: (_ for _ in ()).throw(KeyboardInterrupt("boom"))
    )
    with pytest.raises(KeyboardInterrupt, match="boom"):
        fg.read_bounded_regular_bytes(target, max_bytes=1024)
    assert len(closed_fds) == after_replace_closes + 2
    monkeypatch.undo()

    # Concurrent file growth between fstat and read()
    growing = tmp_path / "growing.bin"
    growing.write_bytes(b"0123456789ABCDEF")
    grow_st = os.lstat(growing)
    small_st = _make_fake_stat(mode=stat.S_IFREG, dev=grow_st.st_dev, ino=grow_st.st_ino, size=4)

    def _small_lstat(p: Any) -> Any:
        return small_st if pathlib.Path(os.path.abspath(p)) == growing else orig_lstat(p)

    monkeypatch.setattr(os, "lstat", _small_lstat)
    monkeypatch.setattr(os, "fstat", lambda _fd: small_st)
    with pytest.raises(ValueError, match="exceeds"):
        fg.read_bounded_regular_bytes(growing, max_bytes=8)
    monkeypatch.undo()

    # 5. read_bounded_regular_text patched Path.read_text branch (ok + oversize)
    monkeypatch.setattr(pathlib.Path, "read_text", lambda _self, **_kw: "small")
    assert fg.read_bounded_regular_text(target, max_bytes=16) == "small"
    monkeypatch.setattr(pathlib.Path, "read_text", lambda _self, **_kw: "x" * 64)
    with pytest.raises(ValueError, match="exceeds"):
        fg.read_bounded_regular_text(target, max_bytes=16)
    monkeypatch.undo()

    # 6. atomic_write_bytes tmp fd close on error when os.fdopen fails
    tmp_closed: list[int] = []

    def _spy_tmp_close(fd: int) -> None:
        tmp_closed.append(fd)
        orig_close(fd)

    monkeypatch.setattr(os, "close", _spy_tmp_close)
    monkeypatch.setattr(
        os, "fdopen", lambda _fd, _mode: (_ for _ in ()).throw(OSError("fdopen fail"))
    )
    with pytest.raises(OSError, match="fdopen fail"):
        fg.atomic_write_bytes(tmp_path / "fail.json", b"abc")
    assert len(tmp_closed) == 1
    assert list(tmp_path.glob("*.tmp")) == []
    monkeypatch.undo()

    # 7. check_json_depth primitive root & depth exceeded
    fg.check_json_depth(42, max_depth=2)
    with pytest.raises(ValueError, match="maximum nesting depth"):
        fg.check_json_depth([[[1]]], max_depth=2)


@pytest.mark.unit
def test_w3_fix06_fix10_recorder_foreign_closed_loop_yield_and_cancel() -> None:
    import asyncio
    import threading

    from dualsense_bridge.core.recorder import (
        RecordingFrame,
        RecordingReplayer,
        SessionRecorder,
        TriggerRecording,
        replay_recording_frames,
    )

    # SessionRecorder.load invalid type
    with pytest.raises(ValueError, match="Expected TriggerRecording"):
        SessionRecorder().load("not-a-recording")  # type: ignore[arg-type]

    # FIX-06: cancel_all safely discards closed-loop & foreign-loop tasks while cancelling local
    replayer = RecordingReplayer()

    # Create a pending task attached to a CLOSED event loop (close coro after loop close -> 0 warns)
    closed_loop = asyncio.new_event_loop()
    closed_coro = asyncio.sleep(60)
    closed_task: asyncio.Task[object] = closed_loop.create_task(closed_coro)
    closed_loop.close()
    closed_coro.close()

    # Create a pending task attached to a FOREIGN still-open event loop on a worker thread
    foreign_ready = threading.Event()
    foreign_stop = threading.Event()
    foreign_holder: list[tuple[asyncio.AbstractEventLoop, asyncio.Task[object]]] = []

    def _foreign_worker() -> None:
        floop = asyncio.new_event_loop()
        asyncio.set_event_loop(floop)
        ftask: asyncio.Task[object] = floop.create_task(asyncio.sleep(60))
        foreign_holder.append((floop, ftask))
        foreign_ready.set()
        foreign_stop.wait(timeout=5.0)
        ftask.cancel()
        floop.run_until_complete(asyncio.gather(ftask, return_exceptions=True))
        floop.close()

    fthread = threading.Thread(target=_foreign_worker, daemon=True)
    fthread.start()
    assert foreign_ready.wait(timeout=2.0)

    async def _run_cancel_and_replay_oracles() -> None:
        _, foreign_task = foreign_holder[0]
        local_task: asyncio.Task[object] = asyncio.create_task(asyncio.sleep(60))
        done_task: asyncio.Task[object] = asyncio.create_task(asyncio.sleep(0))
        await done_task
        replayer._tasks.update({closed_task, foreign_task, local_task, done_task})

        await replayer.cancel_all()
        assert local_task.cancelled()
        assert replayer._tasks == set()

        # FIX-10: replay_recording_frames mid-replay yield break
        rec = TriggerRecording(
            name="yield_break",
            frames=(
                RecordingFrame(offset_ms=0, motor_left=40),
                RecordingFrame(offset_ms=10, motor_left=80),
            ),
        )
        yield_flag = {"v": False}
        cleaned: list[str] = []

        async def _apply_and_flip(_cmd: Any, _label: str) -> None:
            yield_flag["v"] = True

        async def _clean(label: str) -> None:
            cleaned.append(label)

        played = await replay_recording_frames(
            rec,
            speed=10.0,
            is_yielding=lambda: yield_flag["v"],
            apply_frame=_apply_and_flip,
            cleanup=_clean,
        )
        assert played == 1 and len(cleaned) == 1

        # FIX-10: RecordingReplayer.replay CancelledError triggers sync motor-stop fallback
        sync_flushes: list[str] = []

        async def _cancel_on_cleanup(_note: str) -> bytes:
            raise asyncio.CancelledError

        async def _ok_flush(_note: str) -> bytes:
            return b"\x02"

        def _sync_flush(note: str) -> bytes:
            sync_flushes.append(note)
            return b"\x02"

        cancel_rec = TriggerRecording(
            name="cancel_fb", frames=(RecordingFrame(offset_ms=0, motor_left=50),)
        )
        with pytest.raises(asyncio.CancelledError):
            await replayer.replay(
                cancel_rec,
                speed=1.0,
                is_yielding=lambda: False,
                set_manual_layer=lambda _cmd, _lbl: None,
                clear_manual_if_label=lambda _lbl: True,
                are_motors_active=lambda: True,
                flush_async=_ok_flush,
                flush_async_safe=_cancel_on_cleanup,
                flush_sync_safe=_sync_flush,
            )
        assert len(sync_flushes) == 1 and sync_flushes[0].endswith(":stop")

    try:
        asyncio.run(_run_cancel_and_replay_oracles())
    finally:
        foreign_stop.set()
        fthread.join(timeout=3.0)
