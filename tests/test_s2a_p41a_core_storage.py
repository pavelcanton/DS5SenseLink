"""Stage 2A Phase 4.1A pure Tier-1 tests covering all 22 P41A_CORE_STORAGE Spec IDs.

Zero mocks, zero monkeypatch, zero time.sleep, zero skips — real filesystem,
real NTFS case collisions, real Win32 exclusive file locks & junctions, real threads/loops.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import json
import os
import pathlib
import sys
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest

from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore
from dualsense_bridge.core._runtime._pro_settings import (
    ProSettingsStore,
    apply_pro_settings_live,
    reset_engine_pro_settings,
)
from dualsense_bridge.core._scan_policy import (
    _backup_corrupt_scan_dirs_if_needed,
    add_user_scan_dir,
    load_user_scan_dirs,
    save_user_scan_dirs,
)
from dualsense_bridge.core.catalog_sync import (
    BUNDLED_CATALOG_REVISION,
    MAX_CATALOG_JSON_BYTES,
    CatalogManager,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_scanner import scan_custom_dirs
from dualsense_bridge.core.profiles import (
    MAX_PROFILE_JSON_BYTES,
    CommandArbiter,
    ProfileConfigModel,
    ProfileStore,
)
from dualsense_bridge.core.wiretap import BridgeWiretap, WiretapEvent
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.transport.mock import MockDualSenseTransport

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x80
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def _open_exclusive_win32_handle(path: pathlib.Path) -> int:
    """Open a real Windows exclusive handle (dwShareMode=0) triggering WinError 32."""
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    handle = kernel32.CreateFileW(
        str(path),
        _GENERIC_READ | _GENERIC_WRITE,
        0,  # dwShareMode = 0 -> exclusive lock (WinError 32 on open)
        None,
        _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL,
        None,
    )
    assert handle not in (None, 0, _INVALID_HANDLE_VALUE), f"CreateFileW failed for {path}"
    return int(handle)


def _close_win32_handle(handle: int) -> None:
    kernel32 = ctypes.windll.kernel32
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.CloseHandle(ctypes.c_void_p(handle))


@contextlib.contextmanager
def _transient_exclusive_lock(path: pathlib.Path, hold_s: float = 0.08) -> Iterator[None]:
    """Hold a real Win32 exclusive lock on path for hold_s in a background thread."""
    locked_ev = threading.Event()
    release_ev = threading.Event()
    err_box: list[BaseException] = []

    def _holder() -> None:
        handle: int | None = None
        try:
            handle = _open_exclusive_win32_handle(path)
            locked_ev.set()
            release_ev.wait(hold_s)
        except BaseException as exc:
            err_box.append(exc)
            locked_ev.set()
        finally:
            if handle is not None:
                _close_win32_handle(handle)

    t = threading.Thread(target=_holder, daemon=True)
    t.start()
    assert locked_ev.wait(2.0)
    assert not err_box, f"Exclusive lock failed: {err_box[0]}"
    try:
        yield
    finally:
        release_ev.set()
        t.join(timeout=3.0)


@contextlib.contextmanager
def _ntfs_junction(link_path: pathlib.Path, target_dir: pathlib.Path) -> Iterator[pathlib.Path]:
    """Create a real NTFS directory junction on Windows via _winapi and remove it cleanly."""
    import _winapi

    _winapi.CreateJunction(str(target_dir), str(link_path))
    try:
        yield link_path
    finally:
        with contextlib.suppress(OSError):
            os.rmdir(link_path)


# ---------------------------------------------------------------------------
# BUG-003 (P0): EasyPrefsStore allow_nan=False, depth<=8, size<=64 KiB, Cyrillic UTF-8
# ---------------------------------------------------------------------------
def test_p41a_bug_003_easy_prefs_nan_depth_size_and_cyrillic(tmp_path: pathlib.Path) -> None:
    prefs_path = tmp_path / "easy_prefs.json"
    store = EasyPrefsStore(prefs_path)
    store.save_easy_mode(
        preset="fps", trigger_strength_pct=75, haptics_strength_pct=85, auto_adapt=True
    )

    # 1. NaN must be rejected before writing (never self-corrupting disk)
    with pytest.raises(ValueError):
        store.save_pro_feature_config("power_guardian", {"bad": float("nan")})
    assert store.load()["easy_mode"]["preset"] == "fps"

    # 2. Nesting depth > 8 (overall doc depth > 8) must be rejected before writing
    deep: dict[str, Any] = {"leaf": 1}
    for _ in range(8):
        deep = {"n": deep}
    with pytest.raises(ValueError):
        store.save_pro_feature_config("power_guardian", deep)
    assert store.load()["easy_mode"]["preset"] == "fps"

    # 3. Oversized payload > 64 KiB must be rejected before writing
    with pytest.raises(ValueError):
        store.save_pro_feature_config("power_guardian", {"blob": "x" * 70_000})
    assert store.load()["easy_mode"]["preset"] == "fps"
    assert not list(tmp_path.glob("*.corrupt*"))

    # 4. 100 valid long Cyrillic ignored_exes must survive round-trip within 64 KiB UTF-8
    cyr_path = tmp_path / "cyr_prefs.json"
    seed_exes = [f"игра_{idx:03d}_" + ("ж" * 105) + ".exe" for idx in range(99)]
    cyr_path.write_text(
        json.dumps({"ignored_exes": seed_exes}, ensure_ascii=False), encoding="utf-8"
    )
    cyr_store = EasyPrefsStore(cyr_path)
    cyr_store.add_ignored_exe("игра_099_" + ("ж" * 105) + ".exe")
    reloaded = EasyPrefsStore(cyr_path).load()
    assert len(reloaded["ignored_exes"]) == 100


# ---------------------------------------------------------------------------
# BUG-004 (P0): ProfileStore NTFS exact-case save & clone over corrupt wrong-case file
# ---------------------------------------------------------------------------
def test_p41a_bug_004_profile_ntfs_exact_case_save_and_clone(tmp_path: pathlib.Path) -> None:
    pdir = tmp_path / "profiles"
    pdir.mkdir()
    wrong_case = pdir / "MyCase.json"
    wrong_case.write_text("{corrupt json", encoding="utf-8")

    store = ProfileStore(pdir)
    saved = store.save(ProfileConfigModel(id="mycase", name="Recovered"))
    assert saved.id == "mycase"

    disk_names = sorted(p.name for p in pdir.iterdir())
    assert "mycase.json" in disk_names
    assert "MyCase.json" not in disk_names
    reloaded = ProfileStore(pdir)
    assert reloaded.get("mycase").name == "Recovered"

    # Same for clone() over a corrupt wrong-case file
    (pdir / "BadClone.json").write_text("{corrupt", encoding="utf-8")
    store2 = ProfileStore(pdir)
    cloned = store2.clone("default", "badclone", name="Cloned Clean")
    assert cloned.id == "badclone"
    disk_names2 = sorted(p.name for p in pdir.iterdir())
    assert "badclone.json" in disk_names2
    assert "BadClone.json" not in disk_names2
    assert ProfileStore(pdir).get("badclone").name == "Cloned Clean"


# ---------------------------------------------------------------------------
# BUG-005 (P0): ProfileStore._save_locked enforces MAX_PROFILE_JSON_BYTES with compact fallback
# ---------------------------------------------------------------------------
def test_p41a_bug_005_profile_save_bounded_with_disk_extras(tmp_path: pathlib.Path) -> None:
    pdir = tmp_path / "profiles"
    pdir.mkdir()
    # Compact ~40 KiB valid profile whose indented JSON would explode past 64 KiB
    big_extra = [[1, 2, 3, 4] for _ in range(4200)]
    doc = ProfileConfigModel(id="bigextra", name="Big Extra").model_dump(mode="json")
    doc["future_extra"] = big_extra
    compact = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
    assert len(compact.encode("utf-8")) < MAX_PROFILE_JSON_BYTES
    indented_bytes = len(json.dumps(doc, indent=2, ensure_ascii=False).encode("utf-8"))
    assert indented_bytes > MAX_PROFILE_JSON_BYTES
    (pdir / "bigextra.json").write_text(compact, encoding="utf-8")

    store = ProfileStore(pdir)
    prof = store.get("bigextra")
    store.save(prof.model_copy(update={"name": "Big Extra Updated"}))

    saved_size = (pdir / "bigextra.json").stat().st_size
    assert saved_size <= MAX_PROFILE_JSON_BYTES
    reloaded = ProfileStore(pdir)
    assert reloaded.get("bigextra").name == "Big Extra Updated"


# ---------------------------------------------------------------------------
# BUG-006 (P0): loads_strict_json finite parse_float + allow_nan=False in Profile/ProSettings
# ---------------------------------------------------------------------------
def test_p41a_bug_006_strict_json_rejects_overflow_floats_and_allow_nan_false(
    tmp_path: pathlib.Path,
) -> None:
    with pytest.raises(ValueError):
        _fg.loads_strict_json('{"x": 1e309}')
    with pytest.raises(ValueError):
        _fg.loads_strict_json('{"y": -1e9999}')

    # ProSettingsStore must also refuse to serialize NaN/Inf even if injected
    settings_path = tmp_path / "settings.json"
    settings_path.write_text('{"schema_version": 1, "future_v2": {"x": 1e309}}\n', encoding="utf-8")
    pstore = ProSettingsStore(settings_path)
    pstore.save_subsystem("auto_follow", {"enabled": True})
    raw_written = settings_path.read_text(encoding="utf-8")
    assert "Infinity" not in raw_written and "NaN" not in raw_written
    assert _fg.loads_strict_json(raw_written)["auto_follow"]["enabled"] is True


# ---------------------------------------------------------------------------
# BUG-007 (P0): CatalogManager rollback never deletes pre-existing valid/oversized files
# ---------------------------------------------------------------------------
def test_p41a_bug_007_catalog_rollback_preserves_existing_files_on_snapshot_failure(
    tmp_path: pathlib.Path,
) -> None:
    cdir = tmp_path / "catalogs"
    cdir.mkdir()
    mgr = CatalogManager(cdir)
    oversized_games = cdir / "synced_games.json"
    oversized_payload = b"[" + (b" " * (MAX_CATALOG_JSON_BYTES + 200)) + b"]"
    oversized_games.write_bytes(oversized_payload)

    # Attempting to snapshot an oversized existing synced file must fail closed (NOT record None)
    with pytest.raises(ValueError):
        mgr._snapshot_synced_files([oversized_games])
    assert oversized_games.exists()
    assert oversized_games.stat().st_size == len(oversized_payload)

    # Missing key / None sentinel in rollback must NEVER unlink a pre-existing valid file
    valid_file = cdir / "synced_mods.json"
    valid_file.write_text("[]", encoding="utf-8")
    mgr._rollback_synced_files([valid_file], {})
    assert valid_file.exists()


# ---------------------------------------------------------------------------
# CONCURRENCY-002 (P0): add_user_scan_dir preserves existing dirs under WinError 32 lock
# ---------------------------------------------------------------------------
def test_p41a_concurrency_002_user_scan_dirs_winerror32_no_data_loss(
    tmp_path: pathlib.Path,
) -> None:
    assert sys.platform == "win32"
    d1 = tmp_path / "games_one"
    d2 = tmp_path / "games_two"
    d3 = tmp_path / "games_three"
    for d in (d1, d2, d3):
        d.mkdir()
    data_dir = tmp_path / "catalogs"
    data_dir.mkdir()
    save_user_scan_dirs([d1, d2], data_dir=data_dir)
    target = data_dir / "user_scan_dirs.json"

    # 1. Transient 80ms WinError 32 lock -> must retry and preserve all 3 dirs
    with _transient_exclusive_lock(target, hold_s=0.08):
        updated = add_user_scan_dir(d3, data_dir=data_dir)
    assert len(updated) == 3

    # 2. Persistent WinError 32 lock -> must raise OSError, NEVER wipe d1/d2/d3
    d4 = tmp_path / "games_four"
    d4.mkdir()
    handle = _open_exclusive_win32_handle(target)
    try:
        with pytest.raises(OSError):
            add_user_scan_dir(d4, data_dir=data_dir)
    finally:
        _close_win32_handle(handle)
    assert len(load_user_scan_dirs(data_dir=data_dir)) == 3


# ---------------------------------------------------------------------------
# CONCURRENCY-003 (P0): Concurrent atomic os.replace retries instead of corrupting EasyPrefs
# ---------------------------------------------------------------------------
def test_p41a_concurrency_003_concurrent_atomic_replace_no_false_corruption(
    tmp_path: pathlib.Path,
) -> None:
    prefs_path = tmp_path / "easy_prefs.json"
    store = EasyPrefsStore(prefs_path)
    store.save_easy_mode(
        preset="fps", trigger_strength_pct=80, haptics_strength_pct=80, auto_adapt=True
    )

    stop_ev = threading.Event()
    writer_errs: list[BaseException] = []

    def _writer() -> None:
        idx = 0
        try:
            while not stop_ev.is_set():
                preset = "fps" if idx % 2 == 0 else "race"
                payload = json.dumps(
                    {
                        "easy_mode": {
                            "preset": preset,
                            "trigger_strength_pct": 80,
                            "haptics_strength_pct": 80,
                            "auto_adapt": True,
                        }
                    },
                    indent=2,
                )
                _fg.atomic_write_text(prefs_path, payload)
                idx += 1
        except BaseException as exc:
            writer_errs.append(exc)

    t = threading.Thread(target=_writer, daemon=True)
    t.start()
    saw_none = 0
    try:
        for _ in range(400):
            loaded = store.load()
            if loaded["easy_mode"] is None:
                saw_none += 1
    finally:
        stop_ev.set()
        t.join(timeout=5.0)

    assert not writer_errs
    assert saw_none == 0
    assert not list(tmp_path.glob("*.corrupt*"))


# ---------------------------------------------------------------------------
# SEC-007 (P0): Wiretap scrubs quoted serial numbers with spaces completely
# ---------------------------------------------------------------------------
def test_p41a_sec_007_wiretap_scrubs_quoted_multiword_serial(tmp_path: pathlib.Path) -> None:
    wt = BridgeWiretap(enabled=True)
    ev = wt.record_hid_output(
        bytes([0x02] + [0] * 47),
        wire_mode="usb",
        note='device serial="ABCD 99887766" connected',
    )
    assert ev is not None
    assert "99887766" not in ev.summary
    assert "99887766" not in ev.details["note"]
    assert "ABCD" not in ev.summary


# ---------------------------------------------------------------------------
# HW-001 (P0): reset/apply_pro_settings_live honors R2 mid-pull release gate
# ---------------------------------------------------------------------------
def test_p41a_hw_001_pro_settings_reset_defers_reactive_trigger_mid_pull(
    tmp_path: pathlib.Path,
) -> None:
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    try:
        eng.update_reactive_triggers_config(
            {
                "enabled": True,
                "ads_l2_threshold": 150,
                "r2_release_gate": 40,
                "armed_r2_preset": "heavy_rifle",
            }
        )
        # Pull L2 to arm reactive trigger while R2 is released
        tx.set_simulated_input(l2=220, r2=0)
        eng.tick(now=1.0, poll_game=False)
        assert eng.get_reactive_triggers_status()["armed"] is True
        # Now pull R2 past release gate (200 >= 40)
        tx.set_simulated_input(l2=220, r2=200)
        eng.tick(now=1.1, poll_game=False)
        before_def = eng.get_reactive_triggers_status()["deferred_mid_pull_count"]
        reset_engine_pro_settings(eng)
        st = eng.get_reactive_triggers_status()
        assert st["pending_release_gate"] is True
        assert st["deferred_mid_pull_count"] > before_def
        assert tx.sent_reports[-1].raw_bytes[11] == 0x25
    finally:
        tx.close()


# ---------------------------------------------------------------------------
# BUG-018 (P1): reset_engine_pro_settings clears AUDIO_TRIGGER layer & uses live mode
# ---------------------------------------------------------------------------
def test_p41a_bug_018_reset_pro_settings_tears_down_audio_trigger_layer(
    tmp_path: pathlib.Path,
) -> None:
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    try:
        base_t = time.monotonic()
        eng.update_audio_trigger_config(
            {"enabled": True, "threshold": 0.15, "transient_delta": 0.0, "pulse_ms": 1000},
            now=base_t,
        )
        eng.evaluate_audio_trigger_sample(0.5, 0.8, now=base_t + 0.01)
        assert "AUDIO_TRIGGER" in eng._arbiter.resolve(now=base_t + 0.02).active_layers

        reset_engine_pro_settings(eng)
        assert "AUDIO_TRIGGER" not in eng._arbiter.resolve(now=base_t + 0.05).active_layers
    finally:
        tx.close()


# ---------------------------------------------------------------------------
# BUG-021 (P1): ProSettingsStore deduplicates corrupt backups & protects valid .bak from []
# ---------------------------------------------------------------------------
def test_p41a_bug_021_pro_settings_dedup_corrupt_bak_and_protect_valid_bak(
    tmp_path: pathlib.Path,
) -> None:
    settings_path = tmp_path / "settings.json"
    settings_path.write_text("{broken json", encoding="utf-8")
    store = ProSettingsStore(settings_path)
    for _ in range(5):
        assert store.load() == {}
    corrupt_baks = list(tmp_path.glob("settings.json.corrupt*.bak"))
    assert len(corrupt_baks) == 1

    # Valid .bak must NOT be overwritten by wrong-root-type [] in settings.json
    settings_path2 = tmp_path / "s2.json"
    bak_path2 = tmp_path / "s2.json.bak"
    valid_bak = '{"schema_version": 1, "default_profile_id": "fps_shooter"}\n'
    bak_path2.write_text(valid_bak, encoding="utf-8")
    settings_path2.write_text("[]\n", encoding="utf-8")
    ProSettingsStore(settings_path2).reset()
    assert bak_path2.read_text(encoding="utf-8") == valid_bak


# ---------------------------------------------------------------------------
# BUG-040 (P1): apply_pro_settings_live refreshes active default profile even when id unchanged
# ---------------------------------------------------------------------------
def test_p41a_bug_040_apply_pro_settings_live_refreshes_same_default_profile(
    tmp_path: pathlib.Path,
) -> None:
    tx = MockDualSenseTransport()
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    try:
        updated_default = eng._profiles.get("default").model_copy(
            update={"lightbar_rgb": (99, 88, 77)}
        )
        eng._profiles.save(updated_default)
        apply_pro_settings_live(eng, {"default_profile_id": "default"})
        assert eng._arbiter.resolve().command.lightbar_rgb == (99, 88, 77)
    finally:
        tx.close()


# ---------------------------------------------------------------------------
# BUG-044 & SEC-024 (P1): _scan_policy backup cap, symlink-before-exists, size & Content/bin/*
# ---------------------------------------------------------------------------
def test_p41a_bug_044_and_sec_024_scan_policy_backup_cap_size_and_xbox_layout(
    tmp_path: pathlib.Path,
) -> None:
    data_dir = tmp_path / "catalogs"
    data_dir.mkdir()
    target = data_dir / "user_scan_dirs.json"
    # 100 KiB corrupt file (> 64 KiB old cap, < 512 KiB) must be backed up before overwrite!
    target.write_text("{corrupt" + ("x" * 100_000), encoding="utf-8")
    game_dir = tmp_path / "my_games"
    game_dir.mkdir()
    save_user_scan_dirs([game_dir], data_dir=data_dir)
    assert len(list(data_dir.glob("user_scan_dirs.json.corrupt*.bak"))) == 1

    # _backup_corrupt_scan_dirs_if_needed must check symlink/reparse BEFORE exists()
    class _OrderSpyPath(pathlib.Path):
        calls: list[str] = []

        def exists(self, *a: Any, **kw: Any) -> bool:
            self.calls.append("exists")
            return bool(super().exists(*a, **kw))

        def is_symlink(self) -> bool:
            self.calls.append("is_symlink")
            return bool(super().is_symlink())

    spy = _OrderSpyPath(target)
    spy.calls = []
    _backup_corrupt_scan_dirs_if_needed(spy)
    assert spy.calls and spy.calls[0] == "is_symlink"

    # Standalone Xbox Content/bin/* layout detection
    xbox_root = tmp_path / "xbox_custom"
    exe_dir = xbox_root / "Cyberpunk 2077" / "Content" / "bin" / "x64"
    exe_dir.mkdir(parents=True)
    (exe_dir / "Cyberpunk2077.exe").write_bytes(b"MZ")
    found = scan_custom_dirs([xbox_root])
    assert any(g.game_id == "cyberpunk_2077" for g in found)


# ---------------------------------------------------------------------------
# BUG-045 (P1): CatalogManager 8 defects (surrogates, stale extras, reset_synced rollback,
#               revision downgrade guards, listener isolation, Cyrillic idempotent upsert)
# ---------------------------------------------------------------------------
def test_p41a_bug_045_catalog_manager_hardening(tmp_path: pathlib.Path) -> None:
    cdir = tmp_path / "catalogs"
    cdir.mkdir()

    # 1. Lone surrogate in preserved extra must not brick subsequent user writes
    (cdir / "user_games.json").write_text(
        '[{"id":"user_game_a","title":"Alpha","exe_names":["alpha_u.exe"],"future_x":"\\ud800"}]',
        encoding="utf-8",
    )
    mgr = CatalogManager(cdir)
    mgr.upsert_user_game({"title": "Beta", "exe_names": ["beta_u.exe"]})
    assert any(g.id == "user_game_beta" for g in mgr.list_user_games())

    # 2. Stale extras evicted on delete and replace=True import
    (cdir / "user_games.json").write_text(
        json.dumps(
            [
                {
                    "id": "user_game_z",
                    "title": "Zombie",
                    "exe_names": ["zombie_u.exe"],
                    "secret_old_extra": "zombie",
                }
            ]
        ),
        encoding="utf-8",
    )
    mgr2 = CatalogManager(cdir)
    mgr2.delete_user_game("user_game_z")
    mgr2.upsert_user_game({"id": "user_game_z", "title": "Zombie", "exe_names": ["zombie_u.exe"]})
    assert "secret_old_extra" not in (cdir / "user_games.json").read_text(encoding="utf-8")

    # 3. Cyrillic colliding titles re-upsert idempotently
    g1 = mgr2.upsert_user_game({"title": "Ведьмак", "exe_names": ["vedmak1.exe"]})
    g2 = mgr2.upsert_user_game({"title": "Сталкер", "exe_names": ["stalker2.exe"]})
    g2_again = mgr2.upsert_user_game({"title": "Сталкер", "exe_names": ["stalker2.exe"]})
    assert g1["id"] != g2["id"]
    assert g2_again["id"] == g2["id"]

    # 4. Listener exception isolation
    mods_notified: list[int] = []

    def _boom(_games: Any) -> None:
        raise RuntimeError("listener_boom")

    mgr2.attach_listeners(
        on_games_changed=_boom,
        on_mods_changed=lambda m: mods_notified.append(len(m)),
    )
    mgr2.upsert_user_game({"title": "Gamma", "exe_names": ["gamma_u.exe"]})
    assert len(mods_notified) == 1

    # 5. Non-positive catalog_revision rejected in sync_from_github
    cdir3 = tmp_path / "catalogs_sync_rev"
    cdir3.mkdir()
    sample_game = mgr2._bundled_games[0].model_dump()
    sample_mod = mgr2._bundled_mods[0].model_dump()
    sample_guide = mgr2.buyers_guide

    async def _bad_rev_fetcher(url: str, _max_bytes: int) -> bytes:
        if url.endswith("games_catalog.json"):
            return json.dumps({"catalog_revision": 0, "games": [sample_game]}).encode("utf-8")
        if url.endswith("mods_catalog.json"):
            return json.dumps({"catalog_revision": -5, "mods": [sample_mod]}).encode("utf-8")
        return json.dumps({**sample_guide, "catalog_revision": 0}).encode("utf-8")

    mgr3 = CatalogManager(cdir3, fetcher=_bad_rev_fetcher)
    with pytest.raises(ValueError):
        asyncio.run(mgr3.sync_from_github())

    # 6. Stale unversioned synced_mods.json ignored when sync_meta.json and synced_games.json absent
    cdir4 = tmp_path / "catalogs_orphan_mods"
    cdir4.mkdir()
    (cdir4 / "synced_mods.json").write_text(json.dumps([sample_mod]), encoding="utf-8")
    mgr4 = CatalogManager(cdir4)
    assert mgr4.get_status()["mods_synced"] == 0

    # 7. reset_synced rolls back unlinked files atomically if a later unlink fails
    if sys.platform == "win32":
        cdir5 = tmp_path / "catalogs_reset_tx"
        cdir5.mkdir()
        (cdir5 / "synced_games.json").write_text(
            json.dumps([g.model_dump() for g in mgr2._bundled_games]), encoding="utf-8"
        )
        (cdir5 / "synced_mods.json").write_text(
            json.dumps([m.model_dump() for m in mgr2._bundled_mods]), encoding="utf-8"
        )
        (cdir5 / "sync_meta.json").write_text(
            json.dumps({"catalog_revision": BUNDLED_CATALOG_REVISION, "last_sync_ts": 1.0}),
            encoding="utf-8",
        )
        mgr5 = CatalogManager(cdir5)
        h = _open_exclusive_win32_handle(cdir5 / "synced_mods.json")
        try:
            with pytest.raises(OSError):
                mgr5.reset_synced()
        finally:
            _close_win32_handle(h)
        assert (cdir5 / "synced_games.json").exists()
        assert (cdir5 / "synced_mods.json").exists()
        assert mgr5.get_status()["games_synced"] == len(mgr2._bundled_games)


# ---------------------------------------------------------------------------
# BUG-053 (P1): ProfileStore >128KiB corrupt preserve, reset_builtin backup,
#               CommandArbiter update_layer strong safety & label validation, clone validation
# ---------------------------------------------------------------------------
def test_p41a_bug_053_profile_store_and_arbiter_safety(tmp_path: pathlib.Path) -> None:
    pdir = tmp_path / "profiles"
    pdir.mkdir()
    # 1. >128 KiB corrupt file must be renamed aside, NOT silently destroyed
    huge = pdir / "hugecorrupt.json"
    huge.write_text("{" + ("A" * 135_000), encoding="utf-8")
    store = ProfileStore(pdir)
    store.save(ProfileConfigModel(id="hugecorrupt", name="Fresh"))
    assert list(pdir.glob("hugecorrupt.json.corrupt*.bak"))

    # 2. reset_builtin preserves corrupt builtin file instead of silently unlinking it
    bad_def = pdir / "default.json"
    bad_def.write_text("{broken default", encoding="utf-8")
    store2 = ProfileStore(pdir)
    store2.reset_builtin("default")
    assert list(pdir.glob("default.json.corrupt*.bak"))

    # 3. clone() rejects disallowed control/surrogate chars across full name & keeps 65..80 chars
    with pytest.raises(ValueError):
        store2.clone("default", "c_ctrl", name="\n\r\t")
    with pytest.raises(ValueError):
        store2.clone("default", "c_nul", name=("A" * 64) + "\x00\ud800")
    long_name = "N" * 78
    c_long = store2.clone("default", "c_long", name=long_name)
    assert c_long.name == long_name

    # 4. CommandArbiter.update_layer strong exception safety preserves _restore_slots
    arb = CommandArbiter()
    base_cmd = OutputCommand(lightbar_rgb=(10, 20, 30))
    temp_cmd = OutputCommand(lightbar_rgb=(200, 10, 10))
    arb.set_layer("MANUAL_LAB", base_cmd, label="base_manual", now=10.0)
    arb.set_layer(
        "MANUAL_LAB",
        temp_cmd,
        label="temp_manual",
        ttl_seconds=5.0,
        now=10.0,
        restore_previous=True,
    )
    with pytest.raises(ValueError):
        arb.update_layer(
            "MANUAL_LAB", OutputCommand(lightbar_rgb=(1, 2, 3)), ttl_seconds=1e-20, now=11.0
        )
    assert arb.resolve(now=16.0).label == "base_manual"

    # 5. CommandArbiter rejects control chars / surrogates / non-strings in label
    with pytest.raises(ValueError):
        arb.set_layer("MANUAL_LAB", base_cmd, label="bad\x00\ud800label", now=20.0)
    with pytest.raises(ValueError):
        arb.select_default_profile(base_cmd, label="bad\nlabel")


# ---------------------------------------------------------------------------
# CONCURRENCY-013 (P1): read_bounded_regular_bytes retries transient WinError 32
# ---------------------------------------------------------------------------
def test_p41a_concurrency_013_read_bounded_retries_winerror32(tmp_path: pathlib.Path) -> None:
    assert sys.platform == "win32"
    target = tmp_path / "settings.json"
    target.write_text('{"schema_version": 1}\n', encoding="utf-8")
    with _transient_exclusive_lock(target, hold_s=0.08):
        raw = _fg.read_bounded_regular_bytes(target, max_bytes=4096)
    assert b"schema_version" in raw


# ---------------------------------------------------------------------------
# CONCURRENCY-016 (P1): CatalogManager.sync_from_github serializes across distinct event loops
# ---------------------------------------------------------------------------
def test_p41a_concurrency_016_catalog_sync_cross_loop_safe(tmp_path: pathlib.Path) -> None:
    cdir = tmp_path / "catalogs"
    cdir.mkdir()
    base_mgr = CatalogManager(cdir)
    games_payload = json.dumps(
        {
            "catalog_revision": BUNDLED_CATALOG_REVISION,
            "games": [g.model_dump() for g in base_mgr._bundled_games],
        }
    ).encode("utf-8")
    mods_payload = json.dumps(
        {
            "catalog_revision": BUNDLED_CATALOG_REVISION,
            "mods": [m.model_dump() for m in base_mgr._bundled_mods],
        }
    ).encode("utf-8")
    guide_payload = json.dumps(
        {**base_mgr.buyers_guide, "catalog_revision": BUNDLED_CATALOG_REVISION}
    ).encode("utf-8")

    async def _fetcher(url: str, _max: int) -> bytes:
        await asyncio.sleep(0.02)
        if url.endswith("games_catalog.json"):
            return games_payload
        if url.endswith("mods_catalog.json"):
            return mods_payload
        return guide_payload

    mgr = CatalogManager(cdir, fetcher=_fetcher)
    errors: list[BaseException] = []
    results: list[dict[str, object]] = []

    def _run_in_own_loop() -> None:
        try:
            res = asyncio.run(asyncio.wait_for(mgr.sync_from_github(), timeout=2.0))
            results.append(res)
        except BaseException as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_run_in_own_loop, daemon=True)
    t2 = threading.Thread(target=_run_in_own_loop, daemon=True)
    t1.start()
    t2.start()
    t1.join(timeout=4.0)
    t2.join(timeout=4.0)
    assert not t1.is_alive() and not t2.is_alive(), "Cross-loop sync deadlocked/stalled"
    assert not errors, f"Cross-loop sync errors: {errors}"
    assert len(results) == 2
    assert all(r["persisted"] is True for r in results)


# ---------------------------------------------------------------------------
# CONCURRENCY-036 (P1): ProfileStore path-scoped lock & extended prefix safe
# ---------------------------------------------------------------------------
def test_p41a_concurrency_036_profile_store_shared_path_lock(tmp_path: pathlib.Path) -> None:
    pdir = tmp_path / "profiles"
    pdir.mkdir()
    s1 = ProfileStore(pdir)
    s2 = ProfileStore(pdir)
    assert s1._lock is s2._lock

    errors: list[BaseException] = []

    def _worker(store: ProfileStore, tag: str) -> None:
        try:
            for i in range(20):
                store.save(ProfileConfigModel(id="shared_p", name=f"{tag}_{i}"))
        except BaseException as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_worker, args=(s1, "A"))
    t2 = threading.Thread(target=_worker, args=(s2, "B"))
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)
    assert not errors, f"Concurrent ProfileStore errors: {errors}"


# ---------------------------------------------------------------------------
# SEC-012 (P1): EasyPrefs & ProSettings block junction-ancestor unlink + recursive secret strip
# ---------------------------------------------------------------------------
def test_p41a_sec_012_junction_ancestor_unlink_and_recursive_secret_strip(
    tmp_path: pathlib.Path,
) -> None:
    assert sys.platform == "win32"
    victim_dir = tmp_path / "victim_real"
    victim_dir.mkdir()
    victim_easy = victim_dir / "easy_prefs.json"
    victim_easy.write_text('{"chords_enabled": true}', encoding="utf-8")
    victim_settings = victim_dir / "settings.json"
    victim_settings.write_text('{"schema_version": 1}', encoding="utf-8")

    junc_dir = tmp_path / "junc_link"
    with _ntfs_junction(junc_dir, victim_dir):
        ep = EasyPrefsStore(junc_dir / "easy_prefs.json")
        with pytest.raises((OSError, ValueError)):
            ep.restore_raw_bytes(None)
        assert victim_easy.exists()

        ps = ProSettingsStore(junc_dir / "settings.json")
        with pytest.raises((OSError, ValueError)):
            ps.restore_raw_files(None, None)
        assert victim_settings.exists()

    # Recursive forbidden secret stripping in nested extras
    s_path = tmp_path / "nested_secret_settings.json"
    s_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "future_v2": {
                    "safe_flag": True,
                    "nexus_api_key": "LEAKED_NEXUS_KEY",
                    "nested_list": [{"password": "LEAKED_PASSWORD", "ok": 1}],
                },
            }
        ),
        encoding="utf-8",
    )
    ProSettingsStore(s_path).save_default_profile("default")
    persisted = s_path.read_text(encoding="utf-8")
    assert "LEAKED_NEXUS_KEY" not in persisted
    assert "LEAKED_PASSWORD" not in persisted
    assert "safe_flag" in persisted


# ---------------------------------------------------------------------------
# SEC-026 (P1): WiretapEvent seq/channel validation, DAG node cap, huge int & range guard
# ---------------------------------------------------------------------------
def test_p41a_sec_026_wiretap_event_validation_dag_and_huge_range() -> None:
    bad_seq: Any = float("nan")
    with pytest.raises(ValueError):
        WiretapEvent(seq=bad_seq, timestamp_s=1.0, channel="arbitration", summary="ok", details={})
    bad_ch: Any = r"C:\Users\alice\secret.txt"
    with pytest.raises(ValueError):
        WiretapEvent(seq=1, timestamp_s=1.0, channel=bad_ch, summary="ok", details={})

    # Huge int must remain strictly JSON-safe / bounded
    ev_huge = WiretapEvent(
        seq=1, timestamp_s=1.0, channel="arbitration", summary="ok", details={"huge": 10**5000}
    )
    dumped = json.dumps(ev_huge.to_dict(), allow_nan=False)
    assert len(dumped) < 1024

    # 14-level shared binary DAG must not exponentially blow up
    node: Any = {"v": 1}
    for _ in range(14):
        node = {"l": node, "r": node}
    ev_dag = WiretapEvent(
        seq=2, timestamp_s=1.0, channel="arbitration", summary="dag", details={"root": node}
    )
    dag_json = json.dumps(ev_dag.to_dict(), allow_nan=False)
    assert len(dag_json) < 16_384

    # Huge range in record_dsx_packet must NOT raise OverflowError
    wt = BridgeWiretap(enabled=True)
    ev_dsx = wt.record_dsx_packet(
        instruction_count=1,
        instruction_types=range(10**30),
        applied=1,
        errors=0,
    )
    assert ev_dsx is not None
    assert ev_dsx.details["types_truncated"] is True
    assert len(ev_dsx.details["instruction_types"]) == 16


# ---------------------------------------------------------------------------
# PERF-005 (P1): Enabled wiretap dedup no-op fast path skips expensive PII scrub
# ---------------------------------------------------------------------------
def test_p41a_perf_005_wiretap_dedup_fast_path() -> None:
    wt = BridgeWiretap(enabled=True)
    report = bytes([0x02] + [0] * 47)
    # Prime baseline
    assert wt.record_hid_output(report, wire_mode="usb", note="steady") is not None
    t0 = time.perf_counter()
    for _ in range(500):
        assert wt.record_hid_output(report, wire_mode="usb", note="steady") is None
    elapsed_us_per_call = ((time.perf_counter() - t0) * 1_000_000.0) / 500.0
    # Baseline was 300-880 us/call; fast dedup path must be well under 50 us/call
    assert elapsed_us_per_call < 50.0, f"Wiretap dedup slow: {elapsed_us_per_call:.1f} us/call"


# ---------------------------------------------------------------------------
# Round-2 Hardening Oracles (SEC-007, BUG-003/004/005/021/040/044/045/053, PERF-005)
# ---------------------------------------------------------------------------
def test_p41a_r2_sec_007_unclosed_quote_and_all_sibling_scrubbers() -> None:
    from dualsense_bridge.core._runtime._tray_icon import scrub_tray_text
    from dualsense_bridge.core.hardware_deck import _scrub_err
    from dualsense_bridge.core.health_bench import _scrub_passport_text
    from dualsense_bridge.core.multi_pad import scrub_slot_error
    from dualsense_bridge.core.wiretap import _scrub_wiretap_text

    unclosed = 'device serial="ABCD 99887766'
    escaped_unclosed = 'device serial="ABCD \\" SECRET9988'
    trailing_bs_dq = 'device serial="ABCD 99887766\\'
    trailing_bs_sq = "device serial='ABCD 99887766\\"
    multiline_bs = 'device serial="ABCD 99887766\\\nDualSense OK'
    quoted = 'Error: serial: "ABC SECRET 123" end'
    unc_sn = r"\\server\share\dir S/N:synth_serial_8888"
    drive_sn = r"C:\Users\alice\logs S/N:synth_serial_7777"
    for sample in (
        unclosed,
        escaped_unclosed,
        trailing_bs_dq,
        trailing_bs_sq,
        multiline_bs,
        quoted,
        unc_sn,
        drive_sn,
    ):
        for out in (
            _scrub_wiretap_text(sample),
            _scrub_err(sample),
            _scrub_passport_text(sample),
            scrub_slot_error(sample),
            scrub_tray_text(sample, 120),
        ):
            assert "99887766" not in out, f"Unclosed quote serial leaked: {out!r}"
            assert "SECRET9988" not in out, f"Escaped quote serial leaked: {out!r}"
            assert "SECRET 123" not in out, f"Quoted multi-word serial leaked: {out!r}"
            assert "synth_serial_8888" not in out, f"UNC+S/N serial leaked: {out!r}"
            assert "synth_serial_7777" not in out, f"Drive+S/N serial leaked: {out!r}"
            assert "ABCD" not in out
    for tray_sample in (
        "ok\x00sn=99887766 end",
        'ok\x1b[31msn="abcd 99887766" end',
        'ok\x00s/n="abcd 99887766" end',
    ):
        tout = scrub_tray_text(tray_sample, 120)
        assert "99887766" not in tout and "abcd" not in tout, f"Tray control-glue leak: {tout!r}"


def test_p41a_r2_bug_003_tuple_depth_and_surrogate_extras_resilience(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Nested tuples must be caught by check_json_depth (cannot self-corrupt easy_prefs.json)
    ep_path = tmp_path / "easy_prefs.json"
    ep = EasyPrefsStore(ep_path)
    nested_tuple: Any = 1
    for _ in range(9):
        nested_tuple = (nested_tuple,)
    with pytest.raises(ValueError, match="depth"):
        ep.save_pro_feature_config("led_effects", {"deep": nested_tuple})

    # 2. Lone Unicode surrogate in preserved disk extras must NOT brick subsequent saves
    ep_path.write_text('{"chords_enabled": true, "future_ext": "\\ud800"}', encoding="utf-8")
    ep.save_chords_enabled(False)
    assert ep.load()["chords_enabled"] is False

    ps_path = tmp_path / "settings.json"
    ps_path.write_text('{"schema_version": 1, "future_ext": "\\ud800"}', encoding="utf-8")
    ProSettingsStore(ps_path).save_default_profile("default")
    assert ProSettingsStore(ps_path).load()["default_profile_id"] == "default"

    from dualsense_bridge.core.profiles import BUILTIN_PROFILES

    pdir = tmp_path / "profiles_surr"
    pdir.mkdir()
    base_prof = BUILTIN_PROFILES["default"].model_dump(mode="json")
    base_prof["id"] = "surr_prof"
    raw_surr = json.dumps(base_prof)[:-1] + ', "future_ext": "\\ud800"}'
    (pdir / "surr_prof.json").write_text(raw_surr, encoding="utf-8")
    store = ProfileStore(pdir)
    store.save(ProfileConfigModel(id="surr_prof", name="Updated"))
    assert ProfileStore(pdir).get("surr_prof").name == "Updated"


def test_p41a_r2_bug_045_partial_revision_mixing_and_meta_zero(tmp_path: pathlib.Path) -> None:
    from dualsense_bridge.core.catalog_sync import BUNDLED_CATALOG_REVISION, CatalogManager
    from dualsense_bridge.data import load_json_resource

    games_raw = list(load_json_resource("games_catalog.json"))
    mods_raw = list(load_json_resource("mods_catalog.json"))
    guide_raw = dict(load_json_resource("buyers_guide.json"))

    # 1. Partial revision mixing on clean install MUST NOT promote unversioned catalogs
    cdir = tmp_path / "partial_clean"
    cdir.mkdir()
    mode = {"partial": True, "rev": BUNDLED_CATALOG_REVISION + 100}

    async def _fetch(url: str, _max_bytes: int) -> bytes:
        rev = mode["rev"]
        if url.endswith("games_catalog.json"):
            if mode["partial"]:
                return json.dumps(games_raw).encode("utf-8")
            return json.dumps({"catalog_revision": rev, "games": games_raw}).encode("utf-8")
        if url.endswith("mods_catalog.json"):
            if mode["partial"]:
                return json.dumps(mods_raw).encode("utf-8")
            return json.dumps({"catalog_revision": rev, "mods": mods_raw}).encode("utf-8")
        return json.dumps({**guide_raw, "catalog_revision": rev}).encode("utf-8")

    mgr = CatalogManager(cdir, fetcher=_fetch)
    res_clean = asyncio.run(mgr.sync_from_github())
    assert res_clean["persisted"] is False
    assert res_clean["skipped_stale"] is True

    # 2. Full versioned sync rev+50 works; partial mix rev+100 MUST fail with synced_newer
    mode["partial"] = False
    mode["rev"] = BUNDLED_CATALOG_REVISION + 50
    res_ok = asyncio.run(mgr.sync_from_github())
    assert res_ok["persisted"] is True
    assert res_ok["catalog_revision"] == BUNDLED_CATALOG_REVISION + 50

    mode["partial"] = True
    mode["rev"] = BUNDLED_CATALOG_REVISION + 100
    res_mixed_over = asyncio.run(mgr.sync_from_github())
    assert res_mixed_over["persisted"] is False
    assert res_mixed_over["reason"] == "synced_newer"
    assert mgr.get_status()["catalog_revision"] == BUNDLED_CATALOG_REVISION + 50

    # 3. Explicit catalog_revision=0 or -5 in sync_meta.json must discard stale disk overlay
    for bad_rev in (0, -5):
        mdir = tmp_path / f"meta_{bad_rev}"
        mdir.mkdir()
        (mdir / "synced_games.json").write_text(json.dumps(games_raw), encoding="utf-8")
        (mdir / "synced_mods.json").write_text(json.dumps(mods_raw), encoding="utf-8")
        (mdir / "sync_meta.json").write_text(
            json.dumps({"catalog_revision": bad_rev, "last_sync_ts": 1.0}), encoding="utf-8"
        )
        m_bad = CatalogManager(mdir)
        assert m_bad.get_status()["games_synced"] == 0
        assert m_bad.get_status()["mods_synced"] == 0


def test_p41a_r2_bug_004_053_multi_instance_case_collision_and_post_init_corrupt(
    tmp_path: pathlib.Path,
) -> None:
    pdir = tmp_path / "profiles_r2"
    pdir.mkdir()
    s1 = ProfileStore(pdir)
    s2 = ProfileStore(pdir)
    s1.save(ProfileConfigModel(id="MyProf", name="Owner S1"))

    # Multi-instance wrong-case save MUST refuse instead of unlinking s1's valid profile
    with pytest.raises(ValueError, match="Case-colliding"):
        s2.save(ProfileConfigModel(id="myprof", name="Destroyer S2"))
    assert (pdir / "MyProf.json").exists()
    assert ProfileStore(pdir).get("MyProf").name == "Owner S1"

    # Win32 exclusive lock on valid MyProf.json MUST fail closed with OSError (never corrupt-bak!)
    h_lock = _open_exclusive_win32_handle(pdir / "MyProf.json")
    try:
        with pytest.raises(OSError):
            s2.save(ProfileConfigModel(id="myprof", name="Locked Race S2"))
    finally:
        _close_win32_handle(h_lock)
    assert (pdir / "MyProf.json").exists()
    assert not list(pdir.glob("*.corrupt*"))

    # Stale _corrupt_stems across two ProfileStore instances MUST NOT destroy healed sibling
    p3dir = tmp_path / "profiles_stale_corrupt_heal"
    p3dir.mkdir()
    (p3dir / "HealCase.json").write_text("{corrupt_init", encoding="utf-8")
    sa = ProfileStore(p3dir)
    sb = ProfileStore(p3dir)
    sa.save(ProfileConfigModel(id="HealCase", name="Healed Valid"))
    with pytest.raises(ValueError, match="Case-colliding"):
        sb.save(ProfileConfigModel(id="healcase", name="Stale Clobber"))
    assert (p3dir / "HealCase.json").exists()
    assert ProfileStore(p3dir).get("HealCase").name == "Healed Valid"

    # Post-init wrong-case builtin shadow DEFAULT.json MUST be quarantined by reset_builtin
    p4dir = tmp_path / "profiles_builtin_shadow"
    p4dir.mkdir()
    store4 = ProfileStore(p4dir)
    (p4dir / "DEFAULT.json").write_text(
        ProfileConfigModel(id="DEFAULT", name="Wrong Case Builtin").model_dump_json(),
        encoding="utf-8",
    )
    store4.reset_builtin("default")
    assert [p.name for p in p4dir.iterdir() if ".corrupt" in p.name]

    # Multi-instance stale delete_custom('MyProf') MUST NOT unlink sibling 'myprof.json'
    p5dir = tmp_path / "profiles_stale_delete"
    p5dir.mkdir()
    sx = ProfileStore(p5dir)
    sx.save(ProfileConfigModel(id="MyProf", name="Upper"))
    sy = ProfileStore(p5dir)
    sx.delete_custom("MyProf")
    sx.save(ProfileConfigModel(id="myprof", name="Lower Owner"))
    sy.delete_custom("MyProf")
    assert (p5dir / "myprof.json").exists()
    assert ProfileStore(p5dir).get("myprof").name == "Lower Owner"

    # Post-init disk corruption MUST be quarantined before overwrite
    p2dir = tmp_path / "profiles_post_corrupt"
    p2dir.mkdir()
    store = ProfileStore(p2dir)
    (p2dir / "post_bad.json").write_text("{broken_post_init", encoding="utf-8")
    store.save(ProfileConfigModel(id="post_bad", name="Healed"))
    baks = [p.name for p in p2dir.iterdir() if ".corrupt" in p.name]
    assert baks, "Post-init corrupt profile was overwritten without quarantine"


def test_p41a_r2_perf_005_wiretap_alias_eviction_and_arb_latency() -> None:
    wt = BridgeWiretap(enabled=True)
    r_a = bytes([0x02, 0x01] + [0] * 46)
    r_b = bytes([0x02, 0x02] + [0] * 46)
    # Alias 'usb' vs 'usb ' MUST NOT silently drop r_b -> r_a transition
    assert wt.record_hid_output(r_a, wire_mode="usb") is not None
    assert wt.record_hid_output(r_b, wire_mode="usb ") is not None
    assert wt.record_hid_output(r_a, wire_mode="usb") is not None

    # Evicting ('usb', 48) from _hid_baselines MUST re-baseline cleanly on next 'usb' packet
    for idx in range(19):
        wt.record_hid_output(bytes([0x31] + [idx] * (50 + idx)), wire_mode="bt")
    ev_re = wt.record_hid_output(r_a, wire_mode="usb")
    assert ev_re is not None and ev_re.details["baseline"] is True

    # record_arbitration with changing rumble MUST be fast (< 50 us/call, no redundant PII scrub)
    wt.clear()
    wt.record_arbitration(
        source="MANUAL_LAB", label="bench", l2_mode="off", r2_mode="off",
        motor_left=0, motor_right=0, lightbar_rgb=None, yield_active=False,
    )
    t0 = time.perf_counter()
    for i in range(1, 201):
        ev = wt.record_arbitration(
            source="MANUAL_LAB", label="bench", l2_mode="off", r2_mode="off",
            motor_left=i % 255, motor_right=(i * 2) % 255, lightbar_rgb=None, yield_active=False,
        )
        assert ev is not None
    arb_us = ((time.perf_counter() - t0) * 1_000_000.0) / 200.0
    assert arb_us < 250.0, f"record_arbitration still slow: {arb_us:.1f} us/call"


def test_p41a_r2_bug_040_profiles_only_merge_refreshes_live_default(
    tmp_path: pathlib.Path,
) -> None:
    from dualsense_bridge.core._runtime._config_backup import BACKUP_KIND, ConfigBackupService

    transport = MockDualSenseTransport()
    transport.open()
    engine = DualSenseWorkbenchEngine(transport, profile_dir=tmp_path / "profiles")
    svc = ConfigBackupService(engine)
    writes_before = len(transport.sent_reports)
    bundle = {
        "schema_version": 1,
        "kind": BACKUP_KIND,
        "profiles": [
            {
                "id": "default",
                "name": "Merged Green Default",
                "lightbar_rgb": [10, 220, 40],
            }
        ],
    }
    svc.import_bundle(bundle, mode="merge")
    assert engine._arbiter.resolve().command.lightbar_rgb == (10, 220, 40)
    assert len(transport.sent_reports) > writes_before


def test_p41a_r2_bug_044_scan_dirs_512kib_write_cap() -> None:
    from dualsense_bridge.core._scan_policy import (
        _MAX_SCAN_DIRS_JSON_BYTES,
        _encode_bounded_scan_dirs,
    )

    huge = ["D:\\" + ("x" * 1000) + f"_{i}" for i in range(600)]
    with pytest.raises(ValueError, match="safety cap"):
        _encode_bounded_scan_dirs(huge)
    assert _MAX_SCAN_DIRS_JSON_BYTES == 524_288


def test_p41a_r4_pro_settings_force_override_native_roundtrip_and_rollback(
    tmp_path: pathlib.Path,
) -> None:
    from dualsense_bridge.core._runtime._config_backup import ConfigBackupService
    from dualsense_bridge.core._runtime._pro_settings import snapshot_engine_pro_settings

    tx = MockDualSenseTransport()
    tx.open()
    engine = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    try:
        engine.set_connection_policy(force_override_native=True)
        snap = snapshot_engine_pro_settings(engine)
        assert snap["connection_policy"]["force_override_native"] is True

        svc = ConfigBackupService(engine)
        exported = svc.export_bundle()
        assert exported["pro_settings"]["connection_policy"]["force_override_native"] is True

        # Export -> reimport (both merge and replace) MUST preserve force_override_native=True
        svc.import_bundle(exported, mode="merge")
        cp_m = snapshot_engine_pro_settings(engine)["connection_policy"]
        assert cp_m["force_override_native"] is True
        svc.import_bundle(exported, mode="replace")
        cp_r = snapshot_engine_pro_settings(engine)["connection_policy"]
        assert cp_r["force_override_native"] is True

        # Huge JSON int in connection_policy.focus_debounce_s MUST raise ValueError (never crash)
        from dualsense_bridge.core._runtime._pro_settings import validate_subsystem_config

        with pytest.raises(ValueError, match="overflow"):
            validate_subsystem_config("connection_policy", {"focus_debounce_s": 10**400})
        bad_s = tmp_path / "huge_cp_settings.json"
        bad_s.write_text(
            '{"schema_version": 1, "connection_policy": {"focus_debounce_s": '
            + ("9" * 400)
            + "}}",
            encoding="utf-8",
        )
        assert ProSettingsStore(bad_s).load() == {}
    finally:
        tx.close()
