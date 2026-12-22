"""DS5SenseLink v0.8.4 Batch A regression tests (storage, paths, backup, concurrency, perf)."""

from __future__ import annotations

import ast
import asyncio
import ctypes
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, cast

import pytest
from pydantic import ValidationError

from dualsense_bridge import paths
from dualsense_bridge.core import game_detector, game_scanner
from dualsense_bridge.core._runtime import _backup_journal as bj
from dualsense_bridge.core._runtime import _config_backup as cb
from dualsense_bridge.core._runtime import _fs_guard as fg
from dualsense_bridge.core._runtime import _pro_settings as ps
from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import ProfileConfigModel, ProfileStore
from dualsense_bridge.core.win32_tray import TrayState
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.transport.mock import MockDualSenseTransport


def _new_engine_and_catalog(
    root: pathlib.Path,
) -> tuple[DualSenseWorkbenchEngine, CatalogManager]:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=root / "profiles", explicit_mock=True)
    cat = CatalogManager(catalogs_dir=root / "catalogs")
    return eng, cat


def _sample_user_mod(mod_id: str, *, trust: str = "community") -> dict[str, Any]:
    return {
        "id": mod_id,
        "name": f"User Mod {mod_id}",
        "tier": "github_release",
        "category": "Haptics",
        "games": ["cyberpunk_2077"],
        "repo": f"example/{mod_id}",
        "version": "1.2.3",
        "license": "MIT",
        "stars": 42,
        "trust": trust,
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": f"https://api.github.com/repos/example/{mod_id}/releases/latest",
        "page_url": f"https://github.com/example/{mod_id}/releases",
        "pinned_sha256": "a" * 64,
    }


def _base_bundle(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": cb.BACKUP_SCHEMA_VERSION,
        "kind": cb.BACKUP_KIND,
        "profiles": [],
        "user_games": [],
        "user_mods": [],
        "easy_prefs": {},
        "pro_settings": {},
    }
    doc.update(overrides)
    return doc


@contextmanager
def _win32_exclusive_lock(path: pathlib.Path) -> Iterator[None]:
    """Hold a real Win32 share=0 handle to reproduce WinError 32 deterministically."""
    if sys.platform != "win32":
        yield
        return
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x00000800)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    invalid = ctypes.c_void_p(-1).value
    handle = k32.CreateFileW(str(path), 0x80000000, 0, None, 3, 0x80, None)
    assert handle and handle != invalid, f"CreateFileW failed: {ctypes.get_last_error()}"
    try:
        yield
    finally:
        k32.CloseHandle(handle)


def _inspect_win32_dacl_sids(target: pathlib.Path) -> set[str]:
    """Read ACCESS_ALLOWED_ACE trustee SIDs from a Windows directory via handle GetSecurityInfo."""
    libs = paths._bind_win32_sid_libs()
    assert libs is not None
    k32, adv = libs
    handle = paths._open_win32_dir_handle_no_reparse(k32, target, paths._READ_CONTROL)
    sids: set[str] = set()
    try:
        owner_p, dacl_p, sd_p = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        rc = adv.GetSecurityInfo(
            handle, paths._SE_FILE_OBJECT,
            paths._OWNER_SECURITY_INFORMATION | paths._DACL_SECURITY_INFORMATION,
            ctypes.byref(owner_p), None, ctypes.byref(dacl_p), None, ctypes.byref(sd_p),
        )
        assert rc == 0
        try:
            assert dacl_p.value
            asi = paths._AclSizeInformation()
            assert adv.GetAclInformation(
                dacl_p.value, ctypes.byref(asi), ctypes.sizeof(asi),
                paths._ACL_SIZE_INFORMATION_CLASS,
            )
            for idx in range(int(asi.AceCount)):
                ace_p = ctypes.c_void_p()
                assert adv.GetAce(dacl_p.value, idx, ctypes.byref(ace_p)) and ace_p.value
                hdr = paths._AceHeader.from_address(ace_p.value)
                if hdr.AceType == paths._ACCESS_ALLOWED_ACE_TYPE:
                    s = paths._sid_ptr_to_str(adv, k32, ace_p.value + 8)
                    if s:
                        sids.add(s.upper())
        finally:
            if sd_p.value:
                k32.LocalFree(sd_p)
    finally:
        k32.CloseHandle(handle)
    return sids


# =============================================================================
# 1. CONCURRENCY-002 (P0): CrossLoopAsyncGate dead handoff recovery
# =============================================================================


@pytest.mark.unit
def test_concurrency_002_cross_loop_async_gate_dead_handoff_recovery() -> None:
    gate = fg.CrossLoopAsyncGate()
    loop_dead = asyncio.new_event_loop()
    try:
        dead_fut: asyncio.Future[None] = loop_dead.create_future()
        # Simulate release() having handed off to a loop that stopped/closed before callback ran
        with gate._lock:
            gate._busy = True
            gate._pending_handoff = (loop_dead, dead_fut)

        # (a) acquire() on a fresh event loop recovers cleanly without deadlocking
        async def _acquire_and_release() -> bool:
            await asyncio.wait_for(gate.acquire(), timeout=1.0)
            gate.release()
            return True

        assert asyncio.run(_acquire_and_release()) is True
        assert gate._busy is False

        # (b) release() directly recovers a dead pending handoff too
        with gate._lock:
            gate._busy = True
            gate._pending_handoff = (loop_dead, dead_fut)
        gate.release()
        assert gate._busy is False
        assert gate._pending_handoff is None

        # (c) Already-waiting waiter on loop_c wakes automatically when handoff loop stops
        loop_b = asyncio.new_event_loop()
        b_fut: asyncio.Future[None] = loop_b.create_future()
        loop_b.close()
        with gate._lock:
            gate._busy = True
            gate._pending_handoff = (loop_b, b_fut)

        async def _already_waiting_recovers() -> str:
            await asyncio.wait_for(gate.acquire(), timeout=1.0)
            try:
                return "acquired"
            finally:
                gate.release()

        assert asyncio.run(_already_waiting_recovers()) == "acquired"
    finally:
        loop_dead.close()

    # (d) Cross-loop mutual exclusion remains strictly enforced across two concurrent loops
    active = 0
    max_active = 0
    count_lock = threading.Lock()
    barrier = threading.Barrier(2)

    def _worker() -> None:
        nonlocal active, max_active

        async def _run() -> None:
            nonlocal active, max_active
            barrier.wait()
            for _ in range(8):
                async with gate:
                    with count_lock:
                        active += 1
                        max_active = max(max_active, active)
                    await asyncio.sleep(0.003)
                    with count_lock:
                        active -= 1

        asyncio.run(_run())

    t1 = threading.Thread(target=_worker)
    t2 = threading.Thread(target=_worker)
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)
    assert not t1.is_alive() and not t2.is_alive()
    assert max_active == 1


# =============================================================================
# 2. CONCURRENCY-022 (P2): _fs_guard TOCTOU races & jittered backoff
# =============================================================================


@pytest.mark.unit
def test_concurrency_022_fs_guard_toctou_and_jitter(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) Single-threaded backup preserves canonical .corrupt.bak name
    single = tmp_path / "single.json"
    single.write_bytes(b"{corrupt1")
    first_bak = fg.backup_corrupt_file(single, deduplicate=False)
    assert first_bak == tmp_path / "single.json.corrupt.bak"
    assert first_bak.read_bytes() == b"{corrupt1"

    # (b) 12 concurrent backup_corrupt_file(deduplicate=False) threads never clobber each other
    shared = tmp_path / "shared.json"
    shared.write_bytes(b"{bad_concurrent")
    barrier = threading.Barrier(12)
    results: list[pathlib.Path | None] = [None] * 12

    def _run_bak(idx: int) -> None:
        barrier.wait()
        results[idx] = fg.backup_corrupt_file(shared, deduplicate=False)

    threads = [threading.Thread(target=_run_bak, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
    valid_paths = [p for p in results if p is not None]
    assert len(valid_paths) == 12
    assert len(set(valid_paths)) == 12
    assert all(p.read_bytes() == b"{bad_concurrent" for p in valid_paths)

    # (c) snapshot_regular_files returns MISSING_FILE_SENTINEL on FileNotFoundError race
    vanishing = tmp_path / "vanishing.json"
    vanishing.write_bytes(b"present")
    kept = tmp_path / "kept.json"
    kept.write_bytes(b"kept-data")
    orig_read = fg.read_bounded_regular_bytes

    def _vanish_on_read(p: pathlib.Path, *, max_bytes: int) -> bytes:
        if p == vanishing:
            raise FileNotFoundError("disappeared between stat and open")
        return orig_read(p, max_bytes=max_bytes)

    with monkeypatch.context() as mp:
        mp.setattr(fg, "read_bounded_regular_bytes", _vanish_on_read)
        snap = fg.snapshot_regular_files([vanishing, kept], max_bytes=4096)
    assert snap[vanishing] is fg.MISSING_FILE_SENTINEL
    assert snap[kept] == b"kept-data"

    # (d) replace_with_retry uses bounded randomized jitter <= base delay
    sleeps: list[float] = []
    attempts = {"n": 0}

    def _flaky_replace(src: Any, dst: Any) -> None:
        attempts["n"] += 1
        if attempts["n"] <= len(fg._REPLACE_RETRY_DELAYS):
            err = PermissionError("busy")
            err.winerror = 5
            raise err

    with monkeypatch.context() as mp:
        mp.setattr(time, "sleep", lambda s: sleeps.append(float(s)))
        fg.replace_with_retry(kept, tmp_path / "dest.json", replace_fn=_flaky_replace)
    assert len(sleeps) == len(fg._REPLACE_RETRY_DELAYS)
    for actual, base in zip(sleeps, fg._REPLACE_RETRY_DELAYS, strict=True):
        assert 0.5 * base <= actual <= base
    assert sum(sleeps) <= sum(fg._REPLACE_RETRY_DELAYS) + 1e-9


# =============================================================================
# 3. PERF-008 (P2): Single lstat, cached dir scan, single exe basename validation
# =============================================================================


@pytest.mark.unit
def test_perf_008_single_lstat_dir_scan_cache_and_single_exe_validation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) is_symlink_or_reparse executes a single os.lstat() syscall per normal Path
    sample = tmp_path / "normal.txt"
    sample.write_bytes(b"ok")
    lstat_calls = {"n": 0}
    orig_lstat = os.lstat

    def _counting_lstat(p: Any, *a: Any, **kw: Any) -> os.stat_result:
        lstat_calls["n"] += 1
        return orig_lstat(p, *a, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _counting_lstat)
        assert fg.is_symlink_or_reparse(sample) is False
    assert lstat_calls["n"] == 1
    assert fg.is_symlink_or_reparse(pathlib.Path(r"\\server\share\x.exe")) is True
    assert fg.is_symlink_or_reparse(pathlib.Path(f"{sample}:ads")) is True

    # (b) _DirScanCache caches validated non-reparse dirs across layout probes in game_scanner
    vault = tmp_path / "Vault"
    vault.mkdir()
    for i in range(25):
        gd = vault / f"Game_{i:02d}"
        (gd / "Binaries" / "Win64").mkdir(parents=True)
        (gd / "bin" / "x64").mkdir(parents=True)
    (vault / "Game_05" / "Binaries" / "Win64" / "RDR2.exe").write_bytes(b"MZ")
    total_dirs = sum(1 for p in vault.rglob("*") if p.is_dir()) + 1

    scan_lstats = {"n": 0}
    with monkeypatch.context() as mp:
        def _scan_lstat(p: Any, *a: Any, **kw: Any) -> os.stat_result:
            scan_lstats["n"] += 1
            return orig_lstat(p, *a, **kw)

        mp.setattr(os, "lstat", _scan_lstat)
        found = game_scanner.scan_custom_dirs([vault])
    assert any(g.game_id == "rdr2" for g in found)
    # Single lstat + cached non-reparse dirs: ~1 lstat/dir instead of ~50/dir
    assert scan_lstats["n"] <= total_dirs + 20

    # (c) list_running_process_candidates validates each unique exe basename ONCE
    val_calls: list[object] = []
    orig_safe = fg.is_safe_exe_basename

    def _counting_safe(name: object) -> bool:
        val_calls.append(name)
        return orig_safe(name)

    fake_procs = [
        (100, "Cyberpunk2077.exe"),
        (101, "CYBERPUNK2077.EXE"),
        (102, "RDR2.exe"),
        (103, "CON.exe"),
        (104, "\u0130game.exe"),  # Turkish dotted I -> expands on .lower()
        (105, "bad?.exe"),
    ]
    with monkeypatch.context() as mp:
        mp.setattr(game_detector, "_collect_windowed_pids", lambda _u: (100, {100, 102}, True))
        mp.setattr(game_detector, "_iter_toolhelp_processes", lambda _k: fake_procs)
        mp.setattr(game_detector, "is_safe_exe_basename", _counting_safe)
        cands = game_detector.list_running_process_candidates(libs=(object(), object()))
    assert [c["exe_name"] for c in cands] == ["cyberpunk2077.exe", "rdr2.exe"]
    assert len(val_calls) == 5  # 1 per unique non-system exe (duplicate cyberpunk2077 skipped!)
    gd_tree = ast.parse(pathlib.Path(game_detector.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(gd_tree):
        if isinstance(node, ast.Name):
            assert node.id not in ("OpenProcess", "GetWindowTextW")
        elif isinstance(node, ast.Attribute):
            assert node.attr not in ("OpenProcess", "GetWindowTextW")


# =============================================================================
# 4 & 5. CONCURRENCY-018 & SEC-003 (P1): post-mkdir reparse, handle security, NTFS DACL
# =============================================================================


@pytest.mark.unit
def test_concurrency_018_and_sec_003_paths_reparse_and_dacl_hardening(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (a) CONCURRENCY-018: post-mkdir TOCTOU reparse/symlink is rejected in user_data_dir
    race_dir = tmp_path / "toctou_data_dir"
    orig_is_rep = paths._is_symlink_or_reparse_point
    mkdir_done = {"v": False}
    orig_mkdir = pathlib.Path.mkdir

    def _race_mkdir(self: pathlib.Path, *a: Any, **kw: Any) -> None:
        orig_mkdir(self, *a, **kw)
        if self == race_dir.resolve():
            mkdir_done["v"] = True

    def _flip_reparse(p: pathlib.Path) -> bool:
        if mkdir_done["v"] and p == race_dir.resolve():
            return True
        return orig_is_rep(p)

    with monkeypatch.context() as mp:
        mp.setenv(paths.ENV_DATA_DIR, str(race_dir))
        mp.setattr(pathlib.Path, "mkdir", _race_mkdir)
        mp.setattr(paths, "_is_symlink_or_reparse_point", _flip_reparse)
        with pytest.raises(ValueError, match="symlink or junction"):
            paths.user_data_dir(create=True)

    # (b) SEC-003 + CONCURRENCY-018 real Windows NTFS DACL & junction handle verification
    if sys.platform == "win32":
        # 1. Fresh user_data_dir(create=True) uses mode=0o700 -> zero broad group ACEs
        fresh_dir = tmp_path / "fresh_private_data"
        with monkeypatch.context() as mp:
            mp.setenv(paths.ENV_DATA_DIR, str(fresh_dir))
            created = paths.user_data_dir(create=True)
        assert created == fresh_dir.resolve()
        fresh_sids = _inspect_win32_dacl_sids(created)
        assert fresh_sids.isdisjoint(paths._WIN_INSECURE_TRUSTEE_SIDS)

        # 2. Existing legacy fallback dir with inherited broad ACLs gets hardened in-place
        legacy_dir = tmp_path / "legacy_temp_fallback"
        legacy_dir.mkdir()
        paths._verify_or_secure_temp_dir(legacy_dir, create=False)
        hardened_sids = _inspect_win32_dacl_sids(legacy_dir)
        assert hardened_sids.isdisjoint(paths._WIN_INSECURE_TRUSTEE_SIDS)

        # 3. Real NTFS junction passed to _verify_win32_dir_owner is rejected on handle!
        real_target = tmp_path / "junction_target"
        real_target.mkdir()
        junc = tmp_path / "evil_junction"
        comspec = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
        res = subprocess.run(  # noqa: S603
            [comspec, "/c", "mklink", "/J", str(junc), str(real_target)],
            capture_output=True,
            timeout=10,
            check=False,
        )
        if res.returncode == 0 and junc.exists():
            try:
                cur_sid = paths._current_user_sid_win32()
                assert cur_sid is not None
                with pytest.raises(ValueError, match="symlink, junction"):
                    paths._verify_win32_dir_owner(junc, cur_sid)
            finally:
                subprocess.run(  # noqa: S603
                    [comspec, "/c", "rmdir", str(junc)],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )

        # 4. atomic_write_bytes creates new parent directories with mode=0o700
        priv_sub = tmp_path / "atomic_priv_dir" / "runtime.json"
        fg.atomic_write_bytes(priv_sub, b'{"ok": true}')
        assert _inspect_win32_dacl_sids(priv_sub.parent).isdisjoint(
            paths._WIN_INSECURE_TRUSTEE_SIDS
        )


# =============================================================================
# 6. BUG-006 (P1): desktop_prefs backup/restore, validation, rollback & live tray
# =============================================================================


class _FakeLiveTray:
    def __init__(self) -> None:
        self.is_running = True
        self.states: list[TrayState] = []

    def show_notification(self, *_a: Any, **_kw: Any) -> bool:
        return True

    def update_state(self, state: TrayState) -> None:
        self.states.append(state)


@pytest.mark.unit
def test_bug_006_config_backup_desktop_prefs_roundtrip_rollback_and_tray(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, cat = _new_engine_and_catalog(tmp_path)
    tray = _FakeLiveTray()
    eng.get_auto_chains().set_tray_notifier(tray.show_notification)
    svc = cb.ConfigBackupService(eng, cat)

    eng.get_easy_prefs_store().save_desktop_prefs(
        ui_open_mode="browser",
        global_hotkeys_enabled=True,
        global_hotkey_bindings={
            "pause": "Ctrl+Alt+F7",
            "cycle_preset": "Ctrl+Alt+F8",
            "toggle_haptics": "Ctrl+Alt+F12",
        },
    )
    bundle = svc.export_bundle()
    dp = bundle["easy_prefs"]["desktop_prefs"]
    assert dp == {
        "ui_open_mode": "browser",
        "global_hotkeys_enabled": True,
        "global_hotkey_bindings": {
            "pause": "Ctrl+Alt+F7",
            "cycle_preset": "Ctrl+Alt+F8",
            "toggle_haptics": "Ctrl+Alt+F12",
        },
    }

    # Validation rejects unknown keys, invalid mode, forbidden hotkeys, duplicate hotkeys
    for bad_dp in (
        {"ui_open_mode": "browser", "host_path": r"C:\secret"},
        {"ui_open_mode": "electron"},
        {"global_hotkeys_enabled": "yes"},
        {"global_hotkey_bindings": {"pause": "Alt+F4"}},
        {"global_hotkey_bindings": {"pause": "Ctrl+Alt+F9", "cycle_preset": "Ctrl+Alt+F9"}},
        {"global_hotkey_bindings": {"pause": "Ctrl+Alt+F8"}},  # collides with existing cycle_preset
    ):
        with pytest.raises(ValueError):
            svc.import_bundle(
                _base_bundle(easy_prefs={"desktop_prefs": bad_dp}), mode="merge", dry_run=True
            )

    # Dry-run replace diff detects desktop_prefs reset when omitted
    dry_rep = svc.import_bundle(_base_bundle(), mode="replace", dry_run=True)
    assert "desktop_prefs" in dry_rep["diff"]["easy_prefs"]["changed_keys"]

    # Apply replace -> resets desktop_prefs and triggers live tray refresh via auto_chains discovery
    tray.states.clear()
    svc.import_bundle(_base_bundle(), mode="replace", dry_run=False)
    assert eng.get_easy_prefs_store().get_desktop_prefs()["ui_open_mode"] == "app_window"
    assert tray.states and tray.states[-1].ui_open_mode == "app_window"
    assert tray.states[-1].global_hotkeys_enabled is False

    # Restore exported bundle -> restores desktop_prefs and refreshes tray
    tray.states.clear()
    svc.import_bundle(bundle, mode="merge", dry_run=False)
    restored = eng.get_easy_prefs_store().get_desktop_prefs()
    assert restored == dp
    assert tray.states and tray.states[-1].ui_open_mode == "browser"
    assert tray.states[-1].global_hotkeys_enabled is True
    assert dict(tray.states[-1].global_hotkey_bindings) == dp["global_hotkey_bindings"]

    # Rollback on apply failure restores prior desktop_prefs and refreshes tray
    def _boom_write(*_a: Any, **_kw: Any) -> None:
        raise PermissionError("disk denied")

    tray.states.clear()
    with monkeypatch.context() as mp:
        mp.setattr(EasyPrefsStore, "_write_doc_locked", _boom_write)
        with pytest.raises(PermissionError):
            svc.import_bundle(_base_bundle(), mode="replace", dry_run=False)
    assert eng.get_easy_prefs_store().get_desktop_prefs() == dp
    assert tray.states and tray.states[-1].ui_open_mode == "browser"


# =============================================================================
# 7 & 10. BUG-007 (P1) & BUG-030 (P2): Hard-crash journal recovery & raw profile rollback
# =============================================================================


@pytest.mark.unit
def test_bug_007_hard_crash_mid_replace_recovers_on_next_startup(tmp_path: pathlib.Path) -> None:
    data_root = tmp_path / "crash_root"
    eng, cat = _new_engine_and_catalog(data_root)

    # Seed pre-import custom state across all 4 stores (including forward-compat profile extra!)
    keep_prof = ProfileConfigModel(id="keep_custom", name="Keep Custom", lightbar_rgb=(1, 2, 3))
    eng.save_custom_profile(keep_prof)
    keep_path = data_root / "profiles" / "keep_custom.json"
    raw_keep_obj = json.loads(keep_path.read_text(encoding="utf-8"))
    raw_keep_obj["future_v2_tag"] = "survive_hard_crash"
    keep_bytes = (json.dumps(raw_keep_obj, indent=2) + "\n").encode("utf-8")
    keep_path.write_bytes(keep_bytes)

    cat.upsert_user_game(
        {"id": "keep_game", "title": "Keep Game", "exe_names": ["keepgame.exe"]}
    )
    cat.upsert_user_mod(_sample_user_mod("keep_mod"))
    eng.persist_pro_feature_config("led_effects", {"mode": "battery"})
    eng.get_easy_prefs_store().add_ignored_exe("keep.exe")
    eng.get_easy_prefs_store().save_desktop_prefs(ui_open_mode="browser")

    # Spawn a real child process that performs mode='replace' and crashes via os._exit(42) at Step 4
    crash_script = (
        "import os, pathlib\n"
        "from dualsense_bridge.core._runtime import _config_backup as cb\n"
        "from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore\n"
        "from dualsense_bridge.core.catalog_sync import CatalogManager\n"
        "from dualsense_bridge.core.engine import DualSenseWorkbenchEngine\n"
        "from dualsense_bridge.core.profiles import ProfileConfigModel\n"
        "from dualsense_bridge.transport.mock import MockDualSenseTransport\n"
        f"root = pathlib.Path({str(data_root)!r})\n"
        "tx = MockDualSenseTransport(wire_mode='usb')\n"
        "tx.open()\n"
        "eng = DualSenseWorkbenchEngine(tx, profile_dir=root / 'profiles', explicit_mock=True)\n"
        "cat = CatalogManager(catalogs_dir=root / 'catalogs')\n"
        "EasyPrefsStore._write_doc_locked = lambda *a, **kw: os._exit(42)\n"
        "p_aborted = ProfileConfigModel(id='aborted_new', name='Aborted').model_dump(mode='json')\n"
        "bundle = {\n"
        "    'schema_version': 1, 'kind': cb.BACKUP_KIND,\n"
        "    'profiles': [p_aborted],\n"
        "    'user_games': [], 'user_mods': [], 'easy_prefs': {'ignored_exes': ['new.exe']},\n"
        "    'pro_settings': {'schema_version': 1, 'led_effects': {'mode': 'static'}},\n"
        "}\n"
        "cb.ConfigBackupService(eng, cat).import_bundle(bundle, mode='replace', dry_run=False)\n"
    )
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", crash_script],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 42, f"Expected os._exit(42), got {proc.returncode}: {proc.stderr}"
    journal_path = data_root / bj.BACKUP_JOURNAL_FILENAME
    assert journal_path.is_file(), "Pending journal must exist on disk after abrupt crash"
    assert not keep_path.exists(), "Step 1 must have pruned keep_custom before crash"
    assert (data_root / "profiles" / "aborted_new.json").exists()

    # Next startup automatically rolls back ALL 4 stores and removes journal + temp files!
    eng2, cat2 = _new_engine_and_catalog(data_root)
    assert keep_path.read_bytes() == keep_bytes
    assert eng2.get_profile("keep_custom").name == "Keep Custom"
    assert not (data_root / "profiles" / "aborted_new.json").exists()
    with pytest.raises(KeyError):
        eng2.get_profile("aborted_new")
    assert [g.id for g in cat2.list_user_games()] == ["keep_game"]
    assert [m.id for m in cat2.list_user_mods()] == ["keep_mod"]
    assert eng2._fw2.get_led_effects_status()["config"]["mode"] == "battery"
    assert "keep.exe" in eng2.get_easy_prefs_store().get_ignored_exes()
    assert eng2.get_easy_prefs_store().get_desktop_prefs()["ui_open_mode"] == "browser"
    assert not journal_path.exists()
    assert list(data_root.rglob("*.tmp")) == []

    # Successful replace commit also leaves zero journal/temp files
    cb.ConfigBackupService(eng2, cat2).import_bundle(_base_bundle(), mode="replace", dry_run=False)
    assert not journal_path.exists()
    assert list(data_root.rglob("*.tmp")) == []


@pytest.mark.unit
def test_bug_030_rollback_preserves_profile_raw_bytes_and_validates(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, cat = _new_engine_and_catalog(tmp_path)
    p_path = tmp_path / "profiles" / "custom_v2.json"
    p_path.parent.mkdir(parents=True, exist_ok=True)
    raw_doc = {
        **ProfileConfigModel(id="custom_v2", name="Custom V2").model_dump(mode="json"),
        "future_v2_root": "keep_verbatim",
    }
    raw_doc["left_trigger"]["v2_extra_param"] = 77
    orig_bytes = (json.dumps(raw_doc, indent=2) + "\n").encode("utf-8")
    p_path.write_bytes(orig_bytes)

    eng2, cat2 = _new_engine_and_catalog(tmp_path)
    svc = cb.ConfigBackupService(eng2, cat2)
    assert eng2._profiles._disk_extras["custom_v2"]["future_v2_root"] == "keep_verbatim"

    def _boom_write(*_a: Any, **_kw: Any) -> None:
        raise PermissionError("step 4 failed")

    with monkeypatch.context() as mp:
        mp.setattr(EasyPrefsStore, "_write_doc_locked", _boom_write)
        with pytest.raises(PermissionError):
            svc.import_bundle(_base_bundle(), mode="replace", dry_run=False)

    assert p_path.read_bytes() == orig_bytes
    assert eng2._profiles._disk_extras["custom_v2"]["future_v2_root"] == "keep_verbatim"
    assert eng2._profiles._disk_extras["custom_v2"]["left_trigger"]["v2_extra_param"] == 77
    # Subsequent save still preserves restored _disk_extras
    eng2.save_custom_profile(ProfileConfigModel(id="custom_v2", name="Custom V2 Updated"))
    saved_after = json.loads(p_path.read_text(encoding="utf-8"))
    assert saved_after["future_v2_root"] == "keep_verbatim"
    assert saved_after["left_trigger"]["v2_extra_param"] == 77

    # Negative: corrupt/invalid rollback payload cannot bypass ProfileStore validation
    bad_payload = json.dumps(
        {"id": "custom_v2", "name": "Bad", "left_trigger": {"mode": "unsafe_0xFC"}}
    ).encode("utf-8")
    with pytest.raises((ValueError, ValidationError)):
        eng2._profiles.restore_raw_file("custom_v2", bad_payload)


# =============================================================================
# 8. CONCURRENCY-014 (P1): ProSettingsStore.merge_snapshot & backup lock sync
# =============================================================================


@pytest.mark.unit
def test_concurrency_014_merge_snapshot_and_synchronized_export_dry_run(
    tmp_path: pathlib.Path,
) -> None:
    # (a) Concurrent merge_snapshot() and save_subsystem() lose zero updates
    store = ps.ProSettingsStore(tmp_path / "settings.json")
    store.save_subsystem("led_effects", {"mode": "static"})
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def _t_merge() -> None:
        try:
            barrier.wait()
            for i in range(15):
                store.merge_snapshot({"dsx_udp": {"ttl_seconds": float(i + 1)}})
        except BaseException as exc:
            errors.append(exc)

    def _t_sub() -> None:
        try:
            barrier.wait()
            for _ in range(15):
                store.save_subsystem("led_effects", {"mode": "battery"})
        except BaseException as exc:
            errors.append(exc)

    t1, t2 = threading.Thread(target=_t_merge), threading.Thread(target=_t_sub)
    t1.start()
    t2.start()
    t1.join(timeout=15.0)
    t2.join(timeout=15.0)
    assert not errors
    final_doc = store.load()
    assert final_doc["led_effects"]["mode"] == "battery"
    assert final_doc["dsx_udp"]["ttl_seconds"] == pytest.approx(15.0)

    # (b) export_bundle() and dry_run import never emit mixed-generation torn snapshots
    eng, cat = _new_engine_and_catalog(tmp_path / "sync_root")
    svc = cb.ConfigBackupService(eng, cat)
    gen_a = _base_bundle(
        profiles=[ProfileConfigModel(id="gen_a_prof", name="Gen A").model_dump(mode="json")],
        easy_prefs={"ignored_exes": ["gen_a.exe"]},
        pro_settings={"schema_version": 1, "led_effects": {"mode": "battery"}},
    )
    gen_b = _base_bundle(
        profiles=[ProfileConfigModel(id="gen_b_prof", name="Gen B").model_dump(mode="json")],
        easy_prefs={"ignored_exes": ["gen_b.exe"]},
        pro_settings={"schema_version": 1, "led_effects": {"mode": "audio_reactive"}},
    )
    svc.import_bundle(gen_a, mode="replace", dry_run=False)
    stop_evt = threading.Event()
    torn_observations: list[tuple[set[str], list[str], str]] = []

    def _writer() -> None:
        try:
            for idx in range(10):
                svc.import_bundle(gen_b if idx % 2 == 0 else gen_a, mode="replace", dry_run=False)
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop_evt.set()

    def _reader() -> None:
        try:
            while not stop_evt.is_set():
                snap = svc.export_bundle()
                pids = {p["id"] for p in snap["profiles"]}
                exes = list(snap["easy_prefs"].get("ignored_exes", ()))
                led = str(snap["pro_settings"]["led_effects"]["mode"])
                ok_a = pids == {"gen_a_prof"} and exes == ["gen_a.exe"] and led == "battery"
                ok_b = pids == {"gen_b_prof"} and exes == ["gen_b.exe"] and led == "audio_reactive"
                if not (ok_a or ok_b):
                    torn_observations.append((pids, exes, led))
                svc.import_bundle(gen_a, mode="replace", dry_run=True)
        except BaseException as exc:
            errors.append(exc)

    tw, tr = threading.Thread(target=_writer), threading.Thread(target=_reader)
    tw.start()
    tr.start()
    tw.join(timeout=20.0)
    tr.join(timeout=20.0)
    assert not tw.is_alive() and not tr.is_alive()
    assert not errors
    assert torn_observations == []


# =============================================================================
# 9. BUG-019 (P2): Iterative depth check before json.dumps prevents RecursionError
# =============================================================================


@pytest.mark.unit
def test_bug_019_deep_bundle_raises_value_error_not_recursion_error(
    tmp_path: pathlib.Path,
) -> None:
    eng, _ = _new_engine_and_catalog(tmp_path)
    svc = cb.ConfigBackupService(eng)
    deep: dict[str, Any] = {"leaf": 1}
    for _ in range(5000):
        deep = {"n": deep}
    with pytest.raises(ValueError, match="maximum nesting depth"):
        svc.import_bundle(_base_bundle(pro_settings=deep), mode="merge", dry_run=True)

    # Negative criteria: NaN and max_bytes checks still fail closed with ValueError
    with pytest.raises(ValueError):
        cb._check_bundle_size_and_keys(
            _base_bundle(pro_settings={"dsx_udp": {"ttl_seconds": float("nan")}})
        )
    with pytest.raises(ValueError, match="safety cap"):
        cb._check_bundle_size_and_keys(_base_bundle(app_version="z" * (cb.MAX_BACKUP_BYTES + 16)))


# =============================================================================
# 11. SEC-001 (_config_backup half): Mod shadowing, trust='verified', diff URLs
# =============================================================================


@pytest.mark.unit
def test_sec_001_config_backup_mod_shadowing_trust_and_diff_urls(tmp_path: pathlib.Path) -> None:
    eng, cat = _new_engine_and_catalog(tmp_path)
    svc_with_cat = cb.ConfigBackupService(eng, cat)
    svc_no_cat = cb.ConfigBackupService(eng, None)
    bundled_id = ModCatalog().list_entries()[0].id

    # (a) Exact and case-variant bundled mod ID collisions rejected (with AND without catalog)
    for bad_id in (bundled_id, bundled_id.upper()):
        b_col = _base_bundle(user_mods=[_sample_user_mod(bad_id, trust="community")])
        with pytest.raises(ValueError, match="cannot override curated"):
            svc_with_cat.import_bundle(b_col, mode="merge", dry_run=True)
        with pytest.raises(ValueError, match="cannot override curated"):
            svc_no_cat.import_bundle(b_col, mode="merge", dry_run=True)

    # (b) Synced mod ID collision rejected case-insensitively
    synced_entry = ModCatalogEntry.model_validate(_sample_user_mod("synced_curated_mod"))
    cat._synced_mods = (synced_entry,)
    with pytest.raises(ValueError, match="cannot override curated"):
        svc_with_cat.import_bundle(
            _base_bundle(user_mods=[_sample_user_mod("SYNCED_CURATED_MOD", trust="community")]),
            mode="merge",
            dry_run=True,
        )

    # (c) trust='verified' forbidden on user-sourced entries
    with pytest.raises(ValueError, match="trust='verified'"):
        svc_with_cat.import_bundle(
            _base_bundle(user_mods=[_sample_user_mod("unique_user_mod", trust="verified")]),
            mode="merge",
            dry_run=True,
        )

    # (d) Valid community user mod surfaces external repo/release URLs in dry-run diff
    valid_mod = _sample_user_mod("unique_user_mod", trust="community")
    res = svc_with_cat.import_bundle(
        _base_bundle(user_mods=[valid_mod]), mode="merge", dry_run=True
    )
    um_diff = res["diff"]["user_mods"]
    assert um_diff["added"] == ["unique_user_mod"]
    assert um_diff["incoming_urls"] == [
        {
            "id": "unique_user_mod",
            "repo": "example/unique_user_mod",
            "page_url": "https://github.com/example/unique_user_mod/releases",
            "release_api_url": "https://api.github.com/repos/example/unique_user_mod/releases/latest",
            "trust": "community",
            "pinned_sha256": "a" * 64,
        }
    ]


# =============================================================================
# 12, 13, 14. BUG-009, BUG-026, BUG-027: _pro_settings forward-compat, TTL, schema_version
# =============================================================================


@pytest.mark.unit
def test_bug_009_future_schema_unknown_enum_preserved_on_unrelated_save(
    tmp_path: pathlib.Path,
) -> None:
    settings_path = tmp_path / "settings.json"
    future_doc = {
        "schema_version": 2,
        "led_effects": {
            "mode": "future_v2_aurora_pulse",
            "v2_intensity": 0.9,
            "api_key": "must_be_stripped",
        },
        "power_guardian": {"enabled": True},
    }
    settings_path.write_text(json.dumps(future_doc, indent=2), encoding="utf-8")

    eng, _ = _new_engine_and_catalog(tmp_path)
    # Live runtime stays on safe fallback (never applies invalid future enum)
    assert eng._fw2.get_led_effects_status()["config"]["mode"] == "static"

    # Saving unrelated subsystem preserves future led_effects section and schema_version intact
    store = ps.resolve_engine_settings_store(eng)
    store.save_subsystem("power_guardian", {"enabled": False})
    on_disk = json.loads(settings_path.read_text(encoding="utf-8"))
    assert on_disk["schema_version"] == 2
    assert on_disk["power_guardian"]["enabled"] is False
    assert on_disk["led_effects"]["mode"] == "future_v2_aurora_pulse"
    assert on_disk["led_effects"]["v2_intensity"] == pytest.approx(0.9)
    assert "api_key" not in on_disk["led_effects"]


@pytest.mark.unit
def test_bug_026_set_dsx_ttl_seconds_validation_and_setter_sync(tmp_path: pathlib.Path) -> None:
    eng, _ = _new_engine_and_catalog(tmp_path)
    applied_ttls: list[float] = []

    class _FakeDsx:
        ttl_seconds = 5.0

        def set_ttl_seconds(self, val: float) -> None:
            applied_ttls.append(val)
            self.ttl_seconds = val

    eng.bind_dsx_server(_FakeDsx())
    for bad in (
        float("nan"), float("inf"), float("-inf"), True, False, -1.0, 0.0005, 86400.1, "5.0"
    ):
        with pytest.raises(ValueError):
            eng.set_dsx_ttl_seconds(cast(Any, bad))
    assert applied_ttls == []

    for valid in (0.0, 0.001, 12.5, 86400.0):
        eng.set_dsx_ttl_seconds(valid)
        assert eng.get_dsx_ttl_seconds() == pytest.approx(valid)
    assert applied_ttls == [0.0, 0.001, 12.5, 86400.0]

    # export_bundle() serializes strictly with allow_nan=False
    bundle = cb.ConfigBackupService(eng).export_bundle()
    json.dumps(bundle, allow_nan=False)
    assert bundle["pro_settings"]["dsx_udp"]["ttl_seconds"] == pytest.approx(86400.0)


@pytest.mark.unit
def test_bug_027_snapshot_reports_preserved_future_schema_version(tmp_path: pathlib.Path) -> None:
    eng, _ = _new_engine_and_catalog(tmp_path)
    # Missing settings.json defaults cleanly to SETTINGS_SCHEMA_VERSION (1)
    assert ps.snapshot_engine_pro_settings(eng)["schema_version"] == ps.SETTINGS_SCHEMA_VERSION

    settings_path = tmp_path / "settings.json"
    settings_path.write_text(
        json.dumps({"schema_version": 999, "power_guardian": {"enabled": True}}),
        encoding="utf-8",
    )
    snap = ps.snapshot_engine_pro_settings(eng)
    assert snap["schema_version"] == 999

    # Exported v1 backup bundle still passes import_bundle validation cleanly
    svc = cb.ConfigBackupService(eng)
    exported = svc.export_bundle()
    assert exported["pro_settings"]["schema_version"] == ps.SETTINGS_SCHEMA_VERSION
    assert svc.import_bundle(exported, mode="merge", dry_run=True)["dry_run"] is True


# =============================================================================
# 15. CONCURRENCY-016 (P1): Transient OSError in ProfileStore != corruption
# =============================================================================


@pytest.mark.unit
def test_concurrency_016_profile_store_transient_oserror_not_corrupt(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pdir = tmp_path / "profiles"
    pdir.mkdir()
    locked_prof = ProfileConfigModel(id="locked_valid", name="Locked Valid")
    locked_path = pdir / "locked_valid.json"
    locked_path.write_text(
        json.dumps(locked_prof.model_dump(mode="json"), indent=2), encoding="utf-8"
    )
    corrupt_path = pdir / "corrupt_bad.json"
    corrupt_path.write_text("{not valid json", encoding="utf-8")

    # Speed up retry delays for this test while still using real Win32 exclusive lock
    with monkeypatch.context() as mp:
        mp.setattr(fg, "_REPLACE_RETRY_DELAYS", (0.001,))
        with _win32_exclusive_lock(locked_path):
            if sys.platform != "win32":
                orig_read = fg.read_bounded_regular_text

                def _perm_read(p: pathlib.Path, **kw: Any) -> str:
                    if p == locked_path:
                        raise PermissionError("busy")
                    return orig_read(p, **kw)

                mp.setattr(fg, "read_bounded_regular_text", _perm_read)
            store = ProfileStore(pdir)
            assert "locked_valid" not in store._corrupt_stems
            assert "corrupt_bad" in store._corrupt_stems
            assert list(pdir.glob("locked_valid.json.corrupt*.bak")) == []

    # After transient lock releases, ProfileStore recovers the valid profile cleanly
    assert store.get("locked_valid").name == "Locked Valid"
    assert "locked_valid" not in store._corrupt_stems
    assert list(pdir.glob("locked_valid.json.corrupt*.bak")) == []

    # Genuinely malformed profile is still quarantined when overwritten
    store.save(ProfileConfigModel(id="corrupt_bad", name="Replaced Bad"))
    assert len(list(pdir.glob("corrupt_bad.json.corrupt*.bak"))) == 1
