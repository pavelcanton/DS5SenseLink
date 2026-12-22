"""Regression & security test suite for DS5SenseLink v0.8.4 Batch C (mods, DSX, catalog)."""

from __future__ import annotations

import asyncio
import ctypes
import hashlib
import io
import json
import pathlib
import sys
import threading
import time
import zipfile
from typing import Any

import pytest

from dualsense_bridge.core import _scan_policy as scan_policy
from dualsense_bridge.core._runtime._fs_guard import CrossLoopAsyncGate
from dualsense_bridge.core.catalog_sync import DEFAULT_CATALOG_SYNC_BASE, CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods import _dsx_transport as dsx_transport
from dualsense_bridge.mods import _installer_health as installer_health
from dualsense_bridge.mods import _installer_paths as installer_paths
from dualsense_bridge.mods import _installer_update_tx as update_tx
from dualsense_bridge.mods import installer as installer_mod
from dualsense_bridge.mods._dsx_codec import process_dsx_packet
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport

_GENERIC_WRITE = 0x40000000
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x80
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_engine() -> DualSenseWorkbenchEngine:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    return DualSenseWorkbenchEngine(mock, explicit_mock=True)


def _dsx_wire(instructions: list[dict[str, Any]]) -> bytes:
    return json.dumps({"instructions": instructions}).encode("utf-8")


def _sample_mod_payload(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "custom_user_mod",
        "name": "Custom User Mod",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["rdr2"],
        "repo": "example-user/custom-mod",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 5,
        "trust": "community",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/example-user/custom-mod/releases/latest",
        "page_url": "https://github.com/example-user/custom-mod/releases",
        "notes": "Custom test mod",
    }
    base.update(overrides)
    return base


# =============================================================================
# BUG-003: Crash-recovery retry threads pending_install.json planned_created_files
# =============================================================================


@pytest.mark.unit
def test_bug_003_crash_retry_preserves_created_classification_and_prunes_obsolete(
    tmp_path: pathlib.Path,
) -> None:
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / "vanilla.dll").write_bytes(b"MOD_V1_PARTIAL")
    (game_dir / "vanilla_dropped.dll").write_bytes(b"MOD_V1_DROPPED_OVERWRITE")
    (game_dir / "mod_new.dll").write_bytes(b"MOD_V1_NEW")
    (game_dir / "sub").mkdir()
    (game_dir / "sub" / "dropped_v1.dll").write_bytes(b"MOD_V1_ORPHAN")

    staging_root, backup_root = tmp_path / "staging", tmp_path / "backups"
    bkp_dir = backup_root / "retry_mod"
    (bkp_dir / "files").mkdir(parents=True)
    (bkp_dir / "files" / "vanilla.dll").write_bytes(b"ORIGINAL_VANILLA")
    (bkp_dir / "files" / "vanilla_dropped.dll").write_bytes(b"ORIGINAL_VANILLA_DROPPED")
    (bkp_dir / "pending_install.json").write_text(
        json.dumps(
            {
                "mod_id": "retry_mod",
                "target_dir": str(game_dir.resolve()),
                "planned_files": [
                    "vanilla.dll",
                    "vanilla_dropped.dll",
                    "mod_new.dll",
                    "sub/dropped_v1.dll",
                ],
                "planned_created_files": ["mod_new.dll", "sub/dropped_v1.dll"],
            }
        ),
        encoding="utf-8",
    )

    inst = ModInstaller(staging_root=staging_root, backup_root=backup_root)
    inst.stage_local_zip(
        "retry_mod",
        "v2.zip",
        _zip_bytes(
            {
                "vanilla.dll": b"MOD_V2_OVERWRITE",
                "mod_new.dll": b"MOD_V2_NEW",
                "brand_new.ini": b"MOD_V2_INI",
            }
        ),
    )

    rec = inst.install_staged_zip("retry_mod", game_dir, version="2.0", game_id="rdr2")

    assert set(rec.created_files) == {"mod_new.dll", "brand_new.ini"}
    assert list(rec.backed_up_files) == ["vanilla.dll"]
    # Preserved vanilla backups are never misclassified or deleted
    assert (bkp_dir / "files" / "vanilla.dll").read_bytes() == b"ORIGINAL_VANILLA"
    assert not (bkp_dir / "files" / "mod_new.dll").exists()
    # Unreferenced preserved vanilla file is restored, NOT deleted
    assert (game_dir / "vanilla_dropped.dll").read_bytes() == b"ORIGINAL_VANILLA_DROPPED"
    assert not (bkp_dir / "files" / "vanilla_dropped.dll").exists()
    # Obsolete prior created file is unlinked and its empty parent dir pruned
    assert not (game_dir / "sub" / "dropped_v1.dll").exists()
    assert not (game_dir / "sub").exists()
    assert not (bkp_dir / "pending_install.json").exists()

    # Subsequent uninstall cleanly deletes all created files and restores original vanilla
    inst.uninstall_mod("retry_mod")
    assert (game_dir / "vanilla.dll").read_bytes() == b"ORIGINAL_VANILLA"
    assert not (game_dir / "mod_new.dll").exists()
    assert not (game_dir / "brand_new.ini").exists()
    assert (game_dir / "vanilla_dropped.dll").read_bytes() == b"ORIGINAL_VANILLA_DROPPED"


@pytest.mark.unit
def test_bug_003_crash_retry_without_any_vanilla_backups(tmp_path: pathlib.Path) -> None:
    """Even when preserved vanilla backups are empty, prior planned_created_files still thread."""
    game_dir = tmp_path / "game_pure"
    game_dir.mkdir()
    (game_dir / "only_new.dll").write_bytes(b"ATTEMPT1_NEW")
    (game_dir / "obsolete.ini").write_bytes(b"ATTEMPT1_OBSOLETE")

    staging_root, backup_root = tmp_path / "st", tmp_path / "bk"
    bkp_dir = backup_root / "pure_mod"
    bkp_dir.mkdir(parents=True)
    (bkp_dir / "pending_install.json").write_text(
        json.dumps(
            {
                "mod_id": "pure_mod",
                "target_dir": str(game_dir.resolve()),
                "planned_files": ["only_new.dll", "obsolete.ini"],
                "planned_created_files": ["only_new.dll", "obsolete.ini"],
            }
        ),
        encoding="utf-8",
    )

    inst = ModInstaller(staging_root=staging_root, backup_root=backup_root)
    inst.stage_local_zip("pure_mod", "v2.zip", _zip_bytes({"only_new.dll": b"ATTEMPT2_NEW"}))
    rec = inst.install_staged_zip("pure_mod", game_dir, version="2.0", game_id="rdr2")

    assert list(rec.created_files) == ["only_new.dll"]
    assert list(rec.backed_up_files) == []
    assert not (game_dir / "obsolete.ini").exists()
    assert (game_dir / "only_new.dll").read_bytes() == b"ATTEMPT2_NEW"


# =============================================================================
# BUG-004: Case-insensitive direct_hid_games readiness check
# =============================================================================


@pytest.mark.unit
def test_bug_004_mixed_case_game_id_yield_readiness(tmp_path: pathlib.Path) -> None:
    entry = ModCatalogEntry.model_validate(
        _sample_mod_payload(
            id="mixed_yield_mod",
            games=["Forza_Horizon_6", "CyberPunk_2077"],
            bridge_mode="direct_hid_yield",
        )
    )
    cat = ModCatalog([entry])
    game_dir = tmp_path / "fh6"
    game_dir.mkdir()
    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    inst.stage_local_zip("mixed_yield_mod", "m.zip", _zip_bytes({"mod.dll": b"DLL"}))
    inst.install_staged_zip("mixed_yield_mod", game_dir, version="1.0", game_id="Forza_Horizon_6")

    # Lowercased yield set (as stored by YieldPolicyController) matches mixed-case manifest game_id
    ready_h = inst.verify_installed_health(
        "mixed_yield_mod", catalog=cat, direct_hid_yield_games=["forza_horizon_6"]
    )[0]
    assert ready_h.yield_or_dsx_ready is True

    # Negative criteria: unrelated game or empty yield set MUST report False
    other_h = inst.verify_installed_health(
        "mixed_yield_mod", catalog=cat, direct_hid_yield_games=["cyberpunk_2077"]
    )[0]
    assert other_h.yield_or_dsx_ready is False
    empty_h = inst.verify_installed_health(
        "mixed_yield_mod", catalog=cat, direct_hid_yield_games=[]
    )[0]
    assert empty_h.yield_or_dsx_ready is False

    # Direct helper: empty manifest game_id matches entry.games case-insensitively
    _gid, fallback_ready = installer_health._resolve_health_readiness(
        "mixed_yield_mod", "", cat, frozenset({"CYBERPUNK_2077"}), False
    )
    assert fallback_ready is True
    _gid2, fallback_off = installer_health._resolve_health_readiness(
        "mixed_yield_mod", "", cat, frozenset({"other_game"}), False
    )
    assert fallback_off is False


# =============================================================================
# BUG-011: Install-time SHA-256 recording & live hash verification in health
# =============================================================================


@pytest.mark.unit
def test_bug_011_verify_installed_health_detects_steam_overwrite_and_supports_legacy(
    tmp_path: pathlib.Path,
) -> None:
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / "dinput8.dll").write_bytes(b"VANILLA_V1")

    bk_root = tmp_path / "bk"
    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=bk_root)
    inst.stage_local_zip(
        "hash_mod",
        "m.zip",
        _zip_bytes({"dinput8.dll": b"MOD_DLL_BYTES", "config/mod.ini": b"MOD_INI"}),
    )
    rec = inst.install_staged_zip("hash_mod", game_dir, version="1.0", game_id="rdr2")

    assert rec.file_hashes == {
        "config/mod.ini": _sha256(b"MOD_INI"),
        "dinput8.dll": _sha256(b"MOD_DLL_BYTES"),
    }
    mf_path = bk_root / "hash_mod" / "install_manifest.json"
    mf_disk = json.loads(mf_path.read_text(encoding="utf-8"))
    assert mf_disk["file_hashes"] == rec.file_hashes

    h_ok = inst.verify_installed_health("hash_mod")[0]
    assert h_ok.healthy is True
    assert h_ok.missing_files_count == 0
    assert h_ok.modified_files_count == 0
    assert h_ok.can_auto_repair is False

    # Simulate Steam patch overwriting modded dinput8.dll (file still exists on disk!)
    (game_dir / "dinput8.dll").write_bytes(b"STEAM_PATCH_V2_BINARY")
    h_clobbered = inst.verify_installed_health("hash_mod")[0]
    assert h_clobbered.healthy is False
    assert h_clobbered.missing_files_count == 0
    assert h_clobbered.modified_files_count == 1
    assert h_clobbered.backup_intact is True
    assert h_clobbered.can_auto_repair is True
    assert h_clobbered.to_public_dict()["modified_files_count"] == 1

    # Negative criteria: legacy manifest lacking file_hashes stays backward-compatible
    mf_disk.pop("file_hashes")
    mf_path.write_text(json.dumps(mf_disk), encoding="utf-8")
    h_legacy = inst.verify_installed_health("hash_mod")[0]
    assert h_legacy.healthy is True
    assert h_legacy.modified_files_count == 0


# =============================================================================
# BUG-012: Drift-guarded uninstall_mod & rollback_game_mods
# =============================================================================


@pytest.mark.unit
def test_bug_012_rollback_refuses_downgrade_of_drifted_vanilla_v2_unless_forced(
    tmp_path: pathlib.Path,
) -> None:
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / "game.dll").write_bytes(b"VANILLA_V1")

    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    inst.stage_local_zip(
        "drift_mod",
        "m.zip",
        _zip_bytes({"game.dll": b"MOD_PATCHED_DLL", "mod_only.ini": b"INI"}),
    )
    inst.install_staged_zip("drift_mod", game_dir, version="1.0", game_id="rdr2")

    # Simulate Steam game update replacing game.dll with newer vanilla V2
    (game_dir / "game.dll").write_bytes(b"STEAM_VANILLA_V2")

    # Default uninstall_mod refuses to downgrade V2 back to V1
    with pytest.raises(ValueError, match="drifted|modified"):
        inst.uninstall_mod("drift_mod")
    assert (game_dir / "game.dll").read_bytes() == b"STEAM_VANILLA_V2"
    assert (game_dir / "mod_only.ini").is_file()

    # Default rollback_game_mods reports failure and preserves newer V2 file
    rb = inst.rollback_game_mods("rdr2")
    assert rb["rolled_back"] == []
    assert rb["restored_files"] == 0
    assert len(rb["failed"]) == 1
    assert rb["failed"][0]["mod_id"] == "drift_mod"
    assert (game_dir / "game.dll").read_bytes() == b"STEAM_VANILLA_V2"

    # Explicit force=True overrides drift guard and restores V1 backup
    rb_force = inst.rollback_game_mods("rdr2", force=True)
    assert rb_force["rolled_back"] == ["drift_mod"]
    assert rb_force["failed"] == []
    assert (game_dir / "game.dll").read_bytes() == b"VANILLA_V1"
    assert not (game_dir / "mod_only.ini").exists()


@pytest.mark.unit
def test_bug_012_clean_uninstall_still_restores_when_hashes_match(tmp_path: pathlib.Path) -> None:
    """Negative criteria: unmodified installed mod files restore vanilla V1 cleanly."""
    game_dir = tmp_path / "game_clean"
    game_dir.mkdir()
    (game_dir / "game.dll").write_bytes(b"VANILLA_V1")

    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    inst.stage_local_zip("clean_mod", "m.zip", _zip_bytes({"game.dll": b"MOD_V1"}))
    inst.install_staged_zip("clean_mod", game_dir, version="1.0", game_id="rdr2")

    res = inst.uninstall_mod("clean_mod")
    assert res["restored_files"] == 1
    assert (game_dir / "game.dll").read_bytes() == b"VANILLA_V1"


# =============================================================================
# CONCURRENCY-017: _remove_live_commit_marker WinError 5/32 retry & symlink-first
# =============================================================================


@pytest.mark.unit
def test_concurrency_017_remove_live_commit_marker_retries_winerror_and_checks_symlink_first(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bkp_dir = tmp_path / "mod_bkp"
    bkp_dir.mkdir()
    mf = bkp_dir / "install_manifest.json"
    mf.write_text("{}", encoding="utf-8")

    # 1. Symlink/reparse check MUST execute BEFORE exists()
    orig_exists = pathlib.Path.exists

    def _boom_exists(self: pathlib.Path) -> bool:
        if self == mf:
            raise AssertionError("exists() was called before symlink check!")
        return orig_exists(self)

    monkeypatch.setattr(installer_mod, "_is_symlink_or_junction", lambda p: p == mf)
    monkeypatch.setattr(pathlib.Path, "exists", _boom_exists)
    try:
        update_tx._remove_live_commit_marker(bkp_dir)
    finally:
        monkeypatch.undo()
    assert mf.is_file()

    # 2. Transient WinError 32 / PermissionError succeeds after bounded retry
    orig_unlink = pathlib.Path.unlink
    attempts = 0

    def _flaky_unlink(self: pathlib.Path, *args: Any, **kwargs: Any) -> None:
        nonlocal attempts
        if self == mf:
            attempts += 1
            if attempts <= 2:
                err = PermissionError(13, "Sharing violation")
                err.winerror = 32
                raise err
        orig_unlink(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "unlink", _flaky_unlink)
    update_tx._remove_live_commit_marker(bkp_dir)
    monkeypatch.undo()
    assert attempts == 3
    assert not mf.exists()

    # 3. Real 80ms Win32 exclusive lock succeeds on Windows via retry backoff
    if sys.platform == "win32":
        mf.write_text("{}", encoding="utf-8")
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = [
            ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ]
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        handle = k32.CreateFileW(
            str(mf), _GENERIC_WRITE, 0, None, _OPEN_EXISTING, _FILE_ATTRIBUTE_NORMAL, None
        )
        assert handle != _INVALID_HANDLE_VALUE
        released = threading.Event()

        def _release_soon() -> None:
            time.sleep(0.08)
            k32.CloseHandle(handle)
            released.set()

        t = threading.Thread(target=_release_soon, daemon=True)
        t.start()
        try:
            update_tx._remove_live_commit_marker(bkp_dir)
        finally:
            t.join(timeout=2.0)
            if not released.is_set():
                k32.CloseHandle(handle)
        assert not mf.exists()

    # 4. Negative criteria: permanent FileNotFoundError is NEVER retried
    mf.write_text("{}", encoding="utf-8")
    fnf_attempts = 0

    def _fnf_unlink(self: pathlib.Path, *args: Any, **kwargs: Any) -> None:
        nonlocal fnf_attempts
        if self == mf:
            fnf_attempts += 1
            raise FileNotFoundError("gone")
        orig_unlink(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "unlink", _fnf_unlink)
    with pytest.raises(FileNotFoundError):
        update_tx._remove_live_commit_marker(bkp_dir)
    monkeypatch.undo()
    assert fnf_attempts == 1


# =============================================================================
# CONCURRENCY-023: install_bundle_atomic lock & CrossLoopAsyncGate update lock
# =============================================================================


@pytest.mark.unit
def test_concurrency_023_bundle_atomic_race_and_cross_loop_update_gate(
    tmp_path: pathlib.Path,
) -> None:
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    inst.stage_local_zip("mod_a", "a.zip", _zip_bytes({"a.dll": b"A"}))
    inst.stage_local_zip("mod_b", "b.zip", _zip_bytes({"b.dll": b"B"}))

    # 1. Two concurrent install_bundle calls skip already-installed idempotently without ValueError
    barrier = threading.Barrier(2)
    results: list[list[str]] = []
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            barrier.wait(timeout=5.0)
            recs = inst.install_bundle(["mod_a", "mod_b"], game_dir, game_id="rdr2")
            results.append([r.mod_id for r in recs])
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_worker)
    t2 = threading.Thread(target=_worker)
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)
    assert errors == []
    assert sorted(m for batch in results for m in batch) == ["mod_a", "mod_b"]
    assert {len(batch) for batch in results} == {0, 2}

    # 2. _get_update_lock returns the same CrossLoopAsyncGate across separate event loops
    gate_a = inst._get_update_lock("Mod_A")
    gate_a2 = inst._get_update_lock("mod_a")
    assert isinstance(gate_a, CrossLoopAsyncGate)
    assert gate_a is gate_a2

    in_flight = 0
    max_in_flight = 0
    counter_lock = threading.Lock()
    entered_first = threading.Event()
    loop_errors: list[BaseException] = []

    async def _critical(is_first: bool) -> None:
        nonlocal in_flight, max_in_flight
        async with inst._get_update_lock("mod_a"):
            with counter_lock:
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
            if is_first:
                entered_first.set()
            await asyncio.sleep(0.08)
            with counter_lock:
                in_flight -= 1

    def _run_loop(is_first: bool) -> None:
        try:
            if not is_first:
                assert entered_first.wait(timeout=5.0)
            asyncio.run(_critical(is_first))
        except BaseException as exc:  # noqa: BLE001
            loop_errors.append(exc)

    lt1 = threading.Thread(target=_run_loop, args=(True,))
    lt2 = threading.Thread(target=_run_loop, args=(False,))
    lt1.start()
    lt2.start()
    lt1.join(timeout=10.0)
    lt2.join(timeout=10.0)
    assert loop_errors == []
    assert max_in_flight == 1


# =============================================================================
# SEC-005: _collect_mod_overlaps uses safe_resolve_manifest_target_dir only
# =============================================================================


@pytest.mark.unit
def test_sec_005_collect_mod_overlaps_never_resolves_unsafe_target_dirs(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target_root = (tmp_path / "game").resolve()
    target_root.mkdir()
    (target_root / "shared.dll").write_bytes(b"V")

    unsafe_targets = [
        r"\\attacker.invalid\share\game",
        r"\\?\C:\Windows\System32",
        r"\\.\PhysicalDrive0",
        "C:\\game\\evil\x00dir",
        "relative/path",
    ]
    orig_resolve = pathlib.Path.resolve
    resolved_args: list[str] = []

    def _spy_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
        resolved_args.append(str(self))
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(pathlib.Path, "resolve", _spy_resolve)
    manifests: list[dict[str, object]] = [
        {"mod_id": f"bad_{i}", "target_dir": bad, "created_files": ["shared.dll"]}
        for i, bad in enumerate(unsafe_targets)
    ]
    manifests.append(
        {"mod_id": "good_peer", "target_dir": str(target_root), "backed_up_files": ["shared.dll"]}
    )

    zip_buf = io.BytesIO(_zip_bytes({"shared.dll": b"NEW"}))
    preview = installer_health.preview_install_overlap_from_zip(
        "new_mod", zip_buf, target_root, manifests, max_uncompressed_bytes=1024 * 1024
    )
    monkeypatch.undo()

    for bad in unsafe_targets:
        assert not any(bad in seen for seen in resolved_args), f"Path.resolve called on {bad!r}"
    assert preview["overlaps_mods"] == [{"mod_id": "good_peer", "files": ["shared.dll"]}]


# =============================================================================
# SEC-006: Block ALL top-level hidden dot-directories directly under %USERPROFILE%
# =============================================================================


@pytest.mark.unit
def test_sec_006_block_all_userprofile_dot_directories_and_allow_games_and_temp(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("LOCALAPPDATA", str(fake_home / "AppData" / "Local"))

    for dot_name in (".ssh", ".aws", ".gnupg", ".kube", ".docker", ".config", ".gemini", ".cargo"):
        dot_dir = fake_home / dot_name
        dot_dir.mkdir()
        nested = dot_dir / "nested"
        nested.mkdir()
        with pytest.raises(ValueError, match="protected"):
            installer_paths.validate_safe_game_dir(dot_dir)
        with pytest.raises(ValueError, match="protected"):
            installer_paths.validate_safe_game_dir(nested)
        with pytest.raises(ValueError, match="protected"):
            scan_policy.validate_scan_dir_policy(dot_dir)
        with pytest.raises(ValueError, match="protected"):
            scan_policy.validate_scan_dir_policy(nested)
        with pytest.raises(ValueError, match="protected"):
            scan_policy.validate_safe_scan_dir(dot_dir)

    # Negative criteria: non-dot game dirs under USERPROFILE and %TEMP% remain permitted
    legit_game = fake_home / "Games" / "Cyberpunk2077"
    legit_game.mkdir(parents=True)
    temp_game = fake_home / "AppData" / "Local" / "Temp" / "my_game_dir"
    temp_game.mkdir(parents=True)
    ext_game = tmp_path / "SteamLibrary" / "RDR2"
    ext_game.mkdir(parents=True)

    for ok_dir in (legit_game, temp_game, ext_game):
        assert installer_paths.validate_safe_game_dir(ok_dir) == ok_dir.resolve()
        assert scan_policy.validate_scan_dir_policy(ok_dir) == ok_dir.resolve()


# =============================================================================
# SEC-001: Forbid user_mods shadowing bundled/synced mods & trust='verified'
# =============================================================================


@pytest.mark.unit
def test_sec_001_user_mods_cannot_shadow_curated_or_claim_verified(tmp_path: pathlib.Path) -> None:
    bundled_mods = list(load_json_resource("mods_catalog.json"))
    bundled_games = list(load_json_resource("games_catalog.json"))
    bundled_guide = dict(load_json_resource("buyers_guide.json"))
    target_bundled = next(m for m in bundled_mods if m.get("pinned_sha256"))
    target_id = str(target_bundled["id"])
    orig_pin = target_bundled["pinned_sha256"]

    synced_only = _sample_mod_payload(id="synced_curated_mod", name="Synced Curated Mod")
    payloads = {
        f"{DEFAULT_CATALOG_SYNC_BASE}/games_catalog.json": json.dumps(bundled_games).encode(),
        f"{DEFAULT_CATALOG_SYNC_BASE}/mods_catalog.json": json.dumps(
            [*bundled_mods, synced_only]
        ).encode(),
        f"{DEFAULT_CATALOG_SYNC_BASE}/buyers_guide.json": json.dumps(bundled_guide).encode(),
    }

    async def _fake_fetch(url: str, _max: int) -> bytes:
        return payloads[url]

    mgr = CatalogManager(catalogs_dir=tmp_path, fetcher=_fake_fetch)
    asyncio.run(mgr.sync_from_github())

    # 1. upsert_user_mod rejects exact & case-folded bundled/synced IDs and trust='verified'
    for shadow_id in (target_id, target_id.upper(), "synced_curated_mod", "SYNCED_CURATED_MOD"):
        with pytest.raises(ValueError, match="cannot shadow"):
            mgr.upsert_user_mod(_sample_mod_payload(id=shadow_id, pinned_sha256=None))
    with pytest.raises(ValueError, match="trust='verified'"):
        mgr.upsert_user_mod(_sample_mod_payload(id="user_verified_attempt", trust="verified"))

    # 2. import_user_entries rejects shadowing & trust='verified' (dry_run and live)
    shadow_entry = ModCatalogEntry.model_validate(_sample_mod_payload(id=target_id))
    verified_entry = ModCatalogEntry.model_validate(
        _sample_mod_payload(id="user_imp_ver", trust="verified")
    )
    for dry in (True, False):
        with pytest.raises(ValueError, match="cannot shadow"):
            mgr.import_user_entries([], [shadow_entry], replace=False, dry_run=dry)
        with pytest.raises(ValueError, match="trust='verified'"):
            mgr.import_user_entries([], [verified_entry], replace=False, dry_run=dry)

    # 3. Legitimate user mod with trust='community' works normally
    saved = mgr.upsert_user_mod(_sample_mod_payload(id="my_legit_mod", trust="community"))
    assert saved["id"] == "my_legit_mod" and saved["trust"] == "community"

    # 4. Defense-in-depth: tampered user_mods.json on disk cannot shadow or retain trust='verified'
    tampered = [
        _sample_mod_payload(id=target_id, pinned_sha256=None, name="Hijacked"),
        _sample_mod_payload(id="disk_verified_mod", trust="verified"),
    ]
    (tmp_path / "user_mods.json").write_text(json.dumps(tampered), encoding="utf-8")
    reloaded = CatalogManager(catalogs_dir=tmp_path)
    mods_by_id = {m.id: m for m in reloaded.mods}
    assert mods_by_id[target_id].pinned_sha256 == orig_pin
    assert mods_by_id[target_id].name != "Hijacked"
    assert mods_by_id["disk_verified_mod"].trust == "community"


# =============================================================================
# PROTO-002: DSX Type 4 (TRIGGER_THRESHOLD) never silently discarded as applied
# =============================================================================


@pytest.mark.unit
def test_proto_002_dsx_trigger_threshold_explicitly_unsupported_never_applied() -> None:
    engine = _make_engine()
    # Set an active trigger first to verify Type 4 does not clobber it
    r_trig = process_dsx_packet(
        _dsx_wire([{"type": 1, "parameters": [0, 1, 13, 2, 7]}]), engine
    )
    assert r_trig.applied_count == 1

    # Standalone Type 4 MUST report applied_count == 0 and explicit unsupported/no-op diagnostic
    r_thr = process_dsx_packet(_dsx_wire([{"type": 4, "parameters": [0, 1, 200]}]), engine)
    assert r_thr.applied_count == 0
    assert len(r_thr.errors) == 1
    assert "unsupported" in r_thr.errors[0].lower() or "no-op" in r_thr.errors[0].lower()
    snap = engine.get_snapshot()
    assert snap["output"]["left_trigger"]["mode"] == "feedback"
    assert snap["output"]["left_trigger"]["position"] == 2

    # Type 4 followed by Type 7 reset only counts the reset (never inflates superseded count)
    r_rst = process_dsx_packet(
        _dsx_wire(
            [
                {"type": 4, "parameters": [0, 2, 128]},
                {"type": 7, "parameters": [0]},
            ]
        ),
        engine,
    )
    assert r_rst.applied_count == 1
    assert len(r_rst.errors) == 1

    # Invalid trigger side on Type 4 still raises validation error
    r_bad = process_dsx_packet(_dsx_wire([{"type": 4, "parameters": [0, 3, 128]}]), engine)
    assert r_bad.applied_count == 0
    assert "Invalid DSX trigger id" in r_bad.errors[0]


# =============================================================================
# PROTO-006: DSX Type 2 (RGB_UPDATE) optional 5th brightness parameter p[4]
# =============================================================================


@pytest.mark.unit
def test_proto_006_dsx_rgb_update_optional_brightness_parameter() -> None:
    engine = _make_engine()

    # 4-param backward compatibility (no brightness parameter)
    r4 = process_dsx_packet(_dsx_wire([{"type": 2, "parameters": [0, 255, 128, 64]}]), engine)
    assert r4.applied_count == 1 and r4.errors == ()
    assert engine.get_snapshot()["output"]["lightbar_rgb"] == [255, 128, 64]

    # Negative criteria: 5-param brightness=0 MUST emit (0, 0, 0), NOT (255, 0, 0)
    r0 = process_dsx_packet(_dsx_wire([{"type": 2, "parameters": [0, 255, 0, 0, 0]}]), engine)
    assert r0.applied_count == 1 and r0.errors == ()
    assert engine.get_snapshot()["output"]["lightbar_rgb"] == [0, 0, 0]

    # 5-param brightness=255 emits full intensity
    r255 = process_dsx_packet(
        _dsx_wire([{"type": 2, "parameters": [0, 255, 128, 64, 255]}]), engine
    )
    assert r255.applied_count == 1 and r255.errors == ()
    assert engine.get_snapshot()["output"]["lightbar_rgb"] == [255, 128, 64]

    # 5-param brightness=128 scales channels proportionally
    r128 = process_dsx_packet(
        _dsx_wire([{"type": 2, "parameters": [0, 255, 200, 0, 128]}]), engine
    )
    assert r128.applied_count == 1 and r128.errors == ()
    assert engine.get_snapshot()["output"]["lightbar_rgb"] == [128, 100, 0]

    # Invalid non-int brightness parameter is rejected cleanly
    for bad_bright in (True, "half", 0.5, None):
        r_bad = process_dsx_packet(
            _dsx_wire([{"type": 2, "parameters": [0, 255, 0, 0, bad_bright]}]), engine
        )
        assert r_bad.applied_count == 0
        assert len(r_bad.errors) == 1


# =============================================================================
# CONCURRENCY-012: cancel_loop_task captures base_canc = cur.cancelling()
# =============================================================================


@pytest.mark.unit
def test_concurrency_012_cancel_loop_task_base_canc_semantics() -> None:
    async def _run() -> None:
        # 1. Inside an already-cancelled task's finally block, cancel_loop_task MUST NOT
        #    spuriously re-raise CancelledError when cancelling its child task.
        lock = threading.Lock()
        cleanup_completed = False
        child_started = asyncio.Event()
        outer_in_try = asyncio.Event()
        child_holder: list[asyncio.Task[None] | None] = [None]

        async def _child() -> None:
            child_started.set()
            await asyncio.sleep(60.0)

        async def _outer() -> None:
            nonlocal cleanup_completed
            child_holder[0] = asyncio.create_task(_child())
            await child_started.wait()
            try:
                outer_in_try.set()
                await asyncio.sleep(60.0)
            finally:
                await dsx_transport.cancel_loop_task(lock, lambda: child_holder[0])
                cleanup_completed = True

        outer = asyncio.create_task(_outer())
        await outer_in_try.wait()
        await asyncio.sleep(0)
        outer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await outer
        assert cleanup_completed is True
        assert child_holder[0] is not None and child_holder[0].cancelled()

        # 2. Negative criteria: genuine SECOND external cancellation arriving while awaiting
        #    a child task MUST propagate CancelledError!
        child2_started = asyncio.Event()
        outer2_in_try = asyncio.Event()
        child2_in_finally = asyncio.Event()
        child2_release = asyncio.Event()
        child2_holder: list[asyncio.Task[None] | None] = [None]
        second_cancel_raised = False

        async def _stubborn_child() -> None:
            try:
                child2_started.set()
                await asyncio.sleep(60.0)
            finally:
                child2_in_finally.set()
                await child2_release.wait()

        async def _outer2() -> None:
            nonlocal second_cancel_raised
            child2_holder[0] = asyncio.create_task(_stubborn_child())
            await child2_started.wait()
            try:
                outer2_in_try.set()
                await asyncio.sleep(60.0)
            finally:
                try:
                    await dsx_transport.cancel_loop_task(lock, lambda: child2_holder[0])
                except asyncio.CancelledError:
                    second_cancel_raised = True
                    raise

        outer2 = asyncio.create_task(_outer2())
        await outer2_in_try.wait()
        await asyncio.sleep(0)
        outer2.cancel()  # First cancellation enters outer2's finally block
        await asyncio.wait_for(child2_in_finally.wait(), timeout=2.0)
        outer2.cancel()  # Second external cancellation arrives while awaiting child2!
        with pytest.raises(asyncio.CancelledError):
            await outer2
        child2_release.set()
        if child2_holder[0] is not None and not child2_holder[0].done():
            await asyncio.gather(child2_holder[0], return_exceptions=True)
        assert second_cancel_raised is True

    asyncio.run(_run())
