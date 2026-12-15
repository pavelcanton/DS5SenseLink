"""Stage 2A Tier-1 RED->GREEN regression suite for lane P41C_MODS_TX_DSX (11 Spec IDs).

Covers:
- BUG-001: Non-LIFO overlapping mod update/reinstall handoff & rollback atomicity.
- BUG-002: restore_update_snapshot_locked restores uncommitted/committed v2 backups before delete.
- CONCURRENCY-001: _CrossLoopGate cancellation during handoff window does not deadlock.
- SEC-001: NTFS junction escape at peer backup/files blocked fail-closed in overlap handoff.
- BUG-012: Non-LIFO uninstall preserves peer manifests/backups when exclusive rollback fails.
- BUG-013: Orphaned crash-recovery backups enforce target_game_dir affinity.
- CONCURRENCY-011: Update tx cross-loop token guard, aborted staging guard & cancel draining.
- CONCURRENCY-018: DSX UDP datagram_received offloads blocking HID I/O off the event loop.
- CONCURRENCY-039: _CrossLoopGate skips stopped non-closed foreign event loops.
- SEC-019: Manifest target_dir comparison rejects device/UNC/relative/ADS paths before resolve().
- PERF-007: Overlap handoff runs in O(N) time without O(N^2) casefold scans or per-file resolve().
"""

from __future__ import annotations

import _winapi
import ast
import asyncio
import contextlib
import cProfile
import ctypes
import hashlib
import io
import json
import os
import pathlib
import pstats
import socket
import threading
import time
import zipfile
from collections.abc import Iterator
from typing import Any

import pytest

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods import _installer_overlap as overlap_mod
from dualsense_bridge.mods import _installer_update_tx as update_tx_mod
from dualsense_bridge.mods._dsx_transport import _CrossLoopGate
from dualsense_bridge.mods._http_safe import HttpResponseData
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.transport.mock import MockDualSenseTransport

_GENERIC_READ = 0x80000000
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x80
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


@contextlib.contextmanager
def _hold_exclusive_win32_lock(path: pathlib.Path) -> Iterator[None]:
    """Hold a real Win32 CreateFileW handle with dwShareMode=0 (triggers WinError 32)."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    handle = k32.CreateFileW(
        str(path),
        _GENERIC_READ,
        0,
        None,
        _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle is None or handle == _INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        raise OSError(f"CreateFileW failed with WinError {err} for {path}")
    try:
        yield
    finally:
        k32.CloseHandle(handle)


class _InMemoryFetcher:
    """Real AsyncHttpFetcher implementation serving scripted bytes from memory."""

    def __init__(self, responses: dict[str, HttpResponseData]) -> None:
        self._responses = responses

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        del headers, max_bytes
        return self._responses[url]


def _make_catalog_entry(mod_id: str, version: str = "2.0") -> ModCatalogEntry:
    return ModCatalogEntry.model_validate(
        {
            "id": mod_id,
            "name": f"Mod {mod_id}",
            "tier": "github_release",
            "category": "triggers",
            "games": ["cp77"],
            "repo": f"owner/{mod_id}",
            "version": version,
            "license": "MIT",
            "stars": 100,
            "trust": "verified",
            "bridge_mode": "dsx_udp",
            "asset_type": "zip",
            "release_api_url": f"https://api.github.com/repos/owner/{mod_id}/releases/latest",
            "page_url": f"https://github.com/owner/{mod_id}",
        }
    )


def _build_downloader(
    staging_root: pathlib.Path, mod_id: str, zip_name: str, zip_bytes: bytes
) -> tuple[ModDownloader, ModCatalog]:
    entry = _make_catalog_entry(mod_id)
    cat = ModCatalog([entry])
    dl_url = f"https://objects.githubusercontent.com/bucket/{zip_name}"
    meta = json.dumps(
        {
            "tag_name": "v2.0",
            "assets": [
                {
                    "name": zip_name,
                    "browser_download_url": dl_url,
                    "digest": f"sha256:{hashlib.sha256(zip_bytes).hexdigest()}",
                }
            ],
        }
    ).encode("utf-8")
    fetcher = _InMemoryFetcher(
        {
            entry.release_api_url: HttpResponseData(200, {}, meta),
            dl_url: HttpResponseData(200, {}, zip_bytes),
        }
    )
    return ModDownloader(cat, staging_root=staging_root, fetcher=fetcher), cat


def _profile_call_counts(
    profiler: cProfile.Profile,
) -> tuple[int, int, int]:
    """Return (casefold_calls, getfinalpathname_calls, resolve_calls) from cProfile stats."""
    st_any: Any = pstats.Stats(profiler)
    stats: dict[Any, Any] = st_any.stats
    casefold_calls = 0
    finalpath_calls = 0
    resolve_calls = 0
    for key, val in stats.items():
        name = str(key[2])
        ncalls = int(val[1])
        if "casefold" in name:
            casefold_calls += ncalls
        elif "_getfinalpathname" in name:
            finalpath_calls += ncalls
        elif name == "resolve" and "pathlib" in str(key[0]).lower():
            resolve_calls += ncalls
    return casefold_calls, finalpath_calls, resolve_calls


# =============================================================================
# BUG-001: Non-LIFO overlapping mod update & reinstall handoff
# =============================================================================


@pytest.mark.integration
def test_bug_001_non_lifo_overlapping_update_and_reinstall_handoff(
    tmp_path: pathlib.Path,
) -> None:
    """Updating/reinstalling older overlapping mod hands off backups & rolls back peers on error."""
    # Case A: atomic_reinstall_staged_zip on mod_a (older) while mod_b (newer) overlaps
    game_a = tmp_path / "game_a"
    game_a.mkdir()
    (game_a / "shared.dll").write_bytes(b"VANILLA_V0")
    inst_a = ModInstaller(staging_root=tmp_path / "st_a", backup_root=tmp_path / "bk_a")
    inst_a.stage_local_zip(
        "mod_a",
        "a_v1.zip",
        _make_zip_bytes(
            {
                "shared.dll": b"MOD_A_V1",
                "a_created.ini": b"A1_INI",
                "a_only.txt": b"A1_ONLY",
            }
        ),
    )
    inst_a.stage_local_zip(
        "mod_b",
        "b_v1.zip",
        _make_zip_bytes({"shared.dll": b"MOD_B_V1", "a_created.ini": b"B1_INI"}),
    )
    inst_a.install_staged_zip("mod_a", game_a, version="1.0", game_id="rdr2")
    inst_a.install_staged_zip("mod_b", game_a, version="1.0", game_id="rdr2")

    inst_a.stage_local_zip(
        "mod_a",
        "a_v2.zip",
        _make_zip_bytes({"shared.dll": b"MOD_A_V2", "a_v2_only.txt": b"A2_ONLY"}),
    )
    asyncio.run(inst_a.atomic_reinstall_staged_zip("mod_a", game_a, version="2.0", game_id="rdr2"))

    assert (game_a / "a_created.ini").is_file()
    assert (game_a / "a_created.ini").read_bytes() == b"B1_INI"
    assert (game_a / "shared.dll").read_bytes() == b"MOD_A_V2"
    assert not (game_a / "a_only.txt").exists()
    health_b = inst_a.verify_installed_health("mod_b")
    assert len(health_b) == 1 and health_b[0].healthy is True

    inst_a.uninstall_mod("mod_a")
    assert (game_a / "shared.dll").read_bytes() == b"MOD_B_V1"
    assert (game_a / "a_created.ini").read_bytes() == b"B1_INI"

    inst_a.uninstall_mod("mod_b")
    assert (game_a / "shared.dll").read_bytes() == b"VANILLA_V0"
    assert not (game_a / "a_created.ini").exists()
    assert not (game_a / "a_v2_only.txt").exists()

    # Case B: atomic_update_mod when v2 drops shared.dll + Prepare-for-Online rollback_game_mods
    game_b = tmp_path / "game_b"
    game_b.mkdir()
    (game_b / "shared.dll").write_bytes(b"VANILLA_B0")
    st_b, bk_b = tmp_path / "st_b", tmp_path / "bk_b"
    inst_b = ModInstaller(staging_root=st_b, backup_root=bk_b)
    inst_b.stage_local_zip("mod_a", "a_v1.zip", _make_zip_bytes({"shared.dll": b"A1_DLL"}))
    inst_b.stage_local_zip("mod_b", "b_v1.zip", _make_zip_bytes({"shared.dll": b"B1_DLL"}))
    inst_b.install_staged_zip("mod_a", game_b, version="1.0", game_id="cp77")
    inst_b.install_staged_zip("mod_b", game_b, version="1.0", game_id="cp77")

    dl_b, cat_b = _build_downloader(
        st_b, "mod_a", "a_v2.zip", _make_zip_bytes({"v2_only.cfg": b"V2"})
    )
    asyncio.run(
        inst_b.atomic_update_mod(
            "mod_a", dl_b, target_game_dir=game_b, game_id="cp77", catalog=cat_b
        )
    )
    assert (game_b / "shared.dll").read_bytes() == b"B1_DLL"
    rb = inst_b.rollback_game_mods("cp77")
    assert rb["failed"] == []
    assert (game_b / "shared.dll").read_bytes() == b"VANILLA_B0"
    assert not (game_b / "v2_only.cfg").exists()

    # Case C: Failed v2 reinstall rolls back peer mod_b's pre-swap backup and manifest cleanly
    game_c = tmp_path / "game_c"
    game_c.mkdir()
    (game_c / "shared.dll").write_bytes(b"VANILLA_C0")
    inst_c = ModInstaller(staging_root=tmp_path / "st_c", backup_root=tmp_path / "bk_c")
    inst_c.stage_local_zip("mod_a", "a1.zip", _make_zip_bytes({"shared.dll": b"A1_C"}))
    inst_c.stage_local_zip("mod_b", "b1.zip", _make_zip_bytes({"shared.dll": b"B1_C"}))
    inst_c.install_staged_zip("mod_a", game_c, version="1.0", game_id="rdr2")
    inst_c.install_staged_zip("mod_b", game_c, version="1.0", game_id="rdr2")

    (game_c / "collide_dir").mkdir()
    inst_c.stage_local_zip(
        "mod_a",
        "a2.zip",
        _make_zip_bytes({"shared.dll": b"A2_C", "collide_dir": b"NOT_A_DIR"}),
    )
    with pytest.raises(ValueError, match="directory"):
        asyncio.run(inst_c.atomic_reinstall_staged_zip("mod_a", game_c, version="2.0"))
    assert (tmp_path / "bk_c" / "mod_b" / "files" / "shared.dll").read_bytes() == b"A1_C"
    assert (tmp_path / "bk_c" / "mod_a" / "files" / "shared.dll").read_bytes() == b"VANILLA_C0"
    assert (game_c / "shared.dll").read_bytes() == b"B1_C"

    # Case D: Swap-phase WinError 32 on exclusive mod_a file MUST NOT overwrite peer mod_b live file
    game_d = tmp_path / "game_d"
    game_d.mkdir()
    (game_d / "shared.dll").write_bytes(b"VANILLA_D0")
    inst_d = ModInstaller(staging_root=tmp_path / "st_d", backup_root=tmp_path / "bk_d")
    inst_d.stage_local_zip(
        "mod_a", "a1.zip", _make_zip_bytes({"shared.dll": b"A1_D", "a_locked.dll": b"A1_LOCKED"})
    )
    inst_d.stage_local_zip("mod_b", "b1.zip", _make_zip_bytes({"shared.dll": b"MOD_B_LIVE_D"}))
    inst_d.install_staged_zip("mod_a", game_d, version="1.0", game_id="rdr2")
    inst_d.install_staged_zip("mod_b", game_d, version="1.0", game_id="rdr2")
    inst_d.stage_local_zip("mod_a", "a2.zip", _make_zip_bytes({"shared.dll": b"A2_D"}))
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    # FILE_SHARE_READ (0x1): snapshot open('rb') succeeds, then rollback unlink raises WinError 32
    h_share_read = k32.CreateFileW(
        str(game_d / "a_locked.dll"), _GENERIC_READ, 1, None, _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL, None,
    )
    assert h_share_read is not None and h_share_read != _INVALID_HANDLE_VALUE
    try:
        with pytest.raises(PermissionError):
            asyncio.run(inst_d.atomic_reinstall_staged_zip("mod_a", game_d, version="2.0"))
    finally:
        k32.CloseHandle(h_share_read)
    inst_d.recover_orphaned_updates()
    assert (game_d / "shared.dll").read_bytes() == b"MOD_B_LIVE_D"
    assert (game_d / "a_locked.dll").read_bytes() == b"A1_LOCKED"
    health_d = inst_d.verify_installed_health("mod_b")
    assert len(health_d) == 1 and health_d[0].healthy is True

    # Case E: Retry-idempotency when Attempt 1 restore fails after copying old_backup
    game_e = tmp_path / "game_e"
    game_e.mkdir()
    (game_e / "shared.dll").write_bytes(b"VANILLA_E0")
    st_e, bk_e = tmp_path / "st_e", tmp_path / "bk_e"
    inst_e = ModInstaller(staging_root=st_e, backup_root=bk_e)
    inst_e.stage_local_zip(
        "mod_a", "a1.zip", _make_zip_bytes({"shared.dll": b"A1_E", "a_only.dll": b"A1_ONLY_E"})
    )
    inst_e.stage_local_zip("mod_b", "b1.zip", _make_zip_bytes({"shared.dll": b"MOD_B_LIVE_E"}))
    inst_e.install_staged_zip("mod_a", game_e, version="1.0", game_id="rdr2")
    inst_e.install_staged_zip("mod_b", game_e, version="1.0", game_id="rdr2")
    (game_e / "collide_dir").mkdir()
    inst_e.stage_local_zip(
        "mod_a", "a2.zip", _make_zip_bytes({"shared.dll": b"A2_E", "collide_dir": b"BAD"})
    )
    # Lock staged a2.zip with FILE_SHARE_READ so Attempt 1 fails in _restore_staging_only
    h_st = k32.CreateFileW(
        str(st_e / "mod_a" / "a2.zip"), _GENERIC_READ, 1, None, _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL, None,
    )
    assert h_st is not None and h_st != _INVALID_HANDLE_VALUE
    try:
        with pytest.raises(ValueError, match="directory"):
            asyncio.run(inst_e.atomic_reinstall_staged_zip("mod_a", game_e, version="2.0"))
    finally:
        k32.CloseHandle(h_st)
    restarted_e = ModInstaller(staging_root=st_e, backup_root=bk_e)
    assert (game_e / "shared.dll").read_bytes() == b"MOD_B_LIVE_E"
    assert (game_e / "a_only.dll").read_bytes() == b"A1_ONLY_E"
    assert sorted(str(m["mod_id"]) for m in restarted_e.list_installed()) == ["mod_a", "mod_b"]


# =============================================================================
# BUG-002: restore_update_snapshot_locked restores v2 backups before deleting backup_dir
# =============================================================================


@pytest.mark.integration
def test_bug_002_restore_update_snapshot_preserves_and_restores_v2_vanilla_backups(
    tmp_path: pathlib.Path,
) -> None:
    """Update rollback and orphan crash recovery restore uncommitted/committed v2 backups first."""
    # Case A: Mid-v2 crash with pending_install.json + startup auto-recovery
    game_a = tmp_path / "game_a"
    game_a.mkdir()
    (game_a / "v1_file.dll").write_bytes(b"VANILLA_1")
    (game_a / "v2_file.dll").write_bytes(b"VANILLA_2")
    (game_a / "v2_untouched_vanilla.dll").write_bytes(b"UNTOUCHED_VANILLA")
    (game_a / "peer_shared.dll").write_bytes(b"PEER_MOD_LIVE")
    st_a, bk_a = tmp_path / "st_a", tmp_path / "bk_a"
    inst_a = ModInstaller(staging_root=st_a, backup_root=bk_a)
    inst_a.stage_local_zip("mod_a", "v1.zip", _make_zip_bytes({"v1_file.dll": b"MOD_V1"}))
    inst_a.install_staged_zip("mod_a", game_a, version="1.0", game_id="rdr2")

    inst_a._snapshot_and_uninstall_for_update("mod_a", game_a, None)
    inst_a._active_update_tokens.clear()
    (bk_a / "mod_a" / "files").mkdir(parents=True, exist_ok=True)
    (bk_a / "mod_a" / "files" / "v2_file.dll").write_bytes(b"VANILLA_2")
    (bk_a / "mod_a" / "pending_install.json").write_text(
        json.dumps(
            {
                "mod_id": "mod_a",
                "target_dir": str(game_a.resolve()),
                "planned_files": [
                    "v2_file.dll",
                    "v2_new.dll",
                    "v2_untouched_vanilla.dll",
                    "peer_shared.dll",
                ],
                "planned_created_files": ["v2_new.dll"],
            }
        ),
        encoding="utf-8",
    )
    (game_a / "v2_file.dll").write_bytes(b"MOD_V2_PARTIAL")
    (game_a / "v2_new.dll").write_bytes(b"MOD_V2_NEW")

    restarted_a = ModInstaller(staging_root=st_a, backup_root=bk_a)
    assert [m["mod_id"] for m in restarted_a.list_installed()] == ["mod_a"]
    assert (game_a / "v2_file.dll").read_bytes() == b"VANILLA_2"
    assert not (game_a / "v2_new.dll").exists()
    assert (game_a / "v2_untouched_vanilla.dll").read_bytes() == b"UNTOUCHED_VANILLA"
    assert (game_a / "peer_shared.dll").read_bytes() == b"PEER_MOD_LIVE"
    assert (game_a / "v1_file.dll").read_bytes() == b"MOD_V1"
    restarted_a.uninstall_mod("mod_a")
    assert (game_a / "v1_file.dll").read_bytes() == b"VANILLA_1"
    assert (game_a / "v2_file.dll").read_bytes() == b"VANILLA_2"

    # Case A2: Real prepare_install_backup_dir_locked + WinError 32 on member 1 preserves untouched
    game_a2 = tmp_path / "game_a2"
    game_a2.mkdir()
    (game_a2 / "v1.dll").write_bytes(b"V1_ORIG")
    (game_a2 / "v2_first.dll").write_bytes(b"V2_FIRST_ORIG")
    (game_a2 / "v2_second_unreached.dll").write_bytes(b"V2_SECOND_UNREACHED")
    inst_a2 = ModInstaller(staging_root=tmp_path / "st_a2", backup_root=tmp_path / "bk_a2")
    inst_a2.stage_local_zip("mod_a", "v1.zip", _make_zip_bytes({"v1.dll": b"V1_MOD"}))
    inst_a2.install_staged_zip("mod_a", game_a2, version="1.0", game_id="rdr2")
    inst_a2.stage_local_zip(
        "mod_a",
        "v2.zip",
        _make_zip_bytes(
            {
                "v2_first.dll": b"V2_FIRST_MOD",
                "v2_second_unreached.dll": b"V2_SECOND_MOD",
                "v2_brand_new.dll": b"V2_NEW",
            }
        ),
    )
    with _hold_exclusive_win32_lock(game_a2 / "v2_first.dll"), pytest.raises(PermissionError):
        asyncio.run(inst_a2.atomic_reinstall_staged_zip("mod_a", game_a2, version="2.0"))
    inst_a2.recover_orphaned_updates()
    assert (game_a2 / "v2_second_unreached.dll").read_bytes() == b"V2_SECOND_UNREACHED"
    assert (game_a2 / "v2_first.dll").read_bytes() == b"V2_FIRST_ORIG"
    assert not (game_a2 / "v2_brand_new.dll").exists()

    # Case B: Synthetic mid-v2 crash without pending_install.json + WinError 32 lock guard
    game_b = tmp_path / "game_b"
    game_b.mkdir()
    (game_b / "v1_file.dll").write_bytes(b"VANILLA_B1")
    (game_b / "v2_file.dll").write_bytes(b"VANILLA_B2")
    st_b, bk_b = tmp_path / "st_b", tmp_path / "bk_b"
    inst_b = ModInstaller(staging_root=st_b, backup_root=bk_b)
    inst_b.stage_local_zip("mod_a", "v1.zip", _make_zip_bytes({"v1_file.dll": b"MOD_B1"}))
    inst_b.install_staged_zip("mod_a", game_b, version="1.0", game_id="rdr2")

    target_b, tx_dir_b, snap_b, had_st_b, _gid_b, _tok_b = (
        inst_b._snapshot_and_uninstall_for_update("mod_a", game_b, None)
    )
    inst_b._active_update_tokens.clear()
    (bk_b / "mod_a" / "files").mkdir(parents=True, exist_ok=True)
    (bk_b / "mod_a" / "files" / "v2_file.dll").write_bytes(b"VANILLA_B2")
    (game_b / "v2_file.dll").write_bytes(b"MOD_B2_PARTIAL")

    with _hold_exclusive_win32_lock(game_b / "v2_file.dll"), pytest.raises(PermissionError):
        inst_b._restore_update_snapshot_locked("mod_a", target_b, tx_dir_b, snap_b, had_st_b)
    # Vanilla backup and tx_dir MUST survive locked restore failure!
    assert (bk_b / "mod_a" / "files" / "v2_file.dll").read_bytes() == b"VANILLA_B2"
    assert tx_dir_b.is_dir()

    recovered_b = inst_b.recover_orphaned_updates()
    assert recovered_b == ["mod_a"]
    assert (game_b / "v2_file.dll").read_bytes() == b"VANILLA_B2"
    assert (game_b / "v1_file.dll").read_bytes() == b"MOD_B1"

    # Case C: Post-install committed v2 manifest (e.g., SHA mismatch rollback path)
    game_c = tmp_path / "game_c"
    game_c.mkdir()
    (game_c / "v1_file.dll").write_bytes(b"VANILLA_C1")
    (game_c / "v2_file.dll").write_bytes(b"VANILLA_C2")
    st_c, bk_c = tmp_path / "st_c", tmp_path / "bk_c"
    inst_c = ModInstaller(staging_root=st_c, backup_root=bk_c)
    inst_c.stage_local_zip("mod_a", "v1.zip", _make_zip_bytes({"v1_file.dll": b"MOD_C1"}))
    inst_c.install_staged_zip("mod_a", game_c, version="1.0", game_id="rdr2")

    target_c, tx_dir_c, snap_c, had_st_c, _gid_c, tok_c = (
        inst_c._snapshot_and_uninstall_for_update("mod_a", game_c, None)
    )
    inst_c._active_update_tokens.clear()
    inst_c.stage_local_zip(
        "mod_a", "v2.zip", _make_zip_bytes({"v2_file.dll": b"MOD_C2", "v2_only.dll": b"V2_ONLY"})
    )
    inst_c._active_update_tokens["mod_a"] = tok_c
    inst_c.install_staged_zip("mod_a", game_c, version="2.0", _update_tx_token=tok_c)
    assert (game_c / "v2_only.dll").is_file()

    inst_c._restore_update_snapshot_locked("mod_a", target_c, tx_dir_c, snap_c, had_st_c)
    assert (game_c / "v2_file.dll").read_bytes() == b"VANILLA_C2"
    assert not (game_c / "v2_only.dll").exists()
    assert (game_c / "v1_file.dll").read_bytes() == b"MOD_C1"


# =============================================================================
# CONCURRENCY-001: _CrossLoopGate cancel between handoff and _wake
# =============================================================================


@pytest.mark.unit
def test_concurrency_001_cross_loop_gate_cancel_during_handoff_no_deadlock() -> None:
    """Cancelling a handed-off waiter before _wake executes passes ownership cleanly."""

    async def _run() -> None:
        # 1) Direct gate with queued second waiter W2 behind cancelled W1
        gate = _CrossLoopGate(threading.Lock())
        await gate.acquire()

        w1_acquired = False
        w2_acquired = False

        async def _w1() -> None:
            nonlocal w1_acquired
            await gate.acquire()
            w1_acquired = True

        async def _w2() -> None:
            nonlocal w2_acquired
            await gate.acquire()
            w2_acquired = True

        t1 = asyncio.create_task(_w1())
        t2 = asyncio.create_task(_w2())
        await asyncio.sleep(0)
        assert len(gate._waiters) == 2

        # Release holder -> _handoff_locked pops t1 and schedules _wake via call_soon_threadsafe
        with gate._lock:
            gate._handoff_locked()
        # Cancel t1 BEFORE yielding so _wake has NOT executed yet!
        t1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t1
        assert w1_acquired is False

        await asyncio.wait_for(t2, timeout=0.5)
        assert w2_acquired is True
        with gate._lock:
            gate._handoff_locked()
        assert gate._busy is False

        # 2) Direct gate with single waiter cancelled in handoff window -> _busy resets to False
        await gate.acquire()
        t_solo = asyncio.create_task(gate.acquire())
        await asyncio.sleep(0)
        with gate._lock:
            gate._handoff_locked()
        t_solo.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_solo
        await asyncio.wait_for(gate.acquire(), timeout=0.5)
        with gate._lock:
            gate._handoff_locked()
        assert gate._busy is False

        # 3) End-to-end DsxUdpServer start/stop does not deadlock after cancelled start waiter
        tx = MockDualSenseTransport(wire_mode="usb")
        tx.open()
        engine = DualSenseWorkbenchEngine(tx, os_build=19045, explicit_mock=True)
        srv = DsxUdpServer(engine, host="127.0.0.1", port=0)
        await srv._lifecycle.acquire()
        start_waiter = asyncio.create_task(srv.start())
        await asyncio.sleep(0)
        with srv._lifecycle._lock:
            srv._lifecycle._handoff_locked()
        start_waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await start_waiter

        port = await asyncio.wait_for(srv.start(), timeout=1.0)
        assert port > 0 and srv.is_running is True
        await asyncio.wait_for(srv.stop(), timeout=1.0)
        assert srv.is_running is False

    asyncio.run(_run())


# =============================================================================
# SEC-001: NTFS junction escape on peer mod backup/files during overlap handoff
# =============================================================================


@pytest.mark.integration
def test_sec_001_peer_backup_files_ntfs_junction_blocked_in_handoff(
    tmp_path: pathlib.Path,
) -> None:
    """NTFS junction at backup_root/<newer_mod>/files fails closed without touching victim dir."""
    outside_victim = tmp_path / "outside_victim"
    outside_victim.mkdir()
    (outside_victim / "backed.dll").write_bytes(b"SENSITIVE_VICTIM_ORIGINAL")
    (outside_victim / "created.ini").write_bytes(b"SENSITIVE_VICTIM_KEEP")

    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / "backed.dll").write_bytes(b"ATTACKER_VANILLA_PAYLOAD")

    st_root, bk_root = tmp_path / "st", tmp_path / "bk"
    inst = ModInstaller(staging_root=st_root, backup_root=bk_root)
    inst.stage_local_zip(
        "mod_a",
        "a.zip",
        _make_zip_bytes({"backed.dll": b"MOD_A_DLL", "created.ini": b"MOD_A_INI"}),
    )
    inst.stage_local_zip(
        "mod_b",
        "b.zip",
        _make_zip_bytes({"backed.dll": b"MOD_B_DLL", "created.ini": b"MOD_B_INI"}),
    )
    inst.install_staged_zip("mod_a", game_dir, game_id="rdr2")
    inst.install_staged_zip("mod_b", game_dir, game_id="rdr2")

    peer_files = bk_root / "mod_b" / "files"
    for child in list(peer_files.iterdir()):
        child.unlink()
    peer_files.rmdir()
    _winapi.CreateJunction(str(outside_victim), str(peer_files))
    try:
        with pytest.raises(ValueError, match="symlink|junction|escaped"):
            inst.uninstall_mod("mod_a")
        assert (outside_victim / "backed.dll").read_bytes() == b"SENSITIVE_VICTIM_ORIGINAL"
        assert (outside_victim / "created.ini").read_bytes() == b"SENSITIVE_VICTIM_KEEP"
    finally:
        if peer_files.exists():
            os.rmdir(peer_files)


# =============================================================================
# BUG-012: Non-LIFO uninstall preserves peer manifests/backups on rollback failure
# =============================================================================


@pytest.mark.integration
def test_bug_012_non_lifo_uninstall_preserves_peer_state_on_winerr32(
    tmp_path: pathlib.Path,
) -> None:
    """Failed rollback (WinError 32) on mod_a must leave newer peer mod_b completely untouched."""
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / "shared.dll").write_bytes(b"VANILLA_V0")

    st_root, bk_root = tmp_path / "st", tmp_path / "bk"
    inst = ModInstaller(staging_root=st_root, backup_root=bk_root)
    inst.stage_local_zip(
        "mod_a",
        "a.zip",
        _make_zip_bytes(
            {
                "shared.dll": b"MOD_A_V1",
                "a_created.ini": b"A_INI",
                "a_locked.dll": b"A_LOCKED",
            }
        ),
    )
    inst.stage_local_zip(
        "mod_b",
        "b.zip",
        _make_zip_bytes({"shared.dll": b"MOD_B_V1", "a_created.ini": b"B_INI"}),
    )
    inst.install_staged_zip("mod_a", game_dir, game_id="rdr2")
    inst.install_staged_zip("mod_b", game_dir, game_id="rdr2")

    mf_b_path = bk_root / "mod_b" / "install_manifest.json"
    mf_b_before = mf_b_path.read_bytes()
    bkp_shared_before = (bk_root / "mod_b" / "files" / "shared.dll").read_bytes()
    bkp_ini_before = (bk_root / "mod_b" / "files" / "a_created.ini").read_bytes()
    assert bkp_shared_before == b"MOD_A_V1"
    assert bkp_ini_before == b"A_INI"

    with _hold_exclusive_win32_lock(game_dir / "a_locked.dll"), pytest.raises(PermissionError):
        inst.uninstall_mod("mod_a")

    assert {m["mod_id"] for m in inst.list_installed()} == {"mod_a", "mod_b"}
    assert mf_b_path.read_bytes() == mf_b_before
    assert (bk_root / "mod_b" / "files" / "shared.dll").read_bytes() == b"MOD_A_V1"
    assert (bk_root / "mod_b" / "files" / "a_created.ini").read_bytes() == b"A_INI"

    # After unlocking, uninstall mod_b -> restores mod_a cleanly; then uninstall mod_a -> vanilla
    inst.uninstall_mod("mod_b")
    assert (game_dir / "shared.dll").read_bytes() == b"MOD_A_V1"
    assert (game_dir / "a_created.ini").read_bytes() == b"A_INI"
    assert inst.verify_installed_health("mod_a")[0].healthy is True

    inst.uninstall_mod("mod_a")
    assert (game_dir / "shared.dll").read_bytes() == b"VANILLA_V0"
    assert not (game_dir / "a_created.ini").exists()
    assert not (game_dir / "a_locked.dll").exists()

    # Mid-stage PermissionError inside _stage_handoff_backup_copies leaves zero .handoff_undo_* dirs
    game_u, st_u, bk_u = tmp_path / "game_u", tmp_path / "st_u", tmp_path / "bk_u"
    game_u.mkdir()
    (game_u / "shared.dll").write_bytes(b"VANILLA_U")
    inst_u = ModInstaller(staging_root=st_u, backup_root=bk_u)
    inst_u.stage_local_zip("mod_a", "a.zip", _make_zip_bytes({"shared.dll": b"A_U"}))
    inst_u.stage_local_zip("mod_b", "b.zip", _make_zip_bytes({"shared.dll": b"B_U"}))
    inst_u.install_staged_zip("mod_a", game_u, game_id="rdr2")
    inst_u.install_staged_zip("mod_b", game_u, game_id="rdr2")
    with (
        _hold_exclusive_win32_lock(bk_u / "mod_b" / "files" / "shared.dll"),
        pytest.raises(PermissionError),
    ):
        inst_u.uninstall_mod("mod_a")
    assert list(bk_u.glob(".handoff_undo_*")) == []
    assert (bk_u / "mod_b" / "files" / "shared.dll").read_bytes() == b"A_U"


# =============================================================================
# BUG-013: Orphaned crash-recovery backups enforce target_game_dir affinity
# =============================================================================


@pytest.mark.integration
def test_bug_013_orphaned_backup_target_dir_affinity_prevents_cross_game_contamination(
    tmp_path: pathlib.Path,
) -> None:
    """Orphaned backups verify target_dir affinity and refuse cross-game adoption/injection."""
    game_a = tmp_path / "game_a"
    game_b = tmp_path / "game_b"
    game_c = tmp_path / "game_c"
    game_a.mkdir()
    game_b.mkdir()
    game_c.mkdir()

    # Subcase A: Pending marker belongs to game_a -> retry into game_b with identical file MUST fail
    (game_a / "dinput8.dll").write_bytes(b"GAME_A_PARTIAL")
    (game_b / "dinput8.dll").write_bytes(b"GAME_B_VANILLA")
    st_root, bk_root = tmp_path / "st", tmp_path / "bk"
    inst = ModInstaller(staging_root=st_root, backup_root=bk_root)

    orphan_a = bk_root / "shared_mod"
    (orphan_a / "files").mkdir(parents=True)
    (orphan_a / "files" / "dinput8.dll").write_bytes(b"GAME_A_VANILLA")
    (orphan_a / "pending_install.json").write_text(
        json.dumps({"mod_id": "shared_mod", "target_dir": str(game_a.resolve())}),
        encoding="utf-8",
    )
    inst.stage_local_zip("shared_mod", "s.zip", _make_zip_bytes({"dinput8.dll": b"MOD_DLL"}))

    with pytest.raises(ValueError, match="target|orphan|different"):
        inst.install_staged_zip("shared_mod", game_b, game_id="game_b")
    assert (game_b / "dinput8.dll").read_bytes() == b"GAME_B_VANILLA"
    assert (orphan_a / "files" / "dinput8.dll").read_bytes() == b"GAME_A_VANILLA"

    # Retrying into the matching game_a succeeds, preserves GAME_A_VANILLA, and removes marker
    inst.install_staged_zip("shared_mod", game_a, game_id="game_a")
    assert not (orphan_a / "pending_install.json").exists()
    inst.uninstall_mod("shared_mod")
    assert (game_a / "dinput8.dll").read_bytes() == b"GAME_A_VANILLA"

    # Subcase B: Unattributed markerless orphan with extra leftover file refuses cross-game inject
    (game_c / "common.ini").write_bytes(b"GAME_C_VANILLA")
    (game_c / "extra.ini").write_bytes(b"GAME_C_EXTRA")
    orphan_u = bk_root / "mod_orphan" / "files"
    orphan_u.mkdir(parents=True)
    (orphan_u / "common.ini").write_bytes(b"GAME_A_VANILLA")
    (orphan_u / "extra.ini").write_bytes(b"GAME_A_EXTRA")
    inst.stage_local_zip("mod_orphan", "m.zip", _make_zip_bytes({"common.ini": b"MOD_X"}))

    with pytest.raises(ValueError, match="target|orphan|metadata"):
        inst.install_staged_zip("mod_orphan", game_c, game_id="game_c")
    assert (game_c / "extra.ini").read_bytes() == b"GAME_C_EXTRA"
    assert (game_c / "common.ini").read_bytes() == b"GAME_C_VANILLA"


# =============================================================================
# CONCURRENCY-011: Update tx token guard, aborted staging guard & cancel drain
# =============================================================================


@pytest.mark.integration
def test_concurrency_011_update_tx_token_guard_aborted_staging_and_cancel_drain(
    tmp_path: pathlib.Path,
) -> None:
    """Update tx rejects concurrent token clobber/staging, preserves aborted restage & drains."""
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / "mod.ini").write_bytes(b"VANILLA")
    st_root, bk_root = tmp_path / "st", tmp_path / "bk"
    inst = ModInstaller(staging_root=st_root, backup_root=bk_root)
    v1_zip = _make_zip_bytes({"mod.ini": b"V1"})
    v2_zip = _make_zip_bytes({"mod.ini": b"V2"})
    v3_zip = _make_zip_bytes({"mod.ini": b"V3"})

    inst.stage_local_zip("mod_a", "v1.zip", v1_zip)
    inst.install_staged_zip("mod_a", game_dir, version="1.0", game_id="cp77")

    # 1) Cross-loop concurrent prepare/snapshot/stage_local_zip rejected while active token held
    _target, tx_dir1, had_st1, _gid1, tok1 = update_tx_mod._prepare_download_phase_locked(
        inst, "mod_a", game_dir, None
    )
    with pytest.raises(RuntimeError, match="progress|active"):
        update_tx_mod._prepare_download_phase_locked(inst, "mod_a", game_dir, None)
    assert inst._active_update_tokens.get("mod_a") == tok1

    with pytest.raises(RuntimeError, match="progress|active"):
        update_tx_mod.snapshot_and_uninstall_for_update(inst, "mod_a", game_dir, None)
    with pytest.raises(RuntimeError, match="progress|active"):
        inst.stage_local_zip("mod_a", "external_v2.zip", v2_zip)

    # 2) Uninstall + restage v3 while tok1 existed -> abort download must NOT wipe fresh v3!
    inst.uninstall_mod("mod_a")
    inst.stage_local_zip("mod_a", "fresh_v3.zip", v3_zip)
    update_tx_mod._abort_download_phase_locked(
        inst, "mod_a", tx_dir1, had_st1, tok1, cleanup_tx_dir=True
    )
    assert (st_root / "mod_a" / "fresh_v3.zip").read_bytes() == v3_zip

    # 3) Double-cancel on _shielded_abort_download & _shielded_restore_update drains & raises
    inst.stage_local_zip("mod_a", "v1.zip", v1_zip)
    inst.install_staged_zip("mod_a", game_dir, version="1.0", game_id="cp77")
    _target2, tx_dir2, had_st2, _gid2, tok2 = update_tx_mod._prepare_download_phase_locked(
        inst, "mod_a", game_dir, None
    )

    async def _verify_cancel_drain() -> None:
        lock_acquired = threading.Event()
        release_lock = threading.Event()

        def _hold_lock() -> None:
            with inst._lock:
                lock_acquired.set()
                release_lock.wait(timeout=3.0)

        holder = threading.Thread(target=_hold_lock)
        holder.start()
        try:
            assert lock_acquired.wait(timeout=2.0)
            abort_task = asyncio.create_task(
                update_tx_mod._shielded_abort_download(
                    inst, "mod_a", tx_dir2, had_st2, tok2, cleanup_tx_dir=True
                )
            )
            await asyncio.sleep(0.03)
            abort_task.cancel()
            await asyncio.sleep(0.02)
            assert not abort_task.done(), "_shielded_abort_download detached before lock release"
            abort_task.cancel()
            await asyncio.sleep(0.02)
            assert not abort_task.done(), "Double-cancel detached _shielded_abort_download worker"
            release_lock.set()
            with pytest.raises(asyncio.CancelledError):
                await abort_task
            assert "mod_a" not in inst._active_update_tokens
            assert not tx_dir2.exists()
        finally:
            release_lock.set()
            holder.join(timeout=2.0)

        # Now repeat the exact same drain & CancelledError propagation for _shielded_restore_update
        target3, tx_dir3, snap3, had_st3, _gid3, tok3 = (
            inst._snapshot_and_uninstall_for_update("mod_a", game_dir, None)
        )
        lock_acquired2 = threading.Event()
        release_lock2 = threading.Event()

        def _hold_lock2() -> None:
            with inst._lock:
                lock_acquired2.set()
                release_lock2.wait(timeout=3.0)

        holder2 = threading.Thread(target=_hold_lock2)
        holder2.start()
        try:
            assert lock_acquired2.wait(timeout=2.0)
            restore_task = asyncio.create_task(
                inst._shielded_restore_update(
                    "mod_a",
                    target3,
                    tx_dir3,
                    snap3,
                    had_st3,
                    tx_token=tok3,
                    cleanup_tx_dir=True,
                )
            )
            await asyncio.sleep(0.03)
            restore_task.cancel()
            await asyncio.sleep(0.02)
            assert not restore_task.done(), "_shielded_restore_update detached before lock release"
            restore_task.cancel()
            await asyncio.sleep(0.02)
            assert not restore_task.done(), "Double-cancel detached _shielded_restore_update"
            release_lock2.set()
            with pytest.raises(asyncio.CancelledError):
                await restore_task
            assert "mod_a" not in inst._active_update_tokens
            assert not tx_dir3.exists()
            assert (game_dir / "mod.ini").read_bytes() == b"V1"
        finally:
            release_lock2.set()
            holder2.join(timeout=2.0)

    asyncio.run(_verify_cancel_drain())

    # 4) Static check: zero swallowed CancelledError handlers in _installer_update_tx & installer
    for mod in (update_tx_mod, ModInstaller):
        src_path = pathlib.Path(
            update_tx_mod.__file__ if mod is update_tx_mod else pathlib.Path(
                update_tx_mod.__file__
            ).with_name("installer.py")
        )
        tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and node.type is not None:
                caught = ast.unparse(node.type)
                if "BaseException" in caught or "CancelledError" in caught:
                    has_raise = any(isinstance(sub, ast.Raise) for sub in ast.walk(node))
                    assert has_raise, f"Swallowed CancelledError in {src_path.name}:{node.lineno}"


# =============================================================================
# CONCURRENCY-018: DSX UDP datagram_received offloads blocking HID writes
# =============================================================================


class _SlowBlockingHidTransport(MockDualSenseTransport):
    """Real transport subclass simulating blocking Win32 HID write latency."""

    def __init__(self, delay_s: float) -> None:
        super().__init__(wire_mode="usb")
        self._delay_s = delay_s
        self._blocker = threading.Event()

    def send_output(self, command: OutputCommand) -> bytes:
        self._blocker.wait(timeout=self._delay_s)
        return super().send_output(command)


@pytest.mark.integration
def test_concurrency_018_dsx_udp_datagram_offloads_blocking_hid_off_event_loop() -> None:
    """Blocking HID writes during DSX UDP datagram_received must not stall the event loop."""

    async def _run() -> tuple[float, dict[str, Any]]:
        tx = _SlowBlockingHidTransport(delay_s=0.09)
        tx.open()
        engine = DualSenseWorkbenchEngine(tx, os_build=19045, explicit_mock=True)
        srv = DsxUdpServer(engine, host="127.0.0.1", port=0)
        port = await srv.start()
        max_lag_ms = 0.0
        stop_monitor = False

        async def _lag_monitor() -> None:
            nonlocal max_lag_ms
            while not stop_monitor:
                t0 = time.perf_counter()
                await asyncio.sleep(0.01)
                lag = (time.perf_counter() - t0 - 0.01) * 1000.0
                if lag > max_lag_ms:
                    max_lag_ms = lag

        mon_task = asyncio.create_task(_lag_monitor())
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        try:
            payload = json.dumps(
                {
                    "instructions": [
                        {"type": 1, "parameters": [0, 1, 13, 2, 7]},
                        {"type": 1, "parameters": [0, 2, 13, 3, 6]},
                        {"type": 2, "parameters": [0, 10, 20, 30]},
                        {"type": 11, "parameters": [0]},
                    ]
                }
            ).encode("utf-8")
            sock.sendto(payload, ("127.0.0.1", port))
            raw_reply, _peer = await asyncio.to_thread(sock.recvfrom, 4096)
            reply = json.loads(raw_reply.decode("utf-8"))
        finally:
            stop_monitor = True
            await mon_task
            sock.close()
            await srv.stop()
        return max_lag_ms, reply

    max_lag_ms, reply = asyncio.run(_run())
    assert reply["Status"] == "Connected"
    assert max_lag_ms < 50.0, f"Event loop stalled by {max_lag_ms:.1f} ms (>= 50 ms)"


# =============================================================================
# CONCURRENCY-039: _CrossLoopGate skips stopped non-closed foreign event loop
# =============================================================================


@pytest.mark.unit
def test_concurrency_039_cross_loop_gate_skips_stopped_foreign_loop() -> None:
    """Releasing _CrossLoopGate skips a waiter on a stopped non-closed foreign loop."""
    gate = _CrossLoopGate(threading.Lock())
    loop2 = asyncio.new_event_loop()
    waiter_queued = threading.Event()
    waiter_task_box: list[asyncio.Task[None]] = []

    def _run_loop2() -> None:
        asyncio.set_event_loop(loop2)

        async def _queue_waiter() -> None:
            t = asyncio.create_task(gate.acquire())
            waiter_task_box.append(t)
            await asyncio.sleep(0)
            waiter_queued.set()

        loop2.create_task(_queue_waiter())
        loop2.run_forever()

    async def _run_loop1() -> None:
        await gate.acquire()
        th = threading.Thread(target=_run_loop2)
        th.start()
        try:
            assert waiter_queued.wait(timeout=2.0)
            assert len(gate._waiters) == 1
            loop2.call_soon_threadsafe(loop2.stop)
            th.join(timeout=2.0)
            assert not th.is_alive()
            assert loop2.is_running() is False and loop2.is_closed() is False

            with gate._lock:
                gate._handoff_locked()
            assert gate._busy is False
            await asyncio.wait_for(gate.acquire(), timeout=0.5)
            with gate._lock:
                gate._handoff_locked()
        finally:
            if th.is_alive():
                loop2.call_soon_threadsafe(loop2.stop)
                th.join(timeout=2.0)
            for t in waiter_task_box:
                t.cancel()
            loop2.close()

    asyncio.run(_run_loop1())


# =============================================================================
# SEC-019: Manifest target_dir comparison rejects unsafe paths before resolve()
# =============================================================================


@pytest.mark.unit
def test_sec_019_manifest_target_dir_rejects_unc_and_device_paths_before_resolve(
    tmp_path: pathlib.Path,
) -> None:
    """Manifest target_dir validation rejects device/UNC/relative/ADS paths prior to resolve()."""
    game_dir = (tmp_path / "game").resolve()
    game_dir.mkdir()
    bk_root = (tmp_path / "bk").resolve()
    bk_root.mkdir()

    unsafe_manifests: list[dict[str, object]] = [
        {"mod_id": "m_ext", "target_dir": r"\\?\C:\Windows", "install_seq": 2},
        {"mod_id": "m_dev", "target_dir": r"\\.\NUL", "install_seq": 3},
        {"mod_id": "m_nt", "target_dir": r"\??\C:\Windows", "install_seq": 4},
        {"mod_id": "m_rel", "target_dir": "relative/game/dir", "install_seq": 5},
        {"mod_id": "m_drvrel", "target_dir": "C:drive_relative_game", "install_seq": 6},
        {"mod_id": "m_ads", "target_dir": str(game_dir) + ":stream", "install_seq": 7},
        {"mod_id": "m_ctrl", "target_dir": str(game_dir) + "\x00evil", "install_seq": 8},
        {"mod_id": "m_unc_bs", "target_dir": r"\\unc-probe.invalid\share\game", "install_seq": 9},
        {"mod_id": "m_unc_fs", "target_dir": "//unc-probe.invalid/share/game", "install_seq": 10},
    ]

    prof = cProfile.Profile()
    prof.enable()
    newer = overlap_mod._collect_newer_same_target_mods(
        bk_root, "mod_a", game_dir, (1, 0.0, "mod_a"), unsafe_manifests
    )
    prof.disable()
    _cf, finalpath_calls, resolve_calls = _profile_call_counts(prof)
    assert newer == []
    assert resolve_calls == 0, f"Path.resolve() called {resolve_calls}x on unsafe target_dir!"
    assert finalpath_calls == 0, (
        f"_getfinalpathname called {finalpath_calls}x on unsafe target_dir!"
    )

    # Relative path pointing to game_dir must also be rejected in preview_install_overlap
    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=bk_root)
    inst.stage_local_zip("mod_c", "c.zip", _make_zip_bytes({"shared.dll": b"C"}))
    if game_dir.drive.lower() == pathlib.Path.cwd().resolve().drive.lower():
        rel_game = os.path.relpath(game_dir, pathlib.Path.cwd().resolve())
        evil_dir = bk_root / "mod_rel_evil"
        evil_dir.mkdir(parents=True)
        (evil_dir / "install_manifest.json").write_text(
            json.dumps(
                {
                    "mod_id": "mod_rel_evil",
                    "target_dir": rel_game,
                    "created_files": ["shared.dll"],
                    "backed_up_files": [],
                    "install_seq": 9,
                }
            ),
            encoding="utf-8",
        )
        preview = inst.preview_install_overlap("mod_c", game_dir)
        assert preview["overlaps_mods"] == []


# =============================================================================
# PERF-007: Overlap handoff runs in O(N) time without O(N^2) scans/syscalls
# =============================================================================


@pytest.mark.unit
def test_perf_007_overlap_handoff_linear_scaling_and_low_syscalls(
    tmp_path: pathlib.Path,
) -> None:
    """Overlap handoff handles 1,000 overlapping files in O(N) without O(N^2) scans/syscalls."""
    n_files = 1000
    game_dir = (tmp_path / "game").resolve()
    game_dir.mkdir()
    bk_root = (tmp_path / "bk").resolve()
    self_dir = bk_root / "mod_old"
    newer_dir = bk_root / "mod_new"
    (self_dir / "files").mkdir(parents=True)
    (newer_dir / "files").mkdir(parents=True)

    rel_names = [f"shared_{i:04d}.dat" for i in range(n_files)]
    manifests: list[dict[str, object]] = [
        {"mod_id": "mod_old", "target_dir": str(game_dir), "install_seq": 1},
        {
            "mod_id": "mod_new",
            "target_dir": str(game_dir),
            "install_seq": 2,
            "created_files": [],
            "backed_up_files": list(rel_names),
        },
    ]
    written: list[dict[str, object]] = []

    def _noop_copy(_s: pathlib.Path, _d: pathlib.Path, _r: pathlib.Path) -> None:
        return None

    t0 = time.perf_counter()
    dc, db = overlap_mod.handoff_overlapping_uninstall_locked(
        bk_root,
        "mod_old",
        self_dir,
        game_dir,
        list(rel_names),
        [],
        (1, 0.0, "mod_old"),
        installed_manifests=manifests,
        prevalidate_fn=lambda *_a, **_kw: None,
        backup_copy_fn=_noop_copy,
        write_json=lambda _p, doc: written.append(doc),
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert dc == [] and db == []
    assert len(written) == 1
    created_after = written[0]["created_files"]
    assert isinstance(created_after, list) and len(created_after) == n_files
    assert written[0]["backed_up_files"] == []

    # Separate deterministic cProfile run on 500 files for algorithmic call-count proof
    n_prof = 500
    prof_names = [f"prof_{i:04d}.dat" for i in range(n_prof)]
    prof_manifests: list[dict[str, object]] = [
        {"mod_id": "mod_old", "target_dir": str(game_dir), "install_seq": 1},
        {
            "mod_id": "mod_new",
            "target_dir": str(game_dir),
            "install_seq": 2,
            "created_files": [],
            "backed_up_files": list(prof_names),
        },
    ]
    prof = cProfile.Profile()
    prof.enable()
    overlap_mod.handoff_overlapping_uninstall_locked(
        bk_root,
        "mod_old",
        self_dir,
        game_dir,
        list(prof_names),
        [],
        (1, 0.0, "mod_old"),
        installed_manifests=prof_manifests,
        prevalidate_fn=lambda *_a, **_kw: None,
        backup_copy_fn=_noop_copy,
        write_json=lambda _p, _doc: None,
    )
    prof.disable()
    casefold_calls, finalpath_calls, _res_calls = _profile_call_counts(prof)
    assert casefold_calls < 15_000, f"O(N^2) regression: str.casefold called {casefold_calls}x"
    assert finalpath_calls < 100, f"Per-file syscall storm: _getfinalpathname {finalpath_calls}x"
    assert elapsed_ms < 250.0, f"Overlap handoff took {elapsed_ms:.1f} ms (>= 250 ms)"


# =============================================================================
# Architectural invariant: zero cycle between _installer_update_tx and installer
# =============================================================================


@pytest.mark.unit
def test_arch_no_update_tx_to_installer_import_cycle() -> None:
    """_installer_update_tx.py must NEVER import mods.installer (not even under TYPE_CHECKING)."""
    src_path = pathlib.Path(update_tx_mod.__file__)
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    cycles: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and "mods.installer" in node.module:
            cycles.append(f"from {node.module} at line {node.lineno}")
        if isinstance(node, ast.Import):
            for alias in node.names:
                if "mods.installer" in alias.name:
                    cycles.append(f"import {alias.name} at line {node.lineno}")
    assert not cycles, f"Cycle imports found: {cycles}"
