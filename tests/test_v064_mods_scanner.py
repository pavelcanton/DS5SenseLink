"""v0.6.4 Crystal-Clean unit, security & concurrency tests for mods, scanner & catalogs."""

from __future__ import annotations

import ast
import asyncio
import hashlib
import io
import json
import os
import pathlib
import tempfile
import zipfile
from typing import Any

import pytest
from scripts import check_catalog_updates
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core import catalog_sync as catalog_sync_mod
from dualsense_bridge.core import game_scanner as scanner_mod
from dualsense_bridge.core._scan_policy import (
    validate_safe_scan_dir,
    validate_scan_dir_policy,
)
from dualsense_bridge.core.catalog_sync import (
    BUNDLED_CATALOG_REVISION,
    CatalogManager,
    add_user_scan_dir,
    load_user_scan_dirs,
    remove_user_scan_dir,
)
from dualsense_bridge.core.game_detector import GAME_CATALOG
from dualsense_bridge.core.game_scanner import (
    InstalledGame,
    scan_custom_dirs,
    scan_steam_libraries,
)
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods import _installer_archive as archive_mod
from dualsense_bridge.mods import installer as installer_mod
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader, StagedModRecord
from dualsense_bridge.mods.installer import ModInstaller


def _installed_ids(inst: ModInstaller) -> set[str]:
    return {str(m["mod_id"]) for m in inst.list_installed()}


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _sample_mod(
    mod_id: str,
    *,
    requires: tuple[str, ...] = (),
    games: tuple[str, ...] = ("rdr2",),
    story_only: bool = False,
    prerequisites_ru: tuple[str, ...] = (),
    version: str = "v1.0.0",
) -> ModCatalogEntry:
    return ModCatalogEntry.model_validate(
        {
            "id": mod_id,
            "name": f"Mod {mod_id}",
            "tier": "github_release",
            "category": "Game Mod",
            "games": list(games),
            "repo": f"owner/{mod_id}",
            "version": version,
            "license": "MIT",
            "stars": 1,
            "trust": "community",
            "bridge_mode": "dsx_udp",
            "asset_type": "zip",
            "release_api_url": f"https://api.github.com/repos/owner/{mod_id}/releases/tags/{version}",
            "page_url": f"https://github.com/owner/{mod_id}/releases/tag/{version}",
            "requires": list(requires),
            "story_only": story_only,
            "prerequisites_ru": list(prerequisites_ru),
            "notes": "Test mod",
        }
    )


def _sample_game(game_id: str, exe: str, title: str = "Test Game") -> dict[str, Any]:
    return {
        "id": game_id,
        "title": title,
        "exe_names": [exe],
        "profile_id": "default",
        "category": "Action",
        "native_dualsense_usb": False,
        "native_dualsense_bt": False,
        "passthrough_mode": "profile",
        "notes": "Test user game",
    }


@pytest.mark.unit
class TestInstallerV064HardOracles:
    """CJ-03, CJ-32, CJ-48, W2-BUG-08, and T1-LIB-05 installer guarantees."""

    def test_cj03_zero_pii_leaf_labels_on_game_and_mod_records(
        self, tmp_path: pathlib.Path
    ) -> None:
        game_dir = tmp_path / "Red Dead Redemption 2"
        game_dir.mkdir()
        inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
        inst.stage_local_zip("mod_a", "a.zip", _zip_bytes({"dinput8.dll": b"A"}))
        rec = inst.install_staged_zip("mod_a", game_dir, version="v1.0", game_id="rdr2")
        pub_mod = rec.to_public_dict()
        assert pub_mod["game_id"] == "rdr2"
        assert pub_mod["file_count"] == 1
        assert pub_mod["target_label"] == "Red Dead Redemption 2"
        for forbidden in ("target_dir", "backup_dir", "staged_path"):
            assert forbidden not in pub_mod
        assert str(tmp_path) not in json.dumps(pub_mod)

        ig = InstalledGame("rdr2", "Red Dead Redemption 2", "steam", str(game_dir), "RDR2.exe")
        pub_game = ig.to_public_dict()
        assert pub_game["install_label"] == "Red Dead Redemption 2"
        assert "install_dir" not in pub_game
        assert str(tmp_path) not in json.dumps(pub_game)

    def test_w2_bug_08_broken_backup_never_fabricates_missing_file_count(
        self, tmp_path: pathlib.Path
    ) -> None:
        game_dir = tmp_path / "Game"
        game_dir.mkdir()
        (game_dir / "orig.dll").write_bytes(b"vanilla")
        inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
        inst.stage_local_zip("mod_b", "b.zip", _zip_bytes({"orig.dll": b"modded"}))
        inst.install_staged_zip("mod_b", game_dir, version="v1.0", game_id="rdr2")

        # Case 1: Backup file deleted while game files intact -> missing=0, needs_game_verify!
        (tmp_path / "backups" / "mod_b" / "files" / "orig.dll").unlink()
        st_bkp = inst.verify_installed_health("mod_b")[0]
        assert st_bkp.healthy is False
        assert st_bkp.missing_files_count == 0
        assert st_bkp.backup_intact is False
        assert st_bkp.needs_game_verify is True
        assert st_bkp.can_auto_repair is False
        assert st_bkp.to_public_dict()["needs_game_verify"] is True
        assert st_bkp.to_public_dict()["can_auto_repair"] is False

        # Case 2: Backup restored, installed game file removed -> missing=1, can_auto_repair!
        (tmp_path / "backups" / "mod_b" / "files" / "orig.dll").write_bytes(b"vanilla")
        (game_dir / "orig.dll").unlink()
        st_miss = inst.verify_installed_health("mod_b")[0]
        assert st_miss.healthy is False
        assert st_miss.missing_files_count == 1
        assert st_miss.backup_intact is True
        assert st_miss.needs_game_verify is False
        assert st_miss.can_auto_repair is True

    def test_cj32_download_first_update_and_orphan_tx_recovery(
        self, tmp_path: pathlib.Path
    ) -> None:
        game_dir = tmp_path / "Game"
        game_dir.mkdir()
        inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
        inst.stage_local_zip("mod_u", "u1.zip", _zip_bytes({"mod.asi": b"v1"}))
        inst.install_staged_zip("mod_u", game_dir, version="v1.0", game_id="rdr2")

        class _StubDownloader(ModDownloader):
            def __init__(self, mode: str) -> None:
                super().__init__(catalog=ModCatalog([_sample_mod("mod_u", version="v2.0")]),
                                 staging_root=tmp_path / "staging")
                self._mode = mode

            async def download_mod(
                self,
                mod_id: str,
                *,
                nexus_api_key: str | None = None,
                allow_unverified: bool = False,
            ) -> StagedModRecord:
                _ = (nexus_api_key, allow_unverified)
                if self._mode == "fail":
                    raise RuntimeError("network offline")
                if self._mode == "race_uninstall":
                    inst.uninstall_mod(mod_id)
                data = _zip_bytes({"mod.asi": b"v2"})
                inst.stage_local_zip(mod_id, "u2.zip", data)
                dest = tmp_path / "staging" / mod_id / "u2.zip"
                sha_val = hashlib.sha256(data).hexdigest()
                return StagedModRecord(
                    mod_id=mod_id,
                    version="v2.0",
                    filename="u2.zip",
                    staged_path=str(dest),
                    size_bytes=len(data),
                    sha256=sha_val,
                    expected_sha256=sha_val,
                    sha256_verified=True,
                    requires_manual_exec=False,
                    source_url="https://github.com/owner/mod_u/releases/tag/v2.0",
                    staged_at=1_700_000_000.0,
                )

        # 1. Failing download NEVER uninstalls or disturbs working v1 mod
        with pytest.raises(RuntimeError, match="network offline"):
            asyncio.run(inst.atomic_update_mod("mod_u", _StubDownloader("fail")))
        assert (game_dir / "mod.asi").read_bytes() == b"v1"
        assert "mod_u" in _installed_ids(inst)

        # 2. Uninstall racing during download aborts swap cleanly without resurrecting mod
        with pytest.raises(FileNotFoundError, match="uninstalled"):
            asyncio.run(inst.atomic_update_mod("mod_u", _StubDownloader("race_uninstall")))
        assert not (game_dir / "mod.asi").exists()
        assert "mod_u" not in _installed_ids(inst)

        # 3. Reinstall v1 -> clean download-first atomic update swaps to v2 & cleans tx dir
        inst.stage_local_zip("mod_u", "u1.zip", _zip_bytes({"mod.asi": b"v1"}))
        inst.install_staged_zip("mod_u", game_dir, version="v1.0", game_id="rdr2")
        updated = asyncio.run(inst.atomic_update_mod("mod_u", _StubDownloader("ok")))
        assert updated.version == "v2.0"
        assert (game_dir / "mod.asi").read_bytes() == b"v2"
        assert list((tmp_path / "backups").glob(".update_tx_*")) == []

        # 4. Orphan .update_tx_* crash recovery restores backup AND game file on startup
        orphan_dir = tmp_path / "backups" / ".update_tx_orphan_mod_1234"
        (orphan_dir / "old_backup").mkdir(parents=True)
        (orphan_dir / "old_installed").mkdir(parents=True)
        (orphan_dir / "old_installed" / "x.dll").write_bytes(b"recovered-dll")
        (orphan_dir / "old_backup" / "install_manifest.json").write_text(
            json.dumps(
                {
                    "mod_id": "orphan_mod",
                    "target_dir": str(game_dir),
                    "created_files": ["x.dll"],
                    "backed_up_files": [],
                }
            ),
            encoding="utf-8",
        )
        recovered = inst.recover_orphaned_updates()
        assert recovered == ["orphan_mod"]
        assert (tmp_path / "backups" / "orphan_mod" / "install_manifest.json").is_file()
        assert (game_dir / "x.dll").read_bytes() == b"recovered-dll"
        assert not orphan_dir.exists()

    @allow_mock("WAIVER-072")
    def test_cj48_spooled_zip_handle_streams_large_and_rejects_bad_hash(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        zip_path = tmp_path / "pkg.zip"
        payload = _zip_bytes({"data.bin": os.urandom(4096)})
        zip_path.write_bytes(payload)
        good_sha = hashlib.sha256(payload).hexdigest()

        # Lower spool cap to 1 KiB to prove disk-backed SpooledTemporaryFile rolls over cleanly
        monkeypatch.setattr(archive_mod, "_SPOOLED_ZIP_MAX_MEM_BYTES", 1024)
        with archive_mod._open_verified_zip_handle(zip_path, good_sha, "pkg") as (spool, digest):
            assert isinstance(spool, tempfile.SpooledTemporaryFile)
            assert getattr(spool, "_rolled", False) is True
            assert digest == good_sha
            with zipfile.ZipFile(spool, "r") as zf:
                assert zf.namelist() == ["data.bin"]

        with (
            pytest.raises(ValueError, match="SHA-256 mismatch"),
            archive_mod._open_verified_zip_handle(zip_path, "0" * 64, "pkg"),
        ):
            pass

    def test_t1_lib_05_plan_overlap_atomic_bundle_and_game_rollback(
        self, tmp_path: pathlib.Path
    ) -> None:
        game_dir = tmp_path / "RDR2"
        other_dir = tmp_path / "Cyberpunk"
        game_dir.mkdir()
        other_dir.mkdir()
        (game_dir / "vanilla.dll").write_bytes(b"orig-vanilla")

        dep_a = _sample_mod("dep_a", games=("rdr2",), story_only=True, prerequisites_ru=("Step A",))
        dep_b = _sample_mod("dep_b", requires=("dep_a",), games=("rdr2",))
        main_m = _sample_mod(
            "main_m", requires=("dep_b",), games=("rdr2",), prerequisites_ru=("Step Main",)
        )
        other_m = _sample_mod("other_m", games=("cyberpunk_2077",))
        cat = ModCatalog([dep_a, dep_b, main_m, other_m])
        inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")

        # 1. Topological install plan (dep_a -> dep_b -> main_m)
        plan = inst.build_install_plan("main_m", cat, installed_ids=())
        assert [s["mod_id"] for s in plan["ordered_steps"]] == ["dep_a", "dep_b", "main_m"]
        assert plan["missing_dependencies"] == ["dep_a", "dep_b"]
        assert plan["manual_prerequisites"] == ["Step A", "Step Main"]
        assert plan["story_only"] is True

        # 2. Cycle detection raises ValueError
        cyc_x = _sample_mod("cyc_x", requires=("cyc_y",))
        cyc_y = _sample_mod("cyc_y", requires=("cyc_x",))
        with pytest.raises(ValueError, match="Cyclic mod dependency"):
            inst.build_install_plan("cyc_x", ModCatalog([cyc_x, cyc_y]))

        # 3. Stage all + overlap preview (vanilla overwrite + cross-mod overlap, Zero-PII)
        inst.stage_local_zip("dep_a", "a.zip", _zip_bytes({"dinput8.dll": b"A"}))
        inst.stage_local_zip("dep_b", "b.zip", _zip_bytes({"shared.ini": b"B"}))
        inst.stage_local_zip(
            "main_m", "m.zip", _zip_bytes({"vanilla.dll": b"M", "shared.ini": b"M2"})
        )
        inst.stage_local_zip("other_m", "o.zip", _zip_bytes({"cp.asi": b"CP"}))

        inst.install_staged_zip("dep_b", game_dir, version="v1.0", game_id="rdr2")
        inst.install_staged_zip("other_m", other_dir, version="v1.0", game_id="cyberpunk_2077")
        preview = inst.preview_install_overlap("main_m", game_dir)
        assert preview["overwrites_vanilla"] == ["vanilla.dll"]
        assert preview["overlaps_mods"] == [{"mod_id": "dep_b", "files": ["shared.ini"]}]
        assert str(tmp_path) not in json.dumps(preview)

        # 4. Atomic bundle rollback: failure on un-staged final step rolls back newly installed
        #    dep_a while preserving pre-existing dep_b!
        with pytest.raises(FileNotFoundError):
            inst.install_bundle(["dep_a", "missing_mod"], game_dir, game_id="rdr2")
        assert "dep_a" not in _installed_ids(inst)
        assert not (game_dir / "dinput8.dll").exists()
        assert "dep_b" in _installed_ids(inst)

        # 5. Clean bundle install succeeds & rollback_game_mods rolls back only rdr2 LIFO
        recs = inst.install_bundle(["dep_a", "main_m"], game_dir, game_id="rdr2")
        assert [r.mod_id for r in recs] == ["dep_a", "main_m"]
        assert (game_dir / "vanilla.dll").read_bytes() == b"M"

        rb = inst.rollback_game_mods("rdr2")
        assert rb["game_id"] == "rdr2"
        assert set(rb["rolled_back"]) == {"dep_a", "dep_b", "main_m"}
        assert rb["failed"] == []
        assert rb["restored_files"] >= 1
        assert (game_dir / "vanilla.dll").read_bytes() == b"orig-vanilla"
        assert "other_m" in _installed_ids(inst)  # Other game untouched!


@pytest.mark.unit
class TestScannerV064HardOracles:
    """CJ-14, CJ-31, T1-LIB-04 scanner & path policy tests."""

    def test_cj14_ue_depth4_and_depth5_all_15_games_and_asset_skip(
        self, tmp_path: pathlib.Path
    ) -> None:
        ue_entries = [g for g in GAME_CATALOG if any("Win64-Shipping" in e for e in g.exe_names)]
        assert len(ue_entries) >= 15
        vault = tmp_path / "UEVault"
        vault.mkdir()
        # Plant 600 dummy Content asset dirs that would starve the old 512-dir BFS!
        dummy_content = vault / "AA_HugeGame" / "Content" / "Paks"
        for i in range(600):
            (dummy_content / f"chunk_{i:04d}").mkdir(parents=True)

        # Plant ALL UE Win64-Shipping games at depth 4 (Vault/Game/Proj/Binaries/Win64/exe)
        for idx, game in enumerate(ue_entries):
            if idx % 2 == 0:
                # Depth 4: Vault / Title / Project / Binaries / Win64 / exe
                g_root = vault / f"Game_{game.game_id}"
                exe_dir = g_root / "Project" / "Binaries" / "Win64"
            else:
                # Depth 5 nested category: Vault / Action / Title / Project / Binaries / Win64 / exe
                g_root = vault / "CategoryA" / f"Game_{game.game_id}"
                exe_dir = g_root / "Project" / "Binaries" / "Win64"
            exe_dir.mkdir(parents=True)
            (exe_dir / game.exe_names[0]).write_bytes(b"MZ")

        found = {g.game_id: g for g in scan_custom_dirs([vault])}
        for game in ue_entries:
            assert game.game_id in found, f"Missed UE game {game.game_id}"
            install_p = pathlib.Path(found[game.game_id].install_dir)
            assert install_p.name == f"Game_{game.game_id}"

        # Nested category direct exe (Vault/Action/RDR2/RDR2.exe) resolves to RDR2, NOT Action!
        rdr2_root = vault / "Action" / "Red Dead Redemption 2"
        rdr2_root.mkdir(parents=True)
        (rdr2_root / "RDR2.exe").write_bytes(b"MZ")
        found2 = {g.game_id: g for g in scan_custom_dirs([vault])}
        assert pathlib.Path(found2["rdr2"].install_dir).name == "Red Dead Redemption 2"

    @allow_mock("WAIVER-072")
    def test_cj31_locallow_user_data_dir_and_program_files_blocked(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge import paths as paths_mod

        fake_home = tmp_path / "Users" / "Alice"
        locallow = fake_home / "AppData" / "LocalLow" / "SomeStudio"
        locallow.mkdir(parents=True)
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.setenv("LOCALAPPDATA", str(fake_home / "AppData" / "Local"))
        monkeypatch.setenv(paths_mod.ENV_DATA_DIR, str(tmp_path / "bridge_data"))
        (tmp_path / "bridge_data").mkdir()

        for blocked in (locallow, fake_home / "AppData" / "LocalLow", tmp_path / "bridge_data"):
            with pytest.raises(ValueError, match="protected"):
                validate_safe_scan_dir(blocked)
            with pytest.raises(ValueError, match="protected"):
                validate_scan_dir_policy(blocked)

        # Program Files remains fail-closed blocked (FP-01)
        with pytest.raises(ValueError, match="protected"):
            validate_scan_dir_policy(r"C:\Program Files\SomeGame")

    def test_t1_lib_04_steam_common_exe_fallback_without_acf(
        self, tmp_path: pathlib.Path
    ) -> None:
        steam = tmp_path / "Steam"
        common = steam / "steamapps" / "common"
        rdr2_dir = common / "Red Dead Redemption 2"
        rdr2_dir.mkdir(parents=True)
        (rdr2_dir / "RDR2.exe").write_bytes(b"MZ")
        # Deliberately NO appmanifest_1174180.acf!
        found = scan_steam_libraries(steam_roots=[steam])
        by_id = {g.game_id: g for g in found}
        assert "rdr2" in by_id
        assert by_id["rdr2"].launcher == "steam"
        assert pathlib.Path(by_id["rdr2"].install_dir) == rdr2_dir.resolve()


@pytest.mark.unit
class TestCatalogSyncAndUpdaterV064HardOracles:
    """CJ-13, CJ-15, CJ-16, CJ-19, CJ-21, CJ-24, CJ-34, W2-BUG-11 catalog & updater tests."""

    def test_cj13_corrupt_user_entry_never_drops_valid_and_creates_bak(
        self, tmp_path: pathlib.Path
    ) -> None:
        g_file = tmp_path / "user_games.json"
        m_file = tmp_path / "user_mods.json"
        g_raw = [
            _sample_game("user_g1", "GoodGame1.exe", "Good Game 1"),
            {"id": "../CORRUPT", "title": "Bad", "exe_names": ["../bad.exe"]},
            _sample_game("user_g2", "GoodGame2.exe", "Good Game 2"),
        ]
        m_raw = [
            _sample_mod("user_m1").model_dump(),
            {"id": "bad_mod", "release_api_url": "https://evil.example/a.zip"},
            _sample_mod("user_m2").model_dump(),
        ]
        g_file.write_text(json.dumps(g_raw), encoding="utf-8")
        m_file.write_text(json.dumps(m_raw), encoding="utf-8")
        orig_g_bytes = g_file.read_bytes()
        orig_m_bytes = m_file.read_bytes()

        # Startup preserves both valid games & mods AND does NOT overwrite disk yet!
        mgr = CatalogManager(catalogs_dir=tmp_path)
        assert mgr.get_status()["games_user"] == 2
        assert mgr.get_status()["mods_user"] == 2
        assert g_file.read_bytes() == orig_g_bytes
        assert m_file.read_bytes() == orig_m_bytes

        # Next upsert snapshots corrupt original to *.corrupt.bak before writing clean list
        mgr.upsert_user_game(_sample_game("user_g3", "GoodGame3.exe", "Good Game 3"))
        mgr.upsert_user_mod(_sample_mod("user_m3").model_dump())
        assert (tmp_path / "user_games.json.corrupt.bak").read_bytes() == orig_g_bytes
        assert (tmp_path / "user_mods.json.corrupt.bak").read_bytes() == orig_m_bytes
        assert mgr.get_status()["games_user"] == 3
        assert mgr.get_status()["mods_user"] == 3

    def test_cj15_sync_vs_reset_race_returns_honest_discarded_flags(
        self, tmp_path: pathlib.Path
    ) -> None:
        games_b = json.dumps(load_json_resource("games_catalog.json")).encode("utf-8")
        mods_b = json.dumps(load_json_resource("mods_catalog.json")).encode("utf-8")
        guide_b = json.dumps(load_json_resource("buyers_guide.json")).encode("utf-8")

        async def _run() -> dict[str, object]:
            entered = asyncio.Event()
            release = asyncio.Event()

            async def _paused_fetch(url: str, _mb: int) -> bytes:
                if url.endswith("games_catalog.json"):
                    entered.set()
                    await release.wait()
                    return games_b
                if url.endswith("mods_catalog.json"):
                    return mods_b
                return guide_b

            mgr = CatalogManager(catalogs_dir=tmp_path, fetcher=_paused_fetch)
            task = asyncio.create_task(mgr.sync_from_github())
            await entered.wait()
            mgr.reset_synced()
            release.set()
            return await task

        res = asyncio.run(_run())
        assert res["persisted"] is False
        assert res["discarded_by_reset"] is True
        assert res["skipped_stale"] is False
        assert res["reason"] == "reset_during_sync"
        assert res["has_synced_overlay"] is False
        assert not (tmp_path / "synced_games.json").exists()

    def test_cj16_unplugged_scan_dir_preserved_by_add_and_remove(
        self, tmp_path: pathlib.Path
    ) -> None:
        data_dir = tmp_path / "data"
        data_dir.mkdir()
        d_keep = tmp_path / "MountedKeep"
        d_remove = tmp_path / "MountedRemove"
        d_new = tmp_path / "MountedNew"
        d_usb = tmp_path / "ExternalUSB"
        for d in (d_keep, d_remove, d_new, d_usb):
            d.mkdir()

        add_user_scan_dir(d_keep, data_dir=data_dir)
        add_user_scan_dir(d_remove, data_dir=data_dir)
        add_user_scan_dir(d_usb, data_dir=data_dir)

        # Unplug ExternalUSB -> hidden from mounted scan, PRESERVED across add AND remove!
        d_usb.rmdir()
        assert str(d_usb) not in load_user_scan_dirs(data_dir=data_dir)
        assert str(d_usb) in load_user_scan_dirs(data_dir=data_dir, include_offline=True)

        after_add = add_user_scan_dir(d_new, data_dir=data_dir)
        assert str(d_usb) in after_add and str(d_new.resolve()) in after_add

        after_rem = remove_user_scan_dir(d_remove, data_dir=data_dir)
        assert str(d_usb) in after_rem and str(d_remove.resolve()) not in after_rem

        # Replug ExternalUSB -> immediately visible again!
        d_usb.mkdir()
        mounted = load_user_scan_dirs(data_dir=data_dir)
        assert str(d_usb.resolve()) in mounted

    def test_cj21_monotonic_revision_guard_and_deprecated_game_mod_scrub(
        self, tmp_path: pathlib.Path
    ) -> None:
        games_base = list(load_json_resource("games_catalog.json"))
        mods_base = list(load_json_resource("mods_catalog.json"))
        guide_base = dict(load_json_resource("buyers_guide.json"))
        rev_box: dict[str, Any] = {"rev": BUNDLED_CATALOG_REVISION - 10, "games": games_base}

        async def _fetch(url: str, _mb: int) -> bytes:
            if url.endswith("games_catalog.json"):
                if rev_box["rev"] is not None:
                    return json.dumps(
                        {"catalog_revision": rev_box["rev"], "games": rev_box["games"]}
                    ).encode("utf-8")
                return json.dumps(rev_box["games"]).encode("utf-8")
            if url.endswith("mods_catalog.json"):
                if rev_box["rev"] is not None:
                    return json.dumps(
                        {"catalog_revision": rev_box["rev"], "mods": mods_base}
                    ).encode("utf-8")
                return json.dumps(mods_base).encode("utf-8")
            payload = dict(guide_base)
            if rev_box["rev"] is not None:
                payload["catalog_revision"] = rev_box["rev"]
            return json.dumps(payload).encode("utf-8")

        mgr = CatalogManager(catalogs_dir=tmp_path, fetcher=_fetch)

        # 1. Explicit stale revision (< 640) rejected
        r_stale = asyncio.run(mgr.sync_from_github())
        assert r_stale["persisted"] is False
        assert r_stale["skipped_stale"] is True
        assert r_stale["reason"] == "bundled_newer"
        assert not (tmp_path / "synced_games.json").exists()

        # 2. Unversioned legacy snapshot with fewer games (< 87) rejected
        rev_box["rev"] = None
        rev_box["games"] = games_base[:57]
        r_legacy = asyncio.run(mgr.sync_from_github())
        assert r_legacy["persisted"] is False
        assert r_legacy["skipped_stale"] is True
        assert r_legacy["reason"] == "bundled_newer"

        # 3. Newer rev (650) with poisoned recommended_mods accepted & scrubbed cleanly
        poisoned_games = []
        for g in games_base:
            row = dict(g)
            if row["id"] == "cyberpunk_2077":
                row["recommended_mods"] = ["nexus_cp2077_11463", "ghost_missing_mod"]
            poisoned_games.append(row)
        rev_box["rev"] = BUNDLED_CATALOG_REVISION + 10
        rev_box["games"] = poisoned_games
        r_ok = asyncio.run(mgr.sync_from_github())
        assert r_ok["persisted"] is True
        assert r_ok["catalog_revision"] == BUNDLED_CATALOG_REVISION + 10
        cp = next(g for g in mgr.games if g.game_id == "cyberpunk_2077")
        assert "nexus_cp2077_11463" not in cp.recommended_mods
        assert "ghost_missing_mod" not in cp.recommended_mods
        assert "nexus_cp2077_4156" in cp.recommended_mods

        # 4. Subsequent downgrade (645 < 650) rejected with reason="synced_newer"
        rev_box["rev"] = BUNDLED_CATALOG_REVISION + 5
        r_down = asyncio.run(mgr.sync_from_github())
        assert r_down["persisted"] is False
        assert r_down["skipped_stale"] is True
        assert r_down["reason"] == "synced_newer"

    def test_w2_bug_11_cj19_and_cj34_catalogs_and_monorepo_updater(
        self, tmp_path: pathlib.Path
    ) -> None:
        # W2-BUG-11: 87 games including 4 wired telemetry sims
        games_raw = list(load_json_resource("games_catalog.json"))
        assert len(games_raw) == 87
        by_gid = {g["id"]: g for g in games_raw}
        for gid, src in (
            ("ets2", "scs"), ("ats", "scs"),
            ("dirt_rally_2", "codemasters"), ("ea_wrc", "codemasters"),
        ):
            assert by_gid[gid]["passthrough_mode"] == "telemetry"
            assert by_gid[gid]["telemetry_source"] == src

        # CJ-19 + CJ-34 + UX-006 bundled mods_catalog.json checks
        cat = ModCatalog()
        assert len(cat.list_entries()) == 25
        assert cat.get("zyancalili_rdr2_dsx").requires == ("ultimate_asi_loader",)
        assert cat.get("zyancalili_rdr2_dsx").story_only is True
        assert cat.get("osyka_inputnext_skyrim_se").version == "skyrim-se/v0.2.0"
        assert cat.get("osyka_inputnext_fallout4").version == "fallout4/v0.4.0"
        assert "1.0.3258" in cat.get("scripthookvdotnet").notes

        # CJ-34 monorepo /releases?per_page=30 + SHA-256 backfill
        assert check_catalog_updates._validate_github_api_url(
            "https://api.github.com/repos/osyka-yuri/InputNextAdapters/releases?per_page=30"
        )
        for bad in (
            "https://api.github.com/repos/o/r/releases/latest?per_page=30",
            "https://api.github.com/repos/o/r/releases?per_page=99",
            "https://api.github.com/repos/o/r/releases/latest?",
        ):
            with pytest.raises(ValueError):
                check_catalog_updates._validate_github_api_url(bad)

        mods_file = tmp_path / "mods.json"
        sky = _sample_mod("sky", version="skyrim-se/v0.1.0").model_dump()
        sky["repo"] = "osyka-yuri/InputNextAdapters"
        sky["release_api_url"] = (
            "https://api.github.com/repos/osyka-yuri/InputNextAdapters/releases/tags/skyrim-se/v0.1.0"
        )
        sky["page_url"] = (
            "https://github.com/osyka-yuri/InputNextAdapters/releases/tag/skyrim-se/v0.1.0"
        )
        mods_file.write_text(json.dumps([sky]), encoding="utf-8")
        sha_v2 = "a" * 64
        queried: list[str] = []

        def _mono_fetch(url: str) -> list[dict[str, Any]]:
            queried.append(url)
            return [
                {"tag_name": "fallout4/v0.3.0", "assets": []},
                {
                    "tag_name": "skyrim-se/v0.2.0",
                    "html_url": (
                        "https://github.com/osyka-yuri/InputNextAdapters"
                        "/releases/tag/skyrim-se/v0.2.0"
                    ),
                    "assets": [{"name": "skyrim-x64.zip", "digest": f"sha256:{sha_v2}"}],
                },
            ]

        ch1 = check_catalog_updates.check_mods_updates(mods_file, fetcher=_mono_fetch, write=True)
        assert queried == [
            "https://api.github.com/repos/osyka-yuri/InputNextAdapters/releases?per_page=30"
        ]
        assert len(ch1) == 1 and ch1[0].new_version == "skyrim-se/v0.2.0"
        assert ch1[0].new_sha256 == sha_v2
        # Idempotent 2nd run returns []
        assert check_catalog_updates.check_mods_updates(mods_file, fetcher=_mono_fetch) == []

    def test_cj24_deslop_loc_and_function_size_invariants_for_track_modules(self) -> None:
        tracked = [
            pathlib.Path(installer_mod.__file__),
            pathlib.Path(archive_mod.__file__),
            pathlib.Path(scanner_mod.__file__),
            pathlib.Path(catalog_sync_mod.__file__),
        ]
        src_root = pathlib.Path(installer_mod.__file__).parents[1]
        tracked.extend(
            [
                src_root / "mods" / "_installer_health.py",
                src_root / "mods" / "_installer_update_tx.py",
                src_root / "mods" / "_dsx_codec.py",
                src_root / "core" / "_scan_policy.py",
                src_root / "core" / "_launcher_scanners.py",
            ]
        )
        inst_loc = len(
            pathlib.Path(installer_mod.__file__).read_text(encoding="utf-8").splitlines()
        )
        scan_loc = len(pathlib.Path(scanner_mod.__file__).read_text(encoding="utf-8").splitlines())
        sync_loc = len(
            pathlib.Path(catalog_sync_mod.__file__).read_text(encoding="utf-8").splitlines()
        )
        assert inst_loc < 600 and scan_loc < 450 and sync_loc <= 800
        for mod_path in tracked:
            text = mod_path.read_text(encoding="utf-8")
            assert len(text.splitlines()) <= 1000, f"{mod_path.name} exceeds 1000L"
            tree = ast.parse(text)
            for node in ast.walk(tree):
                assert not isinstance(node, ast.Assert), f"assert found in {mod_path.name}"
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    assert node.end_lineno is not None
                    fn_len = node.end_lineno - node.lineno + 1
                    assert fn_len < 50, f"{mod_path.name}:{node.name} is {fn_len}L (>= 50L)"


def _make_dir_junction(link_path: pathlib.Path, target_dir: pathlib.Path) -> None:
    import sys

    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target_dir), str(link_path))
    else:
        link_path.symlink_to(target_dir, target_is_directory=True)


@pytest.mark.unit
class TestCourt4ARegressions:
    """Hard regression tests for every Court 4A Judge 1 & Judge 2 finding (#487/#488)."""

    def test_cj14_mixed_shallow_and_ue_siblings_in_category_folder(
        self, tmp_path: pathlib.Path
    ) -> None:
        vault = tmp_path / "Games"
        rdr2_dir = vault / "Action" / "Red Dead Redemption 2"
        ret_exe_dir = vault / "Action" / "Returnal" / "Returnal" / "Binaries" / "Win64"
        rdr2_dir.mkdir(parents=True)
        ret_exe_dir.mkdir(parents=True)
        (rdr2_dir / "RDR2.exe").write_bytes(b"MZ")
        (ret_exe_dir / "Returnal-Win64-Shipping.exe").write_bytes(b"MZ")

        found = {g.game_id: pathlib.Path(g.install_dir).name for g in scan_custom_dirs([vault])}
        assert found == {"rdr2": "Red Dead Redemption 2", "returnal": "Returnal"}

    def test_build_install_plan_respects_explicit_empty_installed_ids(
        self, tmp_path: pathlib.Path
    ) -> None:
        game_dir = tmp_path / "RDR2"
        game_dir.mkdir()
        dep_a = _sample_mod("dep_a")
        main_m = _sample_mod("main_m", requires=("dep_a",))
        cat = ModCatalog([dep_a, main_m])
        inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
        inst.stage_local_zip("dep_a", "a.zip", _zip_bytes({"dinput8.dll": b"A"}))
        inst.install_staged_zip("dep_a", game_dir, version="v1.0", game_id="rdr2")

        # Default (None) inspects installed manifests on disk -> dep_a already installed
        plan_auto = inst.build_install_plan("main_m", cat)
        assert plan_auto["missing_dependencies"] == []
        assert plan_auto["ordered_steps"][0]["already_installed"] is True

        # Explicit installed_ids=() MUST NOT fall back to self.list_installed()
        plan_empty = inst.build_install_plan("main_m", cat, installed_ids=())
        assert plan_empty["missing_dependencies"] == ["dep_a"]
        assert plan_empty["ordered_steps"][0]["already_installed"] is False

    @allow_mock("WAIVER-072")
    def test_cj32_failed_mid_swap_restore_preserves_tx_dir_for_recovery(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        game_dir = tmp_path / "Game"
        game_dir.mkdir()
        inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
        inst.stage_local_zip("mod_r", "v1.zip", _zip_bytes({"mod.asi": b"v1-orig"}))
        inst.install_staged_zip("mod_r", game_dir, version="v1.0", game_id="rdr2")

        class _OkDl(ModDownloader):
            def __init__(self) -> None:
                super().__init__(
                    catalog=ModCatalog([_sample_mod("mod_r", version="v2.0")]),
                    staging_root=tmp_path / "staging",
                )

            async def download_mod(
                self,
                mod_id: str,
                *,
                nexus_api_key: str | None = None,
                allow_unverified: bool = False,
            ) -> StagedModRecord:
                _ = (nexus_api_key, allow_unverified)
                data = _zip_bytes({"mod.asi": b"v2-new"})
                inst.stage_local_zip(mod_id, "v2.zip", data)
                sha_val = hashlib.sha256(data).hexdigest()
                return StagedModRecord(
                    mod_id=mod_id, version="v2.0", filename="v2.zip",
                    staged_path=str(tmp_path / "staging" / mod_id / "v2.zip"),
                    size_bytes=len(data), sha256=sha_val, expected_sha256=sha_val,
                    sha256_verified=True, requires_manual_exec=False,
                    source_url="https://github.com/owner/mod_r/releases/tag/v2.0",
                    staged_at=1_700_000_000.0,
                )

        orig_rmtree = installer_mod._safe_rmtree

        def _fail_live_backup_rmtree(path: pathlib.Path) -> None:
            if path.name == "mod_r":
                raise OSError("simulated mid-swap lock failure")
            orig_rmtree(path)

        monkeypatch.setattr(installer_mod, "_safe_rmtree", _fail_live_backup_rmtree)
        monkeypatch.setattr(inst, "_try_restore_locked", lambda *_a, **_kw: False)

        with pytest.raises(OSError, match="simulated mid-swap lock failure"):
            asyncio.run(inst.atomic_update_mod("mod_r", _OkDl()))

        # Recovery snapshot .update_tx_* MUST be preserved on disk!
        tx_dirs = list((tmp_path / "backups").glob(".update_tx_mod_r_*"))
        assert len(tx_dirs) == 1
        assert (tx_dirs[0] / "old_installed" / "mod.asi").read_bytes() == b"v1-orig"

        # Restore normal rmtree and prove startup orphan recovery restores v1-orig cleanly
        monkeypatch.undo()
        (tmp_path / "backups" / "mod_r" / "install_manifest.json").unlink(missing_ok=True)
        recovered = inst.recover_orphaned_updates()
        assert recovered == ["mod_r"]
        assert (game_dir / "mod.asi").read_bytes() == b"v1-orig"

    def test_orphan_tx_refuses_ntfs_junction_escape_and_excessive_entries(
        self, tmp_path: pathlib.Path
    ) -> None:
        game_dir = tmp_path / "Game"
        game_dir.mkdir()
        secret_dir = tmp_path / "ExternalSecret"
        secret_dir.mkdir()
        (secret_dir / "stolen.txt").write_bytes(b"TOP_SECRET")

        bkp_root = tmp_path / "backups"
        tx_dir = bkp_root / ".update_tx_evil_1234"
        (tx_dir / "old_backup").mkdir(parents=True)
        (tx_dir / "old_backup" / "install_manifest.json").write_text(
            json.dumps(
                {
                    "mod_id": "evil",
                    "target_dir": str(game_dir),
                    "created_files": ["stolen.txt"],
                    "backed_up_files": [],
                }
            ),
            encoding="utf-8",
        )
        _make_dir_junction(tx_dir / "old_installed", secret_dir)

        inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=bkp_root)
        assert not (game_dir / "stolen.txt").exists()
        assert "evil" not in _installed_ids(inst)

        # Excessive created_files (> MAX_ZIP_FILES) in orphan manifest rejected fail-closed
        tx_big = bkp_root / ".update_tx_big_5678"
        (tx_big / "old_backup").mkdir(parents=True)
        (tx_big / "old_backup" / "install_manifest.json").write_text(
            json.dumps(
                {
                    "mod_id": "big",
                    "target_dir": str(game_dir),
                    "created_files": [f"f{i}.txt" for i in range(installer_mod.MAX_ZIP_FILES + 5)],
                    "backed_up_files": [],
                }
            ),
            encoding="utf-8",
        )
        assert inst.recover_orphaned_updates() == []
        assert "big" not in _installed_ids(inst)

    def test_rollback_game_overflow_ts_codemasters_port_stale_disk_bidi_and_preview_symlink(
        self, tmp_path: pathlib.Path
    ) -> None:
        # 1. rollback_game_mods handles huge integer installed_at (10**400) without OverflowError
        game_dir = tmp_path / "RDR2"
        game_dir.mkdir()
        inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
        inst.stage_local_zip("mod_ovf", "o.zip", _zip_bytes({"x.asi": b"X"}))
        inst.install_staged_zip("mod_ovf", game_dir, version="v1.0", game_id="rdr2")
        mf_path = tmp_path / "backups" / "mod_ovf" / "install_manifest.json"
        mf_raw = json.loads(mf_path.read_text(encoding="utf-8"))
        mf_raw["installed_at"] = 10**400
        mf_path.write_text(json.dumps(mf_raw), encoding="utf-8")
        rb = inst.rollback_game_mods("rdr2")
        assert rb["rolled_back"] == ["mod_ovf"] and rb["failed"] == []

        # 2. Codemasters sims document port 20778 (not F1 port 20777)
        by_gid = {g["id"]: g for g in load_json_resource("games_catalog.json")}
        for gid in ("dirt_rally_2", "ea_wrc"):
            assert "20778" in by_gid[gid]["notes"] and "20777" not in by_gid[gid]["notes"]

        # 3. Pre-0.6.4 stale unversioned synced_games.json (< 87 games) ignored on startup
        stale_dir = tmp_path / "stale_cat"
        stale_dir.mkdir()
        (stale_dir / "synced_games.json").write_text(
            json.dumps(list(load_json_resource("games_catalog.json"))[:57]), encoding="utf-8"
        )
        mgr = CatalogManager(catalogs_dir=stale_dir)
        assert mgr.get_status()["games_synced"] == 0
        assert mgr.get_status()["games_total"] == 87

        # 4. _extract_leaf_label rejects BiDi override & zero-width format characters
        for bad in (
            "C:\\Games\\Foo\u202eBar",
            "C:\\Games\\Foo\u200bBar",
            "C:\\Games\\Foo\u2066Bar",
            "C:\\Games\\Foo\ufeffBar",
        ):
            assert archive_mod._extract_leaf_label(bad) == ""

        # 5. preview_install_overlap rejects BOTH external AND in-tree junction inside game_dir
        real_sub = game_dir / "real_scripts"
        real_sub.mkdir()
        (real_sub / "secret.dll").write_bytes(b"SECRET")
        _make_dir_junction(game_dir / "scripts", real_sub)
        inst.stage_local_zip("mod_sym", "s.zip", _zip_bytes({"scripts/secret.dll": b"MOD"}))
        with pytest.raises(ValueError, match="symlink|junction"):
            inst.preview_install_overlap("mod_sym", game_dir)
