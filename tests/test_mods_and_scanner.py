"""Tests for 57-Game Catalog, Read-Only Game Scanner, Compliant Mod Hub & Rollback."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import os
import pathlib
import stat
import struct
import sys
import threading
import zipfile
from types import SimpleNamespace

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError

from dualsense_bridge import __version__
from dualsense_bridge.core.game_detector import (
    _IMAGE_PATH_BUFFER_CHARS,
    GAME_CATALOG,
    GameDetector,
)
from dualsense_bridge.core.game_scanner import _find_matching_exe, scan_installed_games
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import (
    ALLOWED_GITHUB_HOSTS,
    ModCatalog,
    ModCatalogEntry,
    is_windows_reserved_name,
    sanitize_mod_id,
    validate_download_url,
)
from dualsense_bridge.mods.downloader import (
    MAX_REDIRECT_HOPS,
    USER_AGENT,
    AiohttpSafeFetcher,
    HttpResponseData,
    ModDownloader,
    _select_github_assets,
    atomic_write_bytes,
    atomic_write_json,
    get_mod_stage_lock,
    parse_sha256_manifest,
    sanitize_filename,
    strip_url_query_and_fragment,
)
from dualsense_bridge.mods.installer import (
    _BLOCKED_ZIP_EXTENSIONS,
    _IO_REPARSE_TAG_MOUNT_POINT,
    MAX_ZIP_FILES,
    MAX_ZIP_UPLOAD_BYTES,
    ModInstaller,
    _is_junction_path,
    _prune_empty_parents,
    _resolve_within_root,
    _validate_zip_member_relpath,
    inspect_zip_members,
    validate_safe_game_dir,
)


def _gh_release_resp(*assets: tuple[str, str]) -> HttpResponseData:
    payload = {"assets": [{"name": n, "browser_download_url": u} for n, u in assets]}
    return HttpResponseData(200, {}, json.dumps(payload).encode())


def _make_zip_bytes(entries: dict[str, bytes], *, symlink_name: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if symlink_name is not None:
            info = zipfile.ZipInfo(symlink_name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, b"/etc/passwd")
    return buf.getvalue()


class _FakeHttpFetcher:
    def __init__(self, responses: dict[str, HttpResponseData]) -> None:
        self._responses = responses
        self.requested_urls: list[str] = []
        self.seen_headers: list[dict[str, str]] = []

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        self.requested_urls.append(url)
        self.seen_headers.append(dict(headers))
        resp = self._responses.get(url)
        if resp is None:
            return HttpResponseData(status=404, headers={}, body=b"not found")
        if len(resp.body) > max_bytes:
            raise ValueError(f"Download exceeded safety limit of {max_bytes} bytes")
        return resp


@pytest.mark.unit
class TestGameCatalogAndScanner:
    def test_catalog_has_46_plus_verified_games_and_fixed_doom_eternal_exe(self) -> None:
        assert len(GAME_CATALOG) >= 46
        detector = GameDetector()
        all_exes = {exe.lower() for g in GAME_CATALOG for exe in g.exe_names}
        # Bugfix check: old wrong doom_eternal.exe must be gone, replaced by DOOMEternalx64vk.exe
        assert "doom_eternal.exe" not in all_exes
        assert "doometernalx64vk.exe" in all_exes
        assert _IMAGE_PATH_BUFFER_CHARS == 1024

        # Verify key games & native USB flags
        for exe, expect_native in (
            ("tlou-i.exe", True),
            ("tlou-ii.exe", True),
            ("gta5_enhanced.exe", True),
            ("kingdomcome.exe", True),
            ("doomthedarkages.exe", True),
            ("rdr2.exe", False),
            ("forzahorizon5.exe", False),
            ("assettocorsaevo.exe", False),
            ("beamng.drive.x64.exe", False),
        ):
            matched = next(
                (g for g in GAME_CATALOG if exe in {e.lower() for e in g.exe_names}), None
            )
            assert matched is not None, f"Missing {exe}"
            assert matched.native_dualsense_usb is expect_native
        assert detector.get_by_id("tlou_part_1") is not None

    def test_readonly_steam_epic_rockstar_scanner(self, tmp_path: pathlib.Path) -> None:
        # Fake Steam library with TLOU Part I (appid 1888930)
        steam_root = tmp_path / "Steam"
        steamapps = steam_root / "steamapps"
        tlou_dir = steamapps / "common" / "The Last of Us Part I"
        tlou_dir.mkdir(parents=True)
        (tlou_dir / "tlou-i.exe").write_bytes(b"MZ")
        escaped = str(steam_root).replace("\\", "\\\\")
        (steamapps / "libraryfolders.vdf").write_text(
            f'"libraryfolders" {{ "0" {{ "path" "{escaped}" }} }}',
            encoding="utf-8",
        )
        (steamapps / "appmanifest_1888930.acf").write_text(
            '"AppState" { "appid" "1888930" "installdir" "The Last of Us Part I" }',
            encoding="utf-8",
        )

        # Fake Epic manifest with Alan Wake 2
        epic_dir = tmp_path / "EpicManifests"
        aw2_dir = tmp_path / "Games" / "AlanWake2"
        epic_dir.mkdir(parents=True)
        aw2_dir.mkdir(parents=True)
        (aw2_dir / "AlanWake2.exe").write_bytes(b"MZ")
        (epic_dir / "aw2.item").write_text(
            json.dumps({"InstallLocation": str(aw2_dir), "LaunchExecutable": "AlanWake2.exe"}),
            encoding="utf-8",
        )

        # Fake Rockstar RDR2 install folder
        rdr2_dir = tmp_path / "Games" / "RDR2"
        rdr2_dir.mkdir(parents=True)
        (rdr2_dir / "RDR2.exe").write_bytes(b"MZ")

        found = scan_installed_games(
            steam_roots=[steam_root],
            epic_manifests_dir=epic_dir,
            rockstar_folders={"rdr2": rdr2_dir},
        )
        by_id = {g.game_id: g for g in found}
        assert set(by_id) == {"tlou_part_1", "alan_wake_2", "rdr2"}
        assert by_id["tlou_part_1"].launcher == "steam"
        assert by_id["alan_wake_2"].launcher == "epic"
        assert by_id["rdr2"].launcher == "rockstar"

        # Nested Unreal Engine (3 levels) and Cyberpunk (2 levels) executables detected
        ue_dir = tmp_path / "SilentHill2"
        ue_bin = ue_dir / "SHProto" / "Binaries" / "Win64"
        ue_bin.mkdir(parents=True)
        (ue_bin / "SHProto-Win64-Shipping.exe").write_bytes(b"MZ")
        cp_dir = tmp_path / "Cyberpunk2077"
        (cp_dir / "bin" / "x64").mkdir(parents=True)
        (cp_dir / "bin" / "x64" / "Cyberpunk2077.exe").write_bytes(b"MZ")
        assert _find_matching_exe(ue_dir, ("SHProto-Win64-Shipping.exe",)) == (
            "SHProto-Win64-Shipping.exe"
        )
        assert _find_matching_exe(cp_dir, ("Cyberpunk2077.exe",)) == "Cyberpunk2077.exe"

    def test_buyers_guide_exact_fcc_ids_per_revision(self) -> None:
        guide: dict[str, object] = load_json_resource("buyers_guide.json")
        revisions_raw = guide["revisions"]
        assert isinstance(revisions_raw, list)
        by_rev = {
            str(item["revision"]): str(item["fcc_id"])
            for item in revisions_raw
            if isinstance(item, dict)
        }
        assert by_rev == {
            "BDM-060": "AK8CFIZCT2",
            "BDM-050": "AK8CFIZCT1B",
            "BDM-040": "AK8CFIZCT1B",
            "BDM-030": "AK8CFIZCT1A",
            "BDM-020": "AK8CFIZCT1A",
            "BDM-010": "AK8CFIZCT1",
            "DualSense Edge": "AK8CFIZCP1",
        }


@pytest.mark.unit
class TestModHubSecurityAndRollback:
    def test_mods_catalog_metadata_integrity_and_allowlist(self) -> None:
        catalog = ModCatalog()
        entries = catalog.list_entries()
        assert len(entries) == 25
        for entry in entries:
            allow_nx = entry.tier == "nexusmods"
            validate_download_url(entry.release_api_url, allow_nexus_api=allow_nx)
            if entry.tier == "github_release" and entry.trust == "verified":
                assert entry.stars >= 50, f"{entry.id} has too few stars for verified trust"
        assert catalog.get("awalol_ds5dongle").stars == 3133
        assert catalog.get("sundaymoments_ds5_bridge").trust == "verified"
        assert catalog.get("oldkrab_rdr2_dualsense").license == "MIT (README)"
        assert catalog.get("oldkrab_rdr2_dualsense").trust == "community"
        assert catalog.get("zyancalili_rdr2_dsx").license == "BSD-2-Clause"
        fh = catalog.get("piereacy_fh_enhanced")
        assert fh.license == "Custom" and fh.asset_type == "exe" and fh.requires_manual_exec is True
        sh_rdr2 = catalog.get("scripthookrdr2dotnet_v2")
        assert (
            sh_rdr2.license == "Zlib"
            and sh_rdr2.asset_type == "rar"
            and sh_rdr2.requires_manual_exec is True
        )
        assert catalog.get("wujekfoliarz_dualsensey").stars == 465
        sky = catalog.get("osyka_inputnext_skyrim_se")
        fo4 = catalog.get("osyka_inputnext_fallout4")
        assert sky.games == ["skyrim_se"] and "skyrim-se/v0.1.0" in sky.release_api_url
        assert fo4.games == ["fallout_4"] and "fallout4/v0.2.0" in fo4.release_api_url
        # Strict bidirectional symmetry between games_catalog.json and mods_catalog.json
        game_ids = {g.game_id for g in GAME_CATALOG}
        mod_ids = {e.id for e in entries}
        for entry in entries:
            assert set(entry.games).issubset(game_ids), f"Broken game ref in {entry.id}"
        for game in GAME_CATALOG:
            assert set(game.recommended_mods).issubset(mod_ids), (
                f"Broken mod ref in {game.game_id}"
            )
        game_to_mod = {(g.game_id, m) for g in GAME_CATALOG for m in g.recommended_mods}
        mod_to_game = {(g, e.id) for e in entries for g in e.games}
        assert game_to_mod == mod_to_game

        # Verify split HZD Original vs Remastered and dedicated F1 25 / BF2042 entries
        by_game = {g.game_id: g for g in GAME_CATALOG}
        hzd_orig = by_game["horizon_zero_dawn"]
        hzd_rem = by_game["horizon_zero_dawn_remastered"]
        assert hzd_orig.exe_names == ("HorizonZeroDawn.exe",) and hzd_orig.steam_app_id == 1151640
        assert not hzd_orig.native_dualsense_usb and hzd_orig.passthrough_mode == "profile"
        assert hzd_rem.exe_names == ("HorizonZeroDawnRemastered.exe",)
        assert hzd_rem.steam_app_id == 2561580 and hzd_rem.passthrough_mode == "native_usb_yield"
        assert by_game["f1_25"].steam_app_id == 3059520
        assert by_game["battlefield_2042"].steam_app_id == 1517290
        exes = [exe.lower() for g in GAME_CATALOG for exe in g.exe_names]
        assert len(exes) == len(set(exes)), "Duplicate exe_names in games_catalog.json"

    def test_github_asset_selection_prefers_runtime_x64_en_and_exact_sha256(self) -> None:
        catalog = ModCatalog()

        # 1. piereacy_fh_enhanced: selects Windows .exe + exact .exe.sha256 (not Linux ELF)
        fh_assets = [
            {"name": "FH-DualSense-Enhanced-R12", "browser_download_url": "https://github.com/a"},
            {
                "name": "FH-DualSense-Enhanced-R12.exe",
                "browser_download_url": "https://github.com/b",
            },
            {
                "name": "FH-DualSense-Enhanced-R12.exe.sha256",
                "browser_download_url": "https://github.com/c",
            },
        ]
        p_fh, c_fh = _select_github_assets(catalog.get("piereacy_fh_enhanced"), fh_assets)
        assert p_fh["name"] == "FH-DualSense-Enhanced-R12.exe"
        assert c_fh is not None and c_fh["name"] == "FH-DualSense-Enhanced-R12.exe.sha256"

        # 2. osyka_inputnext: skips -symbols.zip and x86, selects windows-x64.zip + SHA256SUMS
        in_assets = [
            {"name": "InputNext-1.2.0-windows-x64-symbols.zip"},
            {"name": "InputNext-1.2.0-windows-x64.zip"},
            {"name": "InputNext-1.2.0-windows-x86.zip"},
            {"name": "SHA256SUMS"},
        ]
        p_in, c_in = _select_github_assets(catalog.get("osyka_inputnext"), in_assets)
        assert p_in["name"] == "InputNext-1.2.0-windows-x64.zip"
        assert c_in is not None and c_in["name"] == "SHA256SUMS"

        # 3. osyka_inputnext_skyrim_se: skips -source.zip and -symbols.zip, picks x64
        ina_assets = [
            {"name": "InputNextAdapters-skyrim-se-0.1.0-provenance.sigstore.json"},
            {"name": "InputNextAdapters-skyrim-se-0.1.0-source.zip"},
            {"name": "InputNextAdapters-skyrim-se-0.1.0-windows-x64-symbols.zip"},
            {"name": "InputNextAdapters-skyrim-se-0.1.0-windows-x64.zip"},
        ]
        p_ina, c_ina = _select_github_assets(catalog.get("osyka_inputnext_skyrim_se"), ina_assets)
        assert p_ina["name"] == "InputNextAdapters-skyrim-se-0.1.0-windows-x64.zip"
        assert c_ina is None

        # 4. ultimate_asi_loader: selects 64-bit x64 build (never 32-bit x86 for RDR2/GTA5)
        asi_assets = [
            {"name": "Ultimate-ASI-Loader-NoPDB.zip"},
            {"name": "Ultimate-ASI-Loader-NoPDB_x64.zip"},
            {"name": "Ultimate-ASI-Loader.zip"},
            {"name": "Ultimate-ASI-Loader_x64.zip"},
        ]
        p_asi, _ = _select_github_assets(catalog.get("ultimate_asi_loader"), asi_assets)
        assert p_asi["name"] == "Ultimate-ASI-Loader-NoPDB_x64.zip"

        # 5. adudumax_gamepad_assist: prefers -EN.zip over -CN.zip
        adu_assets = [
            {"name": "DualSense-Gamepad-Assist-v1.0.1-Windows-x64-CN.zip"},
            {"name": "DualSense-Gamepad-Assist-v1.0.1-Windows-x64-EN.zip"},
        ]
        p_adu, _ = _select_github_assets(catalog.get("adudumax_gamepad_assist"), adu_assets)
        assert p_adu["name"] == "DualSense-Gamepad-Assist-v1.0.1-Windows-x64-EN.zip"

        # 6. Missing or mismatched sidecar .sha256 fails loudly (no unsafe matching_chk[0] fallback)
        with pytest.raises(ValueError, match="Expected checksum asset"):
            _select_github_assets(
                catalog.get("piereacy_fh_enhanced"),
                [
                    {"name": "FH-DualSense-Enhanced-R12.exe"},
                    {"name": "FH-DualSense-Enhanced-R12-linux.sha256"},
                ],
            )

    def test_url_allowlist_and_sha256_manifest_parser(self) -> None:
        gh_url = "https://github.com/awalol/DS5Dongle/releases"
        assert validate_download_url(gh_url).startswith("https://")
        assert validate_download_url(
            "https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files.json",
            allow_nexus_api=True,
        )
        for bad_url in (
            "http://github.com/insecure",
            "https://evil.example/mod.zip",
            "https://user:pass@github.com/a/b",
            "https://github.com:8443/non-standard-port",
            "file:///C:/Windows/win.ini",
            "https://api.nexusmods.com/v1/foo",  # Blocked unless allow_nexus_api=True
        ):
            with pytest.raises(ValueError):
                validate_download_url(bad_url)

        for bad_id in ("../escape", "CON", "NUL", "com1"):
            with pytest.raises(ValueError):
                sanitize_mod_id(bad_id)

        h = "a" * 64
        assert parse_sha256_manifest(f"{h}  mod_v1.zip\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"SHA256(mod_v1.zip)= {h}\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"{h}\n", "anything.zip") == h
        assert parse_sha256_manifest(f"{h}  DIFFERENT.zip\n", "target.zip") is None
        assert (
            parse_sha256_manifest(
                f"{h}  InputNext (v1.0).zip\n", ("InputNext (v1.0).zip", "InputNext__v1.0_.zip")
            )
            == h
        )

    def test_downloader_sha256_verify_redirect_guard_exe_staging_and_nexus_secret_hygiene(
        self, tmp_path: pathlib.Path
    ) -> None:
        async def _run() -> None:
            catalog = ModCatalog()
            fh_zip = _make_zip_bytes({"readme.txt": b"forza"})
            fh_sha = hashlib.sha256(fh_zip).hexdigest()
            exe_bytes = b"MZ_FAKE_SETUP_BINARY"
            nexus_zip = _make_zip_bytes({"ps_icons.ytd": b"ICONS"})

            gh_fh_api = (
                "https://api.github.com/repos/piereacy/FH-DualSense-Enhanced/releases/tags/R12"
            )
            gh_ctrl_api = (
                "https://api.github.com/repos/tpetsas/control-dualsense-mod/releases/tags/v2.3.1"
            )
            gh_assist_api = (
                "https://api.github.com/repos/Adudumax/DualSense-Gamepad-Assist/releases/tags/v1.0.1"
            )
            nx_files_api = (
                "https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files.json"
            )
            nx_dl_api = (
                "https://api.nexusmods.com/v1/games/reddeadredemption2/"
                "mods/660/files/999/download_link.json"
            )
            nx_payload = {
                "files": [
                    {"file_id": 999, "category_name": "MAIN", "file_name": "ps_icons.zip"}
                ]
            }
            responses = {
                gh_fh_api: _gh_release_resp(
                    ("FH-DualSense-R12.zip", "https://github.com/piereacy/dl/FH.zip"),
                    ("FH-DualSense-R12.zip.sha256", "https://github.com/piereacy/dl/FH.sha256"),
                ),
                "https://github.com/piereacy/dl/FH.sha256": HttpResponseData(
                    200, {}, f"{fh_sha}  FH-DualSense-R12.zip\n".encode()
                ),
                "https://github.com/piereacy/dl/FH.zip": HttpResponseData(
                    302,
                    {"location": "https://objects.githubusercontent.com/bucket/FH.zip"},
                    b"",
                ),
                "https://objects.githubusercontent.com/bucket/FH.zip": HttpResponseData(
                    200, {}, fh_zip
                ),
                # Control _Setup.exe staged cleanly with requires_manual_exec=True
                gh_ctrl_api: _gh_release_resp(
                    (
                        "ControlDualSense_Setup.exe",
                        "https://objects.githubusercontent.com/control_setup.exe",
                    )
                ),
                "https://objects.githubusercontent.com/control_setup.exe": HttpResponseData(
                    200, {}, exe_bytes
                ),
                # Evil redirect blocked!
                gh_assist_api: _gh_release_resp(
                    ("assist.zip", "https://github.com/Adudumax/evil-redir")
                ),
                "https://github.com/Adudumax/evil-redir": HttpResponseData(
                    302, {"location": "https://evil.example/trojan.zip"}, b""
                ),
                # Compliant NexusMods Premium API flow (API key never written to disk!)
                nx_files_api: HttpResponseData(200, {}, json.dumps(nx_payload).encode()),
                nx_dl_api: HttpResponseData(
                    200,
                    {},
                    json.dumps([{"URI": "https://cf-files.nexus-cdn.com/660/ps_icons.zip"}]).encode(),
                ),
                "https://cf-files.nexus-cdn.com/660/ps_icons.zip": HttpResponseData(
                    200, {}, nexus_zip
                ),
            }
            fetcher = _FakeHttpFetcher(responses)
            dl = ModDownloader(catalog, staging_root=tmp_path / "mods", fetcher=fetcher)

            # Batch download verified .sha256 + .exe + evil-redirect
            batch = await dl.download_batch(
                ["piereacy_fh_enhanced", "tpetsas_control", "adudumax_gamepad_assist"]
            )
            assert len(batch["staged"]) == 2
            assert len(batch["errors"]) == 1
            assert "non-allowlisted" in batch["errors"][0]["error"]

            by_mod = {s["mod_id"]: s for s in batch["staged"]}
            assert by_mod["piereacy_fh_enhanced"]["sha256_verified"] is True
            assert by_mod["tpetsas_control"]["requires_manual_exec"] is True

            # SHA-256 mismatch strictly rejected
            responses["https://github.com/piereacy/dl/FH.sha256"] = HttpResponseData(
                200, {}, ("0" * 64 + "  FH-DualSense-R12.zip\n").encode()
            )
            with pytest.raises(ValueError, match="SHA-256 mismatch"):
                await dl.download_mod("piereacy_fh_enhanced")

            # NexusMods without API key fails cleanly with official page URL guidance
            with pytest.raises(ValueError, match="nexusmods.com/reddeadredemption2/mods/660"):
                await dl.download_mod("nexus_rdr2_ps_icons")

            # NexusMods WITH Premium API key succeeds and NEVER leaks header value to manifest
            ephemeral_hdr = "nx-session-" + "9" * 16
            rec_nx = await dl.download_mod("nexus_rdr2_ps_icons", nexus_api_key=ephemeral_hdr)
            assert rec_nx.size_bytes == len(nexus_zip)
            manifest_text = (
                tmp_path / "mods" / "nexus_rdr2_ps_icons" / "stage_manifest.json"
            ).read_text(encoding="utf-8")
            assert ephemeral_hdr not in manifest_text

        asyncio.run(_run())

    def test_installer_zip_slip_symlink_defense_backup_and_rollback(
        self, tmp_path: pathlib.Path
    ) -> None:
        installer = ModInstaller(
            staging_root=tmp_path / "mods", backup_root=tmp_path / "backups"
        )
        # 1. Zip-Slip traversal blocked
        evil_zip = _make_zip_bytes({"../escape.dll": b"evil"})
        with pytest.raises(ValueError, match="Zip-Slip"):
            installer.stage_local_zip("rdr2_test", "evil.zip", evil_zip)

        # 2. POSIX symlink entry blocked
        sym_zip = _make_zip_bytes({"ok.txt": b"ok"}, symlink_name="link_to_etc")
        with pytest.raises(ValueError, match="Symlink"):
            installer.stage_local_zip("rdr2_test", "sym.zip", sym_zip)

        # 3. Safe install with backup + exact 1-click rollback
        game_dir = tmp_path / "GameDir"
        game_dir.mkdir()
        existing_file = game_dir / "settings.ini"
        existing_file.write_text("original=1", encoding="utf-8")

        good_zip = _make_zip_bytes(
            {"settings.ini": b"modded=2", "scripts/ds5_mod.asi": b"ASI_DATA"}
        )
        staged = installer.stage_local_zip("zyancalili_rdr2_dsx", "rdr2_mod.zip", good_zip)
        assert staged.mod_id == "zyancalili_rdr2_dsx"

        installed = installer.install_staged_zip("zyancalili_rdr2_dsx", game_dir)
        assert "scripts/ds5_mod.asi" in installed.created_files
        assert "settings.ini" in installed.backed_up_files
        assert existing_file.read_text(encoding="utf-8") == "modded=2"
        assert (game_dir / "scripts" / "ds5_mod.asi").read_bytes() == b"ASI_DATA"

        # 1-click rollback removes new files and restores original settings.ini!
        rolled = installer.uninstall_mod("zyancalili_rdr2_dsx")
        assert rolled["removed_files"] == 1 and rolled["restored_files"] == 1
        assert not (game_dir / "scripts" / "ds5_mod.asi").exists()
        assert existing_file.read_text(encoding="utf-8") == "original=1"

    def test_installer_case_collision_reserved_names_zip_bomb_and_readonly_rollback(
        self, tmp_path: pathlib.Path
    ) -> None:
        installer = ModInstaller(
            staging_root=tmp_path / "mods",
            backup_root=tmp_path / "backups",
            max_uncompressed_bytes=128,
        )
        # 1. Case-colliding ZIP members rejected (prevents backup corruption on Windows NTFS)
        dup_zip = _make_zip_bytes({"dinput8.dll": b"v1", "DINPUT8.DLL": b"v2"})
        with pytest.raises(ValueError, match="Duplicate or case-colliding"):
            installer.stage_local_zip("dup_mod", "dup.zip", dup_zip)

        # 2. Windows reserved device names rejected in ZIP members
        res_zip = _make_zip_bytes({"CON.txt": b"boom"})
        with pytest.raises(ValueError, match="Unsafe Windows filename"):
            installer.stage_local_zip("res_mod", "res.zip", res_zip)

        # 3. Read-only game file installs and rolls back cleanly without leaving corruption
        game_dir = tmp_path / "RoGame"
        game_dir.mkdir()
        ro_file = game_dir / "readonly.ini"
        ro_file.write_text("orig_ro", encoding="utf-8")
        ro_file.chmod(stat.S_IREAD)
        try:
            ro_zip = _make_zip_bytes({"sub/new.txt": b"1", "readonly.ini": b"modded"})
            installer.stage_local_zip("ro_mod", "ro.zip", ro_zip)
            installer.install_staged_zip("ro_mod", game_dir)
            assert ro_file.read_text(encoding="utf-8") == "modded"
            installer.uninstall_mod("ro_mod")
            assert ro_file.read_text(encoding="utf-8") == "orig_ro"
            assert not (game_dir / "sub" / "new.txt").exists()
        finally:
            ro_file.chmod(stat.S_IWRITE | stat.S_IREAD)

        # 4. stage_local_zip honors self._max_uncompressed_bytes; mid-extract failure rolls back
        bomb_zip = _make_zip_bytes({"first.txt": b"ok", "second.txt": b"A" * 200})
        installer_small = ModInstaller(
            staging_root=tmp_path / "mods",
            backup_root=tmp_path / "backups",
            max_uncompressed_bytes=100,
        )
        with pytest.raises(ValueError, match="decompressed size cap"):
            installer_small.stage_local_zip("bomb_stage", "bomb.zip", bomb_zip)
        with zipfile.ZipFile(io.BytesIO(bomb_zip), "r") as zf:
            members = inspect_zip_members(zf, game_dir, max_uncompressed_bytes=1024)
            with pytest.raises(ValueError, match="decompressed size cap"):
                installer_small._extract_members_atomic(zf, members, game_dir, tmp_path / "bkp_tmp")
        assert not (game_dir / "first.txt").exists()

    def test_hardened_safe_game_dir_and_dangerous_zip_extensions(
        self, tmp_path: pathlib.Path
    ) -> None:
        staging, backups = tmp_path / "mods", tmp_path / "backups"
        staging.mkdir()
        backups.mkdir()
        blocked = [
            pathlib.Path("C:\\"),
            pathlib.Path("C:\\Windows"),
            pathlib.Path("\\\\?\\C:\\Windows"),
            pathlib.Path("\\\\.\\C:\\Windows"),
            pathlib.Path("\\\\?\\C:\\Program Files\\RuDesktop"),
            pathlib.Path("\\\\?\\UNC\\localhost\\C$\\Windows"),
            pathlib.Path("\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\Windows"),
            pathlib.Path(__file__).resolve().parents[1] / "src" / "dualsense_bridge",
            pathlib.Path.cwd(),
            staging,
            backups,
        ]
        for key in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            if os.environ.get(key):
                blocked.append(pathlib.Path(os.environ[key]))
        if os.environ.get("APPDATA"):
            blocked.append(
                pathlib.Path(os.environ["APPDATA"])
                / "Microsoft/Windows/Start Menu/Programs/Startup"
            )
        if os.environ.get("USERPROFILE"):
            blocked.append(pathlib.Path(os.environ["USERPROFILE"]) / ".ssh")
        for target in blocked:
            with pytest.raises(ValueError):
                validate_safe_game_dir(target, extra_blocked_roots=(staging, backups))

        inst = ModInstaller(staging_root=staging, backup_root=backups)
        for ext in (".exe", ".EXE", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".lnk", ".msi", ".hta"):
            with pytest.raises(ValueError, match="Dangerous executable"):
                inst.stage_local_zip("bad_ext", "bad.zip", _make_zip_bytes({f"p{ext}": b"MZ"}))
        ok_zip = _make_zip_bytes({"dinput8.dll": b"DLL", "mod.asi": b"ASI", "cfg.toml": b"a=1"})
        assert inst.stage_local_zip("ok_ext", "ok.zip", ok_zip).mod_id == "ok_ext"

    def test_program_files_game_library_allowlist_and_blocks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(pathlib.Path, "is_dir", lambda _self: True)
        for allowed in (
            r"C:\Program Files (x86)\Steam\steamapps\common\Red Dead Redemption 2",
            r"C:\Program Files\Rockstar Games\Red Dead Redemption 2",
            r"C:\Program Files\Epic Games\AlanWake2",
            r"C:\Program Files (x86)\GOG Galaxy\Games\Cyberpunk 2077",
            r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\games\ACShadows",
            r"C:\Program Files\EA Games\Dead Space",
        ):
            assert validate_safe_game_dir(pathlib.Path(allowed)) == pathlib.Path(allowed).resolve()
        for blocked in (
            r"C:\Program Files\RuDesktop",
            r"C:\Program Files (x86)\Steam",
            r"C:\Program Files (x86)\Steam\steamapps\common",
            r"C:\Program Files\Rockstar Games",
            r"C:\Program Files\OtherApp",
            r"C:\Program Files\Common Files\Sub",
            r"\\?\C:\Program Files (x86)\Steam\steamapps\common\Red Dead Redemption 2",
            r"C:\Program Files (x86)\Steam\steamapps\common\..\..\..\OtherApp",
        ):
            with pytest.raises(ValueError):
                validate_safe_game_dir(pathlib.Path(blocked))

    def test_reserved_names_junction_and_zip_dir_count_guards(
        self, tmp_path: pathlib.Path
    ) -> None:
        bad_names = (
            "CON.zip", "NUL.zip", "AUX.exe", "COM0.zip", "LPT9.zip", "CONIN$.zip",
            "CONOUT$.txt", "CLOCK$.ini", "COM\u00b9.txt", "LPT\u00b3.dll", "CON .txt", "foo.zip.",
        )
        for bad in bad_names:
            with pytest.raises(ValueError):
                sanitize_filename(bad)
            assert is_windows_reserved_name(bad) or bad.endswith((".", " "))

        inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")
        for member in ("CON .txt", "CONIN$.ini", "COM0.dll", "LPT\u00b2.cfg"):
            with pytest.raises(ValueError, match="Unsafe Windows filename"):
                inst.stage_local_zip("res2", "res2.zip", _make_zip_bytes({member: b"x"}))

        dir_buf = io.BytesIO()
        with zipfile.ZipFile(dir_buf, "w") as zf:
            for i in range(MAX_ZIP_FILES):
                zf.writestr(f"d{i}/", b"")
            zf.writestr("leaf.txt", b"ok")
        with (
            zipfile.ZipFile(io.BytesIO(dir_buf.getvalue()), "r") as zf,
            pytest.raises(ValueError, match="max file count"),
        ):
            inspect_zip_members(zf, tmp_path)

        if sys.platform == "win32":
            import _winapi

            outside, game_dir = tmp_path / "outside", tmp_path / "GameJunc"
            real_sub = game_dir / "real_sub"
            outside.mkdir()
            real_sub.mkdir(parents=True)
            _winapi.CreateJunction(str(outside), str(game_dir / "escape"))
            _winapi.CreateJunction(str(real_sub), str(game_dir / "scripts"))
            inst.stage_local_zip("junc_out", "j.zip", _make_zip_bytes({"escape/mod.ini": b"x"}))
            with pytest.raises(ValueError, match="escape|symlink/junction"):
                inst.install_staged_zip("junc_out", game_dir)
            assert not (outside / "mod.ini").exists()
            inst.stage_local_zip("junc_in", "j.zip", _make_zip_bytes({"scripts/mod.ini": b"x"}))
            with pytest.raises(ValueError, match="symlink/junction"):
                inst.install_staged_zip("junc_in", game_dir)

    def test_url_authority_and_page_url_hardening(self) -> None:
        for bad_url in (
            "  https://github.com/a/b",
            "https://github.com/a/b\n",
            "https://github.com:/a/b",
            "https://.nexus-cdn.com/x",
            "https://a..nexus-cdn.com/x",
            "https://evil.com%5c.nexus-cdn.com/x",
            "https://evil.com\\.nexus-cdn.com/x",
            "https://-bad.nexus-cdn.com/x",
            "https://github.com./a/b",
        ):
            with pytest.raises(ValueError):
                validate_download_url(bad_url, allow_nexus_api=True, allow_nexus_cdn=True)
        entry_dict: dict[str, object] = {
            "id": "u_test", "name": "U", "tier": "github_release", "category": "Game Mod",
            "repo": "o/r", "version": "v1", "license": "MIT", "stars": 1, "trust": "community",
            "bridge_mode": "companion", "asset_type": "zip",
            "release_api_url": "https://api.github.com/repos/o/r/releases/tags/v1",
            "page_url": "https://github.com/o/r/releases/tag/v1",
        }
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate({**entry_dict, "page_url": "javascript:alert(1)"})
        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate({**entry_dict, "pinned_sha256": "not-a-sha256"})

    def test_presigned_query_strip_pinned_sha256_and_corrupt_json(
        self, tmp_path: pathlib.Path
    ) -> None:
        base: dict[str, object] = {
            "id": "pinned_test", "name": "Pinned", "tier": "github_release", "category": "Game Mod",
            "repo": "o/r", "version": "v1", "license": "MIT", "stars": 10, "trust": "community",
            "bridge_mode": "companion", "asset_type": "zip",
            "release_api_url": "https://api.github.com/repos/o/r/releases/tags/v1",
            "page_url": "https://github.com/o/r/releases/tag/v1",
        }
        payload = _make_zip_bytes({"a.ini": b"ok"})
        good_sha = hashlib.sha256(payload).hexdigest()
        signed = "https://objects.githubusercontent.com/dl/a.zip?md5=SECRET&expires=9999#frag"
        entry = ModCatalogEntry.model_validate({**base, "pinned_sha256": good_sha})
        meta_body = json.dumps(
            {"assets": [{"name": "a.zip", "browser_download_url": signed}]}
        ).encode()
        resps = {
            entry.release_api_url: HttpResponseData(200, {}, meta_body),
            signed: HttpResponseData(200, {}, payload),
        }
        fetcher = _FakeHttpFetcher(resps)
        dl = ModDownloader(ModCatalog((entry,)), staging_root=tmp_path / "mods", fetcher=fetcher)
        rec = asyncio.run(dl.download_mod("pinned_test"))
        assert rec.sha256_verified is True
        assert rec.source_url == "https://objects.githubusercontent.com/dl/a.zip"
        mf_path = tmp_path / "mods" / "pinned_test" / "stage_manifest.json"
        assert "SECRET" not in mf_path.read_text(encoding="utf-8")
        expected_ua = f"DualSense-Bridge/{__version__}"
        assert expected_ua == USER_AGENT
        assert all(h.get("User-Agent") == expected_ua for h in fetcher.seen_headers)

        bad_entry = ModCatalogEntry.model_validate({**base, "pinned_sha256": "0" * 64})
        dl_bad = ModDownloader(
            ModCatalog((bad_entry,)), staging_root=tmp_path / "mods2", fetcher=fetcher
        )
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            asyncio.run(dl_bad.download_mod("pinned_test"))

        resps[entry.release_api_url] = HttpResponseData(200, {}, b"[]")
        with pytest.raises(ValueError, match="Invalid GitHub release payload"):
            asyncio.run(dl.download_mod("pinned_test"))

    def test_downloader_batch_error_sanitization_and_spaced_sha256(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def _run() -> None:
            class _BoomFetcher:
                async def get(
                    self, url: str, *, headers: dict[str, str], max_bytes: int
                ) -> HttpResponseData:
                    del url, headers, max_bytes
                    raise aiohttp.ServerDisconnectedError("reset")

            dl_err = ModDownloader(
                ModCatalog(), staging_root=tmp_path / "mods_err", fetcher=_BoomFetcher()
            )
            batch = await dl_err.download_batch(["osyka_inputnext"])
            assert batch["staged"] == [] and len(batch["errors"]) == 1

            # OSError / PermissionError in download_batch must not leak local Windows staging paths
            async def _disk_boom(mid: str, *, nexus_api_key: str | None = None) -> object:
                del nexus_api_key
                if mid == "osyka_inputnext":
                    raise PermissionError(13, "Denied", r"C:\Users\Secret\downloads\mods\x.tmp")
                if mid == "lemonui":
                    raise OSError(28, "No space left", r"C:\Users\Secret\downloads\mods\y.tmp")
                raise OSError("Download failed with HTTP 404")

            monkeypatch.setattr(dl_err, "download_mod", _disk_boom)
            b_os = await dl_err.download_batch(
                ["osyka_inputnext", "lemonui", "ultimate_asi_loader"]
            )
            by_err = {e["mod_id"]: e["error"] for e in b_os["errors"]}
            for mid in ("osyka_inputnext", "lemonui"):
                assert "Secret" not in by_err[mid] and "C:\\" not in by_err[mid]
            assert by_err["ultimate_asi_loader"] == "Download failed with HTTP 404"

            # Spaced GitHub asset name matches SHA256SUMS and catches mismatch!
            payload = _make_zip_bytes({"x.txt": b"ok"})
            api = "https://api.github.com/repos/osyka-yuri/InputNext/releases/latest"
            resps = {
                api: _gh_release_resp(
                    ("InputNext (v1.0).zip", "https://objects.githubusercontent.com/in.zip"),
                    ("SHA256SUMS", "https://objects.githubusercontent.com/SHA256SUMS"),
                ),
                "https://objects.githubusercontent.com/SHA256SUMS": HttpResponseData(
                    200, {}, ("0" * 64 + "  InputNext (v1.0).zip\n").encode()
                ),
                "https://objects.githubusercontent.com/in.zip": HttpResponseData(200, {}, payload),
            }
            dl_sha = ModDownloader(
                ModCatalog(), staging_root=tmp_path / "mods_sha", fetcher=_FakeHttpFetcher(resps)
            )
            with pytest.raises(ValueError, match="SHA-256 mismatch"):
                await dl_sha.download_mod("osyka_inputnext")

        asyncio.run(_run())


def _make_encrypted_zip_bytes(name: str = "mod.ini", data: bytes = b"secret") -> bytes:
    raw = bytearray(_make_zip_bytes({name: data}))
    cd_off = raw.index(b"PK\x01\x02")
    raw[6] |= 0x01
    raw[cd_off + 8] |= 0x01
    return bytes(raw)


def _make_spoofed_size_zip_bytes(
    entries: dict[str, bytes], spoof_name: str, fake_size: int
) -> bytes:
    raw = bytearray(_make_zip_bytes(entries))
    name_b = spoof_name.encode("utf-8")
    # Patch Local File Header uncompressed size (offset +22 from PK\x03\x04)
    pos = 0
    while True:
        idx = raw.find(b"PK\x03\x04", pos)
        if idx == -1:
            break
        nlen = struct.unpack_from("<H", raw, idx + 26)[0]
        if raw[idx + 30 : idx + 30 + nlen] == name_b:
            struct.pack_into("<I", raw, idx + 22, fake_size)
            break
        pos = idx + 4
    # Patch Central Directory Header uncompressed size (offset +24 from PK\x01\x02)
    pos = 0
    while True:
        idx = raw.find(b"PK\x01\x02", pos)
        if idx == -1:
            break
        nlen = struct.unpack_from("<H", raw, idx + 28)[0]
        if raw[idx + 46 : idx + 46 + nlen] == name_b:
            struct.pack_into("<I", raw, idx + 24, fake_size)
            break
        pos = idx + 4
    return bytes(raw)


def _sample_entry_dict(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "torture_mod",
        "name": "Torture Mod",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["rdr2"],
        "repo": "owner/repo",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 100,
        "trust": "verified",
        "bridge_mode": "companion",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0",
        "page_url": "https://github.com/owner/repo/releases/tag/v1.0.0",
    }
    base.update(overrides)
    return base


@pytest.mark.unit
class TestCatalogTorture:
    def test_is_windows_reserved_name_exhaustive_matrix(self) -> None:
        reserved = [
            "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
            "con.txt", "Nul.zip.bak", "CON .txt", "CON...txt", "PRN  .  ",
            *[f"COM{i}" for i in range(10)],
            *[f"lpt{i}.dll" for i in range(10)],
            "COM\u00b9", "COM\u00b2.ini", "COM\u00b3 .cfg",
            "LPT\u00b9", "LPT\u00b2.dat", "LPT\u00b3 .zip",
        ]
        for name in reserved:
            assert is_windows_reserved_name(name) is True, f"Expected reserved: {name!r}"

        safe = [
            "", "   ", "...", "CON1", "CONSOLE", "NULL", "COM10", "LPT10",
            "A_CON", ".CON", "my_mod.zip", "dinput8.dll",
        ]
        for name in safe:
            assert is_windows_reserved_name(name) is False, f"Expected safe: {name!r}"

    def test_sanitize_mod_id_boundaries_and_rejections(self) -> None:
        assert sanitize_mod_id("a") == "a"
        assert sanitize_mod_id("  Valid_Mod-09  ") == "Valid_Mod-09"
        max_id = "a" * 64
        assert sanitize_mod_id(max_id) == max_id

        for bad in (
            "", "   ", "a" * 65, "../x", "a/b", "a\\b", "a.b", "a b",
            "a\x00b", "m\u00f6d", "CON", "prn", "AUX", "nul", "COM0", "com9", "LPT0", "lpt9",
        ):
            with pytest.raises(ValueError):
                sanitize_mod_id(bad)

    def test_validate_download_url_full_security_matrix(self) -> None:
        for gh_host in sorted(ALLOWED_GITHUB_HOSTS):
            url = f"https://{gh_host}/org/repo/releases/download/v1/mod.zip"
            assert validate_download_url(url) == url
            url_443 = f"https://{gh_host}:443/org/repo"
            assert validate_download_url(url_443) == url_443

        assert validate_download_url("https://GITHUB.COM/Org/Repo") == "https://GITHUB.COM/Org/Repo"
        assert validate_download_url(
            "https://api.nexusmods.com:443/v1/games/rdr2/mods/1/files.json",
            allow_nexus_api=True,
        )
        for cdn in (
            "https://nexus-cdn.com/file.zip",
            "https://cf-files.nexus-cdn.com/660/a.zip",
            "https://sub.cf.nexus-cdn.com:443/660/a.zip",
            "https://xn--nxasmq6b.nexus-cdn.com/file.zip",
        ):
            assert validate_download_url(cdn, allow_nexus_cdn=True) == cdn
            with pytest.raises(ValueError, match="non-allowlisted"):
                validate_download_url(cdn, allow_nexus_cdn=False)

        long_label = "a" * 64 + ".nexus-cdn.com"
        long_host = ".".join(["a" * 50] * 5) + ".nexus-cdn.com"
        bad_urls = [
            "",
            "   ",
            "http://github.com/a",
            "ftp://github.com/a",
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "  https://github.com/a",
            "https://github.com/a ",
            "https://github.com/a\n",
            "https://github.com/a b",
            "https://github.com/a\tb",
            "https://github.com/a\rb",
            "https://github.com/a\x00b",
            "https://github.com/a\x1fb",
            "https://github.com/a\x7fb",
            "https://github.com\\a\\b",
            "https://evil.com%5c.nexus-cdn.com/x",
            "https://evil.com%5C.nexus-cdn.com/x",
            "https://user:pass@github.com/a",
            "https://user@github.com/a",
            "https://@github.com/a",
            "https://127.0.0.1/a",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/a",
            "https://[::1]:443/a",
            "https://github.com:80/a",
            "https://github.com:8443/a",
            "https://github.com:/a",
            "https://github.com:abc/a",
            "https://github.com:443:443/a",
            "https://github.com:\u0664\u0664\u0663/a",  # Arabic-Indic Unicode digits 443
            "https://github.com:\u2074\u2074\u00b3/a",  # Superscript digits 443
            "https:///no-host",
            "https://localhost/a",
            "https://.nexus-cdn.com/x",
            "https://a..nexus-cdn.com/x",
            "https://-bad.nexus-cdn.com/x",
            "https://bad-.nexus-cdn.com/x",
            "https://evil-nexus-cdn.com/x",
            "https://github.com./a",
            "https://gith\u00fcb.com/a",
            f"https://{long_label}/x",
            f"https://{long_host}/x",
        ]
        for bad in bad_urls:
            with pytest.raises(ValueError):
                validate_download_url(bad, allow_nexus_api=True, allow_nexus_cdn=True)

    def test_mod_catalog_entry_and_catalog_queries(self) -> None:
        upper_sha = "  " + "AB" * 32 + "  "
        valid = ModCatalogEntry.model_validate(_sample_entry_dict(pinned_sha256=upper_sha))
        assert valid.pinned_sha256 == "ab" * 32
        none_sha = ModCatalogEntry.model_validate(_sample_entry_dict(pinned_sha256=None))
        assert none_sha.pinned_sha256 is None

        for bad_sha in ("", "a" * 63, "a" * 65, "g" * 64, "not-hex"):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry_dict(pinned_sha256=bad_sha))

        for bad_page in (
            "http://github.com/o/r",
            "javascript:alert(1)",
            "https://127.0.0.1/admin",
            "https://github.com:8443/o/r",
            "https://github.com/o r",
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry_dict(page_url=bad_page))

        with pytest.raises(ValidationError):
            ModCatalogEntry.model_validate(_sample_entry_dict(stars=-1))

        catalog = ModCatalog()
        all_entries = catalog.list_entries()
        gh_only = catalog.list_entries(tier="github_release")
        nx_only = catalog.list_entries(tier="nexusmods")
        assert len(gh_only) + len(nx_only) == len(all_entries)
        assert all(e.tier == "github_release" for e in gh_only)
        assert all(e.tier == "nexusmods" for e in nx_only)

        rdr2_all = catalog.list_entries(game_id="rdr2")
        assert len(rdr2_all) >= 5
        assert all("rdr2" in e.games for e in rdr2_all)
        rdr2_nx = catalog.list_entries(game_id="rdr2", tier="nexusmods")
        assert [e.id for e in rdr2_nx] == ["nexus_rdr2_ps_icons"]
        assert catalog.list_entries(game_id="nonexistent_game_id") == []

        assert catalog.get("  osyka_inputnext  ").id == "osyka_inputnext"
        with pytest.raises(KeyError, match="Unknown mod_id"):
            catalog.get("unknown_valid_id")
        with pytest.raises(ValueError):
            catalog.get("../bad")


@pytest.mark.unit
class TestDownloaderTorture:
    def test_select_github_assets_exhaustive_matrix(self) -> None:
        base_zip = ModCatalogEntry.model_validate(_sample_entry_dict(asset_type="zip"))
        # Metadata-only assets -> ValueError
        with pytest.raises(ValueError, match="No downloadable release assets"):
            _select_github_assets(
                base_zip,
                [
                    {"name": "SHA256SUMS"},
                    {"name": "mod.zip.sha256"},
                    {"name": "mod.sigstore.json"},
                    {"name": "mod.spdx.json"},
                    {"name": "mod.sig"},
                    {"name": "mod.asc"},
                ],
            )
        with pytest.raises(ValueError, match="No downloadable release assets"):
            _select_github_assets(base_zip, [])

        # Deprioritizes -symbols, _symbols, -source, _source, .pdb; prefers x64 > neutral > x86
        p, chk = _select_github_assets(
            base_zip,
            [
                {"name": "mod-x64.pdb"},
                {"name": "mod-x64-symbols.zip"},
                {"name": "mod-x64_symbols.zip"},
                {"name": "mod-source.zip"},
                {"name": "mod_source.zip"},
                {"name": "mod-x86-EN.zip"},
                {"name": "mod-neutral.zip"},
                {"name": "mod-win64-CN.zip"},
                {"name": "mod-amd64-EN.zip"},
            ],
        )
        assert p["name"] == "mod-amd64-EN.zip" and chk is None

        # Non-zip asset types (.exe, .rar, .uf2) & fallback when desired ext absent
        for ext in ("exe", "rar", "uf2"):
            ent = ModCatalogEntry.model_validate(_sample_entry_dict(asset_type=ext))
            prim, _ = _select_github_assets(
                ent, [{"name": "notes.zip"}, {"name": f"firmware.{ext}"}]
            )
            assert prim["name"] == f"firmware.{ext}"

        # Fallback to downloadable when desired extension not present
        ent_uf2 = ModCatalogEntry.model_validate(_sample_entry_dict(asset_type="uf2"))
        prim_fb, _ = _select_github_assets(ent_uf2, [{"name": "fallback.zip"}])
        assert prim_fb["name"] == "fallback.zip"

        # Multifile checksum manifest matching custom pattern 'checksums.txt'
        ent_chk = ModCatalogEntry.model_validate(
            _sample_entry_dict(sha256_asset_pattern="checksums.txt")
        )
        prim_c, mf_c = _select_github_assets(
            ent_chk, [{"name": "mod.zip"}, {"name": "checksums.txt"}]
        )
        assert prim_c["name"] == "mod.zip" and mf_c is not None and mf_c["name"] == "checksums.txt"

        # Prefix sidecar match (e.g. mod.zip.sha256sum)
        ent_side = ModCatalogEntry.model_validate(
            _sample_entry_dict(sha256_asset_pattern="sha256")
        )
        _, side_c = _select_github_assets(
            ent_side, [{"name": "mod.zip"}, {"name": "mod.zip.sha256sum"}]
        )
        assert side_c is not None and side_c["name"] == "mod.zip.sha256sum"

    def test_parse_sha256_manifest_all_formats_and_regressions(self) -> None:
        h = "a1b2c3d4" * 8
        h_upper = h.upper()
        wrong = "0" * 64

        # GNU text, GNU binary (*file), path prefixes (POSIX & Windows), spaced filenames, uppercase
        assert parse_sha256_manifest(f"{h}  mod_v1.zip\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"{h_upper} *mod_v1.zip\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"{h}  ./dist/mod_v1.zip\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"{h}  dist\\mod_v1.zip\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"{h}  My Mod (v2).zip\n", "My Mod (v2).zip") == h

        # OpenSSL & BSD formats (regression: BSD space before '(')
        assert parse_sha256_manifest(f"SHA256(mod_v1.zip)= {h_upper}\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"SHA256 (mod_v1.zip) = {h_upper}\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"SHA256 (./dir/mod_v1.zip) = {h}\n", "mod_v1.zip") == h
        assert parse_sha256_manifest(f"SHA256 (other.zip) = {h}\n", "mod_v1.zip") is None

        # Comments, blank lines, UTF-8 BOM, junk/SHA-512 lines (regression: comment hash ignored!)
        commented = (
            f"\ufeff# Checksums\n"
            f"# {wrong}  mod_v1.zip\n"
            f"\n"
            f"MD5 (mod_v1.zip) = deadbeef\n"
            f"{'f' * 128}  mod_v1.zip\n"
            f"{h}  mod_v1.zip\n"
        )
        assert parse_sha256_manifest(commented, "mod_v1.zip") == h

        # Bare single hash: allow_bare_hash=True vs False, and multi-line bare rejected
        assert parse_sha256_manifest(f"# header\n{h_upper}\n", "any.zip", allow_bare_hash=True) == h
        assert parse_sha256_manifest(f"{h}\n", "any.zip", allow_bare_hash=False) is None
        assert parse_sha256_manifest(f"{h}\n{wrong}\n", "any.zip", allow_bare_hash=True) is None

        # Missing target & empty manifest
        assert parse_sha256_manifest("", "mod.zip") is None
        assert parse_sha256_manifest(f"{h}  other.zip\n", "mod.zip") is None

    def test_sanitize_filename_strip_url_and_atomic_write_cleanup(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for bad in ("", "a\x00b", "dir/", ".", "..", "foo.", "foo ", ".CON.zip", ".NUL"):
            with pytest.raises(ValueError):
                sanitize_filename(bad)
        assert sanitize_filename("C:\\evil\\..\\My Mod (1).zip") == "My_Mod_1_.zip"
        assert len(sanitize_filename("a" * 200)) == 128

        assert (
            strip_url_query_and_fragment("https://objects.githubusercontent.com/a/b.zip?k=1#top")
            == "https://objects.githubusercontent.com/a/b.zip"
        )

        # Atomic write failure cleans up temporary sibling file cleanly
        dest = tmp_path / "artifact.bin"

        def _fail_replace(_src: object, _dst: object) -> None:
            raise OSError("simulated replace failure")

        monkeypatch.setattr(os, "replace", _fail_replace)
        with pytest.raises(OSError, match="simulated replace failure"):
            atomic_write_bytes(dest, b"payload")
        assert list(tmp_path.glob("*.tmp")) == []
        assert not dest.exists()

    def test_redirects_http_errors_pinned_conflict_nexus_edge_cases_and_list_staged(
        self, tmp_path: pathlib.Path
    ) -> None:
        async def _run() -> None:
            payload = _make_zip_bytes({"a.ini": b"data"})
            good_sha = hashlib.sha256(payload).hexdigest()
            wrong_sha = "f" * 64

            # 1. Exact MAX_REDIRECT_HOPS (5) succeeds + apikey stripped on redirect!
            api_url = "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0"
            hops = [f"https://github.com/hop/{i}" for i in range(MAX_REDIRECT_HOPS + 1)]
            resps: dict[str, HttpResponseData] = {
                api_url: _gh_release_resp(("a.zip", hops[0])),
            }
            for i in range(MAX_REDIRECT_HOPS):
                resps[hops[i]] = HttpResponseData(302, {"location": hops[i + 1]}, b"")
            resps[hops[MAX_REDIRECT_HOPS]] = HttpResponseData(200, {}, payload)

            ent = ModCatalogEntry.model_validate(_sample_entry_dict())
            fetcher = _FakeHttpFetcher(resps)
            dl = ModDownloader(ModCatalog((ent,)), staging_root=tmp_path / "mods", fetcher=fetcher)
            assert dl.staging_root == (tmp_path / "mods").resolve()
            rec = await dl.download_mod("torture_mod")
            assert rec.sha256 == good_sha
            assert rec.source_url == hops[MAX_REDIRECT_HOPS]

            # 2. 6th redirect hop blocked!
            resps[hops[MAX_REDIRECT_HOPS]] = HttpResponseData(
                302, {"location": "https://github.com/hop/6"}, b""
            )
            with pytest.raises(ValueError, match="Exceeded maximum safe redirect hops"):
                await dl.download_mod("torture_mod")

            # 3. Redirect missing Location header blocked!
            resps[hops[0]] = HttpResponseData(302, {}, b"")
            with pytest.raises(ValueError, match="missing Location header"):
                await dl.download_mod("torture_mod")

            # 4. HTTP error codes 401, 403, 404, 429, 500 raise OSError
            for code in (401, 403, 404, 429, 500):
                resps[hops[0]] = HttpResponseData(code, {}, b"err")
                with pytest.raises(OSError, match=f"Download failed with HTTP {code}"):
                    await dl.download_mod("torture_mod")

            # 5. Relative redirect allowed & apikey stripped on redirect hop
            nx_ent = ModCatalog().get("nexus_rdr2_ps_icons")
            nx_resps: dict[str, HttpResponseData] = {
                nx_ent.release_api_url: HttpResponseData(
                    307, {"location": "/v1/games/reddeadredemption2/mods/660/files_v2.json"}, b""
                ),
                "https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files_v2.json": (
                    HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {"files": [{"file_id": 77, "category_name": "OPTIONAL"}]}
                        ).encode(),
                    )
                ),
                (
                    "https://api.nexusmods.com/v1/games/reddeadredemption2/"
                    "mods/660/files/77/download_link.json"
                ): HttpResponseData(
                    200,
                    {},
                    json.dumps([{"URI": "https://cf-files.nexus-cdn.com/77/mod.zip"}]).encode(),
                ),
                "https://cf-files.nexus-cdn.com/77/mod.zip": HttpResponseData(200, {}, payload),
            }
            nx_fetcher = _FakeHttpFetcher(nx_resps)
            dl_nx = ModDownloader(
                ModCatalog(), staging_root=tmp_path / "mods_nx", fetcher=nx_fetcher
            )
            rec_nx = await dl_nx.download_mod("nexus_rdr2_ps_icons", nexus_api_key="SECRET_KEY")
            assert rec_nx.filename == "nexus_rdr2_ps_icons.zip"
            assert "apikey" in nx_fetcher.seen_headers[0]
            assert "apikey" not in nx_fetcher.seen_headers[1]

            # 6. NexusMods malformed payloads: non-dict, files=null, empty, bad file_id, bad link
            for bad_body, match in (
                (b"[]", "Invalid NexusMods files payload"),
                (b'{"files": null}', "Invalid NexusMods files payload"),
                (b'{"files": []}', "No files returned"),
                (b'{"files": [{"file_id": null}]}', "Invalid NexusMods file_id"),
                (b'{"files": [{"file_id": true}]}', "Invalid NexusMods file_id"),
                (b'{"files": [{"file_id": -5}]}', "Invalid NexusMods file_id"),
                (b'{"files": [{"file_id": "abc"}]}', "Invalid NexusMods file_id"),
            ):
                bad_dl = ModDownloader(
                    ModCatalog(),
                    staging_root=tmp_path / "mods_nx_bad",
                    fetcher=_FakeHttpFetcher(
                        {nx_ent.release_api_url: HttpResponseData(200, {}, bad_body)}
                    ),
                )
                with pytest.raises(ValueError, match=match):
                    await bad_dl.download_mod("nexus_rdr2_ps_icons", nexus_api_key="SECRET_KEY")

            for bad_links in (b"{}", b"[]", b"[{}]", b'["not-dict"]'):
                link_url = (
                    "https://api.nexusmods.com/v1/games/reddeadredemption2/"
                    "mods/660/files/77/download_link.json"
                )
                bad_link_dl = ModDownloader(
                    ModCatalog(),
                    staging_root=tmp_path / "mods_nx_bad2",
                    fetcher=_FakeHttpFetcher(
                        {
                            nx_ent.release_api_url: HttpResponseData(
                                200, {}, json.dumps({"files": [{"file_id": 77}]}).encode()
                            ),
                            link_url: HttpResponseData(200, {}, bad_links),
                        }
                    ),
                )
                with pytest.raises(ValueError, match="did not return a Premium download URI"):
                    await bad_link_dl.download_mod(
                        "nexus_rdr2_ps_icons", nexus_api_key="SECRET_KEY"
                    )

            # 7. GitHub non-list assets, missing target in checksum, pinned vs upstream conflict
            ent_chk = ModCatalogEntry.model_validate(
                _sample_entry_dict(sha256_asset_pattern="SHA256SUMS", pinned_sha256=good_sha)
            )
            bad_assets_dl = ModDownloader(
                ModCatalog((ent_chk,)),
                staging_root=tmp_path / "mods_gh_bad",
                fetcher=_FakeHttpFetcher(
                    {api_url: HttpResponseData(200, {}, b'{"assets": "not-a-list"}')}
                ),
            )
            with pytest.raises(ValueError, match="Invalid GitHub release payload"):
                await bad_assets_dl.download_mod("torture_mod")

            # Bare hash in multifile SHA256SUMS rejected (allow_bare_hash=False)
            bare_mf_dl = ModDownloader(
                ModCatalog((ent_chk,)),
                staging_root=tmp_path / "mods_gh_bad2",
                fetcher=_FakeHttpFetcher(
                    {
                        api_url: _gh_release_resp(
                            ("a.zip", "https://objects.githubusercontent.com/a.zip"),
                            ("SHA256SUMS", "https://objects.githubusercontent.com/SHA256SUMS"),
                        ),
                        "https://objects.githubusercontent.com/SHA256SUMS": HttpResponseData(
                            200, {}, f"{good_sha}\n".encode()
                        ),
                    }
                ),
            )
            with pytest.raises(ValueError, match="did not contain a SHA-256 entry"):
                await bare_mf_dl.download_mod("torture_mod")

            # Upstream manifest disagrees with pinned_sha256
            disagree_dl = ModDownloader(
                ModCatalog((ent_chk,)),
                staging_root=tmp_path / "mods_gh_bad3",
                fetcher=_FakeHttpFetcher(
                    {
                        api_url: _gh_release_resp(
                            ("a.zip", "https://objects.githubusercontent.com/a.zip"),
                            ("SHA256SUMS", "https://objects.githubusercontent.com/SHA256SUMS"),
                        ),
                        "https://objects.githubusercontent.com/SHA256SUMS": HttpResponseData(
                            200, {}, f"{wrong_sha}  a.zip\n".encode()
                        ),
                    }
                ),
            )
            with pytest.raises(ValueError, match="disagrees with pinned digest"):
                await disagree_dl.download_mod("torture_mod")

            # 8. list_staged: missing root, valid manifest, corrupt JSON, non-dict JSON
            empty_dl = ModDownloader(ModCatalog(), staging_root=tmp_path / "does_not_exist")
            assert empty_dl.list_staged() == []

            (tmp_path / "mods" / "corrupt_mod").mkdir(parents=True)
            (tmp_path / "mods" / "corrupt_mod" / "stage_manifest.json").write_text(
                "{broken", encoding="utf-8"
            )
            (tmp_path / "mods" / "nondict_mod").mkdir(parents=True)
            (tmp_path / "mods" / "nondict_mod" / "stage_manifest.json").write_text(
                "[]", encoding="utf-8"
            )
            listed = dl.list_staged()
            assert [r["mod_id"] for r in listed] == ["torture_mod"]

        asyncio.run(_run())

    def test_aiohttp_safe_fetcher_live_streaming_redirects_and_size_caps(self) -> None:
        async def _run() -> None:
            async def _ok(_req: web.Request) -> web.Response:
                return web.Response(body=b"hello_world")

            async def _redir(_req: web.Request) -> web.StreamResponse:
                raise web.HTTPFound("/ok")

            async def _big_cl(_req: web.Request) -> web.Response:
                return web.Response(body=b"X" * 2048)

            async def _big_chunked(req: web.Request) -> web.StreamResponse:
                resp = web.StreamResponse(status=200)
                resp.enable_chunked_encoding()
                await resp.prepare(req)
                for _ in range(4):
                    await resp.write(b"Y" * 512)
                await resp.write_eof()
                return resp

            app = web.Application()
            app.router.add_get("/ok", _ok)
            app.router.add_get("/redir", _redir)
            app.router.add_get("/big_cl", _big_cl)
            app.router.add_get("/big_chunked", _big_chunked)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            try:
                port = int(runner.addresses[0][1])
                base = f"http://127.0.0.1:{port}"
                fetcher = AiohttpSafeFetcher(timeout_seconds=10.0)

                r_ok = await fetcher.get(
                    f"{base}/ok", headers={"User-Agent": USER_AGENT}, max_bytes=1024
                )
                assert r_ok.status == 200 and r_ok.body == b"hello_world"

                r_red = await fetcher.get(
                    f"{base}/redir", headers={"User-Agent": USER_AGENT}, max_bytes=1024
                )
                assert r_red.status == 302 and r_red.headers.get("location") == "/ok"

                with pytest.raises(ValueError, match="exceeded safety limit"):
                    await fetcher.get(
                        f"{base}/big_cl", headers={"User-Agent": USER_AGENT}, max_bytes=512
                    )

                with pytest.raises(ValueError, match="exceeded safety limit"):
                    await fetcher.get(
                        f"{base}/big_chunked", headers={"User-Agent": USER_AGENT}, max_bytes=512
                    )
            finally:
                await runner.cleanup()

        asyncio.run(_run())

    def test_concurrent_stage_locks_atomic_write_stress_and_junction_escape(
        self, tmp_path: pathlib.Path
    ) -> None:
        # Per-mod lock identity
        assert get_mod_stage_lock("stress_mod") is get_mod_stage_lock("  stress_mod  ")
        assert get_mod_stage_lock("stress_mod") is not get_mod_stage_lock("other_mod")

        # Multi-threaded atomic_write_json stress test coordinated by get_mod_stage_lock
        target = tmp_path / "manifest.json"
        errors: list[Exception] = []

        def _writer(tid: int) -> None:
            try:
                for i in range(15):
                    with get_mod_stage_lock("stress_mod"):
                        atomic_write_json(target, {"thread": tid, "seq": i})
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_writer, args=(t,)) for t in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        assert errors == []
        parsed = json.loads(target.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict) and "thread" in parsed
        assert list(tmp_path.glob("*.tmp")) == []

        # Concurrent async download_mod serialization on same mod_id
        payload = _make_zip_bytes({"m.ini": b"ok"})
        api_url = "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0"
        ent = ModCatalogEntry.model_validate(_sample_entry_dict())
        fetcher = _FakeHttpFetcher(
            {
                api_url: _gh_release_resp(("m.zip", "https://objects.githubusercontent.com/m.zip")),
                "https://objects.githubusercontent.com/m.zip": HttpResponseData(200, {}, payload),
            }
        )
        dl = ModDownloader(ModCatalog((ent,)), staging_root=tmp_path / "conc_mods", fetcher=fetcher)

        async def _conc() -> list[object]:
            return list(await asyncio.gather(*(dl.download_mod("torture_mod") for _ in range(8))))

        results = asyncio.run(_conc())
        assert len(results) == 8
        assert list((tmp_path / "conc_mods" / "torture_mod").glob("*.tmp")) == []

        # Windows junction in staging_root/<mod_id> pointing outside must be blocked
        if sys.platform == "win32":
            import _winapi

            outside = tmp_path / "outside_stage"
            stage_root = tmp_path / "junc_stage"
            outside.mkdir()
            stage_root.mkdir()
            _winapi.CreateJunction(str(outside), str(stage_root / "torture_mod"))
            dl_j = ModDownloader(ModCatalog((ent,)), staging_root=stage_root, fetcher=fetcher)
            with pytest.raises(ValueError, match="Path traversal detected in staging directory"):
                asyncio.run(dl_j.download_mod("torture_mod"))


@pytest.mark.unit
class TestInstallerTorture:
    def test_validate_safe_game_dir_edge_cases_and_unset_env_fallbacks(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Null byte, non-existent path, regular file, UNC path
        with pytest.raises(ValueError, match="Invalid target game directory"):
            validate_safe_game_dir(pathlib.Path("C:\\Games\\bad\x00dir"))
        with pytest.raises(ValueError, match="does not exist"):
            validate_safe_game_dir(tmp_path / "missing_game_dir")
        reg_file = tmp_path / "not_a_dir.txt"
        reg_file.write_text("hi", encoding="utf-8")
        with pytest.raises(ValueError, match="does not exist"):
            validate_safe_game_dir(reg_file)
        for unc in (r"\\server\share\Game", "//server/share/Game"):
            with pytest.raises(ValueError, match="UNC or Windows device path"):
                validate_safe_game_dir(pathlib.Path(unc))

        # Resolved path turning into UNC/device is blocked
        game_dir = tmp_path / "RealGame"
        game_dir.mkdir()
        orig_resolve = pathlib.Path.resolve

        def _fake_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
            if self == game_dir:
                return pathlib.Path(r"\\evil-server\share\Game")
            return orig_resolve(self, strict=strict)

        monkeypatch.setattr(pathlib.Path, "resolve", _fake_resolve)
        with pytest.raises(ValueError, match="UNC or Windows device path"):
            validate_safe_game_dir(game_dir)
        monkeypatch.setattr(pathlib.Path, "resolve", orig_resolve)

        # Even when all Windows env vars are cleared, hardcoded protected roots remain blocked
        for key in (
            "SystemRoot", "WINDIR", "ProgramData", "ProgramFiles",
            "ProgramFiles(x86)", "APPDATA", "USERPROFILE",
        ):
            monkeypatch.delenv(key, raising=False)
        for protected in (r"C:\Windows", r"C:\ProgramData", r"C:\Program Files\RuDesktop"):
            with pytest.raises(ValueError, match="protected"):
                validate_safe_game_dir(pathlib.Path(protected))
        assert validate_safe_game_dir(game_dir) == game_dir.resolve()

    def test_is_junction_fallback_and_resolve_within_root_and_prune(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Exercise fallback os.lstat branch in _is_junction_path
        class _NoJunctionMethod:
            def __init__(self, path: pathlib.Path) -> None:
                self._p = path

            def __fspath__(self) -> str:
                return str(self._p)

        real_dir = tmp_path / "plain_dir"
        real_dir.mkdir()
        assert _is_junction_path(_NoJunctionMethod(real_dir)) is False  # type: ignore[arg-type]
        assert (
            _is_junction_path(_NoJunctionMethod(tmp_path / "missing")) is False  # type: ignore[arg-type]
        )

        monkeypatch.setattr(
            os, "lstat", lambda _p: SimpleNamespace(st_reparse_tag=_IO_REPARSE_TAG_MOUNT_POINT)
        )
        assert _is_junction_path(_NoJunctionMethod(real_dir)) is True  # type: ignore[arg-type]

        # _resolve_within_root blocks escape
        with pytest.raises(ValueError, match="escaped root directory"):
            _resolve_within_root(real_dir.resolve(), pathlib.Path("../outside.txt"), "Test")

        # _prune_empty_parents stops cleanly at non-empty parent
        keep_dir = real_dir / "keep"
        deep_dir = keep_dir / "empty_sub"
        deep_dir.mkdir(parents=True)
        (keep_dir / "stay.txt").write_text("keep", encoding="utf-8")
        _prune_empty_parents(deep_dir / "removed.txt", real_dir)
        assert not deep_dir.exists()
        assert keep_dir.exists()

    def test_inspect_zip_members_exhaustive_security_matrix(
        self, tmp_path: pathlib.Path
    ) -> None:
        inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")

        # 1. Corrupt / truncated ZIP
        with pytest.raises(zipfile.BadZipFile):
            inst.stage_local_zip("corrupt", "bad.zip", b"PK\x03\x04truncated")

        # 2. Password-encrypted ZIP blocked at inspect AND stage (regression!)
        enc_zip = _make_encrypted_zip_bytes("mod.ini", b"secret")
        with pytest.raises(ValueError, match="Encrypted ZIP entry blocked"):
            inst.stage_local_zip("enc_mod", "enc.zip", enc_zip)

        # 3. Empty ZIP and directories-only ZIP
        empty_buf = io.BytesIO()
        with zipfile.ZipFile(empty_buf, "w"):
            pass
        with pytest.raises(ValueError, match="no extractable files"):
            inst.stage_local_zip("empty_mod", "empty.zip", empty_buf.getvalue())

        dirs_only = io.BytesIO()
        with zipfile.ZipFile(dirs_only, "w") as zf:
            zf.writestr("scripts/", b"")
            zf.writestr("config/", b"")
        with pytest.raises(ValueError, match="no extractable files"):
            inst.stage_local_zip("dirs_mod", "dirs.zip", dirs_only.getvalue())

        # 4. Exact 512 entries allowed vs 513 blocked
        buf_512 = io.BytesIO()
        with zipfile.ZipFile(buf_512, "w") as zf:
            for i in range(MAX_ZIP_FILES - 1):
                zf.writestr(f"d{i}/", b"")
            zf.writestr("leaf.ini", b"ok")
        with zipfile.ZipFile(io.BytesIO(buf_512.getvalue()), "r") as zf:
            assert len(inspect_zip_members(zf, tmp_path)) == 1

        # 5. Control chars, null bytes, leading slash, drive letters, ADS, Zip-Slip, trailing dot
        with pytest.raises(ValueError, match="Control character blocked"):
            _validate_zip_member_relpath("mod\x00.ini", tmp_path)

        bad_members = [
            "mod\n.ini",
            "mod\t.ini",
            "/etc/passwd",
            "\\Windows\\win.ini",
            "C:evil.ini",
            "C:/Windows/evil.ini",
            "mod.ini:Zone.Identifier",
            "sub/a:b.txt",
            "a/../../escape.ini",
            "dir /file.ini",
            "dir./file.ini",
            "file.ini.",
            "file.ini ",
        ]
        for member in bad_members:
            with pytest.raises(ValueError):
                inst.stage_local_zip("bad_mem", "bad.zip", _make_zip_bytes({member: b"x"}))

        # 6. ALL 30 dangerous extensions blocked (both lower and upper case)
        assert len(_BLOCKED_ZIP_EXTENSIONS) == 30
        for ext in sorted(_BLOCKED_ZIP_EXTENSIONS):
            for variant in (ext, ext.upper()):
                with pytest.raises(ValueError, match="Dangerous executable"):
                    inst.stage_local_zip(
                        "bad_ext", "bad.zip", _make_zip_bytes({f"payload{variant}": b"X"})
                    )

        # 7. stage_local_zip rejects empty bytes, oversize bytes, and non-.zip filename
        with pytest.raises(ValueError, match="empty or exceeds size cap"):
            inst.stage_local_zip("empty_b", "a.zip", b"")
        with pytest.raises(ValueError, match="Only .zip archives"):
            inst.stage_local_zip("bad_fn", "archive.rar", _make_zip_bytes({"a.ini": b"1"}))

    def test_spoofed_zip_bomb_mid_extract_rollback_uninstall_and_list_installed(
        self,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        staging = tmp_path / "mods"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "MyGame"
        game_dir.mkdir()
        orig_ini = game_dir / "settings.ini"
        orig_ini.write_bytes(b"ORIGINAL_BYTES")

        # 1a. Spoofed file_size zip-bomb passes stage check, rejected & rolled back at install
        inst_cap = ModInstaller(
            staging_root=staging, backup_root=backups, max_uncompressed_bytes=100
        )
        spoofed = _make_spoofed_size_zip_bytes(
            {"settings.ini": b"OVERWRITTEN", "sub/bomb.dat": b"B" * 400},
            spoof_name="sub/bomb.dat",
            fake_size=4,
        )
        inst_cap.stage_local_zip("spoof_bomb", "bomb.zip", spoofed)
        with pytest.raises((ValueError, zipfile.BadZipFile)):
            inst_cap.install_staged_zip("spoof_bomb", game_dir)
        assert orig_ini.read_bytes() == b"ORIGINAL_BYTES"
        assert not (game_dir / "sub" / "bomb.dat").exists()
        assert not (game_dir / "sub").exists()
        assert not (backups / "spoof_bomb").exists()

        # 1b. Actual streaming decompression cap breach inside install_staged_zip rolls back cleanly
        real_big = _make_zip_bytes({"settings.ini": b"OVERWRITTEN", "sub/big.dat": b"B" * 400})
        (staging / "stream_bomb").mkdir(parents=True)
        (staging / "stream_bomb" / "big.zip").write_bytes(real_big)
        import dualsense_bridge.mods.installer as inst_mod

        orig_inspect = inst_mod.inspect_zip_members
        monkeypatch.setattr(
            inst_mod,
            "inspect_zip_members",
            lambda zf, root, *, max_uncompressed_bytes=0: orig_inspect(
                zf, root, max_uncompressed_bytes=10_000
            ),
        )
        with pytest.raises(ValueError, match="actual decompressed size cap"):
            inst_cap.install_staged_zip("stream_bomb", game_dir)
        assert orig_ini.read_bytes() == b"ORIGINAL_BYTES"
        assert not (game_dir / "sub" / "big.dat").exists()
        assert not (game_dir / "sub").exists()
        assert not (backups / "stream_bomb").exists()
        monkeypatch.setattr(inst_mod, "inspect_zip_members", orig_inspect)

        # 2. Mid-extraction OSError triggers full atomic rollback
        inst = ModInstaller(staging_root=staging, backup_root=backups)
        two_files = _make_zip_bytes(
            {"settings.ini": b"NEW_DATA", "nested/created.asi": b"ASI", "nested/fail.asi": b"FAIL"}
        )
        inst.stage_local_zip("mid_err", "mid.zip", two_files)

        orig_write = inst_mod._write_member_bounded
        call_count = 0

        def _boom_on_third(
            zf: zipfile.ZipFile, info: zipfile.ZipInfo, dest: pathlib.Path, rem: int
        ) -> int:
            nonlocal call_count
            call_count += 1
            if call_count == 3:
                raise OSError("disk full mid-extract")
            return orig_write(zf, info, dest, rem)

        monkeypatch.setattr(inst_mod, "_write_member_bounded", _boom_on_third)
        with pytest.raises(OSError, match="disk full mid-extract"):
            inst.install_staged_zip("mid_err", game_dir)
        assert orig_ini.read_bytes() == b"ORIGINAL_BYTES"
        assert not (game_dir / "nested").exists()

        # 3. Rollback failure itself is logged cleanly and original error still propagates
        call_count = 0
        monkeypatch.setattr(
            inst_mod,
            "_rollback_changes",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError("rollback io fail")),
        )
        with (
            caplog.at_level(logging.ERROR),
            pytest.raises(OSError, match="disk full mid-extract"),
        ):
            inst.install_staged_zip("mid_err", game_dir)
        assert "Rollback failed" in caplog.text
        monkeypatch.undo()

        # 4. _find_staged_zip edge cases: corrupt manifest, non-.zip, glob fallback, missing
        bad_mf_dir = staging / "bad_mf"
        bad_mf_dir.mkdir(parents=True)
        (bad_mf_dir / "stage_manifest.json").write_text("[]", encoding="utf-8")
        with pytest.raises(ValueError, match="Corrupt stage manifest"):
            inst.install_staged_zip("bad_mf", game_dir)

        exe_dir = staging / "exe_mod"
        exe_dir.mkdir(parents=True)
        exe_file = exe_dir / "setup.exe"
        exe_file.write_bytes(b"MZ")
        atomic_write_json(exe_dir / "stage_manifest.json", {"staged_path": str(exe_file)})
        with pytest.raises(ValueError, match="not a .zip archive"):
            inst.install_staged_zip("exe_mod", game_dir)

        glob_dir = staging / "glob_mod"
        glob_dir.mkdir(parents=True)
        # Stale stage_manifest pointing outside mod_dir falls back safely to local *.zip glob
        atomic_write_json(
            glob_dir / "stage_manifest.json", {"staged_path": str(tmp_path / "missing.zip")}
        )
        (glob_dir / "fallback.zip").write_bytes(_make_zip_bytes({"g.ini": b"1"}))
        rec_glob = inst.install_staged_zip("glob_mod", game_dir)
        assert rec_glob.created_files == ("g.ini",)

        # Reinstall blocked while already installed
        with pytest.raises(ValueError, match="already installed"):
            inst.install_staged_zip("glob_mod", game_dir)

        with pytest.raises(FileNotFoundError, match="No staged .zip found"):
            inst.install_staged_zip("totally_missing", game_dir)

        # 5. list_installed (valid + corrupt + non-dict) & missing backup root
        empty_inst = ModInstaller(staging_root=staging, backup_root=tmp_path / "no_bkp")
        assert empty_inst.list_installed() == []
        (backups / "corrupt_inst").mkdir(parents=True)
        (backups / "corrupt_inst" / "install_manifest.json").write_text("{bad", encoding="utf-8")
        (backups / "nondict_inst").mkdir(parents=True)
        (backups / "nondict_inst" / "install_manifest.json").write_text("[]", encoding="utf-8")
        installed_list = inst.list_installed()
        assert [item["mod_id"] for item in installed_list] == ["glob_mod"]

        # 6. uninstall_mod edge cases: missing file & missing backup file skipped cleanly
        (game_dir / "g.ini").unlink()  # User already deleted created file
        res_un = inst.uninstall_mod("glob_mod")
        assert res_un == {"mod_id": "glob_mod", "removed_files": 0, "restored_files": 0}

        # Install again with backup, delete backup file, uninstall skips cleanly
        inst.stage_local_zip("bkp_miss", "b.zip", _make_zip_bytes({"settings.ini": b"MOD2"}))
        inst.install_staged_zip("bkp_miss", game_dir)
        (backups / "bkp_miss" / "files" / "settings.ini").unlink()
        res_bm = inst.uninstall_mod("bkp_miss")
        assert res_bm["restored_files"] == 0

        # Missing / corrupt / non-dict / invalid-list install manifests
        with pytest.raises(FileNotFoundError, match="No install manifest"):
            inst.uninstall_mod("never_installed")
        with pytest.raises(ValueError, match="Corrupt install manifest"):
            inst.uninstall_mod("nondict_inst")
        bad_lists_dir = backups / "bad_lists"
        bad_lists_dir.mkdir(parents=True)
        atomic_write_json(
            bad_lists_dir / "install_manifest.json",
            {"target_dir": str(game_dir), "created_files": "not-a-list", "backed_up_files": []},
        )
        with pytest.raises(ValueError, match="Corrupt install manifest file lists"):
            inst.uninstall_mod("bad_lists")

        # Verify upload size cap constant is enforced
        monkeypatch.setattr(inst_mod, "MAX_ZIP_UPLOAD_BYTES", 10)
        assert MAX_ZIP_UPLOAD_BYTES == 100 * 1024 * 1024
        with pytest.raises(ValueError, match="empty or exceeds size cap"):
            inst.stage_local_zip("too_big", "big.zip", b"Z" * 11)

    def test_hardening_protected_roots_zip_collisions_weak_locks_and_path_scrub(
        self, tmp_path: pathlib.Path
    ) -> None:
        import gc

        from dualsense_bridge.mods import downloader as dl_mod

        staging, backups = tmp_path / "mods_h", tmp_path / "bkp_h"
        inst = ModInstaller(staging_root=staging, backup_root=backups)

        # 1. Expanded protected user roots blocked while tmp_path (%TEMP%) remains allowed
        user_blocked: list[pathlib.Path] = []
        if os.environ.get("APPDATA"):
            user_blocked.append(pathlib.Path(os.environ["APPDATA"]))
            user_blocked.append(pathlib.Path(os.environ["APPDATA"]) / "Python")
        if os.environ.get("LOCALAPPDATA"):
            la = pathlib.Path(os.environ["LOCALAPPDATA"])
            user_blocked.extend([la, la / "Programs", la / "Microsoft", la / "Packages"])
        if os.environ.get("USERPROFILE"):
            up = pathlib.Path(os.environ["USERPROFILE"])
            user_blocked.extend(
                [up, up / ".ssh", up / "Desktop", up / "Documents", up / "Downloads"]
            )
        for p in user_blocked:
            with pytest.raises(ValueError, match="protected"):
                validate_safe_game_dir(p)
        ok_dir = tmp_path / "AllowedGame"
        ok_dir.mkdir()
        assert validate_safe_game_dir(ok_dir) == ok_dir.resolve()

        # 2. Windows-illegal chars (<>|?*" and \x7f) & file/dir collisions rejected at staging
        illegal_names = (
            "a<b.ini",
            "a>b.ini",
            "a|b.ini",
            "a?b.ini",
            "a*b.ini",
            'a"b.ini',
            "a\x7f.ini",
        )
        for illegal in illegal_names:
            with pytest.raises(ValueError):
                inst.stage_local_zip("ill_char", "ill.zip", _make_zip_bytes({illegal: b"x"}))

        for collide in (
            {"foo": b"file", "foo/bar.txt": b"nested"},
            {"foo/bar.txt": b"nested", "foo": b"file"},
            {"FOO": b"file", "foo/bar.txt": b"nested"},
        ):
            with pytest.raises(ValueError, match="collision"):
                inst.stage_local_zip("col_mod", "col.zip", _make_zip_bytes(collide))

        # 3. uninstall_mod re-validates target_dir against tampered manifest
        tampered_dir = backups / "tampered_mod"
        tampered_dir.mkdir(parents=True)
        atomic_write_json(
            tampered_dir / "install_manifest.json",
            {"target_dir": r"C:\Windows", "created_files": ["evil.ini"], "backed_up_files": []},
        )
        with pytest.raises(ValueError, match="protected"):
            inst.uninstall_mod("tampered_mod")

        # 4. _STAGE_LOCKS WeakValueDictionary reclaims unreferenced per-mod locks
        for i in range(100):
            get_mod_stage_lock(f"ephemeral_mod_{i}")
        gc.collect()
        assert len(dl_mod._STAGE_LOCKS) == 0

        # 5. _sanitize_batch_error scrubs Windows paths across ClientError & ValueError
        for exc in (
            aiohttp.ClientPayloadError(r"read error at C:\Users\Secret\a.zip"),
            ValueError(r"C:\aD:\Users\Secret\secret.txt"),
            ValueError(r"path_C:\Users\Secret\a.txt"),
            ValueError(r"Open C:Users\Secret\a.txt failed"),
        ):
            sanitized = dl_mod._sanitize_batch_error(exc)
            assert "Secret" not in sanitized and "<path>" in sanitized

        # 6. Deeply nested GitHub/Nexus JSON triggers ValueError, never uncaught RecursionError
        deep_json = (b"[" * 3000) + (b"]" * 3000)
        cat = ModCatalog()
        gh_ent = cat.get("osyka_inputnext")
        dl_deep = ModDownloader(
            cat,
            staging_root=tmp_path / "mods_deep",
            fetcher=_FakeHttpFetcher(
                {gh_ent.release_api_url: HttpResponseData(200, {}, deep_json)}
            ),
        )
        with pytest.raises(ValueError, match="Invalid GitHub release"):
            asyncio.run(dl_deep.download_mod("osyka_inputnext"))

    def test_mod_catalog_entry_id_and_release_api_url_validators(self) -> None:
        for bad_id in ("", "   ", "../evil", "a/b", "CON", "nul", "COM1"):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry_dict(id=bad_id))

        # Non-allowlisted release_api_url blocked at catalog validation time
        for bad_api in (
            "http://api.github.com/repos/o/r/releases/latest",
            "https://evil.example/releases/latest",
            "https://api.nexusmods.com/v1/games/rdr2/mods/1/files.json",  # Blocked on github tier!
        ):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_entry_dict(release_api_url=bad_api))

        # Nexus API URL is allowed on tier="nexusmods"
        nx_ok = ModCatalogEntry.model_validate(
            _sample_entry_dict(
                tier="nexusmods",
                trust="nexus_compliant",
                release_api_url="https://api.nexusmods.com/v1/games/rdr2/mods/660/files.json",
                page_url="https://www.nexusmods.com/reddeadredemption2/mods/660",
            )
        )
        assert nx_ok.tier == "nexusmods"

    def test_github_native_asset_digest_verification_and_pinned_crosscheck(
        self, tmp_path: pathlib.Path
    ) -> None:
        from dualsense_bridge.mods.downloader import parse_github_asset_digest

        payload = _make_zip_bytes({"mod.ini": b"verified_via_gh_digest"})
        good_sha = hashlib.sha256(payload).hexdigest()
        wrong_sha = "f" * 64

        assert parse_github_asset_digest(f"sha256:{good_sha}") == good_sha
        assert parse_github_asset_digest(f"  sha256:{good_sha}  ") == good_sha
        for bad_digest in (None, 123, "", "md5:abc", f"sha256:{good_sha.upper()}", "sha256:short"):
            assert parse_github_asset_digest(bad_digest) is None

        api_url = "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0"
        dl_url = "https://objects.githubusercontent.com/gh-digest/mod.zip"

        async def _run() -> None:
            # 1. checksum_asset is None -> uses GitHub's native assets[].digest -> sha256_verified!
            entry = ModCatalogEntry.model_validate(_sample_entry_dict())
            meta = json.dumps(
                {
                    "assets": [
                        {
                            "name": "mod.zip",
                            "browser_download_url": dl_url,
                            "digest": f"sha256:{good_sha}",
                        }
                    ]
                }
            ).encode()
            fetcher = _FakeHttpFetcher(
                {
                    api_url: HttpResponseData(200, {}, meta),
                    dl_url: HttpResponseData(200, {}, payload),
                }
            )
            dl = ModDownloader(ModCatalog((entry,)), staging_root=tmp_path / "m1", fetcher=fetcher)
            rec = await dl.download_mod("torture_mod")
            assert rec.sha256_verified is True
            assert rec.expected_sha256 == good_sha

            # 2. Tampered CDN payload rejected against GitHub's assets[].digest
            bad_fetcher = _FakeHttpFetcher(
                {
                    api_url: HttpResponseData(200, {}, meta),
                    dl_url: HttpResponseData(200, {}, b"CORRUPTED_CDN_BYTES"),
                }
            )
            dl_bad = ModDownloader(
                ModCatalog((entry,)), staging_root=tmp_path / "m2", fetcher=bad_fetcher
            )
            with pytest.raises(ValueError, match="SHA-256 mismatch"):
                await dl_bad.download_mod("torture_mod")

            # 3. Cross-check with pinned_sha256: agreeing succeeds, disagreeing fails loudly
            pinned_ok = ModCatalogEntry.model_validate(_sample_entry_dict(pinned_sha256=good_sha))
            dl_pin_ok = ModDownloader(
                ModCatalog((pinned_ok,)), staging_root=tmp_path / "m3", fetcher=fetcher
            )
            assert (await dl_pin_ok.download_mod("torture_mod")).sha256_verified is True

            pinned_diff = ModCatalogEntry.model_validate(
                _sample_entry_dict(pinned_sha256=wrong_sha)
            )
            dl_pin_diff = ModDownloader(
                ModCatalog((pinned_diff,)), staging_root=tmp_path / "m4", fetcher=fetcher
            )
            with pytest.raises(ValueError, match="disagrees with pinned digest"):
                await dl_pin_diff.download_mod("torture_mod")

            # 4. Malformed digest ignored gracefully (sha256_verified=None)
            meta_bad_fmt = json.dumps(
                {"assets": [{"name": "mod.zip", "browser_download_url": dl_url, "digest": "bogus"}]}
            ).encode()
            dl_none = ModDownloader(
                ModCatalog((entry,)),
                staging_root=tmp_path / "m5",
                fetcher=_FakeHttpFetcher(
                    {
                        api_url: HttpResponseData(200, {}, meta_bad_fmt),
                        dl_url: HttpResponseData(200, {}, payload),
                    }
                ),
            )
            assert (await dl_none.download_mod("torture_mod")).sha256_verified is None

        asyncio.run(_run())
