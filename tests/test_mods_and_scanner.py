"""Tests for 57-Game Catalog, Read-Only Game Scanner, Compliant Mod Hub & Rollback."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import pathlib
import stat
import sys
import zipfile

import aiohttp
import pytest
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
    ModCatalog,
    ModCatalogEntry,
    is_windows_reserved_name,
    sanitize_mod_id,
    validate_download_url,
)
from dualsense_bridge.mods.downloader import (
    USER_AGENT,
    HttpResponseData,
    ModDownloader,
    _select_github_assets,
    parse_sha256_manifest,
    sanitize_filename,
)
from dualsense_bridge.mods.installer import (
    MAX_ZIP_FILES,
    ModInstaller,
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
