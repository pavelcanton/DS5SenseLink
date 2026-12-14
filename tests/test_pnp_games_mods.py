"""TDD unit & security tests for Wave 1 Track B: Multi-Launcher Scanner, Standalone Custom
Folders, 2025-2026 Catalogs (Task 5) and Mod Health, Atomic Updates & Nexus Auto-ID (Task 6).
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import pathlib
import sys
import time
import types
import zipfile
from typing import Any

import pytest
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.catalog_sync import (
    MAX_USER_SCAN_DIRS,
    CatalogManager,
    add_user_scan_dir,
    load_user_scan_dirs,
    remove_user_scan_dir,
    save_user_scan_dirs,
)
from dualsense_bridge.core.game_detector import (
    GAME_CATALOG,
    GameCatalogEntry,
    _parse_passthrough_mode,
)
from dualsense_bridge.core.game_scanner import (
    MAX_CUSTOM_SCAN_DIRS,
    InstalledGame,
    _parse_xbox_game_config_exes,
    scan_battlenet_games,
    scan_custom_dirs,
    scan_ea_games,
    scan_gog_games,
    scan_heroic_games,
    scan_installed_games,
    scan_ubisoft_games,
    scan_xbox_games,
    validate_safe_scan_dir,
)
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import (
    MOD_ROLES,
    ModCatalog,
    ModCatalogEntry,
    is_windows_reserved_name,
    sanitize_mod_id,
)
from dualsense_bridge.mods.downloader import (
    HttpResponseData,
    ModDownloader,
    match_nexus_mod_id_from_filename,
)
from dualsense_bridge.mods.installer import ModHealthStatus, ModInstaller


def _create_link_or_junction(link: pathlib.Path, target: pathlib.Path) -> bool:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
        return True
    os.symlink(target, link, target_is_directory=True)
    return True


def _sample_mod_dict(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "pnp_demo_mod",
        "name": "PnP Demo Mod",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["rdr2"],
        "repo": "owner/pnp-demo",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 10,
        "trust": "community",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/owner/pnp-demo/releases/tags/v1.0.0",
        "page_url": "https://github.com/owner/pnp-demo/releases/tag/v1.0.0",
    }
    base.update(overrides)
    return base


# =============================================================================
# TASK 5: ENRICHED InstalledGame, MULTI-LAUNCHER SCANNERS, CUSTOM DIRS & CATALOGS
# =============================================================================


@pytest.mark.unit
class TestInstalledGameEnrichmentAndZeroPii:
    """Enriched InstalledGame fields, backward compatibility, and Zero-PII public dict."""

    def test_enriched_fields_and_zero_pii_to_public_dict(self) -> None:
        item = InstalledGame(
            game_id="rdr2",
            title="Red Dead Redemption 2",
            launcher="rockstar",
            install_dir=r"C:\Users\SecretPlayer\Games\RDR2",
            exe_found="RDR2.exe",
            recommended_mods=("oldkrab_rdr2_dualsense",),
            steam_app_id=1174180,
            passthrough_mode="dsx_udp",
            profile_id="rdr2_western",
            category="Open World",
        )
        assert item.name == "Red Dead Redemption 2"
        assert item.exe_name == "RDR2.exe"
        pub = item.to_public_dict()
        assert "install_dir" not in pub
        assert "SecretPlayer" not in json.dumps(pub)
        assert pub["game_id"] == "rdr2"
        assert pub["name"] == "Red Dead Redemption 2"
        assert pub["launcher"] == "rockstar"
        assert pub["exe_name"] == "RDR2.exe"
        assert pub["steam_app_id"] == 1174180
        assert pub["passthrough_mode"] == "dsx_udp"
        assert pub["profile_id"] == "rdr2_western"
        assert pub["category"] == "Open World"
        assert pub["recommended_mods"] == ["oldkrab_rdr2_dualsense"]

        # Positional 4-arg backward compatibility preserved
        legacy = InstalledGame("x", "X Title", "steam", r"D:\Games\X")
        assert legacy.name == "X Title"
        assert legacy.to_dict()["recommended_mods"] == []
        assert "install_dir" not in legacy.to_public_dict()


@pytest.mark.unit
class TestSixNewLaunchersZeroPii:
    """Read-only Zero-PII scanners for Xbox, GOG, Ubisoft, EA, Heroic, and Battle.net."""

    @allow_mock("WAIVER-033")
    def test_xbox_scanner_entity_safe_xml_and_permission_resilience(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Entity-safe XML MUST reject DOCTYPE and ENTITY declarations fail-closed
        xxe_payload = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE Game [<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">]>'
            '<Game><ExecutableList><Executable Name="ForzaHorizon5.exe"/></ExecutableList></Game>'
        )
        assert _parse_xbox_game_config_exes(xxe_payload) == []
        entity_only = '<!ENTITY a "lol"><Game><Executable Name="ForzaHorizon5.exe"/></Game>'
        assert _parse_xbox_game_config_exes(entity_only) == []

        # Valid MicrosoftGame.config inside Content/
        xbox_game = tmp_path / "XboxGames" / "FH5"
        content = xbox_game / "Content"
        content.mkdir(parents=True)
        (content / "ForzaHorizon5.exe").write_bytes(b"MZ")
        (content / "MicrosoftGame.config").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<Game configVersion="1">\n'
            '  <ExecutableList>\n'
            '    <Executable Name="ForzaHorizon5.exe" Id="Game"/>\n'
            "  </ExecutableList>\n"
            "</Game>\n",
            encoding="utf-8",
        )

        # Malicious XXE config directory must be skipped cleanly without expanding entities
        evil_xbox = tmp_path / "XboxGames" / "EvilXXE"
        evil_xbox.mkdir(parents=True)
        (evil_xbox / "MicrosoftGame.config").write_text(xxe_payload, encoding="utf-8")

        found = scan_xbox_games(xbox_roots=[xbox_game, evil_xbox])
        assert len(found) == 1
        rec = found[0]
        assert rec.game_id == "forza_horizon_5"
        assert rec.launcher == "xbox"
        assert rec.exe_name == "ForzaHorizon5.exe"
        assert rec.passthrough_mode == "telemetry"
        assert rec.profile_id == "racing_sim"
        assert "install_dir" not in rec.to_public_dict()

        # ACL-locked WindowsApps PermissionError never crashes scan
        locked = tmp_path / "WindowsAppsLocked"
        locked.mkdir()
        orig_scandir = os.scandir

        def _deny_scandir(p: Any) -> Any:
            if "WindowsAppsLocked" in str(p):
                raise PermissionError("ACL denied")
            return orig_scandir(p)

        monkeypatch.setattr(os, "scandir", _deny_scandir)
        assert scan_xbox_games(xbox_roots=[locked]) == []

    @allow_mock("WAIVER-033")
    def test_gog_scanner_info_json_and_never_touches_galaxy_db(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gog_dir = tmp_path / "GOG" / "Cyberpunk2077"
        (gog_dir / "bin" / "x64").mkdir(parents=True)
        (gog_dir / "bin" / "x64" / "Cyberpunk2077.exe").write_bytes(b"MZ")
        (gog_dir / "goggame-1423049311.info").write_text(
            json.dumps(
                {
                    "gameId": "1423049311",
                    "name": "Cyberpunk 2077",
                    "playTasks": [
                        {
                            "isPrimary": True,
                            "path": r"bin\x64\Cyberpunk2077.exe",
                            "type": "FileTask",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        # Trap galaxy-2.0.db that MUST NEVER be opened
        trap_db = gog_dir / "galaxy-2.0.db"
        trap_db.write_bytes(b"SQLite format 3\x00SECRET_USER_PII")

        orig_open = pathlib.Path.open

        def _guard_open(self: pathlib.Path, *args: Any, **kwargs: Any) -> Any:
            if "galaxy-2.0.db" in self.name.lower():
                raise AssertionError("Scanner MUST NEVER touch galaxy-2.0.db!")
            return orig_open(self, *args, **kwargs)

        monkeypatch.setattr(pathlib.Path, "open", _guard_open)
        found = scan_gog_games(gog_dirs=[gog_dir])
        assert len(found) == 1
        assert found[0].game_id == "cyberpunk_2077"
        assert found[0].launcher == "gog"
        assert found[0].steam_app_id == 1091500
        assert found[0].passthrough_mode == "native_usb_yield"

    @allow_mock("WAIVER-033")
    def test_ubisoft_ea_and_battlenet_scanners(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ubi_dir = tmp_path / "Ubisoft" / "ACShadows"
        ubi_dir.mkdir(parents=True)
        (ubi_dir / "ACShadows.exe").write_bytes(b"MZ")

        ea_dir = tmp_path / "EAGames" / "DeadSpace"
        ea_dir.mkdir(parents=True)
        (ea_dir / "Dead Space.exe").write_bytes(b"MZ")

        bnet_dir = tmp_path / "BattleNet" / "CallOfDuty"
        bnet_dir.mkdir(parents=True)
        (bnet_dir / "cod.exe").write_bytes(b"MZ")

        ubi_found = scan_ubisoft_games(ubisoft_dirs=[ubi_dir])
        assert [(g.game_id, g.launcher) for g in ubi_found] == [("ac_shadows", "ubisoft")]

        ea_found = scan_ea_games(ea_dirs=[ea_dir])
        assert [(g.game_id, g.launcher) for g in ea_found] == [("dead_space_remake", "ea")]

        bnet_found = scan_battlenet_games(battlenet_dirs=[bnet_dir])
        assert [(g.game_id, g.launcher) for g in bnet_found] == [("cod_hq", "battlenet")]

        # Registry discovery oracle on win32 (mocked winreg; Battle.net filters by Publisher!)
        if sys.platform == "win32":
            reg_tree: dict[str, dict[str, Any]] = {
                r"SOFTWARE\WOW6432Node\Ubisoft\Launcher\Installs": {"_sub": ["100"]},
                r"SOFTWARE\WOW6432Node\Ubisoft\Launcher\Installs\100": {
                    "InstallDir": str(ubi_dir)
                },
                r"SOFTWARE\EA Games": {"_sub": ["DeadSpace"]},
                r"SOFTWARE\EA Games\DeadSpace": {"Install Dir": str(ea_dir)},
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall": {
                    "_sub": ["COD", "OtherApp"]
                },
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\COD": {
                    "Publisher": "Blizzard Entertainment",
                    "InstallLocation": str(bnet_dir),
                },
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\OtherApp": {
                    "Publisher": "Not Blizzard",
                    "InstallLocation": str(ubi_dir),
                },
            }

            class _FakeKey:
                def __init__(self, path: str) -> None:
                    self.path = path

                def __enter__(self) -> _FakeKey:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            def _open_key(_hive: int, subkey: str) -> _FakeKey:
                if subkey in reg_tree:
                    return _FakeKey(subkey)
                raise OSError("not found")

            def _enum_key(k: _FakeKey, idx: int) -> str:
                subs: list[str] = reg_tree[k.path].get("_sub", [])
                if idx < len(subs):
                    return subs[idx]
                raise OSError("no more")

            def _query_val(k: _FakeKey, name: str) -> tuple[str, int]:
                node = reg_tree[k.path]
                if name in node:
                    return str(node[name]), 1
                raise OSError("missing val")

            fake_winreg = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=2,
                OpenKey=_open_key,
                EnumKey=_enum_key,
                QueryValueEx=_query_val,
            )
            monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
            assert [g.game_id for g in scan_ubisoft_games()] == ["ac_shadows"]
            assert [g.game_id for g in scan_ea_games()] == ["dead_space_remake"]
            assert [g.game_id for g in scan_battlenet_games()] == ["cod_hq"]

    @allow_mock("WAIVER-033")
    def test_heroic_scanner_installed_json_only_never_reads_user_or_config_json(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        aw2_dir = tmp_path / "HeroicGames" / "AW2"
        aw2_dir.mkdir(parents=True)
        (aw2_dir / "AlanWake2.exe").write_bytes(b"MZ")

        w3_dir = tmp_path / "HeroicGames" / "Witcher3"
        (w3_dir / "bin" / "x64").mkdir(parents=True)
        (w3_dir / "bin" / "x64" / "witcher3.exe").write_bytes(b"MZ")

        leg_file = tmp_path / "legendary" / "installed.json"
        leg_file.parent.mkdir(parents=True)
        leg_file.write_text(
            json.dumps(
                {
                    "AlanWake2App": {
                        "install_path": str(aw2_dir),
                        "executable": "AlanWake2.exe",
                    }
                }
            ),
            encoding="utf-8",
        )

        gog_file = tmp_path / "gog_store" / "installed.json"
        gog_file.parent.mkdir(parents=True)
        gog_file.write_text(
            json.dumps(
                {
                    "installed": [
                        {
                            "appName": "1207664643",
                            "install_path": str(w3_dir),
                            "executable": r"bin\x64\witcher3.exe",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        # Forbidden PII files MUST be rejected even if passed directly
        user_json = tmp_path / "legendary" / "user.json"
        user_json.write_text('{"access_token": "SECRET_OAUTH_TOKEN"}', encoding="utf-8")
        config_json = tmp_path / "heroic" / "config.json"
        config_json.parent.mkdir(parents=True)
        config_json.write_text('{"account": "secret@example.com"}', encoding="utf-8")

        orig_open = os.open

        def _guard_os_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            name = pathlib.Path(str(path)).name.lower()
            if name in ("user.json", "config.json"):
                raise AssertionError(f"Heroic scanner MUST NEVER open {name}!")
            return orig_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(os, "open", _guard_os_open)
        found = scan_heroic_games(heroic_files=[leg_file, gog_file, user_json, config_json])
        assert {g.game_id for g in found} == {"alan_wake_2", "witcher_3"}
        assert all(g.launcher == "heroic" for g in found)

        # Malformed / list / non-dict Heroic installed.json handled safely
        list_file = tmp_path / "list_h" / "installed.json"
        list_file.parent.mkdir()
        list_file.write_text(
            json.dumps([{"install_path": str(aw2_dir), "executable": "AlanWake2.exe"}]),
            encoding="utf-8",
        )
        bad_file = tmp_path / "bad_h" / "installed.json"
        bad_file.parent.mkdir()
        bad_file.write_text("{corrupt", encoding="utf-8")
        assert len(scan_heroic_games(heroic_files=[list_file, bad_file])) == 1

    @allow_mock("WAIVER-033")
    def test_xml_parser_and_winreg_discovery_edge_cases(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Comments, namespaces, single quotes, malformed tags, non-win32 registry fallback
        xml = (
            '<!-- <Executable Name="Ignored.exe"/> -->'
            '<ns:Game><ns:Executable Id="1" Name=\'RDR2.exe\'/>'
            '<Executable BadAttr Name="bad/../evil.exe"/>'
            '<Executable Name="CON.exe"/>'
            '<Executable Unclosed="1'
        )
        assert _parse_xbox_game_config_exes(xml) == ["rdr2.exe"]
        assert _parse_xbox_game_config_exes("") == []
        assert _parse_xbox_game_config_exes("a\x00b") == []

        # GOG & Xbox registry discovery + Heroic default path discovery
        xbox_game = tmp_path / "XboxReg"
        xbox_game.mkdir()
        (xbox_game / "ForzaHorizon5.exe").write_bytes(b"MZ")
        gog_game = tmp_path / "GogReg"
        gog_game.mkdir()
        (gog_game / "RDR2.exe").write_bytes(b"MZ")
        (gog_game / "goggame-1.info").write_text("{bad", encoding="utf-8")
        (gog_game / "goggame-2.info").write_text('{"playTasks": [123]}', encoding="utf-8")

        if sys.platform == "win32":
            reg_tree: dict[str, dict[str, Any]] = {
                r"SOFTWARE\Microsoft\GamingServices\PackageRepository\Root": {"_sub": ["G1"]},
                r"SOFTWARE\Microsoft\GamingServices\PackageRepository\Root\G1": {"_sub": ["S1"]},
                r"SOFTWARE\Microsoft\GamingServices\PackageRepository\Root\G1\S1": {
                    "Root": str(xbox_game)
                },
                r"SOFTWARE\WOW6432Node\GOG.com\Games": {"_sub": ["99"]},
                r"SOFTWARE\WOW6432Node\GOG.com\Games\99": {
                    "path": str(gog_game),
                    "exe": "RDR2.exe",
                },
            }

            class _Key:
                def __init__(self, p: str) -> None:
                    self.p = p

                def __enter__(self) -> _Key:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            fake_wr = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=2,
                OpenKey=lambda _h, s: _Key(s) if s in reg_tree else (_ for _ in ()).throw(OSError),
                EnumKey=lambda k, i: (
                    reg_tree[k.p]["_sub"][i]
                    if i < len(reg_tree[k.p].get("_sub", []))
                    else (_ for _ in ()).throw(OSError)
                ),
                QueryValueEx=lambda k, n: (
                    (str(reg_tree[k.p][n]), 1)
                    if n in reg_tree[k.p]
                    else (_ for _ in ()).throw(OSError)
                ),
            )
            monkeypatch.setitem(sys.modules, "winreg", fake_wr)
            assert [g.game_id for g in scan_xbox_games()] == ["forza_horizon_5"]
            assert [g.game_id for g in scan_gog_games()] == ["rdr2"]
            monkeypatch.undo()

        # Non-Windows platform fallback returns [] cleanly
        monkeypatch.setattr(sys, "platform", "linux")
        assert scan_xbox_games() == []
        assert scan_gog_games() == []
        monkeypatch.setenv("APPDATA", str(tmp_path / "fake_appdata"))
        monkeypatch.setenv("USERPROFILE", str(tmp_path / "fake_home"))
        assert scan_heroic_games() == []


@pytest.mark.unit
class TestStandaloneCustomGameFoldersAndPersistence:
    """Standalone custom folder scanner (depth <= 3, fail-closed) + catalog_sync persistence."""

    def test_custom_scan_dirs_bounded_depth_and_zero_pii(self, tmp_path: pathlib.Path) -> None:
        lib = tmp_path / "MyStandaloneGames"
        # Depth 0: direct game exe
        d0 = tmp_path / "DirectRDR2"
        d0.mkdir()
        (d0 / "RDR2.exe").write_bytes(b"MZ")
        # Depth 3: lib / Cyberpunk / bin / x64 / Cyberpunk2077.exe
        d3 = lib / "Cyberpunk" / "bin" / "x64"
        d3.mkdir(parents=True)
        (d3 / "Cyberpunk2077.exe").write_bytes(b"MZ")
        # Depth 4 (TOO DEEP -> MUST NOT BE SCANNED even if max_depth=10 passed!)
        d4 = lib / "Deep" / "lvl2" / "lvl3" / "lvl4"
        d4.mkdir(parents=True)
        (d4 / "AlanWake2.exe").write_bytes(b"MZ")

        found = scan_custom_dirs([d0, lib], max_depth=10)
        by_id = {g.game_id: g for g in found}
        assert set(by_id) == {"rdr2", "cyberpunk_2077"}
        assert "alan_wake_2" not in by_id
        for g in found:
            assert g.launcher == "custom"
            pub = g.to_public_dict()
            assert "install_dir" not in pub
            assert str(tmp_path) not in json.dumps(pub)

    @allow_mock("WAIVER-033")
    def test_validate_safe_scan_dir_rejects_system_unc_roots_and_junctions(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orig_exists = pathlib.Path.exists
        orig_resolve = pathlib.Path.resolve

        def _no_smb_exists(self: pathlib.Path, **kw: Any) -> bool:
            if "evil.local" in str(self).lower():
                raise AssertionError(f"SMB egress on {self}")
            return orig_exists(self, **kw)

        def _no_smb_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
            if "evil.local" in str(self).lower():
                raise AssertionError(f"SMB egress on {self}")
            return orig_resolve(self, strict=strict)

        monkeypatch.setattr(pathlib.Path, "exists", _no_smb_exists)
        monkeypatch.setattr(pathlib.Path, "resolve", _no_smb_resolve)

        bad_paths = [
            "",
            "   ",
            "relative/games",
            "C:Games",
            r"C:\\",
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Program Files\SomeApp",
            r"C:\ProgramData",
            r"\\evil.local\share\games",
            "//evil.local/share/games",
            r"\\?\UNC\evil.local\share",
            r"\??\C:\Games",
            str(tmp_path / "does_not_exist"),
            str(tmp_path) + "\x00bad",
            str(tmp_path / "CON"),
        ]
        for raw in bad_paths:
            with pytest.raises(ValueError):
                validate_safe_scan_dir(raw)

        # File path (not directory) rejected
        f = tmp_path / "not_a_dir.txt"
        f.write_text("hi", encoding="utf-8")
        with pytest.raises(ValueError):
            validate_safe_scan_dir(f)

        # Junction/symlink as root AND as child inside valid root rejected/skipped
        outside = tmp_path / "OutsideGames"
        outside.mkdir()
        (outside / "RDR2.exe").write_bytes(b"MZ")
        junc_root = tmp_path / "JuncRoot"
        if _create_link_or_junction(junc_root, outside):
            with pytest.raises(ValueError):
                validate_safe_scan_dir(junc_root)
            assert scan_custom_dirs([junc_root]) == []

        valid_root = tmp_path / "ValidGames"
        valid_root.mkdir()
        child_junc = valid_root / "LinkedGame"
        if _create_link_or_junction(child_junc, outside):
            assert scan_custom_dirs([valid_root]) == []

    def test_user_scan_dirs_persistence_dedup_bounds_and_fail_closed(
        self, tmp_path: pathlib.Path
    ) -> None:
        data_dir = tmp_path / "user_data"
        data_dir.mkdir()
        g1 = tmp_path / "GamesA"
        g2 = tmp_path / "GamesB"
        g1.mkdir()
        g2.mkdir()

        # Empty initially
        assert load_user_scan_dirs(data_dir=data_dir) == []

        # Add + deduplicate
        res1 = add_user_scan_dir(g1, data_dir=data_dir)
        assert res1 == [str(g1.resolve())]
        res2 = add_user_scan_dir(str(g1), data_dir=data_dir)
        assert res2 == [str(g1.resolve())]
        res3 = add_user_scan_dir(g2, data_dir=data_dir)
        assert len(res3) == 2

        # Rejects system dir without modifying persisted file
        with pytest.raises(ValueError):
            add_user_scan_dir(r"C:\Windows\System32", data_dir=data_dir)
        assert len(load_user_scan_dirs(data_dir=data_dir)) == 2

        # Remove works; missing raises KeyError
        res_rem = remove_user_scan_dir(g1, data_dir=data_dir)
        assert res_rem == [str(g2.resolve())]
        with pytest.raises(KeyError):
            remove_user_scan_dir(g1, data_dir=data_dir)

        # Max count cap (<= MAX_USER_SCAN_DIRS == 32)
        many = []
        for idx in range(MAX_USER_SCAN_DIRS + 1):
            d = tmp_path / f"Lib_{idx:02d}"
            d.mkdir()
            many.append(d)
        assert len(save_user_scan_dirs(many[:MAX_USER_SCAN_DIRS], data_dir=data_dir)) == (
            MAX_USER_SCAN_DIRS
        )
        with pytest.raises(ValueError, match="Maximum"):
            save_user_scan_dirs(many, data_dir=data_dir)

        # Poisoned disk JSON silently drops unsafe entries fail-closed on load
        (data_dir / "user_scan_dirs.json").write_text(
            json.dumps([r"C:\Windows", r"\\evil.local\share", str(g2)]),
            encoding="utf-8",
        )
        assert load_user_scan_dirs(data_dir=data_dir) == [str(g2.resolve())]

        # CatalogManager wrapper methods work end-to-end
        mgr = CatalogManager(catalogs_dir=tmp_path / "cat_mgr")
        assert mgr.add_user_scan_dir(g1) == [str(g1.resolve())]
        assert mgr.set_user_scan_dirs([g1, g2, g1]) == [str(g1.resolve()), str(g2.resolve())]
        assert mgr.list_user_scan_dirs() == [str(g1.resolve()), str(g2.resolve())]
        assert mgr.remove_user_scan_dir(g1) == [str(g2.resolve())]
        assert mgr.remove_user_scan_dir(g2) == []

        # Edge branches: non-sequence save, empty remove, symlink root, non-str/oversized JSON
        with pytest.raises(ValueError, match="sequence"):
            save_user_scan_dirs(str(g1), data_dir=data_dir)
        with pytest.raises(ValueError, match="non-empty"):
            remove_user_scan_dir("   ", data_dir=data_dir)
        (data_dir / "user_scan_dirs.json").write_text(
            json.dumps([123, *[str(d) for d in many]]), encoding="utf-8"
        )
        assert len(load_user_scan_dirs(data_dir=data_dir)) == MAX_USER_SCAN_DIRS
        (data_dir / "user_scan_dirs.json").write_text('{"not": "list"}', encoding="utf-8")
        assert load_user_scan_dirs(data_dir=data_dir) == []
        junc_data = tmp_path / "junc_data"
        if _create_link_or_junction(junc_data, data_dir):
            assert load_user_scan_dirs(data_dir=junc_data) == []

    def test_scan_installed_games_merges_all_launchers_and_custom_dirs(
        self, tmp_path: pathlib.Path
    ) -> None:
        custom_dir = tmp_path / "Portable"
        custom_dir.mkdir()
        (custom_dir / "Cemu.exe").write_bytes(b"MZ")

        gog_dir = tmp_path / "GogGame"
        gog_dir.mkdir()
        (gog_dir / "RDR2.exe").write_bytes(b"MZ")

        found = scan_installed_games(
            steam_roots=[],
            epic_manifests_dir=tmp_path / "no_epic",
            rockstar_folders={},
            xbox_roots=[],
            gog_dirs=[gog_dir],
            ubisoft_dirs=[],
            ea_dirs=[],
            heroic_files=[],
            battlenet_dirs=[],
            user_scan_dirs=[custom_dir],
        )
        by_id = {g.game_id: g for g in found}
        assert by_id["rdr2"].launcher == "gog"
        assert by_id["cemu"].launcher == "custom"
        assert by_id["cemu"].passthrough_mode == "dsu"


@pytest.mark.unit
class TestCurated2025To2026CatalogsAndRequires:
    """Validate 2025-2026 games, DSU emulators, and ModCatalogEntry.requires."""

    def test_emulators_and_2025_2026_hits_in_games_catalog(self) -> None:
        assert _parse_passthrough_mode("dsu") == "dsu"
        by_id = {g.game_id: g for g in GAME_CATALOG}
        for emu_id in ("cemu", "dolphin", "ryujinx", "yuzu", "eden", "citron", "rpcs3"):
            assert emu_id in by_id, f"Missing emulator {emu_id} in games_catalog.json"
            assert by_id[emu_id].passthrough_mode == "dsu"

        for hit_id in (
            "silent_hill_f",
            "lost_soul_aside",
            "borderlands_4",
            "indiana_jones_great_circle",
            "elden_ring_nightreign",
            "marvel_rivals",
            "oblivion_remastered",
        ):
            assert hit_id in by_id, f"Missing 2025-2026 title {hit_id} in games_catalog.json"

        # Every entry validates cleanly against GameCatalogEntry
        raw_games = load_json_resource("games_catalog.json")
        for row in raw_games:
            GameCatalogEntry.model_validate(row)

    def test_mod_catalog_requires_field_and_2025_2026_mods(self) -> None:
        # Backward compatible default
        e_default = ModCatalogEntry.model_validate(_sample_mod_dict())
        assert e_default.requires == ()

        # Explicit valid requires deduplicated & immutable
        e_req = ModCatalogEntry.model_validate(
            _sample_mod_dict(requires=["lemonui", "ultimate_asi_loader", "lemonui"])
        )
        assert e_req.requires == ("lemonui", "ultimate_asi_loader")

        # Rejects invalid requires (str, traversal, reserved name, >32)
        for bad_req in ("lemonui", ["../evil"], ["CON"], [f"m{i}" for i in range(33)]):
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_mod_dict(requires=bad_req))

        # Bundled mods catalog validates cleanly & all requires resolve to real mod IDs
        cat = ModCatalog()
        all_ids = {m.id for m in cat.list_entries()}
        for mod in cat.list_entries():
            for dep in mod.requires:
                assert dep in all_ids, f"Dangling requires {dep!r} in mod {mod.id!r}"
        assert "nexus_fh5_dsx_104" not in all_ids
        assert "tpetsas_dualsensitive" in all_ids
        assert "osyka_inputnext" in cat.get("osyka_inputnext_skyrim_se").requires
        assert "nexus_cp2077_11463" not in all_ids
        cp2077 = next(g for g in GAME_CATALOG if g.game_id == "cyberpunk_2077")
        assert "nexus_cp2077_11463" not in cp2077.recommended_mods
        assert "nexus_cp2077_4156" in cp2077.recommended_mods

    def test_v061_mod_guide_fields_validation_compat_and_bundled_quality(self) -> None:
        # 1. Backward compatibility when custom user JSON omits all v0.6.1 optional fields
        legacy = ModCatalogEntry.model_validate(_sample_mod_dict())
        assert legacy.recommended is False and legacy.recommended_label == ""
        assert legacy.role == "triggers_haptics" and legacy.summary_ru == ""
        assert legacy.what_it_adds == () and legacy.community_review == ""
        assert legacy.connection_req == "" and legacy.pair_with == ()
        pub = legacy.to_public_dict()
        assert pub["id"] == "pnp_demo_mod" and pub["what_it_adds"] == [] and pub["pair_with"] == []

        # 2. Valid explicit fields, None-to-empty-tuple & case-insensitive pair_with deduplication
        rich = ModCatalogEntry.model_validate(
            _sample_mod_dict(
                recommended=True, recommended_label="⭐ Рекомендуем", role="ps_icons",
                summary_ru="Меняет иконки.", what_it_adds=None, community_review="Хорошие отзывы.",
                connection_req="USB или Bluetooth", pair_with=["m_a", "m_b", "M_A"],
            )
        )
        assert rich.what_it_adds == () and rich.pair_with == ("m_a", "m_b")
        assert ModCatalogEntry.model_validate(_sample_mod_dict(pair_with=None)).pair_with == ()

        # 3. Fail-closed rejections across all v0.6.1 fields (incl. BiDi/ZWSP, case self-ref, pad)
        bad_cases: tuple[dict[str, object], ...] = (
            {"recommended": 1}, {"recommended": "true"}, {"recommended": None},
            {"recommended_label": 123}, {"recommended_label": "a" * 97},
            {"recommended_label": " " * 100 + "a"}, {"recommended_label": "ok\u2066x"},
            {"recommended_label": "bad\x00lbl"}, {"role": "unknown_role"}, {"role": 42},
            {"summary_ru": "x" * 401}, {"summary_ru": " " * 405 + "a"},
            {"summary_ru": "ok\u202etext"}, {"summary_ru": "bad\x07sum"},
            {"what_it_adds": "not-a-list"}, {"what_it_adds": ["   "]},
            {"what_it_adds": ["\u200b"]}, {"what_it_adds": ["ok\ufeff"]},
            {"what_it_adds": [f"b{i}" for i in range(13)]}, {"what_it_adds": ["z" * 181]},
            {"community_review": "r" * 601}, {"community_review": "ok\u200fy"},
            {"connection_req": "c" * 241}, {"connection_req": "ok\u061cz"},
            {"pair_with": "not-a-list"}, {"pair_with": ["../evil"]}, {"pair_with": ["CON"]},
            {"pair_with": [f"p{i}" for i in range(17)]}, {"pair_with": ["pnp_demo_mod"]},
            {"pair_with": ["PNP_DEMO_MOD"]}, {"requires": ["pnp_demo_mod"]},
            {"requires": ["PNP_DEMO_MOD"]},
        )
        for overrides in bad_cases:
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_mod_dict(**overrides))

        # 4. Every bundled mod has plain-Russian guide metadata, valid role, pair_with & 0 jargon
        cat = ModCatalog()
        all_ids = {m.id for m in cat.list_entries()}
        forbidden_jargon = ("Auto-Yield", "DSX UDP 6969", "Direct-HID Yield")
        for mod in cat.list_entries():
            assert mod.role in MOD_ROLES
            assert mod.summary_ru and any("а" <= ch.lower() <= "я" for ch in mod.summary_ru)
            assert len(mod.what_it_adds) >= 3
            assert mod.community_review and mod.connection_req
            for pid in mod.pair_with:
                assert pid in all_ids and pid != mod.id
            pub_text = json.dumps(mod.to_public_dict(), ensure_ascii=False)
            for term in forbidden_jargon:
                assert term not in pub_text, f"Jargon {term!r} found in mod {mod.id}"

        # Exemplary RDR2 & special-role checks
        oldkrab = cat.get("oldkrab_rdr2_dualsense")
        ps_icons = cat.get("nexus_rdr2_ps_icons")
        dsx_rdr2 = cat.get("zyancalili_rdr2_dsx")
        assert oldkrab.recommended is True and oldkrab.role == "triggers_haptics"
        assert "nexus_rdr2_ps_icons" in oldkrab.pair_with
        assert ps_icons.recommended is True and ps_icons.role == "ps_icons"
        assert "oldkrab_rdr2_dualsense" in ps_icons.pair_with
        assert dsx_rdr2.recommended is False and dsx_rdr2.role == "triggers_haptics"
        loader_ids = (
            "scripthookrdr2dotnet_v2", "lemonui", "ultimate_asi_loader", "scripthookvdotnet"
        )
        for lid in loader_ids:
            assert cat.get(lid).role == "loader_dependency"
        assert cat.get("awalol_ds5dongle").role == "hardware_firmware"
        assert cat.get("tpetsas_sh2_pacemaker").role == "performance_fix"
        assert cat.get("wujekfoliarz_dualsensey").role == "companion"

    def test_v061_mod_catalog_fail_closed_security_edges(self) -> None:
        assert is_windows_reserved_name(123) is False
        with pytest.raises(ValueError, match="string"):
            sanitize_mod_id(123)  # type: ignore[arg-type]
        bad_entries: tuple[dict[str, object], ...] = (
            {"asset_type": "zip.exe"},
            {"games": "rdr2"},
            {"games": [f"g{i}" for i in range(129)]},
            {"games": ["../evil"]},
            {"stars": True},
            {"sha256_asset_pattern": "../SHA256SUMS"},
            {"notes": 123},
            {"notes": "bad\x00note"},
            {"notes": "n" * 1001},
            {"pinned_sha256": "a" * 63 + "\n"},
            {"release_api_url": "https://api.github.com/repos/o/r/other"},
            {"page_url": "https://www.nexusmods.com/reddeadredemption2/mods/660"},
            {
                "tier": "nexusmods",
                "release_api_url": "https://api.nexusmods.com/v1/games/g/mods/1/other.json",
                "page_url": "https://www.nexusmods.com/g/mods/1",
            },
        )
        for overrides in bad_entries:
            with pytest.raises(ValidationError):
                ModCatalogEntry.model_validate(_sample_mod_dict(**overrides))
        with pytest.raises(ValueError, match="iterable"):
            ModCatalog("bad")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="ModCatalogEntry"):
            ModCatalog([123])  # type: ignore[list-item]
        cat = ModCatalog([ModCatalogEntry.model_validate(_sample_mod_dict())])
        assert cat.reload_from_raw("not-a-list") is False
        assert cat.reload_from_raw([_sample_mod_dict(id="reloaded_mod")]) is True
        assert cat.get("reloaded_mod").id == "reloaded_mod"


# =============================================================================
# TASK 6: MOD PATCH-HEALTH, ATOMIC UPDATES & NEXUS AUTO-ID MATCHER
# =============================================================================


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, body in files.items():
            zf.writestr(rel, body)
    return buf.getvalue()


class _ScriptedModFetcher:
    def __init__(self, responses: dict[str, HttpResponseData | Exception]) -> None:
        self._responses = responses

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        del headers
        item = self._responses.get(url)
        if isinstance(item, Exception):
            raise item
        if item is None:
            return HttpResponseData(status=404, headers={}, body=b"")
        if len(item.body) > max_bytes:
            raise ValueError("size cap exceeded")
        return item


@pytest.mark.unit
class TestNexusFilenameAutoMatcher:
    """Linear O(N), ReDoS-safe NexusMods archive filename -> catalog mod_id matching."""

    def test_matches_bundled_nexus_archives_and_handles_adversarial_inputs(self) -> None:
        cat = ModCatalog()
        assert match_nexus_mod_id_from_filename("RDR2 PS Icons-660-1-2.zip", cat) == (
            "nexus_rdr2_ps_icons"
        )
        assert match_nexus_mod_id_from_filename(
            r"C:\Users\Player\Downloads\RDR2 PS Icons-660-1-2.ZIP", cat
        ) == "nexus_rdr2_ps_icons"
        assert match_nexus_mod_id_from_filename(
            "Cyberpunk DualSense-4156-2-0-1-1700000000.zip", cat
        ) == "nexus_cp2077_4156"
        # Bogus Cyberpunk #11463 (unrelated Camera Height Adjuster) was removed in v0.6.1
        assert match_nexus_mod_id_from_filename("Enhanced_DualSense-11463-1-0.zip", cat) is None
        assert match_nexus_mod_id_from_filename("Skyrim SE Triggers-66165-1-3.zip", cat) == (
            "nexus_skyrim_dsx"
        )
        # FH5 Nexus #104 (dead/404) removed in UX-006
        assert match_nexus_mod_id_from_filename("FH5 Adaptive Triggers-104-1-0.zip", cat) is None

        # Unknown IDs, non-zip, control chars, empty -> None
        for bad in (
            "",
            "   ",
            "no-numeric-id.zip",
            "UnknownMod-999999-1-0.zip",
            "RDR2 PS Icons-660-1-2.exe",
            "RDR2\x00Icons-660-1-0.zip",
        ):
            assert match_nexus_mod_id_from_filename(bad, cat) is None

        # ReDoS resistance: 100k-char adversarial filename fails fast (< 50ms)
        t0 = time.perf_counter()
        assert match_nexus_mod_id_from_filename("a-" * 50_000 + "660.zip", cat) is None
        assert (time.perf_counter() - t0) < 0.05

        # Ambiguous numeric ID across two different games disambiguated by game token or fail-closed
        dup_a = ModCatalogEntry.model_validate(
            _sample_mod_dict(
                id="nx_game_a",
                name="Alpha Icons",
                tier="nexusmods",
                trust="nexus_compliant",
                games=["rdr2"],
                release_api_url="https://api.nexusmods.com/v1/games/reddeadredemption2/mods/777/files.json",
                page_url="https://www.nexusmods.com/reddeadredemption2/mods/777",
            )
        )
        dup_b = ModCatalogEntry.model_validate(
            _sample_mod_dict(
                id="nx_game_b",
                name="Beta Triggers",
                tier="nexusmods",
                trust="nexus_compliant",
                games=["skyrim_se"],
                release_api_url="https://api.nexusmods.com/v1/games/skyrimspecialedition/mods/777/files.json",
                page_url="https://www.nexusmods.com/skyrimspecialedition/mods/777",
            )
        )
        dup_cat = ModCatalog([dup_a, dup_b])
        assert match_nexus_mod_id_from_filename("Generic-777-1-0.zip", dup_cat) is None
        assert match_nexus_mod_id_from_filename("Alpha Icons-777-1-0.zip", dup_cat) == "nx_game_a"


@pytest.mark.unit
class TestModVersionPatchHealthAndAtomicUpdate:
    """Version tracking, post-patch health verification (Zero-PII), and atomic update rollback."""

    def test_version_recording_and_patch_wipe_health_verification(
        self, tmp_path: pathlib.Path
    ) -> None:
        staging = tmp_path / "staging"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "Games" / "RDR2"
        game_dir.mkdir(parents=True)
        (game_dir / "orig.ini").write_bytes(b"ORIGINAL_GAME_INI")

        zip_v1 = _make_zip_bytes(
            {"orig.ini": b"MOD_V1_INI", "scripts/ds_mod.asi": b"MOD_V1_ASI"}
        )
        sha_v1 = hashlib.sha256(zip_v1).hexdigest()
        entry = ModCatalogEntry.model_validate(
            _sample_mod_dict(
                id="oldkrab_test",
                games=["rdr2"],
                bridge_mode="direct_hid_yield",
                version="v1.4.0",
                release_api_url="https://api.github.com/repos/owner/pnp-demo/releases/latest",
                page_url="https://github.com/owner/pnp-demo/releases",
            )
        )
        dl_url = "https://objects.githubusercontent.com/bucket/mod_v1.zip"
        fetcher = _ScriptedModFetcher(
            {
                entry.release_api_url: HttpResponseData(
                    200,
                    {},
                    json.dumps(
                        {
                            "tag_name": "v1.4.0",
                            "assets": [
                                {
                                    "name": "mod_v1.zip",
                                    "browser_download_url": dl_url,
                                    "digest": f"sha256:{sha_v1}",
                                }
                            ],
                        }
                    ).encode("utf-8"),
                ),
                dl_url: HttpResponseData(200, {}, zip_v1),
            }
        )
        cat = ModCatalog([entry])
        dl = ModDownloader(cat, staging_root=staging, fetcher=fetcher)
        staged = asyncio.run(dl.download_mod("oldkrab_test"))
        assert staged.version == "v1.4.0"
        assert staged.release_tag == "v1.4.0"

        inst = ModInstaller(staging_root=staging, backup_root=backups)
        installed = inst.install_staged_zip("oldkrab_test", game_dir, game_id="rdr2")
        assert installed.version == "v1.4.0"
        assert "target_dir" not in installed.to_public_dict()
        assert str(tmp_path) not in json.dumps(installed.to_public_dict())

        # Healthy immediately after install; direct_hid_yield readiness reflected accurately
        h_not_ready = inst.verify_installed_health(
            "oldkrab_test", catalog=cat, direct_hid_yield_games=()
        )
        assert len(h_not_ready) == 1
        st0 = h_not_ready[0]
        assert isinstance(st0, ModHealthStatus)
        assert st0.healthy is True
        assert st0.missing_files_count == 0
        assert st0.backup_intact is True
        assert st0.yield_or_dsx_ready is False
        assert st0.installed_version == "v1.4.0"
        pub = st0.to_public_dict()
        assert str(tmp_path) not in json.dumps(pub)
        assert "target_dir" not in pub and "install_dir" not in pub

        st_ready = inst.verify_installed_health(
            catalog=cat, direct_hid_yield_games=("rdr2",)
        )[0]
        assert st_ready.yield_or_dsx_ready is True

        # Simulate Steam game patch wiping 1 installed mod file -> unhealthy, missing==1!
        (game_dir / "scripts" / "ds_mod.asi").unlink()
        wiped = inst.verify_installed_health("oldkrab_test", catalog=cat)[0]
        assert wiped.healthy is False
        assert wiped.missing_files_count == 1
        assert wiped.backup_intact is True

        # Simulate corrupted/missing backup -> backup_intact == False
        (backups / "oldkrab_test" / "files" / "orig.ini").unlink()
        bkp_bad = inst.verify_installed_health("oldkrab_test", catalog=cat)[0]
        assert bkp_bad.backup_intact is False
        assert bkp_bad.healthy is False

    def test_atomic_update_mod_upgrade_and_full_rollback_on_failure(
        self, tmp_path: pathlib.Path
    ) -> None:
        staging = tmp_path / "staging"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "Games" / "UpdateGame"
        game_dir.mkdir(parents=True)
        (game_dir / "orig.ini").write_bytes(b"PRE_MOD_ORIGINAL")

        zip_v1 = _make_zip_bytes({"orig.ini": b"V1_INI", "v1_only.txt": b"V1_EXTRA"})
        zip_v2 = _make_zip_bytes({"orig.ini": b"V2_INI", "v2_new.txt": b"V2_EXTRA"})
        zip_evil = _make_zip_bytes({"orig.ini": b"EVIL", "trojan.exe": b"MZ"})
        sha_v1 = hashlib.sha256(zip_v1).hexdigest()
        sha_v2 = hashlib.sha256(zip_v2).hexdigest()
        sha_evil = hashlib.sha256(zip_evil).hexdigest()

        entry = ModCatalogEntry.model_validate(
            _sample_mod_dict(
                id="upd_mod",
                version="v1.0.0",
                release_api_url="https://api.github.com/repos/owner/pnp-demo/releases/latest",
                page_url="https://github.com/owner/pnp-demo/releases",
            )
        )
        cat = ModCatalog([entry])
        inst = ModInstaller(staging_root=staging, backup_root=backups)

        # Install v1 first
        url_v1 = "https://objects.githubusercontent.com/bucket/v1.zip"
        dl_v1 = ModDownloader(
            cat,
            staging_root=staging,
            fetcher=_ScriptedModFetcher(
                {
                    entry.release_api_url: HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {
                                "tag_name": "v1.0.0",
                                "assets": [
                                    {
                                        "name": "v1.zip",
                                        "browser_download_url": url_v1,
                                        "digest": f"sha256:{sha_v1}",
                                    }
                                ],
                            }
                        ).encode(),
                    ),
                    url_v1: HttpResponseData(200, {}, zip_v1),
                }
            ),
        )
        asyncio.run(dl_v1.download_mod("upd_mod"))
        inst.install_staged_zip("upd_mod", game_dir, game_id="rdr2")
        assert (game_dir / "orig.ini").read_bytes() == b"V1_INI"
        assert (game_dir / "v1_only.txt").read_bytes() == b"V1_EXTRA"

        # 1. Rollback on download HTTP 500 failure -> v1 completely intact!
        dl_fail = ModDownloader(
            cat,
            staging_root=staging,
            fetcher=_ScriptedModFetcher(
                {entry.release_api_url: HttpResponseData(500, {}, b"err")}
            ),
        )
        with pytest.raises(OSError, match="HTTP 500"):
            asyncio.run(inst.atomic_update_mod("upd_mod", dl_fail))
        assert (game_dir / "orig.ini").read_bytes() == b"V1_INI"
        assert (game_dir / "v1_only.txt").read_bytes() == b"V1_EXTRA"
        assert inst.verify_installed_health("upd_mod")[0].healthy is True
        assert inst.verify_installed_health("upd_mod")[0].installed_version == "v1.0.0"

        # 2. Rollback on hostile v2 ZIP containing blocked .exe member -> v1 intact!
        url_evil = "https://objects.githubusercontent.com/bucket/evil.zip"
        dl_evil = ModDownloader(
            cat,
            staging_root=staging,
            fetcher=_ScriptedModFetcher(
                {
                    entry.release_api_url: HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {
                                "tag_name": "v2.0.0-evil",
                                "assets": [
                                    {
                                        "name": "evil.zip",
                                        "browser_download_url": url_evil,
                                        "digest": f"sha256:{sha_evil}",
                                    }
                                ],
                            }
                        ).encode(),
                    ),
                    url_evil: HttpResponseData(200, {}, zip_evil),
                }
            ),
        )
        with pytest.raises(ValueError, match="blocked"):
            asyncio.run(inst.atomic_update_mod("upd_mod", dl_evil))
        assert (game_dir / "orig.ini").read_bytes() == b"V1_INI"
        assert (game_dir / "v1_only.txt").read_bytes() == b"V1_EXTRA"
        assert not (game_dir / "trojan.exe").exists()
        assert inst.verify_installed_health("upd_mod")[0].healthy is True

        # 3. Rollback on manual-exec .exe/.rar/.uf2 release -> NEVER auto-executes, v1 intact!
        url_exe = "https://objects.githubusercontent.com/bucket/Setup.exe"
        exe_bytes = b"MZ_SETUP_BINARY"
        sha_exe = hashlib.sha256(exe_bytes).hexdigest()
        dl_exe = ModDownloader(
            cat,
            staging_root=staging,
            fetcher=_ScriptedModFetcher(
                {
                    entry.release_api_url: HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {
                                "tag_name": "v2.0.0-exe",
                                "assets": [
                                    {
                                        "name": "Setup.exe",
                                        "browser_download_url": url_exe,
                                        "digest": f"sha256:{sha_exe}",
                                    }
                                ],
                            }
                        ).encode(),
                    ),
                    url_exe: HttpResponseData(200, {}, exe_bytes),
                }
            ),
        )
        with pytest.raises(ValueError, match="manual"):
            asyncio.run(inst.atomic_update_mod("upd_mod", dl_exe))
        assert (game_dir / "orig.ini").read_bytes() == b"V1_INI"
        assert (game_dir / "v1_only.txt").read_bytes() == b"V1_EXTRA"

        # 4. Clean upgrade v1 -> v2 preserves original pre-v1 backup!
        url_v2 = "https://objects.githubusercontent.com/bucket/v2.zip"
        dl_v2 = ModDownloader(
            cat,
            staging_root=staging,
            fetcher=_ScriptedModFetcher(
                {
                    entry.release_api_url: HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {
                                "tag_name": "v2.0.0",
                                "assets": [
                                    {
                                        "name": "v2.zip",
                                        "browser_download_url": url_v2,
                                        "digest": f"sha256:{sha_v2}",
                                    }
                                ],
                            }
                        ).encode(),
                    ),
                    url_v2: HttpResponseData(200, {}, zip_v2),
                }
            ),
        )
        rec_v2 = asyncio.run(inst.atomic_update_mod("upd_mod", dl_v2))
        assert rec_v2.version == "v2.0.0"
        assert (game_dir / "orig.ini").read_bytes() == b"V2_INI"
        assert (game_dir / "v2_new.txt").read_bytes() == b"V2_EXTRA"
        assert not (game_dir / "v1_only.txt").exists()

        # Final uninstall restores PRE_MOD_ORIGINAL (not V1_INI!)
        inst.uninstall_mod("upd_mod")
        assert (game_dir / "orig.ini").read_bytes() == b"PRE_MOD_ORIGINAL"
        assert not (game_dir / "v2_new.txt").exists()

        # Updating a non-installed mod raises FileNotFoundError
        with pytest.raises(FileNotFoundError):
            asyncio.run(inst.atomic_update_mod("upd_mod", dl_v2))

    def test_nexus_version_and_health_update_edge_branches(
        self, tmp_path: pathlib.Path
    ) -> None:
        # Nexus download records chosen file version & release_tag
        nx_entry = ModCatalogEntry.model_validate(
            _sample_mod_dict(
                id="nx_ver_mod",
                tier="nexusmods",
                trust="nexus_compliant",
                games=["rdr2"],
                bridge_mode="dsx_udp",
                release_api_url="https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files.json",
                page_url="https://www.nexusmods.com/reddeadredemption2/mods/660",
            )
        )
        nx_zip = _make_zip_bytes({"ps_icons.ini": b"PS5=1"})
        files_url = nx_entry.release_api_url
        link_url = "https://api.nexusmods.com/v1/games/reddeadredemption2/mods/660/files/7/download_link.json"
        cdn_url = "https://cf-files.nexus-cdn.com/660/icons.zip"
        nx_cat = ModCatalog([nx_entry])
        dl_nx = ModDownloader(
            nx_cat,
            staging_root=tmp_path / "nx_stage",
            fetcher=_ScriptedModFetcher(
                {
                    files_url: HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {
                                "files": [
                                    {
                                        "file_id": 7,
                                        "file_name": "RDR2 PS Icons-660-2-1.zip",
                                        "category_name": "MAIN",
                                        "version": "2.1",
                                    }
                                ]
                            }
                        ).encode(),
                    ),
                    link_url: HttpResponseData(200, {}, json.dumps([{"URI": cdn_url}]).encode()),
                    cdn_url: HttpResponseData(200, {}, nx_zip),
                }
            ),
        )
        staged_nx = asyncio.run(dl_nx.download_mod("nx_ver_mod", nexus_api_key="test-key-123"))
        assert staged_nx.version == "2.1" and staged_nx.release_tag == "2.1"

        # Install into game_dir -> verify dsx_udp readiness (False -> True), unknown mod_id -> []
        game_dir = tmp_path / "NxGame"
        game_dir.mkdir()
        inst = ModInstaller(
            staging_root=tmp_path / "nx_stage", backup_root=tmp_path / "nx_bkp"
        )
        inst.install_staged_zip("nx_ver_mod", game_dir)
        assert inst.verify_installed_health("missing_mod") == []
        h_off = inst.verify_installed_health("nx_ver_mod", catalog=nx_cat, dsx_udp_running=False)[0]
        h_on = inst.verify_installed_health("nx_ver_mod", catalog=nx_cat, dsx_udp_running=True)[0]
        assert h_off.yield_or_dsx_ready is False and h_on.yield_or_dsx_ready is True
        assert h_on.backup_intact is True and h_on.game_id == "rdr2"

        # Mismatched target_game_dir and manual-exec catalog entry fail closed before touching disk
        other_dir = tmp_path / "OtherGame"
        other_dir.mkdir()
        with pytest.raises(ValueError, match="does not match"):
            asyncio.run(inst.atomic_update_mod("nx_ver_mod", dl_nx, target_game_dir=other_dir))

        manual_entry = ModCatalogEntry.model_validate(
            _sample_mod_dict(
                id="nx_ver_mod",
                requires_manual_exec=True,
                asset_type="exe",
            )
        )
        with pytest.raises(ValueError, match="manual"):
            asyncio.run(
                inst.atomic_update_mod("nx_ver_mod", dl_nx, catalog=ModCatalog([manual_entry]))
            )

        # Missing target directory marks all installed files missing without crashing
        (game_dir / "ps_icons.ini").unlink()
        game_dir.rmdir()
        h_gone = inst.verify_installed_health("nx_ver_mod", catalog=nx_cat)[0]
        assert h_gone.healthy is False and h_gone.missing_files_count == 1


@pytest.mark.unit
class TestJudgeSecurityAndRuntimeRegressions:
    """Regression oracles for all wave1-judge-1 (#267) and wave1-judge-2 (#268) findings."""

    @allow_mock("WAIVER-033")
    def test_scan_dir_blocks_ancestors_appdata_special_dirs_and_caps_32_roots(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_home = tmp_path / "FakeUsers" / "PlayerOne"
        fake_appdata = fake_home / "AppData"
        fake_roaming = fake_appdata / "Roaming"
        fake_local = fake_appdata / "Local"
        fake_programs = fake_local / "Programs"
        fake_ms = fake_local / "Microsoft"
        fake_pkgs = fake_local / "Packages"
        fake_games = fake_home / "Games"
        for d in (
            fake_roaming, fake_local, fake_programs, fake_ms, fake_pkgs, fake_games
        ):
            d.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.setenv("APPDATA", str(fake_roaming))
        monkeypatch.setenv("LOCALAPPDATA", str(fake_local))

        for blocked in (
            fake_home.parent,  # Users ancestor
            fake_home,  # USERPROFILE exact
            fake_appdata,  # AppData ancestor of APPDATA/LOCALAPPDATA
            fake_roaming,
            fake_local,
            fake_programs,
            fake_ms,
            fake_pkgs,
            r"C:\Users",
            r"C:\$Recycle.Bin",
            r"C:\System Volume Information",
            r"C:\Recovery",
            r"C:\Boot",
            str(fake_games) + "\u2028",
            str(fake_games) + "\u2029",
            str(fake_games) + "\u202e",
        ):
            with pytest.raises(ValueError):
                validate_safe_scan_dir(blocked)

        # USERPROFILE\Games stays allowed!
        assert validate_safe_scan_dir(fake_games) == fake_games.resolve()

        # Bare string/Path rejected; >32 roots capped at MAX_CUSTOM_SCAN_DIRS
        with pytest.raises(ValueError, match="sequence"):
            scan_custom_dirs(str(fake_games))
        with pytest.raises(ValueError, match="sequence"):
            scan_custom_dirs(fake_games)  # type: ignore[arg-type]

        dirs33: list[pathlib.Path] = []
        for idx in range(MAX_CUSTOM_SCAN_DIRS + 1):
            d = tmp_path / f"Root_{idx:02d}"
            d.mkdir()
            dirs33.append(d)
        (dirs33[-1] / "RDR2.exe").write_bytes(b"MZ")
        assert scan_custom_dirs(dirs33) == []

    @allow_mock("WAIVER-033")
    def test_scan_custom_dirs_direntry_oserror_and_launcher_dedup(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        custom_root = tmp_path / "CustomRoot"
        good_dir = custom_root / "z_game"
        bad_dir = custom_root / "a_locked"
        good_dir.mkdir(parents=True)
        bad_dir.mkdir(parents=True)
        (good_dir / "RDR2.exe").write_bytes(b"MZ")

        orig_scandir = os.scandir

        class _FlakyEntry:
            def __init__(self, real: os.DirEntry[str], fail: bool) -> None:
                self._real = real
                self._fail = fail
                self.name = real.name
                self.path = real.path

            def is_file(self, *, follow_symlinks: bool = True) -> bool:
                if self._fail:
                    raise PermissionError("entry denied")
                return self._real.is_file(follow_symlinks=follow_symlinks)

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                if self._fail:
                    raise PermissionError("entry denied")
                return self._real.is_dir(follow_symlinks=follow_symlinks)

        class _WrapScandir:
            def __init__(self, path: Any) -> None:
                self._cm = orig_scandir(path)

            def __enter__(self) -> list[Any]:
                raw = list(self._cm.__enter__())
                return [_FlakyEntry(e, e.name == "a_locked") for e in raw]

            def __exit__(self, *a: Any) -> None:
                self._cm.__exit__(*a)

        monkeypatch.setattr(os, "scandir", lambda p: _WrapScandir(p))
        found = scan_custom_dirs([custom_root])
        monkeypatch.undo()
        assert [g.game_id for g in found] == ["rdr2"]

        # Same game in GOG and Custom -> deduplicated with GOG priority
        gog_dir = tmp_path / "GogRdr2"
        gog_dir.mkdir()
        (gog_dir / "RDR2.exe").write_bytes(b"MZ")
        merged = scan_installed_games(
            steam_roots=[], epic_manifests_dir=tmp_path / "no_epic", rockstar_folders={},
            xbox_roots=[], gog_dirs=[gog_dir], ubisoft_dirs=[], ea_dirs=[],
            heroic_files=[], battlenet_dirs=[], user_scan_dirs=[custom_root],
        )
        assert [(g.game_id, g.launcher) for g in merged] == [("rdr2", "gog")]

    @allow_mock("WAIVER-033")
    def test_user_scan_dirs_default_parity_and_deleted_folder_removal(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge import paths as paths_mod

        monkeypatch.setenv(paths_mod.ENV_DATA_DIR, str(tmp_path / "appdata"))
        usb_dir = tmp_path / "USB_Games"
        keep_dir = tmp_path / "Keep_Games"
        usb_dir.mkdir()
        keep_dir.mkdir()

        # Standalone helpers and CatalogManager share the exact same default catalogs dir!
        add_user_scan_dir(usb_dir)
        add_user_scan_dir(keep_dir)
        mgr = CatalogManager()
        assert mgr.list_user_scan_dirs() == load_user_scan_dirs() == [
            str(usb_dir.resolve()), str(keep_dir.resolve())
        ]

        # Delete/unplug USB_Games -> remove_user_scan_dir cleanly unsticks it from JSON on disk!
        usb_dir.rmdir()
        assert load_user_scan_dirs() == [str(keep_dir.resolve())]
        updated = remove_user_scan_dir(usb_dir)
        assert updated == [str(keep_dir.resolve())]
        raw_on_disk = json.loads(
            (paths_mod.default_catalogs_dir() / "user_scan_dirs.json").read_text(encoding="utf-8")
        )
        assert raw_on_disk == [str(keep_dir.resolve())]

    def test_nexus_matcher_rejects_version_false_positives_ambiguity_and_bidi(self) -> None:
        cat = ModCatalog()
        for false_pos in (
            "OtherMod-99999-1-104-1700000000.zip",
            "SkyUI-12604-5-2-660.zip",
            "DualSense-660-4156-1-0.zip",
            "-660-1-0.zip",
            "   -660-1-0.zip",
            "RDR2\ud800Icons-660-1-0.zip",
            "RDR2\u202eIcons-660-1-0.zip",
            "RDR2\u2028Icons-660-1-0.zip",
            "RDR2\u2029Icons-660-1-0.zip",
        ):
            assert match_nexus_mod_id_from_filename(false_pos, cat) is None, false_pos

        assert match_nexus_mod_id_from_filename("RDR2-660-1-2.zip", cat) == "nexus_rdr2_ps_icons"
        assert match_nexus_mod_id_from_filename(
            "Spider-Man Icons-660-1-0a-1700000000.zip", cat
        ) == "nexus_rdr2_ps_icons"

    @allow_mock("WAIVER-033")
    def test_verify_health_per_mod_resilience_and_atomic_update_hardening(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: Any
    ) -> None:
        staging = tmp_path / "staging"
        backups = tmp_path / "backups"
        game_dir = tmp_path / "Games" / "Resilient"
        game_dir.mkdir(parents=True)
        (game_dir / "orig.ini").write_bytes(b"ORIG")

        zip_v1 = _make_zip_bytes({"orig.ini": b"MOD_V1", "mod.asi": b"ASI"})
        sha_v1 = hashlib.sha256(zip_v1).hexdigest()
        entry = ModCatalogEntry.model_validate(
            _sample_mod_dict(
                id="good_mod",
                release_api_url="https://api.github.com/repos/owner/pnp-demo/releases/latest",
                page_url="https://github.com/owner/pnp-demo/releases",
            )
        )
        cat = ModCatalog([entry])
        inst = ModInstaller(staging_root=staging, backup_root=backups)
        inst.stage_local_zip("good_mod", "v1.zip", zip_v1)
        inst.install_staged_zip("good_mod", game_dir, version="v1.0.0", game_id="rdr2")

        # Sibling corrupt manifest, tampered mod_id, and empty file-list never crash batch!
        (backups / "corrupt_mod").mkdir()
        (backups / "corrupt_mod" / "install_manifest.json").write_text("{broken", encoding="utf-8")
        (backups / "tampered_mod").mkdir()
        (backups / "tampered_mod" / "install_manifest.json").write_text(
            json.dumps(
                {
                    "mod_id": "OTHER_MOD", "target_dir": str(game_dir),
                    "created_files": ["mod.asi"], "backed_up_files": [],
                }
            ),
            encoding="utf-8",
        )
        (backups / "empty_mod").mkdir()
        (backups / "empty_mod" / "install_manifest.json").write_text(
            json.dumps(
                {
                    "mod_id": "empty_mod", "target_dir": str(game_dir),
                    "created_files": [], "backed_up_files": [],
                }
            ),
            encoding="utf-8",
        )
        batch = {h.mod_id: h for h in inst.verify_installed_health(catalog=cat)}
        assert batch["good_mod"].healthy is True
        assert batch["corrupt_mod"].healthy is False and batch["corrupt_mod"].backup_intact is False
        assert batch["tampered_mod"].healthy is False
        assert batch["empty_mod"].healthy is False

        # Mismatched downloader staging_root fails closed BEFORE touching disk
        dl_wrong = ModDownloader(
            cat, staging_root=tmp_path / "other_stage", fetcher=_ScriptedModFetcher({})
        )
        with pytest.raises(ValueError, match="staging_root"):
            asyncio.run(inst.atomic_update_mod("good_mod", dl_wrong))
        assert (game_dir / "orig.ini").read_bytes() == b"MOD_V1"

        # Tampered mod_id rejected by atomic_update_mod
        dl_ok = ModDownloader(
            cat, staging_root=staging,
            fetcher=_ScriptedModFetcher({entry.release_api_url: HttpResponseData(500, {}, b"err")}),
        )
        with pytest.raises(ValueError, match="mod_id mismatch"):
            asyncio.run(inst.atomic_update_mod("tampered_mod", dl_ok))

        # CJ-32 download-first: HTTP 500 aborts BEFORE touching working v1 mod (no rollback needed)
        with pytest.raises(OSError, match="HTTP 500"):
            asyncio.run(inst.atomic_update_mod("good_mod", dl_ok))
        assert (game_dir / "orig.ini").read_bytes() == b"MOD_V1"
        assert list(backups.glob(".update_tx_good_mod_*")) == []

        # Post-download swap failure + Rollback PermissionError preserves tx_dir & scrubs host path!
        zip_v2 = _make_zip_bytes({"orig.ini": b"MOD_V2", "mod.asi": b"ASI2"})
        dl_url = "https://github.com/owner/pnp-demo/releases/download/v2.0/mod.zip"
        dl_swap = ModDownloader(
            cat,
            staging_root=staging,
            fetcher=_ScriptedModFetcher(
                {
                    entry.release_api_url: HttpResponseData(
                        200,
                        {},
                        json.dumps(
                            {
                                "tag_name": "v2.0.0",
                                "assets": [{
                                    "name": "mod.zip",
                                    "browser_download_url": dl_url,
                                    "digest": f"sha256:{hashlib.sha256(zip_v2).hexdigest()}",
                                }],
                            }
                        ).encode("utf-8"),
                    ),
                    dl_url: HttpResponseData(200, {}, zip_v2),
                }
            ),
        )

        def _boom_restore(*_a: Any, **_kw: Any) -> None:
            raise PermissionError(rf"denied {tmp_path}\SecretPath\locked")

        def _boom_install(*_a: Any, **_kw: Any) -> Any:
            raise OSError("swap disk full")

        monkeypatch.setattr(inst, "_restore_update_snapshot", _boom_restore)
        monkeypatch.setattr(inst, "install_staged_zip", _boom_install)
        with caplog.at_level("ERROR"), pytest.raises(OSError, match="swap disk full"):
            asyncio.run(inst.atomic_update_mod("good_mod", dl_swap))
        monkeypatch.undo()
        tx_dirs = list(backups.glob(".update_tx_good_mod_*"))
        assert len(tx_dirs) == 1, "Failed rollback MUST preserve tx_dir backup!"
        assert "SecretPath" not in caplog.text
        assert sha_v1  # sanity check

    @allow_mock("WAIVER-033")
    def test_concurrent_uninstall_no_resurrection_and_symlink_guards(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.mods.installer import (
            _check_backup_files_intact,
            _copy_regular_tree_safe,
            _count_missing_installed_files,
        )

        staging = tmp_path / "st"
        backups = tmp_path / "bkp"
        game_dir = tmp_path / "Games" / "RaceGame"
        game_dir.mkdir(parents=True)
        (game_dir / "orig.ini").write_bytes(b"ORIG")
        entry = ModCatalogEntry.model_validate(_sample_mod_dict(id="race_mod"))
        cat = ModCatalog([entry])
        inst = ModInstaller(staging_root=staging, backup_root=backups)
        inst.stage_local_zip("race_mod", "v1.zip", _make_zip_bytes({"orig.ini": b"MOD_V1"}))
        inst.install_staged_zip("race_mod", game_dir, version="v1.0.0")

        # Concurrent uninstall before update -> FileNotFoundError, NO resurrection
        inst.uninstall_mod("race_mod")
        dl = ModDownloader(cat, staging_root=staging, fetcher=_ScriptedModFetcher({}))
        with pytest.raises(FileNotFoundError):
            asyncio.run(inst.atomic_update_mod("race_mod", dl))
        assert (game_dir / "orig.ini").read_bytes() == b"ORIG"
        assert not (backups / "race_mod" / "install_manifest.json").exists()

        # Re-install; missing backup file fails prevalidation BEFORE mutating disk
        inst.install_staged_zip("race_mod", game_dir, version="v1.0.0")
        (backups / "race_mod" / "files" / "orig.ini").unlink()
        with pytest.raises(FileNotFoundError):
            asyncio.run(inst.atomic_update_mod("race_mod", dl))
        assert list(backups.glob(".update_tx_*")) == []
        assert (game_dir / "orig.ini").read_bytes() == b"MOD_V1"

        # Symlink/junction guards on copy/backup/missing helpers
        outside = tmp_path / "outside_dir"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"SECRET")
        junc = tmp_path / "junc_dir"
        if _create_link_or_junction(junc, outside):
            with pytest.raises(ValueError, match="symlink or junction"):
                _copy_regular_tree_safe(junc, tmp_path / "dst1")
            src_with_junc = tmp_path / "src_junc"
            src_with_junc.mkdir()
            _create_link_or_junction(src_with_junc / "sub", outside)
            with pytest.raises(ValueError, match="symlink or junction"):
                _copy_regular_tree_safe(src_with_junc, tmp_path / "dst2")
            assert _check_backup_files_intact(junc, ["secret.txt"]) is False
            # Target file replaced by directory -> counted as missing
            (game_dir / "orig.ini").unlink()
            (game_dir / "orig.ini").mkdir()
            assert _count_missing_installed_files(game_dir.resolve(), ["orig.ini"]) == 1

        # verify_installed_health skips backup entries whose resolve() raises OSError
        orig_resolve = pathlib.Path.resolve

        def _flaky_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
            if "race_mod" in str(self):
                raise OSError("resolve failed")
            return orig_resolve(self, strict=strict)

        monkeypatch.setattr(pathlib.Path, "resolve", _flaky_resolve)
        assert inst.verify_installed_health() == []
        assert inst.verify_installed_health("race_mod") == []

    def test_catalog_sync_scan_dir_and_validation_edges(
        self, tmp_path: pathlib.Path
    ) -> None:
        from dualsense_bridge.core.catalog_sync import (
            _parse_buyers_guide,
            _parse_games_list,
            _parse_mods_list,
            _validate_sync_netloc,
        )

        # Duplicate valid dirs in persisted JSON deduped on load
        d1 = tmp_path / "GamesA"
        d1.mkdir()
        data_dir = tmp_path / "cat_data"
        data_dir.mkdir()
        (data_dir / "user_scan_dirs.json").write_text(
            json.dumps([str(d1), str(d1).upper()]), encoding="utf-8"
        )
        assert load_user_scan_dirs(data_dir=data_dir) == [str(d1.resolve())]

        # remove_user_scan_dir refuses symlink/junction data_dir
        junc_data = tmp_path / "junc_cat_data"
        if _create_link_or_junction(junc_data, data_dir):
            with pytest.raises(ValueError, match="symlink or junction"):
                remove_user_scan_dir(d1, data_dir=junc_data)

        # CatalogManager.upsert_user_mod updates existing user mod in place
        mgr = CatalogManager(catalogs_dir=data_dir)
        payload = _sample_mod_dict(id="user_mod_upd", version="1.0.0", requires=["dep_a"])
        mgr.upsert_user_mod(payload)
        updated = mgr.upsert_user_mod({**payload, "version": "1.1.0"})
        assert updated["version"] == "1.1.0"

        # Validation fail-closed edges in catalog_sync
        _validate_sync_netloc("raw.githubusercontent.com:443")
        with pytest.raises(ValueError, match="empty host"):
            _validate_sync_netloc("")
        with pytest.raises(ValueError, match="JSON array"):
            _parse_games_list({}, require_non_empty=False)
        with pytest.raises(ValueError, match="not be empty"):
            _parse_games_list([], require_non_empty=True)
        with pytest.raises(ValueError, match="not be empty"):
            _parse_mods_list([], require_non_empty=True)
        with pytest.raises(ValueError, match="JSON object"):
            _parse_buyers_guide([])
        with pytest.raises(ValueError, match="connection_plans"):
            _parse_buyers_guide({"revisions": [{"id": "r1"}], "connection_plans": []})

    @allow_mock("WAIVER-033")
    def test_game_scanner_path_xml_and_registry_defensive_edges(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.core import game_scanner as gs

        # Env resolution control char, OSError, missing exact env, USERPROFILE/.ssh, POSIX root
        monkeypatch.setenv("DSB_TEST_CTRL", "C:\\bad\ndir")
        assert gs._resolve_env_path("DSB_TEST_CTRL") is None
        orig_resolve = pathlib.Path.resolve
        monkeypatch.setattr(
            pathlib.Path, "resolve", lambda self, strict=False: (_ for _ in ()).throw(OSError("e"))
        )
        assert gs._resolve_env_path("WINDIR") is None
        monkeypatch.setattr(pathlib.Path, "resolve", orig_resolve)

        fake_home = tmp_path / "home"
        ssh_dir = fake_home / ".ssh"
        ssh_dir.mkdir(parents=True)
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.delenv("LOCALAPPDATA", raising=False)
        monkeypatch.delenv("APPDATA", raising=False)
        assert gs._is_protected_env_root(ssh_dir.resolve()) is True
        assert gs._is_protected_scan_root(pathlib.PurePosixPath("/etc/passwd")) is True  # type: ignore[arg-type]

        with pytest.raises(ValueError, match="path string"):
            validate_safe_scan_dir(123)  # type: ignore[arg-type]
        monkeypatch.setattr(
            pathlib.Path, "exists", lambda self: (_ for _ in ()).throw(OSError("stat"))
        )
        with pytest.raises(ValueError, match="not accessible"):
            validate_safe_scan_dir(tmp_path / "probe")
        monkeypatch.undo()

        # Exe basename, XML attrs/comments, non-win32 registry guards
        assert gs._extract_safe_exe_basename("a\nb.exe") is None
        assert gs._extract_safe_exe_basename("../evil.exe") is None
        assert gs._parse_xml_tag_attrs('Executable Name = "a.exe" bad=unq tail="unterm') == {
            "name": "a.exe"
        }
        assert gs._parse_xbox_game_config_exes("<!-- open") == []
        assert gs._parse_xbox_game_config_exes("<Executable Name='a.exe'") == []
        monkeypatch.setattr(sys, "platform", "linux")
        assert gs._iter_hklm_subkey_names(r"SOFTWARE\Missing") == []
        assert gs._query_hklm_values(r"SOFTWARE\Missing", ("x",)) == {}
        monkeypatch.undo()
        assert gs._query_hklm_values(r"SOFTWARE\__NonExistent_DSB_Key__", ("x",)) == {}

    @allow_mock("WAIVER-033")
    def test_game_scanner_launcher_fallback_edges(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.core import game_detector as gd
        from dualsense_bridge.core import game_scanner as gs

        cat = (
            gd.GameMetadata(
                game_id="alpha_game",
                title="Alpha Game",
                exe_names=("alpha.exe",),
                category="Action",
                native_dualsense_usb=True,
                native_dualsense_bt=False,
                notes="test",
                passthrough_mode="native_usb_yield",
                profile_id="default",
            ),
        )
        empty_dir = tmp_path / "EmptyGame"
        empty_dir.mkdir()
        game_dir = tmp_path / "XboxGame"
        content_dir = game_dir / "Content"
        content_dir.mkdir(parents=True)
        (content_dir / "alpha.exe").write_bytes(b"MZ")
        (content_dir / "MicrosoftGame.config").write_bytes(b"\xff\xfe" * 20)

        # Xbox nonexistent root, unreadable config fallback, content.resolve OSError
        assert len(scan_xbox_games(cat, xbox_roots=[tmp_path / "nope", game_dir])) == 1
        orig_resolve = pathlib.Path.resolve
        monkeypatch.setattr(
            pathlib.Path, "resolve", lambda self, strict=False: (_ for _ in ()).throw(OSError("r"))
        )
        assert gs._resolve_xbox_content_dir(game_dir) == game_dir
        monkeypatch.setattr(pathlib.Path, "resolve", orig_resolve)

        # GOG invalid/non-list/non-dict playTasks, nonexistent & unmatched dirs
        gog_dir = tmp_path / "GogOdd"
        gog_dir.mkdir()
        (gog_dir / "goggame-1.info").write_text('{"playTasks": "bad"}', encoding="utf-8")
        (gog_dir / "goggame-2.info").write_text(
            '{"playTasks": [123, {"path": "readme.txt"}, {"path": "alpha.exe"}]}',
            encoding="utf-8",
        )
        assert len(scan_gog_games(cat, gog_dirs=[tmp_path / "missing", empty_dir, gog_dir])) == 1

        # Generic launcher scanner & Heroic invalid paths/types/env
        assert scan_ubisoft_games(cat, ubisoft_dirs=[tmp_path / "missing", empty_dir]) == []
        monkeypatch.delenv("APPDATA", raising=False)
        monkeypatch.delenv("USERPROFILE", raising=False)
        assert gs._default_heroic_installed_files() == []
        assert gs._iter_heroic_records(123) == []
        h_file = tmp_path / "installed.json"
        h_file.write_text(
            json.dumps([
                {"install_path": str(tmp_path / "missing"), "executable": "alpha.exe"},
                {"install_path": str(empty_dir), "executable": "unknown.exe"},
            ]),
            encoding="utf-8",
        )
        assert scan_heroic_games(cat, heroic_files=[h_file]) == []

        # _step_custom_scan_dir scandir OSError & duplicate exe across dirs
        c_root = tmp_path / "CustomDup"
        (c_root / "A").mkdir(parents=True)
        (c_root / "B").mkdir(parents=True)
        (c_root / "A" / "alpha.exe").write_bytes(b"MZ")
        (c_root / "B" / "alpha.exe").write_bytes(b"MZ")
        assert len(scan_custom_dirs([c_root], cat)) == 1
        monkeypatch.setattr(os, "scandir", lambda _p: (_ for _ in ()).throw(OSError("perm")))
        assert scan_custom_dirs([c_root], cat) == []

    @allow_mock("WAIVER-033")
    def test_installer_health_and_update_manifest_edges(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.mods import installer as mod_inst

        staging = tmp_path / "st"
        backups = tmp_path / "bkp"
        inst = ModInstaller(staging_root=staging, backup_root=backups)
        # Missing backup_root returns empty health list
        assert inst.verify_installed_health() == []

        game_dir = tmp_path / "Games" / "HealthEdge"
        game_dir.mkdir(parents=True)
        (game_dir / "orig.ini").write_bytes(b"ORIG")
        entry = ModCatalogEntry.model_validate(_sample_mod_dict(id="edge_mod"))
        cat = ModCatalog([entry])
        z1 = _make_zip_bytes({"orig.ini": b"V1"})
        z2 = _make_zip_bytes({"orig.ini": b"V2"})
        z2_sha = hashlib.sha256(z2).hexdigest()
        inst.stage_local_zip("edge_mod", "v1.zip", z1)
        inst.install_staged_zip("edge_mod", game_dir, version="v1.0")

        # Junction backup subdir skipped by verify_installed_health
        outside_bkp = tmp_path / "out_bkp"
        outside_bkp.mkdir()
        (outside_bkp / "install_manifest.json").write_text("{}", encoding="utf-8")
        junc_mod = backups / "junc_mod"
        if _create_link_or_junction(junc_mod, outside_bkp):
            ids = [s.mod_id for s in inst.verify_installed_health()]
            assert "junc_mod" not in ids and "edge_mod" in ids

        # Corrupt target_dir / symlink manifest rejected by uninstall & update
        bad_dir = backups / "bad_mf"
        bad_dir.mkdir(parents=True)
        (bad_dir / "install_manifest.json").write_text(
            json.dumps({"mod_id": "bad_mf", "target_dir": 123, "created_files": []}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="Corrupt install manifest"):
            inst.uninstall_mod("bad_mf")
        dl = ModDownloader(cat, staging_root=staging, fetcher=_ScriptedModFetcher({}))
        with pytest.raises(ValueError, match="Corrupt install manifest"):
            asyncio.run(inst.atomic_update_mod("bad_mf", dl))

        # Symlink manifest guard in uninstall_mod & _validate_update_manifest
        monkeypatch.setattr(mod_inst, "_is_symlink_or_junction", lambda _p: True)
        with pytest.raises(ValueError, match="symlink/junction"):
            inst.uninstall_mod("edge_mod")
        with pytest.raises(ValueError, match="symlink/junction"):
            inst._validate_update_manifest("edge_mod", None)
        monkeypatch.undo()

        # _assert_auto_updatable unknown mod_id -> allowed; valid zip -> allowed
        ModInstaller._assert_auto_updatable("not_in_cat", cat)
        ModInstaller._assert_auto_updatable("edge_mod", cat)

        # Explicit matching target_game_dir + second update reuses cached asyncio.Lock
        rel_url = entry.release_api_url
        dl_url = "https://github.com/tester/repo/releases/download/v2.0/mod.zip"
        fetcher = _ScriptedModFetcher({
            rel_url: HttpResponseData(
                200, {}, json.dumps({
                    "tag_name": "v2.0",
                    "assets": [{
                        "name": "mod.zip",
                        "browser_download_url": dl_url,
                        "digest": f"sha256:{z2_sha}",
                    }],
                }).encode("utf-8"),
            ),
            dl_url: HttpResponseData(200, {}, z2),
        })
        dl_ok = ModDownloader(cat, staging_root=staging, fetcher=fetcher)
        # Also remove old staging dir so had_staging=False branch is exercised
        import shutil

        shutil.rmtree(staging / "edge_mod")
        rec1 = asyncio.run(
            inst.atomic_update_mod("edge_mod", dl_ok, target_game_dir=game_dir, catalog=cat)
        )
        assert rec1.zip_sha256 == z2_sha
        rec2 = asyncio.run(inst.atomic_update_mod("edge_mod", dl_ok, target_game_dir=game_dir))
        assert rec2.zip_sha256 == z2_sha

    @allow_mock("WAIVER-033")
    def test_installer_update_mid_uninstall_rollback_edges(
        self,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        import dataclasses
        import shutil

        from dualsense_bridge.mods import installer as mod_inst

        staging = tmp_path / "st"
        backups = tmp_path / "bkp"
        game_dir = tmp_path / "Games" / "MidFail"
        game_dir.mkdir(parents=True)
        (game_dir / "orig.ini").write_bytes(b"ORIG")
        entry = ModCatalogEntry.model_validate(_sample_mod_dict(id="mid_mod"))
        cat = ModCatalog([entry])
        inst = ModInstaller(staging_root=staging, backup_root=backups)
        z1 = _make_zip_bytes({"orig.ini": b"V1", "new.txt": b"NEW"})
        inst.stage_local_zip("mid_mod", "v1.zip", z1)
        inst.install_staged_zip("mid_mod", game_dir, version="v1.0")
        shutil.rmtree(staging / "mid_mod")  # test had_staging=False + missing stage_dir restore

        # 1) _rollback_changes fails mid-uninstall -> _try_restore_locked restores cleanly
        def _fail_rollback(*_a: Any, **_kw: Any) -> tuple[int, int]:
            (game_dir / "new.txt").unlink()
            raise OSError("disk busy during uninstall")

        monkeypatch.setattr(mod_inst, "_rollback_changes", _fail_rollback)
        with pytest.raises(OSError, match="disk busy"):
            inst._snapshot_and_uninstall_for_update("mid_mod", None, cat)
        assert (game_dir / "new.txt").read_bytes() == b"NEW"
        assert list(backups.glob(".update_tx_*")) == []

        # 2) _rollback_changes fails AND _restore_update_snapshot_locked fails -> preserves tx_dir
        monkeypatch.setattr(
            inst,
            "_restore_update_snapshot_locked",
            lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("locked")),
        )
        with caplog.at_level("ERROR"), pytest.raises(OSError, match="disk busy"):
            inst._snapshot_and_uninstall_for_update("mid_mod", None, cat)
        tx_left = list(backups.glob(".update_tx_mid_mod_*"))
        assert len(tx_left) == 1
        monkeypatch.undo()

        # 3) _restore_update_snapshot_locked symlink guard + absent snap file + existing backup
        tx_dir = tx_left[0]
        inst._restore_update_snapshot_locked(
            "mid_mod", game_dir, tx_dir, ["orig.ini", "missing_in_snap.txt"], False
        )
        assert (game_dir / "orig.ini").read_bytes() == b"V1"
        junc_tgt = tmp_path / "junc_tgt"
        if _create_link_or_junction(junc_tgt, game_dir):
            with pytest.raises(ValueError, match="symlink or junction"):
                inst._restore_update_snapshot_locked("mid_mod", junc_tgt, tx_dir, [], False)
        shutil.rmtree(tx_dir)

        # 4) _shielded_restore_update returns False on BaseException
        def _boom_shield(coro: Any) -> Any:
            if hasattr(coro, "close"):
                coro.close()
            raise RuntimeError("shield fail")

        monkeypatch.setattr(asyncio, "shield", _boom_shield)
        assert (
            asyncio.run(inst._shielded_restore_update("mid_mod", game_dir, tmp_path, [], False))
            is False
        )
        monkeypatch.undo()

        # 5) Defensive post-install zip_sha256 mismatch triggers rollback
        z2 = _make_zip_bytes({"orig.ini": b"V2"})
        rel_url = entry.release_api_url
        dl_url = "https://github.com/tester/repo/releases/download/v2.0/mod.zip"
        fetcher = _ScriptedModFetcher({
            rel_url: HttpResponseData(
                200, {}, json.dumps({
                    "tag_name": "v2.0",
                    "assets": [{
                        "name": "mod.zip",
                        "browser_download_url": dl_url,
                        "digest": f"sha256:{hashlib.sha256(z2).hexdigest()}",
                    }],
                }).encode("utf-8"),
            ),
            dl_url: HttpResponseData(200, {}, z2),
        })
        dl_ok = ModDownloader(cat, staging_root=staging, fetcher=fetcher)
        orig_install = inst.install_staged_zip

        def _bad_sha_install(*a: Any, **kw: Any) -> mod_inst.InstalledModRecord:
            rec = orig_install(*a, **kw)
            return dataclasses.replace(rec, zip_sha256="0" * 64)

        monkeypatch.setattr(inst, "install_staged_zip", _bad_sha_install)
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            asyncio.run(inst.atomic_update_mod("mid_mod", dl_ok))
        assert (game_dir / "orig.ini").read_bytes() == b"V1"









