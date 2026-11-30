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
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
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
        assert "nexus_fh5_dsx_104" in all_ids
        assert "tpetsas_dualsensitive" in all_ids
        assert "osyka_inputnext" in cat.get("osyka_inputnext_skyrim_se").requires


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
        assert match_nexus_mod_id_from_filename("Enhanced_DualSense-11463-1-0.zip", cat) == (
            "nexus_cp2077_11463"
        )
        assert match_nexus_mod_id_from_filename("Skyrim SE Triggers-66165-1-3.zip", cat) == (
            "nexus_skyrim_dsx"
        )
        assert match_nexus_mod_id_from_filename("FH5 Adaptive Triggers-104-1-0.zip", cat) == (
            "nexus_fh5_dsx_104"
        )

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


