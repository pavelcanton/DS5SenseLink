"""Read-only local Steam / Epic / Rockstar installed game scanner (Layer 3).

STRICT SAFETY GUARANTEE:
- Strictly read-only inspection of Steam VDF/ACF, Epic .item manifests, and Rockstar registry.
- NEVER modifies, deletes, or writes inside any game directory.
"""

from __future__ import annotations

import json
import logging
import pathlib
import re
import sys
from dataclasses import asdict, dataclass
from typing import Literal

from dualsense_bridge.core.game_detector import GAME_CATALOG, GameMetadata

logger = logging.getLogger(__name__)

LauncherKind = Literal["steam", "epic", "rockstar"]

_VDF_KV_RE = re.compile(r'"((?:\\.|[^"\\])+)"\s+"((?:\\.|[^"\\])*)"')
_VDF_UNESCAPE_RE = re.compile(r'\\(["\\])')
MAX_MANIFEST_BYTES: int = 4 * 1024 * 1024  # 4 MiB read cap for VDF/ACF/Epic manifests
_DEFAULT_EPIC_MANIFEST_DIR = pathlib.Path(
    r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests"
)
_ROCKSTAR_REG_KEYS: tuple[tuple[str, str], ...] = (
    (r"SOFTWARE\WOW6432Node\Rockstar Games\Red Dead Redemption 2", "rdr2"),
    (r"SOFTWARE\Rockstar Games\Red Dead Redemption 2", "rdr2"),
    (r"SOFTWARE\WOW6432Node\Rockstar Games\Grand Theft Auto V", "gta5_legacy"),
    (r"SOFTWARE\WOW6432Node\Rockstar Games\GTAV Enhanced", "gta5_enhanced"),
)


@dataclass(frozen=True, slots=True)
class InstalledGame:
    """Read-only record of a locally installed catalog game."""

    game_id: str
    title: str
    launcher: LauncherKind
    install_dir: str
    exe_found: str | None = None
    recommended_mods: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["recommended_mods"] = list(self.recommended_mods)
        return data


_EXE_SUBPATH_PATTERNS: tuple[str, ...] = (
    "*/{exe}",
    "bin/*/{exe}",
    "Bin/*/{exe}",
    "*/Binaries/Win64/{exe}",
    "*/*/Win64/{exe}",
)


def _find_matching_exe(install_dir: pathlib.Path, exe_names: tuple[str, ...]) -> str | None:
    if not install_dir.exists() or not install_dir.is_dir():
        return None
    for exe in exe_names:
        if (install_dir / exe).is_file():
            return exe
    # Bounded multi-layout check (handles bin/x64, Bin/Win64*, and UE */Binaries/Win64)
    for pattern in _EXE_SUBPATH_PATTERNS:
        for exe in exe_names:
            for candidate in install_dir.glob(pattern.format(exe=exe)):
                if candidate.is_file():
                    return exe
    return None


def _discover_steam_roots() -> list[pathlib.Path]:
    roots: list[pathlib.Path] = []
    if sys.platform == "win32":
        import winreg

        for hive, subkey, val_name in (
            (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
        ):
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    raw_path, _ = winreg.QueryValueEx(key, val_name)
            except OSError as exc:
                logger.debug("Steam registry lookup skipped (%s): %s", subkey, exc)
                continue
            p = _validate_local_abs_dir_str(str(raw_path))
            if p is not None and p.exists() and p not in roots:
                roots.append(p)
    for fallback in (
        pathlib.Path(r"C:\Program Files (x86)\Steam"),
        pathlib.Path(r"C:\Program Files\Steam"),
    ):
        if fallback.exists() and fallback not in roots:
            roots.append(fallback)
    return roots


def _unescape_vdf(value: str) -> str:
    return _VDF_UNESCAPE_RE.sub(r"\1", value)


def _validate_local_abs_dir_str(raw: str) -> pathlib.Path | None:
    """Reject UNC, Windows device prefixes, NUL bytes, and relative paths before any FS stat."""
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned:
        return None
    if cleaned.replace("/", "\\").startswith("\\\\"):
        return None
    candidate = pathlib.Path(cleaned)
    if not candidate.is_absolute():
        return None
    return candidate


def _resolve_local_dir(raw: str) -> pathlib.Path | None:
    """Validate and resolve a local existing directory, blocking UNC/device/relative paths."""
    candidate = _validate_local_abs_dir_str(raw)
    if candidate is None:
        return None
    try:
        if not candidate.exists():
            return None
        resolved = candidate.resolve()
        if str(resolved).replace("/", "\\").startswith("\\\\") or not resolved.is_dir():
            return None
        return resolved
    except (OSError, ValueError):
        return None


def _read_manifest_text(path: pathlib.Path, *, max_bytes: int = MAX_MANIFEST_BYTES) -> str:
    """Read a UTF-8 launcher manifest file with a strict 4 MiB safety cap."""
    if path.stat().st_size > max_bytes:
        raise ValueError(f"Manifest {path.name} exceeds {max_bytes}-byte safety cap")
    text = path.read_text(encoding="utf-8", errors="ignore")
    if len(text.encode("utf-8", errors="ignore")) > max_bytes:
        raise ValueError(f"Manifest {path.name} exceeds {max_bytes}-byte safety cap")
    return text


def _parse_steam_library_dirs(steam_root: pathlib.Path) -> list[pathlib.Path]:
    dirs: list[pathlib.Path] = [steam_root]
    seen_resolved: set[pathlib.Path] = {steam_root.resolve()}
    vdf_path = steam_root / "steamapps" / "libraryfolders.vdf"
    if not vdf_path.is_file():
        return dirs
    try:
        text = _read_manifest_text(vdf_path)
    except (OSError, ValueError) as exc:
        logger.debug("Could not read Steam libraryfolders.vdf at %s: %s", vdf_path, exc)
        return dirs
    for key, val in _VDF_KV_RE.findall(text):
        if key.lower() == "path" and val:
            resolved = _resolve_local_dir(_unescape_vdf(val))
            if resolved is not None and resolved not in seen_resolved:
                seen_resolved.add(resolved)
                dirs.append(resolved)
    return dirs


def _validate_steam_installdir(raw: str) -> pathlib.Path | None:
    """Validate Steam ACF installdir as a safe relative subpath before any FS stat/resolve."""
    if "\x00" in raw or ":" in raw:
        return None
    norm = raw.replace("\\", "/")
    if norm.startswith("/"):
        return None
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    return pathlib.Path(*parts)


def _parse_steam_acf(
    acf: pathlib.Path,
    common_root: pathlib.Path,
    by_appid: dict[int, GameMetadata],
    seen_ids: set[str],
) -> InstalledGame | None:
    try:
        kv = {
            k.lower(): _unescape_vdf(v)
            for k, v in _VDF_KV_RE.findall(_read_manifest_text(acf))
        }
        appid = int(kv.get("appid", "0"))
    except (OSError, ValueError) as exc:
        logger.debug("Skipping unreadable Steam ACF %s: %s", acf.name, exc)
        return None
    game = by_appid.get(appid)
    installdir = kv.get("installdir", "").strip()
    if game is None or not installdir or game.game_id in seen_ids:
        return None
    rel_dir = _validate_steam_installdir(installdir)
    valid_dir = False
    full_dir = common_root
    if rel_dir is not None:
        try:
            full_dir = (common_root / rel_dir).resolve()
            valid_dir = (
                full_dir.is_relative_to(common_root)
                and full_dir != common_root
                and full_dir.is_dir()
            )
        except (OSError, ValueError):
            valid_dir = False
    if not valid_dir:
        logger.warning(
            "Skipping invalid or out-of-root Steam installdir %r in %s", installdir, acf.name
        )
        return None
    seen_ids.add(game.game_id)
    return InstalledGame(
        game_id=game.game_id,
        title=game.title,
        launcher="steam",
        install_dir=str(full_dir),
        exe_found=_find_matching_exe(full_dir, game.exe_names),
        recommended_mods=game.recommended_mods,
    )


def scan_steam_libraries(
    catalog: tuple[GameMetadata, ...] = GAME_CATALOG,
    *,
    steam_roots: list[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan local Steam libraryfolders.vdf & appmanifest_*.acf (strictly read-only)."""
    by_appid = {g.steam_app_id: g for g in catalog if g.steam_app_id is not None}
    roots = _discover_steam_roots() if steam_roots is None else steam_roots
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()

    for root in roots:
        for lib_dir in _parse_steam_library_dirs(root):
            steamapps = lib_dir / "steamapps"
            if not steamapps.is_dir():
                continue
            common_root = (steamapps / "common").resolve()
            for acf in sorted(steamapps.glob("appmanifest_*.acf")):
                item = _parse_steam_acf(acf, common_root, by_appid, seen_ids)
                if item is not None:
                    found.append(item)
    return found


def _parse_epic_item(
    item_file: pathlib.Path,
    catalog: tuple[GameMetadata, ...],
    by_exe: dict[str, GameMetadata],
    seen_ids: set[str],
) -> InstalledGame | None:
    try:
        data = json.loads(_read_manifest_text(item_file))
    except (OSError, ValueError, RecursionError) as exc:
        logger.debug("Skipping unreadable Epic manifest %s: %s", item_file.name, exc)
        return None
    if not isinstance(data, dict):
        logger.warning("Skipping non-object Epic manifest %s", item_file.name)
        return None
    raw_loc = data.get("InstallLocation")
    loc_path = _resolve_local_dir(raw_loc) if isinstance(raw_loc, str) else None
    if loc_path is None:
        return None
    raw_launch = data.get("LaunchExecutable")
    launch_exe = (
        pathlib.Path(raw_launch).name.lower()
        if isinstance(raw_launch, str) and raw_launch.strip()
        else ""
    )
    game = by_exe.get(launch_exe)
    if game is None:
        for candidate_game in catalog:
            if _find_matching_exe(loc_path, candidate_game.exe_names):
                game = candidate_game
                break
    if game is None or game.game_id in seen_ids:
        return None
    seen_ids.add(game.game_id)
    return InstalledGame(
        game_id=game.game_id,
        title=game.title,
        launcher="epic",
        install_dir=str(loc_path),
        exe_found=_find_matching_exe(loc_path, game.exe_names) or (launch_exe or None),
        recommended_mods=game.recommended_mods,
    )


def scan_epic_manifests(
    catalog: tuple[GameMetadata, ...] = GAME_CATALOG,
    *,
    manifests_dir: pathlib.Path | None = None,
) -> list[InstalledGame]:
    """Scan local Epic Games Launcher .item JSON manifests (strictly read-only)."""
    target_dir = _DEFAULT_EPIC_MANIFEST_DIR if manifests_dir is None else manifests_dir
    if not target_dir.is_dir():
        return []
    by_exe = {exe.lower(): g for g in catalog for exe in g.exe_names}
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()
    for item_file in sorted(target_dir.glob("*.item")):
        item = _parse_epic_item(item_file, catalog, by_exe, seen_ids)
        if item is not None:
            found.append(item)
    return found


def _discover_rockstar_folders() -> dict[str, pathlib.Path]:
    folders: dict[str, pathlib.Path] = {}
    if sys.platform != "win32":
        return folders
    import winreg

    for subkey, game_id in _ROCKSTAR_REG_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                folder, _ = winreg.QueryValueEx(key, "InstallFolder")
        except OSError as exc:
            logger.debug("Rockstar registry lookup skipped (%s): %s", subkey, exc)
            continue
        p = _validate_local_abs_dir_str(str(folder))
        if p is not None and p.is_dir():
            folders[game_id] = p
    return folders


def scan_rockstar_installs(
    catalog: tuple[GameMetadata, ...] = GAME_CATALOG,
    *,
    override_folders: dict[str, pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Read Rockstar Games install folders from HKLM registry (strictly read-only)."""
    by_id = {g.game_id: g for g in catalog if g.game_id}
    candidates = (
        dict(override_folders) if override_folders is not None else _discover_rockstar_folders()
    )

    found: list[InstalledGame] = []
    for game_id, folder in candidates.items():
        game = by_id.get(game_id)
        safe_folder = _validate_local_abs_dir_str(str(folder)) if game is not None else None
        if game is None or safe_folder is None or not safe_folder.is_dir():
            continue
        found.append(
            InstalledGame(
                game_id=game.game_id,
                title=game.title,
                launcher="rockstar",
                install_dir=str(safe_folder),
                exe_found=_find_matching_exe(safe_folder, game.exe_names),
                recommended_mods=game.recommended_mods,
            )
        )
    return found


def scan_installed_games(
    catalog: tuple[GameMetadata, ...] = GAME_CATALOG,
    *,
    steam_roots: list[pathlib.Path] | None = None,
    epic_manifests_dir: pathlib.Path | None = None,
    rockstar_folders: dict[str, pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Run read-only Steam, Epic, and Rockstar scans and deduplicate by game_id."""
    merged: dict[str, InstalledGame] = {}
    for entry in (
        scan_steam_libraries(catalog, steam_roots=steam_roots)
        + scan_epic_manifests(catalog, manifests_dir=epic_manifests_dir)
        + scan_rockstar_installs(catalog, override_folders=rockstar_folders)
    ):
        if entry.game_id not in merged:
            merged[entry.game_id] = entry
    return list(merged.values())
