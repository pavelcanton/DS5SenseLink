"""Read-only local Steam / Epic / Rockstar installed game scanner (Layer 3).

STRICT SAFETY GUARANTEE:
- Strictly read-only inspection of Steam VDF/ACF, Epic .item manifests, and Rockstar registry.
- NEVER modifies, deletes, or writes inside any game directory.
"""

from __future__ import annotations

import logging
import os
import pathlib
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from typing import Literal

from dualsense_bridge.core._runtime._fs_guard import (
    has_reparse_segment,
    has_symlink_or_mount_ancestor,
    is_symlink_or_reparse,
    is_windows_reserved_name,
    loads_strict_json,
    read_bounded_regular_text,
)
from dualsense_bridge.core.game_detector import GAME_CATALOG, GameMetadata

logger = logging.getLogger(__name__)

LauncherKind = Literal["steam", "epic", "rockstar"]

MAX_MANIFEST_BYTES: int = 4 * 1024 * 1024  # 4 MiB read cap for VDF/ACF/Epic manifests
_MAX_LAYOUT_SCAN_DIRS: int = 512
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


_SAFE_SUBPATH_LAYOUTS: tuple[tuple[str, ...], ...] = (
    (),
    ("*",),
    ("bin", "*"),
    ("*", "Binaries", "Win64"),
    ("*", "*", "Win64"),
)


def _list_safe_child_dirs(
    cur: pathlib.Path, segment: str, *, limit: int | None = None
) -> list[pathlib.Path]:
    seg_low = segment.lower()
    out: list[pathlib.Path] = []
    try:
        with os.scandir(cur) as entries:
            for entry in entries:
                if limit is not None and len(out) >= limit:
                    break
                if segment != "*" and entry.name.lower() != seg_low:
                    continue
                child = pathlib.Path(entry.path)
                if entry.is_dir(follow_symlinks=False) and not is_symlink_or_reparse(child):
                    out.append(child)
    except OSError:
        return []
    return out


def _resolve_safe_layout_dirs(
    root: pathlib.Path, segments: tuple[str, ...]
) -> list[pathlib.Path]:
    dirs = [root]
    explored = 0
    for seg in segments:
        nxt: list[pathlib.Path] = []
        for cur in dirs:
            if explored >= _MAX_LAYOUT_SCAN_DIRS:
                break
            remaining = _MAX_LAYOUT_SCAN_DIRS - len(nxt)
            if remaining <= 0:
                break
            explored += 1
            nxt.extend(_list_safe_child_dirs(cur, seg, limit=remaining))
        if not nxt:
            return []
        dirs = nxt
    return dirs[:_MAX_LAYOUT_SCAN_DIRS]


def _find_safe_exe_in_dir(
    leaf_dir: pathlib.Path, wanted_lower: frozenset[str] | dict[str, GameMetadata]
) -> pathlib.Path | None:
    try:
        with os.scandir(leaf_dir) as entries:
            for entry in entries:
                if entry.name.lower() not in wanted_lower:
                    continue
                child = pathlib.Path(entry.path)
                if entry.is_file(follow_symlinks=False) and not is_symlink_or_reparse(child):
                    return child
    except OSError:
        return None
    return None


def _list_safe_dir_files(
    base: pathlib.Path, *, prefix: str = "", suffix: str = ""
) -> list[pathlib.Path]:
    pref_low, suf_low = prefix.lower(), suffix.lower()
    out: list[pathlib.Path] = []
    try:
        with os.scandir(base) as entries:
            for entry in entries:
                low = entry.name.lower()
                if not low.startswith(pref_low) or not low.endswith(suf_low):
                    continue
                child = pathlib.Path(entry.path)
                if entry.is_file(follow_symlinks=False) and not is_symlink_or_reparse(child):
                    out.append(child)
    except OSError:
        return []
    return sorted(out)


def _find_matching_exe(install_dir: pathlib.Path, exe_names: tuple[str, ...]) -> str | None:
    try:
        if is_symlink_or_reparse(install_dir) or not install_dir.is_dir():
            return None
    except OSError:
        return None
    canonical_by_low = {exe.lower(): exe for exe in exe_names}
    wanted = frozenset(canonical_by_low)
    for layout in _SAFE_SUBPATH_LAYOUTS:
        for leaf_dir in _resolve_safe_layout_dirs(install_dir, layout):
            hit = _find_safe_exe_in_dir(leaf_dir, wanted)
            if hit is not None:
                return canonical_by_low[hit.name.lower()]
    return None


def _scan_dir_for_catalog_exe(
    install_dir: pathlib.Path,
    by_exe: dict[str, GameMetadata],
) -> tuple[GameMetadata, str] | None:
    """Scan bounded install_dir layouts via os.scandir, skipping reparse dirs before descent."""
    if is_symlink_or_reparse(install_dir):
        return None
    for layout in _SAFE_SUBPATH_LAYOUTS:
        for leaf_dir in _resolve_safe_layout_dirs(install_dir, layout):
            hit = _find_safe_exe_in_dir(leaf_dir, by_exe)
            if hit is not None:
                low = hit.name.lower()
                game = by_exe[low]
                canonical = next((e for e in game.exe_names if e.lower() == low), hit.name)
                return game, canonical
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
                logger.debug("Steam registry lookup skipped (%s)", type(exc).__name__)
                continue
            p = _resolve_local_dir(str(raw_path))
            if p is not None and p not in roots:
                roots.append(p)
    for fallback in (r"C:\Program Files (x86)\Steam", r"C:\Program Files\Steam"):
        p = _resolve_local_dir(fallback)
        if p is not None and p not in roots:
            roots.append(p)
    return roots


def _read_vdf_quoted(text: str, start: int) -> tuple[str | None, int]:
    """Read one VDF quoted string starting at text[start]=='"' in strict linear O(N)."""
    n = len(text)
    i = start + 1
    parts: list[str] = []
    seg_start = i
    while i < n:
        ch = text[i]
        if ch == '"':
            parts.append(text[seg_start:i])
            return "".join(parts), i + 1
        if ch == "\\":
            parts.append(text[seg_start:i])
            if i + 1 >= n:
                return None, n
            nxt = text[i + 1]
            parts.append(nxt if nxt in ('"', "\\") else "\\" + nxt)
            i += 2
            seg_start = i
            continue
        i += 1
    return None, n


def _iter_vdf_tokens(text: str) -> Iterator[tuple[str, str]]:
    """Yield ('str', value) or ('brace', '{'|'}') tokens in O(N), skipping // comments."""
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == '"':
            val, i = _read_vdf_quoted(text, i)
            if val is not None:
                yield ("str", val)
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch in ("{", "}"):
            yield ("brace", ch)
        i += 1


def _iter_vdf_kv_pairs(text: str) -> Iterator[tuple[str, str]]:
    """Yield (key, value) string pairs at any brace depth, resetting pending key on braces."""
    pending_key: str | None = None
    for kind, tok in _iter_vdf_tokens(text):
        if kind == "brace":
            pending_key = None
            continue
        if pending_key is None:
            pending_key = tok
        else:
            yield pending_key, tok
            pending_key = None


def _validate_local_abs_dir_str(raw: str) -> pathlib.Path | None:
    """Reject UNC, device prefixes, NUL bytes, '..' segments, reserved/ADS names, and rel paths."""
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned:
        return None
    norm_slash = cleaned.replace("\\", "/")
    if norm_slash.startswith(("//", "/??/")) or ".." in norm_slash.split("/"):
        return None
    candidate = pathlib.Path(cleaned)
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    for seg in candidate.parts[1:]:
        if ":" in seg or is_windows_reserved_name(seg):
            return None
    return candidate


def _resolve_local_dir(raw: str) -> pathlib.Path | None:
    """Validate and resolve a local non-symlink/junction directory without SMB/UNC egress."""
    candidate = _validate_local_abs_dir_str(raw)
    if candidate is None or candidate == candidate.parent:
        return None
    try:
        if (
            has_symlink_or_mount_ancestor(candidate)
            or is_symlink_or_reparse(candidate)
            or not candidate.exists()
        ):
            return None
        resolved = candidate.resolve()
        if (
            resolved == resolved.parent
            or str(resolved).replace("/", "\\").startswith("\\\\")
            or not resolved.is_dir()
        ):
            return None
        return resolved
    except (OSError, ValueError):
        return None


def _read_manifest_text(path: pathlib.Path, *, max_bytes: int = MAX_MANIFEST_BYTES) -> str:
    """Read a regular non-symlink UTF-8 launcher manifest with a strict 4 MiB cap."""
    return read_bounded_regular_text(
        path, max_bytes=max_bytes, encoding="utf-8", errors="ignore"
    )


def _parse_top_level_vdf_kv(text: str) -> dict[str, str]:
    """Extract first-seen depth-1 key-value pairs so nested ACF blocks never overwrite them."""
    kv: dict[str, str] = {}
    depth = 0
    pending_key: str | None = None
    for kind, tok in _iter_vdf_tokens(text):
        if kind == "brace":
            depth = depth + 1 if tok == "{" else max(0, depth - 1)
            pending_key = None
            continue
        if depth != 1:
            continue
        if pending_key is None:
            pending_key = tok.lower()
        else:
            kv.setdefault(pending_key, tok)
            pending_key = None
    return kv


def _parse_steam_library_dirs(steam_root: pathlib.Path) -> list[pathlib.Path]:
    dirs: list[pathlib.Path] = [steam_root]
    try:
        seen_resolved: set[pathlib.Path] = {steam_root.resolve()}
    except OSError:
        return dirs
    vdf_rel = pathlib.Path("steamapps") / "libraryfolders.vdf"
    vdf_path = steam_root / vdf_rel
    try:
        if has_reparse_segment(steam_root, vdf_rel) or not vdf_path.is_file():
            return dirs
        text = _read_manifest_text(vdf_path)
    except (OSError, ValueError) as exc:
        logger.debug("Could not read Steam libraryfolders.vdf (%s)", type(exc).__name__)
        return dirs
    for key, val in _iter_vdf_kv_pairs(text):
        if key.lower() == "path" and val:
            resolved = _resolve_local_dir(val)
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
    if not parts or any(p in (".", "..") or is_windows_reserved_name(p) for p in parts):
        return None
    return pathlib.Path(*parts)


def _resolve_steam_game_dir(
    common_root: pathlib.Path, rel_dir: pathlib.Path
) -> pathlib.Path | None:
    if has_reparse_segment(common_root, rel_dir):
        return None
    try:
        full_dir = (common_root / rel_dir).resolve()
        if (
            full_dir.is_relative_to(common_root)
            and full_dir != common_root
            and full_dir.is_dir()
        ):
            return full_dir
    except (OSError, ValueError):
        return None
    return None


def _parse_steam_acf(
    acf: pathlib.Path,
    common_root: pathlib.Path,
    by_appid: dict[int, GameMetadata],
    seen_ids: set[str],
) -> InstalledGame | None:
    try:
        kv = _parse_top_level_vdf_kv(_read_manifest_text(acf))
        appid = int(kv.get("appid", "0"))
    except (OSError, ValueError) as exc:
        logger.debug("Skipping unreadable Steam ACF %s (%s)", acf.name, type(exc).__name__)
        return None
    game = by_appid.get(appid)
    installdir = kv.get("installdir", "").strip()
    if game is None or not installdir or game.game_id in seen_ids:
        return None
    rel_dir = _validate_steam_installdir(installdir)
    full_dir = _resolve_steam_game_dir(common_root, rel_dir) if rel_dir is not None else None
    if full_dir is None:
        logger.warning("Skipping invalid or out-of-root Steam installdir in %s", acf.name)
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


def _resolve_safe_common_root(steamapps: pathlib.Path) -> pathlib.Path | None:
    if is_symlink_or_reparse(steamapps):
        return None
    try:
        if not steamapps.is_dir():
            return None
        common_cand = steamapps / "common"
        if is_symlink_or_reparse(common_cand):
            return None
        return common_cand.resolve()
    except OSError:
        return None


def scan_steam_libraries(
    catalog: tuple[GameMetadata, ...] = GAME_CATALOG,
    *,
    steam_roots: list[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan local Steam libraryfolders.vdf & appmanifest_*.acf (strictly read-only)."""
    by_appid = {g.steam_app_id: g for g in catalog if g.steam_app_id is not None}
    raw_roots = _discover_steam_roots() if steam_roots is None else steam_roots
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()
    for raw_root in raw_roots:
        safe_root = _resolve_local_dir(str(raw_root))
        if safe_root is None:
            continue
        for lib_dir in _parse_steam_library_dirs(safe_root):
            steamapps = lib_dir / "steamapps"
            common_root = _resolve_safe_common_root(steamapps)
            if common_root is None:
                continue
            for acf in _list_safe_dir_files(steamapps, prefix="appmanifest_", suffix=".acf"):
                item = _parse_steam_acf(acf, common_root, by_appid, seen_ids)
                if item is not None:
                    found.append(item)
    return found


def _extract_epic_launch_exe(raw_launch: object) -> tuple[bool, str]:
    """Validate Epic LaunchExecutable; return (is_valid, lowercase_basename)."""
    if not isinstance(raw_launch, str):
        return True, ""
    cleaned = raw_launch.strip()
    if not cleaned:
        return True, ""
    if "\x00" in cleaned:
        return False, ""
    norm = cleaned.replace("\\", "/")
    if ".." in norm.split("/"):
        return False, ""
    return True, pathlib.PurePosixPath(norm).name.strip().lower()


def _parse_epic_item(
    item_file: pathlib.Path,
    by_exe: dict[str, GameMetadata],
    seen_ids: set[str],
) -> InstalledGame | None:
    try:
        data = loads_strict_json(_read_manifest_text(item_file), max_depth=16)
    except (OSError, ValueError, RecursionError) as exc:
        logger.debug(
            "Skipping unreadable Epic manifest %s (%s)", item_file.name, type(exc).__name__
        )
        return None
    if not isinstance(data, dict):
        logger.warning("Skipping non-object Epic manifest %s", item_file.name)
        return None
    raw_loc = data.get("InstallLocation")
    loc_path = _resolve_local_dir(raw_loc) if isinstance(raw_loc, str) else None
    if loc_path is None:
        return None
    launch_ok, launch_exe = _extract_epic_launch_exe(data.get("LaunchExecutable"))
    if not launch_ok:
        return None
    game = by_exe.get(launch_exe)
    exe_found: str | None = None
    if game is None:
        hit = _scan_dir_for_catalog_exe(loc_path, by_exe)
        if hit is not None:
            game, exe_found = hit
    else:
        canonical = next((e for e in game.exe_names if e.lower() == launch_exe), None)
        exe_found = _find_matching_exe(loc_path, game.exe_names) or canonical
    if game is None or game.game_id in seen_ids:
        return None
    seen_ids.add(game.game_id)
    return InstalledGame(
        game_id=game.game_id,
        title=game.title,
        launcher="epic",
        install_dir=str(loc_path),
        exe_found=exe_found,
        recommended_mods=game.recommended_mods,
    )


def scan_epic_manifests(
    catalog: tuple[GameMetadata, ...] = GAME_CATALOG,
    *,
    manifests_dir: pathlib.Path | None = None,
) -> list[InstalledGame]:
    """Scan local Epic Games Launcher .item JSON manifests (strictly read-only)."""
    target_dir = _DEFAULT_EPIC_MANIFEST_DIR if manifests_dir is None else manifests_dir
    safe_dir = _resolve_local_dir(str(target_dir))
    if safe_dir is None:
        return []
    by_exe = {exe.lower(): g for g in catalog for exe in g.exe_names}
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()
    for item_file in _list_safe_dir_files(safe_dir, suffix=".item"):
        item = _parse_epic_item(item_file, by_exe, seen_ids)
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
            logger.debug("Rockstar registry lookup skipped (%s)", type(exc).__name__)
            continue
        p = _resolve_local_dir(str(folder))
        if p is not None:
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
        safe_folder = _resolve_local_dir(str(folder)) if game is not None else None
        if game is None or safe_folder is None:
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
