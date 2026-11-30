"""Read-only local multi-launcher & standalone custom folder game scanner (Layer 3).

STRICT SAFETY GUARANTEE:
- Strictly read-only inspection of Steam, Epic, Rockstar, Xbox, GOG, Ubisoft, EA, Heroic,
  Battle.net, and validated user-configured standalone local game folders.
- NEVER modifies, deletes, or writes inside any game directory.
- NEVER reads PII databases or account tokens (galaxy-2.0.db, user.json, config.json, product.db).
"""

from __future__ import annotations

import logging
import os
import pathlib
import sys
from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass
from typing import Literal

from dualsense_bridge.core import game_detector as _game_detector
from dualsense_bridge.core._runtime._fs_guard import (
    has_reparse_segment,
    has_symlink_or_mount_ancestor,
    is_symlink_or_reparse,
    is_windows_reserved_name,
    loads_strict_json,
    read_bounded_regular_text,
)
from dualsense_bridge.core.game_detector import GameMetadata

logger = logging.getLogger(__name__)

LauncherKind = Literal[
    "steam",
    "epic",
    "rockstar",
    "xbox",
    "gog",
    "ubisoft",
    "ea",
    "heroic",
    "battlenet",
    "custom",
]

MAX_MANIFEST_BYTES: int = 4 * 1024 * 1024  # 4 MiB read cap for VDF/ACF/Epic/XML manifests
MAX_CUSTOM_SCAN_DIRS: int = 32
_MAX_LAYOUT_SCAN_DIRS: int = 512
_MAX_CUSTOM_SCAN_DEPTH: int = 3
_MAX_CUSTOM_SCAN_DIRS: int = 512
_MAX_REG_SUBKEYS: int = 1024
_ILLEGAL_WIN_PATH_CHARS: frozenset[str] = frozenset('<>|?*"')
_GENERIC_GAME_SUBDIRS: frozenset[str] = frozenset(
    {"bin", "binaries", "win64", "x64", "game", "content", "retail", "engine"}
)
_WIN_BLOCKED_TOP_DIRS: frozenset[str] = frozenset(
    {"windows", "programdata", "$recycle.bin", "system volume information", "recovery", "boot"}
)
_LOCALAPPDATA_BLOCKED_SUBDIRS: tuple[str, ...] = ("Programs", "Microsoft", "Packages")
_POSIX_PROTECTED_ROOTS: frozenset[str] = frozenset(
    {"etc", "usr", "bin", "sbin", "proc", "sys", "dev", "system"}
)
_WIN_PROTECTED_ENV_VARS: tuple[str, ...] = (
    "SystemRoot",
    "WINDIR",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "APPDATA",
)
_WIN_EXACT_BLOCKED_ENV_VARS: tuple[str, ...] = ("USERPROFILE", "LOCALAPPDATA")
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
    steam_app_id: int | None = None
    passthrough_mode: str = "profile"
    profile_id: str = "default"
    category: str = "General"

    @property
    def name(self) -> str:
        return self.title

    @property
    def exe_name(self) -> str | None:
        return self.exe_found

    def to_public_dict(self) -> dict[str, object]:
        """Return Zero-PII public record strictly excluding internal install_dir."""
        return {
            "game_id": self.game_id,
            "name": self.title,
            "title": self.title,
            "launcher": self.launcher,
            "exe_name": self.exe_found,
            "exe_found": self.exe_found,
            "steam_app_id": self.steam_app_id,
            "passthrough_mode": self.passthrough_mode,
            "profile_id": self.profile_id,
            "category": self.category,
            "recommended_mods": list(self.recommended_mods),
        }

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["name"] = self.title
        data["exe_name"] = self.exe_found
        data["recommended_mods"] = list(self.recommended_mods)
        return data


def _resolve_catalog(
    catalog: tuple[GameMetadata, ...] | None,
) -> tuple[GameMetadata, ...]:
    return _game_detector.GAME_CATALOG if catalog is None else catalog


def _make_installed_game(
    game: GameMetadata,
    *,
    launcher: LauncherKind,
    install_dir: pathlib.Path,
    exe_found: str | None,
) -> InstalledGame:
    return InstalledGame(
        game_id=game.game_id,
        title=game.title,
        launcher=launcher,
        install_dir=str(install_dir),
        exe_found=exe_found,
        recommended_mods=game.recommended_mods,
        steam_app_id=game.steam_app_id,
        passthrough_mode=game.passthrough_mode,
        profile_id=game.profile_id,
        category=game.category,
    )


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
    return _make_installed_game(
        game,
        launcher="steam",
        install_dir=full_dir,
        exe_found=_find_matching_exe(full_dir, game.exe_names),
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
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    steam_roots: list[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan local Steam libraryfolders.vdf & appmanifest_*.acf (strictly read-only)."""
    active = _resolve_catalog(catalog)
    by_appid = {g.steam_app_id: g for g in active if g.steam_app_id is not None}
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
    return _make_installed_game(
        game,
        launcher="epic",
        install_dir=loc_path,
        exe_found=exe_found,
    )


def scan_epic_manifests(
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    manifests_dir: pathlib.Path | None = None,
) -> list[InstalledGame]:
    """Scan local Epic Games Launcher .item JSON manifests (strictly read-only)."""
    target_dir = _DEFAULT_EPIC_MANIFEST_DIR if manifests_dir is None else manifests_dir
    safe_dir = _resolve_local_dir(str(target_dir))
    if safe_dir is None:
        return []
    active = _resolve_catalog(catalog)
    by_exe = {exe.lower(): g for g in active for exe in g.exe_names}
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
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    override_folders: dict[str, pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Read Rockstar Games install folders from HKLM registry (strictly read-only)."""
    active = _resolve_catalog(catalog)
    by_id = {g.game_id: g for g in active if g.game_id}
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
            _make_installed_game(
                game,
                launcher="rockstar",
                install_dir=safe_folder,
                exe_found=_find_matching_exe(safe_folder, game.exe_names),
            )
        )
    return found


def _has_control_chars(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if (
            cp < 0x20
            or cp == 0x7F
            or 0x80 <= cp <= 0x9F
            or 0xD800 <= cp <= 0xDFFF
            or cp in (0x2028, 0x2029, 0x200E, 0x200F, 0x061C)
            or 0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
        ):
            return True
    return False


def _resolve_env_path(var: str) -> pathlib.Path | None:
    env_val = os.environ.get(var, "").strip()
    if not env_val or _has_control_chars(env_val):
        return None
    try:
        return pathlib.Path(env_val).resolve()
    except OSError:
        return None


def _is_protected_env_root(resolved: pathlib.Path) -> bool:
    for var in _WIN_PROTECTED_ENV_VARS:
        prot = _resolve_env_path(var)
        if prot is not None and (
            resolved == prot or resolved.is_relative_to(prot) or prot.is_relative_to(resolved)
        ):
            return True
    for var in _WIN_EXACT_BLOCKED_ENV_VARS:
        exact = _resolve_env_path(var)
        if exact is None:
            continue
        if resolved == exact or exact.is_relative_to(resolved):
            return True
        if var == "USERPROFILE" and resolved.is_relative_to(exact / ".ssh"):
            return True
        if var == "LOCALAPPDATA" and any(
            resolved.is_relative_to(exact / sub) for sub in _LOCALAPPDATA_BLOCKED_SUBDIRS
        ):
            return True
    return False


def _is_protected_scan_root(resolved: pathlib.Path) -> bool:
    parts = resolved.parts
    if len(parts) >= 2 and len(parts[0]) >= 2 and parts[0][1] == ":":
        top = parts[1].lower()
        if top in _WIN_BLOCKED_TOP_DIRS or top.startswith("program files"):
            return True
        if len(parts) == 2 and top == "users":
            return True
    elif len(parts) >= 2 and parts[0] == "/" and parts[1].lower() in _POSIX_PROTECTED_ROOTS:
        return True
    return _is_protected_env_root(resolved)


def validate_safe_scan_dir(raw: str | pathlib.Path) -> pathlib.Path:
    """Validate a standalone custom game folder fail-closed (no roots/system/UNC/reparse)."""
    if not isinstance(raw, (str, pathlib.Path)):
        raise ValueError("Custom scan directory must be a path string")
    raw_str = str(raw)
    cleaned = raw_str.strip()
    if not cleaned or _has_control_chars(raw_str):
        raise ValueError("Invalid custom scan directory")
    if any(ch in _ILLEGAL_WIN_PATH_CHARS for ch in cleaned):
        raise ValueError("Custom scan directory contains illegal path characters")
    candidate = _validate_local_abs_dir_str(cleaned)
    if candidate is None or candidate == candidate.parent:
        raise ValueError("Custom scan directory must be a non-root local absolute directory")
    if has_symlink_or_mount_ancestor(candidate) or is_symlink_or_reparse(candidate):
        raise ValueError("Refusing symlink or junction custom scan directory")
    try:
        if not candidate.exists():
            raise ValueError("Custom scan directory does not exist")
        resolved = candidate.resolve()
    except OSError as exc:
        raise ValueError("Custom scan directory is not accessible") from exc
    if (
        resolved == resolved.parent
        or str(resolved).replace("/", "\\").startswith("\\\\")
        or not resolved.is_dir()
    ):
        raise ValueError("Custom scan directory must resolve to a local directory")
    if _is_protected_scan_root(resolved):
        raise ValueError("Refusing protected system directory for custom game scanning")
    return resolved


def _extract_safe_exe_basename(raw_exe: object) -> str | None:
    if not isinstance(raw_exe, str):
        return None
    cleaned = raw_exe.strip()
    if not cleaned or _has_control_chars(cleaned):
        return None
    norm = cleaned.replace("\\", "/")
    if ".." in norm.split("/"):
        return None
    base = pathlib.PurePosixPath(norm).name.strip()
    if not base or not base.lower().endswith(".exe") or is_windows_reserved_name(base):
        return None
    return base.lower()


def _iter_hklm_subkey_names(subkey: str) -> list[str]:
    if sys.platform != "win32":
        return []
    import winreg

    names: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
            for idx in range(_MAX_REG_SUBKEYS):
                try:
                    names.append(winreg.EnumKey(key, idx))
                except OSError:
                    break
    except OSError:
        return []
    return names


def _query_hklm_values(subkey: str, value_names: tuple[str, ...]) -> dict[str, str]:
    if sys.platform != "win32":
        return {}
    import winreg

    found: dict[str, str] = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
            for vname in value_names:
                try:
                    raw_val, _ = winreg.QueryValueEx(key, vname)
                except OSError:
                    continue
                if isinstance(raw_val, str) and raw_val.strip():
                    found[vname] = raw_val
    except OSError:
        return {}
    return found


def _parse_xml_tag_attrs(tag_body: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    i = 0
    n = len(tag_body)
    while i < n and not tag_body[i].isspace() and tag_body[i] != "/":
        i += 1
    while i < n:
        while i < n and (tag_body[i].isspace() or tag_body[i] == "/"):
            i += 1
        k_start = i
        while i < n and not tag_body[i].isspace() and tag_body[i] not in ("=", "/"):
            i += 1
        key = tag_body[k_start:i].lower()
        while i < n and tag_body[i].isspace():
            i += 1
        if not key or i >= n or tag_body[i] != "=":
            i += 1
            continue
        i += 1
        while i < n and tag_body[i].isspace():
            i += 1
        if i >= n or tag_body[i] not in ('"', "'"):
            continue
        quote = tag_body[i]
        v_end = tag_body.find(quote, i + 1)
        if v_end == -1:
            break
        attrs[key] = tag_body[i + 1 : v_end]
        i = v_end + 1
    return attrs


def _parse_xbox_game_config_exes(xml_text: str) -> list[str]:
    """Entity-safe linear XML parser for MicrosoftGame.config (rejects DOCTYPE/ENTITY)."""
    if not xml_text or "\x00" in xml_text:
        return []
    low = xml_text.lower()
    if "<!doctype" in low or "<!entity" in low:
        return []
    exes: list[str] = []
    pos = 0
    n = len(xml_text)
    while pos < n:
        lt = xml_text.find("<", pos)
        if lt == -1:
            break
        if xml_text.startswith("<!--", lt):
            end_c = xml_text.find("-->", lt + 4)
            pos = n if end_c == -1 else end_c + 3
            continue
        gt = xml_text.find(">", lt + 1)
        if gt == -1:
            break
        body = xml_text[lt + 1 : gt].strip()
        pos = gt + 1
        if not body or body[0] in ("/", "?", "!"):
            continue
        tag = body.split(None, 1)[0].rstrip("/").rsplit(":", 1)[-1].lower()
        if tag == "executable":
            exe = _extract_safe_exe_basename(_parse_xml_tag_attrs(body).get("name"))
            if exe is not None and exe not in exes:
                exes.append(exe)
    return exes


def _match_dir_to_catalog(
    install_dir: pathlib.Path,
    exe_hints: Sequence[str],
    by_exe: dict[str, GameMetadata],
    launcher: LauncherKind,
    seen_ids: set[str],
) -> InstalledGame | None:
    game: GameMetadata | None = None
    exe_found: str | None = None
    for hint in exe_hints:
        matched = by_exe.get(hint.lower())
        if matched is not None:
            game = matched
            canonical = next((e for e in matched.exe_names if e.lower() == hint.lower()), None)
            exe_found = _find_matching_exe(install_dir, matched.exe_names) or canonical
            break
    if game is None:
        hit = _scan_dir_for_catalog_exe(install_dir, by_exe)
        if hit is not None:
            game, exe_found = hit
    if game is None or game.game_id in seen_ids:
        return None
    seen_ids.add(game.game_id)
    return _make_installed_game(
        game, launcher=launcher, install_dir=install_dir, exe_found=exe_found
    )


def _discover_xbox_roots() -> list[pathlib.Path]:
    base_key = r"SOFTWARE\Microsoft\GamingServices\PackageRepository\Root"
    roots: list[pathlib.Path] = []
    seen: set[pathlib.Path] = set()
    for guid in _iter_hklm_subkey_names(base_key):
        guid_key = f"{base_key}\\{guid}"
        for sub in _iter_hklm_subkey_names(guid_key):
            raw_root = _query_hklm_values(f"{guid_key}\\{sub}", ("Root",)).get("Root")
            resolved = _resolve_local_dir(raw_root) if raw_root else None
            if resolved is not None and resolved not in seen:
                seen.add(resolved)
                roots.append(resolved)
    return roots


def _resolve_xbox_content_dir(root: pathlib.Path) -> pathlib.Path:
    content = root / "Content"
    try:
        if not is_symlink_or_reparse(content) and content.is_dir():
            return content.resolve()
    except OSError:
        return root
    return root


def scan_xbox_games(
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    xbox_roots: Sequence[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan Xbox / Game Pass installs via GamingServices & entity-safe MicrosoftGame.config."""
    active = _resolve_catalog(catalog)
    by_exe = {exe.lower(): g for g in active for exe in g.exe_names}
    raw_roots = _discover_xbox_roots() if xbox_roots is None else list(xbox_roots)
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()
    for raw_root in raw_roots:
        safe_root = _resolve_local_dir(str(raw_root))
        if safe_root is None:
            continue
        target_dir = _resolve_xbox_content_dir(safe_root)
        cfg_exes: list[str] = []
        cfg_file = target_dir / "MicrosoftGame.config"
        try:
            if not is_symlink_or_reparse(cfg_file) and cfg_file.is_file():
                cfg_exes = _parse_xbox_game_config_exes(_read_manifest_text(cfg_file))
        except (OSError, ValueError):
            cfg_exes = []
        item = _match_dir_to_catalog(target_dir, cfg_exes, by_exe, "xbox", seen_ids)
        if item is not None:
            found.append(item)
    return found


def _discover_gog_entries() -> list[tuple[pathlib.Path, str | None]]:
    out: list[tuple[pathlib.Path, str | None]] = []
    seen: set[pathlib.Path] = set()
    for base_key in (r"SOFTWARE\WOW6432Node\GOG.com\Games", r"SOFTWARE\GOG.com\Games"):
        for sub in _iter_hklm_subkey_names(base_key):
            vals = _query_hklm_values(f"{base_key}\\{sub}", ("path", "exe"))
            resolved = _resolve_local_dir(vals.get("path", ""))
            if resolved is not None and resolved not in seen:
                seen.add(resolved)
                out.append((resolved, _extract_safe_exe_basename(vals.get("exe"))))
    return out


def _parse_gog_info_exes(game_dir: pathlib.Path) -> list[str]:
    exes: list[str] = []
    for info_file in _list_safe_dir_files(game_dir, prefix="goggame-", suffix=".info"):
        try:
            data = loads_strict_json(_read_manifest_text(info_file), max_depth=16)
        except (OSError, ValueError, RecursionError):
            continue
        tasks = data.get("playTasks") if isinstance(data, dict) else None
        if not isinstance(tasks, list):
            continue
        for task in tasks:
            if not isinstance(task, dict):
                continue
            exe = _extract_safe_exe_basename(task.get("path"))
            if exe is not None and exe not in exes:
                exes.append(exe)
    return exes


def scan_gog_games(
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    gog_dirs: Sequence[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan GOG Galaxy installs via HKLM & goggame-*.info (NEVER reads galaxy-2.0.db)."""
    active = _resolve_catalog(catalog)
    by_exe = {exe.lower(): g for g in active for exe in g.exe_names}
    entries = (
        _discover_gog_entries()
        if gog_dirs is None
        else [(p, None) for p in gog_dirs]
    )
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()
    for raw_dir, reg_exe in entries:
        safe_dir = _resolve_local_dir(str(raw_dir))
        if safe_dir is None:
            continue
        hints = _parse_gog_info_exes(safe_dir)
        if reg_exe is not None and reg_exe not in hints:
            hints.append(reg_exe)
        item = _match_dir_to_catalog(safe_dir, hints, by_exe, "gog", seen_ids)
        if item is not None:
            found.append(item)
    return found


def _discover_hklm_install_dirs(
    base_keys: tuple[str, ...],
    value_names: tuple[str, ...],
    *,
    publisher_filter: str | None = None,
) -> list[pathlib.Path]:
    dirs: list[pathlib.Path] = []
    seen: set[pathlib.Path] = set()
    query_names = (*value_names, "Publisher") if publisher_filter else value_names
    pub_low = publisher_filter.lower() if publisher_filter else ""
    for base_key in base_keys:
        for sub in _iter_hklm_subkey_names(base_key):
            vals = _query_hklm_values(f"{base_key}\\{sub}", query_names)
            if publisher_filter and pub_low not in vals.get("Publisher", "").lower():
                continue
            raw = next((vals[v] for v in value_names if v in vals), "")
            resolved = _resolve_local_dir(raw) if raw else None
            if resolved is not None and resolved not in seen:
                seen.add(resolved)
                dirs.append(resolved)
    return dirs


def _scan_dirs_as_launcher(
    raw_dirs: Sequence[pathlib.Path],
    catalog: tuple[GameMetadata, ...] | None,
    launcher: LauncherKind,
) -> list[InstalledGame]:
    active = _resolve_catalog(catalog)
    by_exe = {exe.lower(): g for g in active for exe in g.exe_names}
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()
    for raw_dir in raw_dirs:
        safe_dir = _resolve_local_dir(str(raw_dir))
        if safe_dir is None:
            continue
        item = _match_dir_to_catalog(safe_dir, (), by_exe, launcher, seen_ids)
        if item is not None:
            found.append(item)
    return found


def scan_ubisoft_games(
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    ubisoft_dirs: Sequence[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan Ubisoft Connect installs from HKLM Installs subkeys (read-only)."""
    dirs = (
        _discover_hklm_install_dirs(
            (
                r"SOFTWARE\WOW6432Node\Ubisoft\Launcher\Installs",
                r"SOFTWARE\Ubisoft\Launcher\Installs",
            ),
            ("InstallDir",),
        )
        if ubisoft_dirs is None
        else list(ubisoft_dirs)
    )
    return _scan_dirs_as_launcher(dirs, catalog, "ubisoft")


def scan_ea_games(
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    ea_dirs: Sequence[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan EA App / Origin Games installs from HKLM registry (read-only)."""
    dirs = (
        _discover_hklm_install_dirs(
            (
                r"SOFTWARE\EA Games",
                r"SOFTWARE\WOW6432Node\EA Games",
                r"SOFTWARE\WOW6432Node\Origin Games",
                r"SOFTWARE\Origin Games",
            ),
            ("Install Dir", "InstallDir", "InstallLocation"),
        )
        if ea_dirs is None
        else list(ea_dirs)
    )
    return _scan_dirs_as_launcher(dirs, catalog, "ea")


def scan_battlenet_games(
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    battlenet_dirs: Sequence[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan Battle.net installs via HKLM Uninstall keys only (never touches product.db)."""
    dirs = (
        _discover_hklm_install_dirs(
            (
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            ),
            ("InstallLocation",),
            publisher_filter="Blizzard Entertainment",
        )
        if battlenet_dirs is None
        else list(battlenet_dirs)
    )
    return _scan_dirs_as_launcher(dirs, catalog, "battlenet")


def _default_heroic_installed_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    appdata = os.environ.get("APPDATA", "").strip()
    if appdata and not _has_control_chars(appdata):
        base = pathlib.Path(appdata) / "heroic"
        files.extend(
            (
                base / "legendaryConfig" / "legendary" / "installed.json",
                base / "gog_store" / "installed.json",
                base / "nile_config" / "nile" / "installed.json",
            )
        )
    userprofile = os.environ.get("USERPROFILE", "").strip()
    if userprofile and not _has_control_chars(userprofile):
        files.append(pathlib.Path(userprofile) / ".config" / "legendary" / "installed.json")
    return files


def _iter_heroic_records(data: object) -> list[dict[str, object]]:
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    if not isinstance(data, dict):
        return []
    installed = data.get("installed")
    if isinstance(installed, list):
        return [row for row in installed if isinstance(row, dict)]
    return [val for val in data.values() if isinstance(val, dict)]


def scan_heroic_games(
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    heroic_files: Sequence[pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Scan Heroic installed.json manifests ONLY (NEVER reads user.json or config.json)."""
    active = _resolve_catalog(catalog)
    by_exe = {exe.lower(): g for g in active for exe in g.exe_names}
    candidates = _default_heroic_installed_files() if heroic_files is None else list(heroic_files)
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()
    for path in candidates:
        if path.name.lower() != "installed.json":
            continue
        try:
            if (
                has_symlink_or_mount_ancestor(path)
                or is_symlink_or_reparse(path)
                or not path.is_file()
            ):
                continue
            data = loads_strict_json(_read_manifest_text(path), max_depth=16)
        except (OSError, ValueError, RecursionError):
            continue
        for rec in _iter_heroic_records(data):
            raw_loc = rec.get("install_path")
            safe_dir = _resolve_local_dir(raw_loc) if isinstance(raw_loc, str) else None
            if safe_dir is None:
                continue
            exe_hint = _extract_safe_exe_basename(rec.get("executable"))
            hints = (exe_hint,) if exe_hint is not None else ()
            item = _match_dir_to_catalog(safe_dir, hints, by_exe, "heroic", seen_ids)
            if item is not None:
                found.append(item)
    return found


def _resolve_custom_install_root(
    scan_root: pathlib.Path, leaf_dir: pathlib.Path
) -> pathlib.Path:
    rel = leaf_dir.relative_to(scan_root)
    if not rel.parts or rel.parts[0].lower() in _GENERIC_GAME_SUBDIRS:
        return scan_root
    return scan_root / rel.parts[0]


def _step_custom_scan_dir(
    cur: pathlib.Path,
    depth: int,
    max_depth: int,
    scan_root: pathlib.Path,
    by_exe: dict[str, GameMetadata],
    seen_ids: set[str],
) -> tuple[list[InstalledGame], list[pathlib.Path]]:
    hits: list[InstalledGame] = []
    children: list[pathlib.Path] = []
    try:
        with os.scandir(cur) as it:
            entries = sorted(it, key=lambda e: e.name.lower())
    except OSError:
        return hits, children
    for entry in entries:
        child = pathlib.Path(entry.path)
        try:
            is_file = entry.is_file(follow_symlinks=False)
            is_dir = not is_file and entry.is_dir(follow_symlinks=False)
        except OSError:
            continue
        if is_file and not is_symlink_or_reparse(child):
            game = by_exe.get(entry.name.lower())
            if game is not None and game.game_id not in seen_ids:
                seen_ids.add(game.game_id)
                low = entry.name.lower()
                canonical = next((e for e in game.exe_names if e.lower() == low), entry.name)
                inst_root = _resolve_custom_install_root(scan_root, cur)
                hits.append(
                    _make_installed_game(
                        game, launcher="custom", install_dir=inst_root, exe_found=canonical
                    )
                )
        elif depth < max_depth and is_dir and not is_symlink_or_reparse(child):
            children.append(child)
    return hits, children


def scan_custom_dirs(
    user_scan_dirs: Sequence[str | pathlib.Path],
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    max_depth: int = _MAX_CUSTOM_SCAN_DEPTH,
) -> list[InstalledGame]:
    """Scan validated standalone/custom game folders with strict depth <= 3 and Zero-PII."""
    if isinstance(user_scan_dirs, (str, bytes, bytearray, pathlib.Path)):
        raise ValueError("user_scan_dirs must be a sequence of directory paths")
    active = _resolve_catalog(catalog)
    by_exe = {exe.lower(): g for g in active for exe in g.exe_names}
    clamped_depth = max(0, min(int(max_depth), _MAX_CUSTOM_SCAN_DEPTH))
    found: list[InstalledGame] = []
    seen_ids: set[str] = set()
    for raw_dir in list(user_scan_dirs)[:MAX_CUSTOM_SCAN_DIRS]:
        try:
            safe_root = validate_safe_scan_dir(raw_dir)
        except ValueError:
            continue
        queue: deque[tuple[pathlib.Path, int]] = deque([(safe_root, 0)])
        explored = 0
        while queue and explored < _MAX_CUSTOM_SCAN_DIRS:
            cur, depth = queue.popleft()
            explored += 1
            hits, children = _step_custom_scan_dir(
                cur, depth, clamped_depth, safe_root, by_exe, seen_ids
            )
            found.extend(hits)
            for child in children:
                queue.append((child, depth + 1))
    return found


def scan_installed_games(
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    steam_roots: list[pathlib.Path] | None = None,
    epic_manifests_dir: pathlib.Path | None = None,
    rockstar_folders: dict[str, pathlib.Path] | None = None,
    xbox_roots: Sequence[pathlib.Path] | None = None,
    gog_dirs: Sequence[pathlib.Path] | None = None,
    ubisoft_dirs: Sequence[pathlib.Path] | None = None,
    ea_dirs: Sequence[pathlib.Path] | None = None,
    heroic_files: Sequence[pathlib.Path] | None = None,
    battlenet_dirs: Sequence[pathlib.Path] | None = None,
    user_scan_dirs: Sequence[str | pathlib.Path] | None = None,
) -> list[InstalledGame]:
    """Run read-only multi-launcher & standalone folder scans and deduplicate by game_id."""
    active = _resolve_catalog(catalog)
    merged: dict[str, InstalledGame] = {}
    batches: tuple[list[InstalledGame], ...] = (
        scan_steam_libraries(active, steam_roots=steam_roots),
        scan_epic_manifests(active, manifests_dir=epic_manifests_dir),
        scan_rockstar_installs(active, override_folders=rockstar_folders),
        scan_xbox_games(active, xbox_roots=xbox_roots),
        scan_gog_games(active, gog_dirs=gog_dirs),
        scan_ubisoft_games(active, ubisoft_dirs=ubisoft_dirs),
        scan_ea_games(active, ea_dirs=ea_dirs),
        scan_heroic_games(active, heroic_files=heroic_files),
        scan_battlenet_games(active, battlenet_dirs=battlenet_dirs),
        scan_custom_dirs(user_scan_dirs, active) if user_scan_dirs else [],
    )
    for batch in batches:
        for entry in batch:
            if entry.game_id not in merged:
                merged[entry.game_id] = entry
    return list(merged.values())
