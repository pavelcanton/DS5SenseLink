"""Read-only multi-launcher & standalone custom folder game scanner facade (Layer 3).

STRICT SAFETY GUARANTEE:
- Strictly read-only inspection of Steam, Epic, Rockstar, Xbox, GOG, Ubisoft, EA, Heroic,
  Battle.net, and validated user-configured standalone local game folders.
- NEVER modifies, deletes, or writes inside any game directory.
- NEVER reads PII databases or account tokens (galaxy-2.0.db, user.json, config.json, product.db).
"""

from __future__ import annotations

import logging
import pathlib
from collections import deque
from collections.abc import Sequence

from dualsense_bridge.core._launcher_scanners import (
    _DEFAULT_EPIC_MANIFEST_DIR,
    _ROCKSTAR_REG_KEYS,
    _SAFE_SUBPATH_LAYOUTS,
    InstalledGame,
    LauncherKind,
    _default_heroic_installed_files,
    _discover_gog_entries,
    _discover_hklm_install_dirs,
    _discover_rockstar_folders,
    _discover_steam_roots,
    _discover_xbox_roots,
    _extract_epic_launch_exe,
    _find_matching_exe,
    _iter_heroic_records,
    _iter_vdf_kv_pairs,
    _iter_vdf_tokens,
    _make_installed_game,
    _match_dir_to_catalog,
    _parse_epic_item,
    _parse_gog_info_exes,
    _parse_steam_acf,
    _parse_steam_library_dirs,
    _parse_top_level_vdf_kv,
    _parse_xbox_game_config_exes,
    _parse_xml_tag_attrs,
    _read_vdf_quoted,
    _resolve_catalog,
    _resolve_safe_common_root,
    _resolve_steam_game_dir,
    _resolve_xbox_content_dir,
    _scan_dir_for_catalog_exe,
    _scan_dirs_as_launcher,
    _scan_steam_common_fallback,
    _validate_steam_installdir,
    scan_battlenet_games,
    scan_ea_games,
    scan_epic_manifests,
    scan_gog_games,
    scan_heroic_games,
    scan_rockstar_installs,
    scan_steam_libraries,
    scan_ubisoft_games,
    scan_xbox_games,
)
from dualsense_bridge.core._runtime._fs_guard import is_symlink_or_reparse
from dualsense_bridge.core._scan_policy import (
    _GENERIC_GAME_SUBDIRS,
    _ILLEGAL_WIN_PATH_CHARS,
    _LOCALAPPDATA_BLOCKED_SUBDIRS,
    _MAX_CUSTOM_SCAN_DEPTH,
    _MAX_CUSTOM_SCAN_DIRS,
    _MAX_CUSTOM_UE_DEPTH,
    _MAX_LAYOUT_SCAN_DIRS,
    _MAX_REG_SUBKEYS,
    _POSIX_PROTECTED_ROOTS,
    _SKIP_CUSTOM_ASSET_DIRS,
    _WIN_BLOCKED_TOP_DIRS,
    _WIN_EXACT_BLOCKED_ENV_VARS,
    _WIN_PROTECTED_ENV_VARS,
    MAX_CUSTOM_SCAN_DIRS,
    MAX_MANIFEST_BYTES,
    _DirScanCache,
    _extract_leaf_label,
    _extract_safe_exe_basename,
    _find_all_safe_exes_in_dir,
    _find_safe_exe_in_dir,
    _has_control_chars,
    _is_locallow_path,
    _is_protected_env_root,
    _is_protected_scan_root,
    _iter_hklm_subkey_names,
    _list_safe_child_dirs,
    _list_safe_dir_files,
    _query_hklm_values,
    _read_manifest_text,
    _resolve_env_path,
    _resolve_local_dir,
    _resolve_safe_layout_dirs,
    _validate_local_abs_dir_str,
    validate_safe_scan_dir,
    validate_scan_dir_policy,
)
from dualsense_bridge.core.game_detector import GameMetadata

logger = logging.getLogger(__name__)

_WIN_ARCHS: tuple[str, ...] = ("Win64", "WinGDK", "Win32")
_LITERAL_BINARY_LAYOUTS: tuple[tuple[str, ...], ...] = (
    ("Content",),
    *(("Binaries", a) for a in _WIN_ARCHS),
    *(("Content", "Binaries", a) for a in _WIN_ARCHS),
)
_EXACT_WILDCARD_LAYOUTS: tuple[tuple[str, ...], ...] = (
    ("bin", "*"),
    ("Content", "bin", "*"),
    *(("Content", "*", "Binaries", a) for a in _WIN_ARCHS),
)
_EXACT_BINARY_LAYOUTS: tuple[tuple[str, ...], ...] = (
    *_LITERAL_BINARY_LAYOUTS, *_EXACT_WILDCARD_LAYOUTS,
)
_WILDCARD_BINARY_LAYOUTS: tuple[tuple[str, ...], ...] = (
    *(("*", "Binaries", a) for a in _WIN_ARCHS),
    *(("*", "*", a) for a in _WIN_ARCHS),
)
_CUSTOM_BINARY_LAYOUTS: tuple[tuple[str, ...], ...] = (
    *_EXACT_BINARY_LAYOUTS, *_WILDCARD_BINARY_LAYOUTS,
)
_DIRECT_GAME_LAYOUTS: tuple[tuple[str, ...], ...] = ((), *_CUSTOM_BINARY_LAYOUTS)
_DIRECT_LITERAL_LAYOUTS: tuple[tuple[str, ...], ...] = ((), *_LITERAL_BINARY_LAYOUTS)
_DIRECT_EXACT_LAYOUTS: tuple[tuple[str, ...], ...] = ((), *_EXACT_BINARY_LAYOUTS)
_LEAF_ARCH_LAYOUTS: tuple[tuple[str, ...], ...] = tuple((a,) for a in _WIN_ARCHS)
_DEEP_FALLBACK_LAYOUTS: tuple[tuple[str, ...], ...] = (
    *(("*", "Binaries", a) for a in _WIN_ARCHS),
    *(("*", a) for a in _WIN_ARCHS),
)
_EXTRA_GENERIC_GAME_SUBDIRS: frozenset[str] = _GENERIC_GAME_SUBDIRS | frozenset(
    {"win_x64", "x64_dx12", "bin64", "bin32", "_retail_", "project"}
)


def _resolve_custom_install_root(
    scan_root: pathlib.Path, leaf_dir: pathlib.Path
) -> pathlib.Path:
    """Resolve the game's true install root by stripping binary/UE tails within scan_root."""
    rel = leaf_dir.relative_to(scan_root)
    parts = list(rel.parts)
    if not parts:
        return scan_root
    if (
        len(parts) >= 3
        and parts[-2].lower() == "binaries"
        and parts[-1].lower() in ("win64", "win32", "wingdk")
    ):
        ue_parent = scan_root.joinpath(*parts[:-3]) if len(parts) > 3 else scan_root
        engine_dir = ue_parent / "Engine"
        has_engine = False
        if not is_symlink_or_reparse(engine_dir):
            try:
                has_engine = engine_dir.is_dir()
            except OSError:
                has_engine = False
        is_ue_root = (
            has_engine
            or parts[-3].lower() == ue_parent.name.lower()
            or ue_parent.name.lower() == "content"
        )
        parts = parts[:-3] if is_ue_root else parts[:-2]
    while len(parts) >= 2 and parts[-2].lower() == "bin":
        parts = parts[:-2]
    while parts and parts[-1].lower() in _EXTRA_GENERIC_GAME_SUBDIRS:
        parts.pop()
    return scan_root.joinpath(*parts) if parts else scan_root


def _collect_dir_hits(
    leaf_dir: pathlib.Path,
    scan_root: pathlib.Path,
    by_exe: dict[str, GameMetadata],
    seen_ids: set[str],
    files: Sequence[pathlib.Path],
) -> list[InstalledGame]:
    hits: list[InstalledGame] = []
    for fpath in files:
        low = fpath.name.lower()
        game = by_exe.get(low)
        if game is None or game.game_id in seen_ids:
            continue
        seen_ids.add(game.game_id)
        canonical = next((e for e in game.exe_names if e.lower() == low), fpath.name)
        inst_root = _resolve_custom_install_root(scan_root, leaf_dir)
        hits.append(
            _make_installed_game(
                game, launcher="custom", install_dir=inst_root, exe_found=canonical
            )
        )
    return hits


def _is_scan_base_safe(base_dir: pathlib.Path, scan_cache: _DirScanCache | None) -> bool:
    if scan_cache is not None:
        return scan_cache.is_safe_dir(base_dir)
    return not is_symlink_or_reparse(base_dir)


def _probe_known_binary_layouts(
    base_dir: pathlib.Path,
    scan_root: pathlib.Path,
    by_exe: dict[str, GameMetadata],
    seen_ids: set[str],
    layouts: tuple[tuple[str, ...], ...],
    *,
    max_rel_depth: int | None = None,
    scan_cache: _DirScanCache | None = None,
) -> list[InstalledGame]:
    if not _is_scan_base_safe(base_dir, scan_cache):
        return []
    hits: list[InstalledGame] = []
    for layout in layouts:
        if max_rel_depth is not None and len(layout) > max_rel_depth:
            continue
        leaf_dirs = (
            scan_cache.resolve_layout_dirs(base_dir, layout)
            if scan_cache is not None
            else _resolve_safe_layout_dirs(base_dir, layout)
        )
        for leaf_dir in leaf_dirs:
            files = (
                scan_cache.scan(leaf_dir)[0]
                if scan_cache is not None
                else _find_all_safe_exes_in_dir(leaf_dir, by_exe)
            )
            hits.extend(_collect_dir_hits(leaf_dir, scan_root, by_exe, seen_ids, files))
    return hits


def _probe_dir_batch(
    dirs: Sequence[pathlib.Path], scan_root: pathlib.Path, by_exe: dict[str, GameMetadata],
    seen_ids: set[str], layouts: tuple[tuple[str, ...], ...], *,
    max_rel_depth: int, cache: _DirScanCache,
) -> list[InstalledGame]:
    hits: list[InstalledGame] = []
    for cur in dirs:
        if cache.remaining <= 0 and not cache.is_cached(cur):
            break
        hits.extend(_probe_known_binary_layouts(
            cur, scan_root, by_exe, seen_ids, layouts,
            max_rel_depth=max_rel_depth, scan_cache=cache,
        ))
    return hits


def _probe_wildcards_round_robin(
    base_dirs: Sequence[pathlib.Path], scan_root: pathlib.Path, by_exe: dict[str, GameMetadata],
    seen_ids: set[str], layouts: tuple[tuple[str, ...], ...], *,
    max_rel_depth: int, cache: _DirScanCache,
) -> list[InstalledGame]:
    hits: list[InstalledGame] = []
    for layout in layouts:
        if len(layout) > max_rel_depth:
            continue
        wi = layout.index("*")
        prefix, suffix = layout[:wi], layout[wi + 1 :]
        cands = cache.round_robin_wildcard_dirs(base_dirs, prefix, per_parent_cap=64)
        hits.extend(_probe_dir_batch(
            cands, scan_root, by_exe, seen_ids, (suffix,),
            max_rel_depth=len(suffix), cache=cache,
        ))
    return hits


def _probe_custom_root_subpaths(
    safe_root: pathlib.Path, by_exe: dict[str, GameMetadata], seen_ids: set[str],
    *, max_depth: int = _MAX_CUSTOM_SCAN_DEPTH, scan_cache: _DirScanCache | None = None,
) -> list[InstalledGame]:
    """Probe bounded game folders breadth-first for UE Binaries & bin/* honoring budget."""
    cache = scan_cache if scan_cache is not None else _DirScanCache(_MAX_CUSTOM_SCAN_DIRS)
    eff_depth = _MAX_CUSTOM_UE_DEPTH if max_depth >= _MAX_CUSTOM_SCAN_DEPTH else max(0, max_depth)
    if eff_depth <= 0:
        return []
    hits = _probe_known_binary_layouts(
        safe_root, safe_root, by_exe, seen_ids, _LITERAL_BINARY_LAYOUTS,
        max_rel_depth=eff_depth, scan_cache=cache,
    )
    d1_dirs = cache.list_child_dirs(safe_root, "*", skip_assets=True, limit=_MAX_CUSTOM_SCAN_DIRS)
    for lay in (((),), _LITERAL_BINARY_LAYOUTS):
        hits.extend(_probe_dir_batch(
            d1_dirs, safe_root, by_exe, seen_ids, lay, max_rel_depth=eff_depth - 1, cache=cache,
        ))
    d2_dirs = cache.round_robin_wildcard_dirs(
        [d1 for d1 in d1_dirs if cache.is_cached(d1)], (), per_parent_cap=64,
    ) if eff_depth >= 2 else []
    if d2_dirs:
        hits.extend(_probe_dir_batch(
            d2_dirs, safe_root, by_exe, seen_ids, (*_DIRECT_LITERAL_LAYOUTS, *_LEAF_ARCH_LAYOUTS),
            max_rel_depth=eff_depth - 2, cache=cache,
        ))
    for grp, rel_d, lays in (
        ([safe_root], eff_depth, _EXACT_WILDCARD_LAYOUTS),
        (d1_dirs, eff_depth - 1, _EXACT_WILDCARD_LAYOUTS),
        (d2_dirs, eff_depth - 2, _EXACT_WILDCARD_LAYOUTS),
        (d2_dirs if eff_depth >= 4 else [], eff_depth - 2, _DEEP_FALLBACK_LAYOUTS),
    ):
        if grp and rel_d > 0:
            hits.extend(_probe_wildcards_round_robin(
                grp, safe_root, by_exe, seen_ids, lays, max_rel_depth=rel_d, cache=cache,
            ))
    return hits


def _step_custom_scan_dir(
    cur: pathlib.Path,
    depth: int,
    max_depth: int,
    scan_root: pathlib.Path,
    by_exe: dict[str, GameMetadata],
    seen_ids: set[str],
    *,
    scan_cache: _DirScanCache | None = None,
) -> tuple[list[InstalledGame], list[pathlib.Path]]:
    cache = scan_cache if scan_cache is not None else _DirScanCache(1)
    files, dirs = cache.scan(cur)
    hits = _collect_dir_hits(cur, scan_root, by_exe, seen_ids, files)
    children = (
        [d for d in dirs if d.name.lower() not in _SKIP_CUSTOM_ASSET_DIRS]
        if depth < max_depth
        else []
    )
    return hits, children


def scan_custom_dirs(
    user_scan_dirs: Sequence[str | pathlib.Path],
    catalog: tuple[GameMetadata, ...] | None = None,
    *,
    max_depth: int = _MAX_CUSTOM_SCAN_DEPTH,
) -> list[InstalledGame]:
    """Scan validated custom folders (UE depth-4/5 binary probe + bounded BFS, Zero-PII)."""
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
        scan_cache = _DirScanCache(_MAX_CUSTOM_SCAN_DIRS)
        scan_cache.mark_safe(safe_root)
        if clamped_depth >= 1:
            found.extend(
                _probe_custom_root_subpaths(
                    safe_root,
                    by_exe,
                    seen_ids,
                    max_depth=clamped_depth,
                    scan_cache=scan_cache,
                )
            )
        queue: deque[tuple[pathlib.Path, int]] = deque([(safe_root, 0)])
        visited_bfs: set[pathlib.Path] = set()
        while queue and len(visited_bfs) < _MAX_CUSTOM_SCAN_DIRS:
            cur, depth = queue.popleft()
            if cur in visited_bfs:
                continue
            visited_bfs.add(cur)
            hits, children = _step_custom_scan_dir(
                cur, depth, clamped_depth, safe_root, by_exe, seen_ids, scan_cache=scan_cache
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
            existing = merged.get(entry.game_id)
            if existing is None or (existing.exe_found is None and entry.exe_found is not None):
                merged[entry.game_id] = entry
    return list(merged.values())


__all__ = [
    "MAX_CUSTOM_SCAN_DIRS", "MAX_MANIFEST_BYTES", "_DEFAULT_EPIC_MANIFEST_DIR",
    "_GENERIC_GAME_SUBDIRS", "_ILLEGAL_WIN_PATH_CHARS", "_LOCALAPPDATA_BLOCKED_SUBDIRS",
    "_MAX_CUSTOM_SCAN_DEPTH", "_MAX_CUSTOM_SCAN_DIRS", "_MAX_CUSTOM_UE_DEPTH",
    "_MAX_LAYOUT_SCAN_DIRS", "_MAX_REG_SUBKEYS", "_POSIX_PROTECTED_ROOTS", "_ROCKSTAR_REG_KEYS",
    "_SAFE_SUBPATH_LAYOUTS", "_SKIP_CUSTOM_ASSET_DIRS", "_WIN_BLOCKED_TOP_DIRS",
    "_WIN_EXACT_BLOCKED_ENV_VARS", "_WIN_PROTECTED_ENV_VARS", "InstalledGame", "LauncherKind",
    "_default_heroic_installed_files", "_discover_gog_entries", "_discover_hklm_install_dirs",
    "_discover_rockstar_folders", "_discover_steam_roots", "_discover_xbox_roots",
    "_extract_epic_launch_exe", "_extract_leaf_label", "_extract_safe_exe_basename",
    "_find_matching_exe", "_find_safe_exe_in_dir", "_has_control_chars", "_is_locallow_path",
    "_is_protected_env_root", "_is_protected_scan_root", "_iter_heroic_records",
    "_iter_hklm_subkey_names", "_iter_vdf_kv_pairs", "_iter_vdf_tokens", "_list_safe_child_dirs",
    "_list_safe_dir_files", "_make_installed_game", "_match_dir_to_catalog", "_parse_epic_item",
    "_parse_gog_info_exes", "_parse_steam_acf", "_parse_steam_library_dirs",
    "_parse_top_level_vdf_kv", "_parse_xbox_game_config_exes", "_parse_xml_tag_attrs",
    "_query_hklm_values", "_read_manifest_text", "_read_vdf_quoted", "_resolve_catalog",
    "_resolve_custom_install_root", "_resolve_env_path", "_resolve_local_dir",
    "_resolve_safe_common_root", "_resolve_safe_layout_dirs", "_resolve_steam_game_dir",
    "_resolve_xbox_content_dir", "_scan_dir_for_catalog_exe", "_scan_dirs_as_launcher",
    "_scan_steam_common_fallback", "_step_custom_scan_dir", "_validate_local_abs_dir_str",
    "_validate_steam_installdir", "is_symlink_or_reparse", "scan_battlenet_games",
    "scan_custom_dirs", "scan_ea_games", "scan_epic_manifests", "scan_gog_games",
    "scan_heroic_games", "scan_installed_games", "scan_rockstar_installs", "scan_steam_libraries",
    "scan_ubisoft_games", "scan_xbox_games", "validate_safe_scan_dir", "validate_scan_dir_policy",
]
