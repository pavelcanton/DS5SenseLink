"""Mod health checks, topological dependency planning & file-overlap previews (Layer 3)."""

from __future__ import annotations

import os
import pathlib
import stat
import zipfile
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Any

from dualsense_bridge.mods._fs_safe import _is_symlink_or_junction
from dualsense_bridge.mods._installer_archive import (
    MAX_ZIP_FILES,
    _clean_short_tag,
    _facade_hook,
    _list_installed_manifests_impl,
    _read_manifest_dict,
    inspect_zip_members,
)
from dualsense_bridge.mods._installer_integrity import (
    count_modified_installed_files,
    parse_manifest_file_hashes,
)
from dualsense_bridge.mods._installer_overlap import (
    manifest_order_key,
    safe_resolve_manifest_target_dir,
)
from dualsense_bridge.mods._installer_paths import (
    _assert_no_symlink_target,
    _resolve_within_root,
    _safe_child_dir,
    _validate_zip_member_relpath,
    validate_safe_game_dir,
)
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry, sanitize_mod_id

_STORY_ONLY_GAMES: frozenset[str] = frozenset({"rdr2", "gta5_legacy"})
_STORY_ONLY_MARKERS: tuple[str, ...] = (
    "только сюжет",
    "только в сюжет",
    "сюжетного режима",
    "red dead online",
    "gta online",
    "не для rdo",
    "не для online",
)


@dataclass(frozen=True, slots=True)
class ModHealthStatus:
    """Post-patch health status for an installed mod (Zero-PII, no host paths)."""

    mod_id: str
    game_id: str
    healthy: bool
    missing_files_count: int
    backup_intact: bool
    yield_or_dsx_ready: bool
    installed_version: str = ""
    total_files_count: int = 0
    needs_game_verify: bool = False
    can_auto_repair: bool = False
    modified_files_count: int = 0

    def to_public_dict(self) -> dict[str, object]:
        """Return Zero-PII health status with strictly NO absolute paths."""
        return {
            "mod_id": self.mod_id,
            "game_id": self.game_id,
            "healthy": self.healthy,
            "missing_files_count": self.missing_files_count,
            "modified_files_count": self.modified_files_count,
            "total_files_count": self.total_files_count,
            "backup_intact": self.backup_intact,
            "yield_or_dsx_ready": self.yield_or_dsx_ready,
            "installed_version": self.installed_version,
            "needs_game_verify": self.needs_game_verify,
            "can_auto_repair": self.can_auto_repair,
        }


def _count_missing_installed_files(
    target_root: pathlib.Path, rel_paths: Sequence[str]
) -> int:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    missing = 0
    for raw_item in rel_paths:
        try:
            rel = _validate_zip_member_relpath(raw_item, target_root)
            _assert_no_symlink_target(target_root, rel)
            dest = _resolve_within_root(target_root, rel, "Health check")
            if is_sym(dest):
                missing += 1
                continue
            st = os.lstat(dest)
            if not stat.S_ISREG(st.st_mode):
                missing += 1
        except (OSError, ValueError):
            missing += 1
    return missing


def _check_backup_files_intact(
    backup_files_dir: pathlib.Path, backed_up: Sequence[str]
) -> bool:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if is_sym(backup_files_dir):
        return False
    if not backed_up:
        return True
    try:
        backup_root = backup_files_dir.resolve()
    except OSError:
        return False
    for raw_item in backed_up:
        try:
            rel = _validate_zip_member_relpath(raw_item, backup_root)
            _assert_no_symlink_target(backup_root, rel)
            bkp = _resolve_within_root(backup_root, rel, "Backup health")
            if is_sym(bkp) or not stat.S_ISREG(os.lstat(bkp).st_mode):
                return False
        except (OSError, ValueError):
            return False
    return True


def _resolve_health_readiness(
    mod_id: str,
    game_id: str,
    catalog: ModCatalog | None,
    direct_hid_games: frozenset[str],
    dsx_udp_running: bool,
) -> tuple[str, bool]:
    if catalog is None:
        return game_id, True
    try:
        entry = catalog.get(mod_id)
    except (KeyError, ValueError):
        return game_id, True
    resolved_game = game_id or (entry.games[0] if entry.games else "")
    if entry.bridge_mode == "direct_hid_yield":
        folded_hid = frozenset(g.strip().casefold() for g in direct_hid_games if g and g.strip())
        clean_gid = game_id.strip().casefold()
        ready = (
            (clean_gid in folded_hid)
            if clean_gid
            else any(g.strip().casefold() in folded_hid for g in entry.games)
        )
        return resolved_game, ready
    if entry.bridge_mode == "dsx_udp":
        return resolved_game, dsx_udp_running
    return resolved_game, True


def _parse_health_manifest_fields(
    data: dict[str, object], safe_id: str
) -> tuple[str, list[str], list[str]] | None:
    mf_id = data.get("mod_id", safe_id)
    target_raw = data.get("target_dir")
    created_raw = data.get("created_files", [])
    backed_up_raw = data.get("backed_up_files", [])
    if (
        not isinstance(mf_id, str)
        or mf_id != safe_id
        or not isinstance(target_raw, str)
        or not isinstance(created_raw, list)
        or not isinstance(backed_up_raw, list)
        or len(created_raw) > MAX_ZIP_FILES
        or len(backed_up_raw) > MAX_ZIP_FILES
        or not all(isinstance(x, str) for x in created_raw)
        or not all(isinstance(x, str) for x in backed_up_raw)
        or not (created_raw or backed_up_raw)
    ):
        return None
    return target_raw, created_raw, backed_up_raw


def _corrupt_health_status(
    safe_id: str, game_id: str, ready: bool, version: str = ""
) -> ModHealthStatus:
    return ModHealthStatus(
        mod_id=safe_id, game_id=game_id, healthy=False, missing_files_count=0,
        backup_intact=False, yield_or_dsx_ready=ready, installed_version=version,
        needs_game_verify=True,
    )


def _collect_newer_owned_folds(
    backup_root: pathlib.Path,
    safe_id: str,
    target_root: pathlib.Path,
    self_order_key: tuple[int, float, str],
) -> set[str]:
    """Return casefolded relpaths currently superseded by newer installed mods on target_root."""
    superseded: set[str] = set()
    self_fold = safe_id.casefold()
    for mf in _list_installed_manifests_impl(backup_root):
        other_id = mf.get("mod_id")
        if not isinstance(other_id, str) or other_id.casefold() == self_fold:
            continue
        other_target = safe_resolve_manifest_target_dir(mf.get("target_dir"))
        if other_target is None or other_target != target_root:
            continue
        if manifest_order_key(mf, other_id) <= self_order_key:
            continue
        for field_name in ("created_files", "backed_up_files"):
            raw_list = mf.get(field_name, [])
            if isinstance(raw_list, list):
                superseded.update(
                    x.replace("\\", "/").casefold() for x in raw_list if isinstance(x, str)
                )
    return superseded


def _evaluate_installed_files_health(
    safe_id: str,
    target_raw: str,
    all_files: Sequence[str],
    recorded_hashes: dict[str, str],
    data: dict[str, object],
    *,
    staging_root: pathlib.Path,
    backup_root: pathlib.Path,
) -> tuple[bool, int, int]:
    try:
        target_root = validate_safe_game_dir(
            pathlib.Path(target_raw), extra_blocked_roots=(staging_root, backup_root)
        )
        missing = _count_missing_installed_files(target_root, all_files)
        modified = 0
        if recorded_hashes:
            superseded = _collect_newer_owned_folds(
                backup_root, safe_id, target_root, manifest_order_key(data, safe_id)
            )
            modified = count_modified_installed_files(
                target_root, all_files, recorded_hashes, superseded_folds=superseded
            )
        return True, missing, modified
    except (OSError, ValueError):
        return False, len(all_files), 0


def inspect_single_mod_health(
    safe_id: str,
    backup_dir: pathlib.Path,
    *,
    staging_root: pathlib.Path,
    backup_root: pathlib.Path,
    catalog: ModCatalog | None,
    direct_hid_games: frozenset[str],
    dsx_udp_running: bool,
) -> ModHealthStatus:
    try:
        data = _read_manifest_dict(backup_dir / "install_manifest.json", f"manifest {safe_id!r}")
    except (OSError, ValueError, RecursionError):
        game_id, ready = _resolve_health_readiness(
            safe_id, "", catalog, direct_hid_games, dsx_udp_running
        )
        return _corrupt_health_status(safe_id, game_id, ready)
    version = _clean_short_tag(data.get("version"))
    game_id, ready = _resolve_health_readiness(
        safe_id, _clean_short_tag(data.get("game_id")),
        catalog, direct_hid_games, dsx_udp_running,
    )
    parsed = _parse_health_manifest_fields(data, safe_id)
    recorded_hashes = parse_manifest_file_hashes(data, max_files=MAX_ZIP_FILES)
    if parsed is None or recorded_hashes is None:
        return _corrupt_health_status(safe_id, game_id, ready, version)
    target_raw, created_raw, backed_up_raw = parsed
    all_files = [*created_raw, *backed_up_raw]
    backup_ok = _check_backup_files_intact(backup_dir / "files", backed_up_raw)
    target_valid, missing, modified = _evaluate_installed_files_health(
        safe_id, target_raw, all_files, recorded_hashes, data,
        staging_root=staging_root, backup_root=backup_root,
    )
    return ModHealthStatus(
        mod_id=safe_id, game_id=game_id,
        healthy=(target_valid and missing == 0 and modified == 0 and backup_ok),
        missing_files_count=missing, backup_intact=backup_ok, yield_or_dsx_ready=ready,
        installed_version=version, total_files_count=len(all_files),
        needs_game_verify=(not backup_ok or not target_valid),
        can_auto_repair=(target_valid and (missing > 0 or modified > 0) and backup_ok),
        modified_files_count=modified,
    )


def collect_health_targets(
    backup_root: pathlib.Path, mod_id: str | None
) -> list[tuple[str, pathlib.Path]]:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if mod_id is not None:
        safe_id = sanitize_mod_id(mod_id)
        try:
            bkp_dir = _safe_child_dir(backup_root, safe_id, "backup")
            mf = bkp_dir / "install_manifest.json"
            if not is_sym(mf) and mf.is_file():
                canonical_id = sanitize_mod_id(bkp_dir.name)
                return [(canonical_id, bkp_dir)]
        except (OSError, ValueError):
            return []
        return []
    if not backup_root.is_dir():
        return []
    targets: list[tuple[str, pathlib.Path]] = []
    for mf in sorted(backup_root.glob("*/install_manifest.json")):
        try:
            if is_sym(mf.parent) or is_sym(mf):
                continue
            if mf.resolve().parent.parent != backup_root:
                continue
            targets.append((sanitize_mod_id(mf.parent.name), mf.parent.resolve()))
        except (OSError, ValueError):
            continue
    return targets


def _is_story_only_entry(entry: ModCatalogEntry) -> bool:
    if entry.story_only or any(g in _STORY_ONLY_GAMES for g in entry.games):
        return True
    blob = " ".join((entry.notes, entry.community_review, *entry.prerequisites_ru)).lower()
    return any(marker in blob for marker in _STORY_ONLY_MARKERS)


def _topo_visit_mod(
    mod_id: str,
    catalog: ModCatalog,
    visiting: set[str],
    visited: set[str],
    order: list[ModCatalogEntry],
    unresolved: list[str],
) -> None:
    folded = mod_id.casefold()
    if folded in visited:
        return
    if folded in visiting:
        raise ValueError(f"Cyclic mod dependency detected involving {mod_id!r}")
    try:
        entry = catalog.get(mod_id)
    except KeyError:
        if mod_id not in unresolved:
            unresolved.append(mod_id)
        return
    visiting.add(folded)
    for dep_id in entry.requires:
        _topo_visit_mod(dep_id, catalog, visiting, visited, order, unresolved)
    visiting.remove(folded)
    visited.add(folded)
    order.append(entry)


def build_install_plan(
    mod_id: str,
    catalog: ModCatalog,
    *,
    installed_ids: Collection[str] = (),
) -> dict[str, Any]:
    """Compute a deterministic topological install plan for a mod and its dependencies."""
    target_entry = catalog.get(mod_id)
    installed_fold = {sanitize_mod_id(mid).casefold() for mid in installed_ids if mid}
    order: list[ModCatalogEntry] = []
    unresolved: list[str] = []
    _topo_visit_mod(target_entry.id, catalog, set(), set(), order, unresolved)
    steps: list[dict[str, Any]] = []
    missing_deps: list[str] = list(unresolved)
    manual_prereqs: list[str] = []
    seen_prereqs: set[str] = set()
    story_only = False
    for entry in order:
        is_target = entry.id.casefold() == target_entry.id.casefold()
        already = entry.id.casefold() in installed_fold
        if not is_target and not already and entry.id not in missing_deps:
            missing_deps.append(entry.id)
        story_only = story_only or _is_story_only_entry(entry)
        for prereq in entry.prerequisites_ru:
            if prereq not in seen_prereqs:
                seen_prereqs.add(prereq)
                manual_prereqs.append(prereq)
        steps.append({
            "mod_id": entry.id,
            "name": entry.name,
            "role": entry.role,
            "tier": entry.tier,
            "asset_type": entry.asset_type,
            "requires_manual_exec": entry.requires_manual_exec,
            "already_installed": already,
            "is_target": is_target,
            "requires": list(entry.requires),
        })
    return {
        "mod_id": target_entry.id,
        "ordered_steps": steps,
        "missing_dependencies": missing_deps,
        "manual_prerequisites": manual_prereqs,
        "story_only": story_only,
    }


def _collect_mod_overlaps(
    safe_id: str,
    target_root: pathlib.Path,
    rel_by_fold: dict[str, str],
    installed_manifests: Sequence[dict[str, object]],
) -> tuple[list[dict[str, Any]], set[str]]:
    overlaps: list[dict[str, Any]] = []
    created_by_mods_folds: set[str] = set()
    self_fold = safe_id.casefold()
    for mf in installed_manifests:
        other_raw = mf.get("mod_id")
        if not isinstance(other_raw, str):
            continue
        resolved_target = safe_resolve_manifest_target_dir(mf.get("target_dir"))
        if resolved_target is None or resolved_target != target_root:
            continue
        created_raw = mf.get("created_files", [])
        backed_raw = mf.get("backed_up_files", [])
        created_list = (
            [x for x in created_raw if isinstance(x, str)] if isinstance(created_raw, list) else []
        )
        backed_list = (
            [x for x in backed_raw if isinstance(x, str)] if isinstance(backed_raw, list) else []
        )
        created_by_mods_folds.update(p.casefold() for p in created_list)
        if other_raw.casefold() == self_fold:
            continue
        other_all_folds = {p.casefold() for p in (*created_list, *backed_list)}
        shared = sorted(rel_by_fold[f] for f in other_all_folds if f in rel_by_fold)
        if shared:
            overlaps.append({"mod_id": other_raw, "files": shared})
    return overlaps, created_by_mods_folds


def _has_directory_collision(target_root: pathlib.Path, dest: pathlib.Path) -> bool:
    if dest.is_dir():
        return True
    cur = dest.parent
    while cur != target_root and cur.is_relative_to(target_root):
        if cur.exists() and not cur.is_dir():
            return True
        cur = cur.parent
    return False


def preview_install_overlap_from_zip(
    safe_id: str,
    zip_fh: Any,
    target_root: pathlib.Path,
    installed_manifests: Sequence[dict[str, object]],
    *,
    max_uncompressed_bytes: int,
) -> dict[str, Any]:
    """Dry-run inspect staged ZIP members for vanilla overwrites & cross-mod overlaps (Zero-PII)."""
    inspect_fn = _facade_hook("inspect_zip_members", inspect_zip_members)
    with zipfile.ZipFile(zip_fh, "r") as zf:
        members = inspect_fn(zf, target_root, max_uncompressed_bytes=max_uncompressed_bytes)
    rel_files = [rel.as_posix() for _info, rel in members]
    rel_by_fold = {rel_str.casefold(): rel_str for rel_str in rel_files}
    overlaps, created_by_mods_folds = _collect_mod_overlaps(
        safe_id, target_root, rel_by_fold, installed_manifests
    )
    overwrites_vanilla: list[str] = []
    directory_collisions: list[str] = []
    for _info, rel in members:
        rel_str = rel.as_posix()
        _assert_no_symlink_target(target_root, rel)
        dest = _resolve_within_root(target_root, rel, "Preview")
        if _has_directory_collision(target_root, dest):
            directory_collisions.append(rel_str)
            continue
        if dest.exists() and rel_str.casefold() not in created_by_mods_folds:
            overwrites_vanilla.append(rel_str)
    return {
        "mod_id": safe_id,
        "relative_files": rel_files,
        "overwrites_vanilla": overwrites_vanilla,
        "overlaps_mods": overlaps,
        "directory_collisions": directory_collisions,
    }
