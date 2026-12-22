"""ZIP raw-header NUL check, atomic staging swap & overlapping-mod backup handoff (Layer 3)."""

from __future__ import annotations

import contextlib
import math
import os
import pathlib
import shutil
import struct
import threading
import uuid
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, BinaryIO, cast

from dualsense_bridge.doctor._fs_primitives import (
    _read_prev_manifest_bytes as _read_prev_manifest_bytes,
)
from dualsense_bridge.doctor._fs_primitives import (
    _restore_prev_manifest as _restore_prev_manifest,
)
from dualsense_bridge.doctor._fs_primitives import (
    stage_artifact_commit_atomic as stage_artifact_commit_atomic,
)
from dualsense_bridge.mods._fs_safe import (
    _is_symlink_or_junction,
    _make_writable,
)
from dualsense_bridge.mods._installer_paths import (
    _MAX_ZIP_COMPONENT_LEN,
    _MAX_ZIP_PATH_DEPTH,
    _MAX_ZIP_RELPATH_LEN,
    _WIN_ILLEGAL_ZIP_CHARS,
    _has_unsafe_zip_chars,
    _is_windows_drive_relative,
    _resolve_within_root,
    _safe_child_dir,
    _safe_rmtree,
    _strip_device_prefix,
    _validate_zip_member_relpath,
)
from dualsense_bridge.mods.catalog import is_windows_reserved_name

_INSTALL_SEQ_LOCK = threading.Lock()
_LAST_INSTALL_SEQ: int = 0


def _find_zip_cd_offset(fp: BinaryIO) -> int:
    fp.seek(0, os.SEEK_END)
    file_size = fp.tell()
    tail_len = min(file_size, 65_557)
    fp.seek(file_size - tail_len)
    tail = fp.read(tail_len)
    pos = tail.rfind(b"PK\x05\x06")
    while pos != -1:
        if pos + 22 <= len(tail):
            cd_size, cd_offset, comment_len = struct.unpack_from("<IIH", tail, pos + 12)
            if pos + 22 + comment_len == len(tail):
                eocd_abs = file_size - tail_len + pos
                if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
                    raise ValueError("ZIP64 central directory offset unavailable")
                return max(0, int(eocd_abs - cd_size))
        pos = tail.rfind(b"PK\x05\x06", 0, pos)
    raise ValueError("Invalid ZIP archive: missing end-of-central-directory record")


def _check_lfh_raw_filenames(fp: BinaryIO, all_infos: Sequence[zipfile.ZipInfo]) -> None:
    for info in all_infos:
        fp.seek(info.header_offset)
        lfh = fp.read(30)
        if len(lfh) != 30 or lfh[:4] != b"PK\x03\x04":
            # Let zipfile.ZipFile.open() raise zipfile.BadZipFile on corrupted local signatures.
            continue
        fname_len = struct.unpack_from("<H", lfh, 26)[0]
        raw_lfh_name = fp.read(fname_len)
        if len(raw_lfh_name) != fname_len:
            raise ValueError("Truncated ZIP local file header filename")
        if b"\x00" in raw_lfh_name:
            raise ValueError("NUL byte (0x00) blocked in ZIP local file header filename")


def _check_cd_raw_filenames(
    fp: BinaryIO, cd_offset: int, expected_count: int, max_files: int
) -> None:
    fp.seek(cd_offset)
    cd_count = 0
    while True:
        sig = fp.read(4)
        if sig != b"PK\x01\x02":
            break
        cd_count += 1
        if cd_count > max_files:
            raise ValueError(f"ZIP archive exceeds max file count ({max_files})")
        rest = fp.read(42)
        if len(rest) != 42:
            raise ValueError("Truncated ZIP central directory header")
        fname_len, extra_len, comment_len = struct.unpack_from("<HHH", rest, 24)
        raw_cd_name = fp.read(fname_len)
        if len(raw_cd_name) != fname_len:
            raise ValueError("Truncated ZIP central directory filename")
        if b"\x00" in raw_cd_name:
            raise ValueError("NUL byte (0x00) blocked in ZIP central directory filename")
        fp.seek(extra_len + comment_len, os.SEEK_CUR)
    if cd_count != expected_count:
        raise ValueError("ZIP central directory entry count mismatch")


def validate_zip_raw_filenames(
    zf: zipfile.ZipFile, all_infos: Sequence[zipfile.ZipInfo], *, max_files: int
) -> None:
    """Inspect raw local-file-header & central-directory filename bytes prior to NUL truncation."""
    fp = getattr(zf, "fp", None)
    if fp is None:
        if isinstance(zf, zipfile.ZipFile):
            raise ValueError("Closed or unreadable ZIP archive stream")
        return
    orig_pos = fp.tell()
    try:
        _check_lfh_raw_filenames(fp, all_infos)
        start_dir = getattr(zf, "start_dir", None)
        cd_offset = (
            start_dir if isinstance(start_dir, int) and start_dir >= 0 else _find_zip_cd_offset(fp)
        )
        _check_cd_raw_filenames(fp, cd_offset, len(all_infos), max_files)
    finally:
        fp.seek(orig_pos)


def collect_preserved_backup_rels(
    backup_files_dir: pathlib.Path,
    target_root: pathlib.Path,
    *,
    max_files: int,
    is_sym: Callable[[pathlib.Path], bool] = _is_symlink_or_junction,
) -> dict[str, pathlib.Path]:
    """Discover crash-preserved regular vanilla backup files under backup_dir/files."""
    if is_sym(backup_files_dir):
        raise ValueError("Refusing symlink/junction orphaned backup files directory")
    if not backup_files_dir.exists():
        return {}
    if not backup_files_dir.is_dir():
        raise ValueError("Corrupt orphaned backup files path (expected directory)")
    files_root = backup_files_dir.resolve()
    preserved: dict[str, pathlib.Path] = {}
    stack: list[pathlib.Path] = [files_root]
    while stack:
        cur = stack.pop()
        with os.scandir(cur) as it:
            entries = list(it)
        for entry in entries:
            child = pathlib.Path(entry.path)
            if is_sym(child):
                raise ValueError("Refusing symlink/junction inside orphaned backup files")
            if entry.is_dir(follow_symlinks=False):
                stack.append(child)
                continue
            if not entry.is_file(follow_symlinks=False):
                raise ValueError("Refusing non-regular file inside orphaned backup files")
            rel_str = child.relative_to(files_root).as_posix()
            rel = _validate_zip_member_relpath(rel_str, target_root)
            if len(preserved) >= max_files:
                raise ValueError(f"Orphaned backup exceeds max file count ({max_files})")
            preserved[rel.as_posix().casefold()] = rel
    return preserved


def restore_unreferenced_preserved(
    preserved: dict[str, pathlib.Path],
    backed_up: Sequence[str],
    backup_files_dir: pathlib.Path,
    target_root: pathlib.Path,
    *,
    restore_fn: Callable[[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path], None],
) -> None:
    """Restore any crash-preserved vanilla files untouched by retry ZIP and prune stale copies."""
    touched_folds = {p.casefold() for p in backed_up}
    files_root = backup_files_dir.resolve()
    for fold_key, rel in preserved.items():
        if fold_key in touched_folds:
            continue
        bkp = _resolve_within_root(files_root, rel, "Orphan backup restore")
        dest = _resolve_within_root(target_root, rel, "Orphan target restore")
        if bkp.is_file():
            restore_fn(bkp, target_root, rel, dest)
        if bkp.is_file():
            with contextlib.suppress(OSError):
                _make_writable(bkp)
                bkp.unlink()


def verify_orphan_backup_affinity_locked(
    safe_id: str,
    target_root: pathlib.Path,
    backup_dir: pathlib.Path,
    preserved: dict[str, pathlib.Path],
    zip_folds: set[str],
    *,
    is_sym: Callable[[pathlib.Path], bool],
    read_manifest_fn: Callable[[pathlib.Path, str], dict[str, object]],
) -> None:
    """Verify crash-orphaned backup_dir belongs to target_root before adoption (BUG-013)."""
    pending_path = backup_dir / "pending_install.json"
    if is_sym(pending_path):
        raise ValueError(f"Refusing symlink/junction pending install marker for {safe_id!r}")
    if pending_path.is_file():
        data = read_manifest_fn(pending_path, f"pending install marker for {safe_id!r}")
        pending_target = safe_resolve_manifest_target_dir(data.get("target_dir"))
        if data.get("mod_id") != safe_id or pending_target != target_root:
            raise ValueError(
                f"Orphaned backup for mod {safe_id!r} belongs to a different target directory"
            )
        return
    if not preserved:
        return
    if not set(preserved.keys()).issubset(zip_folds):
        raise ValueError(
            f"Orphaned backup for mod {safe_id!r} lacks target metadata and contains "
            "unmatched files"
        )
    for rel in preserved.values():
        if not _resolve_within_root(target_root, rel, "Orphan affinity").is_file():
            raise ValueError(
                f"Orphaned backup for mod {safe_id!r} lacks target metadata for target dir"
            )


def _read_prior_planned_created(
    safe_id: str,
    target_root: pathlib.Path,
    preserved: dict[str, pathlib.Path],
    pending_path: pathlib.Path,
    read_manifest_fn: Callable[[pathlib.Path, str], dict[str, object]],
    *,
    max_files: int = 1024,
) -> dict[str, pathlib.Path]:
    """Read validated prior planned_created_files from pending_install.json (excl. preserved)."""
    if not pending_path.is_file():
        return {}
    prev_data = read_manifest_fn(pending_path, f"pending install marker for {safe_id!r}")
    raw_prev = prev_data.get("planned_created_files", [])
    if not isinstance(raw_prev, list) or len(raw_prev) > max_files:
        return {}
    prior: dict[str, pathlib.Path] = {}
    for raw_rel in raw_prev:
        if not isinstance(raw_rel, str):
            continue
        rel = _validate_zip_member_relpath(raw_rel, target_root)
        fold = rel.as_posix().casefold()
        if fold in preserved:
            continue
        prior[fold] = rel
    return prior


def _compute_planned_created_files(
    safe_id: str,
    target_root: pathlib.Path,
    members: Sequence[tuple[zipfile.ZipInfo, pathlib.Path]],
    preserved: dict[str, pathlib.Path],
    pending_path: pathlib.Path,
    read_manifest_fn: Callable[[pathlib.Path, str], dict[str, object]],
) -> list[str]:
    prior_created: set[str] = set()
    if pending_path.is_file():
        prev_data = read_manifest_fn(pending_path, f"pending install marker for {safe_id!r}")
        raw_prev = prev_data.get("planned_created_files", [])
        if isinstance(raw_prev, list):
            prior_created = {p.casefold() for p in raw_prev if isinstance(p, str)}
    planned_created: list[str] = []
    for _info, rel in members:
        rel_posix = rel.as_posix()
        fold = rel_posix.casefold()
        if fold in preserved:
            continue
        if (
            fold in prior_created
            or not _resolve_within_root(target_root, rel, "Plan created check").exists()
        ):
            planned_created.append(rel_posix)
    return planned_created


def _merge_pending_created_marker(
    planned_created: Sequence[str],
    prior_created: dict[str, pathlib.Path],
    target_root: pathlib.Path,
    is_sym: Callable[[pathlib.Path], bool],
) -> list[str]:
    planned_folds = {p.casefold() for p in planned_created}
    pending = list(planned_created)
    for fold, rel in prior_created.items():
        if fold not in planned_folds:
            cand = _resolve_within_root(target_root, rel, "Pending created check")
            if not is_sym(cand) and cand.exists():
                pending.append(rel.as_posix())
    return pending


def prepare_install_backup_dir_locked(
    safe_id: str, target_root: pathlib.Path, zip_fh: BinaryIO, backup_dir: pathlib.Path,
    backup_files_dir: pathlib.Path, manifest_path: pathlib.Path, *, max_uncompressed_bytes: int,
    inspect_fn: Callable[..., list[tuple[zipfile.ZipInfo, pathlib.Path]]],
    collect_preserved_fn: Callable[[pathlib.Path, pathlib.Path], dict[str, pathlib.Path]],
    is_sym: Callable[[pathlib.Path], bool], rmtree_fn: Callable[[pathlib.Path], None],
    write_json: Callable[[pathlib.Path, dict[str, Any]], None],
    read_manifest_fn: Callable[[pathlib.Path, str], dict[str, object]],
) -> tuple[dict[str, pathlib.Path], pathlib.Path, dict[str, pathlib.Path]]:
    """Validate backup_dir affinity & persist pending_install.json prior to ZIP extraction."""
    pending_path = backup_dir / "pending_install.json"
    if is_sym(manifest_path) or is_sym(backup_files_dir) or is_sym(pending_path):
        raise ValueError(f"Refusing symlink/junction in backup dir for {safe_id!r}")
    if manifest_path.is_file():
        raise ValueError(f"Mod {safe_id!r} is already installed; uninstall first.")
    with zipfile.ZipFile(zip_fh, "r") as zf:
        members = inspect_fn(zf, target_root, max_uncompressed_bytes=max_uncompressed_bytes)
    zip_fh.seek(0)
    planned_files = [rel.as_posix() for _info, rel in members]
    preserved: dict[str, pathlib.Path] = {}
    prior_created: dict[str, pathlib.Path] = {}
    if backup_dir.exists():
        preserved = collect_preserved_fn(backup_files_dir, target_root)
        verify_orphan_backup_affinity_locked(
            safe_id, target_root, backup_dir, preserved, {p.casefold() for p in planned_files},
            is_sym=is_sym, read_manifest_fn=read_manifest_fn,
        )
        prior_created = _read_prior_planned_created(
            safe_id, target_root, preserved, pending_path, read_manifest_fn
        )
    planned_created = _compute_planned_created_files(
        safe_id, target_root, members, preserved, pending_path, read_manifest_fn
    )
    pending_created = _merge_pending_created_marker(
        planned_created, prior_created, target_root, is_sym
    )
    if backup_dir.exists() and not preserved:
        rmtree_fn(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    write_json(
        pending_path,
        {
            "mod_id": safe_id, "target_dir": str(target_root),
            "planned_files": planned_files, "planned_created_files": pending_created,
        },
    )
    return preserved, pending_path, prior_created


def manifest_order_key(data: dict[str, object], fallback_id: str) -> tuple[int, float, str]:
    """Return total-order install key (install_seq, safe installed_at, mod_id)."""
    raw_seq = data.get("install_seq", 0)
    seq = raw_seq if (isinstance(raw_seq, int) and not isinstance(raw_seq, bool)) else 0
    raw_ts = data.get("installed_at", 0.0)
    ts = 0.0
    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
        try:
            cand = float(raw_ts)
            if math.isfinite(cand):
                ts = cand
        except OverflowError:
            ts = 0.0
    mid = data.get("mod_id")
    return (seq, ts, mid if isinstance(mid, str) else fallback_id)


def allocate_install_seq(manifests: Sequence[dict[str, object]]) -> int:
    """Allocate a strictly increasing monotonic install sequence number."""
    global _LAST_INSTALL_SEQ
    max_disk = 0
    for mf in manifests:
        raw_seq = mf.get("install_seq", 0)
        if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) and raw_seq > max_disk:
            max_disk = raw_seq
    with _INSTALL_SEQ_LOCK:
        _LAST_INSTALL_SEQ = max(_LAST_INSTALL_SEQ, max_disk) + 1
        return _LAST_INSTALL_SEQ


def _has_unsafe_manifest_target_chars(raw_target: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or 0x80 <= ord(ch) <= 0x9F
        or 0xD800 <= ord(ch) <= 0xDFFF
        for ch in raw_target
    )


def safe_resolve_manifest_target_dir(raw_target: object) -> pathlib.Path | None:
    """Validate on-disk manifest target_dir syntax BEFORE calling Path.resolve() (SEC-019)."""
    if not isinstance(raw_target, str) or not raw_target:
        return None
    if _has_unsafe_manifest_target_chars(raw_target):
        return None
    stripped, had_prefix, is_unc_or_device = _strip_device_prefix(raw_target)
    if had_prefix or is_unc_or_device or _is_windows_drive_relative(stripped):
        return None
    has_drive = len(stripped) >= 2 and stripped[0].isalpha() and stripped[1] == ":"
    after_drive = stripped[2:] if has_drive else stripped
    if ":" in after_drive or any(ch in _WIN_ILLEGAL_ZIP_CHARS for ch in after_drive):
        return None
    raw_path = pathlib.Path(stripped)
    if not raw_path.is_absolute() or _is_symlink_or_junction(raw_path):
        return None
    try:
        resolved = raw_path.resolve()
    except OSError:
        return None
    res_stripped, _, is_res_unc = _strip_device_prefix(str(resolved))
    if is_res_unc:
        return None
    clean = pathlib.Path(res_stripped)
    return clean if clean.is_absolute() else None


def filter_safe_target_manifests(
    manifests: Sequence[dict[str, object]],
) -> list[dict[str, object]]:
    """Filter out manifests carrying unsafe/UNC/device/relative target_dir strings."""
    return [
        mf
        for mf in manifests
        if safe_resolve_manifest_target_dir(mf.get("target_dir")) is not None
    ]


def _validate_relpath_syntax(raw_name: str) -> pathlib.Path:
    """Validate relative manifest path syntax in pure Python (zero per-file syscalls)."""
    if _has_unsafe_zip_chars(raw_name):
        raise ValueError(
            f"Control character or BiDi/surrogate blocked in manifest path: {raw_name!r}"
        )
    if any(ch in _WIN_ILLEGAL_ZIP_CHARS for ch in raw_name):
        raise ValueError(f"Illegal Windows filename character blocked in manifest: {raw_name!r}")
    normalized = raw_name.replace("\\", "/")
    if not normalized or normalized.startswith("/") or ":" in normalized:
        raise ValueError(f"Unsafe manifest relative path blocked: {raw_name!r}")
    parts = [p for p in normalized.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Path traversal blocked in manifest path: {raw_name!r}")
    if len(parts) > _MAX_ZIP_PATH_DEPTH:
        raise ValueError(
            f"Manifest path exceeds max depth ({_MAX_ZIP_PATH_DEPTH}): {raw_name!r}"
        )
    for part in parts:
        if len(part) > _MAX_ZIP_COMPONENT_LEN:
            raise ValueError(f"Manifest path component exceeds max length: {raw_name!r}")
        if part.endswith((".", " ")) or is_windows_reserved_name(part):
            raise ValueError(f"Unsafe Windows filename component blocked: {raw_name!r}")
    if len("/".join(parts)) > _MAX_ZIP_RELPATH_LEN:
        raise ValueError(f"Manifest path exceeds max length ({_MAX_ZIP_RELPATH_LEN})")
    return pathlib.Path(*parts)


_NewerModInfo = tuple[tuple[int, float, str], str, pathlib.Path, dict[str, object]]


def _collect_newer_same_target_mods(
    backup_root: pathlib.Path,
    safe_id: str,
    target_root: pathlib.Path,
    self_order_key: tuple[int, float, str],
    installed_manifests: Sequence[dict[str, object]],
) -> list[_NewerModInfo]:
    newer: list[_NewerModInfo] = []
    self_fold = safe_id.casefold()
    for mf in installed_manifests:
        other_id = mf.get("mod_id")
        if not isinstance(other_id, str) or other_id.casefold() == self_fold:
            continue
        resolved_target = safe_resolve_manifest_target_dir(mf.get("target_dir"))
        if resolved_target is None or resolved_target != target_root:
            continue
        other_key = manifest_order_key(mf, other_id)
        if other_key > self_order_key:
            other_dir = _safe_child_dir(backup_root, other_id, "backup")
            newer.append((other_key, other_id, other_dir, dict(mf)))
    newer.sort(key=lambda item: item[0])
    return newer


def _str_list_field(mf: dict[str, object], key: str) -> list[str]:
    raw = mf.get(key, [])
    if not isinstance(raw, list):
        return []
    return [x for x in cast(list[object], raw) if isinstance(x, str)]


def _resolve_peer_files_root(
    backup_root_resolved: pathlib.Path,
    odir: pathlib.Path,
    *,
    create: bool,
    is_sym: Callable[[pathlib.Path], bool],
) -> pathlib.Path:
    """Resolve and strictly contain peer mod backup_dir/files against NTFS junctions (SEC-001)."""
    if is_sym(backup_root_resolved) or is_sym(odir):
        raise ValueError("Refusing symlink/junction in peer mod backup directory")
    if odir.parent != backup_root_resolved:
        raise ValueError("Peer mod backup directory escaped backup root")
    other_files_dir = odir / "files"
    if is_sym(other_files_dir):
        raise ValueError("Refusing symlink/junction in peer mod backup/files directory")
    if other_files_dir.exists():
        if not other_files_dir.is_dir():
            raise ValueError("Corrupt peer mod backup/files path (expected directory)")
        resolved = other_files_dir.resolve()
    elif create:
        other_files_dir.mkdir(parents=True, exist_ok=True)
        if is_sym(other_files_dir):
            raise ValueError("Refusing symlink/junction in peer mod backup/files directory")
        resolved = other_files_dir.resolve()
    else:
        resolved = other_files_dir
    if resolved.parent != odir or not resolved.is_relative_to(backup_root_resolved):
        raise ValueError("Peer mod backup/files directory escaped backup root")
    return resolved


def _verify_rel_no_symlink(
    root: pathlib.Path,
    rel: pathlib.Path,
    verified_dirs: set[pathlib.Path],
    is_sym: Callable[[pathlib.Path], bool],
) -> pathlib.Path:
    """Verify every directory component (cached) and leaf under root is not a symlink/junction."""
    cursor = root
    for part in rel.parts[:-1]:
        cursor = cursor / part
        if cursor not in verified_dirs:
            if is_sym(cursor):
                raise ValueError("Refusing symlink/junction inside peer mod backup/files")
            verified_dirs.add(cursor)
    candidate = cursor / rel.parts[-1]
    if is_sym(candidate):
        raise ValueError("Refusing symlink/junction inside peer mod backup/files")
    return candidate


@dataclass(slots=True)
class _PeerModState:
    mod_id: str
    backup_dir: pathlib.Path
    manifest: dict[str, object]
    created: dict[str, str]
    backed_up: dict[str, str]
    files_root: pathlib.Path | None = None
    verified_dirs: set[pathlib.Path] = field(default_factory=set)
    dirty: bool = False


@dataclass(frozen=True, slots=True)
class OverlapHandoffPlan:
    """Validated, side-effect-free non-LIFO overlap handoff plan ready for atomic commit."""

    backup_root: pathlib.Path
    direct_created: list[str]
    direct_backed_up: list[str]
    backup_copies: tuple[tuple[pathlib.Path, pathlib.Path, pathlib.Path], ...] = ()
    updated_manifests: tuple[tuple[pathlib.Path, dict[str, object]], ...] = ()
    stale_backups: tuple[tuple[pathlib.Path, pathlib.Path, pathlib.Path], ...] = ()
    touched_peers: tuple[tuple[str, pathlib.Path], ...] = ()


def _build_peer_index(
    newer: Sequence[_NewerModInfo],
) -> tuple[list[_PeerModState], dict[str, _PeerModState]]:
    peers: list[_PeerModState] = []
    next_owner_by_fold: dict[str, _PeerModState] = {}
    for _key, oid, odir, omf in newer:
        created_map: dict[str, str] = {}
        for item in _str_list_field(omf, "created_files"):
            created_map.setdefault(item.casefold(), item)
        backed_map: dict[str, str] = {}
        for item in _str_list_field(omf, "backed_up_files"):
            backed_map.setdefault(item.casefold(), item)
        peer = _PeerModState(
            mod_id=oid, backup_dir=odir, manifest=omf, created=created_map, backed_up=backed_map
        )
        peers.append(peer)
        for fold in created_map:
            next_owner_by_fold.setdefault(fold, peer)
        for fold in backed_map:
            next_owner_by_fold.setdefault(fold, peer)
    return peers, next_owner_by_fold


def _ensure_peer_files_root(
    peer: _PeerModState,
    backup_root_resolved: pathlib.Path,
    is_sym: Callable[[pathlib.Path], bool],
) -> pathlib.Path:
    if peer.files_root is None:
        peer.files_root = _resolve_peer_files_root(
            backup_root_resolved, peer.backup_dir, create=False, is_sym=is_sym
        )
        peer.verified_dirs.add(peer.files_root)
    return peer.files_root


def _plan_created_handoff(
    rel_str: str,
    peer: _PeerModState,
    backup_root_resolved: pathlib.Path,
    stale_backups: list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]],
    is_sym: Callable[[pathlib.Path], bool],
) -> None:
    rel_fold = rel_str.casefold()
    moved = peer.backed_up.pop(rel_fold, None)
    if moved is None:
        return
    peer.created.setdefault(rel_fold, moved)
    peer.dirty = True
    rel_path = _validate_relpath_syntax(moved)
    peer_files_root = _ensure_peer_files_root(peer, backup_root_resolved, is_sym)
    stale_path = _verify_rel_no_symlink(peer_files_root, rel_path, peer.verified_dirs, is_sym)
    stale_backups.append((peer_files_root, rel_path, stale_path))


def _plan_backed_up_handoff(
    rel_str: str,
    peer: _PeerModState,
    self_files_root: pathlib.Path,
    self_verified_dirs: set[pathlib.Path],
    backup_root_resolved: pathlib.Path,
    backup_copies: list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]],
    touched_peer_map: dict[str, pathlib.Path],
    is_sym: Callable[[pathlib.Path], bool],
) -> None:
    rel_fold = rel_str.casefold()
    rel_path = _validate_relpath_syntax(rel_str)
    src_bkp = _verify_rel_no_symlink(self_files_root, rel_path, self_verified_dirs, is_sym)
    peer_files_root = _ensure_peer_files_root(peer, backup_root_resolved, is_sym)
    _verify_rel_no_symlink(peer_files_root, rel_path, peer.verified_dirs, is_sym)
    backup_copies.append((src_bkp, peer_files_root, rel_path))
    touched_peer_map[peer.mod_id] = peer.backup_dir
    if rel_fold in peer.created:
        del peer.created[rel_fold]
        peer.backed_up.setdefault(rel_fold, rel_str)
        peer.dirty = True


def _collect_handoff_entries(
    created_raw: list[str],
    backed_up_raw: list[str],
    next_owner_by_fold: dict[str, _PeerModState],
    self_files_root: pathlib.Path,
    backup_root_resolved: pathlib.Path,
    is_sym: Callable[[pathlib.Path], bool],
) -> tuple[
    list[str],
    list[str],
    list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]],
    list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]],
    dict[str, pathlib.Path],
]:
    self_verified_dirs: set[pathlib.Path] = {self_files_root}
    direct_created: list[str] = []
    direct_backed_up: list[str] = []
    backup_copies: list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]] = []
    stale_backups: list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]] = []
    touched_peer_map: dict[str, pathlib.Path] = {}
    for rel_str in created_raw:
        peer = next_owner_by_fold.get(rel_str.casefold())
        if peer is None:
            direct_created.append(rel_str)
        else:
            _plan_created_handoff(rel_str, peer, backup_root_resolved, stale_backups, is_sym)
            if peer.dirty:
                touched_peer_map[peer.mod_id] = peer.backup_dir
    for rel_str in backed_up_raw:
        peer = next_owner_by_fold.get(rel_str.casefold())
        if peer is None:
            direct_backed_up.append(rel_str)
        else:
            _plan_backed_up_handoff(
                rel_str, peer, self_files_root, self_verified_dirs,
                backup_root_resolved, backup_copies, touched_peer_map, is_sym,
            )
    return direct_created, direct_backed_up, backup_copies, stale_backups, touched_peer_map


def _collect_updated_peer_manifests(
    peers: Sequence[_PeerModState],
    touched_peer_map: dict[str, pathlib.Path],
) -> list[tuple[pathlib.Path, dict[str, object]]]:
    updated: list[tuple[pathlib.Path, dict[str, object]]] = []
    for peer in peers:
        if peer.dirty:
            peer.manifest["created_files"] = list(peer.created.values())
            peer.manifest["backed_up_files"] = list(peer.backed_up.values())
            updated.append((peer.backup_dir / "install_manifest.json", peer.manifest))
            touched_peer_map[peer.mod_id] = peer.backup_dir
    return updated


def plan_overlapping_uninstall_locked(
    backup_root: pathlib.Path,
    safe_id: str,
    backup_dir: pathlib.Path,
    target_root: pathlib.Path,
    created_raw: list[str],
    backed_up_raw: list[str],
    self_order_key: tuple[int, float, str],
    *,
    installed_manifests: Sequence[dict[str, object]],
    prevalidate_fn: Callable[..., object],
    is_sym: Callable[[pathlib.Path], bool] = _is_symlink_or_junction,
) -> OverlapHandoffPlan:
    """Compute a validated, zero-mutation non-LIFO overlap handoff plan in O(total_files)."""
    backup_root_resolved = backup_root.resolve()
    newer = _collect_newer_same_target_mods(
        backup_root_resolved, safe_id, target_root, self_order_key, installed_manifests
    )
    if not newer:
        return OverlapHandoffPlan(
            backup_root=backup_root_resolved,
            direct_created=list(created_raw),
            direct_backed_up=list(backed_up_raw),
        )
    self_files_dir = backup_dir / "files"
    prevalidate_fn(target_root, self_files_dir, created_raw, backed_up_raw, require_backups=True)
    if is_sym(self_files_dir):
        raise ValueError("Refusing symlink/junction backup files directory")
    peers, next_owner_by_fold = _build_peer_index(newer)
    direct_created, direct_backed_up, backup_copies, stale_backups, touched_peer_map = (
        _collect_handoff_entries(
            created_raw, backed_up_raw, next_owner_by_fold,
            self_files_dir.resolve(), backup_root_resolved, is_sym,
        )
    )
    updated_manifests = _collect_updated_peer_manifests(peers, touched_peer_map)
    return OverlapHandoffPlan(
        backup_root=backup_root_resolved,
        direct_created=direct_created,
        direct_backed_up=direct_backed_up,
        backup_copies=tuple(backup_copies),
        updated_manifests=tuple(updated_manifests),
        stale_backups=tuple(stale_backups),
        touched_peers=tuple(touched_peer_map.items()),
    )


def _rollback_handoff_commit(
    saved_files: list[tuple[pathlib.Path, pathlib.Path | None]],
    saved_manifests: list[tuple[pathlib.Path, bytes | object]],
    is_sym: Callable[[pathlib.Path], bool],
) -> None:
    for mf_path, prev_bytes in reversed(saved_manifests):
        _restore_prev_manifest(mf_path, prev_bytes, is_sym)
    for dst_path, saved_copy in reversed(saved_files):
        with contextlib.suppress(OSError):
            if saved_copy is None:
                if dst_path.is_file() and not is_sym(dst_path):
                    _make_writable(dst_path)
                    dst_path.unlink()
            elif saved_copy.is_file() and not is_sym(dst_path):
                _make_writable(dst_path)
                shutil.copy2(saved_copy, dst_path)


def _unlink_stale_handoff_backups(
    plan: OverlapHandoffPlan,
    is_sym: Callable[[pathlib.Path], bool],
) -> None:
    verified_roots: dict[pathlib.Path, set[pathlib.Path]] = {}
    for peer_files_root, rel_path, stale_path in plan.stale_backups:
        vdirs = verified_roots.get(peer_files_root)
        if vdirs is None:
            _resolve_peer_files_root(
                plan.backup_root, peer_files_root.parent, create=False, is_sym=is_sym
            )
            vdirs = {peer_files_root}
            verified_roots[peer_files_root] = vdirs
        checked = _verify_rel_no_symlink(peer_files_root, rel_path, vdirs, is_sym)
        if checked != stale_path:
            raise ValueError("Stale handoff backup path changed unexpectedly")
        with contextlib.suppress(OSError):
            if checked.is_file() and not is_sym(checked):
                _make_writable(checked)
                checked.unlink()


def _stage_handoff_backup_copies(
    plan: OverlapHandoffPlan,
    backup_copy_fn: Callable[[pathlib.Path, pathlib.Path, pathlib.Path], None],
    is_sym: Callable[[pathlib.Path], bool],
    saved_files: list[tuple[pathlib.Path, pathlib.Path | None]],
    undo_holder: list[pathlib.Path],
) -> None:
    resolved_roots: dict[pathlib.Path, tuple[pathlib.Path, set[pathlib.Path]]] = {}
    for idx, (src_bkp, peer_files_root, rel_path) in enumerate(plan.backup_copies):
        cached = resolved_roots.get(peer_files_root)
        if cached is None:
            safe_root = _resolve_peer_files_root(
                plan.backup_root, peer_files_root.parent, create=True, is_sym=is_sym
            )
            cached = (safe_root, {safe_root})
            resolved_roots[peer_files_root] = cached
        safe_root, vdirs = cached
        dst_path = _verify_rel_no_symlink(safe_root, rel_path, vdirs, is_sym)
        if dst_path.is_file():
            if not undo_holder:
                undo_dir = plan.backup_root / f".handoff_undo_{uuid.uuid4().hex}"
                undo_holder.append(undo_dir)
                undo_dir.mkdir(parents=True, exist_ok=False)
            saved_copy = undo_holder[0] / f"f_{idx}.bak"
            shutil.copy2(dst_path, saved_copy)
            saved_files.append((dst_path, saved_copy))
        else:
            saved_files.append((dst_path, None))
        backup_copy_fn(src_bkp, safe_root, rel_path)


def commit_overlapping_uninstall_plan(
    plan: OverlapHandoffPlan,
    *,
    backup_copy_fn: Callable[[pathlib.Path, pathlib.Path, pathlib.Path], None],
    write_json: Callable[[pathlib.Path, dict[str, object]], None],
    is_sym: Callable[[pathlib.Path], bool] = _is_symlink_or_junction,
) -> None:
    """Commit planned peer backup copies, manifests & stale unlinks atomically with rollback."""
    if not (plan.backup_copies or plan.updated_manifests or plan.stale_backups):
        return
    undo_holder: list[pathlib.Path] = []
    saved_files: list[tuple[pathlib.Path, pathlib.Path | None]] = []
    saved_manifests: list[tuple[pathlib.Path, bytes | object]] = []
    try:
        _stage_handoff_backup_copies(plan, backup_copy_fn, is_sym, saved_files, undo_holder)
        for mf_path, omf in plan.updated_manifests:
            saved_manifests.append((mf_path, _read_prev_manifest_bytes(mf_path, is_sym)))
            write_json(mf_path, omf)
    except BaseException:
        _rollback_handoff_commit(saved_files, saved_manifests, is_sym)
        raise
    finally:
        if undo_holder and undo_holder[0].exists():
            with contextlib.suppress(OSError, ValueError):
                _safe_rmtree(undo_holder[0])
    _unlink_stale_handoff_backups(plan, is_sym)


def handoff_overlapping_uninstall_locked(
    backup_root: pathlib.Path,
    safe_id: str,
    backup_dir: pathlib.Path,
    target_root: pathlib.Path,
    created_raw: list[str],
    backed_up_raw: list[str],
    self_order_key: tuple[int, float, str],
    *,
    installed_manifests: Sequence[dict[str, object]],
    prevalidate_fn: Callable[..., object],
    backup_copy_fn: Callable[[pathlib.Path, pathlib.Path, pathlib.Path], None],
    write_json: Callable[[pathlib.Path, dict[str, object]], None],
    is_sym: Callable[[pathlib.Path], bool] = _is_symlink_or_junction,
) -> tuple[list[str], list[str]]:
    """Hand off overlapping file ownership/vanilla backups to newer installed mods on non-LIFO."""
    plan = plan_overlapping_uninstall_locked(
        backup_root,
        safe_id,
        backup_dir,
        target_root,
        created_raw,
        backed_up_raw,
        self_order_key,
        installed_manifests=installed_manifests,
        prevalidate_fn=prevalidate_fn,
        is_sym=is_sym,
    )
    commit_overlapping_uninstall_plan(
        plan, backup_copy_fn=backup_copy_fn, write_json=write_json, is_sym=is_sym
    )
    return plan.direct_created, plan.direct_backed_up
