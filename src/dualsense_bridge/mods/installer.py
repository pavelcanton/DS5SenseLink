"""Safe local .zip staging, Zip-Slip/symlink defense & 1-click rollback (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import io
import logging
import os
import pathlib
import re
import shutil
import stat
import threading
import time
import uuid
import weakref
import zipfile
from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass
from typing import BinaryIO

from dualsense_bridge.mods._fs_safe import (
    _IO_REPARSE_TAG_MOUNT_POINT,
    MAX_MANIFEST_BYTES,
    _is_junction_path,
    _is_symlink_or_junction,
    _make_writable,
    _verify_open_handle_path,
    atomic_write_bytes,
    atomic_write_json,
    read_bounded_json_file,
    scrub_windows_paths,
)
from dualsense_bridge.mods._installer_paths import (
    _ALLOWED_PF_GAME_LIBRARY_SUBPATHS,
    _BLOCKED_ZIP_EXTENSIONS,
    _WIN_ILLEGAL_ZIP_CHARS,
    _assert_no_symlink_target,
    _ensure_parent_dirs,
    _get_exact_blocked_roots,
    _get_program_files_roots,
    _get_protected_roots,
    _has_blocked_zip_extension,
    _is_allowed_pf_game_subdir,
    _is_windows_drive_relative,
    _normalize_for_compare,
    _prune_empty_parents,
    _register_zip_path,
    _resolve_within_root,
    _safe_child_dir,
    _safe_rmtree,
    _strip_device_prefix,
    _validate_max_uncompressed_bytes,
    _validate_zip_info_entry,
    _validate_zip_member_relpath,
    validate_safe_game_dir,
)
from dualsense_bridge.mods.catalog import ModCatalog, is_windows_reserved_name, sanitize_mod_id
from dualsense_bridge.mods.downloader import (
    DEFAULT_MAX_DOWNLOAD_BYTES,
    ModDownloader,
    StagedModRecord,
    get_mod_stage_lock,
    sanitize_filename,
)
from dualsense_bridge.paths import (
    default_mods_backup_dir,
    default_mods_staging_dir,
)

MAX_ZIP_UPLOAD_BYTES: int = 100 * 1024 * 1024  # 100 MiB upload cap
MAX_ZIP_FILES: int = 512
MAX_ZIP_UNCOMPRESSED_BYTES: int = 250 * 1024 * 1024  # 250 MiB zip-bomb cap
MAX_ZIP_COMPRESSION_RATIO: int = 100
_ZIP_RATIO_CHECK_THRESHOLD_BYTES: int = 1024 * 1024

_LOGGER = logging.getLogger(__name__)
_SHA256_HEX_RE = re.compile(r"^[a-fA-F0-9]{64}$")


@dataclass(frozen=True, slots=True)
class InstalledModRecord:
    """Manifest of an installed .zip mod supporting clean 1-click rollback."""

    mod_id: str
    target_dir: str
    zip_sha256: str
    created_files: tuple[str, ...]
    backed_up_files: tuple[str, ...]
    installed_at: float
    version: str = ""
    game_id: str = ""

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["created_files"] = list(self.created_files)
        data["backed_up_files"] = list(self.backed_up_files)
        return data

    def to_public_dict(self) -> dict[str, object]:
        """Return Zero-PII installed record strictly excluding target_dir."""
        return {
            "mod_id": self.mod_id,
            "game_id": self.game_id,
            "version": self.version,
            "zip_sha256": self.zip_sha256,
            "created_files_count": len(self.created_files),
            "backed_up_files_count": len(self.backed_up_files),
            "installed_at": self.installed_at,
        }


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

    def to_public_dict(self) -> dict[str, object]:
        """Return Zero-PII health status with strictly NO absolute paths."""
        return {
            "mod_id": self.mod_id,
            "game_id": self.game_id,
            "healthy": self.healthy,
            "missing_files_count": self.missing_files_count,
            "total_files_count": self.total_files_count,
            "backup_intact": self.backup_intact,
            "yield_or_dsx_ready": self.yield_or_dsx_ready,
            "installed_version": self.installed_version,
        }


def _write_member_bounded(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, dest: pathlib.Path, remaining_bytes: int
) -> int:
    if _is_symlink_or_junction(dest.parent):
        raise ValueError(
            "Refusing to write inside symlink/junction target directory: "
            f"{scrub_windows_paths(str(dest.parent))}"
        )
    if _is_symlink_or_junction(dest):
        raise ValueError(
            "Refusing to overwrite symlink/junction inside target: "
            f"{scrub_windows_paths(str(dest))}"
        )
    if dest.is_dir():
        raise ValueError(
            f"Refusing to overwrite directory with file: {scrub_windows_paths(str(dest))}"
        )
    written = 0
    safe_stem = dest.stem[:64] or "mod"
    tmp = dest.with_name(f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with zf.open(info, "r") as src_stream, tmp.open("xb") as out_stream:
            while True:
                chunk = src_stream.read(65_536)
                if not chunk:
                    break
                written += len(chunk)
                if written > remaining_bytes:
                    raise ValueError("ZIP archive exceeded actual decompressed size cap (zip-bomb)")
                if written > info.file_size:
                    raise ValueError(
                        "ZIP member decompressed bytes exceeded declared header size (zip-bomb)"
                    )
                out_stream.write(chunk)
            out_stream.flush()
            os.fsync(out_stream.fileno())
        if _is_symlink_or_junction(dest):
            raise ValueError(
                "Refusing to overwrite symlink/junction inside target: "
                f"{scrub_windows_paths(str(dest))}"
            )
        _make_writable(dest)
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return written


def _prevalidate_rollback_entries(
    target_root: pathlib.Path,
    backup_files_dir: pathlib.Path,
    created: Sequence[object],
    backed_up: Sequence[object],
    *,
    require_backups: bool = False,
) -> tuple[list[pathlib.Path], list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]]]:
    if len(created) > MAX_ZIP_FILES or len(backed_up) > MAX_ZIP_FILES:
        raise ValueError(f"Rollback manifest exceeds max file count ({MAX_ZIP_FILES})")
    if _is_symlink_or_junction(backup_files_dir):
        raise ValueError("Refusing rollback from symlink/junction backup directory")
    backup_root = backup_files_dir.resolve()
    val_created: list[pathlib.Path] = []
    for raw_item in reversed(created):
        if not isinstance(raw_item, str):
            raise ValueError("Corrupt rollback manifest: non-string created_files entry")
        rel = _validate_zip_member_relpath(raw_item, target_root)
        _assert_no_symlink_target(target_root, rel)
        val_created.append(_resolve_within_root(target_root, rel, "Rollback remove"))
    val_backed_up: list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]] = []
    for raw_item in reversed(backed_up):
        if not isinstance(raw_item, str):
            raise ValueError("Corrupt rollback manifest: non-string backed_up_files entry")
        rel = _validate_zip_member_relpath(raw_item, target_root)
        _assert_no_symlink_target(target_root, rel)
        _assert_no_symlink_target(backup_root, rel)
        bkp = _resolve_within_root(backup_root, rel, "Rollback backup")
        target = _resolve_within_root(target_root, rel, "Rollback restore")
        if target.is_dir():
            raise ValueError(
                f"Rollback restore collision: target is a directory: {rel.as_posix()!r}"
            )
        if require_backups:
            if _is_symlink_or_junction(bkp):
                raise ValueError(
                    f"Refusing rollback restore from symlink/junction backup: {rel.as_posix()!r}"
                )
            try:
                bkp_st = os.lstat(bkp)
            except FileNotFoundError as exc:
                raise FileNotFoundError(
                    f"Missing backup file required for rollback restore: {rel.as_posix()!r}"
                ) from exc
            if not stat.S_ISREG(bkp_st.st_mode):
                raise ValueError(
                    f"Refusing rollback restore from non-regular backup: {rel.as_posix()!r}"
                )
        val_backed_up.append((rel, bkp, target))
    return val_created, val_backed_up


def _atomic_restore_backup_file(
    bkp: pathlib.Path,
    target_root: pathlib.Path,
    rel: pathlib.Path,
    target: pathlib.Path,
) -> None:
    if _is_symlink_or_junction(bkp):
        raise ValueError(
            f"Refusing rollback restore from symlink/junction backup: {rel.as_posix()!r}"
        )
    _assert_no_symlink_target(target_root, rel)
    resolved_target = _resolve_within_root(target_root, rel, "Rollback restore")
    _ensure_parent_dirs(resolved_target.parent, target_root, [])
    _assert_no_symlink_target(target_root, rel)
    resolved_target = _resolve_within_root(target_root, rel, "Rollback restore")
    safe_stem = resolved_target.stem[:64] or "restore"
    tmp = resolved_target.with_name(f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with bkp.open("rb") as src_fh:
            fd = src_fh.fileno()
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    f"Refusing rollback restore from non-regular backup: {rel.as_posix()!r}"
                )
            _verify_open_handle_path(fd, bkp)
            with tmp.open("xb") as out_fh:
                shutil.copyfileobj(src_fh, out_fh, length=65_536)
                out_fh.flush()
                os.fsync(out_fh.fileno())
        with contextlib.suppress(OSError):
            os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        _assert_no_symlink_target(target_root, rel)
        if _is_symlink_or_junction(resolved_target):
            raise ValueError(
                f"Refusing rollback restore over symlink/junction: {rel.as_posix()!r}"
            )
        _make_writable(resolved_target)
        os.replace(tmp, resolved_target)
    except BaseException:
        with contextlib.suppress(OSError):
            _make_writable(tmp)
            tmp.unlink()
        raise


def _rollback_changes(
    target_root: pathlib.Path,
    backup_files_dir: pathlib.Path,
    created: Sequence[str],
    backed_up: Sequence[str],
    created_dirs: Sequence[pathlib.Path] = (),
    *,
    prune_parents: bool = True,
    require_backups: bool = False,
) -> tuple[int, int]:
    val_created, val_backed_up = _prevalidate_rollback_entries(
        target_root,
        backup_files_dir,
        created,
        backed_up,
        require_backups=require_backups,
    )
    removed_count = 0
    restored_count = 0
    for target in val_created:
        if target.is_file():
            _make_writable(target)
            target.unlink()
            if prune_parents:
                _prune_empty_parents(target, target_root)
            removed_count += 1
    for rel, bkp, target in val_backed_up:
        if require_backups or bkp.is_file():
            _atomic_restore_backup_file(bkp, target_root, rel, target)
            restored_count += 1
    for created_dir in reversed(created_dirs):
        with contextlib.suppress(OSError):
            created_dir.rmdir()
    return removed_count, restored_count


def inspect_zip_members(
    zf: zipfile.ZipFile,
    target_root: pathlib.Path,
    *,
    max_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
) -> list[tuple[zipfile.ZipInfo, pathlib.Path]]:
    """Validate ZIP entries against Zip-Slip, symlinks, executables, collisions & zip-bomb caps."""
    max_cap = _validate_max_uncompressed_bytes(max_uncompressed_bytes)
    all_infos = zf.infolist()
    if len(all_infos) > MAX_ZIP_FILES:
        raise ValueError(f"ZIP archive exceeds max file count ({MAX_ZIP_FILES})")
    entries: list[tuple[zipfile.ZipInfo, pathlib.Path]] = []
    seen_casefold: set[str] = set()
    seen_dirs: set[str] = set()
    total_size = 0
    total_compressed = 0
    for info in all_infos:
        _validate_zip_info_entry(info)
        if info.is_dir():
            _validate_zip_member_relpath(info.filename, target_root)
            if info.file_size != 0:
                raise ValueError(f"Non-empty directory entry blocked in ZIP: {info.filename!r}")
            continue
        total_size += max(0, info.file_size)
        if total_size > max_cap:
            raise ValueError("ZIP archive exceeds decompressed size cap (zip-bomb guard)")
        if info.file_size > 0 and info.compress_size <= 0:
            raise ValueError(
                f"ZIP archive contains invalid compressed size entry (zip-bomb guard): "
                f"{info.filename!r}"
            )
        total_compressed += max(0, info.compress_size)
        rel = _validate_zip_member_relpath(info.filename, target_root)
        if _has_blocked_zip_extension(rel):
            raise ValueError(
                f"Dangerous executable or script file blocked in game mod ZIP: {info.filename!r}"
            )
        _register_zip_path(rel, seen_casefold, seen_dirs, info.filename)
        entries.append((info, rel))
    if not entries:
        raise ValueError("ZIP archive contains no extractable files")
    if (
        total_size > _ZIP_RATIO_CHECK_THRESHOLD_BYTES
        and total_size > total_compressed * MAX_ZIP_COMPRESSION_RATIO
    ):
        raise ValueError(
            f"ZIP archive exceeds max compression ratio ({MAX_ZIP_COMPRESSION_RATIO}:1, "
            "zip-bomb guard)"
        )
    return entries


def _read_manifest_dict(path: pathlib.Path, label: str) -> dict[str, object]:
    data = read_bounded_json_file(path, max_bytes=MAX_MANIFEST_BYTES, label=label)
    if not isinstance(data, dict):
        raise ValueError(f"Corrupt {label}")
    return data


def _try_rollback_changes(
    target_root: pathlib.Path,
    backup_files_dir: pathlib.Path,
    created: Sequence[str],
    backed_up: Sequence[str],
    created_dirs: Sequence[pathlib.Path],
    label: str,
    *,
    prune_parents: bool = True,
) -> bool:
    try:
        _rollback_changes(
            target_root,
            backup_files_dir,
            created,
            backed_up,
            created_dirs,
            prune_parents=prune_parents,
        )
        return True
    except (OSError, ValueError) as exc:
        # Zero-PII: never emit raw tracebacks via _LOGGER.exception (may leak user paths).
        _LOGGER.error(  # noqa: TRY400
            "%s failed for %s: %s",
            label,
            scrub_windows_paths(str(target_root)),
            scrub_windows_paths(str(exc)),
        )
        return False


def _cleanup_backup_dir_quiet(backup_dir: pathlib.Path) -> None:
    try:
        _safe_rmtree(backup_dir)
    except (OSError, ValueError) as exc:
        _LOGGER.warning(
            "Failed to remove temporary backup directory %s: %s",
            scrub_windows_paths(str(backup_dir)),
            scrub_windows_paths(str(exc)),
        )


@contextlib.contextmanager
def _open_verified_zip_handle(
    zip_path: pathlib.Path,
    expected_sha: str | None,
    safe_id: str,
) -> Iterator[tuple[BinaryIO, str]]:
    if _is_symlink_or_junction(zip_path):
        raise ValueError("Refusing to read symlink/junction staged ZIP")
    with zip_path.open("rb") as fh:
        fd = fh.fileno()
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Refusing to read non-regular staged ZIP")
        _verify_open_handle_path(fd, zip_path)
        if st.st_size > DEFAULT_MAX_DOWNLOAD_BYTES:
            raise ValueError(
                f"Staged ZIP exceeds maximum file size cap ({DEFAULT_MAX_DOWNLOAD_BYTES} bytes)"
            )
        hasher = hashlib.sha256()
        buf = bytearray()
        while True:
            chunk = fh.read(65_536)
            if not chunk:
                break
            if len(buf) + len(chunk) > DEFAULT_MAX_DOWNLOAD_BYTES:
                raise ValueError(
                    f"Staged ZIP exceeds maximum file size cap ({DEFAULT_MAX_DOWNLOAD_BYTES} bytes)"
                )
            buf.extend(chunk)
            hasher.update(chunk)
        zip_sha = hasher.hexdigest()
        if expected_sha is not None and not hmac.compare_digest(zip_sha, expected_sha):
            raise ValueError(
                f"Staged ZIP SHA-256 mismatch for mod {safe_id!r}: staged file was modified"
            )
        yield io.BytesIO(bytes(buf)), zip_sha


def _has_unsafe_staged_path_chars(raw_staged: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or 0x80 <= ord(ch) <= 0x9F
        or 0xD800 <= ord(ch) <= 0xDFFF
        or ch in ("\u2028", "\u2029")
        for ch in raw_staged
    )


def _validate_stage_manifest_meta(
    meta: dict[str, object], safe_id: str
) -> tuple[str, str | None]:
    if "requires_manual_exec" in meta:
        manual = meta["requires_manual_exec"]
        if not isinstance(manual, bool):
            raise ValueError(f"Corrupt stage manifest requires_manual_exec for mod {safe_id!r}")
        if manual:
            raise ValueError(
                f"Staged artifact for mod {safe_id!r} requires manual installation; "
                "automatic extraction is disabled."
            )
    if "mod_id" in meta:
        mf_id = meta["mod_id"]
        if not isinstance(mf_id, str) or mf_id != safe_id:
            raise ValueError(f"Stage manifest mod_id mismatch for mod {safe_id!r}")
    raw_sha = meta.get("sha256")
    expected_sha: str | None = None
    if raw_sha is not None:
        if not isinstance(raw_sha, str) or not _SHA256_HEX_RE.match(raw_sha):
            raise ValueError(f"Corrupt stage manifest sha256 for mod {safe_id!r}")
        expected_sha = raw_sha.lower()
    raw_staged = meta.get("staged_path", "")
    if not isinstance(raw_staged, str):
        raise ValueError(f"Corrupt stage manifest for mod {safe_id!r}")
    return raw_staged, expected_sha


def _backup_existing_target(
    dest: pathlib.Path, backup_root: pathlib.Path, rel: pathlib.Path
) -> None:
    if _is_symlink_or_junction(backup_root):
        raise ValueError(f"Refusing backup into symlink/junction directory: {rel.as_posix()!r}")
    _assert_no_symlink_target(backup_root, rel)
    bkp = _resolve_within_root(backup_root, rel, "Backup")
    if not backup_root.exists():
        if _is_symlink_or_junction(backup_root.parent):
            raise ValueError(
                f"Refusing backup into symlink/junction directory: {rel.as_posix()!r}"
            )
        backup_root.mkdir(parents=True, exist_ok=True)
    _ensure_parent_dirs(bkp.parent, backup_root, [])
    _assert_no_symlink_target(backup_root, rel)
    bkp = _resolve_within_root(backup_root, rel, "Backup")
    if _is_symlink_or_junction(dest):
        raise ValueError(f"Refusing to back up symlink/junction target file: {rel.as_posix()!r}")
    safe_stem = bkp.stem[:64] or "backup"
    tmp = bkp.with_name(f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with dest.open("rb") as src_fh:
            fd = src_fh.fileno()
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    f"Refusing to back up non-regular target file: {rel.as_posix()!r}"
                )
            _verify_open_handle_path(fd, dest)
            with tmp.open("xb") as out_fh:
                shutil.copyfileobj(src_fh, out_fh, length=65_536)
                out_fh.flush()
                os.fsync(out_fh.fileno())
        with contextlib.suppress(OSError):
            os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        _assert_no_symlink_target(backup_root, rel)
        if _is_symlink_or_junction(bkp):
            raise ValueError(f"Refusing backup overwrite of symlink/junction: {rel.as_posix()!r}")
        _make_writable(bkp)
        os.replace(tmp, bkp)
    except BaseException:
        with contextlib.suppress(OSError):
            _make_writable(tmp)
            tmp.unlink()
        raise


def _clean_short_tag(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in raw):
        return ""
    return raw.strip()[:64]


def _count_missing_installed_files(
    target_root: pathlib.Path, rel_paths: Sequence[str]
) -> int:
    missing = 0
    for raw_item in rel_paths:
        try:
            rel = _validate_zip_member_relpath(raw_item, target_root)
            _assert_no_symlink_target(target_root, rel)
            dest = _resolve_within_root(target_root, rel, "Health check")
            if _is_symlink_or_junction(dest):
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
    if _is_symlink_or_junction(backup_files_dir):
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
            if _is_symlink_or_junction(bkp) or not stat.S_ISREG(os.lstat(bkp).st_mode):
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
        ready = (resolved_game in direct_hid_games) or any(
            g in direct_hid_games for g in entry.games
        )
        return resolved_game, ready
    if entry.bridge_mode == "dsx_udp":
        return resolved_game, dsx_udp_running
    return resolved_game, True


def _copy_regular_tree_safe(src_dir: pathlib.Path, dst_dir: pathlib.Path) -> None:
    """Copy a regular non-symlink directory tree safely into dst_dir."""
    if _is_symlink_or_junction(src_dir):
        raise ValueError("Refusing to snapshot symlink or junction directory")
    src_root = src_dir.resolve()
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst_root = dst_dir.resolve()
    stack: list[pathlib.Path] = [src_root]
    while stack:
        cur = stack.pop()
        with os.scandir(cur) as it:
            entries = list(it)
        for entry in entries:
            child = pathlib.Path(entry.path)
            if _is_symlink_or_junction(child):
                raise ValueError("Refusing to copy symlink or junction inside snapshot")
            rel = child.relative_to(src_root)
            dest = _resolve_within_root(dst_root, rel, "Snapshot")
            if entry.is_dir(follow_symlinks=False):
                dest.mkdir(parents=True, exist_ok=True)
                stack.append(child)
                continue
            if entry.is_file(follow_symlinks=False):
                _backup_existing_target(child, dst_root, rel)


def _snapshot_installed_mod_files(
    target_root: pathlib.Path, rel_paths: Sequence[str], snap_dir: pathlib.Path
) -> list[str]:
    """Snapshot currently present regular mod files from target_root into snap_dir."""
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap_root = snap_dir.resolve()
    saved: list[str] = []
    for raw_item in rel_paths:
        rel = _validate_zip_member_relpath(raw_item, target_root)
        _assert_no_symlink_target(target_root, rel)
        src = _resolve_within_root(target_root, rel, "Update snapshot")
        if src.exists():
            _backup_existing_target(src, snap_root, rel)
            saved.append(rel.as_posix())
    return saved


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


class ModInstaller:
    """Stages local .zip drop-ins and installs/rolls back mods with automatic file backups."""

    def __init__(
        self,
        *,
        staging_root: pathlib.Path | None = None,
        backup_root: pathlib.Path | None = None,
        max_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
    ) -> None:
        self._staging_root = (staging_root or default_mods_staging_dir()).resolve()
        self._backup_root = (backup_root or default_mods_backup_dir()).resolve()
        self._max_uncompressed_bytes = _validate_max_uncompressed_bytes(max_uncompressed_bytes)
        self._lock = threading.Lock()
        self._update_locks: weakref.WeakValueDictionary[str, asyncio.Lock] = (
            weakref.WeakValueDictionary()
        )
        self._active_update_tokens: dict[str, str] = {}
        self._aborted_update_tokens: set[str] = set()
        self._committed_update_tokens: set[str] = set()

    def stage_local_zip(
        self, mod_id: str, filename: str, raw_bytes: bytes
    ) -> StagedModRecord:
        """Validate and stage a user-supplied local .zip drop-in (e.g. from NexusMods)."""
        safe_id = sanitize_mod_id(mod_id)
        if not raw_bytes or len(raw_bytes) > MAX_ZIP_UPLOAD_BYTES:
            raise ValueError("ZIP upload is empty or exceeds size cap")
        safe_name = sanitize_filename(filename)
        if not safe_name.lower().endswith(".zip"):
            raise ValueError("Only .zip archives are accepted for local Mod Hub drop-in")
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            members = inspect_zip_members(
                zf, self._staging_root, max_uncompressed_bytes=self._max_uncompressed_bytes
            )
            actual_total = 0
            for info, _rel in members:
                member_bytes = 0
                with zf.open(info, "r") as src_stream:
                    while True:
                        chunk = src_stream.read(65_536)
                        if not chunk:
                            break
                        member_bytes += len(chunk)
                        actual_total += len(chunk)
                        if actual_total > self._max_uncompressed_bytes:
                            raise ValueError(
                                "ZIP archive exceeded actual decompressed size cap (zip-bomb)"
                            )
                        if member_bytes > info.file_size:
                            raise ValueError(
                                "ZIP member decompressed bytes exceeded declared header size "
                                "(zip-bomb)"
                            )

        with self._lock, get_mod_stage_lock(safe_id):
            mod_dir = _safe_child_dir(self._staging_root, safe_id, "staging")
            mod_dir.mkdir(parents=True, exist_ok=True)
            raw_dest = mod_dir / safe_name
            if _is_symlink_or_junction(raw_dest):
                raise ValueError("Refusing symlink/junction in staged ZIP destination")
            dest = raw_dest.resolve()
            if dest.parent != mod_dir:
                raise ValueError("Path traversal detected in staged ZIP destination")
            atomic_write_bytes(dest, raw_bytes)
            digest = hashlib.sha256(raw_bytes).hexdigest()
            record = StagedModRecord(
                mod_id=safe_id,
                filename=safe_name,
                staged_path=str(dest),
                size_bytes=len(raw_bytes),
                sha256=digest,
                sha256_verified=None,
                expected_sha256=None,
                source_url="local://drop-in",
                requires_manual_exec=False,
                staged_at=round(time.time(), 3),
            )
            try:
                atomic_write_json(mod_dir / "stage_manifest.json", record.to_dict())
            except BaseException:
                with contextlib.suppress(OSError):
                    _make_writable(dest)
                    dest.unlink()
                raise
            return record

    def _resolve_manifest_staged_zip(
        self, mod_dir: pathlib.Path, safe_id: str
    ) -> tuple[pathlib.Path | None, str | None]:
        manifest_file = mod_dir / "stage_manifest.json"
        if _is_symlink_or_junction(manifest_file):
            raise ValueError(f"Refusing symlink/junction stage manifest for mod {safe_id!r}")
        if not manifest_file.is_file():
            return None, None
        meta = _read_manifest_dict(manifest_file, f"stage manifest for mod {safe_id!r}")
        raw_staged, expected_sha = _validate_stage_manifest_meta(meta, safe_id)
        if not raw_staged:
            if expected_sha is not None:
                raise FileNotFoundError(
                    f"Pinned staged ZIP path missing in manifest for mod {safe_id!r}"
                )
            return None, None
        if _has_unsafe_staged_path_chars(raw_staged) or _is_windows_drive_relative(raw_staged):
            raise ValueError(f"Unsafe staged_path in stage manifest for mod {safe_id!r}")
        _, had_prefix, is_unc_or_device = _strip_device_prefix(raw_staged)
        if had_prefix or is_unc_or_device:
            raise ValueError(f"Refusing UNC or device staged_path in manifest for {safe_id!r}")
        has_drive = len(raw_staged) >= 2 and raw_staged[0].isalpha() and raw_staged[1] == ":"
        after_drive = raw_staged[2:] if has_drive else raw_staged
        if ":" in after_drive:
            raise ValueError(
                f"Refusing NTFS stream or colon staged_path in manifest for mod {safe_id!r}"
            )
        if any(ch in _WIN_ILLEGAL_ZIP_CHARS for ch in after_drive):
            raise ValueError(
                f"Unsafe staged_path characters in stage manifest for mod {safe_id!r}"
            )
        raw_path = pathlib.Path(raw_staged)
        if not raw_path.is_absolute():
            raise ValueError(
                f"Refusing non-absolute staged_path in stage manifest for mod {safe_id!r}"
            )
        if (
            not raw_path.name
            or raw_staged.endswith((".", " "))
            or any(
                part.endswith((".", " "))
                for part in raw_path.parts
                if part not in (raw_path.anchor, "\\", "/")
            )
        ):
            raise ValueError(
                f"Unsafe trailing dot or space in staged_path for mod {safe_id!r}"
            )
        if is_windows_reserved_name(raw_path.name):
            raise ValueError(
                f"Unsafe reserved filename in staged_path for mod {safe_id!r}"
            )
        if raw_path.suffix.lower() != ".zip":
            raise ValueError(
                f"Staged artifact {scrub_windows_paths(raw_path.name)} is not a .zip archive; "
                "install or flash manually after verifying SHA-256."
            )
        if _is_symlink_or_junction(raw_path):
            raise ValueError(f"Refusing symlink/junction staged artifact for mod {safe_id!r}")
        _assert_no_symlink_target(mod_dir, pathlib.Path(raw_path.name))
        staged_path = raw_path.resolve()
        if not (staged_path.is_file() and staged_path.parent == mod_dir):
            if expected_sha is not None:
                raise FileNotFoundError(
                    f"Pinned staged ZIP for mod {safe_id!r} is missing or outside staging directory"
                )
            return None, None
        return staged_path, expected_sha

    def _resolve_staged_zip_and_sha(self, safe_id: str) -> tuple[pathlib.Path, str | None]:
        mod_dir = _safe_child_dir(self._staging_root, safe_id, "staging")
        staged_path, expected_sha = self._resolve_manifest_staged_zip(mod_dir, safe_id)
        if staged_path is not None:
            return staged_path, expected_sha
        zips = [
            z
            for z in sorted(mod_dir.glob("*.zip"))
            if not _is_symlink_or_junction(z) and z.resolve().parent == mod_dir and z.is_file()
        ]
        if not zips:
            raise FileNotFoundError(f"No staged .zip found for mod {safe_id!r}")
        return zips[-1].resolve(), None

    def _find_staged_zip(self, safe_id: str) -> pathlib.Path:
        return self._resolve_staged_zip_and_sha(safe_id)[0]

    def _extract_members_atomic(
        self,
        zf: zipfile.ZipFile,
        members: list[tuple[zipfile.ZipInfo, pathlib.Path]],
        target_root: pathlib.Path,
        backup_files_dir: pathlib.Path,
        created_dirs_out: list[pathlib.Path] | None = None,
        rollback_state: list[bool] | None = None,
    ) -> tuple[list[str], list[str]]:
        created: list[str] = []
        backed_up: list[str] = []
        created_dirs = created_dirs_out if created_dirs_out is not None else []
        remaining = self._max_uncompressed_bytes
        if _is_symlink_or_junction(backup_files_dir):
            raise ValueError("Refusing symlink/junction backup files directory")
        backup_root = backup_files_dir.resolve()
        try:
            for info, rel in members:
                _assert_no_symlink_target(target_root, rel)
                dest = _resolve_within_root(target_root, rel, "Extraction")
                _ensure_parent_dirs(dest.parent, target_root, created_dirs)
                _assert_no_symlink_target(target_root, rel)
                dest = _resolve_within_root(target_root, rel, "Extraction")
                if dest.is_dir():
                    raise ValueError(
                        f"File/directory collision: target is a directory: {rel.as_posix()!r}"
                    )
                if dest.exists():
                    _backup_existing_target(dest, backup_root, rel)
                    backed_up.append(rel.as_posix())
                else:
                    created.append(rel.as_posix())
                written = _write_member_bounded(zf, info, dest, remaining)
                remaining -= written
        except BaseException:
            ok = _try_rollback_changes(
                target_root,
                backup_files_dir,
                created,
                backed_up,
                created_dirs,
                "Rollback",
                prune_parents=False,
            )
            if rollback_state is not None:
                rollback_state[0] = ok
            raise
        return created, backed_up

    def _read_staged_version(self, safe_id: str) -> str:
        try:
            mod_dir = _safe_child_dir(self._staging_root, safe_id, "staging")
            manifest = mod_dir / "stage_manifest.json"
            if _is_symlink_or_junction(manifest) or not manifest.is_file():
                return ""
            meta = _read_manifest_dict(manifest, f"stage manifest for mod {safe_id!r}")
        except (OSError, ValueError, RecursionError):
            return ""
        return _clean_short_tag(meta.get("version")) or _clean_short_tag(meta.get("release_tag"))

    def install_staged_zip(
        self,
        mod_id: str,
        target_game_dir: pathlib.Path,
        *,
        version: str | None = None,
        game_id: str = "",
        expected_zip_sha256: str | None = None,
        _update_tx_token: str | None = None,
    ) -> InstalledModRecord:
        """Extract a staged .zip into target_game_dir with full backup & atomic rollback."""
        safe_id = sanitize_mod_id(mod_id)
        with self._lock, get_mod_stage_lock(safe_id):
            self._check_install_tx_locked(safe_id, _update_tx_token)
            target_root = validate_safe_game_dir(
                target_game_dir, extra_blocked_roots=(self._staging_root, self._backup_root)
            )
            zip_path, expected_sha = self._resolve_staged_zip_and_sha(safe_id)
            if expected_zip_sha256 is not None:
                pinned = expected_zip_sha256.strip().lower()
                if expected_sha is not None and not hmac.compare_digest(expected_sha, pinned):
                    raise ValueError(f"Staged ZIP SHA-256 mismatch for mod {safe_id!r}")
                expected_sha = pinned
            resolved_ver = (
                self._read_staged_version(safe_id) if version is None else _clean_short_tag(version)
            )
            clean_game_id = _clean_short_tag(game_id)
            with _open_verified_zip_handle(zip_path, expected_sha, safe_id) as (zip_fh, zip_sha):
                backup_dir = _safe_child_dir(self._backup_root, safe_id, "backup")
                backup_files_dir, manifest_path = backup_dir / "files", (
                    backup_dir / "install_manifest.json"
                )
                if _is_symlink_or_junction(manifest_path) or _is_symlink_or_junction(
                    backup_files_dir
                ):
                    raise ValueError(f"Refusing symlink/junction in backup dir for {safe_id!r}")
                if manifest_path.is_file():
                    raise ValueError(f"Mod {safe_id!r} is already installed; uninstall first.")
                if backup_dir.exists():
                    _safe_rmtree(backup_dir)
                rec = self._run_install_transaction(
                    safe_id, zip_fh, zip_sha, target_root, backup_dir, backup_files_dir,
                    manifest_path, version=resolved_ver, game_id=clean_game_id,
                )
                self._commit_install_tx_locked(safe_id, _update_tx_token)
                return rec

    def _write_install_manifest(
        self,
        safe_id: str,
        target_root: pathlib.Path,
        zip_sha: str,
        created: list[str],
        backed_up: list[str],
        backup_dir: pathlib.Path,
        manifest_path: pathlib.Path,
        *,
        version: str = "",
        game_id: str = "",
    ) -> InstalledModRecord:
        backup_dir.mkdir(parents=True, exist_ok=True)
        record = InstalledModRecord(
            mod_id=safe_id,
            target_dir=str(target_root),
            zip_sha256=zip_sha,
            created_files=tuple(created),
            backed_up_files=tuple(backed_up),
            installed_at=round(time.time(), 3),
            version=version,
            game_id=game_id,
        )
        atomic_write_json(manifest_path, record.to_dict())
        return record

    def _run_install_transaction(
        self,
        safe_id: str,
        zip_source: BinaryIO | pathlib.Path,
        zip_sha: str,
        target_root: pathlib.Path,
        backup_dir: pathlib.Path,
        backup_files_dir: pathlib.Path,
        manifest_path: pathlib.Path,
        *,
        version: str = "",
        game_id: str = "",
    ) -> InstalledModRecord:
        created: list[str] = []
        backed_up: list[str] = []
        created_dirs: list[pathlib.Path] = []
        rollback_ok = [True]
        extracted = False
        try:
            with zipfile.ZipFile(zip_source, "r") as zf:
                members = inspect_zip_members(
                    zf, target_root, max_uncompressed_bytes=self._max_uncompressed_bytes
                )
                created, backed_up = self._extract_members_atomic(
                    zf, members, target_root, backup_files_dir,
                    created_dirs_out=created_dirs, rollback_state=rollback_ok,
                )
                extracted = True
            return self._write_install_manifest(
                safe_id, target_root, zip_sha, created, backed_up, backup_dir, manifest_path,
                version=version, game_id=game_id,
            )
        except BaseException:
            if extracted:
                rollback_ok[0] = _try_rollback_changes(
                    target_root, backup_files_dir, created, backed_up, created_dirs,
                    "Post-extract rollback", prune_parents=False,
                )
            if rollback_ok[0]:
                _cleanup_backup_dir_quiet(backup_dir)
            raise

    def uninstall_mod(self, mod_id: str) -> dict[str, object]:
        """1-click rollback: remove created files and restore backed-up originals."""
        safe_id = sanitize_mod_id(mod_id)
        with self._lock, get_mod_stage_lock(safe_id):
            backup_dir = _safe_child_dir(self._backup_root, safe_id, "backup")
            manifest_path = backup_dir / "install_manifest.json"
            if _is_symlink_or_junction(manifest_path):
                raise ValueError(f"Refusing symlink/junction install manifest for mod {safe_id!r}")
            if not manifest_path.is_file():
                tok = self._active_update_tokens.pop(safe_id.casefold(), None)
                if tok is not None:
                    self._aborted_update_tokens.add(tok)
                    return {"mod_id": safe_id, "removed_files": 0, "restored_files": 0}
                raise FileNotFoundError(f"No install manifest found for mod {safe_id!r}")
            data = _read_manifest_dict(manifest_path, f"install manifest for mod {safe_id!r}")
            if "mod_id" in data:
                mf_id = data["mod_id"]
                if not isinstance(mf_id, str) or mf_id != safe_id:
                    raise ValueError(f"Install manifest mod_id mismatch for mod {safe_id!r}")
            target_dir_raw = data.get("target_dir")
            created_raw = data.get("created_files", [])
            backed_up_raw = data.get("backed_up_files", [])
            if not isinstance(target_dir_raw, str):
                raise ValueError(f"Corrupt install manifest for mod {safe_id!r}")
            if (
                not isinstance(created_raw, list)
                or not isinstance(backed_up_raw, list)
                or not all(isinstance(x, str) for x in created_raw)
                or not all(isinstance(x, str) for x in backed_up_raw)
            ):
                raise ValueError(f"Corrupt install manifest file lists for mod {safe_id!r}")
            target_root = validate_safe_game_dir(
                pathlib.Path(target_dir_raw),
                extra_blocked_roots=(self._staging_root, self._backup_root),
            )
            removed_count, restored_count = _rollback_changes(
                target_root,
                backup_dir / "files",
                created_raw,
                backed_up_raw,
                require_backups=True,
            )
            _safe_rmtree(backup_dir)
            return {
                "mod_id": safe_id,
                "removed_files": removed_count,
                "restored_files": restored_count,
            }

    def list_installed(self) -> list[dict[str, object]]:
        """List all installed mod manifests available for 1-click rollback."""
        if not self._backup_root.is_dir():
            return []
        items: list[dict[str, object]] = []
        for mf in sorted(self._backup_root.glob("*/install_manifest.json")):
            try:
                if _is_symlink_or_junction(mf.parent) or _is_symlink_or_junction(mf):
                    continue
                if mf.resolve().parent.parent != self._backup_root:
                    continue
                data = read_bounded_json_file(
                    mf, max_bytes=MAX_MANIFEST_BYTES, label="install manifest"
                )
                if isinstance(data, dict):
                    items.append(data)
            except (OSError, ValueError, RecursionError) as exc:
                _LOGGER.warning(
                    "Skipping unreadable install manifest %s: %s",
                    scrub_windows_paths(str(mf)),
                    scrub_windows_paths(str(exc)),
                )
                continue
        return items

    def _inspect_single_mod_health(
        self,
        safe_id: str,
        backup_dir: pathlib.Path,
        *,
        catalog: ModCatalog | None,
        direct_hid_games: frozenset[str],
        dsx_udp_running: bool,
    ) -> ModHealthStatus:
        try:
            data = _read_manifest_dict(
                backup_dir / "install_manifest.json", f"manifest {safe_id!r}"
            )
        except (OSError, ValueError, RecursionError):
            game_id, ready = _resolve_health_readiness(
                safe_id, "", catalog, direct_hid_games, dsx_udp_running
            )
            return ModHealthStatus(
                mod_id=safe_id, game_id=game_id, healthy=False, missing_files_count=0,
                backup_intact=False, yield_or_dsx_ready=ready,
            )
        version = _clean_short_tag(data.get("version"))
        game_id, ready = _resolve_health_readiness(
            safe_id, _clean_short_tag(data.get("game_id")),
            catalog, direct_hid_games, dsx_udp_running,
        )
        parsed = _parse_health_manifest_fields(data, safe_id)
        if parsed is None:
            return ModHealthStatus(
                mod_id=safe_id, game_id=game_id, healthy=False, missing_files_count=0,
                backup_intact=False, yield_or_dsx_ready=ready, installed_version=version,
            )
        target_raw, created_raw, backed_up_raw = parsed
        all_files = [*created_raw, *backed_up_raw]
        backup_ok = _check_backup_files_intact(backup_dir / "files", backed_up_raw)
        try:
            target_root = validate_safe_game_dir(
                pathlib.Path(target_raw),
                extra_blocked_roots=(self._staging_root, self._backup_root),
            )
            missing = _count_missing_installed_files(target_root, all_files)
        except (OSError, ValueError):
            missing = len(all_files)
        return ModHealthStatus(
            mod_id=safe_id, game_id=game_id, healthy=(missing == 0 and backup_ok),
            missing_files_count=missing, backup_intact=backup_ok, yield_or_dsx_ready=ready,
            installed_version=version, total_files_count=len(all_files),
        )

    def _collect_health_targets(self, mod_id: str | None) -> list[tuple[str, pathlib.Path]]:
        if mod_id is not None:
            safe_id = sanitize_mod_id(mod_id)
            try:
                bkp_dir = _safe_child_dir(self._backup_root, safe_id, "backup")
                mf = bkp_dir / "install_manifest.json"
                if not _is_symlink_or_junction(mf) and mf.is_file():
                    return [(safe_id, bkp_dir)]
            except (OSError, ValueError):
                return []
            return []
        if not self._backup_root.is_dir():
            return []
        targets: list[tuple[str, pathlib.Path]] = []
        for mf in sorted(self._backup_root.glob("*/install_manifest.json")):
            try:
                if _is_symlink_or_junction(mf.parent) or _is_symlink_or_junction(mf):
                    continue
                if mf.resolve().parent.parent != self._backup_root:
                    continue
                targets.append((sanitize_mod_id(mf.parent.name), mf.parent.resolve()))
            except (OSError, ValueError):
                continue
        return targets

    def verify_installed_health(
        self,
        mod_id: str | None = None,
        *,
        catalog: ModCatalog | None = None,
        direct_hid_yield_games: Sequence[str] = (),
        dsx_udp_running: bool = False,
    ) -> list[ModHealthStatus]:
        """Verify installed mod files & backups against game-patch wipes (Zero-PII)."""
        hid_set = frozenset(direct_hid_yield_games)
        statuses: list[ModHealthStatus] = []
        for sid, bdir in self._collect_health_targets(mod_id):
            with self._lock, get_mod_stage_lock(sid):
                mf = bdir / "install_manifest.json"
                if not _is_symlink_or_junction(mf) and not mf.exists():
                    continue
                statuses.append(
                    self._inspect_single_mod_health(
                        sid, bdir, catalog=catalog,
                        direct_hid_games=hid_set, dsx_udp_running=dsx_udp_running,
                    )
                )
        return statuses

    def _validate_update_manifest(
        self, safe_id: str, target_game_dir: pathlib.Path | None
    ) -> tuple[pathlib.Path, pathlib.Path, list[str], list[str], str]:
        backup_dir = _safe_child_dir(self._backup_root, safe_id, "backup")
        manifest_path = backup_dir / "install_manifest.json"
        if _is_symlink_or_junction(manifest_path):
            raise ValueError(f"Refusing symlink/junction install manifest for mod {safe_id!r}")
        if not manifest_path.is_file():
            raise FileNotFoundError(f"No install manifest found for mod {safe_id!r}")
        data = _read_manifest_dict(manifest_path, f"install manifest for mod {safe_id!r}")
        mf_id = data.get("mod_id", safe_id)
        if not isinstance(mf_id, str) or mf_id != safe_id:
            raise ValueError(f"Install manifest mod_id mismatch for mod {safe_id!r}")
        target_raw = data.get("target_dir")
        created_raw = data.get("created_files", [])
        backed_up_raw = data.get("backed_up_files", [])
        if (
            not isinstance(target_raw, str)
            or not isinstance(created_raw, list) or not isinstance(backed_up_raw, list)
            or len(created_raw) > MAX_ZIP_FILES or len(backed_up_raw) > MAX_ZIP_FILES
            or not all(isinstance(x, str) for x in created_raw)
            or not all(isinstance(x, str) for x in backed_up_raw)
        ):
            raise ValueError(f"Corrupt install manifest for mod {safe_id!r}")
        target_root = validate_safe_game_dir(
            pathlib.Path(target_raw), extra_blocked_roots=(self._staging_root, self._backup_root)
        )
        if target_game_dir is not None:
            req_root = validate_safe_game_dir(
                target_game_dir, extra_blocked_roots=(self._staging_root, self._backup_root)
            )
            if req_root != target_root:
                raise ValueError("Target game directory does not match installed mod target")
        return (
            backup_dir,
            target_root,
            created_raw,
            backed_up_raw,
            _clean_short_tag(data.get("game_id")),
        )

    @staticmethod
    def _assert_auto_updatable(safe_id: str, catalog: ModCatalog | None) -> None:
        if catalog is None:
            return
        cleaned = safe_id.strip()
        entry = None
        try:
            entry = catalog.get(safe_id)
        except ValueError:
            return
        except KeyError:
            folded = cleaned.casefold()
            if not folded:
                return
            entry = next(
                (item for item in catalog.list_entries() if item.id.casefold() == folded),
                None,
            )
        if entry is None:
            return
        if (
            entry.bridge_mode == "hardware_dongle"
            or entry.requires_manual_exec
            or entry.asset_type.lower() != "zip"
        ):
            raise ValueError(
                f"Mod {entry.id!r} requires manual installation; automatic update disabled."
            )
        if entry.id != cleaned:
            raise ValueError(
                f"Case-colliding mod_id {cleaned!r} conflicts with catalog entry {entry.id!r}"
            )

    def _snapshot_and_uninstall_for_update(
        self,
        safe_id: str,
        target_game_dir: pathlib.Path | None,
        catalog: ModCatalog | None,
    ) -> tuple[pathlib.Path, pathlib.Path, list[str], bool, str, str]:
        self._assert_auto_updatable(safe_id, catalog)
        tx_token = uuid.uuid4().hex
        with self._lock, get_mod_stage_lock(safe_id):
            backup_dir, target_root, created_raw, backed_up_raw, game_id = (
                self._validate_update_manifest(safe_id, target_game_dir)
            )
            _prevalidate_rollback_entries(
                target_root, backup_dir / "files", created_raw, backed_up_raw, require_backups=True
            )
            tx_dir = self._backup_root / f".update_tx_{safe_id}_{tx_token}"
            tx_dir.mkdir(parents=True, exist_ok=False)
            snap_rels: list[str] = []
            had_staging, disk_mutated = False, False
            try:
                _copy_regular_tree_safe(backup_dir, tx_dir / "old_backup")
                snap_rels = _snapshot_installed_mod_files(
                    target_root, [*created_raw, *backed_up_raw], tx_dir / "old_installed"
                )
                stage_dir = _safe_child_dir(self._staging_root, safe_id, "staging")
                had_staging = stage_dir.is_dir()
                if had_staging:
                    _copy_regular_tree_safe(stage_dir, tx_dir / "old_staging")
                disk_mutated = True
                _rollback_changes(
                    target_root, backup_dir / "files", created_raw, backed_up_raw,
                    require_backups=True,
                )
                _safe_rmtree(backup_dir)
            except BaseException:
                can_cleanup = not disk_mutated or self._try_restore_locked(
                    safe_id, target_root, tx_dir, snap_rels, had_staging
                )
                if can_cleanup:
                    _cleanup_backup_dir_quiet(tx_dir)
                raise
            self._active_update_tokens[safe_id.casefold()] = tx_token
            return target_root, tx_dir, snap_rels, had_staging, game_id, tx_token

    def _restore_update_snapshot_locked(
        self,
        safe_id: str,
        target_root: pathlib.Path,
        tx_dir: pathlib.Path,
        snap_rels: Sequence[str],
        had_staging: bool,
    ) -> None:
        if _is_symlink_or_junction(target_root):
            raise ValueError("Refusing rollback restore into symlink or junction target")
        safe_target = validate_safe_game_dir(
            target_root, extra_blocked_roots=(self._staging_root, self._backup_root)
        )
        backup_dir = _safe_child_dir(self._backup_root, safe_id, "backup")
        if backup_dir.exists():
            _safe_rmtree(backup_dir)
        _copy_regular_tree_safe(tx_dir / "old_backup", backup_dir)
        stage_dir = _safe_child_dir(self._staging_root, safe_id, "staging")
        if stage_dir.exists():
            _safe_rmtree(stage_dir)
        if had_staging and (tx_dir / "old_staging").is_dir():
            _copy_regular_tree_safe(tx_dir / "old_staging", stage_dir)
        snap_root = (tx_dir / "old_installed").resolve()
        for raw_rel in snap_rels:
            rel = _validate_zip_member_relpath(raw_rel, safe_target)
            src = _resolve_within_root(snap_root, rel, "Rollback snapshot")
            dest = _resolve_within_root(safe_target, rel, "Rollback restore")
            if src.is_file():
                _atomic_restore_backup_file(src, safe_target, rel, dest)

    def _restore_update_snapshot(
        self,
        safe_id: str,
        target_root: pathlib.Path,
        tx_dir: pathlib.Path,
        snap_rels: Sequence[str],
        had_staging: bool,
        *,
        tx_token: str | None = None,
    ) -> None:
        with self._lock, get_mod_stage_lock(safe_id):
            if tx_token is not None:
                self._pop_update_token_locked(safe_id, tx_token)
                if (
                    tx_token in self._committed_update_tokens
                    or tx_token in self._aborted_update_tokens
                ):
                    return
            self._restore_update_snapshot_locked(
                safe_id, target_root, tx_dir, snap_rels, had_staging
            )

    def _try_restore_locked(
        self,
        safe_id: str,
        target_root: pathlib.Path,
        tx_dir: pathlib.Path,
        snap_rels: Sequence[str],
        had_staging: bool,
    ) -> bool:
        try:
            self._restore_update_snapshot_locked(
                safe_id, target_root, tx_dir, snap_rels, had_staging
            )
            return True
        except (OSError, ValueError) as rb_exc:
            _LOGGER.error(  # noqa: TRY400
                "Update rollback failed for %s: %s",
                safe_id,
                scrub_windows_paths(str(rb_exc)),
            )
            return False

    def _try_restore_update_snapshot(
        self,
        safe_id: str,
        target_root: pathlib.Path,
        tx_dir: pathlib.Path,
        snap_rels: Sequence[str],
        had_staging: bool,
        *,
        tx_token: str | None = None,
    ) -> bool:
        try:
            self._restore_update_snapshot(
                safe_id, target_root, tx_dir, snap_rels, had_staging, tx_token=tx_token
            )
            return True
        except (OSError, ValueError) as rb_exc:
            _LOGGER.error(  # noqa: TRY400
                "Update rollback failed for %s: %s",
                safe_id,
                scrub_windows_paths(str(rb_exc)),
            )
            return False
        finally:
            if tx_token is not None:
                self._clear_update_tx_state(safe_id, tx_token)

    def _pop_update_token_locked(self, safe_id: str, tx_token: str) -> None:
        key = safe_id.casefold()
        if self._active_update_tokens.get(key) == tx_token:
            self._active_update_tokens.pop(key, None)

    def _check_install_tx_locked(self, safe_id: str, tx_token: str | None) -> None:
        key = safe_id.casefold()
        if tx_token is None:
            if key in self._active_update_tokens:
                raise RuntimeError(f"Mod {safe_id!r} update is currently in progress")
            return
        if tx_token in self._aborted_update_tokens:
            raise FileNotFoundError(f"Mod {safe_id!r} was uninstalled during update")
        if self._active_update_tokens.get(key) != tx_token:
            raise RuntimeError(f"Update transaction for mod {safe_id!r} is no longer active")

    def _commit_install_tx_locked(self, safe_id: str, tx_token: str | None) -> None:
        if tx_token is not None:
            self._committed_update_tokens.add(tx_token)
            self._pop_update_token_locked(safe_id, tx_token)

    def _uncommit_update_tx(self, tx_token: str) -> None:
        with self._lock:
            self._committed_update_tokens.discard(tx_token)

    def _clear_update_tx_state(self, safe_id: str, tx_token: str) -> None:
        with self._lock:
            self._pop_update_token_locked(safe_id, tx_token)
            self._aborted_update_tokens.discard(tx_token)
            self._committed_update_tokens.discard(tx_token)

    def _get_update_lock(self, safe_id: str) -> asyncio.Lock:
        lock_key = safe_id.casefold()
        with self._lock:
            lock = self._update_locks.get(lock_key)
            if lock is None:
                lock = asyncio.Lock()
                self._update_locks[lock_key] = lock
            return lock

    async def _shielded_restore_update(
        self,
        safe_id: str,
        target_root: pathlib.Path,
        tx_dir: pathlib.Path,
        snap_rels: Sequence[str],
        had_staging: bool,
        *,
        tx_token: str | None = None,
    ) -> bool:
        try:
            return await asyncio.shield(
                asyncio.to_thread(
                    self._try_restore_update_snapshot,
                    safe_id, target_root, tx_dir, snap_rels, had_staging,
                    tx_token=tx_token,
                )
            )
        except BaseException:
            return False

    async def atomic_update_mod(
        self,
        mod_id: str,
        downloader: ModDownloader,
        *,
        nexus_api_key: str | None = None,
        target_game_dir: pathlib.Path | None = None,
        catalog: ModCatalog | None = None,
    ) -> InstalledModRecord:
        """Atomically update an installed .zip mod (uninstall->download->install) with rollback."""
        safe_id = sanitize_mod_id(mod_id)
        if downloader.staging_root.resolve() != self._staging_root:
            raise ValueError("Downloader staging_root must match ModInstaller staging_root")
        async with self._get_update_lock(safe_id):
            target_root, tx_dir, snap_rels, had_staging, game_id, tx_token = (
                await asyncio.to_thread(
                    self._snapshot_and_uninstall_for_update, safe_id, target_game_dir, catalog
                )
            )
            tx_cleanup_ok = True
            try:
                staged = await downloader.download_mod(safe_id, nexus_api_key=nexus_api_key)
                if staged.requires_manual_exec or not staged.filename.lower().endswith(".zip"):
                    raise ValueError(
                        f"Updated artifact for mod {safe_id!r} requires manual installation; "
                        "automatic extraction is disabled."
                    )
                ver = staged.version or staged.release_tag or ""
                installed = await asyncio.to_thread(
                    self.install_staged_zip,
                    safe_id, target_root, version=ver, game_id=game_id,
                    expected_zip_sha256=staged.sha256, _update_tx_token=tx_token,
                )
                if not hmac.compare_digest(installed.zip_sha256, staged.sha256.lower()):
                    self._uncommit_update_tx(tx_token)
                    raise ValueError(f"Installed ZIP SHA-256 mismatch for mod {safe_id!r}")
                return installed
            except BaseException:
                tx_cleanup_ok = await self._shielded_restore_update(
                    safe_id, target_root, tx_dir, snap_rels, had_staging, tx_token=tx_token
                )
                raise
            finally:
                if tx_cleanup_ok:
                    self._clear_update_tx_state(safe_id, tx_token)
                    await asyncio.to_thread(_cleanup_backup_dir_quiet, tx_dir)

    def _verify_zip_stream_bounds(
        self, zf: zipfile.ZipFile, members: Sequence[tuple[zipfile.ZipInfo, pathlib.Path]]
    ) -> None:
        actual_total = 0
        for info, _rel in members:
            member_bytes = 0
            with zf.open(info, "r") as src_stream:
                while chunk := src_stream.read(65_536):
                    member_bytes += len(chunk)
                    actual_total += len(chunk)
                    if actual_total > self._max_uncompressed_bytes:
                        raise ValueError(
                            "ZIP archive exceeded actual decompressed size cap (zip-bomb)"
                        )
                    if member_bytes > info.file_size:
                        raise ValueError(
                            "ZIP member decompressed bytes exceeded declared header size (zip-bomb)"
                        )

    def _prevalidate_staged_zip_for_reinstall(
        self,
        safe_id: str,
        game_dir: pathlib.Path,
        expected_zip_sha256: str | None,
        catalog: ModCatalog | None,
    ) -> str:
        self._assert_auto_updatable(safe_id, catalog)
        with self._lock, get_mod_stage_lock(safe_id):
            target_root = validate_safe_game_dir(
                game_dir, extra_blocked_roots=(self._staging_root, self._backup_root)
            )
            zip_path, expected_sha = self._resolve_staged_zip_and_sha(safe_id)
            if expected_zip_sha256 is not None:
                pinned = expected_zip_sha256.strip().lower()
                if expected_sha is not None and not hmac.compare_digest(expected_sha, pinned):
                    raise ValueError(f"Staged ZIP SHA-256 mismatch for mod {safe_id!r}")
                expected_sha = pinned
            with (
                _open_verified_zip_handle(zip_path, expected_sha, safe_id) as (zip_fh, zip_sha),
                zipfile.ZipFile(zip_fh, "r") as zf,
            ):
                members = inspect_zip_members(
                    zf, target_root, max_uncompressed_bytes=self._max_uncompressed_bytes
                )
                self._verify_zip_stream_bounds(zf, members)
                return zip_sha

    async def atomic_reinstall_staged_zip(
        self,
        mod_id: str,
        game_dir: pathlib.Path,
        *,
        version: str | None = None,
        game_id: str = "",
        expected_zip_sha256: str | None = None,
        catalog: ModCatalog | None = None,
    ) -> InstalledModRecord:
        """Atomically reinstall or update an installed mod from a staged .zip with rollback."""
        safe_id = sanitize_mod_id(mod_id)
        async with self._get_update_lock(safe_id):
            validated_sha = await asyncio.to_thread(
                self._prevalidate_staged_zip_for_reinstall,
                safe_id, game_dir, expected_zip_sha256, catalog,
            )
            target_root, tx_dir, snap_rels, had_staging, old_gid, tx_token = (
                await asyncio.to_thread(
                    self._snapshot_and_uninstall_for_update, safe_id, game_dir, catalog
                )
            )
            tx_cleanup_ok = True
            try:
                installed = await asyncio.to_thread(
                    self.install_staged_zip,
                    safe_id, target_root, version=version, game_id=game_id or old_gid,
                    expected_zip_sha256=validated_sha, _update_tx_token=tx_token,
                )
                if not hmac.compare_digest(installed.zip_sha256, validated_sha):
                    self._uncommit_update_tx(tx_token)
                    raise ValueError(f"Installed ZIP SHA-256 mismatch for mod {safe_id!r}")
                return installed
            except BaseException:
                tx_cleanup_ok = await self._shielded_restore_update(
                    safe_id, target_root, tx_dir, snap_rels, had_staging, tx_token=tx_token
                )
                raise
            finally:
                if tx_cleanup_ok:
                    self._clear_update_tx_state(safe_id, tx_token)
                    await asyncio.to_thread(_cleanup_backup_dir_quiet, tx_dir)

    update_installed_mod = atomic_update_mod


__all__ = [
    "MAX_ZIP_COMPRESSION_RATIO",
    "MAX_ZIP_FILES",
    "MAX_ZIP_UNCOMPRESSED_BYTES",
    "MAX_ZIP_UPLOAD_BYTES",
    "_ALLOWED_PF_GAME_LIBRARY_SUBPATHS",
    "_BLOCKED_ZIP_EXTENSIONS",
    "_IO_REPARSE_TAG_MOUNT_POINT",
    "_WIN_ILLEGAL_ZIP_CHARS",
    "InstalledModRecord",
    "ModHealthStatus",
    "ModInstaller",
    "_get_exact_blocked_roots",
    "_get_program_files_roots",
    "_get_protected_roots",
    "_is_allowed_pf_game_subdir",
    "_is_junction_path",
    "_normalize_for_compare",
    "_prune_empty_parents",
    "_resolve_within_root",
    "_rollback_changes",
    "_validate_zip_member_relpath",
    "_write_member_bounded",
    "inspect_zip_members",
    "validate_safe_game_dir",
]
