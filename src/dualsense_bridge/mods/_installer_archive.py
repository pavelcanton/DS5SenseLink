"""ZIP archive verification, bounded extraction, backup & rollback primitives (Layer 3)."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import logging
import os
import pathlib
import re
import shutil
import stat
import sys
import tempfile
import time
import uuid
import zipfile
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import BinaryIO, TypeVar, cast

from dualsense_bridge.mods._fs_safe import (
    MAX_MANIFEST_BYTES,
    _is_symlink_or_junction,
    _make_writable,
    _replace_with_retry,
    _verify_open_handle_path,
    atomic_write_json,
    read_bounded_json_file,
    scrub_windows_paths,
)
from dualsense_bridge.mods._installer_integrity import (
    cleanup_obsolete_prior_created,
    compute_installed_file_hashes,
)
from dualsense_bridge.mods._installer_overlap import (
    allocate_install_seq,
    collect_preserved_backup_rels,
    handoff_overlapping_uninstall_locked,
    manifest_order_key,
    restore_unreferenced_preserved,
    stage_artifact_commit_atomic,
    validate_zip_raw_filenames,
)
from dualsense_bridge.mods._installer_paths import (
    _WIN_ILLEGAL_ZIP_CHARS,
    _assert_no_symlink_target,
    _ensure_parent_dirs,
    _has_blocked_zip_extension,
    _is_windows_drive_relative,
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
from dualsense_bridge.mods.catalog import is_windows_reserved_name, sanitize_mod_id
from dualsense_bridge.mods.downloader import DEFAULT_MAX_DOWNLOAD_BYTES, StagedModRecord

MAX_ZIP_UPLOAD_BYTES: int = 100 * 1024 * 1024  # 100 MiB upload cap
MAX_ZIP_FILES: int = 512
MAX_ZIP_UNCOMPRESSED_BYTES: int = 250 * 1024 * 1024  # 250 MiB zip-bomb cap
MAX_ZIP_COMPRESSION_RATIO: int = 100
_ZIP_RATIO_CHECK_THRESHOLD_BYTES: int = 1024 * 1024
_SPOOLED_ZIP_MAX_MEM_BYTES: int = 16 * 1024 * 1024  # 16 MiB RAM spool cap (CJ-48)

_LOGGER = logging.getLogger("dualsense_bridge.mods.installer")
_SHA256_HEX_RE = re.compile(r"\A[a-fA-F0-9]{64}\Z")
_T = TypeVar("_T")


def _facade_hook(name: str, fallback: _T) -> _T:
    """Resolve test-monkeypatched attributes on the mods.installer facade without cycles."""
    mod = sys.modules.get("dualsense_bridge.mods.installer")
    if mod is None:
        return fallback
    return cast(_T, getattr(mod, name, fallback))


def _extract_leaf_label(raw_dir: str) -> str:
    """Return Zero-PII leaf folder basename ONLY (no parent paths, drives, or usernames)."""
    if not isinstance(raw_dir, str):
        return ""
    cleaned = raw_dir.strip()
    if not cleaned:
        return ""
    parts = [seg for seg in cleaned.replace("\\", "/").split("/") if seg and seg != "."]
    if not parts:
        return ""
    leaf = parts[-1].strip()
    if not leaf or ":" in leaf or leaf == "..":
        return ""
    for ch in leaf:
        cp = ord(ch)
        if (
            cp < 0x20
            or cp == 0x7F
            or 0x80 <= cp <= 0x9F
            or 0xD800 <= cp <= 0xDFFF
            or 0x2028 <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
            or cp in (0x061C, 0x200B, 0x200E, 0x200F, 0xFEFF)
        ):
            return ""
    return leaf[:128]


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
    install_seq: int = 0
    file_hashes: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["created_files"] = list(self.created_files)
        data["backed_up_files"] = list(self.backed_up_files)
        data["file_hashes"] = dict(self.file_hashes)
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
            "file_count": len(self.created_files) + len(self.backed_up_files),
            "target_label": _extract_leaf_label(self.target_dir),
            "installed_at": self.installed_at,
        }


def _stream_zip_member_to_tmp(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, tmp: pathlib.Path, remaining_bytes: int
) -> int:
    written = 0
    with zf.open(info, "r") as src_stream, tmp.open("xb") as out_stream:
        while chunk := src_stream.read(65_536):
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
    return written


def _write_member_bounded(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, dest: pathlib.Path, remaining_bytes: int
) -> int:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if is_sym(dest.parent):
        raise ValueError(
            "Refusing to write inside symlink/junction target directory: "
            f"{scrub_windows_paths(str(dest.parent))}"
        )
    if is_sym(dest):
        raise ValueError(
            "Refusing to overwrite symlink/junction inside target: "
            f"{scrub_windows_paths(str(dest))}"
        )
    if dest.is_dir():
        raise ValueError(
            f"Refusing to overwrite directory with file: {scrub_windows_paths(str(dest))}"
        )
    safe_stem = dest.stem[:64] or "mod"
    tmp = dest.with_name(f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        written = _stream_zip_member_to_tmp(zf, info, tmp, remaining_bytes)
        if is_sym(dest):
            raise ValueError(
                "Refusing to overwrite symlink/junction inside target: "
                f"{scrub_windows_paths(str(dest))}"
            )
        _make_writable(dest)
        _replace_with_retry(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return written


def _validate_backup_file_ready(bkp: pathlib.Path, rel: pathlib.Path) -> None:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if is_sym(bkp):
        raise ValueError(
            f"Refusing rollback restore from symlink/junction backup: {rel.as_posix()!r}"
        )
    try:
        bkp_st = os.lstat(bkp)
    except FileNotFoundError as exc:
        raise FileNotFoundError(
            f"Missing backup file required for rollback restore: {rel.as_posix()!r} "
            "(verify game files in Steam/Epic launcher to restore original files)"
        ) from exc
    if not stat.S_ISREG(bkp_st.st_mode):
        raise ValueError(
            f"Refusing rollback restore from non-regular backup: {rel.as_posix()!r}"
        )


def _prevalidate_rollback_entries(
    target_root: pathlib.Path,
    backup_files_dir: pathlib.Path,
    created: Sequence[object],
    backed_up: Sequence[object],
    *,
    require_backups: bool = False,
) -> tuple[list[pathlib.Path], list[tuple[pathlib.Path, pathlib.Path, pathlib.Path]]]:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if len(created) > MAX_ZIP_FILES or len(backed_up) > MAX_ZIP_FILES:
        raise ValueError(f"Rollback manifest exceeds max file count ({MAX_ZIP_FILES})")
    if is_sym(backup_files_dir):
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
            _validate_backup_file_ready(bkp, rel)
        val_backed_up.append((rel, bkp, target))
    return val_created, val_backed_up


def _copy_verified_regular_to_tmp(
    src: pathlib.Path, tmp: pathlib.Path, rel: pathlib.Path, non_reg_msg: str
) -> os.stat_result:
    with src.open("rb") as src_fh:
        fd = src_fh.fileno()
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{non_reg_msg}: {rel.as_posix()!r}")
        _verify_open_handle_path(fd, src)
        with tmp.open("xb") as out_fh:
            shutil.copyfileobj(src_fh, out_fh, length=65_536)
            out_fh.flush()
            os.fsync(out_fh.fileno())
    return st


def _atomic_restore_backup_file(
    bkp: pathlib.Path,
    target_root: pathlib.Path,
    rel: pathlib.Path,
    target: pathlib.Path,
) -> None:
    del target
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if is_sym(bkp):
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
        st = _copy_verified_regular_to_tmp(
            bkp, tmp, rel, "Refusing rollback restore from non-regular backup"
        )
        with contextlib.suppress(OSError):
            os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        _assert_no_symlink_target(target_root, rel)
        if is_sym(resolved_target):
            raise ValueError(
                f"Refusing rollback restore over symlink/junction: {rel.as_posix()!r}"
            )
        _make_writable(resolved_target)
        _replace_with_retry(tmp, resolved_target)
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
        target_root, backup_files_dir, created, backed_up, require_backups=require_backups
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


def _validate_single_zip_file_member(
    info: zipfile.ZipInfo,
    target_root: pathlib.Path,
    max_cap: int,
    total_size: int,
    total_compressed: int,
    seen_casefold: set[str],
    seen_dirs: set[str],
) -> tuple[pathlib.Path, int, int]:
    total_size += max(0, info.file_size)
    if total_size > max_cap:
        raise ValueError("ZIP archive exceeds decompressed size cap (zip-bomb guard)")
    if info.file_size > 0 and info.compress_size <= 0:
        raise ValueError(
            "ZIP archive contains invalid compressed size entry (zip-bomb guard): "
            f"{info.filename!r}"
        )
    total_compressed += max(0, info.compress_size)
    rel = _validate_zip_member_relpath(info.filename, target_root)
    if _has_blocked_zip_extension(rel):
        raise ValueError(
            f"Dangerous executable or script file blocked in game mod ZIP: {info.filename!r}"
        )
    _register_zip_path(rel, seen_casefold, seen_dirs, info.filename)
    return rel, total_size, total_compressed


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
    validate_zip_raw_filenames(zf, all_infos, max_files=MAX_ZIP_FILES)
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
        rel, total_size, total_compressed = _validate_single_zip_file_member(
            info, target_root, max_cap, total_size, total_compressed, seen_casefold, seen_dirs
        )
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


def _verify_zip_stream_bounds(
    zf: zipfile.ZipFile,
    members: Sequence[tuple[zipfile.ZipInfo, pathlib.Path]],
    max_uncompressed_bytes: int,
) -> None:
    actual_total = 0
    for info, _rel in members:
        member_bytes = 0
        with zf.open(info, "r") as src_stream:
            while chunk := src_stream.read(65_536):
                member_bytes += len(chunk)
                actual_total += len(chunk)
                if actual_total > max_uncompressed_bytes:
                    raise ValueError(
                        "ZIP archive exceeded actual decompressed size cap (zip-bomb)"
                    )
                if member_bytes > info.file_size:
                    raise ValueError(
                        "ZIP member decompressed bytes exceeded declared header size (zip-bomb)"
                    )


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
    rollback_fn = _facade_hook("_rollback_changes", _rollback_changes)
    try:
        rollback_fn(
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
    rmtree_fn = _facade_hook("_safe_rmtree", _safe_rmtree)
    try:
        rmtree_fn(backup_dir)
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
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    max_dl = _facade_hook("DEFAULT_MAX_DOWNLOAD_BYTES", DEFAULT_MAX_DOWNLOAD_BYTES)
    if is_sym(zip_path):
        raise ValueError("Refusing to read symlink/junction staged ZIP")
    with (
        zip_path.open("rb") as fh,
        tempfile.SpooledTemporaryFile(max_size=_SPOOLED_ZIP_MAX_MEM_BYTES, mode="w+b") as spooled,
    ):
        fd = fh.fileno()
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Refusing to read non-regular staged ZIP")
        _verify_open_handle_path(fd, zip_path)
        if st.st_size > max_dl:
            raise ValueError(f"Staged ZIP exceeds maximum file size cap ({max_dl} bytes)")
        hasher = hashlib.sha256()
        total_read = 0
        while chunk := fh.read(65_536):
            total_read += len(chunk)
            if total_read > max_dl:
                raise ValueError(f"Staged ZIP exceeds maximum file size cap ({max_dl} bytes)")
            spooled.write(chunk)
            hasher.update(chunk)
        zip_sha = hasher.hexdigest()
        if expected_sha is not None and not hmac.compare_digest(zip_sha, expected_sha):
            raise ValueError(
                f"Staged ZIP SHA-256 mismatch for mod {safe_id!r}: staged file was modified"
            )
        spooled.seek(0)
        yield cast(BinaryIO, spooled), zip_sha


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


def _validate_staged_zip_path_syntax(raw_staged: str, safe_id: str) -> pathlib.Path:
    """Validate staged_path string syntax fail-closed before touching the filesystem."""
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
        raise ValueError(f"Unsafe staged_path characters in stage manifest for mod {safe_id!r}")
    raw_path = pathlib.Path(raw_staged)
    if not raw_path.is_absolute():
        raise ValueError(
            f"Refusing non-absolute staged_path in stage manifest for mod {safe_id!r}"
        )
    has_bad_tail = (
        not raw_path.name
        or raw_staged.endswith((".", " "))
        or any(
            part.endswith((".", " "))
            for part in raw_path.parts
            if part not in (raw_path.anchor, "\\", "/")
        )
    )
    if has_bad_tail:
        raise ValueError(f"Unsafe trailing dot or space in staged_path for mod {safe_id!r}")
    if is_windows_reserved_name(raw_path.name):
        raise ValueError(f"Unsafe reserved filename in staged_path for mod {safe_id!r}")
    if raw_path.suffix.lower() != ".zip":
        raise ValueError(
            f"Staged artifact {scrub_windows_paths(raw_path.name)} is not a .zip archive; "
            "install or flash manually after verifying SHA-256."
        )
    return raw_path


def _backup_existing_target(
    dest: pathlib.Path, backup_root: pathlib.Path, rel: pathlib.Path
) -> None:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if is_sym(backup_root):
        raise ValueError(f"Refusing backup into symlink/junction directory: {rel.as_posix()!r}")
    _assert_no_symlink_target(backup_root, rel)
    bkp = _resolve_within_root(backup_root, rel, "Backup")
    if not backup_root.exists():
        if is_sym(backup_root.parent):
            raise ValueError(
                f"Refusing backup into symlink/junction directory: {rel.as_posix()!r}"
            )
        backup_root.mkdir(parents=True, exist_ok=True)
    _ensure_parent_dirs(bkp.parent, backup_root, [])
    _assert_no_symlink_target(backup_root, rel)
    bkp = _resolve_within_root(backup_root, rel, "Backup")
    if is_sym(dest):
        raise ValueError(f"Refusing to back up symlink/junction target file: {rel.as_posix()!r}")
    safe_stem = bkp.stem[:64] or "backup"
    tmp = bkp.with_name(f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        st = _copy_verified_regular_to_tmp(
            dest, tmp, rel, "Refusing to back up non-regular target file"
        )
        with contextlib.suppress(OSError):
            os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        _assert_no_symlink_target(backup_root, rel)
        if is_sym(bkp):
            raise ValueError(f"Refusing backup overwrite of symlink/junction: {rel.as_posix()!r}")
        _make_writable(bkp)
        _replace_with_retry(tmp, bkp)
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


def _copy_regular_tree_safe(
    src_dir: pathlib.Path,
    dst_dir: pathlib.Path,
    *,
    exclude_root_names: Collection[str] = (),
) -> None:
    """Copy a regular non-symlink directory tree safely into dst_dir."""
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if is_sym(src_dir):
        raise ValueError("Refusing to snapshot symlink or junction directory")
    src_root = src_dir.resolve()
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst_root = dst_dir.resolve()
    excluded = {name.casefold() for name in exclude_root_names}
    stack: list[pathlib.Path] = [src_root]
    while stack:
        cur = stack.pop()
        with os.scandir(cur) as it:
            entries = list(it)
        for entry in entries:
            child = pathlib.Path(entry.path)
            if cur == src_root and child.name.casefold() in excluded:
                continue
            if is_sym(child):
                raise ValueError("Refusing to copy symlink or junction inside snapshot")
            rel = child.relative_to(src_root)
            dest = _resolve_within_root(dst_root, rel, "Snapshot")
            if entry.is_dir(follow_symlinks=False):
                dest.mkdir(parents=True, exist_ok=True)
                stack.append(child)
                continue
            if entry.is_file(follow_symlinks=False):
                _backup_existing_target(child, dst_root, rel)


def _collect_preserved_backup_rels(
    backup_files_dir: pathlib.Path, target_root: pathlib.Path
) -> dict[str, pathlib.Path]:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    return collect_preserved_backup_rels(
        backup_files_dir, target_root, max_files=MAX_ZIP_FILES, is_sym=is_sym
    )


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


def _extract_members_atomic_impl(
    zf: zipfile.ZipFile, members: list[tuple[zipfile.ZipInfo, pathlib.Path]],
    target_root: pathlib.Path, backup_files_dir: pathlib.Path, max_uncompressed_bytes: int,
    created_dirs_out: list[pathlib.Path] | None = None, rollback_state: list[bool] | None = None,
    preserved_backups: Collection[str] = (), prior_created_files: Collection[str] = (),
) -> tuple[list[str], list[str]]:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    write_fn = _facade_hook("_write_member_bounded", _write_member_bounded)
    created, backed_up = list[str](), list[str]()
    created_dirs = created_dirs_out if created_dirs_out is not None else []
    preserved_set = {p.casefold() for p in preserved_backups}
    prior_created_set = {p.casefold() for p in prior_created_files} - preserved_set
    remaining = max_uncompressed_bytes
    if is_sym(backup_files_dir):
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
            rel_posix = rel.as_posix()
            rel_fold = rel_posix.casefold()
            if rel_fold in preserved_set:
                backed_up.append(rel_posix)
            elif rel_fold in prior_created_set:
                created.append(rel_posix)
            elif dest.exists():
                _backup_existing_target(dest, backup_root, rel)
                backed_up.append(rel_posix)
            else:
                created.append(rel_posix)
            remaining -= write_fn(zf, info, dest, remaining)
    except BaseException:
        ok = _try_rollback_changes(
            target_root, backup_files_dir, created, backed_up, created_dirs,
            "Rollback", prune_parents=False,
        )
        if rollback_state is not None:
            rollback_state[0] = ok
        raise
    return created, backed_up


def _resolve_manifest_staged_zip_impl(
    mod_dir: pathlib.Path, safe_id: str
) -> tuple[pathlib.Path | None, str | None]:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    manifest_file = mod_dir / "stage_manifest.json"
    if is_sym(manifest_file):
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
    raw_path = _validate_staged_zip_path_syntax(raw_staged, safe_id)
    if is_sym(raw_path):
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


def _parse_uninstall_manifest_impl(
    manifest_path: pathlib.Path,
    safe_id: str,
    staging_root: pathlib.Path,
    backup_root: pathlib.Path,
) -> tuple[pathlib.Path, list[str], list[str]]:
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
        pathlib.Path(target_dir_raw), extra_blocked_roots=(staging_root, backup_root)
    )
    return target_root, created_raw, backed_up_raw


def _copy_staged_zip_atomic_impl(
    staging_root: pathlib.Path, safe_id: str, safe_name: str, raw_bytes: bytes
) -> StagedModRecord:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    mod_dir = _safe_child_dir(staging_root, safe_id, "staging")
    mod_dir.mkdir(parents=True, exist_ok=True)
    raw_dest = mod_dir / safe_name
    if is_sym(raw_dest):
        raise ValueError("Refusing symlink/junction in staged ZIP destination")
    dest = raw_dest.resolve()
    if dest.parent != mod_dir:
        raise ValueError("Path traversal detected in staged ZIP destination")
    record = StagedModRecord(
        mod_id=safe_id,
        filename=safe_name,
        staged_path=str(dest),
        size_bytes=len(raw_bytes),
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        sha256_verified=None,
        expected_sha256=None,
        source_url="local://drop-in",
        requires_manual_exec=False,
        staged_at=round(time.time(), 3),
    )
    write_json = _facade_hook("atomic_write_json", atomic_write_json)
    stage_artifact_commit_atomic(
        mod_dir, dest, raw_bytes, record.to_dict(), is_sym=is_sym, write_json=write_json
    )
    return record


def _list_installed_manifests_impl(backup_root: pathlib.Path) -> list[dict[str, object]]:
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    if not backup_root.is_dir():
        return []
    items: list[dict[str, object]] = []
    for mf in sorted(backup_root.glob("*/install_manifest.json")):
        try:
            if is_sym(mf.parent) or is_sym(mf):
                continue
            if mf.resolve().parent.parent != backup_root:
                continue
            safe_dir_id = sanitize_mod_id(mf.parent.name)
            data = read_bounded_json_file(
                mf, max_bytes=MAX_MANIFEST_BYTES, label="install manifest"
            )
            if isinstance(data, dict) and data.get("mod_id") == safe_dir_id:
                items.append(data)
            elif isinstance(data, dict):
                _LOGGER.warning(
                    "Skipping install manifest with mismatched mod_id in %s",
                    scrub_windows_paths(str(mf)),
                )
        except (OSError, ValueError, RecursionError) as exc:
            _LOGGER.warning(
                "Skipping unreadable install manifest %s: %s",
                scrub_windows_paths(str(mf)),
                scrub_windows_paths(str(exc)),
            )
    return items


def _manifest_order_key(data: dict[str, object], fallback_id: str) -> tuple[int, float, str]:
    return manifest_order_key(data, fallback_id)


def _handoff_overlapping_uninstall_locked(
    backup_root: pathlib.Path,
    safe_id: str,
    backup_dir: pathlib.Path,
    target_root: pathlib.Path,
    created_raw: list[str],
    backed_up_raw: list[str],
    self_order_key: tuple[int, float, str],
) -> tuple[list[str], list[str]]:
    write_json = _facade_hook("atomic_write_json", atomic_write_json)
    return handoff_overlapping_uninstall_locked(
        backup_root,
        safe_id,
        backup_dir,
        target_root,
        created_raw,
        backed_up_raw,
        self_order_key,
        installed_manifests=_list_installed_manifests_impl(backup_root),
        prevalidate_fn=_prevalidate_rollback_entries,
        backup_copy_fn=_backup_existing_target,
        write_json=write_json,
    )


def _write_install_manifest_impl(
    safe_id: str, target_root: pathlib.Path, zip_sha: str,
    created: list[str], backed_up: list[str], backup_dir: pathlib.Path,
    manifest_path: pathlib.Path, *, version: str = "", game_id: str = "",
    install_seq: int | None = None, file_hashes: Mapping[str, str] | None = None,
) -> InstalledModRecord:
    backup_dir.mkdir(parents=True, exist_ok=True)
    seq = (
        install_seq if install_seq is not None
        else allocate_install_seq(_list_installed_manifests_impl(backup_dir.parent))
    )
    record = InstalledModRecord(
        mod_id=safe_id, target_dir=str(target_root), zip_sha256=zip_sha,
        created_files=tuple(created), backed_up_files=tuple(backed_up),
        installed_at=round(time.time(), 3), version=version, game_id=game_id,
        install_seq=seq, file_hashes=dict(file_hashes) if file_hashes else {},
    )
    write_json = _facade_hook("atomic_write_json", atomic_write_json)
    write_json(manifest_path, record.to_dict())
    return record


def _run_install_transaction_impl(
    safe_id: str, zip_source: BinaryIO | pathlib.Path, zip_sha: str, target_root: pathlib.Path,
    backup_dir: pathlib.Path, backup_files_dir: pathlib.Path, manifest_path: pathlib.Path,
    max_uncompressed_bytes: int, *, version: str = "", game_id: str = "",
    preserved_backups: dict[str, pathlib.Path] | None = None,
    prior_created_files: dict[str, pathlib.Path] | None = None,
) -> InstalledModRecord:
    inspect_fn = _facade_hook("inspect_zip_members", inspect_zip_members)
    is_sym = _facade_hook("_is_symlink_or_junction", _is_symlink_or_junction)
    created, backed_up, created_dirs = list[str](), list[str](), list[pathlib.Path]()
    rollback_ok, extracted = [True], False
    preserved, prior_created = preserved_backups or {}, prior_created_files or {}
    preserved_restored, prior_cleaned = not preserved, not prior_created
    try:
        with zipfile.ZipFile(zip_source, "r") as zf:
            members = inspect_fn(zf, target_root, max_uncompressed_bytes=max_uncompressed_bytes)
            created, backed_up = _extract_members_atomic_impl(
                zf, members, target_root, backup_files_dir, max_uncompressed_bytes,
                created_dirs_out=created_dirs, rollback_state=rollback_ok,
                preserved_backups=preserved.keys(), prior_created_files=prior_created.keys(),
            )
            extracted = True
        if preserved:
            restore_unreferenced_preserved(
                preserved, backed_up, backup_files_dir, target_root,
                restore_fn=_atomic_restore_backup_file,
            )
            preserved_restored = True
        if prior_created:
            cleanup_obsolete_prior_created(
                prior_created, keep_folds=(*created, *backed_up, *preserved.keys()),
                target_root=target_root, is_sym=is_sym,
            )
            prior_cleaned = True
        hashes = compute_installed_file_hashes(target_root, [*created, *backed_up])
        return _write_install_manifest_impl(
            safe_id, target_root, zip_sha, created, backed_up, backup_dir, manifest_path,
            version=version, game_id=game_id, file_hashes=hashes,
        )
    except BaseException:
        if extracted:
            rollback_ok[0] = _try_rollback_changes(
                target_root, backup_files_dir, created, backed_up, created_dirs,
                "Post-extract rollback", prune_parents=False,
            )
        if rollback_ok[0] and preserved_restored and prior_cleaned:
            _cleanup_backup_dir_quiet(backup_dir)
        raise
