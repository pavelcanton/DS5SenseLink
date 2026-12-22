"""Installed mod file SHA-256 integrity, drift guards & retry cleanup helpers (Layer 3)."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import pathlib
import re
import stat
import sys
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from typing import cast

from dualsense_bridge.mods._fs_safe import (
    _is_symlink_or_junction,
    _make_writable,
    _verify_open_handle_path,
    scrub_windows_paths,
)
from dualsense_bridge.mods._installer_paths import (
    _assert_no_symlink_target,
    _prune_empty_parents,
    _resolve_within_root,
    _validate_zip_member_relpath,
)

_SHA256_HEX_RE = re.compile(r"\A[a-fA-F0-9]{64}\Z")
_UNLINK_RETRY_DELAYS: tuple[float, ...] = (0.01, 0.02, 0.04, 0.06, 0.08, 0.10)
_RETRYABLE_WINERRORS: frozenset[int] = frozenset({5, 32})


def _resolve_is_sym() -> Callable[[pathlib.Path], bool]:
    mod = sys.modules.get("dualsense_bridge.mods.installer")
    if mod is None:
        return _is_symlink_or_junction
    return cast(
        Callable[[pathlib.Path], bool],
        getattr(mod, "_is_symlink_or_junction", _is_symlink_or_junction),
    )


def hash_regular_file_sha256(path: pathlib.Path) -> str:
    """Return lowercase SHA-256 hex digest of a regular, non-symlink file (handle-verified)."""
    is_sym = _resolve_is_sym()
    if is_sym(path):
        raise ValueError(
            f"Refusing to hash symlink/junction file: {scrub_windows_paths(str(path))}"
        )
    with path.open("rb") as fh:
        fd = fh.fileno()
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(
                f"Refusing to hash non-regular file: {scrub_windows_paths(str(path))}"
            )
        _verify_open_handle_path(fd, path)
        hasher = hashlib.sha256()
        while chunk := fh.read(65_536):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_installed_file_hashes(
    target_root: pathlib.Path,
    rel_paths: Sequence[str],
) -> dict[str, str]:
    """Compute POSIX-relative SHA-256 digests for all installed regular files under target_root."""
    hashes: dict[str, str] = {}
    for raw_item in rel_paths:
        rel = _validate_zip_member_relpath(raw_item, target_root)
        _assert_no_symlink_target(target_root, rel)
        dest = _resolve_within_root(target_root, rel, "Install hash")
        hashes[rel.as_posix()] = hash_regular_file_sha256(dest)
    return hashes


def parse_manifest_file_hashes(
    data: Mapping[str, object],
    *,
    max_files: int,
) -> dict[str, str] | None:
    """Parse optional manifest file_hashes into folded-relpath -> sha256; None iff corrupt."""
    raw = data.get("file_hashes")
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > max_files * 2:
        return None
    parsed: dict[str, str] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not isinstance(val, str):
            return None
        cleaned = val.strip().lower()
        if not key.strip() or not _SHA256_HEX_RE.match(cleaned):
            return None
        parsed[key.replace("\\", "/").casefold()] = cleaned
    return parsed


def count_modified_installed_files(
    target_root: pathlib.Path,
    rel_paths: Sequence[str],
    recorded_hashes: Mapping[str, str],
    *,
    superseded_folds: Collection[str] = (),
) -> int:
    """Count existing regular mod files whose live SHA-256 differs from recorded install hashes."""
    if not recorded_hashes:
        return 0
    is_sym = _resolve_is_sym()
    superseded = {p.casefold() for p in superseded_folds}
    modified = 0
    for raw_item in rel_paths:
        try:
            rel = _validate_zip_member_relpath(raw_item, target_root)
            fold = rel.as_posix().casefold()
            if fold in superseded:
                continue
            expected = recorded_hashes.get(fold)
            if expected is None:
                continue
            _assert_no_symlink_target(target_root, rel)
            dest = _resolve_within_root(target_root, rel, "Health hash check")
            if is_sym(dest):
                continue
            try:
                st = os.lstat(dest)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            actual = hash_regular_file_sha256(dest)
            if not hmac.compare_digest(actual, expected):
                modified += 1
        except (OSError, ValueError):
            modified += 1
    return modified


def _is_backup_target_drifted(
    dest: pathlib.Path,
    expected_mod_sha: str,
    backup_files_root: pathlib.Path | None,
    rel: pathlib.Path,
) -> bool:
    actual = hash_regular_file_sha256(dest)
    if hmac.compare_digest(actual, expected_mod_sha):
        return False
    if backup_files_root is not None:
        is_sym = _resolve_is_sym()
        bkp = _resolve_within_root(backup_files_root, rel, "Rollback drift backup check")
        if not is_sym(bkp) and bkp.is_file():
            with contextlib.suppress(OSError, ValueError):
                if hmac.compare_digest(actual, hash_regular_file_sha256(bkp)):
                    return False
    return True


def _resolve_backup_files_root(
    backup_files_dir: pathlib.Path | None, is_sym: Callable[[pathlib.Path], bool]
) -> pathlib.Path | None:
    if (
        backup_files_dir is not None
        and not is_sym(backup_files_dir)
        and backup_files_dir.is_dir()
    ):
        return backup_files_dir.resolve()
    return None


def assert_no_backup_restore_drift(
    safe_id: str,
    target_root: pathlib.Path,
    direct_backed_up: Sequence[str],
    manifest_data: Mapping[str, object],
    *,
    max_files: int,
    backup_files_dir: pathlib.Path | None = None,
    force: bool = False,
) -> None:
    """Refuse restoring stale backups over drifted/updated game files unless force=True."""
    if force or not direct_backed_up:
        return
    recorded = parse_manifest_file_hashes(manifest_data, max_files=max_files)
    if recorded is None:
        raise ValueError(f"Corrupt file_hashes in install manifest for mod {safe_id!r}")
    if not recorded:
        return
    is_sym = _resolve_is_sym()
    bkp_root = _resolve_backup_files_root(backup_files_dir, is_sym)
    drifted: list[str] = []
    for raw_item in direct_backed_up:
        rel = _validate_zip_member_relpath(raw_item, target_root)
        rel_posix = rel.as_posix()
        expected = recorded.get(rel_posix.casefold())
        if expected is None:
            continue
        _assert_no_symlink_target(target_root, rel)
        dest = _resolve_within_root(target_root, rel, "Rollback drift check")
        if is_sym(dest):
            raise ValueError(f"Refusing rollback drift check on symlink/junction: {rel_posix!r}")
        try:
            st = os.lstat(dest)
        except FileNotFoundError:
            continue
        if stat.S_ISREG(st.st_mode) and _is_backup_target_drifted(dest, expected, bkp_root, rel):
            drifted.append(rel_posix)
    if drifted:
        preview = ", ".join(drifted[:5])
        extra = f" (+{len(drifted) - 5} more)" if len(drifted) > 5 else ""
        raise ValueError(
            f"Refusing to restore stale backup over drifted/modified game file(s) "
            f"for mod {safe_id!r}: {preview}{extra}. "
            "A game update may have replaced these files; pass force=True to overwrite."
        )


def unlink_path_with_retry(path: pathlib.Path) -> None:
    """Unlink a regular file using bounded backoff on transient WinError 5/32 sharing locks."""
    for delay in _UNLINK_RETRY_DELAYS:
        try:
            path.unlink()
            return
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if not (isinstance(exc, PermissionError) or winerr in _RETRYABLE_WINERRORS):
                raise
            time.sleep(delay)
    path.unlink()


def cleanup_obsolete_prior_created(
    prior_created: Mapping[str, pathlib.Path],
    *,
    keep_folds: Collection[str],
    target_root: pathlib.Path,
    is_sym: Callable[[pathlib.Path], bool] = _is_symlink_or_junction,
) -> None:
    """Unlink & prune obsolete mod-created files from a crashed prior install retry."""
    keep_set = {p.casefold() for p in keep_folds}
    for fold_key, rel in prior_created.items():
        if fold_key in keep_set:
            continue
        _assert_no_symlink_target(target_root, rel)
        dest = _resolve_within_root(target_root, rel, "Orphan created cleanup")
        if is_sym(dest):
            raise ValueError(
                f"Refusing to remove symlink/junction orphan file: {rel.as_posix()!r}"
            )
        if dest.is_file():
            _make_writable(dest)
            dest.unlink()
            _prune_empty_parents(dest, target_root)


def is_mod_already_installed_locked(
    safe_id: str,
    manifest_path: pathlib.Path,
    installed_manifests: Sequence[Mapping[str, object]],
) -> bool:
    """Return True if safe_id (case-insensitive) already has an install manifest on disk."""
    if _resolve_is_sym()(manifest_path):
        raise ValueError(f"Refusing symlink/junction install manifest for mod {safe_id!r}")
    if manifest_path.is_file():
        return True
    fold = safe_id.casefold()
    return any(
        isinstance(mf.get("mod_id"), str) and str(mf["mod_id"]).casefold() == fold
        for mf in installed_manifests
    )
