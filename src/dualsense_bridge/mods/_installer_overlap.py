"""ZIP raw-header NUL check, atomic staging swap & overlapping-mod backup handoff (Layer 3)."""

from __future__ import annotations

import contextlib
import math
import os
import pathlib
import struct
import threading
import uuid
import zipfile
from collections.abc import Callable, Sequence
from typing import BinaryIO, cast

from dualsense_bridge.mods._fs_safe import (
    MAX_MANIFEST_BYTES,
    _is_symlink_or_junction,
    _make_writable,
    atomic_write_bytes,
    atomic_write_json,
)
from dualsense_bridge.mods._installer_paths import (
    _resolve_within_root,
    _safe_child_dir,
    _validate_zip_member_relpath,
)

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


def _read_prev_manifest_bytes(
    manifest_path: pathlib.Path, is_sym: Callable[[pathlib.Path], bool]
) -> bytes | None:
    if is_sym(manifest_path) or not manifest_path.is_file():
        return None
    with contextlib.suppress(OSError):
        raw_prev = manifest_path.read_bytes()
        if len(raw_prev) <= MAX_MANIFEST_BYTES:
            return raw_prev
    return None


def stage_artifact_commit_atomic(
    mod_dir: pathlib.Path,
    dest: pathlib.Path,
    raw_bytes: bytes,
    manifest_payload: dict[str, object],
    *,
    is_sym: Callable[[pathlib.Path], bool] = _is_symlink_or_junction,
    write_json: Callable[[pathlib.Path, dict[str, object]], None] = atomic_write_json,
) -> None:
    """Stage new bytes in a temp file and commit manifest BEFORE replacing dest."""
    manifest_path = mod_dir / "stage_manifest.json"
    prev_manifest = _read_prev_manifest_bytes(manifest_path, is_sym)
    safe_stem = dest.stem[:48] or "stage"
    tmp_dest = mod_dir / f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.stage.tmp"
    manifest_committed = False
    try:
        atomic_write_bytes(tmp_dest, raw_bytes)
        write_json(manifest_path, manifest_payload)
        manifest_committed = True
        if is_sym(dest):
            raise ValueError("Refusing symlink/junction in staged artifact destination")
        _make_writable(dest)
        os.replace(tmp_dest, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            if tmp_dest.exists():
                _make_writable(tmp_dest)
                tmp_dest.unlink()
        if manifest_committed:
            _restore_prev_manifest(manifest_path, prev_manifest)
        raise


def _restore_prev_manifest(manifest_path: pathlib.Path, prev_manifest: bytes | None) -> None:
    with contextlib.suppress(OSError, ValueError):
        if prev_manifest is not None:
            atomic_write_bytes(manifest_path, prev_manifest)
        elif manifest_path.exists():
            _make_writable(manifest_path)
            manifest_path.unlink()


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
        if bkp.is_file() and dest.exists():
            restore_fn(bkp, target_root, rel, dest)
        if bkp.is_file():
            with contextlib.suppress(OSError):
                _make_writable(bkp)
                bkp.unlink()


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
        other_target = mf.get("target_dir")
        if not isinstance(other_id, str) or not isinstance(other_target, str):
            continue
        if other_id.casefold() == self_fold:
            continue
        try:
            if pathlib.Path(other_target).resolve() != target_root:
                continue
        except OSError:
            continue
        other_key = manifest_order_key(mf, other_id)
        if other_key > self_order_key:
            other_dir = _safe_child_dir(backup_root, other_id, "backup")
            newer.append((other_key, other_id, other_dir, dict(mf)))
    newer.sort(key=lambda item: item[0])
    return newer


def _find_next_owner(
    newer: Sequence[_NewerModInfo], rel_fold: str
) -> tuple[str, pathlib.Path, dict[str, object]] | None:
    for _key, oid, odir, omf in newer:
        for field_name in ("created_files", "backed_up_files"):
            entries = omf.get(field_name, [])
            if isinstance(entries, list) and any(
                isinstance(x, str) and x.casefold() == rel_fold for x in entries
            ):
                return oid, odir, omf
    return None


def _str_list_field(mf: dict[str, object], key: str) -> list[str]:
    raw = mf.get(key, [])
    if not isinstance(raw, list):
        return []
    return [x for x in cast(list[object], raw) if isinstance(x, str)]


def _handoff_created_file(
    rel_str: str,
    owner: tuple[str, pathlib.Path, dict[str, object]],
    target_root: pathlib.Path,
    touched: dict[str, tuple[pathlib.Path, dict[str, object]]],
    stale_backups: list[pathlib.Path],
) -> None:
    oid, odir, omf = owner
    rel_fold = rel_str.casefold()
    ob_list = _str_list_field(omf, "backed_up_files")
    oc_list = _str_list_field(omf, "created_files")
    moved = [x for x in ob_list if x.casefold() == rel_fold]
    if not moved:
        return
    omf["backed_up_files"] = [x for x in ob_list if x.casefold() != rel_fold]
    if not any(x.casefold() == rel_fold for x in oc_list):
        oc_list.append(moved[0])
    omf["created_files"] = oc_list
    touched[oid] = (odir, omf)
    rel_path = _validate_zip_member_relpath(moved[0], target_root)
    stale_backups.append(_resolve_within_root((odir / "files").resolve(), rel_path, "Handoff"))


def _handoff_backed_up_file(
    rel_str: str,
    owner: tuple[str, pathlib.Path, dict[str, object]],
    self_files_root: pathlib.Path,
    target_root: pathlib.Path,
    touched: dict[str, tuple[pathlib.Path, dict[str, object]]],
    backup_copy_fn: Callable[[pathlib.Path, pathlib.Path, pathlib.Path], None],
) -> None:
    oid, odir, omf = owner
    rel_fold = rel_str.casefold()
    rel_path = _validate_zip_member_relpath(rel_str, target_root)
    src_bkp = _resolve_within_root(self_files_root, rel_path, "Handoff source")
    other_files_dir = odir / "files"
    other_files_dir.mkdir(parents=True, exist_ok=True)
    backup_copy_fn(src_bkp, other_files_dir.resolve(), rel_path)
    oc_list = _str_list_field(omf, "created_files")
    ob_list = _str_list_field(omf, "backed_up_files")
    if any(x.casefold() == rel_fold for x in oc_list):
        omf["created_files"] = [x for x in oc_list if x.casefold() != rel_fold]
        if not any(x.casefold() == rel_fold for x in ob_list):
            ob_list.append(rel_str)
        omf["backed_up_files"] = ob_list
        touched[oid] = (odir, omf)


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
) -> tuple[list[str], list[str]]:
    """Hand off overlapping file ownership/vanilla backups to newer installed mods on non-LIFO."""
    newer = _collect_newer_same_target_mods(
        backup_root, safe_id, target_root, self_order_key, installed_manifests
    )
    if not newer:
        return created_raw, backed_up_raw
    self_files_dir = backup_dir / "files"
    prevalidate_fn(target_root, self_files_dir, created_raw, backed_up_raw, require_backups=True)
    self_files_root = self_files_dir.resolve()
    direct_created: list[str] = []
    direct_backed_up: list[str] = []
    touched: dict[str, tuple[pathlib.Path, dict[str, object]]] = {}
    stale_backups: list[pathlib.Path] = []
    for rel_str in created_raw:
        owner = _find_next_owner(newer, rel_str.casefold())
        if owner is None:
            direct_created.append(rel_str)
        else:
            _handoff_created_file(rel_str, owner, target_root, touched, stale_backups)
    for rel_str in backed_up_raw:
        owner = _find_next_owner(newer, rel_str.casefold())
        if owner is None:
            direct_backed_up.append(rel_str)
        else:
            _handoff_backed_up_file(
                rel_str, owner, self_files_root, target_root, touched, backup_copy_fn
            )
    for odir, omf in touched.values():
        write_json(odir / "install_manifest.json", omf)
    for stale in stale_backups:
        with contextlib.suppress(OSError):
            if stale.is_file() and not _is_symlink_or_junction(stale):
                _make_writable(stale)
                stale.unlink()
    return direct_created, direct_backed_up
