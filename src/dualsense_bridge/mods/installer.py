"""Safe local .zip staging, Zip-Slip/symlink defense & 1-click rollback (Layer 3)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import logging
import os
import pathlib
import shutil
import stat
import sys
import threading
import time
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from typing import Any

from dualsense_bridge.mods.catalog import is_windows_reserved_name, sanitize_mod_id
from dualsense_bridge.mods.downloader import (
    StagedModRecord,
    atomic_write_bytes,
    atomic_write_json,
    get_mod_stage_lock,
    sanitize_filename,
)
from dualsense_bridge.paths import (
    default_mods_backup_dir,
    default_mods_staging_dir,
    is_frozen,
)

MAX_ZIP_UPLOAD_BYTES: int = 100 * 1024 * 1024  # 100 MiB upload cap
MAX_ZIP_FILES: int = 512
MAX_ZIP_UNCOMPRESSED_BYTES: int = 250 * 1024 * 1024  # 250 MiB zip-bomb cap

_LOGGER = logging.getLogger(__name__)
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_ALLOWED_PF_GAME_LIBRARY_SUBPATHS: tuple[tuple[str, ...], ...] = (
    ("steam", "steamapps", "common"),
    ("epic games",),
    ("rockstar games",),
    ("gog galaxy", "games"),
    ("ubisoft", "ubisoft game launcher", "games"),
    ("ea games",),
)
_WIN_ILLEGAL_ZIP_CHARS: frozenset[str] = frozenset('<>|?*"')
_BLOCKED_ZIP_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".psd1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".lnk",
        ".scr",
        ".com",
        ".msi",
        ".hta",
        ".pif",
        ".pth",
        ".py",
        ".pyw",
        ".reg",
        ".msc",
        ".cpl",
        ".sct",
        ".url",
        ".scf",
        ".chm",
        ".jar",
        ".library-ms",
    }
)


@dataclass(frozen=True, slots=True)
class InstalledModRecord:
    """Manifest of an installed .zip mod supporting clean 1-click rollback."""

    mod_id: str
    target_dir: str
    zip_sha256: str
    created_files: tuple[str, ...]
    backed_up_files: tuple[str, ...]
    installed_at: float

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["created_files"] = list(self.created_files)
        data["backed_up_files"] = list(self.backed_up_files)
        return data


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return mode == stat.S_IFLNK


def _is_junction_path(path: pathlib.Path) -> bool:
    checker = getattr(path, "is_junction", None)
    if callable(checker):
        return bool(checker())
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return getattr(st, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT


def _strip_device_prefix(raw: str) -> tuple[str, bool, bool]:
    """Strip Windows extended/device prefixes; return (cleaned, had_prefix, is_unc_or_device)."""
    norm = raw.replace("/", "\\")
    upper = norm.upper()
    if upper.startswith("\\\\?\\UNC\\"):
        return "\\\\" + norm[8:], True, True
    if upper.startswith(("\\\\?\\", "\\\\.\\")):
        stripped = norm[4:]
        is_drive = len(stripped) >= 2 and stripped[0].isalpha() and stripped[1] == ":"
        return stripped, True, not is_drive
    return raw, norm.startswith("\\\\"), norm.startswith("\\\\")


def _normalize_for_compare(path: pathlib.Path) -> str:
    stripped, _, _ = _strip_device_prefix(str(path))
    resolved = pathlib.Path(stripped).resolve()
    res_stripped, _, _ = _strip_device_prefix(str(resolved))
    return os.path.normcase(os.path.normpath(res_stripped)).rstrip("\\/")


def _get_program_files_roots() -> list[pathlib.Path]:
    roots: list[pathlib.Path] = [
        pathlib.Path("C:\\Program Files"),
        pathlib.Path("C:\\Program Files (x86)"),
    ]
    for env_key in ("ProgramFiles", "ProgramFiles(x86)"):
        val = os.environ.get(env_key, "").strip()
        if val:
            roots.append(pathlib.Path(val))
    return roots


def _is_allowed_pf_game_subdir(cand_norm: str, pf_root_norm: str) -> bool:
    """Allow strictly nested game folders under standard Program Files game-library subtrees."""
    prefix = pf_root_norm + os.sep
    if not cand_norm.startswith(prefix):
        return False
    rel_parts = [p for p in cand_norm[len(prefix) :].split(os.sep) if p]
    return any(
        len(rel_parts) > len(lib) and tuple(rel_parts[: len(lib)]) == lib
        for lib in _ALLOWED_PF_GAME_LIBRARY_SUBPATHS
    )


def _get_exact_blocked_roots() -> list[pathlib.Path]:
    """Return user root directories blocked as exact targets without blocking %TEMP%."""
    roots: list[pathlib.Path] = []
    for env_key in ("USERPROFILE", "LOCALAPPDATA"):
        val = os.environ.get(env_key, "").strip()
        if val:
            roots.append(pathlib.Path(val))
    return roots


def _get_protected_roots(extra_blocked_roots: Sequence[pathlib.Path] = ()) -> list[pathlib.Path]:
    roots: list[pathlib.Path] = [
        pathlib.Path("C:\\Windows"),
        pathlib.Path("C:\\ProgramData"),
        pathlib.Path("C:\\Program Files\\RuDesktop"),
        pathlib.Path("C:\\Program Files (x86)\\RuDesktop"),
        pathlib.Path("C:\\ProgramData\\Microsoft"),
        pathlib.Path(__file__).resolve().parents[2],
        pathlib.Path.cwd().resolve(),
    ]
    if is_frozen():
        roots.append(pathlib.Path(sys.executable).resolve().parent)
    for env_key in ("SystemRoot", "WINDIR", "ProgramData", "APPDATA"):
        val = os.environ.get(env_key, "").strip()
        if val:
            roots.append(pathlib.Path(val))
    for pf_root in _get_program_files_roots():
        roots.append(pf_root / "RuDesktop")
    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        la_path = pathlib.Path(local_appdata)
        for sub in ("Programs", "Microsoft", "Packages"):
            roots.append(la_path / sub)
    userprofile = os.environ.get("USERPROFILE", "").strip()
    if userprofile:
        up_path = pathlib.Path(userprofile)
        for sub in (".ssh", "Desktop", "Documents", "Downloads"):
            roots.append(up_path / sub)
    roots.extend(extra_blocked_roots)
    return roots


def _validate_zip_member_relpath(raw_name: str, target_root: pathlib.Path) -> pathlib.Path:
    if "\x00" in raw_name or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_name):
        raise ValueError(f"Control character blocked in ZIP member path: {raw_name!r}")
    if any(ch in _WIN_ILLEGAL_ZIP_CHARS for ch in raw_name):
        raise ValueError(f"Illegal Windows filename character blocked in ZIP: {raw_name!r}")
    normalized = raw_name.replace("\\", "/")
    if not normalized or normalized.startswith("/") or ":" in normalized:
        raise ValueError(f"Unsafe ZIP member path blocked: {raw_name!r}")
    parts = [p for p in normalized.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Zip-Slip traversal blocked: {raw_name!r}")
    for part in parts:
        if part.endswith((".", " ")) or is_windows_reserved_name(part):
            raise ValueError(f"Unsafe Windows filename component blocked in ZIP: {raw_name!r}")
    rel = pathlib.Path(*parts)
    resolved = (target_root / rel).resolve()
    if not resolved.is_relative_to(target_root):
        raise ValueError(f"Zip-Slip canonicalization escape blocked: {raw_name!r}")
    return rel


_RMTREE_ERR_ARG = "onexc" if sys.version_info >= (3, 12) else "onerror"


def _make_writable(path: pathlib.Path) -> None:
    if path.exists():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)


def _handle_rmtree_readonly(func: Callable[..., Any], path: str, _exc_info: object) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)


def _safe_rmtree(path: pathlib.Path) -> None:
    if not path.exists():
        return
    kwargs: dict[str, Any] = {_RMTREE_ERR_ARG: _handle_rmtree_readonly}
    shutil.rmtree(path, **kwargs)


def _has_blocked_zip_extension(rel: pathlib.Path) -> bool:
    candidates = {rel.name.lower(), rel.suffix.lower(), *(s.lower() for s in rel.suffixes)}
    return not candidates.isdisjoint(_BLOCKED_ZIP_EXTENSIONS)


def _ensure_parent_dirs(
    directory: pathlib.Path,
    stop_root: pathlib.Path,
    created_dirs: list[pathlib.Path],
) -> None:
    missing: list[pathlib.Path] = []
    cur = directory
    while cur != stop_root and cur.is_relative_to(stop_root) and not cur.exists():
        missing.append(cur)
        cur = cur.parent
    if not missing:
        directory.mkdir(parents=True, exist_ok=True)
        return
    for new_dir in reversed(missing):
        new_dir.mkdir()
        created_dirs.append(new_dir)


def _assert_no_symlink_target(target_root: pathlib.Path, rel: pathlib.Path) -> None:
    cursor = target_root
    for part in rel.parts:
        cursor = cursor / part
        if cursor.is_symlink() or _is_junction_path(cursor):
            raise ValueError(
                f"Refusing to traverse or overwrite symlink/junction inside target: {cursor}"
            )


def _resolve_within_root(root: pathlib.Path, rel: pathlib.Path, label: str) -> pathlib.Path:
    resolved = (root / rel).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"{label} target escaped root directory: {rel.as_posix()!r}")
    return resolved


def _write_member_bounded(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, dest: pathlib.Path, remaining_bytes: int
) -> int:
    written = 0
    _make_writable(dest)
    with zf.open(info, "r") as src_stream, dest.open("wb") as out_stream:
        while True:
            chunk = src_stream.read(65_536)
            if not chunk:
                break
            written += len(chunk)
            if written > remaining_bytes:
                raise ValueError("ZIP archive exceeded actual decompressed size cap (zip-bomb)")
            out_stream.write(chunk)
    return written


def _prune_empty_parents(path: pathlib.Path, stop_root: pathlib.Path) -> None:
    parent = path.parent
    while parent != stop_root and parent.is_relative_to(stop_root):
        try:
            parent.rmdir()
        except OSError:
            break
        parent = parent.parent


def _rollback_changes(
    target_root: pathlib.Path,
    backup_files_dir: pathlib.Path,
    created: list[str],
    backed_up: list[str],
    created_dirs: Sequence[pathlib.Path] = (),
) -> tuple[int, int]:
    removed_count = 0
    restored_count = 0
    backup_root = backup_files_dir.resolve()
    for rel_str in reversed(created):
        rel = _validate_zip_member_relpath(str(rel_str), target_root)
        _assert_no_symlink_target(target_root, rel)
        target = _resolve_within_root(target_root, rel, "Rollback remove")
        if target.is_file():
            _make_writable(target)
            target.unlink()
            _prune_empty_parents(target, target_root)
            removed_count += 1
    for rel_str in reversed(backed_up):
        rel = _validate_zip_member_relpath(str(rel_str), target_root)
        _assert_no_symlink_target(target_root, rel)
        bkp = _resolve_within_root(backup_root, rel, "Rollback backup")
        target = _resolve_within_root(target_root, rel, "Rollback restore")
        if bkp.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            _assert_no_symlink_target(target_root, rel)
            target = _resolve_within_root(target_root, rel, "Rollback restore")
            _make_writable(target)
            shutil.copy2(bkp, target)
            restored_count += 1
    for created_dir in reversed(created_dirs):
        with contextlib.suppress(OSError):
            created_dir.rmdir()
    return removed_count, restored_count


def validate_safe_game_dir(
    target_dir: pathlib.Path,
    *,
    extra_blocked_roots: Sequence[pathlib.Path] = (),
) -> pathlib.Path:
    """Verify target game directory exists and is not a protected OS, Bridge, or RuDesktop path."""
    raw = str(target_dir)
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid target game directory: {raw!r}")
    stripped, had_prefix, is_unc_or_device = _strip_device_prefix(raw)
    if had_prefix or is_unc_or_device:
        raise ValueError(f"Refusing to install mod into UNC or Windows device path: {raw!r}")
    resolved = pathlib.Path(stripped).resolve()
    res_stripped, _, is_res_unc_or_device = _strip_device_prefix(str(resolved))
    if is_res_unc_or_device:
        raise ValueError(f"Refusing to install mod into UNC or Windows device path: {resolved}")
    resolved = pathlib.Path(res_stripped)
    if resolved == resolved.parent:
        raise ValueError(f"Refusing to install mod into filesystem root: {resolved}")
    cand_norm = os.path.normcase(os.path.normpath(str(resolved))).rstrip("\\/")
    for exact_blocked in _get_exact_blocked_roots():
        if cand_norm == _normalize_for_compare(exact_blocked):
            raise ValueError(f"Refusing to modify protected user root directory: {resolved}")
    for blocked in _get_protected_roots(extra_blocked_roots):
        blocked_norm = _normalize_for_compare(blocked)
        if blocked_norm and (
            cand_norm == blocked_norm or cand_norm.startswith(blocked_norm + os.sep)
        ):
            raise ValueError(f"Refusing to modify protected system directory: {resolved}")
    for pf_root in _get_program_files_roots():
        pf_norm = _normalize_for_compare(pf_root)
        if (
            pf_norm
            and (cand_norm == pf_norm or cand_norm.startswith(pf_norm + os.sep))
            and not _is_allowed_pf_game_subdir(cand_norm, pf_norm)
        ):
            raise ValueError(f"Refusing to modify protected Program Files directory: {resolved}")
    if not resolved.is_dir():
        raise ValueError(f"Target game directory does not exist: {resolved}")
    return resolved


def _register_zip_path(
    rel: pathlib.Path,
    seen_files: set[str],
    seen_dirs: set[str],
    raw_name: str,
) -> None:
    key = rel.as_posix().lower()
    if key in seen_files:
        raise ValueError(f"Duplicate or case-colliding ZIP member blocked: {raw_name!r}")
    if key in seen_dirs:
        raise ValueError(f"File/directory path collision blocked in ZIP: {raw_name!r}")
    ancestors: list[str] = []
    prefix = ""
    for part in rel.parts[:-1]:
        prefix = f"{prefix}/{part.lower()}" if prefix else part.lower()
        if prefix in seen_files:
            raise ValueError(f"File/directory path collision blocked in ZIP: {raw_name!r}")
        ancestors.append(prefix)
    seen_files.add(key)
    seen_dirs.update(ancestors)


def inspect_zip_members(
    zf: zipfile.ZipFile,
    target_root: pathlib.Path,
    *,
    max_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
) -> list[tuple[zipfile.ZipInfo, pathlib.Path]]:
    """Validate ZIP entries against Zip-Slip, symlinks, executables, collisions & zip-bomb caps."""
    all_infos = zf.infolist()
    if len(all_infos) > MAX_ZIP_FILES:
        raise ValueError(f"ZIP archive exceeds max file count ({MAX_ZIP_FILES})")
    entries: list[tuple[zipfile.ZipInfo, pathlib.Path]] = []
    seen_casefold: set[str] = set()
    seen_dirs: set[str] = set()
    total_size = 0
    for info in all_infos:
        if _is_zip_symlink(info):
            raise ValueError(f"Symlink entry blocked in ZIP archive: {info.filename!r}")
        if info.flag_bits & 0x1:
            raise ValueError(f"Encrypted ZIP entry blocked: {info.filename!r}")
        if info.is_dir():
            continue
        total_size += max(0, info.file_size)
        if total_size > max_uncompressed_bytes:
            raise ValueError("ZIP archive exceeds decompressed size cap (zip-bomb guard)")
        rel = _validate_zip_member_relpath(info.filename, target_root)
        if _has_blocked_zip_extension(rel):
            raise ValueError(
                f"Dangerous executable or script file blocked in game mod ZIP: {info.filename!r}"
            )
        _register_zip_path(rel, seen_casefold, seen_dirs, info.filename)
        entries.append((info, rel))
    if not entries:
        raise ValueError("ZIP archive contains no extractable files")
    return entries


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
        self._max_uncompressed_bytes = max_uncompressed_bytes
        self._lock = threading.Lock()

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
            inspect_zip_members(
                zf,
                self._staging_root,
                max_uncompressed_bytes=self._max_uncompressed_bytes,
            )

        with self._lock, get_mod_stage_lock(safe_id):
            mod_dir = (self._staging_root / safe_id).resolve()
            mod_dir.mkdir(parents=True, exist_ok=True)
            dest = (mod_dir / safe_name).resolve()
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
            atomic_write_json(mod_dir / "stage_manifest.json", record.to_dict())
            return record

    def _find_staged_zip(self, safe_id: str) -> pathlib.Path:
        mod_dir = (self._staging_root / safe_id).resolve()
        manifest_file = mod_dir / "stage_manifest.json"
        if manifest_file.is_file():
            try:
                meta = json.loads(manifest_file.read_text(encoding="utf-8"))
            except RecursionError as exc:
                raise ValueError(f"Corrupt stage manifest for mod {safe_id!r}") from exc
            if not isinstance(meta, dict):
                raise ValueError(f"Corrupt stage manifest for mod {safe_id!r}")
            staged_path = pathlib.Path(str(meta.get("staged_path", ""))).resolve()
            if staged_path.is_file() and staged_path.parent == mod_dir:
                if staged_path.suffix.lower() != ".zip":
                    raise ValueError(
                        f"Staged artifact {staged_path.name} is not a .zip archive; "
                        "install or flash manually after verifying SHA-256."
                    )
                return staged_path
        zips = sorted(mod_dir.glob("*.zip"))
        if not zips:
            raise FileNotFoundError(f"No staged .zip found for mod {safe_id!r}")
        return zips[-1]

    def _extract_members_atomic(
        self,
        zf: zipfile.ZipFile,
        members: list[tuple[zipfile.ZipInfo, pathlib.Path]],
        target_root: pathlib.Path,
        backup_files_dir: pathlib.Path,
    ) -> tuple[list[str], list[str]]:
        created: list[str] = []
        backed_up: list[str] = []
        created_dirs: list[pathlib.Path] = []
        remaining = self._max_uncompressed_bytes
        backup_root = backup_files_dir.resolve()
        try:
            for info, rel in members:
                _assert_no_symlink_target(target_root, rel)
                dest = _resolve_within_root(target_root, rel, "Extraction")
                _ensure_parent_dirs(dest.parent, target_root, created_dirs)
                _assert_no_symlink_target(target_root, rel)
                dest = _resolve_within_root(target_root, rel, "Extraction")
                if dest.exists():
                    bkp = _resolve_within_root(backup_root, rel, "Backup")
                    bkp.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dest, bkp)
                    backed_up.append(rel.as_posix())
                else:
                    created.append(rel.as_posix())
                written = _write_member_bounded(zf, info, dest, remaining)
                remaining -= written
        except Exception:
            try:
                _rollback_changes(target_root, backup_files_dir, created, backed_up, created_dirs)
            except (OSError, ValueError):
                _LOGGER.exception("Rollback failed for %s", target_root)
            raise
        return created, backed_up

    def install_staged_zip(self, mod_id: str, target_game_dir: pathlib.Path) -> InstalledModRecord:
        """Extract a staged .zip into target_game_dir with full backup & atomic rollback."""
        safe_id = sanitize_mod_id(mod_id)
        with self._lock, get_mod_stage_lock(safe_id):
            target_root = validate_safe_game_dir(
                target_game_dir, extra_blocked_roots=(self._staging_root, self._backup_root)
            )
            zip_path = self._find_staged_zip(safe_id)
            zip_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            backup_dir = (self._backup_root / safe_id).resolve()
            backup_files_dir = backup_dir / "files"
            manifest_path = backup_dir / "install_manifest.json"
            if manifest_path.is_file():
                raise ValueError(
                    f"Mod {safe_id!r} is already installed; uninstall first to reinstall."
                )
            try:
                with zipfile.ZipFile(zip_path, "r") as zf:
                    members = inspect_zip_members(
                        zf,
                        target_root,
                        max_uncompressed_bytes=self._max_uncompressed_bytes,
                    )
                    created, backed_up = self._extract_members_atomic(
                        zf, members, target_root, backup_files_dir
                    )
            except Exception:
                _safe_rmtree(backup_dir)
                raise

            backup_dir.mkdir(parents=True, exist_ok=True)
            record = InstalledModRecord(
                mod_id=safe_id,
                target_dir=str(target_root),
                zip_sha256=zip_sha,
                created_files=tuple(created),
                backed_up_files=tuple(backed_up),
                installed_at=round(time.time(), 3),
            )
            atomic_write_json(manifest_path, record.to_dict())
            return record

    def uninstall_mod(self, mod_id: str) -> dict[str, object]:
        """1-click rollback: remove created files and restore backed-up originals."""
        safe_id = sanitize_mod_id(mod_id)
        with self._lock:
            backup_dir = (self._backup_root / safe_id).resolve()
            manifest_path = backup_dir / "install_manifest.json"
            if not manifest_path.is_file():
                raise FileNotFoundError(f"No install manifest found for mod {safe_id!r}")
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
            except RecursionError as exc:
                raise ValueError(f"Corrupt install manifest for mod {safe_id!r}") from exc
            if not isinstance(data, dict) or not isinstance(data.get("target_dir"), str):
                raise ValueError(f"Corrupt install manifest for mod {safe_id!r}")
            created_raw = data.get("created_files", [])
            backed_up_raw = data.get("backed_up_files", [])
            if not isinstance(created_raw, list) or not isinstance(backed_up_raw, list):
                raise ValueError(f"Corrupt install manifest file lists for mod {safe_id!r}")
            target_root = validate_safe_game_dir(
                pathlib.Path(data["target_dir"]),
                extra_blocked_roots=(self._staging_root, self._backup_root),
            )
            removed_count, restored_count = _rollback_changes(
                target_root,
                backup_dir / "files",
                [str(x) for x in created_raw],
                [str(x) for x in backed_up_raw],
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
                data = json.loads(mf.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    items.append(data)
            except (OSError, ValueError, RecursionError) as exc:
                _LOGGER.warning("Skipping unreadable install manifest %s: %s", mf, exc)
                continue
        return items
