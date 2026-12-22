"""Internal path, ZIP validation & filesystem-containment guards for ModInstaller (Layer 3)."""

from __future__ import annotations

import contextlib
import os
import pathlib
import shutil
import stat
import sys
import unicodedata
import zipfile
from collections.abc import Callable, Sequence
from typing import Any

from dualsense_bridge.mods._fs_safe import (
    _has_symlink_or_junction_ancestor,
    _is_symlink_or_junction,
    scrub_windows_paths,
)
from dualsense_bridge.mods.catalog import is_windows_reserved_name
from dualsense_bridge.paths import (
    ALLOWED_PF_GAME_LIBRARY_SUBPATHS,
    APP_DATA_DIR_NAME,
    user_data_dir,
)

_WIN_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400
_MAX_ZIP_PATH_DEPTH: int = 32
_MAX_ZIP_COMPONENT_LEN: int = 128
_MAX_ZIP_RELPATH_LEN: int = 200

_ALLOWED_PF_GAME_LIBRARY_SUBPATHS: tuple[tuple[str, ...], ...] = ALLOWED_PF_GAME_LIBRARY_SUBPATHS
_WIN_ILLEGAL_ZIP_CHARS: frozenset[str] = frozenset('<>|?*"')
_BLOCKED_ZIP_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".bat",
        ".cmd",
        ".ps1",
        ".ps1xml",
        ".ps2",
        ".ps2xml",
        ".psc1",
        ".psc2",
        ".psm1",
        ".psd1",
        ".cdxml",
        ".msh",
        ".msh1",
        ".msh2",
        ".mshxml",
        ".msh1xml",
        ".msh2xml",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".wsc",
        ".ws",
        ".lnk",
        ".scr",
        ".com",
        ".msi",
        ".msp",
        ".mst",
        ".msix",
        ".msixbundle",
        ".appx",
        ".appxbundle",
        ".appinstaller",
        ".hta",
        ".pif",
        ".pth",
        ".py",
        ".pyw",
        ".pyc",
        ".pyo",
        ".pyd",
        ".reg",
        ".msc",
        ".cpl",
        ".sct",
        ".url",
        ".scf",
        ".chm",
        ".jar",
        ".jnlp",
        ".library-ms",
        ".appref-ms",
        ".settingcontent-ms",
        ".searchconnector-ms",
        ".search-ms",
        ".website",
        ".diagcab",
        ".inf",
        ".ins",
        ".isp",
        ".ocx",
        ".sys",
        ".drv",
        ".shb",
        ".shs",
        ".vhd",
        ".vhdx",
        ".iso",
        ".img",
        ".xbap",
        ".pyz",
        ".pyzw",
        ".pssc",
        ".application",
        ".msu",
        ".gadget",
        ".xll",
        ".theme",
        ".themepack",
        ".deskthemepack",
    }
)
_BLOCKED_ZIP_FILENAMES: frozenset[str] = frozenset({"desktop.ini"})
_BLOCKED_ANTICHEAT_DIR_SEGMENTS: frozenset[str] = frozenset({
    "easyanticheat", "easyanticheat_eos", "battleye", "eaanticheat", "nprotect",
    "gameguard", "vanguard", "ricochet", "xigncode", "xigncode3", "wellbia",
    "equ8", "hyperion", "punkbuster", "anticheatexpert",
})
_BLOCKED_ANTICHEAT_FILE_PREFIXES: tuple[str, ...] = (
    "easyanticheat", "eaanticheat", "beclient", "beservice",
)
_BENIGN_DOC_CONFIG_EXTENSIONS: frozenset[str] = frozenset(
    {".txt", ".md", ".json", ".ini", ".cfg", ".toml", ".yaml", ".yml", ".log", ".rst"}
)
_RMTREE_ERR_ARG = "onexc" if sys.version_info >= (3, 12) else "onerror"


def _validate_max_uncompressed_bytes(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"max_uncompressed_bytes must be a positive integer, got {value!r}")
    return value


def _strip_device_prefix(raw: str) -> tuple[str, bool, bool]:
    """Strip Windows extended/device prefixes; return (cleaned, had_prefix, is_unc_or_device)."""
    norm = raw.replace("/", "\\")
    upper = norm.upper()
    if upper.startswith("\\??\\"):
        return raw, True, True
    if upper.startswith("\\\\?\\UNC\\"):
        return "\\\\" + norm[8:], True, True
    if upper.startswith(("\\\\?\\", "\\\\.\\")):
        stripped = norm[4:]
        is_drive = len(stripped) >= 2 and stripped[0].isalpha() and stripped[1] == ":"
        return stripped, True, not is_drive
    return raw, norm.startswith("\\\\"), norm.startswith("\\\\")


def _is_windows_drive_relative(raw: str) -> bool:
    return (
        len(raw) >= 2
        and raw[0].isalpha()
        and raw[1] == ":"
        and (len(raw) == 2 or raw[2] not in ("\\", "/"))
    )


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
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        val = os.environ.get(env_key, "").strip()
        if val:
            roots.append(pathlib.Path(val))
    return roots


def _is_allowed_pf_game_subdir(cand_norm: str, pf_root_norm: str) -> bool:
    """Allow strictly nested game folders under standard Program Files game-library subtrees."""
    prefix = pf_root_norm + os.sep
    if not cand_norm.startswith(prefix):
        return False
    rel_parts = [p.lower() for p in cand_norm[len(prefix) :].split(os.sep) if p]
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
        pathlib.Path(sys.prefix).resolve(),
        pathlib.Path(sys.base_prefix).resolve(),
        pathlib.Path(sys.executable).resolve().parent,
    ]
    for env_key in ("SystemRoot", "WINDIR", "ProgramData", "APPDATA"):
        val = os.environ.get(env_key, "").strip()
        if val:
            roots.append(pathlib.Path(val))
    for pf_root in _get_program_files_roots():
        roots.append(pf_root / "RuDesktop")
    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        la_path = pathlib.Path(local_appdata)
        for sub in ("Programs", "Microsoft", "Packages", APP_DATA_DIR_NAME):
            roots.append(la_path / sub)
    userprofile = os.environ.get("USERPROFILE", "").strip()
    if userprofile:
        up_path = pathlib.Path(userprofile)
        for sub in (".ssh", "Desktop", "Documents", "Downloads"):
            roots.append(up_path / sub)
        roots.append(up_path / "AppData" / "LocalLow")
    with contextlib.suppress(ValueError, OSError):
        roots.append(user_data_dir(create=False))
    roots.extend(extra_blocked_roots)
    return roots


def _is_userprofile_dot_dir(cand_norm: str) -> bool:
    """Return True iff cand_norm targets a top-level dot-directory directly under %USERPROFILE%."""
    userprofile = os.environ.get("USERPROFILE", "").strip()
    if not userprofile or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in userprofile
    ):
        return False
    try:
        up_norm = _normalize_for_compare(pathlib.Path(userprofile))
    except OSError:
        return False
    if not up_norm:
        return False
    prefix = up_norm + os.sep
    if not cand_norm.startswith(prefix):
        return False
    top_seg = cand_norm[len(prefix) :].split(os.sep, 1)[0]
    return bool(top_seg) and top_seg.startswith(".")


def _check_protected_targets(
    resolved: pathlib.Path, extra_blocked_roots: Sequence[pathlib.Path]
) -> None:
    cand_norm = os.path.normcase(os.path.normpath(str(resolved))).rstrip("\\/")
    scrubbed_target = scrub_windows_paths(str(resolved))
    if _is_userprofile_dot_dir(cand_norm):
        raise ValueError(
            f"Refusing to modify protected user dot-directory: {scrubbed_target}"
        )
    for exact_blocked in _get_exact_blocked_roots():
        exact_norm = _normalize_for_compare(exact_blocked)
        if exact_norm and (
            cand_norm == exact_norm or exact_norm.startswith(cand_norm + os.sep)
        ):
            raise ValueError(
                f"Refusing to modify protected user root directory: {scrubbed_target}"
            )
    for blocked in _get_protected_roots(extra_blocked_roots):
        blocked_norm = _normalize_for_compare(blocked)
        if blocked_norm and (
            cand_norm == blocked_norm
            or cand_norm.startswith(blocked_norm + os.sep)
            or blocked_norm.startswith(cand_norm + os.sep)
        ):
            raise ValueError(
                f"Refusing to modify protected system directory: {scrubbed_target}"
            )
    for pf_root in _get_program_files_roots():
        pf_norm = _normalize_for_compare(pf_root)
        if (
            pf_norm
            and (cand_norm == pf_norm or cand_norm.startswith(pf_norm + os.sep))
            and not _is_allowed_pf_game_subdir(cand_norm, pf_norm)
        ):
            raise ValueError(
                f"Refusing to modify protected Program Files directory: {scrubbed_target}"
            )


def validate_safe_game_dir(
    target_dir: pathlib.Path,
    *,
    extra_blocked_roots: Sequence[pathlib.Path] = (),
) -> pathlib.Path:
    """Verify target game directory exists and is not a protected OS, Bridge, or RuDesktop path.

    Policy: top-level Steam-library junctions to benign non-protected drives are intentionally
    canonicalized here; nested junctions inside target_root are strictly fail-closed.
    """
    raw = str(target_dir)
    scrubbed_raw = scrub_windows_paths(raw)
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in raw):
        raise ValueError(f"Invalid target game directory: {scrubbed_raw!r}")
    stripped, had_prefix, is_unc_or_device = _strip_device_prefix(raw)
    if had_prefix or is_unc_or_device:
        raise ValueError(
            f"Refusing to install mod into UNC or Windows device path: {scrubbed_raw!r}"
        )
    if _is_windows_drive_relative(stripped):
        raise ValueError(f"Refusing drive-relative target game directory: {scrubbed_raw!r}")
    has_drive = len(stripped) >= 2 and stripped[0].isalpha() and stripped[1] == ":"
    after_drive = stripped[2:] if has_drive else stripped
    if ":" in after_drive:
        raise ValueError(
            f"Refusing NTFS stream or colon path in target game directory: {scrubbed_raw!r}"
        )
    raw_path = pathlib.Path(stripped)
    if not raw_path.is_absolute():
        raise ValueError(f"Target game directory must be an absolute path: {scrubbed_raw!r}")
    resolved = raw_path.resolve()
    res_stripped, _, is_res_unc_or_device = _strip_device_prefix(str(resolved))
    if is_res_unc_or_device:
        raise ValueError(
            f"Refusing to install mod into UNC or Windows device path: "
            f"{scrub_windows_paths(str(resolved))}"
        )
    resolved = pathlib.Path(res_stripped)
    scrubbed_resolved = scrub_windows_paths(str(resolved))
    if not resolved.is_absolute() or (os.name == "nt" and not (resolved.drive and resolved.root)):
        raise ValueError(
            f"Target game directory must resolve to an absolute path: {scrubbed_raw!r}"
        )
    if resolved == resolved.parent:
        raise ValueError(f"Refusing to install mod into filesystem root: {scrubbed_resolved}")
    _check_protected_targets(resolved, extra_blocked_roots)
    if not resolved.is_dir():
        raise ValueError(f"Target game directory does not exist: {scrubbed_resolved}")
    return resolved


def _validate_zip_info_entry(info: zipfile.ZipInfo) -> None:
    if info.external_attr & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"Windows reparse-point entry blocked in ZIP archive: {info.filename!r}")
    posix_type = stat.S_IFMT(info.external_attr >> 16)
    if posix_type == stat.S_IFLNK:
        raise ValueError(f"Symlink entry blocked in ZIP archive: {info.filename!r}")
    if posix_type not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise ValueError(
            f"Unsupported special POSIX file mode blocked in ZIP archive: {info.filename!r}"
        )
    if posix_type == stat.S_IFDIR and not info.is_dir():
        raise ValueError(
            f"Directory-mode non-directory entry blocked in ZIP archive: {info.filename!r}"
        )
    if info.flag_bits & 0x1:
        raise ValueError(f"Encrypted ZIP entry blocked: {info.filename!r}")


def _has_unsafe_zip_chars(raw_name: str) -> bool:
    for ch in raw_name:
        code = ord(ch)
        if (
            code < 0x20
            or code == 0x7F
            or 0x80 <= code <= 0x9F
            or 0xD800 <= code <= 0xDFFF
            or ch in ("\u2028", "\u2029", "\u200e", "\u200f", "\u061c")
            or 0x202A <= code <= 0x202E
            or 0x2066 <= code <= 0x2069
        ):
            return True
    return False


def _validate_zip_member_relpath(raw_name: str, target_root: pathlib.Path) -> pathlib.Path:
    if _has_unsafe_zip_chars(raw_name):
        raise ValueError(
            f"Control character or BiDi/surrogate blocked in ZIP member path: {raw_name!r}"
        )
    if any(ch in _WIN_ILLEGAL_ZIP_CHARS for ch in raw_name):
        raise ValueError(f"Illegal Windows filename character blocked in ZIP: {raw_name!r}")
    normalized = raw_name.replace("\\", "/")
    if not normalized or normalized.startswith("/") or ":" in normalized:
        raise ValueError(f"Unsafe ZIP member path blocked: {raw_name!r}")
    parts = [p for p in normalized.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Zip-Slip traversal blocked: {raw_name!r}")
    if len(parts) > _MAX_ZIP_PATH_DEPTH:
        raise ValueError(f"ZIP member path exceeds max depth ({_MAX_ZIP_PATH_DEPTH}): {raw_name!r}")
    for part in parts:
        if len(part) > _MAX_ZIP_COMPONENT_LEN:
            raise ValueError(f"ZIP member component exceeds max length: {raw_name!r}")
        if part.endswith((".", " ")) or is_windows_reserved_name(part):
            raise ValueError(f"Unsafe Windows filename component blocked in ZIP: {raw_name!r}")
    if any(p.casefold() in _BLOCKED_ANTICHEAT_DIR_SEGMENTS for p in parts[:-1]) or (
        parts[-1].casefold() in _BLOCKED_ANTICHEAT_DIR_SEGMENTS
        or parts[-1].casefold().startswith(_BLOCKED_ANTICHEAT_FILE_PREFIXES)
    ):
        raise ValueError(f"Protected anti-cheat directory or file blocked in ZIP: {raw_name!r}")
    if len("/".join(parts)) > _MAX_ZIP_RELPATH_LEN:
        raise ValueError(f"ZIP member path exceeds max length ({_MAX_ZIP_RELPATH_LEN})")
    rel = pathlib.Path(*parts)
    resolved = (target_root / rel).resolve()
    if not resolved.is_relative_to(target_root):
        raise ValueError(f"Zip-Slip canonicalization escape blocked: {raw_name!r}")
    return rel


def _has_blocked_zip_extension(rel: pathlib.Path) -> bool:
    name_lower = rel.name.lower()
    if name_lower in _BLOCKED_ZIP_FILENAMES or name_lower in _BLOCKED_ZIP_EXTENSIONS:
        return True
    if "." not in name_lower:
        return False
    had_leading_dot = name_lower.startswith(".")
    stripped = name_lower.lstrip(".")
    if not stripped:
        return False
    raw_tokens = [tok for tok in stripped.split(".") if tok]
    if not raw_tokens:
        return False
    ext_tokens = (
        [f".{tok}" for tok in raw_tokens]
        if had_leading_dot
        else [f".{tok}" for tok in raw_tokens[1:]]
    )
    if not ext_tokens:
        return False
    final_ext = ext_tokens[-1]
    if final_ext in _BLOCKED_ZIP_EXTENSIONS:
        return True
    inner_exts = set(ext_tokens[:-1])
    if final_ext in _BENIGN_DOC_CONFIG_EXTENSIONS and not had_leading_dot:
        inner_exts.discard(".com")
    return not inner_exts.isdisjoint(_BLOCKED_ZIP_EXTENSIONS)


def _register_zip_path(
    rel: pathlib.Path,
    seen_files: set[str],
    seen_dirs: set[str],
    raw_name: str,
) -> None:
    norm_parts = [unicodedata.normalize("NFC", part).casefold() for part in rel.parts]
    key = "/".join(norm_parts)
    if key in seen_files:
        raise ValueError(f"Duplicate or case-colliding ZIP member blocked: {raw_name!r}")
    if key in seen_dirs:
        raise ValueError(f"File/directory path collision blocked in ZIP: {raw_name!r}")
    ancestors: list[str] = []
    prefix = ""
    for part in norm_parts[:-1]:
        prefix = f"{prefix}/{part}" if prefix else part
        if prefix in seen_files:
            raise ValueError(f"File/directory path collision blocked in ZIP: {raw_name!r}")
        ancestors.append(prefix)
    seen_files.add(key)
    seen_dirs.update(ancestors)


def _safe_child_dir(root: pathlib.Path, safe_id: str, label: str) -> pathlib.Path:
    raw_dir = root / safe_id
    if _is_symlink_or_junction(raw_dir):
        raise ValueError(f"Refusing symlink/junction in {label} directory: {safe_id!r}")
    resolved = raw_dir.resolve()
    if resolved.parent != root:
        raise ValueError(f"Path traversal detected in {label} directory: {safe_id!r}")
    return resolved


def _assert_no_symlink_target(target_root: pathlib.Path, rel: pathlib.Path) -> None:
    cursor = target_root
    for part in rel.parts:
        cursor = cursor / part
        if _is_symlink_or_junction(cursor):
            raise ValueError(
                "Refusing to traverse or overwrite symlink/junction inside target: "
                f"{scrub_windows_paths(str(cursor))}"
            )


def _resolve_within_root(root: pathlib.Path, rel: pathlib.Path, label: str) -> pathlib.Path:
    resolved = (root / rel).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"{label} target escaped root directory: {rel.as_posix()!r}")
    return resolved


def _ensure_parent_dirs(
    directory: pathlib.Path,
    stop_root: pathlib.Path,
    created_dirs: list[pathlib.Path],
) -> None:
    if not directory.is_relative_to(stop_root):
        raise ValueError(
            "Refusing to create directory outside containment root: "
            f"{scrub_windows_paths(str(directory))}"
        )
    if _is_symlink_or_junction(stop_root):
        raise ValueError(
            "Refusing to traverse symlink/junction containment root: "
            f"{scrub_windows_paths(str(stop_root))}"
        )
    missing: list[pathlib.Path] = []
    found_existing = False
    cur = directory
    while cur != stop_root and cur.is_relative_to(stop_root):
        if _is_symlink_or_junction(cur):
            raise ValueError(
                "Refusing to traverse symlink/junction ancestor directory: "
                f"{scrub_windows_paths(str(cur))}"
            )
        if cur.exists():
            if not cur.is_dir():
                raise ValueError(
                    "File/directory collision: ancestor path is a file: "
                    f"{scrub_windows_paths(str(cur))}"
                )
            found_existing = True
        elif not found_existing:
            missing.append(cur)
        cur = cur.parent
    for new_dir in reversed(missing):
        new_dir.mkdir()
        created_dirs.append(new_dir)


def _prune_empty_parents(path: pathlib.Path, stop_root: pathlib.Path) -> None:
    parent = path.parent
    while parent != stop_root and parent.is_relative_to(stop_root):
        try:
            parent.rmdir()
        except OSError:
            break
        parent = parent.parent


def _handle_rmtree_readonly(func: Callable[..., Any], path: str, exc_info: object) -> None:
    if _is_symlink_or_junction(pathlib.Path(path)):
        msg = f"Refusing to modify or force-remove symlink/junction: {scrub_windows_paths(path)}"
        if isinstance(exc_info, BaseException):
            raise ValueError(msg) from exc_info
        raise ValueError(msg)
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


def _safe_rmtree(path: pathlib.Path) -> None:
    if _is_symlink_or_junction(path) or _has_symlink_or_junction_ancestor(path):
        raise ValueError(
            f"Refusing to remove symlink/junction directory: {scrub_windows_paths(str(path))}"
        )
    if not path.exists():
        return
    kwargs: dict[str, Any] = {_RMTREE_ERR_ARG: _handle_rmtree_readonly}
    shutil.rmtree(path, **kwargs)
