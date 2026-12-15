"""Frozen-aware runtime resource and writable user-data paths (Layer 0, pure stdlib)."""

from __future__ import annotations

import contextlib
import ctypes
import getpass
import hashlib
import os
import pathlib
import re
import stat
import sys
import tempfile
from typing import Any

APP_DATA_DIR_NAME: str = "DualSenseBridge"
ENV_DATA_DIR: str = "DUALSENSE_DATA_DIR"
ALLOWED_PF_GAME_LIBRARY_SUBPATHS: tuple[tuple[str, ...], ...] = (
    ("steam", "steamapps", "common"),
    ("epic games",),
    ("rockstar games",),
    ("gog galaxy", "games"),
    ("ubisoft", "ubisoft game launcher", "games"),
    ("ea games",),
    ("origin games",),
    ("battle.net",),
    ("call of duty",),
    ("modifiablewindowsapps",),
)

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_IO_REPARSE_TAG_NAME_SURROGATE = 0x20000000
_ILLEGAL_WIN_PATH_CHARS: frozenset[str] = frozenset('<>|?*"')
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]?$")
_WIN_DRIVE_RELATIVE_RE = re.compile(r"^[A-Za-z]:(?![\\/])")
_WIN_UNC_OR_DEVICE_NORMALIZED: tuple[str, ...] = ("//", "/??/")
_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
    | {f"COM{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
    | {f"LPT{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
)
_POSIX_PROTECTED_ROOTS: frozenset[str] = frozenset({"etc", "usr", "bin", "sbin", "system"})
_WIN_PROTECTED_ENV_VARS: tuple[str, ...] = (
    "SYSTEMROOT",
    "WINDIR",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PROGRAMDATA",
)


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller frozen executable."""
    return bool(getattr(sys, "frozen", False))


def _is_unc_or_device_prefix(text: str) -> bool:
    return text.replace("\\", "/").startswith(_WIN_UNC_OR_DEVICE_NORMALIZED)


def _meipass_path() -> pathlib.Path | None:
    meipass = getattr(sys, "_MEIPASS", None)
    if not is_frozen() or not isinstance(meipass, (str, os.PathLike)):
        return None
    raw = os.fspath(meipass)
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or _has_control_chars(raw) or _has_invalid_windows_path_syntax(cleaned):
        return None
    candidate = pathlib.Path(cleaned)
    if not candidate.is_absolute():
        return None
    try:
        return candidate.resolve()
    except OSError:
        return None


def bundle_root() -> pathlib.Path:
    """Return PyInstaller _MEIPASS extraction root when frozen, else the package root."""
    meipass = _meipass_path()
    if meipass is not None:
        return meipass
    return pathlib.Path(__file__).resolve().parent


def _package_resource_root() -> pathlib.Path:
    meipass = _meipass_path()
    if meipass is not None:
        return meipass / "dualsense_bridge"
    return pathlib.Path(__file__).resolve().parent


def static_dir() -> pathlib.Path:
    """Return directory containing Web UI static assets in both dev and frozen modes."""
    return _package_resource_root() / "web" / "static"


def _is_windows_reserved_filename(filename: str) -> bool:
    base = filename.split(":", 1)[0]
    stem = base.rstrip(" .").split(".", 1)[0].rstrip(" .").upper()
    return stem in _WINDOWS_RESERVED_NAMES


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def data_file(filename: str) -> pathlib.Path:
    """Resolve a bundled read-only data file inside dualsense_bridge/data."""
    if (
        not filename
        or filename != filename.strip()
        or _has_control_chars(filename)
        or any(ch in _ILLEGAL_WIN_PATH_CHARS for ch in filename)
        or "/" in filename
        or "\\" in filename
        or ":" in filename
        or filename in (".", "..")
        or filename.endswith((".", " "))
        or _is_windows_reserved_filename(filename)
    ):
        raise ValueError("Invalid bundled data filename")
    data_dir = (_package_resource_root() / "data").resolve()
    candidate = data_dir / filename
    if _is_symlink_or_reparse_point(candidate):
        raise ValueError("Invalid bundled data filename")
    resolved = candidate.resolve()
    if resolved.parent != data_dir:
        raise ValueError("Invalid bundled data filename")
    return resolved


def _env_data_dir() -> str:
    return os.environ.get(ENV_DATA_DIR, "").strip()


def _is_symlink_or_reparse_point(path: pathlib.Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if bool(isjunction(path)):
                return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if stat.S_ISLNK(int(getattr(st, "st_mode", 0) or 0)):
        return True
    reparse_tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    if reparse_tag != 0:
        return bool(reparse_tag & _IO_REPARSE_TAG_NAME_SURROGATE)
    attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _has_symlink_or_junction_component(path: pathlib.Path) -> bool:
    normalized = pathlib.Path(os.path.abspath(path))
    parts = normalized.parts
    if not parts:
        return False
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        if _is_symlink_or_reparse_point(cursor):
            return True
    return False


def _is_protected_system_dir(raw_text: str, target: pathlib.Path) -> bool:
    normalized_raw = raw_text.replace("\\", "/")
    if normalized_raw.startswith("/") and not normalized_raw.startswith("//"):
        posix_parts = [p for p in normalized_raw.split("/") if p and p != "."]
        if not posix_parts or posix_parts[0].lower() in _POSIX_PROTECTED_ROOTS:
            return True

    parts = target.parts
    if len(parts) >= 2 and _WIN_DRIVE_RE.match(parts[0]):
        top = parts[1].lower()
        if top in ("windows", "programdata") or top.startswith("program files"):
            return True
    elif len(parts) >= 2 and parts[0] == "/" and parts[1].lower() in _POSIX_PROTECTED_ROOTS:
        return True

    for var in _WIN_PROTECTED_ENV_VARS:
        env_val = os.environ.get(var, "").strip()
        if not env_val or _has_control_chars(env_val):
            continue
        try:
            protected = pathlib.Path(env_val).resolve()
        except OSError:
            continue
        if target == protected or target.is_relative_to(protected):
            return True
    return False


def _has_invalid_windows_path_syntax(raw_text: str) -> bool:
    if _has_control_chars(raw_text) or any(ch in _ILLEGAL_WIN_PATH_CHARS for ch in raw_text):
        return True
    stripped = raw_text.strip()
    if (
        _is_unc_or_device_prefix(raw_text)
        or _is_unc_or_device_prefix(stripped)
        or _WIN_DRIVE_RELATIVE_RE.match(raw_text)
        or _WIN_DRIVE_RELATIVE_RE.match(stripped)
    ):
        return True
    has_drive = (
        len(raw_text) >= 2
        and raw_text[0].isascii()
        and raw_text[0].isalpha()
        and raw_text[1] == ":"
    )
    colon_tail = raw_text[2:] if has_drive else raw_text
    if ":" in colon_tail:
        return True
    for seg in colon_tail.replace("\\", "/").split("/"):
        if not seg:
            continue
        if (
            seg == ".."
            or (seg != "." and seg.endswith((".", " ")))
            or _is_windows_reserved_filename(seg)
        ):
            return True
    return False


def _validate_user_data_target(raw_path: str | pathlib.Path) -> pathlib.Path:
    raw_text = str(raw_path)
    if not raw_text.strip() or _has_invalid_windows_path_syntax(raw_text):
        raise ValueError("User data directory path is empty or contains illegal path characters")
    try:
        expanded = pathlib.Path(raw_text).expanduser()
    except (RuntimeError, OSError) as exc:
        raise ValueError("Could not expand user data directory path") from exc
    if _has_invalid_windows_path_syntax(str(expanded)):
        raise ValueError("Expanded user data directory path contains illegal path characters")
    if _has_symlink_or_junction_component(expanded):
        raise ValueError("User data directory cannot be or traverse a symlink or junction")
    if expanded.exists() and not expanded.is_dir():
        raise ValueError("User data directory path points to an existing regular file")
    target = expanded.resolve()
    if target.exists() and not target.is_dir():
        raise ValueError("User data directory path points to an existing regular file")
    if target == target.parent:
        raise ValueError("User data directory cannot be a drive or filesystem root")
    if _is_protected_system_dir(raw_text, target):
        raise ValueError("Refusing to use a protected system directory as user data directory")
    return target


def _sid_ptr_to_str(adv: Any, k32: Any, sid_ptr: Any) -> str | None:
    str_ptr = ctypes.c_void_p()
    if not sid_ptr or not adv.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
        return None
    if not str_ptr.value:
        return None
    try:
        return ctypes.wstring_at(str_ptr.value)
    finally:
        k32.LocalFree(str_ptr)


def _bind_win32_sid_libs() -> tuple[Any, Any] | None:
    if sys.platform != "win32":
        return None
    windll: Any = getattr(ctypes, "WinDLL", None)
    if windll is None:
        return None
    from ctypes import wintypes

    k32 = windll("kernel32", use_last_error=True, winmode=0x00000800)
    adv = windll("advapi32", use_last_error=True, winmode=0x00000800)
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes, k32.CloseHandle.restype = [ctypes.c_void_p], wintypes.BOOL
    k32.LocalFree.argtypes, k32.LocalFree.restype = [ctypes.c_void_p], ctypes.c_void_p
    adv.OpenProcessToken.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)
    ]
    adv.OpenProcessToken.restype = wintypes.BOOL
    adv.GetTokenInformation.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    adv.GetTokenInformation.restype = wintypes.BOOL
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    adv.ConvertSidToStringSidW.restype = wintypes.BOOL
    adv.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    return k32, adv


def _token_sid_win32(info_class: int) -> str | None:
    try:
        libs = _bind_win32_sid_libs()
        if libs is None:
            return None
        k32, adv = libs
        from ctypes import wintypes

        tok = ctypes.c_void_p()
        if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
            return None
        try:
            needed = wintypes.DWORD(0)
            adv.GetTokenInformation(tok, info_class, None, 0, ctypes.byref(needed))
            if needed.value == 0 or needed.value > 65536:
                return None
            buf = ctypes.create_string_buffer(needed.value)
            if not adv.GetTokenInformation(
                tok, info_class, buf, needed.value, ctypes.byref(needed)
            ):
                return None
            return _sid_ptr_to_str(adv, k32, ctypes.c_void_p.from_buffer(buf).value)
        finally:
            k32.CloseHandle(tok)
    except (OSError, AttributeError, ctypes.ArgumentError, TypeError):
        return None


def _current_user_sid_win32() -> str | None:
    return _token_sid_win32(1)


def _current_token_owner_sid_win32() -> str | None:
    return _token_sid_win32(4)


def _current_user_identity_token() -> str:
    sid = _current_user_sid_win32()
    if sid:
        return sid
    if hasattr(os, "getuid"):
        return f"uid:{os.getuid()}"
    with contextlib.suppress(OSError, KeyError, ImportError):
        user = getpass.getuser().strip()
        if user:
            return f"{os.environ.get('USERDOMAIN', '').strip()}\\{user}".lower()
    return f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', 'user')}".lower()


def _frozen_temp_fallback_dir() -> pathlib.Path:
    digest = hashlib.sha256(_current_user_identity_token().encode("utf-8")).hexdigest()[:16]
    return pathlib.Path(tempfile.gettempdir()) / f"{APP_DATA_DIR_NAME}_{digest}"


def _verify_win32_dir_owner(
    target: pathlib.Path,
    sid: str,
    *,
    extra_allowed_sids: tuple[str, ...] = (),
) -> None:
    if sys.platform != "win32":
        return
    try:
        libs = _bind_win32_sid_libs()
        if libs is None:
            raise ValueError("Unable to load Win32 security APIs to verify temp directory owner")
        k32, adv = libs
        owner_sid, sd_ptr = ctypes.c_void_p(), ctypes.c_void_p()
        rc = adv.GetNamedSecurityInfoW(
            str(target), 1, 1, ctypes.byref(owner_sid), None, None, None, ctypes.byref(sd_ptr)
        )
        if rc != 0:
            raise ValueError(f"Unable to verify temp user data directory owner (Win32 error {rc})")
        try:
            owner = _sid_ptr_to_str(adv, k32, owner_sid.value) or ""
            if not owner:
                raise ValueError("Unable to resolve owner SID of temp user data directory")
            allowed = {s.upper() for s in (sid, *extra_allowed_sids) if s}
            if owner.upper() not in allowed:
                raise ValueError("Temp user data directory is not owned by current user")
        finally:
            if sd_ptr.value:
                k32.LocalFree(sd_ptr)
    except ValueError:
        raise
    except (OSError, AttributeError, ctypes.ArgumentError, TypeError) as exc:
        raise ValueError("Failed to verify temp user data directory owner") from exc


def _verify_or_secure_temp_dir(target: pathlib.Path, *, create: bool) -> None:
    if sys.platform != "win32":
        if create:
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
        elif not target.exists():
            return
        getuid = getattr(os, "getuid", None)
        if callable(getuid) and int(os.lstat(target).st_uid) != int(getuid()):
            raise ValueError("Temp user data directory is not owned by current user")
        if create:
            with contextlib.suppress(OSError):
                os.chmod(target, 0o700)
        return
    if create:
        target.mkdir(parents=True, exist_ok=True)
    elif not target.exists():
        return
    sid = _current_user_sid_win32()
    if not sid:
        raise ValueError("Unable to determine current Windows user SID for temp data directory")
    token_owner = _current_token_owner_sid_win32()
    extra = (token_owner,) if token_owner and token_owner.upper() != sid.upper() else ()
    _verify_win32_dir_owner(target, sid, extra_allowed_sids=extra)


def _frozen_data_dir_candidates() -> list[pathlib.Path]:
    candidates: list[pathlib.Path] = []
    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata and not _has_control_chars(local_appdata):
        candidates.append(pathlib.Path(local_appdata) / APP_DATA_DIR_NAME)
    with contextlib.suppress(RuntimeError, OSError):
        candidates.append(pathlib.Path.home() / ".dualsense_bridge")
    appdata = os.environ.get("APPDATA", "").strip()
    if appdata and not _has_control_chars(appdata):
        candidates.append(pathlib.Path(appdata) / APP_DATA_DIR_NAME)
    candidates.append(_frozen_temp_fallback_dir())
    return candidates


def _frozen_default_data_dir(*, create: bool = False) -> pathlib.Path:
    last_err: Exception | None = None
    candidates = _frozen_data_dir_candidates()
    temp_fallback = candidates[-1]
    for candidate in candidates:
        try:
            target = _validate_user_data_target(candidate)
            if candidate == temp_fallback:
                _verify_or_secure_temp_dir(target, create=create)
            elif create:
                target.mkdir(parents=True, exist_ok=True)
            return target
        except (ValueError, OSError) as exc:
            last_err = exc
    if isinstance(last_err, ValueError):
        raise last_err
    raise ValueError("No valid writable user data directory available") from last_err


def user_data_dir(*, create: bool = True) -> pathlib.Path:
    """Return writable per-user data root (%LOCALAPPDATA%\\DualSenseBridge when frozen)."""
    override = _env_data_dir()
    if override:
        target = _validate_user_data_target(override)
        if create:
            target.mkdir(parents=True, exist_ok=True)
        return target
    if is_frozen():
        return _frozen_default_data_dir(create=create)
    return pathlib.Path.cwd()


def default_profiles_dir() -> pathlib.Path:
    """Return default profiles dir (per-user data dir when frozen/overridden, relative in dev)."""
    if is_frozen() or _env_data_dir():
        return user_data_dir(create=False) / "profiles"
    return pathlib.Path("profiles")


def default_mods_staging_dir() -> pathlib.Path:
    """Return default Mod Hub staging dir (per-user data dir when frozen/overridden, else dev)."""
    if is_frozen() or _env_data_dir():
        return user_data_dir(create=False) / "downloads" / "mods"
    return pathlib.Path("downloads/mods")


def default_mods_backup_dir() -> pathlib.Path:
    """Return default Mod Hub backup dir (per-user data dir when frozen/overridden, else dev)."""
    if is_frozen() or _env_data_dir():
        return user_data_dir(create=False) / "downloads" / "backups"
    return pathlib.Path("downloads/backups")


def default_catalogs_dir() -> pathlib.Path:
    """Return writable dir for synced catalog overlays and user-added games/mods."""
    if is_frozen() or _env_data_dir():
        return user_data_dir(create=False) / "catalogs"
    return pathlib.Path("catalogs")


is_symlink_or_reparse_point = _is_symlink_or_reparse_point
is_windows_reserved_filename = _is_windows_reserved_filename

__all__ = [
    "ALLOWED_PF_GAME_LIBRARY_SUBPATHS",
    "APP_DATA_DIR_NAME",
    "ENV_DATA_DIR",
    "bundle_root",
    "data_file",
    "default_catalogs_dir",
    "default_mods_backup_dir",
    "default_mods_staging_dir",
    "default_profiles_dir",
    "is_frozen",
    "is_symlink_or_reparse_point",
    "is_windows_reserved_filename",
    "static_dir",
    "user_data_dir",
]
