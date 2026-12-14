"""Shared cached Win32 Toolhelp32 process-snapshot helper (pure stdlib, zero OpenProcess)."""

from __future__ import annotations

import contextlib
import ctypes
import functools
import os
import pathlib
import re
import sys
from ctypes import wintypes
from typing import Any

_LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
TH32CS_SNAPPROCESS: int = 0x00000002
INVALID_HANDLE_VALUE: int = ctypes.c_void_p(-1).value or -1
MAX_TOOLHELP_ENTRIES: int = 16_384
_ORIG_WINDLL: Any = getattr(ctypes, "WinDLL", None)


class ProcessEntry32W(ctypes.Structure):
    """Exact Win32 tlhelp32.h PROCESSENTRY32W struct (pure Toolhelp32, PPL-safe)."""

    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


def _configure_kernel32(k32: Any) -> Any:
    pe_ptr = ctypes.POINTER(ProcessEntry32W)
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    k32.Process32FirstW.argtypes = [ctypes.c_void_p, pe_ptr]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [ctypes.c_void_p, pe_ptr]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


@functools.lru_cache(maxsize=1)
def _get_cached_toolhelp_kernel32() -> Any:
    k32 = _ORIG_WINDLL(
        "kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
    return _configure_kernel32(k32)


def get_toolhelp_kernel32() -> Any:
    """Return cached System32 kernel32 handle with Toolhelp32 signatures configured."""
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        raise OSError("ctypes.WinDLL unavailable on this platform")
    if windll_cls is _ORIG_WINDLL and _ORIG_WINDLL is not None:
        return _get_cached_toolhelp_kernel32()
    k32 = windll_cls("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    return _configure_kernel32(k32)


def try_iter_toolhelp_processes(
    k32: Any | None = None, *, max_entries: int = MAX_TOOLHELP_ENTRIES
) -> list[tuple[int, int, str]] | None:
    """Enumerate (pid, ppid, exe_basename) via Toolhelp32; return None on snapshot/API failure."""
    if k32 is None and sys.platform != "win32":
        return None
    try:
        dll = k32 if k32 is not None else get_toolhelp_kernel32()
    except OSError:
        return None
    create_snap = getattr(dll, "CreateToolhelp32Snapshot", None)
    first_fn = getattr(dll, "Process32FirstW", None)
    next_fn = getattr(dll, "Process32NextW", None)
    close_fn = getattr(dll, "CloseHandle", None)
    if not (
        callable(create_snap)
        and callable(first_fn)
        and callable(next_fn)
        and callable(close_fn)
    ):
        return None
    try:
        snap = create_snap(TH32CS_SNAPPROCESS, 0)
    except (OSError, ctypes.ArgumentError, TypeError):
        return None
    if not snap or int(snap) in (-1, INVALID_HANDLE_VALUE):
        return None
    cap = max(1, min(int(max_entries), MAX_TOOLHELP_ENTRIES))
    out: list[tuple[int, int, str]] = []
    try:
        entry = ProcessEntry32W(dwSize=ctypes.sizeof(ProcessEntry32W))
        ok = bool(first_fn(snap, ctypes.byref(entry)))
        steps = 0
        while ok and steps < cap:
            name = pathlib.PureWindowsPath(str(entry.szExeFile)).name.strip()
            out.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID), name))
            steps += 1
            ok = bool(next_fn(snap, ctypes.byref(entry)))
        return out
    except (OSError, ctypes.ArgumentError, TypeError):
        return None
    finally:
        with contextlib.suppress(OSError, ctypes.ArgumentError, TypeError):
            close_fn(snap)


_CLI_ARG_START_RE = re.compile(
    r"\s+(?:--?[A-Za-z0-9?]|/[A-Za-z0-9?]|[A-Za-z][A-Za-z0-9+.-]*://|[A-Za-z]:[\\/]|\\\\)"
)
_UNQUOTED_EXE_RE = re.compile(r"^(.*?\.(?:exe|sys|dll|com|bat|cmd))(?=$|\s)", re.IGNORECASE)


def _extract_unquoted_exe(text: str) -> str:
    if not (stripped := text.strip()):
        return ""
    arg_m = _CLI_ARG_START_RE.search(stripped)
    if not (head := stripped[: arg_m.start()].strip() if arg_m is not None else stripped):
        return ""
    if (ext_m := _UNQUOTED_EXE_RE.match(head)) is not None:
        return ext_m.group(1).strip()
    if (sep_idx := max(head.rfind("\\"), head.rfind("/"))) < 0:
        return head.split(None, 1)[0]
    tail = head[sep_idx + 1 :].strip()
    return (head[: sep_idx + 1] + (tail.split(None, 1)[0] if tail else "")).strip()


def _normalize_service_exe_prefix(exe: str) -> str:
    lo, env = exe.lower(), os.environ.get
    sr = (env("SYSTEMROOT", "").strip() or env("WINDIR", "").strip() or r"C:\Windows").rstrip("\\/")
    wd = (env("WINDIR", "").strip() or sr).rstrip("\\/")
    if lo.startswith(("\\\\?\\unc\\", "\\??\\unc\\")):
        return "\\\\" + exe[8:]
    if lo.startswith(("\\\\?\\", "\\??\\")):
        return exe[4:]
    for pref, base in (
        (("\\systemroot\\", "\\systemroot/"), sr), (("%systemroot%\\", "%systemroot%/"), sr),
        (("%windir%\\", "%windir%/"), wd),
    ):
        if lo.startswith(pref):
            return f"{base}\\" + exe[len(pref[0]) :]
    return f"{sr}\\" + exe if lo.startswith(("system32\\", "system32/")) else exe


def extract_service_executable(image_path: str) -> str:
    """Extract only the service executable path, stripping CLI args and normalizing NT prefixes."""
    if not (raw := image_path.strip()):
        return ""
    if raw.startswith('"'):
        if (end_q := raw.find('"', 1)) == 1:
            return ""
        exe = raw[1:end_q].strip() if end_q > 1 else _extract_unquoted_exe(raw[1:])
    else:
        exe = _extract_unquoted_exe(raw)
    return _normalize_service_exe_prefix(exe) if exe else ""


def iter_toolhelp_processes(
    k32: Any | None = None, *, max_entries: int = MAX_TOOLHELP_ENTRIES
) -> list[tuple[int, int, str]]:
    """Enumerate (pid, ppid, exe_basename) tuples via handle-free Toolhelp32 snapshot."""
    procs = try_iter_toolhelp_processes(k32=k32, max_entries=max_entries)
    return [] if procs is None else procs


__all__ = [
    "INVALID_HANDLE_VALUE",
    "MAX_TOOLHELP_ENTRIES",
    "TH32CS_SNAPPROCESS",
    "ProcessEntry32W",
    "extract_service_executable",
    "get_toolhelp_kernel32",
    "iter_toolhelp_processes",
    "try_iter_toolhelp_processes",
]
