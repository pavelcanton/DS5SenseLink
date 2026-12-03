"""Pure-ctypes Win32 Unicode clipboard helper for Zero-PII Doctor export (Layer 3)."""

from __future__ import annotations

import contextlib
import ctypes
import sys
from ctypes import wintypes
from typing import Any

CF_UNICODETEXT: int = 13
GMEM_MOVEABLE: int = 0x0002
_LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
_MAX_CLIPBOARD_CHARS: int = 512 * 1024


def _load_clipboard_dlls() -> tuple[Any, Any] | None:
    if sys.platform != "win32":
        return None
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        return None
    try:
        u32 = windll_cls("user32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        k32 = windll_cls("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        u32.OpenClipboard.argtypes, u32.OpenClipboard.restype = [ctypes.c_void_p], wintypes.BOOL
        u32.EmptyClipboard.argtypes, u32.EmptyClipboard.restype = [], wintypes.BOOL
        u32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
        u32.SetClipboardData.restype = ctypes.c_void_p
        u32.CloseClipboard.argtypes, u32.CloseClipboard.restype = [], wintypes.BOOL
        k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        k32.GlobalAlloc.restype = ctypes.c_void_p
        k32.GlobalLock.argtypes, k32.GlobalLock.restype = [ctypes.c_void_p], ctypes.c_void_p
        k32.GlobalUnlock.argtypes, k32.GlobalUnlock.restype = [ctypes.c_void_p], wintypes.BOOL
        k32.GlobalFree.argtypes, k32.GlobalFree.restype = [ctypes.c_void_p], ctypes.c_void_p
        return u32, k32
    except (OSError, AttributeError):
        return None


def _alloc_utf16_handle(k32: Any, raw: bytes) -> Any | None:
    hmem = k32.GlobalAlloc(GMEM_MOVEABLE, len(raw))
    if not hmem:
        return None
    ptr = k32.GlobalLock(hmem)
    if not ptr:
        with contextlib.suppress(OSError, AttributeError):
            k32.GlobalFree(hmem)
        return None
    copied = False
    try:
        ctypes.memmove(ptr, raw, len(raw))
        copied = True
    finally:
        with contextlib.suppress(OSError, AttributeError):
            k32.GlobalUnlock(hmem)
        if not copied:
            with contextlib.suppress(OSError, AttributeError):
                k32.GlobalFree(hmem)
    return hmem


def copy_text_to_clipboard(
    text: str,
    *,
    _user32: Any = None,
    _kernel32: Any = None,
) -> bool:
    """Copy UTF-16LE text to the Windows clipboard safely with zero GlobalAlloc leaks."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    bounded = text[:_MAX_CLIPBOARD_CHARS]
    if _user32 is not None and _kernel32 is not None:
        u32, k32 = _user32, _kernel32
    else:
        pair = _load_clipboard_dlls()
        if pair is None:
            return False
        u32, k32 = pair
    raw = (bounded + "\x00").encode("utf-16-le", errors="replace")
    hmem = _alloc_utf16_handle(k32, raw)
    if not hmem:
        return False
    opened = False
    owned_by_os = False
    try:
        if not u32.OpenClipboard(None):
            return False
        opened = True
        if not u32.EmptyClipboard():
            return False
        if not u32.SetClipboardData(CF_UNICODETEXT, hmem):
            return False
        owned_by_os = True
        return True
    except (OSError, AttributeError, ctypes.ArgumentError):
        return False
    finally:
        if opened:
            with contextlib.suppress(OSError, AttributeError):
                u32.CloseClipboard()
        if not owned_by_os:
            with contextlib.suppress(OSError, AttributeError):
                k32.GlobalFree(hmem)


__all__ = ["CF_UNICODETEXT", "GMEM_MOVEABLE", "copy_text_to_clipboard"]
