"""Stdlib-only runtime discovery, validation & overlay URL helpers for web.client (Layer 4)."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import ipaddress
import json
import math
import os
import pathlib
import stat
import sys
import time
import urllib.parse
import uuid
from collections.abc import Callable, Sequence
from typing import Any

from dualsense_bridge.paths import is_windows_reserved_filename, user_data_dir
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    TriggerModeName,
    UnsafeTriggerOpcodeError,
)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
FORBIDDEN_PORT: int = 3240
DEFAULT_BRIDGE_HOST: str = "127.0.0.1"
DEFAULT_BRIDGE_PORT: int = 8765
DEFAULT_TIMEOUT_S: float = 3.0
_REDACTED_KEYS: frozenset[str] = frozenset({"csrf_token", "x-csrf-token"})
_OVERLAY_SHOW_SECTIONS: tuple[str, ...] = ("triggers", "haptics", "gyro", "battery", "pad")
_OVERLAY_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "layout": ("full", "compact", "minimal", "bar", "strip"),
    "theme": ("dark", "light", "glass", "minimal", "esports", "chroma"),
    "blur": ("1", "0"),
    "opacity": ("0", "25", "50", "75", "90", "100"),
    "scale": ("75", "85", "100", "115", "125", "150"),
    "hide_offline": ("0", "1"),
    "show_exe": ("0", "1"),
    "lang": ("en", "ru"),
}
_OVERLAY_DEFAULTS: dict[str, str] = {
    "layout": "full", "theme": "dark", "blur": "1", "opacity": "90",
    "scale": "100", "hide_offline": "0", "show_exe": "0", "lang": "en",
}
_RUNTIME_READ_DELAYS: tuple[float, ...] = (0.01, 0.02, 0.04, 0.06, 0.08, 0.10)
_TH32CS_SNAPPROCESS: int = 0x00000002
_MAX_TOOLHELP_PROCS: int = 32_768
_MAX_BACKUP_JSON_DEPTH: int = 64


class ClientValidationError(ValueError):
    """Raised on invalid host, port 3240, or Trigger Opcode Firewall violation (exit 2)."""
class ClientTransportError(RuntimeError):
    """Raised when local Bridge server is unreachable or returns an HTTP/API error (exit 3)."""
class ClientHttpError(ClientTransportError):
    """Raised when local Bridge responds with an HTTP/API error status (exit 3)."""
    def __init__(self, message: str, *, status: int) -> None:
        super().__init__(message)
        self.status: int = status
_IO_REPARSE_TAG_NAME_SURROGATE: int = 0x20000000
def _is_reparse_or_symlink(path: pathlib.Path) -> bool:
    """Stdlib-only check for POSIX symlinks and Windows name-surrogate reparse points."""
    try:
        if path.is_symlink():
            return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if bool(is_junc(path)):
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
    if stat.S_ISLNK(st.st_mode):
        return True
    if (tag := int(getattr(st, "st_reparse_tag", 0) or 0)) != 0:
        return bool(tag & _IO_REPARSE_TAG_NAME_SURROGATE)
    return bool(int(getattr(st, "st_file_attributes", 0) or 0) & 0x0400)
def _has_unsafe_path_component(path: pathlib.Path) -> bool:
    """Walk top-down from filesystem root to leaf so reparse ancestors stop before touching leaf."""
    normalized = path if path.is_absolute() else pathlib.Path(os.path.abspath(path))
    if not (parts := normalized.parts):
        return True
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        if _is_reparse_or_symlink(cursor):
            return True
    return False
def validate_loopback_host(host: object, *, label: str = "host") -> str:
    """Enforce strict loopback-only host allowlist (127.0.0.1, localhost, ::1)."""
    if not isinstance(host, str):
        raise ClientValidationError(f"{label} must be a string, got {type(host).__name__}")
    if any(ord(c) < 0x20 or c in "\r\n\t" for c in host):
        raise ClientValidationError(f"Invalid {label}: {host!r}")
    cleaned = host.strip().lower()
    if not cleaned or "%" in cleaned or any(c.isspace() for c in cleaned):
        raise ClientValidationError(f"Invalid {label}: {host!r}")
    if cleaned in LOOPBACK_HOSTS:
        return cleaned
    msg = f"Refusing non-loopback {label} {host!r}; allowed: 127.0.0.1, localhost, ::1"
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ClientValidationError(msg) from exc
    if not ip.is_loopback or getattr(ip, "ipv4_mapped", None) is not None:
        raise ClientValidationError(msg)
    if (normalized := str(ip)) not in LOOPBACK_HOSTS:
        raise ClientValidationError(msg)
    return normalized
def validate_local_port(port: object, *, label: str = "port") -> int:
    """Validate TCP/UDP port in 1..65535 and hard-block reserved USB/IP port 3240."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ClientValidationError(f"Invalid {label} {port!r}: expected 1..65535 (not 3240)")
    if port == FORBIDDEN_PORT:
        raise ClientValidationError(
            f"{label} {FORBIDDEN_PORT} is hard-blocked (reserved for local USB/IP / RuDesktop)")
    return port
def _validate_finite_range(value: object, *, label: str, lo: float, hi: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ClientValidationError(f"Invalid {label}: {value!r}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ClientValidationError(f"{label} numeric value exceeds float range") from exc
    if not math.isfinite(val) or not lo <= val <= hi:
        raise ClientValidationError(f"{label} must be in [{lo}, {hi}], got {value!r}")
    return val
def validate_timeout(timeout: object) -> float:
    return _validate_finite_range(timeout, label="timeout", lo=0.1, hi=30.0)
def strip_csrf_tokens(value: Any) -> Any:
    """Recursively strip csrf_token keys from any returned or printed structure."""
    if isinstance(value, dict):
        return {k: strip_csrf_tokens(v) for k, v in value.items()
                if str(k).lower() not in _REDACTED_KEYS}
    return [strip_csrf_tokens(i) for i in value] if isinstance(value, list) else value
def validate_request_path(path: object) -> str:
    """Enforce relative, control-character-free API paths before opening local sockets."""
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in path)):
        raise ClientValidationError(f"Invalid request path: {path!r}")
    return path
def _format_host_header(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _is_retryable_win_io(exc: OSError) -> bool:
    return isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in (5, 32)
def _reject_nonfinite_const(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed: {token}")
def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float not allowed: {token}")
    return val
def _check_json_depth(root: Any, *, max_depth: int = _MAX_BACKUP_JSON_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        children = (
            node.values() if isinstance(node, dict) else (node if isinstance(node, list) else ())
        )
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))
def _make_process_entry32w() -> Any:
    from ctypes import wintypes

    class _ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
        ]

    return _ProcessEntry32W
def _is_win32_pid_alive(pid: int) -> bool:
    win_dll: Any = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return False
    from ctypes import wintypes

    pe_cls = _make_process_entry32w()
    k32 = win_dll("kernel32", use_last_error=True, winmode=0x00000800)
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    p_pe, b_t = ctypes.POINTER(pe_cls), wintypes.BOOL
    k32.Process32FirstW.argtypes, k32.Process32FirstW.restype = [ctypes.c_void_p, p_pe], b_t
    k32.Process32NextW.argtypes, k32.Process32NextW.restype = [ctypes.c_void_p, p_pe], b_t
    k32.CloseHandle.argtypes, k32.CloseHandle.restype = [ctypes.c_void_p], b_t
    snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return False
    try:
        entry = pe_cls()
        entry.dwSize = ctypes.sizeof(entry)
        ok, steps = bool(k32.Process32FirstW(snap, ctypes.byref(entry))), 0
        while ok and steps < _MAX_TOOLHELP_PROCS:
            if int(entry.th32ProcessID) == pid:
                return True
            ok = bool(k32.Process32NextW(snap, ctypes.byref(entry)))
            steps += 1
        return False
    finally:
        k32.CloseHandle(snap)
def _is_pid_alive(pid: object) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 <= pid <= 0xFFFFFFFF):
        return False
    if pid == os.getpid():
        return True
    if sys.platform == "win32":
        try:
            return _is_win32_pid_alive(pid)
        except OSError:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
def _read_runtime_doc_with_retry(path: pathlib.Path) -> dict[str, Any] | None:
    if _has_unsafe_path_component(path.parent):
        return None
    for delay in (*_RUNTIME_READ_DELAYS, None):
        try:
            st = os.lstat(path)
            if (stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode)
                    or _is_reparse_or_symlink(path)):
                return None
            with path.open("rb") as fh:
                raw = fh.read(4097)
            if len(raw) > 4096:
                return None
            doc = json.loads(raw.decode("utf-8"), parse_constant=_reject_nonfinite_const)
            return doc if isinstance(doc, dict) else None
        except FileNotFoundError:
            return None
        except OSError as exc:
            if delay is not None and _is_retryable_win_io(exc):
                time.sleep(delay)
                continue
            return None
        except (UnicodeDecodeError, ValueError, RecursionError):
            return None
    return None
def discover_runtime_endpoint(
    *, data_dir: pathlib.Path | None = None
) -> tuple[str, int] | None:
    """Read Zero-PII runtime.json (stdlib-only, junction/reparse-safe, PID & retry validated)."""
    base = data_dir if data_dir is not None else user_data_dir(create=False)
    doc = _read_runtime_doc_with_retry(base / "runtime.json")
    if doc is None or ("pid" in doc and not _is_pid_alive(doc["pid"])):
        return None
    try:
        host = validate_loopback_host(doc.get("host"))
        port = validate_local_port(doc.get("port"))
    except ClientValidationError:
        return None
    return host, port
def _normalize_overlay_show(show: object) -> str | None:
    if show is None:
        return None
    if isinstance(show, str):
        raw_tokens: list[Any] = show.split(",")
    elif isinstance(show, (list, tuple, set, frozenset)):
        raw_tokens = list(show)
    else:
        raise ClientValidationError("Invalid overlay show value; expected comma-separated sections")
    if not raw_tokens:
        raise ClientValidationError("Invalid overlay show value; at least one section required")
    allowed, seen, out = set(_OVERLAY_SHOW_SECTIONS), set[str](), list[str]()
    for item in raw_tokens:
        if not isinstance(item, str) or (tok := item.strip().lower()) not in allowed:
            opts = ", ".join(_OVERLAY_SHOW_SECTIONS)
            raise ClientValidationError(f"Invalid overlay show section {item!r}; allowed: {opts}")
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return ",".join(out)
def _normalize_overlay_show_exe(show_exe: object) -> str:
    if isinstance(show_exe, bool):
        return "1" if show_exe else "0"
    if isinstance(show_exe, str) and (val := show_exe.strip()) in ("0", "1"):
        return val
    raise ClientValidationError(f"Invalid overlay show_exe {show_exe!r}; allowed: 0, 1")
def build_overlay_url(
    host: str = DEFAULT_BRIDGE_HOST, port: int = DEFAULT_BRIDGE_PORT, *,
    layout: str = "full", theme: str = "dark", blur: str = "1", opacity: str = "90",
    scale: str = "100", hide_offline: str = "0", lang: str = "en",
    show: str | Sequence[str] | None = None, show_exe: str | bool = "0",
) -> str:
    """Build a strictly allowlisted OBS `/overlay` URL matching Frozen Contract Section 4.3."""
    clean_host, clean_port = validate_loopback_host(host), validate_local_port(port)
    raw_params = {
        "layout": str(layout).strip().lower(), "theme": str(theme).strip().lower(),
        "blur": str(blur).strip(), "opacity": str(opacity).strip(), "scale": str(scale).strip(),
        "hide_offline": str(hide_offline).strip(),
        "show_exe": _normalize_overlay_show_exe(show_exe), "lang": str(lang).strip().lower(),
    }
    query: list[tuple[str, str]] = []
    for key, val in raw_params.items():
        if val not in (allowed := _OVERLAY_ALLOWLIST[key]):
            raise ClientValidationError(
                f"Invalid overlay {key} {val!r}; allowed: {', '.join(allowed)}"
            )
        if val != _OVERLAY_DEFAULTS[key]:
            query.append((key, val))
    if (show_csv := _normalize_overlay_show(show)) is not None:
        query.append(("show", show_csv))
    base = f"http://{_format_host_header(clean_host, clean_port)}/overlay"
    return f"{base}?{urllib.parse.urlencode(query, safe=',')}" if query else base


def is_cold_standby_state(state: dict[str, Any]) -> bool:
    return bool(state.get("is_mock")) and state.get("explicit_mock") is False


def _format_report_items_summary(ver: object, items: list[Any], report: dict[str, Any]) -> str:
    warn_n = sum(1 for r in items if isinstance(r, dict) and r.get("level") == "warn")
    err_n = sum(1 for r in items if isinstance(r, dict) and r.get("level") == "error")
    if not items:
        rw, re_ = report.get("warning_count"), report.get("error_count")
        warn_n = rw if isinstance(rw, int) and not isinstance(rw, bool) else 0
        err_n = re_ if isinstance(re_, int) and not isinstance(re_, bool) else 0
    overall = "error" if err_n > 0 else ("warn" if warn_n > 0 else "ok")
    lines = [
        f"DS5SenseLink Doctor v{ver} | "
        f"checks={overall} ({len(items)}) | "
        f"warn={warn_n} | error={err_n}"
    ]
    for row in items:
        if isinstance(row, dict) and row.get("level") in ("warn", "error"):
            lines.append(f"  [{row.get('level')}] {row.get('code')}: {row.get('summary', '')}")
    return "\n".join(lines)


def _format_ctl_doctor(result: dict[str, Any]) -> str:
    raw_json = result.get("json")
    if isinstance(raw_json, dict) and isinstance(raw_json.get("report"), dict):
        report = raw_json["report"]
        ver = result.get("app_version") or raw_json.get("app_version") or "?"
        raw_items = report.get("items")
        items: list[Any] = raw_items if isinstance(raw_items, list) else []
        return _format_report_items_summary(ver, items, report)
    if isinstance(result.get("items"), list):
        return _format_report_items_summary(result.get("app_version", "?"), result["items"], result)
    ver = result.get("app_version", "?")
    raw_doc, raw_con = result.get("doctor"), result.get("conflicts")
    doc: dict[str, Any] = raw_doc if isinstance(raw_doc, dict) else {}
    con: dict[str, Any] = raw_con if isinstance(raw_con, dict) else {}
    raw_d, raw_c = doc.get("items"), con.get("items")
    d_items: list[Any] = raw_d if isinstance(raw_d, list) else []
    c_items: list[Any] = raw_c if isinstance(raw_c, list) else []
    lines = [
        f"DS5SenseLink Doctor v{ver} | "
        f"checks={doc.get('overall', 'unknown')} ({len(d_items)}) | "
        f"conflicts={con.get('overall', 'unknown')} ({len(c_items)})"
    ]
    for row in (*d_items, *c_items):
        if isinstance(row, dict) and row.get("level") in ("warn", "error"):
            lines.append(f"  [{row.get('level')}] {row.get('code')}: {row.get('summary', '')}")
    return "\n".join(lines)


def _format_ctl_status(result: dict[str, Any]) -> str:
    if is_cold_standby_state(result):
        return "Standby (disconnected) | Battery: n/a"
    raw_dev, raw_arb, raw_inp = result.get("device"), result.get("arbitration"), result.get("input")
    dev: dict[str, Any] = raw_dev if isinstance(raw_dev, dict) else {}
    arb: dict[str, Any] = raw_arb if isinstance(raw_arb, dict) else {}
    inp: dict[str, Any] = raw_inp if isinstance(raw_inp, dict) else {}
    name = dev.get("product_name", "DualSense")
    mode = arb.get("connection_mode", dev.get("connection_mode", "unknown"))
    bat = inp.get("battery_percent", "?")
    src, lbl = arb.get("active_source", "DEFAULT"), arb.get("label", "default")
    yld = "YIELD" if arb.get("yield_active") else "ACTIVE"
    return f"{name} ({mode}) | Battery: {bat}% | Source: {src}:{lbl} | {yld}"


def format_ctl_human_output(group: str, result: Any, *, args: Any = None) -> str:
    """Format concise human-readable text for plain `ctl` subcommands."""
    if group == "overlay-url" and isinstance(result, dict) and isinstance(result.get("url"), str):
        return str(result["url"])
    if (group == "doctor" and bool(getattr(args, "markdown", False))
            and isinstance(result, dict) and isinstance(result.get("markdown"), str)):
        return str(result["markdown"]).rstrip("\n")
    if (group == "doctor" and isinstance(result, dict)
            and (bool(getattr(args, "bundle", False))
                 or result.get("kind") == "dualsense_bridge_support_bundle")):
        return json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False)
    if group == "doctor" and isinstance(result, dict):
        return _format_ctl_doctor(result)
    if group == "bt-disconnect" and isinstance(result, dict):
        data_d = result.get("data")
        nested = data_d.get("result") if isinstance(data_d, dict) else None
        raw_in = result.get("result") if isinstance(result.get("result"), dict) else nested
        inner: dict[str, Any] = raw_in if isinstance(raw_in, dict) else result
        ok = bool(inner.get("ok", False))
        msg = str(inner.get("message") or ("Disconnected" if ok else "Failed"))
        return f"BT disconnect {'OK' if ok else 'FAILED'}: {msg}"
    if group == "status" and isinstance(result, dict):
        return _format_ctl_status(result)
    if group == "battery" and isinstance(result, dict):
        if not result.get("connected") and result.get("battery_percent") is None:
            return "Battery: n/a (standby / disconnected)"
        pct = result.get("battery_percent")
        pct_s = f"{pct}%" if pct is not None else "n/a"
        return (f"Battery: {pct_s} ({result.get('battery_status', 'unknown')}, "
                f"mode={result.get('connection_mode', 'unknown')})")
    if group == "profile" and isinstance(result, list):
        lines = [f"{p.get('id', '?')}: {p.get('name', '')}" for p in result if isinstance(p, dict)]
        return "\n".join(lines) if lines else "No profiles found."
    return json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False)


_MAX_BACKUP_FILE_BYTES: int = 512 * 1024
_BACKUP_REPLACE_DELAYS: tuple[float, ...] = (0.01, 0.02, 0.04, 0.06, 0.08, 0.10)


def _replace_backup_with_retry(src: pathlib.Path, dest: pathlib.Path) -> None:
    for delay in _BACKUP_REPLACE_DELAYS:
        try:
            os.replace(src, dest)
            return
        except OSError as exc:
            if not _is_retryable_win_io(exc):
                raise
            time.sleep(delay)
    os.replace(src, dest)
_ILLEGAL_BACKUP_WIN_CHARS: frozenset[str] = frozenset('<>|?*"')
def _has_unsafe_backup_syntax(path: pathlib.Path) -> bool:
    """Reject ADS colons, UNC/device/drive-relative paths, '..' & Windows reserved names."""
    raw, stripped = str(path), str(path).strip()
    if (not stripped or "\x00" in raw
            or any(ord(c) < 0x20 or ord(c) == 0x7F or c in _ILLEGAL_BACKUP_WIN_CHARS for c in raw)):
        return True
    if any(s.replace("\\", "/").startswith(("//", "/??/")) for s in (raw, stripped)):
        return True
    for cand in (raw, stripped):
        if (len(cand) >= 2 and cand[0].isascii() and cand[0].isalpha()
                and cand[1] == ":" and (len(cand) == 2 or cand[2] not in ("\\", "/"))):
            return True
    has_drv = (
        len(raw) >= 3 and raw[0].isascii() and raw[0].isalpha()
        and raw[1] == ":" and raw[2] in ("\\", "/")
    )
    tail = raw[3:] if has_drv else raw
    if ":" in tail:
        return True
    for seg in tail.replace("\\", "/").split("/"):
        if seg and (seg == ".." or (seg != "." and seg.endswith((".", " ")))
                    or is_windows_reserved_filename(seg)):
            return True
    return not path.name or path.name in (".", "..")
def _atomic_write_backup_bytes(dest: pathlib.Path, raw: bytes) -> None:
    tmp = dest.with_name(f".{dest.stem[:32]}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
             | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    fd: int | None = None
    try:
        try:
            fd = os.open(tmp, flags, 0o600)
            fh, fd = os.fdopen(fd, "wb"), None
            with fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            if _has_unsafe_path_component(dest.parent) or _is_reparse_or_symlink(dest):
                raise ClientValidationError(f"Refusing symlink/junction output file: {dest.name!r}")
            _replace_backup_with_retry(tmp, dest)
        except OSError as exc:
            raise ClientValidationError(
                f"Failed to write backup file {dest.name!r}: {type(exc).__name__}"
            ) from exc
    except BaseException:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise
def write_backup_file_safe(dest: pathlib.Path, payload: dict[str, Any]) -> pathlib.Path:
    """Atomically write Zero-PII backup JSON refusing symlinks, junctions, ADS & reserved names."""
    if _has_unsafe_backup_syntax(dest) or _has_unsafe_path_component(dest.parent):
        raise ClientValidationError(f"Refusing unsafe backup output directory: {dest.name!r}")
    if _is_reparse_or_symlink(dest):
        raise ClientValidationError(f"Refusing symlink/junction output file: {dest.name!r}")
    try:
        if dest.exists() and dest.is_dir():
            raise ClientValidationError(f"Refusing directory backup output target: {dest.name!r}")
    except OSError as exc:
        raise ClientValidationError(f"Refusing unsafe backup output path: {dest.name!r}") from exc
    try:
        raw = (json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ClientValidationError(f"Invalid backup payload: {exc}") from exc
    if len(raw) > _MAX_BACKUP_FILE_BYTES:
        raise ClientValidationError("Backup file exceeds 512 KiB safety cap")
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ClientValidationError(
            f"Failed to create backup output directory: {type(exc).__name__}"
        ) from exc
    if _has_unsafe_path_component(dest.parent) or _is_reparse_or_symlink(dest):
        raise ClientValidationError(f"Refusing unsafe backup output path: {dest.name!r}")
    _atomic_write_backup_bytes(dest, raw)
    return dest
def _read_bounded_backup_bytes(src: pathlib.Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    try:
        try:
            fd = os.open(src, flags)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ClientValidationError(f"Backup path is not a regular file: {src.name!r}")
            fh, fd = os.fdopen(fd, "rb"), None
            with fh:
                return fh.read(_MAX_BACKUP_FILE_BYTES + 1)
        except OSError as exc:
            msg = f"Backup file missing or unsafe path: {src.name!r}"
            raise ClientValidationError(msg) from exc
    except BaseException:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
def read_backup_file_safe(src: pathlib.Path) -> dict[str, Any]:
    """Read a regular non-symlink backup JSON file bounded to 512 KiB (ADS/reserved-safe)."""
    if _has_unsafe_backup_syntax(src) or _has_unsafe_path_component(src):
        raise ClientValidationError(f"Backup file missing or unsafe path: {src.name!r}")
    try:
        st = os.lstat(src)
    except OSError as exc:
        raise ClientValidationError(f"Backup file missing or unsafe path: {src.name!r}") from exc
    if stat.S_ISLNK(st.st_mode) or _is_reparse_or_symlink(src):
        raise ClientValidationError(f"Backup file missing or unsafe path: {src.name!r}")
    if not stat.S_ISREG(st.st_mode):
        raise ClientValidationError(f"Backup path is not a regular file: {src.name!r}")
    raw = _read_bounded_backup_bytes(src)
    if len(raw) > _MAX_BACKUP_FILE_BYTES:
        raise ClientValidationError("Backup file exceeds 512 KiB safety cap")
    try:
        parsed = json.loads(
            raw.decode("utf-8-sig"),
            parse_constant=_reject_nonfinite_const,
            parse_float=_parse_finite_json_float,
        )
        _check_json_depth(parsed, max_depth=_MAX_BACKUP_JSON_DEPTH)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ClientValidationError(f"Invalid backup JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ClientValidationError("Backup file root must be a JSON object")
    return parsed


def add_ctl_backup_parser(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
    common: argparse.ArgumentParser,
) -> None:
    """Register `ctl backup export|import` subparsers (stdlib-only)."""
    p_bak = sub.add_parser("backup", parents=[common], help="Export or import Zero-PII user config")
    bs = p_bak.add_subparsers(dest="ctl_action", required=True)
    p_be = bs.add_parser("export", parents=[common], help="Export Zero-PII user config backup")
    p_be.add_argument("--output", "-o", default=None, help="Write backup JSON to file")
    p_bi = bs.add_parser("import", parents=[common], help="Import Zero-PII user config backup")
    p_bi.add_argument("file", help="Path to backup JSON file")
    p_bi.add_argument("--mode", choices=("merge", "replace"), default="merge")
    p_bi.add_argument("--dry-run", action="store_true", help="Preview diff without applying")


def dispatch_backup_ctl(client: Any, act: str, args: Any) -> dict[str, Any]:
    """Execute `ctl backup export|import` against BridgeLocalClient."""
    if act == "export":
        bundle: dict[str, Any] = client.export_config_backup()
        if out_path := getattr(args, "output", None):
            written = write_backup_file_safe(pathlib.Path(str(out_path)), bundle)
            return {
                "exported": True, "output_file": written.name,
                "profiles": len(bundle.get("profiles", [])),
                "user_games": len(bundle.get("user_games", [])),
                "user_mods": len(bundle.get("user_mods", [])),
            }
        return bundle
    if act == "import":
        bundle_in = read_backup_file_safe(pathlib.Path(str(args.file)))
        res: dict[str, Any] = client.import_config_backup(
            bundle_in, mode=str(getattr(args, "mode", "merge")),
            dry_run=bool(getattr(args, "dry_run", False)))
        return res
    raise ClientValidationError(f"Unsupported backup action: {act!r}")
_CHROMIUM_APP_RELPATHS: tuple[tuple[str, ...], ...] = (
    ("Microsoft", "Edge", "Application", "msedge.exe"),
    ("Google", "Chrome", "Application", "chrome.exe"),
    ("BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
)
_TRUSTED_BROWSER_ENV_ROOTS: tuple[str, ...] = ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")
def is_trusted_loopback_http_url(url: str) -> bool:
    """Allow strictly printable ASCII loopback http:// URLs (no creds, quotes, or port 3240)."""
    if (not isinstance(url, str) or not url or len(url) > 512
            or any(ord(ch) < 0x21 or ord(ch) > 0x7E or ch in "\"'\\`" for ch in url)):
        return False
    try:
        parsed = urllib.parse.urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    return (parsed.scheme == "http" and parsed.username is None and parsed.password is None
            and parsed.hostname in LOOPBACK_HOSTS and port is not None
            and 1 <= port <= 65535 and port != FORBIDDEN_PORT)
def _parse_safe_local_win_path(raw: str) -> pathlib.Path | None:
    if (not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)
            or raw.startswith(("\\\\", "//"))):
        return None
    p = pathlib.Path(raw)
    if not p.is_absolute() or ".." in p.parts:
        return None
    drive = p.drive
    if len(drive) != 2 or not drive[0].isalpha() or drive[1] != ":" or ":" in raw[2:]:
        return None
    return p
def find_chromium_app_browser() -> str | None:
    """Locate a trusted Edge/Chrome/Brave exe (Program Files before LOCALAPPDATA; 0 junctions)."""
    if sys.platform != "win32":
        return None
    for env_key in _TRUSTED_BROWSER_ENV_ROOTS:
        root = _parse_safe_local_win_path(os.environ.get(env_key, "").strip())
        if root is None:
            continue
        try:
            if not root.is_dir() or _has_unsafe_path_component(root):
                continue
        except OSError:
            continue
        for rel in _CHROMIUM_APP_RELPATHS:
            cand = root.joinpath(*rel)
            try:
                if not _has_unsafe_path_component(cand) and cand.is_file():
                    return str(cand)
            except OSError:
                continue
    return None


def launch_chromium_app_window(url: str, *, browser_exe: str | None = None) -> bool:
    """Launch a loopback DS5SenseLink UI URL in Chromium --app= desktop window mode."""
    if not is_trusted_loopback_http_url(url):
        return False
    exe = browser_exe if browser_exe is not None else find_chromium_app_browser()
    if not isinstance(exe, str):
        return False
    exe_path = _parse_safe_local_win_path(exe.strip())
    if exe_path is None or exe_path.suffix.lower() != ".exe":
        return False
    try:
        if _has_unsafe_path_component(exe_path) or not exe_path.is_file():
            return False
    except OSError:
        return False
    import subprocess
    flags = (int(getattr(subprocess, "CREATE_NO_WINDOW", 0))
             | int(getattr(subprocess, "DETACHED_PROCESS", 0)))
    try:
        subprocess.Popen(  # noqa: S603
            [str(exe_path), f"--app={url}", "--window-size=1320,860"], shell=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=True, creationflags=flags)
    except (OSError, ValueError):
        return False
    return True
def resolve_ui_open_mode(override: str | None = None) -> str:
    """Resolve UI open mode: explicit override -> persisted desktop_prefs -> 'app_window'."""
    if override in ("app_window", "browser"):
        return override
    with contextlib.suppress(Exception):
        from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore
        mode = EasyPrefsStore().get_desktop_prefs().get("ui_open_mode")
        if mode in ("app_window", "browser"):
            return str(mode)
    return "app_window"
def open_ui_url(
    url: str, *, ui_open_mode: str | None = None, open_browser: Callable[[str], Any]
) -> None:
    """Open local UI in standalone Chromium --app= window or fall back to default browser."""
    if not is_trusted_loopback_http_url(url):
        raise ClientValidationError(f"Refusing untrusted UI URL: {url!r}")
    if resolve_ui_open_mode(ui_open_mode) == "app_window" and launch_chromium_app_window(url):
        return
    open_browser(url)


_VALID_TRIGGER_MODES: tuple[TriggerModeName, ...] = (
    "off", "feedback", "weapon", "vibration", "bow", "galloping", "machine",
)
_TRIGGER_INT_FIELDS: frozenset[str] = frozenset({
    "position", "end_position", "strength", "snap_force", "frequency",
    "first_foot", "second_foot", "amplitude_a", "amplitude_b", "period",
})
_TRIGGER_ALLOWED_FIELDS: frozenset[str] = _TRIGGER_INT_FIELDS | frozenset({"mode", "zones"})
def _resolve_trigger_mode(raw: str) -> TriggerModeName:
    cleaned = raw.strip().lower()
    for mode in _VALID_TRIGGER_MODES:
        if cleaned == mode:
            return mode
    raise ClientValidationError(
        f"Trigger Opcode Firewall blocked mode {raw!r}; allowed: {', '.join(_VALID_TRIGGER_MODES)}"
    )
def _trigger_effect_to_payload(eff: TriggerEffect) -> dict[str, Any]:
    return {
        "mode": eff.mode, "position": eff.position, "end_position": eff.end_position,
        "strength": eff.strength, "snap_force": eff.snap_force, "frequency": eff.frequency,
        "first_foot": eff.first_foot, "second_foot": eff.second_foot,
        "amplitude_a": eff.amplitude_a, "amplitude_b": eff.amplitude_b,
        "period": eff.period, "zones": list(eff.zones) if eff.zones is not None else None,
    }
def _validate_trigger_zones_client(zones: object) -> tuple[int, ...] | None:
    if zones is None:
        return None
    if not isinstance(zones, (list, tuple)) or len(zones) != 10:
        raise ClientValidationError("trigger.zones must be a sequence of 10 integers (0..8)")
    out: list[int] = []
    for idx, item in enumerate(zones):
        if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 8:
            raise ClientValidationError(f"trigger.zones[{idx}] must be an int in [0, 8]")
        out.append(item)
    return tuple(out)
def _validate_trigger_dict_client(trigger: object) -> dict[str, Any]:
    if not isinstance(trigger, dict):
        raise ClientValidationError(f"trigger must be a dict, got {type(trigger).__name__}")
    if unknown := sorted(str(k) for k in trigger if k not in _TRIGGER_ALLOWED_FIELDS):
        raise ClientValidationError(f"Unknown trigger field(s): {', '.join(unknown[:5])}")
    kwargs: dict[str, Any] = {}
    if "mode" in trigger:
        if not isinstance(raw_mode := trigger["mode"], str):
            raise ClientValidationError(f"trigger.mode must be str, got {type(raw_mode).__name__}")
        kwargs["mode"] = _resolve_trigger_mode(raw_mode)
    if "zones" in trigger:
        kwargs["zones"] = _validate_trigger_zones_client(trigger["zones"])
    for key in _TRIGGER_INT_FIELDS:
        if key in trigger:
            if isinstance(val := trigger[key], bool) or not isinstance(val, int):
                raise ClientValidationError(f"trigger.{key} must be an int, got {val!r}")
            kwargs[key] = val
    try:
        eff = TriggerEffect(**kwargs)
        eff.encode()
    except (UnsafeTriggerOpcodeError, ValueError, TypeError) as exc:
        raise ClientValidationError(str(exc)) from exc
    return _trigger_effect_to_payload(eff)


__all__ = [
    "DEFAULT_BRIDGE_HOST", "DEFAULT_BRIDGE_PORT", "DEFAULT_TIMEOUT_S", "FORBIDDEN_PORT",
    "LOOPBACK_HOSTS", "_OVERLAY_ALLOWLIST", "_OVERLAY_DEFAULTS", "_OVERLAY_SHOW_SECTIONS",
    "_REDACTED_KEYS", "ClientHttpError", "ClientTransportError", "ClientValidationError",
    "_format_host_header", "_has_unsafe_path_component", "_is_pid_alive", "_is_reparse_or_symlink",
    "_resolve_trigger_mode", "_trigger_effect_to_payload", "_validate_finite_range",
    "_validate_trigger_dict_client", "add_ctl_backup_parser", "build_overlay_url",
    "discover_runtime_endpoint", "dispatch_backup_ctl", "find_chromium_app_browser",
    "format_ctl_human_output", "is_cold_standby_state", "is_trusted_loopback_http_url",
    "launch_chromium_app_window", "open_ui_url", "read_backup_file_safe",
    "resolve_ui_open_mode", "strip_csrf_tokens", "validate_local_port",
    "validate_loopback_host", "validate_request_path", "validate_timeout",
    "write_backup_file_safe",
]
