"""Lazy runtime helpers for CLI formatting, tray lifecycle, and serve teardown (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import hashlib
import http.client
import importlib
import json
import math
import os
import pathlib
import re
import signal
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import TYPE_CHECKING, Any

from dualsense_bridge.paths import user_data_dir
from dualsense_bridge.protocol._validation import mask_mac_address, strip_control_chars

if TYPE_CHECKING:
    from aiohttp import web

    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.core.win32_tray import TrayBackend, TrayCallbacks, WindowsTrayController
    from dualsense_bridge.mods.dsx_udp import DsxUdpServer
    from dualsense_bridge.transport.base import ControllerTransport

    TrayBundle = tuple[
        WindowsTrayController | None, asyncio.Task[None] | None, set[asyncio.Task[None]]
    ]
_WASAPI_VID_PID_RE = re.compile(r"VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}", re.IGNORECASE)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_RESERVED_USBIP_PORT, _ATTACH_PARENT_PROCESS = 3240, -1
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_MAX_PROBE_BYTES, _MB_OK, _MB_ICONERROR = 256 * 1024, 0x00000000, 0x00000010
def __getattr__(name: str) -> Any:
    if name == "_ProcessEntry32W":
        from dualsense_bridge.doctor._win32_toolhelp import ProcessEntry32W
        globals()["_ProcessEntry32W"] = ProcessEntry32W
        return ProcessEntry32W
    if name == "scrub_pii_text":
        from dualsense_bridge.doctor._scrub import scrub_pii_text as _impl
        globals()["scrub_pii_text"] = _impl
        return _impl
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
def _scrub_pii(text: str) -> str:
    from dualsense_bridge.doctor._scrub import scrub_pii_text
    return scrub_pii_text(text)
def configure_cli_utf8_streams() -> None:
    """Reconfigure redirected/piped stdio streams to UTF-8 so Cyrillic/emoji output never fails."""
    for stream in (sys.stdout, sys.stderr):
        if stream is None or bool(getattr(stream, "closed", False)) or _is_interactive_tty(stream):
            continue
        if callable(reconfig := getattr(stream, "reconfigure", None)):
            with contextlib.suppress(OSError, ValueError, AttributeError):
                reconfig(encoding="utf-8", errors="replace")
def safe_print(text: str, *, file: Any = None, flush: bool = False) -> None:
    stream = sys.stdout if file is None else file
    if stream is None or getattr(stream, "closed", False):
        return
    try:
        print(text, file=stream, flush=flush)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "ascii"
        safe = text.encode(enc, errors="replace").decode(enc, errors="replace")
        with contextlib.suppress(OSError):
            print(safe, file=stream, flush=flush)
    except OSError:
        return
def _stream_needs_console(stream: Any) -> bool:
    return stream is None or not hasattr(stream, "fileno") or bool(getattr(stream, "closed", False))
def _bind_console_kernel32() -> Any:
    from dualsense_bridge.doctor._win32_toolhelp import get_toolhelp_kernel32
    try:
        k32 = get_toolhelp_kernel32()
    except OSError:
        return None
    from ctypes import wintypes
    k32.AttachConsole.argtypes, k32.AttachConsole.restype = [wintypes.DWORD], wintypes.BOOL
    return k32
def _list_ancestor_pids_win32(k32: Any, pid: int, *, max_depth: int = 3) -> tuple[int, ...]:
    """Walk parent PIDs via shared handle-free Toolhelp32 snapshot for --onefile GUI child."""
    from dualsense_bridge.doctor._win32_toolhelp import iter_toolhelp_processes
    parents = {proc_pid: ppid for proc_pid, ppid, _name in iter_toolhelp_processes(k32)}
    ancestors: list[int] = []
    cur, seen = pid, {pid}
    for _ in range(max_depth):
        parent = parents.get(cur, 0)
        if parent <= 0 or parent in seen:
            break
        seen.add(parent)
        ancestors.append(parent)
        cur = parent
    return tuple(ancestors)
def _bind_devnull_streams(opener: Callable[..., Any]) -> None:
    if _stream_needs_console(sys.stdout):
        with contextlib.suppress(OSError):
            sys.stdout = opener(os.devnull, "w", encoding="utf-8", errors="replace")
    if _stream_needs_console(sys.stderr):
        with contextlib.suppress(OSError):
            sys.stderr = opener(os.devnull, "w", encoding="utf-8", errors="replace")
def _try_attach_any_console(k32: Any, current_pid: int) -> bool:
    if k32.AttachConsole(_ATTACH_PARENT_PROCESS):
        return True
    anc = _list_ancestor_pids_win32(k32, current_pid, max_depth=3)
    return any(k32.AttachConsole(p) for p in anc)
def attach_parent_console_if_cli(
    argv: Sequence[str] | None, *, double_clicked: bool = False, _frozen: bool | None = None,
    _platform: str | None = None, _kernel32: Any = None,
    _opener: Callable[..., Any] = open, _pid: int | None = None,
) -> bool:
    """Attach parent/ancestor CMD console for frozen GUI CLI; bind os.devnull if none exists."""
    plat = sys.platform if _platform is None else _platform
    frozen = bool(getattr(sys, "frozen", False)) if _frozen is None else _frozen
    has_explicit_args = (len(argv) > 0) if argv is not None else (len(sys.argv) > 1)
    if plat != "win32" or not frozen or double_clicked or not has_explicit_args:
        return False
    need_out, need_err = _stream_needs_console(sys.stdout), _stream_needs_console(sys.stderr)
    if not need_out and not need_err:
        return False
    try:
        k32 = _bind_console_kernel32() if _kernel32 is None else _kernel32
        cur_pid = os.getpid() if _pid is None else _pid
        if k32 is not None and _try_attach_any_console(k32, cur_pid):
            kw: dict[str, Any] = {"encoding": "utf-8", "errors": "replace", "buffering": 1}
            if need_out:
                sys.stdout = _opener("CONOUT$", "w", **kw)
            if need_err:
                sys.stderr = _opener("CONOUT$", "w", **kw)
            return True
    except (OSError, AttributeError, ctypes.ArgumentError, TypeError):
        pass
    _bind_devnull_streams(_opener)
    return False
def _normalize_probe_timeout(value: object, *, minimum: float, maximum: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        fval = float(value)
    except OverflowError:
        return None
    return min(maximum, max(minimum, fval)) if math.isfinite(fval) else None
def _resolve_probe_socket(conn: http.client.HTTPConnection, resp: http.client.HTTPResponse) -> Any:
    sock = getattr(conn, "sock", None)
    if sock is not None:
        return sock
    return getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
def _read_probe_body_bounded(
    conn: http.client.HTTPConnection, resp: http.client.HTTPResponse, deadline: float
) -> bytes | None:
    read1 = getattr(resp, "read1", None)
    if not callable(read1):
        raw: bytes = resp.read(_MAX_PROBE_BYTES + 1)
        return None if len(raw) > _MAX_PROBE_BYTES else raw
    buf = bytearray()
    while True:
        if (rem := deadline - time.monotonic()) <= 0.0:
            return None
        if (sock := _resolve_probe_socket(conn, resp)) is not None:
            sock.settimeout(rem)
        chunk = read1(min(8192, _MAX_PROBE_BYTES + 1 - len(buf)))
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
        if len(buf) > _MAX_PROBE_BYTES:
            return None
def probe_existing_bridge_instance(host: str, port: int, *, timeout_s: float = 1.5) -> bool:
    """Return True iff a running local DualSense Bridge responds cleanly on loopback /api/state."""
    if (host not in _LOOPBACK_HOSTS or isinstance(port, bool) or not isinstance(port, int)
            or not (1 <= port <= 65535) or port == _RESERVED_USBIP_PORT):
        return False
    t_s = _normalize_probe_timeout(timeout_s, minimum=0.05, maximum=30.0)
    if t_s is None:
        return False
    from dualsense_bridge.core._runtime import _fs_guard as _fg
    deadline = time.monotonic() + t_s
    conn: http.client.HTTPConnection | None = None
    resp: http.client.HTTPResponse | None = None
    try:
        conn = http.client.HTTPConnection(host, port, timeout=t_s)
        conn.request(
            "GET", "/api/state", headers={"Accept": "application/json", "Connection": "close"}
        )
        if (rem := deadline - time.monotonic()) <= 0.0:
            return False
        if (sock := getattr(conn, "sock", None)) is not None:
            sock.settimeout(rem)
        resp = conn.getresponse()
        if resp.status != 200:
            return False
        if (raw := _read_probe_body_bounded(conn, resp, deadline)) is None:
            return False
        doc = _fg.loads_strict_json(raw.decode("utf-8"))
    except (OSError, http.client.HTTPException, ValueError, UnicodeDecodeError, RecursionError):
        return False
    finally:
        for obj in (resp, conn):
            if obj is not None and callable(close_fn := getattr(obj, "close", None)):
                with contextlib.suppress(OSError, http.client.HTTPException):
                    close_fn()
    if not isinstance(doc, dict) or doc.get("ok") is not True:
        return False
    data = doc.get("data")
    return "arbitration" in doc or (isinstance(data, dict) and "arbitration" in data)
def handle_double_click_serve_error(
    exc: Exception, host: str, port: int, *,
    open_browser: bool, open_url: Callable[[str], Any],
) -> bool:
    """When double-click hits an already-running Bridge port, open the UI and exit cleanly."""
    if not isinstance(exc, OSError) or not probe_existing_bridge_instance(host, port):
        return False
    if open_browser:
        host_url = f"[{host}]" if ":" in host and not host.startswith("[") else host
        with contextlib.suppress(Exception):
            open_url(f"http://{host_url}:{port}")
    return True
def _scrub_multiline_dialog_text(text: str) -> str:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line for part in norm.split("\n") if (line := clean_cli_text(part)))
def show_windows_error_dialog(
    message: str, *, title: str = "DS5SenseLink",
    _user32: Any = None, _platform: str | None = None,
) -> bool:
    """Display a scrubbed Zero-PII Win32 MessageBoxW error dialog in windowed mode."""
    if (sys.platform if _platform is None else _platform) != "win32":
        return False
    safe_msg = _scrub_multiline_dialog_text(message)[:800] or "DS5SenseLink failed to start."
    safe_title = clean_cli_text(title)[:120] or "DS5SenseLink"
    try:
        u32 = _user32
        if u32 is None:
            if (windll_cls := getattr(ctypes, "WinDLL", None)) is None:
                return False
            from ctypes import wintypes

            u32 = windll_cls("user32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
            u32.MessageBoxW.argtypes = [
                wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT
            ]
            u32.MessageBoxW.restype = ctypes.c_int
        u32.MessageBoxW(None, safe_msg, safe_title, _MB_OK | _MB_ICONERROR)
        return True
    except (OSError, AttributeError, ctypes.ArgumentError, TypeError):
        return False
def _is_interactive_tty(stream: Any) -> bool:
    if stream is None:
        return False
    with contextlib.suppress(ValueError, OSError, AttributeError):
        return bool(stream.isatty())
    return False
def notify_double_click_failure(
    message: str, *, no_pause: bool, frozen: bool, err_fn: Callable[[str], None]
) -> None:
    """Pause on interactive TTY or show Win32 MessageBoxW when frozen without console."""
    if no_pause:
        return
    stdin = sys.stdin
    if _is_interactive_tty(stdin):
        err_fn("\nPress Enter to close this window...")
        with contextlib.suppress(EOFError, OSError, KeyboardInterrupt):
            input()
        return
    if sys.platform == "win32" and frozen and stdin is None and _stream_needs_console(sys.stderr):
        show_windows_error_dialog(message)
def err(text: str) -> None:
    safe_print(text, file=sys.stderr, flush=True)
def clean_cli_text(text: str) -> str:
    return _scrub_pii(strip_control_chars(_scrub_pii(text)))
def public_device_dict(dev: object) -> dict[str, Any]:
    to_public = getattr(dev, "to_public_dict", None)
    if callable(to_public) and isinstance(raw := to_public(), dict):
        return raw
    raw_serial = str(getattr(dev, "serial", "") or "").strip()
    def _clean(attr: str) -> str:
        return strip_control_chars(str(getattr(dev, attr, "") or "")).strip()
    return {
        "vid": int(getattr(dev, "vid", 0)), "pid": int(getattr(dev, "pid", 0)),
        "product_name": _clean("product_name"), "connection_mode": _clean("connection_mode"),
        "serial": "<redacted>" if raw_serial else "",
        "mac_address": mask_mac_address(str(getattr(dev, "mac_address", "") or "")),
        "firmware_version": _clean("firmware_version"), "update_version": _clean("update_version"),
        "hardware_info": _clean("hardware_info"), "build_date": _clean("build_date"),
    }


def format_safe_wasapi_instance(instance_id: str) -> str:
    match = _WASAPI_VID_PID_RE.search(strip_control_chars(instance_id))
    return match.group(0).upper() if match else "<redacted>"
def format_device_extras(dev: object) -> str:
    pub = public_device_dict(dev)
    fields = (
        ("MAC", "mac_address"), ("FW", "firmware_version"), ("update", "update_version"),
        ("HW", "hardware_info"), ("build", "build_date"),
    )
    return ", ".join(
        f"{lbl}={val}" for lbl, key in fields if (val := clean_cli_text(str(pub.get(key) or "")))
    )
_ERROR_ACCESS_DENIED, _ERROR_ALREADY_EXISTS, _RUNTIME_MAX_BYTES = 5, 183, 4096
_MS_SETTINGS_URIS: dict[str, str] = {
    "open_windows_sound": "ms-settings:sound", "open_windows_bluetooth": "ms-settings:bluetooth",
    "open_windows_startup": "ms-settings:startupapps",
}
def compute_instance_mutex_name(data_dir: pathlib.Path | None = None) -> str:
    """Compute deterministic per-user Win32 named mutex (`Local\\DualSenseBridge_v1_<hash>`)."""
    base = data_dir if data_dir is not None else user_data_dir(create=False)
    try:
        resolved = str(base.resolve()).lower()
    except OSError:
        resolved = str(base).lower()
    digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:16]
    return f"Local\\DualSenseBridge_v1_{digest}"
class SingleInstanceMutex:
    """Proactive Win32 named mutex acquired BEFORE HID/UDP/HTTP binds (CJ-50, T1-WIN-02)."""
    def __init__(
        self, *, data_dir: pathlib.Path | None = None, _kernel32: Any = None,
        _get_last_error: Callable[[], int] | None = None, _platform: str | None = None,
    ) -> None:
        self.name = compute_instance_mutex_name(data_dir)
        self._k32_override = _kernel32
        self._get_last_error = _get_last_error or ctypes.get_last_error
        self._platform = sys.platform if _platform is None else _platform
        self._k32: Any = None
        self._handle: Any = None
        self.already_running = False
    def _load_k32(self) -> Any:
        if self._k32_override is not None:
            return self._k32_override
        if self._platform != "win32" or (windll_cls := getattr(ctypes, "WinDLL", None)) is None:
            return None
        from ctypes import wintypes
        k32 = windll_cls("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes, k32.CloseHandle.restype = [ctypes.c_void_p], wintypes.BOOL
        return k32
    def acquire(self) -> bool:
        if self._handle is not None:
            return True
        try:
            k32 = self._load_k32()
        except (OSError, AttributeError):
            return True
        if k32 is None:
            return True
        try:
            handle = k32.CreateMutexW(None, False, self.name)
            last_err = int(self._get_last_error())
        except (OSError, AttributeError, ctypes.ArgumentError):
            return True
        if not handle:
            if last_err == _ERROR_ACCESS_DENIED:
                self.already_running = True
                return False
            return True
        if last_err == _ERROR_ALREADY_EXISTS:
            self.already_running = True
            with contextlib.suppress(OSError, AttributeError):
                k32.CloseHandle(handle)
            return False
        self._k32, self._handle = k32, handle
        return True
    def release(self) -> None:
        handle, self._handle = self._handle, None
        k32, self._k32 = self._k32, None
        if handle and k32 is not None:
            with contextlib.suppress(OSError, AttributeError):
                k32.CloseHandle(handle)
def runtime_state_path(data_dir: pathlib.Path | None = None) -> pathlib.Path:
    base = data_dir if data_dir is not None else user_data_dir(create=False)
    return base / "runtime.json"
def write_runtime_state(
    host: str, port: int, *, pid: int | None = None, data_dir: pathlib.Path | None = None
) -> pathlib.Path | None:
    """Atomically write Zero-PII, zero-token runtime.json with bound loopback host/port."""
    if host not in _LOOPBACK_HOSTS or isinstance(port, bool) or not isinstance(port, int):
        return None
    if not (1 <= port <= 65535) or port == 3240:
        return None
    from dualsense_bridge.core._runtime import _fs_guard as _fg

    path = runtime_state_path(data_dir)
    payload = {
        "schema": 1, "host": host, "port": port,
        "pid": int(os.getpid() if pid is None else pid), "started_at": round(time.time(), 3),
    }
    try:
        _fg.atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True))
        return path
    except (OSError, ValueError):
        return None
def read_runtime_state(*, data_dir: pathlib.Path | None = None) -> dict[str, Any] | None:
    """Safely read Zero-PII runtime.json (symlink/reparse-guarded before exists/stat)."""
    from dualsense_bridge.core._runtime import _fs_guard as _fg

    path = runtime_state_path(data_dir)
    try:
        if (_fg.has_symlink_or_mount_ancestor(path) or _fg.is_symlink_or_reparse(path)
                or not path.exists()):
            return None
        doc = _fg.loads_strict_json(
            _fg.read_bounded_regular_text(path, max_bytes=_RUNTIME_MAX_BYTES)
        )
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    host, port = doc.get("host"), doc.get("port")
    if (host not in _LOOPBACK_HOSTS or isinstance(port, bool) or not isinstance(port, int)
            or not (1 <= port <= 65535) or port == 3240):
        return None
    raw_pid = doc.get("pid")
    is_pid = isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid >= 0
    return {"host": str(host), "port": port, "pid": raw_pid if is_pid else 0}
def remove_runtime_state(
    *, data_dir: pathlib.Path | None = None, path: pathlib.Path | None = None,
    expected_pid: int | None = None,
) -> None:
    from dualsense_bridge.core._runtime import _fs_guard as _fg
    owner_pid = os.getpid() if expected_pid is None else expected_pid
    with contextlib.suppress(OSError, ValueError):
        target = path if path is not None else runtime_state_path(data_dir)
        if (_fg.has_symlink_or_mount_ancestor(target)
                or _fg.is_symlink_or_reparse(target) or not target.exists()):
            return
        with _fg.lock_for_path(target):
            try:
                raw_text = _fg.read_bounded_regular_text(target, max_bytes=_RUNTIME_MAX_BYTES)
            except FileNotFoundError:
                return
            try:
                doc: Any = _fg.loads_strict_json(raw_text)
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, dict):
                raw_pid = doc.get("pid")
                if (isinstance(raw_pid, bool) or not isinstance(raw_pid, int)
                        or raw_pid != owner_pid):
                    return
            _fg.unlink_with_retry(target, missing_ok=True)
def install_graceful_shutdown_hooks(
    loop: asyncio.AbstractEventLoop, shutdown_event: asyncio.Event
) -> Callable[[], None]:
    """Register SIGBREAK/SIGINT/SIGTERM handlers that signal shutdown_event cleanly."""
    prev_handlers: list[tuple[int, Any]] = []
    if threading.current_thread() is threading.main_thread():
        def _on_signal(_signum: int, _frame: Any) -> None:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(shutdown_event.set)
        for name in ("SIGBREAK", "SIGINT", "SIGTERM"):
            if isinstance(sig_num := getattr(signal, name, None), int):
                with contextlib.suppress(OSError, ValueError):
                    prev_handlers.append((sig_num, signal.getsignal(sig_num)))
                    signal.signal(sig_num, _on_signal)
    def _restore() -> None:
        if threading.current_thread() is threading.main_thread():
            for sig_num, prev in reversed(prev_handlers):
                with contextlib.suppress(OSError, ValueError):
                    signal.signal(sig_num, prev)
    return _restore
def cleanup_partial_bind_state(
    power_watcher: Any, wrote_runtime: bool | pathlib.Path | None
) -> None:
    """Release power watcher and remove runtime.json if _bind_serve_site fails mid-startup."""
    if power_watcher is not None:
        with contextlib.suppress(Exception):
            power_watcher.stop()
    if isinstance(wrote_runtime, pathlib.Path):
        with contextlib.suppress(Exception):
            remove_runtime_state(path=wrote_runtime)
    elif wrote_runtime:
        with contextlib.suppress(Exception):
            remove_runtime_state()
def _probe_handoff_once(
    fallback_host: str, fallback_port: int, *, data_dir: pathlib.Path | None
) -> tuple[str, int] | None:
    info = read_runtime_state(data_dir=data_dir)
    host = str(info["host"]) if info is not None else fallback_host
    port = int(info["port"]) if info is not None else fallback_port
    if probe_existing_bridge_instance(host, port, timeout_s=0.35):
        return host, port
    if (info is not None and (host, port) != (fallback_host, fallback_port)
            and probe_existing_bridge_instance(fallback_host, fallback_port, timeout_s=0.35)):
        return fallback_host, fallback_port
    return None
def handoff_to_running_instance(
    fallback_host: str, fallback_port: int, *, open_browser: bool,
    open_url: Callable[[str], Any], data_dir: pathlib.Path | None = None,
    retry_window_s: float = 2.5,
) -> bool:
    """Open existing Bridge UI using runtime.json or fallback loopback port (bounded retry)."""
    if (isinstance(fallback_port, bool) or not isinstance(fallback_port, int)
            or fallback_port == _RESERVED_USBIP_PORT):
        return False
    win_s = _normalize_probe_timeout(retry_window_s, minimum=0.0, maximum=30.0)
    if win_s is None:
        return False
    deadline, delay_s, matched = time.monotonic() + win_s, 0.05, None
    while True:
        matched = _probe_handoff_once(fallback_host, fallback_port, data_dir=data_dir)
        if matched is not None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return False
        time.sleep(min(delay_s, remaining))
        delay_s = min(delay_s * 1.5, 0.25)
    host, port = matched
    if open_browser:
        host_url = f"[{host}]" if ":" in host and not host.startswith("[") else host
        with contextlib.suppress(Exception):
            open_url(f"http://{host_url}:{port}")
    return True
def acquire_serve_mutex(
    host: str, port: int, *, open_browser: bool,
    open_url: Callable[[str], Any], data_dir: pathlib.Path | None = None,
) -> tuple[SingleInstanceMutex | None, bool]:
    """Acquire proactive single-instance mutex before HID/UDP bind (per data_dir, incl. port 0)."""
    mutex = SingleInstanceMutex(data_dir=data_dir)
    if mutex.acquire():
        return mutex, False
    if handoff_to_running_instance(
        host, port, open_browser=open_browser, open_url=open_url, data_dir=data_dir
    ):
        return mutex, True
    return mutex, False
_EASY_PRESET_CYCLE: tuple[str, ...] = ("auto", "fps", "race", "story", "eco")
async def tray_refresh_loop(
    tray: WindowsTrayController, engine: DualSenseWorkbenchEngine, shutdown_event: asyncio.Event
) -> None:
    from dualsense_bridge.core.win32_tray import build_tray_state
    while not shutdown_event.is_set() and tray.is_running:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(shutdown_event.wait(), timeout=1.0)
        if shutdown_event.is_set() or not tray.is_running:
            break
        with contextlib.suppress(Exception):
            tray.update_state(build_tray_state(engine))
def format_doctor_markdown_bundle(report: Any, *, app_version: str = "0.8.4") -> dict[str, object]:
    """Return Zero-PII Doctor Markdown/JSON export bundle (uses doctor.report_export if present)."""
    with contextlib.suppress(ImportError, AttributeError):
        fn = getattr(
            importlib.import_module("dualsense_bridge.doctor.report_export"),
            "build_doctor_export_bundle", None,
        )
        if callable(fn):
            res: dict[str, object] = fn(
                report, app_version=app_version, os_build=int(getattr(report, "os_build", 0)))
            return res
    lines = [
        f"# DS5SenseLink System Doctor (v{app_version})", "",
        f"- **Windows Build:** `{getattr(report, 'os_build', 0)}`",
        f"- **Warnings:** `{getattr(report, 'warning_count', 0)}` | "
        f"**Errors:** `{getattr(report, 'error_count', 0)}`",
        "", "| Level | Check | Summary |", "|---|---|---|",
    ]
    for item in getattr(report, "items", ()):
        lvl = str(getattr(item, "level", "info")).upper()
        code = _scrub_pii(str(getattr(item, "code", "")))
        summ = _scrub_pii(str(getattr(item, "summary", ""))).replace("|", "/")
        lines.append(f"| `{lvl}` | `{code}` | {summ} |")
    return {
        "markdown": "\n".join(lines) + "\n",
        "json": report.to_dict() if hasattr(report, "to_dict") else {},
        "generated_at": round(time.time(), 3),
    }
def _trigger_guided_settings_action(action: str, open_url: Callable[[str], Any]) -> None:
    with contextlib.suppress(ImportError, AttributeError):
        act_mod = importlib.import_module("dualsense_bridge.doctor.actions")
        fn = getattr(act_mod, "execute_doctor_action", None)
        if callable(fn):
            fn(action)
            return
    if (uri := _MS_SETTINGS_URIS.get(action)) is not None:
        with contextlib.suppress(Exception):
            open_url(uri)
def _copy_doctor_markdown_to_clipboard(
    *, own_dsx_port: int | None = None, catalog_games: Sequence[Any] | None = None,
    dongle_telemetry: Any | None = None, notify: Callable[..., Any] | None = None,
) -> bool:
    from dualsense_bridge import __version__
    from dualsense_bridge.core._runtime._win32_clipboard import copy_text_to_clipboard
    from dualsense_bridge.doctor import run_diagnostics
    diag_kw: dict[str, Any] = {
        k: v for k, v in (("own_dsx_port", own_dsx_port), ("catalog_games", catalog_games),
                          ("dongle_telemetry", dongle_telemetry)) if v is not None
    }
    report = run_diagnostics(**diag_kw)
    md = str(format_doctor_markdown_bundle(report, app_version=__version__).get("markdown", ""))
    copied = copy_text_to_clipboard(md)
    if copied and notify is not None:
        with contextlib.suppress(Exception):
            notify("Отчёт System Doctor скопирован",
                   "Zero-PII Markdown-отчёт диагностики помещён в буфер обмена.", level="info")
    return copied
def _validate_autostart_port(port: object) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid --port {port}: use 1..65535 (not {_RESERVED_USBIP_PORT}).")
    if port == _RESERVED_USBIP_PORT:
        raise ValueError(f"Port {_RESERVED_USBIP_PORT} is reserved for local USB/IP.")
    return port
def run_autostart_cli(action: str, *, port: int = 8765, as_json: bool = False) -> int:
    """Execute `dualsense-bridge autostart status|on|off` (T1-WIN-04, read-only audit)."""
    from dualsense_bridge.core._runtime import _easy_preset as _ep
    if action not in ("status", "on", "off"):
        err(f"ERROR: Unsupported autostart action: {clean_cli_text(str(action))!r}")
        return 2
    try:
        valid_port = _validate_autostart_port(port)
        if action in ("on", "off") and sys.platform != "win32":
            err("ERROR: Autostart modification is only supported on Windows.")
            return 1
        mutated: bool | None = (
            bool(_ep.set_autostart_enabled(action == "on", port=valid_port))
            if action in ("on", "off") else None
        )
        audit = _ep.get_autostart_audit()
    except ValueError as exc:
        err(f"ERROR: {clean_cli_text(str(exc))}")
        return 2
    except (OSError, RuntimeError) as exc:
        err(f"ERROR: Autostart command failed: {clean_cli_text(str(exc))}")
        return 1
    if action == "on" and (mutated is not True or not bool(audit.get("enabled"))):
        err("ERROR: Failed to enable Windows autostart (registry update failed).")
        return 1
    if action == "off" and (mutated is True or bool(audit.get("enabled"))):
        err("ERROR: Failed to disable Windows autostart (registry entry still present).")
        return 1
    if as_json:
        safe_print(json.dumps(audit, indent=2, ensure_ascii=True))
    else:
        state = "ON" if audit.get("enabled") else "OFF"
        tm_flag = " (disabled in Task Manager)" if audit.get("disabled_in_task_manager") else ""
        stale = " (stale path)" if audit.get("stale_path") else ""
        safe_print(f"Autostart: {state}{tm_flag}{stale} | port={audit.get('port')}")
    return 0
def start_power_events_watcher(engine: DualSenseWorkbenchEngine) -> Any:
    """Start zero-HWND Win32 Sleep/Resume watcher for the running engine (T1-WIN-03)."""
    from dualsense_bridge.core._runtime import _power_events as _pe
    watcher = _pe.Win32PowerEventsWatcher(
        on_suspend=lambda: _pe.apply_engine_suspend(engine),
        on_resume=lambda: _pe.apply_engine_resume(engine),
    )
    watcher.start()
    return watcher
def _spawn_tray_bg(
    fn: Callable[[], Any], shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, bg_tasks: set[asyncio.Task[None]],
) -> None:
    if shutdown_event.is_set():
        return
    async def _worker() -> None:
        if not shutdown_event.is_set():
            with contextlib.suppress(Exception):
                await asyncio.to_thread(fn)
    def _spawn() -> None:
        if not shutdown_event.is_set():
            task = loop.create_task(_worker())
            bg_tasks.add(task)
            task.add_done_callback(bg_tasks.discard)
    with contextlib.suppress(RuntimeError):
        loop.call_soon_threadsafe(_spawn)
def _toggle_tray_live_haptics(engine: DualSenseWorkbenchEngine) -> None:
    if engine.get_live_haptics_status().running:
        engine.stop_live_haptics()
        return
    snap = engine.get_snapshot()
    standby = bool(snap.get("is_mock")) and snap.get("explicit_mock") is False
    if standby or not snap.get("connected", True):
        return
    engine.start_live_haptics("auto")
def _toggle_tray_eco(engine: DualSenseWorkbenchEngine) -> None:
    cfg = engine.get_power_guardian_status()["config"]
    pg_on = bool(cfg.get("enabled", True))
    cur = pg_on and bool(cfg.get("auto_eco_throttle_enabled", True))
    patch = (
        {"auto_eco_throttle_enabled": False} if cur
        else ({"auto_eco_throttle_enabled": True} if pg_on
              else {"enabled": True, "auto_eco_throttle_enabled": True})
    )
    engine.update_power_guardian_config(patch)
def _toggle_tray_pause(engine: DualSenseWorkbenchEngine) -> None:
    snap = engine.get_snapshot()
    cur = bool(snap.get("manual_pause", snap.get("arbitration", {}).get("manual_pause", False)))
    engine.set_manual_pause(not cur)
def _cycle_tray_easy_preset(engine: DualSenseWorkbenchEngine) -> None:
    ctrl, cyc = engine.get_easy_controller(), _EASY_PRESET_CYCLE
    cur = str(ctrl.get_state().preset)
    ctrl.apply_preset(cyc[(cyc.index(cur) + 1) % len(cyc) if cur in cyc else 0])
def _toggle_tray_app_window(engine: DualSenseWorkbenchEngine) -> None:
    store = engine.get_easy_prefs_store()
    cur = store.get_desktop_prefs().get("ui_open_mode", "app_window")
    store.save_desktop_prefs(ui_open_mode="browser" if cur == "app_window" else "app_window")
def _toggle_tray_global_hotkeys(engine: DualSenseWorkbenchEngine) -> None:
    store = engine.get_easy_prefs_store()
    cur = bool(store.get_desktop_prefs().get("global_hotkeys_enabled", False))
    store.save_desktop_prefs(global_hotkeys_enabled=not cur)
def make_tray_callbacks(
    engine: DualSenseWorkbenchEngine, url: str, shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, bg_tasks: set[asyncio.Task[None]], *,
    open_url: Callable[[str], Any], open_browser_url: Callable[[str], Any] | None = None,
    on_state_changed: Callable[[], Any] | None = None, own_dsx_port: int | None = None,
    catalog_games: Sequence[Any] | None = None, notify: Callable[..., Any] | None = None,
) -> TrayCallbacks:
    from dualsense_bridge.core.win32_tray import TrayCallbacks
    browser_opener = open_url if open_browser_url is None else open_browser_url
    def _run_bg(fn: Callable[[], Any]) -> None:
        _spawn_tray_bg(fn, shutdown_event, loop, bg_tasks)
    def _run_mut(fn: Callable[[], Any]) -> None:
        def _step() -> None:
            fn()
            if on_state_changed is not None:
                on_state_changed()
        _run_bg(_step)
    def _quit() -> None:
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(shutdown_event.set)
    return TrayCallbacks(
        on_open_ui=lambda: _run_bg(lambda: open_url(f"{url}?mode=simple")),
        on_open_pro=lambda: _run_bg(lambda: open_url(f"{url}?mode=pro")),
        on_open_browser=lambda: _run_bg(lambda: browser_opener(url)),
        on_select_easy_preset=lambda p: _run_mut(
            lambda: engine.get_easy_controller().apply_preset(p)),
        on_cycle_easy_preset=lambda: _run_mut(lambda: _cycle_tray_easy_preset(engine)),
        on_toggle_pause=lambda: _run_mut(lambda: _toggle_tray_pause(engine)),
        on_toggle_live_haptics=lambda: _run_mut(lambda: _toggle_tray_live_haptics(engine)),
        on_toggle_eco=lambda: _run_mut(lambda: _toggle_tray_eco(engine)),
        on_toggle_app_window=lambda: _run_mut(lambda: _toggle_tray_app_window(engine)),
        on_toggle_global_hotkeys=lambda: _run_mut(lambda: _toggle_tray_global_hotkeys(engine)),
        on_disconnect_bt=lambda: _run_mut(engine.disconnect_bluetooth),
        on_copy_doctor_md=lambda: _run_bg(lambda: _copy_doctor_markdown_to_clipboard(
            own_dsx_port=own_dsx_port, catalog_games=catalog_games,
            dongle_telemetry=getattr(engine, "dongle_telemetry", None), notify=notify)),
        on_export_support_bundle=lambda: _run_bg(
            lambda: importlib.import_module("dualsense_bridge.doctor.diag_logging")
            .export_tray_support_bundle()),
        on_open_windows_sound=lambda: _run_bg(
            lambda: _trigger_guided_settings_action("open_windows_sound", browser_opener)),
        on_open_windows_bt=lambda: _run_bg(
            lambda: _trigger_guided_settings_action("open_windows_bluetooth", browser_opener)),
        on_open_windows_startup=lambda: _run_bg(
            lambda: _trigger_guided_settings_action("open_windows_startup", browser_opener)),
        on_quit=_quit)
def _spawn_tray_stop_thread(tray: WindowsTrayController, done_evt: threading.Event | None) -> None:
    def _worker() -> None:
        try:
            with contextlib.suppress(Exception):
                tray.stop()
        finally:
            if done_evt is not None:
                done_evt.set()
    threading.Thread(target=_worker, name="tray-abort-cleanup", daemon=True).start()
async def cleanup_aborted_tray_start(
    tray: WindowsTrayController, start_fut: asyncio.Future[bool]
) -> None:
    if start_fut.done() and (
        start_fut.cancelled() or start_fut.exception() is not None or not start_fut.result()
    ):
        return
    done_evt = threading.Event()
    _spawn_tray_stop_thread(tray, done_evt)
    def _on_late_start(fut: asyncio.Future[bool]) -> None:
        if fut.cancelled() or fut.exception() is not None or not fut.result():
            return
        if hasattr(tray, "_stop_requested") and bool(getattr(tray, "is_running", False)):
            _spawn_tray_stop_thread(tray, None)
    if not start_fut.done():
        start_fut.add_done_callback(_on_late_start)
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(asyncio.to_thread(done_evt.wait, 2.0), timeout=2.2)
    if not start_fut.done():
        cur = asyncio.current_task()
        base_canc = cur.cancelling() if cur is not None else 0
        try:
            await asyncio.wait_for(asyncio.shield(start_fut), timeout=0.5)
        except TimeoutError:
            pass
        except asyncio.CancelledError:
            if cur is not None and cur.cancelling() > base_canc:
                raise
async def start_tray_controller(
    engine: DualSenseWorkbenchEngine, url: str, shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, *, open_url: Callable[[str], Any],
    open_browser_url: Callable[[str], Any] | None = None,
    backend: TrayBackend | None = None,
    own_dsx_port: int | None = None,
    catalog_games: Sequence[Any] | None = None,
) -> TrayBundle:
    from dualsense_bridge.core.win32_tray import WindowsTrayController, build_tray_state
    bg_tasks: set[asyncio.Task[None]] = set()
    tray_ref: list[WindowsTrayController | None] = [None]
    def _push_state() -> None:
        if (t := tray_ref[0]) is not None:
            t.update_state(build_tray_state(engine))
    def _notify(title: str, body: str, **kw: Any) -> bool:
        return bool((t := tray_ref[0]) is not None and t.show_notification(title, body, **kw))
    callbacks = make_tray_callbacks(
        engine, url, shutdown_event, loop, bg_tasks, open_url=open_url,
        open_browser_url=open_browser_url,
        on_state_changed=_push_state, own_dsx_port=own_dsx_port,
        catalog_games=catalog_games, notify=_notify)
    tray = WindowsTrayController(
        callbacks=callbacks, initial_state=build_tray_state(engine), backend=backend)
    tray_ref[0] = tray
    start_fut: asyncio.Future[bool] = loop.run_in_executor(None, tray.start)
    try:
        started = await asyncio.shield(start_fut)
    except BaseException:
        await cleanup_aborted_tray_start(tray, start_fut)
        raise
    if not started:
        reason = _scrub_pii(tray.last_error or "unavailable")
        err(f"WARNING: System tray icon could not start ({reason}).")
        return None, None, bg_tasks
    with contextlib.suppress(Exception):
        engine.get_auto_chains().set_tray_notifier(tray.show_notification)
    return tray, asyncio.create_task(tray_refresh_loop(tray, engine, shutdown_event)), bg_tasks
async def cancel_tasks_deferred(
    tasks: Sequence[asyncio.Task[Any]], cancelled: asyncio.CancelledError | None
) -> asyncio.CancelledError | None:
    cur = asyncio.current_task()
    base_canc = cur.cancelling() if cur is not None else 0
    for task in tasks:
        if not task.done():
            task.cancel()
    for task in tasks:
        if task.done():
            if not task.cancelled() and (exc := task.exception()) is not None:
                err(f"WARNING: Background task failed: {_scrub_pii(str(exc))}")
            continue
        try:
            await task
        except asyncio.CancelledError:
            outer = cur is not None and cur.cancelling() > base_canc
            if not task.cancelled() or outer:
                raise
        except Exception as exc:
            err(f"WARNING: Background task failed: {_scrub_pii(str(exc))}")
    return cancelled
async def _offload_blocking_step(fn: Callable[[], Any]) -> None:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[Any] = loop.run_in_executor(None, fn)
    try:
        await asyncio.shield(fut)
    except asyncio.CancelledError:
        while not fut.done():
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.shield(fut)
        if not fut.cancelled():
            with contextlib.suppress(Exception):
                fut.exception()
        raise
async def cleanup_partial_bind_state_async(
    power_watcher: Any, wrote_runtime: bool | pathlib.Path | None
) -> None:
    if power_watcher is not None or wrote_runtime:
        await _offload_blocking_step(
            lambda: cleanup_partial_bind_state(power_watcher, wrote_runtime)
        )
async def _run_cleanup_step(
    label: str, step_fn: Callable[[], Awaitable[Any]], cancelled: asyncio.CancelledError | None
) -> tuple[bool, asyncio.CancelledError | None]:
    try:
        await step_fn()
        return True, cancelled
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        err(f"WARNING: {label} failed: {_scrub_pii(str(exc))}")
        return False, cancelled
async def _run_cleanup_steps(
    steps: Sequence[tuple[str, Callable[[], Awaitable[Any]]]]
) -> None:
    if not steps:
        return
    label, step_fn = steps[0]
    try:
        await _run_cleanup_step(label, step_fn, None)
    finally:
        await _run_cleanup_steps(steps[1:])
async def _shutdown_engine_and_transport(
    engine: DualSenseWorkbenchEngine | None, transport: ControllerTransport | None
) -> None:
    engine_ok = False
    try:
        if engine is not None:
            engine_ok, _ = await _run_cleanup_step("Engine shutdown", engine.stop, None)
    finally:
        if not engine_ok and transport is not None:
            with contextlib.suppress(Exception):
                await _offload_blocking_step(transport.close)
async def teardown_serve(
    runner: web.AppRunner | None, dsx: DsxUdpServer | None,
    engine: DualSenseWorkbenchEngine | None, transport: ControllerTransport | None,
    *, tray_task: asyncio.Task[None] | None = None, tray: WindowsTrayController | None = None,
    tray_bg_tasks: set[asyncio.Task[None]] | None = None, power_watcher: Any = None,
) -> None:
    pending: list[asyncio.Task[Any]] = [t for t in (tray_task,) if t is not None]
    if tray_bg_tasks:
        pending.extend(list(tray_bg_tasks))
    steps: list[tuple[str, Callable[[], Awaitable[Any]]]] = []
    if power_watcher is not None:
        pw_ref = power_watcher
        steps.append(("Power watcher shutdown", lambda: _offload_blocking_step(pw_ref.stop)))
    if tray is not None:
        tray_ref = tray
        steps.append(("Tray shutdown", lambda: _offload_blocking_step(tray_ref.stop)))
    if runner is not None:
        steps.append(("Web runner cleanup", runner.cleanup))
    if dsx is not None:
        steps.append(("DSX UDP shutdown", dsx.stop))
    try:
        await cancel_tasks_deferred(pending, None)
    finally:
        if engine is not None and tray is not None:
            with contextlib.suppress(Exception):
                engine.get_auto_chains().set_tray_notifier(None)
        try:
            await _run_cleanup_steps(steps)
        finally:
            await _shutdown_engine_and_transport(engine, transport)
def uncancel_current_task() -> None:
    cur = asyncio.current_task()
    while cur is not None and cur.cancelling() > 0:
        cur.uncancel()
async def cleanup_partial_tray_bundle(
    engine: DualSenseWorkbenchEngine, tb: TrayBundle
) -> None:
    tray, tray_task, tray_bg = tb
    pending: list[asyncio.Task[Any]] = [t for t in (tray_task,) if t is not None]
    if tray_bg:
        pending.extend(list(tray_bg))
    try:
        if pending:
            await cancel_tasks_deferred(pending, None)
    finally:
        if tray is not None:
            with contextlib.suppress(Exception):
                engine.get_auto_chains().set_tray_notifier(None)
            with contextlib.suppress(Exception):
                await _offload_blocking_step(tray.stop)
def verify_bound_sockets(
    site: web.TCPSite, requested_port: int, *, resolve_port: Callable[[web.TCPSite, int], int],
    host_err_cls: type[Exception], port_err_cls: type[Exception],
) -> int:
    """Verify every bound socket is loopback-only, uniform-port, and never port 3240."""
    import ipaddress
    bound_ports: set[int] = set()
    for sock in getattr(getattr(site, "_server", None), "sockets", None) or ():
        sn: object = sock.getsockname()
        if not isinstance(sn, tuple) or len(sn) < 2:
            continue
        raw_ip = str(sn[0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise host_err_cls(f"Unparseable bound socket host: {raw_ip!r}") from exc
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if not addr.is_loopback:
            raise host_err_cls(f"Refusing non-loopback bound address {raw_ip!r}.")
        if isinstance(sn[1], int):
            if sn[1] == _RESERVED_USBIP_PORT:
                raise port_err_cls(f"Bound TCP port {_RESERVED_USBIP_PORT} is reserved.")
            bound_ports.add(sn[1])
    if len(bound_ports) > 1:
        raise port_err_cls(f"Dual-stack socket bound mismatched ports: {sorted(bound_ports)}")
    return resolve_port(site, requested_port)
async def start_serve_sites(
    runner: web.AppRunner, host: str, port: int, *, verify_fn: Callable[[web.TCPSite, int], int]
) -> int:
    from aiohttp import web
    if host == "localhost" and port == 0:
        v4_site = web.TCPSite(runner, host="127.0.0.1", port=0)
        await v4_site.start()
        bound = verify_fn(v4_site, 0)
        with contextlib.suppress(OSError):
            v6_site = web.TCPSite(runner, host="::1", port=bound)
            await v6_site.start()
            verify_fn(v6_site, bound)
        return bound
    site = web.TCPSite(runner, host=host, port=port)
    await site.start()
    return verify_fn(site, port)
