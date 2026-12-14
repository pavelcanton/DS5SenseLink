"""Wave 6 Gate 2 branch coverage hardening tests: CLI runtime, tray, doctor & web routes."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import http.client
import importlib
import io
import os
import pathlib
import stat
import sys
import threading
import zipfile
import zlib
from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any, TypeVar

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

import dualsense_bridge.audio as _audio_pkg
import dualsense_bridge.core as _core_pkg
import dualsense_bridge.web as _web_pkg
from dualsense_bridge import _cli_runtime
from dualsense_bridge.core._runtime import _easy_preset as _ep
from dualsense_bridge.core._runtime import _fs_guard as _fg
from dualsense_bridge.core._runtime import _power_events as _pe
from dualsense_bridge.core._runtime import _tray_icon as _ti
from dualsense_bridge.core._runtime import _win32_clipboard as _clip
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import TriggerConfigModel
from dualsense_bridge.core.recipes import encode_triggers_recipe
from dualsense_bridge.core.win32_tray import NullTrayBackend, TrayState
from dualsense_bridge.core.win32_tray import build_tray_state as _build_tray_state
from dualsense_bridge.doctor import actions as _doc_actions
from dualsense_bridge.doctor import report_export as _doc_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _client_discovery as _cd
from dualsense_bridge.web import routes_catalog as _rc
from dualsense_bridge.web import routes_features as _rf
from dualsense_bridge.web import routes_mods as _rm
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER
from dualsense_bridge.web.server import create_web_app

_T = TypeVar("_T")


class _FakeFunc:
    """Minimal ctypes function stand-in recording argtypes/restype and calls."""

    def __init__(self, impl: Callable[..., Any]) -> None:
        self.argtypes: Any = None
        self.restype: Any = None
        self.calls: list[tuple[Any, ...]] = []
        self._impl = impl

    def __call__(self, *args: Any) -> Any:
        self.calls.append(args)
        return self._impl(*args)


def _cparam_obj(cparam: Any) -> Any:
    return getattr(cparam, "_obj", cparam)


def _rec(log: list[Any], item: Any, ret: _T) -> _T:
    log.append(item)
    return ret


# =============================================================================
# 6. _cli_runtime.py
# =============================================================================


@allow_mock("WAIVER-070")
@pytest.mark.unit
def test_cli_runtime_safe_print_console_attach_and_toolhelp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed_buf = io.StringIO()
    closed_buf.close()
    _cli_runtime.safe_print("noop", file=closed_buf)

    class _AsciiStream:
        closed = False
        encoding = "ascii"

        def __init__(self, *, fail_retry: bool = False, always_oserror: bool = False) -> None:
            self.written: list[str] = []
            self._fail_retry = fail_retry
            self._always_oserror = always_oserror

        def write(self, text: str) -> int:
            if self._always_oserror:
                raise OSError("broken pipe")
            if any(ord(c) > 127 for c in text):
                raise UnicodeEncodeError("ascii", text, 0, 1, "not ascii")
            if self._fail_retry:
                raise OSError("retry pipe broken")
            self.written.append(text)
            return len(text)

        def flush(self) -> None:
            return None

    s_ok = _AsciiStream()
    _cli_runtime.safe_print("Hello \u2603", file=s_ok, flush=True)
    assert any("?" in part for part in s_ok.written)

    _cli_runtime.safe_print("Hello \u2603", file=_AsciiStream(fail_retry=True))
    _cli_runtime.safe_print("plain", file=_AsciiStream(always_oserror=True))

    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    assert _cli_runtime._bind_console_kernel32() is None

    k32_stub = SimpleNamespace(
        AttachConsole=_FakeFunc(lambda _pid: 1),
        CreateToolhelp32Snapshot=_FakeFunc(lambda _f, _p: 0),
        Process32FirstW=_FakeFunc(lambda _s, _e: 0),
        Process32NextW=_FakeFunc(lambda _s, _e: 0),
        CloseHandle=_FakeFunc(lambda _h: 1),
    )
    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: k32_stub, raising=False)
    assert _cli_runtime._bind_console_kernel32() is k32_stub

    assert _cli_runtime._list_ancestor_pids_win32(object(), 100) == ()
    assert _cli_runtime._list_ancestor_pids_win32(k32_stub, 100) == ()

    def _make_snap_k32(pairs: list[tuple[int, int]], *, close_err: bool = False) -> Any:
        idx = [0]

        def _fill(entry_ptr: Any) -> int:
            if idx[0] >= len(pairs):
                return 0
            pid, ppid = pairs[idx[0]]
            idx[0] += 1
            obj = _cparam_obj(entry_ptr)
            obj.th32ProcessID = pid
            obj.th32ParentProcessID = ppid
            return 1

        def _close(_h: Any) -> int:
            if close_err:
                raise OSError("close failed")
            return 1

        return SimpleNamespace(
            CreateToolhelp32Snapshot=lambda _f, _p: 0x55,
            Process32FirstW=lambda _s, e: _fill(e),
            Process32NextW=lambda _s, e: _fill(e),
            CloseHandle=_close,
        )

    chain_k32 = _make_snap_k32([(100, 200), (200, 300), (300, 400), (400, 500)], close_err=True)
    assert _cli_runtime._list_ancestor_pids_win32(chain_k32, 100, max_depth=3) == (200, 300, 400)

    cycle_k32 = _make_snap_k32([(10, 20), (20, 10)])
    assert _cli_runtime._list_ancestor_pids_win32(cycle_k32, 10, max_depth=3) == (20,)

    assert (
        _cli_runtime.attach_parent_console_if_cli(["doctor"], _frozen=False, _platform="win32")
        is False
    )
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["doctor"], double_clicked=True, _frozen=True, _platform="win32"
        )
        is False
    )

    opened_targets: list[str] = []

    def _fake_opener(path: str, *_a: Any, **_kw: Any) -> io.StringIO:
        opened_targets.append(path)
        return io.StringIO()

    # _bind_devnull_streams when both streams already valid -> no-op
    good_out = SimpleNamespace(fileno=lambda: 1, closed=False)
    monkeypatch.setattr(sys, "stdout", good_out)
    monkeypatch.setattr(sys, "stderr", good_out)
    _cli_runtime._bind_devnull_streams(_fake_opener)
    assert opened_targets == []

    # stdout valid + stderr None + no parent console -> binds stderr to devnull
    monkeypatch.setattr(sys, "stderr", None)
    no_con_k32 = SimpleNamespace(AttachConsole=lambda _p: 0)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["doctor"],
            _frozen=True,
            _platform="win32",
            _kernel32=no_con_k32,
            _opener=_fake_opener,
        )
        is False
    )
    assert opened_targets[-1] == os.devnull

    # Direct parent AttachConsole(-1) succeeds with valid stderr (160 & 193->197)
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", good_out)
    direct_k32 = SimpleNamespace(AttachConsole=lambda p: 1 if p == -1 else 0)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["doctor"],
            _frozen=True,
            _platform="win32",
            _kernel32=direct_k32,
            _opener=_fake_opener,
            _pid=100,
        )
        is True
    )
    assert opened_targets[-1] == "CONOUT$"

    # Ancestor attach succeeds (162) & fails (164)
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    attach_calls: list[int] = []
    anc_k32 = _make_snap_k32([(100, 200)])
    anc_k32.AttachConsole = lambda p: _rec(attach_calls, p, 1 if p == 200 else 0)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["doctor"],
            _frozen=True,
            _platform="win32",
            _kernel32=anc_k32,
            _opener=_fake_opener,
            _pid=100,
        )
        is True
    )
    assert attach_calls == [-1, 200]
    assert opened_targets[-2:] == ["CONOUT$", "CONOUT$"]

    fail_anc = _make_snap_k32([(100, 200)])
    fail_anc.AttachConsole = lambda _p: 0
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["doctor"],
            _frozen=True,
            _platform="win32",
            _kernel32=fail_anc,
            _opener=_fake_opener,
            _pid=100,
        )
        is False
    )

    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    err_k32 = SimpleNamespace(
        AttachConsole=lambda _p: (_ for _ in ()).throw(OSError("no console"))
    )
    assert (
        _cli_runtime.attach_parent_console_if_cli(
            ["doctor"],
            _frozen=True,
            _platform="win32",
            _kernel32=err_k32,
            _opener=_fake_opener,
            _pid=100,
        )
        is False
    )
    assert opened_targets[-2:] == [os.devnull, os.devnull]


@allow_mock("WAIVER-070")
@pytest.mark.unit
def test_cli_runtime_probe_double_click_error_dialog_and_mutex(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    assert _cli_runtime.probe_existing_bridge_instance("0.0.0.0", 8765) is False
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", True) is False
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", 0) is False

    class _FakeResp:
        def __init__(self, status: int, body: bytes) -> None:
            self.status = status
            self._body = body

        def read(self, n: int = -1) -> bytes:
            return self._body[:n] if n >= 0 else self._body

    @allow_mock("WAIVER-070")
    def _patch_http(resp: _FakeResp | Exception, *, ctor_err: bool = False) -> None:
        class _FakeConn:
            def __init__(self, _h: str, _p: int, timeout: float = 1.5) -> None:
                _ = timeout
                if ctor_err:
                    raise OSError("connect ctor fail")
                self.closed = False

            def request(self, *_a: Any, **_kw: Any) -> None:
                if isinstance(resp, Exception):
                    raise resp

            def getresponse(self) -> _FakeResp:
                assert isinstance(resp, _FakeResp)
                return resp

            def close(self) -> None:
                self.closed = True

        monkeypatch.setattr(http.client, "HTTPConnection", _FakeConn)

    _patch_http(_FakeResp(200, b"{}"), ctor_err=True)
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", 8765) is False

    _patch_http(_FakeResp(500, b"{}"))
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", 8765) is False

    _patch_http(_FakeResp(200, b"x" * (_cli_runtime._MAX_PROBE_BYTES + 10)))
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", 8765) is False

    _patch_http(http.client.HTTPException("bad http"))
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", 8765) is False

    _patch_http(_FakeResp(200, b'{"ok": false}'))
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", 8765) is False

    _patch_http(_FakeResp(200, b'{"ok": true, "data": {"arbitration": {}}}'))
    assert _cli_runtime.probe_existing_bridge_instance("127.0.0.1", 8765) is True

    urls: list[str] = []
    assert (
        _cli_runtime.handle_double_click_serve_error(
            ValueError("not os"), "127.0.0.1", 8765, open_browser=True, open_url=urls.append
        )
        is False
    )
    assert (
        _cli_runtime.handle_double_click_serve_error(
            OSError("in use"), "::1", 8765, open_browser=True, open_url=urls.append
        )
        is True
    )
    assert urls == ["http://[::1]:8765"]
    assert (
        _cli_runtime.handle_double_click_serve_error(
            OSError("in use"), "127.0.0.1", 8765, open_browser=False, open_url=urls.append
        )
        is True
    )

    assert _cli_runtime.show_windows_error_dialog("err", _platform="linux") is False
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    assert _cli_runtime.show_windows_error_dialog("err", _platform="win32") is False

    shown: list[tuple[str, str]] = []
    fake_u32 = SimpleNamespace(
        MessageBoxW=_FakeFunc(lambda _h, m, t, _f: _rec(shown, (m, t), 1))
    )
    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: fake_u32, raising=False)
    ok_dlg = _cli_runtime.show_windows_error_dialog(
        "line1\r\nC:\\Users\\Alice\\x", _platform="win32"
    )
    assert ok_dlg is True and shown and "Alice" not in shown[0][0]

    bad_u32 = SimpleNamespace(MessageBoxW=lambda *_a: (_ for _ in ()).throw(OSError("mb fail")))
    assert (
        _cli_runtime.show_windows_error_dialog("err", _user32=bad_u32, _platform="win32") is False
    )

    errs: list[str] = []
    _cli_runtime.notify_double_click_failure("m", no_pause=True, frozen=False, err_fn=errs.append)
    assert errs == []

    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda: (_ for _ in ()).throw(EOFError()))
    _cli_runtime.notify_double_click_failure("m", no_pause=False, frozen=False, err_fn=errs.append)
    assert len(errs) == 1

    bad_tty = SimpleNamespace(isatty=lambda: (_ for _ in ()).throw(ValueError()))
    monkeypatch.setattr(sys, "stdin", bad_tty)
    assert _cli_runtime._is_interactive_tty(sys.stdin) is False

    dialogs: list[str] = []
    monkeypatch.setattr(_cli_runtime, "show_windows_error_dialog", lambda m: _rec(dialogs, m, True))
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "stdin", None)
    monkeypatch.setattr(sys, "stderr", None)
    _cli_runtime.notify_double_click_failure(
        "fatal", no_pause=False, frozen=True, err_fn=errs.append
    )
    assert dialogs == ["fatal"]

    class _BadPath:
        def resolve(self) -> pathlib.Path:
            raise OSError("unresolvable")

        def __str__(self) -> str:
            return "X:\\Fallback"

    bad_p: Any = _BadPath()
    assert _cli_runtime.compute_instance_mutex_name(bad_p).startswith("Local\\DualSenseBridge_v1_")

    assert _cli_runtime.SingleInstanceMutex(data_dir=tmp_path, _platform="linux").acquire() is True
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    assert _cli_runtime.SingleInstanceMutex(data_dir=tmp_path, _platform="win32").acquire() is True

    closed_handles: list[Any] = []
    mk_k32 = SimpleNamespace(
        CreateMutexW=_FakeFunc(lambda _sa, _own, _nm: 0x888),
        CloseHandle=_FakeFunc(lambda h: _rec(closed_handles, h, 1)),
    )
    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: mk_k32, raising=False)
    m_ok = _cli_runtime.SingleInstanceMutex(
        data_dir=tmp_path, _get_last_error=lambda: 0, _platform="win32"
    )
    assert m_ok.acquire() is True
    assert m_ok.acquire() is True
    m_ok.release()
    m_ok.release()  # idempotent release when handle already None
    assert closed_handles == [0x888]

    m_dup = _cli_runtime.SingleInstanceMutex(
        data_dir=tmp_path,
        _kernel32=mk_k32,
        _get_last_error=lambda: _cli_runtime._ERROR_ALREADY_EXISTS,
    )
    assert m_dup.acquire() is False
    assert m_dup.already_running is True

    m_null = _cli_runtime.SingleInstanceMutex(
        data_dir=tmp_path,
        _kernel32=SimpleNamespace(CreateMutexW=lambda *_a: 0, CloseHandle=lambda _h: 1),
        _get_last_error=lambda: 0,
    )
    assert m_null.acquire() is True

    m_err = _cli_runtime.SingleInstanceMutex(
        data_dir=tmp_path,
        _kernel32=SimpleNamespace(
            CreateMutexW=lambda *_a: (_ for _ in ()).throw(OSError("cm fail"))
        ),
        _get_last_error=lambda: 0,
    )
    assert m_err.acquire() is True

    monkeypatch.setattr(
        ctypes,
        "WinDLL",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("dll fail")),
        raising=False,
    )
    assert _cli_runtime.SingleInstanceMutex(data_dir=tmp_path, _platform="win32").acquire() is True


@allow_mock("WAIVER-070")
@pytest.mark.unit
def test_cli_runtime_state_file_handoff_autostart_and_doctor_helpers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    assert _cli_runtime.write_runtime_state("0.0.0.0", 8765, data_dir=tmp_path) is None
    assert _cli_runtime.write_runtime_state("127.0.0.1", 3240, data_dir=tmp_path) is None
    assert _cli_runtime.write_runtime_state("127.0.0.1", True, data_dir=tmp_path) is None

    rt_path = _cli_runtime.write_runtime_state("127.0.0.1", 9123, pid=4321, data_dir=tmp_path)
    assert rt_path is not None and rt_path.is_file()
    assert _cli_runtime.read_runtime_state(data_dir=tmp_path) == {
        "host": "127.0.0.1",
        "port": 9123,
        "pid": 4321,
    }

    rt_path.write_text('{"host": "127.0.0.1", "port": 9123, "pid": "bad"}', encoding="utf-8")
    assert _cli_runtime.read_runtime_state(data_dir=tmp_path) == {
        "host": "127.0.0.1",
        "port": 9123,
        "pid": 0,
    }
    rt_path.write_text('{"host": "127.0.0.1", "port": 3240}', encoding="utf-8")
    assert _cli_runtime.read_runtime_state(data_dir=tmp_path) is None
    rt_path.write_text("[1, 2]", encoding="utf-8")
    assert _cli_runtime.read_runtime_state(data_dir=tmp_path) is None
    rt_path.write_text("{broken", encoding="utf-8")
    assert _cli_runtime.read_runtime_state(data_dir=tmp_path) is None

    monkeypatch.setattr(_fg, "is_symlink_or_reparse", lambda _p: True)
    assert _cli_runtime.read_runtime_state(data_dir=tmp_path) is None
    monkeypatch.setattr(_fg, "is_symlink_or_reparse", lambda _p: False)

    _cli_runtime.remove_runtime_state(data_dir=tmp_path)
    _cli_runtime.remove_runtime_state(data_dir=tmp_path)  # missing path no-op
    assert not rt_path.exists()
    assert _cli_runtime.read_runtime_state(data_dir=tmp_path) is None

    monkeypatch.setattr(
        _fg, "atomic_write_text", lambda *_a: (_ for _ in ()).throw(OSError("ro"))
    )
    assert _cli_runtime.write_runtime_state("127.0.0.1", 9123, data_dir=tmp_path) is None
    monkeypatch.undo()

    pw_stopped: list[bool] = []
    removed: list[bool] = []
    monkeypatch.setattr(_cli_runtime, "remove_runtime_state", lambda: removed.append(True))
    _cli_runtime.cleanup_partial_bind_state(
        SimpleNamespace(stop=lambda: pw_stopped.append(True)), True
    )
    _cli_runtime.cleanup_partial_bind_state(None, False)
    assert pw_stopped == [True] and removed == [True]

    _cli_runtime.write_runtime_state("127.0.0.1", 9999, data_dir=tmp_path)
    probed: list[tuple[str, int]] = []

    def _probe_fb(h: str, p: int, **_kw: Any) -> bool:
        probed.append((h, p))
        return p == 8765

    monkeypatch.setattr(_cli_runtime, "probe_existing_bridge_instance", _probe_fb)
    opened_urls: list[str] = []
    assert (
        _cli_runtime.handoff_to_running_instance(
            "::1", 8765, open_browser=True, open_url=opened_urls.append, data_dir=tmp_path
        )
        is True
    )
    assert probed == [("127.0.0.1", 9999), ("::1", 8765)]
    assert opened_urls == ["http://[::1]:8765"]

    # Succeed with open_browser=False (575->579)
    assert (
        _cli_runtime.handoff_to_running_instance(
            "::1", 8765, open_browser=False, open_url=opened_urls.append, data_dir=tmp_path
        )
        is True
    )

    monkeypatch.setattr(_cli_runtime, "probe_existing_bridge_instance", lambda *_a, **_kw: False)
    assert (
        _cli_runtime.handoff_to_running_instance(
            "127.0.0.1", 9999, open_browser=True, open_url=opened_urls.append, data_dir=tmp_path
        )
        is False
    )
    assert (
        _cli_runtime.handoff_to_running_instance(
            "127.0.0.1", 8765, open_browser=False, open_url=opened_urls.append, data_dir=tmp_path
        )
        is False
    )

    # CONCURRENCY-019: port=0 still acquires single-instance mutex scoped to data_dir
    m0, h0 = _cli_runtime.acquire_serve_mutex(
        "127.0.0.1", 0, open_browser=False, open_url=lambda _u: None, data_dir=tmp_path
    )
    try:
        assert m0 is not None and h0 is False
    finally:
        if m0 is not None:
            m0.release()
    monkeypatch.setattr(_cli_runtime.SingleInstanceMutex, "acquire", lambda _s: False)
    monkeypatch.setattr(_cli_runtime, "handoff_to_running_instance", lambda *_a, **_kw: True)
    _m1, handed = _cli_runtime.acquire_serve_mutex(
        "127.0.0.1", 8765, open_browser=False, open_url=lambda _u: None, data_dir=tmp_path
    )
    assert handed is True
    monkeypatch.setattr(_cli_runtime, "handoff_to_running_instance", lambda *_a, **_kw: False)
    _m2, handed2 = _cli_runtime.acquire_serve_mutex(
        "127.0.0.1", 8765, open_browser=False, open_url=lambda _u: None, data_dir=tmp_path
    )
    assert handed2 is False

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="CHK", title="Check", level="warn", summary="A|B", recommendation="Fix"
            ),
        ),
    )
    norm_bundle = _cli_runtime.format_doctor_markdown_bundle(rep)
    assert "DS5SenseLink" in str(norm_bundle["markdown"])

    orig_imp = importlib.import_module
    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda _m: (_ for _ in ()).throw(ImportError("missing")),
    )
    fb_bundle = _cli_runtime.format_doctor_markdown_bundle(rep)
    assert "| `WARN` | `CHK` | A/B |" in str(fb_bundle["markdown"])

    fb_urls: list[str] = []
    _cli_runtime._trigger_guided_settings_action("open_windows_sound", fb_urls.append)
    _cli_runtime._trigger_guided_settings_action("unknown_action", fb_urls.append)
    assert fb_urls == ["ms-settings:sound"]

    monkeypatch.setattr(importlib, "import_module", orig_imp)
    dispatched: list[str] = []
    monkeypatch.setattr(
        _doc_actions, "execute_doctor_action", lambda a: _rec(dispatched, a, {})
    )
    _cli_runtime._trigger_guided_settings_action("open_windows_bluetooth", fb_urls.append)
    assert dispatched == ["open_windows_bluetooth"]

    monkeypatch.setattr("dualsense_bridge.doctor.run_diagnostics", lambda: rep)
    copied: list[str] = []
    monkeypatch.setattr(_clip, "copy_text_to_clipboard", lambda t: _rec(copied, t, True))
    assert _cli_runtime._copy_doctor_markdown_to_clipboard() is True
    assert copied

    calls_as: list[tuple[bool, int]] = []
    as_enabled = [False]

    def _fake_set_autostart(en: bool, port: int = 8765) -> bool:
        calls_as.append((en, port))
        as_enabled[0] = en
        return en

    monkeypatch.setattr(_ep, "set_autostart_enabled", _fake_set_autostart)
    monkeypatch.setattr(
        _ep,
        "get_autostart_audit",
        lambda: {
            "enabled": as_enabled[0],
            "disabled_in_task_manager": True,
            "stale_path": True,
            "port": 8765,
        },
    )
    printed: list[str] = []
    monkeypatch.setattr(_cli_runtime, "safe_print", lambda t, **_kw: printed.append(t))
    assert _cli_runtime.run_autostart_cli("on", port=8765, as_json=False) == 0
    assert _cli_runtime.run_autostart_cli("off", port=8765, as_json=True) == 0
    assert _cli_runtime.run_autostart_cli("status", as_json=False) == 0
    assert _cli_runtime.run_autostart_cli("bogus") == 2
    assert calls_as == [(True, 8765), (False, 8765)]
    assert any("disabled in Task Manager" in line and "stale path" in line for line in printed)

    monkeypatch.setattr(
        _ep, "get_autostart_audit", lambda: (_ for _ in ()).throw(ValueError("bad port"))
    )
    assert _cli_runtime.run_autostart_cli("status") == 2
    monkeypatch.setattr(
        _ep, "get_autostart_audit", lambda: (_ for _ in ()).throw(RuntimeError("reg err"))
    )
    assert _cli_runtime.run_autostart_cli("status") == 1


@allow_mock("WAIVER-070")
@pytest.mark.unit
def test_cli_runtime_tray_lifecycle_callbacks_and_teardown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_eng = SimpleNamespace(
        get_snapshot=lambda: {
            "connected": True,
            "is_mock": False,
            "explicit_mock": False,
            "arbitration": {"connection_mode": "bluetooth", "label": "Game", "yield_active": False},
            "input": {"battery_percent": 10, "battery_status": "discharging"},
            "audio": {"live_haptics": {"running": False}},
            "power_guardian": {"eco_active": True},
        },
        get_power_guardian_status=lambda: {"config": {"auto_eco_throttle_enabled": False}},
        get_easy_controller=lambda: SimpleNamespace(
            get_state=lambda: SimpleNamespace(preset="shooter")
        ),
    )
    ts = _build_tray_state(fake_eng)  # type: ignore[arg-type]
    assert ts.auto_eco_enabled is False and ts.easy_preset == "shooter" and ts.low_battery is True

    # Snapshot with explicit easy dict & auto_eco_throttle_enabled present
    direct_eng = SimpleNamespace(
        get_snapshot=lambda: {
            "connected": True,
            "is_mock": False,
            "explicit_mock": False,
            "arbitration": {"connection_mode": "usb", "label": "Direct", "yield_active": False},
            "input": {"battery_percent": 90, "battery_status": "charging"},
            "audio": {"live_haptics": {"running": True}},
            "power_guardian": {"eco_active": False, "config": {"auto_eco_throttle_enabled": True}},
            "easy": {"preset": "racing"},
        },
    )
    ts2 = _build_tray_state(direct_eng)  # type: ignore[arg-type]
    assert ts2.easy_preset == "racing" and ts2.auto_eco_enabled is True

    actions_log: list[str] = []
    running_flag = [True]
    mock_eng = SimpleNamespace(
        get_live_haptics_status=lambda: SimpleNamespace(running=running_flag[0]),
        stop_live_haptics=lambda: actions_log.append("stop_lh"),
        start_live_haptics=lambda m: actions_log.append(f"start_lh:{m}"),
        get_snapshot=lambda: {
            "is_mock": False,
            "explicit_mock": False,
            "connected": True,
            "manual_pause": False,
        },
        get_power_guardian_status=lambda: {"config": {"auto_eco_throttle_enabled": True}},
        update_power_guardian_config=lambda c: actions_log.append(
            f"eco:{c['auto_eco_throttle_enabled']}"
        ),
        set_manual_pause=lambda v: actions_log.append(f"pause:{v}"),
        get_easy_controller=lambda: SimpleNamespace(
            apply_preset=lambda p: actions_log.append(f"preset:{p}")
        ),
        disconnect_bluetooth=lambda: actions_log.append("disc_bt"),
        get_auto_chains=lambda: SimpleNamespace(
            set_tray_notifier=lambda fn: actions_log.append(f"notifier:{fn is not None}")
        ),
    )
    _cli_runtime._toggle_tray_live_haptics(mock_eng)  # type: ignore[arg-type]
    running_flag[0] = False
    _cli_runtime._toggle_tray_live_haptics(mock_eng)  # type: ignore[arg-type]
    standby_eng = SimpleNamespace(
        get_live_haptics_status=lambda: SimpleNamespace(running=False),
        get_snapshot=lambda: {"is_mock": True, "explicit_mock": False, "connected": True},
        start_live_haptics=lambda _m: actions_log.append("SHOULD_NOT_START"),
    )
    _cli_runtime._toggle_tray_live_haptics(standby_eng)  # type: ignore[arg-type]
    _cli_runtime._toggle_tray_eco(mock_eng)  # type: ignore[arg-type]
    _cli_runtime._toggle_tray_pause(mock_eng)  # type: ignore[arg-type]
    assert actions_log == ["stop_lh", "start_lh:auto", "eco:False", "pause:True"]

    monkeypatch.setattr(_pe.Win32PowerEventsWatcher, "start", lambda _s: True)
    pw = _cli_runtime.start_power_events_watcher(mock_eng)  # type: ignore[arg-type]
    assert isinstance(pw, _pe.Win32PowerEventsWatcher)

    @allow_mock("WAIVER-070")
    async def _run_async() -> None:
        loop = asyncio.get_running_loop()
        shutdown_ev = asyncio.Event()
        bg_tasks: set[asyncio.Task[None]] = set()
        opened: list[str] = []
        monkeypatch.setattr(_cli_runtime, "_copy_doctor_markdown_to_clipboard", lambda: True)
        monkeypatch.setattr(
            _cli_runtime, "_trigger_guided_settings_action", lambda a, _fn: opened.append(a)
        )

        cbs = _cli_runtime.make_tray_callbacks(
            mock_eng,  # type: ignore[arg-type]
            "http://127.0.0.1:8765",
            shutdown_ev,
            loop,
            bg_tasks,
            open_url=opened.append,
        )
        assert cbs.on_open_ui and cbs.on_open_pro and cbs.on_select_easy_preset
        assert cbs.on_toggle_pause and cbs.on_toggle_live_haptics and cbs.on_toggle_eco
        assert cbs.on_disconnect_bt and cbs.on_copy_doctor_md
        assert cbs.on_open_windows_sound and cbs.on_open_windows_bt and cbs.on_open_windows_startup
        assert cbs.on_quit
        cbs.on_open_ui()
        cbs.on_open_pro()
        cbs.on_select_easy_preset("rpg")
        cbs.on_toggle_pause()
        cbs.on_toggle_live_haptics()
        cbs.on_toggle_eco()
        cbs.on_disconnect_bt()
        cbs.on_copy_doctor_md()
        cbs.on_open_windows_sound()
        cbs.on_open_windows_bt()
        cbs.on_open_windows_startup()
        await asyncio.sleep(0.05)
        if bg_tasks:
            await asyncio.gather(*list(bg_tasks), return_exceptions=True)
        cbs.on_quit()
        await asyncio.sleep(0.01)
        assert shutdown_ev.is_set()
        _cli_runtime._spawn_tray_bg(lambda: opened.append("never"), shutdown_ev, loop, bg_tasks)
        assert "never" not in opened

        # tray_refresh_loop ticks once then exits cleanly; also exit when is_running flips False
        refresh_ev = asyncio.Event()
        updates: list[TrayState] = []

        class _FakeTray:
            def __init__(self, *, stop_after_wait: bool = False) -> None:
                self.is_running = True
                self._stop_after_wait = stop_after_wait

            def update_state(self, st: TrayState) -> None:
                updates.append(st)
                refresh_ev.set()

        orig_wait_for = asyncio.wait_for
        first = [True]

        async def _fast_wait_for(coro: Any, *_a: Any, **_kw: Any) -> Any:
            if first[0]:
                first[0] = False
                coro.close()
                raise TimeoutError
            return await orig_wait_for(coro, timeout=0.05)

        monkeypatch.setattr(asyncio, "wait_for", _fast_wait_for)
        await _cli_runtime.tray_refresh_loop(_FakeTray(), fake_eng, refresh_ev)  # type: ignore[arg-type]
        assert len(updates) == 1
        monkeypatch.setattr(asyncio, "wait_for", orig_wait_for)

        # cleanup_aborted_tray_start: pending future & already-done future
        stop_cnt: list[int] = []
        aborted_tray = SimpleNamespace(stop=lambda: stop_cnt.append(1))
        fut: asyncio.Future[bool] = loop.create_future()
        loop.call_later(0.01, fut.set_result, True)
        await _cli_runtime.cleanup_aborted_tray_start(aborted_tray, fut)  # type: ignore[arg-type]
        done_fut: asyncio.Future[bool] = loop.create_future()
        done_fut.set_result(True)
        await _cli_runtime.cleanup_aborted_tray_start(aborted_tray, done_fut)  # type: ignore[arg-type]
        assert stop_cnt == [1, 1]

        class _FailBackend(NullTrayBackend):
            def initialize(self, *_a: Any) -> bool:
                return False

        t_fail, task_fail, _bg = await _cli_runtime.start_tray_controller(
            fake_eng,  # type: ignore[arg-type]
            "http://127.0.0.1:8765",
            asyncio.Event(),
            loop,
            open_url=lambda _u: None,
            backend=_FailBackend(),
        )
        assert t_fail is None and task_fail is None

        # Cancelled during start_tray_controller triggers cleanup_aborted_tray_start (887-889)
        slow_gate = threading.Event()

        class _SlowBackend(NullTrayBackend):
            def initialize(self, state: Any, callbacks: Any, state_getter: Any) -> bool:
                slow_gate.wait(timeout=0.5)
                return super().initialize(state, callbacks, state_getter)

        start_task = asyncio.create_task(
            _cli_runtime.start_tray_controller(
                fake_eng,  # type: ignore[arg-type]
                "http://127.0.0.1:8765",
                asyncio.Event(),
                loop,
                open_url=lambda _u: None,
                backend=_SlowBackend(),
            )
        )
        await asyncio.sleep(0.02)
        start_task.cancel()
        slow_gate.set()
        with pytest.raises(asyncio.CancelledError):
            await start_task

        ev_ok = asyncio.Event()
        tray_ok, task_ok, bg_ok = await _cli_runtime.start_tray_controller(
            fake_eng,  # type: ignore[arg-type]
            "http://127.0.0.1:8765",
            ev_ok,
            loop,
            open_url=lambda _u: None,
            backend=NullTrayBackend(),
        )
        assert tray_ok is not None and task_ok is not None

        async def _ok_now() -> None:
            return None

        async def _fail_now() -> None:
            raise RuntimeError("already failed")

        async def _fail_on_cancel() -> None:
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError as exc:
                raise RuntimeError("cleanup boom") from exc

        t_done_ok = asyncio.create_task(_ok_now())
        t_done_err = asyncio.create_task(_fail_now())
        await asyncio.sleep(0.01)
        t_cancel_err = asyncio.create_task(_fail_on_cancel())
        await asyncio.sleep(0.01)
        await _cli_runtime.cancel_tasks_deferred([t_done_ok, t_done_err, t_cancel_err], None)

        closed_tx: list[bool] = []
        pw_stop: list[bool] = []
        fake_runner = SimpleNamespace(cleanup=lambda: asyncio.sleep(0))

        async def _dsx_fail() -> None:
            raise RuntimeError("dsx err")

        async def _eng_fail() -> None:
            raise RuntimeError("eng err")

        fake_dsx = SimpleNamespace(stop=_dsx_fail)
        fake_eng_td = SimpleNamespace(
            stop=_eng_fail,
            get_auto_chains=lambda: SimpleNamespace(set_tray_notifier=lambda _n: None),
        )
        fake_tx: Any = SimpleNamespace(close=lambda: closed_tx.append(True))
        await _cli_runtime.teardown_serve(
            fake_runner,  # type: ignore[arg-type]
            fake_dsx,  # type: ignore[arg-type]
            fake_eng_td,  # type: ignore[arg-type]
            fake_tx,
            tray_task=task_ok,
            tray=tray_ok,
            tray_bg_tasks=bg_ok,
            power_watcher=SimpleNamespace(stop=lambda: pw_stop.append(True)),
        )
        assert closed_tx == [True] and pw_stop == [True]

        # CONCURRENCY-023: _run_cleanup_step & teardown_serve propagate CancelledError cleanly
        async def _cancel_step() -> None:
            raise asyncio.CancelledError

        with pytest.raises(asyncio.CancelledError):
            await _cli_runtime._run_cleanup_step("step", _cancel_step, None)
        with pytest.raises(asyncio.CancelledError):
            await _cli_runtime.teardown_serve(
                SimpleNamespace(cleanup=_cancel_step),  # type: ignore[arg-type]
                None,
                None,
                None,
            )

    asyncio.run(_run_async())


# =============================================================================
# 7. doctor/actions.py & 8. doctor/report_export.py
# =============================================================================


@allow_mock("WAIVER-070")
@pytest.mark.unit
def test_doctor_actions_all_dispatch_and_error_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="Unsupported doctor action"):
        bad_act: Any = "drop_table"
        _doc_actions.execute_doctor_action(bad_act)

    monkeypatch.setattr(sys, "platform", "linux")
    assert _doc_actions.execute_doctor_action("open_windows_sound")["ok"] is False

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(os, "startfile", None, raising=False)
    assert _doc_actions.execute_doctor_action("open_windows_bluetooth")["ok"] is False

    def _boom_sf(_uri: str) -> None:
        raise OSError("failed at C:\\Users\\Alice\\file")

    monkeypatch.setattr(os, "startfile", _boom_sf, raising=False)
    res_os = _doc_actions.execute_doctor_action("open_windows_startup")
    assert res_os["ok"] is False and "Alice" not in str(res_os["message_ru"])

    launched: list[str] = []
    monkeypatch.setattr(os, "startfile", launched.append, raising=False)
    res_ok = _doc_actions.execute_doctor_action("open_windows_sound")
    assert res_ok["ok"] is True and launched == ["ms-settings:sound"]

    assert (
        _doc_actions.execute_doctor_action("open_steam_game_properties", steam_app_id=None)["ok"]
        is False
    )
    assert (
        _doc_actions.execute_doctor_action("open_steam_game_properties", steam_app_id=0)["ok"]
        is False
    )
    assert (
        _doc_actions.execute_doctor_action("open_steam_game_properties", steam_app_id=99999999)[
            "ok"
        ]
        is False
    )

    obj_entry = SimpleNamespace(steam_app_id=55555, title="")
    res_obj = _doc_actions.execute_doctor_action(
        "open_steam_game_properties", steam_app_id=55555, catalog_games=[obj_entry]
    )
    assert res_obj["ok"] is True and "Steam App 55555" in str(res_obj["message_ru"])

    for action in ("fix_dualsense_mic_gain", "fix_dualsense_haptics_volume"):
        monkeypatch.setattr(
            _doc_actions,
            "set_dualsense_endpoint_volume",
            lambda _d, **_kw: {"ok": True, "changed": True},
        )
        r1 = _doc_actions.execute_doctor_action(action)
        assert r1["ok"] is True and r1["changed"] is True

        monkeypatch.setattr(
            _doc_actions,
            "set_dualsense_endpoint_volume",
            lambda _d, **_kw: {"ok": True, "changed": False},
        )
        r2 = _doc_actions.execute_doctor_action(action)
        assert r2["ok"] is True and r2["changed"] is False

        monkeypatch.setattr(
            _doc_actions,
            "set_dualsense_endpoint_volume",
            lambda _d, **_kw: {"ok": False, "changed": False, "error": "COM unavailable"},
        )
        r3 = _doc_actions.execute_doctor_action(action)
        assert r3["ok"] is False and "COM unavailable" in str(r3["message_ru"])


@pytest.mark.unit
def test_doctor_report_export_sanitization_and_sections() -> None:
    class _SecretTokenBox:
        def get_secret_value(self) -> str:
            return "top-secret-value"

    meta: dict[str, object] = {
        "   ": "skipped",
        "bt_mac": "AA:BB:CC:DD:EE:FF",
        "custom_secret_id": "abc",
        "holder": _SecretTokenBox(),
        "nested": {"token": "xyz", "safe": "ok|pipe\nline"},
        "items_list": ["alpha", _SecretTokenBox()],
    }
    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="OK1", title="Good", level="ok", summary="Fine", recommendation="Ignore"
            ),
            DiagnosticItem(
                code="W1", title="Warn", level="warn", summary="S|1", recommendation="Fix W1"
            ),
            DiagnosticItem(
                code="E1", title="Err", level="error", summary="S\n2", recommendation="Fix E1"
            ),
        ),
    )
    bundle = _doc_export.build_doctor_export_bundle(
        report, app_version="", os_build=True, device_meta=meta
    )
    md = str(bundle["markdown"])
    js = bundle["json"]
    assert isinstance(js, dict)
    assert js["app_version"] == "unknown"
    assert js["os_build"] == 0
    assert "### Device & Telemetry Metadata" in md
    assert "### Recommended Actions" in md
    assert "Fix W1" in md and "Fix E1" in md and "Ignore" not in md
    assert "top-secret-value" not in md and "AA:BB:CC:DD:EE:FF" not in md

    assert _doc_export._render_meta_section({}) == []
    assert _doc_export._render_items_section({"items": "not-a-list"}) == []
    assert "### Diagnostic Checks" in "\n".join(
        _doc_export._render_items_section({"items": ["skip-non-dict"]})
    )


# =============================================================================
# 9. web/routes_catalog.py & 10. web/routes_features.py
# =============================================================================


@contextlib.asynccontextmanager
async def _open_test_server(
    tmp_path: pathlib.Path,
    *,
    extra_app_obj: object | None = None,
) -> AsyncIterator[
    tuple[
        TestClient[Any, Any],
        DualSenseWorkbenchEngine,
        CatalogManager,
        ModInstaller,
        web.Application,
    ]
]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "profiles", os_build=22631)
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "mods")
    inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")
    mgr = CatalogManager(catalogs_dir=tmp_path / "catalog")
    app = create_web_app(
        engine, None, mod_catalog=cat, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr
    )
    if extra_app_obj is not None:
        from dualsense_bridge.web.routes_live import APP_UNKNOWN_TRACKER_KEY

        app[APP_UNKNOWN_TRACKER_KEY] = extra_app_obj
    async with TestClient(TestServer(app)) as client:
        try:
            yield client, engine, mgr, inst, app
        finally:
            await engine.stop()


async def _csrf(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    body = await resp.json()
    return {
        CSRF_TOKEN_HEADER: str(body["data"]["csrf_token"]),
        "Content-Type": "application/json",
    }


@allow_mock("WAIVER-070")
@pytest.mark.integration
def test_routes_catalog_error_and_edge_handlers(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="maximum length"):
        _rc._check_optional_catalog_id({"id": "a" * 65})
    with pytest.raises(ValueError, match="disallowed"):
        _rc._check_optional_catalog_id({"id": "bad\x00id"})
    blank_d: dict[str, Any] = {"id": "   "}
    _rc._check_optional_catalog_id(blank_d)
    assert blank_d["id"] == ""
    with pytest.raises(ValueError, match="must not be null"):
        _rc.validate_profile_dict_strict({"id": "p1", "name": "P1", "left_trigger": None})
    with pytest.raises(ValueError, match="must not be null"):
        _rc.validate_profile_dict_strict({"id": "p1", "name": "P1", "lightbar_rgb": None})

    valid_mod_full: dict[str, Any] = {
        "name": "M",
        "tier": "github_release",
        "category": "Game Mod",
        "games": ["rdr2"],
        "repo": "o/r",
        "version": "1.0",
        "license": "MIT",
        "stars": 1,
        "trust": "community",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/o/r/releases/tags/1.0",
        "page_url": "https://github.com/o/r/releases/tag/1.0",
        "notes": "Test note",
    }
    assert _rc.validate_catalog_mod_dict_strict(dict(valid_mod_full))["games"] == ["rdr2"]

    unignored: list[str] = []

    @allow_mock("WAIVER-070")
    async def _run() -> None:
        watcher = SimpleNamespace(unignore=unignored.append)
        async with _open_test_server(tmp_path, extra_app_obj=watcher) as (
            client,
            engine,
            mgr,
            _inst,
            _app,
        ):
            h = await _csrf(client)

            monkeypatch.setattr(
                mgr, "get_status", lambda: (_ for _ in ()).throw(OSError("disk"))
            )
            assert (await client.get("/api/catalog/status")).status == 503
            monkeypatch.undo()

            r_bad_sync = await client.post("/api/catalog/sync", json={"x": 1}, headers=h)
            assert r_bad_sync.status == 400

            async def _sync_timeout() -> dict[str, Any]:
                raise TimeoutError("slow")

            async def _sync_client_err() -> dict[str, Any]:
                raise aiohttp.ClientError("upstream")

            async def _sync_os_err() -> dict[str, Any]:
                raise OSError("io")

            monkeypatch.setattr(mgr, "sync_from_github", _sync_timeout)
            assert (await client.post("/api/catalog/sync", json={}, headers=h)).status == 504
            monkeypatch.setattr(mgr, "sync_from_github", _sync_client_err)
            assert (await client.post("/api/catalog/sync", json={}, headers=h)).status == 502
            monkeypatch.setattr(mgr, "sync_from_github", _sync_os_err)
            assert (await client.post("/api/catalog/sync", json={}, headers=h)).status == 503

            r_bad_rst = await client.post("/api/catalog/reset", json={"a": 1}, headers=h)
            assert r_bad_rst.status == 400
            monkeypatch.setattr(
                mgr, "reset_synced", lambda: (_ for _ in ()).throw(RuntimeError("rst"))
            )
            assert (await client.post("/api/catalog/reset", json={}, headers=h)).status == 503

            valid_game = {"title": "My Game", "exe_names": ["MyGame.exe"]}
            monkeypatch.setattr(
                mgr, "upsert_user_game", lambda _b: (_ for _ in ()).throw(OSError("io"))
            )
            r_ug = await client.post("/api/catalog/games", json=valid_game, headers=h)
            assert r_ug.status == 503
            assert (await client.delete("/api/catalog/games/no_such_game", headers=h)).status == 404
            assert (await client.delete("/api/catalog/games/bad..id", headers=h)).status == 400
            monkeypatch.setattr(
                mgr, "delete_user_game", lambda _i: (_ for _ in ()).throw(OSError("io"))
            )
            assert (await client.delete("/api/catalog/games/valid_id", headers=h)).status == 503

            monkeypatch.setattr(
                mgr, "upsert_user_mod", lambda _b: (_ for _ in ()).throw(OSError("io"))
            )
            r_um = await client.post("/api/catalog/mods", json=valid_mod_full, headers=h)
            assert r_um.status == 503
            assert (await client.delete("/api/catalog/mods/no_such_mod", headers=h)).status == 404
            assert (await client.delete("/api/catalog/mods/bad..id", headers=h)).status == 400
            monkeypatch.setattr(
                mgr, "delete_user_mod", lambda _i: (_ for _ in ()).throw(OSError("io"))
            )
            assert (await client.delete("/api/catalog/mods/valid_id", headers=h)).status == 503
            monkeypatch.undo()

            r_mis = await client.post(
                "/api/profiles/my_prof", json={"id": "other", "name": "X"}, headers=h
            )
            assert r_mis.status == 400
            r_save = await client.post("/api/profiles/my_prof", json={"name": "My Prof"}, headers=h)
            assert r_save.status == 200
            engine.select_profile("my_prof")

            assert (await client.delete("/api/profiles/my_prof", headers=h)).status == 200
            assert (await client.delete("/api/profiles/nonexistent_prof", headers=h)).status == 404
            assert (await client.delete("/api/profiles/default", headers=h)).status == 409
            assert (await client.delete("/api/profiles/bad!id", headers=h)).status == 400

            monkeypatch.setattr(
                engine, "save_custom_profile", lambda _p: (_ for _ in ()).throw(OSError("io"))
            )
            r_s503 = await client.post(
                "/api/profiles/my_prof", json={"name": "My Prof"}, headers=h
            )
            assert r_s503.status == 503
            monkeypatch.setattr(
                engine._profiles, "delete_custom", lambda _p: (_ for _ in ()).throw(OSError("io"))
            )
            assert (await client.delete("/api/profiles/my_prof", headers=h)).status == 503
            monkeypatch.undo()

            engine.select_profile("fps_shooter")
            r_rb_ok = await client.post("/api/profiles/fps_shooter/reset", json={}, headers=h)
            assert r_rb_ok.status == 200
            r_rb_404 = await client.post("/api/profiles/no_such_prof/reset", json={}, headers=h)
            assert r_rb_404.status == 404
            r_rb_400 = await client.post("/api/profiles/default/reset", json={"x": 1}, headers=h)
            assert r_rb_400.status == 400
            monkeypatch.setattr(
                engine._profiles, "reset_builtin", lambda _p: (_ for _ in ()).throw(OSError("io"))
            )
            r_rb_503 = await client.post("/api/profiles/default/reset", json={}, headers=h)
            assert r_rb_503.status == 503
            monkeypatch.undo()

            r_cl1 = await client.post(
                "/api/profiles/default/clone",
                json={"new_id": "cloned_1", "name": "Cloned"},
                headers=h,
            )
            assert r_cl1.status == 200
            r_cl_dup = await client.post(
                "/api/profiles/default/clone", json={"new_id": "cloned_1"}, headers=h
            )
            assert r_cl_dup.status == 409
            r_cl_404 = await client.post(
                "/api/profiles/missing_src/clone", json={"new_id": "cloned_2"}, headers=h
            )
            assert r_cl_404.status == 404
            r_cl_400 = await client.post(
                "/api/profiles/default/clone", json={"new_id": ""}, headers=h
            )
            assert r_cl_400.status == 400
            monkeypatch.setattr(
                engine._profiles, "clone", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("io"))
            )
            r_cl_503 = await client.post(
                "/api/profiles/default/clone", json={"new_id": "cloned_3"}, headers=h
            )
            assert r_cl_503.status == 503
            monkeypatch.undo()

            assert (await client.get("/api/games/running-candidates?foo=1")).status == 400
            monkeypatch.setattr(
                _rc, "list_running_process_candidates", lambda: (_ for _ in ()).throw(OSError("ps"))
            )
            assert (await client.get("/api/games/running-candidates")).status == 503
            monkeypatch.undo()

            r_m400 = await client.post("/api/mock/mode", json={"enabled": "yes"}, headers=h)
            assert r_m400.status == 400
            r_m200 = await client.post("/api/mock/mode", json={"enabled": True}, headers=h)
            assert r_m200.status == 200
            monkeypatch.setattr(
                engine, "set_explicit_mock", lambda _e: (_ for _ in ()).throw(RuntimeError("hw"))
            )
            r_m409 = await client.post("/api/mock/mode", json={"enabled": True}, headers=h)
            assert r_m409.status == 409
            monkeypatch.setattr(
                engine, "set_explicit_mock", lambda _e: (_ for _ in ()).throw(OSError("io"))
            )
            r_m503 = await client.post("/api/mock/mode", json={"enabled": True}, headers=h)
            assert r_m503.status == 503
            monkeypatch.setattr(type(engine), "is_mock", property(lambda _self: False))
            r_m409_hw = await client.post("/api/mock/mode", json={"enabled": True}, headers=h)
            assert r_m409_hw.status == 409
            monkeypatch.undo()

            r_p400 = await client.post("/api/bridge/pause", json={"paused": "no"}, headers=h)
            assert r_p400.status == 400
            monkeypatch.setattr(
                engine, "set_manual_pause", lambda _p: (_ for _ in ()).throw(OSError("io"))
            )
            r_p503 = await client.post("/api/bridge/pause", json={"paused": True}, headers=h)
            assert r_p503.status == 503
            monkeypatch.undo()

            r_fp400 = await client.post(
                "/api/easy/feel-playground", json={"sensation": "invalid"}, headers=h
            )
            assert r_fp400.status == 400
            monkeypatch.setattr(
                engine.get_easy_controller(),
                "run_feel_playground",
                lambda _s: (_ for _ in ()).throw(OSError("io")),
            )
            r_fp503 = await client.post(
                "/api/easy/feel-playground", json={"sensation": "bow_ramp"}, headers=h
            )
            assert r_fp503.status == 503
            monkeypatch.undo()

            r_ign = await client.delete("/api/easy/ignored-apps/demo.exe", headers=h)
            assert r_ign.status == 200 and unignored == ["demo.exe"]

            monkeypatch.setattr(
                engine.get_easy_prefs_store(),
                "remove_ignored_exe",
                lambda _e: (_ for _ in ()).throw(ValueError("bad exe")),
            )
            assert (await client.delete("/api/easy/ignored-apps/demo.exe", headers=h)).status == 400
            monkeypatch.setattr(
                engine.get_easy_prefs_store(),
                "remove_ignored_exe",
                lambda _e: (_ for _ in ()).throw(OSError("io")),
            )
            assert (await client.delete("/api/easy/ignored-apps/demo.exe", headers=h)).status == 503

    asyncio.run(_run())


@allow_mock("WAIVER-070")
@pytest.mark.integration
def test_routes_features_error_and_edge_handlers(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert _rf._host_os_build() == 0
    monkeypatch.setattr(sys, "platform", "win32")
    assert isinstance(_rf._host_os_build(), int)

    with pytest.raises(ValueError, match="Provide either profile_id"):
        bad_req: Any = SimpleNamespace(left_trigger=None, right_trigger=None)
        _rf._encode_inline_request(bad_req)

    # _running_dsx_port with running DsxUdpServer stub (497)
    class _RunningDsx(DsxUdpServer):
        @property
        def is_running(self) -> bool:
            return True

        @property
        def bound_port(self) -> int:
            return 6969

    from dualsense_bridge.web.routes_live import APP_DSX_KEY

    dummy_app = web.Application()
    dummy_app[APP_DSX_KEY] = _RunningDsx.__new__(_RunningDsx)
    assert _rf._running_dsx_port(dummy_app) == 6969

    @allow_mock("WAIVER-070")
    async def _run() -> None:
        async with _open_test_server(tmp_path) as (client, engine, _mgr, inst, app):
            h = await _csrf(client)

            r_e404 = await client.post(
                "/api/profiles/export-recipe", json={"profile_id": "missing_id"}, headers=h
            )
            assert r_e404.status == 404
            monkeypatch.setattr(
                engine, "list_profiles", lambda: (_ for _ in ()).throw(OSError("io"))
            )
            r_e503 = await client.post(
                "/api/profiles/export-recipe", json={"profile_id": "default"}, headers=h
            )
            assert r_e503.status == 503
            monkeypatch.undo()

            valid_code = encode_triggers_recipe(
                TriggerConfigModel(mode="off"), TriggerConfigModel(mode="off")
            )
            monkeypatch.setattr(
                engine, "save_custom_profile", lambda _p: (_ for _ in ()).throw(ValueError("bad"))
            )
            r_i400 = await client.post(
                "/api/profiles/import-recipe",
                json={"code": valid_code, "save_as_profile_id": "imp_1"},
                headers=h,
            )
            assert r_i400.status == 400
            monkeypatch.setattr(
                engine, "save_custom_profile", lambda _p: (_ for _ in ()).throw(OSError("io"))
            )
            r_i503 = await client.post(
                "/api/profiles/import-recipe",
                json={"code": valid_code, "save_as_profile_id": "imp_1"},
                headers=h,
            )
            assert r_i503.status == 503
            monkeypatch.undo()

            monkeypatch.setattr(
                engine,
                "run_channel_test",
                lambda *_a, **_kw: {"ok": False, "reason": "C:\\Users\\Alice\\x"},
            )
            r_ct = await client.post(
                "/api/audio/channel-test", json={"target": "vcm_left"}, headers=h
            )
            assert r_ct.status == 200 and "Alice" not in str((await r_ct.json())["data"]["reason"])
            monkeypatch.setattr(
                engine, "run_channel_test", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("io"))
            )
            r_ct503 = await client.post(
                "/api/audio/channel-test", json={"target": "vcm_left"}, headers=h
            )
            assert r_ct503.status == 503
            monkeypatch.undo()

            monkeypatch.setattr(
                engine,
                "update_audio_trigger_config",
                lambda _p: (_ for _ in ()).throw(OSError("io")),
            )
            r_at503 = await client.post("/api/audio-trigger", json={"enabled": True}, headers=h)
            assert r_at503.status == 503
            monkeypatch.setattr(
                engine,
                "evaluate_audio_trigger_sample",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError("io")),
            )
            r_att503 = await client.post(
                "/api/audio-trigger/test", json={"rms": 0.5, "peak": 0.8}, headers=h
            )
            assert r_att503.status == 503
            r_att400 = await client.post(
                "/api/audio-trigger/test", json={"rms": 0.9, "peak": 0.5}, headers=h
            )
            assert r_att400.status == 400
            monkeypatch.undo()

            assert (await client.get("/api/doctor/export?extra=1")).status == 400
            r_dup_fmt = await client.get("/api/doctor/export?format=json&format=markdown")
            assert r_dup_fmt.status == 400
            assert (await client.get("/api/doctor/export?format=xml")).status == 400

            fake_rep = DiagnosticReport(os_build=22631, recommended_usbip_port=3241, items=())
            monkeypatch.setattr(_rf, "run_diagnostics", lambda **_kw: fake_rep)
            r_md = await client.get("/api/doctor/export?format=markdown")
            assert r_md.status == 200 and (await r_md.json())["format"] == "markdown"
            r_js = await client.get("/api/doctor/export?format=json")
            assert r_js.status == 200 and (await r_js.json())["format"] == "json"

            monkeypatch.setattr(
                _rf, "run_diagnostics", lambda **_kw: (_ for _ in ()).throw(OSError("diag"))
            )
            assert (await client.get("/api/doctor/export")).status == 503
            monkeypatch.undo()

            r_da1 = await client.post(
                "/api/doctor/action", json={"action": "open_steam_game_properties"}, headers=h
            )
            assert r_da1.status == 400
            r_da2 = await client.post(
                "/api/doctor/action",
                json={"action": "open_windows_sound", "steam_app_id": 123},
                headers=h,
            )
            assert r_da2.status == 400
            monkeypatch.setattr(
                _rf,
                "execute_doctor_action",
                lambda *_a, **_kw: {"ok": False, "message_ru": "not found"},
            )
            r_unk = await client.post(
                "/api/doctor/action",
                json={"action": "open_steam_game_properties", "steam_app_id": 99999999},
                headers=h,
            )
            assert r_unk.status == 400
            assert (await r_unk.json())["error_code"] == "UNKNOWN_STEAM_APP_ID"

            monkeypatch.setattr(
                _rf, "execute_doctor_action", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("a"))
            )
            r_da503 = await client.post(
                "/api/doctor/action", json={"action": "open_windows_sound"}, headers=h
            )
            assert r_da503.status == 503
            monkeypatch.setattr(
                _rf,
                "execute_doctor_action",
                lambda act, **_kw: {
                    "ok": True,
                    "action": act,
                    "changed": False,
                    "message_ru": "ok",
                },
            )
            r_da200 = await client.post(
                "/api/doctor/action", json={"action": "open_windows_sound"}, headers=h
            )
            assert r_da200.status == 200
            monkeypatch.undo()

            r_y200 = await client.post(
                "/api/easy/games/cyberpunk_2077/yield", json={"enabled": True}, headers=h
            )
            assert r_y200.status == 200
            r_y400 = await client.post(
                "/api/easy/games/bad..game/yield", json={"enabled": True}, headers=h
            )
            assert r_y400.status == 400
            monkeypatch.setattr(
                engine,
                "toggle_direct_hid_yield_game",
                lambda *_a: (_ for _ in ()).throw(OSError("io")),
            )
            r_y503 = await client.post(
                "/api/easy/games/cyberpunk_2077/yield", json={"enabled": True}, headers=h
            )
            assert r_y503.status == 503
            monkeypatch.undo()

            assert (await client.get("/api/mods/plan?extra=1&mod_id=x")).status == 400
            assert (await client.get("/api/mods/plan")).status == 400
            assert (await client.get("/api/mods/plan?mod_id=a&mod_id=b")).status == 400
            assert (await client.get("/api/mods/plan?mod_id=nonexistent_mod_xyz")).status == 404
            assert (await client.get("/api/mods/plan?mod_id=bad..mod")).status == 400
            monkeypatch.setattr(
                inst, "build_install_plan", lambda *_a: (_ for _ in ()).throw(OSError("io"))
            )
            assert (await client.get("/api/mods/plan?mod_id=valid_mod")).status == 503
            monkeypatch.undo()

            r_pr400 = await client.post("/api/mods/preview", json={"mod_id": "m1"}, headers=h)
            assert r_pr400.status == 400
            game_dir = tmp_path / "MyGameDir"
            game_dir.mkdir()
            monkeypatch.setattr(_rm, "resolve_mod_target_dir", lambda *_a, **_kw: game_dir)
            monkeypatch.setattr(_rf, "validate_safe_game_dir", lambda p, **_kw: p)

            prev_body = {"mod_id": "m1", "target_dir": str(game_dir)}
            monkeypatch.setattr(
                inst,
                "preview_install_overlap",
                lambda *_a: (_ for _ in ()).throw(FileNotFoundError("no zip")),
            )
            assert (await client.post("/api/mods/preview", json=prev_body, headers=h)).status == 404

            monkeypatch.setattr(
                inst,
                "preview_install_overlap",
                lambda *_a: (_ for _ in ()).throw(zlib.error("corrupt")),
            )
            assert (await client.post("/api/mods/preview", json=prev_body, headers=h)).status == 400

            monkeypatch.setattr(
                inst,
                "preview_install_overlap",
                lambda *_a: (_ for _ in ()).throw(zipfile.BadZipFile("bad")),
            )
            assert (await client.post("/api/mods/preview", json=prev_body, headers=h)).status == 400

            monkeypatch.setattr(
                inst,
                "preview_install_overlap",
                lambda *_a: (_ for _ in ()).throw(OSError("disk")),
            )
            assert (await client.post("/api/mods/preview", json=prev_body, headers=h)).status == 503

            monkeypatch.setattr(
                inst,
                "preview_install_overlap",
                lambda *_a: {"new_files": ["a.dll"], "conflicts": []},
            )
            r_prev = await client.post("/api/mods/preview", json=prev_body, headers=h)
            assert r_prev.status == 200
            assert (await r_prev.json())["data"]["target_label"] == "MyGameDir"
            monkeypatch.undo()

            # Rollback clearing yield & not clearing yield (game not in cur_y) & engine=None
            engine.toggle_direct_hid_yield_game("cyberpunk_2077", True)
            monkeypatch.setattr(
                inst, "rollback_game_mods", lambda _g: {"restored": 1, "removed": 0}
            )
            monkeypatch.setattr(_rm, "_collect_installed_yield_games", lambda *_a: set())
            r_rb = await client.post(
                "/api/mods/rollback-game", json={"game_id": "cyberpunk_2077"}, headers=h
            )
            assert r_rb.status == 200 and (await r_rb.json())["yield_cleared"] is True

            r_rb2 = await client.post(
                "/api/mods/rollback-game", json={"game_id": "cyberpunk_2077"}, headers=h
            )
            assert r_rb2.status == 200 and (await r_rb2.json())["yield_cleared"] is False

            app_no_eng = web.Application()
            app_no_eng[_rm.APP_MOD_INSTALLER_KEY] = inst
            rb_ne = _rf._rollback_game_and_clear_yield(app_no_eng, "cyberpunk_2077")
            assert rb_ne["yield_cleared"] is False

            r_rb400 = await client.post(
                "/api/mods/rollback-game", json={"game_id": "bad..id"}, headers=h
            )
            assert r_rb400.status == 400
            monkeypatch.setattr(
                inst, "rollback_game_mods", lambda _g: (_ for _ in ()).throw(OSError("rb"))
            )
            r_rb503 = await client.post(
                "/api/mods/rollback-game", json={"game_id": "cyberpunk_2077"}, headers=h
            )
            assert r_rb503.status == 503

    asyncio.run(_run())


# =============================================================================
# 11. Lazy package __init__.py exports & web/_client_discovery.py edge paths
# =============================================================================


@allow_mock("WAIVER-070")
@pytest.mark.unit
def test_lazy_package_exports_and_client_discovery_edges(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _core_pkg.__getattr__("GameDetector") is not None
    with pytest.raises(AttributeError):
        _core_pkg.__getattr__("NonExistentCoreSymbol")

    assert _audio_pkg.__getattr__("HapticsConfig") is not None
    assert "HapticsConfig" in dir(_audio_pkg)
    with pytest.raises(AttributeError):
        _audio_pkg.__getattr__("NonExistentAudioSymbol")

    assert _web_pkg.__getattr__("create_web_app") is create_web_app
    with pytest.raises(AttributeError):
        _web_pkg.__getattr__("NonExistentWebSymbol")

    # _client_discovery reparse/symlink & runtime.json validation branches
    p = tmp_path / "runtime.json"
    p.write_text('{"host": "127.0.0.1", "port": 8765}', encoding="utf-8")

    monkeypatch.setattr(pathlib.Path, "is_symlink", lambda _s: True)
    assert _cd._is_reparse_or_symlink(p) is True
    assert _cd._has_unsafe_path_component(p) is True
    monkeypatch.undo()

    monkeypatch.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(OSError("stat err")))
    assert _cd._is_reparse_or_symlink(p) is True
    monkeypatch.undo()

    monkeypatch.setattr(
        os, "lstat", lambda _p: SimpleNamespace(st_mode=stat.S_IFLNK, st_reparse_tag=0)
    )
    assert _cd._is_reparse_or_symlink(p) is True
    monkeypatch.setattr(
        os, "lstat", lambda _p: SimpleNamespace(st_mode=stat.S_IFREG, st_reparse_tag=0xA0000003)
    )
    assert _cd._is_reparse_or_symlink(p) is True
    monkeypatch.undo()

    # Non-regular file, invalid JSON, non-dict JSON, invalid host/port
    rt_dir = tmp_path / "dir_case"
    rt_dir.mkdir()
    (rt_dir / "runtime.json").mkdir()
    assert _cd.discover_runtime_endpoint(data_dir=rt_dir) is None

    p.write_text("{invalid", encoding="utf-8")
    assert _cd.discover_runtime_endpoint(data_dir=tmp_path) is None
    p.write_text("[1, 2]", encoding="utf-8")
    assert _cd.discover_runtime_endpoint(data_dir=tmp_path) is None
    p.write_text('{"host": "127.0.0.1", "port": 3240}', encoding="utf-8")
    assert _cd.discover_runtime_endpoint(data_dir=tmp_path) is None



# =============================================================================
# 12. core/_runtime/_tray_icon.py
# =============================================================================


@allow_mock("WAIVER-070")
@pytest.mark.unit
def test_tray_icon_cache_theme_submenu_and_command_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert _ti.detect_taskbar_light_theme() is False

    monkeypatch.setattr(sys, "platform", "win32")
    import winreg

    monkeypatch.setattr(
        winreg, "OpenKey", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("no key"))
    )
    assert _ti.detect_taskbar_light_theme() is False

    # TrayIconCache: CreateIconFromResourceEx error -> ExtractIconExW frozen -> IDI fallback
    cache = _ti.TrayIconCache(icon_size=32)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    u32_err = SimpleNamespace(
        CreateIconFromResourceEx=lambda *_a: (_ for _ in ()).throw(OSError("png fail")),
        LoadIconW=lambda _h, _id: 0xDEAD,
        DestroyIcon=lambda _h: 1,
    )

    def _extract_ok(_exe: str, _idx: int, _lg: Any, sm: Any, _n: int) -> int:
        _cparam_obj(sm).value = 0xCAFE
        return 1

    shell_ok = SimpleNamespace(ExtractIconExW=_extract_ok)
    libs_exe = SimpleNamespace(user32=u32_err, shell32=shell_ok)
    assert cache.get_icon(libs_exe, "usb", light_theme=False) == 0xCAFE
    assert cache.get_icon(libs_exe, "usb", light_theme=False) == 0xCAFE  # cache hit

    # ExtractIconExW missing / raising -> IDI fallback (owned=False)
    assert cache._extract_exe_icon(object()) is None
    shell_err = SimpleNamespace(
        ExtractIconExW=lambda *_a: (_ for _ in ()).throw(OSError("extract fail"))
    )
    assert cache._extract_exe_icon(shell_err) is None
    libs_fb = SimpleNamespace(user32=u32_err, shell32=shell_err)
    assert cache.get_icon(libs_fb, "bt", light_theme=True) == 0xDEAD
    cache.destroy_all(u32_err)

    # _append_submenu: CreatePopupMenu null & AppendMenuW failure destroys leaked submenu
    destroyed: list[int] = []
    u32_null = SimpleNamespace(CreatePopupMenu=lambda: 0)
    _ti._append_submenu(u32_null, 1, "Sub", [])

    u32_fail_attach = SimpleNamespace(
        CreatePopupMenu=lambda: 77,
        AppendMenuW=lambda h, *_a: 1 if h == 77 else 0,
        DestroyMenu=destroyed.append,
    )
    _ti._append_submenu(u32_fail_attach, 1, "Sub", [(0, 10, "Item")])
    assert destroyed == [77]

    # dispatch_tray_command: live haptics blocked when can_live=False & preset selection
    dispatched: list[tuple[str, Any]] = []
    cbs = SimpleNamespace(
        on_toggle_live_haptics=lambda: None,
        on_select_easy_preset=lambda p: p,
    )

    def _safe_rec(label: str, _fn: Any, *args: Any) -> None:
        dispatched.append((label, args))

    _ti.dispatch_tray_command(
        _ti.MENU_TOGGLE_LIVE_HAPTICS, cbs, can_bt=False, can_live=False, safe_call=_safe_rec
    )
    assert dispatched == []
    preset_cmd = next(iter(_ti._EASY_ID_TO_PRESET))
    _ti.dispatch_tray_command(preset_cmd, cbs, can_bt=False, can_live=True, safe_call=_safe_rec)
    assert dispatched and dispatched[0][0] == "on_select_easy_preset"
