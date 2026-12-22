"""Wave 6 Gate 2 branch coverage hardening tests: runtime, power, clipboard & WASAPI/COM."""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import ctypes
import struct
import sys
import threading
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any, TypeVar

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import _com_primitives as _cp
from dualsense_bridge.audio import _wasapi_capture as _wc
from dualsense_bridge.audio import _win32_timer as _wt
from dualsense_bridge.audio import wasapi_com as _wcom
from dualsense_bridge.audio import wasapi_ctypes as _wct
from dualsense_bridge.core._runtime import _power_events as _pe
from dualsense_bridge.core._runtime import _win32_clipboard as _clip
from dualsense_bridge.protocol.calibration import CalibratedImuSample
from dualsense_bridge.protocol.constants import MuteLedMode
from dualsense_bridge.protocol.reports import InputState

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


@contextlib.contextmanager
def _isolated_timer_state() -> Iterator[None]:
    saved = (
        _wt._TIMER_REFCOUNT,
        _wt._TIMER_WINMM_DLL,
        _wt._TIMER_K32_DLL,
        _wt._TIMER_POWER_OPTED_OUT,
        _wt._TIMER_ATEXIT_REGISTERED,
    )
    _wt._TIMER_REFCOUNT = 0
    _wt._TIMER_WINMM_DLL = None
    _wt._TIMER_K32_DLL = None
    _wt._TIMER_POWER_OPTED_OUT = False
    _wt._TIMER_ATEXIT_REGISTERED = True
    try:
        yield
    finally:
        (
            _wt._TIMER_REFCOUNT,
            _wt._TIMER_WINMM_DLL,
            _wt._TIMER_K32_DLL,
            _wt._TIMER_POWER_OPTED_OUT,
            _wt._TIMER_ATEXIT_REGISTERED,
        ) = saved


class _FakeClipboardKernel32:
    """Memory-safe fake kernel32 backing GlobalAlloc/GlobalLock with real ctypes buffers."""

    def __init__(
        self,
        *,
        fail_alloc: bool = False,
        fail_lock: bool = False,
        unlock_error: bool = False,
        free_error: bool = False,
    ) -> None:
        self._buffers: dict[int, ctypes.Array[ctypes.c_char]] = {}
        self._next_handle = 100
        self.freed: list[int] = []
        self.unlocked: list[int] = []
        self._fail_alloc = fail_alloc
        self._fail_lock = fail_lock
        self._unlock_error = unlock_error
        self._free_error = free_error
        self.GlobalAlloc = _FakeFunc(self._alloc)
        self.GlobalLock = _FakeFunc(self._lock)
        self.GlobalUnlock = _FakeFunc(self._unlock)
        self.GlobalFree = _FakeFunc(self._free)

    def _alloc(self, _flags: int, size: int) -> int:
        if self._fail_alloc:
            return 0
        h = self._next_handle
        self._next_handle += 1
        self._buffers[h] = ctypes.create_string_buffer(size)
        return h

    def _lock(self, hmem: int) -> int:
        if self._fail_lock:
            return 0
        return ctypes.addressof(self._buffers[hmem])

    def _unlock(self, hmem: int) -> int:
        self.unlocked.append(hmem)
        if self._unlock_error:
            raise OSError("unlock failed")
        return 1

    def _free(self, hmem: int) -> int:
        self.freed.append(hmem)
        if self._free_error:
            raise OSError("free failed")
        return 0

    def read_utf16(self, hmem: int) -> str:
        return self._buffers[hmem].raw.decode("utf-16-le").rstrip("\x00")


class _FakeClipboardUser32:
    """Fake user32 clipboard DLL covering success, failure, and exception branches."""

    def __init__(
        self,
        *,
        open_ok: bool = True,
        empty_ok: bool = True,
        set_ok: bool = True,
        raise_on_open: BaseException | None = None,
        close_error: bool = False,
    ) -> None:
        self.closed = 0
        self.set_calls: list[tuple[int, Any]] = []
        self._open_ok = open_ok
        self._empty_ok = empty_ok
        self._set_ok = set_ok
        self._raise_on_open = raise_on_open
        self._close_error = close_error
        self.OpenClipboard = _FakeFunc(self._open)
        self.EmptyClipboard = _FakeFunc(self._empty)
        self.SetClipboardData = _FakeFunc(self._set)
        self.CloseClipboard = _FakeFunc(self._close)

    def _open(self, _hwnd: Any) -> int:
        if self._raise_on_open is not None:
            raise self._raise_on_open
        return 1 if self._open_ok else 0

    def _empty(self) -> int:
        return 1 if self._empty_ok else 0

    def _set(self, fmt: int, hmem: Any) -> Any:
        self.set_calls.append((fmt, hmem))
        return hmem if self._set_ok else 0

    def _close(self) -> int:
        self.closed += 1
        if self._close_error:
            raise OSError("close failed")
        return 1


# =============================================================================
# 1. core/_runtime/_win32_clipboard.py
# =============================================================================


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_win32_clipboard_dll_loader_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert _clip._load_clipboard_dlls() is None

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    assert _clip._load_clipboard_dlls() is None

    u32_fake = _FakeClipboardUser32()
    k32_fake = _FakeClipboardKernel32()

    def _fake_windll(name: str, **_kw: Any) -> Any:
        return u32_fake if name == "user32" else k32_fake

    monkeypatch.setattr(ctypes, "WinDLL", _fake_windll, raising=False)
    loaded = _clip._load_clipboard_dlls()
    assert loaded == (u32_fake, k32_fake)
    assert u32_fake.OpenClipboard.argtypes is not None
    assert k32_fake.GlobalFree.restype is ctypes.c_void_p

    def _boom(_name: str, **_kw: Any) -> Any:
        raise OSError("dll unavailable")

    monkeypatch.setattr(ctypes, "WinDLL", _boom, raising=False)
    assert _clip._load_clipboard_dlls() is None

    monkeypatch.setattr(ctypes, "WinDLL", lambda _n, **_kw: object(), raising=False)
    assert _clip._load_clipboard_dlls() is None


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_win32_clipboard_copy_alloc_and_cleanup_branches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(TypeError, match="text must be str"):
        bad_text: Any = 12345
        _clip.copy_text_to_clipboard(bad_text)

    monkeypatch.setattr(_clip, "_load_clipboard_dlls", lambda: None)
    assert _clip.copy_text_to_clipboard("hello") is False

    u32_auto = _FakeClipboardUser32()
    k32_auto = _FakeClipboardKernel32()
    monkeypatch.setattr(_clip, "_load_clipboard_dlls", lambda: (u32_auto, k32_auto))
    oversized = "A" * (_clip._MAX_CLIPBOARD_CHARS + 50)
    assert _clip.copy_text_to_clipboard(oversized) is True
    assert u32_auto.closed == 1
    assert k32_auto.freed == []
    hmem_auto = u32_auto.set_calls[0][1]
    assert len(k32_auto.read_utf16(hmem_auto)) == _clip._MAX_CLIPBOARD_CHARS

    u32_alloc = _FakeClipboardUser32()
    k32_alloc = _FakeClipboardKernel32(fail_alloc=True)
    assert _clip.copy_text_to_clipboard("x", _user32=u32_alloc, _kernel32=k32_alloc) is False
    assert u32_alloc.OpenClipboard.calls == []

    k32_lock = _FakeClipboardKernel32(fail_lock=True, free_error=True)
    assert _clip._alloc_utf16_handle(k32_lock, b"a\x00\x00\x00") is None
    assert len(k32_lock.freed) == 1

    u32_open = _FakeClipboardUser32(open_ok=False)
    k32_open = _FakeClipboardKernel32(unlock_error=True)
    assert _clip.copy_text_to_clipboard("ok", _user32=u32_open, _kernel32=k32_open) is False
    assert u32_open.closed == 0
    assert len(k32_open.freed) == 1

    u32_empty = _FakeClipboardUser32(empty_ok=False)
    k32_empty = _FakeClipboardKernel32()
    assert _clip.copy_text_to_clipboard("ok", _user32=u32_empty, _kernel32=k32_empty) is False
    assert u32_empty.closed == 1
    assert len(k32_empty.freed) == 1

    u32_set = _FakeClipboardUser32(set_ok=False, close_error=True)
    k32_set = _FakeClipboardKernel32()
    assert _clip.copy_text_to_clipboard("ok", _user32=u32_set, _kernel32=k32_set) is False
    assert u32_set.closed == 1
    assert len(k32_set.freed) == 1

    for exc in (OSError("denied"), ctypes.ArgumentError("bad arg")):
        u32_exc = _FakeClipboardUser32(raise_on_open=exc)
        k32_exc = _FakeClipboardKernel32()
        assert _clip.copy_text_to_clipboard("hi", _user32=u32_exc, _kernel32=k32_exc) is False
        assert len(k32_exc.freed) == 1


# =============================================================================
# 2. audio/_win32_timer.py
# =============================================================================


class _FakeWinmm:
    def __init__(self, *, begin_rc: int = 0, end_err: Exception | None = None) -> None:
        self.begins: list[int] = []
        self.ends: list[int] = []
        self._begin_rc = begin_rc
        self._end_err = end_err
        self.timeBeginPeriod = _FakeFunc(self._begin)
        self.timeEndPeriod = _FakeFunc(self._end)

    def _begin(self, ms: int) -> int:
        self.begins.append(ms)
        return self._begin_rc

    def _end(self, ms: int) -> int:
        self.ends.append(ms)
        if self._end_err is not None:
            raise self._end_err
        return 0


class _FakeTimerK32:
    def __init__(self, *, set_info_ok: bool = True, raise_err: Exception | None = None) -> None:
        self.control_masks: list[int] = []
        self._ok = set_info_ok
        self._raise_err = raise_err
        self.GetCurrentProcess = _FakeFunc(lambda: 0x10)
        self.SetProcessInformation = _FakeFunc(self._set_info)

    def _set_info(self, _proc: Any, _cls: int, state_ptr: Any, _size: int) -> int:
        if self._raise_err is not None:
            raise self._raise_err
        st = _cparam_obj(state_ptr)
        self.control_masks.append(int(st.ControlMask))
        return 1 if self._ok else 0


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_win32_timer_ecoqos_refcount_atexit_and_scopes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _isolated_timer_state():
        k32_ok = _FakeTimerK32(set_info_ok=True)
        assert _wt._set_process_timer_throttling(k32_ok, opt_out=True) is True
        assert _wt._set_process_timer_throttling(k32_ok, opt_out=False) is True
        expected_mask = _wt._PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
        assert k32_ok.control_masks == [expected_mask, 0]

        k32_no = _FakeTimerK32(set_info_ok=False)
        assert _wt._set_process_timer_throttling(k32_no, opt_out=True) is False
        assert _wt._set_process_timer_throttling(object(), opt_out=True) is False
        k32_err = _FakeTimerK32(raise_err=OSError("unsupported"))
        assert _wt._set_process_timer_throttling(k32_err, opt_out=True) is False

        monkeypatch.setattr(sys, "platform", "linux")
        assert _wt.acquire_high_res_timer_1ms() is False
        _wt.release_high_res_timer_1ms()
        with _wt._high_res_timer_scope(1) as active_lin:
            assert active_lin is False

        monkeypatch.setattr(sys, "platform", "win32")

        def _fail_loader(_name: str) -> Any:
            raise OSError("missing winmm")

        assert _wt.acquire_high_res_timer_1ms(_dll_loader=_fail_loader) is False
        bad_w = _FakeWinmm(begin_rc=97)
        assert _wt.acquire_high_res_timer_1ms(_dll_loader=lambda _n: bad_w) is False

        winmm_nok32 = _FakeWinmm()

        def _loader_no_k32(name: str) -> Any:
            if name == "winmm":
                return winmm_nok32
            raise OSError("no kernel32")

        assert _wt.acquire_high_res_timer_1ms(_dll_loader=_loader_no_k32) is True
        assert _wt._TIMER_REFCOUNT == 1
        assert _wt._TIMER_POWER_OPTED_OUT is False
        _wt.release_high_res_timer_1ms()
        assert winmm_nok32.ends == [1]

        registered: list[Callable[[], Any]] = []
        monkeypatch.setattr(atexit, "register", registered.append)
        _wt._TIMER_ATEXIT_REGISTERED = False
        winmm_full = _FakeWinmm()
        k32_full = _FakeTimerK32(set_info_ok=True)

        def _loader_full(name: str) -> Any:
            return winmm_full if name == "winmm" else k32_full

        assert _wt.acquire_high_res_timer_1ms(_dll_loader=_loader_full) is True
        assert registered == [_wt._cleanup_high_res_timer_at_exit]
        assert _wt.acquire_high_res_timer_1ms(_dll_loader=_loader_full) is True
        assert _wt._TIMER_REFCOUNT == 2
        assert winmm_full.begins == [1]

        _wt.release_high_res_timer_1ms()
        assert _wt._TIMER_REFCOUNT == 1
        assert winmm_full.ends == []

        _wt.release_high_res_timer_1ms()
        assert _wt._TIMER_REFCOUNT == 0
        assert winmm_full.ends == [1]
        assert k32_full.control_masks == [expected_mask, 0]

        _wt.release_high_res_timer_1ms()
        _wt._cleanup_high_res_timer_at_exit()

        # Teardown with winmm already None covers 81->exit branch
        _wt._TIMER_REFCOUNT = 1
        _wt._TIMER_WINMM_DLL = None
        _wt._cleanup_high_res_timer_at_exit()
        assert _wt._TIMER_REFCOUNT == 0

        winmm_err = _FakeWinmm(end_err=RuntimeError("boom"))

        def _loader_err(name: str) -> Any:
            return winmm_err if name == "winmm" else k32_full

        assert _wt.acquire_high_res_timer_1ms(_dll_loader=_loader_err) is True
        _wt._cleanup_high_res_timer_at_exit()
        assert _wt._TIMER_REFCOUNT == 0
        assert winmm_err.ends == [1]


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_win32_timer_sync_and_context_managers(monkeypatch: pytest.MonkeyPatch) -> None:
    with _isolated_timer_state():
        monkeypatch.setattr(sys, "platform", "win32")
        winmm = _FakeWinmm()
        k32 = _FakeTimerK32()

        def _loader(name: str) -> Any:
            return winmm if name == "winmm" else k32

        monkeypatch.setattr(_wt, "_load_system_dll", _loader)

        with pytest.raises(TypeError, match="requires a boolean"):
            _wt.sync_high_res_timer_1ms()

        assert _wt.sync_high_res_timer_1ms(True, held=True) is True
        assert _wt.sync_high_res_timer_1ms(False, held=False) is False
        assert _wt.sync_high_res_timer_1ms(True, held=False) is True
        assert _wt._TIMER_REFCOUNT == 1
        assert _wt.sync_high_res_timer_1ms(enabled=False) is False
        assert _wt._TIMER_REFCOUNT == 1
        assert _wt.sync_high_res_timer_1ms(False, held=True) is False
        assert _wt._TIMER_REFCOUNT == 0

        with _wt._high_res_timer_scope(1, _dll_loader=_loader) as ok1:
            assert ok1 is True
        assert _wt._TIMER_REFCOUNT == 0

        fail_w = _FakeWinmm(begin_rc=1)
        with _wt._high_res_timer_scope(1, _dll_loader=lambda _n: fail_w) as ok_fail:
            assert ok_fail is False

        w5 = _FakeWinmm(end_err=OSError("end err"))
        with _wt._high_res_timer_scope(5, _dll_loader=lambda _n: w5) as ok5:
            assert ok5 is True
        assert w5.begins == [5] and w5.ends == [5]

        w5_fail = _FakeWinmm(begin_rc=97)
        with _wt._high_res_timer_scope(5, _dll_loader=lambda _n: w5_fail) as ok5_f:
            assert ok5_f is False
        assert w5_fail.ends == []

        def _err_loader(_n: str) -> Any:
            raise OSError("load failed")

        with _wt._high_res_timer_scope(5, _dll_loader=_err_loader) as ok5_err:
            assert ok5_err is False

        with _wt.high_res_timer_scope(False) as pub_f:
            assert pub_f is False
        with _wt.high_res_timer_scope(True, enabled=False) as pub_ov:
            assert pub_ov is False
        with _wt.high_res_timer_scope(5, enabled=False) as pub_int_f:
            assert pub_int_f is False
        with _wt.high_res_timer_scope(True) as pub_t:
            assert pub_t is True
        with _wt.high_res_timer_scope(4) as pub_4:
            assert pub_4 is True


# =============================================================================
# 3. core/_runtime/_power_events.py
# =============================================================================


class _FakePowrProf:
    def __init__(
        self,
        *,
        rc: int = 0,
        handle_val: int = 0x4242,
        reg_err: Exception | None = None,
        unreg_err: Exception | None = None,
        on_register: Callable[[], None] | None = None,
    ) -> None:
        self._rc = rc
        self._handle_val = handle_val
        self._reg_err = reg_err
        self._unreg_err = unreg_err
        self._on_register = on_register
        self.unregistered: list[Any] = []
        self.PowerRegisterSuspendResumeNotification = _FakeFunc(self._reg)
        self.PowerUnregisterSuspendResumeNotification = _FakeFunc(self._unreg)

    def _reg(self, _flags: int, _params: Any, handle_out: Any) -> int:
        if self._on_register is not None:
            self._on_register()
        if self._reg_err is not None:
            raise self._reg_err
        _cparam_obj(handle_out).value = self._handle_val
        return self._rc

    def _unreg(self, handle: Any) -> int:
        self.unregistered.append(handle)
        if self._unreg_err is not None:
            raise self._unreg_err
        return 0


class _FakeWtsApi32:
    def __init__(self, *, ok: bool = True, err: Exception | None = None) -> None:
        self._ok = ok
        self._err = err
        self.WTSRegisterSessionNotification = _FakeFunc(self._reg)
        self.WTSUnRegisterSessionNotification = _FakeFunc(self._unreg)

    def _reg(self, _hwnd: Any, _flags: int) -> int:
        if self._err is not None:
            raise self._err
        return 1 if self._ok else 0

    def _unreg(self, _hwnd: Any) -> int:
        if self._err is not None:
            raise self._err
        return 1 if self._ok else 0


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_power_events_dll_loaders_and_wts_notifications(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert _pe._load_powrprof() is None
    assert _pe._load_wtsapi32() is None

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "WinDLL", None, raising=False)
    assert _pe._load_powrprof() is None
    assert _pe._load_wtsapi32() is None

    pp_fake = _FakePowrProf()
    wts_fake = _FakeWtsApi32()
    monkeypatch.setattr(
        ctypes,
        "WinDLL",
        lambda name, **_kw: pp_fake if name == "powrprof" else wts_fake,
        raising=False,
    )
    assert _pe._load_powrprof() is pp_fake
    assert _pe._load_wtsapi32() is wts_fake

    def _fail_dll(_name: str, **_kw: Any) -> Any:
        raise OSError("missing")

    monkeypatch.setattr(ctypes, "WinDLL", _fail_dll, raising=False)
    assert _pe._load_powrprof() is None
    assert _pe._load_wtsapi32() is None

    assert _pe.register_wts_session_notifications(0) is False
    assert _pe.unregister_wts_session_notifications(0) is False
    assert _pe.register_wts_session_notifications(1234) is False
    assert _pe.unregister_wts_session_notifications(1234) is False

    wts_ok = _FakeWtsApi32(ok=True)
    assert _pe.register_wts_session_notifications(1234, _wtsapi32=wts_ok) is True
    assert _pe.unregister_wts_session_notifications(1234, _wtsapi32=wts_ok) is True
    wts_os = _FakeWtsApi32(err=OSError("fail"))
    assert _pe.register_wts_session_notifications(1234, _wtsapi32=wts_os) is False
    wts_attr = _FakeWtsApi32(err=AttributeError("missing"))
    assert _pe.unregister_wts_session_notifications(1234, _wtsapi32=wts_attr) is False


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_power_events_watcher_lifecycle_races_and_debounce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_pe, "_load_powrprof", lambda: None)
    assert _pe.Win32PowerEventsWatcher().start() is False

    pp_err = _FakePowrProf(reg_err=OSError("denied"))
    assert _pe.Win32PowerEventsWatcher(_powrprof=pp_err).start() is False
    assert _pe.Win32PowerEventsWatcher(_powrprof=_FakePowrProf(rc=5)).start() is False
    assert _pe.Win32PowerEventsWatcher(_powrprof=_FakePowrProf(handle_val=0)).start() is False

    w_stop_race: list[_pe.Win32PowerEventsWatcher] = []
    pp_stop = _FakePowrProf(on_register=lambda: w_stop_race[0].stop())
    watcher_sr = _pe.Win32PowerEventsWatcher(_powrprof=pp_stop)
    w_stop_race.append(watcher_sr)
    assert watcher_sr.start() is False
    assert len(pp_stop.unregistered) == 1

    w_dup_race: list[_pe.Win32PowerEventsWatcher] = []

    def _inject_dup() -> None:
        w_dup_race[0]._reg_handle = ctypes.c_void_p(0x9999)

    pp_dup = _FakePowrProf(on_register=_inject_dup)
    watcher_dr = _pe.Win32PowerEventsWatcher(_powrprof=pp_dup)
    w_dup_race.append(watcher_dr)
    assert watcher_dr.start() is True
    assert len(pp_dup.unregistered) == 1

    events: list[str] = []
    resumed_evt = threading.Event()

    def _on_susp() -> None:
        events.append("suspend")
        raise RuntimeError("cb error suppressed")

    def _on_res() -> None:
        events.append("resume")
        resumed_evt.set()
        raise RuntimeError("resume error suppressed")

    pp_ok = _FakePowrProf(unreg_err=OSError("unreg err"))
    w = _pe.Win32PowerEventsWatcher(
        on_suspend=_on_susp, on_resume=_on_res, resume_debounce_s=0.02, _powrprof=pp_ok
    )
    assert w.start() is True
    assert w.is_registered is True
    assert w.start() is True

    assert w._on_native_callback(None, _pe.PBT_APMRESUMEAUTOMATIC, None) == 0
    assert w.handle_power_event(_pe.PBT_APMRESUMESUSPEND) == "resume_scheduled"
    assert w.handle_power_event(_pe.PBT_APMSUSPEND) == "suspend"
    assert w.handle_power_event(0x9999) == "ignored"
    assert "suspend" in events

    assert w.handle_power_event(_pe.PBT_APMRESUMEAUTOMATIC) == "resume_scheduled"
    assert resumed_evt.wait(timeout=1.0)
    assert "resume" in events

    imm_hits: list[str] = []
    w_imm = _pe.Win32PowerEventsWatcher(
        on_resume=lambda: imm_hits.append("imm"),
        resume_debounce_s=0.0,
        _powrprof=_FakePowrProf(),
    )
    assert w_imm.handle_power_event(_pe.PBT_APMRESUMESUSPEND) == "resume_scheduled"
    assert imm_hits == ["imm"]

    # No-callback branches: on_suspend=None and on_resume=None
    w_nocb = _pe.Win32PowerEventsWatcher(resume_debounce_s=0.0, _powrprof=_FakePowrProf())
    assert w_nocb.handle_power_event(_pe.PBT_APMSUSPEND) == "suspend"
    assert w_nocb.handle_power_event(_pe.PBT_APMRESUMEAUTOMATIC) == "resume_scheduled"
    w_nocb._fire_resume()

    assert w.handle_power_event(_pe.PBT_APMRESUMEAUTOMATIC) == "resume_scheduled"
    w.stop()
    # HW-008: failed unregister keeps native trampoline pinned until OS unregister succeeds
    assert w.is_registered is True
    assert len(pp_ok.unregistered) == 1
    pp_ok._unreg_err = None
    w.stop()
    assert w.is_registered is False
    assert w.handle_power_event(_pe.PBT_APMRESUMEAUTOMATIC) == "ignored"
    w._fire_resume()


@pytest.mark.unit
def test_power_events_engine_hooks_dock_battery_dsu_and_side_effects() -> None:
    paused_calls: list[tuple[bool, str]] = []
    disarmed: list[str] = []

    class _FakeLh:
        def __init__(self, *, running: bool, paused: bool = False, reason: str = "") -> None:
            self.running = running
            self.paused = paused
            self.reason = reason

        def get_status(self) -> Any:
            return SimpleNamespace(
                running=self.running, paused=self.paused, pause_reason=self.reason
            )

        def set_paused(self, val: bool, *, reason: str = "") -> None:
            paused_calls.append((val, reason))
            self.paused = val
            self.reason = reason

    eng_disarm = SimpleNamespace(
        _live_haptics=_FakeLh(running=True),
        disarm_for_suspend=lambda: disarmed.append("ok"),
    )
    _pe.apply_engine_suspend(eng_disarm)
    assert paused_calls == [(True, "system_suspend")]
    assert disarmed == ["ok"]

    # Stopped live_haptics does not call set_paused
    eng_stopped_lh = SimpleNamespace(
        _live_haptics=_FakeLh(running=False),
        disarm_for_suspend=lambda: disarmed.append("ok2"),
    )
    _pe.apply_engine_suspend(eng_stopped_lh)
    assert len(paused_calls) == 1

    sent_cmds: list[Any] = []
    eng_disc = SimpleNamespace(
        _transport=SimpleNamespace(is_connected=False, send_output=sent_cmds.append)
    )
    _pe.apply_engine_suspend(eng_disc)
    assert sent_cmds == []

    eng_yield = SimpleNamespace(
        _transport=SimpleNamespace(is_connected=True, send_output=sent_cmds.append),
        _policy=SimpleNamespace(yield_active=True),
    )
    _pe.apply_engine_suspend(eng_yield)
    assert sent_cmds == []

    eng_fb = SimpleNamespace(
        _transport=SimpleNamespace(is_connected=True, send_output=sent_cmds.append),
        _policy=SimpleNamespace(yield_active=False),
        _flush_lock=threading.Lock(),
    )
    _pe.apply_engine_suspend(eng_fb)
    assert len(sent_cmds) == 1

    hotplug_ev = threading.Event()
    hijack_ev = threading.Event()
    notified: list[bool] = []
    lh_res = _FakeLh(running=True, paused=True, reason="system_suspend")
    eng_res = SimpleNamespace(
        _last_discovery_monotonic=99.0,
        _auto_chains=SimpleNamespace(_hotplug_wakeup=hotplug_ev, _hijack_wakeup=hijack_ev),
        _live_haptics=lh_res,
        _notify_live_haptics_transport=lambda: notified.append(True),
    )
    _pe.apply_engine_resume(eng_res)
    assert eng_res._last_discovery_monotonic == 0.0
    assert hotplug_ev.is_set() and hijack_ev.is_set()
    assert lh_res.paused is False
    assert notified == [True]

    # Resume with manual pause & missing optional attrs leaves manual pause intact
    lh_manual = _FakeLh(running=True, paused=True, reason="manual")
    _pe.apply_engine_resume(SimpleNamespace(_live_haptics=lh_manual))
    assert lh_manual.paused is True
    _pe.apply_engine_resume(SimpleNamespace())

    # DockSleepTracker properties & USB (non-BT) branch & BatteryAlertTracker unknown/high pct
    dock = _pe.DockSleepTracker(debounce_s=1.0, auto_dock_bt_disconnect=True)
    assert dock.auto_dock_bt_disconnect is True
    dock.set_auto_dock_bt_disconnect(False)
    assert dock.auto_dock_bt_disconnect is False
    dock.set_auto_dock_bt_disconnect(True)
    d_in = InputState(dock_detected=True)
    d1 = dock.evaluate(d_in, connected=True, connection_mode="bluetooth", now=10.0)
    d2 = dock.evaluate(d_in, connected=True, connection_mode="bluetooth", now=9.0)
    assert d1.active is False and d2.active is False
    d3 = dock.evaluate(d_in, connected=True, connection_mode="bluetooth", now=10.5)
    assert d3.active is True and d3.should_disconnect_bt is True
    d_usb = dock.evaluate(d_in, connected=True, connection_mode="usb", now=12.0)
    assert d_usb.active is True and d_usb.should_disconnect_bt is False
    dock.reset()
    assert dock.is_active is False

    bat = _pe.BatteryAlertTracker()
    unk_in = InputState(battery_percent=50, battery_status="unknown")
    assert bat.evaluate(unk_in, connected=True) is None
    assert (
        bat.evaluate(InputState(battery_percent=98, battery_status="discharging"), connected=True)
        is None
    )
    assert _pe.coerce_mute_led(MuteLedMode.ON) == MuteLedMode.ON
    assert _pe.coerce_mute_led(1) == MuteLedMode.ON
    assert _pe.coerce_mute_led(True) is None
    assert _pe.parse_imu_calibration_safe(b"\x01\x02", mode="usb").is_valid is False
    sample_dict = _pe.format_imu_sample(
        CalibratedImuSample(
            gyro_dps=(1.0, 2.0, 3.0),
            accel_g=(0.0, 0.0, 1.0),
            sensor_timestamp_us=42,
            calibrated=True,
        )
    )
    assert sample_dict["calibrated"] is True
    assert _pe.safe_fw2_call("x", lambda: (_ for _ in ()).throw(RuntimeError("e")), "def") == "def"

    async def _test_join() -> None:
        t_ok = threading.Thread(target=lambda: None)
        t_ok.start()
        await _pe.join_thread_async(t_ok, timeout_s=0.5)

        joined_sync: list[float] = []
        join_started = threading.Event()
        release_join = threading.Event()

        class _FakeThread:
            def join(self, timeout: float = 1.0) -> None:
                join_started.set()
                release_join.wait(timeout=1.0)
                joined_sync.append(timeout)

        fake_th: Any = _FakeThread()
        join_task = asyncio.create_task(_pe.join_thread_async(fake_th, timeout_s=0.25))
        await asyncio.to_thread(join_started.wait, 1.0)
        join_task.cancel()
        await asyncio.sleep(0.01)
        release_join.set()
        with pytest.raises(asyncio.CancelledError):
            await join_task
        assert joined_sync == [0.25]

    asyncio.run(_test_join())

    pushed: list[tuple[int, bool]] = []

    class _FakeDsu:
        def push_input_state(
            self, _st: InputState, *, connection_mode: str, connected: bool, slot_id: int
        ) -> None:
            pushed.append((slot_id, connected))

    fake_dsu = _FakeDsu()
    _pe.push_secondary_dsu_slots(fake_dsu, {1: (InputState(), "usb", True)}, max_slots=4)
    assert pushed == [(1, True)]
    # PERF-002: disconnecting a previously connected slot sends 1 transition, never floods idle
    _pe.push_secondary_dsu_slots(fake_dsu, {}, max_slots=4)
    assert pushed == [(1, True), (1, False)]
    _pe.push_secondary_dsu_slots(fake_dsu, {}, max_slots=4)
    assert pushed == [(1, True), (1, False)]

    routed: list[tuple[bool, str]] = []
    alerts: list[tuple[str, str, str, str]] = []
    lh_se = _FakeLh(running=True, paused=False)
    eng_se = SimpleNamespace(
        _last_headphones_connected=None,
        _policy=SimpleNamespace(
            yield_active=False, is_yielding=False, effective_connection_mode=lambda _tx: "usb"
        ),
        is_mock=False,
        _flush_lock=threading.Lock(),
        _live_haptics=lh_se,
        _audio=SimpleNamespace(
            sync_headphones_routing=lambda _lh, _tx, **kw: routed.append(
                (kw["headphones_connected"], kw["connection_mode"])
            )
        ),
        _auto_chains=SimpleNamespace(
            _notify_tray=lambda k, t, m, level="info": alerts.append((k, t, m, level))
        ),
    )
    eff_on = _pe.Fw2TickEffect(
        needs_flush=False,
        overlay_changed=False,
        lightbar_emitted=False,
        bt_disconnect_triggered=False,
        dock_sleep_active=True,
        dock_sleep_changed=True,
        battery_alert=("battery:15", "Low", "15%", "info"),
    )
    _pe.handle_engine_fw2_side_effects(
        eng_se, object(), InputState(headphones_connected=True), eff_on
    )
    assert routed == [(True, "usb")]
    assert lh_se.paused is True and lh_se.reason == "dock_sleep"
    assert alerts == [("battery:15", "Low", "15%", "info")]

    eff_off = _pe.Fw2TickEffect(
        needs_flush=False,
        overlay_changed=False,
        lightbar_emitted=False,
        bt_disconnect_triggered=False,
        dock_sleep_active=False,
        dock_sleep_changed=True,
        battery_alert=None,
    )
    _pe.handle_engine_fw2_side_effects(
        eng_se, object(), InputState(headphones_connected=False), eff_off
    )
    assert routed == [(True, "usb"), (False, "usb")]
    assert lh_se.paused is False


# =============================================================================
# 4. audio/_wasapi_capture.py
# =============================================================================


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_wasapi_capture_ac3_period_and_init_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _wc._select_ac3_period(480, 0, 128, 1024) == 128
    assert _wc._select_ac3_period(480, 64, 128, 1024) == 128
    assert _wc._select_ac3_period(480, 64, 100, 0) == 128
    assert _wc._select_ac3_period(480, 64, 100, 256) == 128
    assert _wc._select_ac3_period(480, 64, 100, 120) == 480
    assert _wc._select_ac3_period(0, 64, 100, 120) == 100

    with pytest.raises(ValueError, match="AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM"):
        _wc._try_init_wasapi_client3(0x100, _cp.AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, None)

    released: list[int | None] = []
    monkeypatch.setattr(_wc, "com_release", released.append)

    def _vtable_qi_err(_ptr: int, _slot: int, *_t: Any) -> Callable[..., int]:
        def _fn(*_a: Any) -> int:
            raise OSError("qi failed")

        return _fn

    monkeypatch.setattr(_wc, "_vtable_func", _vtable_qi_err)
    assert _wc._try_init_wasapi_client3(0x100, 0, None) is None

    def _vtable_qi_fail(_ptr: int, _slot: int, *_t: Any) -> Callable[..., int]:
        def _fn(_p: int, _iid: Any, out: Any) -> int:
            _cparam_obj(out).value = 0x200
            return -2147467262

        return _fn

    monkeypatch.setattr(_wc, "_vtable_func", _vtable_qi_fail)
    assert _wc._try_init_wasapi_client3(0x100, 0, None) is None
    assert 0x200 in released

    def _make_ac3_vtable(
        *,
        per_hr: int = 0,
        min_p: int = 128,
        init_hr: int = 0,
        init_exc: Exception | None = None,
    ) -> Callable[..., Any]:
        def _resolve(_ptr: int, slot: int, *_t: Any) -> Callable[..., int]:
            if slot == 0:
                def _qi(_p: int, _iid: Any, out: Any) -> int:
                    _cparam_obj(out).value = 0x300
                    return 0

                return _qi
            if slot == 18:
                def _get_per(_p: int, _fmt: Any, d: Any, f: Any, mn: Any, mx: Any) -> int:
                    _cparam_obj(d).value = 480
                    _cparam_obj(f).value = 64
                    _cparam_obj(mn).value = min_p
                    _cparam_obj(mx).value = 960
                    return per_hr

                return _get_per
            if slot == 20:
                def _init3(_p: int, _flags: int, _per: int, _fmt: Any, _guid: Any) -> int:
                    if init_exc is not None:
                        raise init_exc
                    return init_hr

                return _init3
            raise AssertionError(f"Unexpected slot {slot}")

        return _resolve

    monkeypatch.setattr(_wc, "_vtable_func", _make_ac3_vtable(min_p=0))
    assert _wc._try_init_wasapi_client3(0x100, 0, None) is None

    monkeypatch.setattr(_wc, "_vtable_func", _make_ac3_vtable(min_p=100, init_hr=0))
    assert _wc._try_init_wasapi_client3(0x100, 0, None) == 128

    monkeypatch.setattr(_wc, "_vtable_func", _make_ac3_vtable(init_hr=-2147467259))
    assert _wc._try_init_wasapi_client3(0x100, 0, None) is None

    monkeypatch.setattr(_wc, "_vtable_func", _make_ac3_vtable(init_exc=OSError("generic")))
    assert _wc._try_init_wasapi_client3(0x100, 0, None) is None

    inv_signed = ctypes.c_long(_cp.AUDCLNT_E_DEVICE_INVALIDATED).value
    monkeypatch.setattr(_wc, "_vtable_func", _make_ac3_vtable(init_hr=inv_signed))
    with pytest.raises(_cp.WasapiDeviceInvalidatedError):
        _wc._try_init_wasapi_client3(0x100, 0, None)


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_wasapi_capture_planar_unpack_drain_and_read_edges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _wc.unpack_capture_float32_planar(b"\x00" * 4) == ((), ())

    raw_512 = struct.pack("<1024f", *[float(i % 7) * 0.1 for i in range(1024)])
    l512, r512 = _wc.unpack_capture_float32_planar(raw_512)
    assert len(l512) == 512 and len(r512) == 512

    raw_big = struct.pack("<4100f", *[0.25 if i % 2 == 0 else -0.5 for i in range(4100)])
    l_big, r_big = _wc.unpack_capture_float32_planar(raw_big)
    assert len(l_big) == 2050
    assert l_big[0] == pytest.approx(0.25) and r_big[0] == pytest.approx(-0.5)

    monkeypatch.setattr(sys, "byteorder", "big")
    l_swapped, _r_swapped = _wc.unpack_capture_float32_planar(raw_big)
    assert len(l_swapped) == 2050
    monkeypatch.setattr(sys, "byteorder", "little")

    out_l: list[float] = []
    out_r: list[float] = []
    assert (
        _wc._drain_capture_packet_planar(
            None, lambda *_: 0, lambda *_: 0, out_l, out_r, label="t"
        )
        is False
    )

    with pytest.raises(OSError):
        _wc._drain_capture_packet_planar(
            1, lambda *_: -2147467259, lambda *_: 0, out_l, out_r, label="t"
        )

    assert (
        _wc._drain_capture_packet_planar(
            1, lambda *_: _cp.AUDCLNT_S_BUFFER_EMPTY, lambda *_: 0, out_l, out_r, label="t"
        )
        is False
    )

    rel_called: list[int] = []

    def _get_corrupt(_p: int, _dp: Any, fr: Any, _fl: Any, _dev: Any, _qpc: Any) -> int:
        _cparam_obj(fr).value = _wc._MAX_CAPTURE_PACKET_FRAMES + 1
        return 0

    def _rel_ok(_p: int, frames: int) -> int:
        rel_called.append(int(frames))
        return 0

    with pytest.raises(OSError, match="corrupt frame count"):
        _wc._drain_capture_packet_planar(1, _get_corrupt, _rel_ok, out_l, out_r, label="t")
    assert rel_called == [_wc._MAX_CAPTURE_PACKET_FRAMES + 1]

    def _get_silent(_p: int, _dp: Any, fr: Any, fl: Any, _dev: Any, _qpc: Any) -> int:
        _cparam_obj(fr).value = 3
        _cparam_obj(fl).value = _cp.AUDCLNT_BUFFERFLAGS_SILENT
        return 0

    assert (
        _wc._drain_capture_packet_planar(1, _get_silent, _rel_ok, out_l, out_r, label="t") is True
    )
    assert out_l == [0.0, 0.0, 0.0] and out_r == [0.0, 0.0, 0.0]

    pcm_buf = ctypes.create_string_buffer(struct.pack("<4f", 0.25, -0.25, 0.5, -0.5))

    def _get_real(_p: int, dp: Any, fr: Any, fl: Any, _dev: Any, _qpc: Any) -> int:
        _cparam_obj(dp).value = ctypes.addressof(pcm_buf)
        _cparam_obj(fr).value = 2
        _cparam_obj(fl).value = 0
        return 0

    assert _wc._drain_capture_packet_planar(1, _get_real, _rel_ok, out_l, out_r, label="t") is True
    assert out_l[-2:] == [pytest.approx(0.25), pytest.approx(0.5)]
    assert out_r[-2:] == [pytest.approx(-0.25), pytest.approx(-0.5)]

    with pytest.raises(OSError):
        _wc._drain_capture_packet_planar(
            1, _get_real, lambda _p, _f: -2147467259, out_l, out_r, label="t"
        )

    fake_k32_ok = SimpleNamespace(WaitForSingleObject=lambda _e, _t: 0)
    fake_k32_fail = SimpleNamespace(WaitForSingleObject=lambda _e, _t: _cp.WAIT_FAILED)

    assert (
        _wc._read_capture_stereo_planar(
            None,
            1,
            fake_k32_ok,
            lambda: (None, None, None),
            timeout_ms=5,
            label="t",
            next_pkt_label="n",
        )
        == ([], [])
    )
    with pytest.raises(_cp.WasapiDeviceInvalidatedError):
        _wc._read_capture_stereo_planar(
            1,
            1,
            fake_k32_fail,
            lambda: (None, None, None),
            timeout_ms=5,
            label="t",
            next_pkt_label="n",
        )

    with pytest.raises(OSError):
        _wc._read_capture_stereo_planar(
            1,
            1,
            fake_k32_ok,
            lambda: (lambda _p, _n: -2147467259, _get_real, _rel_ok),
            timeout_ms=5,
            label="t",
            next_pkt_label="n",
        )

    pkt_sizes = iter([2, _wc._MAX_CAPTURE_FRAMES_PER_READ])

    def _get_next_cap(_p: int, n_out: Any) -> int:
        _cparam_obj(n_out).value = next(pkt_sizes, 0)
        return 0

    rl, rr = _wc._read_capture_stereo_planar(
        1,
        1,
        fake_k32_ok,
        lambda: (_get_next_cap, _get_real, _rel_ok),
        timeout_ms=5,
        label="t",
        next_pkt_label="n",
    )
    assert len(rl) == 2 and len(rr) == 2

    # pkt_n == 0 break branch
    rl0, rr0 = _wc._read_capture_stereo_planar(
        1,
        1,
        fake_k32_ok,
        lambda: (lambda _p, n: (_cparam_obj(n).__setattr__("value", 0) or 0), _get_real, _rel_ok),
        timeout_ms=5,
        label="t",
        next_pkt_label="n",
    )
    assert rl0 == [] and rr0 == []

    def _get_next_nonzero(_p: int, n_out: Any) -> int:
        _cparam_obj(n_out).value = 4
        return 0

    def _get_zero_frames(_p: int, _dp: Any, fr: Any, _fl: Any, _dev: Any, _qpc: Any) -> int:
        _cparam_obj(fr).value = 0
        return 0

    zl, zr = _wc._read_capture_stereo_planar(
        1,
        1,
        fake_k32_ok,
        lambda: (_get_next_nonzero, _get_zero_frames, _rel_ok),
        timeout_ms=5,
        label="t",
        next_pkt_label="n",
    )
    assert zl == [] and zr == []

    el, er = _wc._read_capture_stereo_planar(
        1,
        1,
        fake_k32_ok,
        lambda: (_get_next_nonzero, lambda *_: _cp.AUDCLNT_S_BUFFER_EMPTY, _rel_ok),
        timeout_ms=5,
        label="t",
        next_pkt_label="n",
    )
    assert el == [] and er == []


@pytest.mark.unit
def test_wasapi_capture_deny_cache_guard_and_planar_usb() -> None:
    cache = _wc._DeniedPidCache(ttl_s=10.0, max_entries=2)
    cache.record(None)
    cache.record(True)
    cache.record(0)
    assert cache.is_denied(None) is False
    assert cache.is_denied(True) is False
    assert cache.is_denied(0) is False

    cache.record(101, now=1.0)
    cache.record(102, now=2.0)
    cache.record(103, now=3.0)  # evicts 101
    assert cache.is_denied(101, now=4.0) is False
    assert cache.is_denied(102, now=4.0) is True
    assert cache.snapshot(now=4.0) == frozenset({102, 103})
    # Trigger _prune_locked pop path by recording at now=25.0 when 102/103 expired
    cache.record(104, now=25.0)
    assert cache.snapshot(now=25.0) == frozenset({104})
    assert cache.is_denied(104, now=40.0) is False
    cache.record(200, now=5.0)
    cache.clear(200)
    cache.record(201, now=5.0)
    cache.clear()
    assert cache.snapshot(now=6.0) == frozenset()

    assert _wc._extract_capture_pid(SimpleNamespace(target_pid=77)) == 77
    assert _wc._extract_capture_pid(SimpleNamespace(_target_pid=88)) == 88
    assert _wc._extract_capture_pid(SimpleNamespace(target_pid=True)) is None

    cache.record(500)
    opened: list[str] = []
    attempted: list[int | None] = []

    class _FakeCap:
        def __init__(self, name: str, pid: int | None = None) -> None:
            self.name = name
            self._target_pid = pid

        @property
        def endpoint_name(self) -> str:
            return self.name

        def open(self) -> None:
            opened.append(self.name)

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            _ = timeout_ms
            return []

        def close(self) -> None:
            return None

    class _FacWithPid:
        target_pid = 500

        def __call__(self) -> _FakeCap:
            return _FakeCap("custom-fac", 500)

    def _default_fac() -> _FakeCap:
        return _FakeCap("default")

    cap1, fb1 = _wc._open_capture_with_deny_guard(
        _FacWithPid(), _default_fac, cache, lambda: _FakeCap("cls"), attempted.append
    )
    assert fb1 is True and isinstance(cap1, _FakeCap) and cap1.name == "default"

    cap2, fb2 = _wc._open_capture_with_deny_guard(
        lambda: _FakeCap("inst-denied", 500),
        None,
        cache,
        lambda: _FakeCap("cls"),
        attempted.append,
    )
    assert fb2 is True and isinstance(cap2, _FakeCap) and cap2.name == "cls"

    cap3, fb3 = _wc._open_capture_with_deny_guard(
        lambda: _FakeCap("ok", 600),
        _default_fac,
        cache,
        lambda: _FakeCap("cls"),
        attempted.append,
    )
    assert (
        fb3 is False
        and isinstance(cap3, _FakeCap)
        and cap3.name == "ok"
        and attempted[-1] == 600
    )

    class _FakeRender:
        def __init__(self) -> None:
            self.planar_calls: list[float] = []

        def write_frames_planar(
            self,
            vl: list[float],
            _vr: list[float],
            *,
            stereo_l: Any,
            stereo_r: Any,
            speaker_gain: float,
        ) -> int:
            _ = (stereo_l, stereo_r)
            self.planar_calls.append(speaker_gain)
            return len(vl)

    r_obj = _FakeRender()
    fb_calls: list[int] = []

    def _fallback_pl(vl: list[float], _vr: list[float]) -> int:
        return _rec(fb_calls, len(vl), len(vl))

    r_any: Any = r_obj
    assert (
        _wc._write_planar_usb(
            r_any, _fallback_pl, [0.1, 0.2], [0.1, 0.2], [0.3, 0.4], [0.3, 0.4], 0.5, _FakeRender
        )
        == 2
    )
    assert r_obj.planar_calls == [0.5] and fb_calls == []
    assert (
        _wc._write_planar_usb(r_any, _fallback_pl, [0.1], [0.1], None, None, 0.0, _FakeRender) == 1
    )
    assert fb_calls == [1]


@pytest.mark.unit
def test_wasapi_capture_endpoint_volume_inspect_and_fix_impl() -> None:
    released: list[int | None] = []

    def _res_fail_leaked(_p: int, _slot: int, *_t: Any) -> Callable[..., int]:
        def _act(_d: int, _iid: Any, _cls: int, _ctx: Any, out: Any) -> int:
            _cparam_obj(out).value = 0x777
            return -2147467259

        return _act

    assert _cp._activate_dev_volume(0x10, _res_fail_leaked, released.append) is None
    assert 0x777 in released

    def _res_vol_nan(_p: int, slot: int, *_t: Any) -> Callable[..., int]:
        if slot == 9:
            def _gv(_vp: int, lvl: Any) -> int:
                _cparam_obj(lvl).value = float("nan")
                return 0

            return _gv
        return lambda _vp, _m: -2147467259

    assert _cp._read_vol_pair(0x20, _res_vol_nan) == (None, None)
    assert _cp._read_vol_pair(0x20, lambda _p, _s, *_t: (lambda *_a: -2147467259)) == (None, None)

    class _FakeOle32:
        def __init__(self, init_hr: int = 0) -> None:
            self._init_hr = init_hr
            self.uninit_count = 0

        def CoInitializeEx(self, _res: Any, _coinit: int) -> int:  # noqa: N802
            return self._init_hr

        def CoUninitialize(self) -> None:  # noqa: N802
            self.uninit_count += 1

    assert (
        _wc._inspect_dualsense_capture_impl(
            platform_name="linux",
            ole32_loader=_FakeOle32,
            enum_creator=lambda _o: 1,
            describe_fn=lambda _o, _d: None,
            scrub_label_fn=str,
        )
        == ()
    )
    assert (
        _wc._inspect_dualsense_capture_impl(
            platform_name="win32",
            ole32_loader=lambda: _FakeOle32(-2147467259),
            enum_creator=lambda _o: 1,
            describe_fn=lambda _o, _d: None,
            scrub_label_fn=str,
        )
        == ()
    )
    assert (
        _wc._set_dualsense_volume_impl(
            "render",
            target_scalar=0.85,
            unmute=True,
            platform_name="linux",
            ole32_loader=_FakeOle32,
            enum_creator=lambda _o: 1,
            describe_fn=lambda _o, _d: None,
            scrub_label_fn=str,
        )["ok"]
        is False
    )
    assert (
        _wc._set_dualsense_volume_impl(
            "render",
            target_scalar=0.85,
            unmute=True,
            platform_name="win32",
            ole32_loader=lambda: _FakeOle32(-2147467259),
            enum_creator=lambda _o: 1,
            describe_fn=lambda _o, _d: None,
            scrub_label_fn=str,
        )["error"]
        == "COM init failed"
    )

    set_mute_calls: list[int] = []
    set_vol_calls: list[float] = []

    def _mock_resolver(ptr: int, slot: int, *_t: Any) -> Callable[..., int]:
        if ptr == 1 and slot == 3:
            def _enum(_p: int, _flow: int, _st: int, out: Any) -> int:
                _cparam_obj(out).value = 2
                return 0

            return _enum
        if ptr == 2 and slot == 3:
            def _count(_p: int, out: Any) -> int:
                _cparam_obj(out).value = 5
                return 0

            return _count
        if ptr == 2 and slot == 4:
            def _item(_p: int, idx: int, out: Any) -> int:
                mapping = {
                    0: (0, 0),
                    1: (10, -2147467259),
                    2: (11, 0),
                    3: (12, 0),
                    4: (13, 0),
                }
                val, hr = mapping[idx]
                _cparam_obj(out).value = val
                return hr

            return _item
        if ptr == 12 and slot == 3:
            return lambda _d, _iid, _c, _ctx, _out: -2147467259
        if ptr == 13 and slot == 3:
            def _act(_d: int, _iid: Any, _c: int, _ctx: Any, out: Any) -> int:
                _cparam_obj(out).value = 130
                return 0

            return _act
        if ptr == 130 and slot == 9:
            def _gv(_vp: int, lvl: Any) -> int:
                _cparam_obj(lvl).value = 0.25
                return 0

            return _gv
        if ptr == 130 and slot == 15:
            def _gm(_vp: int, m: Any) -> int:
                _cparam_obj(m).value = 1
                return 0

            return _gm
        if ptr == 130 and slot == 14:
            def _sm(_vp: int, val: Any, _ctx: Any) -> int:
                set_mute_calls.append(int(val.value))
                return 0

            return _sm
        if ptr == 130 and slot == 7:
            def _sv(_vp: int, val: Any, _ctx: Any) -> int:
                set_vol_calls.append(float(val.value))
                return 0

            return _sv
        raise AssertionError(f"Unexpected resolver call ptr={ptr} slot={slot}")

    def _mock_desc(_ole: Any, dev_addr: int) -> Any:
        if dev_addr == 11:
            return SimpleNamespace(is_dualsense=False, friendly_name="Other")
        return SimpleNamespace(is_dualsense=True, friendly_name=f"DualSense-{dev_addr}")

    ole_ok = _FakeOle32(0)
    rel_log: list[int | None] = []
    caps = _wc._inspect_dualsense_capture_impl(
        platform_name="win32",
        ole32_loader=lambda: ole_ok,
        enum_creator=lambda _o: 1,
        describe_fn=_mock_desc,
        scrub_label_fn=str,
        resolver=_mock_resolver,
        releaser=rel_log.append,
    )
    assert len(caps) == 2
    assert caps[0].volume_scalar is None and caps[1].volume_scalar == pytest.approx(0.25)
    assert caps[1].muted is True
    assert ole_ok.uninit_count == 1

    # RPC_E_CHANGED_MODE skips CoUninitialize in both inspect and set_volume
    ole_changed = _FakeOle32(ctypes.c_long(_cp.RPC_E_CHANGED_MODE).value)
    caps_ch = _wc._inspect_dualsense_capture_impl(
        platform_name="win32",
        ole32_loader=lambda: ole_changed,
        enum_creator=lambda _o: 1,
        describe_fn=_mock_desc,
        scrub_label_fn=str,
        resolver=_mock_resolver,
        releaser=rel_log.append,
    )
    assert len(caps_ch) == 2 and ole_changed.uninit_count == 0

    fix_res = _wc._set_dualsense_volume_impl(
        "capture",
        target_scalar=0.8,
        unmute=True,
        platform_name="win32",
        ole32_loader=lambda: ole_changed,
        enum_creator=lambda _o: 1,
        describe_fn=_mock_desc,
        scrub_label_fn=str,
        resolver=_mock_resolver,
        releaser=rel_log.append,
    )
    assert fix_res == {
        "ok": False,
        "found": 2,
        "updated": 1,
        "changed": True,
        "error": "IMMDevice::Activate(IAudioEndpointVolume) failed: 0x80004005",
    }
    assert set_mute_calls == [0]
    assert set_vol_calls == [pytest.approx(0.8)]
    assert ole_changed.uninit_count == 0

    # _apply_endpoint_fix branches: already high/unmuted (no change) & SetMute/SetVol fail HR
    def _res_already_ok(_p: int, slot: int, *_t: Any) -> Callable[..., int]:
        if slot == 9:
            def _gv(_vp: int, lvl: Any) -> int:
                _cparam_obj(lvl).value = 0.95
                return 0

            return _gv
        if slot == 15:
            def _gm(_vp: int, m: Any) -> int:
                _cparam_obj(m).value = 0
                return 0

            return _gm
        return lambda *_a: -2147467259

    assert _cp._apply_endpoint_fix(130, 0.8, True, _res_already_ok) == (False, [])

    def _res_set_fail(_p: int, slot: int, *_t: Any) -> Callable[..., int]:
        if slot == 9:
            def _gv(_vp: int, lvl: Any) -> int:
                _cparam_obj(lvl).value = 0.2
                return 0

            return _gv
        if slot == 15:
            def _gm(_vp: int, m: Any) -> int:
                _cparam_obj(m).value = 1
                return 0

            return _gm
        return lambda *_a: -2147467259

    changed_fail, errs_fail = _cp._apply_endpoint_fix(130, 0.8, True, _res_set_fail)
    assert changed_fail is False and len(errs_fail) == 2

    # _apply_flow_volume_fix with unchanged endpoint (updated stays 0)
    found_nc, upd_nc, errs_nc = _cp._apply_flow_volume_fix(
        ole_ok,
        _cp.E_RENDER,
        0.1,
        False,
        _mock_resolver,
        rel_log.append,
        lambda _o: 1,
        _mock_desc,
        str,
    )
    assert found_nc == 2 and upd_nc == 0 and len(errs_nc) == 1

    def _boom_enum(_o: Any) -> int:
        raise OSError("enum boom")

    assert (
        _wc._inspect_dualsense_capture_impl(
            platform_name="win32",
            ole32_loader=lambda: _FakeOle32(0),
            enum_creator=_boom_enum,
            describe_fn=_mock_desc,
            scrub_label_fn=str,
            resolver=_mock_resolver,
            releaser=rel_log.append,
        )
        == ()
    )
    err_res = _wc._set_dualsense_volume_impl(
        "render",
        target_scalar=0.85,
        unmute=False,
        platform_name="win32",
        ole32_loader=lambda: _FakeOle32(0),
        enum_creator=_boom_enum,
        describe_fn=_mock_desc,
        scrub_label_fn=str,
        resolver=_mock_resolver,
        releaser=rel_log.append,
    )
    assert err_res["ok"] is False and "enum boom" in str(err_res["error"])

    assert (
        list(
            _cp._iter_dualsense_flow_devices(
                ole_ok,
                _cp.E_RENDER,
                lambda _p, _s, *_t: (lambda *_a: -2147467259),
                rel_log.append,
                lambda _o: 1,
                _mock_desc,
                str,
            )
        )
        == []
    )

    def _res_bad_count(ptr: int, slot: int, *_t: Any) -> Callable[..., int]:
        if ptr == 1 and slot == 3:
            def _enum(_p: int, _f: int, _s: int, out: Any) -> int:
                _cparam_obj(out).value = 2
                return 0

            return _enum
        return lambda *_a: -2147467259

    assert (
        list(
            _cp._iter_dualsense_flow_devices(
                ole_ok,
                _cp.E_RENDER,
                _res_bad_count,
                rel_log.append,
                lambda _o: 1,
                _mock_desc,
                str,
            )
        )
        == []
    )


# =============================================================================
# 5. audio/wasapi_com.py
# =============================================================================


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_wasapi_com_sync_timer_mix_format_volume_and_routing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _isolated_timer_state():
        monkeypatch.setattr(sys, "platform", "win32")
        winmm = _FakeWinmm()
        k32 = _FakeTimerK32()
        monkeypatch.setattr(_wcom, "_load_system_dll", lambda n: winmm if n == "winmm" else k32)
        with pytest.raises(TypeError, match="requires a boolean"):
            _wcom.sync_high_res_timer_1ms()
        assert _wcom.sync_high_res_timer_1ms(True, held=True) is True
        assert _wcom.sync_high_res_timer_1ms(True, held=False) is True
        assert _wcom.sync_high_res_timer_1ms(False, held=True) is False
        with _wcom._high_res_timer_scope(1) as ok_sc:
            assert ok_sc is True

    assert _wcom._clamp_finite_scalar(float("nan")) is None
    assert _wcom._clamp_finite_scalar(float("inf")) is None
    assert _wcom._clamp_finite_scalar(-0.5) == 0.0
    assert _wcom._clamp_finite_scalar(1.5) == 1.0
    assert _wcom._clamp_finite_scalar(0.4) == pytest.approx(0.4)

    freed: list[Any] = []
    released: list[int | None] = []
    fake_ole = SimpleNamespace(
        CoTaskMemFree=freed.append,
        CoInitializeEx=lambda _r, _f: 0,
        CoUninitialize=lambda: freed.append("uninit"),
    )
    monkeypatch.setattr(_wcom, "com_release", released.append)

    monkeypatch.setattr(
        _wcom, "_activate_audio_client", lambda _d: (_ for _ in ()).throw(OSError("act err"))
    )
    assert _wcom._read_mix_channels_and_mask(fake_ole, 1) == (0, 0)

    monkeypatch.setattr(_wcom, "_activate_audio_client", lambda _d: 50)
    monkeypatch.setattr(_wcom, "_vtable_func", lambda *_a: (lambda _p, _o: -2147467259))
    assert _wcom._read_mix_channels_and_mask(fake_ole, 1) == (0, 0)

    wfx_plain = _cp.WaveFormatEx(
        wFormatTag=_cp.WAVE_FORMAT_IEEE_FLOAT, nChannels=4, nSamplesPerSec=48000, cbSize=0
    )

    def _ret_plain(_p: int, _s: int, *_t: Any) -> Callable[..., int]:
        def _gm(_c: int, out: Any) -> int:
            _cparam_obj(out).value = ctypes.addressof(wfx_plain)
            return 0

        return _gm

    monkeypatch.setattr(_wcom, "_vtable_func", _ret_plain)
    assert _wcom._read_mix_channels_and_mask(fake_ole, 1) == (4, 0)

    wfx_ext = _cp.WaveFormatExtensible(
        Format=_cp.WaveFormatEx(
            wFormatTag=_cp.WAVE_FORMAT_EXTENSIBLE, nChannels=4, nSamplesPerSec=48000, cbSize=22
        ),
        wValidBitsPerSample=32,
        dwChannelMask=0x33,
        SubFormat=_cp.KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    )

    def _ret_ext(_p: int, _s: int, *_t: Any) -> Callable[..., int]:
        def _gm(_c: int, out: Any) -> int:
            _cparam_obj(out).value = ctypes.addressof(wfx_ext)
            return 0

        return _gm

    monkeypatch.setattr(_wcom, "_vtable_func", _ret_ext)
    assert _wcom._read_mix_channels_and_mask(fake_ole, 1) == (4, 0x33)

    monkeypatch.setattr(_wcom, "_vtable_func", lambda *_a: (lambda *_x: -2147467259))
    assert _wcom._read_endpoint_mute_volume(1) == (None, None)

    def _raise_os(*_a: Any) -> Callable[..., int]:
        def _fn(*_x: Any) -> int:
            raise OSError("vol boom")

        return _fn

    monkeypatch.setattr(_wcom, "_vtable_func", _raise_os)
    assert _wcom._read_endpoint_mute_volume(1) == (None, None)

    def _vol_ok_vtable(ptr: int, slot: int, *_t: Any) -> Callable[..., int]:
        if slot == 3:
            def _act(_d: int, _i: Any, _c: int, _ctx: Any, out: Any) -> int:
                _cparam_obj(out).value = 99
                return 0

            return _act
        if ptr == 99 and slot == 9:
            def _gv(_v: int, lvl: Any) -> int:
                _cparam_obj(lvl).value = 0.75
                return 0

            return _gv
        if ptr == 99 and slot == 15:
            def _gm(_v: int, m: Any) -> int:
                _cparam_obj(m).value = 0
                return 0

            return _gm
        raise AssertionError(f"Unexpected {ptr}:{slot}")

    monkeypatch.setattr(_wcom, "_vtable_func", _vol_ok_vtable)
    muted, vol = _wcom._read_endpoint_mute_volume(1)
    assert muted is False and vol == pytest.approx(0.75)

    monkeypatch.setattr(_wcom, "_vtable_func", lambda *_a: (lambda *_x: -2147467259))
    assert _wcom._get_default_routing_endpoint(fake_ole, 1, 0, 0) is None
    monkeypatch.setattr(_wcom, "_vtable_func", _raise_os)
    assert _wcom._get_default_routing_endpoint(fake_ole, 1, 0, 0) is None

    def _def_ok(_p: int, _s: int, *_t: Any) -> Callable[..., int]:
        def _gd(_e: int, _f: int, _r: int, out: Any) -> int:
            _cparam_obj(out).value = 77
            return 0

        return _gd

    monkeypatch.setattr(_wcom, "_vtable_func", _def_ok)
    ds_desc = _cp.WasapiEndpointDescriptor(
        "ep", "DualSense Wireless Controller", "vid_054c&pid_0ce6", True
    )
    monkeypatch.setattr(_wcom, "_describe_imm_device", lambda _o, _d: ds_desc)
    info_def = _wcom._get_default_routing_endpoint(fake_ole, 1, 0, 0)
    assert info_def is not None and info_def.is_dualsense is True

    monkeypatch.setattr(_wcom, "_read_mix_channels_and_mask", lambda _o, _d: (4, 0x33))
    monkeypatch.setattr(_wcom, "_read_endpoint_mute_volume", lambda _d: (False, 0.9))
    assert _wcom._inspect_dualsense_device(fake_ole, 77) is not None
    monkeypatch.setattr(
        _wcom,
        "_describe_imm_device",
        lambda _o, d: _cp.WasapiEndpointDescriptor("ep", "DS" if d == 77 else "Other", "", d == 77),
    )
    assert _wcom._inspect_dualsense_device(fake_ole, 78) is None

    assert _wcom._inspect_collection_item(fake_ole, lambda _c, _i, _o: 0, 2, 0) is None

    def _item_hr_fail(_c: int, _i: int, out: Any) -> int:
        _cparam_obj(out).value = 77
        return -2147467259

    assert _wcom._inspect_collection_item(fake_ole, _item_hr_fail, 2, 0) is None

    # _collect_dualsense_render_health: enum fail (457), count fail (465), ok, OSError
    monkeypatch.setattr(_wcom, "_vtable_func", lambda *_a: (lambda *_x: -2147467259))
    assert _wcom._collect_dualsense_render_health(fake_ole, 1) == ()

    def _count_fail_vtable(ptr: int, slot: int, *_t: Any) -> Callable[..., int]:
        if ptr == 1 and slot == 3:
            def _en(_p: int, _f: int, _st: int, out: Any) -> int:
                _cparam_obj(out).value = 2
                return 0

            return _en
        return lambda *_a: -2147467259

    monkeypatch.setattr(_wcom, "_vtable_func", _count_fail_vtable)
    assert _wcom._collect_dualsense_render_health(fake_ole, 1) == ()

    def _health_vtable(ptr: int, slot: int, *_t: Any) -> Callable[..., int]:
        if ptr == 1 and slot == 3:
            def _en(_p: int, _f: int, _st: int, out: Any) -> int:
                _cparam_obj(out).value = 2
                return 0

            return _en
        if ptr == 2 and slot == 3:
            def _cnt(_p: int, out: Any) -> int:
                _cparam_obj(out).value = 2
                return 0

            return _cnt
        if ptr == 2 and slot == 4:
            def _it(_p: int, idx: int, out: Any) -> int:
                _cparam_obj(out).value = 77 if idx == 0 else 78
                return 0

            return _it
        raise AssertionError(f"Unexpected {ptr}:{slot}")

    monkeypatch.setattr(_wcom, "_vtable_func", _health_vtable)
    ds_list = _wcom._collect_dualsense_render_health(fake_ole, 1)
    assert len(ds_list) == 1 and ds_list[0].channels == 4

    monkeypatch.setattr(_wcom, "_vtable_func", _raise_os)
    assert _wcom._collect_dualsense_render_health(fake_ole, 1) == ()

    monkeypatch.setattr(sys, "platform", "linux")
    assert _wcom.inspect_audio_routing().probe_available is False

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(_wcom, "_load_ole32", lambda: fake_ole)
    monkeypatch.setattr(_wcom, "_co_init_mta", lambda _o: True)
    monkeypatch.setattr(
        _wcom, "_create_device_enumerator", lambda _o: (_ for _ in ()).throw(RuntimeError("no com"))
    )
    assert _wcom.inspect_audio_routing().probe_available is False

    monkeypatch.setattr(_wcom, "_create_device_enumerator", lambda _o: 1)
    monkeypatch.setattr(_wcom, "_get_default_routing_endpoint", lambda *_a: None)
    monkeypatch.setattr(_wcom, "_collect_dualsense_render_health", lambda *_a: ())
    assert _wcom.inspect_audio_routing().probe_available is True

    assert _wcom.inspect_dualsense_capture_endpoints(_platform="linux") == ()
    assert _wcom.set_dualsense_endpoint_volume("render", _platform="linux")["ok"] is False



# =============================================================================
# 6. audio/wasapi_ctypes.py
# =============================================================================


@allow_mock("WAIVER-071")
@pytest.mark.unit
def test_wasapi_ctypes_render_event_init_and_planar_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sink = _wct.Win32WasapiDualSenseRender()
    # Early return when client/render/fmt/vcm_l not ready
    assert sink.write_frames_planar([0.1], [0.1]) == 0

    # _attach_render_event: auto-bind kernel32, null CreateEventW, SetEventHandle fail & success
    closed_evts: list[int] = []
    monkeypatch.setattr(
        _wct,
        "_bind_kernel32_events",
        lambda: SimpleNamespace(
            CreateEventW=lambda *_a: 0,
            CloseHandle=closed_evts.append,
        ),
    )
    with pytest.raises(OSError, match="Failed to create WASAPI render event"):
        sink._attach_render_event(10)

    sink._k32 = SimpleNamespace(
        CreateEventW=lambda *_a: 0x99,
        CloseHandle=closed_evts.append,
        WaitForSingleObject=lambda _e, _t: _cp.WAIT_OBJECT_0,
    )
    monkeypatch.setattr(_wct, "_vtable_func", lambda *_a: (lambda _c, _e: -2147467259))
    with pytest.raises(OSError):
        sink._attach_render_event(10)
    assert closed_evts == [0x99]

    # _init_render_client: AC3 + attach fail -> fallback to AC1 -> legacy
    released_c: list[int | None] = []
    monkeypatch.setattr(_wct, "com_release", released_c.append)
    monkeypatch.setattr(_wct, "_try_init_wasapi_client3", lambda *_a: 128)
    monkeypatch.setattr(_wct, "_activate_audio_client", lambda _d: 20)
    monkeypatch.setattr(_wct, "_init_wasapi_client", lambda *_a, **_kw: None)

    attach_calls = [0]

    def _attach_seq(_c: int) -> int:
        attach_calls[0] += 1
        raise OSError("event fail")

    monkeypatch.setattr(sink, "_attach_render_event", _attach_seq)
    c_out, evt_out, per_out, ed_out = sink._init_render_client(1, 10, 0)
    assert (c_out, evt_out, per_out, ed_out) == (20, None, 0, False)
    assert attach_calls[0] == 2

    # _init_render_client: AC3 attach raises WasapiDeviceInvalidatedError -> re-raised
    def _attach_inv(_c: int) -> int:
        raise _cp.WasapiDeviceInvalidatedError("gone", hresult=_cp.AUDCLNT_E_DEVICE_INVALIDATED)

    monkeypatch.setattr(sink, "_attach_render_event", _attach_inv)
    with pytest.raises(_cp.WasapiDeviceInvalidatedError):
        sink._init_render_client(1, 10, 0)

    # _init_render_client: AC1 attach raises WasapiDeviceInvalidatedError -> re-raised
    monkeypatch.setattr(_wct, "_try_init_wasapi_client3", lambda *_a: None)
    with pytest.raises(_cp.WasapiDeviceInvalidatedError):
        sink._init_render_client(1, 10, 0)

    # write_frames_planar: float32 stereo passthrough + full buffer + GetBuffer/Release errors
    render_buf = ctypes.create_string_buffer(4 * 4 * 4)  # 4 frames * 4 ch * 4 bytes
    sink._client = 10
    sink._render = 30
    sink._event = 0x55
    sink._buf_frames = 16
    sink._period_frames = 4
    sink._fmt = _cp.WasapiRenderFormat(
        channels=4, sample_rate=48_000, bits_per_sample=32, sample_format="float32"
    )
    rel_frames: list[int] = []

    def _pad_zero(_c: int, pad: Any) -> int:
        _cparam_obj(pad).value = 0
        return 0

    def _get_buf_ok(_r: int, _n: int, out: Any) -> int:
        _cparam_obj(out).value = ctypes.addressof(render_buf)
        return 0

    def _rel_buf_ok(_r: int, n: int, _fl: int) -> int:
        rel_frames.append(int(n))
        return 0

    monkeypatch.setattr(
        sink, "_resolve_render_vtable", lambda _c, _r: (_pad_zero, _get_buf_ok, _rel_buf_ok)
    )
    sink._fn_get_pad = sink._fn_get_buf = sink._fn_rel_buf = None
    wrote = sink.write_frames_planar(
        [0.25, -0.25], [0.5, -0.5], stereo_l=[0.1, 0.2], stereo_r=[-0.1, -0.2], speaker_gain=0.5
    )
    assert wrote == 2 and rel_frames == [2]

    # to_write == 0 when buffer full
    def _pad_full(_c: int, pad: Any) -> int:
        _cparam_obj(pad).value = 16
        return 0

    sink._fn_get_pad = _pad_full
    assert sink.write_frames_planar([0.25], [0.25]) == 0

    # GetBuffer fails -> raises OSError; ReleaseBuffer fails -> raises OSError
    sink._fn_get_pad = _pad_zero
    sink._fn_get_buf = lambda _r, _n, _o: -2147467259
    with pytest.raises(OSError):
        sink.write_frames_planar([0.25], [0.25])

    sink._fn_get_buf = _get_buf_ok
    sink._fn_rel_buf = lambda _r, _n, _f: -2147467259
    with pytest.raises(OSError):
        sink.write_frames_planar([0.25], [0.25])


