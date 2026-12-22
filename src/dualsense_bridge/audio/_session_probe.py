"""Win11 passive active-audio-session discovery & IMMNotificationClient watcher (Layer 1)."""
from __future__ import annotations

import contextlib
import ctypes
import logging
import math
import sys
import threading
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

from dualsense_bridge.audio import process_loopback as _pl
from dualsense_bridge.audio import wasapi_com as _wc

logger = logging.getLogger(__name__)
_Rel = Callable[[int | None], None]
_Res = Callable[..., Any]
_VP, _L, _UL, _DW = ctypes.c_void_p, ctypes.c_long, wintypes.ULONG, wintypes.DWORD
_INT, _P, _ref = ctypes.c_int, ctypes.POINTER, ctypes.byref
_WFN: Any = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
_P_VP, _P_G = _P(_VP), _P(_wc.ComGuid)
_S_OK, _E_NOINTERFACE, _E_POINTER, _E_FAIL = 0, -0x7FFF_BFFE, -0x7FFF_BFFD, -0x7FFF_BFFB
_PIN_LOCK, _PINNED = threading.RLock(), dict[int, "_ImmNotifyComObj"]()
def _g(d1: int, d2: int, d3: int, hx: str) -> _wc.ComGuid:
    b = bytes.fromhex(hx)
    return _wc.make_guid(d1, d2, d3, (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]))
IID_IAUDIO_SESSION_MANAGER2 = _g(0x77AA99A0, 0x1BD6, 0x484F, "8BC72C654C9A9B6F")
IID_IAUDIO_SESSION_CONTROL2 = _g(0xBFB7FF88, 0x7239, 0x4FC9, "8FA207C950BE9C6D")
IID_IAUDIO_METER_INFORMATION = _g(0xC02216F6, 0x8C67, 0x4B5B, "9D00D008E73E0064")
IID_ISIMPLE_AUDIO_VOLUME = _g(0x87CE5498, 0x68D6, 0x44E5, "92156DA47EF883D8")
IID_IMM_NOTIFICATION_CLIENT = _g(0x7991EEC9, 0x7E89, 0x4D85, "83906C703CEC60C0")
_NOTIFY_IIDS = frozenset(g.to_bytes() for g in (
    _pl.IID_IUNKNOWN, _pl.IID_IAGILE_OBJECT, IID_IMM_NOTIFICATION_CLIENT))
@dataclass(frozen=True, slots=True)
class ActiveAudioSession:
    """Zero-PII snapshot of a single active audio-rendering process."""
    pid: int
    exe_name: str
    peak: float
    muted: bool
    def to_dict(self) -> dict[str, object]:
        return {"pid": self.pid, "exe_name": self.exe_name, "peak": round(self.peak, 4),
                "muted": self.muted}
def _out_ptr(
    res: _Res, ptr: int, slot: int, at: tuple[Any, ...], *a: Any, rel: _Rel = _wc.com_release
) -> int | None:
    out = _VP(0)
    hr = int(res(ptr, slot, _L, *at, _P_VP)(ptr, *a, _ref(out)))
    if _wc._hr_failed(hr):
        if out.value:
            rel(int(out.value))
        return None
    return int(out.value) if out.value else None
def _qi_scalar(ptr: int, iid: _wc.ComGuid, slot: int, ct: Any, res: _Res, rel: _Rel) -> Any | None:
    if not (sub := _out_ptr(res, ptr, 0, (_P_G,), _ref(iid), rel=rel)):
        return None
    try:
        v = ct(0)
        hr = int(res(sub, slot, _L, _P(ct))(sub, _ref(v)))
        return None if _wc._hr_failed(hr) else v.value
    finally:
        rel(sub)
def _probe_session(
    c_ptr: int, pid_map: dict[int, str], res: _Res, rel: _Rel) -> ActiveAudioSession | None:
    st_v, pv = _INT(0), _DW(0)
    if _wc._hr_failed(int(res(c_ptr, 3, _L, _P(_INT))(c_ptr, _ref(st_v)))) or st_v.value != 1:
        return None
    if not (c2 := _out_ptr(res, c_ptr, 0, (_P_G,), _ref(IID_IAUDIO_SESSION_CONTROL2), rel=rel)):
        return None
    try:
        is_sys = int(res(c2, 15, _L)(c2)) == _S_OK
        if is_sys or _wc._hr_failed(int(res(c2, 14, _L, _P(_DW))(c2, _ref(pv)))):
            return None
    finally:
        rel(c2)
    if (pid := int(pv.value)) <= 0 or pid == 4 or pid not in pid_map:
        return None
    f_pk = float(_qi_scalar(c_ptr, IID_IAUDIO_METER_INFORMATION, 3, ctypes.c_float, res, rel) or 0)
    pk = max(0.0, min(1.0, f_pk)) if math.isfinite(f_pk) else 0.0
    mu = bool(_qi_scalar(c_ptr, IID_ISIMPLE_AUDIO_VOLUME, 6, wintypes.BOOL, res, rel) or 0)
    return ActiveAudioSession(pid=pid, exe_name=pid_map[pid], peak=pk, muted=mu)
def _enum_sessions(
    mgr: int, pid_map: dict[int, str], min_peak: float, res: _Res, rel: _Rel
) -> tuple[ActiveAudioSession, ...]:
    if not (se := _out_ptr(res, mgr, 5, (), rel=rel)):
        return ()
    cnt, by_pid = _INT(0), dict[int, ActiveAudioSession]()
    with contextlib.ExitStack() as st:
        st.callback(rel, se)
        if _wc._hr_failed(int(res(se, 3, _L, _P(_INT))(se, _ref(cnt)))):
            return ()
        for idx in range(min(max(0, int(cnt.value)), 256)):
            if not (cp := _out_ptr(res, se, 4, (_INT,), idx, rel=rel)):
                continue
            try:
                s = _probe_session(cp, pid_map, res, rel)
            finally:
                rel(cp)
            if s is not None:
                p = by_pid.get(s.pid)
                by_pid[s.pid] = s if p is None else ActiveAudioSession(
                    s.pid, s.exe_name, max(p.peak, s.peak), p.muted and s.muted)
    return tuple(sorted((s for s in by_pid.values() if s.peak >= min_peak),
                        key=lambda x: (not x.muted, x.peak, -x.pid), reverse=True))
def list_active_audio_sessions(
    *, min_peak: float = 0.0, _platform: str | None = None,
    _ole32_loader: Callable[[], Any] | None = None, _k32_loader: Callable[[], Any] | None = None,
    _vtable_resolver: _Res | None = None, _releaser: _Rel | None = None,
) -> tuple[ActiveAudioSession, ...]:
    """Discover active render audio sessions via COM + Toolhelp32 (Zero OpenProcess, Zero PII)."""
    if (sys.platform if _platform is None else _platform) != "win32":
        return ()
    res, rel = _vtable_resolver or _wc._vtable_func, _releaser or _wc.com_release
    with contextlib.ExitStack() as st:
        try:
            cands = _pl.enumerate_audio_candidate_processes(
                limit=2048, _platform="win32", _k32_loader=_k32_loader)
            if not (pid_map := {c.pid: c.exe_name for c in cands}):
                return ()
            ole32 = (_ole32_loader or _wc._load_ole32)()
            co_hr = int(ole32.CoInitializeEx(None, _wc.COINIT_MULTITHREADED))
            if not _wc._hr_failed(co_hr):
                st.callback(_wc._co_uninit_if_same_thread, ole32, None, "SessionProbe")
            elif (co_hr & 0xFFFFFFFF) != _wc.RPC_E_CHANGED_MODE:
                return ()
            st.callback(rel, ep := _wc._create_device_enumerator(ole32))
            if not (
                dev := _out_ptr(res, ep, 4, (_INT, _INT), _wc.E_RENDER, _wc.E_CONSOLE, rel=rel)
            ):
                return ()
            st.callback(rel, dev)
            mgr = _out_ptr(
                res, dev, 3, (_P_G, _DW, _VP), _ref(IID_IAUDIO_SESSION_MANAGER2),
                _wc.CLSCTX_ALL, None, rel=rel,
            )
            if not mgr:
                return ()
            st.callback(rel, mgr)
            return _enum_sessions(mgr, pid_map, float(min_peak), res, rel)
        except Exception as exc:
            logger.debug("list_active_audio_sessions degraded: %s", _wc.sanitize_audio_error(exc))
            return ()
def _get_cli(p: int | None) -> _ImmNotifyComObj | None:
    with _PIN_LOCK:
        return _PINNED.get(int(p)) if p else None
def _nt_qi(this_p: int | None, riid_p: int | None, ppv: int | None) -> int:
    try:
        if not ppv:
            return _E_POINTER
        ctypes.cast(ppv, _P_VP).contents.value = 0
        with _PIN_LOCK:
            if not riid_p or (obj := _get_cli(this_p)) is None:
                return _E_POINTER if not riid_p else _E_FAIL
            if ctypes.string_at(riid_p, 16) not in _NOTIFY_IIDS:
                return _E_NOINTERFACE
            if obj.add_ref() == 0:
                return _E_FAIL
            ctypes.cast(ppv, _P_VP).contents.value = obj.com_ptr
            return _S_OK
    except BaseException:
        return _E_FAIL
def _sig(p: int | None, k: str) -> int:
    return o.signal(k) if (o := _get_cli(p)) else _S_OK
_NT_CBS = (
    _WFN(_L, _VP, _VP, _VP)(_nt_qi),
    _WFN(_UL, _VP)(lambda p: o.add_ref() if (o := _get_cli(p)) else 0),
    _WFN(_UL, _VP)(lambda p: o.release() if (o := _get_cli(p)) else 0),
    _WFN(_L, _VP, _VP, _DW)(lambda p, _d, _s: _sig(p, "device_state_changed")),
    _WFN(_L, _VP, _VP)(lambda _t, _p: _S_OK), _WFN(_L, _VP, _VP)(lambda _t, _p: _S_OK),
    _WFN(_L, _VP, _INT, _INT, _VP)(lambda p, _f, _r, _d: _sig(p, "default_device_changed")),
    _WFN(_L, _VP, _VP, _wc.PropertyKey)(lambda _t, _p, _k: _S_OK),
)
_NT_VTABLE = (_VP * len(_NT_CBS))(*(ctypes.cast(c, _VP).value for c in _NT_CBS))
class _ImmNotifyComObj:
    """Pinned pure-ctypes IMMNotificationClient + IAgileObject (async signal only)."""
    def __init__(self, on_signal: Callable[[str], None]) -> None:
        self._on_signal, self._refcount, self._active = on_signal, 1, True
        self._cell = _VP(ctypes.addressof(_NT_VTABLE))
        self.com_ptr: int = ctypes.addressof(self._cell)
        with _PIN_LOCK:
            _PINNED[self.com_ptr] = self
    def add_ref(self) -> int:
        with _PIN_LOCK:
            self._refcount = (self._refcount + 1) if self._refcount > 0 else 0
            return self._refcount
    def release(self) -> int:
        with _PIN_LOCK:
            self._refcount = max(0, self._refcount - 1)
            if self._refcount == 0:
                self._active = False
                _PINNED.pop(self.com_ptr, None)
            return self._refcount
    def deactivate(self) -> None:
        with _PIN_LOCK:
            self._active = False
    def signal(self, kind: str) -> int:
        with _PIN_LOCK:
            cb = self._on_signal if self._active else None
        if cb is not None:
            with contextlib.suppress(BaseException):
                cb(kind)
        return _S_OK


@dataclass(slots=True)
class _WatcherSession:
    stop_evt: threading.Event
    ready_evt: threading.Event
    on_change: Callable[[str], None] | None
    result: bool = False
    abandoned: bool = False
    started: bool = False
    cli: _ImmNotifyComObj | None = None
    thread: threading.Thread | None = None


class DefaultAudioHijackWatcher:
    """Zero-polling Win11 IMMNotificationClient watcher (async signal only, zero COM in cb)."""
    def __init__(
        self, *, _platform: str | None = None, _ole32_loader: Callable[[], Any] | None = None,
        _vtable_resolver: _Res | None = None, _releaser: _Rel | None = None,
        _start_timeout_s: float = 2.0,
    ) -> None:
        self._platform = sys.platform if _platform is None else _platform
        self._ole32 = _ole32_loader or _wc._load_ole32
        self._res, self._rel = _vtable_resolver or _wc._vtable_func, _releaser or _wc.com_release
        self._start_timeout_s = max(0.01, float(_start_timeout_s))
        self._lock = threading.Lock()
        self._cb_depth: dict[int, int] = {}
        self._started_ok = self._stop_requested = False
        self._stop_evt: threading.Event | None = None
        self._session: _WatcherSession | None = None
        self.changed_event = threading.Event()
        self._thread: threading.Thread | None = None
    def _dispatch(self, sess: _WatcherSession, kind: str) -> None:
        tid = threading.get_ident()
        with self._lock:
            if (
                self._session is not sess
                or self._stop_requested
                or sess.abandoned
                or sess.stop_evt.is_set()
            ):
                return
            self._cb_depth[tid] = self._cb_depth.get(tid, 0) + 1
            self.changed_event.set()
            cb = sess.on_change
        try:
            if cb is not None:
                cb(kind)
        finally:
            with self._lock:
                rem = self._cb_depth.get(tid, 1) - 1
                if rem <= 0:
                    self._cb_depth.pop(tid, None)
                else:
                    self._cb_depth[tid] = rem
    def _unregister_cb(self, enum_ptr: int, cli: _ImmNotifyComObj) -> None:
        cli.deactivate()
        with contextlib.suppress(Exception):
            self._res(enum_ptr, 7, _L, _VP)(enum_ptr, cli.com_ptr)
    def _register_session(
        self, sess: _WatcherSession, cli: _ImmNotifyComObj, st: contextlib.ExitStack
    ) -> tuple[int, bool]:
        if sess.stop_evt.is_set() or sess.abandoned:
            return 0, False
        ole32 = self._ole32()
        co_hr = int(ole32.CoInitializeEx(None, _wc.COINIT_MULTITHREADED))
        if not _wc._hr_failed(co_hr):
            st.callback(_wc._co_uninit_if_same_thread, ole32, None, "HijackWatcher")
        elif (co_hr & 0xFFFFFFFF) != _wc.RPC_E_CHANGED_MODE:
            return 0, False
        enum_ptr = _wc._create_device_enumerator(ole32)
        st.callback(self._rel, enum_ptr)
        hr = int(self._res(enum_ptr, 6, _L, _VP)(enum_ptr, cli.com_ptr))
        registered = not _wc._hr_failed(hr)
        if registered:
            st.callback(self._unregister_cb, enum_ptr, cli)
        with self._lock:
            ok = (
                registered
                and not sess.stop_evt.is_set()
                and not sess.abandoned
                and self._session is sess
            )
            sess.result = ok
            if self._session is sess:
                self._started_ok = ok
            if not ok:
                cli.deactivate()
        return enum_ptr, registered
    def _run_thread(self, sess: _WatcherSession) -> None:
        cli = _ImmNotifyComObj(lambda k: self._dispatch(sess, k))
        with self._lock:
            sess.cli = cli
            if sess.abandoned or sess.stop_evt.is_set() or self._session is not sess:
                cli.deactivate()
        with contextlib.ExitStack() as st:
            st.callback(cli.release)
            st.callback(cli.deactivate)
            registered = False
            try:
                _enum_ptr, registered = self._register_session(sess, cli, st)
            except Exception as exc:
                logger.debug("HijackWatcher failed: %s", _wc.sanitize_audio_error(exc))
            finally:
                sess.ready_evt.set()
            if registered and not sess.abandoned and not sess.stop_evt.is_set():
                sess.stop_evt.wait()
    def _session_ok_locked(self, sess: _WatcherSession) -> bool:
        return bool(
            sess.result
            and not sess.abandoned
            and not sess.stop_evt.is_set()
            and not self._stop_requested
            and self._session is sess
        )
    def _create_or_get_session(
        self, on_change: Callable[[str], None] | None
    ) -> tuple[_WatcherSession | None, _WatcherSession | None]:
        with self._lock:
            cur = self._session
            alive = (
                cur is not None
                and not self._stop_requested
                and not cur.abandoned
                and not cur.stop_evt.is_set()
                and cur.started
                and cur.thread is not None
                and (cur.thread.is_alive() or not cur.ready_evt.is_set())
            )
            if alive:
                return cur, None
            if cur is not None:
                cur.abandoned = True
                cur.stop_evt.set()
            if self._stop_evt is not None:
                self._stop_evt.set()
            sess = _WatcherSession(threading.Event(), threading.Event(), on_change)
            th = threading.Thread(
                target=self._run_thread, args=(sess,), name="dsb-audio-hijack", daemon=True
            )
            sess.thread = th
            self._session, self._stop_evt = sess, sess.stop_evt
            self._stop_requested = self._started_ok = False
            self._thread = th
            try:
                th.start()
                sess.started = True
            except BaseException:
                sess.abandoned = True
                sess.stop_evt.set()
                sess.ready_evt.set()
                self._session = self._stop_evt = self._thread = None
                self._started_ok = False
                raise
            return None, sess
    def start(self, on_change: Callable[[str], None] | None = None) -> bool:
        if self._platform != "win32":
            return False
        existing, new_sess = self._create_or_get_session(on_change)
        if existing is not None:
            ready = existing.ready_evt.wait(timeout=self._start_timeout_s)
            with self._lock:
                return ready and self._session_ok_locked(existing)
        if new_sess is None or new_sess.thread is None:
            return False
        ready = new_sess.ready_evt.wait(timeout=self._start_timeout_s)
        cli_to_deact: _ImmNotifyComObj | None = None
        with self._lock:
            if not ready:
                new_sess.abandoned = True
                new_sess.stop_evt.set()
                cli_to_deact = new_sess.cli
                if self._session is new_sess:
                    self._session = self._stop_evt = self._thread = None
                    self._started_ok = False
                ok = False
            else:
                ok = self._session_ok_locked(new_sess)
        if cli_to_deact is not None:
            cli_to_deact.deactivate()
        return ok
    def stop(self) -> None:
        cli_to_deact: _ImmNotifyComObj | None = None
        with self._lock:
            self._stop_requested = True
            self._started_ok = False
            sess, self._session = self._session, None
            stop_evt, self._stop_evt = self._stop_evt, None
            th = sess.thread if sess is not None else self._thread
            in_cb = self._cb_depth.get(threading.get_ident(), 0) > 0
            if sess is not None:
                sess.abandoned = True
                sess.stop_evt.set()
                cli_to_deact = sess.cli
            if stop_evt is not None:
                stop_evt.set()
            self._thread = None
        if cli_to_deact is not None:
            cli_to_deact.deactivate()
        if th is not None and not in_cb and th is not threading.current_thread() and th.is_alive():
            th.join(timeout=2.0)
__all__ = ["IID_IAUDIO_METER_INFORMATION", "IID_IAUDIO_SESSION_CONTROL2",
           "IID_IAUDIO_SESSION_MANAGER2", "IID_IMM_NOTIFICATION_CLIENT", "IID_ISIMPLE_AUDIO_VOLUME",
           "ActiveAudioSession", "DefaultAudioHijackWatcher", "list_active_audio_sessions"]
