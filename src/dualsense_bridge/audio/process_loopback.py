"""Win11 per-process WASAPI loopback capture via ActivateAudioInterfaceAsync (Layer 1)."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import math
import ntpath
import sys
import threading
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.audio import wasapi_com as _wc
from dualsense_bridge.audio._com_primitives import (
    _AUDIO_CTRL_RE,
    _claim_same_thread_co_init_locked,
    _drain_wasapi_io_locked,
)

logger = logging.getLogger(__name__)

ProcessLoopbackModeName = Literal["include_tree", "exclude_tree"]
_VALID_LOOPBACK_MODES: frozenset[str] = frozenset({"include_tree", "exclude_tree"})

MIN_PROCESS_LOOPBACK_BUILD: int = 20348
VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK: str = "VAD\\Process_Loopback"
AUDIOCLIENT_ACTIVATION_TYPE_DEFAULT, AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK = 0, 1
PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE: int = 0
PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE: int = 1
VT_BLOB, TH32CS_SNAPPROCESS, RPC_E_CHANGED_MODE = 65, 0x00000002, _wc.RPC_E_CHANGED_MODE
_S_OK, _E_NOINTERFACE, _E_POINTER, _E_FAIL = 0, -0x7FFF_BFFE, -0x7FFF_BFFD, -0x7FFF_BFFB

_g = _wc.make_guid
IID_IUNKNOWN = _g(0x00000000, 0x0000, 0x0000, (0xC0, 0, 0, 0, 0, 0, 0, 0x46))
IID_IAGILE_OBJECT = _g(0x94EA2B94, 0xE9CC, 0x49E0, (0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90))
IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER = _g(
    0x41D949AB, 0x9862, 0x444A, (0x80, 0xF6, 0xC2, 0x61, 0x33, 0x4D, 0xA5, 0xEB)
)
_SUPPORTED_HANDLER_IIDS = frozenset({
    IID_IUNKNOWN.to_bytes(), IID_IAGILE_OBJECT.to_bytes(),
    IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER.to_bytes(),
})
_EXCLUDED_PROCESS_NAMES: frozenset[str] = frozenset({"system", "system idle process"})
_MAX_TOOLHELP_ITERATIONS: int = 32_768

_byref, _P = ctypes.byref, ctypes.POINTER
_WFN: Any = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
_LONG, _INT, _VOIDP, _I64 = ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_int64
_DWORD, _UINT, _ULONG, _WORD = wintypes.DWORD, wintypes.UINT, wintypes.ULONG, wintypes.WORD
_LPCWSTR = wintypes.LPCWSTR
_P_GUID, _P_VOIDP, _P_UINT, _P_DWORD, _P_U64 = (
    _P(_wc.ComGuid), _P(_VOIDP), _P(_UINT), _P(_DWORD), _P(ctypes.c_uint64)
)
_QI_PROTO, _REF_PROTO = _WFN(_LONG, _VOIDP, _VOIDP, _VOIDP), _WFN(_ULONG, _VOIDP)
_ACT_PROTO = _WFN(_LONG, _VOIDP, _VOIDP)
_LD = Callable[[], Any] | None
_VR = Callable[..., Any] | None
_RL = Callable[[int | None], None] | None
_StereoFrames = list[tuple[float, float]]
_NONE_A: Any = None
_NONE_I: int | None = None
_PIN_LOCK = threading.RLock()
_PINNED_HANDLERS: dict[int, ComActivationCompletionHandler] = {}


class AudioClientProcessLoopbackParams(ctypes.Structure):
    """Windows AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS (8B, natural alignment)."""
    _fields_ = [("TargetProcessId", _DWORD), ("ProcessLoopbackMode", _DWORD)]


class AudioClientActivationParams(ctypes.Structure):
    """Windows AUDIOCLIENT_ACTIVATION_PARAMS (12B, natural alignment)."""
    _fields_ = [
        ("ActivationType", _DWORD), ("ProcessLoopbackParams", AudioClientProcessLoopbackParams)
    ]


class BlobPropVariant(ctypes.Structure):
    """PROPVARIANT.blob (VT_BLOB) with natural Windows ABI alignment (24B on x64)."""
    _fields_ = [
        ("vt", _WORD), ("wReserved1", _WORD), ("wReserved2", _WORD), ("wReserved3", _WORD),
        ("cbSize", _ULONG), ("pBlobData", _VOIDP),
    ]


class ProcessEntry32W(ctypes.Structure):
    """Exact tlhelp32.h PROCESSENTRY32W layout (568B on x64, 556B on x86)."""
    _fields_ = [
        ("dwSize", _DWORD), ("cntUsage", _DWORD), ("th32ProcessID", _DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", _DWORD),
        ("cntThreads", _DWORD), ("th32ParentProcessID", _DWORD),
        ("pcPriClassBase", wintypes.LONG), ("dwFlags", _DWORD), ("szExeFile", wintypes.WCHAR * 260),
    ]


class ProcessLoopbackUnsupportedError(RuntimeError):
    """Raised when per-process WASAPI loopback is unsupported on the host OS/build."""


@dataclass(frozen=True, slots=True)
class ProcessCandidate:
    """Privacy-safe process descriptor (PID + sanitized basename only, zero PII)."""
    pid: int
    exe_name: str

    def to_dict(self) -> dict[str, Any]:
        return {"pid": self.pid, "exe_name": self.exe_name}


_hr_failed = _wc._hr_failed


def _check_hr(action: str, hr: int) -> None:
    if _hr_failed(hr):
        _wc._raise_wasapi_hr(action, hr)


def _req_int(name: str, val: object, lo: int, hi: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < lo:
        raise ValueError(f"{name} must be an int >= {lo}, got {val!r}")
    if hi is not None and val > hi:
        raise ValueError(f"{name} must be <= {hi}, got {val!r}")
    return val


def _pos_float(name: str, val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(val).__name__}")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise ValueError(f"{name} exceeds float range") from exc
    if not math.isfinite(fval) or fval <= 0.0:
        raise ValueError(f"{name} must be finite > 0, got {val!r}")
    return fval


def _release_com_ptr(
    ptr: int | None, releaser: _RL, custom_vtable: bool, resolver: Callable[..., Any]
) -> None:
    if not ptr:
        return
    with contextlib.suppress(Exception):
        if releaser is not None:
            releaser(ptr)
        elif custom_vtable:
            resolver(ptr, 2, _ULONG)(ptr)
        else:
            _wc.com_release(ptr)


def is_process_loopback_supported(
    os_build: int | None = None, *, platform: str | None = None
) -> bool:
    """Return True iff running on Windows build >= 20348 (Win11 / Server 2022+)."""
    if os_build is not None:
        _req_int("os_build", os_build, 0)
    if (sys.platform if platform is None else platform) != "win32":
        return False
    build = int(sys.getwindowsversion().build) if os_build is None else os_build
    return build >= MIN_PROCESS_LOOPBACK_BUILD


def _load_mmdevapi() -> Any:
    mm = _wc._load_system_dll("mmdevapi")
    fn = mm.ActivateAudioInterfaceAsync
    fn.argtypes, fn.restype = [_LPCWSTR, _P_GUID, _P(BlobPropVariant), _VOIDP, _P_VOIDP], _LONG
    return mm


def _bind_kernel32_toolhelp() -> Any:
    k32, pe, b = _wc._load_system_dll("kernel32"), _P(ProcessEntry32W), wintypes.BOOL
    sn = k32.CreateToolhelp32Snapshot
    sn.argtypes, sn.restype = [_DWORD, _DWORD], _VOIDP
    k32.Process32FirstW.argtypes, k32.Process32FirstW.restype = [_VOIDP, pe], b
    k32.Process32NextW.argtypes, k32.Process32NextW.restype = [_VOIDP, pe], b
    k32.CloseHandle.argtypes, k32.CloseHandle.restype = [_VOIDP], b
    return k32


def _lookup_handler(this_ptr: int | None) -> ComActivationCompletionHandler | None:
    with _PIN_LOCK:
        return _PINNED_HANDLERS.get(int(this_ptr)) if this_ptr else None


def _thunk_qi(this_ptr: int | None, riid_ptr: int | None, ppv_out: int | None) -> int:
    try:
        if not ppv_out:
            return _E_POINTER
        out_slot = ctypes.cast(ppv_out, _P_VOIDP)
        out_slot.contents.value = 0
        with _PIN_LOCK:
            h = _lookup_handler(this_ptr)
            if h is None:
                return _E_FAIL
            if not riid_ptr:
                return _E_POINTER
            if ctypes.string_at(riid_ptr, 16) not in _SUPPORTED_HANDLER_IIDS:
                return _E_NOINTERFACE
            if h._add_ref() == 0:
                return _E_FAIL
            out_slot.contents.value = h.com_ptr
            return _S_OK
    except BaseException:
        return _E_FAIL


def _thunk_addref(this_ptr: int | None) -> int:
    try:
        with _PIN_LOCK:
            h = _lookup_handler(this_ptr)
            return h._add_ref() if h is not None else 0
    except BaseException:
        return 0


def _thunk_release(this_ptr: int | None) -> int:
    try:
        return h.release() if (h := _lookup_handler(this_ptr)) is not None else 0
    except BaseException:
        return 0


def _thunk_complete(this_ptr: int | None, operation_ptr: int | None) -> int:
    try:
        return h._activate_completed(operation_ptr) if (h := _lookup_handler(this_ptr)) else _E_FAIL
    except BaseException:
        return _E_FAIL


_HANDLER_CALLBACKS = (
    _QI_PROTO(_thunk_qi), _REF_PROTO(_thunk_addref),
    _REF_PROTO(_thunk_release), _ACT_PROTO(_thunk_complete),
)
_HANDLER_VTABLE = (_VOIDP * 4)(*(ctypes.cast(cb, _VOIDP).value for cb in _HANDLER_CALLBACKS))


class ComActivationCompletionHandler:
    """Thread-safe pure-ctypes IActivateAudioInterfaceCompletionHandler + IAgileObject."""

    def __init__(
        self,
        *,
        _vtable_resolver: _VR = None,
        _releaser: _RL = None,
        defer_result_read: bool = False,
    ) -> None:
        if not isinstance(defer_result_read, bool):
            raise ValueError(
                f"defer_result_read must be a bool, got {type(defer_result_read).__name__}"
            )
        self._custom_vtable, self._releaser = _vtable_resolver is not None, _releaser
        self._vtable_resolver = _vtable_resolver or _wc._vtable_func
        self._defer_result_read = defer_result_read
        self.event, self._refcount = threading.Event(), 1
        self._completed = self._abandoned = False
        self._activate_hr = self._activated_unk = _NONE_I
        self._obj_cell = _VOIDP(ctypes.addressof(_HANDLER_VTABLE))
        self.com_ptr: int = ctypes.addressof(self._obj_cell)
        with _PIN_LOCK:
            _PINNED_HANDLERS[self.com_ptr] = self

    @property
    def refcount(self) -> int:
        with _PIN_LOCK:
            return self._refcount

    def _release_ptr(self, ptr: int | None) -> None:
        _release_com_ptr(ptr, self._releaser, self._custom_vtable, self._vtable_resolver)

    def _add_ref(self) -> int:
        with _PIN_LOCK:
            if self._refcount <= 0:
                return 0
            self._refcount += 1
            return self._refcount

    def release(self) -> int:
        to_release: int | None = None
        with _PIN_LOCK:
            if self._refcount > 0:
                self._refcount -= 1
            rem = self._refcount
            if rem == 0:
                _PINNED_HANDLERS.pop(self.com_ptr, None)
                to_release, self._activated_unk = self._activated_unk, None
        if to_release:
            self._release_ptr(to_release)
        return rem

    def abandon(self) -> None:
        with _PIN_LOCK:
            self._abandoned, to_rel, self._activated_unk = True, self._activated_unk, None
        if to_rel:
            self._release_ptr(to_rel)

    def take_result(self) -> tuple[bool, int | None, int | None]:
        with _PIN_LOCK:
            self._abandoned = True
            if not self._completed:
                return False, None, None
            hr, unk, self._activated_unk = self._activate_hr, self._activated_unk, None
            return True, hr, unk

    def _read_activate_result(
        self, operation_ptr: int, unk_ptr: ctypes.c_void_p
    ) -> tuple[int, int | None, int | None]:
        op, act_hr = int(operation_ptr), _LONG(_E_FAIL)
        get_res = self._vtable_resolver(op, 3, _LONG, _P(_LONG), _P_VOIDP)
        call_hr = int(get_res(op, _byref(act_hr), _byref(unk_ptr)))
        raw_unk = int(unk_ptr.value) if unk_ptr.value else None
        unk_ptr.value = 0
        if _hr_failed(call_hr):
            return call_hr, None, raw_unk
        return int(act_hr.value), raw_unk, None

    def read_deferred_result(self, operation_ptr: int) -> tuple[int, int | None]:
        """Read GetActivateResult on the caller thread (same COM apartment for MTA & STA)."""
        if not operation_ptr:
            return _E_POINTER, None
        unk_ptr = _VOIDP(0)
        to_release: int | None = None
        unk_val: int | None = None
        try:
            act_hr, unk_val, to_release = self._read_activate_result(operation_ptr, unk_ptr)
            if _hr_failed(act_hr) and unk_val is not None:
                to_release, unk_val = unk_val, None
            return act_hr, unk_val
        except BaseException:
            raw_left = int(unk_ptr.value) if unk_ptr.value else None
            uncommitted = unk_val if unk_val is not None else raw_left
            if uncommitted is not None and to_release is None:
                to_release = uncommitted
            raise
        finally:
            if to_release:
                self._release_ptr(to_release)

    def _activate_completed(self, operation_ptr: int | None) -> int:
        if self._defer_result_read:
            with _PIN_LOCK:
                self._completed = True
            self.event.set()
            return _S_OK
        with _PIN_LOCK:
            if self._completed:
                return _S_OK
        to_release: int | None = None
        unk_val: int | None = None
        unk_ptr = _VOIDP(0)
        try:
            act_hr_val = _E_POINTER
            if operation_ptr:
                act_hr_val, unk_val, to_release = self._read_activate_result(operation_ptr, unk_ptr)
            with _PIN_LOCK:
                if not self._completed:
                    self._completed, self._activate_hr = True, act_hr_val
                    if not self._abandoned:
                        self._activated_unk, unk_val = unk_val, None
                if unk_val is not None and to_release is None:
                    to_release, unk_val = unk_val, None
        except BaseException:
            raw_left = int(unk_ptr.value) if unk_ptr.value else None
            uncommitted = unk_val if unk_val is not None else raw_left
            if uncommitted is not None and to_release is None:
                to_release = uncommitted
            with _PIN_LOCK:
                if not self._completed:
                    self._completed, self._activate_hr = True, _E_FAIL
            return _E_FAIL
        finally:
            if to_release:
                self._release_ptr(to_release)
            self.event.set()
        return _S_OK


class _UnsetIncludeTree:
    pass


_UNSET_INCLUDE_TREE = _UnsetIncludeTree()


def _resolve_loopback_mode(
    mode: ProcessLoopbackModeName | None, include_tree: bool | _UnsetIncludeTree
) -> tuple[ProcessLoopbackModeName, bool]:
    has_inc = not isinstance(include_tree, _UnsetIncludeTree)
    if has_inc and not isinstance(include_tree, bool):
        raise ValueError(f"include_tree must be a bool, got {type(include_tree).__name__}")
    if mode is not None:
        if not isinstance(mode, str) or mode not in _VALID_LOOPBACK_MODES:
            raise ValueError(f"mode must be 'include_tree' or 'exclude_tree', got {mode!r}")
        inc = mode == "include_tree"
        if has_inc and include_tree != inc:
            raise ValueError(
                f"Conflicting process loopback options: mode={mode!r}, "
                f"include_tree={include_tree!r}"
            )
        return mode, inc
    eff_inc = bool(include_tree) if has_inc else True
    return ("include_tree" if eff_inc else "exclude_tree"), eff_inc


class Win32ProcessLoopbackCapture:
    """Win11 per-process WASAPI 2-ch 48kHz float32 loopback implementing CaptureSource."""

    def __init__(
        self, target_pid: int, *, include_tree: bool | _UnsetIncludeTree = _UNSET_INCLUDE_TREE,
        mode: ProcessLoopbackModeName | None = None, os_build: int | None = None,
        activation_timeout_s: float = 3.0, _platform: str | None = None,
        _ole32_loader: _LD = None, _k32_loader: _LD = None, _mmdevapi_loader: _LD = None,
        _vtable_resolver: _VR = None, _releaser: _RL = None,
    ) -> None:
        """Initialize Win11 per-process WASAPI loopback capture for ``target_pid``.

        Explicit ``mode="include_tree"`` captures ``target_pid`` and its child tree
        (``PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE = 0``);
        ``mode="exclude_tree"`` (or legacy ``include_tree=False``) captures all OTHER
        system audio while excluding ``target_pid`` and its child tree (mode = 1).
        """
        resolved_mode, resolved_inc = _resolve_loopback_mode(mode, include_tree)
        self._target_pid = _req_int("target_pid", target_pid, 1, 0xFFFFFFFF)
        self._loopback_mode: ProcessLoopbackModeName = resolved_mode
        self._include_tree = resolved_inc
        self._os_build = None if os_build is None else _req_int("os_build", os_build, 0)
        self._activation_timeout_s = _pos_float("activation_timeout_s", activation_timeout_s)
        self._platform = sys.platform if _platform is None else _platform
        self._ole32_loader, self._k32_loader = (
            _ole32_loader or _wc._load_ole32, _k32_loader or _wc._bind_kernel32_events
        )
        self._mm_loader = _mmdevapi_loader or _load_mmdevapi
        self._custom_vtable, self._releaser = _vtable_resolver is not None, _releaser
        self._vtable_resolver = _vtable_resolver or _wc._vtable_func
        lbl = "tree" if self._include_tree else "exclude-tree"
        self._endpoint_name = f"Process Loopback (PID {self._target_pid}, {lbl})"
        self._ole32 = self._k32 = self._fn_get_next = self._fn_get_buf = self._fn_rel_buf = _NONE_A
        self._client, self._capture, self._event, self._co_init = _NONE_I, _NONE_I, _NONE_I, False
        self._co_init_tid: int | None = None
        self._io_cond = threading.Condition(threading.Lock())
        self._open_lock = threading.Lock()
        self._lifecycle_gen: int = 0
        self._active_handler: ComActivationCompletionHandler | None = None
        self._closing: bool = False
        self._io_inflight: int = 0

    def __enter__(self) -> Win32ProcessLoopbackCapture:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def endpoint_name(self) -> str:
        return self._endpoint_name

    @property
    def target_pid(self) -> int:
        return self._target_pid

    @property
    def include_tree(self) -> bool:
        return self._include_tree

    @property
    def loopback_mode(self) -> ProcessLoopbackModeName:
        return self._loopback_mode

    def _release_ptr(self, ptr: int | None) -> None:
        _release_com_ptr(ptr, self._releaser, self._custom_vtable, self._vtable_resolver)

    def _resolve_capture_vtable(self, cap: int) -> tuple[Any, Any, Any]:
        res = self._vtable_resolver
        return (
            res(cap, 5, _LONG, _P_UINT),
            res(cap, 3, _LONG, _P_VOIDP, _P_UINT, _P_DWORD, _P_U64, _P_U64),
            res(cap, 4, _LONG, _UINT),
        )

    def _bind_capture_vtable(self) -> None:
        if not self._capture:
            return
        self._fn_get_next, self._fn_get_buf, self._fn_rel_buf = self._resolve_capture_vtable(
            self._capture
        )

    def _cleanup_activation(
        self,
        handler: ComActivationCompletionHandler,
        activated_unk: int | None,
        op_ptr_val: int | None,
    ) -> None:
        try:
            handler.abandon()
        finally:
            try:
                self._release_ptr(activated_unk)
            finally:
                try:
                    self._release_ptr(op_ptr_val)
                finally:
                    handler.release()

    def _qi_audio_client(self, activated_unk: int) -> int:
        client_ptr = _VOIDP(0)
        qi = self._vtable_resolver(activated_unk, 0, _LONG, _P_GUID, _P_VOIDP)
        hr_qi = int(qi(activated_unk, _byref(_wc.IID_IAUDIO_CLIENT), _byref(client_ptr)))
        if _hr_failed(hr_qi) or not client_ptr.value:
            self._release_ptr(int(client_ptr.value) if client_ptr.value else None)
            _wc._raise_wasapi_hr("IUnknown::QueryInterface(IAudioClient)", hr_qi)
        return int(client_ptr.value)

    def _activate_loopback_client(
        self, mmdevapi: Any, *, expected_gen: int | None = None
    ) -> int:
        lb_mode = (
            PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE
            if self._include_tree
            else PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE
        )
        act = AudioClientActivationParams(
            AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
            AudioClientProcessLoopbackParams(self._target_pid, lb_mode),
        )
        pv = BlobPropVariant(VT_BLOB, 0, 0, 0, ctypes.sizeof(act), ctypes.addressof(act))
        vr = self._vtable_resolver if self._custom_vtable else None
        handler = ComActivationCompletionHandler(
            _vtable_resolver=vr, _releaser=self._releaser, defer_result_read=True
        )
        op_ptr, activated_unk = _VOIDP(0), None
        try:
            with self._io_cond:
                if self._closing or (
                    expected_gen is not None and self._lifecycle_gen != expected_gen
                ):
                    raise OSError("Process loopback open aborted by concurrent close()")
                self._active_handler = handler
            hr_a = int(mmdevapi.ActivateAudioInterfaceAsync(
                VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK, _byref(_wc.IID_IAUDIO_CLIENT),
                _byref(pv), handler.com_ptr, _byref(op_ptr),
            ))
            _check_hr("ActivateAudioInterfaceAsync", hr_a)
            handler.event.wait(timeout=self._activation_timeout_s)
            completed, _, _ = handler.take_result()
            if not completed:
                raise TimeoutError(f"Activation timeout ({self._activation_timeout_s:.2f}s)")
            act_hr, activated_unk = handler.read_deferred_result(
                int(op_ptr.value) if op_ptr.value else 0
            )
            if _hr_failed(act_hr) or not activated_unk:
                _wc._raise_wasapi_hr("ActivateAsync", act_hr)
            return self._qi_audio_client(activated_unk)
        finally:
            with self._io_cond:
                if self._active_handler is handler:
                    self._active_handler = None
            self._cleanup_activation(
                handler, activated_unk, int(op_ptr.value) if op_ptr.value else None
            )

    def _configure_audio_client(
        self, c: int, k32: Any = None
    ) -> tuple[int, int, tuple[Any, Any, Any]]:
        eff_k32 = self._k32 if k32 is None else k32
        fmt, res = _wc.build_capture_float32_format(48_000, 2), self._vtable_resolver
        init_fn = res(c, 3, _LONG, _INT, _DWORD, _I64, _I64, _VOIDP, _VOIDP)
        _check_hr("IAudioClient::Initialize", int(init_fn(
            c, _wc.AUDCLNT_SHAREMODE_SHARED, _wc.WASAPI_LOOPBACK_CAPTURE_FLAGS,
            200_000, 0, _byref(fmt), None,
        )))
        evt_val = eff_k32.CreateEventW(None, False, False, None)
        evt = int(evt_val) if evt_val else None
        if not evt:
            raise OSError("Failed to create process loopback capture event handle")
        capture: int | None = None
        try:
            _check_hr("SetEventHandle", int(res(c, 13, _LONG, _VOIDP)(c, evt)))
            cap_ptr = _VOIDP(0)
            hr_svc = int(res(c, 14, _LONG, _P_GUID, _P_VOIDP)(
                c, _byref(_wc.IID_IAUDIO_CAPTURE_CLIENT), _byref(cap_ptr)
            ))
            if _hr_failed(hr_svc) or not cap_ptr.value:
                self._release_ptr(int(cap_ptr.value) if cap_ptr.value else None)
                _wc._raise_wasapi_hr("IAudioClient::GetService", hr_svc)
            capture = int(cap_ptr.value)
            fns = self._resolve_capture_vtable(capture)
            _check_hr("Loopback Start", int(res(c, 10, _LONG)(c)))
            return evt, capture, fns
        except BaseException:
            try:
                self._release_ptr(capture)
            finally:
                eff_k32.CloseHandle(evt)
            raise

    def _finalize_open_abort(
        self, client: int | None, capture: int | None, evt: int | None,
        k32: Any, ole32: Any, co_init: bool, co_tid: int | None, *, started: bool,
    ) -> None:
        try:
            self._stop_and_release_com(client, capture, stop_client=started)
        finally:
            try:
                if evt and k32:
                    k32.CloseHandle(evt)
            finally:
                if co_init and ole32:
                    _wc._co_uninit_if_same_thread(ole32, co_tid, "Process loopback")

    def open(self) -> None:
        """Activate and start Win11 per-process WASAPI loopback capture."""
        with self._open_lock:
            self.close()
            if not is_process_loopback_supported(self._os_build, platform=self._platform):
                raise ProcessLoopbackUnsupportedError(
                    f"Need Win build >= {MIN_PROCESS_LOOPBACK_BUILD}"
                )
            with self._io_cond:
                self._lifecycle_gen += 1
                my_gen = self._lifecycle_gen
                self._closing = False
            ole32, k32, mm = self._ole32_loader(), self._k32_loader(), self._mm_loader()
            co_init, co_tid = False, None
            client = capture = evt = None
            started = False
            try:
                co_init = _wc._co_init_mta(ole32)
                co_tid = threading.get_ident() if co_init else None
                client = self._activate_loopback_client(mm, expected_gen=my_gen)
                with self._io_cond:
                    if self._closing or self._lifecycle_gen != my_gen:
                        raise OSError("Process loopback open aborted by concurrent close()")
                evt, capture, fns = self._configure_audio_client(client, k32)
                started = True
                with self._io_cond:
                    aborted = self._closing or self._lifecycle_gen != my_gen
                    if not aborted:
                        c_p, cap_p, e_p = client, capture, evt
                        client = capture = evt = None
                        self._ole32, self._k32 = ole32, k32
                        self._client, self._capture, self._event = c_p, cap_p, e_p
                        self._fn_get_next, self._fn_get_buf, self._fn_rel_buf = fns
                        self._co_init, self._co_init_tid = co_init, co_tid
                        co_init = False
                if aborted:
                    raise OSError("Process loopback open aborted by concurrent close()")
            except BaseException:
                self._finalize_open_abort(
                    client, capture, evt, k32, ole32, co_init, co_tid, started=started
                )
                raise

    def _drain_packet(self, get_buf: Any, rel_buf: Any, out: _StereoFrames) -> bool:
        return _wc._drain_capture_packet(
            self._capture, get_buf, rel_buf, out, label="Process loopback"
        )

    def _ensure_capture_vtable(self) -> tuple[Any, Any, Any]:
        if None in (self._fn_get_next, self._fn_get_buf, self._fn_rel_buf):
            self._bind_capture_vtable()
        return self._fn_get_next, self._fn_get_buf, self._fn_rel_buf

    def read_stereo_frames(self, timeout_ms: int = _wc.CAPTURE_WAIT_TIMEOUT_MS) -> _StereoFrames:
        """Wait for WASAPI capture event and drain available 48 kHz float32 stereo frames."""
        safe_timeout = _wc._validate_capture_timeout_ms(timeout_ms)
        with self._io_cond:
            if self._closing or not self._capture or not self._event or not self._k32:
                return []
            cap_ptr, evt, k32 = self._capture, self._event, self._k32
            vtable = self._ensure_capture_vtable()
            if None in vtable:
                return []
            self._io_inflight += 1
        try:
            return _wc._read_capture_stereo_frames(
                cap_ptr,
                evt,
                k32,
                lambda: vtable,
                timeout_ms=safe_timeout,
                label="Process loopback",
                next_pkt_label="GetNextPacketSize",
                is_closing=lambda: self._closing,
            )
        finally:
            with self._io_cond:
                self._io_inflight -= 1
                if self._io_inflight == 0 or self._closing:
                    self._io_cond.notify_all()

    def _stop_and_release_com(
        self, client: int | None, capture: int | None, *, stop_client: bool = True
    ) -> None:
        try:
            if client and stop_client:
                try:
                    self._vtable_resolver(client, 11, _LONG)(client)
                except (OSError, ValueError) as exc:
                    logger.debug("Process loopback IAudioClient::Stop failed: %s", exc)
        finally:
            try:
                self._release_ptr(capture)
            finally:
                self._release_ptr(client)

    def close(self) -> None:
        """Stop stream, release COM interfaces & Win32 event, and uninit COM (idempotent)."""
        with self._io_cond:
            self._closing = True
            self._lifecycle_gen += 1
            active_h = self._active_handler
            self._active_handler = None
            if active_h is not None:
                active_h.abandon()
                active_h.event.set()
            _drain_wasapi_io_locked(self)
            client, capture = self._client, self._capture
            evt, k32 = self._event, self._k32
            self._client = self._capture = self._event = None
            self._fn_get_next = self._fn_get_buf = self._fn_rel_buf = None
            ole32, co_init, co_tid = _claim_same_thread_co_init_locked(self, "Process loopback")
        self._finalize_open_abort(client, capture, evt, k32, ole32, co_init, co_tid, started=True)


def enumerate_audio_candidate_processes(
    *, limit: int = 128, _platform: str | None = None, _k32_loader: _LD = None
) -> list[ProcessCandidate]:
    """Enumerate running non-system processes (strictly PID + sanitized basename, zero PII)."""
    _req_int("limit", limit, 1)
    if (sys.platform if _platform is None else _platform) != "win32":
        return []
    k32 = _bind_kernel32_toolhelp() if _k32_loader is None else _k32_loader()
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap in (_VOIDP(-1).value, -1):
        return []
    by_pid: dict[int, ProcessCandidate] = {}
    try:
        entry = ProcessEntry32W(dwSize=ctypes.sizeof(ProcessEntry32W))
        ok = bool(k32.Process32FirstW(snap, _byref(entry)))
        iters = 0
        while ok and iters < _MAX_TOOLHELP_ITERATIONS:
            iters += 1
            pid = int(entry.th32ProcessID)
            exe = ntpath.basename(_AUDIO_CTRL_RE.sub("", entry.szExeFile).strip()).strip()
            if pid > 0 and pid != 4 and exe and exe.lower() not in _EXCLUDED_PROCESS_NAMES:
                by_pid.setdefault(pid, ProcessCandidate(pid=pid, exe_name=exe))
            ok = bool(k32.Process32NextW(snap, _byref(entry)))
    finally:
        k32.CloseHandle(snap)
    return sorted(by_pid.values(), key=lambda c: (c.exe_name.lower(), c.pid))[:limit]


__all__ = [
    "AUDIOCLIENT_ACTIVATION_TYPE_DEFAULT", "AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK",
    "IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER", "IID_IAGILE_OBJECT", "IID_IUNKNOWN",
    "MIN_PROCESS_LOOPBACK_BUILD", "PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE",
    "PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE", "RPC_E_CHANGED_MODE",
    "TH32CS_SNAPPROCESS", "VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK", "VT_BLOB",
    "AudioClientActivationParams", "AudioClientProcessLoopbackParams", "BlobPropVariant",
    "ComActivationCompletionHandler", "ProcessCandidate", "ProcessEntry32W",
    "ProcessLoopbackModeName", "ProcessLoopbackUnsupportedError", "Win32ProcessLoopbackCapture",
    "enumerate_audio_candidate_processes", "is_process_loopback_supported",
]
