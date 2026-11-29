"""Win11 per-process WASAPI loopback capture via ActivateAudioInterfaceAsync (Layer 1)."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import math
import re
import sys
import threading
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

from dualsense_bridge.audio import wasapi_com as _wc
from dualsense_bridge.audio.wasapi_ctypes import unpack_capture_float32_stereo

logger = logging.getLogger(__name__)

MIN_PROCESS_LOOPBACK_BUILD: int = 20348
VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK: str = "VAD\\Process_Loopback"
AUDIOCLIENT_ACTIVATION_TYPE_DEFAULT, AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK = 0, 1
PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE: int = 0
PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE: int = 1
VT_BLOB, TH32CS_SNAPPROCESS, RPC_E_CHANGED_MODE = 65, 0x00000002, 0x80010106

_S_OK, _E_NOINTERFACE, _E_POINTER, _E_FAIL = 0, -0x7FFF_BFFE, -0x7FFF_BFFD, -0x7FFF_BFFB
IID_IUNKNOWN: _wc.ComGuid = _wc.make_guid(
    0x00000000, 0x0000, 0x0000, (0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46)
)
IID_IAGILE_OBJECT: _wc.ComGuid = _wc.make_guid(
    0x94EA2B94, 0xE9CC, 0x49E0, (0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90)
)
IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER: _wc.ComGuid = _wc.make_guid(
    0x41D949AB, 0x9862, 0x444A, (0x80, 0xF6, 0xC2, 0x61, 0x33, 0x4D, 0xA5, 0xEB)
)
_SUPPORTED_HANDLER_IIDS: frozenset[bytes] = frozenset({
    IID_IUNKNOWN.to_bytes(), IID_IAGILE_OBJECT.to_bytes(),
    IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER.to_bytes(),
})
_EXCLUDED_PROCESS_NAMES: frozenset[str] = frozenset({"system", "system idle process"})
_CTRL_RE = re.compile(r"[\x00-\x1F\x7F]+")

_byref, _LONG, _INT, _VOIDP = ctypes.byref, ctypes.c_long, ctypes.c_int, ctypes.c_void_p
_DWORD, _UINT, _ULONG, _WORD = wintypes.DWORD, wintypes.UINT, wintypes.ULONG, wintypes.WORD
_P_GUID, _P_VOIDP = ctypes.POINTER(_wc.ComGuid), ctypes.POINTER(_VOIDP)
_P_UINT, _P_DWORD, _P_U64 = (
    ctypes.POINTER(_UINT), ctypes.POINTER(_DWORD), ctypes.POINTER(ctypes.c_uint64)
)
_WFN = ctypes.WINFUNCTYPE
_QI_PROTO, _REF_PROTO = _WFN(_LONG, _VOIDP, _VOIDP, _VOIDP), _WFN(_ULONG, _VOIDP)
_ACT_PROTO = _WFN(_LONG, _VOIDP, _VOIDP)
_Loader = Callable[[], Any] | None
_VtableResolver = Callable[..., Any] | None
_Releaser = Callable[[int | None], None] | None
_StereoFrames = list[tuple[float, float]]
_PIN_LOCK = threading.Lock()
_PINNED_HANDLERS: dict[int, ComActivationCompletionHandler] = {}


class AudioClientProcessLoopbackParams(ctypes.Structure):
    """Windows AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS (8B, natural alignment)."""
    _fields_ = [("TargetProcessId", _DWORD), ("ProcessLoopbackMode", _DWORD)]


class AudioClientActivationParams(ctypes.Structure):
    """Windows AUDIOCLIENT_ACTIVATION_PARAMS (12B, natural alignment)."""
    _fields_ = [("ActivationType", _DWORD),
                ("ProcessLoopbackParams", AudioClientProcessLoopbackParams)]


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


def _hr_failed(hr: int) -> bool:
    return (hr & 0x80000000) != 0


def _check_hr(action: str, hr: int) -> None:
    if _hr_failed(hr):
        _wc._raise_wasapi_hr(action, hr)


def _req_int(name: str, value: object, lo: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < lo:
        raise ValueError(f"{name} must be an int >= {lo}, got {value!r}")
    return value


def _pos_float(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive finite number, got {type(value).__name__}")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} exceeds float range") from exc
    if not math.isfinite(fval) or fval <= 0.0:
        raise ValueError(f"{name} must be finite and > 0.0, got {value!r}")
    return fval


def _release_com_ptr(
    ptr: int | None, releaser: _Releaser, custom_vtable: bool, vtable_resolver: Callable[..., Any]
) -> None:
    if not ptr:
        return
    with contextlib.suppress(Exception):
        if releaser is not None:
            releaser(ptr)
        elif custom_vtable:
            vtable_resolver(ptr, 2, _ULONG)(ptr)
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
    mm = ctypes.WinDLL("mmdevapi", use_last_error=True)
    p_blob = ctypes.POINTER(BlobPropVariant)
    mm.ActivateAudioInterfaceAsync.argtypes = [wintypes.LPCWSTR, _P_GUID, p_blob, _VOIDP, _P_VOIDP]
    mm.ActivateAudioInterfaceAsync.restype = _LONG
    return mm


def _bind_kernel32_toolhelp() -> Any:
    k32, pe = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.POINTER(ProcessEntry32W)
    k32.CreateToolhelp32Snapshot.argtypes = [_DWORD, _DWORD]
    k32.CreateToolhelp32Snapshot.restype = _VOIDP
    k32.Process32FirstW.argtypes, k32.Process32FirstW.restype = [_VOIDP, pe], wintypes.BOOL
    k32.Process32NextW.argtypes, k32.Process32NextW.restype = [_VOIDP, pe], wintypes.BOOL
    k32.CloseHandle.argtypes, k32.CloseHandle.restype = [_VOIDP], wintypes.BOOL
    return k32


class ComActivationCompletionHandler:
    """Thread-safe pure-ctypes IActivateAudioInterfaceCompletionHandler + IAgileObject."""

    def __init__(
        self, *, _vtable_resolver: _VtableResolver = None, _releaser: _Releaser = None
    ) -> None:
        self._custom_vtable, self._releaser = _vtable_resolver is not None, _releaser
        self._vtable_resolver = _wc._vtable_func if _vtable_resolver is None else _vtable_resolver
        self._event, self._refcount = threading.Event(), 1
        self._completed, self._abandoned = False, False
        none_i: int | None = None
        self._activate_hr = self._activated_unk = none_i
        self._callbacks = (
            _QI_PROTO(self._query_interface), _REF_PROTO(self._add_ref),
            _REF_PROTO(self._release), _ACT_PROTO(self._activate_completed),
        )
        self._vtable = (_VOIDP * 4)(*(ctypes.cast(cb, _VOIDP).value for cb in self._callbacks))
        self._obj_cell = _VOIDP(ctypes.addressof(self._vtable))
        self._com_ptr: int = ctypes.addressof(self._obj_cell)
        with _PIN_LOCK:
            _PINNED_HANDLERS[self._com_ptr] = self

    @property
    def com_ptr(self) -> int:
        return self._com_ptr

    @property
    def event(self) -> threading.Event:
        return self._event

    @property
    def refcount(self) -> int:
        with _PIN_LOCK:
            return self._refcount

    def _release_ptr(self, ptr: int | None) -> None:
        _release_com_ptr(ptr, self._releaser, self._custom_vtable, self._vtable_resolver)

    def _query_interface(
        self, _this: int | None, riid_ptr: int | None, ppv_out: int | None
    ) -> int:
        try:
            if not ppv_out:
                return _E_POINTER
            out_slot = ctypes.cast(ppv_out, _P_VOIDP)
            out_slot.contents.value = 0
            if not riid_ptr:
                return _E_POINTER
            if ctypes.string_at(riid_ptr, 16) in _SUPPORTED_HANDLER_IIDS:
                self._add_ref(None)
                out_slot.contents.value = self._com_ptr
                return _S_OK
            return _E_NOINTERFACE
        except Exception:
            return _E_FAIL

    def _add_ref(self, _this: int | None) -> int:
        with _PIN_LOCK:
            self._refcount += 1
            _PINNED_HANDLERS[self._com_ptr] = self
            return self._refcount

    def _release(self, _this: int | None) -> int:
        to_release: int | None = None
        with _PIN_LOCK:
            if self._refcount > 0:
                self._refcount -= 1
            remaining = self._refcount
            if remaining == 0:
                _PINNED_HANDLERS.pop(self._com_ptr, None)
                to_release, self._activated_unk = self._activated_unk, None
        if to_release:
            self._release_ptr(to_release)
        return remaining

    def release(self) -> int:
        return self._release(None)

    def abandon(self) -> None:
        with _PIN_LOCK:
            self._abandoned = True
            to_release, self._activated_unk = self._activated_unk, None
        if to_release:
            self._release_ptr(to_release)

    def take_result(self) -> tuple[bool, int | None, int | None]:
        with _PIN_LOCK:
            self._abandoned = True
            if not self._completed:
                return False, None, None
            hr, unk, self._activated_unk = self._activate_hr, self._activated_unk, None
            return True, hr, unk

    def _activate_completed(self, _this: int | None, operation_ptr: int | None) -> int:
        to_release: int | None = None
        try:
            act_hr_val, unk_val = _E_POINTER, None
            if operation_ptr:
                op = int(operation_ptr)
                get_res = self._vtable_resolver(op, 3, _LONG, ctypes.POINTER(_LONG), _P_VOIDP)
                act_hr, unk_ptr = _LONG(_E_FAIL), _VOIDP(0)
                call_hr = int(get_res(op, _byref(act_hr), _byref(unk_ptr)))
                raw_unk = int(unk_ptr.value) if unk_ptr.value else None
                if _hr_failed(call_hr):
                    act_hr_val, to_release = call_hr, raw_unk
                else:
                    act_hr_val, unk_val = int(act_hr.value), raw_unk
            with _PIN_LOCK:
                self._completed, self._activate_hr = True, act_hr_val
                if self._abandoned:
                    to_release = unk_val if to_release is None else to_release
                else:
                    self._activated_unk = unk_val
        except Exception:
            with _PIN_LOCK:
                self._completed, self._activate_hr = True, _E_FAIL
            return _E_FAIL
        finally:
            if to_release:
                self._release_ptr(to_release)
            self._event.set()
        return _S_OK


class Win32ProcessLoopbackCapture:
    """Win11 per-process WASAPI 2-ch 48kHz float32 loopback implementing CaptureSource."""

    def __init__(
        self, target_pid: int, *, include_tree: bool = True, os_build: int | None = None,
        activation_timeout_s: float = 3.0, _platform: str | None = None,
        _ole32_loader: _Loader = None, _k32_loader: _Loader = None,
        _mmdevapi_loader: _Loader = None, _vtable_resolver: _VtableResolver = None,
        _releaser: _Releaser = None,
    ) -> None:
        self._target_pid = _req_int("target_pid", target_pid, 1)
        if not isinstance(include_tree, bool):
            raise ValueError(f"include_tree must be a bool, got {type(include_tree).__name__}")
        self._include_tree = include_tree
        self._os_build = None if os_build is None else _req_int("os_build", os_build, 0)
        self._activation_timeout_s = _pos_float("activation_timeout_s", activation_timeout_s)
        self._platform = sys.platform if _platform is None else _platform
        self._ole32_loader = _wc._load_ole32 if _ole32_loader is None else _ole32_loader
        self._k32_loader = _wc._bind_kernel32_events if _k32_loader is None else _k32_loader
        self._mmdevapi_loader = _load_mmdevapi if _mmdevapi_loader is None else _mmdevapi_loader
        self._custom_vtable, self._releaser = _vtable_resolver is not None, _releaser
        self._vtable_resolver = _wc._vtable_func if _vtable_resolver is None else _vtable_resolver
        mode_lbl = "tree" if self._include_tree else "exclude-tree"
        self._endpoint_name = f"Process Loopback (PID {self._target_pid}, {mode_lbl})"
        none_a: Any = None
        none_i: int | None = None
        self._ole32 = self._k32 = self._fn_get_next = self._fn_get_buf = self._fn_rel_buf = none_a
        self._client = self._capture = self._event = none_i
        self._co_init = False

    @property
    def endpoint_name(self) -> str:
        return self._endpoint_name

    def _release_ptr(self, ptr: int | None) -> None:
        _release_com_ptr(ptr, self._releaser, self._custom_vtable, self._vtable_resolver)

    def _bind_capture_vtable(self) -> None:
        if not self._capture:
            return
        self._fn_get_next = self._vtable_resolver(self._capture, 5, _LONG, _P_UINT)
        self._fn_get_buf = self._vtable_resolver(
            self._capture, 3, _LONG, _P_VOIDP, _P_UINT, _P_DWORD, _P_U64, _P_U64
        )
        self._fn_rel_buf = self._vtable_resolver(self._capture, 4, _LONG, _UINT)

    def _activate_loopback_client(self, mmdevapi: Any) -> int:
        mode = (
            PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE
            if self._include_tree
            else PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE
        )
        act = AudioClientActivationParams(
            AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
            AudioClientProcessLoopbackParams(self._target_pid, mode),
        )
        pv = BlobPropVariant(VT_BLOB, 0, 0, 0, ctypes.sizeof(act), ctypes.addressof(act))
        handler = ComActivationCompletionHandler(
            _vtable_resolver=self._vtable_resolver if self._custom_vtable else None,
            _releaser=self._releaser,
        )
        op_ptr, activated_unk = _VOIDP(0), None
        try:
            _check_hr("ActivateAudioInterfaceAsync", int(mmdevapi.ActivateAudioInterfaceAsync(
                VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK, _byref(_wc.IID_IAUDIO_CLIENT),
                _byref(pv), handler.com_ptr, _byref(op_ptr),
            )))
            handler.event.wait(timeout=self._activation_timeout_s)
            completed, act_hr, activated_unk = handler.take_result()
            if not completed:
                raise TimeoutError(f"Activation timeout ({self._activation_timeout_s:.2f}s)")
            if act_hr is None or _hr_failed(act_hr) or not activated_unk:
                _wc._raise_wasapi_hr("ActivateAsync", _E_FAIL if act_hr is None else act_hr)
            client_ptr = _VOIDP(0)
            qi = self._vtable_resolver(activated_unk, 0, _LONG, _P_GUID, _P_VOIDP)
            hr_qi = int(qi(activated_unk, _byref(_wc.IID_IAUDIO_CLIENT), _byref(client_ptr)))
            if _hr_failed(hr_qi) or not client_ptr.value:
                _wc._raise_wasapi_hr("IUnknown::QueryInterface(IAudioClient)", hr_qi)
            return int(client_ptr.value)
        finally:
            self._release_ptr(activated_unk)
            self._release_ptr(int(op_ptr.value) if op_ptr.value else None)
            handler.abandon()
            handler.release()

    def _configure_audio_client(self, client_ptr: int) -> None:
        fmt = _wc.build_capture_float32_format(48_000, 2)
        init_fn = self._vtable_resolver(
            client_ptr, 3, _LONG, _INT, _DWORD, ctypes.c_int64, ctypes.c_int64, _VOIDP, _VOIDP
        )
        _check_hr("Process loopback IAudioClient::Initialize", int(init_fn(
            client_ptr, _wc.AUDCLNT_SHAREMODE_SHARED, _wc.WASAPI_LOOPBACK_CAPTURE_FLAGS,
            200_000, 0, _byref(fmt), None,
        )))
        evt = self._k32.CreateEventW(None, False, False, None)
        self._event = int(evt) if evt else None
        if not self._event:
            raise OSError("Failed to create process loopback capture event handle")
        _check_hr("Process loopback SetEventHandle", int(
            self._vtable_resolver(client_ptr, 13, _LONG, _VOIDP)(client_ptr, self._event)
        ))
        cap_ptr = _VOIDP(0)
        get_svc = self._vtable_resolver(client_ptr, 14, _LONG, _P_GUID, _P_VOIDP)
        hr_svc = int(get_svc(client_ptr, _byref(_wc.IID_IAUDIO_CAPTURE_CLIENT), _byref(cap_ptr)))
        if _hr_failed(hr_svc) or not cap_ptr.value:
            _wc._raise_wasapi_hr("Process loopback IAudioClient::GetService", hr_svc)
        self._capture = int(cap_ptr.value)
        self._bind_capture_vtable()
        _check_hr("Loopback Start", int(self._vtable_resolver(client_ptr, 10, _LONG)(client_ptr)))

    def open(self) -> None:
        """Activate and start Win11 per-process WASAPI loopback capture."""
        self.close()
        if not is_process_loopback_supported(self._os_build, platform=self._platform):
            raise ProcessLoopbackUnsupportedError(f"Need Win build >= {MIN_PROCESS_LOOPBACK_BUILD}")
        self._ole32, self._k32, mmdevapi = (
            self._ole32_loader(), self._k32_loader(), self._mmdevapi_loader()
        )
        init_hr = int(self._ole32.CoInitializeEx(None, _wc.COINIT_MULTITHREADED))
        if not _hr_failed(init_hr):
            self._co_init = True
        elif (init_hr & 0xFFFFFFFF) == RPC_E_CHANGED_MODE:
            self._co_init = False
        else:
            _wc._raise_wasapi_hr("CoInitializeEx", init_hr)
        try:
            self._client = self._activate_loopback_client(mmdevapi)
            self._configure_audio_client(self._client)
        except BaseException:
            self.close()
            raise

    def _drain_packet(self, get_buf: Any, rel_buf: Any, out: _StereoFrames) -> bool:
        cap_ptr = self._capture
        if not cap_ptr:
            return False
        data_ptr, frames, flags = _VOIDP(), _UINT(0), _DWORD(0)
        hr = int(get_buf(cap_ptr, _byref(data_ptr), _byref(frames), _byref(flags), None, None))
        _check_hr("Process loopback GetBuffer", hr)
        if (hr & 0xFFFFFFFF) == _wc.AUDCLNT_S_BUFFER_EMPTY:
            return False
        hr_rel = 0
        try:
            n = int(frames.value)
            if n > 0:
                if (int(flags.value) & _wc.AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                    out.extend([(0.0, 0.0)] * n)
                else:
                    raw = ctypes.string_at(data_ptr.value, n * 8)
                    out.extend(unpack_capture_float32_stereo(raw))
        finally:
            hr_rel = int(rel_buf(cap_ptr, frames.value))
        _check_hr("Process loopback ReleaseBuffer", hr_rel)
        return True

    def read_stereo_frames(self, timeout_ms: int = _wc.CAPTURE_WAIT_TIMEOUT_MS) -> _StereoFrames:
        """Wait for WASAPI capture event and drain available 48 kHz float32 stereo frames."""
        if not self._capture or not self._event or not self._k32:
            return []
        self._k32.WaitForSingleObject(self._event, max(1, timeout_ms))
        if self._fn_get_next is None or self._fn_get_buf is None or self._fn_rel_buf is None:
            self._bind_capture_vtable()
        out: _StereoFrames = []
        get_next, get_buf, rel_buf = self._fn_get_next, self._fn_get_buf, self._fn_rel_buf
        pkt_len = _UINT(0)
        while True:
            hr_next = int(get_next(self._capture, _byref(pkt_len)))
            _check_hr("Process loopback GetNextPacketSize", hr_next)
            if pkt_len.value == 0 or not self._drain_packet(get_buf, rel_buf, out):
                break
        return out

    def close(self) -> None:
        """Stop stream, release COM interfaces & Win32 event, and uninit COM (idempotent)."""
        client, capture = self._client, self._capture
        self._client = self._capture = None
        self._fn_get_next = self._fn_get_buf = self._fn_rel_buf = None
        try:
            if client:
                try:
                    self._vtable_resolver(client, 11, _LONG)(client)
                except OSError as exc:
                    logger.debug("Process loopback IAudioClient::Stop failed: %s", exc)
            self._release_ptr(capture)
            self._release_ptr(client)
        finally:
            try:
                if self._event and self._k32:
                    evt, self._event = self._event, None
                    self._k32.CloseHandle(evt)
            finally:
                if self._co_init and self._ole32:
                    self._co_init = False
                    self._ole32.CoUninitialize()


def enumerate_audio_candidate_processes(
    *, limit: int = 128, _platform: str | None = None, _k32_loader: _Loader = None
) -> list[ProcessCandidate]:
    """Enumerate running non-system processes (strictly PID + sanitized basename, zero PII)."""
    _req_int("limit", limit, 1)
    if (sys.platform if _platform is None else _platform) != "win32":
        return []
    k32 = _bind_kernel32_toolhelp() if _k32_loader is None else _k32_loader()
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _VOIDP(-1).value or snap == -1:
        return []
    by_pid: dict[int, ProcessCandidate] = {}
    try:
        entry = ProcessEntry32W(dwSize=ctypes.sizeof(ProcessEntry32W))
        if not k32.Process32FirstW(snap, _byref(entry)):
            return []
        while True:
            pid = int(entry.th32ProcessID)
            exe = _CTRL_RE.sub("", entry.szExeFile).rsplit("\\", 1)[-1].rsplit("/", 1)[-1].strip()
            if pid > 0 and pid != 4 and exe and exe.lower() not in _EXCLUDED_PROCESS_NAMES:
                by_pid.setdefault(pid, ProcessCandidate(pid=pid, exe_name=exe))
            if not k32.Process32NextW(snap, _byref(entry)):
                break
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
    "ProcessLoopbackUnsupportedError", "Win32ProcessLoopbackCapture",
    "enumerate_audio_candidate_processes", "is_process_loopback_supported",
]
