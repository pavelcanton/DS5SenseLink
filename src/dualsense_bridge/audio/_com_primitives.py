"""Low-level COM structs, GUIDs, PKEYs, HRESULT guards, and DLL loaders for WASAPI (Layer 1)."""

from __future__ import annotations

import contextlib
import ctypes
import functools
import logging
import math
import re
import sys
import threading
import weakref
from collections.abc import Callable, Iterator
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Literal, NoReturn, Protocol, runtime_checkable

logger = logging.getLogger(__name__)

LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
_ORIG_WINDLL: Any = getattr(ctypes, "WinDLL", None)

DUALSENSE_INSTANCE_MARKERS: tuple[str, ...] = ("vid_054c&pid_0ce6", "vid_054c&pid_0df2")
AUDCLNT_S_BUFFER_EMPTY: int = 0x08890001
AUDCLNT_E_DEVICE_INVALIDATED: int = 0x88890004
AUDCLNT_E_ENDPOINT_CREATE_FAILED: int = 0x8889000F
AUDCLNT_E_SERVICE_NOT_RUNNING: int = 0x88890010
AUDCLNT_E_RESOURCES_INVALIDATED: int = 0x88890026
E_NOTFOUND: int = 0x80070490
_INVALIDATED_HRESULTS: frozenset[int] = frozenset({
    AUDCLNT_E_DEVICE_INVALIDATED, AUDCLNT_E_ENDPOINT_CREATE_FAILED,
    AUDCLNT_E_SERVICE_NOT_RUNNING, AUDCLNT_E_RESOURCES_INVALIDATED, E_NOTFOUND,
})
_RECOVERABLE_WIN32_ERRORS: frozenset[int] = frozenset(
    {6, 21, 22, 31, 55, 121, 258, 433, 995, 1117, 1167}
)
_RECOVERABLE_ERROR_MARKERS: tuple[str, ...] = (
    "88890004", "8889000f", "88890010", "88890026", "80070490",
    "no active dualsense wasapi render endpoint", "hid device is not open",
    "win32 error 6", "win32 error 21", "win32 error 22", "win32 error 31",
    "win32 error 55", "win32 error 121", "win32 error 258", "win32 error 433",
    "win32 error 995", "win32 error 1117", "win32 error 1167",
)
_RECOVERABLE_ERROR_RE = re.compile(
    r"(?<![0-9a-f])(?:0x)?(?:88890004|8889000f|88890010|88890026|80070490)(?![0-9a-f])"
    r"|(?<![a-z0-9_])win32 error (?:6|21|22|31|55|121|258|433|995|1117|1167)(?![0-9])"
    r"|\[winerror (?:6|21|22|31|55|121|258|433|995|1117|1167)\]"
    r"|no active dualsense wasapi render endpoint"
    r"|hid device is not open",
    re.IGNORECASE,
)
_MAX_COM_VTABLE_SLOT: int = 64
_MAX_WASAPI_ENDPOINTS: int = 256
RPC_E_CHANGED_MODE: int = 0x80010106
WAIT_FAILED: int = 0xFFFFFFFF
_MIN_RENDER_SAMPLE_RATE: int = 8_000
_MAX_RENDER_SAMPLE_RATE: int = 768_000
_MAX_RENDER_CHANNELS: int = 32
_AVRT_PRIORITY_HIGH: int = 1

_AUDIO_CTRL_RE = re.compile(
    r"[\x00-\x1F\x7F-\x9F\u061C\u200B\u200E\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]+"
)
_AUDIO_EXT_DEV_PREFIX = r"\\\\[?.][\\/](?:(?:UNC|GlobalRoot)[\\/]|[A-Za-z]:[\\/])?"
_AUDIO_PATH_PREFIX = rf"(?:{_AUDIO_EXT_DEV_PREFIX}|[A-Za-z]:[\\/]|\\\\|/(?:Users|home)/)"
_AUDIO_QUOTED_DQ_RE = re.compile(rf'"{_AUDIO_PATH_PREFIX}[^\r\n"]+"', re.IGNORECASE)
_AUDIO_QUOTED_SQ_RE = re.compile(rf"'{_AUDIO_PATH_PREFIX}[^\r\n']+'", re.IGNORECASE)
_AUDIO_SEG_CH = r"[^\s\\/\"',;:|<>?*()]"
_AUDIO_PAR_TOK = r"\([^()\\/\r\n]{1,24}\)"
_AUDIO_DIR_SEG = (
    rf"(?:{_AUDIO_SEG_CH}+|{_AUDIO_PAR_TOK})"
    rf"(?:[ \t]+{_AUDIO_SEG_CH}+|[ \t]*{_AUDIO_PAR_TOK}){{0,5}}[\\/]"
)
_AUDIO_NO_DOT = r"[^\s\\/\"',;:|<>?*().]+"
_AUDIO_EXT_LEAF = (
    rf"(?:{_AUDIO_NO_DOT}[ \t]+){{0,5}}(?:{_AUDIO_SEG_CH}+|{_AUDIO_PAR_TOK})"
    rf"(?:[ \t]*{_AUDIO_PAR_TOK})?\.[A-Za-z0-9]{{1,8}}(?![A-Za-z0-9_{{}}])"
)
_AUDIO_PATH_RE = re.compile(
    rf"(?<![A-Za-z0-9]){_AUDIO_PATH_PREFIX}(?:{_AUDIO_DIR_SEG})*(?:{_AUDIO_EXT_LEAF}|{_AUDIO_SEG_CH}*)",
    re.IGNORECASE,
)
_AUDIO_PNP_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:HID|USB|SWD|HDAUDIO|BTHENUM|BTHLEDEVICE|BTHLE|BTH)[#\\][^\s\"',;:|<>?*()]+",
    re.IGNORECASE,
)
_AUDIO_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
    r"|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})(?![0-9A-Fa-f])"
    r"|(?<![0-9A-Fa-f-])[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])"
)
_AUDIO_WASAPI_GUID_RE = re.compile(
    r"\{[0-9.]+\}\.\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}",
    re.IGNORECASE,
)

COINIT_MULTITHREADED, CLSCTX_ALL = 0x0, 0x17
E_RENDER, E_CAPTURE, E_CONSOLE, E_COMMUNICATIONS = 0, 1, 0, 2
DEVICE_STATE_ACTIVE, STGM_READ, AUDCLNT_SHAREMODE_SHARED = 0x00000001, 0x00000000, 0
AUDCLNT_STREAMFLAGS_LOOPBACK = 0x00020000
AUDCLNT_STREAMFLAGS_EVENTCALLBACK = 0x00040000
AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY = 0x08000000
AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM = 0x80000000
WASAPI_LOOPBACK_CAPTURE_FLAGS = 0x88060000
WASAPI_RENDER_FLAGS, WASAPI_RENDER_LEGACY_FLAGS = AUDCLNT_STREAMFLAGS_EVENTCALLBACK, 0x00000000
AUDCLNT_BUFFERFLAGS_SILENT = 0x00000002
WAVE_FORMAT_PCM, WAVE_FORMAT_IEEE_FLOAT, WAVE_FORMAT_EXTENSIBLE = 0x0001, 0x0003, 0xFFFE
VT_LPWSTR, WAIT_OBJECT_0, CAPTURE_WAIT_TIMEOUT_MS = 31, 0, 10

RenderSampleFormat = Literal["float32", "pcm16"]


class ComGuid(ctypes.Structure):
    """16-byte Windows COM GUID."""

    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    def to_bytes(self) -> bytes:
        return bytes(self)


def make_guid(
    d1: int, d2: int, d3: int, d4: tuple[int, int, int, int, int, int, int, int]
) -> ComGuid:
    return ComGuid(d1, d2, d3, (ctypes.c_ubyte * 8)(*d4))


CLSID_MMDEVICE_ENUMERATOR = make_guid(
    0xBCDE0395, 0xE52F, 0x467C, (0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E)
)
IID_IMMDEVICE_ENUMERATOR = make_guid(
    0xA95664D2, 0x9614, 0x4F35, (0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6)
)
IID_IAUDIO_CLIENT = make_guid(
    0x1CB9AD4C, 0xDBFA, 0x4C32, (0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2)
)
IID_IAUDIO_CLIENT3 = make_guid(
    0x7ED4EE07, 0x8E67, 0x4CD4, (0x8C, 0x1A, 0x2B, 0x7A, 0x59, 0x87, 0xAD, 0x42)
)
IID_IAUDIO_CAPTURE_CLIENT = make_guid(
    0xC8ADBD64, 0xE71E, 0x48A0, (0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17)
)
IID_IAUDIO_RENDER_CLIENT = make_guid(
    0xF294ACFC, 0x3146, 0x4483, (0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2)
)
IID_IAUDIO_ENDPOINT_VOLUME = make_guid(
    0x5CDF2C82, 0x841E, 0x4546, (0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A)
)
KSDATAFORMAT_SUBTYPE_PCM = make_guid(
    0x00000001, 0x0000, 0x0010, (0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71)
)
KSDATAFORMAT_SUBTYPE_IEEE_FLOAT = make_guid(
    0x00000003, 0x0000, 0x0010, (0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71)
)


class PropertyKey(ctypes.Structure):
    """Windows PROPERTYKEY (20 bytes)."""

    _fields_ = [("fmtid", ComGuid), ("pid", wintypes.DWORD)]


PKEY_MMDEVICE_INSTANCE_ID = PropertyKey(
    make_guid(0xB3F8FA53, 0x0004, 0x438E, (0x90, 0x03, 0x51, 0xA4, 0x6E, 0x13, 0x9B, 0xFC)), 2
)
PKEY_MMDEVICE_INTERFACE_PATH = PropertyKey(
    make_guid(0x233164C8, 0x1B2C, 0x4C7D, (0xBC, 0x68, 0xB6, 0x71, 0x68, 0x7A, 0x25, 0x67)), 1
)
PKEY_DEVICE_INSTANCE_ID = PropertyKey(
    make_guid(0x78C34FC8, 0x104A, 0x4ACA, (0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57)), 256
)
PKEY_DEVICE_FRIENDLY_NAME = PropertyKey(
    make_guid(0xA45C254E, 0xDF1C, 0x4EFD, (0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0)), 14
)


class PropVariant(ctypes.Structure):
    """Minimal 64-bit-safe PROPVARIANT for reading VT_LPWSTR properties."""

    _fields_ = [
        ("vt", wintypes.WORD), ("wReserved1", wintypes.WORD),
        ("wReserved2", wintypes.WORD), ("wReserved3", wintypes.WORD),
        ("pwszVal", ctypes.c_void_p), ("_pad", ctypes.c_void_p),
    ]


class WaveFormatEx(ctypes.Structure):
    """Packed 18-byte Windows WAVEFORMATEX (_pack_ = 1 mandatory for WASAPI)."""

    _pack_ = 1
    _fields_ = [
        ("wFormatTag", wintypes.WORD), ("nChannels", wintypes.WORD),
        ("nSamplesPerSec", wintypes.DWORD), ("nAvgBytesPerSec", wintypes.DWORD),
        ("nBlockAlign", wintypes.WORD), ("wBitsPerSample", wintypes.WORD),
        ("cbSize", wintypes.WORD),
    ]


class WaveFormatExtensible(ctypes.Structure):
    """Packed 40-byte Windows WAVEFORMATEXTENSIBLE (_pack_ = 1 mandatory for WASAPI)."""

    _pack_ = 1
    _fields_ = [
        ("Format", WaveFormatEx),
        ("wValidBitsPerSample", wintypes.WORD),
        ("dwChannelMask", wintypes.DWORD),
        ("SubFormat", ComGuid),
    ]


@dataclass(frozen=True, slots=True)
class WasapiEndpointDescriptor:
    """Discovered WASAPI render endpoint metadata."""

    endpoint_id: str
    friendly_name: str
    instance_id: str
    is_dualsense: bool
    channels: int = 0


@dataclass(frozen=True, slots=True)
class WasapiRenderFormat:
    """Validated native DualSense WASAPI render mix format."""

    channels: int
    sample_rate: int
    bits_per_sample: int
    sample_format: RenderSampleFormat


@dataclass(frozen=True, slots=True)
class AudioEndpointRoutingInfo:
    """Zero-PII Windows audio endpoint routing & DualSense haptics health info."""

    label: str
    is_dualsense: bool
    channels: int = 0
    channel_mask: int = 0
    muted: bool | None = None
    volume_scalar: float | None = None


@dataclass(frozen=True, slots=True)
class AudioRoutingSnapshot:
    """Read-only snapshot of Windows default audio routing & DualSense render health."""

    default_render_console: AudioEndpointRoutingInfo | None = None
    default_render_comms: AudioEndpointRoutingInfo | None = None
    default_capture_console: AudioEndpointRoutingInfo | None = None
    default_capture_comms: AudioEndpointRoutingInfo | None = None
    dualsense_render_endpoints: tuple[AudioEndpointRoutingInfo, ...] = ()
    probe_available: bool = True


@runtime_checkable
class BtHapticsSink(Protocol):
    """Unified structural protocol for Bluetooth 0x32 prime + haptics TLV delivery."""

    def prime_bt_audio(self) -> bytes: ...
    def send_bt_haptics(self, tlv_64b: bytes) -> bytes: ...


_DS4_AUDIO_EXCLUSIONS: tuple[str, ...] = ("dualshock", "ds4", "ps4")


def is_dualsense_instance_id(instance_id: str) -> bool:
    """Strictly match DualSense / Edge hardware via PKEY_Device_InstanceId VID/PID."""
    lower = instance_id.lower()
    return any(marker in lower for marker in DUALSENSE_INSTANCE_MARKERS)


def is_dualsense_audio_name(
    name: str, *, channels: int = 0, direction: str = "output"
) -> bool:
    """Identify DualSense audio endpoints, rejecting DS4 while catching truncated RU WinMM."""
    lower = name.lower()
    if any(tok in lower for tok in _DS4_AUDIO_EXCLUSIONS):
        return False
    if "dualsense" in lower:
        return True
    if "wireless control" in lower or "беспроводной контрол" in lower:
        if direction == "input":
            return True
        if "headset earphone" in lower or "earphone" in lower:
            return False
        if channels > 0:
            return channels >= 4
        return True
    return False


class WasapiDeviceInvalidatedError(OSError):
    """Raised when Windows Core Audio invalidates an endpoint (0x88890004 / 0010 / 0026)."""

    def __init__(self, message: str, *, hresult: int = AUDCLNT_E_DEVICE_INVALIDATED) -> None:
        super().__init__(message)
        self.hresult: int = hresult & 0xFFFFFFFF


@functools.lru_cache(maxsize=16)
def _get_cached_system_dll(name: str) -> Any:
    return _ORIG_WINDLL(name, use_last_error=True, winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)


def _load_system_dll(name: str) -> Any:
    """Load a Windows system DLL strictly from System32, caching real loader handles."""
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise OSError(f"ctypes.WinDLL unavailable while loading {name}")
    if win_dll is _ORIG_WINDLL and _ORIG_WINDLL is not None:
        return _get_cached_system_dll(name)
    return win_dll(name, use_last_error=True, winmode=LOAD_LIBRARY_SEARCH_SYSTEM32)


def sanitize_audio_error(err: BaseException | str, fallback: str = "Audio error") -> str:
    """Scrub local/device paths, PnP paths, MMDevice GUIDs, MACs, and control chars."""
    raw = err if isinstance(err, str) else str(err)
    text = _AUDIO_CTRL_RE.sub(" ", raw)
    text = _AUDIO_QUOTED_DQ_RE.sub('"<path>"', text)
    text = _AUDIO_QUOTED_SQ_RE.sub("'<path>'", text)
    text = _AUDIO_WASAPI_GUID_RE.sub("<endpoint-id>", text)
    text = _AUDIO_PNP_RE.sub("<path>", text)
    text = _AUDIO_PATH_RE.sub("<path>", text)
    cleaned = _AUDIO_MAC_RE.sub("<mac>", text).strip()
    return cleaned[:180] if cleaned else fallback


def _is_recoverable_device_error(exc: BaseException) -> bool:
    if isinstance(exc, WasapiDeviceInvalidatedError):
        return True
    if not isinstance(exc, OSError):
        return False
    hr = getattr(exc, "hresult", None)
    if (
        isinstance(hr, int)
        and not isinstance(hr, bool)
        and (hr & 0xFFFFFFFF) in _INVALIDATED_HRESULTS
    ):
        return True
    winerr = getattr(exc, "winerror", None)
    if (
        isinstance(winerr, int)
        and not isinstance(winerr, bool)
        and winerr in _RECOVERABLE_WIN32_ERRORS
    ):
        return True
    return _RECOVERABLE_ERROR_RE.search(str(exc)) is not None


def _is_access_denied_error(exc: BaseException) -> bool:
    if isinstance(exc, PermissionError):
        return True
    hr = getattr(exc, "hresult", None)
    if isinstance(hr, int) and not isinstance(hr, bool) and (hr & 0xFFFFFFFF) == 0x80070005:
        return True
    if getattr(exc, "winerror", None) == 5:
        return True
    msg = str(exc).lower()
    markers = ("80070005", "e_accessdenied", "access denied", "access is denied")
    return any(m in msg for m in markers)


def _hr_failed(hr: int) -> bool:
    return (hr & 0x80000000) != 0


def _raise_wasapi_hr(action: str, hr: int) -> NoReturn:
    code = hr & 0xFFFFFFFF
    msg = f"{action} failed: 0x{code:08X}"
    if code in _INVALIDATED_HRESULTS:
        raise WasapiDeviceInvalidatedError(msg, hresult=code)
    raise OSError(msg)


_CO_DEFERRED_LOCK = threading.Lock()
_PENDING_CO_UNINITS: dict[int, list[tuple[Any, str, weakref.ReferenceType[Any]]]] = {}
_DEFERRED_CO_OBJS: weakref.WeakSet[Any] = weakref.WeakSet()
_LIVE_COM_GUARD_TIDS: set[int] = set()
_EXITED_COM_GUARD_TIDS: set[int] = set()
_THREAD_COM_LOCAL = threading.local()
_DEFER_TAG: Any = object()


class _ThreadComLifecycleGuard:
    """Thread-local guard running deferred CoUninitialize() on the owning thread at exit."""
    __slots__ = ("_tid",)
    def __init__(self, tid: int) -> None: self._tid = tid
    def __del__(self, _is_finalizing: Any = sys.is_finalizing) -> None:
        if callable(_is_finalizing) and _is_finalizing():
            return
        fn = globals().get("_drain_deferred_co_uninits")
        if callable(fn):
            fn(expected_tid=self._tid, thread_exiting=True)
def _ensure_thread_com_guard(tid: int) -> None:
    if getattr(_THREAD_COM_LOCAL, "tid", None) != tid:
        _THREAD_COM_LOCAL.tid = tid
        _THREAD_COM_LOCAL.guard = _ThreadComLifecycleGuard(tid)
    with _CO_DEFERRED_LOCK:
        _LIVE_COM_GUARD_TIDS.add(tid)
        _EXITED_COM_GUARD_TIDS.discard(tid)
def _clear_deferred_co_target(obj_ref: weakref.ReferenceType[Any]) -> bool:
    target = obj_ref()
    if target is None:
        return True
    lock = getattr(target, "_close_lock", None)
    with lock if lock is not None else contextlib.nullcontext():
        if not target._co_init:
            return False
        target._co_init = False
        target._co_init_tid = None
        target._ole32 = None
    with _CO_DEFERRED_LOCK:
        _DEFERRED_CO_OBJS.discard(target)
    return True
def _drain_deferred_co_uninits(
    *, expected_tid: int | None = None, thread_exiting: bool = False
) -> int:
    if threading is None or _CO_DEFERRED_LOCK is None or _PENDING_CO_UNINITS is None:
        return 0
    cur_tid = threading.get_ident()
    if expected_tid is not None and cur_tid != expected_tid:
        return 0
    with _CO_DEFERRED_LOCK:
        pending = _PENDING_CO_UNINITS.pop(cur_tid, None)
        if thread_exiting:
            _LIVE_COM_GUARD_TIDS.discard(cur_tid)
            if len(_EXITED_COM_GUARD_TIDS) > 256:
                _EXITED_COM_GUARD_TIDS.clear()
            _EXITED_COM_GUARD_TIDS.add(cur_tid)
    drained = 0
    for ole32_obj, label, obj_ref in pending or ():
        if not _clear_deferred_co_target(obj_ref):
            continue
        try:
            ole32_obj.CoUninitialize()
            drained += 1
        except Exception as exc:
            logger.debug("%s: deferred CoUninitialize() failed: %s", label, exc)
    return drained


def drain_thread_com_uninits() -> int:
    """Run any COM CoUninitialize() calls deferred to the current thread."""
    return _drain_deferred_co_uninits()


def _co_init_mta(ole32: Any) -> bool:
    cur_tid = threading.get_ident()
    _drain_deferred_co_uninits(expected_tid=cur_tid)
    hr = int(ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
    if not _hr_failed(hr):
        _ensure_thread_com_guard(cur_tid)
        return True
    if (hr & 0xFFFFFFFF) == RPC_E_CHANGED_MODE:
        return False
    _raise_wasapi_hr("CoInitializeEx", hr)


def _enqueue_deferred_co_uninit(
    real_ole: Any, obj_ref: weakref.ReferenceType[Any], co_init_tid: int | None, label: str
) -> None:
    cur_tid, queued = threading.get_ident(), False
    with _CO_DEFERRED_LOCK:
        target = obj_ref()
        if target is not None and target not in _DEFERRED_CO_OBJS:
            return
        if co_init_tid is not None and (
            co_init_tid in _LIVE_COM_GUARD_TIDS
            or (
                co_init_tid not in _EXITED_COM_GUARD_TIDS
                and any(t.ident == co_init_tid for t in threading.enumerate())
            )
        ):
            _PENDING_CO_UNINITS.setdefault(co_init_tid, []).append((real_ole, label, obj_ref))
            queued = True
        elif target is not None:
            _DEFERRED_CO_OBJS.discard(target)
    msg = (
        "%s: deferred CoUninitialize() to owning thread (init_tid=%s, close_tid=%s)"
        if queued
        else "%s: skipping CoUninitialize() on cross-thread close() (init_tid=%s, close_tid=%s)"
    )
    (logger.debug if queued else logger.warning)(msg, label, co_init_tid, cur_tid)


def _co_uninit_if_same_thread(ole32: Any, co_init_tid: int | None, label: str) -> None:
    """Call CoUninitialize() strictly on the thread that originally called CoInitializeEx()."""
    if isinstance(ole32, tuple) and len(ole32) == 3 and ole32[0] is _DEFER_TAG:
        _enqueue_deferred_co_uninit(ole32[1], ole32[2], co_init_tid, label)
        return
    cur_tid = threading.get_ident()
    if co_init_tid is None or co_init_tid == cur_tid:
        try:
            ole32.CoUninitialize()
        finally:
            _drain_deferred_co_uninits(expected_tid=cur_tid)
        return
    logger.warning(
        "%s: skipping CoUninitialize() on cross-thread close() (init_tid=%s, close_tid=%s)",
        label, co_init_tid, cur_tid,
    )


def _vtable_func(com_ptr: int, slot: int, restype: Any, *argtypes: Any) -> Any:
    if not com_ptr:
        raise OSError("Null COM interface pointer")
    if slot < 0 or slot >= _MAX_COM_VTABLE_SLOT:
        raise OSError(f"Invalid COM vtable slot {slot}")
    vtable_ptr = ctypes.cast(com_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value
    if not vtable_ptr:
        raise OSError("Null COM vtable pointer")
    fn_addr = ctypes.cast(
        vtable_ptr + slot * ctypes.sizeof(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)
    ).contents.value
    if not fn_addr:
        raise OSError(f"Null COM vtable slot {slot}")
    proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
    return proto(int(fn_addr))


def com_release(ptr: int | None) -> None:
    """Safely call IUnknown::Release on a raw COM interface pointer."""
    if not ptr:
        return
    try:
        wc_mod = sys.modules.get("dualsense_bridge.audio.wasapi_com")
        vt_fn = getattr(wc_mod, "_vtable_func", _vtable_func) if wc_mod else _vtable_func
        vt_fn(ptr, 2, wintypes.ULONG)(ptr)
    except Exception as exc:
        logger.debug("COM Release failed for ptr=%s: %s", ptr, exc)


def _load_ole32() -> Any:
    ole32 = _load_system_dll("ole32")
    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    ole32.CoInitializeEx.restype = ctypes.c_long
    ole32.CoUninitialize.argtypes = []
    ole32.CoUninitialize.restype = None
    ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(ComGuid),
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ComGuid),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    ole32.CoCreateInstance.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None
    ole32.PropVariantClear.argtypes = [ctypes.POINTER(PropVariant)]
    ole32.PropVariantClear.restype = ctypes.c_long
    return ole32


def _bind_kernel32_events() -> Any:
    k32 = _load_system_dll("kernel32")
    k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateEventW.restype = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    if hasattr(k32, "SetEvent"):
        k32.SetEvent.argtypes = [ctypes.c_void_p]
        k32.SetEvent.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


def enter_pro_audio_mmcss() -> int | None:
    """Boost current thread to Windows MMCSS 'Pro Audio' priority; return revert handle."""
    if sys.platform != "win32":
        return None
    try:
        avrt = _load_system_dll("avrt")
        avrt.AvSetMmThreadCharacteristicsW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        avrt.AvSetMmThreadCharacteristicsW.restype = ctypes.c_void_p
        task_idx = wintypes.DWORD(0)
        handle = avrt.AvSetMmThreadCharacteristicsW("Pro Audio", ctypes.byref(task_idx))
        if not handle:
            return None
        try:
            avrt.AvSetMmThreadPriority.argtypes = [ctypes.c_void_p, ctypes.c_int]
            avrt.AvSetMmThreadPriority.restype = wintypes.BOOL
            avrt.AvSetMmThreadPriority(handle, _AVRT_PRIORITY_HIGH)
        except (AttributeError, OSError, ctypes.ArgumentError, TypeError):
            pass
        return int(handle)
    except OSError as exc:
        logger.debug("MMCSS Pro Audio entry failed: %s", exc)
        return None


def leave_pro_audio_mmcss(handle: int | None) -> None:
    """Revert MMCSS 'Pro Audio' scheduling handle acquired via enter_pro_audio_mmcss."""
    if not handle or sys.platform != "win32":
        return
    try:
        avrt = _load_system_dll("avrt")
        avrt.AvRevertMmThreadCharacteristics.argtypes = [ctypes.c_void_p]
        avrt.AvRevertMmThreadCharacteristics.restype = wintypes.BOOL
        avrt.AvRevertMmThreadCharacteristics(handle)
    except OSError as exc:
        logger.debug("MMCSS Pro Audio revert failed: %s", exc)



@dataclass(frozen=True, slots=True)
class DualSenseEndpointVolumeInfo:
    """Zero-PII snapshot of a single active DualSense audio endpoint volume state."""

    label: str
    direction: Literal["render", "capture"]
    volume_scalar: float | None
    muted: bool | None

    def to_dict(self) -> dict[str, object]:
        return {
            "label": self.label,
            "direction": self.direction,
            "volume_scalar": self.volume_scalar,
            "muted": self.muted,
        }


def _validate_volume_fix_args(
    direction: Literal["render", "capture"], target_scalar: float, unmute: bool
) -> tuple[int, float]:
    if direction not in ("render", "capture"):
        raise ValueError(f"direction must be 'render' or 'capture', got {direction!r}")
    if isinstance(target_scalar, bool) or not isinstance(target_scalar, (int, float)):
        raise ValueError(f"target_scalar must be finite float, got {type(target_scalar).__name__}")
    try:
        raw_f = float(target_scalar)
    except OverflowError as exc:
        raise ValueError("target_scalar numeric value exceeds float range") from exc
    if not math.isfinite(raw_f):
        raise ValueError(f"target_scalar must be finite float, got {target_scalar!r}")
    if not isinstance(unmute, bool):
        raise ValueError(f"unmute must be a bool, got {type(unmute).__name__}")
    return (E_RENDER if direction == "render" else E_CAPTURE), max(0.0, min(1.0, raw_f))


def _signal_win32_event_safe(evt: int | None, k32: Any) -> None:
    if evt and k32 is not None and callable(set_evt := getattr(k32, "SetEvent", None)):
        with contextlib.suppress(Exception):
            set_evt(evt)


def _drain_wasapi_io_locked(obj: Any) -> None:
    """Pulse auto-reset Win32 event under obj._io_cond until all in-flight I/O exits."""
    while obj._io_inflight > 0:
        _signal_win32_event_safe(obj._event, obj._k32)
        obj._io_cond.wait(timeout=0.005)


def _claim_same_thread_co_init_locked(obj: Any, label: str) -> tuple[Any, bool, int | None]:
    """Claim COM MTA uninit ownership; cross-thread close() defers teardown to owning thread."""
    if not obj._co_init:
        return None, False, None
    cur_tid, co_tid, ole32 = threading.get_ident(), obj._co_init_tid, obj._ole32
    if co_tid is not None and co_tid != cur_tid:
        with _CO_DEFERRED_LOCK:
            if obj in _DEFERRED_CO_OBJS:
                return None, False, None
            _DEFERRED_CO_OBJS.add(obj)
        return (_DEFER_TAG, ole32, weakref.ref(obj)), True, co_tid
    with _CO_DEFERRED_LOCK:
        _DEFERRED_CO_OBJS.discard(obj)
        if (entries := _PENDING_CO_UNINITS.get(cur_tid)) is not None:
            kept = [item for item in entries if item[2]() is not obj]
            if kept:
                _PENDING_CO_UNINITS[cur_tid] = kept
            else:
                _PENDING_CO_UNINITS.pop(cur_tid, None)
    obj._co_init = False
    obj._co_init_tid = None
    obj._ole32 = None
    return ole32, True, co_tid


def _stop_and_release_wasapi(
    client: int | None, service: int | None, label: str, *, stop_client: bool = True,
    vtable_fn: Callable[..., Any] = _vtable_func,
    release_fn: Callable[[int | None], None] = com_release,
) -> None:
    try:
        if client and stop_client:
            try:
                vtable_fn(client, 11, ctypes.c_long)(client)
            except (OSError, ValueError) as exc:
                logger.debug("%s IAudioClient::Stop failed: %s", label, exc)
    finally:
        try:
            release_fn(service)
        finally:
            release_fn(client)


def _finalize_wasapi_close(
    client: int | None, svc: int | None, label: str,
    evt: int | None, k32: Any, ole32: Any, co_init: bool, co_tid: int | None,
    *, stop_client: bool = True, stop_rel: Callable[..., Any] | None = None,
    release_fn: Callable[[int | None], None] = com_release,
) -> None:
    try:
        if stop_rel is not None and stop_client:
            stop_rel(client, svc, label)
        else:
            _stop_and_release_wasapi(
                client, svc, label, stop_client=stop_client, release_fn=release_fn
            )
    finally:
        try:
            if evt and k32:
                k32.CloseHandle(evt)
        finally:
            if co_init and ole32:
                _co_uninit_if_same_thread(ole32, co_tid, label)


_VOL_EPSILON: float = 1e-4


def _activate_dev_volume_hr(
    dev_ptr: int, resolver: Callable[..., Any], releaser: Callable[[int | None], None]
) -> tuple[int | None, int]:
    vol_out = ctypes.c_void_p()
    act = resolver(
        dev_ptr, 3, ctypes.c_long, ctypes.POINTER(ComGuid),
        wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    )
    hr = int(
        act(
            dev_ptr, ctypes.byref(IID_IAUDIO_ENDPOINT_VOLUME), CLSCTX_ALL,
            None, ctypes.byref(vol_out),
        )
    )
    if _hr_failed(hr) or not vol_out.value:
        if vol_out.value:
            releaser(int(vol_out.value))
        return None, hr
    return int(vol_out.value), hr


def _activate_dev_volume(
    dev_ptr: int, resolver: Callable[..., Any], releaser: Callable[[int | None], None]
) -> int | None:
    vol_ptr, _hr = _activate_dev_volume_hr(dev_ptr, resolver, releaser)
    return vol_ptr


def _read_vol_pair(vol_ptr: int, resolver: Callable[..., Any]) -> tuple[float | None, bool | None]:
    lvl, muted_val = ctypes.c_float(0.0), wintypes.BOOL(0)
    get_vol = resolver(vol_ptr, 9, ctypes.c_long, ctypes.POINTER(ctypes.c_float))
    get_mute = resolver(vol_ptr, 15, ctypes.c_long, ctypes.POINTER(wintypes.BOOL))
    vol_s: float | None = None
    if not _hr_failed(int(get_vol(vol_ptr, ctypes.byref(lvl)))):
        raw = float(lvl.value)
        vol_s = max(0.0, min(1.0, raw)) if math.isfinite(raw) else None
    hr_m = int(get_mute(vol_ptr, ctypes.byref(muted_val)))
    muted: bool | None = bool(muted_val.value) if not _hr_failed(hr_m) else None
    return vol_s, muted


def _describe_dualsense_item(
    ole32: Any, dev_addr: int, hr_item: int,
    describe_fn: Callable[[Any, int], Any], scrub_label_fn: Callable[[str], str],
) -> str | None:
    if _hr_failed(hr_item):
        return None
    desc = describe_fn(ole32, dev_addr)
    if not getattr(desc, "is_dualsense", False):
        return None
    return scrub_label_fn(str(getattr(desc, "friendly_name", "")))


def _try_get_dualsense_item(
    ole32: Any, get_item: Any, coll_val: int, idx: int,
    describe_fn: Callable[[Any, int], Any], scrub_label_fn: Callable[[str], str],
    releaser: Callable[[int | None], None],
) -> tuple[int, str] | None:
    dev_ptr = ctypes.c_void_p()
    try:
        hr_item = int(get_item(coll_val, idx, ctypes.byref(dev_ptr)))
        if not dev_ptr.value:
            return None
        dev_addr = int(dev_ptr.value)
        label = _describe_dualsense_item(ole32, dev_addr, hr_item, describe_fn, scrub_label_fn)
        if label is None:
            releaser(dev_addr)
            return None
        return dev_addr, label
    except OSError:
        if dev_ptr.value:
            releaser(int(dev_ptr.value))
        return None


def _iter_dualsense_flow_devices(
    ole32: Any, flow: int, resolver: Callable[..., Any], releaser: Callable[[int | None], None],
    enum_creator: Callable[[Any], int], describe_fn: Callable[[Any, int], Any],
    scrub_label_fn: Callable[[str], str],
) -> Iterator[tuple[int, str]]:
    enum_ptr: int | None = None
    coll_ptr = ctypes.c_void_p()
    try:
        enum_ptr = enum_creator(ole32)
        enum_fn = resolver(
            enum_ptr, 3, ctypes.c_long, ctypes.c_int, wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        )
        hr = int(enum_fn(enum_ptr, flow, DEVICE_STATE_ACTIVE, ctypes.byref(coll_ptr)))
        if _hr_failed(hr) or not coll_ptr.value:
            return
        coll_val, count = int(coll_ptr.value), wintypes.UINT(0)
        get_count = resolver(coll_val, 3, ctypes.c_long, ctypes.POINTER(wintypes.UINT))
        get_item = resolver(
            coll_val, 4, ctypes.c_long, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p)
        )
        if _hr_failed(int(get_count(coll_val, ctypes.byref(count)))):
            return
        capped = min(max(0, int(count.value)), _MAX_WASAPI_ENDPOINTS)
        for idx in range(capped):
            item = _try_get_dualsense_item(
                ole32, get_item, coll_val, idx, describe_fn, scrub_label_fn, releaser
            )
            if item is None:
                continue
            dev_addr, label = item
            try:
                yield dev_addr, label
            finally:
                releaser(dev_addr)
    finally:
        releaser(int(coll_ptr.value) if coll_ptr.value else None)
        releaser(enum_ptr)


def _read_capture_ep_info(
    dev_addr: int, label: str, resolver: Callable[..., Any],
    releaser: Callable[[int | None], None],
) -> DualSenseEndpointVolumeInfo:
    vol_ptr: int | None = None
    try:
        vol_ptr = _activate_dev_volume(dev_addr, resolver, releaser)
        if vol_ptr is None:
            return DualSenseEndpointVolumeInfo(label, "capture", None, None)
        vol_s, muted = _read_vol_pair(vol_ptr, resolver)
        return DualSenseEndpointVolumeInfo(label, "capture", vol_s, muted)
    except OSError:
        return DualSenseEndpointVolumeInfo(label, "capture", None, None)
    finally:
        releaser(vol_ptr)


def _inspect_dualsense_capture_impl(
    *, platform_name: str, ole32_loader: Callable[[], Any], enum_creator: Callable[[Any], int],
    describe_fn: Callable[[Any, int], Any], scrub_label_fn: Callable[[str], str],
    resolver: Callable[..., Any] = _vtable_func,
    releaser: Callable[[int | None], None] = com_release,
) -> tuple[DualSenseEndpointVolumeInfo, ...]:
    if platform_name != "win32":
        return ()
    ole32: Any = None
    should_uninit = False
    results: list[DualSenseEndpointVolumeInfo] = []
    try:
        ole32 = ole32_loader()
        init_hr = int(ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
        should_uninit = not _hr_failed(init_hr)
        if not should_uninit and (init_hr & 0xFFFFFFFF) != RPC_E_CHANGED_MODE:
            return ()
        for dev_addr, label in _iter_dualsense_flow_devices(
            ole32, E_CAPTURE, resolver, releaser, enum_creator, describe_fn, scrub_label_fn
        ):
            results.append(_read_capture_ep_info(dev_addr, label, resolver, releaser))
    except OSError as exc:
        logger.debug("DualSense capture endpoint probe degraded: %s", sanitize_audio_error(exc))
    finally:
        if should_uninit and ole32 is not None:
            ole32.CoUninitialize()
    return tuple(results)


def _apply_endpoint_fix(
    vol_ptr: int, target_scalar: float, unmute: bool, resolver: Callable[..., Any]
) -> tuple[bool, list[str]]:
    vol_s, muted = _read_vol_pair(vol_ptr, resolver)
    changed = False
    errors: list[str] = []
    if unmute and muted is not False:
        set_mute = resolver(vol_ptr, 14, ctypes.c_long, wintypes.BOOL, ctypes.c_void_p)
        hr_m = int(set_mute(vol_ptr, wintypes.BOOL(0), None))
        if _hr_failed(hr_m):
            errors.append(f"SetMute failed: 0x{hr_m & 0xFFFFFFFF:08X}")
        else:
            changed = True
    target_f32 = float(ctypes.c_float(target_scalar).value)
    if vol_s is None or (vol_s + _VOL_EPSILON) < target_f32:
        set_vol = resolver(vol_ptr, 7, ctypes.c_long, ctypes.c_float, ctypes.c_void_p)
        hr_v = int(set_vol(vol_ptr, ctypes.c_float(target_scalar), None))
        if _hr_failed(hr_v):
            errors.append(f"SetMasterVolumeLevelScalar failed: 0x{hr_v & 0xFFFFFFFF:08X}")
        else:
            changed = True
    return changed, errors


def _fix_one_dualsense_dev(
    dev_addr: int, clamped: float, do_unmute: bool,
    resolver: Callable[..., Any], releaser: Callable[[int | None], None],
) -> tuple[bool, list[str]]:
    vol_ptr: int | None = None
    try:
        vol_ptr, hr_act = _activate_dev_volume_hr(dev_addr, resolver, releaser)
        if vol_ptr is None:
            code = (hr_act & 0xFFFFFFFF) if _hr_failed(hr_act) else 0x80004003
            return False, [f"IMMDevice::Activate(IAudioEndpointVolume) failed: 0x{code:08X}"]
        return _apply_endpoint_fix(vol_ptr, clamped, do_unmute, resolver)
    except OSError as exc:
        return False, [sanitize_audio_error(exc)]
    finally:
        releaser(vol_ptr)


def _apply_flow_volume_fix(
    ole32: Any, flow: int, clamped: float, do_unmute: bool,
    resolver: Callable[..., Any], releaser: Callable[[int | None], None],
    enum_creator: Callable[[Any], int], describe_fn: Callable[[Any, int], Any],
    scrub_label_fn: Callable[[str], str],
) -> tuple[int, int, list[str]]:
    found = updated = 0
    errors: list[str] = []
    for dev_addr, _label in _iter_dualsense_flow_devices(
        ole32, flow, resolver, releaser, enum_creator, describe_fn, scrub_label_fn
    ):
        found += 1
        ep_changed, ep_errors = _fix_one_dualsense_dev(
            dev_addr, clamped, do_unmute, resolver, releaser
        )
        updated += int(ep_changed)
        errors.extend(ep_errors)
    return found, updated, errors


def _set_dualsense_volume_impl(
    direction: Literal["render", "capture"], *, target_scalar: float, unmute: bool,
    platform_name: str, ole32_loader: Callable[[], Any], enum_creator: Callable[[Any], int],
    describe_fn: Callable[[Any, int], Any], scrub_label_fn: Callable[[str], str],
    resolver: Callable[..., Any] = _vtable_func,
    releaser: Callable[[int | None], None] = com_release,
) -> dict[str, object]:
    flow, clamped = _validate_volume_fix_args(direction, target_scalar, unmute)
    if platform_name != "win32":
        return {"ok": False, "found": 0, "updated": 0, "changed": False, "error": "Windows only"}
    ole32: Any = None
    should_uninit = False
    try:
        ole32 = ole32_loader()
        init_hr = int(ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
        should_uninit = not _hr_failed(init_hr)
        if not should_uninit and (init_hr & 0xFFFFFFFF) != RPC_E_CHANGED_MODE:
            return {
                "ok": False, "found": 0, "updated": 0, "changed": False, "error": "COM init failed"
            }
        found, updated, errors = _apply_flow_volume_fix(
            ole32, flow, clamped, unmute, resolver, releaser,
            enum_creator, describe_fn, scrub_label_fn,
        )
        err_msg = sanitize_audio_error("; ".join(errors)) if errors else None
        return {
            "ok": found > 0 and not errors, "found": found,
            "updated": updated, "changed": updated > 0, "error": err_msg,
        }
    except OSError as exc:
        return {
            "ok": False, "found": 0, "updated": 0,
            "changed": False, "error": sanitize_audio_error(exc),
        }
    finally:
        if should_uninit and ole32 is not None:
            ole32.CoUninitialize()
