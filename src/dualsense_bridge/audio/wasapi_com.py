"""Low-level ctypes COM structs, GUIDs, PKEYs, and Win32 bindings for WASAPI (Layer 1)."""

from __future__ import annotations

import array
import atexit
import contextlib
import ctypes
import functools
import logging
import math
import re
import struct
import sys
import threading
from collections.abc import Callable, Iterator
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Literal, NoReturn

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
_INVALIDATED_HRESULTS: frozenset[int] = frozenset(
    {
        AUDCLNT_E_DEVICE_INVALIDATED,
        AUDCLNT_E_ENDPOINT_CREATE_FAILED,
        AUDCLNT_E_SERVICE_NOT_RUNNING,
        AUDCLNT_E_RESOURCES_INVALIDATED,
        E_NOTFOUND,
    }
)
_RECOVERABLE_ERROR_MARKERS: tuple[str, ...] = (
    "88890004",
    "8889000f",
    "88890010",
    "88890026",
    "80070490",
    "no active dualsense wasapi render endpoint",
    "win32 error 6",
    "win32 error 31",
    "win32 error 55",
    "win32 error 433",
    "win32 error 1167",
    "hid device is not open",
)
_MAX_COM_VTABLE_SLOT: int = 64
RPC_E_CHANGED_MODE: int = 0x80010106
WAIT_FAILED: int = 0xFFFFFFFF
_MAX_CAPTURE_WAIT_TIMEOUT_MS: int = 60_000
_MAX_CAPTURE_PACKETS_PER_READ: int = 64
_MAX_CAPTURE_FRAMES_PER_READ: int = 16_384
_MAX_CAPTURE_PACKET_FRAMES: int = 48_000
_MAX_CONSECUTIVE_ZERO_FRAME_PACKETS: int = 2
_MIN_RENDER_SAMPLE_RATE: int = 8_000
_MAX_RENDER_SAMPLE_RATE: int = 768_000
_MAX_RENDER_CHANNELS: int = 32

_AUDIO_CTRL_RE = re.compile(
    r"[\x00-\x1F\x7F-\x9F\u061C\u200B\u200E\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069\uFEFF]+"
)
_AUDIO_PATH_PREFIX = r"(?:[A-Za-z]:[\\/]|\\\\|/(?:Users|home)/)"
_AUDIO_QUOTED_DQ_RE = re.compile(rf'"{_AUDIO_PATH_PREFIX}[^\r\n"]+"', re.IGNORECASE)
_AUDIO_QUOTED_SQ_RE = re.compile(rf"'{_AUDIO_PATH_PREFIX}[^\r\n']+'", re.IGNORECASE)
_AUDIO_SEG_CH = r"[^\s\\/\"',;:|<>?*()]"
_AUDIO_PAR_TOK = r"\([^()\\/\r\n]{1,24}\)"
_AUDIO_DIR_SEG = (
    rf"(?:{_AUDIO_SEG_CH}+|{_AUDIO_PAR_TOK})"
    rf"(?:[ \t]+{_AUDIO_SEG_CH}+|[ \t]*{_AUDIO_PAR_TOK}){{0,3}}[\\/]"
)
_AUDIO_NO_DOT = r"[^\s\\/\"',;:|<>?*().]+"
_AUDIO_EXT_LEAF = (
    rf"(?:{_AUDIO_NO_DOT}[ \t]+){{0,2}}(?:{_AUDIO_SEG_CH}+|{_AUDIO_PAR_TOK})"
    rf"(?:[ \t]*{_AUDIO_PAR_TOK})?\.[A-Za-z0-9]{{1,8}}"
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

COINIT_MULTITHREADED = 0x0
CLSCTX_ALL = 0x17
E_RENDER = 0
E_CAPTURE = 1
E_CONSOLE = 0
E_COMMUNICATIONS = 2
DEVICE_STATE_ACTIVE = 0x00000001
STGM_READ = 0x00000000

AUDCLNT_SHAREMODE_SHARED = 0
AUDCLNT_STREAMFLAGS_LOOPBACK = 0x00020000
AUDCLNT_STREAMFLAGS_EVENTCALLBACK = 0x00040000
AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY = 0x08000000
AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM = 0x80000000
# Loopback capture flags: AUTOCONVERTPCM | SRC_DEFAULT_QUALITY | EVENTCALLBACK | LOOPBACK
WASAPI_LOOPBACK_CAPTURE_FLAGS = 0x88060000
# Render uses EVENTCALLBACK (NEVER AUTOCONVERTPCM — would risk silent stereo downmix of 4-ch VCM!)
WASAPI_RENDER_FLAGS = AUDCLNT_STREAMFLAGS_EVENTCALLBACK
WASAPI_RENDER_LEGACY_FLAGS = 0x00000000
AUDCLNT_BUFFERFLAGS_SILENT = 0x00000002

WAVE_FORMAT_PCM = 0x0001
WAVE_FORMAT_IEEE_FLOAT = 0x0003
WAVE_FORMAT_EXTENSIBLE = 0xFFFE

VT_LPWSTR = 31
WAIT_OBJECT_0 = 0
CAPTURE_WAIT_TIMEOUT_MS = 10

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


# MMDevice IPropertyStore parent PnP instance ID (e.g. "{1}.USB\VID_054C&PID_0CE6&MI_00\...")
PKEY_MMDEVICE_INSTANCE_ID = PropertyKey(
    make_guid(0xB3F8FA53, 0x0004, 0x438E, (0x90, 0x03, 0x51, 0xA4, 0x6E, 0x13, 0x9B, 0xFC)),
    2,
)
# MMDevice IPropertyStore KS device interface path ("{2}.\\?\usb#vid_054c&pid_0ce6...")
PKEY_MMDEVICE_INTERFACE_PATH = PropertyKey(
    make_guid(0x233164C8, 0x1B2C, 0x4C7D, (0xBC, 0x68, 0xB6, 0x71, 0x68, 0x7A, 0x25, 0x67)),
    1,
)
PKEY_DEVICE_INSTANCE_ID = PropertyKey(
    make_guid(0x78C34FC8, 0x104A, 0x4ACA, (0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57)),
    256,
)
PKEY_DEVICE_FRIENDLY_NAME = PropertyKey(
    make_guid(0xA45C254E, 0xDF1C, 0x4EFD, (0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0)),
    14,
)


class PropVariant(ctypes.Structure):
    """Minimal 64-bit-safe PROPVARIANT for reading VT_LPWSTR properties."""

    _fields_ = [
        ("vt", wintypes.WORD),
        ("wReserved1", wintypes.WORD),
        ("wReserved2", wintypes.WORD),
        ("wReserved3", wintypes.WORD),
        ("pwszVal", ctypes.c_void_p),
        ("_pad", ctypes.c_void_p),
    ]


class WaveFormatEx(ctypes.Structure):
    """Packed 18-byte Windows WAVEFORMATEX (_pack_ = 1 mandatory for WASAPI)."""

    _pack_ = 1
    _fields_ = [
        ("wFormatTag", wintypes.WORD),
        ("nChannels", wintypes.WORD),
        ("nSamplesPerSec", wintypes.DWORD),
        ("nAvgBytesPerSec", wintypes.DWORD),
        ("nBlockAlign", wintypes.WORD),
        ("wBitsPerSample", wintypes.WORD),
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


def is_dualsense_instance_id(instance_id: str) -> bool:
    """Strictly match DualSense / Edge hardware via PKEY_Device_InstanceId VID/PID."""
    lower = instance_id.lower()
    return any(marker in lower for marker in DUALSENSE_INSTANCE_MARKERS)


class WasapiDeviceInvalidatedError(OSError):
    """Raised when Windows Core Audio invalidates an endpoint (0x88890004 / 0010 / 0026)."""

    def __init__(self, message: str, *, hresult: int = AUDCLNT_E_DEVICE_INVALIDATED) -> None:
        super().__init__(message)
        self.hresult: int = hresult & 0xFFFFFFFF


@functools.cache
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
    """Scrub local paths, PnP paths, MACs, and C0/C1/BiDi controls from audio errors."""
    raw = err if isinstance(err, str) else str(err)
    text = _AUDIO_CTRL_RE.sub(" ", raw)
    text = _AUDIO_QUOTED_DQ_RE.sub('"<path>"', text)
    text = _AUDIO_QUOTED_SQ_RE.sub("'<path>'", text)
    text = _AUDIO_PATH_RE.sub("<path>", text)
    text = _AUDIO_PNP_RE.sub("<path>", text)
    cleaned = _AUDIO_MAC_RE.sub("<mac>", text).strip()
    return cleaned[:180] if cleaned else fallback


_PROCESS_POWER_THROTTLING_INFO_CLASS: int = 4
_PROCESS_POWER_THROTTLING_CURRENT_VERSION: int = 1
_PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: int = 0x00000004
_AVRT_PRIORITY_HIGH: int = 1


class _ProcessPowerThrottlingState(ctypes.Structure):
    """Win32 PROCESS_POWER_THROTTLING_STATE for Win11 EcoQoS timer resolution opt-out."""

    _fields_ = [
        ("Version", wintypes.ULONG),
        ("ControlMask", wintypes.ULONG),
        ("StateMask", wintypes.ULONG),
    ]


_TIMER_LOCK = threading.Lock()
_TIMER_REFCOUNT: int = 0
_TIMER_WINMM_DLL: Any = None
_TIMER_K32_DLL: Any = None
_TIMER_POWER_OPTED_OUT: bool = False
_TIMER_ATEXIT_REGISTERED: bool = False


def _set_process_timer_throttling(k32: Any, *, opt_out: bool) -> bool:
    """Opt out of (or restore) Win11 EcoQoS timer-resolution throttling; no-op on older OS."""
    try:
        get_proc = k32.GetCurrentProcess
        set_info = k32.SetProcessInformation
        get_proc.argtypes = []
        get_proc.restype = ctypes.c_void_p
        set_info.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        set_info.restype = wintypes.BOOL
        state = _ProcessPowerThrottlingState(
            _PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            _PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION if opt_out else 0,
            0,
        )
        return bool(
            set_info(
                get_proc(),
                _PROCESS_POWER_THROTTLING_INFO_CLASS,
                ctypes.byref(state),
                ctypes.sizeof(state),
            )
        )
    except (AttributeError, OSError, ctypes.ArgumentError, TypeError, ValueError):
        return False


def _cleanup_high_res_timer_at_exit() -> None:
    global _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT, _TIMER_REFCOUNT, _TIMER_WINMM_DLL
    with _TIMER_LOCK:
        if _TIMER_REFCOUNT <= 0:
            return
        winmm, k32, power_ok = _TIMER_WINMM_DLL, _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT
        _TIMER_REFCOUNT = 0
        _TIMER_WINMM_DLL = _TIMER_K32_DLL = None
        _TIMER_POWER_OPTED_OUT = False
    if power_ok and k32 is not None:
        _set_process_timer_throttling(k32, opt_out=False)
    if winmm is not None:
        with contextlib.suppress(Exception):
            winmm.timeEndPeriod(1)


def acquire_high_res_timer_1ms() -> bool:
    """Refcounted 1ms Win32 timer + Win11 EcoQoS timer opt-out (0->1 acquires)."""
    global _TIMER_ATEXIT_REGISTERED, _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT
    global _TIMER_REFCOUNT, _TIMER_WINMM_DLL
    if sys.platform != "win32":
        return False
    with _TIMER_LOCK:
        if _TIMER_REFCOUNT > 0:
            _TIMER_REFCOUNT += 1
            return True
        try:
            winmm = _load_system_dll("winmm")
            winmm.timeBeginPeriod.argtypes = [ctypes.c_uint]
            winmm.timeBeginPeriod.restype = ctypes.c_uint
            winmm.timeEndPeriod.argtypes = [ctypes.c_uint]
            winmm.timeEndPeriod.restype = ctypes.c_uint
            if int(winmm.timeBeginPeriod(1)) != 0:
                return False
        except (OSError, ValueError, ctypes.ArgumentError) as exc:
            logger.debug("winmm.timeBeginPeriod(1) unavailable: %s", exc)
            return False
        k32: Any = None
        power_ok = False
        try:
            k32 = _load_system_dll("kernel32")
            power_ok = _set_process_timer_throttling(k32, opt_out=True)
        except OSError:
            k32 = None
        _TIMER_REFCOUNT = 1
        _TIMER_WINMM_DLL = winmm
        _TIMER_K32_DLL = k32
        _TIMER_POWER_OPTED_OUT = power_ok
        if not _TIMER_ATEXIT_REGISTERED:
            atexit.register(_cleanup_high_res_timer_at_exit)
            _TIMER_ATEXIT_REGISTERED = True
        return True


def release_high_res_timer_1ms() -> None:
    """Release one refcount on the 1ms Win32 timer; 1->0 restores EcoQoS + timeEndPeriod(1)."""
    global _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT, _TIMER_REFCOUNT, _TIMER_WINMM_DLL
    if sys.platform != "win32":
        return
    with _TIMER_LOCK:
        if _TIMER_REFCOUNT <= 0:
            return
        _TIMER_REFCOUNT -= 1
        if _TIMER_REFCOUNT > 0:
            return
        winmm, k32, power_ok = _TIMER_WINMM_DLL, _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT
        _TIMER_WINMM_DLL = _TIMER_K32_DLL = None
        _TIMER_POWER_OPTED_OUT = False
    if power_ok and k32 is not None:
        _set_process_timer_throttling(k32, opt_out=False)
    if winmm is not None:
        with contextlib.suppress(Exception):
            winmm.timeEndPeriod(1)


def sync_high_res_timer_1ms(active: bool, held: bool) -> bool:
    """Edge-triggered helper to acquire/release the refcounted 1ms timer cleanly."""
    if active == held:
        return held
    if active:
        return acquire_high_res_timer_1ms()
    release_high_res_timer_1ms()
    return False


@contextlib.contextmanager
def _high_res_timer_scope(period_ms: int = 1) -> Iterator[bool]:
    """Acquire Windows high-res timer (refcounted + EcoQoS opt-out for 1ms) while active."""
    if sys.platform != "win32":
        yield False
        return
    if period_ms == 1:
        acquired = acquire_high_res_timer_1ms()
        try:
            yield acquired
        finally:
            if acquired:
                release_high_res_timer_1ms()
        return
    acquired = False
    winmm: Any = None
    try:
        winmm = _load_system_dll("winmm")
        winmm.timeBeginPeriod.argtypes = [ctypes.c_uint]
        winmm.timeBeginPeriod.restype = ctypes.c_uint
        winmm.timeEndPeriod.argtypes = [ctypes.c_uint]
        winmm.timeEndPeriod.restype = ctypes.c_uint
        acquired = int(winmm.timeBeginPeriod(period_ms)) == 0
    except OSError as exc:
        logger.debug("winmm.timeBeginPeriod(%d) unavailable: %s", period_ms, exc)
    try:
        yield acquired
    finally:
        if acquired and winmm is not None:
            with contextlib.suppress(OSError):
                winmm.timeEndPeriod(period_ms)


def _is_recoverable_device_error(exc: BaseException) -> bool:
    if isinstance(exc, WasapiDeviceInvalidatedError):
        return True
    if not isinstance(exc, OSError):
        return False
    msg = str(exc).lower()
    return any(marker in msg for marker in _RECOVERABLE_ERROR_MARKERS)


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


def _co_init_mta(ole32: Any) -> bool:
    hr = int(ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
    if not _hr_failed(hr):
        return True
    if (hr & 0xFFFFFFFF) == RPC_E_CHANGED_MODE:
        return False
    _raise_wasapi_hr("CoInitializeEx", hr)


def _co_uninit_if_same_thread(ole32: Any, co_init_tid: int | None, label: str) -> None:
    """Call CoUninitialize() only on the thread that originally called CoInitializeEx()."""
    cur_tid = threading.get_ident()
    if co_init_tid is None or co_init_tid == cur_tid:
        ole32.CoUninitialize()
    else:
        logger.warning(
            "%s: skipping CoUninitialize() on cross-thread close() (init_tid=%s, close_tid=%s)",
            label,
            co_init_tid,
            cur_tid,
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
        _vtable_func(ptr, 2, wintypes.ULONG)(ptr)
    except Exception as exc:
        logger.debug("COM Release failed for ptr=%s: %s", ptr, exc)


def _read_prop_string(ole32: Any, store_ptr: int, key: PropertyKey) -> str:
    pv = PropVariant()
    get_val = _vtable_func(
        store_ptr, 5, ctypes.c_long, ctypes.POINTER(PropertyKey), ctypes.POINTER(PropVariant)
    )
    hr = int(get_val(store_ptr, ctypes.byref(key), ctypes.byref(pv)))
    try:
        if not _hr_failed(hr) and pv.vt == VT_LPWSTR and pv.pwszVal:
            return ctypes.wstring_at(pv.pwszVal)
        return ""
    finally:
        ole32.PropVariantClear(ctypes.byref(pv))


def _read_device_props(ole32: Any, store_ptr: int) -> tuple[str, str]:
    friendly = _read_prop_string(ole32, store_ptr, PKEY_DEVICE_FRIENDLY_NAME)
    instance = ""
    for pkey in (
        PKEY_MMDEVICE_INSTANCE_ID,
        PKEY_MMDEVICE_INTERFACE_PATH,
        PKEY_DEVICE_INSTANCE_ID,
    ):
        val = _read_prop_string(ole32, store_ptr, pkey)
        if val and not instance:
            instance = val
        if val and is_dualsense_instance_id(val):
            instance = val
            break
    return friendly, instance


def _describe_imm_device(ole32: Any, dev_ptr: int) -> WasapiEndpointDescriptor:
    id_ptr = ctypes.c_void_p()
    get_id = _vtable_func(dev_ptr, 5, ctypes.c_long, ctypes.POINTER(ctypes.c_void_p))
    ep_id = ""
    hr_id = int(get_id(dev_ptr, ctypes.byref(id_ptr)))
    if id_ptr.value:
        try:
            if not _hr_failed(hr_id):
                ep_id = ctypes.wstring_at(id_ptr.value)
        finally:
            ole32.CoTaskMemFree(id_ptr)

    store_ptr = ctypes.c_void_p()
    open_store = _vtable_func(
        dev_ptr, 4, ctypes.c_long, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)
    )
    friendly = ""
    instance = ""
    hr_store = int(open_store(dev_ptr, STGM_READ, ctypes.byref(store_ptr)))
    if store_ptr.value:
        try:
            if not _hr_failed(hr_store):
                friendly, instance = _read_device_props(ole32, int(store_ptr.value))
        finally:
            com_release(int(store_ptr.value))
    return WasapiEndpointDescriptor(
        endpoint_id=ep_id,
        friendly_name=friendly,
        instance_id=instance,
        is_dualsense=is_dualsense_instance_id(instance),
    )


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
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


def _create_device_enumerator(ole32: Any) -> int:
    enum_ptr = ctypes.c_void_p()
    hr = int(
        ole32.CoCreateInstance(
            ctypes.byref(CLSID_MMDEVICE_ENUMERATOR),
            None,
            CLSCTX_ALL,
            ctypes.byref(IID_IMMDEVICE_ENUMERATOR),
            ctypes.byref(enum_ptr),
        )
    )
    if _hr_failed(hr) or not enum_ptr.value:
        com_release(int(enum_ptr.value) if enum_ptr.value else None)
        _raise_wasapi_hr("CoCreateInstance(MMDeviceEnumerator)", hr)
    return int(enum_ptr.value)


def _activate_audio_client(dev_ptr: int) -> int:
    client_ptr = ctypes.c_void_p()
    activate = _vtable_func(
        dev_ptr,
        3,
        ctypes.c_long,
        ctypes.POINTER(ComGuid),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    )
    hr = int(
        activate(
            dev_ptr, ctypes.byref(IID_IAUDIO_CLIENT), CLSCTX_ALL, None, ctypes.byref(client_ptr)
        )
    )
    if _hr_failed(hr) or not client_ptr.value:
        com_release(int(client_ptr.value) if client_ptr.value else None)
        _raise_wasapi_hr("IMMDevice::Activate(IAudioClient)", hr)
    return int(client_ptr.value)


def _get_audio_service(client_ptr: int, riid: ComGuid) -> int:
    svc_ptr = ctypes.c_void_p()
    get_svc = _vtable_func(
        client_ptr, 14, ctypes.c_long, ctypes.POINTER(ComGuid), ctypes.POINTER(ctypes.c_void_p)
    )
    hr = int(get_svc(client_ptr, ctypes.byref(riid), ctypes.byref(svc_ptr)))
    if _hr_failed(hr) or not svc_ptr.value:
        com_release(int(svc_ptr.value) if svc_ptr.value else None)
        _raise_wasapi_hr("IAudioClient::GetService", hr)
    return int(svc_ptr.value)


def _init_wasapi_client(
    client_ptr: int, stream_flags: int, fmt_ptr: Any, duration_100ns: int = 200_000
) -> None:
    init_fn = _vtable_func(
        client_ptr,
        3,
        ctypes.c_long,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    hr = int(
        init_fn(
            client_ptr, AUDCLNT_SHAREMODE_SHARED, stream_flags, duration_100ns, 0, fmt_ptr, None
        )
    )
    if _hr_failed(hr):
        _raise_wasapi_hr("IAudioClient::Initialize", hr)


def _select_ac3_period(def_p: int, fund_p: int, min_p: int, max_p: int) -> int:
    period = min_p
    if fund_p > 0 and period % fund_p != 0:
        aligned = period + (fund_p - (period % fund_p))
        if max_p == 0 or aligned <= max_p:
            return aligned
        return def_p if def_p > 0 else period
    return period


def _try_init_wasapi_client3(client_ptr: int, stream_flags: int, fmt_ptr: Any) -> int | None:
    """Opt-in IAudioClient3 low-latency render init (slots 18/20); returns period frames or None."""
    if stream_flags & AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM:
        raise ValueError("IAudioClient3 render must never set AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM")
    ac3_out = ctypes.c_void_p()
    try:
        qi_fn = _vtable_func(
            client_ptr, 0, ctypes.c_long, ctypes.POINTER(ComGuid), ctypes.POINTER(ctypes.c_void_p)
        )
        hr_qi = int(qi_fn(client_ptr, ctypes.byref(IID_IAUDIO_CLIENT3), ctypes.byref(ac3_out)))
    except OSError:
        return None
    if _hr_failed(hr_qi) or not ac3_out.value:
        com_release(int(ac3_out.value) if ac3_out.value else None)
        return None
    ac3_ptr = int(ac3_out.value)
    try:
        u32p = ctypes.POINTER(wintypes.UINT)
        get_per = _vtable_func(ac3_ptr, 18, ctypes.c_long, ctypes.c_void_p, u32p, u32p, u32p, u32p)
        def_p, fund_p, min_p, max_p = (
            wintypes.UINT(0), wintypes.UINT(0), wintypes.UINT(0), wintypes.UINT(0)
        )
        hr_per = int(
            get_per(
                ac3_ptr, fmt_ptr, ctypes.byref(def_p), ctypes.byref(fund_p),
                ctypes.byref(min_p), ctypes.byref(max_p),
            )
        )
        if _hr_failed(hr_per) or min_p.value == 0:
            return None
        period = _select_ac3_period(
            int(def_p.value), int(fund_p.value), int(min_p.value), int(max_p.value)
        )
        init3 = _vtable_func(
            ac3_ptr, 20, ctypes.c_long, wintypes.DWORD, wintypes.UINT,
            ctypes.c_void_p, ctypes.c_void_p,
        )
        hr_init = int(init3(ac3_ptr, stream_flags, period, fmt_ptr, None))
        if _hr_failed(hr_init):
            if (hr_init & 0xFFFFFFFF) in _INVALIDATED_HRESULTS:
                _raise_wasapi_hr("IAudioClient3::InitializeSharedAudioStream", hr_init)
            return None
        return period
    except OSError as exc:
        if isinstance(exc, WasapiDeviceInvalidatedError):
            raise
        return None
    finally:
        com_release(ac3_ptr)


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


def build_capture_float32_format(sample_rate: int = 48_000, channels: int = 2) -> WaveFormatEx:
    """Build packed 18-byte WAVEFORMATEX for 2-ch 48kHz IEEE float32 loopback capture."""
    if (
        isinstance(sample_rate, bool)
        or not isinstance(sample_rate, int)
        or not _MIN_RENDER_SAMPLE_RATE <= sample_rate <= _MAX_RENDER_SAMPLE_RATE
    ):
        raise ValueError(
            f"sample_rate must be an int in "
            f"[{_MIN_RENDER_SAMPLE_RATE}, {_MAX_RENDER_SAMPLE_RATE}], got {sample_rate!r}"
        )
    if (
        isinstance(channels, bool)
        or not isinstance(channels, int)
        or not 1 <= channels <= _MAX_RENDER_CHANNELS
    ):
        raise ValueError(
            f"channels must be an int in [1, {_MAX_RENDER_CHANNELS}], got {channels!r}"
        )
    bits = 32
    block_align = channels * (bits // 8)
    return WaveFormatEx(
        wFormatTag=WAVE_FORMAT_IEEE_FLOAT,
        nChannels=channels,
        nSamplesPerSec=sample_rate,
        nAvgBytesPerSec=sample_rate * block_align,
        nBlockAlign=block_align,
        wBitsPerSample=bits,
        cbSize=0,
    )


_UNPACK_512_F32 = struct.Struct("<1024f")


@functools.lru_cache(maxsize=32)
def _get_f32_unpacker(n_floats: int) -> struct.Struct:
    return struct.Struct(f"<{n_floats}f")


def unpack_capture_float32_planar(
    raw: bytes,
) -> tuple[tuple[float, ...] | list[float], tuple[float, ...] | list[float]]:
    """Unpack interleaved 2-ch float32 loopback PCM into planar (left, right) sequences."""
    usable = (len(raw) // 8) * 8
    if usable == 0:
        return (), ()
    if usable == 4096:
        vals = _UNPACK_512_F32.unpack_from(raw, 0)
        return vals[0::2], vals[1::2]
    if usable <= 16384:
        vals = _get_f32_unpacker(usable // 4).unpack_from(raw, 0)
        return vals[0::2], vals[1::2]
    arr = array.array("f")
    arr.frombytes(memoryview(raw)[:usable])
    if sys.byteorder != "little":
        arr.byteswap()
    return arr[0::2].tolist(), arr[1::2].tolist()


def unpack_capture_float32_stereo(raw: bytes) -> list[tuple[float, float]]:
    """Unpack interleaved 2-ch float32 loopback PCM into stereo float tuples."""
    left, right = unpack_capture_float32_planar(raw)
    return list(zip(left, right, strict=True)) if left else []


def _validate_capture_timeout_ms(timeout_ms: object) -> int:
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
        raise ValueError(f"timeout_ms must be an int, got {type(timeout_ms).__name__}")
    if timeout_ms > _MAX_CAPTURE_WAIT_TIMEOUT_MS:
        raise ValueError(
            f"timeout_ms must be <= {_MAX_CAPTURE_WAIT_TIMEOUT_MS}, got {timeout_ms}"
        )
    return max(1, timeout_ms)


def _drain_capture_packet(
    cap_ptr: int | None,
    get_buf: Any,
    rel_buf: Any,
    out: list[tuple[float, float]],
    *,
    label: str,
) -> bool:
    if not cap_ptr:
        return False
    data_ptr, frames, flags = ctypes.c_void_p(), wintypes.UINT(0), wintypes.DWORD(0)
    hr = int(
        get_buf(
            cap_ptr,
            ctypes.byref(data_ptr),
            ctypes.byref(frames),
            ctypes.byref(flags),
            None,
            None,
        )
    )
    if _hr_failed(hr):
        _raise_wasapi_hr(f"{label} GetBuffer", hr)
    if (hr & 0xFFFFFFFF) == AUDCLNT_S_BUFFER_EMPTY:
        return False
    hr_rel = 0
    try:
        n = int(frames.value)
        if n > _MAX_CAPTURE_PACKET_FRAMES:
            raise OSError(f"{label} GetBuffer returned corrupt frame count: {n}")
        if n > 0:
            if (int(flags.value) & AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                out.extend([(0.0, 0.0)] * n)
            else:
                out.extend(unpack_capture_float32_stereo(ctypes.string_at(data_ptr.value, n * 8)))
    finally:
        hr_rel = int(rel_buf(cap_ptr, frames.value))
    if _hr_failed(hr_rel):
        _raise_wasapi_hr(f"{label} ReleaseBuffer", hr_rel)
    return True


def _drain_capture_packet_planar(
    cap_ptr: int | None,
    get_buf: Any,
    rel_buf: Any,
    out_l: list[float],
    out_r: list[float],
    *,
    label: str,
) -> bool:
    if not cap_ptr:
        return False
    data_ptr, frames, flags = ctypes.c_void_p(), wintypes.UINT(0), wintypes.DWORD(0)
    hr = int(
        get_buf(
            cap_ptr,
            ctypes.byref(data_ptr),
            ctypes.byref(frames),
            ctypes.byref(flags),
            None,
            None,
        )
    )
    if _hr_failed(hr):
        _raise_wasapi_hr(f"{label} GetBuffer", hr)
    if (hr & 0xFFFFFFFF) == AUDCLNT_S_BUFFER_EMPTY:
        return False
    hr_rel = 0
    try:
        n = int(frames.value)
        if n > _MAX_CAPTURE_PACKET_FRAMES:
            raise OSError(f"{label} GetBuffer returned corrupt frame count: {n}")
        if n > 0:
            if (int(flags.value) & AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                zeros = [0.0] * n
                out_l.extend(zeros)
                out_r.extend(zeros)
            else:
                pl, pr = unpack_capture_float32_planar(ctypes.string_at(data_ptr.value, n * 8))
                out_l.extend(pl)
                out_r.extend(pr)
    finally:
        hr_rel = int(rel_buf(cap_ptr, frames.value))
    if _hr_failed(hr_rel):
        _raise_wasapi_hr(f"{label} ReleaseBuffer", hr_rel)
    return True


def _read_capture_stereo_planar(
    cap_ptr: int | None,
    event: int | None,
    k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]],
    *,
    timeout_ms: object,
    label: str,
    next_pkt_label: str,
) -> tuple[list[float], list[float]]:
    safe_timeout = _validate_capture_timeout_ms(timeout_ms)
    if not cap_ptr or not event or not k32:
        return [], []
    wait_rc = k32.WaitForSingleObject(event, safe_timeout)
    if wait_rc is not None and (int(wait_rc) & 0xFFFFFFFF) == WAIT_FAILED:
        raise WasapiDeviceInvalidatedError(
            "WASAPI capture WaitForSingleObject failed (WAIT_FAILED)",
            hresult=AUDCLNT_E_DEVICE_INVALIDATED,
        )
    get_next, get_buf, rel_buf = get_vtable()
    out_l: list[float] = []
    out_r: list[float] = []
    pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
    while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out_l) < _MAX_CAPTURE_FRAMES_PER_READ:
        hr_next = int(get_next(cap_ptr, ctypes.byref(pkt_len)))
        if _hr_failed(hr_next):
            _raise_wasapi_hr(next_pkt_label, hr_next)
        pkt_n = int(pkt_len.value)
        if pkt_n == 0:
            break
        if (
            out_l
            and pkt_n <= _MAX_CAPTURE_PACKET_FRAMES
            and len(out_l) + pkt_n > _MAX_CAPTURE_FRAMES_PER_READ
        ):
            break
        before = len(out_l)
        if not _drain_capture_packet_planar(cap_ptr, get_buf, rel_buf, out_l, out_r, label=label):
            break
        packets += 1
        zero_streak = (zero_streak + 1) if len(out_l) == before else 0
        if zero_streak >= _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS:
            break
    return out_l, out_r


def _read_capture_stereo_frames(
    cap_ptr: int | None,
    event: int | None,
    k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]],
    *,
    timeout_ms: object,
    label: str,
    next_pkt_label: str,
) -> list[tuple[float, float]]:
    safe_timeout = _validate_capture_timeout_ms(timeout_ms)
    if not cap_ptr or not event or not k32:
        return []
    wait_rc = k32.WaitForSingleObject(event, safe_timeout)
    if wait_rc is not None and (int(wait_rc) & 0xFFFFFFFF) == WAIT_FAILED:
        raise WasapiDeviceInvalidatedError(
            "WASAPI capture WaitForSingleObject failed (WAIT_FAILED)",
            hresult=AUDCLNT_E_DEVICE_INVALIDATED,
        )
    get_next, get_buf, rel_buf = get_vtable()
    out: list[tuple[float, float]] = []
    pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
    while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out) < _MAX_CAPTURE_FRAMES_PER_READ:
        hr_next = int(get_next(cap_ptr, ctypes.byref(pkt_len)))
        if _hr_failed(hr_next):
            _raise_wasapi_hr(next_pkt_label, hr_next)
        pkt_n = int(pkt_len.value)
        if pkt_n == 0:
            break
        if (
            out
            and pkt_n <= _MAX_CAPTURE_PACKET_FRAMES
            and len(out) + pkt_n > _MAX_CAPTURE_FRAMES_PER_READ
        ):
            break
        before = len(out)
        if not _drain_capture_packet(cap_ptr, get_buf, rel_buf, out, label=label):
            break
        packets += 1
        zero_streak = (zero_streak + 1) if len(out) == before else 0
        if zero_streak >= _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS:
            break
    return out


def inspect_render_mix_format(
    wfx: WaveFormatEx, subformat_bytes: bytes | None = None
) -> WasapiRenderFormat:
    """Validate DualSense render mix format: require 4..32 channels, detect float32 vs pcm16."""
    channels = int(wfx.nChannels)
    if channels < 4:
        raise ValueError(
            f"DualSense WASAPI render requires native >= 4 channels, got {channels} "
            "(refusing AUTOCONVERTPCM downmix)."
        )
    if channels > _MAX_RENDER_CHANNELS:
        raise ValueError(
            f"Unsupported WASAPI render channel count: {channels} (max {_MAX_RENDER_CHANNELS})"
        )
    sample_rate = int(wfx.nSamplesPerSec)
    if not _MIN_RENDER_SAMPLE_RATE <= sample_rate <= _MAX_RENDER_SAMPLE_RATE:
        raise ValueError(f"Invalid WASAPI render sample rate: {sample_rate}")
    tag = int(wfx.wFormatTag)
    bits = int(wfx.wBitsPerSample)
    sample_fmt: RenderSampleFormat
    float_sub = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.to_bytes()
    pcm_sub = KSDATAFORMAT_SUBTYPE_PCM.to_bytes()
    if tag == WAVE_FORMAT_IEEE_FLOAT or (
        tag == WAVE_FORMAT_EXTENSIBLE and subformat_bytes == float_sub
    ):
        if bits != 32:
            raise ValueError(f"Unsupported IEEE float bit depth: {bits}")
        sample_fmt = "float32"
    elif tag == WAVE_FORMAT_PCM or (
        tag == WAVE_FORMAT_EXTENSIBLE and subformat_bytes == pcm_sub
    ):
        if bits != 16:
            raise ValueError(f"Unsupported PCM bit depth for render: {bits}")
        sample_fmt = "pcm16"
    else:
        raise ValueError(f"Unsupported DualSense WASAPI mix format tag: 0x{tag:04X}")
    expected_align = channels * (bits // 8)
    actual_align = int(wfx.nBlockAlign)
    if actual_align != expected_align:
        raise ValueError(
            f"Invalid WASAPI render nBlockAlign: {actual_align} != {expected_align}"
        )
    return WasapiRenderFormat(
        channels=channels,
        sample_rate=sample_rate,
        bits_per_sample=bits,
        sample_format=sample_fmt,
    )


def _enum_collection_devices(ole32: Any, coll_val: int) -> list[WasapiEndpointDescriptor]:
    count = wintypes.UINT(0)
    get_count = _vtable_func(coll_val, 3, ctypes.c_long, ctypes.POINTER(wintypes.UINT))
    get_item = _vtable_func(
        coll_val, 4, ctypes.c_long, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p)
    )
    if _hr_failed(int(get_count(coll_val, ctypes.byref(count)))):
        return []
    results: list[WasapiEndpointDescriptor] = []
    for idx in range(int(count.value)):
        dev_ptr = ctypes.c_void_p()
        hr_item = int(get_item(coll_val, idx, ctypes.byref(dev_ptr)))
        if dev_ptr.value:
            try:
                if not _hr_failed(hr_item):
                    results.append(_describe_imm_device(ole32, int(dev_ptr.value)))
            finally:
                com_release(int(dev_ptr.value))
    return results


def enumerate_wasapi_render_endpoints() -> list[WasapiEndpointDescriptor]:
    """Enumerate active Windows WASAPI render endpoints with PKEY_Device_InstanceId."""
    if sys.platform != "win32":
        return []
    ole32 = _load_ole32()
    should_uninit = _co_init_mta(ole32)
    enum_ptr: int | None = None
    coll_ptr = ctypes.c_void_p()
    try:
        try:
            enum_ptr = _create_device_enumerator(ole32)
            enum_fn = _vtable_func(
                enum_ptr,
                3,
                ctypes.c_long,
                ctypes.c_int,
                wintypes.DWORD,
                ctypes.POINTER(ctypes.c_void_p),
            )
            hr_enum = int(enum_fn(enum_ptr, E_RENDER, DEVICE_STATE_ACTIVE, ctypes.byref(coll_ptr)))
            if _hr_failed(hr_enum) or not coll_ptr.value:
                return []
            return _enum_collection_devices(ole32, int(coll_ptr.value))
        finally:
            try:
                com_release(int(coll_ptr.value) if coll_ptr.value else None)
            finally:
                com_release(enum_ptr)
    finally:
        if should_uninit:
            ole32.CoUninitialize()


def _scrub_endpoint_label(name: str) -> str:
    cleaned = _AUDIO_WASAPI_GUID_RE.sub("<endpoint-id>", name)
    return sanitize_audio_error(cleaned, fallback="Unnamed Audio Endpoint")


def _clamp_finite_scalar(raw_val: float) -> float | None:
    if not math.isfinite(raw_val):
        return None
    return max(0.0, min(1.0, raw_val))


def _read_mix_channels_and_mask(ole32: Any, dev_ptr: int) -> tuple[int, int]:
    client_ptr: int | None = None
    fmt_out = ctypes.c_void_p()
    try:
        client_ptr = _activate_audio_client(dev_ptr)
        get_mix = _vtable_func(client_ptr, 8, ctypes.c_long, ctypes.POINTER(ctypes.c_void_p))
        if _hr_failed(int(get_mix(client_ptr, ctypes.byref(fmt_out)))) or not fmt_out.value:
            return 0, 0
        wfx = ctypes.cast(fmt_out.value, ctypes.POINTER(WaveFormatEx)).contents
        channels = int(wfx.nChannels)
        mask = 0
        if int(wfx.wFormatTag) == WAVE_FORMAT_EXTENSIBLE and int(wfx.cbSize) >= 22:
            ext = ctypes.cast(fmt_out.value, ctypes.POINTER(WaveFormatExtensible)).contents
            mask = int(ext.dwChannelMask)
        return channels, mask
    except OSError:
        return 0, 0
    finally:
        if fmt_out.value:
            ole32.CoTaskMemFree(fmt_out)
        com_release(client_ptr)


def _read_endpoint_mute_volume(dev_ptr: int) -> tuple[bool | None, float | None]:
    vol_out = ctypes.c_void_p()
    vol_ptr: int | None = None
    try:
        activate = _vtable_func(
            dev_ptr, 3, ctypes.c_long, ctypes.POINTER(ComGuid), wintypes.DWORD,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        )
        hr = int(
            activate(
                dev_ptr, ctypes.byref(IID_IAUDIO_ENDPOINT_VOLUME), CLSCTX_ALL,
                None, ctypes.byref(vol_out),
            )
        )
        if _hr_failed(hr) or not vol_out.value:
            return None, None
        vol_ptr = int(vol_out.value)
        get_vol = _vtable_func(vol_ptr, 9, ctypes.c_long, ctypes.POINTER(ctypes.c_float))
        get_mute = _vtable_func(vol_ptr, 15, ctypes.c_long, ctypes.POINTER(wintypes.BOOL))
        lvl, muted_val = ctypes.c_float(0.0), wintypes.BOOL(0)
        vol_s = (
            _clamp_finite_scalar(float(lvl.value))
            if not _hr_failed(int(get_vol(vol_ptr, ctypes.byref(lvl))))
            else None
        )
        muted = (
            bool(muted_val.value)
            if not _hr_failed(int(get_mute(vol_ptr, ctypes.byref(muted_val))))
            else None
        )
        return muted, vol_s
    except OSError:
        return None, None
    finally:
        com_release(vol_ptr or (int(vol_out.value) if vol_out.value else None))


def _get_default_routing_endpoint(
    ole32: Any, enum_ptr: int, data_flow: int, role: int
) -> AudioEndpointRoutingInfo | None:
    dev_out = ctypes.c_void_p()
    try:
        get_def = _vtable_func(
            enum_ptr, 4, ctypes.c_long, ctypes.c_int, ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p),
        )
        hr = int(get_def(enum_ptr, data_flow, role, ctypes.byref(dev_out)))
        if _hr_failed(hr) or not dev_out.value:
            return None
        desc = _describe_imm_device(ole32, int(dev_out.value))
        return AudioEndpointRoutingInfo(
            label=_scrub_endpoint_label(desc.friendly_name), is_dualsense=desc.is_dualsense
        )
    except OSError:
        return None
    finally:
        com_release(int(dev_out.value) if dev_out.value else None)


def _inspect_dualsense_device(ole32: Any, dev_ptr: int) -> AudioEndpointRoutingInfo | None:
    desc = _describe_imm_device(ole32, dev_ptr)
    if not desc.is_dualsense:
        return None
    channels, mask = _read_mix_channels_and_mask(ole32, dev_ptr)
    muted, volume = _read_endpoint_mute_volume(dev_ptr)
    return AudioEndpointRoutingInfo(
        label=_scrub_endpoint_label(desc.friendly_name), is_dualsense=True,
        channels=channels, channel_mask=mask, muted=muted, volume_scalar=volume,
    )


def _inspect_collection_item(
    ole32: Any, get_item: Any, coll_val: int, idx: int
) -> AudioEndpointRoutingInfo | None:
    dev_ptr = ctypes.c_void_p()
    hr_item = int(get_item(coll_val, idx, ctypes.byref(dev_ptr)))
    if not dev_ptr.value:
        return None
    try:
        if _hr_failed(hr_item):
            return None
        return _inspect_dualsense_device(ole32, int(dev_ptr.value))
    finally:
        com_release(int(dev_ptr.value))


def _collect_dualsense_render_health(
    ole32: Any, enum_ptr: int
) -> tuple[AudioEndpointRoutingInfo, ...]:
    coll_ptr = ctypes.c_void_p()
    try:
        enum_fn = _vtable_func(
            enum_ptr, 3, ctypes.c_long, ctypes.c_int, wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        )
        hr = int(enum_fn(enum_ptr, E_RENDER, DEVICE_STATE_ACTIVE, ctypes.byref(coll_ptr)))
        if _hr_failed(hr) or not coll_ptr.value:
            return ()
        coll_val = int(coll_ptr.value)
        count = wintypes.UINT(0)
        get_count = _vtable_func(coll_val, 3, ctypes.c_long, ctypes.POINTER(wintypes.UINT))
        get_item = _vtable_func(
            coll_val, 4, ctypes.c_long, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p)
        )
        if _hr_failed(int(get_count(coll_val, ctypes.byref(count)))):
            return ()
        items = [
            info
            for idx in range(int(count.value))
            if (info := _inspect_collection_item(ole32, get_item, coll_val, idx)) is not None
        ]
        return tuple(items)
    except OSError:
        return ()
    finally:
        com_release(int(coll_ptr.value) if coll_ptr.value else None)


def inspect_audio_routing() -> AudioRoutingSnapshot:
    """Read-only Windows Core Audio default routing & DualSense render health snapshot."""
    if sys.platform != "win32":
        return AudioRoutingSnapshot(probe_available=False)
    ole32 = _load_ole32()
    should_uninit = False
    enum_ptr: int | None = None
    try:
        should_uninit = _co_init_mta(ole32)
        enum_ptr = _create_device_enumerator(ole32)
        return AudioRoutingSnapshot(
            default_render_console=_get_default_routing_endpoint(
                ole32, enum_ptr, E_RENDER, E_CONSOLE
            ),
            default_render_comms=_get_default_routing_endpoint(
                ole32, enum_ptr, E_RENDER, E_COMMUNICATIONS
            ),
            default_capture_console=_get_default_routing_endpoint(
                ole32, enum_ptr, E_CAPTURE, E_CONSOLE
            ),
            default_capture_comms=_get_default_routing_endpoint(
                ole32, enum_ptr, E_CAPTURE, E_COMMUNICATIONS
            ),
            dualsense_render_endpoints=_collect_dualsense_render_health(ole32, enum_ptr),
            probe_available=True,
        )
    except (OSError, RuntimeError):
        return AudioRoutingSnapshot(probe_available=False)
    finally:
        com_release(enum_ptr)
        if should_uninit:
            ole32.CoUninitialize()
