"""Low-level COM structs, GUIDs, PKEYs, HRESULT guards, and DLL loaders for WASAPI (Layer 1)."""

from __future__ import annotations

import ctypes
import functools
import logging
import math
import re
import sys
import threading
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
_INVALIDATED_HRESULTS: frozenset[int] = frozenset(
    {
        AUDCLNT_E_DEVICE_INVALIDATED,
        AUDCLNT_E_ENDPOINT_CREATE_FAILED,
        AUDCLNT_E_SERVICE_NOT_RUNNING,
        AUDCLNT_E_RESOURCES_INVALIDATED,
        E_NOTFOUND,
    }
)
_RECOVERABLE_WIN32_ERRORS: frozenset[int] = frozenset(
    {6, 21, 22, 31, 55, 121, 433, 995, 1117, 1167}
)
_RECOVERABLE_ERROR_MARKERS: tuple[str, ...] = (
    "88890004",
    "8889000f",
    "88890010",
    "88890026",
    "80070490",
    "no active dualsense wasapi render endpoint",
    "win32 error 6",
    "win32 error 21",
    "win32 error 22",
    "win32 error 31",
    "win32 error 55",
    "win32 error 121",
    "win32 error 433",
    "win32 error 995",
    "win32 error 1117",
    "win32 error 1167",
    "hid device is not open",
)
_RECOVERABLE_ERROR_RE = re.compile(
    r"(?<![0-9a-f])(?:0x)?(?:88890004|8889000f|88890010|88890026|80070490)(?![0-9a-f])"
    r"|(?<![a-z0-9_])win32 error (?:6|21|22|31|55|121|433|995|1117|1167)(?![0-9])"
    r"|\[winerror (?:6|21|22|31|55|121|433|995|1117|1167)\]"
    r"|no active dualsense wasapi render endpoint"
    r"|hid device is not open",
    re.IGNORECASE,
)
_MAX_COM_VTABLE_SLOT: int = 64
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
WASAPI_LOOPBACK_CAPTURE_FLAGS = 0x88060000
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


PKEY_MMDEVICE_INSTANCE_ID = PropertyKey(
    make_guid(0xB3F8FA53, 0x0004, 0x438E, (0x90, 0x03, 0x51, 0xA4, 0x6E, 0x13, 0x9B, 0xFC)),
    2,
)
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
    """Scrub local/device paths, PnP paths, MMDevice GUIDs, MACs, and control chars."""
    raw = err if isinstance(err, str) else str(err)
    text = _AUDIO_CTRL_RE.sub(" ", raw)
    text = _AUDIO_QUOTED_DQ_RE.sub('"<path>"', text)
    text = _AUDIO_QUOTED_SQ_RE.sub("'<path>'", text)
    text = _AUDIO_PATH_RE.sub("<path>", text)
    text = _AUDIO_PNP_RE.sub("<path>", text)
    text = _AUDIO_WASAPI_GUID_RE.sub("<endpoint-id>", text)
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
