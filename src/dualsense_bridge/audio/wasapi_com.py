"""Low-level ctypes COM structs, GUIDs, PKEYs, and Win32 bindings for WASAPI (Layer 1)."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import sys
from collections.abc import Iterator
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Literal, NoReturn

logger = logging.getLogger(__name__)

DUALSENSE_INSTANCE_MARKERS: tuple[str, ...] = ("vid_054c&pid_0ce6", "vid_054c&pid_0df2")
AUDCLNT_S_BUFFER_EMPTY: int = 0x08890001
AUDCLNT_E_DEVICE_INVALIDATED: int = 0x88890004
AUDCLNT_E_SERVICE_NOT_RUNNING: int = 0x88890010
AUDCLNT_E_RESOURCES_INVALIDATED: int = 0x88890026
_INVALIDATED_HRESULTS: frozenset[int] = frozenset(
    {
        AUDCLNT_E_DEVICE_INVALIDATED,
        AUDCLNT_E_SERVICE_NOT_RUNNING,
        AUDCLNT_E_RESOURCES_INVALIDATED,
    }
)
_RECOVERABLE_ERROR_MARKERS: tuple[str, ...] = (
    "88890004",
    "88890010",
    "88890026",
    "win32 error 6",
    "win32 error 31",
    "win32 error 55",
    "win32 error 433",
    "win32 error 1167",
    "hid device is not open",
)
_MAX_COM_VTABLE_SLOT: int = 64
RPC_E_CHANGED_MODE: int = 0x80010106
_MAX_CAPTURE_PACKETS_PER_READ: int = 64
_MAX_CAPTURE_FRAMES_PER_READ: int = 16_384
_MAX_CAPTURE_PACKET_FRAMES: int = 48_000
_MAX_CONSECUTIVE_ZERO_FRAME_PACKETS: int = 2
_MIN_RENDER_SAMPLE_RATE: int = 8_000
_MAX_RENDER_SAMPLE_RATE: int = 768_000
_MAX_RENDER_CHANNELS: int = 32

COINIT_MULTITHREADED = 0x0
CLSCTX_ALL = 0x17
E_RENDER = 0
E_CONSOLE = 0
DEVICE_STATE_ACTIVE = 0x00000001
STGM_READ = 0x00000000

AUDCLNT_SHAREMODE_SHARED = 0
AUDCLNT_STREAMFLAGS_LOOPBACK = 0x00020000
AUDCLNT_STREAMFLAGS_EVENTCALLBACK = 0x00040000
AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY = 0x08000000
AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM = 0x80000000
# Loopback capture flags: AUTOCONVERTPCM | SRC_DEFAULT_QUALITY | EVENTCALLBACK | LOOPBACK
WASAPI_LOOPBACK_CAPTURE_FLAGS = 0x88060000
# Render MUST NOT set AUTOCONVERTPCM (would risk silent stereo downmix of 4-ch VCM!)
WASAPI_RENDER_FLAGS = 0x00000000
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
IID_IAUDIO_CAPTURE_CLIENT = make_guid(
    0xC8ADBD64, 0xE71E, 0x48A0, (0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17)
)
IID_IAUDIO_RENDER_CLIENT = make_guid(
    0xF294ACFC, 0x3146, 0x4483, (0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2)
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


def is_dualsense_instance_id(instance_id: str) -> bool:
    """Strictly match DualSense / Edge hardware via PKEY_Device_InstanceId VID/PID."""
    lower = instance_id.lower()
    return any(marker in lower for marker in DUALSENSE_INSTANCE_MARKERS)


class WasapiDeviceInvalidatedError(OSError):
    """Raised when Windows Core Audio invalidates an endpoint (0x88890004 / 0010 / 0026)."""

    def __init__(self, message: str, *, hresult: int = AUDCLNT_E_DEVICE_INVALIDATED) -> None:
        super().__init__(message)
        self.hresult: int = hresult & 0xFFFFFFFF


@contextlib.contextmanager
def _high_res_timer_scope(period_ms: int = 1) -> Iterator[bool]:
    """Acquire Windows 1ms timer resolution ONLY while the live audio worker loop runs."""
    if sys.platform != "win32":
        yield False
        return
    acquired = False
    winmm: Any = None
    try:
        winmm = ctypes.WinDLL("winmm", use_last_error=True)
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
    except (OSError, ValueError) as exc:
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
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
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
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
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


def enter_pro_audio_mmcss() -> int | None:
    """Boost current thread to Windows MMCSS 'Pro Audio' priority; return revert handle."""
    if sys.platform != "win32":
        return None
    try:
        avrt = ctypes.WinDLL("avrt", use_last_error=True)
        avrt.AvSetMmThreadCharacteristicsW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        avrt.AvSetMmThreadCharacteristicsW.restype = ctypes.c_void_p
        task_idx = wintypes.DWORD(0)
        handle = avrt.AvSetMmThreadCharacteristicsW("Pro Audio", ctypes.byref(task_idx))
        return int(handle) if handle else None
    except OSError as exc:
        logger.debug("MMCSS Pro Audio entry failed: %s", exc)
        return None


def leave_pro_audio_mmcss(handle: int | None) -> None:
    """Revert MMCSS 'Pro Audio' scheduling handle acquired via enter_pro_audio_mmcss."""
    if not handle or sys.platform != "win32":
        return
    try:
        avrt = ctypes.WinDLL("avrt", use_last_error=True)
        avrt.AvRevertMmThreadCharacteristics.argtypes = [ctypes.c_void_p]
        avrt.AvRevertMmThreadCharacteristics.restype = wintypes.BOOL
        avrt.AvRevertMmThreadCharacteristics(handle)
    except OSError as exc:
        logger.debug("MMCSS Pro Audio revert failed: %s", exc)


def build_capture_float32_format(sample_rate: int = 48_000, channels: int = 2) -> WaveFormatEx:
    """Build packed 18-byte WAVEFORMATEX for 2-ch 48kHz IEEE float32 loopback capture."""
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
