"""WASAPI COM facade: device enumeration, routing audit & backward-compat re-exports (Layer 1)."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import math
import sys
from collections.abc import Callable, Iterator
from ctypes import wintypes
from typing import Any, Literal

from dualsense_bridge.audio import _win32_timer as _wt
from dualsense_bridge.audio._com_primitives import (
    _AUDIO_WASAPI_GUID_RE,
    _AVRT_PRIORITY_HIGH,
    _INVALIDATED_HRESULTS,
    _MAX_COM_VTABLE_SLOT,
    _MAX_RENDER_CHANNELS,
    _MAX_RENDER_SAMPLE_RATE,
    _MAX_WASAPI_ENDPOINTS,
    _MIN_RENDER_SAMPLE_RATE,
    _ORIG_WINDLL,
    _RECOVERABLE_ERROR_MARKERS,
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_E_DEVICE_INVALIDATED,
    AUDCLNT_E_ENDPOINT_CREATE_FAILED,
    AUDCLNT_E_RESOURCES_INVALIDATED,
    AUDCLNT_E_SERVICE_NOT_RUNNING,
    AUDCLNT_S_BUFFER_EMPTY,
    AUDCLNT_SHAREMODE_SHARED,
    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
    AUDCLNT_STREAMFLAGS_LOOPBACK,
    AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
    CAPTURE_WAIT_TIMEOUT_MS,
    CLSCTX_ALL,
    CLSID_MMDEVICE_ENUMERATOR,
    COINIT_MULTITHREADED,
    DEVICE_STATE_ACTIVE,
    DUALSENSE_INSTANCE_MARKERS,
    E_CAPTURE,
    E_COMMUNICATIONS,
    E_CONSOLE,
    E_NOTFOUND,
    E_RENDER,
    IID_IAUDIO_CAPTURE_CLIENT,
    IID_IAUDIO_CLIENT,
    IID_IAUDIO_CLIENT3,
    IID_IAUDIO_ENDPOINT_VOLUME,
    IID_IAUDIO_RENDER_CLIENT,
    IID_IMMDEVICE_ENUMERATOR,
    KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    KSDATAFORMAT_SUBTYPE_PCM,
    LOAD_LIBRARY_SEARCH_SYSTEM32,
    PKEY_DEVICE_FRIENDLY_NAME,
    PKEY_DEVICE_INSTANCE_ID,
    PKEY_MMDEVICE_INSTANCE_ID,
    PKEY_MMDEVICE_INTERFACE_PATH,
    RPC_E_CHANGED_MODE,
    STGM_READ,
    VT_LPWSTR,
    WAIT_FAILED,
    WAIT_OBJECT_0,
    WASAPI_LOOPBACK_CAPTURE_FLAGS,
    WASAPI_RENDER_FLAGS,
    WASAPI_RENDER_LEGACY_FLAGS,
    WAVE_FORMAT_EXTENSIBLE,
    WAVE_FORMAT_IEEE_FLOAT,
    WAVE_FORMAT_PCM,
    AudioEndpointRoutingInfo,
    AudioRoutingSnapshot,
    ComGuid,
    DualSenseEndpointVolumeInfo,
    PropertyKey,
    PropVariant,
    RenderSampleFormat,
    WasapiDeviceInvalidatedError,
    WasapiEndpointDescriptor,
    WasapiRenderFormat,
    WaveFormatEx,
    WaveFormatExtensible,
    _bind_kernel32_events,
    _co_init_mta,
    _co_uninit_if_same_thread,
    _get_cached_system_dll,
    _hr_failed,
    _is_access_denied_error,
    _is_recoverable_device_error,
    _load_ole32,
    _load_system_dll,
    _raise_wasapi_hr,
    _vtable_func,
    com_release,
    enter_pro_audio_mmcss,
    is_dualsense_audio_name,
    is_dualsense_instance_id,
    leave_pro_audio_mmcss,
    make_guid,
    sanitize_audio_error,
)
from dualsense_bridge.audio._wasapi_capture import (
    _MAX_CAPTURE_FRAMES_PER_READ,
    _MAX_CAPTURE_PACKET_FRAMES,
    _MAX_CAPTURE_PACKETS_PER_READ,
    _MAX_CAPTURE_WAIT_TIMEOUT_MS,
    _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS,
    _UNPACK_512_F32,
    _activate_audio_client,
    _drain_capture_packet,
    _drain_capture_packet_planar,
    _get_audio_service,
    _get_f32_unpacker,
    _init_wasapi_client,
    _inspect_dualsense_capture_impl,
    _read_capture_stereo_frames,
    _read_capture_stereo_planar,
    _select_ac3_period,
    _set_dualsense_volume_impl,
    _try_init_wasapi_client3,
    _validate_capture_timeout_ms,
    build_capture_float32_format,
    inspect_render_mix_format,
    unpack_capture_float32_planar,
    unpack_capture_float32_stereo,
)
from dualsense_bridge.audio._win32_timer import (
    _PROCESS_POWER_THROTTLING_CURRENT_VERSION,
    _PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
    _PROCESS_POWER_THROTTLING_INFO_CLASS,
    _TIMER_LOCK,
    _cleanup_high_res_timer_at_exit,
    _ProcessPowerThrottlingState,
    _set_process_timer_throttling,
)

logger = logging.getLogger(__name__)

_DYNAMIC_TIMER_ATTRS: frozenset[str] = frozenset({
    "_SYNC_TIMER_HELD", "_TIMER_ATEXIT_REGISTERED", "_TIMER_K32_DLL",
    "_TIMER_POWER_OPTED_OUT", "_TIMER_REFCOUNT", "_TIMER_SAVED_POWER_STATE", "_TIMER_WINMM_DLL",
})


def __getattr__(name: str) -> Any:
    if name in _DYNAMIC_TIMER_ATTRS:
        return getattr(_wt, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def acquire_high_res_timer_1ms() -> bool:
    return _wt.acquire_high_res_timer_1ms(_dll_loader=_load_system_dll)


def release_high_res_timer_1ms() -> None:
    _wt.release_high_res_timer_1ms()


def sync_high_res_timer_1ms(
    active: bool | None = None, held: bool | None = None, *, enabled: bool | None = None
) -> bool:
    return _wt.sync_high_res_timer_1ms(active, held, enabled=enabled, _dll_loader=_load_system_dll)


@contextlib.contextmanager
def _high_res_timer_scope(period_ms: int = 1) -> Iterator[bool]:
    with _wt._high_res_timer_scope(period_ms, _dll_loader=_load_system_dll) as acquired:
        yield acquired


@contextlib.contextmanager
def high_res_timer_scope(
    period_ms: int | bool = 1, *, enabled: bool | None = None
) -> Iterator[bool]:
    with _wt.high_res_timer_scope(
        period_ms, enabled=enabled, _dll_loader=_load_system_dll
    ) as acquired:
        yield acquired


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
    friendly = instance = ""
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


def _describe_enum_device(ole32: Any, dev_ptr: int) -> WasapiEndpointDescriptor:
    desc = _describe_imm_device(ole32, dev_ptr)
    ch, _mask = _read_mix_channels_and_mask(ole32, dev_ptr)
    return desc if ch <= 0 else WasapiEndpointDescriptor(
        desc.endpoint_id, desc.friendly_name, desc.instance_id, desc.is_dualsense, ch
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
    for idx in range(min(max(0, int(count.value)), _MAX_WASAPI_ENDPOINTS)):
        dev_ptr = ctypes.c_void_p()
        try:
            hr_item = int(get_item(coll_val, idx, ctypes.byref(dev_ptr)))
            if dev_ptr.value and not _hr_failed(hr_item):
                results.append(_describe_enum_device(ole32, int(dev_ptr.value)))
        except OSError:
            continue
        finally:
            com_release(int(dev_ptr.value) if dev_ptr.value else None)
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
                enum_ptr, 3, ctypes.c_long, ctypes.c_int, wintypes.DWORD,
                ctypes.POINTER(ctypes.c_void_p),
            )
            hr_enum = int(enum_fn(enum_ptr, E_RENDER, DEVICE_STATE_ACTIVE, ctypes.byref(coll_ptr)))
            if _hr_failed(hr_enum) or not coll_ptr.value:
                if _hr_failed(hr_enum) and (hr_enum & 0xFFFFFFFF) in _INVALIDATED_HRESULTS:
                    _raise_wasapi_hr("IMMDeviceEnumerator::EnumAudioEndpoints", hr_enum)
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


def _scrub_endpoint_label(name: str, *, fallback: str = "Unnamed Audio Endpoint") -> str:
    cleaned = _AUDIO_WASAPI_GUID_RE.sub("<endpoint-id>", name)
    return sanitize_audio_error(cleaned, fallback=fallback)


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
    try:
        hr_item = int(get_item(coll_val, idx, ctypes.byref(dev_ptr)))
        if not dev_ptr.value or _hr_failed(hr_item):
            return None
        return _inspect_dualsense_device(ole32, int(dev_ptr.value))
    except OSError:
        return None
    finally:
        com_release(int(dev_ptr.value) if dev_ptr.value else None)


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
            for idx in range(min(max(0, int(count.value)), _MAX_WASAPI_ENDPOINTS))
            if (info := _inspect_collection_item(ole32, get_item, coll_val, idx)) is not None
        ]
        return tuple(items)
    except OSError:
        return ()
    finally:
        com_release(int(coll_ptr.value) if coll_ptr.value else None)


def inspect_audio_routing(
    *, _ole32_loader: Callable[[], Any] | None = None
) -> AudioRoutingSnapshot:
    """Read-only Windows Core Audio default routing & DualSense render health snapshot."""
    if sys.platform != "win32":
        return AudioRoutingSnapshot(probe_available=False)
    ole32: Any = None
    should_uninit = False
    enum_ptr: int | None = None
    try:
        ole32 = (_load_ole32 if _ole32_loader is None else _ole32_loader)()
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
        if should_uninit and ole32 is not None:
            ole32.CoUninitialize()


def inspect_dualsense_capture_endpoints(
    *, _platform: str | None = None, _ole32_loader: Callable[[], Any] | None = None,
    _vtable_resolver: Callable[..., Any] | None = None,
    _releaser: Callable[[int | None], None] | None = None,
    _describe_fn: Callable[[Any, int], Any] | None = None,
) -> tuple[DualSenseEndpointVolumeInfo, ...]:
    """Read-only probe of active DualSense capture endpoints & volumes (T1-HW-06)."""
    return _inspect_dualsense_capture_impl(
        platform_name=sys.platform if _platform is None else _platform,
        ole32_loader=_ole32_loader or _load_ole32, enum_creator=_create_device_enumerator,
        describe_fn=_describe_fn or _describe_imm_device, scrub_label_fn=_scrub_endpoint_label,
        resolver=_vtable_resolver or _vtable_func, releaser=_releaser or com_release)

def set_dualsense_endpoint_volume(
    direction: Literal["render", "capture"], *, target_scalar: float = 0.85, unmute: bool = True,
    _platform: str | None = None, _ole32_loader: Callable[[], Any] | None = None,
    _vtable_resolver: Callable[..., Any] | None = None,
    _releaser: Callable[[int | None], None] | None = None,
    _describe_fn: Callable[[Any, int], Any] | None = None,
) -> dict[str, object]:
    """Safely unmute and raise active DualSense render/capture endpoint volume via COM."""
    return _set_dualsense_volume_impl(
        direction, target_scalar=target_scalar, unmute=unmute,
        platform_name=sys.platform if _platform is None else _platform,
        ole32_loader=_ole32_loader or _load_ole32, enum_creator=_create_device_enumerator,
        describe_fn=_describe_fn or _describe_imm_device, scrub_label_fn=_scrub_endpoint_label,
        resolver=_vtable_resolver or _vtable_func, releaser=_releaser or com_release)


__all__ = [
    "AUDCLNT_BUFFERFLAGS_SILENT", "AUDCLNT_E_DEVICE_INVALIDATED",
    "AUDCLNT_E_ENDPOINT_CREATE_FAILED", "AUDCLNT_E_RESOURCES_INVALIDATED",
    "AUDCLNT_E_SERVICE_NOT_RUNNING", "AUDCLNT_SHAREMODE_SHARED",
    "AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM", "AUDCLNT_STREAMFLAGS_EVENTCALLBACK",
    "AUDCLNT_STREAMFLAGS_LOOPBACK", "AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY",
    "AUDCLNT_S_BUFFER_EMPTY", "CAPTURE_WAIT_TIMEOUT_MS", "CLSCTX_ALL",
    "CLSID_MMDEVICE_ENUMERATOR", "COINIT_MULTITHREADED", "DEVICE_STATE_ACTIVE",
    "DUALSENSE_INSTANCE_MARKERS", "E_CAPTURE", "E_COMMUNICATIONS", "E_CONSOLE",
    "E_NOTFOUND", "E_RENDER", "IID_IAUDIO_CAPTURE_CLIENT", "IID_IAUDIO_CLIENT",
    "IID_IAUDIO_CLIENT3", "IID_IAUDIO_ENDPOINT_VOLUME", "IID_IAUDIO_RENDER_CLIENT",
    "IID_IMMDEVICE_ENUMERATOR", "KSDATAFORMAT_SUBTYPE_IEEE_FLOAT",
    "KSDATAFORMAT_SUBTYPE_PCM", "LOAD_LIBRARY_SEARCH_SYSTEM32",
    "PKEY_DEVICE_FRIENDLY_NAME", "PKEY_DEVICE_INSTANCE_ID",
    "PKEY_MMDEVICE_INSTANCE_ID", "PKEY_MMDEVICE_INTERFACE_PATH",
    "RPC_E_CHANGED_MODE", "STGM_READ", "VT_LPWSTR", "WAIT_FAILED", "WAIT_OBJECT_0",
    "WASAPI_LOOPBACK_CAPTURE_FLAGS", "WASAPI_RENDER_FLAGS",
    "WASAPI_RENDER_LEGACY_FLAGS", "WAVE_FORMAT_EXTENSIBLE", "WAVE_FORMAT_IEEE_FLOAT",
    "WAVE_FORMAT_PCM", "_AUDIO_WASAPI_GUID_RE", "_AVRT_PRIORITY_HIGH",
    "_INVALIDATED_HRESULTS", "_MAX_CAPTURE_FRAMES_PER_READ",
    "_MAX_CAPTURE_PACKETS_PER_READ", "_MAX_CAPTURE_PACKET_FRAMES",
    "_MAX_CAPTURE_WAIT_TIMEOUT_MS", "_MAX_COM_VTABLE_SLOT",
    "_MAX_CONSECUTIVE_ZERO_FRAME_PACKETS", "_MAX_RENDER_CHANNELS",
    "_MAX_RENDER_SAMPLE_RATE", "_MIN_RENDER_SAMPLE_RATE", "_ORIG_WINDLL",
    "_PROCESS_POWER_THROTTLING_CURRENT_VERSION",
    "_PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION",
    "_PROCESS_POWER_THROTTLING_INFO_CLASS", "_RECOVERABLE_ERROR_MARKERS",
    "_TIMER_LOCK",
    "_UNPACK_512_F32", "AudioEndpointRoutingInfo", "AudioRoutingSnapshot", "ComGuid",
    "DualSenseEndpointVolumeInfo", "PropVariant", "PropertyKey", "RenderSampleFormat",
    "WasapiDeviceInvalidatedError", "WasapiEndpointDescriptor", "WasapiRenderFormat",
    "WaveFormatEx", "WaveFormatExtensible", "_ProcessPowerThrottlingState",
    "_activate_audio_client", "_bind_kernel32_events", "_clamp_finite_scalar",
    "_cleanup_high_res_timer_at_exit", "_co_init_mta", "_co_uninit_if_same_thread",
    "_collect_dualsense_render_health", "_create_device_enumerator",
    "_describe_imm_device", "_drain_capture_packet", "_drain_capture_packet_planar",
    "_enum_collection_devices", "_get_audio_service", "_get_cached_system_dll",
    "_get_default_routing_endpoint", "_get_f32_unpacker", "_high_res_timer_scope",
    "_hr_failed", "_init_wasapi_client", "_inspect_collection_item",
    "_inspect_dualsense_device", "_is_access_denied_error",
    "_is_recoverable_device_error", "_load_ole32", "_load_system_dll",
    "_raise_wasapi_hr", "_read_capture_stereo_frames", "_read_capture_stereo_planar",
    "_read_device_props", "_read_endpoint_mute_volume", "_read_mix_channels_and_mask",
    "_read_prop_string", "_scrub_endpoint_label", "_select_ac3_period",
    "_set_process_timer_throttling", "_try_init_wasapi_client3",
    "_validate_capture_timeout_ms", "_vtable_func", "acquire_high_res_timer_1ms",
    "build_capture_float32_format", "com_release", "enter_pro_audio_mmcss",
    "enumerate_wasapi_render_endpoints", "high_res_timer_scope",
    "inspect_audio_routing", "inspect_dualsense_capture_endpoints",
    "inspect_render_mix_format", "is_dualsense_audio_name", "is_dualsense_instance_id",
    "leave_pro_audio_mmcss",
    "make_guid", "release_high_res_timer_1ms", "sanitize_audio_error",
    "set_dualsense_endpoint_volume", "sync_high_res_timer_1ms",
    "unpack_capture_float32_planar", "unpack_capture_float32_stereo",
]
