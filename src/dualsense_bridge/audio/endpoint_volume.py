"""Windows Core Audio COM IAudioEndpointVolume backend (Layer 1 — zero keyboard injection)."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import math
import sys
import threading
from collections.abc import Callable, Iterator
from ctypes import wintypes
from dataclasses import asdict, dataclass
from typing import Any, Literal, Protocol, TypeVar, runtime_checkable

from dualsense_bridge.audio.wasapi_com import (
    CLSCTX_ALL,
    CLSID_MMDEVICE_ENUMERATOR,
    COINIT_MULTITHREADED,
    E_CAPTURE,
    E_CONSOLE,
    E_NOTFOUND,
    E_RENDER,
    IID_IAUDIO_ENDPOINT_VOLUME,
    IID_IMMDEVICE_ENUMERATOR,
    RPC_E_CHANGED_MODE,
    ComGuid,
    DualSenseEndpointVolumeInfo,
    _create_device_enumerator,
    _hr_failed,
    _load_ole32,
    _vtable_func,
    com_release,
    inspect_dualsense_capture_endpoints,
    sanitize_audio_error,
    set_dualsense_endpoint_volume,
)

logger = logging.getLogger(__name__)
_T = TypeVar("_T")

# Exact Windows SDK COM vtable slots (mmdeviceapi.h / endpointvolume.h)
IMMDEVICE_ENUMERATOR_GET_DEFAULT_AUDIO_ENDPOINT_SLOT, IMMDEVICE_ACTIVATE_SLOT = 4, 3
IAEV_REGISTER_CONTROL_CHANGE_NOTIFY_SLOT, IAEV_UNREGISTER_CONTROL_CHANGE_NOTIFY_SLOT = 3, 4
IAEV_GET_CHANNEL_COUNT_SLOT, IAEV_SET_MASTER_VOLUME_LEVEL_SLOT = 5, 6
IAEV_SET_MASTER_VOLUME_LEVEL_SCALAR_SLOT, IAEV_GET_MASTER_VOLUME_LEVEL_SLOT = 7, 8
IAEV_GET_MASTER_VOLUME_LEVEL_SCALAR_SLOT, IAEV_SET_CHANNEL_VOLUME_LEVEL_SLOT = 9, 10
IAEV_SET_CHANNEL_VOLUME_LEVEL_SCALAR_SLOT, IAEV_GET_CHANNEL_VOLUME_LEVEL_SLOT = 11, 12
IAEV_GET_CHANNEL_VOLUME_LEVEL_SCALAR_SLOT, IAEV_SET_MUTE_SLOT = 13, 14
IAEV_GET_MUTE_SLOT, IAEV_GET_VOLUME_STEP_INFO_SLOT = 15, 16
IAEV_VOLUME_STEP_UP_SLOT, IAEV_VOLUME_STEP_DOWN_SLOT = 17, 18

EndpointBackend = Literal["windows_core_audio", "mock"]
_LONG, _INT, _FLOAT, _BOOL, _VOIDP = (
    ctypes.c_long, ctypes.c_int, ctypes.c_float, wintypes.BOOL, ctypes.c_void_p
)


def _validate_bool(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def _validate_finite_float(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric (not {type(value).__name__})")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return val


validate_bool = _validate_bool
validate_finite_float = _validate_finite_float


def _clamp_scalar(level: float) -> float:
    return 0.0 if level <= 0.0 else (1.0 if level >= 1.0 else level)


def _sanitize_error_text(err: BaseException | str, fallback: str = "Audio endpoint error") -> str:
    return sanitize_audio_error(err, fallback=fallback)


class _ComCallError(OSError):
    def __init__(self, action: str, hresult: int) -> None:
        self.hresult = hresult & 0xFFFFFFFF
        super().__init__(f"{action} failed: 0x{self.hresult:08X}")


def _check_hr(action: str, hr: int) -> None:
    if _hr_failed(hr):
        raise _ComCallError(action, hr)


@dataclass(frozen=True, slots=True)
class EndpointVolumeStatus:
    """Immutable JSON-serializable snapshot of Core Audio endpoint volume/mute state."""

    backend: EndpointBackend
    available: bool
    render_available: bool
    capture_available: bool
    master_volume: float
    master_muted: bool
    mic_muted: bool
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a strict JSON-serializable dictionary with zero PII."""
        return asdict(self)


@runtime_checkable
class AudioEndpointController(Protocol):
    """Narrow interface for reading and mutating default system render/capture endpoints."""

    def get_master_volume(self) -> float: ...
    def set_master_volume(self, level: float) -> float: ...
    def step_master_volume(self, delta: float) -> float: ...
    def get_master_mute(self) -> bool: ...
    def set_master_mute(self, muted: bool) -> bool: ...
    def toggle_master_mute(self) -> bool: ...
    def get_mic_mute(self) -> bool: ...
    def set_mic_mute(self, muted: bool) -> bool: ...
    def toggle_mic_mute(self) -> bool: ...
    def get_status(self) -> EndpointVolumeStatus: ...


class MockAudioEndpointController:
    """Thread-safe in-memory AudioEndpointController for tests and non-Windows environments."""

    def __init__(
        self, *, master_volume: float = 0.5, master_muted: bool = False, mic_muted: bool = False,
        render_available: bool = True, capture_available: bool = True,
    ) -> None:
        self._lock = threading.Lock()
        self._master_volume = _clamp_scalar(_validate_finite_float("master_volume", master_volume))
        self._master_muted = _validate_bool("master_muted", master_muted)
        self._mic_muted = _validate_bool("mic_muted", mic_muted)
        self._render_available = _validate_bool("render_available", render_available)
        self._capture_available = _validate_bool("capture_available", capture_available)

    def _mutate_vol(self, fn: Callable[[float], float]) -> float:
        with self._lock:
            if not self._render_available:
                return 0.0
            self._master_volume = _clamp_scalar(fn(self._master_volume))
            return self._master_volume

    def _mutate_mute(self, *, is_render: bool, fn: Callable[[bool], bool]) -> bool:
        with self._lock:
            if not (self._render_available if is_render else self._capture_available):
                return False
            attr = "_master_muted" if is_render else "_mic_muted"
            setattr(self, attr, val := fn(bool(getattr(self, attr))))
            return val

    def get_master_volume(self) -> float:
        return self._mutate_vol(lambda cur: cur)

    def set_master_volume(self, level: float) -> float:
        clamped = _clamp_scalar(_validate_finite_float("level", level))
        return self._mutate_vol(lambda _: clamped)

    def step_master_volume(self, delta: float) -> float:
        dv = _validate_finite_float("delta", delta)
        return self._mutate_vol(lambda cur: cur + dv)

    def get_master_mute(self) -> bool:
        return self._mutate_mute(is_render=True, fn=lambda cur: cur)

    def set_master_mute(self, muted: bool) -> bool:
        val = _validate_bool("muted", muted)
        return self._mutate_mute(is_render=True, fn=lambda _: val)

    def toggle_master_mute(self) -> bool:
        return self._mutate_mute(is_render=True, fn=lambda cur: not cur)

    def get_mic_mute(self) -> bool:
        return self._mutate_mute(is_render=False, fn=lambda cur: cur)

    def set_mic_mute(self, muted: bool) -> bool:
        val = _validate_bool("muted", muted)
        return self._mutate_mute(is_render=False, fn=lambda _: val)

    def toggle_mic_mute(self) -> bool:
        return self._mutate_mute(is_render=False, fn=lambda cur: not cur)

    def get_status(self) -> EndpointVolumeStatus:
        with self._lock:
            r, c = self._render_available, self._capture_available
            return EndpointVolumeStatus(
                "mock", r or c, r, c, self._master_volume if r else 0.0,
                self._master_muted if r else False, self._mic_muted if c else False,
            )


class WindowsEndpointVolumeController:
    """Pure-ctypes Windows Core Audio IAudioEndpointVolume controller (anti-cheat safe)."""

    def __init__(
        self, *, _platform: str | None = None, _ole32_loader: Callable[[], Any] | None = None,
        _vtable_resolver: Callable[..., Any] | None = None,
        _releaser: Callable[[int | None], None] | None = None,
    ) -> None:
        self._lock, self._custom_vtable = threading.Lock(), _vtable_resolver is not None
        self._platform = sys.platform if _platform is None else _platform
        self._ole32_loader = _load_ole32 if _ole32_loader is None else _ole32_loader
        self._vtable_resolver = _vtable_func if _vtable_resolver is None else _vtable_resolver
        self._releaser, self._render_available, self._capture_available = _releaser, False, False
        self._last_error: str | None = None

    def _release_ptr(self, ptr: int | None) -> None:
        if not ptr:
            return
        with contextlib.suppress(Exception):
            if self._releaser is not None:
                self._releaser(ptr)
            elif self._custom_vtable:
                self._vtable_resolver(ptr, 2, wintypes.ULONG)(ptr)
            else:
                com_release(ptr)

    def _acquire_endpoint_volume(self, enum_ptr: int, data_flow: int) -> tuple[int, int]:
        dev, vol = _VOIDP(), _VOIDP()
        get_def = self._vtable_resolver(
            enum_ptr, IMMDEVICE_ENUMERATOR_GET_DEFAULT_AUDIO_ENDPOINT_SLOT,
            _LONG, _INT, _INT, ctypes.POINTER(_VOIDP),
        )
        hr = int(get_def(enum_ptr, data_flow, E_CONSOLE, ctypes.byref(dev)))
        if _hr_failed(hr) or not dev.value:
            if dev.value:
                self._release_ptr(int(dev.value))
            raise _ComCallError("IMMDeviceEnumerator::GetDefaultAudioEndpoint", hr)
        dev_ptr = int(dev.value)
        try:
            act = self._vtable_resolver(
                dev_ptr, IMMDEVICE_ACTIVATE_SLOT, _LONG, ctypes.POINTER(ComGuid),
                wintypes.DWORD, _VOIDP, ctypes.POINTER(_VOIDP),
            )
            hr2 = int(act(dev_ptr, ctypes.byref(IID_IAUDIO_ENDPOINT_VOLUME), CLSCTX_ALL, None,
                          ctypes.byref(vol)))
            if _hr_failed(hr2) or not vol.value:
                if vol.value:
                    self._release_ptr(int(vol.value))
                raise _ComCallError("IMMDevice::Activate(IAudioEndpointVolume)", hr2)
            return dev_ptr, int(vol.value)
        except BaseException:
            self._release_ptr(dev_ptr)
            raise

    def _release_session_ptrs(
        self, vol_ptr: int | None, dev_ptr: int | None, enum_ptr: int | None
    ) -> None:
        try:
            self._release_ptr(vol_ptr)
        finally:
            try:
                self._release_ptr(dev_ptr)
            finally:
                self._release_ptr(enum_ptr)

    @contextlib.contextmanager
    def _endpoint_session(self, data_flow: int) -> Iterator[int]:
        if self._platform != "win32":
            raise OSError("Windows Core Audio unavailable on non-Windows platform")
        ole32 = self._ole32_loader()
        init_hr = int(ole32.CoInitializeEx(None, COINIT_MULTITHREADED))
        should_uninit = not _hr_failed(init_hr)
        if not should_uninit and (init_hr & 0xFFFFFFFF) != RPC_E_CHANGED_MODE:
            raise _ComCallError("CoInitializeEx", init_hr)
        enum_ptr = dev_ptr = vol_ptr = None
        try:
            enum_ptr = _create_device_enumerator(ole32)
            dev_ptr, vol_ptr = self._acquire_endpoint_volume(enum_ptr, data_flow)
            yield vol_ptr
        finally:
            try:
                self._release_session_ptrs(vol_ptr, dev_ptr, enum_ptr)
            finally:
                if should_uninit:
                    ole32.CoUninitialize()

    def _read_scalar(self, vp: int) -> float:
        lvl = _FLOAT(0.0)
        fn = self._vtable_resolver(vp, IAEV_GET_MASTER_VOLUME_LEVEL_SCALAR_SLOT, _LONG,
                                   ctypes.POINTER(_FLOAT))
        _check_hr("GetMasterVolumeLevelScalar", int(fn(vp, ctypes.byref(lvl))))
        return 0.0 if not math.isfinite(raw := float(lvl.value)) else _clamp_scalar(raw)

    def _write_scalar(self, vp: int, level: float) -> float:
        clamped = _clamp_scalar(level)
        fn = self._vtable_resolver(vp, IAEV_SET_MASTER_VOLUME_LEVEL_SCALAR_SLOT, _LONG,
                                   _FLOAT, _VOIDP)
        _check_hr("SetMasterVolumeLevelScalar", int(fn(vp, _FLOAT(clamped), None)))
        return clamped

    def _read_mute(self, vp: int) -> bool:
        m = _BOOL(0)
        fn = self._vtable_resolver(vp, IAEV_GET_MUTE_SLOT, _LONG, ctypes.POINTER(_BOOL))
        _check_hr("GetMute", int(fn(vp, ctypes.byref(m))))
        return bool(m.value)

    def _write_mute(self, vp: int, muted: bool) -> bool:
        fn = self._vtable_resolver(vp, IAEV_SET_MUTE_SLOT, _LONG, _BOOL, _VOIDP)
        _check_hr("SetMute", int(fn(vp, _BOOL(1 if muted else 0), None)))
        return muted

    def _run_op(
        self, flow: int, op: Callable[[int], _T], default: _T
    ) -> tuple[bool, _T, str | None]:
        attr = "_render_available" if flow == E_RENDER else "_capture_available"
        try:
            with self._endpoint_session(flow) as vp:
                res = op(vp)
            setattr(self, attr, True)
            self._last_error = None
            return True, res, None
        except OSError as exc:
            setattr(self, attr, False)
            msg = _sanitize_error_text(exc)
            if isinstance(exc, _ComCallError) and exc.hresult == E_NOTFOUND:
                kind = "Render" if flow == E_RENDER else "Capture"
                msg = f"{kind} endpoint not found (0x{E_NOTFOUND:08X})"
            self._last_error = msg
            logger.debug("Core Audio endpoint op (flow=%d) degraded: %s", flow, msg)
            return False, default, msg

    def _locked_op(self, flow: int, op: Callable[[int], _T], default: _T) -> _T:
        with self._lock:
            return self._run_op(flow, op, default)[1]

    def _flip_mute(self, vp: int) -> bool:
        return self._write_mute(vp, not self._read_mute(vp))

    def get_master_volume(self) -> float:
        return self._locked_op(E_RENDER, self._read_scalar, 0.0)

    def set_master_volume(self, level: float) -> float:
        clamped = _clamp_scalar(_validate_finite_float("level", level))
        return self._locked_op(E_RENDER, lambda vp: self._write_scalar(vp, clamped), 0.0)

    def step_master_volume(self, delta: float) -> float:
        dv = _validate_finite_float("delta", delta)
        return self._locked_op(
            E_RENDER, lambda vp: self._write_scalar(vp, self._read_scalar(vp) + dv), 0.0
        )

    def get_master_mute(self) -> bool:
        return self._locked_op(E_RENDER, self._read_mute, False)

    def set_master_mute(self, muted: bool) -> bool:
        val = _validate_bool("muted", muted)
        return self._locked_op(E_RENDER, lambda vp: self._write_mute(vp, val), False)

    def toggle_master_mute(self) -> bool:
        return self._locked_op(E_RENDER, self._flip_mute, False)

    def get_mic_mute(self) -> bool:
        return self._locked_op(E_CAPTURE, self._read_mute, False)

    def set_mic_mute(self, muted: bool) -> bool:
        val = _validate_bool("muted", muted)
        return self._locked_op(E_CAPTURE, lambda vp: self._write_mute(vp, val), False)

    def toggle_mic_mute(self) -> bool:
        return self._locked_op(E_CAPTURE, self._flip_mute, False)

    def get_status(self) -> EndpointVolumeStatus:
        with self._lock:
            if self._platform != "win32":
                self._render_available = self._capture_available = False
                self._last_error = "Windows Core Audio unavailable on non-Windows platform"
                return EndpointVolumeStatus(
                    "windows_core_audio", False, False, False, 0.0, False, False, self._last_error
                )
            r_ok, r_pair, r_err = self._run_op(
                E_RENDER, lambda vp: (self._read_scalar(vp), self._read_mute(vp)), (0.0, False)
            )
            c_ok, mic_muted, c_err = self._run_op(E_CAPTURE, self._read_mute, False)
            self._last_error = r_err or c_err
            return EndpointVolumeStatus(
                "windows_core_audio", r_ok or c_ok, r_ok, c_ok, float(r_pair[0]),
                bool(r_pair[1]), bool(mic_muted), self._last_error,
            )


def create_default_audio_endpoint_controller() -> AudioEndpointController:
    """Create the platform-appropriate Core Audio endpoint controller."""
    if sys.platform == "win32":
        return WindowsEndpointVolumeController()
    return MockAudioEndpointController(render_available=False, capture_available=False)


__all__ = [
    "CLSCTX_ALL", "CLSID_MMDEVICE_ENUMERATOR", "COINIT_MULTITHREADED", "E_CAPTURE", "E_CONSOLE",
    "E_NOTFOUND", "E_RENDER", "IAEV_GET_CHANNEL_COUNT_SLOT",
    "IAEV_GET_CHANNEL_VOLUME_LEVEL_SCALAR_SLOT", "IAEV_GET_CHANNEL_VOLUME_LEVEL_SLOT",
    "IAEV_GET_MASTER_VOLUME_LEVEL_SCALAR_SLOT", "IAEV_GET_MASTER_VOLUME_LEVEL_SLOT",
    "IAEV_GET_MUTE_SLOT", "IAEV_GET_VOLUME_STEP_INFO_SLOT",
    "IAEV_REGISTER_CONTROL_CHANGE_NOTIFY_SLOT", "IAEV_SET_CHANNEL_VOLUME_LEVEL_SCALAR_SLOT",
    "IAEV_SET_CHANNEL_VOLUME_LEVEL_SLOT", "IAEV_SET_MASTER_VOLUME_LEVEL_SCALAR_SLOT",
    "IAEV_SET_MASTER_VOLUME_LEVEL_SLOT", "IAEV_SET_MUTE_SLOT",
    "IAEV_UNREGISTER_CONTROL_CHANGE_NOTIFY_SLOT", "IAEV_VOLUME_STEP_DOWN_SLOT",
    "IAEV_VOLUME_STEP_UP_SLOT", "IID_IAUDIO_ENDPOINT_VOLUME", "IID_IMMDEVICE_ENUMERATOR",
    "IMMDEVICE_ACTIVATE_SLOT", "IMMDEVICE_ENUMERATOR_GET_DEFAULT_AUDIO_ENDPOINT_SLOT",
    "RPC_E_CHANGED_MODE", "AudioEndpointController", "DualSenseEndpointVolumeInfo",
    "EndpointBackend", "EndpointVolumeStatus", "MockAudioEndpointController",
    "WindowsEndpointVolumeController", "create_default_audio_endpoint_controller",
    "inspect_dualsense_capture_endpoints", "set_dualsense_endpoint_volume",
    "validate_bool", "validate_finite_float",
]
