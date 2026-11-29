"""Feature Wave 3 runtime coordinator: F7 Process Loopback, F8 Wiretap, T4 Detents, T3 Hub."""

from __future__ import annotations

import contextlib
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from dualsense_bridge.audio.haptics import HapticsConfig, HapticsMode
from dualsense_bridge.audio.live_stream import CaptureSource
from dualsense_bridge.audio.process_loopback import (
    MIN_PROCESS_LOOPBACK_BUILD,
    ProcessCandidate,
    ProcessLoopbackUnsupportedError,
    Win32ProcessLoopbackCapture,
    enumerate_audio_candidate_processes,
    is_process_loopback_supported,
)
from dualsense_bridge.core.multi_pad import MAX_CONTROLLER_SLOTS, MultiControllerHub
from dualsense_bridge.core.profiles import ResolvedArbitration
from dualsense_bridge.core.trigger_detents import DetentTickResult, TriggerVcmDetentSynthesizer
from dualsense_bridge.core.wiretap import BridgeWiretap, WiretapChannel, WiretapEvent
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.transport.base import ControllerTransport, DeviceInfo
from dualsense_bridge.transport.win32_hid import enumerate_dualsense_hid_devices

_DeviceEnumerator = Callable[[], Sequence[DeviceInfo]]
_ProcessEnumerator = Callable[..., Sequence[ProcessCandidate]]
_ProcessCaptureFactory = Callable[..., CaptureSource]


def _require_bool(name: str, value: object) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def _require_int_range(name: str, value: object, lo: int, hi: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < lo:
        raise ValueError(f"{name} must be an int >= {lo}, got {value!r}")
    if hi is not None and value > hi:
        raise ValueError(f"{name} must be <= {hi}, got {value!r}")
    return value


def _resolve_os_build(os_build: int | None, platform: str) -> int:
    if os_build is not None:
        return _require_int_range("os_build", os_build, 0)
    if platform == "win32":
        getver = getattr(sys, "getwindowsversion", None)
        if callable(getver):
            return int(getver().build)
    return 0


class Fw3RuntimeCoordinator:
    """Thread-safe Layer 3 coordinator owning F7, F8 Wiretap, T4 Detents, and T3 Multi-Pad."""

    def __init__(
        self, *, os_build: int | None = None,
        transport_factory: Callable[[DeviceInfo], ControllerTransport] | None = None,
        profile_lookup: Callable[[str], OutputCommand] | None = None,
        device_enumerator: _DeviceEnumerator | None = None,
        _platform: str | None = None,
        _process_enumerator: _ProcessEnumerator | None = None,
        _process_capture_factory: _ProcessCaptureFactory | None = None,
    ) -> None:
        for name, fn in (
            ("device_enumerator", device_enumerator),
            ("_process_enumerator", _process_enumerator),
            ("_process_capture_factory", _process_capture_factory),
        ):
            if fn is not None and not callable(fn):
                raise TypeError(f"{name} must be callable or None")
        self._platform: str = sys.platform if _platform is None else _platform
        self._os_build: int = _resolve_os_build(os_build, self._platform)
        self._process_loopback_supported: bool = is_process_loopback_supported(
            self._os_build, platform=self._platform
        )
        self._lock = threading.Lock()
        self._target_pid: int | None = None
        self._target_exe: str = ""
        self._include_tree: bool = True
        self._last_process_error: str | None = None
        self._device_enumerator = device_enumerator
        self._process_enumerator = _process_enumerator
        self._process_capture_factory = _process_capture_factory
        self._wiretap = BridgeWiretap(max_events=100, enabled=False)
        self._trigger_detents = TriggerVcmDetentSynthesizer()
        self._multi_pad = MultiControllerHub(
            transport_factory=transport_factory, profile_lookup=profile_lookup
        )

    def get_process_loopback_status(self) -> dict[str, Any]:
        """Return strict-JSON status for Win11 per-process WASAPI loopback."""
        with self._lock:
            supported, target_pid = self._process_loopback_supported, self._target_pid
            return {
                "supported": supported, "os_build": self._os_build,
                "min_build": MIN_PROCESS_LOOPBACK_BUILD,
                "active": bool(supported and target_pid is not None),
                "target_pid": target_pid, "target_exe": self._target_exe,
                "include_tree": self._include_tree, "last_error": self._last_process_error,
            }

    def list_audio_processes(self, limit: int = 128) -> list[dict[str, Any]]:
        """Enumerate candidate processes (strictly {pid, exe_name}, zero PII)."""
        lim = _require_int_range("limit", limit, 1)
        if self._process_enumerator is not None:
            candidates = self._process_enumerator(limit=lim)
        else:
            candidates = enumerate_audio_candidate_processes(limit=lim, _platform=self._platform)
        return [c.to_dict() for c in list(candidates)[:lim]]

    def _lookup_process_exe_safe(self, target_pid: int) -> str:
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            for entry in self.list_audio_processes(limit=512):
                if entry.get("pid") == target_pid:
                    return str(entry.get("exe_name", ""))
        return ""

    def _make_process_capture_factory(
        self, target_pid: int, include_tree: bool
    ) -> Callable[[], CaptureSource]:
        custom, os_build, plat = self._process_capture_factory, self._os_build, self._platform
        if custom is not None:
            return lambda: custom(target_pid, include_tree=include_tree, os_build=os_build)
        return lambda: Win32ProcessLoopbackCapture(
            target_pid, include_tree=include_tree, os_build=os_build, _platform=plat
        )

    def configure_process_loopback(
        self, target_pid: int | None, *, include_tree: bool = True
    ) -> tuple[dict[str, Any], Callable[[], CaptureSource] | None]:
        """Configure per-process loopback or reset to system loopback when target_pid is None."""
        tree_flag = _require_bool("include_tree", include_tree)
        if target_pid is None:
            with self._lock:
                self._target_pid, self._target_exe = None, ""
                self._include_tree, self._last_process_error = tree_flag, None
            return self.get_process_loopback_status(), None
        pid = _require_int_range("target_pid", target_pid, 1, 0xFFFFFFFF)
        if not self._process_loopback_supported:
            raise ProcessLoopbackUnsupportedError(
                f"Per-process WASAPI loopback requires Windows 11 / Server 2022 build >= "
                f"{MIN_PROCESS_LOOPBACK_BUILD} (current build: {self._os_build})"
            )
        target_exe = self._lookup_process_exe_safe(pid)
        factory = self._make_process_capture_factory(pid, tree_flag)
        with self._lock:
            self._target_pid, self._target_exe = pid, target_exe
            self._include_tree, self._last_process_error = tree_flag, None
        return self.get_process_loopback_status(), factory

    def get_trigger_detents_status(self) -> dict[str, Any]:
        return self._trigger_detents.get_status()
    def update_trigger_detents_config(self, patch: Mapping[str, Any]) -> dict[str, Any]:
        self._trigger_detents.update_config(patch)
        return self._trigger_detents.get_status()
    def ingest_trigger_input(
        self, state: InputState, *, yield_active: bool, now: float | None = None
    ) -> DetentTickResult | None:
        if yield_active:
            self._trigger_detents.reset()
            return None
        return self._trigger_detents.ingest_input(state, now=now)
    def mix_detents_into_vcm(
        self, vcm_frames: list[tuple[float, float]]
    ) -> list[tuple[float, float]]:
        return self._trigger_detents.mix_into_vcm(vcm_frames)
    def reset_trigger_detents(self) -> None: self._trigger_detents.reset()

    @property
    def wiretap_enabled(self) -> bool: return self._wiretap.is_enabled
    def get_wiretap_status(self) -> dict[str, Any]: return self._wiretap.get_status()
    def set_wiretap_enabled(self, enabled: bool) -> dict[str, Any]:
        self._wiretap.set_enabled(enabled)
        return self._wiretap.get_status()
    def clear_wiretap(self) -> dict[str, Any]:
        self._wiretap.clear()
        return self._wiretap.get_status()
    def get_wiretap_events(
        self, *, channel: WiretapChannel | None = None, since_seq: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        return self._wiretap.get_events(channel=channel, since_seq=since_seq, limit=limit)

    def record_arbitration_state(
        self, resolved: ResolvedArbitration, cmd: OutputCommand,
        *, yield_active: bool, now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._wiretap.is_enabled:
            return None
        l2_mode = cmd.left_trigger.mode if cmd.left_trigger is not None else "off"
        r2_mode = cmd.right_trigger.mode if cmd.right_trigger is not None else "off"
        return self._wiretap.record_arbitration(
            source=resolved.active_source, label=resolved.label, l2_mode=l2_mode, r2_mode=r2_mode,
            motor_left=cmd.motor_left, motor_right=cmd.motor_right,
            lightbar_rgb=cmd.lightbar_rgb, yield_active=yield_active, now=now,
        )

    def record_hid_output(
        self, raw_report: bytes | bytearray | memoryview,
        *, wire_mode: str, note: str = "", now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._wiretap.is_enabled or not raw_report:
            return None
        return self._wiretap.record_hid_output(raw_report, wire_mode=wire_mode, note=note, now=now)

    def record_dsx_packet(
        self, *, instruction_count: int, instruction_types: Sequence[int],
        applied: int, errors: int, note: str = "", now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._wiretap.is_enabled:
            return None
        return self._wiretap.record_dsx_packet(
            instruction_count=instruction_count, instruction_types=instruction_types,
            applied=applied, errors=errors, note=note, now=now,
        )

    def get_multi_pad_status(self) -> dict[str, Any]:
        return self._multi_pad.get_status()

    def sync_primary_slot(
        self, *, device_info: DeviceInfo | None, connected: bool,
        input_state: InputState | None, profile_id: str,
    ) -> None:
        self._multi_pad.update_primary_slot(
            device_info=device_info, connected=connected,
            input_state=input_state, profile_id=profile_id,
        )

    def scan_controllers(
        self, devices: Sequence[DeviceInfo] | None = None,
        *, primary_device_path: str = "", yield_active: bool = False, is_mock: bool = False,
    ) -> dict[str, Any]:
        if yield_active:
            self._multi_pad.sync_discovered_devices(
                (), primary_device_path=primary_device_path, yield_active=True
            )
            return self._multi_pad.get_status()
        if devices is not None:
            resolved_devs: Sequence[DeviceInfo] = devices
        elif is_mock and self._device_enumerator is None:
            resolved_devs = ()
        else:
            enum_fn = self._device_enumerator or enumerate_dualsense_hid_devices
            resolved_devs = enum_fn()
        self._multi_pad.sync_discovered_devices(
            resolved_devs, primary_device_path=primary_device_path, yield_active=False
        )
        return self._multi_pad.get_status()

    def set_active_slot(self, slot_id: int) -> dict[str, Any]:
        self._multi_pad.set_active_slot(slot_id)
        return self._multi_pad.get_status()

    def select_secondary_slot_profile(
        self, slot_id: int, profile_id: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        sid = _require_int_range("slot_id", slot_id, 1, MAX_CONTROLLER_SLOTS - 1)
        snap = self._multi_pad.select_slot_profile(sid, profile_id)
        return self._multi_pad.get_status(), snap.to_dict()

    def sync_primary_slot_profile(self, profile_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        snap = self._multi_pad.select_slot_profile(0, profile_id)
        return self._multi_pad.get_status(), snap.to_dict()

    def on_enter_yield(self, primary_device_path: str = "") -> None:
        """Reset detent pulses and release all secondary HID handles on entering yield."""
        self._trigger_detents.reset()
        self._multi_pad.sync_discovered_devices(
            (), primary_device_path=primary_device_path, yield_active=True
        )

    def on_transport_reset(
        self, *, device_info: DeviceInfo | None, connected: bool, profile_id: str
    ) -> None:
        """Reset detent pulses and resync Slot 0 metadata on start, swap, or disconnect."""
        self._trigger_detents.reset()
        self._multi_pad.update_primary_slot(
            device_info=device_info, connected=connected, input_state=None, profile_id=profile_id
        )

    def close_all(self) -> None:
        """Reset trigger detents and idempotently close all secondary controller handles."""
        self._trigger_detents.reset()
        self._multi_pad.close_all()


class _Fw3Host(Protocol):
    _fw2: Any
    _fw3: Fw3RuntimeCoordinator
    _audio: Any
    _arbiter: Any
    _live_haptics: Any
    _flush_lock: threading.Lock
    _transport: ControllerTransport
    _latest_input: InputState
    _default_profile_id: str
    _policy: Any

    @property
    def is_mock(self) -> bool: ...
    def _sync_fw3_primary_slot(self, tx: ControllerTransport, inp: InputState | None) -> None: ...
    def select_profile(self, profile_id: str, *, now: float | None = None) -> Any: ...
    def update_haptics_config(self, config: HapticsConfig) -> HapticsConfig: ...


class _Fw3EngineMixin:
    """Thin FW3 delegation surface mixed into DualSenseWorkbenchEngine (zero cyclic imports)."""

    def _sync_fw3_primary_slot(
        self: _Fw3Host, tx: ControllerTransport, inp: InputState | None
    ) -> None:
        self._fw3.sync_primary_slot(
            device_info=tx.device_info, connected=tx.is_connected,
            input_state=inp, profile_id=self._default_profile_id,
        )
    def _on_enter_yield(self: _Fw3Host) -> None:
        self._audio.on_enter_yield(self._arbiter)
        self._fw3.on_enter_yield(primary_device_path=self._transport.device_info.path)
    def _record_yield_wiretap(self: _Fw3Host, *, now: float | None = None) -> None:
        if self._fw3.wiretap_enabled:
            res = self._arbiter.resolve(now=now)
            eff = self._fw2.apply_output_overlays(res.command)
            self._fw3.record_arbitration_state(res, eff, yield_active=True, now=now)
    def _record_fw3_flush_wiretap(
        self: _Fw3Host, resolved: ResolvedArbitration, wire_cmd: OutputCommand,
        raw: bytes, *, note: str, now: float | None,
    ) -> None:
        if self._fw3.wiretap_enabled:
            self._fw3.record_arbitration_state(resolved, wire_cmd, yield_active=False, now=now)
            self._fw3.record_hid_output(
                raw, wire_mode=self._policy.effective_connection_mode(self._transport),
                note=note or resolved.active_source, now=now,
            )
    def configure_haptics(
        self: _Fw3Host, *, crossover_hz: float | None = None, haptics_gain: float | None = None,
        speaker_passthrough_gain: float | None = None, rumble_vcm_gain: float | None = None,
        audio_to_haptics_enabled: bool | None = None, rumble_to_vcm_enabled: bool | None = None,
        haptics_mode: HapticsMode | None = None, center_duck_strength: float | None = None,
        transient_boost: float | None = None,
    ) -> HapticsConfig:
        cfg: HapticsConfig = self._audio.configure_haptics(
            crossover_hz=crossover_hz, haptics_gain=haptics_gain,
            speaker_passthrough_gain=speaker_passthrough_gain, rumble_vcm_gain=rumble_vcm_gain,
            audio_to_haptics_enabled=audio_to_haptics_enabled,
            rumble_to_vcm_enabled=rumble_to_vcm_enabled, haptics_mode=haptics_mode,
            center_duck_strength=center_duck_strength, transient_boost=transient_boost,
            apply_fn=self.update_haptics_config,
        )
        return cfg
    def list_audio_processes(self: _Fw3Host, *, limit: int = 128) -> list[dict[str, Any]]:
        return self._fw3.list_audio_processes(limit=limit)
    def get_process_loopback_status(self: _Fw3Host) -> dict[str, Any]:
        return self._fw3.get_process_loopback_status()
    def configure_process_loopback(
        self: _Fw3Host, target_pid: int | None, *, include_tree: bool = True
    ) -> dict[str, Any]:
        st, fac = self._fw3.configure_process_loopback(target_pid, include_tree=include_tree)
        self._audio.apply_capture_factory(self._live_haptics, fac)
        return st
    def get_trigger_detents_status(self: _Fw3Host) -> dict[str, Any]:
        return self._fw3.get_trigger_detents_status()
    def update_trigger_detents_config(self: _Fw3Host, patch: dict[str, Any]) -> dict[str, Any]:
        return self._fw3.update_trigger_detents_config(patch)
    def get_wiretap_status(self: _Fw3Host) -> dict[str, Any]: return self._fw3.get_wiretap_status()
    def set_wiretap_enabled(self: _Fw3Host, enabled: bool) -> dict[str, Any]:
        return self._fw3.set_wiretap_enabled(enabled)
    def clear_wiretap(self: _Fw3Host) -> dict[str, Any]: return self._fw3.clear_wiretap()
    def get_wiretap_events(
        self: _Fw3Host, *, channel: WiretapChannel | None = None,
        since_seq: int = 0, limit: int = 100,
    ) -> list[dict[str, Any]]:
        return self._fw3.get_wiretap_events(channel=channel, since_seq=since_seq, limit=limit)
    def record_dsx_wiretap_packet(
        self: _Fw3Host, *, instruction_count: int, instruction_types: Sequence[int],
        applied: int, errors: int, note: str = "", now: float | None = None,
    ) -> None:
        self._fw3.record_dsx_packet(
            instruction_count=instruction_count, instruction_types=instruction_types,
            applied=applied, errors=errors, note=note, now=now,
        )
    def get_multi_pad_status(self: _Fw3Host) -> dict[str, Any]:
        return self._fw3.get_multi_pad_status()
    def scan_controllers(self: _Fw3Host) -> dict[str, Any]:
        with self._flush_lock:
            tx, latest_input = self._transport, self._latest_input
        self._sync_fw3_primary_slot(tx, latest_input)
        path = tx.device_info.path
        if self._policy.yield_active:
            return self._fw3.scan_controllers(
                (), primary_device_path=path, yield_active=True, is_mock=self.is_mock
            )
        st = self._fw3.scan_controllers(
            None, primary_device_path=path, yield_active=False, is_mock=self.is_mock
        )
        if self._policy.yield_active:
            self._fw3.on_enter_yield(primary_device_path=self._transport.device_info.path)
            return self._fw3.get_multi_pad_status()
        return st
    def set_active_controller_slot(self: _Fw3Host, slot_id: int) -> dict[str, Any]:
        return self._fw3.set_active_slot(slot_id)
    def select_controller_slot_profile(
        self: _Fw3Host, slot_id: int, profile_id: str
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        if isinstance(slot_id, bool) or not isinstance(slot_id, int):
            raise ValueError(f"slot_id invalid: {slot_id!r}")
        if slot_id == 0:
            return self._fw3.sync_primary_slot_profile(self.select_profile(profile_id).id)
        return self._fw3.select_secondary_slot_profile(slot_id, profile_id)


__all__ = ["Fw3RuntimeCoordinator", "_Fw3EngineMixin"]
