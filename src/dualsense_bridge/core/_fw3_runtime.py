"""Feature Wave 3 runtime coordinator: F7 Process Loopback, F8 Wiretap, T4 Detents, T3 Hub."""

from __future__ import annotations

import contextlib
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from dualsense_bridge.audio import process_loopback as _pl
from dualsense_bridge.audio.haptics import HapticsConfig, HapticsMode
from dualsense_bridge.audio.live_stream import CaptureSource, MockLoopbackCapture
from dualsense_bridge.core import multi_pad as _mp
from dualsense_bridge.core.profiles import ResolvedArbitration
from dualsense_bridge.core.trigger_detents import DetentTickResult, TriggerVcmDetentSynthesizer
from dualsense_bridge.core.wiretap import BridgeWiretap, WiretapChannel, WiretapEvent
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.transport.base import ControllerTransport, DeviceInfo
from dualsense_bridge.transport.win32_hid import enumerate_dualsense_hid_devices

_Dict = dict[str, Any]
_Vcm = list[tuple[float, float]]
_CapFac = Callable[[], CaptureSource]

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

class _MockProcessLoopbackCapture(MockLoopbackCapture):
    def __init__(self, target_pid: int) -> None:
        super().__init__()
        self._proc_label = f"Mock Process Loopback (PID {target_pid})"
    @property
    def endpoint_name(self) -> str: return self._proc_label

class _TrackedProcessCapture:
    def __init__(
        self, inner: CaptureSource, gen: int, set_error: Callable[[int, str | None], None]
    ) -> None:
        self._inner, self._gen, self._set_error = inner, gen, set_error
    @property
    def endpoint_name(self) -> str: return self._inner.endpoint_name
    def open(self) -> None:
        try:
            self._inner.open()
        except Exception as exc:
            self._set_error(self._gen, _mp.scrub_slot_error(exc))
            raise
        self._set_error(self._gen, None)
    def read_stereo_frames(self, timeout_ms: int = 10) -> _Vcm:
        try:
            return self._inner.read_stereo_frames(timeout_ms)
        except Exception as exc:
            self._set_error(self._gen, _mp.scrub_slot_error(exc))
            raise
    def close(self) -> None: self._inner.close()

class Fw3RuntimeCoordinator:
    """Thread-safe Layer 3 coordinator owning F7, F8 Wiretap, T4 Detents, and T3 Multi-Pad."""
    def __init__(
        self, *, os_build: int | None = None,
        transport_factory: Callable[[DeviceInfo], ControllerTransport] | None = None,
        profile_lookup: Callable[[str], OutputCommand] | None = None,
        device_enumerator: Callable[[], Sequence[DeviceInfo]] | None = None,
        _platform: str | None = None,
        _process_enumerator: Callable[..., Sequence[_pl.ProcessCandidate]] | None = None,
        _process_capture_factory: Callable[..., CaptureSource] | None = None,
    ) -> None:
        for name, fn in (
            ("device_enumerator", device_enumerator), ("_process_enumerator", _process_enumerator),
            ("_process_capture_factory", _process_capture_factory),
        ):
            if fn is not None and not callable(fn):
                raise TypeError(f"{name} must be callable or None")
        self._platform: str = sys.platform if _platform is None else _platform
        self._os_build: int = _resolve_os_build(os_build, self._platform)
        self._process_loopback_supported: bool = _pl.is_process_loopback_supported(
            self._os_build, platform=self._platform
        )
        self._lock, self._pl_config_lock = threading.Lock(), threading.Lock()
        self._pl_gen, self._target_exe, self._include_tree = 0, "", True
        self._target_pid: int | None = None
        self._last_process_error: str | None = None
        self._device_enumerator, self._process_enumerator = device_enumerator, _process_enumerator
        self._process_capture_factory = _process_capture_factory
        self._wiretap = BridgeWiretap(max_events=100, enabled=False)
        self._detents = TriggerVcmDetentSynthesizer()
        self._multi_pad = _mp.MultiControllerHub(
            transport_factory=transport_factory, profile_lookup=profile_lookup
        )
    def _set_process_error(self, gen: int, err: str | None) -> None:
        with self._lock:
            if gen == self._pl_gen:
                self._last_process_error = err
    def get_process_loopback_status(self) -> _Dict:
        with self._lock:
            sup, pid = self._process_loopback_supported, self._target_pid
            err = self._last_process_error
            return {
                "supported": sup, "os_build": self._os_build,
                "min_build": _pl.MIN_PROCESS_LOOPBACK_BUILD,
                "active": bool(sup and pid is not None and not err), "target_pid": pid,
                "target_exe": self._target_exe, "include_tree": self._include_tree,
                "last_error": err,
            }
    def list_audio_processes(self, limit: int = 128) -> list[_Dict]:
        lim = _require_int_range("limit", limit, 1)
        cands = (
            self._process_enumerator(limit=lim) if self._process_enumerator is not None
            else _pl.enumerate_audio_candidate_processes(limit=lim, _platform=self._platform)
        )
        return [c.to_dict() for c in list(cands)[:lim]]
    def _lookup_process_exe_safe(self, target_pid: int) -> str:
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            for entry in self.list_audio_processes(limit=512):
                if entry.get("pid") == target_pid:
                    return str(entry.get("exe_name", ""))
        return ""
    def _make_process_capture_factory(
        self, target_pid: int, include_tree: bool, *, gen: int, is_mock: bool
    ) -> _CapFac:
        custom, os_build, plat = self._process_capture_factory, self._os_build, self._platform
        def _make() -> CaptureSource:
            try:
                if custom is not None:
                    inner = custom(target_pid, include_tree=include_tree, os_build=os_build)
                elif is_mock:
                    inner = _MockProcessLoopbackCapture(target_pid)
                else:
                    inner = _pl.Win32ProcessLoopbackCapture(
                        target_pid, include_tree=include_tree, os_build=os_build, _platform=plat
                    )
            except Exception as exc:
                self._set_process_error(gen, _mp.scrub_slot_error(exc))
                raise
            return _TrackedProcessCapture(inner, gen, self._set_process_error)
        return _make
    def configure_process_loopback(
        self, target_pid: int | None, *, include_tree: bool = True, is_mock: bool = False,
        apply_factory_cb: Callable[[_CapFac | None], None] | None = None,
    ) -> tuple[_Dict, _CapFac | None]:
        tree_flag = _require_bool("include_tree", include_tree)
        with self._pl_config_lock:
            pid: int | None = None
            target_exe = ""
            if target_pid is not None:
                pid = _require_int_range("target_pid", target_pid, 1, 0xFFFFFFFF)
                if not self._process_loopback_supported:
                    raise _pl.ProcessLoopbackUnsupportedError(
                        f"Per-process WASAPI loopback requires Windows 11 / Server 2022 build >= "
                        f"{_pl.MIN_PROCESS_LOOPBACK_BUILD} (current build: {self._os_build})"
                    )
                target_exe = self._lookup_process_exe_safe(pid)
            with self._lock:
                gen = self._pl_gen = self._pl_gen + 1
                self._target_pid, self._target_exe = pid, target_exe
                self._include_tree, self._last_process_error = tree_flag, None
            fac = None if pid is None else self._make_process_capture_factory(
                pid, tree_flag, gen=gen, is_mock=is_mock
            )
            if apply_factory_cb is not None:
                apply_factory_cb(fac)
            return self.get_process_loopback_status(), fac
    def get_trigger_detents_status(self) -> _Dict: return self._detents.get_status()
    def update_trigger_detents_config(self, patch: Mapping[str, Any]) -> _Dict:
        self._detents.update_config(patch)
        return self._detents.get_status()
    def ingest_trigger_input(
        self, state: InputState, *, yield_active: bool, now: float | None = None
    ) -> DetentTickResult | None:
        if yield_active:
            self._detents.reset()
            return None
        return self._detents.ingest_input(state, now=now)
    def mix_detents_into_vcm(self, vcm: _Vcm) -> _Vcm: return self._detents.mix_into_vcm(vcm)
    def reset_trigger_detents(self) -> None: self._detents.reset()
    @property
    def wiretap_enabled(self) -> bool: return self._wiretap.is_enabled
    def get_wiretap_status(self) -> _Dict: return self._wiretap.get_status()
    def set_wiretap_enabled(self, enabled: bool) -> _Dict:
        self._wiretap.set_enabled(enabled)
        return self._wiretap.get_status()
    def clear_wiretap(self) -> _Dict:
        self._wiretap.clear()
        return self._wiretap.get_status()
    def get_wiretap_events(
        self, *, channel: WiretapChannel | None = None, since_seq: int = 0, limit: int = 100
    ) -> list[_Dict]:
        return self._wiretap.get_events(channel=channel, since_seq=since_seq, limit=limit)
    def record_arbitration_state(
        self, resolved: ResolvedArbitration, cmd: OutputCommand, *, yield_active: bool,
        now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._wiretap.is_enabled:
            return None
        l2, r2 = (t.mode if t else "off" for t in (cmd.left_trigger, cmd.right_trigger))
        return self._wiretap.record_arbitration(
            source=resolved.active_source, label=resolved.label, l2_mode=l2, r2_mode=r2,
            motor_left=cmd.motor_left, motor_right=cmd.motor_right,
            lightbar_rgb=cmd.lightbar_rgb, yield_active=yield_active, now=now,
        )
    def record_hid_output(
        self, raw_report: bytes | bytearray | memoryview, *, wire_mode: str, note: str = "",
        now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._wiretap.is_enabled or not raw_report:
            return None
        return self._wiretap.record_hid_output(raw_report, wire_mode=wire_mode, note=note, now=now)
    def record_dsx_packet(
        self, *, instruction_count: int, instruction_types: Sequence[int], applied: int,
        errors: int, note: str = "", now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._wiretap.is_enabled:
            return None
        return self._wiretap.record_dsx_packet(
            instruction_count=instruction_count, instruction_types=instruction_types,
            applied=applied, errors=errors, note=note, now=now,
        )
    def get_multi_pad_status(self) -> _Dict: return self._multi_pad.get_status()
    def sync_primary_slot(
        self, *, device_info: DeviceInfo | None, connected: bool,
        input_state: InputState | None, profile_id: str,
    ) -> None:
        self._multi_pad.update_primary_slot(
            device_info=device_info, connected=connected,
            input_state=input_state, profile_id=profile_id,
        )
    def scan_controllers(
        self, devices: Sequence[DeviceInfo] | None = None, *, primary_device_path: str = "",
        yield_active: bool = False, is_mock: bool = False,
        is_yielding: Callable[[], bool] | None = None,
    ) -> _Dict:
        yielding = yield_active or (is_yielding is not None and is_yielding())
        resolved_devs: Sequence[DeviceInfo] = ()
        if not yielding:
            if devices is not None:
                resolved_devs = devices
            elif not is_mock or self._device_enumerator is not None:
                resolved_devs = (self._device_enumerator or enumerate_dualsense_hid_devices)()
            if is_yielding is not None and is_yielding():
                yielding, resolved_devs = True, ()
        self._multi_pad.sync_discovered_devices(
            resolved_devs, primary_device_path=primary_device_path, yield_active=yielding
        )
        return self._multi_pad.get_status()
    def set_active_slot(self, slot_id: int) -> _Dict:
        self._multi_pad.set_active_slot(slot_id)
        return self._multi_pad.get_status()
    def select_secondary_slot_profile(self, slot_id: int, profile_id: str) -> tuple[_Dict, _Dict]:
        sid = _require_int_range("slot_id", slot_id, 1, _mp.MAX_CONTROLLER_SLOTS - 1)
        snap = self._multi_pad.select_slot_profile(sid, profile_id)
        return self._multi_pad.get_status(), snap.to_dict()
    def sync_primary_slot_profile(self, profile_id: str) -> tuple[_Dict, _Dict]:
        snap = self._multi_pad.select_slot_profile(0, profile_id)
        return self._multi_pad.get_status(), snap.to_dict()
    def on_enter_yield(self, primary_device_path: str = "") -> None:
        self._detents.reset()
        self._multi_pad.sync_discovered_devices(
            (), primary_device_path=primary_device_path, yield_active=True
        )
    def on_transport_reset(
        self, *, device_info: DeviceInfo | None, connected: bool, profile_id: str
    ) -> None:
        self._detents.reset()
        self._multi_pad.update_primary_slot(
            device_info=device_info, connected=connected, input_state=None, profile_id=profile_id
        )
    def close_all(self) -> None:
        self._detents.reset()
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
    def _snap_sync_primary(self) -> ControllerTransport: ...
    def select_profile(self, profile_id: str, *, now: float | None = None) -> Any: ...
    def update_haptics_config(self, config: HapticsConfig) -> HapticsConfig: ...

_H = _Fw3Host

class _Fw3EngineMixin:
    """Thin FW3 delegation surface mixed into DualSenseWorkbenchEngine (zero cyclic imports)."""
    def _sync_fw3_primary_slot(self: _H, tx: ControllerTransport, inp: InputState | None) -> None:
        self._fw3.sync_primary_slot(
            device_info=tx.device_info, connected=tx.is_connected, input_state=inp,
            profile_id=self._default_profile_id,
        )
    def _snap_sync_primary(self: _H) -> ControllerTransport:
        with self._flush_lock:
            tx, latest_input = self._transport, self._latest_input
        self._fw3.sync_primary_slot(
            device_info=tx.device_info, connected=tx.is_connected,
            input_state=latest_input, profile_id=self._default_profile_id,
        )
        return tx
    def _on_enter_yield(self: _H) -> None:
        self._audio.on_enter_yield(self._arbiter)
        self._fw3.on_enter_yield(primary_device_path=self._transport.device_info.path)
    def _record_yield_wiretap(self: _H, *, now: float | None = None) -> None:
        if self._fw3.wiretap_enabled:
            res = self._arbiter.resolve(now=now)
            self._fw3.record_arbitration_state(
                res, self._fw2.apply_output_overlays(res.command), yield_active=True, now=now
            )
    def _record_fw3_flush_wiretap(
        self: _H, resolved: ResolvedArbitration, wire_cmd: OutputCommand, raw: bytes,
        *, note: str, now: float | None,
    ) -> None:
        if self._fw3.wiretap_enabled:
            self._fw3.record_arbitration_state(resolved, wire_cmd, yield_active=False, now=now)
            self._fw3.record_hid_output(
                raw, wire_mode=self._policy.effective_connection_mode(self._transport),
                note=note or resolved.active_source, now=now,
            )
    def configure_haptics(
        self: _H, *, crossover_hz: float | None = None, haptics_gain: float | None = None,
        speaker_passthrough_gain: float | None = None, rumble_vcm_gain: float | None = None,
        audio_to_haptics_enabled: bool | None = None, rumble_to_vcm_enabled: bool | None = None,
        haptics_mode: HapticsMode | None = None, center_duck_strength: float | None = None,
        transient_boost: float | None = None,
    ) -> HapticsConfig:
        cfg: HapticsConfig = self._audio.configure_haptics(
            crossover_hz=crossover_hz, haptics_gain=haptics_gain,
            speaker_passthrough_gain=speaker_passthrough_gain, rumble_vcm_gain=rumble_vcm_gain,
            audio_to_haptics_enabled=audio_to_haptics_enabled, haptics_mode=haptics_mode,
            rumble_to_vcm_enabled=rumble_to_vcm_enabled, center_duck_strength=center_duck_strength,
            transient_boost=transient_boost, apply_fn=self.update_haptics_config,
        )
        return cfg
    def list_audio_processes(self: _H, *, limit: int = 128) -> list[_Dict]:
        return self._fw3.list_audio_processes(limit=limit)
    def get_process_loopback_status(self: _H) -> _Dict:
        return self._fw3.get_process_loopback_status()
    def configure_process_loopback(
        self: _H, target_pid: int | None, *, include_tree: bool = True
    ) -> _Dict:
        return self._fw3.configure_process_loopback(
            target_pid, include_tree=include_tree, is_mock=self.is_mock,
            apply_factory_cb=lambda f: self._audio.apply_capture_factory(self._live_haptics, f),
        )[0]
    def get_trigger_detents_status(self: _H) -> _Dict: return self._fw3.get_trigger_detents_status()
    def update_trigger_detents_config(self: _H, patch: _Dict) -> _Dict:
        return self._fw3.update_trigger_detents_config(patch)
    def is_wiretap_enabled(self: _H) -> bool: return self._fw3.wiretap_enabled
    def get_wiretap_status(self: _H) -> _Dict: return self._fw3.get_wiretap_status()
    def set_wiretap_enabled(self: _H, enabled: bool) -> _Dict:
        return self._fw3.set_wiretap_enabled(enabled)
    def clear_wiretap(self: _H) -> _Dict: return self._fw3.clear_wiretap()
    def get_wiretap_events(
        self: _H, *, channel: WiretapChannel | None = None, since_seq: int = 0, limit: int = 100
    ) -> list[_Dict]:
        return self._fw3.get_wiretap_events(channel=channel, since_seq=since_seq, limit=limit)
    def record_dsx_wiretap_packet(
        self: _H, *, instruction_count: int, instruction_types: Sequence[int], applied: int,
        errors: int, note: str = "", now: float | None = None,
    ) -> None:
        self._fw3.record_dsx_packet(
            instruction_count=instruction_count, instruction_types=instruction_types,
            applied=applied, errors=errors, note=note, now=now,
        )
    def get_multi_pad_status(self: _H) -> _Dict:
        self._snap_sync_primary()
        return self._fw3.get_multi_pad_status()
    def scan_controllers(self: _H) -> _Dict:
        tx = self._snap_sync_primary()
        st = self._fw3.scan_controllers(
            None, primary_device_path=tx.device_info.path if tx.is_connected else "",
            yield_active=self._policy.yield_active, is_mock=self.is_mock,
            is_yielding=self._policy.is_yielding,
        )
        if self._policy.yield_active:
            self._fw3.on_enter_yield(primary_device_path=self._transport.device_info.path)
            return self._fw3.get_multi_pad_status()
        return st
    def set_active_controller_slot(self: _H, slot_id: int) -> _Dict:
        return self._fw3.set_active_slot(slot_id)
    def select_controller_slot_profile(
        self: _H, slot_id: int, profile_id: str
    ) -> tuple[_Dict, _Dict]:
        if isinstance(slot_id, bool) or not isinstance(slot_id, int):
            raise ValueError(f"slot_id invalid: {slot_id!r}")
        if slot_id == 0:
            return self._fw3.sync_primary_slot_profile(self.select_profile(profile_id).id)
        return self._fw3.select_secondary_slot_profile(slot_id, profile_id)

__all__ = ["Fw3RuntimeCoordinator", "_Fw3EngineMixin"]
