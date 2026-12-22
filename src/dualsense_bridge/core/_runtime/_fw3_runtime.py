"""Feature Wave 3 runtime coordinator: F7 Process Loopback, F8 Wiretap, T4 Detents, T3 Hub."""
from __future__ import annotations

import contextlib
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

import dualsense_bridge.core.multi_pad as _mp
from dualsense_bridge.audio import process_loopback as _pl
from dualsense_bridge.audio.live_stream import CaptureSource
from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime import _process_follow as _pf
from dualsense_bridge.core.profiles import ResolvedArbitration
from dualsense_bridge.core.trigger_detents import DetentTickResult, TriggerVcmDetentSynthesizer
from dualsense_bridge.core.wiretap import BridgeWiretap, WiretapChannel, WiretapEvent
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.transport.base import ControllerTransport, DeviceInfo
from dualsense_bridge.transport.win32_hid import Win32HidTransport, enumerate_dualsense_hid_devices

_Dict = dict[str, Any]
_Vcm = list[tuple[float, float]]
_Tx = ControllerTransport
_TxFac = Callable[[DeviceInfo], _Tx]
_CapFac = Callable[[], CaptureSource]
_MockFlag = bool | Callable[[], bool]
_ErrCb = Callable[[int, str | None], None]
_YieldFn = Callable[[], bool] | None
_require_bool, _require_int_range = _pf._req_bool, _pf.require_int_range
def _resolve_os_build(os_build: int | None, platform: str) -> int:
    if os_build is not None:
        return _require_int_range("os_build", os_build, 0)
    if platform == "win32" and callable(getver := getattr(sys, "getwindowsversion", None)):
        return int(getver().build)
    return 0
def _chk_yield(flag: bool, fn: _YieldFn) -> bool: return flag or (fn is not None and fn())
_MockProcessLoopbackCapture = _pf._MockProcessLoopbackCapture
_TrackedProcessCapture = _pf.TrackedProcessCapture
class Fw3RuntimeCoordinator:
    """Thread-safe Layer 3 coordinator owning F7, F8 Wiretap, T4 Detents, and T3 Multi-Pad."""
    def __init__(
        self, *, os_build: int | None = None, transport_factory: _TxFac | None = None,
        profile_lookup: Callable[[str], OutputCommand] | None = None,
        device_enumerator: Callable[[], Sequence[DeviceInfo]] | None = None,
        _platform: str | None = None,
        _process_enumerator: Callable[..., Sequence[_pl.ProcessCandidate]] | None = None,
        _process_capture_factory: Callable[..., CaptureSource] | None = None,
    ) -> None:
        for nm, fn in (("transport_factory", transport_factory),
                       ("device_enumerator", device_enumerator),
                       ("_process_enumerator", _process_enumerator),
                       ("_process_capture_factory", _process_capture_factory)):
            if fn is not None and not callable(fn):
                raise TypeError(f"{nm} must be callable or None")
        self._platform = sys.platform if _platform is None else _platform
        self._os_build = _resolve_os_build(os_build, self._platform)
        self._process_loopback_supported = _pl.is_process_loopback_supported(
            self._os_build, platform=self._platform)
        self._lock, self._pl_config_lock = threading.Lock(), threading.RLock()
        self._scan_lock, self._scan_local = threading.Lock(), threading.local()
        self._pgen, self._active_pgen, self._pexe, self._ptree = 0, 0, "", True
        self._ppid: int | None = None
        self._perr: str | None = None
        self._scan_gen, self._stop_gen, self._stopping = 0, 0, False
        self._device_enumerator, self._process_enumerator = device_enumerator, _process_enumerator
        self._process_capture_factory = _process_capture_factory
        self._raw_tx_factory: _TxFac = transport_factory or Win32HidTransport
        self._auto_follow = _pf.ProcessLoopbackAutoFollower(
            supported=self._process_loopback_supported, os_build=self._os_build)
        self._wiretap = BridgeWiretap(max_events=100, enabled=False)
        self._detents = TriggerVcmDetentSynthesizer()
        self._multi_pad = _mp.MultiControllerHub(
            transport_factory=self._guarded_tx_factory, profile_lookup=profile_lookup)
    def _guarded_tx_factory(self, dev: DeviceInfo) -> _Tx:
        lgen = getattr(self._scan_local, "gen", None)
        lsgen = getattr(self._scan_local, "sgen", None)
        lyield = getattr(self._scan_local, "is_yielding", None)
        with self._lock:
            aborted = (self._stopping or (lsgen is not None and self._stop_gen != lsgen)
                       or (lgen is not None and self._scan_gen != lgen))
        if aborted or (callable(lyield) and bool(lyield())):
            raise OSError("Aborted: yield or stop active")
        return self._raw_tx_factory(dev)
    @property
    def stop_gen(self) -> int:
        with self._lock:
            return self._stop_gen
    def begin_stop(self) -> None:
        with self._lock:
            self._stopping, self._stop_gen = True, self._stop_gen + 1
    def clear_stop(self) -> None:
        with self._lock:
            self._stopping = False
    def _set_process_error(self, gen: int, err: str | None) -> None:
        with self._lock:
            if gen == self._active_pgen:
                self._perr = err
    def _on_process_access_denied(
        self, gen: int, target_pid: int, fallback_cb: Callable[[_CapFac | None], None] | None
    ) -> None:
        with self._pl_config_lock:
            with self._lock:
                if gen != self._active_pgen:
                    return
                self._ppid, self._pexe = None, ""
            self._auto_follow.clear_manual_pin_if_matches(target_pid)
            self._auto_follow.mark_pid_access_denied(target_pid)
            if fallback_cb is not None:
                with contextlib.suppress(Exception):
                    fallback_cb(None)
    def get_process_loopback_status(self) -> _Dict:
        self._auto_follow.set_supported(self._process_loopback_supported, self._os_build)
        with self._lock:
            sup, pid, err = self._process_loopback_supported, self._ppid, self._perr
            return {"supported": sup, "os_build": self._os_build, "last_error": err,
                    "min_build": _pl.MIN_PROCESS_LOOPBACK_BUILD, "target_pid": pid,
                    "active": bool(sup and pid is not None and not err), "target_exe": self._pexe,
                    "include_tree": self._ptree, **self._auto_follow.get_status()}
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
        self, target_pid: int, include_tree: bool, *, gen: int, is_mock: _MockFlag,
        fallback_cb: Callable[[_CapFac | None], None] | None = None,
    ) -> _CapFac:
        custom, os_build, plat = self._process_capture_factory, self._os_build, self._platform
        def _on_denied(g: int) -> None:
            self._on_process_access_denied(g, target_pid, fallback_cb)
        def _make() -> CaptureSource:
            mock_now = bool(is_mock()) if callable(is_mock) else is_mock
            try:
                inner: CaptureSource = (
                    custom(target_pid, include_tree=include_tree, os_build=os_build)
                    if custom is not None else _MockProcessLoopbackCapture(target_pid)
                    if mock_now else _pl.Win32ProcessLoopbackCapture(
                        target_pid, include_tree=include_tree, os_build=os_build, _platform=plat)
                )
            except Exception as exc:
                self._set_process_error(gen, _mp.scrub_slot_error(exc))
                if _pf.is_access_denied_error(exc):
                    _on_denied(gen)
                raise
            return _TrackedProcessCapture(
                inner, gen, self._set_process_error, _mp.scrub_slot_error, _on_denied)
        return _make
    def configure_process_loopback(
        self, target_pid: int | None, *, include_tree: bool = True, is_mock: _MockFlag = False,
        apply_factory_cb: Callable[[_CapFac | None], None] | None = None,
        auto_follow: bool | None = None, _from_auto_follow: bool = False, _exe_override: str = "",
        _expected_af_gen: int | None = None, _af_decision: Any = None, _af_now: float | None = None,
    ) -> tuple[_Dict, _CapFac | None]:
        tree = _require_bool("include_tree", include_tree)
        af = None if auto_follow is None else _require_bool("auto_follow", auto_follow)
        pid = None if target_pid is None else _require_int_range(
            "target_pid", target_pid, 1, 0xFFFFFFFF)
        with self._pl_config_lock:
            self._auto_follow.set_supported(self._process_loopback_supported, self._os_build)
            if (_from_auto_follow and _expected_af_gen is not None and _af_decision is not None
                    and not self._auto_follow.can_commit_decision(
                        _af_decision, expected_gen=_expected_af_gen, now=_af_now)):
                return self.get_process_loopback_status(), None
            if (pid is not None or af is True) and not self._process_loopback_supported:
                raise _pl.ProcessLoopbackUnsupportedError(
                    f"Requires Win11 build >= {_pl.MIN_PROCESS_LOOPBACK_BUILD} "
                    f"(current: {self._os_build})")
            exe = "" if pid is None else (_exe_override or self._lookup_process_exe_safe(pid))
            with self._lock:
                prev = (self._active_pgen, self._ppid, self._pexe, self._ptree, self._perr)
                gen = self._pgen = self._pgen + 1
                self._active_pgen, self._ppid, self._pexe, self._ptree, self._perr = (
                    gen, pid, exe, tree, None)
            fac = None if pid is None else self._make_process_capture_factory(
                pid, tree, gen=gen, is_mock=is_mock, fallback_cb=apply_factory_cb)
            if apply_factory_cb is not None:
                try:
                    apply_factory_cb(fac)
                except BaseException:
                    with self._lock:
                        self._active_pgen, self._ppid, self._pexe, self._ptree, self._perr = prev
                    raise
            _pf.finalize_pl_auto_follow_state(
                self, gen, pid, af, _from_auto_follow, _expected_af_gen, _af_decision, _af_now)
            return self.get_process_loopback_status(), fac
    def get_auto_follow_config(self) -> _Dict: return self._auto_follow.config.to_dict()
    def update_auto_follow_config(self, patch: Mapping[str, Any]) -> _Dict:
        with self._pl_config_lock:
            return self._auto_follow.update_config(patch).to_dict()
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
    def mix_detents_planar(
        self, vl: list[float], vr: list[float]
    ) -> tuple[list[float], list[float]]: return self._detents.mix_into_vcm_planar(vl, vr)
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
    ) -> list[_Dict]: return self._wiretap.get_events(
        channel=channel, since_seq=since_seq, limit=limit)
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
            lightbar_rgb=cmd.lightbar_rgb, yield_active=yield_active, now=now)
    def record_hid_output(
        self, raw_report: bytes | bytearray | memoryview, *, wire_mode: str, note: str = "",
        now: float | None = None,
    ) -> WiretapEvent | None:
        return (self._wiretap.record_hid_output(raw_report, wire_mode=wire_mode, note=note, now=now)
                if (self._wiretap.is_enabled and raw_report) else None)
    def record_dsx_packet(
        self, *, instruction_count: int, instruction_types: Sequence[int], applied: int,
        errors: int, note: str = "", now: float | None = None,
    ) -> WiretapEvent | None:
        return (self._wiretap.record_dsx_packet(
            instruction_count=instruction_count, instruction_types=instruction_types,
            applied=applied, errors=errors, note=note, now=now)
            if self._wiretap.is_enabled else None)
    def get_multi_pad_status(self) -> _Dict: return self._multi_pad.get_status()
    def poll_secondary_for_dsu(self) -> dict[int, tuple[InputState, Any, bool]]:
        self._multi_pad.poll_secondary_inputs(timeout_ms=0)
        return self._multi_pad.get_dsu_slot_states()
    def sync_primary_slot(
        self, *, device_info: DeviceInfo | None, connected: bool,
        input_state: InputState | None, profile_id: str,
    ) -> None:
        self._multi_pad.update_primary_slot(
            device_info=device_info, connected=connected,
            input_state=input_state, profile_id=profile_id)
    def _yield_sync(self, path: str) -> _Dict:
        self._multi_pad.sync_discovered_devices((), primary_device_path=path, yield_active=True)
        return self._multi_pad.get_status()
    def _abort_status(self, path: str, yielding: bool) -> _Dict:
        return self._yield_sync(path) if yielding else self._multi_pad.get_status()
    def scan_controllers(
        self, devices: Sequence[DeviceInfo] | None = None, *, primary_device_path: str = "",
        yield_active: bool = False, is_mock: bool = False, is_yielding: _YieldFn = None,
    ) -> _Dict:
        p = primary_device_path
        with self._lock:
            gen, sgen, stopping = self._scan_gen, self._stop_gen, self._stopping
        y = False if stopping else _chk_yield(yield_active, is_yielding)
        if stopping or y:
            return self._abort_status(p, y)
        enum_fn = self._device_enumerator or enumerate_dualsense_hid_devices
        devs: Sequence[DeviceInfo] = (
            devices if devices is not None else enum_fn()
            if (not is_mock or self._device_enumerator is not None) else ()
        )
        with self._scan_lock:
            y = _chk_yield(yield_active, is_yielding)
            with self._lock:
                aborted = self._stopping or self._stop_gen != sgen or self._scan_gen != gen
            if y or aborted:
                return self._abort_status(p, y)
            self._scan_local.gen, self._scan_local.sgen = gen, sgen
            self._scan_local.is_yielding = is_yielding
            try:
                mp = self._multi_pad
                mp.sync_discovered_devices(devs, primary_device_path=p, yield_active=False)
            finally:
                self._scan_local.gen = self._scan_local.sgen = self._scan_local.is_yielding = None
            with self._lock:
                stopped, bumped = self._stopping or self._stop_gen != sgen, self._scan_gen != gen
            if stopped:
                self._multi_pad.close_all()
            elif _chk_yield(yield_active, is_yielding) or bumped:
                return self._yield_sync(p)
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
        with self._lock:
            self._scan_gen += 1
        self._detents.reset()
        self._yield_sync(primary_device_path)
    def on_transport_reset(
        self, *, device_info: DeviceInfo | None, connected: bool, profile_id: str
    ) -> None:
        self._detents.reset()
        self._multi_pad.update_primary_slot(
            device_info=device_info, connected=connected, input_state=None, profile_id=profile_id)
        if connected and device_info is not None and device_info.path:
            self._multi_pad.evict_secondary_path(device_info.path)
    def close_all(self) -> None:
        with self._lock:
            self._stop_gen += 1
        self._detents.reset()
        _ac.disarm_multi_pad_secondary_slots(self._multi_pad)
        self._multi_pad.close_all()
class _Host(Protocol):
    _fw2: Any
    _fw3: Fw3RuntimeCoordinator
    _audio: Any
    _arbiter: Any
    _live_haptics: Any
    _flush_lock: threading.Lock
    _transport: _Tx
    _latest_input: InputState
    _default_profile_id: str
    _policy: Any
    @property
    def is_mock(self) -> bool: ...
    def _primary_path(self) -> str: ...
    def _sync_slot0(self, tx: _Tx, inp: InputState | None) -> None: ...
    def _snap_sync_primary(self) -> _Tx: ...
    def select_profile(self, profile_id: str, *, now: float | None = None) -> Any: ...
class _Fw3EngineMixin:
    """Core FW3 engine coordination hooks mixed into DualSenseWorkbenchEngine."""
    def _primary_path(self: _Host) -> str:
        with self._flush_lock:
            return self._transport.device_info.path if self._transport.is_connected else ""
    def _sync_slot0(self: _Host, tx: _Tx, inp: InputState | None) -> None:
        info = tx.device_info
        sb = self.is_mock and not getattr(self, "_explicit_mock", True) and "mock://" in info.path
        self._fw3.sync_primary_slot(
            device_info=info, connected=(False if sb else tx.is_connected),
            input_state=(None if sb else inp), profile_id=self._default_profile_id)
    def _sync_fw3_primary_slot(self: _Host, tx: _Tx, inp: InputState | None) -> None:
        with self._flush_lock:
            if self._transport is tx:
                self._sync_slot0(tx, inp)
    def _snap_sync_primary(self: _Host) -> _Tx:
        with self._flush_lock:
            self._sync_slot0(self._transport, self._latest_input)
            return self._transport
    def _record_yield_wiretap(self: _Host, *, now: float | None = None) -> None:
        if self._fw3.wiretap_enabled:
            res = self._arbiter.resolve(now=now)
            self._fw3.record_arbitration_state(
                res, self._fw2.apply_output_overlays(res.command), yield_active=True, now=now)
    def _record_fw3_flush_wiretap(
        self: _Host, resolved: ResolvedArbitration, wire_cmd: OutputCommand, raw: bytes,
        *, note: str, now: float | None,
    ) -> None:
        if self._fw3.wiretap_enabled:
            self._fw3.record_arbitration_state(resolved, wire_cmd, yield_active=False, now=now)
            self._fw3.record_hid_output(
                raw, wire_mode=self._policy.effective_connection_mode(self._transport),
                note=note or resolved.active_source, now=now)
    def configure_process_loopback(
        self: _Host, target_pid: int | None, *, include_tree: bool = True,
        auto_follow: bool | None = None, _from_auto_follow: bool = False,
    ) -> _Dict:
        return self._fw3.configure_process_loopback(
            target_pid, include_tree=include_tree, is_mock=lambda: self.is_mock,
            auto_follow=auto_follow, _from_auto_follow=_from_auto_follow,
            apply_factory_cb=lambda f: self._audio.apply_capture_factory(self._live_haptics, f))[0]
    def get_multi_pad_status(self: _Host) -> _Dict:
        self._snap_sync_primary()
        return self._fw3.get_multi_pad_status()
    def scan_controllers(self: _Host) -> _Dict:
        tx = self._snap_sync_primary()
        st = self._fw3.scan_controllers(
            None, primary_device_path=tx.device_info.path if tx.is_connected else "",
            yield_active=self._policy.yield_active, is_mock=self.is_mock,
            is_yielding=self._policy.is_yielding)
        if not self._policy.yield_active:
            return st
        self._fw3.on_enter_yield(primary_device_path=self._primary_path())
        return self._fw3.get_multi_pad_status()
    def select_controller_slot_profile(self: _Host, slot_id: int, pid: str) -> tuple[_Dict, _Dict]:
        if isinstance(slot_id, bool) or not isinstance(slot_id, int):
            raise ValueError(f"slot_id invalid: {slot_id!r}")
        if slot_id == 0:
            self.select_profile(pid)
            return (st := self._fw3.get_multi_pad_status()), dict(st["slots"][0])
        if self._policy.yield_active:
            self._fw3.on_enter_yield(primary_device_path=self._primary_path())
        return self._fw3.select_secondary_slot_profile(slot_id, pid)
    def _poll_secondary_slots_for_dsu(self: _Host) -> None:
        if not self._policy.yield_active:
            self._fw2.push_dsu_slot_states(self._fw3.poll_secondary_for_dsu())
    def get_easy_controller(self: _Host) -> Any: return _ac.ensure_pnp_controllers(self)[0]
    def get_auto_chains(self: _Host) -> Any: return _ac.ensure_pnp_controllers(self)[1]
__all__ = ["Fw3RuntimeCoordinator", "_Fw3EngineMixin"]
