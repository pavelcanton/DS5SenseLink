"""Hard-oracle tests for Feature Wave 2 Track 1 (F3: Core Audio Endpoint, Edge, Hardware Deck)."""

from __future__ import annotations

import ast
import ctypes
import json
import pathlib
import sys
import threading
import types
import uuid
from ctypes import wintypes
from typing import Any

import pytest

from dualsense_bridge.audio import endpoint_volume as ev_mod
from dualsense_bridge.audio.endpoint_volume import (
    CLSCTX_ALL,
    E_CAPTURE,
    E_CONSOLE,
    E_NOTFOUND,
    E_RENDER,
    IAEV_GET_CHANNEL_COUNT_SLOT,
    IAEV_GET_CHANNEL_VOLUME_LEVEL_SCALAR_SLOT,
    IAEV_GET_CHANNEL_VOLUME_LEVEL_SLOT,
    IAEV_GET_MASTER_VOLUME_LEVEL_SCALAR_SLOT,
    IAEV_GET_MASTER_VOLUME_LEVEL_SLOT,
    IAEV_GET_MUTE_SLOT,
    IAEV_GET_VOLUME_STEP_INFO_SLOT,
    IAEV_REGISTER_CONTROL_CHANGE_NOTIFY_SLOT,
    IAEV_SET_CHANNEL_VOLUME_LEVEL_SCALAR_SLOT,
    IAEV_SET_CHANNEL_VOLUME_LEVEL_SLOT,
    IAEV_SET_MASTER_VOLUME_LEVEL_SCALAR_SLOT,
    IAEV_SET_MASTER_VOLUME_LEVEL_SLOT,
    IAEV_SET_MUTE_SLOT,
    IAEV_UNREGISTER_CONTROL_CHANGE_NOTIFY_SLOT,
    IAEV_VOLUME_STEP_DOWN_SLOT,
    IAEV_VOLUME_STEP_UP_SLOT,
    IID_IAUDIO_ENDPOINT_VOLUME,
    IMMDEVICE_ACTIVATE_SLOT,
    IMMDEVICE_ENUMERATOR_GET_DEFAULT_AUDIO_ENDPOINT_SLOT,
    RPC_E_CHANGED_MODE,
    AudioEndpointController,
    EndpointVolumeStatus,
    MockAudioEndpointController,
    WindowsEndpointVolumeController,
    create_default_audio_endpoint_controller,
)
from dualsense_bridge.core.hardware_deck import (
    VALID_DECK_ACTIONS,
    DeckTickResult,
    HardwareControlDeck,
    HardwareDeckConfig,
)
from dualsense_bridge.protocol.constants import (
    BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
    MuteLedMode,
)
from dualsense_bridge.protocol.edge import (
    DS_BUTTONS2_MUTE,
    DS_BUTTONS2_PS,
    DS_BUTTONS2_TOUCHPAD,
    EDGE_BUTTONS2_FN_L,
    EDGE_BUTTONS2_FN_R,
    EDGE_BUTTONS2_PADDLE_LEFT,
    EDGE_BUTTONS2_PADDLE_RIGHT,
    EDGE_COMMON_PROFILE_OFFSET,
    EDGE_COMMON_TRIGGER_STOP_OFFSET,
    EdgeTelemetryState,
    decode_edge_telemetry,
    is_dualsense_edge_pid,
    is_mute_button_pressed,
)
from dualsense_bridge.protocol.reports import InputState

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
_F3_SRC_FILES: tuple[tuple[str, int], ...] = (
    ("src/dualsense_bridge/audio/endpoint_volume.py", 420),
    ("src/dualsense_bridge/protocol/edge.py", 320),
    ("src/dualsense_bridge/core/hardware_deck.py", 450),
)


# ---------------------------------------------------------------------------
# Synthetic COM harnesses (both genuine in-memory ctypes vtables & hook stubs)
# ---------------------------------------------------------------------------


def _s32(hr: int) -> int:
    return ctypes.c_long(hr).value


class _SyntheticComEnv:
    """Hook-based COM harness recording exact slots, flow/role args, and Release() ordering."""

    def __init__(
        self,
        *,
        init_hr: int = 0,
        co_create_hr: int = 0,
        enum_ptr: int = 0x1001,
        render_dev_ptr: int = 0x2001,
        capture_dev_ptr: int = 0x2002,
        render_vol_ptr: int = 0x3001,
        capture_vol_ptr: int = 0x3002,
        render_get_hr: int = 0,
        capture_get_hr: int = 0,
        activate_hr: int = 0,
        read_scalar_hr: int = 0,
        write_scalar_hr: int = 0,
        read_mute_hr: int = 0,
        write_mute_hr: int = 0,
        render_volume: float = 0.6,
        render_muted: bool = False,
        capture_muted: bool = False,
        release_raises: Exception | None = None,
    ) -> None:
        self.init_hr = init_hr
        self.co_create_hr = co_create_hr
        self.enum_ptr = enum_ptr
        self.render_dev_ptr = render_dev_ptr
        self.capture_dev_ptr = capture_dev_ptr
        self.render_vol_ptr = render_vol_ptr
        self.capture_vol_ptr = capture_vol_ptr
        self.render_get_hr = render_get_hr
        self.capture_get_hr = capture_get_hr
        self.activate_hr = activate_hr
        self.read_scalar_hr = read_scalar_hr
        self.write_scalar_hr = write_scalar_hr
        self.read_mute_hr = read_mute_hr
        self.write_mute_hr = write_mute_hr
        self.render_volume = render_volume
        self.render_muted = render_muted
        self.capture_muted = capture_muted
        self.release_raises = release_raises

        self.init_calls: int = 0
        self.uninit_calls: int = 0
        self.co_create_calls: int = 0
        self.vtable_calls: list[tuple[int, int]] = []
        self.releases: list[int] = []
        self.get_default_args: list[tuple[int, int]] = []
        self.activate_iids: list[bytes] = []

    def make_ole32(self) -> Any:
        def _co_init(_reserved: Any, _coinit: int) -> int:
            self.init_calls += 1
            return self.init_hr

        def _co_uninit() -> None:
            self.uninit_calls += 1

        def _co_create(
            _clsid: Any, _outer: Any, _ctx: int, _iid: Any, out_ptr: Any
        ) -> int:
            self.co_create_calls += 1
            if self.co_create_hr == 0 and self.enum_ptr:
                out_ptr._obj.value = self.enum_ptr
            return self.co_create_hr

        return types.SimpleNamespace(
            CoInitializeEx=_co_init,
            CoUninitialize=_co_uninit,
            CoCreateInstance=_co_create,
        )

    def resolve_vtable(self, com_ptr: int, slot: int, _restype: Any, *_argtypes: Any) -> Any:
        self.vtable_calls.append((com_ptr, slot))
        if slot == 2:
            return self._release_fn
        get_def_slot = IMMDEVICE_ENUMERATOR_GET_DEFAULT_AUDIO_ENDPOINT_SLOT
        if com_ptr == self.enum_ptr and slot == get_def_slot:
            return self._get_default_fn
        dev_ptrs = (self.render_dev_ptr, self.capture_dev_ptr)
        if com_ptr in dev_ptrs and slot == IMMDEVICE_ACTIVATE_SLOT:
            return self._activate_fn
        if com_ptr in (self.render_vol_ptr, self.capture_vol_ptr):
            if slot == IAEV_GET_MASTER_VOLUME_LEVEL_SCALAR_SLOT:
                return self._get_scalar_fn
            if slot == IAEV_SET_MASTER_VOLUME_LEVEL_SCALAR_SLOT:
                return self._set_scalar_fn
            if slot == IAEV_GET_MUTE_SLOT:
                return self._get_mute_fn
            if slot == IAEV_SET_MUTE_SLOT:
                return self._set_mute_fn
        raise AssertionError(f"Unexpected COM vtable lookup: ptr=0x{com_ptr:X}, slot={slot}")

    def _release_fn(self, ptr: int) -> int:
        self.releases.append(ptr)
        if self.release_raises is not None:
            raise self.release_raises
        return 0

    def _get_default_fn(self, _this: int, flow: int, role: int, out_dev: Any) -> int:
        self.get_default_args.append((flow, role))
        if flow == E_RENDER:
            if self.render_get_hr == 0 and self.render_dev_ptr:
                out_dev._obj.value = self.render_dev_ptr
            return self.render_get_hr
        if self.capture_get_hr == 0 and self.capture_dev_ptr:
            out_dev._obj.value = self.capture_dev_ptr
        return self.capture_get_hr

    def _activate_fn(
        self, this: int, iid_ref: Any, _clsctx: int, _params: Any, out_vol: Any
    ) -> int:
        self.activate_iids.append(bytes(iid_ref._obj))
        if self.activate_hr == 0:
            ptr = self.render_vol_ptr if this == self.render_dev_ptr else self.capture_vol_ptr
            if ptr:
                out_vol._obj.value = ptr
        return self.activate_hr

    def _get_scalar_fn(self, _this: int, out_level: Any) -> int:
        out_level._obj.value = self.render_volume
        return self.read_scalar_hr

    def _set_scalar_fn(self, _this: int, level: Any, _ctx: Any) -> int:
        if self.write_scalar_hr == 0:
            self.render_volume = float(level.value if hasattr(level, "value") else level)
        return self.write_scalar_hr

    def _get_mute_fn(self, this: int, out_muted: Any) -> int:
        val = self.render_muted if this == self.render_vol_ptr else self.capture_muted
        out_muted._obj.value = 1 if val else 0
        return self.read_mute_hr

    def _set_mute_fn(self, this: int, muted: Any, _ctx: Any) -> int:
        if self.write_mute_hr == 0:
            flag = bool(muted.value if hasattr(muted, "value") else muted)
            if this == self.render_vol_ptr:
                self.render_muted = flag
            else:
                self.capture_muted = flag
        return self.write_mute_hr


def _build_in_memory_ctypes_com() -> tuple[Any, dict[str, Any]]:
    """Build real in-memory COM object vtables tested through wasapi_com._vtable_func."""
    state: dict[str, Any] = {
        "render_vol": 0.4,
        "render_muted": False,
        "capture_muted": True,
        "releases": [],
        "uninit_calls": 0,
        "refs": [],
    }
    rel_t = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)
    get_def_t = ctypes.WINFUNCTYPE(
        ctypes.c_long, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)
    )
    act_t = ctypes.WINFUNCTYPE(
        ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    )
    get_sc_t = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ctypes.c_float))
    set_sc_t = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_float, ctypes.c_void_p)
    get_m_t = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL))
    set_m_t = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.BOOL, ctypes.c_void_p)

    def _make_com_obj(vtable_slots: dict[int, Any], size: int = 20) -> tuple[ctypes.c_void_p, int]:
        vtable = (ctypes.c_void_p * size)()
        for idx, cb in vtable_slots.items():
            vtable[idx] = ctypes.cast(cb, ctypes.c_void_p).value
        obj = ctypes.c_void_p(ctypes.addressof(vtable))
        state["refs"].extend([vtable, obj, *vtable_slots.values()])
        return obj, ctypes.addressof(obj)

    def _on_rel(ptr: int) -> int:
        state["releases"].append(ptr)
        return 0

    def _r_get_sc(_this: int, out_f: Any) -> int:
        out_f[0] = state["render_vol"]
        return 0

    def _r_set_sc(_this: int, val: float, _ctx: Any) -> int:
        state["render_vol"] = float(val)
        return 0

    def _r_get_m(_this: int, out_b: Any) -> int:
        out_b[0] = 1 if state["render_muted"] else 0
        return 0

    def _r_set_m(_this: int, val: int, _ctx: Any) -> int:
        state["render_muted"] = bool(val)
        return 0

    def _c_get_m(_this: int, out_b: Any) -> int:
        out_b[0] = 1 if state["capture_muted"] else 0
        return 0

    def _c_set_m(_this: int, val: int, _ctx: Any) -> int:
        state["capture_muted"] = bool(val)
        return 0

    _, r_vol_addr = _make_com_obj({
        2: rel_t(_on_rel),
        IAEV_GET_MASTER_VOLUME_LEVEL_SCALAR_SLOT: get_sc_t(_r_get_sc),
        IAEV_SET_MASTER_VOLUME_LEVEL_SCALAR_SLOT: set_sc_t(_r_set_sc),
        IAEV_GET_MUTE_SLOT: get_m_t(_r_get_m),
        IAEV_SET_MUTE_SLOT: set_m_t(_r_set_m),
    })
    _, c_vol_addr = _make_com_obj({
        2: rel_t(_on_rel),
        IAEV_GET_MUTE_SLOT: get_m_t(_c_get_m),
        IAEV_SET_MUTE_SLOT: set_m_t(_c_set_m),
    })

    def _act_r(_this: int, _iid: Any, _ctx: int, _p: Any, out_p: Any) -> int:
        out_p[0] = r_vol_addr
        return 0

    def _act_c(_this: int, _iid: Any, _ctx: int, _p: Any, out_p: Any) -> int:
        out_p[0] = c_vol_addr
        return 0

    _, r_dev_addr = _make_com_obj({2: rel_t(_on_rel), IMMDEVICE_ACTIVATE_SLOT: act_t(_act_r)})
    _, c_dev_addr = _make_com_obj({2: rel_t(_on_rel), IMMDEVICE_ACTIVATE_SLOT: act_t(_act_c)})

    def _get_def(_this: int, flow: int, _role: int, out_p: Any) -> int:
        out_p[0] = r_dev_addr if flow == E_RENDER else c_dev_addr
        return 0

    _, enum_addr = _make_com_obj({
        2: rel_t(_on_rel),
        IMMDEVICE_ENUMERATOR_GET_DEFAULT_AUDIO_ENDPOINT_SLOT: get_def_t(_get_def),
    })
    state["addrs"] = (enum_addr, r_dev_addr, r_vol_addr, c_dev_addr, c_vol_addr)

    def _co_init(_res: Any, _mode: int) -> int:
        return 0

    def _co_uninit() -> None:
        state["uninit_calls"] += 1

    def _co_create(_clsid: Any, _outer: Any, _ctx: int, _iid: Any, out_p: Any) -> int:
        out_p._obj.value = enum_addr
        return 0

    ole32 = types.SimpleNamespace(
        CoInitializeEx=_co_init,
        CoUninitialize=_co_uninit,
        CoCreateInstance=_co_create,
    )
    return ole32, state


def _make_usb_edge_report(profile_nibble: int = 0, stop_byte: int = 0) -> bytes:
    buf = bytearray(USB_INPUT_REPORT_SIZE)
    buf[0] = USB_INPUT_REPORT_ID
    buf[1 + EDGE_COMMON_PROFILE_OFFSET] = profile_nibble & 0xFF
    buf[1 + EDGE_COMMON_TRIGGER_STOP_OFFSET] = stop_byte & 0xFF
    return bytes(buf)


def _make_bt_edge_report(
    *, subtype: int = 0x01, profile_nibble: int = 0, stop_byte: int = 0
) -> bytes:
    buf = bytearray(BT_INPUT_REPORT_SIZE)
    buf[0] = BT_INPUT_REPORT_ID
    buf[1] = 0xA0 | (subtype & 0x0F)
    buf[2 + EDGE_COMMON_PROFILE_OFFSET] = profile_nibble & 0xFF
    buf[2 + EDGE_COMMON_TRIGGER_STOP_OFFSET] = stop_byte & 0xFF
    return bytes(buf)


# ---------------------------------------------------------------------------
# 1. endpoint_volume.py — Constants, Mock, & Windows Core Audio COM tests
# ---------------------------------------------------------------------------


def test_endpoint_volume_constants_and_guid_oracle() -> None:
    expected_guid = uuid.UUID("5cdf2c82-841e-4546-9722-0cf74078229a").bytes_le
    assert IID_IAUDIO_ENDPOINT_VOLUME.to_bytes() == expected_guid
    assert (E_RENDER, E_CAPTURE, E_CONSOLE, CLSCTX_ALL) == (0, 1, 0, 0x17)
    assert RPC_E_CHANGED_MODE == 0x80010106
    assert E_NOTFOUND == 0x80070490
    assert IMMDEVICE_ENUMERATOR_GET_DEFAULT_AUDIO_ENDPOINT_SLOT == 4
    assert IMMDEVICE_ACTIVATE_SLOT == 3
    iaev_slots = [
        IAEV_REGISTER_CONTROL_CHANGE_NOTIFY_SLOT,
        IAEV_UNREGISTER_CONTROL_CHANGE_NOTIFY_SLOT,
        IAEV_GET_CHANNEL_COUNT_SLOT,
        IAEV_SET_MASTER_VOLUME_LEVEL_SLOT,
        IAEV_SET_MASTER_VOLUME_LEVEL_SCALAR_SLOT,
        IAEV_GET_MASTER_VOLUME_LEVEL_SLOT,
        IAEV_GET_MASTER_VOLUME_LEVEL_SCALAR_SLOT,
        IAEV_SET_CHANNEL_VOLUME_LEVEL_SLOT,
        IAEV_SET_CHANNEL_VOLUME_LEVEL_SCALAR_SLOT,
        IAEV_GET_CHANNEL_VOLUME_LEVEL_SLOT,
        IAEV_GET_CHANNEL_VOLUME_LEVEL_SCALAR_SLOT,
        IAEV_SET_MUTE_SLOT,
        IAEV_GET_MUTE_SLOT,
        IAEV_GET_VOLUME_STEP_INFO_SLOT,
        IAEV_VOLUME_STEP_UP_SLOT,
        IAEV_VOLUME_STEP_DOWN_SLOT,
    ]
    assert iaev_slots == list(range(3, 19))


def test_mock_endpoint_controller_operations_validation_and_threads() -> None:
    ctrl = MockAudioEndpointController(master_volume=0.5, master_muted=False, mic_muted=True)
    assert isinstance(ctrl, AudioEndpointController)
    assert ctrl.get_master_volume() == pytest.approx(0.5)
    assert ctrl.set_master_volume(1.8) == 1.0
    assert ctrl.set_master_volume(-0.4) == 0.0
    assert ctrl.step_master_volume(0.25) == pytest.approx(0.25)
    assert ctrl.step_master_volume(-0.5) == 0.0
    assert ctrl.step_master_volume(2.0) == 1.0

    assert ctrl.get_master_mute() is False
    assert ctrl.set_master_mute(True) is True
    assert ctrl.toggle_master_mute() is False
    assert ctrl.get_mic_mute() is True
    assert ctrl.set_mic_mute(False) is False
    assert ctrl.toggle_mic_mute() is True

    st = ctrl.get_status()
    assert st.backend == "mock" and st.available is True
    assert st.render_available is True and st.capture_available is True
    parsed = json.loads(json.dumps(st.to_dict()))
    assert parsed["master_volume"] == 1.0 and parsed["mic_muted"] is True

    # Unavailable endpoints degrade safely
    no_ep = MockAudioEndpointController(render_available=False, capture_available=False)
    assert no_ep.get_master_volume() == 0.0
    assert no_ep.set_master_volume(0.7) == 0.0
    assert no_ep.step_master_volume(0.1) == 0.0
    assert no_ep.get_master_mute() is False
    assert no_ep.set_master_mute(True) is False
    assert no_ep.toggle_master_mute() is False
    assert no_ep.get_mic_mute() is False
    assert no_ep.set_mic_mute(True) is False
    assert no_ep.toggle_mic_mute() is False
    st_no = no_ep.get_status()
    assert st_no.available is False and st_no.render_available is False

    # Strict input validation
    for bad_num in (True, False, float("nan"), float("inf"), float("-inf"), 10**400, "0.5", None):
        with pytest.raises(ValueError):
            ctrl.set_master_volume(bad_num)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            ctrl.step_master_volume(bad_num)  # type: ignore[arg-type]
    for bad_bool in (0, 1, "true", None, 1.0):
        with pytest.raises(ValueError):
            ctrl.set_master_mute(bad_bool)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            ctrl.set_mic_mute(bad_bool)  # type: ignore[arg-type]

    # Concurrent multi-threaded stress test
    errors: list[Exception] = []

    def _worker() -> None:
        try:
            for _ in range(50):
                v = ctrl.step_master_volume(0.01)
                assert 0.0 <= v <= 1.0
                ctrl.toggle_master_mute()
                ctrl.toggle_mic_mute()
                ctrl.get_status()
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
    assert not errors


@pytest.mark.skipif(sys.platform != "win32", reason="Real WINFUNCTYPE vtable test requires Win32")
def test_windows_controller_real_in_memory_ctypes_vtable() -> None:
    ole32, state = _build_in_memory_ctypes_com()
    ctrl = WindowsEndpointVolumeController(_platform="win32", _ole32_loader=lambda: ole32)
    assert isinstance(ctrl, AudioEndpointController)
    assert ctrl.get_master_volume() == pytest.approx(0.4, abs=1e-5)
    assert ctrl.set_master_volume(0.75) == pytest.approx(0.75, abs=1e-5)
    assert ctrl.step_master_volume(0.1) == pytest.approx(0.85, abs=1e-5)
    assert ctrl.get_master_mute() is False
    assert ctrl.toggle_master_mute() is True
    assert ctrl.set_master_mute(False) is False
    assert ctrl.get_mic_mute() is True
    assert ctrl.toggle_mic_mute() is False
    assert ctrl.set_mic_mute(True) is True
    st = ctrl.get_status()
    assert st.backend == "windows_core_audio" and st.available is True
    assert st.render_available is True and st.capture_available is True
    assert st.master_volume == pytest.approx(0.85, abs=1e-5)
    assert st.master_muted is False and st.mic_muted is True and st.last_error is None
    enum_addr, r_dev, r_vol, c_dev, c_vol = state["addrs"]
    # First call (get_master_volume) released exact reverse order: vol -> dev -> enum
    assert state["releases"][:3] == [r_vol, r_dev, enum_addr]
    # Capture calls released c_vol -> c_dev -> enum
    assert [c_vol, c_dev, enum_addr] == state["releases"][-3:]
    assert state["uninit_calls"] == len(state["releases"]) // 3


def test_windows_controller_com_lifetime_slots_and_degradation() -> None:
    # 1. S_FALSE -> calls CoUninitialize; custom _vtable_resolver without _releaser calls slot 2
    env_sfalse = _SyntheticComEnv(init_hr=1)
    c1 = WindowsEndpointVolumeController(
        _platform="win32", _ole32_loader=env_sfalse.make_ole32,
        _vtable_resolver=env_sfalse.resolve_vtable,
    )
    assert c1.step_master_volume(0.15) == pytest.approx(0.75)
    assert env_sfalse.init_calls == 1 and env_sfalse.uninit_calls == 1
    assert env_sfalse.releases == [0x3001, 0x2001, 0x1001]
    assert env_sfalse.get_default_args == [(E_RENDER, E_CONSOLE)]
    assert env_sfalse.activate_iids == [IID_IAUDIO_ENDPOINT_VOLUME.to_bytes()]
    assert (0x1001, 4) in env_sfalse.vtable_calls
    assert (0x2001, 3) in env_sfalse.vtable_calls
    assert (0x3001, 9) in env_sfalse.vtable_calls
    assert (0x3001, 7) in env_sfalse.vtable_calls
    assert (0x3001, 2) in env_sfalse.vtable_calls

    # 2. RPC_E_CHANGED_MODE (both signed & unsigned) -> proceeds safely WITHOUT CoUninitialize!
    for rpc_code in (_s32(RPC_E_CHANGED_MODE), RPC_E_CHANGED_MODE):
        env_rpc = _SyntheticComEnv(init_hr=rpc_code, capture_muted=False)
        c_rpc = WindowsEndpointVolumeController(
            _platform="win32", _ole32_loader=env_rpc.make_ole32,
            _vtable_resolver=env_rpc.resolve_vtable,
        )
        assert c_rpc.toggle_mic_mute() is True
        assert env_rpc.init_calls == 1 and env_rpc.uninit_calls == 0
        assert env_rpc.releases == [0x3002, 0x2002, 0x1001]

    # 3. CoInitializeEx fatal error -> NO CoCreateInstance, NO CoUninitialize
    env_fail_init = _SyntheticComEnv(init_hr=_s32(0x8007000E))
    c_fail_init = WindowsEndpointVolumeController(
        _platform="win32", _ole32_loader=env_fail_init.make_ole32,
        _vtable_resolver=env_fail_init.resolve_vtable,
    )
    assert c_fail_init.get_master_volume() == 0.0
    assert env_fail_init.co_create_calls == 0 and env_fail_init.uninit_calls == 0
    st_fi = c_fail_init.get_status()
    assert st_fi.available is False and "8007000E" in (st_fi.last_error or "")

    # 4. E_NOTFOUND on capture (render works!) -> graceful partial availability
    env_nomic = _SyntheticComEnv(
        capture_get_hr=_s32(E_NOTFOUND), render_volume=0.42, render_muted=True
    )
    c_nomic = WindowsEndpointVolumeController(
        _platform="win32", _ole32_loader=env_nomic.make_ole32,
        _vtable_resolver=env_nomic.resolve_vtable,
    )
    st_nomic = c_nomic.get_status()
    assert st_nomic.available is True and st_nomic.render_available is True
    assert st_nomic.capture_available is False
    assert st_nomic.master_volume == pytest.approx(0.42) and st_nomic.master_muted is True
    assert st_nomic.mic_muted is False
    assert st_nomic.last_error == "Capture endpoint not found (0x80070490)"

    # 5. E_NOTFOUND on render (capture works!) -> graceful partial availability
    env_nospk = _SyntheticComEnv(render_get_hr=_s32(E_NOTFOUND), capture_muted=True)
    c_nospk = WindowsEndpointVolumeController(
        _platform="win32", _ole32_loader=env_nospk.make_ole32,
        _vtable_resolver=env_nospk.resolve_vtable,
    )
    st_nospk = c_nospk.get_status()
    assert st_nospk.available is True and st_nospk.render_available is False
    assert st_nospk.capture_available is True and st_nospk.mic_muted is True
    assert st_nospk.last_error == "Render endpoint not found (0x80070490)"

    # 6. Null pointer guards + CoCreateInstance failure + Activate failure + mid-op write failure
    for env_case, expected_rels in (
        (_SyntheticComEnv(co_create_hr=_s32(0x80004005)), []),
        (_SyntheticComEnv(render_dev_ptr=0), [0x1001]),
        (_SyntheticComEnv(activate_hr=_s32(0x80004005)), [0x2001, 0x1001]),
        (_SyntheticComEnv(render_vol_ptr=0), [0x2001, 0x1001]),
        (_SyntheticComEnv(write_scalar_hr=_s32(0x80004005)), [0x3001, 0x2001, 0x1001]),
        (_SyntheticComEnv(read_scalar_hr=_s32(0x80004005)), [0x3001, 0x2001, 0x1001]),
        (_SyntheticComEnv(read_mute_hr=_s32(0x80004005)), [0x3001, 0x2001, 0x1001]),
        (_SyntheticComEnv(write_mute_hr=_s32(0x80004005)), [0x3001, 0x2001, 0x1001]),
    ):
        custom_rels: list[int | None] = []
        ctrl_err = WindowsEndpointVolumeController(
            _platform="win32", _ole32_loader=env_case.make_ole32,
            _vtable_resolver=env_case.resolve_vtable,
            _releaser=lambda p, bag=custom_rels: bag.append(p),
        )
        if env_case.read_mute_hr or env_case.write_mute_hr:
            assert ctrl_err.toggle_master_mute() is False
        else:
            assert ctrl_err.step_master_volume(0.05) == 0.0
        assert custom_rels == expected_rels
        assert env_case.uninit_calls == 1

    # 7. Non-finite scalar from COM + _releaser throwing OSError still calls CoUninitialize
    env_nan = _SyntheticComEnv(render_volume=float("nan"), release_raises=OSError("bad release"))
    c_nan = WindowsEndpointVolumeController(
        _platform="win32", _ole32_loader=env_nan.make_ole32,
        _vtable_resolver=env_nan.resolve_vtable,
    )
    assert c_nan.get_master_volume() == 0.0
    assert env_nan.uninit_calls == 1 and len(env_nan.releases) == 3

    # 8. Non-Windows graceful degradation & PII scrubbing + factory check
    called = False

    def _boom_loader() -> Any:
        nonlocal called
        called = True
        raise AssertionError("Should never touch ole32 on non-Windows")

    c_lin = WindowsEndpointVolumeController(_platform="linux", _ole32_loader=_boom_loader)
    assert c_lin.get_master_volume() == 0.0
    assert c_lin.set_master_volume(0.5) == 0.0
    assert c_lin.get_master_mute() is False
    assert c_lin.get_mic_mute() is False
    st_lin = c_lin.get_status()
    assert st_lin.available is False and st_lin.backend == "windows_core_audio" and not called
    assert "non-Windows" in (st_lin.last_error or "")

    assert ev_mod._sanitize_error_text("") == "Audio endpoint error"
    scrubbed = ev_mod._sanitize_error_text(r"Failed C:\Users\Alice\audio.dll AA:BB:CC:DD:EE:FF")
    assert "Alice" not in scrubbed and "AA:BB" not in scrubbed

    with pytest.raises(ValueError):
        c_lin.set_master_volume(True)  # type: ignore[arg-type]


def test_create_default_audio_endpoint_controller(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ev_mod.sys, "platform", "win32")
    assert isinstance(create_default_audio_endpoint_controller(), WindowsEndpointVolumeController)
    monkeypatch.setattr(ev_mod.sys, "platform", "linux")
    fallback = create_default_audio_endpoint_controller()
    assert isinstance(fallback, MockAudioEndpointController)
    assert fallback.get_status().available is False


# ---------------------------------------------------------------------------
# 2. protocol/edge.py — DualSense Edge 0x0DF2 read-only telemetry tests
# ---------------------------------------------------------------------------


def test_edge_pid_mute_bit_and_standard_dualsense_isolation() -> None:
    assert (DS_BUTTONS2_PS, DS_BUTTONS2_TOUCHPAD, DS_BUTTONS2_MUTE) == (0x01, 0x02, 0x04)
    assert (
        EDGE_BUTTONS2_FN_L, EDGE_BUTTONS2_FN_R, EDGE_BUTTONS2_PADDLE_LEFT,
        EDGE_BUTTONS2_PADDLE_RIGHT,
    ) == (0x10, 0x20, 0x40, 0x80)
    assert is_dualsense_edge_pid(DUALSENSE_EDGE_PID) is True
    assert is_dualsense_edge_pid(DUALSENSE_PID) is False
    assert is_dualsense_edge_pid(True) is False  # type: ignore[arg-type]
    assert is_dualsense_edge_pid(False) is False  # type: ignore[arg-type]

    assert is_mute_button_pressed(InputState(buttons_2=0x00)) is False
    assert is_mute_button_pressed(InputState(buttons_2=0x04)) is True
    assert is_mute_button_pressed(InputState(buttons_2=0xFF)) is True
    with pytest.raises(TypeError):
        is_mute_button_pressed("not_input")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        decode_edge_telemetry("not_input", pid=DUALSENSE_EDGE_PID)  # type: ignore[arg-type]

    # Standard DualSense 0x0CE6 ALWAYS returns clean defaults regardless of bits/raw_report
    usb_full = _make_usb_edge_report(profile_nibble=2, stop_byte=0x31)
    std = decode_edge_telemetry(InputState(buttons_2=0xFF), pid=DUALSENSE_PID, raw_report=usb_full)
    assert std == EdgeTelemetryState()
    assert std.is_edge is False and std.active_profile_slot == 0
    assert std.left_trigger_stop == "unknown" and std.right_trigger_stop == "unknown"


def test_edge_decode_buttons_usb_bt_and_malformed_reports() -> None:
    # Individual Edge buttons_2 bits
    for mask, field_name in (
        (EDGE_BUTTONS2_FN_L, "fn_left"),
        (EDGE_BUTTONS2_FN_R, "fn_right"),
        (EDGE_BUTTONS2_PADDLE_LEFT, "paddle_left"),
        (EDGE_BUTTONS2_PADDLE_RIGHT, "paddle_right"),
    ):
        dec = decode_edge_telemetry(InputState(buttons_2=mask), pid=DUALSENSE_EDGE_PID)
        assert dec.is_edge is True and getattr(dec, field_name) is True
        other = {
            "fn_left", "fn_right", "paddle_left", "paddle_right"
        } - {field_name}
        assert all(getattr(dec, f) is False for f in other)

    # USB 0x01 bytes, bytearray, memoryview decoding
    for slot in range(4):
        usb = _make_usb_edge_report(profile_nibble=0xA0 | slot, stop_byte=0x32)
        for buf in (usb, bytearray(usb), memoryview(usb)):
            dec = decode_edge_telemetry(
                InputState(buttons_2=0xF0), pid=DUALSENSE_EDGE_PID, raw_report=buf
            )
            assert dec.is_edge is True
            assert dec.active_profile_slot == slot
            assert dec.left_trigger_stop == "medium"
            assert dec.right_trigger_stop == "short"
            assert json.loads(json.dumps(dec.to_dict()))["active_profile_slot"] == slot

    # BT 0x31 gameplay subtypes 0x00 and 0x01
    for sub in (0x00, 0x01):
        bt = _make_bt_edge_report(subtype=sub, profile_nibble=3, stop_byte=0x13)
        dec_bt = decode_edge_telemetry(InputState(), pid=DUALSENSE_EDGE_PID, raw_report=bt)
        assert dec_bt.active_profile_slot == 3
        assert dec_bt.left_trigger_stop == "short"
        assert dec_bt.right_trigger_stop == "full"

    # Out-of-range nibbles fall back cleanly to 0 / "unknown"
    oob = decode_edge_telemetry(
        InputState(), pid=DUALSENSE_EDGE_PID,
        raw_report=_make_usb_edge_report(profile_nibble=0x0F, stop_byte=0x90),
    )
    assert oob.active_profile_slot == 0
    assert oob.left_trigger_stop == "unknown" and oob.right_trigger_stop == "unknown"

    # Malformed / truncated / BT mic subtype 0x02 / wrong type reports degrade safely
    bad_mv = memoryview(bytearray(64)).cast("H")
    for bad_raw in (
        None,
        b"",
        b"\x01" + b"\x00" * 9,  # 10B BT compat
        b"\x01" + b"\x00" * 62,  # 63B truncated USB
        b"\x31\x01" + b"\x00" * 75,  # 77B truncated BT
        _make_bt_edge_report(subtype=0x02, profile_nibble=2, stop_byte=0x31),  # BT mic
        _make_bt_edge_report(subtype=0x05, profile_nibble=2, stop_byte=0x31),  # unknown subtype
        b"\x02" + b"\x00" * 63,  # wrong report ID
        "not-bytes",
        12345,
        bad_mv,
    ):
        dec_bad = decode_edge_telemetry(
            InputState(buttons_2=EDGE_BUTTONS2_FN_L), pid=DUALSENSE_EDGE_PID,
            raw_report=bad_raw,  # type: ignore[arg-type]
        )
        assert dec_bad.is_edge is True and dec_bad.fn_left is True
        assert dec_bad.active_profile_slot == 0
        assert dec_bad.left_trigger_stop == "unknown"
        assert dec_bad.right_trigger_stop == "unknown"


# ---------------------------------------------------------------------------
# 3. core/hardware_deck.py — Config, State Machines, LEDs, Errors, Reentrancy
# ---------------------------------------------------------------------------


def test_hardware_deck_config_and_constructor_validation() -> None:
    cfg = HardwareDeckConfig()
    assert cfg.enabled is False and cfg.mute_long_press_ms == 750
    assert cfg.edge_fn_vol_step == pytest.approx(0.05)
    expected_actions = {
        "none", "toggle_mic_mute", "toggle_master_mute", "cycle_profile", "toggle_live_haptics"
    }
    assert expected_actions == VALID_DECK_ACTIONS

    # Exact boundaries accepted
    lo = cfg.with_patch({"enabled": True, "mute_long_press_ms": 300, "edge_fn_vol_step": 0.01})
    hi = cfg.with_patch({"mute_long_press_ms": 3000, "edge_fn_vol_step": 0.25})
    assert lo.mute_long_press_ms == 300 and hi.mute_long_press_ms == 3000
    assert lo.edge_fn_vol_step == pytest.approx(0.01) and hi.edge_fn_vol_step == pytest.approx(0.25)

    for bad_patch in (
        {"unknown": 1},
        {42: True},
        {"enabled": 1},
        {"sync_mute_led": "yes"},
        {"edge_fn_volume_enabled": 0},
        {"mute_short_action": "send_key"},
        {"mute_long_action": 123},
        {"edge_paddle_left_action": "bad"},
        {"edge_paddle_right_action": None},
        {"mute_long_press_ms": True},
        {"mute_long_press_ms": 299},
        {"mute_long_press_ms": 3001},
        {"mute_long_press_ms": 750.0},
        {"edge_fn_vol_step": False},
        {"edge_fn_vol_step": float("nan")},
        {"edge_fn_vol_step": float("inf")},
        {"edge_fn_vol_step": 10**400},
        {"edge_fn_vol_step": 0.009},
        {"edge_fn_vol_step": 0.251},
    ):
        with pytest.raises(ValueError):
            cfg.with_patch(bad_patch)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        cfg.with_patch("not_a_mapping")  # type: ignore[arg-type]

    audio = MockAudioEndpointController()
    with pytest.raises(TypeError):
        HardwareControlDeck("bad_audio")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HardwareControlDeck(audio, config="bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HardwareControlDeck(audio, on_cycle_profile="bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HardwareControlDeck(audio, on_toggle_live_haptics=123)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        HardwareControlDeck(audio, audio_poll_interval_s=-0.1)
    with pytest.raises(ValueError):
        HardwareControlDeck(audio, paddle_debounce_s=float("nan"))
    with pytest.raises(ValueError):
        HardwareControlDeck(audio, fn_volume_repeat_s=True)  # type: ignore[arg-type]


def test_hardware_deck_mute_short_vs_long_exact_boundaries_and_disabled() -> None:
    audio = MockAudioEndpointController(master_volume=0.5, master_muted=False, mic_muted=False)
    deck = HardwareControlDeck(audio)

    # Disabled by default -> zero actions, zero LED, still decodes Edge
    r_dis = deck.process_input(
        InputState(buttons_2=DS_BUTTONS2_MUTE | EDGE_BUTTONS2_FN_L),
        pid=DUALSENSE_EDGE_PID, now=1.0,
    )
    assert r_dis.actions_fired == () and r_dis.desired_mute_led is None
    assert r_dis.edge.is_edge is True and r_dis.edge.fn_left is True

    # Enable deck (testing both Mapping and HardwareDeckConfig updates + invalid type)
    deck.update_config({"enabled": True})
    assert deck.config.enabled is True
    deck.update_config(HardwareDeckConfig(enabled=True, mute_long_press_ms=750))
    with pytest.raises(ValueError):
        deck.update_config(123)  # type: ignore[arg-type]

    # Short press exact boundary: 749ms (< 750ms) -> toggle_mic_mute ONCE
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=10.000)
    r_short = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=10.749)
    assert r_short.actions_fired == ("toggle_mic_mute",)
    assert r_short.mic_muted is True and r_short.desired_mute_led == MuteLedMode.ON

    # Long press exact boundary: hold 750ms -> toggle_master_mute ONCE, zero double-fire on release
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=20.000)
    r_hold_pre = deck.process_input(
        InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=20.749
    )
    assert r_hold_pre.actions_fired == ()
    r_long = deck.process_input(
        InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=20.750
    )
    assert r_long.actions_fired == ("toggle_master_mute",) and r_long.master_muted is True
    # Still held and then released -> ZERO extra fire!
    r_still = deck.process_input(
        InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=21.500
    )
    r_rel = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=21.600)
    assert r_still.actions_fired == () and r_rel.actions_fired == ()
    assert audio.get_master_mute() is True and audio.get_mic_mute() is True

    # Release directly >= 750ms without intermediate hold tick -> long action ONCE, NOT short!
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=30.000)
    r_direct_long = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=30.800)
    assert r_direct_long.actions_fired == ("toggle_master_mute",)
    assert audio.get_master_mute() is False and audio.get_mic_mute() is True

    # Disabling mid-hold clears pending hold state so re-enable + release fires nothing
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=40.000)
    assert deck.get_status()["mute_button_held"] is True
    deck.update_config({"enabled": False})
    assert deck.get_status()["mute_button_held"] is False
    deck.update_config({"enabled": True})
    r_after_dis = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=40.200)
    assert r_after_dis.actions_fired == ()

    # Backward clock jump mid-hold rebases hold timer without false long press
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=50.000)
    r_back = deck.process_input(
        InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=45.000
    )
    assert r_back.actions_fired == ()
    r_back_rel = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=45.100)
    assert r_back_rel.actions_fired == ("toggle_mic_mute",)

    # Action="none" suppresses firing cleanly
    deck.update_config({"mute_short_action": "none", "mute_long_action": "none"})
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=60.0)
    r_none_s = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=60.1)
    assert r_none_s.actions_fired == ()
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=61.0)
    r_none_l = deck.process_input(
        InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=62.0
    )
    assert r_none_l.actions_fired == ()


def test_hardware_deck_edge_fn_volume_paddles_led_precedence_and_sync() -> None:
    audio = MockAudioEndpointController(master_volume=0.50, master_muted=False, mic_muted=False)
    cycles = 0
    haptics = 0

    def _on_cycle() -> None:
        nonlocal cycles
        cycles += 1

    def _on_haptics() -> None:
        nonlocal haptics
        haptics += 1

    deck = HardwareControlDeck(
        audio,
        HardwareDeckConfig(
            enabled=True, edge_fn_vol_step=0.05,
            edge_paddle_left_action="cycle_profile",
            edge_paddle_right_action="toggle_live_haptics",
        ),
        on_cycle_profile=_on_cycle, on_toggle_live_haptics=_on_haptics,
    )

    # First enabled tick syncs immediately -> both unmuted -> MuteLedMode.OFF
    r0 = deck.process_input(InputState(), pid=DUALSENSE_EDGE_PID, now=1.0)
    assert r0.desired_mute_led == MuteLedMode.OFF and r0.master_volume == pytest.approx(0.50)

    # Edge Fn-L + D-Pad Up (0, 1, 7) with 0.18s repeat cooldown
    r_up1 = deck.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_FN_L, dpad=0), pid=DUALSENSE_EDGE_PID, now=2.000
    )
    assert r_up1.actions_fired == ("volume_up",) and r_up1.master_volume == pytest.approx(0.55)
    # 0.179s -> blocked by repeat cooldown
    r_blk = deck.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_FN_L, dpad=1), pid=DUALSENSE_EDGE_PID, now=2.179
    )
    assert r_blk.actions_fired == ()
    # 0.180s -> allowed (Fn-R + dpad 7)
    r_up2 = deck.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_FN_R, dpad=7), pid=DUALSENSE_EDGE_PID, now=2.180
    )
    assert r_up2.actions_fired == ("volume_up",) and r_up2.master_volume == pytest.approx(0.60)

    # D-Pad Down (3, 4, 5) steps volume down; neutral/left/right (2, 6, 8) ignored
    r_dn = deck.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_FN_L, dpad=4), pid=DUALSENSE_EDGE_PID, now=2.400
    )
    assert r_dn.actions_fired == ("volume_down",) and r_dn.master_volume == pytest.approx(0.55)
    for neutral_dpad in (2, 6, 8):
        assert (
            deck.process_input(
                InputState(buttons_2=EDGE_BUTTONS2_FN_L, dpad=neutral_dpad),
                pid=DUALSENSE_EDGE_PID, now=3.0 + neutral_dpad,
            ).actions_fired == ()
        )

    # Standard DualSense 0x0CE6 NEVER fires Edge Fn or paddles
    r_std = deck.process_input(
        InputState(buttons_2=0xF0, dpad=0), pid=DUALSENSE_PID, now=15.0
    )
    assert r_std.actions_fired == () and cycles == 0 and haptics == 0

    # Paddles: rising edge + independent 0.08s debounce
    r_pl1 = deck.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_PADDLE_LEFT), pid=DUALSENSE_EDGE_PID, now=20.000
    )
    assert r_pl1.actions_fired == ("cycle_profile",) and cycles == 1
    # Still held -> no repeat
    assert (
        deck.process_input(
            InputState(buttons_2=EDGE_BUTTONS2_PADDLE_LEFT), pid=DUALSENSE_EDGE_PID, now=20.200
        ).actions_fired == ()
    )
    # Release + rapid press within 0.08s on LEFT blocked, while RIGHT fires independently!
    deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_EDGE_PID, now=20.020)
    r_pr = deck.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_PADDLE_LEFT | EDGE_BUTTONS2_PADDLE_RIGHT),
        pid=DUALSENSE_EDGE_PID, now=20.050,
    )
    assert r_pr.actions_fired == ("toggle_live_haptics",) and cycles == 1 and haptics == 1
    # Release + press LEFT at 20.080 (>= 0.08s after 20.000) -> fires!
    deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_EDGE_PID, now=20.070)
    r_pl2 = deck.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_PADDLE_LEFT), pid=DUALSENSE_EDGE_PID, now=20.080
    )
    assert r_pl2.actions_fired == ("cycle_profile",) and cycles == 2

    # Mute LED precedence: ON > PULSE > OFF & None when sync_mute_led=False
    audio.set_master_mute(True)
    deck.sync_audio_state(now=25.0)
    assert deck.process_input(InputState(), pid=DUALSENSE_PID, now=25.05).desired_mute_led == (
        MuteLedMode.PULSE
    )
    audio.set_mic_mute(True)
    # Periodic poll after audio_poll_interval_s=0.25 picks up mic mute -> ON
    assert deck.process_input(InputState(), pid=DUALSENSE_PID, now=25.30).desired_mute_led == (
        MuteLedMode.ON
    )
    deck.update_config({"sync_mute_led": False})
    assert deck.process_input(InputState(), pid=DUALSENSE_PID, now=26.0).desired_mute_led is None

    # Validate timestamp / InputState rejections + now=None + reset + no-callback actions
    with pytest.raises(TypeError):
        deck.process_input("bad", pid=DUALSENSE_PID)  # type: ignore[arg-type]
    for bad_now in (True, float("nan"), float("inf"), 10**400, 1e20, "1.0"):
        with pytest.raises(ValueError):
            deck.process_input(InputState(), pid=DUALSENSE_PID, now=bad_now)  # type: ignore[arg-type]
    assert isinstance(deck.process_input(InputState(), pid=DUALSENSE_PID, now=None), DeckTickResult)
    deck.reset()
    reset_st = deck.get_status()
    assert reset_st["action_count"] == 0 and reset_st["audio"]["backend"] == "unknown"

    deck_nocb = HardwareControlDeck(
        audio,
        HardwareDeckConfig(
            enabled=True, edge_paddle_left_action="cycle_profile",
            edge_paddle_right_action="toggle_live_haptics",
        ),
    )
    r_nc = deck_nocb.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_PADDLE_LEFT | EDGE_BUTTONS2_PADDLE_RIGHT),
        pid=DUALSENSE_EDGE_PID, now=1.0,
    )
    assert r_nc.actions_fired == ("cycle_profile", "toggle_live_haptics")


def test_hardware_deck_error_isolation_reentrancy_and_concurrency() -> None:
    class _FailingAudio(MockAudioEndpointController):
        def __init__(self) -> None:
            super().__init__()
            self.fail_status = False
            self.fail_toggle = False

        def toggle_mic_mute(self) -> bool:
            if self.fail_toggle:
                raise RuntimeError(r"COM err C:\Users\Alice\audio.bin AA:BB:CC:DD:EE:FF")
            return super().toggle_mic_mute()

        def get_status(self) -> EndpointVolumeStatus:
            if self.fail_status:
                raise OSError(r"Status fail \\host\share\secret.log")
            return super().get_status()

    audio = _FailingAudio()
    reentrant_results: list[dict[str, Any]] = []
    deck_ref: list[HardwareControlDeck] = []

    def _reentrant_cycle() -> None:
        # Must NOT deadlock when calling get_status() and update_config() inside callback!
        reentrant_results.append(deck_ref[0].get_status())
        deck_ref[0].update_config({"sync_mute_led": False})

    def _exploding_haptics() -> None:
        raise RuntimeError(r"Haptics fail C:\Users\Bob\file.txt")

    deck = HardwareControlDeck(
        audio,
        HardwareDeckConfig(
            enabled=True,
            edge_paddle_left_action="cycle_profile",
            edge_paddle_right_action="toggle_live_haptics",
        ),
        on_cycle_profile=_reentrant_cycle,
        on_toggle_live_haptics=_exploding_haptics,
    )
    deck_ref.append(deck)

    # 1. Reentrant callback completes without deadlock (guarded on thread with timeout)
    holder: list[DeckTickResult] = []
    t = threading.Thread(
        target=lambda: holder.append(
            deck.process_input(
                InputState(buttons_2=EDGE_BUTTONS2_PADDLE_LEFT), pid=DUALSENSE_EDGE_PID, now=1.0
            )
        )
    )
    t.start()
    t.join(timeout=2.0)
    assert not t.is_alive(), "Reentrant callback deadlocked HardwareControlDeck!"
    assert len(reentrant_results) == 1 and holder[0].actions_fired == ("cycle_profile",)
    assert holder[0].desired_mute_led is None  # Reflects callback's update_config!

    # 2. Callback exception isolated & PII scrubbed
    r_cb_err = deck.process_input(
        InputState(buttons_2=EDGE_BUTTONS2_PADDLE_RIGHT), pid=DUALSENSE_EDGE_PID, now=2.0
    )
    assert r_cb_err.actions_fired == () and r_cb_err.error is not None
    assert "Bob" not in r_cb_err.error and "<path>" in r_cb_err.error

    # 3. Audio toggle & status failure isolated + partial observation preserved
    audio.fail_toggle = True
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=3.0)
    r_t_err = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=3.1)
    assert r_t_err.actions_fired == () and r_t_err.error is not None
    assert "Alice" not in r_t_err.error and "AA:BB" not in r_t_err.error

    audio.fail_toggle = False
    audio.fail_status = True
    deck.process_input(InputState(buttons_2=DS_BUTTONS2_MUTE), pid=DUALSENSE_PID, now=4.0)
    r_partial = deck.process_input(InputState(buttons_2=0), pid=DUALSENSE_PID, now=4.1)
    assert r_partial.actions_fired == ("toggle_mic_mute",) and r_partial.mic_muted is True
    assert r_partial.error is not None and "secret.log" not in r_partial.error
    assert deck.sync_audio_state(now=4.2) is None
    st = deck.get_status()
    assert st["error_count"] >= 4
    dumped = json.dumps({"tick": r_partial.to_dict(), "status": st})
    assert "Alice" not in dumped and "Bob" not in dumped and "secret.log" not in dumped

    # 4. Concurrent multi-threaded stress test
    stress_audio = MockAudioEndpointController()
    stress_deck = HardwareControlDeck(stress_audio, HardwareDeckConfig(enabled=True))
    stress_errs: list[Exception] = []

    def _stress(tid: int) -> None:
        try:
            for i in range(40):
                ts = tid * 100.0 + i * 0.05
                b2 = DS_BUTTONS2_MUTE if (i % 2 == 0) else EDGE_BUTTONS2_FN_L
                res = stress_deck.process_input(
                    InputState(buttons_2=b2, dpad=0), pid=DUALSENSE_EDGE_PID, now=ts
                )
                json.dumps(res.to_dict())
                if i % 10 == 0:
                    json.dumps(stress_deck.get_status())
        except Exception as exc:  # pragma: no cover
            stress_errs.append(exc)

    workers = [threading.Thread(target=_stress, args=(k,)) for k in range(6)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(timeout=5.0)
    assert not stress_errs


# ---------------------------------------------------------------------------
# 4. Static AST, Architecture Layering, Security & ECC Audits
# ---------------------------------------------------------------------------


def _ast_max_depth(node: ast.AST, depth: int = 0) -> int:
    nest = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, ast.Match)
    best = depth
    for child in ast.iter_child_nodes(node):
        next_d = depth + 1 if isinstance(child, nest) else depth
        best = max(best, _ast_max_depth(child, next_d))
    return best


def test_f3_static_ast_ecc_security_and_layer_isolation() -> None:
    forbidden_tokens = (
        "SendInput", "keybd_event", "user32", "3240", "RuDesktop", "usbip2_ude",
        "0xFC", "0xFD", "0xFE", "0xfc", "0xfd", "0xfe",
    )
    fn_types = (ast.FunctionDef, ast.AsyncFunctionDef)
    for rel_path, max_lines in _F3_SRC_FILES:
        src = (_REPO_ROOT / rel_path).read_text(encoding="utf-8")
        lines = src.splitlines()
        assert len(lines) < max_lines, f"{rel_path} has {len(lines)}L >= {max_lines}L"
        assert "type: ignore" not in src
        for tok in forbidden_tokens:
            assert tok not in src, f"Forbidden token {tok!r} found in {rel_path}"
        tree = ast.parse(src)
        assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))
        for fn in (n for n in ast.walk(tree) if isinstance(n, fn_types)):
            assert fn.end_lineno is not None
            assert (fn.end_lineno - fn.lineno + 1) < 50, f"{rel_path}:{fn.name} >= 50L"
            assert _ast_max_depth(fn) <= 4, f"{rel_path}:{fn.name} nesting > 4"

    # Strict Layer 0 isolation for protocol/edge.py (ONLY stdlib + constants & reports)
    edge_tree = ast.parse((_REPO_ROOT / "src/dualsense_bridge/protocol/edge.py").read_text("utf-8"))
    edge_ds_imports: set[str] = set()
    for node in ast.walk(edge_tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("dualsense_bridge"):
            edge_ds_imports.add(node.module or "")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("dualsense_bridge"):
                    edge_ds_imports.add(alias.name)
    assert edge_ds_imports == {
        "dualsense_bridge.protocol.constants",
        "dualsense_bridge.protocol.reports",
    }

    # Strict Layer 1 isolation for audio/endpoint_volume.py (ONLY stdlib + audio.wasapi_com)
    ev_tree = ast.parse(
        (_REPO_ROOT / "src/dualsense_bridge/audio/endpoint_volume.py").read_text("utf-8")
    )
    ev_ds_imports = {
        node.module
        for node in ast.walk(ev_tree)
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("dualsense_bridge")
    }
    assert ev_ds_imports == {"dualsense_bridge.audio.wasapi_com"}
