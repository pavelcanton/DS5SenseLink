# ruff: noqa: N802
"""Hard-oracle, real-memory COM torture & DSP tests for FW3 Track 1 (F7 + T2)."""

from __future__ import annotations

import ctypes
import gc
import math
import os
import statistics
import struct
import sys
import threading
import time
import uuid
import weakref
from collections.abc import Callable
from ctypes import wintypes
from types import SimpleNamespace
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import process_loopback as pl
from dualsense_bridge.audio.dsp import _clamp_unit_sample
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    HapticsMode,
    RumbleToVcmSynthesizer,
    _clamp_int8,
    _clamp_int16,
    _compute_rms_peak,
    encode_bt_haptics_tlv,
    pack_4ch_pcm16,
    resample_16_to_15,
)
from dualsense_bridge.audio.live_stream import CaptureSource
from dualsense_bridge.audio.process_loopback import (
    AUDIOCLIENT_ACTIVATION_TYPE_DEFAULT,
    AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
    IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER,
    IID_IAGILE_OBJECT,
    IID_IUNKNOWN,
    MIN_PROCESS_LOOPBACK_BUILD,
    PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
    PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE,
    RPC_E_CHANGED_MODE,
    TH32CS_SNAPPROCESS,
    VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
    VT_BLOB,
    AudioClientActivationParams,
    AudioClientProcessLoopbackParams,
    BlobPropVariant,
    ComActivationCompletionHandler,
    ProcessCandidate,
    ProcessEntry32W,
    ProcessLoopbackUnsupportedError,
    Win32ProcessLoopbackCapture,
    enumerate_audio_candidate_processes,
    is_process_loopback_supported,
)
from dualsense_bridge.audio.wasapi_com import (
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_E_RESOURCES_INVALIDATED,
    AUDCLNT_E_SERVICE_NOT_RUNNING,
    AUDCLNT_S_BUFFER_EMPTY,
    IID_IAUDIO_CAPTURE_CLIENT,
    IID_IAUDIO_CLIENT,
    WASAPI_LOOPBACK_CAPTURE_FLAGS,
    WAVE_FORMAT_IEEE_FLOAT,
    ComGuid,
    WasapiDeviceInvalidatedError,
    WaveFormatEx,
    _vtable_func,
)

S_OK = 0
S_FALSE = 1
E_NOINTERFACE = -0x7FFF_BFFE  # 0x80004002
E_POINTER = -0x7FFF_BFFD  # 0x80004003
E_FAIL = -0x7FFF_BFFB  # 0x80004005
E_ACCESSDENIED = -0x7FF8_FFFB  # 0x80070005
HR_RPC_CHANGED_MODE = -0x7FFE_FEFA  # 0x80010106
HR_DEVICE_INVALIDATED = -0x7776_FFFC  # 0x88890004
HR_SERVICE_NOT_RUNNING = -0x7776_FFF0  # 0x88890010
HR_RESOURCES_INVALIDATED = -0x7776_FFDA  # 0x88890026


# =============================================================================
# Real-Memory COM Object & Process-Loopback Torture Harness
# =============================================================================


class _FakeComObj:
    """Real C-memory COM object with WINFUNCTYPE vtable and thread-safe refcounting."""

    def __init__(
        self,
        harness: _ProcessLoopbackHarness | None,
        label: str,
        methods: dict[int, tuple[Any, Callable[..., Any]]],
        *,
        slots: int = 16,
    ) -> None:
        self._harness = harness
        self.label = label
        self._lock = threading.Lock()
        self.refcount = 1
        self.addref_calls = 0
        self.release_calls = 0
        self._callbacks: list[Any] = []
        table = (ctypes.c_void_p * slots)()

        qi_proto = ctypes.WINFUNCTYPE(
            ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(ComGuid), ctypes.POINTER(ctypes.c_void_p)
        )
        ref_proto = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)

        def _default_qi(_self: int, _riid: Any, ppv: Any) -> int:
            if ppv:
                ctypes.cast(ppv, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0
            return E_NOINTERFACE

        def _addref(_self: int) -> int:
            with self._lock:
                self.refcount += 1
                self.addref_calls += 1
                return self.refcount

        def _release(_self: int) -> int:
            with self._lock:
                self.release_calls += 1
                if self.refcount <= 0:
                    if self._harness is not None:
                        self._harness.violations.append(f"Double-release on {self.label}")
                    return 0
                self.refcount -= 1
                return self.refcount

        all_methods: dict[int, tuple[Any, Callable[..., Any]]] = {
            0: (qi_proto, _default_qi),
            1: (ref_proto, _addref),
            2: (ref_proto, _release),
        }
        all_methods.update(methods)
        for slot, (proto, fn) in all_methods.items():
            cb = proto(fn)
            self._callbacks.append(cb)
            table[slot] = ctypes.cast(cb, ctypes.c_void_p).value

        self._vtable = table
        self._cell = ctypes.c_void_p(ctypes.addressof(self._vtable))
        self.ptr = ctypes.addressof(self._cell)
        if harness is not None:
            harness.objects.append(self)


class _ProcessLoopbackHarness:
    """Real-memory COM + Win32 fault-injection harness for Win32ProcessLoopbackCapture."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.objects: list[_FakeComObj] = []
        self.violations: list[str] = []
        self._keepalive: list[Any] = []
        self.threads: list[threading.Thread] = []

        self.co_init_hr: int = S_OK
        self.co_init_calls: int = 0
        self.co_uninit_calls: int = 0
        self.com_depth: int = 0

        self.ole32_loads: int = 0
        self.k32_loads: int = 0
        self.mmdevapi_loads: int = 0

        self.open_events: set[int] = set()
        self._next_evt: int = 0x7000
        self.create_event_null: bool = False
        self.fail_close_handle: bool = False
        self.wait_calls: list[tuple[int, int]] = []

        self.async_hr: int = S_OK
        self.async_populate_op_on_fail: bool = False
        self.async_delay_s: float = 0.0
        self.async_thread: bool = False
        self.get_result_call_hr: int = S_OK
        self.activate_hr: int = S_OK
        self.activate_unk_null: bool = False
        self.qi_client_hr: int = S_OK
        self.qi_client_null: bool = False
        self.qi_client_leak_on_fail: bool = False
        self.init_hr: int = S_OK
        self.set_event_hr: int = S_OK
        self.get_service_hr: int = S_OK
        self.get_service_null: bool = False
        self.get_service_leak_on_fail: bool = False
        self.start_hr: int = S_OK
        self.null_stop_slot: bool = False
        self.next_pkt_hr: int = S_OK
        self.get_buf_hr: int = S_OK
        self.rel_buf_hr: int = S_OK
        self.cap_empty_race: bool = False

        self.seen_device_path: str = ""
        self.seen_riid: bytes = b""
        self.seen_blob_vt: int = 0
        self.seen_blob_size: int = 0
        self.seen_act_type: int = -1
        self.seen_target_pid: int = -1
        self.seen_loopback_mode: int = -1
        self.seen_init_flags: int = 0
        self.seen_wfx: tuple[int, int, int, int] | None = None
        self.seen_event_handle: int = 0
        self.start_calls: int = 0
        self.stop_calls: int = 0
        self.packets: list[tuple[int, int, bytes | None]] = []
        self.released_frames: list[int] = []
        self.worker_done = threading.Event()

    def _check_com_active(self, action: str) -> None:
        if self.co_init_hr != HR_RPC_CHANGED_MODE and self.com_depth <= 0:
            self.violations.append(f"{action} called while COM inactive (depth={self.com_depth})")

    def ole32_loader(self) -> Any:
        self.ole32_loads += 1
        return SimpleNamespace(CoInitializeEx=self._co_init, CoUninitialize=self._co_uninit)

    def k32_loader(self) -> Any:
        self.k32_loads += 1
        return SimpleNamespace(
            CreateEventW=self._create_event,
            WaitForSingleObject=self._wait_event,
            CloseHandle=self._close_handle,
        )

    def mmdevapi_loader(self) -> Any:
        self.mmdevapi_loads += 1
        return SimpleNamespace(ActivateAudioInterfaceAsync=self._activate_audio_interface_async)

    def _co_init(self, _reserved: Any, _flags: int) -> int:
        self.co_init_calls += 1
        if self.co_init_hr >= 0:
            self.com_depth += 1
        return self.co_init_hr

    def _co_uninit(self) -> None:
        self.co_uninit_calls += 1
        self.com_depth -= 1
        if self.com_depth < 0:
            self.violations.append("Unbalanced CoUninitialize")

    def _create_event(self, *_args: Any) -> int:
        if self.create_event_null:
            return 0
        self._next_evt += 1
        handle = self._next_evt
        self.open_events.add(handle)
        return handle

    def _wait_event(self, handle: int, timeout_ms: int) -> int:
        if handle not in self.open_events:
            self.violations.append(f"WaitForSingleObject on invalid handle {handle}")
        self.wait_calls.append((handle, int(timeout_ms)))
        return 0

    def _close_handle(self, handle: int) -> bool:
        if handle not in self.open_events:
            self.violations.append(f"CloseHandle on unknown/closed handle {handle}")
            return False
        self.open_events.remove(handle)
        if self.fail_close_handle:
            raise OSError("Injected CloseHandle failure")
        return True

    def _make_capture_client(self) -> _FakeComObj:
        def _get_buffer(
            _self: int,
            data_pp: Any,
            frames_p: Any,
            flags_p: Any,
            _dev_pos: Any,
            _qpc_pos: Any,
        ) -> int:
            self._check_com_active("IAudioCaptureClient::GetBuffer")
            if self.get_buf_hr < 0:
                return self.get_buf_hr
            if not self.packets and self.cap_empty_race:
                ctypes.cast(data_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0
                ctypes.cast(frames_p, ctypes.POINTER(wintypes.UINT)).contents.value = 0
                ctypes.cast(flags_p, ctypes.POINTER(wintypes.DWORD)).contents.value = 0
                return AUDCLNT_S_BUFFER_EMPTY
            n_frames, flags, payload = self.packets.pop(0)
            addr = 0
            if payload is not None:
                buf = ctypes.create_string_buffer(payload, len(payload))
                self._keepalive.append(buf)
                addr = ctypes.addressof(buf)
            ctypes.cast(data_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = addr
            ctypes.cast(frames_p, ctypes.POINTER(wintypes.UINT)).contents.value = n_frames
            ctypes.cast(flags_p, ctypes.POINTER(wintypes.DWORD)).contents.value = flags
            return S_OK

        def _rel_buffer(_self: int, n_frames: int) -> int:
            self._check_com_active("IAudioCaptureClient::ReleaseBuffer")
            self.released_frames.append(int(n_frames))
            return self.rel_buf_hr

        def _get_next(_self: int, pkt_p: Any) -> int:
            self._check_com_active("IAudioCaptureClient::GetNextPacketSize")
            if self.next_pkt_hr < 0:
                return self.next_pkt_hr
            nxt = (
                max(1, self.packets[0][0])
                if self.packets
                else (1 if self.cap_empty_race else 0)
            )
            ctypes.cast(pkt_p, ctypes.POINTER(wintypes.UINT)).contents.value = nxt
            return S_OK

        return _FakeComObj(
            self,
            "IAudioCaptureClient",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_void_p),
                        ctypes.POINTER(wintypes.UINT),
                        ctypes.POINTER(wintypes.DWORD),
                        ctypes.POINTER(ctypes.c_uint64),
                        ctypes.POINTER(ctypes.c_uint64),
                    ),
                    _get_buffer,
                ),
                4: (ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, wintypes.UINT), _rel_buffer),
                5: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)
                    ),
                    _get_next,
                ),
            },
        )

    def _make_audio_client(self) -> _FakeComObj:
        def _initialize(
            _self: int,
            _share: int,
            flags: int,
            _dur: int,
            _per: int,
            fmt_p: Any,
            _guid: Any,
        ) -> int:
            self._check_com_active("IAudioClient::Initialize")
            self.seen_init_flags = int(flags)
            wfx = ctypes.cast(fmt_p, ctypes.POINTER(WaveFormatEx)).contents
            self.seen_wfx = (
                int(wfx.wFormatTag),
                int(wfx.nChannels),
                int(wfx.nSamplesPerSec),
                int(wfx.wBitsPerSample),
            )
            return self.init_hr

        def _start(_self: int) -> int:
            self._check_com_active("IAudioClient::Start")
            self.start_calls += 1
            return self.start_hr

        def _stop(_self: int) -> int:
            self.stop_calls += 1
            return S_OK

        def _set_event(_self: int, handle: int) -> int:
            self._check_com_active("IAudioClient::SetEventHandle")
            self.seen_event_handle = int(handle)
            return self.set_event_hr

        def _get_service(_self: int, riid_p: Any, out_pp: Any) -> int:
            self._check_com_active("IAudioClient::GetService")
            riid = ctypes.cast(riid_p, ctypes.POINTER(ComGuid)).contents.to_bytes()
            if riid != IID_IAUDIO_CAPTURE_CLIENT.to_bytes():
                self.violations.append("GetService called with wrong IID")
            if self.get_service_hr < 0:
                if self.get_service_leak_on_fail:
                    cap = self._make_capture_client()
                    ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = cap.ptr
                return self.get_service_hr
            if self.get_service_null:
                ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0
                return S_OK
            cap = self._make_capture_client()
            ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = cap.ptr
            return S_OK

        methods: dict[int, tuple[Any, Callable[..., Any]]] = {
            3: (
                ctypes.WINFUNCTYPE(
                    ctypes.c_long,
                    ctypes.c_void_p,
                    ctypes.c_int,
                    wintypes.DWORD,
                    ctypes.c_int64,
                    ctypes.c_int64,
                    ctypes.c_void_p,
                    ctypes.c_void_p,
                ),
                _initialize,
            ),
            10: (ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p), _start),
            13: (
                ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p),
                _set_event,
            ),
            14: (
                ctypes.WINFUNCTYPE(
                    ctypes.c_long,
                    ctypes.c_void_p,
                    ctypes.POINTER(ComGuid),
                    ctypes.POINTER(ctypes.c_void_p),
                ),
                _get_service,
            ),
        }
        if not self.null_stop_slot:
            methods[11] = (ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p), _stop)
        return _FakeComObj(self, "IAudioClient", methods)

    def _make_activated_unk(self) -> _FakeComObj:
        def _qi(_self: int, riid_p: Any, out_pp: Any) -> int:
            self._check_com_active("ActivatedUnk::QueryInterface")
            out_slot = ctypes.cast(out_pp, ctypes.POINTER(ctypes.c_void_p))
            out_slot.contents.value = 0
            riid = ctypes.cast(riid_p, ctypes.POINTER(ComGuid)).contents.to_bytes()
            if riid != IID_IAUDIO_CLIENT.to_bytes():
                return E_NOINTERFACE
            if self.qi_client_hr < 0:
                if self.qi_client_leak_on_fail:
                    client = self._make_audio_client()
                    out_slot.contents.value = client.ptr
                return self.qi_client_hr
            if self.qi_client_null:
                return S_OK
            client = self._make_audio_client()
            out_slot.contents.value = client.ptr
            return S_OK

        return _FakeComObj(
            self,
            "ActivatedIUnknown",
            {
                0: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ComGuid),
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _qi,
                )
            },
        )

    def _make_async_op(self) -> _FakeComObj:
        def _get_activate_result(_self: int, hr_p: Any, unk_pp: Any) -> int:
            hr_slot = ctypes.cast(hr_p, ctypes.POINTER(ctypes.c_long))
            unk_slot = ctypes.cast(unk_pp, ctypes.POINTER(ctypes.c_void_p))
            if self.get_result_call_hr < 0:
                hr_slot.contents.value = self.get_result_call_hr
                unk_slot.contents.value = 0
                return self.get_result_call_hr
            hr_slot.contents.value = self.activate_hr
            if self.activate_hr < 0 or self.activate_unk_null:
                unk_slot.contents.value = 0
            else:
                unk = self._make_activated_unk()
                unk_slot.contents.value = unk.ptr
            return S_OK

        return _FakeComObj(
            self,
            "IActivateAudioInterfaceAsyncOperation",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_long),
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _get_activate_result,
                )
            },
        )

    def _activate_audio_interface_async(
        self,
        device_path: str,
        riid_p: Any,
        blob_p: Any,
        handler_ptr: int,
        op_out_pp: Any,
    ) -> int:
        self._check_com_active("ActivateAudioInterfaceAsync")
        self.seen_device_path = str(device_path)
        self.seen_riid = ctypes.cast(riid_p, ctypes.POINTER(ComGuid)).contents.to_bytes()
        pv = ctypes.cast(blob_p, ctypes.POINTER(BlobPropVariant)).contents
        self.seen_blob_vt = int(pv.vt)
        self.seen_blob_size = int(pv.cbSize)
        if pv.pBlobData:
            ap = ctypes.cast(pv.pBlobData, ctypes.POINTER(AudioClientActivationParams)).contents
            self.seen_act_type = int(ap.ActivationType)
            self.seen_target_pid = int(ap.ProcessLoopbackParams.TargetProcessId)
            self.seen_loopback_mode = int(ap.ProcessLoopbackParams.ProcessLoopbackMode)

        if self.async_hr < 0:
            if self.async_populate_op_on_fail:
                op = self._make_async_op()
                ctypes.cast(op_out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = op.ptr
            return self.async_hr

        op = self._make_async_op()
        ctypes.cast(op_out_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = op.ptr

        _vtable_func(handler_ptr, 1, wintypes.ULONG)(handler_ptr)
        _vtable_func(op.ptr, 1, wintypes.ULONG)(op.ptr)

        @allow_mock("WAIVER-021")
        def _deliver() -> None:
            try:
                if self.async_delay_s > 0.0:
                    time.sleep(self.async_delay_s)
                _vtable_func(handler_ptr, 3, ctypes.c_long, ctypes.c_void_p)(handler_ptr, op.ptr)
            finally:
                _vtable_func(op.ptr, 2, wintypes.ULONG)(op.ptr)
                _vtable_func(handler_ptr, 2, wintypes.ULONG)(handler_ptr)
                self.worker_done.set()

        if self.async_thread or self.async_delay_s > 0.0:
            t = threading.Thread(target=_deliver, daemon=True)
            self.threads.append(t)
            t.start()
        else:
            _deliver()
        return S_OK

    def join_workers(self) -> None:
        for t in self.threads:
            t.join(timeout=3.0)

    def assert_clean(self) -> None:
        self.join_workers()
        leaked = [(o.label, o.refcount) for o in self.objects if o.refcount != 0]
        assert not leaked, f"Leaked COM refs: {leaked}"
        assert not self.open_events, f"Leaked Win32 events: {self.open_events}"
        assert not self.violations, f"COM/Win32 ABI violations: {self.violations}"
        assert self.com_depth == 0, f"Unbalanced COM init depth: {self.com_depth}"
        with pl._PIN_LOCK:
            assert not pl._PINNED_HANDLERS, f"Leaked pinned handlers: {pl._PINNED_HANDLERS}"


# =============================================================================
# 1. ABI, Constants, GUIDs & Struct Layout Verification
# =============================================================================


@pytest.mark.unit
class TestProcessLoopbackAbiAndStructs:
    def test_exact_guids_and_constants(self) -> None:
        assert MIN_PROCESS_LOOPBACK_BUILD == 20348
        assert VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK == "VAD\\Process_Loopback"
        assert AUDIOCLIENT_ACTIVATION_TYPE_DEFAULT == 0
        assert AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK == 1
        assert PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE == 0
        assert PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE == 1
        assert VT_BLOB == 65
        assert TH32CS_SNAPPROCESS == 0x00000002
        assert RPC_E_CHANGED_MODE == 0x80010106

        assert IID_IUNKNOWN.to_bytes() == uuid.UUID(
            "{00000000-0000-0000-C000-000000000046}"
        ).bytes_le
        assert IID_IAGILE_OBJECT.to_bytes() == uuid.UUID(
            "{94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90}"
        ).bytes_le
        assert IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER.to_bytes() == uuid.UUID(
            "{41D949AB-9862-444A-80F6-C261334DA5EB}"
        ).bytes_le

    def test_exact_ctypes_struct_sizes_and_offsets(self) -> None:
        assert ctypes.sizeof(AudioClientProcessLoopbackParams) == 8
        assert AudioClientProcessLoopbackParams.TargetProcessId.offset == 0
        assert AudioClientProcessLoopbackParams.ProcessLoopbackMode.offset == 4

        assert ctypes.sizeof(AudioClientActivationParams) == 12
        assert AudioClientActivationParams.ActivationType.offset == 0
        assert AudioClientActivationParams.ProcessLoopbackParams.offset == 4

        is_64bit = ctypes.sizeof(ctypes.c_void_p) == 8
        assert BlobPropVariant.vt.offset == 0
        assert BlobPropVariant.cbSize.offset == 8
        if is_64bit:
            assert BlobPropVariant.pBlobData.offset == 16
            assert ctypes.sizeof(BlobPropVariant) == 24
            assert ProcessEntry32W.th32DefaultHeapID.offset == 16
            assert ProcessEntry32W.szExeFile.offset == 44
            assert ctypes.sizeof(ProcessEntry32W) == 568
        else:
            assert BlobPropVariant.pBlobData.offset == 12
            assert ctypes.sizeof(BlobPropVariant) == 16
            assert ctypes.sizeof(ProcessEntry32W) == 556

        cand = ProcessCandidate(pid=1234, exe_name="game.exe")
        assert cand.to_dict() == {"pid": 1234, "exe_name": "game.exe"}

    def test_capture_source_protocol_conformance_and_dll_loaders(self) -> None:
        cap = Win32ProcessLoopbackCapture(1234, include_tree=True)
        src: CaptureSource = cap
        assert "1234" in src.endpoint_name
        assert "tree" in src.endpoint_name
        if sys.platform == "win32":
            mmdevapi = pl._load_mmdevapi()
            assert hasattr(mmdevapi, "ActivateAudioInterfaceAsync")
            k32 = pl._bind_kernel32_toolhelp()
            assert hasattr(k32, "CreateToolhelp32Snapshot")


# =============================================================================
# 2. OS Version & Platform Gating + __init__ Validation
# =============================================================================


@pytest.mark.unit
class TestProcessLoopbackOsSupport:
    @allow_mock("WAIVER-022")
    def test_is_process_loopback_supported_matrix(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert is_process_loopback_supported(19045, platform="win32") is False
        assert is_process_loopback_supported(20347, platform="win32") is False
        assert is_process_loopback_supported(20348, platform="win32") is True
        assert is_process_loopback_supported(22631, platform="win32") is True
        assert is_process_loopback_supported(22631, platform="linux") is False
        assert is_process_loopback_supported(None, platform="darwin") is False

        if sys.platform == "win32":
            expected = int(sys.getwindowsversion().build) >= MIN_PROCESS_LOOPBACK_BUILD
            assert is_process_loopback_supported() is expected
            monkeypatch.setattr(sys, "getwindowsversion", lambda: SimpleNamespace(build=19045))
            assert is_process_loopback_supported(platform="win32") is False
            monkeypatch.setattr(sys, "getwindowsversion", lambda: SimpleNamespace(build=22631))
            assert is_process_loopback_supported(platform="win32") is True

        for bad_build in (True, False, -1, "22631", 22631.5):
            with pytest.raises(ValueError):
                is_process_loopback_supported(bad_build, platform="win32")  # type: ignore[arg-type]

    def test_unsupported_os_raises_before_touching_com(self) -> None:
        for plat, build in (("win32", 19045), ("win32", 20347), ("linux", 22631), ("darwin", None)):
            h = _ProcessLoopbackHarness()
            cap = Win32ProcessLoopbackCapture(
                4242,
                os_build=build,
                _platform=plat,
                _ole32_loader=h.ole32_loader,
                _k32_loader=h.k32_loader,
                _mmdevapi_loader=h.mmdevapi_loader,
            )
            with pytest.raises(ProcessLoopbackUnsupportedError):
                cap.open()
            assert h.ole32_loads == 0
            assert h.k32_loads == 0
            assert h.mmdevapi_loads == 0

    def test_init_validation_rejects_bad_arguments(self) -> None:
        for bad_pid in (0, -10, 1 << 32, (1 << 32) + 4, True, False, "123", 12.5):
            with pytest.raises(ValueError):
                Win32ProcessLoopbackCapture(bad_pid)  # type: ignore[arg-type]
        assert "4294967295" in Win32ProcessLoopbackCapture(0xFFFFFFFF).endpoint_name
        for bad_tree in (1, 0, "true", None):
            with pytest.raises(ValueError):
                Win32ProcessLoopbackCapture(100, include_tree=bad_tree)  # type: ignore[arg-type]
        for bad_build in (True, -1, "20348"):
            with pytest.raises(ValueError):
                Win32ProcessLoopbackCapture(100, os_build=bad_build)  # type: ignore[arg-type]
        for bad_timeout in (
            0.0,
            -0.5,
            float("nan"),
            float("inf"),
            float("-inf"),
            True,
            False,
            "3.0",
            10**400,
        ):
            with pytest.raises(ValueError):
                Win32ProcessLoopbackCapture(
                    100, activation_timeout_s=bad_timeout  # type: ignore[arg-type]
                )


# =============================================================================
# 3. Real-Memory COM Vtable Torture for ComActivationCompletionHandler
# =============================================================================


@pytest.mark.unit
class TestCompletionHandlerComTorture:
    @allow_mock("WAIVER-022")
    def test_query_interface_refcounting_and_null_guards(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        handler = ComActivationCompletionHandler()
        ptr = handler.com_ptr
        assert handler.refcount == 1
        with pl._PIN_LOCK:
            assert pl._PINNED_HANDLERS.get(ptr) is handler

        qi = _vtable_func(ptr, 0, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p)
        addref = _vtable_func(ptr, 1, wintypes.ULONG)
        release = _vtable_func(ptr, 2, wintypes.ULONG)

        for iid in (
            IID_IUNKNOWN,
            IID_IAGILE_OBJECT,
            IID_IACTIVATE_AUDIO_INTERFACE_COMPLETION_HANDLER,
        ):
            out = ctypes.c_void_p(0)
            hr = int(qi(ptr, ctypes.addressof(iid), ctypes.byref(out)))
            assert hr == S_OK
            assert out.value == ptr
            assert handler.refcount == 2
            assert int(release(ptr)) == 1

        # Unknown IID zeroes *ppv and returns E_NOINTERFACE
        out_unknown = ctypes.c_void_p(0xDEADBEEF)
        hr_unk = int(qi(ptr, ctypes.addressof(IID_IAUDIO_CLIENT), ctypes.byref(out_unknown)))
        assert hr_unk == E_NOINTERFACE
        assert out_unknown.value in (0, None)
        assert handler.refcount == 1

        # Null ppv_out -> E_POINTER; Null riid -> zeroes *ppv and returns E_POINTER
        assert int(qi(ptr, ctypes.addressof(IID_IUNKNOWN), 0)) == E_POINTER
        out_null_iid = ctypes.c_void_p(0xCAFEBABE)
        assert int(qi(ptr, 0, ctypes.byref(out_null_iid))) == E_POINTER
        assert out_null_iid.value in (0, None)

        # Exception inside QI callback -> returns E_FAIL cleanly without escaping C boundary
        class _ExplodingSet:
            def __contains__(self, _item: object) -> bool:
                raise RuntimeError("injected QI exception")

        with monkeypatch.context() as mp:
            mp.setattr(pl, "_SUPPORTED_HANDLER_IIDS", _ExplodingSet())
            hr_exc = int(qi(ptr, ctypes.addressof(IID_IUNKNOWN), ctypes.byref(out_null_iid)))
            assert hr_exc == E_FAIL

        # Concurrent AddRef / Release thread safety
        barrier = threading.Barrier(8)

        def _hammer() -> None:
            barrier.wait()
            for _ in range(50):
                addref(ptr)
                release(ptr)

        workers = [threading.Thread(target=_hammer) for _ in range(8)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=5.0)
        assert handler.refcount == 1

        assert handler.release() == 0
        assert handler.release() == 0
        with pl._PIN_LOCK:
            assert ptr not in pl._PINNED_HANDLERS

    def test_timeout_gc_collect_and_late_background_completion_zero_uaf_zero_leak(self) -> None:
        unk = _FakeComObj(None, "LateActivatedUnk", {})

        def _get_result(_self: int, hr_p: Any, unk_pp: Any) -> int:
            ctypes.cast(hr_p, ctypes.POINTER(ctypes.c_long)).contents.value = S_OK
            ctypes.cast(unk_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = unk.ptr
            return S_OK

        fake_op = _FakeComObj(
            None,
            "LateAsyncOp",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_long),
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _get_result,
                )
            },
        )

        handler = ComActivationCompletionHandler()
        ptr = handler.com_ptr
        _vtable_func(ptr, 1, wintypes.ULONG)(ptr)
        assert handler.refcount == 2

        assert handler.take_result() == (False, None, None)
        assert handler.release() == 1
        del handler
        gc.collect()
        gc.collect()

        with pl._PIN_LOCK:
            assert ptr in pl._PINNED_HANDLERS

        err_box: list[BaseException] = []

        def _late_worker() -> None:
            try:
                hr_cb = int(
                    _vtable_func(ptr, 3, ctypes.c_long, ctypes.c_void_p)(ptr, fake_op.ptr)
                )
                assert hr_cb == S_OK
                rem = int(_vtable_func(ptr, 2, wintypes.ULONG)(ptr))
                assert rem == 0
            except BaseException as exc:  # pragma: no cover
                err_box.append(exc)

        bg = threading.Thread(target=_late_worker)
        bg.start()
        bg.join(timeout=3.0)
        assert not err_box
        assert unk.refcount == 0
        with pl._PIN_LOCK:
            assert ptr not in pl._PINNED_HANDLERS

    def test_completion_error_paths_and_unclaimed_release(self) -> None:
        # 1. Null operation_ptr -> E_POINTER, event set
        h1 = ComActivationCompletionHandler()
        hr1 = int(_vtable_func(h1.com_ptr, 3, ctypes.c_long, ctypes.c_void_p)(h1.com_ptr, 0))
        assert hr1 == S_OK
        assert h1.event.is_set()
        assert h1.take_result() == (True, E_POINTER, None)
        assert h1.release() == 0

        # 2. GetActivateResult returns failing HRESULT AND non-null leaked unk -> unk released
        leaked_unk = _FakeComObj(None, "BadCallUnk", {})

        def _bad_get_result(_self: int, hr_p: Any, unk_pp: Any) -> int:
            ctypes.cast(hr_p, ctypes.POINTER(ctypes.c_long)).contents.value = S_OK
            ctypes.cast(unk_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = leaked_unk.ptr
            return E_FAIL

        bad_op = _FakeComObj(
            None,
            "BadOp",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_long),
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _bad_get_result,
                )
            },
        )
        h2 = ComActivationCompletionHandler()
        hr2 = int(
            _vtable_func(h2.com_ptr, 3, ctypes.c_long, ctypes.c_void_p)(h2.com_ptr, bad_op.ptr)
        )
        assert hr2 == S_OK
        assert leaked_unk.refcount == 0
        assert h2.take_result() == (True, E_FAIL, None)
        assert h2.release() == 0

        # 3. Exception raised inside vtable resolver -> callback returns E_FAIL, event still set
        def _boom(*_args: Any) -> Any:
            raise RuntimeError("resolver explosion")

        h3 = ComActivationCompletionHandler(_vtable_resolver=_boom)
        hr3 = int(_vtable_func(h3.com_ptr, 3, ctypes.c_long, ctypes.c_void_p)(h3.com_ptr, 12345))
        assert hr3 == E_FAIL
        assert h3.event.is_set()
        assert h3.take_result() == (True, E_FAIL, None)
        assert h3.release() == 0

        # 4. Unclaimed activated_unk released when Release drops refcount to 0
        unclaimed = _FakeComObj(None, "UnclaimedUnk", {})

        def _ok_res(_self: int, hr_p: Any, unk_pp: Any) -> int:
            ctypes.cast(hr_p, ctypes.POINTER(ctypes.c_long)).contents.value = S_OK
            ctypes.cast(unk_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = unclaimed.ptr
            return S_OK

        ok_op = _FakeComObj(
            None,
            "OkOp",
            {
                3: (
                    ctypes.WINFUNCTYPE(
                        ctypes.c_long,
                        ctypes.c_void_p,
                        ctypes.POINTER(ctypes.c_long),
                        ctypes.POINTER(ctypes.c_void_p),
                    ),
                    _ok_res,
                )
            },
        )
        h4 = ComActivationCompletionHandler()
        _vtable_func(h4.com_ptr, 3, ctypes.c_long, ctypes.c_void_p)(h4.com_ptr, ok_op.ptr)
        assert unclaimed.refcount == 1
        assert h4.release() == 0
        assert unclaimed.refcount == 0

        # 5. abandon() releases already-stored unk + custom _vtable_resolver release branch
        custom_released: list[int | None] = []
        h5 = ComActivationCompletionHandler(_releaser=custom_released.append)
        h5._activated_unk = 0x9999
        h5.abandon()
        h5.abandon()
        assert custom_released == [0x9999]
        assert h5.release() == 0

        vtable_rel_calls: list[int] = []

        def _record_rel(p: int) -> int:
            vtable_rel_calls.append(p)
            return 0

        def _fake_resolver(_ptr: int, slot: int, *_args: Any) -> Callable[[int], int]:
            assert slot == 2
            return _record_rel

        h6 = ComActivationCompletionHandler(_vtable_resolver=_fake_resolver)
        h6._release_ptr(0)
        h6._release_ptr(0x8888)
        assert vtable_rel_calls == [0x8888]
        assert h6.release() == 0

    @allow_mock("WAIVER-022")
    def test_static_immortal_vtable_dead_this_and_zero_gc_cycle(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        h1 = ComActivationCompletionHandler()
        h2 = ComActivationCompletionHandler()
        vt1 = ctypes.cast(h1.com_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value
        vt2 = ctypes.cast(h2.com_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value
        immortal_vt = ctypes.addressof(pl._HANDLER_VTABLE)
        assert vt1 == vt2 == immortal_vt

        # Release h2 and verify zero GC cycle while immortal vtable stays intact
        dead_ptr = h2.com_ptr
        wref = weakref.ref(h2)
        assert h2.release() == 0
        del h2
        gc.collect()
        assert wref() is None
        assert ctypes.addressof(pl._HANDLER_VTABLE) == immortal_vt

        # Dead/unknown or null this_ptr calls through static thunks fail cleanly
        out = ctypes.c_void_p(0xDEADBEEF)
        iid_addr, out_addr = ctypes.addressof(IID_IUNKNOWN), ctypes.addressof(out)
        assert pl._thunk_qi(dead_ptr, iid_addr, out_addr) == E_FAIL
        assert out.value in (0, None)
        assert pl._thunk_qi(0, iid_addr, out_addr) == E_FAIL
        assert pl._thunk_qi(dead_ptr, ctypes.addressof(IID_IUNKNOWN), 0) == E_POINTER
        assert pl._thunk_addref(dead_ptr) == 0
        assert pl._thunk_addref(0) == 0
        assert pl._thunk_release(dead_ptr) == 0
        assert pl._thunk_release(0) == 0
        assert pl._thunk_complete(dead_ptr, 0) == E_FAIL
        assert pl._thunk_complete(0, 0) == E_FAIL

        # Exception containment on all static thunks
        def _explode(_ptr: int | None) -> Any:
            raise RuntimeError("lookup exploded")

        with monkeypatch.context() as mp:
            mp.setattr(pl, "_lookup_handler", _explode)
            assert pl._thunk_addref(h1.com_ptr) == 0
            assert pl._thunk_release(h1.com_ptr) == 0
            assert pl._thunk_complete(h1.com_ptr, 0) == E_FAIL

        assert h1.release() == 0

    def test_double_callback_sequential_and_concurrent_race_zero_leak(self) -> None:
        def _make_op(unk_obj: _FakeComObj, barrier: threading.Barrier | None = None) -> _FakeComObj:
            def _get_res(_self: int, hr_p: Any, unk_pp: Any) -> int:
                if barrier is not None:
                    barrier.wait(timeout=3.0)
                ctypes.cast(hr_p, ctypes.POINTER(ctypes.c_long)).contents.value = S_OK
                ctypes.cast(unk_pp, ctypes.POINTER(ctypes.c_void_p)).contents.value = unk_obj.ptr
                return S_OK

            return _FakeComObj(
                None,
                f"Op({unk_obj.label})",
                {
                    3: (
                        ctypes.WINFUNCTYPE(
                            ctypes.c_long,
                            ctypes.c_void_p,
                            ctypes.POINTER(ctypes.c_long),
                            ctypes.POINTER(ctypes.c_void_p),
                        ),
                        _get_res,
                    )
                },
            )

        # 1. Sequential double-callback (normal+normal, normal+null, normal+exception)
        u1 = _FakeComObj(None, "FirstUnk", {})
        u2 = _FakeComObj(None, "SecondUnk", {})
        op1, op2 = _make_op(u1), _make_op(u2)
        h_seq = ComActivationCompletionHandler()
        cb = _vtable_func(h_seq.com_ptr, 3, ctypes.c_long, ctypes.c_void_p)
        assert int(cb(h_seq.com_ptr, op1.ptr)) == S_OK
        assert int(cb(h_seq.com_ptr, op2.ptr)) == S_OK
        assert int(cb(h_seq.com_ptr, 0)) == S_OK
        done, hr, got = h_seq.take_result()
        assert (done, hr, got) == (True, S_OK, u1.ptr)
        assert u1.refcount == 1 and u2.refcount == 1  # op2 never called; u1 preserved
        _vtable_func(u1.ptr, 2, wintypes.ULONG)(u1.ptr)
        assert u1.refcount == 0
        assert h_seq.release() == 0

        # 2. Concurrent double-callback race: both pass fast-path, loser released outside lock
        r1 = _FakeComObj(None, "RaceUnk1", {})
        r2 = _FakeComObj(None, "RaceUnk2", {})
        bar = threading.Barrier(2)
        rop1, rop2 = _make_op(r1, bar), _make_op(r2, bar)
        h_race = ComActivationCompletionHandler()
        rcb = _vtable_func(h_race.com_ptr, 3, ctypes.c_long, ctypes.c_void_p)
        t1 = threading.Thread(target=lambda: rcb(h_race.com_ptr, rop1.ptr))
        t2 = threading.Thread(target=lambda: rcb(h_race.com_ptr, rop2.ptr))
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        done_r, hr_r, winner = h_race.take_result()
        assert done_r is True and hr_r == S_OK and winner in (r1.ptr, r2.ptr)
        assert winner is not None
        _vtable_func(winner, 2, wintypes.ULONG)(winner)
        assert r1.refcount == 0 and r2.refcount == 0
        assert h_race.release() == 0

        # 3. Concurrent race: Thread 1 succeeds while Thread 2 raises -> winner preserved!
        r3 = _FakeComObj(None, "RaceWinUnk", {})
        bar_exc = threading.Barrier(2)
        entered = threading.Event()
        win_done = threading.Event()

        def _resolver_race(ptr: int, slot: int, restype: Any, *argtypes: Any) -> Any:
            if ptr == 0xDEAD:
                entered.set()
                bar_exc.wait(timeout=3.0)
                win_done.wait(timeout=3.0)
                raise RuntimeError("late callback exception")
            return _vtable_func(ptr, slot, restype, *argtypes)

        rop3 = _make_op(r3)
        h_exc = ComActivationCompletionHandler(_vtable_resolver=_resolver_race)

        def _run_bad() -> None:
            h_exc._activate_completed(0xDEAD)

        def _run_good() -> None:
            entered.wait(timeout=3.0)
            bar_exc.wait(timeout=3.0)
            h_exc._activate_completed(rop3.ptr)
            win_done.set()

        tb = threading.Thread(target=_run_bad)
        tg = threading.Thread(target=_run_good)
        tb.start()
        tg.start()
        tb.join(timeout=3.0)
        tg.join(timeout=3.0)
        assert h_exc.take_result() == (True, S_OK, r3.ptr)
        _vtable_func(r3.ptr, 2, wintypes.ULONG)(r3.ptr)
        assert r3.refcount == 0
        assert h_exc.release() == 0


# =============================================================================
# 4. Win32ProcessLoopbackCapture Full Lifecycle & Fault Injection Torture
# =============================================================================


@pytest.mark.unit
class TestWin32ProcessLoopbackCapture:
    @pytest.mark.parametrize("include_tree", [True, False])
    def test_full_lifecycle_async_packets_silent_and_idempotent_close(
        self, include_tree: bool
    ) -> None:
        h = _ProcessLoopbackHarness()
        h.async_thread = True
        h.async_delay_s = 0.01
        pkt1 = struct.pack("<4f", 0.25, -0.5, 0.75, -1.0)
        h.packets = [
            (2, 0, pkt1),
            (0, 0, None),  # 0-frame packet branch
            (2, AUDCLNT_BUFFERFLAGS_SILENT, pkt1),
            (1, 0, None),  # null data ptr -> silence
        ]
        h.cap_empty_race = True

        cap = Win32ProcessLoopbackCapture(
            4242,
            include_tree=include_tree,
            os_build=22631,
            activation_timeout_s=2.0,
            _platform="win32",
            _ole32_loader=h.ole32_loader,
            _k32_loader=h.k32_loader,
            _mmdevapi_loader=h.mmdevapi_loader,
        )
        assert cap.read_stereo_frames() == []
        cap.open()
        assert h.seen_device_path == VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK
        assert h.seen_riid == IID_IAUDIO_CLIENT.to_bytes()
        assert h.seen_blob_vt == VT_BLOB
        assert h.seen_blob_size == 12
        assert h.seen_act_type == AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK
        assert h.seen_target_pid == 4242
        expected_mode = (
            PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE
            if include_tree
            else PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE
        )
        assert h.seen_loopback_mode == expected_mode
        assert h.seen_init_flags == WASAPI_LOOPBACK_CAPTURE_FLAGS
        assert h.seen_wfx == (WAVE_FORMAT_IEEE_FLOAT, 2, 48_000, 32)
        assert h.start_calls == 1

        cap._fn_get_next = None
        frames = cap.read_stereo_frames(timeout_ms=15)
        assert len(frames) == 5
        assert math.isclose(frames[0][0], 0.25, abs_tol=1e-6)
        assert math.isclose(frames[0][1], -0.5, abs_tol=1e-6)
        assert math.isclose(frames[1][0], 0.75, abs_tol=1e-6)
        assert math.isclose(frames[1][1], -1.0, abs_tol=1e-6)
        assert frames[2:] == [(0.0, 0.0), (0.0, 0.0), (0.0, 0.0)]
        assert h.released_frames == [2, 0, 2, 1]
        assert h.wait_calls[-1][1] == 15

        h.cap_empty_race = False
        assert cap.read_stereo_frames() == []

        cap.close()
        cap.close()
        assert cap._drain_packet(None, None, []) is False
        cap._bind_capture_vtable()
        assert cap.read_stereo_frames() == []
        h.assert_clean()

    def test_rpc_e_changed_mode_does_not_call_co_uninitialize(self) -> None:
        h = _ProcessLoopbackHarness()
        h.co_init_hr = HR_RPC_CHANGED_MODE
        h.packets = [(1, 0, struct.pack("<2f", 0.5, -0.25))]

        cap = Win32ProcessLoopbackCapture(
            1337,
            os_build=20348,
            _platform="win32",
            _ole32_loader=h.ole32_loader,
            _k32_loader=h.k32_loader,
            _mmdevapi_loader=h.mmdevapi_loader,
        )
        cap.open()
        frames = cap.read_stereo_frames()
        assert len(frames) == 1
        assert math.isclose(frames[0][0], 0.5, abs_tol=1e-6)
        cap.close()
        assert h.co_init_calls == 1
        assert h.co_uninit_calls == 0
        h.assert_clean()

    def test_co_initialize_s_false_still_calls_co_uninitialize(self) -> None:
        h = _ProcessLoopbackHarness()
        h.co_init_hr = S_FALSE
        cap = Win32ProcessLoopbackCapture(
            1338,
            os_build=22631,
            _platform="win32",
            _ole32_loader=h.ole32_loader,
            _k32_loader=h.k32_loader,
            _mmdevapi_loader=h.mmdevapi_loader,
        )
        cap.open()
        cap.close()
        assert h.co_init_calls == 1
        assert h.co_uninit_calls == 1
        h.assert_clean()

    @pytest.mark.parametrize(
        ("bad_hr", "expected_code"),
        [
            (HR_SERVICE_NOT_RUNNING, AUDCLNT_E_SERVICE_NOT_RUNNING),
            (HR_RESOURCES_INVALIDATED, AUDCLNT_E_RESOURCES_INVALIDATED),
        ],
    )
    def test_service_not_running_and_resources_invalidated_errors(
        self, bad_hr: int, expected_code: int
    ) -> None:
        h = _ProcessLoopbackHarness()
        h.init_hr = bad_hr
        cap = Win32ProcessLoopbackCapture(
            1339,
            os_build=22631,
            _platform="win32",
            _ole32_loader=h.ole32_loader,
            _k32_loader=h.k32_loader,
            _mmdevapi_loader=h.mmdevapi_loader,
        )
        with pytest.raises(WasapiDeviceInvalidatedError) as exc_info:
            cap.open()
        assert exc_info.value.hresult == expected_code
        h.assert_clean()

    def test_close_releases_com_on_non_oserror_stop_exception(self) -> None:
        h = _ProcessLoopbackHarness()

        def _boom_stop_resolver(ptr: int, slot: int, restype: Any, *argtypes: Any) -> Any:
            if slot == 11:
                def _raise_rt(_p: int) -> int:
                    raise RuntimeError("non-OSError stop failure")

                return _raise_rt
            return _vtable_func(ptr, slot, restype, *argtypes)

        cap = Win32ProcessLoopbackCapture(
            1340,
            os_build=22631,
            _platform="win32",
            _ole32_loader=h.ole32_loader,
            _k32_loader=h.k32_loader,
            _mmdevapi_loader=h.mmdevapi_loader,
            _vtable_resolver=_boom_stop_resolver,
        )
        cap.open()
        with pytest.raises(RuntimeError, match="non-OSError stop failure"):
            cap.close()
        assert h.co_uninit_calls == 1
        h.assert_clean()

    @pytest.mark.parametrize(
        "fault",
        [
            "co_init_fail",
            "async_fail",
            "async_fail_with_op",
            "timeout_late_complete",
            "get_result_call_fail",
            "activate_hr_fail",
            "activate_unk_null",
            "qi_fail",
            "qi_fail_leaked_out",
            "qi_null",
            "init_invalidated",
            "create_event_null",
            "set_event_fail",
            "get_service_fail",
            "get_service_fail_leaked_out",
            "get_service_null",
            "start_fail",
        ],
    )
    def test_open_fault_injection_zero_leaks(self, fault: str) -> None:
        h = _ProcessLoopbackHarness()
        expected_exc: type[BaseException] = OSError
        timeout_s = 1.5
        if fault == "co_init_fail":
            h.co_init_hr = E_ACCESSDENIED
        elif fault == "async_fail":
            h.async_hr = E_FAIL
        elif fault == "async_fail_with_op":
            h.async_hr = E_FAIL
            h.async_populate_op_on_fail = True
        elif fault == "timeout_late_complete":
            h.async_thread = True
            h.async_delay_s = 0.08
            timeout_s = 0.02
            expected_exc = TimeoutError
        elif fault == "get_result_call_fail":
            h.get_result_call_hr = E_FAIL
        elif fault == "activate_hr_fail":
            h.activate_hr = E_ACCESSDENIED
        elif fault == "activate_unk_null":
            h.activate_unk_null = True
        elif fault == "qi_fail":
            h.qi_client_hr = E_NOINTERFACE
        elif fault == "qi_fail_leaked_out":
            h.qi_client_hr = E_FAIL
            h.qi_client_leak_on_fail = True
        elif fault == "qi_null":
            h.qi_client_null = True
        elif fault == "init_invalidated":
            h.init_hr = HR_DEVICE_INVALIDATED
            expected_exc = WasapiDeviceInvalidatedError
        elif fault == "create_event_null":
            h.create_event_null = True
        elif fault == "set_event_fail":
            h.set_event_hr = E_FAIL
        elif fault == "get_service_fail":
            h.get_service_hr = E_FAIL
        elif fault == "get_service_fail_leaked_out":
            h.get_service_hr = E_FAIL
            h.get_service_leak_on_fail = True
        elif fault == "get_service_null":
            h.get_service_null = True
        elif fault == "start_fail":
            h.start_hr = E_FAIL

        cap = Win32ProcessLoopbackCapture(
            9001,
            os_build=22631,
            activation_timeout_s=timeout_s,
            _platform="win32",
            _ole32_loader=h.ole32_loader,
            _k32_loader=h.k32_loader,
            _mmdevapi_loader=h.mmdevapi_loader,
        )
        with pytest.raises(expected_exc):
            cap.open()
        assert h.co_uninit_calls == (0 if fault == "co_init_fail" else 1)
        h.assert_clean()

    @pytest.mark.parametrize("read_fault", ["next_pkt", "get_buf", "rel_buf"])
    def test_read_fault_injection_and_close_resilience(self, read_fault: str) -> None:
        h = _ProcessLoopbackHarness()
        h.null_stop_slot = True  # triggers OSError from _vtable_func(client, 11) cleanly!
        h.packets = [(1, 0, struct.pack("<2f", 0.1, 0.2))]
        cap = Win32ProcessLoopbackCapture(
            5555,
            os_build=22631,
            _platform="win32",
            _ole32_loader=h.ole32_loader,
            _k32_loader=h.k32_loader,
            _mmdevapi_loader=h.mmdevapi_loader,
        )
        cap.open()
        if read_fault == "next_pkt":
            h.next_pkt_hr = HR_DEVICE_INVALIDATED
            with pytest.raises(WasapiDeviceInvalidatedError):
                cap.read_stereo_frames()
        elif read_fault == "get_buf":
            h.get_buf_hr = E_FAIL
            with pytest.raises(OSError):
                cap.read_stereo_frames()
        else:
            h.rel_buf_hr = E_FAIL
            with pytest.raises(OSError):
                cap.read_stereo_frames()

        # Stop raises OSError (null slot 11) AND CloseHandle raises; CoUninitialize MUST still run
        h.fail_close_handle = True
        with pytest.raises(OSError, match="CloseHandle"):
            cap.close()
        assert h.co_uninit_calls == 1
        h.assert_clean()

    def test_custom_vtable_resolver_and_releaser_hooks(self) -> None:
        h = _ProcessLoopbackHarness()
        resolved_slots: list[int] = []
        released_ptrs: list[int | None] = []

        def _tracking_resolver(ptr: int, slot: int, restype: Any, *argtypes: Any) -> Any:
            resolved_slots.append(slot)
            return _vtable_func(ptr, slot, restype, *argtypes)

        def _tracking_releaser(ptr: int | None) -> None:
            released_ptrs.append(ptr)
            if ptr:
                _vtable_func(ptr, 2, wintypes.ULONG)(ptr)

        cap = Win32ProcessLoopbackCapture(
            2025,
            os_build=22631,
            _platform="win32",
            _ole32_loader=h.ole32_loader,
            _k32_loader=h.k32_loader,
            _mmdevapi_loader=h.mmdevapi_loader,
            _vtable_resolver=_tracking_resolver,
            _releaser=_tracking_releaser,
        )
        cap.open()
        cap.close()
        assert {0, 3, 10, 11}.issubset(set(resolved_slots))
        assert len(released_ptrs) >= 4
        h.assert_clean()

        rel_slots: list[int] = []

        def _rel_only_resolver(_ptr: int, slot: int, *_args: Any) -> Callable[[int], int]:
            rel_slots.append(slot)
            return lambda _p: 0

        cap2 = Win32ProcessLoopbackCapture(2026, _vtable_resolver=_rel_only_resolver)
        cap2._release_ptr(0x1234)
        assert rel_slots == [2]


# =============================================================================
# 5. Process Enumeration (Injected Toolhelp32 + Live Windows Smoke)
# =============================================================================


@pytest.mark.unit
class TestEnumerateAudioCandidateProcesses:
    def _make_fake_k32(
        self,
        entries: list[tuple[int, str]],
        *,
        snap_value: int = 0x5555,
        first_ok: bool = True,
        raise_on_next: bool = False,
    ) -> tuple[Any, dict[str, Any]]:
        state: dict[str, Any] = {"idx": 0, "closed": [], "dw_sizes": []}

        def _snap(_flags: int, _pid: int) -> int:
            return snap_value

        def _write_entry(entry_p: Any, pid: int, name: str) -> None:
            e = ctypes.cast(entry_p, ctypes.POINTER(ProcessEntry32W)).contents
            state["dw_sizes"].append(int(e.dwSize))
            e.th32ProcessID = pid
            e.szExeFile = name

        def _first(_snap_h: int, entry_p: Any) -> int:
            if not first_ok or not entries:
                return 0
            state["idx"] = 1
            _write_entry(entry_p, entries[0][0], entries[0][1])
            return 1

        def _next(_snap_h: int, entry_p: Any) -> int:
            if raise_on_next:
                raise OSError("Injected Process32NextW failure")
            idx = int(state["idx"])
            if idx >= len(entries):
                return 0
            state["idx"] = idx + 1
            _write_entry(entry_p, entries[idx][0], entries[idx][1])
            return 1

        def _close(handle: int) -> int:
            state["closed"].append(handle)
            return 1

        k32 = SimpleNamespace(
            CreateToolhelp32Snapshot=_snap,
            Process32FirstW=_first,
            Process32NextW=_next,
            CloseHandle=_close,
        )
        return k32, state

    def test_sanitization_filtering_dedup_sorting_and_limit(self) -> None:
        raw_entries = [
            (0, "System Idle Process"),
            (4, "System"),
            (100, "SYSTEM"),
            (101, "system idle process"),
            (102, "   \r\n\t\x1f  "),
            (103, "C:\\Windows\\System32\\"),
            (104, "C:"),
            (105, "C:System"),
            (106, "C:System Idle Process"),
            (107, "\\\\server\\share"),
            (108, "\\\\server\\share\\"),
            (500, "C:\\Users\\Alice\\Games\\eldenring.exe\r\n"),
            (500, "duplicate_pid_ignored.exe"),
            (300, "/home/alice/bin/Spotify.exe\x7f"),
            (250, "\\\\fileserver\\games\\unc_app.exe"),
            (240, "C:drive_rel.exe"),
            (230, "dir\\sub/mixed_fwd.exe"),
            (220, "dir/sub\\mixed_back.exe"),
            (200, "alpha.exe"),
            (150, "Alpha.exe"),
        ]
        k32, state = self._make_fake_k32(raw_entries)
        cands = enumerate_audio_candidate_processes(
            limit=3, _platform="win32", _k32_loader=lambda: k32
        )
        assert state["closed"] == [0x5555]
        assert all(sz == ctypes.sizeof(ProcessEntry32W) for sz in state["dw_sizes"])
        assert cands == [
            ProcessCandidate(pid=150, exe_name="Alpha.exe"),
            ProcessCandidate(pid=200, exe_name="alpha.exe"),
            ProcessCandidate(pid=240, exe_name="drive_rel.exe"),
        ]
        for c in cands:
            assert "\\" not in c.exe_name and "/" not in c.exe_name and ":" not in c.exe_name
            assert "alice" not in c.exe_name.lower()

        k32_all, _ = self._make_fake_k32(raw_entries)
        all_cands = enumerate_audio_candidate_processes(
            limit=128, _platform="win32", _k32_loader=lambda: k32_all
        )
        assert [c.exe_name for c in all_cands] == [
            "Alpha.exe",
            "alpha.exe",
            "drive_rel.exe",
            "eldenring.exe",
            "mixed_back.exe",
            "mixed_fwd.exe",
            "Spotify.exe",
            "unc_app.exe",
        ]
        for c in all_cands:
            assert ":" not in c.exe_name and "server" not in c.exe_name.lower()

    def test_error_handles_finally_close_non_windows_and_limit_validation(self) -> None:
        for bad_limit in (0, -1, True, False, "10"):
            with pytest.raises(ValueError):
                enumerate_audio_candidate_processes(limit=bad_limit)  # type: ignore[arg-type]

        called = False

        def _should_not_load() -> Any:
            nonlocal called
            called = True
            return None

        assert (
            enumerate_audio_candidate_processes(_platform="linux", _k32_loader=_should_not_load)
            == []
        )
        assert not called

        for bad_snap in (0, -1, int(ctypes.c_void_p(-1).value or 0)):
            fake_k32, st = self._make_fake_k32([(100, "a.exe")], snap_value=bad_snap)

            def _make_loader(obj: Any) -> Callable[[], Any]:
                return lambda: obj

            assert (
                enumerate_audio_candidate_processes(
                    _platform="win32", _k32_loader=_make_loader(fake_k32)
                )
                == []
            )
            assert st["closed"] == []

        k32_first, st_first = self._make_fake_k32([(100, "a.exe")], first_ok=False)
        assert (
            enumerate_audio_candidate_processes(_platform="win32", _k32_loader=lambda: k32_first)
            == []
        )
        assert st_first["closed"] == [0x5555]

        k32_err, st_err = self._make_fake_k32(
            [(100, "a.exe"), (200, "b.exe")], raise_on_next=True
        )
        with pytest.raises(OSError, match="Process32NextW"):
            enumerate_audio_candidate_processes(_platform="win32", _k32_loader=lambda: k32_err)
        assert st_err["closed"] == [0x5555]

    @allow_mock("WAIVER-023")
    @pytest.mark.skipif(sys.platform != "win32", reason="Windows Toolhelp32 live smoke test")
    def test_live_windows_process_enumeration_smoke(self) -> None:
        cands = enumerate_audio_candidate_processes(limit=2048)
        assert len(cands) > 0
        pids = {c.pid for c in cands}
        assert os.getpid() in pids
        assert 0 not in pids and 4 not in pids
        for c in cands:
            assert c.pid > 0 and c.exe_name
            assert c.exe_name.lower() not in {"system", "system idle process"}
            assert "\\" not in c.exe_name and "/" not in c.exe_name
            assert all(ord(ch) >= 32 and ord(ch) != 127 for ch in c.exe_name)


# =============================================================================
# 6. T2 Transient & Center-Duck Haptics Mode Oracles, Coverage & Benchmark
# =============================================================================


def _sine_stereo(
    n_frames: int,
    freq_hz: float,
    amp_l: float,
    amp_r: float,
    *,
    sample_rate: int = 48_000,
    phase_offset_r: float = 0.0,
) -> list[tuple[float, float]]:
    w = 2.0 * math.pi * freq_hz / sample_rate
    return [
        (amp_l * math.sin(w * i), amp_r * math.sin(w * i + phase_offset_r))
        for i in range(n_frames)
    ]


def _rms(vals: list[float]) -> float:
    return 0.0 if not vals else math.sqrt(sum(v * v for v in vals) / len(vals))


@pytest.mark.unit
class TestHapticsTransientCenterDuck:
    def test_config_defaults_and_strict_validation(self) -> None:
        default = HapticsConfig()
        assert default.haptics_mode == "standard"
        assert default.center_duck_strength == 0.65
        assert default.transient_boost == 0.50

        mode: HapticsMode = "transient_center_duck"
        cfg_edges = HapticsConfig(
            haptics_mode=mode, center_duck_strength=0.0, transient_boost=2.0
        )
        assert cfg_edges.haptics_mode == "transient_center_duck"
        assert HapticsConfig(center_duck_strength=1.0, transient_boost=0.0).transient_boost == 0.0

        for bad_mode in ("turbo", "", 123, None):
            with pytest.raises(ValueError):
                HapticsConfig(haptics_mode=bad_mode)  # type: ignore[arg-type]
        for bad_duck in (-0.01, 1.01, float("nan"), float("inf"), True, False, "0.5", 10**400):
            with pytest.raises(ValueError):
                HapticsConfig(center_duck_strength=bad_duck)  # type: ignore[arg-type]
        for bad_boost in (-0.01, 2.01, float("nan"), float("-inf"), True, False, "0.5", 10**400):
            with pytest.raises(ValueError):
                HapticsConfig(transient_boost=bad_boost)  # type: ignore[arg-type]
        for bad_legacy in (
            {"sample_rate": True},
            {"sample_rate": 100},
            {"crossover_hz": 10.0},
            {"sample_rate": 400, "crossover_hz": 200.0},
            {"haptics_gain": 5.0},
            {"speaker_passthrough_gain": -1.0},
            {"rumble_vcm_gain": -0.5},
        ):
            with pytest.raises(ValueError):
                HapticsConfig(**bad_legacy)

    def test_standard_mode_bit_identical_backwards_compatibility(self) -> None:
        signal = [
            (
                0.6 * math.sin(2.0 * math.pi * 85.0 * i / 48_000.0),
                0.4 * math.cos(2.0 * math.pi * 110.0 * i / 48_000.0),
            )
            for i in range(600)
        ]
        p_default = AudioToHapticsProcessor(HapticsConfig(haptics_mode="standard"))
        assert p_default.config.haptics_mode == "standard"
        p_tuned = AudioToHapticsProcessor(
            HapticsConfig(
                haptics_mode="standard", center_duck_strength=1.0, transient_boost=2.0
            )
        )
        assert p_default.process_to_vcm_stereo(signal) == p_tuned.process_to_vcm_stereo(signal)

        p_default.reset()
        p_tuned.reset()
        assert p_default.process_to_vcm_stereo(
            signal, rumble_left=180, rumble_right=90
        ) == p_tuned.process_to_vcm_stereo(signal, rumble_left=180, rumble_right=90)

        # Standard overflow guards & empty batch
        assert p_default.process_to_vcm_stereo([]) == []
        p_default._lpf_left._z1 = 1e200
        p_default._lpf_right._z1 = 1e200
        assert p_default.process_to_vcm_stereo([(0.0, 0.0)]) == [(0.0, 0.0)]
        p_default._lpf_left._z1 = 1e200
        p_default._lpf_right._z1 = 1e200
        rec = p_default.process_to_vcm_stereo([(0.0, 0.0)], rumble_left=120)
        assert len(rec) == 1 and math.isfinite(rec[0][0])

    def test_ms_center_duck_mono_cancellation_and_side_preservation(self) -> None:
        mono = _sine_stereo(2400, 80.0, 0.4, 0.4)
        p_full_duck = AudioToHapticsProcessor(
            HapticsConfig(
                haptics_mode="transient_center_duck",
                center_duck_strength=1.0,
                transient_boost=0.0,
                haptics_gain=1.0,
            )
        )
        assert p_full_duck.process_to_vcm_stereo(mono) == [(0.0, 0.0)] * len(mono)

        p_std = AudioToHapticsProcessor(HapticsConfig(haptics_mode="standard", haptics_gain=1.0))
        p_duck65 = AudioToHapticsProcessor(
            HapticsConfig(
                haptics_mode="transient_center_duck",
                center_duck_strength=0.65,
                transient_boost=0.0,
                haptics_gain=1.0,
            )
        )
        std_out = p_std.process_to_vcm_stereo(mono)
        duck_out = p_duck65.process_to_vcm_stereo(mono)
        std_lin = [math.atanh(lv) for lv, _ in std_out[600:]]
        duck_lin = [math.atanh(lv) for lv, _ in duck_out[600:]]
        assert math.isclose(_rms(duck_lin) / _rms(std_lin), 0.35, rel_tol=1e-4)

        # Pure side (L == -R) with strength = 1.0, boost = 0.0 -> 100% preserved
        side = _sine_stereo(2400, 80.0, 0.5, -0.5)
        p_std.reset()
        p_full_duck.reset()
        for (sl, sr), (dl, dr) in zip(
            p_std.process_to_vcm_stereo(side),
            p_full_duck.process_to_vcm_stereo(side),
            strict=True,
        ):
            assert math.isclose(sl, dl, abs_tol=1e-12)
            assert math.isclose(sr, dr, abs_tol=1e-12)

        # strength = 0.0, boost = 0.0 -> matches standard on arbitrary stereo
        mixed = _sine_stereo(960, 90.0, 0.7, 0.3, phase_offset_r=0.9)
        p_std.reset()
        p_neutral = AudioToHapticsProcessor(
            HapticsConfig(
                haptics_mode="transient_center_duck",
                center_duck_strength=0.0,
                transient_boost=0.0,
                haptics_gain=1.0,
            )
        )
        for (sl, sr), (nl, nr) in zip(
            p_std.process_to_vcm_stereo(mixed),
            p_neutral.process_to_vcm_stereo(mixed),
            strict=True,
        ):
            assert math.isclose(sl, nl, abs_tol=1e-12)
            assert math.isclose(sr, nr, abs_tol=1e-12)

    def test_transient_onset_boost_exceeds_steady_state_gain(self) -> None:
        signal = [(0.0, 0.0)] * 480 + _sine_stereo(24_000, 80.0, 0.25, -0.25)
        p_flat = AudioToHapticsProcessor(
            HapticsConfig(
                haptics_mode="transient_center_duck",
                center_duck_strength=0.65,
                transient_boost=0.0,
                haptics_gain=1.0,
            )
        )
        p_boost = AudioToHapticsProcessor(
            HapticsConfig(
                haptics_mode="transient_center_duck",
                center_duck_strength=0.65,
                transient_boost=1.5,
                haptics_gain=1.0,
            )
        )
        out_flat = p_flat.process_to_vcm_stereo(signal)
        out_boost = p_boost.process_to_vcm_stereo(signal)

        onset_flat = _rms([lv for lv, _ in out_flat[480:1200]])
        onset_boost = _rms([lv for lv, _ in out_boost[480:1200]])
        steady_flat = _rms([lv for lv, _ in out_flat[-720:]])
        steady_boost = _rms([lv for lv, _ in out_boost[-720:]])

        onset_gain = onset_boost / onset_flat
        steady_gain = steady_boost / steady_flat
        assert onset_gain > 1.25
        assert onset_gain > steady_gain + 0.15

        p_boost.reset()
        step_out = p_boost.process_to_vcm_stereo([(1.0, -1.0)] * 480)
        assert all(math.isfinite(lv) and -1.0 <= lv <= 1.0 for lv, _ in step_out)
        assert all(math.isfinite(rv) and -1.0 <= rv <= 1.0 for _, rv in step_out)

    def test_rumble_mix_reset_bit_exactness_and_pcm16(self) -> None:
        cfg = HapticsConfig(
            haptics_mode="transient_center_duck",
            center_duck_strength=0.65,
            transient_boost=0.75,
        )
        proc = AudioToHapticsProcessor(cfg)
        sig = _sine_stereo(480, 95.0, 0.5, -0.3)

        vcm_no_rumble = proc.process_to_vcm_stereo(sig)
        proc.reset()
        assert proc._env_fast == 0.0 and proc._env_slow == 0.0
        assert proc.process_to_vcm_stereo(sig) == vcm_no_rumble

        proc.reset()
        vcm_with_rumble, pcm = proc.process_to_vcm_and_4ch_pcm16(
            sig, rumble_left=200, rumble_right=120
        )
        assert vcm_with_rumble != vcm_no_rumble
        assert len(pcm) == 480 * 8
        assert all(-1.0 <= lv <= 1.0 and -1.0 <= rv <= 1.0 for lv, rv in vcm_with_rumble)
        proc.reset()
        assert proc.process_to_4ch_pcm16(sig, rumble_left=200, rumble_right=120) == pcm

        proc_off = AudioToHapticsProcessor(
            HapticsConfig(haptics_mode="transient_center_duck", audio_to_haptics_enabled=False)
        )
        assert proc_off.process_to_vcm_stereo(sig) == [(0.0, 0.0)] * len(sig)
        assert any(abs(lv) > 0.0 for lv, _ in proc_off.process_to_vcm_stereo(sig, rumble_left=150))

    def test_numerical_torture_nan_inf_overflow_and_denormal_flush(self) -> None:
        toxic: list[tuple[float, float]] = [
            (float("nan"), float("inf")),
            (float("-inf"), float("nan")),
            (1e308, -1e308),
            (-1e308, 1e308),
            (1e-320, -1e-320),
            (1.0, -1.0),
            (0.0, 0.0),
        ] * 16
        cfg = HapticsConfig(
            haptics_mode="transient_center_duck",
            center_duck_strength=0.65,
            transient_boost=1.0,
        )
        for rumble_l in (0, 180):
            proc = AudioToHapticsProcessor(cfg)
            out = proc.process_to_vcm_stereo(toxic, rumble_left=rumble_l)
            assert len(out) == len(toxic)
            assert all(
                math.isfinite(lv) and math.isfinite(rv) and -1.0 <= lv <= 1.0 and -1.0 <= rv <= 1.0
                for lv, rv in out
            )

            proc._env_fast = 1e200
            proc._lpf_left._z1 = 1e200
            proc._lpf_right._z1 = 1e200
            rec = proc.process_to_vcm_stereo([(0.0, 0.0)], rumble_left=rumble_l)
            assert math.isfinite(rec[0][0]) and math.isfinite(rec[0][1])
            assert proc._env_fast == 0.0 and proc._env_slow == 0.0
            assert proc._lpf_left._z1 == 0.0 and proc._lpf_right._z1 == 0.0

            proc._env_fast = 1e-35
            proc._env_slow = 1e-35
            proc.process_to_vcm_stereo([(0.0, 0.0)], rumble_left=rumble_l)
            assert proc._env_fast == 0.0 and proc._env_slow == 0.0

            post = proc.process_to_vcm_stereo(_sine_stereo(256, 80.0, 0.6, -0.6))
            assert all(math.isfinite(lv) and math.isfinite(rv) for lv, rv in post)
            assert any(abs(lv) > 0.01 for lv, _ in post)

    def test_haptics_module_helpers_and_bt_tlv_regression(self) -> None:
        assert _clamp_int16(float("nan")) == 0
        assert _clamp_int16(2.0) == 32767 and _clamp_int16(-2.0) == -32767
        assert _clamp_int8(float("inf")) == 0
        assert _clamp_int8(2.0) == 127 and _clamp_int8(-2.0) == -127
        assert _clamp_unit_sample(float("nan")) == 0.0
        assert _clamp_unit_sample(2.0) == 1.0 and _clamp_unit_sample(-2.0) == -1.0

        with pytest.raises(ValueError):
            RumbleToVcmSynthesizer(sample_rate=True)
        synth = RumbleToVcmSynthesizer()
        assert synth.synthesize(0, 100, 100) == []
        assert synth.synthesize(4, 0, 0) == [(0.0, 0.0)] * 4

        with pytest.raises(ValueError):
            pack_4ch_pcm16([(0.0, 0.0)], [])
        assert pack_4ch_pcm16([], []) == b""
        assert len(pack_4ch_pcm16([(0.5, -0.5)], [(0.2, -0.2)], speaker_passthrough_gain=0.0)) == 8
        assert len(pack_4ch_pcm16([(0.5, -0.5)], [(0.2, -0.2)], speaker_passthrough_gain=0.5)) == 8

        with pytest.raises(ValueError):
            encode_bt_haptics_tlv([(0.0, 0.0)] * 10)
        tlv = encode_bt_haptics_tlv([(0.5, -0.5)] * 512)
        assert len(tlv) == 64

        assert _compute_rms_peak([]) == (0.0, 0.0, 0.0, 0.0)
        rms_l, rms_r, pk_l, pk_r = _compute_rms_peak([(0.5, -0.25), (-0.5, 0.25)])
        assert rms_l == 0.5 and rms_r == 0.25 and pk_l == 0.5 and pk_r == 0.25

        with pytest.raises(ValueError):
            resample_16_to_15([(0.0, 0.0)] * 100)
        assert len(resample_16_to_15([(0.25, -0.25)] * 512)) == 480

    def test_480_frame_latency_benchmark_under_2ms(self) -> None:
        proc = AudioToHapticsProcessor(
            HapticsConfig(
                haptics_mode="transient_center_duck",
                center_duck_strength=0.65,
                transient_boost=0.50,
            )
        )
        chunk = _sine_stereo(480, 90.0, 0.6, -0.4)
        for _ in range(5):
            proc.process_to_vcm_stereo(chunk)
        timings_ms: list[float] = []
        for _ in range(25):
            t0 = time.perf_counter()
            proc.process_to_vcm_stereo(chunk)
            timings_ms.append((time.perf_counter() - t0) * 1000.0)
        median_ms = statistics.median(timings_ms)
        mon = getattr(sys, "monitoring", None)
        cov_active = sys.gettrace() is not None or (
            mon is not None and mon.get_tool(mon.COVERAGE_ID) is not None
        )
        budget_ms = 6.0 if cov_active else 2.0
        assert median_ms < budget_ms, (
            f"480-frame transient_center_duck took {median_ms:.3f} ms (>= {budget_ms:.1f} ms)"
        )
