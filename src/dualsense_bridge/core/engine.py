"""Deep application coordinator uniting transport, arbitration, DSP, recorder & telemetry."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import pathlib
import threading
import time
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from dualsense_bridge.audio.dsp import ClickProofMicDsp, MicDspConfig, MicDspTelemetry
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    encode_bt_haptics_tlv,
)
from dualsense_bridge.audio.live_stream import (
    BtHapticsSink,
    LiveAudioHapticsWorker,
    LiveHapticsStatus,
    LiveSinkMode,
)
from dualsense_bridge.audio.playback import (
    LoopbackCapability,
    decode_base64_audio,
    detect_loopback_capability,
)
from dualsense_bridge.core._hid_async import (
    CoalescedAsyncFlusher,
    discover_and_open_hid_transport,
    read_transport_latest,
)
from dualsense_bridge.core._snapshot import (
    SnapshotOutputCache,
    arbitration_to_dict,
    haptics_config_to_dict,
    input_state_to_dict,
    loopback_to_dict,
    mic_config_to_dict,
    mic_telemetry_to_dict,
    recorder_to_dict,
)
from dualsense_bridge.core.game_detector import GameDetector, GameMetadata
from dualsense_bridge.core.profiles import (
    CommandArbiter,
    PrioritySource,
    ProfileConfigModel,
    ProfileStore,
)
from dualsense_bridge.core.recorder import (
    MAX_REPLAY_CUMULATIVE_SLEEP_S,
    SessionRecorder,
    TriggerRecording,
)
from dualsense_bridge.paths import default_profiles_dir
from dualsense_bridge.protocol.constants import (
    AUDIO_CONTROL2_DEFAULT,
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
)
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect, TriggerSide
from dualsense_bridge.telemetry.models import TelemetryFrame, TelemetrySource
from dualsense_bridge.telemetry.receivers import TelemetryManager
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import Win32HidTransport, enumerate_dualsense_hid_devices

_HOTPLUG_DISCOVERY_INTERVAL_S: float = 1.0
_WAKE_RESYNC_SILENCE_S: float = 3.0

logger = logging.getLogger(__name__)


class DualSenseWorkbenchEngine:
    """Single narrow-interface coordinator owning controller I/O, profiles, DSP, and recorder."""

    def __init__(
        self,
        transport: ControllerTransport,
        *,
        profile_dir: pathlib.Path | None = None,
        game_detector: GameDetector | None = None,
        os_build: int | None = None,
        live_haptics: LiveAudioHapticsWorker | None = None,
        telemetry_manager: TelemetryManager | None = None,
        explicit_mock: bool = False,
    ) -> None:
        self._transport = transport
        self._explicit_mock: bool = explicit_mock
        self._profiles = ProfileStore(profile_dir or default_profiles_dir())
        self._arbiter = CommandArbiter(self._profiles.get("default"))
        self._detector = game_detector or GameDetector()
        self._recorder = SessionRecorder()
        self._haptics = AudioToHapticsProcessor(HapticsConfig())
        self._live_haptics = live_haptics or LiveAudioHapticsWorker(config=self._haptics.config)
        self._telemetry = telemetry_manager or TelemetryManager(
            on_frame=self._handle_telemetry_frame
        )
        self._mic_dsp = ClickProofMicDsp(MicDspConfig())
        self._loopback: LoopbackCapability = detect_loopback_capability(os_build)
        self._init_runtime_state()

    def _init_runtime_state(self) -> None:
        self._latest_input: InputState = InputState()
        self._last_raw_tx: bytes = b""
        self._last_sent_command: OutputCommand | None = None
        self._motors_active = False
        self._tx_count = 0
        self._active_game: GameMetadata | None = None
        self._foreground_exe: str | None = None
        self._auto_profile_enabled = True
        self._force_override_native = False
        self._simulated_connection_mode: ConnectionMode | None = None
        self._direct_hid_yield_games: set[str] = set()
        self._yield_active = False
        self._yield_reason = ""
        self._last_haptic_vcm_rms: tuple[float, float] = (0.0, 0.0)
        self._last_bt_haptics_hex = ""
        self._last_mic_telemetry = MicDspTelemetry(-120.0, -120.0, -30.0, False, 0.0)
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._loop_task: asyncio.Task[None] | None = None
        self._replay_lock = asyncio.Lock()
        self._flush_lock = threading.Lock()
        self._async_flusher = CoalescedAsyncFlusher(self.flush_output)
        self._discovery_interval_s = _HOTPLUG_DISCOVERY_INTERVAL_S
        self._last_discovery_monotonic = time.monotonic()
        self._wake_resync_silence_s = _WAKE_RESYNC_SILENCE_S
        self._last_input_rx_monotonic: float | None = None
        self._was_connected = self._transport.is_connected
        self._snapshot_cache = SnapshotOutputCache()
        self._loopback_dict = loopback_to_dict(self._loopback)
        self._haptics_cfg_dict = haptics_config_to_dict(self._haptics.config)
        self._mic_cfg_dict = mic_config_to_dict(self._mic_dsp.config)
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_mock(self) -> bool:
        return isinstance(self._transport, MockDualSenseTransport)

    @property
    def effective_connection_mode(self) -> ConnectionMode:
        """Return effective connection mode ('usb', 'bluetooth', or 'mock')."""
        mode = self._transport.device_info.connection_mode
        if mode != "mock":
            return mode
        return self._simulated_connection_mode or "mock"

    @property
    def is_yielding_hid(self) -> bool:
        """Return True when HID & 4-ch WASAPI are yielded to a native game or direct-HID mod."""
        return self._yield_active

    async def start(self, poll_hz: float = 30.0) -> None:
        """Open transport if needed and begin periodic polling + arbitration loop."""
        if not self._transport.is_connected:
            self._transport.open()
        self._was_connected = self._transport.is_connected
        self._running = True
        self._flush_output_safe(note="start")
        if self._loop_task is None or self._loop_task.done():
            self._loop_task = asyncio.create_task(self._run_loop(1.0 / max(1.0, poll_hz)))

    async def stop(self) -> None:
        """Stop background tasks, live haptics, telemetry, and controller transport cleanly."""
        self._running = False
        self._live_haptics.stop()
        await self._telemetry.stop()
        if self._loop_task is not None and not self._loop_task.done():
            self._loop_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._loop_task
        await self._async_flusher.cancel_all()
        self._transport.close()
        self._was_connected = False

    def _notify_live_haptics_transport(self) -> None:
        reconfig = getattr(self._live_haptics, "reconfigure_transport", None)
        if not callable(reconfig):
            return
        bt_sink: BtHapticsSink | None = (
            self._transport
            if self._transport.is_connected and isinstance(self._transport, BtHapticsSink)
            else None
        )
        reconfig(
            connection_mode=self.effective_connection_mode,
            bt_sink=bt_sink,
            connected=self._transport.is_connected,
        )

    def _swap_transport(self, new_transport: ControllerTransport) -> ControllerTransport:
        with self._flush_lock:
            old_transport = self._transport
            self._transport = new_transport
            self._last_sent_command = None
            self._snapshot_cache.invalidate_device()
        return old_transport

    async def _try_hotplug_reconnect(self) -> bool:
        try:
            new_tx = await asyncio.to_thread(
                discover_and_open_hid_transport,
                enumerate_dualsense_hid_devices,
                Win32HidTransport,
            )
        except OSError as exc:
            logger.debug("Hot-plug HID discovery failed: %s", exc)
            return False
        if new_tx is None:
            return False
        if not self._running:
            with contextlib.suppress(OSError):
                await asyncio.to_thread(new_tx.close)
            return False
        old_tx = self._swap_transport(new_tx)
        with contextlib.suppress(OSError):
            await asyncio.to_thread(old_tx.close)
        self._was_connected = self._transport.is_connected
        self._last_input_rx_monotonic = time.monotonic()
        self._apply_yield_and_game_layer(self._active_game, now=None)
        self._notify_live_haptics_transport()
        if (
            self._live_haptics.get_status().running
            and self.effective_connection_mode == "usb"
            and not self._yield_active
        ):
            await asyncio.to_thread(self._mute_usb_speaker_for_haptics)
        await self._flush_output_async_safe(note="reconnect_resync")
        info = self._transport.device_info
        logger.info("Hot-plug connected DualSense (%s, pid=0x%04X)", info.connection_mode, info.pid)
        return True

    async def _poll_physical_input(self) -> None:
        if self.is_mock or not self._transport.is_connected:
            return
        inp = await asyncio.to_thread(read_transport_latest, self._transport, 4)
        if inp is None:
            return
        now_rx = time.monotonic()
        prev_rx = self._last_input_rx_monotonic
        self._last_input_rx_monotonic = now_rx
        self._latest_input = inp
        if (
            prev_rx is not None
            and (now_rx - prev_rx) >= self._wake_resync_silence_s
            and not self._yield_active
        ):
            self._last_sent_command = None
            await self._flush_output_async_safe(note="wake_resync")

    async def _maybe_handle_hotplug(self) -> None:
        connected = self._transport.is_connected
        if self._was_connected and not connected:
            self._was_connected = False
            self._last_sent_command = None
            self._notify_live_haptics_transport()
        if self._explicit_mock or (connected and not self.is_mock):
            return
        now_mono = time.monotonic()
        if now_mono - self._last_discovery_monotonic >= self._discovery_interval_s:
            self._last_discovery_monotonic = now_mono
            await self._try_hotplug_reconnect()

    async def _run_loop(self, interval_s: float) -> None:
        detect_counter = 0
        while self._running:
            try:
                await self._maybe_handle_hotplug()
                await self._poll_physical_input()
                needs_flush = self._sync_arbiter_step(
                    poll_game=(detect_counter % 15 == 0),
                    read_transport=self.is_mock,
                )
                if needs_flush:
                    await self._flush_output_async_safe(note="arbiter_sync")
                if self._subscribers:
                    self._broadcast(self.get_snapshot())
            except OSError as exc:
                logger.warning("HID poll/tick I/O error: %s", exc)
            detect_counter += 1
            await asyncio.sleep(interval_s)

    def _compute_yield_decision(self, game: GameMetadata | None) -> tuple[bool, str]:
        if game is None or self._force_override_native:
            return False, ""
        if (
            game.passthrough_mode == "direct_hid_mod_yield"
            or game.game_id in self._direct_hid_yield_games
        ):
            return True, "direct_hid_mod_yield"
        if (
            game.passthrough_mode == "native_usb_yield" or game.native_dualsense_usb
        ) and self.effective_connection_mode == "usb":
            return True, "native_usb_yield"
        return False, ""

    def _mute_usb_speaker_for_haptics(self) -> None:
        if self.effective_connection_mode != "usb" or self._yield_active:
            return
        mute_cmd = OutputCommand(
            speaker_volume=0,
            audio_control=AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
            audio_control2=AUDIO_CONTROL2_DEFAULT,
            preserve_audio_haptics=True,
        )
        try:
            self._transport.send_output(mute_cmd)
        except (OSError, RuntimeError) as exc:
            logger.debug("USB speaker mute command skipped: %s", exc)

    def _apply_yield_and_game_layer(self, game: GameMetadata | None, *, now: float | None) -> bool:
        was_yielding = self._yield_active
        should_yield, reason = self._compute_yield_decision(game)
        yield_changed = should_yield != self._yield_active or reason != self._yield_reason
        self._yield_active = should_yield
        self._yield_reason = reason
        if yield_changed:
            if was_yielding and not should_yield and self._live_haptics.get_status().running:
                self._mute_usb_speaker_for_haptics()
            self._live_haptics.set_paused(should_yield, reason=reason)
        if should_yield:
            self._arbiter.clear_layer("GAME_PROFILE")
            return yield_changed
        if game is not None:
            try:
                profile = self._profiles.get(game.profile_id)
                self._arbiter.set_layer(
                    "GAME_PROFILE", profile.to_output_command(), label=profile.id, now=now
                )
            except (KeyError, ValueError) as exc:
                logger.debug(
                    "Clearing GAME_PROFILE layer for %s (invalid profile %r): %s",
                    game.game_id, game.profile_id, exc,
                )
                self._arbiter.clear_layer("GAME_PROFILE")
        else:
            self._arbiter.clear_layer("GAME_PROFILE")
        return True

    def _sync_foreground_game(self, *, now: float | None) -> bool:
        exe, game = self._detector.detect_active_game()
        self._foreground_exe = exe
        should_yield, reason = self._compute_yield_decision(game)
        if (
            game == self._active_game
            and should_yield == self._yield_active
            and reason == self._yield_reason
        ):
            return False
        if game != self._active_game and (game is None or game.passthrough_mode != "telemetry"):
            self._arbiter.clear_layer("TELEMETRY")
        self._active_game = game
        return self._apply_yield_and_game_layer(game, now=now)

    def set_connection_policy(
        self,
        *,
        force_override_native: bool | None = None,
        simulated_connection_mode: ConnectionMode | None = None,
        direct_hid_yield_games: Sequence[str] | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Configure native-game yield override, direct-HID mod games, or Mock USB/BT mode."""
        if force_override_native is not None:
            self._force_override_native = force_override_native
        if direct_hid_yield_games is not None:
            self._direct_hid_yield_games = {g.strip() for g in direct_hid_yield_games if g.strip()}
        mode_changed = False
        if simulated_connection_mode is not None and isinstance(
            self._transport, MockDualSenseTransport
        ):
            self._simulated_connection_mode = simulated_connection_mode
            if simulated_connection_mode in ("usb", "bluetooth"):
                self._transport.set_wire_mode(simulated_connection_mode)
            mode_changed = True
        self._apply_yield_and_game_layer(self._active_game, now=now)
        if mode_changed:
            self._notify_live_haptics_transport()
        if not self._yield_active:
            self._flush_output_safe(now=now, note="connection_policy")
        return self.get_snapshot(now=now)["arbitration"]  # type: ignore[no-any-return]

    def toggle_direct_hid_yield_game(self, game_id: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable Direct-HID mod yield for a game ID and return updated snapshot."""
        cleaned = game_id.strip()
        if cleaned:
            if enabled:
                self._direct_hid_yield_games.add(cleaned)
            else:
                self._direct_hid_yield_games.discard(cleaned)
        self._apply_yield_and_game_layer(self._active_game, now=None)
        if not self._yield_active:
            self._flush_output_safe(note="toggle_direct_hid_yield")
        return self.get_snapshot()

    def _sync_arbiter_step(
        self, *, now: float | None = None, poll_game: bool = True, read_transport: bool = True
    ) -> bool:
        if read_transport:
            inp = read_transport_latest(self._transport, 4)
            if inp is not None:
                self._latest_input = inp
        changed = (
            self._sync_foreground_game(now=now)
            if (poll_game and self._auto_profile_enabled)
            else False
        )
        resolved = self._arbiter.resolve(now=now)
        return changed or (
            self._last_sent_command is not None and resolved.command != self._last_sent_command
        )

    def tick(
        self, *, now: float | None = None, poll_game: bool = True, read_transport: bool = True
    ) -> dict[str, Any]:
        """Execute one deterministic poll + game detection + TTL expiry sync + broadcast step."""
        if self._sync_arbiter_step(now=now, poll_game=poll_game, read_transport=read_transport):
            self._flush_output_safe(now=now, note="arbiter_sync")
        snapshot = self.get_snapshot(now=now)
        self._broadcast(snapshot)
        return snapshot

    def _flush_output_safe(self, *, now: float | None = None, note: str = "") -> bytes:
        try:
            return self.flush_output(now=now, note=note)
        except (OSError, RuntimeError) as exc:
            logger.debug("Flush (%s) skipped: %s", note or "output", exc)
            return b""

    async def _flush_output_async_safe(self, *, now: float | None = None, note: str = "") -> bytes:
        try:
            return await self.flush_output_async(now=now, note=note)
        except (OSError, RuntimeError) as exc:
            logger.debug("Async flush (%s) skipped: %s", note or "output", exc)
            return b""

    def flush_output(self, *, now: float | None = None, note: str = "") -> bytes:
        """Resolve arbitration layers, send wire report (unless yielded), and record."""
        if self._yield_active:
            # CRITICAL: Never send HID output writes while yielding to native game or direct-HID mod
            return b""
        with self._flush_lock:
            if self._yield_active:
                return b""
            resolved = self._arbiter.resolve(now=now)
            wire_cmd = resolved.command
            if (
                self._motors_active
                and wire_cmd.motor_left == 0
                and wire_cmd.motor_right == 0
                and not wire_cmd.enable_rumble
            ):
                # One-shot stop-motor report so hardware actually halts rumble on clear/TTL expiry
                wire_cmd = replace(wire_cmd, enable_rumble=True)
            raw = self._transport.send_output(wire_cmd)
            self._last_raw_tx = raw
            self._last_sent_command = resolved.command
            self._motors_active = wire_cmd.motor_left > 0 or wire_cmd.motor_right > 0
            self._tx_count += 1
            if self._recorder.is_recording:
                self._recorder.capture(wire_cmd, note=note or resolved.active_source, now=now)
            return raw

    async def flush_output_async(self, *, now: float | None = None, note: str = "") -> bytes:
        """Non-blocking single-slot coalesced HID flush (zero thread overhead in Mock mode)."""
        if self._yield_active:
            return b""
        if self.is_mock:
            return self.flush_output(now=now, note=note)
        return await self._async_flusher.flush(now=now, note=note)

    def _schedule_bg_flush(self, *, note: str) -> None:
        if self._yield_active:
            return
        if self.is_mock or not self._async_flusher.schedule_background(note=note):
            self._flush_output_safe(note=note)

    def apply_trigger(
        self,
        side: TriggerSide,
        effect: TriggerEffect,
        *,
        source: PrioritySource = "MANUAL_LAB",
        ttl_seconds: float | None = None,
        now: float | None = None,
    ) -> bytes:
        """Validate and apply an adaptive trigger effect on the specified arbitration layer."""
        effect.encode()  # Enforce opcode firewall before updating state
        patch = (
            OutputCommand(left_trigger=effect)
            if side == "left"
            else OutputCommand(right_trigger=effect)
        )
        self._arbiter.update_layer(source, patch, ttl_seconds=ttl_seconds, now=now)
        return self.flush_output(now=now, note=f"{side}:{effect.mode}")

    def apply_manual_command(
        self, command: OutputCommand, *, label: str = "manual_lab", now: float | None = None
    ) -> bytes:
        """Apply a manual Trigger Lab / RGB / rumble command."""
        self._arbiter.update_layer("MANUAL_LAB", command, label=label, now=now)
        return self.flush_output(now=now, note=label)

    def clear_manual_override(self, *, now: float | None = None) -> bytes:
        """Clear manual Trigger Lab overrides so active profile takes over."""
        self._arbiter.clear_layer("MANUAL_LAB")
        return self.flush_output(now=now, note="clear_manual")

    def apply_mod_command(
        self,
        command: OutputCommand,
        *,
        ttl_seconds: float = 5.0,
        label: str = "dsx_udp",
        now: float | None = None,
    ) -> bytes:
        """Apply a high-priority MOD_UDP override (e.g., from DSX UDP 6969)."""
        self._arbiter.update_layer(
            "MOD_UDP", command, label=label, ttl_seconds=ttl_seconds, now=now
        )
        return self.flush_output(now=now, note=label)

    def reset_mod_override(self, *, now: float | None = None) -> bytes:
        """Clear MOD_UDP override immediately (DSX Instruction Type 7)."""
        self._arbiter.clear_layer("MOD_UDP")
        return self.flush_output(now=now, note="dsx_reset")

    def select_profile(self, profile_id: str, *, now: float | None = None) -> ProfileConfigModel:
        """Set the active DEFAULT profile and clear manual overrides."""
        profile = self._profiles.get(profile_id)
        self._arbiter.set_layer("DEFAULT", profile.to_output_command(), label=profile.id, now=now)
        self._arbiter.clear_layer("MANUAL_LAB")
        self.flush_output(now=now, note=f"profile:{profile.id}")
        return profile

    def save_custom_profile(self, profile: ProfileConfigModel) -> ProfileConfigModel:
        return self._profiles.save(profile)

    def list_profiles(self) -> list[ProfileConfigModel]:
        return self._profiles.list_profiles()

    def set_auto_profile_enabled(self, enabled: bool) -> None:
        self._auto_profile_enabled = enabled
        if not enabled:
            self._arbiter.clear_layer("GAME_PROFILE")
            self._active_game = None
            if self._yield_active:
                self._yield_active = False
                self._yield_reason = ""
                if self._live_haptics.get_status().running:
                    self._mute_usb_speaker_for_haptics()
                self._live_haptics.set_paused(False, reason="")
            self._flush_output_safe(note="auto_profile_disabled")

    def update_haptics_config(self, config: HapticsConfig) -> HapticsConfig:
        self._haptics = AudioToHapticsProcessor(config)
        self._haptics_cfg_dict = haptics_config_to_dict(config)
        self._live_haptics.update_config(config)
        return config

    def start_live_haptics(self, sink_mode: LiveSinkMode = "auto") -> LiveHapticsStatus:
        """Start dual-mode live Audio-to-Haptics (USB 4-ch WASAPI, BT 0x32 TLV, or Mock)."""
        if sink_mode in ("auto", "usb_4ch"):
            self._mute_usb_speaker_for_haptics()
        bt_sink: BtHapticsSink | None = (
            self._transport if isinstance(self._transport, BtHapticsSink) else None
        )
        self._live_haptics.set_paused(self._yield_active, reason=self._yield_reason)
        return self._live_haptics.start(
            sink_mode=sink_mode,
            connection_mode=self.effective_connection_mode,
            bt_sink=bt_sink,
        )

    def stop_live_haptics(self) -> LiveHapticsStatus:
        """Stop live Audio-to-Haptics worker cleanly."""
        return self._live_haptics.stop()

    def get_live_haptics_status(self) -> LiveHapticsStatus:
        return self._live_haptics.get_status()

    def _handle_telemetry_frame(self, frame: TelemetryFrame, cmd: OutputCommand) -> None:
        label = (
            f"telemetry:{frame.source}" if frame.is_race_on else f"telemetry:{frame.source}:paused"
        )
        # Hold explicit 'off' triggers while paused so non-repeating pause sources
        # never fall back to heavy racing_sim profile; cleared on stop/resume/game switch.
        self._arbiter.set_layer(
            "TELEMETRY", cmd, label=label, ttl_seconds=(1.5 if frame.is_race_on else None)
        )
        resolved = self._arbiter.resolve()
        stop_motor_needed = (
            self._motors_active
            and resolved.command.motor_left == 0
            and resolved.command.motor_right == 0
            and not resolved.command.enable_rumble
        )
        if (
            self._last_sent_command is not None
            and resolved.command == self._last_sent_command
            and not stop_motor_needed
        ):
            return
        self._schedule_bg_flush(note=label)

    async def start_telemetry(self) -> dict[str, Any]:
        """Start Forza / F1 / AC / AC EVO / BeamNG telemetry receivers."""
        return await self._telemetry.start()

    async def stop_telemetry(self) -> dict[str, Any]:
        """Stop racing telemetry receivers and release TELEMETRY trigger layer."""
        await self._telemetry.stop()
        self._arbiter.clear_layer("TELEMETRY")
        await self._flush_output_async_safe(note="telemetry_stop")
        return self._telemetry.get_status()

    def simulate_telemetry(
        self, source: TelemetrySource = "forza", **kwargs: Any
    ) -> dict[str, Any]:
        """Inject a simulated racing telemetry frame into the engine."""
        frame, _cmd = self._telemetry.simulate_frame(source, **kwargs)
        return {"frame": frame.to_dict(), "status": self._telemetry.get_status()}

    def get_telemetry_status(self) -> dict[str, Any]:
        return self._telemetry.get_status()

    def update_mic_dsp_config(self, config: MicDspConfig) -> MicDspConfig:
        self._mic_dsp = ClickProofMicDsp(config)
        self._mic_cfg_dict = mic_config_to_dict(config)
        return config

    def process_base64_haptic_audio(self, b64_payload: str) -> dict[str, Any]:
        """Decode base64 WAV/PCM (DSX Type 10) and run through 4-ch 0x0033 + BT TLV pipeline."""
        decoded = decode_base64_audio(b64_payload)
        return self.run_haptics_pipeline(decoded.stereo_frames)

    def run_haptics_pipeline(
        self,
        stereo_frames: Sequence[tuple[float, float]],
        *,
        rumble_left: int = 0,
        rumble_right: int = 0,
    ) -> dict[str, Any]:
        """Run stereo frames + rumble through 4-ch PCM & BT 3kHz TLV in one pass."""
        frames = list(stereo_frames) if stereo_frames else [(0.0, 0.0)] * 512
        vcm, pcm_4ch = self._haptics.process_to_vcm_and_4ch_pcm16(
            frames, rumble_left=rumble_left, rumble_right=rumble_right
        )
        rms_l = math.sqrt(sum(s[0] * s[0] for s in vcm) / max(1, len(vcm)))
        rms_r = math.sqrt(sum(s[1] * s[1] for s in vcm) / max(1, len(vcm)))
        self._last_haptic_vcm_rms = (round(rms_l, 4), round(rms_r, 4))

        bt_tlv_hex = ""
        if len(vcm) >= 512:
            bt_tlv = encode_bt_haptics_tlv(vcm[:512])
            bt_tlv_hex = bt_tlv.hex()
            self._last_bt_haptics_hex = bt_tlv_hex

        return {
            "frames_processed": len(frames),
            "pcm_4ch_bytes": len(pcm_4ch),
            "vcm_rms_left": self._last_haptic_vcm_rms[0],
            "vcm_rms_right": self._last_haptic_vcm_rms[1],
            "bt_tlv_0x12_hex": bt_tlv_hex,
            "loopback_mode": self._loopback.mode,
        }

    def run_mic_dsp_test(self, samples: Sequence[float]) -> dict[str, Any]:
        """Process mono 48kHz samples through Click-Proof Mic DSP and report telemetry."""
        out, telemetry = self._mic_dsp.process(samples)
        self._last_mic_telemetry = telemetry
        return {
            "telemetry": mic_telemetry_to_dict(telemetry),
            "lookahead_samples": self._mic_dsp.lookahead_samples,
            "sample_count": len(out),
            "preview": [round(s, 4) for s in out[:64]],
        }

    def start_recording(self, name: str = "trigger_session") -> dict[str, Any]:
        self._recorder.start(name)
        resolved = self._arbiter.resolve()
        self._recorder.capture(resolved.command, note="start")
        return {"recording": True, "name": name}

    def stop_recording(self) -> TriggerRecording:
        return self._recorder.stop()

    def load_recording(self, recording: TriggerRecording) -> TriggerRecording:
        return self._recorder.load(recording)

    def get_last_recording(self) -> TriggerRecording | None:
        return self._recorder.last_recording

    async def replay_recording(self, *, speed: float = 1.0) -> int:
        """Replay the last captured/loaded TriggerRecording into MANUAL_LAB (serialized)."""
        rec = self._recorder.last_recording
        if rec is None or not rec.frames:
            return 0
        safe_speed = speed if math.isfinite(speed) else 1.0
        clamped_speed = max(0.1, min(10.0, safe_speed))
        total_sleep_s = rec.duration_ms / 1000.0 / clamped_speed
        if total_sleep_s > MAX_REPLAY_CUMULATIVE_SLEEP_S:
            raise ValueError(
                f"Replay duration ({total_sleep_s:.1f}s) exceeds cap "
                f"({MAX_REPLAY_CUMULATIVE_SLEEP_S:.0f}s); increase replay speed"
            )
        async with self._replay_lock:
            prev_ms = 0
            played = 0
            label = f"replay:{rec.name}"
            for frame in rec.frames:
                delta_s = max(0.0, (frame.offset_ms - prev_ms) / 1000.0) / clamped_speed
                if delta_s > 0:
                    await asyncio.sleep(delta_s)
                prev_ms = frame.offset_ms
                self._arbiter.update_layer("MANUAL_LAB", frame.to_output_command(), label=label)
                await self.flush_output_async(note=label)
                played += 1
            return played

    def set_mock_input(self, **kwargs: Any) -> InputState:
        """Update simulated input controls when running on MockDualSenseTransport."""
        if not isinstance(self._transport, MockDualSenseTransport):
            raise RuntimeError("Simulated input controls are only available in Mock mode")
        updated = self._transport.set_simulated_input(**kwargs)
        self._latest_input = updated
        return updated

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=16)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    def _broadcast(self, snapshot: dict[str, Any]) -> None:
        for queue in list(self._subscribers):
            if queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(snapshot)

    @property
    def game_catalog(self) -> tuple[GameMetadata, ...]:
        """Return the currently active game detection catalog."""
        return self._detector.catalog

    def reload_game_catalog(self, catalog: tuple[GameMetadata, ...]) -> None:
        """Hot-reload the active game catalog without restarting the engine."""
        self._detector.update_catalog(catalog)

    def get_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        """Produce a complete immutable JSON-serializable state snapshot."""
        resolved = self._arbiter.resolve(now=now)
        cache = self._snapshot_cache
        return {
            "timestamp": round(time.time(), 3),
            "device": cache.serialize_device(self._transport.device_info),
            "connected": self._transport.is_connected,
            "is_mock": self.is_mock,
            "input": input_state_to_dict(self._latest_input),
            "arbitration": arbitration_to_dict(
                resolved,
                auto_profile_enabled=self._auto_profile_enabled,
                foreground_exe=self._foreground_exe,
                active_game=self._active_game,
                connection_mode=self.effective_connection_mode,
                yield_active=self._yield_active,
                yield_reason=self._yield_reason,
                force_override_native=self._force_override_native,
                direct_hid_yield_games=self._direct_hid_yield_games,
            ),
            "output": cache.serialize_output(
                resolved.command, tx_count=self._tx_count, last_raw_tx=self._last_raw_tx
            ),
            "audio": {
                "loopback": dict(self._loopback_dict),
                "haptics_config": dict(self._haptics_cfg_dict),
                "vcm_rms": list(self._last_haptic_vcm_rms),
                "last_bt_tlv_0x12_hex": self._last_bt_haptics_hex,
                "live_haptics": cache.serialize_live_haptics(self._live_haptics.get_status()),
                "mic_dsp_config": dict(self._mic_cfg_dict),
                "mic_telemetry": mic_telemetry_to_dict(self._last_mic_telemetry),
            },
            "telemetry": self._telemetry.get_status(),
            "recorder": recorder_to_dict(self._recorder),
        }
