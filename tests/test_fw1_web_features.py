"""Hard-oracle E2E tests for Feature Wave 1 Track 3: Web REST, Trigger UI, A2T, F1, F8 & Overlay."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import zlib
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio.channel_test import VALID_CHANNEL_TEST_TARGETS
from dualsense_bridge.audio.live_stream import UsbRenderSink
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector
from dualsense_bridge.core.profiles import ProfileConfigModel, TriggerConfigModel
from dualsense_bridge.core.recipes import (
    RECIPE_PREFIX,
    RECIPE_V2_PREFIX,
    encode_triggers_recipe,
)
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.protocol.constants import (
    USB_AUDIO_SAMPLE_RATE,
    LedBrightness,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER, MAX_JSON_BODY_BYTES
from dualsense_bridge.web.routes_features import (
    AudioTriggerPatchRequest,
    AudioTriggerTestRequest,
    ChannelTestRequest,
    ExportRecipeRequest,
    ImportRecipeRequest,
)
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
WEB_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web"
STATIC_DIR = WEB_DIR / "static"

NEW_POST_ROUTES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("/api/profiles/export-recipe", {"profile_id": "default"}),
    ("/api/profiles/import-recipe", {"code": "DSB1:invalid"}),
    ("/api/audio/channel-test", {"target": "vcm_left"}),
    ("/api/audio-trigger", {"enabled": False}),
    ("/api/audio-trigger/test", {"rms": 0.5, "peak": 0.8}),
)


@dataclass(frozen=True)
class _StaticProbe:
    exe: str | None

    def get_foreground_exe(self) -> str | None:
        return self.exe


@dataclass(frozen=True)
class _FakeFormat:
    sample_rate: int = USB_AUDIO_SAMPLE_RATE


class _FakeUsbSink:
    """In-memory UsbRenderSink double verifying isolated speaker vs VCM test bursts."""

    def __init__(self) -> None:
        self.render_format = _FakeFormat()
        self.open_count = 0
        self.close_count = 0
        self.stereo_frames: list[tuple[float, float]] = []
        self.vcm_frames: list[tuple[float, float]] = []
        self.speaker_gains: list[float] = []

    @property
    def endpoint_name(self) -> str:
        return "DualSense 4-ch Fake Test Sink"

    def open(self) -> None:
        self.open_count += 1

    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        n = min(len(stereo_frames), len(vcm_frames))
        self.stereo_frames.extend(stereo_frames[:n])
        self.vcm_frames.extend(vcm_frames[:n])
        self.speaker_gains.append(speaker_gain)
        return n

    def close(self) -> None:
        self.close_count += 1


def _frame_raw_recipe(raw_json: bytes) -> str:
    crc = zlib.crc32(raw_json) & 0xFFFFFFFF
    blob = struct.pack(">I", crc) + zlib.compress(raw_json, level=9)
    return RECIPE_PREFIX + base64.urlsafe_b64encode(blob).rstrip(b"=").decode("ascii")


def _parse_csp(header: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for item in header.split(";"):
        parts = item.strip().split()
        if parts:
            out[parts[0].lower()] = parts[1:]
    return out


def _assert_strict_csp(headers: Any) -> None:
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "no-referrer"
    csp = headers.get("Content-Security-Policy", "")
    assert "unsafe-inline" not in csp.lower()
    assert "unsafe-eval" not in csp.lower()
    dirs = _parse_csp(csp)
    assert dirs.get("default-src") == ["'self'"]
    assert dirs.get("script-src") == ["'self'"]
    assert dirs.get("style-src") == ["'self'"]
    assert dirs.get("frame-ancestors") == ["'none'"]


@contextlib.asynccontextmanager
async def _open_server(
    tmp_path: pathlib.Path,
    *,
    usb_render_factory: Callable[[], UsbRenderSink] | None = None,
    game_exe: str | None = None,
    simulated_mode: str | None = None,
) -> AsyncIterator[tuple[TestClient[Any, Any], DualSenseWorkbenchEngine, MockDualSenseTransport]]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    det = GameDetector(probe=_StaticProbe(game_exe)) if game_exe is not None else None
    engine = DualSenseWorkbenchEngine(
        mock,
        profile_dir=tmp_path / "profiles",
        game_detector=det,
        os_build=19045,
        usb_render_factory=usb_render_factory,
    )
    if simulated_mode in ("usb", "bluetooth", "mock"):
        engine.set_connection_policy(simulated_connection_mode=simulated_mode)  # type: ignore[arg-type]
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "mods")
    inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")
    app = create_web_app(engine, None, mod_catalog=cat, mod_downloader=dl, mod_installer=inst)
    async with TestClient(TestServer(app)) as client:
        try:
            yield client, engine, mock
        finally:
            await engine.stop()


async def _csrf_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    body = await resp.json()
    return {
        CSRF_TOKEN_HEADER: str(body["data"]["csrf_token"]),
        "Content-Type": "application/json",
    }


# ---------------------------------------------------------------------------
# 1. CSRF (403), Content-Type (415), Non-Object / Malformed (400), 512KiB (413)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_new_post_routes_enforce_csrf_content_type_and_body_guards(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_server(tmp_path) as (client, _eng, _mock):
            headers = await _csrf_headers(client)
            csrf_only = {CSRF_TOKEN_HEADER: headers[CSRF_TOKEN_HEADER]}

            for route, payload in NEW_POST_ROUTES:
                r_csrf = await client.post(route, json=payload)
                assert r_csrf.status == 403, f"Missing CSRF must be 403 on {route}"
                _assert_strict_csp(r_csrf.headers)

                r_ct = await client.post(
                    route,
                    data=json.dumps(payload),
                    headers={**csrf_only, "Content-Type": "text/plain"},
                )
                assert r_ct.status == 415, f"Non-JSON Content-Type must be 415 on {route}"

                r_arr = await client.post(route, data="[1,2,3]", headers=headers)
                assert r_arr.status == 400, f"JSON array must be 400 on {route}"

                r_bad = await client.post(route, data="{bad-json", headers=headers)
                assert r_bad.status == 400, f"Malformed JSON must be 400 on {route}"

            oversized = '{"x":"' + ("A" * (MAX_JSON_BODY_BYTES + 128)) + '"}'
            r_big = await client.post(
                "/api/profiles/import-recipe", data=oversized, headers=headers
            )
            assert r_big.status == 413

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. DSB1: Export & Import Recipes (round-trip, save, apply, mixer, adversarial)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_recipe_export_import_roundtrip_save_and_apply_with_mixer(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_server(tmp_path) as (client, engine, mock):
            headers = await _csrf_headers(client)

            # Export built-in profile
            r_exp = await client.post(
                "/api/profiles/export-recipe", json={"profile_id": "fps_shooter"}, headers=headers
            )
            assert r_exp.status == 200
            exp_data = (await r_exp.json())["data"]
            assert exp_data["code"].startswith(RECIPE_V2_PREFIX)
            assert exp_data["length"] == len(exp_data["code"])

            # Export inline triggers with full metadata & HW mixer extras
            inline_req = {
                "left_trigger": {"mode": "feedback", "zones": [0, 1, 2, 3, 4, 5, 6, 7, 8, 8]},
                "right_trigger": {
                    "mode": "weapon",
                    "position": 2,
                    "end_position": 6,
                    "strength": 7,
                },
                "name": "Pro Rally + Mixer",
                "description": "Custom shared recipe",
                "lightbar_rgb": [16, 185, 129],
                "player_leds": 10,
                "mute_led": 2,
                "preserve_audio_haptics": False,
                "extras": {
                    "speaker_volume": 120,
                    "headphone_volume": 95,
                    "mic_volume": 42,
                    "audio_control": 32,
                    "audio_control2": 1,
                    "led_brightness": 0,
                    "motor_power_reduction": 18,
                },
            }
            r_in = await client.post(
                "/api/profiles/export-recipe", json=inline_req, headers=headers
            )
            assert r_in.status == 200
            code = (await r_in.json())["data"]["code"]

            # Minimal inline export (optional fields omitted or explicit None)
            r_min = await client.post(
                "/api/profiles/export-recipe",
                json={
                    "left_trigger": {"mode": "off", "zones": None},
                    "right_trigger": {"mode": "off"},
                    "name": None,
                    "lightbar_rgb": None,
                    "player_leds": None,
                    "preserve_audio_haptics": None,
                    "extras": None,
                },
                headers=headers,
            )
            assert r_min.status == 200
            min_code = (await r_min.json())["data"]["code"]

            # Decode only (apply_now=False, explicit None optional text fields)
            r_dec = await client.post(
                "/api/profiles/import-recipe",
                json={"code": code, "name": None, "description": None, "apply_now": False},
                headers=headers,
            )
            assert r_dec.status == 200
            dec_data = (await r_dec.json())["data"]
            assert dec_data["applied"] is False
            assert dec_data["saved_profile"] is None
            assert dec_data["recipe"]["name"] == "Pro Rally + Mixer"
            assert dec_data["recipe"]["extras"]["speaker_volume"] == 120
            assert dec_data["recipe"]["extras"]["led_brightness"] == 0

            # Put a LOW led_brightness profile on DEFAULT, then apply recipe WITH led_brightness=0
            low_prof = ProfileConfigModel(id="dim_base", name="Dim", led_brightness=2)
            engine.save_custom_profile(low_prof)
            engine.select_profile("dim_base")
            assert engine.get_snapshot()["output"]["led_brightness"] == 2

            # Apply min_code WITHOUT led_brightness -> preserves lower layer's LOW (2)
            r_keep = await client.post(
                "/api/profiles/import-recipe",
                json={"code": min_code, "apply_now": True},
                headers=headers,
            )
            assert r_keep.status == 200
            assert engine.get_snapshot()["output"]["led_brightness"] == 2

            # Save + apply code WITH led_brightness=0 -> overrides back to HIGH (0) + saves profile
            before_tx = len(mock.sent_reports)
            r_save = await client.post(
                "/api/profiles/import-recipe",
                json={
                    "code": code,
                    "save_as_profile_id": "shared_rally_v1",
                    "name": "Saved Rally",
                    "description": "Persisted via REST",
                    "apply_now": True,
                },
                headers=headers,
            )
            assert r_save.status == 200
            save_data = (await r_save.json())["data"]
            assert save_data["applied"] is True
            assert save_data["saved_profile"]["id"] == "shared_rally_v1"
            assert save_data["saved_profile"]["name"] == "Saved Rally"
            snap = engine.get_snapshot()
            assert snap["arbitration"]["label"] == "recipe:Saved Rally"
            snap_out = snap["output"]
            assert snap_out["led_brightness"] == 0
            assert snap_out["speaker_volume"] == 120
            assert snap_out["headphone_volume"] == 95
            assert snap_out["mic_volume"] == 42
            assert snap_out["audio_control"] == 32
            assert snap_out["audio_control2"] == 1
            assert snap_out["motor_power_reduction"] == 18
            assert len(mock.sent_reports) > before_tx
            wire = mock.sent_reports[-1].raw_bytes
            assert wire[0] == 0x02
            assert wire[5] == 95  # headphone_volume
            assert wire[6] == 120  # speaker_volume
            assert wire[7] == 42  # mic_volume
            assert wire[8] == 32  # audio_control
            assert wire[11] == 0x25  # right_trigger weapon opcode
            assert wire[22] == 0x21  # left_trigger feedback opcode
            assert wire[37] == 18  # motor_power_reduction
            assert wire[38] == 1  # audio_control2
            assert wire[43] == 0  # led_brightness HIGH

            # Verify saved profile is now exportable by profile_id
            r_reexp = await client.post(
                "/api/profiles/export-recipe",
                json={"profile_id": "shared_rally_v1"},
                headers=headers,
            )
            assert r_reexp.status == 200

    asyncio.run(_run())


@pytest.mark.e2e
def test_recipe_endpoints_reject_invalid_bool_zipbomb_opcode_and_oserror(
    tmp_path: pathlib.Path,
) -> None:
    @allow_mock("WAIVER-013")
    async def _run() -> None:
        async with _open_server(tmp_path) as (client, engine, _mock):
            headers = await _csrf_headers(client)

            # 404 unknown profile_id; 400 invalid profile_id
            r_404 = await client.post(
                "/api/profiles/export-recipe",
                json={"profile_id": "does_not_exist"},
                headers=headers,
            )
            assert r_404.status == 404
            for bad_pid in ("../evil", "CON", ""):
                r_bad_id = await client.post(
                    "/api/profiles/export-recipe", json={"profile_id": bad_pid}, headers=headers
                )
                assert r_bad_id.status == 400

            bad_export_payloads: list[dict[str, Any]] = [
                {},
                {"profile_id": "default", "name": "Conflict"},
                {"left_trigger": {"mode": "off"}},
                {"profile_id": 123},
                {"left_trigger": "bad", "right_trigger": {"mode": "off"}},
                {"left_trigger": {"mode": 123}, "right_trigger": {"mode": "off"}},
                {
                    "left_trigger": {"mode": "feedback", "strength": True},
                    "right_trigger": {"mode": "off"},
                },
                {
                    "left_trigger": {
                        "mode": "feedback",
                        "zones": [True, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    },
                    "right_trigger": {"mode": "off"},
                },
                {
                    "left_trigger": {"mode": "feedback", "zones": [1, 2, 3]},
                    "right_trigger": {"mode": "off"},
                },
                {
                    "left_trigger": {"mode": "off"},
                    "right_trigger": {"mode": "off"},
                    "player_leds": True,
                },
                {
                    "left_trigger": {"mode": "off"},
                    "right_trigger": {"mode": "off"},
                    "lightbar_rgb": [True, 0, 0],
                },
                {
                    "left_trigger": {"mode": "off"},
                    "right_trigger": {"mode": "off"},
                    "lightbar_rgb": [0, 300, 0],
                },
                {
                    "left_trigger": {"mode": "off"},
                    "right_trigger": {"mode": "off"},
                    "lightbar_rgb": [0, 0],
                },
                {
                    "left_trigger": {"mode": "off"},
                    "right_trigger": {"mode": "off"},
                    "preserve_audio_haptics": 1,
                },
                {
                    "left_trigger": {"mode": "off"},
                    "right_trigger": {"mode": "off"},
                    "extras": {"speaker_volume": True},
                },
                {
                    "left_trigger": {"mode": "off"},
                    "right_trigger": {"mode": "off"},
                    "extras": "not-a-dict",
                },
                {
                    "left_trigger": {"mode": "off"},
                    "right_trigger": {"mode": "off"},
                    "unknown_key": 1,
                },
            ]
            for bad in bad_export_payloads:
                resp = await client.post("/api/profiles/export-recipe", json=bad, headers=headers)
                assert resp.status == 400, f"Expected 400 for export {bad!r}, got {resp.status}"

            # Zip bomb (> 8192 bytes decompressed)
            bomb_json = b'{"v":1,"n":"bomb","d":"' + (b"A" * 10_000) + b'","l":{},"r":{}}'
            zip_bomb = _frame_raw_recipe(bomb_json)
            # Dangerous opcode 0xFC injected into trigger mode/payload
            opcode_fc = _frame_raw_recipe(
                json.dumps({"v": 1, "n": "bad", "l": {"mode": "0xfc"}, "r": {}}).encode("utf-8")
            )
            # Bad CRC-32 & non-canonical base64url recipes
            valid_code = encode_triggers_recipe(TriggerConfigModel(), TriggerConfigModel())
            raw_valid = base64.urlsafe_b64decode(
                valid_code[len(RECIPE_PREFIX) :]
                + ("=" * (-len(valid_code[len(RECIPE_PREFIX) :]) % 4))
            )
            bad_crc_blob = bytes([raw_valid[0] ^ 0xFF]) + raw_valid[1:]
            bad_crc_code = RECIPE_PREFIX + base64.urlsafe_b64encode(bad_crc_blob).rstrip(
                b"="
            ).decode("ascii")
            # Build non-canonical base64url (non-zero unused trailing bits on 1-byte remainder)
            non_canon_body = base64.urlsafe_b64encode(raw_valid[:7]).rstrip(b"=").decode("ascii")
            last_ch = "B" if non_canon_body[-1] == "A" else "A"
            non_canon_code = RECIPE_PREFIX + non_canon_body[:-1] + last_ch

            bad_import_payloads: list[dict[str, Any]] = [
                {"code": 123},
                {"code": "NOT_DSB1:abc"},
                {"code": zip_bomb},
                {"code": opcode_fc},
                {"code": bad_crc_code},
                {"code": non_canon_code},
                {"code": valid_code, "apply_now": 1},
                {"code": valid_code, "save_as_profile_id": "../traversal"},
                {"code": valid_code, "save_as_profile_id": 42},
                {"code": valid_code, "extra_unknown": True},
                # A-4: unconditional name/description bounds & control/bidi rejection
                {"code": valid_code, "name": "bad\x00name"},
                {"code": valid_code, "name": "bad\u202ename"},
                {"code": valid_code, "name": "   "},
                {"code": valid_code, "name": "A" * 50_000},
                {"code": valid_code, "name": 123},
                {"code": valid_code, "description": "bad\x00desc"},
                {"code": valid_code, "description": "bad\u2066desc"},
                {"code": valid_code, "description": "B" * 50_000},
                {"code": valid_code, "description": 456},
                {"code": valid_code, "save_as_profile_id": "x" * 60},
            ]
            for bad in bad_import_payloads:
                resp = await client.post("/api/profiles/import-recipe", json=bad, headers=headers)
                assert resp.status == 400, f"Expected 400 for import {bad!r}, got {resp.status}"

            # FIX-05: save-before-apply ordering — persistence OSError with apply_now=True
            # returns 503 and NEVER mutates MANUAL_LAB or leaves a ghost profile on disk
            engine.clear_manual_override()
            with (
                patch.object(engine, "save_custom_profile", side_effect=OSError("disk full")),
                patch.object(engine, "apply_manual_command") as mock_apply,
            ):
                r_503 = await client.post(
                    "/api/profiles/import-recipe",
                    json={
                        "code": valid_code,
                        "save_as_profile_id": "ghost_should_not_exist",
                        "name": "Ghost",
                        "apply_now": True,
                    },
                    headers=headers,
                )
                assert r_503.status == 503
                mock_apply.assert_not_called()
            assert "ghost_should_not_exist" not in {p.id for p in engine.list_profiles()}
            assert not (tmp_path / "profiles" / "ghost_should_not_exist.json").exists()
            assert "MANUAL_LAB" not in engine.get_snapshot()["arbitration"]["active_layers"]

            # Transport OSError during apply_now=True (after save) returns clean 503
            with patch.object(engine, "apply_manual_command", side_effect=OSError("hid gone")):
                r_apply_err = await client.post(
                    "/api/profiles/import-recipe",
                    json={"code": valid_code, "apply_now": True},
                    headers=headers,
                )
                assert r_apply_err.status == 503

    asyncio.run(_run())


def test_direct_pydantic_edge_validators_reject_nan_and_non_str_keys() -> None:
    """Direct model validation tests for JSON-unrepresentable NaN/Inf/non-str-dict-key branches."""
    # TriggerConfigModel passthrough branch in ExportRecipeRequest
    m = ExportRecipeRequest.model_validate(
        {"left_trigger": TriggerConfigModel(), "right_trigger": TriggerConfigModel()}
    )
    assert m.left_trigger is not None

    with pytest.raises(ValidationError):
        ExportRecipeRequest.model_validate(
            {
                "left_trigger": {"mode": "off"},
                "right_trigger": {"mode": "off"},
                "extras": {1: 10},
            }
        )
    with pytest.raises(ValidationError):
        ChannelTestRequest.model_validate({"target": "vcm_left", "gain": float("nan")})
    with pytest.raises(ValidationError):
        ChannelTestRequest.model_validate({"target": "vcm_left", "frequency_hz": float("inf")})
    with pytest.raises(ValidationError):
        AudioTriggerPatchRequest.model_validate("not-a-dict")
    with pytest.raises(ValidationError):
        AudioTriggerPatchRequest.model_validate({"threshold": float("nan")})
    with pytest.raises(ValidationError):
        AudioTriggerTestRequest.model_validate({"rms": float("inf"), "peak": 0.5})
    with pytest.raises(ValidationError):
        ImportRecipeRequest.model_validate({"code": None})


# ---------------------------------------------------------------------------
# 3. POST /api/audio/channel-test (all 5 targets, mock & fake USB sink, errors)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_channel_test_all_five_targets_mock_and_fake_usb_sink(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-013")
    async def _run() -> None:
        # Mock mode (no USB render factory)
        async with _open_server(tmp_path) as (client, engine, _mock):
            headers = await _csrf_headers(client)
            for target in sorted(VALID_CHANNEL_TEST_TARGETS):
                resp = await client.post(
                    "/api/audio/channel-test",
                    json={"target": target, "duration_ms": 60, "gain": 0.5, "frequency_hz": None},
                    headers=headers,
                )
                assert resp.status == 200
                data = (await resp.json())["data"]
                assert data["target"] == target
                assert data["played"] is False
                expected_backend = "usb_only_unavailable" if target.startswith("usb_") else "mock"
                assert data["backend"] == expected_backend

            # Invalid payloads -> 400
            for bad in (
                {"target": "invalid_chan"},
                {"target": "vcm_left", "duration_ms": True},
                {"target": "vcm_left", "duration_ms": 10},
                {"target": "vcm_left", "gain": False},
                {"target": "vcm_left", "gain": 2.5},
                {"target": "vcm_left", "frequency_hz": True},
                {"target": "vcm_left", "frequency_hz": 10.0},
                {"target": "vcm_left", "extra": 1},
            ):
                r_bad = await client.post("/api/audio/channel-test", json=bad, headers=headers)
                assert r_bad.status == 400, f"Expected 400 for {bad!r}"

            with patch.object(engine, "run_channel_test", side_effect=OSError("audio err")):
                r_503 = await client.post(
                    "/api/audio/channel-test", json={"target": "vcm_left"}, headers=headers
                )
                assert r_503.status == 503

        # Fake USB 4-ch sink in simulated USB mode -> all 5 targets play cleanly
        sinks: list[_FakeUsbSink] = []

        def _make_sink() -> UsbRenderSink:
            s = _FakeUsbSink()
            sinks.append(s)
            return s

        async with _open_server(
            tmp_path / "usb", usb_render_factory=_make_sink, simulated_mode="usb"
        ) as (client, _eng, _mock):
            headers = await _csrf_headers(client)
            for target in sorted(VALID_CHANNEL_TEST_TARGETS):
                resp = await client.post(
                    "/api/audio/channel-test",
                    json={"target": target, "duration_ms": 60, "gain": 0.5, "frequency_hz": 180.0},
                    headers=headers,
                )
                assert resp.status == 200
                data = (await resp.json())["data"]
                assert data["played"] is True
                assert data["backend"] == "usb_4ch"
                assert data["frames_played"] > 0
                last_sink = sinks[-1]
                assert last_sink.open_count == 1
                assert last_sink.close_count == 1
                assert last_sink.speaker_gains
                expected_gain = 1.0 if target.startswith("usb_speaker") else 0.0
                assert set(last_sink.speaker_gains) == {expected_gain}

        # A-3: USB sink OSError containing a Windows host path is scrubbed in data.reason
        class _LeakingUsbSink(_FakeUsbSink):
            def open(self) -> None:
                raise OSError(r"Failed opening C:\Users\SecretUser\AppData\Local\audio.dll")

        async with _open_server(
            tmp_path / "usb_leak", usb_render_factory=_LeakingUsbSink, simulated_mode="usb"
        ) as (client, _eng, _mock):
            headers = await _csrf_headers(client)
            r_leak = await client.post(
                "/api/audio/channel-test", json={"target": "vcm_left"}, headers=headers
            )
            assert r_leak.status == 200
            leak_data = (await r_leak.json())["data"]
            assert leak_data["played"] is False
            assert leak_data["backend"] == "usb_4ch_unavailable"
            assert "SecretUser" not in leak_data["reason"]
            assert "C:\\Users" not in leak_data["reason"]
            assert "<path>" in leak_data["reason"]

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. GET/POST /api/audio-trigger & POST /api/audio-trigger/test
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_audio_trigger_routes_opt_in_pulse_clear_and_strict_validation(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_server(tmp_path) as (client, engine, mock):
            headers = await _csrf_headers(client)

            # Default OFF (opt-in)
            r_get = await client.get("/api/audio-trigger")
            assert r_get.status == 200
            st0 = (await r_get.json())["data"]
            assert st0["config"]["enabled"] is False
            assert "opt_in_experimental" in st0["badges"]

            # Empty {} partial patch is a valid no-op returning current status
            r_empty = await client.post("/api/audio-trigger", json={}, headers=headers)
            assert r_empty.status == 200
            assert (await r_empty.json())["data"]["config"]["enabled"] is False

            # Test kick while OFF does not trigger
            r_t0 = await client.post("/api/audio-trigger/test", json={}, headers=headers)
            assert r_t0.status == 200
            assert (await r_t0.json())["data"]["triggered"] is False

            # Enable via partial patch
            r_on = await client.post(
                "/api/audio-trigger",
                json={
                    "enabled": True,
                    "target": "both",
                    "effect_style": "recoil_kick",
                    "threshold": 0.30,
                    "transient_delta": 0.10,
                    "strength": 7,
                    "cooldown_ms": 100,
                    "pulse_ms": 500,
                    "bt_max_hz": 8.0,
                },
                headers=headers,
            )
            assert r_on.status == 200
            st_on = (await r_on.json())["data"]
            assert st_on["config"]["enabled"] is True
            assert st_on["config"]["strength"] == 7

            # Fire test kick -> triggers AUDIO_TRIGGER layer with official opcode only
            r_kick = await client.post(
                "/api/audio-trigger/test", json={"rms": 0.55, "peak": 0.90}, headers=headers
            )
            assert r_kick.status == 200
            kick_data = (await r_kick.json())["data"]
            assert kick_data["triggered"] is True
            assert kick_data["pulse_count"] >= 1
            snap = engine.get_snapshot()
            assert "AUDIO_TRIGGER" in snap["arbitration"]["active_layers"]
            last_report = mock.sent_reports[-1].raw_bytes
            # USB report 0x02: right trigger opcode [11], left trigger opcode [22] == WEAPON (0x25)
            assert last_report[11] == 0x25
            assert last_report[22] == 0x25

            # Disable -> immediately clears AUDIO_TRIGGER layer
            r_off = await client.post(
                "/api/audio-trigger", json={"enabled": False}, headers=headers
            )
            assert r_off.status == 200
            assert "AUDIO_TRIGGER" not in engine.get_snapshot()["arbitration"]["active_layers"]

            # Reject explicit null, bool as int/float, non-bool enabled, unknown keys, bounds
            for bad in (
                {"threshold": None},
                {"enabled": None},
                {"enabled": 1},
                {"enabled": "true"},
                {"strength": True},
                {"threshold": True},
                {"cooldown_ms": False},
                {"pulse_ms": 10},
                {"bt_max_hz": 25.0},
                {"target": "invalid"},
                {"effect_style": "invalid"},
                {"unknown_field": 1},
            ):
                r_bad = await client.post("/api/audio-trigger", json=bad, headers=headers)
                assert r_bad.status == 400, f"Expected 400 for A2T patch {bad!r}"

            for bad_t in (
                {"rms": True, "peak": 0.5},
                {"rms": 0.5, "peak": False},
                {"rms": None, "peak": 0.5},
                {"rms": -0.1, "peak": 0.5},
                {"rms": 0.5, "peak": 1.5},
                {"rms": 0.5, "peak": 0.5, "extra": 1},
            ):
                r_bt = await client.post("/api/audio-trigger/test", json=bad_t, headers=headers)
                assert r_bt.status == 400, f"Expected 400 for A2T test {bad_t!r}"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. POST /api/output (7 HW mixer fields + explicit_led_brightness + bool guard)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_output_apply_seven_hw_fields_explicit_led_brightness_and_bool_reject(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_server(tmp_path) as (client, engine, mock):
            headers = await _csrf_headers(client)

            # Save & activate a dim DEFAULT profile (led_brightness=LOW=2)
            engine.save_custom_profile(
                ProfileConfigModel(id="low_led", name="Low", led_brightness=2)
            )
            engine.select_profile("low_led")
            assert engine.get_snapshot()["output"]["led_brightness"] == int(LedBrightness.LOW)

            # Updating player_leds WITHOUT led_brightness preserves lower-layer LOW brightness
            r_no_led = await client.post(
                "/api/output", json={"player_leds": 10}, headers=headers
            )
            assert r_no_led.status == 200
            assert engine.get_snapshot()["output"]["led_brightness"] == int(LedBrightness.LOW)

            # Explicit all 7 HW mixer fields including led_brightness=0 (HIGH) overrides LOW
            hw_payload = {
                "speaker_volume": 150,
                "headphone_volume": 100,
                "mic_volume": 50,
                "audio_control": 0x20,
                "audio_control2": 0x04,
                "led_brightness": 0,
                "motor_power_reduction": 0x33,
            }
            r_hw = await client.post("/api/output", json=hw_payload, headers=headers)
            assert r_hw.status == 200
            out = engine.get_snapshot()["output"]
            for key, expected in hw_payload.items():
                assert out[key] == expected, f"Mismatch on {key}"

            # Inspect exact USB wire report bytes (report ID 0x02 at [0], common payload at [1:])
            wire = mock.sent_reports[-1].raw_bytes
            assert wire[0] == 0x02
            flag0, flag1, flag2 = wire[1], wire[2], wire[39]
            assert flag0 & int(ValidFlag0.HEADPHONE_VOLUME)
            assert flag0 & int(ValidFlag0.SPEAKER_VOLUME)
            assert flag0 & int(ValidFlag0.MIC_VOLUME)
            assert flag0 & int(ValidFlag0.AUDIO_CONTROL)
            assert flag1 & int(ValidFlag1.MOTOR_POWER_REDUCTION)
            assert flag1 & int(ValidFlag1.AUDIO_CONTROL2)
            assert flag2 & int(ValidFlag2.LED_BRIGHTNESS_CONTROL)
            assert wire[5] == 100  # headphone_volume
            assert wire[6] == 150  # speaker_volume
            assert wire[7] == 50  # mic_volume
            assert wire[8] == 0x20  # audio_control
            assert wire[37] == 0x33  # motor_power_reduction
            assert wire[38] == 0x04  # audio_control2
            assert wire[43] == 0  # led_brightness

            # A-1: partial /api/output calls preserve prior MANUAL_LAB explicit HIGH (0)
            r_part_hi = await client.post(
                "/api/output", json={"speaker_volume": 111}, headers=headers
            )
            assert r_part_hi.status == 200
            assert engine.get_snapshot()["output"]["led_brightness"] == int(LedBrightness.HIGH)
            r_stop_hi = await client.post(
                "/api/output", json={"motor_left": 0, "motor_right": 0}, headers=headers
            )
            assert r_stop_hi.status == 200
            assert engine.get_snapshot()["output"]["led_brightness"] == int(LedBrightness.HIGH)

            # A-1: partial /api/output calls preserve prior MANUAL_LAB explicit LOW (2)
            engine.select_profile("default")  # DEFAULT has HIGH (0)
            r_set_low = await client.post(
                "/api/output", json={"led_brightness": 2}, headers=headers
            )
            assert r_set_low.status == 200
            assert engine.get_snapshot()["output"]["led_brightness"] == int(LedBrightness.LOW)
            for partial in (
                {"speaker_volume": 80},
                {"motor_left": 0, "motor_right": 0},
                {"lightbar_rgb": [10, 20, 30]},
            ):
                r_p = await client.post("/api/output", json=partial, headers=headers)
                assert r_p.status == 200
                assert engine.get_snapshot()["output"]["led_brightness"] == int(
                    LedBrightness.LOW
                ), f"Partial update {partial!r} clobbered manual led_brightness=LOW"

            # Reject bool & out-of-range for all 7 HW fields
            hw_fields = (
                "speaker_volume",
                "headphone_volume",
                "mic_volume",
                "audio_control",
                "audio_control2",
                "led_brightness",
                "motor_power_reduction",
            )
            for field_name in hw_fields:
                r_b = await client.post("/api/output", json={field_name: True}, headers=headers)
                assert r_b.status == 400, f"Bool must be rejected for {field_name}"
                r_s = await client.post("/api/output", json={field_name: "10"}, headers=headers)
                assert r_s.status == 400, f"String must be rejected for {field_name}"
                r_hi = await client.post("/api/output", json={field_name: 999}, headers=headers)
                assert r_hi.status == 400, f"Out-of-range must be rejected for {field_name}"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 6. POST /api/telemetry/simulate for codemasters & scs
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_telemetry_simulate_codemasters_and_scs(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_server(tmp_path) as (client, _eng, _mock):
            headers = await _csrf_headers(client)

            for source in ("codemasters", "scs"):
                r_sim = await client.post(
                    "/api/telemetry/simulate",
                    json={
                        "source": source,
                        "is_race_on": True,
                        "speed_kmh": 135.0,
                        "rpm": 5200.0,
                        "max_rpm": 7000.0,
                        "brake": 0.7,
                        "abs_active": True,
                    },
                    headers=headers,
                )
                assert r_sim.status == 200
                data = (await r_sim.json())["data"]
                assert data["frame"]["source"] == source
                assert data["status"]["packets_by_source"][source] >= 1

                r_pause = await client.post(
                    "/api/telemetry/simulate",
                    json={"source": source, "is_race_on": False},
                    headers=headers,
                )
                assert r_pause.status == 200
                assert (await r_pause.json())["data"]["frame"]["is_race_on"] is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 7. GET /overlay, Static Assets, Strict CSP Audit, node --check, Line Counts
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_overlay_and_new_static_assets_serve_200_with_strict_csp(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-013")
    async def _run() -> None:
        async with _open_server(tmp_path) as (client, _eng, _mock):
            for path, expected_ct in (
                ("/overlay", "text/html"),
                ("/static/overlay.html", "text/html"),
                ("/static/overlay.js", "javascript"),
                ("/static/overlay.css", "text/css"),
                ("/static/trigger_canvas.js", "javascript"),
                ("/static/features_ui.js", "javascript"),
            ):
                resp = await client.get(path)
                assert resp.status == 200, f"Expected 200 on {path}"
                assert expected_ct in (resp.headers.get("Content-Type") or "").lower()
                _assert_strict_csp(resp.headers)
                text = await resp.text()
                assert len(text) > 50

        # Frozen _MEIPASS / static_dir_fn resolution check on GET /overlay
        frozen_static = tmp_path / "frozen_static"
        frozen_static.mkdir(parents=True)
        (frozen_static / "overlay.html").write_text(
            "<!DOCTYPE html><html><body>frozen-overlay-marker</body></html>", encoding="utf-8"
        )
        with (
            patch("dualsense_bridge.web.server.is_frozen", return_value=True),
            patch("dualsense_bridge.web.server.static_dir", return_value=frozen_static),
        ):
            async with _open_server(tmp_path / "frozen") as (client, _eng, _mock):
                r_ov = await client.get("/overlay")
                assert r_ov.status == 200
                _assert_strict_csp(r_ov.headers)
                assert "frozen-overlay-marker" in await r_ov.text()

    asyncio.run(_run())


def test_static_csp_audit_node_check_and_line_count_budgets() -> None:
    """Verify strict CSP hygiene, JS syntax via node --check, and hard file line-count caps."""
    # HTML strict CSP audit: zero inline <script>, zero <style>, zero style=, zero on*=
    for html_name in ("index.html", "overlay.html"):
        html = (STATIC_DIR / html_name).read_text(encoding="utf-8")
        inline_scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html, flags=re.IGNORECASE)
        assert not inline_scripts, f"Inline <script> found in {html_name}"
        assert not re.search(r"<style\b", html, flags=re.IGNORECASE), f"<style> in {html_name}"
        assert not re.search(r"\bstyle\s*=", html, flags=re.IGNORECASE), f"style= in {html_name}"
        assert not re.search(
            r"\bon[a-z]+\s*=", html, flags=re.IGNORECASE
        ), f"Inline event handler found in {html_name}"

    # JS strict CSP audit + node --check on ALL .js files in static/
    js_files = sorted(STATIC_DIR.glob("*.js"))
    assert len(js_files) >= 6
    forbidden_js = ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function")
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable not found on PATH"
    for js_path in js_files:
        src = js_path.read_text(encoding="utf-8")
        for token in forbidden_js:
            assert token not in src, f"Forbidden CSP/DOM sink {token!r} found in {js_path.name}"
        proc = subprocess.run(  # noqa: S603
            [node_exe, "--check", str(js_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed for {js_path.name}: {proc.stderr}"

    # Verify strict line-count budgets
    budgets: dict[pathlib.Path, int] = {
        WEB_DIR / "server.py": 740,
        WEB_DIR / "routes_features.py": 800,
        STATIC_DIR / "index.html": 795,
        STATIC_DIR / "app.js": 798,
        STATIC_DIR / "styles.css": 800,
        STATIC_DIR / "trigger_canvas.js": 800,
        STATIC_DIR / "features_ui.js": 800,
        STATIC_DIR / "overlay.html": 800,
        STATIC_DIR / "overlay.js": 800,
        STATIC_DIR / "overlay.css": 800,
    }
    for path, limit in budgets.items():
        lines = len(path.read_text(encoding="utf-8").splitlines())
        assert lines < limit, f"{path.name} has {lines} lines (must be < {limit})"
