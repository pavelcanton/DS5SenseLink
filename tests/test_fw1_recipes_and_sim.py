"""Hard-oracle & adversarial tests for Track 2: F2 DSB1: Recipes + F8 Codemasters & SCS."""

from __future__ import annotations

import asyncio
import base64
import ctypes
import json
import math
import socket
import struct
import sys
import time
import zlib
from types import MappingProxyType
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.profiles import (
    BUILTIN_PROFILES,
    ProfileConfigModel,
    TriggerConfigModel,
)
from dualsense_bridge.core.recipes import (
    MAX_DECOMPRESSED_BYTES,
    MAX_JSON_DEPTH,
    MAX_RECIPE_CHARS,
    RECIPE_PREFIX,
    RECIPE_SCHEMA_VERSION,
    RECIPE_V2_PREFIX,
    DecodedRecipe,
    RecipeValidationError,
    decode_recipe,
    encode_profile_recipe,
    encode_triggers_recipe,
)
from dualsense_bridge.protocol.constants import (
    ALLOWED_TRIGGER_OPCODES,
    DANGEROUS_TRIGGER_OPCODES,
    LedBrightness,
    MuteLedMode,
)
from dualsense_bridge.telemetry.models import (
    TelemetryFrame,
    TelemetrySource,
    map_telemetry_to_output,
)
from dualsense_bridge.telemetry.parsers import (
    CODEMASTERS_UDP_MIN_LEN,
    SCS_SHM_MIN_LEN,
    SCS_SHM_READ_LEN,
    parse_codemasters_udp,
    parse_scs_telemetry,
)
from dualsense_bridge.telemetry.receivers import (
    DEFAULT_CODEMASTERS_PORT,
    SCS_SHM_NAME,
    TelemetryManager,
)

# ---------------------------------------------------------------------------
# Independent Raw-Spec Wire Builders (Zero Shared Production Offsets)
# ---------------------------------------------------------------------------


def _frame_raw_recipe(
    raw_json: bytes,
    *,
    crc: int | None = None,
    trailing: bytes = b"",
    prefix: str = RECIPE_PREFIX,
    keep_padding: bool = False,
    truncate_zlib: int = 0,
) -> str:
    """Independently frame raw JSON bytes into a DSB1: share code for adversarial tests."""
    actual_crc = (zlib.crc32(raw_json) & 0xFFFFFFFF) if crc is None else crc
    compressed = zlib.compress(raw_json, level=9)
    if truncate_zlib > 0:
        compressed = compressed[:-truncate_zlib]
    framed = struct.pack(">I", actual_crc) + compressed + trailing
    b64 = base64.urlsafe_b64encode(framed)
    if not keep_padding:
        b64 = b64.rstrip(b"=")
    return prefix + b64.decode("ascii")


def _encode_codemasters_raw(
    *,
    time_s: float = 12.5,
    speed_ms: float = 30.0,
    susp_vel: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0),
    wheel_speed: tuple[float, float, float, float] = (30.0, 30.0, 30.0, 30.0),
    throttle: float = 0.5,
    brake: float = 0.0,
    gear: float = 3.0,
    g_lat: float = 0.0,
    g_lon: float = 0.0,
    rpm_div10: float = 450.0,
    max_rpm_div10: float = 800.0,
    extra_bytes: bytes = b"",
) -> bytes:
    """Encode raw Codemasters <66f (264B) UDP datagram directly from spec float indices."""
    floats = [0.0] * 66
    floats[0] = time_s
    floats[7] = speed_ms
    floats[21], floats[22], floats[23], floats[24] = susp_vel  # RL, RR, FL, FR
    floats[25], floats[26], floats[27], floats[28] = wheel_speed  # RL, RR, FL, FR
    floats[29] = throttle
    floats[31] = brake
    floats[33] = gear
    floats[34] = g_lat
    floats[35] = g_lon
    floats[37] = rpm_div10
    floats[63] = max_rpm_div10
    return struct.pack("<66f", *floats) + extra_bytes


def _encode_scs_raw(
    *,
    size: int = 2000,
    sdk_active: bool = True,
    placeholder1: bytes = b"\x00\x00\x00",
    paused: bool = False,
    placeholder2: bytes = b"\x00\x00\x00",
    timestamp: int = 1000,
    game: int = 1,
    retarder_steps: int = 4,
    retarder_brake: int = 0,
    gear: int = 6,
    engine_rpm_max: float = 2200.0,
    speed_ms: float = 22.22,
    engine_rpm: float = 1400.0,
    user_throttle: float = 0.4,
    user_brake: float = 0.0,
    game_throttle: float = 0.0,
    game_brake: float = 0.0,
    park_brake: bool = False,
    motor_brake: bool = False,
    air_warn: bool = False,
    air_emerg: bool = False,
    accel_xyz: tuple[float, float, float] = (0.0, 0.0, 0.0),
) -> bytes:
    """Encode RenCloud/scs-sdk-plugin rev 12 scsTelemetryMap_t using raw header byte offsets."""
    buf = bytearray(size)
    if size >= 1:
        buf[0] = 1 if sdk_active else 0
    if size >= 4:
        buf[1:4] = placeholder1[:3]
    if size >= 5:
        buf[4] = 1 if paused else 0
    if size >= 8:
        buf[5:8] = placeholder2[:3]
    if size >= 16:
        struct.pack_into("<Q", buf, 8, timestamp)
    if size >= 56:
        struct.pack_into("<I", buf, 52, game)
    if size >= 80:
        struct.pack_into("<I", buf, 76, retarder_steps)
    if size >= 112:
        struct.pack_into("<I", buf, 108, retarder_brake)
    if size >= 508:
        struct.pack_into("<i", buf, 504, gear)
    if size >= 744:
        struct.pack_into("<f", buf, 740, engine_rpm_max)
    if size >= 956:
        struct.pack_into("<f", buf, 948, speed_ms)
        struct.pack_into("<f", buf, 952, engine_rpm)
    if size >= 968:
        struct.pack_into("<f", buf, 960, user_throttle)
        struct.pack_into("<f", buf, 964, user_brake)
    if size >= 984:
        struct.pack_into("<f", buf, 976, game_throttle)
        struct.pack_into("<f", buf, 980, game_brake)
    if size >= 1570:
        buf[1566] = 1 if park_brake else 0
        buf[1567] = 1 if motor_brake else 0
        buf[1568] = 1 if air_warn else 0
        buf[1569] = 1 if air_emerg else 0
    if size >= 1904:
        struct.pack_into("<3f", buf, 1892, *accel_xyz)
    return bytes(buf)


# ===========================================================================
# PART 1: F2 DSB1: Shareable Recipes — Round-Trip, Compactness & Security
# ===========================================================================


class TestRecipeCodecFunctional:
    """Round-trip, compactness, determinism, extras, and ProfileConfigModel integration."""

    @pytest.mark.parametrize("profile_id", sorted(BUILTIN_PROFILES.keys()))
    def test_roundtrip_every_builtin_profile(self, profile_id: str) -> None:
        profile = BUILTIN_PROFILES[profile_id]
        code = encode_profile_recipe(profile)
        expected_prefix = RECIPE_V2_PREFIX if profile.haptics_dsp is not None else RECIPE_PREFIX
        assert code.startswith(expected_prefix)
        assert len(code) <= MAX_RECIPE_CHARS
        assert "=" not in code
        assert code == encode_profile_recipe(profile)  # Strict determinism

        decoded = decode_recipe(f"  {code}\n")
        assert isinstance(decoded, DecodedRecipe)
        assert decoded.name == profile.name
        assert decoded.description == profile.description
        assert decoded.left_trigger == profile.left_trigger
        assert decoded.right_trigger == profile.right_trigger
        assert decoded.lightbar_rgb == profile.lightbar_rgb
        assert decoded.player_leds == profile.player_leds
        assert decoded.mute_led == profile.mute_led
        assert decoded.preserve_audio_haptics is profile.preserve_audio_haptics
        assert decoded.haptics_dsp == profile.haptics_dsp
        assert isinstance(decoded.extras, MappingProxyType)
        assert decoded.extras == {}

        restored = decoded.to_profile(f"imported_{profile_id}")
        assert restored.id == f"imported_{profile_id}"
        assert (
            restored.left_trigger.to_effect().encode()
            == profile.left_trigger.to_effect().encode()
        )
        assert (
            restored.right_trigger.to_effect().encode()
            == profile.right_trigger.to_effect().encode()
        )
        assert restored.lightbar_rgb == profile.lightbar_rgb

    def test_compactness_oracle_typical_profiles(self) -> None:
        minimal = encode_triggers_recipe(
            TriggerConfigModel(mode="feedback", position=2, strength=4),
            TriggerConfigModel(mode="weapon", position=2, end_position=5, strength=7),
            name="FPS Rifle",
        )
        assert 60 <= len(minimal) <= 180
        fps_code = encode_profile_recipe(BUILTIN_PROFILES["fps_shooter"])
        assert 60 <= len(fps_code) <= 340
        default_code = encode_profile_recipe(BUILTIN_PROFILES["default"])
        assert 60 <= len(default_code) <= 180

    def test_roundtrip_all_seven_trigger_modes_and_custom_10_zones(self) -> None:
        all_modes = [
            TriggerConfigModel(mode="off"),
            TriggerConfigModel(mode="feedback", position=2, strength=6),
            TriggerConfigModel(mode="feedback", zones=(0, 1, 2, 3, 4, 5, 6, 7, 8, 8)),
            TriggerConfigModel(mode="weapon", position=3, end_position=6, strength=8),
            TriggerConfigModel(mode="vibration", position=1, strength=5, frequency=40),
            TriggerConfigModel(
                mode="vibration", zones=(0, 0, 3, 5, 7, 8, 6, 4, 2, 1), frequency=32
            ),
            TriggerConfigModel(mode="bow", position=1, end_position=7, strength=6, snap_force=7),
            TriggerConfigModel(
                mode="galloping",
                position=2,
                end_position=8,
                first_foot=2,
                second_foot=6,
                frequency=10,
            ),
            TriggerConfigModel(
                mode="machine",
                position=1,
                end_position=9,
                amplitude_a=3,
                amplitude_b=7,
                frequency=35,
                period=5,
            ),
        ]
        for idx, left in enumerate(all_modes):
            right = all_modes[(idx + 1) % len(all_modes)]
            code = encode_triggers_recipe(
                left,
                right,
                name=f"Mode Test #{idx} — Élan",
                description="Unicode desc ✓",
                lightbar_rgb=(12, 34, 56),
                player_leds=0x15,
                mute_led=MuteLedMode.PULSE,
                preserve_audio_haptics=False,
            )
            dec = decode_recipe(code)
            assert dec.left_trigger == left
            assert dec.right_trigger == right
            assert dec.left_trigger.to_effect().encode() == left.to_effect().encode()
            assert dec.right_trigger.to_effect().encode() == right.to_effect().encode()
            assert dec.lightbar_rgb == (12, 34, 56)
            assert dec.player_leds == 0x15
            assert dec.mute_led == 2
            assert dec.preserve_audio_haptics is False

    def test_roundtrip_all_seven_optional_hardware_mixer_extras(self) -> None:
        extras_max = {
            "speaker_volume": 255,
            "headphone_volume": 127,
            "mic_volume": 64,
            "audio_control": 255,
            "audio_control2": 255,
            "led_brightness": LedBrightness.LOW,  # IntEnum == 2
            "motor_power_reduction": 255,
        }
        code = encode_triggers_recipe(
            TriggerConfigModel(mode="feedback", position=1, strength=3),
            TriggerConfigModel(mode="off"),
            name="HW Mixer Full",
            extras=extras_max,
        )
        dec = decode_recipe(code)
        assert isinstance(dec.extras, MappingProxyType)
        assert dict(dec.extras) == {
            "speaker_volume": 255,
            "headphone_volume": 127,
            "mic_volume": 64,
            "audio_control": 255,
            "audio_control2": 255,
            "led_brightness": 2,
            "motor_power_reduction": 255,
        }
        with pytest.raises(TypeError):
            dec.extras["speaker_volume"] = 0  # type: ignore[index]

        # Lower bounds (all zeros) round-trip cleanly too
        extras_min = dict.fromkeys(extras_max, 0)
        dec_min = decode_recipe(
            encode_triggers_recipe(
                TriggerConfigModel(), TriggerConfigModel(), name="HW Min", extras=extras_min
            )
        )
        assert dict(dec_min.extras) == extras_min

        # to_profile() works cleanly right now even when ProfileConfigModel has extra="forbid"
        prof = dec.to_profile("hw_import", name="Override Name", description="Override Desc")
        assert prof.id == "hw_import"
        assert prof.name == "Override Name"
        assert prof.description == "Override Desc"

        # to_dict() is strictly JSON-serializable
        as_dict = dec.to_dict()
        dumped = json.dumps(as_dict)
        reloaded = json.loads(dumped)
        assert reloaded["extras"]["headphone_volume"] == 127
        assert reloaded["lightbar_rgb"] == [0, 112, 243]

    @allow_mock("WAIVER-012")
    def test_encode_profile_reads_optional_mixer_attrs_and_forward_compat_to_profile(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Simulate Track 1 adding optional hardware mixer attributes to ProfileConfigModel
        class _ExtendedProfile(ProfileConfigModel):
            speaker_volume: int | None = None
            led_brightness: int | None = None

        ext = _ExtendedProfile(
            id="ext_p",
            name="Extended",
            speaker_volume=180,
            led_brightness=1,
        )
        code = encode_profile_recipe(ext)
        dec = decode_recipe(code)
        assert dict(dec.extras) == {"speaker_volume": 180, "led_brightness": 1}

        # Forward-compat: when ProfileConfigModel has mixer fields, to_profile passes them
        monkeypatch.setattr(
            "dualsense_bridge.core.recipes.ProfileConfigModel", _ExtendedProfile
        )
        materialized = dec.to_profile("ext_roundtrip")
        assert isinstance(materialized, _ExtendedProfile)
        assert materialized.speaker_volume == 180
        assert materialized.led_brightness == 1

    def test_decoded_recipe_post_init_wraps_mutable_extras(self) -> None:
        raw_map = {"speaker_volume": 100}
        rec = DecodedRecipe(
            name="Direct",
            description="",
            left_trigger=TriggerConfigModel(),
            right_trigger=TriggerConfigModel(),
            lightbar_rgb=(0, 112, 243),
            player_leds=4,
            mute_led=0,
            preserve_audio_haptics=True,
            extras=raw_map,
        )
        raw_map["speaker_volume"] = 0
        assert isinstance(rec.extras, MappingProxyType)
        assert rec.extras["speaker_volume"] == 100

    @pytest.mark.parametrize(
        "bad_id",
        [
            "",
            "   ",
            "../escape",
            "a/b",
            "a\\b",
            "CON",
            "nul",
            "PRN",
            "AUX",
            "COM1",
            "LPT9",
            "has space",
        ],
    )
    def test_to_profile_rejects_unsafe_profile_id(self, bad_id: str) -> None:
        dec = decode_recipe(encode_profile_recipe(BUILTIN_PROFILES["default"]))
        with pytest.raises(ValueError):
            dec.to_profile(bad_id)

    def test_to_profile_rejects_bad_override_name_or_description(self) -> None:
        dec = decode_recipe(encode_profile_recipe(BUILTIN_PROFILES["default"]))
        with pytest.raises(RecipeValidationError):
            dec.to_profile("valid_id", name="   ")
        with pytest.raises(RecipeValidationError):
            dec.to_profile("valid_id", name="bad\nname")
        with pytest.raises(RecipeValidationError):
            dec.to_profile("valid_id", description="bad\x00desc")

    def test_encode_validation_rejects_bad_inputs(self) -> None:
        valid_t = TriggerConfigModel()
        with pytest.raises(RecipeValidationError):
            encode_profile_recipe("not-a-profile")  # type: ignore[arg-type]
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe("bad", valid_t)  # type: ignore[arg-type]
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(
                TriggerConfigModel(mode="weapon", position=1, end_position=5, strength=7), valid_t
            )
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, name="")
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, name="x" * 81)
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, name="bad\tname")
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, description="x" * 241)
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, lightbar_rgb=[0, 0, 0])  # type: ignore[arg-type]
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, lightbar_rgb=(True, 0, 0))
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, player_leds=True)
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, player_leds=0x20)
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, mute_led=3)
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, preserve_audio_haptics=1)  # type: ignore[arg-type]
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, extras="bad")  # type: ignore[arg-type]
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, extras={"unknown_knob": 1})
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, extras={"headphone_volume": 128})
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, name="\ud800")

    @allow_mock("WAIVER-012")
    def test_encode_size_budget_guards(self, monkeypatch: pytest.MonkeyPatch) -> None:
        valid_t = TriggerConfigModel()
        monkeypatch.setattr("dualsense_bridge.core.recipes.MAX_DECOMPRESSED_BYTES", 10)
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, name="Over JSON budget")
        monkeypatch.undo()

        monkeypatch.setattr("dualsense_bridge.core.recipes.MAX_RECIPE_CHARS", 12)
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(valid_t, valid_t, name="Over char budget")


class TestRecipeCodecAdversarialSecurity:
    """Adversarial anti-DoS, framing, JSON-hardening, and Trigger Opcode Firewall oracles."""

    def test_zip_bomb_500kb_zeros_rejected_fast_in_o1_memory(self) -> None:
        # 180 KB of zeros compresses to <300 chars; 500 KB compresses to <800 chars (<<2048)
        tiny_bomb = _frame_raw_recipe(b"\x00" * 180_000)
        assert len(tiny_bomb) < 300
        bomb_500kb = _frame_raw_recipe(b"\x00" * 512_000)
        assert len(bomb_500kb) < 800
        for code in (tiny_bomb, bomb_500kb):
            t0 = time.perf_counter()
            with pytest.raises(RecipeValidationError):
                decode_recipe(code)
            assert time.perf_counter() - t0 < 0.5

        # Exact boundary MAX_DECOMPRESSED_BYTES + 1 must fail
        over_one = _frame_raw_recipe(b" " * (MAX_DECOMPRESSED_BYTES + 1))
        with pytest.raises(RecipeValidationError):
            decode_recipe(over_one)

    def test_trailing_garbage_truncated_stream_and_corrupt_zlib_rejected(self) -> None:
        valid_json = json.dumps({"v": 1, "n": "OK", "l": {}, "r": {}}).encode("utf-8")
        # Trailing garbage after valid zlib stream
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(valid_json, trailing=b"\x00"))
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(valid_json, trailing=b"evil_trailer"))
        # Truncated zlib stream (missing adler32 / premature EOF)
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(valid_json, truncate_zlib=2))
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(valid_json, truncate_zlib=6))
        # Corrupt zlib header / bytes
        bad_raw = struct.pack(">I", 0x12345678) + b"\xde\xad\xbe\xef\x00\x01"
        bad_code = RECIPE_PREFIX + base64.urlsafe_b64encode(bad_raw).rstrip(b"=").decode("ascii")
        with pytest.raises(RecipeValidationError):
            decode_recipe(bad_code)
        # Short binary payload (<6 bytes)
        for n in range(1, 6):
            short_code = (
                RECIPE_PREFIX + base64.urlsafe_b64encode(b"\x01" * n).rstrip(b"=").decode("ascii")
            )
            with pytest.raises(RecipeValidationError):
                decode_recipe(short_code)

    def test_single_bit_flip_in_crc_or_payload_rejected(self) -> None:
        code = encode_profile_recipe(BUILTIN_PROFILES["fps_shooter"])
        prefix = code[: len(RECIPE_PREFIX)]
        body = code[len(prefix) :]
        raw = bytearray(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))

        # Flip 1 bit in CRC header (byte 0)
        mut_crc = bytearray(raw)
        mut_crc[0] ^= 0x01
        code_crc = prefix + base64.urlsafe_b64encode(mut_crc).rstrip(b"=").decode("ascii")
        with pytest.raises(RecipeValidationError):
            decode_recipe(code_crc)

        # Flip 1 bit in compressed stream body (middle byte)
        mut_body = bytearray(raw)
        mut_body[len(mut_body) // 2] ^= 0x04
        code_body = prefix + base64.urlsafe_b64encode(mut_body).rstrip(b"=").decode("ascii")
        with pytest.raises(RecipeValidationError):
            decode_recipe(code_body)

    def test_base64url_strictness_non_malleability_and_whitespace_flood(self) -> None:
        valid_code = encode_profile_recipe(BUILTIN_PROFILES["default"])
        body = valid_code[len(RECIPE_PREFIX) :]
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))

        # Try slight name variants until len(framed) % 3 != 0 (trailing base64 bits exist)
        malleable_body = ""
        for suffix in ("", "1", "12", "123", "1234"):
            cand = encode_triggers_recipe(
                TriggerConfigModel(), TriggerConfigModel(), name=f"M{suffix}"
            )
            b = cand[len(RECIPE_PREFIX) :]
            if len(b) % 4 in (2, 3):
                malleable_body = b
                break
        assert malleable_body
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last_idx = alphabet.index(malleable_body[-1])
        # Flip the lowest unused padding bit (guaranteed to decode to identical bytes!)
        mutated_last = alphabet[last_idx ^ 0x01]
        non_canonical = RECIPE_PREFIX + malleable_body[:-1] + mutated_last
        with pytest.raises(RecipeValidationError):
            decode_recipe(non_canonical)

        # Explicit '=' padding rejected
        padded_code = RECIPE_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii")
        if "=" not in padded_code:
            padded_code = RECIPE_PREFIX + malleable_body + "=" * (-len(malleable_body) % 4)
        with pytest.raises(RecipeValidationError):
            decode_recipe(padded_code)

        # Whitespace inside body, standard '+'/'/', len%4==1, empty body, wrong prefix
        bad_inputs: list[Any] = [
            None,
            b"DSB1:abcd",
            12345,
            ["DSB1:abcd"],
            "",
            RECIPE_PREFIX,
            "DSB2:" + body,
            "dsb1:" + body,
            RECIPE_PREFIX + body[:4] + " " + body[4:],
            RECIPE_PREFIX + body[:4] + "\n" + body[4:],
            RECIPE_PREFIX + body[:4] + "+" + body[5:],
            RECIPE_PREFIX + body[:4] + "/" + body[5:],
            RECIPE_PREFIX + "AAAAA",  # len % 4 == 1
            RECIPE_PREFIX + "A" * MAX_RECIPE_CHARS,  # len > MAX_RECIPE_CHARS
            " " * 1_000_000 + valid_code,  # 1MB whitespace-flood guard BEFORE strip()
        ]
        for bad in bad_inputs:
            with pytest.raises(RecipeValidationError):
                decode_recipe(bad)

    def test_strict_json_hardening_oracles(self) -> None:
        # Invalid UTF-8 bytes
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(b"\xff\xfe\xfd"))
        # Malformed JSON
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(b"{not json"))
        # Duplicate top-level key
        dup_top = b'{"v":1,"v":1,"n":"Dup","l":{},"r":{}}'
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(dup_top))
        # Duplicate nested key
        dup_nested = b'{"v":1,"n":"Dup","l":{"mode":"off","mode":"feedback"},"r":{}}'
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(dup_nested))
        # Non-finite JSON constants
        for tok in (b"NaN", b"Infinity", b"-Infinity"):
            raw = b'{"v":1,"n":"Bad","l":{"position":' + tok + b'},"r":{}}'
            with pytest.raises(RecipeValidationError):
                decode_recipe(_frame_raw_recipe(raw))
        # Deep nesting (> MAX_JSON_DEPTH == 6) for dicts & lists
        deep_dict: Any = 1
        for _ in range(MAX_JSON_DEPTH + 1):
            deep_dict = {"a": deep_dict}
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(json.dumps(deep_dict).encode("utf-8")))
        deep_list: Any = 1
        for _ in range(MAX_JSON_DEPTH + 1):
            deep_list = [deep_list]
        with pytest.raises(RecipeValidationError):
            decode_recipe(
                _frame_raw_recipe(
                    json.dumps({"v": 1, "n": "Deep", "l": deep_list, "r": {}}).encode("utf-8")
                )
            )
        # Extreme nesting triggering json RecursionError (< 8192B raw)
        extreme = b'{"a":' * 1200 + b"1" + b"}" * 1200
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(extreme))
        # Non-object roots
        for root in (b"[1,2,3]", b"42", b'"hello"', b"null", b"true"):
            with pytest.raises(RecipeValidationError):
                decode_recipe(_frame_raw_recipe(root))
        # Unknown top-level keys & missing required keys
        with pytest.raises(RecipeValidationError):
            decode_recipe(
                _frame_raw_recipe(
                    json.dumps({"v": 1, "n": "X", "l": {}, "r": {}, "evil": 1}).encode("utf-8")
                )
            )
        for omit in ("v", "n", "l", "r"):
            base = {"v": 1, "n": "X", "l": {}, "r": {}}
            del base[omit]
            with pytest.raises(RecipeValidationError):
                decode_recipe(_frame_raw_recipe(json.dumps(base).encode("utf-8")))
        # Wrong schema version including bool True == 1!
        for bad_v in (0, 2, -1, True, False, "1", 1.0, None):
            payload: dict[str, Any] = {"v": bad_v, "n": "X", "l": {}, "r": {}}
            with pytest.raises(RecipeValidationError):
                decode_recipe(_frame_raw_recipe(json.dumps(payload).encode("utf-8")))

    @pytest.mark.parametrize(
        "mutated_payload",
        [
            # Opcode firewall: injected opcode 0xFC/0xFD/0xFE & unknown/dangerous modes
            {"v": 1, "n": "X", "l": {"mode": "feedback", "opcode": 0xFC}, "r": {}},
            {"v": 1, "n": "X", "l": {"mode": "feedback", "opcode": 0xFD}, "r": {}},
            {"v": 1, "n": "X", "l": {"mode": "feedback", "opcode": 0xFE}, "r": {}},
            {"v": 1, "n": "X", "l": {"mode": "0xFC"}, "r": {}},
            {"v": 1, "n": "X", "l": {"mode": "calibration"}, "r": {}},
            {"v": 1, "n": "X", "l": {"mode": 1}, "r": {}},
            {"v": 1, "n": "X", "l": [1, 2, 3], "r": {}},
            # bool disguised as int across all integer fields
            {"v": 1, "n": "X", "l": {"mode": "feedback", "strength": True}, "r": {}},
            {"v": 1, "n": "X", "l": {"mode": "feedback", "position": False}, "r": {}},
            {
                "v": 1,
                "n": "X",
                "l": {"mode": "feedback", "zones": [True, 0, 0, 0, 0, 0, 0, 0, 0, 0]},
                "r": {},
            },
            {"v": 1, "n": "X", "l": {}, "r": {}, "rgb": [True, 0, 0]},
            {"v": 1, "n": "X", "l": {}, "r": {}, "pl": True},
            {"v": 1, "n": "X", "l": {}, "r": {}, "ml": False},
            {"v": 1, "n": "X", "l": {}, "r": {}, "speaker_volume": True},
            {"v": 1, "n": "X", "l": {}, "r": {}, "led_brightness": True},
            # float / str disguised as int
            {"v": 1, "n": "X", "l": {"mode": "feedback", "strength": 3.0}, "r": {}},
            {"v": 1, "n": "X", "l": {"mode": "feedback", "position": "2"}, "r": {}},
            {
                "v": 1,
                "n": "X",
                "l": {"mode": "feedback", "zones": [1.0, 0, 0, 0, 0, 0, 0, 0, 0, 0]},
                "r": {},
            },
            {"v": 1, "n": "X", "l": {}, "r": {}, "rgb": [0.0, 112, 243]},
            {"v": 1, "n": "X", "l": {}, "r": {}, "pl": 4.0},
            {"v": 1, "n": "X", "l": {}, "r": {}, "speaker_volume": 100.0},
            {"v": 1, "n": "X", "l": {}, "r": {}, "ah": 1},
            {"v": 1, "n": "X", "l": {}, "r": {}, "ah": "true"},
            # Out-of-range hardware mixer bounds
            {"v": 1, "n": "X", "l": {}, "r": {}, "speaker_volume": 256},
            {"v": 1, "n": "X", "l": {}, "r": {}, "speaker_volume": -1},
            {"v": 1, "n": "X", "l": {}, "r": {}, "headphone_volume": 128},
            {"v": 1, "n": "X", "l": {}, "r": {}, "mic_volume": 65},
            {"v": 1, "n": "X", "l": {}, "r": {}, "audio_control": 256},
            {"v": 1, "n": "X", "l": {}, "r": {}, "audio_control2": 256},
            {"v": 1, "n": "X", "l": {}, "r": {}, "led_brightness": 3},
            {"v": 1, "n": "X", "l": {}, "r": {}, "motor_power_reduction": 256},
            # RGB & zones shape/range violations
            {"v": 1, "n": "X", "l": {}, "r": {}, "rgb": [0, 112]},
            {"v": 1, "n": "X", "l": {}, "r": {}, "rgb": [0, 112, 256]},
            {"v": 1, "n": "X", "l": {"mode": "feedback", "zones": [0, 1, 2]}, "r": {}},
            {
                "v": 1,
                "n": "X",
                "l": {"mode": "feedback", "zones": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]},
                "r": {},
            },
            # Invalid mode bounds (enforced eagerly by TriggerEffect.encode())
            {
                "v": 1,
                "n": "X",
                "l": {"mode": "weapon", "position": 1, "end_position": 5, "strength": 7},
                "r": {},
            },
            {
                "v": 1,
                "n": "X",
                "l": {"mode": "weapon", "position": 5, "end_position": 5, "strength": 7},
                "r": {},
            },
            {
                "v": 1,
                "n": "X",
                "l": {
                    "mode": "bow",
                    "position": 6,
                    "end_position": 5,
                    "strength": 5,
                    "snap_force": 5,
                },
                "r": {},
            },
            {
                "v": 1,
                "n": "X",
                "l": {
                    "mode": "galloping",
                    "position": 2,
                    "end_position": 8,
                    "first_foot": 5,
                    "second_foot": 5,
                    "frequency": 6,
                },
                "r": {},
            },
            # Control chars & bad text in name/description
            {"v": 1, "n": "", "l": {}, "r": {}},
            {"v": 1, "n": "   ", "l": {}, "r": {}},
            {"v": 1, "n": "Evil\x00Name", "l": {}, "r": {}},
            {"v": 1, "n": "Evil\nName", "l": {}, "r": {}},
            {"v": 1, "n": "Evil\x7fName", "l": {}, "r": {}},
            {"v": 1, "n": "OK", "d": "Bad\rDesc", "l": {}, "r": {}},
            {"v": 1, "n": 123, "l": {}, "r": {}},
        ],
    )
    def test_firewall_strict_types_bounds_and_control_chars(
        self, mutated_payload: dict[str, Any]
    ) -> None:
        code = _frame_raw_recipe(json.dumps(mutated_payload).encode("utf-8"))
        with pytest.raises(RecipeValidationError):
            decode_recipe(code)

    def test_recipe_schema_version_constant(self) -> None:
        assert RECIPE_SCHEMA_VERSION == 1


# ===========================================================================
# PART 2: F8 Codemasters UDP & SCS SHM Hard Oracles
# ===========================================================================


class TestCodemastersUdpOracle:
    """Hard byte-offset oracles for Codemasters DiRT Rally 2.0 / EA WRC / DiRT 4 UDP."""

    def test_exact_264b_and_extended_packet_decoding(self) -> None:
        pkt = _encode_codemasters_raw(
            speed_ms=50.0,
            susp_vel=(0.4, 0.4, 0.4, 0.4),
            wheel_speed=(50.0, 50.0, 50.0, 50.0),
            throttle=0.82,
            brake=0.10,
            gear=4.0,
            g_lat=1.2,
            g_lon=1.6,
            rpm_div10=720.0,
            max_rpm_div10=800.0,
        )
        assert len(pkt) == CODEMASTERS_UDP_MIN_LEN == 264
        frame = parse_codemasters_udp(pkt)
        assert frame is not None
        assert frame.source == "codemasters"
        assert frame.is_race_on is True
        assert frame.speed_kmh == 180.0
        assert frame.rpm == pytest.approx(7200.0)
        assert frame.max_rpm == pytest.approx(8000.0)
        assert frame.gear == 4
        assert frame.throttle == pytest.approx(0.82)
        assert frame.brake == pytest.approx(0.10)
        assert frame.impact_g == 2.0  # hypot(1.2, 1.6) == 2.0
        assert frame.shift_light is True  # 7200/8000 == 0.90 >= 0.88
        assert frame.abs_active is False
        assert frame.tc_active is False
        assert frame.format_tag == "codemasters_udp_264b"

        # Extended >264B packet still unpacks first 264B cleanly with exact length tag
        ext_pkt = _encode_codemasters_raw(speed_ms=25.0, extra_bytes=b"\xab" * 36)
        ext_frame = parse_codemasters_udp(ext_pkt)
        assert ext_frame is not None
        assert ext_frame.speed_kmh == 90.0
        assert ext_frame.format_tag == "codemasters_udp_300b"

    def test_max_rpm_fallback_and_gears_mapping(self) -> None:
        # max_rpm <= 100 falls back to 8000.0
        for raw_max in (0.0, 5.0, 10.0, -50.0):
            f = parse_codemasters_udp(
                _encode_codemasters_raw(rpm_div10=400.0, max_rpm_div10=raw_max)
            )
            assert f is not None
            assert f.max_rpm == 8000.0
            assert f.shift_light is False

        # Gears: 0=N, 1..6, 10=R, -1=R, >12 clamped
        for raw_gear, expected in (
            (0.0, 0),
            (1.0, 1),
            (6.0, 6),
            (10.0, -1),
            (-1.0, -1),
            (15.0, 12),
        ):
            f = parse_codemasters_udp(_encode_codemasters_raw(gear=raw_gear))
            assert f is not None
            assert f.gear == expected

    def test_front_lockup_abs_and_rear_wheelspin_tc_and_kerb_monotonicity(self) -> None:
        # Front brake lockup: car at 40 m/s, front wheels locked to 5 m/s, brake 0.85
        lockup = parse_codemasters_udp(
            _encode_codemasters_raw(
                speed_ms=40.0,
                wheel_speed=(40.0, 40.0, 5.0, 5.0),
                brake=0.85,
                throttle=0.0,
            )
        )
        assert lockup is not None
        assert lockup.wheel_slip_front == pytest.approx(35.0 / 40.0)
        assert lockup.wheel_slip_rear == pytest.approx(0.0)
        assert lockup.abs_active is True
        assert lockup.tc_active is False
        cmd_abs = map_telemetry_to_output(lockup)
        assert cmd_abs.left_trigger is not None
        assert cmd_abs.left_trigger.mode == "vibration"

        # Rear wheelspin: car at 10 m/s, rear wheels spinning at 35 m/s, throttle 0.90
        wheelspin = parse_codemasters_udp(
            _encode_codemasters_raw(
                speed_ms=10.0,
                wheel_speed=(35.0, 35.0, 10.0, 10.0),
                throttle=0.90,
                brake=0.0,
            )
        )
        assert wheelspin is not None
        assert wheelspin.wheel_slip_rear == pytest.approx(25.0 / 35.0)
        assert wheelspin.tc_active is True
        assert wheelspin.abs_active is False
        cmd_tc = map_telemetry_to_output(wheelspin)
        assert cmd_tc.right_trigger is not None
        assert cmd_tc.right_trigger.mode == "vibration"

        # Suspension velocity -> kerb_vibration monotonicity
        kerb_values = []
        for sv in (0.0, 0.3, 0.8, 1.5, 3.0):
            f = parse_codemasters_udp(_encode_codemasters_raw(susp_vel=(sv, sv, sv, sv)))
            assert f is not None
            kerb_values.append(f.kerb_vibration)
        assert kerb_values[0] == 0.0
        assert kerb_values == sorted(kerb_values)
        assert kerb_values[-1] == 1.0
        assert kerb_values[2] > kerb_values[1] > kerb_values[0]

    def test_idle_packet_nan_inf_sanitization_and_truncation(self) -> None:
        # All-zero idle packet -> is_race_on=False, slip=0.0
        idle = parse_codemasters_udp(bytes(264))
        assert idle is not None
        assert idle.is_race_on is False
        assert idle.wheel_slip_front == 0.0
        assert idle.wheel_slip_rear == 0.0

        # NaN / +Inf / -Inf sanitization
        poison = _encode_codemasters_raw(
            time_s=float("nan"),
            speed_ms=float("inf"),
            susp_vel=(float("nan"), float("-inf"), float("inf"), 0.0),
            wheel_speed=(float("nan"), float("inf"), float("-inf"), 0.0),
            throttle=float("nan"),
            brake=float("-inf"),
            gear=float("nan"),
            g_lat=float("inf"),
            g_lon=float("-inf"),
            rpm_div10=float("nan"),
            max_rpm_div10=float("inf"),
        )
        sanitized = parse_codemasters_udp(poison)
        assert sanitized is not None
        assert math.isfinite(sanitized.speed_kmh) and sanitized.speed_kmh == 0.0
        assert math.isfinite(sanitized.rpm) and sanitized.rpm == 0.0
        assert sanitized.max_rpm == 8000.0
        assert sanitized.gear == 0
        assert sanitized.impact_g == 0.0
        assert sanitized.kerb_vibration == 0.0

        # Truncated (<264B) and oversized (>1024B) packets -> None; 1024B upper bound accepted
        for size in (0, 64, 263, 1025, 1352):
            assert parse_codemasters_udp(bytes(size)) is None
        at_cap = parse_codemasters_udp(_encode_codemasters_raw(extra_bytes=b"\x00" * (1024 - 264)))
        assert at_cap is not None and at_cap.format_tag == "codemasters_udp_1024b"


class TestScsShmOracle:
    """Hard byte-offset oracles for RenCloud scs-sdk-plugin (rev 12) ETS2 / ATS SHM."""

    def test_game_tags_and_placeholder_byte_isolation(self) -> None:
        # ETS2 (1), ATS (2), Unknown (0)
        for game_id, expected_tag in ((1, "scs_ets2_shm"), (2, "scs_ats_shm"), (0, "scs_shm")):
            f = parse_scs_telemetry(_encode_scs_raw(game=game_id))
            assert f is not None
            assert f.is_race_on is True
            assert f.format_tag == expected_tag

        # sdkActive=False with garbage non-zero bytes in placeHolder[3] -> MUST be inactive!
        inactive = parse_scs_telemetry(
            _encode_scs_raw(sdk_active=False, placeholder1=b"\xff\xaa\x55", game=1)
        )
        assert inactive is not None
        assert inactive.is_race_on is False
        assert inactive.format_tag == "scs_ets2_shm"

        # paused=True with garbage in placeHolder2[3] -> MUST be inactive!
        paused = parse_scs_telemetry(
            _encode_scs_raw(paused=True, placeholder2=b"\xde\xad\xbe", game=2)
        )
        assert paused is not None
        assert paused.is_race_on is False
        assert paused.format_tag == "scs_ats_shm"

        # paused=False with non-zero garbage in placeHolder2[3] -> MUST STILL be active!
        not_paused = parse_scs_telemetry(
            _encode_scs_raw(paused=False, placeholder2=b"\xff\xff\xff", game=1)
        )
        assert not_paused is not None
        assert not_paused.is_race_on is True

    def test_sizes_speed_rpm_gear_throttle_brake_and_zone6_acceleration(self) -> None:
        # 1640B (Zones 1..5 only): Zone 6 impact_g must be 0.0
        f_1640 = parse_scs_telemetry(
            _encode_scs_raw(
                size=SCS_SHM_MIN_LEN,
                speed_ms=-10.0,  # Reverse negative speed -> positive 36.0 km/h
                engine_rpm=1980.0,
                engine_rpm_max=2200.0,
                gear=-2,
                user_throttle=0.2,
                game_throttle=0.75,
                user_brake=0.6,
                game_brake=0.1,
            )
        )
        assert f_1640 is not None
        assert f_1640.speed_kmh == 36.0
        assert f_1640.rpm == pytest.approx(1980.0)
        assert f_1640.max_rpm == pytest.approx(2200.0)
        assert f_1640.shift_light is True  # 1980/2200 == 0.90 >= 0.88
        assert f_1640.gear == -2
        assert f_1640.throttle == pytest.approx(0.75)
        assert f_1640.brake == pytest.approx(0.6)
        assert f_1640.impact_g == 0.0

        # 2000B and 32768B (with Zone 6 accelerationX/Y/Z at offset 1892)
        for sz in (SCS_SHM_READ_LEN, 32768):
            f_full = parse_scs_telemetry(
                _encode_scs_raw(
                    size=sz,
                    speed_ms=25.0,
                    engine_rpm=1100.0,
                    engine_rpm_max=0.0,  # Fallback to 2500.0
                    gear=12,
                    accel_xyz=(9.81, 0.0, 0.0),
                )
            )
            assert f_full is not None
            assert f_full.speed_kmh == 90.0
            assert f_full.max_rpm == 2500.0
            assert f_full.shift_light is False
            assert f_full.gear == 12
            assert f_full.impact_g == 1.0

        # Neutral gear == 0
        f_neutral = parse_scs_telemetry(_encode_scs_raw(gear=0))
        assert f_neutral is not None
        assert f_neutral.gear == 0

    def test_retarder_motor_brake_park_brake_and_air_pressure_warnings(self) -> None:
        # Retarder with explicit step count
        f_ret = parse_scs_telemetry(
            _encode_scs_raw(retarder_steps=4, retarder_brake=4, user_brake=0.0)
        )
        assert f_ret is not None
        assert f_ret.brake_pressure == pytest.approx(0.75)
        assert f_ret.kerb_vibration == pytest.approx(0.35)

        # Retarder off with steps==0 returns 0.0
        f_ret_zero = parse_scs_telemetry(
            _encode_scs_raw(retarder_steps=0, retarder_brake=0, user_brake=0.0)
        )
        assert f_ret_zero is not None
        assert f_ret_zero.brake_pressure == 0.0
        assert f_ret_zero.kerb_vibration == 0.0

        # Retarder fallback divisor (/ 5.0) when retarder_steps == 0
        f_ret_fb = parse_scs_telemetry(
            _encode_scs_raw(retarder_steps=0, retarder_brake=3, user_brake=0.0)
        )
        assert f_ret_fb is not None
        assert f_ret_fb.brake_pressure == pytest.approx(0.6 * 0.75)
        assert f_ret_fb.kerb_vibration == pytest.approx(0.6 * 0.35)

        # Motor brake
        f_mb = parse_scs_telemetry(_encode_scs_raw(motor_brake=True, user_brake=0.0))
        assert f_mb is not None
        assert f_mb.brake_pressure == pytest.approx(0.55)
        assert f_mb.kerb_vibration == pytest.approx(0.25)

        # Park brake -> handbrake=True -> cyan lightbar RGB (56, 189, 248)!
        f_pb = parse_scs_telemetry(_encode_scs_raw(park_brake=True))
        assert f_pb is not None
        assert f_pb.handbrake is True
        cmd_pb = map_telemetry_to_output(f_pb)
        assert cmd_pb.lightbar_rgb == (56, 189, 248)

        # Air pressure warning -> abs_vibration=0.40, L2 vibration
        f_aw = parse_scs_telemetry(_encode_scs_raw(air_warn=True, user_brake=0.0))
        assert f_aw is not None
        assert f_aw.abs_active is False
        assert f_aw.abs_vibration == pytest.approx(0.40)
        assert f_aw.brake_pressure == pytest.approx(0.45)
        cmd_aw = map_telemetry_to_output(f_aw)
        assert cmd_aw.left_trigger is not None
        assert cmd_aw.left_trigger.mode == "vibration"

        # Air pressure emergency -> abs_active=True, abs_vibration=0.85, L2 vibration
        f_ae = parse_scs_telemetry(_encode_scs_raw(air_emerg=True, user_brake=0.0))
        assert f_ae is not None
        assert f_ae.abs_active is True
        assert f_ae.abs_vibration == pytest.approx(0.85)
        assert f_ae.brake_pressure == pytest.approx(0.90)
        cmd_ae = map_telemetry_to_output(f_ae)
        assert cmd_ae.left_trigger is not None
        assert cmd_ae.left_trigger.mode == "vibration"

    def test_nan_inf_sanitization_and_truncation(self) -> None:
        poison = _encode_scs_raw(
            speed_ms=float("nan"),
            engine_rpm=float("-inf"),
            engine_rpm_max=float("inf"),
            user_throttle=float("nan"),
            user_brake=float("inf"),
            game_throttle=float("-inf"),
            game_brake=float("nan"),
            accel_xyz=(float("nan"), float("inf"), float("-inf")),
        )
        f = parse_scs_telemetry(poison)
        assert f is not None
        assert f.speed_kmh == 0.0
        assert f.rpm == 0.0
        assert f.max_rpm == 2500.0
        assert f.throttle == 0.0
        assert f.brake == 0.0
        assert f.impact_g == 0.0

        for sz in (0, 64, 1639):
            assert parse_scs_telemetry(bytes(sz)) is None

        # Extreme float32 (+/-3.4e38) and -0.0 stay strictly JSON-safe with zero -0.0 leakage
        for val in (3.4e38, -3.4e38, -0.0):
            f_ext = parse_scs_telemetry(
                _encode_scs_raw(
                    speed_ms=val,
                    engine_rpm=val,
                    engine_rpm_max=val,
                    user_throttle=val,
                    user_brake=val,
                    game_throttle=val,
                    game_brake=val,
                    accel_xyz=(val, -val, val),
                )
            )
            assert f_ext is not None
            payload = f_ext.to_dict()
            json.dumps(payload, allow_nan=False)
            for v in payload.values():
                if isinstance(v, float):
                    assert math.isfinite(v)
                    assert not (v == 0.0 and math.copysign(1.0, v) < 0.0)


# ===========================================================================
# PART 3: Receiver Integration (Loopback UDP, Persistent SCS SHM, Safety)
# ===========================================================================


class TestReceiverIntegrationF8:
    """Loopback Codemasters UDP, persistent SCS Win32 SHM lifecycle, and 7-source safety."""

    def test_codemasters_loopback_udp_and_trailing_malformed_datagram(self) -> None:
        assert DEFAULT_CODEMASTERS_PORT == 20778
        received: list[TelemetryFrame] = []
        mgr = TelemetryManager(
            on_frame=lambda frame, _cmd: received.append(frame),
            forza_port=-1,
            f1_port=-1,
            beamng_port=-1,
            codemasters_port=0,
            shm_reader=lambda _n, _s: None,
        )

        async def _run() -> TelemetryFrame | None:
            object.__setattr__(mgr, "_safe_poll_once", lambda: None)
            status = await mgr.start(poll_hz=60.0)
            try:
                assert mgr._task is not None
                port = mgr.bound_ports["codemasters"]
                assert port > 0
                assert status["ports"]["codemasters"] == port
                sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    valid_pkt = _encode_codemasters_raw(speed_ms=33.33, rpm_div10=610.0)
                    sender.sendto(valid_pkt, ("127.0.0.1", port))
                    # Trailing malformed datagram MUST NOT drop the preceding valid packet!
                    sender.sendto(b"malformed_short", ("127.0.0.1", port))
                    await asyncio.sleep(0.02)
                    return mgr.poll_once()
                finally:
                    sender.close()
            finally:
                await mgr.stop()

        polled = asyncio.run(_run())
        assert polled is not None
        assert polled.source == "codemasters"
        assert polled.speed_kmh == 120.0
        assert len(received) == 1
        assert mgr.get_status()["packets_by_source"]["codemasters"] == 1

        # Direct ingest_raw_udp check (valid + invalid) and all-malformed batch
        assert mgr.ingest_raw_udp("codemasters", b"too_short") is None
        assert mgr._ingest_udp_batch("codemasters", [b"bad1", b"bad2"]) is None
        direct = mgr.ingest_raw_udp("codemasters", _encode_codemasters_raw(speed_ms=20.0))
        assert direct is not None and direct.speed_kmh == 72.0

    @allow_mock("WAIVER-012")
    def test_persistent_win32_scs_shm_full_lifecycle(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert SCS_SHM_NAME == r"Local\SCSTelemetry"
        backing = ctypes.create_string_buffer(SCS_SHM_READ_LEN)
        state = {"present": True, "opens": 0, "closes": 0}

        def _write_shm(payload: bytes) -> None:
            ctypes.memmove(backing, payload, len(payload))

        class _FakeK32:
            def OpenFileMappingW(self, _a: int, _inh: bool, name: str) -> int:  # noqa: N802
                if name == SCS_SHM_NAME and state["present"]:
                    state["opens"] += 1
                    return 0x7777
                return 0

            def MapViewOfFile(  # noqa: N802
                self, _h: int, _a: int, _hi: int, _lo: int, _sz: int
            ) -> int:
                return ctypes.addressof(backing)

            def UnmapViewOfFile(self, _v: int) -> bool:  # noqa: N802
                return True

            def CloseHandle(self, _h: int) -> bool:  # noqa: N802
                state["closes"] += 1
                return True

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(
            "dualsense_bridge.telemetry.receivers._get_kernel32_shm", lambda: _FakeK32()
        )
        events: list[TelemetryFrame] = []
        mgr = TelemetryManager(
            on_frame=lambda f, _c: events.append(f),
            forza_port=-1,
            f1_port=-1,
            beamng_port=-1,
            codemasters_port=-1,
        )
        scs_view = mgr._shm_views["scs"]
        try:
            # 1. Active ETS2 frame (time=500) -> dispatched, persistent handle mapped
            _write_shm(_encode_scs_raw(timestamp=500, game=1, speed_ms=20.0))
            f1 = mgr.poll_once()
            assert f1 is not None and f1.is_race_on is True and f1.format_tag == "scs_ets2_shm"
            assert scs_view.is_mapped is True

            # 2. Same timestamp=500 -> deduplicated (returns None), stays mapped
            assert mgr.poll_once() is None
            assert scs_view.is_mapped is True
            assert len(events) == 1

            # 3. New timestamp=501 -> dispatched
            _write_shm(_encode_scs_raw(timestamp=501, game=1, speed_ms=25.0))
            f2 = mgr.poll_once()
            assert f2 is not None and f2.speed_kmh == 90.0

            # 4. Pause (paused=True) -> emits pause frame AND closes persistent SHM handle!
            _write_shm(_encode_scs_raw(timestamp=501, game=1, paused=True))
            f_pause = mgr.poll_once()
            assert f_pause is not None
            assert f_pause.is_race_on is False
            assert f_pause.format_tag == "scs_ets2_shm"
            assert scs_view.is_mapped is False
            opens_after_pause = state["opens"]

            # 5. Immediate poll during probe throttle -> None, stays closed, no reopen storm
            _write_shm(_encode_scs_raw(timestamp=501, game=1, paused=False, speed_ms=22.0))
            assert mgr.poll_once() is None
            assert scs_view.is_mapped is False
            assert state["opens"] == opens_after_pause

            # 6. After probe interval expires -> reopens & resumes even on same time=501!
            scs_view._next_probe_at = 0.0
            f_resume = mgr.poll_once()
            assert f_resume is not None and f_resume.is_race_on is True
            assert scs_view.is_mapped is True

            # 7. Disconnect via sdkActive=False -> emits pause frame AND closes handle!
            _write_shm(_encode_scs_raw(timestamp=502, game=2, sdk_active=False))
            f_disc = mgr.poll_once()
            assert f_disc is not None
            assert f_disc.is_race_on is False
            assert f_disc.format_tag == "scs_ats_shm"
            assert scs_view.is_mapped is False
        finally:
            asyncio.run(mgr.stop())

    def test_scs_disconnect_none_and_short_corrupt_shm_never_poisons_dedup(self) -> None:
        shm_state: dict[str, bytes | None] = {SCS_SHM_NAME: None}
        mgr = TelemetryManager(
            forza_port=-1,
            f1_port=-1,
            beamng_port=-1,
            codemasters_port=-1,
            shm_reader=lambda name, _sz: shm_state.get(name),
        )
        # 1. Short corrupt buffer carrying timestamp=999 BEFORE active must NOT poison dedup!
        corrupt = bytearray(100)
        corrupt[0] = 1
        struct.pack_into("<Q", corrupt, 8, 999)
        shm_state[SCS_SHM_NAME] = bytes(corrupt)
        assert mgr.poll_once() is None

        # 2. Valid frame with the SAME timestamp=999 MUST be accepted!
        shm_state[SCS_SHM_NAME] = _encode_scs_raw(timestamp=999, game=1, speed_ms=15.0)
        f_ok = mgr.poll_once()
        assert f_ok is not None and f_ok.is_race_on is True and f_ok.speed_kmh == 54.0

        # 3. Mapping disappears (returns None) while active -> emits pause frame
        shm_state[SCS_SHM_NAME] = None
        f_gone = mgr.poll_once()
        assert f_gone is not None and f_gone.is_race_on is False and f_gone.format_tag == "scs_shm"
        # Repeated None does not spam pause frames
        assert mgr.poll_once() is None

        # 4. Active again, then short corrupt buffer -> emits pause & resets dedup cleanly
        shm_state[SCS_SHM_NAME] = _encode_scs_raw(timestamp=1001, game=2, speed_ms=10.0)
        assert mgr.poll_once() is not None
        shm_state[SCS_SHM_NAME] = bytes(corrupt)
        f_corrupt_pause = mgr.poll_once()
        assert f_corrupt_pause is not None and f_corrupt_pause.is_race_on is False
        shm_state[SCS_SHM_NAME] = _encode_scs_raw(timestamp=1001, game=2, speed_ms=10.0)
        f_recovered = mgr.poll_once()
        assert f_recovered is not None and f_recovered.is_race_on is True

    def test_simulate_frame_and_opcode_safety_across_all_seven_sources(self) -> None:
        all_sources: tuple[TelemetrySource, ...] = (
            "forza",
            "f1",
            "ac_acc",
            "ac_evo",
            "beamng",
            "codemasters",
            "scs",
        )
        mgr = TelemetryManager(
            forza_port=-1,
            f1_port=-1,
            beamng_port=-1,
            codemasters_port=-1,
            shm_reader=lambda _n, _s: None,
        )
        for src in all_sources:
            for kwargs in (
                {"is_race_on": False},
                {"abs_active": True, "brake": 0.9, "wheel_slip_front": 0.8},
                {"tc_active": True, "throttle": 0.9, "wheel_slip_rear": 0.8},
                {"kerb_vibration": 0.7, "handbrake": True},
                {"speed_kmh": 240.0, "rpm": 7600.0, "max_rpm": 8000.0},
            ):
                frame, cmd = mgr.simulate_frame(src, **kwargs)
                assert frame.source == src
                assert cmd.left_trigger is not None
                assert cmd.right_trigger is not None
                for trig in (cmd.left_trigger, cmd.right_trigger):
                    raw_block = trig.encode()
                    assert raw_block[0] in ALLOWED_TRIGGER_OPCODES
                    assert raw_block[0] not in DANGEROUS_TRIGGER_OPCODES
        counts = mgr.get_status()["packets_by_source"]
        assert counts["codemasters"] == 5
        assert counts["scs"] == 5
        assert set(counts.keys()) == set(all_sources)


class TestDualReviewHardeningRegressions:
    """Regression oracles for dual-review findings (A1-A6 / B1-B6)."""

    @pytest.mark.parametrize(
        "bad_escape",
        [
            r"\ud800",  # Unpaired high surrogate
            r"\udfff",  # Unpaired low surrogate
            r"\ud83d",  # Truncated emoji surrogate
            r"\u0080",  # C1 control start
            r"\u0085",  # C1 NEL
            r"\u009f",  # C1 control end
            r"\u2028",  # Unicode line separator
            r"\u2029",  # Unicode paragraph separator
            r"\u202a",  # Bidi LRE
            r"\u202e",  # Bidi RLO
            r"\u2066",  # Bidi LRI
            r"\u2069",  # Bidi PDI
        ],
    )
    def test_unpaired_surrogates_c1_bidi_and_separators_rejected(self, bad_escape: str) -> None:
        raw_name = ('{"v":1,"n":"Bad' + bad_escape + 'Name","l":{},"r":{}}').encode("utf-8")
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(raw_name))

        raw_desc = ('{"v":1,"n":"OK","d":"Bad' + bad_escape + 'Desc","l":{},"r":{}}').encode(
            "utf-8"
        )
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(raw_desc))

        bad_char = json.loads(f'"{bad_escape}"')
        with pytest.raises(RecipeValidationError):
            encode_triggers_recipe(TriggerConfigModel(), TriggerConfigModel(), name=f"X{bad_char}Y")
        dec = decode_recipe(encode_profile_recipe(BUILTIN_PROFILES["default"]))
        with pytest.raises(RecipeValidationError):
            dec.to_profile("valid_id", name=f"X{bad_char}Y")
        with pytest.raises(RecipeValidationError):
            dec.to_profile("valid_id", description=f"X{bad_char}Y")

    def test_valid_emoji_surrogate_pair_allowed_and_roundtrips(self) -> None:
        raw_emoji = b'{"v":1,"n":"Rocket \\ud83d\\ude80","d":"Fast \\ud83c\\udfce","l":{},"r":{}}'
        dec = decode_recipe(_frame_raw_recipe(raw_emoji))
        assert dec.name == "Rocket \U0001f680"
        assert dec.description == "Fast \U0001f3ce"
        prof = dec.to_profile("rocket_emoji")
        assert prof.name == "Rocket \U0001f680"
        assert decode_recipe(encode_profile_recipe(prof)).name == "Rocket \U0001f680"

    @pytest.mark.parametrize("bad_id", [None, 123, ["id"], {"id": "x"}])
    def test_to_profile_non_string_profile_id_raises_recipe_validation_error(
        self, bad_id: Any
    ) -> None:
        dec = decode_recipe(encode_profile_recipe(BUILTIN_PROFILES["default"]))
        with pytest.raises(RecipeValidationError):
            dec.to_profile(bad_id)

    def test_exact_decompressed_boundary_and_zlib_framing_attacks(self) -> None:
        # Exact 8192B valid JSON accepted; 8193B valid JSON rejected
        prefix = b'{"v":1,"n":"Exact","l":{"mode":"off","zones":null},"r":{'
        suffix = b"}}"
        exact_json = prefix + b" " * (MAX_DECOMPRESSED_BYTES - len(prefix) - len(suffix)) + suffix
        assert len(exact_json) == MAX_DECOMPRESSED_BYTES
        dec_exact = decode_recipe(_frame_raw_recipe(exact_json))
        assert dec_exact.name == "Exact"
        assert dec_exact.left_trigger.zones is None

        over_pad = b" " * (MAX_DECOMPRESSED_BYTES + 1 - len(prefix) - len(suffix))
        over_json = prefix + over_pad + suffix
        assert len(over_json) == MAX_DECOMPRESSED_BYTES + 1
        with pytest.raises(RecipeValidationError):
            decode_recipe(_frame_raw_recipe(over_json))

        valid_json = b'{"v":1,"n":"OK","l":{},"r":{}}'
        crc = zlib.crc32(valid_json) & 0xFFFFFFFF

        def _wrap(stream: bytes, hdr_crc: int = crc) -> str:
            framed = struct.pack(">I", hdr_crc) + stream
            return RECIPE_PREFIX + base64.urlsafe_b64encode(framed).rstrip(b"=").decode("ascii")

        # Raw deflate (wbits=-15)
        raw_comp = zlib.compressobj(level=9, wbits=-15)
        raw_deflate = raw_comp.compress(valid_json) + raw_comp.flush()
        with pytest.raises(RecipeValidationError):
            decode_recipe(_wrap(raw_deflate))

        # Gzip (wbits=31)
        gz_comp = zlib.compressobj(level=9, wbits=31)
        gz_stream = gz_comp.compress(valid_json) + gz_comp.flush()
        with pytest.raises(RecipeValidationError):
            decode_recipe(_wrap(gz_stream))

        # Zlib with preset dictionary (FDICT)
        dict_comp = zlib.compressobj(level=9, zdict=b"preset_dict_bytes")
        fdict_stream = dict_comp.compress(valid_json) + dict_comp.flush()
        with pytest.raises(RecipeValidationError):
            decode_recipe(_wrap(fdict_stream))

        # Concatenated valid zlib streams (second stream left in unused_data)
        z1 = zlib.compress(valid_json, level=9)
        with pytest.raises(RecipeValidationError):
            decode_recipe(_wrap(z1 + z1))

        # CRC32 computed over compressed bytes instead of raw JSON bytes
        comp_crc = zlib.crc32(z1) & 0xFFFFFFFF
        assert comp_crc != crc
        with pytest.raises(RecipeValidationError):
            decode_recipe(_wrap(z1, hdr_crc=comp_crc))

        # Additional mode-bound rejections: bow end_position=9, machine end_position <= position
        for bad_trig in (
            {"mode": "bow", "position": 2, "end_position": 9, "strength": 5, "snap_force": 5},
            {
                "mode": "machine",
                "position": 5,
                "end_position": 5,
                "amplitude_a": 3,
                "amplitude_b": 5,
                "frequency": 20,
            },
        ):
            payload = {"v": 1, "n": "BadBounds", "l": bad_trig, "r": {}}
            with pytest.raises(RecipeValidationError):
                decode_recipe(_frame_raw_recipe(json.dumps(payload).encode("utf-8")))

    def test_codemasters_negative_wheels_fractional_gears_and_extreme_float32(self) -> None:
        # Negative wheel speeds take abs() -> match speed_ms with 0 slip
        f_neg = parse_codemasters_udp(
            _encode_codemasters_raw(speed_ms=30.0, wheel_speed=(-30.0, -30.0, -30.0, -30.0))
        )
        assert f_neg is not None
        assert f_neg.wheel_slip_front == 0.0
        assert f_neg.wheel_slip_rear == 0.0

        # Fractional gears: -0.0 -> 0, -0.1 -> -1, 9.6 -> -1 (rounds to 10), 10.4 -> -1
        for raw_g, expected in ((-0.0, 0), (-0.1, -1), (9.6, -1), (10.4, -1)):
            fg = parse_codemasters_udp(_encode_codemasters_raw(gear=raw_g))
            assert fg is not None and fg.gear == expected

        # Extreme finite float32 values (+/-3.4e38) remain finite and never overflow
        for val in (3.4e38, -3.4e38):
            fe = parse_codemasters_udp(
                _encode_codemasters_raw(
                    speed_ms=val,
                    susp_vel=(val, -val, val, -val),
                    wheel_speed=(val, val, -val, -val),
                    throttle=val,
                    brake=val,
                    gear=val,
                    g_lat=val,
                    g_lon=-val,
                    rpm_div10=val,
                    max_rpm_div10=val,
                )
            )
            assert fe is not None
            assert math.isfinite(fe.speed_kmh)
            assert math.isfinite(fe.rpm)
            assert math.isfinite(fe.max_rpm)
            assert math.isfinite(fe.impact_g)
            assert -1 <= fe.gear <= 12

    def test_scs_edge_cases_stop_reset_and_ac_paused_coexistence(self) -> None:
        # retarder_brake > retarder_steps clamps ratio to 1.0
        f_clamped = parse_scs_telemetry(
            _encode_scs_raw(retarder_steps=3, retarder_brake=9, user_brake=0.0)
        )
        assert f_clamped is not None
        assert f_clamped.brake_pressure == pytest.approx(0.75)
        assert f_clamped.kerb_vibration == pytest.approx(0.35)

        # 1903B (<1904) safely skips Zone 6 acceleration
        f_1903 = parse_scs_telemetry(_encode_scs_raw(size=1903, accel_xyz=(9.81, 0.0, 0.0)))
        assert f_1903 is not None and f_1903.impact_g == 0.0

        # engineRpmMax == 100.0 falls back to 2500.0
        f_rpm_fb = parse_scs_telemetry(_encode_scs_raw(engine_rpm_max=100.0))
        assert f_rpm_fb is not None and f_rpm_fb.max_rpm == 2500.0

        # AC paused (pkt_id=0) + SCS live coexistence returns live SCS frame
        ac_paused = bytearray(800)  # pkt_id == 0
        shm_both: dict[str, bytes | None] = {
            r"Local\acpmf_physics": bytes(ac_paused),
            r"Local\acevo_pmf_physics": None,
            SCS_SHM_NAME: _encode_scs_raw(timestamp=777, game=2, speed_ms=20.0),
        }
        mgr_coex = TelemetryManager(
            forza_port=-1,
            f1_port=-1,
            beamng_port=-1,
            codemasters_port=-1,
            shm_reader=lambda n, _s: shm_both.get(n),
        )
        f_live = mgr_coex.poll_once()
        assert f_live is not None and f_live.source == "scs" and f_live.format_tag == "scs_ats_shm"

        # stop() resets _scs_active & _last_scs_time so restart avoids stale pause/dedup
        async def _check_stop_reset() -> None:
            shm_restart: dict[str, bytes | None] = {
                SCS_SHM_NAME: _encode_scs_raw(timestamp=500, game=1, speed_ms=15.0)
            }
            mgr = TelemetryManager(
                forza_port=-1,
                f1_port=-1,
                beamng_port=-1,
                codemasters_port=-1,
                shm_reader=lambda n, _s: shm_restart.get(n),
            )
            await mgr.start(poll_hz=60.0)
            assert mgr._task is not None
            mgr._task.cancel()
            f_before = mgr.poll_once()
            assert f_before is not None and f_before.is_race_on is True
            await mgr.stop()

            # After stop(), absent SHM must NOT emit a spurious pause frame
            shm_restart[SCS_SHM_NAME] = None
            assert mgr.poll_once() is None

            # And restarting with the SAME timestamp=500 MUST dispatch cleanly (not deduplicated!)
            shm_restart[SCS_SHM_NAME] = _encode_scs_raw(timestamp=500, game=1, speed_ms=18.0)
            await mgr.start(poll_hz=60.0)
            assert mgr._task is not None
            mgr._task.cancel()
            f_after = mgr.poll_once()
            assert f_after is not None and f_after.is_race_on is True and f_after.speed_kmh == 64.8
            await mgr.stop()

        asyncio.run(_check_stop_reset())
