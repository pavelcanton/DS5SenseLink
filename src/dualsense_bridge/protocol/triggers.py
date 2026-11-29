"""Adaptive Trigger models, Nielk1 byte encoders, preset library, and safety firewall."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

from dualsense_bridge.protocol.constants import (
    ALLOWED_TRIGGER_OPCODES,
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    OFFICIAL_TRIGGER_OPCODES,
    TRIGGER_BLOCK_SIZE,
    TriggerOpcode,
)
from dualsense_bridge.protocol.crc32 import _validate_byte_buffer

TriggerModeName = Literal[
    "off",
    "feedback",
    "weapon",
    "vibration",
    "bow",
    "galloping",
    "machine",
]

TriggerSide = Literal["left", "right"]

_VALID_TRIGGER_MODES: frozenset[str] = frozenset(
    {"off", "feedback", "weapon", "vibration", "bow", "galloping", "machine"}
)


class UnsafeTriggerOpcodeError(ValueError):
    """Raised when a dangerous (0xFC-0xFE), deprecated, or unknown trigger opcode is encountered."""


def validate_trigger_opcode(opcode: int, *, allow_unofficial: bool = True) -> None:
    """Enforce the strict DualSense adaptive trigger opcode firewall."""
    if not isinstance(allow_unofficial, bool):
        raise TypeError(f"allow_unofficial must be bool, got {type(allow_unofficial).__name__}")
    if isinstance(opcode, bool) or not isinstance(opcode, int):
        raise UnsafeTriggerOpcodeError(
            f"Trigger opcode must be an int (not bool), got {type(opcode).__name__}: {opcode!r}"
        )
    if not 0 <= opcode <= 0xFF:
        raise UnsafeTriggerOpcodeError(f"Trigger opcode out of byte range: {opcode}")
    if opcode in DANGEROUS_TRIGGER_OPCODES:
        raise UnsafeTriggerOpcodeError(
            f"Blocked dangerous debug trigger opcode 0x{opcode:02X} "
            "(risk of corrupting DualSense trigger firmware until physical reset)."
        )
    if opcode in DEPRECATED_TRIGGER_OPCODES:
        raise UnsafeTriggerOpcodeError(
            f"Blocked deprecated legacy trigger opcode 0x{opcode:02X}; "
            "use official 10-zone opcodes (0x05, 0x21, 0x25, 0x26)."
        )
    allowed = ALLOWED_TRIGGER_OPCODES if allow_unofficial else OFFICIAL_TRIGGER_OPCODES
    if opcode not in allowed:
        raise UnsafeTriggerOpcodeError(
            f"Trigger opcode 0x{opcode:02X} is not permitted by current safety policy."
        )


def validate_raw_trigger_block(
    block: bytes | bytearray | memoryview,
    *,
    allow_unofficial: bool = True,
) -> bytes:
    """Validate an 11-byte raw trigger block against the opcode firewall."""
    buf = _validate_byte_buffer(block, "block")
    if type(buf) is bytes:
        raw = buf
    elif isinstance(buf, memoryview):
        raw = buf.tobytes()
    else:
        with memoryview(buf) as mv:
            raw = mv.tobytes()
    if len(raw) != TRIGGER_BLOCK_SIZE:
        raise ValueError(
            f"Trigger block must be exactly {TRIGGER_BLOCK_SIZE} bytes, got {len(raw)}"
        )
    validate_trigger_opcode(raw[0], allow_unofficial=allow_unofficial)
    return raw


def _require_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int (not bool), got {type(value).__name__}")
    return value


def _check_range(name: str, value: int, low: int, high: int) -> None:
    val = _require_int(name, value)
    if not low <= val <= high:
        raise ValueError(f"{name} must be in [{low}, {high}], got {val}")


def _pack_10_zones(zones: tuple[int, ...]) -> tuple[int, int, int, int, int, int]:
    """Pack 10-zone enable bitmask (10 bits) and 3-bit forces (30 bits) per Nielk1 spec."""
    active_mask = 0
    force_bits = 0
    for idx, level in enumerate(zones):
        if level > 0:
            active_mask |= 1 << idx
            force_bits |= ((level - 1) & 0x07) << (3 * idx)
    return (
        active_mask & 0xFF,
        (active_mask >> 8) & 0x03,
        force_bits & 0xFF,
        (force_bits >> 8) & 0xFF,
        (force_bits >> 16) & 0xFF,
        (force_bits >> 24) & 0xFF,
    )


_OFF_TRIGGER_BLOCK: bytes = bytes([TriggerOpcode.OFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])


def _encode_off() -> bytes:
    return _OFF_TRIGGER_BLOCK


@dataclass(frozen=True, slots=True)
class TriggerEffect:
    """Immutable declarative DualSense adaptive trigger effect."""

    mode: TriggerModeName = "off"
    position: int = 0
    end_position: int = 6
    strength: int = 0
    snap_force: int = 4
    frequency: int = 20
    first_foot: int = 2
    second_foot: int = 5
    amplitude_a: int = 4
    amplitude_b: int = 7
    period: int = 4
    zones: tuple[int, ...] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.mode, str) or self.mode not in _VALID_TRIGGER_MODES:
            raise UnsafeTriggerOpcodeError(f"Unsupported trigger mode: {self.mode}")
        if self.zones is not None:
            if not isinstance(self.zones, tuple):
                raise TypeError(
                    f"zones must be a tuple of 10 ints, got {type(self.zones).__name__}"
                )
            if len(self.zones) != 10:
                raise ValueError(f"zones must have exactly 10 entries, got {len(self.zones)}")
            for idx, val in enumerate(self.zones):
                _check_range(f"zones[{idx}]", val, 0, 8)
        _check_range("position", self.position, 0, 9)
        _check_range("end_position", self.end_position, 0, 9)
        _check_range("strength", self.strength, 0, 8)
        _check_range("snap_force", self.snap_force, 0, 8)
        _check_range("frequency", self.frequency, 0, 255)
        _check_range("first_foot", self.first_foot, 0, 7)
        _check_range("second_foot", self.second_foot, 0, 7)
        _check_range("amplitude_a", self.amplitude_a, 0, 7)
        _check_range("amplitude_b", self.amplitude_b, 0, 7)
        _check_range("period", self.period, 0, 255)
        self._validate_mode_bounds()

    def _validate_mode_bounds(self) -> None:
        if self.mode == "weapon" and self.strength > 0:
            _check_range("weapon.position", self.position, 2, 7)
            _check_range("weapon.end_position", self.end_position, self.position + 1, 8)
            return
        if self.mode == "bow" and self.strength > 0 and self.snap_force > 0:
            _check_range("bow.position", self.position, 0, 7)
            _check_range("bow.end_position", self.end_position, self.position + 1, 8)
            return
        if self.mode == "galloping" and self.frequency > 0:
            _check_range("galloping.position", self.position, 0, 8)
            _check_range("galloping.end_position", self.end_position, self.position + 1, 9)
            _check_range("galloping.first_foot", self.first_foot, 0, 6)
            _check_range("galloping.second_foot", self.second_foot, self.first_foot + 1, 7)
            return
        if (
            self.mode == "machine"
            and self.frequency > 0
            and (self.amplitude_a > 0 or self.amplitude_b > 0)
        ):
            _check_range("machine.position", self.position, 0, 8)
            _check_range("machine.end_position", self.end_position, self.position + 1, 9)

    def _effective_zones(self) -> tuple[int, ...]:
        if self.zones is not None:
            return self.zones
        return tuple(self.strength if idx >= self.position else 0 for idx in range(10))

    def encode(self, *, allow_unofficial: bool = True) -> bytes:
        """Encode this trigger effect into a validated 11-byte DualSense trigger block."""
        return validate_raw_trigger_block(
            self._encode_unchecked(), allow_unofficial=allow_unofficial
        )

    def _encode_unchecked(self) -> bytes:
        if self.mode == "off":
            return _encode_off()
        if self.mode == "feedback":
            return self._encode_feedback()
        if self.mode == "weapon":
            return self._encode_weapon()
        if self.mode == "vibration":
            return self._encode_vibration()
        if self.mode == "bow":
            return self._encode_bow()
        if self.mode == "galloping":
            return self._encode_galloping()
        if self.mode == "machine":
            return self._encode_machine()
        raise UnsafeTriggerOpcodeError(f"Unsupported trigger mode: {self.mode}")

    def _encode_feedback(self) -> bytes:
        zones = self._effective_zones()
        if max(zones) == 0:
            return _encode_off()
        p0, p1, p2, p3, p4, p5 = _pack_10_zones(zones)
        return bytes([TriggerOpcode.FEEDBACK, p0, p1, p2, p3, p4, p5, 0, 0, 0, 0])

    def _encode_weapon(self) -> bytes:
        if self.strength == 0:
            return _encode_off()
        mask = (1 << self.position) | (1 << self.end_position)
        return bytes(
            [
                TriggerOpcode.WEAPON,
                mask & 0xFF,
                (mask >> 8) & 0xFF,
                (self.strength - 1) & 0x07,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ]
        )

    def _encode_vibration(self) -> bytes:
        zones = self._effective_zones()
        if self.frequency == 0 or max(zones) == 0:
            return _encode_off()
        p0, p1, p2, p3, p4, p5 = _pack_10_zones(zones)
        return bytes(
            [
                TriggerOpcode.VIBRATION,
                p0,
                p1,
                p2,
                p3,
                p4,
                p5,
                0,
                0,
                self.frequency & 0xFF,
                0,
            ]
        )

    def _encode_bow(self) -> bytes:
        if self.strength == 0 or self.snap_force == 0:
            return _encode_off()
        mask = (1 << self.position) | (1 << self.end_position)
        force_byte = ((self.strength - 1) & 0x07) | (((self.snap_force - 1) & 0x07) << 3)
        return bytes(
            [
                TriggerOpcode.BOW,
                mask & 0xFF,
                (mask >> 8) & 0xFF,
                force_byte,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ]
        )

    def _encode_galloping(self) -> bytes:
        if self.frequency == 0:
            return _encode_off()
        mask = (1 << self.position) | (1 << self.end_position)
        feet_byte = (self.second_foot & 0x07) | ((self.first_foot & 0x07) << 3)
        return bytes(
            [
                TriggerOpcode.GALLOPING,
                mask & 0xFF,
                (mask >> 8) & 0xFF,
                feet_byte,
                self.frequency & 0xFF,
                0,
                0,
                0,
                0,
                0,
                0,
            ]
        )

    def _encode_machine(self) -> bytes:
        if self.frequency == 0 or (self.amplitude_a == 0 and self.amplitude_b == 0):
            return _encode_off()
        mask = (1 << self.position) | (1 << self.end_position)
        amp_byte = (self.amplitude_a & 0x07) | ((self.amplitude_b & 0x07) << 3)
        return bytes(
            [
                TriggerOpcode.MACHINE,
                mask & 0xFF,
                (mask >> 8) & 0xFF,
                amp_byte,
                self.frequency & 0xFF,
                self.period & 0xFF,
                0,
                0,
                0,
                0,
                0,
            ]
        )

    def sample_force_curve(self) -> list[float]:
        """Return 10 normalized force points [0.0..1.0] for Trigger Lab visualization."""
        if self.mode == "off":
            return [0.0] * 10
        if self.mode == "feedback":
            return [round(val / 8.0, 3) for val in self._effective_zones()]
        if self.mode == "vibration":
            if self.frequency == 0:
                return [0.0] * 10
            return [round(val / 8.0, 3) for val in self._effective_zones()]
        if self.mode == "weapon":
            return [
                round(self.strength / 8.0, 3) if self.position <= i < self.end_position else 0.0
                for i in range(10)
            ]
        if self.mode == "bow":
            if self.strength == 0 or self.snap_force == 0:
                return [0.0] * 10
            steps = self.end_position - self.position + 1
            return [
                round(min(1.0, (self.strength / 8.0) * ((i - self.position + 1) / steps)), 3)
                if self.position <= i <= self.end_position
                else 0.0
                for i in range(10)
            ]
        if self.mode == "galloping":
            if self.frequency == 0:
                return [0.0] * 10
            return [0.75 if self.position <= i <= self.end_position else 0.0 for i in range(10)]
        if self.mode == "machine":
            if self.frequency == 0:
                return [0.0] * 10
            peak = max(self.amplitude_a, self.amplitude_b) / 7.0
            return [
                round(peak, 3) if self.position <= i <= self.end_position else 0.0
                for i in range(10)
            ]
        raise UnsafeTriggerOpcodeError(f"Unsupported trigger mode: {self.mode}")


TRIGGER_PRESETS: Mapping[str, TriggerEffect] = MappingProxyType(
    {
        "off": TriggerEffect(mode="off"),
        "fps_hair_trigger": TriggerEffect(mode="weapon", position=2, end_position=4, strength=6),
        "heavy_rifle": TriggerEffect(mode="weapon", position=3, end_position=6, strength=8),
        "smg_burst": TriggerEffect(
            mode="machine",
            position=2,
            end_position=8,
            amplitude_a=3,
            amplitude_b=7,
            frequency=32,
            period=3,
        ),
        "bow_draw": TriggerEffect(mode="bow", position=1, end_position=7, strength=6, snap_force=7),
        "racing_brake": TriggerEffect(
            mode="feedback",
            zones=(0, 1, 2, 3, 4, 5, 6, 7, 8, 8),
        ),
        "racing_abs": TriggerEffect(
            mode="vibration",
            position=4,
            strength=6,
            frequency=28,
        ),
        "horse_gallop": TriggerEffect(
            mode="galloping",
            position=2,
            end_position=8,
            first_foot=2,
            second_foot=5,
            frequency=6,
        ),
    }
)
