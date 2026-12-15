"""Wave 4 Phase 4.3 regression suite: PERF-001..003 bit-exact parity & architectural invariants."""

from __future__ import annotations

import array
import ast
import math
import os
import pathlib
import sys
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import dsp, haptics
from dualsense_bridge.core import game_scanner
from dualsense_bridge.doctor import conflicts

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "dualsense_bridge"


def _legacy_read_quoted_vdf_token(text: str, pos: int) -> tuple[str, int]:
    pos += 1
    out: list[str] = []
    n = len(text)
    first_nl: tuple[int, int] | None = None
    while pos < n:
        ch = text[pos]
        if ch == "\\" and pos + 1 < n:
            out.append(text[pos + 1])
            pos += 2
            continue
        if ch == '"':
            return "".join(out), pos + 1
        if ch in "\r\n" and first_nl is None:
            first_nl = (len(out), pos)
        out.append(ch)
        pos += 1
    if first_nl is not None:
        return "".join(out[: first_nl[0]]), first_nl[1]
    return "".join(out), pos


@allow_mock("WAIVER-104")
@pytest.mark.unit
def test_p43_perf001_vdf_str_find_tokenizer_exact_parity(monkeypatch: pytest.MonkeyPatch) -> None:
    """PERF-001: str.find slice fast-path matches legacy char-by-char VDF scanner identically."""
    samples = [
        '"root" { "a" "b" "empty" "" "esc" "x\\"y\\\\z" "multi" "l1\nl2" }',
        '"unclosed_eof\n"next_key" "val" // trailing comment\n{ unquoted_a "b" }',
        '"UserLocalConfigStore"\n{\n\t"apps"\n\t{\n\t\t"1091500"\n\t\t{\n'
        '\t\t\t"UseSteamControllerConfig"\t\t"0"\n\t\t}\n\t}\n}\n',
        '"trailing_backslash\\"still_open',
    ]
    for sample in samples:
        fast_tokens = list(conflicts._iter_vdf_tokens(sample))
        with monkeypatch.context() as mp:
            mp.setattr(conflicts, "_read_quoted_vdf_token", _legacy_read_quoted_vdf_token)
            ref_tokens = list(conflicts._iter_vdf_tokens(sample))
        assert fast_tokens == ref_tokens


@allow_mock("WAIVER-104")
@pytest.mark.unit
def test_p43_perf002_game_scanner_single_scandir_and_symlink_safety(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PERF-002: scan_custom_dirs keeps os.scandir <= 2x visited dirs & honors symlink hooks."""
    vault = tmp_path / "GamesVault"
    vault.mkdir()
    for i in range(12):
        gd = vault / f"Title_{i:02d}"
        (gd / "Binaries" / "Win64").mkdir(parents=True)
        (gd / "Engine").mkdir()
        (gd / "dummy.dll").write_bytes(b"MZ")
    (vault / "Title_02" / "Binaries" / "Win64" / "RDR2.exe").write_bytes(b"MZ")
    (vault / "Title_07" / "Cyberpunk2077.exe").write_bytes(b"MZ")
    (vault / "Title_10" / "bin" / "x64").mkdir(parents=True)
    (vault / "Title_10" / "bin" / "x64" / "witcher3.exe").write_bytes(b"MZ")

    total_dirs = sum(1 for _ in vault.rglob("*") if _.is_dir()) + 1
    calls = 0
    real_scandir = os.scandir

    def _counting_scandir(path: Any) -> Any:
        nonlocal calls
        calls += 1
        return real_scandir(path)

    with monkeypatch.context() as mp:
        mp.setattr(os, "scandir", _counting_scandir)
        found = game_scanner.scan_custom_dirs([vault])
    assert {g.game_id for g in found} == {"rdr2", "cyberpunk_2077", "witcher_3"}
    assert calls <= total_dirs * 2

    # Monkeypatched is_symlink_or_reparse hook must still block flagged directory
    blocked_dir = (vault / "Title_07").resolve()
    orig_sym = game_scanner.is_symlink_or_reparse

    def _fake_sym(path: pathlib.Path) -> bool:
        return path.resolve() == blocked_dir or orig_sym(path)

    with monkeypatch.context() as mp:
        mp.setattr(game_scanner, "is_symlink_or_reparse", _fake_sym)
        filtered = game_scanner.scan_custom_dirs([vault])
    assert {g.game_id for g in filtered} == {"rdr2", "witcher_3"}


def _legacy_process_4ch(
    proc: haptics.AudioToHapticsProcessor,
    frames: list[tuple[float, float]],
    *,
    rumble_left: int = 0,
    rumble_right: int = 0,
) -> bytes:
    vcm = proc.process_to_vcm_stereo(frames, rumble_left=rumble_left, rumble_right=rumble_right)
    n = len(frames)
    if n == 0:
        return b""
    g = proc.config.speaker_passthrough_gain
    g = g if math.isfinite(g) and g > 0.0 else 0.0
    buf = [0] * (n * 4)
    dsp._fill_4ch_pcm16_samples(frames, vcm, buf, g)
    out_h = array.array("h", buf)
    if sys.byteorder != "little":
        out_h.byteswap()
    return out_h.tobytes()


@pytest.mark.unit
def test_p43_perf003_process_to_4ch_pcm16_bit_exact_parity() -> None:
    """PERF-003: single-pass fused 4ch PCM16 matches legacy output bit-for-bit on all cases."""
    sine_480 = [(0.6 * math.sin(i * 0.07), 0.6 * math.cos(i * 0.09)) for i in range(480)]
    sine_512 = [(0.5 * math.sin(i * 0.05), -0.5 * math.cos(i * 0.08)) for i in range(512)]
    odd_7 = [(0.2 * i - 0.5, -0.15 * i + 0.3) for i in range(7)]
    adversarial: list[tuple[float, float]] = [
        (float("nan"), float("inf")),
        (float("-inf"), float(10**400) if False else 1e309),
        (2.5, -2.5),
        (0.0, -0.0),
        (1.0, -1.0),
    ]
    huge_int_frames: list[Any] = [(10**400, -(10**400)), (0.5, -0.5)]

    configs: list[tuple[haptics.HapticsConfig, list[Any], int, int]] = [
        (haptics.HapticsConfig(speaker_passthrough_gain=1.0), sine_480, 0, 0),
        (haptics.HapticsConfig(speaker_passthrough_gain=0.0), sine_512, 0, 0),
        (haptics.HapticsConfig(speaker_passthrough_gain=0.5), sine_480, 180, 90),
        (
            haptics.HapticsConfig(
                haptics_mode="transient_center_duck", speaker_passthrough_gain=1.25
            ),
            sine_480,
            64,
            128,
        ),
        (haptics.HapticsConfig(audio_to_haptics_enabled=False), sine_480, 120, 60),
        (haptics.HapticsConfig(speaker_passthrough_gain=1.5), odd_7, 0, 0),
        (haptics.HapticsConfig(speaker_passthrough_gain=1.0), [], 0, 0),
        (haptics.HapticsConfig(speaker_passthrough_gain=1.0), adversarial, 0, 0),
        (haptics.HapticsConfig(speaker_passthrough_gain=0.5), adversarial, 0, 0),
        (haptics.HapticsConfig(speaker_passthrough_gain=1.0), huge_int_frames, 0, 0),
        (haptics.HapticsConfig(speaker_passthrough_gain=0.5), huge_int_frames, 0, 0),
    ]
    for cfg, frames, rl, rr in configs:
        p_ref = haptics.AudioToHapticsProcessor(cfg)
        p_opt = haptics.AudioToHapticsProcessor(cfg)
        for _ in range(3):
            ref = _legacy_process_4ch(p_ref, frames, rumble_left=rl, rumble_right=rr)
            opt = p_opt.process_to_4ch_pcm16(frames, rumble_left=rl, rumble_right=rr)
            assert opt == ref


@pytest.mark.unit
def test_p43_deslop_please_structural_invariants() -> None:
    """Mode B architectural invariants: <=1000L files, <50L funcs, 0 asserts, 0 web._* leaks."""
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        lines = text.splitlines()
        assert len(lines) <= 1000, f"{py_file.name}: {len(lines)} lines > 1000"
        tree = ast.parse(text, filename=str(py_file))
        for node in ast.walk(tree):
            assert not isinstance(node, ast.Assert), f"assert in {py_file}:{node.lineno}"
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                flen = (node.end_lineno or node.lineno) - node.lineno + 1
                assert flen < 50, f"{py_file.name}:{node.name} is {flen} lines >= 50"
        if "web" in py_file.relative_to(SRC_ROOT).parts:
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Attribute)
                    and node.attr.startswith("_")
                    and not node.attr.startswith("__")
                    and isinstance(node.value, ast.Name)
                    and node.value.id in ("engine", "eng")
                ):
                    raise AssertionError(
                        f"Private engine field leak in {py_file.name}:{node.lineno}"
                    )
