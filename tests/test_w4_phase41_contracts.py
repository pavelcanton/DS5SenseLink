"""Mechanical TDD tests for Wave 4 Phase 4.1 Contract Files."""

from __future__ import annotations

import ast
import asyncio
import io
import json
import pathlib
import re
import sys
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from scripts import build_exe, check_catalog_updates
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.profiles import BUILTIN_PROFILES
from dualsense_bridge.protocol.constants import MuteControl

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# BUG-013: README.md / README.en.md CLI quickstart profile IDs exist
# ---------------------------------------------------------------------------
def test_bug_013_readme_profile_select_examples_exist_in_builtin_profiles() -> None:
    pattern = re.compile(r"ctl\s+profile\s+select\s+([A-Za-z0-9_-]+)")
    for fname in ("README.md", "README.en.md"):
        text = (REPO_ROOT / fname).read_text(encoding="utf-8")
        matches = pattern.findall(text)
        assert matches, f"Expected ctl profile select example in {fname}"
        for pid in matches:
            assert pid in BUILTIN_PROFILES, (
                f"{fname} references nonexistent profile ID {pid!r}; "
                f"expected one of {sorted(BUILTIN_PROFILES)}"
            )


# ---------------------------------------------------------------------------
# SEC-004: CI lockfile install, Semgrep rules, dualsense_bridge.spec, build_exe
# ---------------------------------------------------------------------------
def test_sec_004_ci_and_update_workflows_install_hash_verified_lockfile() -> None:
    for wf in (".github/workflows/ci.yml", ".github/workflows/update-catalogs.yml"):
        text = (REPO_ROOT / wf).read_text(encoding="utf-8")
        assert "--require-hashes" in text and "requirements.lock" in text, wf
        assert "--no-deps" in text, f"{wf} must install package with --no-deps after lockfile"
    ci_text = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "dualsense_bridge.spec" in ci_text


def test_sec_004_semgrep_invariants_hardened_and_pii_free() -> None:
    yml_text = (REPO_ROOT / ".semgrep/dualsense_invariants.yml").read_text(encoding="utf-8")
    # Zero hardcoded local developer username in tracked semgrep rules
    local_user = pathlib.Path.home().name
    if len(local_user) >= 3 and local_user.lower() not in {"user", "runner", "root", "admin"}:
        assert f"Users/{local_user}" not in yml_text
        assert f"Users\\\\{local_user}" not in yml_text
    # Compile and verify the generic home-path leak regex behaviorally
    m = re.search(r'id:\s*dsb-no-dev-home-path-leak.*?pattern-regex:\s*"(.+)"', yml_text, re.S)
    assert m is not None
    home_pat = re.compile(m.group(1).replace(r"\\", "\\"))
    assert home_pat.search(r"C:\Users\Alice\proj")
    assert home_pat.search("/Users/bob/proj")
    assert not home_pat.search(r"C:\Users\Public\proj")
    assert not home_pat.search("/Users/user/proj")
    # Verify case-insensitive style regex compiles cleanly in Python re too
    style_m = re.search(r'metavariable:\s*\$ATTR\s+regex:\s*"(.+)"', yml_text)
    assert style_m is not None
    style_pat = re.compile(style_m.group(1).replace('\\"', '"'))
    assert style_pat.match("'STYLE'") and style_pat.match('"style"') and style_pat.match("`Style`")
    # aiohttp TLS bypass patterns covered
    tls_tokens = (
        "ssl=False",
        "verify_ssl=False",
        "_create_unverified_context",
        "CERT_NONE",
        "check_hostname",
    )
    for token in tls_tokens:
        assert token in yml_text, f"Missing TLS bypass guard {token!r} in dualsense_invariants.yml"
    # Inline style += / cssText / case-insensitive style covered
    assert "+=" in yml_text and "cssText" in yml_text


def test_sec_004_spec_hiddenimports_and_ruff_clean() -> None:
    spec_text = (REPO_ROOT / "dualsense_bridge.spec").read_text(encoding="utf-8")
    assert "charset_normalizer" not in spec_text
    assert "typing_inspection" in spec_text
    assert "coding: utf-8" not in spec_text
    ast.parse(spec_text, filename="dualsense_bridge.spec")


def test_sec_004_build_exe_scrub_excerpt_redacts_secrets_urls_and_drive_relative_paths() -> None:
    sample = (
        'url=https://alice:s3cr3t@example.com/api '
        'token="ghp_1234567890abcdef1234567890abcdef1234" '
        "path=C:secret_dir\\wallet.dat"
    )
    scrubbed = build_exe._scrub_excerpt(sample, limit=500)
    assert "alice:s3cr3t" not in scrubbed
    assert "ghp_1234567890abcdef1234567890abcdef1234" not in scrubbed
    assert "secret_dir\\wallet.dat" not in scrubbed


def test_sec_004_build_exe_verifies_locked_runtime_versions() -> None:
    assert hasattr(build_exe, "_verify_locked_runtime_versions")
    mismatches = build_exe._verify_locked_runtime_versions(REPO_ROOT / "requirements.lock")
    assert mismatches == []


# ---------------------------------------------------------------------------
# BUG-005: check_catalog_updates monorepo tags, non-UTF8 stdout, 5xx retry & 100% outage
# ---------------------------------------------------------------------------
def test_bug_005_monorepo_skips_unrelated_malformed_tag_before_validation() -> None:
    payload: list[dict[str, Any]] = [
        {"tag_name": "other-game/bad tag with spaces", "draft": False, "prerelease": False},
        {"tag_name": "skyrim-se/v0.3.0", "draft": False, "prerelease": False, "assets": []},
    ]
    rel, resolved = check_catalog_updates._select_matching_release(payload, "skyrim-se/v0.2.0")
    assert rel is not None
    assert resolved is not None
    assert resolved[0] == "skyrim-se/v0.3.0"

    # Negative criteria: unsafe tag INSIDE matching namespace still raises ValueError!
    bad_same_ns: list[dict[str, Any]] = [
        {"tag_name": "skyrim-se/bad tag", "draft": False, "prerelease": False},
    ]
    with pytest.raises(ValueError, match="Unsafe release tag"):
        check_catalog_updates._select_matching_release(bad_same_ns, "skyrim-se/v0.2.0")


@allow_mock("WAIVER-105")
def test_bug_005_main_persists_summary_and_github_output_on_cp866_strict_stdout(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary_file = tmp_path / "summary.md"
    gh_out = tmp_path / "github_output.txt"
    fake_change = check_catalog_updates.ModUpdateChange(
        mod_id="demo_mod",
        name="Demo Mod",
        old_version="v1.0",
        new_version="v2.0",
        new_page_url="https://github.com/owner/repo/releases/tag/v2.0",
        new_sha256="a" * 64,
    )
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.setattr(
        check_catalog_updates, "validate_all_bundled_catalogs", lambda *_a, **_kw: None
    )
    monkeypatch.setattr(
        check_catalog_updates, "check_mods_updates", lambda *_a, **_kw: [fake_change]
    )

    raw_buf = io.BytesIO()
    cp866_stdout = io.TextIOWrapper(raw_buf, encoding="cp866", errors="strict")
    monkeypatch.setattr(sys, "stdout", cp866_stdout)

    rc = check_catalog_updates.main(["--summary-out", str(summary_file)])
    cp866_stdout.flush()
    assert rc == 0
    assert summary_file.is_file() and "demo_mod" in summary_file.read_text(encoding="utf-8")
    assert gh_out.is_file() and "has_updates=true" in gh_out.read_text(encoding="utf-8")


@allow_mock("WAIVER-105")
def test_bug_005_transient_503_retries_and_100pct_outage_fails_nonzero(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    @allow_mock("WAIVER-105")
    async def _run_retry_case() -> Any:
        attempts = {"n": 0}

        async def _handler(_req: web.Request) -> web.Response:
            attempts["n"] += 1
            if attempts["n"] == 1:
                return web.Response(status=503, text="Service Unavailable")
            return web.json_response({"tag_name": "v2.0.0", "assets": []})

        app = web.Application()
        app.router.add_get("/repos/owner/repo/releases/latest", _handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            server = site._server
            assert server is not None
            sockets = getattr(server, "sockets", None)
            assert sockets
            port = int(sockets[0].getsockname()[1])
            url = f"http://127.0.0.1:{port}/repos/owner/repo/releases/latest"
            monkeypatch.setattr(check_catalog_updates, "_validate_github_api_url", lambda u: u)
            async with aiohttp.ClientSession() as session:
                res = await check_catalog_updates._fetch_with_session(session, url)
            return attempts["n"], res
        finally:
            await runner.cleanup()

    count, payload = asyncio.run(_run_retry_case())
    assert count == 2
    assert isinstance(payload, dict) and payload["tag_name"] == "v2.0.0"

    # 100% outage must raise GitHubApiError so main() exits non-zero
    mods_file = tmp_path / "mods.json"
    mods_file.write_text(
        json.dumps(
            [
                {
                    "id": "m1",
                    "name": "Mod 1",
                    "tier": "github_release",
                    "repo": "owner/repo",
                    "version": "v1.0.0",
                    "release_api_url": "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0",
                    "page_url": "https://github.com/owner/repo/releases/tag/v1.0.0",
                    "asset_type": "zip",
                }
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        check_catalog_updates,
        "_fetch_releases_batch_async",
        lambda urls: asyncio.sleep(0, result=dict.fromkeys(urls)),
    )
    with pytest.raises(check_catalog_updates.GitHubApiError):
        check_catalog_updates.check_mods_updates(mods_file, verify_repo=True)


# ---------------------------------------------------------------------------
# SEC-003: :443 / uppercase GitHub URLs, page_url repo mismatch & pre-fetch verify_repo
# ---------------------------------------------------------------------------
def test_sec_003_validate_mods_catalog_enforces_normalized_api_and_page_repo() -> None:
    real_mods = json.loads(
        (REPO_ROOT / "src/dualsense_bridge/data/mods_catalog.json").read_text(encoding="utf-8")
    )
    sample = next(m for m in real_mods if m.get("tier") == "github_release" and m.get("repo"))
    bad_api = {
        **sample,
        "id": "test_mod_api",
        "repo": "owner/repo",
        "release_api_url": "https://API.GITHUB.COM:443/repos/evil/other/releases/tags/v1.0.0",
        "page_url": "https://github.com/owner/repo/releases/tag/v1.0.0",
    }
    with pytest.raises(ValueError, match="Mismatched repo"):
        check_catalog_updates._validate_mods_catalog([bad_api])

    bad_page = {
        **sample,
        "id": "test_mod_page",
        "repo": "owner/repo",
        "release_api_url": "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0",
        "page_url": "https://GITHUB.COM:443/evil/other/releases/tag/v1.0.0",
    }
    with pytest.raises(ValueError, match="Mismatched repo"):
        check_catalog_updates._validate_mods_catalog([bad_page])


@allow_mock("WAIVER-105")
def test_sec_003_verify_repo_blocks_before_dispatching_any_batch_fetch(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mods_file = tmp_path / "mods_bad.json"
    mods_file.write_text(
        json.dumps(
            [
                {
                    "id": "bad_repo_mod",
                    "name": "Bad Repo",
                    "tier": "github_release",
                    "repo": "legit/repo",
                    "version": "v1.0.0",
                    "release_api_url": "https://api.github.com/repos/attacker/evil/releases/tags/v1.0.0",
                    "page_url": "https://github.com/legit/repo/releases/tag/v1.0.0",
                    "asset_type": "zip",
                }
            ]
        ),
        encoding="utf-8",
    )
    dispatched: list[str] = []

    async def _spy_batch(urls: list[str]) -> dict[str, Any]:
        dispatched.extend(urls)
        return {}

    monkeypatch.setattr(check_catalog_updates, "_fetch_releases_batch_async", _spy_batch)
    with pytest.raises(ValueError, match="Mismatched repo"):
        check_catalog_updates.check_mods_updates(mods_file, verify_repo=True)
    assert dispatched == [], f"Should dispatch 0 HTTP requests on repo mismatch, got {dispatched}"


# ---------------------------------------------------------------------------
# BUG-007: games_catalog.json matches mods_catalog.json actual requires for RDR2 / GTA5 Legacy
# ---------------------------------------------------------------------------
def test_bug_007_games_catalog_rdr2_and_gta5_legacy_match_mod_requires() -> None:
    games = {
        g["id"]: g
        for g in json.loads(
            (REPO_ROOT / "src/dualsense_bridge/data/games_catalog.json").read_text(encoding="utf-8")
        )
    }
    mods = {
        m["id"]: m
        for m in json.loads(
            (REPO_ROOT / "src/dualsense_bridge/data/mods_catalog.json").read_text(encoding="utf-8")
        )
    }
    # Check rdr2
    rdr2 = games["rdr2"]
    rdr2_ds_reqs = {
        req
        for mid in ("oldkrab_rdr2_dualsense", "zyancalili_rdr2_dsx")
        for req in mods[mid].get("requires", [])
    }
    assert "lemonui" not in rdr2_ds_reqs and "lemonui" not in rdr2["recommended_mods"]
    assert "scripthookrdr2dotnet_v2" not in rdr2_ds_reqs
    assert "scripthookrdr2dotnet_v2" not in rdr2["recommended_mods"]

    # Check gta5_legacy
    gta5 = games["gta5_legacy"]
    gta5_ds_reqs = {
        req
        for mid in ("zelmer69_dualsense4gta5", "vrtn096_dualsensev")
        for req in mods[mid].get("requires", [])
    }
    assert "lemonui" not in gta5_ds_reqs and "lemonui" not in gta5["recommended_mods"]
    assert "lemonui" not in gta5["notes"].lower()


# ---------------------------------------------------------------------------
# PROTO-009: MuteControl bit definitions (HAPTIC_POWER_SAVE=0x04, HAPTIC_MUTE=0x80)
# ---------------------------------------------------------------------------
def test_proto_009_mute_control_bit_definitions() -> None:
    assert int(MuteControl.NONE) == 0x00
    assert int(MuteControl.TOUCH_POWER_SAVE) == 0x01
    assert int(MuteControl.MOTION_POWER_SAVE) == 0x02
    assert int(MuteControl.HAPTIC_POWER_SAVE) == 0x04
    assert int(MuteControl.AUDIO_POWER_SAVE) == 0x08
    assert int(MuteControl.MIC_MUTE) == 0x10
    assert int(MuteControl.SPEAKER_MUTE) == 0x20
    assert int(MuteControl.HEADPHONE_MUTE) == 0x40
    assert int(MuteControl.HAPTIC_MUTE) == 0x80
