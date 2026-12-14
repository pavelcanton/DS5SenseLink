"""Mechanical RED->GREEN TDD suite for Wave 4.2A lane42c_mods_dsx (13 Spec IDs)."""

from __future__ import annotations

import _winapi
import asyncio
import base64
import hashlib
import io
import json
import math
import os
import pathlib
import stat
import struct
import threading
import time
import types
import wave
import zipfile
from typing import Any

import aiohttp
import pytest
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods import (
    _http_safe,
    _installer_archive,
    _installer_paths,
    _installer_update_tx,
)
from dualsense_bridge.mods import (
    downloader as downloader_mod,
)
from dualsense_bridge.mods import (
    installer as installer_mod,
)
from dualsense_bridge.mods._fs_safe import (
    _lstat_reparse_state,
    _verify_open_handle_path,
    atomic_write_bytes,
    read_bounded_json_file,
)
from dualsense_bridge.mods._http_safe import AiohttpSafeFetcher, HttpResponseData
from dualsense_bridge.mods._installer_archive import inspect_zip_members
from dualsense_bridge.mods._installer_paths import (
    _handle_rmtree_readonly,
    _has_blocked_zip_extension,
    _safe_rmtree,
)
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import (
    ModDownloader,
    _sanitize_batch_error,
    _select_github_checksum_asset,
)
from dualsense_bridge.mods.dsx_udp import (
    MAX_UDP_PACKET_BYTES,
    DsxTriggerMode,
    DsxUdpServer,
    _is_loopback_peer,
    process_dsx_packet,
    translate_dsx_trigger,
)
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.protocol.constants import (
    ALLOWED_TRIGGER_OPCODES,
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    OFFICIAL_TRIGGER_OPCODES,
)
from dualsense_bridge.protocol.triggers import UnsafeTriggerOpcodeError
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.server import create_web_app


def _make_engine() -> DualSenseWorkbenchEngine:
    transport = MockDualSenseTransport(wire_mode="usb")
    transport.open()
    return DualSenseWorkbenchEngine(transport, os_build=19045)


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_catalog_entry(**overrides: Any) -> ModCatalogEntry:
    base: dict[str, Any] = {
        "id": "demo_mod",
        "name": "Demo Mod",
        "tier": "github_release",
        "category": "triggers",
        "games": ("cyberpunk2077",),
        "repo": "owner/demo-mod",
        "version": "v1.0.0",
        "license": "MIT",
        "stars": 100,
        "trust": "verified",
        "bridge_mode": "dsx_udp",
        "asset_type": "zip",
        "release_api_url": "https://api.github.com/repos/owner/demo-mod/releases/latest",
        "page_url": "https://github.com/owner/demo-mod",
    }
    base.update(overrides)
    return ModCatalogEntry.model_validate(base)


def _make_wav_b64(num_frames: int = 128) -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(48_000)
        omega = 2.0 * math.pi * 80.0 / 48_000.0
        vals = [int(18_000 * math.sin(omega * i)) for i in range(num_frames) for _ in range(2)]
        wf.writeframes(struct.pack(f"<{len(vals)}h", *vals))
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _create_junction(link_path: pathlib.Path, target_path: pathlib.Path) -> None:
    _winapi.CreateJunction(str(target_path), str(link_path))


# =============================================================================
# SEC-014: Pre-parse DSX UDP caps, bounded depth, no Pydantic leaks, \Z regexes
# =============================================================================


@allow_mock("WAIVER-100")
@pytest.mark.unit
def test_sec_014_dsx_udp_preparse_size_depth_and_no_pydantic_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = _make_engine()
    srv = DsxUdpServer(engine, host="127.0.0.1", port=0, max_packets_per_sec=1000.0)

    json_loads_calls = 0
    orig_loads = json.loads

    def _spy_loads(*args: Any, **kwargs: Any) -> Any:
        nonlocal json_loads_calls
        json_loads_calls += 1
        return orig_loads(*args, **kwargs)

    monkeypatch.setattr(json, "loads", _spy_loads)

    # 1) 64 KiB (65,536B) garbage and 64 KiB JSON must be rejected BEFORE json.loads()
    garbage_64k = b"\xab" * (MAX_UDP_PACKET_BYTES + 1)
    json_64k = b'{"instructions":[]}' + b" " * (MAX_UDP_PACKET_BYTES + 1 - 19)
    for payload in (garbage_64k, json_64k):
        assert srv.handle_datagram(payload, ("127.0.0.1", 55001)) is None
        res = process_dsx_packet(payload, engine)
        assert res.applied_count == 0 and len(res.errors) == 1

    # 2) Depth-2000 nested JSON object and array must be rejected BEFORE json.loads()
    depth_obj = b'{"a":' * 2000 + b"1" + b"}" * 2000
    depth_arr = b"[" * 2000 + b"]" * 2000
    for nested in (depth_obj, depth_arr):
        assert srv.handle_datagram(nested, ("127.0.0.1", 55002)) is None
        res = process_dsx_packet(nested, engine)
        assert res.applied_count == 0 and len(res.errors) == 1

    assert json_loads_calls == 0, (
        f"json.loads() must NOT run on oversized/depth-2000 packets, ran {json_loads_calls}x"
    )
    assert srv.get_stats()["packets_rejected"] == 4

    # 3) Schema error must omit internal Pydantic model names
    monkeypatch.undo()
    bad_schema = json.dumps({"instructions": [{"type": 99, "parameters": []}]}).encode("utf-8")
    res_bad = process_dsx_packet(bad_schema, engine)
    assert res_bad.applied_count == 0 and len(res_bad.errors) == 1
    assert "DsxPacketModel" not in res_bad.errors[0]
    assert "DsxInstructionModel" not in res_bad.errors[0]

    # 4) Negative criteria: valid Type 10 Base64 audio payload continues passing
    valid_audio = json.dumps(
        {"instructions": [{"type": 10, "parameters": [0, _make_wav_b64(256)]}]}
    ).encode("utf-8")
    res_ok = process_dsx_packet(valid_audio, engine)
    assert res_ok.applied_count == 1 and res_ok.errors == ()


@pytest.mark.unit
def test_sec_014_anchored_regexes_reject_trailing_newline() -> None:
    # ModCatalogEntry._validate_games must reject trailing '\n'
    with pytest.raises(ValueError, match="Invalid game id"):
        _make_catalog_entry(games=["cyberpunk2077\n"])
    assert _make_catalog_entry(games=["cyberpunk2077"]).games == ("cyberpunk2077",)

    # _is_loopback_peer must reject trailing '\n' in IPv6 zone while preserving valid zone peers
    assert _is_loopback_peer("::1%lo0") is True
    assert _is_loopback_peer("::1%lo0\n") is False
    assert _is_loopback_peer("::1%eth0\n") is False

    # _sanitize_batch_error must reject trailing '\n' on HTTP status OSError
    assert _sanitize_batch_error(OSError("Download failed with HTTP 503")) == (
        "Download failed with HTTP 503"
    )
    sanitized = _sanitize_batch_error(OSError("Download failed with HTTP 503\n"))
    assert "\n" not in sanitized
    assert sanitized == "Download or local staging I/O error"


# =============================================================================
# SEC-012: ZIP member filenames containing literal NUL byte (0x00)
# =============================================================================


def _make_nul_patched_zip(*, patch_lfh: bool = True, patch_cd: bool = True) -> bytes:
    raw = _make_zip_bytes({"safe_X.txt": b"payload"})
    marker = b"safe_X.txt"
    patched = b"safe_\x00.txt"
    first = raw.find(marker)
    second = raw.find(marker, first + len(marker))
    assert first != -1 and second != -1
    out = bytearray(raw)
    if patch_lfh:
        out[first : first + len(marker)] = patched
    if patch_cd:
        out[second : second + len(marker)] = patched
    return bytes(out)


@pytest.mark.integration
def test_sec_012_zip_member_literal_nul_rejected_across_all_paths(
    tmp_path: pathlib.Path,
) -> None:
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")

    for label, zbytes in (
        ("both", _make_nul_patched_zip(patch_lfh=True, patch_cd=True)),
        ("cd_only", _make_nul_patched_zip(patch_lfh=False, patch_cd=True)),
        ("lfh_only", _make_nul_patched_zip(patch_lfh=True, patch_cd=False)),
    ):
        with (
            zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf,
            pytest.raises(ValueError, match="NUL"),
        ):
            inspect_zip_members(zf, game_dir)
        with pytest.raises(ValueError, match="NUL"):
            inst.stage_local_zip(f"nul_{label}", "evil.zip", zbytes)

    # Pre-stage raw NUL ZIP directly to verify preview & install also reject it
    pre_dir = tmp_path / "st" / "nul_pre"
    pre_dir.mkdir(parents=True)
    nul_bytes = _make_nul_patched_zip(patch_lfh=True, patch_cd=True)
    (pre_dir / "evil.zip").write_bytes(nul_bytes)
    with pytest.raises(ValueError, match="NUL"):
        inst.preview_install_overlap("nul_pre", game_dir)
    with pytest.raises(ValueError, match="NUL"):
        inst.install_staged_zip("nul_pre", game_dir)

    # HTTP upload-zip / preview / install endpoints return HTTP 400
    async def _run_http() -> None:
        engine = _make_engine()
        cat = ModCatalog([_make_catalog_entry(id="nul_http")])
        dl = ModDownloader(cat, staging_root=tmp_path / "web_st")
        web_inst = ModInstaller(staging_root=tmp_path / "web_st", backup_root=tmp_path / "web_bk")
        app = create_web_app(engine, mod_catalog=cat, mod_downloader=dl, mod_installer=web_inst)
        async with TestClient(TestServer(app)) as client:
            state_resp = await client.get("/api/state")
            csrf = (await state_resp.json())["data"]["csrf_token"]
            origin = f"http://127.0.0.1:{client.port}"
            form = aiohttp.FormData()
            form.add_field("mod_id", "nul_http")
            form.add_field("file", nul_bytes, filename="evil.zip", content_type="application/zip")
            up = await client.post(
                "/api/mods/upload-zip",
                data=form,
                headers={"X-CSRF-Token": csrf, "Origin": origin},
            )
            assert up.status == 400

            # Pre-stage directly for preview/install HTTP 400 checks
            hdir = tmp_path / "web_st" / "nul_http"
            hdir.mkdir(parents=True, exist_ok=True)
            (hdir / "evil.zip").write_bytes(nul_bytes)
            prev = await client.post(
                "/api/mods/preview",
                json={"mod_id": "nul_http", "target_dir": str(game_dir)},
                headers={"X-CSRF-Token": csrf, "Origin": origin},
            )
            assert prev.status == 400
            ins = await client.post(
                "/api/mods/install",
                json={"mod_id": "nul_http", "target_dir": str(game_dir)},
                headers={"X-CSRF-Token": csrf, "Origin": origin},
            )
            assert ins.status == 400

    asyncio.run(_run_http())

    # Negative criteria: valid ZIP without NUL extracts cleanly
    good_zip = _make_zip_bytes({"safe_clean.txt": b"hello"})
    inst.stage_local_zip("clean_mod", "good.zip", good_zip)
    rec = inst.install_staged_zip("clean_mod", game_dir)
    assert rec.created_files == ("safe_clean.txt",)
    assert (game_dir / "safe_clean.txt").read_bytes() == b"hello"


# =============================================================================
# SEC-002: Multi-leading-dot executables bypass _has_blocked_zip_extension
# =============================================================================


@pytest.mark.unit
def test_sec_002_multi_leading_dot_extensions_blocked_while_benign_allowed(
    tmp_path: pathlib.Path,
) -> None:
    blocked = (
        "..exe",
        "...exe",
        "..bat",
        "scripts/..bat",
        "..cmd",
        "..ps1",
        "..lnk",
        "..vbs",
        "..js",
        "..hta",
        "..scr",
        "..msi",
        "..py",
        "..pyd",
        ".exe.txt",
        "..exe.txt",
    )
    for rel in blocked:
        assert _has_blocked_zip_extension(pathlib.Path(rel)) is True, f"Must block {rel!r}"

    allowed = (
        "dinput8.dll",
        "scripts/mod.asi",
        "config.ini",
        "manifest.json",
        "readme.txt",
        "data/archive.pak",
        "shader.bin",
        "readme.com.txt",
    )
    for rel in allowed:
        assert _has_blocked_zip_extension(pathlib.Path(rel)) is False, f"Must allow {rel!r}"

    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    for evil_name in ("..exe", "...exe", "..bat", "scripts/..bat", "..ps1", "..lnk", "..exe.txt"):
        zbytes = _make_zip_bytes({evil_name: b"@echo owned\r\n"})
        with pytest.raises(ValueError, match="Dangerous executable"):
            inst.stage_local_zip("evil_dot", "evil.zip", zbytes)
        pre_dir = tmp_path / "st" / "evil_pre"
        pre_dir.mkdir(parents=True, exist_ok=True)
        (pre_dir / "evil.zip").write_bytes(zbytes)
        with pytest.raises(ValueError, match="Dangerous executable"):
            inst.install_staged_zip("evil_pre", game_dir)

    ok_zip = _make_zip_bytes({"dinput8.dll": b"DLL", "mod.asi": b"ASI", "readme.com.txt": b"DOC"})
    inst.stage_local_zip("good_mod", "good.zip", ok_zip)
    rec = inst.install_staged_zip("good_mod", game_dir)
    assert set(rec.created_files) == {"dinput8.dll", "mod.asi", "readme.com.txt"}


# =============================================================================
# BUG-001: _safe_rmtree/_handle_rmtree_readonly propagates OSError & symlink ValueError
# =============================================================================


@allow_mock("WAIVER-100")
@pytest.mark.unit
def test_bug_001_safe_rmtree_propagates_locked_oserror_and_symlink_error(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1) Read-only normal file still deletes cleanly
    ro_dir = tmp_path / "ro_tree"
    ro_dir.mkdir()
    ro_file = ro_dir / "readonly.txt"
    ro_file.write_text("locked-ro", encoding="utf-8")
    os.chmod(ro_file, stat.S_IREAD)
    _safe_rmtree(ro_dir)
    assert not ro_dir.exists()

    # 2) Locked file inside backup_dir causes _safe_rmtree and uninstall_mod to raise OSError
    inst = ModInstaller(staging_root=tmp_path / "st", backup_root=tmp_path / "bk")
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / "orig.dll").write_bytes(b"VANILLA")
    inst.stage_local_zip("lock_mod", "m.zip", _make_zip_bytes({"orig.dll": b"MOD"}))
    inst.install_staged_zip("lock_mod", game_dir)

    bkp_dir = tmp_path / "bk" / "lock_mod"
    manifest_path = bkp_dir / "install_manifest.json"
    assert manifest_path.is_file()

    # Hold an open non-share-delete file handle on Windows to genuinely lock the file
    lock_target = bkp_dir / "files" / "orig.dll"
    with lock_target.open("rb"):
        with pytest.raises(OSError):
            _safe_rmtree(bkp_dir)
        assert manifest_path.is_file()

        with pytest.raises(OSError):
            inst.uninstall_mod("lock_mod")

    # Once unlocked, uninstall succeeds and removes backup_dir cleanly
    inst.uninstall_mod("lock_mod")
    assert not bkp_dir.exists()
    assert (game_dir / "orig.dll").read_bytes() == b"VANILLA"

    # 3) _handle_rmtree_readonly raises ValueError on symlink/junction without calling chmod
    probe = tmp_path / "probe_sym"
    probe.mkdir()
    monkeypatch.setattr(_installer_paths, "_is_symlink_or_junction", lambda _p: True)
    monkeypatch.setattr(
        os, "chmod", lambda *_a: (_ for _ in ()).throw(AssertionError("chmod on symlink"))
    )
    with pytest.raises(ValueError, match="symlink/junction"):
        _handle_rmtree_readonly(lambda _p: None, str(probe), PermissionError("denied"))


# =============================================================================
# BUG-051: Atomic mod update/reinstall transaction cancellation & recovery races
# =============================================================================


class _SlowMemoryFetcher:
    def __init__(
        self,
        responses: dict[str, HttpResponseData],
        *,
        on_fetch_started: asyncio.Event | None = None,
        allow_finish: asyncio.Event | None = None,
    ) -> None:
        self._responses = responses
        self._on_fetch_started = on_fetch_started
        self._allow_finish = allow_finish

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        del headers, max_bytes
        if self._on_fetch_started is not None:
            self._on_fetch_started.set()
        if self._allow_finish is not None:
            await self._allow_finish.wait()
        return self._responses[url]


def _make_update_fixture(
    tmp_path: pathlib.Path,
    v1_bytes: bytes,
    v2_bytes: bytes,
    *,
    on_fetch_started: asyncio.Event | None = None,
    allow_finish: asyncio.Event | None = None,
) -> tuple[ModInstaller, ModDownloader, ModCatalog, pathlib.Path]:
    game_dir = tmp_path / "game"
    game_dir.mkdir(parents=True, exist_ok=True)
    (game_dir / "vanilla.dll").write_bytes(b"VANILLA")
    st_root = tmp_path / "st"
    bk_root = tmp_path / "bk"
    inst = ModInstaller(staging_root=st_root, backup_root=bk_root)
    inst.stage_local_zip("upd_mod", "mod_v1.zip", v1_bytes)
    inst.install_staged_zip("upd_mod", game_dir, version="1.0", game_id="cp77")

    dl_url = "https://objects.githubusercontent.com/bucket/mod_v2.zip"
    entry = _make_catalog_entry(
        id="upd_mod",
        version="2.0",
        release_api_url="https://api.github.com/repos/owner/upd-mod/releases/latest",
        page_url="https://github.com/owner/upd-mod",
    )
    cat = ModCatalog([entry])
    meta_body = json.dumps(
        {
            "tag_name": "v2.0",
            "assets": [
                {
                    "name": "mod_v2.zip",
                    "browser_download_url": dl_url,
                    "digest": f"sha256:{hashlib.sha256(v2_bytes).hexdigest()}",
                }
            ],
        }
    ).encode("utf-8")
    fetcher = _SlowMemoryFetcher(
        {
            entry.release_api_url: HttpResponseData(200, {}, meta_body),
            dl_url: HttpResponseData(200, {}, v2_bytes),
        },
        on_fetch_started=on_fetch_started,
        allow_finish=allow_finish,
    )
    dl = ModDownloader(cat, staging_root=st_root, fetcher=fetcher)
    return inst, dl, cat, game_dir


@allow_mock("WAIVER-100")
@pytest.mark.integration
def test_bug_051_prepare_cancel_and_concurrent_orphan_recovery_safe(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    v1_zip = _make_zip_bytes({"vanilla.dll": b"V1_MOD", "v1_only.ini": b"V1"})
    v2_zip = _make_zip_bytes({"vanilla.dll": b"V2_MOD", "v2_only.ini": b"V2"})

    # (1a) Cancel during prepare phase must not leak _active_update_tokens or tx_dir
    @allow_mock("WAIVER-100")
    async def _case_prepare_cancel() -> None:
        inst, dl, cat, game_dir = _make_update_fixture(tmp_path / "c1", v1_zip, v2_zip)
        entered = threading.Event()
        release = threading.Event()
        orig_prep = _installer_update_tx._prepare_download_phase_locked

        def _slow_prep(*args: Any, **kwargs: Any) -> Any:
            entered.set()
            release.wait(timeout=3.0)
            return orig_prep(*args, **kwargs)

        monkeypatch.setattr(_installer_update_tx, "_prepare_download_phase_locked", _slow_prep)
        task = asyncio.create_task(inst.atomic_update_mod("upd_mod", dl, catalog=cat))
        await asyncio.to_thread(entered.wait, 3.0)
        task.cancel()
        await asyncio.sleep(0.02)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert inst._active_update_tokens == {}
        assert list((tmp_path / "c1" / "bk").glob(".update_tx_*")) == []
        assert (game_dir / "vanilla.dll").read_bytes() == b"V1_MOD"

    asyncio.run(_case_prepare_cancel())
    monkeypatch.undo()

    # (4) Concurrent recover_orphaned_updates during active download must NOT delete live tx_dir
    async def _case_orphan_during_download() -> None:
        started = asyncio.Event()
        allow_finish = asyncio.Event()
        inst, dl, cat, game_dir = _make_update_fixture(
            tmp_path / "c4", v1_zip, v2_zip, on_fetch_started=started, allow_finish=allow_finish
        )
        task = asyncio.create_task(inst.atomic_update_mod("upd_mod", dl, catalog=cat))
        await asyncio.wait_for(started.wait(), timeout=3.0)

        live_txs = list((tmp_path / "c4" / "bk").glob(".update_tx_*"))
        assert len(live_txs) == 1
        assert inst.recover_orphaned_updates() == []
        assert live_txs[0].is_dir(), "Live download tx_dir was wrongly deleted by orphan recovery"

        allow_finish.set()
        rec = await task
        assert rec.version == "v2.0"
        assert (game_dir / "vanilla.dll").read_bytes() == b"V2_MOD"

    asyncio.run(_case_orphan_during_download())


@allow_mock("WAIVER-100")
@pytest.mark.integration
def test_bug_051_swap_cancel_double_cancel_and_commit_marker_ordering(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    v1_zip = _make_zip_bytes({"vanilla.dll": b"V1_MOD", "v1_only.ini": b"V1"})
    v2_zip = _make_zip_bytes({"vanilla.dll": b"V2_MOD", "v2_only.ini": b"V2"})

    # (1b) Cancel during swap worker must wait & restore real snap_rels (NOT empty [])
    @allow_mock("WAIVER-100")
    async def _case_swap_cancel() -> None:
        inst, dl, cat, game_dir = _make_update_fixture(tmp_path / "c2", v1_zip, v2_zip)
        entered = threading.Event()
        release = threading.Event()
        orig_swap = _installer_update_tx._swap_uninstall_prepared_tx_locked

        def _slow_swap(*args: Any, **kwargs: Any) -> Any:
            entered.set()
            release.wait(timeout=3.0)
            return orig_swap(*args, **kwargs)

        monkeypatch.setattr(
            _installer_update_tx, "_swap_uninstall_prepared_tx_locked", _slow_swap
        )
        task = asyncio.create_task(inst.atomic_update_mod("upd_mod", dl, catalog=cat))
        await asyncio.to_thread(entered.wait, 3.0)
        task.cancel()
        await asyncio.sleep(0.02)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert inst._active_update_tokens == {}
        assert (game_dir / "vanilla.dll").read_bytes() == b"V1_MOD"
        assert (game_dir / "v1_only.ini").read_bytes() == b"V1"
        assert (tmp_path / "c2" / "bk" / "upd_mod" / "install_manifest.json").is_file()

    asyncio.run(_case_swap_cancel())
    monkeypatch.undo()

    # (2) Double-cancel during restore must NOT clear _committed_update_tokens prematurely
    @allow_mock("WAIVER-100")
    async def _case_double_cancel() -> None:
        inst, dl, cat, game_dir = _make_update_fixture(tmp_path / "c3", v1_zip, v2_zip)
        install_entered = threading.Event()
        allow_install_finish = threading.Event()
        restore_entered = threading.Event()
        allow_restore_proceed = threading.Event()
        orig_install = inst.install_staged_zip
        orig_restore = inst._try_restore_update_snapshot

        def _slow_install(*args: Any, **kwargs: Any) -> Any:
            install_entered.set()
            allow_install_finish.wait(timeout=3.0)
            return orig_install(*args, **kwargs)

        def _slow_restore(*args: Any, **kwargs: Any) -> Any:
            restore_entered.set()
            allow_restore_proceed.wait(timeout=3.0)
            return orig_restore(*args, **kwargs)

        monkeypatch.setattr(inst, "install_staged_zip", _slow_install)
        monkeypatch.setattr(inst, "_try_restore_update_snapshot", _slow_restore)

        task = asyncio.create_task(inst.atomic_update_mod("upd_mod", dl, catalog=cat))
        await asyncio.to_thread(install_entered.wait, 3.0)
        # Cancel #1 while install_staged_zip is running in worker thread
        task.cancel()
        await asyncio.to_thread(restore_entered.wait, 3.0)
        # Cancel #2 while restore worker is pending!
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # Now let install_staged_zip commit v2 FIRST, then let restore worker acquire lock!
        allow_install_finish.set()
        await asyncio.sleep(0.05)
        allow_restore_proceed.set()
        await asyncio.sleep(0.1)

        # Committed v2 MUST NOT be clobbered by old v1!
        assert (game_dir / "vanilla.dll").read_bytes() == b"V2_MOD"
        assert (game_dir / "v2_only.ini").read_bytes() == b"V2"
        assert not (game_dir / "v1_only.ini").exists()
        assert inst._committed_update_tokens == set()
        assert inst._active_update_tokens == {}

    asyncio.run(_case_double_cancel())
    monkeypatch.undo()

    # (3) Commit-marker ordering: live install_manifest.json absent during target mutation
    # and written STRICTLY LAST in restore_update_snapshot_locked so restart recovery works!
    inst5, dl5, cat5, game_dir5 = _make_update_fixture(tmp_path / "c5", v1_zip, v2_zip)
    manifest_live = tmp_path / "c5" / "bk" / "upd_mod" / "install_manifest.json"
    manifest_existed_during_rollback: list[bool] = []
    orig_rb = installer_mod._rollback_changes

    def _spy_rb(*args: Any, **kwargs: Any) -> Any:
        manifest_existed_during_rollback.append(manifest_live.exists())
        return orig_rb(*args, **kwargs)

    monkeypatch.setattr(installer_mod, "_rollback_changes", _spy_rb)
    asyncio.run(inst5.atomic_update_mod("upd_mod", dl5, catalog=cat5))
    assert manifest_existed_during_rollback == [False], (
        "Live install_manifest.json MUST be removed before mutating target_root during swap"
    )
    monkeypatch.undo()

    # Now test locked file during restore_update_snapshot_locked + restart orphan recovery
    inst6, _dl6, _cat6, game_dir6 = _make_update_fixture(tmp_path / "c6", v1_zip, v2_zip)
    bk_root6 = tmp_path / "c6" / "bk"
    tx_dir6 = bk_root6 / f".update_tx_upd_mod_{'a' * 32}"
    tx_dir6.mkdir()
    _installer_archive._copy_regular_tree_safe(bk_root6 / "upd_mod", tx_dir6 / "old_backup")
    snap_rels6 = _installer_archive._snapshot_installed_mod_files(
        game_dir6, ["vanilla.dll", "v1_only.ini"], tx_dir6 / "old_installed"
    )
    _safe_rmtree(bk_root6 / "upd_mod")
    (game_dir6 / "v1_only.ini").unlink()
    (game_dir6 / "vanilla.dll").write_bytes(b"VANILLA")

    # Lock v1_only.ini restoration by making target path a directory temporarily so restore fails
    blocking_dir = game_dir6 / "v1_only.ini"
    blocking_dir.mkdir()
    with pytest.raises((OSError, ValueError)):
        inst6._restore_update_snapshot_locked("upd_mod", game_dir6, tx_dir6, snap_rels6, False)
    # install_manifest.json MUST NOT have been written before old_installed finished restoring!
    assert not (bk_root6 / "upd_mod" / "install_manifest.json").exists()
    blocking_dir.rmdir()

    # Fresh ModInstaller simulates restart crash recovery -> MUST recover full v1 cleanly!
    restarted = ModInstaller(staging_root=tmp_path / "c6" / "st", backup_root=bk_root6)
    assert restarted.list_installed()[0]["mod_id"] == "upd_mod"
    assert (game_dir6 / "vanilla.dll").read_bytes() == b"V1_MOD"
    assert (game_dir6 / "v1_only.ini").read_bytes() == b"V1"


# =============================================================================
# BUG-053: Health target_valid, corrupt manifest resilience, case-mismatch, overlap
# =============================================================================


@pytest.mark.unit
def test_bug_053_health_plan_case_and_overlap_edge_cases(tmp_path: pathlib.Path) -> None:
    st_root = tmp_path / "st"
    bk_root = tmp_path / "bk"
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    (game_dir / "vanilla.dll").write_bytes(b"VANILLA")

    inst = ModInstaller(staging_root=st_root, backup_root=bk_root)
    inst.stage_local_zip(
        "mymod", "m.zip", _make_zip_bytes({"vanilla.dll": b"MOD", "self_created.ini": b"INI"})
    )
    inst.install_staged_zip("mymod", game_dir, version="1.0", game_id="cp77")

    # (3) Case-mismatch query 'MyMod' for installed 'mymod' must report healthy=True
    res_case = inst.verify_installed_health("MyMod")
    assert len(res_case) == 1
    assert res_case[0].healthy is True
    assert res_case[0].mod_id == "mymod"

    # Negative criteria: missing file inside valid target_dir -> can_auto_repair=True
    (game_dir / "self_created.ini").unlink()
    res_miss = inst.verify_installed_health("mymod")
    assert res_miss[0].healthy is False
    assert res_miss[0].can_auto_repair is True
    (game_dir / "self_created.ini").write_bytes(b"INI")

    # (4) Preview excludes self's own created_files from overwrites_vanilla & flags dir collisions
    (game_dir / "collision_dir").mkdir()
    inst.stage_local_zip(
        "mymod",
        "m2.zip",
        _make_zip_bytes(
            {
                "vanilla.dll": b"MOD2",
                "self_created.ini": b"INI2",
                "collision_dir": b"NOT_A_DIR",
            }
        ),
    )
    preview = inst.preview_install_overlap("mymod", game_dir)
    assert "self_created.ini" not in preview["overwrites_vanilla"]
    assert "vanilla.dll" in preview["overwrites_vanilla"]
    assert "collision_dir" not in preview["overwrites_vanilla"]
    assert "collision_dir" in preview["directory_collisions"]

    # (2) Single corrupt manifest with mod_id='../evil' must NOT crash build_install_plan
    corrupt_dir = bk_root / "corrupt_mod"
    corrupt_dir.mkdir()
    (corrupt_dir / "install_manifest.json").write_text(
        json.dumps({"mod_id": "../evil", "target_dir": str(game_dir)}), encoding="utf-8"
    )
    cat = ModCatalog([_make_catalog_entry(id="mymod")])
    plan = inst.build_install_plan("mymod", cat)
    assert plan["mod_id"] == "mymod"
    assert all(m.get("mod_id") != "../evil" for m in inst.list_installed())

    # (1) Deleted target_dir -> can_auto_repair MUST be False
    _safe_rmtree(game_dir)
    res_gone = inst.verify_installed_health("mymod")
    assert len(res_gone) == 1
    assert res_gone[0].healthy is False
    assert res_gone[0].can_auto_repair is False


# =============================================================================
# BUG-054: Preserve staged artifact on manifest error, prune stale, cross-loop lock, .sha256
# =============================================================================


@allow_mock("WAIVER-100")
@pytest.mark.integration
def test_bug_054_downloader_atomicity_pruning_cross_loop_and_sha256_manifest(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    st_root = tmp_path / "st"
    bk_root = tmp_path / "bk"
    v9_bytes = _make_zip_bytes({"a.dll": b"V9"})
    v10_bytes = _make_zip_bytes({"a.dll": b"V10"})
    v9_sha = hashlib.sha256(v9_bytes).hexdigest()
    v10_sha = hashlib.sha256(v10_bytes).hexdigest()

    entry = _make_catalog_entry(
        id="dl_mod",
        sha256_asset_pattern="SHA256SUMS.sha256",
    )
    cat = ModCatalog([entry])

    # (d) SHA256SUMS.sha256 multifile manifest accepted while foreign sidecar rejected
    primary = {"name": "mod_v10.zip", "browser_download_url": "https://github.com/o/r/mod_v10.zip"}
    chosen = _select_github_checksum_asset(
        entry,
        [
            primary,
            {"name": "other.zip.sha256", "browser_download_url": "https://github.com/o/r/o"},
            {
                "name": "SHA256SUMS.sha256",
                "browser_download_url": "https://github.com/o/r/SHA256SUMS.sha256",
            },
        ],
        primary,
    )
    assert chosen is not None and chosen["name"] == "SHA256SUMS.sha256"

    entry_dot = _make_catalog_entry(id="dl_mod2", sha256_asset_pattern=".sha256")
    with pytest.raises(ValueError, match="Expected checksum asset"):
        _select_github_checksum_asset(
            entry_dot,
            [primary, {"name": "other.zip.sha256", "browser_download_url": "https://github.com/x"}],
            primary,
        )

    # (a) PermissionError on atomic_write_json during re-download preserves prior mod_v9.zip
    url_v9 = "https://objects.githubusercontent.com/b/mod_v9.zip"
    url_v10 = "https://objects.githubusercontent.com/b/mod_v10.zip"
    url_sums = "https://objects.githubusercontent.com/b/SHA256SUMS.sha256"

    class _SwitchFetcher:
        def __init__(self) -> None:
            self.ver = 9

        async def get(
            self, url: str, *, headers: dict[str, str], max_bytes: int
        ) -> HttpResponseData:
            del headers, max_bytes
            if url == entry.release_api_url:
                name = "mod_v9.zip" if self.ver == 9 else "mod_v10.zip"
                dl_u = url_v9 if self.ver == 9 else url_v10
                body = json.dumps(
                    {
                        "tag_name": f"v{self.ver}",
                        "assets": [
                            {"name": name, "browser_download_url": dl_u},
                            {"name": "SHA256SUMS.sha256", "browser_download_url": url_sums},
                        ],
                    }
                ).encode("utf-8")
                return HttpResponseData(200, {}, body)
            if url == url_sums:
                txt = f"{v9_sha}  mod_v9.zip\n{v10_sha}  mod_v10.zip\n".encode()
                return HttpResponseData(200, {}, txt)
            if url == url_v9:
                return HttpResponseData(200, {}, v9_bytes)
            return HttpResponseData(200, {}, v10_bytes)

    fetcher = _SwitchFetcher()
    dl = ModDownloader(cat, staging_root=st_root, fetcher=fetcher)
    rec9 = asyncio.run(dl.download_mod("dl_mod"))
    assert rec9.filename == "mod_v9.zip" and rec9.sha256_verified is True
    assert (st_root / "dl_mod" / "mod_v9.zip").read_bytes() == v9_bytes

    # Inject PermissionError on atomic_write_json while re-downloading same filename mod_v9.zip
    def _fail_manifest(*_a: Any, **_kw: Any) -> None:
        raise PermissionError("manifest locked")

    monkeypatch.setattr(downloader_mod, "atomic_write_json", _fail_manifest)
    with pytest.raises(PermissionError):
        asyncio.run(dl.download_mod("dl_mod"))
    monkeypatch.undo()
    # Prior valid staged artifact and manifest MUST remain completely intact!
    assert (st_root / "dl_mod" / "mod_v9.zip").read_bytes() == v9_bytes
    assert (st_root / "dl_mod" / "stage_manifest.json").is_file()

    # (b) Upgrade v9 -> v10 prunes stale mod_v9.zip
    fetcher.ver = 10
    rec10 = asyncio.run(dl.download_mod("dl_mod"))
    assert rec10.filename == "mod_v10.zip"
    assert (st_root / "dl_mod" / "mod_v10.zip").is_file()
    assert not (st_root / "dl_mod" / "mod_v9.zip").exists()

    # Ambiguous multi-ZIP unverified fallback must raise ValueError when manifest absent
    inst = ModInstaller(staging_root=st_root, backup_root=bk_root)
    ambig_dir = st_root / "ambig_mod"
    ambig_dir.mkdir(parents=True)
    (ambig_dir / "mod_v9.zip").write_bytes(v9_bytes)
    (ambig_dir / "mod_v10.zip").write_bytes(v10_bytes)
    with pytest.raises(ValueError, match="Ambiguous"):
        inst._resolve_staged_zip_and_sha("ambig_mod")

    # (c) Cross-loop concurrent download_mod across separate threads/loops must NOT deadlock
    errors: list[BaseException] = []
    results: list[str] = []

    def _thread_dl() -> None:
        try:
            r = asyncio.run(dl.download_mod("dl_mod"))
            results.append(r.filename)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_thread_dl) for _ in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=5.0)
        assert not th.is_alive(), "Cross-loop download_mod deadlocked!"
    assert errors == []
    assert results == ["mod_v10.zip"] * 4


# =============================================================================
# BUG-056: AiohttpSafeFetcher closes internally created _SafeIpResolver
# =============================================================================


@allow_mock("WAIVER-100")
@pytest.mark.unit
def test_bug_056_safe_fetcher_closes_owned_resolver_and_preserves_custom(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created_bases = 0
    closed_bases = 0

    class _CountingBaseResolver(AbstractResolver):
        def __init__(self) -> None:
            nonlocal created_bases
            created_bases += 1

        async def resolve(
            self, host: str, port: int = 0, family: int = 0
        ) -> list[ResolveResult]:
            del host, port, family
            return []

        async def close(self) -> None:
            nonlocal closed_bases
            closed_bases += 1

    class _FakeResp:
        status = 200
        headers: dict[str, str] = {}

        def __init__(self, *, fail: bool = False) -> None:
            self._fail = fail
            self.content = self

        async def iter_chunked(self, _n: int) -> Any:
            if self._fail:
                raise aiohttp.ClientError("boom")
            yield b"ok"

        async def __aenter__(self) -> _FakeResp:
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

    req_idx = 0

    class _FakeSession:
        def __init__(self, *, connector: aiohttp.TCPConnector, **_kw: Any) -> None:
            self._connector = connector

        def get(self, _url: str, **_kw: Any) -> _FakeResp:
            nonlocal req_idx
            req_idx += 1
            return _FakeResp(fail=(req_idx == 2))

        async def __aenter__(self) -> _FakeSession:
            return self

        async def __aexit__(self, *_a: Any) -> None:
            await self._connector.close()

    monkeypatch.setattr(_http_safe, "DefaultResolver", _CountingBaseResolver)
    monkeypatch.setattr(aiohttp, "ClientSession", _FakeSession)

    async def _run() -> None:
        # 1) Default fetcher owns _SafeIpResolver -> closed == created across success + error
        fetcher = AiohttpSafeFetcher(block_private_ips=True)
        r1 = await fetcher.get("https://github.com/a", headers={}, max_bytes=1024)
        assert r1.body == b"ok"
        with pytest.raises(aiohttp.ClientError):
            await fetcher.get("https://github.com/b", headers={}, max_bytes=1024)
        r3 = await fetcher.get("https://github.com/c", headers={}, max_bytes=1024)
        assert r3.body == b"ok"
        assert created_bases == 3
        assert closed_bases == 3

        # 2) Custom caller-supplied resolver MUST NOT be closed
        custom_closed = 0

        class _CustomResolver(AbstractResolver):
            async def resolve(
                self, host: str, port: int = 0, family: int = 0
            ) -> list[ResolveResult]:
                del host, port, family
                return []

            async def close(self) -> None:
                nonlocal custom_closed
                custom_closed += 1

        custom = _CustomResolver()
        fetcher_custom = AiohttpSafeFetcher(block_private_ips=True, resolver=custom)
        r4 = await fetcher_custom.get("https://github.com/d", headers={}, max_bytes=1024)
        assert r4.body == b"ok"
        assert custom_closed == 0

    asyncio.run(_run())


# =============================================================================
# SEC-013: atomic_update_mod rejects hardware_dongle / manual mods when catalog=None
# =============================================================================


@pytest.mark.unit
def test_sec_013_atomic_update_enforces_downloader_catalog_when_catalog_none(
    tmp_path: pathlib.Path,
) -> None:
    st_root = tmp_path / "st"
    bk_root = tmp_path / "bk"
    game_dir = tmp_path / "game"
    game_dir.mkdir()

    fetch_calls = 0

    class _SpyFetcher:
        async def get(
            self, url: str, *, headers: dict[str, str], max_bytes: int
        ) -> HttpResponseData:
            nonlocal fetch_calls
            fetch_calls += 1
            del url, headers, max_bytes
            raise AssertionError("Must reject before any HTTP download")

    dongle = _make_catalog_entry(id="dongle_mod", bridge_mode="hardware_dongle")
    manual = _make_catalog_entry(id="manual_mod", requires_manual_exec=True)
    exe_mod = _make_catalog_entry(id="exe_mod", asset_type="exe")
    cat = ModCatalog([dongle, manual, exe_mod])
    dl = ModDownloader(cat, staging_root=st_root, fetcher=_SpyFetcher())
    inst = ModInstaller(staging_root=st_root, backup_root=bk_root)

    for bad_id in ("dongle_mod", "manual_mod", "exe_mod"):
        with pytest.raises(ValueError, match="manual installation"):
            asyncio.run(inst.atomic_update_mod(bad_id, dl, catalog=None))
    assert fetch_calls == 0

    # Negative criteria: auto-updatable ZIP mod continues updating cleanly when catalog=None
    v1_zip = _make_zip_bytes({"m.ini": b"V1"})
    v2_zip = _make_zip_bytes({"m.ini": b"V2"})
    inst_ok, dl_ok, _cat_ok, game_ok = _make_update_fixture(tmp_path / "ok", v1_zip, v2_zip)
    rec = asyncio.run(inst_ok.atomic_update_mod("upd_mod", dl_ok, catalog=None))
    assert rec.version == "v2.0"
    assert (game_ok / "m.ini").read_bytes() == b"V2"


# =============================================================================
# HW-006: Block ancestor NTFS junctions & FILE_ATTRIBUTE_REPARSE_POINT fallback
# =============================================================================


@allow_mock("WAIVER-100")
@pytest.mark.unit
def test_hw_006_blocks_ancestor_ntfs_junctions_and_reparse_fallback(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    victim = tmp_path / "victim"
    victim.mkdir()
    victim_sub = victim / "nested"
    victim_sub.mkdir()
    secret_json = victim / "secret.json"
    secret_json.write_text('{"leaked": true}', encoding="utf-8")
    victim_target = victim_sub / "sentinel.txt"
    victim_target.write_text("ORIGINAL", encoding="utf-8")

    junc = tmp_path / "parent_junc"
    _create_junction(junc, victim)

    try:
        # 1) read_bounded_json_file must block parent junction
        with pytest.raises(ValueError, match="symlink|junction"):
            read_bounded_json_file(junc / "secret.json")

        # 2) atomic_write_bytes must block grandparent junction without touching victim
        with pytest.raises(ValueError, match="symlink|junction"):
            atomic_write_bytes(junc / "nested" / "sentinel.txt", b"OVERWRITTEN")
        assert victim_target.read_text(encoding="utf-8") == "ORIGINAL"

        # 3) _safe_rmtree must block ancestor junction without deleting victim_sub
        with pytest.raises(ValueError, match="symlink|junction"):
            _safe_rmtree(junc / "nested")
        assert victim_sub.is_dir() and victim_target.read_text(encoding="utf-8") == "ORIGINAL"

        # 4) _verify_open_handle_path must detect parent junction mismatch without resolving parent
        with (junc / "secret.json").open("rb") as fh, pytest.raises(ValueError, match="mismatch"):
            _verify_open_handle_path(fh.fileno(), junc / "secret.json")

        # 5) _lstat_reparse_state treats FILE_ATTRIBUTE_REPARSE_POINT (0x0400) with tag==0 as True
        fake_st = types.SimpleNamespace(
            st_mode=stat.S_IFDIR, st_reparse_tag=0, st_file_attributes=0x0400
        )
        monkeypatch.setattr(os, "lstat", lambda _p: fake_st)
        assert _lstat_reparse_state(victim, check_symlink=False) is True
        assert _lstat_reparse_state(victim, check_symlink=True) is True
        monkeypatch.undo()

        # Negative criteria: normal non-junction read/write/rmtree still works
        ok_dir = tmp_path / "normal_dir"
        ok_dir.mkdir()
        ok_json = ok_dir / "ok.json"
        atomic_write_bytes(ok_json, b'{"ok": 1}')
        assert read_bounded_json_file(ok_json) == {"ok": 1}
        _safe_rmtree(ok_dir)
        assert not ok_dir.exists()
    finally:
        if junc.exists():
            os.rmdir(junc)


# =============================================================================
# HW-003: Overlapping-mod vanilla restoration, monotonic LIFO rollback & orphan backup
# =============================================================================


@allow_mock("WAIVER-100")
@pytest.mark.integration
def test_hw_003_overlap_non_lifo_monotonic_rollback_and_orphan_backup_preservation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Case 1: mod_a + mod_b over vanilla dinput8.dll, uninstall mod_a THEN mod_b -> exact vanilla!
    g1 = tmp_path / "g1"
    g1.mkdir()
    (g1 / "dinput8.dll").write_bytes(b"VANILLA_DINPUT8_ORIGINAL")
    inst1 = ModInstaller(staging_root=tmp_path / "s1", backup_root=tmp_path / "b1")
    inst1.stage_local_zip("mod_a", "a.zip", _make_zip_bytes({"dinput8.dll": b"MOD_A_PAYLOAD"}))
    inst1.stage_local_zip("mod_b", "b.zip", _make_zip_bytes({"dinput8.dll": b"MOD_B_PAYLOAD"}))
    inst1.install_staged_zip("mod_a", g1, game_id="rdr2")
    inst1.install_staged_zip("mod_b", g1, game_id="rdr2")
    assert (g1 / "dinput8.dll").read_bytes() == b"MOD_B_PAYLOAD"

    inst1.uninstall_mod("mod_a")
    # mod_b is still active, so dinput8.dll remains MOD_B_PAYLOAD until mod_b uninstalls
    assert (g1 / "dinput8.dll").read_bytes() == b"MOD_B_PAYLOAD"
    inst1.uninstall_mod("mod_b")
    assert (g1 / "dinput8.dll").read_bytes() == b"VANILLA_DINPUT8_ORIGINAL"
    assert inst1.list_installed() == []

    # Case 2: Same-tick install_bundle + rollback_game_mods -> strict LIFO, 0 leftover mod DLLs!
    g2 = tmp_path / "g2"
    g2.mkdir()
    inst2 = ModInstaller(staging_root=tmp_path / "s2", backup_root=tmp_path / "b2")
    inst2.stage_local_zip("a_loader", "a.zip", _make_zip_bytes({"dinput8.dll": b"LOADER_DLL"}))
    inst2.stage_local_zip("b_plugin", "b.zip", _make_zip_bytes({"dinput8.dll": b"PLUGIN_DLL"}))
    # Force identical wall-clock timestamp to simulate exact same-tick install
    monkeypatch.setattr(time, "time", lambda: 1_700_000_000.123)
    recs = inst2.install_bundle(["a_loader", "b_plugin"], g2, game_id="gtav")
    monkeypatch.undo()
    seq0 = getattr(recs[0], "install_seq", 0)
    seq1 = getattr(recs[1], "install_seq", 0)
    assert isinstance(seq0, int) and isinstance(seq1, int) and seq1 > seq0 > 0
    rb = inst2.rollback_game_mods("gtav")
    assert rb["failed"] == []
    assert rb["rolled_back"] == ["b_plugin", "a_loader"]
    assert not (g2 / "dinput8.dll").exists()

    # Case 3: Crash-orphaned backup_dir/files without install_manifest.json -> retry preserves
    # original vanilla backup and uninstall restores exact vanilla!
    g3 = tmp_path / "g3"
    g3.mkdir()
    (g3 / "game.dll").write_bytes(b"MODDED_BINARY_V1")
    bkp3 = tmp_path / "b3" / "crash_mod" / "files"
    bkp3.mkdir(parents=True)
    (bkp3 / "game.dll").write_bytes(b"TRUE_VANILLA_BYTES")
    inst3 = ModInstaller(staging_root=tmp_path / "s3", backup_root=tmp_path / "b3")
    inst3.stage_local_zip("crash_mod", "c.zip", _make_zip_bytes({"game.dll": b"MODDED_BINARY_V2"}))
    inst3.install_staged_zip("crash_mod", g3)
    assert (g3 / "game.dll").read_bytes() == b"MODDED_BINARY_V2"
    inst3.uninstall_mod("crash_mod")
    assert (g3 / "game.dll").read_bytes() == b"TRUE_VANILLA_BYTES"


# =============================================================================
# PROTO-004: DSX CUSTOM_TRIGGER_VALUE (mode 12) Paliverse enum mapping & firewall
# =============================================================================


@pytest.mark.unit
def test_proto_004_dsx_custom_trigger_value_paliverse_enum_and_firewall() -> None:
    # Pulse (5) must NEVER silently become OFF (0x05)
    pulse = translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [5, 2, 7, 4])
    assert pulse.mode != "off"
    pulse_wire = pulse.encode(allow_unofficial=True)
    assert pulse_wire[0] in OFFICIAL_TRIGGER_OPCODES and pulse_wire[0] != 0x05

    # All Paliverse CustomTriggerValueMode 0..16 map to official 10-zone TriggerEffects
    for paliverse_mode in range(17):
        eff = translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [paliverse_mode, 2, 6, 20])
        wire = eff.encode(allow_unofficial=True)
        assert wire[0] in OFFICIAL_TRIGGER_OPCODES
        assert wire[0] not in DANGEROUS_TRIGGER_OPCODES
        assert wire[0] not in DEPRECATED_TRIGGER_OPCODES
        if paliverse_mode == 0:
            assert eff.mode == "off"
        elif 1 <= paliverse_mode <= 4:
            assert eff.mode == "feedback"
        elif 5 <= paliverse_mode <= 8:
            assert eff.mode == "weapon"
        else:
            assert eff.mode == "vibration"

    # Safe raw DualSense opcodes 0x21..0x27 remain preserved
    for raw_op in (0x21, 0x22, 0x23, 0x25, 0x26, 0x27):
        eff = translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [raw_op, 2, 5, 4, 6])
        assert eff.encode(allow_unofficial=True)[0] in ALLOWED_TRIGGER_OPCODES

    # Blocked deprecated (0x11, 0x12), flash/debug (0xF6..0xFE), and unknown opcodes raise
    for bad_op in (0x11, 0x12, 0x20, 0x24, 0x99, 0xF6, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF):
        with pytest.raises(UnsafeTriggerOpcodeError):
            translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [bad_op, 1, 2, 3])


# =============================================================================
# PROTO-012: DSX RUMBLE_UPDATE (Type 8) isolated from HAPTIC_FEEDBACK (Type 9)
# =============================================================================


@allow_mock("WAIVER-100")
@pytest.mark.unit
def test_proto_012_rumble_update_isolated_from_haptics_pipeline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = _make_engine()
    calls: list[tuple[str, tuple[int, int]]] = []
    orig_mod = engine.apply_mod_command
    orig_hap = engine.run_haptics_pipeline

    def _spy_mod(cmd: Any, *, ttl_seconds: float = 5.0) -> Any:
        calls.append(("apply_mod_command", (cmd.motor_left, cmd.motor_right)))
        return orig_mod(cmd, ttl_seconds=ttl_seconds)

    def _spy_hap(
        frames: list[tuple[float, float]], *, rumble_left: int = 0, rumble_right: int = 0
    ) -> Any:
        calls.append(("run_haptics_pipeline", (rumble_left, rumble_right)))
        return orig_hap(frames, rumble_left=rumble_left, rumble_right=rumble_right)

    monkeypatch.setattr(engine, "apply_mod_command", _spy_mod)
    monkeypatch.setattr(engine, "run_haptics_pipeline", _spy_hap)

    # 1) Single Type 8 calls ONLY apply_mod_command, NOT run_haptics_pipeline
    pkt_rumble = json.dumps({"instructions": [{"type": 8, "parameters": [0, 180, 90]}]}).encode()
    res1 = process_dsx_packet(pkt_rumble, engine)
    assert res1.applied_count == 1 and res1.errors == ()
    assert calls == [("apply_mod_command", (180, 90))]

    # 2) [Type 9(220, 220), Type 8(0, 0)] preserves haptics (220, 220) and sets rumble (0, 0)
    calls.clear()
    pkt_mixed = json.dumps(
        {
            "instructions": [
                {"type": 9, "parameters": [0, 220, 220]},
                {"type": 8, "parameters": [0, 0, 0]},
            ]
        }
    ).encode()
    res2 = process_dsx_packet(pkt_mixed, engine)
    assert res2.applied_count == 2 and res2.errors == ()
    assert ("apply_mod_command", (0, 0)) in calls
    assert ("run_haptics_pipeline", (220, 220)) in calls
    assert len(calls) == 2

    # 3) Multiple Type 8 and multiple Type 9 still coalesce cleanly
    calls.clear()
    pkt_coalesce = json.dumps(
        {
            "instructions": [
                {"type": 8, "parameters": [0, 10, 20]},
                {"type": 8, "parameters": [0, 30, 40]},
                {"type": 9, "parameters": [0, 50, 60]},
                {"type": 9, "parameters": [0, 70, 80]},
            ]
        }
    ).encode()
    res3 = process_dsx_packet(pkt_coalesce, engine)
    assert res3.applied_count == 4 and res3.errors == ()
    assert calls == [("apply_mod_command", (30, 40)), ("run_haptics_pipeline", (70, 80))]
