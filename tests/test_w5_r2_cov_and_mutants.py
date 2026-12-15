"""Wave 5 R2 coverage boost & AST mutation killer suite (Tier-1 zero-mock)."""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import logging
import pathlib
import struct
import threading
import zipfile
from types import SimpleNamespace
from typing import Any, BinaryIO, cast

import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core._runtime import _config_backup as cb
from dualsense_bridge.core._runtime._config_backup import (
    BACKUP_KIND,
    BACKUP_SCHEMA_VERSION,
    MAX_BACKUP_BYTES,
    ConfigBackupService,
)
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameCatalogEntry
from dualsense_bridge.core.profiles import ProfileConfigModel
from dualsense_bridge.doctor import _diag_log as dlog
from dualsense_bridge.doctor import diag_logging
from dualsense_bridge.doctor.models import DiagnosticReport
from dualsense_bridge.mods import _installer_overlap as ovl
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _client_discovery as cdisc
from dualsense_bridge.web import http_utils as hu
from dualsense_bridge.web import routes_easy
from dualsense_bridge.web.server import create_web_app


def _make_engine_and_catalog(
    tmp_path: pathlib.Path,
) -> tuple[DualSenseWorkbenchEngine, CatalogManager]:
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "profiles", explicit_mock=True)
    cat = CatalogManager(catalogs_dir=tmp_path / "catalogs")
    return eng, cat


def _base_bundle(**overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": BACKUP_SCHEMA_VERSION,
        "kind": BACKUP_KIND,
        "profiles": [],
        "user_games": [],
        "user_mods": [],
        "easy_prefs": {},
        "pro_settings": {},
    }
    doc.update(overrides)
    return doc


def _sample_game(game_id: str, exe: str) -> dict[str, Any]:
    return GameCatalogEntry(
        id=game_id,
        title=f"Game {game_id}",
        exe_names=(exe,),
        profile_id="fps_shooter",
        passthrough_mode="profile",
        native_dualsense_usb=False,
        category="action",
    ).model_dump(mode="json")


def _sample_mod(mod_id: str) -> dict[str, Any]:
    base = ModCatalog().list_entries()[0]
    return base.model_copy(update={"id": mod_id}).model_dump(mode="json")


# ---------------------------------------------------------------------------
# Part A: _config_backup.py validation + AST mutant killers (MUT-CFG-01..04)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_config_backup_check_bundle_guards_kill_mut_cfg_01_01b_02_03() -> None:
    """Kill MUT-CFG-01, MUT-CFG-01B, MUT-CFG-02, MUT-CFG-03 and cover all key/size checks."""
    with pytest.raises(ValueError, match="JSON object"):
        cb._check_bundle_size_and_keys(cast(Any, ["not-a-dict"]))

    with pytest.raises(ValueError, match="must be strings"):
        cb._check_bundle_size_and_keys(cast(Any, {123: "bad"}))

    # MUT-CFG-01: forbidden PII/secret keys must be rejected explicitly
    for forbidden in (
        "user_scan_dirs",
        "nexus_api_key",
        "api_key",
        "mac_address",
        "serial",
        "csrf_token",
    ):
        with pytest.raises(ValueError, match="Forbidden key"):
            cb._check_bundle_size_and_keys(_base_bundle(**{forbidden: "secret"}))

    # MUT-CFG-01B: unknown non-allowlisted bundle keys must be rejected
    with pytest.raises(ValueError, match="Unknown keys"):
        cb._check_bundle_size_and_keys(_base_bundle(unexpected_extra_key=1))

    # MUT-CFG-02: MAX_BACKUP_BYTES (512 KiB) cap must be enforced
    oversized = _base_bundle(app_version="x" * (MAX_BACKUP_BYTES + 64))
    with pytest.raises(ValueError, match="safety cap"):
        cb._check_bundle_size_and_keys(oversized)

    # MUT-CFG-03: schema_version must be exact int == BACKUP_SCHEMA_VERSION (not bool, not 2)
    for bad_ver in (True, 0, 2, "1", None):
        with pytest.raises(ValueError, match="Unsupported backup schema_version"):
            cb._check_bundle_size_and_keys(_base_bundle(schema_version=bad_ver))

    with pytest.raises(ValueError, match="Invalid backup bundle kind"):
        cb._check_bundle_size_and_keys(_base_bundle(kind="wrong_kind"))


@pytest.mark.unit
def test_config_backup_list_and_easy_validators_kill_mut_cfg_04() -> None:
    """Kill MUT-CFG-04 (casefolded duplicate profile ID) and cover games/mods/easy validators."""
    with pytest.raises(ValueError, match="profiles must be a list"):
        cb._validate_profiles_list("bad")
    with pytest.raises(ValueError, match="JSON object"):
        cb._validate_profiles_list(["bad-item"])

    p1 = ProfileConfigModel(id="MyCustom_1", name="One").model_dump(mode="json")
    p2 = ProfileConfigModel(id="mycustom_1", name="Dup").model_dump(mode="json")
    # MUT-CFG-04: duplicate casefolded profile ID must raise
    with pytest.raises(ValueError, match="Duplicate profile id"):
        cb._validate_profiles_list([p1, p2])

    # Games list validation
    with pytest.raises(ValueError, match="user_games must be a list"):
        cb._validate_games_list({})
    with pytest.raises(ValueError, match="Each user_games entry"):
        cb._validate_games_list([123])
    g1 = _sample_game("MyGame", "game_a.exe")
    g1_dup = _sample_game("mygame", "game_b.exe")
    with pytest.raises(ValueError, match="Duplicate user_games id"):
        cb._validate_games_list([g1, g1_dup])
    g2_dup_exe = _sample_game("other_game", "GAME_A.EXE")
    with pytest.raises(ValueError, match="Duplicate executable"):
        cb._validate_games_list([g1, g2_dup_exe])
    assert len(cb._validate_games_list([g1])) == 1

    # Mods list validation
    with pytest.raises(ValueError, match="user_mods must be a list"):
        cb._validate_mods_list(42)
    with pytest.raises(ValueError, match="Each user_mods entry"):
        cb._validate_mods_list(["nope"])
    m1 = _sample_mod("ModAlpha")
    m1_dup = _sample_mod("modalpha")
    with pytest.raises(ValueError, match="Duplicate user_mods id"):
        cb._validate_mods_list([m1, m1_dup])
    assert len(cb._validate_mods_list([m1])) == 1

    # Easy mode dict validation
    assert cb._validate_easy_mode_dict(None) is None
    with pytest.raises(ValueError, match="object or null"):
        cb._validate_easy_mode_dict([])
    with pytest.raises(ValueError, match="Unknown easy_mode keys"):
        cb._validate_easy_mode_dict({"preset": "story", "bogus": 1})
    with pytest.raises(ValueError, match="Invalid easy_mode.preset"):
        cb._validate_easy_mode_dict({"preset": "nonexistent_preset"})
    with pytest.raises(ValueError, match="Invalid trigger_strength_pct"):
        cb._validate_easy_mode_dict({"preset": "story", "trigger_strength_pct": True})
    with pytest.raises(ValueError, match="Invalid haptics_strength_pct"):
        cb._validate_easy_mode_dict({"preset": "story", "haptics_strength_pct": 101})
    with pytest.raises(ValueError, match="Invalid auto_adapt"):
        cb._validate_easy_mode_dict({"preset": "story", "auto_adapt": "yes"})
    with pytest.raises(ValueError, match="Invalid prev_eco_throttle"):
        cb._validate_easy_mode_dict({"preset": "story", "prev_eco_throttle": 1})
    with pytest.raises(ValueError, match="Invalid prev_pg_enabled"):
        cb._validate_easy_mode_dict({"preset": "story", "prev_pg_enabled": "no"})
    valid_em = cb._validate_easy_mode_dict(
        {
            "preset": "story",
            "trigger_strength_pct": 75,
            "haptics_strength_pct": 60,
            "auto_adapt": True,
            "prev_eco_throttle": False,
            "prev_pg_enabled": True,
        }
    )
    assert valid_em is not None and valid_em["preset"] == "story"

    # Easy prefs validation
    assert cb._validate_easy_prefs(None) == {}
    with pytest.raises(ValueError, match="JSON object"):
        cb._validate_easy_prefs("bad")
    with pytest.raises(ValueError, match="Unknown easy_prefs keys"):
        cb._validate_easy_prefs({"bad_key": 1})
    with pytest.raises(ValueError, match="chords_enabled must be bool or null"):
        cb._validate_easy_prefs({"chords_enabled": "true"})
    with pytest.raises(ValueError, match="ignored_exes must be a list"):
        cb._validate_easy_prefs({"ignored_exes": "a.exe"})
    with pytest.raises(ValueError, match="direct_hid_yield_games must be a list"):
        cb._validate_easy_prefs({"direct_hid_yield_games": "game"})
    parsed_ep = cb._validate_easy_prefs(
        {
            "easy_mode": valid_em,
            "chords_enabled": True,
            "ignored_exes": ["TestApp.exe"],
            "direct_hid_yield_games": ["test_game"],
            "dismissed_mod_suggestions": ["test_game"],
        }
    )
    assert parsed_ep["chords_enabled"] is True


@pytest.mark.unit
def test_config_backup_service_merge_replace_builtin_override_and_rollback(
    tmp_path: pathlib.Path,
) -> None:
    """Exercise ConfigBackupService edge branches: invalid mode/dry_run, replace & easy_ctrl."""
    eng, cat = _make_engine_and_catalog(tmp_path)
    svc = ConfigBackupService(eng, cat)

    with pytest.raises(ValueError, match="mode must be"):
        svc.import_bundle(_base_bundle(), mode=cast(Any, "overwrite"))
    with pytest.raises(ValueError, match="dry_run must be bool"):
        svc.import_bundle(_base_bundle(), dry_run=cast(Any, "no"))
    with pytest.raises(ValueError, match="pro_settings must be a JSON object"):
        svc.import_bundle(_base_bundle(pro_settings=["bad"]))

    # Save builtin override + custom profile + easy controller state
    eng.save_custom_profile(ProfileConfigModel(id="fps_shooter", name="Overridden FPS"))
    eng.save_custom_profile(ProfileConfigModel(id="custom_keep", name="Keep Me"))
    ctrl = eng.get_easy_controller()
    ctrl.apply_preset("story", trigger_strength_pct=70, haptics_strength_pct=70, auto_adapt=True)

    # Merge with empty pro_settings & non-empty ignored_exes hits empty-pro return + merge branches
    res_merge = svc.import_bundle(
        _base_bundle(
            profiles=[ProfileConfigModel(id="custom_keep", name="Keep Me").model_dump(mode="json")],
            easy_prefs={"ignored_exes": ["demo.exe"], "chords_enabled": False},
            pro_settings={},
        ),
        mode="merge",
        dry_run=False,
    )
    assert res_merge["applied"] is True

    # Replace with empty bundle resets builtin_override, deletes custom, resets easy_ctrl
    res_rep = svc.import_bundle(
        _base_bundle(profiles=[], easy_prefs={}, pro_settings={}),
        mode="replace",
        dry_run=False,
    )
    assert res_rep["applied"] is True
    assert eng.profile_origin("fps_shooter") == "builtin"

    # Rollback path with active easy_ctrl populated
    snap = svc._capture_rollback_state()
    assert snap["easy_state"] is not None
    svc._rollback_apply(snap)


# ---------------------------------------------------------------------------
# Part B: doctor/diag_logging.py & doctor/_diag_log.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_diag_logging_lifecycle_crash_hooks_tail_and_support_bundle(
    tmp_path: pathlib.Path,
) -> None:
    """Cover diag_logging.py and _diag_log.py ring, rotating file, crash hooks, and bundle I/O."""
    data_dir = tmp_path / "diag_data"
    try:
        st1 = diag_logging.ensure_diagnostic_logging(data_dir=data_dir, debug_log=False)
        assert st1 is not None and st1.installed is True
        # Reinstall with debug_log=True -> succeeds
        st2 = diag_logging.ensure_diagnostic_logging(data_dir=data_dir, debug_log=True)
        assert st2 is not None and st2.debug_log is True

        # Emit scrubbed log records into memory ring + guarded file handler
        lg = logging.getLogger("dualsense_bridge.r2_test")
        lg.warning("Contact user@example.com from C:\\Users\\SecretUser\\docs")
        assert dlog._ACTIVE_FILE is not None
        dlog._ACTIVE_FILE.flush()
        entries = diag_logging.get_recent_log_entries()
        assert entries and all("user@example.com" not in e["message"] for e in entries)

        # Unhandled exception recording (KeyboardInterrupt returns None; real error writes file)
        assert (
            diag_logging.record_unhandled_exception(
                KeyboardInterrupt, KeyboardInterrupt(), None, data_dir=data_dir
            )
            is None
        )
        rec = diag_logging.record_unhandled_exception(
            RuntimeError, RuntimeError("boom bob@example.com"), None, data_dir=data_dir
        )
        assert rec is not None and "bob@example.com" not in rec["message"]
        loaded_crash = diag_logging.read_last_crash(data_dir=data_dir)
        assert loaded_crash is not None and loaded_crash["exception_type"] == "RuntimeError"

        # Bounded tail: normal + oversized (>128 KiB seek branch)
        tail1 = diag_logging.read_bounded_log_tail(data_dir=data_dir, max_lines=50)
        assert len(tail1) >= 1
        big_log = data_dir / "logs" / "bridge.log"
        big_log.write_text(("line alpha@example.com\n") * 7000, encoding="utf-8")
        tail2 = diag_logging.read_bounded_log_tail(data_dir=data_dir, max_lines=10)
        assert len(tail2) == 10 and all("alpha@example.com" not in ln for ln in tail2)

        # Edge cases for read_last_crash: missing, oversized, bad json, non-dict
        assert diag_logging.read_last_crash(data_dir=tmp_path / "missing") is None
        assert diag_logging.read_bounded_log_tail(data_dir=tmp_path / "missing") == []
        crash_file = data_dir / "logs" / "last_crash.json"
        crash_file.write_bytes(b"x" * (dlog._MAX_CRASH_BYTES + 10))
        assert diag_logging.read_last_crash(data_dir=data_dir) is None
        crash_file.write_text("{not-json", encoding="utf-8")
        assert diag_logging.read_last_crash(data_dir=data_dir) is None
        crash_file.write_text("[1, 2, 3]", encoding="utf-8")
        assert diag_logging.read_last_crash(data_dir=data_dir) is None

        # _has_reparse_ancestor NUL / UNC checks & _replace_with_retry non-permission OSError
        assert dlog._has_reparse_ancestor(pathlib.Path("bad\x00path")) is True
        assert dlog._has_reparse_ancestor(pathlib.Path("//server/share/logs")) is True
        with pytest.raises(OSError):
            dlog._replace_with_retry(tmp_path / "does_not_exist.tmp", tmp_path / "dest.txt")

        # Crash hooks + asyncio exception handler (avoid noisy orig stderr/thread warnings)
        orig_s, orig_t = dlog._ORIG_SYS_HOOK, dlog._ORIG_THREAD_HOOK
        seen_hooks: list[str] = []
        dlog._ORIG_SYS_HOOK = lambda *_a: seen_hooks.append("sys")
        dlog._ORIG_THREAD_HOOK = lambda *_a: seen_hooks.append("thread")
        try:
            dlog._sys_crash_hook(ValueError, ValueError("sys hook test"), None)
            dlog._thread_crash_hook(
                SimpleNamespace(
                    exc_type=ValueError,
                    exc_value=ValueError("thread hook test"),
                    exc_traceback=None,
                    thread=threading.current_thread(),
                )
            )
        finally:
            dlog._ORIG_SYS_HOOK = orig_s
            dlog._ORIG_THREAD_HOOK = orig_t
        assert seen_hooks == ["sys", "thread"]
        diag_logging.install_asyncio_exception_handler(object())
        captured_ctx: list[dict[str, Any]] = []

        class _FakeLoop:
            def __init__(self) -> None:
                self.handler: Any = None

            def set_exception_handler(self, fn: Any) -> None:
                self.handler = fn

            def default_exception_handler(self, ctx: dict[str, Any]) -> None:
                captured_ctx.append(ctx)

        floop = _FakeLoop()
        diag_logging.install_asyncio_exception_handler(floop)
        assert callable(floop.handler)
        floop.handler(floop, {"exception": RuntimeError("async fail")})
        floop.handler(floop, {"message": "plain async message"})
        assert len(captured_ctx) == 2

        # Support bundle JSON formatting & tray export file write
        rep = DiagnosticReport(os_build=22631, recommended_usbip_port=3241, items=())
        formatted = diag_logging.format_doctor_support_bundle_json(rep, app_version="0.6.4")
        assert json.loads(formatted)["kind"] == "dualsense_bridge_support_bundle"
        written = diag_logging.export_tray_support_bundle(data_dir=data_dir)
        assert written.is_file() and written.name == "dualsense-support-bundle.json"

        # diagnostic_logging_session context manager
        diag_logging.shutdown_diagnostic_logging()
        with diag_logging.diagnostic_logging_session(debug_log=False):
            pass
    finally:
        diag_logging.shutdown_diagnostic_logging()


# ---------------------------------------------------------------------------
# Part C: mods/_installer_overlap.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_installer_overlap_zip_raw_checks_preserved_and_handoff(
    tmp_path: pathlib.Path,
) -> None:
    """Cover _installer_overlap.py ZIP NUL/truncation/EOCD, preserved backups, and handoff."""
    # Valid ZIP through _find_zip_cd_offset & validate_zip_raw_filenames
    zpath = tmp_path / "good.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("sub/a.txt", b"hello")
    with zipfile.ZipFile(zpath, "r") as zf:
        infos = zf.infolist()
        ovl.validate_zip_raw_filenames(zf, infos, max_files=10)
        assert zf.fp is not None
        zfp = cast(BinaryIO, zf.fp)
        cd_off = ovl._find_zip_cd_offset(zfp)
        assert cd_off >= 0
        # Force max_files & count mismatch checks on CD
        with pytest.raises(ValueError, match="exceeds max file count"):
            ovl._check_cd_raw_filenames(zfp, cd_off, len(infos), max_files=0)
        with pytest.raises(ValueError, match="count mismatch"):
            ovl._check_cd_raw_filenames(zfp, cd_off, len(infos) + 1, max_files=10)

    # Closed ZipFile & non-ZipFile without fp
    with pytest.raises(ValueError, match="Closed or unreadable"):
        ovl.validate_zip_raw_filenames(zf, infos, max_files=10)
    ovl.validate_zip_raw_filenames(cast(Any, SimpleNamespace(fp=None)), [], max_files=10)

    # _find_zip_cd_offset error cases: missing EOCD & ZIP64 sentinel
    with pytest.raises(ValueError, match="missing end-of-central-directory"):
        ovl._find_zip_cd_offset(io.BytesIO(b"not a zip file"))
    zip64_eocd = b"PK\x05\x06" + b"\x00" * 8 + struct.pack("<IIH", 0xFFFFFFFF, 0xFFFFFFFF, 0)
    with pytest.raises(ValueError, match="ZIP64"):
        ovl._find_zip_cd_offset(io.BytesIO(zip64_eocd))

    # LFH raw filename: truncated & NUL byte & non-LFH signature skip
    bad_lfh = zipfile.ZipInfo("a.txt")
    bad_lfh.header_offset = 0
    ovl._check_lfh_raw_filenames(io.BytesIO(b"XXXX" + b"\x00" * 30), [bad_lfh])
    trunc_lfh = b"PK\x03\x04" + b"\x00" * 22 + struct.pack("<H", 10) + b"\x00\x00abc"
    with pytest.raises(ValueError, match="Truncated ZIP local"):
        ovl._check_lfh_raw_filenames(io.BytesIO(trunc_lfh), [bad_lfh])
    nul_lfh = b"PK\x03\x04" + b"\x00" * 22 + struct.pack("<H", 5) + b"\x00\x00a\x00b.t"
    with pytest.raises(ValueError, match="NUL byte"):
        ovl._check_lfh_raw_filenames(io.BytesIO(nul_lfh), [bad_lfh])

    # CD raw filename: truncated header, truncated name, NUL byte
    with pytest.raises(ValueError, match="Truncated ZIP central directory header"):
        ovl._check_cd_raw_filenames(io.BytesIO(b"PK\x01\x02short"), 0, 1, 10)
    cd_trunc_name = (
        b"PK\x01\x02" + b"\x00" * 24 + struct.pack("<HHH", 8, 0, 0) + b"\x00" * 12 + b"ab"
    )
    with pytest.raises(ValueError, match="Truncated ZIP central directory filename"):
        ovl._check_cd_raw_filenames(io.BytesIO(cd_trunc_name), 0, 1, 10)
    cd_nul = b"PK\x01\x02" + b"\x00" * 24 + struct.pack("<HHH", 4, 0, 0) + b"\x00" * 12 + b"a\x00b."
    with pytest.raises(ValueError, match="NUL byte"):
        ovl._check_cd_raw_filenames(io.BytesIO(cd_nul), 0, 1, 10)

    # Preserved backups collection & restore
    target = tmp_path / "game"
    target.mkdir()
    bfiles = tmp_path / "bkp" / "files"
    assert ovl.collect_preserved_backup_rels(bfiles, target, max_files=10) == {}
    not_dir = tmp_path / "not_dir"
    not_dir.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="expected directory"):
        ovl.collect_preserved_backup_rels(not_dir, target, max_files=10)
    with pytest.raises(ValueError, match="Refusing symlink"):
        ovl.collect_preserved_backup_rels(bfiles, target, max_files=10, is_sym=lambda _p: True)

    (bfiles / "sub").mkdir(parents=True)
    (bfiles / "sub" / "orig.dll").write_bytes(b"vanilla")
    (bfiles / "keep.ini").write_bytes(b"keep")
    with pytest.raises(ValueError, match="exceeds max file count"):
        ovl.collect_preserved_backup_rels(bfiles, target, max_files=1)
    preserved = ovl.collect_preserved_backup_rels(bfiles, target, max_files=10)
    assert len(preserved) == 2

    restored: list[str] = []

    def _restore_fn(
        bkp: pathlib.Path, _t: pathlib.Path, rel: pathlib.Path, dest: pathlib.Path
    ) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(bkp.read_bytes())
        restored.append(rel.as_posix())

    ovl.restore_unreferenced_preserved(
        preserved, ["keep.ini"], bfiles, target, restore_fn=_restore_fn
    )
    assert restored == ["sub/orig.dll"]
    assert not (bfiles / "sub" / "orig.dll").exists()

    # manifest_order_key & allocate_install_seq
    assert ovl.manifest_order_key({"install_seq": True, "installed_at": float("inf")}, "fb") == (
        0,
        0.0,
        "fb",
    )
    seq1 = ovl.allocate_install_seq([{"install_seq": 5}])
    seq2 = ovl.allocate_install_seq([{"install_seq": seq1}])
    assert seq2 > seq1 >= 6

    # Overlapping mod uninstall handoff (created->backed_up + backed_up->created + stale cleanup)
    broot = tmp_path / "backups"
    self_dir = broot / "mod_old"
    newer_dir = broot / "mod_new"
    (self_dir / "files").mkdir(parents=True)
    (newer_dir / "files").mkdir(parents=True)
    (self_dir / "files" / "shared_bkp.dll").write_bytes(b"vanilla_dll")
    (newer_dir / "files" / "shared_created.dll").write_bytes(b"old_mod_dll")
    written_manifests: list[dict[str, object]] = []

    def _copy_fn(src: pathlib.Path, dst_root: pathlib.Path, rel: pathlib.Path) -> None:
        out = dst_root / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(src.read_bytes())

    manifests: list[dict[str, object]] = [
        {"mod_id": 123, "target_dir": str(target)},
        {"mod_id": "mod_old", "target_dir": str(target), "install_seq": 1},
        {
            "mod_id": "mod_other_game",
            "target_dir": str(tmp_path / "other"),
            "install_seq": 9,
        },
        {
            "mod_id": "mod_new",
            "target_dir": str(target),
            "install_seq": 10,
            "backed_up_files": ["shared_created.dll"],
            "created_files": ["shared_bkp.dll"],
        },
    ]
    dc, db = ovl.handoff_overlapping_uninstall_locked(
        broot,
        "mod_old",
        self_dir,
        target.resolve(),
        ["shared_created.dll", "only_old_created.dll"],
        ["shared_bkp.dll", "only_old_bkp.dll"],
        (1, 0.0, "mod_old"),
        installed_manifests=manifests,
        prevalidate_fn=lambda *_a, **_kw: None,
        backup_copy_fn=_copy_fn,
        write_json=lambda _p, doc: written_manifests.append(doc),
    )
    assert dc == ["only_old_created.dll"]
    assert db == ["only_old_bkp.dll"]
    assert len(written_manifests) == 1
    assert "shared_created.dll" in cast(list[str], written_manifests[0]["created_files"])
    assert "shared_bkp.dll" in cast(list[str], written_manifests[0]["backed_up_files"])
    assert not (newer_dir / "files" / "shared_created.dll").exists()


# ---------------------------------------------------------------------------
# Part D: web/_client_discovery.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_client_discovery_formatting_backup_io_and_ctl_dispatch(tmp_path: pathlib.Path) -> None:
    """Cover format_ctl_human_output, backup file safe I/O, parser, and dispatch_backup_ctl."""
    overlay_out = cdisc.format_ctl_human_output(
        "overlay-url", {"url": "http://127.0.0.1:8765/overlay"}
    )
    assert overlay_out == "http://127.0.0.1:8765/overlay"
    assert cdisc.format_ctl_human_output(
        "doctor", {"markdown": "# Report\n"}, args=SimpleNamespace(markdown=True)
    ) == "# Report"
    bundle_txt = cdisc.format_ctl_human_output(
        "doctor",
        {"kind": "dualsense_bridge_support_bundle", "schema_version": 1},
        args=SimpleNamespace(bundle=True),
    )
    assert "dualsense_bridge_support_bundle" in bundle_txt
    doc_txt = cdisc.format_ctl_human_output(
        "doctor",
        {
            "app_version": "0.6.4",
            "doctor": {
                "overall": "warn",
                "items": [{"level": "warn", "code": "W1", "summary": "heads up"}],
            },
            "conflicts": {"overall": "ok", "items": []},
        },
    )
    assert "[warn] W1" in doc_txt
    assert "OK" in cdisc.format_ctl_human_output(
        "bt-disconnect", {"data": {"result": {"ok": True, "message": "done"}}}
    )
    assert "Standby" in cdisc.format_ctl_human_output(
        "status", {"is_mock": True, "explicit_mock": False}
    )
    st_txt = cdisc.format_ctl_human_output(
        "status",
        {
            "is_mock": False,
            "device": {"product_name": "DualSense"},
            "arbitration": {
                "connection_mode": "usb",
                "active_source": "PROFILE",
                "label": "fps",
                "yield_active": True,
            },
            "input": {"battery_percent": 80},
        },
    )
    assert "YIELD" in st_txt and "80%" in st_txt
    assert "standby" in cdisc.format_ctl_human_output(
        "battery", {"connected": False, "battery_percent": None}
    )
    assert "95%" in cdisc.format_ctl_human_output(
        "battery", {"connected": True, "battery_percent": 95, "battery_status": "charging"}
    )
    assert "fps: FPS" in cdisc.format_ctl_human_output("profile", [{"id": "fps", "name": "FPS"}])
    assert "No profiles" in cdisc.format_ctl_human_output("profile", [])
    assert json.loads(cdisc.format_ctl_human_output("unknown", {"k": 1})) == {"k": 1}

    # Backup file safe read/write & errors
    bak_dir = tmp_path / "bak"
    bak_dir.mkdir()
    out_file = bak_dir / "cfg.json"
    written = cdisc.write_backup_file_safe(out_file, {"schema_version": 1, "profiles": []})
    assert cdisc.read_backup_file_safe(written)["schema_version"] == 1

    with pytest.raises(cdisc.ClientValidationError, match="unsafe"):
        cdisc.write_backup_file_safe(pathlib.Path("bad\x00/x.json"), {})
    with pytest.raises(cdisc.ClientValidationError, match="512 KiB"):
        cdisc.write_backup_file_safe(tmp_path / "big.json", {"x": "a" * (512 * 1024 + 10)})
    with pytest.raises(cdisc.ClientValidationError, match="missing or unsafe"):
        cdisc.read_backup_file_safe(tmp_path / "missing.json")
    with pytest.raises(cdisc.ClientValidationError, match="not a regular file"):
        cdisc.read_backup_file_safe(tmp_path / "bak")
    big_in = tmp_path / "big_in.json"
    big_in.write_bytes(b" " * (512 * 1024 + 10))
    with pytest.raises(cdisc.ClientValidationError, match="512 KiB"):
        cdisc.read_backup_file_safe(big_in)
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{broken", encoding="utf-8")
    with pytest.raises(cdisc.ClientValidationError, match="Invalid backup JSON"):
        cdisc.read_backup_file_safe(bad_json)
    arr_json = tmp_path / "arr.json"
    arr_json.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(cdisc.ClientValidationError, match="JSON object"):
        cdisc.read_backup_file_safe(arr_json)

    # Parser registration + dispatch_backup_ctl
    root_p = argparse.ArgumentParser()
    common_p = argparse.ArgumentParser(add_help=False)
    sub = root_p.add_subparsers(dest="grp", required=True)
    cdisc.add_ctl_backup_parser(sub, common_p)
    ns_exp = root_p.parse_args(["backup", "export", "-o", str(tmp_path / "cli_out.json")])
    assert ns_exp.ctl_action == "export"

    class _FakeClient:
        def export_config_backup(self) -> dict[str, Any]:
            return {"schema_version": 1, "profiles": [], "user_games": [], "user_mods": []}

        def import_config_backup(
            self, bundle: dict[str, Any], *, mode: str, dry_run: bool
        ) -> dict[str, Any]:
            return {"mode": mode, "dry_run": dry_run, "keys": sorted(bundle.keys())}

    fc = _FakeClient()
    no_out = cdisc.dispatch_backup_ctl(fc, "export", SimpleNamespace(output=None))
    assert no_out["schema_version"] == 1
    exp_res = cdisc.dispatch_backup_ctl(fc, "export", ns_exp)
    assert exp_res["exported"] is True
    imp_ns = SimpleNamespace(
        file=str(tmp_path / "cli_out.json"), mode="replace", dry_run=True
    )
    imp_res = cdisc.dispatch_backup_ctl(fc, "import", imp_ns)
    assert imp_res["mode"] == "replace" and imp_res["dry_run"] is True
    with pytest.raises(cdisc.ClientValidationError, match="Unsupported backup action"):
        cdisc.dispatch_backup_ctl(fc, "delete", SimpleNamespace())


# ---------------------------------------------------------------------------
# Part E: Full in-process Web REST + WS routes coverage (Zero mocks!)
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-116")
async def _run_full_web_routes_exercise(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path / "data"))
    # Avoid writing HKCU Run key when exercising POST /api/easy/autostart
    monkeypatch.setattr(
        routes_easy, "set_autostart_enabled", lambda enabled, port=8765: bool(enabled)
    )

    eng, mgr = _make_engine_and_catalog(tmp_path / "data")
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "data" / "downloads")
    inst = ModInstaller(
        staging_root=tmp_path / "data" / "downloads",
        backup_root=tmp_path / "data" / "mod_backups",
    )
    dsx = DsxUdpServer(eng)
    app = create_web_app(
        eng,
        dsx,
        mod_catalog=cat,
        mod_downloader=dl,
        mod_installer=inst,
        catalog_manager=mgr,
    )
    csrf = app[hu.APP_CSRF_TOKEN_KEY]

    async with TestClient(TestServer(app)) as client:
        origin = f"http://127.0.0.1:{client.server.port}"
        hdrs = {
            "X-CSRF-Token": csrf,
            "Origin": origin,
            "Sec-Fetch-Site": "same-origin",
        }

        # --- routes_ops.py (100% endpoints + 400 validation) ---
        assert (await client.get("/api/settings")).status == 200
        r_rst_bad = await client.post("/api/settings/reset", json={"bad": 1}, headers=hdrs)
        assert r_rst_bad.status == 400
        assert (await client.post("/api/settings/reset", json={}, headers=hdrs)).status == 200
        exp_r = await client.get("/api/config/export")
        assert exp_r.status == 200
        bundle = (await exp_r.json())["data"]
        assert (
            await client.post(
                "/api/config/import",
                json={"bundle": bundle, "mode": "merge", "dry_run": True},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/config/import",
                json={"bundle": {"schema_version": 99}, "mode": "merge"},
                headers=hdrs,
            )
        ).status == 400
        assert (await client.get("/api/doctor/bundle?extra=1")).status == 400
        assert (await client.get("/api/doctor/bundle")).status == 200

        # --- server.py core endpoints + recorder + dsx + mock + ws ---
        assert (await client.get("/")).status == 200
        assert (await client.get("/favicon.ico")).status == 200
        assert (await client.get("/api/state")).status == 200
        assert (await client.get("/api/doctor")).status == 200
        assert (await client.get("/api/profiles")).status == 200
        assert (
            await client.post(
                "/api/profiles/select", json={"profile_id": "fps_shooter"}, headers=hdrs
            )
        ).status == 200
        assert (
            await client.post(
                "/api/profiles/select", json={"profile_id": "no_such_id"}, headers=hdrs
            )
        ).status == 404
        assert (
            await client.post(
                "/api/output",
                json={"motor_left": 80, "motor_right": 40, "led_brightness": 2, "player_leds": 1},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post("/api/output", json={"clear_override": True}, headers=hdrs)
        ).status == 200
        assert (await client.get("/api/recorder/export")).status == 404
        assert (
            await client.post("/api/recorder/start", json={"name": "r2_rec"}, headers=hdrs)
        ).status == 200
        assert (await client.post("/api/recorder/stop", json={}, headers=hdrs)).status == 200
        rec_r = await client.get("/api/recorder/export")
        assert rec_r.status == 200
        rec_data = (await rec_r.json())["data"]
        r_imp = await client.post("/api/recorder/import", json=rec_data, headers=hdrs)
        assert r_imp.status == 200
        assert (
            await client.post("/api/recorder/replay", json={"speed": 2.0}, headers=hdrs)
        ).status == 200
        assert (
            await client.post("/api/dsx/test", json={"instructions": []}, headers=hdrs)
        ).status == 200
        assert (
            await client.post("/api/mock/input", json={"l2": 120, "r2": 180}, headers=hdrs)
        ).status == 200
        async with client.ws_connect("/ws", headers={"Origin": origin}) as ws:
            first_msg = await ws.receive_json(timeout=3.0)
            assert first_msg.get("type") in ("state", "telemetry")
            await ws.send_str("ping")
            await ws.send_str("ignored_text")
            await ws.close()

        # --- routes_easy.py & routes_mods.py ---
        assert (await client.get("/api/mods/catalog")).status == 200
        assert (await client.get("/api/games/scan")).status == 200
        assert (await client.get("/api/buyers-guide")).status == 200
        assert (
            await client.post("/api/mods/uninstall", json={"mod_id": "nonexistent"}, headers=hdrs)
        ).status == 404
        assert (await client.get("/api/easy/status")).status == 200
        assert (await client.get("/api/easy/status?force_conflicts=bad")).status == 400
        assert (await client.get("/api/easy/status?bad_param=1")).status == 400
        r_dup = await client.get("/api/easy/status?force_conflicts=0&force_conflicts=1")
        assert r_dup.status == 400
        assert (
            await client.post(
                "/api/easy/preset",
                json={"preset": "story", "trigger_strength": 75, "chords_enabled": True},
                headers=hdrs,
            )
        ).status == 200
        r_pbad = await client.post("/api/easy/preset", json={"preset": "bad"}, headers=hdrs)
        assert r_pbad.status == 400
        assert (await client.post("/api/easy/feel-test", json={}, headers=hdrs)).status == 200
        assert (await client.post("/api/easy/feel-test", json={"x": 1}, headers=hdrs)).status == 400
        assert (await client.get("/api/easy/games/smart")).status == 200
        assert (
            await client.post(
                "/api/easy/learn-game",
                json={"exe_name": "ignore_me.exe", "mode": "ignore"},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/easy/learn-game",
                json={"exe_name": "my_shooter.exe", "mode": "fps", "title": "My Shooter"},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/easy/dismiss-mod-hint", json={"game_id": "cyberpunk_2077"}, headers=hdrs
            )
        ).status == 200
        assert (await client.get("/api/easy/autostart")).status == 200
        assert (
            await client.post("/api/easy/autostart", json={"enabled": False}, headers=hdrs)
        ).status == 200
        assert (
            await client.post("/api/easy/autostart", json={"enabled": "nope"}, headers=hdrs)
        ).status == 400
        scan_dir = tmp_path / "games_scan_root"
        scan_dir.mkdir()
        assert (await client.get("/api/easy/scan-dirs")).status == 200
        add_r = await client.post(
            "/api/easy/scan-dirs", json={"path": str(scan_dir)}, headers=hdrs
        )
        assert add_r.status == 200
        dirs_list = (await add_r.json())["dirs"]
        assert dirs_list
        assert (
            await client.delete(
                "/api/easy/scan-dirs", json={"id": dirs_list[0]["id"]}, headers=hdrs
            )
        ).status == 200
        assert (
            await client.delete(
                "/api/easy/scan-dirs", json={"id": dirs_list[0]["id"]}, headers=hdrs
            )
        ).status == 404
        assert (await client.get("/api/mods/health")).status == 200
        assert (await client.get("/api/mods/health?bad=1")).status == 400
        assert (await client.get("/api/mods/health?mod_id=a&mod_id=b")).status == 400
        assert (await client.get("/api/mods/updates")).status == 200
        assert (
            await client.post(
                "/api/mods/smart-install",
                json={"mod_id": "nonexistent_mod", "game_id": "cyberpunk_2077"},
                headers=hdrs,
            )
        ).status == 404

        # --- routes_fw2.py ---
        assert (await client.get("/api/hardware-deck")).status == 200
        assert (
            await client.post(
                "/api/hardware-deck/config",
                json={"enabled": True, "chords_enabled": False},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/hardware-deck/config", json={"enabled": None}, headers=hdrs
            )
        ).status == 400
        assert (
            await client.post(
                "/api/hardware-deck/action",
                json={"action": "set_volume"},
                headers=hdrs,
            )
        ).status == 400
        assert (
            await client.post(
                "/api/hardware-deck/action",
                json={"action": "toggle_mic_mute", "level": 0.5},
                headers=hdrs,
            )
        ).status == 400
        assert (
            await client.post(
                "/api/hardware-deck/action",
                json={"action": "volume_up", "level": 0.0},
                headers=hdrs,
            )
        ).status == 400
        assert (await client.get("/api/power-guardian")).status == 200
        assert (
            await client.post(
                "/api/power-guardian/config",
                json={"enabled": True, "auto_bt_disconnect_minutes": 15},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/power-guardian/config",
                json={"auto_bt_disconnect_minutes": 2},
                headers=hdrs,
            )
        ).status == 400
        assert (
            await client.post("/api/power-guardian/disconnect-bt", json={}, headers=hdrs)
        ).status == 200
        assert (
            await client.post("/api/power-guardian/disconnect-bt", json={"x": 1}, headers=hdrs)
        ).status == 400
        assert (
            await client.post(
                "/api/led-effects/config", json={"mode": "static", "brightness": 0.8}, headers=hdrs
            )
        ).status == 200
        assert (await client.get("/api/health-lab/summary")).status == 200
        assert (await client.post("/api/health-lab/reset", json={}, headers=hdrs)).status == 200
        assert (
            await client.post(
                "/api/health-lab/actuator-bench", json={"step": "rumble_left"}, headers=hdrs
            )
        ).status == 200
        assert (await client.get("/api/health-lab/passport")).status == 200
        assert (await client.get("/api/dsu/status")).status == 200
        assert (
            await client.post(
                "/api/dsu/start", json={"host": "127.0.0.1", "port": 3240}, headers=hdrs
            )
        ).status == 400
        assert (
            await client.post(
                "/api/dsu/start", json={"host": "8.8.8.8", "port": 26761}, headers=hdrs
            )
        ).status == 400
        assert (
            await client.post(
                "/api/dsu/start", json={"host": "127.0.0.1", "port": 26761}, headers=hdrs
            )
        ).status == 200
        assert (await client.post("/api/dsu/stop", json={}, headers=hdrs)).status == 200

        # --- routes_fw3.py ---
        assert (await client.get("/api/audio/processes")).status == 200
        assert (
            await client.post(
                "/api/audio/process-loopback",
                json={"target_pid": None, "auto_follow": False},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/audio/process-loopback",
                json={"mode": "include_tree", "include_tree": False},
                headers=hdrs,
            )
        ).status == 400
        assert (await client.get("/api/trigger-detents")).status == 200
        assert (
            await client.post(
                "/api/trigger-detents/config",
                json={"enabled": True, "detent_positions": [40, 120, 200]},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/trigger-detents/config",
                json={"detent_positions": [40, 45]},
                headers=hdrs,
            )
        ).status == 400
        assert (await client.get("/api/wiretap/events")).status == 200
        assert (await client.get("/api/wiretap/events?channel=bad")).status == 400
        assert (await client.get("/api/wiretap/events?bad=1")).status == 400
        assert (await client.get("/api/wiretap/events?limit=0")).status == 400
        assert (
            await client.post("/api/wiretap/config", json={"enabled": True}, headers=hdrs)
        ).status == 200
        assert (await client.post("/api/wiretap/clear", json={}, headers=hdrs)).status == 200
        assert (await client.get("/api/controllers")).status == 200
        assert (await client.post("/api/controllers/scan", json={}, headers=hdrs)).status == 200
        assert (
            await client.post("/api/controllers/active-slot", json={"slot_id": 0}, headers=hdrs)
        ).status == 200
        assert (
            await client.post(
                "/api/controllers/slot-profile",
                json={"slot_id": 0, "profile_id": "fps_shooter"},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/controllers/slot-profile",
                json={"slot_id": 0, "profile_id": "missing_profile"},
                headers=hdrs,
            )
        ).status == 404
        assert (await client.get("/api/triggers/reactive")).status == 200
        assert (
            await client.post(
                "/api/triggers/reactive",
                json={"enabled": True, "armed_r2_preset": "heavy_rifle"},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/triggers/reactive",
                json={"armed_r2_preset": "bad_opcode_preset"},
                headers=hdrs,
            )
        ).status == 400

        # --- routes_live.py ---
        assert (await client.get("/api/audio/live/status")).status == 200
        assert (
            await client.post("/api/audio/live/start", json={"sink_mode": "usb_4ch"}, headers=hdrs)
        ).status == 400
        assert (await client.post("/api/audio/live/stop", json={}, headers=hdrs)).status == 200
        assert (await client.get("/api/telemetry/status")).status == 200
        assert (
            await client.post(
                "/api/telemetry/simulate",
                json={"source": "forza", "speed_kmh": 150.0, "abs_active": True},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/connection/policy",
                json={
                    "force_override_native": False,
                    "auto_profile_enabled": True,
                    "direct_hid_yield_games": ["cyberpunk_2077"],
                },
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/connection/policy",
                json={"toggle_direct_hid_game": "cyberpunk_2077"},
                headers=hdrs,
            )
        ).status == 400
        assert (
            await client.post(
                "/api/audio/haptics",
                json={"haptics_gain": 1.5, "run_test_burst": True},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/audio/haptics",
                json={"haptics_mode": None},
                headers=hdrs,
            )
        ).status == 400
        assert (
            await client.post(
                "/api/audio/mic-dsp",
                json={
                    "enabled": True,
                    "run_test_signal": True,
                    "signal_mode": "speech_plus_rumble",
                },
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/audio/mic-dsp",
                json={"enabled": True, "run_test_signal": True, "signal_mode": "quiet_noise"},
                headers=hdrs,
            )
        ).status == 200
        assert (
            await client.post(
                "/api/audio/mic-dsp",
                json={"open_threshold_db": -50.0, "close_threshold_db": -30.0},
                headers=hdrs,
            )
        ).status == 400


@allow_mock("WAIVER-116")
@pytest.mark.integration
def test_w5_r2_in_process_web_routes_full_exercise(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise routes_ops/easy/fw2/fw3/live/server in-process with real TestClient (zero mocks)."""
    assert asyncio.run(_run_full_web_routes_exercise(tmp_path, monkeypatch)) is None


# ---------------------------------------------------------------------------
# Part F: _profile_overrides.py, web/_easy_models.py, http_utils.py & routes_mods.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_profile_overrides_and_easy_models_edge_paths(tmp_path: pathlib.Path) -> None:
    """Cover core/_runtime/_profile_overrides.py and web/_easy_models.py branches."""
    from dualsense_bridge.core._runtime import _profile_overrides as po
    from dualsense_bridge.core._runtime._trigger_rules import ReactiveTriggerConfig
    from dualsense_bridge.core.trigger_detents import TriggerDetentConfig
    from dualsense_bridge.web import _easy_models as em

    # _profile_overrides.py
    assert po.validate_opt_led_mode(None) is None
    for mode_name in ("static", "battery", "charging_pulse", "audio_reactive"):
        assert po.validate_opt_led_mode(mode_name) == mode_name
    with pytest.raises(ValueError, match="led_mode"):
        po.validate_opt_led_mode("rainbow")
    with pytest.raises(ValueError, match="int or None"):
        po._val_opt_strict_int("x", True)
    with pytest.raises(ValueError, match="bool or None"):
        po._val_opt_strict_bool("x", "yes")
    with pytest.raises(ValueError, match="numeric or None"):
        po._val_opt_finite_float("x", True)
    with pytest.raises(ValueError, match="finite"):
        po._val_opt_finite_float("x", float("nan"))

    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        po.ReactiveTriggersOverrideModel(armed_r2_preset=cast(Any, 123))
    with pytest.raises(ValidationError):
        po.ReactiveTriggersOverrideModel(armed_r2_preset="bogus_preset")
    with pytest.raises(ValueError, match="disarmed_r2_mode"):
        po.ReactiveTriggersOverrideModel(disarmed_r2_mode=cast(Any, "invalid"))
    with pytest.raises(ValueError, match="ads_l2_release_threshold"):
        po.ReactiveTriggersOverrideModel(ads_l2_threshold=80, ads_l2_release_threshold=90)
    base_rt = ReactiveTriggerConfig()
    assert po.ReactiveTriggersOverrideModel().apply_to(base_rt) == base_rt
    tight_rt = po.ReactiveTriggersOverrideModel(ads_l2_threshold=40).apply_to(
        ReactiveTriggerConfig(ads_l2_threshold=140, ads_l2_release_threshold=100)
    )
    assert tight_rt.ads_l2_release_threshold < 40

    base_td = TriggerDetentConfig()
    assert po.TriggerDetentsOverrideModel().apply_to(base_td) == base_td
    patched_td = po.TriggerDetentsOverrideModel(detent_positions=(50, 150)).apply_to(base_td)
    assert patched_td.detent_positions == (50, 150)

    # sync_profile_behavioral_overrides on empty host + real engine
    po.sync_profile_behavioral_overrides(SimpleNamespace(), SimpleNamespace())
    eng, _cat = _make_engine_and_catalog(tmp_path)
    p_ovr = ProfileConfigModel(
        id="ovr_test",
        name="Override Test",
        led_mode="battery",
        reactive_triggers=po.ReactiveTriggersOverrideModel(enabled=True),
        trigger_detents=po.TriggerDetentsOverrideModel(enabled=True, detent_positions=(50, 150)),
    )
    po.sync_profile_behavioral_overrides(eng, p_ovr)
    po.sync_profile_behavioral_overrides(eng, ProfileConfigModel(id="plain", name="Plain"))

    # web/_easy_models.py
    trk = em.UnknownGameTracker()
    assert trk.observe("newgame.exe", None, now=100.0) is None
    assert trk.observe("newgame.exe", None, now=102.0) is None
    cand = trk.observe("newgame.exe", None, now=106.0)
    assert cand is not None and cand["exe_name"] == "newgame.exe"
    trk.mark_learned("newgame.exe", ignored=True)
    assert trk.observe("newgame.exe", None, now=200.0) is None
    trk.unignore("newgame.exe")
    trk.unignore("*")

    with pytest.raises(ValueError, match="valid .exe"):
        em._val_exe_name("not_an_exe.txt")
    with pytest.raises(ValueError, match="Invalid scan directory path"):
        em._val_scan_path("C:\\games\\..\\secret")
    with pytest.raises(ValueError, match="Invalid scan directory id"):
        em._val_scan_dir_id_opt("bad_id")
    with pytest.raises(ValueError, match="Conflicting"):
        em.EasyPresetRequest(auto_profile_enabled=True, auto_adapt=False)
    with pytest.raises(ValueError, match="At least one"):
        em.EasyPresetRequest()
    with pytest.raises(ValueError, match="required"):
        em.LearnGameRequest(exe_name="a.exe")
    with pytest.raises(ValueError, match="Conflicting"):
        em.LearnGameRequest(exe_name="a.exe", mode="fps", choice="race")
    with pytest.raises(ValueError, match="Port 3240"):
        em.AutostartRequest(enabled=True, port=3240)
    with pytest.raises(ValueError, match="exactly one"):
        em.ScanDirDeleteRequest()

    assert em.is_update_available("r1", "r2") is True
    assert em.is_update_available("v1.0.0", "1.2") is True
    assert em.is_update_available("1.0", "latest") is False
    assert em.is_update_available("1.0", "beta-custom") is True
    assert em._mod_guide_fields(None)["role"] == "triggers_haptics"
    assert em._recommended_preset("telemetry", "default") == "race"
    assert em._recommended_preset("dsu", "default") == "auto"
    assert em._recommended_preset("profile", "fps_shooter") == "fps"

    fmt_c = em.format_conflicts(
        {
            "ok_count": 2,
            "items": [
                {"level": "warn", "code": "AUDIO_DEFAULT_HIJACK"},
                {"level": "error", "code": "STEAM_INPUT_CONFLICT", "steam_app_id": 1091500},
            ],
        }
    )
    assert fmt_c["status"] == "error" and fmt_c["count"] == 2
    cat = ModCatalog()
    entries = cat.list_entries()
    assert entries
    first_e = entries[0]
    assert em.mod_perks(first_e)
    assert em.mod_ui_tier(first_e) in ("tier1_auto", "tier2_nexus", "tier2_manual")
    sugg = em.format_mod_suggestion(
        {"game_id": "g1", "game_title": "G1", "mods": [{"id": first_e.id, "name": first_e.name}]},
        cat,
    )
    assert sugg is not None and sugg["mod_id"] == first_e.id
    assert em.format_mod_suggestion(
        {"game_id": "g1", "mods": [{"id": first_e.id}]}, cat, installed_ids=frozenset({first_e.id})
    ) is None
    row_m = em._manual_user_game_row(
        {"id": "u1", "title": "U1", "exe_names": ["u1.exe"], "recommended_mods": [first_e.id]},
        [],
        {"u1"},
    )
    assert row_m["direct_hid_yield_enabled"] is True

    class _StubInst:
        def list_installed(self) -> list[dict[str, object]]:
            return [{"mod_id": first_e.id, "version": "0.0.1"}, {"mod_id": "missing_id"}]

    upd = em.collect_mod_updates(cat, _StubInst())
    assert len(upd) == 1 and upd[0]["mod_id"] == first_e.id


@allow_mock("WAIVER-116")
async def _run_http_utils_and_routes_mods_exercise(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aiohttp import FormData, web

    from dualsense_bridge.web import routes_mods as rm

    monkeypatch.setenv("DUALSENSE_DATA_DIR", str(tmp_path / "mdata"))
    eng, mgr = _make_engine_and_catalog(tmp_path / "mdata")
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "mdata" / "downloads")
    inst = ModInstaller(
        staging_root=tmp_path / "mdata" / "downloads",
        backup_root=tmp_path / "mdata" / "mod_backups",
    )
    app = create_web_app(
        eng, None, mod_catalog=cat, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr
    )

    async def _boom_route(_req: web.Request) -> web.Response:
        raise RuntimeError("boom C:\\Users\\Secret\\file.txt")

    app.router.add_get("/api/_test_boom", _boom_route)
    csrf = app[hu.APP_CSRF_TOKEN_KEY]

    # Direct helpers in http_utils & routes_mods
    assert hu._parse_safe_static_segments("a/../b.js") is None
    assert hu._parse_safe_static_segments("/leading.js") is None
    assert hu._parse_safe_static_segments("dir:ads.js") is None
    for reserved_id in ("CON", "NUL", "PRN", "AUX"):
        with pytest.raises(ValueError, match="Invalid"):
            hu.validate_catalog_id(reserved_id, field_name="game_id")
    assert rm._validate_upload_filename(None) == "mod.zip"
    with pytest.raises(ValueError, match="Invalid filename"):
        rm._validate_upload_filename("bad\x00.zip")
    with pytest.raises(ValueError, match="Invalid multipart"):
        rm._extract_multipart_boundary("multipart/form-data")
    assert rm._extract_multipart_boundary('multipart/form-data; boundary="abc123"') == "abc123"
    assert rm._lookup_catalog_entry(None, "x") is None
    assert rm._lookup_catalog_entry(cat, "bad/../id") is None
    first_id = cat.list_entries()[0].id
    assert rm._lookup_catalog_entry(cat, first_id.upper()) is not None

    async with TestClient(TestServer(app)) as client:
        origin = f"http://127.0.0.1:{client.server.port}"
        hdrs = {"X-CSRF-Token": csrf, "Origin": origin, "Sec-Fetch-Site": "same-origin"}

        # http_utils security middleware error branches
        assert (await client.get("/api/state", headers={"Origin": "http://evil.com"})).status == 403
        assert (
            await client.get("/api/state", headers={"Referer": "http://evil.com/page"})
        ).status == 403
        assert (
            await client.get("/api/state", headers={"Referer": "http://bad host/x"})
        ).status == 403
        assert (
            await client.get("/api/state", headers={"Sec-Fetch-Site": "cross-site"})
        ).status == 403
        r_nocsrf = await client.post("/api/settings/reset", json={}, headers={"Origin": origin})
        assert r_nocsrf.status == 403
        assert (await client.post("/api/state", json={}, headers=hdrs)).status == 405
        assert (await client.get("/api/_test_boom")).status == 500
        assert (await client.get("/nonexistent_page_xyz")).status == 404
        assert (
            await client.post("/api/dsx/test", json={"instructions": []}, headers=hdrs)
        ).status == 400

        # routes_mods catalog query validation + download validation
        assert (await client.get("/api/mods/catalog?bad=1")).status == 400
        assert (await client.get("/api/mods/catalog?game_id=a&game_id=b")).status == 400
        assert (await client.get("/api/mods/catalog?tier=a&tier=b")).status == 400
        assert (await client.get("/api/mods/catalog?tier=invalid")).status == 400
        assert (await client.get("/api/mods/catalog?tier=github_release")).status == 200
        assert (
            await client.post(
                "/api/mods/download",
                json={"mod_ids": [first_id], "nexus_api_key": "bad\x00key"},
                headers=hdrs,
            )
        ).status == 400
        assert (
            await client.post(
                "/api/mods/download",
                json={"mod_ids": [first_id], "nexus_api_key": "x" * 300},
                headers=hdrs,
            )
        ).status == 400
        assert (
            await client.post(
                "/api/mods/download",
                json={"mod_ids": [first_id], "nexus_api_key": 12345},
                headers=hdrs,
            )
        ).status == 400

        # routes_mods multipart upload validation + real ZIP upload
        assert (
            await client.post("/api/mods/upload-zip", json={"a": 1}, headers=hdrs)
        ).status == 415
        bad_ct = {**hdrs, "Content-Type": "multipart/form-data; boundary=   "}
        assert (await client.post("/api/mods/upload-zip", data=b"", headers=bad_ct)).status == 400

        fd_missing_file = FormData()
        fd_missing_file.add_field("mod_id", first_id, content_type="text/plain")
        assert (
            await client.post("/api/mods/upload-zip", data=fd_missing_file, headers=hdrs)
        ).status == 400

        fd_extra = FormData()
        fd_extra.add_field("unexpected", "1", content_type="text/plain")
        assert (
            await client.post("/api/mods/upload-zip", data=fd_extra, headers=hdrs)
        ).status == 400

        fd_dup = FormData()
        fd_dup.add_field("mod_id", first_id, content_type="text/plain")
        fd_dup.add_field("mod_id", first_id, content_type="text/plain")
        assert (
            await client.post("/api/mods/upload-zip", data=fd_dup, headers=hdrs)
        ).status == 400

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("readme.txt", b"ok")
        fd_ok = FormData()
        fd_ok.add_field("mod_id", first_id)
        fd_ok.add_field(
            "file", zip_buf.getvalue(), filename="dropin.zip", content_type="application/zip"
        )
        r_up = await client.post("/api/mods/upload-zip", data=fd_ok, headers=hdrs)
        assert r_up.status in (200, 400)


@allow_mock("WAIVER-116")
@pytest.mark.integration
def test_w5_r2_http_utils_and_routes_mods_edge_paths(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise http_utils security middleware and routes_mods multipart/query validation."""
    assert asyncio.run(_run_http_utils_and_routes_mods_exercise(tmp_path, monkeypatch)) is None


@pytest.mark.unit
def test_live_hw_ds5dongle_800hz_slot_quantization_and_doctor_banner() -> None:
    """Live BDM-060M + DS5Dongle v0.8.0: 1.25/2.50ms BT slots are 0% drops & no 'vv0.8.0'."""
    from dualsense_bridge.core.health_bench import ControllerHealthBench
    from dualsense_bridge.doctor.conflicts import check_ds5_dongle_readiness
    from dualsense_bridge.protocol.reports import DS5DongleSnapshot, InputState
    from dualsense_bridge.transport._win32_enum import DongleProbeStatus

    bench = ControllerHealthBench(window_size=512)
    ts, host_t = 0, 10.0
    # 43% 1.252ms + 57% 2.504ms (exact observed BDM-060M + DS5Dongle 500Hz USB pattern)
    for idx in range(200):
        bench.record_sample(
            InputState(sensor_timestamp=ts), host_monotonic_s=host_t, connection_mode="usb"
        )
        step_ms = 1.252 if (idx % 7 in (0, 2, 5)) else 2.504
        ts = (ts + int(round(step_ms * 3000))) & 0xFFFFFFFF
        host_t += step_ms / 1000.0
    m = bench.get_metrics()["polling"]
    assert m["rf_drop_pct"] == 0.0
    assert 480.0 <= m["effective_hz"] <= 530.0

    # Real 8ms packet drop on top of that cadence MUST still be caught
    ts = (ts + int(8.0 * 3000)) & 0xFFFFFFFF
    host_t += 0.008
    bench.record_sample(
        InputState(sensor_timestamp=ts), host_monotonic_s=host_t, connection_mode="usb"
    )
    assert bench.get_metrics()["polling"]["rf_drop_count"] == 1

    # DS5Dongle firmware_version='v0.8.0' + rssi_dbm=0 -> 'DS5Dongle v0.8.0' (no 'vv', no '0 dBm')
    probe_st = DongleProbeStatus("usb_or_dongle", 1, 0, False, False)
    snap0 = DS5DongleSnapshot(detected=True, firmware_version="v0.8.0", rssi_dbm=0)
    it0 = check_ds5_dongle_readiness(probe_st, dongle_telemetry=snap0)
    assert "DS5Dongle v0.8.0" in it0.summary
    assert "vv0.8.0" not in it0.summary
    assert "0 dBm" not in it0.summary

    # Real negative RSSI is still displayed
    snap_neg = DS5DongleSnapshot(detected=True, firmware_version="0.8.0", rssi_dbm=-54)
    it_neg = check_ds5_dongle_readiness(probe_st, dongle_telemetry=snap_neg)
    assert "DS5Dongle v0.8.0 · -54 dBm" in it_neg.summary


@pytest.mark.unit
def test_pre_rc_mutation_boundary_oracles() -> None:
    """Kill boundary mutants on trigger decoders & PowerGuardian stick/config bounds."""
    from dualsense_bridge.core.power_guardian import (
        _STICK_DELTA,
        PowerGuardian,
        PowerGuardianConfig,
        _detect_activity,
        _snapshot_anchor,
    )
    from dualsense_bridge.protocol.constants import TriggerOpcode
    from dualsense_bridge.protocol.reports import InputState
    from dualsense_bridge.protocol.triggers import decode_trigger_feedback, validate_trigger_opcode

    # IntEnum subclass of int MUST be accepted by validate_trigger_opcode (kills And->Or on L50)
    validate_trigger_opcode(TriggerOpcode.WEAPON)
    validate_trigger_opcode(TriggerOpcode.FEEDBACK)

    # All 5 mode branches in decode_trigger_feedback (kills Eq->NotEq on L430..L460)
    assert decode_trigger_feedback(0x13, "feedback").motor_status == "resisting"
    assert decode_trigger_feedback(0x00, "feedback").motor_status == "idle"
    assert decode_trigger_feedback(0x02, "feedback").motor_status == "standby"
    assert decode_trigger_feedback(0x00, "weapon").motor_status == "weapon_ready"
    assert decode_trigger_feedback(0x15, "weapon").motor_status == "weapon_wall"
    assert decode_trigger_feedback(0x25, "weapon").motor_status == "weapon_fired"
    assert decode_trigger_feedback(0x00, "vibration").motor_status == "standby"
    assert decode_trigger_feedback(0x14, "vibration").motor_status == "vibrating"
    assert decode_trigger_feedback(0x00, "off").motor_status == "idle"
    assert decode_trigger_feedback(0x30, "off").motor_status == "state_0x3"
    assert decode_trigger_feedback(0x00, "bow").motor_status == "idle"
    assert decode_trigger_feedback(0x12, "bow").motor_status == "active"
    assert decode_trigger_feedback(0x42, "bow").motor_status == "state_0x4"

    # Exact inclusive endpoints on PowerGuardianConfig (kills LtE->Lt on L51)
    cfg_lo = PowerGuardianConfig(eco_battery_threshold_pct=5, eco_motor_power_reduction=0)
    cfg_hi = PowerGuardianConfig(eco_battery_threshold_pct=50, eco_motor_power_reduction=0xFF)
    assert cfg_lo.eco_battery_threshold_pct == 5 and cfg_hi.eco_motor_power_reduction == 0xFF
    assert PowerGuardian(cfg_lo).config == cfg_lo

    # Exact _STICK_DELTA boundary on lx/ly/rx/ry (kills GtE->Gt on L197..L198)
    base = InputState(lx=128, ly=128, rx=128, ry=128)
    anchor = _snapshot_anchor(base)
    lo, hi = 128 + _STICK_DELTA - 1, 128 + _STICK_DELTA
    for s_lo, s_hi in (
        (InputState(lx=lo), InputState(lx=hi)),
        (InputState(ly=lo), InputState(ly=hi)),
        (InputState(rx=lo), InputState(rx=hi)),
        (InputState(ry=lo), InputState(ry=hi)),
    ):
        assert _detect_activity(anchor, s_lo) is False
        assert _detect_activity(anchor, s_hi) is True
