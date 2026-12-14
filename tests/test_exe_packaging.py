"""Unit, integration, and standalone .exe packaging tests for frozen Windows builds."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import importlib.util
import io
import json
import pathlib
import re
import sys
from typing import Any
from unittest.mock import MagicMock, patch

import aiohttp
import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__, paths
from dualsense_bridge.cli import _resolve_bound_port, _run_serve
from dualsense_bridge.cli import main as cli_main
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import ProfileConfigModel
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller, validate_safe_game_dir
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC_PATH = REPO_ROOT / "dualsense_bridge.spec"
BUILD_SCRIPT_PATH = REPO_ROOT / "scripts" / "build_exe.py"
BUILT_EXE_PATH = REPO_ROOT / "dist" / "DS5SenseLink.exe"


def _load_build_script_module() -> Any:
    spec = importlib.util.spec_from_file_location("dualsense_build_exe", BUILD_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@allow_mock("WAIVER-009")
@pytest.mark.unit
def test_paths_dev_mode_defaults_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(paths.ENV_DATA_DIR, raising=False)
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)

    assert paths.is_frozen() is False
    expected_pkg_root = (REPO_ROOT / "src" / "dualsense_bridge").resolve()
    assert paths.bundle_root() == expected_pkg_root
    assert paths.static_dir() == expected_pkg_root / "web" / "static"
    assert (paths.static_dir() / "index.html").is_file()
    assert (paths.static_dir() / "app.js").is_file()
    assert (paths.static_dir() / "panels.js").is_file()

    games_json = paths.data_file("games_catalog.json")
    assert games_json.is_file()
    assert games_json.parent == (expected_pkg_root / "data").resolve()

    for bad_name in ("", ".", "..", "../secret.json", "sub/a.json", "sub\\a.json", "a\x00b.json"):
        with pytest.raises(ValueError, match="Invalid bundled data filename"):
            paths.data_file(bad_name)

    assert paths.user_data_dir() == pathlib.Path.cwd()
    assert paths.default_profiles_dir() == pathlib.Path("profiles")
    assert paths.default_mods_staging_dir() == pathlib.Path("downloads/mods")
    assert paths.default_mods_backup_dir() == pathlib.Path("downloads/backups")


@allow_mock("WAIVER-009")
@pytest.mark.unit
def test_paths_frozen_mode_meipass_localappdata_and_overrides(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_mei = tmp_path / "_MEI99999"
    fake_local = tmp_path / "LocalAppData"
    fake_home = tmp_path / "FakeHome"
    fake_override = tmp_path / "PortableData"

    monkeypatch.delenv(paths.ENV_DATA_DIR, raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_mei), raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(fake_local))

    assert paths.is_frozen() is True
    assert paths.bundle_root() == fake_mei.resolve()
    assert paths.static_dir() == fake_mei.resolve() / "dualsense_bridge" / "web" / "static"
    assert (
        paths.data_file("mods_catalog.json")
        == fake_mei.resolve() / "dualsense_bridge" / "data" / "mods_catalog.json"
    )

    expected_user = (fake_local / paths.APP_DATA_DIR_NAME).resolve()
    assert paths.user_data_dir(create=False) == expected_user
    assert not expected_user.exists()
    assert paths.user_data_dir(create=True) == expected_user
    assert expected_user.is_dir()
    assert paths.default_profiles_dir() == expected_user / "profiles"
    assert paths.default_mods_staging_dir() == expected_user / "downloads" / "mods"
    assert paths.default_mods_backup_dir() == expected_user / "downloads" / "backups"

    # Frozen fallback when LOCALAPPDATA is unset
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda cls: fake_home))
    fallback_dir = paths.user_data_dir(create=True)
    assert fallback_dir == (fake_home / ".dualsense_bridge").resolve()
    assert fallback_dir.is_dir()

    # Frozen without _MEIPASS falls back cleanly to package root
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)
    assert paths.bundle_root() == (REPO_ROOT / "src" / "dualsense_bridge").resolve()
    assert paths.static_dir().is_dir()

    # DUALSENSE_DATA_DIR overrides both frozen and dev modes
    monkeypatch.setenv(paths.ENV_DATA_DIR, str(fake_override))
    assert paths.user_data_dir(create=False) == fake_override.resolve()
    assert not fake_override.exists()
    assert paths.user_data_dir(create=True) == fake_override.resolve()
    assert fake_override.is_dir()

    monkeypatch.delattr(sys, "frozen", raising=False)
    assert paths.default_profiles_dir() == fake_override.resolve() / "profiles"
    assert paths.default_mods_staging_dir() == fake_override.resolve() / "downloads" / "mods"
    assert paths.default_mods_backup_dir() == fake_override.resolve() / "downloads" / "backups"


@allow_mock("WAIVER-009")
@pytest.mark.unit
def test_data_loader_reads_from_frozen_meipass_and_falls_back(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_mei = tmp_path / "mei_bundle"
    data_dir = fake_mei / "dualsense_bridge" / "data"
    data_dir.mkdir(parents=True)
    custom_payload = [{"id": "frozen_probe", "title": "Frozen Probe Game"}]
    (data_dir / "games_catalog.json").write_text(json.dumps(custom_payload), encoding="utf-8")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_mei), raising=False)

    loaded = load_json_resource("games_catalog.json")
    assert loaded == custom_payload
    loaded.append({"id": "mutated"})
    assert load_json_resource("games_catalog.json") == custom_payload

    # Missing file in fake _MEIPASS gracefully falls back to importlib.resources
    guide = load_json_resource("buyers_guide.json")
    assert isinstance(guide, dict) and guide

    with pytest.raises(ValueError, match="Invalid bundled data filename"):
        load_json_resource("../evil.json")


@allow_mock("WAIVER-009")
@pytest.mark.unit
def test_engine_and_downloader_default_dirs_use_paths_module(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    isolated = tmp_path / "isolated_appdata"
    monkeypatch.setenv(paths.ENV_DATA_DIR, str(isolated))

    transport = MockDualSenseTransport(wire_mode="usb")
    transport.open()
    engine = DualSenseWorkbenchEngine(transport, os_build=19045)
    saved = engine.save_custom_profile(ProfileConfigModel(id="portable_test", name="Portable"))
    assert saved.id == "portable_test"
    assert (isolated / "profiles" / "portable_test.json").is_file()

    downloader = ModDownloader()
    assert downloader.staging_root == (isolated / "downloads" / "mods").resolve()

    installer = ModInstaller()
    assert installer._staging_root == (isolated / "downloads" / "mods").resolve()
    assert installer._backup_root == (isolated / "downloads" / "backups").resolve()

    frozen_exe_dir = tmp_path / "FrozenBin"
    frozen_exe_dir.mkdir()
    frozen_exe = frozen_exe_dir / "DualSenseBridge.exe"
    frozen_exe.write_bytes(b"")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(frozen_exe), raising=False)
    with pytest.raises(ValueError, match="protected system directory"):
        validate_safe_game_dir(frozen_exe_dir)
    transport.close()


@allow_mock("WAIVER-009")
@pytest.mark.integration
def test_web_server_serves_static_assets_from_frozen_meipass(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aiohttp.test_utils import TestClient, TestServer

    fake_mei = tmp_path / "_MEI_WEB"
    static_root = fake_mei / "dualsense_bridge" / "web" / "static"
    static_root.mkdir(parents=True)
    (static_root / "index.html").write_text("<html>frozen-index</html>", encoding="utf-8")
    (static_root / "favicon.svg").write_text("<svg>frozen</svg>", encoding="utf-8")
    (static_root / "app.js").write_text("console.log('frozen-app');", encoding="utf-8")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_mei), raising=False)
    monkeypatch.setenv(paths.ENV_DATA_DIR, str(tmp_path / "web_data"))

    async def _run() -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, os_build=19045)
        app = create_web_app(engine)
        async with TestClient(TestServer(app)) as client:
            try:
                r_idx = await client.get("/")
                assert r_idx.status == 200 and "frozen-index" in await r_idx.text()
                r_fav = await client.get("/favicon.ico")
                assert r_fav.status == 200 and "frozen" in await r_fav.text()
                r_js = await client.get("/static/app.js")
                assert r_js.status == 200 and "frozen-app" in await r_js.text()
            finally:
                await engine.stop()

    asyncio.run(_run())


@allow_mock("WAIVER-009")
@pytest.mark.unit
def test_cli_frozen_zero_arg_defaults_to_serve_and_respects_env_flags(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    captured_kwargs: dict[str, Any] = {}

    async def _fake_run_serve(**kwargs: Any) -> None:
        captured_kwargs.update(kwargs)

    # 1. Frozen + no args (double-click) -> defaults to `serve`, DUALSENSE_NO_BROWSER=1 honored
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "argv", ["DualSenseBridge.exe"])
    monkeypatch.setenv("DUALSENSE_NO_BROWSER", "1")
    with patch("dualsense_bridge.cli._run_serve", side_effect=_fake_run_serve):
        assert cli_main() == 0
    assert captured_kwargs["host"] == "127.0.0.1"
    assert captured_kwargs["port"] == 8765
    assert captured_kwargs["open_browser"] is False

    # 2. Frozen + explicit args (--version) -> does NOT override to serve
    monkeypatch.setattr(sys, "argv", ["DualSenseBridge.exe", "--version"])
    with pytest.raises(SystemExit) as exc_ver:
        cli_main()
    assert exc_ver.value.code == 0
    assert __version__ in capsys.readouterr().out

    # 3. Non-frozen + no args -> argparse still requires subcommand
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(sys, "argv", ["dualsense-bridge"])
    with pytest.raises(SystemExit) as exc_usage:
        cli_main()
    assert exc_usage.value.code == 2
    capsys.readouterr()

    # 4. Frozen double-click fatal error pauses ONLY on TTY when DUALSENSE_NO_PAUSE is unset
    class _TtyStdin(io.StringIO):
        def isatty(self) -> bool:
            return True

    class _NonTtyStdin(io.StringIO):
        def isatty(self) -> bool:
            return False

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "argv", ["DualSenseBridge.exe"])
    monkeypatch.delenv("DUALSENSE_NO_PAUSE", raising=False)

    monkeypatch.setattr(sys, "stdin", _TtyStdin())
    with (
        patch("dualsense_bridge.cli._run_serve", side_effect=OSError("port busy")),
        patch("builtins.input", return_value="") as mock_input,
    ):
        assert cli_main() == 1
        mock_input.assert_called_once()
    err_tty = capsys.readouterr().err
    assert "Could not bind Web UI" in err_tty and "Press Enter to close" in err_tty

    # DUALSENSE_NO_PAUSE=1 suppresses interactive prompt even on TTY
    monkeypatch.setenv("DUALSENSE_NO_PAUSE", "1")
    with (
        patch("dualsense_bridge.cli._run_serve", side_effect=RuntimeError("unexpected_boom")),
        patch("builtins.input", return_value="") as mock_input_no_pause,
    ):
        assert cli_main() == 1
        mock_input_no_pause.assert_not_called()
    assert "failed to start: unexpected_boom" in capsys.readouterr().err

    # Non-TTY stdin never blocks even when DUALSENSE_NO_PAUSE is unset
    monkeypatch.delenv("DUALSENSE_NO_PAUSE", raising=False)
    monkeypatch.setattr(sys, "stdin", _NonTtyStdin())
    with (
        patch("dualsense_bridge.cli._run_serve", side_effect=OSError("port busy")),
        patch("builtins.input", return_value="") as mock_input_pipe,
    ):
        assert cli_main() == 1
        mock_input_pipe.assert_not_called()
    capsys.readouterr()


@allow_mock("WAIVER-009")
@pytest.mark.integration
def test_cli_port_zero_resolves_and_prints_actual_bound_port(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Unit coverage for _resolve_bound_port fallback branches
    dummy_site = MagicMock()
    dummy_site._server = None
    assert _resolve_bound_port(dummy_site, 8765) == 8765
    assert _resolve_bound_port(dummy_site, 0) == 0

    async def _run() -> None:
        task = asyncio.create_task(
            _run_serve(
                host="127.0.0.1",
                port=0,
                udp_port=0,
                prefer_mock=True,
                wire_mode="usb",
                open_browser=False,
            )
        )
        try:
            bound_port = 0
            for _ in range(60):
                out = capsys.readouterr().out
                match = re.search(r"http://127\.0\.0\.1:(\d+)", out)
                if match:
                    bound_port = int(match.group(1))
                    break
                await asyncio.sleep(0.05)
            assert bound_port > 0, "Expected _run_serve(port=0) to print actual OS-assigned port"

            async with (
                aiohttp.ClientSession() as session,
                session.get(f"http://127.0.0.1:{bound_port}/api/state") as resp,
            ):
                assert resp.status == 200
                body = await resp.json()
                assert body["ok"] is True and body["data"]["is_mock"] is True
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    asyncio.run(_run())


@pytest.mark.unit
def test_pyinstaller_spec_syntax_and_required_metadata() -> None:
    assert SPEC_PATH.is_file(), f"Missing PyInstaller spec: {SPEC_PATH}"
    source = SPEC_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SPEC_PATH))
    assert tree.body

    for required_token in (
        "dualsense_bridge/web/static",
        "dualsense_bridge/data",
        "DS5SenseLink",
        "pydantic",
        "aiohttp",
        "VSVersionInfo",
        "MIT License",
    ):
        assert required_token in source, f"Missing expected token {required_token!r} in spec"


@pytest.mark.unit
def test_build_script_generates_multiresolution_ico(tmp_path: pathlib.Path) -> None:
    build_mod = _load_build_script_module()
    ico_out = build_mod.generate_app_icon(tmp_path / "dualsense_test.ico")
    assert ico_out.is_file()
    raw = ico_out.read_bytes()
    # Windows ICO header magic: reserved=0x0000, type=0x0001
    assert raw[:4] == b"\x00\x00\x01\x00"
    assert len(raw) > 2048

    from PIL import Image

    with Image.open(ico_out) as img:
        assert img.format == "ICO"
        assert max(img.size) >= 128

    digest = build_mod.compute_sha256(ico_out)
    assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)


@allow_mock("WAIVER-010")
@pytest.mark.e2e
def test_built_standalone_exe_live_smoke() -> None:
    if not BUILT_EXE_PATH.is_file():
        pytest.skip("dist/DS5SenseLink.exe not built yet; run `py scripts/build_exe.py`")
    build_mod = _load_build_script_module()
    build_mod.run_smoke_tests(BUILT_EXE_PATH)
    assert BUILT_EXE_PATH.is_file() and BUILT_EXE_PATH.stat().st_size > 0


@allow_mock("WAIVER-009")
@pytest.mark.unit
def test_wave3_packaging_module_parity_and_build_script_hardening(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib
    import os
    import pkgutil
    import stat
    import subprocess
    import types
    from unittest.mock import patch

    import dualsense_bridge

    setuptools_mod = importlib.import_module("setuptools")

    # 1. setuptools.find_packages('src') & collect_submodules('dualsense_bridge') parity
    src_root = REPO_ROOT / "src"
    pkg_root = src_root / "dualsense_bridge"
    expected_pkgs = sorted(
        ".".join(p.parent.relative_to(src_root).parts)
        for p in pkg_root.rglob("__init__.py")
    )
    assert sorted(setuptools_mod.find_packages(str(src_root))) == expected_pkgs
    assert "dualsense_bridge.core._runtime" in expected_pkgs

    expected_mods = {"dualsense_bridge"}
    for py_file in pkg_root.rglob("*.py"):
        rel = py_file.relative_to(src_root).with_suffix("")
        parts = rel.parts[:-1] if rel.name == "__init__" else rel.parts
        expected_mods.add(".".join(parts))

    walked_mods = {"dualsense_bridge"} | {
        m.name for m in pkgutil.walk_packages(dualsense_bridge.__path__, "dualsense_bridge.")
    }
    assert walked_mods == expected_mods

    try:
        pyi_hooks = importlib.import_module("PyInstaller.utils.hooks")
    except ImportError:
        pyi_hooks = None
    if pyi_hooks is not None:
        collected = set(pyi_hooks.collect_submodules("dualsense_bridge"))
        assert collected == expected_mods

    # 2. build_exe.py: fail-closed reparse check, expanded secret scrub, PYTHONHASHSEED=0, routes
    build_mod = _load_build_script_module()
    probe_dir = tmp_path / "probe"
    probe_dir.mkdir()
    monkeypatch.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
    assert build_mod._is_symlink_or_junction(probe_dir) is True
    monkeypatch.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(FileNotFoundError()))
    assert build_mod._is_symlink_or_junction(probe_dir) is False
    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777),
    )
    assert build_mod._is_symlink_or_junction(probe_dir) is True
    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: types.SimpleNamespace(
            st_mode=0, st_reparse_tag=0xA000001D, st_file_attributes=0x0400
        ),
    )
    assert build_mod._is_symlink_or_junction(probe_dir) is True
    monkeypatch.setattr(
        os,
        "lstat",
        lambda _p: types.SimpleNamespace(
            st_mode=0, st_reparse_tag=0x9000001A, st_file_attributes=0x0400
        ),
    )
    assert build_mod._is_symlink_or_junction(probe_dir) is False
    monkeypatch.undo()

    scrubbed = build_mod._scrub_excerpt("token=ghp_12345 password=hunter2 secret: my_sec")
    for leaked in ("ghp_12345", "hunter2", "my_sec"):
        assert leaked not in scrubbed

    seen_env: dict[str, str] = {}
    fake_exe = tmp_path / "DualSenseBridge.exe"
    fake_exe.write_bytes(b"MZ")

    def _fake_run(cmd: Any, **kwargs: Any) -> Any:
        if "env" in kwargs:
            seen_env.update(kwargs["env"])
        return types.SimpleNamespace(returncode=0, stdout="6.11.0\n", stderr="")

    monkeypatch.delenv("PYTHONHASHSEED", raising=False)
    monkeypatch.setattr(build_mod, "DIST_ONEFILE", fake_exe)
    monkeypatch.setattr(
        build_mod,
        "_validate_repo_artifact",
        lambda p, **_kw: p,
    )
    with patch.object(subprocess, "run", side_effect=_fake_run):
        built = build_mod.build_executable(
            onedir=False, skip_icon=True, python_version=(3, 13, 18)
        )
    assert built == fake_exe and seen_env.get("PYTHONHASHSEED") == "0"
    monkeypatch.undo()

    # Verify new smoke routes (/overlay, health-lab, controllers, wiretap)
    build_src = (REPO_ROOT / "scripts" / "build_exe.py").read_text(encoding="utf-8")
    for route in (
        '"/overlay"',
        '"/api/health-lab/summary"',
        '"/api/controllers"',
        '"/api/wiretap/events"',
    ):
        assert route in build_src

    # 3. dualsense_bridge.spec fail-closed _is_symlink_or_junction check
    spec_src = SPEC_PATH.read_text(encoding="utf-8")
    assert "_IO_REPARSE_TAG_NAME_SURROGATE = 0x20000000" in spec_src
    assert "stat.S_ISLNK" in spec_src
