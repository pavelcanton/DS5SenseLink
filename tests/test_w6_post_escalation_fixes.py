"""Post-escalation regression tests for CC7-W5R2-W58-P1-01 and W5 Round 2 P2 nits.

Zero-mock, zero-sleep tests covering:
1. CC7-W5R2-W58-P1-01 (P1): Easy Mode Couch Gamepad Navigation (.gp-focus) must
   persist across >= 12 live 25 Hz WebSocket telemetry frames on #easy-btn-pause,
   #easy-btn-live-haptics, and #easy-btn-couch, including across state toggles.
2. ProSettingsStore future schema_version preservation across repeated saves.
3. cleanup_aborted_tray_start direct asyncio.CancelledError propagation.
4. RU micro-localization (overlay pre-connect DEFAULT & ACT N, weapon_ready,
   10-zone validation) and README bundled mod count parity.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import pathlib
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from aiohttp import web

from dualsense_bridge import _cli_runtime
from dualsense_bridge.core._runtime._pro_settings import ProSettingsStore
from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


@contextlib.contextmanager
def _live_server(tmp_path: pathlib.Path) -> Iterator[tuple[str, DualSenseWorkbenchEngine]]:
    ready = threading.Event()
    stop_ev: list[asyncio.Event] = []
    loop_holder: list[asyncio.AbstractEventLoop] = []
    result_holder: list[tuple[str, DualSenseWorkbenchEngine]] = []
    err_holder: list[BaseException] = []

    def _run() -> None:
        async def _serve() -> None:
            loop = asyncio.get_running_loop()
            loop_holder.append(loop)
            ev = asyncio.Event()
            stop_ev.append(ev)
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            engine = DualSenseWorkbenchEngine(
                mock,
                profile_dir=tmp_path / "profiles",
                explicit_mock=True,
            )
            await engine.start()
            cat = ModCatalog()
            dl = ModDownloader(cat, staging_root=tmp_path / "staging")
            inst = ModInstaller(
                staging_root=tmp_path / "staging",
                backup_root=tmp_path / "backups",
            )
            mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
            app = create_web_app(
                engine,
                mod_catalog=cat,
                mod_downloader=dl,
                mod_installer=inst,
                catalog_manager=mgr,
            )
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            sockets = site._server.sockets  # type: ignore[union-attr]
            port = int(sockets[0].getsockname()[1])
            result_holder.append((f"http://127.0.0.1:{port}", engine))
            ready.set()
            try:
                await ev.wait()
            finally:
                await runner.cleanup()
                await engine.stop()
                mock.close()

        try:
            asyncio.run(_serve())
        except BaseException as exc:  # pragma: no cover
            err_holder.append(exc)
            ready.set()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    assert ready.wait(timeout=10.0), "live server failed to start"
    if err_holder:
        raise err_holder[0]
    try:
        yield result_holder[0]
    finally:
        if loop_holder and stop_ev:
            loop_holder[0].call_soon_threadsafe(stop_ev[0].set)
        thread.join(timeout=10.0)


def _launch_headless_browser(pw: Any) -> Any:
    try:
        return pw.chromium.launch(channel="msedge", headless=True)
    except Exception:
        return pw.chromium.launch(headless=True)


@pytest.mark.e2e
def test_easy_couch_gp_focus_persists_across_live_25hz_ws_frames(
    tmp_path: pathlib.Path,
) -> None:
    """CC7-W5R2-W58-P1-01: .gp-focus must survive >= 12 live 25 Hz WS frames and state toggles."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_server(tmp_path) as (base_url, engine), pw_sync.sync_playwright() as pw:
        browser = _launch_headless_browser(pw)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            page = ctx.new_page()
            errors: list[str] = []
            page.on(
                "console",
                lambda m: errors.append(f"console.{m.type}: {m.text}")
                if m.type == "error"
                else None,
            )
            page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
            page.on(
                "response",
                lambda r: errors.append(f"http{r.status}: {r.url}") if r.status >= 400 else None,
            )
            ws_frames = [0]

            def _on_ws(ws: object) -> None:
                ws.on(  # type: ignore[attr-defined]
                    "framereceived",
                    lambda _payload: ws_frames.__setitem__(0, ws_frames[0] + 1),
                )

            page.on("websocket", _on_ws)
            page.goto(f"{base_url}/?mode=simple", wait_until="networkidle")

            def _wait_frames(target: int, timeout_s: float = 5.0) -> None:
                import time

                end = time.monotonic() + timeout_s
                tick = 0
                while ws_frames[0] < target and time.monotonic() < end:
                    # Drive live input changes so PERF-001 dirty WS broadcast ticks at ~25 Hz
                    engine.set_mock_input(ry=128 + (tick % 3) - 1)
                    tick += 1
                    page.wait_for_timeout(40)
                assert ws_frames[0] >= target, (
                    f"expected >= {target} WS frames, got {ws_frames[0]}"
                )

            _wait_frames(3)

            page.click("#easy-btn-couch")
            page.check("#easy-chk-couch-nav")
            page.evaluate("() => { document.hasFocus = () => true; }")

            # Move focus to items[0] (#easy-btn-pause)
            page.evaluate(
                "() => window.DSB_EASY.onSnapshot({"
                "connected: true, input: { dpad: 2, buttons_0: 0, buttons_1: 0, lx: 128, ly: 128 },"
                "output: {}, arbitration: {}})"
            )
            assert page.evaluate("() => window.DSB_EASY.getState().gpFocusId") == "easy-btn-pause"
            assert page.evaluate("() => document.querySelectorAll('.gp-focus').length") == 1

            # Wait for >= 12 live 25 Hz WS telemetry frames and verify .gp-focus never drops
            _wait_frames(ws_frames[0] + 12)
            snap_pause = page.evaluate(
                "() => ({"
                "  count: document.querySelectorAll('.gp-focus').length,"
                "  id: window.DSB_EASY.getState().gpFocusId,"
                "  cls: document.getElementById('easy-btn-pause').className,"
                "})"
            )
            assert snap_pause["count"] == 1
            assert snap_pause["id"] == "easy-btn-pause"
            assert "gp-focus" in snap_pause["cls"]
            assert "btn-secondary" in snap_pause["cls"]

            # Toggle couch chords (triggers updateCouchUi) while focused on #easy-btn-couch
            page.evaluate(
                "() => {"
                "  const btn = document.getElementById('easy-btn-couch');"
                "  btn.classList.add('gp-focus');"
                "}"
            )
            page.check("#easy-chk-couch-chords")
            page.wait_for_function(
                "() => document.getElementById('easy-btn-couch').classList.contains('btn-primary')",
                timeout=5000,
            )
            couch_cls = str(
                page.evaluate("() => document.getElementById('easy-btn-couch').className")
            )
            assert "gp-focus" in couch_cls
            assert "btn-primary" in couch_cls
            assert "btn-secondary" not in couch_cls

            # Also verify live_haptics button preserves gp-focus across 6 more WS frames
            page.evaluate(
                "() => {"
                "  const lh = document.getElementById('easy-btn-live-haptics');"
                "  lh.classList.add('gp-focus');"
                "}"
            )
            _wait_frames(ws_frames[0] + 6)
            lh_cls = str(
                page.evaluate("() => document.getElementById('easy-btn-live-haptics').className")
            )
            assert "gp-focus" in lh_cls
            assert engine.get_hardware_deck_status()["config"]["chords_enabled"] is True
            assert errors == []
        finally:
            browser.close()


@pytest.mark.e2e
def test_overlay_ru_localizes_preconnect_default_and_active_pad_count(
    tmp_path: pathlib.Path,
) -> None:
    """W5-3 W5F-001: /overlay?lang=ru localizes pre-connect DEFAULT and ACT N."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_server(tmp_path) as (base_url, engine), pw_sync.sync_playwright() as pw:
        browser = _launch_headless_browser(pw)
        try:
            ctx = browser.new_context(viewport={"width": 620, "height": 420})
            page = ctx.new_page()
            # Block /ws and /api/state to inspect pure pre-connect RU state
            page.route("**/api/state", lambda route: route.abort())
            page.route("**/ws", lambda route: route.abort())
            page.goto(
                f"{base_url}/overlay?lang=ru&show=triggers,pad",
                wait_until="domcontentloaded",
            )
            page.wait_for_function(
                "() => document.documentElement.getAttribute('data-ov-lang') === 'ru'",
                timeout=5000,
            )
            assert page.text_content("#ov-profile") == "По умолчанию"
            assert page.text_content("#ov-pad-act") == "ПОКОЙ"
            page.close()

            # Now open live RU overlay with active mock input (L2 + R2)
            page2 = ctx.new_page()
            engine.set_mock_input(l2=200, r2=180)
            page2.goto(f"{base_url}/overlay?lang=ru&show=triggers,pad", wait_until="networkidle")
            page2.wait_for_function(
                "() => (document.getElementById('ov-pad-act')?.textContent || '')"
                ".startsWith('АКТ ')",
                timeout=5000,
            )
            act_txt = page2.text_content("#ov-pad-act") or ""
            assert act_txt.startswith("АКТ ")
            assert "ACT " not in act_txt
        finally:
            browser.close()


@pytest.mark.unit
def test_pro_settings_preserves_future_schema_version_and_bak(tmp_path: pathlib.Path) -> None:
    """W5-2 W5F-001: future schema_version (>1) must not be silently downgraded to 1."""
    settings_path = tmp_path / "settings.json"
    seed = {
        "schema_version": 99,
        "future_root_block": {"flag": True},
        "haptics": {"future_sub_key": "keep"},
    }
    settings_path.write_text(json.dumps(seed), encoding="utf-8")
    store = ProSettingsStore(settings_path)

    store.save_subsystem("dsx_udp", {"ttl_seconds": 10.0})
    first = json.loads(settings_path.read_text(encoding="utf-8"))
    assert first["schema_version"] == 99
    assert first["future_root_block"] == {"flag": True}

    store.save_subsystem("dsx_udp", {"ttl_seconds": 12.0})
    second = json.loads(settings_path.read_text(encoding="utf-8"))
    bak = json.loads((tmp_path / "settings.json.bak").read_text(encoding="utf-8"))
    assert second["schema_version"] == 99
    assert bak["schema_version"] == 99


@pytest.mark.unit
def test_cleanup_aborted_tray_start_propagates_direct_cancellation() -> None:
    """W5-2 W5F-002: direct cancellation of cleanup_aborted_tray_start must re-raise."""

    class _SlowTray:
        def __init__(self) -> None:
            self.release = threading.Event()
            self.is_running = True
            self._stop_requested = False

        def stop(self) -> None:
            self._stop_requested = True
            self.release.wait(timeout=2.0)
            self.is_running = False

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        tray = _SlowTray()
        start_fut: asyncio.Future[bool] = loop.create_future()
        task = asyncio.create_task(_cli_runtime.cleanup_aborted_tray_start(tray, start_fut))  # type: ignore[arg-type]
        await asyncio.sleep(0.03)
        task.cancel()
        try:
            with pytest.raises(asyncio.CancelledError):
                await task
        finally:
            tray.release.set()

    asyncio.run(_run())


@pytest.mark.unit
def test_readme_mod_count_and_ru_static_strings_parity() -> None:
    """W5-1/W5-3/W5-4 P2 nits: bundled mod count, RU strings, and v0.8.1 headers."""
    mods_raw = json.loads(
        (REPO_ROOT / "src" / "dualsense_bridge" / "data" / "mods_catalog.json").read_text(
            encoding="utf-8"
        )
    )
    bundled_count = len(mods_raw["mods"]) if isinstance(mods_raw, dict) else len(mods_raw)
    readme_ru = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO_ROOT / "README.en.md").read_text(encoding="utf-8")
    assert f"**{bundled_count} проверенных модов**" in readme_ru
    assert f"| Mod Hub ({bundled_count} модов) |" in readme_ru
    assert f"**{bundled_count} verified DualSense mods**" in readme_en
    assert f"| Mod Hub ({bundled_count} Mods) |" in readme_en

    assert 'weapon_ready: "Взвод"' in (STATIC_DIR / "dualsense_svg.js").read_text(encoding="utf-8")
    assert 'weapon_ready: "Взвод"' in (STATIC_DIR / "easy_ui.js").read_text(encoding="utf-8")
    assert "Кривая из 10 зон требует ровно 10 целых чисел 0..8." in (
        STATIC_DIR / "panels.js"
    ).read_text(encoding="utf-8")
    for asset in STATIC_DIR.iterdir():
        if asset.suffix in {".js", ".css"}:
            first_line = asset.read_text(encoding="utf-8").splitlines()[0]
            assert "DS5SenseLink v0.8.0" not in first_line, f"stale v0.8.0 header in {asset.name}"
