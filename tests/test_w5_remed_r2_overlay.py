"""Stage 3 Remediation Round 2: Overlay boot-race & WS-reconnect recovery E2E tests.

Deterministic, zero-mock, zero-sleep Playwright E2E regression tests for
CC7-W6-ARCHQA-P1-01 in ``src/dualsense_bridge/web/static/overlay.js``:
1. Boot race when ``GET /api/state`` resolves before ``/ws`` opens: ``onOpen()``
   must not wedge ``#ov-ws-dot`` on ``dot-offline`` on steady telemetry frames.
2. WebSocket disconnect + automatic reconnect with ``hide_offline=1`` and
   unchanged controller state: ``scheduleReconnect()`` and ``onOpen()`` must
   invalidate ``lastDomSig`` so reconnected live telemetry immediately clears
   ``data-ov-offline="1"``, restores ``#hud-root`` opacity to ``"1"``, restores
   ``#ov-conn`` from ``RECONNECTING``, and returns ``#ov-ws-dot`` to ``dot-ok``.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import pathlib
import threading
from collections.abc import Awaitable, Callable, Iterator
from typing import Any

import pytest
from aiohttp import WSCloseCode, web

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.server import APP_WS_CLIENTS_KEY, create_web_app

_Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]


@dataclasses.dataclass
class _OverlayServerHandle:
    base_url: str
    _loop: asyncio.AbstractEventLoop
    _app: web.Application
    _ws_release: asyncio.Event | None
    _ws_connect_count: list[int]

    @property
    def ws_connect_count(self) -> int:
        return self._ws_connect_count[0]

    def release_ws(self) -> None:
        if self._ws_release is not None:
            self._loop.call_soon_threadsafe(self._ws_release.set)

    def drop_all_ws(self) -> int:
        async def _close_clients() -> int:
            ws_clients = self._app[APP_WS_CLIENTS_KEY]
            clients = list(ws_clients)
            closed = 0
            for ws in clients:
                if not ws.closed:
                    await ws.close(
                        code=WSCloseCode.GOING_AWAY,
                        message=b"Simulated disconnect for reconnect test",
                    )
                    closed += 1
            return closed

        fut = asyncio.run_coroutine_threadsafe(_close_clients(), self._loop)
        return int(fut.result(timeout=5.0))


def _attach_error_collectors(page: Any) -> list[str]:
    errors: list[str] = []
    page.on(
        "console",
        lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None,
    )
    page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    page.on(
        "response",
        lambda r: errors.append(f"http{r.status}: {r.url}") if r.status >= 400 else None,
    )
    page.add_init_script(
        "window.__r2_csp = [];"
        "document.addEventListener('securitypolicyviolation',"
        "(e) => window.__r2_csp.push(e.violatedDirective + ':' + e.blockedURI));"
    )
    return errors


@contextlib.contextmanager
def _live_overlay_server(
    tmp_path: pathlib.Path, *, hold_first_ws: bool = False
) -> Iterator[_OverlayServerHandle]:
    ready = threading.Event()
    stop_ev: list[asyncio.Event] = []
    loop_holder: list[asyncio.AbstractEventLoop] = []
    handle_holder: list[_OverlayServerHandle] = []
    err_holder: list[BaseException] = []
    ws_connect_count: list[int] = [0]

    def _run() -> None:
        async def _serve() -> None:
            loop = asyncio.get_running_loop()
            loop_holder.append(loop)
            ev = asyncio.Event()
            stop_ev.append(ev)
            ws_release = asyncio.Event() if hold_first_ws else None
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            engine = DualSenseWorkbenchEngine(
                mock,
                profile_dir=tmp_path / "profiles",
                explicit_mock=True,
            )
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

            @web.middleware
            async def _ws_gate_middleware(
                request: web.Request, handler: _Handler
            ) -> web.StreamResponse:
                if request.path == "/ws":
                    ws_connect_count[0] += 1
                    if ws_release is not None and ws_connect_count[0] == 1:
                        await asyncio.wait_for(ws_release.wait(), timeout=10.0)
                return await handler(request)

            app.middlewares.append(_ws_gate_middleware)
            await engine.start(poll_hz=25.0)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            try:
                raw_server: Any = getattr(site, "_server", None)
                assert raw_server is not None and raw_server.sockets
                port = int(raw_server.sockets[0].getsockname()[1])
                handle_holder.append(
                    _OverlayServerHandle(
                        base_url=f"http://127.0.0.1:{port}",
                        _loop=loop,
                        _app=app,
                        _ws_release=ws_release,
                        _ws_connect_count=ws_connect_count,
                    )
                )
                ready.set()
                await ev.wait()
            finally:
                await runner.cleanup()
                await engine.stop()
                mock.close()

        try:
            asyncio.run(_serve())
        except BaseException as exc:
            err_holder.append(exc)
            ready.set()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    assert ready.wait(timeout=15.0), "Live overlay test server failed to start"
    if err_holder:
        raise err_holder[0]
    try:
        yield handle_holder[0]
    finally:
        if handle_holder:
            handle_holder[0].release_ws()
        if loop_holder and stop_ev:
            loop_holder[0].call_soon_threadsafe(stop_ev[0].set)
        thread.join(timeout=10.0)


@pytest.mark.e2e
def test_cc7_w6_archqa_p1_01_overlay_boot_race_ws_dot_recovers(
    tmp_path: pathlib.Path,
) -> None:
    """When GET /api/state renders before /ws opens, live WS telemetry restores .dot-ok."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_overlay_server(tmp_path, hold_first_ws=True) as srv, pw_sync.sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 680, "height": 340})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)
            page.goto(f"{srv.base_url}/overlay?layout=minimal", wait_until="domcontentloaded")
            # Deterministically prove /api/state rendered BEFORE /ws handshake completed.
            page.wait_for_function(
                "() => document.getElementById('ov-conn')?.textContent === 'MOCK'"
                " && document.getElementById('ov-ws-dot')?.classList.contains('dot-warn')",
                timeout=5000,
            )
            # Now allow the real /ws upgrade to complete and stream steady-state telemetry.
            srv.release_ws()
            page.wait_for_function(
                "() => document.getElementById('ov-ws-dot')?.classList.contains('dot-ok')"
                " && document.documentElement.getAttribute('data-ov-offline') === '0'",
                timeout=5000,
            )
            assert srv.ws_connect_count == 1
            assert page.text_content("#ov-conn") == "MOCK"
            assert not page.evaluate("() => window.__r2_csp || []")
            assert not errors, f"Unexpected browser errors: {errors}"
            ctx.close()
        finally:
            browser.close()


@pytest.mark.e2e
def test_cc7_w6_archqa_p1_01_overlay_ws_reconnect_clears_offline_wedge(
    tmp_path: pathlib.Path,
) -> None:
    """On WS disconnect + auto-reconnect with steady state, hide_offline=1 HUD recovers."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with (
        _live_overlay_server(tmp_path, hold_first_ws=False) as srv,
        pw_sync.sync_playwright() as pw,
    ):
        browser = pw.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 680, "height": 340})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)
            page.goto(
                f"{srv.base_url}/overlay?layout=full&hide_offline=1&show=triggers,pad,battery",
                wait_until="domcontentloaded",
            )
            page.wait_for_function(
                "() => document.getElementById('ov-ws-dot')?.classList.contains('dot-ok')"
                " && document.documentElement.getAttribute('data-ov-offline') === '0'"
                " && getComputedStyle(document.getElementById('hud-root')).opacity === '1'"
                " && document.getElementById('ov-conn')?.textContent === 'MOCK'",
                timeout=8000,
            )
            # Trigger a real server-side WS disconnect while controller state stays identical.
            closed = srv.drop_all_ws()
            assert closed >= 1, f"Expected active WS client to drop, closed={closed}"
            page.wait_for_function(
                "() => document.documentElement.getAttribute('data-ov-offline') === '1'"
                " && document.getElementById('ov-conn')?.textContent === 'RECONNECTING'",
                timeout=5000,
            )
            # Wait for automatic backoff reconnect (~500ms) and full visual + status recovery.
            page.wait_for_function(
                "() => document.documentElement.getAttribute('data-ov-offline') === '0'"
                " && getComputedStyle(document.getElementById('hud-root')).opacity === '1'"
                " && document.getElementById('ov-conn')?.textContent === 'MOCK'"
                " && document.getElementById('ov-ws-dot')?.classList.contains('dot-ok')",
                timeout=8000,
            )
            assert srv.ws_connect_count >= 2, f"Expected WS reconnect, got {srv.ws_connect_count}"
            assert not page.evaluate("() => window.__r2_csp || []")
            assert not errors, f"Unexpected browser errors: {errors}"
            ctx.close()
        finally:
            browser.close()
