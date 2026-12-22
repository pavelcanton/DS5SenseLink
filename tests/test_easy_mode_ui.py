"""Simple («Простой») vs Pro UI Static CSP/WCAG/LOC & Live Headless Edge Playwright E2E Tests."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from unittest.mock import patch

import pytest
from aiohttp import web
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector
from dualsense_bridge.core.game_scanner import scan_custom_dirs
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport._win32_enum import DongleProbeStatus
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _easy_models, routes_easy
from dualsense_bridge.web.routes_easy import APP_UNKNOWN_TRACKER_KEY
from dualsense_bridge.web.routes_mods import APP_MOD_CATALOG_KEY
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


# ---------------------------------------------------------------------------
# Color & WCAG 2.2 AA Contrast Math Helpers
# ---------------------------------------------------------------------------


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    cleaned = hex_color.strip().lstrip("#")
    assert len(cleaned) == 6, f"Expected 6-digit hex color, got {hex_color!r}"
    return (int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16))


def _parse_css_rgb(expr: str) -> tuple[int, int, int, float]:
    m = re.fullmatch(
        r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9]*\.?[0-9]+))?\s*\)",
        expr.strip(),
    )
    assert m is not None, f"Could not parse CSS rgb/rgba value: {expr!r}"
    alpha = float(m.group(4)) if m.group(4) is not None else 1.0
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), alpha)


def _composite_over(
    fg: tuple[int, int, int, float], bg: tuple[int, int, int]
) -> tuple[int, int, int]:
    r, g, b, a = fg
    return (
        round(r * a + bg[0] * (1.0 - a)),
        round(g * a + bg[1] * (1.0 - a)),
        round(b * a + bg[2] * (1.0 - a)),
    )


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    def _lin(ch: int) -> float:
        s = ch / 255.0
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(rgb[0]) + 0.7152 * _lin(rgb[1]) + 0.0722 * _lin(rgb[2])


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _extract_block_vars(css_text: str, selector: str) -> dict[str, str]:
    m = re.search(rf"{re.escape(selector)}\s*\{{([^}}]*)\}}", css_text, flags=re.DOTALL)
    assert m is not None, f"Missing CSS block for {selector!r}"
    return {
        vm.group(1).strip(): vm.group(2).strip()
        for vm in re.finditer(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", m.group(1))
    }


class _HtmlIdCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []

    def handle_starttag(self, _tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for k, v in attrs:
            if k.lower() == "id" and v:
                self.ids.append(v)


# ---------------------------------------------------------------------------
# Live Server & Clearly Isolated /api/easy/* Playwright Stub Helper
# (Switch USE_STUBBED_EASY_API -> False once Track C1 routes_easy.py merges)
# ---------------------------------------------------------------------------


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@allow_mock("WAIVER-006")
@contextlib.contextmanager
def _live_mock_server() -> Iterator[str]:
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    proc = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            str(REPO_ROOT / "run.py"),
            "serve",
            "--mock",
            "--no-browser",
            "--port",
            str(port),
            "--udp-port",
            "0",
            "--dsu-port",
            "0",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 18.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2)
                raise RuntimeError(f"Mock server exited ({proc.returncode}): {out}\n{err}")
            try:
                with urllib.request.urlopen(  # noqa: S310
                    f"{base_url}/api/state", timeout=1.0
                ) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.15)
        else:
            raise RuntimeError("Mock server did not become ready within 18s")
        yield base_url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)


@dataclass
class _LiveEasyServer:
    """Real live aiohttp server handle for unstubbed Simple-Mode Playwright E2E."""

    base_url: str
    app: web.Application
    engine: DualSenseWorkbenchEngine
    mgr: CatalogManager
    installer: ModInstaller
    autostart_state: dict[str, bool]


class _FixedFgProbe:
    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


@allow_mock("WAIVER-007")
@contextlib.contextmanager
def _live_isolated_easy_server(
    tmp_path: pathlib.Path,
    *,
    fg_exe: str | None = None,
    explicit_mock: bool = True,
) -> Iterator[_LiveEasyServer]:
    """Run real create_web_app + routes_easy on a loopback port with isolated temp storage."""
    ready = threading.Event()
    stop_evt: asyncio.Event | None = None
    loop_box: list[asyncio.AbstractEventLoop] = []
    srv_box: list[_LiveEasyServer] = []
    err_box: list[BaseException] = []
    autostart_state = {"enabled": False}

    def _runner() -> None:
        nonlocal stop_evt
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_box.append(loop)
        stop_evt = asyncio.Event()

        async def _main() -> None:
            mock = MockDualSenseTransport()
            mock.open()
            det = GameDetector(probe=_FixedFgProbe(fg_exe)) if fg_exe is not None else None
            engine = DualSenseWorkbenchEngine(
                mock,
                profile_dir=tmp_path / "profiles",
                game_detector=det,
                explicit_mock=explicit_mock,
            )
            engine.get_auto_chains()._prefs_path = tmp_path / "easy_prefs.json"
            cat = ModCatalog()
            dl = ModDownloader(cat, staging_root=tmp_path / "staging")
            inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
            mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
            app = create_web_app(
                engine, mod_catalog=cat, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr
            )
            await engine.start(poll_hz=30.0)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            sockets = site._server.sockets  # type: ignore[union-attr]
            port = int(sockets[0].getsockname()[1])
            srv_box.append(
                _LiveEasyServer(f"http://127.0.0.1:{port}", app, engine, mgr, inst, autostart_state)
            )
            ready.set()
            assert stop_evt is not None
            await stop_evt.wait()
            await runner.cleanup()
            await engine.stop()

        try:
            loop.run_until_complete(_main())
        except BaseException as exc:  # pragma: no cover
            err_box.append(exc)
            ready.set()
        finally:
            loop.close()

    def _fake_set_autostart(enabled: bool, *, port: int = 8765) -> bool:
        assert port != 3240
        autostart_state["enabled"] = enabled
        return enabled

    with (
        patch.object(
            routes_easy, "get_autostart_enabled", side_effect=lambda: autostart_state["enabled"]
        ),
        patch.object(routes_easy, "set_autostart_enabled", side_effect=_fake_set_autostart),
    ):
        th = threading.Thread(target=_runner, daemon=True)
        th.start()
        assert ready.wait(timeout=10.0), "Isolated Easy server did not start"
        if err_box:
            raise err_box[0]
        try:
            yield srv_box[0]
        finally:
            if loop_box and stop_evt is not None:
                loop_box[0].call_soon_threadsafe(stop_evt.set)
            th.join(timeout=8.0)


def _install_disconnected_ws_toggle(page: Any) -> dict[str, bool]:
    """Minimal WS frame override ONLY for simulating unplugged hardware in Smart Waiting test."""
    flag = {"disconnected": False}

    def _handle_ws(ws: Any) -> None:
        server = ws.connect_to_server()

        def _on_msg(msg: str | bytes) -> None:
            if flag["disconnected"] and isinstance(msg, str):
                try:
                    parsed = json.loads(msg)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
                    parsed["data"]["connected"] = False
                    parsed["data"]["is_mock"] = False
                    ws.send(json.dumps(parsed))
                    return
            ws.send(msg)

        server.on_message(_on_msg)
        ws.on_message(lambda m: server.send(m))

    page.route_web_socket("**/ws", _handle_ws)
    return flag


def _attach_error_collectors(page: Any) -> list[str]:
    errors: list[str] = []
    page.on(
        "console",
        lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None,
    )
    page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    page.on("requestfailed", lambda r: errors.append(f"reqfailed: {r.url}"))
    page.on(
        "response",
        lambda r: errors.append(f"http{r.status}: {r.url}") if r.status >= 400 else None,
    )
    page.add_init_script(
        "window.__csp = [];"
        "document.addEventListener('securitypolicyviolation',"
        "(e) => window.__csp.push(e.violatedDirective));"
    )
    return errors


def _assert_computed_wcag_contrast(page: Any, selectors: tuple[str, ...], theme: str) -> None:
    """Measure computed foreground/background contrast >= 4.5:1 across live DOM nodes."""
    samples: list[dict[str, str]] = page.evaluate(
        """(sels) => {
            const getOpaqueBg = (node) => {
                let cur = node;
                while (cur && cur.nodeType === 1) {
                    const bg = getComputedStyle(cur).backgroundColor;
                    if (bg && bg !== 'rgba(0, 0, 0, 0)' && bg !== 'transparent') {
                        const m = bg.match(/rgba\\([^,]+,[^,]+,[^,]+,\\s*([0-9.]+)\\)/);
                        if (!m || Number(m[1]) > 0.2) return bg;
                    }
                    cur = cur.parentElement;
                }
                return getComputedStyle(document.body).backgroundColor;
            };
            return sels.map((sel) => {
                const el = document.querySelector(sel);
                if (!el) return { sel, missing: '1' };
                const cs = getComputedStyle(el);
                return { sel, fg: cs.color, bg: getOpaqueBg(el) };
            });
        }""",
        list(selectors),
    )
    base_rgb = (5, 8, 17) if theme == "dark" else (243, 246, 251)
    for row in samples:
        assert "missing" not in row, f"{theme}: missing element {row['sel']}"
        bg_rgba = _parse_css_rgb(row["bg"])
        bg_rgb = _composite_over(bg_rgba, base_rgb)
        fg_rgba = _parse_css_rgb(row["fg"])
        fg_rgb = _composite_over(fg_rgba, bg_rgb)
        cr = _contrast_ratio(fg_rgb, bg_rgb)
        assert cr >= 4.5, (
            f"{theme} WCAG contrast fail on {row['sel']}: "
            f"fg={row['fg']} bg={row['bg']} ratio={cr:.2f} < 4.5"
        )


def _assert_light_pro_tabs_wcag(page: Any) -> None:
    """Scan all 9 Pro tabs in Light theme and assert every visible text/control >= 4.5:1."""
    tabs = (
        "overview", "triggers", "audio", "telemetry",
        "profiles", "mods", "dsx", "guide", "doctor",
    )
    failures: list[str] = []
    for tab_id in tabs:
        page.click(f"#tab-btn-{tab_id}")
        page.wait_for_timeout(60)
        rows: list[dict[str, str]] = page.evaluate("""() => {
            const out = [];
            const root = document.getElementById('main-content');
            if (!root) return out;
            const els = root.querySelectorAll(
                'button, a, label, summary, h1, h2, h3, h4, p, span, strong, '
                + 'code, pre, input, select, textarea'
            );
            for (const el of els) {
                if (el.disabled || el.offsetParent === null) continue;
                const r = el.getBoundingClientRect();
                if (r.width < 2 || r.height < 2) continue;
                const directTxt = Array.from(el.childNodes)
                    .filter((n) => n.nodeType === 3)
                    .map((n) => n.textContent.trim()).join('');
                if (!directTxt && !['INPUT', 'SELECT', 'TEXTAREA'].includes(el.tagName)) continue;
                const cs = getComputedStyle(el);
                if (cs.backgroundImage && cs.backgroundImage !== 'none') continue;
                let bg = 'rgb(243, 246, 251)';
                let cur = el;
                while (cur && cur.nodeType === 1) {
                    const c = getComputedStyle(cur).backgroundColor;
                    if (c && c !== 'rgba(0, 0, 0, 0)' && c !== 'transparent') {
                        const m = c.match(/rgba\\([^,]+,[^,]+,[^,]+,\\s*([0-9.]+)\\)/);
                        if (!m || Number(m[1]) > 0.2) { bg = c; break; }
                    }
                    cur = cur.parentElement;
                }
                const label = el.id ? '#' + el.id : el.tagName.toLowerCase()
                    + (el.className && typeof el.className === 'string'
                        ? '.' + el.className.trim().split(/\\s+/).slice(0, 2).join('.') : '');
                out.push({ label, fg: cs.color, bg });
            }
            return out;
        }""")
        for row in rows:
            bg_rgb = _composite_over(_parse_css_rgb(row["bg"]), (243, 246, 251))
            fg_rgb = _composite_over(_parse_css_rgb(row["fg"]), bg_rgb)
            cr = _contrast_ratio(fg_rgb, bg_rgb)
            if cr < 4.5:
                failures.append(
                    f"{tab_id}:{row['label']} fg={row['fg']} bg={row['bg']} ratio={cr:.2f}"
                )
        ctrl_checks: dict[str, Any] = page.evaluate("""() => {
            const root = document.getElementById('main-content');
            if (!root) return { checked: [], selectsNoChevron: [] };
            const checked = [];
            for (const cb of root.querySelectorAll('input[type="checkbox"]:checked')) {
                if (cb.offsetParent === null) continue;
                const cs = getComputedStyle(cb);
                checked.push({ id: cb.id || 'cb', bg: cs.backgroundColor });
            }
            const selectsNoChevron = [];
            for (const sel of root.querySelectorAll('select')) {
                if (sel.offsetParent === null) continue;
                if (getComputedStyle(sel).backgroundImage === 'none') {
                    selectsNoChevron.push(sel.id || 'select');
                }
            }
            return { checked, selectsNoChevron };
        }""")
        for cb_row in ctrl_checks["checked"]:
            cb_bg = _composite_over(_parse_css_rgb(cb_row["bg"]), (243, 246, 251))
            cb_cr = _contrast_ratio((255, 255, 255), cb_bg)
            if cb_cr < 4.5:
                failures.append(
                    f"{tab_id}:#{cb_row['id']}:checked bg={cb_row['bg']} cr={cb_cr:.2f}"
                )
        for sel_id in ctrl_checks["selectsNoChevron"]:
            failures.append(f"{tab_id}:#{sel_id} missing CSS select chevron")
    assert not failures, "Light Pro WCAG < 4.5 failures: " + "; ".join(failures[:12])


# ---------------------------------------------------------------------------
# 1. Static CSP, LOC Budgets, Flat Packaging, DOM-ID Uniqueness & Node Check
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_easy_ui_static_budgets_csp_flat_and_node_syntax() -> None:
    """Enforce strict LOC caps, flat web/static/, CSP/XSS hygiene, unique IDs & node --check."""
    subdirs = [p for p in STATIC_DIR.iterdir() if p.is_dir()]
    assert not subdirs, f"Subdirectories break PyInstaller flat bundle: {subdirs}"

    caps = {
        "index.html": 795,
        "app.js": 798,
        "easy_theme.css": 800,
        "easy_games_ui.js": 800,
        "easy_ui.js": 800,
    }
    for name, cap in caps.items():
        path = STATIC_DIR / name
        assert path.is_file(), f"Missing required static asset {name}"
        lines = len(path.read_text(encoding="utf-8").splitlines())
        assert lines < cap, f"{name} has {lines} lines (must be < {cap})"

    for asset in sorted(STATIC_DIR.iterdir()):
        if asset.suffix.lower() in {".html", ".css", ".js"}:
            lines = len(asset.read_text(encoding="utf-8").splitlines())
            assert lines < 800, f"{asset.name} has {lines} lines (must be < 800)"

    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable not found on PATH"
    for js_path in sorted(STATIC_DIR.glob("*.js")):
        proc = subprocess.run(  # noqa: S603
            [node_exe, "--check", str(js_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed for {js_path.name}: {proc.stderr}"

    forbidden_js = (
        (r"\.style\.", ".style.*"),
        (r"\.style\[", ".style[...]"),
        (r"""setAttribute\(\s*['"]style['"]""", 'setAttribute("style", ...)'),
        (r"\bcssText\b", "cssText"),
        (r"\binnerHTML\b", "innerHTML"),
        (r"\bouterHTML\b", "outerHTML"),
        (r"\binsertAdjacentHTML\b", "insertAdjacentHTML"),
        (r"\bdocument\.write\b", "document.write"),
        (r"\beval\s*\(", "eval("),
        (r"\bnew\s+Function\b", "new Function"),
        (r"javascript:", "javascript:"),
    )
    for js_name in ("app.js", "easy_games_ui.js", "easy_ui.js"):
        src = (STATIC_DIR / js_name).read_text(encoding="utf-8")
        for pat, label in forbidden_js:
            assert not re.search(pat, src), f"Forbidden {label} in {js_name}"

    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    assert "/static/easy_theme.css" in html
    assert "/static/easy_games_ui.js" in html
    assert "/static/easy_ui.js" in html
    assert not re.search(r"<style\b|\bstyle\s*=|\bon[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert not re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", html, flags=re.IGNORECASE)

    # Verify unique DOM IDs across index.html + easy_games_ui.js + easy_ui.js
    collector = _HtmlIdCollector()
    collector.feed(html)
    collector.close()
    seen: set[str] = set(collector.ids)
    assert len(seen) == len(collector.ids), "Duplicate IDs in index.html"
    for js_name in ("easy_games_ui.js", "easy_ui.js"):
        js_src = (STATIC_DIR / js_name).read_text(encoding="utf-8")
        declared = re.findall(r'\bid\s*:\s*"([a-zA-Z0-9_-]+)"', js_src)
        assert len(declared) == len(set(declared)), f"Duplicate dynamic IDs in {js_name}"
        overlap = seen & set(declared)
        assert not overlap, f"DOM ID collision in {js_name}: {sorted(overlap)}"
        seen.update(declared)

    # Zero PII check on new static files
    users_re = re.compile(r"(?i)[A-Z]:\\Users\\")
    for name in ("easy_theme.css", "easy_games_ui.js", "easy_ui.js"):
        assert not users_re.search((STATIC_DIR / name).read_text(encoding="utf-8"))


@pytest.mark.unit
def test_easy_theme_wcag_forced_colors_and_reduced_motion() -> None:
    """Verify Dark/Light palettes, forced-colors, reduced-motion, and .gp-focus in CSS."""
    css = (STATIC_DIR / "easy_theme.css").read_text(encoding="utf-8")
    assert "@import" not in css.lower()
    assert not re.search(r"url\s*\(", css, flags=re.IGNORECASE)
    for required in (
        'html[data-ui-mode="simple"]',
        'html[data-ui-mode="pro"]',
        'html[data-theme="dark"]',
        'html[data-theme="light"]',
        "#pill-device",
        "#pill-battery",
        "#easy-help-drawer",
        ".easy-mod-recommended",
        ".easy-mod-details",
        ".easy-mod-bullets",
        ".easy-mod-review",
        ".easy-loaders-drawer",
        ".easy-field-hint",
        ".gp-focus",
        "@media (forced-colors: active)",
        "@media (prefers-reduced-motion: reduce)",
    ):
        assert required in css, f"Missing {required!r} in easy_theme.css"

    light = _extract_block_vars(css, 'html[data-theme="light"]')
    text_rgb = _hex_to_rgb(light["--text"])
    muted_rgb = _hex_to_rgb(light["--muted"])
    for surf_key in ("--bg", "--panel", "--panel-alt", "--panel-deep"):
        surf_rgb = _hex_to_rgb(light[surf_key])
        assert _contrast_ratio(text_rgb, surf_rgb) >= 4.5, f"Light --text on {surf_key} < 4.5"
        assert _contrast_ratio(muted_rgb, surf_rgb) >= 4.5, f"Light --muted on {surf_key} < 4.5"
    assert _contrast_ratio((255, 255, 255), _hex_to_rgb(light["--primary-hi"])) >= 4.5
    assert _contrast_ratio(
        _hex_to_rgb(light["--easy-pill-ok-fg"]), _hex_to_rgb(light["--easy-pill-ok-bg"])
    ) >= 4.5
    assert _contrast_ratio(
        _hex_to_rgb(light["--easy-pill-warn-fg"]), _hex_to_rgb(light["--easy-pill-warn-bg"])
    ) >= 4.5
    assert _contrast_ratio(
        _hex_to_rgb(light["--easy-pill-err-fg"]), _hex_to_rgb(light["--easy-pill-err-bg"])
    ) >= 4.5


# ---------------------------------------------------------------------------
# 2. Live Headless Edge Playwright E2E Suite
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-008")
@pytest.mark.e2e
def test_easy_mode_default_fail_closed_theme_wcag_and_zero_reload_pro_switch(
    tmp_path: pathlib.Path,
) -> None:
    """Verify default Simple mode, corrupted storage/?mode fail-closed, WCAG themes, Pro switch."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with (
        _live_isolated_easy_server(tmp_path, explicit_mock=False) as srv,
        pw_sync.sync_playwright() as p,
    ):
        srv.engine.get_auto_chains()._cached_conflicts = {
            "ready": True,
            "ok_count": 7,
            "warn_count": 0,
            "items": [],
        }
        base_url = srv.base_url
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)

            # Corrupt localStorage + XSS ?mode= query param -> MUST fail closed to simple + dark!
            page.add_init_script(
                "localStorage.setItem('dsb_ui_mode', '<svg/onload=alert(1)>');"
                "localStorage.setItem('dsb_theme', 'evil-theme');"
            )
            page.goto(f"{base_url}/?mode=<script>alert(1)</script>", wait_until="networkidle")
            page.wait_for_timeout(300)

            assert page.get_attribute("html", "data-ui-mode") == "simple"
            assert page.get_attribute("html", "data-theme") == "dark"
            assert page.is_visible("#easy-root")
            assert not page.is_visible(".tabs")
            assert "ПК готов ✓" in (page.text_content("#easy-conflict-pill") or "")
            assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")

            # Honest No-Mock Startup: even on --mock backend, NEVER fake connected/85% or MOCK pill
            assert page.is_visible("#easy-waiting-box")
            assert not page.is_visible("#easy-demo-bar")
            for hidden_pill in ("#pill-device", "#pill-yield", "#pill-source", "#pill-battery"):
                assert not page.is_visible(hidden_pill), f"{hidden_pill} must be hidden in Simple"
            assert page.text_content("#easy-live-conn-badge") == "Ожидание геймпада"
            assert page.text_content("#easy-live-battery-badge") == "🔋 —"
            assert page.text_content("#easy-l2-stop") == "Свободен"
            assert page.text_content("#easy-r2-stop") == "Свободен"
            assert "Геймпад не подключён" in (page.text_content("#easy-live-status") or "")
            assert "Попробовать без геймпада" in (page.text_content("#easy-btn-demo-mock") or "")
            assert page.evaluate(
                "() => document.getElementById('easy-ds-svg').classList.contains('disconnected')"
            )

            # Beginner Help Drawer toggle & plain-Russian Auto-Yield glossary
            assert page.is_visible("#easy-btn-help")
            assert page.get_attribute("#easy-btn-help", "aria-expanded") == "false"
            assert not page.is_visible("#easy-help-drawer")
            page.click("#easy-btn-help")
            assert page.get_attribute("#easy-btn-help", "aria-expanded") == "true"
            assert page.is_visible("#easy-help-drawer")
            help_txt = page.text_content("#easy-help-drawer") or ""
            assert "Авто-уступка игре" in help_txt and "уступает" in help_txt
            assert "Вспомогательные загрузчики" in help_txt

            wcag_targets = (
                "#easy-hero-card h2",
                "#easy-feel-card h2",
                "#easy-tile-auto strong",
                "#easy-btn-feel-test",
                "#easy-btn-help",
                "#easy-help-drawer h2",
                ".easy-help-item strong",
                ".easy-help-item p",
                "#easy-waiting-box h3",
                ".easy-field-hint",
                "#easy-conflict-pill",
                "#easy-live-status",
                "#easy-mode-simple",
            )
            _assert_computed_wcag_contrast(page, wcag_targets, "dark")

            # Toggle Dark -> Light and verify WCAG >= 4.5:1 (incl. open Help drawer) + persistence
            page.click("#easy-theme-toggle")
            page.wait_for_timeout(120)
            assert page.get_attribute("html", "data-theme") == "light"
            assert page.evaluate("() => localStorage.getItem('dsb_theme')") == "light"
            _assert_computed_wcag_contrast(page, wcag_targets, "light")
            page.click("#easy-btn-help-close")
            assert not page.is_visible("#easy-help-drawer")
            assert page.get_attribute("#easy-btn-help", "aria-expanded") == "false"

            # Zero-reload Simple -> Pro preserving all 9 Pro tabs + tooltips & Pro topbar pills
            page.evaluate("() => { window.__noReloadSentinel = 'still-alive'; }")
            page.click("#easy-mode-pro")
            page.wait_for_timeout(150)
            assert page.get_attribute("html", "data-ui-mode") == "pro"
            assert page.evaluate("() => window.__noReloadSentinel") == "still-alive"
            assert not page.is_visible("#easy-root")
            assert not page.is_visible("#easy-btn-help")
            assert page.is_visible(".tabs")
            for pro_pill in ("#pill-device", "#pill-yield", "#pill-source", "#pill-battery"):
                assert page.is_visible(pro_pill), f"{pro_pill} must be visible in Pro mode"
            for tab_id in (
                "overview", "triggers", "audio", "telemetry",
                "profiles", "mods", "dsx", "guide", "doctor",
            ):
                assert page.is_visible(f"#tab-btn-{tab_id}")
                tip = page.get_attribute(f"#tab-btn-{tab_id}", "title") or ""
                assert len(tip.strip()) >= 20, f"Missing tooltip on #tab-btn-{tab_id}: {tip!r}"
            _assert_light_pro_tabs_wcag(page)
            page.click("#tab-btn-triggers")
            page.wait_for_timeout(80)
            assert page.get_attribute("#tab-btn-triggers", "aria-selected") == "true"

            # Pro -> Simple MUST automatically refresh /api/easy/status without reload (#291 #2)
            status_hits: list[int] = []
            page.on(
                "response",
                lambda resp: (
                    status_hits.append(resp.status)
                    if resp.url.endswith("/api/easy/status")
                    else None
                ),
            )
            page.click("#easy-mode-simple")
            page.wait_for_timeout(200)
            assert page.get_attribute("html", "data-ui-mode") == "simple"
            assert page.evaluate("() => window.__noReloadSentinel") == "still-alive"
            assert page.is_visible("#easy-root")
            assert any(s == 200 for s in status_hits), (
                "Expected live /api/easy/status on Pro->Simple"
            )

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()


@allow_mock("WAIVER-007", "WAIVER-008")
@pytest.mark.e2e
def test_easy_mode_waiting_pico_3state_demo_svg_presets_and_recipe(
    tmp_path: pathlib.Path,
) -> None:
    """Verify live /api/easy/* conflicts, 3-state Pico, Smart Waiting, Demo SVG, presets, DSB1."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    dongle_state: dict[str, Any] = {
        "kind": "pico_bootsel",
        "bootsel": True,
        "usb": True,
    }

    def _fake_probe() -> DongleProbeStatus:
        return DongleProbeStatus(
            connection_kind=dongle_state["kind"],
            pico_bootsel_detected=dongle_state["bootsel"],
            pico_usb_detected=dongle_state["usb"],
        )

    with (
        patch.object(_easy_models, "probe_ds5_dongle_status", side_effect=_fake_probe),
        _live_isolated_easy_server(tmp_path, explicit_mock=False) as srv,
        pw_sync.sync_playwright() as p,
    ):
        srv.engine.get_auto_chains()._cached_conflicts = {
            "ready": False,
            "ok_count": 2,
            "warn_count": 2,
            "items": [
                {
                    "code": "AUDIO_DEFAULT_HIJACK",
                    "level": "warn",
                    "title": "Аудио переключено на DualSense",
                    "summary": "Windows сменила устройство вывода по умолчанию.",
                },
                {
                    "code": "STEAM_INPUT_CONFLICT",
                    "level": "warn",
                    "title": "Конфликт Steam Input",
                    "summary": "Отключите Steam Input для нативных курков.",
                    "steam_app_id": 1174180,
                },
            ],
        }
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 840})
            page = ctx.new_page()
            ws_flag = _install_disconnected_ws_toggle(page)
            errors = _attach_error_collectors(page)

            page.goto(srv.base_url, wait_until="networkidle")
            page.wait_for_timeout(300)

            # 1. Live /api/easy/status conflicts pill & expandable details (1-click guided actions)
            assert "Внимание (2)" in (page.text_content("#easy-conflict-pill") or "")
            assert not page.is_visible("#easy-conflict-drawer")
            page.click("#easy-conflict-pill")
            assert page.is_visible("#easy-conflict-drawer")
            drawer_text = page.text_content("#easy-conflict-list") or ""
            assert "ВНИМАНИЕ" in drawer_text
            assert page.locator("#easy-conflict-list button").count() >= 2

            # 2. Live Pico 2 W 3-state card transitions via real /api/easy/status
            assert page.get_attribute("#easy-dongle-card", "data-dongle-state") == "pico_bootsel"
            assert page.is_visible("#easy-dongle-sha")
            for next_kind in ("bluetooth", "usb_or_dongle"):
                dongle_state["kind"] = next_kind
                dongle_state["bootsel"] = False
                dongle_state["usb"] = False
                page.evaluate("() => window.DSB_EASY.refresh()")
                page.wait_for_timeout(180)
                assert page.get_attribute("#easy-dongle-card", "data-dongle-state") == next_kind
                assert not page.is_visible("#easy-dongle-sha")

            # 3. Honest No-Mock Waiting (even on mock backend) -> explicit Demo -> live SVG updates
            assert page.is_visible("#easy-waiting-box")
            assert page.text_content("#easy-live-conn-badge") == "Ожидание геймпада"
            assert page.text_content("#easy-live-battery-badge") == "🔋 —"
            ws_flag["disconnected"] = True
            page.wait_for_timeout(160)
            assert page.is_visible("#easy-waiting-box")
            assert page.is_visible("#easy-btn-demo-mock")
            page.click("#easy-btn-demo-mock")
            assert not page.is_visible("#easy-waiting-box")
            assert page.is_visible("#easy-demo-bar")
            assert page.text_content("#easy-live-conn-badge") == "Демо-режим (без геймпада)"
            assert page.text_content("#easy-live-battery-badge") == "🔋 —"
            page.fill("#easy-demo-l2", "180")
            page.dispatch_event("#easy-demo-l2", "input")
            page.fill("#easy-demo-r2", "220")
            page.dispatch_event("#easy-demo-r2", "input")
            page.click("#easy-demo-btn-press")
            svg_state: dict[str, Any] = page.evaluate("""() => ({
                l2W: Number(document.getElementById('easy-svg-l2-fill').getAttribute('width')),
                r2W: Number(document.getElementById('easy-svg-r2-fill').getAttribute('width')),
                l2Pct: document.getElementById('easy-l2-pct').textContent,
                r2Pct: document.getElementById('easy-r2-pct').textContent,
                l2Stop: document.getElementById('easy-l2-stop').textContent,
                r2Stop: document.getElementById('easy-r2-stop').textContent,
                croPressed: document.getElementById('easy-svg-btn-cro')
                    .classList.contains('btn-pressed'),
                r1Pressed: document.getElementById('easy-svg-btn-r1')
                    .classList.contains('btn-pressed'),
            })""")
            assert svg_state["l2W"] > 40 and svg_state["r2W"] > 50
            assert svg_state["l2Pct"] == "71%" and svg_state["r2Pct"] == "86%"
            assert svg_state["l2Stop"] == "Упор курка"
            assert svg_state["r2Stop"] == "Спуск оружия"
            assert svg_state["croPressed"] is True and svg_state["r1Pressed"] is True

            # Live real controller snapshot auto-exits Demo, hides Waiting Box, shows real battery
            ws_status_hits: list[int] = []
            page.on(
                "response",
                lambda resp: (
                    ws_status_hits.append(resp.status)
                    if resp.url.endswith("/api/easy/status")
                    else None
                ),
            )
            ws_flag["disconnected"] = False
            live_check: dict[str, Any] = page.evaluate("""() => {
                window.DSB_EASY.onSnapshot({
                    connected: true, is_mock: false,
                    input: {
                        l2: 128, r2: 200, lx: 220, ly: 64,
                        buttons_0: 0x80, buttons_1: 0, battery_percent: 82,
                    },
                    output: { lightbar_rgb: [255, 64, 16] },
                    trigger_feedback: {
                        left: { stop_location: 4, motor_status: 'resisting' },
                        right: { stop_location: 7, motor_status: 'weapon_wall' },
                    },
                    arbitration: {
                        connection_mode: 'usb', active_game: 'DOOM', yield_active: true,
                        active_game_id: 'doom_eternal', foreground_exe: 'DOOMEternalx64vk.exe',
                    },
                });
                return {
                    lb: document.getElementById('easy-svg-lb-l').getAttribute('stroke'),
                    r2Stop: document.getElementById('easy-r2-stop').textContent,
                    battery: document.getElementById('easy-live-battery-badge').textContent,
                    status: document.getElementById('easy-live-status').textContent,
                    waitingHidden: document.getElementById('easy-waiting-box')
                        .classList.contains('hidden'),
                    demoActive: window.DSB_EASY.getState().demoActive,
                    tri: document.getElementById('easy-svg-btn-tri')
                        .classList.contains('btn-pressed'),
                };
            }""")
            page.wait_for_timeout(160)
            assert any(s == 200 for s in ws_status_hits), (
                "Expected live /api/easy/status on WS fg change"
            )
            assert live_check["lb"] == "#ff4010"
            assert live_check["r2Stop"] == "Спуск оружия"
            assert live_check["battery"] == "🔋 82%"
            assert "авто-уступка" in live_check["status"]
            assert live_check["waitingHidden"] is True
            assert live_check["demoActive"] is False
            assert live_check["tri"] is True

            # 4. Live FPS tile + sliders + Feel Test + Autostart + DSB1 export/import roundtrip
            page.click("#easy-tile-fps")
            page.wait_for_timeout(160)
            assert srv.engine.get_easy_controller().get_state().preset == "fps"
            assert page.get_attribute("#easy-tile-fps", "aria-pressed") == "true"

            page.fill("#easy-slider-triggers", "65")
            page.dispatch_event("#easy-slider-triggers", "input")
            page.fill("#easy-slider-haptics", "55")
            page.dispatch_event("#easy-slider-haptics", "input")
            page.wait_for_timeout(280)
            est = srv.engine.get_easy_controller().get_state()
            assert est.trigger_strength_pct == 65
            assert est.haptics_strength_pct == 55

            srv.engine.set_explicit_mock(True)
            page.click("#easy-btn-feel-test")
            page.wait_for_timeout(160)
            assert srv.engine.get_easy_controller()._last_feel_ts > 0.0

            page.check("#easy-chk-autostart")
            page.wait_for_timeout(160)
            assert srv.autostart_state["enabled"] is True

            # Real backend DSB1 export + paste/apply roundtrip + #recipe= hash import
            page.click("#easy-btn-recipe-copy")
            page.wait_for_timeout(200)
            code = page.input_value("#easy-recipe-input")
            assert code.startswith("DSB1:"), f"Expected DSB1 recipe code, got {code!r}"
            page.click("#easy-btn-recipe-paste")
            page.click("#easy-btn-recipe-apply")
            page.wait_for_timeout(200)

            page.goto(f"{srv.base_url}/#recipe={code}", wait_until="networkidle")
            page.wait_for_timeout(220)
            assert page.is_visible("#easy-hash-recipe-banner")
            page.click("#easy-btn-apply-hash-recipe")
            page.wait_for_timeout(200)
            assert not page.is_visible("#easy-hash-recipe-banner")

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()


@allow_mock("WAIVER-008")
@pytest.mark.e2e
def test_easy_mode_couch_mode_forced_off_guide_and_focus_gate(
    tmp_path: pathlib.Path,
) -> None:
    """Verify Couch Mode (P10/P11) is strictly OFF by default, persists live, blocks unfocused."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_isolated_easy_server(tmp_path) as srv, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)

            page.goto(srv.base_url, wait_until="networkidle")
            page.wait_for_timeout(250)

            # Forced OFF by default
            assert "выкл" in (page.text_content("#easy-btn-couch") or "")
            assert not page.is_visible("#easy-couch-panel")
            st0: dict[str, Any] = page.evaluate("() => window.DSB_EASY.getState()")
            assert st0["chordsEnabled"] is False
            assert st0["couchNavEnabled"] is False
            assert st0["gpFocusId"] is None
            assert srv.engine.get_hardware_deck_status()["config"]["chords_enabled"] is False

            # Sending D-Pad + Cross while Couch Mode OFF must do NOTHING
            page.evaluate(
                "() => window.DSB_EASY.onSnapshot({"
                "connected: true,"
                "input: { dpad: 2, buttons_0: 0x20, buttons_1: 0, lx: 128, ly: 128 },"
                "output: {}, arbitration: {}})"
            )
            assert page.evaluate("() => document.querySelectorAll('.gp-focus').length") == 0

            # Click explicit Couch Mode button -> opens Cheat-Sheet / Guide panel
            page.click("#easy-btn-couch")
            assert page.is_visible("#easy-couch-panel")
            guide_text = page.text_content("#easy-couch-panel") or ""
            assert "Mute + D-Pad" in guide_text
            assert "Edge Fn" in guide_text
            assert not page.is_checked("#easy-chk-couch-chords")
            assert not page.is_checked("#easy-chk-couch-nav")

            # Opt-in to P10 chords -> posts real POST /api/easy/preset chords_enabled=True
            page.check("#easy-chk-couch-chords")
            page.wait_for_timeout(160)
            assert srv.engine.get_hardware_deck_status()["config"]["chords_enabled"] is True
            assert "вкл" in (page.text_content("#easy-btn-couch") or "")

            # Opt-in to P11 UI nav -> works ONLY when document.hasFocus() is true
            page.check("#easy-chk-couch-nav")
            page.evaluate("() => { document.hasFocus = () => true; }")
            page.evaluate(
                "() => window.DSB_EASY.onSnapshot({"
                "connected: true, input: { dpad: 2, buttons_0: 0, buttons_1: 0, lx: 128, ly: 128 },"
                "output: {}, arbitration: {}})"
            )
            assert page.evaluate("() => document.querySelectorAll('.gp-focus').length") == 1

            # Block ALL P11 gamepad UI navigation when !document.hasFocus()
            page.evaluate("() => { document.hasFocus = () => false; }")
            page.wait_for_timeout(200)
            page.evaluate(
                "() => window.DSB_EASY.onSnapshot({"
                "connected: true,"
                "input: { dpad: 2, buttons_0: 0x20, buttons_1: 0, lx: 255, ly: 128 },"
                "output: {}, arbitration: {}})"
            )
            assert page.evaluate("() => document.querySelectorAll('.gp-focus').length") == 0

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()


@allow_mock("WAIVER-007", "WAIVER-008")
@pytest.mark.e2e
def test_easy_mode_games_hub_unknown_mod_offer_folders_and_nexus_drop(
    tmp_path: pathlib.Path,
) -> None:
    """Verify LIVE unstubbed Learn-Game, Mod Offer, Zero-PII Folders, Nexus Drop & Patch Health."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    custom_root = tmp_path / "PortableGames"
    rdr2_dir = custom_root / "RDR2"
    rdr2_dir.mkdir(parents=True)
    (rdr2_dir / "RDR2.exe").write_bytes(b"MZ")

    def _custom_only_scan(*, catalog: Any = None, user_scan_dirs: Any = None, **_kw: Any) -> Any:
        return scan_custom_dirs(user_scan_dirs or (), catalog=catalog)

    with (
        patch.object(_easy_models, "scan_installed_games", side_effect=_custom_only_scan),
        patch.object(routes_easy, "scan_installed_games", side_effect=_custom_only_scan),
        _live_isolated_easy_server(tmp_path, fg_exe="IndieRacer.exe") as srv,
        pw_sync.sync_playwright() as p,
    ):
        rdr2_meta = next(g for g in srv.mgr.games if g.game_id == "rdr2")
        srv.engine.get_auto_chains().evaluate_mod_suggestion(
            active_game=rdr2_meta,
            mod_catalog=srv.app[APP_MOD_CATALOG_KEY],
            installed_mod_ids=frozenset(),
        )
        srv.engine.tick(poll_game=True)
        tracker = srv.app[APP_UNKNOWN_TRACKER_KEY]
        tracker.observe("IndieRacer.exe", None, now=0.0)
        tracker._since = time.monotonic() - 12.0

        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)

            page.goto(srv.base_url, wait_until="networkidle")
            page.wait_for_timeout(300)

            # 1. Live Proactive Mod Offer banner + perks + persisted dismiss (before learning fg)
            page.wait_for_selector("#easy-mod-offer-banner", state="visible", timeout=5000)
            assert "Доступен DualSense-мод" in (page.text_content("#easy-offer-title") or "")
            assert "курк" in (page.text_content("#easy-offer-perks") or "").lower()
            assert page.locator("#easy-offer-perks .badge").count() >= 1
            page.click("#easy-btn-offer-dismiss")
            page.wait_for_selector("#easy-mod-offer-banner", state="hidden", timeout=5000)
            assert "rdr2" in srv.engine.get_auto_chains().get_dismissed_mod_suggestions()

            # 2. Live Unknown Game 1-click learning -> persists & hot-reloads GameDetector
            page.wait_for_selector("#easy-unknown-game-banner", state="visible", timeout=5000)
            assert "indieracer.exe" in (page.text_content("#easy-unknown-exe") or "").lower()
            page.click('#easy-unknown-game-banner button[data-learn-choice="race"]')
            page.wait_for_selector("#easy-unknown-game-banner", state="hidden", timeout=5000)
            assert any(
                "indieracer.exe" in (e.lower() for e in g.exe_names)
                for g in srv.engine.game_catalog
            )

            # 3. Live Custom Local Game Folders (Zero-PII leaf label ONLY!) -> discovers RDR2
            page.click("#easy-btn-scan-dirs")
            assert page.is_visible("#easy-scan-dirs-drawer")
            page.fill("#easy-scan-dir-input", str(custom_root))
            page.click("#easy-btn-scan-dir-add")
            page.wait_for_selector('#easy-games-list [data-game-id="rdr2"]', timeout=5000)
            dirs_txt = page.text_content("#easy-scan-dirs-list") or ""
            assert "PortableGames" in dirs_txt
            assert str(tmp_path) not in dirs_txt

            # 4. Smart Game Card discovered via live /api/easy/games/smart
            game_txt = page.text_content("#easy-games-list") or ""
            assert "Red Dead Redemption 2" in game_txt
            assert "Есть DualSense-мод" in game_txt
            assert "DualSense-моды (3)" in game_txt
            ctl_sel = '#easy-games-list button[data-ctl-cmd*="ctl easy preset"]'
            assert page.locator(ctl_sel).count() >= 1
            assert "Playnite" in (page.locator(ctl_sel).first.text_content() or "")
            # 4b. Judge-2 regressions: zero horizontal overflow, clean version badges & GitHub/Nexus
            overflow = page.evaluate(
                """() => {
                    const card = document.querySelector('#easy-games-list [data-game-id="rdr2"]');
                    const doc = document.documentElement;
                    return {
                        doc_sw: doc.scrollWidth, doc_iw: window.innerWidth,
                        card_sw: card ? card.scrollWidth : 0, card_cw: card ? card.clientWidth : 0,
                    };
                }"""
            )
            assert overflow["doc_sw"] <= overflow["doc_iw"], f"Doc overflow: {overflow}"
            assert overflow["card_sw"] <= overflow["card_cw"] + 1, f"Card overflow: {overflow}"
            nx_pre = page.locator('#easy-games-list [data-mod-id="nexus_rdr2_ps_icons"] a.link-btn')
            assert (nx_pre.text_content() or "").strip() == "NexusMods ↗"
            assert page.locator(
                '#easy-games-list [data-mod-id="scripthookrdr2dotnet_v2"]'
            ).count() == 0
            rdr2_badges = page.locator(
                '#easy-games-list [data-game-id="rdr2"] .badge'
            ).all_text_contents()
            assert "v1.4.0" in rdr2_badges and "NexusMods" in rdr2_badges
            # SEC-002 pinned ultimate_asi_loader from floating "latest" to immutable tag v10.1.4
            assert "v10.1.4" in rdr2_badges
            for bad_v in ("vv", "vlatest", "vNexusMods", "vR12"):
                assert not any(bad_v in b for b in rdr2_badges), (
                    f"Garbled badge {bad_v} in {rdr2_badges}"
                )

            # 5. NexusMods Dropzone auto-ID matching + live upload-zip + smart-install + health
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("ps5_icons/readme.txt", "DualSense Bridge Test ZIP")
            page.set_input_files(
                "#easy-nexus-file",
                {
                    "name": "RDR2-PS-Icons-660-1-0.zip",
                    "mimeType": "application/zip",
                    "buffer": buf.getvalue(),
                },
            )
            page.wait_for_function(
                "() => (document.getElementById('easy-nexus-status')?.textContent || '')"
                ".includes('nexus_rdr2_ps_icons')",
                timeout=5000,
            )
            nexus_status = page.text_content("#easy-nexus-status") or ""
            assert "nexus_rdr2_ps_icons" in nexus_status
            assert "SHA-256" in nexus_status

            rdr2_summary = '#easy-games-list [data-game-id="rdr2"] > details > summary'
            nx_row = page.locator('#easy-games-list [data-mod-id="nexus_rdr2_ps_icons"]')
            install_btn = nx_row.locator('button:has-text("Установить (SHA-256)")')
            install_btn.wait_for(state="attached", timeout=5000)
            page.click(rdr2_summary)
            install_btn.wait_for(state="visible", timeout=5000)
            loaders_drawer = page.locator(
                '#easy-games-list [data-game-id="rdr2"] details.easy-loaders-drawer'
            )
            assert loaders_drawer.count() == 1
            assert "Вспомогательные загрузчики (1)" in (loaders_drawer.text_content() or "")
            install_btn.click()
            page.wait_for_selector("#dsb-confirm-dialog[open]", timeout=5000)
            page.click("#dsb-confirm-ok")
            page.wait_for_function(
                "() => (document.getElementById('easy-games-list')?.textContent || '')"
                ".includes('Файлы целы')",
                timeout=5000,
            )
            installed_file = rdr2_dir / "ps5_icons" / "readme.txt"
            assert installed_file.is_file()

            # Simulate patch wiping mod file -> real /api/mods/health flags missing file!
            installed_file.unlink()
            page.click("#easy-btn-scan-games")
            page.wait_for_function(
                "() => (document.getElementById('easy-games-list')?.textContent || '')"
                ".includes('После патча пропало: 1')",
                timeout=5000,
            )
            rdr2_details = page.locator('#easy-games-list [data-game-id="rdr2"] > details')
            if rdr2_details.get_attribute("open") is None:
                page.click(rdr2_summary)
            drawer_txt = rdr2_details.text_content() or ""
            assert "После патча пропало: 1" in drawer_txt

            # Live 1-click Rollback via REAL /api/mods/uninstall (with UX-003 confirm dialog)
            nx_row.locator('button:has-text("Откатить")').click()
            page.wait_for_selector("#dsb-confirm-dialog[open]", timeout=5000)
            page.click("#dsb-confirm-ok")
            page.wait_for_function(
                "() => !(document.getElementById('easy-games-list')?.textContent || '')"
                ".includes('После патча пропало: 1')",
                timeout=5000,
            )
            assert not srv.installer.list_installed()

            # Live DELETE /api/easy/scan-dirs by opaque id (with UX-003 confirm dialog)
            page.click("#easy-scan-dirs-list button")
            page.wait_for_selector("#dsb-confirm-dialog[open]", timeout=5000)
            page.click("#dsb-confirm-ok")
            page.wait_for_function(
                "() => !(document.getElementById('easy-scan-dirs-list')?.textContent || '')"
                ".includes('PortableGames')",
                timeout=5000,
            )
            assert "PortableGames" not in (page.text_content("#easy-scan-dirs-list") or "")
            assert srv.mgr.list_user_scan_dirs() == []

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()


@allow_mock("WAIVER-008")
@pytest.mark.e2e
def test_easy_mode_expandable_mod_cards_reviews_loaders_and_wcag(
    tmp_path: pathlib.Path,
) -> None:
    """Verify rich expandable mod cards, recommended badges, loader separation & Dark/Light WCAG."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    sample_games = {
        "ok": True,
        "data": {
            "games": [
                {
                    "game_id": "rdr2",
                    "name": "Red Dead Redemption 2",
                    "exe_name": "RDR2.exe",
                    "launcher": "steam",
                    "passthrough_mode": "profile",
                    "recommended_preset": "story",
                    "steam_input_conflict": False,
                    "mods": [
                        {
                            "id": "oldkrab_rdr2_dualsense",
                            "name": "RDR2 DualSense Triggers (OldKrab)",
                            "tier": "tier1_auto",
                            "version": "1.4.0",
                            "recommended": True,
                            "recommended_label": "⭐ Рекомендуем · курки и вибрация",
                            "role": "triggers_haptics",
                            "summary_ru": "Добавляет родные курки и отдачу для оружия в RDR2.",
                            "what_it_adds": [
                                "Разное сопротивление R2 для револьверов и винтовок",
                                "Натяжение лука и лассо",
                                "Подсветка здоровья на панели геймпада",
                            ],
                            "community_review": (
                                "Игроки хвалят за ощущение уровня PS5; перед Red Dead Online "
                                "обязательно откатите мод в 1 клик."
                            ),
                            "connection_req": "Кабель USB-C или адаптер DS5Dongle",
                            "pair_with": ["nexus_rdr2_ps_icons"],
                            "requires": [],
                            "perks": ["курки оружия", "вибрация"],
                            "installed": False,
                            "staged": False,
                        },
                        {
                            "id": "nexus_rdr2_ps_icons",
                            "name": "RDR2 PlayStation Button Prompts",
                            "tier": "tier2_nexus",
                            "version": "1.0",
                            "page_url": "https://www.nexusmods.com/reddeadredemption2/mods/660",
                            "recommended": True,
                            "recommended_label": "Рекомендуем в пару · иконки PS",
                            "role": "ps_icons",
                            "summary_ru": "Меняет подсказки Xbox на кнопки PlayStation.",
                            "what_it_adds": ["Иконки ✕ ○ □ △ в меню и HUD"],
                            "community_review": "Курки сам не добавляет — ставьте в пару.",
                            "pair_with": ["oldkrab_rdr2_dualsense"],
                            "requires": [],
                            "perks": ["иконки PlayStation"],
                            "installed": False,
                            "staged": False,
                        },
                        {
                            "id": "zyancalili_rdr2_dsx",
                            "name": "RDR2 DSX Rumble",
                            "tier": "tier1_auto",
                            "version": "1.8.2",
                            "recommended": False,
                            "recommended_label": "Альтернатива · через наш мост",
                            "role": "triggers_haptics",
                            "summary_ru": "Работает через встроенный мост без конфликтов.",
                            "what_it_adds": ["Отдача выстрелов через мост"],
                            "requires": ["ultimate_asi_loader"],
                            "perks": ["через встроенный мост"],
                            "installed": False,
                            "staged": False,
                        },
                        {
                            "id": "ultimate_asi_loader",
                            "name": "Ultimate ASI Loader",
                            "tier": "tier1_auto",
                            "version": "latest",
                            "recommended": False,
                            "role": "loader_dependency",
                            "summary_ru": "Вспомогательный загрузчик для RDR2 DSX Rumble.",
                            "what_it_adds": ["Загрузка .asi плагинов"],
                            "installed": False,
                            "staged": False,
                        },
                    ],
                },
                {
                    "game_id": "tlou_part_1",
                    "name": "The Last of Us Part I",
                    "exe_name": "tlou-i.exe",
                    "launcher": "steam",
                    "passthrough_mode": "native_usb_yield",
                    "recommended_preset": "auto",
                    "mods": [],
                },
            ],
            "scan_dirs_count": 0,
        },
    }

    with _live_isolated_easy_server(tmp_path) as srv, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)
            page.route(
                "**/api/easy/games/smart",
                lambda route: route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(sample_games),
                ),
            )
            page.goto(srv.base_url, wait_until="networkidle")
            page.wait_for_selector('#easy-games-list [data-game-id="rdr2"]', timeout=5000)

            # Plain-Russian mode badges with auto-yield tooltip
            tlou_card = page.locator('#easy-games-list [data-game-id="tlou_part_1"]')
            native_badge = tlou_card.locator('span:has-text("Родной DualSense (USB)")')
            assert native_badge.count() == 1
            assert "авто-уступка" in (native_badge.get_attribute("title") or "").lower()

            rdr2_card = page.locator('#easy-games-list [data-game-id="rdr2"]')
            assert "Через наш мост" in (rdr2_card.text_content() or "")
            assert "DualSense-моды (3)" in (rdr2_card.text_content() or "")

            # Expand outer game mods drawer -> check recommended highlight, summary & details
            rdr2_card.locator("> details > summary").click()
            oldkrab = rdr2_card.locator('[data-mod-id="oldkrab_rdr2_dualsense"]')
            assert "easy-mod-recommended" in (oldkrab.get_attribute("class") or "")
            assert "⭐ Рекомендуем · курки и вибрация" in (oldkrab.text_content() or "")
            assert "Добавляет родные курки" in (oldkrab.text_content() or "")

            ps_icons = rdr2_card.locator('[data-mod-id="nexus_rdr2_ps_icons"]')
            assert "easy-mod-recommended" in (ps_icons.get_attribute("class") or "")
            assert "⭐ Рекомендуем в пару · иконки PS" in (ps_icons.text_content() or "")

            # Expand details.easy-mod-details on OldKrab + DSX alt
            oldkrab.locator("details.easy-mod-details summary").click()
            ok_details = oldkrab.locator("details.easy-mod-details")
            assert ok_details.locator("ul.easy-mod-bullets li").count() == 3
            review_txt = ok_details.locator(".easy-mod-review").text_content() or ""
            assert "Red Dead Online" in review_txt
            assert "USB-C" in (ok_details.text_content() or "")
            assert "RDR2 PlayStation Button Prompts" in (ok_details.text_content() or "")

            dsx_row = rdr2_card.locator('[data-mod-id="zyancalili_rdr2_dsx"]')
            dsx_row.locator("details.easy-mod-details summary").click()
            assert "Ultimate ASI Loader" in (dsx_row.text_content() or "")

            # Loader dependency separated inside collapsed .easy-loaders-drawer
            loaders = rdr2_card.locator("details.easy-loaders-drawer")
            assert loaders.count() == 1
            assert loaders.get_attribute("open") is None
            assert "Вспомогательные загрузчики (1)" in (loaders.text_content() or "")
            loaders.locator("> summary").click()
            assert loaders.locator('[data-mod-id="ultimate_asi_loader"]').is_visible()

            # Dark & Light WCAG >= 4.5:1 on expanded mod details + recommended card + loaders
            mod_wcag_targets = (
                '[data-mod-id="oldkrab_rdr2_dualsense"] .easy-mod-summary',
                '[data-mod-id="oldkrab_rdr2_dualsense"] details.easy-mod-details summary',
                '[data-mod-id="oldkrab_rdr2_dualsense"] .easy-mod-bullets li',
                '[data-mod-id="oldkrab_rdr2_dualsense"] .easy-mod-review',
                '[data-mod-id="oldkrab_rdr2_dualsense"] .easy-mod-meta',
                "details.easy-loaders-drawer > summary",
            )
            _assert_computed_wcag_contrast(page, mod_wcag_targets, "dark")
            page.click("#easy-theme-toggle")
            page.wait_for_timeout(120)
            assert page.get_attribute("html", "data-theme") == "light"
            _assert_computed_wcag_contrast(page, mod_wcag_targets, "light")

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()
