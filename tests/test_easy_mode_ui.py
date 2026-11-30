"""Simple («Простой») vs Pro UI Static CSP/WCAG/LOC & Live Headless Edge Playwright E2E Tests."""

from __future__ import annotations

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
import time
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Iterator
from html.parser import HTMLParser
from typing import Any

import pytest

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


class _EasyApiStub:
    """Isolated Playwright route stub for Track C1 /api/easy/* endpoints prior to merge."""

    def __init__(self) -> None:
        self.easy: dict[str, Any] = {
            "preset": "auto",
            "trigger_strength": 80,
            "haptics_strength": 75,
            "auto_profile_enabled": True,
            "chords_enabled": False,
        }
        self.dongle: dict[str, Any] = {
            "connection_kind": "none",
            "pico_detected": False,
            "bootsel_detected": False,
            "uf2_filename": "DS5Dongle.uf2",
            "uf2_sha256": "a" * 64,
        }
        self.conflicts: dict[str, Any] = {"status": "ok", "count": 0, "items": []}
        self.autostart_enabled: bool = False
        self.unknown_game_candidate: dict[str, Any] | None = None
        self.mod_suggestion: dict[str, Any] | None = None
        self.scan_dirs: list[dict[str, Any]] = []
        self.games: list[dict[str, Any]] = [
            {
                "game_id": "rdr2",
                "name": "Red Dead Redemption 2",
                "launcher": "steam",
                "exe_name": "RDR2.exe",
                "steam_app_id": 1174180,
                "passthrough_mode": "bridge_profile",
                "recommended_preset": "story",
                "steam_input_conflict": True,
                "mods": [
                    {
                        "id": "zyancalili_rdr2_dsx",
                        "name": "RDR2 DualSense Adaptive Triggers",
                        "tier": "tier1_auto",
                        "version": "1.2.0",
                        "perks": ["курки оружия", "хаптика выстрелов", "иконки PS"],
                        "installed": True,
                        "pinned_sha256": "b" * 64,
                        "page_url": "https://github.com/example/rdr2-dsx",
                    },
                    {
                        "id": "nexus_rdr2_ps_icons",
                        "name": "RDR2 PlayStation Prompts",
                        "tier": "tier2_nexus",
                        "version": "1.0.0",
                        "perks": ["иконки PS5"],
                        "installed": False,
                        "page_url": "https://www.nexusmods.com/reddeadredemption2/mods/660",
                    },
                ],
            }
        ]
        self.health_items: list[dict[str, Any]] = [
            {
                "mod_id": "zyancalili_rdr2_dsx",
                "game_id": "rdr2",
                "healthy": False,
                "missing_files_count": 1,
                "backup_intact": True,
                "yield_or_dsx_ready": True,
            }
        ]
        self.update_items: list[dict[str, Any]] = [
            {
                "mod_id": "zyancalili_rdr2_dsx",
                "current_version": "1.2.0",
                "latest_version": "1.3.0",
                "update_available": True,
            }
        ]
        self.simulate_disconnected: bool = False
        self.calls: list[tuple[str, str, Any]] = []

    def install(self, page: Any) -> None:
        def _fulfill(route: Any, data: Any, status: int = 200) -> None:
            route.fulfill(
                status=status,
                content_type="application/json",
                body=json.dumps({"ok": status < 400, "data": data}),
            )

        def _handle(route: Any) -> None:
            req = route.request
            method = str(req.method).upper()
            url = str(req.url)
            path = urllib.parse.urlparse(url).path
            body: Any = None
            if req.post_data:
                try:
                    body = json.loads(req.post_data)
                except Exception:
                    body = req.post_data
            self.calls.append((method, path, body))

            if path == "/api/easy/status" and method == "GET":
                _fulfill(
                    route,
                    {
                        "easy": self.easy,
                        "dongle": self.dongle,
                        "is_mock": True,
                        "connected": True,
                        "conflicts": self.conflicts,
                        "autostart_enabled": self.autostart_enabled,
                        "unknown_game_candidate": self.unknown_game_candidate,
                        "mod_suggestion": self.mod_suggestion,
                        "scan_dirs_count": len(self.scan_dirs),
                    },
                )
            elif path == "/api/easy/preset" and method == "POST":
                assert isinstance(body, dict)
                for k in ("trigger_strength", "haptics_strength"):
                    if k in body:
                        assert type(body[k]) is int, f"{k} must be strict int, got {body[k]!r}"
                        assert 0 <= body[k] <= 100
                self.easy.update(body)
                _fulfill(route, {"easy": self.easy})
            elif path == "/api/easy/feel-test" and method == "POST":
                _fulfill(route, {"fired": True})
            elif path == "/api/easy/autostart":
                if method == "POST" and isinstance(body, dict):
                    self.autostart_enabled = bool(body.get("enabled", False))
                _fulfill(route, {"enabled": self.autostart_enabled})
            elif path == "/api/easy/games/smart" and method == "GET":
                _fulfill(route, {"games": self.games, "scan_dirs_count": len(self.scan_dirs)})
            elif path == "/api/easy/learn-game" and method == "POST":
                self.unknown_game_candidate = None
                _fulfill(route, {"learned": True, **(body or {})})
            elif path == "/api/easy/dismiss-mod-hint" and method == "POST":
                self.mod_suggestion = None
                _fulfill(route, {"dismissed": True, **(body or {})})
            elif path == "/api/easy/scan-dirs":
                if method == "POST" and isinstance(body, dict):
                    p = str(body.get("path", "")).strip()
                    self.scan_dirs.append({"id": f"dir_{len(self.scan_dirs) + 1}", "label": p})
                elif method == "DELETE" and isinstance(body, dict):
                    target_id = body.get("id")
                    self.scan_dirs = [d for d in self.scan_dirs if d.get("id") != target_id]
                _fulfill(route, {"dirs": self.scan_dirs})
            elif path == "/api/mods/health" and method == "GET":
                _fulfill(route, {"items": self.health_items})
            elif path == "/api/mods/updates" and method == "GET":
                _fulfill(route, {"items": self.update_items})
            elif path == "/api/mods/smart-install" and method == "POST":
                mod_id = str((body or {}).get("mod_id", ""))
                for g in self.games:
                    for m in g.get("mods", []):
                        if m.get("id") == mod_id:
                            m["installed"] = True
                            m["healthy"] = True
                            m["update_available"] = False
                for h in self.health_items:
                    if h.get("mod_id") == mod_id:
                        h["healthy"] = True
                        h["missing_files_count"] = 0
                _fulfill(
                    route,
                    {
                        "mod_id": mod_id,
                        "status": "installed",
                        "direct_hid_yield_enabled": True,
                    },
                )
            elif path == "/api/mods/uninstall" and method == "POST":
                mod_id = str((body or {}).get("mod_id", ""))
                for g in self.games:
                    for m in g.get("mods", []):
                        if m.get("id") == mod_id:
                            m["installed"] = False
                _fulfill(route, {"uninstalled": True, "mod_id": mod_id})
            else:
                route.continue_()

        page.route("**/api/easy/**", _handle)
        page.route("**/api/mods/health", _handle)
        page.route("**/api/mods/updates", _handle)
        page.route("**/api/mods/smart-install", _handle)
        page.route("**/api/mods/uninstall", _handle)

        def _handle_ws(ws: Any) -> None:
            server = ws.connect_to_server()

            def _on_server_msg(msg: str | bytes) -> None:
                if self.simulate_disconnected and isinstance(msg, str):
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

            server.on_message(_on_server_msg)
            ws.on_message(lambda m: server.send(m))

        page.route_web_socket("**/ws", _handle_ws)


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
        "easy_theme.css": 620,
        "easy_games_ui.js": 560,
        "easy_ui.js": 660,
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


@pytest.mark.e2e
def test_easy_mode_default_fail_closed_theme_wcag_and_zero_reload_pro_switch() -> None:
    """Verify default Simple mode, corrupted storage/?mode fail-closed, WCAG themes, Pro switch."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_mock_server() as base_url, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            page = ctx.new_page()
            stub = _EasyApiStub()
            stub.install(page)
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

            wcag_targets = (
                "#easy-hero-card h2",
                "#easy-feel-card h2",
                "#easy-tile-auto strong",
                "#easy-btn-feel-test",
                "#easy-conflict-pill",
                "#easy-live-status",
                "#easy-mode-simple",
            )
            _assert_computed_wcag_contrast(page, wcag_targets, "dark")

            # Toggle Dark -> Light and verify WCAG >= 4.5:1 + localStorage persistence
            page.click("#easy-theme-toggle")
            page.wait_for_timeout(120)
            assert page.get_attribute("html", "data-theme") == "light"
            assert page.evaluate("() => localStorage.getItem('dsb_theme')") == "light"
            _assert_computed_wcag_contrast(page, wcag_targets, "light")

            # Zero-reload Simple -> Pro preserving all 9 Pro tabs -> back to Simple
            page.evaluate("() => { window.__noReloadSentinel = 'still-alive'; }")
            page.click("#easy-mode-pro")
            page.wait_for_timeout(150)
            assert page.get_attribute("html", "data-ui-mode") == "pro"
            assert page.evaluate("() => window.__noReloadSentinel") == "still-alive"
            assert not page.is_visible("#easy-root")
            assert page.is_visible(".tabs")
            for tab_id in (
                "overview", "triggers", "audio", "telemetry",
                "profiles", "mods", "dsx", "guide", "doctor",
            ):
                assert page.is_visible(f"#tab-btn-{tab_id}")
            page.click("#tab-btn-triggers")
            page.wait_for_timeout(80)
            assert page.get_attribute("#tab-btn-triggers", "aria-selected") == "true"

            page.click("#easy-mode-simple")
            page.wait_for_timeout(120)
            assert page.get_attribute("html", "data-ui-mode") == "simple"
            assert page.evaluate("() => window.__noReloadSentinel") == "still-alive"
            assert page.is_visible("#easy-root")

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()


@pytest.mark.e2e
def test_easy_mode_waiting_pico_3state_demo_svg_presets_and_recipe() -> None:
    """Verify Smart Waiting, 3-state Pico card, Demo live SVG, presets/sliders, conflicts, DSB1."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_mock_server() as base_url, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 840})
            page = ctx.new_page()
            stub = _EasyApiStub()
            stub.dongle = {
                "connection_kind": "pico_bootsel",
                "pico_detected": True,
                "bootsel_detected": True,
                "uf2_filename": "DS5Dongle.uf2",
                "uf2_sha256": "deadbeef" * 8,
            }
            stub.conflicts = {
                "status": "warn",
                "count": 2,
                "items": [
                    {
                        "code": "audio_hijack",
                        "level": "warn",
                        "title": "Аудио переключено на DualSense",
                        "summary": "Windows сменила устройство вывода по умолчанию.",
                        "action_uri": "ms-settings:sound",
                    },
                    {
                        "code": "steam_input",
                        "level": "warn",
                        "title": "Конфликт Steam Input",
                        "summary": "Отключите Steam Input для нативных курков.",
                        "steam_app_id": 1174180,
                    },
                ],
            }
            stub.install(page)
            errors = _attach_error_collectors(page)

            page.goto(base_url, wait_until="networkidle")
            page.wait_for_timeout(300)

            # 1. Conflicts pill & expandable details (ms-settings:sound + steam://)
            assert "Внимание (2)" in (page.text_content("#easy-conflict-pill") or "")
            assert not page.is_visible("#easy-conflict-drawer")
            page.click("#easy-conflict-pill")
            assert page.is_visible("#easy-conflict-drawer")
            drawer_text = page.text_content("#easy-conflict-list") or ""
            assert "ms-settings:sound" in drawer_text
            assert "steam://" in drawer_text

            # 2. Pico 2 W 3-state card transitions (pico_bootsel -> bluetooth -> usb_or_dongle)
            assert page.get_attribute("#easy-dongle-card", "data-dongle-state") == "pico_bootsel"
            assert page.is_visible("#easy-dongle-sha")
            assert "deadbeef" in (page.text_content("#easy-dongle-sha") or "")
            for next_kind in ("bluetooth", "usb_or_dongle"):
                stub.dongle["connection_kind"] = next_kind
                page.evaluate("() => window.DSB_EASY.refresh()")
                page.wait_for_timeout(150)
                assert page.get_attribute("#easy-dongle-card", "data-dongle-state") == next_kind
                assert not page.is_visible("#easy-dongle-sha")

            # 3. Smart Waiting when disconnected -> explicit Demo/Mock -> live SVG updates
            stub.simulate_disconnected = True
            page.wait_for_timeout(120)
            assert page.is_visible("#easy-waiting-box")
            assert page.is_visible("#easy-btn-demo-mock")
            page.click("#easy-btn-demo-mock")
            assert not page.is_visible("#easy-waiting-box")
            assert page.is_visible("#easy-demo-bar")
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
            assert svg_state["l2Stop"].startswith("S") and svg_state["r2Stop"].startswith("S")
            assert svg_state["croPressed"] is True and svg_state["r1Pressed"] is True

            # Live snapshot with Lightbar RGB + FEAT-04 decoded trigger feedback (atomic read)
            page.click("#easy-demo-exit")
            assert page.is_visible("#easy-waiting-box")
            stub.simulate_disconnected = False
            live_check: dict[str, Any] = page.evaluate("""() => {
                window.DSB_EASY.onSnapshot({
                    connected: true, is_mock: false,
                    input: { l2: 128, r2: 200, lx: 220, ly: 64, buttons_0: 0x80, buttons_1: 0 },
                    output: { lightbar_rgb: [255, 64, 16] },
                    trigger_feedback: {
                        left: { stop_location: 4, motor_status: 'resisting' },
                        right: { stop_location: 7, motor_status: 'weapon_wall' },
                    },
                    arbitration: { connection_mode: 'usb', active_game: 'DOOM' },
                });
                return {
                    lb: document.getElementById('easy-svg-lb-l').getAttribute('stroke'),
                    r2Stop: document.getElementById('easy-r2-stop').textContent,
                    tri: document.getElementById('easy-svg-btn-tri')
                        .classList.contains('btn-pressed'),
                };
            }""")
            assert live_check["lb"] == "#ff4010"
            assert live_check["r2Stop"] == "S7 · weapon_wall"
            assert live_check["tri"] is True

            # 4. Feel Mode tile (FPS) + sliders + Feel Test + Autostart + live DSB1 export/import
            page.click("#easy-tile-fps")
            page.wait_for_timeout(120)
            assert stub.easy["preset"] == "fps"
            assert page.get_attribute("#easy-tile-fps", "aria-pressed") == "true"

            page.fill("#easy-slider-triggers", "65")
            page.dispatch_event("#easy-slider-triggers", "input")
            page.fill("#easy-slider-haptics", "55")
            page.dispatch_event("#easy-slider-haptics", "input")
            page.wait_for_timeout(240)
            assert stub.easy["trigger_strength"] == 65
            assert stub.easy["haptics_strength"] == 55

            page.click("#easy-btn-feel-test")
            page.wait_for_timeout(120)
            assert any(p == "/api/easy/feel-test" for _, p, _ in stub.calls)

            page.check("#easy-chk-autostart")
            page.wait_for_timeout(120)
            assert stub.autostart_enabled is True

            # Real backend DSB1 export + paste/apply roundtrip + #recipe= hash import
            page.click("#easy-btn-recipe-copy")
            page.wait_for_timeout(180)
            code = page.input_value("#easy-recipe-input")
            assert code.startswith("DSB1:"), f"Expected DSB1 recipe code, got {code!r}"
            page.click("#easy-btn-recipe-paste")
            page.click("#easy-btn-recipe-apply")
            page.wait_for_timeout(180)

            page.goto(f"{base_url}/#recipe={code}", wait_until="networkidle")
            page.wait_for_timeout(200)
            assert page.is_visible("#easy-hash-recipe-banner")
            page.click("#easy-btn-apply-hash-recipe")
            page.wait_for_timeout(180)
            assert not page.is_visible("#easy-hash-recipe-banner")

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()


@pytest.mark.e2e
def test_easy_mode_couch_mode_forced_off_guide_and_focus_gate() -> None:
    """Verify Couch Mode (P10/P11) is strictly OFF by default, opens guide, blocks unfocused nav."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_mock_server() as base_url, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            page = ctx.new_page()
            stub = _EasyApiStub()
            stub.install(page)
            errors = _attach_error_collectors(page)

            page.goto(base_url, wait_until="networkidle")
            page.wait_for_timeout(250)

            # Forced OFF by default
            assert "выкл" in (page.text_content("#easy-btn-couch") or "")
            assert not page.is_visible("#easy-couch-panel")
            st0: dict[str, Any] = page.evaluate("() => window.DSB_EASY.getState()")
            assert st0["chordsEnabled"] is False
            assert st0["couchNavEnabled"] is False
            assert st0["gpFocusId"] is None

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

            # Opt-in to P10 chords -> posts chords_enabled=True
            page.check("#easy-chk-couch-chords")
            page.wait_for_timeout(120)
            assert stub.easy["chords_enabled"] is True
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


@pytest.mark.e2e
def test_easy_mode_games_hub_unknown_mod_offer_folders_and_nexus_drop() -> None:
    """Verify Unknown Game learning, Mod Offer banner, Custom Folders, Mod drawer & Nexus ZIP."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_mock_server() as base_url, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            page = ctx.new_page()
            stub = _EasyApiStub()
            stub.unknown_game_candidate = {
                "exe_name": "IndieRacer.exe",
                "window_title": "Indie Racer",
                "elapsed_s": 9.5,
            }
            stub.mod_suggestion = {
                "game_id": "rdr2",
                "game_title": "Red Dead Redemption 2",
                "mod_id": "zyancalili_rdr2_dsx",
                "mod_name": "RDR2 DualSense Adaptive Triggers",
                "tier": "tier1_auto",
                "perks": ["курки оружия", "хаптика выстрелов", "иконки PS"],
            }
            stub.install(page)
            errors = _attach_error_collectors(page)

            page.goto(base_url, wait_until="networkidle")
            page.wait_for_timeout(300)

            # 1. Unknown Game 1-click learning banner
            assert page.is_visible("#easy-unknown-game-banner")
            assert "IndieRacer.exe" in (page.text_content("#easy-unknown-exe") or "")
            page.click('#easy-unknown-game-banner button[data-learn-choice="race"]')
            page.wait_for_timeout(150)
            assert not page.is_visible("#easy-unknown-game-banner")
            assert any(
                p == "/api/easy/learn-game"
                and isinstance(b, dict)
                and b.get("exe_name") == "IndieRacer.exe"
                and b.get("choice") == "race"
                for _, p, b in stub.calls
            )

            # 2. Proactive Mod Offer banner + perks + dismiss
            assert page.is_visible("#easy-mod-offer-banner")
            assert "Доступен DualSense-мод" in (page.text_content("#easy-offer-title") or "")
            assert "курки оружия" in (page.text_content("#easy-offer-perks") or "")
            page.click("#easy-btn-offer-dismiss")
            page.wait_for_timeout(150)
            assert not page.is_visible("#easy-mod-offer-banner")
            assert any(p == "/api/easy/dismiss-mod-hint" for _, p, _ in stub.calls)

            # 3. Custom Local Game Folders drawer (add + remove)
            page.click("#easy-btn-scan-dirs")
            assert page.is_visible("#easy-scan-dirs-drawer")
            page.fill("#easy-scan-dir-input", "D:\\PortableGames")
            page.click("#easy-btn-scan-dir-add")
            page.wait_for_timeout(150)
            assert "D:\\PortableGames" in (page.text_content("#easy-scan-dirs-list") or "")
            page.click("#easy-scan-dirs-list button")
            page.wait_for_timeout(150)
            assert "D:\\PortableGames" not in (page.text_content("#easy-scan-dirs-list") or "")

            # 4. Smart Game Card + inline Mod Drawer (patch health, update, rollback, ctl chip)
            game_txt = page.text_content("#easy-games-list") or ""
            assert "Red Dead Redemption 2" in game_txt
            assert "Есть DualSense-мод" in game_txt
            ctl_sel = '#easy-games-list button[data-ctl-cmd*="ctl easy preset"]'
            assert page.locator(ctl_sel).count() >= 1
            page.click("#easy-games-list details summary")
            page.wait_for_timeout(80)
            drawer_txt = page.text_content("#easy-games-list details") or ""
            assert "После патча пропало: 1" in drawer_txt
            assert "SHA-256 ✓" in drawer_txt
            page.click('#easy-games-list details button:has-text("Обновить")')
            page.wait_for_timeout(150)
            assert any(p == "/api/mods/smart-install" for _, p, _ in stub.calls)

            # 5. NexusMods Dropzone auto-ID matching + live /api/mods/upload-zip upload!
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
            page.wait_for_timeout(250)
            nexus_status = page.text_content("#easy-nexus-status") or ""
            assert "nexus_rdr2_ps_icons" in nexus_status, f"Unexpected nexus status: {nexus_status}"
            assert "SHA-256" in nexus_status

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()
