"""Feature Wave 2 UI Hard-Oracle Tests: CSP, WCAG 2.2 AA Contrast, Endpoint Parity & Live HTTP."""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import re
import shutil
import subprocess
from collections.abc import AsyncIterator
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"

OBSIDIAN_SURFACES: dict[str, tuple[int, int, int]] = {
    "#0b1120": (0x0B, 0x11, 0x20),
    "#0f172a": (0x0F, 0x17, 0x2A),
    "#11192c": (0x11, 0x19, 0x2C),
    "#162038": (0x16, 0x20, 0x38),
    "#070c18": (0x07, 0x0C, 0x18),
}

FW2_POWER_DECK_ENDPOINTS: tuple[str, ...] = (
    "/api/hardware-deck",
    "/api/hardware-deck/config",
    "/api/hardware-deck/action",
    "/api/power-guardian",
    "/api/power-guardian/config",
    "/api/power-guardian/disconnect-bt",
    "/api/led-effects/config",
)

FW2_HEALTH_LAB_ENDPOINTS: tuple[str, ...] = (
    "/api/health-lab/summary",
    "/api/health-lab/reset",
    "/api/health-lab/actuator-bench",
    "/api/health-lab/passport",
    "/api/dsu/status",
    "/api/dsu/start",
    "/api/dsu/stop",
)

FW2_SNAPSHOT_KEYS: tuple[str, ...] = (
    "hardware_deck",
    "power_guardian",
    "led_effects",
    "health_lab",
    "dsu",
)


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    cleaned = hex_color.strip().lstrip("#")
    assert len(cleaned) == 6, f"Expected 6-digit hex color, got {hex_color!r}"
    return (int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16))


def _parse_rgba(expr: str) -> tuple[int, int, int, float]:
    match = re.fullmatch(
        r"rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9]*\.?[0-9]+)\s*\)",
        expr.strip(),
    )
    assert match is not None, f"Could not parse rgba(): {expr!r}"
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
        float(match.group(4)),
    )


def _composite_rgba(
    fg: tuple[int, int, int, float], bg: tuple[int, int, int]
) -> tuple[int, int, int]:
    r, g, b, a = fg
    return (
        round(r * a + bg[0] * (1.0 - a)),
        round(g * a + bg[1] * (1.0 - a)),
        round(b * a + bg[2] * (1.0 - a)),
    )


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    def _lin(channel: int) -> float:
        s = channel / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(rgb[0]) + 0.7152 * _lin(rgb[1]) + 0.0722 * _lin(rgb[2])


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _extract_fw2_css_section(css_text: str) -> str:
    marker = "/* Feature Wave 2 — Obsidian-Cobalt"
    idx = css_text.find(marker)
    assert idx != -1, f"Missing FW2 CSS marker {marker!r} in theme_polish.css"
    return css_text[idx:]


@pytest.mark.unit
def test_fw2_node_syntax_line_caps_and_flat_packaging() -> None:
    """Verify node --check on ALL JS files, strict line budgets, and flat static packaging."""
    subdirs = [p for p in STATIC_DIR.iterdir() if p.is_dir()]
    assert not subdirs, f"Subdirectories inside web/static/ break PyInstaller: {subdirs}"

    power_js = STATIC_DIR / "power_deck_ui.js"
    health_js = STATIC_DIR / "health_lab.js"
    assert power_js.is_file(), "Missing src/dualsense_bridge/web/static/power_deck_ui.js"
    assert health_js.is_file(), "Missing src/dualsense_bridge/web/static/health_lab.js"

    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable not found on PATH"
    js_files = sorted(STATIC_DIR.glob("*.js"))
    assert {p.name for p in js_files} >= {"power_deck_ui.js", "health_lab.js", "app.js"}
    for js_path in js_files:
        proc = subprocess.run(  # noqa: S603
            [node_exe, "--check", str(js_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed for {js_path.name}: {proc.stderr}"

    strict_caps = {
        "power_deck_ui.js": 480,
        "health_lab.js": 480,
        "theme_polish.css": 680,
        "index.html": 795,
        "app.js": 798,
    }
    for asset in sorted(STATIC_DIR.iterdir()):
        if asset.suffix.lower() not in {".html", ".css", ".js"}:
            continue
        cap = strict_caps.get(asset.name, 800)
        lines = len(asset.read_text(encoding="utf-8").splitlines())
        assert lines < cap, f"{asset.name} has {lines} lines (must be < {cap})"


@pytest.mark.unit
def test_fw2_strict_csp_xss_and_zero_pii_hygiene() -> None:
    """Enforce zero .style.*, zero XSS sinks, zero inline handlers, zero CSS url(), zero PII."""
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    polish_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    power_js = (STATIC_DIR / "power_deck_ui.js").read_text(encoding="utf-8")
    health_js = (STATIC_DIR / "health_lab.js").read_text(encoding="utf-8")
    this_test = pathlib.Path(__file__).read_text(encoding="utf-8")

    # HTML script inclusion + zero inline script/style/event handlers
    assert '<script src="/static/power_deck_ui.js" defer></script>' in index_html
    assert '<script src="/static/health_lab.js" defer></script>' in index_html
    assert not re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", index_html, flags=re.IGNORECASE)
    assert not re.search(r"<style\b|\bstyle\s*=|\bon[a-z]+\s*=", index_html, flags=re.IGNORECASE)

    # CSS zero url(), zero @import, zero backdrop-filter on .card/.list-item
    assert not re.search(r"url\s*\(", polish_css, flags=re.IGNORECASE)
    assert "@import" not in polish_css.lower()
    assert "javascript:" not in polish_css.lower()
    for block in re.findall(r"(?:\.card|\.list-item|\.fw2-card)\s*\{[^}]*\}", polish_css):
        assert "backdrop-filter" not in block

    # JS zero inline-style mutation or XSS sinks
    forbidden_js = (
        (r"\.style\.", ".style.*"),
        (r"\.style\[", ".style[...]"),
        (r"""setAttribute\(\s*['"]style['"]""", 'setAttribute("style", ...)'),
        (r"\binnerHTML\b", "innerHTML"),
        (r"\bouterHTML\b", "outerHTML"),
        (r"\binsertAdjacentHTML\b", "insertAdjacentHTML"),
        (r"\bdocument\.write\b", "document.write"),
        (r"\beval\s*\(", "eval("),
        (r"\bnew\s+Function\b", "new Function"),
        (r"javascript:", "javascript:"),
    )
    for name, src in (("power_deck_ui.js", power_js), ("health_lab.js", health_js)):
        for pat, label in forbidden_js:
            assert not re.search(pat, src), f"Forbidden {label} in {name}"
        assert "SendInput" not in src or "Zero-SendInput" in src

    # Zero PII across all 5 exclusive files (user home paths, real MACs, real serial assignments)
    users_path_re = re.compile(r"(?i)[A-Z]:" + r"\\" + r"Users" + r"\\")
    mac_re = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
    serial_re = re.compile(r"(?i)\bserial(?:_number)?\s*[:=]\s*['\"]?[A-Z0-9]{8,}")
    for name, content in (
        ("power_deck_ui.js", power_js),
        ("health_lab.js", health_js),
        ("theme_polish.css", polish_css),
        ("index.html", index_html),
        ("test_fw2_ui_static.py", this_test),
    ):
        assert not users_path_re.search(content), f"Local user path PII token in {name}"
        assert not mac_re.search(content), f"Hardware MAC PII token in {name}"
        assert not serial_re.search(content), f"Hardware serial PII token in {name}"


@pytest.mark.unit
def test_fw2_rest_endpoint_snapshot_and_dom_contract_parity() -> None:
    """Verify all 14 pinned FW2 REST endpoints, 5 snapshot keys, dirty guards, and port 3240."""
    power_js = (STATIC_DIR / "power_deck_ui.js").read_text(encoding="utf-8")
    health_js = (STATIC_DIR / "health_lab.js").read_text(encoding="utf-8")
    combined = power_js + "\n" + health_js

    for endpoint in FW2_POWER_DECK_ENDPOINTS:
        assert f'"{endpoint}"' in power_js, f"Missing endpoint {endpoint} in power_deck_ui.js"
    for endpoint in FW2_HEALTH_LAB_ENDPOINTS:
        assert f'"{endpoint}"' in health_js, f"Missing endpoint {endpoint} in health_lab.js"

    for snap_key in FW2_SNAPSHOT_KEYS:
        assert f".{snap_key}" in combined, f"Missing snapshot key {snap_key}"

    # Both modules subscribe to dsb:snapshot and check window.DSB.lastSnapshot
    for name, src in (("power_deck_ui.js", power_js), ("health_lab.js", health_js)):
        assert 'addEventListener("dsb:snapshot"' in src, f"Missing dsb:snapshot in {name}"
        assert "window.DSB.lastSnapshot" in src, f"Missing lastSnapshot hydration in {name}"
        assert "window.DSB.apiJson" in src, f"Missing window.DSB.apiJson in {name}"
        assert "window.DSB.safeButtonAction" in src, f"Missing safeButtonAction in {name}"

    # Key F3/F4/F5/F6 invariants
    for action in ("toggle_mic_mute", "toggle_master_mute", "volume_down", "volume_up"):
        assert f'"{action}"' in power_js
    for led_mode in ("static", "battery", "charging_pulse", "audio_reactive"):
        assert f'"{led_mode}"' in power_js
    assert 'id: "deck-vol-meter"' in power_js
    assert 'id: "led-preview-chip"' in power_js
    assert "IOCTL_BTH_DISCONNECT_DEVICE" in power_js
    assert "deckGuard" in power_js and "ecoGuard" in power_js and "ledGuard" in power_js
    assert "editGen" in power_js and "inFlight" in power_js and "guardedPost" in power_js

    for step in ("off", "l2_soft", "r2_soft", "both_medium", "rumble_left", "rumble_right"):
        assert f'"{step}"' in health_js
    assert 'id: "health-stick-canvas"' in health_js
    assert "window.DSB.syncCanvasDpr" in health_js
    assert 'addEventListener("dsb:tab-change"' in health_js
    assert 'id: "dsu-port-input"' in health_js
    assert "3240" in health_js and "RuDesktop" in health_js
    assert "URL.createObjectURL" in health_js and "URL.revokeObjectURL" in health_js
    assert "dualsense-health-passport.json" in health_js

    # Every created button explicitly sets type: "button"
    for name, src in (("power_deck_ui.js", power_js), ("health_lab.js", health_js)):
        for match in re.finditer(r'el\(\s*"button"\s*,\s*\{([^}]*)\}', src):
            assert 'type: "button"' in match.group(1), (
                f"Button missing type: 'button' in {name}: {match.group(0)}"
            )


@pytest.mark.unit
def test_fw2_wcag22_programmatic_contrast_and_accessibility() -> None:
    """Verify WCAG 2.2 AA contrast (>=4.5:1 text, >=3.0:1 UI borders) on Obsidian-Cobalt."""
    polish_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    health_js = (STATIC_DIR / "health_lab.js").read_text(encoding="utf-8")
    fw2_css = _extract_fw2_css_section(polish_css)

    # Reduced motion and forced-colors coverage for FW2 styles
    assert "@media (forced-colors: active)" in fw2_css
    assert "@media (prefers-reduced-motion: reduce)" in fw2_css
    assert ".fw2-edge-pill" in fw2_css and "transition: none !important;" in fw2_css

    # Live status regions, fail-closed DSB guard, ARIA attributes & zero spam on high-rate counters
    power_js = (STATIC_DIR / "power_deck_ui.js").read_text(encoding="utf-8")
    assert 'role: "status"' in power_js and '"aria-live": "polite"' in power_js
    assert 'role: "status"' in health_js and '"aria-live": "polite"' in health_js
    assert 'id: "eco-pill-idle", className: "badge badge-info", role: "timer"' in power_js
    assert "if (!window.DSB) return;" in power_js and "if (!window.DSB) return;" in health_js
    assert "aria-valuetext" in power_js
    assert "aria-invalid" in power_js and "aria-invalid" in health_js
    assert '"aria-describedby": "dsu-port-warn"' in health_js
    led_meta_match = re.search(r'\{[^}]*id:\s*"led-emit-meta"[^}]*\}', power_js)
    assert led_meta_match is not None, "Missing #led-emit-meta node"
    assert "aria-live" not in led_meta_match.group(0)
    assert 'role: "status"' not in led_meta_match.group(0)

    # Health Lab canvas labels must use accessible #94a3b8 and never #64748b
    assert "#94a3b8" in health_js and "#64748b" not in health_js
    for surf_name, surf_rgb in OBSIDIAN_SURFACES.items():
        assert _contrast_ratio(_hex_to_rgb("#94a3b8"), surf_rgb) >= 4.5, (
            f"Canvas #94a3b8 fails 4.5:1 on {surf_name}"
        )

    # Health Lab outer 1.0 unit reference circle stroke (>= 3.0:1 SC 1.4.11 on canvas backgrounds)
    ring_match = re.search(r'ring\(\s*r\s*,\s*"(rgba\([^)]+\))"', health_js)
    assert ring_match is not None, "Missing outer unit ring(r, 'rgba(...)') in health_lab.js"
    ring_rgba = _parse_rgba(ring_match.group(1))
    for surf_name in ("#0b1120", "#070c18"):
        surf_rgb = OBSIDIAN_SURFACES[surf_name]
        comp_ring = _composite_rgba(ring_rgba, surf_rgb)
        ratio = _contrast_ratio(comp_ring, surf_rgb)
        assert ratio >= 3.0, f"Canvas outer ring contrast {ratio:.2f}:1 < 3.0:1 on {surf_name}"

    # Programmatically audit ALL hex text colors declared in FW2 CSS rules against all 5 surfaces
    text_colors = sorted(set(re.findall(r"(?<![a-z-])color\s*:\s*(#[0-9a-fA-F]{6})", fw2_css)))
    assert len(text_colors) >= 8, f"Expected FW2 text color tokens, found {text_colors}"
    for hex_col in text_colors:
        fg = _hex_to_rgb(hex_col)
        for surf_name, surf_rgb in OBSIDIAN_SURFACES.items():
            ratio = _contrast_ratio(fg, surf_rgb)
            assert ratio >= 4.5, (
                f"FW2 text color {hex_col} contrast {ratio:.2f}:1 < 4.5:1 on {surf_name}"
            )

    # Parse .fw2-edge-pill[data-state="active"] directly from fw2_css (no hardcoded literals)
    active_pill_match = re.search(
        r'\.fw2-edge-pill\[data-state="active"\]\s*\{([^}]*)\}', fw2_css, flags=re.DOTALL
    )
    assert active_pill_match is not None, "Missing .fw2-edge-pill[data-state='active'] rule"
    pill_body = active_pill_match.group(1)
    bg_m = re.search(r"background\s*:\s*(rgba\([^)]+\))", pill_body)
    fg_m = re.search(r"(?<![a-z-])color\s*:\s*(#[0-9a-fA-F]{6})", pill_body)
    bd_m = re.search(r"border-color\s*:\s*(#[0-9a-fA-F]{6})", pill_body)
    assert bg_m and fg_m and bd_m, f"Incomplete active Edge pill CSS tokens: {pill_body!r}"
    active_bg = _parse_rgba(bg_m.group(1))
    active_fg = _hex_to_rgb(fg_m.group(1))
    active_bd = _hex_to_rgb(bd_m.group(1))
    for surf_name, surf_rgb in OBSIDIAN_SURFACES.items():
        comp_bg = _composite_rgba(active_bg, surf_rgb)
        assert _contrast_ratio(active_fg, comp_bg) >= 4.5, (
            f"Active Edge pill text contrast < 4.5:1 on {surf_name}"
        )
        assert _contrast_ratio(active_bd, comp_bg) >= 3.0, (
            f"Active Edge pill border contrast < 3.0:1 on {surf_name}"
        )

    # Audit #btn-health-* text (>=4.5:1) & border (>=3.0:1) against .btn-secondary top #1d2b45
    btn_secondary_top = _hex_to_rgb("#1d2b45")
    health_btn_blocks = re.findall(r"(#btn-health-[^{]+)\{([^}]*)\}", fw2_css, flags=re.DOTALL)
    assert len(health_btn_blocks) >= 5, (
        f"Expected #btn-health-* rules, found {len(health_btn_blocks)}"
    )
    for sel, body in health_btn_blocks:
        c_m = re.search(r"(?<![a-z-])color\s*:\s*(#[0-9a-fA-F]{6})", body)
        b_m = re.search(r"border-color\s*:\s*(#[0-9a-fA-F]{6})", body)
        assert c_m and b_m, f"Missing color/border-color on {sel.strip()}"
        assert _contrast_ratio(_hex_to_rgb(c_m.group(1)), btn_secondary_top) >= 4.5
        assert _contrast_ratio(_hex_to_rgb(b_m.group(1)), btn_secondary_top) >= 3.0

    # Programmatically audit ALL hex border colors declared in FW2 CSS rules (>= 3.0:1 SC 1.4.11)
    border_colors = sorted(set(re.findall(r"border(?:-color)?\s*:[^;]*(#[0-9a-fA-F]{6})", fw2_css)))
    assert len(border_colors) >= 8, f"Expected FW2 border color tokens, found {border_colors}"
    for hex_col in border_colors:
        fg = _hex_to_rgb(hex_col)
        for surf_name, surf_rgb in OBSIDIAN_SURFACES.items():
            ratio = _contrast_ratio(fg, surf_rgb)
            assert ratio >= 3.0, (
                f"FW2 border color {hex_col} contrast {ratio:.2f}:1 < 3.0:1 on {surf_name}"
            )


@contextlib.asynccontextmanager
async def _open_fw2_ui_server(tmp_path: pathlib.Path) -> AsyncIterator[TestClient[Any, Any]]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "profiles", os_build=22631)
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "mods")
    inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")
    app = create_web_app(engine, None, mod_catalog=cat, mod_downloader=dl, mod_installer=inst)
    async with TestClient(TestServer(app)) as client:
        try:
            yield client
        finally:
            await engine.stop()


def _assert_strict_csp_headers(headers: Any) -> None:
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "no-referrer"
    csp = headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "unsafe-inline" not in csp.lower()
    assert "unsafe-eval" not in csp.lower()


@pytest.mark.e2e
def test_fw2_live_http_serves_assets_with_strict_csp(tmp_path: pathlib.Path) -> None:
    """Verify /, /static/power_deck_ui.js, /static/health_lab.js, and theme_polish.css over HTTP."""

    async def _run() -> None:
        async with _open_fw2_ui_server(tmp_path) as client:
            r_idx = await client.get("/")
            assert r_idx.status == 200
            _assert_strict_csp_headers(r_idx.headers)
            html = await r_idx.text()
            assert "/static/power_deck_ui.js" in html
            assert "/static/health_lab.js" in html

            for path, expected_ct, marker in (
                ("/static/power_deck_ui.js", "javascript", "/api/hardware-deck/config"),
                ("/static/health_lab.js", "javascript", "/api/health-lab/passport"),
                ("/static/theme_polish.css", "text/css", ".fw2-health-canvas"),
            ):
                resp = await client.get(path)
                assert resp.status == 200, f"GET {path} returned {resp.status}"
                _assert_strict_csp_headers(resp.headers)
                assert expected_ct in (resp.headers.get("Content-Type") or "").lower()
                body = await resp.text()
                assert marker in body

    asyncio.run(_run())
