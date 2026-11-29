"""Feature Wave 3 UI Hard-Oracle Tests: CSP, WCAG 2.2 AA Contrast, Node DOM Races & Live HTTP."""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import re
import shutil
import subprocess
from collections.abc import AsyncIterator
from html.parser import HTMLParser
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

FW3_ENDPOINTS: tuple[str, ...] = (
    "/api/controllers",
    "/api/controllers/scan",
    "/api/controllers/active-slot",
    "/api/controllers/slot-profile",
    "/api/profiles",
    "/api/audio/processes",
    "/api/audio/process-loopback",
    "/api/audio/haptics",
    "/api/trigger-detents",
    "/api/trigger-detents/config",
    "/api/wiretap/events",
    "/api/wiretap/config",
    "/api/wiretap/clear",
)

FW3_SNAPSHOT_KEYS: tuple[str, ...] = (
    "multi_pad",
    "process_loopback",
    "trigger_detents",
    "wiretap",
)

EXPECTED_JS_FILES: frozenset[str] = frozenset(
    {
        "app.js",
        "catalog_ui.js",
        "features_ui.js",
        "health_lab.js",
        "overlay.js",
        "panels.js",
        "power_deck_ui.js",
        "pro_lab_ui.js",
        "trigger_canvas.js",
        "visual_fx.js",
    }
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


def _extract_fw3_css_section(css_text: str) -> str:
    marker = "/* Feature Wave 3 — Obsidian-Cobalt Pro Lab UI */"
    idx = css_text.find(marker)
    assert idx != -1, f"Missing FW3 CSS marker {marker!r} in theme_polish.css"
    return css_text[idx:]


def _extract_css_block(css_text: str, selector_regex: str) -> str:
    match = re.search(rf"{selector_regex}\s*\{{([^}}]*)\}}", css_text, flags=re.DOTALL)
    assert match is not None, f"Missing CSS rule matching {selector_regex!r}"
    return match.group(1)


class _HtmlIdExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        del tag
        for k, v in attrs:
            if k.lower() == "id" and v:
                self.ids.add(v)


def _extract_declared_js_ids(src: str) -> set[str]:
    declared: set[str] = set()
    declared.update(re.findall(r'\bid\s*:\s*"([a-zA-Z0-9_-]+)"', src))
    declared.update(re.findall(r'makeSelect\(\s*"([a-zA-Z0-9_-]+)"', src))
    for match in re.finditer(r'makeSlider\(\s*"([a-zA-Z0-9_-]+)"\s*,\s*"([a-zA-Z0-9_-]+)"', src):
        declared.add(match.group(1))
        declared.add(match.group(2))
    return declared


def _extract_js_dom_lookups(src: str) -> set[str]:
    refs: set[str] = set()
    refs.update(re.findall(r'\$\(\s*"([a-zA-Z0-9_-]+)"\s*\)', src))
    refs.update(re.findall(r'getElementById\(\s*"([a-zA-Z0-9_-]+)"\s*\)', src))
    refs.update(re.findall(r'querySelector\(\s*[\'"]#([a-zA-Z0-9_-]+)[\'"]\s*\)', src))
    return refs


@pytest.mark.unit
def test_fw3_node_syntax_line_caps_and_flat_packaging() -> None:
    """Verify flat packaging, node --check on ALL 10 JS files, and strict line budgets."""
    subdirs = [p for p in STATIC_DIR.iterdir() if p.is_dir()]
    assert not subdirs, f"Subdirectories inside web/static/ break PyInstaller: {subdirs}"

    pro_js = STATIC_DIR / "pro_lab_ui.js"
    assert pro_js.is_file(), "Missing src/dualsense_bridge/web/static/pro_lab_ui.js"

    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable not found on PATH"
    js_files = sorted(STATIC_DIR.glob("*.js"))
    assert len(js_files) >= 10, f"Expected >= 10 JS files, found {len(js_files)}"
    assert EXPECTED_JS_FILES.issubset({p.name for p in js_files}), (
        f"Missing JS assets: {sorted(EXPECTED_JS_FILES - {p.name for p in js_files})}"
    )
    for js_path in js_files:
        proc = subprocess.run(  # noqa: S603
            [node_exe, "--check", str(js_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed for {js_path.name}: {proc.stderr}"

    strict_caps = {
        "pro_lab_ui.js": 560,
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
def test_fw3_strict_csp_xss_polling_and_zero_pii_hygiene() -> None:
    """Enforce zero .style.*, zero XSS sinks, zero setInterval, zero backdrop-filter, zero PII."""
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    polish_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    fw3_css = _extract_fw3_css_section(polish_css)
    pro_js = (STATIC_DIR / "pro_lab_ui.js").read_text(encoding="utf-8")
    this_test = pathlib.Path(__file__).read_text(encoding="utf-8")

    # HTML script tag + zero inline script/style/event handlers
    assert '<script src="/static/pro_lab_ui.js" defer></script>' in index_html
    assert not re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", index_html, flags=re.IGNORECASE)
    assert not re.search(r"<style\b|\bstyle\s*=|\bon[a-z]+\s*=", index_html, flags=re.IGNORECASE)

    # CSS zero url(), zero @import, zero javascript:, zero backdrop-filter anywhere in FW3 CSS
    assert not re.search(r"url\s*\(", polish_css, flags=re.IGNORECASE)
    assert "@import" not in polish_css.lower()
    assert "javascript:" not in polish_css.lower()
    assert "backdrop-filter" not in fw3_css.lower(), "backdrop-filter forbidden in FW3 CSS section"
    for block in re.findall(
        r"(?:\.card|\.list-item|\.fw2-card|\.fw3-card|\.fw3-wt-item)\s*\{[^}]*\}", polish_css
    ):
        assert "backdrop-filter" not in block, f"backdrop-filter forbidden in {block!r}"

    # JS zero inline-style mutation, XSS sinks, or setInterval polling storm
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
        (r"\bsetInterval\s*\(", "setInterval("),
    )
    for pat, label in forbidden_js:
        assert not re.search(pat, pro_js), f"Forbidden {label} in pro_lab_ui.js"

    # Zero PII across all 4 exclusive files
    users_path_re = re.compile(r"(?i)[A-Z]:" + r"\\" + r"Users" + r"\\")
    mac_re = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
    serial_re = re.compile(r"(?i)\bserial(?:_number)?\s*[:=]\s*['\"]?[A-Z0-9]{8,}")
    for name, content in (
        ("pro_lab_ui.js", pro_js),
        ("theme_polish.css", polish_css),
        ("index.html", index_html),
        ("test_fw3_ui_static.py", this_test),
    ):
        assert not users_path_re.search(content), f"Local user path PII token in {name}"
        assert not mac_re.search(content), f"Hardware MAC PII token in {name}"
        assert not serial_re.search(content), f"Hardware serial PII token in {name}"


@pytest.mark.unit
def test_fw3_rest_endpoint_snapshot_dom_id_and_guard_parity() -> None:
    """Verify all 13 endpoints, 4 snapshot keys, DOM-ID compatibility, guards, and button types."""
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    pro_js = (STATIC_DIR / "pro_lab_ui.js").read_text(encoding="utf-8")

    for endpoint in FW3_ENDPOINTS:
        assert f'"{endpoint}"' in pro_js, f"Missing endpoint {endpoint} in pro_lab_ui.js"

    for snap_key in FW3_SNAPSHOT_KEYS:
        assert f".{snap_key}" in pro_js, f"Missing snapshot key .{snap_key} in pro_lab_ui.js"

    required_tokens = (
        "if (!window.DSB) return;",
        'addEventListener("dsb:snapshot"',
        'addEventListener("dsb:tab-change"',
        'addEventListener("dsb:profiles-loaded"',
        "window.DSB.lastSnapshot",
        "window.DSB.apiJson",
        "window.DSB.safeButtonAction",
        "window.DSB.shouldKeepDisabled",
        "window.DSB.syncRangeFill",
        "window.DSB.syncAllRangeFills",
        "haptics_config",
        "haptics_mode",
        "center_duck_strength",
        "transient_boost",
        "bt_bandwidth_warning",
        "bt_bandwidth_advisory",
        "player_led_mask",
        "left_clicks",
        "right_clicks",
        "detent_positions",
        "fire_on_release",
        "latest_seq",
        "buffered_count",
        "dropped_total",
        "isValidNum",
        "unwrap",
        "makeGuard",
        "editGen",
        "inFlight",
        "guardedPost",
        "wtFetchGen",
        "wtErrCount",
        "pendingProfiles",
        "pendingProcState",
        'makeSlider("fw3-det-str", "lbl-fw3-det-str", "Сила импульса (Strength)", 0.05, 1.0,',
        'makeSlider("fw3-det-hz", "lbl-fw3-det-hz", "Частота импульса (Pulse Hz)", 60, 320,',
    )
    for token in required_tokens:
        assert token in pro_js, f"Missing required contract token {token!r} in pro_lab_ui.js"

    # Every created <button> explicitly specifies type: "button"
    button_matches = list(
        re.finditer(r'el\(\s*"button"\s*,\s*\{([^}]*)\}', pro_js, flags=re.DOTALL)
    )
    assert len(button_matches) >= 8, (
        f"Expected >= 8 buttons in pro_lab_ui.js, found {len(button_matches)}"
    )
    for match in button_matches:
        assert 'type: "button"' in match.group(1), (
            f"Button missing type: 'button' in pro_lab_ui.js: {match.group(0)}"
        )

    # DOM-ID cross-reference integrity matching test_w3_ui_static.py rules
    parser = _HtmlIdExtractor()
    parser.feed(index_html)
    parser.close()
    known_ids = parser.ids | _extract_declared_js_ids(pro_js)
    lookups = _extract_js_dom_lookups(pro_js)
    assert lookups, "Expected DOM ID lookups in pro_lab_ui.js"
    missing = sorted(lookups - known_ids)
    assert not missing, f"Dangling DOM ID lookups in pro_lab_ui.js: {missing}"

    # Every created form control ID has an explicit <label for="..."> (or makeSlider wrapper)
    control_ids = (
        "fw3-mp-profile",
        "fw3-pl-proc",
        "fw3-pl-tree",
        "fw3-t2-mode",
        "fw3-t2-duck",
        "fw3-t2-boost",
        "fw3-det-enabled",
        "fw3-det-preset",
        "fw3-det-str",
        "fw3-det-hz",
        "fw3-det-release",
        "fw3-wt-enabled",
        "fw3-wt-channel",
    )
    slider_ids = {"fw3-t2-duck", "fw3-t2-boost", "fw3-det-str", "fw3-det-hz"}
    for cid in control_ids:
        if cid in slider_ids:
            assert f'makeSlider("{cid}"' in pro_js, f"Missing makeSlider for {cid}"
        else:
            assert f'for: "{cid}"' in pro_js, f"Missing <label for={cid!r}> in pro_lab_ui.js"

    # F7 Win10 SR linkage via aria-describedby="fw3-pl-hint" on all 3 disabled controls
    assert pro_js.count('"aria-describedby": "fw3-pl-hint"') == 3


@pytest.mark.unit
def test_fw3_wcag22_programmatic_contrast_and_accessibility() -> None:
    """Verify WCAG 2.2 AA contrast (raw, composited, child text, dots, hover) & ARIA rules."""
    polish_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    pro_js = (STATIC_DIR / "pro_lab_ui.js").read_text(encoding="utf-8")
    fw3_css = _extract_fw3_css_section(polish_css)

    # Reduced motion, forced-colors, disabled button, tabular-nums, and crisp :focus-visible
    assert "@media (forced-colors: active)" in fw3_css
    assert "@media (prefers-reduced-motion: reduce)" in fw3_css
    assert ".fw3-slot-btn:focus-visible" in fw3_css
    assert ".fw3-wt-log:focus-visible" in fw3_css
    assert ".fw3-slot-btn:disabled" in fw3_css
    assert "transition: none !important;" in fw3_css
    assert "border-style: dashed;" in fw3_css
    assert "background-color: Highlight;" in fw3_css
    assert "outline: 1px solid Highlight;" in fw3_css
    assert "font-variant-numeric: tabular-nums;" in _extract_css_block(fw3_css, r"\.fw3-wt-seq")
    assert "font-variant-numeric: tabular-nums;" in _extract_css_block(fw3_css, r"\.fw3-wt-diff")

    # High-frequency click & wiretap counters must NOT declare aria-live or role="status"
    for counter_id in (
        "fw3-det-l2-clicks",
        "fw3-det-r2-clicks",
        "fw3-wt-buf",
        "fw3-wt-seq",
        "fw3-wt-drop",
    ):
        node_m = re.search(rf'\{{[^}}]*id:\s*"{re.escape(counter_id)}"[^}}]*\}}', pro_js)
        assert node_m is not None, f"Missing #{counter_id} node in pro_lab_ui.js"
        assert "aria-live" not in node_m.group(0), f"High-rate #{counter_id} must not set aria-live"
        assert 'role: "status"' not in node_m.group(0), f"#{counter_id} must not set role=status"

    # Wiretap log must declare role="log", aria-live="off", tabindex="0", and aria-label
    wt_log_m = re.search(r'\{[^}]*id:\s*"fw3-wt-log"[^}]*\}', pro_js, flags=re.DOTALL)
    assert wt_log_m is not None, "Missing #fw3-wt-log node in pro_lab_ui.js"
    wt_log_props = wt_log_m.group(0)
    assert 'role: "log"' in wt_log_props
    assert '"aria-live": "off"' in wt_log_props
    assert 'tabindex: "0"' in wt_log_props
    assert '"aria-label"' in wt_log_props

    # BT warning banner must be polite status region
    bt_warn_m = re.search(r'\{[^}]*id:\s*"fw3-mp-bt-warn"[^}]*\}', pro_js)
    assert bt_warn_m is not None, "Missing #fw3-mp-bt-warn node"
    assert 'role: "status"' in bt_warn_m.group(0) and '"aria-live": "polite"' in bt_warn_m.group(0)

    # Audit ALL hex text colors declared in FW3 CSS against all 5 Obsidian surfaces (>= 4.5:1)
    text_colors = sorted(set(re.findall(r"(?<![a-z-])color\s*:\s*(#[0-9a-fA-F]{6})", fw3_css)))
    assert len(text_colors) >= 8, f"Expected >= 8 FW3 text color tokens, found {text_colors}"
    for hex_col in text_colors:
        fg = _hex_to_rgb(hex_col)
        for surf_name, surf_rgb in OBSIDIAN_SURFACES.items():
            ratio = _contrast_ratio(fg, surf_rgb)
            assert ratio >= 4.5, (
                f"FW3 text color {hex_col} contrast {ratio:.2f}:1 < 4.5:1 on {surf_name}"
            )

    # Audit ALL hex border colors declared in FW3 CSS against all 5 surfaces (>= 3.0:1)
    border_colors = sorted(
        set(re.findall(r"border(?:-[a-z-]+)?\s*:[^;]*(#[0-9a-fA-F]{6})", fw3_css))
    )
    assert len(border_colors) >= 5, f"Expected >= 5 FW3 border color tokens, found {border_colors}"
    for hex_col in border_colors:
        fg = _hex_to_rgb(hex_col)
        for surf_name, surf_rgb in OBSIDIAN_SURFACES.items():
            ratio = _contrast_ratio(fg, surf_rgb)
            assert ratio >= 3.0, (
                f"FW3 border color {hex_col} contrast {ratio:.2f}:1 < 3.0:1 on {surf_name}"
            )

    # Extract child text tokens & unlit/lit LED dot borders directly from FW3 CSS
    def _color_hex(sel_re: str) -> tuple[int, int, int]:
        body = _extract_css_block(fw3_css, sel_re)
        m = re.search(r"(?<![a-z-])color\s*:\s*(#[0-9a-fA-F]{6})", body)
        assert m is not None, f"Missing color hex in {sel_re}"
        return _hex_to_rgb(m.group(1))

    def _border_hex(sel_re: str) -> tuple[int, int, int]:
        body = _extract_css_block(fw3_css, sel_re)
        m = re.search(r"border(?:-color)?\s*:[^;]*(#[0-9a-fA-F]{6})", body)
        assert m is not None, f"Missing border hex in {sel_re}"
        return _hex_to_rgb(m.group(1))

    slot_mode_fg = _color_hex(r"\.fw3-slot-mode")
    slot_meta_fg = _color_hex(r"\.fw3-slot-meta")
    slot_active_meta_fg = _color_hex(r'\.fw3-slot-btn\[data-state="active"\]\s+\.fw3-slot-meta')
    slot_err_fg = _color_hex(r"\.fw3-slot-err")
    dot_unlit_bd = _border_hex(r"\.fw3-pled-dot")
    dot_lit_bd = _border_hex(r'\.fw3-pled-dot\[data-on="true"\]')

    # Audit .fw3-slot-active-tag on its own #070c18 background
    tag_body = _extract_css_block(fw3_css, r"\.fw3-slot-active-tag")
    tag_bg_m = re.search(r"background\s*:\s*(#[0-9a-fA-F]{6})", tag_body)
    assert tag_bg_m is not None
    tag_bg = _hex_to_rgb(tag_bg_m.group(1))
    assert _contrast_ratio(_color_hex(r"\.fw3-slot-active-tag"), tag_bg) >= 4.5
    assert _contrast_ratio(_border_hex(r"\.fw3-slot-active-tag"), tag_bg) >= 3.0

    # Audit ALL composited slot states (active, active:hover, connected, connected:hover)
    slot_states = (
        (r'\.fw3-slot-btn\[data-state="active"\]', True),
        (r'\.fw3-slot-btn\[data-state="active"\]:hover:not\(:disabled\)', True),
        (r'\.fw3-slot-btn\[data-state="connected"\]', False),
        (r'\.fw3-slot-btn\[data-state="connected"\]:hover:not\(:disabled\)', False),
    )
    active_base_fg = _color_hex(r'\.fw3-slot-btn\[data-state="active"\]')
    conn_base_fg = _color_hex(r'\.fw3-slot-btn\[data-state="connected"\]')
    for sel_pat, is_active in slot_states:
        body = _extract_css_block(fw3_css, sel_pat)
        bg_m = re.search(r"background\s*:\s*(rgba\([^)]+\))", body)
        bd_m = re.search(r"border-color\s*:\s*(#[0-9a-fA-F]{6})", body)
        assert bg_m and bd_m, f"Incomplete slot state tokens in {sel_pat}: {body!r}"
        state_bg = _parse_rgba(bg_m.group(1))
        state_bd = _hex_to_rgb(bd_m.group(1))
        text_checks = (
            ("base", active_base_fg if is_active else conn_base_fg),
            ("mode", slot_mode_fg),
            ("meta", slot_active_meta_fg if is_active else slot_meta_fg),
            ("err", slot_err_fg),
        )
        for surf_name, surf_rgb in OBSIDIAN_SURFACES.items():
            comp_bg = _composite_rgba(state_bg, surf_rgb)
            for lbl, fg_rgb in text_checks:
                ratio = _contrast_ratio(fg_rgb, comp_bg)
                assert ratio >= 4.5, (
                    f"{sel_pat} child {lbl} contrast {ratio:.2f}:1 < 4.5:1 on {surf_name}"
                )
            for bd_lbl, bd_rgb in (
                ("slot-border", state_bd),
                ("pled-dot-unlit", dot_unlit_bd),
                ("pled-dot-lit", dot_lit_bd),
                ("active-tag-border", _border_hex(r"\.fw3-slot-active-tag")),
            ):
                b_ratio = _contrast_ratio(bd_rgb, comp_bg)
                assert b_ratio >= 3.0, (
                    f"{sel_pat} {bd_lbl} contrast {b_ratio:.2f}:1 < 3.0:1 on {surf_name}"
                )

    # Audit composited Wiretap channel pills on all 5 surfaces
    for sel_pat in (
        r'\.fw3-wt-ch\[data-ch="arbitration"\]',
        r'\.fw3-wt-ch\[data-ch="hid_diff"\]',
        r'\.fw3-wt-ch\[data-ch="dsx_packet"\]',
    ):
        body = _extract_css_block(fw3_css, sel_pat)
        bg_m = re.search(r"background\s*:\s*(rgba\([^)]+\))", body)
        fg_m = re.search(r"(?<![a-z-])color\s*:\s*(#[0-9a-fA-F]{6})", body)
        bd_m = re.search(r"border-color\s*:\s*(#[0-9a-fA-F]{6})", body)
        assert bg_m and fg_m and bd_m, f"Incomplete pill tokens in {sel_pat}: {body!r}"
        pill_bg = _parse_rgba(bg_m.group(1))
        pill_fg = _hex_to_rgb(fg_m.group(1))
        pill_bd = _hex_to_rgb(bd_m.group(1))
        for surf_name, surf_rgb in OBSIDIAN_SURFACES.items():
            comp_bg = _composite_rgba(pill_bg, surf_rgb)
            assert _contrast_ratio(pill_fg, comp_bg) >= 4.5, f"{sel_pat} fg < 4.5 on {surf_name}"
            assert _contrast_ratio(pill_bd, comp_bg) >= 3.0, f"{sel_pat} bd < 3.0 on {surf_name}"


@pytest.mark.unit
def test_fw3_node_behavioral_30hz_races_and_guards() -> None:
    """Execute pro_lab_ui.js in Node VM with a DOM mock to prove all 30 Hz race invariants."""
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable not found on PATH"
    pro_js_path = (STATIC_DIR / "pro_lab_ui.js").resolve()

    harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const byId = new Map();
function makeClassList(el) {
  const set = new Set();
  const sync = () => { el._className = Array.from(set).join(" "); };
  return {
    add: (...cs) => { cs.forEach((c) => c && set.add(c)); sync(); },
    remove: (...cs) => { cs.forEach((c) => set.delete(c)); sync(); },
    toggle: (c, f) => {
      const on = f === undefined ? !set.has(c) : Boolean(f);
      if (on) set.add(c); else set.delete(c);
      sync(); return on;
    },
    contains: (c) => set.has(c),
    _reset: (s) => {
      set.clear();
      String(s || "").split(/\s+/).filter(Boolean).forEach((c) => set.add(c));
      el._className = String(s || "");
    },
  };
}
function makeNode(tag) {
  const el = {
    tagName: tag.toUpperCase(), _className: "", _id: "", textContent: "",
    value: "", checked: false, disabled: false, hidden: false, type: "",
    attrs: {}, childNodes: [], listeners: new Map(), replaceCalls: 0,
    get id() { return this._id; },
    set id(v) {
      if (this._id) byId.delete(this._id);
      this._id = String(v);
      if (this._id) byId.set(this._id, this);
    },
    get className() { return this._className; },
    set className(v) { this.classList._reset(v); },
    get options() { return this.childNodes.filter((c) => c.tagName === "OPTION"); },
    get firstChild() { return this.childNodes[0] || null; },
    setAttribute(k, v) {
      const s = String(v);
      this.attrs[k] = s;
      if (k === "id") this.id = s;
      else if (k === "type") this.type = s;
      else if (k === "value") this.value = s;
    },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    removeAttribute(k) { delete this.attrs[k]; },
    append(...kids) {
      kids.forEach((k) => {
        if (!k) return;
        this.childNodes.push(k);
        if (this.tagName === "SELECT" && this.options.length === 1 && !this.value) {
          this.value = k.value || "";
        }
      });
    },
    replaceChildren(...kids) {
      this.replaceCalls += 1; this.childNodes = []; this.append(...kids);
    },
    replaceWith(n) { this._replaced = n; },
    addEventListener(t, fn) {
      if (!this.listeners.has(t)) this.listeners.set(t, []);
      this.listeners.get(t).push(fn);
    },
    dispatch(t, evt = {}) { (this.listeners.get(t) || []).forEach((fn) => fn(evt)); },
    querySelector(sel) {
      return sel.startsWith("#") ? (byId.get(sel.slice(1)) || null) : null;
    },
  };
  el.classList = makeClassList(el);
  return el;
}

const winListeners = new Map();
const document = {
  activeElement: null,
  getElementById: (id) => byId.get(id) || null,
  createElement: (tag) => makeNode(tag),
  createTextNode: (t) => ({ tagName: "#TEXT", textContent: String(t) }),
};
["tab-overview", "tab-audio", "tab-dsx"].forEach((id) => {
  const sec = makeNode("section"); sec.id = id; sec.hidden = id !== "tab-overview";
});

let nowMs = 1000;
const timers = [];
const mockSetTimeout = (fn, ms) => {
  const t = { fn, ms, cleared: false }; timers.push(t); return t;
};
const mockClearTimeout = (t) => { if (t) t.cleared = true; };

const apiCalls = [];
let apiHandler = async () => ({});
const windowObj = {
  addEventListener: (t, fn) => {
    if (!winListeners.has(t)) winListeners.set(t, []);
    winListeners.get(t).push(fn);
  },
  dispatch: (t, detail) => {
    (winListeners.get(t) || []).forEach((fn) => fn({ detail }));
  },
  DSB: {
    profiles: [], lastSnapshot: null, shouldKeepDisabled: null,
    setText: (n, v) => { if (n) n.textContent = String(v); },
    setClass: (n, c) => { if (n) n.className = c; },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, String(v)); },
    showAlert: () => {}, syncRangeFill: () => {}, syncAllRangeFills: () => {},
    apiJson: (url, method = "GET", body = null) => {
      apiCalls.push({ url, method, body });
      return apiHandler(url, method, body);
    },
    safeButtonAction: (btn, fn) => async () => {
      if (btn.disabled) return;
      btn.disabled = true;
      try { await fn(); } catch (_) {} finally {
        const keep = typeof windowObj.DSB.shouldKeepDisabled === "function"
          && windowObj.DSB.shouldKeepDisabled(btn);
        btn.disabled = Boolean(keep);
      }
    },
  },
};

const ctx = {
  window: windowObj, document, performance: { now: () => nowMs },
  setTimeout: mockSetTimeout, clearTimeout: mockClearTimeout,
  encodeURIComponent, Number, String, Boolean, Array, Object, Set, Math, Error, Promise,
};
vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), ctx);

function defer() {
  let resolve, reject;
  const p = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { p, resolve, reject };
}
const tick = () => new Promise((r) => setImmediate(r));

(async () => {
  apiHandler = async (url) => {
    if (url === "/api/profiles") return { profiles: [] };
    if (url === "/api/audio/processes") return { processes: [] };
    return {};
  };
  windowObj.dispatch("DOMContentLoaded");
  await tick();

  // (a) Zero 30 Hz DOM thrashing on 30 idle wiretap buf===0 snapshots
  const wtLog = byId.get("fw3-wt-log");
  wtLog.replaceCalls = 0;
  const idleWt = { enabled: false, buffered_count: 0, latest_seq: 0, dropped_total: 0 };
  for (let i = 0; i < 30; i += 1) {
    windowObj.dispatch("dsb:snapshot", { wiretap: idleWt });
  }
  assert.strictEqual(wtLog.replaceCalls, 0, "Expected 0 replaceChildren on 30 idle frames");

  // (b1) Channel change while disabled & empty fires 0 GETs
  byId.get("tab-dsx").hidden = false;
  apiCalls.length = 0;
  byId.get("fw3-wt-channel").value = "hid_diff";
  byId.get("fw3-wt-channel").dispatch("change");
  await tick();
  assert.strictEqual(apiCalls.length, 0, "0 GETs on channel change when disabled & empty");

  // (b2) Stale-GET seq non-rewind + follow-up fetch
  byId.get("fw3-wt-channel").value = "all";
  const dGet1 = defer(), dGet2 = defer();
  let getIdx = 0;
  apiHandler = (url) => {
    if (url.startsWith("/api/wiretap/events")) return ++getIdx === 1 ? dGet1.p : dGet2.p;
    return Promise.resolve({});
  };
  const wtAt = (seq, buf) => ({
    enabled: true, buffered_count: buf, latest_seq: seq, dropped_total: 0,
  });
  const wt10 = wtAt(10, 5), wt12 = wtAt(12, 7);
  windowObj.dispatch("dsb:snapshot", { wiretap: wt10 });
  assert.strictEqual(getIdx, 1);
  windowObj.dispatch("dsb:snapshot", { wiretap: wt12 });
  dGet1.resolve({ wiretap: wt10, events: [{ seq: 10, channel: "arbitration", summary: "s10" }] });
  await tick();
  assert.strictEqual(byId.get("fw3-wt-seq").textContent, "12", "Stale GET must not rewind seq");
  assert.strictEqual(timers.filter((t) => !t.cleared).length, 1);
  nowMs += 300;
  timers[timers.length - 1].fn();
  assert.strictEqual(getIdx, 2, "Follow-up GET for seq 12 must fire");

  // (b3) Clear gen guard discards in-flight pre-clear GET
  const dClear = defer();
  apiHandler = (url) => (url === "/api/wiretap/clear" ? dClear.p : Promise.resolve({}));
  byId.get("btn-fw3-wt-clear").dispatch("click");
  dClear.resolve({ wiretap: wtAt(12, 0) });
  await tick();
  dGet2.resolve({ wiretap: wt12, events: [{ seq: 12, channel: "arbitration", summary: "old" }] });
  await tick();
  assert.strictEqual(wtLog.firstChild.className, "fw3-wt-empty", "Pre-clear GET discarded");

  // (b4) 5xx exponential backoff when seq keeps advancing
  nowMs += 1000;
  apiHandler = () => Promise.reject(new Error("HTTP 503"));
  timers.length = 0;
  windowObj.dispatch("dsb:snapshot", { wiretap: wtAt(13, 1) });
  await tick();
  nowMs += 10;
  windowObj.dispatch("dsb:snapshot", { wiretap: wtAt(14, 2) });
  assert.strictEqual(timers.length, 1);
  assert.ok(timers[0].ms >= 480, `Expected 1st backoff >= 480ms, got ${timers[0].ms}`);
  nowMs += 500;
  timers[0].fn();
  await tick();
  nowMs += 10;
  windowObj.dispatch("dsb:snapshot", { wiretap: wtAt(15, 3) });
  assert.ok(timers[1].ms >= 980, `Expected 2nd backoff >= 980ms, got ${timers[1].ms}`);

  // (c) mpActiveSlot frozen mid-POST & overlapping slot click serialization
  const mkSlots = (active) => ({
    max_slots: 4, active_slot: active, connected_count: 3,
    bt_bandwidth_warning: false, bt_bandwidth_advisory: "",
    slots: [0, 1, 2, 3].map((i) => ({
      slot_id: i, connected: i < 3, connection_mode: "usb", battery_percent: 80,
      battery_status: "discharging", player_led_mask: 4, profile_id: "default", last_error: null,
    })),
  });
  windowObj.dispatch("dsb:snapshot", { multi_pad: mkSlots(1) });
  assert.strictEqual(byId.get("fw3-mp-active-lbl").textContent, "P2");
  const slotBtns = byId.get("fw3-multipad-card").childNodes[2].childNodes;
  const dP3 = defer(), dP4 = defer();
  apiHandler = (url, m, body) => (body && body.slot_id === 2 ? dP3.p : dP4.p);
  slotBtns[2].dispatch("click");
  slotBtns[3].dispatch("click");
  windowObj.dispatch("dsb:snapshot", { multi_pad: mkSlots(0) });
  assert.strictEqual(byId.get("fw3-mp-active-lbl").textContent, "P2", "Active frozen mid-POST");
  dP3.resolve({ multi_pad: mkSlots(2) });
  await tick();
  assert.strictEqual(byId.get("fw3-mp-active-lbl").textContent, "P2", "Stale P3 ignored");
  dP4.resolve({ multi_pad: mkSlots(3) });
  await tick();
  assert.strictEqual(byId.get("fw3-mp-active-lbl").textContent, "P4");
  assert.strictEqual(slotBtns[3].getAttribute("data-state"), "active");

  // (d) #btn-fw3-pl-apply disabled on Win10 <20348 AND locked mid-POST on Win11
  const btnPlApply = byId.get("btn-fw3-pl-apply");
  const plSnap = (sup, build) => ({
    supported: sup, os_build: build, min_build: 20348,
    target_pid: null, target_exe: "", include_tree: true, last_error: null,
  });
  windowObj.dispatch("dsb:snapshot", { process_loopback: plSnap(false, 19045) });
  assert.strictEqual(btnPlApply.disabled, true);
  assert.strictEqual(windowObj.DSB.shouldKeepDisabled(btnPlApply), true);
  windowObj.dispatch("dsb:snapshot", { process_loopback: plSnap(true, 22631) });
  assert.strictEqual(btnPlApply.disabled, false);
  const dPl = defer();
  apiHandler = () => dPl.p;
  btnPlApply.dispatch("click");
  assert.strictEqual(btnPlApply.disabled, true);
  windowObj.dispatch("dsb:snapshot", { process_loopback: plSnap(true, 22631) });
  assert.strictEqual(btnPlApply.disabled, true, "30 Hz snap must not unlock mid-POST");
  dPl.resolve({ process_loopback: plSnap(true, 22631) });
  await tick();
  assert.strictEqual(btnPlApply.disabled, false);

  // (e) Focus-defer -> blur flush on #fw3-mp-profile & #fw3-pl-proc + explicit null cleanup
  const selProf = byId.get("fw3-mp-profile");
  document.activeElement = selProf;
  selProf.replaceCalls = 0;
  windowObj.dispatch("dsb:profiles-loaded", {
    profiles: [{ id: "default", name: "Default" }, { id: "fps", name: "FPS" }],
  });
  assert.strictEqual(selProf.replaceCalls, 0, "Defer profile rebuild while focused");
  document.activeElement = null;
  selProf.dispatch("blur");
  assert.deepStrictEqual(selProf.options.map((o) => o.value), ["default", "fps"]);

  const selProc = byId.get("fw3-pl-proc");
  const pl9999 = { ...plSnap(true, 22631), target_pid: 9999, target_exe: "game.exe" };
  apiHandler = async () => ({
    processes: [{ pid: 9999, exe_name: "game.exe" }], process_loopback: pl9999,
  });
  await byId.get("btn-fw3-pl-refresh").listeners.get("click")[0]();
  assert.strictEqual(selProc.value, "9999");
  document.activeElement = selProc;
  selProc.replaceCalls = 0;
  apiHandler = async () => ({
    processes: [{ pid: 4242, exe_name: "app.exe" }], process_loopback: plSnap(true, 22631),
  });
  await byId.get("btn-fw3-pl-refresh").listeners.get("click")[0]();
  assert.strictEqual(selProc.replaceCalls, 0, "Defer process rebuild while focused");
  document.activeElement = null;
  selProc.dispatch("blur");
  assert.strictEqual(selProc.value, "", "Explicit target_pid===null must clear selection");
  assert.deepStrictEqual(selProc.options.map((o) => o.value), ["", "4242"]);
})().catch((err) => { console.error(err); process.exit(1); });
"""

    proc = subprocess.run(  # noqa: S603
        [node_exe, "-e", harness, str(pro_js_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Node behavioral oracle failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )


@contextlib.asynccontextmanager
async def _open_fw3_ui_server(tmp_path: pathlib.Path) -> AsyncIterator[TestClient[Any, Any]]:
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
def test_fw3_live_http_serves_assets_with_strict_csp(tmp_path: pathlib.Path) -> None:
    """Verify /, /static/pro_lab_ui.js, and /static/theme_polish.css over live HTTP."""

    async def _run() -> None:
        async with _open_fw3_ui_server(tmp_path) as client:
            r_idx = await client.get("/")
            assert r_idx.status == 200
            _assert_strict_csp_headers(r_idx.headers)
            html = await r_idx.text()
            assert "/static/pro_lab_ui.js" in html

            for path, expected_ct, markers in (
                (
                    "/static/pro_lab_ui.js",
                    "javascript",
                    (
                        "/api/controllers/scan",
                        "/api/audio/process-loopback",
                        "/api/trigger-detents/config",
                        "/api/wiretap/events",
                    ),
                ),
                (
                    "/static/theme_polish.css",
                    "text/css",
                    (".fw3-slot-grid", ".fw3-wt-log", ".fw3-slot-active-tag"),
                ),
            ):
                resp = await client.get(path)
                assert resp.status == 200, f"GET {path} returned {resp.status}"
                _assert_strict_csp_headers(resp.headers)
                assert expected_ct in (resp.headers.get("Content-Type") or "").lower()
                body = await resp.text()
                for marker in markers:
                    assert marker in body, f"Missing marker {marker!r} in {path}"

    asyncio.run(_run())
