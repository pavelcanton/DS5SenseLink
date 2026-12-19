"""Round 2 Wave D UI Beauty, WCAG 2.2 AA, HiDPI Canvas, State-Sync & Playwright E2E Oracles."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections.abc import Iterator
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"

EXPECTED_STATIC_FILES: frozenset[str] = frozenset(
    {
        "app.js",
        "catalog_ui.js",
        "dualsense_svg.js",
        "easy_games_ui.js",
        "easy_theme.css",
        "easy_ui.js",
        "favicon.svg",
        "features_ui.js",
        "health_lab.js",
        "index.html",
        "overlay.css",
        "overlay.html",
        "overlay.js",
        "panels.js",
        "power_deck_ui.js",
        "pro_lab_ui.js",
        "ru_errors.js",
        "styles.css",
        "theme_boot.js",
        "theme_polish.css",
        "trigger_canvas.js",
        "ui_polish.css",
        "visual_fx.js",
        "visual_widgets.js",
    }
)
W4B_JS_BUNDLE_FILES: frozenset[str] = frozenset(
    {"dualsense_svg.js", "ru_errors.js", "visual_widgets.js"}
)

STRICT_LINE_CAPS: dict[str, int] = {
    "index.html": 795,
    "theme_polish.css": 680,
    "power_deck_ui.js": 480,
    "health_lab.js": 480,
    "pro_lab_ui.js": 560,
    "app.js": 798,
}


# ---------------------------------------------------------------------------
# Color & Exact WCAG 2.2 sRGB (0.04045) Contrast Helpers
# ---------------------------------------------------------------------------


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    cleaned = hex_color.strip().lstrip("#")
    assert len(cleaned) == 6, f"Expected 6-digit hex color, got {hex_color!r}"
    return (int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16))


def _parse_rgba(expr: str) -> tuple[int, int, int, float]:
    match = re.fullmatch(
        r"rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9]*\.?[0-9]+)\s*\)",
        expr.strip(),
    )
    assert match is not None, f"Could not parse rgba() expression: {expr!r}"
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
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(rgb[0]) + 0.7152 * _lin(rgb[1]) + 0.0722 * _lin(rgb[2])


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _extract_root_vars(css_text: str) -> dict[str, str]:
    match = re.search(r":root\s*\{([^}]*)\}", css_text, flags=re.DOTALL)
    assert match is not None, "Missing :root block"
    return {
        m.group(1).strip(): m.group(2).strip()
        for m in re.finditer(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", match.group(1))
    }


def _extract_rule_body(css_text: str, selector_regex: str) -> str:
    match = re.search(rf"{selector_regex}\s*\{{([^}}]*)\}}", css_text, flags=re.DOTALL)
    assert match is not None, f"Missing CSS rule matching {selector_regex!r}"
    return match.group(1)


def _extract_media_block(css_text: str, media_query_regex: str) -> str:
    start = re.search(rf"@media\s*\(\s*{media_query_regex}\s*\)\s*\{{", css_text)
    assert start is not None, f"Missing @media ({media_query_regex}) block"
    depth = 1
    idx = start.end()
    while idx < len(css_text) and depth > 0:
        ch = css_text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        idx += 1
    assert depth == 0, f"Unclosed @media ({media_query_regex}) block"
    return css_text[start.end() : idx - 1]


def _run_node(script: str, *args: str) -> dict[str, Any]:
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable not found on PATH"
    proc = subprocess.run(  # noqa: S603
        [node_exe, "-e", script, *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0, (
        f"Node VM harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    parsed: dict[str, Any] = json.loads(proc.stdout.strip())
    return parsed


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@allow_mock("WAIVER-051")
@contextlib.contextmanager
def _live_mock_server() -> Iterator[str]:
    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    tmp_data = tempfile.mkdtemp(prefix="dualsense_r2_ui_")
    env = {**os.environ, "DUALSENSE_DATA_DIR": tmp_data}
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
        shutil.rmtree(tmp_data, ignore_errors=True)


# ---------------------------------------------------------------------------
# 1. Flat 16-File Manifest, Strict CSP/XSS Hygiene & Strict Line Caps
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_r2_csp_flat_manifest_and_strict_line_caps() -> None:
    """Enforce flat 16-file static layout, strict LOC caps, zero CSP/XSS sinks, zero PII."""
    entries = list(STATIC_DIR.iterdir())
    subdirs = [p for p in entries if p.is_dir()]
    assert not subdirs, f"Subdirectories break PyInstaller flat packaging: {subdirs}"
    actual_names = {p.name for p in entries if p.is_file()}
    present_w4b = len(actual_names & W4B_JS_BUNDLE_FILES)
    assert present_w4b in (0, 3), f"Partial Wave-4B JS bundle: {present_w4b}/3"
    expected_names = (
        EXPECTED_STATIC_FILES if present_w4b == 3 else (EXPECTED_STATIC_FILES - W4B_JS_BUNDLE_FILES)
    )
    assert actual_names == expected_names, (
        f"Static manifest drift: extra={sorted(actual_names - expected_names)}, "
        f"missing={sorted(expected_names - actual_names)}"
    )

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

    for asset in sorted(STATIC_DIR.iterdir()):
        if asset.suffix.lower() not in {".html", ".css", ".js"}:
            continue
        cap = STRICT_LINE_CAPS.get(asset.name, 800)
        line_count = len(asset.read_text(encoding="utf-8").splitlines())
        assert line_count < cap, f"{asset.name} has {line_count} lines (must be < {cap})"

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
    for js_path in sorted(STATIC_DIR.glob("*.js")):
        text = js_path.read_text(encoding="utf-8")
        for pat, label in forbidden_js:
            assert not re.search(pat, text), f"Forbidden {label} in {js_path.name}"

    card_re = r"(?:\.card|\.list-item|\.fw2-card|\.fw3-card|\.fw3-wt-item)\s*\{[^}]*\}"
    for css_path in sorted(STATIC_DIR.glob("*.css")):
        text = css_path.read_text(encoding="utf-8")
        assert "@import" not in text.lower(), f"@import forbidden in {css_path.name}"
        assert not re.search(r"url\s*\(", text, flags=re.IGNORECASE), f"url() in {css_path.name}"
        for block in re.findall(card_re, text):
            assert "backdrop-filter" not in block, (
                f"backdrop-filter in scrolling card: {css_path.name}"
            )
        for drawer_body in re.findall(r"\.add-drawer\s*\{([^}]*)\}", text):
            assert not re.search(r"overflow\s*:\s*hidden", drawer_body, flags=re.IGNORECASE)

    cdn_re = r"<(?:link|script)\b[^>]*(?:href|src)\s*=\s*['\"](?:https?:)?//"
    for html_path in sorted(STATIC_DIR.glob("*.html")):
        text = html_path.read_text(encoding="utf-8")
        assert not re.search(r"<style\b|\bstyle\s*=|\bon[a-z]+\s*=", text, flags=re.IGNORECASE)
        assert not re.search(cdn_re, text)

    users_path_re = re.compile(r"(?i)[A-Z]:" + r"\\" + r"Users" + r"\\")
    mac_re = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
    for p in [*sorted(STATIC_DIR.iterdir()), pathlib.Path(__file__)]:
        content = p.read_text(encoding="utf-8")
        assert not users_path_re.search(content), f"Local path PII in {p.name}"
        assert not mac_re.search(content), f"MAC PII in {p.name}"


# ---------------------------------------------------------------------------
# 2. WCAG 2.2 AA Non-Text (SC 1.4.11) & OBS Overlay Contrast Math
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_r2_wcag22_non_text_and_overlay_contrast_math() -> None:
    """Verify SC 1.4.11 (>=3.0:1) & SC 1.4.3 (>=4.5:1) on styles.css & overlay.css."""
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")
    s_vars = _extract_root_vars(styles_css)
    o_vars = _extract_root_vars(overlay_css)

    panel = _hex_to_rgb(s_vars["--panel"])
    panel_deep = _hex_to_rgb(s_vars["--panel-deep"])
    text_rgb = _hex_to_rgb(s_vars["--text"])
    muted_rgb = _hex_to_rgb(s_vars["--muted"])
    border_ctrl = _hex_to_rgb(s_vars["--border-control"])
    border_track = _hex_to_rgb(s_vars["--border-track"])

    rpm_led_body = _extract_rule_body(styles_css, r"\.rpm-led")
    assert "var(--border-track)" in rpm_led_body
    assert "#304464" not in styles_css
    assert _contrast_ratio(border_track, panel_deep) >= 3.0
    assert _contrast_ratio(border_track, _hex_to_rgb("#141e33")) >= 3.0

    file_btn_body = _extract_rule_body(styles_css, r'input\[type="file"\]::file-selector-button')
    grad_m = re.search(
        r"linear-gradient\([^,]+,\s*(#[0-9a-fA-F]{6})[^,]+,\s*(#[0-9a-fA-F]{6})",
        file_btn_body,
    )
    assert grad_m is not None
    assert _contrast_ratio(text_rgb, _hex_to_rgb(grad_m.group(1))) >= 4.5
    assert _contrast_ratio(text_rgb, _hex_to_rgb(grad_m.group(2))) >= 4.5
    assert _contrast_ratio(border_ctrl, panel_deep) >= 3.0

    act_body = _extract_rule_body(styles_css, r'\.list-item\[data-active="true"\]')
    act_bg_m = re.search(r"rgba\(\s*0\s*,\s*96\s*,\s*214\s*,\s*([0-9.]+)\s*\)", act_body)
    assert act_bg_m is not None
    act_surface = _composite_rgba((0, 96, 214, float(act_bg_m.group(1))), panel)
    assert _contrast_ratio(text_rgb, act_surface) >= 4.5
    assert _contrast_ratio(muted_rgb, act_surface) >= 4.5
    em_bg = _composite_rgba((16, 185, 129, 0.13), act_surface)
    assert _contrast_ratio(_hex_to_rgb("#6ee7b7"), em_bg) >= 4.5

    empty_dot_body = _extract_rule_body(
        styles_css, r'\.fw3-slot-btn\[data-state="empty"\]\s+\.fw3-pled-dot\[data-on="true"\]'
    )
    empty_bd_m = re.search(r"border-color\s*:\s*(#[0-9a-fA-F]{6})", empty_dot_body)
    assert empty_bd_m is not None
    assert _contrast_ratio(_hex_to_rgb(empty_bd_m.group(1)), _hex_to_rgb("#0b1120")) >= 3.0

    ov_bg = _parse_rgba(o_vars["--ov-bg"])
    ov_panel = _parse_rgba(o_vars["--ov-panel"])
    ov_border = _parse_rgba(o_vars["--ov-border"])
    bd_rgba_re = r"border\s*:\s*1px\s+solid\s+(rgba\([^)]+\))"
    sec_bd_m = re.search(bd_rgba_re, _extract_rule_body(overlay_css, r"\.hud-section"))
    pill_bd_m = re.search(bd_rgba_re, _extract_rule_body(overlay_css, r"\.hud-pill"))
    gyro_bd_m = re.search(bd_rgba_re, _extract_rule_body(overlay_css, r"\.ov-gyro-canvas"))
    assert sec_bd_m and pill_bd_m and gyro_bd_m
    sec_bd = _parse_rgba(sec_bd_m.group(1))
    pill_bd = _parse_rgba(pill_bd_m.group(1))
    gyro_bd = _parse_rgba(gyro_bd_m.group(1))

    for root_name, root_rgb in (("black", (0, 0, 0)), ("white", (255, 255, 255))):
        shell = _composite_rgba(ov_bg, root_rgb)
        panel_c = _composite_rgba(ov_panel, shell)
        pill_c = _composite_rgba((12, 19, 34, 0.92), shell)
        assert _contrast_ratio(_composite_rgba(ov_border, shell), shell) >= 3.0, root_name
        assert _contrast_ratio(_composite_rgba(sec_bd, shell), shell) >= 3.0, root_name
        assert _contrast_ratio(_composite_rgba(pill_bd, shell), shell) >= 3.0, root_name
        assert _contrast_ratio(_composite_rgba(gyro_bd, panel_c), panel_c) >= 3.0, root_name

        for conn_state in ("usb", "bluetooth", "mock", "yield", "offline"):
            body = _extract_rule_body(overlay_css, rf'#ov-conn\[data-conn="{conn_state}"\]')
            fg_m = re.search(r"(?<![a-z-])color\s*:\s*(#[0-9a-fA-F]{6})", body)
            bd_m = re.search(r"border-color\s*:\s*(rgba\([^)]+\))", body)
            assert fg_m and bd_m, f"Incomplete #ov-conn[data-conn={conn_state!r}] tokens"
            fg_ratio = _contrast_ratio(_hex_to_rgb(fg_m.group(1)), pill_c)
            bd_ratio = _contrast_ratio(_composite_rgba(_parse_rgba(bd_m.group(1)), shell), shell)
            assert fg_ratio >= 4.5, f"#ov-conn[{conn_state}] text < 4.5 over {root_name}"
            assert bd_ratio >= 3.0, f"#ov-conn[{conn_state}] border < 3.0 over {root_name}"


# ---------------------------------------------------------------------------
# 3. Windows High Contrast (forced-colors) & Reduced Motion Completeness
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_r2_forced_colors_and_reduced_motion_completeness() -> None:
    """Assert @media (forced-colors: active) & prefers-reduced-motion in all 3 stylesheets."""
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    polish_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")

    s_fc = _extract_media_block(styles_css, r"forced-colors\s*:\s*active")
    _extract_media_block(polish_css, r"forced-colors\s*:\s*active")
    o_fc = _extract_media_block(overlay_css, r"forced-colors\s*:\s*active")

    for token in (
        ".tab.active",
        "border: 2px solid Highlight",
        "background-color: Highlight",
        "color: HighlightText",
        ".btn-primary",
        ".btn-danger",
        "border: 2px dashed CanvasText",
        "#pill-ws::before",
        "#pill-device::before",
        ".rpm-led",
        '.rpm-led[class*="lit-"]',
        '.list-item[data-active="true"]',
    ):
        assert token in s_fc, f"Missing {token!r} in styles.css forced-colors block"

    for token in (".hud-shell", ".hud-section", ".hud-pill", ".ws-dot", "Highlight", "CanvasText"):
        assert token in o_fc, f"Missing {token!r} in overlay.css forced-colors block"

    sheets = (
        ("styles.css", styles_css),
        ("theme_polish.css", polish_css),
        ("overlay.css", overlay_css),
    )
    for name, css in sheets:
        rm = _extract_media_block(css, r"prefers-reduced-motion\s*:\s*reduce")
        if name in ("styles.css", "overlay.css"):
            assert "animation-iteration-count: 1" in rm, f"Missing iteration-count in {name}"


# ---------------------------------------------------------------------------
# 4. CSS Overflow, Instrument Hierarchy & Responsive Layout Invariants
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_r2_css_overflow_and_responsive_layout_invariants() -> None:
    """Guard every responsive, overflow, form-alignment, and overlay CSS rule."""
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")

    assert "min-width: 0" in _extract_rule_body(styles_css, r"\.list-item")
    assert "overflow-wrap: anywhere" in _extract_rule_body(styles_css, r"\.list-item p")
    assert "align-items: end" in _extract_rule_body(styles_css, r"\.form-grid")
    assert "justify-content: space-between" in _extract_rule_body(
        styles_css, r"label:not\(\.checkbox-row\):not\(\.mod-check-head\)"
    )
    assert "minmax(min(100%, 245px), 1fr)" in _extract_rule_body(
        styles_css, r"\.fw2-card \.form-grid,\s*#a2t-card \.form-grid"
    )
    sel_body = _extract_rule_body(styles_css, r"\bselect")
    assert "text-overflow: ellipsis" in sel_body and "cursor: pointer" in sel_body
    assert "border-bottom:" in _extract_rule_body(styles_css, r"\.card-header")
    assert "radial-gradient(" in _extract_rule_body(styles_css, r"\.svg-wrap")
    assert "max-width: 640px" in _extract_rule_body(
        styles_css, r"#fw2-health-card \.fw2-health-canvas"
    )
    assert "5.5rem" in _extract_rule_body(styles_css, r"\.container")
    assert "margin-left: auto" in _extract_rule_body(styles_css, r"#btn-led-save")
    assert "progress:indeterminate" in styles_css
    assert "repeating-linear-gradient" in _extract_rule_body(
        styles_css, r"progress::-moz-progress-bar"
    )
    mq_sub = _extract_media_block(styles_css, r"min-width:\s*901px\)\s+and\s+\(max-width:\s*1400px")
    assert "max-width: 56ch" in mq_sub
    mq_1360 = _extract_media_block(styles_css, r"max-width:\s*1360px")
    assert ".tablist" in mq_1360 and ".tab" in mq_1360 and "white-space: nowrap" in mq_1360
    mq_1024 = _extract_media_block(styles_css, r"max-width:\s*1024px")
    assert ".metrics-row" in mq_1024 and "repeat(2" in mq_1024
    assert "flex: 1 1 auto" in _extract_rule_body(styles_css, r"#tab-profiles \.scroll-list")

    assert "white-space: nowrap" in _extract_rule_body(overlay_css, r"\.sec-label")
    assert "width: auto" in _extract_rule_body(overlay_css, r"#ov-gyro-val")
    assert "justify-content: flex-start" in _extract_rule_body(overlay_css, r"\.hud-gyro-sec")
    assert "margin: auto 0" in _extract_rule_body(overlay_css, r"\.ov-gyro-canvas")
    compact_canvas = _extract_rule_body(overlay_css, r"body\.compact \.ov-canvas")
    assert "width: 100%" in compact_canvas and "max-width: none" in compact_canvas
    assert "repeating-linear-gradient" in _extract_rule_body(
        overlay_css, r"progress\.bar-vcm::-webkit-progress-value"
    )


# ---------------------------------------------------------------------------
# 5. Node VM: Malformed / NaN Telemetry Sanitization & SVG Stick Clamping
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_r2_node_vm_malformed_nan_telemetry_and_svg_clamping() -> None:
    """Verify zero NaN/Infinity leakage, stick clamping, and clean label deduplication."""
    harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function createEnv(staticDir) {
  const byId = new Map();
  const winListeners = new Map();
  const docListeners = new Map();
  function makeClassList(el) {
    const set = new Set();
    const sync = () => { el._cls = Array.from(set).join(" "); };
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
        sync();
      },
    };
  }
  function makeNode(tag, id = "") {
    const el = {
      tagName: tag.toUpperCase(), _id: "", _cls: "", textContent: "", value: "",
      checked: false, disabled: false, hidden: false, open: false, type: "",
      min: "0", max: "100", width: 320, height: 120, attrs: {}, dataset: {},
      childNodes: [], listeners: new Map(),
      get id() { return this._id; },
      set id(v) {
        if (this._id) byId.delete(this._id);
        this._id = String(v);
        if (this._id) byId.set(this._id, this);
      },
      get className() { return this._cls; },
      set className(v) { this.classList._reset(v); },
      get children() {
        return this.childNodes.filter((c) => c && c.tagName && !c.tagName.startsWith("#"));
      },
      get options() { return this.childNodes.filter((c) => c && c.tagName === "OPTION"); },
      get firstChild() { return this.childNodes[0] || null; },
      setAttribute(k, v) {
        const s = String(v);
        this.attrs[k] = s;
        if (k === "id") this.id = s; else if (k === "value") this.value = s;
      },
      getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
      removeAttribute(k) { delete this.attrs[k]; },
      append(...kids) {
        kids.forEach((k) => { if (k) { k.parentNode = this; this.childNodes.push(k); } });
      },
      replaceChildren(...kids) { this.childNodes = []; this.append(...kids); },
      closest() { return null; },
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 460, height: 190 }),
      getContext: () => ({
        setTransform() {}, clearRect() {}, beginPath() {}, moveTo() {}, lineTo() {},
        arc() {}, quadraticCurveTo() {}, closePath() {}, stroke() {}, fill() {},
        fillRect() {}, fillText() {}, save() {}, restore() {}, setLineDash() {},
        rect() {}, roundRect() {}, measureText: (t) => ({ width: String(t).length * 6 }),
        createLinearGradient: () => ({ addColorStop() {} }),
        createRadialGradient: () => ({ addColorStop() {} }),
      }),
      addEventListener(t, fn) {
        if (!this.listeners.has(t)) this.listeners.set(t, []);
        this.listeners.get(t).push(fn);
      },
      dispatch(t, evt = {}) { (this.listeners.get(t) || []).forEach((fn) => fn(evt)); },
      querySelector(sel) {
        if (sel.startsWith("#")) return byId.get(sel.slice(1)) || null;
        if (sel.startsWith(".")) {
          const cls = sel.slice(1);
          const stack = [...this.childNodes];
          while (stack.length) {
            const cur = stack.shift();
            if (cur && cur.classList && cur.classList.contains(cls)) return cur;
            if (cur && cur.childNodes) stack.push(...cur.childNodes);
          }
        }
        return null;
      },
      querySelectorAll: () => [],
      focus() {}, select() {}, remove() {},
    };
    el.classList = makeClassList(el);
    if (id) el.id = id;
    return el;
  }
  const document = {
    activeElement: null, hidden: false, body: makeNode("body"),
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeNode(tag),
    createElementNS: (_ns, tag) => makeNode(tag),
    createTextNode: (t) => ({ tagName: "#TEXT", textContent: String(t) }),
    querySelectorAll: () => [],
    addEventListener: (t, fn) => {
      if (!docListeners.has(t)) docListeners.set(t, []);
      docListeners.get(t).push(fn);
    },
  };
  const windowObj = {
    devicePixelRatio: 1,
    location: { protocol: "http:", host: "127.0.0.1:8765", search: "" },
    addEventListener: (t, fn) => {
      if (!winListeners.has(t)) winListeners.set(t, []);
      winListeners.get(t).push(fn);
    },
    dispatchEvent: (evt) => { (winListeners.get(evt.type) || []).forEach((fn) => fn(evt)); },
  };
  class CustomEvent { constructor(t, o = {}) { this.type = t; this.detail = o.detail; } }
  class FakeWS { constructor() { this.readyState = 1; } addEventListener() {} }
  FakeWS.OPEN = 1; FakeWS.CONNECTING = 0; FakeWS.CLOSED = 3;
  const ctx = {
    window: windowObj, document, location: windowObj.location, CustomEvent,
    WebSocket: FakeWS, URLSearchParams, performance: { now: () => 1000 },
    setTimeout, clearTimeout,
    fetch: async () => ({
      ok: true, status: 200, headers: { get: () => "application/json" },
      json: async () => ({ ok: true, data: {} }),
    }),
    Number, String, Boolean, Array, Object, Set, Map, Math, JSON, Error, Promise,
  };
  const run = (f) => vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), ctx);
  return { byId, makeNode, windowObj, document, ctx, run };
}

const staticDir = process.argv[1];
const main = createEnv(staticDir);
const mainIds = [
  "pill-ws", "pill-device", "pill-yield", "pill-source", "pill-battery", "device-mode-badge",
  "banner-alert", "banner-alert-text", "ds-svg", "svg-l2-fill", "svg-r2-fill", "svg-ls-dot",
  "svg-rs-dot", "svg-lightbar-l", "svg-lightbar-r", "svg-mute-led", "svg-touch-0", "m-tx",
  "m-triggers", "m-gyro", "m-game", "wire-hex", "m-vcm-l", "m-vcm-r", "m-live-l", "m-live-r",
  "meter-vcm-l", "meter-vcm-r", "m-live-frames", "m-live-bt", "m-mic-in", "m-mic-out",
  "m-mic-gain", "m-mic-peak", "mic-gate-badge", "loopback-badge", "live-hap-badge",
  "rec-status-badge", "curve-canvas", "tab-triggers", "mount-trigger-workbench",
  "mount-audio-features", "tel-status-badge", "m-tel-c-forza", "m-tel-c-f1", "m-tel-c-ac",
  "m-tel-c-beamng", "m-tel-src", "m-tel-spd", "m-tel-rpm", "m-tel-flags", "m-tel-rpm-pct",
  "m-tel-rpm-bar", "m-tel-brk-pct", "meter-tel-rpm", "meter-tel-brk", "tel-rpm-leds",
  "trig-mode", "trig-side", "trig-zones", "trig-pos", "trig-end", "trig-str", "trig-freq",
  "trig-snap", "trig-f1", "trig-f2", "trig-ampa", "trig-ampb", "trig-period",
];
mainIds.forEach((id) => {
  const tag = id.includes("meter") ? "progress" : id.includes("canvas") ? "canvas" : "div";
  main.makeNode(tag, id);
});
main.byId.get("tab-triggers").hidden = false;
["app.js", "visual_fx.js", "panels.js", "trigger_canvas.js", "features_ui.js"].forEach(main.run);
main.windowObj.dispatchEvent({ type: "DOMContentLoaded" });

const badSnap = {
  connected: true, is_mock: true,
  device: { connection_mode: "mock" },
  arbitration: { active_source: "DEFAULT", label: "default", connection_mode: "mock" },
  input: {
    l2: "bad", r2: NaN, lx: 9999, ly: -500, rx: "oops", ry: Infinity,
    battery_percent: "NaN", gyro: ["x", NaN, Infinity],
  },
  output: { left_curve: Array(10).fill(0.5), right_curve: Array(10).fill(0.5) },
  audio: {
    vcm_rms: ["bad", NaN],
    live_haptics: { rms_left: "bad", rms_right: Infinity },
    mic_telemetry: {
      input_rms_db: undefined, output_rms_db: "NaN", gate_gain_db: null, peak_level: NaN,
    },
  },
  audio_trigger: {
    active: false, last_peak: "oops", ema_floor: NaN, pulse_count: "bad",
    rate_limited_count: Infinity, max_hz: "bad", config: { enabled: false },
  },
  telemetry: {
    running: true,
    last_frame: {
      source: "forza", format_tag: "", is_race_on: true,
      speed_kmh: "bad", rpm: NaN, max_rpm: "bad", brake: Infinity, gear: 0,
    },
  },
};
main.ctx.renderSnapshot(badSnap);

const lsCx = Number(main.byId.get("svg-ls-dot").getAttribute("cx"));
const lsCy = Number(main.byId.get("svg-ls-dot").getAttribute("cy"));
const rsCx = Number(main.byId.get("svg-rs-dot").getAttribute("cx"));
const rsCy = Number(main.byId.get("svg-rs-dot").getAttribute("cy"));
assert.ok(lsCx >= 139 && lsCx <= 171, `lsCx out of well: ${lsCx}`);
assert.ok(lsCy >= 144 && lsCy <= 176, `lsCy out of well: ${lsCy}`);
assert.ok(rsCx >= 269 && rsCx <= 301, `rsCx out of well: ${rsCx}`);
assert.ok(rsCy >= 144 && rsCy <= 176, `rsCy out of well: ${rsCy}`);

assert.strictEqual(main.byId.get("pill-source").textContent, "Слой: DEFAULT");
assert.strictEqual(main.byId.get("pill-battery").textContent, "Батарея: —");
assert.strictEqual(main.byId.get("m-mic-in").textContent, "—");
assert.strictEqual(main.byId.get("m-triggers").textContent, "0 / 0");
assert.strictEqual(main.byId.get("m-gyro").textContent, "0, 0, 0");
assert.strictEqual(main.byId.get("m-tel-src").textContent, "Forza");
assert.strictEqual(main.byId.get("m-tel-rpm").textContent, "0 / N");
assert.strictEqual(main.byId.get("a2t-val-peak").textContent, "0.000");
assert.strictEqual(main.byId.get("a2t-val-ema").textContent, "0.000");

main.windowObj.DSB.renderTelemetrySnapshot({
  running: true,
  last_frame: {
    source: "f1", format_tag: "f1_25", is_race_on: true,
    speed_kmh: 22, rpm: 3200, max_rpm: 12000, brake: 0.2, gear: -1,
  },
});
assert.strictEqual(main.byId.get("m-tel-rpm").textContent, "3200 / R");
assert.strictEqual(main.byId.get("m-tel-src").textContent, "F1 · f1_25");
main.windowObj.DSB.renderTelemetrySnapshot({
  running: true,
  last_frame: {
    source: "f1", format_tag: "", is_race_on: true,
    speed_kmh: 240, rpm: 9800, max_rpm: 12000, brake: 0.5, gear: 5,
  },
});
assert.strictEqual(main.byId.get("m-tel-rpm").textContent, "9800 / G5");

for (const [id, node] of main.byId.entries()) {
  assert.ok(!String(node.textContent).includes("NaN"), `NaN in #${id}: ${node.textContent}`);
  assert.ok(!String(node.textContent).includes("Infinity"), `Inf in #${id}: ${node.textContent}`);
  if (node.tagName === "PROGRESS") {
    assert.ok(Number.isFinite(Number(node.value || 0)), `Non-finite progress #${id}`);
  }
}

const ov = createEnv(staticDir);
let capturedWs = null;
ov.ctx.WebSocket = class {
  constructor() { this.readyState = 1; this.ls = {}; capturedWs = this; }
  addEventListener(t, fn) { this.ls[t] = fn; }
};
ov.ctx.WebSocket.OPEN = 1; ov.ctx.WebSocket.CONNECTING = 0;
const ovIds = [
  "ov-lb-fill", "ov-ws-dot", "ov-game", "ov-profile", "ov-conn", "ov-battery",
  "ov-trig-fb", "ov-l2-bar", "ov-r2-bar", "ov-l2-val", "ov-r2-val", "ov-trig-canvas",
  "ov-hap-mode", "ov-vcm-l", "ov-vcm-r", "ov-vcm-l-val", "ov-vcm-r-val",
  "ov-gyro-val", "ov-gyro-canvas",
];
ovIds.forEach((id) => {
  const isProg = id.includes("bar") || id.endsWith("vcm-l") || id.endsWith("vcm-r");
  ov.makeNode(isProg ? "progress" : id.includes("canvas") ? "canvas" : "span", id);
});
ov.run("overlay.js");
ov.windowObj.dispatchEvent({ type: "DOMContentLoaded" });
capturedWs.ls.open();
capturedWs.ls.message({ data: JSON.stringify({ type: "telemetry", data: badSnap }) });
assert.strictEqual(ov.byId.get("ov-profile").textContent, "DEFAULT");
assert.strictEqual(ov.byId.get("ov-l2-val").textContent, "0%");
assert.strictEqual(ov.byId.get("ov-battery").textContent, "BAT —");
assert.strictEqual(ov.byId.get("ov-gyro-val").textContent, "0, 0, 0");
for (const [id, node] of ov.byId.entries()) {
  assert.ok(!String(node.textContent).includes("NaN"), `NaN in overlay #${id}`);
}
console.log(JSON.stringify({ ok: true, lsCx, lsCy, rsCx, rsCy }));
"""
    res = _run_node(harness, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# 6. Node VM: WS Reconnect Stale-State Race Guard & Socket-Identity Guard
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_r2_node_vm_ws_reconnect_stale_state_and_socket_guard() -> None:
    """Prove reconnect /api/state never clobbers newer WS frames & stale sockets are ignored."""
    harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function defer() {
  let resolve;
  const p = new Promise((r) => { resolve = r; });
  return { p, resolve };
}
const tick = () => new Promise((r) => setImmediate(r));

async function testModule(filePath, isOverlay) {
  const byId = new Map();
  const winListeners = new Map();
  const sockets = [];
  const pendingTimers = [];
  const fetchQueue = [];
  function mk(tag, id) {
    const n = {
      tagName: tag.toUpperCase(), id, className: "", textContent: "", value: 0,
      hidden: false, attrs: {}, listeners: new Map(),
      classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
      setAttribute(k, v) { this.attrs[k] = String(v); },
      getAttribute(k) { return this.attrs[k] ?? null; },
      addEventListener() {}, closest: () => null,
      getBoundingClientRect: () => ({ width: 320, height: 72 }),
      getContext: () => ({
        setTransform() {}, clearRect() {}, beginPath() {}, moveTo() {}, lineTo() {},
        arc() {}, closePath() {}, stroke() {}, fill() {}, fillText() {}, save() {}, restore() {},
        createLinearGradient: () => ({ addColorStop() {} }),
        createRadialGradient: () => ({ addColorStop() {} }),
      }),
    };
    byId.set(id, n);
    return n;
  }
  const ovIds = [
    "ov-lb-fill", "ov-ws-dot", "ov-game", "ov-profile", "ov-conn", "ov-battery",
    "ov-trig-fb", "ov-l2-bar", "ov-r2-bar", "ov-l2-val", "ov-r2-val", "ov-trig-canvas",
    "ov-hap-mode", "ov-vcm-l", "ov-vcm-r", "ov-vcm-l-val", "ov-vcm-r-val",
    "ov-gyro-val", "ov-gyro-canvas",
  ];
  const appIds = [
    "pill-ws", "pill-device", "pill-yield", "pill-source", "pill-battery", "device-mode-badge",
    "banner-alert", "banner-alert-text", "m-tx", "m-triggers", "m-gyro", "m-game", "wire-hex",
    "m-vcm-l", "m-vcm-r", "m-live-l", "m-live-r", "m-live-frames", "m-live-bt", "m-mic-in",
    "m-mic-out", "m-mic-gain", "m-mic-peak", "mic-gate-badge", "loopback-badge",
    "live-hap-badge", "rec-status-badge", "tab-triggers",
  ];
  (isOverlay ? ovIds : appIds).forEach((id) => mk("div", id));

  class FakeWS {
    constructor(url) { this.url = url; this.readyState = 0; this.ls = {}; sockets.push(this); }
    addEventListener(t, fn) { this.ls[t] = fn; }
  }
  FakeWS.CONNECTING = 0; FakeWS.OPEN = 1; FakeWS.CLOSED = 3;
  class CustomEvent { constructor(t, o = {}) { this.type = t; this.detail = o.detail; } }
  const windowObj = {
    devicePixelRatio: 1, location: { protocol: "http:", host: "127.0.0.1:8765", search: "" },
    addEventListener: (t, fn) => {
      if (!winListeners.has(t)) winListeners.set(t, []);
      winListeners.get(t).push(fn);
    },
    dispatchEvent: (e) => { (winListeners.get(e.type) || []).forEach((fn) => fn(e)); },
  };
  const ctx = {
    window: windowObj, location: windowObj.location, WebSocket: FakeWS, CustomEvent,
    URLSearchParams, performance: { now: () => 1000 },
    document: {
      hidden: false, body: { classList: { add() {} } },
      getElementById: (id) => byId.get(id) || null, querySelectorAll: () => [],
      addEventListener() {},
    },
    setTimeout: (fn) => { pendingTimers.push(fn); return pendingTimers.length; },
    clearTimeout: () => {},
    fetch: () => fetchQueue.shift(),
    Number, String, Boolean, Array, Object, Set, Math, JSON, Error, Promise,
  };
  vm.runInNewContext(fs.readFileSync(filePath, "utf8"), ctx);

  const mkSnap = (game, l2) => ({
    connected: true, is_mock: true, device: { connection_mode: "usb" },
    arbitration: {
      active_game: game, active_source: "DEFAULT", label: "default", connection_mode: "usb",
    },
    input: { l2, r2: 0 }, output: {},
  });
  const mkResp = (game, l2) => ({
    ok: true, status: 200, headers: { get: () => "application/json" },
    json: async () => ({ ok: true, data: mkSnap(game, l2) }),
  });

  fetchQueue.push(Promise.resolve(mkResp("InitialGame", 10)));
  windowObj.dispatchEvent({ type: "DOMContentLoaded" });
  await tick(); await tick();
  assert.strictEqual(sockets.length, 1);
  const ws1 = sockets[0];
  ws1.readyState = 1;
  ws1.ls.open();
  await tick();

  ws1.readyState = 3;
  ws1.ls.close();
  const dStaleState = defer();
  fetchQueue.push(dStaleState.p);
  pendingTimers.pop()();
  assert.strictEqual(sockets.length, 2);
  const ws2 = sockets[1];
  ws2.readyState = 1;
  ws2.ls.open();

  ws2.ls.message({ data: JSON.stringify({ type: "telemetry", data: mkSnap("FreshLive", 200) }) });
  const gameId = isOverlay ? "ov-game" : "m-game";
  assert.strictEqual(byId.get(gameId).textContent, "FreshLive");

  dStaleState.resolve(mkResp("StaleHttp", 5));
  await tick(); await tick();
  assert.strictEqual(byId.get(gameId).textContent, "FreshLive");

  ws1.ls.message({ data: JSON.stringify({ type: "telemetry", data: mkSnap("Zombie", 1) }) });
  assert.strictEqual(byId.get(gameId).textContent, "FreshLive");
  const prevTimers = pendingTimers.length;
  ws1.ls.close();
  assert.strictEqual(pendingTimers.length, prevTimers);
}

(async () => {
  await testModule(process.argv[1] + "/app.js", false);
  await testModule(process.argv[1] + "/overlay.js", true);
  console.log(JSON.stringify({ ok: true }));
})();
"""
    res = _run_node(harness, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# 7. Node VM: HiDPI Canvas Scaling, Label Geometry & Overlay 30 Hz Memoization
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_r2_node_vm_canvas_hidpi_label_geometry_and_overlay_memoization() -> None:
    """Verify HiDPI scaling, curve/painter label clearance, reticle z-order & memoization."""
    harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeRecorderCtx() {
  const ops = [];
  let fillStyle = "", strokeStyle = "";
  return {
    ops,
    get fillStyle() { return fillStyle; }, set fillStyle(v) { fillStyle = String(v); },
    get strokeStyle() { return strokeStyle; }, set strokeStyle(v) { strokeStyle = String(v); },
    lineWidth: 1, font: "", textAlign: "left", lineJoin: "miter", lineCap: "butt",
    setTransform(a, b, c, d) { ops.push({ op: "transform", a, d }); },
    clearRect(x, y, w, h) { ops.push({ op: "clear", w, h }); },
    beginPath() {}, moveTo() {}, lineTo() {}, quadraticCurveTo() {}, closePath() {},
    save() {}, restore() {}, setLineDash() {}, fillRect() {},
    rect(x, y, w, h) { ops.push({ op: "rect", x, y, w, h, fillStyle, strokeStyle }); },
    roundRect(x, y, w, h) { ops.push({ op: "roundRect", x, y, w, h, fillStyle, strokeStyle }); },
    arc(x, y, r) { ops.push({ op: "arc", x, y, r, fillStyle, strokeStyle }); },
    fill() { ops.push({ op: "fill", fillStyle }); },
    stroke() { ops.push({ op: "stroke", strokeStyle }); },
    fillText(text, x, y) { ops.push({ op: "text", text: String(text), x, y, fillStyle }); },
    measureText: (t) => ({ width: String(t).length * 5.6 }),
    createLinearGradient: () => ({ addColorStop() {} }),
    createRadialGradient: () => ({ addColorStop() {} }),
  };
}

const staticDir = process.argv[1];
const byId = new Map();
const winLs = new Map();
function mkEl(tag, id = "") {
  const rec = makeRecorderCtx();
  const n = {
    tagName: tag.toUpperCase(), _id: "", className: "", textContent: "", value: "",
    hidden: false, width: 460, height: 190, _cssW: 460, attrs: {}, childNodes: [],
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    get id() { return this._id; },
    set id(v) {
      if (this._id) byId.delete(this._id);
      this._id = String(v);
      if (this._id) byId.set(this._id, this);
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
      if (k === "width") this.width = Number(v);
      if (k === "height") this.height = Number(v);
    },
    getAttribute(k) { return this.attrs[k] ?? null; },
    removeAttribute(k) { delete this.attrs[k]; },
    append(...kids) { kids.forEach((k) => { if (k) this.childNodes.push(k); }); },
    replaceChildren(...kids) { this.childNodes = []; this.append(...kids); },
    addEventListener() {}, closest: () => null,
    getBoundingClientRect() { return { left: 0, top: 0, width: this._cssW, height: 220 }; },
    getContext: () => rec, _rec: rec,
  };
  if (id) n.id = id;
  return n;
}
const windowObj = {
  devicePixelRatio: 1, location: { protocol: "http:", host: "127.0.0.1:8765", search: "" },
  DSB: {
    setText: (n, v) => { if (n) n.textContent = String(v); },
    setClass() {}, setAttr(n, k, v) { if (n) n.setAttribute(k, v); },
    showAlert() {}, safeButtonAction: (_b, fn) => fn, apiJson: async () => ({}),
  },
  addEventListener: (t, fn) => {
    if (!winLs.has(t)) winLs.set(t, []);
    winLs.get(t).push(fn);
  },
  dispatchEvent: (e) => { (winLs.get(e.type) || []).forEach((fn) => fn(e)); },
};
const ctx = {
  window: windowObj, location: windowObj.location,
  document: {
    activeElement: null, body: mkEl("body"),
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => mkEl(tag),
    createTextNode: (t) => ({ tagName: "#TEXT", textContent: String(t) }),
    addEventListener() {}, querySelectorAll: () => [],
  },
  Number, String, Boolean, Array, Object, Set, Math, JSON, Error, Promise,
  setTimeout, clearTimeout,
};
mkEl("div", "mount-trigger-workbench");
mkEl("section", "tab-triggers");
mkEl("section", "tab-doctor");
["visual_fx.js", "trigger_canvas.js", "health_lab.js"].forEach((f) => {
  vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), ctx);
});
windowObj.dispatchEvent({ type: "DOMContentLoaded" });

const curveCanvas = mkEl("canvas", "curve-canvas");
curveCanvas._cssW = 616;
windowObj.DSB.syncCanvasDpr(curveCanvas, 460, 190);
assert.strictEqual(curveCanvas.width, 616);
curveCanvas._cssW = 1292;
windowObj.DSB.syncCanvasDpr(curveCanvas, 460, 190);
assert.strictEqual(curveCanvas.width, Math.round(460 * 2.5));
windowObj.devicePixelRatio = 2;
curveCanvas._cssW = 616;
windowObj.DSB.syncCanvasDpr(curveCanvas, 460, 190);
assert.strictEqual(curveCanvas.width, 1232);
windowObj.devicePixelRatio = 1;

curveCanvas._rec.ops.length = 0;
windowObj.DSB.drawForceCurveEnhanced(
  curveCanvas, Array(10).fill(0.5), Array(10).fill(0.6), null, 128, 134,
);
const l2Txt = curveCanvas._rec.ops.find((o) => o.op === "text" && o.text.startsWith("L2:"));
const r2Txt = curveCanvas._rec.ops.find((o) => o.op === "text" && o.text.startsWith("R2:"));
assert.ok(l2Txt && r2Txt);
assert.ok(r2Txt.y >= l2Txt.y + 14);
const pills = curveCanvas._rec.ops.filter(
  (o) => (o.op === "roundRect" || o.op === "rect") && o.fillStyle.includes("0.92"),
);
assert.ok(pills.length >= 2);

const painterCanvas = byId.get("painter-canvas");
painterCanvas._rec.ops.length = 0;
windowObj.dispatchEvent({
  type: "dsb:snapshot",
  detail: {
    input: { l2: 140, r2: 210 },
    output: { left_curve: Array(10).fill(0.5), right_curve: Array(10).fill(0.8) },
  },
});
const eightLbl = painterCanvas._rec.ops.find((o) => o.op === "text" && o.text === "8");
const pL2 = painterCanvas._rec.ops.find((o) => o.op === "text" && o.text.startsWith("L2:"));
const pR2 = painterCanvas._rec.ops.find((o) => o.op === "text" && o.text.startsWith("R2:"));
assert.ok(eightLbl && eightLbl.y < 30);
assert.ok(pL2 && pL2.y <= 15 && pR2 && pR2.y <= 15);

const healthCanvas = byId.get("health-stick-canvas");
healthCanvas._cssW = 640;
healthCanvas._rec.ops.length = 0;
windowObj.dispatchEvent({ type: "dsb:tab-change", detail: { tab: "doctor" } });
assert.strictEqual(healthCanvas.width, 640);
assert.strictEqual(healthCanvas.height, 250);
const lastLive = healthCanvas._rec.ops
  .map((o) => o.op === "fill" && o.fillStyle === "#fb7185").lastIndexOf(true);
const lastAmber = healthCanvas._rec.ops
  .map((o) => o.op === "stroke" && o.strokeStyle === "#fbbf24").lastIndexOf(true);
assert.ok(lastLive >= 0 && lastAmber > lastLive);

const ovById = new Map();
const ovWinLs = new Map();
let ovWs = null;
function mkOv(tag, id) { const n = mkEl(tag, ""); n.id = id; ovById.set(id, n); return n; }
const ovIds = [
  "ov-lb-fill", "ov-ws-dot", "ov-game", "ov-profile", "ov-conn", "ov-battery",
  "ov-trig-fb", "ov-l2-bar", "ov-r2-bar", "ov-l2-val", "ov-r2-val", "ov-trig-canvas",
  "ov-hap-mode", "ov-vcm-l", "ov-vcm-r", "ov-vcm-l-val", "ov-vcm-r-val",
  "ov-gyro-val", "ov-gyro-canvas",
];
ovIds.forEach((id) => mkOv(id.includes("canvas") ? "canvas" : "span", id));
class OvWS {
  constructor() { this.readyState = 1; this.ls = {}; ovWs = this; }
  addEventListener(t, fn) { this.ls[t] = fn; }
}
OvWS.OPEN = 1; OvWS.CONNECTING = 0;
const ovCtx = {
  window: {
    devicePixelRatio: 1, location: { protocol: "http:", host: "127.0.0.1:8765", search: "" },
    addEventListener: (t, fn) => {
      if (!ovWinLs.has(t)) ovWinLs.set(t, []);
      ovWinLs.get(t).push(fn);
    },
  },
  location: { protocol: "http:", host: "127.0.0.1:8765", search: "" },
  document: { body: { classList: { add() {} } }, getElementById: (id) => ovById.get(id) || null },
  WebSocket: OvWS, URLSearchParams, setTimeout, clearTimeout,
  fetch: async () => ({ ok: false }),
  Number, String, Boolean, Array, Object, Set, Math, JSON,
};
vm.runInNewContext(fs.readFileSync(staticDir + "/overlay.js", "utf8"), ovCtx);
(ovWinLs.get("DOMContentLoaded") || []).forEach((fn) => fn());
ovWs.ls.open();
const idleSnap = {
  connected: true, device: { connection_mode: "usb" },
  arbitration: { active_source: "DEFAULT", label: "default", connection_mode: "usb" },
  input: { l2: 64, r2: 128, gyro: [10, 20, 30], accel: [0, 0, 0] },
  output: { left_curve: Array(10).fill(0.4), right_curve: Array(10).fill(0.7) },
};
for (let i = 0; i < 30; i += 1) {
  ovWs.ls.message({ data: JSON.stringify({ type: "telemetry", data: idleSnap }) });
}
const trigClears = ovById.get("ov-trig-canvas")._rec.ops.filter((o) => o.op === "clear").length;
const gyroClears = ovById.get("ov-gyro-canvas")._rec.ops.filter((o) => o.op === "clear").length;
assert.strictEqual(trigClears, 1);
assert.strictEqual(gyroClears, 1);

const deltaSnap = JSON.parse(JSON.stringify(idleSnap));
deltaSnap.input.l2 = 180;
deltaSnap.input.gyro = [100, 20, 30];
ovWs.ls.message({ data: JSON.stringify({ type: "telemetry", data: deltaSnap }) });
assert.strictEqual(ovById.get("ov-trig-canvas")._rec.ops.filter((o) => o.op === "clear").length, 2);
assert.strictEqual(ovById.get("ov-gyro-canvas")._rec.ops.filter((o) => o.op === "clear").length, 2);

const connCases = [
  [{ connected: true, arbitration: { connection_mode: "usb" } }, "usb"],
  [{ connected: true, arbitration: { connection_mode: "bluetooth" } }, "bluetooth"],
  [{ connected: true, arbitration: { connection_mode: "mock" } }, "mock"],
  [{ connected: true, arbitration: { connection_mode: "usb", yield_active: true } }, "yield"],
  [{ connected: false, arbitration: { connection_mode: "offline" } }, "offline"],
];
for (const [s, expected] of connCases) {
  ovWs.ls.message({ data: JSON.stringify({ type: "telemetry", data: s }) });
  assert.strictEqual(ovById.get("ov-conn").getAttribute("data-conn"), expected);
}
console.log(JSON.stringify({ ok: true, trigClears, gyroClears }));
"""
    res = _run_node(harness, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# 8. Node VM: Trigger Bounds Sync, A/B Rollback, Mic Hysteresis & Profile UX
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_r2_node_vm_trigger_bounds_ab_rollback_and_mic_hysteresis() -> None:
    """Verify painter bounds sync, A/B rollback, mic hysteresis, A2T lock/i18n, drawer close."""
    harness = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const tick = () => new Promise((r) => setImmediate(r));
function defer() {
  let res, rej;
  const p = new Promise((a, b) => { res = a; rej = b; });
  return { p, res, rej };
}

const staticDir = process.argv[1];
const byId = new Map();
const winLs = new Map();
function makeClassList(el) {
  const set = new Set();
  const sync = () => { el._cls = Array.from(set).join(" "); };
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
      sync();
    },
  };
}
function mk(tag, id = "") {
  const n = {
    tagName: tag.toUpperCase(), _id: "", _cls: "", textContent: "", value: "", checked: false,
    disabled: false, hidden: false, open: false, type: "", min: "0", max: "9",
    attrs: {}, childNodes: [], ls: new Map(),
    get id() { return this._id; },
    set id(v) {
      if (this._id) byId.delete(this._id);
      this._id = String(v);
      if (this._id) byId.set(this._id, this);
    },
    get className() { return this._cls; },
    set className(v) { this.classList._reset(v); },
    get children() {
      return this.childNodes.filter((c) => c && c.tagName && !c.tagName.startsWith("#"));
    },
    get options() { return this.childNodes.filter((c) => c && c.tagName === "OPTION"); },
    get firstChild() { return this.childNodes[0] || null; },
    setAttribute(k, v) {
      const s = String(v);
      this.attrs[k] = s;
      if (k === "id") this.id = s;
      else if (k === "value") this.value = s;
      else if (k === "min") this.min = s;
      else if (k === "max") this.max = s;
    },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    removeAttribute(k) { delete this.attrs[k]; },
    append(...kids) {
      kids.forEach((k) => { if (k) { k.parentNode = this; this.childNodes.push(k); } });
    },
    replaceChildren(...kids) { this.childNodes = []; this.append(...kids); },
    addEventListener(t, fn) { if (!this.ls.has(t)) this.ls.set(t, []); this.ls.get(t).push(fn); },
    dispatch(t, evt = {}) { (this.ls.get(t) || []).forEach((fn) => fn(evt)); },
    closest: () => null, focus() {}, select() {}, remove() {},
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 540, height: 210 }),
    getContext: () => ({
      setTransform() {}, clearRect() {}, beginPath() {}, moveTo() {}, lineTo() {}, arc() {},
      quadraticCurveTo() {}, closePath() {}, stroke() {}, fill() {}, fillRect() {}, fillText() {},
      save() {}, restore() {}, setLineDash() {}, rect() {}, roundRect() {},
      measureText: (t) => ({ width: String(t).length * 5 }),
      createLinearGradient: () => ({ addColorStop() {} }),
    }),
    querySelector(sel) {
      if (sel.startsWith("#")) return byId.get(sel.slice(1)) || null;
      if (sel.startsWith(".")) {
        const cls = sel.slice(1);
        const q = [...this.childNodes];
        while (q.length) {
          const cur = q.shift();
          if (cur && cur.classList && cur.classList.contains(cls)) return cur;
          if (cur && cur.childNodes) q.push(...cur.childNodes);
        }
      }
      return null;
    },
    querySelectorAll: () => [],
  };
  n.classList = makeClassList(n);
  if (id) n.id = id;
  return n;
}

const alerts = [];
const apiCalls = [];
let apiHandler = async () => ({});
const document = {
  activeElement: null, hidden: false, body: mk("body"),
  execCommand: () => true,
  getElementById: (id) => byId.get(id) || null,
  createElement: (tag) => mk(tag),
  createElementNS: (_ns, tag) => mk(tag),
  createTextNode: (t) => ({ tagName: "#TEXT", textContent: String(t) }),
  querySelectorAll: () => [], addEventListener() {},
};
class CustomEvent { constructor(t, o = {}) { this.type = t; this.detail = o.detail; } }
class FakeWS { constructor() { this.readyState = 1; } addEventListener() {} }
FakeWS.OPEN = 1; FakeWS.CONNECTING = 0; FakeWS.CLOSED = 3;
const windowObj = {
  devicePixelRatio: 1, location: { protocol: "http:", host: "127.0.0.1:8765", search: "" },
  addEventListener: (t, fn) => {
    if (!winLs.has(t)) winLs.set(t, []);
    winLs.get(t).push(fn);
  },
  dispatchEvent: (e) => { (winLs.get(e.type) || []).forEach((fn) => fn(e)); },
};
const ctx = {
  window: windowObj, document, location: windowObj.location, CustomEvent, WebSocket: FakeWS,
  navigator: {}, URL: { createObjectURL: () => "blob:1", revokeObjectURL() {} }, Blob: class {},
  performance: { now: () => 1000 }, setTimeout, clearTimeout,
  fetch: async () => ({
    ok: true, status: 200, headers: { get: () => "application/json" },
    json: async () => ({ ok: true, data: {} }),
  }),
  Number, String, Boolean, Array, Object, Set, Map, Math, JSON, Error, Promise,
};

const nodeIds = [
  "banner-alert", "banner-alert-text", "tab-triggers", "tab-doctor",
  "trig-side", "trig-preset", "trig-mode", "trig-pos", "trig-end", "trig-str", "trig-freq",
  "trig-snap", "trig-f1", "trig-f2", "trig-ampa", "trig-ampb", "trig-period", "trig-zones",
  "lbl-t-pos", "lbl-t-end", "lbl-t-str", "lbl-t-freq", "lbl-t-snap", "lbl-t-f1", "lbl-t-f2",
  "lbl-t-ampa", "lbl-t-ampb", "lbl-t-period", "mic-open", "mic-close", "lbl-mic-open",
  "lbl-mic-close", "mic-hpf", "mic-boost", "profiles-list", "games-list", "games-search",
  "games-mode-filter", "games-count-badge", "mount-trigger-workbench", "mount-audio-features",
  "custom-game-drawer", "custom-mod-drawer", "mods-catalog-list", "mods-tier-filter",
  "mods-selected-badge", "zip-mod-id", "install-mod-id", "mods-staged-list",
  "mods-installed-list", "guide-revisions", "guide-connections", "doctor-list",
];
nodeIds.forEach((id) => {
  const isBox = id.includes("list") || id.includes("mount") || id.includes("drawer");
  mk(isBox ? "div" : "input", id);
});
byId.get("trig-mode").value = "weapon";
byId.get("trig-side").value = "right";
byId.get("trig-pos").value = "2";
byId.get("trig-end").value = "5";
byId.get("mic-open").value = "-38";
byId.get("mic-close").value = "-44";

const jsMods = [
  "app.js", "visual_fx.js", "panels.js", "catalog_ui.js",
  "trigger_canvas.js", "features_ui.js", "health_lab.js",
];
jsMods.forEach((f) => vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), ctx));

windowObj.DSB.showAlert = (msg, kind = "info") => alerts.push({ msg, kind });
windowObj.DSB.apiJson = (url, method = "GET", body = null) => {
  apiCalls.push({ url, method, body });
  return apiHandler(url, method, body);
};
windowObj.DSB.lastSnapshot = { arbitration: { active_source: "DEFAULT", label: "default" } };

(async () => {
  apiHandler = async (url) => {
    if (url === "/api/profiles") {
      return {
        profiles: [
          {
            id: "default", name: "Default", description: "Base",
            left_trigger: { mode: "off" }, right_trigger: { mode: "off" },
          },
          {
            id: "fps", name: "FPS", description: "Snap",
            left_trigger: { mode: "feedback" }, right_trigger: { mode: "weapon" },
          },
        ],
        trigger_presets: {
          p_a: { mode: "feedback", strength: 4 },
          p_b: { mode: "weapon", position: 2, end_position: 5, strength: 7 },
        },
        games: [],
      };
    }
    if (url === "/api/mods/catalog") return { mods: [], staged: [], installed: [] };
    if (url === "/api/buyers-guide") {
      return { recommended_controller: {}, revisions: [], connection_plans: [] };
    }
    if (url === "/api/doctor") return { items: [] };
    if (url === "/api/audio-trigger") return { active: false, config: { enabled: false } };
    if (url === "/api/health-lab/passport") {
      return { passport: { ok: true }, markdown: "# Zero-PII Passport" };
    }
    return {};
  };
  windowObj.dispatchEvent({ type: "DOMContentLoaded" });
  await tick(); await tick();

  assert.strictEqual(byId.get("trig-pos").min, "2");
  assert.strictEqual(byId.get("trig-pos").max, "7");
  byId.get("painter-canvas").dispatch("keydown", { key: "ArrowUp", preventDefault() {} });
  assert.strictEqual(byId.get("trig-mode").value, "feedback");
  assert.strictEqual(byId.get("trig-pos").min, "0");
  assert.strictEqual(byId.get("trig-pos").max, "9");

  const selA = byId.get("ab-preset-a");
  const selB = byId.get("ab-preset-b");
  selA.value = "p_a"; selB.value = "p_b";
  apiHandler = async (_url, _m, body) => {
    if (body && body.side === "right") throw new Error("HTTP 503");
    return {};
  };
  byId.get("btn-ab-swap").dispatch("click");
  await tick(); await tick();
  assert.strictEqual(selA.value, "p_a");
  assert.strictEqual(selB.value, "p_b");
  assert.ok(byId.get("banner-alert").classList.contains("alert-error"));
  assert.ok(byId.get("banner-alert-text").textContent.includes("503"));

  const micOpen = byId.get("mic-open");
  const micClose = byId.get("mic-close");
  micOpen.value = "-52";
  micOpen.dispatch("input");
  assert.strictEqual(Number(micClose.value), -52);
  micClose.value = "-30";
  micClose.dispatch("input");
  assert.strictEqual(Number(micOpen.value), -30);

  const pItems = byId.get("profiles-list").children;
  assert.strictEqual(pItems.length, 2);
  assert.strictEqual(pItems[0].getAttribute("data-active"), "true");
  assert.strictEqual(pItems[1].getAttribute("data-active"), "false");
  assert.ok(pItems[0].querySelector(".btn-secondary") !== null);
  windowObj.dispatchEvent({
    type: "dsb:snapshot",
    detail: { arbitration: { active_source: "DEFAULT", label: "fps" } },
  });
  assert.strictEqual(pItems[0].getAttribute("data-active"), "false");
  assert.strictEqual(pItems[1].getAttribute("data-active"), "true");

  byId.get("btn-a2t-lang").dispatch("click");
  assert.strictEqual(byId.get("a2t-lbl-target").textContent, "Target Trigger");
  assert.strictEqual(byId.get("a2t-lbl-style").textContent, "Effect Style");
  const dA2t = defer();
  let a2tPosts = 0;
  apiHandler = (url) => {
    if (url === "/api/audio-trigger") { a2tPosts += 1; return dA2t.p; }
    return Promise.resolve({});
  };
  const a2tChk = byId.get("a2t-enabled");
  a2tChk.checked = true;
  a2tChk.dispatch("change");
  assert.strictEqual(a2tChk.disabled, true);
  a2tChk.dispatch("change");
  assert.strictEqual(a2tPosts, 1);
  dA2t.res({ active: false, config: { enabled: true, effect_style: "recoil_kick" } });
  await tick(); await tick();
  assert.strictEqual(a2tChk.disabled, false);

  const gameDrawer = byId.get("custom-game-drawer").firstChild;
  gameDrawer.open = true;
  byId.get("cg-title").value = "Test Game";
  byId.get("cg-exe").value = "TestGame.exe";
  apiHandler = async (url) => {
    if (url === "/api/catalog/games") return { game: { title: "Test Game" }, status: {} };
    return {
      profiles: [], trigger_presets: {}, games: [], mods: [], staged: [],
      installed: [], revisions: [], connection_plans: [], items: [],
    };
  };
  byId.get("btn-add-user-game").dispatch("click");
  await tick(); await tick();
  assert.strictEqual(gameDrawer.open, false);

  alerts.length = 0;
  apiHandler = async () => ({ passport: { ok: true }, markdown: "# Zero-PII Passport" });
  byId.get("btn-health-copy-md").dispatch("click");
  await tick(); await tick();
  assert.ok(alerts.some((a) => a.kind === "info" && a.msg.includes("скопирован")));

  console.log(JSON.stringify({ ok: true }));
})();
"""
    res = _run_node(harness, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# 9. Playwright Live Multi-Viewport Beauty, Layout & Overlay E2E
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-052")
@pytest.mark.e2e
def test_r2_playwright_live_multi_viewport_beauty_and_layout_e2e() -> None:
    """Verify zero runtime/CSP errors, zero overflow, 1-row tabs, HiDPI canvases & /overlay."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    viewports = (("1440", 1440, 900), ("1280", 1280, 720), ("960", 960, 800))
    all_tabs = (
        "overview", "triggers", "audio", "telemetry",
        "profiles", "mods", "dsx", "guide", "doctor",
    )

    with _live_mock_server() as base_url, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            for vp_name, width, height in viewports:
                ctx = browser.new_context(viewport={"width": width, "height": height})
                page = ctx.new_page()
                errors: list[str] = []
                page.on(
                    "console",
                    lambda m, errs=errors: errs.append(f"console.{m.type}: {m.text}")
                    if m.type == "error"
                    else None,
                )
                page.on("pageerror", lambda e, errs=errors: errs.append(f"pageerror: {e}"))
                page.on("requestfailed", lambda r, errs=errors: errs.append(f"reqfailed: {r.url}"))
                page.on(
                    "response",
                    lambda r, errs=errors: errs.append(f"http{r.status}: {r.url}")
                    if r.status >= 400
                    else None,
                )
                page.add_init_script(
                    "window.__csp = [];"
                    "document.addEventListener('securitypolicyviolation',"
                    "(e) => window.__csp.push(e.violatedDirective));"
                )
                page.goto(f"{base_url}/?mode=pro", wait_until="networkidle")
                page.wait_for_timeout(350)

                chrome = page.evaluate("""() => {
                    const tabs = Array.from(document.querySelectorAll('.tab[role="tab"]'));
                    const tops = tabs.map((t) => Math.round(t.getBoundingClientRect().top));
                    const navEl = document.querySelector('.tabs');
                    const navH = Math.round(navEl.getBoundingClientRect().height);
                    return {
                        rows: new Set(tops).size,
                        navH,
                        pillSource: document.getElementById('pill-source')?.textContent || '',
                    };
                }""")
                if vp_name in ("1440", "1280"):
                    assert chrome["rows"] == 1, f"{vp_name}: expected 1 tab row"
                    assert chrome["navH"] <= 64, f"{vp_name}: tabsHeight={chrome['navH']} > 64"
                assert chrome["pillSource"] == "Слой: По умолчанию"

                for tab_id in all_tabs:
                    page.click(f"#tab-btn-{tab_id}")
                    page.wait_for_timeout(120)
                    if tab_id == "mods" and vp_name == "960":
                        page.evaluate("""() => {
                            const box = document.getElementById('mods-staged-list');
                            const item = document.createElement('div');
                            item.className = 'list-item';
                            const p = document.createElement('p');
                            p.textContent = 'SHA-256: ' + 'f0e1d2c3'.repeat(8)
                              + ' · C:\\\\Games\\\\TestUserPath\\\\ModArchive';
                            item.append(p);
                            box.replaceChildren(item);
                        }""")
                        page.wait_for_timeout(60)

                    metrics = page.evaluate("""() => {
                        const doc = document.documentElement;
                        const ov = Math.max(0, doc.scrollWidth - window.innerWidth);
                        const res = { overflowPx: ov };
                        const hc = document.getElementById('health-stick-canvas');
                        if (hc && hc.offsetParent !== null) {
                            const r = hc.getBoundingClientRect();
                            res.healthW = Math.round(r.width);
                            res.healthDensity = hc.width / Math.max(1, r.width);
                        }
                        const cc = document.getElementById('curve-canvas');
                        if (cc && cc.offsetParent !== null) {
                            const cw = Math.max(1, cc.getBoundingClientRect().width);
                            res.curveDensity = cc.width / cw;
                        }
                        const pc = document.getElementById('painter-canvas');
                        if (pc && pc.offsetParent !== null) {
                            const pw = Math.max(1, pc.getBoundingClientRect().width);
                            res.painterDensity = pc.width / pw;
                        }
                        const mf = document.getElementById('mods-tier-filter');
                        const mk = document.getElementById('mods-nexus-key');
                        if (mf && mk && mf.offsetParent !== null) {
                            const b1 = mf.getBoundingClientRect().bottom;
                            const b2 = mk.getBoundingClientRect().bottom;
                            res.modBottomDiff = Math.abs(b1 - b2);
                        }
                        const apSel = '#profiles-list .list-item[data-active="true"]';
                        const ap = document.querySelector(apSel);
                        if (ap) res.activeProfId = ap.getAttribute('data-profile-id');
                        return res;
                    }""")
                    assert metrics["overflowPx"] == 0, f"{vp_name}/{tab_id} overflow"
                    if tab_id == "doctor":
                        assert metrics["healthW"] <= 660
                        assert metrics["healthDensity"] >= 0.95
                    if tab_id == "triggers":
                        assert metrics["curveDensity"] >= 0.95
                        assert metrics["painterDensity"] >= 0.95
                    if tab_id == "mods":
                        assert metrics["modBottomDiff"] <= 2.0
                    if tab_id == "profiles":
                        assert metrics.get("activeProfId") == "default"

                csp_violations = page.evaluate("() => window.__csp || []")
                assert not csp_violations, f"{vp_name}: CSP violations {csp_violations}"
                assert not errors, f"{vp_name}: runtime errors {errors}"
                ctx.close()

            for qs in ("", "?compact=1"):
                ctx = browser.new_context(viewport={"width": 620, "height": 340})
                page = ctx.new_page()
                errors = []
                page.on(
                    "console",
                    lambda m, errs=errors: errs.append(m.text) if m.type == "error" else None,
                )
                page.on("pageerror", lambda e, errs=errors: errs.append(str(e)))
                page.goto(f"{base_url}/overlay{qs}", wait_until="networkidle")
                page.wait_for_timeout(350)
                ov = page.evaluate("""() => {
                    const g = document.querySelector('#ov-sec-gyro .sec-label');
                    const t = document.querySelector('#ov-sec-triggers .sec-label');
                    const gb = g.getBoundingClientRect();
                    const tb = t.getBoundingClientRect();
                    const doc = document.documentElement;
                    const conn = document.getElementById('ov-conn');
                    return {
                        overflowPx: Math.max(0, doc.scrollWidth - window.innerWidth),
                        gyroH: gb.height,
                        topDiff: Math.abs(gb.top - tb.top),
                        profile: document.getElementById('ov-profile')?.textContent || '',
                        connAttr: conn ? (conn.getAttribute('data-conn') || '') : '',
                    };
                }""")
                assert not errors, f"/overlay{qs}: runtime errors {errors}"
                assert ov["overflowPx"] == 0
                assert ov["gyroH"] <= 18.0
                assert ov["topDiff"] <= 4.0
                assert ov["profile"] == "DEFAULT"
                assert ov["connAttr"] == "mock"
                ctx.close()
        finally:
            browser.close()


# ---------------------------------------------------------------------------
# 10. Playwright Keyboard A11y, Painter Keyboard, Reduced Motion & Forced Colors E2E
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-052")
@pytest.mark.e2e
def test_r2_playwright_keyboard_a11y_and_reduced_motion_e2e() -> None:
    """Verify skip-link, keyboard tabs, Escape alert, painter keys, and a11y media modes."""
    pw_sync = pytest.importorskip("playwright.sync_api")

    with _live_mock_server() as base_url, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 720})
            page = ctx.new_page()
            errors: list[str] = []
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"{base_url}/?mode=pro", wait_until="networkidle")
            page.wait_for_timeout(300)

            page.keyboard.press("Tab")
            skip_check = page.evaluate("""() => {
                const a = document.activeElement;
                return { cls: a ? a.className : '', href: a ? a.getAttribute('href') : '' };
            }""")
            assert "skip-link" in skip_check["cls"]
            assert skip_check["href"] == "#main-content"

            page.focus("#tab-btn-overview")
            page.keyboard.press("ArrowRight")
            assert page.get_attribute("#tab-btn-triggers", "aria-selected") == "true"
            outline = page.evaluate("""() => {
                const cs = getComputedStyle(document.activeElement);
                return { style: cs.outlineStyle, width: cs.outlineWidth };
            }""")
            assert outline["style"] != "none" and outline["width"] != "0px"

            page.keyboard.press("End")
            assert page.get_attribute("#tab-btn-doctor", "aria-selected") == "true"
            page.keyboard.press("Home")
            assert page.get_attribute("#tab-btn-overview", "aria-selected") == "true"

            page.evaluate("() => window.DSB.showAlert('Test notification', 'info')")
            is_hidden_js = (
                "() => document.getElementById('banner-alert').classList.contains('hidden')"
            )
            assert not page.evaluate(is_hidden_js)
            assert page.get_attribute("#banner-alert", "role") == "status"
            assert page.get_attribute("#banner-alert", "aria-live") == "polite"
            page.keyboard.press("Escape")
            assert page.evaluate(is_hidden_js)

            page.click("#tab-btn-triggers")
            page.wait_for_timeout(150)
            page.focus("#painter-canvas")
            page.keyboard.press("ArrowRight")
            page.keyboard.press("7")
            zones_val = page.input_value("#trig-zones")
            assert zones_val.split(",")[1] == "7", f"Expected zone 1 == '7', got {zones_val!r}"

            page.emulate_media(reduced_motion="reduce", forced_colors="active")
            page.wait_for_timeout(100)
            a11y_media = page.evaluate("""() => {
                const activeTab = document.querySelector('.tab.active');
                const cs = getComputedStyle(activeTab);
                return {
                    rmMatches: window.matchMedia('(prefers-reduced-motion: reduce)').matches,
                    fcMatches: window.matchMedia('(forced-colors: active)').matches,
                    borderTopWidth: cs.borderTopWidth,
                };
            }""")
            assert a11y_media["rmMatches"] is True
            assert a11y_media["fcMatches"] is True
            assert a11y_media["borderTopWidth"] == "2px"
            assert not errors, f"Runtime errors during keyboard/a11y flow: {errors}"
            ctx.close()
        finally:
            browser.close()


# ---------------------------------------------------------------------------
# 11. Wave 4 Forced-Colors Canvas, A11y Focus, ARIA & 1024px Tablist Oracles
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w4_ui_static_contracts_and_canvas_clearance() -> None:
    """Verify Wave 4 forced-colors palette, ARIA hooks, overlay h1, and painter clearance."""
    vfx = (STATIC_DIR / "visual_fx.js").read_text(encoding="utf-8")
    trig = (STATIC_DIR / "trigger_canvas.js").read_text(encoding="utf-8")
    health = (STATIC_DIR / "health_lab.js").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    panels = (STATIC_DIR / "panels.js").read_text(encoding="utf-8")
    feat = (STATIC_DIR / "features_ui.js").read_text(encoding="utf-8")
    ov_html = (STATIC_DIR / "overlay.html").read_text(encoding="utf-8")
    ov_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")
    ov_js = (STATIC_DIR / "overlay.js").read_text(encoding="utf-8")

    assert "getCanvasPalette" in vfx and "dsb:theme-change" in vfx
    assert "dpr === 1 && cssW > 0 && cssW < logicalW" in vfx
    assert "t: 34" in trig and "ph: LOGICAL_H - 66" in trig
    assert "Math.max(26, barY - 5)" in trig and "ctx.roundRect(px, 1, pw, 13, 4)" in trig
    assert "■ Редактор · ┄ Применено" in trig and "getCanvasPalette" in trig
    assert "getCanvasPalette" in health and "dsb:theme-change" in health
    assert "el.contains(document.activeElement)" in app_js and "dsb:theme-change" in app_js
    assert '"aria-pressed"' in panels and "(откроется в новой вкладке)" in panels
    assert "opens in a new tab" in feat and "откроется в новой вкладке" in feat
    assert '<h1 id="ov-game" class="hud-game">' in ov_html
    assert 'id="ov-conn"' in ov_html and 'role="status"' in ov_html
    assert 'aria-live="polite"' in ov_html
    assert "aspect-ratio: 320 / 52" in ov_css and "getOverlayPalette" in ov_js


def _assert_canvas_forced_contrast(page: Any, selector: str, expect_light: bool) -> None:
    """Verify forced-colors canvas fills Canvas bg and paints >=3:1 foreground pixels."""
    res: dict[str, Any] = page.evaluate(
        """(sel) => {
            const c = document.querySelector(sel);
            if (!c || !c.width || !c.height) return { ok: false };
            const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
            const lum = (r, g, b) => {
                const f = (v) => {
                    const s = v / 255;
                    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
                };
                return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
            };
            const bgL = lum(d[0], d[1], d[2]);
            let maxCr = 1;
            for (let i = 0; i < d.length; i += 16) {
                if (d[i + 3] < 200) continue;
                const l = lum(d[i], d[i + 1], d[i + 2]);
                const cr = (Math.max(bgL, l) + 0.05) / (Math.min(bgL, l) + 0.05);
                if (cr > maxCr) maxCr = cr;
            }
            return { ok: true, bgL, maxCr, alpha0: d[3] };
        }""",
        selector,
    )
    assert res.get("ok") and res["alpha0"] >= 250, f"{selector} not opaque in forced-colors: {res}"
    if expect_light:
        assert res["bgL"] > 0.7, f"{selector} expected light Canvas bg, got {res}"
    else:
        assert res["bgL"] < 0.3, f"{selector} expected dark Canvas bg, got {res}"
    assert res["maxCr"] >= 3.0, f"{selector} contrast < 3.0 in forced-colors: {res}"


@allow_mock("WAIVER-052")
@pytest.mark.e2e
def test_w4_playwright_a11y_focus_aria_and_1024_tablist_e2e() -> None:
    """Verify 1024px single-row tabs, focus restore, ARIA labels, and recorder aria-pressed."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_mock_server() as base_url, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1024, "height": 720})
            page = ctx.new_page()
            page.goto(f"{base_url}/?mode=pro", wait_until="networkidle")
            page.wait_for_timeout(250)
            tabs_info: dict[str, Any] = page.evaluate("""() => {
                const tl = document.querySelector('.tablist');
                const clipped = [...document.querySelectorAll('.tabs [role="tab"]')].filter(
                    (b) => b.getBoundingClientRect().right > window.innerWidth + 1,
                ).length;
                return {
                    clipped,
                    tabOverflow: tl ? tl.scrollWidth - tl.clientWidth : 0,
                    overflow: document.documentElement.scrollWidth - window.innerWidth,
                };
            }""")
            assert (
                tabs_info["clipped"] == 0
                and tabs_info["tabOverflow"] <= 2
                and tabs_info["overflow"] <= 0
            ), tabs_info
            page.keyboard.press("Tab")
            page.keyboard.press("Enter")
            mc_focus: dict[str, Any] = page.evaluate("""() => {
                const el = document.activeElement;
                const cs = el ? getComputedStyle(el) : null;
                return { id: el?.id || '', outline: cs ? cs.outlineStyle : 'none' };
            }""")
            assert mc_focus["id"] == "main-content" and mc_focus["outline"] != "none", mc_focus
            page.evaluate("() => window.DSB.showAlert('Wave4 alert', 'info')")
            page.focus("#btn-dismiss-alert")
            page.keyboard.press("Escape")
            assert page.evaluate("() => document.activeElement?.getAttribute('role') === 'tab'")
            page.click("#tab-btn-mods")
            page.wait_for_timeout(150)
            mod_labels: list[str] = page.evaluate(
                "() => [...document.querySelectorAll('#tab-mods a.mod-link')]"
                ".map((a) => a.getAttribute('aria-label') || '')",
            )
            assert mod_labels and len(mod_labels) == len(set(mod_labels))
            assert all("(откроется в новой вкладке)" in lb for lb in mod_labels)
            page.click("#tab-btn-triggers")
            page.wait_for_timeout(120)
            assert page.get_attribute("#btn-rec-start", "aria-pressed") == "false"
            page.click("#btn-rec-start")
            page.wait_for_timeout(150)
            assert page.get_attribute("#btn-rec-start", "aria-pressed") == "true"
            page.click("#btn-rec-stop")
            page.wait_for_timeout(150)
            assert page.get_attribute("#btn-rec-start", "aria-pressed") == "false"
            ctx.close()
        finally:
            browser.close()


@allow_mock("WAIVER-052")
@pytest.mark.e2e
def test_w4_playwright_forced_colors_all_five_canvases_e2e() -> None:
    """Verify Light/Dark forced-colors contrast on all 5 canvases, tab focus, range, overlay h1."""
    pw_sync = pytest.importorskip("playwright.sync_api")
    with _live_mock_server() as base_url, pw_sync.sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            for scheme in ("light", "dark"):
                is_light = scheme == "light"
                ctx = browser.new_context(
                    viewport={"width": 1280, "height": 720},
                    color_scheme=scheme,
                    forced_colors="active",
                )
                page = ctx.new_page()
                page.goto(f"{base_url}/?mode=pro", wait_until="networkidle")
                page.wait_for_timeout(200)
                page.focus("#tab-btn-overview")
                page.keyboard.press("ArrowRight")
                page.keyboard.press("ArrowLeft")
                tab_out: dict[str, str] = page.evaluate("""() => {
                    const cs = getComputedStyle(document.activeElement);
                    const rng = document.querySelector('input[type="range"]');
                    return {
                        outline: cs.outlineStyle,
                        width: cs.outlineWidth,
                        appearance: rng ? getComputedStyle(rng).appearance : 'none',
                    };
                }""")
                assert tab_out["outline"] != "none" and tab_out["width"] != "0px", tab_out
                assert tab_out["appearance"] != "none", tab_out
                page.click("#tab-btn-triggers")
                page.wait_for_timeout(150)
                _assert_canvas_forced_contrast(page, "#curve-canvas", is_light)
                _assert_canvas_forced_contrast(page, "#painter-canvas", is_light)
                page.click("#tab-btn-doctor")
                page.wait_for_timeout(150)
                _assert_canvas_forced_contrast(page, "#health-stick-canvas", is_light)
                page.goto(f"{base_url}/overlay", wait_until="networkidle")
                page.wait_for_timeout(250)
                assert page.locator("h1#ov-game").count() == 1
                assert page.get_attribute("#ov-conn", "role") == "status"
                assert page.get_attribute("#ov-conn", "aria-live") == "polite"
                _assert_canvas_forced_contrast(page, "#ov-trig-canvas", is_light)
                _assert_canvas_forced_contrast(page, "#ov-gyro-canvas", is_light)
                ctx.close()
        finally:
            browser.close()
