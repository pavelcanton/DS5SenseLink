"""Wave 3 UI Static Craft, WCAG 2.2 AA Contrast, Strict CSP & Live HTTP Asset Oracle Tests."""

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


# ---------------------------------------------------------------------------
# Color & WCAG 2.2 Contrast Helpers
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
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(rgb[0]) + 0.7152 * _lin(rgb[1]) + 0.0722 * _lin(rgb[2])


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _extract_css_root_vars(css_text: str) -> dict[str, str]:
    root_match = re.search(r":root\s*\{([^}]*)\}", css_text, flags=re.DOTALL)
    assert root_match is not None, "Missing :root block in CSS"
    return {
        m.group(1).strip(): m.group(2).strip()
        for m in re.finditer(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", root_match.group(1))
    }


# ---------------------------------------------------------------------------
# HTML Accessibility & DOM-ID Parser
# ---------------------------------------------------------------------------


class _StaticHtmlAuditor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.duplicate_ids: list[str] = []
        self.label_for_targets: set[str] = set()
        self.unlabeled_controls: list[str] = []
        self.buttons_without_type: list[str] = []
        self.unsafe_blank_links: list[str] = []
        self.generic_aria_label_without_role: list[str] = []
        self.tabs: list[dict[str, str]] = []
        self.tabpanels: list[dict[str, str]] = []
        self.tags_seen: set[str] = set()
        self.classes_seen: set[str] = set()
        self._label_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        self.tags_seen.add(tag_l)
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if "class" in attr_map:
            self.classes_seen.update(attr_map["class"].split())

        if "id" in attr_map and attr_map["id"]:
            elem_id = attr_map["id"]
            if elem_id in self.ids:
                self.duplicate_ids.append(elem_id)
            self.ids.append(elem_id)

        if tag_l == "label":
            self._label_depth += 1
            if attr_map.get("for"):
                self.label_for_targets.add(attr_map["for"])

        if tag_l in ("input", "select", "textarea", "progress"):
            if tag_l == "input" and attr_map.get("type", "").lower() == "hidden":
                pass
            else:
                has_name = bool(
                    self._label_depth > 0
                    or attr_map.get("aria-label")
                    or attr_map.get("aria-labelledby")
                    or (attr_map.get("id") and attr_map["id"] in self.label_for_targets)
                )
                if not has_name:
                    self.unlabeled_controls.append(f"<{tag_l} id={attr_map.get('id', '')!r}>")

        if tag_l == "button" and not attr_map.get("type"):
            self.buttons_without_type.append(attr_map.get("id") or "<button>")

        if tag_l == "a" and attr_map.get("target") == "_blank":
            rel_tokens = set(attr_map.get("rel", "").lower().split())
            if not {"noopener", "noreferrer"}.issubset(rel_tokens):
                self.unsafe_blank_links.append(attr_map.get("href", ""))

        if tag_l in ("div", "span") and attr_map.get("aria-label") and not attr_map.get("role"):
            self.generic_aria_label_without_role.append(
                f"<{tag_l} id={attr_map.get('id', '')!r} class={attr_map.get('class', '')!r}>"
            )

        role = attr_map.get("role", "")
        if role == "tab":
            self.tabs.append(attr_map)
        elif role == "tabpanel":
            self.tabpanels.append(attr_map)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "label" and self._label_depth > 0:
            self._label_depth -= 1


def _audit_html(path: pathlib.Path) -> _StaticHtmlAuditor:
    auditor = _StaticHtmlAuditor()
    auditor.feed(path.read_text(encoding="utf-8"))
    auditor.close()
    return auditor


def _extract_dynamic_js_ids() -> set[str]:
    dynamic_ids: set[str] = set()
    for js_path in sorted(STATIC_DIR.glob("*.js")):
        if js_path.name == "overlay.js":
            continue
        src = js_path.read_text(encoding="utf-8")
        dynamic_ids.update(re.findall(r'\bid\s*:\s*"([a-zA-Z0-9_-]+)"', src))
        dynamic_ids.update(re.findall(r'make(?:Opt)?Select\(\s*"([a-zA-Z0-9_-]+)"', src))
        for m in re.finditer(r'makeSlider\(\s*"([a-zA-Z0-9_-]+)"\s*,\s*"([a-zA-Z0-9_-]+)"', src):
            dynamic_ids.add(m.group(1))
            dynamic_ids.add(m.group(2))
        for target in (
            "vcm_left",
            "vcm_right",
            "vcm_both",
            "usb_speaker_left",
            "usb_speaker_right",
        ):
            if f'"{target}"' in src:
                dynamic_ids.add(f"btn-ch-{target}")
    return dynamic_ids


def _extract_js_dom_lookups(src: str) -> set[str]:
    refs: set[str] = set()
    refs.update(re.findall(r'\$\(\s*"([a-zA-Z0-9_-]+)"\s*\)', src))
    refs.update(re.findall(r'getElementById\(\s*"([a-zA-Z0-9_-]+)"\s*\)', src))
    refs.update(re.findall(r'querySelector\(\s*[\'"]#([a-zA-Z0-9_-]+)[\'"]\s*\)', src))
    return refs


# ---------------------------------------------------------------------------
# 1. Strict CSP, Flat Packaging & Zero-XSS Sink Gate
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_strict_csp_and_xss_sink_hygiene_across_all_static_assets() -> None:
    """Enforce zero inline styles/scripts, zero .style.*, zero XSS sinks, zero external URLs."""
    # PyInstaller bundles flat files under web/static/ — forbid subdirectories
    subdirs = [p for p in STATIC_DIR.iterdir() if p.is_dir()]
    assert not subdirs, f"Subdirectories inside web/static/ break PyInstaller iterdir(): {subdirs}"

    html_files = sorted(STATIC_DIR.glob("*.html"))
    css_files = sorted(STATIC_DIR.glob("*.css"))
    js_files = sorted(STATIC_DIR.glob("*.js"))
    svg_files = sorted(STATIC_DIR.glob("*.svg"))
    assert {p.name for p in html_files} >= {"index.html", "overlay.html"}
    assert {p.name for p in css_files} >= {
        "styles.css",
        "theme_polish.css",
        "easy_theme.css",
        "ui_polish.css",
        "overlay.css",
    }
    assert {p.name for p in js_files} >= {
        "theme_boot.js",
        "app.js",
        "visual_fx.js",
        "panels.js",
        "catalog_ui.js",
        "trigger_canvas.js",
        "features_ui.js",
        "overlay.js",
    }
    assert {p.name for p in svg_files} >= {"favicon.svg"}

    for html_path in html_files:
        text = html_path.read_text(encoding="utf-8")
        assert not re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", text, flags=re.IGNORECASE), (
            f"Inline <script> in {html_path.name}"
        )
        assert not re.search(r"<style\b", text, flags=re.IGNORECASE), f"<style> in {html_path.name}"
        assert not re.search(r"\bstyle\s*=", text, flags=re.IGNORECASE), (
            f"Inline style= in {html_path.name}"
        )
        assert not re.search(r"\bon[a-z]+\s*=", text, flags=re.IGNORECASE), (
            f"Inline on*= handler in {html_path.name}"
        )
        assert not re.search(r"javascript:", text, flags=re.IGNORECASE), (
            f"javascript: URI in {html_path.name}"
        )
        assert not re.search(
            r"<(?:link|script)\b[^>]*(?:href|src)\s*=\s*['\"](?:https?:)?//",
            text,
            flags=re.IGNORECASE,
        ), f"External CDN URL in {html_path.name}"

    for css_path in css_files:
        text = css_path.read_text(encoding="utf-8")
        assert "@import" not in text.lower(), f"@import forbidden in {css_path.name}"
        assert not re.search(r"url\s*\(", text, flags=re.IGNORECASE), (
            f"CSS url(...) forbidden in {css_path.name} (use pure CSS gradients)"
        )
        assert "javascript:" not in text.lower(), f"javascript: forbidden in {css_path.name}"

    forbidden_js_patterns = (
        (r"\.style\.", ".style.* mutation"),
        (r"\.style\[", ".style[...] mutation"),
        (r"""setAttribute\(\s*['"]style['"]""", 'setAttribute("style", ...)'),
        (r"\binnerHTML\b", "innerHTML"),
        (r"\bouterHTML\b", "outerHTML"),
        (r"\binsertAdjacentHTML\b", "insertAdjacentHTML"),
        (r"\bdocument\.write\b", "document.write"),
        (r"\beval\s*\(", "eval("),
        (r"\bnew\s+Function\b", "new Function"),
        (r"javascript:", "javascript: URI"),
    )
    for js_path in js_files:
        text = js_path.read_text(encoding="utf-8")
        for pattern, label in forbidden_js_patterns:
            assert not re.search(pattern, text), f"Forbidden {label} found in {js_path.name}"

    for svg_path in svg_files:
        text = svg_path.read_text(encoding="utf-8")
        assert "<script" not in text.lower(), f"<script> in {svg_path.name}"
        assert not re.search(r"\bon[a-z]+\s*=", text, flags=re.IGNORECASE), (
            f"on*= in {svg_path.name}"
        )
        assert not re.search(r"\bstyle\s*=", text, flags=re.IGNORECASE), (
            f"style= in {svg_path.name}"
        )
        assert "javascript:" not in text.lower(), f"javascript: in {svg_path.name}"


# ---------------------------------------------------------------------------
# 2. Line-Count Budgets & JS Syntax (node --check)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_static_line_count_budgets_and_node_syntax_check() -> None:
    """Enforce strict line ceilings across ALL static assets and valid JS syntax via node."""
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

    custom_caps = {
        "index.html": 795,
        "app.js": 798,
        "easy_ui.js": 796,
        "overlay.js": 799,
        "theme_polish.css": 680,
        "pro_lab_ui.js": 560,
        "health_lab.js": 480,
        "power_deck_ui.js": 480,
    }
    for asset in sorted(STATIC_DIR.iterdir()):
        if asset.suffix.lower() not in {".html", ".css", ".js"}:
            continue
        limit = custom_caps.get(asset.name, 800)
        line_count = len(asset.read_text(encoding="utf-8").splitlines())
        assert line_count < limit, f"{asset.name} has {line_count} lines (must be < {limit})"


# ---------------------------------------------------------------------------
# 3. DOM-ID Cross-Reference Integrity
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_dom_id_uniqueness_and_js_cross_references() -> None:
    """Verify zero duplicate HTML IDs and 100% resolution of every JS DOM ID lookup."""
    idx_audit = _audit_html(STATIC_DIR / "index.html")
    ov_audit = _audit_html(STATIC_DIR / "overlay.html")

    assert not idx_audit.duplicate_ids, f"Duplicate IDs in index.html: {idx_audit.duplicate_ids}"
    assert not ov_audit.duplicate_ids, f"Duplicate IDs in overlay.html: {ov_audit.duplicate_ids}"

    index_ids = set(idx_audit.ids)
    overlay_ids = set(ov_audit.ids)
    dynamic_ids = _extract_dynamic_js_ids()
    all_main_ids = index_ids | dynamic_ids

    # Critical flagship & existing DOM IDs must all be present
    required_index_ids = {
        "pill-ws",
        "pill-device",
        "pill-yield",
        "pill-source",
        "pill-battery",
        "banner-alert",
        "banner-alert-text",
        "btn-dismiss-alert",
        "ds-svg",
        "svg-lb-halo",
        "svg-lb-stop-0",
        "svg-lb-stop-1",
        "svg-lb-stop-2",
        "svg-lightbar-l",
        "svg-lightbar-r",
        "svg-btn-create",
        "svg-btn-options",
        "svg-btn-ps",
        "svg-mute-led",
        "curve-canvas",
        "games-mode-filter",
        "dsx-reply-out",
        "guide-summary",
        "mount-trigger-workbench",
        "mount-audio-features",
        "mount-telemetry-ext",
        "mount-companion-tools",
        "app-version-chip",
        "btn-obs-hud-quick",
        "btn-health-lab-quick",
        "conn-yield-list",
        "mods-search",
        "install-game-id",
        "btn-doctor-export-md",
        "btn-doctor-export-json",
        "dsb-confirm-dialog",
        "dsb-confirm-title",
        "dsb-confirm-body",
        "dsb-confirm-cancel",
        "dsb-confirm-ok",
    }
    assert required_index_ids.issubset(index_ids), (
        f"Missing required index.html IDs: {sorted(required_index_ids - index_ids)}"
    )
    required_dynamic_ids = {
        "painter-canvas",
        "painter-status",
        "recipe-code-input",
        "btn-recipe-save",
        "a2t-meter-peak",
        "a2t-meter-ema",
        "a2t-thr-scale",
        "a2t-thr-marker",
        "btn-ch-vcm_left",
        "btn-ch-vcm_right",
        "btn-ch-vcm_both",
        "btn-ch-usb_speaker_left",
        "btn-ch-usb_speaker_right",
    }
    assert required_dynamic_ids.issubset(dynamic_ids), (
        f"Missing required dynamic JS IDs: {sorted(required_dynamic_ids - dynamic_ids)}"
    )
    assert {"ov-lb-bar", "ov-lb-fill", "ov-l2-bar", "ov-r2-bar", "ov-vcm-l", "ov-vcm-r"}.issubset(
        overlay_ids
    )

    for js_path in sorted(STATIC_DIR.glob("*.js")):
        refs = _extract_js_dom_lookups(js_path.read_text(encoding="utf-8"))
        target_ids = overlay_ids if js_path.name == "overlay.js" else all_main_ids
        missing = sorted(refs - target_ids)
        assert not missing, f"Dangling DOM ID lookups in {js_path.name}: {missing}"


# ---------------------------------------------------------------------------
# 4. WCAG 2.2 AA Accessibility, CSS Guardrails & Programmatic Contrast Ratios
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_wcag22_html_accessibility_and_css_guardrails() -> None:
    """Verify ARIA semantics, landmarks, tab bijection, focus rings, target sizes, and motion."""
    idx = _audit_html(STATIC_DIR / "index.html")
    ov = _audit_html(STATIC_DIR / "overlay.html")

    for name, audit in (("index.html", idx), ("overlay.html", ov)):
        assert not audit.unlabeled_controls, (
            f"Unlabeled controls in {name}: {audit.unlabeled_controls}"
        )
        assert not audit.buttons_without_type, (
            f"Buttons missing type= in {name}: {audit.buttons_without_type}"
        )
        assert not audit.unsafe_blank_links, (
            f"target=_blank without noopener noreferrer in {name}: {audit.unsafe_blank_links}"
        )
        assert not audit.generic_aria_label_without_role, (
            f"Generic div/span with aria-label missing role= in {name}: "
            f"{audit.generic_aria_label_without_role}"
        )

    assert {"header", "nav", "main"}.issubset(idx.tags_seen)
    assert "skip-link" in idx.classes_seen
    assert {"header", "main"}.issubset(ov.tags_seen)

    # Tablist / tab / tabpanel bijection in index.html
    assert len(idx.tabs) == 9
    assert len(idx.tabpanels) == 9
    tab_by_id = {t["id"]: t for t in idx.tabs}
    panel_by_id = {p["id"]: p for p in idx.tabpanels}
    for tab in idx.tabs:
        ctrl = tab.get("aria-controls", "")
        assert ctrl in panel_by_id, f"Tab {tab.get('id')} controls missing panel {ctrl!r}"
        assert panel_by_id[ctrl].get("aria-labelledby") == tab["id"]
    for panel in idx.tabpanels:
        lbl = panel.get("aria-labelledby", "")
        assert lbl in tab_by_id, f"Panel {panel.get('id')} labelledby missing tab {lbl!r}"

    # CSS guardrails
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    polish_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")

    for name, css in (("styles.css", styles_css), ("overlay.css", overlay_css)):
        assert "color-scheme: dark;" in css, f"Missing color-scheme: dark in {name}"
        rm_match = re.search(
            r"@media\s*\(\s*prefers-reduced-motion:\s*reduce\s*\)\s*\{.*?\}\s*\}",
            css,
            flags=re.DOTALL,
        )
        assert rm_match is not None, f"Missing prefers-reduced-motion block in {name}"
        assert "animation-iteration-count: 1" in rm_match.group(0), (
            f"Missing animation-iteration-count: 1 in reduced-motion block of {name}"
        )

    assert "scroll-padding-top:" in styles_css
    assert "summary:focus-visible" in styles_css
    assert '.tab-panel[tabindex="0"]:focus-visible' in styles_css
    assert "minmax(min(100%" in styles_css
    assert "::placeholder" in styles_css

    # All 21 pure-CSS slider fill buckets data-fill="0".."20"
    for bucket in range(21):
        assert f'data-fill="{bucket}"' in polish_css, f"Missing slider data-fill={bucket} rule"

    # Perf guardrail: never put backdrop-filter on scrolling .card / .list-item
    for block in re.findall(r"(?:\.card|\.list-item)\s*\{[^}]*\}", styles_css + "\n" + polish_css):
        assert "backdrop-filter" not in block, "Do not apply backdrop-filter to scrolling cards"

    # WCAG 2.2 SC 2.4.7 guardrail: .add-drawer must NOT clip summary:focus-visible via overflow
    drawer_blocks = re.findall(r"\.add-drawer\s*\{([^}]*)\}", styles_css + "\n" + polish_css)
    assert drawer_blocks, "Expected .add-drawer CSS block"
    for body in drawer_blocks:
        assert not re.search(r"overflow\s*:\s*hidden", body, flags=re.IGNORECASE), (
            ".add-drawer must not set overflow: hidden (clips summary:focus-visible ring)"
        )


@pytest.mark.unit
def test_wcag22_programmatic_contrast_ratios() -> None:
    """Mathematically verify WCAG 2.2 AA text (>=4.5:1) & non-text (>=3.0:1) contrast tokens."""
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    polish_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")
    vfx_js = (STATIC_DIR / "visual_fx.js").read_text(encoding="utf-8")
    canvas_js = (STATIC_DIR / "trigger_canvas.js").read_text(encoding="utf-8")

    s_vars = _extract_css_root_vars(styles_css)
    o_vars = _extract_css_root_vars(overlay_css)

    bg = _hex_to_rgb(s_vars["--bg"])
    panel = _hex_to_rgb(s_vars["--panel"])
    panel_alt = _hex_to_rgb(s_vars["--panel-alt"])
    panel_deep = _hex_to_rgb(s_vars["--panel-deep"])
    text = _hex_to_rgb(s_vars["--text"])
    muted = _hex_to_rgb(s_vars["--muted"])
    border_ctrl = _hex_to_rgb(s_vars["--border-control"])
    border_track = _hex_to_rgb(s_vars["--border-track"])
    primary = _hex_to_rgb(s_vars["--primary"])
    primary_hi = _hex_to_rgb(s_vars["--primary-hi"])
    primary_hover = _hex_to_rgb(s_vars["--primary-hover"])
    focus_ring = _hex_to_rgb(s_vars["--focus-ring"])
    white = (255, 255, 255)

    # Text contrast >= 4.5:1
    for surface_name, surface_rgb in (
        ("--bg", bg),
        ("--panel", panel),
        ("--panel-alt", panel_alt),
        ("--panel-deep", panel_deep),
    ):
        assert _contrast_ratio(text, surface_rgb) >= 4.5, f"--text on {surface_name} < 4.5:1"
        assert _contrast_ratio(muted, surface_rgb) >= 4.5, f"--muted on {surface_name} < 4.5:1"

    # Placeholder contrast >= 4.5:1
    ph_match = re.search(r"::placeholder\s*\{[^}]*color:\s*(#[0-9a-fA-F]{6})", styles_css)
    assert ph_match is not None, "Missing hex color in ::placeholder rule"
    ph_rgb = _hex_to_rgb(ph_match.group(1))
    assert _contrast_ratio(ph_rgb, panel_deep) >= 4.5
    assert _contrast_ratio(ph_rgb, panel) >= 4.5

    # Primary PS5 Cobalt CTA contrast >= 4.5:1
    assert _contrast_ratio(white, primary_hi) >= 4.5
    assert _contrast_ratio(white, primary) >= 4.5
    assert _contrast_ratio(white, primary_hover) >= 4.5

    # Emerald save CTA contrast >= 4.5:1
    save_match = re.search(
        r"#btn-recipe-save\s*\{[^}]*linear-gradient\([^,]+,\s*(#[0-9a-fA-F]{6})[^,]+,\s*(#[0-9a-fA-F]{6})",
        polish_css,
        flags=re.DOTALL,
    )
    assert save_match is not None
    assert _contrast_ratio(white, _hex_to_rgb(save_match.group(1))) >= 4.5
    assert _contrast_ratio(white, _hex_to_rgb(save_match.group(2))) >= 4.5

    # Canvas axis labels must use accessible #94a3b8 (>=4.5:1) and never #64748b
    assert "#94a3b8" in vfx_js and "#64748b" not in vfx_js
    assert "#94a3b8" in canvas_js and "#64748b" not in canvas_js
    axis_rgb = _hex_to_rgb("#94a3b8")
    assert _contrast_ratio(axis_rgb, _hex_to_rgb("#0b1222")) >= 4.5
    assert _contrast_ratio(axis_rgb, panel_deep) >= 4.5

    # Non-text UI boundary & focus contrast >= 3.0:1 (SC 1.4.11)
    assert _contrast_ratio(border_ctrl, panel) >= 3.0
    assert _contrast_ratio(border_ctrl, panel_alt) >= 3.0
    assert _contrast_ratio(border_ctrl, panel_deep) >= 3.0
    assert _contrast_ratio(border_track, panel) >= 3.0
    assert _contrast_ratio(focus_ring, panel) >= 3.0
    assert _contrast_ratio(focus_ring, primary_hi) >= 3.0

    # WCAG 2.2 SC 1.4.3 & 1.4.11 guardrail on Trigger Lab .param-inactive (must not dim below AA)
    inactive_bodies = [
        m.group(2)
        for m in re.finditer(r"([^{}]+)\{([^}]*)\}", polish_css)
        if any(sel.strip() == ".param-inactive" for sel in m.group(1).split(","))
    ]
    assert inactive_bodies, "Expected .param-inactive rule in theme_polish.css"
    inactive_opacity = 1.0
    inactive_bg = panel
    for body in inactive_bodies:
        op_match = re.search(r"opacity\s*:\s*([0-9]*\.?[0-9]+)", body)
        if op_match:
            inactive_opacity = float(op_match.group(1))
        bg_match = re.search(r"background\s*:\s*(rgba\([^)]+\))", body)
        if bg_match:
            inactive_bg = _composite_rgba(_parse_rgba(bg_match.group(1)), panel)
    assert inactive_opacity >= 0.85, (
        f".param-inactive opacity {inactive_opacity} dims controls below WCAG 2.2 AA"
    )
    eff_muted = _composite_rgba((*muted, inactive_opacity), inactive_bg)
    eff_bctrl = _composite_rgba((*border_ctrl, inactive_opacity), inactive_bg)
    eff_btrack = _composite_rgba((*border_track, inactive_opacity), inactive_bg)
    assert _contrast_ratio(eff_muted, inactive_bg) >= 4.5
    assert _contrast_ratio(eff_bctrl, inactive_bg) >= 3.0
    assert _contrast_ratio(eff_btrack, inactive_bg) >= 3.0

    # OBS overlay rose legibility over bright white gameplay frame (>=4.5:1)
    ov_bg = _parse_rgba(o_vars["--ov-bg"])
    ov_panel = _parse_rgba(o_vars["--ov-panel"])
    ov_rose = _hex_to_rgb(o_vars["--ov-rose"])
    shell_over_white = _composite_rgba(ov_bg, white)
    panel_over_white = _composite_rgba(ov_panel, shell_over_white)
    assert _contrast_ratio(ov_rose, panel_over_white) >= 4.5
    assert _contrast_ratio(ov_rose, _composite_rgba(ov_panel, (0, 0, 0))) >= 4.5


# ---------------------------------------------------------------------------
# 5. Live Loopback HTTP Static-Asset & Security Header Oracle
# ---------------------------------------------------------------------------


@contextlib.asynccontextmanager
async def _open_ui_server(tmp_path: pathlib.Path) -> AsyncIterator[TestClient[Any, Any]]:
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


def _assert_security_headers(headers: Any) -> None:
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
def test_live_http_serves_every_static_asset_with_strict_csp(tmp_path: pathlib.Path) -> None:
    """Verify /, /overlay, /favicon.ico, /api/state, and every /static/* file over live HTTP."""
    expected_ct_by_ext = {
        ".html": "text/html",
        ".css": "text/css",
        ".js": "javascript",
        ".svg": "image/svg+xml",
    }

    async def _run() -> None:
        async with _open_ui_server(tmp_path) as client:
            r_idx = await client.get("/")
            assert r_idx.status == 200
            assert "text/html" in (r_idx.headers.get("Content-Type") or "").lower()
            _assert_security_headers(r_idx.headers)
            idx_body = await r_idx.text()
            assert "/static/theme_boot.js" in idx_body
            assert "/static/theme_polish.css" in idx_body
            assert "/static/ui_polish.css" in idx_body
            assert "/static/visual_fx.js" in idx_body

            r_ov = await client.get("/overlay")
            assert r_ov.status == 200
            assert "text/html" in (r_ov.headers.get("Content-Type") or "").lower()
            _assert_security_headers(r_ov.headers)
            assert "ov-lb-fill" in await r_ov.text()

            r_fav = await client.get("/favicon.ico")
            assert r_fav.status == 200
            assert "image/svg+xml" in (r_fav.headers.get("Content-Type") or "").lower()
            _assert_security_headers(r_fav.headers)

            for asset in sorted(STATIC_DIR.iterdir()):
                assert asset.is_file()
                resp = await client.get(f"/static/{asset.name}")
                assert resp.status == 200, f"GET /static/{asset.name} returned {resp.status}"
                _assert_security_headers(resp.headers)
                expected_ct = expected_ct_by_ext.get(asset.suffix.lower())
                if expected_ct is not None:
                    actual_ct = (resp.headers.get("Content-Type") or "").lower()
                    assert expected_ct in actual_ct, (
                        f"Wrong Content-Type for {asset.name}: {actual_ct!r}"
                    )
                assert len(await resp.read()) > 0

            r_state = await client.get("/api/state")
            assert r_state.status == 200
            assert r_state.headers.get("Cache-Control") == "no-store"
            _assert_security_headers(r_state.headers)

    asyncio.run(_run())
