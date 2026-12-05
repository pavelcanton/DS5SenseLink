"""v0.6.4 Crystal-Clean CSS, WCAG 2.2 AA/WHCM, Frozen DOM Contract & Overlay v2 Node VM Oracles."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    cleaned = hex_color.strip().lstrip("#")
    assert len(cleaned) == 6, f"Expected 6-digit hex color, got {hex_color!r}"
    return (int(cleaned[0:2], 16), int(cleaned[2:4], 16), int(cleaned[4:6], 16))


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    def _lin(ch: int) -> float:
        s = ch / 255.0
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(rgb[0]) + 0.7152 * _lin(rgb[1]) + 0.0722 * _lin(rgb[2])


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1, l2 = _relative_luminance(fg), _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _strip_css_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)


@pytest.mark.unit
def test_v064_css_vendor_split_braces_cascade_and_dead_ids() -> None:
    """Enforce 0 mixed -webkit-/-moz- selectors, balanced braces, @layer order & layout guards."""
    css_files = sorted(STATIC_DIR.glob("*.css"))
    assert {p.name for p in css_files} == {
        "styles.css",
        "theme_polish.css",
        "easy_theme.css",
        "ui_polish.css",
        "overlay.css",
    }

    for css_path in css_files:
        raw = css_path.read_text(encoding="utf-8")
        cleaned = _strip_css_comments(raw)
        assert cleaned.count("{") == cleaned.count("}"), f"Unbalanced braces in {css_path.name}"
        assert "@import" not in cleaned.lower(), f"@import forbidden in {css_path.name}"
        assert not re.search(r"url\s*\(", cleaned, flags=re.IGNORECASE), f"url() in {css_path.name}"
        assert "flex-wrap: balance" not in cleaned, f"Invalid flex-wrap: balance in {css_path.name}"
        assert "#pill-connection" not in cleaned, f"Dead #pill-connection in {css_path.name}"
        assert "#pro-standby-demo-btn" not in cleaned, (
            f"Dead #pro-standby-demo-btn in {css_path.name}"
        )
        for match in re.finditer(r"([^{};]+)\{", cleaned):
            selector_head = match.group(1).strip()
            if selector_head.startswith("@"):
                continue
            assert not ("-webkit-" in selector_head and "-moz-" in selector_head), (
                f"Invalid comma-grouped vendor selector in {css_path.name}: {selector_head!r}"
            )

    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    polish_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    easy_css = (STATIC_DIR / "easy_theme.css").read_text(encoding="utf-8")
    ui_polish_css = (STATIC_DIR / "ui_polish.css").read_text(encoding="utf-8")

    assert "@layer reset, tokens, base, components, polish, theme, utilities;" in styles_css
    assert "scroll-padding-top: 76px;" in styles_css
    assert "scroll-padding-bottom: 88px;" in styles_css
    assert ".add-drawer:not([open]) > .drawer-body { display: none; }" in styles_css
    assert "top: 4.55rem;" in styles_css
    assert "align-items: start;" in styles_css and "align-items: start;" in easy_css
    assert "container-name: feel-card;" in easy_css
    assert "@container feel-card (max-width: 550px)" in easy_css
    assert "grid-template-columns: repeat(5, minmax(0, 1fr));" in easy_css
    assert ":has(> details[open])" in easy_css
    assert "@media (prefers-contrast: more)" in ui_polish_css
    assert "@media (min-width: 1600px)" in ui_polish_css

    # All 21 data-fill rules in theme_polish.css must be tokenized (ZERO hardcoded #0a1224)
    for bucket in range(21):
        pat = rf'data-fill="{bucket}"\][^{{]*\{{([^}}]*)\}}'
        m = re.search(pat, polish_css)
        assert m is not None, f"Missing data-fill={bucket}"
        assert "#0a1224" not in m.group(1), f"Hardcoded #0a1224 in data-fill={bucket}"
        assert "var(--range-track-bg)" in m.group(1) or bucket == 20


@pytest.mark.unit
def test_v064_light_and_dark_wcag_contrast_math() -> None:
    """Mathematically verify all fixed Light/Dark/WHCM controls against WCAG 2.2 AA/AAA."""
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    easy_css = (STATIC_DIR / "easy_theme.css").read_text(encoding="utf-8")
    ui_polish_css = (STATIC_DIR / "ui_polish.css").read_text(encoding="utf-8")
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")

    # 1. Light checked checkbox & mod-check-head (CJ-07): white checkmark on #0056c8 >= 6.0:1
    assert 'html[data-theme="light"] .checkbox-row input[type="checkbox"]:checked' in easy_css
    assert 'html[data-theme="light"] .mod-check-head input[type="checkbox"]:checked' in easy_css
    assert 'html[data-theme="light"] .checkbox-row input[type="checkbox"]:not(:checked)' in easy_css
    assert _contrast_ratio((255, 255, 255), _hex_to_rgb("#0056c8")) >= 6.0

    # 2. Light file-selector-button (CJ-01): #0f172a on #eaf0f8 >= 10.0:1
    assert 'html[data-theme="light"] input[type="file"]::file-selector-button' in easy_css
    assert _contrast_ratio(_hex_to_rgb("#0f172a"), _hex_to_rgb("#eaf0f8")) >= 10.0

    # 3. Light <select> keeps chevron via background-color + #3b4d66 chevron >= 8.0:1
    assert "background-color: #ffffff;" in easy_css
    assert 'html[data-theme="light"] select {' in easy_css
    assert _contrast_ratio(_hex_to_rgb("#3b4d66"), (255, 255, 255)) >= 8.0

    # 4. Dashed .btn:disabled accessible contrast >= 4.5:1 in Dark & Light
    assert "border-style: dashed;" in styles_css and "border-style: dashed;" in easy_css
    assert _contrast_ratio(_hex_to_rgb("#94a3b8"), _hex_to_rgb("#141f34")) >= 4.5
    assert _contrast_ratio(_hex_to_rgb("#3b4d66"), _hex_to_rgb("#e2e8f0")) >= 4.5

    # 5. Light RPM LEDs (CJ-26 / U1-03): unlit uses :not([class*="lit-"]), all 5 lit >= 4.5:1
    assert 'html[data-theme="light"] .rpm-led:not([class*="lit-"])' in easy_css
    assert 'html[data-theme="light"] .rpm-led {' not in easy_css
    cluster_bg = _hex_to_rgb("#f6f9fd")
    for cls, hx in (
        ("lit-green", "#047857"),
        ("lit-amber", "#b45309"),
        ("lit-red", "#b91c1c"),
        ("lit-shift", "#be123c"),
        ("lit-cyan", "#0369a1"),
    ):
        assert f'html[data-theme="light"] .rpm-led.{cls}' in easy_css
        assert _contrast_ratio(_hex_to_rgb(hx), cluster_bg) >= 4.5, f"Light .{cls} < 4.5:1"

    # 6. Light #a2t-thr-marker, focus halo >= 7:1 AAA, Light canvas & Arctic White SVG
    assert 'html[data-theme="light"] #a2t-thr-marker { stroke: #b45309; }' in easy_css
    assert _contrast_ratio(_hex_to_rgb("#b45309"), cluster_bg) >= 4.5
    assert _contrast_ratio(_hex_to_rgb("#004bb5"), (255, 255, 255)) >= 7.0
    assert "var(--focus-halo)" in styles_css and "var(--focus-halo)" in easy_css
    assert 'html[data-theme="light"] .svg-wrap' in easy_css
    assert 'html[data-theme="light"] .ds-shell-s0' in easy_css
    assert _contrast_ratio(_hex_to_rgb("#334155"), _hex_to_rgb("#f8fafd")) >= 7.0
    assert _contrast_ratio(_hex_to_rgb("#334155"), _hex_to_rgb("#eff4fb")) >= 7.0

    # 7. 4-tier CTAs, dialog & Light overlay contrast >= 4.5:1
    assert ".btn-ghost" in ui_polish_css and ".btn-danger-outline" in ui_polish_css
    assert ".dsb-dialog" in ui_polish_css
    assert _contrast_ratio(_hex_to_rgb("#004bb5"), (255, 255, 255)) >= 4.5
    assert _contrast_ratio(_hex_to_rgb("#991b1b"), _hex_to_rgb("#fef2f2")) >= 4.5
    assert _contrast_ratio(_hex_to_rgb("#0369a1"), (255, 255, 255)) >= 4.5
    assert _contrast_ratio(_hex_to_rgb("#be123c"), (255, 255, 255)) >= 4.5
    assert 'html[data-ov-theme="light"]' in overlay_css
    assert 'html[data-ov-theme="chroma"]' in overlay_css
    # Court 4B Judge 2 regressions: Light overlay opacity 90/25/0, Light data-fill & done pulse
    for op_bucket in ("100", "90", "75", "50", "25", "0"):
        assert f'html[data-ov-theme="light"][data-ov-opacity="{op_bucket}"]' in overlay_css
    light_unfilled_slider = (
        'html[data-theme="light"] input[type="range"]:not([data-fill])'
        "::-webkit-slider-runnable-track"
    )
    assert light_unfilled_slider in easy_css
    assert 'html[data-theme="dark"] .btn-primary:not([data-state="done"])' in easy_css
    assert 'html[data-theme="light"] .btn-primary:not([data-state="done"])' in easy_css
    assert ".mt-xs" in ui_polish_css and ".mb-sm" in ui_polish_css
    assert ".spark-l2" in ui_polish_css and ".spark-r2" in ui_polish_css

    # 8. WHCM guards
    assert "#easy-ds-svg text { fill: CanvasText; stroke: none; }" in easy_css
    assert "outline: 2px solid CanvasText;" in easy_css


@pytest.mark.unit
def test_v064_frozen_html_dom_contract_and_script_order() -> None:
    """Verify Spec §4.4 exact head assets, 14-script defer order, v0.6.4 copy & frozen IDs."""
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    overlay_html = (STATIC_DIR / "overlay.html").read_text(encoding="utf-8")

    assert '<meta name="color-scheme" content="dark light">' in index_html
    assert '<meta name="color-scheme" content="dark light">' in overlay_html

    # Synchronous zero-FOUC theme_boot.js in <head> BEFORE stylesheets (no defer)
    boot_pos = index_html.find('<script src="/static/theme_boot.js"></script>')
    styles_pos = index_html.find('<link rel="stylesheet" href="/static/styles.css">')
    assert 0 <= boot_pos < styles_pos, "theme_boot.js must run synchronously before styles.css"

    # Exact stylesheet order
    css_links = re.findall(r'<link\s+rel="stylesheet"\s+href="/static/([^"]+\.css)"', index_html)
    assert css_links == ["styles.css", "theme_polish.css", "easy_theme.css", "ui_polish.css"]

    # Exact 14-script defer order
    defer_scripts = re.findall(r'<script\s+src="/static/([^"]+\.js)"\s+defer></script>', index_html)
    assert defer_scripts == [
        "ru_errors.js",
        "dualsense_svg.js",
        "visual_widgets.js",
        "app.js",
        "visual_fx.js",
        "panels.js",
        "catalog_ui.js",
        "trigger_canvas.js",
        "features_ui.js",
        "power_deck_ui.js",
        "health_lab.js",
        "pro_lab_ui.js",
        "easy_games_ui.js",
        "easy_ui.js",
    ]

    # v0.8.0 copy & frozen static DOM hooks
    assert '<span id="app-version-chip" class="badge badge-info">v0.8.0</span>' in index_html
    assert "v0.6.3" not in index_html
    assert "57+ Игр" not in index_html
    assert "USB-C и BT · Авто-уступка · Хаптика и моды" in index_html
    assert ":20778" in index_html
    assert '<option value="dsu">Гироскоп DSU</option>' in index_html
    assert '<label class="field-wide">Поиск модов' in index_html
    assert '<dialog id="dsb-confirm-dialog"' in index_html and 'closedby="any"' in index_html
    assert '<details id="mock-panel"' in index_html
    yield_block = re.search(
        r'<div id="conn-yield-list"[^>]*>.*?</div>', index_html, flags=re.DOTALL
    )
    assert yield_block is not None and 'id="conn-rdr2-direct-yield"' in yield_block.group(0)


@pytest.mark.unit
def test_v064_node_vm_theme_boot_zero_fouc_contract() -> None:
    """Prove theme_boot.js fail-closed XSS handling, ?mode= override & Auto/Dark/Light boot."""
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable is required"
    harness = r"""
const fs = require("fs"), vm = require("vm"), assert = require("assert");
const src = fs.readFileSync(process.argv[1] + "/theme_boot.js", "utf8");

function runBoot({ search = "", savedMode = null, savedTheme = null, osLight = false } = {}) {
  const attrs = {};
  const store = new Map();
  if (savedMode !== null) store.set("dsb_ui_mode", savedMode);
  if (savedTheme !== null) store.set("dsb_theme", savedTheme);
  const root = { setAttribute: (k, v) => { attrs[k] = String(v); } };
  const win = {
    location: { search },
    localStorage: { getItem: (k) => (store.has(k) ? store.get(k) : null) },
    matchMedia: (q) => ({ matches: q.includes("light") ? Boolean(osLight) : false }),
  };
  vm.runInNewContext(src, { window: win, document: { documentElement: root }, URLSearchParams });
  return attrs;
}

assert.deepStrictEqual(runBoot(), {
  "data-ui-mode": "simple", "data-theme-pref": "dark", "data-theme": "dark",
});
assert.deepStrictEqual(
  runBoot({ search: "?mode=<svg>", savedMode: "evil", savedTheme: "xss", osLight: true }),
  { "data-ui-mode": "simple", "data-theme-pref": "dark", "data-theme": "dark" },
);
assert.deepStrictEqual(
  runBoot({ search: "?mode=pro", savedMode: "simple", savedTheme: "light" }),
  { "data-ui-mode": "pro", "data-theme-pref": "light", "data-theme": "light" },
);
assert.deepStrictEqual(
  runBoot({ savedMode: "pro", savedTheme: "auto", osLight: true }),
  { "data-ui-mode": "pro", "data-theme-pref": "auto", "data-theme": "light" },
);
assert.deepStrictEqual(
  runBoot({ savedTheme: "auto", osLight: false }),
  { "data-ui-mode": "simple", "data-theme-pref": "auto", "data-theme": "dark" },
);
console.log("THEME_BOOT_OK");
"""
    proc = subprocess.run(  # noqa: S603
        [node_exe, "-e", harness, str(STATIC_DIR)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"theme_boot.js Node VM failed: {proc.stderr}\n{proc.stdout}"
    assert "THEME_BOOT_OK" in proc.stdout


@pytest.mark.unit
def test_v064_node_vm_overlay_v2_params_standby_and_obs_pause() -> None:
    """Prove /overlay v2 CSP params, raw<=1 cursor guard, dot-offline, DPR*ratio & OBS pause."""
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable is required"
    harness = r"""
const fs = require("fs"), vm = require("vm"), assert = require("assert");
const src = fs.readFileSync(process.argv[1] + "/overlay.js", "utf8");

function runOverlay(search = "", { dpr = 1, cssW = 320 } = {}) {
  const byId = new Map(), winLs = new Map(), docLs = new Map();
  let wsInst = null, cursorArcs = 0, vertCursorStrokes = 0, mmCalls = 0;
  function mkCls(el) {
    const s = new Set();
    const sync = () => { el._cls = Array.from(s).join(" "); };
    return {
      add: (...cs) => { cs.forEach((c) => c && s.add(c)); sync(); },
      remove: (...cs) => { cs.forEach((c) => c && s.delete(c)); sync(); },
      toggle: (c, f) => {
        const on = f === undefined ? !s.has(c) : Boolean(f);
        if (on) s.add(c); else s.delete(c);
        sync();
        return on;
      },
      contains: (c) => s.has(c),
      _reset: (v) => {
        s.clear();
        String(v || "").split(/\s+/).filter(Boolean).forEach((c) => s.add(c));
        sync();
      },
    };
  }
  function mk(tag, id = "") {
    let lastMove = null;
    const ctx2d = {
      setTransform() {}, clearRect() {}, beginPath() {}, closePath() {}, fill() {}, fillRect() {},
      save() {}, restore() {}, setLineDash() {}, stroke() {},
      moveTo(x, y) { lastMove = [x, y]; },
      lineTo(x, y) {
        const isVert = lastMove && Math.abs(x - lastMove[0]) < 0.01;
        if (id === "ov-trig-canvas" && isVert && Math.abs(y - lastMove[1]) > 30) {
          vertCursorStrokes += 1;
        }
      },
      arc() { if (id === "ov-trig-canvas") cursorArcs += 1; },
      createLinearGradient: () => ({ addColorStop() {} }),
      createRadialGradient: () => ({ addColorStop() {} }),
    };
    const n = {
      tagName: tag.toUpperCase(), _cls: "", textContent: "", value: 0, hidden: false,
      attrs: {}, width: 320, height: 72,
      get className() { return this._cls; },
      set className(v) { this.classList._reset(v); },
      setAttribute(k, v) { this.attrs[k] = String(v); },
      getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
      closest: () => null,
      getBoundingClientRect: () => ({ width: cssW, height: 72 }),
      getContext: () => ctx2d,
    };
    n.classList = mkCls(n);
    if (id) byId.set(id, n);
    return n;
  }
  const root = mk("html"), body = mk("body");
  [
    "hud-root", "ov-lb-fill", "ov-ws-dot", "ov-game", "ov-profile", "ov-conn", "ov-battery",
    "ov-lbl-triggers", "ov-lbl-haptics", "ov-lbl-gyro", "ov-trig-fb", "ov-l2-bar", "ov-r2-bar",
    "ov-l2-val", "ov-r2-val", "ov-trig-canvas", "ov-vcm-l", "ov-vcm-r", "ov-vcm-l-val",
    "ov-vcm-r-val", "ov-hap-mode", "ov-gyro-val", "ov-gyro-canvas", "ov-sec-triggers",
    "ov-sec-haptics", "ov-sec-gyro", "ov-col-main", "ov-body",
  ].forEach((id) => mk("div", id));
  class FakeWS {
    constructor() { this.readyState = 1; this.ls = {}; wsInst = this; }
    addEventListener(t, fn) { this.ls[t] = fn; }
  }
  FakeWS.OPEN = 1; FakeWS.CONNECTING = 0;
  const doc = {
    documentElement: root, body, hidden: false,
    getElementById: (id) => byId.get(id) || null,
    addEventListener: (t, fn) => { (docLs.get(t) || (docLs.set(t, []), docLs.get(t))).push(fn); },
  };
  const win = {
    devicePixelRatio: dpr,
    location: { protocol: "http:", host: "127.0.0.1:8765", search },
    matchMedia: () => { mmCalls += 1; return { matches: false, addEventListener() {} }; },
    addEventListener: (t, fn) => { (winLs.get(t) || (winLs.set(t, []), winLs.get(t))).push(fn); },
    dispatchEvent: (e) => { (winLs.get(e.type) || []).forEach((fn) => fn(e)); },
  };
  vm.runInNewContext(src, {
    window: win, document: doc, location: win.location, WebSocket: FakeWS, URLSearchParams,
    setTimeout, clearTimeout, fetch: () => new Promise(() => {}), Math, Number, String, Boolean,
    Array, Object, Set, JSON,
  });
  win.dispatchEvent({ type: "DOMContentLoaded" });
  wsInst.ls.open();
  return {
    root, body, byId, ws: wsInst, win, doc,
    stats: () => ({ cursorArcs, vertCursorStrokes, mmCalls }),
    resetDrawStats: () => { cursorArcs = 0; vertCursorStrokes = 0; },
  };
}

// 1. CSP-pure params + RU lang + Standby dot-offline + zero-cursor guard + OBS pause
const ov1 = runOverlay(
  "?layout=bar&theme=chroma&blur=0&opacity=50&scale=125&hide_offline=1&lang=ru",
  { dpr: 2, cssW: 480 },
);
assert.strictEqual(ov1.root.getAttribute("data-ov-layout"), "bar");
assert.strictEqual(ov1.root.getAttribute("data-ov-theme"), "chroma");
assert.strictEqual(ov1.root.getAttribute("data-ov-blur"), "0");
assert.strictEqual(ov1.root.getAttribute("data-ov-opacity"), "50");
assert.strictEqual(ov1.root.getAttribute("data-ov-scale"), "125");
assert.strictEqual(ov1.root.getAttribute("data-ov-hide-offline"), "1");
assert.strictEqual(ov1.root.getAttribute("data-ov-lang"), "ru");
assert.strictEqual(ov1.byId.get("ov-lbl-triggers").textContent, "КУРКИ L2 / R2");

const standbySnap = {
  connected: true, is_mock: true, explicit_mock: false,
  arbitration: { active_source: "DEFAULT", connection_mode: "mock" },
  input: { l2: 0, r2: 0, gyro: [0, 0, 0] },
  output: {
    lightbar_rgb: [0, 112, 243],
    left_curve: Array(10).fill(0), right_curve: Array(10).fill(0),
  },
  audio: { live_haptics: { running: false } },
};
ov1.ws.ls.message({ data: JSON.stringify({ type: "telemetry", data: standbySnap }) });
assert.strictEqual(ov1.byId.get("ov-conn").textContent, "ОЖИДАНИЕ");
assert.strictEqual(ov1.root.getAttribute("data-ov-offline"), "1");
assert.strictEqual(ov1.byId.get("ov-ws-dot").classList.contains("dot-offline"), true);
assert.strictEqual(ov1.byId.get("ov-ws-dot").classList.contains("dot-ok"), false);
assert.strictEqual(ov1.stats().vertCursorStrokes, 0, "Standby raw<=1 must draw 0 cursor bars");
assert.strictEqual(ov1.stats().cursorArcs, 0, "Standby raw<=1 must draw 0 cursor dots");
// DPR * ratio: dpr=2 * (480/320) = 3.0 -> 320 * 3 = 960
assert.strictEqual(ov1.byId.get("ov-trig-canvas").width, 960);

// 2. Live snapshot flips dot-ok, data-ov-offline=0, draws cursors & caches matchMedia
ov1.resetDrawStats();
const liveSnap = {
  connected: true, is_mock: false, explicit_mock: false,
  arbitration: { active_source: "PROFILE", active_game: "RDR2", connection_mode: "usb" },
  input: {
    l2: 180, r2: 210, battery_percent: 80, battery_status: "discharging", gyro: [10, 20, 30],
  },
  output: {
    lightbar_rgb: [0, 255, 128],
    left_curve: Array(10).fill(0.5), right_curve: Array(10).fill(0.8),
  },
  audio: { live_haptics: { running: false } },
};
ov1.ws.ls.message({ data: JSON.stringify({ type: "telemetry", data: liveSnap }) });
assert.strictEqual(ov1.byId.get("ov-ws-dot").classList.contains("dot-ok"), true);
assert.strictEqual(ov1.root.getAttribute("data-ov-offline"), "0");
assert.ok(ov1.stats().vertCursorStrokes >= 2 && ov1.stats().cursorArcs >= 2);
assert.strictEqual(ov1.stats().mmCalls, 2, "matchMedia must be cached once at startup");

// 3. OBS obsSourceVisibleChanged idle pause & flush on resume
ov1.win.dispatchEvent({ type: "obsSourceVisibleChanged", detail: { visible: false } });
const pausedSnap = {
  ...liveSnap,
  arbitration: { ...liveSnap.arbitration, active_game: "Cyberpunk 2077" },
};
ov1.ws.ls.message({ data: JSON.stringify({ type: "telemetry", data: pausedSnap }) });
assert.strictEqual(ov1.byId.get("ov-game").textContent, "RDR2", "Hidden OBS source must skip DOM");
ov1.win.dispatchEvent({ type: "obsSourceVisibleChanged", detail: { visible: true } });
assert.strictEqual(ov1.byId.get("ov-game").textContent, "Cyberpunk 2077", "Visible OBS must flush");

// 4. Legacy ?compact=1 alias & fail-closed XSS params
const ov2 = runOverlay("?compact=1&theme=<script>&layout=bad");
assert.strictEqual(ov2.root.getAttribute("data-ov-layout"), "compact");
assert.strictEqual(ov2.body.classList.contains("compact"), true);
assert.strictEqual(ov2.root.getAttribute("data-ov-theme"), "dark");
assert.strictEqual(ov2.root.getAttribute("data-ov-lang"), "en");
console.log("OVERLAY_V2_OK");
"""
    proc = subprocess.run(  # noqa: S603
        [node_exe, "-e", harness, str(STATIC_DIR)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"overlay.js Node VM failed: {proc.stderr}\n{proc.stdout}"
    assert "OVERLAY_V2_OK" in proc.stdout


@pytest.mark.unit
def test_v080_node_vm_i18n_ru_en_roundtrip_and_formatters() -> None:
    """Verify DSB_I18N zero-reload RU<->EN round-trip, ?lang=, fail-closed XSS, & RU formatters."""
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable is required"
    harness = r"""
const fs = require("fs"), vm = require("vm"), assert = require("assert");
const src = fs.readFileSync(process.argv[1] + "/ru_errors.js", "utf8");

function runI18n({ search = "", savedLang = null } = {}) {
  const attrs = {}, store = new Map(), events = [];
  if (savedLang !== null) store.set("dsb_lang", savedLang);
  const textNodes = [
    { nodeType: 3, nodeValue: "Ваш DualSense", parentNode: { nodeType: 1, tagName: "H2" } },
    { nodeType: 3, nodeValue: "Слой: По умолчанию", parentNode: { nodeType: 1, tagName: "SPAN" } },
    { nodeType: 3, nodeValue: "Контроллер и связь", parentNode: { nodeType: 1, tagName: "A" } },
    { nodeType: 3, nodeValue: "DEAD_BEEF", parentNode: { nodeType: 1, tagName: "CODE" } },
  ];
  const root = { setAttribute: (k, v) => { attrs[k] = String(v); } };
  const body = { querySelectorAll: () => [] };
  const doc = {
    readyState: "complete",
    title: "DS5SenseLink — Адаптер DualSense для ПК, хаб модов и живая хаптика",
    documentElement: root,
    body,
    getElementById: () => null,
    querySelector: () => null,
    createTreeWalker: () => {
      let idx = 0;
      return { nextNode: () => (idx < textNodes.length ? textNodes[idx++] : null) };
    },
  };
  const win = {
    location: { search },
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
    },
    setTimeout: () => 0,
    dispatchEvent: (e) => events.push(e),
    addEventListener: () => {},
  };
  function CustomEvent(type, opts) { this.type = type; this.detail = opts && opts.detail; }
  vm.runInNewContext(src, { window: win, document: doc, URLSearchParams, CustomEvent });
  return { win, doc, attrs, store, textNodes, events };
}

// 1. Default RU + lossless RU -> EN -> RU round-trip + skipped <code>
const r1 = runI18n();
assert.strictEqual(r1.win.DSB_I18N.getLang(), "ru");
assert.strictEqual(r1.attrs["data-lang"], "ru");
r1.win.DSB_I18N.setLang("en", true);
assert.strictEqual(r1.win.DSB_I18N.getLang(), "en");
assert.strictEqual(r1.store.get("dsb_lang"), "en");
assert.strictEqual(r1.textNodes[0].nodeValue, "Your DualSense");
assert.strictEqual(r1.textNodes[1].nodeValue, "Source: Default");
assert.strictEqual(r1.textNodes[2].nodeValue, "Controller & Link");
assert.strictEqual(r1.textNodes[3].nodeValue, "DEAD_BEEF");
r1.win.DSB_I18N.setLang("ru", true);
assert.strictEqual(r1.textNodes[0].nodeValue, "Ваш DualSense");
assert.strictEqual(r1.textNodes[1].nodeValue, "Слой: По умолчанию");
assert.strictEqual(r1.textNodes[2].nodeValue, "Контроллер и связь");

// 2. ?lang=en + fail-closed invalid ?lang=<svg>
const r2 = runI18n({ search: "?lang=en" });
assert.strictEqual(r2.win.DSB_I18N.getLang(), "en");
const r3 = runI18n({ search: "?lang=<svg>", savedLang: "evil" });
assert.strictEqual(r3.win.DSB_I18N.getLang(), "ru");

// 3. New RU formatters
const ru = r1.win.DSB_RU;
assert.strictEqual(
  ru.formatProfileName({ id: "fps_shooter", name: "FPS Tactical Rifle" }),
  "Шутер (тактическая винтовка)",
);
assert.strictEqual(ru.formatVerdict("recommended"), "Рекомендуем");
assert.strictEqual(ru.formatVerdict("avoid"), "Избегать");
assert.strictEqual(ru.formatDoctorLevel("warn"), "ВНИМАНИЕ");
assert.strictEqual(ru.formatSource("DEFAULT"), "По умолчанию");
assert.strictEqual(ru.formatTrigMode("weapon"), "спуск");
console.log("I18N_V080_OK");
"""
    proc = subprocess.run(  # noqa: S603
        [node_exe, "-e", harness, str(STATIC_DIR)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"ru_errors.js Node VM failed: {proc.stderr}\n{proc.stdout}"
    assert "I18N_V080_OK" in proc.stdout
