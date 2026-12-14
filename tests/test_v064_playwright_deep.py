"""v0.6.4 Deep Frontend Verification: CSP/LOC Gates, Node VM Oracles & Live Edge Playwright E2E."""

from __future__ import annotations

import asyncio
import contextlib
import json
import pathlib
import re
import shutil
import subprocess
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from aiohttp import web
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"

OWNED_JS_LOC_CAPS: dict[str, int] = {
    "ru_errors.js": 800,
    "dualsense_svg.js": 800,
    "visual_widgets.js": 800,
    "app.js": 798,
    "visual_fx.js": 800,
    "trigger_canvas.js": 800,
    "health_lab.js": 480,
    "panels.js": 800,
    "catalog_ui.js": 800,
    "features_ui.js": 800,
    "power_deck_ui.js": 480,
    "pro_lab_ui.js": 560,
    "easy_games_ui.js": 800,
    "easy_ui.js": 796,
}

FORBIDDEN_CSP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("inline .style.* mutation", re.compile(r"\.style\s*(?:\.|\[)")),
    ("setAttribute('style')", re.compile(r"""setAttribute\s*\(\s*['"]style['"]""")),
    ("innerHTML sink", re.compile(r"\binnerHTML\b")),
    ("outerHTML sink", re.compile(r"\bouterHTML\b")),
    ("insertAdjacentHTML sink", re.compile(r"\binsertAdjacentHTML\b")),
    ("eval() call", re.compile(r"\beval\s*\(")),
    ("new Function()", re.compile(r"\bnew\s+Function\s*\(")),
    ("cssText mutation", re.compile(r"\bcssText\b")),
    ("window.confirm() modal", re.compile(r"\bwindow\.confirm\s*\(")),
    ("iframe injection", re.compile(r"""createElement\s*\(\s*['"]iframe['"]""")),
)

PII_PATTERN = re.compile(r"(?:[A-Za-z]:\\Users\\|AppData\\Local\\)", re.IGNORECASE)

_JS_DOM_SHIM = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const staticDir = process.argv[1];
const tick = () => new Promise((r) => setImmediate(r));
const byId = new Map();
const winLs = new Map();

function makeRecorderCtx() {
  const ops = [];
  let fillStyle = "", strokeStyle = "";
  return {
    ops,
    get fillStyle() { return fillStyle; },
    set fillStyle(v) { fillStyle = String(v); },
    get strokeStyle() { return strokeStyle; },
    set strokeStyle(v) { strokeStyle = String(v); },
    lineWidth: 1, font: "", textAlign: "left", lineJoin: "miter", lineCap: "butt",
    setTransform() {}, clearRect() {},
    beginPath() { ops.push({ op: "beginPath" }); },
    moveTo(x, y) { ops.push({ op: "moveTo", x, y }); },
    lineTo(x, y) { ops.push({ op: "lineTo", x, y }); },
    quadraticCurveTo() {}, closePath() {}, save() {}, restore() {}, setLineDash() {},
    fillRect(x, y, w, h) { ops.push({ op: "fillRect", fillStyle, w, h }); },
    rect() {}, roundRect() {},
    arc(x, y, r) { ops.push({ op: "arc", x, y, r, fillStyle, strokeStyle }); },
    fill() { ops.push({ op: "fill", fillStyle }); },
    stroke() { ops.push({ op: "stroke", strokeStyle }); },
    fillText(text, x, y) { ops.push({ op: "text", text: String(text), x, y, fillStyle }); },
    measureText: (t) => ({ width: String(t).length * 5.5 }),
    createLinearGradient: () => ({ addColorStop() {} }),
  };
}

function mkNode(tag, id = "") {
  const rec = makeRecorderCtx();
  const s = new Set();
  const syncCls = () => { n._cls = Array.from(s).join(" "); };
  const n = {
    tagName: tag.toUpperCase(), _id: "", _cls: "", textContent: "", value: "",
    checked: false, hidden: false, disabled: false, open: false,
    width: 460, height: 190, attrs: {}, dataset: {}, childNodes: [],
    ls: new Map(), files: [], offsetParent: {}, _rec: rec,
    classList: {
      add: (...c) => { c.forEach((x) => x && s.add(x)); syncCls(); },
      remove: (...c) => { c.forEach((x) => s.delete(x)); syncCls(); },
      toggle: (c, f) => {
        const on = f === undefined ? !s.has(c) : Boolean(f);
        if (on) s.add(c); else s.delete(c);
        syncCls();
        return on;
      },
      contains: (c) => s.has(c),
    },
    get id() { return this._id; },
    set id(v) {
      if (this._id) byId.delete(this._id);
      this._id = String(v);
      if (this._id) byId.set(this._id, this);
    },
    get className() { return this._cls; },
    set className(v) {
      s.clear();
      String(v || "").split(/\s+/).filter(Boolean).forEach((x) => s.add(x));
      syncCls();
    },
    get children() { return this.childNodes.filter((c) => c && c.tagName); },
    get options() { return this.childNodes.filter((c) => c && c.tagName === "OPTION"); },
    get firstChild() { return this.childNodes[0] || null; },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
      else if (k === "class") this.className = String(v);
      else if (k === "value") this.value = String(v);
    },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    removeAttribute(k) { delete this.attrs[k]; },
    append(...kids) {
      kids.forEach((k) => {
        if (k) { k.parentNode = this; k.parentElement = this; this.childNodes.push(k); }
      });
    },
    prepend(...kids) {
      kids.reverse().forEach((k) => {
        if (k) { k.parentNode = this; k.parentElement = this; this.childNodes.unshift(k); }
      });
    },
    after(k) { if (k && this.parentNode) this.parentNode.append(k); },
    insertBefore(node, ref) {
      const i = this.childNodes.indexOf(ref);
      node.parentNode = this; node.parentElement = this;
      if (i < 0) this.childNodes.push(node); else this.childNodes.splice(i, 0, node);
    },
    replaceChildren(...kids) { this.childNodes = []; this.append(...kids); },
    replaceWith(node) {
      if (!this.parentNode) return;
      const i = this.parentNode.childNodes.indexOf(this);
      if (i >= 0) this.parentNode.childNodes.splice(i, 1, node);
    },
    addEventListener(t, fn) {
      if (!this.ls.has(t)) this.ls.set(t, []);
      this.ls.get(t).push(fn);
    },
    dispatch(t, evt = {}) { (this.ls.get(t) || []).forEach((fn) => fn(evt)); },
    querySelector(sel) {
      if (sel.startsWith("#")) return byId.get(sel.slice(1)) || null;
      const q = [...this.childNodes];
      while (q.length) {
        const cur = q.shift();
        if (!cur) continue;
        if (sel.startsWith(".") && cur.classList && cur.classList.contains(sel.slice(1))) {
          return cur;
        }
        if (cur.tagName && cur.tagName.toLowerCase() === sel.toLowerCase()) return cur;
        if (cur.childNodes) q.push(...cur.childNodes);
      }
      return null;
    },
    querySelectorAll(sel) {
      const out = [];
      const q = [...this.childNodes];
      while (q.length) {
        const cur = q.shift();
        if (!cur) continue;
        if (sel.startsWith("[")) {
          const m = sel.match(/^\[([a-z0-9-]+)\]$/i);
          if (m && cur.attrs && cur.attrs[m[1]]) out.push(cur);
        } else if (sel.startsWith(".") && cur.classList && cur.classList.contains(sel.slice(1))) {
          out.push(cur);
        } else if (cur.tagName && cur.tagName.toLowerCase() === sel.toLowerCase()) {
          out.push(cur);
        }
        if (cur.childNodes) q.push(...cur.childNodes);
      }
      return out;
    },
    closest(sel) {
      let cur = this;
      while (cur) {
        if (sel.startsWith(".") && cur.classList && cur.classList.contains(sel.slice(1))) {
          return cur;
        }
        if (cur.tagName && cur.tagName.toLowerCase() === sel.toLowerCase()) return cur;
        cur = cur.parentNode || null;
      }
      return null;
    },
    focus() { this._focused = true; },
    scrollIntoView() {},
    remove() {},
    showModal() { this.open = true; },
    close() { this.open = false; this.dispatch("close"); },
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 460, height: 190 }),
    getContext: () => rec,
  };
  if (id) n.id = id;
  return n;
}
"""


def _run_node(script: str, *args: str) -> dict[str, Any]:
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable not found on PATH"
    proc = subprocess.run(  # noqa: S603
        [node_exe, "-e", script, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=25,
    )
    assert proc.returncode == 0, (
        f"Node VM oracle failed (rc={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert lines, "Node VM oracle emitted empty stdout"
    parsed: Any = json.loads(lines[-1])
    assert isinstance(parsed, dict)
    return parsed


@pytest.mark.unit
def test_v064_owned_js_static_csp_loc_syntax_and_zero_pii() -> None:
    """Enforce flat static dir, strict LOC caps, zero CSP/PII sinks, zero #64748b & valid JS."""
    subdirs = [p for p in STATIC_DIR.iterdir() if p.is_dir()]
    assert not subdirs, f"Subdirectories inside web/static/ break PyInstaller: {subdirs}"

    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable required for syntax check"

    for name, cap in OWNED_JS_LOC_CAPS.items():
        path = STATIC_DIR / name
        assert path.is_file(), f"Missing owned flat JS file: {name}"
        src = path.read_text(encoding="utf-8")
        loc = len(src.splitlines())
        assert loc < cap, f"{name} exceeds LOC cap: {loc} >= {cap}"

        for label, pat in FORBIDDEN_CSP_PATTERNS:
            assert pat.search(src) is None, f"Forbidden {label} in {name}"
        assert PII_PATTERN.search(src) is None, f"Raw host path PII detected in {name}"

        chk = subprocess.run(  # noqa: S603
            [node_exe, "--check", str(path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        assert chk.returncode == 0, f"node --check failed for {name}:\n{chk.stderr}"

    for canvas_js in ("visual_fx.js", "trigger_canvas.js", "health_lab.js"):
        src = (STATIC_DIR / canvas_js).read_text(encoding="utf-8")
        assert "#64748b" not in src.lower(), f"Low-contrast #64748b forbidden in {canvas_js}"
        assert "#94a3b8" in src.lower(), f"Dark-theme accessible #94a3b8 missing in {canvas_js}"

    panels_src = (STATIC_DIR / "panels.js").read_text(encoding="utf-8")
    assert "lemonui" not in panels_src.lower()
    assert "scripthookrdr2dotnet_v2" not in panels_src


@pytest.mark.unit
def test_v064_node_vm_ru_errors_svg_and_widgets() -> None:
    """Verify ru_errors.js, dualsense_svg.js, and visual_widgets.js contracts in Node VM."""
    body = r"""
const alerts = [], apiCalls = [];
const doc = {
  documentElement: mkNode("html"), body: mkNode("body"), activeElement: null,
  getElementById: (id) => byId.get(id) || null,
  createElement: (t) => mkNode(t),
  createElementNS: (_ns, t) => mkNode(t),
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
};
const win = {
  location: { origin: "http://127.0.0.1:8765", protocol: "http:", host: "127.0.0.1:8765" },
  addEventListener: (t, fn) => { if (!winLs.has(t)) winLs.set(t, []); winLs.get(t).push(fn); },
  DSB: {
    setText: (n, v) => { if (n) n.textContent = String(v); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: (msg, kind = "info") => alerts.push({ msg, kind }),
    apiJson: async (url, method = "GET", b = null) => {
      apiCalls.push({ url, method, body: b });
      return { ok: true, message_ru: "Исправлено", changed: true };
    },
    safeButtonAction: (_b, fn) => async () => { await fn(); },
  },
};
const ctx = {
  window: win, document: doc,
  CustomEvent: class { constructor(t, o) { this.type = t; this.detail = o && o.detail; } },
  navigator: { clipboard: { writeText: async () => {} } },
  setTimeout, clearTimeout, URL, URLSearchParams,
  Map, Set, Array, Object, Number, String, Boolean, Math, JSON, RegExp, Date, Promise,
};
["ru_errors.js", "dualsense_svg.js", "visual_widgets.js"].forEach((f) => {
  vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), ctx);
});

const RU = win.DSB_RU;
assert.strictEqual(RU.plRu(1, "кадр", "кадра", "кадров"), "1 кадр");
assert.strictEqual(RU.plRu(2, "кадр", "кадра", "кадров"), "2 кадра");
assert.strictEqual(RU.plRu(5, "кадр", "кадра", "кадров"), "5 кадров");
assert.strictEqual(RU.plRu(21, "кадр", "кадра", "кадров"), "21 кадр");
assert.ok(/[А-Яа-яЁё]/.test(RU.translateError("Denied", "PROFILE_BUILTIN_PROTECTED")));
assert.ok(/[А-Яа-яЁё]/.test(RU.translateReason("no_controller")));
assert.ok(/[А-Яа-яЁё]/.test(RU.translateDongleWarning("DONGLE_WEAK_RSSI")));
assert.strictEqual(RU.formatGradeBadge("insufficient_data").cls, "badge-info");
assert.ok(RU.decodeDualSenseSerial("CFI-ZCT2W").includes("BDM-060"));

const svg = win.DSB_SVG.buildSimpleDualSenseSvg();
assert.strictEqual(svg.id, "easy-ds-svg");
assert.ok(byId.get("easy-svg-l2-fill") && byId.get("easy-svg-touch-1"));
win.DSB_SVG.updateDualSenseSvg(
  "easy-svg",
  {
    l2: 200, r2: 128, lx: 200, ly: 64, rx: 128, ry: 128,
    buttons_0: 0x20, buttons_1: 0x02, dpad: 0,
    touch_0: { active: true, x: 960, y: 540 }, touch_1: { active: true, x: 1400, y: 400 },
  },
  { lightbar_rgb: [16, 185, 129], rumble_left: 180, rumble_right: 90, player_leds: 0x04 },
  true,
);
assert.strictEqual(byId.get("easy-svg-lb-l").getAttribute("stroke"), "#10b981");

const W = win.DSB_WIDGETS;
let closed = false;
const triggerBtn = mkNode("button", "esc-trigger");
W.registerEscapeLayer("test-layer", () => !closed, () => { closed = true; }, () => triggerBtn);
assert.strictEqual(W.handleGlobalEscape(), true);
assert.strictEqual(closed, true);
assert.strictEqual(triggerBtn._focused, true);

const obs = W.buildObsUrlBuilder();
assert.strictEqual(obs.id, "obs-url-builder");
assert.strictEqual(obs.querySelectorAll("iframe").length, 0);
byId.get("obs-b-layout").value = "compact";
byId.get("obs-b-layout").dispatch("change");
byId.get("obs-b-theme").value = "esports";
byId.get("obs-b-theme").dispatch("change");
byId.get("obs-b-blur").value = "0";
byId.get("obs-b-blur").dispatch("change");
byId.get("obs-b-lang").value = "ru";
byId.get("obs-b-lang").dispatch("change");
const builtUrl = byId.get("obs-url-output").value;
assert.ok(builtUrl.includes("layout=compact") && builtUrl.includes("theme=esports"));
assert.ok(builtUrl.includes("blur=0") && builtUrl.includes("lang=ru"));

const spark = W.buildFeelSparkline("fps", 80);
assert.strictEqual(spark.getAttribute("viewBox"), "0 0 68 20");
assert.strictEqual(spark.querySelectorAll("polyline").length, 2);

const docList = mkNode("div", "doctor-list");
W.renderDoctorReport(docList, {
  items: [
    { code: "DUALSENSE_MIC_ZERO_VOLUME", level: "warn", title: "Mic 0%", summary: "Muted" },
    { code: "HID_OK", level: "ok", title: "HID OK", summary: "Pass 1" },
    { code: "DSX_OK", level: "ok", title: "DSX OK", summary: "Pass 2" },
  ],
}, () => {});
assert.ok(docList.querySelector("details"), "Passing OK Doctor rows must collapse");
assert.ok(docList.querySelector("button"), "Guided action button must render");
console.log(JSON.stringify({ ok: true, builtUrl }));
"""
    res = _run_node(_JS_DOM_SHIM + body, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


@pytest.mark.unit
def test_v064_node_vm_canvases_painter_undo_and_health_clamp() -> None:
    """Verify Light canvas palette, W2-BUG-05 rehydration, Painter Undo/Redo & Health clamp."""
    body = r"""
const docEl = mkNode("html");
docEl.setAttribute("data-theme", "light");
const doc = {
  documentElement: docEl, body: mkNode("body"), activeElement: null,
  getElementById: (id) => byId.get(id) || null,
  createElement: (t) => mkNode(t),
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
  addEventListener() {}, querySelectorAll: () => [],
};
[
  "curve-canvas", "curve-canvas-overview", "mount-trigger-workbench", "tab-triggers",
  "tab-doctor", "tab-telemetry", "trig-mode", "trig-side", "trig-pos", "trig-end",
  "trig-str", "trig-freq", "trig-snap", "trig-zones", "inp-rgb", "hap-hz", "lbl-hap-hz",
].forEach((id) => mkNode(id.includes("canvas") ? "canvas" : "div", id));
byId.get("trig-mode").value = "feedback";
byId.get("trig-side").value = "right";
byId.get("inp-rgb").value = "#0070f3";
byId.get("hap-hz").value = "160";

const win = {
  devicePixelRatio: 1.5,
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  addEventListener: (t, fn) => { if (!winLs.has(t)) winLs.set(t, []); winLs.get(t).push(fn); },
  dispatchEvent: (e) => { (winLs.get(e.type) || []).forEach((fn) => fn(e)); },
  DSB: {
    presets: { default: { mode: "off" } }, profiles: [], lastSnapshot: null,
    setText: (n, v) => { if (n) n.textContent = String(v); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: () => {},
    apiJson: async () => ({ profiles: [], trigger_presets: {}, status: {} }),
    safeButtonAction: (_b, fn) => async () => { await fn(); },
  },
};
const ctx = {
  window: win, document: doc,
  CustomEvent: class { constructor(t, o) { this.type = t; this.detail = o && o.detail; } },
  setTimeout, clearTimeout, URL,
  Map, Set, Array, Object, Number, String, Boolean, Math, JSON, RegExp, Date, Promise,
};
["ru_errors.js", "visual_fx.js", "trigger_canvas.js", "health_lab.js"].forEach((f) => {
  vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), ctx);
});
win.dispatchEvent({ type: "DOMContentLoaded" });

const pal = win.DSB.getCanvasPalette(byId.get("curve-canvas"));
assert.strictEqual(pal.isLight, true);
assert.strictEqual(pal.bg, "#f8fafd");
assert.strictEqual(pal.text, "#334155");

win.DSB.lastSnapshot = {
  output: { lightbar_rgb: [16, 185, 129] },
  audio: { haptics_config: { crossover_hz: 190 } },
};
win.dispatchEvent({ type: "dsb:ui-mode-change", detail: { mode: "pro" } });
assert.strictEqual(byId.get("inp-rgb").value, "#10b981");
assert.strictEqual(byId.get("hap-hz").value, "190");

byId.get("btn-painter-wall").dispatch("click");
const wallZones = byId.get("trig-zones").value;
assert.ok(wallZones.includes("7"));
byId.get("btn-painter-undo").dispatch("click");
assert.notStrictEqual(byId.get("trig-zones").value, wallZones);
byId.get("btn-painter-redo").dispatch("click");
assert.strictEqual(byId.get("trig-zones").value, wallZones);

const hc = byId.get("health-stick-canvas");
hc._rec.ops.length = 0;
win.dispatchEvent({
  type: "dsb:snapshot",
  detail: {
    input: { lx: 255, ly: 255, rx: 0, ry: 0 },
    health_lab: {
      grade: "insufficient_data",
      polling: { samples: 5 },
      sticks: {
        left: { sector_radii: Array(36).fill(1.02) },
        right: { sector_radii: Array(36).fill(0.75) },
      },
    },
  },
});
const ys = hc._rec.ops.filter((o) => o.op === "lineTo").map((o) => o.y);
assert.ok(Math.max(...ys) < 200 && Math.min(...ys) > 30);
assert.ok(hc._rec.ops.some((o) => o.op === "fillRect" && o.fillStyle === "#f8fafd"));
console.log(JSON.stringify({ ok: true }));
"""
    res = _run_node(_JS_DOM_SHIM + body, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


@pytest.mark.unit
def test_v064_node_vm_panels_catalog_features_deck_and_pro_lab() -> None:
    """Verify Zero-PII Mod Hub, blank cm-page-url fix, sync discard toast, A2T & loopback mode."""
    body = r"""
const bodyEl = mkNode("body");
[
  "tab-overview", "tab-audio", "tab-dsx", "tab-profiles", "tab-mods", "tab-doctor",
  "mount-audio-features", "mount-telemetry-ext", "mount-companion-tools",
  "custom-game-drawer", "custom-mod-drawer", "btn-catalog-sync-games",
  "btn-catalog-sync-mods", "btn-catalog-reset-mods", "catalog-sync-badge",
  "installed-games-list", "install-game-id", "install-target-dir", "install-mod-id",
  "btn-scan-games", "btn-mod-install", "mods-tier-filter", "mods-search",
  "mods-catalog-list", "mods-staged-list", "mods-installed-list", "mods-selected-badge",
  "zip-mod-id", "zip-file-input", "btn-mods-download", "mods-nexus-key",
  "games-search", "games-mode-filter", "games-list", "games-count-badge", "profiles-list",
  "trig-preset", "doctor-list", "dsx-status-badge", "dsx-events", "dsx-reply-out",
  "guide-summary", "guide-revisions", "guide-connections", "tel-sim-source",
].forEach((id) => {
  const tag = id.endsWith("-id") || id.endsWith("-filter") ? "select" : "div";
  bodyEl.append(mkNode(tag, id));
});

const alerts = [], apiCalls = [];
const doc = {
  documentElement: mkNode("html"), body: bodyEl, activeElement: null, hidden: false,
  getElementById: (id) => byId.get(id) || null,
  createElement: (t) => mkNode(t),
  createElementNS: (_ns, t) => mkNode(t),
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
};
const win = {
  location: { origin: "http://127.0.0.1:8765", protocol: "http:", host: "127.0.0.1:8765" },
  addEventListener: (t, fn) => { if (!winLs.has(t)) winLs.set(t, []); winLs.get(t).push(fn); },
  dispatchEvent: (e) => { (winLs.get(e.type) || []).forEach((fn) => fn(e)); },
  DSB: {
    profiles: [], presets: {}, games: [], mods: [], lastSnapshot: null,
    setText: (n, v) => { if (n) n.textContent = String(v); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: (msg, kind = "info") => alerts.push({ msg, kind }),
    safeButtonAction: (_b, fn) => async () => {
      try { await fn(); } catch (e) { alerts.push({ msg: e.message, kind: "error" }); }
    },
    apiJson: async (url, method = "GET", payload = null) => {
      apiCalls.push({ url, method, body: payload });
      if (url === "/api/profiles") {
        return {
          profiles: [{
            id: "default", name: "Default", description: "Base", origin: "builtin",
            left_trigger: { mode: "off" }, right_trigger: { mode: "off" },
          }],
          trigger_presets: {},
          games: [{
            id: "dolphin", title: "Dolphin", exe_names: ["Dolphin.exe"],
            passthrough_mode: "dsu", notes: "DSU",
          }],
        };
      }
      if (url === "/api/mods/catalog") {
        return {
          mods: [
            {
              id: "rdr2_mod", name: "RDR2 DSX", tier: "github_release", version: "1.8.2",
              license: "MIT", bridge_mode: "dsx_udp", asset_type: "zip",
              requires_manual_exec: false, notes: "Story",
            },
            {
              id: "awalol_ds5dongle", name: "DS5Dongle", tier: "github_release",
              version: "0.8.0", license: "GPL", bridge_mode: "hardware_dongle",
              asset_type: "uf2", requires_manual_exec: true, notes: "Pico",
            },
          ],
          staged: [{
            mod_id: "rdr2_mod", filename: "rdr2.zip", size_bytes: 2048,
            sha256: "a".repeat(64), sha256_verified: true,
          }],
          installed: [{
            mod_id: "rdr2_mod", game_id: "rdr2",
            target_label: "Red Dead Redemption 2", file_count: 3,
          }],
        };
      }
      if (url === "/api/games/scan") {
        return {
          installed_games: [{
            game_id: "rdr2", title: "Red Dead Redemption 2", launcher: "Steam",
            exe_found: true, install_label: "Red Dead Redemption 2",
          }],
        };
      }
      if (url === "/api/catalog/sync") {
        return { games_total: 87, mods_total: 27, persisted: false, discarded_by_reset: true };
      }
      if (url === "/api/catalog/mods") {
        return { mod: { name: payload.name }, status: { games_total: 87, mods_total: 28 } };
      }
      if (url === "/api/audio/processes") {
        return {
          processes: [{ pid: 4321, exe_name: "Game.exe" }],
          process_loopback: { supported: true, os_build: 26100, min_build: 20348 },
        };
      }
      return {
        ok: true, items: [], revisions: [], connection_plans: [], recommended_controller: {},
        process_loopback: { supported: true }, reactive_triggers: { enabled: true },
        hardware_deck: { config: {} }, power_guardian: { config: {} },
      };
    },
  },
};
const ctx = {
  window: win, document: doc, performance: { now: () => 1000 },
  CustomEvent: class { constructor(t, o) { this.type = t; this.detail = o && o.detail; } },
  setTimeout, clearTimeout, URL, URLSearchParams,
  Map, Set, Array, Object, Number, String, Boolean, Math, JSON, RegExp, Date, Promise,
};
[
  "ru_errors.js", "visual_widgets.js", "panels.js", "catalog_ui.js",
  "features_ui.js", "power_deck_ui.js", "pro_lab_ui.js",
].forEach((f) => vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), ctx));

(async () => {
  win.dispatchEvent({ type: "DOMContentLoaded" });
  await tick(); await tick();

  assert.deepStrictEqual(byId.get("zip-mod-id").options.map((o) => o.value), ["rdr2_mod"]);

  byId.get("btn-scan-games").dispatch("click");
  await tick(); await tick();
  const flatText = (node) => JSON.stringify(
    node, (k, v) => (k.startsWith("parent") ? undefined : v),
  );
  assert.ok(!flatText(byId.get("installed-games-list")).includes("undefined"));
  assert.ok(!flatText(byId.get("mods-installed-list")).includes("undefined"));

  byId.get("cm-name").value = "My Mod";
  byId.get("cm-tier").value = "github_release";
  byId.get("cm-repo").value = "owner/my-mod";
  byId.get("cm-api-url").value = "https://api.github.com/repos/owner/my-mod/releases/latest";
  byId.get("cm-page-url").value = "";
  byId.get("btn-add-user-mod").dispatch("click");
  await tick(); await tick();
  const addMod = apiCalls.find((c) => c.url === "/api/catalog/mods");
  assert.strictEqual(addMod.body.page_url, "https://github.com/owner/my-mod/releases");

  alerts.length = 0;
  byId.get("btn-catalog-sync-mods").dispatch("click");
  await tick(); await tick();
  assert.ok(alerts.some((a) => a.kind === "warn"));

  byId.get("fw3-pl-proc").value = "4321";
  byId.get("fw3-pl-tree").checked = false;
  byId.get("btn-fw3-pl-apply").dispatch("click");
  await tick(); await tick();
  const plCall = apiCalls.find((c) => c.url === "/api/audio/process-loopback");
  assert.ok(plCall && plCall.body.mode === "exclude_tree" && plCall.body.include_tree === false);

  alerts.length = 0;
  byId.get("fw3-ads-enabled").checked = true;
  byId.get("fw3-ads-enabled").dispatch("change");
  await tick(); await tick();
  assert.ok(alerts.some((a) => a.msg.includes("ADS L2→R2")));

  byId.get("a2t-require-ads").checked = true;
  byId.get("btn-a2t-save").dispatch("click");
  await tick(); await tick();
  const a2t = apiCalls.find((c) => c.url === "/api/audio-trigger" && c.method === "POST");
  assert.ok(a2t && a2t.body.release_safe_gate === true && a2t.body.require_ads_l2 === true);

  byId.get("deck-chords-enabled").checked = true;
  byId.get("btn-deck-save").dispatch("click");
  byId.get("eco-lowbat-hb").checked = true;
  byId.get("btn-eco-save").dispatch("click");
  await tick(); await tick();
  const deck = apiCalls.find((c) => c.url === "/api/hardware-deck/config");
  const eco = apiCalls.find((c) => c.url === "/api/power-guardian/config");
  assert.ok(deck && deck.body.chords_enabled === true);
  assert.ok(eco && eco.body.low_battery_heartbeat_enabled === true);
  console.log(JSON.stringify({ ok: true }));
})();
"""
    res = _run_node(_JS_DOM_SHIM + body, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


@pytest.mark.unit
def test_v064_node_vm_easy_mode_sliders_playground_dongle_and_games() -> None:
    """Verify partial slider PATCH (W2-BUG-07), Feel Playground, DS5Dongle & Easy Games UX."""
    body = r"""
const topbar = mkNode("header"); topbar.className = "topbar";
const mainEl = mkNode("main", "main-content");
const overview = mkNode("section", "tab-overview");
const banner = mkNode("div", "hw-disconnect-banner");
const docEl = mkNode("html");
const doc = {
  documentElement: docEl, body: mkNode("body"), activeElement: null, hidden: false,
  getElementById: (id) => byId.get(id) || null,
  querySelector: (s) => (s === ".topbar" ? topbar : null),
  createElement: (t) => mkNode(t),
  createElementNS: (_ns, t) => mkNode(t),
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
  addEventListener() {}, hasFocus: () => true,
};
doc.body.append(topbar, mainEl, overview, banner);

const apiCalls = [], alerts = [], store = new Map(), timers = [];
const win = {
  location: { search: "", hash: "", origin: "http://127.0.0.1:8765" },
  localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) },
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  setInterval: () => 1, clearInterval() {},
  addEventListener: (t, fn) => { if (!winLs.has(t)) winLs.set(t, []); winLs.get(t).push(fn); },
  dispatchEvent: (e) => { (winLs.get(e.type) || []).forEach((fn) => fn(e)); },
  DSB: {
    setText: (n, v) => { if (n) n.textContent = String(v); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: (msg, kind = "info") => alerts.push({ msg, kind }),
    apiJson: async (url, method = "GET", payload = null) => {
      apiCalls.push({ url, method, body: payload });
      if (url.startsWith("/api/easy/status")) {
        return {
          easy: {
            preset: "fps", trigger_strength: 80, haptics_strength: 80, restored_preset: "fps",
          },
          dongle: {
            connection_kind: "usb_or_dongle",
            telemetry: { detected: true, firmware_version: "0.8.0", rssi_dbm: -54, warnings: [] },
          },
          conflicts: [], autostart_enabled: false,
        };
      }
      if (url === "/api/easy/games/smart") {
        return {
          games: [{
            game_id: "rdr2", name: "Red Dead Redemption 2", launcher: "steam",
            passthrough_mode: "direct_hid_mod_yield", recommends_direct_hid_yield: true,
            direct_hid_yield_enabled: false,
            mods: [{
              id: "zyancalili_rdr2_dsx", name: "RDR2 DSX", installed: true, healthy: false,
              missing_files_count: 0, backup_intact: false, bridge_mode: "dsx_udp",
              tier: "tier1_auto",
            }],
          }],
        };
      }
      if (url === "/api/mods/health") {
        return {
          items: [{
            mod_id: "zyancalili_rdr2_dsx", healthy: false,
            missing_files_count: 0, backup_intact: false,
          }],
        };
      }
      if (url === "/api/mods/updates") return { items: [] };
      if (url === "/api/easy/scan-dirs") return { dirs: [] };
      if (url === "/api/mods/catalog") return { mods: [] };
      return { ok: true, active: true, rolled_back: ["zyancalili_rdr2_dsx"], restored_files: 2 };
    },
  },
};
const ctx = {
  window: win, document: doc, performance: { now: () => 1000 },
  CustomEvent: class { constructor(t, o) { this.type = t; this.detail = o && o.detail; } },
  setTimeout: (fn) => { timers.push(fn); return timers.length; }, clearTimeout() {},
  URL, URLSearchParams,
  Map, Set, Array, Object, Number, String, Boolean, Math, JSON, RegExp, Date, Promise,
};
["ru_errors.js", "dualsense_svg.js", "visual_widgets.js", "easy_games_ui.js", "easy_ui.js"].forEach(
  (f) => vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), ctx),
);

(async () => {
  win.dispatchEvent({ type: "DOMContentLoaded" });
  await tick(); await tick();

  assert.strictEqual(byId.get("easy-val-haptics").textContent, "80%");
  const sHap = byId.get("easy-slider-haptics");
  sHap.value = "55";
  sHap.dispatch("input");
  timers.forEach((fn) => fn());
  await tick();
  const hapPost = apiCalls.find(
    (c) => c.url === "/api/easy/preset" && c.body && "haptics_strength" in c.body,
  );
  assert.ok(hapPost);
  assert.deepStrictEqual(Object.keys(hapPost.body), ["haptics_strength"]);

  assert.strictEqual(byId.get("easy-dongle-badge").textContent, "DS5Dongle v0.8.0 · -54 dBm");

  const pgBtns = byId.get("easy-playground-drawer").querySelectorAll("[data-sensation]");
  assert.strictEqual(pgBtns.length, 5);
  pgBtns[0].dispatch("click");
  await tick();
  assert.ok(
    apiCalls.some((c) => c.url === "/api/easy/feel-playground" && c.body.sensation === "weapon"),
  );

  const ctlBtns = byId.get("easy-games-list").querySelectorAll("[data-ctl-cmd]");
  assert.ok(ctlBtns.length === 1 && ctlBtns[0].textContent.includes("Playnite"));
  const cmd = ctlBtns[0].getAttribute("data-ctl-cmd");
  assert.ok(cmd.startsWith("DS5SenseLink.exe ctl easy preset "));

  const ser = JSON.stringify(
    byId.get("easy-games-list"), (k, v) => (k.startsWith("parent") ? undefined : v),
  );
  assert.ok(ser.includes("Бэкап повреждён") && !ser.includes("пропало: 1"));

  const rbBtns = byId.get("easy-games-list").querySelectorAll("[data-rollback-game]");
  assert.strictEqual(rbBtns.length, 1);
  rbBtns[0].dispatch("click");
  assert.ok(!apiCalls.some((c) => c.url === "/api/mods/rollback-game"));
  rbBtns[0].dispatch("click");
  await tick();
  assert.ok(apiCalls.some((c) => c.url === "/api/mods/rollback-game" && c.body.game_id === "rdr2"));

  assert.strictEqual(docEl.getAttribute("data-theme"), "dark");
  byId.get("easy-theme-toggle").dispatch("click", { shiftKey: false });
  assert.strictEqual(docEl.getAttribute("data-theme"), "light");
  byId.get("easy-theme-toggle").dispatch("click", { shiftKey: true });
  assert.strictEqual(docEl.getAttribute("data-theme-pref"), "auto");
  console.log(JSON.stringify({ ok: true }));
})();
"""
    res = _run_node(_JS_DOM_SHIM + body, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


@pytest.mark.unit
def test_v064_court4b_regressions_vm() -> None:
    """Verify all 9 Court 4B Judge 1 & Judge 2 JS fixes deterministically in Node VM."""
    body = r"""
const alerts = [], apiCalls = [], copied = [];
let reloadHubCalls = 0, catalogCachedCalls = 0;
let lastSnap = null, holdMockResolve = null;
const docEl = mkNode("html");
docEl.setAttribute("data-theme", "light");
const doc = {
  documentElement: docEl, body: mkNode("body"), activeElement: null, hidden: false,
  getElementById: (id) => byId.get(id) || null,
  querySelector: (sel) => doc.body.querySelector(sel),
  querySelectorAll: (sel) => doc.body.querySelectorAll(sel),
  createElement: (t) => mkNode(t),
  createElementNS: (_ns, t) => mkNode(t),
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
  addEventListener() {},
};
const main = mkNode("main", "main-content");
doc.body.append(main);
const tabAudio = mkNode("section", "tab-audio");
const audioCard = mkNode("article");
const btDet = mkNode("details"); btDet.className = "add-drawer mt-sm";
const btBody = mkNode("div"); btBody.className = "drawer-body";
const btBox = mkNode("div"); btBox.className = "hex-box";
const btHex = mkNode("code", "bt-tlv-hex");
btBox.append(btHex); btBody.append(btBox); btDet.append(btBody); audioCard.append(btDet);
const a2tCard = mkNode("article", "a2t-card");
tabAudio.append(audioCard, a2tCard);
const btnDocMd = mkNode("button", "btn-doctor-export-md");
const docList = mkNode("div", "doctor-list");
const proWrap = mkNode("div"); const proSvg = mkNode("svg", "ds-svg");
proWrap.append(proSvg);
const cDlg = mkNode("dialog", "dsb-confirm-dialog");
cDlg.showModal = () => { cDlg.open = true; };
cDlg.close = () => { cDlg.open = false; cDlg.dispatch("close"); };
cDlg.append(
  mkNode("h3", "dsb-confirm-title"), mkNode("p", "dsb-confirm-body"),
  mkNode("button", "dsb-confirm-ok"), mkNode("button", "dsb-confirm-cancel"),
);
doc.body.append(tabAudio, btnDocMd, docList, proWrap, cDlg);

const apiJson = async (url, method = "GET", b = null) => {
  apiCalls.push({ url, method, body: b });
  if (url === "/api/mock/mode") {
    return await new Promise((resolve) => {
      holdMockResolve = () => resolve({ ok: true, explicit_mock: Boolean(b && b.enabled) });
    });
  }
  if (url === "/api/doctor/export") {
    return { markdown: "# Doctor Zero-PII\n- OK", json: { ok: true } };
  }
  if (url === "/api/doctor/action") {
    return { ok: true, message_ru: "Исправлено", changed: false };
  }
  if (url.startsWith("/api/easy/status")) {
    return {
      easy: { preset: "auto", trigger_strength: 80, haptics_strength: 80 },
      dongle: { connection_kind: "none" },
      conflicts: [],
    };
  }
  if (url === "/api/easy/games/smart") {
    return {
      games: [{
        game_id: "rdr2", name: "Red Dead Redemption 2", launcher: "steam",
        passthrough_mode: "direct_hid_mod_yield",
        mods: [
          {
            id: "rdr2_main", name: "RDR2 Main", installed: false,
            tier: "tier1_auto", requires: ["asi_loader"],
          },
          {
            id: "rdr2_solo", name: "RDR2 Solo", installed: false,
            tier: "tier1_auto", requires: [],
          },
        ],
      }],
    };
  }
  if (url === "/api/mods/health") return { items: [] };
  if (url === "/api/mods/updates") return { items: [] };
  if (url === "/api/easy/scan-dirs") return { dirs: [] };
  return { ok: true, direct_hid_yield_enabled: true };
};
const showAlert = (msg, kind = "info") => alerts.push({ msg, kind });
const win = {
  location: {
    origin: "http://127.0.0.1:8765", protocol: "http:", host: "127.0.0.1:8765", hash: "",
  },
  localStorage: { getItem: () => null, setItem() {} },
  addEventListener: (t, fn) => { if (!winLs.has(t)) winLs.set(t, []); winLs.get(t).push(fn); },
  dispatchEvent: (e) => { (winLs.get(e.type) || []).forEach((fn) => fn(e)); },
  setInterval: () => 1, clearInterval() {},
  DSB: {
    showAlert, apiJson,
    setText: (n, v) => { if (n) n.textContent = String(v); },
    setClass: (n, c) => { if (n) n.className = c; },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    syncAllRangeFills() {}, syncRangeFill() {},
    safeButtonAction: (_b, fn) => async () => { await fn(); },
    reloadModHub: async () => { reloadHubCalls += 1; },
    getModCatalogCached: async () => { catalogCachedCalls += 1; return { mods: [] }; },
    getCanvasPalette: () => ({
      forced: false, isLight: true, bg: "#f8fafd", text: "#334155", accent: "#0056c8",
    }),
    syncCanvasDpr: (c) => c.getContext("2d"),
  },
  DSB_API: { apiJson, showAlert, getLastSnapshot: () => lastSnap },
};
// Mirror panels.js listener (BUG-068 routes reloadModHub via dsb:mods-updated)
win.addEventListener("dsb:mods-updated", () => { win.DSB.reloadModHub(true); });
const ctx = {
  window: win, document: doc,
  navigator: { clipboard: { writeText: async (s) => { copied.push(String(s)); } } },
  CustomEvent: class { constructor(t, o) { this.type = t; this.detail = o && o.detail; } },
  setTimeout: (fn) => { fn(); return 1; }, clearTimeout() {},
  URL, URLSearchParams, performance: { now: () => 1000 },
  Float32Array, Uint8Array,
  Map, Set, Array, Object, Number, String, Boolean, Math, JSON, RegExp, Date, Promise,
};
["ru_errors.js", "dualsense_svg.js", "visual_widgets.js", "easy_games_ui.js", "easy_ui.js"]
  .forEach((f) => vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), ctx));

(async () => {
  const W = win.DSB_WIDGETS, RU = win.DSB_RU;

  // B3-1: Doctor Export MD copies Markdown without ReferenceError
  W.wireDoctorExportButtons();
  btnDocMd.dispatch("click");
  await tick(); await tick();
  assert.strictEqual(copied[0], "# Doctor Zero-PII\n- OK");
  assert.ok(alerts.some((a) => a.msg.includes("Markdown")));

  // J2-#1/#3 + J2-#4: #vcm-scope-canvas mounts BEFORE pre-wrapped <details> with .scope-canvas
  W.mountAudioScopes();
  const vcm = byId.get("vcm-scope-canvas"), a2t = byId.get("a2t-scope-canvas");
  assert.ok(vcm && a2t);
  assert.strictEqual(vcm.parentNode, audioCard);
  assert.strictEqual(audioCard.childNodes.indexOf(vcm), 0);
  assert.strictEqual(audioCard.childNodes.indexOf(btDet), 1);
  assert.strictEqual(audioCard.querySelectorAll("details").length, 1);
  assert.ok(vcm.classList.contains("scope-canvas") && a2t.classList.contains("scope-canvas"));

  // B3-3: pushA2tSample handles object & 4-arg forms; Peak polyline unbroken by pulse markers
  a2t._rec.ops.length = 0;
  W.pushA2tSample({ last_peak: 0.72, ema_floor: 0.25, active: true, config: { threshold: 0.4 } });
  const ops = a2t._rec.ops;
  const peakIdx = ops.findIndex((o) => o.op === "stroke" && o.strokeStyle === "#0369a1");
  assert.ok(peakIdx > 0, "Expected Peak polyline stroke");
  const prevBegin = ops.slice(0, peakIdx).map((o) => o.op).lastIndexOf("beginPath");
  const peakLines = ops.slice(prevBegin + 1, peakIdx).filter((o) => o.op === "lineTo");
  assert.strictEqual(peakLines.length, 95, "Peak polyline must keep all 95 lineTo segments");
  const pulseStrokes = ops
    .slice(peakIdx + 1)
    .filter((o) => o.op === "stroke" && o.strokeStyle === "#047857");
  assert.strictEqual(pulseStrokes.length, 1, "Pulse marker must stroke AFTER Peak polyline");
  W.pushA2tSample(0.61, 0.22, 0.42, false);

  // B3-4: DUALSENSE_HAPTICS_ENDPOINT_HEALTH + nested conflicts[0].steam_app_id + suppression
  W.renderDoctorReport(docList, {
    items: [
      {
        code: "DUALSENSE_HAPTICS_ENDPOINT_HEALTH", level: "warn",
        title: "Haptics", summary: "Muted",
      },
      {
        code: "STEAM_INPUT_CONFLICT", level: "warn", title: "Steam", summary: "Conflict",
        details: { conflicts: [{ steam_app_id: 1174180 }] },
      },
      {
        code: "STEAM_INPUT_CONFLICT", level: "warn", title: "Steam No ID", summary: "Conflict",
        details: { conflicts: [] },
      },
    ],
  }, async () => {});
  const items = docList.children;
  assert.strictEqual(items.length, 3);
  const hapBtn = items[0].querySelector("button");
  const steamBtn = items[1].querySelector("button");
  const steamNoIdBtn = items[2].querySelector("button");
  assert.ok(hapBtn && steamBtn && !steamNoIdBtn);
  hapBtn.dispatch("click");
  steamBtn.dispatch("click");
  await tick(); await tick();
  assert.ok(apiCalls.some(
    (c) => c.url === "/api/doctor/action" && c.body.action === "fix_dualsense_haptics_volume",
  ));
  assert.ok(apiCalls.some(
    (c) => c.url === "/api/doctor/action"
      && c.body.action === "open_steam_game_properties"
      && c.body.steam_app_id === 1174180,
  ));

  // B3-5 / J2-#7: All exact B1 error_code strings map to Russian without raw English fallback
  const b1Codes = [
    "CSRF_INVALID", "ORIGIN_FORBIDDEN", "HOST_FORBIDDEN", "DUPLICATE_JSON_KEY",
    "VALIDATION_ERROR", "PROFILE_BUILTIN_PROTECTED", "PROFILE_ALREADY_EXISTS",
    "PROFILE_NOT_FOUND", "MOD_NOT_FOUND", "MOD_NOT_STAGED", "MOD_ALREADY_INSTALLED",
    "MANUAL_INSTALL_REQUIRED", "PROTECTED_PROGRAM_FILES", "PROTECTED_PATH",
    "MOCK_MODE_CONFLICT", "UNKNOWN_STEAM_APP_ID", "INVALID_ZIP", "SHA256_MISMATCH",
    "PAYLOAD_TOO_LARGE", "UNSUPPORTED_MEDIA_TYPE",
  ];
  b1Codes.forEach((code) => {
    const msg = RU.translateError("Raw English error", code);
    assert.ok(
      /[А-Яа-яЁё]/.test(msg) && !msg.startsWith("Ошибка выполнения запроса"),
      `Missing RU for ${code}: ${msg}`,
    );
  });

  // J2-#4: DualSense Light SVG classes/gradients + Pro trigger-summary-strip + OBS .obs-builder
  const easySvg = win.DSB_SVG.buildSimpleDualSenseSvg();
  const shellPath = easySvg.querySelector(".ds-shell-body");
  const padPath = easySvg.querySelector(".ds-pad-body");
  assert.ok(shellPath && shellPath.getAttribute("fill") === "url(#easy-ds-shell)");
  assert.ok(padPath && padPath.getAttribute("fill") === "url(#easy-ds-pad)");
  assert.ok(easySvg.querySelector(".ds-shell-s0") && easySvg.querySelector(".ds-shell-s1"));
  assert.ok(easySvg.querySelector(".ds-shell-s2"));
  const svgSer = JSON.stringify(easySvg, (k, v) => (k.startsWith("parent") ? undefined : v));
  assert.ok(!svgSer.includes("#182338"));
  win.DSB_SVG.enhanceProDualSenseSvg();
  assert.ok(byId.get("ds-trig-summary").classList.contains("trigger-summary-strip"));
  const obsNode = W.buildObsUrlBuilder();
  assert.ok(obsNode.classList.contains("obs-builder") && obsNode.querySelector(".obs-url-row"));

  // B3-2 + J2-#6 + J2-#7b: Simple Mode bundle vs smart-install, dongle probe, and DSB refs
  win.dispatchEvent({ type: "DOMContentLoaded" });
  await tick(); await tick();
  assert.ok(catalogCachedCalls >= 1, "Expected window.DSB.getModCatalogCached to be called");
  const installBtns = byId
    .get("easy-games-list")
    .querySelectorAll("button")
    .filter((b) => b.textContent.includes("Установить"));
  assert.strictEqual(installBtns.length, 2);
  installBtns[0].dispatch("click");
  await tick(); await tick();
  byId.get("dsb-confirm-ok").dispatch("click");
  await tick(); await tick();
  assert.ok(apiCalls.some(
    (c) => c.url === "/api/mods/install"
      && c.body.mod_id === "rdr2_main"
      && c.body.include_dependencies === true,
  ));
  assert.ok(reloadHubCalls >= 1, "Expected window.DSB.reloadModHub to be called");
  installBtns[1].dispatch("click");
  await tick(); await tick();
  byId.get("dsb-confirm-ok").dispatch("click");
  await tick(); await tick();
  const soloCall = apiCalls.find(
    (c) => c.url === "/api/mods/smart-install" && c.body && c.body.mod_id === "rdr2_solo",
  );
  assert.ok(soloCall && !("include_dependencies" in soloCall.body));

  apiCalls.length = 0;
  byId.get("easy-btn-probe-dongle").dispatch("click");
  await tick(); await tick();
  assert.ok(
    apiCalls.some((c) => c.url === "/api/easy/status")
      && !apiCalls.some((c) => c.url.includes("force_conflicts=1")),
  );
  byId.get("easy-btn-conflict-recheck").dispatch("click");
  await tick(); await tick();
  assert.ok(apiCalls.some((c) => c.url === "/api/easy/status?force_conflicts=1"));

  // Judge 2 #540: #easy-demo-exit must exit Demo cleanly even if stale WS frames arrive in flight
  const sendSnap = (explicitMock) => {
    lastSnap = {
      connected: true, is_mock: true, explicit_mock: explicitMock,
      input: {}, output: {}, arbitration: {},
    };
    win.dispatchEvent({ type: "dsb:snapshot", detail: lastSnap });
  };
  sendSnap(false);
  assert.ok(!byId.get("easy-waiting-box").classList.contains("hidden"));
  byId.get("easy-btn-demo-mock").dispatch("click");
  assert.ok(byId.get("easy-waiting-box").classList.contains("hidden"));
  assert.ok(!byId.get("easy-demo-bar").classList.contains("hidden"));
  if (holdMockResolve) { const r = holdMockResolve; holdMockResolve = null; r(); }
  await tick(); await tick();
  sendSnap(true);
  assert.ok(byId.get("easy-waiting-box").classList.contains("hidden"));
  byId.get("easy-demo-exit").dispatch("click");
  assert.ok(!byId.get("easy-waiting-box").classList.contains("hidden"));
  assert.ok(byId.get("easy-demo-bar").classList.contains("hidden"));
  // Stale WS frame with explicit_mock: true arrives while POST /api/mock/mode is still in flight
  sendSnap(true);
  assert.ok(!byId.get("easy-waiting-box").classList.contains("hidden"));
  assert.ok(byId.get("easy-demo-bar").classList.contains("hidden"));
  if (holdMockResolve) { const r = holdMockResolve; holdMockResolve = null; r(); }
  await tick(); await tick();
  assert.ok(!byId.get("easy-waiting-box").classList.contains("hidden"));
  sendSnap(false);
  assert.ok(!byId.get("easy-waiting-box").classList.contains("hidden"));
  assert.ok(byId.get("easy-demo-bar").classList.contains("hidden"));

  console.log(JSON.stringify({ ok: true }));
})();
"""
    res = _run_node(_JS_DOM_SHIM + body, str(STATIC_DIR.resolve()))
    assert res["ok"] is True


def _attach_playwright_error_collectors(page: Any) -> list[str]:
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
        "window.__v064_csp = [];"
        "document.addEventListener('securitypolicyviolation',"
        "(e) => window.__v064_csp.push(e.violatedDirective + ':' + e.blockedURI));"
    )
    return errors


@contextlib.contextmanager
def _live_mock_web_server(tmp_path: pathlib.Path) -> Iterator[str]:
    ready = threading.Event()
    stop_ev: list[asyncio.Event] = []
    loop_holder: list[asyncio.AbstractEventLoop] = []
    url_holder: list[str] = []
    err_holder: list[BaseException] = []

    def _run() -> None:
        async def _serve() -> None:
            loop_holder.append(asyncio.get_running_loop())
            ev = asyncio.Event()
            stop_ev.append(ev)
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
                staging_root=tmp_path / "staging", backup_root=tmp_path / "backups"
            )
            mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
            app = create_web_app(
                engine,
                mod_catalog=cat,
                mod_downloader=dl,
                mod_installer=inst,
                catalog_manager=mgr,
            )
            await engine.start(poll_hz=25.0)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            try:
                sockets = site._server.sockets  # type: ignore[union-attr]
                port = int(sockets[0].getsockname()[1])
                url_holder.append(f"http://127.0.0.1:{port}")
                ready.set()
                await ev.wait()
            finally:
                await runner.cleanup()
                await engine.stop()

        try:
            asyncio.run(_serve())
        except BaseException as exc:  # pragma: no cover
            err_holder.append(exc)
            ready.set()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    assert ready.wait(timeout=15), "Live mock server failed to start"
    if err_holder:
        raise err_holder[0]
    try:
        yield url_holder[0]
    finally:
        if loop_holder and stop_ev:
            loop_holder[0].call_soon_threadsafe(stop_ev[0].set)
        thread.join(timeout=10)


@allow_mock("WAIVER-073")
@pytest.mark.e2e
def test_v064_playwright_deep_light_dark_dpi_and_ux_flows(tmp_path: pathlib.Path) -> None:
    """Verify Dark/Light WCAG, 1280x720@1.5x, Feel Playground, Profiles, OBS Builder & Escape."""
    sync_api = pytest.importorskip("playwright.sync_api")
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    if "ru_errors.js" not in index_html or "visual_widgets.js" not in index_html:
        pytest.skip("Pre-merge index.html does not yet wire v0.6.4 flat JS scripts")

    with _live_mock_web_server(tmp_path) as base_url, sync_api.sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(
                viewport={"width": 1280, "height": 720},
                device_scale_factor=1.5,
            )
            page = ctx.new_page()
            errors = _attach_playwright_error_collectors(page)
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_selector("#easy-root", timeout=10000)

            page.click("#easy-btn-help")
            page.wait_for_selector("#easy-help-drawer:not(.hidden)", timeout=5000)
            page.keyboard.press("Escape")
            page.wait_for_selector("#easy-help-drawer.hidden", state="hidden", timeout=5000)

            page.click("#easy-playground-drawer > summary")
            page.click('#easy-playground-drawer button[data-sensation="weapon"]')
            page.click('#easy-playground-drawer button[data-sensation="stop"]')

            page.click("#easy-theme-toggle")
            assert page.get_attribute("html", "data-theme") == "light"
            assert page.locator("#easy-ds-svg .ds-shell-body").count() == 1
            shell_fill = page.get_attribute("#easy-ds-svg .ds-shell-body", "fill")
            assert shell_fill == "url(#easy-ds-shell)"
            page.click("#easy-mode-pro")
            assert page.get_attribute("html", "data-ui-mode") == "pro"

            overflow = int(
                page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            )
            assert overflow <= 2, f"Horizontal overflow at 1280x720@1.5x: {overflow}px"

            assert page.locator("#conn-yield-list").count() == 1
            page.click("#tab-btn-triggers")
            page.wait_for_selector("#btn-painter-wall", timeout=5000)
            page.click("#btn-painter-wall")
            page.click("#btn-painter-undo")

            page.click("#tab-btn-audio")
            page.wait_for_selector("#vcm-scope-canvas", state="visible", timeout=5000)
            page.wait_for_selector("#a2t-scope-canvas", state="visible", timeout=5000)
            assert page.locator("#vcm-scope-canvas").is_visible()
            assert not bool(
                page.evaluate(
                    "Boolean(document.getElementById('vcm-scope-canvas')?.closest('details'))"
                )
            ), "#vcm-scope-canvas must be mounted outside collapsed <details>"

            page.click("#tab-btn-telemetry")
            assert page.locator("#tel-rpm-leds .rpm-led").count() >= 10

            page.click("#tab-btn-profiles")
            page.wait_for_selector("#profiles-list .list-item", timeout=5000)

            page.click("#tab-btn-mods")
            page.wait_for_selector("#mods-search", timeout=5000)
            page.wait_for_selector("#zip-file-input", timeout=5000)

            page.click("#tab-btn-guide")
            page.wait_for_selector("#obs-url-builder", timeout=5000)
            assert page.locator("iframe").count() == 0, "OBS URL Builder must NEVER embed <iframe>"

            page.click("#tab-btn-doctor")
            page.wait_for_selector("#btn-doctor-export-md", timeout=5000)
            page.click("#btn-doctor-export-md")
            page.wait_for_selector("#health-stick-canvas", timeout=5000)

            csp_hits = page.evaluate("window.__v064_csp || []")
            assert not csp_hits, f"CSP violations detected: {csp_hits}"
            assert not errors, f"Runtime browser errors detected: {errors}"
            ctx.close()
        finally:
            browser.close()
