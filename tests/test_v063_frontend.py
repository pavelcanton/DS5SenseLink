"""v0.6.3 Frontend Polish: CSP/LOC Gates, Node VM Oracles & Live Edge Playwright E2E."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import threading
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import patch

import pytest
from aiohttp import web
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_scanner import scan_custom_dirs
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport._win32_enum import DongleProbeStatus
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import _easy_models, routes_easy
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"

UF2_V080_FILENAME = "ds5-bridge-v0.8.0.uf2"
UF2_V080_SHA256 = "f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441"
UF2_V080_URL = "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0"

HEALTH_BENCH_BTN_IDS: tuple[str, ...] = (
    "btn-health-off",
    "btn-health-l2",
    "btn-health-r2",
    "btn-health-both",
    "btn-health-rl",
    "btn-health-rr",
)


# ---------------------------------------------------------------------------
# Color / WCAG 2.2 Contrast Math & Playwright Error Collectors
# ---------------------------------------------------------------------------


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
        "(e) => window.__csp.push(e.violatedDirective + ':' + e.blockedURI));"
    )
    return errors


def _maybe_save_screenshot(page: Any, name: str) -> None:
    raw_dir = os.environ.get("DSB_V063_SCREENSHOT_DIR", "").strip()
    if not raw_dir:
        return
    out_dir = pathlib.Path(raw_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(out_dir / name), full_page=False)


# ---------------------------------------------------------------------------
# 1. Static CSP, Flat 19-File Manifest, Strict LOC Caps & Canvas Contrast CSS
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_v063_static_csp_loc_caps_and_canvas_contrast() -> None:
    """Enforce exact flat static manifest, strict LOC caps, zero CSP sinks & AAA canvas stops."""
    entries = list(STATIC_DIR.iterdir())
    assert not [p for p in entries if p.is_dir()], "Subdirs inside web/static/ break PyInstaller"
    files = [p for p in entries if p.is_file()]
    w4b_js_bundle = ("ru_errors.js", "dualsense_svg.js", "visual_widgets.js")
    present_w4b = sum((STATIC_DIR / name).is_file() for name in w4b_js_bundle)
    assert present_w4b in (0, 3), f"Partial Wave-4B JS bundle: {present_w4b}/3"
    expected_flat = 24 if present_w4b == 3 else 21
    assert len(files) == expected_flat, (
        f"Expected exact {expected_flat} flat files in web/static/, got {len(files)}"
    )

    strict_caps = {
        "overlay.js": 799,
        "easy_ui.js": 796,
        "easy_games_ui.js": 800,
        "pro_lab_ui.js": 560,
        "health_lab.js": 480,
        "app.js": 798,
        "features_ui.js": 800,
        "styles.css": 800,
        "theme_polish.css": 680,
        "index.html": 795,
    }
    for name, cap in strict_caps.items():
        path = STATIC_DIR / name
        lines = len(path.read_text(encoding="utf-8").splitlines())
        assert lines < cap, f"{name} has {lines} lines (must be < {cap})"

    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable is required"
    js_files = sorted(STATIC_DIR.glob("*.js"))
    expected_js = 16 if present_w4b == 3 else 13
    assert len(js_files) == expected_js, f"Expected {expected_js} JS files, got {len(js_files)}"
    for js_path in js_files:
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
    for js_path in js_files:
        src = js_path.read_text(encoding="utf-8")
        for pat, label in forbidden_js:
            assert not re.search(pat, src), f"Forbidden {label} in {js_path.name}"

    # Spec #24a: #curve-canvas & .painter-canvas use #070c18 bottom stop (7.54:1 AAA in Light!)
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    axis_fg = _hex_to_rgb("#94a3b8")
    for sel_re in (r"#curve-canvas", r"\.painter-canvas"):
        m = re.search(rf"{sel_re}\s*\{{([^}}]*)\}}", styles_css, flags=re.DOTALL)
        assert m is not None, f"Missing CSS block for {sel_re}"
        body = m.group(1)
        assert "var(--panel-deep)" not in body, f"{sel_re} still references var(--panel-deep)"
        stops = re.findall(r"#[0-9a-fA-F]{6}", body)
        assert "#0b1222" in stops and "#070c18" in stops, f"Expected #0b1222/#070c18 in {sel_re}"
        for stop in ("#0b1222", "#070c18"):
            ratio = _contrast_ratio(axis_fg, _hex_to_rgb(stop))
            assert ratio >= 7.0, f"{sel_re} stop {stop} contrast {ratio:.2f} < 7.0"

    # Spec #24b: DualSenseBridge.exe ctl copy string in easy_games_ui.js
    games_js = (STATIC_DIR / "easy_games_ui.js").read_text(encoding="utf-8")
    assert "DS5SenseLink.exe ctl easy preset" in games_js
    assert "dualsense-bridge ctl easy preset" not in games_js

    # Zero-PII check across owned static assets + this test
    users_re = re.compile(r"(?i)[A-Z]:" + r"\\" + r"Users" + r"\\")
    for name in (
        "overlay.js",
        "easy_ui.js",
        "easy_games_ui.js",
        "pro_lab_ui.js",
        "health_lab.js",
        "app.js",
        "features_ui.js",
        "styles.css",
    ):
        assert not users_re.search((STATIC_DIR / name).read_text(encoding="utf-8")), name
    assert not users_re.search(pathlib.Path(__file__).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 2. Node VM Behavioral Oracles: Overlay, Feel Test, Dongle & Pro Standby
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_v063_node_vm_overlay_standby_feel_test_dongle_and_pro_standby() -> None:
    """Prove Specs #6, #11, #12, #13, #14, #22, #23 deterministically in Node VM."""
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable is required"
    harness = r"""
const fs = require("fs"), vm = require("vm"), assert = require("assert");
const staticDir = process.argv[1];

function makeDomEnv(search = "") {
  const byId = new Map(), winLs = new Map(), docLs = new Map();
  function makeClassList(el) {
    const s = new Set();
    const sync = () => { el._cls = Array.from(s).join(" "); };
    return {
      add: (...cs) => { cs.forEach((c) => c && s.add(c)); sync(); },
      remove: (...cs) => { cs.forEach((c) => c && s.delete(c)); sync(); },
      toggle: (c, f) => {
        const on = f === undefined ? !s.has(c) : Boolean(f);
        if (on) s.add(c); else s.delete(c);
        sync(); return on;
      },
      contains: (c) => s.has(c),
      _reset: (v) => {
        s.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((c) => s.add(c)); sync();
      },
    };
  }
  function mk(tag, id = "") {
    const n = {
      tagName: tag.toUpperCase(), _id: "", _cls: "", textContent: "", value: "", type: "",
      checked: false, disabled: false, hidden: false, attrs: {}, childNodes: [],
      listeners: new Map(), parentNode: null, width: 320, height: 120,
      get id() { return this._id; },
      set id(v) {
        if (this._id) byId.delete(this._id);
        this._id = String(v);
        if (this._id) byId.set(this._id, this);
      },
      get className() { return this._cls; },
      set className(v) { this.classList._reset(v); },
      get options() { return this.childNodes.filter((c) => c && c.tagName === "OPTION"); },
      get firstChild() { return this.childNodes[0] || null; },
      setAttribute(k, v) {
        const s = String(v); this.attrs[k] = s;
        if (k === "id") this.id = s; else if (k === "value") this.value = s;
        else if (k === "type") this.type = s;
      },
      getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
      removeAttribute(k) { delete this.attrs[k]; },
      append(...ks) {
        ks.forEach((k) => { if (k) { k.parentNode = this; this.childNodes.push(k); } });
      },
      prepend(...ks) {
        ks.reverse().forEach((k) => {
          if (k) { k.parentNode = this; this.childNodes.unshift(k); }
        });
      },
      after(k) { if (this.parentNode && k) this.parentNode.append(k); },
      replaceChildren(...ks) { this.childNodes = []; this.append(...ks); },
      replaceWith(k) { this._replaced = k; },
      closest() { return null; },
      getBoundingClientRect: () => ({ width: 320, height: 72 }),
      getContext: () => ({
        setTransform() {}, clearRect() {}, beginPath() {}, moveTo() {}, lineTo() {},
        arc() {}, closePath() {}, stroke() {}, fill() {}, fillRect() {}, fillText() {},
        save() {}, restore() {}, setLineDash() {},
        createLinearGradient: () => ({ addColorStop() {} }),
        createRadialGradient: () => ({ addColorStop() {} }),
      }),
      addEventListener(t, fn) {
        if (!this.listeners.has(t)) this.listeners.set(t, []);
        this.listeners.get(t).push(fn);
      },
      dispatch(t, e = {}) { (this.listeners.get(t) || []).forEach((fn) => fn(e)); },
      querySelector(sel) {
        if (sel.startsWith("#")) return byId.get(sel.slice(1)) || null;
        return null;
      },
      querySelectorAll() { return []; },
    };
    n.classList = makeClassList(n);
    if (id) n.id = id;
    return n;
  }
  const rootEl = mk("html");
  const bodyEl = mk("body");
  const store = new Map();
  const doc = {
    documentElement: rootEl, body: bodyEl, activeElement: null, hidden: false,
    getElementById: (id) => byId.get(id) || null,
    querySelector: (s) => (s === ".topbar" ? byId.get("__topbar") || null : null),
    querySelectorAll: () => [],
    createElement: (t) => mk(t),
    createElementNS: (_ns, t) => mk(t),
    createTextNode: (t) => ({ tagName: "#TEXT", textContent: String(t) }),
    addEventListener: (t, fn) => {
      if (!docLs.has(t)) docLs.set(t, []);
      docLs.get(t).push(fn);
    },
  };
  let wsInstance = null;
  class FakeWS {
    constructor() { this.readyState = 1; this.ls = {}; wsInstance = this; }
    addEventListener(t, fn) { this.ls[t] = fn; }
  }
  FakeWS.OPEN = 1; FakeWS.CONNECTING = 0; FakeWS.CLOSED = 3;
  class CustomEvent { constructor(t, o = {}) { this.type = t; this.detail = o.detail; } }
  const win = {
    location: { protocol: "http:", host: "127.0.0.1:8765", search, hash: "" },
    localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) },
    setInterval: () => 1, clearInterval: () => {},
    addEventListener: (t, fn) => {
      if (!winLs.has(t)) winLs.set(t, []);
      winLs.get(t).push(fn);
    },
    dispatchEvent: (e) => { (winLs.get(e.type) || []).forEach((fn) => fn(e)); },
  };
  const ctx = {
    window: win, document: doc, location: win.location, CustomEvent, WebSocket: FakeWS,
    URL, URLSearchParams, performance: { now: () => 1000 }, setTimeout, clearTimeout, Date,
    encodeURIComponent, fetch: async () => ({
      ok: true, status: 200, headers: { get: () => "application/json" },
      json: async () => ({ ok: true, data: {} }),
    }),
    navigator: {}, console, Number, String, Boolean, Array, Object, Set, Map, Math, JSON, Error,
    Promise, FormData: class { append() {} },
  };
  return { byId, mk, win, doc, ctx, getWs: () => wsInstance };
}
const tick = () => new Promise((r) => setImmediate(r));
function walkText(n) {
  if (!n) return "";
  if (n.tagName === "#TEXT") return n.textContent;
  return (n.textContent || "") + " " + (n.childNodes || []).map(walkText).join(" ");
}

(async () => {
  // === PART 1: Spec #11 (/overlay Honest Standby) ===
  const ov = makeDomEnv();
  [
    "ov-lb-fill", "ov-ws-dot", "ov-game", "ov-profile", "ov-conn", "ov-battery",
    "ov-trig-fb", "ov-l2-bar", "ov-r2-bar", "ov-l2-val", "ov-r2-val", "ov-trig-canvas",
    "ov-vcm-l", "ov-vcm-r", "ov-vcm-l-val", "ov-vcm-r-val", "ov-hap-mode",
    "ov-gyro-val", "ov-gyro-canvas",
  ].forEach((id) => ov.mk("div", id));
  vm.runInNewContext(fs.readFileSync(staticDir + "/overlay.js", "utf8"), ov.ctx);
  ov.win.dispatchEvent({ type: "DOMContentLoaded" });
  const ovWs = ov.getWs();
  const baseMockSnap = {
    connected: true, is_mock: true, explicit_mock: false,
    device: { connection_mode: "mock" },
    arbitration: { active_source: "DEFAULT", connection_mode: "mock" },
    input: {
      l2: 204, r2: 180, battery_percent: 90, battery_status: "charging", gyro: [40, 50, 60],
    },
    output: {
      lightbar_rgb: [255, 0, 0], left_curve: Array(10).fill(0.6), right_curve: Array(10).fill(0.8),
    },
    audio: { live_haptics: { running: true, sink_mode: "mock", rms_left: 0.5, rms_right: 0.4 } },
  };
  ovWs.ls.message({ data: JSON.stringify({ type: "telemetry", data: baseMockSnap }) });
  assert.strictEqual(ov.byId.get("ov-conn").textContent, "OFFLINE");
  assert.strictEqual(ov.byId.get("ov-conn").getAttribute("data-conn"), "offline");
  assert.strictEqual(ov.byId.get("ov-battery").textContent, "BAT —");
  assert.strictEqual(ov.byId.get("ov-lb-fill").getAttribute("fill"), "#334155");
  assert.strictEqual(ov.byId.get("ov-l2-val").textContent, "0%");
  assert.strictEqual(ov.byId.get("ov-r2-val").textContent, "0%");
  assert.strictEqual(ov.byId.get("ov-l2-bar").value, 0);
  assert.strictEqual(ov.byId.get("ov-r2-bar").value, 0);
  assert.strictEqual(ov.byId.get("ov-gyro-val").textContent, "0, 0, 0");
  assert.strictEqual(ov.byId.get("ov-hap-mode").textContent, "IDLE");

  // Explicit mock (explicit_mock: true) still shows MOCK & BAT 90%
  const expMock = { ...baseMockSnap, explicit_mock: true };
  ovWs.ls.message({ data: JSON.stringify({ type: "telemetry", data: expMock }) });
  assert.strictEqual(ov.byId.get("ov-conn").textContent, "MOCK");
  assert.strictEqual(ov.byId.get("ov-conn").getAttribute("data-conn"), "mock");
  assert.strictEqual(ov.byId.get("ov-battery").textContent, "BAT 90% ⚡");
  assert.strictEqual(ov.byId.get("ov-lb-fill").getAttribute("fill"), "#ff0000");
  assert.strictEqual(ov.byId.get("ov-l2-val").textContent, "80%");

  // === PART 2: Specs #6, #12, #13, #14, #22, #23 (Simple + Pro Standby) ===
  const app = makeDomEnv();
  const topbar = app.mk("header", "__topbar"); topbar.className = "topbar";
  const main = app.mk("main", "main-content");
  const alertEl = app.mk("div", "banner-alert");
  alertEl.append(app.mk("span", "banner-alert-text"));
  main.append(alertEl);
  [
    "pill-ws", "pill-device", "pill-yield", "pill-source", "pill-battery", "device-mode-badge",
    "hw-disconnect-banner", "conn-yield-badge", "conn-sim-mode", "btn-apply-output", "ds-svg",
    "mock-panel", "device-hw-meta", "m-hw-meta", "m-tx", "m-triggers", "m-gyro", "m-game",
    "wire-hex", "rec-status-badge", "tab-triggers", "tab-overview", "tab-audio", "tab-dsx",
    "tab-doctor", "tab-telemetry", "mount-audio-features", "mount-telemetry-ext",
    "mount-companion-tools", "live-hap-badge", "live-hap-error", "btn-live-start",
    "live-sink-mode", "loopback-badge", "loopback-warning", "m-vcm-l", "m-vcm-r", "m-live-l",
    "m-live-r", "meter-vcm-l", "meter-vcm-r", "m-live-frames", "m-live-bt",
    "m-mic-in", "m-mic-out", "m-mic-gain", "m-mic-peak", "mic-gate-badge",
  ].forEach((id) => app.mk("div", id));
  app.byId.get("live-sink-mode").value = "auto";

  [
    "app.js", "easy_games_ui.js", "easy_ui.js", "pro_lab_ui.js", "health_lab.js", "features_ui.js",
  ].forEach((f) => vm.runInNewContext(fs.readFileSync(staticDir + "/" + f, "utf8"), app.ctx));

  let feelResp = { fired: false, triggered: false, reason: "no_controller", preset: "auto" };
  let statusDongle = {
    connection_kind: "none", pico_usb_detected: true, pico_bootsel_detected: false,
    uf2_filename: "ds5-bridge-v0.8.0.uf2",
    uf2_sha256: "f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441",
    uf2_url: "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0",
  };
  let smartGames = [];
  const deletedUrls = [];
  const rawMockMp = {
    max_slots: 4, connected_count: 1, active_slot: 0,
    slots: [{
      slot_id: 0, connected: true, battery_percent: 90,
      battery_status: "charging", connection_mode: "mock",
    }],
  };
  const rawMockHl = { imu_calibrated: true, imu_calibration: { available: true } };

  const origApiJson = async (url, method = "GET", body = null) => {
    if (url === "/api/easy/feel-test") return feelResp;
    if (url === "/api/easy/status") {
      return { dongle: statusDongle, conflicts: { status: "ok", count: 0, items: [] } };
    }
    if (url === "/api/easy/games/smart") return { games: smartGames };
    if (url === "/api/mods/catalog") {
      return {
        mods: [
          {
            id: "nexus_rdr2_ps_icons", name: "RDR2 PS Icons", tier: "nexusmods",
            asset_type: "zip", requires_manual_exec: false, bridge_mode: "game_asset",
            games: ["rdr2"], page_url: "https://www.nexusmods.com/reddeadredemption2/mods/660",
          },
          {
            id: "awalol_ds5dongle", name: "DS5Dongle", tier: "github_release",
            asset_type: "uf2", requires_manual_exec: true, bridge_mode: "hardware_dongle",
            games: [],
          },
        ],
      };
    }
    if (url.startsWith("/api/catalog/games/") && method === "DELETE") {
      deletedUrls.push(url); return {};
    }
    if (url === "/api/controllers" || url === "/api/controllers/scan") {
      return { multi_pad: rawMockMp };
    }
    if (url === "/api/health-lab/summary" || url === "/api/health-lab/reset") {
      return { health_lab: rawMockHl };
    }
    if (url === "/api/audio/live/start") return { running: true, sink_mode: "mock" };
    if (url === "/api/audio/channel-test") {
      return { target: body.target, played: false, backend: "mock", reason: "Mock mode active" };
    }
    return { items: [], dirs: [], profiles: [], processes: [] };
  };
  app.win.DSB.apiJson = origApiJson;
  app.win.DSB_API.apiJson = origApiJson;
  app.ctx.fetch = async (url, opts = {}) => {
    const method = (opts && opts.method) || "GET";
    const body = opts && typeof opts.body === "string" ? JSON.parse(opts.body) : null;
    const data = await origApiJson(url, method, body);
    return {
      ok: true, status: 200, headers: { get: () => "application/json" },
      json: async () => ({ ok: true, data }),
    };
  };

  // Cold DOMContentLoaded BEFORE lastSnapshot -> REST fetches MUST NOT flicker!
  app.win.dispatchEvent({ type: "DOMContentLoaded" });
  await tick();
  await tick();
  assert.strictEqual(app.byId.get("fw3-mp-conn-badge").textContent, "Подключено: 0/4");
  assert.strictEqual(app.byId.get("health-imu-badge").textContent, "IMU 0x05: Стандарт");

  // Spec #14: With 0 scanned games, Dropzone select & auto-matcher use catalog fallback
  const nxSel = app.byId.get("easy-nexus-mod-select");
  assert.ok(
    nxSel.options.some((o) => o.value === "nexus_rdr2_ps_icons"),
    "Catalog Nexus fallback missing",
  );
  assert.ok(
    !nxSel.options.some((o) => o.value === "awalol_ds5dongle"),
    "Hardware dongle leaked into Nexus select",
  );
  const matched = app.win.DSB_EASY_GAMES.matchNexusModByFilename("RDR2-PS-Icons-660-1-0.zip");
  assert.ok(matched && matched.id === "nexus_rdr2_ps_icons");

  // Spec #14: fileInp resets value to "" on change
  const fileInp = app.byId.get("easy-nexus-file");
  fileInp.value = "C:\\fakepath\\bad.txt";
  fileInp.files = [{ name: "bad.txt" }];
  fileInp.dispatch("change");
  assert.strictEqual(fileInp.value, "", "fileInp.value must reset after change");

  // Spec #6: Non-BOOTSEL Pico 2 W badge + hint + GitHub v0.8.0 link + pairing hint
  assert.strictEqual(app.byId.get("easy-dongle-badge").textContent, "Pico 2 W (не BOOTSEL)");
  assert.ok(app.byId.get("easy-dongle-desc").textContent.includes("BOOTSEL"));
  assert.ok(app.byId.get("easy-dongle-desc").textContent.includes("RP2350"));
  assert.strictEqual(app.byId.get("easy-dongle-sha").classList.contains("hidden"), true);
  const ghUrl = "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0";
  assert.strictEqual(app.byId.get("easy-dongle-link").getAttribute("href"), ghUrl);
  assert.strictEqual(app.byId.get("easy-dongle-link").getAttribute("rel"), "noopener noreferrer");
  const pairTxt = app.byId.get("easy-dongle-pair").textContent;
  assert.ok(pairTxt.includes("PS + Create/Share") && pairTxt.includes("ds5-0.8.awalol.eu.org"));

  // Spec #6: Concurrent USB + Pico BOOTSEL shows ds5-bridge-v0.8.0.uf2 + SHA-256 + safe URL
  statusDongle = {
    connection_kind: "usb_or_dongle", pico_usb_detected: true, pico_bootsel_detected: true,
    uf2_filename: "ds5-bridge-v0.8.0.uf2",
    uf2_sha256: "f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441",
    uf2_url: "javascript:alert(1)",
  };
  await app.win.DSB_EASY.refreshStatus();
  assert.strictEqual(app.byId.get("easy-dongle-sha").classList.contains("hidden"), false);
  assert.ok(app.byId.get("easy-dongle-sha").textContent.includes("ds5-bridge-v0.8.0.uf2"));
  assert.ok(app.byId.get("easy-dongle-sha").textContent.includes("f28bce8b8e900641"));
  assert.strictEqual(app.byId.get("easy-dongle-link").getAttribute("href"), ghUrl);

  // Spec #13: User manual game renders Удалить & calls DELETE /api/catalog/games/{id}
  smartGames = [{
    game_id: "my_indie", name: "My Indie", exe_name: "MyIndie.exe",
    launcher: "manual", source: "user", passthrough_mode: "profile",
    profile_id: "fps_shooter", recommended_preset: "fps", mods: [],
  }];
  await app.win.DSB_EASY_GAMES.refresh();
  const listNode = app.byId.get("easy-games-list");
  let delBtn = null;
  (function findDel(n) {
    if (!n) return;
    if (n.getAttribute && n.getAttribute("data-delete-game") === "my_indie") delBtn = n;
    (n.childNodes || []).forEach(findDel);
  })(listNode);
  assert.ok(delBtn && delBtn.textContent === "Удалить");
  app.win.DSB_WIDGETS = { confirmDialog: async () => true };
  delBtn.dispatch("click");
  await tick();
  assert.deepStrictEqual(deletedUrls, ["/api/catalog/games/my_indie"]);

  // Spec #12: Simple Mode feel-test no_controller warn toast & Standby tooltip
  const standbySnap = {
    connected: true, is_mock: true, explicit_mock: false,
    device: { product_name: "Mock DS5", connection_mode: "mock" },
    input: { l2: 180, r2: 150, battery_percent: 90, battery_status: "charging" },
    output: { tx_count: 4 }, arbitration: { connection_mode: "mock", active_source: "DEFAULT" },
    audio: { live_haptics: { running: true, sink_mode: "mock" } },
    multi_pad: rawMockMp, health_lab: rawMockHl,
  };
  app.ctx.renderSnapshot(standbySnap);
  assert.strictEqual(
    app.byId.get("easy-btn-feel-test").getAttribute("title"),
    "Подключите DualSense для теста отдачи в руках",
  );
  assert.strictEqual(app.byId.get("easy-btn-feel-test").disabled, false);
  app.byId.get("easy-btn-feel-test").dispatch("click");
  await tick();
  assert.strictEqual(
    app.byId.get("banner-alert-text").textContent,
    "Подключите DualSense, чтобы проверить отдачу в руках.",
  );
  assert.ok(app.byId.get("banner-alert").classList.contains("alert-warn"));

  // Spec #22 & #23: Pro Standby zero flicker + honest Russian wording + disabled #btn-health-*
  const benchIds = [
    "btn-health-off", "btn-health-l2", "btn-health-r2",
    "btn-health-both", "btn-health-rl", "btn-health-rr",
  ];
  assert.strictEqual(app.byId.get("live-hap-badge").textContent, "LIVE: ожидание DualSense");
  assert.strictEqual(app.byId.get("fw3-mp-conn-badge").textContent, "Подключено: 0/4");
  assert.strictEqual(app.byId.get("health-imu-badge").textContent, "IMU 0x05: Стандарт");
  for (const id of benchIds) {
    const b = app.byId.get(id);
    assert.strictEqual(b.disabled, true, `${id} must be disabled in Standby`);
    assert.strictEqual(app.win.DSB.shouldKeepDisabled(b), true, `shouldKeepDisabled(${id})`);
  }
  assert.ok(app.byId.get("health-bench-status").textContent.includes("Режим ожидания DualSense"));

  // Scan slots & Reset lab in Standby must NEVER flicker to 1/4, Mock, 90%, or IMU Активна
  await app.byId.get("btn-fw3-mp-scan").listeners.get("click")[0]();
  assert.strictEqual(app.byId.get("fw3-mp-conn-badge").textContent, "Подключено: 0/4");
  assert.ok(!walkText(app.byId.get("fw3-multipad-card")).includes("Mock"));
  await app.byId.get("btn-health-reset").listeners.get("click")[0]();
  assert.strictEqual(app.byId.get("health-imu-badge").textContent, "IMU 0x05: Стандарт");

  // Tab 3 live start & channel test in Standby mask "mock"
  await app.byId.get("btn-live-start").listeners.get("click")[0]();
  assert.ok(app.byId.get("banner-alert-text").textContent.includes("ожидание DualSense"));
  assert.ok(!app.byId.get("banner-alert-text").textContent.toLowerCase().includes("mock"));
  await app.byId.get("btn-ch-vcm_left").listeners.get("click")[0]();
  assert.strictEqual(
    app.byId.get("channel-test-result").textContent,
    "DualSense не подключён — тест канала недоступен в режиме ожидания.",
  );

  // Clicking #pro-btn-enable-mock unlocks bench, multi-pad, health lab & live badge!
  app.byId.get("pro-btn-enable-mock").dispatch("click");
  assert.strictEqual(app.byId.get("fw3-mp-conn-badge").textContent, "Подключено: 1/4");
  assert.strictEqual(app.byId.get("health-imu-badge").textContent, "IMU 0x05: Активна");
  assert.strictEqual(app.byId.get("live-hap-badge").textContent, "LIVE: mock");
  for (const id of benchIds) {
    assert.strictEqual(app.byId.get(id).disabled, false, `${id} must unlock after Pro Mock`);
  }
  console.log(JSON.stringify({ ok: true }));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    proc = subprocess.run(  # noqa: S603
        [node_exe, "-e", harness, str(STATIC_DIR.resolve())],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=25,
        check=False,
    )
    assert proc.returncode == 0, f"Node VM oracle failed:\n{proc.stdout}\n{proc.stderr}"
    assert json.loads(proc.stdout.strip())["ok"] is True


# ---------------------------------------------------------------------------
# 3. Live Headless Edge Playwright E2E Verification (Standby, Overlay, Light)
# ---------------------------------------------------------------------------


@dataclass
class _V063StandbyServer:
    base_url: str
    engine: DualSenseWorkbenchEngine
    mgr: CatalogManager
    dongle_state: dict[str, Any]


@allow_mock("WAIVER-062")
@contextlib.contextmanager
def _live_v063_standby_server(tmp_path: pathlib.Path) -> Iterator[_V063StandbyServer]:
    ready = threading.Event()
    stop_evt: asyncio.Event | None = None
    loop_box: list[asyncio.AbstractEventLoop] = []
    srv_box: list[_V063StandbyServer] = []
    err_box: list[BaseException] = []
    dongle_state: dict[str, Any] = {
        "connection_kind": "none",
        "pico_bootsel_detected": False,
        "pico_usb_detected": False,
    }

    def _fake_probe() -> DongleProbeStatus:
        return DongleProbeStatus(
            connection_kind=dongle_state["connection_kind"],
            pico_bootsel_detected=dongle_state["pico_bootsel_detected"],
            pico_usb_detected=dongle_state["pico_usb_detected"],
        )

    def _runner() -> None:
        nonlocal stop_evt
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_box.append(loop)
        stop_evt = asyncio.Event()

        async def _main() -> None:
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            engine = DualSenseWorkbenchEngine(
                mock, profile_dir=tmp_path / "profiles", explicit_mock=False
            )
            orig_snap = engine.get_snapshot

            def _snap_standby(*args: Any, **kwargs: Any) -> dict[str, Any]:
                snap = orig_snap(*args, **kwargs)
                snap.setdefault("explicit_mock", False)
                return snap

            engine.get_snapshot = _snap_standby  # type: ignore[method-assign]
            engine.get_auto_chains()._prefs_path = tmp_path / "easy_prefs.json"
            cat = ModCatalog()
            dl = ModDownloader(cat, staging_root=tmp_path / "staging")
            inst = ModInstaller(staging_root=tmp_path / "staging", backup_root=tmp_path / "backups")
            mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
            app = create_web_app(
                engine, mod_catalog=cat, mod_downloader=dl, mod_installer=inst, catalog_manager=mgr
            )
            await engine.start(poll_hz=25.0)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            sockets = site._server.sockets  # type: ignore[union-attr]
            port = int(sockets[0].getsockname()[1])
            srv_box.append(
                _V063StandbyServer(f"http://127.0.0.1:{port}", engine, mgr, dongle_state)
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

    with (
        patch.object(routes_easy, "get_autostart_enabled", return_value=False),
        patch.object(routes_easy, "set_autostart_enabled", side_effect=lambda en, **_kw: bool(en)),
        patch.object(_easy_models, "probe_ds5_dongle_status", side_effect=_fake_probe),
    ):
        th = threading.Thread(target=_runner, daemon=True)
        th.start()
        assert ready.wait(timeout=10.0), "v0.6.3 Standby server failed to start"
        if err_box:
            raise err_box[0]
        try:
            yield srv_box[0]
        finally:
            if loop_box and stop_evt is not None:
                loop_box[0].call_soon_threadsafe(stop_evt.set)
            th.join(timeout=8.0)


@allow_mock("WAIVER-062", "WAIVER-063")
@pytest.mark.e2e
def test_v063_e2e_live_edge_overlay_dropzone_delete_pico_standby_and_light_canvas(
    tmp_path: pathlib.Path,
) -> None:
    """Live Edge Playwright E2E covering all v0.6.3 frontend specs (#6,#11,#12,#13,#14,#22-#24)."""
    pw_sync = pytest.importorskip("playwright.sync_api")

    def _custom_only_scan(*, catalog: Any = None, user_scan_dirs: Any = None, **_kw: Any) -> Any:
        return scan_custom_dirs(user_scan_dirs or (), catalog=catalog)

    with (
        patch.object(_easy_models, "scan_installed_games", side_effect=_custom_only_scan),
        patch.object(routes_easy, "scan_installed_games", side_effect=_custom_only_scan),
        _live_v063_standby_server(tmp_path) as srv,
        pw_sync.sync_playwright() as p,
    ):
        browser = p.chromium.launch(channel="msedge", headless=True)
        try:
            ctx = browser.new_context(viewport={"width": 1366, "height": 900})

            # 1. Spec #11 + v0.6.4 U1-06: Real /overlay in Standby -> OFFLINE, dot-offline, BAT —
            ov_page = ctx.new_page()
            ov_errors = _attach_error_collectors(ov_page)
            ov_page.goto(f"{srv.base_url}/overlay", wait_until="networkidle")
            ov_page.wait_for_function(
                "() => document.getElementById('ov-ws-dot')?.classList.contains('dot-offline')",
                timeout=5000,
            )
            ov_page.wait_for_timeout(180)
            assert ov_page.text_content("#ov-conn") == "OFFLINE"
            assert ov_page.get_attribute("#ov-conn", "data-conn") == "offline"
            assert not ov_page.evaluate(
                "() => document.getElementById('ov-ws-dot').classList.contains('dot-ok')"
            )
            assert ov_page.text_content("#ov-battery") == "BAT —"
            assert ov_page.get_attribute("#ov-lb-fill", "fill") == "#334155"
            assert ov_page.text_content("#ov-l2-val") == "0%"
            assert ov_page.text_content("#ov-r2-val") == "0%"
            _maybe_save_screenshot(ov_page, "v063_overlay_standby.png")
            assert not ov_page.evaluate("() => window.__csp || []")
            assert not ov_errors, f"/overlay errors: {ov_errors}"
            ov_page.close()

            # 2. Main page (Simple Mode Standby, 0 scanned games)
            page = ctx.new_page()
            errors = _attach_error_collectors(page)
            upload_hits: list[int] = []
            page.on(
                "response",
                lambda r: (
                    upload_hits.append(r.status)
                    if r.url.endswith("/api/mods/upload-zip") and r.request.method == "POST"
                    else None
                ),
            )
            page.goto(srv.base_url, wait_until="networkidle")
            page.wait_for_function(
                "() => document.getElementById('pill-ws')?.classList.contains('pill-ok')",
                timeout=5000,
            )

            # 3. Spec #14: Dropzone catalog fallback (0 games scanned!) + re-select same ZIP
            page.wait_for_function(
                "() => (document.getElementById('easy-nexus-mod-select')"
                "?.options?.length || 0) > 1",
                timeout=5000,
            )
            nx_vals: list[str] = page.evaluate(
                "() => Array.from(document.getElementById('easy-nexus-mod-select').options)"
                ".map((o) => o.value)"
            )
            assert "nexus_rdr2_ps_icons" in nx_vals
            assert "nexus_cp2077_4156" in nx_vals

            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("ps5_icons/test.txt", "v063 dropzone reselect")
            zip_payload = {
                "name": "RDR2-PS-Icons-660-1-0.zip",
                "mimeType": "application/zip",
                "buffer": zbuf.getvalue(),
            }
            page.set_input_files("#easy-nexus-file", zip_payload)
            page.wait_for_function(
                "() => (document.getElementById('easy-nexus-status')?.textContent || '')"
                ".includes('Архив принят')",
                timeout=5000,
            )
            assert "nexus_rdr2_ps_icons" in (page.text_content("#easy-nexus-status") or "")
            assert page.evaluate("() => document.getElementById('easy-nexus-file').value") == ""
            assert len(upload_hits) == 1 and upload_hits[0] == 200
            # Re-select the EXACT SAME file -> change event fires a second upload!
            page.evaluate(
                "() => { document.getElementById('easy-nexus-status').textContent = 'waiting'; }"
            )
            page.set_input_files("#easy-nexus-file", zip_payload)
            page.wait_for_function(
                "() => (document.getElementById('easy-nexus-status')?.textContent || '')"
                ".includes('Архив принят')",
                timeout=5000,
            )
            assert len(upload_hits) == 2 and upload_hits[1] == 200

            # 4. Spec #13 (+ Своя игра Удалить) & Spec #24b (DualSenseBridge.exe ctl)
            saved_user = srv.mgr.upsert_user_game(
                {
                    "title": "Hollow Knight Silksong",
                    "exe_names": ["Silksong.exe"],
                    "profile_id": "action_rpg",
                    "passthrough_mode": "profile",
                }
            )
            user_gid = str(saved_user.get("game_id") or saved_user["id"])
            manual_active = {"present": True}

            def _smart_with_manual(route: Any) -> None:
                games_out: list[dict[str, Any]] = []
                if manual_active["present"]:
                    games_out.append(
                        {
                            "game_id": user_gid,
                            "name": "Hollow Knight Silksong",
                            "exe_name": "Silksong.exe",
                            "launcher": "manual",
                            "source": "user",
                            "passthrough_mode": "profile",
                            "profile_id": "action_rpg",
                            "recommended_preset": "story",
                            "mods": [],
                        }
                    )
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps({"ok": True, "data": {"games": games_out}}),
                )

            page.route("**/api/easy/games/smart", _smart_with_manual)
            page.click("#easy-btn-scan-games")
            page.wait_for_selector(f'#easy-games-list [data-game-id="{user_gid}"]', timeout=5000)
            ctl_cmd = (
                page.get_attribute(
                    f'#easy-games-list [data-game-id="{user_gid}"] button[data-ctl-cmd]',
                    "data-ctl-cmd",
                )
                or ""
            )
            assert ctl_cmd.startswith("DS5SenseLink.exe ctl easy preset "), ctl_cmd

            del_btn = page.locator(
                f'#easy-games-list [data-game-id="{user_gid}"] button[data-delete-game]'
            )
            assert (del_btn.text_content() or "").strip() == "Удалить"
            manual_active["present"] = False
            del_btn.click()
            page.wait_for_selector("#dsb-confirm-dialog[open]", timeout=3000)
            page.click("#dsb-confirm-ok")
            page.wait_for_selector(
                f'#easy-games-list [data-game-id="{user_gid}"]', state="detached", timeout=5000
            )
            assert not any(g.game_id == user_gid for g in srv.mgr.games)
            page.unroute("**/api/easy/games/smart")

            # 5. Spec #12: Simple Mode Feel Test no_controller warn toast & Standby tooltip
            assert (
                page.get_attribute("#easy-btn-feel-test", "title")
                == "Подключите DualSense для теста отдачи в руках"
            )
            page.route(
                "**/api/easy/feel-test",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "ok": True,
                            "data": {
                                "fired": False,
                                "triggered": False,
                                "reason": "no_controller",
                                "preset": "auto",
                            },
                        }
                    ),
                ),
            )
            page.click("#easy-btn-feel-test")
            page.wait_for_function(
                "() => (document.getElementById('banner-alert-text')?.textContent || '')"
                ".includes('Подключите DualSense')",
                timeout=5000,
            )
            assert (
                page.text_content("#banner-alert-text")
                == "Подключите DualSense, чтобы проверить отдачу в руках."
            )
            assert "alert-warn" in (page.get_attribute("#banner-alert", "class") or "")
            page.unroute("**/api/easy/feel-test")

            # 6. Spec #6: Pico 2 W non-BOOTSEL & concurrent USB+BOOTSEL ds5-bridge-v0.8.0.uf2 UX
            dongle_override: dict[str, Any] = {
                "connection_kind": "none",
                "pico_usb_detected": True,
                "pico_bootsel_detected": False,
                "uf2_filename": UF2_V080_FILENAME,
                "uf2_sha256": UF2_V080_SHA256,
                "uf2_url": UF2_V080_URL,
            }
            page.route(
                "**/api/easy/status",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "ok": True,
                            "data": {
                                "dongle": dongle_override,
                                "conflicts": {"status": "ok", "count": 0, "items": []},
                            },
                        }
                    ),
                ),
            )
            page.click("#easy-btn-probe-dongle")
            page.wait_for_function(
                "() => document.getElementById('easy-dongle-badge')?.textContent"
                " === 'Pico 2 W (не BOOTSEL)'",
                timeout=5000,
            )
            assert "RP2350" in (page.text_content("#easy-dongle-desc") or "")
            assert page.get_attribute("#easy-dongle-link", "href") == UF2_V080_URL
            assert "PS + Create/Share" in (page.text_content("#easy-dongle-pair") or "")
            _maybe_save_screenshot(page, "v063_simple_pico_non_bootsel.png")

            dongle_override.update(
                {"connection_kind": "usb_or_dongle", "pico_bootsel_detected": True}
            )
            page.click("#easy-btn-probe-dongle")
            page.wait_for_function(
                "() => (document.getElementById('easy-dongle-sha')?.textContent || '')"
                ".includes('ds5-bridge-v0.8.0.uf2')",
                timeout=5000,
            )
            sha_txt = page.text_content("#easy-dongle-sha") or ""
            assert UF2_V080_FILENAME in sha_txt and UF2_V080_SHA256 in sha_txt
            assert page.is_visible("#easy-dongle-sha")
            _maybe_save_screenshot(page, "v063_simple_pico_bootsel_v080.png")
            page.unroute("**/api/easy/status")

            # 7. Specs #22 & #23: Pro Standby zero REST flicker + honest Audio/Bench controls
            page.click("#easy-mode-pro")
            page.wait_for_timeout(200)
            page.evaluate(
                """() => {
                    window.__mpFlicker = [];
                    window.__hlFlicker = [];
                    const obsMp = new MutationObserver(() => {
                        const t = document.getElementById('fw3-multipad-card')?.textContent || '';
                        if (t.includes('1/4') || t.includes('Mock') || t.includes('90%')) {
                            window.__mpFlicker.push(t);
                        }
                    });
                    obsMp.observe(document.getElementById('fw3-multipad-card'),
                        { subtree: true, childList: true, characterData: true });
                    const obsHl = new MutationObserver(() => {
                        const t = document.getElementById('health-imu-badge')?.textContent || '';
                        if (t.includes('Активна')) window.__hlFlicker.push(t);
                    });
                    obsHl.observe(document.getElementById('health-imu-badge'),
                        { subtree: true, childList: true, characterData: true });
                }"""
            )
            page.click("#btn-fw3-mp-scan")
            page.wait_for_timeout(250)
            assert page.evaluate("() => window.__mpFlicker") == []
            assert "0/4" in (page.text_content("#fw3-mp-conn-badge") or "")

            # Tab 9 Health Lab: reset must not flicker IMU + all 6 #btn-health-* disabled
            page.click("#tab-btn-doctor")
            page.wait_for_timeout(150)
            for bid in HEALTH_BENCH_BTN_IDS:
                assert page.is_disabled(f"#{bid}"), f"#{bid} must be disabled in Standby"
            assert "Режим ожидания DualSense" in (page.text_content("#health-bench-status") or "")
            page.click("#btn-health-reset")
            page.wait_for_timeout(250)
            assert page.evaluate("() => window.__hlFlicker") == []
            assert page.text_content("#health-imu-badge") == "IMU 0x05: Стандарт"
            _maybe_save_screenshot(page, "v063_pro_standby_health_lab.png")

            # Tab 3 Audio: honest Standby channel-test & live-start (zero "mock" leak!)
            page.click("#tab-btn-audio")
            page.wait_for_timeout(150)
            page.click("#btn-ch-vcm_left")
            page.wait_for_function(
                "() => (document.getElementById('channel-test-result')?.textContent || '')"
                ".includes('DualSense не подключён')",
                timeout=5000,
            )
            assert (
                page.text_content("#channel-test-result")
                == "DualSense не подключён — тест канала недоступен в режиме ожидания."
            )
            page.click("#btn-live-start")
            page.wait_for_function(
                "() => (document.getElementById('banner-alert-text')?.textContent || '')"
                ".includes('ожидание DualSense')",
                timeout=5000,
            )
            assert "mock" not in (page.text_content("#banner-alert-text") or "").lower()
            page.click("#btn-live-stop")
            page.wait_for_timeout(120)

            # 8. Spec #24a + v0.6.4 U1-04: Light Theme Tab 2 canvases >= 7.0:1 vs #334155 axis text
            page.click("#easy-theme-toggle")
            page.click("#tab-btn-triggers")
            page.wait_for_timeout(180)
            assert page.get_attribute("html", "data-theme") == "light"
            bg_imgs: dict[str, str] = page.evaluate(
                """() => {
                    const c = document.getElementById('curve-canvas');
                    const p = document.querySelector('.painter-canvas');
                    return {
                        curve: getComputedStyle(c).backgroundImage,
                        painter: getComputedStyle(p).backgroundImage,
                    };
                }"""
            )
            axis_rgb = _hex_to_rgb("#334155")
            for key, bg_img in bg_imgs.items():
                rgb_stops = re.findall(r"rgb\(\s*(\d+),\s*(\d+),\s*(\d+)\s*\)", bg_img)
                assert len(rgb_stops) >= 2, f"Expected light gradient stops on {key}: {bg_img!r}"
                for r_s, g_s, b_s in rgb_stops:
                    ratio = _contrast_ratio(axis_rgb, (int(r_s), int(g_s), int(b_s)))
                    assert ratio >= 7.0, f"Light {key} stop ({r_s},{g_s},{b_s}) cr={ratio:.2f}"
            _maybe_save_screenshot(page, "v063_pro_light_tab2_canvases.png")

            assert not page.evaluate("() => window.__csp || []")
            assert not errors, f"Live Edge runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()
