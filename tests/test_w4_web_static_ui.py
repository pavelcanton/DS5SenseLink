"""Wave 4.2B TDD verification suite for lane42g_web_static_ui.

Covers all 8 Spec IDs:
- UX-001: Responsive/High-DPI/320px CSS, /overlay compact & RU localization,
  WHCM forced-colors selectors, drawer focus restoration, Pro #recipe= import.
- BUG-069: Frontend async state races (scoped dirtyControls + post-settle clear,
  monotonic editGen in postEasyPreset/guardedPost/ADS, couch gamepad click guards
  & lastButtons sync, throttled Demo slider POSTs, setMockModeUnified error surfacing,
  conditional steam_app_id, in-place renderYieldGamesList, connected-gated SVG states,
  Wiretap retry on HTTP error, visibility/OBS-aware overlay WS reconnect).
- UI-001: Simple Mode <details> dongle card auto-open/collapse, plain RU copy,
  flex-start toggle rows, @container feel-card 550px, Copy/Paste pairing,
  safeButtonAction across async Simple buttons, parallel refreshEasyAll + aria-busy,
  refresh() HTTP 500 error surfacing, onSnapshot snap.easy/r2_deferred/playground_active.
- UI-002: OBS /overlay overflow & contrast (light op0 frosted plate, glass --ov-rose >=4.5:1,
  compact canvas height:auto), Pro .form-grid 245px, sticky card media guard,
  shortened index.html subtitle (<=48 chars), #pro-mock-exit-bar @layer fix,
  :not(:disabled) on dark/light primary/danger buttons, Light textarea.code-out border.
- UX-003: Pre-install GET /api/mods/plan + POST /api/mods/preview dialog,
  rollback-game res.failed[] persistent alert-error, backup_intact===false recovery
  & /api/mods/health in Pro, loader dependency uninstall warning, confirmDialog guards
  (Simple mod rollback, scan-dir delete, Pro #btn-health-reset), [data-confirm-armed="true"]
  CSS + Escape/blur disarm, fail-closed confirm fallbacks, #btn-eco-bt-disc can_bt + confirm.
- UX-004: Live ds5_dongle_snapshot / own_dsx_port / catalog_games forwarding in
  _auto_chains.py, server.py, routes_features.py, routes_ops.py, and Tray Doctor MD copy;
  no duplicate check_special_k_padwave_conflicts; Simple renderConflicts() 1-click actions,
  clickable ds5-0.8.awalol.eu.org, RU severity badges, autostart repair button;
  visual_widgets.js DOCTOR_CODE_ACTIONS alignment; Tray ?mode=simple/?mode=pro,
  #pro/#simple hash fallback, immediate tray.update_state(), silent clipboard notification.
- UX-005: Fw2RuntimeCoordinator.get_health_lab_summary() grade + scrubbed advice[],
  health_lab.js hl.grade & polling.intervals + inline advice, ru_errors.js warn/degraded
  grades & HARDWARE_REQUIRED & REASON_RU & generic-code precedence, routes_live.py
  HARDWARE_REQUIRED vs MOCK_MODE_CONFLICT, doctor/checks.py 7/7 localized fallbacks +
  Standby copy, doctor/conflicts.py humanized RU summaries with English details.
- UX-006: Live-verified catalog integrity (nexus_fh5_dsx_104 & josealissonbr_dualsenseat
  removed + deprecated, ragnarok179_haptics_bridge -> beamng_drive manual_exec,
  adudumax_gamepad_assist -> assetto_corsa, evaluate_mod_suggestion() strict filter,
  scripthookvdotnet-nightly + SHA-256, pruned rdr2/gta5_legacy loaders,
  cyberpunk_2077 <-> awalol_ds5dongle, osyka_inputnext_fallout4 v0.4.0, >=13 pinned SHA-256,
  Pro Mod Hub Recommended facet + badges + RDR2_PRESET_IDS, buyers_guide & features_ui sync).
"""

from __future__ import annotations

import asyncio
import inspect
import json
import pathlib
import re
import shutil
from typing import Any, cast

import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge import _cli_runtime
from dualsense_bridge.audio.wasapi_com import AudioEndpointRoutingInfo, AudioRoutingSnapshot
from dualsense_bridge.core._runtime._auto_chains import AutoAutomationChains
from dualsense_bridge.core._runtime._fw2_runtime import Fw2RuntimeCoordinator
from dualsense_bridge.core.catalog_sync import _DEPRECATED_SYNCED_MOD_IDS
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GAME_CATALOG
from dualsense_bridge.core.health_bench import ControllerHealthBench
from dualsense_bridge.core.win32_tray import TrayCallbacks
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.doctor import checks as doc_checks
from dualsense_bridge.doctor import conflicts as doc_conflicts
from dualsense_bridge.doctor.conflicts import (
    audit_audio_default_hijack,
    audit_dualsense_haptics_health,
    audit_steam_input_conflicts,
)
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.protocol.reports import DS5DongleSnapshot, InputState
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import routes_features, routes_ops
from dualsense_bridge.web import server as web_server
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


async def _run_node_async(script: str) -> dict[str, Any]:
    node_exe = shutil.which("node")
    assert node_exe is not None, "node executable is required"
    proc = await asyncio.create_subprocess_exec(
        node_exe,
        "-e",
        script,
        cwd=str(REPO_ROOT),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=25)
    stdout = out_b.decode("utf-8", errors="replace")
    stderr = err_b.decode("utf-8", errors="replace")
    assert proc.returncode == 0, (
        f"Node script failed (rc={proc.returncode}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    )
    lines = [ln for ln in stdout.strip().splitlines() if ln.strip()]
    assert lines, "Node script produced no JSON output"
    return cast(dict[str, Any], json.loads(lines[-1]))


def _run_node(script: str) -> dict[str, Any]:
    return asyncio.run(_run_node_async(script))


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    h = hex_color.strip().lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    def _lum(rgb: tuple[int, int, int]) -> float:
        vals = []
        for ch in rgb:
            c = ch / 255.0
            vals.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
        return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]

    l1, l2 = _lum(fg), _lum(bg)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


_DOM_SHIM = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function createDomEnv(opts = {}) {
  const byId = new Map();
  const winLs = new Map();
  const docLs = new Map();
  const timers = [];
  let nextTimerId = 1;

  function mkClassList(el) {
    const set = new Set();
    return {
      add(...cs) { cs.forEach((c) => c && set.add(c)); el._syncClass(); },
      remove(...cs) { cs.forEach((c) => set.delete(c)); el._syncClass(); },
      toggle(c, force) {
        if (force === undefined) {
          if (set.has(c)) { set.delete(c); el._syncClass(); return false; }
          set.add(c); el._syncClass(); return true;
        }
        if (force) set.add(c); else set.delete(c);
        el._syncClass();
        return Boolean(force);
      },
      contains(c) { return set.has(c); },
      _setFromString(s) {
        set.clear();
        String(s || "").split(/\s+/).filter(Boolean).forEach((c) => set.add(c));
      },
      _toString() { return [...set].join(" "); },
    };
  }

  function mkNode(tag, id = "") {
    const attrs = new Map();
    const listeners = new Map();
    const el = {
      nodeType: 1,
      tagName: String(tag || "div").toUpperCase(),
      children: [],
      parentNode: null,
      parentElement: null,
      _text: "",
      value: "",
      checked: false,
      disabled: false,
      open: false,
      hidden: false,
      isConnected: true,
      offsetParent: {},
      dataset: {},
      tabIndex: 0,
      files: [],
      options: [],
      _attrs: attrs,
      _listeners: listeners,
      _focused: false,
      _clicked: 0,
      get id() { return attrs.get("id") || ""; },
      set id(v) {
        const prev = attrs.get("id");
        if (prev && byId.get(prev) === el) byId.delete(prev);
        if (v) { attrs.set("id", String(v)); byId.set(String(v), el); }
        else attrs.delete("id");
      },
      get className() { return el.classList._toString(); },
      set className(v) { el.classList._setFromString(v);
        attrs.set("class", el.classList._toString()); },
      _syncClass() { attrs.set("class", el.classList._toString()); },
      get textContent() {
        if (el.children.length === 0) return el._text;
        return el.children.map((c) => c.textContent || "").join("");
      },
      set textContent(v) { el._text = String(v ?? ""); el.children = []; },
      get firstChild() { return el.children[0] || null; },
      appendChild(child) {
        if (!child) return child;
        if (child.parentNode) child.parentNode.removeChild(child);
        child.parentNode = el;
        child.parentElement = el;
        el.children.push(child);
        if (child.tagName === "OPTION") el.options.push(child);
        return child;
      },
      append(...nodes) { nodes.forEach((n) => el.appendChild(typeof n === "string" ? { nodeType: 3,
        textContent: n } : n)); },
      prepend(...nodes) {
        const items = nodes.map((n) => (typeof n === "string" ? { nodeType: 3,
          textContent: n } : n));
        items.reverse().forEach((child) => {
          if (!child) return;
          if (child.parentNode) child.parentNode.removeChild(child);
          child.parentNode = el;
          child.parentElement = el;
          el.children.unshift(child);
        });
      },
      insertBefore(child, ref) {
        if (!child) return child;
        if (child.parentNode) child.parentNode.removeChild(child);
        const idx = ref ? el.children.indexOf(ref) : -1;
        child.parentNode = el;
        child.parentElement = el;
        if (idx >= 0) el.children.splice(idx, 0, child);
        else el.children.push(child);
        return child;
      },
      before(...nodes) {
        if (!el.parentNode) return;
        nodes.forEach((n) => el.parentNode.insertBefore(typeof n === "string" ? { nodeType: 3,
          textContent: n } : n, el));
      },
      removeChild(child) {
        const idx = el.children.indexOf(child);
        if (idx >= 0) {
          el.children.splice(idx, 1);
          child.parentNode = null;
          child.parentElement = null;
        }
        return child;
      },
      remove() { if (el.parentNode) el.parentNode.removeChild(el); el.isConnected = false; },
      replaceWith(other) {
        if (el.parentNode) { el.parentNode.insertBefore(other, el); el.parentNode.removeChild(el); }
        el.isConnected = false;
      },
      replaceChildren(...nodes) {
        el.children.forEach((c) => { c.parentNode = null; c.parentElement = null; });
        el.children = [];
        el.options = [];
        el._text = "";
        nodes.forEach((n) => el.appendChild(typeof n === "string" ? { nodeType: 3,
          textContent: n } : n));
      },
      setAttribute(k, v) {
        const sk = String(k), sv = String(v);
        if (sk === "id") { el.id = sv; return; }
        if (sk === "class") { el.className = sv; return; }
        if (sk === "open") { el.open = true; }
        if (sk.startsWith("data-")) {
          const camel = sk.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
          el.dataset[camel] = sv;
        }
        attrs.set(sk, sv);
      },
      getAttribute(k) {
        if (k === "class") return el.className;
        if (k === "id") return el.id || null;
        return attrs.has(k) ? attrs.get(k) : null;
      },
      hasAttribute(k) { return k === "open" ? Boolean(el.open || attrs.has("open")) : attrs.has(k);
        },
      removeAttribute(k) {
        if (k === "open") el.open = false;
        if (String(k).startsWith("data-")) {
          const camel = String(k).slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
          delete el.dataset[camel];
        }
        attrs.delete(k);
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const arr = listeners.get(type);
        if (!arr) return;
        const idx = arr.indexOf(fn);
        if (idx >= 0) arr.splice(idx, 1);
      },
      dispatch(type, extra = {}) {
        const ev = {
          type,
          target: el,
          currentTarget: el,
          defaultPrevented: false,
          preventDefault() { this.defaultPrevented = true; },
          stopPropagation() {},
          ...extra,
        };
        const arr = [...(listeners.get(type) || [])];
        for (const fn of arr) fn(ev);
        const docArr = [...(docLs.get(type) || [])];
        for (const fn of docArr) fn(ev);
        return ev;
      },
      click() { el._clicked += 1; return el.dispatch("click"); },
      focus() { doc.activeElement = el; el._focused = true; },
      blur() { if (doc.activeElement === el) doc.activeElement = null; el.dispatch("blur"); },
      showModal() { el.open = true; },
      close() { el.open = false; el.dispatch("close"); },
      scrollIntoView() {},
      getBoundingClientRect() { return { width: 100, height: 32, top: 0, left: 0, right: 100,
        bottom: 32 }; },
      getContext() {
        return {
          clearRect() {}, fillRect() {}, strokeRect() {}, beginPath() {}, moveTo() {}, lineTo() {},
          stroke() {}, fill() {}, arc() {}, fillText() {}, setLineDash() {}, save() {},
            restore() {},
          setTransform() {}, createLinearGradient() { return { addColorStop() {} }; },
          measureText(t) { return { width: String(t || "").length * 7 }; },
          fillStyle: "", strokeStyle: "", lineWidth: 1, font: "", textAlign: "left",
        };
      },
      matches(sel) {
        if (!sel) return false;
        return sel.split(",").some((part) => {
          const s = part.trim();
          if (!s) return false;
          if (s.startsWith("#")) return el.id === s.slice(1);
          if (s.startsWith(".")) return el.classList.contains(s.slice(1));
          const attrM = s.match(/^([a-z0-9_-]*)\[([a-z0-9_-]+)(?:=["']?([^"'\]]*)["']?)?\]$/i);
          if (attrM) {
            if (attrM[1] && el.tagName !== attrM[1].toUpperCase()) return false;
            const val = el.getAttribute(attrM[2]);
            if (attrM[3] !== undefined) return val === attrM[3];
            return val !== null;
          }
          return el.tagName === s.toUpperCase();
        });
      },
      closest(sel) {
        let cur = el;
        while (cur) {
          if (cur.matches && cur.matches(sel)) return cur;
          cur = cur.parentNode;
        }
        return null;
      },
      querySelectorAll(sel) {
        const out = [];
        function walk(node) {
          for (const ch of node.children || []) {
            if (ch.nodeType === 1) {
              if (ch.matches && ch.matches(sel)) out.push(ch);
              walk(ch);
            }
          }
        }
        walk(el);
        return out;
      },
      querySelector(sel) { return el.querySelectorAll(sel)[0] || null; },
    };
    el.classList = mkClassList(el);
    if (id) el.id = id;
    return el;
  }

  const docEl = mkNode("html");
  const body = mkNode("body");
  docEl.appendChild(body);
  const doc = {
    documentElement: docEl,
    body,
    readyState: opts.readyState || "complete",
    activeElement: null,
    hidden: false,
    visibilityState: "visible",
    hasFocus: () => true,
    getElementById: (id) => byId.get(id) || null,
    createElement: (t) => mkNode(t),
    createElementNS: (_ns, t) => mkNode(t),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t ?? "") }),
    querySelectorAll: (sel) => docEl.querySelectorAll(sel),
    querySelector: (sel) => docEl.querySelector(sel),
    addEventListener: (t, fn) => { if (!docLs.has(t)) docLs.set(t, []); docLs.get(t).push(fn); },
    removeEventListener: (t, fn) => {
      const arr = docLs.get(t);
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx >= 0) arr.splice(idx, 1);
    },
    dispatch: (type, extra = {}) => {
      const ev = { type, target: doc, preventDefault() {}, stopPropagation() {}, ...extra };
      for (const fn of [...(docLs.get(type) || [])]) fn(ev);
      return ev;
    },
  };

  const storage = new Map();
  const win = {
    document: doc,
    location: {
      origin: "http://127.0.0.1:8765",
      protocol: "http:",
      host: "127.0.0.1:8765",
      pathname: "/",
      search: opts.search || "",
      hash: opts.hash || "",
      href: "http://127.0.0.1:8765/" + (opts.search || "") + (opts.hash || ""),
    },
    history: {
      replaceState(_s, _t, url) {
        const s = String(url || "");
        const hIdx = s.indexOf("#");
        win.location.hash = hIdx >= 0 ? s.slice(hIdx) : "";
      },
    },
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    navigator: { clipboard: { writeText: async () => {}, readText: async () => "" } },
    matchMedia: (q) => ({ matches: false, media: q, addEventListener() {} }),
    addEventListener: (t, fn) => { if (!winLs.has(t)) winLs.set(t, []); winLs.get(t).push(fn); },
    removeEventListener: (t, fn) => {
      const arr = winLs.get(t);
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx >= 0) arr.splice(idx, 1);
    },
    dispatch(type, extra = {}) {
      const ev = { type, ...extra };
      for (const fn of [...(winLs.get(type) || [])]) fn(ev);
      return ev;
    },
    dispatchEvent(ev) {
      if (!ev || !ev.type) return false;
      for (const fn of [...(winLs.get(ev.type) || [])]) fn(ev);
      return true;
    },
    CustomEvent: class CustomEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
      }
    },
    setTimeout(fn, ms) {
      const id = nextTimerId++;
      timers.push({ id, fn, ms, cleared: false, interval: false });
      return id;
    },
    clearTimeout(id) {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    setInterval(fn, ms) {
      const id = nextTimerId++;
      timers.push({ id, fn, ms, cleared: false, interval: true });
      return id;
    },
    clearInterval(id) {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    },
    requestAnimationFrame(fn) { return win.setTimeout(fn, 16); },
    cancelAnimationFrame(id) { win.clearTimeout(id); },
    console,
    URL,
    URLSearchParams,
    Set,
    Map,
    Promise,
    Date,
    performance: { now: () => Date.now() },
    Math,
    JSON,
    Number,
    String,
    Boolean,
    Array,
    Object,
    RegExp,
    Error,
    TypeError,
    encodeURIComponent,
    decodeURIComponent,
    isFinite,
    parseInt,
    parseFloat,
  };
  win.window = win;
  win.globalThis = win;

  function loadScript(relPath) {
    const src = fs.readFileSync(relPath, "utf8");
    vm.runInNewContext(src, win, { filename: relPath });
  }

  return { win, doc, docEl, body, byId, mkNode, timers, storage, loadScript };
}
"""


# ---------------------------------------------------------------------------
# UX-001: Responsive / 320px / 200% DPI / /overlay RU / WHCM / Focus / #recipe
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ux001_css_whcm_responsive_overlay_focus_and_pro_recipe() -> None:
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    easy_css = (STATIC_DIR / "easy_theme.css").read_text(encoding="utf-8")
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")

    # (4) Fixed forced-colors selectors in easy_theme.css
    assert "#easy-ds-svg #easy-svg-touch-0" in easy_css
    assert "#easy-ds-svg #easy-svg-touch-1" in easy_css
    assert "#easy-ds-svg .led-on" in easy_css
    assert "#easy-ds-svg .mute-on" in easy_css
    assert "#easy-ds-svg #svg-touch-1" not in easy_css

    # (1) & (2) Responsive wrapping for 320px narrow viewport & 200% DPI (960px) 9 Pro tabs
    assert "@media (max-width: 980px)" in styles_css or "@media (max-width: 1180px)" in styles_css
    assert "@media (max-width: 480px)" in styles_css or "@media (max-width: 420px)" in styles_css
    assert "flex-wrap: wrap;" in styles_css
    # (3) /overlay bar/strip must NOT hardcode min-width: 520px without responsive fluid bound
    bar_block = re.search(
        r'html\[data-ov-layout="bar"\] \.hud-shell,'
        r'\s*html\[data-ov-layout="strip"\] \.hud-shell\s*\{([^}]*)\}',
        overlay_css,
    )
    assert bar_block is not None
    assert "min-width: 520px" not in bar_block.group(1)

    # Node VM behavioral checks for (3) overlay RU localization, (5) drawer focus return, (6) Pro
    # #recipe=
    res = _run_node(
        _DOM_SHIM
        + r"""
// (A) Verify overlay.js localizes source/mode labels in lang=ru (no raw MANUAL_LAB: easy:eco)
const ovEnv = createDomEnv({ search: "?lang=ru&layout=strip" });
const ovIds = [
  "hud-root", "ov-dot", "ov-game", "ov-conn", "ov-profile", "ov-source", "ov-batt",
  "ov-l2-val", "ov-l2-bar", "ov-r2-val", "ov-r2-bar", "ov-trig-fb",
  "ov-trig-canvas", "ov-sec-haptics", "ov-hap-val", "ov-hap-bar",
  "ov-sec-gyro", "ov-gyro-canvas", "ov-lb-bar",
];
ovIds.forEach((id) => ovEnv.body.appendChild(ovEnv.mkNode(id.includes("canvas") ? "canvas" : "div",
  id)));
class FakeWS {
  constructor(url) {
    this.url = url;
    this.readyState = 1;
    FakeWS.instances.push(this);
  }
  close() { this.readyState = 3; }
}
FakeWS.OPEN = 1;
FakeWS.CONNECTING = 0;
FakeWS.instances = [];
ovEnv.win.WebSocket = FakeWS;
ovEnv.win.fetch = async () => ({ ok: true, json: async () => ({ ok: true, data: {} }) });
ovEnv.loadScript("src/dualsense_bridge/web/static/overlay.js");
assert.ok(FakeWS.instances.length >= 1, "overlay WS should open");
const ws = FakeWS.instances[0];
ws.onopen && ws.onopen();
ws.onmessage && ws.onmessage({
  data: JSON.stringify({
    type: "telemetry",
    data: {
      connected: true,
      is_mock: false,
      connection_mode: "usb",
      input: { l2: 120, r2: 200, battery_percent: 85, charging: false },
      output: { led_r: 0, led_g: 120, led_b: 255, l2_trigger: { mode: "weapon" },
        r2_trigger: { mode: "feedback" } },
      arbitration: { active_source: "MANUAL_LAB", label: "easy:eco",
        active_game_title: "Cyberpunk 2077" },
      audio: { live_running: true, vcm_rms: 0.42 },
    },
  }),
});
const srcTxt = ovEnv.byId.get("ov-profile").textContent;
assert.ok(srcTxt.length > 0, "ov-profile must render localized source/mode");
assert.ok(!srcTxt.includes("MANUAL_LAB"), "Raw MANUAL_LAB leaked in lang=ru: " + srcTxt);
assert.ok(!srcTxt.includes("easy:eco"), "Raw easy:eco leaked in lang=ru: " + srcTxt);

// (B) Verify easy_ui.js drawer close restores focus + #recipe=DSB1:... works in Pro mode
const uiEnv = createDomEnv({ search: "?mode=pro", hash: "#recipe=DSB1:eJxTESTRECIPE" });
const topbar = uiEnv.mkNode("header");
topbar.className = "topbar";
const appRoot = uiEnv.mkNode("div", "app-root");
const mainWrap = uiEnv.mkNode("main");
mainWrap.className = "layout";
uiEnv.body.appendChild(topbar);
uiEnv.body.appendChild(appRoot);
uiEnv.body.appendChild(mainWrap);
["topbar-actions", "btn-open-mock-modal", "pill-conn", "pill-ws", "recipe-code-input",
  "banner-alert", "banner-alert-text"].forEach(
  (id) => uiEnv.body.appendChild(uiEnv.mkNode(id === "recipe-code-input" ? "input" : "div", id))
);
uiEnv.docEl.setAttribute("data-ui-mode", "pro");
uiEnv.docEl.setAttribute("data-theme", "dark");
uiEnv.win.DSB = {
  setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
  setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
  setClass: (n, c) => { if (n) n.className = c; },
  showAlert: () => {},
  apiJson: async () => ({ ok: true, easy: { preset: "auto", trigger_strength_pct: 100,
    haptics_strength_pct: 100 }, conflicts: { items: [] }, dongle: { connection_kind: "none" } }),
  safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
  getLastSnapshot: () => ({ connected: false, is_mock: false, arbitration: {} }),
};
uiEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
uiEnv.loadScript("src/dualsense_bridge/web/static/dualsense_svg.js");
uiEnv.loadScript("src/dualsense_bridge/web/static/easy_ui.js");

const hashBanner = uiEnv.byId.get("easy-hash-recipe-banner");
assert.ok(hashBanner, "Hash recipe banner must exist");
assert.ok(!hashBanner.classList.contains("hidden"),
  "Hash recipe banner must be visible in Pro mode");
const easyRoot = uiEnv.byId.get("easy-root");
assert.ok(
  hashBanner.parentNode !== easyRoot,
  "Hash recipe banner must live outside #easy-root so display:none in Pro mode does not hide it"
);

// Drawer focus return (WCAG 2.2 SC 2.4.3)
uiEnv.win.DSB_EASY.setMode("simple");
const helpBtn = uiEnv.byId.get("easy-btn-help");
const helpDrawer = uiEnv.byId.get("easy-help-drawer");
helpBtn.click();
assert.ok(!helpDrawer.classList.contains("hidden"), "Help drawer should open");
const helpClose = uiEnv.byId.get("easy-btn-help-close");
assert.ok(helpClose, "Help drawer must have close button");
helpClose.click();
assert.ok(helpDrawer.classList.contains("hidden"), "Help drawer should close");
assert.strictEqual(uiEnv.doc.activeElement, helpBtn,
  "Focus must return to #easy-btn-help on close");

const confBtn = uiEnv.byId.get("easy-conflict-pill");
const confDrawer = uiEnv.byId.get("easy-conflict-drawer");
confBtn.click();
assert.ok(!confDrawer.classList.contains("hidden"), "Conflict drawer should open");
const confClose = uiEnv.byId.get("easy-btn-conflict-close");
assert.ok(confClose, "Conflict drawer must have close button");
confClose.click();
assert.strictEqual(uiEnv.doc.activeElement, confBtn,
  "Focus must return to #easy-conflict-pill on close");

console.log(JSON.stringify({ ok: true, srcTxt }));
"""
    )
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# BUG-069: Frontend async state races
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug069_frontend_async_races_and_guards() -> None:
    res = _run_node(
        _DOM_SHIM
        + r"""
// (1) Scoped dirtyControls cleared only after POST settles + (5) connected-gated SVG
const fxEnv = createDomEnv();
["inp-rumble-l", "inp-rumble-r", "hap-master-gain", "mic-hpf", "svg-host"].forEach(
  (id) => fxEnv.body.appendChild(fxEnv.mkNode(id.includes("host") ? "div" : "input", id))
);
["btn-apply-output", "btn-stop-rumble", "btn-clear-manual", "btn-hap-save", "btn-hap-burst",
  "btn-mic-speech", "btn-mic-noise"].forEach(
  (id) => fxEnv.body.appendChild(fxEnv.mkNode("button", id))
);
fxEnv.win.DSB = {
  setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
  setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
  setClass: (n, c) => { if (n) n.className = c; },
};
fxEnv.loadScript("src/dualsense_bridge/web/static/dualsense_svg.js");
if (fxEnv.win.DSB_SVG && typeof fxEnv.win.DSB_SVG.mount === "function") {
  fxEnv.win.DSB_SVG.mount(fxEnv.byId.get("svg-host"));
} else {
  fxEnv.body.appendChild(fxEnv.mkNode("g", "svg-btn-cro"));
}
fxEnv.loadScript("src/dualsense_bridge/web/static/visual_fx.js");

assert.strictEqual(typeof fxEnv.win.DSB.clearDirtyControls, "function",
  "DSB.clearDirtyControls must be exported");
const rumbleIn = fxEnv.byId.get("inp-rumble-l");
const micIn = fxEnv.byId.get("mic-hpf");
rumbleIn.value = "210";
rumbleIn.dispatch("input");
micIn.value = "42";
micIn.dispatch("input");
// Clicking btn-apply-output MUST NOT prematurely wipe dirty controls before POST settles
fxEnv.byId.get("btn-apply-output").click();
fxEnv.win.DSB_FX.render({
  connected: true,
  input: { buttons_0: 0x20, buttons_1: 0x01, l2: 0, r2: 0 },
  output: { motor_left: 5, motor_right: 0, l2_trigger: { mode: "off" },
    r2_trigger: { mode: "off" } },
  audio: { master_gain: 1.0, mic_dsp_config: { hpf_cutoff_hz: 80 } },
});
assert.strictEqual(rumbleIn.value, "210", "Output slider must stay dirty until POST settles");
assert.strictEqual(micIn.value, "42", "Mic slider must stay dirty across unrelated clicks");
// Clearing only "output" group leaves "mic" group dirty!
fxEnv.win.DSB.clearDirtyControls("output");
fxEnv.win.DSB_FX.render({
  connected: true,
  input: { buttons_0: 0x20, buttons_1: 0x01, l2: 0, r2: 0 },
  output: { motor_left: 5, motor_right: 0, l2_trigger: { mode: "off" },
    r2_trigger: { mode: "off" } },
  audio: { master_gain: 1.0, mic_dsp_config: { hpf_cutoff_hz: 80 } },
});
assert.strictEqual(rumbleIn.value, "5", "Output slider syncs after output group cleared");
assert.strictEqual(micIn.value, "42", "Mic slider stays dirty after output group cleared");
fxEnv.win.DSB.clearDirtyControls("mic");
fxEnv.win.DSB_FX.render({
  connected: true,
  input: { buttons_0: 0x20, buttons_1: 0x01, l2: 0, r2: 0 },
  output: { motor_left: 5, motor_right: 0, l2_trigger: { mode: "off" },
    r2_trigger: { mode: "off" } },
  audio: { master_gain: 1.0, mic_dsp_config: { hpf_cutoff_hz: 80 } },
});
assert.strictEqual(micIn.value, "80", "Mic slider syncs after mic group cleared");

// Disconnected snapshot must NOT light up SVG buttons from stale input
fxEnv.win.DSB_FX.render({
  connected: false,
  input: { buttons_0: 0xF0, buttons_1: 0xFF, l2: 200, r2: 200 },
  output: { motor_left: 200, motor_right: 200, l2_trigger: { mode: "off" },
    r2_trigger: { mode: "off" } },
  audio: {},
});
const crossBtn = fxEnv.byId.get("svg-btn-cro");
assert.ok(crossBtn && !crossBtn.classList.contains("btn-pressed"),
  "Disconnected snapshot must not re-light SVG buttons");

// (2) pro_lab_ui.js guardedPost + ADS editGen + Wiretap retry without advancing wtLastFetchedSeq
const proEnv = createDomEnv();
const dsxTab = proEnv.mkNode("div", "tab-dsx");
dsxTab.className = "tab-panel active";
proEnv.body.appendChild(dsxTab);
[
  "mp-slot-select", "mp-slot-name", "mp-slot-led", "mp-slot-trig-scale", "mp-slot-trig-scale-val",
  "mp-slot-save", "mp-slots-list", "mp-badge", "fw3-ads-enabled", "rt-badge",
  "wt-enabled", "wt-events-list", "wt-badge", "wt-clear", "wt-export",
  "pl-enabled", "pl-mode", "pl-pid", "pl-badge", "td-enabled", "td-l2-preset", "td-r2-preset",
    "td-badge",
].forEach((id) => proEnv.body.appendChild(proEnv.mkNode(id.includes("list")
  || id.includes("badge") ? "div" : (id.includes("select") || id.includes("mode")
  || id.includes("preset") ? "select" : "input"), id)));
let fakeNow = 10000;
proEnv.win.performance = { now: () => fakeNow };
const pendingResolvers = [];
let wtCallCount = 0;
let wtShouldFail = true;
proEnv.win.DSB = {
  setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
  setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
  setClass: (n, c) => { if (n) n.className = c; },
  showAlert: () => {},
  safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
  apiJson: (url, method = "GET", body = null) => {
    if (url.startsWith("/api/wiretap/events")) {
      wtCallCount += 1;
      if (wtShouldFail) return Promise.reject(new Error("HTTP 503"));
      return Promise.resolve({ events: [{ seq: 5, direction: "out", opcode: "0x02",
        summary: "ok" }] });
    }
    return new Promise((resolve, reject) => pendingResolvers.push({ url, method, body, resolve,
      reject }));
  },
};
proEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
proEnv.loadScript("src/dualsense_bridge/web/static/pro_lab_ui.js");

(async () => {
  const adsChk = proEnv.byId.get("fw3-ads-enabled");
  adsChk.checked = true;
  adsChk.dispatch("change");
  adsChk.checked = false;
  adsChk.dispatch("change");
  const adsReqs = pendingResolvers.filter((r) => r.url.includes("triggers/reactive"));
  assert.strictEqual(adsReqs.length, 2, "Two ADS requests should be in flight");
  // Resolve second (newer) first, then first (stale) later!
  adsReqs[1].resolve({ enabled: false });
  await Promise.resolve();
  adsReqs[0].resolve({ enabled: true });
  await Promise.resolve();
  assert.strictEqual(adsChk.checked, false, "Stale ADS response must NOT overwrite newer toggle");

  // Wiretap HTTP error must NOT advance wtLastFetchedSeq
  proEnv.win.DSB_PRO_LAB.update({ wiretap: { enabled: true, seq: 5, captured_count: 1 } });
  await new Promise((r) => setTimeout(r, 10));
  assert.strictEqual(wtCallCount, 1, "First wiretap fetch attempted");
  wtShouldFail = false;
  // Advance past cooldown and send same seq=5 -> MUST still retry because wtLastFetchedSeq was NOT
  // advanced!
  fakeNow += 10000;
  proEnv.win.DSB_PRO_LAB.update({ wiretap: { enabled: true, seq: 5, captured_count: 1 } });
  await new Promise((r) => setTimeout(r, 10));
  assert.strictEqual(wtCallCount, 2, "Wiretap must retry same seq after HTTP error");

  // (4) visual_widgets.js conditional steam_app_id & in-place renderYieldGamesList
  const vwEnv = createDomEnv();
  const vwCalls = [];
  vwEnv.body.appendChild(vwEnv.mkNode("div", "conn-yield-list"));
  vwEnv.win.DSB = {
    setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: () => {},
    safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
    apiJson: async (url, method, body) => { vwCalls.push({ url, method, body });
      return { ok: true, message_ru: "OK" }; },
  };
  vwEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
  vwEnv.loadScript("src/dualsense_bridge/web/static/visual_widgets.js");

  // Trigger non-steam doctor action when item happens to have steam_app_id
  const actBtn = vwEnv.win.DSB_WIDGETS.buildDoctorActionButton({
    code: "AUDIO_DEFAULT_HIJACK",
    details: { steam_app_id: 1174180 },
  });
  assert.ok(actBtn, "Action button must build for AUDIO_DEFAULT_HIJACK");
  await actBtn.click();
  await Promise.resolve();
  assert.strictEqual(vwCalls.length, 1);
  assert.strictEqual(vwCalls[0].body.action, "open_windows_sound");
  assert.strictEqual("steam_app_id" in vwCalls[0].body, false,
    "steam_app_id must NOT attach to non-steam actions");

  // renderYieldGamesList reconciles in-place (preserves checkbox node identity)
  vwEnv.win.DSB_WIDGETS.renderYieldGamesList(["rdr2", "gta5_legacy"], () => {});
  const host = vwEnv.byId.get("conn-yield-list");
  const firstChk = host.querySelector("input");
  assert.ok(firstChk);
  vwEnv.win.DSB_WIDGETS.renderYieldGamesList(["rdr2", "gta5_legacy"], () => {});
  assert.strictEqual(host.querySelector("input"), firstChk,
    "renderYieldGamesList must reconcile DOM rows in place");

  // (5) overlay.js pauses WS reconnect timer while hidden and resumes on visibilitychange
  const ovEnv = createDomEnv({ search: "?lang=en" });
  [
    "hud-root", "ov-dot", "ov-game", "ov-conn", "ov-source", "ov-batt",
    "ov-l2-val", "ov-l2-bar", "ov-r2-val", "ov-r2-bar", "ov-trig-fb",
    "ov-trig-canvas", "ov-sec-haptics", "ov-hap-val", "ov-hap-bar",
    "ov-sec-gyro", "ov-gyro-canvas", "ov-lb-bar",
  ].forEach((id) => ovEnv.body.appendChild(ovEnv.mkNode(id.includes("canvas") ? "canvas" : "div",
    id)));
  class TrackWS {
    constructor(url) { this.url = url; this.readyState = 1; TrackWS.list.push(this); }
    close() { this.readyState = 3; this.onclose && this.onclose(); }
  }
  TrackWS.OPEN = 1;
  TrackWS.CONNECTING = 0;
  TrackWS.list = [];
  ovEnv.win.WebSocket = TrackWS;
  ovEnv.win.fetch = async () => ({ ok: true, json: async () => ({ ok: true, data: {} }) });
  ovEnv.loadScript("src/dualsense_bridge/web/static/overlay.js");
  assert.strictEqual(TrackWS.list.length, 1);
  ovEnv.doc.hidden = true;
  ovEnv.doc.dispatch("visibilitychange");
  // Simulate WS drop while hidden -> no active reconnect timer should fire new WS while hidden
  TrackWS.list[0].onclose && TrackWS.list[0].onclose();
  const activeReconnectsWhileHidden = ovEnv.timers.filter((t) => !t.cleared && !t.interval
    && t.ms >= 1000);
  assert.strictEqual(activeReconnectsWhileHidden.length, 0,
    "Overlay WS must NOT schedule reconnect while hidden");
  // Becoming visible resumes WS connection immediately
  ovEnv.doc.hidden = false;
  ovEnv.doc.dispatch("visibilitychange");
  assert.strictEqual(TrackWS.list.length, 2, "Overlay WS must reconnect when visibility resumes");

  // (2)(3)(4) easy_ui.js: postEasyPreset monotonic editGen, detached couch click guard,
  // throttled demo sliders, and setMockModeUnified error surfacing
  const eEnv = createDomEnv();
  const eAlerts = [];
  const ePending = [];
  let mockPostCount = 0;
  let failMockMode = true;
  const eTop = eEnv.mkNode("header");
  eTop.className = "topbar";
  eEnv.body.appendChild(eTop);
  eEnv.body.appendChild(eEnv.mkNode("div", "app-root"));
  eEnv.body.appendChild(eEnv.mkNode("main"));
  ["topbar-actions", "btn-open-mock-modal", "pill-conn", "pill-ws", "banner-alert",
    "banner-alert-text"].forEach(
    (id) => eEnv.body.appendChild(eEnv.mkNode("div", id))
  );
  eEnv.docEl.setAttribute("data-ui-mode", "simple");
  eEnv.win.DSB = {
    setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: (msg, kind) => eAlerts.push({ msg, kind }),
    safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
    getLastSnapshot: () => ({ connected: false, is_mock: false, arbitration: {} }),
    apiJson: (url, method = "GET", body = null) => {
      if (url === "/api/easy/preset") {
        return new Promise((resolve, reject) => ePending.push({ body, resolve, reject }));
      }
      if (url === "/api/mock/input") {
        mockPostCount += 1;
        return Promise.resolve({ ok: true });
      }
      if (url === "/api/mock/mode") {
        if (failMockMode) return Promise.reject(new Error("Hardware connected"));
        return Promise.resolve({ ok: true });
      }
      return Promise.resolve({ ok: true, easy: { preset: "auto" }, conflicts: { items: [] },
        dongle: { connection_kind: "none" } });
    },
  };
  eEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
  eEnv.loadScript("src/dualsense_bridge/web/static/dualsense_svg.js");
  eEnv.loadScript("src/dualsense_bridge/web/static/easy_ui.js");

  // Overlapping postEasyPreset: stale first response must not overwrite second preset
  eEnv.byId.get("easy-tile-fps").click();
  eEnv.byId.get("easy-tile-race").click();
  assert.strictEqual(ePending.length, 2);
  ePending[1].resolve({ easy: { preset: "race", trigger_strength_pct: 100,
    haptics_strength_pct: 100 } });
  await Promise.resolve();
  ePending[0].resolve({ easy: { preset: "fps", trigger_strength_pct: 100,
    haptics_strength_pct: 100 } });
  await Promise.resolve();
  assert.strictEqual(eEnv.byId.get("easy-tile-race").getAttribute("aria-pressed"), "true",
    "Newer race preset must win over stale fps response");
  assert.strictEqual(eEnv.byId.get("easy-tile-fps").getAttribute("aria-pressed"), "false");

  // setMockModeUnified surfaces errors instead of swallowing them
  eEnv.byId.get("easy-btn-demo-mock").click();
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(eAlerts.some((a) => a.kind === "error"),
    "setMockModeUnified failure must surface an error alert");

  // Simple Demo slider bursts are throttled/coalesced (5 rapid inputs -> <= 1 POST immediately)
  eEnv.win.DSB_EASY.onSnapshot({
    connected: false, is_mock: true, explicit_mock: true,
    input: { l2: 0, r2: 0, buttons_0: 0, buttons_1: 0 }, output: {}, arbitration: {},
  });
  failMockMode = false;
  eEnv.byId.get("easy-btn-demo-mock").click();
  await new Promise((r) => setTimeout(r, 10));
  const demoL2 = eEnv.byId.get("easy-demo-l2");
  for (let v = 10; v <= 50; v += 10) {
    demoL2.value = String(v);
    demoL2.dispatch("input");
  }
  assert.ok(mockPostCount <= 1, "Rapid Demo slider input must be throttled, got " + mockPostCount);

  console.log(JSON.stringify({ ok: true }));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    )
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# UI-001: Simple Mode Hero Polish, Layout Alignment, Async Feedback & WS Sync
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ui001_simple_mode_polish_details_jargon_async_and_ws_sync() -> None:
    easy_css = (STATIC_DIR / "easy_theme.css").read_text(encoding="utf-8")
    easy_ui_src = (STATIC_DIR / "easy_ui.js").read_text(encoding="utf-8")
    easy_games_src = (STATIC_DIR / "easy_games_ui.js").read_text(encoding="utf-8")

    # (3) CSS alignment & @container feel-card 550px
    assert "@container feel-card (max-width: 550px)" in easy_css
    assert "align-items: flex-start;" in easy_css or "align-self: flex-start;" in easy_css

    # (4) safeButtonAction used across easy_ui.js and easy_games_ui.js
    assert "safeButtonAction" in easy_ui_src and "safeButtonAction" in easy_games_src
    safe_calls = len(
        re.findall(r"(?:safeButtonAction|safeBtn)\s*\(", easy_ui_src + "\n" + easy_games_src)
    )
    assert safe_calls >= 15, (
        f"Expected safeButtonAction coverage across Simple buttons, found {safe_calls}"
    )

    # (2) Plain RU in default Simple copy (no S0/S6/S7 or *-<ID>-*.zip or Direct-HID in Simple copy)
    assert "(S0)" not in easy_ui_src and "(S6)" not in easy_ui_src and "(S7)" not in easy_ui_src
    assert "*-<ID>-*.zip" not in easy_games_src
    assert "Direct-HID" not in easy_games_src

    res = _run_node(
        _DOM_SHIM
        + r"""
const env = createDomEnv();
const alerts = [];
env.body.appendChild(env.mkNode("div", "app-root"));
env.body.appendChild(env.mkNode("main"));
["topbar-actions", "btn-open-mock-modal", "pill-conn", "pill-ws", "banner-alert",
  "banner-alert-text"].forEach(
  (id) => env.body.appendChild(env.mkNode("div", id))
);
env.docEl.setAttribute("data-ui-mode", "simple");
let statusDongle = { connection_kind: "none", pico_bootsel_detected: false,
  pico_usb_detected: false };
let gamesSmartShouldFail = true;
env.win.DSB = {
  setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
  setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
  setClass: (n, c) => { if (n) n.className = c; },
  showAlert: (msg, kind) => alerts.push({ msg, kind }),
  safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
  getLastSnapshot: () => ({ connected: false, is_mock: false, arbitration: {} }),
  apiJson: async (url) => {
    if (url.startsWith("/api/easy/status")) {
      return { easy: { preset: "auto" }, conflicts: { items: [] }, dongle: statusDongle };
    }
    if (url === "/api/easy/games/smart") {
      if (gamesSmartShouldFail) throw new Error("HTTP 500");
      return { games: [], scan_dirs: [], autostart: false };
    }
    if (url === "/api/mods/health") return { items: [] };
    if (url === "/api/mods/catalog") return { mods: [] };
    return { ok: true };
  },
};
env.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
env.loadScript("src/dualsense_bridge/web/static/dualsense_svg.js");
env.loadScript("src/dualsense_bridge/web/static/easy_games_ui.js");
env.loadScript("src/dualsense_bridge/web/static/easy_ui.js");

(async () => {
  // (1) #easy-dongle-card is <details>, collapsed on none/usb/bt, auto-open on Pico/DS5Dongle
  const dongleCard = env.byId.get("easy-dongle-card");
  assert.ok(dongleCard, "#easy-dongle-card must exist");
  assert.strictEqual(dongleCard.tagName, "DETAILS",
    "#easy-dongle-card must be a <details> element");
  await env.win.DSB_EASY.refreshStatus();
  assert.strictEqual(dongleCard.getAttribute("data-dongle-state"), "none");
  assert.strictEqual(dongleCard.open, false, "Dongle <details> must collapse when state is none");

  statusDongle = { connection_kind: "pico_bootsel", pico_bootsel_detected: true,
    pico_usb_detected: true };
  await env.win.DSB_EASY.refreshStatus();
  assert.strictEqual(dongleCard.getAttribute("data-dongle-state"), "pico_bootsel");
  assert.strictEqual(dongleCard.open, true, "Dongle <details> must auto-open on pico_bootsel");

  statusDongle = { connection_kind: "bluetooth", pico_bootsel_detected: false,
    pico_usb_detected: false };
  await env.win.DSB_EASY.refreshStatus();
  assert.strictEqual(dongleCard.getAttribute("data-dongle-state"), "bluetooth");
  assert.strictEqual(dongleCard.open, false, "Dongle <details> must collapse on plain bluetooth");

  // (4) easy_games_ui.js refresh() surfaces HTTP 500 error instead of silent success
  const ok = await env.win.DSB_EASY_GAMES.refresh();
  assert.strictEqual(ok, false, "refresh() must return false on HTTP 500");
  assert.ok(alerts.some((a) => a.kind === "error"),
    "HTTP 500 from /api/easy/games/smart must alert error");

  // (5) DSB_EASY.onSnapshot syncs snap.easy, r2_deferred inline notice, and playground_active
  // aria-pressed
  env.win.DSB_EASY.onSnapshot({
    connected: true,
    is_mock: false,
    connection_mode: "usb",
    input: { l2: 0, r2: 0, buttons_0: 0, buttons_1: 0 },
    output: { l2_trigger: { mode: "off" }, r2_trigger: { mode: "off" } },
    arbitration: {},
    easy: {
      preset: "story",
      trigger_strength_pct: 80,
      haptics_strength_pct: 70,
      r2_deferred: true,
      playground_active: "weapon",
    },
  });
  assert.strictEqual(env.byId.get("easy-tile-story").getAttribute("aria-pressed"), "true",
    "onSnapshot must sync snap.easy preset");
  assert.strictEqual(env.byId.get("easy-pg-weapon").getAttribute("aria-pressed"), "true",
    "onSnapshot must sync playground_active aria-pressed");
  const r2Notice = env.byId.get("easy-r2-deferred-notice");
  assert.ok(r2Notice && !r2Notice.classList.contains("hidden"),
    "r2_deferred inline notice must appear when snap.easy.r2_deferred is true");

  console.log(JSON.stringify({ ok: true }));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    )
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# UI-002: OBS Overlay Overflow/Contrast, Pro .form-grid, Sticky Guard, @layer
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ui002_overlay_contrast_pro_grid_sticky_subtitle_and_layer_fixes() -> None:
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    easy_css = (STATIC_DIR / "easy_theme.css").read_text(encoding="utf-8")
    easy_ui_js = (STATIC_DIR / "easy_ui.js").read_text(encoding="utf-8")
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    # (1) overlay.css: #ov-trig-fb hidden in bar/strip, compact canvas height: auto,
    # light opacity=0 .hud-head frosted plate & >=0.90 .hud-section, glass --ov-rose >= 4.5:1
    assert 'html[data-ov-layout="bar"] #ov-trig-fb' in overlay_css
    assert 'html[data-ov-layout="strip"] #ov-trig-fb' in overlay_css
    compact_canvas = re.search(
        r'html\[data-ov-layout="compact"\] \.ov-canvas,\s*body\.compact \.ov-canvas\s*\{([^}]*)\}',
        overlay_css,
    )
    assert compact_canvas is not None
    assert "height: auto;" in compact_canvas.group(1)
    assert 'html[data-ov-theme="light"][data-ov-opacity="0"] .hud-head' in overlay_css
    light_op0_sec = re.search(
        r'html\[data-ov-theme="light"\]\[data-ov-opacity="0"\] \.hud-section\s*\{([^}]*)\}',
        overlay_css,
    )
    assert light_op0_sec is not None
    alpha_m = re.search(r"rgba\([^,]+,[^,]+,[^,]+,\s*([0-9.]+)\)", light_op0_sec.group(1))
    assert alpha_m is not None and float(alpha_m.group(1)) >= 0.90

    glass_block = re.search(r'html\[data-ov-theme="glass"\]\s*\{([^}]*)\}', overlay_css)
    assert glass_block is not None
    rose_m = re.search(r"--ov-rose:\s*(#[0-9a-fA-F]{6})", glass_block.group(1))
    assert rose_m is not None, "glass theme must define high-contrast --ov-rose"
    # Verify against dark glass panel background (#0f172a blended on dark/mid surface)
    assert _contrast_ratio(_hex_to_rgb(rose_m.group(1)), _hex_to_rgb("#1e293b")) >= 4.5

    # (2) styles.css: .form-grid min-width 245px & sticky card media guard
    assert (
        "minmax(min(100%, 245px), 1fr)" in styles_css
        or "minmax(min(245px, 100%), 1fr)" in styles_css
        or "minmax(245px, 1fr)" in styles_css
    )
    assert "@media (min-width: 1025px) and (min-height: 780px)" in styles_css
    assert "max-height: calc(100dvh - 5.25rem)" in styles_css

    # (3) index.html .subtitle <= 48 chars
    sub_m = re.search(r'<p class="subtitle">([^<]+)</p>', index_html)
    assert sub_m is not None
    plain_sub = sub_m.group(1).replace("&amp;", "&").strip()
    assert len(plain_sub) <= 48, f"Subtitle too long ({len(plain_sub)} chars): {plain_sub!r}"

    # (4) #pro-mock-exit-bar does NOT carry conflicting easy-demo-bar class;
    # :not(:disabled) on dark/light primary/danger; Light textarea.code-out border
    assert 'id: "pro-mock-exit-bar", className: "easy-demo-bar' not in easy_ui_js
    for theme in ("dark", "light"):
        for btn_cls in (".btn-primary", ".btn-danger"):
            sel = f'html[data-theme="{theme}"] {btn_cls}:not([data-state="done"]):not(:disabled)'
            assert sel in easy_css, f"Missing {sel}"
    assert 'html[data-theme="light"] textarea.code-out' in easy_css


# ---------------------------------------------------------------------------
# UX-003: Pre-Install Preview Dialog, Rollback Failed Alert & Confirm Guards
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ux003_mod_preview_rollback_failed_and_fail_closed_confirms() -> None:
    ui_polish_css = (STATIC_DIR / "ui_polish.css").read_text(encoding="utf-8")
    assert '[data-confirm-armed="true"]' in ui_polish_css

    res = _run_node(
        _DOM_SHIM
        + r"""
// (A) Fail-closed confirm fallback + armInlineConfirm Escape & blur disarm + showModInstallPreview
const vwEnv = createDomEnv();
const vwCalls = [];
const dlg = vwEnv.mkNode("dialog", "dsb-confirm-dialog");
["dsb-confirm-title", "dsb-confirm-body", "dsb-confirm-ok", "dsb-confirm-cancel"].forEach(
  (id) => dlg.appendChild(vwEnv.mkNode(id.includes("ok")
    || id.includes("cancel") ? "button" : "div", id))
);
vwEnv.body.appendChild(dlg);
vwEnv.win.DSB = {
  setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
  setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
  setClass: (n, c) => { if (n) n.className = c; },
  showAlert: () => {},
  apiJson: async (url, method = "GET", body = null) => {
    vwCalls.push({ url, method, body });
    if (url.startsWith("/api/mods/plan")) {
      return {
        mod_id: "oldkrab_rdr2_dualsense",
        ordered_steps: [
          { mod_id: "ultimate_asi_loader", name: "Ultimate ASI Loader", already_installed: false },
          { mod_id: "oldkrab_rdr2_dualsense", name: "RDR2 DualSense", already_installed: false },
        ],
        missing_dependencies: ["ultimate_asi_loader"],
        story_only: true,
      };
    }
    if (url === "/api/mods/preview") {
      return {
        mod_id: "oldkrab_rdr2_dualsense",
        target_label: "Red Dead Redemption 2",
        relative_files: ["dinput8.dll", "ds.asi"],
        overwrites_vanilla: ["dinput8.dll"],
        overlaps_mods: [{ mod_id: "other_mod", files: ["dinput8.dll"] }],
        directory_collisions: [],
      };
    }
    return { ok: true };
  },
};
vwEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
vwEnv.loadScript("src/dualsense_bridge/web/static/visual_widgets.js");

(async () => {
  // armInlineConfirm disarms on Escape & blur
  const armBtn = vwEnv.mkNode("button", "test-arm-btn");
  armBtn.textContent = "Откатить";
  vwEnv.body.appendChild(armBtn);
  let ran = 0;
  vwEnv.win.DSB_WIDGETS.armInlineConfirm(armBtn, "Точно?", async () => { ran += 1; });
  armBtn.click();
  assert.strictEqual(armBtn.getAttribute("data-confirm-armed"), "true");
  assert.strictEqual(ran, 0);
  armBtn.dispatch("keydown", { key: "Escape" });
  assert.strictEqual(armBtn.getAttribute("data-confirm-armed"), null, "Escape must disarm button");
  armBtn.click();
  assert.strictEqual(armBtn.getAttribute("data-confirm-armed"), "true");
  armBtn.dispatch("blur");
  assert.strictEqual(armBtn.getAttribute("data-confirm-armed"), null, "blur must disarm button");

  // Shared mod install preview calls /api/mods/plan & /api/mods/preview and renders details in
  // dialog
  assert.strictEqual(typeof vwEnv.win.DSB_WIDGETS.confirmModInstallWithPreview, "function");
  const prevPromise = vwEnv.win.DSB_WIDGETS.confirmModInstallWithPreview({
    modId: "oldkrab_rdr2_dualsense",
    modName: "RDR2 DualSense",
    gameId: "rdr2",
  });
  await new Promise((r) => setTimeout(r, 10));
  const bodyTxt = vwEnv.byId.get("dsb-confirm-body").textContent;
  assert.ok(vwCalls.some((c) => c.url.includes("/api/mods/plan")), "Must call GET /api/mods/plan");
  assert.ok(vwCalls.some((c) => c.url === "/api/mods/preview"), "Must call POST /api/mods/preview");
  assert.ok(bodyTxt.includes("Red Dead Redemption 2"), "Preview dialog must show target_label");
  assert.ok(bodyTxt.includes("Online") || bodyTxt.includes("сюжет"),
    "Preview dialog must show story_only Online warning");
  assert.ok(bodyTxt.includes("other_mod"), "Preview dialog must show overlaps");
  vwEnv.byId.get("dsb-confirm-cancel").click();
  assert.strictEqual(await prevPromise, false, "Canceling preview dialog returns false");

  // (B) easy_games_ui.js: rollback-game with res.failed[] shows persistent alert-error 'НЕ ЗАХОДИТЕ
  // В ONLINE'
  const egEnv = createDomEnv();
  const egAlerts = [];
  const egApiCalls = [];
  let confirmAnswers = [false, true];
  const egRoot = egEnv.mkNode("div", "easy-games-root");
  egEnv.body.appendChild(egRoot);
  egEnv.win.DSB = {
    setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: (msg, kind) => egAlerts.push({ msg, kind }),
    safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
    apiJson: async (url, method = "GET", body = null) => {
      egApiCalls.push({ url, method, body });
      if (url === "/api/easy/games/smart") {
        return {
          games: [{
            game_id: "rdr2", name: "Red Dead Redemption 2", steam_app_id: 1174180,
            preset_label: "Вестерн", mode_label: "Мод", installed_count: 1,
            mods: [{
              id: "oldkrab_rdr2_dualsense", name: "RDR2 DualSense", installed: true,
              story_only: true,
              tier: "tier1_auto", role: "triggers_haptics", recommended: true, version: "v1.4.0",
              health: { healthy: false, backup_intact: false, missing_files_count: 1 },
            }],
          }],
          scan_dirs: [{ id: "dir_1", label: "Games" }],
          autostart: false,
        };
      }
      if (url === "/api/mods/health") {
        return { items: [{ mod_id: "oldkrab_rdr2_dualsense", healthy: false, backup_intact: false,
          missing_files_count: 1 }] };
      }
      if (url === "/api/mods/catalog") return { mods: [] };
      if (url === "/api/mods/rollback-game") {
        return { game_id: "rdr2", rolled_back: [], failed: [{ mod_id: "oldkrab_rdr2_dualsense",
          error: "locked" }] };
      }
      return { ok: true };
    },
  };
  egEnv.win.DSB_WIDGETS = {
    confirmDialog: async () => (confirmAnswers.length ? confirmAnswers.shift() : false),
    confirmModInstallWithPreview: async () => true,
    armInlineConfirm: (btn, opts, fn) => {
      const cb = typeof fn === "function" ? fn : (opts
        && typeof opts.onConfirm === "function" ? opts.onConfirm : opts);
      btn.addEventListener("click", () => cb());
    },
  };
  egEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
  egEnv.loadScript("src/dualsense_bridge/web/static/easy_games_ui.js");
  egEnv.win.DSB_EASY_GAMES.mount(egRoot);
  await egEnv.win.DSB_EASY_GAMES.refresh();

  // Trigger rollback-game with non-empty failed[]
  const rbBtn = egRoot.querySelector("[data-rollback-game]");
  assert.ok(rbBtn, "Rollback-game button must exist");
  await rbBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  const onlineWarn = egRoot.querySelector(".alert-error");
  assert.ok(onlineWarn && onlineWarn.textContent.includes("НЕ ЗАХОДИТЕ В ONLINE"),
    "Must render persistent alert-error 'НЕ ЗАХОДИТЕ В ONLINE'");
  assert.ok(onlineWarn.textContent.includes("oldkrab_rdr2_dualsense"),
    "Alert must list failed mod_ids");

  // (C) power_deck_ui.js: #btn-eco-bt-disc mirrors Tray can_bt guard + confirmDialog
  const pdEnv = createDomEnv();
  const pdCalls = [];
  let pdConfirm = false;
  [
    "btn-eco-bt-disc", "eco-preset", "eco-mic-mute", "eco-idle-min", "eco-save", "eco-badge",
    "eco-dock-badge", "deck-chords", "deck-save", "deck-badge", "led-mode", "led-save", "led-badge",
    "dsu-host", "dsu-port", "dsu-start", "dsu-stop", "dsu-badge",
  ].forEach((id) => pdEnv.body.appendChild(pdEnv.mkNode(id.startsWith("btn-")
    || id.endsWith("-save") || id.endsWith("-start") || id.endsWith("-stop") ? "button" : "input",
    id)));
  pdEnv.win.DSB = {
    setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: () => {},
    safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
    apiJson: async (url, method, body) => { pdCalls.push({ url, method, body });
      return { ok: true }; },
  };
  pdEnv.win.DSB_WIDGETS = { confirmDialog: async () => pdConfirm };
  pdEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
  pdEnv.loadScript("src/dualsense_bridge/web/static/power_deck_ui.js");

  const btBtn = pdEnv.byId.get("btn-eco-bt-disc");
  pdEnv.win.DSB_POWER_DECK.update({ connected: true, is_mock: false, connection_mode: "usb",
    power_guardian: {} });
  assert.strictEqual(btBtn.disabled, true, "#btn-eco-bt-disc must be disabled on USB");
  pdEnv.win.DSB_POWER_DECK.update({ connected: true, is_mock: true, connection_mode: "bluetooth",
    power_guardian: {} });
  assert.strictEqual(btBtn.disabled, true, "#btn-eco-bt-disc must be disabled in Mock mode");
  pdEnv.win.DSB_POWER_DECK.update({ connected: true, is_mock: false, connection_mode: "bluetooth",
    power_guardian: {} });
  assert.strictEqual(btBtn.disabled, false, "#btn-eco-bt-disc enabled on real Bluetooth");
  await btBtn.click();
  assert.strictEqual(pdCalls.length, 0,
    "BT disconnect must abort when confirmDialog returns false");

  // (D) health_lab.js: #btn-health-reset requires confirmDialog when samples > 0
  const hlEnv = createDomEnv();
  const hlCalls = [];
  let hlConfirm = false;
  [
    "hl-host", "hl-grade-badge", "hl-polling-hz", "hl-jitter-ms", "hl-drift-l", "hl-drift-r",
    "hl-l2-span", "hl-r2-span", "hl-advice-list", "btn-health-reset", "hl-radar-canvas",
  ].forEach((id) => hlEnv.body.appendChild(hlEnv.mkNode(id.includes("canvas")
    ? "canvas" : (id.startsWith("btn-") ? "button" : "div"), id)));
  hlEnv.win.DSB = {
    setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: () => {},
    safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
    apiJson: async (url, method, body) => { hlCalls.push({ url, method, body });
      return { ok: true }; },
  };
  hlEnv.win.DSB_WIDGETS = { confirmDialog: async () => hlConfirm };
  hlEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
  hlEnv.loadScript("src/dualsense_bridge/web/static/health_lab.js");
  hlEnv.win.DSB_HEALTH.update({
    health_lab: {
      grade: "warn",
      advice: ["Почистите правый стик."],
      polling: { intervals: 120, hz: 250.0, jitter_ms: 1.2 },
      left_stick: { drift_pct: 1.0, circularity_error_pct: 2.0 },
      right_stick: { drift_pct: 9.5, circularity_error_pct: 4.0 },
      l2_span: { min: 0, max: 255 },
      r2_span: { min: 0, max: 255 },
    },
  });
  const resetBtn = hlEnv.byId.get("btn-health-reset");
  resetBtn.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(hlCalls.length, 0,
    "#btn-health-reset must not reset when confirmDialog returns false");
  hlConfirm = true;
  resetBtn.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(hlCalls.length, 1, "#btn-health-reset must call API after confirmation");

  console.log(JSON.stringify({ ok: true }));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    )
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# UX-004: Guided 1-Click Doctor Repairs, Live Dongle/Tray Context & Tray URLs
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-112")
@pytest.mark.unit
def test_ux004_guided_doctor_actions_live_dongle_and_tray_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # (1) Verify _auto_chains.py does NOT double-call check_special_k_padwave_conflicts
    # and forwards live ds5_dongle_snapshot into run_conflict_checks
    auto_src = inspect.getsource(AutoAutomationChains)
    assert "check_special_k_padwave_conflicts" not in auto_src, (
        "Duplicate check_special_k_padwave_conflicts() call must be removed from _auto_chains.py"
    )

    tx = MockDualSenseTransport()
    eng = DualSenseWorkbenchEngine(transport=tx)
    dongle_tel = DS5DongleSnapshot(
        detected=True,
        firmware_version="0.7.0",
        rssi_dbm=-85,
        lock_volume=True,
    )
    monkeypatch.setattr(eng._transport, "ds5_dongle_snapshot", dongle_tel, raising=False)
    captured_dongle: list[Any] = []
    orig_run_conflicts = doc_conflicts.run_conflict_checks

    def _spy_conflicts(*args: Any, **kwargs: Any) -> Any:
        captured_dongle.append(kwargs.get("dongle_telemetry"))
        return orig_run_conflicts(*args, **kwargs)

    monkeypatch.setattr(doc_conflicts, "run_conflict_checks", _spy_conflicts)
    chains = AutoAutomationChains(eng)
    chains.evaluate_debounced_conflicts(now=100.0, force=True)
    assert captured_dongle and captured_dongle[-1] == dongle_tel, (
        "AutoAutomationChains.evaluate_debounced_conflicts must pass live ds5_dongle_snapshot"
    )

    # (1b) Verify server.py, routes_features.py, routes_ops.py forward dongle_telemetry &
    # catalog_games
    for mod_name, fn_obj in (
        ("server", web_server),
        ("routes_features", routes_features),
        ("routes_ops", routes_ops),
    ):
        src = inspect.getsource(fn_obj)
        assert "dongle_telemetry=" in src, (
            f"{mod_name} must pass dongle_telemetry= to run_diagnostics"
        )
        assert "catalog_games=" in src, f"{mod_name} must pass catalog_games= to run_diagnostics"

    # (3) Verify Tray on_open_ui / on_open_pro URLs & immediate tray.update_state()
    opened_urls: list[str] = []
    tray_updates: list[int] = []
    notifications: list[tuple[str, str]] = []

    cli_src = inspect.getsource(_cli_runtime)
    assert "?mode=simple" in cli_src, "_cli_runtime must open Simple UI with ?mode=simple"
    assert "?mode=pro" in cli_src, "_cli_runtime must open Pro Lab with ?mode=pro"

    @allow_mock("WAIVER-112")
    async def _run_tray_checks() -> None:
        loop = asyncio.get_running_loop()
        stop_ev = asyncio.Event()
        bg: set[asyncio.Task[None]] = set()
        def _rec_notify(title: str, body: str, **_kw: Any) -> bool:
            notifications.append((title, body))
            return True

        cbs: TrayCallbacks = _cli_runtime.make_tray_callbacks(
            eng,
            "http://127.0.0.1:8765",
            stop_ev,
            loop,
            bg,
            open_url=opened_urls.append,
            on_state_changed=lambda: tray_updates.append(1),
            own_dsx_port=6969,
            catalog_games=GAME_CATALOG,
            notify=_rec_notify,
        )
        assert cbs.on_open_ui is not None and cbs.on_open_pro is not None
        assert cbs.on_toggle_pause is not None and cbs.on_copy_doctor_md is not None
        cbs.on_open_ui()
        cbs.on_open_pro()
        await asyncio.sleep(0.05)
        if bg:
            await asyncio.gather(*list(bg), return_exceptions=True)
        assert opened_urls == [
            "http://127.0.0.1:8765?mode=simple",
            "http://127.0.0.1:8765?mode=pro",
        ]
        # State-mutating tray action immediately pushes state update
        tray_updates.clear()
        cbs.on_toggle_pause()
        await asyncio.sleep(0.05)
        if bg:
            await asyncio.gather(*list(bg), return_exceptions=True)
        assert len(tray_updates) >= 1, "Tray action must push tray.update_state() immediately"

        # Doctor MD copy passes own_dsx_port/catalog_games/dongle_telemetry & notifies silently
        doc_kwargs: list[dict[str, Any]] = []
        import dualsense_bridge.core._runtime._win32_clipboard as clip_mod
        import dualsense_bridge.doctor as doc_pkg

        def _spy_diag(*args: Any, **kwargs: Any) -> Any:
            doc_kwargs.append(kwargs)
            return doc_checks.DiagnosticReport(
                os_build=22631, recommended_usbip_port=3241, items=()
            )

        monkeypatch.setattr(doc_pkg, "run_diagnostics", _spy_diag)
        monkeypatch.setattr(clip_mod, "copy_text_to_clipboard", lambda _txt: True)
        cbs.on_copy_doctor_md()
        await asyncio.sleep(0.05)
        if bg:
            await asyncio.gather(*list(bg), return_exceptions=True)
        assert doc_kwargs and doc_kwargs[-1].get("own_dsx_port") == 6969
        assert doc_kwargs[-1].get("dongle_telemetry") == dongle_tel
        assert doc_kwargs[-1].get("catalog_games") is not None
        assert len(notifications) >= 1, "Copy Doctor MD must emit silent tray notification"

    asyncio.run(_run_tray_checks())

    # (2) & (3b) Node VM checks: easy_ui.js 1-click /api/doctor/action, RU severity badges,
    # clickable ds5-0.8.awalol.eu.org, autostart repair button, DOCTOR_CODE_ACTIONS alignment,
    # and #pro/#simple hash fallback in theme_boot.js
    res = _run_node(
        _DOM_SHIM
        + r"""
// theme_boot.js #pro / #simple hash fallback
const tbPro = createDomEnv({ hash: "#pro" });
tbPro.storage.set("dsb_ui_mode", "simple");
tbPro.loadScript("src/dualsense_bridge/web/static/theme_boot.js");
assert.strictEqual(tbPro.docEl.getAttribute("data-ui-mode"), "pro",
  "theme_boot.js must honor #pro hash");

const tbSim = createDomEnv({ hash: "#simple" });
tbSim.storage.set("dsb_ui_mode", "pro");
tbSim.loadScript("src/dualsense_bridge/web/static/theme_boot.js");
assert.strictEqual(tbSim.docEl.getAttribute("data-ui-mode"), "simple",
  "theme_boot.js must honor #simple hash");

// visual_widgets.js DOCTOR_CODE_ACTIONS alignment
const vwEnv = createDomEnv();
const vwCalls = [];
vwEnv.win.DSB = {
  setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
  setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
  setClass: (n, c) => { if (n) n.className = c; },
  showAlert: () => {},
  safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
  apiJson: async (url, method, body) => { vwCalls.push({ url, method, body });
    return { ok: true, message_ru: "OK" }; },
};
vwEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
vwEnv.loadScript("src/dualsense_bridge/web/static/visual_widgets.js");

(async () => {
  const bBt = vwEnv.win.DSB_WIDGETS.buildDoctorActionButton({ code: "BLUETOOTH_RADIO",
    level: "warn" });
  const bHw = vwEnv.win.DSB_WIDGETS.buildDoctorActionButton({ code: "DUALSENSE_HARDWARE",
    level: "warn" });
  const bCh = vwEnv.win.DSB_WIDGETS.buildDoctorActionButton({
    code: "DUALSENSE_HAPTICS_ENDPOINT_HEALTH",
    level: "warn",
    details: { endpoints: [{ issues: ["channels_lt_4"] }] },
  });
  const bVol = vwEnv.win.DSB_WIDGETS.buildDoctorActionButton({
    code: "DUALSENSE_HAPTICS_ENDPOINT_HEALTH",
    level: "warn",
    details: { endpoints: [{ issues: ["muted"] }] },
  });
  assert.ok(bBt && bHw && bCh && bVol, "All aligned DOCTOR_CODE_ACTIONS buttons must build");
  await bBt.click();
  await bHw.click();
  await bCh.click();
  await bVol.click();
  assert.deepStrictEqual(
    vwCalls.map((c) => c.body.action),
    ["open_windows_bluetooth", "open_windows_sound", "open_windows_sound",
      "fix_dualsense_haptics_volume"]
  );

  // easy_ui.js renderConflicts() wires 1-click /api/doctor/action, RU severity badges,
  // clickable https://ds5-0.8.awalol.eu.org & autostart open_windows_startup button
  const eEnv = createDomEnv();
  const eCalls = [];
  const eTop = eEnv.mkNode("header");
  eTop.className = "topbar";
  eEnv.body.appendChild(eTop);
  eEnv.body.appendChild(eEnv.mkNode("div", "app-root"));
  eEnv.body.appendChild(eEnv.mkNode("main"));
  ["topbar-actions", "btn-open-mock-modal", "pill-conn", "pill-ws", "banner-alert",
    "banner-alert-text"].forEach(
    (id) => eEnv.body.appendChild(eEnv.mkNode("div", id))
  );
  eEnv.docEl.setAttribute("data-ui-mode", "simple");
  eEnv.win.DSB = {
    setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
    setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
    setClass: (n, c) => { if (n) n.className = c; },
    showAlert: () => {},
    safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
    getLastSnapshot: () => ({ connected: false, is_mock: false, arbitration: {} }),
    apiJson: async (url, method = "GET", body = null) => {
      eCalls.push({ url, method, body });
      if (url.startsWith("/api/easy/status")) {
        return {
          easy: { preset: "auto" },
          autostart_audit: { enabled: true, disabled_in_task_manager: true },
          dongle: { connection_kind: "none" },
          conflicts: {
            items: [
              { code: "AUDIO_DEFAULT_HIJACK", level: "warn", title: "Звук", summary: "Перехват" },
              { code: "DS5_DONGLE_READINESS", level: "error", title: "DS5Dongle",
                summary: "lock_volume" },
            ],
          },
        };
      }
      return { ok: true, message_ru: "Открыто" };
    },
  };
  eEnv.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
  eEnv.loadScript("src/dualsense_bridge/web/static/dualsense_svg.js");
  eEnv.loadScript("src/dualsense_bridge/web/static/visual_widgets.js");
  eEnv.loadScript("src/dualsense_bridge/web/static/easy_ui.js");

  await eEnv.win.DSB_EASY.refreshStatus();
  const listTxt = eEnv.byId.get("easy-conflict-list").textContent;
  assert.ok(listTxt.includes("ВНИМАНИЕ") && listTxt.includes("ОШИБКА"),
    "RU severity badges required, got: " + listTxt);
  assert.ok(!/\bWARN\b/.test(listTxt) && !/\bERROR\b/.test(listTxt),
    "Raw English WARN/ERROR must not appear");

  const awalolLink = eEnv.byId.get("easy-conflict-list").querySelector(
    'a[href="https://ds5-0.8.awalol.eu.org"]');
  assert.ok(awalolLink,
    "DS5_DONGLE_READINESS must include clickable https://ds5-0.8.awalol.eu.org link");

  const fixBtns = eEnv.byId.get("easy-conflict-list").querySelectorAll("button");
  assert.ok(fixBtns.length >= 1, "Conflict list must include 1-click repair button");
  await fixBtns[0].click();
  assert.ok(
    eCalls.some((c) => c.url === "/api/doctor/action" && c.body
      && c.body.action === "open_windows_sound"),
    "1-click repair button must POST /api/doctor/action"
  );

  // Autostart hint button calls open_windows_startup
  const autoHint = eEnv.byId.get("easy-autostart-hint");
  const autoBtn = autoHint && autoHint.querySelector("button");
  assert.ok(autoBtn, "disabled_in_task_manager hint must offer 1-click Startup repair button");
  await autoBtn.click();
  assert.ok(
    eCalls.some((c) => c.url === "/api/doctor/action" && c.body
      && c.body.action === "open_windows_startup"),
    "Autostart repair button must POST open_windows_startup"
  );

  console.log(JSON.stringify({ ok: true }));
})().catch((err) => { console.error(err); process.exit(1); });
"""
    )
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# UX-005: Health Lab Live Grade/Advice, RU Errors, HARDWARE_REQUIRED, Doctor Copy
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-112")
@pytest.mark.unit
def test_ux005_health_lab_grade_advice_ru_errors_and_doctor_copy(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
) -> None:
    # (1) Fw2RuntimeCoordinator.get_health_lab_summary() returns grade + scrubbed advice[]
    bench = ControllerHealthBench()
    t = 100.0
    ts = 1000
    for _ in range(70):
        t += 0.004
        ts += 12000  # 4 ms at 3 MHz (3000 ticks/ms)
        bench.record_sample(
            InputState(lx=128, ly=128, rx=165, ry=128, sensor_timestamp=ts),
            host_monotonic_s=t,
            connection_mode="usb",
        )
    eng_hl = DualSenseWorkbenchEngine(transport=MockDualSenseTransport())
    fw2: Fw2RuntimeCoordinator = eng_hl._fw2
    fw2._health_bench = bench
    summary = fw2.get_health_lab_summary(connection_mode="usb")
    assert "grade" in summary and summary["grade"] in ("excellent", "good", "warn", "degraded")
    assert isinstance(summary.get("advice"), list) and len(summary["advice"]) >= 1

    # (2) routes_live.py emits distinct HARDWARE_REQUIRED for usb_4ch in mock mode
    async def _check_live_err() -> None:
        eng = DualSenseWorkbenchEngine(transport=MockDualSenseTransport())
        app = web_server.create_web_app(eng)
        async with TestClient(TestServer(app)) as client:
            r_tok = await client.get("/api/state")
            tok_doc = await r_tok.json()
            tok = str((tok_doc.get("data") or {}).get("csrf_token") or "")
            origin = f"http://127.0.0.1:{client.port}"
            hdrs = {CSRF_TOKEN_HEADER: tok, "Origin": origin}
            r_usb = await client.post(
                "/api/audio/live/start", json={"sink_mode": "usb_4ch"}, headers=hdrs
            )
            assert r_usb.status == 400
            body = await r_usb.json()
            assert body["error_code"] == "HARDWARE_REQUIRED"

    asyncio.run(_check_live_err())

    # (3a) doctor/checks.py: 7/7 localized degraded fallbacks + Standby copy
    class _ExplodingProbe(doc_checks.SystemProbe):
        def get_os_build(self) -> int:
            return 22631

        def is_tcp_port_listening(self, port: int, host: str = "127.0.0.1") -> bool:
            raise RuntimeError("boom tcp")

        def query_service(self, name: str) -> Any:
            raise RuntimeError("boom svc")

        def has_active_bluetooth_radio(self) -> bool:
            raise RuntimeError("boom bt")

        def list_dualsense_hid(self) -> list[Any]:
            raise RuntimeError("boom hid")

        def list_audio_endpoints(self) -> list[Any]:
            raise RuntimeError("boom audio")

        def is_udp_port_available(self, port: int, host: str = "127.0.0.1") -> bool:
            raise RuntimeError("boom udp")

    def _boom_loopback(_b: int) -> Any:
        raise RuntimeError("boom loopback")

    monkeypatch.setattr(doc_checks, "_check_os_loopback", _boom_loopback)
    rep = doc_checks.run_diagnostics(probe=_ExplodingProbe())
    assert len(rep.items) == 7
    for item in rep.items:
        assert "Diagnostic check degraded" not in item.summary, f"English fallback in {item.code}"
        assert "Unverified" not in item.title, f"English title in {item.code}"
        assert item.recommendation and re.search(r"[А-Яа-яЁё]", item.recommendation), (
            f"Missing localized recommendation for {item.code}"
        )

    # DUALSENSE_HARDWARE Standby copy (no stale demo-mode copy)
    class _EmptyHwProbe(doc_checks.SystemProbe):
        def get_os_build(self) -> int:
            return 22631

        def is_tcp_port_listening(self, port: int, host: str = "127.0.0.1") -> bool:
            return False

        def query_service(self, name: str) -> Any:
            return None

        def has_active_bluetooth_radio(self) -> bool:
            return False

        def list_dualsense_hid(self) -> list[Any]:
            return []

        def list_audio_endpoints(self) -> list[Any]:
            return []

        def is_udp_port_available(self, port: int, host: str = "127.0.0.1") -> bool:
            return True

    hw_item = doc_checks._check_dualsense_hardware(_EmptyHwProbe())
    assert "Standby" in hw_item.summary or "ожидания" in hw_item.summary
    assert "демо-режиме" not in hw_item.summary

    # (3b) doctor/conflicts.py: humanized RU summaries while preserving English details
    ep_bad = AudioEndpointRoutingInfo(
        label="Wireless Controller",
        is_dualsense=True,
        channels=2,
        channel_mask=0x3,
        muted=True,
        volume_scalar=0.1,
    )
    ep_bad_mask = AudioEndpointRoutingInfo(
        label="Wireless Controller 4ch",
        is_dualsense=True,
        channels=4,
        channel_mask=0x3,
        muted=False,
        volume_scalar=1.0,
    )
    snap = AudioRoutingSnapshot(
        probe_available=True,
        default_render_console=ep_bad,
        default_capture_comms=ep_bad,
        dualsense_render_endpoints=(ep_bad, ep_bad_mask),
    )
    hi = audit_audio_default_hijack(snap)
    assert "render_console" not in hi.summary
    assert hi.details is not None
    assert hi.details["hijacked_roles"] == ["render_console", "capture_comms"]

    hp = audit_dualsense_haptics_health(snap)
    for raw_tok in ("channels_lt_4", "unexpected_channel_mask", "low_volume"):
        assert raw_tok not in hp.summary
    assert hp.details is not None
    raw_eps = hp.details["endpoints"]
    assert isinstance(raw_eps, list)
    raw_issues = {
        i for row in raw_eps if isinstance(row, dict) for i in cast(list[str], row["issues"])
    }
    assert raw_issues == {"channels_lt_4", "unexpected_channel_mask", "muted", "low_volume"}

    steam_dir = tmp_path / "Steam"
    (steam_dir / "config").mkdir(parents=True)
    (steam_dir / "config" / "config.vdf").write_text(
        '"InstallConfigStore" { "Software" { "Valve" { "Steam" {'
        ' "SteamController_PSSupport" "2" } } } }',
        encoding="utf-8",
    )
    st = audit_steam_input_conflicts(steam_dir, catalog_games=GAME_CATALOG)
    assert "enabled_all" not in st.summary
    assert st.details is not None and st.details["global_ps_support"] == "enabled_all"

    # Node VM checks for ru_errors.js & health_lab.js
    res = _run_node(
        _DOM_SHIM
        + r"""
const env = createDomEnv();
[
  "hl-host", "hl-grade-badge", "hl-polling-hz", "hl-jitter-ms", "hl-drift-l", "hl-drift-r",
  "hl-l2-span", "hl-r2-span", "hl-advice-list", "btn-health-reset", "hl-radar-canvas",
].forEach((id) => env.body.appendChild(env.mkNode(id.includes("canvas")
  ? "canvas" : (id.startsWith("btn-") ? "button" : "div"), id)));
env.win.DSB = {
  setText: (n, v) => { if (n) n.textContent = String(v ?? ""); },
  setAttr: (n, k, v) => { if (n) n.setAttribute(k, v); },
  setClass: (n, c) => { if (n) n.className = c; },
  showAlert: () => {},
  safeButtonAction: (_b, fn) => async (ev) => { await fn(ev); },
  apiJson: async () => ({ ok: true }),
};
env.loadScript("src/dualsense_bridge/web/static/ru_errors.js");
env.loadScript("src/dualsense_bridge/web/static/health_lab.js");

const ru = env.win.DSB_RU;
assert.strictEqual(ru.formatGrade("warn"), "Есть замечания");
assert.strictEqual(ru.formatGrade("degraded"), "Требует внимания");
assert.strictEqual(ru.formatGradeBadge("warn").cls, "badge-warn");
assert.strictEqual(ru.formatGradeBadge("degraded").cls, "badge-error");
assert.strictEqual(ru.formatGrade("fair"), "Удовлетворительно");
assert.strictEqual(ru.formatGrade("poor"), "Требует внимания");

const hwErr = ru.translateError("usb_4ch live haptics sink is unavailable in mock mode",
  "HARDWARE_REQUIRED");
assert.ok(!hwErr.toLowerCase().includes("подключён реальный"),
  "HARDWARE_REQUIRED must not be inverted");
assert.ok(hwErr.includes("USB") || hwErr.includes("DualSense"));

for (const rk of ["r2_pressed", "r2_deferred", "hid_rumble_fallback", "unavailable"]) {
  const txt = ru.translateReason(rk);
  assert.ok(txt && txt !== "Операция временно недоступна.", "Missing REASON_RU for " + rk);
}

// health_lab.js reads hl.grade & polling.intervals and renders inline advice
env.win.DSB_HEALTH.update({
  health_lab: {
    grade: "degraded",
    advice: ["Увеличьте мёртвую зону левого стика.", "Проверьте кабель USB."],
    polling: { intervals: 150, hz: 248.5, jitter_ms: 0.9 },
    left_stick: { drift_pct: 12.0, circularity_error_pct: 3.1 },
    right_stick: { drift_pct: 0.8, circularity_error_pct: 1.5 },
    l2_span: { min: 0, max: 255 },
    r2_span: { min: 0, max: 255 },
  },
});
assert.strictEqual(env.byId.get("hl-grade-badge").textContent, "Требует внимания");
const adviceTxt = env.byId.get("hl-advice-list").textContent;
assert.ok(adviceTxt.includes("Увеличьте мёртвую зону"), "Health Lab must render inline advice[]");

console.log(JSON.stringify({ ok: true }));
"""
    )
    assert res["ok"] is True


# ---------------------------------------------------------------------------
# UX-006: Live-Verified Catalog Integrity, Suggestion Filter & Mod Hub Badges
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ux006_catalog_integrity_suggestion_filter_and_mod_hub_badges(
    tmp_path: pathlib.Path,
) -> None:
    cat = ModCatalog()
    by_mod = {m.id: m for m in cat.list_entries()}
    games_raw: list[dict[str, Any]] = list(load_json_resource("games_catalog.json"))
    by_game = {str(g["id"]): g for g in games_raw}

    # (1) nexus_fh5_dsx_104 removed & deprecated
    assert "nexus_fh5_dsx_104" not in by_mod
    assert "nexus_fh5_dsx_104" not in by_game["forza_horizon_5"]["recommended_mods"]
    assert "nexus_fh5_dsx_104" in _DEPRECATED_SYNCED_MOD_IDS

    # (2) ragnarok179_haptics_bridge -> beamng_drive (manual_exec=True), adudumax -> assetto_corsa
    rag = by_mod["ragnarok179_haptics_bridge"]
    assert rag.games == ("beamng_drive",)
    assert rag.requires_manual_exec is True
    for gid in ("doom_eternal", "black_myth_wukong", "stalker_2"):
        assert "ragnarok179_haptics_bridge" not in by_game[gid]["recommended_mods"]
    assert "ragnarok179_haptics_bridge" in by_game["beamng_drive"]["recommended_mods"]

    adu = by_mod["adudumax_gamepad_assist"]
    assert "assetto_corsa" in adu.games
    assert "adudumax_gamepad_assist" in by_game["assetto_corsa"]["recommended_mods"]

    # evaluate_mod_suggestion() filters to recommended==True, non-loader/non-dongle/non-manual-exec
    eng = DualSenseWorkbenchEngine(transport=MockDualSenseTransport())
    chains = AutoAutomationChains(eng, prefs_path=tmp_path / "easy_prefs.json")
    by_gobj = {g.game_id: g for g in GAME_CATALOG}
    assert chains.evaluate_mod_suggestion(
        active_game=by_gobj["beamng_drive"], mod_catalog=cat, installed_mod_ids=frozenset()
    ) is None
    assert chains.evaluate_mod_suggestion(
        active_game=by_gobj["assetto_corsa"], mod_catalog=cat, installed_mod_ids=frozenset()
    ) is None
    rdr2_offer = chains.evaluate_mod_suggestion(
        active_game=by_gobj["rdr2"], mod_catalog=cat, installed_mod_ids=frozenset()
    )
    assert rdr2_offer is not None
    raw_mods = rdr2_offer.get("mods")
    assert isinstance(raw_mods, list)
    offered_ids = [str(m["id"]) for m in raw_mods if isinstance(m, dict)]
    assert "oldkrab_rdr2_dualsense" in offered_ids
    assert "ultimate_asi_loader" not in offered_ids
    assert "zyancalili_rdr2_dsx" not in offered_ids

    # (3) scripthookvdotnet-nightly + SHA-256, pruned loaders, cyberpunk_2077 <-> awalol_ds5dongle
    shv = by_mod["scripthookvdotnet"]
    assert "scripthookvdotnet-nightly" in shv.repo
    assert shv.pinned_sha256 is not None and len(shv.pinned_sha256) == 64
    assert "rdr2" not in by_mod["scripthookrdr2dotnet_v2"].games
    assert "rdr2" not in by_mod["lemonui"].games
    assert "gta5_legacy" not in by_mod["lemonui"].games
    assert "cyberpunk_2077" in by_mod["awalol_ds5dongle"].games
    assert "awalol_ds5dongle" in by_game["cyberpunk_2077"]["recommended_mods"]

    # (4) osyka_inputnext_fallout4 v0.4.0, >=13 pinned SHA-256 GitHub mods, josealissonbr removed
    assert by_mod["osyka_inputnext_fallout4"].version == "fallout4/v0.4.0"
    assert "josealissonbr_dualsenseat" not in by_mod
    gh_pinned = [
        m for m in cat.list_entries()
        if m.tier == "github_release" and m.pinned_sha256 and len(m.pinned_sha256) == 64
    ]
    assert len(gh_pinned) >= 13, f"Expected >=13 pinned GitHub SHA-256 mods, got {len(gh_pinned)}"

    # (5) panels.js RDR2_PRESET_IDS, Recommended facet chip & recommended/pinned_sha256 badges
    panels_src = (STATIC_DIR / "panels.js").read_text(encoding="utf-8")
    assert "oldkrab_rdr2_dualsense" in panels_src
    assert "Рекомендуем" in panels_src
    assert "pinned_sha256" in panels_src

    # Verify buyers_guide.json & docs/BUYERS_GUIDE.md sync (no false RDR2 native USB triggers claim)
    bg = load_json_resource("buyers_guide.json")
    bg_txt = json.dumps(bg, ensure_ascii=False)
    assert "ds5-0.8.awalol.eu.org" in bg_txt
    assert "GTA V Enhanced, RDR2 и новинках" not in bg_txt
    guide_md = (REPO_ROOT / "docs" / "BUYERS_GUIDE.md").read_text(encoding="utf-8")
    assert "ds5-0.8.awalol.eu.org" in guide_md
