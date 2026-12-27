//! Automated V8/Node DOM, WebSocket, Canvas, and CSS specificity/override regression suite
//! for `assets/overlay/overlay.js`, `overlay.html`, and `overlay.css` (`BUG-026`, `TEST-011`).

use std::error::Error;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ds5_overlay::assets::{OVERLAY_CSS, OVERLAY_HTML, OVERLAY_JS};

type TestResult = Result<(), Box<dyn Error>>;

const NODE_HARNESS_JS: &str = r#"
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const htmlSrc = fs.readFileSync(process.env.DS5_OVERLAY_HTML, "utf8");
const cssSrc = fs.readFileSync(process.env.DS5_OVERLAY_CSS, "utf8");
const jsSrc = fs.readFileSync(process.env.DS5_OVERLAY_JS, "utf8");

// 1. CSP & HTML/CSS Static Structural Invariants
assert(!/\sstyle\s*=/i.test(htmlSrc), "overlay.html must have zero inline style= attributes (CSP)");
assert(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(htmlSrc), "overlay.html must have zero inline <script> blocks (CSP)");

// BUG-026 CSS invariants:
// (a) No ID-selector `#ov-sec-pad` in bar/strip rules overriding `.hud-pad-sec` responsive/scale rules
assert(
  !/html\[data-ov-layout="(?:bar|strip)"\]\s*#ov-sec-pad/.test(cssSrc),
  "overlay.css must use .hud-pad-sec instead of #ov-sec-pad in bar/strip layout rules so scale/responsive rules keep clean specificity"
);
// (b) scale=150 layout=bar alias parity with layout=strip
assert(
  /html\[data-ov-scale="150"\]\[data-ov-layout="bar"\]\s*\.hud-section/.test(cssSrc) &&
  /html\[data-ov-scale="150"\]\[data-ov-layout="bar"\]\s*\.hud-pad-sec/.test(cssSrc),
  "overlay.css scale=150 rules must support data-ov-layout=\"bar\" alias alongside \"strip\""
);
// (c) ?show= override precedence over minimal/bar/strip section hiding
assert(
  /data-ov-custom-show="1"/.test(cssSrc),
  "overlay.css layout section-hide rules must yield to data-ov-custom-show=\"1\" when ?show= is provided"
);

// Extract all element IDs from overlay.html
const htmlIds = [...htmlSrc.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
assert(htmlIds.includes("hud-root") && htmlIds.includes("ov-l2-val") && htmlIds.includes("ov-trig-canvas"));

function createOverlayDomHarness(searchQuery, initialCanvasWidth = 320) {
  let nowMs = 1000;
  let nextTimerId = 1;
  const timers = new Map();
  const intervals = new Map();
  const winListeners = new Map();
  const docListeners = new Map();
  const wsInstances = [];
  const fetchCalls = [];

  function makeClassList(initial = "") {
    const set = new Set(initial.split(/\s+/).filter(Boolean));
    return {
      add(...cls) { cls.forEach((c) => c && set.add(c)); elSync(); },
      remove(...cls) { cls.forEach((c) => set.delete(c)); elSync(); },
      toggle(c, force) {
        const on = force === undefined ? !set.has(c) : Boolean(force);
        if (on) set.add(c); else set.delete(c);
        elSync();
        return on;
      },
      contains(c) { return set.has(c); },
      _toString() { return [...set].join(" "); },
      _reset(str) { set.clear(); String(str || "").split(/\s+/).filter(Boolean).forEach((c) => set.add(c)); },
    };
    function elSync() {}
  }

  function makeElement(id, tag = "div", initialClass = "") {
    const attrs = new Map();
    const cl = makeClassList(initialClass);
    let drawCalls = 0;
    let widthVal = initialCanvasWidth;
    let elem = {
      id,
      tagName: tag.toUpperCase(),
      textContent: "",
      hidden: initialClass.split(/\s+/).includes("hidden"),
      value: 0,
      width: 320,
      height: 72,
      get className() { return cl._toString(); },
      set className(v) { cl._reset(v); },
      classList: cl,
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
      closest(sel) {
        if (sel.includes("hidden") && (elem.hidden || cl.contains("hidden"))) return elem;
        return null;
      },
      getBoundingClientRect() { return { width: widthVal, height: 72 }; },
      _setMockCssWidth(w) { widthVal = w; delete elem._dsbCssW; },
      get _drawCalls() { return drawCalls; },
      getContext(kind) {
        if (kind !== "2d" || widthVal <= 0) return null;
        return {
          setTransform() {},
          clearRect() { drawCalls += 1; },
          fillRect() {},
          beginPath() {},
          moveTo() {},
          lineTo() {},
          stroke() {},
          fill() {},
          arc() {},
          closePath() {},
          save() {},
          restore() {},
          setLineDash() {},
          createLinearGradient() { return { addColorStop() {} }; },
          createRadialGradient() { return { addColorStop() {} }; },
        };
      },
    };
    return elem;
  }

  const elements = new Map();
  for (const id of htmlIds) {
    const isPad = id === "ov-sec-pad";
    const isCanvas = id.endsWith("-canvas");
    elements.set(id, makeElement(id, isCanvas ? "canvas" : "div", isPad ? "hud-section hud-pad-sec hidden" : ""));
  }
  const docEl = makeElement("html", "html");
  const bodyEl = makeElement("body", "body");

  class MockWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = MockWebSocket.CONNECTING;
      this.listeners = new Map();
      this.closedCount = 0;
      wsInstances.push(this);
    }
    addEventListener(type, cb) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(cb);
    }
    close(code, reason) {
      this.closedCount += 1;
      if (this.readyState === MockWebSocket.CLOSED) return;
      this.readyState = MockWebSocket.CLOSED;
      this._emit("close", { code: code || 1000, reason: reason || "" });
    }
    _open() {
      this.readyState = MockWebSocket.OPEN;
      this._emit("open", {});
    }
    _message(obj) {
      this._emit("message", { data: typeof obj === "string" ? obj : JSON.stringify(obj) });
    }
    _emit(type, evt) {
      for (const cb of this.listeners.get(type) || []) cb(evt);
    }
  }
  MockWebSocket.CONNECTING = 0;
  MockWebSocket.OPEN = 1;
  MockWebSocket.CLOSING = 2;
  MockWebSocket.CLOSED = 3;

  class MockAbortController {
    constructor() {
      this.aborted = false;
      this.signal = { aborted: false };
    }
    abort() {
      this.aborted = true;
      this.signal.aborted = true;
    }
  }

  const sandbox = {
    __DS5_OVERLAY_TEST_HOOK__: true,
    Date: { now: () => nowMs },
    performance: { now: () => nowMs },
    Math, Number, String, Boolean, Array, Object, Set, Map, JSON, RegExp, URLSearchParams,
    AbortController: MockAbortController,
    WebSocket: MockWebSocket,
    location: { protocol: "http:", host: "127.0.0.1:8765", search: searchQuery },
    document: {
      readyState: "complete",
      hidden: false,
      documentElement: docEl,
      body: bodyEl,
      getElementById(id) { return elements.get(id) || null; },
      addEventListener(type, cb) {
        if (!docListeners.has(type)) docListeners.set(type, []);
        docListeners.get(type).push(cb);
      },
    },
    fetch(url, opts) {
      let resolveFn, rejectFn;
      const p = new Promise((res, rej) => { resolveFn = res; rejectFn = rej; });
      fetchCalls.push({ url, opts, resolve: resolveFn, reject: rejectFn });
      return p;
    },
    setTimeout(fn, ms) {
      const id = nextTimerId++;
      timers.set(id, { id, fn, due: nowMs + Math.max(0, Number(ms) || 0) });
      return id;
    },
    clearTimeout(id) { timers.delete(id); },
    setInterval(fn, ms) {
      const id = nextTimerId++;
      const period = Math.max(1, Number(ms) || 1);
      intervals.set(id, { id, fn, period, due: nowMs + period });
      return id;
    },
    clearInterval(id) { intervals.delete(id); },
  };
  sandbox.window = {
    location: sandbox.location,
    devicePixelRatio: 1,
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    requestAnimationFrame: (fn) => sandbox.setTimeout(fn, 16),
    addEventListener(type, cb) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(cb);
    },
  };
  sandbox.globalThis = sandbox;

  vm.createContext(sandbox);
  vm.runInContext(jsSrc, sandbox, { filename: "overlay.js" });

  function advanceTime(deltaMs) {
    const target = nowMs + deltaMs;
    while (true) {
      let nextTask = null;
      let isInterval = false;
      for (const t of timers.values()) {
        if (t.due <= target && (!nextTask || t.due < nextTask.due)) {
          nextTask = t; isInterval = false;
        }
      }
      for (const iv of intervals.values()) {
        if (iv.due <= target && (!nextTask || iv.due < nextTask.due)) {
          nextTask = iv; isInterval = true;
        }
      }
      if (!nextTask) break;
      nowMs = nextTask.due;
      if (isInterval) {
        nextTask.due = nowMs + nextTask.period;
        nextTask.fn();
      } else {
        timers.delete(nextTask.id);
        nextTask.fn();
      }
    }
    nowMs = target;
  }

  return {
    sandbox,
    api: sandbox.__DS5_OVERLAY_API__,
    elements,
    docEl,
    wsInstances,
    fetchCalls,
    advanceTime,
    emitWin(type, evt) { for (const cb of winListeners.get(type) || []) cb(evt); },
    emitDoc(type, evt) { for (const cb of docListeners.get(type) || []) cb(evt); },
  };
}

// 2. Test RU Prototype Pollution Immunity + show_exe=1 Precedence + ?show= Custom Override
{
  const h = createOverlayDomHarness("?lang=ru&layout=bar&show=triggers,gyro,pad&show_exe=1");
  assert(h.api, "overlay.js must expose __DS5_OVERLAY_API__ when __DS5_OVERLAY_TEST_HOOK__ === true");
  assert.equal(h.docEl.getAttribute("data-ov-custom-show"), "1");
  assert.equal(h.elements.get("ov-sec-gyro").hidden, false);

  const ws = h.wsInstances[0];
  ws._open();
  ws._message({
    type: "telemetry",
    data: {
      connected: true,
      input: { l2: 204, r2: 128, battery_percent: "   ", battery_status: "discharging", gyro: [1, 2, 3], accel: [0, 0, 0] },
      trigger_feedback: {
        left: { stop_location: 4, motor_active: false, motor_status: "toString" },
        right: { stop_location: null, motor_active: false, motor_status: "constructor" },
      },
      output: { lightbar_rgb: [0, 112, 209], left_curve: [0,0,0,0,0,0,0,0,0,0], right_curve: [0,0,0,0,0,0,0,0,0,0] },
      arbitration: {
        active_source: "constructor",
        label: "easy:valueOf",
        connection_mode: "__proto__",
        active_game: "Cyberpunk 2077",
        active_game_title: "Cyberpunk 2077",
        foreground_exe: "Cyberpunk2077.exe",
      },
      audio: { live_haptics: { running: true, paused: false, sink_mode: "toString", rms_left: 0.5, rms_right: 0.25 } },
    },
  });

  // show_exe=1 must prefer foreground_exe even when active_game is populated!
  assert.equal(h.elements.get("ov-game").textContent, "Cyberpunk2077.exe");
  // Null-prototype RU dictionaries must never leak Function.prototype.toString / Object!
  assert(!h.elements.get("ov-trig-fb").textContent.includes("function"));
  assert(!h.elements.get("ov-profile").textContent.includes("function"));
  assert(!h.elements.get("ov-conn").textContent.includes("object"));
  assert(!h.elements.get("ov-hap-mode").textContent.includes("function"));
  // fmtFb with stop_location: null must fall back to hex byte 0x00, not S0!
  assert(h.elements.get("ov-trig-fb").textContent.includes("R2 0x00"), `got: ${h.elements.get("ov-trig-fb").textContent}`);
  // renderBattery with whitespace "   " battery_percent must show "ЗАРЯД —", NOT "0%"!
  assert.equal(h.elements.get("ov-battery").textContent, "ЗАРЯД —");
  // safeNum must survive Object.create(null), Symbol(), [], false without throwing or coercing [] to 0 when fallback=NaN
  assert(Number.isNaN(h.api.safeNum([], NaN)));
  assert(Number.isNaN(h.api.safeNum(Object.create(null), NaN)));
  assert(Number.isNaN(h.api.safeNum(Symbol("x"), NaN)));
}

// 3. Test Non-Starvable Throttle (50ms frames must NOT starve analog DOM for 260ms)
{
  const h = createOverlayDomHarness("?lang=en");
  const ws = h.wsInstances[0];
  ws._open();
  // Frame 0: initial connected idle
  const baseSnap = (l2) => ({
    type: "telemetry",
    data: {
      connected: true,
      input: { l2, r2: 0, battery_percent: 85, battery_status: "discharging" },
      arbitration: { active_source: "DEFAULT", connection_mode: "usb" },
      output: { lightbar_rgb: [0, 112, 209] },
      audio: { live_haptics: { running: false } },
    },
  });
  ws._message(baseSnap(0));
  assert.equal(h.elements.get("ov-l2-val").textContent, "0%");

  // Advance 50ms and pull trigger to 255 -> leading edge must render IMMEDIATELY (0ms lag)!
  h.advanceTime(50);
  ws._message(baseSnap(255));
  assert.equal(h.elements.get("ov-l2-val").textContent, "100%", "sub-250ms trigger pull must render immediately on leading edge");

  // Send 10ms bursts -> trailing edge must flush within <= 40ms even under continuous 10ms updates (never starved)!
  h.advanceTime(10);
  ws._message(baseSnap(128));
  h.advanceTime(10);
  ws._message(baseSnap(64));
  h.advanceTime(30);
  assert.equal(h.elements.get("ov-l2-val").textContent, "25%", "throttle must never be starved by rapid incoming frames");
}

// 4. Test OBS Studio Mode Preview (visible=true, active=false must NOT freeze live telemetry)
{
  const h = createOverlayDomHarness("?lang=en");
  const ws = h.wsInstances[0];
  ws._open();
  h.emitWin("obsSourceVisibleChanged", { detail: { visible: true } });
  h.emitWin("obsSourceActiveChanged", { detail: { active: false } });
  assert.equal(h.api.isOverlayPaused(), false, "OBS Studio Mode preview (visible=true, active=false) must not pause overlay");

  h.advanceTime(50);
  ws._message({
    type: "telemetry",
    data: {
      connected: true,
      input: { l2: 255, r2: 0, battery_percent: 90, battery_status: "discharging" },
      arbitration: { active_source: "DEFAULT", connection_mode: "usb" },
    },
  });
  assert.equal(h.elements.get("ov-l2-val").textContent, "100%");
}

// 5. Test Canvas Key Commit Guard (cssW=0 null ctx must NOT poison lastTrigKey/lastGyroKey)
{
  const h = createOverlayDomHarness("?lang=en", 0);
  const ws = h.wsInstances[0];
  ws._open();
  const frame = {
    type: "telemetry",
    data: {
      connected: true,
      input: { l2: 100, r2: 100, gyro: [10, 20, 30], accel: [1, 2, 3], battery_percent: 80, battery_status: "discharging" },
      output: { left_curve: [0.2,0.3,0.4,0.5,0.6,0.7,0.8,0.9,1,1], right_curve: [0.2,0.3,0.4,0.5,0.6,0.7,0.8,0.9,1,1] },
      arbitration: { active_source: "DEFAULT", connection_mode: "usb" },
    },
  };
  ws._message(frame);
  assert.equal(h.elements.get("ov-trig-canvas")._drawCalls, 0);
  // Now layout completes and canvas gains nonzero CSS width; identical telemetry frame must draw!
  h.elements.get("ov-trig-canvas")._setMockCssWidth(320);
  h.elements.get("ov-gyro-canvas")._setMockCssWidth(110);
  h.advanceTime(40);
  ws._message(frame);
  assert(h.elements.get("ov-trig-canvas")._drawCalls > 0, "canvas must draw once 2D context becomes valid");
  assert(h.elements.get("ov-gyro-canvas")._drawCalls > 0, "gyro canvas must draw once 2D context becomes valid");
}

// 6. Test Disconnect Race (in-flight fetchInitialState aborted & ignored; stale DOM cleared; staleness watchdog; pagehide close)
{
  const h = createOverlayDomHarness("?lang=en");
  assert.equal(h.fetchCalls.length, 1);
  const initialFetch = h.fetchCalls[0];
  const ws = h.wsInstances[0];
  ws._open();
  ws._message({
    type: "telemetry",
    data: {
      connected: true,
      input: { l2: 255, r2: 255, battery_percent: 95, battery_status: "discharging" },
      arbitration: { active_source: "DEFAULT", connection_mode: "usb" },
      audio: { live_haptics: { running: true, paused: false, sink_mode: "usb_4ch", rms_left: 0.9, rms_right: 0.9 } },
    },
  });
  assert.equal(h.elements.get("ov-conn").textContent, "USB");

  // Close WS while initialFetch is still pending!
  ws.close();
  assert.equal(h.elements.get("ov-conn").textContent, "RECONNECTING");
  assert.equal(h.elements.get("ov-l2-val").textContent, "0%", "stale trigger DOM must clear on WS close");
  assert.equal(h.elements.get("ov-battery").textContent, "BAT —", "stale battery DOM must clear on WS close");
  assert(initialFetch.opts && initialFetch.opts.signal && initialFetch.opts.signal.aborted, "in-flight fetchInitialState must be aborted on WS close");

  // Even if fetch promise resolves late after disconnect, it must NOT overwrite RECONNECTING!
  initialFetch.resolve({
    ok: true,
    json: async () => ({
      ok: true,
      data: { connected: true, arbitration: { connection_mode: "usb" }, input: { battery_percent: 99 } },
    }),
  });

  // Trigger reconnect and verify staleness watchdog + pagehide close
  h.advanceTime(1500);
  const ws2 = h.wsInstances[1];
  assert(ws2, "reconnect timer must open second WebSocket");
  ws2._open();
  // Advance 10s with a server keepalive -> must stay open!
  h.advanceTime(10000);
  ws2._message({ type: "keepalive" });
  h.advanceTime(10000);
  assert.equal(ws2.readyState, 1, "keepalive messages must prevent WS staleness timeout");
  // Now stall for 30s with zero messages -> watchdog must close ws2!
  h.advanceTime(30000);
  assert.equal(ws2.readyState, 3, "staleness watchdog must close silent dead WebSocket");

  h.advanceTime(2000);
  const ws3 = h.wsInstances[h.wsInstances.length - 1];
  ws3._open();
  h.emitWin("pagehide", {});
  assert.equal(ws3.readyState, 3, "pagehide must close active WebSocket cleanly");
}

console.log("OVERLAY_JS_DOM_SUITE_OK");
"#;

struct ScopedTempDir(std::path::PathBuf);

impl ScopedTempDir {
    fn create() -> std::io::Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("ds5_ov_js_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        if let Ok(entries) = std::fs::read_dir(&self.0) {
            for entry in entries.flatten() {
                if let Ok(meta) = entry.metadata() {
                    let mut perms = meta.permissions();
                    #[expect(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(entry.path(), perms);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn bug_026_and_test_011_overlay_js_dom_ws_and_css_automated_suite() -> TestResult {
    let tmp = ScopedTempDir::create()?;
    let html_path = tmp.path().join("overlay.html");
    let css_path = tmp.path().join("overlay.css");
    let js_path = tmp.path().join("overlay.js");
    let harness_path = tmp.path().join("run_harness.js");

    std::fs::write(&html_path, OVERLAY_HTML)?;
    std::fs::write(&css_path, OVERLAY_CSS)?;
    std::fs::write(&js_path, OVERLAY_JS)?;
    std::fs::write(&harness_path, NODE_HARNESS_JS)?;

    let mut child = Command::new("node")
        .arg(&harness_path)
        .env("DS5_OVERLAY_HTML", &html_path)
        .env("DS5_OVERLAY_CSS", &css_path)
        .env("DS5_OVERLAY_JS", &js_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("node overlay_js_dom_suite timed out after 15s".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_string(&mut out);
    }
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut err);
    }

    assert!(
        status.success() && out.contains("OVERLAY_JS_DOM_SUITE_OK"),
        "overlay.js/css automated suite failed (status={status}):\nSTDOUT:\n{out}\nSTDERR:\n{err}"
    );
    Ok(())
}
