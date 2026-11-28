/* DualSense Bridge Workbench — Core UI, WS Fan-Out, Connection & Audio/Output Controls (CSP-safe) */
"use strict";

const $ = (id) => document.getElementById(id);

const LOOPBACK_MODE_LABELS = {
  process_loopback: "Process Loopback",
  system_loopback_fallback: "System Fallback",
};
const MOCK_THROTTLE_MS = 45;
const WS_BASE_BACKOFF_MS = 500;
const WS_MAX_BACKOFF_MS = 15000;

let csrfTokenPromise = null;
let wsReconnectTimer = null;
let wsReconnectAttempt = 0;
let wsHasConnectedOnce = false;
let lastConnected = null;
let lastConnMode = null;
let lastIsMock = true;
let policySyncPending = false;
let mockInFlight = false;
let mockPending = false;
let mockThrottleTimer = null;
let lastMockSentAt = 0;
let lastCurveKey = "";
let lastAppliedCurves = { left: Array(10).fill(0), right: Array(10).fill(0) };
let localTriggerPreview = null;

function setText(el, value) {
  if (!el) return;
  const next = String(value);
  if (el.textContent !== next) el.textContent = next;
}

function setClass(el, cls) {
  if (el && el.className !== cls) el.className = cls;
}

function setAttr(el, name, value) {
  if (!el) return;
  const next = String(value);
  if (el.getAttribute(name) !== next) el.setAttribute(name, next);
}

function dismissAlert() {
  const el = $("banner-alert");
  if (!el) return;
  el.classList.add("hidden");
  setText($("banner-alert-text"), "");
}

function showAlert(message, kind = "info") {
  const el = $("banner-alert");
  if (!el) return;
  const textEl = $("banner-alert-text");
  setText(textEl || el, message);
  const cls = `alert ${kind === "error" ? "alert-error" : kind === "warn" ? "alert-warn" : ""}`.trim();
  setClass(el, cls);
}

async function parseJsonResponse(resp) {
  const ct = (resp.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) {
    const text = (await resp.text()).trim();
    if (!resp.ok) {
      throw new Error(text ? `HTTP ${resp.status}: ${text.slice(0, 140)}` : `HTTP ${resp.status}`);
    }
    throw new Error(`Unexpected non-JSON response (HTTP ${resp.status})`);
  }
  let payload = null;
  try {
    payload = await resp.json();
  } catch (_err) {
    throw new Error(`Invalid JSON response (HTTP ${resp.status})`);
  }
  if (!resp.ok || !payload || !payload.ok) {
    throw new Error((payload && payload.error) || `HTTP ${resp.status}`);
  }
  return payload;
}

async function ensureCsrfToken() {
  if (window.DSB.csrfToken) return window.DSB.csrfToken;
  if (!csrfTokenPromise) {
    csrfTokenPromise = fetch("/api/state")
      .then((resp) => parseJsonResponse(resp))
      .then((payload) => {
        if (payload.data && payload.data.csrf_token) {
          window.DSB.csrfToken = payload.data.csrf_token;
        }
        return window.DSB.csrfToken || "";
      })
      .finally(() => {
        csrfTokenPromise = null;
      });
  }
  return csrfTokenPromise;
}

async function fetchWithCsrf(url, buildOptions) {
  const attempt = async () => {
    const token = await ensureCsrfToken();
    return fetch(url, buildOptions(token));
  };
  let resp = await attempt();
  if (resp.status === 403) {
    const cloneText = (await resp.clone().text()).toLowerCase();
    if (cloneText.includes("csrf")) {
      window.DSB.csrfToken = null;
      resp = await attempt();
    }
  }
  return parseJsonResponse(resp);
}

async function apiJson(url, method = "GET", body = null) {
  if (method === "GET") {
    const resp = await fetch(url, { method });
    const payload = await parseJsonResponse(resp);
    if (url === "/api/state" && payload.data && payload.data.csrf_token) {
      window.DSB.csrfToken = payload.data.csrf_token;
    }
    return payload.data;
  }
  const serialized = JSON.stringify(body === null ? {} : body);
  const payload = await fetchWithCsrf(url, (token) => {
    const headers = { "Content-Type": "application/json" };
    if (token) headers["X-CSRF-Token"] = token;
    return { method, headers, body: serialized };
  });
  return payload.data;
}

function safeButtonAction(btnOrId, fn) {
  const btn = typeof btnOrId === "string" ? $(btnOrId) : btnOrId;
  return async () => {
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      await fn();
    } catch (err) {
      showAlert(err.message || String(err), "error");
    } finally {
      if (btn) {
        btn.disabled = btn.id === "btn-apply-output" && lastConnected === false && !lastIsMock;
      }
    }
  };
}

function rgbToHex(r, g, b) {
  return "#" + [r, g, b].map((v) => v.toString(16).padStart(2, "0")).join("");
}

function hexToRgb(hex) {
  const clean = hex.replace("#", "");
  return [
    parseInt(clean.slice(0, 2), 16) || 0,
    parseInt(clean.slice(2, 4), 16) || 0,
    parseInt(clean.slice(4, 6), 16) || 0,
  ];
}

function drawCurveGrid(ctx, b) {
  ctx.strokeStyle = "rgba(51, 65, 85, 0.45)";
  ctx.fillStyle = "#64748b";
  ctx.font = "10px system-ui";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i += 1) {
    const y = b.t + (b.ph * i) / 4;
    ctx.beginPath(); ctx.moveTo(b.l, y); ctx.lineTo(b.w - b.r, y); ctx.stroke();
    ctx.fillText(String(8 - i * 2), 10, y + 3.5);
  }
  for (let z = 0; z < 10; z += 1) {
    const x = b.l + (b.pw * z) / 9;
    ctx.beginPath(); ctx.moveTo(x, b.t); ctx.lineTo(x, b.h - b.b); ctx.stroke();
    ctx.fillText(String(z), x - 3, b.h - b.b + 12);
  }
}

function plotCurveSeries(ctx, b, pts, stroke, fillTop, dashed) {
  const coords = pts.map((v, idx) => [b.l + (b.pw * idx) / 9, b.h - b.b - v * b.ph, v]);
  ctx.save();
  if (!dashed && fillTop) {
    const grad = ctx.createLinearGradient(0, b.t, 0, b.h - b.b);
    grad.addColorStop(0, fillTop);
    grad.addColorStop(1, "rgba(9, 14, 26, 0)");
    ctx.beginPath();
    ctx.moveTo(coords[0][0], b.h - b.b);
    coords.forEach(([x, y]) => ctx.lineTo(x, y));
    ctx.lineTo(coords[coords.length - 1][0], b.h - b.b);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();
  }
  ctx.strokeStyle = stroke;
  ctx.lineWidth = dashed ? 2 : 2.6;
  if (dashed) ctx.setLineDash([6, 4]);
  ctx.beginPath();
  coords.forEach(([x, y], idx) => (idx === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y)));
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.fillStyle = stroke;
  coords.forEach(([x, y, v]) => {
    if (v > 0.01) { ctx.beginPath(); ctx.arc(x, y, dashed ? 2.5 : 3.2, 0, Math.PI * 2); ctx.fill(); }
  });
  ctx.restore();
}

function drawForceCurve(leftCurve, rightCurve, preview = localTriggerPreview) {
  const canvas = $("curve-canvas");
  if (!canvas) return;
  const lPts = Array.isArray(leftCurve) && leftCurve.length === 10 ? leftCurve : Array(10).fill(0);
  const rPts = Array.isArray(rightCurve) && rightCurve.length === 10 ? rightCurve : Array(10).fill(0);
  const nextKey = JSON.stringify([lPts, rPts, preview]);
  if (nextKey === lastCurveKey) return;
  lastCurveKey = nextKey;

  const ctx = canvas.getContext("2d");
  const b = { w: canvas.width, h: canvas.height, l: 32, r: 16, t: 18, b: 30, pw: canvas.width - 48, ph: canvas.height - 48 };
  ctx.clearRect(0, 0, b.w, b.h);
  drawCurveGrid(ctx, b);
  plotCurveSeries(ctx, b, lPts, "#38bdf8", "rgba(56, 189, 248, 0.24)", false);
  plotCurveSeries(ctx, b, rPts, "#f43f5e", "rgba(244, 63, 94, 0.24)", false);
  if (preview && Array.isArray(preview.curve)) {
    plotCurveSeries(ctx, b, preview.curve, preview.side === "left" ? "#7dd3fc" : "#fda4af", null, true);
  }
  ctx.fillStyle = "#94a3b8";
  ctx.font = "11px system-ui";
  const lbl = preview
    ? `L2 (Cyan) · R2 (Rose) · Пунктир: превью ${preview.side.toUpperCase()}`
    : "L2 (Cyan) · R2 (Rose) — Сила 0..8 по 10 зонам хода (0..9)";
  ctx.fillText(lbl, b.l, b.h - 4);
}

function setLocalTriggerPreview(preview) {
  localTriggerPreview = preview;
  drawForceCurve(lastAppliedCurves.left, lastAppliedCurves.right, localTriggerPreview);
}

window.DSB = {
  presets: {}, games: [], mods: [], csrfToken: null, lastSnapshot: null, ws: null,
  setText, setClass, setAttr, showAlert, dismissAlert, parseJsonResponse, ensureCsrfToken,
  fetchWithCsrf, apiJson, safeButtonAction, drawForceCurve, setLocalTriggerPreview,
  renderTelemetrySnapshot: null, renderDsxStats: null,
};

function renderSvgController(inp, out, connected) {
  const svg = $("ds-svg");
  if (svg) svg.classList.toggle("disconnected", !connected);
  setAttr($("svg-l2-fill"), "width", Math.round(((inp.l2 || 0) / 255) * 76));
  setAttr($("svg-r2-fill"), "width", Math.round(((inp.r2 || 0) / 255) * 76));
  setAttr($("svg-ls-dot"), "cx", 155 + Math.round(((inp.lx ?? 128) - 128) / 8));
  setAttr($("svg-ls-dot"), "cy", 160 + Math.round(((inp.ly ?? 128) - 128) / 8));
  setAttr($("svg-rs-dot"), "cx", 285 + Math.round(((inp.rx ?? 128) - 128) / 8));
  setAttr($("svg-rs-dot"), "cy", 160 + Math.round(((inp.ry ?? 128) - 128) / 8));

  const rgb = out.lightbar_rgb || [0, 112, 243];
  const hexColor = rgbToHex(rgb[0], rgb[1], rgb[2]);
  setAttr($("svg-lightbar-l"), "stroke", hexColor);
  setAttr($("svg-lightbar-r"), "stroke", hexColor);
  const pled = out.player_leds ?? 4;
  for (let i = 0; i < 5; i += 1) {
    setAttr($(`svg-pled-${i}`), "fill", (pled & (1 << i)) ? "#e2e8f0" : "#334155");
  }
  const muteColors = ["#475569", "#f59e0b", "#38bdf8"];
  const effectiveMute = out.mute_led ? out.mute_led : (inp.mic_muted ? 1 : 0);
  setAttr($("svg-mute-led"), "fill", muteColors[effectiveMute] || "#475569");

  const b0 = inp.buttons_0 || 0;
  setAttr($("svg-btn-squ"), "fill", (b0 & 0x10) ? "#c084fc" : "#1e293b");
  setAttr($("svg-btn-cro"), "fill", (b0 & 0x20) ? "#38bdf8" : "#1e293b");
  setAttr($("svg-btn-cir"), "fill", (b0 & 0x40) ? "#f43f5e" : "#1e293b");
  setAttr($("svg-btn-tri"), "fill", (b0 & 0x80) ? "#10b981" : "#1e293b");
  const b1 = inp.buttons_1 || 0;
  setAttr($("svg-btn-l1"), "fill", (b1 & 0x01) ? "#38bdf8" : "#1e293b");
  setAttr($("svg-btn-r1"), "fill", (b1 & 0x02) ? "#f43f5e" : "#1e293b");

  const dp = inp.dpad ?? 8;
  setAttr($("svg-dpad-up"), "fill", (dp === 0 || dp === 1 || dp === 7) ? "#38bdf8" : "#334155");
  setAttr($("svg-dpad-right"), "fill", (dp === 1 || dp === 2 || dp === 3) ? "#38bdf8" : "#334155");
  setAttr($("svg-dpad-down"), "fill", (dp === 3 || dp === 4 || dp === 5) ? "#38bdf8" : "#334155");
  setAttr($("svg-dpad-left"), "fill", (dp === 5 || dp === 6 || dp === 7) ? "#38bdf8" : "#334155");

  const t0 = inp.touch_0;
  if (t0 && t0.active) {
    setAttr($("svg-touch-0"), "cx", 156 + Math.round((Math.min(1919, Math.max(0, t0.x || 0)) / 1919) * 128));
    setAttr($("svg-touch-0"), "cy", 60 + Math.round((Math.min(1079, Math.max(0, t0.y || 0)) / 1079) * 58));
    setAttr($("svg-touch-0"), "opacity", "1");
  } else {
    setAttr($("svg-touch-0"), "opacity", "0");
  }
}

function renderLiveHapticsStatus(live) {
  const badge = $("live-hap-badge");
  const errEl = $("live-hap-error");
  if (live.pause_reason === "device_reconnecting" || live.reconnecting) {
    setText(badge, "Переподключение");
    setClass(badge, "badge badge-warn");
  } else if (live.paused) {
    setText(badge, `Пауза (${live.pause_reason || "yield"})`);
    setClass(badge, "badge badge-warn");
  } else if (live.running) {
    setText(badge, `LIVE: ${live.sink_mode || "active"}`);
    setClass(badge, "badge badge-ok");
  } else if (live.last_error) {
    setText(badge, "Ошибка");
    setClass(badge, "badge badge-error");
  } else {
    setText(badge, "Остановлен");
    setClass(badge, "badge badge-info");
  }
  if (!errEl) return;
  if (live.last_error) {
    setText(errEl, live.last_error);
    errEl.classList.remove("hidden");
  } else if (!errEl.classList.contains("hidden")) {
    setText(errEl, "");
    errEl.classList.add("hidden");
  }
}

function renderAudioSnapshot(audio) {
  const lb = audio.loopback || {};
  const lbMode = lb.mode || "unknown";
  const lbEl = $("loopback-badge");
  setText(lbEl, LOOPBACK_MODE_LABELS[lbMode] || lbMode);
  setAttr(lbEl, "title", lbMode);
  setAttr(lbEl, "data-mode", lbMode);
  const warnEl = $("loopback-warning");
  if (lb.warning) {
    setText(warnEl, lb.warning);
    warnEl.classList.remove("hidden");
  } else if (!warnEl.classList.contains("hidden")) {
    warnEl.classList.add("hidden");
  }

  const vcm = audio.vcm_rms || [0, 0];
  setText($("m-vcm-l"), Number(vcm[0]).toFixed(3));
  setText($("m-vcm-r"), Number(vcm[1]).toFixed(3));
  if (audio.last_bt_tlv_0x12_hex) setText($("bt-tlv-hex"), audio.last_bt_tlv_0x12_hex);

  const live = audio.live_haptics || {};
  renderLiveHapticsStatus(live);
  const rmsL = Number(live.rms_left || 0);
  const rmsR = Number(live.rms_right || 0);
  setText($("m-live-l"), rmsL.toFixed(3));
  setText($("m-live-r"), rmsR.toFixed(3));
  const cL = Math.min(1, rmsL);
  const cR = Math.min(1, rmsR);
  if ($("meter-vcm-l").value !== cL) $("meter-vcm-l").value = cL;
  if ($("meter-vcm-r").value !== cR) $("meter-vcm-r").value = cR;
  setText($("m-live-frames"), live.frames_processed || 0);
  setText($("m-live-bt"), live.bt_packets_sent || 0);

  const mic = audio.mic_telemetry || {};
  setText($("m-mic-in"), `${mic.input_rms_db ?? "—"} dB`);
  setText($("m-mic-out"), `${mic.output_rms_db ?? "—"} dB`);
  setText($("m-mic-gain"), `${mic.gate_gain_db ?? "—"} dB`);
  setText($("m-mic-peak"), mic.peak_level ?? "—");
  setText($("mic-gate-badge"), mic.gate_open ? "Gate: OPEN" : "Gate: Closed (-30 dB)");
}

function renderBatteryPill(inp, connected) {
  const pill = $("pill-battery");
  if (!connected) { setText(pill, "Батарея: —"); setClass(pill, "pill pill-info"); return; }
  const pct = inp.battery_percent;
  const st = inp.battery_status || "discharging";
  if (st === "error") { setText(pill, "Батарея: ошибка"); setClass(pill, "pill pill-error"); }
  else if (st === "unknown" || pct === undefined || pct === null) { setText(pill, "Батарея: —"); setClass(pill, "pill pill-info"); }
  else if (st === "charging") { setText(pill, `Батарея: ${pct}% ⚡`); setClass(pill, "pill pill-accent"); }
  else if (st === "full") { setText(pill, `Батарея: ${pct}% (полная)`); setClass(pill, "pill pill-ok"); }
  else { setText(pill, `Батарея: ${pct}%`); setClass(pill, Number(pct) <= 15 ? "pill pill-warn" : "pill pill-ok"); }
}

function renderDeviceMeta(dev) {
  const box = $("device-hw-meta");
  if (!box) return;
  const parts = [];
  if (dev.mac_address) parts.push(`MAC: ${dev.mac_address}`);
  if (dev.firmware_version) parts.push(`FW: ${dev.firmware_version}`);
  if (dev.update_version) parts.push(`Update: ${dev.update_version}`);
  if (dev.hardware_info) parts.push(`HW: ${dev.hardware_info}`);
  if (dev.build_date) parts.push(`Build: ${dev.build_date}`);
  if (dev.serial) parts.push(`S/N: ${dev.serial}`);
  if (parts.length) {
    setText($("m-hw-meta"), parts.join(" · "));
    box.classList.remove("hidden");
  } else {
    box.classList.add("hidden");
  }
}

function syncPolicyControlsFromSnapshot(arb, connMode, isMock) {
  if (policySyncPending) return;
  const active = document.activeElement;
  const setChk = (id, val) => {
    const el = $(id);
    if (el && active !== el && el.checked !== val) el.checked = val;
  };
  setChk("conn-auto-profile", arb.auto_profile_enabled !== false);
  setChk("conn-force-override", Boolean(arb.force_override_native));
  setChk("conn-rdr2-direct-yield", (arb.direct_hid_yield_games || []).includes("rdr2"));
  const simSel = $("conn-sim-mode");
  if (simSel) {
    simSel.disabled = !isMock;
    if (isMock && active !== simSel && ["mock", "usb", "bluetooth"].includes(connMode)) {
      if (simSel.value !== connMode) simSel.value = connMode;
    }
  }
}

function announceConnectionTransitions(connected, connMode) {
  if (lastConnected !== null && lastConnected !== connected) {
    showAlert(
      connected
        ? `Контроллер DualSense подключён (${connMode.toUpperCase()}).`
        : "Контроллер DualSense отключён — автоматический поиск подключения…",
      connected ? "info" : "warn",
    );
  } else if (
    connected &&
    lastConnMode !== null &&
    lastConnMode !== connMode &&
    (lastConnMode === "usb" || lastConnMode === "bluetooth") &&
    (connMode === "usb" || connMode === "bluetooth")
  ) {
    showAlert(`Режим связи переключён: ${lastConnMode.toUpperCase()} → ${connMode.toUpperCase()}.`, "info");
  }
  lastConnected = connected;
  lastConnMode = connMode;
}

function renderConnectionAndYieldStatus(connected, connMode, arb, isMock) {
  const devPill = $("pill-device");
  if (!connected) {
    setText(devPill, "Отключён · поиск…");
    setClass(devPill, "pill pill-warn");
  } else {
    setText(devPill, `Связь: ${connMode.toUpperCase()}`);
    setClass(devPill, connMode === "usb" || connMode === "bluetooth" ? "pill pill-ok" : "pill pill-info");
  }
  const discBanner = $("hw-disconnect-banner");
  if (discBanner) discBanner.classList.toggle("hidden", connected);
  const applyOutBtn = $("btn-apply-output");
  if (applyOutBtn) applyOutBtn.disabled = !connected && !isMock;

  const yieldPill = $("pill-yield");
  const yieldBadge = $("conn-yield-badge");
  if (!connected) {
    setText(yieldPill, "Ожидание контроллера");
    setClass(yieldPill, "pill pill-warn");
    setText(yieldBadge, "Отключён");
    setClass(yieldBadge, "badge badge-warn");
  } else if (arb.yield_active) {
    const lbl = `YIELD: ${arb.yield_reason || "native"}`;
    setText(yieldPill, lbl);
    setClass(yieldPill, "pill pill-warn");
    setText(yieldBadge, lbl);
    setClass(yieldBadge, "badge badge-warn");
  } else {
    setText(yieldPill, "Мост: Активен");
    setClass(yieldPill, "pill pill-ok");
    setText(yieldBadge, `Активный мост (${connMode.toUpperCase()})`);
    setClass(yieldBadge, "badge badge-ok");
  }
}

function renderSnapshot(snap) {
  window.DSB.lastSnapshot = snap;
  if (snap.csrf_token) window.DSB.csrfToken = snap.csrf_token;
  const dev = snap.device || {};
  const inp = snap.input || {};
  const out = snap.output || {};
  const arb = snap.arbitration || {};
  const rec = snap.recorder || {};
  const connected = snap.connected !== false;
  const isMock = Boolean(snap.is_mock);
  const connMode = arb.connection_mode || dev.connection_mode || "—";
  lastIsMock = isMock;

  announceConnectionTransitions(connected, connMode);
  renderConnectionAndYieldStatus(connected, connMode, arb, isMock);
  setText($("pill-source"), `Слой: ${arb.active_source || "DEFAULT"} (${arb.label || ""})`);
  renderBatteryPill(inp, connected);
  setText($("device-mode-badge"), dev.product_name || "DualSense");
  renderDeviceMeta(dev);
  syncPolicyControlsFromSnapshot(arb, connMode, isMock);

  renderSvgController(inp, out, connected);
  setText($("m-tx"), out.tx_count ?? 0);
  setText($("m-triggers"), `${inp.l2 ?? 0} / ${inp.r2 ?? 0}`);
  setText($("m-gyro"), (inp.gyro || [0, 0, 0]).join(", "));
  setText($("m-game"), arb.active_game || arb.foreground_exe || "—");
  setText($("wire-hex"), out.last_wire_hex || "—");

  lastAppliedCurves = {
    left: out.left_curve || Array(10).fill(0),
    right: out.right_curve || Array(10).fill(0),
  };
  drawForceCurve(lastAppliedCurves.left, lastAppliedCurves.right, localTriggerPreview);
  renderAudioSnapshot(snap.audio || {});

  setText(
    $("rec-status-badge"),
    rec.is_recording
      ? `REC (${rec.frame_count} кадров)`
      : rec.last_recording_name
        ? `${rec.last_recording_name} (${rec.last_recording_frames})`
        : "Готов",
  );
  if (snap.dsx_udp && typeof window.DSB.renderDsxStats === "function") {
    window.DSB.renderDsxStats(snap.dsx_udp);
  }
  if (snap.telemetry && typeof window.DSB.renderTelemetrySnapshot === "function") {
    window.DSB.renderTelemetrySnapshot(snap.telemetry);
  }
  $("mock-panel").classList.toggle("hidden", !isMock);
  window.dispatchEvent(new CustomEvent("dsb:snapshot", { detail: snap }));
}

function computeWsBackoffMs(attempt) {
  const exp = Math.min(WS_MAX_BACKOFF_MS, WS_BASE_BACKOFF_MS * Math.pow(2, attempt));
  const jittered = Math.round(exp * (0.75 + Math.random() * 0.5));
  return Math.max(WS_BASE_BACKOFF_MS / 2, Math.min(WS_MAX_BACKOFF_MS, jittered));
}

function scheduleWsReconnect() {
  if (wsReconnectTimer !== null) return;
  if (document.hidden) {
    setText($("pill-ws"), "WS: пауза (фон)");
    setClass($("pill-ws"), "pill pill-warn");
    return;
  }
  const delayMs = computeWsBackoffMs(wsReconnectAttempt);
  wsReconnectAttempt += 1;
  setText($("pill-ws"), `WS: повтор #${wsReconnectAttempt} (${(delayMs / 1000).toFixed(1)}с)…`);
  setClass($("pill-ws"), "pill pill-warn");
  wsReconnectTimer = setTimeout(() => {
    wsReconnectTimer = null;
    connectWebSocket();
  }, delayMs);
}

function connectWebSocket() {
  if (wsReconnectTimer !== null) {
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
  }
  const prev = window.DSB.ws;
  if (prev && (prev.readyState === WebSocket.OPEN || prev.readyState === WebSocket.CONNECTING)) {
    return;
  }
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws`);
  window.DSB.ws = ws;
  ws.addEventListener("open", () => {
    const isReconnect = wsHasConnectedOnce;
    wsHasConnectedOnce = true;
    wsReconnectAttempt = 0;
    setText($("pill-ws"), "WS: подключено");
    setClass($("pill-ws"), "pill pill-ok");
    if (isReconnect) {
      window.DSB.csrfToken = null;
      apiJson("/api/state").then((snap) => renderSnapshot(snap)).catch(() => {});
    }
  });
  ws.addEventListener("message", (evt) => {
    try {
      const msg = JSON.parse(evt.data);
      if (msg.type === "telemetry" && msg.data) renderSnapshot(msg.data);
    } catch (_err) {
      // ignore non-JSON pong
    }
  });
  ws.addEventListener("close", () => {
    if (window.DSB.ws === ws) window.DSB.ws = null;
    scheduleWsReconnect();
  });
}

async function flushMockInput() {
  if (mockInFlight) {
    mockPending = true;
    return;
  }
  mockInFlight = true;
  mockPending = false;
  lastMockSentAt = performance.now();
  try {
    await apiJson("/api/mock/input", "POST", {
      l2: Number($("mock-l2").value), r2: Number($("mock-r2").value),
      lx: Number($("mock-lx").value), ly: Number($("mock-ly").value),
    });
  } catch (_err) {
    /* ignore on real hardware */
  } finally {
    mockInFlight = false;
    if (mockPending) {
      mockPending = false;
      scheduleMockSend();
    }
  }
}

function scheduleMockSend() {
  const elapsed = performance.now() - lastMockSentAt;
  if (!mockInFlight && elapsed >= MOCK_THROTTLE_MS) {
    if (mockThrottleTimer !== null) {
      clearTimeout(mockThrottleTimer);
      mockThrottleTimer = null;
    }
    flushMockInput();
    return;
  }
  mockPending = true;
  if (mockThrottleTimer === null) {
    mockThrottleTimer = setTimeout(() => {
      mockThrottleTimer = null;
      flushMockInput();
    }, Math.max(0, MOCK_THROTTLE_MS - elapsed));
  }
}

function wireTabNavigation() {
  const tabs = Array.from(document.querySelectorAll('.tab[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('.tab-panel[role="tabpanel"]'));
  const activateTab = (btn, shouldFocus = false) => {
    const target = btn.dataset.tab;
    tabs.forEach((b) => {
      const active = b === btn;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
      b.tabIndex = active ? 0 : -1;
    });
    panels.forEach((panel) => {
      const active = panel.id === `tab-${target}`;
      panel.classList.toggle("active", active);
      panel.hidden = !active;
    });
    dismissAlert();
    if (shouldFocus) btn.focus();
  };
  tabs.forEach((btn, idx) => {
    btn.addEventListener("click", () => activateTab(btn, false));
    btn.addEventListener("keydown", (evt) => {
      let nextIdx = null;
      if (evt.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      else if (evt.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (evt.key === "Home") nextIdx = 0;
      else if (evt.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx !== null) {
        evt.preventDefault();
        activateTab(tabs[nextIdx], true);
      }
    });
  });
}

function wireConnectionAndOutputControls() {
  const syncPolicy = async () => {
    policySyncPending = true;
    try {
      const body = {
        auto_profile_enabled: $("conn-auto-profile").checked,
        force_override_native: $("conn-force-override").checked,
        toggle_direct_hid_game: "rdr2",
        toggle_direct_hid_enabled: $("conn-rdr2-direct-yield").checked,
      };
      if (window.DSB.lastSnapshot && window.DSB.lastSnapshot.is_mock) {
        body.simulated_connection_mode = $("conn-sim-mode").value;
      }
      await apiJson("/api/connection/policy", "POST", body);
      showAlert("Политика подключения и Auto-Yield обновлена.");
    } catch (err) {
      showAlert(err.message || String(err), "error");
    } finally {
      policySyncPending = false;
    }
  };
  ["conn-sim-mode", "conn-auto-profile", "conn-force-override", "conn-rdr2-direct-yield"]
    .forEach((id) => $(id).addEventListener("change", syncPolicy));

  $("btn-apply-output").addEventListener("click", safeButtonAction("btn-apply-output", async () => {
    await apiJson("/api/output", "POST", {
      lightbar_rgb: hexToRgb($("inp-rgb").value),
      motor_left: Number($("inp-rumble-l").value),
      motor_right: Number($("inp-rumble-r").value),
      player_leds: Number($("inp-pled").value),
      mute_led: Number($("inp-mute-led").value),
      preserve_audio_haptics: $("inp-preserve-haptics").checked,
    });
    showAlert("Выходные параметры отправлены на контроллер.");
  }));
  $("btn-stop-rumble").addEventListener("click", safeButtonAction("btn-stop-rumble", async () => {
    $("inp-rumble-l").value = "0";
    $("inp-rumble-r").value = "0";
    setText($("lbl-rumble-l"), "0");
    setText($("lbl-rumble-r"), "0");
    await apiJson("/api/output", "POST", { motor_left: 0, motor_right: 0 });
    showAlert("Rumble остановлен.");
  }));
  $("btn-clear-manual").addEventListener("click", safeButtonAction("btn-clear-manual", async () => {
    await apiJson("/api/output", "POST", { clear_override: true });
    showAlert("Manual-переопределения очищены.");
  }));
  ["mock-l2", "mock-r2", "mock-lx", "mock-ly"].forEach((id) => $(id).addEventListener("input", scheduleMockSend));
}

function wireAudioControls() {
  $("btn-live-start").addEventListener("click", safeButtonAction("btn-live-start", async () => {
    const st = await apiJson("/api/audio/live/start", "POST", { sink_mode: $("live-sink-mode").value });
    showAlert(`Live Audio-to-Haptics запущен (режим: ${st.sink_mode}).`);
  }));
  $("btn-live-stop").addEventListener("click", safeButtonAction("btn-live-stop", async () => {
    await apiJson("/api/audio/live/stop", "POST", {});
    showAlert("Live Audio-to-Haptics остановлен.");
  }));
  const sendHaptics = (btnId, runBurst) => safeButtonAction(btnId, async () => {
    const res = await apiJson("/api/audio/haptics", "POST", {
      crossover_hz: Number($("hap-hz").value), haptics_gain: Number($("hap-gain").value),
      rumble_vcm_gain: Number($("hap-rumble").value), audio_to_haptics_enabled: $("hap-a2h").checked,
      rumble_to_vcm_enabled: $("hap-r2v").checked, run_test_burst: runBurst,
    });
    showAlert(res.burst
      ? `4-ch PCM: ${res.burst.pcm_4ch_bytes}B, VCM RMS: ${res.burst.vcm_rms_left}/${res.burst.vcm_rms_right}`
      : "Параметры Audio-to-Haptics обновлены.");
  });
  $("btn-hap-save").addEventListener("click", sendHaptics("btn-hap-save", false));
  $("btn-hap-burst").addEventListener("click", sendHaptics("btn-hap-burst", true));

  const runMicTest = (btnId, signalMode) => safeButtonAction(btnId, async () => {
    const res = await apiJson("/api/audio/mic-dsp", "POST", {
      enabled: true, hpf_cutoff_hz: Number($("mic-hpf").value),
      open_threshold_db: Number($("mic-open").value), close_threshold_db: Number($("mic-close").value),
      boost_db: Number($("mic-boost").value), run_test_signal: true, signal_mode: signalMode,
    });
    if (res.test) {
      showAlert(`Mic DSP (${signalMode}): gate_open=${res.test.telemetry.gate_open}, out=${res.test.telemetry.output_rms_db} dB`);
    }
  });
  $("btn-mic-speech").addEventListener("click", runMicTest("btn-mic-speech", "speech_plus_rumble"));
  $("btn-mic-noise").addEventListener("click", runMicTest("btn-mic-noise", "quiet_noise"));
}

function wireCoreControls() {
  wireTabNavigation();
  const dismissBtn = $("btn-dismiss-alert");
  if (dismissBtn) dismissBtn.addEventListener("click", dismissAlert);
  [
    ["inp-rumble-l", "lbl-rumble-l"], ["inp-rumble-r", "lbl-rumble-r"], ["inp-pled", "lbl-pled"],
    ["mock-l2", "lbl-mock-l2"], ["mock-r2", "lbl-mock-r2"], ["mock-lx", "lbl-mock-lx"],
    ["mock-ly", "lbl-mock-ly"], ["trig-pos", "lbl-t-pos"], ["trig-end", "lbl-t-end"],
    ["trig-str", "lbl-t-str"], ["trig-freq", "lbl-t-freq"], ["trig-snap", "lbl-t-snap"],
    ["trig-f1", "lbl-t-f1"], ["trig-f2", "lbl-t-f2"], ["trig-ampa", "lbl-t-ampa"],
    ["trig-ampb", "lbl-t-ampb"], ["trig-period", "lbl-t-period"], ["hap-hz", "lbl-hap-hz"],
    ["hap-gain", "lbl-hap-gain"], ["hap-rumble", "lbl-hap-rumble"], ["mic-hpf", "lbl-mic-hpf"],
    ["mic-open", "lbl-mic-open"], ["mic-close", "lbl-mic-close"], ["mic-boost", "lbl-mic-boost"],
    ["tel-sim-spd", "lbl-tel-spd"], ["tel-sim-rpm", "lbl-tel-rpm"], ["tel-sim-brk", "lbl-tel-brk"],
  ].forEach(([i, l]) => {
    const el = $(i);
    if (el) el.addEventListener("input", () => { setText($(l), el.value); });
  });
  wireConnectionAndOutputControls();
  wireAudioControls();
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && (!window.DSB.ws || window.DSB.ws.readyState === WebSocket.CLOSED)) {
      wsReconnectAttempt = 0;
      connectWebSocket();
    }
  });
}

window.addEventListener("DOMContentLoaded", async () => {
  try {
    wireCoreControls();
    const initial = await apiJson("/api/state");
    renderSnapshot(initial);
  } catch (err) {
    showAlert(`Ошибка инициализации: ${err.message || String(err)}`, "error");
  }
  connectWebSocket();
});
