/* DS5SenseLink v0.8.4 — Core UI, WS Fan-Out, Connection & Audio/Output Controls (CSP-safe) */
"use strict";
const $ = (id) => document.getElementById(id);
const LOOPBACK_MODE_LABELS = {
  process_loopback: "Захват процесса",
  system_loopback_fallback: "Системный звук",
};
const MOCK_THROTTLE_MS = 45, WS_BASE_BACKOFF_MS = 500, WS_MAX_BACKOFF_MS = 15000, ALERT_INFO_TTL_MS = 4500;
let csrfTokenPromise = null, alertAutoTimer = null, alertPaused = false, alertCurrentKind = "info", alertCurrentText = "", alertCurrentUndo = null, alertCurrentUndoLabel = "";
let profilesReqCache = null, modCatalogReqCache = null, wsReconnectTimer = null, wsReconnectAttempt = 0, wsHasConnectedOnce = false, wsTelemetryEpoch = 0;
let lastConnected = null, lastConnMode = null, lastIsMock = true, lastManualPause = false, lastLiveHapRunning = false, lastBatAnnounceKey = "";
let policyInFlight = 0, policyGen = 0, mockInFlight = false, mockPending = false, mockThrottleTimer = null, lastMockSentAt = 0;
let lastCurveKey = "", lastAppliedCurves = { left: Array(10).fill(0), right: Array(10).fill(0) }, lastLiveTriggers = { l2: 0, r2: 0 }, localTriggerPreview = null;
const toastItems = [];
function finiteNum(val, fallback = 0) {
  if (val === null || val === undefined || val === "" || typeof val === "boolean") return fallback;
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}
const on = (id, ev, fn) => { const n = $(id); if (n) n.addEventListener(ev, fn); };
const isSimpleUiMode = () => Boolean(document.documentElement && document.documentElement.dataset && document.documentElement.dataset.uiMode === "simple");
const i18nTxt = (raw) => (window.DSB_I18N && typeof window.DSB_I18N.getLang === "function" && window.DSB_I18N.getLang() === "en" && typeof window.DSB_I18N.t === "function" ? window.DSB_I18N.t(raw) : raw);
function setText(el, value) {
  if (!el) return;
  const raw = String(value);
  el._dsbRawText = raw;
  const next = i18nTxt(raw);
  if (el.textContent !== next) el.textContent = next;
}
function setClass(el, cls) { if (el && el.className !== cls) el.className = cls; }
function setAttr(el, name, value) {
  if (!el) return;
  const raw = String(value);
  const next = (name === "aria-label" || name === "title" || name === "placeholder") ? i18nTxt(raw) : raw;
  if (el.getAttribute(name) !== next) el.setAttribute(name, next);
}
function announceLive(message, level = "polite") {
  const txt = i18nTxt(String(message || "").trim());
  const node = $(level === "assertive" ? "dsb-live-assertive" : "dsb-live-polite");
  if (!node || !txt) return;
  if (node.textContent === txt) {
    node.textContent = "";
    const push = () => { node.textContent = txt; };
    if (typeof window.requestAnimationFrame === "function") window.requestAnimationFrame(push); else push();
  } else node.textContent = txt;
}
function clearAlertTimer() { if (alertAutoTimer !== null) { clearTimeout(alertAutoTimer); alertAutoTimer = null; } }
function scheduleAlertAutoDismiss(ttl = ALERT_INFO_TTL_MS) {
  clearAlertTimer();
  if (alertCurrentKind !== "info" || alertPaused) return;
  alertAutoTimer = setTimeout(() => { alertAutoTimer = null; dismissAlert(); }, ttl);
}
function renderToastStack() {
  const host = $("dsb-toast-stack");
  if (!host || typeof document.createElement !== "function") return;
  host.replaceChildren();
  toastItems.slice(-2).forEach((item) => {
    const row = document.createElement("div");
    row.className = `alert dsb-toast-item ${item.kind === "error" ? "alert-error" : item.kind === "warn" ? "alert-warn" : ""}`.trim();
    const sp = document.createElement("span"); sp.textContent = i18nTxt(item.text); row.append(sp);
    if (item.onUndo) {
      const ub = document.createElement("button");
      Object.assign(ub, { type: "button", className: "btn btn-secondary btn-xs dsb-toast-undo", textContent: i18nTxt(item.undoLabel || "Отменить") });
      ub.addEventListener("click", async () => { const fn = item.onUndo; item.onUndo = null; const idx = toastItems.indexOf(item); if (idx >= 0) toastItems.splice(idx, 1); renderToastStack(); try { await fn(); } catch (e) { showAlert(e.message || String(e), "error"); } });
      row.append(ub);
    }
    const cb = document.createElement("button");
    Object.assign(cb, { type: "button", className: "alert-close dsb-toast-close", textContent: "×" });
    cb.setAttribute("aria-label", i18nTxt("Закрыть уведомление"));
    cb.addEventListener("click", () => { const idx = toastItems.indexOf(item); if (idx >= 0) { toastItems.splice(idx, 1); renderToastStack(); } });
    row.append(cb);
    host.append(row);
  });
}
function dismissAlert() {
  clearAlertTimer();
  alertCurrentText = ""; alertCurrentUndo = null; alertCurrentUndoLabel = "";
  const kept = toastItems.filter((it) => it.kind === "error" || it.kind === "warn");
  if (kept.length !== toastItems.length) { toastItems.length = 0; toastItems.push(...kept); renderToastStack(); }
  const el = $("banner-alert");
  if (!el) return;
  const hadFocus = typeof el.contains === "function" && el.contains(document.activeElement);
  el.classList.add("hidden");
  setText($("banner-alert-text"), "");
  const oldUndo = el.querySelector && el.querySelector(".dsb-toast-undo");
  if (oldUndo) oldUndo.remove();
  if (!hadFocus) return;
  const tabEl = typeof document.querySelector === "function" ? document.querySelector('[role="tab"][aria-selected="true"]') : null;
  const tgt = (tabEl && tabEl.offsetParent !== null) ? tabEl : ($("easy-mode-simple") && $("easy-mode-simple").offsetParent !== null ? $("easy-mode-simple") : $("main-content"));
  if (tgt && typeof tgt.focus === "function") tgt.focus();
}
function showAlert(message, kind = "info", opts = null) {
  const el = $("banner-alert");
  const txt = kind === "error" && window.DSB_RU && typeof window.DSB_RU.translateError === "function"
    ? window.DSB_RU.translateError(message) : String(message || "");
  announceLive(txt, kind === "error" ? "assertive" : "polite");
  if (!el) return;
  if (!el.classList.contains("hidden") && alertCurrentText && alertCurrentText !== txt) {
    const prev = { text: alertCurrentText, kind: alertCurrentKind, onUndo: alertCurrentUndo, undoLabel: alertCurrentUndoLabel };
    toastItems.push(prev); while (toastItems.length > 2) toastItems.shift();
    renderToastStack();
    if (prev.kind === "info") setTimeout(() => { const i = toastItems.indexOf(prev); if (i >= 0) { toastItems.splice(i, 1); renderToastStack(); } }, 2600);
  }
  alertCurrentKind = kind; alertCurrentText = txt;
  const hasUndo = opts && typeof opts.onUndo === "function";
  alertCurrentUndo = hasUndo ? opts.onUndo : null; alertCurrentUndoLabel = (opts && opts.undoLabel) || "";
  const cls = `alert ${kind === "error" ? "alert-error" : kind === "warn" ? "alert-warn" : ""}`.trim();
  setClass(el, cls);
  setAttr(el, "data-alert-kind", kind);
  setText($("banner-alert-text") || el, txt);
  const oldUndo = el.querySelector && el.querySelector(".dsb-toast-undo");
  if (oldUndo) oldUndo.remove();
  if (hasUndo && typeof document.createElement === "function") {
    const uBtn = document.createElement("button");
    Object.assign(uBtn, { type: "button", className: "btn btn-secondary btn-xs dsb-toast-undo", textContent: i18nTxt(opts.undoLabel || "Отменить") });
    uBtn.addEventListener("click", async () => { dismissAlert(); try { await opts.onUndo(); } catch (e) { showAlert(e.message || String(e), "error"); } });
    const closeB = $("btn-dismiss-alert");
    if (closeB && closeB.parentNode === el) el.insertBefore(uBtn, closeB); else el.append(uBtn);
  }
  const ttl = (opts && opts.ttlMs) || (hasUndo ? 5500 : ALERT_INFO_TTL_MS);
  if (kind === "info") scheduleAlertAutoDismiss(ttl);
  else clearAlertTimer();
}
async function parseJsonResponse(resp) {
  const ct = (resp.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) {
    const text = (await resp.text()).trim();
    throw new Error(!resp.ok ? (text ? `HTTP ${resp.status}: ${text.slice(0, 140)}` : `HTTP ${resp.status}`) : `Unexpected non-JSON response (HTTP ${resp.status})`);
  }
  let payload = null;
  try { payload = await resp.json(); } catch (_err) { throw new Error(`Invalid JSON response (HTTP ${resp.status})`); }
  if (!resp.ok || !payload || !payload.ok) {
    const rawErr = (payload && payload.error) || `HTTP ${resp.status}`, errCode = (payload && payload.error_code) || "";
    const msg = window.DSB_RU && typeof window.DSB_RU.translateError === "function" ? window.DSB_RU.translateError(rawErr, errCode) : rawErr;
    const err = new Error(msg); err.errorCode = errCode; err.status = resp.status; throw err;
  }
  return payload;
}
const LOCAL_FETCH_TIMEOUT_MS = 12000, EXTERNAL_FETCH_TIMEOUT_MS = 55000;
const fetchTimeoutForUrl = (url) => (/\/api\/(catalog\/sync|mods\/(download|smart-install|install|install-bundle|upload-zip))/.test(String(url || "")) ? EXTERNAL_FETCH_TIMEOUT_MS : LOCAL_FETCH_TIMEOUT_MS);
async function fetchWithTimeout(url, options = {}, timeoutMs = null) {
  const limit = timeoutMs || fetchTimeoutForUrl(url);
  if (typeof AbortController !== "function") return fetch(url, options);
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), limit);
  try { return await fetch(url, { ...options, signal: ctrl.signal }); } catch (err) {
    if (err && err.name === "AbortError") { const te = new Error("Превышено время ожидания ответа сервера."); te.errorCode = "UPSTREAM_TIMEOUT"; throw te; }
    throw err;
  } finally { clearTimeout(timer); }
}
async function ensureCsrfToken() {
  if (window.DSB.csrfToken) return window.DSB.csrfToken;
  if (!csrfTokenPromise) {
    const p = fetchWithTimeout("/api/state", {}, LOCAL_FETCH_TIMEOUT_MS).then((r) => parseJsonResponse(r)).then((pl) => {
      if (pl.data && pl.data.csrf_token) window.DSB.csrfToken = pl.data.csrf_token;
      return window.DSB.csrfToken || "";
    }).finally(() => { if (csrfTokenPromise === p) csrfTokenPromise = null; });
    csrfTokenPromise = p;
  }
  return csrfTokenPromise;
}
async function fetchWithCsrf(url, buildOptions) {
  const attempt = async () => fetchWithTimeout(url, buildOptions(await ensureCsrfToken()));
  let resp = await attempt();
  if (resp.status === 403 && (await resp.clone().text()).toLowerCase().includes("csrf")) { window.DSB.csrfToken = null; resp = await attempt(); }
  return parseJsonResponse(resp);
}
async function apiJson(url, method = "GET", body = null) {
  if (method === "GET") {
    const payload = await parseJsonResponse(await fetchWithTimeout(url, { method }));
    if (url === "/api/state" && payload.data && payload.data.csrf_token) window.DSB.csrfToken = payload.data.csrf_token;
    return payload.data;
  }
  const serialized = JSON.stringify(body === null ? {} : body);
  return (await fetchWithCsrf(url, (token) => ({ method, headers: token ? { "Content-Type": "application/json", "X-CSRF-Token": token } : { "Content-Type": "application/json" }, body: serialized }))).data;
}
function getProfilesCached(force = false) {
  if (force || !profilesReqCache) { const p = window.DSB.apiJson("/api/profiles").finally(() => { if (profilesReqCache === p) profilesReqCache = null; }); profilesReqCache = p; }
  return profilesReqCache;
}
function getModCatalogCached(force = false) {
  if (force || !modCatalogReqCache) { const p = window.DSB.apiJson("/api/mods/catalog").finally(() => { if (modCatalogReqCache === p) modCatalogReqCache = null; }); modCatalogReqCache = p; }
  return modCatalogReqCache;
}
function safeButtonAction(btnOrId, fn) {
  const btn = typeof btnOrId === "string" ? $(btnOrId) : btnOrId;
  return async (...args) => {
    if (btn && btn.disabled) return;
    const prevBtn = window.DSB._lastActionBtn || null;
    if (btn) {
      if (btn._doneTimer) { clearTimeout(btn._doneTimer); btn._doneTimer = null; }
      if (typeof btn.removeAttribute === "function") btn.removeAttribute("data-state");
      window.DSB._lastActionBtn = btn; btn.disabled = true;
      setAttr(btn, "aria-busy", "true"); setAttr(btn, "data-busy", "true");
    }
    let ok = false;
    try {
      const outcome = await fn(...args);
      ok = outcome !== false;
    } catch (err) {
      const msg = window.DSB_RU && typeof window.DSB_RU.translateError === "function"
        ? window.DSB_RU.translateError(err) : (err.message || String(err));
      showAlert(msg, "error");
    } finally {
      if (btn) {
        if (typeof btn.removeAttribute === "function") { btn.removeAttribute("aria-busy"); btn.removeAttribute("data-busy"); }
        const keepOff = (btn.id === "btn-apply-output" && lastConnected === false && !lastIsMock)
          || (typeof window.DSB.shouldKeepDisabled === "function" && Boolean(window.DSB.shouldKeepDisabled(btn)));
        btn.disabled = keepOff;
        const pendingFocus = window.DSB._pendingFocusReturn === btn;
        if (pendingFocus) window.DSB._pendingFocusReturn = null;
        const wantFocus = pendingFocus || !document.activeElement || document.activeElement === document.body;
        if (!keepOff && wantFocus && btn.isConnected !== false && btn.offsetParent !== null && typeof btn.focus === "function") btn.focus();
        if (ok && !keepOff) {
          setAttr(btn, "data-state", "done");
          btn._doneTimer = setTimeout(() => {
            btn._doneTimer = null;
            if (typeof btn.getAttribute === "function" && btn.getAttribute("data-state") === "done" && typeof btn.removeAttribute === "function") btn.removeAttribute("data-state");
          }, 900);
        }
      }
      if (window.DSB._lastActionBtn === btn) window.DSB._lastActionBtn = prevBtn;
    }
  };
}
function rgbToHex(r, g, b) {
  return "#" + [r, g, b]
    .map((v) => Math.max(0, Math.min(255, Math.round(Number(v) || 0))).toString(16).padStart(2, "0"))
    .join("");
}
function hexToRgb(hex) {
  const clean = String(hex || "").replace("#", "");
  return [
    parseInt(clean.slice(0, 2), 16) || 0,
    parseInt(clean.slice(2, 4), 16) || 0,
    parseInt(clean.slice(4, 6), 16) || 0,
  ];
}
function drawForceCurve(leftCurve, rightCurve, preview = localTriggerPreview, force = false) {
  const canvas = $("curve-canvas");
  if (!canvas || isSimpleUiMode()) return;
  const trigPanel = $("tab-triggers");
  if (!force && trigPanel && trigPanel.hidden) return;
  if (canvas._dsbCssW !== undefined ? canvas._dsbCssW <= 0 : canvas.offsetParent === null) return;
  const lPts = Array.isArray(leftCurve) && leftCurve.length === 10 ? leftCurve : Array(10).fill(0);
  const rPts = Array.isArray(rightCurve) && rightCurve.length === 10 ? rightCurve : Array(10).fill(0);
  const fc = typeof window.DSB.isForcedColors === "function" ? window.DSB.isForcedColors() : false;
  const theme = (document.documentElement && document.documentElement.getAttribute("data-theme")) || "dark";
  const pKey = preview && Array.isArray(preview.curve) ? `${preview.side || ""}:${preview.curve.join(",")}` : "";
  const nextKey = `${lPts.join(",")}|${rPts.join(",")}|${pKey}|${lastLiveTriggers.l2}|${lastLiveTriggers.r2}|${window.devicePixelRatio || 1}|${fc}|${theme}`;
  if (!force && nextKey === lastCurveKey) return;
  lastCurveKey = nextKey;
  if (typeof window.DSB.drawForceCurveEnhanced === "function") {
    window.DSB.drawForceCurveEnhanced(canvas, lPts, rPts, preview, lastLiveTriggers.l2, lastLiveTriggers.r2);
    return;
  }
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#94a3b8";
  ctx.font = "11px system-ui";
  ctx.fillText("L2 (Cyan) · R2 (Rose) — Сила 0..8 по 10 зонам хода (0..9)", 32, canvas.height - 6);
}
function setLocalTriggerPreview(preview) {
  localTriggerPreview = preview;
  drawForceCurve(lastAppliedCurves.left, lastAppliedCurves.right, localTriggerPreview);
}
window.DSB = {
  presets: {}, profiles: [], games: [], mods: [], csrfToken: null, lastSnapshot: null, ws: null,
  setText, setClass, setAttr, showAlert, dismissAlert, announceLive, parseJsonResponse, ensureCsrfToken,
  fetchWithCsrf, apiJson, safeButtonAction, drawForceCurve, setLocalTriggerPreview,
  getProfilesCached, getModCatalogCached,
  renderTelemetrySnapshot: null, renderDsxStats: null, shouldKeepDisabled: null, renderSnapshot,
  rerenderProSnapshot: () => { if (window.DSB.lastSnapshot) renderSnapshot(window.DSB.lastSnapshot); },
};
window.DSB_API = {
  apiJson, fetchWithCsrf, ensureCsrfToken, parseJsonResponse, renderSnapshot, showAlert, safeButtonAction, announceLive,
  isWsOpen: () => Boolean(window.DSB.ws && window.DSB.ws.readyState === WebSocket.OPEN), getLastSnapshot: () => window.DSB.lastSnapshot };
function renderSvgController(inp, out, connected, triggerFeedback) {
  if (window.DSB_SVG && typeof window.DSB_SVG.updateDualSenseSvg === "function") { window.DSB_SVG.updateDualSenseSvg("svg", inp, out, connected, { triggerFeedback }); return; }
  const svg = $("ds-svg"); if (svg) svg.classList.toggle("disconnected", !connected);
  setAttr($("svg-l2-fill"), "width", Math.round((Math.max(0, Math.min(255, finiteNum(inp.l2))) / 255) * 76));
  setAttr($("svg-r2-fill"), "width", Math.round((Math.max(0, Math.min(255, finiteNum(inp.r2))) / 255) * 76));
  const stick = (v) => Math.max(0, Math.min(255, finiteNum(v, 128)));
  setAttr($("svg-ls-dot"), "cx", 155 + Math.round((stick(inp.lx) - 128) / 8)); setAttr($("svg-ls-dot"), "cy", 160 + Math.round((stick(inp.ly) - 128) / 8));
  setAttr($("svg-rs-dot"), "cx", 285 + Math.round((stick(inp.rx) - 128) / 8)); setAttr($("svg-rs-dot"), "cy", 160 + Math.round((stick(inp.ry) - 128) / 8));
  const rgb = Array.isArray(out.lightbar_rgb) && out.lightbar_rgb.length >= 3 ? out.lightbar_rgb : [0, 112, 243];
  const hexColor = rgbToHex(rgb[0], rgb[1], rgb[2]);
  setAttr($("svg-lightbar-l"), "stroke", hexColor); setAttr($("svg-lightbar-r"), "stroke", hexColor);
  const t0 = inp.touch_0;
  if (t0 && t0.active) {
    setAttr($("svg-touch-0"), "cx", 156 + Math.round((Math.min(1919, Math.max(0, finiteNum(t0.x))) / 1919) * 128));
    setAttr($("svg-touch-0"), "cy", 60 + Math.round((Math.min(1079, Math.max(0, finiteNum(t0.y))) / 1079) * 58));
    setAttr($("svg-touch-0"), "opacity", "1");
  } else setAttr($("svg-touch-0"), "opacity", "0");
}
function renderLiveHapticsStatus(live, standbyNoHw = false) {
  const badge = $("live-hap-badge"), errEl = $("live-hap-error");
  if (live.pause_reason === "device_reconnecting" || live.reconnecting) { setText(badge, "Переподключение"); setClass(badge, "badge badge-warn"); }
  else if (live.paused) { setText(badge, `Пауза (${live.pause_reason || "yield"})`); setClass(badge, "badge badge-warn"); }
  else if (live.running) {
    const sm = standbyNoHw && String(live.sink_mode || "").toLowerCase() === "mock" ? "ожидание DualSense" : (live.sink_mode || "active");
    setText(badge, `LIVE: ${sm}`); setClass(badge, standbyNoHw ? "badge badge-warn" : "badge badge-ok");
  } else if (live.last_error) { setText(badge, "Ошибка"); setClass(badge, "badge badge-error"); }
  else { setText(badge, "Остановлен"); setClass(badge, "badge badge-info"); }
  if (!errEl) return;
  if (live.last_error) { setText(errEl, live.last_error); errEl.classList.remove("hidden"); }
  else if (!errEl.classList.contains("hidden")) { setText(errEl, ""); errEl.classList.add("hidden"); }
}
function renderAudioSnapshot(audio, standbyNoHw = false) {
  const lb = audio.loopback || {}, lbMode = lb.mode || "unknown", lbEl = $("loopback-badge");
  setText(lbEl, LOOPBACK_MODE_LABELS[lbMode] || lbMode); setAttr(lbEl, "title", lbMode); setAttr(lbEl, "data-mode", lbMode);
  const warnEl = $("loopback-warning");
  if (warnEl) { if (lb.warning) { setText(warnEl, lb.warning); warnEl.classList.remove("hidden"); } else if (!warnEl.classList.contains("hidden")) warnEl.classList.add("hidden"); }
  const vcm = Array.isArray(audio.vcm_rms) ? audio.vcm_rms : [0, 0];
  setText($("m-vcm-l"), finiteNum(vcm[0]).toFixed(3)); setText($("m-vcm-r"), finiteNum(vcm[1]).toFixed(3));
  if (audio.last_bt_tlv_0x12_hex) setText($("bt-tlv-hex"), audio.last_bt_tlv_0x12_hex);
  const live = audio.live_haptics || {};
  renderLiveHapticsStatus(live, standbyNoHw);
  const rmsL = Math.max(0, finiteNum(live.rms_left)), rmsR = Math.max(0, finiteNum(live.rms_right));
  setText($("m-live-l"), rmsL.toFixed(3)); setText($("m-live-r"), rmsR.toFixed(3));
  const mL = $("meter-vcm-l"), mR = $("meter-vcm-r"), cL = Math.min(1, rmsL), cR = Math.min(1, rmsR);
  if (mL && mL.value !== cL) mL.value = cL; if (mR && mR.value !== cR) mR.value = cR;
  setText($("m-live-frames"), live.frames_processed || 0);
  setText($("m-live-bt"), live.bt_packets_sent || 0);
  lastLiveHapRunning = Boolean(live.running);
  const ovHapBtn = $("btn-overview-live-haptics");
  if (ovHapBtn) {
    setAttr(ovHapBtn, "aria-pressed", String(lastLiveHapRunning));
    setText(ovHapBtn, lastLiveHapRunning ? "🎵 Хаптика: Вкл" : "🎵 Хаптика: Выкл");
    setClass(ovHapBtn, lastLiveHapRunning ? "btn btn-primary btn-xs" : "btn btn-ghost btn-xs");
  }
  if (!isSimpleUiMode() && window.DSB_WIDGETS && typeof window.DSB_WIDGETS.pushVcmSample === "function") {
    window.DSB_WIDGETS.pushVcmSample(rmsL, rmsR, audio.last_bt_tlv_0x12_hex || "");
  }
  const mic = audio.mic_telemetry || {};
  const fmtDb = (v) => { const n = finiteNum(v, NaN); return Number.isFinite(n) ? `${n} дБ` : "—"; };
  setText($("m-mic-in"), fmtDb(mic.input_rms_db)); setText($("m-mic-out"), fmtDb(mic.output_rms_db));
  setText($("m-mic-gain"), fmtDb(mic.gate_gain_db));
  const micPeak = finiteNum(mic.peak_level, NaN);
  setText($("m-mic-peak"), Number.isFinite(micPeak) ? micPeak : "—");
  setText($("mic-gate-badge"), mic.gate_open ? "Шумодав: открыт" : "Шумодав: закрыт (−30 дБ)");
}
function renderBatteryPill(inp, connected) {
  const pill = $("pill-battery");
  if (!connected) { setText(pill, "Батарея: —"); setClass(pill, "pill pill-info"); lastBatAnnounceKey = ""; return; }
  const pct = finiteNum(inp.battery_percent, NaN), st = inp.battery_status || "discharging";
  let aKey = "", aMsg = "";
  if (st === "error") { setText(pill, "Батарея: ошибка"); setClass(pill, "pill pill-error"); aKey = "error"; aMsg = "Ошибка чтения батареи DualSense."; }
  else if (st === "unknown" || !Number.isFinite(pct)) { setText(pill, "Батарея: —"); setClass(pill, "pill pill-info"); }
  else if (st === "charging") { setText(pill, `Батарея: ${Math.round(pct)}% ⚡`); setClass(pill, "pill pill-accent"); aKey = "charging"; aMsg = `DualSense заряжается (${Math.round(pct)}%).`; }
  else if (st === "full") { setText(pill, `Батарея: ${Math.round(pct)}% (полная)`); setClass(pill, "pill pill-ok"); aKey = "full"; aMsg = "Батарея DualSense заряжена на 100%."; }
  else { setText(pill, `Батарея: ${Math.round(pct)}%`); setClass(pill, pct <= 15 ? "pill pill-warn" : "pill pill-ok"); if (pct <= 15) { aKey = "low"; aMsg = `Низкий заряд DualSense: ${Math.round(pct)}%.`; } else aKey = "ok"; }
  if (aKey && aKey !== lastBatAnnounceKey) { if (lastBatAnnounceKey && aMsg) announceLive(aMsg, "polite"); lastBatAnnounceKey = aKey; }
}
function renderDeviceMeta(dev, snap = null) {
  const box = $("device-hw-meta");
  if (!box) return;
  const parts = [];
  const brev = snap && snap.board_revision;
  const dongle = snap && snap.ds5_dongle;
  if (brev && brev.bdm_revision) parts.push(`Ревизия: ${brev.bdm_revision}`);
  if (dongle && dongle.detected) {
    const fw = dongle.firmware_version ? ` v${dongle.firmware_version}` : "";
    const rssiVal = finiteNum(dongle.rssi_dbm, NaN);
    const rssi = Number.isFinite(rssiVal) ? ` · ${rssiVal} dBm` : "";
    parts.push(`DS5Dongle${fw}${rssi}`);
  }
  if (dev.mac_address) parts.push(`MAC: ${dev.mac_address}`);
  if (dev.firmware_version) parts.push(`FW: ${dev.firmware_version}`);
  if (dev.update_version) parts.push(`Update: ${dev.update_version}`);
  if (dev.hardware_info) parts.push(`HW: ${dev.hardware_info}`);
  if (dev.build_date) parts.push(`Build: ${dev.build_date}`);
  if (dev.serial) parts.push(`S/N: ${dev.serial === "<redacted>" ? "<скрыто>" : dev.serial}`);
  if (brev && brev.firmware_advisory) parts.push(`Совет: ${brev.firmware_advisory}`);
  if (parts.length) { setText($("m-hw-meta"), parts.join(" · ")); box.classList.remove("hidden"); }
  else box.classList.add("hidden");
}
function syncPolicyControlsFromSnapshot(arb, connMode, isMock, force = false) {
  if (!force && policyInFlight > 0) return;
  const active = force ? null : document.activeElement;
  const setChk = (id, val) => { const el = $(id); if (el && active !== el && el.checked !== val) el.checked = val; };
  setChk("conn-auto-profile", arb.auto_profile_enabled !== false);
  setChk("conn-force-override", Boolean(arb.force_override_native));
  setChk("conn-rdr2-direct-yield", (arb.direct_hid_yield_games || []).includes("rdr2"));
  if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.renderYieldGamesList === "function") {
    window.DSB_WIDGETS.renderYieldGamesList(arb, force);
  }
  const simSel = $("conn-sim-mode");
  if (simSel) {
    simSel.disabled = !isMock;
    if (isMock && active !== simSel && ["mock", "usb", "bluetooth"].includes(connMode) && simSel.value !== connMode) {
      simSel.value = connMode;
    }
  }
}
function announceConnectionTransitions(connected, connMode) {
  if (lastConnected !== null && lastConnected !== connected) {
    showAlert(connected ? `Контроллер DualSense подключён (${connMode.toUpperCase()}).` : "Контроллер DualSense отключён — автоматический поиск подключения…", connected ? "info" : "warn");
  } else if (connected && lastConnMode !== null && lastConnMode !== connMode && (lastConnMode === "usb" || lastConnMode === "bluetooth") && (connMode === "usb" || connMode === "bluetooth")) {
    showAlert(`Режим связи переключён: ${lastConnMode.toUpperCase()} → ${connMode.toUpperCase()}.`, "info");
  }
  lastConnected = connected; lastConnMode = connMode;
}
function renderConnectionAndYieldStatus(connected, connMode, arb, isMock, standbyNoHw, manualPause = false) {
  const devPill = $("pill-device");
  if (!connected) { setText(devPill, standbyNoHw ? "Ожидание DualSense" : "Отключён · поиск…"); setClass(devPill, "pill pill-warn"); }
  else { setText(devPill, `Связь: ${connMode.toUpperCase()}`); setClass(devPill, connMode === "usb" || connMode === "bluetooth" ? "pill pill-ok" : "pill pill-info"); }
  const discBanner = $("hw-disconnect-banner");
  if (discBanner) discBanner.classList.toggle("hidden", connected);
  const applyOutBtn = $("btn-apply-output");
  if (applyOutBtn && applyOutBtn.getAttribute("aria-busy") !== "true") {
    applyOutBtn.disabled = !connected && !isMock;
  }
  const yieldPill = $("pill-yield"), yieldBadge = $("conn-yield-badge");
  const isPaused = Boolean(manualPause || arb.manual_pause);
  lastManualPause = isPaused;
  if (yieldPill) setAttr(yieldPill, "aria-pressed", String(isPaused));
  if (!connected) {
    setText(yieldPill, standbyNoHw ? "Мост: Ожидание" : "Ожидание контроллера"); setClass(yieldPill, "pill pill-warn pill-btn");
    setText(yieldBadge, standbyNoHw ? "Ожидание" : "Отключён"); setClass(yieldBadge, "badge badge-warn");
  } else if (isPaused) {
    setText(yieldPill, "Мост: Пауза"); setClass(yieldPill, "pill pill-warn pill-btn");
    setText(yieldBadge, "Пауза (вручную)"); setClass(yieldBadge, "badge badge-warn");
  } else if (arb.yield_active) {
    const lbl = `Уступка: ${arb.yield_reason || "native"}`;
    setText(yieldPill, lbl); setClass(yieldPill, "pill pill-warn pill-btn");
    setText(yieldBadge, lbl); setClass(yieldBadge, "badge badge-warn");
  } else {
    setText(yieldPill, "Мост: Активен"); setClass(yieldPill, "pill pill-ok pill-btn");
    setText(yieldBadge, `Активный мост (${connMode.toUpperCase()})`); setClass(yieldBadge, "badge badge-ok");
  }
}
function renderSnapshot(snap, opts = null) {
  if (!snap) return;
  window.DSB.lastSnapshot = snap;
  if (snap.csrf_token) window.DSB.csrfToken = snap.csrf_token;
  const verChip = $("app-version-chip");
  const verStr = snap.app_version || snap.version;
  if (verChip && verStr) setText(verChip, String(verStr).startsWith("v") ? String(verStr) : `v${verStr}`);
  const connected = snap.connected !== false, isMock = Boolean(snap.is_mock);
  const standbyNoHw = typeof window.DSB.isProStandbyNoHw === "function" && window.DSB.isProStandbyNoHw(snap);
  let viewSnap = standbyNoHw && typeof window.DSB.maskStandbySnapshot === "function" ? window.DSB.maskStandbySnapshot(snap) : (standbyNoHw ? { ...snap, connected: false, is_mock: false, input: {}, output: { ...(snap.output || {}), tx_count: 0, last_wire_hex: "" } } : snap);
  if (!standbyNoHw && isMock && snap.explicit_mock === false && viewSnap.multi_pad && viewSnap.multi_pad.connected_count === 0 && Array.isArray(viewSnap.multi_pad.slots) && viewSnap.multi_pad.slots[0]) {
    viewSnap = { ...viewSnap, multi_pad: { ...viewSnap.multi_pad, connected_count: 1, slots: viewSnap.multi_pad.slots.map((s, i) => (i === 0 && s ? { ...s, connected: true, connection_mode: "mock" } : s)) } };
  }
  const dev = snap.device || {}, inp = viewSnap.input || {}, out = viewSnap.output || {};
  const arb = snap.arbitration || {}, rec = snap.recorder || {};
  const effConnected = connected && !standbyNoHw, effMock = isMock && !standbyNoHw;
  const connMode = arb.connection_mode || dev.connection_mode || "—";
  lastIsMock = effMock;
  announceConnectionTransitions(effConnected, connMode);
  renderConnectionAndYieldStatus(effConnected, connMode, arb, effMock, standbyNoHw, Boolean(snap.manual_pause));
  const srcRaw = String(arb.active_source || "DEFAULT").trim() || "DEFAULT";
  const srcName = window.DSB_RU && typeof window.DSB_RU.formatSource === "function" ? window.DSB_RU.formatSource(srcRaw) : srcRaw;
  const srcLbl = String(arb.label || "").trim(), lowLbl = srcLbl.toLowerCase();
  const easyLblMap = { auto: "Авто", fps: "Шутер", race: "Гонки", story: "Сюжет", eco: "Эко" };
  const dispSrcLbl = lowLbl.startsWith("easy:") ? (easyLblMap[lowLbl.slice(5)] || lowLbl.slice(5)) : srcLbl;
  const srcTxt = !dispSrcLbl || dispSrcLbl.toLowerCase() === srcRaw.toLowerCase()
    ? `Слой: ${srcName}` : (lowLbl.startsWith("easy:") ? `Слой: ${dispSrcLbl}` : `Слой: ${srcName} (${dispSrcLbl})`);
  setText($("pill-source"), srcTxt);
  setAttr($("pill-source"), "title", srcTxt);
  renderBatteryPill(inp, effConnected);
  const rawProd = dev.product_name || "DualSense";
  setText($("device-mode-badge"), standbyNoHw ? "DualSense не подключён" : (effMock && rawProd.includes("Mock") ? "DualSense (Mock-симулятор)" : rawProd));
  renderDeviceMeta(standbyNoHw ? {} : dev, standbyNoHw ? null : snap);
  syncPolicyControlsFromSnapshot(arb, connMode, effMock);
  const simpleUi = isSimpleUiMode();
  if (!simpleUi) renderSvgController(inp, out, effConnected, viewSnap.trigger_feedback);
  setText($("m-tx"), out.tx_count ?? 0);
  const safeL2 = Math.round(Math.max(0, Math.min(255, finiteNum(inp.l2))));
  const safeR2 = Math.round(Math.max(0, Math.min(255, finiteNum(inp.r2))));
  setText($("m-triggers"), `${safeL2} / ${safeR2}`);
  const gyro = Array.isArray(inp.gyro) ? inp.gyro.slice(0, 3).map((n) => Math.round(finiteNum(n))) : [0, 0, 0];
  setText($("m-gyro"), gyro.join(", "));
  setText($("m-game"), arb.active_game || arb.foreground_exe || "—");
  setText($("wire-hex"), out.last_wire_hex || "—");
  lastLiveTriggers = { l2: safeL2, r2: safeR2 };
  lastAppliedCurves = { left: out.left_curve || Array(10).fill(0), right: out.right_curve || Array(10).fill(0) };
  if (!simpleUi) drawForceCurve(lastAppliedCurves.left, lastAppliedCurves.right, localTriggerPreview);
  renderAudioSnapshot(snap.audio || {}, standbyNoHw);
  const plFrames = window.DSB_RU ? window.DSB_RU.plRu(rec.frame_count || 0, "кадр", "кадра", "кадров") : `${rec.frame_count} кадров`;
  setText($("rec-status-badge"), rec.is_recording ? `REC (${plFrames})` : rec.last_recording_name ? `${rec.last_recording_name} (${rec.last_recording_frames})` : "Готов");
  if (snap.dsx_udp && typeof window.DSB.renderDsxStats === "function") window.DSB.renderDsxStats(snap.dsx_udp);
  if (snap.telemetry && typeof window.DSB.renderTelemetrySnapshot === "function") window.DSB.renderTelemetrySnapshot(snap.telemetry);
  const mockPanel = $("mock-panel");
  if (mockPanel) mockPanel.classList.toggle("hidden", !effMock);
  if (window.DSB_EASY && typeof window.DSB_EASY.onSnapshot === "function") window.DSB_EASY.onSnapshot(snap);
  if (!(opts && opts.skipDispatch)) window.dispatchEvent(new CustomEvent("dsb:snapshot", { detail: viewSnap }));
}
function computeWsBackoffMs(attempt) {
  const exp = Math.min(WS_MAX_BACKOFF_MS, WS_BASE_BACKOFF_MS * Math.pow(2, attempt));
  const jittered = Math.round(exp * (0.75 + Math.random() * 0.5));
  return Math.max(WS_BASE_BACKOFF_MS / 2, Math.min(WS_MAX_BACKOFF_MS, jittered));
}
function scheduleWsReconnect() {
  if (wsReconnectTimer !== null) return;
  if (document.hidden) { setText($("pill-ws"), "WS: пауза (фон)"); setClass($("pill-ws"), "pill pill-warn"); return; }
  const delayMs = computeWsBackoffMs(wsReconnectAttempt);
  wsReconnectAttempt += 1;
  setText($("pill-ws"), `WS: повтор #${wsReconnectAttempt} (${(delayMs / 1000).toFixed(1)}с)…`);
  setClass($("pill-ws"), "pill pill-warn");
  wsReconnectTimer = setTimeout(() => { wsReconnectTimer = null; connectWebSocket(); }, delayMs);
}
function connectWebSocket() {
  if (wsReconnectTimer !== null) { clearTimeout(wsReconnectTimer); wsReconnectTimer = null; }
  const prev = window.DSB.ws;
  if (prev && (prev.readyState === WebSocket.OPEN || prev.readyState === WebSocket.CONNECTING)) return;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  let ws;
  try { ws = new WebSocket(`${proto}://${location.host}/ws`); } catch (_err) { scheduleWsReconnect(); return; }
  window.DSB.ws = ws;
  ws.addEventListener("open", () => {
    if (window.DSB.ws !== ws) return;
    const isReconnect = wsHasConnectedOnce;
    wsHasConnectedOnce = true; wsReconnectAttempt = 0;
    setText($("pill-ws"), "WS: подключено"); setClass($("pill-ws"), "pill pill-ok");
    if (isReconnect) {
      window.DSB.csrfToken = null;
      const reqEpoch = wsTelemetryEpoch;
      apiJson("/api/state").then((snap) => { if (wsTelemetryEpoch === reqEpoch) renderSnapshot(snap); }).catch(() => {});
    }
    if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
      window.dispatchEvent(new CustomEvent("dsb:ws-open", { detail: { reconnect: isReconnect } }));
    }
  });
  ws.addEventListener("message", (evt) => {
    if (window.DSB.ws !== ws) return;
    try { const msg = JSON.parse(evt.data); if (msg.type === "telemetry" && msg.data) { wsTelemetryEpoch += 1; renderSnapshot(msg.data); } }
    catch (_err) { /* ignore non-JSON pong */ }
  });
  ws.addEventListener("close", () => { if (window.DSB.ws !== ws) return; window.DSB.ws = null; scheduleWsReconnect(); });
}
async function flushMockInput() {
  if (mockInFlight) { mockPending = true; return; }
  mockInFlight = true; mockPending = false; lastMockSentAt = performance.now();
  try {
    await apiJson("/api/mock/input", "POST", {
      l2: Number($("mock-l2").value), r2: Number($("mock-r2").value),
      lx: Number($("mock-lx").value), ly: Number($("mock-ly").value),
    });
  } catch (_err) { /* ignore on real hardware */ } finally {
    mockInFlight = false;
    if (mockPending) { mockPending = false; scheduleMockSend(); }
  }
}
function scheduleMockSend() {
  const elapsed = performance.now() - lastMockSentAt;
  if (!mockInFlight && elapsed >= MOCK_THROTTLE_MS) {
    if (mockThrottleTimer !== null) { clearTimeout(mockThrottleTimer); mockThrottleTimer = null; }
    flushMockInput(); return;
  }
  mockPending = true;
  if (mockThrottleTimer === null) {
    mockThrottleTimer = setTimeout(() => { mockThrottleTimer = null; flushMockInput(); }, Math.max(0, MOCK_THROTTLE_MS - elapsed));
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
    if (alertCurrentKind === "info") dismissAlert();
    if (target === "triggers") {
      drawForceCurve(lastAppliedCurves.left, lastAppliedCurves.right, localTriggerPreview, true);
    }
    window.dispatchEvent(new CustomEvent("dsb:tab-change", { detail: { tab: target } }));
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
    const myGen = ++policyGen;
    policyInFlight += 1;
    try {
      const body = {
        auto_profile_enabled: $("conn-auto-profile").checked,
        force_override_native: $("conn-force-override").checked,
        toggle_direct_hid_game: "rdr2",
        toggle_direct_hid_enabled: $("conn-rdr2-direct-yield").checked,
      };
      if (lastIsMock) {
        body.simulated_connection_mode = $("conn-sim-mode").value;
      }
      await apiJson("/api/connection/policy", "POST", body);
      showAlert("Политика подключения и Auto-Yield обновлена.");
    } catch (err) {
      showAlert(err.message || String(err), "error");
      if (myGen === policyGen && window.DSB.lastSnapshot) {
        const snap = window.DSB.lastSnapshot;
        const arb = snap.arbitration || {};
        const cm = arb.connection_mode || (snap.device && snap.device.connection_mode) || "mock";
        syncPolicyControlsFromSnapshot(arb, cm, lastIsMock, true);
      }
    } finally {
      policyInFlight = Math.max(0, policyInFlight - 1);
    }
  };
  ["conn-sim-mode", "conn-auto-profile", "conn-force-override", "conn-rdr2-direct-yield"]
    .forEach((id) => on(id, "change", syncPolicy));
  on("btn-apply-output", "click", safeButtonAction("btn-apply-output", async () => {
    await apiJson("/api/output", "POST", {
      lightbar_rgb: hexToRgb($("inp-rgb").value), motor_left: Number($("inp-rumble-l").value),
      motor_right: Number($("inp-rumble-r").value), player_leds: Number($("inp-pled").value),
      mute_led: Number($("inp-mute-led").value), preserve_audio_haptics: $("inp-preserve-haptics").checked,
    });
    if (typeof window.DSB.clearDirtyControls === "function") window.DSB.clearDirtyControls("output");
    showAlert("Выходные параметры отправлены на контроллер.");
  }));
  on("btn-stop-rumble", "click", safeButtonAction("btn-stop-rumble", async () => {
    $("inp-rumble-l").value = "0"; $("inp-rumble-r").value = "0";
    setText($("lbl-rumble-l"), "0"); setText($("lbl-rumble-r"), "0");
    if (typeof window.DSB.syncRangeFill === "function") {
      window.DSB.syncRangeFill($("inp-rumble-l")); window.DSB.syncRangeFill($("inp-rumble-r"));
    }
    await apiJson("/api/output", "POST", { motor_left: 0, motor_right: 0 });
    if (typeof window.DSB.clearDirtyControls === "function") window.DSB.clearDirtyControls("output");
    showAlert("Rumble остановлен.");
  }));
  on("btn-clear-manual", "click", safeButtonAction("btn-clear-manual", async () => {
    const prevOut = window.DSB.lastSnapshot && window.DSB.lastSnapshot.output ? { ...window.DSB.lastSnapshot.output } : null;
    await apiJson("/api/output", "POST", { clear_override: true });
    if (typeof window.DSB.clearDirtyControls === "function") window.DSB.clearDirtyControls("output");
    const fresh = await apiJson("/api/state").catch(() => null);
    if (fresh) { renderSnapshot(fresh); if (typeof window.DSB.syncOutputControls === "function") window.DSB.syncOutputControls(fresh.output || {}); }
    showAlert("Manual-переопределения очищены.", "info", prevOut ? {
      undoLabel: "Отменить",
      onUndo: async () => {
        await apiJson("/api/output", "POST", { lightbar_rgb: prevOut.lightbar_rgb || [0, 112, 243], motor_left: prevOut.motor_left ?? prevOut.rumble_left ?? 0, motor_right: prevOut.motor_right ?? prevOut.rumble_right ?? 0, player_leds: prevOut.player_leds ?? 1, mute_led: prevOut.mute_led ?? 0 });
        showAlert("Ручной слой восстановлен.");
      },
    } : null);
  }));
  on("pill-yield", "click", safeButtonAction("pill-yield", async () => {
    const nextPaused = !lastManualPause;
    const res = await apiJson("/api/bridge/pause", "POST", { paused: nextPaused });
    const paused = Boolean(res && typeof res.manual_pause === "boolean" ? res.manual_pause : (res && typeof res.paused === "boolean" ? res.paused : nextPaused));
    lastManualPause = paused;
    if (res && res.state) renderSnapshot(res.state);
    else if (window.DSB.lastSnapshot) {
      const s = window.DSB.lastSnapshot, arb = (s.arbitration && typeof s.arbitration === "object") ? s.arbitration : {}, ez = (s.easy && typeof s.easy === "object") ? s.easy : {};
      const ya = res && typeof res.yield_active === "boolean" ? res.yield_active : paused;
      const yr = res && typeof res.yield_reason === "string" ? res.yield_reason : (paused ? "manual_pause" : "");
      renderSnapshot({ ...s, manual_pause: paused, arbitration: { ...arb, manual_pause: paused, yield_active: ya, yield_reason: yr }, easy: { ...ez, manual_pause: paused } });
    }
    showAlert(paused ? "Мост поставлен на паузу." : "Работа моста возобновлена.");
  }));
  on("btn-panic-stop", "click", safeButtonAction("btn-panic-stop", async () => {
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.runPanicReset === "function") return window.DSB_WIDGETS.runPanicReset();
    return false;
  }));
  on("btn-overview-live-haptics", "click", safeButtonAction("btn-overview-live-haptics", async () => {
    if (lastLiveHapRunning) {
      await apiJson("/api/audio/live/stop", "POST", {});
      lastLiveHapRunning = false; showAlert("Live Audio-to-Haptics остановлен.");
    } else {
      await apiJson("/api/audio/live/start", "POST", { sink_mode: "auto" });
      lastLiveHapRunning = true; showAlert("Live Audio-to-Haptics запущен.");
    }
    if (window.DSB.lastSnapshot) renderSnapshot({ ...window.DSB.lastSnapshot, audio: { ...(window.DSB.lastSnapshot.audio || {}), live_haptics: { ...((window.DSB.lastSnapshot.audio && window.DSB.lastSnapshot.audio.live_haptics) || {}), running: lastLiveHapRunning } } });
  }));
  ["mock-l2", "mock-r2", "mock-lx", "mock-ly"].forEach((id) => on(id, "input", scheduleMockSend));
}
function wireAudioControls() {
  on("btn-live-start", "click", safeButtonAction("btn-live-start", async () => {
    const st = await apiJson("/api/audio/live/start", "POST", { sink_mode: $("live-sink-mode").value });
    const sb = typeof window.DSB.isProStandbyNoHw === "function" && window.DSB.isProStandbyNoHw(window.DSB.lastSnapshot) && String(st.sink_mode || "").toLowerCase() === "mock";
    showAlert(`Live Audio-to-Haptics запущен (режим: ${sb ? "ожидание DualSense" : st.sink_mode}).`, sb ? "warn" : "info");
  }));
  on("btn-live-stop", "click", safeButtonAction("btn-live-stop", async () => {
    await apiJson("/api/audio/live/stop", "POST", {});
    showAlert("Live Audio-to-Haptics остановлен.");
  }));
  const sendHaptics = (btnId, runBurst) => safeButtonAction(btnId, async () => {
    const res = await apiJson("/api/audio/haptics", "POST", {
      crossover_hz: Number($("hap-hz").value), haptics_gain: Number($("hap-gain").value),
      rumble_vcm_gain: Number($("hap-rumble").value), audio_to_haptics_enabled: $("hap-a2h").checked,
      rumble_to_vcm_enabled: $("hap-r2v").checked, run_test_burst: runBurst,
    });
    if (typeof window.DSB.clearDirtyControls === "function") window.DSB.clearDirtyControls("haptics");
    showAlert(res.burst
      ? `4-ch PCM: ${res.burst.pcm_4ch_bytes}B, VCM RMS: ${res.burst.vcm_rms_left}/${res.burst.vcm_rms_right}`
      : "Параметры Audio-to-Haptics обновлены.");
  });
  on("btn-hap-save", "click", sendHaptics("btn-hap-save", false));
  on("btn-hap-burst", "click", sendHaptics("btn-hap-burst", true));
  const syncMicHyst = (moved) => {
    const op = $("mic-open"), cl = $("mic-close");
    if (!op || !cl) return;
    const ov = finiteNum(op.value, -38), cv = finiteNum(cl.value, -44);
    if (cv > ov) {
      const tgt = moved === "open" ? cl : op;
      tgt.value = String(moved === "open" ? ov : cv);
      setText($(moved === "open" ? "lbl-mic-close" : "lbl-mic-open"), tgt.value);
      if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(tgt);
    }
  };
  on("mic-open", "input", () => syncMicHyst("open"));
  on("mic-close", "input", () => syncMicHyst("close"));
  const runMicTest = (btnId, signalMode) => safeButtonAction(btnId, async () => {
    syncMicHyst("open");
    const res = await apiJson("/api/audio/mic-dsp", "POST", {
      enabled: true, hpf_cutoff_hz: Number($("mic-hpf").value),
      open_threshold_db: Number($("mic-open").value), close_threshold_db: Number($("mic-close").value),
      boost_db: Number($("mic-boost").value), run_test_signal: true, signal_mode: signalMode,
    });
    if (typeof window.DSB.clearDirtyControls === "function") window.DSB.clearDirtyControls("mic");
    if (res.test) showAlert(`Mic DSP (${signalMode}): gate_open=${res.test.telemetry.gate_open}, out=${res.test.telemetry.output_rms_db} dB`);
  });
  on("btn-mic-speech", "click", runMicTest("btn-mic-speech", "speech_plus_rumble"));
  on("btn-mic-noise", "click", runMicTest("btn-mic-noise", "quiet_noise"));
}
function wireCoreControls() {
  wireTabNavigation();
  on("btn-dismiss-alert", "click", dismissAlert);
  const alertEl = $("banner-alert");
  if (alertEl) {
    ["mouseenter", "focusin"].forEach((ev) => alertEl.addEventListener(ev, () => { alertPaused = true; clearAlertTimer(); }));
    ["mouseleave", "focusout"].forEach((ev) => alertEl.addEventListener(ev, () => { alertPaused = false; if (!alertEl.classList.contains("hidden")) scheduleAlertAutoDismiss(); }));
  }
  document.addEventListener("keydown", (evt) => {
    if (evt.key !== "Escape") return;
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.handleGlobalEscape === "function" && window.DSB_WIDGETS.handleGlobalEscape(evt)) return;
    const a = $("banner-alert");
    if (a && !a.classList.contains("hidden")) dismissAlert();
  });
  const focusQuickTarget = (tabId, cardId) => {
    const t = $(tabId); if (t) t.click();
    const tgt = $(cardId) || $(tabId);
    if (tgt) {
      const head = (tgt.querySelector && tgt.querySelector("h2, h3, button, select, input")) || tgt;
      if (!head.hasAttribute("tabindex") && !/^(BUTTON|INPUT|SELECT|A|TEXTAREA)$/.test(head.tagName)) head.setAttribute("tabindex", "-1");
      if (typeof head.focus === "function") head.focus();
      if (typeof tgt.scrollIntoView === "function") tgt.scrollIntoView({ block: "nearest" });
    }
  };
  on("btn-obs-hud-quick", "click", () => focusQuickTarget("tab-btn-guide", "obs-url-builder"));
  on("btn-health-lab-quick", "click", () => focusQuickTarget("tab-btn-doctor", "fw2-health-card"));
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
  ].forEach(([i, l]) => on(i, "input", () => setText($(l), $(i).value)));
  wireConnectionAndOutputControls();
  wireAudioControls();
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && (!window.DSB.ws || window.DSB.ws.readyState === WebSocket.CLOSED)) { wsReconnectAttempt = 0; connectWebSocket(); }
  });
  window.addEventListener("dsb:theme-change", () => { lastCurveKey = ""; drawForceCurve(lastAppliedCurves.left, lastAppliedCurves.right, localTriggerPreview); });
  window.addEventListener("dsb:lang-change", () => { lastCurveKey = ""; if (window.DSB.lastSnapshot) renderSnapshot(window.DSB.lastSnapshot, { skipDispatch: true }); });
  window.addEventListener("dsb:ui-mode-change", (e) => { if (e && e.detail && e.detail.mode === "pro" && window.DSB.lastSnapshot) { lastCurveKey = ""; renderSnapshot(window.DSB.lastSnapshot); } });
  window.addEventListener("dsb:profiles-loaded", () => { if (window.DSB_WIDGETS && window.DSB.lastSnapshot && window.DSB.lastSnapshot.arbitration) window.DSB_WIDGETS.renderYieldGamesList(window.DSB.lastSnapshot.arbitration, true); });
}
window.addEventListener("DOMContentLoaded", async () => {
  try {
    if (window.DSB_SVG && typeof window.DSB_SVG.enhanceProDualSenseSvg === "function") window.DSB_SVG.enhanceProDualSenseSvg();
    wireCoreControls();
    const initial = await apiJson("/api/state");
    renderSnapshot(initial);
  } catch (err) {
    showAlert(`Ошибка инициализации: ${err.message || String(err)}`, "error");
  }
  connectWebSocket();
});
