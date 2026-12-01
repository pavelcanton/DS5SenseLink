/* DualSense Bridge — Native OBS / Streamer Transparent HUD Overlay (Strict CSP, zero inline styles) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const VALID_SECTIONS = new Set(["triggers", "haptics", "gyro", "battery"]);
  const WS_BASE_BACKOFF_MS = 500;
  const WS_MAX_BACKOFF_MS = 15000;
  const TRIG_W = 320;
  const TRIG_H = 72;
  const GYRO_SIZE = 110;

  let ws = null;
  let reconnectTimer = null;
  let reconnectAttempt = 0;
  let hasConnectedOnce = false;
  let wsTelemetryEpoch = 0;
  let batteryHidden = false;
  let lastLightbarHex = "";
  let lastTrigKey = "";
  let lastGyroKey = "";
  let lastTrigArgs = null;
  let lastGyroArgs = null;

  function safeNum(val, fb = 0) {
    if (val === null || val === undefined || val === "" || typeof val === "boolean") return fb;
    const n = Number(val);
    return Number.isFinite(n) ? n : fb;
  }

  function setText(el, val) {
    if (!el) return;
    const next = String(val);
    if (el.textContent !== next) el.textContent = next;
  }

  function setClass(el, cls) {
    if (el && el.className !== cls) el.className = cls;
  }

  function setAttr(el, name, val) {
    if (!el) return;
    const next = String(val);
    if (el.getAttribute(name) !== next) el.setAttribute(name, next);
  }

  function clampByte(val) {
    return Math.max(0, Math.min(255, Math.round(safeNum(val, 0))));
  }

  function fmtByte(val) {
    return `0x${(clampByte(val) & 0xff).toString(16).toUpperCase().padStart(2, "0")}`;
  }

  function rgbToHex(rgb) {
    const arr = Array.isArray(rgb) && rgb.length >= 3 ? rgb : [0, 112, 209];
    return "#" + [arr[0], arr[1], arr[2]].map((v) => clampByte(v).toString(16).padStart(2, "0")).join("");
  }

  function validCssColor(v) {
    if (typeof v !== "string" || !v || v === "transparent") return false;
    const m = v.match(/rgba\(\s*[\d.]+\s*,\s*[\d.]+\s*,\s*[\d.]+\s*,\s*([\d.]+)\s*\)|\/\s*([\d.]+)\s*\)/i);
    const a = m ? Number(m[1] ?? m[2]) : 1;
    return Number.isFinite(a) && a > 0.05;
  }

  function getOverlayPalette(canvas) {
    const hasMM = typeof window.matchMedia === "function";
    const forced = hasMM && !!window.matchMedia("(forced-colors: active)").matches;
    const light = hasMM && !!window.matchMedia("(prefers-color-scheme: light)").matches;
    if (!forced) return { forced: false, bg: "#050811", text: "#94a3b8", accent: "#56ccf2" };
    const gcs = typeof window.getComputedStyle === "function" ? window.getComputedStyle : null;
    const cs = canvas && gcs ? gcs(canvas) : null;
    const bodyCs = document.body && gcs ? gcs(document.body) : null;
    const bg = (cs && validCssColor(cs.backgroundColor) && cs.backgroundColor)
      || (bodyCs && validCssColor(bodyCs.backgroundColor) && bodyCs.backgroundColor)
      || (light ? "#ffffff" : "#000000");
    const text = cs && validCssColor(cs.color) ? cs.color : (light ? "#000000" : "#ffffff");
    const bCol = cs ? (validCssColor(cs.borderTopColor) ? cs.borderTopColor : cs.borderColor) : "";
    const accent = validCssColor(bCol) && bCol !== text ? bCol : (light ? "#005a9e" : "#1aebff");
    return { forced: true, bg, text, accent };
  }

  function bindOverlayThemeMedia() {
    if (typeof window.matchMedia !== "function") return;
    const redraw = () => {
      lastTrigKey = ""; lastGyroKey = "";
      if (lastTrigArgs) drawTriggerCurves(...lastTrigArgs);
      if (lastGyroArgs) drawGyroDot(...lastGyroArgs);
    };
    ["(forced-colors: active)", "(prefers-color-scheme: light)"].forEach((q) => {
      const mq = window.matchMedia(q);
      if (mq && typeof mq.addEventListener === "function") mq.addEventListener("change", redraw);
    });
  }

  function syncCanvasDpr(canvas, logicalW, logicalH) {
    if (!canvas) return null;
    const dpr = Math.max(1, safeNum(window.devicePixelRatio, 1));
    const rect = typeof canvas.getBoundingClientRect === "function" ? canvas.getBoundingClientRect() : null;
    const cssW = rect && Number.isFinite(rect.width) && rect.width > 0 ? rect.width : logicalW;
    const scale = Math.min(2.5, Math.max(dpr, cssW / Math.max(1, logicalW)));
    const targetW = Math.round(logicalW * scale);
    const targetH = Math.round(logicalH * scale);
    if (canvas.width !== targetW) canvas.width = targetW;
    if (canvas.height !== targetH) canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.setTransform(scale, 0, 0, scale, 0, 0);
    return ctx;
  }

  function applyQueryParams() {
    const params = new URLSearchParams(window.location.search);
    const compact = params.get("compact");
    if (compact === "1" || compact === "true") {
      document.body.classList.add("compact");
    }
    const rawShow = params.get("show");
    if (rawShow !== null && rawShow.trim() !== "") {
      const requested = new Set(
        rawShow.split(",").map((s) => s.trim().toLowerCase()).filter((s) => VALID_SECTIONS.has(s)),
      );
      if (requested.size > 0) {
        batteryHidden = !requested.has("battery");
        const map = {
          triggers: $("ov-sec-triggers"),
          haptics: $("ov-sec-haptics"),
          gyro: $("ov-sec-gyro"),
          battery: $("ov-battery"),
        };
        Object.entries(map).forEach(([key, node]) => {
          const hidden = !requested.has(key);
          if (node) {
            node.classList.toggle("hidden", hidden);
            node.hidden = hidden;
          }
        });
        const colMain = $("ov-col-main");
        const hideMain = !requested.has("triggers") && !requested.has("haptics");
        if (colMain) {
          colMain.classList.toggle("hidden", hideMain);
          colMain.hidden = hideMain;
        }
        const bodyWrap = $("ov-body");
        const hideBody = hideMain && !requested.has("gyro");
        if (bodyWrap) {
          bodyWrap.classList.toggle("hidden", hideBody);
          bodyWrap.hidden = hideBody;
        }
      }
    }
  }

  function sampleCurveAt(pts, ratio) {
    if (!Array.isArray(pts) || pts.length !== 10) return 0;
    const u = Math.max(0, Math.min(9, ratio * 9));
    const lo = Math.floor(u);
    const hi = Math.min(9, lo + 1);
    const t = u - lo;
    const a = Math.max(0, Math.min(1, safeNum(pts[lo], 0)));
    const b = Math.max(0, Math.min(1, safeNum(pts[hi], 0)));
    return a * (1 - t) + b * t;
  }

  function drawTriggerCurves(leftCurve, rightCurve, l2Val, r2Val) {
    lastTrigArgs = [leftCurve, rightCurve, l2Val, r2Val];
    const canvas = $("ov-trig-canvas");
    if (!canvas || (typeof canvas.closest === "function" && canvas.closest(".hidden"))) return;
    const lNorm = Array.isArray(leftCurve) && leftCurve.length === 10
      ? leftCurve.map((v) => Math.max(0, Math.min(1, safeNum(v, 0)))) : null;
    const rNorm = Array.isArray(rightCurve) && rightCurve.length === 10
      ? rightCurve.map((v) => Math.max(0, Math.min(1, safeNum(v, 0)))) : null;
    const l2Safe = clampByte(l2Val); const r2Safe = clampByte(r2Val);
    const isCompact = !!(document.body && document.body.classList && typeof document.body.classList.contains === "function" && document.body.classList.contains("compact"));
    const forcedColors = typeof window.matchMedia === "function" && !!window.matchMedia("(forced-colors: active)").matches;
    const trigKey = JSON.stringify([lNorm, rNorm, l2Safe, r2Safe, window.devicePixelRatio || 1, isCompact, forcedColors]);
    if (trigKey === lastTrigKey) return;
    lastTrigKey = trigKey;

    const logicalH = isCompact ? 52 : TRIG_H;
    const ctx = syncCanvasDpr(canvas, TRIG_W, logicalH);
    if (!ctx) return;
    const pal = getOverlayPalette(canvas);
    const padX = 10; const padY = isCompact ? 6 : 8;
    const pw = TRIG_W - padX * 2; const ph = logicalH - padY * 2;
    ctx.clearRect(0, 0, TRIG_W, logicalH);
    if (pal.forced) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, TRIG_W, logicalH); }

    ctx.strokeStyle = pal.forced ? pal.text : "rgba(148, 163, 184, 0.25)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padX, padY + ph); ctx.lineTo(padX + pw, padY + ph);
    ctx.moveTo(padX, padY + ph / 2); ctx.lineTo(padX + pw, padY + ph / 2);
    [0.25, 0.5, 0.75].forEach((f) => {
      const tx = padX + pw * f;
      ctx.moveTo(tx, padY + ph - 4); ctx.lineTo(tx, padY + ph);
    });
    ctx.stroke();

    const lZero = !(lNorm && lNorm.some((v) => v > 0.005));
    const rZero = !(rNorm && rNorm.some((v) => v > 0.005));
    const bothZero = lZero && rZero;
    const plot = (pts, stroke, fillTop, glow, isZero, yOff, dashed) => {
      if (!pts) return;
      ctx.save();
      if (isZero && !pal.forced) ctx.globalAlpha = 0.42;
      ctx.beginPath();
      pts.forEach((v, i) => {
        const x = padX + (pw * i) / 9; const y = padY + ph - v * ph + yOff;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.lineJoin = "round";
      if (!isZero && !pal.forced) { ctx.strokeStyle = glow; ctx.lineWidth = 4.5; ctx.stroke(); }
      ctx.strokeStyle = stroke;
      ctx.lineWidth = isZero ? 1.3 : 2.1;
      if (typeof ctx.setLineDash === "function") ctx.setLineDash(isZero ? [3, 3] : (dashed ? [5, 3] : []));
      ctx.stroke();
      if (typeof ctx.setLineDash === "function") ctx.setLineDash([]);
      if (!isZero && !pal.forced) {
        const grad = ctx.createLinearGradient(0, padY, 0, padY + ph);
        grad.addColorStop(0, fillTop); grad.addColorStop(1, "rgba(5, 8, 17, 0)");
        ctx.lineTo(padX + pw, padY + ph); ctx.lineTo(padX, padY + ph); ctx.closePath();
        ctx.fillStyle = grad; ctx.fill();
      }
      ctx.restore();
    };
    plot(lNorm, pal.forced ? pal.accent : "#56ccf2", "rgba(86, 204, 242, 0.34)", "rgba(86, 204, 242, 0.24)", lZero, bothZero ? -0.6 : 0, false);
    plot(rNorm, pal.forced ? pal.text : "#fb7185", "rgba(251, 113, 133, 0.34)", "rgba(251, 113, 133, 0.24)", rZero, bothZero ? 0.6 : 0, pal.forced);

    const drawCursor = (raw, pts, color, glow, dotFill) => {
      const ratio = raw / 255; const x = padX + ratio * pw;
      ctx.save();
      if (!pal.forced) { ctx.strokeStyle = glow; ctx.lineWidth = 4.5; ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + ph); ctx.stroke(); }
      ctx.strokeStyle = color; ctx.lineWidth = 1.9;
      ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + ph); ctx.stroke();
      if (raw > 0) {
        const iy = padY + ph - sampleCurveAt(pts, ratio) * ph;
        ctx.fillStyle = dotFill; ctx.beginPath(); ctx.arc(x, iy, 3.2, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = pal.forced ? pal.bg : "#f8fafc"; ctx.lineWidth = 1.1; ctx.stroke();
      }
      ctx.restore();
    };
    drawCursor(l2Safe, lNorm, pal.forced ? pal.accent : "#bae6fd", "rgba(86, 204, 242, 0.35)", pal.forced ? pal.accent : "#56ccf2");
    drawCursor(r2Safe, rNorm, pal.forced ? pal.text : "#fecdd3", "rgba(251, 113, 133, 0.35)", pal.forced ? pal.text : "#fb7185");
  }

  function drawGyroDot(gyro, accel) {
    lastGyroArgs = [gyro, accel];
    const canvas = $("ov-gyro-canvas");
    if (!canvas || (typeof canvas.closest === "function" && canvas.closest(".hidden"))) return;
    const g = Array.isArray(gyro) && gyro.length >= 3 ? [safeNum(gyro[0]), safeNum(gyro[1]), safeNum(gyro[2])] : [0, 0, 0];
    const a = Array.isArray(accel) && accel.length >= 3 ? [safeNum(accel[0]), safeNum(accel[1]), safeNum(accel[2])] : [0, 0, 0];
    const forcedColors = typeof window.matchMedia === "function" && !!window.matchMedia("(forced-colors: active)").matches;
    const gyroKey = JSON.stringify([Math.round(g[0]), Math.round(g[1]), Math.round(g[2]), Math.round(a[0]), Math.round(a[1]), Math.round(a[2]), window.devicePixelRatio || 1, forcedColors]);
    if (gyroKey === lastGyroKey) return;
    lastGyroKey = gyroKey;

    const ctx = syncCanvasDpr(canvas, GYRO_SIZE, GYRO_SIZE);
    if (!ctx) return;
    const pal = getOverlayPalette(canvas);
    const cx = GYRO_SIZE / 2; const cy = GYRO_SIZE / 2; const r = Math.min(cx, cy) - 8;
    ctx.clearRect(0, 0, GYRO_SIZE, GYRO_SIZE);
    if (pal.forced) {
      ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, GYRO_SIZE, GYRO_SIZE);
    } else if (typeof ctx.createRadialGradient === "function") {
      const vig = ctx.createRadialGradient(cx, cy, 4, cx, cy, r);
      vig.addColorStop(0, "rgba(56, 189, 248, 0.06)"); vig.addColorStop(1, "rgba(2, 6, 16, 0.55)");
      ctx.fillStyle = vig; ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fill();
    }
    ctx.strokeStyle = pal.forced ? pal.text : "rgba(148, 163, 184, 0.35)"; ctx.lineWidth = 1.1;
    [1, 0.66, 0.33].forEach((s) => { ctx.beginPath(); ctx.arc(cx, cy, r * s, 0, Math.PI * 2); ctx.stroke(); });
    ctx.save();
    ctx.strokeStyle = pal.forced ? pal.text : "rgba(148, 163, 184, 0.45)";
    if (typeof ctx.setLineDash === "function") ctx.setLineDash([2, 2]);
    ctx.beginPath(); ctx.arc(cx, cy, r * 0.15, 0, Math.PI * 2); ctx.stroke();
    ctx.restore();
    ctx.strokeStyle = pal.forced ? pal.text : "rgba(148, 163, 184, 0.26)";
    ctx.beginPath(); ctx.moveTo(cx - r, cy); ctx.lineTo(cx + r, cy); ctx.moveTo(cx, cy - r); ctx.lineTo(cx, cy + r); ctx.stroke();
    ctx.strokeStyle = pal.forced ? pal.text : "rgba(186, 230, 253, 0.6)"; ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.moveTo(cx, cy - r - 2); ctx.lineTo(cx, cy - r + 4); ctx.moveTo(cx, cy + r - 4); ctx.lineTo(cx, cy + r + 2);
    ctx.moveTo(cx - r - 2, cy); ctx.lineTo(cx - r + 4, cy); ctx.moveTo(cx + r - 4, cy); ctx.lineTo(cx + r + 2, cy);
    for (let k = 0; k < 4; k += 1) {
      const ang = (Math.PI / 4) + k * (Math.PI / 2); const ca = Math.cos(ang); const sa = Math.sin(ang);
      ctx.moveTo(cx + ca * (r - 3), cy + sa * (r - 3)); ctx.lineTo(cx + ca * (r + 1), cy + sa * (r + 1));
    }
    ctx.stroke();

    const rawX = a[0] / 8192 + g[1] / 4096;
    const rawY = a[2] / 8192 + g[0] / 4096;
    const mag = Math.hypot(rawX, rawY);
    const nx = mag > 1 ? rawX / mag : rawX;
    const ny = mag > 1 ? rawY / mag : rawY;
    const dx = cx + nx * (r - 7);
    const dy = cy + ny * (r - 7);

    ctx.strokeStyle = pal.forced ? pal.accent : "rgba(86, 204, 242, 0.65)";
    ctx.lineWidth = 1.8;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(dx, dy); ctx.stroke();

    if (!pal.forced && typeof ctx.createRadialGradient === "function") {
      const puckHalo = ctx.createRadialGradient(dx, dy, 2, dx, dy, 12);
      puckHalo.addColorStop(0, "rgba(86, 204, 242, 0.5)");
      puckHalo.addColorStop(1, "rgba(86, 204, 242, 0)");
      ctx.fillStyle = puckHalo;
      ctx.beginPath(); ctx.arc(dx, dy, 12, 0, Math.PI * 2); ctx.fill();
    }
    ctx.fillStyle = pal.forced ? pal.accent : "#56ccf2";
    ctx.beginPath(); ctx.arc(dx, dy, 5.8, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = pal.forced ? pal.bg : "#f0f9ff";
    ctx.lineWidth = 1.5;
    ctx.stroke();
  }

  function renderBattery(inp, connected) {
    const el = $("ov-battery");
    if (!el || batteryHidden) return;
    if (!connected) {
      setText(el, "BAT —");
      setClass(el, "hud-pill pill-info");
      return;
    }
    const pct = safeNum(inp.battery_percent, NaN);
    const st = inp.battery_status || "discharging";
    if (st === "charging") {
      setText(el, Number.isFinite(pct) ? `BAT ${Math.round(pct)}% ⚡` : "BAT ⚡");
      setClass(el, "hud-pill pill-accent");
    } else if (st === "error") {
      setText(el, "BAT ERR");
      setClass(el, "hud-pill pill-warn");
    } else if (st === "unknown" || !Number.isFinite(pct)) {
      setText(el, "BAT —");
      setClass(el, "hud-pill pill-info");
    } else {
      setText(el, `BAT ${Math.round(pct)}%`);
      setClass(el, pct <= 15 ? "hud-pill pill-warn" : "hud-pill pill-ok");
    }
  }

  function renderSnapshot(snap) {
    if (!snap) return;
    const inp = snap.input || {};
    const out = snap.output || {};
    const arb = snap.arbitration || {};
    const audio = snap.audio || {};
    const live = audio.live_haptics || {};
    const standbyMock = Boolean(snap.is_mock && snap.explicit_mock === false);
    const connected = snap.connected !== false && !standbyMock;
    const rawMode = String(arb.connection_mode || (snap.device && snap.device.connection_mode) || "offline").toLowerCase();
    const mode = rawMode.toUpperCase();
    const connTag = !connected
      ? "offline"
      : arb.yield_active
        ? "yield"
        : rawMode === "usb"
          ? "usb"
          : rawMode === "bluetooth"
            ? "bluetooth"
            : "mock";

    const lbHex = connected ? rgbToHex(out.lightbar_rgb) : "#334155";
    if (lbHex !== lastLightbarHex) {
      lastLightbarHex = lbHex;
      const lbFill = $("ov-lb-fill");
      if (lbFill) lbFill.setAttribute("fill", lbHex);
    }

    setText($("ov-game"), arb.active_game || arb.foreground_exe || "DualSense Bridge");
    const src = String(arb.active_source || "DEFAULT").trim() || "DEFAULT";
    const lbl = String(arb.label || "").trim();
    setText($("ov-profile"), !lbl || lbl.toLowerCase() === src.toLowerCase() ? src : `${src}: ${lbl}`);
    const connEl = $("ov-conn");
    setAttr(connEl, "data-conn", connTag);
    setText(connEl, connected ? (arb.yield_active ? `YIELD (${mode})` : mode) : "OFFLINE");
    setClass(
      connEl,
      connTag === "offline" || connTag === "yield"
        ? "hud-pill pill-warn"
        : connTag === "mock"
          ? "hud-pill pill-accent"
          : "hud-pill pill-ok",
    );
    renderBattery(inp, connected);

    const l2 = connected ? clampByte(inp.l2) : 0;
    const r2 = connected ? clampByte(inp.r2) : 0;
    const l2Bar = $("ov-l2-bar");
    const r2Bar = $("ov-r2-bar");
    if (l2Bar && l2Bar.value !== l2) l2Bar.value = l2;
    if (r2Bar && r2Bar.value !== r2) r2Bar.value = r2;
    setText($("ov-l2-val"), `${Math.round((l2 / 255) * 100)}%`);
    setText($("ov-r2-val"), `${Math.round((r2 / 255) * 100)}%`);
    const tf = connected ? snap.trigger_feedback : null;
    const fmtFb = (side, raw) => {
      const s = tf && typeof tf === "object" ? tf[side] : null;
      if (s && typeof s === "object" && Number.isFinite(Number(s.stop_location))) {
        return `S${Math.max(0, Math.min(9, Math.round(Number(s.stop_location))))} ${String(s.motor_status || "idle")}`;
      }
      return fmtByte(raw);
    };
    setText($("ov-trig-fb"), `L2 ${fmtFb("left", connected ? inp.l2_feedback_status : 0)} · R2 ${fmtFb("right", connected ? inp.r2_feedback_status : 0)}`);
    drawTriggerCurves(connected ? out.left_curve : null, connected ? out.right_curve : null, l2, r2);

    const liveActive = Boolean(connected && live.running && !live.paused);
    const vcmL = liveActive ? Math.max(0, Math.min(1, safeNum(live.rms_left, 0))) : 0;
    const vcmR = liveActive ? Math.max(0, Math.min(1, safeNum(live.rms_right, 0))) : 0;
    const mL = $("ov-vcm-l");
    const mR = $("ov-vcm-r");
    if (mL && mL.value !== vcmL) mL.value = vcmL;
    if (mR && mR.value !== vcmR) mR.value = vcmR;
    setText($("ov-vcm-l-val"), vcmL.toFixed(2));
    setText($("ov-vcm-r-val"), vcmR.toFixed(2));
    setText($("ov-hap-mode"), !connected ? "IDLE" : (live.running ? (live.paused ? "PAUSED" : String(live.sink_mode || "LIVE").toUpperCase()) : "IDLE"));

    const gyro = connected && Array.isArray(inp.gyro)
      ? inp.gyro.slice(0, 3).map((n) => Math.round(safeNum(n, 0)))
      : [0, 0, 0];
    setText($("ov-gyro-val"), gyro.join(", "));
    drawGyroDot(gyro, connected ? inp.accel : [0, 0, 0]);
  }

  function fetchInitialState() {
    const reqEpoch = wsTelemetryEpoch;
    fetch("/api/state")
      .then((r) => (r.ok ? r.json() : null))
      .then((payload) => {
        if (wsTelemetryEpoch !== reqEpoch) return;
        if (payload && payload.ok && payload.data) renderSnapshot(payload.data);
      })
      .catch(() => {});
  }

  function computeBackoffMs(attempt) {
    const exp = Math.min(WS_MAX_BACKOFF_MS, WS_BASE_BACKOFF_MS * Math.pow(2, attempt));
    const jittered = Math.round(exp * (0.75 + Math.random() * 0.5));
    return Math.max(WS_BASE_BACKOFF_MS / 2, Math.min(WS_MAX_BACKOFF_MS, jittered));
  }

  function scheduleReconnect() {
    if (reconnectTimer !== null) return;
    const delay = computeBackoffMs(reconnectAttempt);
    reconnectAttempt += 1;
    setClass($("ov-ws-dot"), "ws-dot dot-warn");
    setAttr($("ov-conn"), "data-conn", "offline");
    setText($("ov-conn"), "RECONNECTING");
    setClass($("ov-conn"), "hud-pill pill-warn");
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectWs();
    }, delay);
  }

  function connectWs() {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    const proto = location.protocol === "https:" ? "wss" : "ws";
    let sock;
    try {
      sock = new WebSocket(`${proto}://${location.host}/ws`);
    } catch (_err) {
      scheduleReconnect();
      return;
    }
    ws = sock;
    sock.addEventListener("open", () => {
      if (ws !== sock) return;
      const isReconnect = hasConnectedOnce;
      hasConnectedOnce = true;
      reconnectAttempt = 0;
      setClass($("ov-ws-dot"), "ws-dot dot-ok");
      if (isReconnect) fetchInitialState();
    });
    sock.addEventListener("message", (evt) => {
      if (ws !== sock) return;
      try {
        const msg = JSON.parse(evt.data);
        if (msg && msg.type === "telemetry" && msg.data) {
          wsTelemetryEpoch += 1;
          renderSnapshot(msg.data);
        }
      } catch (_err) {
        // ignore ping/pong text
      }
    });
    sock.addEventListener("close", () => {
      if (ws !== sock) return;
      ws = null;
      scheduleReconnect();
    });
  }

  window.addEventListener("DOMContentLoaded", () => {
    applyQueryParams();
    bindOverlayThemeMedia();
    fetchInitialState();
    connectWs();
  });
})();
