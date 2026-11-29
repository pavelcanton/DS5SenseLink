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
    const canvas = $("ov-trig-canvas");
    if (!canvas || (typeof canvas.closest === "function" && canvas.closest(".hidden"))) return;
    const lNorm = Array.isArray(leftCurve) && leftCurve.length === 10
      ? leftCurve.map((v) => Math.max(0, Math.min(1, safeNum(v, 0))))
      : null;
    const rNorm = Array.isArray(rightCurve) && rightCurve.length === 10
      ? rightCurve.map((v) => Math.max(0, Math.min(1, safeNum(v, 0))))
      : null;
    const l2Safe = clampByte(l2Val);
    const r2Safe = clampByte(r2Val);
    const trigKey = JSON.stringify([lNorm, rNorm, l2Safe, r2Safe, window.devicePixelRatio || 1]);
    if (trigKey === lastTrigKey) return;
    lastTrigKey = trigKey;

    const ctx = syncCanvasDpr(canvas, TRIG_W, TRIG_H);
    if (!ctx) return;
    const padX = 10;
    const padY = 8;
    const pw = TRIG_W - padX * 2;
    const ph = TRIG_H - padY * 2;
    ctx.clearRect(0, 0, TRIG_W, TRIG_H);

    ctx.strokeStyle = "rgba(148, 163, 184, 0.25)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padX, padY + ph);
    ctx.lineTo(padX + pw, padY + ph);
    ctx.moveTo(padX, padY + ph / 2);
    ctx.lineTo(padX + pw, padY + ph / 2);
    ctx.stroke();

    const plot = (pts, stroke, fillTop, glow) => {
      if (!pts) return;
      ctx.save();
      const grad = ctx.createLinearGradient(0, padY, 0, padY + ph);
      grad.addColorStop(0, fillTop);
      grad.addColorStop(1, "rgba(5, 8, 17, 0)");
      ctx.beginPath();
      pts.forEach((v, idx) => {
        const x = padX + (pw * idx) / 9;
        const y = padY + ph - v * ph;
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = glow;
      ctx.lineWidth = 4.5;
      ctx.lineJoin = "round";
      ctx.stroke();
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2.1;
      ctx.stroke();
      ctx.lineTo(padX + pw, padY + ph);
      ctx.lineTo(padX, padY + ph);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.restore();
    };
    plot(lNorm, "#56ccf2", "rgba(86, 204, 242, 0.34)", "rgba(86, 204, 242, 0.24)");
    plot(rNorm, "#fb7185", "rgba(251, 113, 133, 0.34)", "rgba(251, 113, 133, 0.24)");

    const drawCursor = (raw, pts, color, glow, dotFill) => {
      const ratio = raw / 255;
      const x = padX + ratio * pw;
      ctx.save();
      ctx.strokeStyle = glow;
      ctx.lineWidth = 4.5;
      ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + ph); ctx.stroke();
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.9;
      ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + ph); ctx.stroke();
      if (raw > 0) {
        const iy = padY + ph - sampleCurveAt(pts, ratio) * ph;
        ctx.fillStyle = dotFill;
        ctx.beginPath(); ctx.arc(x, iy, 3.2, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = "#f8fafc";
        ctx.lineWidth = 1.1;
        ctx.stroke();
      }
      ctx.restore();
    };
    drawCursor(l2Safe, lNorm, "#bae6fd", "rgba(86, 204, 242, 0.35)", "#56ccf2");
    drawCursor(r2Safe, rNorm, "#fecdd3", "rgba(251, 113, 133, 0.35)", "#fb7185");
  }

  function drawGyroDot(gyro, accel) {
    const canvas = $("ov-gyro-canvas");
    if (!canvas || (typeof canvas.closest === "function" && canvas.closest(".hidden"))) return;
    const g = Array.isArray(gyro) && gyro.length >= 3
      ? [safeNum(gyro[0]), safeNum(gyro[1]), safeNum(gyro[2])]
      : [0, 0, 0];
    const a = Array.isArray(accel) && accel.length >= 3
      ? [safeNum(accel[0]), safeNum(accel[1]), safeNum(accel[2])]
      : [0, 0, 0];
    const gyroKey = JSON.stringify([
      Math.round(g[0]), Math.round(g[1]), Math.round(g[2]),
      Math.round(a[0]), Math.round(a[1]), Math.round(a[2]),
      window.devicePixelRatio || 1,
    ]);
    if (gyroKey === lastGyroKey) return;
    lastGyroKey = gyroKey;

    const ctx = syncCanvasDpr(canvas, GYRO_SIZE, GYRO_SIZE);
    if (!ctx) return;
    const cx = GYRO_SIZE / 2;
    const cy = GYRO_SIZE / 2;
    const r = Math.min(cx, cy) - 8;
    ctx.clearRect(0, 0, GYRO_SIZE, GYRO_SIZE);

    ctx.strokeStyle = "rgba(148, 163, 184, 0.35)";
    ctx.lineWidth = 1.1;
    [1, 0.66, 0.33].forEach((scale) => {
      ctx.beginPath(); ctx.arc(cx, cy, r * scale, 0, Math.PI * 2); ctx.stroke();
    });
    ctx.strokeStyle = "rgba(148, 163, 184, 0.26)";
    ctx.beginPath();
    ctx.moveTo(cx - r, cy); ctx.lineTo(cx + r, cy);
    ctx.moveTo(cx, cy - r); ctx.lineTo(cx, cy + r);
    ctx.stroke();

    // Subtle cardinal reticle ticks (N/E/S/W)
    ctx.strokeStyle = "rgba(186, 230, 253, 0.6)";
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.moveTo(cx, cy - r - 2); ctx.lineTo(cx, cy - r + 4);
    ctx.moveTo(cx, cy + r - 4); ctx.lineTo(cx, cy + r + 2);
    ctx.moveTo(cx - r - 2, cy); ctx.lineTo(cx - r + 4, cy);
    ctx.moveTo(cx + r - 4, cy); ctx.lineTo(cx + r + 2, cy);
    ctx.stroke();

    const rawX = a[0] / 8192 + g[1] / 4096;
    const rawY = a[2] / 8192 + g[0] / 4096;
    const mag = Math.hypot(rawX, rawY);
    const nx = mag > 1 ? rawX / mag : rawX;
    const ny = mag > 1 ? rawY / mag : rawY;
    const dx = cx + nx * (r - 7);
    const dy = cy + ny * (r - 7);

    // Center-to-puck tilt vector tether
    ctx.strokeStyle = "rgba(86, 204, 242, 0.65)";
    ctx.lineWidth = 1.8;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(dx, dy); ctx.stroke();

    // Glowing puck
    const puckHalo = ctx.createRadialGradient(dx, dy, 2, dx, dy, 12);
    puckHalo.addColorStop(0, "rgba(86, 204, 242, 0.5)");
    puckHalo.addColorStop(1, "rgba(86, 204, 242, 0)");
    ctx.fillStyle = puckHalo;
    ctx.beginPath(); ctx.arc(dx, dy, 12, 0, Math.PI * 2); ctx.fill();

    ctx.fillStyle = "#56ccf2";
    ctx.beginPath(); ctx.arc(dx, dy, 5.8, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = "#f0f9ff";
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
    const connected = snap.connected !== false;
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

    const l2 = clampByte(inp.l2);
    const r2 = clampByte(inp.r2);
    const l2Bar = $("ov-l2-bar");
    const r2Bar = $("ov-r2-bar");
    if (l2Bar && l2Bar.value !== l2) l2Bar.value = l2;
    if (r2Bar && r2Bar.value !== r2) r2Bar.value = r2;
    setText($("ov-l2-val"), `${Math.round((l2 / 255) * 100)}%`);
    setText($("ov-r2-val"), `${Math.round((r2 / 255) * 100)}%`);
    setText($("ov-trig-fb"), `L2 ${fmtByte(inp.l2_feedback_status)} · R2 ${fmtByte(inp.r2_feedback_status)}`);
    drawTriggerCurves(out.left_curve, out.right_curve, l2, r2);

    const liveActive = Boolean(live.running && !live.paused);
    const vcmL = liveActive ? Math.max(0, Math.min(1, safeNum(live.rms_left, 0))) : 0;
    const vcmR = liveActive ? Math.max(0, Math.min(1, safeNum(live.rms_right, 0))) : 0;
    const mL = $("ov-vcm-l");
    const mR = $("ov-vcm-r");
    if (mL && mL.value !== vcmL) mL.value = vcmL;
    if (mR && mR.value !== vcmR) mR.value = vcmR;
    setText($("ov-vcm-l-val"), vcmL.toFixed(2));
    setText($("ov-vcm-r-val"), vcmR.toFixed(2));
    setText($("ov-hap-mode"), live.running ? (live.paused ? "PAUSED" : String(live.sink_mode || "LIVE").toUpperCase()) : "IDLE");

    const gyro = Array.isArray(inp.gyro)
      ? inp.gyro.slice(0, 3).map((n) => Math.round(safeNum(n, 0)))
      : [0, 0, 0];
    setText($("ov-gyro-val"), gyro.join(", "));
    drawGyroDot(gyro, inp.accel);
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
    fetchInitialState();
    connectWs();
  });
})();
