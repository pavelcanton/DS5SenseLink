/* DualSense Bridge — Native OBS / Streamer Transparent HUD Overlay (Strict CSP, zero inline styles) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const VALID_SECTIONS = new Set(["triggers", "haptics", "gyro", "battery"]);
  const WS_BASE_BACKOFF_MS = 500;
  const WS_MAX_BACKOFF_MS = 15000;

  let ws = null;
  let reconnectTimer = null;
  let reconnectAttempt = 0;
  let batteryHidden = false;

  function setText(el, val) {
    if (!el) return;
    const next = String(val);
    if (el.textContent !== next) el.textContent = next;
  }

  function setClass(el, cls) {
    if (el && el.className !== cls) el.className = cls;
  }

  function fmtByte(val) {
    return `0x${(Number(val || 0) & 0xff).toString(16).toUpperCase().padStart(2, "0")}`;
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

  function drawTriggerCurves(leftCurve, rightCurve, l2Val, r2Val) {
    const canvas = $("ov-trig-canvas");
    if (!canvas || canvas.closest(".hidden")) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    const padX = 10;
    const padY = 8;
    const pw = w - padX * 2;
    const ph = h - padY * 2;
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = "rgba(148, 163, 184, 0.22)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padX, padY + ph);
    ctx.lineTo(padX + pw, padY + ph);
    ctx.moveTo(padX, padY + ph / 2);
    ctx.lineTo(padX + pw, padY + ph / 2);
    ctx.stroke();

    const plot = (pts, stroke, fill) => {
      if (!Array.isArray(pts) || pts.length !== 10) return;
      ctx.save();
      ctx.beginPath();
      pts.forEach((v, idx) => {
        const x = padX + (pw * idx) / 9;
        const y = padY + ph - Math.max(0, Math.min(1, Number(v || 0))) * ph;
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = stroke;
      ctx.lineWidth = 2.2;
      ctx.stroke();
      ctx.lineTo(padX + pw, padY + ph);
      ctx.lineTo(padX, padY + ph);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
      ctx.restore();
    };
    plot(leftCurve, "#38bdf8", "rgba(56, 189, 248, 0.2)");
    plot(rightCurve, "#f43f5e", "rgba(244, 63, 94, 0.2)");

    const drawCursor = (raw, color) => {
      const x = padX + (Math.max(0, Math.min(255, Number(raw || 0))) / 255) * pw;
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + ph); ctx.stroke();
    };
    drawCursor(l2Val, "#7dd3fc");
    drawCursor(r2Val, "#fda4af");
  }

  function drawGyroDot(gyro, accel) {
    const canvas = $("ov-gyro-canvas");
    if (!canvas || canvas.closest(".hidden")) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    const cx = w / 2;
    const cy = h / 2;
    const r = Math.min(cx, cy) - 8;
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = "rgba(148, 163, 184, 0.35)";
    ctx.lineWidth = 1.2;
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke();
    ctx.beginPath(); ctx.arc(cx, cy, r * 0.5, 0, Math.PI * 2); ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(cx - r, cy); ctx.lineTo(cx + r, cy);
    ctx.moveTo(cx, cy - r); ctx.lineTo(cx, cy + r);
    ctx.stroke();

    const g = Array.isArray(gyro) && gyro.length === 3 ? gyro : [0, 0, 0];
    const a = Array.isArray(accel) && accel.length === 3 ? accel : [0, 0, 0];
    const safeNum = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
    const rawX = safeNum(a[0]) / 8192 + safeNum(g[1]) / 4096;
    const rawY = safeNum(a[2]) / 8192 + safeNum(g[0]) / 4096;
    const mag = Math.hypot(rawX, rawY);
    const nx = mag > 1 ? rawX / mag : rawX;
    const ny = mag > 1 ? rawY / mag : rawY;
    const dx = cx + nx * (r - 7);
    const dy = cy + ny * (r - 7);

    ctx.fillStyle = "#38bdf8";
    ctx.beginPath(); ctx.arc(dx, dy, 6, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = "#e0f2fe";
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
    const pct = inp.battery_percent;
    const st = inp.battery_status || "discharging";
    if (st === "charging") {
      setText(el, `BAT ${pct ?? 0}% ⚡`);
      setClass(el, "hud-pill pill-accent");
    } else if (st === "error") {
      setText(el, "BAT ERR");
      setClass(el, "hud-pill pill-warn");
    } else if (st === "unknown" || pct === undefined || pct === null) {
      setText(el, "BAT —");
      setClass(el, "hud-pill pill-info");
    } else {
      setText(el, `BAT ${pct}%`);
      setClass(el, Number(pct) <= 15 ? "hud-pill pill-warn" : "hud-pill pill-ok");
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
    const mode = (arb.connection_mode || (snap.device && snap.device.connection_mode) || "offline").toUpperCase();

    setText($("ov-game"), arb.active_game || arb.foreground_exe || "DualSense Bridge");
    setText($("ov-profile"), arb.label ? `${arb.active_source || "DEFAULT"}: ${arb.label}` : (arb.active_source || "DEFAULT"));
    setText($("ov-conn"), connected ? (arb.yield_active ? `YIELD (${mode})` : mode) : "OFFLINE");
    setClass($("ov-conn"), !connected ? "hud-pill pill-warn" : arb.yield_active ? "hud-pill pill-warn" : "hud-pill pill-ok");
    renderBattery(inp, connected);

    const l2 = Math.max(0, Math.min(255, Number(inp.l2 || 0)));
    const r2 = Math.max(0, Math.min(255, Number(inp.r2 || 0)));
    const l2Bar = $("ov-l2-bar");
    const r2Bar = $("ov-r2-bar");
    if (l2Bar && l2Bar.value !== l2) l2Bar.value = l2;
    if (r2Bar && r2Bar.value !== r2) r2Bar.value = r2;
    setText($("ov-l2-val"), `${Math.round((l2 / 255) * 100)}%`);
    setText($("ov-r2-val"), `${Math.round((r2 / 255) * 100)}%`);
    setText($("ov-trig-fb"), `L2 ${fmtByte(inp.l2_feedback_status)} · R2 ${fmtByte(inp.r2_feedback_status)}`);
    drawTriggerCurves(out.left_curve, out.right_curve, l2, r2);

    const liveActive = Boolean(live.running && !live.paused);
    const vcmL = liveActive ? Math.max(0, Math.min(1, Number(live.rms_left || 0))) : 0;
    const vcmR = liveActive ? Math.max(0, Math.min(1, Number(live.rms_right || 0))) : 0;
    const mL = $("ov-vcm-l");
    const mR = $("ov-vcm-r");
    if (mL && mL.value !== vcmL) mL.value = vcmL;
    if (mR && mR.value !== vcmR) mR.value = vcmR;
    setText($("ov-vcm-l-val"), vcmL.toFixed(2));
    setText($("ov-vcm-r-val"), vcmR.toFixed(2));
    setText($("ov-hap-mode"), live.running ? (live.paused ? "PAUSED" : String(live.sink_mode || "LIVE").toUpperCase()) : "IDLE");

    const gyro = Array.isArray(inp.gyro) ? inp.gyro : [0, 0, 0];
    setText($("ov-gyro-val"), gyro.join(", "));
    drawGyroDot(gyro, inp.accel);
  }

  function computeBackoffMs(attempt) {
    const exp = Math.min(WS_MAX_BACKOFF_MS, WS_BASE_BACKOFF_MS * Math.pow(2, attempt));
    return Math.round(exp * (0.75 + Math.random() * 0.5));
  }

  function scheduleReconnect() {
    if (reconnectTimer !== null) return;
    const delay = computeBackoffMs(reconnectAttempt);
    reconnectAttempt += 1;
    setClass($("ov-ws-dot"), "ws-dot dot-warn");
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
    const sock = new WebSocket(`${proto}://${location.host}/ws`);
    ws = sock;
    sock.addEventListener("open", () => {
      reconnectAttempt = 0;
      setClass($("ov-ws-dot"), "ws-dot dot-ok");
    });
    sock.addEventListener("message", (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg && msg.type === "telemetry" && msg.data) renderSnapshot(msg.data);
      } catch (_err) {
        // ignore ping/pong text
      }
    });
    sock.addEventListener("close", () => {
      if (ws === sock) ws = null;
      scheduleReconnect();
    });
  }

  window.addEventListener("DOMContentLoaded", () => {
    applyQueryParams();
    fetch("/api/state")
      .then((r) => (r.ok ? r.json() : null))
      .then((payload) => { if (payload && payload.ok && payload.data) renderSnapshot(payload.data); })
      .catch(() => {});
    connectWs();
  });
})();
