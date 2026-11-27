/* DualSense Bridge Workbench — Core UI, Trigger Lab, Live Haptics, Mic DSP & DSX (CSP-safe) */
"use strict";

const $ = (id) => document.getElementById(id);

const ALLOWED_DOCTOR_LEVELS = new Set(["ok", "warn", "error", "info"]);
const LOOPBACK_MODE_LABELS = {
  process_loopback: "Process Loopback",
  system_loopback_fallback: "System Fallback",
};

let csrfTokenPromise = null;
let lastDsxEventsKey = "";
let wsReconnectTimer = null;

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
  if (textEl) setText(textEl, message);
  else setText(el, message);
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

async function apiJson(url, method = "GET", body = null) {
  const opts = { method, headers: {} };
  if (method !== "GET") {
    const token = await ensureCsrfToken();
    if (token) opts.headers["X-CSRF-Token"] = token;
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body === null ? {} : body);
  }
  const resp = await fetch(url, opts);
  const payload = await parseJsonResponse(resp);
  if (url === "/api/state" && payload.data && payload.data.csrf_token) {
    window.DSB.csrfToken = payload.data.csrf_token;
  }
  return payload.data;
}

window.DSB = {
  presets: {},
  games: [],
  mods: [],
  csrfToken: null,
  lastSnapshot: null,
  ws: null,
  setText,
  setClass,
  showAlert,
  dismissAlert,
  parseJsonResponse,
  ensureCsrfToken,
  apiJson,
  renderTelemetrySnapshot: null,
};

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

function drawForceCurve(leftCurve, rightCurve) {
  const canvas = $("curve-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  ctx.strokeStyle = "#1e293b";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i += 1) {
    const y = 16 + ((h - 36) * i) / 4;
    ctx.beginPath();
    ctx.moveTo(28, y);
    ctx.lineTo(w - 14, y);
    ctx.stroke();
  }

  const plot = (pts, color) => {
    ctx.strokeStyle = color;
    ctx.lineWidth = 2.5;
    ctx.beginPath();
    pts.forEach((v, idx) => {
      const x = 28 + ((w - 42) * idx) / 9;
      const y = h - 20 - v * (h - 36);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.stroke();
  };

  plot(leftCurve || Array(10).fill(0), "#38bdf8");
  plot(rightCurve || Array(10).fill(0), "#f43f5e");
  ctx.fillStyle = "#94a3b8";
  ctx.font = "11px system-ui";
  ctx.fillText("L2 (Cyan) / R2 (Red) — Зоны хода 0..9", 30, h - 5);
}

function renderSvgController(inp, out) {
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
  setAttr($("svg-mute-led"), "fill", muteColors[out.mute_led || 0] || "#475569");

  const b0 = inp.buttons_0 || 0;
  setAttr($("svg-btn-squ"), "fill", (b0 & 0x10) ? "#c084fc" : "#1e293b");
  setAttr($("svg-btn-cro"), "fill", (b0 & 0x20) ? "#38bdf8" : "#1e293b");
  setAttr($("svg-btn-cir"), "fill", (b0 & 0x40) ? "#f43f5e" : "#1e293b");
  setAttr($("svg-btn-tri"), "fill", (b0 & 0x80) ? "#10b981" : "#1e293b");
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
  if (audio.last_bt_tlv_0x12_hex) {
    setText($("bt-tlv-hex"), audio.last_bt_tlv_0x12_hex);
  }

  const live = audio.live_haptics || {};
  const badge = $("live-hap-badge");
  if (live.paused) {
    setText(badge, `Пауза (${live.pause_reason || "yield"})`);
    setClass(badge, "badge badge-warn");
  } else if (live.running) {
    setText(badge, `LIVE: ${live.sink_mode || "active"}`);
    setClass(badge, "badge badge-ok");
  } else {
    setText(badge, live.last_error ? `Ошибка: ${live.last_error}` : "Остановлен");
    setClass(badge, live.last_error ? "badge badge-error" : "badge badge-info");
  }
  const rmsL = Number(live.rms_left || 0);
  const rmsR = Number(live.rms_right || 0);
  setText($("m-live-l"), rmsL.toFixed(3));
  setText($("m-live-r"), rmsR.toFixed(3));
  const clampedL = Math.min(1, rmsL);
  const clampedR = Math.min(1, rmsR);
  if ($("meter-vcm-l").value !== clampedL) $("meter-vcm-l").value = clampedL;
  if ($("meter-vcm-r").value !== clampedR) $("meter-vcm-r").value = clampedR;
  setText($("m-live-frames"), live.frames_processed || 0);
  setText($("m-live-bt"), live.bt_packets_sent || 0);

  const mic = audio.mic_telemetry || {};
  setText($("m-mic-in"), `${mic.input_rms_db ?? "—"} dB`);
  setText($("m-mic-out"), `${mic.output_rms_db ?? "—"} dB`);
  setText($("m-mic-gain"), `${mic.gate_gain_db ?? "—"} dB`);
  setText($("m-mic-peak"), mic.peak_level ?? "—");
  setText($("mic-gate-badge"), mic.gate_open ? "Gate: OPEN" : "Gate: Closed (-30 dB)");
}

function renderSnapshot(snap) {
  window.DSB.lastSnapshot = snap;
  if (snap.csrf_token) window.DSB.csrfToken = snap.csrf_token;
  const dev = snap.device || {};
  const inp = snap.input || {};
  const out = snap.output || {};
  const arb = snap.arbitration || {};
  const rec = snap.recorder || {};

  const connMode = arb.connection_mode || dev.connection_mode || "—";
  setText($("pill-device"), `Связь: ${connMode.toUpperCase()}`);
  setText($("pill-source"), `Слой: ${arb.active_source || "DEFAULT"} (${arb.label || ""})`);
  setText($("pill-battery"), `Батарея: ${inp.battery_percent ?? "—"}%`);
  setText($("device-mode-badge"), dev.product_name || "DualSense");

  const yieldPill = $("pill-yield");
  const yieldBadge = $("conn-yield-badge");
  if (arb.yield_active) {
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
  $("conn-auto-profile").checked = arb.auto_profile_enabled !== false;
  $("conn-force-override").checked = Boolean(arb.force_override_native);
  const directList = arb.direct_hid_yield_games || [];
  $("conn-rdr2-direct-yield").checked = directList.includes("rdr2");
  const simSel = $("conn-sim-mode");
  if (simSel) {
    simSel.disabled = !snap.is_mock;
    if (snap.is_mock && ["mock", "usb", "bluetooth"].includes(connMode)) {
      simSel.value = connMode;
    }
  }

  renderSvgController(inp, out);
  setText($("m-tx"), out.tx_count ?? 0);
  setText($("m-triggers"), `${inp.l2 ?? 0} / ${inp.r2 ?? 0}`);
  setText($("m-gyro"), (inp.gyro || [0, 0, 0]).join(", "));
  setText($("m-game"), arb.active_game || arb.foreground_exe || "—");
  setText($("wire-hex"), out.last_wire_hex || "—");

  drawForceCurve(out.left_curve, out.right_curve);
  renderAudioSnapshot(snap.audio || {});

  setText(
    $("rec-status-badge"),
    rec.is_recording
      ? `REC (${rec.frame_count} кадров)`
      : rec.last_recording_name
        ? `${rec.last_recording_name} (${rec.last_recording_frames})`
        : "Готов",
  );

  if (snap.dsx_udp) renderDsxStats(snap.dsx_udp);
  if (snap.telemetry && typeof window.DSB.renderTelemetrySnapshot === "function") {
    window.DSB.renderTelemetrySnapshot(snap.telemetry);
  }
  $("mock-panel").classList.toggle("hidden", !snap.is_mock);
}

function renderDsxStats(stats) {
  const running = Boolean(stats.running);
  setText($("dsx-status-badge"), running ? `UDP :${stats.port} Active` : "UDP Disabled");
  setClass($("dsx-status-badge"), running ? "badge badge-ok" : "badge badge-info");
  setText($("m-dsx-rx"), stats.packets_received ?? 0);
  setText($("m-dsx-rej"), stats.packets_rejected ?? 0);
  setText($("m-dsx-blk"), stats.blocked_opcodes ?? 0);

  [
    "btn-dsx-weapon",
    "btn-dsx-rgb",
    "btn-dsx-rumble",
    "btn-dsx-status",
    "btn-dsx-reset",
    "btn-dsx-firewall",
  ].forEach((id) => {
    const btn = $(id);
    if (btn) btn.disabled = !running;
  });

  const events = stats.recent_events || [];
  const nextKey = JSON.stringify(events);
  if (nextKey === lastDsxEventsKey) return;
  lastDsxEventsKey = nextKey;

  const container = $("dsx-events");
  container.replaceChildren();
  if (!events.length) {
    container.textContent = "Пока нет принятых DSX UDP пакетов.";
    return;
  }
  events.forEach((ev) => {
    const item = document.createElement("div");
    item.className = "list-item";
    const head = document.createElement("div");
    head.className = "list-item-head";
    const title = document.createElement("strong");
    title.textContent = `${ev.peer} · ${ev.bytes}B · applied=${ev.applied}`;
    const badge = document.createElement("span");
    badge.className = ev.blocked_opcodes > 0 ? "badge badge-error" : "badge badge-ok";
    badge.textContent = ev.blocked_opcodes > 0 ? `BLOCKED ${ev.blocked_opcodes}` : "OK";
    head.append(title, badge);
    item.append(head);
    if (ev.errors && ev.errors.length) {
      const p = document.createElement("p");
      p.textContent = ev.errors.join("; ");
      item.append(p);
    }
    container.append(item);
  });
}

async function loadDoctor() {
  const list = $("doctor-list");
  list.textContent = "Выполняется read-only диагностика…";
  const report = await apiJson("/api/doctor");
  list.replaceChildren();
  (report.items || []).forEach((item) => {
    const row = document.createElement("div");
    row.className = "list-item";
    const head = document.createElement("div");
    head.className = "list-item-head";
    const title = document.createElement("strong");
    title.textContent = `${item.title} (${item.code})`;
    const rawLevel = String(item.level || "info").toLowerCase();
    const safeLevel = ALLOWED_DOCTOR_LEVELS.has(rawLevel) ? rawLevel : "info";
    const badge = document.createElement("span");
    badge.className = `badge badge-${safeLevel}`;
    badge.textContent = safeLevel.toUpperCase();
    head.append(title, badge);
    const summary = document.createElement("p");
    summary.textContent = item.summary;
    row.append(head, summary);
    if (item.recommendation) {
      const rec = document.createElement("p");
      rec.textContent = `Рекомендация: ${item.recommendation}`;
      row.append(rec);
    }
    list.append(row);
  });
}

function scheduleWsReconnect() {
  if (wsReconnectTimer !== null) return;
  wsReconnectTimer = setTimeout(() => {
    wsReconnectTimer = null;
    connectWebSocket();
  }, 1500);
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
    setText($("pill-ws"), "WS: подключено");
    setClass($("pill-ws"), "pill pill-ok");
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
    setText($("pill-ws"), "WS: переподключение…");
    setClass($("pill-ws"), "pill pill-warn");
    scheduleWsReconnect();
  });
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

  const safeAction = (fn) => async () => {
    try { await fn(); } catch (err) { showAlert(err.message || String(err), "error"); }
  };

  // Connection & Auto-Yield policy controls
  const syncPolicy = safeAction(async () => {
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
  });
  ["conn-sim-mode", "conn-auto-profile", "conn-force-override", "conn-rdr2-direct-yield"]
    .forEach((id) => $(id).addEventListener("change", syncPolicy));

  $("btn-apply-output").addEventListener("click", safeAction(async () => {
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

  $("btn-stop-rumble").addEventListener("click", safeAction(async () => {
    $("inp-rumble-l").value = "0";
    $("inp-rumble-r").value = "0";
    setText($("lbl-rumble-l"), "0");
    setText($("lbl-rumble-r"), "0");
    await apiJson("/api/output", "POST", { motor_left: 0, motor_right: 0 });
    showAlert("Rumble остановлен.");
  }));

  $("btn-clear-manual").addEventListener("click", safeAction(async () => {
    await apiJson("/api/output", "POST", { clear_override: true });
    showAlert("Manual-переопределения очищены.");
  }));

  const sendMock = async () => {
    try {
      await apiJson("/api/mock/input", "POST", {
        l2: Number($("mock-l2").value), r2: Number($("mock-r2").value),
        lx: Number($("mock-lx").value), ly: Number($("mock-ly").value),
      });
    } catch (_err) { /* ignore on real hardware */ }
  };
  ["mock-l2", "mock-r2", "mock-lx", "mock-ly"].forEach((id) => $(id).addEventListener("input", sendMock));

  // Trigger Lab + Recorder
  $("trig-preset").addEventListener("change", () => {
    const p = window.DSB.presets[$("trig-preset").value];
    if (!p) return;
    $("trig-mode").value = p.mode;
    $("trig-pos").value = String(p.position);
    $("trig-end").value = String(p.end_position);
    $("trig-str").value = String(p.strength);
    $("trig-freq").value = String(p.frequency);
    $("trig-snap").value = String(p.snap_force);
    $("trig-f1").value = String(p.first_foot ?? 2);
    $("trig-f2").value = String(p.second_foot ?? 5);
    $("trig-ampa").value = String(p.amplitude_a ?? 4);
    $("trig-ampb").value = String(p.amplitude_b ?? 7);
    $("trig-period").value = String(p.period ?? 4);
    $("trig-zones").value = Array.isArray(p.zones) ? p.zones.join(",") : "";
    ["pos", "end", "str", "freq", "snap", "f1", "f2", "ampa", "ampb", "period"].forEach((k) => {
      setText($(`lbl-t-${k}`), $(`trig-${k}`).value);
    });
  });

  $("btn-apply-trigger").addEventListener("click", safeAction(async () => {
    const rawZones = $("trig-zones").value.trim();
    let parsedZones = null;
    if (rawZones) {
      parsedZones = rawZones.split(",").map((s) => Number(s.trim()));
      if (parsedZones.length !== 10 || parsedZones.some((n) => !Number.isInteger(n) || n < 0 || n > 8)) {
        throw new Error("10-Zone Curve требует ровно 10 целых чисел 0..8.");
      }
    }
    const payload = {
      side: $("trig-side").value,
      trigger: {
        mode: $("trig-mode").value, position: Number($("trig-pos").value),
        end_position: Number($("trig-end").value), strength: Number($("trig-str").value),
        frequency: Number($("trig-freq").value), snap_force: Number($("trig-snap").value),
        first_foot: Number($("trig-f1").value), second_foot: Number($("trig-f2").value),
        amplitude_a: Number($("trig-ampa").value), amplitude_b: Number($("trig-ampb").value),
        period: Number($("trig-period").value), zones: parsedZones,
      },
    };
    await apiJson("/api/triggers", "POST", payload);
    showAlert(`Триггер ${payload.side.toUpperCase()} обновлён (${payload.trigger.mode}).`);
  }));

  $("btn-off-triggers").addEventListener("click", safeAction(async () => {
    await apiJson("/api/triggers", "POST", { side: "left", trigger: { mode: "off" } });
    await apiJson("/api/triggers", "POST", { side: "right", trigger: { mode: "off" } });
    showAlert("Оба триггера переведены в безопасный режим Off (0x05).");
  }));

  $("btn-rec-start").addEventListener("click", safeAction(async () => {
    await apiJson("/api/recorder/start", "POST", { name: $("rec-name").value || "lab_session" });
    showAlert("Запись Trigger Lab начата.");
  }));
  $("btn-rec-stop").addEventListener("click", safeAction(async () => {
    const rec = await apiJson("/api/recorder/stop", "POST", {});
    $("rec-json-out").value = JSON.stringify(rec, null, 2);
    showAlert(`Запись остановлена (${rec.frames.length} кадров).`);
  }));
  $("btn-rec-replay").addEventListener("click", safeAction(async () => {
    const res = await apiJson("/api/recorder/replay", "POST", { speed: 1.0 });
    showAlert(`Воспроизведено кадров: ${res.frames_played}`);
  }));
  $("btn-rec-export").addEventListener("click", safeAction(async () => {
    const rec = await apiJson("/api/recorder/export");
    $("rec-json-out").value = JSON.stringify(rec, null, 2);
    showAlert(`Экспортировано кадров: ${rec.frames.length}`);
  }));
  $("btn-rec-import").addEventListener("click", safeAction(async () => {
    const raw = $("rec-json-out").value.trim();
    if (!raw) throw new Error("Вставьте JSON записи или сначала нажмите «Экспорт JSON».");
    const token = await ensureCsrfToken();
    const headers = { "Content-Type": "application/json" };
    if (token) headers["X-CSRF-Token"] = token;
    const resp = await fetch("/api/recorder/import", {
      method: "POST",
      headers,
      body: raw,
    });
    const payload = await parseJsonResponse(resp);
    showAlert(`Запись «${payload.data.name}» импортирована (${payload.data.frames.length} кадров).`);
  }));

  // Live Audio-to-Haptics + Burst + Mic DSP
  $("btn-live-start").addEventListener("click", safeAction(async () => {
    const st = await apiJson("/api/audio/live/start", "POST", { sink_mode: $("live-sink-mode").value });
    showAlert(`Live Audio-to-Haptics запущен (режим: ${st.sink_mode}).`);
  }));
  $("btn-live-stop").addEventListener("click", safeAction(async () => {
    await apiJson("/api/audio/live/stop", "POST", {});
    showAlert("Live Audio-to-Haptics остановлен.");
  }));

  const sendHaptics = (runBurst) => safeAction(async () => {
    const res = await apiJson("/api/audio/haptics", "POST", {
      crossover_hz: Number($("hap-hz").value), haptics_gain: Number($("hap-gain").value),
      rumble_vcm_gain: Number($("hap-rumble").value), audio_to_haptics_enabled: $("hap-a2h").checked,
      rumble_to_vcm_enabled: $("hap-r2v").checked, run_test_burst: runBurst,
    });
    showAlert(res.burst
      ? `4-ch PCM: ${res.burst.pcm_4ch_bytes}B, VCM RMS: ${res.burst.vcm_rms_left}/${res.burst.vcm_rms_right}`
      : "Параметры Audio-to-Haptics обновлены.");
  });
  $("btn-hap-save").addEventListener("click", sendHaptics(false));
  $("btn-hap-burst").addEventListener("click", sendHaptics(true));

  const runMicTest = (signalMode) => safeAction(async () => {
    const res = await apiJson("/api/audio/mic-dsp", "POST", {
      enabled: true, hpf_cutoff_hz: Number($("mic-hpf").value),
      open_threshold_db: Number($("mic-open").value), close_threshold_db: Number($("mic-close").value),
      boost_db: Number($("mic-boost").value), run_test_signal: true, signal_mode: signalMode,
    });
    if (res.test) {
      showAlert(`Mic DSP (${signalMode}): gate_open=${res.test.telemetry.gate_open}, out=${res.test.telemetry.output_rms_db} dB`);
    }
  });
  $("btn-mic-speech").addEventListener("click", runMicTest("speech_plus_rumble"));
  $("btn-mic-noise").addEventListener("click", runMicTest("quiet_noise"));

  // DSX Test buttons
  const sendDsx = (packet) => safeAction(async () => {
    const res = await apiJson("/api/dsx/test", "POST", packet);
    $("dsx-reply-out").textContent = JSON.stringify(res, null, 2);
    renderDsxStats(res.stats);
  });
  $("btn-dsx-weapon").addEventListener("click", sendDsx({ instructions: [{ type: 1, parameters: [0, 2, 16, 2, 5, 7] }] }));
  $("btn-dsx-rgb").addEventListener("click", sendDsx({ instructions: [{ type: 2, parameters: [0, 168, 85, 247] }] }));
  $("btn-dsx-rumble").addEventListener("click", sendDsx({ instructions: [{ type: 8, parameters: [0, 200, 120] }] }));
  $("btn-dsx-status").addEventListener("click", sendDsx({ instructions: [{ type: 11, parameters: [0] }] }));
  $("btn-dsx-reset").addEventListener("click", sendDsx({ instructions: [{ type: 7, parameters: [0] }] }));
  $("btn-dsx-firewall").addEventListener("click", sendDsx({ instructions: [{ type: 1, parameters: [0, 2, 12, 0xFE, 1, 2] }] }));
  $("btn-run-doctor").addEventListener("click", safeAction(loadDoctor));
}

window.addEventListener("DOMContentLoaded", async () => {
  try {
    wireCoreControls();
    const initial = await apiJson("/api/state");
    renderSnapshot(initial);
    await loadDoctor();
  } catch (err) {
    showAlert(`Ошибка инициализации: ${err.message || String(err)}`, "error");
  }
  connectWebSocket();
});
