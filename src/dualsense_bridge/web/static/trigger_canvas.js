/* DS5SenseLink v0.8.4 — Interactive 10-Zone Trigger Canvas, A/B Split Comparator & DSB1/DSB2 Recipe Bar (CSP-safe) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const ZONE_COUNT = 10, MAX_FORCE = 8, LOGICAL_W = 540, LOGICAL_H = 210, MAX_HISTORY = 25;
  const RAMP_ZONES = [0, 1, 2, 3, 4, 5, 6, 7, 8, 8];
  const TEMPLATES = {
    wall: [0, 0, 0, 7, 7, 7, 7, 7, 7, 7],
    fps: [0, 0, 6, 7, 2, 0, 0, 0, 0, 0],
    scurve: [0, 1, 2, 4, 6, 7, 7, 8, 8, 8],
  };

  let zones = [0, 1, 2, 3, 4, 5, 6, 7, 8, 8];
  let undoStack = [], redoStack = [];
  let activeSide = "right", activeMode = "feedback", focusedZone = 0, hoveredZone = -1;
  let painting = false, lastPaintZ = -1, lastPaintF = 0, statusDebounceTimer = null, lastPainterKey = "";
  let liveInput = { l2: 0, r2: 0, l2_feedback_status: 0, r2_feedback_status: 0 };
  let liveCurves = { left: Array(10).fill(0), right: Array(10).fill(0) };
  let cachedProfiles = [];

  function syncHistoryButtons() {
    const u = $("btn-painter-undo"), r = $("btn-painter-redo");
    if (u) u.disabled = undoStack.length === 0;
    if (r) r.disabled = redoStack.length === 0;
  }
  function pushHistory() {
    const snap = zones.slice();
    const prev = undoStack[undoStack.length - 1];
    if (prev && prev.every((v, i) => v === snap[i])) return;
    undoStack.push(snap);
    if (undoStack.length > MAX_HISTORY) undoStack.shift();
    redoStack = [];
    syncHistoryButtons();
  }
  function applyHistoryStep(fromStack, toStack, label) {
    if (!fromStack.length) return false;
    toStack.push(zones.slice());
    zones = fromStack.pop();
    syncHistoryButtons();
    syncZonesToLabInput(true);
    drawPainterCanvas(true);
    updatePainterStatus(label, true);
    return true;
  }

  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") node.className = v;
      else if (k === "textContent") node.textContent = v;
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") {
        node.setAttribute(k, String(v));
      }
    });
    children.forEach((c) => node.append(c));
    return node;
  }

  function makeSelect(id, options, ariaLabel) {
    const sel = el("select", ariaLabel ? { id, "aria-label": ariaLabel } : { id });
    options.forEach(([val, txt]) => sel.append(el("option", { value: val, textContent: txt })));
    return sel;
  }

  function safeNum(v, fb = 0) {
    if (window.DSB && typeof window.DSB.safeNum === "function") return window.DSB.safeNum(v, fb);
    if (v === null || v === undefined || v === "" || typeof v === "boolean") return fb;
    const n = Number(v);
    return Number.isFinite(n) ? n : fb;
  }

  function clampByte(v) {
    return Math.max(0, Math.min(255, Math.round(safeNum(v, 0))));
  }

  function formatFeedbackByte(val) {
    const n = clampByte(val) & 0xff;
    return `0x${n.toString(16).toUpperCase().padStart(2, "0")}`;
  }

  function getCanvasBounds() {
    return { w: LOGICAL_W, h: LOGICAL_H, l: 38, r: 16, t: 34, b: 32, pw: LOGICAL_W - 54, ph: LOGICAL_H - 66 };
  }

  function syncZonesToLabInput(notifyPreview) {
    const inp = $("trig-zones");
    if (inp) inp.value = zones.join(",");
    const sideSel = $("trig-side");
    if (sideSel && sideSel.value !== activeSide) sideSel.value = activeSide;
    const modeSel = $("trig-mode");
    if (modeSel && (activeMode === "feedback" || activeMode === "vibration") && modeSel.value !== activeMode) {
      modeSel.value = activeMode;
      if (window.DSB && typeof window.DSB.enforceTriggerBounds === "function") window.DSB.enforceTriggerBounds();
      if (window.DSB && typeof window.DSB.syncTriggerLabModeUi === "function") window.DSB.syncTriggerLabModeUi();
      if (window.DSB && typeof window.DSB.syncAllRangeFills === "function") {
        window.DSB.syncAllRangeFills($("tab-triggers") || document);
      }
    }
    if (notifyPreview && window.DSB && typeof window.DSB.setLocalTriggerPreview === "function") {
      window.DSB.setLocalTriggerPreview({ side: activeSide, curve: zones.map((z) => z / MAX_FORCE) });
    }
  }

  function drawRoundedTopBar(ctx, x, y, w, h, radius) {
    if (h <= 0.5) return;
    const r = Math.min(radius, w / 2, h);
    ctx.beginPath();
    ctx.moveTo(x, y + h);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h);
    ctx.closePath();
  }

  function sampleZoneEnvelope(ratio, side) {
    const u = Math.max(0, Math.min(ZONE_COUNT - 1, ratio * ZONE_COUNT - 0.5));
    const lo = Math.floor(u);
    const hi = Math.min(ZONE_COUNT - 1, lo + 1);
    const t = u - lo;
    const series = side === activeSide
      ? zones.map((v) => v / MAX_FORCE)
      : (Array.isArray(liveCurves[side]) && liveCurves[side].length === ZONE_COUNT ? liveCurves[side] : Array(ZONE_COUNT).fill(0));
    return Math.max(0, Math.min(1, safeNum(series[lo], 0) * (1 - t) + safeNum(series[hi], 0) * t));
  }

  function drawPainterCanvas(force = false) {
    const canvas = $("painter-canvas"), tp = $("tab-triggers");
    if (!canvas || (tp && tp.hidden) || canvas._dsbCssW === 0) return;
    if (document.documentElement && document.documentElement.dataset && document.documentElement.dataset.uiMode === "simple") return;
    const fc = window.DSB && typeof window.DSB.isForcedColors === "function" ? window.DSB.isForcedColors() : false;
    const theme = (document.documentElement && document.documentElement.getAttribute("data-theme")) || "dark";
    const applied = activeSide === "left" ? liveCurves.left : liveCurves.right;
    const nextKey = `${zones.join(",")}|${activeSide}|${focusedZone}|${hoveredZone}|${liveInput.l2}|${liveInput.r2}|${(applied || []).join(",")}|${fc}|${theme}|${window.devicePixelRatio || 1}`;
    if (!force && nextKey === lastPainterKey) return;
    lastPainterKey = nextKey;
    const ctx = window.DSB && typeof window.DSB.syncCanvasDpr === "function"
      ? window.DSB.syncCanvasDpr(canvas, LOGICAL_W, LOGICAL_H)
      : canvas.getContext("2d");
    if (!ctx) return;
    const pal = window.DSB && typeof window.DSB.getCanvasPalette === "function"
      ? window.DSB.getCanvasPalette(canvas)
      : { forced: false, isLight: false, bg: "#070c18", text: "#94a3b8", accent: "#56ccf2" };
    const b = getCanvasBounds();
    const colW = b.pw / ZONE_COUNT;
    ctx.clearRect(0, 0, b.w, b.h);
    if (pal.forced || pal.isLight) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, b.w, b.h); }
    ctx.font = "10px ui-monospace, Consolas, monospace";
    for (let f = 0; f <= MAX_FORCE; f += 2) {
      const y = Math.round(b.t + b.ph - (f / MAX_FORCE) * b.ph) + 0.5;
      ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? (f === 0 ? "rgba(51, 65, 85, 0.45)" : "rgba(51, 65, 85, 0.22)") : (f === 0 ? "rgba(148, 163, 184, 0.36)" : "rgba(71, 85, 105, 0.38)"));
      ctx.lineWidth = 1;
      if (pal.forced && f > 0 && typeof ctx.setLineDash === "function") ctx.setLineDash([2, 4]);
      ctx.beginPath(); ctx.moveTo(b.l, y); ctx.lineTo(b.w - b.r, y); ctx.stroke();
      if (pal.forced && typeof ctx.setLineDash === "function") ctx.setLineDash([]);
      ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "#334155" : "#94a3b8");
      ctx.fillText(`F${f}`, 10, y + 3);
    }
    const isLeft = activeSide === "left";
    const strokeBase = pal.forced ? pal.accent : (pal.isLight ? (isLeft ? "#0369a1" : "#be123c") : (isLeft ? "#56ccf2" : "#fb7185"));
    const glowStroke = isLeft ? "rgba(86, 204, 242, 0.28)" : "rgba(251, 113, 133, 0.28)";
    const activeVal = isLeft ? liveInput.l2 : liveInput.r2;
    const activeLiveZone = activeVal > 4 ? Math.min(ZONE_COUNT - 1, Math.floor((activeVal / 255) * ZONE_COUNT)) : -1;

    const centers = [];
    for (let z = 0; z < ZONE_COUNT; z += 1) {
      const x = b.l + z * colW;
      const force = zones[z];
      const barH = (force / MAX_FORCE) * b.ph;
      const barY = b.t + b.ph - barH;
      centers.push([x + colW / 2, barY]);

      if (!pal.forced && z === activeLiveZone) {
        ctx.fillStyle = isLeft ? "rgba(86, 204, 242, 0.14)" : "rgba(251, 113, 133, 0.14)";
        ctx.fillRect(x + 1, b.t, colW - 2, b.ph);
      }
      if (!pal.forced && (z === focusedZone || z === hoveredZone)) {
        ctx.fillStyle = z === focusedZone ? "rgba(148, 163, 184, 0.16)" : "rgba(148, 163, 184, 0.09)";
        ctx.fillRect(x + 1, b.t, colW - 2, b.ph);
      }
      if (barH > 0.5) {
        drawRoundedTopBar(ctx, x + 4, barY, colW - 8, barH, 4);
        if (pal.forced) {
          ctx.fillStyle = pal.accent;
        } else {
          const grad = ctx.createLinearGradient(0, barY, 0, b.t + b.ph);
          grad.addColorStop(0, isLeft ? "rgba(86, 204, 242, 0.56)" : "rgba(251, 113, 133, 0.56)");
          grad.addColorStop(0.55, isLeft ? "rgba(0, 96, 214, 0.34)" : "rgba(225, 29, 72, 0.32)");
          grad.addColorStop(1, isLeft ? "rgba(0, 75, 181, 0.12)" : "rgba(159, 18, 57, 0.12)");
          ctx.fillStyle = grad;
        }
        ctx.fill();
        ctx.strokeStyle = pal.forced ? pal.text : strokeBase;
        ctx.lineWidth = z === focusedZone ? 1.8 : 1.1;
        ctx.stroke();
      }
      ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? (z === focusedZone ? "#0f172a" : "#334155") : (z === focusedZone ? "#f8fafc" : "#94a3b8"));
      ctx.font = z === focusedZone ? "bold 10px ui-monospace, Consolas, monospace" : "10px ui-monospace, Consolas, monospace";
      ctx.fillText(`Z${z}`, x + colW / 2 - 7, b.h - b.b + 14);
      if (force > 0) {
        ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "#0f172a" : "#e2e8f0");
        ctx.font = "bold 10px ui-monospace, Consolas, monospace";
        ctx.fillText(String(force), x + colW / 2 - 3, Math.max(26, barY - 5));
      }
    }

    ctx.save();
    ctx.lineJoin = "round"; ctx.lineCap = "round";
    if (!pal.forced && !pal.isLight) {
      ctx.strokeStyle = glowStroke; ctx.lineWidth = 5.5;
      ctx.beginPath(); centers.forEach(([cx, cy], i) => (i ? ctx.lineTo(cx, cy) : ctx.moveTo(cx, cy))); ctx.stroke();
    }
    ctx.strokeStyle = strokeBase; ctx.lineWidth = 2;
    ctx.beginPath(); centers.forEach(([cx, cy], i) => (i ? ctx.lineTo(cx, cy) : ctx.moveTo(cx, cy))); ctx.stroke();
    ctx.restore();

    centers.forEach(([cx, cy], z) => {
      const active = z === focusedZone || z === hoveredZone;
      ctx.save();
      if (active && !pal.forced) {
        ctx.beginPath(); ctx.arc(cx, cy, z === focusedZone ? 8.5 : 7, 0, Math.PI * 2);
        ctx.fillStyle = isLeft ? "rgba(86, 204, 242, 0.24)" : "rgba(251, 113, 133, 0.24)"; ctx.fill();
      }
      ctx.beginPath(); ctx.arc(cx, cy, active ? 4.4 : 3.4, 0, Math.PI * 2);
      ctx.fillStyle = pal.forced ? (active ? pal.text : pal.accent) : (active ? (pal.isLight ? "#0f172a" : "#ffffff") : strokeBase); ctx.fill();
      ctx.strokeStyle = pal.forced ? pal.bg : (active ? strokeBase : pal.bg); ctx.lineWidth = 1.6; ctx.stroke();
      ctx.restore();
    });

    if (Array.isArray(applied) && applied.length === ZONE_COUNT) {
      ctx.save();
      ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? (isLeft ? "rgba(3, 105, 161, 0.72)" : "rgba(190, 18, 60, 0.72)") : (isLeft ? "rgba(186, 230, 253, 0.85)" : "rgba(254, 205, 211, 0.85)"));
      ctx.lineWidth = 1.5; ctx.setLineDash([4, 3]);
      ctx.beginPath();
      applied.forEach((v, idx) => {
        const px = b.l + (idx + 0.5) * colW;
        const py = b.t + b.ph - Math.max(0, Math.min(1, safeNum(v, 0))) * b.ph;
        if (idx === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      });
      ctx.stroke(); ctx.restore();
    }

    const l2Raw = clampByte(liveInput.l2), r2Raw = clampByte(liveInput.r2);
    const l2Ratio = l2Raw / 255, r2Ratio = r2Raw / 255;
    const drawTravel = (raw, ratio, side, color) => {
      if (raw <= 0) return;
      const x = b.l + ratio * b.pw;
      ctx.save();
      ctx.strokeStyle = color; ctx.lineWidth = 1.9;
      ctx.beginPath(); ctx.moveTo(x, b.t); ctx.lineTo(x, b.t + b.ph); ctx.stroke();
      const iy = b.t + b.ph - sampleZoneEnvelope(ratio, side) * b.ph;
      ctx.beginPath(); ctx.arc(x, iy, 3.6, 0, Math.PI * 2); ctx.fillStyle = color; ctx.fill();
      ctx.restore();
    };
    drawTravel(l2Raw, l2Ratio, "left", pal.forced ? pal.accent : (pal.isLight ? "#0369a1" : "#56ccf2"));
    drawTravel(r2Raw, r2Ratio, "right", pal.forced ? pal.text : (pal.isLight ? "#be123c" : "#fb7185"));
    ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "#334155" : "#cbd5e1");
    ctx.font = "10px system-ui, ui-monospace, Consolas, monospace";
    const hoverTip = hoveredZone >= 0 ? ` · Z${hoveredZone}=F${zones[hoveredZone]}/8` : "";
    const isEn = window.DSB_I18N && typeof window.DSB_I18N.getLang === "function" && window.DSB_I18N.getLang() === "en";
    ctx.fillText(`${isEn ? "■ Editor · ┄ Applied" : "■ Редактор · ┄ Применено"}${hoverTip}`, b.l, 11);
    let pillRight = b.w - b.r;
    const drawTopPill = (raw, ratio, tag, textCol, borderCol) => {
      if (raw <= 0) return;
      const label = `${tag}:${Math.round(ratio * 100)}%`;
      ctx.save();
      ctx.font = "bold 9px ui-monospace, Consolas, monospace";
      const tw = typeof ctx.measureText === "function" ? ctx.measureText(label).width : label.length * 5.6;
      const pw = Math.max(40, Math.ceil(tw + 10)); const px = pillRight - pw; pillRight = px - 5;
      ctx.fillStyle = pal.forced ? pal.bg : (pal.isLight ? "rgba(248, 250, 253, 0.94)" : "rgba(7, 12, 24, 0.92)");
      ctx.strokeStyle = borderCol; ctx.lineWidth = 1;
      ctx.beginPath();
      if (typeof ctx.roundRect === "function") ctx.roundRect(px, 1, pw, 13, 4); else ctx.rect(px, 1, pw, 13);
      ctx.fill(); ctx.stroke();
      ctx.fillStyle = textCol; ctx.fillText(label, px + 5, 10.5);
      ctx.restore();
    };
    drawTopPill(r2Raw, r2Ratio, "R2", pal.forced ? pal.text : (pal.isLight ? "#be123c" : "#fda4af"), pal.forced ? pal.text : (pal.isLight ? "#be123c" : "#fb7185"));
    drawTopPill(l2Raw, l2Ratio, "L2", pal.forced ? pal.accent : (pal.isLight ? "#0369a1" : "#7dd3fc"), pal.forced ? pal.accent : (pal.isLight ? "#0369a1" : "#56ccf2"));
  }

  function updatePainterStatus(extra = "", immediate = true) {
    const emit = () => {
      statusDebounceTimer = null;
      const st = $("painter-status");
      const l2Safe = clampByte(liveInput.l2);
      const r2Safe = clampByte(liveInput.r2);
      const isEn = window.DSB_I18N && typeof window.DSB_I18N.getLang === "function" && window.DSB_I18N.getLang() === "en";
      const base = isEn
        ? `Side ${activeSide.toUpperCase()} · Zone ${focusedZone} = ${zones[focusedZone]}/8 · L2:${l2Safe} (${formatFeedbackByte(liveInput.l2_feedback_status)}) · R2:${r2Safe} (${formatFeedbackByte(liveInput.r2_feedback_status)})`
        : `Сторона ${activeSide.toUpperCase()} · Зона ${focusedZone} = ${zones[focusedZone]}/8 · L2:${l2Safe} (${formatFeedbackByte(liveInput.l2_feedback_status)}) · R2:${r2Safe} (${formatFeedbackByte(liveInput.r2_feedback_status)})`;
      window.DSB.setText(st, extra ? `${base} · ${extra}` : base);
    };
    if (statusDebounceTimer !== null) {
      clearTimeout(statusDebounceTimer);
      statusDebounceTimer = null;
    }
    if (immediate) emit();
    else statusDebounceTimer = setTimeout(emit, 120);
  }

  function zoneFromPointer(canvas, evt) {
    const rect = canvas.getBoundingClientRect();
    const x = (evt.clientX - rect.left) * (LOGICAL_W / Math.max(1, rect.width));
    const y = (evt.clientY - rect.top) * (LOGICAL_H / Math.max(1, rect.height));
    const b = getCanvasBounds();
    const z = Math.max(0, Math.min(ZONE_COUNT - 1, Math.floor(((x - b.l) / b.pw) * ZONE_COUNT)));
    const force = Math.max(0, Math.min(MAX_FORCE, Math.round(((b.t + b.ph - y) / b.ph) * MAX_FORCE)));
    return { z, force };
  }

  function paintFromPointer(evt, immediateStatus = false, interpolate = false) {
    const canvas = $("painter-canvas");
    if (!canvas) return;
    const { z, force } = zoneFromPointer(canvas, evt);
    let changedForce = false;
    if (interpolate && lastPaintZ >= 0 && lastPaintZ !== z) {
      const steps = Math.abs(z - lastPaintZ);
      for (let i = 1; i <= steps; i += 1) {
        const iz = Math.round(lastPaintZ + ((z - lastPaintZ) * i) / steps);
        const iForce = Math.max(0, Math.min(MAX_FORCE, Math.round(lastPaintF + ((force - lastPaintF) * i) / steps)));
        if (zones[iz] !== iForce) { zones[iz] = iForce; changedForce = true; }
      }
    } else if (zones[z] !== force) {
      zones[z] = force;
      changedForce = true;
    }
    const changedZone = focusedZone !== z;
    lastPaintZ = z;
    lastPaintF = force;
    if (!changedZone && !changedForce && hoveredZone === z) return;
    focusedZone = z;
    hoveredZone = z;
    if (changedForce) syncZonesToLabInput(true);
    drawPainterCanvas(true);
    updatePainterStatus("", immediateStatus);
  }

  function buildPainterCard() {
    const sideSel = makeSelect("painter-side", [["right", "Правый (R2)"], ["left", "Левый (L2)"]], "Сторона редактора кривой");
    const modeSel = makeSelect("painter-mode", [["feedback", "0x21 Упор (10 зон)"], ["vibration", "0x26 Вибрация (10 зон)"]], "Режим зон");
    const canvas = el("canvas", {
      id: "painter-canvas", className: "painter-canvas", width: String(LOGICAL_W), height: String(LOGICAL_H),
      tabindex: "0", role: "application", "aria-describedby": "painter-status",
      "aria-label": "Интерактивный редактор сопротивления триггера по 10 зонам (0..8). Стрелки ←/→ выбирают зону, ↑/↓ или 0–8 задают силу, Ctrl+Z/Y отмена.",
    });
    const status = el("div", { id: "painter-status", className: "hint painter-status", role: "status", "aria-live": "polite", textContent: "Перетаскивайте по зонам 0..9 или используйте ←/→, ↑/↓, 0–8, Ctrl+Z/Y." });
    const btnUndo = el("button", { id: "btn-painter-undo", type: "button", className: "btn btn-secondary btn-xs", disabled: "true", title: "Отменить (Ctrl+Z)", textContent: "↶ Отмена" });
    const btnRedo = el("button", { id: "btn-painter-redo", type: "button", className: "btn btn-secondary btn-xs", disabled: "true", title: "Повторить (Ctrl+Y)", textContent: "↷ Повтор" });
    const btnWall = el("button", { id: "btn-painter-wall", type: "button", className: "btn btn-secondary btn-xs", textContent: "Стена" });
    const btnFps = el("button", { id: "btn-painter-fps", type: "button", className: "btn btn-secondary btn-xs", textContent: "Курок FPS" });
    const btnScurve = el("button", { id: "btn-painter-scurve", type: "button", className: "btn btn-secondary btn-xs", textContent: "S-кривая" });
    const btnMirror = el("button", { id: "btn-painter-mirror", type: "button", className: "btn btn-secondary btn-xs", textContent: "L2↔R2" });
    const btnRamp = el("button", { id: "btn-painter-ramp", type: "button", className: "btn btn-secondary btn-xs", textContent: "Рампа (0..8)" });
    const btnClear = el("button", { id: "btn-painter-clear", type: "button", className: "btn btn-secondary btn-xs", textContent: "Очистить (0)" });
    const btnApply = el("button", { id: "btn-painter-apply", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить 10 зон" });

    const controls = el("div", { className: "form-grid mb-1" }, [
      el("label", {}, [document.createTextNode("Сторона"), sideSel]),
      el("label", {}, [document.createTextNode("Режим зон"), modeSel]),
    ]);
    const card = el("article", { className: "card" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "Интерактивный 10-зонный редактор триггера" }),
        el("span", { id: "painter-fb-badge", className: "badge badge-accent", textContent: "L2 0x00 · R2 0x00" }),
      ]),
      controls, canvas, status,
      el("div", { className: "btn-row wrap" }, [btnUndo, btnRedo, btnWall, btnFps, btnScurve, btnRamp, btnMirror, btnClear, btnApply]),
    ]);

    const applyTemplate = (arr, label) => {
      pushHistory();
      zones = arr.slice();
      syncZonesToLabInput(true);
      drawPainterCanvas(true);
      updatePainterStatus(label, true);
    };
    btnUndo.addEventListener("click", () => applyHistoryStep(undoStack, redoStack, "Отменено"));
    btnRedo.addEventListener("click", () => applyHistoryStep(redoStack, undoStack, "Повторено"));
    btnWall.addEventListener("click", () => applyTemplate(TEMPLATES.wall, "Шаблон «Стена»"));
    btnFps.addEventListener("click", () => applyTemplate(TEMPLATES.fps, "Шаблон «Курок FPS»"));
    btnScurve.addEventListener("click", () => applyTemplate(TEMPLATES.scurve, "Шаблон «S-кривая»"));
    btnMirror.addEventListener("click", () => {
      const other = activeSide === "left" ? liveCurves.right : liveCurves.left;
      const mapped = Array.isArray(other) && other.length === ZONE_COUNT ? other.map((v) => Math.max(0, Math.min(MAX_FORCE, Math.round(safeNum(v, 0) * MAX_FORCE)))) : zones.slice();
      applyTemplate(mapped, "Скопировано с противоположного триггера");
    });

    sideSel.addEventListener("change", () => { activeSide = sideSel.value; syncZonesToLabInput(true); drawPainterCanvas(true); updatePainterStatus(); });
    modeSel.addEventListener("change", () => { activeMode = modeSel.value; syncZonesToLabInput(true); });
    canvas.addEventListener("pointerdown", (evt) => {
      if (evt.pointerType === "mouse" && evt.button !== 0) return;
      pushHistory();
      painting = true; lastPaintZ = -1;
      canvas.focus();
      if (typeof canvas.setPointerCapture === "function") {
        try { canvas.setPointerCapture(evt.pointerId); } catch (_err) { /* ignore synthetic events */ }
      }
      paintFromPointer(evt, true, false);
    });
    canvas.addEventListener("pointermove", (evt) => {
      if (painting) {
        if (evt.pointerType === "mouse" && (evt.buttons & 1) === 0) { painting = false; lastPaintZ = -1; updatePainterStatus("", true); return; }
        paintFromPointer(evt, false, true);
        return;
      }
      const { z } = zoneFromPointer(canvas, evt);
      if (hoveredZone !== z) { hoveredZone = z; drawPainterCanvas(true); }
    });
    canvas.addEventListener("pointerleave", () => { if (hoveredZone !== -1) { hoveredZone = -1; drawPainterCanvas(true); } });
    const stopPaint = () => { if (painting) { painting = false; lastPaintZ = -1; updatePainterStatus("", true); } };
    canvas.addEventListener("pointerup", stopPaint);
    canvas.addEventListener("pointercancel", stopPaint);
    canvas.addEventListener("lostpointercapture", stopPaint);
    window.addEventListener("blur", stopPaint);
    canvas.addEventListener("keydown", (evt) => {
      if ((evt.ctrlKey || evt.metaKey) && !evt.altKey) {
        const k = String(evt.key || "").toLowerCase();
        if (k === "z" && !evt.shiftKey) { evt.preventDefault(); applyHistoryStep(undoStack, redoStack, "Отменено"); return; }
        if (k === "y" || (k === "z" && evt.shiftKey)) { evt.preventDefault(); applyHistoryStep(redoStack, undoStack, "Повторено"); return; }
      }
      let handled = true;
      if (evt.key === "ArrowLeft") focusedZone = Math.max(0, focusedZone - 1);
      else if (evt.key === "ArrowRight") focusedZone = Math.min(ZONE_COUNT - 1, focusedZone + 1);
      else if (evt.key === "Home") focusedZone = 0;
      else if (evt.key === "End") focusedZone = ZONE_COUNT - 1;
      else if (evt.key === "ArrowUp") { pushHistory(); zones[focusedZone] = Math.min(MAX_FORCE, zones[focusedZone] + 1); }
      else if (evt.key === "ArrowDown") { pushHistory(); zones[focusedZone] = Math.max(0, zones[focusedZone] - 1); }
      else if (/^[0-8]$/.test(evt.key)) { pushHistory(); zones[focusedZone] = Number(evt.key); }
      else handled = false;
      if (!handled) return;
      evt.preventDefault();
      syncZonesToLabInput(true);
      drawPainterCanvas(true);
      updatePainterStatus("", true);
    });

    btnRamp.addEventListener("click", () => applyTemplate(RAMP_ZONES, "Рампа применена"));
    btnClear.addEventListener("click", () => applyTemplate(Array(ZONE_COUNT).fill(0), "Зоны очищены"));
    btnApply.addEventListener("click", window.DSB.safeButtonAction(btnApply, async () => {
      syncZonesToLabInput(false);
      const freq = activeMode === "vibration" ? Math.max(1, Number(($("trig-freq") && $("trig-freq").value) || 28)) : 0;
      await window.DSB.apiJson("/api/triggers", "POST", {
        side: activeSide,
        trigger: { mode: activeMode, zones: zones.slice(), frequency: freq },
      });
      if (typeof window.DSB.setLocalTriggerPreview === "function") window.DSB.setLocalTriggerPreview(null);
      const mRu = activeMode === "vibration" ? "вибрация" : "упор", sLbl = activeSide === "left" ? "L2" : "R2";
      window.DSB.showAlert(`10-зонная кривая (${mRu}) применена на ${sLbl}.`);
    }));

    const labZones = $("trig-zones");
    if (labZones) {
      labZones.addEventListener("input", () => {
        const tokens = labZones.value.trim().split(",").map((s) => s.trim());
        if (tokens.length === ZONE_COUNT && tokens.every((tok) => /^[0-8]$/.test(tok))) {
          zones = tokens.map((tok) => Number(tok));
          drawPainterCanvas();
          updatePainterStatus("", true);
        }
      });
    }
    const labSide = $("trig-side");
    if (labSide) {
      labSide.addEventListener("change", () => {
        if (labSide.value !== activeSide) {
          activeSide = labSide.value;
          sideSel.value = activeSide;
          drawPainterCanvas();
          updatePainterStatus("", true);
        }
      });
    }
    const labPreset = $("trig-preset");
    if (labPreset) {
      labPreset.addEventListener("change", () => {
        const p = (window.DSB.presets || {})[labPreset.value];
        if (!p) return;
        if (p.mode === "feedback" || p.mode === "vibration") {
          activeMode = p.mode;
          modeSel.value = activeMode;
        }
        if (Array.isArray(p.zones) && p.zones.length === ZONE_COUNT) {
          zones = p.zones.map((v) => Math.max(0, Math.min(MAX_FORCE, Math.round(Number(v) || 0))));
          drawPainterCanvas();
          updatePainterStatus("", true);
        }
      });
    }
    return card;
  }

  function populatePresetSelectors() {
    const presets = (window.DSB && window.DSB.presets) || {};
    const keys = Object.keys(presets);
    if (!keys.length) return;
    ["ab-preset-a", "ab-preset-b"].forEach((id, idx) => {
      const sel = $(id);
      if (!sel) return;
      const prev = sel.value;
      sel.replaceChildren();
      keys.forEach((k) => {
        const lbl = window.DSB_RU && typeof window.DSB_RU.formatPresetLabel === "function"
          ? window.DSB_RU.formatPresetLabel(k, presets[k].mode) : `${k} (${presets[k].mode})`;
        sel.append(el("option", { value: k, textContent: lbl }));
      });
      if (prev && keys.includes(prev)) sel.value = prev;
      else if (keys.length > idx) sel.value = keys[idx];
    });
  }

  function renderRecipeProfileSelect(profiles) {
    cachedProfiles = Array.isArray(profiles) ? profiles : [];
    const sel = $("recipe-export-source");
    if (!sel) return;
    const prev = sel.value;
    sel.replaceChildren(el("option", { value: "__inline__", textContent: "Текущие курки" }));
    cachedProfiles.forEach((p) => {
      const pName = window.DSB_RU && typeof window.DSB_RU.formatProfileName === "function" ? window.DSB_RU.formatProfileName(p) : p.name;
      sel.append(el("option", { value: p.id, textContent: `Профиль: ${pName} (${p.id})` }));
    });
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
  }

  async function refreshRecipeProfileSelect(forceFetch = false) {
    if (!forceFetch && Array.isArray(window.DSB.profiles) && window.DSB.profiles.length) {
      renderRecipeProfileSelect(window.DSB.profiles);
      populatePresetSelectors();
      return;
    }
    try {
      const data = typeof window.DSB.getProfilesCached === "function"
        ? await window.DSB.getProfilesCached(forceFetch)
        : await window.DSB.apiJson("/api/profiles");
      if (data.trigger_presets && (!window.DSB.presets || !Object.keys(window.DSB.presets).length)) {
        window.DSB.presets = data.trigger_presets;
      }
      renderRecipeProfileSelect(data.profiles || []);
      populatePresetSelectors();
    } catch (_err) {
      /* ignore transient fetch failure */
    }
  }

  function buildAbAndRecipeCard() {
    const selA = makeSelect("ab-preset-a", [], "Пресет A для L2");
    const selB = makeSelect("ab-preset-b", [], "Пресет B для R2");
    const btnAbApply = el("button", { id: "btn-ab-apply", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить A/B (L2/R2)" });
    const btnAbSwap = el("button", { id: "btn-ab-swap", type: "button", className: "btn btn-secondary btn-xs", textContent: "Поменять A↔B" });

    const applyPair = async () => {
      const pA = (window.DSB.presets || {})[selA.value];
      const pB = (window.DSB.presets || {})[selB.value];
      if (!pA || !pB) throw new Error("Выберите оба пресета A (L2) и B (R2).");
      const results = await Promise.allSettled([
        window.DSB.apiJson("/api/triggers", "POST", { side: "left", trigger: pA }),
        window.DSB.apiJson("/api/triggers", "POST", { side: "right", trigger: pB }),
      ]);
      const errs = results
        .filter((r) => r.status === "rejected")
        .map((r) => (r.reason && r.reason.message) || String(r.reason));
      if (errs.length) throw new Error(errs.join("; "));
      if (typeof window.DSB.setLocalTriggerPreview === "function") window.DSB.setLocalTriggerPreview(null);
      const fmtP = (id, p) => (window.DSB_RU && typeof window.DSB_RU.formatPresetLabel === "function" ? window.DSB_RU.formatPresetLabel(id, p.mode) : `${id} (${p.mode})`);
      window.DSB.showAlert(`A/B тест: L2 — ${fmtP(selA.value, pA)} · R2 — ${fmtP(selB.value, pB)}.`);
    };
    btnAbApply.addEventListener("click", window.DSB.safeButtonAction(btnAbApply, applyPair));
    btnAbSwap.addEventListener("click", window.DSB.safeButtonAction(btnAbSwap, async () => {
      const prevA = selA.value;
      const prevB = selB.value;
      selA.value = prevB;
      selB.value = prevA;
      try {
        await applyPair();
      } catch (err) {
        selA.value = prevA;
        selB.value = prevB;
        throw err;
      }
    }));

    const srcSel = makeSelect("recipe-export-source", [["__inline__", "Текущие курки"]], "Источник экспорта рецепта");
    const codeBox = el("textarea", {
      id: "recipe-code-input",
      className: "code-out recipe-box",
      rows: "3",
      "aria-label": "Код рецепта DSB1:/DSB2:",
      placeholder: "Нажмите «Экспорт DSB1:/DSB2:» или вставьте код вида DSB1:... / DSB2:...",
    });
    const saveIdInp = el("input", { id: "recipe-save-id", type: "text", placeholder: "ID профиля (напр. my_fps_v2)" });
    const saveNameInp = el("input", { id: "recipe-save-name", type: "text", placeholder: "Название профиля (опц.)" });
    const lenBadge = el("span", { id: "recipe-len-badge", className: "badge badge-info", textContent: "DSB1/DSB2: —" });
    const statusOut = el("div", { id: "recipe-status", className: "hint painter-status", role: "status", "aria-live": "polite", textContent: "Компактный обмен профилями и триггерами (DSB1:/DSB2:) с проверкой CRC-32 и фаерволом опкодов." });

    const btnExport = el("button", { id: "btn-recipe-export", type: "button", className: "btn btn-secondary btn-xs", textContent: "Экспорт DSB1:/DSB2:" });
    const btnCopy = el("button", { id: "btn-recipe-copy", type: "button", className: "btn btn-secondary btn-xs", textContent: "Копировать" });
    const btnDecode = el("button", { id: "btn-recipe-decode", type: "button", className: "btn btn-secondary btn-xs", textContent: "Проверить код" });
    const btnApplyRec = el("button", { id: "btn-recipe-apply", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить рецепт" });
    const btnSaveRec = el("button", { id: "btn-recipe-save", type: "button", className: "btn btn-primary btn-xs", textContent: "Импортировать в профиль" });
    const btnLabSave = el("button", { id: "btn-lab-save-profile", type: "button", className: "btn btn-secondary btn-xs", textContent: "Сохранить текущие курки" });

    btnExport.addEventListener("click", window.DSB.safeButtonAction(btnExport, async () => {
      const choice = srcSel.value;
      let body;
      if (choice && choice !== "__inline__") {
        body = { profile_id: choice };
      } else {
        const out = (window.DSB.lastSnapshot && window.DSB.lastSnapshot.output) || {};
        body = {
          left_trigger: out.left_trigger || { mode: "off" },
          right_trigger: out.right_trigger || { mode: "off" },
          name: "Trigger Lab Shared",
          lightbar_rgb: out.lightbar_rgb || [0, 112, 243],
          player_leds: out.player_leds ?? 4,
          mute_led: out.mute_led ?? 0,
          preserve_audio_haptics: out.preserve_audio_haptics !== false,
        };
      }
      const res = await window.DSB.apiJson("/api/profiles/export-recipe", "POST", body);
      const prefix = String(res.code || "DSB1:").slice(0, 5);
      codeBox.value = res.code;
      window.DSB.setText(lenBadge, `${prefix} ${res.length} симв.`);
      window.DSB.setText(statusOut, `Экспортирован код ${prefix} (${res.length} симв.). Готов к копированию.`);
    }));

    btnCopy.addEventListener("click", window.DSB.safeButtonAction(btnCopy, async () => {
      const text = codeBox.value.trim();
      if (!text) throw new Error("Сначала экспортируйте или вставьте код DSB1: или DSB2:.");
      let copied = false;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        try { await navigator.clipboard.writeText(text); copied = true; } catch (_err) { copied = false; }
      }
      if (!copied) {
        codeBox.focus();
        codeBox.select();
        try { copied = typeof document.execCommand === "function" && Boolean(document.execCommand("copy")); } catch (_err) { copied = false; }
      }
      if (copied) {
        window.DSB.setText(statusOut, "Код рецепта скопирован в буфер обмена.");
        window.DSB.showAlert("Рецепт DSB1:/DSB2: скопирован.");
      } else {
        window.DSB.setText(statusOut, "Код выделен — нажмите Ctrl+C для копирования.");
        window.DSB.showAlert("Код выделен — нажмите Ctrl+C для копирования.", "warn");
        return false;
      }
    }));

    const runImport = async ({ applyNow, saveProfile }) => {
      const code = codeBox.value.trim();
      if (!code) throw new Error("Вставьте код рецепта, начинающийся с DSB1: или DSB2:.");
      const body = { code, apply_now: applyNow };
      if (saveProfile) {
        const pid = saveIdInp.value.trim();
        if (!pid) throw new Error("Укажите ID профиля (латиница, цифры, _ или -) для сохранения.");
        body.save_as_profile_id = pid;
        const customName = saveNameInp.value.trim();
        if (customName) body.name = customName;
      }
      const res = await window.DSB.apiJson("/api/profiles/import-recipe", "POST", body);
      const r = res.recipe;
      const extrasKeys = Object.keys(r.extras || {});
      const extrasTxt = extrasKeys.length ? ` · HW: ${extrasKeys.join(",")}` : "";
      window.DSB.setText(lenBadge, `OK: ${r.name}`);
      window.DSB.setText(statusOut, `«${r.name}» — L2:${r.left_trigger.mode}, R2:${r.right_trigger.mode}${extrasTxt}${res.saved_profile ? ` · сохранён как ${res.saved_profile.id}` : ""}${res.applied ? " · применён" : ""}`);
      if (res.saved_profile) {
        if (typeof window.DSB.reloadProfilesAndGames === "function") await window.DSB.reloadProfilesAndGames();
        else await refreshRecipeProfileSelect(true);
      }
      window.DSB.showAlert(`Рецепт «${r.name}» ${res.applied ? "применён" : "проверен"}.`);
    };

    btnDecode.addEventListener("click", window.DSB.safeButtonAction(btnDecode, () => runImport({ applyNow: false, saveProfile: false })));
    btnApplyRec.addEventListener("click", window.DSB.safeButtonAction(btnApplyRec, () => runImport({ applyNow: true, saveProfile: false })));
    btnSaveRec.addEventListener("click", window.DSB.safeButtonAction(btnSaveRec, () => runImport({ applyNow: true, saveProfile: true })));
    btnLabSave.addEventListener("click", window.DSB.safeButtonAction(btnLabSave, async () => {
      const pid = saveIdInp.value.trim();
      if (!/^[a-zA-Z0-9_-]{2,48}$/.test(pid)) {
        throw new Error("Укажите ID профиля (2–48 символов: латиница, цифры, _ или -).");
      }
      const out = (window.DSB.lastSnapshot && window.DSB.lastSnapshot.output) || {};
      const customName = saveNameInp.value.trim() || pid;
      await window.DSB.apiJson(`/api/profiles/${encodeURIComponent(pid)}`, "POST", {
        id: pid,
        name: customName,
        description: "Пользовательский профиль из Trigger Lab",
        left_trigger: out.left_trigger || { mode: "off" },
        right_trigger: out.right_trigger || { mode: "off" },
        lightbar_rgb: out.lightbar_rgb || [0, 112, 243],
        player_leds: out.player_leds ?? 4,
        mute_led: out.mute_led ?? 0,
        preserve_audio_haptics: out.preserve_audio_haptics !== false,
      });
      if (typeof window.DSB.reloadProfilesAndGames === "function") await window.DSB.reloadProfilesAndGames(true);
      else await refreshRecipeProfileSelect(true);
      window.DSB.setText(statusOut, `Текущие настройки Trigger Lab сохранены как профиль «${customName}» (${pid}).`);
      window.DSB.showAlert(`Профиль «${customName}» сохранён.`);
    }));

    return el("article", { className: "card" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "A/B Сравнение (L2 vs R2) и Обмен DSB1:" }),
        lenBadge,
      ]),
      el("h3", { textContent: "Сравнение двух пресетов (A/B)" }),
      el("div", { className: "form-grid" }, [
        el("label", {}, [document.createTextNode("Пресет A → L2"), selA]),
        el("label", {}, [document.createTextNode("Пресет B → R2"), selB]),
      ]),
      el("div", { className: "btn-row wrap" }, [btnAbApply, btnAbSwap]),
      el("hr", { className: "divider" }),
      el("h3", { textContent: "DSB1/DSB2: Обмен кодами курков и профилей" }),
      el("div", { className: "form-grid" }, [
        el("label", { className: "field-wide" }, [document.createTextNode("Источник экспорта"), srcSel]),
      ]),
      codeBox,
      el("div", { className: "form-grid mt-sm" }, [
        el("label", {}, [document.createTextNode("Сохранить как ID (опц.)"), saveIdInp]),
        el("label", {}, [document.createTextNode("Имя при сохранении (опц.)"), saveNameInp]),
      ]),
      el("div", { className: "btn-row wrap" }, [btnExport, btnCopy, btnDecode, btnApplyRec, btnSaveRec, btnLabSave]),
      statusOut,
    ]);
  }

  function handleSnapshot(evt) {
    const snap = evt.detail;
    if (!snap) return;
    const inp = snap.input || {};
    const out = snap.output || {};
    liveInput = {
      l2: clampByte(inp.l2),
      r2: clampByte(inp.r2),
      l2_feedback_status: clampByte(inp.l2_feedback_status),
      r2_feedback_status: clampByte(inp.r2_feedback_status),
    };
    liveCurves = {
      left: out.left_curve || Array(10).fill(0),
      right: out.right_curve || Array(10).fill(0),
    };
    window.DSB.setText(
      $("painter-fb-badge"),
      `L2 ${formatFeedbackByte(liveInput.l2_feedback_status)} · R2 ${formatFeedbackByte(liveInput.r2_feedback_status)}`,
    );
    const trigPanel = $("tab-triggers");
    if (!trigPanel || !trigPanel.hidden) drawPainterCanvas();
  }

  window.addEventListener("dsb:profiles-loaded", (evt) => {
    const data = evt.detail || {};
    renderRecipeProfileSelect(data.profiles || window.DSB.profiles || []);
    populatePresetSelectors();
  });
  window.addEventListener("dsb:tab-change", (evt) => {
    if (evt.detail && evt.detail.tab === "triggers") drawPainterCanvas(true);
  });
  window.addEventListener("dsb:theme-change", () => {
    const p = $("tab-triggers");
    if (!p || !p.hidden) drawPainterCanvas(true);
  });
  window.addEventListener("dsb:lang-change", () => {
    populatePresetSelectors(); renderRecipeProfileSelect(cachedProfiles); updatePainterStatus("", true);
    const p = $("tab-triggers"); if (!p || !p.hidden) drawPainterCanvas(true);
  });
  window.addEventListener("dsb:ui-mode-change", (evt) => {
    const p = $("tab-triggers");
    if (evt && evt.detail && evt.detail.mode === "pro" && (!p || !p.hidden)) drawPainterCanvas(true);
  });

  window.addEventListener("DOMContentLoaded", () => {
    const host = $("mount-trigger-workbench");
    if (!host) return;
    const grid = el("div", { className: "grid-2" }, [buildPainterCard(), buildAbAndRecipeCard()]);
    host.replaceChildren(grid);
    drawPainterCanvas(true);
    populatePresetSelectors();
    if (Array.isArray(window.DSB.profiles) && window.DSB.profiles.length) {
      renderRecipeProfileSelect(window.DSB.profiles);
    }
    window.addEventListener("dsb:snapshot", handleSnapshot);
    if (window.DSB && window.DSB.lastSnapshot) {
      handleSnapshot({ detail: window.DSB.lastSnapshot });
    }
  });
})();
