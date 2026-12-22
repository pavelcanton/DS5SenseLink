/* DS5SenseLink v0.8.4 — PS5 Reactive FX, HiDPI Curve Renderer, SVG Halo, Slider Fills & Hydration (Strict CSP) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);

  const MODE_ACTIVE_PARAMS = {
    off: [],
    feedback: ["trig-pos", "trig-str", "trig-zones"],
    weapon: ["trig-pos", "trig-end", "trig-str"],
    vibration: ["trig-pos", "trig-str", "trig-freq", "trig-zones"],
    bow: ["trig-pos", "trig-end", "trig-str", "trig-snap"],
    galloping: ["trig-pos", "trig-end", "trig-freq", "trig-f1", "trig-f2"],
    machine: ["trig-pos", "trig-end", "trig-freq", "trig-ampa", "trig-ampb", "trig-period"],
  };
  const ALL_TRIG_PARAMS = [
    "trig-pos", "trig-end", "trig-str", "trig-freq", "trig-snap",
    "trig-f1", "trig-f2", "trig-ampa", "trig-ampb", "trig-period", "trig-zones",
  ];

  let lastHaloKey = "";
  let showAllTriggerParams = false;
  const dirtyControls = new Set();
  const hasMatchMedia = typeof window.matchMedia === "function";
  const mqForced = hasMatchMedia ? window.matchMedia("(forced-colors: active)") : null;
  const mqPrefersLight = hasMatchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
  const isForcedColors = () => Boolean(mqForced && mqForced.matches);
  const isLightTheme = () => Boolean(document.documentElement && document.documentElement.getAttribute("data-theme") === "light");
  const watchedCanvases = new WeakSet();
  const canvasSet = new Set();
  let roRafPending = false;
  const canvasResizeObs = typeof ResizeObserver === "function"
    ? new ResizeObserver((entries) => {
      if (Array.isArray(entries)) {
        entries.forEach((e) => {
          if (e && e.target && e.contentRect) {
            e.target._dsbCssW = e.contentRect.width;
            e.target._dsbCssH = e.contentRect.height;
          }
        });
      }
      if (roRafPending) return;
      roRafPending = true;
      const emit = () => {
        roRafPending = false;
        if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
          window.dispatchEvent(new CustomEvent("dsb:theme-change"));
        }
      };
      if (typeof window.requestAnimationFrame === "function") window.requestAnimationFrame(emit);
      else emit();
    })
    : null;
  let dprMedia = null;
  function invalidateCanvasSizes() {
    canvasSet.forEach((c) => { delete c._dsbCssW; delete c._dsbCssH; });
  }
  function watchDprChanges() {
    if (!hasMatchMedia) return;
    if (dprMedia && typeof dprMedia.removeEventListener === "function") dprMedia.removeEventListener("change", onDprChange);
    const dpr = Math.max(1, safeNum(window.devicePixelRatio, 1));
    dprMedia = window.matchMedia(`(resolution: ${dpr}dppx)`);
    if (dprMedia && typeof dprMedia.addEventListener === "function") dprMedia.addEventListener("change", onDprChange);
  }
  function onDprChange() {
    invalidateCanvasSizes();
    watchDprChanges();
    if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
      window.dispatchEvent(new CustomEvent("dsb:theme-change"));
    }
  }

  function safeNum(v, fb = 0) {
    if (v === null || v === undefined || v === "" || typeof v === "boolean") return fb;
    const n = Number(v);
    return Number.isFinite(n) ? n : fb;
  }

  function clampByte(v) {
    return Math.max(0, Math.min(255, Math.round(safeNum(v, 0))));
  }

  function rgbToHexClamped(r, g, b) {
    return "#" + [r, g, b].map((v) => clampByte(v).toString(16).padStart(2, "0")).join("");
  }

  function relativeLuminance(r, g, b) {
    const lin = (c) => {
      const s = clampByte(c) / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
  }

  function validCssColor(v) {
    if (typeof v !== "string" || !v || v === "transparent") return false;
    const m = v.match(/rgba\(\s*[\d.]+\s*,\s*[\d.]+\s*,\s*[\d.]+\s*,\s*([\d.]+)\s*\)|\/\s*([\d.]+)\s*\)/i);
    const a = m ? Number(m[1] ?? m[2]) : 1;
    return Number.isFinite(a) && a > 0.05;
  }

  function getCanvasPalette(canvas) {
    const forced = isForcedColors();
    const osLight = Boolean(mqPrefersLight && mqPrefersLight.matches);
    if (!forced) {
      if (isLightTheme()) {
        return {
          forced: false, isLight: true, bg: "#f8fafd", text: "#334155",
          grid: "rgba(51, 65, 85, 0.22)", gridZero: "rgba(51, 65, 85, 0.45)",
          l2: "#0369a1", r2: "#be123c",
          l2Fill: "rgba(3, 105, 161, 0.24)", l2FillMid: "rgba(3, 105, 161, 0.08)",
          r2Fill: "rgba(190, 18, 60, 0.22)", r2FillMid: "rgba(190, 18, 60, 0.08)",
          l2Prev: "#0284c7", r2Prev: "#e11d48", l2Tag: "#0369a1", r2Tag: "#be123c",
          pillBg: "rgba(248, 250, 253, 0.94)", accent: "#0369a1",
        };
      }
      return {
        forced: false, isLight: false, bg: "#070c18", text: "#94a3b8",
        grid: "rgba(71, 85, 105, 0.38)", gridZero: "rgba(148, 163, 184, 0.34)",
        l2: "#56ccf2", r2: "#fb7185",
        l2Fill: "rgba(86, 204, 242, 0.32)", l2FillMid: "rgba(0, 96, 214, 0.12)",
        r2Fill: "rgba(251, 113, 133, 0.30)", r2FillMid: "rgba(225, 29, 72, 0.11)",
        l2Prev: "#bae6fd", r2Prev: "#fecdd3", l2Tag: "#7dd3fc", r2Tag: "#fda4af",
        pillBg: "rgba(7, 12, 24, 0.92)", accent: "#56ccf2",
      };
    }
    const gcs = typeof window.getComputedStyle === "function" ? window.getComputedStyle : null;
    const cs = canvas && gcs ? gcs(canvas) : null;
    const bodyCs = document.body && gcs ? gcs(document.body) : null;
    const bg = (cs && validCssColor(cs.backgroundColor) && cs.backgroundColor)
      || (bodyCs && validCssColor(bodyCs.backgroundColor) && bodyCs.backgroundColor)
      || (osLight ? "#ffffff" : "#000000");
    const text = cs && validCssColor(cs.color) ? cs.color : (osLight ? "#000000" : "#ffffff");
    const bCol = cs ? (validCssColor(cs.borderTopColor) ? cs.borderTopColor : cs.borderColor) : "";
    const accent = validCssColor(bCol) && bCol !== text ? bCol : (osLight ? "#005a9e" : "#1aebff");
    return { forced: true, isLight: osLight, bg, text, accent, l2: accent, r2: text, l2Tag: accent, r2Tag: text, pillBg: bg };
  }

  function bindThemeMedia() {
    if (window.DSB && window.DSB._themeMediaBound) return;
    const notify = () => {
      if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
        window.dispatchEvent(new CustomEvent("dsb:theme-change"));
      }
    };
    [mqForced, mqPrefersLight].forEach((mq) => {
      if (mq && typeof mq.addEventListener === "function") mq.addEventListener("change", notify);
    });
    watchDprChanges();
    if (typeof window.addEventListener === "function") {
      window.addEventListener("resize", () => { invalidateCanvasSizes(); notify(); });
    }
    if (window.DSB) window.DSB._themeMediaBound = true;
  }

  function syncCanvasDpr(canvas, logicalW, logicalH) {
    if (!canvas) return null;
    if (canvasResizeObs && !watchedCanvases.has(canvas)) {
      watchedCanvases.add(canvas);
      canvasSet.add(canvas);
      try { canvasResizeObs.observe(canvas); } catch (_e) { /* ignore non-Element mocks */ }
    }
    const dpr = Math.max(1, safeNum(window.devicePixelRatio, 1));
    let cssW = canvas._dsbCssW;
    if (cssW === undefined || cssW <= 0) {
      const rect = typeof canvas.getBoundingClientRect === "function" ? canvas.getBoundingClientRect() : null;
      cssW = rect && Number.isFinite(rect.width) && rect.width > 0 ? rect.width : logicalW;
      if (canvasResizeObs && rect && Number.isFinite(rect.width) && rect.width > 0) canvas._dsbCssW = rect.width;
    }
    const effW = Number.isFinite(cssW) && cssW > 0 ? cssW : logicalW;
    const ratio = effW / Math.max(1, logicalW);
    const maxScale = Math.min(dpr === 1 ? 2.5 : 3.5, 2048 / Math.max(1, logicalW));
    const scale = dpr === 1 && cssW > 0 && cssW < logicalW
      ? ratio
      : Math.min(maxScale, Math.max(dpr, dpr * ratio));
    const targetW = Math.max(1, Math.min(2048, Math.round(logicalW * scale)));
    const targetH = Math.max(1, Math.round(logicalH * scale));
    if (canvas.width !== targetW) canvas.width = targetW;
    if (canvas.height !== targetH) canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.setTransform(scale, 0, 0, scale, 0, 0);
    return ctx;
  }

  function plotSeriesEnhanced(ctx, b, pts, stroke, fillTop, fillMid, dashed, opts = {}) {
    const yOff = safeNum(opts.yOffset, 0);
    const isZero = !!opts.isZero;
    const forced = !!opts.forced;
    const coords = (Array.isArray(pts) ? pts : []).map((v, idx) => {
      const c = Math.max(0, Math.min(1, safeNum(v, 0)));
      return [b.l + (b.pw * idx) / 9, b.h - b.b - c * b.ph + yOff, c];
    });
    if (!coords.length) return;
    const trace = () => { ctx.beginPath(); coords.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y))); };
    ctx.save();
    if (isZero && !forced) ctx.globalAlpha = 0.68;
    if (!dashed && !isZero && !forced && fillTop) {
      const grad = ctx.createLinearGradient(0, b.t, 0, b.h - b.b);
      grad.addColorStop(0, fillTop); grad.addColorStop(0.55, fillMid); grad.addColorStop(1, opts.isLight ? "rgba(248, 250, 253, 0)" : "rgba(7, 12, 24, 0)");
      ctx.beginPath(); ctx.moveTo(coords[0][0], b.h - b.b);
      coords.forEach(([x, y]) => ctx.lineTo(x, y));
      ctx.lineTo(coords[coords.length - 1][0], b.h - b.b); ctx.closePath();
      ctx.fillStyle = grad; ctx.fill();
    }
    ctx.lineJoin = "round"; ctx.lineCap = "round";
    if (!dashed && !isZero && !forced) {
      ctx.strokeStyle = fillTop || stroke; ctx.lineWidth = 6; trace(); ctx.stroke();
    }
    ctx.strokeStyle = stroke;
    ctx.lineWidth = isZero ? 1.5 : (dashed ? 2 : 2.5);
    if (isZero) ctx.setLineDash([3, 3]);
    else if (dashed) ctx.setLineDash(opts.dash || [6, 4]);
    trace(); ctx.stroke(); ctx.setLineDash([]);
    ctx.fillStyle = stroke;
    coords.forEach(([x, y, v]) => {
      if (v > 0.01) { ctx.beginPath(); ctx.arc(x, y, dashed ? 2.4 : 3.2, 0, Math.PI * 2); ctx.fill(); }
    });
    ctx.restore();
  }

  function drawForceCurveEnhanced(canvas, lPts, rPts, preview, liveL2 = 0, liveR2 = 0) {
    if (!canvas) return;
    if (document.documentElement && document.documentElement.dataset && document.documentElement.dataset.uiMode === "simple") return;
    const tabPanel = typeof canvas.closest === "function" ? canvas.closest(".tab-panel") : null;
    if (tabPanel && tabPanel.hidden) return;
    if (canvas._dsbCssW === 0) return;
    const w = 460; const h = 190;
    const ctx = syncCanvasDpr(canvas, w, h);
    if (!ctx) return;
    const pal = getCanvasPalette(canvas);
    const b = { w, h, l: 34, r: 16, t: 16, b: 42, pw: w - 50, ph: h - 58 };
    ctx.clearRect(0, 0, w, h);
    if (pal.forced || pal.isLight) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, w, h); }
    ctx.font = "10px ui-monospace, Consolas, monospace";
    for (let i = 0; i <= 4; i += 1) {
      const y = Math.round(b.t + (b.ph * i) / 4) + 0.5;
      ctx.strokeStyle = pal.forced ? pal.text : (i === 4 ? pal.gridZero : pal.grid);
      ctx.lineWidth = 1;
      if (pal.forced && i < 4 && typeof ctx.setLineDash === "function") ctx.setLineDash([2, 4]);
      ctx.beginPath(); ctx.moveTo(b.l, y); ctx.lineTo(b.w - b.r, y); ctx.stroke();
      if (pal.forced && typeof ctx.setLineDash === "function") ctx.setLineDash([]);
      ctx.fillStyle = pal.text;
      ctx.fillText(`F${8 - i * 2}`, 8, y + 3);
    }
    for (let z = 0; z < 10; z += 1) {
      const x = Math.round(b.l + (b.pw * z) / 9) + 0.5;
      ctx.strokeStyle = pal.forced ? pal.text : pal.grid;
      ctx.lineWidth = 1;
      if (pal.forced && typeof ctx.setLineDash === "function") ctx.setLineDash([2, 4]);
      ctx.beginPath(); ctx.moveTo(x, b.t); ctx.lineTo(x, b.h - b.b); ctx.stroke();
      if (pal.forced && typeof ctx.setLineDash === "function") ctx.setLineDash([]);
      ctx.fillStyle = pal.text;
      ctx.fillText(`Z${z}`, x - 6, b.h - b.b + 13);
    }
    const lZero = !(Array.isArray(lPts) && lPts.some((v) => safeNum(v, 0) > 0.005));
    const rZero = !(Array.isArray(rPts) && rPts.some((v) => safeNum(v, 0) > 0.005));
    const bothZero = lZero && rZero;
    plotSeriesEnhanced(ctx, b, lPts, pal.l2, pal.l2Fill, pal.l2FillMid, false, { isZero: lZero, yOffset: bothZero ? -0.6 : 0, forced: pal.forced, isLight: pal.isLight });
    plotSeriesEnhanced(ctx, b, rPts, pal.r2, pal.r2Fill, pal.r2FillMid, pal.forced, { isZero: rZero, yOffset: bothZero ? 0.6 : 0, forced: pal.forced, isLight: pal.isLight });
    if (preview && Array.isArray(preview.curve)) {
      const pCol = pal.forced ? (preview.side === "left" ? pal.accent : pal.text) : (preview.side === "left" ? pal.l2Prev : pal.r2Prev);
      plotSeriesEnhanced(ctx, b, preview.curve, pCol, null, null, true, { forced: pal.forced });
      if (Number.isFinite(Number(preview.wallStart)) && Number.isFinite(Number(preview.wallEnd))) {
        const ws = Math.max(0, Math.min(9, Number(preview.wallStart)));
        const we = Math.max(ws, Math.min(9, Number(preview.wallEnd)));
        const wx1 = b.l + (b.pw * ws) / 9;
        const wx2 = b.l + (b.pw * we) / 9;
        ctx.save();
        ctx.fillStyle = pal.isLight ? "rgba(3, 105, 161, 0.12)" : "rgba(125, 211, 252, 0.10)";
        ctx.fillRect(wx1, b.t, Math.max(2, wx2 - wx1), b.ph);
        ctx.restore();
      }
    }

    const l2Raw = Math.max(0, Math.min(255, safeNum(liveL2, 0)));
    const r2Raw = Math.max(0, Math.min(255, safeNum(liveR2, 0)));
    const l2X = b.l + (l2Raw / 255) * b.pw;
    const r2X = b.l + (r2Raw / 255) * b.pw;
    const needlesClose = l2Raw > 0 && r2Raw > 0 && Math.abs(l2X - r2X) < 52;
    const sampleY = (pts, raw) => {
      const idx = (raw / 255) * 9;
      const i0 = Math.min(8, Math.floor(idx));
      const arr = Array.isArray(pts) ? pts : [];
      const v0 = Math.max(0, Math.min(1, safeNum(arr[i0], 0)));
      const v1 = Math.max(0, Math.min(1, safeNum(arr[i0 + 1], 0)));
      return b.h - b.b - (v0 + (v1 - v0) * (idx - i0)) * b.ph;
    };
    const drawNeedle = (raw, x, pts, color, borderColor, tag, pillY) => {
      if (raw <= 0) return;
      const text = `${tag}:${Math.round((raw / 255) * 100)}%`;
      ctx.save();
      ctx.strokeStyle = color; ctx.lineWidth = 1.8;
      ctx.beginPath(); ctx.moveTo(x, b.t); ctx.lineTo(x, b.h - b.b); ctx.stroke();
      const dy = sampleY(pts, raw);
      ctx.fillStyle = color; ctx.strokeStyle = pal.bg; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(x, dy, 4, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      ctx.font = "bold 9px ui-monospace, Consolas, monospace";
      const tw = typeof ctx.measureText === "function" ? ctx.measureText(text).width : text.length * 5.6;
      const pillW = Math.max(38, Math.ceil(tw + 10)); const pillH = 14;
      const px = Math.min(b.w - b.r - pillW - 1, Math.max(b.l + 1, x > b.w - b.r - pillW - 8 ? x - pillW - 4 : x + 4));
      ctx.fillStyle = pal.pillBg;
      ctx.strokeStyle = borderColor; ctx.lineWidth = 1;
      ctx.beginPath();
      if (typeof ctx.roundRect === "function") ctx.roundRect(px, pillY, pillW, pillH, 4); else ctx.rect(px, pillY, pillW, pillH);
      ctx.fill(); ctx.stroke();
      ctx.fillStyle = color; ctx.fillText(text, px + 5, pillY + 10);
      ctx.restore();
    };
    drawNeedle(l2Raw, l2X, lPts, pal.l2Tag, pal.l2, "L2", b.t + 3);
    drawNeedle(r2Raw, r2X, rPts, pal.r2Tag, pal.r2, "R2", needlesClose ? b.t + 20 : b.t + 3);

    const legY = b.h - 7;
    ctx.fillStyle = pal.l2;
    ctx.beginPath(); ctx.arc(b.l + 4, legY - 3.5, 3, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = pal.r2;
    ctx.beginPath(); ctx.arc(b.l + 30, legY - 3.5, 3, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = pal.text;
    ctx.font = "10.5px system-ui";
    ctx.fillText("L2", b.l + 10, legY);
    ctx.fillText("R2", b.l + 36, legY);
    const rawLbl = preview
      ? `· Пунктир: превью ${String(preview.side || "").toLowerCase() === "left" ? "L2" : "R2"}`
      : "— Сила F0..F8 по зонам Z0..Z9";
    const lbl = window.DSB_I18N && typeof window.DSB_I18N.t === "function" ? window.DSB_I18N.t(rawLbl) : rawLbl;
    ctx.fillText(lbl, b.l + 54, legY);
  }

  function syncRangeFill(el) {
    if (!el || el.tagName !== "INPUT" || el.type !== "range") return;
    const min = Number(el.min === "" ? 0 : el.min);
    const max = Number(el.max === "" ? 100 : el.max);
    const val = Number(el.value);
    const ratio = Number.isFinite(val) && max > min ? Math.max(0, Math.min(1, (val - min) / (max - min))) : 0;
    const bucket = String(Math.round(ratio * 20));
    if (el.getAttribute("data-fill") !== bucket) el.setAttribute("data-fill", bucket);
  }

  function syncAllRangeFills(root = document) {
    if (!root || typeof root.querySelectorAll !== "function") return;
    root.querySelectorAll('input[type="range"]').forEach(syncRangeFill);
  }

  function syncA2tThresholdMarker() {
    const thr = $("a2t-threshold");
    const marker = $("a2t-thr-marker");
    if (!thr || !marker) return;
    const v = Number(thr.value);
    const x = Number.isFinite(v) ? Math.max(2, Math.min(98, v * 100)).toFixed(1) : "35.0";
    if (marker.getAttribute("x1") !== x) marker.setAttribute("x1", x);
    if (marker.getAttribute("x2") !== x) marker.setAttribute("x2", x);
  }

  function mountTriggerShowAllToggle() {
    const modeEl = $("trig-mode");
    const grid = modeEl && modeEl.closest ? modeEl.closest(".form-grid") : null;
    if (!grid || $("trig-show-all-params")) return;
    const props = { id: "trig-show-all-params", type: "checkbox" };
    const chk = document.createElement("input");
    Object.entries(props).forEach(([k, v]) => chk.setAttribute(k, v));
    chk.checked = showAllTriggerParams;
    chk.addEventListener("change", () => { showAllTriggerParams = chk.checked; syncTriggerLabModeUi(); });
    const lbl = document.createElement("label");
    lbl.className = "checkbox-row field-wide";
    lbl.setAttribute("for", "trig-show-all-params");
    lbl.append(chk, document.createTextNode("Показать все параметры опкодов"));
    grid.append(lbl);
  }

  function syncTriggerLabModeUi() {
    const modeEl = $("trig-mode");
    if (!modeEl) return;
    const activeSet = new Set(MODE_ACTIVE_PARAMS[modeEl.value] || []);
    ALL_TRIG_PARAMS.forEach((id) => {
      const inp = $(id);
      const wrap = inp && inp.closest ? inp.closest("label") : null;
      if (!wrap) return;
      const isActive = activeSet.has(id);
      wrap.classList.toggle("param-active", isActive);
      wrap.classList.toggle("param-inactive", !isActive);
      wrap.hidden = !isActive && !showAllTriggerParams;
    });
  }

  function updateAmbientHalo(out, connected) {
    const s0 = $("svg-lb-stop-0");
    const s1 = $("svg-lb-stop-1");
    const s2 = $("svg-lb-stop-2");
    if (!s0 || !s1) return;
    const rgb = Array.isArray(out.lightbar_rgb) && out.lightbar_rgb.length >= 3 ? out.lightbar_rgb : [0, 112, 243];
    const r = clampByte(rgb[0]);
    const g = clampByte(rgb[1]);
    const b = clampByte(rgb[2]);
    const hex = rgbToHexClamped(r, g, b);
    const isDark = !connected || r + g + b < 18;
    const lum = relativeLuminance(r, g, b);
    const op0 = isDark ? "0.02" : (0.28 - lum * 0.14).toFixed(3);
    const op1 = isDark ? "0.01" : (0.11 - lum * 0.05).toFixed(3);
    const key = `${hex}:${op0}:${op1}`;
    if (key === lastHaloKey) return;
    lastHaloKey = key;
    s0.setAttribute("stop-color", hex);
    s0.setAttribute("stop-opacity", op0);
    s1.setAttribute("stop-color", hex);
    s1.setAttribute("stop-opacity", op1);
    if (s2) s2.setAttribute("stop-color", hex);
  }

  function updateSvgHardwareStates(inp, out, connected) {
    const svg = $("ds-svg");
    if (!svg) return;
    const live = Boolean(connected);
    const b0 = live ? (inp.buttons_0 || 0) : 0;
    const b1 = live ? (inp.buttons_1 || 0) : 0;
    const b2 = live ? (inp.buttons_2 || 0) : 0;
    const dp = live ? (inp.dpad ?? 8) : 8;

    const togglePressed = (id, on) => {
      const node = $(id);
      if (node) node.classList.toggle("btn-pressed", Boolean(on));
    };
    togglePressed("svg-btn-squ", b0 & 0x10);
    togglePressed("svg-btn-cro", b0 & 0x20);
    togglePressed("svg-btn-cir", b0 & 0x40);
    togglePressed("svg-btn-tri", b0 & 0x80);
    togglePressed("svg-btn-l1", b1 & 0x01);
    togglePressed("svg-btn-r1", b1 & 0x02);
    togglePressed("svg-dpad-up", dp === 0 || dp === 1 || dp === 7);
    togglePressed("svg-dpad-right", dp === 1 || dp === 2 || dp === 3);
    togglePressed("svg-dpad-down", dp === 3 || dp === 4 || dp === 5);
    togglePressed("svg-dpad-left", dp === 5 || dp === 6 || dp === 7);

    const createOn = Boolean(b1 & 0x10);
    const optionsOn = Boolean(b1 & 0x20);
    const psOn = Boolean(b2 & 0x01);
    const setFillAndGlow = (id, on, onColor, offColor) => {
      const node = $(id);
      if (!node) return;
      const next = on ? onColor : offColor;
      if (node.getAttribute("fill") !== next) node.setAttribute("fill", next);
      node.classList.toggle("btn-pressed", on);
    };
    setFillAndGlow("svg-btn-create", createOn, "#56ccf2", "#334155");
    setFillAndGlow("svg-btn-options", optionsOn, "#56ccf2", "#334155");
    setFillAndGlow("svg-btn-ps", psOn, "#56ccf2", "#0f172a");
    togglePressed("svg-ls-dot", b1 & 0x40);
    togglePressed("svg-rs-dot", b1 & 0x80);

    const rumbling = live && ((Number(out.motor_left) || 0) > 0 || (Number(out.motor_right) || 0) > 0);
    svg.classList.toggle("rumble-active", rumbling);
  }

  const DIRTY_GROUPS = {
    output: ["inp-rgb", "inp-rumble-l", "inp-rumble-r", "inp-mute-led", "inp-pled", "inp-preserve-haptics"],
    haptics: ["hap-hz", "hap-gain", "hap-rumble", "hap-a2h", "hap-r2v"],
    mic: ["mic-hpf", "mic-open", "mic-close", "mic-boost"],
  };
  const SYNCED_CONTROL_IDS = new Set([
    ...DIRTY_GROUPS.output,
    ...DIRTY_GROUPS.haptics,
    ...DIRTY_GROUPS.mic,
  ]);

  function clearDirtyControls(group) {
    if (!group) {
      dirtyControls.clear();
      return;
    }
    const ids = DIRTY_GROUPS[String(group)];
    if (Array.isArray(ids)) {
      ids.forEach((id) => dirtyControls.delete(id));
    } else {
      dirtyControls.delete(String(group));
    }
  }

  function syncOutputControls(out, force = false) {
    if (!out || typeof out !== "object") return;
    const active = force ? null : document.activeElement;
    const setVal = (id, val, lblId = null) => {
      const el = $(id);
      if (!el || (!force && (active === el || dirtyControls.has(id))) || val === undefined || val === null) return;
      const next = String(val);
      if (el.value !== next) el.value = next;
      if (lblId && window.DSB) window.DSB.setText($(lblId), el.value);
      syncRangeFill(el);
    };
    const setChk = (id, val) => {
      const el = $(id);
      if (!el || (!force && (active === el || dirtyControls.has(id))) || typeof val !== "boolean") return;
      if (el.checked !== val) el.checked = val;
    };
    if (Array.isArray(out.lightbar_rgb) && out.lightbar_rgb.length >= 3) {
      setVal("inp-rgb", rgbToHexClamped(out.lightbar_rgb[0], out.lightbar_rgb[1], out.lightbar_rgb[2]));
    }
    setVal("inp-rumble-l", out.motor_left !== undefined ? clampByte(out.motor_left) : undefined, "lbl-rumble-l");
    setVal("inp-rumble-r", out.motor_right !== undefined ? clampByte(out.motor_right) : undefined, "lbl-rumble-r");
    setVal("inp-mute-led", out.mute_led);
    setVal("inp-pled", out.player_leds, "lbl-pled");
    setChk("inp-preserve-haptics", out.preserve_audio_haptics);
  }

  function hydrateControlsFromSnapshot(snap, force = false) {
    if (!snap) return;
    if (force) dirtyControls.clear();
    const active = force ? null : document.activeElement;
    const setVal = (id, val, lblId = null) => {
      const el = $(id);
      if (!el || (!force && (active === el || dirtyControls.has(id))) || val === undefined || val === null) return;
      const next = String(val);
      if (el.value !== next) el.value = next;
      if (lblId && window.DSB) window.DSB.setText($(lblId), el.value);
      syncRangeFill(el);
    };
    const setChk = (id, val) => {
      const el = $(id);
      if (!el || (!force && (active === el || dirtyControls.has(id))) || typeof val !== "boolean") return;
      if (el.checked !== val) el.checked = val;
    };
    syncOutputControls(snap.output || {}, force);

    const audio = snap.audio || {};
    const hc = audio.haptics_config || {};
    setVal("hap-hz", hc.crossover_hz, "lbl-hap-hz");
    setVal("hap-gain", hc.haptics_gain, "lbl-hap-gain");
    setVal("hap-rumble", hc.rumble_vcm_gain, "lbl-hap-rumble");
    setChk("hap-a2h", hc.audio_to_haptics_enabled);
    setChk("hap-r2v", hc.rumble_to_vcm_enabled);

    const mc = audio.mic_dsp_config || {};
    setVal("mic-hpf", mc.hpf_cutoff_hz, "lbl-mic-hpf");
    setVal("mic-open", mc.open_threshold_db, "lbl-mic-open");
    setVal("mic-close", mc.close_threshold_db, "lbl-mic-close");
    setVal("mic-boost", mc.boost_db, "lbl-mic-boost");
  }

  function handleSnapshot(evt) {
    const snap = evt.detail;
    if (!snap) return;
    const connected = snap.connected !== false;
    const out = snap.output || {};
    const inp = snap.input || {};
    const arb = snap.arbitration || {};
    const dev = snap.device || {};
    const rawMode = String(arb.connection_mode || dev.connection_mode || "").toLowerCase();
    const connTag = !connected ? "offline" : rawMode === "usb" ? "usb" : rawMode === "bluetooth" ? "bluetooth" : "mock";
    const devPill = $("pill-device");
    if (devPill && devPill.getAttribute("data-conn") !== connTag) {
      devPill.setAttribute("data-conn", connTag);
    }
    const simpleUi = Boolean(document.documentElement && document.documentElement.dataset && document.documentElement.dataset.uiMode === "simple");
    const ovTab = $("tab-overview");
    if (!simpleUi && (!ovTab || !ovTab.hidden)) {
      updateAmbientHalo(out, connected);
      updateSvgHardwareStates(inp, out, connected);
    }
    hydrateControlsFromSnapshot(snap, false);
    syncA2tThresholdMarker();
  }

  window.DSB = window.DSB || {};
  window.DSB.safeNum = safeNum;
  window.DSB.isForcedColors = isForcedColors;
  window.DSB.getCanvasPalette = getCanvasPalette;
  window.DSB.syncCanvasDpr = syncCanvasDpr;
  bindThemeMedia();
  window.DSB.drawForceCurveEnhanced = drawForceCurveEnhanced;
  window.DSB.syncRangeFill = syncRangeFill;
  window.DSB.syncAllRangeFills = syncAllRangeFills;
  window.DSB.syncA2tThresholdMarker = syncA2tThresholdMarker;
  window.DSB.syncTriggerLabModeUi = syncTriggerLabModeUi;
  window.DSB.syncOutputControls = (out) => { ["inp-rgb", "inp-rumble-l", "inp-rumble-r", "inp-mute-led", "inp-pled", "inp-preserve-haptics"].forEach((id) => dirtyControls.delete(id)); syncOutputControls(out, true); };

  document.addEventListener("input", (evt) => {
    const target = evt.target;
    if (!target) return;
    if (target.id && SYNCED_CONTROL_IDS.has(target.id)) dirtyControls.add(target.id);
    if (target.tagName === "INPUT" && target.type === "range") {
      syncRangeFill(target);
      if (target.id === "a2t-threshold") syncA2tThresholdMarker();
    }
  });
  document.addEventListener("change", (evt) => {
    const target = evt.target;
    if (!target) return;
    if (target.id && SYNCED_CONTROL_IDS.has(target.id)) dirtyControls.add(target.id);
    if (target.tagName === "INPUT" && target.type === "range") {
      syncRangeFill(target);
      if (target.id === "a2t-threshold") syncA2tThresholdMarker();
    }
    if (target.id === "trig-mode" || target.id === "trig-preset") {
      syncTriggerLabModeUi();
      syncAllRangeFills($("tab-triggers") || document);
    }
  });
  window.DSB = window.DSB || {};
  window.DSB.clearDirtyControls = clearDirtyControls;
  window.DSB_FX = {
    render: (snap) => handleSnapshot({ detail: snap }),
    clearDirtyControls,
  };
  window.addEventListener("dsb:ui-mode-change", () => {
    dirtyControls.clear();
    if (window.DSB.lastSnapshot) hydrateControlsFromSnapshot(window.DSB.lastSnapshot, true);
  });
  window.addEventListener("dsb:snapshot", handleSnapshot);
  window.addEventListener("DOMContentLoaded", () => {
    mountTriggerShowAllToggle();
    syncAllRangeFills();
    syncTriggerLabModeUi();
    syncA2tThresholdMarker();
    if (typeof queueMicrotask === "function") {
      queueMicrotask(() => {
        syncAllRangeFills();
        syncTriggerLabModeUi();
        syncA2tThresholdMarker();
      });
    }
    if (window.DSB.lastSnapshot) handleSnapshot({ detail: window.DSB.lastSnapshot });
  });
})();
