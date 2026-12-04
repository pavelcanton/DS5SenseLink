/* DualSense Bridge v0.6.4 — Scopes, Feel Sparklines, Dialog Confirm, Escape Stack & OBS Builder (Strict CSP) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const SVG_NS = "http://www.w3.org/2000/svg";

  function el(tag, props = {}, kids = []) {
    const n = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") n.className = v;
      else if (k === "textContent") n.textContent = v;
      else if (k === "checked" || k === "disabled" || k === "hidden" || k === "readOnly") n[k] = Boolean(v);
      else if (k === "value") n.value = String(v);
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") {
        n.setAttribute(k, String(v));
      }
    });
    kids.forEach((c) => { if (c !== null && c !== undefined) n.append(c); });
    return n;
  }

  function svgEl(tag, attrs = {}, kids = []) {
    const n = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") {
        n.setAttribute(k, String(v));
      }
    });
    kids.forEach((c) => { if (c !== null && c !== undefined) n.append(c); });
    return n;
  }

  function finiteNum(v, fb = 0) {
    if (v === null || v === undefined || v === "" || typeof v === "boolean") return fb;
    const n = Number(v);
    return Number.isFinite(n) ? n : fb;
  }

  async function copyTextSafe(text, selectEl = null) {
    const str = String(text || "");
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try { await navigator.clipboard.writeText(str); return true; } catch (_e) { /* fallback */ }
    }
    if (selectEl && typeof selectEl.select === "function") {
      selectEl.focus(); selectEl.select();
      try { return typeof document.execCommand === "function" && Boolean(document.execCommand("copy")); } catch (_e) { return false; }
    }
    if (document.body) {
      const ta = el("textarea", { className: "sr-only", value: str, readOnly: true });
      document.body.append(ta);
      try { ta.focus(); ta.select(); return typeof document.execCommand === "function" && Boolean(document.execCommand("copy")); }
      catch (_e) { return false; } finally { ta.remove(); }
    }
    return false;
  }

  // --- 1. UNIVERSAL ESCAPE LAYER STACK WITH FOCUS RESTORE (CJ-52, U1-08) ---
  const escapeLayers = [];

  function registerEscapeLayer(layerOrId, isOpen, close, getTrigger) {
    const layer = typeof layerOrId === "string"
      ? { id: layerOrId, isOpen, close, getTrigger } : layerOrId;
    if (!layer || !layer.id || typeof layer.isOpen !== "function" || typeof layer.close !== "function") return;
    const idx = escapeLayers.findIndex((x) => x.id === layer.id);
    if (idx >= 0) escapeLayers[idx] = layer;
    else escapeLayers.push(layer);
  }

  function restoreVisibleFocus(triggerEl) {
    if (triggerEl && triggerEl.offsetParent !== null && typeof triggerEl.focus === "function") {
      triggerEl.focus();
      return true;
    }
    return false;
  }

  function handleGlobalEscape(evt) {
    const dlg = $("dsb-confirm-dialog");
    if (dlg && dlg.open) return false;
    for (let i = escapeLayers.length - 1; i >= 0; i -= 1) {
      const layer = escapeLayers[i];
      if (!layer.isOpen()) continue;
      if (evt && typeof evt.preventDefault === "function") evt.preventDefault();
      layer.close();
      const trig = typeof layer.getTrigger === "function" ? layer.getTrigger() : null;
      restoreVisibleFocus(trig);
      return true;
    }
    const alertEl = $("banner-alert");
    if (alertEl && !alertEl.classList.contains("hidden") && window.DSB && typeof window.DSB.dismissAlert === "function") {
      window.DSB.dismissAlert();
      return true;
    }
    return false;
  }

  // --- 2. NATIVE <dialog> CONFIRMATION HELPER (U1-12) ---
  let activeConfirmCancel = null;

  function confirmDialog(opts = {}) {
    const title = String(opts.title || "Подтвердите действие");
    const body = String(opts.body || "Вы уверены?");
    const okLabel = String(opts.okLabel || "Подтвердить");
    const cancelLabel = String(opts.cancelLabel || "Отмена");
    const danger = Boolean(opts.danger);
    const dlg = $("dsb-confirm-dialog");
    if (!dlg || typeof dlg.showModal !== "function") {
      if (window.DSB && typeof window.DSB.showAlert === "function") {
        window.DSB.showAlert("Окно подтверждения недоступно — действие отменено для безопасности.", "error");
      }
      return Promise.resolve(false);
    }
    if (activeConfirmCancel) {
      const prevCancel = activeConfirmCancel;
      activeConfirmCancel = null;
      prevCancel();
    }
    const activeEl = document.activeElement;
    const returnTo = opts.triggerEl
      || (activeEl && activeEl !== document.body && activeEl !== document.documentElement ? activeEl : null)
      || (window.DSB && window.DSB._lastActionBtn)
      || null;
    const tEl = $("dsb-confirm-title");
    const bEl = $("dsb-confirm-body");
    const okBtn = $("dsb-confirm-ok");
    const cancelBtn = $("dsb-confirm-cancel");
    if (tEl) tEl.textContent = title;
    if (bEl) bEl.textContent = body;
    if (okBtn) {
      okBtn.textContent = okLabel;
      okBtn.className = danger ? "btn btn-danger btn-xs" : "btn btn-primary btn-xs";
    }
    if (cancelBtn) cancelBtn.textContent = cancelLabel;

    return new Promise((resolve) => {
      let settled = false;
      const finish = (accepted) => {
        if (settled) return;
        settled = true;
        if (activeConfirmCancel === cancelSelf) activeConfirmCancel = null;
        if (returnTo && window.DSB) window.DSB._pendingFocusReturn = returnTo;
        if (dlg.open && typeof dlg.close === "function") dlg.close();
        cleanup();
        if (returnTo && !returnTo.disabled) {
          restoreVisibleFocus(returnTo);
          if (window.DSB && window.DSB._pendingFocusReturn === returnTo) window.DSB._pendingFocusReturn = null;
        } else if (returnTo && !accepted) {
          setTimeout(() => {
            if (!returnTo.disabled && returnTo.isConnected !== false && (!document.activeElement || document.activeElement === document.body || dlg.contains(document.activeElement))) {
              restoreVisibleFocus(returnTo);
            }
            if (window.DSB && window.DSB._pendingFocusReturn === returnTo) window.DSB._pendingFocusReturn = null;
          }, 0);
        }
        resolve(accepted);
      };
      const cancelSelf = () => finish(false);
      activeConfirmCancel = cancelSelf;
      const onOk = () => finish(true);
      const onCancel = () => finish(false);
      const onNativeClose = (e) => {
        if (e && e.type === "cancel" && typeof e.preventDefault === "function") e.preventDefault();
        finish(false);
      };
      const onPointerDown = (e) => {
        if (e.target !== dlg || typeof dlg.getBoundingClientRect !== "function") return;
        const r = dlg.getBoundingClientRect();
        if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) {
          finish(false);
        }
      };
      const cleanup = () => {
        if (okBtn) okBtn.removeEventListener("click", onOk);
        if (cancelBtn) cancelBtn.removeEventListener("click", onCancel);
        dlg.removeEventListener("close", onNativeClose);
        dlg.removeEventListener("cancel", onNativeClose);
        dlg.removeEventListener("pointerdown", onPointerDown);
      };
      if (okBtn) okBtn.addEventListener("click", onOk);
      if (cancelBtn) cancelBtn.addEventListener("click", onCancel);
      dlg.addEventListener("close", onNativeClose);
      dlg.addEventListener("cancel", onNativeClose);
      dlg.addEventListener("pointerdown", onPointerDown);
      dlg.showModal();
    });
  }

  function armInlineConfirm(btn, opts = {}) {
    if (!btn) return;
    const baseText = opts.baseText || btn.textContent;
    const confirmText = opts.confirmText || "Подтвердить?";
    const timeoutMs = Number(opts.timeoutMs) || 4000;
    let timer = null;
    const disarm = () => {
      if (timer !== null) { clearTimeout(timer); timer = null; }
      btn.removeAttribute("data-confirm-armed");
      btn.textContent = baseText;
    };
    btn.addEventListener("click", async () => {
      if (btn.disabled) return;
      if (btn.getAttribute("data-confirm-armed") !== "true") {
        btn.setAttribute("data-confirm-armed", "true");
        btn.textContent = confirmText;
        timer = setTimeout(disarm, timeoutMs);
        return;
      }
      disarm();
      if (typeof opts.onConfirm === "function") await opts.onConfirm();
    });
  }

  // --- 3. FEEL TILE 68x20 SPARKLINES & TRIGGER WALL METADATA (U1-14) ---
  const PRESET_CURVES = {
    auto: { l: [0, 0.15, 0.25, 0.35, 0.45, 0.5, 0.55, 0.6, 0.65, 0.65], r: [0, 0.2, 0.35, 0.45, 0.55, 0.6, 0.6, 0.65, 0.7, 0.7] },
    fps: { l: [0, 0, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5], r: [0, 0, 0.88, 0.88, 0.88, 0.15, 0.1, 0.1, 0.1, 0.1] },
    race: { l: [0, 0.12, 0.25, 0.38, 0.5, 0.62, 0.75, 0.88, 1.0, 1.0], r: [0, 0, 0, 0, 0.72, 0.55, 0.75, 0.58, 0.78, 0.62] },
    story: { l: [0, 0, 0.45, 0.45, 0.45, 0.5, 0.5, 0.5, 0.5, 0.5], r: [0, 0, 0.72, 0.72, 0.72, 0.72, 0.15, 0.12, 0.12, 0.12] },
    eco: { l: [0, 0.05, 0.08, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1], r: [0, 0.05, 0.08, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1] },
  };
  const sparklineRefs = [];

  function curveToPoints(arr, scale) {
    return arr.map((v, i) => {
      const x = (2 + (64 * i) / 9).toFixed(1);
      const y = (18 - Math.max(0, Math.min(1, v * scale)) * 15).toFixed(1);
      return `${x},${y}`;
    }).join(" ");
  }

  function buildFeelSparkline(presetId, strengthPct = 80) {
    const spec = PRESET_CURVES[presetId] || PRESET_CURVES.auto;
    const scale = Math.max(0, Math.min(1, finiteNum(strengthPct, 80) / 100));
    const lLine = svgEl("polyline", {
      class: "feel-spark-l2 spark-l2", fill: "none", stroke: "#38bdf8", "stroke-width": "1.6",
      "stroke-linecap": "round", "stroke-linejoin": "round", points: curveToPoints(spec.l, scale),
    });
    const rLine = svgEl("polyline", {
      class: "feel-spark-r2 spark-r2", fill: "none", stroke: "#fb7185", "stroke-width": "1.6",
      "stroke-linecap": "round", "stroke-linejoin": "round", points: curveToPoints(spec.r, scale),
    });
    const svg = svgEl("svg", {
      class: "feel-sparkline", viewBox: "0 0 68 20", width: "68", height: "20", "aria-hidden": "true",
    }, [
      svgEl("line", { class: "feel-spark-axis", x1: "2", y1: "18", x2: "66", y2: "18", stroke: "currentColor", "stroke-width": "0.7", opacity: "0.35" }),
      lLine, rLine,
    ]);
    sparklineRefs.push({ presetId, lLine, rLine });
    return svg;
  }

  function updateFeelSparklines(strengthPct) {
    const scale = Math.max(0, Math.min(1, finiteNum(strengthPct, 80) / 100));
    for (let i = sparklineRefs.length - 1; i >= 0; i -= 1) {
      const item = sparklineRefs[i];
      if (!item.lLine || item.lLine.isConnected === false) { sparklineRefs.splice(i, 1); continue; }
      const spec = PRESET_CURVES[item.presetId] || PRESET_CURVES.auto;
      item.lLine.setAttribute("points", curveToPoints(spec.l, scale));
      item.rLine.setAttribute("points", curveToPoints(spec.r, scale));
    }
  }

  function updateTriggerWallMeta(boxEl, eff, fb) {
    if (!boxEl) return;
    const mode = (eff && eff.mode) || "off";
    const loc = fb && Number.isFinite(Number(fb.stop_location)) ? Math.max(0, Math.min(9, Math.round(Number(fb.stop_location)))) : 0;
    const st = (fb && fb.motor_status) || "idle";
    if (boxEl.getAttribute("data-trig-mode") !== mode) boxEl.setAttribute("data-trig-mode", mode);
    if (boxEl.getAttribute("data-stop-loc") !== String(loc)) boxEl.setAttribute("data-stop-loc", String(loc));
    if (boxEl.getAttribute("data-motor-status") !== st) boxEl.setAttribute("data-motor-status", st);
  }

  // --- 4. TAB 3 VISIBILITY-GATED HIDPI VCM & A2T SCOPES (U1-15) ---
  const VCM_LEN = 96;
  const A2T_LEN = 96;
  const vcmL = new Float32Array(VCM_LEN);
  const vcmR = new Float32Array(VCM_LEN);
  let vcmHead = 0;
  let lastBtHex = "";
  let decodedBtWave = null;
  const a2tPeak = new Float32Array(A2T_LEN);
  const a2tEma = new Float32Array(A2T_LEN);
  const a2tPulse = new Uint8Array(A2T_LEN);
  let a2tHead = 0;
  let a2tThr = 0.35;

  function decodeBtHexSamples(hexStr) {
    if (!hexStr || hexStr === lastBtHex) return decodedBtWave;
    lastBtHex = hexStr;
    const clean = String(hexStr).replace(/[^0-9a-fA-F]/g, "");
    if (clean.length < 8) { decodedBtWave = null; return null; }
    const count = Math.min(64, Math.floor(clean.length / 2));
    const out = new Float32Array(count);
    for (let i = 0; i < count; i += 1) {
      let b = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
      if (b > 127) b -= 256;
      out[i] = b / 128;
    }
    decodedBtWave = out;
    return out;
  }

  function isAudioTabVisible() {
    if (document.hidden) return false;
    if (document.documentElement && document.documentElement.dataset && document.documentElement.dataset.uiMode === "simple") return false;
    const tab = $("tab-audio");
    return Boolean(tab && !tab.hidden && tab.offsetParent !== null);
  }

  function getScopePalette(canvas) {
    if (window.DSB && typeof window.DSB.getCanvasPalette === "function") return window.DSB.getCanvasPalette(canvas);
    return { forced: false, isLight: false, bg: "#070c18", text: "#94a3b8", l2: "#38bdf8", r2: "#fb7185", accent: "#56ccf2" };
  }

  function syncScopeCtx(canvas, w, h) {
    if (window.DSB && typeof window.DSB.syncCanvasDpr === "function") return window.DSB.syncCanvasDpr(canvas, w, h);
    return canvas ? canvas.getContext("2d") : null;
  }

  function drawVcmScope() {
    const canvas = $("vcm-scope-canvas");
    if (!canvas || canvas.offsetParent === null || !isAudioTabVisible()) return;
    const w = 460; const h = 96;
    const ctx = syncScopeCtx(canvas, w, h);
    if (!ctx) return;
    const pal = getScopePalette(canvas);
    const midY = h * 0.5;
    const padL = 8; const padR = 8; const pw = w - padL - padR;
    ctx.clearRect(0, 0, w, h);
    if (pal.forced || pal.isLight) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, w, h); }
    ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? "rgba(51, 65, 85, 0.35)" : "rgba(148, 163, 184, 0.3)");
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(padL, midY + 0.5); ctx.lineTo(w - padR, midY + 0.5); ctx.stroke();

    const colL = pal.forced ? pal.accent : (pal.isLight ? "#0369a1" : "#38bdf8");
    const colR = pal.forced ? pal.text : (pal.isLight ? "#be123c" : "#fb7185");
    const drawHalf = (buf, sign, col) => {
      ctx.beginPath();
      ctx.moveTo(padL, midY);
      for (let i = 0; i < VCM_LEN; i += 1) {
        const idx = (vcmHead + i) % VCM_LEN;
        const x = padL + (pw * i) / (VCM_LEN - 1);
        const y = midY + sign * Math.min(1, buf[idx]) * (midY - 12);
        ctx.lineTo(x, y);
      }
      ctx.lineTo(padL + pw, midY);
      ctx.closePath();
      ctx.save();
      ctx.globalAlpha = pal.forced ? 0.25 : 0.22;
      ctx.fillStyle = col; ctx.fill();
      ctx.restore();
      ctx.strokeStyle = col; ctx.lineWidth = 1.6; ctx.stroke();
    };
    drawHalf(vcmL, -1, colL);
    drawHalf(vcmR, 1, colR);

    if (decodedBtWave && decodedBtWave.length > 2) {
      ctx.save();
      ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? "#0f766e" : "#34d399");
      ctx.lineWidth = 1.1; ctx.globalAlpha = 0.72;
      ctx.beginPath();
      for (let i = 0; i < decodedBtWave.length; i += 1) {
        const x = padL + (pw * i) / (decodedBtWave.length - 1);
        const y = midY - decodedBtWave[i] * (midY - 16);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.stroke(); ctx.restore();
    }
    ctx.font = "10px ui-monospace, Consolas, monospace";
    ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "#334155" : "#94a3b8");
    ctx.fillText("VCM L ↑ · VCM R ↓ (4с) · BT 0x32", padL + 2, 12);
  }

  function drawA2tScope() {
    const canvas = $("a2t-scope-canvas");
    if (!canvas || canvas.offsetParent === null || !isAudioTabVisible()) return;
    const w = 460; const h = 78;
    const ctx = syncScopeCtx(canvas, w, h);
    if (!ctx) return;
    const pal = getScopePalette(canvas);
    const padL = 8; const padR = 8; const padT = 14; const padB = 8;
    const pw = w - padL - padR; const ph = h - padT - padB;
    ctx.clearRect(0, 0, w, h);
    if (pal.forced || pal.isLight) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, w, h); }

    ctx.beginPath();
    ctx.moveTo(padL, padT + ph);
    for (let i = 0; i < A2T_LEN; i += 1) {
      const idx = (a2tHead + i) % A2T_LEN;
      ctx.lineTo(padL + (pw * i) / (A2T_LEN - 1), padT + ph - a2tEma[idx] * ph);
    }
    ctx.lineTo(padL + pw, padT + ph); ctx.closePath();
    ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "rgba(51, 65, 85, 0.16)" : "rgba(148, 163, 184, 0.18)");
    ctx.fill();

    const thrY = Math.round(padT + ph - Math.max(0, Math.min(1, a2tThr)) * ph) + 0.5;
    ctx.save();
    ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? "#b45309" : "#f59e0b");
    ctx.lineWidth = 1.3; ctx.setLineDash([4, 3]);
    ctx.beginPath(); ctx.moveTo(padL, thrY); ctx.lineTo(w - padR, thrY); ctx.stroke();
    ctx.restore();

    ctx.strokeStyle = pal.forced ? pal.accent : (pal.isLight ? "#0369a1" : "#38bdf8");
    ctx.lineWidth = 1.7;
    ctx.beginPath();
    for (let i = 0; i < A2T_LEN; i += 1) {
      const idx = (a2tHead + i) % A2T_LEN;
      const x = padL + (pw * i) / (A2T_LEN - 1);
      const y = padT + ph - a2tPeak[idx] * ph;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.stroke();
    ctx.save();
    ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? "#047857" : "#10b981");
    ctx.lineWidth = 1.6;
    for (let i = 0; i < A2T_LEN; i += 1) {
      const idx = (a2tHead + i) % A2T_LEN;
      if (!a2tPulse[idx]) continue;
      const x = padL + (pw * i) / (A2T_LEN - 1);
      ctx.beginPath(); ctx.moveTo(x, padT); ctx.lineTo(x, padT + ph); ctx.stroke();
    }
    ctx.restore();
    ctx.font = "10px ui-monospace, Consolas, monospace";
    ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "#334155" : "#94a3b8");
    ctx.fillText("A2T Peak · EMA · Порог · PULSE", padL + 2, 11);
  }

  function mountAudioScopes() {
    const btHex = $("bt-tlv-hex");
    if (btHex && !$("vcm-scope-canvas")) {
      const scope = el("canvas", {
        id: "vcm-scope-canvas", className: "scope-canvas mt-sm",
        width: "460", height: "96", role: "img",
        "aria-label": "Осциллограф стерео VCM и BT 0x32",
      });
      const existingDet = btHex.closest ? btHex.closest("details") : null;
      if (existingDet && existingDet.parentNode) {
        existingDet.parentNode.insertBefore(scope, existingDet);
      } else {
        const hexBox = btHex.closest ? btHex.closest(".hex-box") : btHex.parentElement;
        if (hexBox && hexBox.parentNode) {
          hexBox.parentNode.insertBefore(scope, hexBox);
          if (hexBox.tagName !== "DETAILS") {
            hexBox.replaceWith(el("details", { className: "add-drawer mt-sm" }, [
              el("summary", { textContent: "BT 3kHz TLV 0x12 (сырой HEX 64B int8)" }),
              el("div", { className: "drawer-body" }, [btHex]),
            ]));
          }
        }
      }
    }
    const a2tCard = $("a2t-card");
    if (a2tCard && !$("a2t-scope-canvas")) {
      a2tCard.append(el("canvas", {
        id: "a2t-scope-canvas", className: "scope-canvas mt-sm",
        width: "460", height: "78", role: "img",
        "aria-label": "График Audio-to-Trigger Peak vs EMA и порога",
      }));
    }
  }

  function pushVcmSample(rmsL, rmsR, btHex) {
    vcmL[vcmHead] = Math.max(0, Math.min(1, finiteNum(rmsL, 0)));
    vcmR[vcmHead] = Math.max(0, Math.min(1, finiteNum(rmsR, 0)));
    vcmHead = (vcmHead + 1) % VCM_LEN;
    if (btHex) decodeBtHexSamples(btHex);
    drawVcmScope();
  }

  function pushA2tSample(stOrPeak, ema, thr, active) {
    const isObj = Boolean(stOrPeak && typeof stOrPeak === "object");
    if (!isObj && stOrPeak === undefined) return;
    const pk = isObj ? stOrPeak.last_peak : stOrPeak;
    const em = isObj ? stOrPeak.ema_floor : ema;
    const act = isObj ? stOrPeak.active : active;
    const nextThr = isObj ? (stOrPeak.config && stOrPeak.config.threshold) : thr;
    a2tPeak[a2tHead] = Math.max(0, Math.min(1, finiteNum(pk, 0)));
    a2tEma[a2tHead] = Math.max(0, Math.min(1, finiteNum(em, 0)));
    a2tPulse[a2tHead] = act ? 1 : 0;
    a2tHead = (a2tHead + 1) % A2T_LEN;
    if (nextThr !== undefined && nextThr !== null && Number.isFinite(Number(nextThr))) {
      a2tThr = Number(nextThr);
    }
    drawA2tScope();
  }

  function redrawAudioScopes() {
    drawVcmScope();
    drawA2tScope();
  }

  // --- 5. OBS /overlay 1-CLICK URL BUILDER (ZERO <iframe>!) (U1-06, T1-UX-01) ---
  function makeOptSelect(id, label, opts, defVal) {
    const sel = el("select", { id }, opts.map(([v, t]) => el("option", { value: v, textContent: t })));
    sel.value = defVal;
    return { wrap: el("label", { for: id }, [document.createTextNode(label), sel]), sel };
  }

  function buildObsUrlBuilder() {
    const layout = makeOptSelect("obs-b-layout", "Макет (layout)", [["full", "Полный (full)"], ["compact", "Компактный (compact)"], ["minimal", "Минимальный (minimal)"], ["bar", "Полоса (bar)"], ["strip", "Лента (strip)"]], "compact");
    const theme = makeOptSelect("obs-b-theme", "Тема (theme)", [["dark", "Тёмная (dark)"], ["light", "Светлая (light)"], ["glass", "Стекло (glass)"], ["minimal", "Минимал (minimal)"], ["esports", "Киберспорт (esports)"], ["chroma", "Хромакей #00B140 (chroma)"]], "dark");
    const blur = makeOptSelect("obs-b-blur", "Размытие (blur)", [["1", "Вкл (blur=1)"], ["0", "Выкл — 0 GPU-лагов (blur=0)"]], "0");
    const opacity = makeOptSelect("obs-b-opacity", "Прозрачность", [["0", "0%"], ["25", "25%"], ["50", "50%"], ["75", "75%"], ["90", "90% (по умолч.)"], ["100", "100%"]], "90");
    const scale = makeOptSelect("obs-b-scale", "Масштаб (scale)", [["75", "75%"], ["85", "85%"], ["100", "100%"], ["115", "115%"], ["125", "125%"], ["150", "150%"]], "100");
    const hideOff = makeOptSelect("obs-b-hideoff", "Скрывать оффлайн", [["0", "Показывать OFFLINE"], ["1", "Скрывать при отключении"]], "1");
    const lang = makeOptSelect("obs-b-lang", "Язык HUD", [["ru", "Русский (ru)"], ["en", "English (en)"]], "ru");
    const urlOut = el("input", { id: "obs-url-output", type: "text", readOnly: true, "aria-label": "Готовый URL для OBS Browser Source", value: "" });
    const openLink = el("a", { id: "obs-url-open-link", className: "btn btn-secondary btn-xs link-btn", href: "/overlay", target: "_blank", rel: "noopener noreferrer", "aria-label": "Открыть настроенный OBS HUD (откроется в новой вкладке)", textContent: "Открыть HUD ↗" });
    const copyBtn = el("button", { id: "btn-obs-url-copy", type: "button", className: "btn btn-primary btn-xs", textContent: "📋 Копировать URL для OBS" });

    const computeUrl = () => {
      const origin = `${window.location.protocol}//${window.location.host}`;
      const params = new URLSearchParams();
      if (layout.sel.value !== "full") params.set("layout", layout.sel.value);
      if (theme.sel.value !== "dark") params.set("theme", theme.sel.value);
      if (blur.sel.value === "0") params.set("blur", "0");
      if (opacity.sel.value !== "90") params.set("opacity", opacity.sel.value);
      if (scale.sel.value !== "100") params.set("scale", scale.sel.value);
      if (hideOff.sel.value === "1") params.set("hide_offline", "1");
      if (lang.sel.value !== "en") params.set("lang", lang.sel.value);
      const qs = params.toString();
      const relPath = qs ? `/overlay?${qs}` : "/overlay";
      const fullUrl = `${origin}${relPath}`;
      urlOut.value = fullUrl;
      openLink.setAttribute("href", relPath);
      return fullUrl;
    };

    [layout.sel, theme.sel, blur.sel, opacity.sel, scale.sel, hideOff.sel, lang.sel]
      .forEach((s) => s.addEventListener("change", computeUrl));

    copyBtn.addEventListener("click", async () => {
      const copied = await copyTextSafe(computeUrl(), urlOut);
      if (window.DSB && typeof window.DSB.showAlert === "function") {
        window.DSB.showAlert(
          copied ? "URL для OBS Browser Source скопирован в буфер обмена." : "URL выделен — нажмите Ctrl+C.",
          copied ? "info" : "warn",
        );
      }
    });

    computeUrl();
    return el("div", { id: "obs-url-builder", className: "obs-builder mt-sm", role: "region", "aria-label": "Конструктор URL для OBS Overlay" }, [
      el("div", { className: "form-grid" }, [layout.wrap, theme.wrap, blur.wrap, opacity.wrap, scale.wrap, hideOff.wrap, lang.wrap]),
      el("div", { className: "obs-url-row mt-sm" }, [urlOut, copyBtn, openLink]),
    ]);
  }

  const DEFAULT_YIELD_GAMES = [
    ["rdr2", "Red Dead Redemption 2 (OldKrab / Direct-HID)"],
    ["control", "Control (Direct-HID мод)"],
    ["dead_space_remake", "Dead Space Remake (Direct-HID)"],
    ["doom_2016", "DOOM (2016) (Direct-HID)"],
  ];
  let lastYieldListKey = "";

  function renderYieldGamesList(arb, resetKey = false) {
    const host = $("conn-yield-list");
    if (!host || !arb) return;
    const enabledList = Array.isArray(arb.direct_hid_yield_games) ? arb.direct_hid_yield_games : [];
    const enabledSet = new Set(enabledList);
    const items = new Map(DEFAULT_YIELD_GAMES);
    ((window.DSB && window.DSB.games) || []).forEach((g) => {
      const gid = g && (g.game_id || g.id);
      if (gid && (g.passthrough_mode === "direct_hid_mod_yield" || enabledSet.has(gid))) items.set(gid, g.title || gid);
    });
    enabledList.forEach((gid) => { if (!items.has(gid)) items.set(gid, gid); });
    const key = Array.from(items.keys()).map((id) => `${id}:${enabledSet.has(id) ? 1 : 0}`).join("|");
    if (!resetKey && key === lastYieldListKey) return;
    lastYieldListKey = key;
    const rdr2Chk = $("conn-rdr2-direct-yield");
    const rdr2Label = rdr2Chk && rdr2Chk.closest ? rdr2Chk.closest("label") : null;
    Array.from(host.querySelectorAll("[data-dynamic-yield]")).forEach((n) => n.remove());
    items.forEach((title, gid) => {
      if (gid === "rdr2" && rdr2Label) return;
      const chk = el("input", { type: "checkbox", checked: enabledSet.has(gid) });
      chk.addEventListener("change", async () => {
        chk.disabled = true;
        try {
          await window.DSB.apiJson(`/api/easy/games/${encodeURIComponent(gid)}/yield`, "POST", { enabled: chk.checked });
          window.DSB.showAlert(`Direct-HID Yield для «${title}» ${chk.checked ? "включён" : "выключен"}.`);
        } catch (err) {
          chk.checked = !chk.checked;
          window.DSB.showAlert(err.message || String(err), "error");
        } finally { chk.disabled = false; }
      });
      host.append(el("label", { className: "checkbox-row", "data-dynamic-yield": gid }, [chk, document.createTextNode(` ${title}`)]));
    });
  }

  // --- 7. SYSTEM DOCTOR COLLAPSIBLE OK, GUIDED ACTIONS & ZERO-PII EXPORT (T1-WIN-05, U1-16) ---
  const DOCTOR_LEVELS = new Set(["ok", "warn", "error", "info"]);
  const DOCTOR_CODE_ACTIONS = {
    DUALSENSE_HAPTICS_ENDPOINT_HEALTH: { action: "fix_dualsense_haptics_volume", label: "🔊 Поднять громкость DualSense" },
    DUALSENSE_HAPTICS_MUTED: { action: "fix_dualsense_haptics_volume", label: "🔊 Поднять громкость DualSense" },
    DUALSENSE_MIC_ZERO_VOLUME: { action: "fix_dualsense_mic_gain", label: "🎙 Включить микрофон DualSense" },
    AUDIO_DEFAULT_HIJACK: { action: "open_windows_sound", label: "⚙ Открыть звук Windows" },
    BT_POWER_SAVING: { action: "open_windows_bluetooth", label: "📶 Открыть Bluetooth Windows" },
    AUTOSTART_DISABLED_IN_TASK_MANAGER: { action: "open_windows_startup", label: "🚀 Открыть автозагрузку Windows" },
    STEAM_INPUT_CONFLICT: { action: "open_steam_game_properties", label: "🎮 Настройки контроллера Steam" },
  };

  function resolveDoctorSteamAppId(item) {
    if (item && Number(item.steam_app_id) > 0) return Number(item.steam_app_id);
    const list = item && item.details && Array.isArray(item.details.conflicts) ? item.details.conflicts : [];
    const hit = list.find((c) => c && Number(c.steam_app_id) > 0);
    return hit ? Number(hit.steam_app_id) : null;
  }

  function buildDoctorItemNode(item, reloadDoctorFn) {
    const rawLevel = String(item.level || "info").toLowerCase();
    const safeLevel = DOCTOR_LEVELS.has(rawLevel) ? rawLevel : "info";
    const head = el("div", { className: "list-item-head" }, [
      el("strong", { textContent: `${item.title} (${item.code})` }),
      el("span", { className: `badge badge-${safeLevel}`, textContent: safeLevel.toUpperCase() }),
    ]);
    const kids = [head, el("p", { textContent: item.summary || "" })];
    if (item.recommendation) kids.push(el("p", { textContent: `Рекомендация: ${item.recommendation}` }));
    const actionableLevel = safeLevel === "warn" || safeLevel === "error";
    const mapped = actionableLevel
      ? (item.action_id ? { action: item.action_id, label: item.action_label || "Исправить" } : DOCTOR_CODE_ACTIONS[item.code])
      : null;
    const steamAppId = resolveDoctorSteamAppId(item);
    const canRun = Boolean(mapped && mapped.action && (mapped.action !== "open_steam_game_properties" || steamAppId));
    if (canRun) {
      const btnAct = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: mapped.label });
      const btnRecheck = el("button", { type: "button", className: "btn btn-ghost btn-xs hidden", textContent: "↻ Проверить снова" });
      btnAct.addEventListener("click", window.DSB.safeButtonAction(btnAct, async () => {
        const body = { action: mapped.action };
        if (steamAppId) body.steam_app_id = steamAppId;
        const res = await window.DSB.apiJson("/api/doctor/action", "POST", body);
        window.DSB.showAlert((res && res.message_ru) || "Действие выполнено.");
        btnRecheck.classList.remove("hidden");
        if (res && res.changed && typeof reloadDoctorFn === "function") await reloadDoctorFn();
      }));
      btnRecheck.addEventListener("click", window.DSB.safeButtonAction(btnRecheck, async () => {
        if (typeof reloadDoctorFn === "function") await reloadDoctorFn();
      }));
      kids.push(el("div", { className: "btn-row wrap mt-xs" }, [btnAct, btnRecheck]));
    }
    return el("div", { className: "list-item" }, kids);
  }

  function renderDoctorReport(list, report, reloadDoctorFn) {
    if (!list) return;
    list.replaceChildren();
    const items = (report && report.items) || [];
    const attention = [];
    const okItems = [];
    items.forEach((it) => {
      if (String(it.level || "").toLowerCase() === "ok") okItems.push(it);
      else attention.push(it);
    });
    attention.forEach((it) => list.append(buildDoctorItemNode(it, reloadDoctorFn)));
    if (okItems.length) {
      if (!attention.length) {
        list.append(el("p", { className: "hint", textContent: "Все диагностические проверки пройдены без замечаний." }));
      }
      const body = el("div", { className: "drawer-body" }, okItems.map((it) => buildDoctorItemNode(it, reloadDoctorFn)));
      list.append(el("details", { className: "add-drawer doctor-ok-group" }, [
        el("summary", { textContent: `✓ Пройденные проверки (${okItems.length})` }),
        body,
      ]));
    }
  }

  function downloadJsonFile(payload, filename) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }));
    const link = el("a", { href: url, download: filename, className: "hidden" });
    document.body.append(link);
    try { link.click(); } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
  }

  function wireDoctorExportButtons() {
    const btnMd = $("btn-doctor-export-md");
    const btnJson = $("btn-doctor-export-json");
    const btnBundle = $("btn-doctor-export-bundle");
    if (btnBundle && !btnBundle.dataset.wired) {
      btnBundle.dataset.wired = "1";
      btnBundle.addEventListener("click", window.DSB.safeButtonAction(btnBundle, async () => {
        const res = await window.DSB.apiJson("/api/doctor/bundle");
        downloadJsonFile(res || {}, "dualsense-support-bundle.json");
        window.DSB.showAlert("Пакет диагностики dualsense-support-bundle.json (Zero-PII) сохранён.");
      }));
    }
    if (btnMd && !btnMd.dataset.wired) {
      btnMd.dataset.wired = "1";
      btnMd.addEventListener("click", window.DSB.safeButtonAction(btnMd, async () => {
        const res = await window.DSB.apiJson("/api/doctor/export");
        const md = (res && res.markdown) || JSON.stringify(res, null, 2);
        const copied = await copyTextSafe(md);
        window.DSB.showAlert(
          copied ? "Zero-PII отчёт Doctor (Markdown) скопирован в буфер обмена." : "Буфер обмена недоступен.",
          copied ? "info" : "warn",
        );
      }));
    }
    if (btnJson && !btnJson.dataset.wired) {
      btnJson.dataset.wired = "1";
      btnJson.addEventListener("click", window.DSB.safeButtonAction(btnJson, async () => {
        const res = await window.DSB.apiJson("/api/doctor/export");
        downloadJsonFile((res && res.json) || res || {}, "dualsense-doctor-report.json");
        window.DSB.showAlert("Файл dualsense-doctor-report.json (Zero-PII) сохранён.");
      }));
    }
  }

  function wireConfigBackupButtons() {
    const btnExp = $("btn-config-export");
    const btnImp = $("btn-config-import");
    const fileInp = $("config-import-file");
    if (btnExp && !btnExp.dataset.wired) {
      btnExp.dataset.wired = "1";
      btnExp.addEventListener("click", window.DSB.safeButtonAction(btnExp, async () => {
        const res = await window.DSB.apiJson("/api/config/export");
        downloadJsonFile(res || {}, "dualsense-config-backup.json");
        window.DSB.showAlert("Резервная копия dualsense-config-backup.json (Zero-PII) сохранена.");
      }));
    }
    if (btnImp && fileInp && !btnImp.dataset.wired) {
      btnImp.dataset.wired = "1";
      btnImp.addEventListener("click", () => { fileInp.value = ""; fileInp.click(); });
      fileInp.addEventListener("change", async () => {
        if (!fileInp.files || !fileInp.files.length) return;
        try {
          const text = await fileInp.files[0].text();
          const bundle = JSON.parse(text);
          const preview = await window.DSB.apiJson("/api/config/import", "POST", { bundle, mode: "merge", dry_run: true });
          const c = (preview && preview.counts) || {};
          const msg = `Импортировать (Merge): профилей ${c.profiles ?? 0}, игр ${c.user_games ?? 0}, модов ${c.user_mods ?? 0}?`;
          if (!(await confirmDialog({ title: "Импорт резервной копии", body: msg, okLabel: "Импортировать", triggerEl: btnImp }))) return;
          await window.DSB.apiJson("/api/config/import", "POST", { bundle, mode: "merge", dry_run: false });
          if (typeof window.DSB.reloadProfilesAndGames === "function") await window.DSB.reloadProfilesAndGames(true);
          if (typeof window.DSB.reloadModHub === "function") await window.DSB.reloadModHub(true);
          window.DSB.showAlert("Резервная копия конфигурации успешно импортирована.");
        } catch (err) {
          window.DSB.showAlert(err && err.message ? err.message : String(err), "error");
        }
      });
    }
  }

  // --- 8. PROFILE LIFECYCLE & BUYER'S GUIDE RENDERERS (T1-LIB-03) ---
  let cloneSeq = 0;

  function buildCloneIdentity(sourceId, sourceName) {
    cloneSeq = (cloneSeq + 1) % 1296;
    const stamp = `${Date.now().toString(36).slice(-4)}${cloneSeq.toString(36).padStart(2, "0")}`;
    const suffix = `_copy_${stamp}`;
    const strippedId = String(sourceId || "profile").replace(/(?:_copy_[a-z0-9]+)+$/i, "") || "profile";
    const maxBase = Math.max(1, 48 - suffix.length);
    const baseId = strippedId.slice(0, maxBase).replace(/_+$/, "") || "p";
    const newId = `${baseId}${suffix}`.slice(0, 48);
    const nameSuffix = " (копия)";
    const strippedName = String(sourceName || newId).replace(/(?:\s*\(копия\))+$/i, "").trim() || newId;
    const newName = `${strippedName.slice(0, Math.max(1, 80 - nameSuffix.length)).trim()}${nameSuffix}`.slice(0, 80);
    return { newId, newName };
  }

  function renderProfileList(pList, profiles, activeProfileId, onSelect, onReload) {
    if (!pList) return;
    pList.replaceChildren();
    const originMap = { builtin: ["Встроенный", "badge-info"], builtin_override: ["Изменён", "badge-warn"], custom: ["Свой", "badge-accent"] };
    (profiles || []).forEach((prof) => {
      const isAct = prof.id === activeProfileId;
      const orig = String(prof.origin || "builtin");
      const [origLbl, origCls] = originMap[orig] || originMap.builtin;
      const activeBadge = el("span", { className: isAct ? "badge badge-ok profile-active-badge" : "badge badge-ok profile-active-badge hidden", textContent: "Активен" });
      const btnAct = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: "Активировать" });
      btnAct.addEventListener("click", window.DSB.safeButtonAction(btnAct, async () => {
        await window.DSB.apiJson("/api/profiles/select", "POST", { profile_id: prof.id });
        if (typeof onSelect === "function") onSelect(prof.id);
        window.DSB.showAlert(`Профиль «${prof.name}» активирован.`);
      }));
      const btnClone = el("button", { type: "button", className: "btn btn-ghost btn-xs", textContent: "Клонировать" });
      btnClone.addEventListener("click", window.DSB.safeButtonAction(btnClone, async () => {
        const { newId, newName } = buildCloneIdentity(prof.id, prof.name);
        const res = await window.DSB.apiJson(`/api/profiles/${encodeURIComponent(prof.id)}/clone`, "POST", { new_id: newId, name: newName });
        if (typeof onReload === "function") await onReload(true);
        window.DSB.showAlert(`Создана копия профиля «${(res.profile && res.profile.name) || newId}».`);
      }));
      const acts = [el("span", { className: `badge ${origCls}`, textContent: origLbl }), activeBadge, btnAct, btnClone];
      if (orig === "builtin_override") {
        const btnReset = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: "Сбросить" });
        btnReset.addEventListener("click", window.DSB.safeButtonAction(btnReset, async () => {
          if (!(await confirmDialog({ title: "Сбросить профиль?", body: `Восстановить заводские параметры для «${prof.name}»?`, okLabel: "Сбросить", danger: true, triggerEl: btnReset }))) return;
          await window.DSB.apiJson(`/api/profiles/${encodeURIComponent(prof.id)}/reset`, "POST", {});
          if (typeof onReload === "function") await onReload(true);
          window.DSB.showAlert(`Профиль «${prof.name}» восстановлен по умолчанию.`);
        }));
        acts.push(btnReset);
      } else if (orig === "custom") {
        const btnDel = el("button", { type: "button", className: "btn btn-danger btn-xs", textContent: "Удалить" });
        btnDel.addEventListener("click", window.DSB.safeButtonAction(btnDel, async () => {
          if (!(await confirmDialog({ title: "Удалить профиль?", body: `Удалить пользовательский профиль «${prof.name}»?`, okLabel: "Удалить", danger: true, triggerEl: btnDel }))) return;
          await window.DSB.apiJson(`/api/profiles/${encodeURIComponent(prof.id)}`, "DELETE");
          if (typeof onReload === "function") await onReload(true);
          window.DSB.showAlert(`Профиль «${prof.name}» удалён.`);
        }));
        acts.push(btnDel);
      }
      const item = el("div", { className: "list-item", "data-profile-id": prof.id, "data-active": isAct ? "true" : "false" }, [
        el("div", { className: "list-item-head" }, [el("strong", { textContent: prof.name }), el("div", { className: "header-actions" }, acts)]),
        el("p", { textContent: `${prof.description} (L2: ${prof.left_trigger.mode}, R2: ${prof.right_trigger.mode})` }),
      ]);
      pList.append(item);
    });
  }

  function renderBuyersGuide(g) {
    const rec = (g && g.recommended_controller) || {};
    const sumEl = $("guide-summary");
    if (sumEl) {
      sumEl.textContent = `Цель: ${g.target_pc}. Рекомендуем ${rec.revision} (${rec.model}, FCC ${rec.fcc_id}): ${rec.summary} ${rec.sticks_note}`;
      sumEl.classList.remove("hidden");
    }
    const revBox = $("guide-revisions");
    if (revBox) {
      revBox.replaceChildren();
      (g.revisions || []).forEach((r) => {
        const cls = r.verdict === "recommended" ? "badge-ok" : r.verdict === "avoid" ? "badge-error" : "badge-warn";
        revBox.append(el("div", { className: "list-item" }, [
          el("div", { className: "list-item-head" }, [el("strong", { textContent: `${r.revision} · ${r.model} (${r.fcc_id})` }), el("span", { className: `badge ${cls}`, textContent: `${r.battery_hours} · ${r.verdict.toUpperCase()}` })]),
          el("p", { textContent: `Признак: ${r.serial_hint} | Триггеры: ${r.triggers}` }),
          el("p", { textContent: `Стики: ${r.sticks} | DS5Dongle: ${r.ds5dongle}` }),
        ]));
      });
    }
    const connBox = $("guide-connections");
    if (connBox) {
      connBox.replaceChildren();
      (g.connection_plans || []).forEach((c) => {
        const kids = [el("div", { className: "list-item-head" }, [el("strong", { textContent: `${c.priority}: ${c.title}` }), el("span", { className: "badge badge-accent", textContent: c.price_hint })])];
        (c.pros || []).forEach((pr) => kids.push(el("p", { textContent: `✓ ${pr}` })));
        (c.warnings || []).forEach((w) => kids.push(el("p", { className: w.includes("НИКОГДА") ? "danger-note" : "warn-note", textContent: `⚠ ${w}` })));
        connBox.append(el("div", { className: "list-item" }, kids));
      });
    }
  }

  window.addEventListener("dsb:tab-change", (evt) => {
    if (evt && evt.detail && evt.detail.tab === "audio") redrawAudioScopes();
  });
  window.addEventListener("dsb:theme-change", redrawAudioScopes);
  window.addEventListener("dsb:ui-mode-change", (evt) => {
    if (evt && evt.detail && evt.detail.mode === "pro") redrawAudioScopes();
  });

  window.DSB_WIDGETS = {
    registerEscapeLayer, handleGlobalEscape, confirmDialog, armInlineConfirm,
    buildCloneIdentity, buildFeelSparkline, updateFeelSparklines, updateTriggerWallMeta,
    mountAudioScopes, pushVcmSample, pushA2tSample, redrawAudioScopes,
    buildObsUrlBuilder, renderYieldGamesList, renderDoctorReport,
    wireDoctorExportButtons, wireConfigBackupButtons, renderProfileList, renderBuyersGuide, copyTextSafe,
  };
})();
