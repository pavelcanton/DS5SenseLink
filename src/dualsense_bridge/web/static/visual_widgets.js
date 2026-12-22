/* DS5SenseLink v0.8.4 — Scopes, Feel Sparklines, Dialog Confirm, Escape Stack, Hotkeys & OBS Builder (Strict CSP) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const SVG_NS = "http://www.w3.org/2000/svg";

  function el(tag, props = {}, kids = []) {
    const n = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") n.className = v; else if (k === "textContent") n.textContent = v;
      else if (k === "checked" || k === "disabled" || k === "hidden" || k === "readOnly") n[k] = Boolean(v);
      else if (k === "value") n.value = String(v);
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") n.setAttribute(k, String(v));
    }); kids.forEach((c) => { if (c !== null && c !== undefined) n.append(c); }); return n;
  }
  function svgEl(tag, attrs = {}, kids = []) {
    const n = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => { if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") n.setAttribute(k, String(v)); });
    kids.forEach((c) => { if (c !== null && c !== undefined) n.append(c); }); return n;
  }
  const finiteNum = (v, fb = 0) => (v === null || v === undefined || v === "" || typeof v === "boolean" ? fb : (Number.isFinite(Number(v)) ? Number(v) : fb));
  async function copyTextSafe(text, selectEl = null) {
    const str = String(text || "");
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") { try { await navigator.clipboard.writeText(str); return true; } catch (_e) {} }
    if (selectEl && typeof selectEl.select === "function") {
      selectEl.focus(); selectEl.select();
      try { return typeof document.execCommand === "function" && Boolean(document.execCommand("copy")); } catch (_e) { return false; }
    }
    if (document.body) {
      const ta = el("textarea", { className: "sr-only", value: str, readOnly: true }); document.body.append(ta);
      try { ta.focus(); ta.select(); return typeof document.execCommand === "function" && Boolean(document.execCommand("copy")); }
      catch (_e) { return false; } finally { ta.remove(); }
    }
    return false;
  }

  // --- 1. UNIVERSAL ESCAPE LAYER STACK WITH FOCUS RESTORE (CJ-52, U1-08) ---
  const escapeLayers = [];
  function registerEscapeLayer(layerOrId, isOpen, close, getTrigger) {
    const layer = typeof layerOrId === "string" ? { id: layerOrId, isOpen, close, getTrigger } : layerOrId;
    if (!layer || !layer.id || typeof layer.isOpen !== "function" || typeof layer.close !== "function") return;
    const idx = escapeLayers.findIndex((x) => x.id === layer.id);
    if (idx >= 0) escapeLayers[idx] = layer; else escapeLayers.push(layer);
  }
  function restoreVisibleFocus(triggerEl) {
    if (triggerEl && triggerEl.offsetParent !== null && typeof triggerEl.focus === "function") { triggerEl.focus(); return true; }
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
      restoreVisibleFocus(typeof layer.getTrigger === "function" ? layer.getTrigger() : null);
      return true;
    }
    const alertEl = $("banner-alert");
    if (alertEl && !alertEl.classList.contains("hidden") && window.DSB && typeof window.DSB.dismissAlert === "function") {
      window.DSB.dismissAlert();
      return true;
    }
    return false;
  }

  // --- 2. NATIVE <dialog> CONFIRMATION & PRE-INSTALL PREVIEW (U1-12, UX-003) ---
  let activeConfirmCancel = null;
  function confirmDialog(opts = {}) {
    const title = String(opts.title || "Подтвердите действие"), body = String(opts.body || "Вы уверены?");
    const okLabel = String(opts.okLabel || opts.okText || "Подтвердить"), cancelLabel = String(opts.cancelLabel || opts.cancelText || "Отмена");
    const danger = Boolean(opts.danger), dlg = $("dsb-confirm-dialog");
    if (!dlg || typeof dlg.showModal !== "function") {
      if (window.DSB && typeof window.DSB.showAlert === "function") window.DSB.showAlert("Окно подтверждения недоступно — действие отменено для безопасности.", "error");
      return Promise.resolve(false);
    }
    if (activeConfirmCancel) { const prev = activeConfirmCancel; activeConfirmCancel = null; prev(); }
    const activeEl = document.activeElement;
    const returnTo = opts.triggerEl
      || (activeEl && activeEl !== document.body && activeEl !== document.documentElement ? activeEl : null)
      || (window.DSB && window.DSB._lastActionBtn) || null;
    const tEl = $("dsb-confirm-title"), bEl = $("dsb-confirm-body"), okBtn = $("dsb-confirm-ok"), cancelBtn = $("dsb-confirm-cancel");
    if (typeof dlg.setAttribute === "function") dlg.setAttribute("role", danger ? "alertdialog" : "dialog");
    if (tEl) tEl.textContent = title;
    if (bEl) {
      const hasLines = Array.isArray(opts.lines) && opts.lines.length > 0;
      const warnTxt = String(opts.warningText || "").trim();
      if ((hasLines || warnTxt) && typeof bEl.replaceChildren === "function") {
        const nodes = [];
        if (hasLines) nodes.push(el("div", { className: "dsb-preview-summary", textContent: opts.lines.join("\n") }));
        else if (body) nodes.push(document.createTextNode(body));
        if (warnTxt) nodes.push(el("div", { className: "dsb-preview-warn", textContent: warnTxt }));
        bEl.replaceChildren(...nodes);
      } else bEl.textContent = hasLines ? [...opts.lines, ...(warnTxt ? [warnTxt] : [])].join("\n") : (warnTxt ? `${body}\n${warnTxt}` : body);
    }
    if (okBtn) { okBtn.textContent = okLabel; okBtn.className = danger ? "btn btn-danger btn-xs" : "btn btn-primary btn-xs"; }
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
            if (!returnTo.disabled && returnTo.isConnected !== false && (!document.activeElement || document.activeElement === document.body || dlg.contains(document.activeElement))) restoreVisibleFocus(returnTo);
            if (window.DSB && window.DSB._pendingFocusReturn === returnTo) window.DSB._pendingFocusReturn = null;
          }, 0);
        }
        resolve(accepted);
      };
      const cancelSelf = () => finish(false), onOk = () => finish(true), onCancel = () => finish(false);
      activeConfirmCancel = cancelSelf;
      const onNativeClose = (e) => { if (e && e.type === "cancel" && typeof e.preventDefault === "function") e.preventDefault(); finish(false); };
      const onPointerDown = (e) => {
        if (e.target !== dlg || typeof dlg.getBoundingClientRect !== "function") return;
        const r = dlg.getBoundingClientRect();
        if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) finish(false);
      };
      const off = (node, ev, fn) => { if (node && typeof node.removeEventListener === "function") node.removeEventListener(ev, fn); };
      const cleanup = () => {
        off(okBtn, "click", onOk); off(cancelBtn, "click", onCancel);
        off(dlg, "close", onNativeClose); off(dlg, "cancel", onNativeClose); off(dlg, "pointerdown", onPointerDown);
      };
      if (okBtn) okBtn.addEventListener("click", onOk);
      if (cancelBtn) cancelBtn.addEventListener("click", onCancel);
      dlg.addEventListener("close", onNativeClose); dlg.addEventListener("cancel", onNativeClose); dlg.addEventListener("pointerdown", onPointerDown);
      try { dlg.showModal(); if (danger && cancelBtn && typeof cancelBtn.focus === "function") cancelBtn.focus(); } catch (_err) { finish(false); }
    });
  }
  function armInlineConfirm(btn, optsOrConfirmText = {}, maybeOnConfirm = null) {
    if (!btn) return;
    const opts = typeof optsOrConfirmText === "string" ? { confirmText: optsOrConfirmText, onConfirm: maybeOnConfirm } : (optsOrConfirmText || {});
    const baseText = opts.baseText || btn.textContent, confirmText = opts.confirmText || "Подтвердить?", timeoutMs = Number(opts.timeoutMs) || 4000;
    const tUi = (s) => (window.DSB_I18N && typeof window.DSB_I18N.t === "function" ? window.DSB_I18N.t(s) : s);
    let timer = null;
    const disarm = () => { if (timer !== null) { clearTimeout(timer); timer = null; } btn.removeAttribute("data-confirm-armed"); btn.textContent = tUi(baseText); };
    btn.addEventListener("keydown", (evt) => {
      if (evt && evt.key === "Escape" && btn.getAttribute("data-confirm-armed") === "true") { evt.preventDefault(); disarm(); }
    });
    btn.addEventListener("blur", () => { if (btn.getAttribute("data-confirm-armed") === "true") disarm(); });
    btn.addEventListener("click", async () => {
      if (btn.disabled) return;
      if (btn.getAttribute("data-confirm-armed") !== "true") {
        btn.setAttribute("data-confirm-armed", "true"); btn.textContent = tUi(confirmText);
        timer = setTimeout(disarm, timeoutMs); return;
      }
      disarm();
      if (typeof opts.onConfirm === "function") await opts.onConfirm();
    });
  }
  async function confirmModInstallWithPreview(opts = {}) {
    const modId = String(opts.modId || "").trim();
    if (!modId) return false;
    const modName = String(opts.modName || modId);
    const api = window.DSB && typeof window.DSB.apiJson === "function" ? window.DSB.apiJson : null;
    let plan = null, preview = null;
    if (api) {
      const planReq = api(`/api/mods/plan?mod_id=${encodeURIComponent(modId)}`).catch(() => null);
      const prevBody = { mod_id: modId };
      if (opts.targetDir) prevBody.target_dir = String(opts.targetDir);
      else if (opts.gameId) prevBody.game_id = String(opts.gameId);
      const prevReq = (prevBody.game_id || prevBody.target_dir) ? api("/api/mods/preview", "POST", prevBody).catch(() => null) : Promise.resolve(null);
      [plan, preview] = await Promise.all([planReq, prevReq]);
    }
    const lines = [], targetLabel = (preview && (preview.target_label || preview.target_dir)) || opts.targetLabel || opts.gameName || "";
    if (targetLabel) lines.push(`Папка назначения: ${targetLabel}`);
    const missingDeps = plan && Array.isArray(plan.missing_dependencies) ? plan.missing_dependencies : [];
    const steps = plan && Array.isArray(plan.ordered_steps) ? plan.ordered_steps : [];
    if (steps.length > 1) lines.push(`Порядок установки: ${steps.map((s) => s.name || s.mod_id).join(" → ")}`);
    if (missingDeps.length) lines.push(`Недостающие зависимости: ${missingDeps.join(", ")}`);
    if (preview) {
      const fCnt = Array.isArray(preview.relative_files) ? preview.relative_files.length : finiteNum(preview.files_count, 0);
      const vCnt = Array.isArray(preview.overwrites_vanilla) ? preview.overwrites_vanilla.length : finiteNum(preview.overwrite_count, 0);
      const overlaps = Array.isArray(preview.overlaps_mods) ? preview.overlaps_mods : (Array.isArray(preview.overlaps) ? preview.overlaps : []);
      const dirCols = Array.isArray(preview.directory_collisions) ? preview.directory_collisions : [];
      lines.push(`Файлов в архиве: ${fCnt} · перезапись файлов игры (с бэкапом): ${vCnt}`);
      if (overlaps.length) lines.push(`Пересечения с уже установленными модами: ${overlaps.map((o) => `${o.mod_id} (${(o.files || []).length})`).join(", ")}`);
      if (dirCols.length) lines.push(`Внимание: конфликт папок/файлов (${dirCols.length}).`);
    } else {
      lines.push("Архив будет загружен и проверен по SHA-256 перед копированием в папку игры (с автоматическим бэкапом).");
    }
    const isStoryOnly = Boolean((plan && plan.story_only) || (preview && (preview.story_only || preview.anti_cheat_warning)) || opts.storyOnly);
    const warningText = isStoryOnly
      ? String((preview && preview.anti_cheat_warning) || "⚠ ТОЛЬКО СЮЖЕТ (Story-Only): не запускайте GTA Online / Red Dead Online с установленными файлами мода — сначала нажмите «Подготовить к Online» / «Откатить».")
      : "";
    const okLabel = String(opts.okLabel || "Установить");
    return confirmDialog({ title: `${okLabel} мод «${modName}»?`, body: "", lines, warningText, okLabel, cancelLabel: "Отмена", danger: isStoryOnly });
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
    return arr.map((v, i) => `${(2 + (64 * i) / 9).toFixed(1)},${(18 - Math.max(0, Math.min(1, v * scale)) * 15).toFixed(1)}`).join(" ");
  }
  function buildFeelSparkline(presetId, strengthPct = 80) {
    const spec = PRESET_CURVES[presetId] || PRESET_CURVES.auto, scale = Math.max(0, Math.min(1, finiteNum(strengthPct, 80) / 100));
    const lLine = svgEl("polyline", { class: "feel-spark-l2 spark-l2", fill: "none", stroke: "#38bdf8", "stroke-width": "1.6", "stroke-linecap": "round", "stroke-linejoin": "round", points: curveToPoints(spec.l, scale) });
    const rLine = svgEl("polyline", { class: "feel-spark-r2 spark-r2", fill: "none", stroke: "#fb7185", "stroke-width": "1.6", "stroke-linecap": "round", "stroke-linejoin": "round", points: curveToPoints(spec.r, scale) });
    const svg = svgEl("svg", { class: "feel-sparkline", viewBox: "0 0 68 20", width: "68", height: "20", "aria-hidden": "true" }, [
      svgEl("line", { class: "feel-spark-axis", x1: "2", y1: "18", x2: "66", y2: "18", stroke: "currentColor", "stroke-width": "0.7", opacity: "0.35" }), lLine, rLine,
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
    const mode = (eff && eff.mode) || "off", st = (fb && fb.motor_status) || "idle";
    const loc = fb && Number.isFinite(Number(fb.stop_location)) ? Math.max(0, Math.min(9, Math.round(Number(fb.stop_location)))) : 0;
    if (boxEl.getAttribute("data-trig-mode") !== mode) boxEl.setAttribute("data-trig-mode", mode);
    if (boxEl.getAttribute("data-stop-loc") !== String(loc)) boxEl.setAttribute("data-stop-loc", String(loc));
    if (boxEl.getAttribute("data-motor-status") !== st) boxEl.setAttribute("data-motor-status", st);
  }

  // --- 4. TAB 3 VISIBILITY-GATED HIDPI VCM & A2T SCOPES (U1-15) ---
  const VCM_LEN = 96, A2T_LEN = 96;
  const vcmL = new Float32Array(VCM_LEN), vcmR = new Float32Array(VCM_LEN);
  const a2tPeak = new Float32Array(A2T_LEN), a2tEma = new Float32Array(A2T_LEN), a2tPulse = new Uint8Array(A2T_LEN);
  let vcmHead = 0, lastBtHex = "", decodedBtWave = null, a2tHead = 0, a2tThr = 0.35;
  function decodeBtHexSamples(hexStr) {
    if (!hexStr || hexStr === lastBtHex) return decodedBtWave;
    lastBtHex = hexStr;
    const clean = String(hexStr).replace(/[^0-9a-fA-F]/g, "");
    if (clean.length < 8) { decodedBtWave = null; return null; }
    const count = Math.min(64, Math.floor(clean.length / 2)), out = new Float32Array(count);
    for (let i = 0; i < count; i += 1) { let b = parseInt(clean.slice(i * 2, i * 2 + 2), 16); if (b > 127) b -= 256; out[i] = b / 128; }
    decodedBtWave = out; return out;
  }
  function isAudioTabVisible() {
    if (document.hidden) return false;
    if (document.documentElement && document.documentElement.dataset && document.documentElement.dataset.uiMode === "simple") return false;
    const tab = $("tab-audio");
    return Boolean(tab && !tab.hidden);
  }
  const getScopePalette = (c) => (window.DSB && typeof window.DSB.getCanvasPalette === "function"
    ? window.DSB.getCanvasPalette(c) : { forced: false, isLight: false, bg: "#070c18", text: "#94a3b8", l2: "#38bdf8", r2: "#fb7185", accent: "#56ccf2" });
  const syncScopeCtx = (c, w, h) => (window.DSB && typeof window.DSB.syncCanvasDpr === "function" ? window.DSB.syncCanvasDpr(c, w, h) : (c ? c.getContext("2d") : null));
  function drawVcmScope() {
    const canvas = $("vcm-scope-canvas");
    if (!canvas || !isAudioTabVisible() || canvas._dsbCssW === 0) return;
    const w = 460, h = 96, ctx = syncScopeCtx(canvas, w, h);
    if (!ctx) return;
    const pal = getScopePalette(canvas), midY = h * 0.5, padL = 8, padR = 8, pw = w - padL - padR;
    ctx.clearRect(0, 0, w, h);
    if (pal.forced || pal.isLight) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, w, h); }
    ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? "rgba(51, 65, 85, 0.35)" : "rgba(148, 163, 184, 0.3)");
    ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(padL, midY + 0.5); ctx.lineTo(w - padR, midY + 0.5); ctx.stroke();
    const colL = pal.forced ? pal.accent : (pal.isLight ? "#0369a1" : "#38bdf8"), colR = pal.forced ? pal.text : (pal.isLight ? "#be123c" : "#fb7185");
    const drawHalf = (buf, sign, col) => {
      ctx.beginPath(); ctx.moveTo(padL, midY);
      for (let i = 0; i < VCM_LEN; i += 1) {
        const idx = (vcmHead + i) % VCM_LEN;
        ctx.lineTo(padL + (pw * i) / (VCM_LEN - 1), midY + sign * Math.min(1, buf[idx]) * (midY - 12));
      }
      ctx.lineTo(padL + pw, midY); ctx.closePath();
      ctx.save(); ctx.globalAlpha = pal.forced ? 0.25 : 0.22; ctx.fillStyle = col; ctx.fill(); ctx.restore();
      ctx.strokeStyle = col; ctx.lineWidth = 1.6; ctx.stroke();
    };
    drawHalf(vcmL, -1, colL); drawHalf(vcmR, 1, colR);
    if (decodedBtWave && decodedBtWave.length > 2) {
      ctx.save(); ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? "#0f766e" : "#34d399");
      ctx.lineWidth = 1.1; ctx.globalAlpha = 0.72; ctx.beginPath();
      for (let i = 0; i < decodedBtWave.length; i += 1) {
        const x = padL + (pw * i) / (decodedBtWave.length - 1), y = midY - decodedBtWave[i] * (midY - 16);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.stroke(); ctx.restore();
    }
    ctx.font = "10px ui-monospace, Consolas, monospace";
    ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "#334155" : "#94a3b8");
    const vcmLbl = window.DSB_I18N && typeof window.DSB_I18N.t === "function" ? window.DSB_I18N.t("VCM L ↑ · VCM R ↓ (4с) · BT 0x32") : "VCM L ↑ · VCM R ↓ (4с) · BT 0x32";
    ctx.fillText(vcmLbl, padL + 2, 12);
  }
  function drawA2tScope() {
    const canvas = $("a2t-scope-canvas");
    if (!canvas || !isAudioTabVisible() || canvas._dsbCssW === 0) return;
    const w = 460, h = 78, ctx = syncScopeCtx(canvas, w, h);
    if (!ctx) return;
    const pal = getScopePalette(canvas), padL = 8, padR = 8, padT = 14, padB = 8, pw = w - padL - padR, ph = h - padT - padB;
    ctx.clearRect(0, 0, w, h);
    if (pal.forced || pal.isLight) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, w, h); }
    ctx.beginPath(); ctx.moveTo(padL, padT + ph);
    for (let i = 0; i < A2T_LEN; i += 1) ctx.lineTo(padL + (pw * i) / (A2T_LEN - 1), padT + ph - a2tEma[(a2tHead + i) % A2T_LEN] * ph);
    ctx.lineTo(padL + pw, padT + ph); ctx.closePath();
    ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "rgba(51, 65, 85, 0.16)" : "rgba(148, 163, 184, 0.18)"); ctx.fill();
    const thrY = Math.round(padT + ph - Math.max(0, Math.min(1, a2tThr)) * ph) + 0.5;
    ctx.save(); ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? "#b45309" : "#f59e0b");
    ctx.lineWidth = 1.3; ctx.setLineDash([4, 3]); ctx.beginPath(); ctx.moveTo(padL, thrY); ctx.lineTo(w - padR, thrY); ctx.stroke(); ctx.restore();
    ctx.strokeStyle = pal.forced ? pal.accent : (pal.isLight ? "#0369a1" : "#38bdf8"); ctx.lineWidth = 1.7; ctx.beginPath();
    for (let i = 0; i < A2T_LEN; i += 1) {
      const x = padL + (pw * i) / (A2T_LEN - 1), y = padT + ph - a2tPeak[(a2tHead + i) % A2T_LEN] * ph;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.stroke();
    ctx.save(); ctx.strokeStyle = pal.forced ? pal.text : (pal.isLight ? "#047857" : "#10b981"); ctx.lineWidth = 1.6;
    for (let i = 0; i < A2T_LEN; i += 1) {
      if (!a2tPulse[(a2tHead + i) % A2T_LEN]) continue;
      const x = padL + (pw * i) / (A2T_LEN - 1);
      ctx.beginPath(); ctx.moveTo(x, padT); ctx.lineTo(x, padT + ph); ctx.stroke();
    }
    ctx.restore();
    ctx.font = "10px ui-monospace, Consolas, monospace";
    ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "#334155" : "#94a3b8");
    const isEn = Boolean(window.DSB_I18N && window.DSB_I18N.getLang() === "en");
    ctx.fillText(isEn ? "A2T Peak · EMA · Threshold · PULSE" : "Пик A2T · EMA · Порог · Импульс", padL + 2, 11);
  }
  function mountAudioScopes() {
    const btHex = $("bt-tlv-hex");
    if (btHex && !$("vcm-scope-canvas")) {
      const scope = el("canvas", { id: "vcm-scope-canvas", className: "scope-canvas mt-sm", width: "460", height: "96", role: "img", "aria-label": "Осциллограф стерео VCM и BT 0x32" });
      const existingDet = btHex.closest ? btHex.closest("details") : null;
      if (existingDet && existingDet.parentNode) existingDet.parentNode.insertBefore(scope, existingDet);
      else {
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
      a2tCard.append(el("canvas", { id: "a2t-scope-canvas", className: "scope-canvas mt-sm", width: "460", height: "78", role: "img", "aria-label": "График Audio-to-Trigger Peak vs EMA и порога" }));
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
    const pk = isObj ? stOrPeak.last_peak : stOrPeak, em = isObj ? stOrPeak.ema_floor : ema;
    const act = isObj ? stOrPeak.active : active, nextThr = isObj ? (stOrPeak.config && stOrPeak.config.threshold) : thr;
    a2tPeak[a2tHead] = Math.max(0, Math.min(1, finiteNum(pk, 0)));
    a2tEma[a2tHead] = Math.max(0, Math.min(1, finiteNum(em, 0)));
    a2tPulse[a2tHead] = act ? 1 : 0;
    a2tHead = (a2tHead + 1) % A2T_LEN;
    if (nextThr !== undefined && nextThr !== null && Number.isFinite(Number(nextThr))) a2tThr = Number(nextThr);
    drawA2tScope();
  }
  const redrawAudioScopes = () => { drawVcmScope(); drawA2tScope(); };

  // --- 5. OBS /overlay 1-CLICK URL BUILDER (ZERO <iframe>!) (U1-06, T1-UX-01) ---
  function makeOptSelect(id, label, opts, defVal) {
    const sel = el("select", { id }, opts.map(([v, t]) => el("option", { value: v, textContent: t })));
    sel.value = defVal;
    return { wrap: el("label", { for: id }, [document.createTextNode(label), sel]), sel };
  }
  function buildObsUrlBuilder() {
    const curLang = (window.DSB_I18N && window.DSB_I18N.getLang()) || "ru";
    const layout = makeOptSelect("obs-b-layout", "Макет", [["full", "Полный"], ["compact", "Компактный"], ["minimal", "Минимальный"], ["bar", "Полоса"], ["strip", "Лента"]], "compact");
    const theme = makeOptSelect("obs-b-theme", "Тема", [["dark", "Тёмная"], ["light", "Светлая"], ["glass", "Стекло"], ["minimal", "Минимал"], ["esports", "Киберспорт"], ["chroma", "Хромакей #00B140"]], "dark");
    const blur = makeOptSelect("obs-b-blur", "Размытие", [["1", "Вкл (blur=1)"], ["0", "Выкл — 0 GPU-лагов"]], "0");
    const opacity = makeOptSelect("obs-b-opacity", "Прозрачность", [["0", "0%"], ["25", "25%"], ["50", "50%"], ["75", "75%"], ["90", "90% (по умолч.)"], ["100", "100%"]], "90");
    const scale = makeOptSelect("obs-b-scale", "Масштаб", [["75", "75%"], ["85", "85%"], ["100", "100%"], ["115", "115%"], ["125", "125%"], ["150", "150%"]], "100");
    const hideOff = makeOptSelect("obs-b-hideoff", "Скрывать оффлайн", [["0", "Показывать «Ожидание»"], ["1", "Скрывать при отключении"]], "1");
    const lang = makeOptSelect("obs-b-lang", "Язык HUD", [["ru", "Русский (ru)"], ["en", "English (en)"]], curLang);
    const padOpt = makeOptSelect("obs-b-pad", "Силуэт геймпада", [["0", "Выкл"], ["1", "Вкл (show=...,pad)"]], "0");
    const urlOut = el("input", { id: "obs-url-output", type: "text", readOnly: true, "aria-label": "Готовый URL для OBS Browser Source", value: "" });
    const openLink = el("a", { id: "obs-url-open-link", className: "btn btn-secondary btn-xs link-btn", href: "/overlay", target: "_blank", rel: "noopener noreferrer", "aria-label": "Открыть настроенный OBS HUD (откроется в новой вкладке)", textContent: "Открыть HUD ↗" });
    const copyBtn = el("button", { id: "btn-obs-url-copy", type: "button", className: "btn btn-primary btn-xs", textContent: "📋 Копировать URL для OBS" });
    const sizeHint = el("p", { id: "obs-size-hint", className: "hint mt-xs", textContent: "" });
    const BASE_OBS_SIZES = { compact: [280, 260], full: [560, 300], minimal: [360, 180], bar: [820, 140], strip: [820, 140] };
    const computeUrl = () => {
      const origin = `${window.location.protocol}//${window.location.host}`, params = new URLSearchParams();
      if (layout.sel.value !== "full") params.set("layout", layout.sel.value);
      if (theme.sel.value !== "dark") params.set("theme", theme.sel.value);
      if (blur.sel.value === "0") params.set("blur", "0");
      if (opacity.sel.value !== "90") params.set("opacity", opacity.sel.value);
      if (scale.sel.value !== "100") params.set("scale", scale.sel.value);
      if (hideOff.sel.value === "1") params.set("hide_offline", "1");
      if (lang.sel.value !== "en") params.set("lang", lang.sel.value);
      if (padOpt.sel.value === "1") params.set("show", "triggers,haptics,gyro,battery,pad");
      const [bw, bh] = BASE_OBS_SIZES[layout.sel.value] || BASE_OBS_SIZES.full;
      const sc = Number(scale.sel.value || 100) / 100, padAdd = padOpt.sel.value === "1" ? 120 : 0;
      const opVal = Number(opacity.sel.value || 90);
      const opNote = opVal <= 25 ? " · Низкая прозрачность (≤25%): проверьте читаемость и контраст поверх яркого видео." : "";
      const hintTxt = `Рекомендуемый размер OBS Browser Source: ${Math.round((bw + padAdd) * sc)}×${Math.round(bh * sc)} px${opNote}`;
      if (window.DSB && typeof window.DSB.setText === "function") window.DSB.setText(sizeHint, hintTxt); else sizeHint.textContent = hintTxt;
      const qs = params.toString(), relPath = qs ? `/overlay?${qs}` : "/overlay", fullUrl = `${origin}${relPath}`;
      urlOut.value = fullUrl; openLink.setAttribute("href", relPath); return fullUrl;
    };
    [layout.sel, theme.sel, blur.sel, opacity.sel, scale.sel, hideOff.sel, lang.sel, padOpt.sel].forEach((s) => s.addEventListener("change", computeUrl));
    copyBtn.addEventListener("click", async () => {
      const copied = await copyTextSafe(computeUrl(), urlOut);
      if (window.DSB && typeof window.DSB.showAlert === "function") {
        window.DSB.showAlert(copied ? "URL для OBS Browser Source скопирован в буфер обмена." : "URL выделен — нажмите Ctrl+C.", copied ? "info" : "warn");
      }
    });
    computeUrl();
    return el("div", { id: "obs-url-builder", className: "obs-builder mt-sm", role: "region", "aria-label": "Конструктор URL для OBS Overlay" }, [
      el("div", { className: "form-grid" }, [layout.wrap, theme.wrap, blur.wrap, opacity.wrap, scale.wrap, hideOff.wrap, lang.wrap, padOpt.wrap]),
      el("div", { className: "obs-url-row mt-sm" }, [urlOut, copyBtn, openLink]),
      sizeHint,
    ]);
  }

  // --- 6. IN-PLACE DIRECT-HID YIELD GAMES LIST (BUG-069) ---
  const DEFAULT_YIELD_GAMES = [
    ["rdr2", "Red Dead Redemption 2 (OldKrab / Direct-HID)"],
    ["control", "Control (Direct-HID мод)"],
    ["dead_space_remake", "Dead Space Remake (Direct-HID)"],
    ["doom_2016", "DOOM (2016) (Direct-HID)"],
  ];
  let lastYieldListKey = "";
  function renderYieldGamesList(arbOrList, resetKeyOrCb = false) {
    const host = $("conn-yield-list");
    if (!host || !arbOrList) return;
    const resetKey = typeof resetKeyOrCb === "boolean" ? resetKeyOrCb : false;
    const onChangeCb = typeof resetKeyOrCb === "function" ? resetKeyOrCb : null;
    const enabledList = Array.isArray(arbOrList) ? arbOrList : (Array.isArray(arbOrList.direct_hid_yield_games) ? arbOrList.direct_hid_yield_games : []);
    const enabledSet = new Set(enabledList), items = new Map(DEFAULT_YIELD_GAMES);
    ((window.DSB && window.DSB.games) || []).forEach((g) => {
      const gid = g && (g.game_id || g.id);
      if (gid && (g.passthrough_mode === "direct_hid_mod_yield" || enabledSet.has(gid))) items.set(gid, g.title || gid);
    });
    enabledList.forEach((gid) => { if (!items.has(gid)) items.set(gid, gid); });
    const key = Array.from(items.keys()).map((id) => `${id}:${enabledSet.has(id) ? 1 : 0}`).join("|");
    if (!resetKey && key === lastYieldListKey) return;
    lastYieldListKey = key;
    const rdr2Chk = $("conn-rdr2-direct-yield"), rdr2Label = rdr2Chk && rdr2Chk.closest ? rdr2Chk.closest("label") : null;
    const existingRows = new Map();
    Array.from(host.querySelectorAll("[data-dynamic-yield]")).forEach((row) => {
      const gid = row.getAttribute("data-dynamic-yield");
      if (gid && items.has(gid) && !(gid === "rdr2" && rdr2Label)) existingRows.set(gid, row);
      else row.remove();
    });
    items.forEach((title, gid) => {
      if (gid === "rdr2" && rdr2Label) return;
      const existing = existingRows.get(gid);
      if (existing) {
        const chk = existing.querySelector('input[type="checkbox"]') || existing.querySelector("input");
        if (chk && !chk.disabled && document.activeElement !== chk) chk.checked = enabledSet.has(gid);
        return;
      }
      const chk = el("input", { type: "checkbox", checked: enabledSet.has(gid) });
      chk.addEventListener("change", async () => {
        if (onChangeCb) { onChangeCb(gid, chk.checked); return; }
        const desired = chk.checked;
        chk.disabled = true;
        try {
          await window.DSB.apiJson(`/api/easy/games/${encodeURIComponent(gid)}/yield`, "POST", { enabled: desired });
          window.DSB.showAlert(`Direct-HID Yield для «${title}» ${desired ? "включён" : "выключен"}.`);
        } catch (err) {
          chk.checked = !desired; window.DSB.showAlert(err.message || String(err), "error");
        } finally { chk.disabled = false; }
      });
      host.append(el("label", { className: "checkbox-row", "data-dynamic-yield": gid }, [chk, document.createTextNode(` ${title}`)]));
    });
  }

  // --- 7. SYSTEM DOCTOR COLLAPSIBLE OK, GUIDED ACTIONS & ZERO-PII EXPORT (T1-WIN-05, U1-16, UX-004) ---
  const DOCTOR_LEVELS = new Set(["ok", "warn", "error", "info"]);
  const DOCTOR_CODE_ACTIONS = {
    DUALSENSE_HAPTICS_ENDPOINT_HEALTH: { action: "fix_dualsense_haptics_volume", label: "🔊 Поднять громкость DualSense" },
    DUALSENSE_HAPTICS_MUTED: { action: "fix_dualsense_haptics_volume", label: "🔊 Поднять громкость DualSense" },
    DUALSENSE_MIC_ZERO_VOLUME: { action: "fix_dualsense_mic_gain", label: "🎙 Исправить микрофон" },
    AUDIO_DEFAULT_HIJACK: { action: "open_windows_sound", label: "⚙ Открыть звук Windows" },
    DUALSENSE_HARDWARE: { action: "open_windows_sound", label: "⚙ Открыть звук Windows" },
    USB_AFTER_BT_AUDIO_LOCKED: { action: "open_windows_sound", label: "⚙ Открыть звук Windows" },
    BLUETOOTH_RADIO: { action: "open_windows_bluetooth", label: "📶 Открыть Bluetooth Windows" },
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
  function resolveDoctorAction(item) {
    if (!item || typeof item !== "object") return null;
    if (item.action_id) return { action: item.action_id, label: item.action_label || "Исправить" };
    if (item.code === "DUALSENSE_HAPTICS_ENDPOINT_HEALTH") {
      const eps = item.details && Array.isArray(item.details.endpoints) ? item.details.endpoints : [];
      const issues = eps.flatMap((e) => (e && Array.isArray(e.issues) ? e.issues : []));
      if (issues.length && !issues.includes("muted") && !issues.includes("low_volume")) return { action: "open_windows_sound", label: "⚙ Открыть звук Windows" };
      return DOCTOR_CODE_ACTIONS.DUALSENSE_HAPTICS_ENDPOINT_HEALTH;
    }
    return DOCTOR_CODE_ACTIONS[item.code] || null;
  }
  function buildDoctorActionButton(item, reloadDoctorFn) {
    const mapped = resolveDoctorAction(item), steamAppId = resolveDoctorSteamAppId(item);
    if (!mapped || !mapped.action || (mapped.action === "open_steam_game_properties" && !steamAppId)) return null;
    const btnAct = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: mapped.label });
    btnAct.addEventListener("click", window.DSB.safeButtonAction(btnAct, async () => {
      const body = { action: mapped.action };
      if (mapped.action === "open_steam_game_properties" && steamAppId) body.steam_app_id = steamAppId;
      const res = await window.DSB.apiJson("/api/doctor/action", "POST", body);
      window.DSB.showAlert((res && res.message_ru) || "Действие выполнено.");
      if (res && res.changed && typeof reloadDoctorFn === "function") await reloadDoctorFn();
    }));
    return btnAct;
  }
  function buildDoctorItemNode(item, reloadDoctorFn) {
    const rawLevel = String(item.level || "info").toLowerCase(), safeLevel = DOCTOR_LEVELS.has(rawLevel) ? rawLevel : "info";
    const lvlText = window.DSB_RU && typeof window.DSB_RU.formatDoctorLevel === "function" ? window.DSB_RU.formatDoctorLevel(safeLevel) : safeLevel.toUpperCase();
    const kids = [
      el("div", { className: "list-item-head" }, [
        el("strong", { textContent: `${item.title} (${item.code})` }),
        el("span", { className: `badge badge-${safeLevel}`, textContent: lvlText }),
      ]),
      el("p", { textContent: item.summary || "" }),
    ];
    if (item.recommendation) kids.push(el("p", { textContent: `Рекомендация: ${item.recommendation}` }));
    const btnAct = (safeLevel === "warn" || safeLevel === "error") ? buildDoctorActionButton(item, reloadDoctorFn) : null;
    if (btnAct) {
      const btnRecheck = el("button", { type: "button", className: "btn btn-ghost btn-xs hidden", textContent: "↻ Проверить снова" });
      btnAct.addEventListener("click", () => { btnRecheck.classList.remove("hidden"); });
      btnRecheck.addEventListener("click", window.DSB.safeButtonAction(btnRecheck, async () => { if (typeof reloadDoctorFn === "function") await reloadDoctorFn(); }));
      kids.push(el("div", { className: "btn-row wrap mt-xs" }, [btnAct, btnRecheck]));
    }
    return el("div", { className: "list-item" }, kids);
  }
  function renderDoctorReport(list, report, reloadDoctorFn) {
    if (!list) return;
    list.replaceChildren();
    const attention = [], okItems = [];
    ((report && report.items) || []).forEach((it) => {
      if (String(it.level || "").toLowerCase() === "ok") okItems.push(it); else attention.push(it);
    });
    attention.forEach((it) => list.append(buildDoctorItemNode(it, reloadDoctorFn)));
    if (okItems.length) {
      if (!attention.length) list.append(el("p", { className: "hint", textContent: "Все диагностические проверки пройдены без замечаний." }));
      list.append(el("details", { className: "add-drawer doctor-ok-group" }, [
        el("summary", { textContent: `✓ Пройденные проверки (${okItems.length})` }),
        el("div", { className: "drawer-body" }, okItems.map((it) => buildDoctorItemNode(it, reloadDoctorFn))),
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
    const btnMd = $("btn-doctor-export-md"), btnJson = $("btn-doctor-export-json"), btnBundle = $("btn-doctor-export-bundle");
    if (btnBundle && !btnBundle.dataset.wired) { btnBundle.dataset.wired = "1"; btnBundle.addEventListener("click", window.DSB.safeButtonAction(btnBundle, async () => { downloadJsonFile((await window.DSB.apiJson("/api/doctor/bundle")) || {}, "dualsense-support-bundle.json"); window.DSB.showAlert("Пакет диагностики dualsense-support-bundle.json (Zero-PII) сохранён."); })); }
    if (btnMd && !btnMd.dataset.wired) { btnMd.dataset.wired = "1"; btnMd.addEventListener("click", window.DSB.safeButtonAction(btnMd, async () => { const res = await window.DSB.apiJson("/api/doctor/export"); const copied = await copyTextSafe((res && res.markdown) || JSON.stringify(res, null, 2)); window.DSB.showAlert(copied ? "Zero-PII отчёт Doctor (Markdown) скопирован в буфер обмена." : "Буфер обмена недоступен.", copied ? "info" : "warn"); return copied; })); }
    if (btnJson && !btnJson.dataset.wired) { btnJson.dataset.wired = "1"; btnJson.addEventListener("click", window.DSB.safeButtonAction(btnJson, async () => { const res = await window.DSB.apiJson("/api/doctor/export"); downloadJsonFile((res && res.json) || res || {}, "dualsense-doctor-report.json"); window.DSB.showAlert("Файл dualsense-doctor-report.json (Zero-PII) сохранён."); })); }
  }
  function wireConfigBackupButtons() {
    const btnExp = $("btn-config-export"), btnImp = $("btn-config-import"), fileInp = $("config-import-file");
    if (btnExp && !btnExp.dataset.wired) {
      btnExp.dataset.wired = "1";
      btnExp.addEventListener("click", window.DSB.safeButtonAction(btnExp, async () => {
        downloadJsonFile((await window.DSB.apiJson("/api/config/export")) || {}, "dualsense-config-backup.json");
        window.DSB.showAlert("Резервная копия dualsense-config-backup.json (Zero-PII) сохранена.");
      }));
    }
    if (btnImp && fileInp && !btnImp.dataset.wired) {
      btnImp.dataset.wired = "1";
      let importInFlight = false;
      btnImp.addEventListener("click", () => { if (!importInFlight) { fileInp.value = ""; fileInp.click(); } });
      fileInp.addEventListener("change", async () => {
        if (importInFlight || !fileInp.files || !fileInp.files.length) return;
        const file = fileInp.files[0];
        if (Number(file.size || 0) > 512000) {
          window.DSB.showAlert("Файл резервной копии слишком большой (лимит 500 КБ).", "error");
          fileInp.value = ""; return;
        }
        importInFlight = true; btnImp.disabled = true;
        try {
          const bundle = JSON.parse(await file.text());
          if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
            throw new Error("Некорректный формат JSON резервной копии (ожидается объект).");
          }
          const preview = await window.DSB.apiJson("/api/config/import", "POST", { bundle, mode: "merge", dry_run: true });
          const c = (preview && preview.counts) || {};
          const msg = `Импортировать (Merge): профилей ${c.profiles ?? 0}, игр ${c.user_games ?? 0}, модов ${c.user_mods ?? 0}?`;
          if (!(await confirmDialog({ title: "Импорт резервной копии", body: msg, okLabel: "Импортировать", triggerEl: btnImp }))) return;
          await window.DSB.apiJson("/api/config/import", "POST", { bundle, mode: "merge", dry_run: false });
          if (typeof window.DSB.reloadProfilesAndGames === "function") await window.DSB.reloadProfilesAndGames(true);
          if (typeof window.DSB.reloadModHub === "function") await window.DSB.reloadModHub(true);
          window.DSB.showAlert("Резервная копия конфигурации успешно импортирована.");
        } catch (err) { window.DSB.showAlert(err && err.message ? err.message : String(err), "error"); }
        finally { importInFlight = false; btnImp.disabled = false; fileInp.value = ""; }
      });
    }
  }

  // --- 8. PROFILE LIFECYCLE & BUYER'S GUIDE RENDERERS (T1-LIB-03) ---
  let cloneSeq = 0;
  function buildCloneIdentity(sourceId, sourceName) {
    cloneSeq = (cloneSeq + 1) % 1296;
    const suffix = `_copy_${Date.now().toString(36).slice(-4)}${cloneSeq.toString(36).padStart(2, "0")}`;
    const strippedId = String(sourceId || "profile").replace(/(?:_copy_[a-z0-9]+)+$/i, "") || "profile";
    const baseId = strippedId.slice(0, Math.max(1, 48 - suffix.length)).replace(/_+$/, "") || "p";
    const newId = `${baseId}${suffix}`.slice(0, 48), nameSuffix = " (копия)";
    const strippedName = String(sourceName || newId).replace(/(?:\s*\(копия\))+$/i, "").trim() || newId;
    return { newId, newName: `${strippedName.slice(0, Math.max(1, 80 - nameSuffix.length)).trim()}${nameSuffix}`.slice(0, 80) };
  }
  function renderProfileList(pList, profiles, activeProfileId, onSelect, onReload) {
    if (!pList) return;
    pList.replaceChildren();
    const originMap = { builtin: ["Встроенный", "badge-info"], builtin_override: ["Изменён", "badge-warn"], custom: ["Свой", "badge-accent"] };
    (profiles || []).forEach((prof) => {
      const isAct = prof.id === activeProfileId, orig = String(prof.origin || "builtin");
      const pName = window.DSB_RU && typeof window.DSB_RU.formatProfileName === "function" ? window.DSB_RU.formatProfileName(prof) : prof.name;
      const [origLbl, origCls] = originMap[orig] || originMap.builtin;
      const activeBadge = el("span", { className: isAct ? "badge badge-ok profile-active-badge" : "badge badge-ok profile-active-badge hidden", textContent: "Активен" });
      const btnAct = el("button", { type: "button", className: "btn btn-secondary btn-xs", "aria-label": `Активировать — ${pName}`, textContent: "Активировать" });
      btnAct.addEventListener("click", window.DSB.safeButtonAction(btnAct, async () => {
        await window.DSB.apiJson("/api/profiles/select", "POST", { profile_id: prof.id });
        if (typeof onSelect === "function") onSelect(prof.id);
        window.DSB.showAlert(`Профиль «${pName}» активирован.`);
      }));
      const btnClone = el("button", { type: "button", className: "btn btn-secondary btn-xs", "aria-label": `Клонировать — ${pName}`, textContent: "Клонировать" });
      btnClone.addEventListener("click", window.DSB.safeButtonAction(btnClone, async () => {
        const { newId, newName } = buildCloneIdentity(prof.id, prof.name);
        const res = await window.DSB.apiJson(`/api/profiles/${encodeURIComponent(prof.id)}/clone`, "POST", { new_id: newId, name: newName });
        if (typeof onReload === "function") await onReload(true);
        window.DSB.showAlert(`Создана копия профиля «${(res.profile && res.profile.name) || newId}».`);
      }));
      const acts = [el("span", { className: `badge ${origCls}`, textContent: origLbl }), activeBadge, btnAct, btnClone];
      if (orig === "builtin_override") {
        const btnReset = el("button", { type: "button", className: "btn btn-secondary btn-xs", "aria-label": `Сбросить — ${pName}`, textContent: "Сбросить" });
        btnReset.addEventListener("click", window.DSB.safeButtonAction(btnReset, async () => {
          if (!(await confirmDialog({ title: "Сбросить профиль?", body: `Восстановить заводские параметры для «${pName}»?`, okLabel: "Сбросить", danger: true, triggerEl: btnReset }))) return false;
          await window.DSB.apiJson(`/api/profiles/${encodeURIComponent(prof.id)}/reset`, "POST", {});
          if (typeof onReload === "function") await onReload(true);
          window.DSB.showAlert(`Профиль «${pName}» восстановлен по умолчанию.`);
        }));
        acts.push(btnReset);
      } else if (orig === "custom") {
        const btnDel = el("button", { type: "button", className: "btn btn-danger btn-xs", "aria-label": `Удалить — ${pName}`, textContent: "Удалить" });
        btnDel.addEventListener("click", window.DSB.safeButtonAction(btnDel, async () => {
          if (!(await confirmDialog({ title: "Удалить профиль?", body: `Удалить пользовательский профиль «${pName}»?`, okLabel: "Удалить", danger: true, triggerEl: btnDel }))) return false;
          await window.DSB.apiJson(`/api/profiles/${encodeURIComponent(prof.id)}`, "DELETE");
          if (typeof onReload === "function") await onReload(true);
          const nextBtn = pList.querySelector("button") || $("tab-btn-profiles"); if (nextBtn) nextBtn.focus();
          window.DSB.showAlert(`Профиль «${pName}» удалён.`);
        }));
        acts.push(btnDel);
      }
      const pDesc = window.DSB_RU && typeof window.DSB_RU.formatProfileDesc === "function" ? window.DSB_RU.formatProfileDesc(prof) : prof.description;
      const fm = (m) => (window.DSB_RU && typeof window.DSB_RU.formatTrigMode === "function" ? window.DSB_RU.formatTrigMode(m) : m);
      pList.append(el("div", { className: "list-item", "data-profile-id": prof.id, "data-active": isAct ? "true" : "false" }, [
        el("div", { className: "list-item-head" }, [el("strong", { textContent: pName }), el("div", { className: "header-actions" }, acts)]),
        el("p", { textContent: `${pDesc} (L2: ${fm((prof.left_trigger && prof.left_trigger.mode) || "off")}, R2: ${fm((prof.right_trigger && prof.right_trigger.mode) || "off")})` }),
      ]));
    });
  }
  function renderBuyersGuide(g) {
    const rec = (g && g.recommended_controller) || {}, sumEl = $("guide-summary");
    if (sumEl) { sumEl.textContent = `Цель: ${g.target_pc}. Рекомендуем ${rec.revision} (${rec.model}, FCC ${rec.fcc_id}): ${rec.summary} ${rec.sticks_note}`; sumEl.classList.remove("hidden"); }
    const revBox = $("guide-revisions");
    if (revBox) {
      revBox.replaceChildren();
      (g.revisions || []).forEach((r) => {
        const cls = r.verdict === "recommended" ? "badge-ok" : r.verdict === "avoid" ? "badge-error" : "badge-warn";
        const vLabel = window.DSB_RU && typeof window.DSB_RU.formatVerdict === "function" ? window.DSB_RU.formatVerdict(r.verdict) : String(r.verdict || "").toUpperCase();
        revBox.append(el("div", { className: "list-item" }, [
          el("div", { className: "list-item-head" }, [el("strong", { textContent: `${r.revision} · ${r.model} (${r.fcc_id})` }), el("span", { className: `badge ${cls}`, textContent: `${r.battery_hours} · ${vLabel}` })]),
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

  // --- 9. IN-UI KEYBOARD SHORTCUTS (Shift+Esc Panic Reset & Alt+1..9 Pro Tabs) ---
  let uiHotkeysWired = false, panicInFlight = false;
  async function runPanicReset() {
    if (panicInFlight || !window.DSB || typeof window.DSB.apiJson !== "function") return false;
    panicInFlight = true;
    try {
      let handled = false;
      try {
        const res = await window.DSB.apiJson("/api/panic-reset", "POST", {});
        if (res && typeof res === "object" && Object.keys(res).length > 0) {
          handled = true;
          if (res.state && typeof window.DSB.renderSnapshot === "function") window.DSB.renderSnapshot(res.state);
        }
      } catch (err) {
        if (!err || Number(err.status) !== 404) throw err;
      }
      if (!handled) {
        await Promise.all([
          window.DSB.apiJson("/api/triggers", "POST", { side: "left", trigger: { mode: "off" } }),
          window.DSB.apiJson("/api/triggers", "POST", { side: "right", trigger: { mode: "off" } }),
          window.DSB.apiJson("/api/output", "POST", { motor_left: 0, motor_right: 0 }),
        ]);
      }
      if (typeof window.DSB.showAlert === "function") window.DSB.showAlert("Экстренный сброс: курки (0x05) и вибрация отключены.");
      return true;
    } catch (err) {
      if (typeof window.DSB.showAlert === "function") window.DSB.showAlert((err && err.message) || String(err), "error");
      return false;
    } finally { panicInFlight = false; }
  }
  const seenKeyEvents = new WeakSet();
  function wireUiHotkeys() {
    if (uiHotkeysWired || typeof document === "undefined" || typeof document.addEventListener !== "function") return;
    uiHotkeysWired = true;
    const onKey = (evt) => {
      if (!evt || evt.defaultPrevented || seenKeyEvents.has(evt)) return;
      seenKeyEvents.add(evt);
      const dlg = $("dsb-confirm-dialog");
      if (dlg && dlg.open) return;
      const t = evt.target, tag = t && t.tagName ? String(t.tagName).toUpperCase() : "";
      const inField = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(t && t.isContentEditable);
      const isShiftEsc = evt.key === "Escape" && evt.shiftKey && !evt.ctrlKey && !evt.altKey && !evt.metaKey;
      const isAltZero = evt.altKey && !evt.ctrlKey && !evt.metaKey && !evt.shiftKey && (evt.code === "Digit0" || String(evt.key || "") === "0");
      if (isShiftEsc || isAltZero) {
        evt.preventDefault();
        if (typeof evt.stopImmediatePropagation === "function") evt.stopImmediatePropagation();
        runPanicReset(); return;
      }
      if (!inField && evt.key === "?" && !evt.ctrlKey && !evt.altKey && !evt.metaKey) {
        if (window.DSB_EASY && typeof window.DSB_EASY.toggleHelp === "function") { evt.preventDefault(); window.DSB_EASY.toggleHelp(); }
        return;
      }
      if (evt.altKey && !evt.ctrlKey && !evt.metaKey && !evt.shiftKey && !inField) {
        const cm = String(evt.code || "").match(/^Digit([1-9])$/);
        const n = cm ? Number(cm[1]) : (/^[1-9]$/.test(String(evt.key || "")) ? Number(evt.key) : 0);
        if (!n) return;
        const root = document.documentElement;
        if (root && root.getAttribute("data-ui-mode") === "simple") return;
        const btn = document.querySelectorAll('.tab[role="tab"]')[n - 1];
        if (btn && typeof btn.click === "function") { evt.preventDefault(); btn.click(); if (typeof btn.focus === "function") btn.focus(); }
      }
    };
    document.addEventListener("keydown", onKey);
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") window.addEventListener("keydown", onKey);
  }
  if (typeof document !== "undefined") {
    if (document.readyState === "loading" && typeof document.addEventListener === "function") document.addEventListener("DOMContentLoaded", wireUiHotkeys);
    else wireUiHotkeys();
  }

  window.addEventListener("dsb:tab-change", (evt) => { if (evt && evt.detail && evt.detail.tab === "audio") redrawAudioScopes(); });
  window.addEventListener("dsb:theme-change", redrawAudioScopes);
  window.addEventListener("dsb:lang-change", redrawAudioScopes);
  window.addEventListener("dsb:ui-mode-change", (evt) => { if (evt && evt.detail && evt.detail.mode === "pro") redrawAudioScopes(); });

  window.DSB_WIDGETS = {
    registerEscapeLayer, handleGlobalEscape, confirmDialog, armInlineConfirm, confirmModInstallWithPreview,
    buildCloneIdentity, buildFeelSparkline, updateFeelSparklines, updateTriggerWallMeta,
    mountAudioScopes, pushVcmSample, pushA2tSample, redrawAudioScopes,
    buildObsUrlBuilder, renderYieldGamesList, resolveDoctorAction, buildDoctorActionButton, renderDoctorReport,
    wireDoctorExportButtons, wireConfigBackupButtons, renderProfileList, renderBuyersGuide, copyTextSafe,
    wireUiHotkeys, runPanicReset,
  };
})();
