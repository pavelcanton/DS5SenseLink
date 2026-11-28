/* DualSense Bridge — Interactive 10-Zone Trigger Canvas, A/B Split Comparator & DSB1: Recipe Bar (CSP-safe) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const ZONE_COUNT = 10;
  const MAX_FORCE = 8;
  const RAMP_ZONES = [0, 1, 2, 3, 4, 5, 6, 7, 8, 8];

  let zones = [0, 1, 2, 3, 4, 5, 6, 7, 8, 8];
  let activeSide = "right";
  let activeMode = "feedback";
  let focusedZone = 0;
  let painting = false;
  let liveInput = { l2: 0, r2: 0, l2_feedback_status: 0, r2_feedback_status: 0 };
  let liveCurves = { left: Array(10).fill(0), right: Array(10).fill(0) };
  let cachedProfiles = [];

  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") node.className = v;
      else if (k === "textContent") node.textContent = v;
      else if (v !== undefined && v !== null) node.setAttribute(k, String(v));
    });
    children.forEach((c) => node.append(c));
    return node;
  }

  function makeSelect(id, options, ariaLabel) {
    const sel = el("select", ariaLabel ? { id, "aria-label": ariaLabel } : { id });
    options.forEach(([val, txt]) => sel.append(el("option", { value: val, textContent: txt })));
    return sel;
  }

  function formatFeedbackByte(val) {
    const n = Number(val || 0) & 0xff;
    return `0x${n.toString(16).toUpperCase().padStart(2, "0")}`;
  }

  function getCanvasBounds(canvas) {
    return { w: canvas.width, h: canvas.height, l: 34, r: 16, t: 24, b: 30, pw: canvas.width - 50, ph: canvas.height - 54 };
  }

  function syncZonesToLabInput(notifyPreview) {
    const inp = $("trig-zones");
    if (inp) inp.value = zones.join(",");
    const sideSel = $("trig-side");
    if (sideSel && sideSel.value !== activeSide) sideSel.value = activeSide;
    const modeSel = $("trig-mode");
    if (modeSel && (activeMode === "feedback" || activeMode === "vibration") && modeSel.value !== activeMode) {
      modeSel.value = activeMode;
    }
    if (notifyPreview && window.DSB && typeof window.DSB.setLocalTriggerPreview === "function") {
      window.DSB.setLocalTriggerPreview({ side: activeSide, curve: zones.map((z) => z / MAX_FORCE) });
    }
  }

  function drawPainterCanvas() {
    const canvas = $("painter-canvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const b = getCanvasBounds(canvas);
    const colW = b.pw / ZONE_COUNT;
    ctx.clearRect(0, 0, b.w, b.h);

    // Grid & Y-axis labels (0..8)
    ctx.strokeStyle = "rgba(51, 65, 85, 0.45)";
    ctx.fillStyle = "#64748b";
    ctx.font = "10px system-ui";
    ctx.lineWidth = 1;
    for (let f = 0; f <= MAX_FORCE; f += 2) {
      const y = b.t + b.ph - (f / MAX_FORCE) * b.ph;
      ctx.beginPath(); ctx.moveTo(b.l, y); ctx.lineTo(b.w - b.r, y); ctx.stroke();
      ctx.fillText(String(f), 12, y + 3.5);
    }

    // 10 interactive zone bars
    const isLeft = activeSide === "left";
    const fillBase = isLeft ? "rgba(56, 189, 248, 0.34)" : "rgba(244, 63, 94, 0.34)";
    const strokeBase = isLeft ? "#38bdf8" : "#f43f5e";
    for (let z = 0; z < ZONE_COUNT; z += 1) {
      const x = b.l + z * colW;
      const force = zones[z];
      const barH = (force / MAX_FORCE) * b.ph;
      const barY = b.t + b.ph - barH;
      if (z === focusedZone) {
        ctx.fillStyle = "rgba(148, 163, 184, 0.14)";
        ctx.fillRect(x + 1, b.t, colW - 2, b.ph);
      }
      ctx.fillStyle = fillBase;
      ctx.fillRect(x + 3, barY, colW - 6, barH);
      ctx.strokeStyle = strokeBase;
      ctx.lineWidth = z === focusedZone ? 2.2 : 1.3;
      ctx.strokeRect(x + 3, barY, colW - 6, Math.max(1, barH));

      ctx.fillStyle = z === focusedZone ? "#f8fafc" : "#94a3b8";
      ctx.font = z === focusedZone ? "bold 10px system-ui" : "10px system-ui";
      ctx.fillText(String(z), x + colW / 2 - 3, b.h - b.b + 13);
      if (force > 0) {
        ctx.fillStyle = "#e2e8f0";
        ctx.fillText(String(force), x + colW / 2 - 3, Math.max(b.t + 10, barY - 4));
      }
    }

    // Active applied curve dashed reference
    const applied = isLeft ? liveCurves.left : liveCurves.right;
    if (Array.isArray(applied) && applied.length === ZONE_COUNT) {
      ctx.save();
      ctx.strokeStyle = isLeft ? "rgba(125, 211, 252, 0.8)" : "rgba(253, 164, 175, 0.8)";
      ctx.lineWidth = 1.6;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      applied.forEach((v, idx) => {
        const px = b.l + (idx + 0.5) * colW;
        const py = b.t + b.ph - Math.max(0, Math.min(1, Number(v || 0))) * b.ph;
        if (idx === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      });
      ctx.stroke();
      ctx.restore();
    }

    // Live L2 & R2 travel cursors (tags inside plot area to avoid header collision)
    const drawTravel = (val, color, label, tagY) => {
      const ratio = Math.max(0, Math.min(1, Number(val || 0) / 255));
      const x = b.l + ratio * b.pw;
      ctx.save();
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(x, b.t); ctx.lineTo(x, b.t + b.ph); ctx.stroke();
      ctx.fillStyle = color;
      ctx.font = "bold 9px system-ui";
      ctx.fillText(label, Math.min(b.w - b.r - 18, Math.max(b.l + 2, x + 3)), tagY);
      ctx.restore();
    };
    drawTravel(liveInput.l2, "#38bdf8", "L2", b.t + 11);
    drawTravel(liveInput.r2, "#fb7185", "R2", b.t + 22);

    // Top-right live feedback status overlay (dedicated header band above b.t)
    ctx.fillStyle = "#cbd5e1";
    ctx.font = "10px ui-monospace, Consolas, monospace";
    const fbTxt = `L2 fb:${formatFeedbackByte(liveInput.l2_feedback_status)} | R2 fb:${formatFeedbackByte(liveInput.r2_feedback_status)}`;
    ctx.fillText(fbTxt, b.l, 14);

    // Bottom legend
    ctx.fillStyle = "#94a3b8";
    ctx.font = "10px system-ui";
    ctx.fillText(`Зона ${focusedZone}: сила ${zones[focusedZone]}/8 · Drag/←→/↑↓/0–8`, b.l, b.h - 4);
  }

  function updatePainterStatus(extra = "") {
    const st = $("painter-status");
    const base = `Сторона ${activeSide.toUpperCase()} · Зона ${focusedZone} = ${zones[focusedZone]}/8 · L2:${liveInput.l2} (${formatFeedbackByte(liveInput.l2_feedback_status)}) · R2:${liveInput.r2} (${formatFeedbackByte(liveInput.r2_feedback_status)})`;
    window.DSB.setText(st, extra ? `${base} · ${extra}` : base);
  }

  function paintFromPointer(evt) {
    const canvas = $("painter-canvas");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / Math.max(1, rect.width);
    const scaleY = canvas.height / Math.max(1, rect.height);
    const x = (evt.clientX - rect.left) * scaleX;
    const y = (evt.clientY - rect.top) * scaleY;
    const b = getCanvasBounds(canvas);
    const z = Math.max(0, Math.min(ZONE_COUNT - 1, Math.floor(((x - b.l) / b.pw) * ZONE_COUNT)));
    const force = Math.max(0, Math.min(MAX_FORCE, Math.round(((b.t + b.ph - y) / b.ph) * MAX_FORCE)));
    focusedZone = z;
    if (zones[z] !== force) {
      zones[z] = force;
      syncZonesToLabInput(true);
    }
    drawPainterCanvas();
    updatePainterStatus();
  }

  function buildPainterCard() {
    const sideSel = makeSelect("painter-side", [["right", "Right (R2)"], ["left", "Left (L2)"]], "Сторона редактора кривой");
    const modeSel = makeSelect("painter-mode", [["feedback", "0x21 Feedback (Zones)"], ["vibration", "0x26 Vibration (Zones)"]], "Режим зон");
    const canvas = el("canvas", {
      id: "painter-canvas",
      className: "painter-canvas",
      width: "540",
      height: "210",
      tabindex: "0",
      role: "application",
      "aria-label": "Интерактивный редактор сопротивления триггера по 10 зонам (0..8). Стрелки влево/вправо выбирают зону, вверх/вниз или цифры 0–8 задают силу.",
    });
    const status = el("div", { id: "painter-status", className: "hint painter-status", role: "status", "aria-live": "polite", textContent: "Перетаскивайте по зонам 0..9 или используйте клавиши ←/→, ↑/↓, 0–8." });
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
      controls,
      canvas,
      status,
      el("div", { className: "btn-row wrap" }, [btnRamp, btnClear, btnApply]),
    ]);

    sideSel.addEventListener("change", () => {
      activeSide = sideSel.value;
      syncZonesToLabInput(true);
      drawPainterCanvas();
      updatePainterStatus();
    });
    modeSel.addEventListener("change", () => {
      activeMode = modeSel.value;
      syncZonesToLabInput(true);
    });
    canvas.addEventListener("pointerdown", (evt) => {
      if (evt.pointerType === "mouse" && evt.button !== 0) return;
      painting = true;
      canvas.focus();
      if (typeof canvas.setPointerCapture === "function") {
        try { canvas.setPointerCapture(evt.pointerId); } catch (_err) { /* ignore synthetic events */ }
      }
      paintFromPointer(evt);
    });
    canvas.addEventListener("pointermove", (evt) => {
      if (!painting) return;
      if (evt.pointerType === "mouse" && (evt.buttons & 1) === 0) {
        painting = false;
        return;
      }
      paintFromPointer(evt);
    });
    const stopPaint = () => { painting = false; };
    canvas.addEventListener("pointerup", stopPaint);
    canvas.addEventListener("pointercancel", stopPaint);
    canvas.addEventListener("lostpointercapture", stopPaint);
    window.addEventListener("blur", stopPaint);
    canvas.addEventListener("keydown", (evt) => {
      let handled = true;
      if (evt.key === "ArrowLeft") focusedZone = Math.max(0, focusedZone - 1);
      else if (evt.key === "ArrowRight") focusedZone = Math.min(ZONE_COUNT - 1, focusedZone + 1);
      else if (evt.key === "Home") focusedZone = 0;
      else if (evt.key === "End") focusedZone = ZONE_COUNT - 1;
      else if (evt.key === "ArrowUp") zones[focusedZone] = Math.min(MAX_FORCE, zones[focusedZone] + 1);
      else if (evt.key === "ArrowDown") zones[focusedZone] = Math.max(0, zones[focusedZone] - 1);
      else if (/^[0-8]$/.test(evt.key)) zones[focusedZone] = Number(evt.key);
      else handled = false;
      if (!handled) return;
      evt.preventDefault();
      syncZonesToLabInput(true);
      drawPainterCanvas();
      updatePainterStatus();
    });

    btnRamp.addEventListener("click", () => {
      zones = RAMP_ZONES.slice();
      syncZonesToLabInput(true);
      drawPainterCanvas();
      updatePainterStatus("Рампа применена");
    });
    btnClear.addEventListener("click", () => {
      zones = Array(ZONE_COUNT).fill(0);
      syncZonesToLabInput(true);
      drawPainterCanvas();
      updatePainterStatus("Зоны очищены");
    });
    btnApply.addEventListener("click", window.DSB.safeButtonAction(btnApply, async () => {
      syncZonesToLabInput(false);
      const freq = activeMode === "vibration" ? Math.max(1, Number(($("trig-freq") && $("trig-freq").value) || 28)) : 0;
      await window.DSB.apiJson("/api/triggers", "POST", {
        side: activeSide,
        trigger: { mode: activeMode, zones: zones.slice(), frequency: freq },
      });
      if (typeof window.DSB.setLocalTriggerPreview === "function") window.DSB.setLocalTriggerPreview(null);
      window.DSB.showAlert(`10-зонная кривая (${activeMode}) применена на ${activeSide.toUpperCase()}.`);
    }));

    const labZones = $("trig-zones");
    if (labZones) {
      labZones.addEventListener("input", () => {
        const tokens = labZones.value.trim().split(",").map((s) => s.trim());
        if (tokens.length === ZONE_COUNT && tokens.every((tok) => /^[0-8]$/.test(tok))) {
          zones = tokens.map((tok) => Number(tok));
          drawPainterCanvas();
          updatePainterStatus();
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
        sel.append(el("option", { value: k, textContent: `${k} (${presets[k].mode})` }));
      });
      if (prev && keys.includes(prev)) sel.value = prev;
      else if (keys.length > idx) sel.value = keys[idx];
    });
  }

  async function refreshRecipeProfileSelect() {
    const sel = $("recipe-export-source");
    if (!sel) return;
    try {
      const data = await window.DSB.apiJson("/api/profiles");
      cachedProfiles = data.profiles || [];
      if (data.trigger_presets && (!window.DSB.presets || !Object.keys(window.DSB.presets).length)) {
        window.DSB.presets = data.trigger_presets;
      }
      populatePresetSelectors();
    } catch (_err) {
      return;
    }
    const prev = sel.value;
    sel.replaceChildren(el("option", { value: "__inline__", textContent: "Текущие триггеры (Inline)" }));
    cachedProfiles.forEach((p) => {
      sel.append(el("option", { value: p.id, textContent: `Профиль: ${p.name} (${p.id})` }));
    });
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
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
      await window.DSB.apiJson("/api/triggers", "POST", { side: "left", trigger: pA });
      await window.DSB.apiJson("/api/triggers", "POST", { side: "right", trigger: pB });
      if (typeof window.DSB.setLocalTriggerPreview === "function") window.DSB.setLocalTriggerPreview(null);
      window.DSB.showAlert(`A/B тест: L2=${selA.value} (${pA.mode}) · R2=${selB.value} (${pB.mode}).`);
    };
    btnAbApply.addEventListener("click", window.DSB.safeButtonAction(btnAbApply, applyPair));
    btnAbSwap.addEventListener("click", window.DSB.safeButtonAction(btnAbSwap, async () => {
      const tmp = selA.value;
      selA.value = selB.value;
      selB.value = tmp;
      await applyPair();
    }));

    // DSB1: Recipe Share Bar
    const srcSel = makeSelect("recipe-export-source", [["__inline__", "Текущие триггеры (Inline)"]], "Источник экспорта рецепта");
    const codeBox = el("textarea", {
      id: "recipe-code-input",
      className: "code-out recipe-box",
      rows: "3",
      "aria-label": "Код рецепта DSB1:",
      placeholder: "Нажмите «Экспорт DSB1:» или вставьте сюда код вида DSB1:...",
    });
    const saveIdInp = el("input", { id: "recipe-save-id", type: "text", placeholder: "ID профиля (напр. my_fps_v2)" });
    const saveNameInp = el("input", { id: "recipe-save-name", type: "text", placeholder: "Название профиля (опц.)" });
    const lenBadge = el("span", { id: "recipe-len-badge", className: "badge badge-info", textContent: "DSB1: —" });
    const statusOut = el("div", { id: "recipe-status", className: "hint painter-status", role: "status", "aria-live": "polite", textContent: "Компактный обмен профилями и триггерами с проверкой CRC-32 и фаерволом опкодов." });

    const btnExport = el("button", { id: "btn-recipe-export", type: "button", className: "btn btn-secondary btn-xs", textContent: "Экспорт DSB1:" });
    const btnCopy = el("button", { id: "btn-recipe-copy", type: "button", className: "btn btn-secondary btn-xs", textContent: "Копировать" });
    const btnDecode = el("button", { id: "btn-recipe-decode", type: "button", className: "btn btn-secondary btn-xs", textContent: "Проверить код" });
    const btnApplyRec = el("button", { id: "btn-recipe-apply", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить DSB1:" });
    const btnSaveRec = el("button", { id: "btn-recipe-save", type: "button", className: "btn btn-primary btn-xs", textContent: "Сохранить профиль" });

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
      codeBox.value = res.code;
      window.DSB.setText(lenBadge, `DSB1: ${res.length} симв.`);
      window.DSB.setText(statusOut, `Экспортирован код (${res.length} симв.). Готов к копированию.`);
    }));

    btnCopy.addEventListener("click", window.DSB.safeButtonAction(btnCopy, async () => {
      const text = codeBox.value.trim();
      if (!text) throw new Error("Сначала экспортируйте или вставьте код DSB1:.");
      let copied = false;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        try {
          await navigator.clipboard.writeText(text);
          copied = true;
        } catch (_err) {
          copied = false;
        }
      }
      if (!copied) {
        codeBox.focus();
        codeBox.select();
        try {
          copied = typeof document.execCommand === "function" && Boolean(document.execCommand("copy"));
        } catch (_err) {
          copied = false;
        }
      }
      if (copied) {
        window.DSB.setText(statusOut, "Код DSB1: скопирован в буфер обмена.");
        window.DSB.showAlert("Рецепт DSB1: скопирован.");
      } else {
        window.DSB.setText(statusOut, "Код выделен — нажмите Ctrl+C для копирования.");
        window.DSB.showAlert("Код выделен — нажмите Ctrl+C для копирования.", "warn");
      }
    }));

    const runImport = async ({ applyNow, saveProfile }) => {
      const code = codeBox.value.trim();
      if (!code) throw new Error("Вставьте код рецепта, начинающийся с DSB1:.");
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
      if (res.saved_profile && typeof window.DSB.reloadProfilesAndGames === "function") {
        await window.DSB.reloadProfilesAndGames();
        await refreshRecipeProfileSelect();
      }
      window.DSB.showAlert(`Рецепт «${r.name}» ${res.applied ? "применён" : "проверен"}.`);
    };

    btnDecode.addEventListener("click", window.DSB.safeButtonAction(btnDecode, () => runImport({ applyNow: false, saveProfile: false })));
    btnApplyRec.addEventListener("click", window.DSB.safeButtonAction(btnApplyRec, () => runImport({ applyNow: true, saveProfile: false })));
    btnSaveRec.addEventListener("click", window.DSB.safeButtonAction(btnSaveRec, () => runImport({ applyNow: true, saveProfile: true })));

    return el("article", { className: "card" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "A/B Сравнение (L2 vs R2) и Обмен DSB1:" }),
        lenBadge,
      ]),
      el("h3", { textContent: "A/B Split Comparator" }),
      el("div", { className: "form-grid" }, [
        el("label", {}, [document.createTextNode("Пресет A → L2"), selA]),
        el("label", {}, [document.createTextNode("Пресет B → R2"), selB]),
      ]),
      el("div", { className: "btn-row wrap" }, [btnAbApply, btnAbSwap]),
      el("hr", { className: "divider" }),
      el("h3", { textContent: "DSB1: Shareable Trigger & Profile Recipes" }),
      el("div", { className: "form-grid" }, [
        el("label", { className: "field-wide" }, [document.createTextNode("Источник экспорта"), srcSel]),
      ]),
      codeBox,
      el("div", { className: "form-grid mt-sm" }, [
        el("label", {}, [document.createTextNode("Сохранить как ID (опц.)"), saveIdInp]),
        el("label", {}, [document.createTextNode("Имя при сохранении (опц.)"), saveNameInp]),
      ]),
      el("div", { className: "btn-row wrap" }, [btnExport, btnCopy, btnDecode, btnApplyRec, btnSaveRec]),
      statusOut,
    ]);
  }

  function handleSnapshot(evt) {
    const snap = evt.detail;
    if (!snap) return;
    const inp = snap.input || {};
    const out = snap.output || {};
    liveInput = {
      l2: inp.l2 || 0,
      r2: inp.r2 || 0,
      l2_feedback_status: inp.l2_feedback_status || 0,
      r2_feedback_status: inp.r2_feedback_status || 0,
    };
    liveCurves = {
      left: out.left_curve || Array(10).fill(0),
      right: out.right_curve || Array(10).fill(0),
    };
    window.DSB.setText(
      $("painter-fb-badge"),
      `L2 ${formatFeedbackByte(liveInput.l2_feedback_status)} · R2 ${formatFeedbackByte(liveInput.r2_feedback_status)}`,
    );
    drawPainterCanvas();
  }

  window.addEventListener("DOMContentLoaded", () => {
    const host = $("mount-trigger-workbench");
    if (!host) return;
    const grid = el("div", { className: "grid-2" }, [buildPainterCard(), buildAbAndRecipeCard()]);
    host.replaceChildren(grid);
    drawPainterCanvas();
    populatePresetSelectors();

    const presetSel = $("trig-preset");
    if (presetSel && typeof MutationObserver !== "undefined") {
      new MutationObserver(() => populatePresetSelectors()).observe(presetSel, { childList: true });
    }
    refreshRecipeProfileSelect();
    window.addEventListener("dsb:snapshot", handleSnapshot);
    if (window.DSB && window.DSB.lastSnapshot) {
      handleSnapshot({ detail: window.DSB.lastSnapshot });
    }
  });
})();
