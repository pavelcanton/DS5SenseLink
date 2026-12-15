/* DS5SenseLink v0.8.1 — FW2 F3 Hardware Mute/Edge Deck & F4 Eco-Battery Guardian / Dynamic Lightbar (Strict CSP) */
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const SVG_NS = "http://www.w3.org/2000/svg";
  const DECK_ACTIONS = [["none", "Нет действия"], ["toggle_mic_mute", "Отключить / включить микрофон"],
    ["toggle_master_mute", "Отключить / включить звук"],
    ["cycle_profile", "Следующий профиль"], ["toggle_live_haptics", "Живая хаптика вкл/выкл"], ];
  const BT_DISCONNECT_OPTIONS = [["0", "Выкл (0 мин)"], ["5", "5 мин"], ["10", "10 мин"], ["15", "15 мин"], ["30", "30 мин"],
    ["45", "45 мин"], ["60", "60 мин"], ["90", "90 мин"], ["120", "120 мин"], ["180", "180 мин"], ];
  const LED_MODES = [["static", "Статический"], ["battery", "Индикатор батареи"],
    ["charging_pulse", "Пульсация зарядки"], ["audio_reactive", "Аудио-реактивный"], ];
  const LED_MODE_RU = { static: "Статический", battery: "Батарея", charging_pulse: "Пульсация зарядки", audio_reactive: "Аудио-реактивный" };
  const makeGuard = () => ({ dirty: false, editGen: 0, inFlight: 0, last: null });
  const deckGuard = makeGuard(), ecoGuard = makeGuard(), ledGuard = makeGuard();
  const unwrap = (res, key) => (res && typeof res === "object" && key in res ? res[key] : res);
  const isValidNum = (v) => v !== null && v !== undefined && v !== "" && typeof v !== "boolean" && Number.isFinite(Number(v));
  const clampByte = (v) => Math.max(0, Math.min(255, Math.round(Number(v) || 0)));
  const rgbToHex = (rgb) => {
    const arr = Array.isArray(rgb) && rgb.length >= 3 ? rgb : [0, 112, 243];
    return "#" + arr.slice(0, 3).map((c) => clampByte(c).toString(16).padStart(2, "0")).join("");
  };
  function buildNode(node, props, children, isSvg) { Object.entries(props).forEach(([k, v]) => {
      if (!isSvg && k === "className") node.className = v; else if (!isSvg && k === "textContent") node.textContent = v;
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") node.setAttribute(k, String(v));
    }); children.forEach((c) => { if (c !== null && c !== undefined) node.append(c); });
    return node;
  }
  const el = (tag, props = {}, children = []) => buildNode(document.createElement(tag), props, children, false);
  const svgEl = (tag, attrs = {}, children = []) => buildNode(document.createElementNS(SVG_NS, tag), attrs, children, true);
  function makeSelect(id, options) {
    const sel = el("select", { id });
    options.forEach(([v, t]) => sel.append(el("option", { value: v, textContent: t })));
    return sel;
  }
  function makeSlider(id, lblId, title, min, max, value, step = "1") {
    const inp = el("input", { id, type: "range", min: String(min), max: String(max), step: String(step), value: String(value) });
    const valEl = el("span", { id: lblId, className: "slider-val", textContent: String(value) });
    inp.addEventListener("input", () => {
      window.DSB.setText(valEl, inp.value);
      if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(inp);
    });
    if (window.DSB && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(inp);
    return el("label", { for: id, className: "slider-label" }, [
      el("span", { className: "label-head" }, [el("span", { textContent: title }), valEl]),
      inp,
    ]);
  }
  function formatIdleSeconds(raw) {
    const total = Math.max(0, Math.floor(Number(raw) || 0));
    if (total >= 3600) return `${Math.floor(total / 3600)}ч ${String(Math.floor((total % 3600) / 60)).padStart(2, "0")}м`;
    if (total >= 60) return `${Math.floor(total / 60)}м ${String(total % 60).padStart(2, "0")}с`;
    return `${total} с`;
  }
  const setBadge = (id, text, cls) => { const n = $(id); window.DSB.setText(n, text); window.DSB.setClass(n, cls); };
  const setIdleInvalid = (inp, inv) => {
    if (!inp) return;
    inp.classList.toggle("fw2-input-invalid", Boolean(inv));
    window.DSB.setAttr(inp, "aria-invalid", inv ? "true" : "false");
  };
  function syncFieldValue(id, val, lblId = null, active = null) {
    const node = $(id);
    if (!node || active === node || val === undefined || val === null) return;
    const strVal = String(val);
    if (node.tagName === "SELECT" && !Array.from(node.options).some((o) => o.value === strVal)) {
      node.append(el("option", { value: strVal, textContent: id === "eco-bt-mins" ? `${strVal} мин` : strVal }));
    }
    if (node.value !== strVal) node.value = strVal;
    if (lblId) window.DSB.setText($(lblId), node.value);
    if (node.type === "range" && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(node);
  }
  function syncCheckbox(id, val, active = null) {
    const node = $(id);
    if (node && active !== node && typeof val === "boolean" && node.checked !== val) node.checked = val;
  }
  function wireDirty(nodes, guard) {
    const mark = () => { guard.dirty = true; guard.editGen += 1; };
    nodes.filter(Boolean).forEach((node) => { node.addEventListener("input", mark); node.addEventListener("change", mark); });
  }
  async function guardedPost(guard, url, payload, onApply, getFallback, okMsg) {
    const gen = guard.editGen; guard.inFlight += 1; let res = null;
    try { res = await window.DSB.apiJson(url, "POST", payload); if (guard.editGen === gen) guard.dirty = false; }
    catch (err) {
      if (guard.editGen === gen) guard.dirty = false;
      guard.inFlight = Math.max(0, guard.inFlight - 1);
      const fb = guard.last || getFallback();
      if (guard.inFlight === 0 && guard.editGen === gen && fb) onApply(fb, true);
      throw err;
    }
    guard.inFlight = Math.max(0, guard.inFlight - 1);
    if (guard.editGen !== gen) return res;
    onApply(res, guard.inFlight === 0);
    window.DSB.showAlert(okMsg);
    return res;
  }
  // --- F3: HARDWARE MUTE & DUALSENSE EDGE DECK ---
  function renderHardwareDeck(raw, forceSync = false) {
    const st = unwrap(raw, "hardware_deck");
    if (!st || typeof st !== "object") return;
    deckGuard.last = st;
    const cfg = st.config || st;
    const edge = st.edge || {};
    const audio = st.audio || {};
    const audioReady = audio.available !== false;
    const isEdge = Boolean(edge.is_edge);
    setBadge("deck-edge-badge", isEdge ? "DualSense Edge 0x0DF2" : "Обычный DualSense", isEdge ? "badge badge-accent" : "badge badge-info");
    const masterMuted = st.master_muted !== null && st.master_muted !== undefined
      ? Boolean(st.master_muted) : (audioReady && typeof audio.master_muted === "boolean" ? audio.master_muted : null);
    const micMuted = st.mic_muted !== null && st.mic_muted !== undefined
      ? Boolean(st.mic_muted) : (audioReady && typeof audio.mic_muted === "boolean" ? audio.mic_muted : null);
    const rawVol = st.master_volume !== null && st.master_volume !== undefined ? st.master_volume : (audioReady ? audio.master_volume : null);
    const hasVol = isValidNum(rawVol);
    const volPct = hasVol ? Math.max(0, Math.min(100, Math.round(Number(rawVol) * 100))) : 0;
    const meter = $("deck-vol-meter");
    if (meter) {
      if (hasVol) {
        if (!meter.hasAttribute("value") || meter.value !== volPct) meter.value = volPct;
        window.DSB.setAttr(meter, "aria-valuetext", masterMuted ? `${volPct}%, звук отключён` : `${volPct}%`);
      } else {
        meter.removeAttribute("value");
        window.DSB.setAttr(meter, "aria-valuetext", "Недоступно");
      }
    }
    window.DSB.setText($("deck-vol-pct"), hasVol ? `${volPct}%` : "—");
    setBadge("deck-master-mute-badge", masterMuted === null ? "Звук: —" : (masterMuted ? "Звук: Выкл" : "Звук: Вкл"),
      masterMuted === null ? "badge badge-info" : (masterMuted ? "badge badge-warn" : "badge badge-ok"));
    setBadge("deck-mic-mute-badge", micMuted === null ? "Микрофон: —" : (micMuted ? "Микрофон: Выкл" : "Микрофон: Вкл"),
      micMuted === null ? "badge badge-info" : (micMuted ? "badge badge-warn" : "badge badge-ok"));
    window.DSB.setAttr($("deck-edge-strip"), "data-edge", isEdge ? "true" : "false");
    window.DSB.setText($("deck-edge-standby"), isEdge
      ? "DualSense Edge 0x0DF2 активен: Fn, лепестки и стопоры курков в реальном времени."
      : "Режим ожидания Edge: подключите DualSense Edge (PID 0x0DF2) для телеметрии Fn, лепестков и стопоров.");
    const setPill = (id, on) => window.DSB.setAttr($(id), "data-state", isEdge && on ? "active" : "idle");
    [["edge-pill-fnl", edge.fn_left], ["edge-pill-fnr", edge.fn_right], ["edge-pill-pl", edge.paddle_left], ["edge-pill-pr", edge.paddle_right]]
      .forEach(([id, on]) => setPill(id, Boolean(on)));
    const rawSlot = edge.active_profile_slot;
    const hasSlot = rawSlot !== null && rawSlot !== undefined && Number.isFinite(Number(rawSlot));
    const slotLabel = isEdge && hasSlot
      ? `Слот ${Math.max(1, Math.min(4, Math.trunc(Number(rawSlot)) + 1))}`
      : "Слот —";
    window.DSB.setText($("edge-pill-slot"), slotLabel);
    window.DSB.setText($("edge-pill-l2stop"), `Стопор L2: ${isEdge ? (edge.left_trigger_stop || "—") : "—"}`);
    window.DSB.setText($("edge-pill-r2stop"), `Стопор R2: ${isEdge ? (edge.right_trigger_stop || "—") : "—"}`);
    window.DSB.setText($("deck-status-note"), st.last_error
      ? `Core Audio: ${st.last_error}`
      : `Пульт: ${cfg.enabled ? "ВКЛ" : "ВЫКЛ (Opt-in)"} · Действий: ${st.action_count ?? st.actions_total ?? 0}`);
    if (!forceSync && (deckGuard.dirty || deckGuard.inFlight > 0)) return;
    const active = forceSync ? null : document.activeElement;
    syncCheckbox("deck-enabled", cfg.enabled, active);
    syncFieldValue("deck-short-action", cfg.mute_short_action, null, active);
    syncFieldValue("deck-long-action", cfg.mute_long_action, null, active);
    syncFieldValue("deck-paddle-l", cfg.edge_paddle_left_action, null, active);
    syncFieldValue("deck-paddle-r", cfg.edge_paddle_right_action, null, active);
    syncCheckbox("deck-sync-led", cfg.sync_mute_led, active);
    syncCheckbox("deck-edge-fn-vol", cfg.edge_fn_volume_enabled, active);
    syncCheckbox("deck-chords-enabled", cfg.chords_enabled, active);
  }
  function buildHardwareDeckCard() {
    const chkEnabled = el("input", { id: "deck-enabled", type: "checkbox" });
    const chkSyncLed = el("input", { id: "deck-sync-led", type: "checkbox" }); chkSyncLed.checked = true;
    const chkFnVol = el("input", { id: "deck-edge-fn-vol", type: "checkbox" }); chkFnVol.checked = true;
    const chkChords = el("input", { id: "deck-chords-enabled", type: "checkbox" });
    const selShort = makeSelect("deck-short-action", DECK_ACTIONS); selShort.value = "toggle_mic_mute";
    const selLong = makeSelect("deck-long-action", DECK_ACTIONS); selLong.value = "toggle_master_mute";
    const selPaddleL = makeSelect("deck-paddle-l", DECK_ACTIONS);
    const selPaddleR = makeSelect("deck-paddle-r", DECK_ACTIONS);
    const btnMic = el("button", { id: "btn-deck-mic", type: "button", className: "btn btn-secondary btn-xs", textContent: "Микрофон вкл/выкл" });
    const btnMaster = el("button", { id: "btn-deck-master", type: "button", className: "btn btn-secondary btn-xs", textContent: "Звук вкл/выкл" });
    const btnVDown = el("button", { id: "btn-deck-vdown", type: "button", className: "btn btn-secondary btn-xs", textContent: "Громк. −5%" });
    const btnVUp = el("button", { id: "btn-deck-vup", type: "button", className: "btn btn-secondary btn-xs", textContent: "Громк. +5%" });
    const btnSave = el("button", { id: "btn-deck-save", type: "button", className: "btn btn-primary btn-xs", textContent: "Сохранить пульт" });
    const wireQuick = (btn, action, label) => btn.addEventListener("click", window.DSB.safeButtonAction(btn, async () => {
      renderHardwareDeck(await window.DSB.apiJson("/api/hardware-deck/action", "POST", { action }));
      window.DSB.showAlert(`Команда Core Audio выполнена: ${label}.`);
    }));
    wireQuick(btnMic, "toggle_mic_mute", "Микрофон вкл/выкл"); wireQuick(btnMaster, "toggle_master_mute", "Звук вкл/выкл");
    wireQuick(btnVDown, "volume_down", "Громк. −5%"); wireQuick(btnVUp, "volume_up", "Громк. +5%");
    wireDirty([chkEnabled, selShort, selLong, selPaddleL, selPaddleR, chkSyncLed, chkFnVol, chkChords], deckGuard);
    btnSave.addEventListener("click", window.DSB.safeButtonAction(btnSave, async () => {
      const payload = {
        enabled: Boolean(chkEnabled.checked), mute_short_action: selShort.value, mute_long_action: selLong.value,
        edge_paddle_left_action: selPaddleL.value, edge_paddle_right_action: selPaddleR.value,
        sync_mute_led: Boolean(chkSyncLed.checked), edge_fn_volume_enabled: Boolean(chkFnVol.checked),
        chords_enabled: Boolean(chkChords.checked),
      };
      await guardedPost(
        deckGuard, "/api/hardware-deck/config", payload, renderHardwareDeck,
        () => window.DSB.lastSnapshot && window.DSB.lastSnapshot.hardware_deck,
        `Настройки пульта Mute / Edge сохранены (${payload.enabled ? "ВКЛ" : "ВЫКЛ"}).`,
      );
    }));
    const edgeStrip = el("div", { id: "deck-edge-strip", className: "fw2-edge-strip", "data-edge": "false" }, [
      el("p", { id: "deck-edge-standby", className: "fw2-strip-note", textContent: "Режим ожидания Edge: подключите DualSense Edge (PID 0x0DF2)." }),
      el("div", { className: "fw2-pill-row" }, [
        el("span", { id: "edge-pill-fnl", className: "fw2-edge-pill", "data-state": "idle", textContent: "Fn-L" }),
        el("span", { id: "edge-pill-fnr", className: "fw2-edge-pill", "data-state": "idle", textContent: "Fn-R" }),
        el("span", { id: "edge-pill-pl", className: "fw2-edge-pill", "data-state": "idle", textContent: "Лепесток L" }),
        el("span", { id: "edge-pill-pr", className: "fw2-edge-pill", "data-state": "idle", textContent: "Лепесток R" }),
        el("span", { id: "edge-pill-slot", className: "fw2-edge-pill fw2-edge-meta", textContent: "Слот —" }),
        el("span", { id: "edge-pill-l2stop", className: "fw2-edge-pill fw2-edge-meta", textContent: "Стопор L2: —" }),
        el("span", { id: "edge-pill-r2stop", className: "fw2-edge-pill fw2-edge-meta", textContent: "Стопор R2: —" }),
      ]),
    ]);
    return el("article", { id: "fw2-deck-card", className: "card fw2-card" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "Пульт кнопки Mute и DualSense Edge (0x0DF2)" }),
        el("div", { className: "header-actions" }, [
          el("span", { className: "badge badge-info", textContent: "Core Audio COM" }),
          el("span", { id: "deck-edge-badge", className: "badge badge-info", textContent: "Обычный DualSense" }),
        ]),
      ]),
      el("div", { className: "fw2-telemetry-bar" }, [
        el("label", { for: "deck-vol-meter", className: "slider-label fw2-vol-wrap" }, [
          el("span", { className: "label-head" }, [
            el("span", { textContent: "Системная громкость (Core Audio)" }),
            el("strong", { id: "deck-vol-pct", className: "slider-val", textContent: "—" }),
          ]),
          el("progress", { id: "deck-vol-meter", max: "100", "aria-label": "Уровень системной громкости Windows", "aria-valuetext": "Недоступно" }),
        ]),
        el("div", { className: "fw2-pill-row" }, [
          el("span", { id: "deck-master-mute-badge", className: "badge badge-info", role: "status", "aria-live": "polite", textContent: "Звук: —" }),
          el("span", { id: "deck-mic-mute-badge", className: "badge badge-info", role: "status", "aria-live": "polite", textContent: "Микрофон: —" }),
        ]),
      ]),
      edgeStrip,
      el("div", { className: "btn-row wrap" }, [btnMic, btnMaster, btnVDown, btnVUp]),
      el("hr", { className: "divider" }),
      el("div", { className: "form-grid" }, [
        el("label", { for: "deck-enabled", className: "checkbox-row field-wide" }, [chkEnabled, el("span", { textContent: "Включить пульт кнопки Mute и Edge (Opt-in)" })]),
        el("label", { for: "deck-short-action" }, [document.createTextNode("Короткое нажатие Mute"), selShort]),
        el("label", { for: "deck-long-action" }, [document.createTextNode("Долгое нажатие Mute"), selLong]),
        el("label", { for: "deck-paddle-l" }, [document.createTextNode("Edge: левый лепесток"), selPaddleL]),
        el("label", { for: "deck-paddle-r" }, [document.createTextNode("Edge: правый лепесток"), selPaddleR]),
        el("label", { for: "deck-sync-led", className: "checkbox-row" }, [chkSyncLed, el("span", { textContent: "Синхронизация Mute LED" })]),
        el("label", { for: "deck-edge-fn-vol", className: "checkbox-row" }, [chkFnVol, el("span", { textContent: "Edge: Fn + D-Pad ↑/↓ громкость" })]),
        el("label", { for: "deck-chords-enabled", className: "checkbox-row field-wide" }, [chkChords, el("span", { textContent: "Аккорды с дивана (Mute + D-Pad / Touchpad / Options, Edge Fn)" })]),
      ]),
      el("div", { className: "btn-row wrap" }, [
        btnSave,
        el("span", { id: "deck-status-note", className: "fw2-inline-status", role: "status", "aria-live": "polite", textContent: "Пульт: ВЫКЛ (Opt-in)" }),
      ]),
    ]);
  }
  // --- F4: ECO-BATTERY GUARDIAN & DYNAMIC LIGHTBAR ---
  function renderPowerGuardian(raw, forceSync = false) {
    const st = unwrap(raw, "power_guardian");
    if (!st || typeof st !== "object") return;
    ecoGuard.last = st;
    const cfg = st.config || {}, dec = st.last_decision || {};
    const dockSleep = Boolean(st.dock_sleep_active || (window.DSB.lastSnapshot && window.DSB.lastSnapshot.dock_sleep_active));
    window.DSB.setText($("eco-pill-idle"), `Простой: ${formatIdleSeconds(dec.idle_seconds)}`);
    setBadge("eco-pill-coils", dockSleep ? "Катушки курков: Док-сон" : (dec.disarm_triggers ? "Катушки курков: Охлаждение" : "Катушки курков: Активны"),
      dockSleep || dec.disarm_triggers ? "badge badge-warn" : "badge badge-ok");
    const ecoOn = Boolean(st.eco_active || dec.eco_active);
    setBadge("eco-pill-throttle", ecoOn ? "Эко-режим: Активен" : "Эко-режим: Обычный", ecoOn ? "badge badge-accent" : "badge badge-info");
    const btMins = Number(cfg.auto_bt_disconnect_minutes) || 0;
    setBadge("eco-pill-btoff", btMins > 0 ? `Автовыкл. BT: ${btMins} мин` : "Автовыкл. BT: Выкл", btMins > 0 ? "badge badge-accent" : "badge badge-info");
    if (!forceSync && (ecoGuard.dirty || ecoGuard.inFlight > 0)) return;
    const active = forceSync ? null : document.activeElement;
    syncCheckbox("eco-idle-disarm", cfg.idle_trigger_disarm_enabled, active);
    syncFieldValue("eco-idle-sec", isValidNum(cfg.idle_disarm_seconds) ? Math.round(Number(cfg.idle_disarm_seconds)) : undefined, null, active);
    if (forceSync) setIdleInvalid($("eco-idle-sec"), false);
    syncCheckbox("eco-auto-throttle", cfg.auto_eco_throttle_enabled, active);
    syncFieldValue("eco-bat-thr", cfg.eco_battery_threshold_pct, "lbl-eco-bat-thr", active);
    syncCheckbox("eco-fuel-bar", cfg.battery_fuel_bar_enabled, active);
    syncCheckbox("eco-lowbat-hb", cfg.low_battery_heartbeat_enabled, active);
    syncFieldValue("eco-bt-mins", cfg.auto_bt_disconnect_minutes, null, active);
  }
  function renderLedEffects(raw, fallbackOut = null, forceSync = false) {
    const st = unwrap(raw, "led_effects");
    if (st && typeof st === "object") ledGuard.last = st;
    const cfg = (st && st.config) || {};
    const outRgb = fallbackOut && Array.isArray(fallbackOut.lightbar_rgb) ? fallbackOut.lightbar_rgb : null;
    const liveRgb = (st && Array.isArray(st.last_rgb) && st.last_rgb.length >= 3) ? st.last_rgb : (outRgb || [0, 112, 243]);
    const hex = rgbToHex(liveRgb);
    window.DSB.setAttr($("led-preview-chip"), "fill", hex);
    window.DSB.setText($("led-preview-hex"), hex.toUpperCase());
    if (st && typeof st === "object") window.DSB.setText($("led-emit-meta"), `Режим: ${LED_MODE_RU[cfg.mode] || cfg.mode || "Статический"} · Кадров: ${st.emit_count ?? 0}`);
    if (!st || (!forceSync && (ledGuard.dirty || ledGuard.inFlight > 0))) return;
    const active = forceSync ? null : document.activeElement;
    syncFieldValue("led-mode", cfg.mode, null, active);
    syncFieldValue("led-brightness", cfg.brightness, "lbl-led-brightness", active);
    syncFieldValue("led-bt-hz", cfg.bt_max_hz, "lbl-led-bt-hz", active);
  }
  function buildEcoLightbarCard() {
    const chkDisarm = el("input", { id: "eco-idle-disarm", type: "checkbox" }); chkDisarm.checked = true;
    const inpIdleSec = el("input", { id: "eco-idle-sec", type: "number", min: "10", max: "7200", step: "10", value: "300", "aria-invalid": "false" });
    const chkThrottle = el("input", { id: "eco-auto-throttle", type: "checkbox" }); chkThrottle.checked = true;
    const chkFuelBar = el("input", { id: "eco-fuel-bar", type: "checkbox" });
    const chkLowBatHb = el("input", { id: "eco-lowbat-hb", type: "checkbox" });
    const selBtMins = makeSelect("eco-bt-mins", BT_DISCONNECT_OPTIONS);
    const btnEcoSave = el("button", { id: "btn-eco-save", type: "button", className: "btn btn-primary btn-xs", textContent: "Сохранить эко-настройки" });
    const btnBtDisc = el("button", {
      id: "btn-eco-bt-disc", type: "button", className: "btn btn-danger-outline btn-xs", disabled: true,
      title: "Чистый разрыв ACL-соединения через IOCTL_BTH_DISCONNECT_DEVICE (0x0041000C) без удаления сопряжения (BluetoothRemoveDevice не вызывается).",
      textContent: "Отключить Bluetooth (без отвязки)",
    });
    const selLedMode = makeSelect("led-mode", LED_MODES);
    const btnLedSave = el("button", { id: "btn-led-save", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить подсветку" });
    const ledSvg = svgEl("svg", { id: "led-preview-svg", class: "fw2-led-svg", viewBox: "0 0 64 24", role: "img", "aria-label": "Превью текущего цвета Lightbar" }, [
      svgEl("rect", { id: "led-preview-chip", x: "2", y: "2", width: "60", height: "20", rx: "6", fill: "#0070f3", stroke: "#7dd3fc", "stroke-width": "1.5" }),
    ]);
    const ecoGrid = el("div", { className: "form-grid" }, [
      el("label", { for: "eco-idle-disarm", className: "checkbox-row" }, [chkDisarm, el("span", { textContent: "Снимать нагрузку курков при простое" })]),
      el("label", { for: "eco-idle-sec" }, [document.createTextNode("Таймаут простоя (10..7200 с)"), inpIdleSec]),
      el("label", { for: "eco-auto-throttle", className: "checkbox-row" }, [chkThrottle, el("span", { textContent: "Авто-экономия батареи (BT)" })]),
      makeSlider("eco-bat-thr", "lbl-eco-bat-thr", "Порог батареи Eco (%)", 5, 50, 20, "1"),
      el("label", { for: "eco-fuel-bar", className: "checkbox-row" }, [chkFuelBar, el("span", { textContent: "Индикатор заряда на 5 LED (опц.)" })]),
      el("label", { for: "eco-lowbat-hb", className: "checkbox-row" }, [chkLowBatHb, el("span", { textContent: "Вибро-пульс при разряде ≤15%" })]),
      el("label", { for: "eco-bt-mins" }, [document.createTextNode("Автоотключение BT (0 = Выкл, 5..180 мин)"), selBtMins]),
    ]);
    const ledGrid = el("div", { className: "form-grid" }, [
      el("label", { for: "led-mode" }, [document.createTextNode("Режим подсветки"), selLedMode]),
      makeSlider("led-brightness", "lbl-led-brightness", "Яркость (0.1..1.0)", 0.1, 1.0, 1.0, "0.05"),
      makeSlider("led-bt-hz", "lbl-led-bt-hz", "Макс. частота BT (1..10 Гц)", 1.0, 10.0, 10.0, "0.5"),
    ]);
    wireDirty([chkDisarm, inpIdleSec, chkThrottle, ecoGrid.querySelector("#eco-bat-thr"), chkFuelBar, chkLowBatHb, selBtMins], ecoGuard);
    inpIdleSec.addEventListener("input", () => {
      const raw = String(inpIdleSec.value || "").trim(), val = Number(raw);
      setIdleInvalid(inpIdleSec, !/^\d+$/.test(raw) || val < 10 || val > 7200);
    });
    wireDirty([selLedMode, ledGrid.querySelector("#led-brightness"), ledGrid.querySelector("#led-bt-hz")], ledGuard);
    btnEcoSave.addEventListener("click", window.DSB.safeButtonAction(btnEcoSave, async () => {
      const rawIdle = String(inpIdleSec.value || "").trim(), idleSec = Number(rawIdle);
      if (!/^\d+$/.test(rawIdle) || !Number.isFinite(idleSec) || idleSec < 10 || idleSec > 7200) {
        setIdleInvalid(inpIdleSec, true); throw new Error("Таймаут Idle Disarm должен быть целым числом в диапазоне 10..7200 сек.");
      }
      setIdleInvalid(inpIdleSec, false);
      const btMins = Number(selBtMins.value);
      if (!Number.isInteger(btMins) || (btMins !== 0 && (btMins < 5 || btMins > 180))) throw new Error("Auto BT Disconnect должен быть 0 (Выкл) или в диапазоне 5..180 мин.");
      const payload = {
        idle_trigger_disarm_enabled: Boolean(chkDisarm.checked), idle_disarm_seconds: idleSec,
        auto_eco_throttle_enabled: Boolean(chkThrottle.checked), eco_battery_threshold_pct: Math.round(Number($("eco-bat-thr").value)),
        battery_fuel_bar_enabled: Boolean(chkFuelBar.checked), low_battery_heartbeat_enabled: Boolean(chkLowBatHb.checked),
        auto_bt_disconnect_minutes: btMins,
      };
      await guardedPost(
        ecoGuard, "/api/power-guardian/config", payload, renderPowerGuardian,
        () => window.DSB.lastSnapshot && window.DSB.lastSnapshot.power_guardian, "Параметры Eco-Battery Guardian сохранены.",
      );
    }));
    btnBtDisc.addEventListener("click", window.DSB.safeButtonAction(btnBtDisc, runBtDisconnect));
    btnLedSave.addEventListener("click", window.DSB.safeButtonAction(btnLedSave, async () => {
      const payload = { mode: selLedMode.value, brightness: Number($("led-brightness").value), bt_max_hz: Number($("led-bt-hz").value) };
      await guardedPost(
        ledGuard, "/api/led-effects/config", payload,
        (data, force) => renderLedEffects(data, window.DSB.lastSnapshot && window.DSB.lastSnapshot.output, force),
        () => window.DSB.lastSnapshot && window.DSB.lastSnapshot.led_effects,
        `Динамический Lightbar обновлён (${payload.mode}, BT ≤${payload.bt_max_hz} Гц).`,
      );
    }));
    return el("article", { id: "fw2-eco-card", className: "card fw2-card" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "Энергосбережение и динамическая подсветка" }),
        el("span", { className: "badge badge-ok", textContent: "BT ≤10 Гц · без отвязки" }),
      ]),
      el("div", { className: "fw2-pill-row mb-1" }, [
        el("span", { id: "eco-pill-idle", className: "badge badge-info", role: "timer", textContent: "Простой: 0 с" }),
        el("span", { id: "eco-pill-coils", className: "badge badge-ok", role: "status", "aria-live": "polite", textContent: "Катушки курков: Активны" }),
        el("span", { id: "eco-pill-throttle", className: "badge badge-info", role: "status", "aria-live": "polite", textContent: "Эко-режим: Обычный" }),
        el("span", { id: "eco-pill-btoff", className: "badge badge-info", textContent: "Автовыкл. BT: Выкл" }),
      ]),
      ecoGrid,
      el("div", { className: "btn-row wrap" }, [btnEcoSave, btnBtDisc]),
      el("p", { id: "eco-bt-status", className: "fw2-inline-status mt-sm", role: "status", "aria-live": "polite", textContent: "Кнопка Bluetooth разрывает только ACL-канал (IOCTL_BTH_DISCONNECT_DEVICE), сохраняя сопряжение Windows." }),
      el("hr", { className: "divider" }),
      el("div", { className: "card-header" }, [
        el("h3", { textContent: "Динамический Lightbar" }),
        el("span", { className: "badge badge-accent", textContent: "BT ≤10 Гц" }),
      ]),
      ledGrid,
      el("div", { className: "fw2-led-preview" }, [
        ledSvg,
        el("code", { id: "led-preview-hex", className: "fw2-led-hex", textContent: "#0070F3" }),
        el("span", { id: "led-emit-meta", className: "fw2-inline-status", textContent: "Режим: Статический · Кадров: 0" }),
        btnLedSave,
      ]),
    ]);
  }
  let lastCanBt = false, btInFlight = false;
  function canDisconnectBtFromSnap(snap) {
    if (!snap || typeof snap !== "object" || !snap.connected || snap.is_mock) return false;
    const rawMode = String(snap.connection_mode || (snap.arbitration && snap.arbitration.connection_mode) || (snap.device && snap.device.connection_mode) || "").toLowerCase();
    return rawMode === "bluetooth";
  }
  function syncBtDisconnectButton(snap) {
    lastCanBt = canDisconnectBtFromSnap(snap);
    const btn = $("btn-eco-bt-disc");
    if (!btn) return;
    btn.disabled = !lastCanBt || btInFlight || (btn.dataset && btn.dataset.busy === "true");
    window.DSB.setAttr(btn, "title", lastCanBt
      ? "Чистый разрыв ACL-соединения через IOCTL_BTH_DISCONNECT_DEVICE (0x0041000C) без удаления сопряжения (BluetoothRemoveDevice не вызывается)."
      : "Доступно только при реальном подключении DualSense по Bluetooth");
  }
  async function runBtDisconnect() {
    if (!lastCanBt || btInFlight) return false;
    if (!window.DSB_WIDGETS || typeof window.DSB_WIDGETS.confirmDialog !== "function") {
      window.DSB.showAlert("Окно подтверждения недоступно — отключение Bluetooth отменено для безопасности.", "error"); return false;
    }
    btInFlight = true;
    try {
      const ok = await window.DSB_WIDGETS.confirmDialog({
        title: "Отключить DualSense по Bluetooth?", okLabel: "Отключить", danger: true,
        body: "Будет выполнен чистый разрыв ACL-соединения без удаления сопряжения в Windows. Для повторного подключения нажмите кнопку PS.",
      });
      if (!ok) return false;
      if (!lastCanBt) {
        const msg = "DualSense уже отключён или переключён с Bluetooth — разрыв ACL отменён.";
        window.DSB.setText($("eco-bt-status"), msg); window.DSB.showAlert(msg, "warn"); return false;
      }
      const info = unwrap(await window.DSB.apiJson("/api/power-guardian/disconnect-bt", "POST", {}), "result") || {};
      const msg = info.message || (info.ok ? "Bluetooth ACL соединение разорвано без отвязки." : "Не удалось разорвать BT-соединение.");
      window.DSB.setText($("eco-bt-status"), msg); window.DSB.showAlert(msg, info.ok === false ? "warn" : "info");
      if (info.ok === false) return false;
    } finally {
      btInFlight = false;
      const btn = $("btn-eco-bt-disc"); if (btn) btn.disabled = !lastCanBt;
    }
  }
  function handleSnapshot(evt) {
    const snap = evt && evt.detail;
    if (!snap) return;
    syncBtDisconnectButton(snap);
    if (snap.hardware_deck) renderHardwareDeck(snap.hardware_deck);
    if (snap.power_guardian) renderPowerGuardian(snap.power_guardian);
    if (snap.led_effects || snap.output) renderLedEffects(snap.led_effects, snap.output);
  }
  window.DSB_POWER_DECK = {
    renderHardwareDeck,
    update: (snap) => handleSnapshot({ detail: snap }),
  };
  function bootPowerDeck() {
    if (!window.DSB) return;
    const prevKeepDisabled = window.DSB.shouldKeepDisabled;
    window.DSB.shouldKeepDisabled = (btn) => Boolean(
      (typeof prevKeepDisabled === "function" && prevKeepDisabled(btn)) || (btn && btn.id === "btn-eco-bt-disc" && (!lastCanBt || btInFlight))
    );
    const overview = $("tab-overview");
    if (overview) {
      let row = $("fw2-power-deck-row");
      if (!row) {
        row = el("div", { id: "fw2-power-deck-row", className: "grid-2 mt-1" });
        overview.append(row);
      }
      row.replaceChildren(buildHardwareDeckCard(), buildEcoLightbarCard());
      if (typeof window.DSB.syncAllRangeFills === "function") window.DSB.syncAllRangeFills(row);
      window.DSB.apiJson("/api/hardware-deck").then((res) => { if (!deckGuard.last && deckGuard.editGen === 0) renderHardwareDeck(res); }).catch(() => {});
      window.DSB.apiJson("/api/power-guardian").then((res) => {
        if (!ecoGuard.last && ecoGuard.editGen === 0) renderPowerGuardian(res);
        if (res && typeof res === "object" && "led_effects" in res && !ledGuard.last && ledGuard.editGen === 0) {
          renderLedEffects(res.led_effects, window.DSB.lastSnapshot && window.DSB.lastSnapshot.output);
        }
      }).catch(() => {});
    } else {
      const preBt = $("btn-eco-bt-disc");
      if (preBt) {
        preBt.disabled = true;
        preBt.addEventListener("click", window.DSB.safeButtonAction(preBt, runBtDisconnect));
      }
    }
    window.addEventListener("dsb:snapshot", handleSnapshot);
    if (window.DSB.lastSnapshot) handleSnapshot({ detail: window.DSB.lastSnapshot });
  }
  if (document.readyState === "loading") window.addEventListener("DOMContentLoaded", bootPowerDeck);
  else bootPowerDeck();
})();
