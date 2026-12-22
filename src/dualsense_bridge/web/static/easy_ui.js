/* DS5SenseLink v0.8.4 — Honest No-Mock Startup, Simple/Pro Switcher, Dongle Probe & Beginner Help (Strict CSP) */
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const SVG_NS = "http://www.w3.org/2000/svg";
  const LS_MODE_KEY = "dsb_ui_mode", LS_THEME_KEY = "dsb_theme";
  const VALID_MODES = new Set(["simple", "pro"]), VALID_THEMES = new Set(["auto", "dark", "light"]);
  const PLAYGROUND_BTNS = [["weapon", "🔫 Курок"], ["bow_ramp", "🏹 Лук"], ["abs_brake", "🏎️ ABS"], ["rain_vcm", "🌧️ Дождь"], ["stop", "⏹ Стоп"]];
  const osLightMq = typeof window.matchMedia === "function" ? window.matchMedia("(prefers-color-scheme: light)") : null;
  const PRESET_LBL = { auto: "Авто", fps: "Шутер", race: "Гонки", story: "Сюжет", eco: "Эко" };
  const UF2_DEFAULT_URL = "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0";
  const STOP_STATUS_RU = { idle: "Свободен", resisting: "Упор курка", weapon_ready: "Взвод", weapon_wall: "Спуск оружия", weapon_fired: "Выстрел", vibrating: "Вибрация" };
  const FEEL_TILES = [["auto", "🎯 Авто", "Сам подбирает под игру"], ["fps", "🔫 Шутер", "Чёткий спуск R2 + прицел L2"],
    ["race", "🏎️ Гонки", "Педаль тормоза L2 + газ R2"], ["story", "🎬 Сюжет", "Мягкий отклик + вибрация"], ["eco", "🍃 Эко", "Тише и бережёт заряд"],
  ];
  const COUCH_CHORDS = (window.DSB_RU && window.DSB_RU.EASY_COUCH_CHORDS) || [["Mute + D-Pad ← / →", "Переключить режим"], ["Mute + D-Pad ↑ / ↓", "Сила вибрации"], ["Mute + Touchpad", "Пауза аудио-вибрации"]];
  const HELP_ITEMS = (window.DSB_RU && window.DSB_RU.EASY_HELP_ITEMS) || [["Авто-уступка", "Мост уступает геймпад играм с родным DualSense."], ["5 режимов", "Авто, Шутер, Гонки, Сюжет и Эко."]];
  const PRO_TAB_TOOLTIPS = (window.DSB_RU && window.DSB_RU.PRO_TAB_TOOLTIPS) || {};
  const DONGLE_META = {
    pico_bootsel: ["Pico 2 W · режим прошивки (BOOTSEL)", "badge badge-warn", "Обнаружена плата Raspberry Pi Pico 2 W в режиме накопителя BOOTSEL (RPI-RP2 / RP2350). Скопируйте проверенный файл ds5-bridge-v0.8.0.uf2 вручную — автопрошивка отключена для безопасности."],
    usb_or_dongle: ["USB-C / DS5Dongle ✓", "badge badge-ok", "Полный скоростной канал: HD-вибрация по звуку и авто-уступка играм с родным DualSense."],
    bluetooth: ["Bluetooth · Беспроводной", "badge badge-accent", "Беспроводной режим Bluetooth: работают автопрофили и вибрация. По USB-C или DS5Dongle откроется HD-вибрация по звуку."],
    none: ["Не обнаружен", "badge badge-info", "Если у вас есть беспроводной адаптер DS5Dongle (Raspberry Pi Pico 2 W), подключите его к USB (в режиме прошивки появится диск RPI-RP2 / RP2350) — настройки появятся автоматически. Прошитый адаптер определяется как обычный USB-кабель."],
  };
  const DONGLE_PROBE_TOAST = { pico_bootsel: ["Найдена Raspberry Pi Pico 2 W (режим BOOTSEL / RPI-RP2 / RP2350)!", "info"],
    usb_or_dongle: ["Обнаружен DualSense (USB-C / DS5Dongle).", "info"], bluetooth: ["Обнаружен DualSense (Bluetooth).", "info"],
    none: ["Проверка адаптера: DualSense и Raspberry Pi Pico 2 W не обнаружены.", "warn"], };
  const CONFLICT_LEVEL_RU = { error: "ОШИБКА", warn: "ВНИМАНИЕ", info: "ИНФО", ok: "ОК" };
  const DONGLE_WEB_CONFIG_URL = "https://ds5-0.8.awalol.eu.org";
  const finiteNum = (v, fb = NaN) => (v === null || v === undefined || v === "" || typeof v === "boolean" ? fb : (Number.isFinite(Number(v)) ? Number(v) : fb));
  const state = { mode: "simple", theme: "dark", themePref: "dark", preset: "auto", triggerStrength: 80, hapticsStrength: 80,
    autoAdjust: true, autostart: false, autostartMeta: null, lastAutoHintKey: "", chordsEnabled: false, couchNavEnabled: false,
    customProOverride: false, restoredPreset: "", prevDongleKind: "", lastDongleAutoOpen: null, postFlashReassure: false,
    r2Deferred: false, playgroundActive: null, presetEditGen: 0, manualPause: false, liveHapRunning: false,
    demoActive: false, proDemoActive: false, mockModeInFlight: 0, demoL2: 0, demoR2: 0, demoButtons0: 0, demoButtons1: 0,
    demoPostTimer: null, demoPostInFlight: false, demoPostPending: false,
    connected: false, isMock: false, dongle: { connection_kind: "none" }, dongleCheckedAt: "",
    conflicts: { status: "ok", count: 0, items: [] }, loadedEasyOnce: false,
    statusInFlight: false, pendingForceConflicts: false, statusTimer: null, lastSnapSig: null,
    trigSliderTimer: null, hapSliderTimer: null, lastNavAt: 0, lastButtons0: 0, lastButtons1: 0, gpFocusEl: null, };
  const errMsg = (err) => (window.DSB_RU && typeof window.DSB_RU.translateError === "function" ? window.DSB_RU.translateError(err) : ((err && err.message) || String(err)));
  const reasonMsg = (r) => (window.DSB_RU && typeof window.DSB_RU.translateReason === "function" ? window.DSB_RU.translateReason(r) : String(r || ""));
  const safeBtn = (btn, fn) => (window.DSB && typeof window.DSB.safeButtonAction === "function"
    ? window.DSB.safeButtonAction(btn, fn)
    : async (ev) => { try { await fn(ev); } catch (err) { notify(errMsg(err), "error"); } });
  function isProStandbyNoHw(snap) {
    if (snap && snap.connected !== false && !snap.is_mock && state.proDemoActive) state.proDemoActive = false;
    return Boolean(snap && snap.is_mock && !state.proDemoActive && (state.mockModeInFlight > 0 || snap.explicit_mock === false));
  }
  function maskStandbySnapshot(snap) {
    if (!snap || typeof snap !== "object") return snap;
    const mp = snap.multi_pad && typeof snap.multi_pad === "object" ? { ...snap.multi_pad, connected_count: 0, bt_bandwidth_warning: false,
      slots: Array.isArray(snap.multi_pad.slots) ? snap.multi_pad.slots.map((s) => (s && typeof s === "object" ? { ...s, connected: false, battery_percent: 0, battery_status: "unknown", connection_mode: "none" } : s)) : [],
    } : snap.multi_pad;
    const hl = snap.health_lab && typeof snap.health_lab === "object" ? { ...snap.health_lab, imu_calibrated: false, imu_calibration: { ...(snap.health_lab.imu_calibration || {}), available: false } } : snap.health_lab;
    return { ...snap, connected: false, is_mock: false, input: {}, output: { ...(snap.output || {}), tx_count: 0, last_wire_hex: "" }, multi_pad: mp, health_lab: hl };
  }
  window.DSB = window.DSB || {}; window.DSB.isProStandbyNoHw = isProStandbyNoHw; window.DSB.maskStandbySnapshot = maskStandbySnapshot;
  function resolveInitialMode() {
    try { const qs = new URLSearchParams(window.location.search || "").get("mode"); if (VALID_MODES.has(qs)) return qs; } catch (_e) {}
    try { const h = String(window.location.hash || "").trim().toLowerCase(); if (h === "#pro") return "pro"; if (h === "#simple") return "simple"; } catch (_e) {}
    try { const sv = window.localStorage.getItem(LS_MODE_KEY); if (VALID_MODES.has(sv)) return sv; } catch (_e) {}
    return "simple";
  }
  const resolveThemeFromPref = (pref) => (pref === "auto" ? (osLightMq && osLightMq.matches ? "light" : "dark") : (pref === "light" ? "light" : "dark"));
  function resolveInitialThemePref() { try { const sv = window.localStorage.getItem(LS_THEME_KEY); if (VALID_THEMES.has(sv)) return sv; } catch (_e) {} return "dark"; }
  const applyDocAttrs = () => { document.documentElement.setAttribute("data-ui-mode", state.mode); document.documentElement.setAttribute("data-theme-pref", state.themePref); document.documentElement.setAttribute("data-theme", state.theme); };
  state.mode = resolveInitialMode(); state.themePref = resolveInitialThemePref(); state.theme = resolveThemeFromPref(state.themePref); applyDocAttrs();
  const api = () => window.DSB_API || window.DSB;
  const notify = (msg, kind = "info", opts = null) => { const a = api(); if (a && typeof a.showAlert === "function") a.showAlert(msg, kind, opts); };
  const clamp = (v, lo, hi, fb = 0) => (v === null || v === undefined || v === "" || typeof v === "boolean" || !Number.isFinite(Number(v)) ? fb : Math.max(lo, Math.min(hi, Math.round(Number(v)))));
  const rgbToHex = (rgb) => "#" + (Array.isArray(rgb) && rgb.length >= 3 ? rgb : [0, 112, 243]).slice(0, 3).map((c) => clamp(c, 0, 255, 0).toString(16).padStart(2, "0")).join("");
  const isSafeHttps = (u) => { try { return typeof u === "string" && new URL(u.trim()).protocol === "https:"; } catch (_e) { return false; } };
  function el(tag, props = {}, kids = []) {
    const n = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") n.className = v; else if (k === "textContent") n.textContent = v;
      else if (k === "checked" || k === "disabled" || k === "hidden") n[k] = Boolean(v); else if (k === "value") n.value = String(v);
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") n.setAttribute(k, String(v));
    }); kids.forEach((c) => { if (c !== null && c !== undefined) n.append(c); }); return n;
  }
  function svgEl(tag, attrs = {}, kids = []) {
    const n = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => { if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") n.setAttribute(k, String(v)); });
    kids.forEach((c) => { if (c) n.append(c); }); return n;
  }
  async function copyText(text, label) {
    try { if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") { await navigator.clipboard.writeText(text); notify(`${label}: скопировано в буфер обмена.`); return; } } catch (_e) {}
    notify(`${label}: ${text}`);
  }
  function buildLiveDualSenseSvg() {
    if (window.DSB_SVG && typeof window.DSB_SVG.buildSimpleDualSenseSvg === "function") return window.DSB_SVG.buildSimpleDualSenseSvg();
    return svgEl("svg", { id: "easy-ds-svg", class: "disconnected", viewBox: "0 0 440 264", role: "img", "aria-label": "Интерактивная схема DualSense" }, [
      svgEl("rect", { id: "easy-svg-l2-fill", x: 70, y: 11, width: 0, height: 15, rx: 5, fill: "#38bdf8" }), svgEl("rect", { id: "easy-svg-r2-fill", x: 294, y: 11, width: 0, height: 15, rx: 5, fill: "#fb7185" }),
      svgEl("path", { id: "easy-svg-lb-l", d: "M148,57 L154,123", stroke: "#0070f3", "stroke-width": 4.4 }), svgEl("path", { id: "easy-svg-lb-r", d: "M292,57 L286,123", stroke: "#0070f3", "stroke-width": 4.4 }),
      svgEl("circle", { id: "easy-svg-ls-dot", cx: 155, cy: 160, r: 9.5, fill: "#38bdf8" }), svgEl("circle", { id: "easy-svg-rs-dot", cx: 285, cy: 160, r: 9.5, fill: "#38bdf8" }), ]);
  }
  function setMode(nextMode, persist = true) {
    if (!VALID_MODES.has(nextMode)) return; state.mode = nextMode; applyDocAttrs();
    if (persist) { try { window.localStorage.setItem(LS_MODE_KEY, nextMode); } catch (_e) { /* ignore */ } }
    window.DSB.setAttr($("easy-mode-simple"), "aria-pressed", String(nextMode === "simple"));
    window.DSB.setAttr($("easy-mode-pro"), "aria-pressed", String(nextMode === "pro"));
    const cPill = $("easy-conflict-pill");
    if (cPill) { cPill.classList.toggle("hidden", nextMode !== "simple"); if (nextMode !== "simple") closeEasyDrawer("easy-conflict-drawer", "easy-conflict-pill", false); }
    const hBtn = $("easy-btn-help"), pBtn = $("pro-btn-help"), hd = $("easy-help-drawer"), helpOpen = Boolean(hd && !hd.classList.contains("hidden"));
    if (hBtn) { hBtn.classList.toggle("hidden", nextMode !== "simple"); hBtn.setAttribute("aria-expanded", String(nextMode === "simple" && helpOpen)); }
    if (pBtn) { pBtn.classList.toggle("hidden", nextMode === "simple"); pBtn.setAttribute("aria-expanded", String(nextMode !== "simple" && helpOpen)); }
    if (nextMode !== "simple") { clearGpFocus(); stopStatusPoll(); }
    else { startStatusPoll(); if (!state.loadedEasyOnce) refreshEasyAll(); else refreshEasyStatus(); }
    window.dispatchEvent(new CustomEvent("dsb:ui-mode-change", { detail: { mode: nextMode } }));
  }
  function setTheme(nextPref, persist = true) {
    if (!VALID_THEMES.has(nextPref)) return; state.themePref = nextPref;
    state.theme = resolveThemeFromPref(nextPref); applyDocAttrs();
    if (persist) { try { window.localStorage.setItem(LS_THEME_KEY, nextPref); } catch (_e) { /* ignore */ } }
    const btn = $("easy-theme-toggle");
    if (btn) { btn.textContent = nextPref === "auto" ? "🌓" : (state.theme === "dark" ? "🌙" : "☀️");
      btn.setAttribute("aria-pressed", String(state.theme === "light"));
      const rawAria = nextPref === "auto" ? "Тема: Авто (ОС) — нажмите для переключения" : (state.theme === "dark" ? "Переключить на светлую тему" : "Переключить на тёмную тему");
      if (window.DSB && typeof window.DSB.setAttr === "function") window.DSB.setAttr(btn, "aria-label", rawAria); else btn.setAttribute("aria-label", rawAria);
    }
    window.dispatchEvent(new CustomEvent("dsb:theme-change", { detail: { theme: state.theme, pref: state.themePref } }));
  }
  function attachProTabTooltips() {
    const wsPill = $("pill-ws"); if (wsPill) wsPill.setAttribute("title", "Локальная связь браузера с программой DS5SenseLink (не геймпад)");
    Object.entries(PRO_TAB_TOOLTIPS).forEach(([id, tip]) => { const b = $(id); if (b) b.setAttribute("title", tip); });
  }
  function syncProStandbyBtn(snap) {
    const btn = $("pro-btn-enable-mock"), exitBar = $("pro-mock-exit-bar");
    const standby = isProStandbyNoHw(snap); if (btn) btn.classList.toggle("hidden", !standby);
    if (exitBar) exitBar.classList.toggle("hidden", !(snap && snap.is_mock && !standby));
  }
  async function setMockModeUnified(enabled, source) {
    const on = Boolean(enabled), a = api();
    const getSnap = () => (a && typeof a.getLastSnapshot === "function" ? a.getLastSnapshot() : null);
    const prevDemo = state.demoActive, prevProDemo = state.proDemoActive;
    const cur = getSnap();
    const prevExplicitMock = cur && cur.is_mock && typeof cur.explicit_mock === "boolean" ? cur.explicit_mock : prevProDemo;
    const prevSnap = cur;
    state.demoActive = on && source === "simple"; state.proDemoActive = on;
    let optSnap = cur, finalSnap = cur;
    if (cur && cur.is_mock) {
      let nextMp = cur.multi_pad;
      if (on && nextMp && nextMp.connected_count === 0 && Array.isArray(nextMp.slots) && nextMp.slots[0]) {
        nextMp = { ...nextMp, connected_count: 1, slots: nextMp.slots.map((s, i) => (i === 0 && s ? { ...s, connected: true } : s)) };
      }
      optSnap = { ...cur, explicit_mock: on, multi_pad: nextMp }; finalSnap = optSnap;
      if (window.DSB) window.DSB.lastSnapshot = optSnap;
    }
    renderHeroFromSnapshot(optSnap || { connected: false, is_mock: state.isMock, input: {}, output: {}, arbitration: {} });
    if (window.DSB && typeof window.DSB.rerenderProSnapshot === "function") window.DSB.rerenderProSnapshot();
    let ok = true;
    if (a && typeof a.apiJson === "function") { state.mockModeInFlight += 1;
      try { const res = await a.apiJson("/api/mock/mode", "POST", { enabled: on });
        if (res && res.snapshot) { finalSnap = res.snapshot; if (window.DSB && typeof window.DSB.renderSnapshot === "function") window.DSB.renderSnapshot(res.snapshot); }
        else { const s = (window.DSB && window.DSB.lastSnapshot) || getSnap(); if (s && s.is_mock) { finalSnap = { ...s, explicit_mock: res && typeof res.explicit_mock === "boolean" ? res.explicit_mock : on }; if (window.DSB) window.DSB.lastSnapshot = finalSnap; } }
      } catch (err) { ok = false; state.demoActive = prevDemo; state.proDemoActive = prevProDemo;
        const s = getSnap();
        finalSnap = prevSnap && prevSnap.is_mock ? { ...prevSnap, explicit_mock: prevExplicitMock } : (s && s.is_mock ? { ...s, explicit_mock: prevExplicitMock } : s);
        if (finalSnap && window.DSB) window.DSB.lastSnapshot = finalSnap;
        notify(errMsg(err), "error");
      } finally { state.mockModeInFlight = Math.max(0, state.mockModeInFlight - 1); const s = finalSnap || (window.DSB && window.DSB.lastSnapshot) || getSnap(); if (s) renderHeroFromSnapshot(s); if (window.DSB && typeof window.DSB.rerenderProSnapshot === "function") window.DSB.rerenderProSnapshot(); if (state.mode === "simple") refreshEasyStatus(); }
    } else if (window.DSB && typeof window.DSB.rerenderProSnapshot === "function") window.DSB.rerenderProSnapshot();
    return ok;
  }
  function mountProStandbyControl() {
    const banner = $("hw-disconnect-banner");
    if (banner && !$("pro-btn-enable-mock")) {
      const btn = el("button", { id: "pro-btn-enable-mock", type: "button", className: "btn btn-secondary btn-xs pro-standby-demo-btn hidden", textContent: "🧪 Включить Mock-симулятор" });
      btn.addEventListener("click", safeBtn(btn, async () => { if (!(await setMockModeUnified(true, "pro"))) return false; btn.classList.add("hidden"); notify("Включён Mock-симулятор для Pro-режима (без физического DualSense)."); }));
      banner.append(btn);
    }
    const overview = $("tab-overview");
    if (overview && !$("pro-mock-exit-bar")) {
      const btnExit = el("button", { id: "btn-pro-mock-exit", type: "button", className: "btn btn-secondary btn-xs", textContent: "Выйти из Mock-симулятора" });
      btnExit.addEventListener("click", safeBtn(btnExit, async () => { if (!(await setMockModeUnified(false, "pro"))) return false; notify("Mock-симулятор выключен — ожидание физического DualSense."); }));
      overview.prepend(el("div", { id: "pro-mock-exit-bar", className: "mb-1 hidden", role: "status" }, [el("strong", { textContent: "🧪 Активен Mock-симулятор (без физического DualSense)" }), btnExit]));
    }
  }
  function closeEasyDrawer(drawerId, btnId, restoreFocus = false) {
    const dr = $(drawerId), btn = $(btnId); if (dr) dr.classList.add("hidden");
    if (btn) { btn.setAttribute("aria-expanded", "false"); if (restoreFocus && !btn.classList.contains("hidden") && typeof btn.focus === "function") btn.focus(); }
  }
  function toggleExclusiveDrawer(openId, openBtnId, otherId, otherBtnId) {
    const dr = $(openId), btn = $(openBtnId); if (!dr) return;
    const willOpen = dr.classList.contains("hidden"); if (willOpen) closeEasyDrawer(otherId, otherBtnId, false);
    dr.classList.toggle("hidden", !willOpen); if (btn) btn.setAttribute("aria-expanded", String(willOpen));
  }
  function mountTopbarControls() {
    const topbar = document.querySelector(".topbar"); if (!topbar || $("easy-topbar-controls")) return;
    const btnSimple = el("button", { id: "easy-mode-simple", type: "button", className: "easy-seg-btn", "aria-pressed": String(state.mode === "simple"), title: "Простой режим: автоподстройка под игры и моды в 1 клик", textContent: "⚡ Простой" });
    const btnPro = el("button", { id: "easy-mode-pro", type: "button", className: "easy-seg-btn", "aria-pressed": String(state.mode === "pro"), title: "Расширенный режим: графики курков, эквалайзер, телеметрия и диагностика", textContent: "🛠️ Pro" });
    const btnTheme = el("button", { id: "easy-theme-toggle", type: "button", className: "easy-icon-btn", "aria-pressed": String(state.theme === "light"), title: "Переключить тему (Shift+клик — Авто по системе)", "aria-label": state.theme === "dark" ? "Переключить на светлую тему" : "Переключить на тёмную тему", textContent: state.themePref === "auto" ? "🌓" : (state.theme === "dark" ? "🌙" : "☀️") });
    const btnHelp = el("button", { id: "easy-btn-help", type: "button", className: `easy-icon-btn${state.mode !== "simple" ? " hidden" : ""}`, "aria-expanded": "false", "aria-controls": "easy-help-drawer", "aria-keyshortcuts": "?", title: "Простая справка и горячие клавиши (?)", textContent: "❓ Помощь" });
    const btnProHelp = el("button", { id: "pro-btn-help", type: "button", className: `easy-icon-btn${state.mode === "simple" ? " hidden" : ""}`, "aria-expanded": "false", "aria-controls": "easy-help-drawer", "aria-keyshortcuts": "?", title: "Справка и горячие клавиши (?)", textContent: "❓ Справка" });
    const conflictPill = el("button", { id: "easy-conflict-pill", type: "button", className: `pill pill-ok easy-conflict-btn${state.mode !== "simple" ? " hidden" : ""}`, "aria-expanded": "false", "aria-controls": "easy-conflict-drawer", textContent: "ПК готов ✓" });
    btnSimple.addEventListener("click", () => setMode("simple", true)); btnPro.addEventListener("click", () => setMode("pro", true));
    btnTheme.addEventListener("click", (evt) => setTheme(evt && evt.shiftKey ? "auto" : (state.theme === "dark" ? "light" : "dark"), true));
    btnHelp.addEventListener("click", () => toggleExclusiveDrawer("easy-help-drawer", "easy-btn-help", "easy-conflict-drawer", "easy-conflict-pill"));
    btnProHelp.addEventListener("click", () => toggleExclusiveDrawer("easy-help-drawer", "pro-btn-help", "easy-conflict-drawer", "easy-conflict-pill"));
    conflictPill.addEventListener("click", () => toggleExclusiveDrawer("easy-conflict-drawer", "easy-conflict-pill", "easy-help-drawer", "easy-btn-help"));
    topbar.append(el("div", { id: "easy-topbar-controls", className: "easy-topbar-controls" }, [el("div", { className: "easy-seg-group", role: "group", "aria-label": "Режим интерфейса" }, [btnSimple, btnPro]), btnTheme, btnHelp, btnProHelp, conflictPill]));
  }
  function normalizeConflicts(raw) {
    if (Array.isArray(raw)) { const cnt = raw.filter((c) => c && c.level && c.level !== "ok" && c.level !== "info").length; return { status: cnt > 0 ? "warn" : "ok", count: cnt, items: raw, hints: [] }; }
    if (raw && typeof raw === "object") { const items = Array.isArray(raw.items) ? raw.items : [], hints = Array.isArray(raw.hints) ? raw.hints : [], cntVal = finiteNum(raw.count, NaN), count = Number.isFinite(cntVal) ? cntVal : items.length; return { status: String(raw.status || (count > 0 ? "warn" : "ok")), count, items, hints }; }
    return { status: "ok", count: 0, items: [], hints: [] };
  }
  function renderHeroInlineBanners() {
    const c = state.conflicts || { items: [], hints: [] }, tr = (x) => (window.DSB_RU && typeof window.DSB_RU.translateConflict === "function" ? window.DSB_RU.translateConflict(x) : x);
    const mkRecheck = () => { const b = el("button", { type: "button", className: "btn btn-ghost btn-xs", textContent: "↻ Перепроверить" }); b.addEventListener("click", safeBtn(b, () => refreshEasyStatus(true))); return b; };
    const mkCard = (rawIt, acts) => {
      const it = tr(rawIt), lvl = String(it.level || "info").toLowerCase();
      return el("div", { className: "list-item", "data-conflict-code": it.code }, [
        el("div", { className: "list-item-head" }, [el("strong", { textContent: it.title || it.code }), el("span", { className: `badge ${lvl === "warn" ? "badge-warn" : "badge-info"}`, textContent: CONFLICT_LEVEL_RU[lvl] || "ИНФО" })]),
        el("p", { textContent: it.summary || "" }), it.recommendation ? el("p", { className: "warn-note", textContent: it.recommendation }) : null, el("div", { className: "btn-row wrap" }, acts)]);
    };
    const wHost = $("easy-waiting-alerts"), usbHost = $("easy-usb-bt-banner");
    if (wHost) {
      wHost.replaceChildren();
      const wc = new Set(["HID_OPEN_BLOCKED", "COMPETING_HID_APPS", "HIDHIDE_ACTIVE_HINT"]), wi = [...(c.items || []), ...(c.hints || [])].filter((x) => x && wc.has(x.code));
      wHost.classList.toggle("hidden", !wi.length); wi.forEach((rawIt) => wHost.append(mkCard(rawIt, [mkRecheck()])));
    }
    if (usbHost) {
      usbHost.replaceChildren();
      const usbIt = (c.items || []).find((x) => x && x.code === "USB_AFTER_BT_AUDIO_LOCKED");
      usbHost.classList.toggle("hidden", !usbIt);
      if (usbIt) { const acts = [], btn = window.DSB_WIDGETS && typeof window.DSB_WIDGETS.buildDoctorActionButton === "function" ? window.DSB_WIDGETS.buildDoctorActionButton(tr(usbIt), () => refreshEasyStatus(true)) : null; if (btn) acts.push(btn); acts.push(mkRecheck()); usbHost.append(mkCard(usbIt, acts)); }
    }
  }
  function renderConflicts() {
    const pill = $("easy-conflict-pill"), list = $("easy-conflict-list"), c = state.conflicts;
    renderHeroInlineBanners();
    if (pill) {
      const bad = c.count > 0; window.DSB.setText(pill, bad ? `⚠ Внимание (${c.count})` : "ПК готов ✓");
      window.DSB.setClass(pill, `pill ${bad ? (c.status === "error" ? "pill-error" : "pill-warn") : "pill-ok"} easy-conflict-btn${state.mode !== "simple" ? " hidden" : ""}`);
    }
    if (!list) return; list.replaceChildren();
    if (!c.items.length) { list.append(el("p", { className: "hint", textContent: "Конфликтов не обнаружено — звук Windows, Steam Input и USB/BT работают штатно." })); return; }
    c.items.forEach((rawIt) => {
      const it = window.DSB_RU && typeof window.DSB_RU.translateConflict === "function" ? window.DSB_RU.translateConflict(rawIt) : rawIt;
      const rawLvl = String(it.level || "warn").toLowerCase(), lvl = rawLvl === "error" ? "badge-error" : rawLvl === "warn" ? "badge-warn" : "badge-info";
      const acts = [], uri = String(it.action_uri || ""), sUri = /^steam:\/\/nav\/games\/details\/\d{1,10}$/.test(uri) ? uri : (it.steam_app_id && /^\d{1,10}$/.test(String(it.steam_app_id)) ? `steam://nav/games/details/${it.steam_app_id}` : "");
      if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.buildDoctorActionButton === "function") { const gb = window.DSB_WIDGETS.buildDoctorActionButton(it, () => refreshEasyStatus(true)); if (gb) acts.push(gb); }
      if (it.code === "DS5_DONGLE_READINESS") acts.push(el("a", { className: "btn btn-secondary btn-xs link-btn", href: DONGLE_WEB_CONFIG_URL, target: "_blank", rel: "noopener noreferrer", "aria-label": "Веб-настройка DS5Dongle (откроется в новой вкладке)", textContent: "Веб-настройка DS5Dongle ↗" }));
      if (uri === "ms-settings:sound" || it.code === "AUDIO_DEFAULT_HIJACK") { const b = el("button", { type: "button", className: "btn btn-ghost btn-xs", textContent: "Скопировать ms-settings:sound" }); b.addEventListener("click", () => copyText("ms-settings:sound", "Параметры звука Windows")); acts.push(b); }
      else if (sUri) { const b = el("button", { type: "button", className: "btn btn-ghost btn-xs", textContent: "Скопировать steam:// ссылку" }); b.addEventListener("click", () => copyText(sUri, "Свойства игры Steam")); acts.push(b); }
      list.append(el("div", { className: "list-item" }, [
        el("div", { className: "list-item-head" }, [el("strong", { textContent: it.title || it.code || "Предупреждение" }), el("span", { className: `badge ${lvl}`, textContent: CONFLICT_LEVEL_RU[rawLvl] || "ВНИМАНИЕ" })]),
        el("p", { textContent: it.summary || "" }), it.recommendation ? el("p", { className: "warn-note", textContent: it.recommendation }) : null, acts.length ? el("div", { className: "btn-row wrap" }, acts) : null, ]));
    });
  }
  function renderDongleCard() {
    const d = state.dongle || { connection_kind: "none" }, kind = DONGLE_META[d.connection_kind] ? d.connection_kind : "none";
    if (state.prevDongleKind === "pico_bootsel" && kind === "none") state.postFlashReassure = true; else if (kind === "usb_or_dongle" || kind === "bluetooth") state.postFlashReassure = false; state.prevDongleKind = kind;
    const nonBootsel = kind === "none" && Boolean(d.pico_usb_detected) && !d.pico_bootsel_detected, showUf2 = kind === "pico_bootsel" || Boolean(d.pico_bootsel_detected), uf2Name = d.uf2_filename || "ds5-bridge-v0.8.0.uf2";
    const tel = d.telemetry || (window.DSB.lastSnapshot && window.DSB.lastSnapshot.ds5_dongle);
    let [bTxt, bCls, baseDesc] = nonBootsel ? ["Pico 2 W (не BOOTSEL)", "badge badge-warn", "Обнаружена Raspberry Pi Pico 2 W по USB, но не в режиме прошивки BOOTSEL. Отключите плату, зажмите кнопку BOOTSEL и подключите снова до появления диска RP2350 / RPI-RP2."] : DONGLE_META[kind];
    if (tel && tel.detected) {
      const rssiVal = finiteNum(tel.rssi_dbm, NaN); bTxt = `DS5Dongle${tel.firmware_version ? ` v${tel.firmware_version}` : ""}${Number.isFinite(rssiVal) ? ` · ${rssiVal} dBm` : ""}`;
      bCls = (tel.warnings && tel.warnings.length) ? "badge badge-warn" : "badge badge-ok";
      if (Array.isArray(tel.warnings) && tel.warnings.length) baseDesc = `${baseDesc} ⚠ ${tel.warnings.map((w) => (window.DSB_RU && typeof window.DSB_RU.translateDongleWarning === "function" ? window.DSB_RU.translateDongleWarning(w) : w)).join(" ")}`;
    } else if (state.postFlashReassure && kind === "none") { bTxt = "Pico 2 W перезагрузилась ✓"; bCls = "badge badge-info"; baseDesc = "Это нормально после копирования прошивки! Зажмите PS + Create/Share на DualSense до мигания, затем нажмите кнопку на Pico 2 W."; }
    const descTxt = showUf2 && kind !== "pico_bootsel" ? `${baseDesc} Также обнаружена Raspberry Pi Pico 2 W в режиме BOOTSEL (RPI-RP2 / RP2350) — скопируйте ${uf2Name} вручную.` : baseDesc;
    const cardEl = $("easy-dongle-card"), shouldAutoOpen = Boolean(showUf2 || nonBootsel || (tel && tel.detected) || state.postFlashReassure);
    if (cardEl) { window.DSB.setAttr(cardEl, "data-dongle-state", nonBootsel ? "pico_non_bootsel" : kind); if (cardEl.tagName === "DETAILS" && state.lastDongleAutoOpen !== shouldAutoOpen) { state.lastDongleAutoOpen = shouldAutoOpen; cardEl.open = shouldAutoOpen; } }
    window.DSB.setText($("easy-dongle-badge"), bTxt); window.DSB.setClass($("easy-dongle-badge"), bCls); window.DSB.setText($("easy-dongle-desc"), descTxt); window.DSB.setText($("easy-dongle-checked"), state.dongleCheckedAt);
    const linkEl = $("easy-dongle-link"); if (linkEl) window.DSB.setAttr(linkEl, "href", isSafeHttps(d.uf2_url) ? d.uf2_url.trim() : UF2_DEFAULT_URL);
    const shaEl = $("easy-dongle-sha"); if (shaEl) { shaEl.classList.toggle("hidden", !showUf2); if (showUf2) shaEl.textContent = d.uf2_sha256 ? `${uf2Name} · SHA-256: ${d.uf2_sha256}` : `Проверьте контрольную сумму файла ${uf2Name} перед копированием на RPI-RP2 / RP2350.`; }
  }
  function togglePrimaryBtn(node, isPrimary) { if (!node || !node.classList) return; node.classList.toggle("btn-primary", Boolean(isPrimary)); node.classList.toggle("btn-secondary", !isPrimary); }
  function updateCouchUi() {
    const btn = $("easy-btn-couch"), cCh = $("easy-chk-couch-chords"), cNv = $("easy-chk-couch-nav"), active = state.chordsEnabled || state.couchNavEnabled;
    if (btn) { window.DSB.setText(btn, active ? "🛋️ Управление с дивана (вкл)" : "🛋️ Управление с дивана (выкл)"); togglePrimaryBtn(btn, active); }
    if (cCh && cCh.checked !== state.chordsEnabled) cCh.checked = state.chordsEnabled;
    if (cNv && cNv.checked !== state.couchNavEnabled) cNv.checked = state.couchNavEnabled; if (!state.couchNavEnabled) clearGpFocus();
  }
  function updatePresetUi() {
    window.DSB.setText($("easy-active-preset-badge"), `Режим: ${PRESET_LBL[state.preset] || state.preset}`);
    FEEL_TILES.forEach(([id]) => window.DSB.setAttr($(`easy-tile-${id}`), "aria-pressed", String(state.preset === id)));
    [["easy-slider-triggers", "easy-val-triggers", state.triggerStrength], ["easy-slider-haptics", "easy-val-haptics", state.hapticsStrength]].forEach(([sid, lid, val]) => {
      const s = $(sid); if (s && document.activeElement !== s) { s.value = String(val); if (window.DSB && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(s); }
      window.DSB.setText($(lid), `${val}%`);
    });
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.updateFeelSparklines === "function") window.DSB_WIDGETS.updateFeelSparklines(state.triggerStrength);
    const ca = $("easy-chk-auto-adjust"); if (ca && document.activeElement !== ca) ca.checked = state.autoAdjust;
    const cs = $("easy-chk-autostart"); if (cs && document.activeElement !== cs) cs.checked = state.autostart;
    const notice = $("easy-preset-notice"), nTxt = $("easy-preset-notice-text");
    if (notice && nTxt) {
      const msg = state.customProOverride ? "Активны ручные настройки из Pro Lab" : (state.restoredPreset && state.restoredPreset !== "auto" && state.preset === state.restoredPreset ? `Восстановлен режим: ${PRESET_LBL[state.restoredPreset] || state.restoredPreset}` : "");
      notice.classList.toggle("hidden", !msg); if (msg) window.DSB.setText(nTxt, msg);
    }
    const ah = $("easy-autostart-hint"), am = state.autostartMeta;
    if (ah && am) {
      const aKey = am.disabled_in_task_manager ? "tm_off" : (am.stale_path ? "stale" : "ok");
      if (aKey !== state.lastAutoHintKey) {
        state.lastAutoHintKey = aKey;
        if (aKey === "tm_off") {
          const fixAutoBtn = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: "🚀 Открыть автозагрузку Windows" });
          fixAutoBtn.addEventListener("click", safeBtn(fixAutoBtn, async () => { const res = await api().apiJson("/api/doctor/action", "POST", { action: "open_windows_startup" }); notify((res && res.message_ru) || "Открыт раздел автозагрузки Windows."); }));
          ah.replaceChildren(document.createTextNode("⚠ Отключён в Диспетчере задач Windows "), fixAutoBtn);
        } else window.DSB.setText(ah, aKey === "stale" ? "⚠ Путь в автозапуске устарел — переключите галочку для обновления" : "Тихо запускается в трее вместе с ПК");
      }
    }
    const r2Notice = $("easy-r2-deferred-notice"); if (r2Notice) r2Notice.classList.toggle("hidden", !state.r2Deferred);
    PLAYGROUND_BTNS.forEach(([sens]) => { const pb = $(`easy-pg-${sens}`); if (pb && sens !== "stop") window.DSB.setAttr(pb, "aria-pressed", String(state.playgroundActive === sens)); });
  }
  function applyEasyConfig(cfg, fromPoll = false) {
    if (!cfg || typeof cfg !== "object") return; if (fromPoll && (state.trigSliderTimer || state.hapSliderTimer || state.presetPostInFlight)) return;
    if (typeof cfg.preset === "string" && PRESET_LBL[cfg.preset]) state.preset = cfg.preset;
    const tVal = cfg.trigger_strength !== undefined ? cfg.trigger_strength : cfg.trigger_strength_pct, hVal = cfg.haptics_strength !== undefined ? cfg.haptics_strength : cfg.haptics_strength_pct;
    if (tVal !== undefined) state.triggerStrength = clamp(tVal, 0, 100, state.triggerStrength);
    if (hVal !== undefined) state.hapticsStrength = clamp(hVal, 0, 100, state.hapticsStrength);
    if (typeof cfg.auto_profile_enabled === "boolean") state.autoAdjust = cfg.auto_profile_enabled;
    else if (typeof cfg.auto_adjust === "boolean") state.autoAdjust = cfg.auto_adjust;
    else if (typeof cfg.auto_adapt === "boolean") state.autoAdjust = cfg.auto_adapt;
    if (typeof cfg.chords_enabled === "boolean") state.chordsEnabled = cfg.chords_enabled;
    if (typeof cfg.custom_pro_override === "boolean") state.customProOverride = cfg.custom_pro_override;
    if (typeof cfg.restored_preset === "string") state.restoredPreset = cfg.restored_preset;
    if (typeof cfg.r2_deferred === "boolean") state.r2Deferred = cfg.r2_deferred;
    if ("playground_active" in cfg) state.playgroundActive = cfg.playground_active || null; updatePresetUi(); updateCouchUi();
  }
  async function postEasyPreset(patch) {
    const gen = ++state.presetEditGen; state.presetPostInFlight = (state.presetPostInFlight || 0) + 1;
    try { const res = await api().apiJson("/api/easy/preset", "POST", patch); if (state.presetEditGen !== gen) return; const next = (res && res.easy) || res; if (next && typeof next === "object" && !state.trigSliderTimer && !state.hapSliderTimer) applyEasyConfig(next); }
    catch (err) { if (state.presetEditGen === gen) notify(errMsg(err), "error"); }
    finally { state.presetPostInFlight = Math.max(0, (state.presetPostInFlight || 1) - 1); }
  }
  function formatStop(tf, side) {
    const s = tf && typeof tf === "object" ? tf[side] : null;
    if (!s || typeof s !== "object" || !Number.isFinite(finiteNum(s.stop_location, NaN))) return "Свободен";
    const st = String(s.motor_status || "idle"); return STOP_STATUS_RU[st] || st;
  }
  function renderHeroFromSnapshot(snap) {
    if (!snap) return;
    const inp = snap.input || {}, out = snap.output || {}, arb = snap.arbitration || {};
    const connected = snap.connected !== false; state.connected = connected; state.isMock = Boolean(snap.is_mock);
    const realConnected = connected && !state.isMock; if (realConnected) state.demoActive = false;
    else if (state.isMock && !state.mockModeInFlight && typeof snap.explicit_mock === "boolean") state.demoActive = snap.explicit_mock;
    if (state.mode !== "simple") return;
    const showLive = realConnected || state.demoActive;
    const wBox = $("easy-waiting-box"); if (wBox) wBox.classList.toggle("hidden", showLive);
    const dBar = $("easy-demo-bar"); if (dBar) dBar.classList.toggle("hidden", !state.demoActive);
    const svg = $("easy-ds-svg"); if (svg) svg.classList.toggle("disconnected", !showLive);
    const useDemo = state.demoActive && !realConnected;
    const l2 = !showLive ? 0 : useDemo ? state.demoL2 : clamp(inp.l2, 0, 255, 0);
    const r2 = !showLive ? 0 : useDemo ? state.demoR2 : clamp(inp.r2, 0, 255, 0);
    const effInp = !showLive ? {} : useDemo ? { ...inp, l2, r2, buttons_0: state.demoButtons0 | (inp.buttons_0 || 0), buttons_1: state.demoButtons1 | (inp.buttons_1 || 0) } : inp;
    if (window.DSB_SVG && typeof window.DSB_SVG.updateDualSenseSvg === "function") {
      window.DSB_SVG.updateDualSenseSvg("easy-svg", effInp, showLive ? out : {}, showLive);
    } else { window.DSB.setAttr($("easy-svg-l2-fill"), "width", Math.round((l2 / 255) * 76));
      window.DSB.setAttr($("easy-svg-r2-fill"), "width", Math.round((r2 / 255) * 76));
      const hex = !showLive ? "#0070f3" : rgbToHex(out.lightbar_rgb);
      window.DSB.setAttr($("easy-svg-lb-l"), "stroke", hex); window.DSB.setAttr($("easy-svg-lb-r"), "stroke", hex);
    }
    const l2Bar = $("easy-l2-bar"), r2Bar = $("easy-r2-bar"); if (l2Bar) l2Bar.value = l2; if (r2Bar) r2Bar.value = r2;
    window.DSB.setText($("easy-l2-pct"), `${Math.round((l2 / 255) * 100)}%`);
    window.DSB.setText($("easy-r2-pct"), `${Math.round((r2 / 255) * 100)}%`);
    const tf = !showLive ? null : useDemo
      ? { left: { stop_location: Math.round((l2 / 255) * 9), motor_status: l2 > 20 ? "resisting" : "idle" }, right: { stop_location: Math.round((r2 / 255) * 9), motor_status: r2 > 40 ? "weapon_wall" : "idle" } }
      : snap.trigger_feedback;
    window.DSB.setText($("easy-l2-stop"), formatStop(tf, "left")); window.DSB.setText($("easy-r2-stop"), formatStop(tf, "right"));
    const cm = String(arb.connection_mode || (snap.device && snap.device.connection_mode) || "none").toLowerCase();
    const [cTxt, cCls] = !showLive ? ["Ожидание геймпада", "badge badge-warn"]
      : state.demoActive ? ["Демо-режим (без геймпада)", "badge badge-accent"]
        : cm === "usb" ? ["USB-C / DS5Dongle", "badge badge-ok"]
          : cm === "bluetooth" ? ["Bluetooth", "badge badge-accent"] : ["Подключён", "badge badge-ok"];
    window.DSB.setText($("easy-live-conn-badge"), cTxt); window.DSB.setClass($("easy-live-conn-badge"), cCls);
    const bp = finiteNum(inp.battery_percent !== undefined ? inp.battery_percent : snap.battery_percent, NaN);
    const bSt = String(inp.battery_status || snap.battery_status || "").toLowerCase();
    const bEl = $("easy-live-battery-badge");
    if (bEl) {
      const clampedBp = Number.isFinite(bp) ? Math.max(0, Math.min(100, Math.round(bp))) : NaN;
      let bTxt = "🔋 —", bCls = "badge badge-info";
      if (realConnected) {
        if (bSt === "error") { bTxt = "🔋 ошибка"; bCls = "badge badge-error"; }
        else if (bSt !== "unknown" && Number.isFinite(clampedBp)) {
          bTxt = snap.dock_sleep_active ? `🔋 ${clampedBp}% · Док-сон`
            : bSt === "full" ? `🔋 ${clampedBp}% · полная` : `🔋 ${clampedBp}%${bSt === "charging" ? " ⚡" : ""}`;
          bCls = clampedBp <= 15 && bSt !== "charging" ? "badge badge-warn" : "badge badge-info";
        }
      }
      window.DSB.setText(bEl, bTxt); window.DSB.setClass(bEl, bCls);
    }
    state.manualPause = Boolean(snap.manual_pause || arb.manual_pause || (snap.easy && snap.easy.manual_pause));
    const pauseBtn = $("easy-btn-pause");
    if (pauseBtn) { window.DSB.setAttr(pauseBtn, "aria-pressed", String(state.manualPause)); window.DSB.setText(pauseBtn, state.manualPause ? "▶ Продолжить" : "⏸ Пауза моста"); togglePrimaryBtn(pauseBtn, state.manualPause); }
    const lhRun = Boolean(snap.audio && snap.audio.live_haptics && snap.audio.live_haptics.running); state.liveHapRunning = lhRun;
    const lhBtn = $("easy-btn-live-haptics");
    if (lhBtn) { window.DSB.setAttr(lhBtn, "aria-pressed", String(lhRun)); window.DSB.setText(lhBtn, lhRun ? "🎵 Живая хаптика: Вкл" : "🎵 Живая хаптика: Выкл"); togglePrimaryBtn(lhBtn, lhRun); }
    const revEl = $("easy-board-rev");
    if (revEl && snap.board_revision && snap.board_revision.bdm_revision) { const br = snap.board_revision; revEl.classList.remove("hidden"); window.DSB.setText(revEl, `Плата: ${br.bdm_revision}${br.firmware_advisory ? ` · ${br.firmware_advisory}` : ""}`); }
    const gLbl = arb.active_game || arb.foreground_exe || "Рабочий стол";
    const statusTxt = !showLive ? "Геймпад не подключён · Подключите DualSense — мост подхватит его сам" : state.manualPause ? "Пауза моста (Yield) · Курки отпущены вручную" : state.demoActive ? "Демо-режим · Двигайте ползунки ниже, чтобы проверить схему курков" : arb.yield_active ? `Игра: ${gLbl} · Игра сама управляет DualSense (авто-уступка)` : `Игра: ${gLbl} · Мост активен`;
    window.DSB.setText($("easy-live-status"), statusTxt);
    window.DSB.setAttr($("easy-btn-feel-test"), "title", realConnected ? "Отправить короткий безопасный импульс на DualSense" : "Подключите DualSense для теста отдачи в руках");
  }
  // --- P11: FOCUS-GATED GAMEPAD UI NAVIGATION (STRICTLY OFF BY DEFAULT, ZERO SendInput) ---
  function clearGpFocus() { if (state.gpFocusEl) { state.gpFocusEl.classList.remove("gp-focus"); state.gpFocusEl = null; } }
  function moveGpFocus(delta) {
    const root = $("easy-root"); if (!root) return;
    const items = Array.from(root.querySelectorAll("button:not(:disabled), input:not(:disabled), select:not(:disabled), summary, a[href]"))
      .filter((n) => n.offsetParent !== null && !n.closest(".hidden"));
    if (!items.length) return;
    const idx = state.gpFocusEl ? items.indexOf(state.gpFocusEl) : -1; clearGpFocus();
    const nextIdx = idx < 0 ? 0 : (((idx + delta) % items.length) + items.length) % items.length;
    state.gpFocusEl = items[nextIdx]; state.gpFocusEl.classList.add("gp-focus");
    if (typeof state.gpFocusEl.focus === "function") state.gpFocusEl.focus();
    if (typeof state.gpFocusEl.scrollIntoView === "function") state.gpFocusEl.scrollIntoView({ block: "nearest" });
  }
  function handleCouchGamepadNav(snap) {
    const inp = (snap && snap.input) || {}, b0 = inp.buttons_0 || 0, b1 = inp.buttons_1 || 0, dp = inp.dpad ?? 8;
    const dlg = $("dsb-confirm-dialog");
    if (!state.couchNavEnabled || state.mode !== "simple" || (dlg && dlg.open)) {
      clearGpFocus(); state.lastButtons0 = b0; state.lastButtons1 = b1; return;
    }
    const focused = typeof document.hasFocus === "function" ? document.hasFocus() : true;
    if (!focused || document.hidden || (snap.arbitration && snap.arbitration.yield_active)) {
      clearGpFocus(); state.lastButtons0 = b0; state.lastButtons1 = b1; return;
    }
    const now = performance.now(), lx = clamp(inp.lx, 0, 255, 128), ly = clamp(inp.ly, 0, 255, 128);
    if (now - state.lastNavAt >= 160) {
      if (dp === 2 || dp === 4 || lx > 200 || ly > 200) { moveGpFocus(1); state.lastNavAt = now; }
      else if (dp === 6 || dp === 0 || lx < 56 || ly < 56) { moveGpFocus(-1); state.lastNavAt = now; }
      else if ((b1 & 0x02) && !(state.lastButtons1 & 0x02)) { moveGpFocus(4); state.lastNavAt = now; }
      else if ((b1 & 0x01) && !(state.lastButtons1 & 0x01)) { moveGpFocus(-4); state.lastNavAt = now; }
    }
    if ((b0 & 0x20) && !(state.lastButtons0 & 0x20) && state.gpFocusEl) {
      const target = state.gpFocusEl;
      if (target.isConnected && !target.disabled && target.offsetParent !== null && !target.closest(".hidden")) target.click();
      else clearGpFocus();
    }
    if ((b0 & 0x40) && !(state.lastButtons0 & 0x40)) {
      [["easy-couch-panel", "easy-btn-couch"], ["easy-conflict-drawer", "easy-conflict-pill"], ["easy-help-drawer", "easy-btn-help"]].forEach(([d, b]) => {
        const dr = $(d); if (dr && !dr.classList.contains("hidden")) closeEasyDrawer(d, b, true);
      });
    }
    state.lastButtons0 = b0; state.lastButtons1 = b1;
  }
  function buildHeroCard() {
    const snapOrEmpty = () => (window.DSB && window.DSB.lastSnapshot) || (api().getLastSnapshot && api().getLastSnapshot()) || { connected: false, is_mock: state.isMock, input: {}, output: {}, arbitration: {} };
    const demoBtn = el("button", { id: "easy-btn-demo-mock", type: "button", className: "btn btn-secondary btn-xs", textContent: "🧪 Попробовать без геймпада (Демо)" });
    demoBtn.addEventListener("click", safeBtn(demoBtn, async () => { if (!(await setMockModeUnified(true, "simple"))) return false; }));
    const dL2 = el("input", { id: "easy-demo-l2", type: "range", min: "0", max: "255", value: "0", "aria-label": "Демо курок L2" });
    const dR2 = el("input", { id: "easy-demo-r2", type: "range", min: "0", max: "255", value: "0", "aria-label": "Демо курок R2" });
    const flushDemoMockInput = () => {
      if (!state.isMock || !state.demoActive) return;
      if (state.demoPostInFlight) { state.demoPostPending = true; return; }
      state.demoPostInFlight = true; state.demoPostPending = false;
      api().apiJson("/api/mock/input", "POST", { l2: state.demoL2, r2: state.demoR2, lx: 128, ly: 128 }).catch(() => {})
        .finally(() => { state.demoPostInFlight = false; if (state.demoPostPending) flushDemoMockInput(); });
    };
    const scheduleDemoMockInput = () => { if (!state.isMock || state.demoPostTimer !== null) return; state.demoPostTimer = setTimeout(() => { state.demoPostTimer = null; flushDemoMockInput(); }, 60); };
    const pushDemo = () => { state.demoL2 = clamp(dL2.value, 0, 255, 0); state.demoR2 = clamp(dR2.value, 0, 255, 0); renderHeroFromSnapshot(snapOrEmpty()); scheduleDemoMockInput(); };
    dL2.addEventListener("input", pushDemo); dR2.addEventListener("input", pushDemo);
    const dPress = el("button", { id: "easy-demo-btn-press", type: "button", className: "btn btn-secondary btn-xs", textContent: "Нажать ✕ / R1" });
    dPress.addEventListener("click", () => { state.demoButtons0 = state.demoButtons0 ? 0 : 0x20; state.demoButtons1 = state.demoButtons1 ? 0 : 0x02; pushDemo(); });
    const dExit = el("button", { id: "easy-demo-exit", type: "button", className: "btn btn-secondary btn-xs", textContent: "Выйти из демо" });
    dExit.addEventListener("click", safeBtn(dExit, async () => {
      if (state.demoPostTimer !== null) { clearTimeout(state.demoPostTimer); state.demoPostTimer = null; }
      state.demoPostPending = false; state.demoL2 = 0; state.demoR2 = 0; state.demoButtons0 = 0; state.demoButtons1 = 0; dL2.value = "0"; dR2.value = "0";
      if (!(await setMockModeUnified(false, "simple"))) return false;
      renderHeroFromSnapshot(snapOrEmpty());
    }));
    const probeBtn = el("button", { id: "easy-btn-probe-dongle", type: "button", className: "btn btn-secondary btn-xs", textContent: "🔄 Проверить адаптер" });
    probeBtn.addEventListener("click", safeBtn(probeBtn, async (ev) => {
      if (ev && typeof ev.stopPropagation === "function") ev.stopPropagation();
      if (ev && typeof ev.preventDefault === "function") ev.preventDefault(); await probeDongleNow(probeBtn);
    }));
    const dlUf2Btn = el("button", { id: "easy-btn-dl-uf2", type: "button", className: "btn btn-secondary btn-xs", textContent: "⬇ Скачать прошивку адаптера" });
    dlUf2Btn.addEventListener("click", safeBtn(dlUf2Btn, async () => {
      const res = await api().apiJson("/api/mods/download", "POST", { mod_ids: ["awalol_ds5dongle"] }), ok = (res && res.staged && res.staged.length) > 0;
      if (ok) window.dispatchEvent(new CustomEvent("dsb:mods-updated", { detail: { source: "easy" } }));
      notify(ok ? "Прошивка DS5Dongle (.uf2) скачана и проверена в папке downloads/mods/." : "Не удалось скачать прошивку — используйте ссылку GitHub.", ok ? "info" : "warn");
      if (!ok) return false;
    }));
    const pauseBtn = el("button", { id: "easy-btn-pause", type: "button", className: "btn btn-secondary btn-xs", "aria-pressed": "false", title: "Поставить мост на паузу или возобновить", textContent: "⏸ Пауза моста" });
    pauseBtn.addEventListener("click", safeBtn(pauseBtn, async () => {
      const next = !state.manualPause, res = await api().apiJson("/api/easy/pause", "POST", { paused: next });
      const paused = Boolean(res && typeof res.manual_pause === "boolean" ? res.manual_pause : (res && typeof res.paused === "boolean" ? res.paused : next));
      state.manualPause = paused;
      const base = snapOrEmpty(), arb = (base.arbitration && typeof base.arbitration === "object") ? base.arbitration : {}, ez = (base.easy && typeof base.easy === "object") ? base.easy : {};
      const ya = res && typeof res.yield_active === "boolean" ? res.yield_active : paused;
      const yr = res && typeof res.yield_reason === "string" ? res.yield_reason : (paused ? "manual_pause" : "");
      const merged = (res && res.state) || { ...base, manual_pause: paused, arbitration: { ...arb, manual_pause: paused, yield_active: ya, yield_reason: yr }, easy: { ...ez, manual_pause: paused } };
      if (window.DSB && typeof window.DSB.renderSnapshot === "function") window.DSB.renderSnapshot(merged); else renderHeroFromSnapshot(merged);
      notify(paused ? "Мост поставлен на паузу." : "Работа моста возобновлена.");
    }));
    return el("article", { id: "easy-hero-card", className: "easy-card" }, [
      el("div", { className: "easy-card-head" }, [el("h2", { textContent: "Ваш DualSense" }), el("div", { className: "header-actions" }, [pauseBtn, el("span", { id: "easy-live-conn-badge", className: "badge badge-warn", textContent: "Ожидание геймпада" }), el("span", { id: "easy-live-battery-badge", className: "badge badge-info", textContent: "🔋 —" })])]),
      el("div", { id: "easy-waiting-box", className: "easy-waiting-box" }, [el("h3", { textContent: "Подключите геймпад DualSense" }),
        el("p", { className: "hint", textContent: "Подключите DualSense по USB-C, через DS5Dongle или Bluetooth — мост подхватит его сам." }),
        el("div", { className: "badge-row" }, [el("span", { className: "badge badge-info", textContent: "USB-C: HD-вибрация" }), el("span", { className: "badge badge-info", textContent: "BT: PS + Create (3с)" }), el("span", { className: "badge badge-info", textContent: "DS5Dongle · Сброс BT: PS 10с" })]),
        el("div", { id: "easy-waiting-alerts", className: "easy-inline-alerts hidden", role: "status", "aria-live": "polite" }),
        el("div", { className: "btn-row wrap mt-xs" }, [demoBtn]), ]),
      el("div", { id: "easy-usb-bt-banner", className: "easy-inline-alerts hidden", role: "status", "aria-live": "polite" }),
      el("div", { className: "easy-svg-frame" }, [buildLiveDualSenseSvg()]), el("div", { className: "easy-trig-grid" }, [
        el("div", { className: "easy-trig-box" }, [el("div", { className: "easy-trig-head" }, [el("span", { textContent: "L2 (Прицел / Тормоз)" }), el("strong", { id: "easy-l2-pct", textContent: "0%" })]), el("progress", { id: "easy-l2-bar", max: "255", value: "0", "aria-label": "Ход курка L2" }), el("span", { id: "easy-l2-stop", className: "easy-stop-badge", textContent: "Свободен" })]),
        el("div", { className: "easy-trig-box" }, [el("div", { className: "easy-trig-head" }, [el("span", { textContent: "R2 (Спуск / Газ)" }), el("strong", { id: "easy-r2-pct", textContent: "0%" })]), el("progress", { id: "easy-r2-bar", max: "255", value: "0", "aria-label": "Ход курка R2" }), el("span", { id: "easy-r2-stop", className: "easy-stop-badge", textContent: "Свободен" })]),
      ]),
      el("p", { id: "easy-live-status", className: "hint mt-sm", textContent: "Геймпад не подключён · Подключите DualSense — мост подхватит его сам" }),
      el("p", { id: "easy-board-rev", className: "easy-field-hint hidden", textContent: "" }),
      el("div", { id: "easy-demo-bar", className: "easy-demo-bar hidden" }, [
        el("strong", { textContent: "Демо-режим (без геймпада) — проверка схемы и курков" }),
        el("div", { className: "form-grid" }, [el("label", { for: "easy-demo-l2" }, [el("span", { textContent: "Демо L2" }), dL2]), el("label", { for: "easy-demo-r2" }, [el("span", { textContent: "Демо R2" }), dR2])]),
        el("div", { className: "btn-row wrap" }, [dPress, dExit]), ]),
      el("div", { className: "easy-dongle-wrap" }, [
        el("details", { id: "easy-dongle-card", className: "easy-dongle-box", "data-dongle-state": "none" }, [
          el("summary", { className: "easy-dongle-head" }, [
            el("span", { className: "easy-dongle-head-left" }, [el("strong", { textContent: "Беспроводной адаптер (DS5Dongle)" })]),
            el("span", { className: "easy-dongle-head-right" }, [el("span", { id: "easy-dongle-badge", className: DONGLE_META.none[1], textContent: DONGLE_META.none[0] })]), ]),
          el("div", { className: "easy-dongle-body" }, [el("p", { id: "easy-dongle-desc", className: "hint", textContent: DONGLE_META.none[2] }),
            el("code", { id: "easy-dongle-sha", className: "easy-compact-code hidden", textContent: "" }),
            el("p", { id: "easy-dongle-pair", className: "easy-field-hint", textContent: "После прошивки ds5-bridge-v0.8.0.uf2: зажмите PS + Create/Share на DualSense, затем нажмите кнопку на Pico 2 W (сканирование 30с); веб-настройка: ds5-0.8.awalol.eu.org." }),
            el("div", { className: "easy-dongle-actions" }, [dlUf2Btn,
              el("a", { id: "easy-dongle-link", className: "btn btn-secondary btn-xs link-btn", href: UF2_DEFAULT_URL, target: "_blank", rel: "noopener noreferrer", "aria-label": "DS5Dongle v0.8.0 на GitHub (откроется в новой вкладке)", textContent: "DS5Dongle v0.8.0 (GitHub) ↗" }),
              el("a", { className: "btn btn-ghost btn-xs link-btn", href: DONGLE_WEB_CONFIG_URL, target: "_blank", rel: "noopener noreferrer", "aria-label": "Веб-настройка DS5Dongle (откроется в новой вкладке)", textContent: "Веб-настройка ↗" }),
              el("span", { id: "easy-dongle-checked", className: "easy-field-hint", textContent: "" }), ]),
          ]), ]),
        probeBtn,
      ]),
    ]);
  }
  function buildFeelAndCouchCard() {
    const chkAuto = el("input", { id: "easy-chk-auto-adjust", type: "checkbox", checked: true });
    const chkStart = el("input", { id: "easy-chk-autostart", type: "checkbox", checked: false });
    chkAuto.addEventListener("change", () => { state.autoAdjust = chkAuto.checked; postEasyPreset({ auto_profile_enabled: chkAuto.checked }); });
    chkStart.addEventListener("change", async () => { chkStart.disabled = true;
      try {
        const res = await api().apiJson("/api/easy/autostart", "POST", { enabled: chkStart.checked });
        state.autostart = Boolean(res && res.enabled !== undefined ? res.enabled : chkStart.checked);
        notify(state.autostart ? "Автозапуск с Windows включён." : "Автозапуск с Windows отключён.");
      } catch (err) { chkStart.checked = state.autostart; notify(errMsg(err), "error"); } finally { chkStart.disabled = false; }
    });
    const tiles = FEEL_TILES.map(([id, title, desc]) => {
      const spark = window.DSB_WIDGETS && typeof window.DSB_WIDGETS.buildFeelSparkline === "function" ? window.DSB_WIDGETS.buildFeelSparkline(id, state.triggerStrength) : null;
      const b = el("button", { id: `easy-tile-${id}`, type: "button", className: "easy-tile", "aria-pressed": String(id === state.preset), "data-preset": id }, [el("strong", { textContent: title }), el("span", { textContent: desc }), spark]);
      b.addEventListener("click", () => { state.preset = id; state.customProOverride = false; updatePresetUi(); postEasyPreset({ preset: id, trigger_strength: state.triggerStrength, haptics_strength: state.hapticsStrength }); });
      return b;
    });
    const sTrig = el("input", { id: "easy-slider-triggers", type: "range", min: "0", max: "100", value: String(state.triggerStrength) });
    const sHap = el("input", { id: "easy-slider-haptics", type: "range", min: "0", max: "100", value: String(state.hapticsStrength) });
    sTrig.addEventListener("input", () => { state.triggerStrength = clamp(sTrig.value, 0, 100, 80); if (window.DSB && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(sTrig); updatePresetUi(); if (state.trigSliderTimer) clearTimeout(state.trigSliderTimer); state.trigSliderTimer = setTimeout(() => { state.trigSliderTimer = null; postEasyPreset({ trigger_strength: state.triggerStrength }); }, 140); });
    sHap.addEventListener("input", () => { state.hapticsStrength = clamp(sHap.value, 0, 100, 80); if (window.DSB && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(sHap); updatePresetUi(); if (state.hapSliderTimer) clearTimeout(state.hapSliderTimer); state.hapSliderTimer = setTimeout(() => { state.hapSliderTimer = null; postEasyPreset({ haptics_strength: state.hapticsStrength }); }, 140); });
    const feelBtn = el("button", { id: "easy-btn-feel-test", type: "button", className: "btn btn-primary", title: "Подключите DualSense для теста отдачи в руках", textContent: "⚡ Тест в руках" });
    feelBtn.addEventListener("click", safeBtn(feelBtn, async () => {
      const res = await api().apiJson("/api/easy/feel-test", "POST", {}), fired = Boolean(res && (res.fired || res.triggered));
      if (res && res.reason === "no_controller") { notify("Подключите DualSense, чтобы проверить отдачу в руках.", "warn"); return false; }
      if (!fired) { const cleanR = res && res.reason ? reasonMsg(res.reason).replace(/\.+$/, "") : ""; notify(cleanR ? `Тест пропущен: ${cleanR}.` : "Подключите DualSense, чтобы проверить отдачу в руках.", "warn"); return false; }
      notify("Короткий безопасный импульс отправлен на DualSense!");
    }));
    const panicBtn = el("button", { id: "easy-btn-panic-stop", type: "button", className: "btn btn-danger-outline", "aria-keyshortcuts": "Alt+0 Shift+Escape", title: "Экстренный стоп курков и вибрации (Alt+0 / Shift+Esc)", textContent: "⏹ Стоп" });
    panicBtn.addEventListener("click", safeBtn(panicBtn, async () => (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.runPanicReset === "function" ? window.DSB_WIDGETS.runPanicReset() : false)));
    const liveHapBtn = el("button", { id: "easy-btn-live-haptics", type: "button", className: "btn btn-secondary btn-xs", "aria-pressed": "false", title: "Включить или остановить живую аудио-хаптику по звуку игры", textContent: "🎵 Живая хаптика: Выкл" });
    liveHapBtn.addEventListener("click", safeBtn(liveHapBtn, async () => {
      if (state.liveHapRunning) { await api().apiJson("/api/audio/live/stop", "POST", {}); state.liveHapRunning = false; notify("Живая аудио-хаптика остановлена."); }
      else { await api().apiJson("/api/audio/live/start", "POST", { sink_mode: "auto" }); state.liveHapRunning = true; notify("Живая аудио-хаптика запущена."); }
      window.DSB.setAttr(liveHapBtn, "aria-pressed", String(state.liveHapRunning)); window.DSB.setText(liveHapBtn, state.liveHapRunning ? "🎵 Живая хаптика: Вкл" : "🎵 Живая хаптика: Выкл"); togglePrimaryBtn(liveHapBtn, state.liveHapRunning);
    }));
    const pgBtns = PLAYGROUND_BTNS.map(([sens, lbl]) => {
      const b = el("button", { id: `easy-pg-${sens}`, type: "button", className: sens === "stop" ? "btn btn-ghost btn-xs" : "btn btn-secondary btn-xs", "data-sensation": sens, "aria-pressed": sens === "stop" ? undefined : "false", textContent: lbl });
      b.addEventListener("click", safeBtn(b, async () => {
        const res = await api().apiJson("/api/easy/feel-playground", "POST", { sensation: sens });
        if (res && res.active === false && sens !== "stop") { notify(reasonMsg(res.reason || "no_controller"), "warn"); return false; }
        state.playgroundActive = sens === "stop" ? null : sens; updatePresetUi();
        notify(sens === "stop" ? "Эффекты полигона остановлены." : `Эффект «${lbl}» активен на 6 сек (отпустите курок для сброса).`);
      })); return b;
    });
    const pgDrawer = el("details", { id: "easy-playground-drawer", className: "add-drawer mt-sm" }, [
      el("summary", { textContent: "⚡ Полигон ощущений — проверить эффекты в руках (6с)" }),
      el("div", { className: "drawer-body btn-row wrap" }, pgBtns), ]);
    const resetAutoBtn = el("button", { id: "easy-btn-return-auto", type: "button", className: "btn btn-ghost btn-xs", textContent: "Вернуть Авто" });
    resetAutoBtn.addEventListener("click", () => {
      const prevPreset = state.preset; state.preset = "auto"; state.customProOverride = false; state.restoredPreset = ""; updatePresetUi(); postEasyPreset({ preset: "auto" });
      if (api() && typeof api().showAlert === "function") api().showAlert("Возвращён режим «Авто».", "info", { undoLabel: "Отменить", onUndo: () => { state.preset = prevPreset; updatePresetUi(); postEasyPreset({ preset: prevPreset }); } });
    });
    const presetNotice = el("div", { id: "easy-preset-notice", className: "easy-inline-form hidden mb-sm" }, [el("span", { id: "easy-preset-notice-text", className: "badge badge-warn", textContent: "" }), resetAutoBtn]);
    const r2DeferredNotice = el("p", { id: "easy-r2-deferred-notice", className: "easy-r2-notice hidden", role: "status", "aria-live": "polite",
      textContent: "⏳ Курок R2 сейчас нажат — новый режим применится автоматически, как только вы его отпустите.", });
    const couchBtn = el("button", { id: "easy-btn-couch", type: "button", className: "btn btn-secondary", "aria-expanded": "false", "aria-controls": "easy-couch-panel", textContent: "🛋️ Управление с дивана (выкл)" });
    const chkChords = el("input", { id: "easy-chk-couch-chords", type: "checkbox", checked: false });
    const chkNav = el("input", { id: "easy-chk-couch-nav", type: "checkbox", checked: false });
    chkChords.addEventListener("change", () => { state.chordsEnabled = chkChords.checked; updateCouchUi(); postEasyPreset({ chords_enabled: state.chordsEnabled }); });
    chkNav.addEventListener("change", () => { state.couchNavEnabled = chkNav.checked; updateCouchUi(); if (state.couchNavEnabled) notify("Навигация с геймпада включена (работает только когда окно в фокусе)."); });
    couchBtn.addEventListener("click", () => { const p = $("easy-couch-panel"); if (p) couchBtn.setAttribute("aria-expanded", String(!p.classList.toggle("hidden"))); });
    const couchPanel = el("div", { id: "easy-couch-panel", className: "easy-couch-panel hidden", role: "region", "aria-label": "Справка управления с дивана" }, [
      el("strong", { textContent: "🛋️ Управление с дивана (выключено по умолчанию)" }),
      el("p", { className: "hint", textContent: "Обе функции выключены по умолчанию, чтобы сочетания кнопок никогда не мешали в играх. Не имитирует клавиатуру или мышь." }),
      el("div", { className: "easy-chord-grid" }, COUCH_CHORDS.map(([k, desc]) => el("div", { className: "easy-chord-item" }, [el("kbd", { textContent: k }), el("span", { textContent: desc })]))),
      el("label", { className: "checkbox-row" }, [chkChords, document.createTextNode("Включить сочетания на геймпаде (кнопка Mute + крестовина / Edge Fn)")]),
      el("label", { className: "checkbox-row" }, [chkNav, document.createTextNode("Включить навигацию по окну геймпадом (только когда окно активно)")]),
    ]);
    const btnCopyRec = el("button", { id: "easy-btn-recipe-copy", type: "button", className: "btn btn-secondary btn-xs", title: "Скопировать код настроек курков", textContent: "📋 Скопировать код" });
    const btnPasteRec = el("button", { id: "easy-btn-recipe-paste", type: "button", className: "btn btn-secondary btn-xs", "aria-expanded": "false", "aria-controls": "easy-recipe-box", title: "Вставить чужой код настроек курков", textContent: "📥 Вставить код" });
    const recInput = el("input", { id: "easy-recipe-input", type: "text", placeholder: "Вставьте код настроек…", "aria-label": "Код настроек курков" });
    const btnApplyRec = el("button", { id: "easy-btn-recipe-apply", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить" });
    const recBox = el("div", { id: "easy-recipe-box", className: "easy-inline-form hidden mt-sm" }, [recInput, btnApplyRec]);
    btnCopyRec.addEventListener("click", safeBtn(btnCopyRec, async () => {
      const out = ((api().getLastSnapshot && api().getLastSnapshot()) || {}).output || {};
      const body = out.left_trigger && out.right_trigger ? { left_trigger: out.left_trigger, right_trigger: out.right_trigger, name: `easy_${state.preset}` } : { profile_id: "default" };
      const res = await api().apiJson("/api/profiles/export-recipe", "POST", body);
      if (res && res.code) { recInput.value = res.code; await copyText(res.code, "Код настроек"); }
    }));
    btnPasteRec.addEventListener("click", () => { const open = !recBox.classList.toggle("hidden"); btnPasteRec.setAttribute("aria-expanded", String(open)); if (open) recInput.focus(); });
    btnApplyRec.addEventListener("click", safeBtn(btnApplyRec, () => applyRecipeCode(recInput.value.trim(), btnApplyRec)));
    return el("article", { id: "easy-feel-card", className: "easy-card" }, [
      el("div", { className: "easy-card-head" }, [el("h2", { textContent: "Ощущения и автоматика" }), el("span", { id: "easy-active-preset-badge", className: "badge badge-accent", textContent: "Режим: Авто" })]),
      presetNotice, r2DeferredNotice, el("div", { className: "easy-toggle-row" }, [
        el("div", { className: "easy-toggle-item" }, [el("label", { className: "checkbox-row" }, [chkAuto, document.createTextNode("Автоподстройка под игры")]), el("span", { className: "easy-field-hint", textContent: "Сама включает нужный режим и вибрацию при запуске игры" })]),
        el("div", { className: "easy-toggle-item" }, [el("label", { className: "checkbox-row" }, [chkStart, document.createTextNode("Запуск с Windows")]), el("span", { id: "easy-autostart-hint", className: "easy-field-hint", textContent: "Тихо запускается в трее вместе с ПК" })]),
      ]), el("div", { className: "easy-feel-grid", role: "group", "aria-label": "5 режимов ощущений" }, tiles),
      el("div", { className: "easy-sliders" }, [
        el("label", { for: "easy-slider-triggers", className: "slider-label" }, [el("span", { className: "label-head" }, [el("span", { textContent: "Сила курков" }), el("span", { id: "easy-val-triggers", className: "slider-val", textContent: "80%" })]), sTrig, el("span", { className: "easy-field-hint", textContent: "Насколько тугими будут L2 и R2" })]),
        el("label", { for: "easy-slider-haptics", className: "slider-label" }, [el("span", { className: "label-head" }, [el("span", { textContent: "Сила вибрации" }), el("span", { id: "easy-val-haptics", className: "slider-val", textContent: "80%" })]), sHap, el("span", { className: "easy-field-hint", textContent: "Общая интенсивность отдачи в руках" })]),
      ]), el("div", { className: "btn-row wrap" }, [feelBtn, panicBtn, liveHapBtn, couchBtn]), pgDrawer, couchPanel,
      el("div", { className: "easy-recipe-bar" }, [el("span", { className: "hint", textContent: "Поделиться настройками курков:" }),
        el("div", { className: "easy-recipe-actions" }, [btnCopyRec, btnPasteRec]), ]),
      el("span", { className: "easy-field-hint", textContent: "Короткий код хранит настройки L2/R2 — отправьте другу или вставьте чужой" }), recBox,
    ]);
  }
  async function applyRecipeCode(code, _btn) {
    if (!code || !/^DSB[12]:/.test(code)) { notify("Код настроек должен начинаться с префикса DSB1: или DSB2:", "warn"); return false; }
    await api().apiJson("/api/profiles/import-recipe", "POST", { code, apply_now: true }); notify("Настройки курков из кода успешно применены!");
    const b = $("easy-hash-recipe-banner"); if (b) b.classList.add("hidden");
  }
  function checkRecipeHash() {
    const rawHash = String(window.location.hash || "").trim();
    if (rawHash.toLowerCase() === "#pro") { setMode("pro", true); return; }
    if (rawHash.toLowerCase() === "#simple") { setMode("simple", true); return; }
    const m = rawHash.match(/^#recipe=(DSB[12]:[A-Za-z0-9_-]{8,2048})$/);
    const banner = $("easy-hash-recipe-banner"); if (!m || !banner) return;
    state.pendingHashRecipe = m[1]; banner.classList.remove("hidden");
    const proIn = $("recipe-code-input"); if (proIn) proIn.value = m[1];
  }
  function formatLegalNotices(data) {
    if (typeof data === "string") return data;
    const d = data && typeof data === "object" && data.data && typeof data.data === "object" ? data.data : data;
    if (!d || typeof d !== "object") return "";
    if (typeof d.combined === "string" && d.combined.trim()) return d.combined;
    if (typeof d.text === "string" && d.text.trim()) return d.text;
    if (typeof d.bundle === "string" && d.bundle.trim()) return d.bundle;
    const docs = d.documents && typeof d.documents === "object" ? d.documents : d, parts = [];
    [["LICENSE", "LICENSE"], ["NOTICE", "NOTICE"], ["THIRD_PARTY_LICENSES.txt", "THIRD_PARTY_LICENSES.txt"],
      ["license", "LICENSE"], ["notice", "NOTICE"], ["third_party_licenses", "THIRD_PARTY_LICENSES.txt"]].forEach(([k, h]) => {
      if (typeof docs[k] === "string" && docs[k].trim()) parts.push(`=== ${h} ===\n\n${docs[k].trim()}`);
    });
    return parts.join("\n\n");
  }
  function buildHelpDrawer() {
    const bundleBtn = el("button", { id: "easy-btn-support-bundle", type: "button", className: "btn btn-secondary btn-xs", textContent: "📦 Скачать пакет диагностики" });
    bundleBtn.addEventListener("click", safeBtn(bundleBtn, async () => {
      const res = await api().apiJson("/api/doctor/bundle");
      const url = URL.createObjectURL(new Blob([JSON.stringify(res || {}, null, 2)], { type: "application/json" }));
      const link = el("a", { href: url, download: "dualsense-support-bundle.json", className: "hidden" }); document.body.append(link);
      try { link.click(); } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
      notify("Пакет диагностики dualsense-support-bundle.json (Zero-PII) сохранён.");
    }));
    const legalOut = el("pre", { id: "easy-legal-text", className: "code-out", "data-no-i18n": "1", textContent: "" });
    const legalRawLink = el("a", { id: "easy-link-legal-raw", className: "btn btn-ghost btn-xs link-btn", href: "/api/legal/notices", target: "_blank", rel: "noopener noreferrer", textContent: "Открыть /api/legal/notices ↗" });
    const legalPanel = el("div", { id: "easy-legal-panel", className: "easy-couch-panel hidden", role: "region", "aria-label": "Лицензии и уведомления OSS" }, [
      el("div", { className: "list-item-head" }, [el("strong", { textContent: "📜 Лицензия проекта и уведомления сторонних библиотек (LICENSE / NOTICE / THIRD_PARTY_LICENSES)" }), legalRawLink]),
      legalOut,
    ]);
    let legalLoaded = false;
    const legalBtn = el("button", { id: "easy-btn-legal", type: "button", className: "btn btn-secondary btn-xs", "aria-expanded": "false", "aria-controls": "easy-legal-panel", textContent: "📜 Лицензии" });
    legalBtn.addEventListener("click", safeBtn(legalBtn, async () => {
      const open = !legalPanel.classList.toggle("hidden"); legalBtn.setAttribute("aria-expanded", String(open));
      if (!open || legalLoaded) return;
      legalOut.textContent = "Загрузка лицензий…";
      let raw = "";
      if (typeof fetch === "function") {
        const resp = await fetch("/api/legal/notices", { cache: "no-store" });
        if (!resp.ok) throw Object.assign(new Error(`HTTP ${resp.status}`), { status: resp.status });
        const ct = String((resp.headers && resp.headers.get && resp.headers.get("content-type")) || "").toLowerCase();
        raw = ct.includes("json") ? formatLegalNotices(await resp.json()) : await resp.text();
      } else if (api() && typeof api().apiJson === "function") raw = formatLegalNotices(await api().apiJson("/api/legal/notices"));
      legalOut.textContent = raw.trim() || "Тексты лицензий (LICENSE / NOTICE / THIRD_PARTY_LICENSES.txt) недоступны."; legalLoaded = Boolean(raw.trim());
    }));
    const autoThemeBtn = el("button", { id: "easy-btn-theme-auto", type: "button", className: "btn btn-ghost btn-xs", textContent: "🌓 Тема: Авто (ОС)" });
    autoThemeBtn.addEventListener("click", () => { setTheme("auto", true); notify("Включена автоматическая тема по настройкам Windows."); });
    const closeBtn = el("button", { id: "easy-btn-help-close", type: "button", className: "btn btn-secondary btn-xs", textContent: "Скрыть справку" });
    closeBtn.addEventListener("click", () => closeEasyDrawer("easy-help-drawer", state.mode === "simple" ? "easy-btn-help" : "pro-btn-help", true));
    const hkLine = el("p", { id: "easy-help-global-hk", textContent: "Глобальные (Win32): Ctrl+Alt+F9 (пауза) · Ctrl+Alt+F10 (пресет) · Ctrl+Alt+F11 (хаптика)" });
    const hkCard = el("article", { id: "easy-help-hotkeys-card", className: "easy-help-item" }, [el("strong", { textContent: "⌨️ Горячие клавиши и быстрые команды" }), el("p", { textContent: "Вкладки Pro: Alt+1..Alt+9 · Экстренный стоп: Alt+0 / Shift+Esc · Справка: ? · Закрыть окно: Esc" }), hkLine]);
    if (api() && typeof api().apiJson === "function") {
      api().apiJson("/api/desktop-prefs").then((p) => {
        const dp = (p && (p.desktop_prefs || p.prefs || p)) || {}, hk = dp.global_hotkey_bindings || {};
        const pK = hk.pause || dp.hotkey_pause, cK = hk.cycle_preset || dp.hotkey_cycle_profile, hK = hk.toggle_haptics || dp.hotkey_haptics;
        if (pK || cK || hK) window.DSB.setText(hkLine, `Глобальные (Win32): ${pK || "Ctrl+Alt+F9"} (пауза) · ${cK || "Ctrl+Alt+F10"} (пресет) · ${hK || "Ctrl+Alt+F11"} (хаптика)`);
      }).catch(() => {});
    }
    return el("section", { id: "easy-help-drawer", className: "easy-card hidden", "aria-label": "Справка и словарь терминов" }, [
      el("div", { className: "easy-card-head" }, [el("h2", { textContent: "❓ Простая справка DS5SenseLink" }), el("div", { className: "header-actions" }, [bundleBtn, legalBtn, autoThemeBtn, closeBtn])]),
      legalPanel,
      el("div", { className: "easy-help-grid" }, [hkCard, ...HELP_ITEMS.map(([q, a]) => el("article", { className: "easy-help-item" }, [el("strong", { textContent: q }), el("p", { textContent: a })]))]),
    ]);
  }
  function mountEasyRoot() {
    const main = $("main-content") || document.querySelector("main") || document.body; if (!main || $("easy-root")) return;
    const gamesHost = el("div", { id: "easy-games-root" });
    const hashApplyBtn = el("button", { id: "easy-btn-apply-hash-recipe", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить настройки" });
    hashApplyBtn.addEventListener("click", safeBtn(hashApplyBtn, async () => (!state.pendingHashRecipe ? false : applyRecipeCode(state.pendingHashRecipe, hashApplyBtn))));
    const hashDismissBtn = el("button", { id: "easy-btn-dismiss-hash-recipe", type: "button", className: "btn btn-ghost btn-xs", textContent: "Скрыть" });
    hashDismissBtn.addEventListener("click", () => { const b = $("easy-hash-recipe-banner"); if (b) b.classList.add("hidden"); });
    const hashBanner = el("div", { id: "easy-hash-recipe-banner", className: "easy-banner hidden", role: "region", "aria-label": "Код настроек из ссылки" }, [el("strong", { textContent: "📥 Найден код настроек курков в адресной строке" }), el("div", { className: "btn-row wrap" }, [hashApplyBtn, hashDismissBtn])]);
    const recheckBtn = el("button", { id: "easy-btn-conflict-recheck", type: "button", className: "btn btn-ghost btn-xs", textContent: "↻ Перепроверить" });
    recheckBtn.addEventListener("click", safeBtn(recheckBtn, () => refreshEasyStatus(true)));
    const closeConfBtn = el("button", { id: "easy-btn-conflict-close", type: "button", className: "btn btn-secondary btn-xs", textContent: "Скрыть" });
    closeConfBtn.addEventListener("click", () => closeEasyDrawer("easy-conflict-drawer", "easy-conflict-pill", true));
    const helpDrawer = buildHelpDrawer();
    const root = el("section", { id: "easy-root", className: "easy-shell", "aria-label": "Простой режим DS5SenseLink" }, [
      el("section", { id: "easy-conflict-drawer", className: "easy-card hidden", "aria-label": "Диагностика конфликтов ПК" }, [el("div", { className: "easy-card-head" }, [el("h2", { textContent: "Проверка ПК и конфликтов" }), el("div", { className: "header-actions" }, [recheckBtn, closeConfBtn])]), el("div", { id: "easy-conflict-list", className: "card-list" })]),
      el("div", { className: "easy-grid" }, [buildHeroCard(), buildFeelAndCouchCard()]), gamesHost,
    ]);
    const alertEl = $("banner-alert");
    if (alertEl && alertEl.parentNode === main) { alertEl.after(root); alertEl.after(helpDrawer); alertEl.after(hashBanner); } else { main.prepend(root); main.prepend(helpDrawer); main.prepend(hashBanner); }
    if (window.DSB_EASY_GAMES && typeof window.DSB_EASY_GAMES.mount === "function") window.DSB_EASY_GAMES.mount(gamesHost);
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.registerEscapeLayer === "function") {
      window.DSB_WIDGETS.registerEscapeLayer("easy-help", () => Boolean($("easy-help-drawer") && !$("easy-help-drawer").classList.contains("hidden")), () => closeEasyDrawer("easy-help-drawer", state.mode === "simple" ? "easy-btn-help" : "pro-btn-help", true), () => $(state.mode === "simple" ? "easy-btn-help" : "pro-btn-help"));
      window.DSB_WIDGETS.registerEscapeLayer("easy-conflict", () => Boolean($("easy-conflict-drawer") && !$("easy-conflict-drawer").classList.contains("hidden")), () => closeEasyDrawer("easy-conflict-drawer", "easy-conflict-pill", true), () => $("easy-conflict-pill"));
      window.DSB_WIDGETS.registerEscapeLayer("easy-couch", () => Boolean($("easy-couch-panel") && !$("easy-couch-panel").classList.contains("hidden")), () => closeEasyDrawer("easy-couch-panel", "easy-btn-couch", true), () => $("easy-btn-couch"));
      window.DSB_WIDGETS.registerEscapeLayer("easy-recipe", () => Boolean($("easy-recipe-box") && !$("easy-recipe-box").classList.contains("hidden")), () => closeEasyDrawer("easy-recipe-box", "easy-btn-recipe-paste", true), () => $("easy-btn-recipe-paste"));
    }
    if (window.DSB && typeof window.DSB.syncAllRangeFills === "function") window.DSB.syncAllRangeFills(root);
    renderConflicts(); renderDongleCard(); updatePresetUi(); updateCouchUi(); checkRecipeHash();
  }
  function applyStatusPayload(st) {
    if (!st || typeof st !== "object") return; if (st.easy) applyEasyConfig(st.easy, true);
    if (st.dongle && typeof st.dongle === "object") state.dongle = st.dongle;
    if (st.conflicts !== undefined) state.conflicts = normalizeConflicts(st.conflicts);
    const autoMeta = st.autostart && typeof st.autostart === "object" ? st.autostart : (st.autostart_audit && typeof st.autostart_audit === "object" ? st.autostart_audit : null);
    if (autoMeta) { state.autostartMeta = autoMeta; if (typeof autoMeta.enabled === "boolean") state.autostart = autoMeta.enabled; }
    if (typeof st.autostart_enabled === "boolean") state.autostart = st.autostart_enabled; renderConflicts(); renderDongleCard(); updatePresetUi();
    if (window.DSB_EASY_GAMES && typeof window.DSB_EASY_GAMES.onStatus === "function") window.DSB_EASY_GAMES.onStatus(st);
  }
  async function probeDongleNow(_btn) {
    const a = api(); if (!a || typeof a.apiJson !== "function") return;
    const st = await a.apiJson("/api/easy/status"), now = new Date(), pad = (n) => String(n).padStart(2, "0");
    state.dongleCheckedAt = `Проверено в ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`; applyStatusPayload(st);
    const kind = DONGLE_META[state.dongle.connection_kind] ? state.dongle.connection_kind : "none";
    const nonBootsel = kind === "none" && Boolean(state.dongle.pico_usb_detected) && !state.dongle.pico_bootsel_detected;
    const [msg, level] = nonBootsel ? ["Найдена Raspberry Pi Pico 2 W по USB (не BOOTSEL) — переподключите с зажатой кнопкой BOOTSEL.", "warn"] : (DONGLE_PROBE_TOAST[kind] || DONGLE_PROBE_TOAST.none);
    notify(msg, level);
  }
  async function refreshEasyStatus(forceConflicts = false) {
    const a = api(); if (state.mode !== "simple" || !a || typeof a.apiJson !== "function") return;
    if (state.statusInFlight) { if (forceConflicts) state.pendingForceConflicts = true; return; }
    state.statusInFlight = true;
    try { applyStatusPayload(await a.apiJson(forceConflicts ? "/api/easy/status?force_conflicts=1" : "/api/easy/status")); } catch (_e) {}
    finally { state.statusInFlight = false; if (state.pendingForceConflicts) { state.pendingForceConflicts = false; refreshEasyStatus(true); } }
  }
  const FALLBACK_POLL_MS = 20000;
  const isWsConnected = () => Boolean(api() && typeof api().isWsOpen === "function" && api().isWsOpen());
  const startStatusPoll = () => { if (state.statusTimer === null) state.statusTimer = window.setInterval(() => { if (state.mode === "simple" && !document.hidden && !isWsConnected()) refreshEasyStatus(); }, FALLBACK_POLL_MS); };
  const stopStatusPoll = () => { if (state.statusTimer !== null) { window.clearInterval(state.statusTimer); state.statusTimer = null; } };
  async function refreshEasyAll() {
    if (state.mode !== "simple") return; state.loadedEasyOnce = true; const root = $("easy-root"); if (root) root.setAttribute("aria-busy", "true");
    try { const jobs = [refreshEasyStatus()]; if (window.DSB_EASY_GAMES && typeof window.DSB_EASY_GAMES.refresh === "function") jobs.push(window.DSB_EASY_GAMES.refresh()); await Promise.allSettled(jobs); } finally { if (root) root.setAttribute("aria-busy", "false"); }
  }
  if (osLightMq && typeof osLightMq.addEventListener === "function") osLightMq.addEventListener("change", () => { if (state.themePref === "auto") setTheme("auto", false); });
  window.DSB_EASY = {
    onSnapshot(snap) {
      if (!snap) return; syncProStandbyBtn(snap); if (!$("easy-root")) return;
      if (snap.easy && typeof snap.easy === "object") applyEasyConfig(snap.easy, true);
      if (snap.easy_status && typeof snap.easy_status === "object") applyStatusPayload(snap.easy_status);
      renderHeroFromSnapshot(snap); handleCouchGamepadNav(snap);
      const arb = snap.arbitration || {}, sig = `${arb.foreground_exe || ""}|${arb.active_game_id || ""}|${Boolean(snap.connected && !snap.is_mock)}`;
      if (state.lastSnapSig === null) state.lastSnapSig = sig;
      else if (sig !== state.lastSnapSig) { state.lastSnapSig = sig; if (state.mode === "simple") refreshEasyStatus(); }
    },
    setMode, setTheme, setPresetLocal(preset) { if (PRESET_LBL[preset]) { state.preset = preset; updatePresetUi(); } },
    toggleHelp: () => toggleExclusiveDrawer("easy-help-drawer", state.mode === "simple" ? "easy-btn-help" : "pro-btn-help", "easy-conflict-drawer", "easy-conflict-pill"),
    refresh: refreshEasyAll, refreshStatus: refreshEasyStatus,
    getState: () => ({ mode: state.mode, theme: state.theme, themePref: state.themePref, preset: state.preset, triggerStrength: state.triggerStrength, hapticsStrength: state.hapticsStrength, autoAdjust: state.autoAdjust, autostart: state.autostart, chordsEnabled: state.chordsEnabled, couchNavEnabled: state.couchNavEnabled, demoActive: state.demoActive, proDemoActive: state.proDemoActive, dongleCheckedAt: state.dongleCheckedAt, dongleState: state.dongle.connection_kind || "none", gpFocusId: state.gpFocusEl ? state.gpFocusEl.id || state.gpFocusEl.tagName : null }),
  };
  window.addEventListener("blur", clearGpFocus); window.addEventListener("hashchange", checkRecipeHash);
  window.addEventListener("dsb:ws-open", (evt) => { if (evt && evt.detail && evt.detail.reconnect && state.mode === "simple" && !document.hidden) refreshEasyStatus(); });
  window.addEventListener("dsb:lang-change", () => { if ($("easy-root")) renderConflicts(); const tb = $("easy-theme-toggle"); if (tb && window.DSB && typeof window.DSB.setAttr === "function") window.DSB.setAttr(tb, "aria-label", state.themePref === "auto" ? "Тема: Авто (ОС) — нажмите для переключения" : (state.theme === "dark" ? "Переключить на светлую тему" : "Переключить на тёмную тему")); });
  document.addEventListener("visibilitychange", () => { if (document.hidden) clearGpFocus(); else if (state.mode === "simple") refreshEasyStatus(); });
  const bootEasyUi = () => {
    mountTopbarControls(); mountEasyRoot(); mountProStandbyControl(); attachProTabTooltips();
    const lastSnap = api() && typeof api().getLastSnapshot === "function" ? api().getLastSnapshot() : null;
    if (lastSnap) { syncProStandbyBtn(lastSnap); renderHeroFromSnapshot(lastSnap); if (window.DSB && typeof window.DSB.rerenderProSnapshot === "function") window.DSB.rerenderProSnapshot(); }
    if (state.mode === "simple") { startStatusPoll(); refreshEasyAll(); }
  };
  if (document.readyState === "interactive" || document.readyState === "complete") bootEasyUi(); else window.addEventListener("DOMContentLoaded", bootEasyUi);
})();
