/* DualSense Bridge v0.6.2 — Honest No-Mock Startup, Simple/Pro Switcher, Dongle Probe & Beginner Help (Strict CSP) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const SVG_NS = "http://www.w3.org/2000/svg";
  const LS_MODE_KEY = "dsb_ui_mode", LS_THEME_KEY = "dsb_theme";
  const VALID_MODES = new Set(["simple", "pro"]), VALID_THEMES = new Set(["dark", "light"]);
  const PRESET_LBL = { auto: "Авто", fps: "Шутер", race: "Гонки", story: "Сюжет", eco: "Эко" };
  const UF2_DEFAULT_URL = "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0";
  const STOP_STATUS_RU = { idle: "Свободен", resisting: "Упор курка", weapon_wall: "Спуск оружия", weapon_fired: "Выстрел", vibrating: "Вибрация" };
  const FEEL_TILES = [
    ["auto", "🎯 Авто", "Сам подбирает под игру"], ["fps", "🔫 Шутер", "Чёткий спуск R2 + прицел L2"],
    ["race", "🏎️ Гонки", "Педаль тормоза L2 + газ R2"], ["story", "🎬 Сюжет", "Мягкий отклик + вибрация"],
    ["eco", "🍃 Эко", "Тише и бережёт заряд"],
  ];
  const COUCH_CHORDS = [
    ["Mute + D-Pad ← / →", "Переключить один из 5 режимов (Авто / Шутер / Гонки / Сюжет / Эко)"],
    ["Mute + D-Pad ↑ / ↓", "Усилить или ослабить вибрацию"],
    ["Mute + Touchpad", "Включить или поставить на паузу вибрацию по звуку"],
    ["Mute + Options (1.5с)", "Аккуратно отключить геймпад по Bluetooth"],
    ["Edge Fn + D-Pad ← / →", "Быстрая смена режима (для DualSense Edge)"],
    ["D-Pad / Стик · ✕ · ○ · L1/R1", "Выбор кнопок в этом окне (только когда окно открыто на экране)"],
  ];
  const DONGLE_META = {
    pico_bootsel: ["Pico 2 W · режим прошивки (BOOTSEL)", "badge badge-warn", "Обнаружена плата Raspberry Pi Pico 2 W в режиме накопителя BOOTSEL (RPI-RP2 / RP2350). Скопируйте проверенный файл ds5-bridge-v0.8.0.uf2 вручную — автопрошивка отключена для безопасности."],
    usb_or_dongle: ["USB-C / DS5Dongle ✓", "badge badge-ok", "Полный скоростной канал: HD-вибрация по звуку и авто-уступка играм с родным DualSense."],
    bluetooth: ["Bluetooth · Беспроводной", "badge badge-accent", "Беспроводной режим Bluetooth: работают автопрофили и вибрация. По USB-C или DS5Dongle откроется HD-вибрация по звуку."],
    none: ["Не обнаружен", "badge badge-warn", "Сейчас не обнаружены ни DualSense, ни непрошитая плата Raspberry Pi Pico 2 W (BOOTSEL / RPI-RP2 / RP2350). Прошитый DS5Dongle виден как проводной DualSense (USB), а непрошитая Pico 2 W определяется при подключении с зажатой кнопкой BOOTSEL."],
  };
  const DONGLE_PROBE_TOAST = {
    pico_bootsel: ["Найдена Raspberry Pi Pico 2 W (режим BOOTSEL / RPI-RP2 / RP2350)!", "info"],
    usb_or_dongle: ["Обнаружен DualSense (USB-C / DS5Dongle).", "info"],
    bluetooth: ["Обнаружен DualSense (Bluetooth).", "info"],
    none: ["Проверка адаптера: DualSense и Raspberry Pi Pico 2 W не обнаружены.", "warn"],
  };
  const HELP_ITEMS = [
    ["Что такое «Авто-уступка игре» (Auto-Yield)?", "Когда у игры есть встроенная поддержка DualSense или установлен прямой мод, мост сам временно уступает ей геймпад, чтобы не было двойных нажатий и конфликтов. После выхода из игры мост автоматически возвращается к работе."],
    ["5 режимов и 2 ползунка", "«Авто» сам подстраивает ощущения под запущенную игру; «Шутер», «Гонки», «Сюжет» и «Эко» позволяют задать характер курков вручную. Ползунки меняют силу сопротивления и отдачи, а кнопка «⚡ Тест в руках» отправляет короткий безопасный импульс."],
    ["Кабель USB-C / DS5Dongle или Bluetooth?", "По кабелю USB-C или через адаптер DS5Dongle доступны HD-вибрация по звуку игры и родная поддержка DualSense в играх. По Bluetooth работают автопрофили и беспроводная вибрация."],
    ["Моды, иконки и «Вспомогательные загрузчики»", "Для одной игры часто есть два дополняющих мода — например, адаптивные курки + иконки PlayStation (✕ ○ □ △); их удобно ставить вместе. «Вспомогательные загрузчики» нужны только отдельным модам. Перед входом в онлайн (GTA Online, Red Dead Online) всегда нажимайте «Откатить» в 1 клик."],
    ["Когда нужен режим «🛠️ Pro»?", "Простой режим закрывает большинство задач автоматически. Переключайтесь в «🛠️ Pro», если хотите вручную рисовать графики курков, настраивать аудио-эквалайзер, гоночную телеметрию или глубокую диагностику ПК."],
  ];
  const PRO_TAB_TOOLTIPS = {
    "tab-btn-overview": "Состояние геймпада, живая схема кнопок, подсветка, заряд и правила авто-уступки играм",
    "tab-btn-triggers": "Ручная настройка сопротивления курков L2/R2 на графике, рисование кривых и запись",
    "tab-btn-audio": "Преобразование звука игры в HD-вибрацию DualSense, эквалайзер и фильтр микрофона",
    "tab-btn-telemetry": "Прямая телеметрия автосимуляторов (Forza, F1, Assetto Corsa, BeamNG): педали и тахометр",
    "tab-btn-profiles": "Каталог игр, привязка профилей к .exe и выбор авто-уступки для каждой игры",
    "tab-btn-mods": "Расширенный менеджер модов DualSense: скачивание, проверка SHA-256, установка и откат",
    "tab-btn-dsx": "Локальный мост для модов формата DSX (UDP 6969) и журнал входящих пакетов",
    "tab-btn-guide": "Советы по выбору кабеля USB-C, адаптера DS5Dongle и совместимости DualSense на ПК",
    "tab-btn-doctor": "Диагностика ПК, проверка конфликтов Steam и звука, тест дрейфа стиков",
  };

  const state = {
    mode: "simple", theme: "dark", preset: "auto", triggerStrength: 80, hapticsStrength: 75,
    autoAdjust: true, autostart: false, chordsEnabled: false, couchNavEnabled: false,
    demoActive: false, proDemoActive: false, demoL2: 0, demoR2: 0, demoButtons0: 0, demoButtons1: 0,
    connected: false, isMock: false, dongle: { connection_kind: "none" }, dongleCheckedAt: "",
    conflicts: { status: "ok", count: 0, items: [] }, loadedEasyOnce: false,
    statusInFlight: false, statusTimer: null, lastSnapSig: null,
    sliderTimer: null, lastNavAt: 0, lastButtons0: 0, lastButtons1: 0, gpFocusEl: null,
  };

  function isProStandbyNoHw(snap) {
    if (snap && snap.connected !== false && !snap.is_mock && state.proDemoActive) state.proDemoActive = false;
    return Boolean(snap && snap.is_mock && snap.explicit_mock === false && !state.proDemoActive);
  }
  function maskStandbySnapshot(snap) {
    if (!snap || typeof snap !== "object") return snap;
    const mp = snap.multi_pad && typeof snap.multi_pad === "object" ? {
      ...snap.multi_pad, connected_count: 0, bt_bandwidth_warning: false,
      slots: Array.isArray(snap.multi_pad.slots) ? snap.multi_pad.slots.map((s) => (s && typeof s === "object" ? { ...s, connected: false, battery_percent: 0, battery_status: "unknown", connection_mode: "none" } : s)) : [],
    } : snap.multi_pad;
    const hl = snap.health_lab && typeof snap.health_lab === "object" ? { ...snap.health_lab, imu_calibrated: false, imu_calibration: { ...(snap.health_lab.imu_calibration || {}), available: false } } : snap.health_lab;
    return { ...snap, connected: false, is_mock: false, input: {}, output: { ...(snap.output || {}), tx_count: 0, last_wire_hex: "" }, multi_pad: mp, health_lab: hl };
  }
  window.DSB = window.DSB || {};
  window.DSB.isProStandbyNoHw = isProStandbyNoHw;
  window.DSB.maskStandbySnapshot = maskStandbySnapshot;

  function resolveInitialMode() {
    try { const qs = new URLSearchParams(window.location.search || "").get("mode"); if (VALID_MODES.has(qs)) return qs; } catch (_e) { /* fail closed */ }
    try { const sv = window.localStorage.getItem(LS_MODE_KEY); if (VALID_MODES.has(sv)) return sv; } catch (_e) { /* fail closed */ }
    return "simple";
  }
  function resolveInitialTheme() {
    try { const sv = window.localStorage.getItem(LS_THEME_KEY); if (VALID_THEMES.has(sv)) return sv; } catch (_e) { /* fail closed */ }
    return "dark";
  }
  const applyDocAttrs = () => {
    document.documentElement.setAttribute("data-ui-mode", state.mode);
    document.documentElement.setAttribute("data-theme", state.theme);
  };
  state.mode = resolveInitialMode();
  state.theme = resolveInitialTheme();
  applyDocAttrs();

  const api = () => window.DSB_API || window.DSB;
  const notify = (msg, kind = "info") => { const a = api(); if (a && typeof a.showAlert === "function") a.showAlert(msg, kind); };
  const clamp = (v, lo, hi, fb = 0) => (v === null || v === undefined || v === "" || typeof v === "boolean" || !Number.isFinite(Number(v)) ? fb : Math.max(lo, Math.min(hi, Math.round(Number(v)))));
  const rgbToHex = (rgb) => "#" + (Array.isArray(rgb) && rgb.length >= 3 ? rgb : [0, 112, 243]).slice(0, 3).map((c) => clamp(c, 0, 255, 0).toString(16).padStart(2, "0")).join("");
  const isSafeHttps = (u) => { try { return typeof u === "string" && new URL(u.trim()).protocol === "https:"; } catch (_e) { return false; } };

  function el(tag, props = {}, kids = []) {
    const n = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") n.className = v;
      else if (k === "textContent") n.textContent = v;
      else if (k === "checked" || k === "disabled" || k === "hidden") n[k] = Boolean(v);
      else if (k === "value") n.value = String(v);
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") n.setAttribute(k, String(v));
    });
    kids.forEach((c) => { if (c !== null && c !== undefined) n.append(c); });
    return n;
  }
  function svgEl(tag, attrs = {}, kids = []) {
    const n = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => { if (v !== undefined && v !== null && k.toLowerCase() !== "style") n.setAttribute(k, String(v)); });
    kids.forEach((c) => { if (c) n.append(c); });
    return n;
  }
  async function copyText(text, label) {
    try { if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") { await navigator.clipboard.writeText(text); notify(`${label}: скопировано в буфер обмена.`); return; } } catch (_e) { /* fallback */ }
    notify(`${label}: ${text}`);
  }

  function buildLiveDualSenseSvg() {
    const shapes = [
      ["rect", { x: 36, y: 10, width: 28, height: 17, rx: 5, fill: "#0f172a", stroke: "#475569" }], ["text", { x: 50, y: 22, "text-anchor": "middle", fill: "#e2e8f0", "font-size": 10, "font-weight": 700 }, "L2"],
      ["rect", { x: 70, y: 11, width: 76, height: 15, rx: 5, fill: "#0d1526", stroke: "#475569" }], ["rect", { id: "easy-svg-l2-fill", x: 70, y: 11, width: 0, height: 15, rx: 5, fill: "#38bdf8" }],
      ["rect", { id: "easy-svg-btn-l1", x: 80, y: 32, width: 56, height: 10, rx: 5, fill: "#1e293b", stroke: "#64748b" }], ["rect", { x: 294, y: 11, width: 76, height: 15, rx: 5, fill: "#0d1526", stroke: "#475569" }],
      ["rect", { id: "easy-svg-r2-fill", x: 294, y: 11, width: 0, height: 15, rx: 5, fill: "#fb7185" }], ["rect", { x: 376, y: 10, width: 28, height: 17, rx: 5, fill: "#0f172a", stroke: "#475569" }],
      ["text", { x: 390, y: 22, "text-anchor": "middle", fill: "#e2e8f0", "font-size": 10, "font-weight": 700 }, "R2"], ["rect", { id: "easy-svg-btn-r1", x: 304, y: 32, width: 56, height: 10, rx: 5, fill: "#1e293b", stroke: "#64748b" }],
      ["path", { d: "M90,46 C62,46 40,76 34,122 L24,206 C20,235 45,250 68,240 L114,191 L326,191 L372,240 C395,250 420,235 416,206 L406,122 C400,76 378,46 350,46 Z", fill: "#182338", stroke: "#64748b", "stroke-width": 2.2 }],
      ["path", { d: "M114,191 L126,144 C132,132 146,129 162,129 L278,129 C294,129 308,132 314,144 L326,191 Z", fill: "#0f172a", stroke: "#334155", "stroke-width": 1.3 }],
      ["path", { d: "M148,53 L292,53 L285,126 C284,129 281,130 278,130 L162,130 C159,130 156,129 155,126 Z", fill: "#1e293b", stroke: "#475569", "stroke-width": 1.8 }],
      ["path", { id: "easy-svg-lb-l", d: "M148,57 L154,123", stroke: "#0070f3", "stroke-width": 4.4, "stroke-linecap": "round" }], ["path", { id: "easy-svg-lb-r", d: "M292,57 L286,123", stroke: "#0070f3", "stroke-width": 4.4, "stroke-linecap": "round" }],
      ["rect", { id: "easy-svg-mute-led", x: 210, y: 156, width: 20, height: 5.5, rx: 2.75, fill: "#475569" }], ["rect", { id: "easy-svg-dpad-up", x: 93, y: 85, width: 14, height: 13, rx: 2.5, fill: "#334155" }],
      ["rect", { id: "easy-svg-dpad-down", x: 93, y: 114, width: 14, height: 13, rx: 2.5, fill: "#334155" }], ["rect", { id: "easy-svg-dpad-left", x: 79, y: 99, width: 13, height: 14, rx: 2.5, fill: "#334155" }],
      ["rect", { id: "easy-svg-dpad-right", x: 108, y: 99, width: 13, height: 14, rx: 2.5, fill: "#334155" }], ["circle", { id: "easy-svg-btn-tri", cx: 340, cy: 84, r: 10, fill: "#1e293b", stroke: "#10b981", "stroke-width": 1.8 }],
      ["circle", { id: "easy-svg-btn-cir", cx: 361, cy: 105, r: 10, fill: "#1e293b", stroke: "#f43f5e", "stroke-width": 1.8 }], ["circle", { id: "easy-svg-btn-cro", cx: 340, cy: 126, r: 10, fill: "#1e293b", stroke: "#38bdf8", "stroke-width": 1.8 }],
      ["circle", { id: "easy-svg-btn-squ", cx: 319, cy: 105, r: 10, fill: "#1e293b", stroke: "#c084fc", "stroke-width": 1.8 }], ["circle", { cx: 155, cy: 160, r: 25, fill: "#0b1220", stroke: "#475569", "stroke-width": 2 }],
      ["circle", { id: "easy-svg-ls-dot", cx: 155, cy: 160, r: 9.5, fill: "#38bdf8", stroke: "#bae6fd", "stroke-width": 1.4 }], ["circle", { cx: 285, cy: 160, r: 25, fill: "#0b1220", stroke: "#475569", "stroke-width": 2 }],
      ["circle", { id: "easy-svg-rs-dot", cx: 285, cy: 160, r: 9.5, fill: "#38bdf8", stroke: "#bae6fd", "stroke-width": 1.4 }],
    ];
    return svgEl("svg", { id: "easy-ds-svg", class: "disconnected", viewBox: "0 0 440 264", role: "img", "aria-label": "Интерактивная схема DualSense" },
      shapes.map(([t, a, txt]) => svgEl(t, a, txt ? [document.createTextNode(txt)] : [])));
  }

  function setMode(nextMode, persist = true) {
    if (!VALID_MODES.has(nextMode)) return;
    state.mode = nextMode;
    applyDocAttrs();
    if (persist) { try { window.localStorage.setItem(LS_MODE_KEY, nextMode); } catch (_e) { /* ignore */ } }
    window.DSB.setAttr($("easy-mode-simple"), "aria-pressed", String(nextMode === "simple"));
    window.DSB.setAttr($("easy-mode-pro"), "aria-pressed", String(nextMode === "pro"));
    const cPill = $("easy-conflict-pill");
    if (cPill) cPill.classList.toggle("hidden", nextMode !== "simple");
    const hBtn = $("easy-btn-help");
    if (hBtn) {
      hBtn.classList.toggle("hidden", nextMode !== "simple");
      if (nextMode !== "simple") {
        hBtn.setAttribute("aria-expanded", "false");
        const hd = $("easy-help-drawer"); if (hd) hd.classList.add("hidden");
      }
    }
    if (nextMode !== "simple") { clearGpFocus(); stopStatusPoll(); }
    if (nextMode === "simple") {
      startStatusPoll();
      if (!state.loadedEasyOnce) refreshEasyAll(); else refreshEasyStatus();
    }
    window.dispatchEvent(new CustomEvent("dsb:ui-mode-change", { detail: { mode: nextMode } }));
  }

  function setTheme(nextTheme, persist = true) {
    if (!VALID_THEMES.has(nextTheme)) return;
    state.theme = nextTheme;
    applyDocAttrs();
    if (persist) { try { window.localStorage.setItem(LS_THEME_KEY, nextTheme); } catch (_e) { /* ignore */ } }
    const btn = $("easy-theme-toggle");
    if (btn) {
      btn.textContent = nextTheme === "dark" ? "🌙" : "☀️";
      btn.setAttribute("aria-pressed", String(nextTheme === "light"));
      btn.setAttribute("aria-label", nextTheme === "dark" ? "Переключить на светлую тему" : "Переключить на тёмную тему");
    }
    window.dispatchEvent(new CustomEvent("dsb:theme-change", { detail: { theme: nextTheme } }));
  }

  function attachProTabTooltips() {
    const wsPill = $("pill-ws");
    if (wsPill) wsPill.setAttribute("title", "Локальная связь браузера с программой DualSense Bridge (не геймпад)");
    Object.entries(PRO_TAB_TOOLTIPS).forEach(([id, tip]) => { const b = $(id); if (b) b.setAttribute("title", tip); });
  }
  function syncProStandbyBtn(snap) {
    const btn = $("pro-btn-enable-mock");
    if (btn) btn.classList.toggle("hidden", !isProStandbyNoHw(snap));
  }
  function mountProStandbyControl() {
    const banner = $("hw-disconnect-banner");
    if (!banner || $("pro-btn-enable-mock")) return;
    const btn = el("button", { id: "pro-btn-enable-mock", type: "button", className: "btn btn-secondary btn-xs pro-standby-demo-btn hidden", textContent: "🧪 Включить Mock-симулятор" });
    btn.addEventListener("click", () => {
      state.proDemoActive = true; btn.classList.add("hidden");
      if (window.DSB && typeof window.DSB.rerenderProSnapshot === "function") window.DSB.rerenderProSnapshot();
      notify("Включён Mock-симулятор для Pro-режима (без физического DualSense).");
    });
    banner.append(btn);
  }

  function mountTopbarControls() {
    const topbar = document.querySelector(".topbar");
    if (!topbar || $("easy-topbar-controls")) return;
    const btnSimple = el("button", { id: "easy-mode-simple", type: "button", className: "easy-seg-btn", "aria-pressed": String(state.mode === "simple"), title: "Простой режим: автоподстройка под игры и моды в 1 клик", textContent: "⚡ Простой" });
    const btnPro = el("button", { id: "easy-mode-pro", type: "button", className: "easy-seg-btn", "aria-pressed": String(state.mode === "pro"), title: "Расширенный режим: графики курков, эквалайзер, телеметрия и диагностика", textContent: "🛠️ Pro" });
    const btnTheme = el("button", {
      id: "easy-theme-toggle", type: "button", className: "easy-icon-btn", "aria-pressed": String(state.theme === "light"),
      "aria-label": state.theme === "dark" ? "Переключить на светлую тему" : "Переключить на тёмную тему", textContent: state.theme === "dark" ? "🌙" : "☀️",
    });
    const btnHelp = el("button", {
      id: "easy-btn-help", type: "button", className: `easy-icon-btn${state.mode !== "simple" ? " hidden" : ""}`,
      "aria-expanded": "false", "aria-controls": "easy-help-drawer",
      title: "Простая справка: режимы, авто-уступка и моды", textContent: "❓ Помощь",
    });
    const conflictPill = el("button", {
      id: "easy-conflict-pill", type: "button", className: `pill pill-ok easy-conflict-btn${state.mode !== "simple" ? " hidden" : ""}`,
      "aria-expanded": "false", "aria-controls": "easy-conflict-drawer", textContent: "ПК готов ✓",
    });
    btnSimple.addEventListener("click", () => setMode("simple", true));
    btnPro.addEventListener("click", () => setMode("pro", true));
    btnTheme.addEventListener("click", () => setTheme(state.theme === "dark" ? "light" : "dark", true));
    btnHelp.addEventListener("click", () => {
      const dr = $("easy-help-drawer");
      if (dr) btnHelp.setAttribute("aria-expanded", String(!dr.classList.toggle("hidden")));
    });
    conflictPill.addEventListener("click", () => {
      const dr = $("easy-conflict-drawer");
      if (dr) conflictPill.setAttribute("aria-expanded", String(!dr.classList.toggle("hidden")));
    });
    topbar.append(el("div", { id: "easy-topbar-controls", className: "easy-topbar-controls" }, [
      el("div", { className: "easy-seg-group", role: "group", "aria-label": "Режим интерфейса" }, [btnSimple, btnPro]),
      btnTheme, btnHelp, conflictPill,
    ]));
  }

  function normalizeConflicts(raw) {
    if (Array.isArray(raw)) {
      const cnt = raw.filter((c) => c && c.level && c.level !== "ok" && c.level !== "info").length;
      return { status: cnt > 0 ? "warn" : "ok", count: cnt, items: raw };
    }
    if (raw && typeof raw === "object") {
      const items = Array.isArray(raw.items) ? raw.items : [];
      const count = Number.isFinite(Number(raw.count)) ? Number(raw.count) : items.length;
      return { status: String(raw.status || (count > 0 ? "warn" : "ok")), count, items };
    }
    return { status: "ok", count: 0, items: [] };
  }

  function renderConflicts() {
    const pill = $("easy-conflict-pill"), list = $("easy-conflict-list"), c = state.conflicts;
    if (pill) {
      const bad = c.count > 0;
      pill.textContent = bad ? `⚠ Внимание (${c.count})` : "ПК готов ✓";
      pill.className = `pill ${bad ? (c.status === "error" ? "pill-error" : "pill-warn") : "pill-ok"} easy-conflict-btn${state.mode !== "simple" ? " hidden" : ""}`;
    }
    if (!list) return;
    list.replaceChildren();
    if (!c.items.length) { list.append(el("p", { className: "hint", textContent: "Конфликтов не обнаружено — звук Windows, Steam Input и USB/BT работают штатно." })); return; }
    c.items.forEach((it) => {
      const lvl = it.level === "error" ? "badge-error" : it.level === "warn" ? "badge-warn" : "badge-info";
      const acts = [], uri = String(it.action_uri || "");
      const sUri = /^steam:\/\/nav\/games\/details\/\d{1,10}$/.test(uri) ? uri : (it.steam_app_id && /^\d{1,10}$/.test(String(it.steam_app_id)) ? `steam://nav/games/details/${it.steam_app_id}` : "");
      if (uri === "ms-settings:sound") {
        const b = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: "Скопировать ms-settings:sound" });
        b.addEventListener("click", () => copyText("ms-settings:sound", "Параметры звука Windows"));
        acts.push(b);
      } else if (sUri) {
        const b = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: "Скопировать steam:// ссылку" });
        b.addEventListener("click", () => copyText(sUri, "Свойства игры Steam"));
        acts.push(b);
      }
      list.append(el("div", { className: "list-item" }, [
        el("div", { className: "list-item-head" }, [el("strong", { textContent: it.title || it.code || "Предупреждение" }), el("span", { className: `badge ${lvl}`, textContent: String(it.level || "warn").toUpperCase() })]),
        el("p", { textContent: it.summary || "" }),
        it.recommendation ? el("p", { className: "warn-note", textContent: it.recommendation }) : null,
        acts.length ? el("div", { className: "btn-row wrap" }, acts) : null,
      ]));
    });
  }

  function renderDongleCard() {
    const d = state.dongle || { connection_kind: "none" };
    const kind = DONGLE_META[d.connection_kind] ? d.connection_kind : "none";
    const nonBootsel = kind === "none" && Boolean(d.pico_usb_detected) && !d.pico_bootsel_detected;
    const showUf2 = kind === "pico_bootsel" || Boolean(d.pico_bootsel_detected);
    const uf2Name = d.uf2_filename || "ds5-bridge-v0.8.0.uf2";
    const [bTxt, bCls, baseDesc] = nonBootsel
      ? ["Pico 2 W (не BOOTSEL)", "badge badge-warn", "Обнаружена Raspberry Pi Pico 2 W по USB, но не в режиме прошивки BOOTSEL. Отключите плату, зажмите кнопку BOOTSEL и подключите снова до появления диска RP2350 / RPI-RP2."]
      : DONGLE_META[kind];
    const descTxt = showUf2 && kind !== "pico_bootsel"
      ? `${baseDesc} Также обнаружена Raspberry Pi Pico 2 W в режиме BOOTSEL (RPI-RP2 / RP2350) — скопируйте ${uf2Name} вручную.`
      : baseDesc;
    window.DSB.setAttr($("easy-dongle-card"), "data-dongle-state", nonBootsel ? "pico_non_bootsel" : kind);
    window.DSB.setText($("easy-dongle-badge"), bTxt); window.DSB.setClass($("easy-dongle-badge"), bCls);
    window.DSB.setText($("easy-dongle-desc"), descTxt); window.DSB.setText($("easy-dongle-checked"), state.dongleCheckedAt);
    const linkEl = $("easy-dongle-link");
    if (linkEl) window.DSB.setAttr(linkEl, "href", isSafeHttps(d.uf2_url) ? d.uf2_url.trim() : UF2_DEFAULT_URL);
    const shaEl = $("easy-dongle-sha");
    if (shaEl) {
      shaEl.classList.toggle("hidden", !showUf2);
      if (showUf2) shaEl.textContent = d.uf2_sha256 ? `${uf2Name} · SHA-256: ${d.uf2_sha256}` : `Проверьте SHA-256 файла ${uf2Name} перед копированием на RPI-RP2 / RP2350.`;
    }
  }

  function updateCouchUi() {
    const btn = $("easy-btn-couch"), cCh = $("easy-chk-couch-chords"), cNv = $("easy-chk-couch-nav");
    const active = state.chordsEnabled || state.couchNavEnabled;
    if (btn) { btn.textContent = active ? "🛋️ Управление с дивана (вкл)" : "🛋️ Управление с дивана (выкл)"; btn.className = active ? "btn btn-primary" : "btn btn-secondary"; }
    if (cCh && cCh.checked !== state.chordsEnabled) cCh.checked = state.chordsEnabled;
    if (cNv && cNv.checked !== state.couchNavEnabled) cNv.checked = state.couchNavEnabled;
    if (!state.couchNavEnabled) clearGpFocus();
  }

  function updatePresetUi() {
    window.DSB.setText($("easy-active-preset-badge"), `Режим: ${PRESET_LBL[state.preset] || state.preset}`);
    FEEL_TILES.forEach(([id]) => window.DSB.setAttr($(`easy-tile-${id}`), "aria-pressed", String(state.preset === id)));
    [["easy-slider-triggers", "easy-val-triggers", state.triggerStrength], ["easy-slider-haptics", "easy-val-haptics", state.hapticsStrength]].forEach(([sid, lid, val]) => {
      const s = $(sid);
      if (s && document.activeElement !== s) { s.value = String(val); if (window.DSB && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(s); }
      window.DSB.setText($(lid), `${val}%`);
    });
    const ca = $("easy-chk-auto-adjust"); if (ca && document.activeElement !== ca) ca.checked = state.autoAdjust;
    const cs = $("easy-chk-autostart"); if (cs && document.activeElement !== cs) cs.checked = state.autostart;
  }

  function applyEasyConfig(cfg, fromPoll = false) {
    if (!cfg || typeof cfg !== "object") return;
    if (fromPoll && (state.sliderTimer || state.presetPostInFlight)) return;
    if (typeof cfg.preset === "string" && PRESET_LBL[cfg.preset]) state.preset = cfg.preset;
    if (cfg.trigger_strength !== undefined) state.triggerStrength = clamp(cfg.trigger_strength, 0, 100, state.triggerStrength);
    if (cfg.haptics_strength !== undefined) state.hapticsStrength = clamp(cfg.haptics_strength, 0, 100, state.hapticsStrength);
    if (typeof cfg.auto_profile_enabled === "boolean") state.autoAdjust = cfg.auto_profile_enabled;
    else if (typeof cfg.auto_adjust === "boolean") state.autoAdjust = cfg.auto_adjust;
    if (typeof cfg.chords_enabled === "boolean") state.chordsEnabled = cfg.chords_enabled;
    updatePresetUi(); updateCouchUi();
  }

  async function postEasyPreset(patch) {
    state.presetPostInFlight = (state.presetPostInFlight || 0) + 1;
    try {
      const res = await api().apiJson("/api/easy/preset", "POST", patch);
      const next = (res && res.easy) || res;
      if (next && typeof next === "object" && !state.sliderTimer) applyEasyConfig(next);
    } catch (err) { notify(err.message || String(err), "error"); }
    finally { state.presetPostInFlight = Math.max(0, (state.presetPostInFlight || 1) - 1); }
  }

  function formatStop(tf, side) {
    const s = tf && typeof tf === "object" ? tf[side] : null;
    if (!s || typeof s !== "object" || !Number.isFinite(Number(s.stop_location))) return "Свободен (S0)";
    const n = clamp(s.stop_location, 0, 9, 0);
    const st = String(s.motor_status || "idle");
    return `${STOP_STATUS_RU[st] || st} (S${n})`;
  }

  function renderHeroFromSnapshot(snap) {
    if (!snap) return;
    const inp = snap.input || {}, out = snap.output || {}, arb = snap.arbitration || {};
    const connected = snap.connected !== false;
    state.connected = connected; state.isMock = Boolean(snap.is_mock);
    const realConnected = connected && !state.isMock;
    if (realConnected && state.demoActive) state.demoActive = false;
    const showLive = realConnected || state.demoActive;
    const wBox = $("easy-waiting-box"); if (wBox) wBox.classList.toggle("hidden", showLive);
    const dBar = $("easy-demo-bar"); if (dBar) dBar.classList.toggle("hidden", !state.demoActive);
    const svg = $("easy-ds-svg"); if (svg) svg.classList.toggle("disconnected", !showLive);

    const useDemo = state.demoActive && !realConnected;
    const l2 = !showLive ? 0 : useDemo ? state.demoL2 : clamp(inp.l2, 0, 255, 0);
    const r2 = !showLive ? 0 : useDemo ? state.demoR2 : clamp(inp.r2, 0, 255, 0);
    const b0 = !showLive ? 0 : useDemo ? (state.demoButtons0 | (inp.buttons_0 || 0)) : (inp.buttons_0 || 0);
    const b1 = !showLive ? 0 : useDemo ? (state.demoButtons1 | (inp.buttons_1 || 0)) : (inp.buttons_1 || 0);
    const dp = !showLive ? 8 : (inp.dpad ?? 8);
    const hex = !showLive ? "#0070f3" : rgbToHex(out.lightbar_rgb);
    const setA = (id, k, v) => window.DSB.setAttr($(id), k, v);
    const setBtn = (id, on, col) => { const n = $(id); if (n) { n.setAttribute("fill", on ? col : "#1e293b"); n.classList.toggle("btn-pressed", Boolean(on)); } };

    setA("easy-svg-l2-fill", "width", Math.round((l2 / 255) * 76)); setA("easy-svg-r2-fill", "width", Math.round((r2 / 255) * 76));
    setA("easy-svg-ls-dot", "cx", 155 + (showLive ? Math.round((clamp(inp.lx, 0, 255, 128) - 128) / 8) : 0));
    setA("easy-svg-ls-dot", "cy", 160 + (showLive ? Math.round((clamp(inp.ly, 0, 255, 128) - 128) / 8) : 0));
    setA("easy-svg-rs-dot", "cx", 285 + (showLive ? Math.round((clamp(inp.rx, 0, 255, 128) - 128) / 8) : 0));
    setA("easy-svg-rs-dot", "cy", 160 + (showLive ? Math.round((clamp(inp.ry, 0, 255, 128) - 128) / 8) : 0));
    setA("easy-svg-lb-l", "stroke", hex); setA("easy-svg-lb-r", "stroke", hex);
    setBtn("easy-svg-btn-squ", b0 & 0x10, "#c084fc"); setBtn("easy-svg-btn-cro", b0 & 0x20, "#38bdf8");
    setBtn("easy-svg-btn-cir", b0 & 0x40, "#f43f5e"); setBtn("easy-svg-btn-tri", b0 & 0x80, "#10b981");
    setBtn("easy-svg-btn-l1", b1 & 0x01, "#38bdf8"); setBtn("easy-svg-btn-r1", b1 & 0x02, "#f43f5e");
    setA("easy-svg-dpad-up", "fill", (dp === 0 || dp === 1 || dp === 7) ? "#38bdf8" : "#334155"); setA("easy-svg-dpad-right", "fill", (dp === 1 || dp === 2 || dp === 3) ? "#38bdf8" : "#334155");
    setA("easy-svg-dpad-down", "fill", (dp === 3 || dp === 4 || dp === 5) ? "#38bdf8" : "#334155"); setA("easy-svg-dpad-left", "fill", (dp === 5 || dp === 6 || dp === 7) ? "#38bdf8" : "#334155");
    setA("easy-svg-mute-led", "fill", (showLive && (out.mute_led || inp.mic_muted)) ? "#f59e0b" : "#475569");

    const l2Bar = $("easy-l2-bar"), r2Bar = $("easy-r2-bar");
    if (l2Bar) l2Bar.value = l2; if (r2Bar) r2Bar.value = r2;
    window.DSB.setText($("easy-l2-pct"), `${Math.round((l2 / 255) * 100)}%`);
    window.DSB.setText($("easy-r2-pct"), `${Math.round((r2 / 255) * 100)}%`);
    const tf = !showLive ? null : useDemo
      ? { left: { stop_location: Math.round((l2 / 255) * 9), motor_status: l2 > 20 ? "resisting" : "idle" }, right: { stop_location: Math.round((r2 / 255) * 9), motor_status: r2 > 40 ? "weapon_wall" : "idle" } }
      : snap.trigger_feedback;
    window.DSB.setText($("easy-l2-stop"), formatStop(tf, "left"));
    window.DSB.setText($("easy-r2-stop"), formatStop(tf, "right"));

    const cm = String(arb.connection_mode || (snap.device && snap.device.connection_mode) || "none").toLowerCase();
    const [cTxt, cCls] = !showLive
      ? ["Ожидание геймпада", "badge badge-warn"]
      : state.demoActive
        ? ["Демо-режим (без геймпада)", "badge badge-accent"]
        : cm === "usb" ? ["USB-C / DS5Dongle", "badge badge-ok"]
          : cm === "bluetooth" ? ["Bluetooth", "badge badge-accent"] : ["Подключён", "badge badge-ok"];
    window.DSB.setText($("easy-live-conn-badge"), cTxt); window.DSB.setClass($("easy-live-conn-badge"), cCls);
    const bp = Number(inp.battery_percent);
    window.DSB.setText($("easy-live-battery-badge"), realConnected && Number.isFinite(bp) ? `🔋 ${Math.round(bp)}%` : "🔋 —");
    const gLbl = arb.active_game || arb.foreground_exe || "Рабочий стол";
    const statusTxt = !showLive
      ? "Геймпад не подключён · Подключите DualSense — мост подхватит его сам"
      : state.demoActive
        ? "Демо-режим · Двигайте ползунки ниже, чтобы проверить схему курков"
        : arb.yield_active ? `Игра: ${gLbl} · Игра сама управляет DualSense (авто-уступка)` : `Игра: ${gLbl} · Мост активен`;
    window.DSB.setText($("easy-live-status"), statusTxt);
    window.DSB.setAttr($("easy-btn-feel-test"), "title", realConnected ? "Отправить короткий безопасный импульс на DualSense" : "Подключите DualSense для теста отдачи в руках");
  }

  // --- P11: FOCUS-GATED GAMEPAD UI NAVIGATION (STRICTLY OFF BY DEFAULT, ZERO SendInput) ---
  function clearGpFocus() { if (state.gpFocusEl) { state.gpFocusEl.classList.remove("gp-focus"); state.gpFocusEl = null; } }
  function moveGpFocus(delta) {
    const root = $("easy-root");
    if (!root) return;
    const items = Array.from(root.querySelectorAll("button:not(:disabled), input:not(:disabled), select:not(:disabled), summary, a[href]"))
      .filter((n) => n.offsetParent !== null && !n.closest(".hidden"));
    if (!items.length) return;
    const idx = state.gpFocusEl ? items.indexOf(state.gpFocusEl) : -1;
    clearGpFocus();
    state.gpFocusEl = items[idx < 0 ? 0 : (idx + delta + items.length) % items.length];
    state.gpFocusEl.classList.add("gp-focus");
    if (typeof state.gpFocusEl.focus === "function") state.gpFocusEl.focus();
  }
  function handleCouchGamepadNav(snap) {
    if (!state.couchNavEnabled || state.mode !== "simple") { clearGpFocus(); return; }
    const focused = typeof document.hasFocus === "function" ? document.hasFocus() : true;
    if (!focused || document.hidden || (snap.arbitration && snap.arbitration.yield_active)) { clearGpFocus(); return; }
    const inp = snap.input || {}, b0 = inp.buttons_0 || 0, b1 = inp.buttons_1 || 0, dp = inp.dpad ?? 8;
    const now = performance.now(), lx = clamp(inp.lx, 0, 255, 128), ly = clamp(inp.ly, 0, 255, 128);
    if (now - state.lastNavAt >= 160) {
      if (dp === 2 || dp === 4 || lx > 200 || ly > 200) { moveGpFocus(1); state.lastNavAt = now; }
      else if (dp === 6 || dp === 0 || lx < 56 || ly < 56) { moveGpFocus(-1); state.lastNavAt = now; }
      else if ((b1 & 0x02) && !(state.lastButtons1 & 0x02)) { moveGpFocus(4); state.lastNavAt = now; }
      else if ((b1 & 0x01) && !(state.lastButtons1 & 0x01)) { moveGpFocus(-4); state.lastNavAt = now; }
    }
    if ((b0 & 0x20) && !(state.lastButtons0 & 0x20) && state.gpFocusEl) state.gpFocusEl.click();
    if ((b0 & 0x40) && !(state.lastButtons0 & 0x40)) {
      [["easy-couch-panel", "easy-btn-couch"], ["easy-conflict-drawer", "easy-conflict-pill"], ["easy-help-drawer", "easy-btn-help"]].forEach(([did, bid]) => {
        const n = $(did); if (n) n.classList.add("hidden");
        const b = $(bid); if (b) b.setAttribute("aria-expanded", "false");
      });
    }
    state.lastButtons0 = b0; state.lastButtons1 = b1;
  }

  function buildHeroCard() {
    const snapOrEmpty = () => (api().getLastSnapshot && api().getLastSnapshot()) || { connected: false, is_mock: state.isMock, input: {}, output: {}, arbitration: {} };
    const demoBtn = el("button", { id: "easy-btn-demo-mock", type: "button", className: "btn btn-secondary btn-xs", textContent: "🧪 Попробовать без геймпада (Demo)" });
    demoBtn.addEventListener("click", () => { state.demoActive = true; renderHeroFromSnapshot(snapOrEmpty()); });
    const dL2 = el("input", { id: "easy-demo-l2", type: "range", min: "0", max: "255", value: "0", "aria-label": "Демо курок L2" });
    const dR2 = el("input", { id: "easy-demo-r2", type: "range", min: "0", max: "255", value: "0", "aria-label": "Демо курок R2" });
    const pushDemo = () => {
      state.demoL2 = clamp(dL2.value, 0, 255, 0); state.demoR2 = clamp(dR2.value, 0, 255, 0);
      renderHeroFromSnapshot(snapOrEmpty());
      if (state.isMock) api().apiJson("/api/mock/input", "POST", { l2: state.demoL2, r2: state.demoR2, lx: 128, ly: 128 }).catch(() => {});
    };
    dL2.addEventListener("input", pushDemo); dR2.addEventListener("input", pushDemo);
    const dPress = el("button", { id: "easy-demo-btn-press", type: "button", className: "btn btn-secondary btn-xs", textContent: "Нажать ✕ / R1" });
    dPress.addEventListener("click", () => { state.demoButtons0 = state.demoButtons0 ? 0 : 0x20; state.demoButtons1 = state.demoButtons1 ? 0 : 0x02; pushDemo(); });
    const dExit = el("button", { id: "easy-demo-exit", type: "button", className: "btn btn-secondary btn-xs", textContent: "Выйти из демо" });
    dExit.addEventListener("click", () => {
      state.demoActive = false; state.demoL2 = 0; state.demoR2 = 0; state.demoButtons0 = 0; state.demoButtons1 = 0; dL2.value = "0"; dR2.value = "0"; renderHeroFromSnapshot(snapOrEmpty());
      if (state.isMock) api().apiJson("/api/mock/input", "POST", { l2: 0, r2: 0, lx: 128, ly: 128 }).catch(() => {});
    });
    const probeBtn = el("button", { id: "easy-btn-probe-dongle", type: "button", className: "btn btn-secondary btn-xs", textContent: "🔄 Проверить адаптер" });
    probeBtn.addEventListener("click", () => probeDongleNow(probeBtn));

    return el("article", { id: "easy-hero-card", className: "easy-card" }, [
      el("div", { className: "easy-card-head" }, [
        el("h2", { textContent: "Ваш DualSense" }),
        el("div", { className: "header-actions" }, [
          el("span", { id: "easy-live-conn-badge", className: "badge badge-warn", textContent: "Ожидание геймпада" }),
          el("span", { id: "easy-live-battery-badge", className: "badge badge-info", textContent: "🔋 —" }),
        ]),
      ]),
      el("div", { id: "easy-waiting-box", className: "easy-waiting-box" }, [
        el("h3", { textContent: "Подключите геймпад DualSense" }),
        el("p", { className: "hint", textContent: "Подключите DualSense по кабелю USB-C, через адаптер DS5Dongle или по Bluetooth — мост подхватит его сам и настроит курки под игру." }),
        el("div", { className: "btn-row wrap" }, [demoBtn]),
      ]),
      el("div", { className: "easy-svg-frame" }, [buildLiveDualSenseSvg()]),
      el("div", { className: "easy-trig-grid" }, [
        el("div", { className: "easy-trig-box" }, [
          el("div", { className: "easy-trig-head" }, [el("span", { textContent: "L2 (Прицел / Тормоз)" }), el("strong", { id: "easy-l2-pct", textContent: "0%" })]),
          el("progress", { id: "easy-l2-bar", max: "255", value: "0", "aria-label": "Ход курка L2" }),
          el("span", { id: "easy-l2-stop", className: "easy-stop-badge", textContent: "Свободен (S0)" }),
        ]),
        el("div", { className: "easy-trig-box" }, [
          el("div", { className: "easy-trig-head" }, [el("span", { textContent: "R2 (Спуск / Газ)" }), el("strong", { id: "easy-r2-pct", textContent: "0%" })]),
          el("progress", { id: "easy-r2-bar", max: "255", value: "0", "aria-label": "Ход курка R2" }),
          el("span", { id: "easy-r2-stop", className: "easy-stop-badge", textContent: "Свободен (S0)" }),
        ]),
      ]),
      el("p", { id: "easy-live-status", className: "hint mt-sm", textContent: "Геймпад не подключён · Подключите DualSense — мост подхватит его сам" }),
      el("div", { id: "easy-demo-bar", className: "easy-demo-bar hidden" }, [
        el("strong", { textContent: "Демо-режим (без геймпада) — проверка схемы и курков" }),
        el("div", { className: "form-grid" }, [el("label", { for: "easy-demo-l2" }, [el("span", { textContent: "Демо L2" }), dL2]), el("label", { for: "easy-demo-r2" }, [el("span", { textContent: "Демо R2" }), dR2])]),
        el("div", { className: "btn-row wrap" }, [dPress, dExit]),
      ]),
      el("div", { id: "easy-dongle-card", className: "easy-dongle-box", "data-dongle-state": "none" }, [
        el("div", { className: "easy-dongle-head" }, [el("strong", { textContent: "Подключение и адаптер DS5Dongle" }), el("span", { id: "easy-dongle-badge", className: DONGLE_META.none[1], textContent: DONGLE_META.none[0] })]),
        el("p", { id: "easy-dongle-desc", className: "hint", textContent: DONGLE_META.none[2] }),
        el("code", { id: "easy-dongle-sha", className: "easy-compact-code hidden", textContent: "" }),
        el("p", { id: "easy-dongle-pair", className: "easy-field-hint", textContent: "После прошивки ds5-bridge-v0.8.0.uf2: зажмите PS + Create/Share на DualSense, затем клик BOOTSEL на Pico 2 W (сканирование 30с); веб-настройка: ds5-0.8.awalol.eu.org." }),
        el("div", { className: "easy-dongle-actions" }, [probeBtn, el("a", { id: "easy-dongle-link", className: "btn btn-secondary btn-xs link-btn", href: UF2_DEFAULT_URL, target: "_blank", rel: "noopener noreferrer", textContent: "DS5Dongle v0.8.0 (GitHub) ↗" }), el("span", { id: "easy-dongle-checked", className: "easy-field-hint", textContent: "" })]),
      ]),
    ]);
  }

  function buildFeelAndCouchCard() {
    const chkAuto = el("input", { id: "easy-chk-auto-adjust", type: "checkbox", checked: true });
    const chkStart = el("input", { id: "easy-chk-autostart", type: "checkbox", checked: false });
    chkAuto.addEventListener("change", () => { state.autoAdjust = chkAuto.checked; postEasyPreset({ auto_profile_enabled: chkAuto.checked }); });
    chkStart.addEventListener("change", async () => {
      chkStart.disabled = true;
      try {
        const res = await api().apiJson("/api/easy/autostart", "POST", { enabled: chkStart.checked });
        state.autostart = Boolean(res && res.enabled !== undefined ? res.enabled : chkStart.checked);
        notify(state.autostart ? "Автозапуск с Windows включён." : "Автозапуск с Windows отключён.");
      } catch (err) { chkStart.checked = state.autostart; notify(err.message || String(err), "error"); }
      finally { chkStart.disabled = false; }
    });

    const tiles = FEEL_TILES.map(([id, title, desc]) => {
      const b = el("button", { id: `easy-tile-${id}`, type: "button", className: "easy-tile", "aria-pressed": String(id === state.preset), "data-preset": id }, [el("strong", { textContent: title }), el("span", { textContent: desc })]);
      b.addEventListener("click", () => { state.preset = id; updatePresetUi(); postEasyPreset({ preset: id, trigger_strength: state.triggerStrength, haptics_strength: state.hapticsStrength }); });
      return b;
    });
    const sTrig = el("input", { id: "easy-slider-triggers", type: "range", min: "0", max: "100", value: String(state.triggerStrength) });
    const sHap = el("input", { id: "easy-slider-haptics", type: "range", min: "0", max: "100", value: String(state.hapticsStrength) });
    const onSlide = () => {
      state.triggerStrength = clamp(sTrig.value, 0, 100, 80); state.hapticsStrength = clamp(sHap.value, 0, 100, 75);
      if (window.DSB && typeof window.DSB.syncRangeFill === "function") { window.DSB.syncRangeFill(sTrig); window.DSB.syncRangeFill(sHap); }
      updatePresetUi();
      if (state.sliderTimer) clearTimeout(state.sliderTimer);
      state.sliderTimer = setTimeout(() => { state.sliderTimer = null; postEasyPreset({ preset: state.preset, trigger_strength: state.triggerStrength, haptics_strength: state.hapticsStrength }); }, 140);
    };
    sTrig.addEventListener("input", onSlide); sHap.addEventListener("input", onSlide);

    const feelBtn = el("button", { id: "easy-btn-feel-test", type: "button", className: "btn btn-primary", title: "Подключите DualSense для теста отдачи в руках", textContent: "⚡ Тест в руках" });
    feelBtn.addEventListener("click", async () => {
      feelBtn.disabled = true;
      try {
        const res = await api().apiJson("/api/easy/feel-test", "POST", {});
        const fired = Boolean(res && (res.fired || res.triggered));
        if (res && res.reason === "no_controller") notify("Подключите DualSense, чтобы проверить отдачу в руках.", "warn");
        else if (!fired) notify(res && res.reason ? `Тест пропущен (${res.reason}).` : "Подключите DualSense, чтобы проверить отдачу в руках.", "warn");
        else notify("Короткий безопасный импульс отправлен на DualSense!");
      } catch (err) { notify(err.message || String(err), "error"); }
      finally { feelBtn.disabled = false; }
    });

    const couchBtn = el("button", { id: "easy-btn-couch", type: "button", className: "btn btn-secondary", "aria-expanded": "false", "aria-controls": "easy-couch-panel", textContent: "🛋️ Управление с дивана (выкл)" });
    const chkChords = el("input", { id: "easy-chk-couch-chords", type: "checkbox", checked: false });
    const chkNav = el("input", { id: "easy-chk-couch-nav", type: "checkbox", checked: false });
    chkChords.addEventListener("change", () => { state.chordsEnabled = chkChords.checked; updateCouchUi(); postEasyPreset({ chords_enabled: state.chordsEnabled }); });
    chkNav.addEventListener("change", () => { state.couchNavEnabled = chkNav.checked; updateCouchUi(); if (state.couchNavEnabled) notify("Навигация с геймпада включена (работает только когда окно в фокусе)."); });
    couchBtn.addEventListener("click", () => { const p = $("easy-couch-panel"); if (p) couchBtn.setAttribute("aria-expanded", String(!p.classList.toggle("hidden"))); });

    const couchPanel = el("div", { id: "easy-couch-panel", className: "easy-couch-panel hidden", role: "region", "aria-label": "Справка управления с дивана" }, [
      el("strong", { textContent: "🛋️ Управление с дивана (выключено по умолчанию)" }),
      el("p", { className: "hint", textContent: "Обе функции выключены по умолчанию, чтобы сочетания кнопок никогда не мешали в играх. Выбор пунктов меню работает только когда открыто это окно и не имитирует клавиатуру или мышь." }),
      el("div", { className: "easy-chord-grid" }, COUCH_CHORDS.map(([k, desc]) => el("div", { className: "easy-chord-item" }, [el("kbd", { textContent: k }), el("span", { textContent: desc })]))),
      el("label", { className: "checkbox-row" }, [chkChords, document.createTextNode("Включить сочетания на геймпаде (кнопка Mute + крестовина / Edge Fn)")]),
      el("label", { className: "checkbox-row" }, [chkNav, document.createTextNode("Включить навигацию по окну геймпадом (только когда окно активно)")]),
    ]);

    const btnCopyRec = el("button", { id: "easy-btn-recipe-copy", type: "button", className: "btn btn-secondary btn-xs", title: "Скопировать код DSB1 с текущими настройками курков", textContent: "📋 Скопировать код DSB1" });
    const btnPasteRec = el("button", { id: "easy-btn-recipe-paste", type: "button", className: "btn btn-secondary btn-xs", title: "Вставить чужой код DSB1 для применения настроек курков", textContent: "📥 Вставить код DSB1" });
    const recInput = el("input", { id: "easy-recipe-input", type: "text", placeholder: "Вставьте код DSB1:…", "aria-label": "Код рецепта DSB1" });
    const btnApplyRec = el("button", { id: "easy-btn-recipe-apply", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить" });
    const recBox = el("div", { id: "easy-recipe-box", className: "easy-inline-form hidden mt-sm" }, [recInput, btnApplyRec]);
    btnCopyRec.addEventListener("click", async () => {
      btnCopyRec.disabled = true;
      try {
        const out = ((api().getLastSnapshot && api().getLastSnapshot()) || {}).output || {};
        const body = out.left_trigger && out.right_trigger ? { left_trigger: out.left_trigger, right_trigger: out.right_trigger, name: `easy_${state.preset}` } : { profile_id: "default" };
        const res = await api().apiJson("/api/profiles/export-recipe", "POST", body);
        if (res && res.code) { recInput.value = res.code; await copyText(res.code, "Рецепт DSB1"); }
      } catch (err) { notify(err.message || String(err), "error"); }
      finally { btnCopyRec.disabled = false; }
    });
    btnPasteRec.addEventListener("click", () => { recBox.classList.toggle("hidden"); if (!recBox.classList.contains("hidden")) recInput.focus(); });
    btnApplyRec.addEventListener("click", () => applyRecipeCode(recInput.value.trim(), btnApplyRec));

    return el("article", { id: "easy-feel-card", className: "easy-card" }, [
      el("div", { className: "easy-card-head" }, [el("h2", { textContent: "Ощущения и автоматика" }), el("span", { id: "easy-active-preset-badge", className: "badge badge-accent", textContent: "Режим: Авто" })]),
      el("div", { className: "easy-toggle-row" }, [
        el("div", { className: "easy-toggle-item" }, [
          el("label", { className: "checkbox-row" }, [chkAuto, document.createTextNode("Автоподстройка под игры")]),
          el("span", { className: "easy-field-hint", textContent: "Сама включает нужный режим и вибрацию при запуске игры" }),
        ]),
        el("div", { className: "easy-toggle-item" }, [
          el("label", { className: "checkbox-row" }, [chkStart, document.createTextNode("Запуск с Windows")]),
          el("span", { className: "easy-field-hint", textContent: "Тихо запускается в трее вместе с ПК" }),
        ]),
      ]),
      el("div", { className: "easy-feel-grid", role: "group", "aria-label": "5 режимов ощущений" }, tiles),
      el("div", { className: "easy-sliders" }, [
        el("label", { for: "easy-slider-triggers", className: "slider-label" }, [
          el("span", { className: "label-head" }, [el("span", { textContent: "Сила курков" }), el("span", { id: "easy-val-triggers", className: "slider-val", textContent: "80%" })]),
          sTrig, el("span", { className: "easy-field-hint", textContent: "Насколько тугими будут L2 и R2" }),
        ]),
        el("label", { for: "easy-slider-haptics", className: "slider-label" }, [
          el("span", { className: "label-head" }, [el("span", { textContent: "Сила вибрации" }), el("span", { id: "easy-val-haptics", className: "slider-val", textContent: "75%" })]),
          sHap, el("span", { className: "easy-field-hint", textContent: "Общая интенсивность отдачи в руках" }),
        ]),
      ]),
      el("div", { className: "btn-row wrap" }, [feelBtn, couchBtn]), couchPanel,
      el("div", { className: "easy-recipe-bar" }, [el("span", { className: "hint", textContent: "Поделиться настройками курков:" }), btnCopyRec, btnPasteRec]),
      el("span", { className: "easy-field-hint", textContent: "Короткий код DSB1 хранит настройки L2/R2 — отправьте другу или вставьте чужой" }),
      recBox,
    ]);
  }

  async function applyRecipeCode(code, btn) {
    if (!code || !code.startsWith("DSB1:")) { notify("Рецепт должен начинаться с префикса DSB1:", "warn"); return; }
    if (btn) btn.disabled = true;
    try {
      await api().apiJson("/api/profiles/import-recipe", "POST", { code, apply_now: true });
      notify("Рецепт DSB1 успешно применён!");
      const b = $("easy-hash-recipe-banner"); if (b) b.classList.add("hidden");
    } catch (err) { notify(err.message || String(err), "error"); }
    finally { if (btn) btn.disabled = false; }
  }

  function checkRecipeHash() {
    const m = String(window.location.hash || "").match(/^#recipe=(DSB1:[A-Za-z0-9_-]{8,2048})$/);
    const banner = $("easy-hash-recipe-banner");
    if (!m || !banner) return;
    state.pendingHashRecipe = m[1];
    banner.classList.remove("hidden");
  }

  function buildHelpDrawer() {
    const closeBtn = el("button", { id: "easy-btn-help-close", type: "button", className: "btn btn-secondary btn-xs", textContent: "Скрыть справку" });
    closeBtn.addEventListener("click", () => {
      const dr = $("easy-help-drawer"); if (dr) dr.classList.add("hidden");
      const hb = $("easy-btn-help"); if (hb) hb.setAttribute("aria-expanded", "false");
    });
    return el("section", { id: "easy-help-drawer", className: "easy-card hidden", "aria-label": "Справка и словарь терминов" }, [
      el("div", { className: "easy-card-head" }, [el("h2", { textContent: "❓ Простая справка DualSense Bridge" }), closeBtn]),
      el("div", { className: "easy-help-grid" }, HELP_ITEMS.map(([q, a]) => el("article", { className: "easy-help-item" }, [el("strong", { textContent: q }), el("p", { textContent: a })]))),
    ]);
  }

  function mountEasyRoot() {
    const main = $("main-content");
    if (!main || $("easy-root")) return;
    const gamesHost = el("div", { id: "easy-games-root" });
    const hashApplyBtn = el("button", { id: "easy-btn-apply-hash-recipe", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить рецепт" });
    hashApplyBtn.addEventListener("click", () => { if (state.pendingHashRecipe) applyRecipeCode(state.pendingHashRecipe, hashApplyBtn); });
    const root = el("section", { id: "easy-root", className: "easy-shell", "aria-label": "Простой режим DualSense Bridge" }, [
      el("section", { id: "easy-conflict-drawer", className: "easy-card hidden", "aria-label": "Диагностика конфликтов ПК" }, [
        el("div", { className: "easy-card-head" }, [el("h2", { textContent: "Проверка ПК и конфликтов" })]),
        el("div", { id: "easy-conflict-list", className: "card-list" }),
      ]),
      buildHelpDrawer(),
      el("div", { id: "easy-hash-recipe-banner", className: "easy-banner hidden", role: "region", "aria-label": "Рецепт из ссылки" }, [
        el("strong", { textContent: "📥 Найден рецепт DSB1 в адресной строке" }),
        el("div", { className: "btn-row wrap" }, [hashApplyBtn]),
      ]),
      el("div", { className: "easy-grid" }, [buildHeroCard(), buildFeelAndCouchCard()]),
      gamesHost,
    ]);
    const alertEl = $("banner-alert");
    if (alertEl && alertEl.parentNode === main) alertEl.after(root); else main.prepend(root);
    if (window.DSB_EASY_GAMES && typeof window.DSB_EASY_GAMES.mount === "function") window.DSB_EASY_GAMES.mount(gamesHost);
    if (window.DSB && typeof window.DSB.syncAllRangeFills === "function") window.DSB.syncAllRangeFills(root);
    renderConflicts(); renderDongleCard(); updatePresetUi(); updateCouchUi(); checkRecipeHash();
  }

  function applyStatusPayload(st) {
    if (!st || typeof st !== "object") return;
    if (st.easy) applyEasyConfig(st.easy, true);
    if (st.dongle && typeof st.dongle === "object") state.dongle = st.dongle;
    if (st.conflicts !== undefined) state.conflicts = normalizeConflicts(st.conflicts);
    if (typeof st.autostart_enabled === "boolean") state.autostart = st.autostart_enabled;
    renderConflicts(); renderDongleCard(); updatePresetUi();
    if (window.DSB_EASY_GAMES && typeof window.DSB_EASY_GAMES.onStatus === "function") window.DSB_EASY_GAMES.onStatus(st);
  }

  async function probeDongleNow(btn) {
    const a = api();
    if (!a || typeof a.apiJson !== "function") return;
    if (btn) btn.disabled = true;
    try {
      const st = await a.apiJson("/api/easy/status");
      const now = new Date(), pad = (n) => String(n).padStart(2, "0");
      state.dongleCheckedAt = `Проверено в ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
      applyStatusPayload(st);
      const kind = DONGLE_META[state.dongle.connection_kind] ? state.dongle.connection_kind : "none";
      const nonBootsel = kind === "none" && Boolean(state.dongle.pico_usb_detected) && !state.dongle.pico_bootsel_detected;
      const [msg, level] = nonBootsel
        ? ["Найдена Raspberry Pi Pico 2 W по USB (не BOOTSEL) — переподключите с зажатой кнопкой BOOTSEL.", "warn"]
        : (DONGLE_PROBE_TOAST[kind] || DONGLE_PROBE_TOAST.none);
      notify(msg, level);
    } catch (err) { notify(err.message || String(err), "error"); }
    finally { if (btn) btn.disabled = false; }
  }

  async function refreshEasyStatus() {
    const a = api();
    if (state.mode !== "simple" || state.statusInFlight || !a || typeof a.apiJson !== "function") return;
    state.statusInFlight = true;
    try { applyStatusPayload(await a.apiJson("/api/easy/status")); } catch (_e) { /* tolerate unmounted /api/easy/status */ }
    finally { state.statusInFlight = false; }
  }
  function startStatusPoll() {
    if (state.statusTimer === null) state.statusTimer = window.setInterval(() => { if (state.mode === "simple" && !document.hidden) refreshEasyStatus(); }, 3000);
  }
  function stopStatusPoll() { if (state.statusTimer !== null) { window.clearInterval(state.statusTimer); state.statusTimer = null; } }

  async function refreshEasyAll() {
    if (state.mode !== "simple") return;
    state.loadedEasyOnce = true;
    await refreshEasyStatus();
    if (window.DSB_EASY_GAMES && typeof window.DSB_EASY_GAMES.refresh === "function") await window.DSB_EASY_GAMES.refresh();
  }

  window.DSB_EASY = {
    onSnapshot(snap) {
      if (!snap) return;
      syncProStandbyBtn(snap);
      if (!$("easy-root")) return;
      renderHeroFromSnapshot(snap); handleCouchGamepadNav(snap);
      const arb = snap.arbitration || {};
      const sig = `${arb.foreground_exe || ""}|${arb.active_game_id || ""}|${Boolean(snap.connected && !snap.is_mock)}`;
      if (state.lastSnapSig === null) state.lastSnapSig = sig;
      else if (sig !== state.lastSnapSig) {
        state.lastSnapSig = sig;
        if (state.mode === "simple") refreshEasyStatus();
      }
    },
    setMode, setTheme,
    setPresetLocal(preset) { if (PRESET_LBL[preset]) { state.preset = preset; updatePresetUi(); } },
    refresh: refreshEasyAll, refreshStatus: refreshEasyStatus,
    getState: () => ({
      mode: state.mode, theme: state.theme, preset: state.preset, triggerStrength: state.triggerStrength,
      hapticsStrength: state.hapticsStrength, autoAdjust: state.autoAdjust, autostart: state.autostart,
      chordsEnabled: state.chordsEnabled, couchNavEnabled: state.couchNavEnabled, demoActive: state.demoActive,
      proDemoActive: state.proDemoActive, dongleCheckedAt: state.dongleCheckedAt,
      dongleState: state.dongle.connection_kind || "none", gpFocusId: state.gpFocusEl ? state.gpFocusEl.id || state.gpFocusEl.tagName : null,
    }),
  };

  window.addEventListener("blur", clearGpFocus);
  window.addEventListener("hashchange", checkRecipeHash);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) clearGpFocus();
    else if (state.mode === "simple") refreshEasyStatus();
  });
  window.addEventListener("DOMContentLoaded", () => {
    mountTopbarControls(); mountEasyRoot(); mountProStandbyControl(); attachProTabTooltips();
    const lastSnap = api() && typeof api().getLastSnapshot === "function" ? api().getLastSnapshot() : null;
    if (lastSnap) {
      syncProStandbyBtn(lastSnap);
      renderHeroFromSnapshot(lastSnap);
      if (window.DSB && typeof window.DSB.rerenderProSnapshot === "function") window.DSB.rerenderProSnapshot();
    }
    if (state.mode === "simple") { startStatusPoll(); refreshEasyAll(); }
  });
})();
