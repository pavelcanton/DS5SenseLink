/* DS5SenseLink v0.8.4 — F1 Hardware Mixer/Channel Test, A2T Recoil, F8 Sim Ext & Companion Tools (CSP-safe) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const SVG_NS = "http://www.w3.org/2000/svg";

  const A2T_COPY = {
    ru: {
      title: "Отдача курков от звука (A2T, опционально)",
      badges: ["Экспериментально", "Выкл по умолчанию", "Для шутеров / экшена", "BT ≤10 Гц"],
      hint: "Реактивный импульс на адаптивные триггеры от пиков игрового звука (только официальные опкоды 0x21/0x25/0x26, EMA-подавление шума и лимит частоты BT). Выключено по умолчанию.",
      toggle: "Включить Audio-to-Trigger (Opt-in)", relGate: "Защита шестерён (не менять на нажатом курке)", adsOnly: "Только при прицеливании L2 (ADS)",
      targetLbl: "Триггер", styleLbl: "Стиль эффекта", saveBtn: "Сохранить A2T", testBtn: "Тест импульса",
      peakLbl: "Пик сигнала A2T", emaLbl: "EMA уровень шума", pulsesLbl: "Импульсы", limitedLbl: "Лимит срабатыв.", maxHzLbl: "Лимит Гц", hzUnit: "Гц",
      badgeOff: "Выкл", badgeArmed: "Готов (Opt-in)", badgePulse: "ИМПУЛЬС",
      targets: { r2: "R2 (Правый)", l2: "L2 (Левый)", both: "Оба (L2 + R2)" },
      styles: { recoil_kick: "Отдача (0x25 Weapon)", vibration_burst: "Вибро-импульс (0x26)", heavy_wall: "Тяжёлая стена (0x21 Feedback)" },
      sliders: { thr: "Порог (0.05..0.95)", delta: "Скачок пика (0..0.8)", str: "Сила (1..8)", cool: "Пауза, мс (50..2000)", pulse: "Импульс, мс (60..1000)", bthz: "Лимит BT, Гц (1..10)" },
      langBtn: "EN", langAria: "Переключить язык карточки Audio-to-Trigger на английский", stateOn: "ВКЛ", stateOff: "ВЫКЛ",
      kickFired: (style, tgt, cnt) => `A2T Test Kick сработал (${style} → ${tgt}, импульсов: ${cnt}).`,
      kickSuppressed: "A2T Test Kick подавлен порогом / cooldown / rate-limit.",
      kickDisabled: "A2T выключен (Opt-in). Включите переключатель для теста импульса.",
    },
    en: {
      title: "Audio-to-Trigger Recoil (Opt-in)",
      badges: ["Experimental", "Opt-in", "Best for Shooters/Action", "BT ≤10 Hz"],
      hint: "Transient audio-driven adaptive trigger pulses (official opcodes 0x21/0x25/0x26 only, adaptive EMA floor, BT Hz guard). Strictly OFF by default.",
      toggle: "Enable Audio-to-Trigger (Opt-in)", relGate: "Gear Protection (release-safe gate)", adsOnly: "Only while aiming L2 (ADS)",
      targetLbl: "Target Trigger", styleLbl: "Effect Style", saveBtn: "Save A2T Settings", testBtn: "Test Kick",
      peakLbl: "A2T Last Peak", emaLbl: "EMA Noise Floor", pulsesLbl: "Pulses", limitedLbl: "Rate-Limited", maxHzLbl: "Max Hz", hzUnit: "Hz",
      badgeOff: "OFF", badgeArmed: "Armed", badgePulse: "PULSE",
      targets: { r2: "R2 (Right)", l2: "L2 (Left)", both: "Both (L2 + R2)" },
      styles: { recoil_kick: "Recoil Kick (0x25 Weapon)", vibration_burst: "Vibration Burst (0x26)", heavy_wall: "Heavy Wall (0x21 Feedback)" },
      sliders: { thr: "Threshold (0.05..0.95)", delta: "Transient Delta (0..0.8)", str: "Strength (1..8)", cool: "Cooldown ms (50..2000)", pulse: "Pulse ms (60..1000)", bthz: "BT Max Hz (1..10)" },
      langBtn: "RU", langAria: "Switch Audio-to-Trigger card language to Russian", stateOn: "ON", stateOff: "OFF",
      kickFired: (style, tgt, cnt) => `A2T Test Kick fired (${style} → ${tgt}, pulses: ${cnt}).`,
      kickSuppressed: "A2T Test Kick suppressed by threshold / cooldown / rate-limit.",
      kickDisabled: "A2T is OFF (Opt-in). Enable the toggle to test a recoil pulse.",
    },
  };

  const COMPANION_COPY = {
    ru: {
      title: "Внешние сопутствующие инструменты (вне рамок DS5SenseLink)",
      badge: "Политика: без драйверов / без прошивки",
      langBtn: "EN",
      langAria: "Переключить язык карточки внешних инструментов на английский",
      policy: "DS5SenseLink намеренно НЕ включает прошивальщики NVS-памяти, драйверы ядра (ViGEm/HidHide) и тяжёлые аудио-комбайны: наша политика — 0 драйверов ядра, 0 рискованных записей в контроллер, 0 опасных опкодов 0xFC–0xFE и полная безопасность для античитов. Для задач ниже используйте профильные внешние инструменты:",
      overlayTitle: "Встроенный прозрачный HUD для OBS / стримов (/overlay)",
      overlayDesc: "Откройте локальный OBS Browser Source без рамок и скриптов сторонних сайтов (поддерживает ?compact=1&show=triggers,haptics,gyro,battery).",
      overlayLink: "Открыть оверлей OBS (/overlay) ↗",
      tools: [
        {
          title: "Калибровка стиков / TMR (запись в NVS-память)",
          badge: "WebHID · Вне скоупа",
          badgeCls: "badge-warn",
          desc: "Аппаратная калибровка центра и диапазона стиков (включая замену на Hall/TMR) напрямую в NVS DualSense через браузерный WebHID.",
          links: [{ label: "dualshock-tools.github.io ↗", url: "https://dualshock-tools.github.io/" }],
        },
        {
          title: "Официальная прошивка и профили DualSense Edge (EEPROM)",
          badge: "Официально от Sony",
          badgeCls: "badge-ok",
          desc: "Официальное приложение Sony PlayStation Accessories для обновления прошивки контроллера и записи встроенных профилей DualSense Edge.",
          links: [{ label: "Sony PlayStation Accessories ↗", url: "https://controller.dl.playstation.net/controller/lang/en/2100004.html" }],
        },
        {
          title: "Эмуляция виртуального геймпада X360 / DS4 (драйвер ядра)",
          badge: "⚠ Драйвер ядра / Античит",
          badgeCls: "badge-error",
          desc: "Для старых игр без DirectInput/DualSense. Требует драйверы ядра ViGEmBus и HidHide — учитывайте ограничения античитов (Vanguard / Ricochet / BattlEye / EAC).",
          links: [
            { label: "DS4Windows (архив / legacy) ↗", url: "https://github.com/schmaldeo/DS4Windows" },
            { label: "ViGEmBus (архив / EOL) ↗", url: "https://github.com/nefarius/ViGEmBus" },
            { label: "HidHide ↗", url: "https://github.com/nefarius/HidHide" },
          ],
        },
        {
          title: "ИИ-шумоподавление микрофона",
          badge: "Внешний аудио-стек",
          badgeCls: "badge-info",
          desc: "Для нейросетевого шумоподавления поверх встроенного Click-Proof Mic DSP используйте профильные системные решения.",
          links: [
            { label: "NVIDIA Broadcast ↗", url: "https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/" },
            { label: "Krisp ↗", url: "https://krisp.ai/" },
            { label: "SteelSeries Sonar ↗", url: "https://steelseries.com/gg/sonar" },
          ],
        },
      ],
    },
    en: {
      title: "Companion & Out-of-Scope External Tools",
      badge: "Policy: Zero-Driver / Zero-Flash",
      langBtn: "RU",
      langAria: "Switch companion tools card language to Russian",
      policy: "DS5SenseLink intentionally refuses to bundle NVS flashers, kernel drivers, or bloated audio suites: zero kernel drivers, zero controller flash writes, zero dangerous 0xFC–0xFE opcodes, and strict anti-cheat hygiene. Use these trusted external tools when needed:",
      overlayTitle: "Built-in Transparent OBS / Streamer HUD (/overlay)",
      overlayDesc: "Native local OBS Browser Source with transparent background (?compact=1&show=triggers,haptics,gyro,battery).",
      overlayLink: "Open OBS Overlay (/overlay) ↗",
      tools: [
        {
          title: "Stick / TMR NVS Flash Calibration",
          badge: "WebHID · Out of Scope",
          badgeCls: "badge-warn",
          desc: "Hardware stick center and range calibration (including Hall/TMR stick swaps) written to DualSense NVS flash via browser WebHID.",
          links: [{ label: "dualshock-tools.github.io ↗", url: "https://dualshock-tools.github.io/" }],
        },
        {
          title: "Official Firmware & DualSense Edge EEPROM Profiles",
          badge: "Official Sony Tool",
          badgeCls: "badge-ok",
          desc: "Official Sony PlayStation Accessories utility for firmware updates and onboard DualSense Edge EEPROM profile slots.",
          links: [{ label: "Sony PlayStation Accessories ↗", url: "https://controller.dl.playstation.net/controller/lang/en/2100004.html" }],
        },
        {
          title: "X360 / DS4 Virtual Controller Emulation (Kernel Driver)",
          badge: "⚠ Kernel Driver / Anti-Cheat",
          badgeCls: "badge-error",
          desc: "For legacy games needing XInput emulation. Requires kernel drivers (ViGEmBus + HidHide) — check anti-cheat compatibility (Vanguard / EAC / BattlEye).",
          links: [
            { label: "DS4Windows (Archived / Legacy) ↗", url: "https://github.com/schmaldeo/DS4Windows" },
            { label: "ViGEmBus (Archived / EOL) ↗", url: "https://github.com/nefarius/ViGEmBus" },
            { label: "HidHide ↗", url: "https://github.com/nefarius/HidHide" },
          ],
        },
        {
          title: "Microphone AI Noise Suppression",
          badge: "External Audio Suite",
          badgeCls: "badge-info",
          desc: "For neural voice isolation beyond our built-in Click-Proof Mic DSP, pair with a dedicated audio noise-suppression suite.",
          links: [
            { label: "NVIDIA Broadcast ↗", url: "https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/" },
            { label: "Krisp ↗", url: "https://krisp.ai/" },
            { label: "SteelSeries Sonar ↗", url: "https://steelseries.com/gg/sonar" },
          ],
        },
      ],
    },
  };

  let a2tLang = "ru";
  let companionLang = "ru";
  let mixerSendTimer = null;
  let mixerDragging = false;
  let mixerInFlight = 0;
  const dirtyMixerFields = new Set();
  const mixerFieldGen = new Map();
  let a2tDirty = false, a2tInFlight = 0, a2tEditGen = 0, lastA2tState = null;
  const a2tUi = { relLbl: null, adsLbl: null, sliders: {} };

  const MIXER_FIELDS = [
    ["speaker_volume", "hw-speaker-volume", "lbl-hw-spk"],
    ["headphone_volume", "hw-headphone-volume", "lbl-hw-hp"],
    ["mic_volume", "hw-mic-volume", "lbl-hw-mic"],
    ["audio_control", "hw-audio-control", "lbl-hw-ac1"],
    ["audio_control2", "hw-audio-control2", "lbl-hw-ac2"],
    ["led_brightness", "hw-led-brightness", null],
    ["motor_power_reduction", "hw-motor-power-reduction", "lbl-hw-mpr"],
  ];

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

  function svgEl(tag, attrs = {}, children = []) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") {
        node.setAttribute(k, String(v));
      }
    });
    children.forEach((c) => node.append(c));
    return node;
  }

  function makeSlider(id, lblId, title, min, max, value, step = "1") {
    const inp = el("input", { id, type: "range", min: String(min), max: String(max), step: String(step), value: String(value) });
    const valEl = el("span", { id: lblId, className: "slider-val", textContent: String(value) });
    inp.addEventListener("input", () => window.DSB.setText(valEl, inp.value));
    if (window.DSB && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(inp);
    return el("label", { className: "slider-label" }, [
      el("span", { className: "label-head" }, [el("span", { textContent: title }), valEl]),
      inp,
    ]);
  }

  function makeSelect(id, options) {
    const sel = el("select", { id });
    options.forEach(([v, t]) => sel.append(el("option", { value: v, textContent: t })));
    return sel;
  }

  // --- F1: HARDWARE MIXER & CHANNEL TEST CARD ---
  function readMixerPayload(fieldFilter = null) {
    const body = {};
    MIXER_FIELDS.forEach(([key, id]) => {
      if (fieldFilter && !fieldFilter.has(key)) return;
      const node = $(id);
      if (node) body[key] = Number(node.value);
    });
    return body;
  }

  async function applyHardwareMixer(silent, partialKeys = null) {
    const keys = partialKeys ? Array.from(partialKeys) : MIXER_FIELDS.map(([k]) => k);
    if (!keys.length) return;
    const payload = readMixerPayload(partialKeys ? new Set(keys) : null);
    const snapGens = new Map(keys.map((k) => [k, mixerFieldGen.get(k) || 0]));
    mixerInFlight += 1;
    const failedKeys = new Set();
    try {
      await window.DSB.apiJson("/api/output", "POST", payload);
      keys.forEach((k) => {
        if ((mixerFieldGen.get(k) || 0) === snapGens.get(k)) dirtyMixerFields.delete(k);
      });
      if (!silent) window.DSB.showAlert("Параметры аппаратного микшера DualSense применены.");
    } catch (err) {
      keys.forEach((k) => {
        if ((mixerFieldGen.get(k) || 0) === snapGens.get(k)) {
          dirtyMixerFields.delete(k);
          failedKeys.add(k);
        }
      });
      throw err;
    } finally {
      mixerInFlight = Math.max(0, mixerInFlight - 1);
      if (failedKeys.size && window.DSB.lastSnapshot && window.DSB.lastSnapshot.output) {
        syncHardwareMixerFromSnapshot(window.DSB.lastSnapshot.output, true, failedKeys);
      }
    }
  }

  function scheduleMixerLiveApply() {
    if (mixerSendTimer !== null) clearTimeout(mixerSendTimer);
    mixerSendTimer = setTimeout(() => {
      mixerSendTimer = null;
      const toSend = new Set(dirtyMixerFields);
      applyHardwareMixer(true, toSend).catch((err) => window.DSB.showAlert(err.message || String(err), "error"));
    }, 120);
  }

  function buildHardwareMixerCard() {
    const ledSel = makeSelect("hw-led-brightness", [
      ["0", "Высокая (0x00)"],
      ["1", "Средняя (0x01)"],
      ["2", "Низкая (0x02)"],
    ]);
    const grid = el("div", { className: "form-grid" }, [
      makeSlider("hw-speaker-volume", "lbl-hw-spk", "Громкость динамика (0..255)", 0, 255, 100),
      makeSlider("hw-headphone-volume", "lbl-hw-hp", "Громкость наушников (0..127)", 0, 127, 90),
      makeSlider("hw-mic-volume", "lbl-hw-mic", "Усиление микрофона (0..64)", 0, 64, 48),
      makeSlider("hw-audio-control", "lbl-hw-ac1", "Маршрутизация аудио 1 (0..255)", 0, 255, 0),
      makeSlider("hw-audio-control2", "lbl-hw-ac2", "Маршрутизация аудио 2 (0..255)", 0, 255, 0),
      el("label", {}, [document.createTextNode("Яркость LED"), ledSel]),
      makeSlider("hw-motor-power-reduction", "lbl-hw-mpr", "Ослабление моторов (0..255)", 0, 255, 0),
    ]);

    const applyBtn = el("button", { id: "btn-hw-mixer-apply", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить микшер" });
    applyBtn.addEventListener("click", window.DSB.safeButtonAction(applyBtn, () => applyHardwareMixer(false)));
    const routePresets = [["0x08", 0x08, "Наушники (0x08)"], ["0x28", 0x28, "Динамик+Наушники (0x28)"], ["0x38", 0x38, "Динамик (0x38)"]].map(([, val, lbl]) => {
      const b = el("button", { type: "button", className: "btn btn-ghost btn-xs", textContent: lbl });
      b.addEventListener("click", window.DSB.safeButtonAction(b, async () => {
        const ac = $("hw-audio-control");
        if (ac) { ac.value = String(val); window.DSB.setText($("lbl-hw-ac1"), String(val)); if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(ac); }
        dirtyMixerFields.add("audio_control"); mixerFieldGen.set("audio_control", (mixerFieldGen.get("audio_control") || 0) + 1);
        await applyHardwareMixer(false, new Set(["audio_control"]));
      }));
      return b;
    });

    const chTargets = [["vcm_left", "VCM L"], ["vcm_right", "VCM R"], ["vcm_both", "VCM оба"], ["usb_speaker_left", "USB-динамик L [только USB]"], ["usb_speaker_right", "USB-динамик R [только USB]"]];
    const testResult = el("div", { id: "channel-test-result", className: "hint painter-status", role: "status", "aria-live": "polite", textContent: "Нажмите кнопку теста для проверки изолированного канала VCM или USB-динамика." });
    const chButtons = chTargets.map(([target, label]) => {
      const btn = el("button", { id: `btn-ch-${target}`, type: "button", className: "btn btn-secondary btn-xs", textContent: label });
      btn.addEventListener("click", window.DSB.safeButtonAction(btn, async () => {
        const res = await window.DSB.apiJson("/api/audio/channel-test", "POST", { target, duration_ms: 350, gain: 0.6 });
        const standby = typeof window.DSB.isProStandbyNoHw === "function" && window.DSB.isProStandbyNoHw(window.DSB.lastSnapshot);
        const reasonRu = window.DSB_RU && typeof window.DSB_RU.translateReason === "function" ? window.DSB_RU.translateReason(res.reason || "") : (res.reason || "unavailable");
        const dispCh = label.replace(/\s*\[.*\]$/, ""), dispBk = String(res.backend || "").toLowerCase() === "mock" ? "Демо" : (res.backend || "");
        const summary = res.played
          ? `OK [${dispCh}] · ${dispBk} · кадров=${res.frames_played}${res.bt_packets_sent ? ` · BT=${res.bt_packets_sent}` : ""}${res.endpoint ? ` · ${res.endpoint}` : ""}`
          : standby && String(res.backend || "").toLowerCase() === "mock"
            ? "DualSense не подключён — тест канала недоступен в режиме ожидания."
            : `${dispCh} (${dispBk}): ${reasonRu}`;
        window.DSB.setText(testResult, summary);
        window.DSB.showAlert(summary, res.played ? "info" : "warn");
      }));
      return btn;
    });

    const card = el("article", { className: "card" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "Аппаратный микшер DualSense и Тест каналов" }),
        el("span", { id: "hw-headset-badge", className: "badge badge-accent", textContent: "USB / BT HID" }),
      ]),
      el("p", { className: "hint", textContent: "Управление громкостью, маршрутизацией аудио (0x08 Наушники · 0x28 Динамик+Наушники · 0x38 Динамик), LED и моторами." }),
      grid,
      el("div", { className: "btn-row wrap" }, [applyBtn, ...routePresets]),
      el("hr", { className: "divider" }),
      el("h3", { textContent: "Изолированный тест каналов (VCM и USB-динамик)" }),
      el("div", { className: "btn-row wrap" }, chButtons),
      testResult,
    ]);

    const markMixerDirty = (key) => {
      dirtyMixerFields.add(key);
      mixerFieldGen.set(key, (mixerFieldGen.get(key) || 0) + 1);
    };
    const endDrag = () => { mixerDragging = false; };
    window.addEventListener("pointerup", endDrag);
    window.addEventListener("pointercancel", endDrag);
    window.addEventListener("mouseup", endDrag);
    window.addEventListener("touchend", endDrag);
    window.addEventListener("blur", endDrag);

    MIXER_FIELDS.forEach(([key, id]) => {
      const node = card.querySelector(`#${id}`);
      if (!node) return;
      if (node.tagName === "INPUT") {
        node.addEventListener("pointerdown", () => { mixerDragging = true; });
        node.addEventListener("mousedown", () => { mixerDragging = true; });
        node.addEventListener("touchstart", () => { mixerDragging = true; }, { passive: true });
        node.addEventListener("input", () => markMixerDirty(key));
      }
      node.addEventListener("change", () => {
        markMixerDirty(key);
        scheduleMixerLiveApply();
      });
    });
    return card;
  }

  function safeNum(v, fb = 0) {
    if (window.DSB && typeof window.DSB.safeNum === "function") return window.DSB.safeNum(v, fb);
    if (v === null || v === undefined || v === "" || typeof v === "boolean") return fb;
    const n = Number(v);
    return Number.isFinite(n) ? n : fb;
  }

  // --- A2T: AUDIO-TO-TRIGGER RECOIL CARD ---
  function renderA2tBadge(st) {
    const copy = A2T_COPY[a2tLang], badge = $("a2t-active-badge"), cfg = (st && st.config) || {};
    if (st && st.active) { window.DSB.setText(badge, copy.badgePulse); window.DSB.setClass(badge, "badge badge-ok"); }
    else if (cfg.enabled) { window.DSB.setText(badge, copy.badgeArmed); window.DSB.setClass(badge, "badge badge-accent"); }
    else { window.DSB.setText(badge, copy.badgeOff); window.DSB.setClass(badge, "badge badge-info"); }
  }

  function applyA2tLang() {
    const copy = A2T_COPY[a2tLang], card = $("a2t-card");
    if (card) card.setAttribute("lang", a2tLang);
    window.DSB.setText($("a2t-title"), copy.title);
    window.DSB.setText($("a2t-hint"), copy.hint);
    window.DSB.setText($("a2t-toggle-label"), copy.toggle);
    window.DSB.setText(a2tUi.relLbl, copy.relGate);
    window.DSB.setText(a2tUi.adsLbl, copy.adsOnly);
    window.DSB.setText($("a2t-lbl-target"), copy.targetLbl);
    window.DSB.setText($("a2t-lbl-style"), copy.styleLbl);
    window.DSB.setText($("btn-a2t-save"), copy.saveBtn);
    window.DSB.setText($("btn-a2t-test"), copy.testBtn);
    window.DSB.setText($("a2t-lbl-peak"), copy.peakLbl);
    window.DSB.setText($("a2t-lbl-ema"), copy.emaLbl);
    window.DSB.setText($("a2t-lbl-pulses"), copy.pulsesLbl);
    window.DSB.setText($("a2t-lbl-limited"), copy.limitedLbl);
    window.DSB.setText($("a2t-lbl-maxhz"), copy.maxHzLbl);
    [["a2t-target", copy.targets], ["a2t-style", copy.styles]].forEach(([id, map]) => {
      const sel = $(id);
      if (sel && sel.options) Array.from(sel.options).forEach((o) => { if (map[o.value]) window.DSB.setText(o, map[o.value]); });
    });
    Object.entries(copy.sliders).forEach(([k, txt]) => { if (a2tUi.sliders[k]) window.DSB.setText(a2tUi.sliders[k], txt); });
    renderA2tBadge(lastA2tState);
    window.DSB.setText($("a2t-max-hz"), `${safeNum(lastA2tState && lastA2tState.max_hz, 10)} ${copy.hzUnit}`);
    const langBtn = $("btn-a2t-lang");
    window.DSB.setText(langBtn, copy.langBtn);
    window.DSB.setAttr(langBtn, "aria-label", copy.langAria);
    const row = $("a2t-badges");
    if (!row) return;
    const classes = ["badge-warn", "badge-info", "badge-accent", "badge-ok"];
    row.replaceChildren(...copy.badges.map((txt, idx) => el("span", { className: `badge ${classes[idx]}`, textContent: txt })));
  }

  function renderA2tStatus(st, forceSync = false) {
    if (!st) return;
    lastA2tState = st;
    const cfg = st.config || {};
    renderA2tBadge(st);
    const peak = Math.max(0, Math.min(1, safeNum(st.last_peak, 0)));
    const ema = Math.max(0, Math.min(1, safeNum(st.ema_floor, 0)));
    const mPeak = $("a2t-meter-peak");
    const mEma = $("a2t-meter-ema");
    if (mPeak && mPeak.value !== peak) mPeak.value = peak;
    if (mEma && mEma.value !== ema) mEma.value = ema;
    window.DSB.setText($("a2t-val-peak"), peak.toFixed(3));
    window.DSB.setText($("a2t-val-ema"), ema.toFixed(3));
    window.DSB.setText($("a2t-pulses"), Math.max(0, Math.round(safeNum(st.pulse_count, 0))));
    window.DSB.setText($("a2t-limited"), Math.max(0, Math.round(safeNum(st.rate_limited_count, 0))));
    window.DSB.setText($("a2t-max-hz"), `${safeNum(st.max_hz, 10)} ${A2T_COPY[a2tLang].hzUnit}`);
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.pushA2tSample === "function") {
      window.DSB_WIDGETS.pushA2tSample({
        last_peak: peak, ema_floor: ema, active: Boolean(st.active),
        config: { threshold: safeNum(cfg.threshold, 0.35) },
      });
    }

    if (!forceSync && (a2tDirty || a2tInFlight > 0)) return;
    const active = forceSync ? null : document.activeElement;
    const syncChk = (id, v) => { const n = $(id); if (n && active !== n && typeof v === "boolean" && n.checked !== v) n.checked = v; };
    syncChk("a2t-enabled", cfg.enabled);
    syncChk("a2t-release-gate", cfg.release_safe_gate);
    syncChk("a2t-require-ads", cfg.require_ads_l2);
    const syncField = (id, val, lblId) => {
      const node = $(id);
      if (node && active !== node && val !== undefined && val !== null && String(node.value) !== String(val)) {
        node.value = String(val);
        if (lblId) window.DSB.setText($(lblId), String(val));
        if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(node);
      }
    };
    syncField("a2t-target", cfg.target);
    syncField("a2t-style", cfg.effect_style);
    syncField("a2t-threshold", cfg.threshold, "lbl-a2t-thr");
    syncField("a2t-delta", cfg.transient_delta, "lbl-a2t-delta");
    syncField("a2t-strength", cfg.strength, "lbl-a2t-str");
    syncField("a2t-cooldown", cfg.cooldown_ms, "lbl-a2t-cool");
    syncField("a2t-pulse", cfg.pulse_ms, "lbl-a2t-pulse");
    syncField("a2t-bthz", cfg.bt_max_hz, "lbl-a2t-bthz");
    if (typeof window.DSB.syncA2tThresholdMarker === "function") window.DSB.syncA2tThresholdMarker();
  }

  function readA2tPatch() {
    const rel = $("a2t-release-gate"), ads = $("a2t-require-ads");
    return {
      enabled: Boolean($("a2t-enabled").checked),
      target: $("a2t-target").value,
      effect_style: $("a2t-style").value,
      threshold: Number($("a2t-threshold").value),
      transient_delta: Number($("a2t-delta").value),
      strength: Number($("a2t-strength").value),
      cooldown_ms: Number($("a2t-cooldown").value),
      pulse_ms: Number($("a2t-pulse").value),
      bt_max_hz: Number($("a2t-bthz").value),
      release_safe_gate: rel ? Boolean(rel.checked) : true,
      require_ads_l2: ads ? Boolean(ads.checked) : false,
    };
  }

  function buildA2tCard() {
    const copy = A2T_COPY[a2tLang];
    const langBtn = el("button", { id: "btn-a2t-lang", type: "button", className: "btn btn-secondary btn-xs", "aria-label": copy.langAria, textContent: copy.langBtn });
    const chk = el("input", { id: "a2t-enabled", type: "checkbox" });
    const chkRel = el("input", { id: "a2t-release-gate", type: "checkbox" }); chkRel.checked = true;
    const chkAds = el("input", { id: "a2t-require-ads", type: "checkbox" });
    const targetSel = makeSelect("a2t-target", [["r2", copy.targets.r2], ["l2", copy.targets.l2], ["both", copy.targets.both]]);
    const styleSel = makeSelect("a2t-style", [["recoil_kick", copy.styles.recoil_kick], ["vibration_burst", copy.styles.vibration_burst], ["heavy_wall", copy.styles.heavy_wall]]);
    const saveBtn = el("button", { id: "btn-a2t-save", type: "button", className: "btn btn-primary btn-xs", textContent: copy.saveBtn });
    const testBtn = el("button", { id: "btn-a2t-test", type: "button", className: "btn btn-secondary btn-xs", textContent: copy.testBtn });
    a2tUi.relLbl = el("span", { textContent: copy.relGate });
    a2tUi.adsLbl = el("span", { textContent: copy.adsOnly });
    const sThr = makeSlider("a2t-threshold", "lbl-a2t-thr", copy.sliders.thr, 0.05, 0.95, 0.35, "0.01");
    const sDelta = makeSlider("a2t-delta", "lbl-a2t-delta", copy.sliders.delta, 0.0, 0.8, 0.12, "0.01");
    const sStr = makeSlider("a2t-strength", "lbl-a2t-str", copy.sliders.str, 1, 8, 6, "1");
    const sCool = makeSlider("a2t-cooldown", "lbl-a2t-cool", copy.sliders.cool, 50, 2000, 160, "10");
    const sPulse = makeSlider("a2t-pulse", "lbl-a2t-pulse", copy.sliders.pulse, 60, 1000, 220, "10");
    const sBtHz = makeSlider("a2t-bthz", "lbl-a2t-bthz", copy.sliders.bthz, 1.0, 10.0, 10.0, "0.5");
    a2tUi.sliders = {
      thr: sThr.firstChild.firstChild, delta: sDelta.firstChild.firstChild, str: sStr.firstChild.firstChild,
      cool: sCool.firstChild.firstChild, pulse: sPulse.firstChild.firstChild, bthz: sBtHz.firstChild.firstChild,
    };

    const grid = el("div", { className: "form-grid" }, [
      el("label", { className: "checkbox-row field-wide" }, [chk, el("span", { id: "a2t-toggle-label", textContent: copy.toggle })]),
      el("label", { className: "checkbox-row" }, [chkRel, a2tUi.relLbl]),
      el("label", { className: "checkbox-row" }, [chkAds, a2tUi.adsLbl]),
      el("label", {}, [el("span", { id: "a2t-lbl-target", textContent: copy.targetLbl }), targetSel]),
      el("label", {}, [el("span", { id: "a2t-lbl-style", textContent: copy.styleLbl }), styleSel]),
      sThr, sDelta, sStr, sCool, sPulse, sBtHz,
    ]);

    const thrScaleSvg = svgEl("svg", {
      id: "a2t-thr-scale",
      class: "a2t-thr-scale",
      viewBox: "0 0 100 8",
      preserveAspectRatio: "none",
      "aria-hidden": "true",
    }, [
      svgEl("line", { class: "a2t-thr-track", x1: "0", y1: "4", x2: "100", y2: "4" }),
      svgEl("line", { class: "a2t-thr-tick", x1: "25", y1: "2", x2: "25", y2: "6" }),
      svgEl("line", { class: "a2t-thr-tick", x1: "50", y1: "1", x2: "50", y2: "7" }),
      svgEl("line", { class: "a2t-thr-tick", x1: "75", y1: "2", x2: "75", y2: "6" }),
      svgEl("line", { id: "a2t-thr-marker", x1: "35", y1: "0", x2: "35", y2: "8" }),
    ]);

    const meters = el("div", { className: "meter-stack" }, [
      el("label", { className: "slider-label" }, [
        el("span", { className: "label-head" }, [el("span", { id: "a2t-lbl-peak", textContent: copy.peakLbl }), el("strong", { id: "a2t-val-peak", className: "slider-val", textContent: "0.000" })]),
        el("progress", { id: "a2t-meter-peak", max: "1", value: "0" }),
        thrScaleSvg,
      ]),
      el("label", { className: "slider-label" }, [
        el("span", { className: "label-head" }, [el("span", { id: "a2t-lbl-ema", textContent: copy.emaLbl }), el("strong", { id: "a2t-val-ema", className: "slider-val", textContent: "0.000" })]),
        el("progress", { id: "a2t-meter-ema", max: "1", value: "0" }),
      ]),
    ]);

    const metrics = el("div", { className: "metrics-row" }, [
      el("div", { className: "metric" }, [el("span", { id: "a2t-lbl-pulses", className: "metric-label", textContent: copy.pulsesLbl }), el("strong", { id: "a2t-pulses", textContent: "0" })]),
      el("div", { className: "metric" }, [el("span", { id: "a2t-lbl-limited", className: "metric-label", textContent: copy.limitedLbl }), el("strong", { id: "a2t-limited", textContent: "0" })]),
      el("div", { className: "metric" }, [el("span", { id: "a2t-lbl-maxhz", className: "metric-label", textContent: copy.maxHzLbl }), el("strong", { id: "a2t-max-hz", textContent: `10 ${copy.hzUnit}` })]),
    ]);

    const markA2tDirty = () => {
      a2tDirty = true;
      a2tEditGen += 1;
    };
    const pushPatch = async (silent) => {
      const gen = a2tEditGen;
      a2tInFlight += 1;
      let st = null;
      try {
        st = await window.DSB.apiJson("/api/audio-trigger", "POST", readA2tPatch());
        if (a2tEditGen === gen) a2tDirty = false;
      } catch (err) {
        if (a2tEditGen === gen) a2tDirty = false;
        a2tInFlight = Math.max(0, a2tInFlight - 1);
        if (a2tInFlight === 0 && a2tEditGen === gen && window.DSB.lastSnapshot && window.DSB.lastSnapshot.audio_trigger) {
          renderA2tStatus(window.DSB.lastSnapshot.audio_trigger, true);
        }
        throw err;
      }
      a2tInFlight = Math.max(0, a2tInFlight - 1);
      if (a2tEditGen !== gen) return;
      renderA2tStatus(st, true);
      const c = A2T_COPY[a2tLang];
      if (!silent) window.DSB.showAlert(`Audio-to-Trigger: ${st.config.enabled ? c.stateOn : c.stateOff} (${st.config.effect_style}).`);
    };

    langBtn.addEventListener("click", () => {
      const next = a2tLang === "ru" ? "en" : "ru";
      if (window.DSB_I18N && typeof window.DSB_I18N.setLang === "function") window.DSB_I18N.setLang(next);
      else { a2tLang = next; applyA2tLang(); }
    });
    chk.addEventListener("change", async () => {
      if (chk.disabled) return;
      chk.disabled = true;
      markA2tDirty();
      try {
        await pushPatch(false);
      } catch (e) {
        window.DSB.showAlert(e.message || String(e), "error");
      } finally {
        chk.disabled = false;
      }
    });
    ["a2t-target", "a2t-style", "a2t-threshold", "a2t-delta", "a2t-strength", "a2t-cooldown", "a2t-pulse", "a2t-bthz", "a2t-release-gate", "a2t-require-ads"]
      .forEach((id) => {
        const node = grid.querySelector(`#${id}`);
        if (!node) return;
        node.addEventListener("input", markA2tDirty);
        node.addEventListener("change", markA2tDirty);
      });
    saveBtn.addEventListener("click", window.DSB.safeButtonAction(saveBtn, () => pushPatch(false)));
    testBtn.addEventListener("click", window.DSB.safeButtonAction(testBtn, async () => {
      const st = await window.DSB.apiJson("/api/audio-trigger/test", "POST", { rms: 0.55, peak: 0.85 });
      renderA2tStatus(st);
      const activeLang = (window.DSB_I18N && typeof window.DSB_I18N.getLang === "function" && window.DSB_I18N.getLang()) || a2tLang;
      const copy = A2T_COPY[activeLang] || A2T_COPY.ru;
      const styleLbl = (copy.styles && copy.styles[st.config.effect_style]) || st.config.effect_style;
      const tgtLbl = (copy.targets && copy.targets[String(st.config.target || "").toLowerCase()]) || String(st.config.target || "").toUpperCase();
      window.DSB.showAlert(
        st.triggered
          ? copy.kickFired(styleLbl, tgtLbl, Math.max(0, Math.round(safeNum(st.pulse_count, 0))))
          : st.config.enabled ? copy.kickSuppressed : copy.kickDisabled,
        st.triggered ? "info" : "warn",
      );
      if (!st.triggered) return false;
    }));

    return el("article", { id: "a2t-card", className: "card", lang: a2tLang }, [
      el("div", { className: "card-header" }, [
        el("h2", { id: "a2t-title", textContent: copy.title }),
        el("div", { className: "header-actions" }, [
          el("span", { id: "a2t-active-badge", className: "badge badge-info", textContent: copy.badgeOff }),
          langBtn,
        ]),
      ]),
      el("div", { id: "a2t-badges", className: "badge-row mb-1" }),
      el("p", { id: "a2t-hint", className: "hint", textContent: copy.hint }),
      grid,
      el("div", { className: "btn-row wrap" }, [saveBtn, testBtn]),
      meters,
      metrics,
    ]);
  }

  // --- F8: SIM TELEMETRY EXTENSIONS (CODEMASTERS + SCS) ---
  function mountTelemetryExtensions() {
    const sel = $("tel-sim-source");
    if (sel) {
      const extras = [
        ["codemasters", "Dirt Rally 2.0 / EA WRC — Codemasters UDP :20778"],
        ["scs", "ETS2 / ATS — SCS SHM"],
      ];
      extras.forEach(([val, text]) => {
        if (!Array.from(sel.options).some((o) => o.value === val)) {
          sel.append(el("option", { value: val, textContent: text }));
        }
      });
    }
    const host = $("mount-telemetry-ext");
    if (!host) return;
    const btnCm = el("button", { id: "btn-tel-sim-codemasters", type: "button", className: "btn btn-secondary btn-xs", textContent: "Тест: Dirt Rally 2.0 / WRC" });
    const btnScs = el("button", { id: "btn-tel-sim-scs", type: "button", className: "btn btn-secondary btn-xs", textContent: "Тест: ETS2 / ATS (SCS)" });

    const simSource = (btn, payload, label) => btn.addEventListener("click", window.DSB.safeButtonAction(btn, async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", payload);
      if (typeof window.DSB.renderTelemetrySnapshot === "function") window.DSB.renderTelemetrySnapshot(res.status);
      renderSimExtCounts(res.status);
      window.DSB.showAlert(`Симулирован кадр ${label}: ${res.frame.speed_kmh} км/ч.`);
    }));

    simSource(btnCm, {
      source: "codemasters", is_race_on: true, speed_kmh: 142, rpm: 6900, max_rpm: 7800,
      gear: 4, brake: 0.72, abs_active: true, wheel_slip_front: 0.65, wheel_slip_rear: 0.45,
    }, "Codemasters Rally");
    simSource(btnScs, {
      source: "scs", is_race_on: true, speed_kmh: 88, rpm: 1550, max_rpm: 2400,
      gear: 10, brake: 0.55, abs_active: false, tc_active: false, handbrake: false,
    }, "SCS Truck Sim");

    const card = el("article", { className: "card" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "Расширения телеметрии: ралли и грузовики" }),
        el("div", { className: "header-actions" }, [
          el("span", { className: "badge badge-accent", textContent: "Codemasters UDP :20778" }),
          el("span", { className: "badge badge-ok", textContent: "SCS SHM" }),
        ]),
      ]),
      el("p", { className: "hint", textContent: "Поддержка Codemasters Extradata v3 (Dirt Rally 2.0 / EA WRC / GRID на UDP :20778) и SCS Telemetry SDK (Euro Truck Simulator 2 / American Truck Simulator через Local\\SCSTelemetry)." }),
      el("div", { className: "metrics-row" }, [
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Codemasters пак." }), el("strong", { id: "m-tel-c-codemasters", textContent: "0" })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "SCS SHM пак." }), el("strong", { id: "m-tel-c-scs", textContent: "0" })]),
      ]),
      el("div", { className: "btn-row wrap" }, [btnCm, btnScs]),
    ]);
    host.replaceChildren(card);
  }

  function renderSimExtCounts(tel) {
    if (!tel) return;
    const counts = tel.packets_by_source || {};
    window.DSB.setText($("m-tel-c-codemasters"), counts.codemasters || 0);
    window.DSB.setText($("m-tel-c-scs"), counts.scs || 0);
  }

  // --- COMPANION & OUT-OF-SCOPE EXTERNAL TOOLS CARD (TAB 8 GUIDE) ---
  function renderCompanionToolsCard(restoreFocus = false) {
    const host = $("mount-companion-tools");
    if (!host) return;
    const copy = COMPANION_COPY[companionLang];
    const langBtn = el("button", {
      id: "btn-companion-lang",
      type: "button",
      className: "btn btn-secondary btn-xs",
      "aria-label": copy.langAria,
      textContent: copy.langBtn,
    });
    langBtn.addEventListener("click", () => {
      const next = companionLang === "ru" ? "en" : "ru";
      if (window.DSB_I18N && typeof window.DSB_I18N.setLang === "function") window.DSB_I18N.setLang(next);
      else { companionLang = next; renderCompanionToolsCard(true); }
    });

    const newTabNote = companionLang === "ru" ? "откроется в новой вкладке" : "opens in a new tab";
    const overlayLink = el("a", {
      id: "link-obs-overlay",
      className: "btn btn-primary btn-xs link-btn",
      href: "/overlay",
      target: "_blank",
      rel: "noopener noreferrer",
      "aria-label": `${copy.overlayLink.replace(/\s*↗\s*$/, "")} (${newTabNote})`,
      textContent: copy.overlayLink,
    });
    const overlayRow = el("div", { className: "list-item mb-1" }, [
      el("div", { className: "list-item-head" }, [el("strong", { textContent: copy.overlayTitle }), overlayLink]),
      el("p", { textContent: copy.overlayDesc }),
    ]);

    const items = copy.tools.map((tool) => {
      const linkNodes = tool.links.map((lk) => el("a", {
        className: "mod-link",
        href: lk.url,
        target: "_blank",
        rel: "noopener noreferrer",
        "aria-label": `${tool.title} — ${lk.label.replace(/\s*↗\s*$/, "")} (${newTabNote})`,
        textContent: lk.label,
      }));
      return el("div", { className: "list-item" }, [
        el("div", { className: "list-item-head" }, [
          el("strong", { textContent: tool.title }),
          el("span", { className: `badge ${tool.badgeCls}`, textContent: tool.badge }),
        ]),
        el("p", { textContent: tool.desc }),
        el("div", { className: "badge-row" }, linkNodes),
      ]);
    });

    const obsBuilder = window.DSB_WIDGETS && typeof window.DSB_WIDGETS.buildObsUrlBuilder === "function"
      ? window.DSB_WIDGETS.buildObsUrlBuilder() : null;
    const card = el("article", { id: "companion-card", className: "card", lang: companionLang }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: copy.title }),
        el("div", { className: "header-actions" }, [el("span", { className: "badge badge-ok", textContent: copy.badge }), langBtn]),
      ]),
      el("p", { className: "hint", textContent: copy.policy }),
      overlayRow,
      ...(obsBuilder ? [obsBuilder] : []),
      el("div", { className: "card-list" }, items),
    ]);
    host.replaceChildren(card);
    if (restoreFocus) { const rebuilt = $("btn-companion-lang"); if (rebuilt) rebuilt.focus(); }
  }

  function syncHardwareMixerFromSnapshot(out, forceSync = false, onlyKeys = null) {
    if (!out || (!onlyKeys && !forceSync && (mixerDragging || mixerSendTimer !== null || mixerInFlight > 0))) return;
    const active = document.activeElement;
    MIXER_FIELDS.forEach(([key, id, lblId]) => {
      if ((onlyKeys && !onlyKeys.has(key)) || dirtyMixerFields.has(key)) return;
      const node = $(id);
      if (!node || (onlyKeys ? mixerDragging && active === node : !forceSync && active === node)) return;
      const val = out[key];
      if (val !== null && val !== undefined && String(node.value) !== String(val)) {
        node.value = String(val);
        if (lblId) window.DSB.setText($(lblId), String(val));
        if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(node);
      }
    });
  }

  function handleSnapshot(evt) {
    const snap = evt.detail;
    if (!snap) return;
    if (snap.output) syncHardwareMixerFromSnapshot(snap.output);
    if (snap.input) {
      const hb = $("hw-headset-badge");
      if (hb) {
        const parts = [];
        if (snap.input.headphones_connected) parts.push("🎧 3.5mm гарнитура");
        if (snap.input.external_mic_active) parts.push("🎙 Внешн. микр.");
        if (snap.input.haptic_lpf_active) parts.push("LPF ВКЛ");
        window.DSB.setText(hb, parts.length ? parts.join(" · ") : "USB / BT HID");
      }
    }
    if (snap.audio_trigger) renderA2tStatus(snap.audio_trigger);
    if (snap.telemetry) renderSimExtCounts(snap.telemetry);
  }

  window.addEventListener("DOMContentLoaded", () => {
    const initLang = (window.DSB_I18N && window.DSB_I18N.getLang()) || "ru";
    a2tLang = initLang; companionLang = initLang;
    const audioHost = $("mount-audio-features");
    if (audioHost) {
      audioHost.replaceChildren(buildHardwareMixerCard(), buildA2tCard());
      applyA2tLang();
      if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.mountAudioScopes === "function") window.DSB_WIDGETS.mountAudioScopes();
      if (typeof window.DSB.syncAllRangeFills === "function") window.DSB.syncAllRangeFills(audioHost);
      if (typeof window.DSB.syncA2tThresholdMarker === "function") window.DSB.syncA2tThresholdMarker();
      window.DSB.apiJson("/api/audio-trigger").then(renderA2tStatus).catch(() => {});
    }
    mountTelemetryExtensions();
    renderCompanionToolsCard();
    window.addEventListener("dsb:lang-change", (e) => {
      const nl = (e && e.detail && e.detail.lang) || "ru";
      a2tLang = nl; companionLang = nl; applyA2tLang(); renderCompanionToolsCard(false);
    });
    window.addEventListener("dsb:snapshot", handleSnapshot);
    if (window.DSB && window.DSB.lastSnapshot) handleSnapshot({ detail: window.DSB.lastSnapshot });
  });
})();
