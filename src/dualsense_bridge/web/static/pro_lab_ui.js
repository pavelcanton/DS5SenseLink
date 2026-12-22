/* DS5SenseLink v0.8.4 — FW3 Pro Lab UI: T3 Multi-Pad, F7 Process Loopback, T2 DSP, T4 Detents, F8 Wiretap (Strict CSP) */
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const SLOT_DEFAULT_LEDS = [0x04, 0x0a, 0x15, 0x1b];
  const T2_MODES = [["standard", "Стандартный ФНЧ"], ["transient_center_duck", "T2: Удары + подавление диалогов (Win10/11)"]];
  const DETENT_PRESETS = [["96,176", "Двойной (96, 176)"], ["128", "Одиночный (128)"], ["64,128,192", "Тройной (64, 128, 192)"]];
  const WT_CHANNELS = [["all", "Все каналы"], ["arbitration", "Арбитраж"], ["hid_diff", "Изменения HID"], ["dsx_packet", "DSX UDP"]];
  const WT_CH_LABELS = { arbitration: "Арбитраж", hid_diff: "Изменения HID", dsx_packet: "DSX UDP" };
  const WT_VALID_CH = new Set(["arbitration", "hid_diff", "dsx_packet"]);
  const WT_EVENTS_URL = "/api/wiretap/events", WT_COOLDOWN_MS = 250, WT_MAX_BACKOFF_MS = 10000, MAX_DIFF_BADGES = 12;
  const BT_WARN_FALLBACK = "Несколько Bluetooth DualSense делят полосу BT 0x32 (3 кГц): возможны задержки и потери пакетов. Предпочитайте USB-C или оставьте BT-хаптику на P1.";
  const WT_EMPTY_OFF = "Событий нет. Включите F8-Wiretap для записи арбитража, HID-Diff и DSX UDP.";
  const WT_EMPTY_ON = "Событий по выбранному фильтру пока нет.";
  const makeGuard = () => ({ dirty: false, editGen: 0, inFlight: 0, last: null, latestRes: null });
  const mpGuard = makeGuard(), plGuard = makeGuard(), t2Guard = makeGuard(), detGuard = makeGuard(), wtToggleGuard = makeGuard(), adsGuard = makeGuard();
  let mpActiveSlot = 0, mpSlotNodes = [], lastProfilesKey = "", pendingProfiles = null;
  let plSupported = false, plLastProcesses = [], pendingProcState = null;
  let wtEnabled = false, wtBufferedCount = 0, wtLatestSeq = 0, wtLastFetchedSeq = -1, wtLastFetchedChannel = "all";
  let wtFetchInFlight = false, wtFetchPending = false, wtClearInFlight = false, wtFetchGen = 0, wtErrCount = 0, wtLastFetchAt = 0, wtCooldownTimer = null;
  const unwrap = (res, key) => (res && typeof res === "object" && key in res ? res[key] : res);
  const isValidNum = (v) => typeof v === "number" ? Number.isFinite(v) : (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v)));
  const intOr = (v, def = 0) => (isValidNum(v) ? Math.round(Number(v)) : def);
  const slotObj = (slots, idx) => slots.find((s) => s && typeof s === "object" && isValidNum(s.slot_id) && Math.round(Number(s.slot_id)) === idx) || null;
  const setBadge = (id, text, cls) => { const n = $(id); window.DSB.setText(n, text); window.DSB.setClass(n, cls); };
  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") node.className = v; else if (k === "textContent") node.textContent = v;
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") node.setAttribute(k, String(v));
    }); children.forEach((c) => { if (c !== null && c !== undefined) node.append(c); });
    return node;
  }
  function makeSelect(id, options, extraProps = {}) {
    const sel = el("select", { id, ...extraProps }); options.forEach(([v, t]) => sel.append(el("option", { value: v, textContent: t })));
    return sel;
  }
  function makeSlider(id, lblId, title, min, max, value, step = "1") {
    const inp = el("input", { id, type: "range", min: String(min), max: String(max), step: String(step), value: String(value) });
    const valEl = el("span", { id: lblId, className: "slider-val", textContent: String(value) });
    inp.addEventListener("input", () => { window.DSB.setText(valEl, inp.value); if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(inp); });
    if (window.DSB && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(inp);
    return el("label", { for: id, className: "slider-label" }, [el("span", { className: "label-head" }, [el("span", { textContent: title }), valEl]), inp]);
  }
  const ensureOption = (sel, value, label) => {
    const strVal = String(value);
    if (sel && !Array.from(sel.options).some((o) => o.value === strVal)) sel.append(el("option", { value: strVal, textContent: label || strVal }));
  };
  function syncFieldValue(id, val, lblId = null, active = null, customLabel = null) {
    const node = $(id); if (!node || active === node || val === undefined || val === null) return;
    const strVal = String(val); if (node.tagName === "SELECT") ensureOption(node, strVal, customLabel || strVal);
    if (node.value !== strVal) node.value = strVal; if (lblId) window.DSB.setText($(lblId), node.value);
    if (node.type === "range" && typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(node);
  }
  const syncCheckbox = (id, val, active = null) => { const n = $(id); if (n && active !== n && typeof val === "boolean" && n.checked !== val) n.checked = val; };
  const wireDirty = (nodes, guard) => { const m = () => { guard.dirty = true; guard.editGen += 1; }; nodes.filter(Boolean).forEach((n) => { n.addEventListener("input", m); n.addEventListener("change", m); }); };
  const cardHead = (title, right) => el("div", { className: "card-header" }, [el("h2", { textContent: title }), Array.isArray(right) ? el("div", { className: "header-actions" }, right) : right]);
  const mBox = (lbl, valEl) => el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: lbl }), valEl]);
  async function guardedPost(guard, url, payload, onApply, getFallback, okMsg) {
    const gen = guard.editGen; guard.inFlight += 1; let res = null;
    try { res = await window.DSB.apiJson(url, "POST", payload);
      if (guard.editGen === gen) { guard.dirty = false; guard.latestRes = res; }
    } catch (err) {
      if (guard.editGen === gen) { guard.dirty = false; guard.latestRes = null; } guard.inFlight = Math.max(0, guard.inFlight - 1);
      const fb = guard.last || getFallback(); if (guard.inFlight === 0 && guard.editGen === gen && fb) onApply(fb, true);
      throw err;
    }
    guard.inFlight = Math.max(0, guard.inFlight - 1);
    if (guard.editGen !== gen) {
      if (guard.inFlight === 0 && !guard.dirty && guard.latestRes) { const lr = guard.latestRes; guard.latestRes = null; onApply(lr, true); }
      return res;
    }
    if (guard.inFlight === 0) guard.latestRes = null;
    onApply(res, true); if (okMsg) window.DSB.showAlert(okMsg);
    return res;
  }
  // --- T3: MULTI-CONTROLLER SLOT DECK (P1-P4) ---
  const formatSlotMode = (s) => (!s || !s.connected ? "Свободен" : ((m) => (m === "usb" ? "USB" : (m === "bluetooth" || m === "bt") ? "BT" : m === "mock" ? "Mock" : (m ? m.toUpperCase() : "USB")))(String(s.connection_mode || "").toLowerCase()));
  const formatSlotBattery = (s) => (!s || !s.connected || s.battery_status === "unknown" || !isValidNum(s.battery_percent) ? "—" : `${Math.max(0, Math.min(100, Math.round(Number(s.battery_percent))))}%${s.battery_status === "charging" ? " ⚡" : ""}`);
  function populateProfileOptions(rawList) {
    const sel = $("fw3-mp-profile"), list = unwrap(rawList, "profiles"); if (!sel || !Array.isArray(list) || !list.length) return;
    const key = list.map((p) => (typeof p === "string" ? p : `${(p && p.id) || ""}:${(p && p.name) || ""}`)).join("|");
    if (key === lastProfilesKey) return;
    if (document.activeElement === sel) { pendingProfiles = list; return; }
    pendingProfiles = null; lastProfilesKey = key;
    const prev = sel.value; sel.replaceChildren();
    list.forEach((p) => {
      const id = typeof p === "string" ? p : String((p && p.id) || "");
      const pName = typeof p === "object" && p && window.DSB_RU && typeof window.DSB_RU.formatProfileName === "function" ? window.DSB_RU.formatProfileName(p) : (p && p.name);
      if (id) sel.append(el("option", { value: id, textContent: pName ? `${pName} (${id})` : id }));
    }); if (!sel.options.length) ensureOption(sel, "default", "Сбалансированный (default)");
    const curSlot = slotObj((mpGuard.last && Array.isArray(mpGuard.last.slots)) ? mpGuard.last.slots : [], mpActiveSlot);
    const targetVal = mpGuard.dirty && prev ? prev : ((curSlot && curSlot.profile_id) || prev || "default"); ensureOption(sel, targetVal, targetVal);
    sel.value = targetVal;
  }
  function renderMultiPad(raw, forceSync = false) {
    const rawSt = unwrap(raw, "multi_pad"); if (!rawSt || typeof rawSt !== "object") return;
    const isStandby = typeof window.DSB.isProStandbyNoHw === "function" && window.DSB.isProStandbyNoHw(window.DSB.lastSnapshot);
    const st = (isStandby && typeof window.DSB.maskStandbySnapshot === "function") ? window.DSB.maskStandbySnapshot({ multi_pad: rawSt }).multi_pad : rawSt;
    if (forceSync || mpGuard.inFlight === 0) mpGuard.last = st;
    const maxSlots = Math.max(1, Math.min(4, intOr(st.max_slots, 4))), freezeActive = !forceSync && mpGuard.inFlight > 0;
    const activeSlot = freezeActive ? mpActiveSlot : Math.max(0, Math.min(maxSlots - 1, intOr(st.active_slot, 0))); mpActiveSlot = activeSlot;
    const slots = Array.isArray(st.slots) ? st.slots : [];
    const connCount = isValidNum(st.connected_count) ? Math.round(Number(st.connected_count)) : slots.filter((s) => s && s.connected).length;
    setBadge("fw3-mp-conn-badge", `Подключено: ${connCount}/${maxSlots}`, connCount > 0 ? "badge badge-ok" : "badge badge-info");
    if (!freezeActive) window.DSB.setText($("fw3-mp-active-lbl"), `P${activeSlot + 1}`);
    const warnEl = $("fw3-mp-bt-warn");
    if (warnEl) { const sw = st.bt_bandwidth_warning === true; warnEl.classList.toggle("hidden", !sw); window.DSB.setText(warnEl, sw ? (st.bt_bandwidth_advisory || BT_WARN_FALLBACK) : ""); }
    mpSlotNodes.forEach((ui, idx) => {
      const slot = slotObj(slots, idx), connected = Boolean(slot && slot.connected), isActive = idx === activeSlot;
      if (!freezeActive) { window.DSB.setAttr(ui.btn, "data-state", isActive ? "active" : (connected ? "connected" : "empty"));
        window.DSB.setAttr(ui.btn, "aria-pressed", isActive ? "true" : "false"); ui.activeTag.classList.toggle("hidden", !isActive);
      } else if (!isActive) window.DSB.setAttr(ui.btn, "data-state", connected ? "connected" : "empty");
      window.DSB.setText(ui.modeEl, formatSlotMode(slot)); window.DSB.setText(ui.batEl, formatSlotBattery(slot));
      const mask = intOr(slot && slot.player_led_mask, SLOT_DEFAULT_LEDS[idx]);
      ui.dots.forEach((dot, b) => window.DSB.setAttr(dot, "data-on", (mask & (1 << b)) ? "true" : "false"));
      const pId = (slot && slot.profile_id) || "default";
      window.DSB.setText(ui.profEl, `Профиль: ${window.DSB_RU && window.DSB_RU.formatProfileName ? window.DSB_RU.formatProfileName({ id: pId, name: pId }) : pId}`);
      const errTxt = slot && typeof slot.last_error === "string" ? slot.last_error.trim() : "";
      window.DSB.setText(ui.errEl, errTxt); ui.errEl.classList.toggle("hidden", !errTxt);
    }); if (!forceSync && (mpGuard.dirty || mpGuard.inFlight > 0)) return;
    const activeObj = slotObj(slots, activeSlot), activeProf = (activeObj && activeObj.profile_id) || "default";
    syncFieldValue("fw3-mp-profile", activeProf, null, forceSync ? null : document.activeElement, activeProf);
  }
  function buildMultiPadCard() { mpSlotNodes = [];
    const btnScan = el("button", { id: "btn-fw3-mp-scan", type: "button", className: "btn btn-secondary btn-xs", textContent: "Обновить слоты" });
    const selProfile = makeSelect("fw3-mp-profile", [["default", "Сбалансированный (default)"]]);
    const btnApplyProf = el("button", { id: "btn-fw3-mp-apply-profile", type: "button", className: "btn btn-primary btn-xs", textContent: "Применить профиль" });
    selProfile.addEventListener("blur", () => { if (pendingProfiles) { const p = pendingProfiles; pendingProfiles = null; populateProfileOptions(p); } });
    const slotGrid = el("div", { className: "fw3-slot-grid", role: "group", "aria-label": "Слоты контроллеров P1–P4" });
    for (let i = 0; i < 4; i += 1) {
      const modeEl = el("span", { className: "fw3-slot-mode", textContent: "Свободен" }), batEl = el("span", { className: "fw3-slot-bat", textContent: "—" });
      const dots = Array.from({ length: 5 }, (_, b) => el("span", { className: "fw3-pled-dot", "data-on": (SLOT_DEFAULT_LEDS[i] & (1 << b)) ? "true" : "false" }));
      const activeTag = el("span", { className: i === 0 ? "fw3-slot-active-tag" : "fw3-slot-active-tag hidden", textContent: "Активен" });
      const profEl = el("span", { className: "fw3-slot-meta", textContent: "Профиль: default" }), errEl = el("span", { className: "fw3-slot-err hidden", textContent: "" });
      const btn = el("button", { type: "button", className: "fw3-slot-btn", "data-state": i === 0 ? "active" : "empty", "aria-pressed": i === 0 ? "true" : "false" }, [
        el("span", { className: "fw3-slot-head" }, [el("strong", { textContent: `P${i + 1}` }), modeEl, batEl]),
        el("span", { className: "fw3-slot-sub" }, [el("span", { className: "fw3-pled-row", "aria-hidden": "true" }, dots), activeTag]), profEl, errEl,
      ]);
      btn.addEventListener("click", window.DSB.safeButtonAction(btn, () => { mpGuard.editGen += 1;
        return guardedPost(mpGuard, "/api/controllers/active-slot", { slot_id: i }, renderMultiPad,
          () => window.DSB.lastSnapshot && window.DSB.lastSnapshot.multi_pad, `Активный слот переключён на P${i + 1}.`);
      })); mpSlotNodes.push({ btn, modeEl, batEl, dots, activeTag, profEl, errEl });
      slotGrid.append(btn);
    }
    wireDirty([selProfile], mpGuard);
    btnScan.addEventListener("click", window.DSB.safeButtonAction(btnScan, async () => {
      renderMultiPad(await window.DSB.apiJson("/api/controllers/scan", "POST", {}), false);
      window.DSB.showAlert("Слоты контроллеров P1–P4 обновлены.");
    }));
    btnApplyProf.addEventListener("click", window.DSB.safeButtonAction(btnApplyProf, async () => {
      const profId = String(selProfile.value || "").trim();
      if (!profId) throw new Error("Выберите профиль для активного слота.");
      const profLbl = (window.DSB_RU && typeof window.DSB_RU.formatProfileName === "function" ? window.DSB_RU.formatProfileName({ id: profId, name: profId }) : profId);
      await guardedPost(mpGuard, "/api/controllers/slot-profile", { slot_id: mpActiveSlot, profile_id: profId }, renderMultiPad,
        () => window.DSB.lastSnapshot && window.DSB.lastSnapshot.multi_pad, `Профиль «${profLbl}» применён к слоту P${mpActiveSlot + 1}.`);
    }));
    return el("article", { id: "fw3-multipad-card", className: "card fw3-card mt-1" }, [
      cardHead("Мульти-контроллеры (P1–P4)", [
        el("span", { className: "badge badge-accent", textContent: "До 4 DualSense" }),
        el("span", { id: "fw3-mp-conn-badge", className: "badge badge-info", textContent: "Подключено: 0/4" }), btnScan,
      ]),
      el("div", { id: "fw3-mp-bt-warn", className: "alert alert-warn hidden", role: "status", "aria-live": "polite" }), slotGrid,
      el("div", { className: "form-grid" }, [el("label", { for: "fw3-mp-profile" }, [
        el("span", {}, [document.createTextNode("Профиль слота "), el("strong", { id: "fw3-mp-active-lbl", textContent: "P1" })]), selProfile,
      ])]),
      el("div", { className: "btn-row wrap" }, [btnApplyProf]),
    ]);
  }
  // --- F7 PROCESS LOOPBACK + T2 TRANSIENT / CENTER-DUCK DSP ---
  function populateProcessOptions(rawProcs, preferredPid = undefined, preferredExe = "") {
    const sel = $("fw3-pl-proc"), procs = unwrap(rawProcs, "processes");
    if (!sel) return;
    if (Array.isArray(procs)) plLastProcesses = procs;
    if (document.activeElement === sel) { pendingProcState = { procs: plLastProcesses, preferredPid, preferredExe }; return; }
    pendingProcState = null;
    const prev = sel.value, prevOpt = Array.from(sel.options).find((o) => o.value === prev);
    const prevLbl = (prevOpt && prevOpt.textContent) || (prev ? `Процесс (PID ${prev})` : "Вся система (системный звук)");
    sel.replaceChildren(el("option", { value: "", textContent: "Вся система (системный звук)" }));
    plLastProcesses.forEach((p) => {
      if (p && isValidNum(p.pid)) {
        const pid = Math.round(Number(p.pid));
        sel.append(el("option", { value: String(pid), textContent: `${String(p.exe_name || "process")} (PID ${pid})` }));
      }
    });
    let wanted = prev, fbLbl = prevLbl;
    if (!plGuard.dirty) {
      if (preferredPid === null) { wanted = ""; fbLbl = ""; }
      else if (isValidNum(preferredPid)) { wanted = String(Math.round(Number(preferredPid))); fbLbl = `${preferredExe || "Процесс"} (PID ${wanted})`; }
    }
    if (wanted) ensureOption(sel, wanted, fbLbl);
    sel.value = wanted || "";
  }
  function renderProcessLoopback(raw, forceSync = false) {
    const st = unwrap(raw, "process_loopback");
    if (!st || typeof st !== "object") return;
    plGuard.last = st;
    const supported = st.supported === true; plSupported = supported;
    const osBuild = intOr(st.os_build, 0), minBuild = intOr(st.min_build, 20348);
    setBadge("fw3-pl-cap-badge", supported ? `Win11 ${minBuild}+ Доступен` : `Win10 <${minBuild} · Системный Loopback`, supported ? "badge badge-ok" : "badge badge-warn");
    window.DSB.setText($("fw3-pl-hint"), supported
      ? `Win11 Build ${osBuild || minBuild}+: можно захватить аудио одного процесса без Discord и браузера.`
      : `Per-Process Loopback требует Windows 11 Build ≥${minBuild} (обнаружен: ${osBuild || "—"}). Используйте режим DSP T2 ниже для подавления диалогов.`);
    const tip = supported ? "" : `Недоступно на Win10 (<${minBuild}): используется системный WASAPI Loopback.`;
    ["fw3-pl-proc", "fw3-pl-tree", "fw3-pl-autofollow", "btn-fw3-pl-apply"].forEach((id) => {
      const node = $(id);
      if (!node) return;
      node.disabled = !supported || (id === "btn-fw3-pl-apply" && plGuard.inFlight > 0);
      if (tip) window.DSB.setAttr(node, "title", tip); else node.removeAttribute("title");
    });
    const pid = isValidNum(st.target_pid) ? Math.round(Number(st.target_pid)) : null;
    const isExclude = st.mode === "exclude_tree" || st.include_tree === false;
    const baseText = pid !== null
      ? `Источник: ${st.target_exe || "Процесс"} (PID ${pid})${isExclude ? " · исключая дерево процесса" : " · только дерево процесса"}${st.auto_follow_active ? " · Auto-Follow" : ""}`
      : `Источник: Вся система (системный звук)${st.auto_follow ? " · авто-захват (ожидание)" : ""}`;
    window.DSB.setText($("fw3-pl-status"), st.last_error ? `${baseText} · ${st.last_error}` : baseText);
    if (!forceSync && (plGuard.dirty || plGuard.inFlight > 0)) return;
    const activeEl = forceSync ? null : document.activeElement;
    syncFieldValue("fw3-pl-proc", pid !== null ? String(pid) : "", null, activeEl, pid !== null ? `${st.target_exe || "Процесс"} (PID ${pid})` : "Вся система (системный звук)");
    syncCheckbox("fw3-pl-tree", !isExclude, activeEl);
    syncCheckbox("fw3-pl-autofollow", st.auto_follow === true, activeEl);
  }
  function renderT2Config(raw, forceSync = false) {
    const hc = unwrap(raw, "haptics_config");
    if (!hc || typeof hc !== "object") return;
    t2Guard.last = hc;
    if (!forceSync && (t2Guard.dirty || t2Guard.inFlight > 0)) return;
    const activeEl = forceSync ? null : document.activeElement;
    if (hc.haptics_mode) syncFieldValue("fw3-t2-mode", hc.haptics_mode, null, activeEl);
    if (isValidNum(hc.center_duck_strength)) syncFieldValue("fw3-t2-duck", Number(hc.center_duck_strength), "lbl-fw3-t2-duck", activeEl);
    if (isValidNum(hc.transient_boost)) syncFieldValue("fw3-t2-boost", Number(hc.transient_boost), "lbl-fw3-t2-boost", activeEl);
  }
  function readPreservedHapticsBase() {
    const hc = (window.DSB.lastSnapshot && window.DSB.lastSnapshot.audio && window.DSB.lastSnapshot.audio.haptics_config) || {};
    const num = (v, id, def) => (isValidNum(v) ? Number(v) : ($(id) && isValidNum($(id).value) ? Number($(id).value) : def));
    const flag = (v, id, def) => (typeof v === "boolean" ? v : ($(id) ? Boolean($(id).checked) : def));
    return {
      crossover_hz: num(hc.crossover_hz, "hap-hz", 160), haptics_gain: num(hc.haptics_gain, "hap-gain", 1.25), rumble_vcm_gain: num(hc.rumble_vcm_gain, "hap-rumble", 0.85),
      audio_to_haptics_enabled: flag(hc.audio_to_haptics_enabled, "hap-a2h", true), rumble_to_vcm_enabled: flag(hc.rumble_to_vcm_enabled, "hap-r2v", true),
    };
  }
  function buildProcAndT2Card() {
    const initTip = "Определение поддержки Windows 11 Build 20348+…";
    const selProc = makeSelect("fw3-pl-proc", [["", "Вся система (системный звук)"]], { "aria-describedby": "fw3-pl-hint", title: initTip }); selProc.disabled = true;
    selProc.addEventListener("blur", () => { if (pendingProcState) { const s = pendingProcState; pendingProcState = null; populateProcessOptions(s.procs, s.preferredPid, s.preferredExe); } });
    const chkTree = el("input", { id: "fw3-pl-tree", type: "checkbox", title: initTip, "aria-describedby": "fw3-pl-hint" }); chkTree.checked = true; chkTree.disabled = true;
    const chkAuto = el("input", { id: "fw3-pl-autofollow", type: "checkbox", title: initTip }); chkAuto.disabled = true;
    const btnRefresh = el("button", { id: "btn-fw3-pl-refresh", type: "button", className: "btn btn-secondary btn-xs", textContent: "Обновить список" });
    const btnApplyPl = el("button", { id: "btn-fw3-pl-apply", type: "button", className: "btn btn-primary btn-xs", title: initTip, "aria-describedby": "fw3-pl-hint", textContent: "Применить источник" }); btnApplyPl.disabled = true;
    const selT2 = makeSelect("fw3-t2-mode", T2_MODES), btnT2Save = el("button", { id: "btn-fw3-t2-save", type: "button", className: "btn btn-primary btn-xs", textContent: "Сохранить DSP T2" });
    const t2Grid = el("div", { className: "form-grid" }, [
      el("label", { for: "fw3-t2-mode", className: "field-wide" }, [document.createTextNode("Режим обработки аудио-хаптики"), selT2]),
      makeSlider("fw3-t2-duck", "lbl-fw3-t2-duck", "Подавление диалогов (Center-Duck)", 0, 1, 0.65, "0.05"),
      makeSlider("fw3-t2-boost", "lbl-fw3-t2-boost", "Акцент ударов (Transient Boost)", 0, 2, 0.5, "0.05"),
    ]);
    wireDirty([selProc, chkTree, chkAuto], plGuard);
    wireDirty([selT2, t2Grid.querySelector("#fw3-t2-duck"), t2Grid.querySelector("#fw3-t2-boost")], t2Guard);
    btnRefresh.addEventListener("click", window.DSB.safeButtonAction(btnRefresh, async () => {
      const res = await window.DSB.apiJson("/api/audio/processes"), pl = res && typeof res === "object" ? res.process_loopback : null;
      populateProcessOptions(res, pl && typeof pl === "object" && "target_pid" in pl ? pl.target_pid : undefined, (pl && pl.target_exe) || "");
      if (pl) renderProcessLoopback(pl, false);
      window.DSB.showAlert(`Список процессов обновлён (${plLastProcesses.length}).`);
    }));
    btnApplyPl.addEventListener("click", window.DSB.safeButtonAction(btnApplyPl, async () => {
      if (!plSupported) throw new Error("Per-Process Loopback недоступен на данной версии Windows (<20348).");
      const rawPid = String(selProc.value || "").trim(), parsed = rawPid ? Number(rawPid) : null;
      if (rawPid && (!/^\d+$/.test(rawPid) || !Number.isInteger(parsed) || parsed < 1 || parsed > 0xffffffff)) throw new Error("Некорректный PID целевого процесса.");
      const mode = chkTree.checked ? "include_tree" : "exclude_tree";
      await guardedPost(plGuard, "/api/audio/process-loopback", { target_pid: parsed, include_tree: Boolean(chkTree.checked), mode, auto_follow: Boolean(chkAuto.checked) },
        renderProcessLoopback, () => window.DSB.lastSnapshot && window.DSB.lastSnapshot.process_loopback,
        parsed !== null ? `Per-Process Loopback (${mode === "include_tree" ? "только процесс" : "исключить процесс"}) → PID ${parsed}.` : (chkAuto.checked ? "Включён авто-захват игр (F7 Game-Follow)." : "Включён системный WASAPI Loopback."));
    }));
    btnT2Save.addEventListener("click", window.DSB.safeButtonAction(btnT2Save, async () => {
      const duck = isValidNum($("fw3-t2-duck").value) ? Number($("fw3-t2-duck").value) : NaN, boost = isValidNum($("fw3-t2-boost").value) ? Number($("fw3-t2-boost").value) : NaN;
      if (!Number.isFinite(duck) || duck < 0 || duck > 1 || !Number.isFinite(boost) || boost < 0 || boost > 2) throw new Error("Некорректные параметры DSP T2 (Center-Duck 0..1, Transient Boost 0..2).");
      const payload = { ...readPreservedHapticsBase(), haptics_mode: selT2.value, center_duck_strength: duck, transient_boost: boost };
      const t2Lbl = (T2_MODES.find(([v]) => v === payload.haptics_mode) || [payload.haptics_mode, payload.haptics_mode])[1];
      await guardedPost(t2Guard, "/api/audio/haptics", payload, (res, force) => {
        const hc = unwrap(res, "haptics_config");
        renderT2Config(hc && typeof hc === "object" && ("haptics_mode" in hc || "center_duck_strength" in hc) ? hc : payload, force);
      }, () => window.DSB.lastSnapshot && window.DSB.lastSnapshot.audio && window.DSB.lastSnapshot.audio.haptics_config, `Режим DSP T2 сохранён (${t2Lbl}).`);
    }));
    return el("article", { id: "fw3-proc-t2-card", className: "card fw3-card" }, [
      cardHead("Захват процесса (Win11) и режим DSP T2", el("span", { id: "fw3-pl-cap-badge", className: "badge badge-info", textContent: "Проверка ОС…" })),
      el("p", { id: "fw3-pl-hint", className: "fw3-inline-status", textContent: "Определение поддержки WASAPI Per-Process Loopback…" }),
      el("div", { className: "form-grid mt-sm" }, [
        el("label", { for: "fw3-pl-proc", className: "field-wide" }, [document.createTextNode("Источник захвата процесса"), selProc]),
        el("label", { for: "fw3-pl-tree", className: "checkbox-row field-wide" }, [chkTree, el("span", { textContent: "Только этот процесс и его дерево (снять — исключить процесс из системного звука)" })]),
        el("label", { for: "fw3-pl-autofollow", className: "checkbox-row field-wide" }, [chkAuto, el("span", { textContent: "Авто-захват активной игры (F7 Game-Follow)" })]),
      ]),
      el("div", { className: "btn-row wrap" }, [btnRefresh, btnApplyPl]),
      el("p", { id: "fw3-pl-status", className: "fw3-inline-status", role: "status", "aria-live": "polite", textContent: "Источник: Вся система (системный звук)" }),
      el("hr", { className: "divider" }), el("h3", { textContent: "T2: Удары и подавление диалогов" }), t2Grid, el("div", { className: "btn-row wrap" }, [btnT2Save]),
    ]);
  }
  // --- T4: TRIGGER-SYNC VCM MICRO-DETENTS ---
  function renderDetents(raw, forceSync = false) {
    const st = unwrap(raw, "trigger_detents"); if (!st || typeof st !== "object") return;
    detGuard.last = st; const cfg = st.config || {}, enabled = Boolean(st.enabled !== undefined ? st.enabled : cfg.enabled);
    setBadge("fw3-det-state-badge", enabled ? "Активен" : "Выкл (Opt-in)", enabled ? "badge badge-ok" : "badge badge-info");
    window.DSB.setText($("fw3-det-l2-clicks"), intOr(st.left_clicks, 0)); window.DSB.setText($("fw3-det-r2-clicks"), intOr(st.right_clicks, 0));
    if (!forceSync && (detGuard.dirty || detGuard.inFlight > 0)) return;
    const activeEl = forceSync ? null : document.activeElement;
    syncCheckbox("fw3-det-enabled", enabled, activeEl);
    if (Array.isArray(cfg.detent_positions) && cfg.detent_positions.length) syncFieldValue("fw3-det-preset", cfg.detent_positions.join(","), null, activeEl, `Свой (${cfg.detent_positions.join(", ")})`);
    if (isValidNum(cfg.strength)) syncFieldValue("fw3-det-str", Number(cfg.strength), "lbl-fw3-det-str", activeEl);
    if (isValidNum(cfg.pulse_hz)) syncFieldValue("fw3-det-hz", Number(cfg.pulse_hz), "lbl-fw3-det-hz", activeEl);
    syncCheckbox("fw3-det-release", cfg.fire_on_release, activeEl);
  }
  function buildDetentsCard() {
    const chkEnabled = el("input", { id: "fw3-det-enabled", type: "checkbox" }), selPreset = makeSelect("fw3-det-preset", DETENT_PRESETS);
    const chkRelease = el("input", { id: "fw3-det-release", type: "checkbox" }), chkAds = el("input", { id: "fw3-ads-enabled", type: "checkbox" });
    wireAdsToggle(chkAds);
    const btnSave = el("button", { id: "btn-fw3-det-save", type: "button", className: "btn btn-primary btn-xs", textContent: "Сохранить щелчки" });
    const grid = el("div", { className: "form-grid" }, [
      el("label", { for: "fw3-det-enabled", className: "checkbox-row field-wide" }, [chkEnabled, el("span", { textContent: "Включить VCM микро-щелчки триггеров (опц.)" })]),
      el("label", { for: "fw3-det-preset", className: "field-wide" }, [document.createTextNode("Точки щелчка (16..245)"), selPreset]),
      makeSlider("fw3-det-str", "lbl-fw3-det-str", "Сила импульса", 0.05, 1.0, 0.65, "0.05"),
      makeSlider("fw3-det-hz", "lbl-fw3-det-hz", "Частота импульса (Гц)", 60, 320, 180, "5"),
      el("label", { for: "fw3-det-release", className: "checkbox-row field-wide" }, [chkRelease, el("span", { textContent: "Щелчок при отпускании" })]),
      el("label", { for: "fw3-ads-enabled", className: "checkbox-row field-wide" }, [chkAds, el("span", { textContent: "Режим ADS L2→R2 (безопасный при R2 < 16)" })]),
    ]);
    wireDirty([chkEnabled, selPreset, grid.querySelector("#fw3-det-str"), grid.querySelector("#fw3-det-hz"), chkRelease], detGuard);
    btnSave.addEventListener("click", window.DSB.safeButtonAction(btnSave, async () => {
      const positions = String(selPreset.value || "").split(",").map((s) => Number(s.trim()));
      const badPos = !positions.length || positions.length > 8 || positions.some((n, i) => !Number.isInteger(n) || n < 16 || n > 245 || (i > 0 && n - positions[i - 1] < 12));
      if (badPos) throw new Error("Некорректные позиции щелчков (1..8 возрастающих целых 16..245, шаг ≥12).");
      const strength = isValidNum($("fw3-det-str").value) ? Number($("fw3-det-str").value) : NaN, pulseHz = isValidNum($("fw3-det-hz").value) ? Number($("fw3-det-hz").value) : NaN;
      if (!Number.isFinite(strength) || strength < 0.05 || strength > 1 || !Number.isFinite(pulseHz) || pulseHz < 60 || pulseHz > 320) throw new Error("Некорректные параметры импульса VCM (Strength 0.05..1.0, Pulse 60..320 Гц).");
      const payload = { enabled: Boolean(chkEnabled.checked), detent_positions: positions, strength, pulse_hz: pulseHz, fire_on_release: Boolean(chkRelease.checked) };
      await guardedPost(detGuard, "/api/trigger-detents/config", payload, renderDetents,
        () => window.DSB.lastSnapshot && window.DSB.lastSnapshot.trigger_detents, `Микро-щелчки курков сохранены (${payload.enabled ? "ВКЛ" : "ВЫКЛ"}).`);
    }));
    return el("article", { id: "fw3-detents-card", className: "card fw3-card" }, [
      cardHead("Микро-щелчки курков VCM", [
        el("span", { className: "badge badge-accent", textContent: "Опц. · 250 Гц HID → VCM" }),
        el("span", { id: "fw3-det-state-badge", className: "badge badge-info", textContent: "Выкл (опц.)" }),
      ]),
      el("p", { className: "hint", textContent: "Чистый VCM-синтез коротких тактильных щелчков при прохождении L2/R2 через заданные пороги (без изменения HID-опкодов триггеров)." }),
      grid, el("div", { className: "btn-row wrap" }, [btnSave]),
      el("div", { className: "metrics-row" }, [
        mBox("Щелчков L2", el("strong", { id: "fw3-det-l2-clicks", textContent: "0" })),
        mBox("Щелчков R2", el("strong", { id: "fw3-det-r2-clicks", textContent: "0" })),
      ]),
    ]);
  }
  // --- F8-WIRETAP: LIVE ARBITRATION / HID-DIFF / DSX-PACKET INSPECTOR ---
  const isDsxTabVisible = () => {
    if (document.hidden) return false;
    const de = document.documentElement; if (de && de.dataset && de.dataset.uiMode === "simple") return false;
    const t = $("tab-dsx"); return !t || (!t.hidden && t.offsetParent !== null);
  };
  const wtCh = () => ($("fw3-wt-channel") && $("fw3-wt-channel").value) || "all";
  function renderWiretapEvents(events) {
    const box = $("fw3-wt-log"); if (!box) return;
    const valid = Array.isArray(events) ? events.filter((ev) => ev && typeof ev === "object") : [];
    if (!valid.length) {
      const key = wtEnabled ? "on" : "off", msg = wtEnabled ? WT_EMPTY_ON : WT_EMPTY_OFF;
      if (box.childNodes.length === 1 && box.firstChild && box.firstChild.className === "fw3-wt-empty" && box.firstChild.getAttribute("data-wt-empty") === key) return;
      box.replaceChildren(el("p", { className: "fw3-wt-empty", "data-wt-empty": key, textContent: msg })); return;
    }
    box.replaceChildren(...valid.slice().reverse().map((ev) => {
      const ch = WT_VALID_CH.has(ev.channel) ? ev.channel : "arbitration";
      const children = [el("div", { className: "fw3-wt-head" }, [
        el("span", { className: "fw3-wt-seq", textContent: `#${intOr(ev.seq, 0)}` }),
        el("span", { className: "fw3-wt-ch", "data-ch": ch, textContent: WT_CH_LABELS[ch] || ch }),
        el("span", { className: "fw3-wt-summary", textContent: String(ev.summary || "") }),
      ])];
      if (ch === "hid_diff" && ev.details && Array.isArray(ev.details.diffs) && ev.details.diffs.length) {
        const diffs = ev.details.diffs;
        const badges = diffs.slice(0, MAX_DIFF_BADGES).map((d) => el("span", { className: "fw3-wt-diff", textContent: `@${intOr(d && d.offset, 0)}: ${String((d && d.old) ?? "")}→${String((d && d.new) ?? "")} [${String((d && d.section) ?? "other")}]` }));
        const total = Math.max(diffs.length, intOr(ev.details.total_changed_bytes, diffs.length));
        if (total > MAX_DIFF_BADGES) badges.push(el("span", { className: "fw3-wt-diff", textContent: `+${total - MAX_DIFF_BADGES}` }));
        children.push(el("div", { className: "fw3-wt-diffs" }, badges));
      }
      return el("div", { className: "fw3-wt-item" }, children);
    }));
  }
  async function fetchWiretapEvents() {
    if (wtCooldownTimer !== null) { clearTimeout(wtCooldownTimer); wtCooldownTimer = null; }
    if (wtFetchInFlight) { wtFetchPending = true; return; }
    const myGen = wtFetchGen, ch = wtCh(), startedSeq = wtLatestSeq;
    const url = ch !== "all" ? `${WT_EVENTS_URL}?limit=60&channel=${encodeURIComponent(ch)}` : `${WT_EVENTS_URL}?limit=60`;
    let succeeded = false;
    wtFetchInFlight = true; wtFetchPending = false; wtLastFetchAt = performance.now();
    try {
      const res = await window.DSB.apiJson(url);
      if (myGen !== wtFetchGen) return;
      succeeded = true; wtErrCount = 0;
      const wtObj = res && typeof res === "object" && "wiretap" in res ? res.wiretap : null;
      const resSeq = wtObj && isValidNum(wtObj.latest_seq) ? Math.round(Number(wtObj.latest_seq)) : startedSeq;
      if (wtObj && resSeq >= wtLatestSeq) renderWiretapStatus(wtObj, false, true);
      wtLastFetchedSeq = resSeq; wtLastFetchedChannel = ch;
      const evList = unwrap(res, "events");
      renderWiretapEvents(Array.isArray(evList) ? evList : []);
    } catch (err) {
      if (myGen === wtFetchGen) { wtErrCount = Math.min(6, wtErrCount + 1); }
      throw err;
    } finally {
      wtFetchInFlight = false;
      const chChanged = wtCh() !== wtLastFetchedChannel, hadPending = wtFetchPending; wtFetchPending = false;
      if (myGen !== wtFetchGen) {
        if (wtEnabled && isDsxTabVisible() && wtBufferedCount > 0 && wtLatestSeq !== wtLastFetchedSeq) scheduleWiretapFetch(false);
      } else {
        const stale = wtEnabled && isDsxTabVisible() && (wtLatestSeq !== wtLastFetchedSeq || chChanged);
        if (succeeded && stale) scheduleWiretapFetch(false);
        else if (succeeded && hadPending && chChanged && isDsxTabVisible() && (wtEnabled || wtBufferedCount > 0)) fetchWiretapEvents().catch(() => {});
        else if (!succeeded && wtEnabled && isDsxTabVisible()) scheduleWiretapFetch(false);
      }
    }
  }
  function scheduleWiretapFetch(force = false) {
    if (wtClearInFlight) return;
    if (force) wtErrCount = 0;
    if (!force && (!wtEnabled || !isDsxTabVisible() || (wtLatestSeq === wtLastFetchedSeq && wtCh() === wtLastFetchedChannel))) return;
    if (wtFetchInFlight) { wtFetchPending = true; return; }
    const cooldown = force ? 0 : Math.min(WT_MAX_BACKOFF_MS, WT_COOLDOWN_MS * Math.pow(2, Math.min(wtErrCount, 6)));
    const elapsed = performance.now() - wtLastFetchAt;
    if (!force && elapsed < cooldown) {
      if (wtCooldownTimer === null) wtCooldownTimer = setTimeout(() => { wtCooldownTimer = null; scheduleWiretapFetch(false); }, Math.max(0, cooldown - elapsed));
      return;
    }
    fetchWiretapEvents().catch(() => {});
  }
  function renderWiretapStatus(raw, forceSync = false, skipAutoFetch = false) {
    const st = unwrap(raw, "wiretap");
    if (!st || typeof st !== "object") return;
    if (forceSync || wtToggleGuard.inFlight === 0) { wtToggleGuard.last = st; wtEnabled = Boolean(st.enabled); }
    const buf = intOr(st.buffered_count ?? st.captured_count, 0), seq = intOr(st.latest_seq ?? st.seq, 0);
    if (wtClearInFlight && !forceSync) return;
    wtBufferedCount = buf; wtLatestSeq = seq;
    window.DSB.setText($("fw3-wt-buf"), buf); window.DSB.setText($("fw3-wt-seq"), seq); window.DSB.setText($("fw3-wt-drop"), intOr(st.dropped_total, 0));
    if (forceSync || wtToggleGuard.inFlight === 0) syncCheckbox("fw3-wt-enabled", wtEnabled, forceSync ? null : document.activeElement);
    if (buf === 0) { wtLastFetchedSeq = seq; renderWiretapEvents([]); return; }
    if (!skipAutoFetch && wtEnabled && isDsxTabVisible() && seq !== wtLastFetchedSeq) scheduleWiretapFetch(false);
  }
  function buildWiretapCard() {
    const chkEnabled = el("input", { id: "fw3-wt-enabled", type: "checkbox" }), selChannel = makeSelect("fw3-wt-channel", WT_CHANNELS);
    const btnRefresh = el("button", { id: "btn-fw3-wt-refresh", type: "button", className: "btn btn-secondary btn-xs", textContent: "Обновить" });
    const btnClear = el("button", { id: "btn-fw3-wt-clear", type: "button", className: "btn btn-danger btn-xs", textContent: "Очистить" });
    chkEnabled.addEventListener("change", async () => {
      const nextVal = Boolean(chkEnabled.checked), gen = ++wtToggleGuard.editGen;
      wtToggleGuard.inFlight += 1;
      try {
        const res = await window.DSB.apiJson("/api/wiretap/config", "POST", { enabled: nextVal });
        wtToggleGuard.inFlight = Math.max(0, wtToggleGuard.inFlight - 1);
        if (wtToggleGuard.editGen !== gen) {
          if (wtToggleGuard.inFlight === 0 && wtToggleGuard.last) renderWiretapStatus(wtToggleGuard.last, true, true);
          return;
        }
        renderWiretapStatus(res, true, true);
        if (nextVal && isDsxTabVisible()) scheduleWiretapFetch(true);
        window.DSB.showAlert(`F8-Wiretap ${nextVal ? "включён" : "выключен"}.`);
      } catch (err) {
        wtToggleGuard.inFlight = Math.max(0, wtToggleGuard.inFlight - 1);
        const fb = wtToggleGuard.last || (window.DSB.lastSnapshot && window.DSB.lastSnapshot.wiretap);
        if (wtToggleGuard.inFlight === 0 && wtToggleGuard.editGen === gen) { if (fb) renderWiretapStatus(fb, true, true); else chkEnabled.checked = !nextVal; }
        window.DSB.showAlert(err.message || String(err), "error");
      }
    });
    selChannel.addEventListener("change", () => {
      if (!isDsxTabVisible() || (!wtEnabled && wtBufferedCount === 0)) return;
      wtErrCount = 0; fetchWiretapEvents().catch((e) => window.DSB.showAlert(e.message || String(e), "error"));
    });
    btnRefresh.addEventListener("click", window.DSB.safeButtonAction(btnRefresh, () => { wtErrCount = 0; return fetchWiretapEvents(); }));
    const runWtClear = window.DSB.safeButtonAction(btnClear, async () => {
      wtClearInFlight = true; wtFetchGen += 1; wtErrCount = 0;
      if (wtCooldownTimer !== null) { clearTimeout(wtCooldownTimer); wtCooldownTimer = null; }
      try {
        const res = await window.DSB.apiJson("/api/wiretap/clear", "POST", {});
        wtFetchGen += 1; wtClearInFlight = false;
        renderWiretapStatus(res, true, true);
        wtBufferedCount = 0; wtLastFetchedSeq = wtLatestSeq; renderWiretapEvents([]);
        window.DSB.showAlert("Буфер событий F8-Wiretap очищен.");
      } finally { wtClearInFlight = false; }
    });
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.armInlineConfirm === "function") {
      window.DSB_WIDGETS.armInlineConfirm(btnClear, { confirmText: "Точно очистить?", onConfirm: runWtClear });
    } else { btnClear.addEventListener("click", runWtClear); }
    return el("article", { id: "fw3-wiretap-card", className: "card fw3-card mt-1" }, [
      cardHead("Инспектор пакетов F8-Wiretap (арбитраж, HID и DSX)", [
        el("span", { className: "badge badge-ok", textContent: "Только чтение · Zero-PII" }),
        el("span", { className: "badge badge-info", textContent: "Кольцевой буфер 100" }),
      ]),
      el("div", { className: "form-grid" }, [
        el("label", { for: "fw3-wt-enabled", className: "checkbox-row" }, [chkEnabled, el("span", { textContent: "Включить запись F8-Wiretap (опц.)" })]),
        el("label", { for: "fw3-wt-channel" }, [document.createTextNode("Фильтр канала"), selChannel]),
      ]),
      el("div", { className: "btn-row wrap" }, [btnRefresh, btnClear]),
      el("div", { className: "metrics-row" }, [
        mBox("В буфере", el("strong", { id: "fw3-wt-buf", textContent: "0" })),
        mBox("Последний №", el("strong", { id: "fw3-wt-seq", textContent: "0" })),
        mBox("Вытеснено", el("strong", { id: "fw3-wt-drop", textContent: "0" })),
      ]),
      el("div", { id: "fw3-wt-log", className: "fw3-wt-log", role: "log", "aria-live": "off", tabindex: "0", "aria-label": "Журнал событий F8-Wiretap" }, [
        el("p", { className: "fw3-wt-empty", "data-wt-empty": "off", textContent: WT_EMPTY_OFF }),
      ]),
    ]);
  }
  function wireAdsToggle(chkAds) {
    if (!chkAds) return;
    chkAds.addEventListener("change", async () => {
      const desired = Boolean(chkAds.checked), gen = ++adsGuard.editGen; adsGuard.inFlight += 1;
      try {
        const res = await window.DSB.apiJson("/api/triggers/reactive", "POST", { enabled: desired });
        if (adsGuard.editGen !== gen) return;
        const rt = unwrap(res, "reactive_triggers"); if (rt && typeof rt.enabled === "boolean") chkAds.checked = rt.enabled;
        window.DSB.showAlert(`ADS L2→R2 ${chkAds.checked ? "включён" : "выключен"}.`);
      } catch (err) {
        if (adsGuard.editGen === gen) chkAds.checked = !desired;
        window.DSB.showAlert(err.message || String(err), "error");
      } finally { adsGuard.inFlight = Math.max(0, adsGuard.inFlight - 1); }
    });
  }
  function handleSnapshot(evt) {
    const snap = evt && evt.detail; if (!snap) return;
    if (Array.isArray(snap.profiles) && snap.profiles.length) populateProfileOptions(snap.profiles);
    if (snap.multi_pad) renderMultiPad(snap.multi_pad);
    if (snap.process_loopback) renderProcessLoopback(snap.process_loopback);
    if (snap.audio && snap.audio.haptics_config) renderT2Config(snap.audio.haptics_config);
    if (snap.trigger_detents) renderDetents(snap.trigger_detents);
    if (snap.reactive_triggers && adsGuard.inFlight === 0) syncCheckbox("fw3-ads-enabled", snap.reactive_triggers.enabled === true, document.activeElement);
    if (snap.wiretap) renderWiretapStatus(snap.wiretap);
  }
  window.DSB_PRO_LAB = { update: (snap) => handleSnapshot({ detail: snap }), guardedPost };
  const mountCard = (hostId, cardId, card) => { const h = $(hostId); if (!h) return; const ex = $(cardId); if (ex) ex.replaceWith(card); else h.append(card); };
  function bootProLab() {
    if (!window.DSB) return;
    const prevKeepDisabled = window.DSB.shouldKeepDisabled;
    window.DSB.shouldKeepDisabled = (btn) => Boolean((typeof prevKeepDisabled === "function" && prevKeepDisabled(btn)) || (btn && btn.id === "btn-fw3-pl-apply" && !plSupported));
    mountCard("tab-overview", "fw3-multipad-card", buildMultiPadCard());
    const audioTab = $("tab-audio");
    if (audioTab) {
      let row = $("fw3-audio-row");
      if (!row) { row = el("div", { id: "fw3-audio-row", className: "grid-2 mt-1" }); audioTab.append(row); }
      row.replaceChildren(buildProcAndT2Card(), buildDetentsCard());
      if (typeof window.DSB.syncAllRangeFills === "function") window.DSB.syncAllRangeFills(row);
    } else wireAdsToggle($("fw3-ads-enabled"));
    mountCard("tab-dsx", "fw3-wiretap-card", buildWiretapCard());
    if (audioTab || $("tab-overview") || $("tab-dsx")) {
      if (Array.isArray(window.DSB.profiles) && window.DSB.profiles.length) populateProfileOptions(window.DSB.profiles);
      else (typeof window.DSB.getProfilesCached === "function" ? window.DSB.getProfilesCached() : window.DSB.apiJson("/api/profiles")).then((d) => populateProfileOptions(d)).catch(() => {});
      window.DSB.apiJson("/api/controllers").then((res) => { if (window.DSB.lastSnapshot && !mpGuard.last && mpGuard.editGen === 0 && mpGuard.inFlight === 0) renderMultiPad(res, true); }).catch(() => {});
      window.DSB.apiJson("/api/audio/processes").then((res) => {
        const pl = res && typeof res === "object" ? res.process_loopback : null;
        populateProcessOptions(res, pl && typeof pl === "object" && "target_pid" in pl ? pl.target_pid : undefined, (pl && pl.target_exe) || "");
        if (pl && !plGuard.last && plGuard.editGen === 0 && plGuard.inFlight === 0) renderProcessLoopback(pl, true);
      }).catch(() => {});
      window.DSB.apiJson("/api/trigger-detents").then((res) => { if (!detGuard.last && detGuard.editGen === 0 && detGuard.inFlight === 0) renderDetents(res, true); }).catch(() => {});
    }
    window.addEventListener("dsb:profiles-loaded", (evt) => populateProfileOptions((evt && evt.detail) || window.DSB.profiles));
    window.addEventListener("dsb:tab-change", (evt) => { if (evt && evt.detail && evt.detail.tab === "dsx") scheduleWiretapFetch(false); });
    if (typeof document.addEventListener === "function") document.addEventListener("visibilitychange", () => { if (isDsxTabVisible()) scheduleWiretapFetch(false); });
    window.addEventListener("dsb:snapshot", handleSnapshot);
    if (window.DSB.lastSnapshot) handleSnapshot({ detail: window.DSB.lastSnapshot });
  }
  if (document.readyState === "interactive" || document.readyState === "complete") bootProLab(); else window.addEventListener("DOMContentLoaded", bootProLab);
})();
