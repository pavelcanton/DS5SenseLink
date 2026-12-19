/* DS5SenseLink v0.8.3 — Trigger Lab, DSX, Doctor, Games, Mod Hub, Telemetry & Guide */
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const ALLOWED_DOCTOR_LEVELS = new Set(["ok", "warn", "error", "info"]);
  const DSX_BTN_IDS = new Set(["btn-dsx-weapon", "btn-dsx-rgb", "btn-dsx-rumble", "btn-dsx-status", "btn-dsx-reset", "btn-dsx-firewall"]);
  const TEL_SRC_NAMES = { forza: "Forza", f1: "F1", ac_acc: "AC / ACC", ac_evo: "AC EVO", beamng: "BeamNG", codemasters: "Codemasters", scs: "ETS2 / ATS" };
  const TRIG_MODE_RU = { off: "выкл", feedback: "упор", weapon: "спуск", vibration: "вибрация", bow: "лук", galloping: "галоп", machine: "пулемёт" };
  const RDR2_PRESET_IDS = ["oldkrab_rdr2_dualsense", "ultimate_asi_loader", "awalol_ds5dongle"];
  const selectedMods = new Set(), modHealthMap = new Map();
  let cachedModHubData = null, lastDsxEventsKey = "", dsxRunning = false, dsxPort = 6969, lastConfirmedDsxTtl = "5";
  let activeProfileId = "default", lastSyncedProfileId = "", modFacet = "all";
  let knownProfileIds = new Set(), stagedModIds = new Set(), gamesAnnTimer = null, modsAnnTimer = null;
  const plFrames = (n) => (window.DSB_RU && typeof window.DSB_RU.plRu === "function" ? window.DSB_RU.plRu(n, "кадр", "кадра", "кадров") : `${n} кадров`);
  const askConfirm = (title, body, okLabel = "Подтвердить", warningText = "") => {
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.confirmDialog === "function") return window.DSB_WIDGETS.confirmDialog({ title, body, okLabel, danger: true, warningText });
    if (window.DSB && typeof window.DSB.showAlert === "function") window.DSB.showAlert("Окно подтверждения недоступно — действие отменено для безопасности.", "error");
    return Promise.resolve(false);
  };
  const on = (id, ev, fn) => { const n = $(id); if (n) n.addEventListener(ev, fn); };
  const safeNum = (val, fb = 0) => (window.DSB && typeof window.DSB.safeNum === "function" ? window.DSB.safeNum(val, fb) : (val === null || val === undefined || val === "" || typeof val === "boolean" ? fb : (Number.isFinite(Number(val)) ? Number(val) : fb)));
  const safeAction = (btnOrFn, maybeFn) => (typeof btnOrFn === "function" ? async () => { try { await btnOrFn(); } catch (err) { window.DSB.showAlert(err.message || String(err), "error"); } } : window.DSB.safeButtonAction(btnOrFn, maybeFn));
  function mk(tag, cls = "", text = "", kids = []) {
    const node = document.createElement(tag); if (cls) node.className = cls;
    if (text) node.textContent = text; kids.forEach((k) => { if (k) node.append(k); });
    return node;
  }
  const makeBadge = (text, cls = "badge-info") => mk("span", `badge ${cls}`, text);
  const makeBtn = (text, cls, onClick) => { const b = mk("button", `btn ${cls}`, text); b.type = "button"; if (onClick) b.addEventListener("click", onClick); return b; };
  const isSafeHttpsUrl = (raw) => { if (typeof raw !== "string" || !raw.trim()) return false; try { return new URL(raw).protocol === "https:"; } catch (_e) { return false; } };
  const parseStrictZones = (raw) => {
    const t = String(raw || "").trim(); if (!t) return null;
    const tok = t.split(",").map((s) => s.trim()); return tok.length === 10 && tok.every((x) => /^[0-8]$/.test(x)) ? tok.map(Number) : false;
  };
  // --- TRIGGER LAB LOCAL PREVIEW, BOUNDS & RECORDER ---
  function clampSlider(id, lblId, minVal, maxVal) {
    const el = $(id); if (!el) return 0;
    el.min = String(minVal); el.max = String(maxVal);
    const clamped = Math.max(minVal, Math.min(maxVal, Number(el.value)));
    if (String(clamped) !== el.value) el.value = String(clamped);
    window.DSB.setText($(lblId), el.value);
    if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(el);
    return clamped;
  }
  function setSliderBoundsForMode(mode) {
    const setR = (id, lo, hi) => { const el = $(id); if (el) { el.min = String(lo); el.max = String(hi); } };
    if (mode === "weapon") { setR("trig-pos", 2, 7); setR("trig-end", 3, 8); }
    else if (mode === "bow") { setR("trig-pos", 0, 7); setR("trig-end", 1, 8); setR("trig-snap", 1, 8); }
    else if (mode === "galloping") { setR("trig-pos", 0, 8); setR("trig-end", 1, 9); setR("trig-f1", 0, 6); setR("trig-f2", 1, 7); }
    else if (mode === "machine") { setR("trig-pos", 0, 8); setR("trig-end", 1, 9); }
    else { setR("trig-pos", 0, 9); setR("trig-end", 0, 9); }
  }
  function enforceTriggerBounds() {
    const mode = $("trig-mode").value;
    if (mode === "weapon") { const p = clampSlider("trig-pos", "lbl-t-pos", 2, 7); clampSlider("trig-end", "lbl-t-end", p + 1, 8); }
    else if (mode === "bow") { const p = clampSlider("trig-pos", "lbl-t-pos", 0, 7); clampSlider("trig-end", "lbl-t-end", p + 1, 8); clampSlider("trig-snap", "lbl-t-snap", 1, 8); }
    else if (mode === "galloping") {
      const p = clampSlider("trig-pos", "lbl-t-pos", 0, 8); clampSlider("trig-end", "lbl-t-end", p + 1, 9);
      const f1 = clampSlider("trig-f1", "lbl-t-f1", 0, 6); clampSlider("trig-f2", "lbl-t-f2", f1 + 1, 7);
    } else if (mode === "machine") { const p = clampSlider("trig-pos", "lbl-t-pos", 0, 8); clampSlider("trig-end", "lbl-t-end", p + 1, 9); }
    else { clampSlider("trig-pos", "lbl-t-pos", 0, 9); clampSlider("trig-end", "lbl-t-end", 0, 9); }
  }
  function sampleLocalTriggerCurve() {
    const mode = $("trig-mode").value, pos = Number($("trig-pos").value), end = Number($("trig-end").value);
    const str = Number($("trig-str").value), freq = Number($("trig-freq").value), snap = Number($("trig-snap").value);
    const parsedZones = parseStrictZones($("trig-zones").value), zones = Array.isArray(parsedZones) ? parsedZones : null;
    const eff = () => zones || Array.from({ length: 10 }, (_, i) => (i >= pos ? str : 0));
    if (mode === "off") return Array(10).fill(0);
    if (mode === "feedback") return eff().map((v) => v / 8);
    if (mode === "vibration") return freq === 0 ? Array(10).fill(0) : eff().map((v) => v / 8);
    if (mode === "weapon") return Array.from({ length: 10 }, (_, i) => (i >= pos && i < end ? str / 8 : 0));
    if (mode === "bow") {
      if (str === 0 || snap === 0) return Array(10).fill(0);
      const steps = Math.max(1, end - pos + 1);
      return Array.from({ length: 10 }, (_, i) => (i >= pos && i <= end ? Math.min(1, (str / 8) * ((i - pos + 1) / steps)) : 0));
    }
    if (mode === "galloping") return freq === 0 ? Array(10).fill(0) : Array.from({ length: 10 }, (_, i) => (i >= pos && i <= end ? 0.75 : 0));
    const peak = Math.max(Number($("trig-ampa").value), Number($("trig-ampb").value)) / 7;
    return freq === 0 ? Array(10).fill(0) : Array.from({ length: 10 }, (_, i) => (i >= pos && i <= end ? peak : 0));
  }
  function updateLocalTriggerPreview() {
    enforceTriggerBounds();
    if (typeof window.DSB.syncTriggerLabModeUi === "function") window.DSB.syncTriggerLabModeUi();
    window.DSB.setLocalTriggerPreview({ side: $("trig-side").value, curve: sampleLocalTriggerCurve() });
  }
  function wireTriggerLabControls() {
    on("trig-preset", "change", () => {
      const p = window.DSB.presets[$("trig-preset").value];
      if (!p) return;
      $("trig-mode").value = String(p.mode); setSliderBoundsForMode(String(p.mode));
      const fields = {
        pos: p.position, end: p.end_position, str: p.strength, freq: p.frequency, snap: p.snap_force,
        f1: p.first_foot ?? 2, f2: p.second_foot ?? 5, ampa: p.amplitude_a ?? 4, ampb: p.amplitude_b ?? 7, period: p.period ?? 4,
      };
      Object.entries(fields).forEach(([k, v]) => {
        const el = $(`trig-${k}`); if (!el) return;
        el.value = String(v); window.DSB.setText($(`lbl-t-${k}`), el.value);
        if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(el);
      });
      $("trig-zones").value = Array.isArray(p.zones) ? p.zones.join(",") : "";
      updateLocalTriggerPreview();
    });
    ["trig-side", "trig-mode"].forEach((id) => on(id, "change", updateLocalTriggerPreview));
    ["trig-pos", "trig-end", "trig-str", "trig-freq", "trig-snap", "trig-f1", "trig-f2", "trig-ampa", "trig-ampb", "trig-period", "trig-zones"].forEach((id) => on(id, "input", updateLocalTriggerPreview));
    if ($("trig-mode")) enforceTriggerBounds();
    on("btn-apply-trigger", "click", safeAction("btn-apply-trigger", async () => {
      enforceTriggerBounds();
      const parsedZones = parseStrictZones($("trig-zones").value);
      if (parsedZones === false) throw new Error("Кривая из 10 зон требует ровно 10 целых чисел 0..8.");
      const payload = { side: $("trig-side").value, trigger: {
        mode: $("trig-mode").value, position: Number($("trig-pos").value), end_position: Number($("trig-end").value),
        strength: Number($("trig-str").value), frequency: Number($("trig-freq").value), snap_force: Number($("trig-snap").value),
        first_foot: Number($("trig-f1").value), second_foot: Number($("trig-f2").value), amplitude_a: Number($("trig-ampa").value),
        amplitude_b: Number($("trig-ampb").value), period: Number($("trig-period").value), zones: parsedZones,
      } };
      await window.DSB.apiJson("/api/triggers", "POST", payload);
      window.DSB.setLocalTriggerPreview(null); window.DSB.showAlert(`Триггер ${payload.side === "left" ? "L2" : "R2"} обновлён (${TRIG_MODE_RU[payload.trigger.mode] || payload.trigger.mode}).`);
    }));
    on("btn-off-triggers", "click", safeAction("btn-off-triggers", async () => {
      const results = await Promise.allSettled([
        window.DSB.apiJson("/api/triggers", "POST", { side: "left", trigger: { mode: "off" } }),
        window.DSB.apiJson("/api/triggers", "POST", { side: "right", trigger: { mode: "off" } }),
      ]);
      const errs = results.filter((r) => r.status === "rejected").map((r) => (r.reason && r.reason.message) || String(r.reason));
      if (errs.length) throw new Error(errs.join("; "));
      window.DSB.setLocalTriggerPreview(null); window.DSB.showAlert("Оба триггера переведены в безопасный режим Off (0x05).");
    }));
  }
  function wireRecorderControls() {
    window.DSB.setAttr($("btn-rec-start"), "aria-pressed", "false");
    on("btn-rec-start", "click", safeAction("btn-rec-start", async () => {
      await window.DSB.apiJson("/api/recorder/start", "POST", { name: $("rec-name").value || "lab_session" });
      window.DSB.setAttr($("btn-rec-start"), "aria-pressed", "true"); window.DSB.showAlert("Запись Trigger Lab начата.");
    }));
    on("btn-rec-stop", "click", safeAction("btn-rec-stop", async () => {
      const rec = await window.DSB.apiJson("/api/recorder/stop", "POST", {});
      window.DSB.setAttr($("btn-rec-start"), "aria-pressed", "false");
      $("rec-json-out").value = JSON.stringify(rec, null, 2);
      window.DSB.showAlert(`Запись остановлена (${plFrames(rec.frames.length)}).`);
    }));
    on("btn-rec-replay", "click", safeAction("btn-rec-replay", async () => {
      const res = await window.DSB.apiJson("/api/recorder/replay", "POST", { speed: 1.0 });
      window.DSB.showAlert(`Воспроизведено: ${plFrames(res.frames_played)}.`);
    }));
    on("btn-rec-export", "click", safeAction("btn-rec-export", async () => {
      const rec = await window.DSB.apiJson("/api/recorder/export");
      $("rec-json-out").value = JSON.stringify(rec, null, 2); window.DSB.showAlert(`Экспортировано: ${plFrames(rec.frames.length)}.`);
    }));
    on("btn-rec-import", "click", safeAction("btn-rec-import", async () => {
      const raw = $("rec-json-out").value.trim();
      if (!raw) throw new Error("Вставьте JSON записи или сначала нажмите «Экспорт JSON».");
      const payload = await window.DSB.fetchWithCsrf("/api/recorder/import", (token) => ({
        method: "POST", headers: token ? { "Content-Type": "application/json", "X-CSRF-Token": token } : { "Content-Type": "application/json" }, body: raw,
      }));
      window.DSB.showAlert(`Запись «${payload.data.name}» импортирована (${plFrames(payload.data.frames.length)}).`);
    }));
  }
  // --- DSX UDP & SYSTEM DOCTOR ---
  function renderDsxStats(stats) {
    dsxRunning = Boolean(stats.running);
    if (stats.port) dsxPort = Number(stats.port) || 6969;
    const isSticky = Boolean(stats.sticky_ttl || stats.ttl_seconds === 0);
    window.DSB.setText($("dsx-status-badge"), dsxRunning ? (isSticky ? `UDP :${dsxPort} · Sticky` : `UDP :${dsxPort} активен`) : "UDP выкл");
    window.DSB.setClass($("dsx-status-badge"), dsxRunning ? "badge badge-ok" : "badge badge-info");
    const ttlSel = $("dsx-ttl-select");
    if (ttlSel && stats.ttl_seconds !== undefined && stats.ttl_seconds !== null) {
      const ttlNum = Number(stats.ttl_seconds);
      if (Number.isFinite(ttlNum)) {
        const key = String(ttlNum === 0 ? 0 : ttlNum);
        lastConfirmedDsxTtl = key;
        let customOpt = ttlSel.querySelector ? ttlSel.querySelector('option[data-custom-ttl="1"]') : null;
        if (!Array.from(ttlSel.options).some((o) => o.value === key && o !== customOpt)) {
          if (!customOpt) { customOpt = mk("option", "", ""); customOpt.setAttribute("data-custom-ttl", "1"); ttlSel.append(customOpt); }
          if (customOpt.value !== key || !customOpt.textContent) { customOpt.value = key; customOpt.textContent = `${key} с (CLI)`; }
        } else if (customOpt) customOpt.remove();
        if (document.activeElement !== ttlSel) ttlSel.value = key;
      }
    }
    window.DSB.setText($("m-dsx-rx"), stats.packets_received ?? 0);
    window.DSB.setText($("m-dsx-rej"), stats.packets_rejected ?? 0);
    window.DSB.setText($("m-dsx-blk"), stats.blocked_opcodes ?? 0);
    DSX_BTN_IDS.forEach((id) => { const btn = $(id); if (btn && btn.getAttribute("aria-busy") !== "true") btn.disabled = !dsxRunning; });
    const dsxOut = $("dsx-reply-out");
    if (dsxOut) {
      const curRaw = dsxOut._dsbRawText || dsxOut.textContent || "", defHint = "Нажмите любую кнопку теста или отправьте UDP JSON на активный локальный порт DSX.", offHint = "DSX UDP-сервер выключен (--udp-port 0 или порт занят). Перезапустите DS5SenseLink с активным UDP-портом, чтобы включить тесты.";
      if (!dsxRunning && (curRaw === defHint || curRaw.startsWith("Нажмите любую кнопку теста"))) window.DSB.setText(dsxOut, offHint);
      else if (dsxRunning && curRaw === offHint) window.DSB.setText(dsxOut, defHint);
    }
    const events = stats.recent_events || [];
    const nextKey = events.map((e) => `${e.peer}:${e.bytes}:${e.applied}:${e.blocked_opcodes}`).join("|");
    if (nextKey === lastDsxEventsKey) return;
    lastDsxEventsKey = nextKey;
    const container = $("dsx-events"); container.replaceChildren();
    if (!events.length) { container.textContent = "Пока нет принятых DSX UDP пакетов."; return; }
    events.forEach((ev) => {
      const head = mk("div", "list-item-head", "", [
        mk("strong", "", `${ev.peer} · ${ev.bytes}Б · применено=${ev.applied}`),
        makeBadge(ev.blocked_opcodes > 0 ? `ЗАБЛОК. ${ev.blocked_opcodes}` : "ОК", ev.blocked_opcodes > 0 ? "badge-error" : "badge-ok"),
      ]);
      container.append(mk("div", "list-item", "", [head, ev.errors && ev.errors.length ? mk("p", "", ev.errors.join("; ")) : null]));
    });
  }
  async function loadDoctor() {
    const list = $("doctor-list");
    list.textContent = "Выполняется read-only диагностика…";
    try {
      const report = await window.DSB.apiJson("/api/doctor");
      if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.renderDoctorReport === "function") {
        window.DSB_WIDGETS.renderDoctorReport(list, report, loadDoctor);
        return;
      }
      list.replaceChildren();
      (report.items || []).forEach((item) => {
        const safeLevel = ALLOWED_DOCTOR_LEVELS.has(String(item.level || "info").toLowerCase()) ? String(item.level).toLowerCase() : "info";
        const head = mk("div", "list-item-head", "", [mk("strong", "", `${item.title} (${item.code})`), makeBadge(window.DSB_RU && window.DSB_RU.formatDoctorLevel ? window.DSB_RU.formatDoctorLevel(safeLevel) : safeLevel.toUpperCase(), `badge-${safeLevel}`)]);
        list.append(mk("div", "list-item", "", [head, mk("p", "", item.summary), item.recommendation ? mk("p", "", `Рекомендация: ${item.recommendation}`) : null]));
      });
    } catch (err) {
      list.textContent = `Ошибка диагностики: ${err.message || String(err)}`;
      throw err;
    }
  }
  function renderTelemetryGauges(f) {
    const ledsWrap = $("tel-rpm-leds"), rpmMeter = $("meter-tel-rpm"), brkMeter = $("meter-tel-brk");
    const active = Boolean(f && f.is_race_on);
    const rpm = active ? Math.max(0, safeNum(f.rpm, 0)) : 0;
    const maxRpm = active ? Math.max(1000, safeNum(f.max_rpm, 8500)) : 8500;
    const rpmRatio = active ? Math.min(1, rpm / maxRpm) : 0;
    const brkRatio = active ? Math.min(1, Math.max(0, safeNum(f.brake, 0))) : 0;
    window.DSB.setText($("m-tel-rpm-pct"), `${Math.round(rpmRatio * 100)}%`);
    window.DSB.setText($("m-tel-rpm-bar"), `${Math.round(rpm)} / ${Math.round(maxRpm)}`);
    window.DSB.setText($("m-tel-brk-pct"), `${Math.round(brkRatio * 100)}%`);
    if (rpmMeter && rpmMeter.value !== rpmRatio) rpmMeter.value = rpmRatio;
    if (brkMeter && brkMeter.value !== brkRatio) brkMeter.value = brkRatio;
    if (!ledsWrap) return;
    const leds = Array.from(ledsWrap.children), litCount = active ? Math.round(rpmRatio * leds.length) : 0;
    leds.forEach((led, idx) => {
      let cls = "rpm-led";
      if (active && f.handbrake) cls = "rpm-led lit-cyan";
      else if (active && f.shift_light) cls = "rpm-led lit-shift";
      else if (idx < litCount) cls = idx < 6 ? "rpm-led lit-green" : idx < 9 ? "rpm-led lit-amber" : "rpm-led lit-red";
      window.DSB.setClass(led, cls);
    });
  }
  function renderTelemetrySnapshot(tel) {
    if (!tel) return;
    const badge = $("tel-status-badge"), counts = tel.packets_by_source || {}, f = tel.last_frame;
    window.DSB.setText(badge, tel.running ? "Приёмники активны" : "Остановлен");
    window.DSB.setClass(badge, tel.running ? "badge badge-ok" : "badge badge-info");
    window.DSB.setText($("m-tel-c-forza"), counts.forza || 0);
    window.DSB.setText($("m-tel-c-f1"), counts.f1 || 0);
    window.DSB.setText($("m-tel-c-ac"), `${counts.ac_acc || 0} / ${counts.ac_evo || 0}`);
    window.DSB.setText($("m-tel-c-beamng"), counts.beamng || 0);
    renderTelemetryGauges(f);
    if (!f) {
      window.DSB.setText($("m-tel-src"), "—"); window.DSB.setText($("m-tel-spd"), "0 км/ч");
      window.DSB.setText($("m-tel-rpm"), "0 / N"); window.DSB.setText($("m-tel-flags"), "—");
      return;
    }
    const fmtTag = String(f.format_tag || "").trim(), rawSrc = String(f.source || "—").trim() || "—", srcName = TEL_SRC_NAMES[rawSrc.toLowerCase()] || rawSrc, dispFmt = fmtTag.endsWith("_simulated") ? "симулятор" : fmtTag;
    const gearNum = Math.round(safeNum(f.gear, 0));
    const showFmt = dispFmt && dispFmt.toLowerCase() !== rawSrc.toLowerCase() && dispFmt.toLowerCase() !== srcName.toLowerCase();
    window.DSB.setText($("m-tel-src"), showFmt ? `${srcName} · ${dispFmt}` : srcName);
    window.DSB.setText($("m-tel-spd"), `${Math.max(0, safeNum(f.speed_kmh, 0)).toFixed(1)} км/ч`);
    window.DSB.setText($("m-tel-rpm"), `${Math.round(Math.max(0, safeNum(f.rpm, 0)))} / ${gearNum < 0 ? "R" : gearNum === 0 ? "N" : `G${gearNum}`}`);
    const flags = [];
    if (!f.is_race_on) flags.push("Пауза");
    if (f.abs_active) flags.push("ABS");
    if (f.tc_active) flags.push("TC");
    if (f.handbrake) flags.push("Ручник");
    if (f.shift_light) flags.push("Перекл.");
    window.DSB.setText($("m-tel-flags"), flags.length ? flags.join(" · ") : "Норма");
  }
  // --- PROFILES & 87 GAMES ---
  function renderGamesList(announce = false) {
    const query = ($("games-search").value || "").trim().toLowerCase();
    const modeFilter = $("games-mode-filter").value;
    const gList = $("games-list");
    gList.replaceChildren();
    const filtered = (window.DSB.games || []).filter((g) => (!modeFilter || g.passthrough_mode === modeFilter)
      && (!query || String(g.title || "").toLowerCase().includes(query) || String(g.category || "").toLowerCase().includes(query) || (g.exe_names || []).some((e) => String(e || "").toLowerCase().includes(query))));
    $("games-count-badge").textContent = String(filtered.length);
    if (announce && window.DSB && typeof window.DSB.announceLive === "function") {
      clearTimeout(gamesAnnTimer);
      gamesAnnTimer = setTimeout(() => window.DSB.announceLive(`Найдено игр: ${filtered.length}`), 300);
    }
    if (!filtered.length) { gList.append(mk("p", "hint", "Игры по заданному фильтру не найдены.")); return; }
    filtered.forEach((g) => {
      const modeMap = {
        native_usb_yield: ["Родной DualSense (USB)", "badge-ok"],
        direct_hid_mod_yield: ["Прямой HID-мод", "badge-warn"],
        telemetry: [`Телеметрия: ${TEL_SRC_NAMES[String(g.telemetry_source || "").toLowerCase()] || g.telemetry_source || "Sim"}`, "badge-accent"],
        dsu: ["Гироскоп DSU (:26760)", "badge-accent"],
        dsx_udp: [`DSX UDP ${dsxPort}`, "badge-info"],
        profile: [`Профиль: ${window.DSB_RU && window.DSB_RU.formatProfileName ? window.DSB_RU.formatProfileName({ id: g.profile_id, name: g.profile_id }) : g.profile_id}`, "badge-info"],
      };
      const [badgeText, badgeCls] = modeMap[g.passthrough_mode] || ["Автопрофиль", "badge-info"];
      const actions = mk("div", "header-actions", "", [makeBadge(badgeText, badgeCls)]);
      if (g.source === "user") {
        actions.append(makeBadge("Своя", "badge-accent"));
        const del = makeBtn("Удалить", "btn-danger btn-xs");
        del.setAttribute("aria-label", `Удалить — ${g.title}`);
        del.addEventListener("click", safeAction(del, async () => {
          const ok = await window.DSB.deleteUserGame(g.id);
          if (ok === false) return false;
          const next = gList.querySelector("button") || $("games-search"); if (next) next.focus();
        }));
        actions.append(del);
      }
      gList.append(mk("div", "list-item", "", [
        mk("div", "list-item-head", "", [mk("strong", "", g.title), actions]),
        mk("p", "", `EXE: ${(g.exe_names || []).join(", ")} · ${g.notes}`),
      ]));
    });
  }
  function resolveActiveProfileId(snap) {
    if (!snap || typeof snap !== "object") return activeProfileId;
    const arb = snap.arbitration || {};
    const lbl = String(arb.label || "").trim();
    if (lbl && (knownProfileIds.has(lbl) || arb.active_source === "DEFAULT")) return lbl;
    const mp = snap.multi_pad;
    if (mp && Array.isArray(mp.slots)) {
      const idx = Math.round(safeNum(mp.active_slot, 0));
      const slot = mp.slots.find((s) => s && Math.round(safeNum(s.slot_id, -1)) === idx) || mp.slots[0];
      if (slot && slot.profile_id) return String(slot.profile_id);
    }
    return activeProfileId;
  }
  function syncActiveProfileHighlight(profId, force = false) {
    if (profId) activeProfileId = String(profId);
    const panel = $("tab-profiles");
    if (!force && panel && panel.hidden) return;
    if (!force && activeProfileId === lastSyncedProfileId) return;
    const pList = $("profiles-list");
    if (!pList) return;
    lastSyncedProfileId = activeProfileId;
    for (let i = 0; i < pList.children.length; i += 1) {
      const item = pList.children[i];
      const pid = item.getAttribute("data-profile-id");
      if (!pid) continue;
      const isAct = pid === activeProfileId;
      window.DSB.setAttr(item, "data-active", isAct ? "true" : "false");
      const badge = typeof item.querySelector === "function" ? item.querySelector(".profile-active-badge") : null;
      if (badge) badge.classList.toggle("hidden", !isAct);
    }
  }
  async function loadProfilesAndGames(force = false) {
    const data = typeof window.DSB.getProfilesCached === "function"
      ? await window.DSB.getProfilesCached(force) : await window.DSB.apiJson("/api/profiles");
    window.DSB.profiles = data.profiles || [];
    knownProfileIds = new Set(window.DSB.profiles.map((p) => p.id));
    window.DSB.presets = data.trigger_presets || {};
    window.DSB.games = data.games || [];
    if (data.catalog_status && typeof window.DSB.renderCatalogStatus === "function") window.DSB.renderCatalogStatus(data.catalog_status);
    const presetSel = $("trig-preset");
    if (presetSel) {
      presetSel.replaceChildren(mk("option", "", "— выбрать пресет —"));
      presetSel.firstChild.value = "";
      Object.keys(window.DSB.presets).forEach((name) => {
        const opt = mk("option", "", window.DSB_RU && window.DSB_RU.formatPresetLabel ? window.DSB_RU.formatPresetLabel(name, window.DSB.presets[name].mode) : `${name} (${window.DSB.presets[name].mode})`);
        opt.value = name; presetSel.append(opt);
      });
    }
    const pList = $("profiles-list");
    if (pList) {
      activeProfileId = resolveActiveProfileId(window.DSB.lastSnapshot);
      lastSyncedProfileId = activeProfileId;
      if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.renderProfileList === "function") {
        window.DSB_WIDGETS.renderProfileList(pList, window.DSB.profiles, activeProfileId, (pid) => syncActiveProfileHighlight(pid, true), loadProfilesAndGames);
      } else {
        pList.replaceChildren();
        window.DSB.profiles.forEach((prof) => {
          const isAct = prof.id === activeProfileId;
          const btnAct = makeBtn("Активировать", "btn-secondary btn-xs");
          btnAct.addEventListener("click", safeAction(btnAct, async () => {
            await window.DSB.apiJson("/api/profiles/select", "POST", { profile_id: prof.id });
            syncActiveProfileHighlight(prof.id, true);
          }));
          const item = mk("div", "list-item", "", [
            mk("div", "list-item-head", "", [mk("strong", "", prof.name), mk("div", "header-actions", "", [makeBadge("Активен", isAct ? "badge-ok profile-active-badge" : "badge-ok profile-active-badge hidden"), btnAct])]),
            mk("p", "", `${prof.description} (L2: ${prof.left_trigger.mode}, R2: ${prof.right_trigger.mode})`),
          ]);
          item.setAttribute("data-profile-id", prof.id);
          item.setAttribute("data-active", isAct ? "true" : "false");
          pList.append(item);
        });
      }
    }
    renderGamesList();
    window.dispatchEvent(new CustomEvent("dsb:profiles-loaded", { detail: data }));
  }
  async function scanInstalledGames() {
    const box = $("installed-games-list");
    box.textContent = "Сканирование локальных библиотек Steam / Epic / GOG / Rockstar / EA / Ubisoft / Xbox…";
    try {
      const data = await window.DSB.apiJson("/api/games/scan");
      const items = data.installed_games || [];
      const gameSel = $("install-game-id");
      if (gameSel) {
        const prev = gameSel.value;
        gameSel.replaceChildren(mk("option", "", items.length ? "— выберите найденную игру —" : "Игры не найдены (запустите скан)"));
        gameSel.firstChild.value = "";
        items.forEach((g) => {
          const gid = g.game_id || g.id || "";
          if (!gid) return;
          const lbl = g.install_label || g.title || gid;
          const opt = mk("option", "", `${g.title || gid} [${String(g.launcher || "").toUpperCase()}] · ${lbl}`);
          opt.value = gid; gameSel.append(opt);
        });
        if (prev && Array.from(gameSel.options).some((o) => o.value === prev)) gameSel.value = prev;
      }
      box.replaceChildren();
      if (!items.length) {
        box.textContent = "Установленные игры из каталога не найдены (или находятся в нестандартных папках).";
        return;
      }
      items.forEach((g) => {
        const gid = g.game_id || g.id || "";
        const label = g.install_label || g.install_dir || g.title || gid || "Установленная игра";
        const useBtn = makeBtn("Выбрать в Mod Hub", "btn-secondary btn-xs", () => {
          if (gameSel && gid) gameSel.value = gid;
          if ($("install-target-dir")) $("install-target-dir").value = g.install_dir || "";
          window.DSB.showAlert(`Игра «${g.title || label}» выбрана целью в Mod Hub.`);
        });
        useBtn.setAttribute("aria-label", `Выбрать в Mod Hub — ${g.title || gid}`);
        const head = mk("div", "list-item-head", "", [mk("strong", "", `${g.title || gid} [${String(g.launcher || "").toUpperCase()}]`), useBtn]);
        box.append(mk("div", "list-item", "", [head, mk("p", "", `Папка игры: ${label}`)]));
      });
    } catch (err) {
      box.textContent = `Ошибка сканирования: ${err.message || String(err)}`;
      throw err;
    }
  }
  // --- COMPLIANT MOD HUB ---
  const isStoryOnlyMod = (m) => Boolean(m && (m.story_only || m.anti_cheat_warning || m.bridge_mode === "direct_hid_yield" || m.bridge_mode === "dsx_udp" || m.bridge_mode === "mod_loader"));
  function ensureModFacetBar() {
    const list = $("mods-catalog-list");
    if (!list || !list.parentElement || $("mods-facet-bar")) return;
    const facets = [
      ["all", "Все"], ["recommended", "⭐ Рекомендуем"], ["github_release", "GitHub"], ["nexusmods", "Nexus"],
      ["direct_hid_yield", "Direct-HID"], ["story_only", "Только сюжет"], ["staged", "Скачанные"],
    ];
    const bar = document.createElement("div");
    Object.assign(bar, { id: "mods-facet-bar", className: "facet-bar btn-row wrap mb-sm" });
    bar.setAttribute("role", "group");
    bar.setAttribute("aria-label", "Быстрые фильтры модов");
    facets.forEach(([key, lbl]) => {
      const b = mk("button", "facet-chip", lbl); b.type = "button";
      b.addEventListener("click", () => {
        modFacet = key;
        Array.from(bar.children).forEach((c) => c.setAttribute("aria-pressed", c.dataset.facet === modFacet ? "true" : "false"));
        renderModCatalogList(true);
      });
      b.dataset.facet = key; b.setAttribute("aria-pressed", key === modFacet ? "true" : "false"); bar.append(b);
    });
    list.parentElement.insertBefore(bar, list);
  }
  function getFilteredMods() {
    const tierFilter = ($("mods-tier-filter") && $("mods-tier-filter").value) || "";
    const query = (($("mods-search") && $("mods-search").value) || "").trim().toLowerCase();
    const filtered = (window.DSB.mods || []).filter((m) => {
      if ((tierFilter && m.tier !== tierFilter) || (modFacet === "recommended" && !m.recommended) || (modFacet === "github_release" && m.tier !== "github_release") || (modFacet === "nexusmods" && m.tier !== "nexusmods") || (modFacet === "direct_hid_yield" && m.bridge_mode !== "direct_hid_yield") || (modFacet === "story_only" && !isStoryOnlyMod(m)) || (modFacet === "staged" && !stagedModIds.has(m.id))) return false;
      return !query || String(m.name || "").toLowerCase().includes(query) || String(m.id || "").toLowerCase().includes(query) || String(m.notes || "").toLowerCase().includes(query);
    });
    return filtered;
  }
  function updateSelectedBadge() {
    const allMods = window.DSB.mods || [];
    const filtered = getFilteredMods();
    const visibleSelected = filtered.reduce((acc, m) => acc + (selectedMods.has(m.id) ? 1 : 0), 0);
    const label = filtered.length < allMods.length && selectedMods.size !== visibleSelected
      ? `Выбрано: ${selectedMods.size} (показано: ${visibleSelected})`
      : `Выбрано: ${selectedMods.size}`;
    window.DSB.setText($("mods-selected-badge"), label);
  }
  function buildModCard(m) {
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = selectedMods.has(m.id);
    chk.addEventListener("change", () => {
      if (chk.checked) selectedMods.add(m.id); else selectedMods.delete(m.id);
      updateSelectedBadge();
    });
    const head = mk("div", "list-item-head", "", [mk("label", "mod-check-head", "", [chk, mk("strong", "", m.name)])]);
    if (isSafeHttpsUrl(m.page_url)) {
      const link = mk("a", "mod-link", m.tier === "nexusmods" ? "Открыть NexusMods ↗" : "Релиз GitHub ↗");
      link.href = m.page_url; link.target = "_blank"; link.rel = "noopener noreferrer";
      link.setAttribute("aria-label", `${m.name} — ${m.tier === "nexusmods" ? "Открыть NexusMods" : "Релиз GitHub"} (откроется в новой вкладке)`);
      head.append(link);
    }
    const verTxt = String(m.version || "").trim().toLowerCase() === "latest" ? "Актуальная" : String(m.version || "—");
    const licTxt = m.license && String(m.license).trim().toLowerCase() !== "none" ? ` · ${m.license}` : "";
    const badges = mk("div", "badge-row", "", [
      makeBadge(m.trust === "verified" ? "Проверен" : m.trust === "nexus_compliant" ? "Официальный NexusMods" : "Сообщество",
        m.trust === "verified" ? "badge-ok" : "badge-info"),
      makeBadge(`${verTxt}${licTxt}`, "badge-info"),
    ]);
    if (m.recommended) {
      const recLbl = String(m.recommended_label || "").trim();
      badges.append(makeBadge(recLbl ? (recLbl.includes("⭐") ? recLbl : `⭐ ${recLbl}`) : "⭐ Рекомендуем", "badge-ok"));
    }
    if (m.stars > 0) badges.append(makeBadge(`★ ${m.stars}`, "badge-accent"));
    if (m.pinned_sha256) badges.append(makeBadge("SHA-256 ✓", "badge-ok"));
    if (m.sha256_asset_pattern) badges.append(makeBadge(`SHA-256 (${m.sha256_asset_pattern})`, "badge-ok"));
    if (m.bridge_mode === "direct_hid_yield") badges.append(makeBadge("⚠ Требует Direct-HID Yield", "badge-warn"));
    else if (m.bridge_mode === "dsx_udp") badges.append(makeBadge(`DSX UDP ${dsxPort}`, "badge-ok"));
    else if (m.bridge_mode === "hardware_dongle") badges.append(makeBadge("Pico 2 W .uf2", "badge-accent"));
    if (isStoryOnlyMod(m)) badges.append(makeBadge("⚠ Только сюжет", "badge-warn"));
    if (m.requires_manual_exec) badges.append(makeBadge("Без автозапуска", "badge-warn"));
    if (m.source === "user") {
      badges.append(makeBadge("Свой мод", "badge-accent"));
      const del = makeBtn("Удалить", "btn-danger btn-xs");
      del.setAttribute("aria-label", `Удалить — ${m.name}`);
      del.addEventListener("click", safeAction(del, async () => {
        const ok = await window.DSB.deleteUserMod(m.id);
        if (ok === false) return false;
        const fb = $("mods-search") || $("btn-mods-refresh"); if (fb && typeof fb.focus === "function") fb.focus();
      }));
      badges.append(del);
    }
    return mk("div", "list-item", "", [head, badges, mk("p", "", m.notes)]);
  }
  function renderModCatalogList(announce = false) {
    ensureModFacetBar();
    const list = $("mods-catalog-list");
    list.replaceChildren();
    const filtered = getFilteredMods();
    if (!filtered.length) list.append(mk("p", "hint", "Моды по выбранному фильтру не найдены."));
    else filtered.forEach((m) => list.append(buildModCard(m)));
    updateSelectedBadge();
    if (announce && window.DSB && typeof window.DSB.announceLive === "function") {
      clearTimeout(modsAnnTimer);
      modsAnnTimer = setTimeout(() => window.DSB.announceLive(`Показано модов: ${filtered.length}`), 300);
    }
  }
  function renderStagedMods(staged) {
    stagedModIds = new Set((staged || []).map((s) => s.mod_id));
    const instSel = $("install-mod-id");
    const prevInstMod = instSel.value;
    instSel.replaceChildren();
    const stagedBox = $("mods-staged-list");
    stagedBox.replaceChildren();
    if (!staged.length) {
      stagedBox.textContent = "Пока нет скачанных артефактов в downloads/mods/.";
    } else {
      staged.forEach((s) => {
        if (String(s.filename || "").toLowerCase().endsWith(".zip")) {
          const opt = mk("option", "", `${s.mod_id} — ${s.filename}`);
          opt.value = s.mod_id; instSel.append(opt);
        }
        const head = mk("div", "list-item-head", "", [
          mk("strong", "", `${s.mod_id}: ${s.filename} (${Math.round((s.size_bytes || 0) / 1024)} KiB)`),
          s.sha256_verified === true ? makeBadge("SHA-256 OK", "badge-ok") : makeBadge("SHA-256 вычислен", "badge-info"),
        ]);
        stagedBox.append(mk("div", "list-item", "", [head, mk("p", "", `SHA-256: ${s.sha256}${s.requires_manual_exec ? " · Ручной запуск/прошивка пользователем" : ""}`)]));
      });
    }
    if (!instSel.options.length) {
      const emptyOpt = mk("option", "", "Нет загруженных .zip");
      emptyOpt.value = ""; instSel.append(emptyOpt);
    } else if (prevInstMod && Array.from(instSel.options).some((o) => o.value === prevInstMod)) {
      instSel.value = prevInstMod;
    }
  }
  function renderInstalledMods(installed) {
    const instBox = $("mods-installed-list");
    instBox.replaceChildren();
    if (!installed.length) { instBox.textContent = "Установленных через Mod Hub .zip модов пока нет."; return; }
    const installedIds = new Set(installed.map((x) => x.mod_id));
    installed.forEach((ins) => {
      const h = modHealthMap.get(ins.mod_id) || null;
      const depsUsing = (window.DSB.mods || [])
        .filter((m) => installedIds.has(m.id) && m.id !== ins.mod_id && Array.isArray(m.requires) && m.requires.includes(ins.mod_id))
        .map((m) => m.name || m.id);
      const btn = makeBtn("Откатить", "btn-danger btn-xs");
      btn.setAttribute("aria-label", `Откатить — ${ins.mod_id}`);
      btn.addEventListener("click", safeAction(btn, async () => {
        const depWarn = depsUsing.length
          ? `⚠ Внимание: этот загрузчик требуется установленным модам: ${depsUsing.join(", ")}. После удаления они перестанут работать!` : "";
        if (!(await askConfirm("Откатить мод?", `Откатить мод «${ins.mod_id}» и восстановить резервные копии?`, "Откатить", depWarn))) return false;
        const res = await window.DSB.apiJson("/api/mods/uninstall", "POST", { mod_id: ins.mod_id });
        window.DSB.showAlert(`Откат ${ins.mod_id}: удалено ${res.removed_files ?? 0}, восстановлено ${res.restored_files ?? 0}.`);
        await loadModHub(true);
        window.dispatchEvent(new CustomEvent("dsb:mods-updated", { detail: { source: "pro" } }));
        const fb = ($("mods-installed-list") && $("mods-installed-list").querySelector("button")) || $("btn-mods-refresh") || $("mods-search");
        if (fb && typeof fb.focus === "function") fb.focus();
      }));
      const target = ins.target_label || ins.target_dir || ins.game_id || "папка игры";
      const fileCount = ins.file_count !== undefined ? ins.file_count : (ins.created_files || []).length;
      const bkCount = ins.backed_up_files ? ins.backed_up_files.length : (ins.backup_count ?? 0);
      const healthBadges = [];
      let recoveryNote = null;
      if (h) {
        if (h.healthy && h.backup_intact !== false) {
          healthBadges.push(makeBadge("✓ Файлы целы", "badge-ok"));
        } else if (h.backup_intact === false) {
          healthBadges.push(makeBadge("⚠ Бэкап повреждён", "badge-error"));
          recoveryNote = mk("p", "danger-note", "Резервная копия повреждена — выполните проверку целостности файлов игры в Steam или Epic Games перед входом в Online.");
        } else if (Number(h.missing_files_count || 0) > 0) {
          healthBadges.push(makeBadge(`⚠ Пропало файлов: ${h.missing_files_count}`, "badge-warn"));
        }
      }
      instBox.append(mk("div", "list-item", "", [
        mk("div", "list-item-head", "", [mk("strong", "", `Установлен: ${ins.mod_id}`), mk("div", "header-actions", "", [...healthBadges, btn])]),
        mk("p", "", `Игра: ${target} · файлов: ${fileCount}${bkCount ? `, бэкапов: ${bkCount}` : ""}.`),
        recoveryNote,
      ]));
    });
  }
  function renderModHub(data) {
    cachedModHubData = data;
    window.DSB.mods = data.mods || [];
    const validIds = new Set(window.DSB.mods.map((m) => m.id));
    Array.from(selectedMods).forEach((id) => { if (!validIds.has(id)) selectedMods.delete(id); });
    if (data.catalog_status && typeof window.DSB.renderCatalogStatus === "function") window.DSB.renderCatalogStatus(data.catalog_status);
    const zipSel = $("zip-mod-id");
    const prevZipMod = zipSel.value;
    zipSel.replaceChildren();
    window.DSB.mods.filter((m) => m.asset_type === "zip" && !m.requires_manual_exec && m.bridge_mode !== "hardware_dongle").forEach((m) => {
      const opt = mk("option", "", `${m.name} (${m.id})`);
      opt.value = m.id; zipSel.append(opt);
    });
    if (prevZipMod && Array.from(zipSel.options).some((o) => o.value === prevZipMod)) zipSel.value = prevZipMod;
    renderStagedMods(data.staged || []);
    renderModCatalogList();
    renderInstalledMods(data.installed || []);
  }
  async function loadModHub(force = false) {
    const catPromise = typeof window.DSB.getModCatalogCached === "function" ? window.DSB.getModCatalogCached(force) : window.DSB.apiJson("/api/mods/catalog");
    const [catRes, healthRes] = await Promise.allSettled([catPromise, window.DSB.apiJson("/api/mods/health")]);
    if (healthRes.status === "fulfilled" && healthRes.value) {
      modHealthMap.clear();
      const rows = Array.isArray(healthRes.value.items) ? healthRes.value.items : (Array.isArray(healthRes.value) ? healthRes.value : []);
      rows.forEach((row) => { if (row && row.mod_id) modHealthMap.set(row.mod_id, row); });
    }
    if (catRes.status === "rejected") throw catRes.reason;
    renderModHub(catRes.value);
  }
  // --- BUYER'S GUIDE + SERIAL CHECKER ---
  function decodeDualSenseSerial(raw) {
    if (window.DSB_RU && typeof window.DSB_RU.decodeDualSenseSerial === "function") return window.DSB_RU.decodeDualSenseSerial(raw);
    return String(raw || "").trim() ? "Укажите модель (CFI-ZCT2W / BDM-050)" : "Введите модель или серийник";
  }
  async function loadBuyersGuide() {
    const g = await window.DSB.apiJson("/api/buyers-guide");
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.renderBuyersGuide === "function") { window.DSB_WIDGETS.renderBuyersGuide(g); return; }
    const rec = g.recommended_controller || {}, sumEl = $("guide-summary");
    if (sumEl) { sumEl.textContent = `Цель: ${g.target_pc}. Рекомендуем ${rec.revision} (${rec.model}).`; sumEl.classList.remove("hidden"); }
  }
  function wireTelemetryAndGamesControls() {
    on("btn-tel-start", "click", safeAction("btn-tel-start", async () => { renderTelemetrySnapshot(await window.DSB.apiJson("/api/telemetry/start", "POST", {})); window.DSB.showAlert("Приёмники гоночной телеметрии запущены (Forza/F1/AC/AC EVO/BeamNG/Codemasters)."); }));
    on("btn-tel-stop", "click", safeAction("btn-tel-stop", async () => { renderTelemetrySnapshot(await window.DSB.apiJson("/api/telemetry/stop", "POST", {})); window.DSB.showAlert("Телеметрия остановлена, триггеры отпущены."); }));
    on("btn-tel-sim-send", "click", safeAction("btn-tel-sim-send", async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", {
        source: $("tel-sim-source").value, is_race_on: true, speed_kmh: Number($("tel-sim-spd").value), rpm: Number($("tel-sim-rpm").value),
        brake: Number($("tel-sim-brk").value), abs_active: $("tel-sim-abs").checked, tc_active: $("tel-sim-tc").checked, handbrake: $("tel-sim-hb").checked,
      });
      renderTelemetrySnapshot(res.status); window.DSB.showAlert(`Симулирован кадр ${res.frame.source}: ${res.frame.speed_kmh} км/ч.`);
    }));
    on("btn-tel-sim-pause", "click", safeAction("btn-tel-sim-pause", async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", { source: $("tel-sim-source").value, is_race_on: false });
      renderTelemetrySnapshot(res.status); window.DSB.showAlert("Отправлен IsRaceOn=0: триггеры автоматически сброшены.");
    }));
    on("games-search", "input", () => renderGamesList(true)); on("games-mode-filter", "change", () => renderGamesList(true));
    on("btn-scan-games", "click", safeAction("btn-scan-games", scanInstalledGames));
  }
  function wireModHubControls() {
    on("mods-tier-filter", "change", () => { if (cachedModHubData) renderModCatalogList(true); });
    on("mods-search", "input", () => { if (cachedModHubData) renderModCatalogList(true); });
    on("install-game-id", "change", () => { if ($("install-target-dir")) $("install-target-dir").value = ""; });
    on("btn-mods-refresh", "click", safeAction("btn-mods-refresh", () => loadModHub(true)));
    on("btn-mods-select-rdr2", "click", () => { const v = new Set((window.DSB.mods || []).map((m) => m.id)); RDR2_PRESET_IDS.forEach((id) => { if (!v.size || v.has(id)) selectedMods.add(id); }); if (cachedModHubData) renderModCatalogList(); else updateSelectedBadge(); });
    on("btn-mods-clear-sel", "click", () => { selectedMods.clear(); if (cachedModHubData) renderModCatalogList(); else updateSelectedBadge(); });
    on("btn-mods-download", "click", safeAction("btn-mods-download", async () => {
      if (!selectedMods.size) throw new Error("Отметьте галочками хотя бы один мод.");
      const res = await window.DSB.apiJson("/api/mods/download", "POST", {
        mod_ids: Array.from(selectedMods), nexus_api_key: $("mods-nexus-key").value.trim() || null,
      });
      const okN = (res.staged || []).length, errs = res.errors || [];
      const errTxt = errs.map((e) => `${e.mod_id ? `${e.mod_id}: ` : ""}${e.error || e}`).join("; ");
      window.DSB.showAlert(`Скачано: ${okN}, ошибок: ${errs.length}${errTxt ? ` (${errTxt})` : ""}`, errs.length > 0 ? "warn" : "info");
      await loadModHub(true);
      window.dispatchEvent(new CustomEvent("dsb:mods-updated", { detail: { source: "pro" } }));
    }));
    on("zip-file-input", "change", () => {
      const fileInp = $("zip-file-input"), zipSel = $("zip-mod-id"), fnEl = $("zip-file-name");
      if (fnEl) window.DSB.setText(fnEl, fileInp && fileInp.files && fileInp.files.length ? fileInp.files[0].name : "Файл не выбран");
      if (!fileInp || !zipSel || !fileInp.files || !fileInp.files.length) return;
      const fname = String(fileInp.files[0].name || "").toLowerCase();
      const opts = new Set(Array.from(zipSel.options).map((o) => o.value));
      const match = (window.DSB.mods || []).find((m) => {
        if (!opts.has(m.id)) return false;
        const nId = String(m.nexus_mod_id || (String(m.repo || "").match(/\/(\d+)$/) || [])[1] || "");
        if (nId && fname.includes(`-${nId}-`)) return true;
        return fname.includes(String(m.id || "").toLowerCase().replace(/_/g, "")) || fname.includes(String(m.id || "").toLowerCase());
      });
      if (match) zipSel.value = match.id;
    });
    on("btn-zip-upload", "click", safeAction("btn-zip-upload", async () => {
      const fileInp = $("zip-file-input");
      if (!fileInp.files || !fileInp.files.length) throw new Error("Выберите .zip файл.");
      const modId = ($("zip-mod-id").value || "").trim();
      if (!modId) throw new Error("Выберите ID мода для привязки архива.");
      const file = fileInp.files[0];
      const payload = await window.DSB.fetchWithCsrf("/api/mods/upload-zip", (token) => {
        const form = new FormData(); form.append("mod_id", modId); form.append("file", file);
        return { method: "POST", headers: token ? { "X-CSRF-Token": token } : {}, body: form };
      });
      fileInp.value = "";
      if ($("zip-file-name")) window.DSB.setText($("zip-file-name"), "Файл не выбран");
      window.DSB.showAlert(`Архив ${payload.data.filename} проверен и сохранён (SHA-256: ${payload.data.sha256.slice(0, 12)}…).`);
      await loadModHub(true);
      window.dispatchEvent(new CustomEvent("dsb:mods-updated", { detail: { source: "pro" } }));
    }));
    on("btn-mod-install", "click", safeAction("btn-mod-install", async () => {
      const modId = $("install-mod-id").value;
      const gameId = (($("install-game-id") && $("install-game-id").value) || "").trim();
      const targetDir = (($("install-target-dir") && $("install-target-dir").value) || "").trim();
      if (!modId || (!gameId && !targetDir)) throw new Error("Выберите подготовленный .zip мод и игру (или укажите папку вручную).");
      const meta = (window.DSB.mods || []).find((m) => m.id === modId) || null;
      if (!window.DSB_WIDGETS || typeof window.DSB_WIDGETS.confirmModInstallWithPreview !== "function") {
        window.DSB.showAlert("Окно предпросмотра установки недоступно — установка отменена для безопасности.", "error");
        return false;
      }
      const ok = await window.DSB_WIDGETS.confirmModInstallWithPreview({
        modId, modName: (meta && meta.name) || modId, gameId, targetDir, storyOnly: isStoryOnlyMod(meta),
      });
      if (!ok) return false;
      const body = { mod_id: modId };
      if (targetDir) body.target_dir = targetDir;
      else if (gameId) body.game_id = gameId;
      const res = await window.DSB.apiJson("/api/mods/install", "POST", body);
      const cnt = res.file_count !== undefined ? res.file_count : (res.created_files || []).length;
      const tgt = res.target_label || res.game_id || "игру";
      window.DSB.showAlert(`Мод ${res.mod_id} установлен в ${tgt} (файлов: ${cnt}).`);
      await loadModHub(true);
      window.dispatchEvent(new CustomEvent("dsb:mods-updated", { detail: { source: "pro" } }));
    }));
  }
  function wireDsxDoctorAndGuideControls() {
    const sendDsx = (btnId, packet) => safeAction(btnId, async () => {
      const res = await window.DSB.apiJson("/api/dsx/test", "POST", packet);
      $("dsx-reply-out").textContent = JSON.stringify(res, null, 2);
      renderDsxStats(res.stats);
    });
    on("btn-dsx-weapon", "click", sendDsx("btn-dsx-weapon", { instructions: [{ type: 1, parameters: [0, 2, 16, 2, 5, 7] }] }));
    on("btn-dsx-rgb", "click", sendDsx("btn-dsx-rgb", { instructions: [{ type: 2, parameters: [0, 168, 85, 247] }] }));
    on("btn-dsx-rumble", "click", sendDsx("btn-dsx-rumble", { instructions: [{ type: 8, parameters: [0, 200, 120] }] }));
    on("btn-dsx-status", "click", sendDsx("btn-dsx-status", { instructions: [{ type: 11, parameters: [0] }] }));
    on("btn-dsx-reset", "click", sendDsx("btn-dsx-reset", { instructions: [{ type: 7, parameters: [0] }] }));
    on("btn-dsx-firewall", "click", sendDsx("btn-dsx-firewall", { instructions: [{ type: 1, parameters: [0, 2, 12, 0xFE, 1, 2] }] }));
    on("dsx-ttl-select", "change", async () => {
      const sel = $("dsx-ttl-select"); if (!sel) return;
      const ttl = Number(sel.value);
      if (!Number.isFinite(ttl)) { sel.value = lastConfirmedDsxTtl; return; }
      sel.disabled = true;
      try {
        const res = await window.DSB.apiJson("/api/dsx/config", "POST", { ttl_seconds: ttl });
        lastConfirmedDsxTtl = String(ttl === 0 ? 0 : ttl);
        if (res && res.stats) renderDsxStats(res.stats);
        window.DSB.showAlert(ttl === 0 ? "DSX UDP TTL: Sticky (удерживается до выхода из игры или сброса)." : `DSX UDP TTL обновлён: ${ttl} с.`);
      } catch (err) {
        sel.value = lastConfirmedDsxTtl;
        const msg = window.DSB_RU && typeof window.DSB_RU.translateError === "function" ? window.DSB_RU.translateError(err) : ((err && err.message) || "Не удалось сохранить DSX UDP TTL.");
        window.DSB.showAlert(msg, "error");
      } finally { sel.disabled = false; }
    });
    on("btn-run-doctor", "click", safeAction("btn-run-doctor", loadDoctor));
    on("guide-serial-input", "input", () => window.DSB.setText($("guide-serial-result"), decodeDualSenseSerial($("guide-serial-input").value)));
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.wireDoctorExportButtons === "function") window.DSB_WIDGETS.wireDoctorExportButtons();
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.wireConfigBackupButtons === "function") window.DSB_WIDGETS.wireConfigBackupButtons();
  }
  window.addEventListener("dsb:snapshot", (evt) => { if (evt && evt.detail) syncActiveProfileHighlight(resolveActiveProfileId(evt.detail)); });
  window.addEventListener("dsb:tab-change", (evt) => { if (evt && evt.detail && evt.detail.tab === "profiles") syncActiveProfileHighlight(activeProfileId, true); });
  window.addEventListener("dsb:mods-updated", (evt) => { if (!evt || !evt.detail || evt.detail.source !== "pro") loadModHub(true).catch(() => {}); });
  window.addEventListener("dsb:lang-change", () => {
    const pList = $("profiles-list"); if (pList && Array.isArray(window.DSB.profiles) && window.DSB.profiles.length && window.DSB_WIDGETS && typeof window.DSB_WIDGETS.renderProfileList === "function") window.DSB_WIDGETS.renderProfileList(pList, window.DSB.profiles, activeProfileId, (pid) => syncActiveProfileHighlight(pid, true), loadProfilesAndGames);
    const pSel = $("trig-preset"); if (pSel && window.DSB.presets && Object.keys(window.DSB.presets).length) { const prev = pSel.value; pSel.replaceChildren(mk("option", "", window.DSB_I18N ? window.DSB_I18N.t("— выбрать пресет —") : "— выбрать пресет —")); pSel.firstChild.value = ""; Object.keys(window.DSB.presets).forEach((name) => { const o = mk("option", "", window.DSB_RU && window.DSB_RU.formatPresetLabel ? window.DSB_RU.formatPresetLabel(name, window.DSB.presets[name].mode) : `${name} (${window.DSB.presets[name].mode})`); o.value = name; pSel.append(o); }); pSel.value = prev; }
    if ($("guide-serial-input") && $("guide-serial-result")) window.DSB.setText($("guide-serial-result"), decodeDualSenseSerial($("guide-serial-input").value));
  });
  window.addEventListener("DOMContentLoaded", async () => {
    const prevKeepDisabled = window.DSB.shouldKeepDisabled;
    Object.assign(window.DSB, {
      renderTelemetrySnapshot, renderDsxStats, enforceTriggerBounds,
      reloadProfilesAndGames: loadProfilesAndGames, reloadModHub: loadModHub, reloadBuyersGuide: loadBuyersGuide,
      shouldKeepDisabled: (btn) => Boolean((typeof prevKeepDisabled === "function" && prevKeepDisabled(btn)) || (btn && DSX_BTN_IDS.has(btn.id) && !dsxRunning)),
    });
    wireTriggerLabControls(); wireRecorderControls(); wireTelemetryAndGamesControls(); wireModHubControls(); wireDsxDoctorAndGuideControls();
    const results = await Promise.allSettled([loadProfilesAndGames(), loadModHub(), loadBuyersGuide(), loadDoctor()]);
    const errs = results.filter((r) => r.status === "rejected").map((r) => (r.reason && r.reason.message) || String(r.reason));
    if (errs.length) window.DSB.showAlert(`Ошибка загрузки панелей: ${errs[0]}`, "error");
  });
})();
