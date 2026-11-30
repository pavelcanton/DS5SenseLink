/* DualSense Bridge Workbench — Trigger Lab, DSX, Doctor, Games, Mod Hub, Telemetry & Guide */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const ALLOWED_DOCTOR_LEVELS = new Set(["ok", "warn", "error", "info"]);
  const DSX_BTN_IDS = new Set([
    "btn-dsx-weapon", "btn-dsx-rgb", "btn-dsx-rumble", "btn-dsx-status", "btn-dsx-reset", "btn-dsx-firewall",
  ]);
  const RDR2_PRESET_IDS = [
    "zyancalili_rdr2_dsx", "scripthookrdr2dotnet_v2", "ultimate_asi_loader", "awalol_ds5dongle",
  ];
  const BDM_VERDICT = {
    6: "✓ BDM-060 (CFI-ZCT2W, AK8CFIZCT2) — Рекомендуемая ревизия #1 (12–15 ч, DS5Dongle v0.8.0 OK)",
    5: "✓ BDM-050 (CFI-ZCT1W, AK8CFIZCT1B) — Отличный запасной вариант (8–12 ч)",
    4: "○ BDM-040 (CFI-ZCT1W, AK8CFIZCT1B) — Допустимо, усиленные триггеры (7–10 ч)",
    3: "○ BDM-030 (CFI-ZCT1W, AK8CFIZCT1A) — Допустимо, усиленные триггеры (7–10 ч)",
    2: "✕ BDM-020 (CFI-ZCT1W, AK8CFIZCT1A) — Избегать (слабые пружины, ранний дрифт)",
    1: "✕ BDM-010 (CFI-ZCT1W, AK8CFIZCT1) — Избегать (первая ревизия, слабые пружины, ранний дрифт)",
  };
  const selectedMods = new Set();
  let cachedModHubData = null;
  let lastDsxEventsKey = "";
  let dsxRunning = false;
  let activeProfileId = "default";

  const on = (id, ev, fn) => { const n = $(id); if (n) n.addEventListener(ev, fn); };
  function safeNum(val, fb = 0) {
    if (window.DSB && typeof window.DSB.safeNum === "function") return window.DSB.safeNum(val, fb);
    if (val === null || val === undefined || val === "" || typeof val === "boolean") return fb;
    const n = Number(val);
    return Number.isFinite(n) ? n : fb;
  }

  function safeAction(btnOrFn, maybeFn) {
    if (typeof btnOrFn === "function") {
      return async () => {
        try { await btnOrFn(); } catch (err) { window.DSB.showAlert(err.message || String(err), "error"); }
      };
    }
    return window.DSB.safeButtonAction(btnOrFn, maybeFn);
  }

  function mk(tag, cls = "", text = "", kids = []) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text) node.textContent = text;
    kids.forEach((k) => { if (k) node.append(k); });
    return node;
  }

  function makeBadge(text, cls = "badge-info") {
    return mk("span", `badge ${cls}`, text);
  }

  function makeBtn(text, cls, onClick) {
    const btn = mk("button", `btn ${cls}`, text);
    btn.type = "button";
    if (onClick) btn.addEventListener("click", onClick);
    return btn;
  }

  function isSafeHttpsUrl(raw) {
    if (typeof raw !== "string" || !raw.trim()) return false;
    try { return new URL(raw).protocol === "https:"; } catch (_err) { return false; }
  }

  function parseStrictZones(raw) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return null;
    const tokens = trimmed.split(",").map((s) => s.trim());
    if (tokens.length !== 10 || !tokens.every((tok) => /^[0-8]$/.test(tok))) return false;
    return tokens.map(Number);
  }

  // --- TRIGGER LAB LOCAL PREVIEW, BOUNDS & RECORDER ---
  function clampSlider(id, lblId, minVal, maxVal) {
    const el = $(id);
    if (!el) return 0;
    el.min = String(minVal);
    el.max = String(maxVal);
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
    if (mode === "weapon") {
      const pos = clampSlider("trig-pos", "lbl-t-pos", 2, 7);
      clampSlider("trig-end", "lbl-t-end", pos + 1, 8);
    } else if (mode === "bow") {
      const pos = clampSlider("trig-pos", "lbl-t-pos", 0, 7);
      clampSlider("trig-end", "lbl-t-end", pos + 1, 8);
      clampSlider("trig-snap", "lbl-t-snap", 1, 8);
    } else if (mode === "galloping") {
      const pos = clampSlider("trig-pos", "lbl-t-pos", 0, 8);
      clampSlider("trig-end", "lbl-t-end", pos + 1, 9);
      const f1 = clampSlider("trig-f1", "lbl-t-f1", 0, 6);
      clampSlider("trig-f2", "lbl-t-f2", f1 + 1, 7);
    } else if (mode === "machine") {
      const pos = clampSlider("trig-pos", "lbl-t-pos", 0, 8);
      clampSlider("trig-end", "lbl-t-end", pos + 1, 9);
    } else {
      clampSlider("trig-pos", "lbl-t-pos", 0, 9);
      clampSlider("trig-end", "lbl-t-end", 0, 9);
    }
  }

  function sampleLocalTriggerCurve() {
    const mode = $("trig-mode").value;
    const pos = Number($("trig-pos").value);
    const end = Number($("trig-end").value);
    const str = Number($("trig-str").value);
    const freq = Number($("trig-freq").value);
    const snap = Number($("trig-snap").value);
    const parsedZones = parseStrictZones($("trig-zones").value);
    const zones = Array.isArray(parsedZones) ? parsedZones : null;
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
      $("trig-mode").value = String(p.mode);
      setSliderBoundsForMode(String(p.mode));
      const fields = {
        pos: p.position, end: p.end_position, str: p.strength,
        freq: p.frequency, snap: p.snap_force, f1: p.first_foot ?? 2, f2: p.second_foot ?? 5,
        ampa: p.amplitude_a ?? 4, ampb: p.amplitude_b ?? 7, period: p.period ?? 4,
      };
      Object.entries(fields).forEach(([k, v]) => {
        const el = $(`trig-${k}`);
        if (!el) return;
        el.value = String(v);
        window.DSB.setText($(`lbl-t-${k}`), el.value);
        if (typeof window.DSB.syncRangeFill === "function") window.DSB.syncRangeFill(el);
      });
      $("trig-zones").value = Array.isArray(p.zones) ? p.zones.join(",") : "";
      updateLocalTriggerPreview();
    });
    ["trig-side", "trig-mode"].forEach((id) => on(id, "change", updateLocalTriggerPreview));
    [
      "trig-pos", "trig-end", "trig-str", "trig-freq", "trig-snap",
      "trig-f1", "trig-f2", "trig-ampa", "trig-ampb", "trig-period", "trig-zones",
    ].forEach((id) => on(id, "input", updateLocalTriggerPreview));
    if ($("trig-mode")) enforceTriggerBounds();

    on("btn-apply-trigger", "click", safeAction("btn-apply-trigger", async () => {
      enforceTriggerBounds();
      const parsedZones = parseStrictZones($("trig-zones").value);
      if (parsedZones === false) throw new Error("10-Zone Curve требует ровно 10 целых чисел 0..8.");
      const payload = {
        side: $("trig-side").value,
        trigger: {
          mode: $("trig-mode").value, position: Number($("trig-pos").value),
          end_position: Number($("trig-end").value), strength: Number($("trig-str").value),
          frequency: Number($("trig-freq").value), snap_force: Number($("trig-snap").value),
          first_foot: Number($("trig-f1").value), second_foot: Number($("trig-f2").value),
          amplitude_a: Number($("trig-ampa").value), amplitude_b: Number($("trig-ampb").value),
          period: Number($("trig-period").value), zones: parsedZones,
        },
      };
      await window.DSB.apiJson("/api/triggers", "POST", payload);
      window.DSB.setLocalTriggerPreview(null);
      window.DSB.showAlert(`Триггер ${payload.side.toUpperCase()} обновлён (${payload.trigger.mode}).`);
    }));
    on("btn-off-triggers", "click", safeAction("btn-off-triggers", async () => {
      const results = await Promise.allSettled([
        window.DSB.apiJson("/api/triggers", "POST", { side: "left", trigger: { mode: "off" } }),
        window.DSB.apiJson("/api/triggers", "POST", { side: "right", trigger: { mode: "off" } }),
      ]);
      const errs = results.filter((r) => r.status === "rejected").map((r) => (r.reason && r.reason.message) || String(r.reason));
      if (errs.length) throw new Error(errs.join("; "));
      window.DSB.setLocalTriggerPreview(null);
      window.DSB.showAlert("Оба триггера переведены в безопасный режим Off (0x05).");
    }));
  }

  function wireRecorderControls() {
    window.DSB.setAttr($("btn-rec-start"), "aria-pressed", "false");
    on("btn-rec-start", "click", safeAction("btn-rec-start", async () => {
      await window.DSB.apiJson("/api/recorder/start", "POST", { name: $("rec-name").value || "lab_session" });
      window.DSB.setAttr($("btn-rec-start"), "aria-pressed", "true");
      window.DSB.showAlert("Запись Trigger Lab начата.");
    }));
    on("btn-rec-stop", "click", safeAction("btn-rec-stop", async () => {
      const rec = await window.DSB.apiJson("/api/recorder/stop", "POST", {});
      window.DSB.setAttr($("btn-rec-start"), "aria-pressed", "false");
      $("rec-json-out").value = JSON.stringify(rec, null, 2);
      window.DSB.showAlert(`Запись остановлена (${rec.frames.length} кадров).`);
    }));
    on("btn-rec-replay", "click", safeAction("btn-rec-replay", async () => {
      const res = await window.DSB.apiJson("/api/recorder/replay", "POST", { speed: 1.0 });
      window.DSB.showAlert(`Воспроизведено кадров: ${res.frames_played}`);
    }));
    on("btn-rec-export", "click", safeAction("btn-rec-export", async () => {
      const rec = await window.DSB.apiJson("/api/recorder/export");
      $("rec-json-out").value = JSON.stringify(rec, null, 2);
      window.DSB.showAlert(`Экспортировано кадров: ${rec.frames.length}`);
    }));
    on("btn-rec-import", "click", safeAction("btn-rec-import", async () => {
      const raw = $("rec-json-out").value.trim();
      if (!raw) throw new Error("Вставьте JSON записи или сначала нажмите «Экспорт JSON».");
      const payload = await window.DSB.fetchWithCsrf("/api/recorder/import", (token) => ({
        method: "POST",
        headers: token ? { "Content-Type": "application/json", "X-CSRF-Token": token } : { "Content-Type": "application/json" },
        body: raw,
      }));
      window.DSB.showAlert(`Запись «${payload.data.name}» импортирована (${payload.data.frames.length} кадров).`);
    }));
  }

  // --- DSX UDP & SYSTEM DOCTOR ---
  function renderDsxStats(stats) {
    dsxRunning = Boolean(stats.running);
    window.DSB.setText($("dsx-status-badge"), dsxRunning ? `UDP :${stats.port} Active` : "UDP Disabled");
    window.DSB.setClass($("dsx-status-badge"), dsxRunning ? "badge badge-ok" : "badge badge-info");
    window.DSB.setText($("m-dsx-rx"), stats.packets_received ?? 0);
    window.DSB.setText($("m-dsx-rej"), stats.packets_rejected ?? 0);
    window.DSB.setText($("m-dsx-blk"), stats.blocked_opcodes ?? 0);
    DSX_BTN_IDS.forEach((id) => { const btn = $(id); if (btn) btn.disabled = !dsxRunning; });
    const events = stats.recent_events || [];
    const nextKey = JSON.stringify(events);
    if (nextKey === lastDsxEventsKey) return;
    lastDsxEventsKey = nextKey;
    const container = $("dsx-events");
    container.replaceChildren();
    if (!events.length) {
      container.textContent = "Пока нет принятых DSX UDP пакетов.";
      return;
    }
    events.forEach((ev) => {
      const head = mk("div", "list-item-head", "", [
        mk("strong", "", `${ev.peer} · ${ev.bytes}B · applied=${ev.applied}`),
        makeBadge(ev.blocked_opcodes > 0 ? `BLOCKED ${ev.blocked_opcodes}` : "OK",
          ev.blocked_opcodes > 0 ? "badge-error" : "badge-ok"),
      ]);
      const errP = ev.errors && ev.errors.length ? mk("p", "", ev.errors.join("; ")) : null;
      container.append(mk("div", "list-item", "", [head, errP]));
    });
  }

  async function loadDoctor() {
    const list = $("doctor-list");
    list.textContent = "Выполняется read-only диагностика…";
    try {
      const report = await window.DSB.apiJson("/api/doctor");
      list.replaceChildren();
      (report.items || []).forEach((item) => {
        const rawLevel = String(item.level || "info").toLowerCase();
        const safeLevel = ALLOWED_DOCTOR_LEVELS.has(rawLevel) ? rawLevel : "info";
        const head = mk("div", "list-item-head", "", [
          mk("strong", "", `${item.title} (${item.code})`),
          makeBadge(safeLevel.toUpperCase(), `badge-${safeLevel}`),
        ]);
        const recP = item.recommendation ? mk("p", "", `Рекомендация: ${item.recommendation}`) : null;
        list.append(mk("div", "list-item", "", [head, mk("p", "", item.summary), recP]));
      });
    } catch (err) {
      list.textContent = `Ошибка диагностики: ${err.message || String(err)}`;
      throw err;
    }
  }

  function renderTelemetryGauges(f) {
    const ledsWrap = $("tel-rpm-leds");
    const rpmMeter = $("meter-tel-rpm");
    const brkMeter = $("meter-tel-brk");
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
    const leds = Array.from(ledsWrap.children);
    const litCount = active ? Math.round(rpmRatio * leds.length) : 0;
    leds.forEach((led, idx) => {
      let cls = "rpm-led";
      if (active && f.handbrake) cls = "rpm-led lit-cyan";
      else if (active && f.shift_light) cls = "rpm-led lit-shift";
      else if (idx < litCount) cls = idx < 6 ? "rpm-led lit-green" : idx < 9 ? "rpm-led lit-amber" : "rpm-led lit-red";
      window.DSB.setClass(led, cls);
    });
  }

  // --- RACING TELEMETRY ---
  function renderTelemetrySnapshot(tel) {
    if (!tel) return;
    const badge = $("tel-status-badge");
    window.DSB.setText(badge, tel.running ? "Приёмники активны" : "Остановлен");
    window.DSB.setClass(badge, tel.running ? "badge badge-ok" : "badge badge-info");
    const counts = tel.packets_by_source || {};
    window.DSB.setText($("m-tel-c-forza"), counts.forza || 0);
    window.DSB.setText($("m-tel-c-f1"), counts.f1 || 0);
    window.DSB.setText($("m-tel-c-ac"), `${counts.ac_acc || 0} / ${counts.ac_evo || 0}`);
    window.DSB.setText($("m-tel-c-beamng"), counts.beamng || 0);
    const f = tel.last_frame;
    renderTelemetryGauges(f);
    if (!f) {
      window.DSB.setText($("m-tel-src"), "—");
      window.DSB.setText($("m-tel-spd"), "0 км/ч");
      window.DSB.setText($("m-tel-rpm"), "0 / N");
      window.DSB.setText($("m-tel-flags"), "—");
      return;
    }
    const fmtTag = String(f.format_tag || "").trim();
    const srcName = String(f.source || "—").trim() || "—";
    window.DSB.setText($("m-tel-src"), fmtTag ? `${srcName} · ${fmtTag}` : srcName);
    window.DSB.setText($("m-tel-spd"), `${Math.max(0, safeNum(f.speed_kmh, 0)).toFixed(1)} км/ч`);
    const gearNum = Math.round(safeNum(f.gear, 0));
    const gearStr = gearNum < 0 ? "R" : gearNum === 0 ? "N" : `G${gearNum}`;
    window.DSB.setText($("m-tel-rpm"), `${Math.round(Math.max(0, safeNum(f.rpm, 0)))} / ${gearStr}`);
    const flags = [];
    if (!f.is_race_on) flags.push("PAUSED");
    if (f.abs_active) flags.push("ABS");
    if (f.tc_active) flags.push("TC");
    if (f.handbrake) flags.push("HB");
    if (f.shift_light) flags.push("SHIFT");
    window.DSB.setText($("m-tel-flags"), flags.length ? flags.join(" · ") : "Normal");
  }

  // --- PROFILES & 57 GAMES ---
  function renderGamesList() {
    const query = ($("games-search").value || "").trim().toLowerCase();
    const modeFilter = $("games-mode-filter").value;
    const gList = $("games-list");
    gList.replaceChildren();
    const filtered = (window.DSB.games || []).filter((g) => {
      if (modeFilter && g.passthrough_mode !== modeFilter) return false;
      if (!query) return true;
      return (
        String(g.title || "").toLowerCase().includes(query) ||
        String(g.category || "").toLowerCase().includes(query) ||
        (g.exe_names || []).some((e) => String(e || "").toLowerCase().includes(query))
      );
    });
    $("games-count-badge").textContent = String(filtered.length);
    if (!filtered.length) {
      gList.append(mk("p", "hint", "Игры по заданному фильтру не найдены."));
      return;
    }
    filtered.forEach((g) => {
      const modeMap = {
        native_usb_yield: ["Native USB Yield", "badge-ok"],
        direct_hid_mod_yield: ["Direct-HID Yield", "badge-warn"],
        telemetry: [`Telemetry: ${g.telemetry_source || "sim"}`, "badge-accent"],
        dsx_udp: ["DSX UDP 6969", "badge-info"],
        profile: [`Profile: ${g.profile_id}`, "badge-info"],
      };
      const [badgeText, badgeCls] = modeMap[g.passthrough_mode] || ["Profile", "badge-info"];
      const actions = mk("div", "header-actions", "", [makeBadge(badgeText, badgeCls)]);
      if (g.source === "user") {
        actions.append(makeBadge("Своя", "badge-accent"));
        const del = makeBtn("Удалить", "btn-danger btn-xs");
        del.addEventListener("click", safeAction(del, () => window.DSB.deleteUserGame(g.id)));
        actions.append(del);
      }
      const head = mk("div", "list-item-head", "", [mk("strong", "", g.title), actions]);
      gList.append(mk("div", "list-item", "", [head, mk("p", "", `EXE: ${(g.exe_names || []).join(", ")} · ${g.notes}`)]));
    });
  }

  function resolveActiveProfileId(snap) {
    if (!snap || typeof snap !== "object") return activeProfileId;
    const known = new Set((window.DSB.profiles || []).map((p) => p.id));
    const arb = snap.arbitration || {};
    const lbl = String(arb.label || "").trim();
    if (lbl && (known.has(lbl) || arb.active_source === "DEFAULT")) return lbl;
    const mp = snap.multi_pad;
    if (mp && Array.isArray(mp.slots)) {
      const idx = Math.round(safeNum(mp.active_slot, 0));
      const slot = mp.slots.find((s) => s && Math.round(safeNum(s.slot_id, -1)) === idx) || mp.slots[0];
      if (slot && slot.profile_id) return String(slot.profile_id);
    }
    return activeProfileId;
  }

  function syncActiveProfileHighlight(profId) {
    if (profId) activeProfileId = String(profId);
    const pList = $("profiles-list");
    if (!pList) return;
    Array.from(pList.children).forEach((item) => {
      const pid = item.getAttribute("data-profile-id");
      if (!pid) return;
      const isAct = pid === activeProfileId;
      window.DSB.setAttr(item, "data-active", isAct ? "true" : "false");
      const badge = typeof item.querySelector === "function" ? item.querySelector(".profile-active-badge") : null;
      if (badge) badge.classList.toggle("hidden", !isAct);
    });
  }

  async function loadProfilesAndGames() {
    const data = await window.DSB.apiJson("/api/profiles");
    window.DSB.profiles = data.profiles || [];
    window.DSB.presets = data.trigger_presets || {};
    window.DSB.games = data.games || [];
    if (data.catalog_status && typeof window.DSB.renderCatalogStatus === "function") window.DSB.renderCatalogStatus(data.catalog_status);
    const presetSel = $("trig-preset");
    if (presetSel) {
      presetSel.replaceChildren(mk("option", "", "— выбрать пресет —"));
      presetSel.firstChild.value = "";
      Object.keys(window.DSB.presets).forEach((name) => {
        const opt = mk("option", "", `${name} (${window.DSB.presets[name].mode})`);
        opt.value = name;
        presetSel.append(opt);
      });
    }
    const pList = $("profiles-list");
    if (pList) {
      pList.replaceChildren();
      activeProfileId = resolveActiveProfileId(window.DSB.lastSnapshot);
      window.DSB.profiles.forEach((prof) => {
        const isAct = prof.id === activeProfileId;
        const activeBadge = makeBadge("Активен", isAct ? "badge-ok profile-active-badge" : "badge-ok profile-active-badge hidden");
        const btn = makeBtn("Активировать", "btn-secondary");
        btn.addEventListener("click", safeAction(btn, async () => {
          await window.DSB.apiJson("/api/profiles/select", "POST", { profile_id: prof.id });
          syncActiveProfileHighlight(prof.id);
          window.DSB.showAlert(`Профиль «${prof.name}» активирован.`);
        }));
        const head = mk("div", "list-item-head", "", [mk("strong", "", prof.name), mk("div", "header-actions", "", [activeBadge, btn])]);
        const desc = mk("p", "", `${prof.description} (L2: ${prof.left_trigger.mode}, R2: ${prof.right_trigger.mode})`);
        const item = mk("div", "list-item", "", [head, desc]);
        item.setAttribute("data-profile-id", prof.id);
        item.setAttribute("data-active", isAct ? "true" : "false");
        pList.append(item);
      });
    }
    renderGamesList();
    window.dispatchEvent(new CustomEvent("dsb:profiles-loaded", { detail: data }));
  }

  async function scanInstalledGames() {
    const box = $("installed-games-list");
    box.textContent = "Сканирование локальных библиотек Steam / Epic / Rockstar…";
    try {
      const data = await window.DSB.apiJson("/api/games/scan");
      const items = data.installed_games || [];
      box.replaceChildren();
      if (!items.length) {
        box.textContent = "Установленные игры из каталога не найдены (или находятся в нестандартных папках).";
        return;
      }
      items.forEach((g) => {
        const useBtn = makeBtn("Путь в Mod Hub", "btn-secondary", () => {
          $("install-target-dir").value = g.install_dir;
          window.DSB.showAlert(`Путь «${g.install_dir}» подставлен в Mod Hub.`);
        });
        const head = mk("div", "list-item-head", "", [mk("strong", "", `${g.title} [${g.launcher.toUpperCase()}]`), useBtn]);
        box.append(mk("div", "list-item", "", [head, mk("p", "", g.install_dir)]));
      });
    } catch (err) {
      box.textContent = `Ошибка сканирования: ${err.message || String(err)}`;
      throw err;
    }
  }

  // --- COMPLIANT MOD HUB ---
  function getFilteredMods() {
    const tierFilter = $("mods-tier-filter").value;
    return (window.DSB.mods || []).filter((m) => !tierFilter || m.tier === tierFilter);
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
      if (chk.checked) selectedMods.add(m.id);
      else selectedMods.delete(m.id);
      updateSelectedBadge();
    });
    const left = mk("label", "mod-check-head", "", [chk, mk("strong", "", m.name)]);
    const head = mk("div", "list-item-head", "", [left]);
    if (isSafeHttpsUrl(m.page_url)) {
      const link = mk("a", "mod-link", m.tier === "nexusmods" ? "Открыть NexusMods ↗" : "GitHub Release ↗");
      link.href = m.page_url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.setAttribute("aria-label", `${m.name} — ${m.tier === "nexusmods" ? "Открыть NexusMods" : "GitHub Release"} (откроется в новой вкладке)`);
      head.append(link);
    }
    const badges = mk("div", "badge-row", "", [
      makeBadge(m.trust === "verified" ? "Verified" : m.trust === "nexus_compliant" ? "Nexus Compliant" : "Community",
        m.trust === "verified" ? "badge-ok" : "badge-info"),
      makeBadge(`${m.version} · ${m.license}`, "badge-info"),
    ]);
    if (m.stars > 0) badges.append(makeBadge(`★ ${m.stars}`, "badge-accent"));
    if (m.sha256_asset_pattern) badges.append(makeBadge(`SHA-256 (${m.sha256_asset_pattern})`, "badge-ok"));
    if (m.bridge_mode === "direct_hid_yield") badges.append(makeBadge("⚠ Требует Direct-HID Yield", "badge-warn"));
    else if (m.bridge_mode === "dsx_udp") badges.append(makeBadge("DSX UDP 6969", "badge-ok"));
    else if (m.bridge_mode === "hardware_dongle") badges.append(makeBadge("Pico 2 W .uf2", "badge-accent"));
    if (m.requires_manual_exec) badges.append(makeBadge("Без автозапуска", "badge-warn"));
    if (m.source === "user") {
      badges.append(makeBadge("Свой мод", "badge-accent"));
      const del = makeBtn("Удалить", "btn-danger btn-xs");
      del.addEventListener("click", safeAction(del, () => window.DSB.deleteUserMod(m.id)));
      badges.append(del);
    }
    return mk("div", "list-item", "", [head, badges, mk("p", "", m.notes)]);
  }

  function renderModCatalogList() {
    const list = $("mods-catalog-list");
    list.replaceChildren();
    const filtered = getFilteredMods();
    if (!filtered.length) list.append(mk("p", "hint", "Моды в выбранной категории не найдены."));
    else filtered.forEach((m) => list.append(buildModCard(m)));
    updateSelectedBadge();
  }

  function renderStagedMods(staged) {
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
          opt.value = s.mod_id;
          instSel.append(opt);
        }
        const head = mk("div", "list-item-head", "", [
          mk("strong", "", `${s.mod_id}: ${s.filename} (${Math.round((s.size_bytes || 0) / 1024)} KiB)`),
          s.sha256_verified === true ? makeBadge("SHA-256 OK", "badge-ok") : makeBadge("SHA-256 вычислен", "badge-info"),
        ]);
        const note = `SHA-256: ${s.sha256}${s.requires_manual_exec ? " · Ручной запуск/прошивка пользователем" : ""}`;
        stagedBox.append(mk("div", "list-item", "", [head, mk("p", "", note)]));
      });
    }
    if (!instSel.options.length) {
      const emptyOpt = mk("option", "", "Нет загруженных .zip");
      emptyOpt.value = "";
      instSel.append(emptyOpt);
    } else if (prevInstMod && Array.from(instSel.options).some((o) => o.value === prevInstMod)) {
      instSel.value = prevInstMod;
    }
  }

  function renderInstalledMods(installed) {
    const instBox = $("mods-installed-list");
    instBox.replaceChildren();
    if (!installed.length) {
      instBox.textContent = "Установленных через Mod Hub .zip модов пока нет.";
      return;
    }
    installed.forEach((ins) => {
      const btn = makeBtn("Откатить (Rollback)", "btn-danger");
      btn.addEventListener("click", safeAction(btn, async () => {
        if (typeof window.confirm === "function" && !window.confirm(`Откатить мод «${ins.mod_id}» и восстановить резервные копии?`)) return;
        const res = await window.DSB.apiJson("/api/mods/uninstall", "POST", { mod_id: ins.mod_id });
        window.DSB.showAlert(`Откат ${ins.mod_id}: удалено ${res.removed_files}, восстановлено ${res.restored_files}.`);
        await loadModHub();
      }));
      const head = mk("div", "list-item-head", "", [mk("strong", "", `Установлен: ${ins.mod_id}`), btn]);
      const p = mk("p", "", `Папка: ${ins.target_dir} · файлов: ${(ins.created_files || []).length} новых, ${(ins.backed_up_files || []).length} бэкапов.`);
      instBox.append(mk("div", "list-item", "", [head, p]));
    });
  }

  function renderModHub(data) {
    cachedModHubData = data;
    window.DSB.mods = data.mods || [];
    const validIds = new Set(window.DSB.mods.map((m) => m.id));
    Array.from(selectedMods).forEach((id) => { if (!validIds.has(id)) selectedMods.delete(id); });
    if (data.catalog_status && typeof window.DSB.renderCatalogStatus === "function") {
      window.DSB.renderCatalogStatus(data.catalog_status);
    }
    const zipSel = $("zip-mod-id");
    const prevZipMod = zipSel.value;
    zipSel.replaceChildren();
    window.DSB.mods.forEach((m) => {
      const opt = mk("option", "", `${m.name} (${m.id})`);
      opt.value = m.id;
      zipSel.append(opt);
    });
    if (prevZipMod && Array.from(zipSel.options).some((o) => o.value === prevZipMod)) zipSel.value = prevZipMod;
    renderModCatalogList();
    renderStagedMods(data.staged || []);
    renderInstalledMods(data.installed || []);
  }

  async function loadModHub() {
    renderModHub(await window.DSB.apiJson("/api/mods/catalog"));
  }

  // --- BUYER'S GUIDE + SERIAL CHECKER ---
  function decodeDualSenseSerial(raw) {
    const s = raw.trim().toUpperCase();
    if (!s) return "Введите модель или серийник";
    if (/\b(?:CFI-?)?ZCT2W?\b/.test(s) || /\bAK8-?CFIZCT2(?![A-Z0-9])/.test(s) || /\bBDM[- ]?060\b/.test(s)) return BDM_VERDICT[6];
    if (s.includes("ZCP1") || /\bEDGE\b/.test(s)) {
      return "⚠ DualSense Edge (CFI-ZCP1, AK8CFIZCP1) — 5–6 ч батарея, открытые баги DS5Dongle (#269/#285/#292)";
    }
    const bdmMatch = s.match(/\bBDM[- ]?0([1-5])0\b/);
    if (bdmMatch) return BDM_VERDICT[Number(bdmMatch[1])];
    if (/\bAK8-?CFIZCT1B(?![A-Z0-9])/.test(s)) return "✓ FCC AK8CFIZCT1B = BDM-040 / BDM-050 (CFI-ZCT1W) — уточните по 2-му символу серийника ('4' или '5')";
    if (/\bAK8-?CFIZCT1A(?![A-Z0-9])/.test(s)) return "○ FCC AK8CFIZCT1A = BDM-020 / BDM-030 (CFI-ZCT1W) — уточните по 2-му символу серийника ('2' — избегать, '3' — допустимо)";
    if (/\bAK8-?CFIZCT1(?![A-Z0-9])/.test(s)) return "✕ FCC AK8CFIZCT1 (без суффикса A/B) = BDM-010 (CFI-ZCT1W) — Избегать (ранняя ревизия)";
    if (/\b(?:CFI-?)?ZCT1W?\b/.test(s)) return "○ Модель CFI-ZCT1W (BDM-010..050) — введите FCC ID (AK8CFIZCT1/1A/1B) или серийный номер (2-й символ 1–5)";
    const compact = s.replace(/[-\s]+/g, "");
    if (compact.length >= 2 && /^[A-Z][1-6][A-Z0-9]*$/.test(compact)) return BDM_VERDICT[Number(compact[1])];
    return "Укажите модель (CFI-ZCT2W / BDM-050), FCC ID (AK8CFIZCT1B/2) или серийный номер (напр. G523…)";
  }

  async function loadBuyersGuide() {
    const g = await window.DSB.apiJson("/api/buyers-guide");
    const rec = g.recommended_controller || {};
    const sumEl = $("guide-summary");
    if (sumEl) {
      sumEl.textContent = `Цель: ${g.target_pc}. Рекомендуем ${rec.revision} (${rec.model}, FCC ${rec.fcc_id}): ${rec.summary} ${rec.sticks_note}`;
      sumEl.classList.remove("hidden");
    }
    const revBox = $("guide-revisions");
    revBox.replaceChildren();
    (g.revisions || []).forEach((r) => {
      const cls = r.verdict === "recommended" ? "badge-ok" : r.verdict === "avoid" ? "badge-error" : "badge-warn";
      const head = mk("div", "list-item-head", "", [
        mk("strong", "", `${r.revision} · ${r.model} (${r.fcc_id})`),
        makeBadge(`${r.battery_hours} · ${r.verdict.toUpperCase()}`, cls),
      ]);
      revBox.append(mk("div", "list-item", "", [
        head,
        mk("p", "", `Признак: ${r.serial_hint} | Триггеры: ${r.triggers}`),
        mk("p", "", `Стики: ${r.sticks} | DS5Dongle: ${r.ds5dongle}`),
      ]));
    });
    const connBox = $("guide-connections");
    connBox.replaceChildren();
    (g.connection_plans || []).forEach((c) => {
      const head = mk("div", "list-item-head", "", [
        mk("strong", "", `${c.priority}: ${c.title}`),
        makeBadge(c.price_hint, "badge-accent"),
      ]);
      const kids = [head];
      (c.pros || []).forEach((pr) => kids.push(mk("p", "", `✓ ${pr}`)));
      (c.warnings || []).forEach((w) => kids.push(mk("p", w.includes("НИКОГДА") ? "danger-note" : "warn-note", `⚠ ${w}`)));
      connBox.append(mk("div", "list-item", "", kids));
    });
  }

  function wireTelemetryAndGamesControls() {
    on("btn-tel-start", "click", safeAction("btn-tel-start", async () => {
      renderTelemetrySnapshot(await window.DSB.apiJson("/api/telemetry/start", "POST", {}));
      window.DSB.showAlert("Приёмники гоночной телеметрии запущены (Forza/F1/AC/AC EVO/BeamNG).");
    }));
    on("btn-tel-stop", "click", safeAction("btn-tel-stop", async () => {
      renderTelemetrySnapshot(await window.DSB.apiJson("/api/telemetry/stop", "POST", {}));
      window.DSB.showAlert("Телеметрия остановлена, триггеры отпущены.");
    }));
    on("btn-tel-sim-send", "click", safeAction("btn-tel-sim-send", async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", {
        source: $("tel-sim-source").value, is_race_on: true,
        speed_kmh: Number($("tel-sim-spd").value), rpm: Number($("tel-sim-rpm").value),
        brake: Number($("tel-sim-brk").value), abs_active: $("tel-sim-abs").checked,
        tc_active: $("tel-sim-tc").checked, handbrake: $("tel-sim-hb").checked,
      });
      renderTelemetrySnapshot(res.status);
      window.DSB.showAlert(`Симулирован кадр ${res.frame.source}: ${res.frame.speed_kmh} км/ч.`);
    }));
    on("btn-tel-sim-pause", "click", safeAction("btn-tel-sim-pause", async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", { source: $("tel-sim-source").value, is_race_on: false });
      renderTelemetrySnapshot(res.status);
      window.DSB.showAlert("Отправлен IsRaceOn=0: триггеры автоматически сброшены.");
    }));
    on("games-search", "input", renderGamesList);
    on("games-mode-filter", "change", renderGamesList);
    on("btn-scan-games", "click", safeAction("btn-scan-games", scanInstalledGames));
  }

  function wireModHubControls() {
    on("mods-tier-filter", "change", () => { if (cachedModHubData) renderModCatalogList(); });
    on("btn-mods-refresh", "click", safeAction("btn-mods-refresh", loadModHub));
    on("btn-mods-select-rdr2", "click", () => {
      const validIds = new Set((window.DSB.mods || []).map((m) => m.id));
      RDR2_PRESET_IDS.forEach((id) => { if (!validIds.size || validIds.has(id)) selectedMods.add(id); });
      if (cachedModHubData) renderModCatalogList(); else updateSelectedBadge();
    });
    on("btn-mods-clear-sel", "click", () => {
      selectedMods.clear();
      if (cachedModHubData) renderModCatalogList(); else updateSelectedBadge();
    });
    on("btn-mods-download", "click", safeAction("btn-mods-download", async () => {
      if (!selectedMods.size) throw new Error("Отметьте галочками хотя бы один мод.");
      const res = await window.DSB.apiJson("/api/mods/download", "POST", {
        mod_ids: Array.from(selectedMods), nexus_api_key: $("mods-nexus-key").value.trim() || null,
      });
      const okN = (res.staged || []).length, errN = (res.errors || []).length;
      window.DSB.showAlert(`Скачано: ${okN}, ошибок: ${errN}${errN ? ` (${res.errors[0].error})` : ""}`, errN > 0 && okN === 0 ? "warn" : "info");
      await loadModHub();
    }));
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
      window.DSB.showAlert(`Архив ${payload.data.filename} проверен и сохранён (SHA-256: ${payload.data.sha256.slice(0, 12)}…).`);
      await loadModHub();
    }));
    on("btn-mod-install", "click", safeAction("btn-mod-install", async () => {
      const modId = $("install-mod-id").value, targetDir = $("install-target-dir").value.trim();
      if (!modId || !targetDir) throw new Error("Укажите подготовленный .zip мод и папку игры.");
      const res = await window.DSB.apiJson("/api/mods/install", "POST", { mod_id: modId, target_dir: targetDir });
      window.DSB.showAlert(`Мод ${res.mod_id} установлен (новых: ${res.created_files.length}, бэкап: ${res.backed_up_files.length}).`);
      await loadModHub();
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
    on("btn-run-doctor", "click", safeAction("btn-run-doctor", loadDoctor));
    on("guide-serial-input", "input", () => window.DSB.setText($("guide-serial-result"), decodeDualSenseSerial($("guide-serial-input").value)));
  }

  window.addEventListener("dsb:snapshot", (evt) => {
    if (evt && evt.detail) syncActiveProfileHighlight(resolveActiveProfileId(evt.detail));
  });

  window.addEventListener("DOMContentLoaded", async () => {
    Object.assign(window.DSB, {
      renderTelemetrySnapshot, renderDsxStats, enforceTriggerBounds,
      reloadProfilesAndGames: loadProfilesAndGames, reloadModHub: loadModHub, reloadBuyersGuide: loadBuyersGuide,
      shouldKeepDisabled: (btn) => Boolean(btn && DSX_BTN_IDS.has(btn.id) && !dsxRunning),
    });
    wireTriggerLabControls(); wireRecorderControls(); wireTelemetryAndGamesControls(); wireModHubControls(); wireDsxDoctorAndGuideControls();
    const results = await Promise.allSettled([loadProfilesAndGames(), loadModHub(), loadBuyersGuide(), loadDoctor()]);
    const errs = results.filter((r) => r.status === "rejected").map((r) => (r.reason && r.reason.message) || String(r.reason));
    if (errs.length) window.DSB.showAlert(`Ошибка загрузки панелей: ${errs[0]}`, "error");
  });
})();
