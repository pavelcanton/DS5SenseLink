/* DualSense Bridge Workbench — Trigger Lab, DSX, Doctor, Games, Mod Hub, Telemetry & Guide */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const ALLOWED_DOCTOR_LEVELS = new Set(["ok", "warn", "error", "info"]);
  const selectedMods = new Set();
  let cachedModHubData = null;
  let lastDsxEventsKey = "";

  function safeAction(btnOrFn, maybeFn) {
    if (typeof btnOrFn === "function") {
      return async () => {
        try { await btnOrFn(); } catch (err) { window.DSB.showAlert(err.message || String(err), "error"); }
      };
    }
    return window.DSB.safeButtonAction(btnOrFn, maybeFn);
  }

  function makeBadge(text, cls = "badge-info") {
    const el = document.createElement("span");
    el.className = `badge ${cls}`;
    el.textContent = text;
    return el;
  }

  function isSafeHttpsUrl(raw) {
    if (typeof raw !== "string" || !raw.trim()) return false;
    try { return new URL(raw).protocol === "https:"; } catch (_err) { return false; }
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
    return clamped;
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
    const rawZones = $("trig-zones").value.trim();
    let zones = null;
    if (rawZones) {
      const nums = rawZones.split(",").map((s) => Number(s.trim()));
      if (nums.length === 10 && nums.every((n) => Number.isInteger(n) && n >= 0 && n <= 8)) zones = nums;
    }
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
    window.DSB.setLocalTriggerPreview({ side: $("trig-side").value, curve: sampleLocalTriggerCurve() });
  }

  function wireTriggerLabControls() {
    $("trig-preset").addEventListener("change", () => {
      const p = window.DSB.presets[$("trig-preset").value];
      if (!p) return;
      const map = {
        mode: p.mode, pos: p.position, end: p.end_position, str: p.strength,
        freq: p.frequency, snap: p.snap_force, f1: p.first_foot ?? 2, f2: p.second_foot ?? 5,
        ampa: p.amplitude_a ?? 4, ampb: p.amplitude_b ?? 7, period: p.period ?? 4,
      };
      Object.entries(map).forEach(([k, v]) => {
        $(`trig-${k}`).value = String(v);
        if (k !== "mode") window.DSB.setText($(`lbl-t-${k}`), v);
      });
      $("trig-zones").value = Array.isArray(p.zones) ? p.zones.join(",") : "";
      updateLocalTriggerPreview();
    });
    ["trig-side", "trig-mode"].forEach((id) => $(id).addEventListener("change", updateLocalTriggerPreview));
    [
      "trig-pos", "trig-end", "trig-str", "trig-freq", "trig-snap",
      "trig-f1", "trig-f2", "trig-ampa", "trig-ampb", "trig-period", "trig-zones",
    ].forEach((id) => $(id).addEventListener("input", updateLocalTriggerPreview));
    enforceTriggerBounds();

    $("btn-apply-trigger").addEventListener("click", safeAction("btn-apply-trigger", async () => {
      enforceTriggerBounds();
      const rawZones = $("trig-zones").value.trim();
      let parsedZones = null;
      if (rawZones) {
        parsedZones = rawZones.split(",").map((s) => Number(s.trim()));
        if (parsedZones.length !== 10 || parsedZones.some((n) => !Number.isInteger(n) || n < 0 || n > 8)) {
          throw new Error("10-Zone Curve требует ровно 10 целых чисел 0..8.");
        }
      }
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
    $("btn-off-triggers").addEventListener("click", safeAction("btn-off-triggers", async () => {
      await window.DSB.apiJson("/api/triggers", "POST", { side: "left", trigger: { mode: "off" } });
      await window.DSB.apiJson("/api/triggers", "POST", { side: "right", trigger: { mode: "off" } });
      window.DSB.setLocalTriggerPreview(null);
      window.DSB.showAlert("Оба триггера переведены в безопасный режим Off (0x05).");
    }));
  }

  function wireRecorderControls() {
    $("btn-rec-start").addEventListener("click", safeAction("btn-rec-start", async () => {
      await window.DSB.apiJson("/api/recorder/start", "POST", { name: $("rec-name").value || "lab_session" });
      window.DSB.showAlert("Запись Trigger Lab начата.");
    }));
    $("btn-rec-stop").addEventListener("click", safeAction("btn-rec-stop", async () => {
      const rec = await window.DSB.apiJson("/api/recorder/stop", "POST", {});
      $("rec-json-out").value = JSON.stringify(rec, null, 2);
      window.DSB.showAlert(`Запись остановлена (${rec.frames.length} кадров).`);
    }));
    $("btn-rec-replay").addEventListener("click", safeAction("btn-rec-replay", async () => {
      const res = await window.DSB.apiJson("/api/recorder/replay", "POST", { speed: 1.0 });
      window.DSB.showAlert(`Воспроизведено кадров: ${res.frames_played}`);
    }));
    $("btn-rec-export").addEventListener("click", safeAction("btn-rec-export", async () => {
      const rec = await window.DSB.apiJson("/api/recorder/export");
      $("rec-json-out").value = JSON.stringify(rec, null, 2);
      window.DSB.showAlert(`Экспортировано кадров: ${rec.frames.length}`);
    }));
    $("btn-rec-import").addEventListener("click", safeAction("btn-rec-import", async () => {
      const raw = $("rec-json-out").value.trim();
      if (!raw) throw new Error("Вставьте JSON записи или сначала нажмите «Экспорт JSON».");
      const payload = await window.DSB.fetchWithCsrf("/api/recorder/import", (token) => {
        const headers = { "Content-Type": "application/json" };
        if (token) headers["X-CSRF-Token"] = token;
        return { method: "POST", headers, body: raw };
      });
      window.DSB.showAlert(`Запись «${payload.data.name}» импортирована (${payload.data.frames.length} кадров).`);
    }));
  }

  // --- DSX UDP & SYSTEM DOCTOR ---
  function renderDsxStats(stats) {
    const running = Boolean(stats.running);
    window.DSB.setText($("dsx-status-badge"), running ? `UDP :${stats.port} Active` : "UDP Disabled");
    window.DSB.setClass($("dsx-status-badge"), running ? "badge badge-ok" : "badge badge-info");
    window.DSB.setText($("m-dsx-rx"), stats.packets_received ?? 0);
    window.DSB.setText($("m-dsx-rej"), stats.packets_rejected ?? 0);
    window.DSB.setText($("m-dsx-blk"), stats.blocked_opcodes ?? 0);
    ["btn-dsx-weapon", "btn-dsx-rgb", "btn-dsx-rumble", "btn-dsx-status", "btn-dsx-reset", "btn-dsx-firewall"]
      .forEach((id) => { const btn = $(id); if (btn) btn.disabled = !running; });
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
      const item = document.createElement("div");
      item.className = "list-item";
      const head = document.createElement("div");
      head.className = "list-item-head";
      const title = document.createElement("strong");
      title.textContent = `${ev.peer} · ${ev.bytes}B · applied=${ev.applied}`;
      head.append(title, makeBadge(ev.blocked_opcodes > 0 ? `BLOCKED ${ev.blocked_opcodes}` : "OK",
        ev.blocked_opcodes > 0 ? "badge-error" : "badge-ok"));
      item.append(head);
      if (ev.errors && ev.errors.length) {
        const p = document.createElement("p");
        p.textContent = ev.errors.join("; ");
        item.append(p);
      }
      container.append(item);
    });
  }

  async function loadDoctor() {
    const list = $("doctor-list");
    list.textContent = "Выполняется read-only диагностика…";
    const report = await window.DSB.apiJson("/api/doctor");
    list.replaceChildren();
    (report.items || []).forEach((item) => {
      const row = document.createElement("div");
      row.className = "list-item";
      const head = document.createElement("div");
      head.className = "list-item-head";
      const title = document.createElement("strong");
      title.textContent = `${item.title} (${item.code})`;
      const rawLevel = String(item.level || "info").toLowerCase();
      const safeLevel = ALLOWED_DOCTOR_LEVELS.has(rawLevel) ? rawLevel : "info";
      head.append(title, makeBadge(safeLevel.toUpperCase(), `badge-${safeLevel}`));
      const summary = document.createElement("p");
      summary.textContent = item.summary;
      row.append(head, summary);
      if (item.recommendation) {
        const rec = document.createElement("p");
        rec.textContent = `Рекомендация: ${item.recommendation}`;
        row.append(rec);
      }
      list.append(row);
    });
  }

  function renderTelemetryGauges(f) {
    const ledsWrap = $("tel-rpm-leds");
    const rpmMeter = $("meter-tel-rpm");
    const brkMeter = $("meter-tel-brk");
    const active = Boolean(f && f.is_race_on);
    const rpm = active ? Math.max(0, Number(f.rpm || 0)) : 0;
    const maxRpm = active ? Math.max(1000, Number(f.max_rpm || 8500)) : 8500;
    const rpmRatio = active ? Math.min(1, rpm / maxRpm) : 0;
    const brkRatio = active ? Math.min(1, Math.max(0, Number(f.brake || 0))) : 0;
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
      else if (idx < litCount) {
        cls = idx < 6 ? "rpm-led lit-green" : idx < 9 ? "rpm-led lit-amber" : "rpm-led lit-red";
      }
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
    if (!f) return;
    window.DSB.setText($("m-tel-src"), `${f.source} (${f.format_tag || ""})`);
    window.DSB.setText($("m-tel-spd"), `${Number(f.speed_kmh || 0).toFixed(1)} км/ч`);
    window.DSB.setText($("m-tel-rpm"), `${Math.round(f.rpm || 0)} / G${f.gear ?? 0}`);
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
        g.title.toLowerCase().includes(query) ||
        g.category.toLowerCase().includes(query) ||
        (g.exe_names || []).some((e) => e.toLowerCase().includes(query))
      );
    });
    $("games-count-badge").textContent = String(filtered.length);
    filtered.forEach((g) => {
      const card = document.createElement("div");
      card.className = "list-item";
      const head = document.createElement("div");
      head.className = "list-item-head";
      const title = document.createElement("strong");
      title.textContent = g.title;
      const modeMap = {
        native_usb_yield: ["Native USB Yield", "badge-ok"],
        direct_hid_mod_yield: ["Direct-HID Yield", "badge-warn"],
        telemetry: [`Telemetry: ${g.telemetry_source || "sim"}`, "badge-accent"],
        dsx_udp: ["DSX UDP 6969", "badge-info"],
        profile: [`Profile: ${g.profile_id}`, "badge-info"],
      };
      const [badgeText, badgeCls] = modeMap[g.passthrough_mode] || ["Profile", "badge-info"];
      const actions = document.createElement("div");
      actions.className = "header-actions";
      actions.append(makeBadge(badgeText, badgeCls));
      if (g.source === "user") {
        actions.append(makeBadge("Своя", "badge-accent"));
        const del = document.createElement("button");
        del.type = "button";
        del.className = "btn btn-danger btn-xs";
        del.textContent = "Удалить";
        del.addEventListener("click", safeAction(del, () => window.DSB.deleteUserGame(g.id)));
        actions.append(del);
      }
      head.append(title, actions);
      const desc = document.createElement("p");
      desc.textContent = `EXE: ${(g.exe_names || []).join(", ")} · ${g.notes}`;
      card.append(head, desc);
      gList.append(card);
    });
  }

  async function loadProfilesAndGames() {
    const data = await window.DSB.apiJson("/api/profiles");
    window.DSB.presets = data.trigger_presets || {};
    window.DSB.games = data.games || [];
    if (data.catalog_status && typeof window.DSB.renderCatalogStatus === "function") {
      window.DSB.renderCatalogStatus(data.catalog_status);
    }
    const presetSel = $("trig-preset");
    presetSel.replaceChildren();
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = "— выбрать пресет —";
    presetSel.append(blank);
    Object.keys(window.DSB.presets).forEach((name) => {
      const opt = document.createElement("option");
      opt.value = name;
      opt.textContent = `${name} (${window.DSB.presets[name].mode})`;
      presetSel.append(opt);
    });
    const pList = $("profiles-list");
    pList.replaceChildren();
    (data.profiles || []).forEach((prof) => {
      const card = document.createElement("div");
      card.className = "list-item";
      const head = document.createElement("div");
      head.className = "list-item-head";
      const name = document.createElement("strong");
      name.textContent = prof.name;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary";
      btn.textContent = "Активировать";
      btn.addEventListener("click", safeAction(btn, async () => {
        await window.DSB.apiJson("/api/profiles/select", "POST", { profile_id: prof.id });
        window.DSB.showAlert(`Профиль «${prof.name}» активирован.`);
      }));
      head.append(name, btn);
      const desc = document.createElement("p");
      desc.textContent = `${prof.description} (L2: ${prof.left_trigger.mode}, R2: ${prof.right_trigger.mode})`;
      card.append(head, desc);
      pList.append(card);
    });
    renderGamesList();
  }

  async function scanInstalledGames() {
    const box = $("installed-games-list");
    box.textContent = "Сканирование локальных библиотек Steam / Epic / Rockstar…";
    const data = await window.DSB.apiJson("/api/games/scan");
    const items = data.installed_games || [];
    box.replaceChildren();
    if (!items.length) {
      box.textContent = "Установленные игры из каталога не найдены (или находятся в нестандартных папках).";
      return;
    }
    items.forEach((g) => {
      const row = document.createElement("div");
      row.className = "list-item";
      const head = document.createElement("div");
      head.className = "list-item-head";
      const title = document.createElement("strong");
      title.textContent = `${g.title} [${g.launcher.toUpperCase()}]`;
      const useBtn = document.createElement("button");
      useBtn.type = "button";
      useBtn.className = "btn btn-secondary";
      useBtn.textContent = "Путь в Mod Hub";
      useBtn.addEventListener("click", () => {
        $("install-target-dir").value = g.install_dir;
        window.DSB.showAlert(`Путь «${g.install_dir}» подставлен в Mod Hub.`);
      });
      head.append(title, useBtn);
      const p = document.createElement("p");
      p.textContent = g.install_dir;
      row.append(head, p);
      box.append(row);
    });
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
    const card = document.createElement("div");
    card.className = "list-item";
    const head = document.createElement("div");
    head.className = "list-item-head";
    const left = document.createElement("label");
    left.className = "mod-check-head";
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = selectedMods.has(m.id);
    chk.addEventListener("change", () => {
      if (chk.checked) selectedMods.add(m.id);
      else selectedMods.delete(m.id);
      updateSelectedBadge();
    });
    const title = document.createElement("strong");
    title.textContent = m.name;
    left.append(chk, title);
    head.append(left);
    if (isSafeHttpsUrl(m.page_url)) {
      const link = document.createElement("a");
      link.className = "mod-link";
      link.href = m.page_url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = m.tier === "nexusmods" ? "Открыть NexusMods ↗" : "GitHub Release ↗";
      head.append(link);
    }
    const badges = document.createElement("div");
    badges.className = "badge-row";
    badges.append(
      makeBadge(m.trust === "verified" ? "Verified" : m.trust === "nexus_compliant" ? "Nexus Compliant" : "Community",
        m.trust === "verified" ? "badge-ok" : "badge-info"),
      makeBadge(`${m.version} · ${m.license}`, "badge-info"),
    );
    if (m.stars > 0) badges.append(makeBadge(`★ ${m.stars}`, "badge-accent"));
    if (m.sha256_asset_pattern) badges.append(makeBadge(`SHA-256 (${m.sha256_asset_pattern})`, "badge-ok"));
    if (m.bridge_mode === "direct_hid_yield") badges.append(makeBadge("⚠ Требует Direct-HID Yield", "badge-warn"));
    else if (m.bridge_mode === "dsx_udp") badges.append(makeBadge("DSX UDP 6969", "badge-ok"));
    else if (m.bridge_mode === "hardware_dongle") badges.append(makeBadge("Pico 2 W .uf2", "badge-accent"));
    if (m.requires_manual_exec) badges.append(makeBadge("Без автозапуска", "badge-warn"));
    if (m.source === "user") {
      badges.append(makeBadge("Свой мод", "badge-accent"));
      const del = document.createElement("button");
      del.type = "button";
      del.className = "btn btn-danger btn-xs";
      del.textContent = "Удалить";
      del.addEventListener("click", safeAction(del, () => window.DSB.deleteUserMod(m.id)));
      badges.append(del);
    }
    const desc = document.createElement("p");
    desc.textContent = m.notes;
    card.append(head, badges, desc);
    return card;
  }

  function renderModCatalogList() {
    const list = $("mods-catalog-list");
    list.replaceChildren();
    getFilteredMods().forEach((m) => list.append(buildModCard(m)));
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
          const opt = document.createElement("option");
          opt.value = s.mod_id;
          opt.textContent = `${s.mod_id} — ${s.filename}`;
          instSel.append(opt);
        }
        const row = document.createElement("div");
        row.className = "list-item";
        const head = document.createElement("div");
        head.className = "list-item-head";
        const title = document.createElement("strong");
        title.textContent = `${s.mod_id}: ${s.filename} (${Math.round((s.size_bytes || 0) / 1024)} KiB)`;
        head.append(title, s.sha256_verified === true
          ? makeBadge("SHA-256 OK", "badge-ok")
          : makeBadge("SHA-256 вычислен", "badge-info"));
        const p = document.createElement("p");
        p.textContent = `SHA-256: ${s.sha256}${s.requires_manual_exec ? " · Ручной запуск/прошивка пользователем" : ""}`;
        row.append(head, p);
        stagedBox.append(row);
      });
    }
    if (!instSel.options.length) {
      const emptyOpt = document.createElement("option");
      emptyOpt.value = "";
      emptyOpt.textContent = "Нет загруженных .zip";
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
      const row = document.createElement("div");
      row.className = "list-item";
      const head = document.createElement("div");
      head.className = "list-item-head";
      const title = document.createElement("strong");
      title.textContent = `Установлен: ${ins.mod_id}`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-danger";
      btn.textContent = "Откатить (Rollback)";
      btn.addEventListener("click", safeAction(btn, async () => {
        const res = await window.DSB.apiJson("/api/mods/uninstall", "POST", { mod_id: ins.mod_id });
        window.DSB.showAlert(`Откат ${ins.mod_id}: удалено ${res.removed_files}, восстановлено ${res.restored_files}.`);
        await loadModHub();
      }));
      head.append(title, btn);
      const p = document.createElement("p");
      p.textContent = `Папка: ${ins.target_dir} · файлов: ${(ins.created_files || []).length} новых, ${(ins.backed_up_files || []).length} бэкапов.`;
      row.append(head, p);
      instBox.append(row);
    });
  }

  function renderModHub(data) {
    cachedModHubData = data;
    window.DSB.mods = data.mods || [];
    if (data.catalog_status && typeof window.DSB.renderCatalogStatus === "function") {
      window.DSB.renderCatalogStatus(data.catalog_status);
    }
    const zipSel = $("zip-mod-id");
    const prevZipMod = zipSel.value;
    zipSel.replaceChildren();
    window.DSB.mods.forEach((m) => {
      const opt = document.createElement("option");
      opt.value = m.id;
      opt.textContent = `${m.name} (${m.id})`;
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
    if (/\b(?:CFI-?)?ZCT2W?\b/.test(s) || /\bAK8-?CFIZCT2(?![A-Z0-9])/.test(s) || /\bBDM[- ]?060\b/.test(s)) {
      return "✓ BDM-060 (CFI-ZCT2W, AK8CFIZCT2) — Рекомендуемая ревизия #1 (12–15 ч, DS5Dongle v0.8.0 OK)";
    }
    if (s.includes("ZCP1") || /\bEDGE\b/.test(s)) {
      return "⚠ DualSense Edge (CFI-ZCP1, AK8CFIZCP1) — 5–6 ч батарея, открытые баги DS5Dongle (#269/#285/#292)";
    }
    if (/\bBDM[- ]?050\b/.test(s)) return "✓ BDM-050 (CFI-ZCT1W, AK8CFIZCT1B) — Отличный запасной вариант (8–12 ч)";
    if (/\bBDM[- ]?040\b/.test(s)) return "○ BDM-040 (CFI-ZCT1W, AK8CFIZCT1B) — Допустимо, усиленные триггеры (7–10 ч)";
    if (/\bBDM[- ]?030\b/.test(s)) return "○ BDM-030 (CFI-ZCT1W, AK8CFIZCT1A) — Допустимо, усиленные триггеры (7–10 ч)";
    if (/\bBDM[- ]?020\b/.test(s)) return "✕ BDM-020 (CFI-ZCT1W, AK8CFIZCT1A) — Избегать (слабые пружины, ранний дрифт)";
    if (/\bBDM[- ]?010\b/.test(s)) return "✕ BDM-010 (CFI-ZCT1W, AK8CFIZCT1) — Избегать (первая ревизия, слабые пружины, ранний дрифт)";
    if (/\bAK8-?CFIZCT1B(?![A-Z0-9])/.test(s)) return "✓ FCC AK8CFIZCT1B = BDM-040 / BDM-050 (CFI-ZCT1W) — уточните по 2-му символу серийника ('4' или '5')";
    if (/\bAK8-?CFIZCT1A(?![A-Z0-9])/.test(s)) return "○ FCC AK8CFIZCT1A = BDM-020 / BDM-030 (CFI-ZCT1W) — уточните по 2-му символу серийника ('2' — избегать, '3' — допустимо)";
    if (/\bAK8-?CFIZCT1(?![A-Z0-9])/.test(s)) return "✕ FCC AK8CFIZCT1 (без суффикса A/B) = BDM-010 (CFI-ZCT1W) — Избегать (ранняя ревизия)";
    if (/\b(?:CFI-?)?ZCT1W?\b/.test(s)) return "○ Модель CFI-ZCT1W (BDM-010..050) — введите FCC ID (AK8CFIZCT1/1A/1B) или серийный номер (2-й символ 1–5)";
    const compact = s.replace(/[-\s]+/g, "");
    if (compact.length >= 2 && /^[A-Z][1-6][A-Z0-9]*$/.test(compact)) {
      const ch2 = compact[1];
      if (ch2 === "6") return "✓ BDM-060 (CFI-ZCT2W, AK8CFIZCT2) — Рекомендуемая ревизия #1 (12–15 ч)";
      if (ch2 === "5") return "✓ BDM-050 (CFI-ZCT1W, AK8CFIZCT1B) — Отличный запасной вариант (8–12 ч)";
      if (ch2 === "4") return "○ BDM-040 (CFI-ZCT1W, AK8CFIZCT1B) — Допустимо, усиленные триггеры";
      if (ch2 === "3") return "○ BDM-030 (CFI-ZCT1W, AK8CFIZCT1A) — Допустимо, усиленные триггеры";
      if (ch2 === "2") return "✕ BDM-020 (CFI-ZCT1W, AK8CFIZCT1A) — Избегать (слабые пружины, ранний дрифт)";
      if (ch2 === "1") return "✕ BDM-010 (CFI-ZCT1W, AK8CFIZCT1) — Избегать (слабые пружины, ранний дрифт)";
    }
    return "Укажите модель (CFI-ZCT2W / BDM-050), FCC ID (AK8CFIZCT1B/2) или серийный номер (напр. G523…)";
  }

  async function loadBuyersGuide() {
    const g = await window.DSB.apiJson("/api/buyers-guide");
    const rec = g.recommended_controller || {};
    $("guide-summary").textContent =
      `Цель: ${g.target_pc}. Рекомендуем ${rec.revision} (${rec.model}, FCC ${rec.fcc_id}): ${rec.summary} ${rec.sticks_note}`;
    const revBox = $("guide-revisions");
    revBox.replaceChildren();
    function push(node, parent) { parent.append(node); }
    (g.revisions || []).forEach((r) => {
      const row = document.createElement("div"); row.className = "list-item";
      const head = document.createElement("div"); head.className = "list-item-head";
      const title = document.createElement("strong"); title.textContent = `${r.revision} · ${r.model} (${r.fcc_id})`;
      const cls = r.verdict === "recommended" ? "badge-ok" : r.verdict === "avoid" ? "badge-error" : "badge-warn";
      head.append(title, makeBadge(`${r.battery_hours} · ${r.verdict.toUpperCase()}`, cls));
      const p1 = document.createElement("p"); p1.textContent = `Признак: ${r.serial_hint} | Триггеры: ${r.triggers}`;
      const p2 = document.createElement("p"); p2.textContent = `Стики: ${r.sticks} | DS5Dongle: ${r.ds5dongle}`;
      row.append(head, p1, p2); push(row, revBox);
    });
    const connBox = $("guide-connections");
    connBox.replaceChildren();
    (g.connection_plans || []).forEach((c) => {
      const row = document.createElement("div"); row.className = "list-item";
      const head = document.createElement("div"); head.className = "list-item-head";
      const title = document.createElement("strong"); title.textContent = `${c.priority}: ${c.title}`;
      head.append(title, makeBadge(c.price_hint, "badge-accent")); row.append(head);
      (c.pros || []).forEach((pr) => { const p = document.createElement("p"); p.textContent = `✓ ${pr}`; row.append(p); });
      (c.warnings || []).forEach((w) => {
        const p = document.createElement("p"); p.className = w.includes("НИКОГДА") ? "danger-note" : "warn-note";
        p.textContent = `⚠ ${w}`; row.append(p);
      });
      push(row, connBox);
    });
  }

  function wireTelemetryAndGamesControls() {
    $("btn-tel-start").addEventListener("click", safeAction("btn-tel-start", async () => {
      renderTelemetrySnapshot(await window.DSB.apiJson("/api/telemetry/start", "POST", {}));
      window.DSB.showAlert("Приёмники гоночной телеметрии запущены (Forza/F1/AC/AC EVO/BeamNG).");
    }));
    $("btn-tel-stop").addEventListener("click", safeAction("btn-tel-stop", async () => {
      renderTelemetrySnapshot(await window.DSB.apiJson("/api/telemetry/stop", "POST", {}));
      window.DSB.showAlert("Телеметрия остановлена, триггеры отпущены.");
    }));
    $("btn-tel-sim-send").addEventListener("click", safeAction("btn-tel-sim-send", async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", {
        source: $("tel-sim-source").value, is_race_on: true,
        speed_kmh: Number($("tel-sim-spd").value), rpm: Number($("tel-sim-rpm").value),
        brake: Number($("tel-sim-brk").value), abs_active: $("tel-sim-abs").checked,
        tc_active: $("tel-sim-tc").checked, handbrake: $("tel-sim-hb").checked,
      });
      renderTelemetrySnapshot(res.status);
      window.DSB.showAlert(`Симулирован кадр ${res.frame.source}: ${res.frame.speed_kmh} км/ч.`);
    }));
    $("btn-tel-sim-pause").addEventListener("click", safeAction("btn-tel-sim-pause", async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", {
        source: $("tel-sim-source").value, is_race_on: false,
      });
      renderTelemetrySnapshot(res.status);
      window.DSB.showAlert("Отправлен IsRaceOn=0: триггеры автоматически сброшены.");
    }));
    $("games-search").addEventListener("input", renderGamesList);
    $("games-mode-filter").addEventListener("change", renderGamesList);
    $("btn-scan-games").addEventListener("click", safeAction("btn-scan-games", scanInstalledGames));
  }

  function wireModHubControls() {
    $("mods-tier-filter").addEventListener("change", () => { if (cachedModHubData) renderModCatalogList(); });
    $("btn-mods-refresh").addEventListener("click", safeAction("btn-mods-refresh", loadModHub));
    $("btn-mods-select-rdr2").addEventListener("click", () => {
      ["zyancalili_rdr2_dsx", "scripthookrdr2dotnet_v2", "ultimate_asi_loader", "awalol_ds5dongle"]
        .forEach((id) => selectedMods.add(id));
      if (cachedModHubData) renderModCatalogList();
      else updateSelectedBadge();
    });
    $("btn-mods-clear-sel").addEventListener("click", () => {
      selectedMods.clear();
      if (cachedModHubData) renderModCatalogList();
      else updateSelectedBadge();
    });
    $("btn-mods-download").addEventListener("click", safeAction("btn-mods-download", async () => {
      if (!selectedMods.size) throw new Error("Отметьте галочками хотя бы один мод.");
      const res = await window.DSB.apiJson("/api/mods/download", "POST", {
        mod_ids: Array.from(selectedMods), nexus_api_key: $("mods-nexus-key").value.trim() || null,
      });
      const okN = (res.staged || []).length;
      const errN = (res.errors || []).length;
      window.DSB.showAlert(
        `Скачано: ${okN}, ошибок: ${errN}${errN ? ` (${res.errors[0].error})` : ""}`,
        errN > 0 && okN === 0 ? "warn" : "info",
      );
      await loadModHub();
    }));
    $("btn-zip-upload").addEventListener("click", safeAction("btn-zip-upload", async () => {
      const fileInp = $("zip-file-input");
      if (!fileInp.files || !fileInp.files.length) throw new Error("Выберите .zip файл.");
      const modId = $("zip-mod-id").value;
      const file = fileInp.files[0];
      const payload = await window.DSB.fetchWithCsrf("/api/mods/upload-zip", (token) => {
        const form = new FormData();
        form.append("mod_id", modId);
        form.append("file", file);
        return { method: "POST", headers: token ? { "X-CSRF-Token": token } : {}, body: form };
      });
      window.DSB.showAlert(`Архив ${payload.data.filename} проверен и сохранён (SHA-256: ${payload.data.sha256.slice(0, 12)}…).`);
      await loadModHub();
    }));
    $("btn-mod-install").addEventListener("click", safeAction("btn-mod-install", async () => {
      const modId = $("install-mod-id").value;
      const targetDir = $("install-target-dir").value.trim();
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
    $("btn-dsx-weapon").addEventListener("click", sendDsx("btn-dsx-weapon", { instructions: [{ type: 1, parameters: [0, 2, 16, 2, 5, 7] }] }));
    $("btn-dsx-rgb").addEventListener("click", sendDsx("btn-dsx-rgb", { instructions: [{ type: 2, parameters: [0, 168, 85, 247] }] }));
    $("btn-dsx-rumble").addEventListener("click", sendDsx("btn-dsx-rumble", { instructions: [{ type: 8, parameters: [0, 200, 120] }] }));
    $("btn-dsx-status").addEventListener("click", sendDsx("btn-dsx-status", { instructions: [{ type: 11, parameters: [0] }] }));
    $("btn-dsx-reset").addEventListener("click", sendDsx("btn-dsx-reset", { instructions: [{ type: 7, parameters: [0] }] }));
    $("btn-dsx-firewall").addEventListener("click", sendDsx("btn-dsx-firewall", { instructions: [{ type: 1, parameters: [0, 2, 12, 0xFE, 1, 2] }] }));
    $("btn-run-doctor").addEventListener("click", safeAction("btn-run-doctor", loadDoctor));
    $("guide-serial-input").addEventListener("input", () => {
      window.DSB.setText($("guide-serial-result"), decodeDualSenseSerial($("guide-serial-input").value));
    });
  }

  window.addEventListener("DOMContentLoaded", async () => {
    try {
      window.DSB.renderTelemetrySnapshot = renderTelemetrySnapshot;
      window.DSB.renderDsxStats = renderDsxStats;
      window.DSB.reloadProfilesAndGames = loadProfilesAndGames;
      window.DSB.reloadModHub = loadModHub;
      window.DSB.reloadBuyersGuide = loadBuyersGuide;
      wireTriggerLabControls();
      wireRecorderControls();
      wireTelemetryAndGamesControls();
      wireModHubControls();
      wireDsxDoctorAndGuideControls();
      await Promise.all([loadProfilesAndGames(), loadModHub(), loadBuyersGuide(), loadDoctor()]);
    } catch (err) {
      window.DSB.showAlert(`Ошибка загрузки панелей: ${err.message || String(err)}`, "error");
    }
  });
})();
