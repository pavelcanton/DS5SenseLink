/* DualSense Bridge Workbench — Games Scanner, Mod Hub, Racing Telemetry & Buyer's Guide */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const selectedMods = new Set();
  let cachedModHubData = null;

  function safeAction(fn) {
    return async () => {
      try {
        await fn();
      } catch (err) {
        window.DSB.showAlert(err.message || String(err), "error");
      }
    };
  }

  function makeBadge(text, cls = "badge-info") {
    const el = document.createElement("span");
    el.className = `badge ${cls}`;
    el.textContent = text;
    return el;
  }

  function isSafeHttpsUrl(raw) {
    if (typeof raw !== "string" || !raw.trim()) return false;
    try {
      const parsed = new URL(raw);
      return parsed.protocol === "https:";
    } catch (_err) {
      return false;
    }
  }

  // --- RACING TELEMETRY ---
  function renderTelemetrySnapshot(tel) {
    if (!tel) return;
    const setText = window.DSB.setText;
    const setClass = window.DSB.setClass;
    const badge = $("tel-status-badge");
    setText(badge, tel.running ? "Приёмники активны" : "Остановлен");
    setClass(badge, tel.running ? "badge badge-ok" : "badge badge-info");

    const counts = tel.packets_by_source || {};
    setText($("m-tel-c-forza"), counts.forza || 0);
    setText($("m-tel-c-f1"), counts.f1 || 0);
    setText($("m-tel-c-ac"), `${counts.ac_acc || 0} / ${counts.ac_evo || 0}`);
    setText($("m-tel-c-beamng"), counts.beamng || 0);

    const f = tel.last_frame;
    if (!f) return;
    setText($("m-tel-src"), `${f.source} (${f.format_tag || ""})`);
    setText($("m-tel-spd"), `${Number(f.speed_kmh || 0).toFixed(1)} км/ч`);
    setText($("m-tel-rpm"), `${Math.round(f.rpm || 0)} / G${f.gear ?? 0}`);
    const flags = [];
    if (!f.is_race_on) flags.push("PAUSED");
    if (f.abs_active) flags.push("ABS");
    if (f.tc_active) flags.push("TC");
    if (f.handbrake) flags.push("HB");
    if (f.shift_light) flags.push("SHIFT");
    setText($("m-tel-flags"), flags.length ? flags.join(" · ") : "Normal");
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
      head.append(title, makeBadge(badgeText, badgeCls));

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
      btn.addEventListener("click", safeAction(async () => {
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
    const label =
      filtered.length < allMods.length && selectedMods.size !== visibleSelected
        ? `Выбрано: ${selectedMods.size} (показано: ${visibleSelected})`
        : `Выбрано: ${selectedMods.size}`;
    window.DSB.setText($("mods-selected-badge"), label);
  }

  function renderModCatalogList() {
    const list = $("mods-catalog-list");
    list.replaceChildren();
    const filtered = getFilteredMods();

    filtered.forEach((m) => {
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

      const desc = document.createElement("p");
      desc.textContent = m.notes;
      card.append(head, badges, desc);
      list.append(card);
    });
    updateSelectedBadge();
  }

  function renderModHub(data) {
    cachedModHubData = data;
    window.DSB.mods = data.mods || [];

    const zipSel = $("zip-mod-id");
    const prevZipMod = zipSel.value;
    zipSel.replaceChildren();
    window.DSB.mods.forEach((m) => {
      const opt = document.createElement("option");
      opt.value = m.id;
      opt.textContent = `${m.name} (${m.id})`;
      zipSel.append(opt);
    });
    if (prevZipMod && Array.from(zipSel.options).some((o) => o.value === prevZipMod)) {
      zipSel.value = prevZipMod;
    }

    renderModCatalogList();
    renderStagedAndInstalled(data.staged || [], data.installed || []);
  }

  function renderStagedAndInstalled(staged, installed) {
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
        const shaBadge = s.sha256_verified === true
          ? makeBadge("SHA-256 OK", "badge-ok")
          : makeBadge("SHA-256 вычислен", "badge-info");
        head.append(title, shaBadge);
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
      btn.addEventListener("click", safeAction(async () => {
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

  async function loadModHub() {
    const data = await window.DSB.apiJson("/api/mods/catalog");
    renderModHub(data);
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
    if (/\bBDM[- ]?050\b/.test(s)) {
      return "✓ BDM-050 (CFI-ZCT1W, AK8CFIZCT1B) — Отличный запасной вариант (8–12 ч)";
    }
    if (/\bBDM[- ]?040\b/.test(s)) {
      return "○ BDM-040 (CFI-ZCT1W, AK8CFIZCT1B) — Допустимо, усиленные триггеры (7–10 ч)";
    }
    if (/\bBDM[- ]?030\b/.test(s)) {
      return "○ BDM-030 (CFI-ZCT1W, AK8CFIZCT1A) — Допустимо, усиленные триггеры (7–10 ч)";
    }
    if (/\bBDM[- ]?020\b/.test(s)) {
      return "✕ BDM-020 (CFI-ZCT1W, AK8CFIZCT1A) — Избегать (слабые пружины, ранний дрифт)";
    }
    if (/\bBDM[- ]?010\b/.test(s)) {
      return "✕ BDM-010 (CFI-ZCT1W, AK8CFIZCT1) — Избегать (первая ревизия, слабые пружины, ранний дрифт)";
    }
    if (/\bAK8-?CFIZCT1B(?![A-Z0-9])/.test(s)) {
      return "✓ FCC AK8CFIZCT1B = BDM-040 / BDM-050 (CFI-ZCT1W) — уточните по 2-му символу серийника ('4' или '5')";
    }
    if (/\bAK8-?CFIZCT1A(?![A-Z0-9])/.test(s)) {
      return "○ FCC AK8CFIZCT1A = BDM-020 / BDM-030 (CFI-ZCT1W) — уточните по 2-му символу серийника ('2' — избегать, '3' — допустимо)";
    }
    if (/\bAK8-?CFIZCT1(?![A-Z0-9])/.test(s)) {
      return "✕ FCC AK8CFIZCT1 (без суффикса A/B) = BDM-010 (CFI-ZCT1W) — Избегать (ранняя ревизия)";
    }
    if (/\b(?:CFI-?)?ZCT1W?\b/.test(s)) {
      return "○ Модель CFI-ZCT1W (BDM-010..050) — введите FCC ID (AK8CFIZCT1/1A/1B) или серийный номер (2-й символ 1–5)";
    }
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
    (g.revisions || []).forEach((r) => {
      const row = document.createElement("div");
      row.className = "list-item";
      const head = document.createElement("div");
      head.className = "list-item-head";
      const title = document.createElement("strong");
      title.textContent = `${r.revision} · ${r.model} (${r.fcc_id})`;
      const cls = r.verdict === "recommended" ? "badge-ok" : r.verdict === "avoid" ? "badge-error" : "badge-warn";
      head.append(title, makeBadge(`${r.battery_hours} · ${r.verdict.toUpperCase()}`, cls));
      const p1 = document.createElement("p");
      p1.textContent = `Признак: ${r.serial_hint} | Триггеры: ${r.triggers}`;
      const p2 = document.createElement("p");
      p2.textContent = `Стики: ${r.sticks} | DS5Dongle: ${r.ds5dongle}`;
      row.append(head, p1, p2);
      revBox.append(row);
    });

    const connBox = $("guide-connections");
    connBox.replaceChildren();
    (g.connection_plans || []).forEach((c) => {
      const row = document.createElement("div");
      row.className = "list-item";
      const head = document.createElement("div");
      head.className = "list-item-head";
      const title = document.createElement("strong");
      title.textContent = `${c.priority}: ${c.title}`;
      head.append(title, makeBadge(c.price_hint, "badge-accent"));
      row.append(head);
      (c.pros || []).forEach((pr) => {
        const p = document.createElement("p");
        p.textContent = `✓ ${pr}`;
        row.append(p);
      });
      (c.warnings || []).forEach((w) => {
        const p = document.createElement("p");
        p.className = w.includes("НИКОГДА") ? "danger-note" : "warn-note";
        p.textContent = `⚠ ${w}`;
        row.append(p);
      });
      connBox.append(row);
    });
  }

  function wireExtendedPanels() {
    window.DSB.renderTelemetrySnapshot = renderTelemetrySnapshot;

    $("btn-tel-start").addEventListener("click", safeAction(async () => {
      const st = await window.DSB.apiJson("/api/telemetry/start", "POST", {});
      renderTelemetrySnapshot(st);
      window.DSB.showAlert("Приёмники гоночной телеметрии запущены (Forza/F1/AC/AC EVO/BeamNG).");
    }));
    $("btn-tel-stop").addEventListener("click", safeAction(async () => {
      const st = await window.DSB.apiJson("/api/telemetry/stop", "POST", {});
      renderTelemetrySnapshot(st);
      window.DSB.showAlert("Телеметрия остановлена, триггеры отпущены.");
    }));
    $("btn-tel-sim-send").addEventListener("click", safeAction(async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", {
        source: $("tel-sim-source").value,
        is_race_on: true,
        speed_kmh: Number($("tel-sim-spd").value),
        rpm: Number($("tel-sim-rpm").value),
        brake: Number($("tel-sim-brk").value),
        abs_active: $("tel-sim-abs").checked,
        tc_active: $("tel-sim-tc").checked,
        handbrake: $("tel-sim-hb").checked,
      });
      renderTelemetrySnapshot(res.status);
      window.DSB.showAlert(`Симулирован кадр ${res.frame.source}: ${res.frame.speed_kmh} км/ч.`);
    }));
    $("btn-tel-sim-pause").addEventListener("click", safeAction(async () => {
      const res = await window.DSB.apiJson("/api/telemetry/simulate", "POST", {
        source: $("tel-sim-source").value,
        is_race_on: false,
      });
      renderTelemetrySnapshot(res.status);
      window.DSB.showAlert("Отправлен IsRaceOn=0: триггеры автоматически сброшены.");
    }));

    $("games-search").addEventListener("input", renderGamesList);
    $("games-mode-filter").addEventListener("change", renderGamesList);
    $("btn-scan-games").addEventListener("click", safeAction(scanInstalledGames));

    $("mods-tier-filter").addEventListener("change", () => {
      if (cachedModHubData) renderModCatalogList();
    });
    $("btn-mods-refresh").addEventListener("click", safeAction(loadModHub));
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
    $("btn-mods-download").addEventListener("click", safeAction(async () => {
      if (!selectedMods.size) throw new Error("Отметьте галочками хотя бы один мод.");
      const key = $("mods-nexus-key").value.trim() || null;
      const res = await window.DSB.apiJson("/api/mods/download", "POST", {
        mod_ids: Array.from(selectedMods),
        nexus_api_key: key,
      });
      const okN = (res.staged || []).length;
      const errN = (res.errors || []).length;
      window.DSB.showAlert(
        `Скачано: ${okN}, ошибок: ${errN}${errN ? ` (${res.errors[0].error})` : ""}`,
        errN > 0 && okN === 0 ? "warn" : "info",
      );
      await loadModHub();
    }));

    $("btn-zip-upload").addEventListener("click", safeAction(async () => {
      const fileInp = $("zip-file-input");
      if (!fileInp.files || !fileInp.files.length) throw new Error("Выберите .zip файл.");
      const form = new FormData();
      form.append("mod_id", $("zip-mod-id").value);
      form.append("file", fileInp.files[0]);
      const token = await window.DSB.ensureCsrfToken();
      const headers = token ? { "X-CSRF-Token": token } : {};
      const resp = await fetch("/api/mods/upload-zip", { method: "POST", headers, body: form });
      const payload = await resp.json();
      if (!resp.ok || !payload.ok) throw new Error(payload.error || `HTTP ${resp.status}`);
      window.DSB.showAlert(`Архив ${payload.data.filename} проверен и сохранён (SHA-256: ${payload.data.sha256.slice(0, 12)}…).`);
      await loadModHub();
    }));

    $("btn-mod-install").addEventListener("click", safeAction(async () => {
      const modId = $("install-mod-id").value;
      const targetDir = $("install-target-dir").value.trim();
      if (!modId || !targetDir) throw new Error("Укажите подготовленный .zip мод и папку игры.");
      const res = await window.DSB.apiJson("/api/mods/install", "POST", {
        mod_id: modId,
        target_dir: targetDir,
      });
      window.DSB.showAlert(`Мод ${res.mod_id} установлен (новых: ${res.created_files.length}, бэкап: ${res.backed_up_files.length}).`);
      await loadModHub();
    }));

    $("guide-serial-input").addEventListener("input", () => {
      window.DSB.setText($("guide-serial-result"), decodeDualSenseSerial($("guide-serial-input").value));
    });
  }

  window.addEventListener("DOMContentLoaded", async () => {
    wireExtendedPanels();
    try {
      await Promise.all([loadProfilesAndGames(), loadModHub(), loadBuyersGuide()]);
    } catch (err) {
      window.DSB.showAlert(`Ошибка загрузки панелей: ${err.message}`, "error");
    }
  });
})();
