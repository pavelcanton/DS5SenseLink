/* DS5SenseLink v0.8.0 — Dynamic GitHub Catalog Sync & Custom Games/Mods UI (CSP-safe) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const DEFAULT_PROFILE_OPTIONS = [
    ["default", "Сбалансированный (по умолчанию)"],
    ["fps_shooter", "Шутер (тактическая винтовка)"],
    ["racing_sim", "Гонки (тормоз и ABS)"],
    ["bow_adventure", "Лук и приключения"],
    ["cyberpunk_2077", "Cyberpunk 2077 (автопрофиль)"],
    ["spiderman_pc", "Marvel's Spider-Man (автопрофиль)"],
    ["tlou_stealth", "The Last of Us / Стелс-экшен"],
    ["rdr2_western", "RDR2 (револьвер и лук)"],
    ["gta_action", "GTA V / GTA VI (экшен и вождение)"],
    ["survival_horror", "Хоррор (SH2 / Alan Wake 2 / Dead Space)"],
    ["action_rpg", "Экшен-RPG (GoW / Ведьмак / FFXVI)"],
    ["melee_souls", "Souls и тяжёлый ближний бой"],
  ];

  let catalogOpInFlight = false;

  async function askConfirm(title, body, okLabel = "Подтвердить", danger = true) {
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.confirmDialog === "function") {
      return window.DSB_WIDGETS.confirmDialog({ title, body, okLabel, danger });
    }
    if (window.DSB && typeof window.DSB.showAlert === "function") {
      window.DSB.showAlert("Окно подтверждения недоступно — действие отменено для безопасности.", "error");
    }
    return false;
  }

  function setCatalogSyncBusy(busy) {
    catalogOpInFlight = Boolean(busy);
    ["btn-catalog-sync-games", "btn-catalog-sync-mods", "btn-catalog-reset-mods"].forEach((id) => {
      const btn = $(id);
      if (btn) btn.disabled = catalogOpInFlight;
    });
  }

  function deriveModPageUrl(tier, repo, apiUrl, explicitPageUrl) {
    const manual = String(explicitPageUrl || "").trim();
    if (manual) return manual;
    const cleanRepo = String(repo || "").trim().replace(/^\/+|\/+$/g, "");
    if (tier === "github_release") {
      if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(cleanRepo)) {
        return `https://github.com/${cleanRepo}/releases`;
      }
      const m = String(apiUrl || "").match(/^https:\/\/api\.github\.com\/repos\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)/i);
      if (m) return `https://github.com/${m[1]}/releases`;
      throw new Error("Не удалось вывести страницу GitHub: укажите «Страница мода (HTTPS)» или repo вида owner/repo.");
    }
    if (tier === "nexusmods") {
      const nm = cleanRepo.match(/^(?:nexusmods:|nexus\/)([A-Za-z0-9_-]+)\/(\d+)$/i);
      if (nm) return `https://www.nexusmods.com/${nm[1]}/mods/${nm[2]}`;
      const apiMatch = String(apiUrl || "").trim().match(
        /^https:\/\/api\.nexusmods\.com\/v1\/games\/([A-Za-z0-9_-]+)\/mods\/(\d+)\/files\.json(?:[?#].*)?$/i
      );
      if (apiMatch) return `https://www.nexusmods.com/${apiMatch[1]}/mods/${apiMatch[2]}`;
      if (/^https:\/\/(?:www\.)?nexusmods\.com\//i.test(String(apiUrl || ""))) return String(apiUrl).trim();
      throw new Error("Укажите HTTPS-страницу NexusMods или API URL вида https://api.nexusmods.com/v1/games/<game>/mods/<id>/files.json.");
    }
    throw new Error("Укажите HTTPS-ссылку в поле «Страница мода».");
  }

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

  function makeField(labelText, inputEl, wide = false) {
    return el("label", wide ? { className: "field-wide" } : {}, [
      document.createTextNode(labelText),
      inputEl,
    ]);
  }

  function makeSelect(id, options) {
    const sel = el("select", { id });
    options.forEach(([val, text]) => sel.append(el("option", { value: val, textContent: text })));
    return sel;
  }

  function syncCustomGameProfileSelect(profiles) {
    const sel = $("cg-profile");
    if (!sel) return;
    const items = Array.isArray(profiles) && profiles.length
      ? profiles.map((p) => [p.id, `${window.DSB_RU && window.DSB_RU.formatProfileName ? window.DSB_RU.formatProfileName(p) : p.name} (${p.id})`])
      : DEFAULT_PROFILE_OPTIONS;
    const prev = sel.value;
    sel.replaceChildren();
    items.forEach(([val, text]) => sel.append(el("option", { value: val, textContent: text })));
    if (prev && items.some(([val]) => val === prev)) sel.value = prev;
  }

  function formatSyncTimestamp(ts) {
    if (!ts) return "встроенная";
    const dt = new Date(Number(ts) * 1000);
    if (Number.isNaN(dt.getTime())) return "синхр.";
    return dt.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
  }

  function renderCatalogStatus(status) {
    if (!status) return;
    const gBadge = $("catalog-sync-badge");
    const resetBtn = $("btn-catalog-reset-mods");
    const userNote = status.games_user || status.mods_user
      ? ` · +${status.games_user || 0} игр / +${status.mods_user || 0} модов`
      : "";
    if (status.has_synced_overlay) {
      window.DSB.setText(gBadge, `GitHub: ${formatSyncTimestamp(status.last_sync_ts)}${userNote}`);
      window.DSB.setClass(gBadge, "badge badge-ok");
    } else {
      window.DSB.setText(gBadge, `База: встроенная${userNote}`);
      window.DSB.setClass(gBadge, "badge badge-info");
    }
    if (resetBtn) resetBtn.classList.toggle("hidden", !status.has_synced_overlay);
  }

  async function refreshAllCatalogViews() {
    const tasks = [];
    if (typeof window.DSB.reloadProfilesAndGames === "function") tasks.push(window.DSB.reloadProfilesAndGames(true));
    if (typeof window.DSB.reloadModHub === "function") tasks.push(window.DSB.reloadModHub(true));
    if (typeof window.DSB.reloadBuyersGuide === "function") tasks.push(window.DSB.reloadBuyersGuide());
    await Promise.allSettled(tasks);
    window.dispatchEvent(new CustomEvent("dsb:mods-updated", { detail: { source: "pro" } }));
  }

  function buildCustomGameDrawer() {
    const host = $("custom-game-drawer");
    if (!host) return;
    const grid = el("div", { className: "form-grid" }, [
      makeField("Название игры", el("input", { id: "cg-title", type: "text", placeholder: "напр. Silent Hill f" })),
      makeField("EXE-файлы (через запятую)", el("input", { id: "cg-exe", type: "text", placeholder: "Game.exe, Game-Win64.exe" })),
      makeField("Режим моста", makeSelect("cg-mode", [
        ["profile", "Автопрофиль"],
        ["native_usb_yield", "Родной DualSense (USB)"],
        ["direct_hid_mod_yield", "Прямой HID-мод"],
        ["dsx_udp", "DSX UDP 6969"],
        ["telemetry", "Телеметрия гонок"],
        ["dsu", "Гироскоп DSU (эмуляторы)"],
      ])),
      makeField("Профиль триггеров", makeSelect("cg-profile", DEFAULT_PROFILE_OPTIONS)),
      makeField("Примечание (опц.)", el("input", { id: "cg-notes", type: "text", placeholder: "напр. Родные курки по USB-C" }), true),
    ]);
    const pickBtn = el("button", { id: "btn-pick-running-exe", type: "button", className: "btn btn-secondary btn-xs", textContent: "🎯 Выбрать из запущенных" });
    const candBox = el("div", { id: "cg-running-candidates", className: "btn-row wrap mt-sm hidden" });
    const saveBtn = el("button", { id: "btn-add-user-game", type: "button", className: "btn btn-primary", textContent: "Сохранить свою игру" });
    const details = el("details", { className: "add-drawer mb-1" }, [
      el("summary", { textContent: "+ Добавить свою игру (.exe)" }),
      el("div", { className: "drawer-body" }, [grid, el("div", { className: "btn-row wrap" }, [saveBtn, pickBtn]), candBox]),
    ]);
    host.replaceChildren(details);
    if (window.DSB && Array.isArray(window.DSB.profiles) && window.DSB.profiles.length) {
      syncCustomGameProfileSelect(window.DSB.profiles);
    }

    pickBtn.addEventListener("click", window.DSB.safeButtonAction(pickBtn, async () => {
      const res = await window.DSB.apiJson("/api/games/running-candidates");
      const list = (res && res.candidates) || [];
      candBox.replaceChildren();
      candBox.classList.remove("hidden");
      if (!list.length) {
        candBox.append(el("span", { className: "hint", textContent: "Подходящих запущенных игровых процессов не обнаружено." }));
        return;
      }
      list.slice(0, 12).forEach((c) => {
        const exe = String(c.exe_name || "").trim();
        if (!exe) return;
        const label = c.title_hint && c.title_hint !== exe ? `${c.title_hint} (${exe})` : exe;
        const chip = el("button", { type: "button", className: "btn btn-ghost btn-xs", textContent: label });
        chip.addEventListener("click", () => {
          $("cg-exe").value = exe;
          if (!$("cg-title").value.trim()) $("cg-title").value = c.title_hint || exe.replace(/\.exe$/i, "");
          candBox.classList.add("hidden");
        });
        candBox.append(chip);
      });
    }));

    saveBtn.addEventListener("click", window.DSB.safeButtonAction(saveBtn, async () => {
      const title = $("cg-title").value.trim();
      const exeNames = $("cg-exe").value.split(",").map((s) => s.trim()).filter(Boolean);
      if (!title || !exeNames.length) throw new Error("Укажите название игры и хотя бы один .exe файл.");
      const mode = $("cg-mode").value;
      const res = await window.DSB.apiJson("/api/catalog/games", "POST", {
        title,
        exe_names: exeNames,
        passthrough_mode: mode,
        profile_id: $("cg-profile").value,
        native_dualsense_usb: mode === "native_usb_yield",
        notes: $("cg-notes").value.trim(),
      });
      $("cg-title").value = "";
      $("cg-exe").value = "";
      $("cg-notes").value = "";
      details.open = false;
      renderCatalogStatus(res.status);
      await refreshAllCatalogViews();
      window.DSB.showAlert(`Игра «${res.game.title}» добавлена и сразу активна для авто-детекта.`);
    }));
  }

  function buildCustomModDrawer() {
    const host = $("custom-mod-drawer");
    if (!host) return;
    const grid = el("div", { className: "form-grid" }, [
      makeField("Название мода", el("input", { id: "cm-name", type: "text", placeholder: "Мой мод DualSense" })),
      makeField("Источник (HTTPS allowlist)", makeSelect("cm-tier", [
        ["github_release", "Уровень 1: GitHub Releases"],
        ["nexusmods", "Уровень 2: NexusMods"],
      ])),
      makeField("Репозиторий / идентификатор", el("input", { id: "cm-repo", type: "text", placeholder: "owner/repo или nexus:game/id" })),
      makeField("Версия", el("input", { id: "cm-ver", type: "text", value: "v1.0.0" })),
      makeField("Режим моста", makeSelect("cm-mode", [
        ["dsx_udp", "DSX UDP 6969"],
        ["direct_hid_yield", "Прямой HID-мод"],
        ["telemetry_companion", "Телеметрия гонок"],
        ["hardware_dongle", "Адаптер DS5Dongle (.uf2)"],
        ["mod_loader", "Загрузчик модов"],
        ["game_asset", "Иконки / ассеты игры"],
        ["companion", "Сопутствующий инструмент"],
      ])),
      makeField("Тип файла", makeSelect("cm-asset", [
        ["zip", ".zip архив"],
        ["uf2", ".uf2 прошивка"],
        ["rar", ".rar (ручная распаковка)"],
        ["exe", ".exe (без автозапуска)"],
      ])),
      makeField("Ссылка релиза / API (HTTPS)", el("input", { id: "cm-api-url", type: "url", placeholder: "https://api.github.com/repos/owner/repo/releases/latest" }), true),
      makeField("Страница мода (HTTPS)", el("input", { id: "cm-page-url", type: "url", placeholder: "https://github.com/owner/repo/releases или nexusmods.com" }), true),
      makeField("ID игр (через запятую, опц.)", el("input", { id: "cm-games", type: "text", placeholder: "cyberpunk_2077, rdr2" })),
      makeField("SHA-256 (опц., 64 hex)", el("input", { id: "cm-sha", type: "text", placeholder: "Пусто = авто-проверка" })),
      makeField("Примечание (опц.)", el("input", { id: "cm-notes", type: "text", placeholder: "Кратко об установке" })),
    ]);
    const saveBtn = el("button", { id: "btn-add-user-mod", type: "button", className: "btn btn-primary", textContent: "Сохранить свой мод" });
    const details = el("details", { className: "add-drawer mb-1" }, [
      el("summary", { textContent: "+ Добавить свой мод (GitHub / NexusMods)" }),
      el("div", { className: "drawer-body" }, [grid, el("div", { className: "btn-row" }, [saveBtn])]),
    ]);
    host.replaceChildren(details);

    saveBtn.addEventListener("click", window.DSB.safeButtonAction(saveBtn, async () => {
      const name = $("cm-name").value.trim();
      const repo = $("cm-repo").value.trim();
      const tier = $("cm-tier").value;
      const apiUrl = $("cm-api-url").value.trim();
      if (!name || !repo || !apiUrl) throw new Error("Укажите название мода, репозиторий и HTTPS Release/API URL.");
      const pageUrl = deriveModPageUrl(tier, repo, apiUrl, $("cm-page-url").value);
      const assetType = $("cm-asset").value;
      const sha = $("cm-sha").value.trim() || null;
      const gamesVal = ($("cm-games") && $("cm-games").value) || "";
      const games = gamesVal.split(",").map((s) => s.trim()).filter(Boolean);
      const res = await window.DSB.apiJson("/api/catalog/mods", "POST", {
        name,
        tier,
        category: "Custom Mod",
        repo,
        games,
        version: $("cm-ver").value.trim() || "v1.0.0",
        license: "Custom",
        stars: 0,
        trust: tier === "nexusmods" ? "nexus_compliant" : "community",
        bridge_mode: $("cm-mode").value,
        asset_type: assetType,
        release_api_url: apiUrl,
        page_url: pageUrl,
        pinned_sha256: sha,
        requires_manual_exec: assetType === "exe" || assetType === "uf2" || assetType === "rar",
        notes: $("cm-notes").value.trim(),
      });
      ["cm-name", "cm-repo", "cm-api-url", "cm-page-url", "cm-games", "cm-sha", "cm-notes"].forEach((id) => {
        if ($(id)) $(id).value = "";
      });
      details.open = false;
      renderCatalogStatus(res.status);
      await refreshAllCatalogViews();
      window.DSB.showAlert(`Мод «${res.mod.name}» добавлен в Mod Hub.`);
    }));
  }

  function wireCatalogSyncButtons() {
    const runSync = (btn) => window.DSB.safeButtonAction(btn, async () => {
      if (catalogOpInFlight) return;
      setCatalogSyncBusy(true);
      try {
        const status = await window.DSB.apiJson("/api/catalog/sync", "POST", {});
        renderCatalogStatus(status);
        await refreshAllCatalogViews();
        if (status.discarded_by_reset || status.persisted === false) {
          window.DSB.showAlert("Синхронизация отменена параллельным сбросом кэша — локальные файлы не перезаписаны.", "warn");
        } else if (status.skipped_stale) {
          window.DSB.showAlert("Встроенный каталог уже новее версии с GitHub — обновление пропущено.", "info");
        } else {
          window.DSB.showAlert(`Каталоги обновлены с GitHub: ${status.games_total} игр, ${status.mods_total} модов.`);
        }
      } finally {
        setCatalogSyncBusy(false);
      }
    });
    const syncGamesBtn = $("btn-catalog-sync-games");
    if (syncGamesBtn) syncGamesBtn.addEventListener("click", runSync(syncGamesBtn));
    const syncModsBtn = $("btn-catalog-sync-mods");
    if (syncModsBtn) syncModsBtn.addEventListener("click", runSync(syncModsBtn));
    const resetBtn = $("btn-catalog-reset-mods");
    if (resetBtn) {
      resetBtn.addEventListener("click", window.DSB.safeButtonAction(resetBtn, async () => {
        if (catalogOpInFlight) return;
        const ok = await askConfirm(
          "Сбросить синхронизированный каталог?",
          "Локальный кэш обновлений GitHub будет очищен и восстановлена встроенная база. Ваши пользовательские игры и моды сохранятся.",
          "Сбросить кэш",
          true,
        );
        if (!ok) return;
        setCatalogSyncBusy(true);
        try {
          const status = await window.DSB.apiJson("/api/catalog/reset", "POST", {});
          renderCatalogStatus(status);
          await refreshAllCatalogViews();
          window.DSB.showAlert("Синхронизированный кэш сброшен; пользовательские игры и моды сохранены.");
        } finally {
          setCatalogSyncBusy(false);
        }
      }));
    }
  }

  async function deleteUserGame(gameId) {
    const ok = await askConfirm("Удалить пользовательскую игру?", `Игра «${gameId}» будет удалена из пользовательского каталога.`, "Удалить", true);
    if (!ok) return;
    const status = await window.DSB.apiJson(`/api/catalog/games/${encodeURIComponent(gameId)}`, "DELETE");
    renderCatalogStatus(status);
    await refreshAllCatalogViews();
    window.DSB.showAlert(`Пользовательская игра «${gameId}» удалена.`);
  }

  async function deleteUserMod(modId) {
    const ok = await askConfirm("Удалить пользовательский мод?", `Мод «${modId}» будет удалён из пользовательского каталога.`, "Удалить", true);
    if (!ok) return;
    const status = await window.DSB.apiJson(`/api/catalog/mods/${encodeURIComponent(modId)}`, "DELETE");
    renderCatalogStatus(status);
    await refreshAllCatalogViews();
    window.DSB.showAlert(`Пользовательский мод «${modId}» удалён.`);
  }

  window.addEventListener("dsb:profiles-loaded", (evt) => {
    const data = evt.detail || {};
    syncCustomGameProfileSelect(data.profiles || window.DSB.profiles || []);
  });

  window.DSB_CATALOG = { deriveModPageUrl };

  window.addEventListener("DOMContentLoaded", () => {
    window.DSB.renderCatalogStatus = renderCatalogStatus;
    window.DSB.deleteUserGame = deleteUserGame;
    window.DSB.deleteUserMod = deleteUserMod;
    buildCustomGameDrawer();
    buildCustomModDrawer();
    wireCatalogSyncButtons();
  });
})();
