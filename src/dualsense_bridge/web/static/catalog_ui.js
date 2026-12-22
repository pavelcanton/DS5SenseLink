/* DS5SenseLink v0.8.4 — Dynamic GitHub Catalog Sync, Custom Games/Mods & Desktop Prefs UI (CSP-safe) */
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
      const nm = cleanRepo.match(/^(?:nexusmods:|nexus[:/])([A-Za-z0-9_-]+)\/(\d+)$/i);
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
    const pickBtn = el("button", {
      id: "btn-pick-running-exe", type: "button", className: "btn btn-secondary btn-xs",
      "aria-expanded": "false", "aria-controls": "cg-running-candidates", textContent: "🎯 Выбрать из запущенных",
    });
    const candBox = el("div", { id: "cg-running-candidates", className: "running-cand-box mt-sm hidden" });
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
      pickBtn.setAttribute("aria-expanded", "true");
      if (!list.length) {
        candBox.append(el("span", { className: "hint", textContent: "Подходящих запущенных игровых процессов не обнаружено." }));
        return;
      }
      const filterInp = el("input", { type: "search", className: "running-cand-filter", placeholder: "Поиск по .exe или названию…", "aria-label": "Поиск запущенного процесса" });
      const chipList = el("div", { className: "btn-row wrap running-cand-list" });
      const renderChips = (q) => {
        chipList.replaceChildren();
        const needle = String(q || "").trim().toLowerCase();
        const hits = needle ? list.filter((c) => String(c.exe_name || "").toLowerCase().includes(needle) || String(c.title_hint || "").toLowerCase().includes(needle)) : list;
        if (!hits.length) {
          chipList.append(el("span", { className: "hint", textContent: "Совпадений не найдено." }));
          return;
        }
        hits.forEach((c) => {
          const exe = String(c.exe_name || "").trim();
          if (!exe) return;
          const label = c.title_hint && c.title_hint !== exe ? `${c.title_hint} (${exe})` : exe;
          const chip = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: label });
          chip.addEventListener("click", () => {
            const exeInp = $("cg-exe");
            exeInp.value = exe;
            if (!$("cg-title").value.trim()) $("cg-title").value = c.title_hint || exe.replace(/\.exe$/i, "");
            candBox.classList.add("hidden");
            pickBtn.setAttribute("aria-expanded", "false");
            if (typeof exeInp.focus === "function") exeInp.focus();
          });
          chipList.append(chip);
        });
      };
      filterInp.addEventListener("input", () => renderChips(filterInp.value));
      renderChips("");
      candBox.append(filterInp, chipList);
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
      if (catalogOpInFlight) return false;
      setCatalogSyncBusy(true);
      try {
        const status = await window.DSB.apiJson("/api/catalog/sync", "POST", {});
        renderCatalogStatus(status);
        await refreshAllCatalogViews();
        if (status.discarded_by_reset || status.persisted === false) {
          window.DSB.showAlert("Синхронизация отменена параллельным сбросом кэша — локальные файлы не перезаписаны.", "warn");
          return false;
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
        if (catalogOpInFlight) return false;
        const ok = await askConfirm(
          "Сбросить синхронизированный каталог?",
          "Локальный кэш обновлений GitHub будет очищен и восстановлена встроенная база. Ваши пользовательские игры и моды сохранятся.",
          "Сбросить кэш",
          true,
        );
        if (!ok) return false;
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
    if (!ok) return false;
    const status = await window.DSB.apiJson(`/api/catalog/games/${encodeURIComponent(gameId)}`, "DELETE");
    renderCatalogStatus(status);
    await refreshAllCatalogViews();
    window.DSB.showAlert(`Пользовательская игра «${gameId}» удалена.`);
  }

  async function deleteUserMod(modId) {
    const ok = await askConfirm("Удалить пользовательский мод?", `Мод «${modId}» будет удалён из пользовательского каталога.`, "Удалить", true);
    if (!ok) return false;
    const status = await window.DSB.apiJson(`/api/catalog/mods/${encodeURIComponent(modId)}`, "DELETE");
    renderCatalogStatus(status);
    await refreshAllCatalogViews();
    window.DSB.showAlert(`Пользовательский мод «${modId}» удалён.`);
  }

  window.addEventListener("dsb:profiles-loaded", (evt) => {
    const data = evt.detail || {};
    syncCustomGameProfileSelect(data.profiles || window.DSB.profiles || []);
  });

  const HK_STATUS_MAP = {
    registered: ["Активен", "badge-ok"],
    conflict: ["Конфликт", "badge-error"],
    disabled: ["Откл", "badge-info"],
  };
  let desktopDefaults = {
    ui_open_mode: "app_window",
    global_hotkeys_enabled: false,
    global_hotkey_bindings: { pause: "Ctrl+Alt+F9", cycle_preset: "Ctrl+Alt+F10", toggle_haptics: "Ctrl+Alt+F11" },
  };
  const FORBIDDEN_CTRL_ONLY = new Set(["C", "V", "X", "A", "Z", "W", "Q"]);
  function captureHotkeyCombo(evt) {
    if (!evt || (!evt.ctrlKey && !evt.altKey)) return null;
    const rawKey = String(evt.key || ""), rawCode = String(evt.code || "");
    if (!rawKey || ["Control", "Alt", "Shift", "Meta", "Tab", "Escape"].includes(rawKey)) return null;
    let keyName = null;
    if (/^F([1-9]|1[0-2])$/i.test(rawKey)) keyName = rawKey.toUpperCase();
    else if (/^Key([A-Z])$/.test(rawCode)) keyName = rawCode.slice(3);
    else if (/^Digit([0-9])$/.test(rawCode)) keyName = rawCode.slice(5);
    else if (/^[A-Za-z0-9]$/.test(rawKey)) keyName = rawKey.toUpperCase();
    else if (["Pause", "Insert", "Home", "End", "PageUp", "PageDown"].includes(rawKey)) keyName = rawKey;
    if (!keyName) return null;
    const mods = [];
    if (evt.ctrlKey) mods.push("Ctrl");
    if (evt.altKey) mods.push("Alt");
    if (evt.shiftKey) mods.push("Shift");
    if (mods.length === 1 && mods[0] === "Alt" && (keyName === "F4" || /^[1-9]$/.test(keyName))) return null;
    if (mods.length === 1 && mods[0] === "Ctrl" && FORBIDDEN_CTRL_ONLY.has(keyName)) return null;
    return [...mods, keyName].join("+");
  }
  function renderDesktopPrefsState(data) {
    if (!data || typeof data !== "object") return;
    if (data.defaults && typeof data.defaults === "object") desktopDefaults = data.defaults;
    const prefs = data.desktop_prefs || {}, b = prefs.global_hotkey_bindings || {}, st = data.hotkey_status || {};
    const modeSel = $("dp-open-mode"), hkChk = $("dp-hotkeys-enabled");
    if (modeSel && prefs.ui_open_mode) modeSel.value = String(prefs.ui_open_mode);
    if (hkChk) hkChk.checked = Boolean(prefs.global_hotkeys_enabled);
    const map = [["pause", "dp-hk-pause", "dp-hk-st-pause"], ["cycle_preset", "dp-hk-cycle", "dp-hk-st-cycle"], ["toggle_haptics", "dp-hk-haptics", "dp-hk-st-haptics"]];
    map.forEach(([act, inpId, stId]) => {
      const inp = $(inpId), badge = $(stId);
      if (inp && typeof b[act] === "string") inp.value = b[act];
      if (badge) {
        const [lbl, cls] = HK_STATUS_MAP[String(st[act] || "disabled")] || HK_STATUS_MAP.disabled;
        badge.textContent = lbl;
        badge.className = `badge ${cls}`;
      }
    });
    const trayBadge = $("dp-tray-badge");
    if (trayBadge) {
      trayBadge.textContent = data.tray_active ? "Трей: активен" : "Трей: не запущен";
      trayBadge.className = data.tray_active ? "badge badge-ok" : "badge badge-info";
    }
    const hintEl = $("dp-chromium-note");
    if (hintEl) {
      hintEl.textContent = data.chromium_available
        ? "Edge / Chrome найден — режим отдельного окна доступен."
        : "Edge / Chrome не найден — будет использована вкладка браузера по умолчанию.";
    }
  }
  async function loadDesktopPrefs() {
    if (!window.DSB || typeof window.DSB.apiJson !== "function") return;
    try { renderDesktopPrefsState(await window.DSB.apiJson("/api/desktop-prefs")); }
    catch (_err) { /* ignore on offline bootstrap */ }
  }
  function buildDesktopPrefsCard() {
    const host = $("tab-overview");
    if (!host || $("desktop-prefs-card")) return;
    const modeSel = makeSelect("dp-open-mode", [
      ["app_window", "Отдельное окно приложения (Edge/Chrome --app)"],
      ["browser", "Обычная вкладка браузера"],
    ]);
    const hkChk = el("input", { id: "dp-hotkeys-enabled", type: "checkbox" });
    hkChk.checked = false;
    const wrapHkRow = (inp, badge, label) => {
      inp.addEventListener("keydown", (evt) => {
        const combo = captureHotkeyCombo(evt);
        if (combo) { evt.preventDefault(); inp.value = combo; }
      });
      return el("label", {}, [
        el("span", { className: "label-head" }, [el("span", { textContent: label }), badge]),
        inp,
      ]);
    };
    const inpPause = el("input", { id: "dp-hk-pause", type: "text", maxlength: "32", value: "Ctrl+Alt+F9", placeholder: "Ctrl+Alt+F9" });
    const inpCycle = el("input", { id: "dp-hk-cycle", type: "text", maxlength: "32", value: "Ctrl+Alt+F10", placeholder: "Ctrl+Alt+F10" });
    const inpHap = el("input", { id: "dp-hk-haptics", type: "text", maxlength: "32", value: "Ctrl+Alt+F11", placeholder: "Ctrl+Alt+F11" });
    inpPause.value = "Ctrl+Alt+F9"; inpCycle.value = "Ctrl+Alt+F10"; inpHap.value = "Ctrl+Alt+F11";
    const stPause = el("span", { id: "dp-hk-st-pause", className: "badge badge-info", textContent: "Откл" });
    const stCycle = el("span", { id: "dp-hk-st-cycle", className: "badge badge-info", textContent: "Откл" });
    const stHap = el("span", { id: "dp-hk-st-haptics", className: "badge badge-info", textContent: "Откл" });
    const btnSave = el("button", { id: "btn-dp-save", type: "button", className: "btn btn-primary btn-xs", textContent: "Сохранить настройки окна и хоткеев" });
    const btnReset = el("button", { id: "btn-dp-reset", type: "button", className: "btn btn-secondary btn-xs", textContent: "Сбросить по умолчанию" });
    const card = el("article", { id: "desktop-prefs-card", className: "card mt-sm" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "Окно приложения и горячие клавиши" }),
        el("span", { id: "dp-tray-badge", className: "badge badge-info", textContent: "Трей: не запущен" }),
      ]),
      el("p", { className: "hint", textContent: "Глобальные хоткеи Win32 RegisterHotKey выключены по умолчанию (0 хуков клавиатуры, безопасно для античитов). Кликните поле и нажмите Ctrl/Alt + клавишу." }),
      el("div", { className: "form-grid mt-sm" }, [
        makeField("Режим открытия интерфейса", modeSel, true),
        el("label", { className: "checkbox-row field-wide" }, [hkChk, document.createTextNode(" Включить глобальные хоткеи в играх (Win32 RegisterHotKey, опц.)")]),
        wrapHkRow(inpPause, stPause, "Пауза / продолжить мост"),
        wrapHkRow(inpCycle, stCycle, "Переключить пресет (Авто→Шутер→…)"),
        wrapHkRow(inpHap, stHap, "Вкл/выкл Audio-to-Haptics"),
      ]),
      el("p", { id: "dp-chromium-note", className: "hint mt-sm", textContent: "Проверка наличия Edge / Chrome…" }),
      el("p", { className: "hint", textContent: "В окне интерфейса: Shift+Esc / Alt+0 — экстренный стоп (0x05) · Alt+1..9 — вкладки Pro · ? — справка." }),
      el("div", { className: "btn-row mt-sm" }, [btnSave, btnReset]),
    ]);
    host.append(card);
    btnSave.addEventListener("click", window.DSB.safeButtonAction(btnSave, async () => {
      const payload = {
        ui_open_mode: modeSel.value,
        global_hotkeys_enabled: Boolean(hkChk.checked),
        global_hotkey_bindings: {
          pause: String($("dp-hk-pause").value || "").trim(),
          cycle_preset: String($("dp-hk-cycle").value || "").trim(),
          toggle_haptics: String($("dp-hk-haptics").value || "").trim(),
        },
      };
      renderDesktopPrefsState(await window.DSB.apiJson("/api/desktop-prefs", "POST", payload));
      window.DSB.showAlert("Настройки окна приложения и горячих клавиш сохранены.");
    }));
    btnReset.addEventListener("click", window.DSB.safeButtonAction(btnReset, async () => {
      const ok = await askConfirm(
        "Сбросить настройки окна и хоткеев?",
        "Режим открытия окна и глобальные хоткеи (Ctrl+Alt+F9, Ctrl+Alt+F10, Ctrl+Alt+F11) будут сброшены по умолчанию.",
        "Сбросить",
        true,
      );
      if (!ok) return false;
      const payload = {
        ui_open_mode: desktopDefaults.ui_open_mode || "app_window",
        global_hotkeys_enabled: Boolean(desktopDefaults.global_hotkeys_enabled),
        global_hotkey_bindings: { ...(desktopDefaults.global_hotkey_bindings || {}) },
      };
      renderDesktopPrefsState(await window.DSB.apiJson("/api/desktop-prefs", "POST", payload));
      window.DSB.showAlert("Настройки окна и хоткеев сброшены по умолчанию.");
    }));
    loadDesktopPrefs();
  }

  window.DSB_CATALOG = { deriveModPageUrl, loadDesktopPrefs };

  window.addEventListener("DOMContentLoaded", () => {
    window.DSB.renderCatalogStatus = renderCatalogStatus;
    window.DSB.deleteUserGame = deleteUserGame;
    window.DSB.deleteUserMod = deleteUserMod;
    buildCustomGameDrawer();
    buildCustomModDrawer();
    buildDesktopPrefsCard();
    wireCatalogSyncButtons();
  });
})();
