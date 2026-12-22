/* DS5SenseLink v0.8.4 — Simple Mode Smart Game & Mod Hub, Visible Dependencies & Tailored Profiles (Strict CSP) */
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const LAUNCHERS = { steam: "Steam", epic: "Epic Games", xbox: "Xbox / Game Pass", gog: "GOG Galaxy",
    ubisoft: "Ubisoft Connect", ea: "EA App", heroic: "Heroic", battlenet: "Battle.net", custom: "Своя папка", manual: "Вручную",
  };
  const PRESETS = { auto: "Авто", fps: "Шутер", race: "Гонки", story: "Сюжет", eco: "Эко" };
  const PROFILE_META = {
    rdr2_western: ["Вестерн (RDR2)", "Авто · Вестерн (RDR2)", "Включён авто-профиль «Вестерн (RDR2)» — револьверы, лук и лассо подстраиваются сами."],
    survival_horror: ["Хоррор", "Авто · Хоррор", ""], bow_adventure: ["Лук и приключения", "Авто · Лук и приключения", ""],
    tlou_stealth: ["Стелс и экшен", "Авто · Стелс и экшен", ""], melee_souls: ["Ближний бой", "Авто · Ближний бой", ""],
    action_rpg: ["Экшен / RPG", "Авто · Экшен / RPG", ""], };
  const LEARN_CHOICES = [["fps", "🔫 Шутер"], ["race", "🏎️ Гонки"], ["story", "🎬 Сюжет"], ["native_usb", "🎮 Родной DualSense (USB)"], ["ignore", "✕ Не игра"]];
  const MODE_META = {
    native_usb_yield: ["Родной DualSense (USB)", "badge badge-ok", "У игры есть своя поддержка DualSense по USB: при запуске мост сам уступит ей геймпад (авто-уступка), чтобы не было конфликтов"],
    dsu: ["Эмулятор (гироскоп + курки)", "badge badge-accent", "Передаёт в эмулятор движения гироскопа и сопротивление курков"],
    default: ["Через наш мост", "badge badge-accent", "DS5SenseLink сам подстраивает курки и вибрацию под эту игру"], };
  const isLoaderMod = (m) => Boolean(m && (m.role === "loader_dependency"
    || m.bridge_mode === "mod_loader"
    || String(m.category || "").trim().toLowerCase() === "mod loader"
  ));
  const st = { mounted: false, games: [], scanDirs: [], health: new Map(), updates: new Map(),
    rollbackFailures: new Map(), allMods: [], catalogNexusMods: [], filter: "", facet: "all", openDrawers: new Set(), unknown: null, offer: null,
    refreshGen: 0, refreshInFlight: 0, uploadInFlight: false, filterAnnounceTimer: null,
  };
  const errMsg = (err) => (window.DSB_RU && typeof window.DSB_RU.translateError === "function" ? window.DSB_RU.translateError(err) : ((err && err.message) || String(err)));
  const isStoryMod = (m) => Boolean(m && (m.story_only || m.anti_cheat_warning || m.bridge_mode === "direct_hid_yield" || m.bridge_mode === "dsx_udp" || isLoaderMod(m)));
  const emitModsUpdated = () => { window.dispatchEvent(new CustomEvent("dsb:mods-updated", { detail: { source: "easy" } })); };
  const api = () => window.DSB_API || window.DSB;
  const notify = (msg, kind = "info", opts = null) => { const a = api(); if (a && typeof a.showAlert === "function") a.showAlert(msg, kind, opts); };
  const safeBtn = (btn, fn) => {
    const fnWrap = (window.DSB_API && typeof window.DSB_API.safeButtonAction === "function" && window.DSB_API.safeButtonAction)
      || (window.DSB && typeof window.DSB.safeButtonAction === "function" && window.DSB.safeButtonAction);
    return fnWrap ? fnWrap(btn, fn) : async (ev) => { try { await fn(ev); } catch (err) { notify(errMsg(err), "error"); } };
  };
  function restoreListFocus(containerId, prevIdx, fallbackId) {
    const box = $(containerId);
    if (box) {
      const items = Array.from(box.querySelectorAll(".list-item"));
      const tgtItem = items[Math.min(prevIdx, items.length - 1)];
      const btn = tgtItem && tgtItem.querySelector("button:not(:disabled), a[href]");
      if (btn && typeof btn.focus === "function") { btn.focus(); return; }
    }
    const fb = $(fallbackId); if (fb && typeof fb.focus === "function") fb.focus();
  }
  const confirmDialogSafe = (opts) => {
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.confirmDialog === "function") { return window.DSB_WIDGETS.confirmDialog(opts); }
    notify("Окно подтверждения недоступно — действие отменено для безопасности.", "error"); return Promise.resolve(false);
  };
  const safeSteamValidateUri = (id) => (/^\d{1,10}$/.test(String(id ?? "").trim()) ? `steam://validate/${String(id).trim()}` : null);
  const isSafeHttps = (u) => { try { return typeof u === "string" && new URL(u.trim()).protocol === "https:"; } catch (_e) { return false; } };
  const safeSteamUri = (id) => (/^\d{1,10}$/.test(String(id ?? "").trim()) ? `steam://nav/games/details/${String(id).trim()}` : null);
  function isNexusModLink(mod) {
    const tier = String((mod && mod.tier) || ""), cat = String((mod && mod.catalog_tier) || "");
    if (tier === "tier2_nexus" || cat === "nexusmods") return true;
    return /^https:\/\/(?:www\.)?nexusmods\.com\//i.test(String((mod && mod.page_url) || ""));
  }
  function formatVersionBadge(raw) {
    const v = String(raw || "").trim(), low = v.toLowerCase(); if (!v) return "v1.0";
    if (low === "latest") return "Актуальная"; if (low === "nexusmods") return "NexusMods";
    return /^\d/.test(v) ? `v${v}` : /^[vV]\d/.test(v) ? `v${v.slice(1)}` : v;
  }
  function el(tag, props = {}, kids = []) {
    const n = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") n.className = v; else if (k === "textContent") n.textContent = v;
      else if (k === "checked" || k === "disabled" || k === "hidden") n[k] = Boolean(v); else if (k === "value") n.value = String(v);
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") n.setAttribute(k, String(v));
    }); kids.forEach((c) => { if (c !== null && c !== undefined) n.append(c); });
    return n;
  }
  async function copyText(text, label) {
    try { if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") { await navigator.clipboard.writeText(text); notify(`${label}: скопировано в буфер обмена.`); return; } } catch (_e) { /* fallback */ }
    notify(`${label}: ${text}`);
  }
  const NEXUS_URL_RE = /^https:\/\/(?:www\.)?nexusmods\.com\/([a-z0-9_-]+)\/mods\/(\d{1,12})(?:[/?#]|$)/i;
  const NEXUS_STOP_TOKENS = new Set(["dualsense", "nexusmods", "triggers", "adaptive"]);
  function hasUnsafeNexusChars(text) {
    for (let i = 0; i < text.length; i += 1) {
      const cp = text.charCodeAt(i);
      if (cp >= 0xd800 && cp <= 0xdbff) {
        const next = text.charCodeAt(i + 1); if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
        i += 1; continue;
      }
      if (cp < 0x20 || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f) || (cp >= 0xdc00 && cp <= 0xdfff)
        || cp === 0x2028 || cp === 0x2029 || cp === 0x200e || cp === 0x200f || cp === 0x061c
        || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return true;
    }
    return false;
  }
  function isNexusTailToken(tok) { return Boolean(tok && tok.length <= 16 && /^(?:\d|[vV]\d)[A-Za-z0-9._]*$/.test(tok)); }
  function matchNexusModByFilename(filename, modsList) {
    if (typeof filename !== "string" || !filename || filename.length > 512 || hasUnsafeNexusChars(filename)) return null;
    const base = filename.replace(/\\/g, "/").split("/").pop().trim(); if (!base.toLowerCase().endsWith(".zip")) return null;
    const parts = base.slice(0, -4).split("-").map((p) => p.trim()); if (parts.length < 2) return null;
    let tailStart = parts.length; while (tailStart > 0 && isNexusTailToken(parts[tailStart - 1])) tailStart -= 1;
    if (tailStart < 1 || tailStart >= parts.length) return null;
    const prefix = parts.slice(0, tailStart).join("-").trim(); if (!/[\p{L}\p{N}]/u.test(prefix)) return null;
    const modNum = parts[tailStart]; if (!/^\d{1,12}$/.test(modNum)) return null;
    const list = Array.isArray(modsList) ? modsList : st.allMods;
    const byNum = new Map();
    list.forEach((x) => {
      if (!x || !(x.catalog_tier === "nexusmods" || x.tier === "tier2_nexus" || x.tier === "nexusmods")) return;
      const m = String(x.page_url || "").trim().match(NEXUS_URL_RE); if (!m) return;
      const arr = byNum.get(m[2]) || []; arr.push({ entry: x, slug: m[1].toLowerCase() });
      byNum.set(m[2], arr);
    });
    const cands = byNum.get(modNum); if (!cands || parts.slice(tailStart + 1).some((t) => t !== modNum && byNum.has(t))) return null;
    if (cands.length === 1) return cands[0].entry;
    const pLow = prefix.toLowerCase();
    const hits = cands.filter(({ entry, slug }) => {
      const toks = String(entry.name || "").toLowerCase().split(/[^a-z0-9]+/).filter((t) => t.length >= 4 && !NEXUS_STOP_TOKENS.has(t));
      return (slug && pLow.includes(slug)) || toks.some((t) => pLow.includes(t));
    }); return hits.length === 1 ? hits[0].entry : null;
  }
  function buildOfferBanner() {
    return el("article", { id: "easy-mod-offer-banner", className: "easy-banner hidden", role: "region", "aria-label": "Предложение DualSense-мода" }, [
      el("div", { className: "easy-banner-head" }, [el("strong", { id: "easy-offer-title", textContent: "✨ Доступен DualSense-мод" }),
        el("span", { id: "easy-offer-game", className: "badge badge-accent", textContent: "" }), ]),
      el("p", { id: "easy-offer-desc", className: "hint", textContent: "" }), el("div", { id: "easy-offer-perks", className: "easy-perk-list" }),
      el("div", { id: "easy-offer-actions", className: "btn-row wrap" }), ]);
  }
  function buildUnknownBanner() {
    const btns = LEARN_CHOICES.map(([choice, lbl]) => {
      const b = el("button", { type: "button", className: "btn btn-secondary btn-xs", "data-learn-choice": choice, textContent: lbl });
      b.addEventListener("click", safeBtn(b, () => learnUnknownGame(choice, b)));
      return b;
    });
    return el("article", { id: "easy-unknown-game-banner", className: "easy-banner hidden", role: "region", "aria-label": "Обучение новой игры" }, [
      el("div", { className: "easy-banner-head" }, [
        el("strong", { textContent: "🆕 Обнаружена новая игра" }),
        el("span", { id: "easy-unknown-exe", className: "badge badge-info", textContent: "" }),
      ]),
      el("p", { id: "easy-unknown-desc", className: "hint", textContent: "Выберите тип игры в 1 клик — DS5SenseLink запомнит её для автонастройки." }),
      el("div", { className: "btn-row wrap" }, btns),
    ]);
  }
  function buildAddGameDrawer() {
    const tInp = el("input", { id: "easy-cg-title", type: "text", placeholder: "Cyberpunk 2077", "aria-label": "Название игры" });
    const eInp = el("input", { id: "easy-cg-exe", type: "text", placeholder: "Cyberpunk2077.exe", "aria-label": "Имя EXE файла игры" });
    const pSel = el("select", { id: "easy-cg-preset", "aria-label": "Режим ощущений для игры" }, [
      el("option", { value: "fps_shooter", textContent: "Шутер" }),
      el("option", { value: "racing_sim", textContent: "Гонки" }),
      el("option", { value: "action_rpg", textContent: "Сюжет / Экшен" }),
      el("option", { value: "default", textContent: "Родной DualSense (авто-уступка)" }),
    ]);
    const pickBtn = el("button", { id: "easy-cg-pick-running", type: "button", className: "btn btn-secondary btn-xs", "aria-expanded": "false", "aria-controls": "easy-cg-running-list", textContent: "🎯 Выбрать из запущенных" });
    const candBox = el("div", { id: "easy-cg-running-list", className: "running-cand-box mt-xs hidden" });
    const saveBtn = el("button", { id: "easy-cg-submit", type: "button", className: "btn btn-primary btn-xs", textContent: "Сохранить игру" });
    pickBtn.addEventListener("click", safeBtn(pickBtn, async () => {
      const list = ((await api().apiJson("/api/games/running-candidates")) || {}).candidates || [];
      candBox.replaceChildren(); candBox.classList.remove("hidden"); pickBtn.setAttribute("aria-expanded", "true");
      if (!list.length) { candBox.append(el("span", { className: "hint", textContent: "Запущенных игр не найдено." })); return; }
      const fInp = el("input", { type: "search", className: "running-cand-filter", placeholder: "Поиск по .exe или названию…", "aria-label": "Поиск запущенного процесса" });
      const chips = el("div", { className: "btn-row wrap running-cand-list" });
      const draw = (q) => {
        chips.replaceChildren(); const needle = String(q || "").trim().toLowerCase();
        const hits = needle ? list.filter((c) => String(c.exe_name || "").toLowerCase().includes(needle) || String(c.title_hint || "").toLowerCase().includes(needle)) : list;
        if (!hits.length) { chips.append(el("span", { className: "hint", textContent: "Совпадений не найдено." })); return; }
        hits.forEach((c) => {
          const exe = String(c.exe_name || "").trim(); if (!exe) return;
          const b = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: c.title_hint ? `${c.title_hint} (${exe})` : exe });
          b.addEventListener("click", () => { eInp.value = exe; if (!tInp.value.trim()) tInp.value = c.title_hint || exe.replace(/\.exe$/i, ""); candBox.classList.add("hidden"); pickBtn.setAttribute("aria-expanded", "false"); eInp.focus(); });
          chips.append(b);
        });
      };
      fInp.addEventListener("input", () => draw(fInp.value)); draw(""); candBox.append(fInp, chips);
    }));
    saveBtn.addEventListener("click", safeBtn(saveBtn, async () => {
      const title = tInp.value.trim(), exe = eInp.value.trim();
      if (!title || !exe) { notify("Укажите название игры и имя .exe файла.", "warn"); return false; }
      await api().apiJson("/api/catalog/games", "POST", { title, exe_names: [exe], profile_id: pSel.value, native_dualsense_usb: pSel.value === "default", passthrough_mode: pSel.value === "default" ? "native_usb_yield" : "profile" });
      tInp.value = ""; eInp.value = ""; candBox.classList.add("hidden"); pickBtn.setAttribute("aria-expanded", "false");
      const box = $("easy-add-game-drawer"), ab = $("easy-btn-add-game"); if (box) box.classList.add("hidden"); if (ab) ab.setAttribute("aria-expanded", "false");
      notify(`Игра «${title}» добавлена в библиотеку.`);
      const dsb = window.DSB || api(); if (dsb && typeof dsb.reloadProfilesAndGames === "function") dsb.reloadProfilesAndGames(true).catch(() => {});
      await refresh();
    }));
    return el("div", { id: "easy-add-game-drawer", className: "easy-couch-panel hidden" }, [
      el("strong", { textContent: "+ Добавить свою игру (автономная или портативная установка)" }),
      el("div", { className: "form-grid" }, [el("label", { for: "easy-cg-title" }, [el("span", { textContent: "Название" }), tInp]), el("label", { for: "easy-cg-exe" }, [el("span", { textContent: "Имя .exe" }), eInp]), el("label", { for: "easy-cg-preset" }, [el("span", { textContent: "Режим" }), pSel])]),
      el("div", { className: "btn-row wrap" }, [saveBtn, pickBtn]), candBox,
    ]);
  }
  function buildScanDirsDrawer() {
    const dirInp = el("input", { id: "easy-scan-dir-input", type: "text", placeholder: "Например: D:\\Games", "aria-label": "Путь к папке с играми" });
    const addBtn = el("button", { id: "easy-btn-scan-dir-add", type: "button", className: "btn btn-primary btn-xs", textContent: "Добавить папку" });
    addBtn.addEventListener("click", safeBtn(addBtn, async () => {
      const rawPath = dirInp.value.trim();
      if (!rawPath) { notify("Введите путь к локальной папке с играми.", "warn"); return false; }
      const res = await api().apiJson("/api/easy/scan-dirs", "POST", { path: rawPath });
      dirInp.value = "";
      renderScanDirs(Array.isArray(res && res.dirs) ? res.dirs : st.scanDirs);
      notify("Локальная папка игр добавлена.");
      await refresh();
    }));
    return el("div", { id: "easy-scan-dirs-drawer", className: "easy-couch-panel hidden" }, [
      el("strong", { textContent: "📁 Свои папки с играми (если игра не в Steam / Epic)" }),
      el("p", { className: "hint", textContent: "Мост только ищет .exe игр для чтения (глубина до 4–5 папок, включая Unreal Engine, без системных и сетевых папок)." }),
      el("div", { className: "easy-inline-form" }, [dirInp, addBtn]),
      el("div", { id: "easy-scan-dirs-list", className: "card-list" }),
    ]);
  }
  function buildNexusDropzone() {
    const modSel = el("select", { id: "easy-nexus-mod-select", "aria-label": "Целевой мод для ZIP-архива NexusMods" }, [
      el("option", { value: "auto", textContent: "Авто-определение по имени архива .zip с NexusMods" }),
    ]);
    const fileInp = el("input", { id: "easy-nexus-file", type: "file", accept: ".zip", className: "dsb-file-native", "aria-label": "Выбрать ZIP-архив NexusMods" });
    const fileNameEl = el("span", { id: "easy-nexus-file-name", className: "dsb-file-name", textContent: "Файл не выбран" });
    const fileWrap = el("div", { className: "dsb-file-wrap" }, [fileInp, el("span", { className: "btn btn-secondary btn-xs dsb-file-btn", "aria-hidden": "true", textContent: "Выбрать .zip" }), fileNameEl]);
    const statusEl = el("p", { id: "easy-nexus-status", className: "hint", role: "status", "aria-live": "polite", textContent: "Перетащите скачанный .zip с NexusMods сюда или выберите файл — нужный мод определится сам." });
    const zone = el("div", { id: "easy-nexus-dropzone", className: "easy-dropzone", role: "region", "aria-label": "Зона загрузки ZIP-архивов NexusMods" }, [
      el("strong", { textContent: "📦 Установка архива с NexusMods (.zip)" }), statusEl,
      el("div", { className: "form-grid" }, [
        el("label", { for: "easy-nexus-mod-select" }, [el("span", { textContent: "Мод" }), modSel]),
        el("label", { for: "easy-nexus-file" }, [el("span", { textContent: "ZIP-архив" }), fileWrap]),
      ]),
    ]);
    const handleFile = async (file) => {
      if (!file || st.uploadInFlight) return;
      if (!String(file.name || "").toLowerCase().endsWith(".zip")) {
        statusEl.textContent = "Поддерживаются только проверенные .zip архивы (без .exe/.rar)."; return;
      }
      const explicitId = modSel.value !== "auto" ? modSel.value : "";
      const matched = explicitId ? null : matchNexusModByFilename(file.name);
      const chosenId = explicitId || (matched ? matched.id : "");
      if (!chosenId) { statusEl.textContent = `Не удалось определить мод из «${file.name}» — выберите его в списке выше.`; return; }
      st.uploadInFlight = true; zone.setAttribute("aria-busy", "true"); fileInp.disabled = true; modSel.disabled = true;
      statusEl.textContent = `Проверка SHA-256 и загрузка ${chosenId}…`;
      let uploaded = false;
      try {
        const fd = new FormData(); fd.append("mod_id", chosenId); fd.append("file", file, file.name);
        const res = await api().fetchWithCsrf("/api/mods/upload-zip", (tk) => ({ method: "POST", headers: tk ? { "X-CSRF-Token": tk } : {}, body: fd }));
        const sha = res && res.data && res.data.sha256 ? String(res.data.sha256).slice(0, 12) : "OK";
        statusEl.textContent = `✓ Архив принят (${chosenId}, SHA-256: ${sha}…). Нажмите «Установить (SHA-256)» в карточке игры.`;
        notify(`NexusMods ZIP проверен и принят (${chosenId}).`); emitModsUpdated(); uploaded = true;
      } catch (err) { statusEl.textContent = `Ошибка загрузки ZIP: ${errMsg(err)}`; notify(errMsg(err), "error"); }
      finally { st.uploadInFlight = false; if (typeof zone.removeAttribute === "function") zone.removeAttribute("aria-busy"); fileInp.disabled = false; modSel.disabled = false; }
      if (uploaded) refresh().catch(() => {});
    };
    fileInp.addEventListener("change", () => { const f = fileInp.files && fileInp.files[0]; if (f && api() && typeof api().setText === "function") api().setText(fileNameEl, f.name); fileInp.value = ""; if (f) handleFile(f).finally(() => { if (api() && typeof api().setText === "function") api().setText(fileNameEl, "Файл не выбран"); }); });
    let dragDepth = 0;
    zone.addEventListener("dragenter", (e) => { e.preventDefault(); dragDepth += 1; zone.classList.add("drop-active"); });
    zone.addEventListener("dragover", (e) => { e.preventDefault(); });
    zone.addEventListener("dragleave", () => { dragDepth = Math.max(0, dragDepth - 1); if (dragDepth === 0) zone.classList.remove("drop-active"); });
    zone.addEventListener("drop", (e) => { e.preventDefault(); dragDepth = 0; zone.classList.remove("drop-active"); const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]; if (f) handleFile(f); });
    return zone;
  }
  function renderScanDirs(dirs) {
    st.scanDirs = Array.isArray(dirs) ? dirs : [];
    const list = $("easy-scan-dirs-list");
    if (!list) return;
    list.replaceChildren();
    if (!st.scanDirs.length) { list.append(el("p", { className: "hint", textContent: "Дополнительные папки пока не добавлены." })); return; }
    st.scanDirs.forEach((d, idx) => {
      const rawLbl = typeof d === "string" ? d : String(d.label || d.path || d.id || "Папка");
      const lbl = `#${idx + 1} · ${rawLbl}`;
      const del = el("button", { type: "button", className: "btn btn-danger btn-xs", "aria-label": `Удалить — ${rawLbl}`, textContent: "Удалить" });
      del.addEventListener("click", safeBtn(del, async () => {
        const ok = await confirmDialogSafe({
          title: "Удалить папку из сканирования?",
          body: `Папка «${rawLbl}» больше не будет проверяться при поиске игр. Файлы на диске не затрагиваются.`,
          okLabel: "Удалить", danger: true, triggerEl: del,
        });
        if (!ok) return false;
        const body = typeof d === "object" && d && d.id ? { id: String(d.id) } : { path: rawLbl };
        const res = await api().apiJson("/api/easy/scan-dirs", "DELETE", body);
        renderScanDirs(Array.isArray(res && res.dirs) ? res.dirs : st.scanDirs.filter((x) => x !== d));
        notify("Папка удалена из сканирования."); restoreListFocus("easy-scan-dirs-list", idx, "easy-scan-dir-input");
        await refresh();
      }));
      list.append(el("div", { className: "list-item" }, [el("div", { className: "list-item-head" }, [el("strong", { textContent: lbl }), del])]));
    });
  }
  function renderOfferBanner() {
    const box = $("easy-mod-offer-banner");
    if (!box) return;
    const s = st.offer;
    if (!s || !s.game_id || !s.mod_id) { box.classList.add("hidden"); return; }
    box.classList.remove("hidden");
    window.DSB.setText($("easy-offer-title"), `✨ Доступен DualSense-мод: ${s.mod_name || s.mod_id}`);
    window.DSB.setText($("easy-offer-game"), s.game_title || s.game_id);
    window.DSB.setText($("easy-offer-desc"), "Базовый профиль уже активен. Можно установить проверенный мод для полных эффектов в игре:");
    const perksEl = $("easy-offer-perks"), actEl = $("easy-offer-actions");
    if (perksEl) {
      perksEl.replaceChildren();
      (Array.isArray(s.perks) && s.perks.length ? s.perks : ["адаптивные курки", "вибрация", "иконки PlayStation"])
        .forEach((p) => perksEl.append(el("span", { className: "badge badge-ok", textContent: `✓ ${p}` })));
    }
    if (actEl) {
      actEl.replaceChildren();
      if (String(s.tier || "tier1_auto").startsWith("tier1")) {
        const instBtn = el("button", { id: "easy-btn-offer-install", type: "button", className: "btn btn-primary btn-xs", textContent: "Установить в 1 клик (SHA-256)" });
        const hasDeps = Array.isArray(s.requires) && s.requires.length > 0;
        instBtn.addEventListener("click", safeBtn(instBtn, () => runSmartInstall(s.game_id, s.mod_id, false, instBtn, hasDeps, s)));
        actEl.append(instBtn);
      } else if (isSafeHttps(s.page_url)) {
        const lbl = isNexusModLink(s) ? "Открыть NexusMods ↗" : "Открыть GitHub ↗";
        actEl.append(el("a", { className: "btn btn-primary btn-xs link-btn", href: s.page_url, target: "_blank", rel: "noopener noreferrer", "aria-label": `${lbl} (откроется в новой вкладке)`, textContent: lbl }));
      }
      const disBtn = el("button", { id: "easy-btn-offer-dismiss", type: "button", className: "btn btn-secondary btn-xs", textContent: "Не напоминать" });
      disBtn.addEventListener("click", safeBtn(disBtn, async () => {
        const prevOffer = { ...s };
        await api().apiJson("/api/easy/dismiss-mod-hint", "POST", { game_id: String(s.game_id) });
        st.offer = null; box.classList.add("hidden");
        notify("Напоминание о моде скрыто для этой игры.", "info", { undoLabel: "Отменить", onUndo: () => { st.offer = prevOffer; renderOfferBanner(); } });
      }));
      actEl.append(disBtn);
    }
  }
  function renderUnknownBanner() {
    const box = $("easy-unknown-game-banner"); if (!box) return;
    const c = st.unknown; if (!c || !c.exe_name) { box.classList.add("hidden"); return; }
    box.classList.remove("hidden"); window.DSB.setText($("easy-unknown-exe"), String(c.exe_name));
    const lbl = c.window_title ? `«${c.window_title}» (${c.exe_name})` : String(c.exe_name);
    window.DSB.setText($("easy-unknown-desc"), `Обнаружена нераспознанная игра ${lbl}. Выберите режим в 1 клик:`);
  }
  async function learnUnknownGame(choice, _btn) {
    const c = st.unknown; if (!c || !c.exe_name) return false;
    const exeName = String(c.exe_name), prevCand = { ...c };
    const body = { exe_name: exeName, choice }; if (c.window_title) body.title = String(c.window_title);
    await api().apiJson("/api/easy/learn-game", "POST", body);
    st.unknown = null; renderUnknownBanner();
    notify(`Запомнили ${exeName} → ${choice}.`, "info", choice === "ignore" ? {
      undoLabel: "Отменить",
      onUndo: async () => {
        await api().apiJson(`/api/easy/ignored-apps/${encodeURIComponent(exeName)}`, "DELETE");
        st.unknown = prevCand; renderUnknownBanner(); notify(`Игнорирование ${exeName} отменено.`);
      },
    } : null);
    await refresh();
  }
  async function runSmartInstall(gameId, modId, isUpdate, _btn, includeDeps = false, modMeta = null, gameMeta = null) {
    if (!window.DSB_WIDGETS || typeof window.DSB_WIDGETS.confirmModInstallWithPreview !== "function") {
      notify("Окно предпросмотра установки недоступно — установка отменена для безопасности.", "error");
      return false;
    }
    const ok = await window.DSB_WIDGETS.confirmModInstallWithPreview({
      modId, modName: (modMeta && (modMeta.name || modMeta.mod_name)) || modId,
      gameId, gameName: (gameMeta && gameMeta.name) || (modMeta && modMeta.game_title) || "",
      storyOnly: isStoryMod(modMeta), okLabel: isUpdate ? "Обновить" : "Установить",
    });
    if (!ok) return false;
    const useBundle = Boolean(includeDeps && !isUpdate);
    const url = useBundle ? "/api/mods/install" : "/api/mods/smart-install";
    const body = { game_id: String(gameId), mod_id: String(modId) };
    if (useBundle) body.include_dependencies = true;
    else if (isUpdate) body.update = true;
    const res = await api().apiJson(url, "POST", body);
    notify(`${isUpdate ? "Обновлено" : "Установлено"}: ${modId}${res && res.direct_hid_yield_enabled ? " (Авто-уступка игре включена)" : ""}.`);
    if (st.offer && st.offer.mod_id === modId) { st.offer = null; renderOfferBanner(); }
    emitModsUpdated();
    await refresh();
  }
  async function runModRollback(modId, btn, modMeta = null, installedModIds = new Set()) {
    const depsUsing = st.allMods
      .filter((m) => m && m.id && m.id !== modId && installedModIds.has(m.id) && Array.isArray(m.requires) && m.requires.includes(modId))
      .map((m) => m.name || m.id);
    const depWarn = depsUsing.length ? `⚠ Внимание: этот загрузчик требуется установленным модам: ${depsUsing.join(", ")}. После удаления они перестанут работать!` : "";
    const ok = await confirmDialogSafe({
      title: "Откатить мод?", body: `Откатить мод «${(modMeta && modMeta.name) || modId}» и восстановить резервные копии файлов игры?`,
      warningText: depWarn || undefined, okLabel: "Откатить", danger: true, triggerEl: btn,
    });
    if (!ok) return false;
    await api().apiJson("/api/mods/uninstall", "POST", { mod_id: String(modId) });
    notify(`Мод ${modId} откачен из резервной копии.`); emitModsUpdated(); await refresh();
  }
  function buildModDeps(mod, modNameById, installedModIds) {
    const reqs = Array.isArray(mod.requires) ? mod.requires.filter(Boolean) : [];
    const prereqs = Array.isArray(mod.prerequisites_ru)
      ? mod.prerequisites_ru.map((s) => String(s || "").trim()).filter(Boolean) : [];
    if (!reqs.length && !prereqs.length) return null;
    const chips = [el("span", { className: "easy-mod-deps-label", textContent: "Требует:" })];
    reqs.forEach((rawId) => {
      const id = String(rawId), name = modNameById.get(id) || id, h = st.health.get(id);
      const isOk = installedModIds.has(id) && (!h || h.healthy !== false);
      if (isOk) {
        chips.push(el("span", { className: "easy-dep-chip easy-dep-ok", "data-dep-id": id, textContent: `${name} ✓` }));
      } else {
        const chipBtn = el("button", { type: "button", className: "easy-dep-chip easy-dep-missing", "data-dep-id": id, textContent: `${name} (нужно установить)` });
        chipBtn.addEventListener("click", () => {
          const card = chipBtn.closest("article[data-game-id]");
          if (!card) return;
          const ld = card.querySelector(".easy-loaders-drawer");
          if (ld) ld.open = true;
          const target = card.querySelector(`[data-mod-id="${id}"]`);
          if (target) {
            if (typeof target.scrollIntoView === "function") target.scrollIntoView({ block: "nearest" });
            const fEl = target.querySelector("button:not(:disabled), a[href]") || target;
            if (!fEl.hasAttribute("tabindex") && fEl === target) fEl.setAttribute("tabindex", "-1");
            if (typeof fEl.focus === "function") fEl.focus();
          }
        });
        chips.push(chipBtn);
      }
    });
    prereqs.forEach((note) => chips.push(el("span", { className: "easy-dep-chip easy-dep-note", textContent: note })));
    return el("div", { className: "easy-mod-deps", role: "group", "aria-label": "Зависимости мода" }, chips);
  }
  function buildModDetails(mod, modNameById) {
    const bodyKids = [];
    const bullets = Array.isArray(mod.what_it_adds) && mod.what_it_adds.length
      ? mod.what_it_adds : (Array.isArray(mod.perks) ? mod.perks : []);
    if (bullets.length) bodyKids.push(el("div", {}, [el("strong", { textContent: "Что добавляет:" }), el("ul", { className: "easy-mod-bullets" }, bullets.map((b) => el("li", { textContent: String(b) })))]));
    if (mod.community_review) bodyKids.push(el("div", { className: "easy-mod-review" }, [el("strong", { textContent: "Сводка отзывов и нюансы: " }), el("span", { textContent: String(mod.community_review) })]));
    if (mod.connection_req) bodyKids.push(el("p", { className: "easy-mod-meta" }, [el("strong", { textContent: "Подключение: " }), el("span", { textContent: String(mod.connection_req) })]));
    if (Array.isArray(mod.pair_with) && mod.pair_with.length) bodyKids.push(el("p", { className: "easy-mod-meta" }, [el("strong", { textContent: "В паре с: " }), el("span", { textContent: mod.pair_with.map((id) => modNameById.get(id) || String(id)).join(", ") })]));
    if (!bodyKids.length) return null;
    const key = `mod:${mod.id}`;
    const det = el("details", { className: "easy-mod-details" }, [
      el("summary", { textContent: "Что добавляет и отзывы игроков" }),
      el("div", { className: "easy-mod-details-body" }, bodyKids),
    ]);
    if (st.openDrawers.has(key)) det.open = true;
    det.addEventListener("toggle", () => { if (det.open) st.openDrawers.add(key); else st.openDrawers.delete(key); });
    return det;
  }
  function renderModRow(game, mod, modNameById, installedModIds) {
    const h = st.health.get(mod.id) || null, u = st.updates.get(mod.id) || null;
    const installed = Boolean(mod.installed), healthy = h ? Boolean(h.healthy) : (mod.healthy !== false);
    const missing = h ? Number(h.missing_files_count || 0) : Number(mod.missing_files_count || 0);
    const backupIntact = h && h.backup_intact !== undefined ? Boolean(h.backup_intact) : (mod.backup_intact !== false);
    const hasUpd = Boolean((u && u.update_available) || mod.update_available);
    const missingDeps = (Array.isArray(mod.requires) ? mod.requires : []).filter((id) => id && !installedModIds.has(String(id)));
    const badges = [];
    if (mod.recommended) {
      const rawLbl = String(mod.recommended_label || "").trim();
      badges.push(el("span", { className: "badge badge-ok", textContent: rawLbl ? (rawLbl.includes("⭐") ? rawLbl : `⭐ ${rawLbl}`) : "⭐ Рекомендуем" }));
    } else if (mod.recommended_label) badges.push(el("span", { className: "badge badge-info", textContent: String(mod.recommended_label) }));
    badges.push(el("span", { className: "badge badge-info", textContent: formatVersionBadge(mod.version) }));
    if (mod.pinned_sha256) badges.push(el("span", { className: "badge badge-ok", textContent: "SHA-256 ✓" }));
    if (isStoryMod(mod)) badges.push(el("span", { className: "badge badge-warn", textContent: "⚠ Только сюжет" }));
    if (installed) {
      if (healthy && backupIntact) badges.push(el("span", { className: "badge badge-ok", textContent: "✓ Файлы целы" }));
      else if (missing > 0) badges.push(el("span", { className: "badge badge-warn", textContent: `⚠ После патча пропало: ${missing}` }));
      else if (!backupIntact) badges.push(el("span", { className: "badge badge-warn", textContent: "⚠ Бэкап повреждён — проверьте файлы игры в Steam/Epic" }));
      else badges.push(el("span", { className: "badge badge-warn", textContent: "⚠ Требуется проверка файлов" }));
    }
    if (hasUpd) badges.push(el("span", { className: "badge badge-accent", textContent: `⬆ ${formatVersionBadge((u && u.latest_version) || mod.latest_version || "Обновление")}` }));
    const mLabel = mod.name || mod.id;
    const actions = [];
    if (!installed) {
      if (String(mod.tier || "tier1_auto").startsWith("tier1") || mod.staged) {
        const b = el("button", {
          type: "button", className: "btn btn-primary btn-xs", "aria-label": `Установить (SHA-256) — ${mLabel}`,
          title: missingDeps.length ? `Установит вместе с зависимостями: ${missingDeps.join(", ")}` : undefined,
          textContent: "Установить (SHA-256)",
        });
        b.addEventListener("click", safeBtn(b, () => runSmartInstall(game.game_id, mod.id, false, b, missingDeps.length > 0, mod, game)));
        actions.push(b);
      } else {
        if (isSafeHttps(mod.page_url)) {
          const lbl = isNexusModLink(mod) ? "NexusMods ↗" : "GitHub (вручную) ↗";
          actions.push(el("a", { className: "btn btn-secondary btn-xs link-btn", href: mod.page_url, target: "_blank", rel: "noopener noreferrer", "aria-label": `${lbl} — ${mLabel} (откроется в новой вкладке)`, textContent: lbl }));
        }
        if (isNexusModLink(mod) || String(mod.asset_type || "zip").toLowerCase() === "zip") {
          const pickZip = el("button", { type: "button", className: "btn btn-ghost btn-xs", "aria-label": `📁 Выбрать .zip — ${mLabel}`, textContent: "📁 Выбрать .zip" });
          pickZip.addEventListener("click", () => {
            const sel = $("easy-nexus-mod-select"), fi = $("easy-nexus-file");
            if (sel && Array.from(sel.options).some((o) => o.value === mod.id)) sel.value = mod.id;
            if (fi && typeof fi.click === "function") fi.click();
          });
          actions.push(pickZip);
        }
      }
    } else {
      if (!healthy && missing > 0) {
        const f = el("button", { type: "button", className: "btn btn-primary btn-xs", "aria-label": `Восстановить — ${mLabel}`, textContent: "Восстановить" });
        f.addEventListener("click", safeBtn(f, () => runSmartInstall(game.game_id, mod.id, false, f, false, mod, game)));
        actions.push(f);
      }
      if (hasUpd) {
        const up = el("button", { type: "button", className: "btn btn-primary btn-xs", "aria-label": `Обновить — ${mLabel}`, textContent: "Обновить" });
        up.addEventListener("click", safeBtn(up, () => runSmartInstall(game.game_id, mod.id, true, up, false, mod, game)));
        actions.push(up);
      }
      if (backupIntact) {
        const rb = el("button", { type: "button", className: "btn btn-danger btn-xs", "aria-label": `Откатить — ${mLabel}`, textContent: "Откатить" });
        rb.addEventListener("click", safeBtn(rb, () => runModRollback(mod.id, rb, mod, installedModIds)));
        actions.push(rb);
      }
    }
    const summaryTxt = String(mod.summary_ru || mod.notes || "").trim();
    const backupWarnEl = installed && !backupIntact
      ? el("p", { className: "danger-note", textContent: "Резервная копия повреждена — выполните проверку целостности файлов игры в Steam или Epic Games перед входом в Online." })
      : null;
    return el("div", { className: mod.recommended ? "list-item easy-mod-recommended" : "list-item", "data-mod-id": mod.id }, [
      el("div", { className: "list-item-head" }, [el("strong", { textContent: mod.name || mod.id }), el("div", { className: "badge-row" }, badges)]),
      summaryTxt ? el("p", { className: "easy-mod-summary", textContent: summaryTxt }) : null,
      backupWarnEl,
      buildModDetails(mod, modNameById),
      buildModDeps(mod, modNameById, installedModIds),
      el("div", { className: "btn-row wrap" }, actions),
    ]);
  }
  function renderGameCard(game) {
    const mods = Array.isArray(game.mods) ? game.mods : [];
    const mainMods = mods.filter((m) => !isLoaderMod(m));
    const loaderMods = mods.filter((m) => isLoaderMod(m));
    const modNameById = new Map(), installedModIds = new Set();
    st.allMods.forEach((m) => { if (m && m.id) { modNameById.set(m.id, m.name || m.id); if (m.installed) installedModIds.add(m.id); } });
    mods.forEach((m) => { if (m && m.id) { modNameById.set(m.id, m.name || m.id); if (m.installed) installedModIds.add(m.id); } });
    st.health.forEach((h, id) => { if (h && h.installed !== false) installedModIds.add(id); });
    const lLbl = LAUNCHERS[String(game.launcher || "custom").toLowerCase()] || String(game.launcher || "ПК");
    const [mLbl, mCls, mTip] = MODE_META[game.passthrough_mode] || MODE_META.default;
    const badges = [
      el("span", { className: "badge badge-info", textContent: lLbl }),
      el("span", { className: mCls, title: mTip, textContent: mLbl }),
    ];
    if (mainMods.length) badges.push(el("span", { className: "badge badge-ok", textContent: "✨ Есть DualSense-мод" }));
    const preset = PRESETS[game.recommended_preset] ? game.recommended_preset : "auto";
    const useTailored = game.passthrough_mode !== "native_usb_yield" && game.passthrough_mode !== "telemetry";
    const profId = useTailored
      ? (PROFILE_META[game.profile_id] ? game.profile_id : (game.game_id === "rdr2" ? "rdr2_western" : ""))
      : "";
    const profMeta = profId ? PROFILE_META[profId] : null;
    const applyPreset = profMeta ? "auto" : preset;
    const applyBtn = el("button", {
      type: "button", className: "btn btn-primary btn-xs",
      title: profMeta ? profMeta[1] : `Применить режим «${PRESETS[preset]}»`,
      "data-profile-id": profId || undefined,
      textContent: profMeta ? `Профиль: ${profMeta[0]}` : `Режим: ${PRESETS[preset]}`,
    });
    applyBtn.addEventListener("click", safeBtn(applyBtn, async () => {
      await api().apiJson("/api/easy/preset", "POST", { preset: applyPreset });
      if (window.DSB_EASY && typeof window.DSB_EASY.setPresetLocal === "function") window.DSB_EASY.setPresetLocal(applyPreset);
      notify(profMeta
        ? (profMeta[2] || `Включён авто-профиль «${profMeta[0]}» для ${game.name} — курки подстраиваются автоматически.`)
        : `Применён режим «${PRESETS[preset]}» для ${game.name}.`);
    }));
    const ctlCmd = `DS5SenseLink.exe ctl easy preset ${applyPreset}`;
    const ctlBtn = el("button", {
      type: "button", className: "btn btn-secondary btn-xs", textContent: "📋 Команда для Playnite / скрипта",
      title: "Встроенная автоподстройка уже работает сама. Скопируйте команду, если хотите переключать режим из Playnite или bat-скрипта.", "data-ctl-cmd": ctlCmd,
    });
    ctlBtn.addEventListener("click", () => copyText(ctlCmd, "Команда для Playnite / скрипта"));
    const kids = [
      el("div", { className: "list-item-head" }, [el("strong", { textContent: game.name || game.game_id }), el("div", { className: "badge-row" }, badges)]),
      el("p", { textContent: game.exe_name ? `Процесс: ${game.exe_name}` : "Готово к автоподстройке" }),
    ];
    const leadMod = mainMods.find((m) => m.recommended) || mainMods[0];
    const leadPerks = leadMod ? (Array.isArray(leadMod.perks) && leadMod.perks.length ? leadMod.perks : (Array.isArray(leadMod.what_it_adds) ? leadMod.what_it_adds.slice(0, 3) : [])) : [];
    if (leadPerks.length) kids.push(el("div", { className: "easy-perk-list" }, leadPerks.slice(0, 3).map((p) => el("span", { className: "badge badge-info", textContent: String(p) }))));
    if (game.steam_input_conflict) {
      const sUri = safeSteamUri(game.steam_app_id);
      const row = [el("span", { className: "warn-note", textContent: "⚠ Включён Steam Input — отключите в свойствах игры, чтобы заработали родные курки." })];
      if (sUri) {
        const sb = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: "Скопировать steam:// ссылку" });
        sb.addEventListener("click", () => copyText(sUri, "Ссылка Steam"));
        row.push(sb);
      }
      kids.push(el("div", { className: "btn-row wrap" }, row));
    }
    const showYieldToggle = Boolean(
      game.game_id && (game.passthrough_mode === "direct_hid_mod_yield" || game.recommends_direct_hid_yield
        || game.direct_hid_yield_enabled || mods.some((m) => m.bridge_mode === "direct_hid_yield")),
    );
    if (showYieldToggle) {
      const yChk = el("input", { type: "checkbox", checked: Boolean(game.direct_hid_yield_enabled) });
      yChk.addEventListener("change", async () => {
        yChk.disabled = true;
        try {
          await api().apiJson(`/api/easy/games/${encodeURIComponent(game.game_id)}/yield`, "POST", { enabled: yChk.checked });
          game.direct_hid_yield_enabled = yChk.checked;
          notify(`Авто-уступка прямому моду для «${game.name || game.game_id}» ${yChk.checked ? "включена" : "отключена"}.`);
        } catch (err) { yChk.checked = !yChk.checked; notify(errMsg(err), "error"); } finally { yChk.disabled = false; }
      });
      kids.push(el("label", { className: "checkbox-row mt-xs" }, [yChk, document.createTextNode("Авто-уступка игре (для прямого мода DualSense)")]));
    }
    const rbFail = game.game_id ? st.rollbackFailures.get(game.game_id) : null;
    if (rbFail && Array.isArray(rbFail.failed) && rbFail.failed.length) {
      const failedIds = rbFail.failed.map((f) => (typeof f === "string" ? f : (f && f.mod_id) || "mod")).join(", ");
      const valUri = safeSteamValidateUri(rbFail.steamAppId || game.steam_app_id);
      const alertKids = [
        el("strong", { textContent: `⛔ НЕ ЗАХОДИТЕ В ONLINE! Не удалось откатить моды: ${failedIds}. Проверьте целостность файлов игры в Steam или Epic Games.` }),
      ];
      if (valUri) {
        const vBtn = el("button", { type: "button", className: "btn btn-secondary btn-xs", textContent: `Проверить файлы в Steam (${valUri})` });
        vBtn.addEventListener("click", () => copyText(valUri, "Проверка целостности Steam"));
        alertKids.push(vBtn);
      }
      kids.push(el("div", { className: "alert alert-error mt-xs", role: "alert" }, alertKids));
    }
    const cardBtns = [applyBtn, ctlBtn];
    const gLbl = game.name || game.game_id;
    const hasInstalledStoryMods = mods.some((m) => m.installed && isStoryMod(m));
    if (game.game_id && hasInstalledStoryMods) {
      const onlineBtn = el("button", { type: "button", className: "btn btn-danger-outline btn-xs", "data-rollback-game": String(game.game_id), "aria-label": `🛡 Подготовить к онлайну — ${gLbl}`, textContent: "🛡 Подготовить к онлайну" });
      const execRollback = safeBtn(onlineBtn, async () => {
        const res = await api().apiJson("/api/mods/rollback-game", "POST", { game_id: String(game.game_id) });
        const failed = res && Array.isArray(res.failed) ? res.failed : [];
        if (failed.length > 0) {
          st.rollbackFailures.set(game.game_id, { failed, steamAppId: game.steam_app_id });
          const failedIds = failed.map((f) => (typeof f === "string" ? f : (f && f.mod_id) || "mod")).join(", ");
          notify(`⛔ НЕ ЗАХОДИТЕ В ONLINE! Не удалось откатить: ${failedIds}. Проверьте файлы игры в Steam/Epic.`, "error");
        } else {
          st.rollbackFailures.delete(game.game_id);
          notify(`Откачено модов: ${(res && res.rolled_back && res.rolled_back.length) || 0}, восстановлено файлов: ${(res && res.restored_files) || 0}.`);
        }
        emitModsUpdated();
        await refresh();
        if (failed.length > 0) return false;
      });
      if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.armInlineConfirm === "function") {
        window.DSB_WIDGETS.armInlineConfirm(onlineBtn, { confirmText: "Точно откатить все моды?", onConfirm: execRollback });
      } else {
        onlineBtn.addEventListener("click", async () => {
          if (await confirmDialogSafe({ title: "Откатить все моды?", body: `Удалить моды для «${game.name || game.game_id}» перед Online?`, okLabel: "Откатить", danger: true, triggerEl: onlineBtn })) await execRollback();
        });
      }
      cardBtns.push(onlineBtn);
    }
    if (game.game_id && (game.source === "user" || String(game.launcher || "").toLowerCase() === "manual")) {
      const delBtn = el("button", { type: "button", className: "btn btn-danger btn-xs", "data-delete-game": String(game.game_id), "aria-label": `Удалить — ${gLbl}`, textContent: "Удалить" });
      delBtn.addEventListener("click", safeBtn(delBtn, async () => {
        const ok = await confirmDialogSafe({
          title: "Удалить свою игру?", body: `Игра «${gLbl}» будет удалена из пользовательской библиотеки.`,
          okLabel: "Удалить", danger: true, triggerEl: delBtn,
        });
        if (!ok) return false;
        const gIdx = st.games.findIndex((x) => x && x.game_id === game.game_id);
        await api().apiJson(`/api/catalog/games/${encodeURIComponent(game.game_id)}`, "DELETE");
        notify(`Игра «${gLbl}» удалена из библиотеки.`);
        const dsb = window.DSB || api();
        if (dsb && typeof dsb.reloadProfilesAndGames === "function") dsb.reloadProfilesAndGames(true).catch(() => {});
        await refresh(); restoreListFocus("easy-games-list", Math.max(0, gIdx), "easy-games-search");
      }));
      cardBtns.push(delBtn);
    }
    kids.push(el("div", { className: "btn-row wrap" }, cardBtns));
    if (mainMods.length || loaderMods.length) {
      const bad = mods.some((m) => { const h = st.health.get(m.id); return m.installed && ((h && !h.healthy) || m.healthy === false); });
      const drawerKids = mainMods.map((m) => renderModRow(game, m, modNameById, installedModIds));
      if (loaderMods.length) {
        const lKey = `loaders:${game.game_id}`;
        const lDet = el("details", { className: "add-drawer easy-loaders-drawer mt-sm" }, [
          el("summary", { textContent: `🔧 Вспомогательные загрузчики (${loaderMods.length}) — нужны только для отдельных модов` }),
          el("div", { className: "drawer-body card-list" }, [
            el("p", { className: "hint", textContent: "Ставить отдельно не нужно, если выбранный DualSense-мод их не требует — смотрите блок «Требует» на карточке мода." }),
            ...loaderMods.map((m) => renderModRow(game, m, modNameById, installedModIds)),
          ]),
        ]);
        if (st.openDrawers.has(lKey)) lDet.open = true;
        lDet.addEventListener("toggle", () => { if (lDet.open) st.openDrawers.add(lKey); else st.openDrawers.delete(lKey); });
        drawerKids.push(lDet);
      }
      const sumTitle = mainMods.length ? `DualSense-моды (${mainMods.length})${bad ? " · ⚠ проверьте файлы" : ""}` : `Вспомогательные загрузчики (${loaderMods.length})`;
      const gKey = `game:${game.game_id}`;
      const gDet = el("details", { className: "add-drawer mt-sm" }, [
        el("summary", { textContent: sumTitle }),
        el("div", { className: "drawer-body card-list" }, drawerKids),
      ]);
      if (st.openDrawers.has(gKey)) gDet.open = true;
      gDet.addEventListener("toggle", () => { if (gDet.open) st.openDrawers.add(gKey); else st.openDrawers.delete(gKey); });
      kids.push(gDet);
    }
    return el("article", { className: "list-item", "data-game-id": game.game_id || "" }, kids);
  }
  function renderGamesList() {
    const list = $("easy-games-list");
    if (!list) return;
    const q = st.filter.trim().toLowerCase();
    const vis = st.games.filter((g) => {
      const mods = Array.isArray(g.mods) ? g.mods : [];
      if (st.facet === "mods" && !mods.some((m) => !isLoaderMod(m))) return false;
      if (st.facet === "installed" && !mods.some((m) => m.installed)) return false;
      if (st.facet === "native" && g.passthrough_mode !== "native_usb_yield") return false;
      if (st.facet === "user" && g.source !== "user" && String(g.launcher || "").toLowerCase() !== "manual") return false;
      return !q || `${g.name || ""} ${g.exe_name || ""} ${g.launcher || ""}`.toLowerCase().includes(q);
    });
    window.DSB.setText($("easy-games-count"), `Игр: ${vis.length}`);
    list.replaceChildren();
    if (!vis.length) {
      list.append(el("p", { className: "hint", textContent: st.games.length ? "По фильтру ничего не найдено." : "Нажмите «↻ Найти игры» или добавьте локальную папку через «📁 Папки игр»." }));
      return;
    }
    vis.forEach((g) => list.append(renderGameCard(g)));
  }
  function isCatalogNexusZip(m) {
    return Boolean(m && m.id && (m.tier === "nexusmods" || m.catalog_tier === "nexusmods" || m.tier === "tier2_nexus") && String(m.asset_type || "zip").toLowerCase() === "zip" && !m.requires_manual_exec && m.bridge_mode !== "hardware_dongle");
  }
  function rebuildNexusSelect() {
    const sel = $("easy-nexus-mod-select");
    if (!sel) return;
    const prev = sel.value || "auto", seen = new Set();
    sel.replaceChildren(el("option", { value: "auto", textContent: "Авто-определение по имени архива .zip с NexusMods" }));
    st.allMods = [];
    st.games.forEach((g) => (Array.isArray(g.mods) ? g.mods : []).forEach((m) => {
      if (!m || !m.id || seen.has(m.id)) return;
      seen.add(m.id); st.allMods.push(m); sel.append(el("option", { value: m.id, textContent: `${m.name || m.id} (${g.name || g.game_id})` }));
    }));
    st.catalogNexusMods.forEach((m) => {
      if (!m || !m.id || seen.has(m.id)) return;
      seen.add(m.id); st.allMods.push(m);
      sel.append(el("option", { value: m.id, textContent: `${m.name || m.id} (${Array.isArray(m.games) && m.games.length ? m.games[0] : "каталог"})` }));
    });
    sel.value = seen.has(prev) ? prev : "auto";
  }
  async function refresh() {
    if (!st.mounted || !api() || typeof api().apiJson !== "function") return false;
    const a = api(), listEl = $("easy-games-list"), myGen = ++st.refreshGen;
    st.refreshInFlight += 1;
    if (listEl) listEl.setAttribute("aria-busy", "true");
    try {
      const catFn = (window.DSB && typeof window.DSB.getModCatalogCached === "function")
        ? window.DSB.getModCatalogCached : (typeof a.getModCatalogCached === "function" ? a.getModCatalogCached : null);
      const [gRes, hRes, uRes, dRes, cRes] = await Promise.allSettled([
        a.apiJson("/api/easy/games/smart"), a.apiJson("/api/mods/health"),
        a.apiJson("/api/mods/updates"), a.apiJson("/api/easy/scan-dirs"),
        catFn ? catFn() : a.apiJson("/api/mods/catalog"),
      ]);
      if (myGen !== st.refreshGen) return true;
      let ok = true;
      if (gRes.status === "fulfilled" && gRes.value) st.games = Array.isArray(gRes.value.games) ? gRes.value.games : [];
      else if (gRes.status === "rejected") { ok = false; notify(errMsg(gRes.reason), "error"); }
      if (hRes.status === "fulfilled" && hRes.value) {
        st.health.clear();
        (Array.isArray(hRes.value.items) ? hRes.value.items : Array.isArray(hRes.value) ? hRes.value : []).forEach((x) => { if (x && x.mod_id) st.health.set(x.mod_id, x); });
      }
      if (uRes.status === "fulfilled" && uRes.value) {
        st.updates.clear();
        (Array.isArray(uRes.value.items) ? uRes.value.items : Array.isArray(uRes.value) ? uRes.value : []).forEach((x) => { if (x && x.mod_id) st.updates.set(x.mod_id, x); });
      }
      if (dRes.status === "fulfilled" && dRes.value) renderScanDirs(Array.isArray(dRes.value.dirs) ? dRes.value.dirs : []);
      if (cRes.status === "fulfilled" && cRes.value) {
        const mods = Array.isArray(cRes.value.mods) ? cRes.value.mods : Array.isArray(cRes.value) ? cRes.value : [];
        st.catalogNexusMods = mods.filter(isCatalogNexusZip);
      }
      rebuildNexusSelect(); renderGamesList(); return ok;
    } finally {
      st.refreshInFlight = Math.max(0, st.refreshInFlight - 1);
      if (listEl && st.refreshInFlight === 0) listEl.setAttribute("aria-busy", "false");
    }
  }
  function mount(host) {
    if (!host || st.mounted) return;
    st.mounted = true;
    const scanBtn = el("button", { id: "easy-btn-scan-games", type: "button", className: "btn btn-secondary btn-xs", textContent: "↻ Найти игры" });
    const addBtn = el("button", { id: "easy-btn-add-game", type: "button", className: "btn btn-secondary btn-xs", "aria-expanded": "false", "aria-controls": "easy-add-game-drawer", textContent: "+ Своя игра" });
    const dirsBtn = el("button", { id: "easy-btn-scan-dirs", type: "button", className: "btn btn-secondary btn-xs", "aria-expanded": "false", "aria-controls": "easy-scan-dirs-drawer", textContent: "📁 Папки игр" });
    const searchInp = el("input", { id: "easy-games-search", type: "text", placeholder: "Поиск по играм и лаунчерам…", "aria-label": "Поиск по установленным играм" });
    scanBtn.addEventListener("click", safeBtn(scanBtn, async () => { const ok = await refresh(); if (!ok) return false; notify("Библиотека игр и состояние модов обновлены."); }));
    addBtn.addEventListener("click", () => { const d = $("easy-add-game-drawer"); if (d) addBtn.setAttribute("aria-expanded", String(!d.classList.toggle("hidden"))); });
    dirsBtn.addEventListener("click", () => { const d = $("easy-scan-dirs-drawer"); if (d) dirsBtn.setAttribute("aria-expanded", String(!d.classList.toggle("hidden"))); });
    const announceFiltered = () => {
      if (st.filterAnnounceTimer) clearTimeout(st.filterAnnounceTimer);
      st.filterAnnounceTimer = setTimeout(() => { st.filterAnnounceTimer = null; const c = $("easy-games-count"); if (c && window.DSB && typeof window.DSB.announceLive === "function") { const num = String(c.textContent || "").replace(/^[^\d]+/, ""); window.DSB.announceLive(`Найдено игр: ${num || c.textContent}`); } }, 300);
    };
    searchInp.addEventListener("input", () => { st.filter = searchInp.value; renderGamesList(); announceFiltered(); });
    const facetDefs = [["all", "Все"], ["mods", "Есть моды"], ["installed", "Установлены"], ["native", "Родной USB"], ["user", "Свои"]];
    const facetBar = el("div", { id: "easy-games-facet-bar", className: "facet-bar btn-row wrap mt-sm", role: "group", "aria-label": "Фильтр библиотеки игр" });
    facetDefs.forEach(([key, lbl]) => {
      const b = el("button", { type: "button", className: "facet-chip", "aria-pressed": String(key === st.facet), "data-facet": key, textContent: lbl });
      b.addEventListener("click", () => {
        st.facet = key;
        Array.from(facetBar.children).forEach((c) => c.setAttribute("aria-pressed", String(c.getAttribute("data-facet") === st.facet)));
        renderGamesList(); announceFiltered();
      });
      facetBar.append(b);
    });
    if (window.DSB_WIDGETS && typeof window.DSB_WIDGETS.registerEscapeLayer === "function") {
      window.DSB_WIDGETS.registerEscapeLayer("easy-add-game", () => { const d = $("easy-add-game-drawer"); return Boolean(d && !d.classList.contains("hidden")); }, () => { const d = $("easy-add-game-drawer"); if (d) d.classList.add("hidden"); addBtn.setAttribute("aria-expanded", "false"); }, () => $("easy-btn-add-game"));
      window.DSB_WIDGETS.registerEscapeLayer("easy-scan-dirs", () => { const d = $("easy-scan-dirs-drawer"); return Boolean(d && !d.classList.contains("hidden")); }, () => { const d = $("easy-scan-dirs-drawer"); if (d) d.classList.add("hidden"); dirsBtn.setAttribute("aria-expanded", "false"); }, () => $("easy-btn-scan-dirs"));
    }
    const card = el("section", { id: "easy-games-card", className: "easy-card", "aria-label": "Игры и DualSense-моды" }, [
      el("div", { className: "easy-card-head" }, [
        el("h2", { textContent: "Мои игры и DualSense-моды" }),
        el("div", { className: "header-actions" }, [el("span", { id: "easy-games-count", className: "badge badge-info", textContent: "Игр: 0" }), scanBtn, addBtn, dirsBtn]),
      ]),
      el("p", { className: "hint", textContent: "Мост сам находит установленные игры, подбирает режим курков и показывает проверенные моды с подробным описанием и откатом в 1 клик." }),
      buildAddGameDrawer(), buildScanDirsDrawer(),
      el("div", { className: "easy-inline-form mt-sm" }, [searchInp]),
      facetBar,
      el("div", { id: "easy-games-list", className: "easy-game-grid" }),
      buildNexusDropzone(),
    ]);
    host.replaceChildren(buildOfferBanner(), buildUnknownBanner(), card);
    renderGamesList(); renderScanDirs([]);
  }
  function onStatus(status) {
    if (!status || typeof status !== "object") return;
    st.unknown = status.unknown_game_candidate || null;
    st.offer = status.mod_suggestion || null;
    renderUnknownBanner(); renderOfferBanner();
  }
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("dsb:mods-updated", (evt) => { if (!evt || !evt.detail || evt.detail.source !== "easy") refresh().catch(() => {}); });
  }
  window.DSB_EASY_GAMES = {
    mount, refresh, onStatus, matchNexusModByFilename,
    getState: () => ({ gamesCount: st.games.length, scanDirsCount: st.scanDirs.length, hasUnknownCandidate: Boolean(st.unknown), hasModSuggestion: Boolean(st.offer) }),
  };
})();
