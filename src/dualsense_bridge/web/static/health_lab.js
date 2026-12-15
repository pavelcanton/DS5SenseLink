/* DS5SenseLink v0.8.2 — FW2 F5 Controller Health Lab & Zero-PII Passport + F6 DSU Motion UDP Server (Strict CSP) */
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const DSU_DEFAULT_PORT = 26760, DSU_FORBIDDEN_PORT = 3240;
  const BENCH_BTN_IDS = new Set(["btn-health-off", "btn-health-l2", "btn-health-r2", "btn-health-both", "btn-health-rl", "btn-health-rr"]);
  const BENCH_DEFAULT_MSG = "Выберите тест триггера или вибромотора; Выкл (0x05) немедленно снимает нагрузку.";
  const BENCH_STANDBY_MSG = "Режим ожидания DualSense: подключите контроллер (или включите Mock-симулятор) для теста актуаторов.";
  let lastHealth = null, lastInput = null, lastDsuStatus = null, lastCanvasKey = "";
  let dsuPortDirty = false, dsuEditGen = 0, dsuInFlight = 0, benchWasLocked = false;
  const lTrail = [], rTrail = [];
  const fcMq = typeof window.matchMedia === "function" ? window.matchMedia("(forced-colors: active)") : null;
  const isStandbyMode = () => Boolean(window.DSB && typeof window.DSB.isProStandbyNoHw === "function" && window.DSB.isProStandbyNoHw(window.DSB.lastSnapshot));
  const isBenchLocked = () => Boolean(isStandbyMode() || (window.DSB && window.DSB.lastSnapshot && window.DSB.lastSnapshot.connected === false && !window.DSB.lastSnapshot.is_mock));
  const pushTrail = (arr, x, y) => {
    const prev = arr.length ? arr[arr.length - 1] : null; if (prev && Math.abs(prev[0] - x) < 0.015 && Math.abs(prev[1] - y) < 0.015) return;
    arr.push([x, y]); if (arr.length > 16) arr.shift();
  };
  const unwrap = (res, key) => (res && typeof res === "object" && key in res ? res[key] : res);
  const finiteNum = (val, fallback = 0) => {
    if (val === null || val === undefined || val === "" || typeof val === "boolean") return fallback;
    const n = Number(val); return Number.isFinite(n) ? n : fallback;
  };
  const normAxis = (raw) => Math.max(-1, Math.min(1, (finiteNum(raw, 128) - 128) / 127));
  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "className") node.className = v; else if (k === "textContent") node.textContent = v;
      else if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") { node.setAttribute(k, String(v)); }
    }); children.forEach((c) => { if (c !== null && c !== undefined) node.append(c); });
    return node;
  }
  // --- F5: HIDPI CIRCULARITY & STICK CENTER CANVAS ---
  function drawOneStickPlot(ctx, cx, cy, r, title, accent, stick, liveX, liveY, trail, pal) {
    const fc = !!(pal && pal.forced), isLight = !!(pal && pal.isLight);
    const colAccent = fc ? pal.accent : accent;
    const colText = fc ? pal.text : (isLight ? "#334155" : "#94a3b8"); ctx.save();
    const ring = (rad, stroke, lw, lightStroke) => {
      ctx.strokeStyle = fc ? pal.text : (isLight && lightStroke ? lightStroke : stroke);
      ctx.lineWidth = lw;
      ctx.beginPath(); ctx.arc(cx, cy, rad, 0, Math.PI * 2); ctx.stroke();
    };
    ring(r * 0.05, "rgba(251, 191, 36, 0.50)", 1, "rgba(180, 83, 9, 0.55)");
    ring(r * 0.5, "rgba(148, 163, 184, 0.24)", 1, "rgba(51, 65, 85, 0.24)");
    ring(r, "rgba(148, 163, 184, 0.64)", 1.4, "rgba(51, 65, 85, 0.56)");
    ctx.strokeStyle = fc ? pal.text : (isLight ? "rgba(51, 65, 85, 0.24)" : "rgba(148, 163, 184, 0.28)");
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(cx - r - 4, cy); ctx.lineTo(cx + r + 4, cy);
    ctx.moveTo(cx, cy - r - 4); ctx.lineTo(cx, cy + r + 4);
    ctx.stroke();
    const sectors = Array.isArray(stick.sector_radii) && stick.sector_radii.length === 36 ? stick.sector_radii : [];
    const stepRad = (Math.PI * 2) / 36;
    for (let i = 0; i < sectors.length; i += 1) {
      const rad = Math.max(0, Math.min(1.16, finiteNum(sectors[i], 0)));
      if (rad <= 0.01) continue;
      const err = Math.abs(rad - 1.0);
      const a0 = i * stepRad, a1 = (i + 1) * stepRad;
      const secStroke = fc ? pal.accent : err <= 0.08 ? (isLight ? "#059669" : "#10b981") : err <= 0.16 ? (isLight ? "#b45309" : "#f59e0b") : (isLight ? "#be123c" : "#f43f5e");
      if (!fc) {
        ctx.fillStyle = err <= 0.08 ? "rgba(16, 185, 129, 0.22)" : err <= 0.16 ? "rgba(245, 158, 11, 0.24)" : "rgba(244, 63, 94, 0.26)";
        ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, rad * r, a0, a1); ctx.closePath(); ctx.fill();
      }
      ctx.strokeStyle = secStroke; ctx.lineWidth = fc ? 2 : 1.8;
      ctx.beginPath(); ctx.arc(cx, cy, rad * r, a0, a1); ctx.stroke();
    }
    if (trail && trail.length > 1) {
      ctx.strokeStyle = fc ? pal.text : (isLight ? "rgba(51, 65, 85, 0.34)" : "rgba(148, 163, 184, 0.38)");
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      trail.forEach((pt, idx) => {
        const m = Math.hypot(pt[0], pt[1]), s = m > 1.2 ? 1.2 / m : 1;
        const tx = cx + pt[0] * s * r, ty = cy + pt[1] * s * r;
        if (idx === 0) ctx.moveTo(tx, ty); else ctx.lineTo(tx, ty);
      });
      ctx.stroke();
    }
    const rawMag = Math.hypot(liveX, liveY), vScale = rawMag > 1.2 ? 1.2 / rawMag : 1;
    const vx = cx + liveX * vScale * r, vy = cy + liveY * vScale * r;
    ctx.strokeStyle = colAccent; ctx.lineWidth = 2.2;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(vx, vy); ctx.stroke();
    ctx.fillStyle = colAccent;
    ctx.beginPath(); ctx.arc(vx, vy, 4.4, 0, Math.PI * 2); ctx.fill();
    // Draw amber rest-center reticle AFTER live stick dot so drift is never hidden at center
    const restX = cx + Math.max(-1, Math.min(1, finiteNum(stick.center_x, 0))) * r;
    const restY = cy + Math.max(-1, Math.min(1, finiteNum(stick.center_y, 0))) * r;
    ctx.strokeStyle = fc ? pal.text : (isLight ? "#b45309" : "#fbbf24");
    ctx.lineWidth = 1.8;
    ctx.beginPath(); ctx.arc(restX, restY, 5.2, 0, Math.PI * 2); ctx.stroke();
    ctx.textAlign = "center";
    ctx.fillStyle = fc ? pal.text : (isLight ? "#0f172a" : "#e2e8f0");
    ctx.font = "600 11.5px system-ui, sans-serif";
    ctx.fillText(title, cx, 20);
    ctx.fillStyle = colText;
    ctx.font = "10.5px ui-monospace, Consolas, monospace";
    const en = Boolean(window.DSB_I18N && window.DSB_I18N.getLang() === "en");
    ctx.fillText(`${en ? "Drift" : "Дрейф"} ${finiteNum(stick.drift_pct).toFixed(1)}% · ${en ? "Err" : "Ош."} ${finiteNum(stick.circularity_error_pct).toFixed(1)}% · ${finiteNum(stick.sectors_covered)}/36`, cx, 222);
    ctx.restore();
  }
  function drawStickCanvas(force = false) {
    const doctorTab = $("tab-doctor"), canvas = $("health-stick-canvas");
    if (!canvas || (!force && doctorTab && doctorTab.hidden) || canvas._dsbCssW === 0
      || (document.documentElement && document.documentElement.dataset && document.documentElement.dataset.uiMode === "simple")) return;
    const sticks = (lastHealth && (lastHealth.sticks || (lastHealth.metrics && lastHealth.metrics.sticks))) || {};
    const ls = sticks.left || {}, rs = sticks.right || {}, inp = lastInput || {};
    const lx = normAxis(inp.lx), ly = normAxis(inp.ly), rx = normAxis(inp.rx), ry = normAxis(inp.ry);
    const forcedColors = Boolean(fcMq && fcMq.matches);
    const theme = (document.documentElement && typeof document.documentElement.getAttribute === "function" && document.documentElement.getAttribute("data-theme")) || "dark";
    const lang = (window.DSB_I18N && window.DSB_I18N.getLang()) || "ru";
    const key = `${theme}|${lang}|${forcedColors}|${window.devicePixelRatio || 1}|${lx.toFixed(2)},${ly.toFixed(2)},${rx.toFixed(2)},${ry.toFixed(2)}|`
      + `${ls.sectors_covered || 0},${ls.drift_pct || 0},${ls.circularity_error_pct || 0},${ls.center_x || 0},${ls.center_y || 0}|`
      + `${rs.sectors_covered || 0},${rs.drift_pct || 0},${rs.circularity_error_pct || 0},${rs.center_x || 0},${rs.center_y || 0}|${lTrail.length},${rTrail.length}`;
    if (!force && key === lastCanvasKey) return;
    lastCanvasKey = key;
    const w = 640, h = 250;
    const ctx = window.DSB && typeof window.DSB.syncCanvasDpr === "function"
      ? window.DSB.syncCanvasDpr(canvas, w, h) : canvas.getContext("2d");
    if (!ctx) return;
    const pal = window.DSB && typeof window.DSB.getCanvasPalette === "function"
      ? window.DSB.getCanvasPalette(canvas)
      : { forced: forcedColors, isLight: theme === "light", bg: theme === "light" ? "#f8fafd" : "#070c18", text: theme === "light" ? "#334155" : "#94a3b8", accent: "#56ccf2" };
    ctx.clearRect(0, 0, w, h);
    if (pal.forced || pal.isLight) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, w, h); }
    drawOneStickPlot(ctx, 165, 114, 64, lang === "en" ? "Left Stick (L)" : "Левый стик (L)", pal.isLight ? "#0369a1" : "#56ccf2", ls, lx, ly, lTrail, pal);
    drawOneStickPlot(ctx, 475, 114, 64, lang === "en" ? "Right Stick (R)" : "Правый стик (R)", pal.isLight ? "#be123c" : "#fb7185", rs, rx, ry, rTrail, pal);
    ctx.textAlign = "center";
    ctx.fillStyle = pal.forced ? pal.text : (pal.isLight ? "#334155" : "#94a3b8");
    ctx.font = "10.5px system-ui, sans-serif";
    ctx.fillText(lang === "en" ? "Rings 5% / 0.5 / 1.0 · 36 sectors (≤8% / ≤16% / >16%) · Amber: rest center" : "Кольца 5% / 0.5 / 1.0 · 36 секторов (≤8% / ≤16% / >16%) · Жёлтый: центр покоя", w / 2, 241);
  }
  function renderImuSample(sample) {
    if (!sample || typeof sample !== "object") return;
    const g = Array.isArray(sample.gyro_dps) && sample.gyro_dps.length >= 3 ? sample.gyro_dps : null;
    const a = Array.isArray(sample.accel_g) && sample.accel_g.length >= 3 ? sample.accel_g : null;
    if (g) window.DSB.setText($("dsu-m-gyro"), `P ${finiteNum(g[0]).toFixed(1)} · Y ${finiteNum(g[1]).toFixed(1)} · R ${finiteNum(g[2]).toFixed(1)} °/с`);
    if (a) window.DSB.setText($("dsu-m-accel"), `X ${finiteNum(a[0]).toFixed(2)} · Y ${finiteNum(a[1]).toFixed(2)} · Z ${finiteNum(a[2]).toFixed(2)} g`);
  }
  function syncBenchStandbyUi() {
    const locked = isBenchLocked();
    if (!locked && !benchWasLocked) return;
    BENCH_BTN_IDS.forEach((id) => {
      const btn = $(id);
      if (!btn) return;
      if (locked) { btn.disabled = true; window.DSB.setAttr(btn, "title", "Недоступно в режиме ожидания: подключите DualSense"); }
      else if (benchWasLocked) { btn.disabled = false; btn.removeAttribute("title"); }
    });
    const stEl = $("health-bench-status");
    if (stEl) {
      if (locked) window.DSB.setText(stEl, BENCH_STANDBY_MSG);
      else if (benchWasLocked && stEl.textContent === BENCH_STANDBY_MSG) window.DSB.setText(stEl, BENCH_DEFAULT_MSG);
    }
    benchWasLocked = locked;
  }
  function localizeHealthAdvice(msg) {
    return window.DSB_RU && typeof window.DSB_RU.translateHealthAdvice === "function"
      ? window.DSB_RU.translateHealthAdvice(msg) : msg;
  }
  function renderHealthLab(raw) {
    const rawHl = unwrap(raw, "health_lab");
    if (!rawHl || typeof rawHl !== "object") return;
    const hl = (isStandbyMode() && typeof window.DSB.maskStandbySnapshot === "function")
      ? window.DSB.maskStandbySnapshot({ health_lab: rawHl }).health_lab : rawHl;
    lastHealth = hl;
    const polling = hl.polling || (hl.metrics && hl.metrics.polling) || {};
    const sticks = hl.sticks || (hl.metrics && hl.metrics.sticks) || {};
    const ls = sticks.left || {};
    const rs = sticks.right || {};
    const imuCal = Boolean(hl.imu_calibrated !== undefined ? hl.imu_calibrated : (hl.imu_calibration && hl.imu_calibration.available));
    window.DSB.setText($("health-m-hz"), `${finiteNum(polling.effective_hz).toFixed(1)} Гц`);
    window.DSB.setText($("health-m-pct"), `${finiteNum(polling.p50_ms).toFixed(2)} / ${finiteNum(polling.p95_ms).toFixed(2)} / ${finiteNum(polling.p99_ms).toFixed(2)} мс`);
    window.DSB.setText($("health-m-drops"), `${finiteNum(polling.rf_drop_pct).toFixed(2)}%`);
    window.DSB.setText($("health-m-jitter"), `${finiteNum(polling.os_jitter_p95_ms).toFixed(2)} мс`);
    window.DSB.setText($("health-m-imu"), imuCal ? "Активна (0x05)" : "Стандартная");
    const imuBadge = $("health-imu-badge");
    window.DSB.setText(imuBadge, imuCal ? "IMU 0x05: Активна" : "IMU 0x05: Стандарт");
    window.DSB.setClass(imuBadge, imuCal ? "badge badge-ok" : "badge badge-warn");
    const intervals = Number.isFinite(Number(polling.intervals))
      ? Number(polling.intervals)
      : (Number.isFinite(Number(polling.samples)) ? Number(polling.samples) : 0);
    const rawGrade = hl.grade || (intervals < 50 ? "insufficient_data" : "");
    const gInfo = window.DSB_RU && typeof window.DSB_RU.formatGradeBadge === "function"
      ? window.DSB_RU.formatGradeBadge(rawGrade) : { text: rawGrade || "Сбор данных", cls: "badge-info" };
    const bdm = window.DSB.lastSnapshot && window.DSB.lastSnapshot.board_revision && window.DSB.lastSnapshot.board_revision.bdm_revision;
    ["health-grade-badge", "hl-grade-badge"].forEach((bid) => {
      const badgeEl = $(bid);
      if (!badgeEl) return;
      window.DSB.setText(badgeEl, bdm ? `${gInfo.text} · ${bdm}` : gInfo.text);
      window.DSB.setClass(badgeEl, `badge ${gInfo.cls}`);
    });
    const adviceItems = Array.isArray(hl.advice)
      ? hl.advice.filter((a) => typeof a === "string" && a.trim()).map(localizeHealthAdvice) : [];
    const adviceKey = adviceItems.join("\n");
    ["health-advice-list", "hl-advice-list"].forEach((aid) => {
      const box = $(aid);
      if (!box) return;
      if (box._dsbAdviceKey !== adviceKey) {
        box._dsbAdviceKey = adviceKey;
        box.replaceChildren(...adviceItems.map((msg) => el("li", { textContent: msg })));
      }
      box.classList.toggle("hidden", adviceItems.length === 0);
    });
    window.DSB.setText($("health-m-ls"), `Дрейф ${finiteNum(ls.drift_pct).toFixed(1)}% · Ош. ${finiteNum(ls.circularity_error_pct).toFixed(1)}% · Отскок ${finiteNum(ls.snapback_count)}`);
    window.DSB.setText($("health-m-rs"), `Дрейф ${finiteNum(rs.drift_pct).toFixed(1)}% · Ош. ${finiteNum(rs.circularity_error_pct).toFixed(1)}% · Отскок ${finiteNum(rs.snapback_count)}`);
    renderImuSample(hl.imu_sample);
    drawStickCanvas();
  }
  function currentHealthSampleCount() {
    const polling = lastHealth && (lastHealth.polling || (lastHealth.metrics && lastHealth.metrics.polling)) || {};
    const iv = Number(polling.intervals ?? polling.samples ?? 0);
    return Number.isFinite(iv) ? iv : 0;
  }
  async function runHealthReset() {
    if (currentHealthSampleCount() > 0) {
      if (!window.DSB_WIDGETS || typeof window.DSB_WIDGETS.confirmDialog !== "function") {
        window.DSB.showAlert("Окно подтверждения недоступно — сброс Health Lab отменён для безопасности.", "error");
        return false;
      }
      const ok = await window.DSB_WIDGETS.confirmDialog({
        title: "Сбросить данные замеров?", okLabel: "Сбросить", danger: true,
        body: "Накопленные замеры частоты опроса, дрейфа стиков и круговой ошибки будут очищены.",
      });
      if (!ok) return false;
    }
    lTrail.length = 0; rTrail.length = 0;
    renderHealthLab(await window.DSB.apiJson("/api/health-lab/reset", "POST", {}));
    drawStickCanvas(true);
    window.DSB.setText($("health-bench-status"), isBenchLocked() ? BENCH_STANDBY_MSG : "Счётчики Health Lab и сектора круговой диаграммы сброшены.");
    window.DSB.showAlert("Health Lab сброшен.");
  }
  async function fetchPassport() {
    const res = await window.DSB.apiJson("/api/health-lab/passport");
    const passportObj = unwrap(res, "passport") || res || {};
    const markdown = (res && typeof res.markdown === "string" && res.markdown) ? res.markdown : JSON.stringify(passportObj, null, 2);
    window.DSB.setText($("health-passport-out"), markdown);
    return { passport: passportObj, markdown };
  }
  function buildHealthLabCard() {
    const benchSteps = [
      ["btn-health-off", "off", "Выкл (0x05)"], ["btn-health-l2", "l2_soft", "L2 Мягко (0x21)"],
      ["btn-health-r2", "r2_soft", "R2 Мягко (0x21)"], ["btn-health-both", "both_medium", "Оба средне"],
      ["btn-health-rl", "rumble_left", "Вибро L"], ["btn-health-rr", "rumble_right", "Вибро R"],
    ];
    const benchBtns = benchSteps.map(([id, step, label]) => {
      const btn = el("button", { id, type: "button", className: "btn btn-secondary btn-xs", textContent: label });
      btn.addEventListener("click", window.DSB.safeButtonAction(btn, async () => {
        if (isBenchLocked()) { window.DSB.setText($("health-bench-status"), BENCH_STANDBY_MSG); window.DSB.showAlert(BENCH_STANDBY_MSG, "warn"); return false; }
        await window.DSB.apiJson("/api/health-lab/actuator-bench", "POST", { step });
        const msg = `Actuator Bench: отправлен безопасный шаг ${label} (${step}).`;
        window.DSB.setText($("health-bench-status"), msg);
        window.DSB.showAlert(msg);
      }));
      return btn;
    });
    const btnReset = el("button", { id: "btn-health-reset", type: "button", className: "btn btn-danger-outline btn-xs", textContent: "Сбросить замеры" });
    btnReset.addEventListener("click", window.DSB.safeButtonAction(btnReset, runHealthReset));
    const btnShowPass = el("button", { id: "btn-health-passport", type: "button", className: "btn btn-primary btn-xs", textContent: "Показать паспорт" });
    const btnCopyMd = el("button", { id: "btn-health-copy-md", type: "button", className: "btn btn-secondary btn-xs", textContent: "Копировать Markdown" });
    const btnDlJson = el("button", { id: "btn-health-dl-json", type: "button", className: "btn btn-secondary btn-xs", textContent: "Скачать JSON" });
    btnShowPass.addEventListener("click", window.DSB.safeButtonAction(btnShowPass, async () => {
      await fetchPassport();
      window.DSB.showAlert("Zero-PII Health Passport сформирован (без MAC, серийника и локальных путей).");
    }));
    btnCopyMd.addEventListener("click", window.DSB.safeButtonAction(btnCopyMd, async () => {
      const data = await fetchPassport();
      let copied = false;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        try { await navigator.clipboard.writeText(data.markdown); copied = true; } catch (_err) { copied = false; }
      }
      if (!copied) {
        const ta = el("textarea", { className: "sr-only", "aria-hidden": "true", readonly: "" });
        ta.value = data.markdown; document.body.append(ta); ta.focus(); ta.select();
        try { copied = typeof document.execCommand === "function" && Boolean(document.execCommand("copy")); } catch (_err) { copied = false; }
        ta.remove();
      }
      window.DSB.showAlert(copied ? "Zero-PII Markdown паспорт скопирован в буфер обмена." : "Буфер обмена недоступен — скопируйте текст из поля ниже.", copied ? "info" : "warn");
      if (!copied) return false;
    }));
    btnDlJson.addEventListener("click", window.DSB.safeButtonAction(btnDlJson, async () => {
      const data = await fetchPassport();
      const url = URL.createObjectURL(new Blob([JSON.stringify(data.passport, null, 2)], { type: "application/json" }));
      const link = el("a", { href: url, download: "dualsense-health-passport.json", className: "hidden" });
      document.body.append(link);
      try { link.click(); } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
      window.DSB.showAlert("Файл dualsense-health-passport.json (Zero-PII) сохранён.");
    }));
    return el("article", { id: "fw2-health-card", className: "card fw2-card mt-1" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "Лаборатория здоровья геймпада и Zero-PII паспорт" }),
        el("div", { className: "header-actions" }, [
          el("span", { className: "badge badge-ok", textContent: "Только чтение · 0 записей NVS · Zero-PII" }),
          el("span", { id: "health-grade-badge", className: "badge badge-info", textContent: "Сбор данных" }),
          el("span", { id: "health-imu-badge", className: "badge badge-warn", textContent: "IMU 0x05: Стандарт" }),
        ]),
      ]),
      el("p", { className: "hint", textContent: "Диагностика опроса HID, дрейфа, круговой ошибки (36 секторов), отскока и безопасный тест актуаторов. Никогда не пишет в NVS/EEPROM контроллера." }),
      el("div", { className: "metrics-row" }, [
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Частота опроса" }), el("strong", { id: "health-m-hz", textContent: "0.0 Гц" })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "p50 / p95 / p99" }), el("strong", { id: "health-m-pct", textContent: "0.00 / 0.00 / 0.00 мс" })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Потери пакетов %" }), el("strong", { id: "health-m-drops", textContent: "0.00%" })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Джиттер ОС p95" }), el("strong", { id: "health-m-jitter", textContent: "0.00 мс" })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Калибровка IMU 0x05" }), el("strong", { id: "health-m-imu", textContent: "Стандартная" })]),
      ]),
      el("div", { className: "metrics-row" }, [
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Левый стик (дрейф / круг / отскок)" }), el("strong", { id: "health-m-ls", textContent: "Дрейф 0.0% · Ош. 0.0% · Отскок 0" })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Правый стик (дрейф / круг / отскок)" }), el("strong", { id: "health-m-rs", textContent: "Дрейф 0.0% · Ош. 0.0% · Отскок 0" })]),
      ]),
      el("ul", { id: "health-advice-list", className: "hl-advice-list hidden", "aria-label": "Рекомендации Health Lab" }),
      el("canvas", { id: "health-stick-canvas", className: "fw2-health-canvas", width: "640", height: "250", role: "img", "aria-label": "Круговой график калибровки и смещения центра левого и правого стиков" }),
      el("hr", { className: "divider" }),
      el("h3", { textContent: "Безопасный тест курков и моторов (только 0x05 / 0x21)" }),
      el("div", { className: "btn-row wrap" }, benchBtns),
      el("div", { className: "health-reset-bar" }, [btnReset]),
      el("p", { id: "health-bench-status", className: "fw2-inline-status mt-sm", role: "status", "aria-live": "polite", textContent: BENCH_DEFAULT_MSG }),
      el("hr", { className: "divider" }),
      el("h3", { textContent: "Zero-PII паспорт здоровья (безопасно для отчётов и багрепортов)" }),
      el("div", { className: "btn-row wrap" }, [btnShowPass, btnCopyMd, btnDlJson]),
      el("pre", { id: "health-passport-out", className: "code-out fw2-passport-out", tabindex: "0", "aria-label": "Предпросмотр Zero-PII паспорта контроллера", textContent: "Нажмите «Показать паспорт» для генерации Zero-PII отчёта (MAC, серийный номер и локальные пути исключены)." }),
    ]);
  }
  // --- F6: CEMUHOOK / DSU MOTION UDP SERVER (:26760) ---
  function validateDsuPort(rawVal) {
    const trimmed = String(rawVal ?? "").trim();
    const port = Number(trimmed);
    const warnEl = $("dsu-port-warn");
    const inp = $("dsu-port-input");
    let errMsg = "";
    if (!/^\d+$/.test(trimmed) || !Number.isInteger(port) || port < 1 || port > 65535) {
      errMsg = "Укажите целый UDP-порт в диапазоне 1..65535 (по умолчанию 26760).";
    } else if (port === DSU_FORBIDDEN_PORT) {
      errMsg = "Порт 3240 зарезервирован (RuDesktop) и запрещён политикой изоляции! Выберите другой порт (напр. 26760).";
    }
    if (warnEl) {
      window.DSB.setText(warnEl, errMsg);
      warnEl.classList.toggle("hidden", !errMsg);
    }
    if (inp) {
      inp.classList.toggle("fw2-input-invalid", Boolean(errMsg));
      window.DSB.setAttr(inp, "aria-invalid", errMsg ? "true" : "false");
    }
    return { valid: !errMsg, port, error: errMsg };
  }
  function renderDsuStatus(raw, forceSync = false) {
    const st = unwrap(raw, "dsu");
    if (!st || typeof st !== "object") return;
    lastDsuStatus = st;
    const running = Boolean(st.running);
    const port = finiteNum(st.port, DSU_DEFAULT_PORT);
    const badge = $("dsu-status-badge");
    window.DSB.setText(badge, running ? `DSU :${port} активен` : "Остановлен");
    window.DSB.setClass(badge, running ? "badge badge-ok" : "badge badge-info");
    window.DSB.setText($("dsu-m-port"), String(port));
    window.DSB.setText($("dsu-m-clients"), String(st.active_clients ?? 0));
    window.DSB.setText($("dsu-m-sent"), String(st.packets_sent ?? 0));
    window.DSB.setText($("dsu-m-badcrc"), String(st.bad_crc_dropped ?? 0));
    if (!forceSync && (dsuPortDirty || dsuInFlight > 0)) return;
    const inp = $("dsu-port-input");
    if (inp && (forceSync || document.activeElement !== inp) && String(inp.value) !== String(port)) {
      inp.value = String(port);
      validateDsuPort(inp.value);
    }
  }
  function buildDsuCard() {
    const inpPort = el("input", {
      id: "dsu-port-input", type: "number", min: "1", max: "65535", step: "1",
      value: String(DSU_DEFAULT_PORT), "aria-describedby": "dsu-port-warn", "aria-invalid": "false",
    });
    const btnStart = el("button", { id: "btn-dsu-start", type: "button", className: "btn btn-primary btn-xs", textContent: "Запустить сервер DSU" });
    const btnStop = el("button", { id: "btn-dsu-stop", type: "button", className: "btn btn-danger btn-xs", textContent: "Остановить" });
    const onPortEdit = () => { dsuPortDirty = true; dsuEditGen += 1; validateDsuPort(inpPort.value); };
    inpPort.addEventListener("input", onPortEdit);
    inpPort.addEventListener("change", onPortEdit);
    btnStart.addEventListener("click", window.DSB.safeButtonAction(btnStart, async () => {
      const check = validateDsuPort(inpPort.value);
      if (!check.valid) throw new Error(check.error);
      const gen = dsuEditGen;
      dsuInFlight += 1;
      let res = null;
      try {
        res = await window.DSB.apiJson("/api/dsu/start", "POST", { host: "127.0.0.1", port: check.port });
        if (dsuEditGen === gen) dsuPortDirty = false;
      } catch (err) {
        if (dsuEditGen === gen) dsuPortDirty = false;
        dsuInFlight = Math.max(0, dsuInFlight - 1);
        const fb = lastDsuStatus || (window.DSB.lastSnapshot && window.DSB.lastSnapshot.dsu);
        if (dsuInFlight === 0 && dsuEditGen === gen && fb) renderDsuStatus(fb, true);
        throw err;
      }
      dsuInFlight = Math.max(0, dsuInFlight - 1);
      renderDsuStatus(res, dsuInFlight === 0 && dsuEditGen === gen);
      window.DSB.showAlert(`CemuHook / DSU Motion UDP Server запущен на 127.0.0.1:${check.port}.`);
    }));
    btnStop.addEventListener("click", window.DSB.safeButtonAction(btnStop, async () => {
      renderDsuStatus(await window.DSB.apiJson("/api/dsu/stop", "POST", {}));
      window.DSB.showAlert("DSU Motion UDP Server остановлен.");
    }));
    return el("article", { id: "fw2-dsu-card", className: "card fw2-card mt-1" }, [
      el("div", { className: "card-header" }, [
        el("h2", { textContent: "Сервер гироскопа CemuHook / DSU UDP (:26760)" }),
        el("div", { className: "header-actions" }, [
          el("span", { className: "badge badge-accent", textContent: "127.0.0.1 · Zero-NVS" }),
          el("span", { id: "dsu-status-badge", className: "badge badge-info", role: "status", "aria-live": "polite", textContent: "Остановлен" }),
        ]),
      ]),
      el("p", { className: "hint", textContent: "Dolphin / Cemu / Yuzu / Ryujinx / Steam → 127.0.0.1:26760 (только loopback, калибровка IMU 0x05 read-only, 0 записей NVS)." }),
      el("div", { className: "metrics-row" }, [
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Порт UDP" }), el("strong", { id: "dsu-m-port", textContent: String(DSU_DEFAULT_PORT) })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Активных клиентов" }), el("strong", { id: "dsu-m-clients", textContent: "0" })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Отправлено пак." }), el("strong", { id: "dsu-m-sent", textContent: "0" })]),
        el("div", { className: "metric" }, [el("span", { className: "metric-label", textContent: "Отброшено (ошибка CRC)" }), el("strong", { id: "dsu-m-badcrc", textContent: "0" })]),
      ]),
      el("div", { className: "fw2-imu-grid" }, [
        el("div", { className: "fw2-imu-chip" }, [
          el("span", { className: "metric-label", textContent: "Калиброванный гироскоп (Pitch / Yaw / Roll)" }),
          el("strong", { id: "dsu-m-gyro", className: "fw2-imu-val", textContent: "P — · Y — · R — °/с" }),
        ]),
        el("div", { className: "fw2-imu-chip" }, [
          el("span", { className: "metric-label", textContent: "Калиброванный акселерометр (X / Y / Z)" }),
          el("strong", { id: "dsu-m-accel", className: "fw2-imu-val", textContent: "X — · Y — · Z — g" }),
        ]),
      ]),
      el("div", { className: "form-grid mt-sm" }, [
        el("label", { for: "dsu-port-input", className: "field-wide" }, [document.createTextNode("UDP-порт DSU (1..65535; порт 3240 зарезервирован)"), inpPort]),
      ]),
      el("p", { id: "dsu-port-warn", className: "warn-note hidden", role: "status", "aria-live": "polite", textContent: "" }),
      el("div", { className: "btn-row wrap" }, [btnStart, btnStop]),
    ]);
  }
  function handleSnapshot(evt) {
    const snap = evt && evt.detail;
    if (!snap) return;
    syncBenchStandbyUi();
    if (snap.input) {
      lastInput = snap.input;
      pushTrail(lTrail, normAxis(snap.input.lx), normAxis(snap.input.ly));
      pushTrail(rTrail, normAxis(snap.input.rx), normAxis(snap.input.ry));
    }
    if (snap.health_lab) renderHealthLab(snap.health_lab);
    else if (snap.input) drawStickCanvas();
    if (snap.dsu) renderDsuStatus(snap.dsu);
  }
  function handleTabChange(evt) {
    if (evt && evt.detail && evt.detail.tab === "doctor") drawStickCanvas(true);
  }
  window.DSB_HEALTH = {
    update: (snap) => handleSnapshot({ detail: snap }),
    render: renderHealthLab,
  };
  function bootHealthLab() {
    if (!window.DSB) return;
    const prevKeepDisabled = window.DSB.shouldKeepDisabled;
    window.DSB.shouldKeepDisabled = (btn) => Boolean(
      (typeof prevKeepDisabled === "function" && prevKeepDisabled(btn))
      || (btn && BENCH_BTN_IDS.has(btn.id) && isBenchLocked()),
    );
    const doctorTab = $("tab-doctor");
    if (doctorTab) {
      const existingHealth = $("fw2-health-card"), healthCard = buildHealthLabCard();
      if (existingHealth) existingHealth.replaceWith(healthCard); else doctorTab.append(healthCard);
      drawStickCanvas();
      window.DSB.apiJson("/api/health-lab/summary").then((res) => { if (window.DSB.lastSnapshot && !lastHealth) renderHealthLab(res); }).catch(() => {});
    } else {
      const preReset = $("btn-health-reset");
      if (preReset) preReset.addEventListener("click", window.DSB.safeButtonAction(preReset, runHealthReset));
    }
    const telemetryTab = $("tab-telemetry");
    if (telemetryTab) {
      const existingDsu = $("fw2-dsu-card"), dsuCard = buildDsuCard();
      if (existingDsu) existingDsu.replaceWith(dsuCard); else telemetryTab.append(dsuCard);
      window.DSB.apiJson("/api/dsu/status").then((res) => { if (!lastDsuStatus && dsuEditGen === 0) renderDsuStatus(res); }).catch(() => {});
    }
    window.addEventListener("dsb:snapshot", handleSnapshot);
    window.addEventListener("dsb:tab-change", handleTabChange);
    window.addEventListener("dsb:theme-change", () => { lastCanvasKey = ""; drawStickCanvas(); }); window.addEventListener("dsb:lang-change", () => { lastCanvasKey = ""; if (lastHealth) renderHealthLab(lastHealth); else drawStickCanvas(true); });
    window.addEventListener("dsb:ui-mode-change", (e) => { if (e && e.detail && e.detail.mode === "pro") { lastCanvasKey = ""; drawStickCanvas(); } });
    if (window.DSB.lastSnapshot) handleSnapshot({ detail: window.DSB.lastSnapshot });
  }
  if (document.readyState === "loading") window.addEventListener("DOMContentLoaded", bootHealthLab);
  else bootHealthLab();
})();
