/* DS5SenseLink v0.8.3 — Native OBS / Streamer Transparent HUD Overlay (Strict CSP, zero inline styles) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const VALID_SECTIONS = new Set(["triggers", "haptics", "gyro", "battery", "pad"]);
  const VALID_LAYOUTS = new Set(["full", "compact", "minimal", "bar", "strip"]);
  const VALID_THEMES = new Set(["dark", "light", "glass", "minimal", "esports", "chroma"]);
  const OPACITY_BUCKETS = [0, 25, 50, 75, 90, 100];
  const SCALE_BUCKETS = [75, 85, 100, 115, 125, 150];
  const LABELS = {
    en: {
      offline: "OFFLINE", reconnecting: "RECONNECTING", bat: "BAT", batErr: "BAT ERR",
      paused: "PAUSED", idle: "IDLE", yield: "YIELD", act: "ACT", defaultProfile: "DEFAULT",
      triggers: "TRIGGERS L2 / R2", haptics: "VCM HAPTICS", gyro: "GYRO / TILT", pad: "INPUT PAD",
    },
    ru: {
      offline: "ОЖИДАНИЕ", reconnecting: "ПОДКЛЮЧЕНИЕ", bat: "ЗАРЯД", batErr: "ЗАРЯД ОШ.",
      paused: "ПАУЗА", idle: "ПОКОЙ", yield: "УСТУПКА", act: "АКТ", defaultProfile: "По умолчанию",
      triggers: "КУРКИ L2 / R2", haptics: "VCM ХАПТИКА", gyro: "ГИРОСКОП", pad: "ГЕЙМПАД",
    },
  };
  const ARIA_RU = {
    "hud-root": "Оверлей телеметрии DS5SenseLink", "ov-sec-triggers": "Адаптивные курки",
    "ov-l2-bar": "Ход левого курка L2", "ov-r2-bar": "Ход правого курка R2",
    "ov-trig-canvas": "Кривые сопротивления курков L2 и R2", "ov-sec-haptics": "VCM хаптика",
    "ov-vcm-l": "Уровень левого канала VCM", "ov-vcm-r": "Уровень правого канала VCM",
    "ov-sec-gyro": "Гироскоп и наклон", "ov-gyro-canvas": "Индикатор наклона гироскопа",
    "ov-sec-pad": "Силуэт ввода DualSense", "ov-pad-svg": "Силуэт кнопок и стиков DualSense",
  };
  const MOTOR_STATUS_RU = {
    idle: "ожидание", standby: "готов", resisting: "упор", vibrating: "вибрация",
    weapon_ready: "взвод", weapon_wall: "барьер", weapon_fired: "выстрел", active: "активен",
  };
  const SOURCE_RU = {
    DEFAULT: "По умолчанию",
    GAME_PROFILE: "Профиль",
    PROFILE: "Профиль",
    MANUAL_LAB: "Ручной режим",
    MOD_UDP: "Мод DSX",
    DSX_UDP: "Мод DSX",
    TELEMETRY: "Телеметрия",
    AUDIO_TRIGGER: "Звук → курки",
    AUTO_YIELD: "Авто-уступка",
    NATIVE_USB_YIELD: "Родной DualSense",
    DIRECT_HID_YIELD: "Прямой мод",
  };
  const EASY_PRESET_RU = { auto: "Авто", fps: "Шутер", race: "Гонки", story: "Сюжет", eco: "Эко" };
  const MODE_RU = { usb: "USB", bluetooth: "Bluetooth", mock: "Демо" };
  const SINK_RU = { usb_4ch: "USB 4-кан.", bt_0x32: "BT 0x32", mock: "Демо", live: "Активна" };

  function localizeOverlaySource(src, lbl) {
    if (activeLang !== "ru") {
      return !lbl || lbl.toLowerCase() === src.toLowerCase() ? src : `${src}: ${lbl}`;
    }
    const lowLbl = String(lbl || "").toLowerCase();
    if (lowLbl.startsWith("easy:")) {
      const presetKey = lowLbl.slice(5);
      return `Режим: ${EASY_PRESET_RU[presetKey] || presetKey}`;
    }
    const srcRu = SOURCE_RU[String(src || "").toUpperCase()] || src;
    if (!lbl || lowLbl === String(src || "").toLowerCase()) return srcRu;
    return `${srcRu}: ${lbl}`;
  }
  const WS_BASE_BACKOFF_MS = 500;
  const WS_MAX_BACKOFF_MS = 15000;
  const TRIG_W = 320;
  const TRIG_H = 72;
  const GYRO_SIZE = 110;
  const hasMatchMedia = typeof window.matchMedia === "function";
  const mqForced = hasMatchMedia ? window.matchMedia("(forced-colors: active)") : null;
  const mqLight = hasMatchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;

  let ws = null;
  let wsOpen = false;
  let reconnectTimer = null;
  let reconnectAttempt = 0;
  let hasConnectedOnce = false;
  let wsTelemetryEpoch = 0;
  let batteryHidden = false;
  let padVisible = false;
  let showRawExe = false;
  let activeLang = "en";
  let activeTheme = "dark";
  let activeLayout = "full";
  let obsVisible = true;
  let latestPausedSnap = null;
  let lastLightbarHex = "", lastTrigKey = "", lastGyroKey = "", lastTrigArgs = null, lastGyroArgs = null;
  let lastDomSig = "", domSkipFrames = 0, domFlushTimer = null, pendingAnalog = null;
  const DOM_FRAME_STRIDE = 6, DOM_IDLE_FLUSH_MS = 260;

  function txt(key) {
    return (LABELS[activeLang] || LABELS.en)[key] || LABELS.en[key] || "";
  }

  function snapBucket(raw, buckets, fallback) {
    const n = safeNum(raw, NaN);
    if (!Number.isFinite(n)) return fallback;
    let best = buckets[0];
    let bestDiff = Math.abs(n - best);
    for (let i = 1; i < buckets.length; i += 1) {
      const diff = Math.abs(n - buckets[i]);
      if (diff < bestDiff) { best = buckets[i]; bestDiff = diff; }
    }
    return best;
  }

  function isOverlayPaused() {
    return Boolean(document.hidden) || !obsVisible;
  }

  function syncWsDot(connected, yieldActive) {
    const dot = $("ov-ws-dot"); if (!dot) return;
    setClass(dot, !wsOpen || yieldActive ? "ws-dot dot-warn" : (!connected ? "ws-dot dot-offline" : "ws-dot dot-ok"));
  }
  const safeNum = (val, fb = 0) => (val === null || val === undefined || val === "" || typeof val === "boolean" ? fb : (Number.isFinite(Number(val)) ? Number(val) : fb));
  const setText = (el, val) => { if (!el) return; const next = String(val); if (el.textContent !== next) el.textContent = next; };
  const setClass = (el, cls) => { if (el && el.className !== cls) el.className = cls; };
  const setAttr = (el, name, val) => { if (!el) return; const next = String(val); if (el.getAttribute(name) !== next) el.setAttribute(name, next); };
  const clampByte = (val) => Math.max(0, Math.min(255, Math.round(safeNum(val, 0))));
  const fmtByte = (val) => `0x${(clampByte(val) & 0xff).toString(16).toUpperCase().padStart(2, "0")}`;

  function rgbToHex(rgb) {
    const arr = Array.isArray(rgb) && rgb.length >= 3 ? rgb : [0, 112, 209];
    return "#" + [arr[0], arr[1], arr[2]].map((v) => clampByte(v).toString(16).padStart(2, "0")).join("");
  }

  function validCssColor(v) {
    if (typeof v !== "string" || !v || v === "transparent") return false;
    const m = v.match(/rgba\(\s*[\d.]+\s*,\s*[\d.]+\s*,\s*[\d.]+\s*,\s*([\d.]+)\s*\)|\/\s*([\d.]+)\s*\)/i);
    const a = m ? Number(m[1] ?? m[2]) : 1;
    return Number.isFinite(a) && a > 0.05;
  }

  function getOverlayPalette(canvas) {
    const forced = Boolean(mqForced && mqForced.matches);
    const osLight = Boolean(mqLight && mqLight.matches);
    if (!forced) {
      if (activeTheme === "light") {
        return {
          forced: false, light: true, bg: "#f8fafd", text: "#334155",
          grid: "rgba(51, 65, 85, 0.24)", l2: "#0369a1", r2: "#be123c",
          l2Fill: "rgba(3, 105, 161, 0.26)", r2Fill: "rgba(190, 18, 60, 0.22)",
          l2Glow: "rgba(3, 105, 161, 0.16)", r2Glow: "rgba(190, 18, 60, 0.16)",
          cursorL2: "#0369a1", cursorR2: "#be123c", accent: "#0369a1",
          ringStroke: "#ffffff", fadeEnd: "rgba(248, 250, 253, 0)",
        };
      }
      return {
        forced: false, light: false, bg: "#050811", text: "#94a3b8",
        grid: "rgba(148, 163, 184, 0.25)", l2: "#56ccf2", r2: "#fb7185",
        l2Fill: "rgba(86, 204, 242, 0.34)", r2Fill: "rgba(251, 113, 133, 0.34)",
        l2Glow: "rgba(86, 204, 242, 0.24)", r2Glow: "rgba(251, 113, 133, 0.24)",
        cursorL2: "#bae6fd", cursorR2: "#fecdd3", accent: "#56ccf2",
        ringStroke: "#f8fafc", fadeEnd: "rgba(5, 8, 17, 0)",
      };
    }
    const gcs = typeof window.getComputedStyle === "function" ? window.getComputedStyle : null;
    const cs = canvas && gcs ? gcs(canvas) : null;
    const bodyCs = document.body && gcs ? gcs(document.body) : null;
    const bg = (cs && validCssColor(cs.backgroundColor) && cs.backgroundColor)
      || (bodyCs && validCssColor(bodyCs.backgroundColor) && bodyCs.backgroundColor)
      || (osLight ? "#ffffff" : "#000000");
    const text = cs && validCssColor(cs.color) ? cs.color : (osLight ? "#000000" : "#ffffff");
    const bCol = cs ? (validCssColor(cs.borderTopColor) ? cs.borderTopColor : cs.borderColor) : "";
    const accent = validCssColor(bCol) && bCol !== text ? bCol : (osLight ? "#005a9e" : "#1aebff");
    return {
      forced: true, light: osLight, bg, text, grid: text, l2: accent, r2: text,
      l2Fill: accent, r2Fill: text, l2Glow: accent, r2Glow: text,
      cursorL2: accent, cursorR2: text, accent, ringStroke: bg, fadeEnd: bg,
    };
  }

  function bindOverlayThemeMedia() {
    const redraw = () => {
      lastTrigKey = ""; lastGyroKey = "";
      if (lastTrigArgs) drawTriggerCurves(...lastTrigArgs);
      if (lastGyroArgs) drawGyroDot(...lastGyroArgs);
    };
    [mqForced, mqLight].forEach((mq) => {
      if (mq && typeof mq.addEventListener === "function") mq.addEventListener("change", redraw);
    });
    if (typeof ResizeObserver === "function") {
      let roRaf = false;
      const ro = new ResizeObserver((entries) => {
        if (Array.isArray(entries)) {
          entries.forEach((e) => {
            if (e && e.target && e.contentRect) {
              e.target._dsbCssW = e.contentRect.width;
              e.target._dsbCssH = e.contentRect.height;
            }
          });
        }
        if (roRaf) return;
        roRaf = true;
        const run = () => { roRaf = false; redraw(); };
        if (typeof window.requestAnimationFrame === "function") window.requestAnimationFrame(run);
        else run();
      });
      const tc = $("ov-trig-canvas"), gc = $("ov-gyro-canvas");
      if (tc) ro.observe(tc);
      if (gc) ro.observe(gc);
    } else if (typeof window.addEventListener === "function") {
      window.addEventListener("resize", () => {
        const tc = $("ov-trig-canvas"), gc = $("ov-gyro-canvas");
        if (tc) delete tc._dsbCssW;
        if (gc) delete gc._dsbCssW;
        redraw();
      });
    }
  }

  function syncCanvasDpr(canvas, logicalW, logicalH) {
    if (!canvas) return null;
    const dpr = Math.max(1, safeNum(window.devicePixelRatio, 1));
    let cssW = canvas._dsbCssW;
    if (cssW === undefined) {
      const rect = typeof canvas.getBoundingClientRect === "function" ? canvas.getBoundingClientRect() : null;
      if (rect && Number.isFinite(rect.width)) {
        canvas._dsbCssW = rect.width;
        cssW = rect.width;
      } else {
        cssW = logicalW;
      }
    }
    if (cssW <= 0) return null;
    const ratio = cssW / Math.max(1, logicalW);
    const scale = Math.min(3, Math.max(1, dpr * ratio));
    const targetW = Math.round(logicalW * scale);
    const targetH = Math.round(logicalH * scale);
    if (canvas.width !== targetW) canvas.width = targetW;
    if (canvas.height !== targetH) canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.setTransform(scale, 0, 0, scale, 0, 0);
    return ctx;
  }

  function applyQueryParams() {
    const root = document.documentElement;
    const params = new URLSearchParams(window.location.search || "");
    const rawLayout = (params.get("layout") || "").trim().toLowerCase();
    const compactAlias = params.get("compact");
    if (VALID_LAYOUTS.has(rawLayout)) {
      activeLayout = rawLayout;
    } else if (compactAlias === "1" || compactAlias === "true") {
      activeLayout = "compact";
    }
    if (root) setAttr(root, "data-ov-layout", activeLayout);
    if (activeLayout === "compact" && document.body && document.body.classList) {
      document.body.classList.add("compact");
    }

    const rawTheme = (params.get("theme") || "").trim().toLowerCase();
    if (VALID_THEMES.has(rawTheme)) activeTheme = rawTheme;
    if (root) setAttr(root, "data-ov-theme", activeTheme);

    const rawBlur = (params.get("blur") || "").trim().toLowerCase();
    if (rawBlur === "0" || rawBlur === "false") {
      if (root) setAttr(root, "data-ov-blur", "0");
    } else if (rawBlur === "1" || rawBlur === "true") {
      if (root) setAttr(root, "data-ov-blur", "1");
    }

    const rawOpacity = params.get("opacity");
    if (rawOpacity !== null && rawOpacity.trim() !== "") {
      const bucket = snapBucket(rawOpacity, OPACITY_BUCKETS, 90);
      if (root) setAttr(root, "data-ov-opacity", String(bucket));
    }

    const rawScale = params.get("scale");
    if (rawScale !== null && rawScale.trim() !== "") {
      const clampedScale = Math.max(75, Math.min(150, safeNum(rawScale, 100)));
      const bucket = snapBucket(clampedScale, SCALE_BUCKETS, 100);
      if (root) setAttr(root, "data-ov-scale", String(bucket));
    }

    const hideOffline = (params.get("hide_offline") || "").trim().toLowerCase();
    if (hideOffline === "1" || hideOffline === "true") {
      if (root) setAttr(root, "data-ov-hide-offline", "1");
    }
    const rawShowExe = (params.get("show_exe") || "").trim().toLowerCase();
    showRawExe = rawShowExe === "1" || rawShowExe === "true";

    const rawLang = (params.get("lang") || "").trim().toLowerCase();
    activeLang = rawLang === "ru" ? "ru" : "en";
    if (root) {
      setAttr(root, "data-ov-lang", activeLang);
      setAttr(root, "lang", activeLang);
      setAttr(root, "data-ov-offline", "1");
    }
    setText($("ov-lbl-triggers"), txt("triggers")); setText($("ov-lbl-haptics"), txt("haptics"));
    setText($("ov-lbl-gyro"), txt("gyro")); setText($("ov-lbl-pad"), txt("pad"));
    setText($("ov-conn"), txt("offline")); setText($("ov-battery"), `${txt("bat")} —`); setText($("ov-profile"), txt("defaultProfile"));
    setText($("ov-hap-mode"), txt("idle")); setText($("ov-pad-act"), txt("idle"));
    if (activeLang === "ru") Object.entries(ARIA_RU).forEach(([id, lbl]) => setAttr($(id), "aria-label", lbl));

    const rawShow = params.get("show");
    if (rawShow !== null && rawShow.trim() !== "") {
      const requested = new Set(
        rawShow.split(",").map((s) => s.trim().toLowerCase()).filter((s) => VALID_SECTIONS.has(s)),
      );
      if (requested.size > 0) {
        batteryHidden = !requested.has("battery");
        padVisible = requested.has("pad");
        if (root && padVisible) setAttr(root, "data-ov-pad", "1");
        const map = {
          triggers: $("ov-sec-triggers"),
          haptics: $("ov-sec-haptics"),
          gyro: $("ov-sec-gyro"),
          pad: $("ov-sec-pad"),
          battery: $("ov-battery"),
        };
        Object.entries(map).forEach(([key, node]) => {
          const hidden = !requested.has(key);
          if (node) {
            node.classList.toggle("hidden", hidden);
            node.hidden = hidden;
          }
        });
        const colMain = $("ov-col-main");
        const hideMain = !requested.has("triggers") && !requested.has("haptics");
        if (colMain) {
          colMain.classList.toggle("hidden", hideMain);
          colMain.hidden = hideMain;
        }
        const bodyWrap = $("ov-body");
        const hideBody = hideMain && !requested.has("gyro") && !padVisible;
        if (bodyWrap) {
          bodyWrap.classList.toggle("hidden", hideBody);
          bodyWrap.hidden = hideBody;
        }
      }
    }
  }

  function sampleCurveAt(pts, ratio) {
    if (!Array.isArray(pts) || pts.length !== 10) return 0;
    const u = Math.max(0, Math.min(9, ratio * 9));
    const lo = Math.floor(u);
    const hi = Math.min(9, lo + 1);
    const t = u - lo;
    const a = Math.max(0, Math.min(1, safeNum(pts[lo], 0)));
    const b = Math.max(0, Math.min(1, safeNum(pts[hi], 0)));
    return a * (1 - t) + b * t;
  }

  function isCanvasHidden(canvas) {
    if (!canvas) return true;
    if (typeof canvas.closest === "function" && canvas.closest(".hidden, [hidden]")) return true;
    if (canvas._dsbCssW === 0) return true;
    return false;
  }

  function drawTriggerCurves(leftCurve, rightCurve, l2Val, r2Val) {
    lastTrigArgs = [leftCurve, rightCurve, l2Val, r2Val];
    const canvas = $("ov-trig-canvas");
    if (isCanvasHidden(canvas)) return;
    const lNorm = Array.isArray(leftCurve) && leftCurve.length === 10
      ? leftCurve.map((v) => Math.max(0, Math.min(1, safeNum(v, 0)))) : null;
    const rNorm = Array.isArray(rightCurve) && rightCurve.length === 10
      ? rightCurve.map((v) => Math.max(0, Math.min(1, safeNum(v, 0)))) : null;
    const l2Safe = clampByte(l2Val); const r2Safe = clampByte(r2Val);
    const isCompact = activeLayout === "compact" || !!(document.body && document.body.classList && typeof document.body.classList.contains === "function" && document.body.classList.contains("compact"));
    const forcedColors = Boolean(mqForced && mqForced.matches);
    const lKey = lNorm ? lNorm.map((v) => Math.round(v * 100)).join(",") : "-";
    const rKey = rNorm ? rNorm.map((v) => Math.round(v * 100)).join(",") : "-";
    const trigKey = `${lKey}|${rKey}|${l2Safe}|${r2Safe}|${window.devicePixelRatio || 1}|${isCompact ? 1 : 0}|${forcedColors ? 1 : 0}|${activeTheme}`;
    if (trigKey === lastTrigKey) return;
    lastTrigKey = trigKey;

    const logicalH = isCompact ? 52 : TRIG_H;
    const ctx = syncCanvasDpr(canvas, TRIG_W, logicalH);
    if (!ctx) return;
    const pal = getOverlayPalette(canvas);
    const padX = 10; const padY = isCompact ? 6 : 8;
    const pw = TRIG_W - padX * 2; const ph = logicalH - padY * 2;
    ctx.clearRect(0, 0, TRIG_W, logicalH);
    if (pal.forced || pal.light) { ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, TRIG_W, logicalH); }

    const baseY = Math.round(padY + ph) + 0.5;
    const midY = Math.round(padY + ph / 2) + 0.5;
    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padX, baseY); ctx.lineTo(padX + pw, baseY);
    ctx.moveTo(padX, midY); ctx.lineTo(padX + pw, midY);
    [0.25, 0.5, 0.75].forEach((f) => {
      const tx = Math.round(padX + pw * f) + 0.5;
      ctx.moveTo(tx, baseY - 4); ctx.lineTo(tx, baseY);
    });
    ctx.stroke();

    const lZero = !(lNorm && lNorm.some((v) => v > 0.005));
    const rZero = !(rNorm && rNorm.some((v) => v > 0.005));
    const bothZero = lZero && rZero;
    const plot = (pts, stroke, fillTop, glow, isZero, yOff, dashed) => {
      if (!pts) return;
      ctx.save();
      if (isZero && !pal.forced) ctx.globalAlpha = 0.68;
      ctx.beginPath();
      pts.forEach((v, i) => {
        const x = padX + (pw * i) / 9; const y = padY + ph - v * ph + yOff;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.lineJoin = "round";
      if (!isZero && !pal.forced) { ctx.strokeStyle = glow; ctx.lineWidth = 4.5; ctx.stroke(); }
      ctx.strokeStyle = stroke;
      ctx.lineWidth = isZero ? 1.4 : 2.1;
      if (typeof ctx.setLineDash === "function") ctx.setLineDash(isZero ? [3, 3] : (dashed ? [5, 3] : []));
      ctx.stroke();
      if (typeof ctx.setLineDash === "function") ctx.setLineDash([]);
      if (!isZero && !pal.forced) {
        const grad = ctx.createLinearGradient(0, padY, 0, padY + ph);
        grad.addColorStop(0, fillTop); grad.addColorStop(1, pal.fadeEnd);
        ctx.lineTo(padX + pw, padY + ph); ctx.lineTo(padX, padY + ph); ctx.closePath();
        ctx.fillStyle = grad; ctx.fill();
      }
      ctx.restore();
    };
    plot(lNorm, pal.l2, pal.l2Fill, pal.l2Glow, lZero, bothZero ? -0.6 : 0, false);
    plot(rNorm, pal.r2, pal.r2Fill, pal.r2Glow, rZero, bothZero ? 0.6 : 0, pal.forced);

    const drawCursor = (raw, pts, color, glow, dotFill) => {
      if (raw <= 1) return;
      const ratio = raw / 255; const x = padX + ratio * pw;
      ctx.save();
      if (!pal.forced) { ctx.strokeStyle = glow; ctx.lineWidth = 4.5; ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + ph); ctx.stroke(); }
      ctx.strokeStyle = color; ctx.lineWidth = 1.9;
      ctx.beginPath(); ctx.moveTo(x, padY); ctx.lineTo(x, padY + ph); ctx.stroke();
      const iy = padY + ph - sampleCurveAt(pts, ratio) * ph;
      ctx.fillStyle = dotFill; ctx.beginPath(); ctx.arc(x, iy, 3.2, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = pal.ringStroke; ctx.lineWidth = 1.1; ctx.stroke();
      ctx.restore();
    };
    drawCursor(l2Safe, lNorm, pal.cursorL2, pal.l2Glow, pal.l2);
    drawCursor(r2Safe, rNorm, pal.cursorR2, pal.r2Glow, pal.r2);
  }

  function drawGyroDot(gyro, accel) {
    lastGyroArgs = [gyro, accel];
    const canvas = $("ov-gyro-canvas");
    if (isCanvasHidden(canvas)) return;
    const g = Array.isArray(gyro) && gyro.length >= 3 ? [safeNum(gyro[0]), safeNum(gyro[1]), safeNum(gyro[2])] : [0, 0, 0];
    const a = Array.isArray(accel) && accel.length >= 3 ? [safeNum(accel[0]), safeNum(accel[1]), safeNum(accel[2])] : [0, 0, 0];
    const forcedColors = Boolean(mqForced && mqForced.matches);
    const gyroKey = `${Math.round(g[0])},${Math.round(g[1])},${Math.round(g[2])}|${Math.round(a[0])},${Math.round(a[1])},${Math.round(a[2])}|${window.devicePixelRatio || 1}|${forcedColors ? 1 : 0}|${activeTheme}`;
    if (gyroKey === lastGyroKey) return;
    lastGyroKey = gyroKey;

    const ctx = syncCanvasDpr(canvas, GYRO_SIZE, GYRO_SIZE);
    if (!ctx) return;
    const pal = getOverlayPalette(canvas);
    const cx = GYRO_SIZE / 2; const cy = GYRO_SIZE / 2; const r = Math.min(cx, cy) - 8;
    ctx.clearRect(0, 0, GYRO_SIZE, GYRO_SIZE);
    if (pal.forced || pal.light) {
      ctx.fillStyle = pal.bg; ctx.fillRect(0, 0, GYRO_SIZE, GYRO_SIZE);
    } else if (typeof ctx.createRadialGradient === "function") {
      const vig = ctx.createRadialGradient(cx, cy, 4, cx, cy, r);
      vig.addColorStop(0, "rgba(56, 189, 248, 0.06)"); vig.addColorStop(1, "rgba(2, 6, 16, 0.55)");
      ctx.fillStyle = vig; ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fill();
    }
    ctx.strokeStyle = pal.forced ? pal.text : (pal.light ? "rgba(51, 65, 85, 0.34)" : "rgba(148, 163, 184, 0.35)"); ctx.lineWidth = 1.1;
    [1, 0.66, 0.33].forEach((s) => { ctx.beginPath(); ctx.arc(cx, cy, r * s, 0, Math.PI * 2); ctx.stroke(); });
    ctx.save();
    ctx.strokeStyle = pal.forced ? pal.text : (pal.light ? "rgba(51, 65, 85, 0.45)" : "rgba(148, 163, 184, 0.45)");
    if (typeof ctx.setLineDash === "function") ctx.setLineDash([2, 2]);
    ctx.beginPath(); ctx.arc(cx, cy, r * 0.15, 0, Math.PI * 2); ctx.stroke();
    ctx.restore();
    ctx.strokeStyle = pal.forced ? pal.text : (pal.light ? "rgba(51, 65, 85, 0.25)" : "rgba(148, 163, 184, 0.26)");
    ctx.beginPath(); ctx.moveTo(cx - r, cy + 0.5); ctx.lineTo(cx + r, cy + 0.5); ctx.moveTo(cx + 0.5, cy - r); ctx.lineTo(cx + 0.5, cy + r); ctx.stroke();
    ctx.strokeStyle = pal.forced ? pal.text : (pal.light ? "rgba(3, 105, 161, 0.6)" : "rgba(186, 230, 253, 0.6)"); ctx.lineWidth = 1.4;
    ctx.beginPath();
    ctx.moveTo(cx, cy - r - 2); ctx.lineTo(cx, cy - r + 4); ctx.moveTo(cx, cy + r - 4); ctx.lineTo(cx, cy + r + 2);
    ctx.moveTo(cx - r - 2, cy); ctx.lineTo(cx - r + 4, cy); ctx.moveTo(cx + r - 4, cy); ctx.lineTo(cx + r + 2, cy);
    for (let k = 0; k < 4; k += 1) {
      const ang = (Math.PI / 4) + k * (Math.PI / 2); const ca = Math.cos(ang); const sa = Math.sin(ang);
      ctx.moveTo(cx + ca * (r - 3), cy + sa * (r - 3)); ctx.lineTo(cx + ca * (r + 1), cy + sa * (r + 1));
    }
    ctx.stroke();

    const rawX = a[0] / 8192 + g[1] / 4096;
    const rawY = a[2] / 8192 + g[0] / 4096;
    const mag = Math.hypot(rawX, rawY);
    const nx = mag > 1 ? rawX / mag : rawX;
    const ny = mag > 1 ? rawY / mag : rawY;
    const dx = cx + nx * (r - 7);
    const dy = cy + ny * (r - 7);

    ctx.strokeStyle = pal.forced ? pal.accent : (pal.light ? "rgba(3, 105, 161, 0.72)" : "rgba(86, 204, 242, 0.65)");
    ctx.lineWidth = 1.8;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(dx, dy); ctx.stroke();

    if (!pal.forced && typeof ctx.createRadialGradient === "function") {
      const puckHalo = ctx.createRadialGradient(dx, dy, 2, dx, dy, 12);
      puckHalo.addColorStop(0, pal.light ? "rgba(3, 105, 161, 0.35)" : "rgba(86, 204, 242, 0.5)");
      puckHalo.addColorStop(1, pal.light ? "rgba(3, 105, 161, 0)" : "rgba(86, 204, 242, 0)");
      ctx.fillStyle = puckHalo;
      ctx.beginPath(); ctx.arc(dx, dy, 12, 0, Math.PI * 2); ctx.fill();
    }
    ctx.fillStyle = pal.accent;
    ctx.beginPath(); ctx.arc(dx, dy, 5.8, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = pal.ringStroke;
    ctx.lineWidth = 1.5;
    ctx.stroke();
  }

  function renderBattery(inp, connected) {
    const el = $("ov-battery");
    if (!el || batteryHidden) return;
    const batLbl = txt("bat");
    if (!connected) {
      setText(el, `${batLbl} —`);
      setClass(el, "hud-pill pill-info");
      return;
    }
    const pct = safeNum(inp.battery_percent, NaN);
    const st = inp.battery_status || "discharging";
    if (st === "charging") {
      setText(el, Number.isFinite(pct) ? `${batLbl} ${Math.round(pct)}% ⚡` : `${batLbl} ⚡`);
      setClass(el, "hud-pill pill-accent");
    } else if (st === "error") {
      setText(el, txt("batErr"));
      setClass(el, "hud-pill pill-warn");
    } else if (st === "unknown" || !Number.isFinite(pct)) {
      setText(el, `${batLbl} —`);
      setClass(el, "hud-pill pill-info");
    } else {
      setText(el, `${batLbl} ${Math.round(pct)}%`);
      setClass(el, pct <= 15 ? "hud-pill pill-warn" : "hud-pill pill-ok");
    }
  }

  function flushAnalogDom(a) {
    if (!a) return;
    domSkipFrames = 0; pendingAnalog = null;
    if (domFlushTimer !== null) { clearTimeout(domFlushTimer); domFlushTimer = null; }
    const l2Bar = $("ov-l2-bar"), r2Bar = $("ov-r2-bar");
    if (l2Bar && l2Bar.value !== a.l2) l2Bar.value = a.l2;
    if (r2Bar && r2Bar.value !== a.r2) r2Bar.value = a.r2;
    setText($("ov-l2-val"), `${Math.round((a.l2 / 255) * 100)}%`);
    setText($("ov-r2-val"), `${Math.round((a.r2 / 255) * 100)}%`);
    setText($("ov-trig-fb"), a.trigFb);
    const mL = $("ov-vcm-l"), mR = $("ov-vcm-r");
    if (mL && mL.value !== a.vcmL) mL.value = a.vcmL;
    if (mR && mR.value !== a.vcmR) mR.value = a.vcmR;
    setText($("ov-vcm-l-val"), a.vcmL.toFixed(2)); setText($("ov-vcm-r-val"), a.vcmR.toFixed(2));
    setText($("ov-gyro-val"), a.gyroText);
    if (padVisible) renderMiniPad(a.inp, a.connected, a.lbHex, a.l2, a.r2);
  }
  function renderSnapshot(snap) {
    if (!snap) return;
    if (isOverlayPaused()) { latestPausedSnap = snap; return; }
    latestPausedSnap = null;
    const inp = snap.input || {}, out = snap.output || {}, arb = snap.arbitration || {};
    const audio = snap.audio || {}, live = audio.live_haptics || {};
    const standbyMock = Boolean(snap.is_mock && snap.explicit_mock === false);
    const connected = snap.connected !== false && !standbyMock;
    const rawMode = String(arb.connection_mode || (snap.device && snap.device.connection_mode) || "offline").toLowerCase();
    const mode = rawMode.toUpperCase();
    const connTag = !connected ? "offline" : arb.yield_active ? "yield" : rawMode === "usb" ? "usb" : rawMode === "bluetooth" ? "bluetooth" : "mock";
    const lbHex = connected ? rgbToHex(out.lightbar_rgb) : "#334155";
    const src = String(arb.active_source || "DEFAULT").trim() || "DEFAULT", lbl = String(arb.label || "").trim();
    const gameTxt = arb.active_game || arb.active_game_title || (showRawExe ? arb.foreground_exe : "") || "DS5SenseLink";
    const sig = `${wsOpen ? 1 : 0}|${connected ? 1 : 0}|${connTag}|${rawMode}|${lbHex}|${gameTxt}|${src}|${lbl}|${inp.battery_percent}|${inp.battery_status}|${live.running ? 1 : 0}|${live.paused ? 1 : 0}|${live.sink_mode || ""}|${inp.buttons_0 || 0}|${inp.buttons_1 || 0}|${inp.buttons_2 || 0}|${inp.dpad ?? 8}`;
    const stateChanged = sig !== lastDomSig;
    if (stateChanged) {
      lastDomSig = sig;
      if (document.documentElement) setAttr(document.documentElement, "data-ov-offline", connected ? "0" : "1");
      syncWsDot(connected, Boolean(arb.yield_active));
      if (lbHex !== lastLightbarHex) { lastLightbarHex = lbHex; const lbFill = $("ov-lb-fill"); if (lbFill) lbFill.setAttribute("fill", lbHex); }
      setText($("ov-game"), gameTxt);
      setText($("ov-profile"), localizeOverlaySource(src, lbl));
      const connEl = $("ov-conn"); setAttr(connEl, "data-conn", connTag);
      const dispMode = activeLang === "ru" ? (MODE_RU[rawMode] || mode) : mode;
      setText(connEl, connected ? (arb.yield_active ? `${txt("yield")} (${dispMode})` : dispMode) : txt("offline"));
      setClass(connEl, connTag === "offline" || connTag === "yield" ? "hud-pill pill-warn" : connTag === "mock" ? "hud-pill pill-accent" : "hud-pill pill-ok");
      renderBattery(inp, connected);
      const rawSink = String(live.sink_mode || "live").toLowerCase();
      const dispSink = activeLang === "ru" ? (SINK_RU[rawSink] || rawSink.toUpperCase()) : rawSink.toUpperCase();
      setText($("ov-hap-mode"), !connected ? txt("idle") : (live.running ? (live.paused ? txt("paused") : dispSink) : txt("idle")));
    }

    const l2 = connected ? clampByte(inp.l2) : 0, r2 = connected ? clampByte(inp.r2) : 0;
    const tf = connected ? snap.trigger_feedback : null;
    const fmtFb = (side, raw) => {
      const s = tf && typeof tf === "object" ? tf[side] : null;
      if (s && typeof s === "object" && Number.isFinite(Number(s.stop_location))) {
        const rawSt = String(s.motor_status || "idle");
        return `S${Math.max(0, Math.min(9, Math.round(Number(s.stop_location))))} ${activeLang === "ru" ? (MOTOR_STATUS_RU[rawSt] || rawSt) : rawSt}`;
      }
      return fmtByte(raw);
    };
    const trigFb = `L2 ${fmtFb("left", connected ? inp.l2_feedback_status : 0)} · R2 ${fmtFb("right", connected ? inp.r2_feedback_status : 0)}`;
    drawTriggerCurves(connected ? out.left_curve : null, connected ? out.right_curve : null, l2, r2);
    const liveActive = Boolean(connected && live.running && !live.paused);
    const vcmL = liveActive ? Math.max(0, Math.min(1, safeNum(live.rms_left, 0))) : 0;
    const vcmR = liveActive ? Math.max(0, Math.min(1, safeNum(live.rms_right, 0))) : 0;
    const gyro = connected && Array.isArray(inp.gyro) ? inp.gyro.slice(0, 3).map((n) => Math.round(safeNum(n, 0))) : [0, 0, 0];
    drawGyroDot(gyro, connected ? inp.accel : [0, 0, 0]);
    const analog = { l2, r2, trigFb, vcmL, vcmR, gyroText: gyro.join(", "), inp, connected, lbHex };
    domSkipFrames += 1;
    if (stateChanged || domSkipFrames >= DOM_FRAME_STRIDE) {
      flushAnalogDom(analog);
    } else {
      pendingAnalog = analog;
      if (domFlushTimer !== null) clearTimeout(domFlushTimer);
      domFlushTimer = setTimeout(() => { domFlushTimer = null; if (pendingAnalog) flushAnalogDom(pendingAnalog); }, DOM_IDLE_FLUSH_MS);
    }
  }

  function renderMiniPad(inp, connected, lbHex, l2, r2) {
    if (!padVisible) return;
    const b0 = connected ? (clampByte(inp.buttons_0) & 0xf0) : 0, b1 = connected ? clampByte(inp.buttons_1) : 0, b2 = connected ? clampByte(inp.buttons_2) : 0;
    const dp = connected ? Math.round(safeNum(inp.dpad, 8)) : 8;
    let act = (l2 > 8 ? 1 : 0) + (r2 > 8 ? 1 : 0);
    const tog = (id, on) => { const n = $(id); if (on) act += 1; if (n && n.classList) n.classList.toggle("pad-on", Boolean(on)); };
    [["ov-pad-squ", b0 & 0x10], ["ov-pad-cro", b0 & 0x20], ["ov-pad-cir", b0 & 0x40], ["ov-pad-tri", b0 & 0x80],
     ["ov-pad-l1", b1 & 0x01], ["ov-pad-r1", b1 & 0x02], ["ov-pad-cre", b1 & 0x10], ["ov-pad-opt", b1 & 0x20],
     ["ov-pad-ps", b2 & 0x01], ["ov-pad-tp", b2 & 0x02], ["ov-pad-ls", b1 & 0x40], ["ov-pad-rs", b1 & 0x80],
     ["ov-pad-du", dp === 0 || dp === 1 || dp === 7], ["ov-pad-dr", dp === 1 || dp === 2 || dp === 3],
     ["ov-pad-dd", dp === 3 || dp === 4 || dp === 5], ["ov-pad-dl", dp === 5 || dp === 6 || dp === 7]].forEach(([i, on]) => tog(i, on));
    setAttr($("ov-pad-l2"), "width", Math.round((l2 / 255) * 44)); setAttr($("ov-pad-r2"), "width", Math.round((r2 / 255) * 44));
    const st = (v) => ((connected ? clampByte(safeNum(v, 128)) : 128) - 128) / 128 * 6.5;
    setAttr($("ov-pad-ls"), "cx", (82 + st(inp.lx)).toFixed(1)); setAttr($("ov-pad-ls"), "cy", (74 + st(inp.ly)).toFixed(1));
    setAttr($("ov-pad-rs"), "cx", (138 + st(inp.rx)).toFixed(1)); setAttr($("ov-pad-rs"), "cy", (74 + st(inp.ry)).toFixed(1));
    setAttr($("ov-pad-lbl"), "stroke", lbHex); setAttr($("ov-pad-lbr"), "stroke", lbHex);
    setText($("ov-pad-act"), !connected ? txt("offline") : (act > 0 ? `${txt("act")} ${act}` : txt("idle")));
  }

  function fetchInitialState() {
    const reqEpoch = wsTelemetryEpoch;
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), 10000) : null;
    fetch("/api/state", ctrl ? { signal: ctrl.signal } : undefined)
      .then((r) => (r.ok ? r.json() : null))
      .then((payload) => {
        if (wsTelemetryEpoch !== reqEpoch) return;
        if (payload && payload.ok && payload.data) renderSnapshot(payload.data);
      })
      .catch(() => {})
      .finally(() => {
        if (timer !== null) clearTimeout(timer);
      });
  }

  function computeBackoffMs(attempt) {
    const exp = Math.min(WS_MAX_BACKOFF_MS, WS_BASE_BACKOFF_MS * Math.pow(2, attempt));
    const jittered = Math.round(exp * (0.75 + Math.random() * 0.5));
    return Math.max(WS_BASE_BACKOFF_MS / 2, Math.min(WS_MAX_BACKOFF_MS, jittered));
  }

  function scheduleReconnect() {
    wsOpen = false;
    lastDomSig = "";
    if (isOverlayPaused()) {
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      return;
    }
    if (reconnectTimer !== null) return;
    const delay = computeBackoffMs(reconnectAttempt);
    reconnectAttempt += 1;
    if (document.documentElement) setAttr(document.documentElement, "data-ov-offline", "1");
    setClass($("ov-ws-dot"), "ws-dot dot-warn");
    setAttr($("ov-conn"), "data-conn", "offline");
    setText($("ov-conn"), txt("reconnecting"));
    setClass($("ov-conn"), "hud-pill pill-warn");
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (!isOverlayPaused()) connectWs();
    }, delay);
  }

  function connectWs() {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (isOverlayPaused()) return;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    const proto = location.protocol === "https:" ? "wss" : "ws";
    let sock;
    try {
      sock = new WebSocket(`${proto}://${location.host}/ws`);
    } catch (_err) {
      scheduleReconnect();
      return;
    }
    ws = sock;
    const onOpen = () => {
      if (ws !== sock) return;
      const isReconnect = hasConnectedOnce;
      hasConnectedOnce = true;
      wsOpen = true;
      lastDomSig = "";
      reconnectAttempt = 0;
      setClass($("ov-ws-dot"), "ws-dot dot-offline");
      if (isReconnect) fetchInitialState();
    };
    const onMsg = (evt) => {
      if (ws !== sock) return;
      try {
        const msg = JSON.parse(evt.data);
        if (msg && msg.type === "telemetry" && msg.data) {
          wsTelemetryEpoch += 1;
          renderSnapshot(msg.data);
        }
      } catch (_err) {
        // ignore ping/pong text
      }
    };
    const onClose = () => {
      if (ws !== sock) return;
      ws = null;
      wsOpen = false;
      scheduleReconnect();
    };
    if (typeof sock.addEventListener === "function") {
      sock.addEventListener("open", onOpen);
      sock.addEventListener("message", onMsg);
      sock.addEventListener("close", onClose);
    } else {
      sock.onopen = onOpen;
      sock.onmessage = onMsg;
      sock.onclose = onClose;
    }
  }

  function bindVisibilityAndObsEvents() {
    const syncPauseState = () => {
      if (isOverlayPaused()) {
        if (reconnectTimer !== null) {
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
        return;
      }
      if (latestPausedSnap) {
        const next = latestPausedSnap;
        latestPausedSnap = null;
        renderSnapshot(next);
      }
      if (!ws || (ws.readyState !== WebSocket.OPEN && ws.readyState !== WebSocket.CONNECTING)) {
        reconnectAttempt = 0;
        connectWs();
      }
    };
    if (typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", syncPauseState);
    }
    if (typeof window.addEventListener === "function") {
      const onObsToggle = (evt) => {
        if (evt && evt.detail && typeof evt.detail.visible === "boolean") {
          obsVisible = evt.detail.visible;
        } else if (evt && evt.detail && typeof evt.detail.active === "boolean") {
          obsVisible = evt.detail.active;
        }
        syncPauseState();
      };
      window.addEventListener("obsSourceVisibleChanged", onObsToggle);
      window.addEventListener("obsSourceActiveChanged", onObsToggle);
    }
  }

  const bootOverlay = () => {
    applyQueryParams();
    bindOverlayThemeMedia();
    bindVisibilityAndObsEvents();
    fetchInitialState();
    connectWs();
  };
  if (document.readyState === "interactive" || document.readyState === "complete") {
    bootOverlay();
  } else {
    window.addEventListener("DOMContentLoaded", bootOverlay);
  }
})();
