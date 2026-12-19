/* DS5SenseLink v0.8.3 — Shared PS5 DualSense SVG Builder & Live Updater (Strict CSP) */
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const SVG_NS = "http://www.w3.org/2000/svg";
  const MODE_SHORT_RU = {
    off: "Выкл", feedback: "Упор", weapon: "Спуск", vibration: "Вибр.",
    bow: "Лук", galloping: "Галоп", machine: "Пулемёт",
  };
  const STOP_RU = {
    idle: "Свободен", resisting: "Упор", weapon_ready: "Взвод", weapon_wall: "Стена", weapon_fired: "Выстрел", vibrating: "Вибр.",
  };

  function finiteNum(val, fb = 0) {
    if (val === null || val === undefined || val === "" || typeof val === "boolean") return fb;
    const n = Number(val);
    return Number.isFinite(n) ? n : fb;
  }

  function clampByte(v, fb = 0) {
    return Math.max(0, Math.min(255, Math.round(finiteNum(v, fb))));
  }

  function rgbToHex(rgb) {
    const arr = Array.isArray(rgb) && rgb.length >= 3 ? rgb : [0, 112, 243];
    return "#" + arr.slice(0, 3).map((c) => clampByte(c).toString(16).padStart(2, "0")).join("");
  }

  function setAttr(el, name, val) {
    if (!el) return;
    const next = String(val);
    if (el.getAttribute(name) !== next) el.setAttribute(name, next);
  }

  function svgEl(tag, attrs = {}, kids = []) {
    const n = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (v !== undefined && v !== null && !/^on/i.test(k) && k.toLowerCase() !== "style") {
        n.setAttribute(k, String(v));
      }
    });
    kids.forEach((c) => { if (c !== null && c !== undefined) n.append(c); });
    return n;
  }

  function buildSimpleDualSenseSvg() {
    const defs = svgEl("defs", {}, [
      svgEl("linearGradient", { id: "easy-ds-shell", x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, [
        svgEl("stop", { class: "ds-shell-s0", offset: "0%", "stop-color": "#1e293b" }),
        svgEl("stop", { class: "ds-shell-s1", offset: "55%", "stop-color": "#11192c" }),
        svgEl("stop", { class: "ds-shell-s2", offset: "100%", "stop-color": "#0b1120" }),
      ]),
      svgEl("linearGradient", { id: "easy-ds-trim", x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, [
        svgEl("stop", { class: "ds-trim-s0", offset: "0%", "stop-color": "#0a0f1d" }),
        svgEl("stop", { class: "ds-trim-s1", offset: "100%", "stop-color": "#151f33" }),
      ]),
      svgEl("linearGradient", { id: "easy-ds-pad", x1: "0%", y1: "0%", x2: "0%", y2: "100%" }, [
        svgEl("stop", { class: "ds-pad-s0", offset: "0%", "stop-color": "#1c273d" }),
        svgEl("stop", { class: "ds-pad-s1", offset: "100%", "stop-color": "#0f172a" }),
      ]),
      svgEl("radialGradient", { id: "easy-ds-well", cx: "50%", cy: "45%", r: "55%" }, [
        svgEl("stop", { class: "ds-well-s0", offset: "0%", "stop-color": "#162136" }),
        svgEl("stop", { class: "ds-well-s1", offset: "100%", "stop-color": "#070c17" }),
      ]),
      svgEl("radialGradient", { id: "easy-ds-lb-ambient", cx: "50%", cy: "50%", r: "50%" }, [
        svgEl("stop", { id: "easy-svg-lb-stop-0", offset: "0%", "stop-color": "#0070f3", "stop-opacity": "0.18" }),
        svgEl("stop", { id: "easy-svg-lb-stop-1", offset: "58%", "stop-color": "#0070f3", "stop-opacity": "0.06" }),
        svgEl("stop", { id: "easy-svg-lb-stop-2", offset: "100%", "stop-color": "#0070f3", "stop-opacity": "0" }),
      ]),
    ]);
    const speakerDots = [
      [212, 171], [217, 171], [223, 171], [228, 171],
      [215, 176], [220, 176], [225, 176],
    ].map(([cx, cy]) => svgEl("circle", { cx, cy, r: "1.2" }));

    const kids = [
      defs,
      svgEl("ellipse", { id: "easy-svg-lb-halo", cx: "220", cy: "118", rx: "200", ry: "92", fill: "url(#easy-ds-lb-ambient)" }),
      svgEl("g", { id: "easy-svg-ripple-l", class: "ds-grip-ripple", opacity: "0" }, [
        svgEl("circle", { cx: "48", cy: "198", r: "16", fill: "none", stroke: "#38bdf8", "stroke-width": "1.6", opacity: "0.7" }),
        svgEl("circle", { cx: "48", cy: "198", r: "24", fill: "none", stroke: "#38bdf8", "stroke-width": "1.1", opacity: "0.4" }),
      ]),
      svgEl("g", { id: "easy-svg-ripple-r", class: "ds-grip-ripple", opacity: "0" }, [
        svgEl("circle", { cx: "392", cy: "198", r: "16", fill: "none", stroke: "#fb7185", "stroke-width": "1.6", opacity: "0.7" }),
        svgEl("circle", { cx: "392", cy: "198", r: "24", fill: "none", stroke: "#fb7185", "stroke-width": "1.1", opacity: "0.4" }),
      ]),
      svgEl("rect", { class: "ds-trig-pill", x: "36", y: "10", width: "28", height: "17", rx: "5", fill: "#0f172a", stroke: "#64748b" }),
      svgEl("text", { class: "ds-trig-lbl", x: "50", y: "22", "text-anchor": "middle", fill: "#e2e8f0", "font-size": "10", "font-weight": "700" }, [document.createTextNode("L2")]),
      svgEl("rect", { class: "ds-trig-track", x: "70", y: "11", width: "76", height: "15", rx: "5", fill: "#0d1526", stroke: "#64748b" }),
      svgEl("rect", { id: "easy-svg-l2-fill", x: "70", y: "11", width: "0", height: "15", rx: "5", fill: "#38bdf8" }),
      svgEl("rect", { id: "easy-svg-btn-l1", class: "ds-bumper", x: "80", y: "32", width: "56", height: "10", rx: "5", fill: "#1e293b", stroke: "#64748b" }),
      svgEl("rect", { class: "ds-trig-track", x: "294", y: "11", width: "76", height: "15", rx: "5", fill: "#0d1526", stroke: "#64748b" }),
      svgEl("rect", { id: "easy-svg-r2-fill", x: "294", y: "11", width: "0", height: "15", rx: "5", fill: "#fb7185" }),
      svgEl("rect", { class: "ds-trig-pill", x: "376", y: "10", width: "28", height: "17", rx: "5", fill: "#0f172a", stroke: "#64748b" }),
      svgEl("text", { class: "ds-trig-lbl", x: "390", y: "22", "text-anchor": "middle", fill: "#e2e8f0", "font-size": "10", "font-weight": "700" }, [document.createTextNode("R2")]),
      svgEl("rect", { id: "easy-svg-btn-r1", class: "ds-bumper", x: "304", y: "32", width: "56", height: "10", rx: "5", fill: "#1e293b", stroke: "#64748b" }),
      svgEl("path", { class: "ds-shell-body", d: "M90,46 C62,46 40,76 34,122 L24,206 C20,235 45,250 68,240 L114,191 L326,191 L372,240 C395,250 420,235 416,206 L406,122 C400,76 378,46 350,46 Z", fill: "url(#easy-ds-shell)", stroke: "#64748b", "stroke-width": "2.2" }),
      svgEl("path", { class: "ds-trim-body", d: "M114,191 L126,144 C132,132 146,129 162,129 L278,129 C294,129 308,132 314,144 L326,191 Z", fill: "url(#easy-ds-trim)", stroke: "#273549", "stroke-width": "1.3" }),
      svgEl("rect", { id: "easy-svg-btn-create", x: "134", y: "61", width: "5", height: "13", rx: "2.5", fill: "#627a9e" }),
      svgEl("rect", { id: "easy-svg-btn-options", x: "301", y: "61", width: "5", height: "13", rx: "2.5", fill: "#627a9e" }),
      svgEl("path", { class: "ds-pad-body", d: "M148,53 L292,53 L285,126 C284,129 281,130 278,130 L162,130 C159,130 156,129 155,126 Z", fill: "url(#easy-ds-pad)", stroke: "#627a9e", "stroke-width": "1.8" }),
      svgEl("circle", { id: "easy-svg-touch-0", cx: "220", cy: "86", r: "5.2", fill: "#38bdf8", opacity: "0" }),
      svgEl("circle", { id: "easy-svg-touch-1", cx: "238", cy: "86", r: "5.2", fill: "#fb7185", opacity: "0" }),
      svgEl("path", { id: "easy-svg-lb-l", d: "M148,57 L154,123", stroke: "#0070f3", "stroke-width": "4.4", "stroke-linecap": "round" }),
      svgEl("path", { id: "easy-svg-lb-r", d: "M292,57 L286,123", stroke: "#0070f3", "stroke-width": "4.4", "stroke-linecap": "round" }),
      svgEl("circle", { id: "easy-svg-pled-0", class: "ds-pled", cx: "196", cy: "121", r: "2.6", fill: "#334155" }),
      svgEl("circle", { id: "easy-svg-pled-1", class: "ds-pled", cx: "208", cy: "121", r: "2.6", fill: "#334155" }),
      svgEl("circle", { id: "easy-svg-pled-2", class: "ds-pled led-on", cx: "220", cy: "121", r: "2.6", fill: "#e2e8f0" }),
      svgEl("circle", { id: "easy-svg-pled-3", class: "ds-pled", cx: "232", cy: "121", r: "2.6", fill: "#334155" }),
      svgEl("circle", { id: "easy-svg-pled-4", class: "ds-pled", cx: "244", cy: "121", r: "2.6", fill: "#334155" }),
      svgEl("circle", { id: "easy-svg-btn-ps", cx: "220", cy: "143", r: "6", fill: "#0f172a", stroke: "#627a9e", "stroke-width": "1.2" }),
      svgEl("rect", { id: "easy-svg-mute-led", x: "210", y: "156", width: "20", height: "5.5", rx: "2.75", fill: "#64748b" }),
      svgEl("g", { class: "ds-speaker-grille", fill: "#334155", opacity: "0.75" }, speakerDots),
      svgEl("rect", { class: "ds-dpad-base", x: "91", y: "83", width: "18", height: "46", rx: "4", fill: "#1e293b", stroke: "#627a9e", "stroke-width": "1.2" }),
      svgEl("rect", { class: "ds-dpad-base", x: "77", y: "97", width: "46", height: "18", rx: "4", fill: "#1e293b", stroke: "#627a9e", "stroke-width": "1.2" }),
      svgEl("rect", { id: "easy-svg-dpad-up", x: "93", y: "85", width: "14", height: "13", rx: "2.5", fill: "#334155" }),
      svgEl("rect", { id: "easy-svg-dpad-down", x: "93", y: "114", width: "14", height: "13", rx: "2.5", fill: "#334155" }),
      svgEl("rect", { id: "easy-svg-dpad-left", x: "79", y: "99", width: "13", height: "14", rx: "2.5", fill: "#334155" }),
      svgEl("rect", { id: "easy-svg-dpad-right", x: "108", y: "99", width: "13", height: "14", rx: "2.5", fill: "#334155" }),
      svgEl("circle", { id: "easy-svg-btn-tri", class: "ds-face-btn", cx: "340", cy: "84", r: "10", fill: "#1e293b", stroke: "#10b981", "stroke-width": "1.8" }),
      svgEl("polygon", { class: "ds-face-glyph", points: "340,78.5 344.8,87.2 335.2,87.2", fill: "none", stroke: "#6ee7b7", "stroke-width": "1.4", "stroke-linejoin": "round", "pointer-events": "none" }),
      svgEl("circle", { id: "easy-svg-btn-cir", class: "ds-face-btn", cx: "361", cy: "105", r: "10", fill: "#1e293b", stroke: "#f43f5e", "stroke-width": "1.8" }),
      svgEl("circle", { class: "ds-face-glyph", cx: "361", cy: "105", r: "4.5", fill: "none", stroke: "#fda4af", "stroke-width": "1.4", "pointer-events": "none" }),
      svgEl("circle", { id: "easy-svg-btn-cro", class: "ds-face-btn", cx: "340", cy: "126", r: "10", fill: "#1e293b", stroke: "#38bdf8", "stroke-width": "1.8" }),
      svgEl("path", { class: "ds-face-glyph", d: "M336.2,122.2 L343.8,129.8 M343.8,122.2 L336.2,129.8", stroke: "#7dd3fc", "stroke-width": "1.5", "stroke-linecap": "round", "pointer-events": "none" }),
      svgEl("circle", { id: "easy-svg-btn-squ", class: "ds-face-btn", cx: "319", cy: "105", r: "10", fill: "#1e293b", stroke: "#c084fc", "stroke-width": "1.8" }),
      svgEl("rect", { class: "ds-face-glyph", x: "314.8", y: "100.8", width: "8.4", height: "8.4", rx: "1", fill: "none", stroke: "#e9d5ff", "stroke-width": "1.4", "pointer-events": "none" }),
      svgEl("circle", { class: "ds-well-body", cx: "155", cy: "160", r: "25", fill: "url(#easy-ds-well)", stroke: "#64748b", "stroke-width": "2" }),
      svgEl("circle", { id: "easy-svg-ls-dot", cx: "155", cy: "160", r: "9.5", fill: "#38bdf8", stroke: "#bae6fd", "stroke-width": "1.4" }),
      svgEl("circle", { class: "ds-well-body", cx: "285", cy: "160", r: "25", fill: "url(#easy-ds-well)", stroke: "#64748b", "stroke-width": "2" }),
      svgEl("circle", { id: "easy-svg-rs-dot", cx: "285", cy: "160", r: "9.5", fill: "#38bdf8", stroke: "#bae6fd", "stroke-width": "1.4" }),
    ];
    return svgEl("svg", { id: "easy-ds-svg", class: "ds-svg-shared disconnected", viewBox: "0 0 440 264", role: "img", "aria-label": "Интерактивная схема DualSense" }, kids);
  }

  function enhanceProDualSenseSvg() {
    const svg = $("ds-svg");
    if (!svg) return;
    if (!$("svg-touch-1")) {
      const t1 = svgEl("circle", { id: "svg-touch-1", cx: "238", cy: "86", r: "5.5", fill: "#fb7185", opacity: "0" });
      const t0 = $("svg-touch-0");
      if (t0 && typeof t0.after === "function") t0.after(t1);
      else svg.append(t1);
    }
    if (!$("svg-ripple-l")) {
      const ripL = svgEl("g", { id: "svg-ripple-l", class: "ds-grip-ripple", opacity: "0" }, [
        svgEl("circle", { cx: "48", cy: "198", r: "16", fill: "none", stroke: "#38bdf8", "stroke-width": "1.6", opacity: "0.7" }),
        svgEl("circle", { cx: "48", cy: "198", r: "24", fill: "none", stroke: "#38bdf8", "stroke-width": "1.1", opacity: "0.4" }),
      ]);
      const ripR = svgEl("g", { id: "svg-ripple-r", class: "ds-grip-ripple", opacity: "0" }, [
        svgEl("circle", { cx: "392", cy: "198", r: "16", fill: "none", stroke: "#fb7185", "stroke-width": "1.6", opacity: "0.7" }),
        svgEl("circle", { cx: "392", cy: "198", r: "24", fill: "none", stroke: "#fb7185", "stroke-width": "1.1", opacity: "0.4" }),
      ]);
      svg.append(ripL, ripR);
    }
    const mkEl = (tag, props = {}, kids = []) => {
      const n = document.createElement(tag);
      Object.entries(props).forEach(([k, v]) => {
        if (k === "className") n.className = v;
        else if (k === "textContent") n.textContent = v;
        else if (v !== undefined && v !== null) n.setAttribute(k, String(v));
      });
      kids.forEach((c) => { if (c) n.append(c); });
      return n;
    };
    const wrap = svg.parentElement;
    if (wrap && !$("ds-trig-summary")) {
      const strip = mkEl("div", { id: "ds-trig-summary", className: "badge-row trigger-summary-strip" }, [
        mkEl("span", { id: "ds-trig-sum-l2", className: "badge badge-info", textContent: "L2: Выкл · S0" }),
        mkEl("span", { id: "ds-trig-sum-r2", className: "badge badge-info", textContent: "R2: Выкл · S0" }),
      ]);
      if (typeof wrap.after === "function") wrap.after(strip);
    }
  }

  function updateTouchPoint(node, tp) {
    if (!node) return;
    if (tp && tp.active) {
      setAttr(node, "cx", 156 + Math.round((Math.min(1919, Math.max(0, finiteNum(tp.x))) / 1919) * 128));
      setAttr(node, "cy", 60 + Math.round((Math.min(1079, Math.max(0, finiteNum(tp.y))) / 1079) * 58));
      setAttr(node, "opacity", "1");
    } else {
      setAttr(node, "opacity", "0");
    }
  }

  function updateDualSenseSvg(prefix, inp, out, connected, opts = {}) {
    const isEasy = prefix === "easy-svg";
    const svg = $(isEasy ? "easy-ds-svg" : "ds-svg");
    if (svg) svg.classList.toggle("disconnected", !connected);
    const l2 = clampByte(opts.l2 !== undefined ? opts.l2 : inp.l2, 0);
    const r2 = clampByte(opts.r2 !== undefined ? opts.r2 : inp.r2, 0);
    setAttr($(`${prefix}-l2-fill`), "width", Math.round((l2 / 255) * 76));
    setAttr($(`${prefix}-r2-fill`), "width", Math.round((r2 / 255) * 76));

    const sx = (v) => (connected ? Math.round((clampByte(v, 128) - 128) / 8) : 0);
    setAttr($(`${prefix}-ls-dot`), "cx", 155 + sx(inp.lx));
    setAttr($(`${prefix}-ls-dot`), "cy", 160 + sx(inp.ly));
    setAttr($(`${prefix}-rs-dot`), "cx", 285 + sx(inp.rx));
    setAttr($(`${prefix}-rs-dot`), "cy", 160 + sx(inp.ry));

    const hex = connected ? rgbToHex(out.lightbar_rgb) : "#0070f3";
    setAttr($(isEasy ? "easy-svg-lb-l" : "svg-lightbar-l"), "stroke", hex);
    setAttr($(isEasy ? "easy-svg-lb-r" : "svg-lightbar-r"), "stroke", hex);
    if (isEasy) {
      const s0 = $("easy-svg-lb-stop-0");
      const s1 = $("easy-svg-lb-stop-1");
      if (s0 && s1) {
        setAttr(s0, "stop-color", hex);
        setAttr(s0, "stop-opacity", connected ? "0.22" : "0.02");
        setAttr(s1, "stop-color", hex);
        setAttr(s1, "stop-opacity", connected ? "0.08" : "0.01");
      }
    }

    const pled = out.player_leds ?? 4;
    for (let i = 0; i < 5; i += 1) {
      const led = $(`${prefix}-pled-${i}`);
      const on = connected && Boolean(pled & (1 << i));
      setAttr(led, "fill", on ? "#e2e8f0" : "#334155");
      if (led) { led.classList.add("ds-pled"); led.classList.toggle("led-on", on); }
    }
    const effMute = connected ? (out.mute_led ? out.mute_led : (inp.mic_muted ? 1 : 0)) : 0;
    const muteEl = $(`${prefix}-mute-led`);
    setAttr(muteEl, "fill", effMute > 0 ? "#f59e0b" : "#475569");
    if (muteEl) {
      muteEl.classList.toggle("mute-on", effMute > 0);
      muteEl.classList.toggle("mute-pulse", effMute === 2);
    }

    const b0 = connected ? (opts.b0 !== undefined ? opts.b0 : (inp.buttons_0 || 0)) : 0;
    const b1 = connected ? (opts.b1 !== undefined ? opts.b1 : (inp.buttons_1 || 0)) : 0;
    const b2 = connected ? (inp.buttons_2 || 0) : 0;
    const dp = connected ? (inp.dpad ?? 8) : 8;
    const setBtn = (id, on, col, off = "#1e293b") => {
      const node = $(id);
      if (!node) return;
      setAttr(node, "fill", on ? col : off);
      node.classList.toggle("btn-pressed", Boolean(on));
    };
    setBtn(`${prefix}-btn-squ`, b0 & 0x10, "#c084fc");
    setBtn(`${prefix}-btn-cro`, b0 & 0x20, "#38bdf8");
    setBtn(`${prefix}-btn-cir`, b0 & 0x40, "#f43f5e");
    setBtn(`${prefix}-btn-tri`, b0 & 0x80, "#10b981");
    setBtn(`${prefix}-btn-l1`, b1 & 0x01, "#38bdf8");
    setBtn(`${prefix}-btn-r1`, b1 & 0x02, "#f43f5e");
    setBtn(`${prefix}-btn-create`, b1 & 0x10, "#56ccf2", "#334155");
    setBtn(`${prefix}-btn-options`, b1 & 0x20, "#56ccf2", "#334155");
    setBtn(`${prefix}-btn-ps`, b2 & 0x01, "#56ccf2", "#0f172a");
    setBtn(`${prefix}-dpad-up`, dp === 0 || dp === 1 || dp === 7, "#38bdf8", "#334155");
    setBtn(`${prefix}-dpad-right`, dp === 1 || dp === 2 || dp === 3, "#38bdf8", "#334155");
    setBtn(`${prefix}-dpad-down`, dp === 3 || dp === 4 || dp === 5, "#38bdf8", "#334155");
    setBtn(`${prefix}-dpad-left`, dp === 5 || dp === 6 || dp === 7, "#38bdf8", "#334155");

    const lsDot = $(`${prefix}-ls-dot`);
    const rsDot = $(`${prefix}-rs-dot`);
    if (lsDot) lsDot.classList.toggle("btn-pressed", Boolean(b1 & 0x40));
    if (rsDot) rsDot.classList.toggle("btn-pressed", Boolean(b1 & 0x80));

    updateTouchPoint($(`${prefix}-touch-0`), connected ? inp.touch_0 : null);
    updateTouchPoint($(`${prefix}-touch-1`), connected ? inp.touch_1 : null);

    const mL = connected ? clampByte(out.motor_left, 0) : 0;
    const mR = connected ? clampByte(out.motor_right, 0) : 0;
    const ripL = $(`${prefix}-ripple-l`);
    const ripR = $(`${prefix}-ripple-r`);
    if (ripL) setAttr(ripL, "opacity", mL > 4 ? Math.min(1, 0.35 + (mL / 255) * 0.65).toFixed(2) : "0");
    if (ripR) setAttr(ripR, "opacity", mR > 4 ? Math.min(1, 0.35 + (mR / 255) * 0.65).toFixed(2) : "0");
    if (svg) svg.classList.toggle("rumble-active", mL > 0 || mR > 0);

    if (!isEasy && opts.triggerFeedback !== undefined) {
      const fmtSide = (tag, eff, fb) => {
        const m = MODE_SHORT_RU[(eff && eff.mode) || "off"] || String((eff && eff.mode) || "off");
        const loc = fb && Number.isFinite(Number(fb.stop_location)) ? Math.max(0, Math.min(9, Math.round(Number(fb.stop_location)))) : 0;
        const stLbl = fb && fb.motor_status ? (STOP_RU[fb.motor_status] || fb.motor_status) : "Свободен";
        return `${tag}: ${m} · ${stLbl} (S${loc})`;
      };
      const lEl = $("ds-trig-sum-l2");
      const rEl = $("ds-trig-sum-r2");
      const tf = opts.triggerFeedback || {};
      const setTxt = (el, v) => { if (!el) return; if (window.DSB && typeof window.DSB.setText === "function") window.DSB.setText(el, v); else if (el.textContent !== v) el.textContent = v; };
      setTxt(lEl, connected ? fmtSide("L2", out.left_trigger, tf.left) : "L2: Ожидание · S0");
      setTxt(rEl, connected ? fmtSide("R2", out.right_trigger, tf.right) : "R2: Ожидание · S0");
    }
  }

  window.DSB_SVG = { buildSimpleDualSenseSvg, enhanceProDualSenseSvg, updateDualSenseSvg };
})();
