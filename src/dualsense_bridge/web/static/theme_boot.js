/* DualSense Bridge v0.6.4 — Synchronous Zero-FOUC Theme & Mode Boot (Strict CSP) */
"use strict";

(function () {
  var root = document.documentElement;
  if (!root) return;
  var mode = "simple";
  var pref = "dark";
  try {
    var qs = new URLSearchParams(window.location.search || "").get("mode");
    var rawHash = String(window.location.hash || "").trim().toLowerCase();
    var hashMode = rawHash === "#pro" ? "pro" : (rawHash === "#simple" ? "simple" : "");
    if (qs === "simple" || qs === "pro") {
      mode = qs;
    } else if (hashMode) {
      mode = hashMode;
    } else {
      var savedMode = window.localStorage.getItem("dsb_ui_mode");
      if (savedMode === "simple" || savedMode === "pro") mode = savedMode;
    }
  } catch (_e) {
    /* fail closed to simple */
  }
  try {
    var savedTheme = window.localStorage.getItem("dsb_theme");
    if (savedTheme === "auto" || savedTheme === "dark" || savedTheme === "light") {
      pref = savedTheme;
    }
  } catch (_e) {
    /* fail closed to dark */
  }
  var resolved = pref;
  if (pref === "auto") {
    var prefersLight =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: light)").matches;
    resolved = prefersLight ? "light" : "dark";
  }
  root.setAttribute("data-ui-mode", mode);
  root.setAttribute("data-theme-pref", pref);
  root.setAttribute("data-theme", resolved);
})();
