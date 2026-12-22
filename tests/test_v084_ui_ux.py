"""Regression tests for v0.8.4 Batch G UI/UX, i18n, Overlay, Panic, Perf, and Legal fixes.

Covers:
- UX-001: Long unbroken DSB1/DSB2 recipe toast wrapping (320px-1440px, dismiss button in-viewport)
- UX-002: Complete EN localization across Easy cards, perks, banners, Pro Mod Hub, toasts & Legal UI
- BUG-023: Lossless RU -> EN -> RU origTextMap/origAttrMap round-trip without freezing new updates
- UX-003: deriveModPageUrl accepts nexus:<game>/<id> while rejecting malformed/non-Nexus URLs
- UX-005: overlay.js SOURCE_RU canonical ArbitrationSource keys matching ru_errors.js (?lang=en ok)
- UX-006: ru_errors.js MutationObserver translates empty-text element/descendant attrs without loops
- UX-007: .easy-seg-btn Light-theme contrast >= 4.5:1 throughout mode transitions
- UX-008: Compact <= 480px .topbar (< 150px) & .tablist scroll affordance (forced-colors safe)
- BUG-018: visual_widgets.js runPanicReset calls POST /api/panic-reset with 404-only legacy fallback
- PERF-001: easy_ui.js eliminates 3s unconditional REST polling while WS is connected
- LEGAL-001: Help drawer Legal button opens /api/legal/notices cleanly (zero innerHTML/inline style)
"""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
from typing import Any

import pytest
from tests.test_v064_w5b_ui_e2e import (
    _attach_error_collectors,
    _live_mock_server,
    _parse_rgb_tuple,
    _wcag_contrast,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


def _run_node(script: str, extra_args: list[str] | None = None) -> dict[str, Any]:
    """Execute an inline Node.js verification script with STATIC_DIR as argv[1]."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node executable is required for JS contract tests"
    cmd = [node_bin, "-e", script, str(STATIC_DIR), *(extra_args or [])]
    proc = subprocess.run(  # noqa: S603
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    parsed: dict[str, Any] = json.loads(proc.stdout.strip())
    return parsed


@pytest.mark.unit
def test_v084_ux001_alert_and_toast_wrapping_css_rules() -> None:
    """UX-001: Alert banner and stacked toasts wrap unbroken DSB1/DSB2 tokens safely."""
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    ui_css = (STATIC_DIR / "ui_polish.css").read_text(encoding="utf-8")

    alert_block = re.search(r"\.alert\s*\{([^}]+)\}", styles_css)
    assert alert_block is not None
    assert "min-width: 0" in alert_block.group(1)
    assert "overflow-wrap: anywhere" in alert_block.group(1)
    assert "word-break: break-word" in alert_block.group(1)

    banner_text = re.search(r"#banner-alert-text\s*\{([^}]+)\}", styles_css)
    assert banner_text is not None
    assert "min-width: 0" in banner_text.group(1)
    assert "overflow-wrap: anywhere" in banner_text.group(1)
    assert "word-break: break-word" in banner_text.group(1)

    toast_span = re.search(r"\.dsb-toast-item\s*>\s*span\s*\{([^}]+)\}", ui_css)
    assert toast_span is not None
    assert "min-width: 0" in toast_span.group(1)
    assert "overflow-wrap: anywhere" in toast_span.group(1)


@pytest.mark.unit
def test_v084_ux002_en_translations_complete_and_preserve_proper_names() -> None:
    """UX-002: All audit/dynamic RU UI strings translate cleanly to EN without mangling names."""
    samples: list[str] = [
        "Своя папка",
        "✨ Есть DualSense-мод",
        "Авто-уступка игре (для прямого мода DualSense)",
        "Профиль: Вестерн (RDR2)",
        "Авто · Вестерн (RDR2)",
        "🛡 Подготовить к онлайну",
        "🛡 Подготовить к онлайну — Red Dead Redemption 2",
        "DualSense-моды (3)",
        "DualSense-моды (2) · ⚠ проверьте файлы",
        "Вспомогательные загрузчики (2)",
        "🔧 Вспомогательные загрузчики (2) — нужны только для отдельных модов",
        (
            "Ставить отдельно не нужно, если выбранный DualSense-мод их не требует — "
            "смотрите блок «Требует» на карточке мода."
        ),
        "DS5SenseLink сам подстраивает курки и вибрацию под эту игру",
        (
            "У игры есть своя поддержка DualSense по USB: при запуске мост сам уступит "
            "ей геймпад (авто-уступка), чтобы не было конфликтов"
        ),
        "Передаёт в эмулятор движения гироскопа и сопротивление курков",
        (
            "Встроенная автоподстройка уже работает сама. Скопируйте команду, если хотите "
            "переключать режим из Playnite или bat-скрипта."
        ),
        "Применить режим «Шутер»",
        "🆕 Обнаружена новая игра",
        (
            "Обнаружена нераспознанная игра «Hollow Knight» (hollow_knight.exe). "
            "Выберите режим в 1 клик:"
        ),
        "🎮 Родной DualSense (USB)",
        "✕ Не игра",
        "✨ Доступен DualSense-мод: OldKrab RDR2 DualSense",
        (
            "Базовый профиль уже активен. Можно установить проверенный мод "
            "для полных эффектов в игре:"
        ),
        "Установить в 1 клик (SHA-256)",
        "Не напоминать",
        "✓ курки оружия",
        "✓ нативная вибрация USB",
        "✓ авто-уступка игре (без конфликтов)",
        "✓ адаптивные курки",
        "✓ работает через встроенный мост",
        "✓ иконки кнопок PlayStation",
        "✓ телеметрия тормоза и газа",
        "✓ вибрация дороги",
        "✓ служебный загрузчик модов",
        "✓ помощник для DualSense",
        "✓ снижает просадки FPS",
        "✓ стабильная вибрация без отвалов",
        (
            "Разное усилие на курке R2 для револьверов, винтовок, дробовиков "
            "и тугого натяжения лука"
        ),
        "Натяжение лассо, отдача при стрельбе и ощутимые удары в рукопашных драках",
        "Вибрация копыт коня, езды в повозке, погоды и сердцебиения при низком здоровье",
        "SHA-256 вычислен",
        "Установлен: nexus_rdr2_ps_icons",
        "✓ Файлы целы",
        "⚠ Бэкап повреждён",
        "⚠ Пропало файлов: 2",
        "⚠ После патча пропало: 1",
        "Игра: Red Dead Redemption 2 · файлов: 12, бэкапов: 1.",
        "Игра: Red Dead Redemption 2 · файлов: 3.",
        "Откатить — nexus_rdr2_ps_icons",
        "Сбросить — default",
        "Установить (SHA-256) — OldKrab",
        "📁 Выбрать .zip — RDR2 PS Icons",
        "SHA-256: abc123def · Ручной запуск/прошивка пользователем",
        "Код настроек: DSB1:ABCDEF123456",
        "Код настроек: скопировано в буфер обмена.",
        "📜 Лицензии",
        "Открыть /api/legal/notices ↗",
        "Лицензии и уведомления OSS",
        (
            "📜 Лицензия проекта и уведомления сторонних библиотек "
            "(LICENSE / NOTICE / THIRD_PARTY_LICENSES)"
        ),
    ]
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const ctx = {
  window: {
    location: { search: "?lang=en" },
    localStorage: { getItem: () => null, setItem() {} },
  },
  URLSearchParams,
  WeakMap, Set, Map, RegExp, Object, Array, String, Number, Boolean, Math,
};
ctx.window.window = ctx.window;
vm.runInNewContext(fs.readFileSync(process.argv[1] + "/ru_errors.js", "utf8"), ctx);
const i18n = ctx.window.DSB_I18N;
assert.strictEqual(i18n.getLang(), "en");

const samples = JSON.parse(process.argv[2]);
const leaks = [];
for (const s of samples) {
  const out = i18n.t(s);
  if (/[А-Яа-яЁё]/.test(out)) leaks.push({ in: s, out });
}
assert.deepStrictEqual(leaks, [], "Untranslated Cyrillic in EN: " + JSON.stringify(leaks));

// Negative criteria: preserve user-supplied proper names verbatim
assert.strictEqual(i18n.t("Профиль: МойПрофиль"), "Profile: МойПрофиль");
assert.strictEqual(i18n.t("Игра: Ведьмак 3 · Мост активен"), "Game: Ведьмак 3 · Bridge active");

// Negative criteria: RU mode must remain completely unmodified
i18n.setLang("ru", false);
assert.strictEqual(i18n.t("Своя папка"), "Своя папка");
assert.strictEqual(i18n.t("Профиль: Вестерн (RDR2)"), "Профиль: Вестерн (RDR2)");

console.log(JSON.stringify({ checked: samples.length, leaks: leaks.length }));
"""
    res = _run_node(script, [json.dumps(samples, ensure_ascii=False)])
    assert res["leaks"] == 0
    assert res["checked"] >= 55


@pytest.mark.unit
def test_v084_bug023_orig_text_map_roundtrip_and_genuine_updates() -> None:
    """BUG-023: Partial EN translations never overwrite origTextMap; genuine new RU updates do."""
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

let observerCb = null;
class FakeMutationObserver {
  constructor(cb) { observerCb = cb; }
  observe() {}
  disconnect() {}
}

function mkText(val, parent) {
  return { nodeType: 3, nodeValue: val, parentNode: parent };
}
function mkEl(tag, attrs = {}, kids = []) {
  const map = { ...attrs };
  const node = {
    nodeType: 1, tagName: tag.toUpperCase(), id: map.id || "",
    childNodes: [], isConnected: true, parentNode: null,
    get firstChild() { return this.childNodes[0] || null; },
    get textContent() {
      return this.childNodes.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join("");
    },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(map, k) ? map[k] : null; },
    setAttribute(k, v) { map[k] = String(v); },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(map, k); },
    querySelectorAll() {
      const out = [];
      const walk = (n) => {
        for (const c of n.childNodes) {
          if (c.nodeType === 1) {
            const hasA = c.hasAttribute("placeholder")
              || c.hasAttribute("title") || c.hasAttribute("aria-label");
            if (hasA) out.push(c);
            walk(c);
          }
        }
      };
      walk(this);
      return out;
    },
  };
  kids.forEach((k) => { k.parentNode = node; node.childNodes.push(k); });
  return node;
}

const spanEl = mkEl("span", { title: "Откатить — МойМод" });
const textNode = mkText("Профиль: МойПрофиль", spanEl);
spanEl.childNodes.push(textNode);
const body = mkEl("body", {}, [spanEl]);
const docEl = mkEl("html");

const document = {
  readyState: "complete",
  title: "DS5SenseLink",
  documentElement: docEl,
  body,
  getElementById: () => null,
  querySelector: () => null,
  createTreeWalker(root) {
    const nodes = [];
    const walk = (n) => {
      for (const c of n.childNodes || []) {
        if (c.nodeType === 3) nodes.push(c);
        else if (c.nodeType === 1) walk(c);
      }
    };
    walk(root);
    let idx = 0;
    return { nextNode: () => (idx < nodes.length ? nodes[idx++] : null) };
  },
};

const ctx = {
  window: {
    location: { search: "?lang=ru" },
    localStorage: { getItem: () => null, setItem() {} },
    addEventListener() {},
    requestAnimationFrame: (fn) => fn(),
  },
  document,
  MutationObserver: FakeMutationObserver,
  URLSearchParams,
  WeakMap, Set, Map, RegExp, Object, Array, String, Number, Boolean, Math,
  setTimeout: (fn) => { fn(); return 1; },
};
ctx.window.window = ctx.window;
vm.runInNewContext(fs.readFileSync(process.argv[1] + "/ru_errors.js", "utf8"), ctx);
const i18n = ctx.window.DSB_I18N;

// 1) Switch RU -> EN: partial translation leaves Cyrillic proper name
i18n.setLang("en", false);
assert.strictEqual(textNode.nodeValue, "Profile: МойПрофиль");
assert.strictEqual(spanEl.getAttribute("title"), "Rollback — МойМод");

// 2) Second EN pass + MutationObserver characterData on already-translated partial value
assert.ok(typeof observerCb === "function", "MutationObserver must be attached in EN mode");
observerCb([{ type: "characterData", target: textNode }]);
i18n.applyNow();
assert.strictEqual(textNode.nodeValue, "Profile: МойПрофиль");

// 3) Switch EN -> RU: MUST restore exact original Russian string
i18n.setLang("ru", false);
assert.strictEqual(textNode.nodeValue, "Профиль: МойПрофиль");
assert.strictEqual(spanEl.getAttribute("title"), "Откатить — МойМод");

// 4) Negative: genuine new Russian text written while in EN mode MUST update origTextMap
i18n.setLang("en", false);
assert.strictEqual(textNode.nodeValue, "Profile: МойПрофиль");
textNode.nodeValue = "Игра: Сталкер · Мост активен";
observerCb([{ type: "characterData", target: textNode }]);
assert.strictEqual(textNode.nodeValue, "Game: Сталкер · Bridge active");

// Switch EN -> RU: restores the NEW Russian text, not the stale first string!
i18n.setLang("ru", false);
assert.strictEqual(textNode.nodeValue, "Игра: Сталкер · Мост активен");

console.log(JSON.stringify({ ok: true }));
"""
    res = _run_node(script)
    assert res["ok"] is True


@pytest.mark.unit
def test_v084_ux003_derive_mod_page_url_nexus_colon_and_validation() -> None:
    """UX-003: deriveModPageUrl accepts nexus:<game>/<id> while rejecting malformed URLs."""
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const src = fs.readFileSync(process.argv[1] + "/catalog_ui.js", "utf8");
const m = src.match(/function deriveModPageUrl[\s\S]*?\n  \}/);
assert.ok(m, "deriveModPageUrl not found in catalog_ui.js");

const fn = vm.runInNewContext(`(${m[0]})`, { RegExp, Error, String });

// Valid shorthands (including placeholder syntax nexus:game/id)
assert.strictEqual(
  fn("nexusmods", "nexus:cyberpunk2077/4156", "", ""),
  "https://www.nexusmods.com/cyberpunk2077/mods/4156",
);
assert.strictEqual(
  fn("nexusmods", "nexusmods:reddeadredemption2/660", "", ""),
  "https://www.nexusmods.com/reddeadredemption2/mods/660",
);
assert.strictEqual(
  fn("nexusmods", "nexus/skyrimspecialedition/66165", "", ""),
  "https://www.nexusmods.com/skyrimspecialedition/mods/66165",
);
assert.strictEqual(
  fn("nexusmods", "NEXUS:control/42", "", ""),
  "https://www.nexusmods.com/control/mods/42",
);

// Negative criteria: reject non-Nexus / malformed inputs
const badCases = [
  ["nexusmods", "nexus:game/not-a-number", "", ""],
  ["nexusmods", "nexus:../etc/123", "", ""],
  ["nexusmods", "evil:game/123", "https://evil.example/mods/123", ""],
  ["nexusmods", "javascript:alert(1)", "", ""],
  ["nexusmods", "nexus:game/123/extra", "", ""],
];
for (const [tier, repo, apiUrl, pageUrl] of badCases) {
  assert.throws(() => fn(tier, repo, apiUrl, pageUrl), /NexusMods/);
}

console.log(JSON.stringify({ ok: true, rejected: badCases.length }));
"""
    res = _run_node(script)
    assert res["ok"] is True


@pytest.mark.unit
def test_v084_ux005_overlay_canonical_arbitration_sources_ru_and_en() -> None:
    """UX-005: overlay.js maps canonical ArbitrationSource keys in RU without breaking EN."""
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function evalOverlaySource(lang, source, label) {
  const byId = new Map();
  const mk = (id) => {
    const attrs = {};
    const n = {
      id, textContent: "", className: "", value: 0, hidden: false,
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute(k, v) { attrs[k] = String(v); },
      getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
      getContext() { return null; }, closest() { return null; },
    };
    byId.set(id, n); return n;
  };
  [
    "hud-root", "ov-lb-fill", "ov-ws-dot", "ov-game", "ov-profile", "ov-conn", "ov-battery",
    "ov-l2-bar", "ov-r2-bar", "ov-l2-val", "ov-r2-val", "ov-trig-fb", "ov-vcm-l", "ov-vcm-r",
    "ov-vcm-l-val", "ov-vcm-r-val", "ov-hap-mode", "ov-gyro-val", "ov-pad-act",
    "ov-lbl-triggers", "ov-lbl-haptics", "ov-lbl-gyro", "ov-lbl-pad",
  ].forEach(mk);

  const listeners = {};
  const snap = {
    connected: true, is_mock: false,
    device: { connection_mode: "usb" },
    arbitration: { active_game: "RDR2", active_source: source, label, connection_mode: "usb" },
    input: { l2: 0, r2: 0, battery_percent: 90, battery_status: "discharging" },
    output: {},
  };
  const ctx = {
    window: {
      devicePixelRatio: 1,
      location: { protocol: "http:", host: "127.0.0.1:8799", search: `?lang=${lang}` },
      addEventListener(t, fn) { listeners[t] = fn; },
    },
    location: { protocol: "http:", host: "127.0.0.1:8799", search: `?lang=${lang}` },
    document: {
      hidden: false, documentElement: mk("__root"), body: { classList: { add() {} } },
      getElementById: (id) => byId.get(id) || null,
      querySelectorAll: () => [], addEventListener() {},
    },
    WebSocket: class { constructor() { this.readyState = 1; } addEventListener() {} },
    URLSearchParams,
    fetch: () => Promise.resolve({
      ok: true, status: 200, headers: { get: () => "application/json" },
      json: async () => ({ ok: true, data: snap }),
    }),
    setTimeout: () => 1, clearTimeout: () => {},
    Number, String, Boolean, Array, Object, Set, Math, JSON, Promise,
  };
  ctx.WebSocket.OPEN = 1; ctx.WebSocket.CONNECTING = 0; ctx.WebSocket.CLOSED = 3;
  vm.runInNewContext(fs.readFileSync(process.argv[1] + "/overlay.js", "utf8"), ctx);
  if (listeners.DOMContentLoaded) listeners.DOMContentLoaded();
  return new Promise((resolve) => {
    setImmediate(() => setImmediate(() => resolve(byId.get("ov-profile").textContent)));
  });
}

(async () => {
  const expectedRu = {
    GAME_PROFILE: "Профиль игры",
    MOD_UDP: "Мод DSX",
    TELEMETRY: "Телеметрия",
    AUDIO_TRIGGER: "Звук→курки",
    MANUAL_LAB: "Ручной",
    DEFAULT: "По умолчанию",
  };
  for (const [src, ru] of Object.entries(expectedRu)) {
    assert.strictEqual(await evalOverlaySource("ru", src, ""), ru, `RU mismatch for ${src}`);
    assert.strictEqual(await evalOverlaySource("ru", src, "rdr2"), `${ru}: rdr2`);
    assert.strictEqual(await evalOverlaySource("en", src, ""), src, `EN mismatch for ${src}`);
    assert.strictEqual(await evalOverlaySource("en", src, "rdr2"), `${src}: rdr2`);
  }
  console.log(JSON.stringify({ ok: true, checked: Object.keys(expectedRu).length }));
})();
"""
    res = _run_node(script)
    assert res["ok"] is True
    assert res["checked"] == 6


@pytest.mark.unit
def test_v084_ux006_mutation_observer_translates_empty_text_attrs_no_loop() -> None:
    """UX-006: Dynamically inserted controls with empty textContent get attrs translated cleanly."""
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

let observerCb = null;
let observeOpts = null;
class FakeMutationObserver {
  constructor(cb) { observerCb = cb; }
  observe(_target, opts) { observeOpts = opts; }
  disconnect() {}
}

function mkEl(tag, attrs = {}, kids = []) {
  const map = { ...attrs };
  let setAttrCalls = 0;
  const node = {
    nodeType: 1, tagName: tag.toUpperCase(), id: map.id || "",
    childNodes: [], isConnected: true, parentNode: null,
    get setAttrCount() { return setAttrCalls; },
    get firstChild() { return this.childNodes[0] || null; },
    get textContent() {
      return this.childNodes.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join("");
    },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(map, k) ? map[k] : null; },
    setAttribute(k, v) { setAttrCalls += 1; map[k] = String(v); },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(map, k); },
    querySelectorAll() {
      const out = [];
      const walk = (n) => {
        for (const c of n.childNodes) {
          if (c.nodeType === 1) {
            const hasA = c.hasAttribute("placeholder")
              || c.hasAttribute("title") || c.hasAttribute("aria-label");
            if (hasA) out.push(c);
            walk(c);
          }
        }
      };
      walk(this);
      return out;
    },
  };
  kids.forEach((k) => { k.parentNode = node; node.childNodes.push(k); });
  return node;
}

const topbar = mkEl("header", { class: "topbar" });
const body = mkEl("body", {}, [topbar]);
const document = {
  readyState: "complete", title: "DS5SenseLink",
  documentElement: mkEl("html"), body,
  getElementById: () => null,
  querySelector: (sel) => (sel === ".topbar" ? topbar : null),
  createElement: (tag) => Object.assign(mkEl(tag), { addEventListener() {} }),
  createTreeWalker: () => ({ nextNode: () => null }),
};
topbar.append = (...kids) => {
  kids.forEach((k) => { k.parentNode = topbar; topbar.childNodes.push(k); });
};

const ctx = {
  window: {
    location: { search: "?lang=en" },
    localStorage: { getItem: () => null, setItem() {} },
    addEventListener() {},
    requestAnimationFrame: (fn) => fn(),
  },
  document,
  MutationObserver: FakeMutationObserver,
  URLSearchParams,
  WeakMap, Set, Map, RegExp, Object, Array, String, Number, Boolean, Math,
  setTimeout: (fn) => { fn(); return 1; },
};
ctx.window.window = ctx.window;
vm.runInNewContext(fs.readFileSync(process.argv[1] + "/ru_errors.js", "utf8"), ctx);

// Negative check: observer must not subscribe to attributes (prevents infinite attr loops)
assert.ok(observeOpts && !observeOpts.attributes, "Observer must not watch attributes");

// 1) Direct insertion of <input class="running-cand-filter"> with empty textContent
const filterInp = mkEl("input", {
  class: "running-cand-filter",
  placeholder: "Поиск по .exe или названию…",
  "aria-label": "Поиск запущенного процесса",
});
filterInp.parentNode = body;
body.childNodes.push(filterInp);
observerCb([{ type: "childList", addedNodes: [filterInp] }]);

assert.strictEqual(filterInp.getAttribute("placeholder"), "Filter by .exe or title…");
assert.strictEqual(filterInp.getAttribute("aria-label"), "Search running process");
assert.strictEqual(filterInp.setAttrCount, 2, "Must translate each attr exactly once");

// 2) Wrapper div with empty textContent containing descendant input + button with Cyrillic attrs
const nestedInp = mkEl("input", {
  placeholder: "Например: D:\\Games",
  title: "Подключите DualSense для теста отдачи в руках",
});
const nestedBtn = mkEl("button", { "aria-label": "Откатить — demo_mod" });
const wrapDiv = mkEl("div", {}, [nestedInp, nestedBtn]);
wrapDiv.parentNode = body;
body.childNodes.push(wrapDiv);
observerCb([{ type: "childList", addedNodes: [wrapDiv] }]);

assert.strictEqual(nestedInp.getAttribute("placeholder"), "e.g. D:\\Games");
assert.strictEqual(nestedInp.getAttribute("title"), "Connect DualSense to test haptics in hand");
assert.strictEqual(nestedBtn.getAttribute("aria-label"), "Rollback — demo_mod");

// 3) Re-notifying with already-translated nodes causes ZERO extra setAttribute writes
const beforeCount = filterInp.setAttrCount + nestedInp.setAttrCount + nestedBtn.setAttrCount;
observerCb([{ type: "childList", addedNodes: [filterInp, wrapDiv] }]);
const afterCount = filterInp.setAttrCount + nestedInp.setAttrCount + nestedBtn.setAttrCount;
assert.strictEqual(afterCount, beforeCount, "No redundant attr writes / loops");

// 4) Switching back to RU restores original Russian attributes
ctx.window.DSB_I18N.setLang("ru", false);
assert.strictEqual(filterInp.getAttribute("placeholder"), "Поиск по .exe или названию…");
assert.strictEqual(filterInp.getAttribute("aria-label"), "Поиск запущенного процесса");

console.log(JSON.stringify({ ok: true }));
"""
    res = _run_node(script)
    assert res["ok"] is True


@pytest.mark.unit
def test_v084_ux007_and_ux008_css_transitions_and_narrow_topbar_tablist() -> None:
    """UX-007 & UX-008: No fg/bg transition desync; compact narrow topbar & tablist mask."""
    easy_css = (STATIC_DIR / "easy_theme.css").read_text(encoding="utf-8")
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")

    # UX-007: .easy-seg-btn must not animate background-color or color independently
    seg_match = re.search(r"\.easy-seg-btn\s*\{([^}]+)\}", easy_css)
    assert seg_match is not None
    seg_body = seg_match.group(1)
    assert "background-color" not in seg_body
    assert re.search(r"(?<![a-z-])color\s+0\.", seg_body) is None

    # UX-008: narrow <= 480px topbar compaction + tablist scroll mask + forced-colors clear
    assert "tab-fade-x" not in styles_css
    narrow_idx = styles_css.index("@media (max-width: 480px)")
    forced_idx = styles_css.index("@media (forced-colors: active)")
    narrow_block = styles_css[narrow_idx:forced_idx]
    forced_block = styles_css[forced_idx:]
    assert "mask-image: linear-gradient(" in narrow_block
    assert "scroll-padding-inline:" in narrow_block
    assert "mask-image: none" in forced_block


@pytest.mark.unit
def test_v084_bug018_panic_reset_uses_atomic_endpoint_with_404_fallback() -> None:
    """BUG-018: runPanicReset calls POST /api/panic-reset first and falls back only on 404."""
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function loadWidgets(apiImpl) {
  const alerts = [];
  const snapshots = [];
  const ctx = {
    window: {
      DSB: {
        apiJson: apiImpl,
        showAlert: (msg, kind = "info") => alerts.push({ msg, kind }),
        renderSnapshot: (snap) => snapshots.push(snap),
      },
      addEventListener() {},
    },
    document: { getElementById: () => null, addEventListener() {}, readyState: "complete" },
    WeakSet, Set, Map, Object, Array, String, Number, Boolean, Promise, Error, Math,
  };
  ctx.window.window = ctx.window;
  vm.runInNewContext(fs.readFileSync(process.argv[1] + "/visual_widgets.js", "utf8"), ctx);
  return { runPanicReset: ctx.window.DSB_WIDGETS.runPanicReset, alerts, snapshots };
}

(async () => {
  // Case 1: Dedicated /api/panic-reset succeeds -> single atomic call, zero legacy fallback
  const calls1 = [];
  const w1 = loadWidgets(async (url, method, body) => {
    calls1.push({ url, method, body });
    return { disarmed: true, state: { connected: true, manual_pause: false } };
  });
  assert.strictEqual(await w1.runPanicReset(), true);
  assert.strictEqual(calls1.length, 1);
  assert.strictEqual(calls1[0].url, "/api/panic-reset");
  assert.strictEqual(calls1[0].method, "POST");
  assert.strictEqual(w1.snapshots.length, 1);

  // Case 2: Backend returns 404 -> falls back to legacy /api/triggers (L/R off) + /api/output
  const calls2 = [];
  const w2 = loadWidgets(async (url, method, body) => {
    calls2.push({ url, method, body });
    if (url === "/api/panic-reset") throw Object.assign(new Error("HTTP 404"), { status: 404 });
    return { ok: true };
  });
  assert.strictEqual(await w2.runPanicReset(), true);
  assert.deepStrictEqual(
    calls2.map((c) => c.url),
    ["/api/panic-reset", "/api/triggers", "/api/triggers", "/api/output"],
  );

  // Case 3: Backend returns 500 -> does NOT fall back; reports error and returns false
  const calls3 = [];
  const w3 = loadWidgets(async (url, method) => {
    calls3.push({ url, method });
    throw Object.assign(new Error("HTTP 500"), { status: 500 });
  });
  assert.strictEqual(await w3.runPanicReset(), false);
  assert.strictEqual(calls3.length, 1);
  assert.strictEqual(w3.alerts[0].kind, "error");

  console.log(JSON.stringify({ ok: true }));
})();
"""
    res = _run_node(script)
    assert res["ok"] is True


@pytest.mark.unit
def test_v084_perf001_and_legal001_easy_ui_poll_gating_and_legal_drawer() -> None:
    """PERF-001 & LEGAL-001: WS-aware fallback polling and CSP-safe Help drawer Legal panel."""
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const byId = new Map();
function mkNode(tag) {
  const attrs = {};
  const classes = new Set();
  const listeners = {};
  const node = {
    tagName: tag.toUpperCase(),
    childNodes: [],
    parentNode: null,
    _text: "",
    get id() { return attrs.id || ""; },
    set id(v) { attrs.id = String(v); byId.set(String(v), node); },
    get className() { return Array.from(classes).join(" "); },
    set className(v) {
      classes.clear();
      String(v || "").split(/\s+/).filter(Boolean).forEach((c) => classes.add(c));
    },
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v ?? ""); },
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      toggle: (c, force) => {
        const has = classes.has(c);
        const next = force === undefined ? !has : Boolean(force);
        if (next) classes.add(c); else classes.delete(c);
        return next;
      },
      contains: (c) => classes.has(c),
    },
    setAttribute(k, v) {
      if (k === "id") { attrs.id = String(v); byId.set(String(v), node); }
      else attrs[k] = String(v);
    },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k); },
    addEventListener(t, fn) { (listeners[t] = listeners[t] || []).push(fn); },
    click() {
      (listeners.click || []).forEach((fn) => fn({ preventDefault() {}, stopPropagation() {} }));
    },
    append(...kids) {
      kids.forEach((k) => {
        if (k && typeof k === "object") { k.parentNode = node; node.childNodes.push(k); }
      });
    },
    prepend(...kids) {
      kids.reverse().forEach((k) => {
        if (k && typeof k === "object") { k.parentNode = node; node.childNodes.unshift(k); }
      });
    },
    after(...kids) { if (node.parentNode) node.parentNode.append(...kids); },
    replaceChildren(...kids) { node.childNodes = []; node.append(...kids); },
    querySelectorAll: () => [],
    querySelector: () => null,
    focus() {},
  };
  return node;
}

const topbar = mkNode("header"); topbar.className = "topbar";
const main = mkNode("main"); main.id = "main-content";
const docEl = mkNode("html");
const winListeners = {};
const intervals = [];
const apiCalls = [];
let wsOpen = true;

const ctx = {
  window: {
    location: { search: "?mode=simple", hash: "" },
    localStorage: { getItem: () => null, setItem() {} },
    addEventListener(t, fn) { (winListeners[t] = winListeners[t] || []).push(fn); },
    dispatchEvent(evt) { (winListeners[evt.type] || []).forEach((fn) => fn(evt)); },
    setInterval(fn, ms) { intervals.push({ fn, ms }); return intervals.length; },
    clearInterval() {},
    DSB: {
      setText(el, t) { if (el) el.textContent = String(t ?? ""); },
      setClass(el, c) { if (el) el.className = String(c ?? ""); },
      setAttr(el, k, v) { if (el) el.setAttribute(k, v); },
    },
    DSB_API: {
      isWsOpen: () => wsOpen,
      showAlert() {},
      apiJson: async (url) => {
        apiCalls.push(url);
        if (url === "/api/legal/notices") {
          return {
            documents: {
              LICENSE: "MIT License",
              NOTICE: "Apache-2.0 NOTICE propcache yarl aiohttp OpenSSL",
              "THIRD_PARTY_LICENSES.txt": "Third-party licenses bundle",
            },
          };
        }
        return {
          easy: { preset: "auto" },
          dongle: { connection_kind: "none" },
          conflicts: { count: 0, items: [] },
        };
      },
    },
  },
  document: {
    readyState: "complete", hidden: false,
    documentElement: docEl, body: main,
    getElementById: (id) => byId.get(id) || null,
    querySelector: (sel) => (sel === ".topbar" ? topbar : sel === "main" ? main : null),
    createElement: (tag) => mkNode(tag),
    createElementNS: (_ns, tag) => mkNode(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    addEventListener() {},
  },
  CustomEvent: class {
    constructor(type, opts) { this.type = type; this.detail = opts && opts.detail; }
  },
  URLSearchParams, URL, Blob, Set, Map, Object, Array, String, Number, Boolean, Math, Date,
  JSON, Promise, Error,
  setTimeout: (fn) => { fn(); return 1; }, clearTimeout() {}, performance: { now: () => 0 },
};
ctx.window.window = ctx.window;
vm.runInNewContext(fs.readFileSync(process.argv[1] + "/easy_ui.js", "utf8"), ctx);

(async () => {
  await new Promise((r) => setImmediate(r));
  // PERF-001: slow fallback interval (>= 15s), ZERO REST polls while WS is connected!
  assert.strictEqual(intervals.length, 1, "Expected exactly 1 fallback status timer");
  assert.ok(intervals[0].ms >= 15000, "Poll must be >=15s, got " + intervals[0].ms);
  const countStatus = () => apiCalls.filter((u) => u.startsWith("/api/easy/status")).length;
  const beforeWhileOpen = countStatus();
  intervals[0].fn();
  intervals[0].fn();
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(countStatus(), beforeWhileOpen, "Must NOT poll while WS is open");

  // Fallback triggers when WS is closed
  wsOpen = false;
  intervals[0].fn();
  await new Promise((r) => setImmediate(r));
  const afterClosed = countStatus();
  assert.strictEqual(afterClosed, beforeWhileOpen + 1, "Must poll fallback when WS closed");

  // Reconnect event refreshes status
  wsOpen = true;
  ctx.window.dispatchEvent(new ctx.CustomEvent("dsb:ws-open", { detail: { reconnect: true } }));
  await new Promise((r) => setImmediate(r));
  assert.strictEqual(countStatus(), afterClosed + 1, "Must refresh on WS reconnect");

  // LEGAL-001: Help drawer Legal button loads /api/legal/notices cleanly via textContent
  const legalBtn = byId.get("easy-btn-legal");
  const legalPanel = byId.get("easy-legal-panel");
  const legalOut = byId.get("easy-legal-text");
  assert.ok(legalBtn && legalPanel && legalOut, "Legal UI elements missing from Help drawer");
  assert.strictEqual(legalOut.getAttribute("data-no-i18n"), "1");
  assert.strictEqual(legalPanel.classList.contains("hidden"), true);

  legalBtn.click();
  await new Promise((r) => setImmediate(() => setImmediate(r)));
  assert.strictEqual(legalPanel.classList.contains("hidden"), false);
  assert.ok(legalOut.textContent.includes("MIT License"), "Missing LICENSE text");
  assert.ok(legalOut.textContent.includes("Apache-2.0 NOTICE"), "Missing NOTICE text");
  assert.ok(legalOut.textContent.includes("Third-party licenses bundle"), "Missing TPL text");

  console.log(JSON.stringify({ ok: true, pollMs: intervals[0].ms }));
})();
"""
    res = _run_node(script)
    assert res["ok"] is True
    assert res["pollMs"] >= 15000


@pytest.mark.e2e
def test_v084_live_edge_ux_matrix_e2e(tmp_path: pathlib.Path) -> None:
    """Live Edge E2E for UX-001, UX-002, UX-005, UX-006, UX-007, UX-008 & LEGAL-001."""
    pw_sync = pytest.importorskip("playwright.sync_api")

    smart_games_payload = {
        "ok": True,
        "data": {
            "games": [
                {
                    "game_id": "rdr2",
                    "name": "Red Dead Redemption 2",
                    "exe_name": "RDR2.exe",
                    "launcher": "custom",
                    "passthrough_mode": "profile",
                    "profile_id": "rdr2_western",
                    "recommended_preset": "auto",
                    "recommends_direct_hid_yield": True,
                    "direct_hid_yield_enabled": False,
                    "mods": [
                        {
                            "id": "oldkrab_rdr2_dualsense",
                            "name": "OldKrab RDR2 DualSense",
                            "version": "1.2.0",
                            "tier": "tier1_auto",
                            "bridge_mode": "direct_hid_yield",
                            "recommended": True,
                            "installed": True,
                            "healthy": True,
                            "backup_intact": True,
                            "story_only": True,
                            "what_it_adds": [
                                (
                                    "Разное усилие на курке R2 для револьверов, винтовок, "
                                    "дробовиков и тугого натяжения лука"
                                ),
                                (
                                    "Натяжение лассо, отдача при стрельбе и ощутимые удары "
                                    "в рукопашных драках"
                                ),
                                (
                                    "Вибрация копыт коня, езды в повозке, погоды "
                                    "и сердцебиения при низком здоровье"
                                ),
                            ],
                        },
                    ],
                }
            ]
        },
    }
    easy_status_payload = {
        "ok": True,
        "data": {
            "easy": {"preset": "auto", "trigger_strength": 80, "haptics_strength": 80},
            "dongle": {"connection_kind": "none"},
            "conflicts": {"status": "ok", "count": 0, "items": []},
            "unknown_game_candidate": {
                "exe_name": "HollowKnight.exe",
                "window_title": "Hollow Knight",
            },
            "mod_suggestion": {
                "game_id": "rdr2",
                "game_title": "Red Dead Redemption 2",
                "mod_id": "oldkrab_rdr2_dualsense",
                "mod_name": "OldKrab RDR2 DualSense",
                "tier": "tier1_auto",
                "perks": [
                    "курки оружия",
                    "нативная вибрация USB",
                    "авто-уступка игре (без конфликтов)",
                ],
            },
        },
    }
    legal_payload = {
        "ok": True,
        "data": {
            "documents": {
                "LICENSE": "MIT License — DualSense Bridge",
                "NOTICE": "Apache-2.0 NOTICE: propcache, yarl, aiohttp, OpenSSL",
                "THIRD_PARTY_LICENSES.txt": "Third-party attribution summary",
            }
        },
    }

    with _live_mock_server(tmp_path) as base_url, pw_sync.sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        try:
            # 1) UX-001 + UX-008: Narrow (320px, 360px) & Desktop (1280px, 1440px) viewports
            for vw, vh in ((320, 640), (360, 740), (1280, 720), (1440, 900)):
                ctx = browser.new_context(viewport={"width": vw, "height": vh})
                page = ctx.new_page()
                try:
                    errors = _attach_error_collectors(page)
                    page.goto(f"{base_url}/?mode=simple&lang=en", wait_until="networkidle")
                    page.wait_for_selector("#easy-root", timeout=8000)

                    # UX-001: Long unbroken DSB1 recipe code toast wraps inside viewport
                    long_recipe = "Код настроек: DSB1:" + ("AbCdEf0123456789_-" * 7)
                    page.evaluate("(msg) => window.DSB.showAlert(msg, 'info')", long_recipe)
                    page.wait_for_selector("#banner-alert:not(.hidden)", timeout=5000)
                    page.wait_for_timeout(120)
                    toast_geom: dict[str, Any] = page.evaluate("""() => {
                        const b = document.getElementById('banner-alert').getBoundingClientRect();
                        const tEl = document.getElementById('banner-alert-text');
                        const dEl = document.getElementById('btn-dismiss-alert');
                        return {
                            b, t: tEl.getBoundingClientRect(), d: dEl.getBoundingClientRect(),
                            txt: tEl.textContent || '', vw: window.innerWidth,
                        };
                    }""")
                    assert toast_geom["b"]["right"] <= vw + 1.0, f"UX-001 overflow: {toast_geom}"
                    assert toast_geom["d"]["right"] <= vw + 1.0, (
                        f"UX-001 dismiss clipped: {toast_geom}"
                    )
                    assert toast_geom["d"]["width"] >= 28.0, f"UX-001 dismiss small: {toast_geom}"
                    assert not re.search(r"[А-Яа-яЁё]", toast_geom["txt"]), (
                        f"UX-002 toast Cyrillic: {toast_geom}"
                    )

                    # UX-008: Narrow <= 360px topbar height < 150px in Simple & Pro + tablist mask
                    if vw <= 360:
                        simple_h: float = page.evaluate(
                            "() => document.querySelector('.topbar').getBoundingClientRect().height"
                        )
                        assert simple_h < 150.0, (
                            f"UX-008 Simple topbar too tall at {vw}px: {simple_h}px"
                        )

                        page.click("#easy-mode-pro")
                        page.wait_for_selector("#tab-btn-overview", timeout=5000)
                        page.wait_for_timeout(100)
                        pro_info: dict[str, Any] = page.evaluate("""() => {
                            const tb = document.querySelector('.topbar').getBoundingClientRect();
                            const tl = document.querySelector('.tablist');
                            const cs = getComputedStyle(tl);
                            return {
                                topbarH: tb.height,
                                overflowX: tl.scrollWidth > tl.clientWidth,
                                mask: cs.maskImage || cs.webkitMaskImage || '',
                            };
                        }""")
                        assert pro_info["topbarH"] < 150.0, (
                            f"UX-008 Pro topbar too tall at {vw}px: {pro_info}"
                        )
                        assert pro_info["overflowX"], f"Expected tablist overflow at {vw}px"
                        assert "linear-gradient" in pro_info["mask"], (
                            f"UX-008 missing tablist scroll mask: {pro_info}"
                        )

                    assert not page.evaluate("() => window.__w5b_csp || []")
                    assert not errors, f"Errors at {vw}x{vh}: {errors}"
                finally:
                    ctx.close()

            # 1b) Live unstubbed /api/legal/notices & /api/panic-reset end-to-end integration
            ctx_live = browser.new_context(viewport={"width": 1280, "height": 800})
            page_live = ctx_live.new_page()
            try:
                errors_live = _attach_error_collectors(page_live)
                page_live.goto(f"{base_url}/?mode=simple&lang=en", wait_until="networkidle")
                page_live.wait_for_selector("#easy-btn-help", timeout=8000)
                page_live.click("#easy-btn-help")
                page_live.wait_for_selector("#easy-btn-legal", timeout=5000)
                page_live.click("#easy-btn-legal")
                page_live.wait_for_function(
                    "() => {"
                    "  const txt = document.getElementById('easy-legal-text')?.textContent || '';"
                    "  return txt.includes('MIT License') && txt.includes('Apache');"
                    "}",
                    timeout=5000,
                )
                panic_ok: bool = page_live.evaluate(
                    "async () => Boolean(await window.DSB_WIDGETS.runPanicReset())"
                )
                assert panic_ok is True, "Live /api/panic-reset via runPanicReset failed"
                assert not page_live.evaluate("() => window.__w5b_csp || []")
                assert not errors_live, f"Live legal/panic errors: {errors_live}"
            finally:
                ctx_live.close()

            # 2) UX-002 + UX-006 + UX-007 + LEGAL-001 in Light theme EN mode
            ctx2 = browser.new_context(viewport={"width": 1280, "height": 800})
            page2 = ctx2.new_page()
            try:
                errors2 = _attach_error_collectors(page2)
                page2.route(
                    "**/api/easy/games/smart",
                    lambda r: r.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(smart_games_payload),
                    ),
                )
                page2.route(
                    "**/api/easy/status*",
                    lambda r: r.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(easy_status_payload),
                    ),
                )
                page2.route(
                    "**/api/legal/notices",
                    lambda r: r.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(legal_payload),
                    ),
                )
                page2.goto(f"{base_url}/?mode=simple&lang=en", wait_until="networkidle")
                page2.wait_for_selector("article[data-game-id='rdr2']", timeout=8000)
                page2.wait_for_timeout(200)

                # Open Help drawer + Legal panel (LEGAL-001)
                page2.click("#easy-btn-help")
                page2.wait_for_selector("#easy-help-drawer:not(.hidden)", timeout=5000)
                page2.click("#easy-btn-legal")
                page2.wait_for_function(
                    "() => {"
                    "  const el = document.getElementById('easy-legal-text');"
                    "  return Boolean(el && el.textContent.includes('Apache-2.0 NOTICE'));"
                    "}",
                    timeout=5000,
                )

                # UX-006: Dynamically inject empty-text input with Cyrillic placeholder/aria-label
                page2.evaluate("""() => {
                    const inp = document.createElement('input');
                    inp.className = 'running-cand-filter';
                    inp.id = 'v084-ux006-probe';
                    inp.setAttribute('placeholder', 'Поиск по .exe или названию…');
                    inp.setAttribute('aria-label', 'Поиск запущенного процесса');
                    document.getElementById('easy-games-card').appendChild(inp);
                }""")
                page2.wait_for_timeout(120)
                probe_attrs: dict[str, str] = page2.evaluate("""() => {
                    const el = document.getElementById('v084-ux006-probe');
                    return {
                        placeholder: el.getAttribute('placeholder') || '',
                        ariaLabel: el.getAttribute('aria-label') || '',
                    };
                }""")
                assert probe_attrs["placeholder"] == "Filter by .exe or title…", probe_attrs
                assert probe_attrs["ariaLabel"] == "Search running process", probe_attrs

                # UX-002: Audit ALL visible text & attributes across Easy mode for Cyrillic leaks
                cyr_leaks: list[dict[str, str]] = page2.evaluate("""() => {
                    const leaks = [];
                    const rx = /[А-Яа-яЁё]/;
                    const skip = new Set(['SCRIPT', 'STYLE', 'CODE', 'PRE', 'NOSCRIPT']);
                    const isVis = (el) => {
                        if (!el || el.nodeType !== 1) return false;
                        if (el.closest('.hidden, [hidden], [data-no-i18n="1"]')) return false;
                        const cs = getComputedStyle(el);
                        return cs.display !== 'none' && cs.visibility !== 'hidden';
                    };
                    const tw = document.createTreeWalker(document.body, 4);
                    let n;
                    while ((n = tw.nextNode())) {
                        const p = n.parentElement;
                        if (!p || skip.has(p.tagName) || !isVis(p)) continue;
                        const t = (n.nodeValue || '').trim();
                        if (t && rx.test(t)) leaks.push({ kind: 'text', tag: p.tagName, text: t });
                    }
                    const sel = '[placeholder],[title],[aria-label]';
                    document.querySelectorAll(sel).forEach((el) => {
                        if (!isVis(el) || el.id === 'dsb-lang-toggle') return;
                        ['placeholder', 'title', 'aria-label'].forEach((a) => {
                            const v = (el.getAttribute(a) || '').trim();
                            if (v && rx.test(v)) leaks.push({ kind: a, tag: el.tagName, text: v });
                        });
                    });
                    return leaks;
                }""")
                assert not cyr_leaks, f"UX-002 Cyrillic leaks in EN Simple/Help mode: {cyr_leaks}"

                # UX-007: Light theme mode switch contrast >= 4.5:1 across 0/30/80/180ms
                page2.click("#easy-theme-toggle")
                page2.wait_for_function(
                    "() => document.documentElement.getAttribute('data-theme') === 'light'",
                    timeout=5000,
                )
                page2.click("#easy-mode-pro")
                for delay_ms in (0, 30, 80, 180):
                    if delay_ms:
                        page2.wait_for_timeout(delay_ms)
                    for btn_id in ("easy-mode-simple", "easy-mode-pro"):
                        colors: dict[str, str] = page2.evaluate(
                            """(id) => {
                                const el = document.getElementById(id);
                                const cs = getComputedStyle(el);
                                let bg = cs.backgroundColor;
                                if (!bg || bg === 'rgba(0, 0, 0, 0)' || bg === 'transparent') {
                                    bg = getComputedStyle(el.parentElement).backgroundColor;
                                }
                                return { fg: cs.color, bg };
                            }""",
                            btn_id,
                        )
                        ratio = _wcag_contrast(
                            _parse_rgb_tuple(colors["fg"]),
                            _parse_rgb_tuple(colors["bg"]),
                        )
                        assert ratio >= 4.5, (
                            f"UX-007 contrast dip on #{btn_id} at +{delay_ms}ms: "
                            f"{ratio:.2f} ({colors})"
                        )

                assert not page2.evaluate("() => window.__w5b_csp || []")
                assert not errors2, f"Console/page errors in Easy/Light/EN check: {errors2}"
            finally:
                ctx2.close()

            # 3) UX-005: /overlay?lang=ru and /overlay?lang=en with canonical ArbitrationSource keys
            ws_stub = (
                "window.WebSocket = class {"
                "  constructor(){ this.readyState = 1; } addEventListener(){}"
                "};"
            )
            for lang, src, expected in (
                ("ru", "MOD_UDP", "Мод DSX"),
                ("ru", "GAME_PROFILE", "Профиль игры"),
                ("en", "MOD_UDP", "MOD_UDP"),
                ("en", "GAME_PROFILE", "GAME_PROFILE"),
            ):
                ctx_ov = browser.new_context(viewport={"width": 980, "height": 340})
                page_ov = ctx_ov.new_page()
                try:
                    errors_ov = _attach_error_collectors(page_ov)
                    page_ov.add_init_script(ws_stub)
                    ov_state = {
                        "ok": True,
                        "data": {
                            "connected": True,
                            "is_mock": False,
                            "explicit_mock": False,
                            "arbitration": {
                                "active_source": src,
                                "active_game": "RDR2",
                                "label": "",
                                "connection_mode": "usb",
                            },
                            "input": {
                                "l2": 0,
                                "r2": 0,
                                "battery_percent": 85,
                                "battery_status": "discharging",
                                "gyro": [0, 0, 0],
                            },
                            "output": {"lightbar_rgb": [0, 112, 243]},
                            "audio": {"live_haptics": {"running": False}},
                        },
                    }
                    ov_body = json.dumps(ov_state)

                    def _fulfill_ov(r: Any, _req: Any = None, b: str = ov_body) -> None:
                        r.fulfill(status=200, content_type="application/json", body=b)

                    page_ov.route("**/api/state", _fulfill_ov)
                    page_ov.goto(f"{base_url}/overlay?lang={lang}", wait_until="networkidle")
                    page_ov.wait_for_function(
                        "(exp) => {"
                        "  const el = document.getElementById('ov-profile');"
                        "  return (el ? el.textContent : '') === exp;"
                        "}",
                        arg=expected,
                        timeout=5000,
                    )
                    assert page_ov.text_content("#ov-profile") == expected
                    assert not page_ov.evaluate("() => window.__w5b_csp || []")
                    assert not errors_ov, f"Overlay errors ({lang}/{src}): {errors_ov}"
                finally:
                    ctx_ov.close()
        finally:
            browser.close()
