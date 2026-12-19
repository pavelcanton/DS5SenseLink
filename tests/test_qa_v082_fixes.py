"""Regression tests for v0.8.2 exploratory QA findings (P1, P2, and P3 fixes)."""

from __future__ import annotations

import ast
import ctypes
import json
import pathlib
import shutil
import subprocess
import types
from ctypes import wintypes
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock
from tests.test_v064_w5b_ui_e2e import _attach_error_collectors, _live_mock_server

from dualsense_bridge.core import game_detector
from dualsense_bridge.core.game_detector import list_running_process_candidates

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


def _run_node(script: str) -> dict[str, Any]:
    """Execute an inline Node.js verification script with STATIC_DIR as argv[1]."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node executable is required for JS contract tests"
    proc = subprocess.run(  # noqa: S603
        [node_bin, "-e", script, str(STATIC_DIR)],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    data: dict[str, Any] = json.loads(proc.stdout.strip())
    return data


def _make_toolhelp_and_window_libs(
    entries: list[tuple[int, str]],
    *,
    fg_pid: int | None = None,
    windows: list[tuple[int, int, bool, int]] | None = None,
) -> tuple[Any, Any]:
    """Build fake (user32, kernel32) with Toolhelp32 + EnumWindows (zero OpenProcess)."""
    idx = [0]

    def _create_snap(_flags: int, _pid: int) -> int:
        idx[0] = 0
        return 77

    def _write_entry(pe_ptr: Any) -> int:
        if idx[0] >= len(entries):
            return 0
        pid, name = entries[idx[0]]
        idx[0] += 1
        gd_any: Any = game_detector
        entry = ctypes.cast(pe_ptr, ctypes.POINTER(gd_any._ProcessEntry32W)).contents
        entry.th32ProcessID = pid
        entry.th32ParentProcessID = 1
        entry.szExeFile = name
        return 1

    k32 = types.SimpleNamespace(
        CreateToolhelp32Snapshot=_create_snap,
        Process32FirstW=lambda _snap, pe_ptr: _write_entry(pe_ptr),
        Process32NextW=lambda _snap, pe_ptr: _write_entry(pe_ptr),
        CloseHandle=lambda _snap: 1,
    )

    win_list = list(windows or [])
    hwnd_to_pid = {hwnd: pid for hwnd, pid, _vis, _tlen in win_list}
    hwnd_to_vis = {hwnd: vis for hwnd, _pid, vis, _tlen in win_list}
    hwnd_to_len = {hwnd: tlen for hwnd, _pid, _vis, tlen in win_list}
    fg_hwnd = 9001 if fg_pid is not None else 0
    if fg_pid is not None:
        hwnd_to_pid[fg_hwnd] = fg_pid

    def _get_pid(hwnd: int, out_ptr: Any) -> int:
        pid_val = hwnd_to_pid.get(int(hwnd), 0)
        ctypes.cast(out_ptr, ctypes.POINTER(wintypes.DWORD)).contents.value = pid_val
        return 1 if pid_val else 0

    def _enum_windows(cb_void: Any, lparam: int) -> int:
        cb_t = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
            wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
        )
        cb_fn = ctypes.cast(cb_void, cb_t)
        for hwnd, _pid, _vis, _tlen in win_list:
            if not cb_fn(hwnd, lparam):
                break
        return 1

    u32 = types.SimpleNamespace(
        GetForegroundWindow=lambda: fg_hwnd,
        GetWindowThreadProcessId=_get_pid,
        IsWindowVisible=lambda h: 1 if hwnd_to_vis.get(int(h), False) else 0,
        GetWindowTextLengthW=lambda h: int(hwnd_to_len.get(int(h), 0)),
        EnumWindows=_enum_windows,
    )
    return u32, k32


@pytest.mark.unit
def test_qa_p1_01_overlay_hides_raw_foreground_exe_by_default_and_allows_opt_in() -> None:
    """P1-1: /overlay must not leak non-game foreground_exe (e.g. telegram.exe) on stream."""
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function runOverlay(search, snap) {
  const byId = new Map();
  const mk = (id) => {
    const attrs = {};
    const node = {
      id, textContent: "", className: "", value: 0, hidden: false,
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute(k, v) { attrs[k] = String(v); },
      getAttribute(k) {
        return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null;
      },
      getContext() { return null; },
      closest() { return null; },
    };
    byId.set(id, node);
    return node;
  };
  [
    "hud-root", "ov-lb-fill", "ov-ws-dot", "ov-game", "ov-profile", "ov-conn", "ov-battery",
    "ov-l2-bar", "ov-r2-bar", "ov-l2-val", "ov-r2-val", "ov-trig-fb", "ov-vcm-l", "ov-vcm-r",
    "ov-vcm-l-val", "ov-vcm-r-val", "ov-hap-mode", "ov-gyro-val", "ov-pad-act",
    "ov-lbl-triggers", "ov-lbl-haptics", "ov-lbl-gyro", "ov-lbl-pad",
  ].forEach(mk);

  const listeners = {};
  const ctx = {
    window: {
      devicePixelRatio: 1,
      location: { protocol: "http:", host: "127.0.0.1:8799", search },
      addEventListener(t, fn) { listeners[t] = fn; },
    },
    location: { protocol: "http:", host: "127.0.0.1:8799", search },
    document: {
      hidden: false,
      documentElement: mk("__root"),
      body: { classList: { add() {} } },
      getElementById: (id) => byId.get(id) || null,
      querySelectorAll: () => [],
      addEventListener() {},
    },
    WebSocket: class {
      constructor() { this.readyState = 1; }
      addEventListener() {}
    },
    URLSearchParams,
    fetch: () => Promise.resolve({
      ok: true, status: 200,
      headers: { get: () => "application/json" },
      json: async () => ({ ok: true, data: snap }),
    }),
    setTimeout: () => 1, clearTimeout: () => {},
    Number, String, Boolean, Array, Object, Set, Math, JSON, Promise,
  };
  ctx.WebSocket.OPEN = 1; ctx.WebSocket.CONNECTING = 0; ctx.WebSocket.CLOSED = 3;
  vm.runInNewContext(fs.readFileSync(process.argv[1] + "/overlay.js", "utf8"), ctx);
  if (listeners.DOMContentLoaded) listeners.DOMContentLoaded();
  return new Promise((resolve) => {
    setImmediate(() => setImmediate(() => resolve(byId.get("ov-game").textContent)));
  });
}

(async () => {
  const baseSnap = {
    connected: true, is_mock: false,
    device: { connection_mode: "usb" },
    arbitration: {
      active_game: "", active_game_title: "", foreground_exe: "telegram.exe",
      active_source: "DEFAULT", label: "default", connection_mode: "usb",
    },
    input: { l2: 0, r2: 0, battery_percent: 80, battery_status: "discharging" },
    output: {},
  };
  const defTitle = await runOverlay("", baseSnap);
  assert.strictEqual(defTitle, "DS5SenseLink", "Leaked telegram.exe: " + defTitle);

  const optInTitle = await runOverlay("?show_exe=1", baseSnap);
  assert.strictEqual(optInTitle, "telegram.exe", "Opt-in ?show_exe=1 failed");

  const gameSnap = {
    ...baseSnap,
    arbitration: {
      ...baseSnap.arbitration,
      active_game: "Cyberpunk 2077",
      foreground_exe: "Cyberpunk2077.exe",
    },
  };
  const catTitle = await runOverlay("", gameSnap);
  assert.strictEqual(catTitle, "Cyberpunk 2077", "Catalog game title must display");
  console.log(JSON.stringify({ ok: true }));
})();
"""
    assert _run_node(script)["ok"] is True


@pytest.mark.unit
def test_qa_p1_02_running_candidates_ranks_windowed_games_and_forbids_openprocess() -> None:
    """P1-2: Visible games rank ahead of/exclude headless daemons without OpenProcess or PII."""
    gd_src = (
        REPO_ROOT / "src" / "dualsense_bridge" / "core" / "game_detector.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(gd_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"OpenProcess", "GetWindowTextW", "GetWindowTextA"}, (
                f"Forbidden Win32 API in game_detector.py: {node.attr}"
            )

    entries = [
        (10, "adb.exe"),
        (11, "ag_dns.exe"),
        (12, "android-cli.exe"),
        (13, "dasHost.exe"),
        (14, "DefenderAiPlatformHost.exe"),
        (15, "DefenderSessionHelper.exe"),
        (16, "opera.exe"),
        (20, "Witcher3.exe"),
        (21, "ZeldaGame.exe"),
        (22, "Cyberpunk2077.exe"),
        (23, "HiddenHelper.exe"),
    ]
    windows = [
        (100, 16, True, 12),   # opera.exe -> filtered as browser
        (101, 20, True, 20),   # Witcher3.exe -> visible titled window
        (102, 21, True, 15),   # ZeldaGame.exe -> foreground + visible
        (103, 22, True, 18),   # Cyberpunk2077.exe -> visible titled window
        (104, 23, False, 10),  # HiddenHelper.exe -> NOT visible
        (105, 10, True, 0),    # adb.exe -> empty title length 0
    ]
    libs = _make_toolhelp_and_window_libs(entries, fg_pid=21, windows=windows)
    cands = list_running_process_candidates(libs=libs, _platform="win32")
    exes = [c["exe_name"] for c in cands]

    assert exes == ["zeldagame.exe", "cyberpunk2077.exe", "witcher3.exe"], exes
    noise_exes = (
        "adb.exe",
        "ag_dns.exe",
        "dashost.exe",
        "defenderaiplatformhost.exe",
        "opera.exe",
    )
    for noise in noise_exes:
        assert noise not in exes

    # UI pickers must offer search filtering and must not slice(0, 12) / slice(0, 10)
    cat_js = (STATIC_DIR / "catalog_ui.js").read_text(encoding="utf-8")
    easy_games_js = (STATIC_DIR / "easy_games_ui.js").read_text(encoding="utf-8")
    assert "list.slice(0, 12)" not in cat_js
    assert "list.slice(0, 10)" not in easy_games_js
    assert "running-cand-filter" in cat_js and "running-cand-filter" in easy_games_js


@pytest.mark.unit
def test_qa_p2_p3_i18n_css_and_resize_observer_contracts() -> None:
    """P2/P3: Zero Cyrillic leftovers in EN translations, CSS polish, and rAF ResizeObservers."""
    script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const ctx = {
  window: {
    location: { search: "?lang=en" },
    localStorage: { getItem: () => null, setItem() {} },
    addEventListener() {},
  },
  URLSearchParams,
  RegExp, Number, String, Boolean, Array, Object, Set, WeakMap,
};
vm.runInNewContext(fs.readFileSync(process.argv[1] + "/ru_errors.js", "utf8"), ctx);
const i18n = ctx.window.DSB_I18N;
const ru = ctx.window.DSB_RU;
assert.strictEqual(i18n.getLang(), "en");

const dsxOff = "DSX UDP-сервер выключен (--udp-port 0 или порт занят). "
  + "Перезапустите DS5SenseLink с активным UDP-портом, чтобы включить тесты.";

const samples = [
  "Простой: 6м 55с",
  "Простой: 1ч 05м",
  "— Сила F0..F8 по зонам Z0..Z9",
  "· Пунктир: превью R2",
  "VCM L ↑ · VCM R ↓ (4с) · BT 0x32",
  "DSB1: 139 симв.",
  "Экспортирован код DSB1: (139 симв.). Готов к копированию.",
  "Норма",
  "Игры не найдены (запустите скан)",
  "Установленные игры из каталога не найдены (или находятся в нестандартных папках).",
  "Активен демо-режим; подключите DualSense для тактильной проверки",
  "Выбрать .zip",
  "Файл не выбран",
  "Тест актуаторов: отправлен безопасный шаг Выкл (0x05).",
  "VCM L (Демо): Активен демо-режим; подключите DualSense для тактильной проверки",
  "Forza · симулятор",
  "Триггер R2 обновлён (спуск).",
  "10-зонная кривая (упор) применена на R2.",
  "Профиль «Сбалансированный (по умолчанию)» применён к слоту P1.",
  "Режим DSP T2 сохранён (T2: Удары + подавление диалогов (Win10/11)).",
  "Микро-щелчки курков сохранены (ВЫКЛ).",
  "Слой: Шутер",
  dsxOff,
  ru.decodeDualSenseSerial("G523000000"),
  ru.decodeDualSenseSerial("CFI-ZCT2W"),
  ru.decodeDualSenseSerial("EDGE"),
  "Переключить на тёмную тему",
];
const cyrRe = /[А-Яа-яЁё]/;
for (const s of samples) {
  const out = i18n.t(s);
  assert.ok(!cyrRe.test(out), `Cyrillic left in EN: ${s} -> ${out}`);
}
assert.strictEqual(i18n.t("Простой: 6м 55с"), "Idle: 6m 55s");
assert.strictEqual(i18n.t("Простой: 1ч 05м"), "Idle: 1h 05m");
console.log(JSON.stringify({ ok: true, checked: samples.length }));
"""
    assert _run_node(script)["ok"] is True

    # CSS & JS static hygiene contracts
    theme_css = (STATIC_DIR / "theme_polish.css").read_text(encoding="utf-8")
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    ui_css = (STATIC_DIR / "ui_polish.css").read_text(encoding="utf-8")
    ov_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")
    vfx_js = (STATIC_DIR / "visual_fx.js").read_text(encoding="utf-8")
    ov_js = (STATIC_DIR / "overlay.js").read_text(encoding="utf-8")
    app_js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    widgets_js = (STATIC_DIR / "visual_widgets.js").read_text(encoding="utf-8")
    hl_js = (STATIC_DIR / "health_lab.js").read_text(encoding="utf-8")

    assert "select::picker-icon { display: none; }" in theme_css
    assert "white-space: nowrap; overflow: hidden; text-overflow: ellipsis;" in styles_css
    assert "#banner-alert:not(.hidden) ~ .dsb-toast-stack" in ui_css
    assert "alert-close dsb-toast-close" in app_js
    assert "margin: auto 0;" in ov_css and ".ov-pad-svg" in ov_css
    assert "roRafPending" in vfx_js and "requestAnimationFrame" in vfx_js
    assert "roRaf" in ov_js and "requestAnimationFrame" in ov_js
    clone_btn = 'btnClone = el("button", { type: "button", className: "btn btn-secondary btn-xs"'
    assert clone_btn in widgets_js
    assert "health-bench-row" in hl_js and "health-reset-bar" not in hl_js


@allow_mock("WAIVER-079")
@pytest.mark.e2e
def test_qa_v082_live_edge_ui_and_overlay_regressions(tmp_path: pathlib.Path) -> None:
    """Live Edge verification of v0.8.2 QA fixes: header, toasts, i18n, overlay, zero RO errors."""
    pw_sync = pytest.importorskip("playwright.sync_api")

    with _live_mock_server(tmp_path) as base_url, pw_sync.sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        try:
            # 1) Pro RU 1440x900: 1-row topbar, non-overlapping toasts, 0 ResizeObserver errors
            ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)
            page.goto(f"{base_url}/?mode=pro&lang=ru", wait_until="networkidle")
            page.wait_for_selector("#tab-btn-overview", timeout=8000)

            topbar_h: float = page.evaluate(
                "() => document.querySelector('.topbar').getBoundingClientRect().height"
            )
            assert topbar_h <= 76.0, f"Pro RU topbar wrapped at 1440x900: height={topbar_h}"

            # Fire alert + 2 toasts and assert zero overlap between #banner-alert & #dsb-toast-stack
            page.evaluate("""() => {
                window.DSB.showAlert('Тест 1: ошибка', 'error');
                window.DSB.showAlert('Тест 2: предупреждение', 'warn');
                window.DSB.showAlert('Тест 3: инфо', 'info');
            }""")
            page.wait_for_selector("#banner-alert:not(.hidden)", timeout=5000)
            page.wait_for_timeout(200)
            overlap_info: dict[str, Any] = page.evaluate("""() => {
                const b = document.getElementById('banner-alert').getBoundingClientRect();
                const s = document.getElementById('dsb-toast-stack').getBoundingClientRect();
                const items = document.querySelectorAll('#dsb-toast-stack .dsb-toast-item').length;
                const overlap = s.height > 0
                    && b.left < s.right && b.right > s.left
                    && b.top < s.bottom && b.bottom > s.top;
                return { b, s, items, overlap };
            }""")
            assert not overlap_info["overlap"], f"Toast stack overlaps banner: {overlap_info}"
            assert overlap_info["items"] == 2, f"Expected 2 stacked toasts: {overlap_info}"

            # Switch across Pro tabs and verify zero ResizeObserver loop console errors
            for tab_id in ("#tab-btn-triggers", "#tab-btn-audio", "#tab-btn-doctor"):
                page.click(tab_id)
                page.wait_for_timeout(120)
            assert not errors, f"Console/page errors during Pro RU tour: {errors}"
            ctx.close()

            # 2) Pro EN: localized custom file picker on Mod Hub tab
            ctx_en = browser.new_context(viewport={"width": 1440, "height": 900})
            page_en = ctx_en.new_page()
            errors_en = _attach_error_collectors(page_en)
            page_en.goto(f"{base_url}/?mode=pro&lang=en", wait_until="networkidle")
            page_en.wait_for_selector("#tab-btn-mods", timeout=8000)
            page_en.click("#tab-btn-mods")
            page_en.wait_for_selector("#zip-file-name", timeout=5000)
            file_labels: dict[str, str] = page_en.evaluate("""() => ({
                btn: (document.querySelector('#tab-mods .dsb-file-btn') || {}).textContent || '',
                name: (document.getElementById('zip-file-name') || {}).textContent || '',
            })""")
            assert file_labels["btn"] == "Choose .zip", file_labels
            assert file_labels["name"] == "No file chosen", file_labels
            assert not errors_en, f"Console/page errors in EN mode: {errors_en}"
            ctx_en.close()

            # 3) OBS Overlay: centered mini-pad + no raw foreground_exe leak
            ctx_ov = browser.new_context(viewport={"width": 1120, "height": 420})
            page_ov = ctx_ov.new_page()
            errors_ov = _attach_error_collectors(page_ov)
            page_ov.goto(
                f"{base_url}/overlay?show=triggers,haptics,gyro,battery,pad",
                wait_until="networkidle",
            )
            page_ov.wait_for_selector("#ov-pad-svg", timeout=8000)
            ov_geom: dict[str, Any] = page_ov.evaluate("""() => {
                const sec = document.getElementById('ov-sec-pad').getBoundingClientRect();
                const svg = document.getElementById('ov-pad-svg').getBoundingClientRect();
                const game = (document.getElementById('ov-game') || {}).textContent || '';
                const topGap = svg.top - sec.top;
                const botGap = sec.bottom - svg.bottom;
                return { svgW: svg.width, topGap, botGap, game };
            }""")
            assert ov_geom["svgW"] >= 165.0, f"Mini-pad too small: {ov_geom}"
            assert not ov_geom["game"].lower().endswith(".exe"), f"Leaked exe: {ov_geom}"
            assert not errors_ov, f"Console/page errors on /overlay: {errors_ov}"
            ctx_ov.close()
        finally:
            browser.close()
