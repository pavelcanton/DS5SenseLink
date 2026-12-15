"""Tier-1 regression suite (Part 2/2) for Crystal Clean v7 lane L5_WEB_STATIC_UI_QW.

Covers Spec IDs UX-004..006, PERF-003, PERF-004, PERF-008, and QWUI-01..06
using real Chromium/Edge via Playwright, CDP Performance.getMetrics, and
independent sRGB WCAG 2.2 contrast math.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from collections.abc import Generator
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from playwright.sync_api import Browser


def _load_part1() -> Any:
    p1 = Path(__file__).resolve().parent / "test_s2a_l5_web_static_ui_qw.py"
    spec = importlib.util.spec_from_file_location("_s2a_l5_p1", p1)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {p1}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_P1 = _load_part1()
STATIC_DIR: Path = _P1.STATIC_DIR
CYRILLIC_RE: re.Pattern[str] = _P1.CYRILLIC_RE
RGB_RE: re.Pattern[str] = _P1.RGB_RE
LiveUiServer = _P1.LiveUiServer
open_page = _P1.open_page
find_requests = _P1.find_requests
contrast_ratio = _P1.contrast_ratio
parse_rgb = _P1.parse_rgb
blend_over = _P1.blend_over
hex_to_rgb = _P1.hex_to_rgb
apply_brightness = _P1.apply_brightness


@pytest.fixture(scope="module")
def live_server() -> Generator[Any, None, None]:
    srv = LiveUiServer()
    try:
        yield srv
    finally:
        srv.close()


@pytest.fixture(scope="module")
def ui_browser() -> Generator[Browser, None, None]:
    pw_sync = pytest.importorskip("playwright.sync_api")
    pw = pw_sync.sync_playwright().start()
    browser: Browser | None = None
    try:
        try:
            browser = pw.chromium.launch(channel="msedge", headless=True)
        except Exception:
            browser = pw.chromium.launch(headless=True)
        yield browser
    finally:
        if browser is not None:
            browser.close()
        pw.stop()


# ---------------------------------------------------------------------------
# 13. UX-004: Manual dongle open persists & autostart repair button is stable
# ---------------------------------------------------------------------------
def test_s2a_ux004_dongle_drawer_manual_open_and_autostart_stability(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    live_server.autostart_status = {
        "enabled": False,
        "disabled_in_task_manager": True,
        "stale_path": False,
    }
    with open_page(ui_browser, live_server.base_url + "/", mode="simple") as (_ctx, page):
        page.wait_for_selector("#easy-dongle-card")
        page.evaluate("() => { document.getElementById('easy-dongle-card').open = true; }")
        for _ in range(3):
            page.evaluate("async () => { await window.DSB_EASY.refreshStatus(); }")
        assert page.evaluate("() => document.getElementById('easy-dongle-card').open") is True

        page.wait_for_selector("#easy-autostart-hint button")
        page.evaluate(
            "() => { window._autoBtn0 = document.querySelector('#easy-autostart-hint button'); }"
        )
        for _ in range(10):
            live_server.push_ws()
        page.evaluate("() => new Promise((r) => requestAnimationFrame(r))")
        stable = page.evaluate(
            """() => ({
                same: document.querySelector('#easy-autostart-hint button') === window._autoBtn0,
                connected: Boolean(window._autoBtn0 && window._autoBtn0.isConnected),
            })"""
        )
        assert stable["same"] is True and stable["connected"] is True


# ---------------------------------------------------------------------------
# 14. UX-005: Forced-colors pressed focus diff & Light invalid input border
# ---------------------------------------------------------------------------
def test_s2a_ux005_forced_colors_focus_diff_and_light_invalid_border(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(
        ui_browser, live_server.base_url + "/", mode="simple", forced_colors="active"
    ) as (_ctx, page):
        page.wait_for_selector('.easy-seg-btn[aria-pressed="true"]')
        page.wait_for_selector('.easy-tile[aria-pressed="true"]')
        for sel in ('.easy-seg-btn[aria-pressed="true"]', '.easy-tile[aria-pressed="true"]'):
            rest = page.evaluate(
                f"""() => {{
                    const el = document.querySelector({json.dumps(sel)});
                    el.blur();
                    const s = getComputedStyle(el);
                    return s.outlineWidth + '|' + s.outlineStyle + '|' + s.outlineOffset;
                }}"""
            )
            page.evaluate(
                f"""() => {{
                    const el = document.querySelector({json.dumps(sel)});
                    el.focus({{ focusVisible: true }});
                }}"""
            )
            focused = page.evaluate(
                f"""() => {{
                    const el = document.querySelector({json.dumps(sel)});
                    const s = getComputedStyle(el);
                    return s.outlineWidth + '|' + s.outlineStyle + '|' + s.outlineOffset;
                }}"""
            )
            assert focused != rest, f"forced-colors {sel} rest == focus-visible: {rest}"

    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", theme="light"
    ) as (_ctx, page):
        border_col = page.evaluate(
            """() => {
                const inp = document.createElement('input');
                inp.type = 'number';
                inp.className = 'fw2-input-invalid';
                document.getElementById('main-content').append(inp);
                const c = getComputedStyle(inp).borderTopColor;
                inp.remove();
                return c;
            }"""
        )
        r, g, b, _ = parse_rgb(border_col)
        assert r >= 200 and g <= 60 and b <= 60, f"Light invalid border not red: {border_col}"
        assert contrast_ratio((r, g, b), (255, 255, 255)) >= 3.0


# ---------------------------------------------------------------------------
# 15. UX-006: Couch nav modal guard, Circle focus & L1 negative-modulo wrap
# ---------------------------------------------------------------------------
def test_s2a_ux006_couch_nav_modal_guard_circle_focus_and_l1_wrap(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="simple") as (_ctx, page):
        page.wait_for_selector("#easy-btn-couch")
        page.click("#easy-btn-couch")
        page.check("#easy-chk-couch-nav")

        page.evaluate(
            """() => {
                window._bgClicked = false;
                const b = document.getElementById('easy-btn-couch');
                b.addEventListener('click', () => { window._bgClicked = true; }, { once: true });
                b.focus();
                document.getElementById('dsb-confirm-dialog').showModal();
            }"""
        )
        live_server.state["input"]["buttons_0"] = 0x20
        live_server.push_ws()
        page.evaluate("() => new Promise((r) => requestAnimationFrame(r))")
        assert page.evaluate("() => window._bgClicked") is False
        live_server.state["input"]["buttons_0"] = 0
        live_server.push_ws()
        page.evaluate("() => document.getElementById('dsb-confirm-dialog').close()")

        page.evaluate(
            "() => { document.getElementById('easy-couch-panel').classList.remove('hidden'); }"
        )
        live_server.state["input"]["buttons_0"] = 0x40
        live_server.push_ws()
        page.wait_for_function(
            "() => document.getElementById('easy-couch-panel').classList.contains('hidden')"
        )
        active_id = page.evaluate("() => document.activeElement && document.activeElement.id")
        assert active_id == "easy-btn-couch"
        live_server.state["input"]["buttons_0"] = 0
        live_server.push_ws()

        l1_ok = page.evaluate(
            """() => {
                const root = document.getElementById('easy-root');
                const saved = Array.from(root.children);
                const box = document.createElement('div');
                const b0 = document.createElement('button');
                b0.id = 'l1-b0'; b0.type = 'button'; b0.textContent = 'A';
                const b1 = document.createElement('button');
                b1.id = 'l1-b1'; b1.type = 'button'; b1.textContent = 'B';
                box.append(b0, b1);
                saved.forEach((c) => c.classList.add('hidden'));
                root.append(box);
                b1.focus();
                window.DSB_EASY.onSnapshot({
                    connected: true, is_mock: false,
                    input: { l2: 0, r2: 0, buttons_0: 0, buttons_1: 0x01 },
                    output: { l2_trigger: { mode: 'off' }, r2_trigger: { mode: 'off' } },
                    easy: { preset: 'auto' },
                });
                const aid = document.activeElement ? document.activeElement.id : '';
                box.remove();
                saved.forEach((c) => c.classList.remove('hidden'));
                return aid;
            }"""
        )
        assert l1_ok in ("l1-b0", "l1-b1"), f"L1 wrap failed: activeId={l1_ok!r}"


# ---------------------------------------------------------------------------
# 16. PERF-003: EN idle WS frames cause zero DOM churn & zero TreeWalker walks
# ---------------------------------------------------------------------------
def test_s2a_perf003_en_idle_ws_frames_zero_dom_churn_and_flicker(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", lang="en"
    ) as (_ctx, page):
        page.wait_for_function("() => document.documentElement.lang === 'en'")
        live_server.push_ws()
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        page.evaluate(
            """() => {
                window._mutCount = 0;
                window._ruSeen = false;
                window._twCount = 0;
                const origTw = document.createTreeWalker.bind(document);
                document.createTreeWalker = (...args) => {
                    window._twCount += 1;
                    return origTw(...args);
                };
                const ids = ['pill-yield', 'pill-device', 'pill-source', 'easy-live-conn-badge'];
                const mo = new MutationObserver((recs) => {
                    for (const r of recs) {
                        window._mutCount += 1;
                        if (/[А-Яа-яЁё]/.test(r.target.textContent || '')) window._ruSeen = true;
                    }
                });
                ids.forEach((id) => {
                    const el = document.getElementById(id);
                    if (el) mo.observe(el, { childList: true, characterData: true, subtree: true });
                });
                window._mo = mo;
            }"""
        )
        for _ in range(10):
            live_server.push_ws()
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        stats = page.evaluate(
            "() => ({ muts: window._mutCount, ru: window._ruSeen, tw: window._twCount })"
        )
        assert stats["muts"] == 0, f"EN idle WS frames churned DOM: {stats}"
        assert stats["ru"] is False, f"RU flicker seen during EN idle frames: {stats}"
        assert stats["tw"] == 0, f"Full-DOM TreeWalker triggered on idle WS frames: {stats}"


# ---------------------------------------------------------------------------
# 17. PERF-004: isDsxTabVisible gates Simple mode and document.hidden
# ---------------------------------------------------------------------------
def test_s2a_perf004_wiretap_is_dsx_tab_visible_gates_simple_and_hidden(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="pro") as (_ctx, page):
        page.click("#tab-btn-dsx")
        page.click("#fw3-wt-enabled")
        page.wait_for_function("() => document.getElementById('fw3-wt-enabled').checked === true")

        page.click("#easy-mode-simple")
        page.wait_for_timeout(350)
        live_server.clear_requests()
        live_server.state["wiretap"]["enabled"] = True
        live_server.state["wiretap"]["buffered_count"] = 5
        live_server.state["wiretap"]["latest_seq"] = 5
        for _ in range(5):
            live_server.push_ws()
        page.wait_for_timeout(350)
        assert not find_requests(live_server, "GET", "/api/wiretap/events")

        page.click("#easy-mode-pro")
        page.click("#tab-btn-dsx")
        page.evaluate(
            "() => Object.defineProperty(document, 'hidden', { value: true, configurable: true })"
        )
        page.wait_for_timeout(350)
        live_server.clear_requests()
        live_server.state["wiretap"]["buffered_count"] = 12
        live_server.state["wiretap"]["latest_seq"] = 12
        for _ in range(5):
            live_server.push_ws()
        page.wait_for_timeout(350)
        assert not find_requests(live_server, "GET", "/api/wiretap/events")


# ---------------------------------------------------------------------------
# 18. PERF-008: Zero per-frame forced synchronous layouts on 60 Hz WS burst
# ---------------------------------------------------------------------------
def test_s2a_perf008_zero_per_frame_layout_thrash_on_60hz_burst(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    url = f"{live_server.base_url}/overlay?layout=full&show=triggers,haptics,gyro,pad"
    with open_page(ui_browser, url, viewport=(800, 400)) as (ctx, page):
        page.wait_for_selector("#ov-trig-canvas")
        cdp = ctx.new_cdp_session(page)
        cdp.send("Performance.enable")
        live_server.push_ws()
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        page.evaluate(
            """() => {
                window._rectCalls = 0;
                const origB = HTMLCanvasElement.prototype.getBoundingClientRect;
                const origC = HTMLCanvasElement.prototype.getClientRects;
                HTMLCanvasElement.prototype.getBoundingClientRect = function(...a) {
                    window._rectCalls += 1;
                    return origB.apply(this, a);
                };
                HTMLCanvasElement.prototype.getClientRects = function(...a) {
                    window._rectCalls += 1;
                    return origC.apply(this, a);
                };
            }"""
        )
        m0 = {m["name"]: m["value"] for m in cdp.send("Performance.getMetrics")["metrics"]}
        for i in range(60):
            live_server.state["input"]["l2"] = (i * 4) % 255
            live_server.state["input"]["r2"] = (255 - i * 4) % 255
            live_server.state["input"]["gyro"] = [i * 10, -i * 5, i * 3]
            live_server.state["audio"]["live_haptics"]["rms"] = round((i % 20) / 20.0, 2)
            live_server.push_ws()
            page.evaluate("() => new Promise((r) => requestAnimationFrame(r))")
        m1 = {m["name"]: m["value"] for m in cdp.send("Performance.getMetrics")["metrics"]}
        rect_calls = page.evaluate("() => window._rectCalls")
        layouts_per_frame = (m1.get("LayoutCount", 0) - m0.get("LayoutCount", 0)) / 60.0
        assert rect_calls == 0, f"Per-frame canvas layout reads still occurring: {rect_calls}"
        assert layouts_per_frame < 0.3, f"Excessive layouts/frame: {layouts_per_frame:.2f}"


# ---------------------------------------------------------------------------
# 19. QWUI-01: Overlay compact/bar/scale/opacity-0 contrast/RU aria/builder
# ---------------------------------------------------------------------------
def test_s2a_qwui01_overlay_compact_bar_scale_opacity_contrast_ru_aria(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    u_cmp = f"{live_server.base_url}/overlay?layout=compact&lang=ru"
    with open_page(ui_browser, u_cmp, viewport=(320, 260)) as (_ctx, page):
        page.wait_for_selector("#ov-gyro-val")
        m = page.evaluate(
            """() => {
                const g = document.getElementById('ov-gyro-val').getBoundingClientRect();
                const gs = document.getElementById('ov-sec-gyro').getBoundingClientRect();
                const fb = document.getElementById('ov-trig-fb');
                const arias = Array.from(document.querySelectorAll('[aria-label]'))
                    .map((n) => n.getAttribute('aria-label') || '');
                return {
                    gRight: g.right, gsRight: gs.right,
                    fbSw: fb.scrollWidth, fbCw: fb.clientWidth, arias,
                };
            }"""
        )
        assert m["gRight"] <= m["gsRight"] + 1.5
        assert m["fbSw"] <= m["fbCw"] + 3, f"Compact trigger fb truncated: {m}"
        assert len(m["arias"]) >= 12
        non_ru = [a for a in m["arias"] if not CYRILLIC_RE.search(a)]
        assert not non_ru, f"English aria-labels remain in ?lang=ru: {non_ru}"

    u_bar = f"{live_server.base_url}/overlay?layout=bar&show=triggers,haptics,pad&lang=ru"
    with open_page(ui_browser, u_bar, viewport=(1000, 200)) as (_ctx, page):
        page.wait_for_selector(".hud-pill")
        heights = page.evaluate(
            "() => Array.from(document.querySelectorAll('.hud-pill'))"
            ".map((p) => p.getBoundingClientRect().height)"
        )
        assert all(h <= 32 for h in heights), f"Wrapped 2-line pills: {heights}"

    for layout, vp in (("full", (600, 420)), ("compact", (320, 360)), ("strip", (960, 220))):
        u_sc = (
            f"{live_server.base_url}/overlay?"
            f"layout={layout}&show=triggers,haptics,pad&scale=150&lang=ru"
        )
        with open_page(ui_browser, u_sc, viewport=vp) as (_ctx, page):
            page.wait_for_selector("#hud-root")
            right = page.evaluate(
                "() => document.getElementById('hud-root').getBoundingClientRect().right"
            )
            assert right <= vp[0] + 2, f"{layout}+pad+scale=150 clipped right edge: {right}"

    u_op0 = f"{live_server.base_url}/overlay?theme=dark&opacity=0"
    with open_page(ui_browser, u_op0, viewport=(600, 300)) as (_ctx, page):
        head_bg = page.evaluate(
            "() => getComputedStyle(document.querySelector('.hud-head')).backgroundColor"
        )
        r, g, b, a = parse_rgb(head_bg)
        cr = contrast_ratio((248, 250, 252), blend_over((r, g, b, a), (255, 255, 255)))
        assert a >= 0.75 and cr >= 7.0, f"Dark opacity=0 header low contrast: {head_bg} ({cr:.2f})"

    with open_page(ui_browser, live_server.base_url + "/", mode="pro") as (_ctx, page):
        page.click("#tab-btn-guide")
        page.wait_for_selector("#obs-url-builder")
        builder_txt = page.text_content("#obs-url-builder") or ""
        assert re.search(r"\d{3,4}\s*[×x]\s*\d{2,4}", builder_txt), builder_txt
        page.select_option("#obs-b-opacity", "25")
        low_op_txt = (page.text_content("#obs-url-builder") or "").lower()
        assert "читаем" in low_op_txt or "контраст" in low_op_txt or "legib" in low_op_txt


# ---------------------------------------------------------------------------
# 20. QWUI-02: WCAG contrast, Light SVG parity, CSS layers & .facet-chip
# ---------------------------------------------------------------------------
def test_s2a_qwui02_wcag_contrast_light_svg_layers_and_facet_chips(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", theme="dark"
    ) as (_ctx, page):
        page.click("#tab-btn-triggers")
        page.wait_for_selector("#btn-recipe-save")
        dark_info = page.evaluate(
            """() => {
                const seg = document.querySelector('.easy-seg-btn[aria-pressed="true"]');
                const rBtn = document.getElementById('btn-recipe-save');
                return {
                    segBg: seg ? getComputedStyle(seg).backgroundColor : '',
                    recipeBg: getComputedStyle(rBtn).backgroundImage,
                };
            }"""
        )
        seg_rgb = parse_rgb(dark_info["segBg"])[:3]
        assert contrast_ratio(seg_rgb, hex_to_rgb("#0b1324")) >= 3.0, dark_info
        emerald_stops = ("rgb(5, 150, 105)", "rgb(16, 185, 129)", "rgb(4, 120, 87)")
        assert "gradient" in dark_info["recipeBg"] and any(
            s in dark_info["recipeBg"] for s in emerald_stops
        ), f"#btn-recipe-save lost emerald gradient: {dark_info['recipeBg']}"

        page.click("#tab-btn-dsx")
        page.locator("#btn-dsx-firewall").hover()
        hov = page.evaluate(
            """() => {
                const s = getComputedStyle(document.getElementById('btn-dsx-firewall'));
                return {
                    bg: s.backgroundColor,
                    img: s.backgroundImage,
                    color: s.color,
                    filter: s.filter,
                };
            }"""
        )
        fg = parse_rgb(hov["color"])[:3]
        stops = [
            (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            for m in RGB_RE.finditer(hov["img"])
        ] or [parse_rgb(hov["bg"])[:3]]
        b_match = re.search(r"brightness\(([0-9.]+)\)", hov["filter"] or "")
        bfac = float(b_match.group(1)) if b_match else 1.0
        min_cr = min(contrast_ratio(fg, apply_brightness(st, bfac)) for st in stops)
        assert min_cr >= 4.5, f"Dark .btn-danger:hover contrast {min_cr:.2f} < 4.5: {hov}"

        page.click("#tab-btn-mods")
        page.wait_for_selector("#mods-facet-bar button")
        assert "facet-chip" in (page.get_attribute("#mods-facet-bar button", "class") or "")
        page.click("#easy-mode-simple")
        page.wait_for_selector("#easy-games-facet-bar button")
        assert "facet-chip" in (page.get_attribute("#easy-games-facet-bar button", "class") or "")

    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", theme="light"
    ) as (_ctx, page):
        light_info = page.evaluate(
            """() => {
                const rootCs = getComputedStyle(document.documentElement);
                const warnBd = rootCs.getPropertyValue('--easy-pill-warn-bd').trim();
                const led = document.querySelector('#ds-svg .led-on');
                const l1 = document.getElementById('svg-btn-l1');
                const cross = document.getElementById('svg-btn-cro');
                if (l1) { l1.classList.add('btn-pressed'); l1.setAttribute('fill', '#00a8e8'); }
                if (cross) {
                    cross.classList.add('btn-pressed');
                    cross.setAttribute('fill', '#00a8e8');
                }
                const wt = document.createElement('div');
                wt.className = 'fw3-wt-item';
                document.getElementById('main-content').append(wt);
                const wtBd = getComputedStyle(wt).borderTopColor;
                wt.remove();
                return {
                    warnBd,
                    ledFill: led ? getComputedStyle(led).fill : '',
                    l1Fill: l1 ? getComputedStyle(l1).fill : '',
                    xFill: cross ? getComputedStyle(cross).fill : '',
                    wtBd,
                };
            }"""
        )
        assert contrast_ratio(hex_to_rgb(light_info["warnBd"]), hex_to_rgb("#fef3c7")) >= 4.5
        assert contrast_ratio(parse_rgb(light_info["ledFill"])[:3], hex_to_rgb("#e2e8f0")) >= 4.5
        assert light_info["l1Fill"] == "rgb(0, 168, 232)"
        assert light_info["xFill"] == "rgb(0, 168, 232)"
        assert contrast_ratio(parse_rgb(light_info["wtBd"])[:3], hex_to_rgb("#f6f9fd")) >= 3.0

        page.click("#tab-btn-mods")
        page.wait_for_selector('#mods-facet-bar button[aria-pressed="false"]')
        mod_chip = page.evaluate(
            """() => {
                const c = document.querySelector('#mods-facet-bar button[aria-pressed="false"]');
                const cs = getComputedStyle(c);
                return { cls: c.className, bg: cs.backgroundColor, bd: cs.borderTopColor };
            }"""
        )
        assert mod_chip["cls"] == "facet-chip", mod_chip
        assert parse_rgb(mod_chip["bg"])[3] > 0.5 and parse_rgb(mod_chip["bd"])[3] > 0.5, mod_chip

    cat_src = (STATIC_DIR / "catalog_ui.js").read_text(encoding="utf-8")
    assert 'className: "muted"' not in cat_src


# ---------------------------------------------------------------------------
# 21. QWUI-03: 200% DPI canvas sharpness & multi-viewport responsive reflow
# ---------------------------------------------------------------------------
def test_s2a_qwui03_multi_dpi_canvas_sharpness_and_responsive_reflow(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", viewport=(1920, 900), dpr=2.0
    ) as (_ctx, page):
        page.click("#tab-btn-triggers")
        page.wait_for_selector("#curve-canvas")
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        dpi_m = page.evaluate(
            """() => {
                const c = document.getElementById('curve-canvas');
                const r = c.getBoundingClientRect();
                return { bufW: c.width, physW: r.width * window.devicePixelRatio };
            }"""
        )
        assert dpi_m["bufW"] <= 2048
        assert dpi_m["bufW"] / max(1.0, dpi_m["physW"]) >= 0.98, f"Blurry 200% canvas: {dpi_m}"

    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", viewport=(320, 700)
    ) as (_ctx, page):
        page.click("#tab-btn-doctor")
        page.wait_for_selector("#doctor-list .list-item")
        sw = page.evaluate("() => document.documentElement.scrollWidth")
        assert sw <= 322, f"320px Doctor overflow: scrollWidth={sw}"
        page.click("#easy-mode-simple")
        page.wait_for_selector("#easy-btn-recipe-paste")
        rec = page.evaluate(
            """() => ({
                card: document.getElementById('easy-feel-card').getBoundingClientRect().right,
                btn: document.getElementById('easy-btn-recipe-paste').getBoundingClientRect().right,
            })"""
        )
        assert rec["btn"] <= rec["card"] + 1.5, f"320px recipe bar overflow: {rec}"

    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", viewport=(900, 700)
    ) as (_ctx, page):
        page.click("#tab-btn-profiles")
        page.wait_for_selector("#games-list .list-item .badge")
        ovf = page.evaluate(
            """() => {
                const bad = [];
                document.querySelectorAll('#games-list .list-item').forEach((item) => {
                    const ir = item.getBoundingClientRect();
                    item.querySelectorAll('.badge').forEach((b) => {
                        const br = b.getBoundingClientRect();
                        if (br.right > ir.right + 1.5) bad.push(b.textContent);
                    });
                });
                return bad;
            }"""
        )
        assert not ovf, f"900px badge overflow: {ovf}"

    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", viewport=(1280, 800)
    ) as (_ctx, page):
        page.add_style_tag(content="html { font-size: 200% !important; }")
        sw = page.evaluate("() => document.documentElement.scrollWidth")
        assert sw <= 1282, f"200% font-size topbar overflow: scrollWidth={sw}"

    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", viewport=(600, 800)
    ) as (_ctx, page):
        cols = page.evaluate(
            """() => {
                const sels = [
                    '#tab-triggers .form-grid', '#tab-audio .form-grid',
                    '#obs-url-builder .form-grid',
                    '#custom-game-drawer .form-grid', '#custom-mod-drawer .form-grid',
                ];
                return sels.map((s) => {
                    const el = document.querySelector(s);
                    if (!el) return { s, missing: true };
                    const p = el.closest('[hidden], .hidden');
                    const wasH = p ? p.hidden : false;
                    const hadCls = p ? p.classList.contains('hidden') : false;
                    if (p) { p.hidden = false; p.classList.remove('hidden'); }
                    const tracks = getComputedStyle(el).gridTemplateColumns
                        .trim().split(/\\s+/).length;
                    if (p) { p.hidden = wasH; if (hadCls) p.classList.add('hidden'); }
                    return { s, tracks };
                });
            }"""
        )
        assert all(not c.get("missing") and c["tracks"] == 1 for c in cols), cols

    with open_page(
        ui_browser, live_server.base_url + "/", mode="pro", lang="ru", viewport=(1093, 768)
    ) as (_ctx, page):
        tabs = page.evaluate(
            """() => {
                const tl = document.querySelector('.tablist');
                const clipped = Array.from(tl.querySelectorAll('.tab'))
                    .filter((t) => t.getBoundingClientRect().right > 1094)
                    .map((t) => t.id);
                return { sw: tl.scrollWidth, cw: tl.clientWidth, clipped };
            }"""
        )
        assert not tabs["clipped"] and tabs["sw"] <= tabs["cw"] + 2, tabs
    assert "tab-fade-x" not in (STATIC_DIR / "styles.css").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 22. QWUI-04: A11y keyboard, disclosures, live regions, target size & labels
# ---------------------------------------------------------------------------
def test_s2a_qwui04_a11y_keyboard_disclosures_live_regions_and_labels(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="simple") as (_ctx, page):
        page.wait_for_selector("#easy-dongle-card")
        info = page.evaluate(
            """() => {
                const card = document.getElementById('easy-dongle-card');
                const probe = document.getElementById('easy-btn-probe-dongle');
                const lp = document.getElementById('dsb-live-polite');
                const la = document.getElementById('dsb-live-assertive');
                const gl = document.getElementById('games-list');
                const dlgTitle = document.getElementById('dsb-confirm-title');
                const mockBtn = document.getElementById('pro-btn-enable-mock');
                const ext = Array.from(document.querySelectorAll('#easy-root a[target="_blank"]'));
                return {
                    cardTag: card.tagName,
                    probeInSummary: Boolean(probe.closest('summary')),
                    lpRole: lp && lp.getAttribute('role'),
                    lpLive: lp && lp.getAttribute('aria-live'),
                    laRole: la && la.getAttribute('role'),
                    laLive: la && la.getAttribute('aria-live'),
                    glTab: gl && gl.getAttribute('tabindex'),
                    glRole: gl && gl.getAttribute('role'),
                    glAria: gl && gl.getAttribute('aria-label'),
                    dlgTag: dlgTitle && dlgTitle.tagName,
                    mockInStatus: Boolean(mockBtn && mockBtn.closest('[role="status"]')),
                    extCount: ext.length,
                    extMissingAria: ext.filter(
                        (a) => !(a.getAttribute('aria-label') || '').trim()
                    ).length,
                };
            }"""
        )
        assert info["cardTag"] == "DETAILS"
        assert info["probeInSummary"] is False
        assert info["lpRole"] == "status" and info["lpLive"] == "polite"
        assert info["laRole"] == "alert" and info["laLive"] == "assertive"
        assert info["glTab"] == "0" and info["glRole"] == "region" and info["glAria"]
        assert info["dlgTag"] == "H2"
        assert info["mockInStatus"] is False
        assert info["extCount"] >= 3 and info["extMissingAria"] == 0, info

        for btn_id, target_id in (
            ("easy-btn-add-game", "easy-add-game-drawer"),
            ("easy-btn-scan-dirs", "easy-scan-dirs-drawer"),
            ("easy-btn-recipe-paste", "easy-recipe-box"),
        ):
            assert page.get_attribute(f"#{btn_id}", "aria-controls") == target_id
            assert page.get_attribute(f"#{btn_id}", "aria-expanded") == "false"
            page.click(f"#{btn_id}")
            assert page.get_attribute(f"#{btn_id}", "aria-expanded") == "true"

        page.locator("#easy-games-list details > summary").first.click()
        page.wait_for_selector("button.easy-dep-chip")
        chip = page.evaluate(
            """() => {
                const c = document.querySelector('button.easy-dep-chip');
                return { h: c.getBoundingClientRect().height, cur: getComputedStyle(c).cursor };
            }"""
        )
        assert chip["h"] >= 28.0 and chip["cur"] == "pointer", chip

        page.evaluate(
            "() => { document.getElementById('easy-conflict-pill').classList.remove('hidden'); }"
        )
        page.click("#easy-conflict-pill")
        assert page.get_attribute("#easy-conflict-pill", "aria-expanded") == "true"
        page.click("#easy-mode-pro")
        assert page.get_attribute("#easy-conflict-pill", "aria-expanded") == "false"

        page.click("#btn-health-lab-quick")
        assert page.evaluate(
            "() => Boolean(document.activeElement && document.activeElement !== document.body)"
        )
        page.click("#tab-btn-profiles")
        page.wait_for_selector("#profiles-list button")
        scoped = page.evaluate(
            """() => Array.from(document.querySelectorAll('#profiles-list button')).map((b) => ({
                txt: (b.textContent || '').trim(),
                aria: (b.getAttribute('aria-label') || '').trim(),
            }))"""
        )
        assert scoped and all(
            x["aria"].startswith(x["txt"]) and len(x["aria"]) > len(x["txt"]) for x in scoped
        ), scoped

        page.evaluate("() => window.DSB.showAlert('Тест уведомления', 'error')")
        page.wait_for_function(
            """() => (document.getElementById('dsb-live-assertive')?.textContent || '')
                .includes('Тест уведомления')"""
        )


# ---------------------------------------------------------------------------
# 23. QWUI-05: Nexus dropzone, no false-green, preview-warn, sticky alerts, guards
# ---------------------------------------------------------------------------
def test_s2a_qwui05_safe_btn_done_flash_preview_warn_sticky_alerts_guards(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="simple") as (_ctx, page):
        page.wait_for_selector("#easy-nexus-dropzone")
        drop_active = page.evaluate(
            """() => {
                const z = document.getElementById('easy-nexus-dropzone');
                const child = z.firstElementChild || z;
                z.dispatchEvent(new DragEvent('dragenter', { bubbles: true, cancelable: true }));
                child.dispatchEvent(
                    new DragEvent('dragenter', { bubbles: true, cancelable: true })
                );
                child.dispatchEvent(
                    new DragEvent('dragleave', { bubbles: true, cancelable: true })
                );
                const still = z.classList.contains('drop-active');
                z.dispatchEvent(new DragEvent('dragleave', { bubbles: true, cancelable: true }));
                return { still, afterOut: z.classList.contains('drop-active') };
            }"""
        )
        assert drop_active["still"] is True and drop_active["afterOut"] is False

        gate_up = live_server.add_gate("POST", "/api/mods/upload-zip", body={"ok": True})
        page.set_input_files(
            "#easy-nexus-file",
            {
                "name": "CP77-99-1-0.zip",
                "mimeType": "application/zip",
                "buffer": b"PK\x03\x04dummy",
            },
        )
        assert gate_up.entered.wait(timeout=5.0)
        assert page.get_attribute("#easy-nexus-dropzone", "aria-busy") == "true"
        assert page.is_disabled("#easy-nexus-file")
        gate_up.release.set()
        page.wait_for_function(
            "() => document.getElementById('easy-nexus-dropzone')"
            ".getAttribute('aria-busy') !== 'true'"
        )

        page.locator("#easy-games-list details > summary").first.click()
        page.locator("#easy-games-list button", has_text="Обновить").first.click()
        page.wait_for_selector("#dsb-confirm-dialog[open]")
        dlg_info = page.evaluate(
            """() => ({
                ws: getComputedStyle(document.getElementById('dsb-confirm-body')).whiteSpace,
                hasSummary: Boolean(
                    document.querySelector('#dsb-confirm-dialog .dsb-preview-summary')
                ),
                hasWarn: Boolean(document.querySelector('#dsb-confirm-dialog .dsb-preview-warn')),
            })"""
        )
        assert dlg_info["ws"] == "pre-line"
        assert dlg_info["hasSummary"] and dlg_info["hasWarn"], dlg_info
        page.click("#dsb-confirm-cancel")

        live_server.clear_requests()
        page.locator('#easy-unknown-game-banner button[data-learn-choice="ignore"]').click()
        page.wait_for_selector(".dsb-toast-undo")
        page.locator(".dsb-toast-undo").first.click()
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        assert find_requests(live_server, "DELETE", "/api/easy/ignored-apps/UnknownGame.exe")

        page.click("#easy-mode-pro")
        live_server.clear_requests()
        page.click("#btn-dp-reset")
        page.wait_for_selector("#dsb-confirm-dialog[open]")
        assert page.get_attribute("#dsb-confirm-dialog", "role") == "alertdialog"
        assert (
            page.evaluate("() => document.activeElement && document.activeElement.id")
            == "dsb-confirm-cancel"
        )
        page.click("#dsb-confirm-cancel")
        page.wait_for_function("() => !document.getElementById('dsb-confirm-dialog').open")
        assert page.get_attribute("#btn-dp-reset", "data-state") != "done"
        assert not find_requests(live_server, "POST", "/api/desktop-prefs")

        if page.is_visible("#btn-dismiss-alert"):
            page.click("#btn-dismiss-alert")
        page.evaluate("() => window.DSB.showAlert('Критическая ошибка теста', 'error')")
        assert page.locator("#dsb-toast-stack .dsb-toast-item").count() == 0
        page.click("#tab-btn-doctor")
        assert "hidden" not in (page.get_attribute("#banner-alert", "class") or "")
        page.evaluate("() => window.DSB.showAlert('Обычная подсказка', 'info')")
        assert page.locator("#dsb-toast-stack .dsb-toast-item.alert-error").count() == 1
        err_border = page.evaluate(
            "() => getComputedStyle("
            "document.querySelector('#dsb-toast-stack .dsb-toast-item.alert-error')"
            ").borderLeftColor"
        )
        assert err_border != "rgb(0, 96, 214)", err_border
        page.click("#tab-btn-overview")
        assert "hidden" in (page.get_attribute("#banner-alert", "class") or "")
        assert page.locator("#dsb-toast-stack .dsb-toast-item.alert-error").count() == 1
        page.locator("#dsb-toast-stack .dsb-toast-close").first.click()
        assert page.locator("#dsb-toast-stack .dsb-toast-item").count() == 0

        page.click("#tab-btn-dsx")
        page.click("#fw3-wt-enabled")
        page.wait_for_function(
            "() => (document.getElementById('fw3-wt-log')?.textContent || '').includes('EVT_1')"
        )
        live_server.clear_requests()
        page.click("#btn-fw3-wt-clear")
        assert page.get_attribute("#btn-fw3-wt-clear", "data-confirm-armed") == "true"
        assert not find_requests(live_server, "POST", "/api/wiretap/clear")
        page.click("#btn-fw3-wt-clear")
        page.wait_for_function(
            "() => document.getElementById('btn-fw3-wt-clear')"
            ".getAttribute('data-confirm-armed') === null"
        )
        assert find_requests(live_server, "POST", "/api/wiretap/clear")


# ---------------------------------------------------------------------------
# 24. QWUI-06: 1-click Pause/Yield, Alt+0 / Panic Stop, Live Haptics & Help (?)
# ---------------------------------------------------------------------------
def test_s2a_qwui06_daily_controls_pause_panic_live_haptics_and_help(
    live_server: Any, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="simple") as (_ctx, page):
        page.wait_for_selector("#easy-btn-pause")
        page.wait_for_selector("#easy-btn-panic-stop")
        page.wait_for_selector("#easy-btn-live-haptics")

        live_server.clear_requests()
        page.click("#easy-btn-pause")
        page.wait_for_function(
            "() => document.getElementById('easy-btn-pause')"
            ".getAttribute('aria-pressed') === 'true'"
        )
        assert find_requests(live_server, "POST", "/api/easy/pause")
        page.click("#easy-btn-pause")
        page.wait_for_function(
            "() => document.getElementById('easy-btn-pause')"
            ".getAttribute('aria-pressed') === 'false'"
        )
        assert "возобновлена" in (page.text_content("#banner-alert-text") or "").lower()

        live_server.clear_requests()
        page.click("#easy-btn-live-haptics")
        page.wait_for_function(
            """() => document.getElementById('easy-btn-live-haptics')
                .getAttribute('aria-pressed') === 'true'"""
        )
        starts = find_requests(live_server, "POST", "/api/audio/live/start")
        assert starts and starts[-1][2].get("sink_mode") == "auto"

        live_server.clear_requests()
        page.click("#easy-btn-panic-stop")
        page.wait_for_function("() => !document.getElementById('easy-btn-panic-stop').disabled")
        assert find_requests(live_server, "POST", "/api/triggers") or find_requests(
            live_server, "POST", "/api/output"
        )

        page.click("#easy-mode-pro")
        assert not page.is_visible("#easy-btn-help")
        assert page.is_visible("#pro-btn-help")
        assert page.is_visible("#btn-panic-stop")
        assert page.is_visible("#btn-overview-live-haptics")

        live_server.clear_requests()
        assert page.get_attribute("#pill-yield", "aria-pressed") == "false"
        page.click("#pill-yield")
        page.wait_for_function(
            "() => document.getElementById('pill-yield').getAttribute('aria-pressed') === 'true'"
        )
        page.click("#pill-yield")
        page.wait_for_function(
            "() => document.getElementById('pill-yield').getAttribute('aria-pressed') === 'false'"
        )
        assert "возобновлена" in (page.text_content("#banner-alert-text") or "").lower()
        assert len(find_requests(live_server, "POST", "/api/bridge/pause")) >= 2

        live_server.clear_requests()
        page.click("#btn-overview-live-haptics")
        page.wait_for_function(
            "() => !document.getElementById('btn-overview-live-haptics').disabled"
        )
        assert find_requests(live_server, "POST", "/api/audio/live/stop") or find_requests(
            live_server, "POST", "/api/audio/live/start"
        )

        tab_info = page.evaluate(
            """() => Array.from(document.querySelectorAll('.tablist .tab')).map((t) => ({
                ks: t.getAttribute('aria-keyshortcuts'),
                title: t.getAttribute('title') || '',
            }))"""
        )
        assert len(tab_info) == 9
        for i, ti in enumerate(tab_info, start=1):
            assert ti["ks"] == f"Alt+{i}", ti
            assert f"Alt+{i}" in ti["title"], ti

        page.evaluate(
            """() => window.dispatchEvent(new KeyboardEvent('keydown', {
                key: '№', code: 'Digit3', altKey: true, bubbles: true, cancelable: true,
            }))"""
        )
        assert page.get_attribute("#tab-btn-audio", "aria-selected") == "true"

        live_server.clear_requests()
        page.evaluate(
            """() => window.dispatchEvent(new KeyboardEvent('keydown', {
                key: '0', code: 'Digit0', altKey: true, bubbles: true, cancelable: true,
            }))"""
        )
        page.wait_for_function(
            "() => !document.getElementById('banner-alert').classList.contains('hidden')"
        )
        assert find_requests(live_server, "POST", "/api/triggers") or find_requests(
            live_server, "POST", "/api/output"
        )

        page.keyboard.press("?")
        page.wait_for_selector("#easy-help-drawer:not(.hidden)")
        help_txt = page.text_content("#easy-help-drawer") or ""
        assert "Alt+1" in help_txt and "Ctrl+Alt+F9 (пауза)" in help_txt
        assert "Ctrl+Alt+F10 (пресет)" in help_txt and "Ctrl+Alt+F11 (хаптика)" in help_txt
