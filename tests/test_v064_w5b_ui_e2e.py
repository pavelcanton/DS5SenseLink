"""Wave 5B Track 3: Live Edge Playwright E2E & Static Regression Suite for Frontend Fixes.

Covers all verified Wave-5 blind audit UI/CSS/JS/Overlay/A11y/Perf findings:
- F2-01 / F4-08: #banner-alert bottom-right placement, zero overlap with .tabs & right controls
- F2-02: Light-theme CSS specificity for .btn-danger, .btn-ghost, .btn-danger-outline (>= 4.5:1)
- F2-03: #pill-source block/inline-block ellipsis truncation (never flex hard-clip)
- F2-04: Pro Hardware Deck #deck-chords-enabled accurate Mute/Edge couch chord copy
- F2-09: System Doctor fix buttons strictly gated to warn/error (never info/ok)
- F3-05: /overlay ovDotPulse GPU-composited transform/opacity on .dot-ok::after (0 box-shadow)
- F3-06: Hidden canvas redraw skipping on /overlay compact layouts & Pro tabs in Simple mode
- F3-07: OBS URL Builder options 1:1 sync with overlay.js/overlay.css
- F3-08: Complete RU/EN localization in #a2t-card & /overlay?lang=ru motor/battery tokens
- F4-07: WCAG 2.2 SC 2.4.3 <dialog id="dsb-confirm-dialog"> focus return on Escape & Cancel
- F2-11 & F3-10: Light curve fade stop rgba(248, 250, 253, 0) & sparklineRefs pruning
"""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import re
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from aiohttp import web
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"


def _parse_rgb_tuple(css_color: str) -> tuple[int, int, int]:
    m = re.search(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)", css_color)
    assert m is not None, f"Could not parse RGB color from {css_color!r}"
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    def _lin(ch: int) -> float:
        s = ch / 255.0
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(rgb[0]) + 0.7152 * _lin(rgb[1]) + 0.0722 * _lin(rgb[2])


def _wcag_contrast(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _attach_error_collectors(page: Any) -> list[str]:
    errors: list[str] = []
    page.on(
        "console",
        lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None,
    )
    page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    page.on("requestfailed", lambda r: errors.append(f"reqfailed: {r.url}"))
    page.on(
        "response",
        lambda r: errors.append(f"http{r.status}: {r.url}") if r.status >= 400 else None,
    )
    page.add_init_script(
        "window.__w5b_csp = [];"
        "document.addEventListener('securitypolicyviolation',"
        "(e) => window.__w5b_csp.push(e.violatedDirective + ':' + e.blockedURI));"
    )
    return errors


@contextlib.contextmanager
def _live_mock_server(tmp_path: pathlib.Path) -> Iterator[str]:
    ready = threading.Event()
    stop_ev: list[asyncio.Event] = []
    loop_holder: list[asyncio.AbstractEventLoop] = []
    url_holder: list[str] = []
    err_holder: list[BaseException] = []

    def _run() -> None:
        async def _serve() -> None:
            loop_holder.append(asyncio.get_running_loop())
            ev = asyncio.Event()
            stop_ev.append(ev)
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            engine = DualSenseWorkbenchEngine(
                mock,
                profile_dir=tmp_path / "profiles",
                explicit_mock=True,
            )
            cat = ModCatalog()
            dl = ModDownloader(cat, staging_root=tmp_path / "staging")
            inst = ModInstaller(
                staging_root=tmp_path / "staging",
                backup_root=tmp_path / "backups",
            )
            mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs")
            app = create_web_app(
                engine,
                mod_catalog=cat,
                mod_downloader=dl,
                mod_installer=inst,
                catalog_manager=mgr,
            )
            await engine.start(poll_hz=25.0)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            try:
                sockets = site._server.sockets  # type: ignore[union-attr]
                port = int(sockets[0].getsockname()[1])
                url_holder.append(f"http://127.0.0.1:{port}")
                ready.set()
                await ev.wait()
            finally:
                await runner.cleanup()
                await engine.stop()

        try:
            asyncio.run(_serve())
        except BaseException as exc:  # pragma: no cover
            err_holder.append(exc)
            ready.set()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    assert ready.wait(timeout=15), "Live mock server failed to start"
    if err_holder:
        raise err_holder[0]
    try:
        yield url_holder[0]
    finally:
        if loop_holder and stop_ev:
            loop_holder[0].call_soon_threadsafe(stop_ev[0].set)
        thread.join(timeout=10)


# ---------------------------------------------------------------------------
# 1. Static Source Contracts for Wave 5B CSS/JS Fixes
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5b_static_css_and_js_invariants() -> None:
    """Verify static CSS/JS fixes: ovDotPulse keyframes, #pill-source, #banner-alert & F2-11."""
    styles_css = (STATIC_DIR / "styles.css").read_text(encoding="utf-8")
    overlay_css = (STATIC_DIR / "overlay.css").read_text(encoding="utf-8")
    visual_fx_js = (STATIC_DIR / "visual_fx.js").read_text(encoding="utf-8")
    power_deck_js = (STATIC_DIR / "power_deck_ui.js").read_text(encoding="utf-8")
    widgets_js = (STATIC_DIR / "visual_widgets.js").read_text(encoding="utf-8")

    # F2-01 / F4-08: #banner-alert anchored bottom-right
    banner_m = re.search(r"#banner-alert\s*\{([^}]*)\}", styles_css, flags=re.DOTALL)
    assert banner_m is not None
    assert "bottom: 1rem" in banner_m.group(1)
    assert "top: auto" in banner_m.group(1)

    # F2-03: #pill-source inline-block with ellipsis
    pill_m = re.search(r"#pill-source\s*\{([^}]*)\}", styles_css, flags=re.DOTALL)
    assert pill_m is not None
    assert "display: inline-block" in pill_m.group(1)
    assert "text-overflow: ellipsis" in pill_m.group(1)
    assert "white-space: nowrap" in pill_m.group(1)

    # F2-04: accurate couch chord copy
    assert "Аккорды с дивана (Mute + D-Pad / Touchpad / Options, Edge Fn)" in power_deck_js
    assert "Create + D-Pad / L1 / R1" not in power_deck_js

    # F3-05: @keyframes ovDotPulse animates ONLY transform & opacity (ZERO box-shadow!)
    kf_m = re.search(r"@keyframes\s+ovDotPulse\s*\{(.*?)\n\}", overlay_css, flags=re.DOTALL)
    assert kf_m is not None, "Missing @keyframes ovDotPulse"
    kf_body = kf_m.group(1)
    assert "box-shadow" not in kf_body.lower(), f"box-shadow forbidden in ovDotPulse: {kf_body!r}"
    assert "transform:" in kf_body and "opacity:" in kf_body
    assert ".dot-ok::after" in overlay_css
    assert "will-change: transform, opacity" in overlay_css

    # F2-11: Light curve gradient fades to transparent light bg rgba(248, 250, 253, 0)
    assert "rgba(248, 250, 253, 0)" in visual_fx_js

    # F3-10: disconnected sparkline pruning present
    assert "isConnected === false" in widgets_js


# ---------------------------------------------------------------------------
# 2. Live Edge Playwright E2E: Toast Overlap, Light Buttons, Ellipsis, Copy,
#    Doctor INFO Gate, OBS Builder, A2T RU/EN & <dialog> WCAG Focus Return
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-079")
@pytest.mark.e2e
def test_w5b_playwright_pro_light_dark_layout_focus_and_l10n_e2e(
    tmp_path: pathlib.Path,
) -> None:
    """Live Edge verification for F2-01..F2-04, F2-09, F3-07, F3-08, F4-07 & F3-10."""
    pw_sync = pytest.importorskip("playwright.sync_api")

    with _live_mock_server(tmp_path) as base_url, pw_sync.sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        try:
            # --- Part A: #banner-alert zero overlap across 1280x720, 1366x768, 1920x1080 ---
            for vp_w, vp_h in ((1280, 720), (1366, 768), (1920, 1080)):
                ctx = browser.new_context(viewport={"width": vp_w, "height": vp_h})
                page = ctx.new_page()
                errors = _attach_error_collectors(page)
                page.goto(f"{base_url}/?mode=pro", wait_until="networkidle")
                page.wait_for_selector("#tab-btn-overview", timeout=8000)

                page.evaluate(
                    "() => window.DSB.showAlert("
                    "'Длинное тестовое уведомление об ошибке для проверки перекрытия', 'error')"
                )
                page.wait_for_selector("#banner-alert:not(.hidden)", timeout=5000)
                geom: dict[str, Any] = page.evaluate("""() => {
                    const b = document.getElementById('banner-alert');
                    const tabs = document.querySelector('.tabs');
                    const topbar = document.querySelector('.topbar');
                    const quick = document.getElementById('btn-obs-hud-quick');
                    const rect = (el) => {
                        const r = el.getBoundingClientRect();
                        return { left: r.left, top: r.top, right: r.right, bottom: r.bottom };
                    };
                    const overlaps = (a, c) =>
                        a.left < c.right && a.right > c.left
                        && a.top < c.bottom && a.bottom > c.top;
                    const br = rect(b), tr = rect(tabs), tbr = rect(topbar), qr = rect(quick);
                    const cs = getComputedStyle(b);
                    return {
                        br, tr, tbr,
                        overlapTabs: overlaps(br, tr),
                        overlapTopbar: overlaps(br, tbr),
                        overlapQuick: overlaps(br, qr),
                        bottomCss: cs.bottom,
                        rightCss: cs.right,
                        vpH: window.innerHeight,
                    };
                }""")
                assert not geom["overlapTabs"], f"{vp_w}x{vp_h}: banner overlaps .tabs: {geom}"
                assert not geom["overlapTopbar"], f"{vp_w}x{vp_h}: banner overlaps .topbar: {geom}"
                assert not geom["overlapQuick"], f"{vp_w}x{vp_h}: banner overlaps controls: {geom}"
                assert geom["br"]["top"] > geom["tr"]["bottom"] + 80, f"{vp_w}x{vp_h}: {geom}"
                assert geom["br"]["bottom"] <= vp_h - 8, f"{vp_w}x{vp_h}: {geom}"
                assert geom["bottomCss"] == "16px" and geom["rightCss"] == "16px"

                # F2-03: #pill-source display + ellipsis check at each viewport
                pill_info: dict[str, Any] = page.evaluate("""() => {
                    const p = document.getElementById('pill-source');
                    const prev = p.textContent;
                    p.textContent = 'Слой: PROFILE (VeryLongCustomDualSenseProfileName_2026)';
                    const cs = getComputedStyle(p);
                    const info = {
                        display: cs.display,
                        overflow: cs.overflow,
                        textOverflow: cs.textOverflow,
                        whiteSpace: cs.whiteSpace,
                        scrollWidth: p.scrollWidth,
                        clientWidth: p.clientWidth,
                        width: Math.round(p.getBoundingClientRect().width),
                    };
                    p.textContent = prev;
                    return info;
                }""")
                assert pill_info["display"] in ("block", "inline-block"), pill_info
                assert "flex" not in pill_info["display"], pill_info
                assert pill_info["overflow"] == "hidden"
                assert pill_info["textOverflow"] == "ellipsis"
                assert pill_info["whiteSpace"] == "nowrap"
                assert pill_info["scrollWidth"] > pill_info["clientWidth"], pill_info
                max_expected = 142 if vp_w <= 1366 else 187
                assert pill_info["width"] <= max_expected, f"{vp_w}: {pill_info}"

                assert not page.evaluate("() => window.__w5b_csp || []")
                assert not errors, f"{vp_w}x{vp_h} errors: {errors}"
                ctx.close()

            # --- Part B: Light Theme Buttons, Copy, Doctor INFO, OBS, A2T RU/EN & <dialog> ---
            ctx = browser.new_context(viewport={"width": 1366, "height": 768})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)
            page.goto(f"{base_url}/?mode=pro", wait_until="networkidle")
            page.wait_for_selector("#fw2-deck-card", timeout=8000)

            # Switch to Light mode
            page.click("#easy-theme-toggle")
            assert page.get_attribute("html", "data-theme") == "light"

            # F2-04: Pro Hardware Deck couch chords label
            chords_label = (
                page.locator('label[for="deck-chords-enabled"]').text_content() or ""
            ).strip()
            assert chords_label == "Аккорды с дивана (Mute + D-Pad / Touchpad / Options, Edge Fn)"
            assert "Create + D-Pad" not in chords_label

            # F2-02: Light-theme computed styles for .btn-danger, .btn-ghost, .btn-danger-outline
            page.click("#tab-btn-overview")
            btn_styles: dict[str, Any] = page.evaluate("""() => {
                const ghost = document.getElementById('btn-obs-hud-quick');
                const probeWrap = document.createElement('div');
                probeWrap.id = 'w5b-btn-probe';
                const dBtn = document.createElement('button');
                dBtn.type = 'button';
                dBtn.className = 'btn btn-danger btn-xs';
                dBtn.textContent = 'Удалить';
                const doBtn = document.createElement('button');
                doBtn.type = 'button';
                doBtn.className = 'btn btn-danger-outline btn-xs';
                doBtn.textContent = 'Сбросить';
                probeWrap.append(dBtn, doBtn);
                document.getElementById('tab-overview').append(probeWrap);
                const snap = (el) => {
                    const cs = getComputedStyle(el);
                    return {
                        color: cs.color,
                        bg: cs.backgroundColor,
                        bgImg: cs.backgroundImage,
                        border: cs.borderTopColor,
                    };
                };
                const res = {
                    ghost: snap(ghost),
                    danger: snap(dBtn),
                    dangerOutline: snap(doBtn),
                };
                probeWrap.remove();
                return res;
            }""")
            # Ghost: transparent bg + transparent border + cobalt text (#004bb5 >= 4.5:1 on white)
            assert btn_styles["ghost"]["bg"] == "rgba(0, 0, 0, 0)", btn_styles["ghost"]
            assert btn_styles["ghost"]["bgImg"] == "none", btn_styles["ghost"]
            assert btn_styles["ghost"]["border"] == "rgba(0, 0, 0, 0)", btn_styles["ghost"]
            assert btn_styles["ghost"]["color"] == "rgb(0, 75, 181)", btn_styles["ghost"]
            assert _wcag_contrast((0, 75, 181), (255, 255, 255)) >= 4.5

            # Danger: crimson gradient + white text (>= 4.5:1 contrast)
            assert btn_styles["danger"]["color"] == "rgb(255, 255, 255)", btn_styles["danger"]
            assert "185, 28, 28" in btn_styles["danger"]["bgImg"], btn_styles["danger"]
            assert "153, 27, 27" in btn_styles["danger"]["bgImg"], btn_styles["danger"]
            assert _wcag_contrast((255, 255, 255), (185, 28, 28)) >= 4.5

            # Danger-outline: soft red surface + dark crimson text + crimson border (>= 4.5:1)
            assert btn_styles["dangerOutline"]["bg"] == "rgb(254, 242, 242)", (
                btn_styles["dangerOutline"]
            )
            assert btn_styles["dangerOutline"]["color"] == "rgb(153, 27, 27)", (
                btn_styles["dangerOutline"]
            )
            assert btn_styles["dangerOutline"]["border"] == "rgb(220, 38, 38)", (
                btn_styles["dangerOutline"]
            )
            assert (
                _wcag_contrast(
                    _parse_rgb_tuple(btn_styles["dangerOutline"]["color"]),
                    _parse_rgb_tuple(btn_styles["dangerOutline"]["bg"]),
                )
                >= 4.5
            )

            # F3-08: #a2t-card full RU/EN localization (sliders, selects, checkboxes, status badge)
            page.click("#tab-btn-audio")
            page.wait_for_selector("#a2t-card", timeout=5000)
            a2t_ru: dict[str, Any] = page.evaluate("""() => {
                const card = document.getElementById('a2t-card');
                return {
                    lang: card.getAttribute('lang'),
                    badge: document.getElementById('a2t-active-badge').textContent,
                    targetOpts: Array.from(document.getElementById('a2t-target').options)
                        .map((o) => o.textContent),
                    styleOpts: Array.from(document.getElementById('a2t-style').options)
                        .map((o) => o.textContent),
                    sliderHeads: Array.from(
                        card.querySelectorAll('.slider-label .label-head > span:first-child')
                    ).map((s) => s.textContent),
                    text: card.textContent || '',
                };
            }""")
            assert a2t_ru["lang"] == "ru"
            assert a2t_ru["badge"] == "Выкл", a2t_ru
            assert "R2 (Правый)" in a2t_ru["targetOpts"]
            assert "Отдача (0x25 Weapon)" in a2t_ru["styleOpts"]
            assert "Защита шестерён (не менять на нажатом курке)" in a2t_ru["text"]
            assert "Только при прицеливании L2 (ADS)" in a2t_ru["text"]
            for raw_en in (
                "Threshold (",
                "Transient Delta",
                "Strength (",
                "Cooldown ms",
                "Pulse ms",
                "BT Max Hz",
            ):
                assert not any(raw_en in h for h in a2t_ru["sliderHeads"]), a2t_ru["sliderHeads"]

            # Toggle A2T language -> EN
            page.click("#btn-a2t-lang")
            a2t_en: dict[str, Any] = page.evaluate("""() => {
                const card = document.getElementById('a2t-card');
                return {
                    lang: card.getAttribute('lang'),
                    badge: document.getElementById('a2t-active-badge').textContent,
                    targetOpts: Array.from(document.getElementById('a2t-target').options)
                        .map((o) => o.textContent),
                    styleOpts: Array.from(document.getElementById('a2t-style').options)
                        .map((o) => o.textContent),
                    sliderHeads: Array.from(
                        card.querySelectorAll('.slider-label .label-head > span:first-child')
                    ).map((s) => s.textContent),
                    text: card.textContent || '',
                };
            }""")
            assert a2t_en["lang"] == "en"
            assert a2t_en["badge"] == "OFF", a2t_en
            assert "R2 (Right)" in a2t_en["targetOpts"]
            assert "Recoil Kick (0x25 Weapon)" in a2t_en["styleOpts"]
            assert "Gear Protection (release-safe gate)" in a2t_en["text"]
            assert "Only while aiming L2 (ADS)" in a2t_en["text"]
            assert any("Threshold (0.05..0.95)" in h for h in a2t_en["sliderHeads"])

            # Verify Armed & PULSE badges in EN/RU (atomic evaluate avoids 25 Hz WS race)
            page.click("#a2t-enabled")
            page.wait_for_function(
                "() => document.getElementById('a2t-active-badge')?.textContent === 'Armed'",
                timeout=5000,
            )
            page.click("#btn-a2t-lang")
            assert page.text_content("#a2t-active-badge") == "Готов (Opt-in)"
            pulse_badges: dict[str, str] = page.evaluate("""() => {
                const snap = {
                    audio_trigger: {
                        active: true, last_peak: 0.9, ema_floor: 0.1, pulse_count: 1,
                        rate_limited_count: 0, max_hz: 10, config: { enabled: true },
                    },
                };
                window.dispatchEvent(new CustomEvent('dsb:snapshot', { detail: snap }));
                const ruPulse = document.getElementById('a2t-active-badge').textContent;
                document.getElementById('btn-a2t-lang').click();
                const enPulse = document.getElementById('a2t-active-badge').textContent;
                return { ruPulse, enPulse };
            }""")
            assert pulse_badges["ruPulse"] == "ИМПУЛЬС", pulse_badges
            assert pulse_badges["enPulse"] == "PULSE", pulse_badges
            page.click("#a2t-enabled")
            page.wait_for_function(
                "() => document.getElementById('a2t-active-badge')?.textContent === 'OFF'",
                timeout=5000,
            )

            # F3-07: OBS URL Builder options sync (strip, glass, minimal, 25, 100, 85, 115)
            page.click("#tab-btn-guide")
            page.wait_for_selector("#obs-url-builder", timeout=5000)
            obs_opts: dict[str, list[str]] = page.evaluate("""() => {
                const vals = (id) => Array.from(document.getElementById(id).options)
                    .map((o) => o.value);
                return {
                    layout: vals('obs-b-layout'),
                    theme: vals('obs-b-theme'),
                    opacity: vals('obs-b-opacity'),
                    scale: vals('obs-b-scale'),
                };
            }""")
            assert {"full", "compact", "minimal", "bar", "strip"}.issubset(set(obs_opts["layout"]))
            assert {"dark", "light", "glass", "minimal", "esports", "chroma"}.issubset(
                set(obs_opts["theme"])
            )
            assert {"0", "25", "50", "75", "90", "100"}.issubset(set(obs_opts["opacity"]))
            assert {"75", "85", "100", "115", "125", "150"}.issubset(set(obs_opts["scale"]))
            page.select_option("#obs-b-layout", "strip")
            page.select_option("#obs-b-theme", "glass")
            page.select_option("#obs-b-opacity", "25")
            page.select_option("#obs-b-scale", "115")
            obs_url = page.input_value("#obs-url-output")
            assert "layout=strip" in obs_url and "theme=glass" in obs_url
            assert "opacity=25" in obs_url and "scale=115" in obs_url

            # F2-09: Doctor INFO & OK items render 0 fix buttons; WARN & ERROR render buttons
            page.click("#tab-btn-doctor")
            page.wait_for_selector("#doctor-list", timeout=5000)
            doc_btns: dict[str, int] = page.evaluate("""() => {
                const list = document.getElementById('doctor-list');
                window.DSB_WIDGETS.renderDoctorReport(list, {
                    items: [
                        { code: 'DUALSENSE_HAPTICS_ENDPOINT_HEALTH', level: 'info',
                          title: 'Info Haptics', summary: 'No device',
                          action_id: 'fix_dualsense_haptics_volume', action_label: 'Fix' },
                        { code: 'AUDIO_DEFAULT_HIJACK', level: 'info',
                          title: 'Info Audio', summary: 'Probe unavailable' },
                        { code: 'DUALSENSE_HAPTICS_ENDPOINT_HEALTH', level: 'warn',
                          title: 'Warn Haptics', summary: 'Muted' },
                        { code: 'AUDIO_DEFAULT_HIJACK', level: 'error',
                          title: 'Err Audio', summary: 'Hijacked' },
                        { code: 'DUALSENSE_HAPTICS_ENDPOINT_HEALTH', level: 'ok',
                          title: 'Ok Haptics', summary: 'Healthy' },
                    ],
                }, () => {});
                const byTitle = {};
                list.querySelectorAll('.list-item').forEach((item) => {
                    const t = item.querySelector('strong')?.textContent || '';
                    byTitle[t] = item.querySelectorAll('button').length;
                });
                return byTitle;
            }""")
            assert doc_btns["Info Haptics (DUALSENSE_HAPTICS_ENDPOINT_HEALTH)"] == 0, doc_btns
            assert doc_btns["Info Audio (AUDIO_DEFAULT_HIJACK)"] == 0, doc_btns
            assert doc_btns["Ok Haptics (DUALSENSE_HAPTICS_ENDPOINT_HEALTH)"] == 0, doc_btns
            assert doc_btns["Warn Haptics (DUALSENSE_HAPTICS_ENDPOINT_HEALTH)"] >= 1, doc_btns
            assert doc_btns["Err Audio (AUDIO_DEFAULT_HIJACK)"] >= 1, doc_btns

            # F4-07: WCAG 2.2 SC 2.4.3 <dialog id="dsb-confirm-dialog"> Escape & Cancel focus return
            page.click("#tab-btn-profiles")
            page.wait_for_selector("#profiles-list .list-item", timeout=5000)
            page.evaluate("""async () => {
                await window.DSB.apiJson('/api/profiles/w5b_focus_test', 'POST', {
                    id: 'w5b_focus_test',
                    name: 'W5B Focus Test',
                    description: 'Dialog focus verification profile',
                    left_trigger: { mode: 'off' },
                    right_trigger: { mode: 'off' },
                });
                if (typeof window.DSB.reloadProfilesAndGames === 'function') {
                    await window.DSB.reloadProfilesAndGames(true);
                }
            }""")
            del_sel = '#profiles-list .list-item[data-profile-id="w5b_focus_test"] .btn-danger'
            page.wait_for_selector(del_sel, timeout=5000)
            # Also verify the real rendered custom profile .btn-danger in Light mode!
            del_color: str = page.evaluate(
                "(sel) => getComputedStyle(document.querySelector(sel)).color", del_sel
            )
            assert del_color == "rgb(255, 255, 255)", f"Light .btn-danger text was {del_color!r}"

            # 1) Open dialog -> press Escape -> focus MUST return to the "Удалить" button!
            page.click(del_sel)
            page.wait_for_selector("#dsb-confirm-dialog[open]", timeout=5000)
            page.keyboard.press("Escape")
            page.wait_for_function(
                "() => !document.getElementById('dsb-confirm-dialog').open", timeout=5000
            )
            page.wait_for_timeout(60)
            esc_focus: dict[str, Any] = page.evaluate(
                """(sel) => {
                    const btn = document.querySelector(sel);
                    const act = document.activeElement;
                    return {
                        sameBtn: act === btn,
                        activeTag: act ? act.tagName : '',
                        activeText: act ? act.textContent : '',
                        btnDisabled: btn ? btn.disabled : true,
                    };
                }""",
                del_sel,
            )
            assert esc_focus["sameBtn"] is True, f"Escape dropped focus: {esc_focus}"
            assert esc_focus["btnDisabled"] is False, esc_focus

            # 2) Open dialog -> click Cancel -> focus MUST return to the "Удалить" button!
            page.click(del_sel)
            page.wait_for_selector("#dsb-confirm-dialog[open]", timeout=5000)
            page.click("#dsb-confirm-cancel")
            page.wait_for_function(
                "() => !document.getElementById('dsb-confirm-dialog').open", timeout=5000
            )
            page.wait_for_timeout(60)
            cancel_focus: dict[str, Any] = page.evaluate(
                """(sel) => {
                    const btn = document.querySelector(sel);
                    const act = document.activeElement;
                    return {
                        sameBtn: act === btn,
                        activeTag: act ? act.tagName : '',
                        btnDisabled: btn ? btn.disabled : true,
                    };
                }""",
                del_sel,
            )
            assert cancel_focus["sameBtn"] is True, f"Cancel dropped focus: {cancel_focus}"
            assert cancel_focus["btnDisabled"] is False, cancel_focus

            # F3-10: sparklineRefs prunes disconnected SVG refs while keeping connected tiles live
            page.click("#easy-mode-simple")
            page.wait_for_selector("#easy-root", timeout=5000)
            spark_prune: dict[str, Any] = page.evaluate("""() => {
                const detached = window.DSB_WIDGETS.buildFeelSparkline('fps', 80);
                const detachedLine = detached.querySelector('polyline');
                const liveLine = document.querySelector('#easy-tile-fps .feel-sparkline polyline');
                const beforeDetached = detachedLine.getAttribute('points');
                const beforeLive = liveLine.getAttribute('points');
                window.DSB_WIDGETS.updateFeelSparklines(30);
                const afterDetached = detachedLine.getAttribute('points');
                const afterLive = liveLine.getAttribute('points');
                return {
                    detachedChanged: beforeDetached !== afterDetached,
                    liveChanged: beforeLive !== afterLive,
                };
            }""")
            assert spark_prune["detachedChanged"] is False, spark_prune
            assert spark_prune["liveChanged"] is True, spark_prune

            assert not page.evaluate("() => window.__w5b_csp || []")
            assert not errors, f"Runtime errors: {errors}"
            ctx.close()
        finally:
            browser.close()


# ---------------------------------------------------------------------------
# 3. Live Edge Playwright E2E: /overlay GPU-Composited Pulse, Hidden Canvas
#    Skip, Russian Localization & Simple-Mode Pro Canvas Short-Circuit
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-079")
@pytest.mark.e2e
def test_w5b_playwright_overlay_perf_l10n_and_simple_canvas_gating_e2e(
    tmp_path: pathlib.Path,
) -> None:
    """Live Edge verification for F3-05, F3-06 & F3-08 on /overlay and Simple Mode."""
    pw_sync = pytest.importorskip("playwright.sync_api")

    with _live_mock_server(tmp_path) as base_url, pw_sync.sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        try:
            # --- 1. F3-05 & F3-08: /overlay?lang=ru animations, motor_status & battery error ---
            ctx = browser.new_context(viewport={"width": 680, "height": 340})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)
            page.goto(f"{base_url}/overlay?lang=ru", wait_until="networkidle")
            page.wait_for_function(
                "() => document.getElementById('ov-ws-dot')?.classList.contains('dot-ok')",
                timeout=8000,
            )
            dot_anim: dict[str, Any] = page.evaluate("""() => {
                const dot = document.getElementById('ov-ws-dot');
                const selfCs = getComputedStyle(dot);
                const afterCs = getComputedStyle(dot, '::after');
                return {
                    selfAnim: selfCs.animationName,
                    afterAnim: afterCs.animationName,
                    afterWillChange: afterCs.willChange,
                };
            }""")
            assert dot_anim["selfAnim"] == "none", f".dot-ok must not animate itself: {dot_anim}"
            assert dot_anim["afterAnim"] == "ovDotPulse", dot_anim
            assert "transform" in dot_anim["afterWillChange"]
            assert "opacity" in dot_anim["afterWillChange"]

            # Reduced motion respects prefers-reduced-motion: reduce
            page.emulate_media(reduced_motion="reduce")
            page.wait_for_timeout(80)
            rm_anim: str = page.evaluate(
                "() => getComputedStyle("
                "document.getElementById('ov-ws-dot'), '::after').animationName"
            )
            assert rm_anim == "none", f"Expected animationName none under reduced motion: {rm_anim}"
            page.emulate_media(reduced_motion="no-preference")

            # F3-08: /overlay?lang=ru renders localized Russian motor_status (no raw "idle")
            fb_ru = page.text_content("#ov-trig-fb") or ""
            assert "ожидание" in fb_ru or "упор" in fb_ru or "вибрация" in fb_ru, fb_ru
            assert "idle" not in fb_ru.lower(), f"Unlocalized 'idle' in RU overlay: {fb_ru!r}"

            # F3-08: /overlay?lang=ru battery error -> "ЗАРЯД ОШ." & resisting/vibrating tokens
            err_page = ctx.new_page()
            err_errors = _attach_error_collectors(err_page)
            err_page.add_init_script(
                "window.WebSocket = class {"
                "  constructor() { this.readyState = 1; }"
                "  addEventListener() {}"
                "};"
            )
            err_page.route(
                "**/api/state",
                lambda r: r.fulfill(
                    status=200,
                    content_type="application/json",
                    body=(
                        '{"ok":true,"data":{"connected":true,"is_mock":false,"explicit_mock":false,'
                        '"arbitration":{"active_source":"PROFILE","connection_mode":"usb"},'
                        '"input":{"l2":120,"r2":180,"battery_percent":0,"battery_status":"error",'
                        '"gyro":[0,0,0]},'
                        '"trigger_feedback":{"left":{"stop_location":3,"motor_status":"resisting"},'
                        '"right":{"stop_location":5,"motor_status":"vibrating"}},'
                        '"output":{"lightbar_rgb":[0,112,243]},'
                        '"audio":{"live_haptics":{"running":false}}}}'
                    ),
                ),
            )
            err_page.goto(f"{base_url}/overlay?lang=ru", wait_until="networkidle")
            err_page.wait_for_function(
                "() => (document.getElementById('ov-battery')?.textContent || '').includes('ОШ.')",
                timeout=5000,
            )
            assert err_page.text_content("#ov-battery") == "ЗАРЯД ОШ."
            assert err_page.text_content("#ov-trig-fb") == "L2 S3 упор · R2 S5 вибрация"
            assert not err_page.evaluate("() => window.__w5b_csp || []")
            assert not err_errors, f"Overlay RU error-state errors: {err_errors}"
            err_page.close()
            assert not page.evaluate("() => window.__w5b_csp || []")
            assert not errors, f"Overlay RU errors: {errors}"
            ctx.close()

            # --- 2. F3-06: /overlay hidden canvases skip redraws in minimal/bar/strip ---
            canvas_spy_script = """
                window.__canvasDraws = {};
                const origClear = CanvasRenderingContext2D.prototype.clearRect;
                CanvasRenderingContext2D.prototype.clearRect = function(...args) {
                    const id = (this.canvas && this.canvas.id) || 'anon';
                    window.__canvasDraws[id] = (window.__canvasDraws[id] || 0) + 1;
                    return origClear.apply(this, args);
                };
            """
            for layout in ("minimal", "bar", "strip"):
                ctx = browser.new_context(viewport={"width": 980, "height": 340})
                page = ctx.new_page()
                errors = _attach_error_collectors(page)
                page.add_init_script(canvas_spy_script)
                page.goto(f"{base_url}/overlay?layout={layout}", wait_until="networkidle")
                page.wait_for_function(
                    "() => document.getElementById('ov-ws-dot')?.classList.contains('dot-ok')",
                    timeout=8000,
                )
                page.wait_for_timeout(350)
                draws: dict[str, int] = page.evaluate("() => window.__canvasDraws || {}")
                assert draws.get("ov-trig-canvas", 0) == 0, (
                    f"layout={layout} drew hidden trig: {draws}"
                )
                assert draws.get("ov-gyro-canvas", 0) == 0, (
                    f"layout={layout} drew hidden gyro: {draws}"
                )
                assert not errors, f"layout={layout} errors: {errors}"
                ctx.close()

            # --- 3. F3-06: Simple Mode short-circuits Pro canvases & Pro SVG, keeps Easy active ---
            ctx = browser.new_context(viewport={"width": 1280, "height": 720})
            page = ctx.new_page()
            errors = _attach_error_collectors(page)
            page.add_init_script(canvas_spy_script)
            page.goto(f"{base_url}/?mode=simple", wait_until="networkidle")
            page.wait_for_selector("#easy-root", timeout=8000)
            page.wait_for_function(
                "() => document.getElementById('pill-ws')?.classList.contains('pill-ok')",
                timeout=8000,
            )
            # Reset spy counters after boot, then pump live telemetry in Simple Mode
            page.evaluate("""() => {
                window.__canvasDraws = {};
                window.__svgCalls = { pro: 0, easy: 0 };
                if (window.DSB_SVG && typeof window.DSB_SVG.updateDualSenseSvg === 'function') {
                    const orig = window.DSB_SVG.updateDualSenseSvg;
                    window.DSB_SVG.updateDualSenseSvg = function(prefix, ...rest) {
                        if (prefix === 'svg') window.__svgCalls.pro += 1;
                        else if (prefix === 'easy-svg') window.__svgCalls.easy += 1;
                        return orig.call(this, prefix, ...rest);
                    };
                }
            }""")
            # PERF-001 coalesces idle WS frames to 1.0s heartbeat; wait >1.0s to verify
            # Easy SVG receives heartbeat while hidden Pro canvases/SVG remain strictly 0.
            page.wait_for_timeout(1150)
            simple_perf: dict[str, Any] = page.evaluate("""() => ({
                mode: document.documentElement.dataset.uiMode,
                draws: window.__canvasDraws || {},
                svgCalls: window.__svgCalls || {},
            })""")
            assert simple_perf["mode"] == "simple"
            for pro_canvas in (
                "curve-canvas",
                "painter-canvas",
                "vcm-scope-canvas",
                "a2t-scope-canvas",
                "health-stick-canvas",
            ):
                assert simple_perf["draws"].get(pro_canvas, 0) == 0, (
                    f"Pro canvas {pro_canvas} drew in Simple mode: {simple_perf}"
                )
            assert simple_perf["svgCalls"].get("pro", 0) == 0, simple_perf
            assert simple_perf["svgCalls"].get("easy", 0) > 0, simple_perf

            # Switch Simple -> Pro -> Tab 2 -> Pro canvases immediately draw cleanly!
            page.click("#easy-mode-pro")
            page.click("#tab-btn-triggers")
            page.wait_for_timeout(200)
            pro_draws: dict[str, int] = page.evaluate("() => window.__canvasDraws || {}")
            assert pro_draws.get("curve-canvas", 0) > 0, pro_draws
            assert pro_draws.get("painter-canvas", 0) > 0, pro_draws

            assert not page.evaluate("() => window.__w5b_csp || []")
            assert not errors, f"Simple/Pro gating errors: {errors}"
            ctx.close()
        finally:
            browser.close()
