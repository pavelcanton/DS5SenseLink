# DualSense Bridge v0.6.4 — "Crystal-Clean" Wave 4 / 5 / 6 Execution Plan

**Date:** 2026-12-02  
**Authoritative Spec:** `docs/superpowers/specs/2026-12-02-v064-crystal-clean-design.md`  
**Baseline:** `main @ c6ddf7e` (`v0.6.3`) -> Target **`v0.6.4`**

---

## 0. Execution Topology (Zero-Conflict Two-Sub-Wave Pipeline)

```mermaid
flowchart TD
    M0["main @ c6ddf7e (v0.6.3)"] --> W4A1["w4a-proto-audio-doctor"]
    M0 --> W4A2["w4a-core-hid-tray"]
    M0 --> W4A3["w4a-mods-scanner-catalog"]
    W4A1 --> C4A["Dual Judge Court 4A (2/2 APPROVE)"]
    W4A2 --> C4A
    W4A3 --> C4A
    C4A --> M1["git merge --no-ff -> main (Wave 4A landed)"]
    M1 --> W4B1["w4b-web-backend"]
    M1 --> W4B2["w4b-ui-css-html-overlay"]
    M1 --> W4B3["w4b-ui-js-ux-flows"]
    W4B1 --> C4B["Dual Judge Court 4B (Integration Check + 2/2 APPROVE)"]
    W4B2 --> C4B
    W4B3 --> C4B
    C4B --> M2["git merge --no-ff -> main (v0.6.4 Feature Complete)"]
    M2 --> W5["Wave 5: 4 BRAND-NEW Blind Re-Auditors + Mutation + 10m CDP Soak + UDP + Tray"]
    W5 --> W6["Wave 6: 2 BRAND-NEW Supreme Judges (2/2 APPROVE) + Final EXE + 8/8 Gates"]
```

**Global Builder Rules (Wave 4A & Wave 4B):**
1. **Strict Ownership:** Every builder works in its own `workspace:"share"` worktree and may ONLY edit/create files listed under its `Exclusive Files` block (ZERO overlap inside Wave 4A AND ZERO overlap inside Wave 4B).
2. **Facade-First Discipline:** For all 3 monolith splits (`wasapi_com.py`, `installer.py`, `game_scanner.py`) and import-cycle breaks, commit backward-compatible facade extractions BEFORE functional bug fixes so every commit stays green.
3. **Hard Invariants:** `0` `assert` in `src/`, `0` `type: ignore` in `web/`, `0` `OpenProcess`/`SendInput`/`BluetoothRemoveDevice` in `src/`, `0` functions `>= 50L`, `0` files `> 1,000L`, `0` runtime/deferred import cycles, `0` `#64748b` in `visual_fx.js`/`trigger_canvas.js`, `0` subdirs in `web/static/`, `0` `.style.*`/`innerHTML`.
4. **Worktree Hygiene:** NEVER kill a builder worktree until its branch is confirmed merged into `main` via `git merge --no-ff`. NEVER run `git push` unless explicitly instructed by the user.

---

## 1. Wave 4A — Core, Protocol, Audio, Doctor, HID, Tray, Mods, Scanner & Catalog (`3` Disjoint Builders)

*Branches directly from `main @ c6ddf7e`. Version stays `0.6.3` and `web/static/` stays untouched (`19` flat files) throughout Wave 4A so existing static/version tests stay green!*

### Builder 1 — `w4a-proto-audio-doctor`
- **Scope:** `CJ-08`, `CJ-18`, `CJ-24` (`audio` cycle + `wasapi_com.py` split + `doctor` cycle), `CJ-35`, `CJ-40` (capture side), `CJ-41`, `CJ-42`, `W2-BUG-01..03`, `T1-HW-01` (protocol parsers & dongle doctor checks), `T1-HW-02`, `T1-HW-03` (decoder), `T1-HW-04` (`plug_byte` parse), `T1-HW-06` (mic probe & doctor check), `T1-WIN-05` (`report_export.py` & `actions.py`), `T1-UX-04` (RU copy in `audio/` & `doctor/`).
- **Exclusive Files (`21` files):**
  - `src/dualsense_bridge/protocol/constants.py`
  - `src/dualsense_bridge/protocol/reports.py`
  - `src/dualsense_bridge/audio/__init__.py`
  - `src/dualsense_bridge/audio/_win32_timer.py` `[NEW]`
  - `src/dualsense_bridge/audio/_com_primitives.py` `[NEW]`
  - `src/dualsense_bridge/audio/_wasapi_capture.py` `[NEW]`
  - `src/dualsense_bridge/audio/wasapi_com.py` (facade ~450L)
  - `src/dualsense_bridge/audio/wasapi_ctypes.py`
  - `src/dualsense_bridge/audio/process_loopback.py`
  - `src/dualsense_bridge/audio/live_stream.py` (`< 791L`)
  - `src/dualsense_bridge/audio/endpoint_volume.py`
  - `src/dualsense_bridge/audio/playback.py`
  - `src/dualsense_bridge/audio/channel_test.py`
  - `src/dualsense_bridge/doctor/__init__.py`
  - `src/dualsense_bridge/doctor/models.py` `[NEW]`
  - `src/dualsense_bridge/doctor/checks.py`
  - `src/dualsense_bridge/doctor/conflicts.py` (DAG rule: NEVER import `dualsense_bridge.core`!)
  - `src/dualsense_bridge/doctor/report_export.py` `[NEW]`
  - `src/dualsense_bridge/doctor/actions.py` `[NEW]`
  - `tests/test_protocol.py` (update L666 `AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS == 0x08` + add `common[39]=0x01`, `MuteControl`, `plug_byte`, `common[54]`, `DS5Dongle` parsers, `decode_board_revision`)
  - `tests/test_v064_audio_doctor.py` `[NEW]`
- **Builder 1 Done Gate:** `pytest -q tests/test_protocol.py tests/test_audio.py tests/test_torture_audio.py tests/test_r2_audio_dsp.py tests/test_core_and_doctor.py tests/test_w3_ops_and_doctor.py tests/test_v064_audio_doctor.py`, `ruff`, `mypy --strict`, 0 import cycles in `audio`/`doctor`, `wasapi_com.py < 600L`.

### Builder 2 — `w4a-core-hid-tray`
- **Scope:** `CJ-02` (`set_explicit_mock`), `CJ-06` (`poll_secondary_inputs` + 4-slot DSU `0..3`), `CJ-09` (single F7 arbiter), `CJ-10` (manual haptics override incl. chord & Tray), `CJ-11` (BT->USB MAC match + `require_mode="usb"`), `CJ-12` (`not explicit_mock` watchers), `CJ-17` (Tray `auto_eco_enabled`), `CJ-24` (`core` 5-mod SCC + `_open_locked < 40L` + public `audio._win32_timer`), `CJ-30` (Toolhelp32-only zero `OpenProcess`), `CJ-36` (`asyncio.to_thread` probe), `CJ-37` (`_DISCONNECT_ERRORS` `{21,22,1117}` + `121` threshold `>=5`), `CJ-38` (`HealthBench` `insufficient_data` when `<50` intervals), `CJ-39` (`run_feel_test` no silent swallow + 160ms HID rumble fallback), `CJ-40` (per-PID deny cache + clear `auto_follow_active`), `CJ-49` (HiDPI tray icon + RU menu + `TPM_BOTTOMALIGN`), `CJ-50` (proactive named mutex before HID/UDP incl. `--tray`), `CJ-54` (scrub `C:\Users\Will` in `test_r2_proto_transport.py` & `test_win32_hid.py`), `CJ-55` (remove dead `_query_device_metadata`), `CJ-59` (official-only `_trigger_rules.py:70`), `W2-BUG-03/04/07/09`, `T1-HW-01` (`HidP_GetValueCaps` `0xF8` zero-transfer gate + 1Hz `0xF9` poll), `T1-HW-03..06`, `T1-WIN-01..06`, `T1-LIB-01/03/04` (`EasyPrefsStore`, `ProfileStore` lifecycle, Toolhelp32 running-candidates helper), `T1-UX-02` (Feel Playground 6s TTL + `_pending_r2` restore).
- **Exclusive Files (`40` files):**
  - `src/dualsense_bridge/transport/base.py`
  - `src/dualsense_bridge/transport/_win32_api.py`
  - `src/dualsense_bridge/transport/_win32_session.py`
  - `src/dualsense_bridge/transport/win32_hid.py` (`_open_locked < 40L`)
  - `src/dualsense_bridge/telemetry/dsu_server.py`
  - `src/dualsense_bridge/telemetry/receivers.py`
  - `src/dualsense_bridge/core/__init__.py` (PEP 562 lazy `__getattr__`)
  - `src/dualsense_bridge/core/engine.py` (`<= 679L`)
  - `src/dualsense_bridge/core/audio_trigger.py`
  - `src/dualsense_bridge/core/power_guardian.py` (`<= 480L`)
  - `src/dualsense_bridge/core/hardware_deck.py` (`< 450L`)
  - `src/dualsense_bridge/core/health_bench.py`
  - `src/dualsense_bridge/core/game_detector.py` (ZERO `OpenProcess`!)
  - `src/dualsense_bridge/core/multi_pad.py`
  - `src/dualsense_bridge/core/profiles.py`
  - `src/dualsense_bridge/core/recipes.py`
  - `src/dualsense_bridge/core/win32_tray.py`
  - `src/dualsense_bridge/core/_runtime/_auto_chains.py`
  - `src/dualsense_bridge/core/_runtime/_process_follow.py`
  - `src/dualsense_bridge/core/_runtime/_hid_async.py` (`< 620L`)
  - `src/dualsense_bridge/core/_runtime/_engine_audio.py`
  - `src/dualsense_bridge/core/_runtime/_easy_preset.py`
  - `src/dualsense_bridge/core/_runtime/_easy_prefs.py` `[NEW]`
  - `src/dualsense_bridge/core/_runtime/_fw2_runtime.py` (`<= 419L`)
  - `src/dualsense_bridge/core/_runtime/_fw3_runtime.py` (`<= 419L`)
  - `src/dualsense_bridge/core/_runtime/_trigger_rules.py`
  - `src/dualsense_bridge/core/_runtime/_yield_policy.py`
  - `src/dualsense_bridge/core/_runtime/_snapshot.py` (`<= 419L`)
  - `src/dualsense_bridge/core/_runtime/_tray_icon.py` `[NEW]`
  - `src/dualsense_bridge/core/_runtime/_power_events.py` `[NEW]`
  - `src/dualsense_bridge/core/_runtime/_win32_clipboard.py` `[NEW]`
  - `src/dualsense_bridge/_cli_runtime.py`
  - `src/dualsense_bridge/cli.py` (`<= 699L`)
  - `src/dualsense_bridge/web/client.py` (stdlib `ctl` CLI client only; zero aiohttp overlap!)
  - `tests/test_r2_proto_transport.py` (L1323 `C:\Users\Will` -> `C:\Users\Alice`)
  - `tests/test_win32_hid.py` (L3110 `C:\Users\Will` -> `C:\Users\Alice`)
  - `tests/test_v064_runtime_regressions.py` `[NEW]`
  - `tests/test_v064_synthetic_hid.py` `[NEW]`
  - `tests/test_v064_win32_tray.py` `[NEW]`
  - `tests/test_v064_concurrency_chaos.py` `[NEW]`
- **Builder 2 Done Gate:** `pytest -q tests/test_v064_runtime_regressions.py tests/test_v064_synthetic_hid.py tests/test_v064_win32_tray.py tests/test_v064_concurrency_chaos.py tests/test_win32_hid.py tests/test_r2_core_engine.py tests/test_r2_telemetry_dsu.py tests/test_fw2_*.py tests/test_fw3_*.py`, `ruff`, `mypy --strict`, all LOC caps green, `0` `OpenProcess` in `src/`.

### Builder 3 — `w4a-mods-scanner-catalog`
- **Scope:** `CJ-03` (`InstalledModRecord.game_id` + leaf label support), `CJ-13` (per-item user JSON isolation + `.corrupt.bak`), `CJ-14` (UE depth-4/5 scan + subpath probe + tail-stripping root), `CJ-15` (`persisted`/`discarded_by_reset`), `CJ-16` (preserve offline drives in both `add_` & `remove_user_scan_dir`), `CJ-19` (`mods_catalog.json` RDR2/GTA5 `requires` cleanup), `CJ-21` (monotonic `catalog_revision` anti-downgrade + `_DEPRECATED_SYNCED_MOD_IDS` scrub + dangling-ref drop), `CJ-24` (`mods/installer.py` & `core/game_scanner.py` facade splits + 5 functions `< 40L` incl. `_run_packet_instructions`), `CJ-31` (`AppData\LocalLow` in `_scan_policy.py` while keeping `Program Files` fail-closed), `CJ-32` (download-first `atomic_update_mod` + `.update_tx_*` recovery), `CJ-34` (`check_catalog_updates.py` monorepo `/releases?per_page=30` + SHA-256 pins + SHVDN `1.0.3258+` note), `CJ-48` (`SpooledTemporaryFile` 16 MiB), `CJ-54` (`test_easy_api.py:1109` scrub), `CJ-55` (remove dead `_choose_nexus_file`), `W2-BUG-08` (separate `missing_files_count` vs `backup_intact`), `W2-BUG-11` (`83 -> 87` games: `ets2`, `ats`, `dirt_rally_2`, `ea_wrc`), `T1-LIB-04` (Steam `.exe` fallback), `T1-LIB-05` (`build_install_plan`, `preview_install_overlap`, `rollback_game_mods`, `story_only` flags).
- **Exclusive Files (`21` files):**
  - `src/dualsense_bridge/core/_scan_policy.py` `[NEW]`
  - `src/dualsense_bridge/core/_launcher_scanners.py` `[NEW]`
  - `src/dualsense_bridge/core/game_scanner.py` (facade ~300L)
  - `src/dualsense_bridge/core/catalog_sync.py` (`<= 800L`)
  - `src/dualsense_bridge/mods/_installer_archive.py` `[NEW]`
  - `src/dualsense_bridge/mods/_installer_health.py` `[NEW]`
  - `src/dualsense_bridge/mods/_installer_update_tx.py` `[NEW]`
  - `src/dualsense_bridge/mods/installer.py` (facade ~450L)
  - `src/dualsense_bridge/mods/catalog.py`
  - `src/dualsense_bridge/mods/downloader.py`
  - `src/dualsense_bridge/mods/_dsx_codec.py` (`_run_packet_instructions < 40L`)
  - `src/dualsense_bridge/data/games_catalog.json`
  - `src/dualsense_bridge/data/mods_catalog.json`
  - `scripts/check_catalog_updates.py`
  - `tests/test_easy_api.py` (L1109 `C:\Users\Will` -> `C:\Users\Alice`)
  - `tests/test_v062_backend.py` (L244/252 `CJ-19` requires update; keep `0.6.3` until Wave 4B!)
  - `tests/test_v062_frontend.py` (L731-785 switch dep-chip E2E from `lemonui` -> `ultimate_asi_loader`; keep L186/201 until Wave 4B!)
  - `tests/test_w5_features.py` (L1512 `len(core_py)` `17 -> 19`; keep `static_entries == 19` until Wave 4B!)
  - `tests/test_v063_adversarial.py` (L110 `len(core_py)` `17 -> 19`; keep `0.6.3` & `static_entries == 19` until Wave 4B!)
  - `tests/test_v064_mods_scanner.py` `[NEW]`
  - `tests/test_v064_hypothesis_stateful.py` `[NEW]`
- **Builder 3 Done Gate:** `pytest -q tests/test_v064_mods_scanner.py tests/test_v064_hypothesis_stateful.py tests/test_mods_and_scanner.py tests/test_catalog_sync.py tests/test_pnp_games_mods.py tests/test_v062_backend.py tests/test_w2_mods.py tests/test_dsx_udp.py`, `validate_all_bundled_catalogs()`, `ruff`, `mypy --strict`, `installer.py < 600L`, `game_scanner.py < 450L`.

### Dual Judge Court 4A (`2/2 APPROVE`) -> `git merge --no-ff` into `main`
- **Judges:** `v064-judge-4a-1` (Security, Anti-Cheat, Zero-Flash, Zero-PII, Catalog/Installer Integrity) & `v064-judge-4a-2` (Concurrency, Protocol Wire Bytes, HID/Audio/Tray Runtime, `deslop-please` Cycles/LOC/AST).
- **Mandatory Court 4A Integration Gate:** Test temporary integration merge of all 3 Wave-4A branches -> verify **0 merge conflicts**, full `pytest -q` (`0 failed, 0 skipped`), `ruff`, `mypy --strict`, `0` import cycles across `audio`/`doctor`/`core`, `0` Python files `> 1,000L`, `0` functions `>= 50L`, `0` `OpenProcess` in `src/`.
- **Land:** Upon `2/2 APPROVE`, merge `w4a-proto-audio-doctor` -> `w4a-core-hid-tray` -> `w4a-mods-scanner-catalog` via `git merge --no-ff` into `main`, confirm clean `pytest`, then kill Wave 4A worktrees.

---

## 2. Wave 4B — Web Backend, Semgrep/CI, UI CSS/HTML/Overlay & UI JS/UX/Widgets (`3` Disjoint Builders)

*Branches directly from **merged Wave 4A `main`**! Bumps version `0.6.3 -> 0.6.4`, breaks the final `web` 5-mod SCC, adds `.semgrep/dualsense_invariants.yml` + `requirements.lock`, and expands flat `web/static/` cleanly from `19 -> 24` flat files (`0` subdirs).*

### Builder 4 — `w4b-web-backend`
- **Scope:** `CJ-02` (`POST /api/mock/mode`), `CJ-03`/`CJ-04` (Ruling 4.1 Zero-PII `install_label`/`target_label` + `game_id` on `POST /api/mods/install` + persist yield on `/api/connection/policy`), `CJ-08` (`mode="include_tree"|"exclude_tree"`), `CJ-10` (manual haptics override via REST), `CJ-12` (`not engine.is_explicit_mock` conflicts), `CJ-15`/`CJ-21` (`persisted`, `discarded_by_reset`, `skipped_stale`), `CJ-23` (`0.6.4` in `__init__.py`, `pyproject.toml`, `bug_report.md`), `CJ-24` (`web` 5-mod SCC break: register `routes_easy` in `server.py`, remove duplicate yield seed), `CJ-29` (`error_code` field), `CJ-33` (SemVer/monorepo `is_update_available`), `CJ-53` (`requirements.lock` + `pip-audit` CI), `CJ-54` (`.semgrep/dualsense_invariants.yml` + `ci.yml` + `tests/test_security_invariants.py`), `CJ-60` (dup-key JSON guard), `W2-BUG-04/06`, `T1-WIN-01/04/05`, `T1-LIB-01..05`, `T1-UX-02/03` (all Section 4.2 REST routes).
- **Exclusive Files (`22` files):**
  - `src/dualsense_bridge/__init__.py` (`0.6.4`)
  - `src/dualsense_bridge/web/__init__.py`
  - `src/dualsense_bridge/web/http_utils.py` (`< 800L`)
  - `src/dualsense_bridge/web/server.py` (`<= 719L`)
  - `src/dualsense_bridge/web/_easy_models.py` (`< 480L`)
  - `src/dualsense_bridge/web/routes_easy.py` (`< 800L`)
  - `src/dualsense_bridge/web/routes_mods.py` (`< 800L`)
  - `src/dualsense_bridge/web/routes_live.py` (`< 800L`)
  - `src/dualsense_bridge/web/routes_catalog.py` (`< 800L`)
  - `src/dualsense_bridge/web/routes_fw2.py` (`< 800L`)
  - `src/dualsense_bridge/web/routes_fw3.py` (`<= 479L`)
  - `src/dualsense_bridge/web/routes_features.py` (`< 800L`)
  - `pyproject.toml` (`0.6.4`)
  - `requirements.lock` `[NEW]`
  - `.semgrep/dualsense_invariants.yml` `[NEW]`
  - `.github/workflows/ci.yml`
  - `.github/ISSUE_TEMPLATE/bug_report.md` (`v0.6.4`)
  - `tests/test_v062_backend.py` (L80/82/86 `0.6.3 -> 0.6.4`)
  - `tests/test_w3_ops_and_doctor.py` (L1628 `v0.6.3 -> v0.6.4`)
  - `tests/test_v063_adversarial.py` (L99-112 `0.6.4`, check `"v0.6.4" in html` not brittle line 19, `len(static_entries) == 24`)
  - `tests/test_security_invariants.py` `[NEW]`
  - `tests/test_v064_web_api.py` `[NEW]`
- **Builder 4 Done Gate:** `pytest -q tests/test_v064_web_api.py tests/test_security_invariants.py tests/test_w3_web_api.py tests/test_easy_api.py tests/test_v063_web_security.py tests/test_v062_backend.py tests/test_w3_ops_and_doctor.py`, `ruff`, `mypy --strict`, `0` import cycles across entire `src/`, `0` `type: ignore` in `web/`. *(Note: `test_v063_adversarial.py:104,112` cross-slice HTML/static count validated at Court 4B integration merge.)*

### Builder 5 — `w4b-ui-css-html-overlay`
- **Scope:** `CJ-01`, `CJ-02` (`/overlay`), `CJ-05`, `CJ-07`, `CJ-20` (`#conn-yield-list`), `CJ-23` (`index.html` `v0.6.4` + dynamic counts), `CJ-25..28`, `CJ-44..46`, `CJ-55..56`, `U1-01..03`, `U1-04` (Light `.svg-wrap`), `U1-06` (`/overlay`), `U1-07..10`, `U1-12` (`<dialog id="dsb-confirm-dialog">` + CSS), `U1-13` (PS5 Arctic White Light CSS vars), `U1-16` (Tab 1/6/9 DOM hooks & compact `#ds-svg` `<defs>`), `T1-UX-01` (`/overlay` v2).
- **Exclusive Files (`15` files — ALL flat in `web/static/`, ZERO subdirs!):**
  - `src/dualsense_bridge/web/static/index.html` (`< 795L`; compact `#ds-svg` `<defs>` keeping all 11 `#svg-*` IDs & all 9 `#tab-*` IDs + Section 4.4 frozen IDs & script tags)
  - `src/dualsense_bridge/web/static/styles.css` (`< 800L`; keep `color-scheme: dark;`, `prefers-reduced-motion` w/ `animation-iteration-count: 1`, ZERO `overflow: hidden` on `.add-drawer`)
  - `src/dualsense_bridge/web/static/theme_polish.css` (`< 680L`; keep all 21 tokenized `data-fill="0".."20"`, `.param-inactive` opacity `>= 0.85`)
  - `src/dualsense_bridge/web/static/easy_theme.css` (`< 800L`; Light `:checked`, Light `::file-selector-button`, `<select>` chevron, split vendor sliders, Light RPM LEDs, Arctic White vars, `@container` Feel Grid, `align-items: start`, delete dead `#pill-connection` & `#pro-standby-demo-btn`)
  - `src/dualsense_bridge/web/static/ui_polish.css` `[NEW]` (`< 800L`, target ~240L: tokens, 4-tier CTAs, `prefers-contrast: more`, `<dialog>`, dirty pills, `.empty-state`, QHD scaling, Feel Playground & scope CSS)
  - `src/dualsense_bridge/web/static/theme_boot.js` `[NEW]` (~25L, strict-CSP zero-FOUC boot)
  - `src/dualsense_bridge/web/static/overlay.html` (`< 800L`)
  - `src/dualsense_bridge/web/static/overlay.css` (`< 800L`; Baseline-safe OBS CEF 103+, keep `color-scheme: dark;`)
  - `src/dualsense_bridge/web/static/overlay.js` (`< 799L`; `drawCursor` guard, `#ov-ws-dot` sync, `?layout/theme/blur/opacity/scale/hide_offline/lang`, cached `matchMedia`, `document.hidden` pause)
  - `tests/test_w3_ui_static.py`
  - `tests/test_easy_mode_ui.py` (remove L519 `#pill-connection`, upgrade `_assert_light_pro_tabs_wcag`)
  - `tests/test_v062_frontend.py` (L186 `v0.6.4`, remove L201 `#pro-standby-demo-btn`)
  - `tests/test_v063_frontend.py` (L117 `24` flat files, L138 `16` JS files)
  - `tests/test_w5_features.py` (L1514 `len(static_entries) == 24`)
  - `tests/test_v064_css_wcag_static.py` `[NEW]`
- **Builder 5 Done Gate:** `node --check src/dualsense_bridge/web/static/theme_boot.js src/dualsense_bridge/web/static/overlay.js`, `pytest -q tests/test_v064_css_wcag_static.py tests/test_w3_ui_static.py`, `ruff`, `mypy --strict`, `0` comma-grouped vendor selectors, `index.html < 795L`, `theme_polish.css < 680L`.

### Builder 6 — `w4b-ui-js-ux-flows`
- **Scope:** `CJ-02..03`, `CJ-08`, `CJ-15`, `CJ-19` (`RDR2_PRESET_IDS`), `CJ-20`, `CJ-22`, `CJ-25`, `CJ-28..29`, `CJ-43`, `CJ-46..47`, `CJ-51..52`, `CJ-57..58`, `W2-BUG-04/05/07/08/10`, `U1-04..06`, `U1-08..09`, `U1-11..16`, `T1-HW-01..06` (UI), `T1-WIN-04/05` (UI), `T1-LIB-01..05` (UI), `T1-UX-01..04`.
- **Exclusive Files (`15` files — ALL flat in `web/static/`, ZERO subdirs!):**
  - `src/dualsense_bridge/web/static/ru_errors.js` `[NEW]` (~220L: RU `error_code` translator, `plRu`, localized copy catalog)
  - `src/dualsense_bridge/web/static/dualsense_svg.js` `[NEW]` (~240L: shared Simple/Pro SVG builder & live updater, 2-finger `#svg-touch-1`, grip ripples, trigger strip)
  - `src/dualsense_bridge/web/static/visual_widgets.js` `[NEW]` (~340L: `#vcm-scope-canvas`, `#a2t-scope-canvas`, Feel Tile `68×20` sparklines, annotated L2/R2 wall/stop gauges, `<dialog>` confirm w/ pointer-bounds fallback, OBS 1-Click URL Builder, `registerEscapeLayer`)
  - `src/dualsense_bridge/web/static/app.js` (`< 798L`, target ~710L)
  - `src/dualsense_bridge/web/static/visual_fx.js` (`< 800L`; **ZERO `#64748b`!**)
  - `src/dualsense_bridge/web/static/trigger_canvas.js` (`< 800L`; **ZERO `#64748b`!**)
  - `src/dualsense_bridge/web/static/health_lab.js` (`< 480L`)
  - `src/dualsense_bridge/web/static/panels.js` (`< 800L`, target ~730L)
  - `src/dualsense_bridge/web/static/catalog_ui.js` (`< 800L`)
  - `src/dualsense_bridge/web/static/features_ui.js` (`< 800L`)
  - `src/dualsense_bridge/web/static/power_deck_ui.js` (`< 480L`)
  - `src/dualsense_bridge/web/static/pro_lab_ui.js` (`< 560L`)
  - `src/dualsense_bridge/web/static/easy_games_ui.js` (`< 800L`)
  - `src/dualsense_bridge/web/static/easy_ui.js` (`< 796L`, target ~670L)
  - `tests/test_v064_playwright_deep.py` `[NEW]`
- **Builder 6 Done Gate:** `node --check` across all owned `*.js`, ZERO `.style.*`/`innerHTML`/`#64748b`, strict LOC caps verified (`app.js < 798L`, `easy_ui.js < 796L`, `pro_lab_ui.js < 560L`, `health_lab.js < 480L`, `power_deck_ui.js < 480L`), `ruff`, `mypy --strict` on `test_v064_playwright_deep.py`.

### Dual Judge Court 4B (`2/2 APPROVE`) -> `git merge --no-ff` into `main`
- **Judges:** `v064-judge-4b-1` (Web Security, Zero-PII, Strict CSP, Semgrep/Supply-Chain, REST Schema Compliance) & `v064-judge-4b-2` (Playwright Dark+Light+WHCM+DPI Visual Proof, CSSOM Vendor Check, `<dialog>`/`Escape` A11y, All LOC Caps & Static File Manifest `== 24`).
- **Mandatory Integration Merge Gate (Before Approval):** Create temporary integration merge of `w4b-web-backend` + `w4b-ui-css-html-overlay` + `w4b-ui-js-ux-flows` and run:
  1. Full `pytest -q --cov-branch --cov-fail-under=95` (`0 failed, 0 skipped`, including `test_w3_ui_static.py`, `test_easy_mode_ui.py`, `test_v062_frontend.py`, `test_v063_frontend.py`, `test_v063_adversarial.py`, `test_w5_features.py`, `test_security_invariants.py`, `test_v064_web_api.py`, `test_v064_css_wcag_static.py`, `test_v064_playwright_deep.py`)
  2. `ruff check src tests run.py scripts` (`0`) + `mypy --strict --explicit-package-bases src tests run.py scripts` (`0`)
  3. `node --check` (`16/16` flat `web/static/*.js`) + Semgrep `--config .semgrep/dualsense_invariants.yml` (`0`).
- **Land:** Upon `2/2 APPROVE`, merge all 3 Wave-4B branches into `main` via `git merge --no-ff`, verify full suite green on `main`, then kill Wave 4B worktrees.

---

## 3. Wave 5 — Blind Re-Audit, Mutation Testing, 10m CDP Soak, Wireshark UDP & Live Tray

*Runs against merged Wave 4A+4B `main` (`v0.6.4`) BEFORE final release packaging.*

### 3.1 Four BRAND-NEW Zero-Memory Blind Re-Auditors (Parallel, Read-Only)
Spawn **4 fresh workers with ZERO Wave 1–4 context** (no `fork`, no prior audit history; given ONLY the repo + built preview server) so confirmation bias is impossible:
1. **`w5-blind-sec-arch`:** Independent security & architecture audit — CSRF/Origin/CSWSH, Strict CSP, Zero-PII across ALL REST/WS/Doctor exports, Zero-`OpenProcess` & Opcode Firewall audit, ZIP Zip-Slip/symlink fuzzing, `.semgrep/dualsense_invariants.yml` + `pip-audit`, and `deslop-please` check (`0` import cycles, `0` files `>1,000L`, `0` functions `>=50L`).
2. **`w5-blind-runtime-hid`:** Independent HID/Audio/Core/Concurrency audit — synthetic USB 64B & BT 78B CRC-32, `DS5Dongle` zero-transfer `HidP_GetValueCaps` gate, `W2-BUG-01..04` audio/LPF/A2T gear gate, BT->USB MAC promotion, 4-slot secondary polling & DSU `0..3`, single F7 arbiter, manual haptics override, `EasyPrefsStore`, Sleep/Resume recovery, `_TIMER_LOCK` race.
3. **`w5-blind-ui-wcag`:** Independent visual/WCAG 2.2 AA/WHCM/DPI/Layout audit — live Playwright crawl across Dark, Light & `forcedColors: 'active'` at `1280×720 @ 1.5x`, `1366×768 @ 1.25x`, `1920×1080`, `2560×1440`, and `320px` (400% reflow); CSSOM vendor-selector check (`0` mixed `-webkit-/-moz-`); pixel contrast on `::file-selector-button`, checked checkboxes, `.rpm-led.lit-*`, Light canvases, `#health-stick-canvas` corner vector, Zero-FOUC reload, `/overlay` standby & params, `<dialog>` & `Escape` focus return.
4. **`w5-blind-ux-mods`:** Independent end-to-end Russian UX & Mod/Scanner audit — Simple<->Pro state parity, Zero-PII Pro Mod Hub (`0` `"undefined"`), UE depth-4 custom scan & offline-drive preservation, topological bundle install / overlap preview / `rollback-game`, `catalog_revision` anti-downgrade, Feel Playground (`r2 >= 16`), 1-Click OBS Builder, Doctor export & allowlisted actions, Russian copy (`ce-noslop`, `0` raw English validation leaks).

### 3.2 Mandatory Deep Verification Suites (Wave 5 Hard Acceptance Criteria)
| Gate | Harness / Command | Exact Pass Criteria |
|---|---|---|
| **Targeted Windows-Native AST Mutation Testing** | `scripts/run_targeted_mutations.py` (isolated temp `PYTHONPATH`, zero repo writes) + `HYPOTHESIS_PROFILE=nightly` (`2,000` examples) | Minimum mutant kill rates: `mods/installer.py >= 90%`, `core/catalog_sync.py >= 90%`, `audio/process_loopback.py >= 88%`, `core/_runtime/_auto_chains.py >= 88%`, `core/game_scanner.py >= 88%`, `transport/_win32_api.py >= 85%`. Every surviving non-equivalent mutant MUST be killed with a regression test before Wave 5 exits. |
| **10-Minute Headless Chromium CDP Heap Soak** | `scripts/soak_cdp_10m.py` at 60Hz WS telemetry across all 9 Pro tabs + Simple + 3 canvases + `/overlay` | 2m warm-up + 8m steady-state; 3 full `HeapProfiler.takeHeapSnapshot` dumps (`t=2m, 6m, 10m`, preceded by `2x collectGarbage` + 500ms settle): steady-state `JSHeapUsedSize` slope `< 0.05 MB/min`, `dom_nodes` delta `<= 5`, `js_listeners` delta `== 0`, `0` monotonically growing retainer chains in `S3 - S2 - S1`. |
| **Wireshark / Loopback UDP Wire Verification** | Live loopback capture (`tshark` / Python raw UDP oracle) on `127.0.0.1` | Verify: (1) DSX UDP (`:6969` & custom `--udp-port`, Types `0..11`, `0xFE` rejected by Opcode Firewall, non-loopback peer masked `<non-loopback>`); (2) 4-slot DSU Motion (`0x100001`/`0x100002`, Slots `0..3`, valid IEEE CRC-32, Zero-PII MACs `00:00:00:00:00:01..04`); (3) Racing Telemetry (`:20777` F1, `:20778` Codemasters, Forza, GT7, ACC). |
| **Live Windows Tray & Mutex Smoke** | `windows-mcp` live desktop verification on built EXE / `serve --tray` | HiDPI tray icon renders cleanly (no generic blank icon), `TPM_BOTTOMALIGN` menu unclipped, `Toggle Eco Mode` checkmark flips at 90% battery, `Живая аудио-хаптика` grayed in Standby, single-click opens UI, 2nd `serve --tray` hands off in `< 50ms` (`0` `WinError 10048`), `Выход` terminates with `0` zombie PIDs. |
| **Blind Re-Audit Exit Bar** | All 4 blind reports adjudicated | **0 P0**, **0 P1**, **0 security/CSP/Zero-PII regressions**. Any valid finding is fixed in a surgical Wave-5.5 commit and re-verified before Wave 6. |

---

## 4. Wave 6 — Supreme Dual Judge Court (`2/2 APPROVE`), Final EXE & 8/8 Release Gates

### 4.1 Two BRAND-NEW Supreme Judges (Zero Prior Wave-4/5 Memory)
Spawn **`v064-supreme-1`** (Security, Zero-PII, Zero-Flash, Zero-`OpenProcess`, Supply Chain, Semgrep, Catalog/Installer Integrity) and **`v064-supreme-2`** (Runtime, HID/Audio/Tray, UI/WCAG/WHCM/DPI, `deslop-please`, Mutation/Soak/Coverage Evidence) to audit the ENTIRE `c6ddf7e..HEAD` git diff + Wave 5 proof artifacts.
- **Hard Rule:** **UNANIMOUS `2/2 APPROVE`** required before final release sign-off!

### 4.2 Final Release Finisher & 8/8 Mandatory Release Gates
On `main` (NO `git push` unless explicitly requested by the user):
1. Build fresh GUI-tray `dist/DualSenseBridge.exe` (`v0.6.4`), verify PE `Subsystem == 2`, exact byte size & SHA-256, and run live Standby (`no-mock`) + `--mock` verification against real `%LOCALAPPDATA%`.
2. Refresh `README.md`, `README.en.md`, `docs/WIN11_MIGRATION_AND_SETUP.md` (`v0.6.4`, `87` games, `27` mods; preserve `docs/ARCHITECTURE_AND_ROADMAP.md` `Build 26300`) and regenerate verified Dark/Light Simple, Pro & `/overlay` proof screenshots (`docs/screenshots/*.png`).
3. **Pass ALL 8/8 Release Gates (Zero Exceptions):**
   - **Gate 1 — Built EXE & Packaging:** `dist/DualSenseBridge.exe` (`v0.6.4`, `Subsystem == 2`), `build_exe.py` smoke + live no-mock & mock smoke (`0` zombie PIDs).
   - **Gate 2 — Full Pytest & Branch Coverage:** `python -m pytest -q --cov-branch --cov-fail-under=95` (`0 failed, 0 skipped`).
   - **Gate 3 — Lint & Strict Types:** `ruff check src tests run.py scripts` (`0`) AND `mypy --strict --explicit-package-bases src tests run.py scripts` (`0`).
   - **Gate 4 — Flat Static JS & CSP:** `node --check` on ALL `16/16` flat `src/dualsense_bridge/web/static/*.js` (`0` subdirs, exact `24` flat files, all LOC caps green).
   - **Gate 5 — SAST & Supply Chain:** `semgrep --error --config p/security-audit --config p/secrets --config p/github-actions --config .semgrep/dualsense_invariants.yml src run.py scripts .github` (`0` findings) + `tests/test_security_invariants.py` (`0` findings) + `pip-audit` (`0` unpatched vulns) + `validate_all_bundled_catalogs()`.
   - **Gate 6 — `deslop-please` Architecture:** `0` import cycles (`audio`/`doctor`/`core`/`web`), `0` Python files `> 1,000L`, `0` functions `>= 50L`, `0` `assert` in `src/`, `0` `OpenProcess` in `src/`.
   - **Gate 7 — Wave-5 Deep Proofs:** Mutation kill-rate thresholds met (`>= 85–90%`), 10-min CDP heap soak `< 0.05 MB/min` (`0` listener delta), Wireshark/UDP & live Windows Tray smoke passed.
   - **Gate 8 — Live CLI & Clean Repo Hygiene:** `py run.py doctor --json` (`0` PII), `py run.py doctor --markdown` (`0` PII), `py run.py probe-hid` (`rc == 0`), clean `git status -s`, **NO `git push`**, and transparent Morning Report containing **Tier-2 Roadmap (14 items)** + **Hardware-Only `[UNCERTAIN]` Checklist (`HW-01..HW-09`)**!
