# DualSense Bridge v0.6.3 — Implementation & Verification Plan

**Date:** 2026-12-01  
**Spec:** `docs/superpowers/specs/2026-12-01-v063-full-audit-design.md`  
**Baseline:** `main @ a878162` (`v0.6.2`)

---

## Wave 2 — Three Disjoint Parallel `workspace:"share"` Builders (Zero File Overlap)

### Builder A — `v063-hw-runtime` (Hardware-Arrival Runtime, Audio/Loopback & Guards)
- **Exclusive Files:**
  - `src/dualsense_bridge/core/engine.py` (`<= 679L`, 0 net LOC)
  - `src/dualsense_bridge/core/_runtime/_hid_async.py` (`< 620L`)
  - `src/dualsense_bridge/core/_runtime/_auto_chains.py`
  - `src/dualsense_bridge/core/_runtime/_fw2_runtime.py` (`<= 419L`)
  - `src/dualsense_bridge/core/_runtime/_fw3_runtime.py` (`<= 419L`, 0 net LOC)
  - `src/dualsense_bridge/core/_runtime/_yield_policy.py`
  - `src/dualsense_bridge/core/_runtime/_easy_preset.py`
  - `src/dualsense_bridge/core/_runtime/_process_follow.py`
  - `src/dualsense_bridge/core/_runtime/_trigger_rules.py`
  - `src/dualsense_bridge/core/game_detector.py`
  - `src/dualsense_bridge/core/hardware_deck.py` (`< 450L`)
  - `src/dualsense_bridge/transport/_win32_enum.py`
  - `src/dualsense_bridge/_cli_runtime.py`
  - `src/dualsense_bridge/audio/wasapi_ctypes.py`
  - `src/dualsense_bridge/mods/dsx_udp.py` (`<= 520L`)
  - `tests/test_v06_adversarial.py` (line 627 `explicit_mock=True`)
  - `tests/test_v063_hw_runtime.py` (new regression suite)
- **Deliverables:** Spec items #1 (runtime/watcher part), #2, #3, #4 (`easy_prefs.json` helpers), #5, #6 (`_win32_enum.py`), #7 (`_trigger_rules`/`_easy_preset`/`_process_follow`), #10, #12 (backend), #15, #16, #17, #18, #19.

### Builder B — `v063-web-sec` (REST Security, Atomic Smart-Install, User Games & Dongle Catalog)
- **Exclusive Files:**
  - `src/dualsense_bridge/core/profiles.py`
  - `src/dualsense_bridge/core/catalog_sync.py` (`<= 800L`, 0 net LOC)
  - `src/dualsense_bridge/mods/_installer_paths.py`
  - `src/dualsense_bridge/mods/installer.py`
  - `src/dualsense_bridge/web/routes_mods.py` (`<= 800L`)
  - `src/dualsense_bridge/web/routes_easy.py` (`< 380L`)
  - `src/dualsense_bridge/web/_easy_models.py` (`< 480L`)
  - `src/dualsense_bridge/data/mods_catalog.json`
  - `tests/test_easy_api.py`
  - `tests/test_r2_core_platform.py`
  - `tests/test_v063_web_security.py` (new regression suite)
- **Deliverables:** Spec items #1 (`_resolve_status_conflicts` unfreeze), #4 (startup seed, uninstall clear, honest manual `.exe` notes), #6 (`mods_catalog.json` SHA-256 & `_easy_models.py` `ds5-bridge-v0.8.0.uf2` + `uf2_url`), #7 (`profiles.py`), #8, #9, #13 (backend), #20, #21.

### Builder C — `v063-ui-polish` (All Frontend Static Assets & Live Playwright Verification)
- **Exclusive Files:**
  - `src/dualsense_bridge/web/static/overlay.js`
  - `src/dualsense_bridge/web/static/easy_ui.js` (`< 800L`)
  - `src/dualsense_bridge/web/static/easy_games_ui.js` (`< 800L`)
  - `src/dualsense_bridge/web/static/pro_lab_ui.js` (`< 560L`)
  - `src/dualsense_bridge/web/static/health_lab.js` (`< 480L`)
  - `src/dualsense_bridge/web/static/app.js` (`< 798L`)
  - `src/dualsense_bridge/web/static/features_ui.js` (`< 800L`)
  - `src/dualsense_bridge/web/static/styles.css` (`< 800L`)
  - `tests/test_v063_frontend.py` (new Playwright & static regression suite)
- **Deliverables:** Spec items #6 (UI), #11, #12 (UI), #13 (UI `Удалить`), #14, #22, #23, #24.

---

## Wave 2.5 — Dual Independent Judge Court (`2/2 APPROVE`) + `git merge --no-ff`
- Merge all 3 branches onto an integration check / audit their combined commits via `v063-judge-1` (Security, Invariants, Live PoCs, Semgrep) and `v063-judge-2` (Runtime, Playwright Live UI, `deslop-please`, LOC/AST caps, Coverage).
- Fix any `[CHANGES_REQUESTED]` items cleanly in the responsible builder worktrees until `2/2 APPROVE`.
- Merge approved branches into local `main` via `git merge --no-ff` and kill builder worktrees ONLY after confirmed merge.

---

## Wave 3 — Hardcore QA Wave + Supreme Dual Judge Court (`2/2 APPROVE`)
- Dedicated `v063-hardcore-qa` worker (in `workspace:"share"`):
  - Bump version `0.6.2` -> `0.6.3` in `__init__.py`, `pyproject.toml`, `index.html:20`, `test_v062_frontend.py:186`, `.github/ISSUE_TEMPLATE/bug_report.md`.
  - Add Hypothesis fuzzing, concurrent hot-plug + yield + preset race tests, and full cross-track integration E2E tests in `tests/test_v063_adversarial.py`.
- **Supreme Dual Judge Court (`v063-supreme-1` + `v063-supreme-2`)** audits the ENTIRE `a878162..HEAD` git diff -> require `2/2 APPROVE` before merging into `main`!

---

## Wave 4 — Final Release Wave (GUI-Tray EXE + Full-Button PNG Proofs + 7/7 Gates)
- `v063-release-finisher` on `main`:
  1. Build fresh GUI-tray `dist/DualSenseBridge.exe` (`v0.6.3`, verify PE `Subsystem == 2`, exact bytes & SHA-256).
  2. Run **post-fix live headless Edge full-button verification** against the NEW `v0.6.3` `dist/DualSenseBridge.exe` BOTH **without `--mock` (no gamepad/DS5Dongle)** AND **with `--mock` (all 9 Pro tabs + Simple + `/overlay` + Dark/Light)**, capturing & programmatically validating fresh PNG proof screenshots (refreshing `docs/screenshots/easy_mode_dark.png`, `docs/screenshots/easy_mode_light.png`, `docs/screenshots/pro_overview_dark.png`, `docs/screenshots/overlay_hud.png` + full proof gallery in brain folder!).
  3. Update `README.md`, `README.en.md`, `docs/WIN11_MIGRATION_AND_SETUP.md` (`v0.6.3`), preserving `docs/ARCHITECTURE_AND_ROADMAP.md` `Build 26300`.
  4. Pass **ALL 7 Release Gates**:
     - Gate 1: Built `dist/DualSenseBridge.exe` (`Subsystem == 2`) + `build_exe.py` smoke + live no-mock & mock smoke against real `%LOCALAPPDATA%`
     - Gate 2: Full `pytest` (`0 failed, 0 skipped`) + `--cov-branch --cov-fail-under=95`
     - Gate 3: `ruff check src tests run.py scripts` (`0`)
     - Gate 4: `mypy --strict --explicit-package-bases src tests run.py scripts` (`0`)
     - Gate 5: `node --check` (`12/12`)
     - Gate 6: `uvx semgrep` (`0` findings)
     - Gate 7: Live `run.py doctor --json` (0 PII) + `run.py probe-hid` (rc=0) + clean `git status` + NO `git push`!
