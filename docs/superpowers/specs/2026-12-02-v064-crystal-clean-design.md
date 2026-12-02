# DualSense Bridge v0.6.4 — "Crystal-Clean" Master Audit & Feature Design Spec

**Date:** 2026-12-02  
**Target Version:** `0.6.4` (bumping from `0.6.3` @ `main c6ddf7e`)  
**Adjudication Authority:**  
- **Court 3A** (`court3a_judge1.md` + `court3a_judge2.md`): 4 Wave-1 auditors (`w1_a1..w1_a4`), Trail of Bits `fp-check` 6-gate rubric, live upstream GitHub/Microsoft/Sony verification -> **0 P0, 22 P1 (`CJ-01..22`), 32 P2 (`CJ-23..54`), 6 Info (`CJ-55..60`)**, **8 Rejected (`FP-01..08`)**, **19/19 `[UNCERTAIN]` adjudicated**.
- **Court 3B** (`court3b_judge1.md` + `court3b_judge2.md`): 12 Wave-2 scouts (`w2_ui_1..4`, `w2_ux_1..4`, `w2_feat_1..4`), live `awalol/DS5Dongle` upstream verification -> **11 Newly Promoted Bugs (`W2-BUG-01..11`)**, **16 Tier-1 UI Packages (`U1-01..16`)**, **21 Tier-1 UX/Feature Packages (`T1-HW/WIN/LIB/UX`)**, **62/62 Wave-2 `[UNCERTAIN]` adjudicated**, **17 Hard-Rejected Proposals (`UR-01..05`, `R-01..12`)**.

---

## 1. Release Target & Non-Negotiable Invariants

### 1.1 Version & Copy Synchronization Targets (`0.6.4`)
Update version cleanly to `0.6.4` across all 4 canonical version anchors (plus dynamic runtime hydration in Web UI):
1. `src/dualsense_bridge/__init__.py` -> `__version__ = "0.6.4"`
2. `pyproject.toml` -> `version = "0.6.4"`
3. `src/dualsense_bridge/web/static/index.html` -> compact `<span id="app-version-chip">v0.6.4</span>` (hydrated from `/api/status`; remove stale `57+ Игр` marketing text and dead `v0.6.3` GitHub tag 404 link -> link `/releases/latest` and render dynamic catalog counts: **`87` games**, **`27` mods**).
4. `.github/ISSUE_TEMPLATE/bug_report.md` -> `v0.6.4` (and keep Zero-PII redaction guidance intact).

### 1.2 Hard Security, Privacy, Hardware & Anti-Cheat Invariants
| Invariant | Mandatory Enforcement |
|---|---|
| **Zero-Driver & Zero-Hook** | ZERO kernel/virtual drivers (`ViGEmBus`, `HidHide`, VAC), ZERO `WH_KEYBOARD_LL`, ZERO `SendInput`, ZERO `BluetoothRemoveDevice`, TCP port `3240` strictly untouched/blocked. |
| **Zero-`OpenProcess` Anti-Cheat** | ZERO `OpenProcess` / `QueryFullProcessImageNameW` calls anywhere in `src/dualsense_bridge/` (`CJ-30` Ruling 4.3); `WindowsProcessProbe` MUST use pure `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` offloaded via coalesced `asyncio.to_thread` (`CJ-36`). |
| **Zero-Flash Hardware Safety** | ZERO HID Feature write opcodes (`0xF6`, `0xFA`, `0xFB`, Edge `0x70-0x7B`, NVM calibration, auto-flashing `.uf2`). `DS5Dongle` `0xF7`/`0xF8`/`0xF9` reads MUST be gated behind `HidP_GetValueCaps(HidP_Feature)` on existing `preparsed_data` so genuine Sony DualSense controllers receive **0** `0xF8` USB transfers. |
| **Opcode Firewall & Gear Safety** | Strict HID output report allowlist (`0x02` USB / `0x31` BT / `0x32` BT audio haptics), Trigger Opcode Firewall (`allow_unofficial=False` in Easy/Auto/A2T/Playground), `yield_active` supremacy, and `r2 >= 16` / `l2 >= 16` mid-pull release gate (`W2-BUG-04`). |
| **Loopback, CSRF & Strict CSP** | `127.0.0.1` loopback bind, Origin/Host + CSRF checks, `X-Frame-Options: DENY`, `frame-ancestors 'none'` (NO `<iframe>`), `script-src 'self'`, `style-src 'self'`. ZERO `<style>`, `style=`, `.style.*`, `.style[...]`, `cssText`, `setAttribute("style", ...)`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, CSS `url(...)`, `@import`, or external CDNs. |
| **Zero-PII Redaction** | ZERO raw local host paths (`C:\Users\<name>\...`, `install_dir`, `target_dir`, `staged_path`, `backup_dir`), OS usernames, raw MACs, serials, or API keys in REST JSON, WS snapshots, Doctor exports, logs, or tests (`CJ-03` Ruling 4.1, `CJ-54` Ruling 4.4). Use opaque `game_id` + leaf folder basename `install_label`/`target_label` only. |
| **Zero-Exec & Supply-Chain** | HTTPS allowlist (`github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `raw.githubusercontent.com`, `nexusmods.com`), manual per-hop redirect checks, bounded streaming ZIP extraction (`SpooledTemporaryFile`), NEVER auto-exec `.exe` or `os.startfile("steam://...")`, hash-pinned `requirements.lock` + `pip-audit` (`CJ-53`). |

### 1.3 Static Asset, DOM Contract & LOC Budget Guardrails
- **Flat `web/static/` (`0` Subdirectories):** Exact **`24` flat files** (`2` HTML, `5` CSS incl. `ui_polish.css`, `1` SVG, `16` JS incl. `theme_boot.js`, `dualsense_svg.js`, `visual_widgets.js`, `ru_errors.js`), all passing `node --check`. Required by `dualsense_bridge.spec:91-95` and `.github/workflows/ci.yml:69`.
- **Strict Static File Line Caps:**
  - `index.html < 795L`, `app.js < 798L`, `easy_ui.js < 796L`, `overlay.js < 799L`
  - `theme_polish.css < 680L`, `pro_lab_ui.js < 560L`, `health_lab.js < 480L`, `power_deck_ui.js < 480L`
  - Every other `.html`, `.css`, `.js` file `< 800L`.
- **Strict Python LOC & Layout Caps (Verified in `tests/`):**
  - `src/dualsense_bridge/core/*.py == 19` (`17` existing + `_scan_policy.py`, `_launcher_scanners.py`; `EasyPrefsStore` placed in `core/_runtime/_easy_prefs.py`).
  - `cli.py <= 699L`, `core/engine.py <= 679L`, `core/power_guardian.py <= 480L`, `core/hardware_deck.py < 450L`, `core/catalog_sync.py <= 800L`, `core/_runtime/_hid_async.py < 620L`, `core/_runtime/{_snapshot,_fw2_runtime,_fw3_runtime}.py <= 419L`, `web/server.py <= 719L`, `web/routes_fw3.py <= 479L`, every `web/*.py < 800L`.
  - `0` `assert` statements in `src/`, `0` `type: ignore` in `web/`, `doctor/conflicts.py` NEVER imports `dualsense_bridge.core`.
- **Preserved Static Test Contracts:**
  - **NEVER write `#64748b`** in `visual_fx.js` or `trigger_canvas.js` (keep `#94a3b8` Dark, use `#334155` Light; enforced by `test_w3_ui_static.py:546-547`).
  - **Preserve canonical DOM IDs:** `#banner-alert`, `#banner-alert-text`, `#btn-dismiss-alert`, all 9 `#tab-btn-*` / `#tab-*` bijections (`overview..doctor`), all 11 static `#ds-svg` / `#svg-*` IDs in `index.html`, `#easy-help-drawer`, `#easy-conflict-drawer`, `#easy-root`.
  - **Preserve CSS invariants:** `:root { color-scheme: dark; }` (`styles.css`, `overlay.css`), `@media (prefers-reduced-motion: reduce)` with `animation-iteration-count: 1`, all 21 `data-fill="0".."20"` selectors in `theme_polish.css`, `.param-inactive` opacity `>= 0.85` (hide inapplicable Trigger Lab controls via JS `wrap.hidden = !isActive`), ZERO `overflow: hidden` on `.add-drawer`, ZERO `backdrop-filter` on scrolling `.card`/`.list-item`.

### 1.4 `deslop-please` & Custom Semgrep Invariants (`CJ-24`, `CJ-54`)
- **0 Runtime or Deferred Import Cycles** (`4 -> 0`: `audio`, `doctor`, `core`, `web`).
- **0 Python Files `> 1,000L`** (`3 -> 0`: split `mods/installer.py`, `audio/wasapi_com.py`, `core/game_scanner.py` with 100% backward-compatible public facades).
- **0 Functions `>= 50L`** (`6 -> 0`: `_resolve_manifest_staged_zip`, `stage_local_zip`, `_run_packet_instructions`, `Win32HidTransport._open_locked`, `_prevalidate_rollback_entries`, `inspect_zip_members` all decomposed to `< 40L`).
- **Custom Semgrep Rule Pack (`.semgrep/dualsense_invariants.yml`)** wired into `.github/workflows/ci.yml:103` (`--error`) + mirrored by offline Windows pytest `tests/test_security_invariants.py` (`< 50ms`):
  1. `dsb-no-innerhtml-xss` (JS: `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `document.write`)
  2. `dsb-no-inline-style-csp` (JS: `.style.*`, `.style[...]`, `setAttribute("style", ...)`)
  3. `dsb-no-dangerous-exec` (Py: `subprocess.*(..., shell=True)`, `eval`, `exec`, `pickle.loads`, unsafe `yaml.load`)
  4. `dsb-no-raw-zip-extractall` (Py: `ZipFile.extractall` / `.extract`)
  5. `dsb-no-insecure-tls-or-redirects` (Py: `verify=False`, `allow_redirects=True`, `follow_redirects=True`)
  6. `dsb-no-anticheat-forbidden-win32` (Py `src/`: `SendInput`, `BluetoothRemoveDevice`, `OpenProcess`)
  7. `dsb-no-dev-home-path-leak` (Py/JS/JSON: `C:\Users\Will`, `C:/Users/Will`, `/Users/Will`)

---

## 2. `deslop-please` Architecture Refactoring Blueprint (`CJ-24`)

### 2.1 Import-Cycle Elimination (`4 SCCs -> 0 Cycles`)

#### Before: Current Import Cycles (`audio`, `doctor`, `core`, `web`)
```mermaid
flowchart LR
    subgraph AudioCycle["Cycle 1: audio (Runtime)"]
        A_INIT["audio/__init__.py"] --> A_LIVE["audio/live_stream.py"]
        A_LIVE --> A_INIT
    end
    subgraph DoctorCycle["Cycle 2: doctor (Deferred)"]
        D_CHK["doctor/checks.py"] --> D_CONF["doctor/conflicts.py"]
        D_CONF --> D_CHK
    end
    subgraph CoreCycle["Cycle 3: core (5-Mod SCC)"]
        C_INIT["core/__init__.py"] --> C_ENG["core/engine.py"]
        C_ENG --> C_FW2["core/_runtime/_fw2_runtime.py"]
        C_ENG --> C_FW3["core/_runtime/_fw3_runtime.py"]
        C_ENG --> C_SCAN["core/game_scanner.py"]
        C_FW2 --> C_INIT
        C_FW3 --> C_INIT
        C_SCAN --> C_INIT
    end
    subgraph WebCycle["Cycle 4: web (5-Mod SCC)"]
        W_INIT["web/__init__.py"] --> W_SRV["web/server.py"]
        W_SRV --> W_FW3["web/routes_fw3.py"]
        W_FW3 --> W_EASY["web/routes_easy.py"]
        W_EASY --> W_MOD["web/_easy_models.py"]
        W_EASY --> W_INIT
        W_MOD --> W_INIT
    end
```

#### After: Strictly Acyclic Package DAG (`0 Cycles`)
```mermaid
flowchart LR
    subgraph AudioDAG["audio DAG (PEP 562 Lazy __getattr__)"]
        A_INIT2["audio/__init__.py"] -.-> A_LIVE2["audio/live_stream.py"]
        A_LIVE2 --> A_HAPT["audio/haptics.py"]
        A_LIVE2 --> A_TIM["audio/_win32_timer.py"]
        A_LIVE2 --> A_COM["audio/wasapi_com.py"]
        A_LIVE2 --> A_CT["audio/wasapi_ctypes.py"]
        T_REC["telemetry/receivers.py"] --> A_TIM
    end
    subgraph DoctorDAG["doctor DAG (Leaf Models)"]
        D_MOD["doctor/models.py (leaf)"]
        D_CONF2["doctor/conflicts.py"] --> D_MOD
        D_CHK2["doctor/checks.py (re-exports)"] --> D_MOD
        D_CHK2 --> D_CONF2
        D_EXP["doctor/report_export.py"] --> D_MOD
        D_ACT["doctor/actions.py"] --> D_MOD
    end
    subgraph CoreDAG["core DAG (Direct Leaf Imports)"]
        C_INIT2["core/__init__.py (PEP 562)"] -.-> C_ENG2["core/engine.py"]
        C_ENG2 --> C_FW2_2["core/_runtime/_fw2_runtime.py"]
        C_ENG2 --> C_FW3_2["core/_runtime/_fw3_runtime.py"]
        C_ENG2 --> C_SCAN2["core/game_scanner.py"]
    end
    subgraph WebDAG["web DAG (Direct Registration)"]
        W_SRV2["web/server.py"] --> W_FW3_2["web/routes_fw3.py"]
        W_SRV2 --> W_EASY2["web/routes_easy.py"]
        W_SRV2 --> W_MODS2["web/routes_mods.py"]
        W_EASY2 --> W_EM2["web/_easy_models.py"]
    end
```

### 2.2 Three Python Monolith Splits (`>1,000L` -> Facades + Focused Modules)
```mermaid
flowchart TD
    subgraph Before["Before: 3 Monoliths (4,382 LOC)"]
        M1["mods/installer.py (1,657L)"]
        M2["audio/wasapi_com.py (1,406L)"]
        M3["core/game_scanner.py (1,319L)"]
    end
    subgraph After["After: Facades + Cohesive Leaves (all < 550L, 100% Export Compat)"]
        F1["mods/installer.py (~450L Facade)"] --> A1["mods/_installer_archive.py (~380L)"]
        F1 --> A2["mods/_installer_health.py (~260L)"]
        F1 --> A3["mods/_installer_update_tx.py (~240L)"]
        F2["audio/wasapi_com.py (~450L Facade)"] --> B1["audio/_win32_timer.py (~140L)"]
        F2 --> B2["audio/_com_primitives.py (~320L)"]
        F2 --> B3["audio/_wasapi_capture.py (~320L)"]
        F3["core/game_scanner.py (~300L Facade)"] --> C1["core/_scan_policy.py (~260L)"]
        F3 --> C2["core/_launcher_scanners.py (~520L)"]
    end
```

### 2.3 Exact Decomposition of All 6 Functions `>= 50L` (`6 -> 0`)
| # | Current Function (`file:lines`, LOC) | Decomposition Target (`< 40L` each) |
|---|---|---|
| 1 | `ModInstaller._resolve_manifest_staged_zip` (`mods/installer.py:780-847`, `68L`) | Extract `_validate_staged_zip_path_syntax(raw_staged, safe_id)` (~30L); keep resolution in `_resolve_manifest_staged_zip` (~32L). |
| 2 | `ModInstaller.stage_local_zip` (`mods/installer.py:714-778`, `65L`) | Reuse `self._verify_zip_stream_bounds(zf, members)` + extract `_copy_staged_zip_atomic` (~35L). |
| 3 | `_run_packet_instructions` (`mods/_dsx_codec.py:885-947`, `63L`) | Extract `_apply_single_dsx_instruction(instr, engine, state, valid_ttl, errors)` (~32L); loop stays ~28L. |
| 4 | `Win32HidTransport._open_locked` (`transport/win32_hid.py:373-431`, `59L`) | Extract `_publish_opened_session_locked(...)` (~18L) and `_cleanup_failed_open_session(...)` (~14L); `_open_locked` ~32L. |
| 5 | `_prevalidate_rollback_entries` (`mods/installer.py:193-242`, `50L`) | Move to `mods/_installer_archive.py`; extract `_validate_backup_file_ready(bkp, rel)` (~18L). |
| 6 | `inspect_zip_members` (`mods/installer.py:327-376`, `50L`) | Move to `mods/_installer_archive.py`; extract `_validate_single_zip_file_member(...)` (~24L). |

---

## 3. Complete Reconciled Backlog (Zero Contradictions)

### Judicial Reconciliation Notes (Ensuring 100% Consistency Across All 4 Verdicts)
1. **`Program Files` in `validate_safe_scan_dir` (`FP-01` vs `J2-P2-26`):** Keep strict fail-closed block on `Program Files` / `Program Files (x86)` in `validate_safe_scan_dir()` (preserving mandatory security tests `test_pnp_games_mods.py:532-534` and `test_v06_adversarial.py:373-374`; all 9 native launcher scanners already scan `Program Files`), move `AppData\LocalLow` block into `_is_protected_env_root()` (`CJ-31`), and return clear localized Russian 400 guidance explaining auto-scan coverage.
2. **Exact Bundled Catalog Counts (`CJ-23` vs `W2-BUG-11`):** `data/games_catalog.json` expands from `83 -> 87` games (`+ets2, ats, dirt_rally_2, ea_wrc`); `data/mods_catalog.json` retains **`27` mods** (verified in `test_v062_backend.py:234`), with UI counts hydrated dynamically from `/api/profiles` & `/api/mods/catalog`.
3. **Exact `mods_catalog.json` `requires` Field (`CJ-19`):** JSON field is `"requires"` (not `"dependencies"`), and ScriptHookRDR2 (`dev-c.com`) is documented in `prerequisites_ru` rather than a catalog ID. Set `zyancalili_rdr2_dsx.requires = ["ultimate_asi_loader"]`, `zelmer69_dualsense4gta5.requires = ["scripthookvdotnet", "ultimate_asi_loader"]` (note `NativeUI`), `vrtn096_dualsensev.requires = ["scripthookvdotnet", "ultimate_asi_loader"]` (note Costura-embedded `LemonUI.SHVDN3.dll`), remove `"scripthookrdr2dotnet_v2"` from `panels.js:10-12` (`RDR2_PRESET_IDS = ["zyancalili_rdr2_dsx", "ultimate_asi_loader", "awalol_ds5dongle"]`), and retain `scripthookrdr2dotnet_v2` & `lemonui` in `mods_catalog.json` as clearly labeled optional loaders (`27` entries intact).
4. **Tier-1 Scope Harmonization (`U1-11`/`U1-15` vs Judge 2 Addendum §6):** Trigger Lab progressive disclosure + 10-Zone Painter Undo/Redo/templates (`U1-11`) and Tab 3 visibility-gated VCM Oscilloscope + A2T Peak-vs-EMA strip (`U1-15`, flat `visual_widgets.js`) are **in Tier-1 Wave 4**; heavier visualizers (Sim-Racing Cockpit, Clickable SVG Hotspots, Detent Drag Rail, LPF Crossover, Recipe Diff, Guided Stick Coach, DSU Horizon, Packet X-Ray, 9->6 Pro tabs) remain in **Tier-2 Roadmap (v0.7.0)**.

### 3A. Court 3A Accepted P1 Findings (`22` Total: `CJ-01..CJ-22`)

| ID | Judge 2 Ref | Owner Slice | Verified Root Cause & Mandatory Wave-4 Fix |
|---|---|---|---|
| **CJ-01** | `J2-P1-15` | `w4b-ui-css-html-overlay` | Light `input[type="file"]::file-selector-button` dark-on-dark (`1.08:1`) -> Light `#eaf0f8` fill + `#0f172a` text (`15.57:1`). |
| **CJ-02** | `J2-P1-07` | `w4b-web-backend`, `w4b-ui-*` | Unlinked Simple Demo / Pro Mock / `/overlay` desync -> unified `POST /api/mock/mode {enabled}`, Pro Mock Exit strip, live Mock render when `explicit_mock === true`, sync `#mock-l2`/`#mock-r2`. |
| **CJ-03** | `J2-P1-19` | `w4b-web-backend`, `w4b-ui-js-ux-flows` | Pro Mod Hub & Game Scanner literal `"undefined"` -> preserve Zero-PII redaction (Ruling 4.1); return leaf `install_label`/`target_label` + opaque `game_id`; update `panels.js` & `POST /api/mods/install`. |
| **CJ-04** | *(J1 Core)* | `w4b-web-backend` | Pro `POST /api/mods/install` omits `game_id` & never calls `toggle_direct_hid_yield_game`/`persist_direct_hid_yield_games`; `/api/connection/policy` toggle unpersisted -> accept `game_id` & persist yield atomically. |
| **CJ-05** | `J2-P1-16` | `w4b-ui-css-html-overlay` | Comma-grouped `::-webkit-*` + `::-moz-*` selectors dropped by all browsers + `#0a1224` `data-fill` + missed `.mod-check-head` -> split all 4 vendor blocks & tokenize `var(--range-track-bg)`. |
| **CJ-06** | `J2-P1-05` | `w4a-core-hid-tray` | `poll_secondary_inputs()` & `get_dsu_slot_states()` have 0 callers; DSU hardcodes Slot 0 -> poll secondary slots in `FastHidInputPump` (60–125Hz) & serve 4-slot DSU `0..3`. |
| **CJ-07** | `J2-P1-14` | `w4b-ui-css-html-overlay` | Light `.checkbox-row input[type="checkbox"]` (`0,3,2`) clobbers `:checked` (`0,3,1`) -> explicit `:not(:checked)` & `:checked` rules covering `.checkbox-row` & `.mod-check-head` (`6.63:1`). |
| **CJ-08** | `J2-P1-01` | `w4a-proto-audio-doctor`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | Win11 `PROCESS_LOOPBACK_MODE` inverted (`include_tree=False` -> `1 = EXCLUDE_TARGET_PROCESS_TREE`) -> explicit `mode: "include_tree"|"exclude_tree"` (backward-compat) + accurate RU UI selector. |
| **CJ-09** | `J2-P1-02` | `w4a-core-hid-tray` | Dual competing F7 auto-attachers (`ProcessLoopbackAutoFollower` vs `evaluate_p2_audio_session`) desync `_attached_pid` vs `_last_f7_pid` -> single F7 arbiter deferring P2 when auto-follow enabled + state sync. |
| **CJ-10** | `J2-P1-03` | `w4a-core-hid-tray`, `w4b-web-backend` | Orphan `notify_manual_haptics` (0 callers across REST, hardware chord, Tray); `_haptics_auto_owned=True` on failed start -> add `_auto: bool = False` / wire all 3 manual callers & gate on `res.running is True`. |
| **CJ-11** | `J2-P1-04` | `w4a-core-hid-tray` | `should_promote_bt_to_usb` evicts P2 USB without MAC/serial match & falls through on failed USB open to reset active BT -> require MAC/serial identity match + `require_mode="usb"` + `exclude_paths={cur_path}`. |
| **CJ-12** | `J2-P1-06` | `w4a-core-hid-tray`, `w4b-web-backend` | Cold Standby (`is_mock=True, explicit_mock=False`) skips conflict checks & PnP/AudioHijack watchers -> gate PC conflicts & watchers on `not engine.is_explicit_mock`. |
| **CJ-13** | `J2-P1-10` | `w4a-mods-scanner-catalog` | All-or-nothing `user_games.json`/`user_mods.json` load discards entire file on 1 bad item -> per-item `try/except` isolation + `.corrupt.bak` snapshot before rewrite. |
| **CJ-14** | `J2-P1-11` | `w4a-mods-scanner-catalog` | `_MAX_CUSTOM_SCAN_DEPTH=3` misses 15 UE depth-4 games; BFS starves on asset dirs; nested root miscomputed -> depth-1 subpath probe + depth-4/5 bounded BFS skipping asset dirs + tail-stripping root resolver. |
| **CJ-15** | `J2-P1-12` | `w4a-mods-scanner-catalog`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | Concurrent `sync_from_github` + `reset_synced` returns HTTP 200 & green toast while discarding files -> return `persisted: False, discarded_by_reset: True`, mutually disable buttons, confirm reset. |
| **CJ-16** | `J2-P1-13` | `w4a-mods-scanner-catalog` | BOTH `remove_user_scan_dir` AND `add_user_scan_dir` delete unplugged external drives -> separate static policy check (`validate_scan_dir_policy`) from mount existence check; preserve offline drives. |
| **CJ-17** | `J2-P1-08` | `w4a-core-hid-tray` | Tray `"Toggle Eco Mode"` binds `MF_CHECKED` to `eco_active` (`<=20%` bat) while toggling `auto_eco_throttle_enabled` -> add `auto_eco_enabled` to `TrayState` & bind `MF_CHECKED` to it. |
| **CJ-18** | `J2-P1-09` | `w4a-proto-audio-doctor` | `release_high_res_timer_1ms` drops `_TIMER_LOCK` before `SetProcessInformation`/`timeEndPeriod(1)`, clobbering concurrent acquire -> execute both strictly inside `with _TIMER_LOCK:` in `audio/_win32_timer.py`. |
| **CJ-19** | *(J1 Core)* | `w4a-mods-scanner-catalog`, `w4b-ui-js-ux-flows` | `zyancalili_rdr2_dsx` v1.8.2 is pure C++ `.asi`; `dualsense4GTA5` uses NativeUI; `DualSenseV` embeds LemonUI via Costura -> clean `requires`, notes & `panels.js:11` `RDR2_PRESET_IDS`. |
| **CJ-20** | `J2-P1-18` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Pro Tab 1 renders only `#conn-rdr2-direct-yield` while catalog instructs toggling for `control`, `dead_space_remake`, `doom_2016` -> dynamic `#conn-yield-list` per-game Direct-HID Yield toggles. |
| **CJ-21** | `J2-P1-20` | `w4a-mods-scanner-catalog`, `w4b-web-backend` | `sync_from_github()` downgrades newer bundled catalogs & fails to scrub `_DEPRECATED_SYNCED_MOD_IDS` from `game.recommended_mods` -> monotonic `catalog_revision` guard + startup/merge scrub + dangling-ref drop. |
| **CJ-22** | `J2-P1-17` | `w4b-ui-js-ux-flows` | Blank `#cm-page-url` falls back to `apiUrl` -> HTTP 400 -> derive `https://github.com/<owner>/<repo>/releases` (or Nexus URL) cleanly from `tier` + `repo`. |

### 3B. Court 3A Accepted P2 Findings (`32` Total: `CJ-23..CJ-54`)

| ID | Judge 2 Ref | Owner Slice | Verified Root Cause & Mandatory Wave-4 Fix |
|---|---|---|---|
| **CJ-23** | `J2-P2-10` | `w4b-web-backend`, `w4b-ui-css-html-overlay` | Bump `0.6.3 -> 0.6.4`, dynamic `87` games/`27` mods counts, replace dead 404 release tag link with `/releases/latest`. |
| **CJ-24** | `Info-05` | All 4A + `w4b-web-backend` | Execute Section 2 `deslop-please` blueprint: `4 -> 0` cycles, `3 -> 0` monoliths (`>1000L`), `6 -> 0` functions `>=50L`, public `audio/_win32_timer.py` & `audio/_com_primitives.py`. |
| **CJ-25** | `J2-P2-12` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Move `#banner-alert` below `.topbar` (top-right, non-obstructing), auto-dismiss `info` at `4.5s` (hover/focus pause), keep `warn`/`error` sticky. |
| **CJ-26** | `J2-P2-09` | `w4b-ui-css-html-overlay` | Light-theme residual dark chrome: tokenize `.scroll-list`/`.fw3-wt-log` fade shadows, Light scrollbars (`@supports`), Light `progress:indeterminate`. |
| **CJ-27** | `J2-P2-21` | `w4b-ui-css-html-overlay` | Eliminate `4+1` orphan `.easy-feel-grid` via `@container` 5-up / `Авто`+2×2; fix `.easy-toggle-row` checkbox alignment. |
| **CJ-28** | `J2-P2-10` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Reflect custom `--udp-port` (not hardcoded `:6969`), mention Codemasters `:20778`, update Pro Game Scanner copy for all 9 launchers. |
| **CJ-29** | `J2-P2-24` | `w4b-web-backend`, `w4b-ui-js-ux-flows` | Add `error_code` + client `ru_errors.js` Russian translator, Russian pluralizer (`1 кадр / 2 кадра / 5 кадров`), consistent delete confirmations. |
| **CJ-30** | `J2-P2-16` | `w4a-core-hid-tray` | Remove `OpenProcess` from `WindowsProcessProbe.get_foreground_process()`; switch to pure Toolhelp32 + `1.5s` `(pid, hwnd)` TTL cache (Ruling 4.3). |
| **CJ-31** | `J2-P2-17` | `w4a-mods-scanner-catalog` | Move `AppData\LocalLow` block into `core/_scan_policy.py` `_is_protected_env_root()` so ALL callers enforce it uniformly. |
| **CJ-32** | *(J1/J2)* | `w4a-mods-scanner-catalog` | Refactor `atomic_update_mod` (`mods/_installer_update_tx.py`) to download+verify new ZIP BEFORE uninstalling working mod + startup `.update_tx_*` orphan recovery. |
| **CJ-33** | *(J1/J2)* | `w4b-web-backend` | Fix `is_update_available` (`web/_easy_models.py`) to handle normalized SemVer (`v1.4` == `1.4.0`), monorepo tag prefixes (`skyrim-se/v0.1.0`), and `R12 -> R11` non-downgrade. |
| **CJ-34** | *(J1 Core)* | `w4a-mods-scanner-catalog` | Update `scripts/check_catalog_updates.py` to query `/releases?per_page=30` + `tag_prefix`, pin native GitHub SHA-256 digests matching asset pattern, update `skyrim-se/v0.2.0` & `fallout4/v0.3.0`, add `scripthookvdotnet` GTA V `>= 1.0.3258` F4 warning. |
| **CJ-35** | `J2-P2-01` | `w4a-proto-audio-doctor` | Raise `WasapiDeviceInvalidatedError` (not plain `OSError`) on `WAIT_FAILED` in `audio/wasapi_ctypes.py:741-742` so render worker recovers cleanly. |
| **CJ-36** | `J2-P2-02` | `w4a-core-hid-tray` | Offload blocking Toolhelp32 / process-follow snapshots off asyncio loop via single-flight coalesced `asyncio.to_thread` (`_probe_in_flight`). |
| **CJ-37** | `J2-P2-03` | `w4a-core-hid-tray` | Add `{21, 22, 1117}` to `transport/_win32_api.py` `_DISCONNECT_ERRORS`; gate transient `121` (`ERROR_SEM_TIMEOUT`) behind consecutive-error threshold `>= 5`. |
| **CJ-38** | `J2-P2-04` | `w4a-core-hid-tray` | `HealthBench.export_passport` MUST return `"grade": "insufficient_data"` whenever measured `intervals < 50` (never `"excellent"` on 0 frames). |
| **CJ-39** | `J2-P2-05` | `w4a-core-hid-tray` | `run_feel_test` MUST NOT swallow unexpected exceptions in mock mode and MUST provide bounded 160ms HID rumble fallback when 4ch WASAPI is unavailable (BT/muted USB). |
| **CJ-40** | `J2-P2-06` | `w4a-proto-audio-doctor`, `w4a-core-hid-tray` | On `E_ACCESSDENIED` (PPL) fallback to system loopback, clear stale `target_pid` + `auto_follow_active=False` AND record denied PID in per-PID deny cache to prevent 0.5s retry storms. |
| **CJ-41** | `J2-P2-07` | `w4a-proto-audio-doctor` | Wire `check_ds5_dongle_readiness` and `check_special_k_padwave_conflicts` into `run_diagnostics()` / `run_conflict_checks()` via `_safe_conflict_item`. |
| **CJ-42** | `J2-P2-08` | `w4a-proto-audio-doctor` | Populate `.channels` on `WasapiRenderEndpoint` directly from WASAPI `GetMixFormat()` so 31-char `winmm` truncation never falsely defaults 2ch DualSense to 4ch. |
| **CJ-43** | `J2-P2-11` | `w4b-ui-js-ux-flows` | Simple Mode ZIP upload emits `dsb:mods-updated` / calls `window.DSB.reloadModHub()` so Pro Tab 6 staged list updates immediately. |
| **CJ-44** | `J2-P2-20` | `w4b-ui-css-html-overlay` | Lock Pro `.topbar` single-row (`height <= 68px`) at `>=1025px`, cap `#pill-source` width with ellipsis + `title` -> zero CLS at `1280×720 @ 1.5x` & `1366×768 @ 1.25x`. |
| **CJ-45** | `J2-P2-21` | `w4b-ui-css-html-overlay` | Add `align-items: start` on `.easy-game-grid` & `.grid-2` so expanding one game card never stretches sibling cards. |
| **CJ-46** | `J2-P2-22` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Add `"dsu"` option to Pro `#games-mode-filter` and `modeMap` badge in `panels.js` so all 7 DSU emulators are filterable & properly badged. |
| **CJ-47** | `J2-P2-23` | `w4b-ui-js-ux-flows` | Filter Pro `#zip-mod-id` dropdown strictly to `asset_type === "zip" && !requires_manual_exec && bridge_mode !== "hardware_dongle"`. |
| **CJ-48** | `J2-P2-25` | `w4a-mods-scanner-catalog` | Stream `_open_verified_zip_handle` via `tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024)` instead of double-buffering `bytearray` + `BytesIO` (~300 MiB -> <32 MiB RSS). |
| **CJ-49** | `J2-P2-13` | `w4a-core-hid-tray` | Replace generic `IDI_APPLICATION` tray icon with pure-Python HiDPI `_tray_icon.py` (`ExtractIconExW` fallback), localized RU menu labels, and `TPM_BOTTOMALIGN`. |
| **CJ-50** | `J2-P2-14` | `w4a-core-hid-tray` | Acquire named single-instance mutex (`Local\DualSenseBridge_v1_<hash>`) BEFORE HID/DSX socket bind in ALL `serve` modes including `--tray`. |
| **CJ-51** | `J2-P2-15` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Eliminate 30–60Hz WS hot-path churn: cache `MediaQueryList` once, skip hidden Simple SVG & Tab 5 `new Set`/`Array.from` allocations, dirty-key `drawPainterCanvas`, drop per-frame `JSON.stringify`. |
| **CJ-52** | `J2-P2-18` | `w4b-ui-js-ux-flows` | Universal `Escape` layer stack closing all 5 Simple drawers + Pro drawers with keyboard focus restore to trigger button. |
| **CJ-53** | *(J1 Core)* | `w4b-web-backend` | Commit hash-pinned `requirements.lock` for production deps and add `pip-audit` check in `.github/workflows/ci.yml`. |
| **CJ-54** | *(J1 Core)* | `w4a-core-hid-tray`, `w4a-mods-scanner-catalog`, `w4b-web-backend` | Scrub 3 `C:\Users\Will` hits (`test_easy_api.py:1109`, `test_r2_proto_transport.py:1323`, `test_win32_hid.py:3110`) to `C:\Users\Alice`; commit `.semgrep/dualsense_invariants.yml` + `tests/test_security_invariants.py`. |

### 3C. Court 3A Accepted Info / Cleanup (`6` Total: `CJ-55..CJ-60`)
- **CJ-55**: Remove dead `Win32HidTransport._query_device_metadata` (`w4a-core-hid-tray`), dead `_choose_nexus_file` (`w4a-mods-scanner-catalog`), and dead `#pill-connection` / `#pro-standby-demo-btn` CSS rules (`w4b-ui-css-html-overlay`, updating `test_easy_mode_ui.py:519` & `test_v062_frontend.py:201` in lockstep).
- **CJ-56**: Add `.add-drawer:not([open]) > .drawer-body { display: none; }` (`styles.css`, never `overflow: hidden`) eliminating Chromium `::details-content` geometry overlap alerts.
- **CJ-57**: Deduplicate cold-load `GET /api/profiles` (`panels.js:429` + `pro_lab_ui.js:544`) and `GET /api/mods/catalog` (`easy_games_ui.js:634` + `panels.js:634`) via shared in-flight cache promises on `window.DSB`.
- **CJ-58**: Show confirmation toast on `#fw3-ads-enabled` save (`pro_lab_ui.js:339-344`).
- **CJ-59**: Filter `_trigger_rules.py:70` validation error message to list ONLY official presets (`allow_unofficial=False`).
- **CJ-60**: Add duplicate-key rejection (`object_pairs_hook`) in `web/http_utils.py:477` JSON parser (defense-in-depth).

*(Court 3A Rejected `FP-01..FP-08`: `Program Files` scan block by design, `ReactiveTriggersPatchRequest` already validated, Sony `2100004.html` 200 OK & Nexus 403 anti-bot, CLI REST routes intentional, Playwright `<details>` false overlaps, DSX 65,535B / PE=2 by design, crawler EN toggle & non-PII device names, Win64 `PropertyKey` 20B ABI verified safe.)*

### 3D. Court 3B Newly Promoted Wave-2 Must-Fix Bugs (`11` Total: `W2-BUG-01..W2-BUG-11`)

| ID | Owner Slice | Exact Location(s) | Mandatory Wave-4 Fix |
|---|---|---|---|
| **W2-BUG-01** | `w4a-proto-audio-doctor` | `protocol/reports.py:523-524`, `tests/test_protocol.py` | Write `buf[offset + 39] = 0x01` whenever `cmd.haptic_lpf` is `True` (fixing inverted HW LPF disable); assert `usb[40] == 0x01` & `bt31[42] == 0x01`. |
| **W2-BUG-02** | `w4a-proto-audio-doctor` | `protocol/constants.py:68-70`, `tests/test_protocol.py:666` | Define `AUDIO_CONTROL_NOISE_CANCEL_ENABLE = 0x08`; set `AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS = 0x08`, `_SPEAKER_AND_HP = 0x28`, `_SPEAKER_ONLY = 0x38` (preventing ~50% Sony FW attenuation). |
| **W2-BUG-03** | `w4a-proto-audio-doctor`, `w4a-core-hid-tray` | `audio/live_stream.py:541-567`, `wasapi_ctypes.py:750`, `_engine_audio.py` | Keep `0.0` VCM-only planar path when `headphones_connected == False`; when `True`, route stereo ch1-2 at `speaker_passthrough_gain` + send `MuteControl.SPEAKER_MUTE (0x20)` + `AudioControl (0x08)` so 3.5mm headset plays cleanly while mono speaker stays muted. |
| **W2-BUG-04** | `w4a-core-hid-tray`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | `core/audio_trigger.py:365-399`, `_engine_audio.py:624-755` | Add `release_safe_gate: bool = True` + `require_ads_l2: bool = False` to `AudioTriggerConfig`; pass live `(l2, r2)` into `feed_live_audio_trigger`/`evaluate_audio_trigger_layer`, blocking opcode transitions on pulled target triggers (`>= 16`). |
| **W2-BUG-05** | `w4b-ui-js-ux-flows` | `web/static/visual_fx.js:362-393` | Replace one-shot `hydratedInitial` with dirty-guarded snapshot sync + re-sync on `dsb:ui-mode-change` so Pro `#inp-rgb`/`#hap-*`/`#mic-*` never go stale after Simple mutations. |
| **W2-BUG-06** | `w4b-web-backend` | `web/_easy_models.py:284-286` | Read live `engine.auto_profile_enabled` in `build_easy_payload()` and emit `custom_pro_override: bool` when Pro overrides Simple preset. |
| **W2-BUG-07** | `w4a-core-hid-tray`, `w4b-ui-js-ux-flows` | `web/static/easy_ui.js:57,553-560`, `_easy_preset.py:145-148,274` | Split `#easy-slider-haptics` (`{haptics_strength}` only) vs `#easy-slider-triggers` (`{trigger_strength}` only) so dragging haptics never wipes Pro Trigger Lab curves; align client default to `80`; save & restore `_prev_eco_throttle` across Eco entry/exit. |
| **W2-BUG-08** | `w4a-mods-scanner-catalog`, `w4b-ui-js-ux-flows` | `mods/installer.py:1160,1300`, `easy_games_ui.js:443` | Separate `missing_files_count > 0` («Восстановить») from `backup_intact == False` (clear RU guidance to verify game files in Steam/Epic — never fabricate `"пропало: 1"` or crash into rollback loop). |
| **W2-BUG-09** | `w4a-core-hid-tray` | `core/win32_tray.py:312-313` | Gray out `MENU_TOGGLE_LIVE_HAPTICS` (`MF_GRAYED`) when `not st.connected` (and reject dispatch unless connected or currently running). |
| **W2-BUG-10** | `w4b-ui-js-ux-flows` | `web/static/easy_games_ui.js:523-528` | Relabel `"📋 Команда для Steam"` to `"📋 Команда для Playnite / скрипта"` with honest built-in Auto-Adapt tooltip (paired with `ctl --soft-fail`). |
| **W2-BUG-11** | `w4a-mods-scanner-catalog` | `data/games_catalog.json` | Add `ets2`, `ats`, `dirt_rally_2`, and `ea_wrc` with verified Steam AppIDs, exe names, and `passthrough_mode: "telemetry"` (`83 -> 87` games). |

### 3E. Court 3B Accepted Tier-1 UI Packages (`16` Total: `U1-01..U1-16`)

| ID | Court 3A Ref | Owner Slice(s) | Concrete Wave-4 Deliverable |
|---|---|---|---|
| **U1-01** | `CJ-01`, `CJ-07` | `w4b-ui-css-html-overlay` | Light-theme critical controls: checked `.checkbox-row` & `.mod-check-head` (`6.63:1`), `::file-selector-button` (`15.57:1`), `<select>` chevron (`background-color` + `#3b4d66`, `8.61:1`), `input[type="color"]`, dashed `.btn:disabled` (`>= 4.5:1`). |
| **U1-02** | `CJ-05` | `w4b-ui-css-html-overlay` | Split all 4 comma-grouped `::-webkit-*`/`::-moz-*` slider rules; tokenize 21 `data-fill="0".."20"` `#0a1224 -> var(--range-track-bg)`; Light thumb `#004bb5`/`#0056c8` & `.param-inactive` track (`4.50:1`). |
| **U1-03** | `CJ-26` | `w4b-ui-css-html-overlay` | Light `.rpm-led:not([class*="lit-"])` + `.lit-*` fills (`4.76–6.27:1`), Light `#a2t-thr-marker` (`#b45309`), tokenized `--scroll-fade`, `@supports` Light scrollbars (`scrollbar-width: auto`), Light `progress:indeterminate`, Light `.tab.active::after` & `.fw3-pled-dot`. |
| **U1-04** | `CJ-51` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Light `getCanvasPalette()` (`#f8fafd` bg, `#334155` text — **ZERO `#64748b`!** — `#0369a1` L2, `#be123c` R2), Light `.svg-wrap` (`#e8eef6`), `syncCanvasDpr` `dpr * ratio`, `+0.5` snap, `ResizeObserver`, cached `matchMedia`, zero-curve alpha `0.68`, disconnected SVG opacity `0.68`, WHCM `#easy-ds-svg text`. |
| **U1-05** | `CJ-38` | `w4b-ui-js-ux-flows` | Health Lab 32px corner overflow fix (`r=64` + `1.20*r` clamp above `y=222` caption), 36-sector error-colored circularity heatmap (Emerald/Amber/Rose), `5%` inner drift ring, bounded 16-sample snapback trail. |
| **U1-06** | `CJ-02` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | `/overlay` standby fixes (`if (raw <= 1) return;`, synced `#ov-ws-dot` + Mock), CSP-pure `?layout=full\|compact\|minimal\|bar`, `?theme=dark\|light\|esports\|chroma`, `?blur=0`, `?opacity=`, `?scale=`, `?hide_offline=1`, `?lang=ru\|en`, visibility pause, **1-Click OBS URL Builder** (Tab 1 shortcut + Tab 8 card, ZERO `<iframe>`). |
| **U1-07** | `CJ-23/27/44/45/56` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Single-row anti-CLS `.topbar` (`>=1025px`) + compact dynamic `#app-version-chip` + ellipsized `#pill-source`; `@container` 5-up / `Авто`+2×2 `.easy-feel-grid`; `align-items: start` on `.grid-2`/`.easy-game-grid` + sticky Tab 5/6 right panel + full-width open game card `:has(> details[open])`; `clamp(...)` `.scroll-list`; `.add-drawer:not([open]) > .drawer-body { display: none; }`; QHD `>=1600px` fluid max-width. |
| **U1-08** | `CJ-25`, `CJ-52` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Top-right non-obstructing auto-dismiss `#banner-alert` (`4.5s` info, hover/focus pause, `role="alert"` errors, `offsetParent` focus return); `--focus-halo` (`7.85:1`), `scroll-padding-top: 76px; scroll-padding-bottom: 88px;`, WHCM pressed tile outline, universal `Escape` stack with focus restore, closable mutually exclusive `#easy-help-drawer`/`#easy-conflict-drawer`, `aria-expanded`, `moveGpFocus` `scrollIntoView`, strip redundant 60Hz `aria-live`. |
| **U1-09** | `CJ-55` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Zero-FOUC `<meta name="color-scheme" content="dark light">` + `<script src="/static/theme_boot.js"></script>` (3-state `auto\|dark\|light` + `dsb_ui_mode`); `@layer reset, tokens, base, components, polish, theme, utilities;`; `@media (prefers-contrast: more)` AAA boost; delete dead `#pill-connection`, `#pro-standby-demo-btn`, invalid `flex-wrap: balance`. |
| **U1-10** | — | `w4b-ui-css-html-overlay` | Consolidate typography/spacing/radius tokens in `ui_polish.css` (`--fs-xs..--fs-kpi` tabular-nums) and enforce 4-tier CTA hierarchy (`.btn-primary` 1 per card, `.btn-secondary`, `.btn-ghost`, `.btn-danger-outline`, solid `.btn-danger` only for destructive/firewall). |
| **U1-11** | — | `w4b-ui-js-ux-flows` | Trigger Lab progressive disclosure (`wrap.hidden = !isActive` + `"Показать все параметры"` switch, keeping `.param-inactive` opacity `>= 0.85`), above-fold 10-Zone Painter with interpolated drag, 25-step `Ctrl+Z/Y` Undo/Redo, sculpting pills (`Стена`/`Курок FPS`/`S-кривая`/`L2↔R2`), hover tooltip, `t: 38` pad, mode-aware `#curve-canvas` waveforms. |
| **U1-12** | `CJ-29` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Upgraded `safeButtonAction` (`aria-busy`, CSS spinner w/ reduced-motion fallback, `data-state="done"`, `scale: 0.98`), `:user-invalid`, `.empty-state` cards, `<dialog id="dsb-confirm-dialog" closedby="any">` (+ pointer-bounds fallback) replacing `window.confirm()`, 2-step inline Simple confirms, amber `Изменено`/`Сбросить` dirty pills. |
| **U1-13** | `CJ-51` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Flat `dualsense_svg.js` giving Simple `#easy-ds-svg` full PS5 geometry parity (`△○✕□`, 5 Player LEDs, Create/Options/PS, speaker grille, lightbar halo, `#svg-touch-1`), CSS-var Midnight Black (Dark) & **PS5 Arctic White & Obsidian** (Light), concentric L/R grip rumble ripples (`60Hz`/`160Hz`), trigger summary strip under `#ds-svg`, unfocused `#inp-rgb` sync. |
| **U1-14** | — | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | CSP-safe `68×20` dual L2/R2 SVG sparklines inside all 5 Simple Feel Tiles scaling live with `#easy-slider-triggers`; semantic Cyan/Rose annotated L2/R2 trigger tracks with resistance wall band & `stop_location` (`S0..S9`) tint + detent tick marks on Pro curve canvases. |
| **U1-15** | — | `w4b-ui-js-ux-flows` | Visibility-gated HiDPI scopes in flat `visual_widgets.js` (0 backend changes): `#vcm-scope-canvas` (`460×96`) 4s mirrored stereo VCM envelope + decoded BT `0x32` waveform (tucking `#bt-tlv-hex` in `<details>`) and `#a2t-scope-canvas` (`460×78`) scrolling `last_peak` / shaded `ema_floor` / amber `threshold` / emerald `PULSE` markers. |
| **U1-16** | `CJ-02`, `CJ-46` | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | Tab 1 `#mock-panel` `<details>`, unified Lightbar section, `🎬 OBS HUD` & `🩺 Health Lab` header shortcuts; collapsed passing Doctor `OK` rows on Tab 9; `<input id="mods-search">` + faceted filter chips (Simple Games + Pro Mod Hub) + `"dsu"` filter; zero-jump `#easy-demo-bar` + Pro Mock Exit strip + auto-expanding Pico `<details>` + 3-chip connection hints. |

### 3F. Court 3B Accepted Tier-1 UX & Feature Packages (`21` Total)

#### Group A — Hardware, Protocol & Audio Diagnostics (`6` Packages: `T1-HW-01..06`)
| ID | Owner Slice(s) | Wave-4 Deliverable & Guardrails |
|---|---|---|
| **T1-HW-01** | `w4a-proto-audio-doctor`, `w4a-core-hid-tray`, `w4b-ui-js-ux-flows` | **Zero-Transfer Read-Only `awalol/DS5Dongle` Telemetry (`0xF7`/`0xF8`/`0xF9`) & Conflict Auditor:** Gate behind `HidP_GetValueCaps(HidP_Feature)` for `0xF8` on existing `preparsed_data` (0 transfers on genuine Sony!). Read `0xF8` FW once, `0xF7` `Config_body` once (`config_version == 5` & `len >= 31` strict; fallback FW+RSSI), `0xF9` at 1Hz (int8 RSSI + mic/spk flags). Audit `lock_volume`, `trigger_reduce > 0`, forced mic/spk, outdated FW, RSSI `< -78 dBm`. **ZERO `0xF6/0xFA/0xFB` writes.** Simple badge: `"DS5Dongle v0.8.0 · -54 dBm"`. |
| **T1-HW-02** | `w4a-proto-audio-doctor`, `w4a-core-hid-tray`, `w4b-ui-js-ux-flows` | **3.5mm Headset-Aware USB Audio Routing & Protocol Completion:** Complete `W2-BUG-01..03`, add `MuteControl` `IntFlag` (`common[9]`, `ValidFlag1.POWER_SAVE_MUTE`), parse `common[54]` bits 0–1 (`external_mic_active`, `haptic_lpf_active`), route stereo ch1-2 at `speaker_passthrough_gain` + `SPEAKER_MUTE (0x20)` + `AudioControl (0x08)` when `headphones_connected == True`; readable RU controls in Pro Mixer. |
| **T1-HW-03** | `w4a-proto-audio-doctor`, `w4a-core-hid-tray`, `w4b-ui-js-ux-flows` | **DualSense Board Revision (`BDM-010..060R/M/X` / `Edge`) & Firmware Advisory Decoder:** Pure zero-I/O decoder on already-read `Feature 0x20` (`(hardware_info >> 8) & 0xFF`, `pid == 0x0DF2`), `player_led_layout`, `supports_improved_rumble` (`update_version >= 0x0224`), unknown fallback `"Unknown (0xXX)"`, non-nagging official *PlayStation Accessories* advisory in Overview, Health Lab Passport & Simple collapsed HW details. |
| **T1-HW-04** | `w4a-proto-audio-doctor`, `w4a-core-hid-tray`, `w4b-ui-js-ux-flows` | **Charging Dock Auto-Sleep (`plug_byte & 0x40`), `UsbPowerOnBT (0x20)` & Battery Alerts:** Parse `usb_power_on_bt` & `dock_detected`; 2.0s-debounced Dock Auto-Sleep (disarms triggers, pauses Live Haptics, dims lightbar; `auto_dock_bt_disconnect = False` opt-in); expose `low_battery_heartbeat_enabled` in `power_deck_ui.js`; deduplicated 15%/10%/5%/100% tray alerts; Simple battery badge parity (`⚡`, `полная`, `<=15%` amber). |
| **T1-HW-05** | `w4a-core-hid-tray`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | **Gear-Safe Audio-to-Trigger (`W2-BUG-04`):** `release_safe_gate: bool = True` + `require_ads_l2: bool = False` in `AudioTriggerConfig`; live `(l2, r2)` gate blocks mid-pull opcode swaps (`>= 16`). |
| **T1-HW-06** | `w4a-proto-audio-doctor`, `w4a-core-hid-tray`, `w4b-ui-js-ux-flows` | **Windows "0% Silent Mic" Doctor Check, USB-after-BT Quiet Alert & Quick-Connect Hints:** Active DualSense capture endpoint probe in `endpoint_volume.py` + `DUALSENSE_MIC_ZERO_VOLUME` check + `fix_dualsense_mic_gain` action; `USB_AFTER_BT_AUDIO_LOCKED` detection (`8s` after BT->USB swap if 4ch WASAPI absent); inline Simple 3-chip connection hints (`USB-C` / `BT PS+Create` / `DS5Dongle` + 10s PS hold tip). |

#### Group B — Windows Shell, Tray, Power Events, CLI & System Doctor (`6` Packages: `T1-WIN-01..06`)
| ID | Owner Slice(s) | Wave-4 Deliverable & Guardrails |
|---|---|---|
| **T1-WIN-01** | `w4a-core-hid-tray`, `w4b-web-backend` | **HiDPI Dynamic-Status Tray Icon (`_tray_icon.py`), Russian Rich Menu, Single-Click Open & Manual Bridge Pause:** Pure-Python stdlib/`ctypes` 32-bit BGRA icon (`zlib` PNG -> `CreateIconFromResourceEx`, taskbar Light/Dark aware, 6 status dots, zero-leak `DestroyIcon` cache; fallback `ExtractIconExW` -> `IDI_APPLICATION`). Russian tooltip & rich menu (`Открыть панель (Простой)` bold default, `Открыть Pro Lab`, `Режим ощущений ▸`, `Пауза моста (Yield)` via `YieldPolicyController.manual_pause`, `Живая аудио-хаптика` grayed in Standby `W2-BUG-09`, `Эко-режим` bound to `auto_eco_enabled` `CJ-17`, `Отключить Bluetooth`, `Инструменты ▸`, `Выход`), `TPM_BOTTOMALIGN`, `NOTIFYICON_VERSION_4`, 300ms-debounced single left-click `WM_LBUTTONUP`. |
| **T1-WIN-02** | `w4a-core-hid-tray` | **Proactive Single-Instance Named Mutex (`Local\DualSenseBridge_v1_<hash>`) & `runtime.json`:** Acquire mutex BEFORE HID/UDP open in ALL `serve` modes (`CJ-50`); write Zero-PII/zero-token `runtime.json` on bind & unlink on teardown; `<50ms` browser reopen on 2nd launch; auto-discover bound port in `web/client.py`. |
| **T1-WIN-03** | `w4a-core-hid-tray` | **Windows Sleep / Hibernation & Session-Lock Recovery (`core/_runtime/_power_events.py`):** Zero-HWND `PowerRegisterSuspendResumeNotification` (`PBT_APMSUSPEND` disarms triggers `0x05` + pauses Live Haptics; `PBT_APMRESUMEAUTOMATIC` triggers 1.5s-debounced PnP + WASAPI resync) + optional `WTSRegisterSessionNotification` on tray HWND. |
| **T1-WIN-04** | `w4a-core-hid-tray`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | **Windows Autostart Hardening:** Read-only `StartupApproved\Run` audit (odd byte 0 -> Task Manager disabled; NEVER mutate registry `R-06`), stale moved-EXE detection, live bound port (not hardcoded `8765`), inline Simple hint + `ms-settings:startupapps`, CLI `dualsense-bridge autostart status\|on\|off`. |
| **T1-WIN-05** | `w4a-proto-audio-doctor`, `w4a-core-hid-tray`, `w4b-web-backend`, `w4b-ui-*` | **System Doctor Zero-PII Export (`doctor/report_export.py`) & Allowlisted Guided Actions (`doctor/actions.py`):** Keep `checks.py`/`conflicts.py` 100% read-only. Add `GET /api/doctor/export` (Zero-PII GitHub Markdown EN + JSON), Tab 9 copy/download buttons, `cli doctor --markdown`, tray clipboard (`_win32_clipboard.py`), and `POST /api/doctor/action` (CSRF + loopback + `extra="forbid"`, strict `Literal` allowlist) + `↻ Проверить снова`. |
| **T1-WIN-06** | `w4a-core-hid-tray` | **Power-User `ctl` CLI Pack (`web/client.py`, stdlib-only):** Add `ctl haptics toggle`, `ctl easy cycle [--prev]`, `ctl pause\|resume\|toggle-pause`, `--soft-fail` (exit `0` when Bridge closed), `ctl wait-ready`, `ctl overlay-url`, `ctl doctor [--markdown\|--json]`. |

#### Group C — Persistence, Game Library, Profiles & Mod Safety (`5` Packages: `T1-LIB-01..05`)
| ID | Owner Slice(s) | Wave-4 Deliverable & Guardrails |
|---|---|---|
| **T1-LIB-01** | `w4a-core-hid-tray`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | **Unified Atomic `EasyPrefsStore` (`core/_runtime/_easy_prefs.py` -> `easy_prefs.json`):** Persist & hydrate `easy_mode` (`preset`, `trigger_strength_pct`, `haptics_strength_pct`, `auto_adapt`, `prev_eco_throttle`), `chords_enabled`, `ignored_exes` (`<=128` basenames + `DELETE /api/easy/ignored-apps/{exe}`), `direct_hid_yield_games`, `dismissed_mod_suggestions`. Calm pill `"Восстановлен режим: <X> · [Вернуть Авто]"` when restored preset != `"auto"`. |
| **T1-LIB-02** | `w4b-web-backend`, `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | **Universal Per-Game Direct-HID Yield (Simple + Pro Parity, `CJ-04`, `CJ-20`):** Expose `direct_hid_yield_enabled` & `recommends_direct_hid_yield` in `collect_smart_games()`; `POST /api/easy/games/{game_id}/yield`; persist on `/api/connection/policy` & Pro `/api/mods/install`; dynamic Pro Tab 1 `#conn-yield-list` toggles + Simple inline toggle + transport badges + 1-click fix. |
| **T1-LIB-03** | `w4a-core-hid-tray`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | **Custom Profile Lifecycle:** `profile_origin`, `delete_custom` (HTTP 409 on pure built-in), `reset_builtin`, `clone` in `core/profiles.py`; `DELETE /api/profiles/{id}`, `POST /api/profiles/{id}/reset`, `POST /api/profiles/{id}/clone`; Pro Tab 5 origin badges + `<dialog>` actions + Trigger Lab «Сохранить как профиль». |
| **T1-LIB-04** | `w4a-mods-scanner-catalog`, `w4a-core-hid-tray`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | **UE Depth-4/5 Scan, Steam `.exe` Fallback, Running-Process Picker & 4 Missing Sims:** `CJ-14` + Steam `steamapps/common` `.exe` fallback + `GET /api/games/running-candidates` (Zero-PII basenames via Toolhelp32) button `🎯 Выбрать из запущенных` + `W2-BUG-11` (`87` games). |
| **T1-LIB-05** | `w4a-mods-scanner-catalog`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | **Mod Safety & 1-Click UX Suite:** Ruling 4.1 Zero-PII Pro Tab 5->6 fix (`CJ-03`); topological `build_install_plan` (`GET /api/mods/plan`) + `include_dependencies=True` atomic bundle install + clickable missing-dep chips + clean `RDR2_PRESET_IDS`; file-overlap dry-run (`POST /api/mods/preview`, relative paths only) + `⚠ Только сюжет` badges + `🛡 Подготовить к онлайну` (`POST /api/mods/rollback-game`); inline `📁 Выбрать скачанный .zip` + `.zip`-only filter (`CJ-47`) + Pro Nexus auto-match + immediate post-stage install CTA + preserved open `<details>` + honest `backup_intact == False` (`W2-BUG-08`). |

#### Group D — Simple Mode UX, OBS `/overlay` v2, Russian Microcopy & Pro Ergonomics (`4` Packages: `T1-UX-01..04`)
| ID | Owner Slice(s) | Wave-4 Deliverable & Guardrails |
|---|---|---|
| **T1-UX-01** | `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | **OBS `/overlay` v2 + 1-Click URL Builder:** Unified with `U1-06` (`?layout=`, `?scale=`, `?opacity=`, `?theme=`, `?blur=0`, `?hide_offline=1`, `?lang=ru\|en`, standby cursor/dot fixes, `document.hidden` pause, Tab 1 + Tab 8 + Simple Help URL builder, ZERO `<iframe>`). |
| **T1-UX-02** | `w4a-core-hid-tray`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | **Simple Mode Trigger Mini-Previews & Tactile Feel Playground:** Unified with `U1-14`; collapsible `⚡ Полигон ощущений` (`POST /api/easy/feel-playground`, strictly `allow_unofficial=False`, 6s TTL + `_pending_r2` `r2 < 16` restore); upgraded 3s `⚡ Тест в руках` (Triggers+Haptics + 160ms HID rumble fallback on BT `CJ-39`, disabled in Standby). |
| **T1-UX-03** | `w4b-web-backend`, `w4b-ui-css-html-overlay`, `w4b-ui-js-ux-flows` | **First-5-Min Onboarding, No-Panic DS5Dongle, Unified Demo/Mock & Faceted Filters:** Honest Standby conflicts (`CJ-12`) + `hid_open_blocked` card; proactive RU `AUDIO_DEFAULT_HIJACK` banner + `?force_conflicts=1`; No-Panic post-flash DS5Dongle state (`pico_bootsel -> none`) + 1-click SHA-256 `.uf2` download + collapsed `<details>`; zero-jump Demo bar + Pro Mock exit (`CJ-02`); balanced Feel Grid (`U1-07`) + faceted chips (`U1-16`) + `#1/#2` scan dir labels. |
| **T1-UX-04** | `w4a-proto-audio-doctor`, `w4b-web-backend`, `w4b-ui-js-ux-flows` | **Russian Microcopy (`ce-noslop`), Split-Brain Fix, Trigger Lab Disclosure & `Escape` Stack:** `ru_errors.js` translator + localized `conflicts.py`/`checks.py`/`playback.py`/`channel_test.py`/Simple toasts; dynamic `87` games/`27` mods/DSX port/9-launcher copy (`CJ-28`), `dsu` badge (`CJ-46`), relabeled Playnite CLI button (`W2-BUG-10`); `W2-BUG-05..07`; `wrap.hidden = !isActive` (`U1-11`); Couch Chords in Pro Deck; `registerEscapeLayer` (`U1-08`); remove 2 orphaned per-card `EN/RU` buttons (`features_ui.js`). |

*(Hard-Rejected Wave-2 Proposals — Permanently Excluded: `UR-01`/`R-04` `web/static/` subdirs; `UR-02`/`R-03` OBS `<iframe>` / CSP relax; `UR-03`/`R-09` deleting `#banner-alert*` or 9 `#tab-*` IDs; `UR-04` `#64748b` in canvases / `.param-inactive < 0.85` / removing `color-scheme: dark;`; `UR-05`/`R-10` default-open Simple clutter; `R-01` HID Flash writes; `R-02` unguarded `0xF8` probe; `R-05` `os.startfile("steam://")` / `%command%`; `R-06` mutating `StartupApproved\Run`; `R-07` leaking paths/drive letters; `R-08` unguarded `speaker_passthrough_gain`; `R-11` `WH_KEYBOARD_LL`/`SendInput`/kernel drivers/port `3240`; `R-12` silent manifest wipe on `backup_intact == False`.)*

---

## 4. Frozen Cross-Builder Contracts (Binding Across Wave 4A & Wave 4B)

Builders MUST treat every symbol name, parameter, field key, URL, status code, and DOM ID below as immutable. Any additive optional field MUST remain backward-compatible; callers across parallel Wave-4A/4B worktrees may use `getattr(...)` guards only during pre-merge isolation, while merged `main` MUST conform 100%.

### 4.1 Frozen Python Signatures (Wave 4A `Slice 1 <-> Slice 2 <-> Slice 3` -> Wave 4B `Slice 4`)

```python
# 1. protocol/constants.py & protocol/reports.py  (w4a-proto-audio-doctor -> w4a-core-hid-tray, w4b-web-backend)
AUDIO_CONTROL_NOISE_CANCEL_ENABLE: int = 0x08
AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS: int = 0x08   # was 0x00 (W2-BUG-02)
AUDIO_CONTROL_SPEAKER_AND_HP: int = 0x28         # was 0x20
AUDIO_CONTROL_SPEAKER_ONLY: int = 0x38           # was 0x30

class MuteControl(IntFlag):                      # Output common[9], ValidFlag1.POWER_SAVE_MUTE (0x10)
    NONE = 0x00
    TOUCH_MUTE = 0x01
    MOTION_MUTE = 0x02
    HAPTIC_MUTE = 0x04
    AUDIO_MUTE = 0x08
    MIC_MUTE = 0x10
    SPEAKER_MUTE = 0x20
    HEADPHONE_MUTE = 0x40

@dataclass(frozen=True, slots=True)
class DS5DongleSnapshot:  # Read-only telemetry (0xF8/0xF7/0xF9); ZERO flash writes
    detected: bool = False
    feature_0xf8_supported: bool = False         # From HidP_GetValueCaps(HidP_Feature) pre-check ONLY
    firmware_version: str = ""                   # e.g. "0.8.0" (sanitized ASCII)
    config_version: int | None = None            # Strict Config_body parse ONLY when == 5 & len >= 31
    rssi_dbm: int | None = None                  # Signed int8 from 0xF9 (e.g. -54), polled at 1 Hz
    lock_volume: int | None = None               # 0=off, 1=HID, 2=UAC
    trigger_reduce: int | None = None            # >0 warns user of dongle trigger damping
    mic_select: int | None = None
    speaker_select: int | None = None
    mic_active: bool = False
    speaker_active: bool = False
    warnings: tuple[str, ...] = ()               # Allowlisted conflict codes (e.g. "DONGLE_WEAK_RSSI")
    def to_public_dict(self) -> dict[str, object]: ...

@dataclass(frozen=True, slots=True)
class BoardRevisionInfo:  # Pure zero-I/O decoder on Feature 0x20 (T1-HW-03)
    bdm_revision: str                            # e.g. "BDM-060", "BDM-050", "DualSense Edge", "Unknown (0xXX)"
    hw_rev_code: int                             # (hardware_info >> 8) & 0xFF
    is_edge: bool                                # pid == 0x0DF2
    player_led_layout: Literal["full", "mirrored"]
    supports_improved_rumble: bool               # update_version >= 0x0224
    firmware_advisory: str | None                # Non-nagging official PlayStation Accessories hint
    def to_public_dict(self) -> dict[str, object]: ...

def parse_ds5_dongle_version(raw: bytes) -> str: ...
def parse_ds5_dongle_config(raw: bytes) -> dict[str, int | None]: ...
def parse_ds5_dongle_telemetry(raw: bytes) -> tuple[int, bool, bool]: ...
def decode_board_revision(hardware_info: int, pid: int, update_version: int = 0) -> BoardRevisionInfo: ...
# InputState additions (default False): usb_power_on_bt, dock_detected, external_mic_active, haptic_lpf_active
```

```python
# 2. audio/_win32_timer.py  (w4a-proto-audio-doctor -> w4a-core-hid-tray, telemetry/receivers.py)
def acquire_high_res_timer_1ms() -> bool: ...
def release_high_res_timer_1ms() -> None: ...    # Calls SetProcessInformation + timeEndPeriod INSIDE _TIMER_LOCK
def sync_high_res_timer_1ms(enabled: bool) -> bool: ...
@contextlib.contextmanager
def high_res_timer_scope(enabled: bool = True) -> Iterator[bool]: ...

# 3. doctor/report_export.py & doctor/actions.py  (w4a-proto-audio-doctor -> w4a-core-hid-tray, w4b-web-backend)
DoctorActionId = Literal[
    "open_windows_sound", "open_windows_bluetooth", "open_windows_startup",
    "open_steam_game_properties", "fix_dualsense_haptics_volume", "fix_dualsense_mic_gain",
]
def build_doctor_export_bundle(
    report: DiagnosticReport, *, app_version: str, os_build: int,
    device_meta: Mapping[str, object] | None = None,
) -> dict[str, object]: ...  # Returns {"markdown": str (Zero-PII EN), "json": dict (Zero-PII), "generated_at": float}
def execute_doctor_action(
    action: DoctorActionId, *, steam_app_id: int | None = None,
    catalog_games: Sequence[Any] = (),
) -> dict[str, object]: ...  # Returns {"ok": bool, "action": str, "message_ru": str, "changed": bool}

# 4. core/_runtime/_easy_prefs.py  (w4a-core-hid-tray -> w4b-web-backend)
class EasyPrefsStore:  # Atomic JSON persistence at user_data_dir() / "easy_prefs.json" (symlink/reparse-safe)
    def load(self) -> dict[str, Any]: ...
    def save_easy_mode(self, *, preset: str, trigger_strength_pct: int, haptics_strength_pct: int,
                       auto_adapt: bool, prev_eco_throttle: bool | None = None) -> None: ...
    def save_chords_enabled(self, enabled: bool) -> None: ...
    def get_ignored_exes(self) -> tuple[str, ...]: ...           # Bounded <= 128 lowercase basenames
    def add_ignored_exe(self, exe: str) -> tuple[str, ...]: ...
    def remove_ignored_exe(self, exe: str) -> tuple[str, ...]: ...
    def clear_ignored_exes(self) -> None: ...
    def get_direct_hid_yield_games(self) -> frozenset[str]: ...
    def save_direct_hid_yield_games(self, games: Collection[str]) -> None: ...
    def get_dismissed_mod_suggestions(self) -> frozenset[str]: ...
    def save_dismissed_mod_suggestions(self, ids: Collection[str]) -> None: ...
```

```python
# 5. core/profiles.py & core/_runtime/_yield_policy.py  (w4a-core-hid-tray -> w4b-web-backend)
ProfileOrigin = Literal["builtin", "builtin_override", "custom"]
# ProfileStore methods:
def profile_origin(self, profile_id: str) -> ProfileOrigin: ...
def delete_custom(self, profile_id: str) -> bool: ...            # Raises PermissionError/ValueError on pure builtin -> HTTP 409
def reset_builtin(self, profile_id: str) -> ControllerProfile: ...
def clone(self, source_id: str, new_id: str, *, name: str | None = None) -> ControllerProfile: ...
# Engine / YieldPolicyController:
#   engine.set_manual_pause(paused: bool) -> dict[str, Any]      # Disarms 0x05, pauses haptics reason="manual_pause"
#   engine.set_explicit_mock(enabled: bool) -> dict[str, Any]    # Toggles explicit_mock cleanly on Mock transport
#   engine.get_snapshot() includes:
#     "ds5_dongle": DS5DongleSnapshot.to_public_dict()
#     "board_revision": BoardRevisionInfo.to_public_dict() | None  (with top-level "bdm_revision" inside device_info/board_revision)
#     "manual_pause": bool
#     "dock_sleep_active": bool

# 6. mods/installer.py  (w4a-mods-scanner-catalog -> w4b-web-backend)
def build_install_plan(self, mod_id: str, catalog: ModCatalog, *, installed_ids: Collection[str] = ()) -> dict[str, Any]: ...
#   Returns {"mod_id": str, "ordered_steps": list[dict], "missing_dependencies": list[str],
#            "manual_prerequisites": list[str], "story_only": bool}
def preview_install_overlap(self, mod_id: str, target_dir: pathlib.Path) -> dict[str, Any]: ...
#   Returns {"mod_id": str, "relative_files": list[str], "overwrites_vanilla": list[str],
#            "overlaps_mods": list[dict[str, Any]]}  (strictly relative paths — ZERO host paths!)
def rollback_game_mods(self, game_id: str) -> dict[str, Any]: ...
#   Returns {"game_id": str, "rolled_back": list[str], "failed": list[dict[str, str]], "restored_files": int}
```

### 4.2 Frozen REST API Endpoints & Exact JSON Schemas (`w4b-web-backend` <-> `w4b-ui-js-ux-flows`)

All mutating endpoints require Loopback + Origin/CSRF validation and Pydantic `extra="forbid"`. Error payloads include `{"ok": false, "error": str, "error_code": str}` (`CJ-29`) for client Russian localization (`ru_errors.js`). Zero raw local paths (`C:\Users\...`) anywhere in responses (`CJ-03` Ruling 4.1).

| Method & URL | Request JSON / Query | Response JSON (`200 OK` unless noted) |
|---|---|---|
| `GET /api/games/scan` | — | `{"ok": true, "data": {"installed_games": [{"game_id": "rdr2", "title": "...", "launcher": "Steam", "exe_found": true, "install_label": "Red Dead Redemption 2"}]}}` *(ZERO `install_dir`!)* |
| `GET /api/mods/catalog` | `?game_id=&tier=` | `installed[]` items carry `{"mod_id", "game_id", "version", "installed_at", "file_count", "target_label": "Red Dead Redemption 2"}` *(ZERO `target_dir`/`staged_path`/`backup_dir`!)* |
| `POST /api/mods/install` | `{"mod_id": str, "game_id"?: str, "target_dir"?: str, "include_dependencies"?: bool}` | Resolves `target_dir` server-side from `game_id` (`404` if undetected; `400` if both blank); persists `game_id` + Direct-HID Yield (`CJ-04`). Returns `{"ok": true, "data": {"mod_id", "game_id", "target_label", "version", "file_count", "installed_steps"?: [...]}}`. |
| `GET /api/mods/plan` | `?mod_id=<id>` | `{"ok": true, "data": {"mod_id", "ordered_steps": [...], "missing_dependencies": [...], "manual_prerequisites": [...], "story_only": bool}}` (`404` unknown mod). |
| `POST /api/mods/preview` | `{"mod_id": str, "game_id"?: str, "target_dir"?: str}` | `{"ok": true, "data": {"mod_id", "target_label", "relative_files": [...], "overwrites_vanilla": [...], "overlaps_mods": [...]}}` (relative paths only). |
| `POST /api/mods/rollback-game` | `{"game_id": str}` | `{"ok": true, "data": {"game_id", "rolled_back": [...], "failed": [...], "restored_files": int, "yield_cleared": bool}}`. |
| `GET /api/games/running-candidates` | — | `{"ok": true, "data": {"candidates": [{"exe_name": "game.exe", "title_hint": "..."}]}}` (Toolhelp32 basenames ONLY, Zero-PII, `0` `OpenProcess`). |
| `GET /api/doctor/export` | `?format=json\|markdown` | `{"ok": true, "data": {"markdown": str, "json": {...}, "generated_at": float, "app_version": "0.6.4"}}` (100% Zero-PII EN Markdown + JSON). |
| `POST /api/doctor/action` | `{"action": DoctorActionId, "steam_app_id"?: int}` | Strict `Literal` allowlist (`400` on unknown action or non-catalog `steam_app_id`). Returns `{"ok": true, "data": {"action", "changed": bool, "message_ru": str}}`. |
| `DELETE /api/profiles/{id}` | — | Deletes custom user profile -> `{"ok": true, "data": {"deleted": id}}`; returns **`409 Conflict`** (`error_code: "PROFILE_BUILTIN_PROTECTED"`) on pure built-in profile; `404` if missing. |
| `POST /api/profiles/{id}/reset` | `{}` | Restores overridden built-in profile to defaults -> `{"ok": true, "data": {"profile": {...}, "origin": "builtin"}}`. |
| `POST /api/profiles/{id}/clone` | `{"new_id": str, "name"?: str}` | Clones profile under validated `new_id` -> `{"ok": true, "data": {"profile": {...}, "origin": "custom"}}` (`409` if `new_id` exists). |
| `POST /api/profiles/{id}` *(save)* | `ControllerProfile` JSON | Existing save route extended to include `"origin": ProfileOrigin` in response `data` (used by Trigger Lab «Сохранить как профиль»). |
| `POST /api/easy/feel-playground` | `{"sensation": "weapon"\|"bow_ramp"\|"abs_brake"\|"rain_vcm"\|"stop"}` | Strictly `allow_unofficial=False` (`0x25`, `0x21`, `0x26`, VCM); 6s TTL + `_pending_r2` (`r2 < 16`) auto-restore. Returns `{"ok": true, "data": {"sensation", "active": bool, "ttl_s": 6.0, "reason": str, "r2_deferred": bool}}`. |
| `POST /api/easy/games/{game_id}/yield` | `{"enabled": bool}` | Persists via `EasyPrefsStore` + updates `YieldPolicyController`. Returns `{"ok": true, "data": {"game_id", "enabled": bool, "direct_hid_yield_games": [...]}}`. |
| `DELETE /api/easy/ignored-apps/{exe}` | — | Removes `exe` (or `"*"` to clear all) from `EasyPrefsStore.ignored_exes`. Returns `{"ok": true, "data": {"ignored_exes": [...]}}`. |
| `POST /api/mock/mode` | `{"enabled": bool}` | Unified Simple/Pro/`/overlay` Demo-Mock toggle (valid on Mock transport; `409` if real hardware connected). Returns `{"ok": true, "data": {"is_mock": bool, "explicit_mock": bool}}`. |
| `POST /api/bridge/pause` | `{"paused": bool}` | Toggles `YieldPolicyController.manual_pause` (disarms triggers `0x05`, pauses haptics). Returns `{"ok": true, "data": {"manual_pause": bool}}`. |
| `GET /api/easy/status` | `?force_conflicts=1` (opt) | Adds `easy.custom_pro_override`, `easy.restored_preset`, `autostart: {enabled, disabled_in_task_manager, stale_path, port}`, `dongle.telemetry` (`DS5DongleSnapshot`), `board_revision` (`BoardRevisionInfo`), `manual_pause`. |
| `POST /api/catalog/sync` | `{}` | Adds `"persisted": bool`, `"discarded_by_reset": bool`, `"skipped_stale": bool`, `"reason": str` (`CJ-15`, `CJ-21`). |

### 4.3 Frozen `/overlay` Query Params & CSP-Pure `data-*` Contract (`U1-06`, `T1-UX-01`)
`overlay.js` parses `URLSearchParams` strictly via allowlists and stamps `data-*` attributes on `document.documentElement` (ZERO `.style.*`, Baseline-safe CSS in `overlay.css` for OBS CEF 103+):

| Query Param | Allowlisted Values (Default) | `html[data-*]` Attribute | Behavior |
|---|---|---|---|
| `layout` | `full` (def), `compact`, `minimal`, `bar` | `data-ov-layout` | Switches OBS HUD geometry without inline styles (`?compact=1` legacy alias maps to `compact`). |
| `theme` | `dark` (def), `light`, `esports`, `chroma` | `data-ov-theme` | `esports` & `chroma` auto-disable `backdrop-filter`; `chroma` uses flat `#00b140` keyable bg. |
| `blur` | `1` (def), `0` | `data-ov-blur="0"` | Disables `backdrop-filter` for zero OBS CEF GPU hitches. |
| `opacity` | `0`, `50`, `75`, `90` (def), `100` | `data-ov-opacity` | Discrete CSS opacity buckets (strict CSP compliant). |
| `scale` | `75`, `100` (def), `125`, `150` | `data-ov-scale` | Discrete CSS scale buckets (`transform` / `font-size` rules). |
| `hide_offline` | `0` (def), `1` | `data-ov-hide-offline="1"` | Hides HUD shell cleanly while Standby/disconnected (`snap.is_mock && !snap.explicit_mock`). |
| `lang` | `en` (def), `ru` | `data-ov-lang` | Switches discrete overlay labels (`OFFLINE` / `ОЖИДАНИЕ`, `BAT` / `ЗАРЯД`, `PAUSED` / `ПАУЗА`). |

### 4.4 Frozen DOM IDs & Script Load Order (`w4b-ui-css-html-overlay` <-> `w4b-ui-js-ux-flows`)

#### Exact Asset Load Order in `src/dualsense_bridge/web/static/index.html` (`< 795L`)
1. `<head>`:
   - `<meta name="color-scheme" content="dark light">`
   - `<script src="/static/theme_boot.js"></script>` *(synchronous zero-FOUC boot, ~25L, owned by `w4b-ui-css-html-overlay`)*
   - `<link rel="stylesheet" href="/static/styles.css">`
   - `<link rel="stylesheet" href="/static/theme_polish.css">`
   - `<link rel="stylesheet" href="/static/easy_theme.css">`
   - `<link rel="stylesheet" href="/static/ui_polish.css">` *(new flat CSS, owned by `w4b-ui-css-html-overlay`)*
2. `<body>` end (`defer`, exact execution order):
   - `ru_errors.js` -> `dualsense_svg.js` -> `visual_widgets.js` -> `app.js` -> `visual_fx.js` -> `panels.js` -> `catalog_ui.js` -> `trigger_canvas.js` -> `features_ui.js` -> `power_deck_ui.js` -> `health_lab.js` -> `pro_lab_ui.js` -> `easy_games_ui.js` -> `easy_ui.js`.

#### Shared Static DOM IDs Owned in `index.html` by `w4b-ui-css-html-overlay` (Consumed by `w4b-ui-js-ux-flows`)
- **Preserved Existing Canonical IDs (DO NOT RENAME/DELETE):**
  `#pill-ws`, `#pill-device`, `#pill-yield`, `#pill-source`, `#pill-battery`, `#banner-alert`, `#banner-alert-text`, `#btn-dismiss-alert`, `#tab-btn-{overview,triggers,audio,telemetry,profiles,mods,dsx,guide,doctor}`, `#tab-{overview..doctor}`, `#ds-svg` + all 11 static `#svg-*` IDs (`svg-lb-halo`, `svg-lb-stop-0..2`, `svg-lightbar-l/r`, `svg-btn-create/options/ps`, `svg-mute-led`), `#curve-canvas`, `#games-mode-filter` (with new `<option value="dsu">DSU Motion</option>`), `#conn-rdr2-direct-yield` (retained inside `#conn-yield-list` for compat), `#install-target-dir`, `#zip-mod-id`, `#zip-file-input`, `#dsx-reply-out`, `#guide-summary`, `#mount-trigger-workbench`, `#mount-audio-features`, `#mount-telemetry-ext`, `#mount-companion-tools`.
- **New Frozen Static DOM IDs Added to `index.html` by `w4b-ui-css-html-overlay`:**
  - `#app-version-chip` — compact `.topbar` version badge (`v0.6.4`), hydrated by `app.js`.
  - `#btn-obs-hud-quick`, `#btn-health-lab-quick` — compact Tab 1 header shortcuts jumping to OBS Builder (Tab 8) / Health Lab (Tab 9).
  - `#conn-yield-list` — dynamic container in Pro Tab 1 for multi-game Direct-HID Yield toggles (`CJ-20`, `T1-LIB-02`).
  - `#mods-search` — `<input type="search" aria-label="Поиск модов">` in Pro Tab 6 (`U1-16`).
  - `#install-game-id` — Zero-PII scanned-game `<select aria-label="Игра для установки">` in Pro Tab 6 (`CJ-03` Ruling 4.1); manual `#install-target-dir` stays inside collapsible opt-in `<details>`.
  - `#btn-doctor-export-md`, `#btn-doctor-export-json` — Tab 9 System Doctor header Zero-PII export buttons (`T1-WIN-05`).
  - `#dsb-confirm-dialog`, `#dsb-confirm-title`, `#dsb-confirm-body`, `#dsb-confirm-cancel`, `#dsb-confirm-ok` — reusable native `<dialog id="dsb-confirm-dialog" closedby="any">` (`U1-12`).
- **Dynamic DOM IDs Created Purely by `w4b-ui-js-ux-flows` (Mounted Into Existing Containers):**
  `#vcm-scope-canvas`, `#a2t-scope-canvas`, `#svg-touch-1`, `#easy-ds-svg`, `#easy-playground-drawer`, `#easy-games-facet-bar`, `#mods-facet-bar`, `#obs-url-builder`, `#pro-mock-exit-bar`, `#btn-pick-running-exe` (detected automatically by `test_w3_ui_static.py:_extract_dynamic_js_ids` via `id: "..."` literals).

---

## 5. Tier-2 Roadmap — Deferred to v0.7.0 (For Morning Report)

These high-value capabilities are deliberately deferred out of v0.6.4 to preserve Pro Mode's 9-tab DOM/E2E contract, avoid physical-silicon guesswork, keep Simple Mode calm, and keep `web/static/` & runtime churn disciplined:

| # | Roadmap Package | Source IDs | Rationale for v0.7.0 Deferral |
|---:|---|---|---|
| 1 | **Pro Mode 9->5/6 Workspace Re-Organization + Collapsible Left Nav Rail & Activity Dots** | `U2-01`, `UX4-02` | `test_w3_ui_static.py:435` & `test_easy_mode_ui.py:368` lock all 9 `#tab-btn-*`/`#tab-*` IDs in v0.6.4. |
| 2 | **Native `<dialog>` `Ctrl+K` Command Palette, `Alt+1..9` / `Shift+Esc` Panic Hotkeys, Tab Hash & `--app-window` + Web Manifest** | `U2-02`, `F3-10/12`, `F4-06` | Clean standalone v0.7.0 power-ergonomics wave (`--app-window` uses default Edge profile). |
| 3 | **Sim-Racing Telemetry Cockpit (240° Arc Tachometer, Dual Pedal Trace, 4-Wheel Slip SVG, Custom Tuning & Mirrored-Safe 5-LED RPM)** | `U2-03`, `F1-12` | High-ROI sim-racer flagship; deferred so Wave-4 canvas scope focuses on VCM/A2T/Health Lab fixes. |
| 4 | **Direct-Manipulation Clickable DualSense SVG Hotspots & Anchored Lightbar Popover** | `U2-04`, `UX1-12`, `F4-05` | Keeps Simple Mode maximally calm in v0.6.4 while CSS Anchor Positioning matures. |
| 5 | **Color-Blind-Safe Telemetry (`data-palette="cvd"` Okabe-Ito Palette, Stepped RPM Heights & Curve Glyphs)** | `U2-05` | Addresses WCAG SC 1.4.1 deuteranopia/protanopia RPM separation cleanly in v0.7.0. |
| 6 | **"Comfort / Couch 44px" AAA Target-Size Mode (`data-density="comfort"`) & Opt-In AAA High-Contrast Toggle** | `U2-06` | Complements `U1-09`'s OS `prefers-contrast: more` with 2–3m couch AAA target sizing (SC 2.5.5). |
| 7 | **OBS `/overlay` Mini-DualSense Input Silhouette (`?show=...,pad`) & Pure-DOM Simulated Preview** | `U2-07` | Layers cleanly on top of v0.6.4's `U1-06`/`T1-UX-01` without weakening `frame-ancestors 'none'`. |
| 8 | **JS `prefers-reduced-motion` 4Hz Telemetry Throttle & Manual Pause-Telemetry Toggle** | `U2-08` | Vestibular comfort enhancement (WCAG SC 2.2.2) once core 60Hz hygiene soak passes. |
| 9 | **Specialist Pro Lab Visualizers & `DSB2:` Recipes (Detent Drag Rail, LPF Crossover Canvas, A/B Comparator, `DSB2:` `haptics_dsp` Diff)** | `U2-09`, `F2-07`, `F4-09/11/12` | Keep `DSB1:` when `haptics_dsp` is absent; emit `DSB2:` only when `hd` is present in v0.7.0. |
| 10 | **Diagnostic Pro Visualizers (3-Phase Guided Stick Coach, Closed-Loop Trigger Bench `common[47]`, Polling/Jitter Sparklines, DSU Horizon, Packet X-Ray)** | `U2-10`, `F1-07`, `F4-08/10` | `common[47]` echo latency over USB vs BT needs physical timing measurements first. |
| 11 | **Progressive Modern CSS (`interpolate-size`, `scroll-state` sticky compaction, `@container` cards, sticky `.tablist` mask)** | `U2-11` | Post-2024 progressive CSS deferred until baseline Core CSS & `@layer` cascade settle. |
| 12 | **Dual-Band Audio-to-Haptics DSP, Subsonic HPF, Auto-Gain Limiter, BT `0x32` Anti-Aliasing LPF & Bandpass Gunshot A2T** | `F1-09`, `F1-04` (Pt 2) | Requires physical USB/BT DualSense listening & tactile A/B calibration to prevent muddiness. |
| 13 | **DualSense Edge Read-Only Profile Inspector (`0x70-0x7B`), Onboard Switch Lock (`common[40]=0x80`) & Multi-Pad DSX UDP (`controllerIndex 0..3`)** | `F1-10` (Pt 2), `F1-11` | Requires physical `PID 0x0DF2` silicon confirmation of UTF-16LE offsets & zero `0x0CE6` side effects. |
| 14 | **Live WASAPI Mic VU + 2Hz Mute-LED Sync, `stay_bt_while_charging`, Opt-In `RegisterHotKey`, `game_overrides.json` / Favorites / ETag Mod Checker & Full Pro RU Profile Descriptions** | `F1-06/08` (Pt 2), `F2-08..11`, `F3-11`, `UX2-10..12` | Needs live mic/Discord/BT-charge soak (`F1-06/08`) & clean v0.7.0 library/localization wave; `RegisterHotKey` strictly OFF by default (zero `WH_KEYBOARD_LL`). |

---

## 6. Hardware-Only `[UNCERTAIN]` Verification Checklist (`HW-01..HW-09`, For Morning Report)

Because Wave 1–5 automated audits execute without physical Sony/Raspberry Pi silicon attached, the following **9 deduplicated physical checks** (Court 3A `HW-01..05` + Court 3B `HW-06..09`) MUST be presented transparently in the final release report for a 5-minute user smoke check:

| ID | Source | What Cannot Be Proven Without Physical Silicon / Live Host | Recommended User Smoke Check |
|---|---|---|---|
| **HW-01** | Court 3A (`J-01`, `U-A3-04`, `U-A4-04`) | Real DualSense / Edge 64B USB & 78B BT CRC-32 output reports, adaptive trigger resistance, IMU drift, and 4ch USB audio haptics feel. | Plug DualSense over USB-C & Bluetooth; test Simple Feel Playground, adaptive preset & 4ch Live Audio Haptics. |
| **HW-02** | Court 3A (`J-02`) | Exact Windows HID/BT driver `GetLastError()` codes (`1117`/`21`/`22`/`121`) on sudden cable pull, BT link-loss & BT->USB hot-promotion (`CJ-11`, `CJ-37`). | Unplug USB mid-session & power-off BT pad; verify clean disconnect within ~1–2s and clean auto-reconnect. |
| **HW-03** | Court 3A (`J-06`) | DualSense Edge `Fn`/back-paddle HID input bits and RP2350 Pico 2 W `ds5-bridge-v0.8.0.uf2` wireless audio/HID negotiation (`CJ-41`). | Connect Edge (verify paddles/Fn in Pro Deck) and/or RP2350 DS5Dongle (verify Doctor green + 4ch routing). |
| **HW-04** | Court 3A (`J-04`) | Real kernel PPL anti-cheat `E_ACCESSDENIED` during Process Loopback capture (`CJ-40`) and live Steam Input exclusive conflict (`CJ-12`). | Launch a PPL-protected game + Steam Input enabled; verify graceful system-loopback fallback (0 retry storm) & accurate Doctor warning. |
| **HW-05** | Court 3A (`J-03`, `U-A3-01`) | Real USB DualSense Windows `winmm` 31-char endpoint name vs WASAPI `GetMixFormat()` 4ch match (`CJ-42`) + multi-hour soak (`CJ-51`). | Verify `/api/doctor` 4ch USB Audio check on physical controller (Wave 5 also runs 10-min headless CDP soak). |
| **HW-06** | Court 3B (`T1-HW-01`) | Zero-transfer `HidP_GetValueCaps(HidP_Feature)` `0xF8` discrimination between genuine wired Sony DualSense (`0` `0xF8` transfers) and flashed Pico 2 W `DS5Dongle v0.8.0`. | Connect genuine Sony USB DualSense (confirm `ds5_dongle.detected == false`) then flashed `DS5Dongle v0.8.0` (confirm FW version + live RSSI dBm). |
| **HW-07** | Court 3B (`W2-BUG-01..03`, `T1-HW-02`) | 3.5mm headset full-volume stereo passthrough (`AudioControl = 0x08`, `MuteControl.SPEAKER_MUTE = 0x20`), silent mono speaker, and `common[39] = 0x01` toggling `common[54] & 0x02` (`haptic_lpf_active`). | Plug 3.5mm headset into USB DualSense with Live Haptics active; verify clean stereo headset audio, 0 mono speaker buzz & LPF echo bit. |
| **HW-08** | Court 3B (`T1-HW-03/04`) | Physical `Feature 0x20` board revision decoding (`BDM-010..060R/M/X` / `Edge`) and official Sony Charging Station `plug_byte & 0x40` 2s-debounced Dock Auto-Sleep. | Verify board revision matches printed box label and (if dock owned) verify placing pad on dock disarms triggers after 2s & wakes on lift-off. |
| **HW-09** | Court 3B (`T1-WIN-01/03`) | Live Windows 11 taskbar Light/Dark dynamic HiDPI tray icon switching, single-click open, `Пауза моста` disarm, and PC Sleep -> Resume auto-recovery (plus OBS CEF `?blur=0` compositing). | Switch Win11 Light/Dark taskbar theme, single-click tray icon, sleep & wake PC, verify automatic WASAPI+HID recovery and zero OBS frame hitch. |
