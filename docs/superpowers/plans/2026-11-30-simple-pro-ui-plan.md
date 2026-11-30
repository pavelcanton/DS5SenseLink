# Simple («Простой») vs Pro UI & Plug-and-Play Automation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the complete **«Простой» (Simple) vs Pro** UI mode with Dark/Light PS5 Minimal theming, adaptive live DualSense visualization, and the full **Plug-and-Play semi-automatic suite (`BUG-1..3`, `P1..P11`, and Standalone Custom Game Folders)** while keeping all 9 Pro tabs, safety invariants, and tight LOC/CSP budgets 100% green.

**Architecture:** Modular hybrid layer — isolate runtime state machines into `core/_runtime/{_easy_preset,_auto_chains}.py`, passive Win 11 sensors into `transport/_win32_enum.py` and `audio/_session_probe.py`, atomic REST endpoints into `web/routes_easy.py` (wired via `web/routes_fw3.py` so `server.py` adds `0L`), and the CSP-clean Simple UI into flat `web/static/{easy_theme.css,easy_games_ui.js,easy_ui.js}` (`+3L` in `index.html`, `+4L` in `app.js`).

**Tech Stack:** Python 3.11+ (3.13 verified), `aiohttp`, Pydantic v2 (`extra="forbid"`), pure `ctypes` Win32/COM/SetupAPI (`LOAD_LIBRARY_SEARCH_SYSTEM32`), stdlib `winreg`, vanilla ES2022 JS (`node --check`), pure CSS custom properties, `pytest`, `hypothesis`, Playwright (`channel="msedge"`), PyInstaller.

**Spec:** [docs/superpowers/specs/2026-11-30-simple-pro-ui-design.md](../specs/2026-11-30-simple-pro-ui-design.md)

## Global Constraints

- Zero new runtime or dev dependencies; `mypy --strict` (0 errors), `ruff` (0 errors), `uvx semgrep` (0 findings), `pytest --cov=src/dualsense_bridge --cov-branch --cov-fail-under=95` (0 failed, 0 skipped with EXE built).
- Safety invariants: Zero-Driver, Zero-Flash, Zero-PII, Zero-`SendInput`, Zero `OpenProcess` on anti-cheat games for audio discovery, Port `3240` hard-blocked, `127.0.0.1` loopback only, Trigger Opcode Firewall (`0xFC–0xFE` & unofficial opcodes blocked by default), `yield_active` supremacy, mid-pull release gate (`r2 < 16`).
- `deslop-please` & LOC/AST caps: every new/modified Python function `< 50L`, nesting `<= 4`, `0` `assert` in `src/`, `0` `type: ignore` in `web/`, `core/*.py == 17`, `server.py < 720L` (`+0L`), `engine.py < 680L` (`+0L`), `_fw3_runtime.py < 420L`, `_snapshot.py < 420L`, `routes_fw3.py < 480L`, `index.html < 795L` (`+3L` -> `794L`), `app.js < 798L` (`+4L` -> `794L`), all flat `web/static/*.{js,css}` `< 800L`.
- Strict CSP: `0` `.style.*`, `0` `innerHTML`, `0` inline `<style>`/`<script>`/`on*`; unique DOM IDs; WCAG 2.2 AA `>= 4.5:1` in Dark & Light + `forced-colors: active`.
- Always set `$env:COVERAGE_FILE = "$env:TEMP\cov_v06.db"` during tests so `.coverage` never dirties git.

## Review Focus

- **Bool-as-int / NaN / OOB slider or path-injection inputs (`POST /api/easy/preset`, `/api/easy/scan-dirs`, `/api/mods/smart-install`):** Must fail closed with HTTP `400` without mutating engine state or touching symlink/reparse/system/UNC directories (pinned in Tasks 5 & 7).
- **`yield_active` supremacy & mid-pull gear protection (`r2 >= 16`) across `P1`, `P10`, `feel-test`, and preset swaps:** Neither auto-haptics, `Mute` chords, `feel-test`, nor `fps`/`eco` preset swaps may write HID/VCM during native USB yield or snap R2 while `r2 >= 16` (pinned in Tasks 3 & 4).
- **COM / `CM_Register_Notification` / `IMMNotificationClient` teardown & deadlock safety:** Callbacks MUST never call COM synchronously or `CM_Unregister_Notification` from inside the callback, MUST pin ctypes refs, and MUST fail closed on non-Windows/errors with zero PII (pinned in Task 2).
- **Couch Mode (`P10` + `P11`) forced OFF by default + focus-gated & corrupted `localStorage`:** Both `P10` controller chords and `P11` gamepad UI navigation MUST start strictly disabled (`False`) until the user explicitly opens the **«🛋️ Управление с дивана»** guide button and enables them; when enabled, UI nav MUST still ignore inputs whenever `!document.hasFocus()`, and invalid `dsb_ui_mode`/`dsb_theme`/`?mode=` values MUST fail closed to `simple`/`dark` with `0` console/page/CSP errors (pinned in Tasks 4 & 9).
- **BT→USB/`DS5Dongle` hot-plug audio race (`BUG-1`) & paused capture idle CPU (`P1`):** Reconnecting USB/dongle before Win 11 finishes USB audio PnP MUST stay in `usb_4ch` retry (never fall back to `mock`), and paused haptics MUST close capture & sleep at `0%` idle CPU (pinned in Tasks 1 & 3).

---

### Task 1: Core Bug Fixes (`BUG-1..3`) & Built-In Profile `haptics_dsp` Defaults

**Files:**
- Modify: `src/dualsense_bridge/audio/live_stream.py:215-248` (`BUG-1`)
- Modify: `src/dualsense_bridge/web/static/catalog_ui.js:5-20` (`BUG-2`)
- Modify: `src/dualsense_bridge/web/routes_mods.py:195-210,455-490` (`BUG-3`)
- Modify: `src/dualsense_bridge/core/profiles.py:350-468` (tuned `haptics_dsp` defaults)
- Test: `tests/test_pnp_automation.py` (create)

**Interfaces:**
- Consumes: `HapticsDspOverrideModel` in `core/profiles.py`, `validate_safe_game_dir()` in `mods/_installer_paths.py`.
- Produces: reliable `("auto", "usb") -> "usb_4ch"` resolution in `audio/live_stream.py`, valid `DEFAULT_PROFILE_OPTIONS` matching `BUILTIN_PROFILES`, Zero-PII public dicts in `routes_mods.py` (no raw `target_dir`/`install_dir` leaked), and tuned `haptics_dsp` defaults on `fps_shooter`, `racing_sim`, `survival_horror`, `bow_adventure`, `tlou_stealth`, `action_rpg`, `melee_souls`, `rdr2_western`.

- [ ] **Step 1: Write failing regression tests in `tests/test_pnp_automation.py`**
  - `test_bug1_usb_auto_sink_never_falls_back_to_mock_during_pnp_delay()`
  - `test_bug2_catalog_ui_default_profile_ids_exist_in_builtin_profiles()`
  - `test_bug3_routes_mods_public_payloads_strip_raw_host_paths()`
  - `test_builtin_profiles_have_valid_tuned_haptics_dsp_overrides()`
- [ ] **Step 2: Run targeted pytest to confirm failures**
  Run: `.venv\Scripts\python.exe -m pytest -q --no-cov tests/test_pnp_automation.py` -> Expected: FAIL.
- [ ] **Step 3: Implement all 4 surgical fixes cleanly (preserving LOC/AST caps & existing tests)**
- [ ] **Step 4: Re-run tests + `ruff` + `mypy --strict` + `node --check`**
  Run: `.venv\Scripts\python.exe -m pytest -q --no-cov tests/test_pnp_automation.py tests/test_live_audio_and_yield.py tests/test_web_and_cli.py tests/test_w5_features.py` -> Expected: PASS.
- [ ] **Step 5: Commit**
  `git commit -m "fix(audio,web,core): resolve USB PnP mock fallback, stale profile IDs, mod path PII, and default haptics_dsp"`

---

### Task 2: Passive `DS5Dongle`/Pico (`VID_2E8A`) & Win 11 Event-Driven Hardware/Audio Sensors (`P2`, `P4`)

**Files:**
- Modify: `src/dualsense_bridge/transport/_win32_enum.py` (`239L`)
- Create: `src/dualsense_bridge/audio/_session_probe.py` (`< 260L`, pure `ctypes` COM)
- Modify: `src/dualsense_bridge/doctor/conflicts.py` (`681L`)
- Test: `tests/test_pnp_automation.py` (append Part 2)

**Interfaces:**
- Consumes: `wasapi_com.py` COM vtable/RAII helpers (`com_release`, `IID_IAGILE_OBJECT`, `is_dualsense_instance_id`), `process_loopback.py` Toolhelp32 basename map (`CreateToolhelp32Snapshot`, zero `OpenProcess` on games!).
- Produces:
  - `DongleProbeStatus` (frozen) & `probe_ds5_dongle_status(*, hid_devices=None, usb_markers=None) -> DongleProbeStatus` (`connection_kind: Literal["usb_or_dongle", "bluetooth", "pico_bootsel", "none"]`, Zero-PII `to_public_dict()`).
  - `DeviceArrivalWatcher` (`cfgmgr32.dll!CM_Register_Notification` on `GUID_DEVINTERFACE_HID` + `GUID_DEVINTERFACE_AUDIO_RENDER`, pinned callback, zero HWND, safe `start(on_event)` / `stop()` never unregistering inside callback).
  - `ActiveAudioSession` (frozen: `pid: int`, `exe_name: str`, `peak: float`, `muted: bool`) & `list_active_audio_sessions() -> tuple[ActiveAudioSession, ...]` via `IAudioSessionManager2` + `IAudioMeterInformation` + `ISimpleAudioVolume` (Zero-PII: never reads `SessionIdentifier`/`IconPath`/`DisplayName`).
  - `DefaultAudioHijackWatcher` (`IMMNotificationClient::OnDefaultDeviceChanged` + `OnDeviceStateChanged`, async signal only — zero synchronous COM inside callback!).
  - `check_ds5_dongle_readiness()`, `check_special_k_padwave_conflicts()`, and live `catalog_games` param in `audit_steam_input_conflicts()` in `doctor/conflicts.py`.

- [ ] **Step 1: Write failing unit/fault-injection tests for `DongleProbeStatus`, `DeviceArrivalWatcher`, `list_active_audio_sessions`, `DefaultAudioHijackWatcher`, and `conflicts.py` extensions (including Zero-PII & non-Windows/OSError fail-closed)**
- [ ] **Step 2: Run targeted pytest to confirm failures**
- [ ] **Step 3: Implement `_win32_enum.py`, `audio/_session_probe.py`, and `doctor/conflicts.py` additions (`< 50L` funcs, nest `<= 4`, System32-pinned DLLs)**
- [ ] **Step 4: Run targeted tests + live Win 11 `probe_ds5_dongle_status()` & `list_active_audio_sessions()` smoke + `ruff` + `mypy --strict`**
- [ ] **Step 5: Commit**
  `git commit -m "feat(transport,audio,doctor): add passive DS5Dongle/Pico probe, CM hotplug, COM audio-session discovery, and hijack watcher"`

---

### Task 3: Easy Preset Controller & Zero-Touch Runtime Automation Chains (`P1`, `P2`, `P3`, `P4`)

**Files:**
- Create: `src/dualsense_bridge/core/_runtime/_easy_preset.py` (`< 340L`)
- Create: `src/dualsense_bridge/core/_runtime/_auto_chains.py` (`< 380L`)
- Modify: `src/dualsense_bridge/audio/live_stream.py` (close capture & sleep on `ctx.wake` while paused -> `0%` idle CPU; stay `< 791L`!)
- Modify: `src/dualsense_bridge/telemetry/receivers.py` (optional `sources: frozenset[str] | None` filter to bind ONLY active game's UDP port)
- Modify: `src/dualsense_bridge/core/win32_tray.py` (`show_notification()` with `NIF_INFO | NIIF_RESPECT_QUIET_TIME | NIIF_NOSOUND` + `NIN_BALLOONUSERCLICK` + `HKCU\...\Run` stdlib `winreg` autostart helper)
- Modify: `src/dualsense_bridge/core/_runtime/_hid_async.py` (wire `DeviceArrivalWatcher` + `_auto_chains` + background `T3` multi-pad `scan_controllers()` + BT→USB upgrade; stay `< 620L`!)
- Modify: `src/dualsense_bridge/core/_runtime/_fw3_runtime.py` (`+4L`, `< 420L`), `core/_runtime/_snapshot.py` (`+2L`, `< 420L`), `cli.py` (frozen double-click default `["serve", "--tray"]`; stay `< 700L`!)
- Test: `tests/test_pnp_automation.py` (append Part 3)

**Interfaces:**
- Consumes: Task 2 sensors (`DeviceArrivalWatcher`, `list_active_audio_sessions`, `DefaultAudioHijackWatcher`, `run_conflict_checks`), `TRIGGER_PRESETS`, `DualSenseWorkbenchEngine` methods.
- Produces:
  - `EasyPresetId = Literal["auto", "fps", "race", "story", "eco"]`, `EasyModeState`, `scale_trigger_effect(effect, strength_pct)` (always `allow_unofficial=False`, `0% -> off`), `EasyPresetController` (`get_state`, `apply_preset`, `run_feel_test` with `1.0s` cooldown + `yield_active` & `r2 >= 16` suppression).
  - `AutoAutomationChains`: (a) `P1` auto-start/idle-pause Live Haptics (`_haptics_auto_owned` flag so manual Start/Stop wins), (b) `P2` active audio-session `F7` attach for unlisted games + BT→USB promotion + background `T3` P2–P4 scan, (c) `P3` auto-start single-source telemetry & auto-DSU `:26760` on emulator launch (`cemu`/`dolphin`/`ryujinx`/`yuzu`/`eden`/`citron`/`rpcs3`) + auto-stop on PID exit, (d) `P4`/`P5` debounced conflict check on connect/game launch + **proactive uninstalled DualSense mod suggestion** when a non-native catalog game launches (deduped once per session & respecting persisted per-game `dismissed_mod_suggestions`!) -> quiet Win 11 tray balloon + cached summary for Simple UI `ПК готов ✓` & mod-offer banner, plus `get_autostart_enabled()` / `set_autostart_enabled(bool)` (`HKCU\...\Run`, port `3240` blocked).

- [ ] **Step 1: Write failing tests for all 5 Easy presets, `scale_trigger_effect` firewall, `run_feel_test` guards, `P1` auto-haptics lifecycle + `0%` paused capture, `P2` audio-session `F7` & BT→USB promotion, `P3` single-port auto-telemetry & auto-DSU emulator lifecycle, and `P4` deduped tray toasts + `HKCU\Run` autostart**
- [ ] **Step 2: Run targeted pytest to confirm failures**
- [ ] **Step 3: Implement `_easy_preset.py`, `_auto_chains.py`, and surgical hooks in `live_stream.py`, `receivers.py`, `win32_tray.py`, `_hid_async.py`, `_fw3_runtime.py`, `_snapshot.py`, `cli.py`**
- [ ] **Step 4: Run targeted tests + AST/LOC invariant test (`test_fw3_integration.py`) + `ruff` + `mypy --strict`**
- [ ] **Step 5: Commit**
  `git commit -m "feat(core,audio,telemetry): add EasyPresetController and P1-P4 zero-touch Plug-and-Play automation chains"`

---

### Task 4: Collision-Free Controller Chords & Hardware-Native Lightbar/VCM Feedback (`P10`, Zero `SendInput`)

**Files:**
- Modify: `src/dualsense_bridge/core/hardware_deck.py`
- Modify: `src/dualsense_bridge/core/led_effects.py`
- Modify: `src/dualsense_bridge/core/_runtime/_fw2_runtime.py` (stay `< 420L`!)
- Test: `tests/test_pnp_automation.py` (append Part 4)

**Interfaces:**
- Consumes: `EasyPresetController` (Task 3), `HardwareDeckConfig` & `buttons_2 & 0x04` (Mute) / Edge `Fn`, `DynamicLightbarEngine`.
- Produces:
  - **Strictly OFF by default (`chords_enabled: bool = False`):** `Mute`-hold chords (`Mute+D-Pad ←/→` cycle 5 Easy modes, `Mute+D-Pad ↑/↓` adjust haptics gain / OS volume, `Mute+Touchpad` toggle Live Haptics, `Mute+Options` 1.5s hold -> BT-only clean ACL disconnect; Edge `Fn+D-Pad ←/→`) are inactive until explicitly enabled via the launcher's Couch Mode guide; set `mute_long_fired=True` on chord hit so release never leaks mic/master mute.
  - `trigger_mode_flash(mode_id)` in `led_effects.py` producing a 0.4s Lightbar color pulse (Cyan=Auto, Red=FPS, Amber=Race, Violet=Story, Green=Eco/Yield) + gentle VCM micro-tap (strictly suppressed when `yield_active=True` or `r2 >= 16`).

- [ ] **Step 1: Write failing tests proving chords are strictly OFF by default (0 actions fired when disabled), opt-in Mute-hold chord dispatch, zero mic-mute bleed on release, Edge `Fn+D-Pad ←/→`, `yield_active` complete suppression, and 0.4s Lightbar pulse decay**
- [ ] **Step 2: Run targeted pytest to confirm failures**
- [ ] **Step 3: Implement chords & Lightbar flash cleanly (zero `SendInput`, `< 50L` funcs, `_fw2_runtime.py < 420L`)**
- [ ] **Step 4: Run targeted tests + `test_fw2_integration.py` + `test_r2_core_features.py` + `ruff` + `mypy --strict`**
- [ ] **Step 5: Commit**
  `git commit -m "feat(core): add collision-free Mute-hold controller chords and Lightbar/VCM mode feedback"`

---

### Task 5: Multi-Launcher Scanner, Standalone Custom Game Folders & 2025–2026 Catalogs (`P7`, `P8`)

**Files:**
- Modify: `src/dualsense_bridge/core/game_scanner.py`
- Modify: `src/dualsense_bridge/core/catalog_sync.py` (persist validated `user_scan_dirs` in `user_data_dir`)
- Modify: `src/dualsense_bridge/data/games_catalog.json` (curated 2025–2026 native USB + non-native PC hits + emulators with `passthrough_mode="dsu"`)
- Modify: `src/dualsense_bridge/data/mods_catalog.json` (active DSX/DualSense mods + optional `requires` + pin `awalol_ds5dongle` `v0.8.0` SHA-256)
- Modify: `src/dualsense_bridge/mods/catalog.py` (optional `requires: tuple[str, ...] = ()`)
- Test: `tests/test_pnp_automation.py` (append Part 5) & `tests/test_catalog_sync.py`

**Interfaces:**
- Consumes: `_resolve_local_dir`, `_scan_dir_for_catalog_exe`, `validate_safe_game_dir`, `loads_strict_json`.
- Produces:
  - Enriched `InstalledGame` dataclass (`game_id`, `name`, `launcher`, `exe_name`, `steam_app_id`, `passthrough_mode`, `profile_id`, `category`, plus internal server-only `install_dir` excluded from `to_public_dict()`).
  - Read-only Zero-PII scanners for **Xbox/Game Pass** (`GamingServices` + `MicrosoftGame.config` entity-safe XML), **GOG Galaxy** (HKLM + `goggame-*.info`, NEVER `galaxy-2.0.db`), **Ubisoft Connect**, **EA App**, **Heroic** (`installed.json` only, NEVER `user.json`/`config.json`), **Battle.net** (`Uninstall` HKLM only), AND **Standalone / Custom Local Game Folders** (`user_scan_dirs`, bounded depth `<= 3`, rejecting system roots, UNC, symlinks, and NTFS junctions).

- [ ] **Step 1: Write failing tests for all 6 new launchers, Standalone Custom Game Folders (including symlink/junction/system-dir/depth>3 rejection), enriched `InstalledGame.to_public_dict()` (Zero-PII), and updated catalog schema validation (`test_catalog_sync.py`)**
- [ ] **Step 2: Run targeted pytest to confirm failures**
- [ ] **Step 3: Implement scanner extensions, `user_scan_dirs` persistence, and curated 2025–2026 catalog/mod entries**
- [ ] **Step 4: Run `tests/test_pnp_automation.py` + `tests/test_catalog_sync.py` + `tests/test_core_and_doctor.py` + `ruff` + `mypy --strict`**
- [ ] **Step 5: Commit**
  `git commit -m "feat(core,data): add multi-launcher & standalone folder scanning and 2025-2026 DualSense catalogs"`

---

### Task 6: Installed Mod Patch-Health Verification, Atomic Updates & NexusMods Auto-ID Matcher (`P5` backend)

**Files:**
- Modify: `src/dualsense_bridge/mods/downloader.py` (store `version`/`release_tag`, add `match_nexus_mod_id_from_filename()`)
- Modify: `src/dualsense_bridge/mods/installer.py` (store `version`, add `verify_installed_health()`, add atomic `update_installed_mod()` with rollback fallback)
- Test: `tests/test_pnp_automation.py` (append Part 6) & `tests/test_mods_hub.py`

**Interfaces:**
- Consumes: `ModCatalog`, `validate_safe_game_dir()`, `inspect_zip_members()`, `_assert_no_symlink_target()`.
- Produces:
  - `ModHealthStatus` (frozen: `mod_id`, `game_id`, `healthy: bool`, `missing_files_count: int`, `backup_intact: bool`, `yield_or_dsx_ready: bool`, `to_public_dict()` — Zero-PII, no absolute paths!).
  - `verify_installed_health(mod_id=None) -> list[ModHealthStatus]` (flags files wiped by game patches!).
  - `match_nexus_mod_id_from_filename(filename: str, catalog: ModCatalog) -> str | None` (e.g. `RDR2 PS Icons-660-1-2.zip` -> `nexus_rdr2_ps_icons`).
  - `atomic_update_mod(...)` (`uninstall -> download -> install` with rollback restore on failure; never auto-executes `.exe`/`.rar`/`.uf2`).

- [ ] **Step 1: Write failing tests simulating a Steam patch wiping an installed mod file (`healthy=False`, `missing_files_count==1`), Nexus filename auto-matching, and atomic update rollback on simulated download/install failure**
- [ ] **Step 2: Run targeted pytest to confirm failures**
- [ ] **Step 3: Implement `verify_installed_health`, `match_nexus_mod_id_from_filename`, and `atomic_update_mod` cleanly**
- [ ] **Step 4: Run `tests/test_pnp_automation.py` + `tests/test_mods_hub.py` + `tests/test_r2_mods_dsx.py` + `ruff` + `mypy --strict`**
- [ ] **Step 5: Commit**
  `git commit -m "feat(mods): add post-patch mod health check, atomic 1-click updates, and Nexus filename auto-matcher"`

---

### Task 7: Atomic REST Router `web/routes_easy.py` & `ctl easy preset` (`P5`, `P6`, `P9`)

**Files:**
- Create: `src/dualsense_bridge/web/routes_easy.py` (`< 380L`, `0` `type: ignore`)
- Modify: `src/dualsense_bridge/web/routes_fw3.py` (`+4L` calling `register_easy_routes(...)`, stays `< 480L`; `server.py` `+0L`!)
- Modify: `src/dualsense_bridge/web/client.py` (`+18L` adding `ctl easy preset <mode>`, preserving `PERF-07` 0-heavy-import gate!)
- Test: `tests/test_pnp_automation.py` (append Part 7 live `aiohttp` + `ctl` tests)

**Interfaces:**
- Consumes: Tasks 2–6 controllers/services, `read_json_object()`, `json_error()`, CSRF/Origin middleware.
- Produces:
  - `GET /api/easy/status` (`easy`, `dongle`, `is_mock`, `connected`, `conflicts`, `autostart_enabled`, `unknown_game_candidate`, `mod_suggestion` for active non-native game with uninstalled DualSense mod, `scan_dirs_count` — 100% Zero-PII)
  - `POST /api/easy/dismiss-mod-hint` (persists `game_id` into `dismissed_mod_suggestions` so «Не напоминать для этой игры» is remembered across restarts)
  - `POST /api/easy/preset` (strict Pydantic `extra="forbid"`, `StrictInt` rejecting `bool`, `0..100` bounds)
  - `POST /api/easy/feel-test` (CSRF + `1.0s` cooldown + `yield_active` & `r2 >= 16` guard)
  - `GET /api/easy/games/smart` (installed games joined with matching mods, mod health, per-AppID Steam Input status, recommended Feel preset — Zero-PII)
  - `POST /api/easy/learn-game` (persists unknown `.exe` as `fps`/`race`/`story`/`native_usb`/`ignore` -> hot-reloads `GameDetector`)
  - `POST /api/mods/smart-install` (server-side `game_id -> validated install_dir`, chains download->install for Tier-1 `.zip` + auto-enables `direct_hid_yield` when needed)
  - `GET /api/mods/health`, `GET /api/mods/updates`, `GET/POST /api/easy/autostart`, `GET/POST/DELETE /api/easy/scan-dirs` (validates custom local folders fail-closed!)
  - CLI `dualsense-bridge ctl easy preset <auto|fps|race|story|eco>`

- [ ] **Step 1: Write failing live `aiohttp` & CLI tests covering CSRF, bool-as-int/OOB rejection, cooldown, smart-install Zero-PII, learn-game hot-reload, scan-dirs reparse/system rejection, and `PERF-07` cold import of `web.client`**
- [ ] **Step 2: Run targeted pytest to confirm failures**
- [ ] **Step 3: Implement `web/routes_easy.py`, register in `routes_fw3.py`, and add `ctl easy preset` in `web/client.py`**
- [ ] **Step 4: Run `tests/test_pnp_automation.py` + `tests/test_w5_perf_regressions.py` + `tests/test_w5_features.py` + `tests/test_fw3_integration.py` + `ruff` + `mypy --strict` + `semgrep`**
- [ ] **Step 5: Commit**
  `git commit -m "feat(web,cli): add /api/easy/* Plug-and-Play endpoints, smart mod install, learn-game, and ctl easy preset"`

---

### Task 8: PS5 Minimal Dark/Light Theme CSS (`easy_theme.css`) & Minimal `index.html` / `app.js` Hooks

**Files:**
- Create: `src/dualsense_bridge/web/static/easy_theme.css` (`< 620L`)
- Modify: `src/dualsense_bridge/web/static/index.html` (`+3L` -> `794L < 795L`: `<link easy_theme.css>`, `<script defer easy_games_ui.js>`, `<script defer easy_ui.js>`)
- Modify: `src/dualsense_bridge/web/static/app.js` (`+4L` -> `794L < 798L`: broadcast snapshot to `window.DSB_EASY.onSnapshot` + expose `window.DSB_API`)
- Test: verified together with Task 9 in `tests/test_easy_mode_ui.py` & `tests/test_w3_ui_static.py`

**Interfaces:**
- Consumes: existing `styles.css` & `theme_polish.css` tokens.
- Produces:
  - `html[data-ui-mode="simple"]` / `html[data-ui-mode="pro"]` zero-reload visibility switching.
  - `html[data-theme="dark"]` & `html[data-theme="light"]` WCAG 2.2 AA (`>= 4.5:1`) palettes + `@media (forced-colors: active)` + `@media (prefers-reduced-motion: reduce)` + gamepad focus ring (`.gp-focus`) styling.

- [ ] **Step 1: Verify exact line counts (`index.html == 791L`, `app.js == 790L`)**
- [ ] **Step 2: Create `web/static/easy_theme.css` and apply the `+3L` `index.html` & `+4L` `app.js` hooks**
- [ ] **Step 3: Verify `index.html < 795L` (`794L`) and `app.js < 798L` (`794L`)**

---

### Task 9: Unified Simple Mode Frontend (`easy_ui.js` + `easy_games_ui.js`) & Edge Playwright E2E (`P5`, `P6`, `P9`, `P11`)

**Files:**
- Create: `src/dualsense_bridge/web/static/easy_games_ui.js` (`< 560L`, `0` `.style.*`, `0` `innerHTML`)
- Create: `src/dualsense_bridge/web/static/easy_ui.js` (`< 660L`, `0` `.style.*`, `0` `innerHTML`)
- Create: `tests/test_easy_mode_ui.py` (CSP/LOC/DOM-ID/`node --check` + live headless Edge Playwright E2E)

**Interfaces:**
- Consumes: `window.DSB_API`, `window.DSB_EASY.onSnapshot`, `/api/easy/*`, `/api/mods/*`, `/api/recipes/*`.
- Produces:
  - `easy_ui.js`: Topbar `⚡ Простой | 🛠️ Pro` switcher (`localStorage["dsb_ui_mode"]`, default `simple`, `?mode=` override), `🌙 / ☀️` theme toggle (`localStorage["dsb_theme"]`), quiet `ПК готов ✓` pill + expandable conflict banner (with `ms-settings:sound` & `steam://nav/games/details/<AppID>` guidance), **Smart Waiting + 3-state `DS5Dongle` Pico 2 W card** + hidden `Demo / Mock` button, **Adaptive Live DualSense SVG** (live Lightbar `stroke`, live L2/R2 `%` + `<progress>` + `FEAT-04` `S0..S9` badge, live pressed buttons & stick movement — strictly via `setAttribute`/`classList`/`textContent`), Master `Автоподстройка` & `Запуск с Windows` toggles, 5 Feel Mode tiles, 2 sliders + `⚡ Тест в руках`, `DSB1:` 1-click Copy/Paste/`#recipe=` chip, and an explicit **`🛋️ Управление с дивана (выкл)` button** that opens an interactive **Cheat-Sheet / Guide panel** (listing all `Mute+...` chords & UI buttons) where the user can opt in to `P10` chords and/or `P11` Focus-Gated Gamepad Navigation (both forced **OFF by default**, and `P11` always blocked when `!document.hasFocus()`).
  - `easy_games_ui.js`: Smart Game Hub (`↻ Найти игры`, `+ Своя игра`, **Custom Local Game Folders** drawer for standalone/non-launcher games, **Unknown Game 1-click learning banner**, **proactive «✨ Доступен DualSense-мод» offer banner** with unlocked-perks summary + 1-click install / *«Не напоминать»*, per-game inline SHA-256 Mod Install/Update/Health/Rollback drawer, **NexusMods Drag-and-Drop Dropzone**, and Steam/Playnite `ctl` snippet copy button).

- [ ] **Step 1: Write failing static CSP/WCAG/LOC + live headless Edge Playwright E2E tests in `tests/test_easy_mode_ui.py`**
  - Verify default Simple mode, corrupted `localStorage` & `?mode=<script>` fail-closed, Smart Waiting + Pico 2 W 3-state card, Demo/Mock toggle -> live L2/R2 `%` + button highlight + `FEAT-04` stop updates, FPS preset + sliders + Feel Test -> backend state parity, Light <-> Dark computed WCAG contrast `>= 4.5:1`, Unknown Game learning prompt, inline Mod drawer + Custom Folders, Couch Mode (`P10`/`P11`) forced OFF by default until opening the **`🛋️ Управление с дивана`** guide and enabling it (+ blocked on `!document.hasFocus()`), zero-reload `Простой ↔ Pro` switch preserving all 9 Pro tabs, and **0 CSP / console / page / network errors**.
- [ ] **Step 2: Run targeted pytest to confirm failures**
- [ ] **Step 3: Implement `easy_games_ui.js` and `easy_ui.js` (strictly `document.createElement`/`createElementNS`, `textContent`, `classList`, `dataset`, `setAttribute` — ZERO `.style.*`, ZERO `innerHTML`)**
- [ ] **Step 4: Run `tests/test_easy_mode_ui.py` + `tests/test_w3_ui_static.py` + `tests/test_r2_ui_beauty.py` + `tests/test_w6_adversarial.py` + `node --check` on ALL `web/static/*.js`**
- [ ] **Step 5: Commit**
  `git commit -m "feat(ui): add unified Simple/Pro UI, Dark/Light themes, adaptive DualSense, Game/Mod hub, and couch gamepad nav"`

---

### Task 10: Full-Repo Gates, Refreshed Screenshots, Docs & Fresh Win 11 `DualSenseBridge.exe`

**Files:**
- Create/Update: `docs/screenshots/easy_mode_dark.png`, `docs/screenshots/easy_mode_light.png` + refresh 12 Pro screenshots via `?mode=pro`
- Modify: `README.md`, `README.en.md`, `docs/ARCHITECTURE_AND_ROADMAP.md`, `docs/WIN11_MIGRATION_AND_SETUP.md`
- Build: `dist/DualSenseBridge.exe` via `scripts/build_exe.py`

- [ ] **Step 1: Capture `easy_mode_dark.png`, `easy_mode_light.png`, and refreshed Pro screenshots via headless Edge Playwright; verify PNG headers, CRC-32, IHDR, pixel variance, and Zero-PII programmatically (NEVER `read_file` on `.png`!)**
- [ ] **Step 2: Update `README.md`, `README.en.md`, `docs/ARCHITECTURE_AND_ROADMAP.md`, and `docs/WIN11_MIGRATION_AND_SETUP.md` (0 broken links, 0 host PII)**
- [ ] **Step 3: Build fresh Win 11 `dist/DualSenseBridge.exe` & run ALL release gates**
  1. `.venv\Scripts\python.exe scripts/build_exe.py` (fresh EXE + live CLI/HTTP/CSRF/WS/double-click smoke + SHA-256)
  2. `$env:COVERAGE_FILE = "$env:TEMP\cov_v06_final.db"; .venv\Scripts\python.exe -m pytest -q --cov=src/dualsense_bridge --cov-branch --cov-fail-under=95` (**0 failed, 0 skipped!**)
  3. `.venv\Scripts\python.exe -m ruff check src tests run.py scripts` (**0 errors**)
  4. `.venv\Scripts\python.exe -m mypy --strict --explicit-package-bases src tests run.py scripts` (**0 errors**)
  5. `Get-ChildItem src\dualsense_bridge\web\static\*.js | ForEach-Object { node --check $_.FullName }` (**all clean**)
  6. `uvx semgrep --no-git-ignore --error --config p/security-audit --config p/secrets --config p/github-actions src run.py scripts .github` (**0 findings**)
  7. `.venv\Scripts\python.exe run.py doctor --json` & `probe-hid` (**0 PII, exit 0**)
- [ ] **Step 4: Commit docs & screenshots cleanly**
  `git commit -m "docs: add Simple/Pro UI and Plug-and-Play automation guide with refreshed Win11 screenshots"`
