# DualSense Bridge v0.6.3 — Full-Button Audit & Hardware-Arrival Readiness Spec

**Date:** 2026-12-01  
**Baseline Commit:** `a878162` (`v0.6.2`)  
**Decision Process:** 4 independent Wave-0 read-only scouts (`audit-ui-nomock`, `audit-ui-mock`, `audit-hw-ready`, `audit-sec-arch`; 540 live controls exercised on built `dist/DualSenseBridge.exe`, 20 verified PNG screenshots, Win11 Build 26300 live WASAPI/HID probes, 90 REST/WS routes fuzzed) adjudicated by a 2-judge Scout Court (`scout-court-1` `#376` + `scout-court-2` `#375`, 2/2 consensus, zero user interview per request).

---

## 1. Goals & Scope (`v0.6.3`)

Make `DualSenseBridge.exe` 100% rock-solid for physical **DualSense (USB-C / Bluetooth)** + **Raspberry Pi Pico 2 W (`DS5Dongle` `v0.8.0`)** hardware arrival, eliminate every remaining Standby/Mock leak and button edge-case found across 540 live UI controls, and close all P1/P2 API security & atomicity gaps while preserving every project invariant.

### Mandatory Invariants (Zero Exceptions)
- **Safety:** Zero-Driver, Zero-Flash, Zero-PII, Zero-`SendInput`, Zero `OpenProcess` on games, Port `3240` blocked, `127.0.0.1` loopback-only, Trigger Opcode Firewall, `yield_active` supremacy, `r2 >= 16` mid-pull guard, Couch Mode (`P10`/`P11`) OFF by default.
- **CSP & Static Hygiene:** Exact `19` flat files in `src/dualsense_bridge/web/static/` (0 subdirs), `0` `.style.*`, `0` `innerHTML`/`outerHTML`/`insertAdjacentHTML`, `0` inline event handlers.
- **Structural & LOC Caps (`deslop-please`):**
  - `src/dualsense_bridge/core/*.py == 17` exact
  - `src/dualsense_bridge/core/engine.py <= 679L` (currently 678L -> 0 net new lines)
  - `src/dualsense_bridge/core/_runtime/_hid_async.py < 620L` (currently 619L)
  - `src/dualsense_bridge/core/_runtime/_fw2_runtime.py <= 419L` (currently 419L)
  - `src/dualsense_bridge/core/_runtime/_fw3_runtime.py <= 419L` (currently 417L)
  - `src/dualsense_bridge/core/hardware_deck.py < 450L` (currently 448L)
  - `src/dualsense_bridge/audio/live_stream.py < 791L` (UNTOUCHED)
  - `src/dualsense_bridge/web/server.py <= 719L` (UNTOUCHED)
  - `src/dualsense_bridge/web/_easy_models.py < 480L` (currently 479L -> compact first)
  - `src/dualsense_bridge/web/routes_easy.py < 380L` (currently 356L)
  - `src/dualsense_bridge/core/catalog_sync.py <= 800L` (currently 793L)
  - `src/dualsense_bridge/web/static/index.html < 795L` (794L -> untouched until Wave 4 version bump)
  - `src/dualsense_bridge/web/static/app.js < 798L` (currently 793L)
  - `src/dualsense_bridge/web/static/easy_ui.js < 800L` (currently 797L -> compact SVG builder first)
  - `src/dualsense_bridge/web/static/pro_lab_ui.js < 560L` (currently 559L)
  - `src/dualsense_bridge/web/static/health_lab.js < 480L` (currently 430L)
  - All new/modified functions `< 50L`, nesting `<= 4`, `0` `assert` in `src/`, `0` `type: ignore` in `web/`.

---

## 2. Accepted Must-Fix Findings (24 Verified Items)

### P0 — Hardware-Arrival Blockers (2)
1. **Hot-plug watcher bring-up & conflict refresh unfreeze** (`_auto_chains.py`, `_hid_async.py`, `routes_easy.py`):
   - Starting in Standby (`explicit_mock=False`) skips `start_watchers()`, and `try_hotplug_reconnect` never starts `DeviceArrivalWatcher`/`DefaultAudioHijackWatcher` once physical DualSense arrives. Add `on_hotplug_connected(host)` in `_auto_chains.py` (starts watchers, wakes hijack check, upgrades `HardwareControlDeck` endpoint) and invoke from `try_hotplug_reconnect`.
   - In `routes_easy.py:_resolve_status_conflicts`, remove the `ok_count == 0 and warn_count == 0` freeze so `not engine.is_mock` uses `evaluate_debounced_conflicts` (10s debounce) continuously.
2. **P2 Auto-Audio Session dead-PID Process Loopback lock & manual-pin hijack** (`_auto_chains.py`, `_fw3_runtime.py`):
   - Add `_from_auto_follow: bool = False` on `_fw3_runtime.py:configure_process_loopback` (0 net LOC) so P2 auto-selection never sets `_manual_pin_pid`.
   - Respect `auto_follow_manual_override`; when `chosen is None` and `_last_f7_pid` is dead (`not is_win32_pid_alive`) or game exited with no active audio session, reset `_last_f7_pid = None` and call `configure_process_loopback(None, _from_auto_follow=True)`.

### P1 — High-Impact Hardware, Security, Integrity & UI Fixes (13)
3. **`GameDetector.last_foreground` cache** (`game_detector.py`, `_process_follow.py`, `_auto_chains.py`):
   - Cache `_last_foreground: ForegroundProcess | None` + `@property last_foreground` updated by both `detect_active_game()` and `detect_active_game_process()`; use `detect_active_game_process()` when `need_profile` is True; guard `fg_pid > 0`.
4. **Persist `direct_hid_yield_games` & clear on mod uninstall** (`_auto_chains.py`, `routes_easy.py`, `routes_mods.py`, `mods_catalog.json`):
   - Persist `direct_hid_yield_games` in `easy_prefs.json` via `AutoAutomationChains` methods; auto-seed on web app startup from `easy_prefs.json` + installed `direct_hid_yield` mods; clear `game_id` on `/api/mods/uninstall` when no direct-HID mods remain for that game; fix misleading auto-yield text on manual `.exe` mods (`tpetsas_control`, `tpetsas_dead_space`, `tpetsas_doom2016`).
5. **Upgrade `HardwareControlDeck` audio endpoint after Standby -> Hot-Plug** (`engine.py`, `_fw2_runtime.py`, `hardware_deck.py`, `_auto_chains.py`):
   - Track `_custom_ep` inline on `engine.py` (0 net LOC); add `set_audio_controller()` / `set_audio_endpoint()`; upgrade `MockAudioEndpointController` -> `create_default_audio_endpoint_controller()` inside `on_hotplug_connected(host)` when `not _explicit_mock and not is_mock and not _custom_ep`.
6. **Pico 2 W (`DS5Dongle` `v0.8.0`) UF2 metadata, non-BOOTSEL fix & pairing UX** (`_win32_enum.py`, `mods_catalog.json`, `_easy_models.py`, `easy_ui.js`):
   - Do not classify non-BOOTSEL `pico_usb` as `connection_kind="pico_bootsel"` (`elif pico_bootsel:` while preserving `pico_usb_detected=True` and USB/BT priority).
   - Pin real upstream `ds5-bridge-v0.8.0.uf2` + SHA-256 `f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441` + `uf2_url` (`https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0`).
   - Surface concurrent-DualSense `pico_bootsel_detected`, non-BOOTSEL replug-holding-BOOTSEL hint, post-flash pairing steps (`PS + Create/Share`, BOOTSEL click 30s scan, Web Config `https://ds5-0.8.awalol.eu.org`), and GitHub Releases link in `easy-dongle-card`.
7. **HTTP 500 `OverflowError` on huge integers (`10**309`) in float validators** (`profiles.py`, `_trigger_rules.py`, `_easy_preset.py`, `_process_follow.py`):
   - Catch `OverflowError` -> `ValueError` around `float(...)` so Pydantic returns clean `400`.
8. **Catalog validation on `/api/mods/upload-zip` & `/api/mods/install` + protected roots** (`routes_mods.py`, `_installer_paths.py`):
   - Non-fatal catalog lookup: if `mod_id` is in catalog, reject `hardware_dongle`/`requires_manual_exec`/non-`zip` (HTTP 400) and pass `expected_zip_sha256=entry.pinned_sha256`; unlisted IDs keep existing installer behavior.
   - Add `user_data_dir(create=False)` and `USERPROFILE/AppData/LocalLow` to `_get_protected_roots()`.
9. **Atomic reinstall & NexusMods staged-zip update in `/api/mods/smart-install`** (`mods/installer.py`, `routes_easy.py`):
   - Add `atomic_reinstall_staged_zip()` validating staged zip + `inspect_zip_members` + SHA-256 BEFORE touching disk, with backup-and-rollback on failure; route installed `nexusmods` updates (`update=True`) and all "Восстановить" (`update=False`) calls through it.
10. **Enforce `r2 >= 16` mid-pull guard on `auto_adapt=False`** (`_easy_preset.py`):
    - Defer `engine.set_auto_profile_enabled(False)` via `_pending_auto_adapt` whenever `r2 >= 16`, flushing in `poll_pending_release()` when `r2 < 16` and setting `r2_deferred=True`.
11. **`/overlay` Honest Standby** (`overlay.js`):
    - Mask `snap.is_mock && snap.explicit_mock === false` as `OFFLINE`, `BAT —`, `#334155`, L2/R2=0.
12. **Simple Mode `⚡ Тест в руках` honest `no_controller` handling** (`_easy_preset.py`, `easy_ui.js`):
    - Return `{"ok": False, "triggered": False, "reason": "no_controller", "preset": st.preset}` before cooldown when `not connected or (is_mock and not explicit_mock)`; for real HW, propagate `played is False`; update `test_v06_adversarial.py:627` to pass `explicit_mock=True`. Show Russian warn toast & Standby tooltip in UI.
13. **Simple Mode `+ Своя игра` visibility & delete** (`_easy_models.py`, `easy_games_ui.js`):
    - Include `source == "user"` games not in `scan_installed_games` with `launcher: "manual"`, `source: "user"`; render 1-click `Удалить` (`DELETE /api/catalog/games/{id}`) on manual/user cards.
14. **Simple Mode NexusMods Dropzone re-select & catalog fallback** (`easy_games_ui.js`):
    - Reset `fileInp.value = ""` on `change`; fetch `/api/mods/catalog` in `refresh()` and append Tier-2 `.zip` NexusMods entries into `#easy-nexus-mod-select` when not already listed from scanned games.

### P2 — Reliability, Zero-PII & UX Polish (10)
15. **Wire `AutoAutomationChains.set_tray_notifier(tray.show_notification)`** (`_cli_runtime.py`) and clear on tray stop.
16. **Clear stale `is_connected=True` on USB unplug during `yield_active`** (`_auto_chains.py`) via passive `hid_enumerator()` check on `hid_removal`.
17. **Non-blocking single-flight VCM tap in `_trigger_mode_flash`** (`_easy_preset.py`) so P10 chords never stall HID polling.
18. **Zero-PII WASAPI endpoint GUID fallback scrub** (`audio/wasapi_ctypes.py`, 0 edits to `live_stream.py`).
19. **Zero-PII DSX UDP non-loopback peer IP mask** (`mods/dsx_udp.py` -> `<non-loopback>`).
20. **`GET /api/games/scan` include `user_scan_dirs`** (`routes_mods.py:495`).
21. **`catalog_sync.py` `auto_decompress=False` & `__version__` User-Agent** (`catalog_sync.py`, `test_r2_core_platform.py`).
22. **Eliminate Pro Standby REST flicker in Multi-Pad & Health Lab** (`pro_lab_ui.js`, `health_lab.js`).
23. **Honest Russian Standby wording in Pro Tab 3 Audio/Channel Test & disabled Actuator Bench in Tab 9** (`app.js`, `features_ui.js`, `health_lab.js`).
24. **Light Theme WCAG AAA contrast fix (`2.07:1` -> `7.54:1`) on `#curve-canvas` & `.painter-canvas` + `DualSenseBridge.exe ctl` copy string** (`styles.css`, `easy_games_ui.js`).

---

## 3. Frozen Cross-Builder Contracts (Zero File Overlap)

1. **Feel Test (`POST /api/easy/feel-test`)**: In Standby (`!connected || (is_mock && !explicit_mock)`), returns HTTP 200 `{ok: true, data: {fired: false, triggered: false, reason: "no_controller", preset: "<id>"}}`.
2. **Dongle Payload (`GET /api/easy/status` -> `dongle`)**: `{connection_kind, dualsense_usb_count, dualsense_bt_count, pico_bootsel_detected, pico_usb_detected, uf2_filename: "ds5-bridge-v0.8.0.uf2", uf2_sha256: "f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441", uf2_url: "https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0", checked_at}`.
3. **Smart Games Manual Entries (`GET /api/easy/games/smart` -> `games[]`)**: User-added games not matched on disk carry `{game_id, name, exe_name, launcher: "manual", source: "user", passthrough_mode, profile_id, recommended_preset, mods: [...]}`.
4. **Direct-HID Yield Persistence (`AutoAutomationChains`)**:
   - `get_persisted_direct_hid_yield_games() -> frozenset[str]` (read-only, zero writes)
   - `persist_direct_hid_yield_games(games: Collection[str]) -> None` (atomic merge into `easy_prefs.json` preserving `dismissed_mod_hints`)
   - Callers in `routes_easy.py` / `routes_mods.py` guard via `getattr(chains, ..., None)` so standalone worktree tests pass prior to merge.

---

## 4. Rejected False Positives & Deferred Optional Proposals (For Final User Report)

- **Rejected (3):**
  1. `drop-active` clear in `easy_games_ui.js:257` (already cleared via `["dragleave", "drop"]`).
  2. Simple Mode ignoring `explicit_mock=true` on `--mock` (by-design Honest No-Mock Startup invariant enforced by `test_easy_mode_ui.py`).
  3. PyInstaller `--onefile` `TerminateProcess` leaving child briefly alive (expected Windows bootloader behavior; Tray Quit & Ctrl+C exit cleanly with 0 zombies).
- **Deferred to Final User Report (Optional / Future):**
  - `Zyancalili/RDR2-DSX-Rumble` v1.8.2 `requires` trim (upstream is native `.asi` ScriptHookRDR2-only; deferred to keep existing `.easy-dep-*` E2E tests stable tonight).
  - Simple Mode per-game Direct-HID Yield toggle for manual `.exe` mods (`Control`, `Dead Space`, `DOOM 2016`).
  - Simple Mode preset/slider/`chords_enabled` persistence across restarts in `easy_prefs.json`.
  - Custom `.ico` icon & Russian menu labels for `WindowsTrayController`.
  - Tab 5 `DELETE /api/profiles/{id}` + `Удалить` button on custom user profiles, and Tab 9 System Doctor `Копировать JSON` button.
  - `deslop-please` structural refactors (`doctor/_models.py` cycle split, splitting large uncapped modules `installer.py`/`wasapi_com.py`/`game_scanner.py`/`receivers.py`, narrowing private-field reads, raising `wasapi_com.py`/`_cli_runtime.py` coverage >= 90%, relaxing tight `< 50 ms` test thresholds).
