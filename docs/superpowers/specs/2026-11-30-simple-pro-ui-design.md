# DualSense Bridge — Simple («Простой») vs Pro UI & Plug-and-Play Automation Design Spec

**Date:** 2026-11-30  
**Target Version:** `v0.6.0` (on top of verified Win 11 26H2 `main` @ `dd41e3f`)  
**Status:** Complete unified spec (`Simple/Pro UI` + `BUG-1..3` + `P1..P11` + Standalone Custom Game Folders) — ready for execution on user command

---

## 1. Intent & Why

The current 9-tab DualSense Bridge workbench is a strong engineering studio, but everyday gaming requires a **calm, true Plug-and-Play ("turn on DualSense -> play")** experience:
1. A unified **«Простой» (Simple)** default mode with Dark/Light PS5 Minimal theming, adaptive live controller visualization, 1-click feel modes, 2 simple strength sliders, quiet PC conflict alerts, and an inline Games & Mod Hub — with an instant zero-reload **`⚡ Простой | 🛠️ Pro`** switch keeping all 9 Pro tabs intact.
2. **Semi-automatic Plug-and-Play automation (`P1..P11`)** eliminating repetitive manual clicks: zero-touch Live Haptics start/pause, event-driven hot-plug + Win 11 active audio-session discovery, auto-telemetry/auto-DSU, live Win 11 audio-hijack toasts & autostart, multi-launcher + standalone local folder scanning, 1-click unknown-game learning, mod patch-health checks, and collision-free gamepad chords + couch UI navigation.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Bug Fixes (`BUG-1..3`):** Fix BT→USB/`DS5Dongle` WASAPI PnP race (`audio/live_stream.py:218-245`), fix stale profile IDs (`web/static/catalog_ui.js:8-15`), scrub raw local paths in Mod Hub REST responses (`web/routes_mods.py`), and populate tuned `haptics_dsp` defaults on `BUILTIN_PROFILES`.
- **Unified Simple Mode + Zero-Reload `Простой | Pro` Switch + Dark/Light Themes (`🌙 / ☀️`):**
  - Smart Waiting when no physical DualSense is attached (*«Подключите DualSense (USB-C · DS5Dongle · Bluetooth)»*, hidden `Demo / Mock` button) + passive **3-state `DS5Dongle`/Pico 2 W (`VID_2E8A`)** detection & `.uf2` SHA-256 helper.
  - **Adaptive Live DualSense SVG**: real-time Lightbar glow, live L2/R2 travel `%` + fill bars + `FEAT-04` decoded trigger feedback stop (`S0..S9`), live button highlights & stick movement.
  - Master **`Автоподстройка под игры`** switch, **5 atomic Feel Mode tiles** (`auto`, `fps`, `race`, `story`, `eco`), **2 simple sliders** (`Сила курков 0–100%`, `Сила хаптики 0–100%`), and safe 1-second **`⚡ Тест в руках`** pulse.
  - **Quiet-by-default PC Conflict badge (`FEAT-01`)** + live Win 11 `IMMNotificationClient` audio-hijack & USB-after-BT detection + native tray toasts (`NIF_INFO | NIIF_RESPECT_QUIET_TIME`) + `HKCU\...\Run` tray autostart toggle.
- **Zero-Touch Runtime Automation (`P1..P4`):**
  - `P1`: Auto-start Live Haptics + Win 11 `F7` on non-native game launch; auto-pause & release capture (`0%` idle CPU) on desktop idle / controller idle / `yield_active` (manual Start/Stop always wins).
  - `P2`: Event-driven hot-plug via `cfgmgr32.dll!CM_Register_Notification` (zero HWND), automatic BT→USB/`DS5Dongle` promotion, background `T3` multi-pad P2–P4 auto-scan, and pure-COM `IAudioSessionManager2` + `IAudioMeterInformation` active audio-session discovery (zero `OpenProcess` on EAC/Vanguard/BattlEye games -> auto-attaches `F7` even for unlisted games!).
  - `P3`: Auto-start ONLY the active racing sim's telemetry listener (0 idle sockets) and auto-start CemuHook/DSU `:26760` on emulator launch (`Cemu`, `Dolphin`, `Ryujinx`, `Yuzu`/`Eden`/`Citron`, `RPCS3`), auto-stopping on PID exit.
- **Semi-Auto Games, Launchers, Standalone Folders & Mods (`P5..P9`):**
  - `P5`: Smart Game Hub (`/api/easy/games/smart`) linking each installed game to its matching Mod Hub entries (explicitly highlighting **`✨ Есть DualSense-мод`** + short list of unlocked perks like *«курки оружия + хаптика / иконки PS»*), server-side validated `game_dir` (Zero-PII), per-AppID Steam Input check + `steam://nav/games/details/<AppID>` deep-link, 1-click Install / Atomic Update / Rollback, **`verify_installed_health()`** (flags files wiped by game patches), and Drag-and-Drop **NexusMods Dropzone** with automatic numeric ID matching (`*-<id>-*.zip`). **Proactive Mod Suggestion on Game Launch:** when the user launches a non-native game that has an uninstalled DualSense mod in the catalog (and hasn't been dismissed for that game), the bridge immediately activates our fallback Feel profile + `F7` haptics *and* surfaces a calm 1-time Win 11 tray toast (`NIF_INFO | NIIF_RESPECT_QUIET_TIME`) + Simple UI banner offering 1-click mod install (or Tier-2 Nexus link + `.zip` drop) with a *«Не напоминать для этой игры»* dismiss toggle.
  - `P6`: **Unknown Game 1-click learning** (`> 5s` foreground unlisted `.exe` -> calm prompt: `Шутер / Гонки / Сюжет / Натив USB / Не игра` -> persists to `user_games.json` + hot-reloads `GameDetector`).
  - `P7`: Expand read-only Zero-PII game scanner to **Xbox / Game Pass** (`GamingServices` + `MicrosoftGame.config`), **GOG Galaxy**, **Ubisoft Connect**, **EA App**, **Heroic**, **Battle.net**, **PLUS user-configured Standalone / Custom Local Game Folders** (`user_scan_dirs`, bounded depth `<= 3`, symlink/reparse/UNC/system-dir blocked — supports DRM-free, portable, and non-launcher installs cleanly!) + copyable Steam/Playnite `ctl` launch snippets.
  - `P8`: Curated 2025–2026 PC DualSense native USB & non-native games + emulators + active DSX/DualSense mods + passive `Special K` / `PadWave` conflict advisories.
  - `P9`: 3-state `DS5Dongle` (Pico 2 W) card + 1-click `DSB1:` copy/paste & `#recipe=DSB1:...` import.
- **Couch / In-Game Controls (`P10..P11`, Zero `SendInput`, STRICTLY OFF BY DEFAULT):**
  - Both `P10` (controller chords) and `P11` (gamepad UI navigation) are **forced OFF by default (`couch_mode_enabled = False`)** so controller buttons can never accidentally trigger launcher actions.
  - Enabled **only via an explicit button (`🛋️ Управление с дивана`) in the launcher**, which first opens a clear **interactive Cheat-Sheet / Guide modal/drawer** explaining every shortcut (`Mute+D-Pad ←/→` cycle 5 Easy modes, `Mute+D-Pad ↑/↓` haptics/volume, `Mute+Touchpad` toggle haptics, `Mute+Options 1.5s` clean BT disconnect, Edge `Fn+D-Pad ←/→`, and `D-Pad/L-Stick + Cross/Circle + L1/R1` UI nav when focused) with explicit toggle switches for chords & UI navigation + 0.4s Lightbar/VCM confirmation (always disabled during `yield_active`; UI nav always gated on `document.hasFocus()`).

### Non-Goals
- Removing or breaking any of the 9 existing Pro tabs, CLI commands, or public APIs.
- Kernel drivers (`ViGEmBus`/`HidHide`), `SendInput`, DX/VK OSD hooks, NVS/EEPROM/Pico flashing, or DRM/launcher bypassing.
- External JS frameworks/bundlers/CDNs or new Python runtime dependencies.

### Anti-Goals
- Any `.style.*`, `innerHTML`, inline `<style>`/`<script>`/`on*` in `web/static/`.
- Exceeding any tight LOC/AST cap (`index.html < 795L`, `app.js < 798L`, `server.py < 720L`, `engine.py < 680L`, `_fw3_runtime.py < 420L`, `_snapshot.py < 420L`, `core/*.py == 17`, flat `web/static/`, `< 50L` funcs, nesting `<= 4`, `0` `assert` in `src/`, `0` `type: ignore` in `web/`).
- Leaking host PII (raw `install_dir`, `target_dir`, usernames, serials, MACs, raw PnP/session IDs, `nexus_api_key`).
- Breaking Trigger Opcode Firewall (`0xFC–0xFE` / unofficial opcodes) or `yield_active` / mid-pull (`r2 >= 16`) protection.

---

## 3. Hard Repository Constraints (Verified on `main` @ `dd41e3f`)
- `index.html`: `791L / 795L` -> **max `+3L`** (`<link easy_theme.css>`, `<script defer easy_games_ui.js>`, `<script defer easy_ui.js>` = `794L < 795L`).
- `app.js`: `790L / 798L` -> **max `+4L`** (dispatch snapshot hook to `window.DSB_EASY.onSnapshot` + export `window.DSB_API`).
- `server.py`: `718L / 720L` -> **`+0L`** (register `routes_easy.py` from `routes_fw3.py` `369L / 480L`).
- `engine.py`: `678L / 680L`, `_fw3_runtime.py`: `414L / 420L`, `_snapshot.py`: `417L / 420L`, `core/*.py == 17` -> isolate all new runtime logic into `core/_runtime/_easy_preset.py` and `core/_runtime/_auto_chains.py`.
- `web/static/` remains **flat** (no subdirs — PyInstaller `iterdir()` rule), all `.js`/`.css` `< 800L`.
- Safety & compliance: Zero-Driver, Zero-Flash, Zero-PII, Port `3240` hard-blocked, `127.0.0.1` loopback, `LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800`, `IO_REPARSE_TAG_NAME_SURROGATE` fail-closed guards.

---

## 4. Approaches Considered

1. **Approach 1 — Hybrid Modular Layer (`easy_ui.js` + `easy_games_ui.js` + `easy_theme.css` + `web/routes_easy.py` + `core/_runtime/{_easy_preset,_auto_chains}.py` + Win 11 COM/SetupAPI sensors) *(Selected)***
   - Atomic 1-request preset switching, true `0–100%` trigger force scaling, zero-touch Win 11 Plug-and-Play automation, passive `VID_2E8A` & active audio-session discovery, server-side Zero-PII path resolution, and 100% preservation of all 9 Pro tabs and tight LOC budgets.
2. **Approach 2 — Frontend-Only over existing REST APIs *(Rejected)***
   - Cannot detect Pico `VID_2E8A`, cannot discover active audio sessions or Win 11 hot-plug events, cannot globally scale trigger strength, and causes WS flicker on multi-request preset changes.
3. **Approach 3 — Separate `/simple` HTML route *(Rejected)***
   - Switching `Простой ↔ Pro` forces page reload, drops WebSocket, and duplicates WS/CSRF/SVG code.

---

## 5. Standalone / Non-Launcher Game Support (Technical Contract)
- **During gameplay:** `GameDetector` matches running `.exe` basenames regardless of launcher; known Sony PC ports using direct Sony HID (`libScePad`) automatically trigger `native_usb_yield` on USB-C/`DS5Dongle` or game profiles + BT `0x32` on Bluetooth. Unlisted or renamed `.exe` titles are handled seamlessly by `P6` (Unknown Game 1-click learning) + `P2` (`IAudioSessionManager2` active audio-session `F7` attach).
- **Discovery & Mod Hub:** Users can configure optional **Standalone / Custom Local Game Folders** (`user_scan_dirs`, depth `<= 3`, fail-closed against system directories, UNC paths, symlinks, and NTFS junctions) or add a game manually via `+ Своя игра` — enabling the same 1-click profile & Mod Hub workflow for DRM-free, portable, and non-launcher folders.
- **Games relying exclusively on Steam Input API:** When a game without Steam cannot drive native triggers itself, the user simply picks a Feel mode (`Шутер ADS` / `Сюжет` + `F7` Win 11 Live Haptics `T2`/`T4`) in 1 click on the game card.
