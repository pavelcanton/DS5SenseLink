# DualSense Bridge

[🇷🇺 Русский](README.md) | **🇬🇧 English**

[![CI](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Status: v0.6.3](https://img.shields.io/badge/Status-v0.6.3-0070f3.svg)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.6.3)

> [!NOTE]
> **`v0.6.3` Release Status (Hardware-Arrival Readiness: Hot-Plug Win32 Watchers & Hardware Deck, Dead-PID Loopback Fix, Pico 2 W `DS5Dongle v0.8.0` SHA-256, Atomic Smart-Install & Persistent Yield, Honest Standby across Simple/Pro/Tray/`/overlay`, Light Theme AAA, Windows 11 26H2 Verified):**
> - **New in `v0.6.3`:**
>   - **Full Physical Hardware-Arrival Readiness (Hot-Plug & Audio):** starting in Standby (`explicit_mock=False`) and plugging in a DualSense later automatically starts Win32 hot-plug watchers (`DeviceArrivalWatcher`, `DefaultAudioHijackWatcher`), upgrades the Core Audio **Hardware Control Deck**, unfreezes continuous conflict checks, clears stale `is_connected=True` on USB unplug during `yield_active`, and wires quiet tray notifications (`set_tray_notifier`).
>   - **Win11 Per-Process Loopback (`F7` + `P2`) Dead-PID Fix & `r2 >= 16` Guard:** resolved dead-PID Process Loopback lock and manual-pin precedence; disabling `auto_adapt=False` now respects the `r2 >= 16` mid-pull guard, and WASAPI/DSX UDP outputs received additional Zero-PII scrubbing.
>   - **Pico 2 W `DS5Dongle v0.8.0` (`ds5-bridge-v0.8.0.uf2` + SHA-256 + Pairing Steps):** passive Zero-Flash detection surfaces `ds5-bridge-v0.8.0.uf2`, pinned `SHA-256` (`f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441`, preserved even across pre-v0.6.3 `synced_mods.json` caches on matching release), `Pico 2 W (не BOOTSEL)` & concurrent USB+BOOTSEL states, the direct GitHub Releases `v0.8.0` link, and pairing steps (`PS + Create/Share` then `BOOTSEL` click on Pico 2 W; web config `ds5-0.8.awalol.eu.org`).
>   - **Atomic Smart-Install/Reinstall, Persistent `direct_hid_yield_games` & REST Hardening:** mod installs, repairs, and updates validate archives and SHA-256 before touching disk with automatic rollback on failure; `direct_hid_yield_games` persists in `easy_prefs.json` and auto-cleans on mod rollback/uninstall; catalog case-collision bypasses and per-mod staging races are closed.
>   - **Honest Standby Everywhere (Simple / Pro / Tray / `/overlay`), `+ Своя игра`, Nexus Dropzone & Light AAA:** `/overlay` in Standby honestly renders `OFFLINE`, `BAT —`, and `#334155`; **`⚡ Тест в руках`** returns an honest Russian `no_controller` warn toast; Pro Standby eliminates Multi-Pad & Health Lab REST flickers, disables all 6 **Actuator Bench** buttons with Russian standby status, and removes `"mock"` leaks from Tab 3 Audio/Channel Test; manual **`+ Своя игра`** entries appear immediately with `Вручную` badge, `DualSenseBridge.exe ctl easy preset`, and 1-click **`Удалить`**; **NexusMods Dropzone** populates from `/api/mods/catalog` even with 0 scanned games and re-fires when re-selecting the identical `.zip`; Light Theme `#curve-canvas` & `.painter-canvas` achieve **WCAG AAA contrast (`>= 7.29:1`)**.
> - **`v0.6.2` / `v0.6.1` / `v0.6.0` Foundation:** zero-`cmd` **Tray-Only Windows `.exe`** (`GUI Subsystem`, single-instance double-click reopen), calm default **Simple («Простой»)** UI (PS5 Minimal **Dark & Light**, zero-reload **`⚡ Простой | 🛠️ Pro`** switching, **`❓ Помощь`** beginner glossary + Pro tab tooltips, Adaptive Live DualSense SVG, 5 Feel Presets, 2 Sliders, Smart Game & Mod Hub with `⭐ Рекомендуем`, visible **`Требует:`** dependency chips, `Профиль: Вестерн (RDR2)`, player reviews & collapsed **`🔧 Вспомогательные загрузчики`**, **`P1–P9`** Plug-and-Play automation, and opt-in **Couch Mode `P10–P11`**) + the complete 9-tab **Pro** engineering workbench (Feature Waves 1–5: `F1`–`F8`, `T1`–`T4`, `A2T`, `PERF-01..09`, `FEAT-01..05`). The standalone **`DualSenseBridge.exe`** (`14.99 MiB`) is built and verified on **Windows 11 26H2**.
>
> **Quality & Security (`v0.6.3`):** **1,317** unit/fuzz/concurrency/E2E & `.exe` packaging tests (`>= 95%` combined branch+statement coverage, including **Hypothesis** property-based fuzzing, multi-threaded chaos concurrency stress tests, and live headless **Edge Playwright E2E** against the built `.exe`), **0** `ruff` errors, **0** `mypy --strict` errors (**154** files), **12/12** `node --check` JS modules OK, **0** Semgrep findings, **WCAG 2.2 AA / AAA** (`>= 4.5:1` across Dark & Light themes + `forced-colors`) and strict **CSP** (`0` `.style.*` / `innerHTML`), strict **Zero-Driver / Zero-Flash / Zero-PII** guarantees, and zero `OpenProcess` on anti-cheat games. Live physical hardware smoke testing on **`BDM-060` (`CFI-ZCT2W`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`)** is still pending — hardware test reports and PRs are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

| ⚡ Simple Mode — PS5 Minimal Dark (Default) | ☀️ Simple Mode — PS5 Minimal Light (WCAG 2.2 AA) |
| :---: | :---: |
| [![DualSense Bridge — Simple Mode (Dark Theme)](docs/screenshots/easy_mode_dark.png)](docs/screenshots/easy_mode_dark.png) | [![DualSense Bridge — Simple Mode (Light Theme)](docs/screenshots/easy_mode_light.png)](docs/screenshots/easy_mode_light.png) |

<p align="center">
  <sub><em>Unified <code>v0.6.3</code> Web UI (captured from built <code>dist/DualSenseBridge.exe</code>): honest unplugged <strong>⚡ Simple («Простой»)</strong> startup (clean topbar hiding healthy <code>WS: подключено</code> &amp; <code>MOCK</code>, Raspberry Pi Pico 2 W <code>DS5Dongle v0.8.0</code> card with <code>ds5-bridge-v0.8.0.uf2</code>, live <code>🔄 Проверить адаптер</code> probe &amp; pairing steps, 5 Feel Presets, 2 Sliders, and expanded RDR2 card with <code>Профиль: Вестерн (RDR2)</code>, <code>⭐ Рекомендуем</code>, visible <code>Требует:</code> dependency chips, player reviews &amp; collapsed loaders drawer) with zero-reload switching to <strong>🛠️ Pro</strong> (<code>?mode=simple|pro</code>). Captured locally in honest Standby (<code>explicit_mock=False</code>, zero PII).</em></sub>
</p>

---

An open-source (MIT) modular software adapter and unified **Simple + Pro** local Web UI workbench for **Sony DualSense / DualSense Edge** controllers on **Windows 10 / 11** (wired **USB-C / `DS5Dongle`** and wireless **Bluetooth**):

- **Unified `⚡ Простой | 🛠️ Pro` Switcher & `🌙 / ☀️` Themes:** zero-reload mode switching preserving WebSocket state (`?mode=simple|pro`), PS5 Minimal **Dark & Light** palettes (WCAG 2.2 AA `>= 4.5:1` + `forced-colors`), Smart Waiting + passive **3-state `DS5Dongle` (Pico 2 W `VID_2E8A`)** UX, Adaptive Live DualSense SVG (Lightbar, L2/R2 travel `%` + `FEAT-04` stops `S0..S9`), **5 atomic Feel Presets** (`auto`, `fps`, `race`, `story`, `eco`), **2 Sliders** (`0–100%`), guarded **`⚡ Тест в руках`** pulse, and **`DSB1:`** recipes (`#recipe=DSB1:...`).
- **Plug-and-Play Semi-Automatic Suite (`BUG-1..3`, `P1–P9`):** zero-touch Live Haptics auto-start/pause (`0%` idle CPU), event-driven Win11 hot-plug (`cfgmgr32.dll!CM_Register_Notification`, zero HWND) + BT→USB/`DS5Dongle` promotion, pure-COM active audio-session discovery (`IAudioSessionManager2` + `IAudioMeterInformation` — **ZERO `OpenProcess`** on EAC/Vanguard/BattlEye games!), live Win11 `IMMNotificationClient` audio-hijack watcher, quiet `NIF_INFO | NIIF_RESPECT_QUIET_TIME` tray balloons, `HKCU\...\Run` autostart toggle, single-port auto-telemetry, and auto-DSU `:26760` for **7 emulators**.
- **9 Read-Only Zero-PII Launchers + Standalone Custom Folders (`P5–P8`):** **Steam, Epic Games, Rockstar Games, Xbox / Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net** + **Standalone / Custom Local Game Folders** (bounded depth `<= 3`, fail-closed system/UNC/symlink/junction protection), **83 curated games** & **27 verified Mod Hub entries** (with `⭐ Рекомендуем` priority badges, bulleted features, honest community reviews/caveats & separated loader dependencies), Unknown Game 1-click learning (`P6`), proactive DualSense Mod offers with **«Не напоминать»** ("Don't remind me"), post-patch mod health checks, atomic 1-click updates with rollback, and a **NexusMods Drag-and-Drop Dropzone** (`*-<ID>-*.zip`).
- **Couch Mode (`P10` Mute-hold chords + `P11` gamepad UI nav) — FORCED OFF BY DEFAULT:** strictly disabled out of the box and enabled **only via the interactive `🛋️ Управление с дивана` guide button** (zero `SendInput`, disabled during `yield_active`, and `!document.hasFocus()` guarded for UI navigation).
- **Complete 9-Tab Pro Workbench (Waves 1–5):** 10-zone `<canvas>` **Trigger Lab (`F2`)** + `A2T` + ADS `L2→R2` (`FEAT-04`), **Live Audio-to-Haptics Pro (`F1`, `F7` Win11 Per-Process, `T2` DSP, `T4` Micro-Detents)**, **Multi-Pad P1–P4 (`T3`)**, **Hardware Deck & Edge (`F3`)**, **Power Guardian (`F4`)**, **Health Lab & Zero-PII Passport (`F5`)**, **CemuHook/DSU (`F6`)**, **OBS HUD (`/overlay`, `T1`)**, **DSX UDP 6969 + Wiretap (`F8`)**, and headless CLI remote **`ctl`** (including `ctl easy preset`).

Runs **out of the box** on Python 3.11+ (verified on **Python 3.13** via `py`) with zero third-party C/audio packages, zero kernel driver installations, zero NVS/EEPROM writes, zero Windows service modifications, and strict non-interference with local USB/IP services (such as `RuDesktop` `usbipd.exe` on TCP port `3240`).

---

## Quick Start

```powershell
# 0. Install dependencies (or editable install)
py -m pip install -e .

# 1. Read-only PC diagnostics (Windows 10/11 WASAPI loopback, port 3240, conflict auditor, BT, HID, Audio)
py run.py doctor

# 2. Discover connected DualSense HID and audio endpoints
py run.py probe-hid

# 3. Test adaptive trigger packet generation with raw HID hex output
py run.py trigger-test --preset heavy_rifle --side right --mock

# 4. Launch Web UI (defaults to ⚡ Simple Mode on 127.0.0.1:8765; Pro: /?mode=pro) + DSX UDP :6969
py run.py serve --mock

# 5. Extended launch: Windows system tray, minimized startup & CemuHook/DSU UDP :26760
py run.py serve --mock --tray --dsu-port 26760
py run.py serve --minimized --dsu-port 26760   # --minimized implies --tray and --no-browser

# 6. Headless CLI remote (Stream Deck / Steam / Playnite / hotkeys) — including Simple Feel presets
dualsense-bridge ctl easy preset auto
dualsense-bridge ctl easy preset fps --triggers 85 --haptics 75
dualsense-bridge ctl easy preset race
dualsense-bridge ctl easy preset story
dualsense-bridge ctl easy preset eco
```

**Key `serve` CLI flags:** `--host 127.0.0.1` (loopback only), `--port 8765`, `--udp-port 6969` (`0` to disable), `--dsu-port 0` (manual or auto-started by `P3` on emulator launch; port `3240` is strictly forbidden for `--port`, `--udp-port`, and `--dsu-port`), `--mock`, `--wire-mode {usb,bluetooth}`, `--no-browser`, `--tray`, `--minimized`.

*(Also works via `$env:PYTHONPATH = "src"; py -m dualsense_bridge ...` or `dualsense-bridge ...` after `py -m pip install -e .`. Omit `--mock` when a physical DualSense is connected over USB-C, `DS5Dongle`, or Bluetooth.)*

### Standalone Windows `.exe` (`DualSenseBridge.exe`)

A ready-to-run binary (no Python required) is published under [GitHub Releases (`v0.6.3`)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.6.3) alongside `SHA256SUMS.txt` and ships the complete Simple/Pro UI, `v0.6.3` hardware-arrival readiness (hot-plug Win32 watchers & Hardware Control Deck, dead-PID Process Loopback fix, `DS5Dongle v0.8.0` `ds5-bridge-v0.8.0.uf2` + SHA-256, atomic smart-install/reinstall & persistent `direct_hid_yield_games`, honest Standby across Simple/Pro/Tray/`/overlay`, `+ Своя игра` & Nexus Dropzone, Light Theme AAA), zero-`cmd` tray-only GUI EXE, Plug-and-Play `P1–P11` suite, and Feature Waves 1–5.

- **Double-click `DualSenseBridge.exe` (zero-`cmd`, tray-only):** runs as a native Windows GUI binary (`IMAGE_SUBSYSTEM_WINDOWS_GUI`, zero black console window!), lives quietly in the Windows System Tray (`serve --tray`), starts the local Web UI (`http://127.0.0.1:8765` in default **⚡ Simple Mode**) + DSX UDP `6969`, and opens your browser automatically. **Double-clicking again** while DualSense Bridge is already running detects the healthy local instance, simply reopens the UI in your browser, and exits cleanly with zero duplicate processes. When unplugged, both Simple and Pro start in honest Standby with explicit opt-in `Demo / Mock`. User data lives under `%LOCALAPPDATA%\DualSenseBridge` (overrideable via `DUALSENSE_DATA_DIR`).
- **CLI usage from PowerShell / Terminal** (automatically attaches output to the parent console with zero `OpenProcess`):
  ```powershell
  .\DualSenseBridge.exe --version
  .\DualSenseBridge.exe doctor --json
  .\DualSenseBridge.exe probe-hid
  .\DualSenseBridge.exe sync-catalogs
  .\DualSenseBridge.exe serve --mock --port 8765 --no-browser
  .\DualSenseBridge.exe serve --tray --minimized --dsu-port 26760
  .\DualSenseBridge.exe ctl status --json
  .\DualSenseBridge.exe ctl easy preset fps --triggers 85 --haptics 75
  .\DualSenseBridge.exe ctl trigger apply --side right --preset returnal_dual_stage
  ```
  *(Environment flags: `DUALSENSE_MOCK=1`, `DUALSENSE_NO_BROWSER=1`, `DUALSENSE_NO_PAUSE=1`, `DUALSENSE_DATA_DIR`.)*
- **Build and live smoke-test from source:**
  ```powershell
  py -m pip install -e ".[build]"
  py scripts/build_exe.py        # builds dist/DualSenseBridge.exe and runs CLI/HTTP/CSRF/WS smoke tests
  py scripts/build_exe.py --onedir
  py scripts/build_exe.py --smoke-only
  ```

---

## UI Screenshots (`Simple` & `Pro Lab`)

> All 14 screenshots are captured locally (`0` console/CSP errors, `0` host PII): **Simple Mode (`v0.6.3`)** in Dark & Light themes above was captured from the built `DualSenseBridge.exe` in honest Standby (`explicit_mock=False`), while **Pro Lab tabs (`/?mode=pro`)** plus the transparent **OBS HUD (`/overlay`)** below were captured in the built-in `Mock` simulator (`DualSenseBridge.exe serve --mock`). Click any image to view full resolution.

| Pro: Controller & Connection (`/?mode=pro`, updated Topbar) | Pro: Trigger Lab (`F2` 10-Zone `<canvas>`, A/B, `DSB1:`) |
| :---: | :---: |
| [![Pro Overview](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) |

| Pro: Live Audio-to-Haptics (WASAPI / BT `0x32` + Mic DSP) | Pro: Power Deck, Edge (`F3`), Guardian (`F4`) & Multi-Pad (`T3`) |
| :---: | :---: |
| [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) | [![Power Deck & Multi-Pad](docs/screenshots/power_deck_multipad.png)](docs/screenshots/power_deck_multipad.png) |

| Pro Audio Lab (`F1` 7-Reg Mixer + Test, `A2T`, `F7` Win11, `T2`, `T4`) | Racing Telemetry (`F8-Sim`) & CemuHook/DSU (`F6`) |
| :---: | :---: |
| [![Pro Audio Lab](docs/screenshots/pro_audio_lab.png)](docs/screenshots/pro_audio_lab.png) | [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) |

<details>
<summary><strong>More Pro tabs &amp; modes: Controller Health Lab, DSX UDP + F8-Wiretap, OBS HUD, Games &amp; Profiles, Mod Hub, Buyer's Guide</strong></summary>

<br />

| Controller Health Lab & Zero-PII Passport (`F5`, Read-Only) | Transparent OBS Browser Source HUD (`/overlay`, `T1` + `FEAT-04`) |
| :---: | :---: |
| [![Controller Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

| DSX Legacy UDP 6969 + F8-Wiretap Inspector (HID Diff / Arbitration) | Games & Profiles (83 Games + 9 Launchers + Custom Folders + Sync) |
| :---: | :---: |
| [![DSX UDP 6969 & Wiretap](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![Games & Profiles](docs/screenshots/games.png)](docs/screenshots/games.png) |

| Mod Hub (27 Entries, SHA-256, Post-Patch Health, Rollback) | DualSense Buyer's Guide (`BDM-060` / `AK8CFIZCT2`) |
| :---: | :---: |
| [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) | [![DualSense Buyer's Guide](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png) |

<sub><em>Privacy note: the <strong>System Doctor</strong> tab (read-only local host diagnostics, also available via <code>py run.py doctor</code>) is intentionally excluded from the public gallery to avoid exposing host-specific configuration. The <strong>Controller Health Lab</strong> capture shows strictly the Zero-PII controller diagnostic card with zero host metadata.</em></sub>

</details>

---

## What's New in `v0.6.3`, `v0.6.2` & `v0.6.0` — Hardware-Arrival Readiness, Simple UI & Plug-and-Play

### 0. Hardware-Arrival Readiness, `DS5Dongle v0.8.0`, Honest Standby & Light AAA (`v0.6.3` + `v0.6.2`)
- **Hot-Plug Win32 Watchers, Hardware Deck & Dead-PID Loopback (`v0.6.3`):** plugging in a DualSense after launching in Standby automatically starts `DeviceArrivalWatcher` & `DefaultAudioHijackWatcher`, upgrades the Core Audio **Hardware Control Deck**, unfreezes continuous conflict checks, clears stale `is_connected=True` on USB unplug during `yield_active`, and wires quiet tray notifications via `set_tray_notifier()`. Fixed dead-PID Process Loopback lock and manual-pin precedence in `P2` + Win11 `F7`; disabling `auto_adapt=False` respects the `r2 >= 16` mid-pull guard.
- **Pico 2 W `DS5Dongle v0.8.0` (`ds5-bridge-v0.8.0.uf2`) + SHA-256 + Pairing Steps (`v0.6.3` + `v0.6.2`):** passive Zero-Flash probing recognizes `RPI-RP2` / `RP2350` (`VID_2E8A`), distinguishes `Pico 2 W (не BOOTSEL)` and concurrent USB+BOOTSEL states, surfaces `ds5-bridge-v0.8.0.uf2` + pinned `SHA-256` (`f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441`, preserved across matching synced caches), links directly to GitHub Releases `v0.8.0`, and guides pairing (`PS + Create/Share` → `BOOTSEL` click → `ds5-0.8.awalol.eu.org`).
- **Atomic Smart-Install/Reinstall, Persistent `direct_hid_yield_games` & REST Hardening (`v0.6.3`):** mod installs, repairs, and updates pre-validate archives and SHA-256 before touching disk and roll back atomically on failure; `direct_hid_yield_games` persists in `easy_prefs.json` and auto-cleans on rollback/uninstall; catalog case-collision bypasses and per-mod staging races are closed.
- **Honest Standby (Simple / Pro / Tray / `/overlay`), `+ Своя игра`, Nexus Dropzone & Light AAA (`v0.6.3` + `v0.6.2`):** `/overlay` renders `OFFLINE` / `BAT —` / `#334155` in Standby; `⚡ Тест в руках` returns honest `no_controller` warn feedback; Pro Standby eliminates Multi-Pad & Health Lab REST flickers, disables all 6 Actuator Bench buttons with Russian standby status, and removes `"mock"` leaks from Tab 3 Audio/Channel Test; manual `+ Своя игра` cards appear immediately with `Вручную` badge, `DualSenseBridge.exe ctl easy preset`, and 1-click `Удалить`; NexusMods Dropzone populates from `/api/mods/catalog` even with 0 scanned games and re-fires on identical `.zip` re-selection; Light Theme `#curve-canvas` & `.painter-canvas` deliver **WCAG AAA (`>= 7.29:1`)** contrast.
- **Zero-`cmd` Tray-Only Windows `.exe` + Single-Instance Double-Click Reopen (`v0.6.2`):** PyInstaller builds with `console=False` (`Subsystem == 2`, `IMAGE_SUBSYSTEM_WINDOWS_GUI`), so double-clicking launches `serve --tray` straight to the Windows System Tray without any black `cmd` console; a second double-click probes local loopback `/api/state`, cleanly reopens the browser UI, and exits `0`. Explicit CLI invocations from PowerShell/CMD (`--version`, `doctor`, `probe-hid`, `ctl`) automatically attach to the parent/ancestor console via Toolhelp32 (`AttachConsole`, zero `OpenProcess`), while windowed startup failures display a Zero-PII Win32 `MessageBoxW` dialog.
- **Visible Mod Dependencies, Stale Catalog Cache Protection, `❓ Помощь` Glossary & Tailored RDR2 Profile (`v0.6.2` + `v0.6.1`):**
  - Mod cards surface visible **`Требует:`** dependency chips (installed `✓` vs missing loader dependencies + `prerequisites_ru` notes) **directly on the card before opening `<details>`**, alongside **`⭐ Рекомендуем`** priority badges, expandable **«Что добавляет и отзывы игроков»** guides, the collapsed **`🔧 Вспомогательные загрузчики`** drawer (`ScriptHook`, `LemonUI`, `Ultimate ASI Loader`), tailored **`Профиль: Вестерн (RDR2)`**, the `❓ Помощь` beginner glossary, and descriptive tooltips on all 9 Pro tabs.
  - `CatalogManager` merges bundled UX fields and matching `pinned_sha256` digests while pruning removed entries when loading stale `%LOCALAPPDATA%\DualSenseBridge\catalogs\synced_mods.json` caches (keeping Cyberpunk #11463 pruned → **27** curated Mod Hub entries: `23` GitHub Releases + `4` NexusMods).

### 1. Unified `⚡ Простой | 🛠️ Pro` Switcher & PS5 Minimal Themes (`web/static/easy_*.js`, `easy_theme.css`)
- **Zero-Reload Mode Switching (`?mode=simple|pro`):** toggles instantly between Simple and Pro modes while preserving the live WebSocket connection and `localStorage` preference, leaving all 9 Pro tabs untouched.
- **PS5 Minimal Dark & Light Themes (`🌙 / ☀️`, `data-theme="dark|light"`):** **WCAG 2.2 AA** (`>= 4.5:1` text, `>= 3.0:1` UI) across both Simple and all 9 Pro tabs plus Windows High Contrast `forced-colors` and `prefers-reduced-motion` under strict CSP (`0` `.style.*`, `0` `innerHTML`).
- **Smart Waiting & 3-State `DS5Dongle` (Pico 2 W `VID_2E8A`) UX:** calm connection prompt with an optional `Demo / Mock` test bar when unplugged, plus passive detection of `Pico 2 W BOOTSEL` (shows pinned `DS5Dongle.uf2` SHA-256 — strict **Zero-Flash**, never auto-flashes), `USB-C / DS5Dongle ✓`, and `Bluetooth · BT 0x32`.
- **Adaptive Live DualSense SVG:** live Lightbar accent, L2/R2 travel `%` + progress bars + decoded **`FEAT-04`** trigger motor stop locations (`S0..S9` + motor state), active button highlights, and analog stick tracking.
- **5 Atomic Feel Presets + 2 Sliders + `⚡ Тест в руках` + `DSB1:` Recipes:** **`auto`**, **`fps`**, **`race`**, **`story`**, **`eco`** presets and **Trigger / Haptics Strength (`0–100%`)** sliders scale strictly official trigger opcodes (`allow_unofficial=False`) while respecting `yield_active` and deferring R2 swaps during mid-pull (`r2 >= 16`). **`⚡ Тест в руках`** fires a safe short VCM tap (`1.0s` cooldown, yield/R2 guarded). Includes 1-click **`DSB1:`** copy/paste and `#recipe=DSB1:...` URL hash import.

### 2. Plug-and-Play Semi-Automatic Automation & Win11 Sensors (`BUG-1..3`, `P1–P9`)
- **`BUG-1..3`:** resolved BT→USB/`DS5Dongle` WASAPI PnP race (`audio/live_stream.py`), fixed stale profile IDs (`catalog_ui.js`), scrubbed raw local paths from Mod Hub REST payloads (`routes_mods.py`), and added tuned `haptics_dsp` defaults on `BUILTIN_PROFILES`.
- **`P1` — Zero-Touch Live Haptics Lifecycle:** automatically starts Live Audio-to-Haptics + Win11 `F7` when a non-native game launches and pauses/releases capture (`0%` idle CPU) on desktop idle, controller idle, or `yield_active` (manual Start/Stop always takes precedence).
- **`P2` — Win11 COM / SetupAPI Sensors (Zero `OpenProcess` on Anti-Cheat Games):**
  - Event-driven hot-plug via `cfgmgr32.dll!CM_Register_Notification` (zero HWND), automatic BT→USB/`DS5Dongle` promotion on cable plug-in, and background `T3` P2–P4 multi-pad discovery.
  - Pure-COM active audio-session discovery via **`IAudioSessionManager2` + `IAudioMeterInformation`** (`audio/_session_probe.py`) — **ZERO `OpenProcess`** calls against anti-cheat titles (**EAC, Riot Vanguard, BattlEye**), auto-attaching Win11 `F7` even for unlisted games.
- **`P3` — Single-Port Auto-Telemetry & Auto-DSU for 7 Emulators:** binds **only** the active racing sim's telemetry listener (zero idle sockets) and auto-starts/stops loopback CemuHook/DSU (`127.0.0.1:26760`) when launching any of **7 emulators** (**Cemu, Dolphin, Ryujinx, yuzu, Eden, Citron, RPCS3**).
- **`P4` — Quiet Win11 Tray Balloons & Autostart:** live `IMMNotificationClient` watches for Windows default-audio hijacks and USB-after-BT glitches, surfacing quiet `NIF_INFO | NIIF_RESPECT_QUIET_TIME` balloons and a calm topbar pill (`ПК готов ✓` / `⚠ Внимание`); the tray autostart toggle writes a safe `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` entry (port `3240` blocked).
- **`P5–P9` — Smart Game Hub, 9 Launchers, Standalone Custom Folders, Game Learning & Mod Health:**
  - **9 Read-Only Zero-PII Launchers (`core/game_scanner.py`):** **Steam, Epic Games, Rockstar Games, Xbox / Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net** (never touches token/PII databases such as `galaxy-2.0.db` or `product.db`).
  - **Standalone / Custom Local Game Folders (`user_scan_dirs`):** first-class support for DRM-free, portable, and non-launcher folders — strictly read-only traversal capped at **depth `<= 3`** with fail-closed blocking of Windows system directories, `AppData\LocalLow`, UNC shares, symlinks, and NTFS junctions, plus manual `+ Своя игра` registration.
  - **Unknown Game 1-Click Learning (`P6`):** foreground unlisted `.exe` (`> 5s`) surfaces a calm 1-click classifier (`FPS / Race / Story / Native USB / Ignore`) persisted to `user_games.json` with immediate `GameDetector` hot-reload.
  - **Proactive DualSense Mod Offers (`P5`):** launching a game with an uninstalled catalog mod immediately activates our fallback Feel profile + `F7` and surfaces a quiet 1-time tray toast + Simple UI banner listing unlocked mod perks with a persistent **«Не напоминать»** ("Don't remind me") dismiss button.
  - **Post-Patch Mod Health, Atomic Updates & NexusMods Dropzone:** `verify_installed_health()` flags mod files wiped by game updates for 1-click repair; updates run atomically with backup and 1-click rollback; the **NexusMods Drag-and-Drop Dropzone** auto-matches `*-<ID>-*.zip` filenames, verifies SHA-256, and rejects `.exe`/`.rar`.
  - **Expanded 2025–2026 Catalogs (`P8` + `v0.6.1`):** **83 curated games** (`43` `native_usb_yield`, `21` auto-profiles, `9` racing telemetry sims, `7` DSU emulators, `3` DSX UDP 6969 — adding *SILENT HILL f*, *Lost Soul Aside*, *Until Dawn*, *Borderlands 4*, *Resident Evil Requiem*, *Indiana Jones and the Great Circle*, *Battlefield 6*, *ELDEN RING NIGHTREIGN*, *Marvel Rivals*, *Oblivion Remastered*, *Split Fiction*, *WUCHANG: Fallen Feathers*, *Dying Light: The Beast*, *Mafia: The Old Country*, *ARC Raiders*, *Crimson Desert*) and **27 verified Mod Hub entries** (`23` GitHub Releases + `4` NexusMods; removed unrelated Cyberpunk #11463) plus passive `Special K` / `PadWave` advisories.

### 3. Couch Mode (`P10` + `P11`) — FORCED OFF BY DEFAULT

> [!IMPORTANT]
> **Both Couch Mode features (`P10` Mute-hold controller chords and `P11` gamepad UI navigation) are FORCED OFF by default (`chords_enabled = False`, `couchNavEnabled = False`)** so controller buttons can never accidentally trigger launcher actions during gameplay. They can **only be enabled via the interactive `🛋️ Управление с дивана` guide button**, which first opens a clear shortcut cheat-sheet with independent opt-in toggles:
> - **`P10` Mute-Hold / Edge Fn Chords (zero `SendInput`, disabled during `yield_active`):** `Mute + D-Pad ←/→` (cycle 5 Feel modes with 0.4s Lightbar/VCM confirmation), `Mute + D-Pad ↑/↓` (haptics/volume step), `Mute + Touchpad` (toggle Live Haptics), `Mute + Options 1.5s` (clean BT ACL disconnect), and `Edge Fn + D-Pad ←/→`.
> - **`P11` Gamepad UI Navigation (zero `SendInput`):** `D-Pad / Left Stick`, `✕` (activate), `○` (close panel), `L1 / R1` — strictly gated by **`!document.hasFocus()` / `document.hidden`** and disabled during `yield_active`, operating solely while the DualSense Bridge window is focused.

---

## Pro Engineering Stack (Feature Waves 1–5 & Core Platform)

### Feature Wave 1 — Hardware Mixer, Interactive Trigger Lab, A2T, Extended Sim Telemetry & OBS HUD
- **`F1` — 7-Register Hardware Mixer & Channel Test (`audio/channel_test.py`, `protocol/reports.py`, `mods/dsx_udp.py`):** direct HID control of `speaker_volume`, `headphone_volume`, `mic_volume`, `audio_control`, `audio_control2`, `led_brightness`, `motor_power_reduction`; isolated `VCM L / R / Both` & `USB Speaker L / R` bursts; live DSX `Type 10` audio haptics.
- **`F2` — Interactive 10-Zone Trigger Lab, A/B & `DSB1:` Recipes (`core/recipes.py`, `web/static/trigger_canvas.js`):** HiDPI `<canvas>` force-curve painter (pointer + keyboard `←/→/↑/↓/0–8`), L2 vs R2 A/B comparator, shareable `DSB1:` codes (`zlib` + `base64url` + CRC-32 + Trigger Opcode Firewall).
- **`A2T` — Opt-In Audio-to-Trigger Recoil (`core/audio_trigger.py`):** OFF by default; official opcodes only (`0x21`/`0x25`/`0x26`) with adaptive EMA noise floor and BT `<= 10 Hz` rate guard.
- **`F8-Sim` — Extended Racing & Truck Sim Telemetry (`telemetry/parsers.py`, `telemetry/receivers.py`):** Forza `:5300` (FH5/FH6/FM2023), EA SPORTS F1 24/25/26 `:20777`, Assetto Corsa / ACC / AC EVO SHM, BeamNG `:4444`, Codemasters UDP `:20778` (Dirt Rally 2.0 / EA WRC / GRID), and SCS SHM (ETS2 / ATS).
- **`T1` — Transparent OBS Browser Source HUD (`/overlay`, `web/static/overlay.*`):** `http://127.0.0.1:8765/overlay` (`?compact=1&show=triggers,haptics,gyro,battery`) displaying live Lightbar accent, L2/R2 curves + decoded `FEAT-04` trigger motor status, VCM RMS meters, and gyro tilt radar.

### Feature Wave 2 — Hardware Control Deck & Edge, Tray / Power Guardian, Health Lab & CemuHook/DSU
- **`F3` — Hardware Control Deck & Read-Only DualSense Edge (`core/hardware_deck.py`, `audio/endpoint_volume.py`, `protocol/edge.py`):** opt-in Windows master/mic volume & mute via pure-`ctypes` **Core Audio COM (`IAudioEndpointVolume`)** (zero `SendInput`) plus read-only **DualSense Edge (`PID 0x0DF2`)** decoder (`Fn-L/R`, rear paddles, profile slot 1–4, mechanical L2/R2 stops).
- **`F4` — Win32 System Tray, Power Guardian & Dynamic Lightbar (`core/win32_tray.py`, `core/power_guardian.py`, `core/led_effects.py`):** pure-`ctypes` tray icon (`--tray`, `--minimized`), Idle Trigger Disarm, Auto Eco-Throttle, 5-LED Battery Fuel Bar, clean BT disconnect via `IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041000C`, never calls `BluetoothRemoveDevice`), and Dynamic Lightbar modes (`static`, `battery`, `charging_pulse`, `audio_reactive`).
- **`F5` — Controller Health Lab & Zero-PII Passport (`core/health_bench.py`, `web/static/health_lab.js`):** strictly read-only (**0 NVS/EEPROM writes**): `Polling Hz`, `p50/p95/p99`, drop %, 36-sector analog stick circularity radar, drift/snapback, safe Actuator Bench, and Markdown/JSON Zero-PII Health Passport export.
- **`F6` — CemuHook / DSU v1001 & Fast HID Input Pump (`telemetry/dsu_server.py`, `protocol/calibration.py`, `core/_runtime/_hid_async.py`):** loopback `127.0.0.1:26760` with virtual slot MAC, read-only `Feature 0x05` factory IMU calibration, and decoupled `FastHidInputPump` (`>=125–250 Hz`).

### Feature Wave 3 — Win11 Per-Process Loopback, DSP T2, Wiretap, VCM Micro-Detents & Multi-Pad
- **`F7` — Win11 Per-Process WASAPI Loopback (`audio/process_loopback.py`):** per-game audio isolation (`ActivateAudioInterfaceAsync`, Win11 `Build >= 20348`) with explicit fail-closed fallback on Win10.
- **`T2` — M/S Center-Duck + Transient Shaper (`audio/haptics.py`):** single-pass planar `transient_center_duck` DSP (voice-center ducking + 2/45 ms transient boost, `< 1 ms` per 480 frames).
- **`F8-Wiretap` — Read-Only Bridge Wiretap (`core/wiretap.py`):** opt-in 100-event ring buffer across `arbitration`, `hid_diff`, and PII-scrubbed `dsx_packet`.
- **`T4` — Trigger-Sync VCM Micro-Detents (`core/trigger_detents.py`):** opt-in Schmitt-hysteresis VCM click pulses along L2/R2 travel without touching trigger HID opcodes.
- **`T3` — Multi-Controller Hub (`core/multi_pad.py`):** up to 4 DualSense / Edge pads on slots P1–P4 (PS5 LED masks `0x04 / 0x0A / 0x15 / 0x1B`) with an honest BT `0x32` shared bandwidth advisory.

### Feature Wave 5 — Pre-Flight Conflict Auditor, F7 Game-Follow, Headless `ctl`, Reactive ADS & Performance
- **`FEAT-01` — Pre-Flight Conflict Auditor (`doctor/conflicts.py`, `audio/wasapi_com.py`):** read-only `AUDIO_DEFAULT_HIJACK`, `DUALSENSE_HAPTICS_ENDPOINT_HEALTH`, `STEAM_INPUT_CONFLICT` (Zero-PII VDF), and `COMPETING_HID_APPS` (`ds4windows.exe`, `dsx.exe`, `dualsensex.exe`, `dualsensey.exe`, `rewasd.exe`) surfaced in `doctor` and the Simple Mode topbar pill.
- **`FEAT-02` — Win11 `F7` Game-Follow Auto-Attach (`core/_runtime/_process_follow.py`):** foreground game auto-attach with anti-cheat PPL fallback, sticky Alt-Tab, and manual PID pin precedence.
- **`FEAT-03` — Headless Local CLI Remote (`web/client.py`, `dualsense-bridge ctl`):** 100% stdlib + Layer 0 local REST controller (zero `aiohttp`/`pydantic` startup overhead): `status`, `battery`, **`easy preset <auto|fps|race|story|eco>`**, `profile list|select`, `trigger apply|disarm`, `recipe apply`, `haptics start|stop`, `yield on|off`, `dsu start|stop`, `bt-disconnect`, and `slot select` (auto-CSRF, `csrf_token` stripping, Trigger Opcode Firewall, port `3240` hard-block, exit codes `0`/`2`/`3`).
- **`FEAT-04` — Decoded Trigger Feedback & Safe Release-Gated ADS `L2→R2` (`protocol/triggers.py`, `core/_runtime/_trigger_rules.py`):** live trigger motor feedback decoding across `/api/state`, Simple UI & `/overlay`, static 10-zone `returnal_dual_stage` preset, and opt-in release-gated (`r2 < 16`) `L2→R2` ADS coupling.
- **`FEAT-05` & `PERF-01..09`:** per-profile `haptics_dsp` override, opt-in `10%/5%` low-battery tactile heartbeat, planar 48 kHz DSP (`1.92–2.60×`), Win11 EcoQoS bypass + MMCSS `AVRT_PRIORITY_HIGH`, event-driven WASAPI `EVENTCALLBACK` (`-73.5%` latency), coalescing WS broadcaster (`131.5×`), and fast cold CLI (`2.7×`).

### HID Protocol & Security
- Byte-exact USB `0x01`/`0x02` (`64 B`/`48 B`) and BT `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) with TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`), audio-haptics preservation (`valid_flag0 = 0x01|0x02` + `valid_flag2 = 0x04`), **Trigger Opcode Firewall** (`0xFC–0xFE` & legacy blocked), and 6-layer arbitration `MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT`.
- Strict loopback binding (`127.0.0.1`), `CSP default-src 'self'`, `X-Frame-Options: DENY`, CSRF/CSWSH/DNS-rebinding defenses, `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`), fail-closed `IO_REPARSE_TAG_NAME_SURROGATE` checks, and zero auto-execution of `.exe`/`.rar`/`.uf2`.

---

## Documentation

> [!TIP]
> The detailed reference guides under `docs/*.md` are currently written in **Russian**; [CONTRIBUTING.md](CONTRIBUTING.md) is in English. English translations of `docs/*.md` are welcome via PR!

- [docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md) *(Russian)* — **Windows 11 Migration & Setup Guide (`v0.6.3`)** (`23H2 / 24H2 / 26H2`, Simple/Pro UI, Plug-and-Play `P1–P11`, zero-`OpenProcess` COM sensors, `F7` + `FEAT-02`, `DS5Dongle v0.8.0` SHA-256 & pairing, Custom Local Folders, 4-ch USB audio, and `.exe` builds).
- [docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md) *(Russian)* — **DualSense Buyer's Guide** (`BDM-060` / `CFI-ZCT2W` `AK8CFIZCT2`, FCC ID revision table `BDM-010..060` & Edge, USB-C + `DS5Dongle` / Bluetooth plan, Intel CNVi warning).
- [docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md) *(Russian)* — verified survey of open-source DualSense projects, hardware dongles (`DS5Dongle` ~$7), honest comparison with Steam DSX, and Windows 10 / 11 scenarios.
- [docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md) *(Russian)* — byte-level USB/BT report layouts, CRC-32 seeds, trigger opcodes, audio-haptics format, and driver safety rules (including port `3240` isolation).
- [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md) *(Russian)* — `v0.6.0` layered architecture (including `routes_easy.py`, `_easy_preset.py`, `_auto_chains.py`, `_session_probe.py`) and Phase 2 roadmap (`.NET 10` / `HIDMaestro.Core` / `usbip-win2`, port `3241+`).
- [CONTRIBUTING.md](CONTRIBUTING.md) *(English)* — development workflow, MIT license hygiene, Mod Hub security rules, and Trigger Opcode Firewall invariants.

---

## Troubleshooting (Windows 10 / 11)

- **`py` vs `python` & virtual environments (`.venv`):**
  ```powershell
  py -3.13 -m venv .venv
  .\.venv\Scripts\Activate.ps1
  python -m pip install -e .
  ```
- **`dualsense-bridge` command not found on `PATH`:** invoke via `py -m dualsense_bridge ...` or `py run.py ...` (`doctor` and `probe-hid` work on pure Python stdlib).
- **USB-after-Bluetooth silent audio/haptics bug:** if DualSense was paired over Bluetooth and then plugged in via USB-C, Sony firmware can fail to expose the 4-ch USB audio endpoint (`VID_054C`). In `v0.6.0`, the live Win11 watcher surfaces a quiet alert. **Fix:** hold the **PS button for 10 seconds** until powered off, reconnect USB-C, and verify via `py run.py doctor`.
- **Steam Input / DS4Windows / HidHide contention:** Simple Mode game cards flag Steam Input conflicts with a copyable `steam://nav/games/details/<AppID>` shortcut; disable Steam Input for PlayStation controllers, close DS4Windows, or allowlist DualSense Bridge in **HidHide**.
- **Windows Firewall prompts (UDP ports):** **DSX UDP (`6969`)**, **CemuHook/DSU (`26760`)**, and telemetry listeners (**Forza `5300`**, **F1 `20777`**, **Codemasters `20778`**, **BeamNG `4444`**) bind strictly to **`127.0.0.1` (loopback only)**, and `P3` opens only the active sim/emulator port. Port `3240` is strictly reserved and never used.

---

## External Companion Tools (Out of Scope for DualSense Bridge)

DualSense Bridge enforces a strict **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene** policy: we intentionally **refuse** to bundle controller NVS/EEPROM flashers, automated Pico flashing (`DS5Dongle.uf2` is copied manually with SHA-256 verification), kernel drivers (`ViGEmBus` / `HidHide`), `SendInput`, DX/VK hooks, or dangerous factory opcodes (`0xFC–0xFE`). For the built-in streamer HUD, open `http://127.0.0.1:8765/overlay`. For out-of-scope tasks:

- **Stick / TMR Hardware Calibration (NVS Flash):** [dualshock-tools.github.io](https://dualshock-tools.github.io/) (browser WebHID)
- **Official Firmware & DualSense Edge Profiles (EEPROM):** [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html)
- **Virtual X360 / DS4 Controller Emulation (Kernel Driver — check anti-cheat compatibility):** [DS4Windows (`schmaldeo`)](https://github.com/schmaldeo/DS4Windows) + [ViGEmBus](https://github.com/nefarius/ViGEmBus) / [HidHide](https://github.com/nefarius/HidHide)
- **AI Microphone Noise Suppression (on top of Click-Proof Mic DSP):** [NVIDIA Broadcast](https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/) / [Krisp](https://krisp.ai/) / [SteelSeries Sonar](https://steelseries.com/gg/sonar)

---

## Development & Tests

```powershell
py -m pip install -e ".[dev]"

# Full test suite (1,317 unit/fuzz/concurrency/E2E & EXE-packaging tests, branch+statement coverage >= 95%)
py -m pytest -q --cov-branch --cov-fail-under=95

# v0.6.3 / v0.6.2 Plug-and-Play, Hardware Runtime, REST Security, Live Edge E2E & adversarial fuzzing suites
py -m pytest -q --no-cov tests/test_v063_hw_runtime.py tests/test_v063_web_security.py tests/test_v063_frontend.py tests/test_v063_adversarial.py tests/test_v062_backend.py tests/test_v062_frontend.py

# Linter, strict type checking (154 files), JS syntax (12/12), and Semgrep SAST (0 findings)
py -m ruff check src tests run.py scripts
py -m mypy --strict --explicit-package-bases src tests run.py scripts
Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
uvx semgrep --no-git-ignore --error --config p/security-audit --config p/secrets --config p/github-actions src run.py scripts .github
```

All 12 checked JS modules under `src/dualsense_bridge/web/static/`: `app.js`, `catalog_ui.js`, `easy_games_ui.js`, `easy_ui.js`, `features_ui.js`, `health_lab.js`, `overlay.js`, `panels.js`, `power_deck_ui.js`, `pro_lab_ui.js`, `trigger_canvas.js`, `visual_fx.js`.

---

## License

Released under the [MIT License](LICENSE).
