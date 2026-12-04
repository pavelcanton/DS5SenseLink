# DS5SenseLink

[🇷🇺 Русский](README.md) | **🇬🇧 English**

[![CI](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Status: v0.7.0](https://img.shields.io/badge/Status-v0.7.0-0070f3.svg)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.7.0)

> [!NOTE]
> **`v0.7.0` Release Status (`DS5SenseLink` Rebrand, "Crystal Clean" Audit, Live `BDM-060M` + `DS5Dongle v0.8.0` Hardware Verification, Zero-PII Config Backup, `DSB2:` Recipes & Core Hardening):**
> - **New in `v0.7.0`:**
>   - **Full Product Rebrand to `DS5SenseLink` (100% Backward-Compatible):** standalone Windows executable **`DS5SenseLink.exe`** and CLI command **`ds5-senselink`** (retaining the `dualsense-bridge` CLI alias and `%LOCALAPPDATA%\DualSenseBridge` user data path for seamless upgrades).
>   - **Live Hardware Verified on Sony DualSense `CFI-ZCT2W` (`BDM-060M`, IMU `0x05`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`):** fixed false `RF/USB Drops %` in Health Lab caused by 800 Hz BT ACL slot quantization under 500 Hz `DS5Dongle` polling, cleaned the System Doctor `DS5Dongle v0.8.0` banner (removed `vv` and placeholder `0 dBm`), localized Health Lab advice to Russian, and verified 4-ch USB Audio-to-Haptics (MMCSS High), 4-slot DSU UDP `:26760`, mid-pull `r2_deferred` gear protection, and reactive `ADS L2→R2` on real hardware.
>   - **Zero-PII Config Backup & Dry-Run Restore (`FEAT-003`), `DSB2:` Shareable Recipes & 6 P0 Security Fixes:** sanitized config export/import without MAC/path leaks (`GET /api/config/export`, `POST /api/config/import`), extended `DSB2:` recipes, deep HID/audio/web hardening, and hot-path API latency optimizations (`PERF-001..003`).
> - **`v0.6.4` Foundation:**
>   - **Genuine Sony `BDM-010..BDM-060` (`CFI-ZCT2W`) & Read-Only `DS5Dongle` Telemetry (`0xF7`/`0xF8`/`0xF9`):** pure Feature `0x20` board revision decoding (`BDM-010..BDM-060R/M/X` + DualSense Edge), mirrored Player LED layout detection (`BDM-040..BDM-060`), and firmware advisories (`< 0x0224`); read-only `awalol/DS5Dongle v0.8.0` config (`0xF7`), version (`0xF8`), and live RSSI/audio status (`0xF9`) strictly gated via zero-transfer `HidP_GetValueCaps` (**zero flash writes** `0xF6`/`0xFA`/`0xFB`, 6 conflict warning codes + pinned `ds5-bridge-v0.8.0.uf2` SHA-256).
>   - **Win11 Per-Process Loopback (`include_tree` / `exclude_tree`), 3.5mm Headphone Routing & Gear-Safe A2T:** selectable process-tree modes (`include_tree` / `exclude_tree`), `E_ACCESSDENIED` (PPL/anti-cheat) deny-cache with automatic fallback to System Loopback and exit recovery; automatic 3.5mm headset passthrough routing on USB 4-ch ch1–2 (zeroes ch1–2 for VCM-only when unplugged); gear-safe **Audio-to-Triggers** (`release_safe_gate=True`, `require_ads_l2` option, official opcodes `0x21`/`0x25`/`0x26` only, BT `<= 10 Hz`).
>   - **Feel Playground, 68×20 Sparklines, VCM/A2T Scopes, Zero-FOUC `theme_boot.js`, `<dialog>` & OBS `/overlay` v2:** interactive **Feel Playground** (`🔫 Курок`, `🏹 Лук`, `🏎️ ABS`, `🌧️ Дождь`, `⏹ Стоп`), live 68×20 sparklines on all 5 Feel tiles, live **VCM / A2T scopes** in Pro Audio Lab, synchronous `theme_boot.js` + Light & Dark WCAG 2.2 AA/AAA themes (`auto` / `dark` / `light`), accessible native `<dialog>` confirmations with Escape layer stack, and **OBS `/overlay` v2** (layouts `strip`/`bar`/`minimal`/`compact`/`full`, themes `glass`/`minimal`/`esports`/`chroma`/`light`/`dark`, GPU-composited status pulse `will-change: transform, opacity`, idle/hidden pause & built-in URL Builder).
>   - **Cold Standby Watchers, Sleep/Resume `Win32PowerEventsWatcher`, 4-Slot DSU, HiDPI Russian Tray & Expanded `ctl`:** hot-plug and conflict watchers stay active in Cold Standby; zero-HWND **`Win32PowerEventsWatcher`** (`PowerRegisterSuspendResumeNotification` + `WTSRegisterSessionNotification`, Dock Auto-Sleep); **4-slot CemuHook/DSU** (`DSU_MAX_SLOTS = 4` with per-slot virtual MACs); pure-Python HiDPI Windows 11 tray renderer (6 visual states, light/dark taskbar detection, rich Russian menu); expanded **`ctl`** CLI remote with auto-port discovery (`ctl status`, `ctl profile`, `ctl easy preset|cycle`, `ctl pause|resume|toggle-pause`, `ctl wait-ready`, `ctl overlay-url`, `ctl doctor --markdown`, `--soft-fail`).
>   - **Zero-PII System Doctor (14 Checks + 6 Safe Actions), `SingleInstanceMutex` & Atomic Download-First Mod Updates:** 14 read-only checks, 6 strictly allowlisted safe actions (`ms-settings:*`, read-only Steam guide without launching `steam://`, Core Audio DualSense haptics/mic gain), JSON & GitHub Markdown export; Win32 `SingleInstanceMutex` (`CreateMutexW`); atomic download-first mod updates (`mods/_installer_update_tx.py`: downloads & verifies SHA-256 *before* uninstalling the previous version, crash-recoverable tx tokens, bundle install & game rollback) with fail-closed NTFS junction & symlink guards.
>   - **Catalogs (`87` Games / `27` Mods) & Security Architecture:** expanded to **87 bundled games** (adding *Euro Truck Simulator 2*, *American Truck Simulator*, *DiRT Rally 2.0*, *EA SPORTS WRC*) and **27 curated mods**; strict CSP (`style-src 'self'`), custom **Semgrep** invariants (`.semgrep/dualsense_invariants.yml`), hash-pinned **`requirements.lock`** (`pip-audit --strict --require-hashes`), and **`0` runtime import cycles** (`deslop-please`).
> - **`v0.6.3` / `v0.6.2` / `v0.6.0` Foundation:** zero-`cmd` **Tray-Only Windows `.exe`** (`GUI Subsystem`, single-instance double-click reopen), calm default **Simple («Простой»)** UI (`?mode=simple|pro`, **`❓ Помощь`** glossary + Pro tab tooltips, Adaptive Live DualSense SVG, 5 Feel Presets, 2 Sliders, Smart Game & Mod Hub with 9 launchers + Standalone folders + `+ Своя игра` + `⭐ Рекомендуем` + visible **`Требует:`** + NexusMods Dropzone, **`P1–P9`** Plug-and-Play automation, opt-in **Couch Mode `P10–P11`**) + the complete 9-tab **Pro** workbench (Feature Waves 1–5). Standalone **`DS5SenseLink.exe`** is built and verified on **Windows 11**.
>
> **Quality & Security (`v0.7.0`):** **1,740+** unit/fuzz/concurrency/mutation/E2E & `.exe` packaging tests (`>= 95%` combined branch+statement coverage, **97.2%** AST mutation score, **7,205** Hypothesis fuzz cases, `0.00%` flake, `0` Win32/`_MEI*` leaks, and live **Playwright E2E**), **0** `ruff` errors, **0** `mypy --strict` errors (**213** Python files), **16/16** `node --check` JS modules OK, **0** Semgrep findings (including `.semgrep/dualsense_invariants.yml`), hash-pinned `requirements.lock` (`pip-audit`), **0** runtime import cycles (`deslop-please`), **WCAG 2.2 AA / AAA** (`>= 4.5:1` across Dark & Light themes + `forced-colors`) and strict **CSP** (`style-src 'self'`, `0` `.style.*` / `innerHTML`), strict **Zero-Driver / Zero-Flash / Zero-PII** guarantees, and zero `OpenProcess` on anti-cheat games. Hardware test reports on **`BDM-010..BDM-060` (`CFI-ZCT2W`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`)** and PRs are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

| ⚡ Simple Mode — PS5 Minimal Dark (Default) | ☀️ Simple Mode — PS5 Minimal Light (WCAG 2.2 AA) |
| :---: | :---: |
| [![DS5SenseLink — Simple Mode (Dark Theme)](docs/screenshots/easy_mode_dark.png)](docs/screenshots/easy_mode_dark.png) | [![DS5SenseLink — Simple Mode (Light Theme)](docs/screenshots/easy_mode_light.png)](docs/screenshots/easy_mode_light.png) |

<p align="center">
  <sub><em>Unified <code>v0.6.4</code> Web UI (captured locally from a live <code>v0.6.4</code> server in <code>--mock</code> mode, 0 console/CSP errors, 0 PII): <strong>⚡ Simple («Простой»)</strong> mode in Dark &amp; Light WCAG 2.2 AA themes with zero-FOUC <code>theme_boot.js</code>, Adaptive Live DualSense SVG, 5 Feel tiles with live 68×20 sparklines, interactive <strong>Feel Playground</strong>, 2 Strength Sliders, Games &amp; Mods hub, and zero-reload switching to <strong>🛠️ Pro</strong> (<code>?mode=simple|pro</code>).</em></sub>
</p>

---

An open-source (MIT) modular software adapter and unified **Simple + Pro** local Web UI workbench for **Sony DualSense (`BDM-010..BDM-060`, incl. `CFI-ZCT2W`) / DualSense Edge** controllers on **Windows 10 / 11** (wired **USB-C / `DS5Dongle`** and wireless **Bluetooth**):

- **Unified `⚡ Простой | 🛠️ Pro` Switcher, `theme_boot.js` & `🌙 / ☀️` Themes:** zero-reload mode switching preserving WebSocket state (`?mode=simple|pro`), zero-FOUC theme boot (`auto` / `dark` / `light`), PS5 Minimal **Dark & Light** palettes (WCAG 2.2 AA/AAA + `forced-colors`), accessible native `<dialog>` confirmations, Adaptive Live DualSense SVG (Lightbar, L2/R2 travel `%` + `FEAT-04` stops `S0..S9`), **5 atomic Feel Presets with live 68×20 sparklines** (`auto`, `fps`, `race`, `story`, `eco`), interactive **Feel Playground**, **2 Sliders** (`0–100%`), guarded **`⚡ Тест в руках`** pulse, read-only **`DS5Dongle` (`0xF7`/`0xF8`/`0xF9` via `HidP_GetValueCaps`)** telemetry, and **`DSB1:`** recipes (`#recipe=DSB1:...`).
- **Plug-and-Play Automation, Cold Standby & Sleep/Resume (`BUG-1..3`, `P1–P9`, `v0.6.4`):** zero-touch Live Haptics auto-start/pause (`0%` idle CPU), Cold Standby watchers + event-driven Win11 hot-plug (`cfgmgr32.dll!CM_Register_Notification`, zero HWND) + zero-HWND **`Win32PowerEventsWatcher`** (Sleep/Resume + Lock/Unlock + Dock Auto-Sleep), pure-COM active audio-session discovery (`IAudioSessionManager2` + `IAudioMeterInformation` — **ZERO `OpenProcess`** on EAC/Vanguard/BattlEye games!), Win11 `F7` Per-Process Loopback (`include_tree`/`exclude_tree` + `E_ACCESSDENIED` deny-cache & auto-fallback), automatic 3.5mm headphone routing on USB 4-ch, HiDPI Russian Windows 11 tray, `HKCU\...\Run` autostart toggle, single-port auto-telemetry, and **4-slot** auto-DSU `:26760` for **7 emulators**.
- **9 Read-Only Zero-PII Launchers + Standalone Custom Folders (`P5–P8`, `v0.6.4`):** **Steam, Epic Games, Rockstar Games, Xbox / Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net** + **Standalone / Custom Local Game Folders** (bounded depth `<= 3`, fail-closed system/UNC/symlink/NTFS junction protection), **87 curated games** & **27 verified Mod Hub entries** (with `⭐ Рекомендуем` priority badges, visible `Требует:` dependency chips, community reviews & collapsed loader drawer), Unknown Game 1-click learning (`P6`), proactive DualSense Mod offers with **«Не напоминать»**, post-patch mod health checks, **atomic download-first updates** with rollback, and a **NexusMods Dropzone** (`*-<ID>-*.zip`).
- **Couch Mode (`P10` Mute-hold chords + `P11` gamepad UI nav) — FORCED OFF BY DEFAULT:** strictly disabled out of the box and enabled **only via the interactive `🛋️ Управление с дивана` guide button** (zero `SendInput`, disabled during `yield_active`, and `!document.hasFocus()` guarded for UI navigation).
- **Complete 9-Tab Pro Workbench (Waves 1–5 + `v0.6.4`):** 10-zone `<canvas>` **Trigger Lab (`F2`)** with undo/templates + gear-safe `A2T` + ADS `L2→R2` (`FEAT-04`), **Live Audio-to-Haptics Pro (`F1`, `F7` Win11 `include_tree`/`exclude_tree`, `T2` DSP, `T4` Micro-Detents, VCM/A2T Scopes)**, **Multi-Pad P1–P4 (`T3`)**, **Hardware Deck & Edge (`F3`)**, **Power Guardian (`F4`)**, **Health Lab & Zero-PII Passport (`F5`)**, **4-Slot CemuHook/DSU (`F6`)**, **OBS HUD v2 (`/overlay`, `strip`/`glass`/`minimal`, `T1`)**, **DSX UDP 6969 + Wiretap (`F8`)**, **System Doctor (14 checks + 6 safe actions + JSON/MD export)**, and expanded headless CLI remote **`ctl`**.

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

# 6. Headless CLI remote (Stream Deck / Steam / Playnite / hotkeys) — auto-port discovery, presets, OBS URL, Doctor
ds5-senselink ctl status
ds5-senselink ctl profile list
ds5-senselink ctl easy preset auto
ds5-senselink ctl easy preset fps --triggers 85 --haptics 75
ds5-senselink ctl easy cycle
ds5-senselink ctl overlay-url --layout strip --theme glass
ds5-senselink ctl doctor --markdown
```

**Key `serve` CLI flags:** `--host 127.0.0.1` (loopback only), `--port 8765`, `--udp-port 6969` (`0` to disable), `--dsu-port 0` (manual or auto-started by `P3` on emulator launch; port `3240` is strictly forbidden for `--port`, `--udp-port`, and `--dsu-port`), `--mock`, `--wire-mode {usb,bluetooth}`, `--no-browser`, `--tray`, `--minimized`.

*(Also works via `$env:PYTHONPATH = "src"; py -m dualsense_bridge ...` or `ds5-senselink ...` / `dualsense-bridge ...` after `py -m pip install -e .`. Omit `--mock` when a physical DualSense is connected over USB-C, `DS5Dongle`, or Bluetooth.)*

### Standalone Windows `.exe` (`DS5SenseLink.exe`)

A ready-to-run binary (no Python required) is published under [GitHub Releases (`v0.7.0`)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.7.0) alongside `SHA256SUMS.txt` and ships the complete Simple/Pro UI, live-verified **`BDM-060M` + `DS5Dongle v0.8.0`** support, Zero-PII config backup/restore, `DSB2:` recipes, Win11 `include_tree`/`exclude_tree` + `E_ACCESSDENIED` deny-cache + 3.5mm routing + gear-safe A2T, Feel Playground + 68×20 sparklines + VCM/A2T scopes + `theme_boot.js` + `<dialog>` + OBS `/overlay` v2, Cold Standby & `Win32PowerEventsWatcher`, 4-slot DSU, HiDPI Russian tray, 14-check Doctor with 6 safe actions, `SingleInstanceMutex`, atomic download-first mod updates, zero-`cmd` tray-only GUI EXE, Plug-and-Play `P1–P11` suite, and Feature Waves 1–5.

- **Double-click `DS5SenseLink.exe` (zero-`cmd`, HiDPI tray & `SingleInstanceMutex`):** runs as a native Windows GUI binary (`IMAGE_SUBSYSTEM_WINDOWS_GUI`, zero black console window!), lives quietly in the Windows System Tray with a HiDPI dynamic icon and Russian menu (`serve --tray`), starts the local Web UI (`http://127.0.0.1:8765` in default **⚡ Simple Mode**) + DSX UDP `6969`, and opens your browser automatically. **Double-clicking again** is guarded by `SingleInstanceMutex` (`CreateMutexW`) and loopback probing, cleanly reopens the UI in your browser, and exits `0` with zero duplicate processes. When unplugged, both Simple and Pro start in Cold Standby with live watchers and explicit opt-in `Demo / Mock`. User data stays under `%LOCALAPPDATA%\DualSenseBridge` (overrideable via `DUALSENSE_DATA_DIR`) for seamless upgrades.
- **CLI usage from PowerShell / Terminal** (automatically attaches output to the parent console with zero `OpenProcess`):
  ```powershell
  .\DS5SenseLink.exe --version
  .\DS5SenseLink.exe doctor --json
  .\DS5SenseLink.exe probe-hid
  .\DS5SenseLink.exe sync-catalogs
  .\DS5SenseLink.exe serve --mock --port 8765 --no-browser
  .\DS5SenseLink.exe serve --tray --minimized --dsu-port 26760
  .\DS5SenseLink.exe ctl status --json
  .\DS5SenseLink.exe ctl profile select fps_shooter
  .\DS5SenseLink.exe ctl easy preset fps --triggers 85 --haptics 75
  .\DS5SenseLink.exe ctl overlay-url --layout strip --theme glass
  .\DS5SenseLink.exe ctl doctor --markdown
  .\DS5SenseLink.exe ctl trigger apply --side right --preset returnal_dual_stage
  ```
  *(Environment flags: `DUALSENSE_MOCK=1`, `DUALSENSE_NO_BROWSER=1`, `DUALSENSE_NO_PAUSE=1`, `DUALSENSE_DATA_DIR`.)*
- **Build and live smoke-test from source:**
  ```powershell
  py -m pip install -e ".[build]"
  py scripts/build_exe.py        # builds dist/DS5SenseLink.exe and runs CLI/HTTP/CSRF/WS smoke tests
  py scripts/build_exe.py --onedir
  py scripts/build_exe.py --smoke-only
  ```

---

## UI Screenshots (`Simple` & `Pro Lab`)

> All 14 screenshots are captured locally from a live **`v0.6.4`** server in the built-in `Mock` simulator (`py run.py serve --mock`, `0` console/CSP errors, `0` host PII): **Simple Mode (`v0.6.4`)** in Dark & Light themes above (showing live SVG, 5 Feel cards with 68×20 sparklines, Feel Playground & games section), and **Pro Lab tabs (`/?mode=pro`)** plus the transparent **OBS HUD v2 (`/overlay`)** below. Click any image to view full resolution.

| Pro: Controller & Connection (`/?mode=pro`, `v0.6.4` Topbar) | Pro: Trigger Lab (`F2` 10-Zone `<canvas>`, Undo, `DSB1:`) |
| :---: | :---: |
| [![Pro Overview](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) |

| Pro: Live Audio-to-Haptics (WASAPI / BT `0x32` + Mic DSP) | Pro: Power Deck, Edge (`F3`), Guardian (`F4`) & Multi-Pad (`T3`) |
| :---: | :---: |
| [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) | [![Power Deck & Multi-Pad](docs/screenshots/power_deck_multipad.png)](docs/screenshots/power_deck_multipad.png) |

| Pro Audio Lab (`F1` Mixer, `A2T` + Scopes, `F7` Win11, `T2`, `T4`) | Racing Telemetry (`F8-Sim`) & 4-Slot CemuHook/DSU (`F6`) |
| :---: | :---: |
| [![Pro Audio Lab](docs/screenshots/pro_audio_lab.png)](docs/screenshots/pro_audio_lab.png) | [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) |

<details>
<summary><strong>More Pro tabs &amp; modes: Controller Health Lab, DSX UDP + F8-Wiretap, OBS HUD v2, Games &amp; Profiles, Mod Hub, Buyer's Guide</strong></summary>

<br />

| Controller Health Lab & Zero-PII Passport (`F5`, Read-Only) | Transparent OBS Browser Source HUD v2 (`/overlay`, `T1` + `FEAT-04`) |
| :---: | :---: |
| [![Controller Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

| DSX Legacy UDP 6969 + F8-Wiretap Inspector (HID Diff / Arbitration) | Games & Profiles (87 Games + 9 Launchers + Custom Folders + Sync) |
| :---: | :---: |
| [![DSX UDP 6969 & Wiretap](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![Games & Profiles](docs/screenshots/games.png)](docs/screenshots/games.png) |

| Mod Hub (27 Entries, SHA-256, Post-Patch Health, Rollback) | DualSense Buyer's Guide (`BDM-010..060` / `AK8CFIZCT2`) & OBS Builder |
| :---: | :---: |
| [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) | [![DualSense Buyer's Guide](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png) |

<sub><em>Privacy note: the <strong>System Doctor</strong> tab (14 read-only local host checks, also available via <code>py run.py doctor</code>) is intentionally excluded from the public gallery to avoid exposing host-specific configuration. The <strong>Controller Health Lab</strong> capture shows strictly the Zero-PII controller diagnostic card with zero host metadata.</em></sub>

</details>

---

## What's New in `v0.6.4`, `v0.6.3` & `v0.6.0` — `BDM-010..060`, Scopes & `/overlay` v2, Watchers & Hardening

### 0. New in `v0.6.4` — Hardware Revisions, Win11 Loopback, Feel Playground, Watchers, Doctor (14) & Security
- **Genuine `BDM-010..BDM-060` (`CFI-ZCT2W`) & Read-Only `DS5Dongle` (`0xF7`/`0xF8`/`0xF9`):** `decode_board_revision()` decodes board revisions (`BDM-010..BDM-060R/M/X` + DualSense Edge), mirrored Player LED layouts (`BDM-040..BDM-060`), and firmware advisories (`< 0x0224`) from read-only Feature `0x20`. `awalol/DS5Dongle` telemetry (`0xF7` Config v5, `0xF8` version, `0xF9` RSSI dBm + Mic/Speaker active flags) is strictly gated via zero-transfer `HidP_GetValueCaps` (**zero flash writes** `0xF6`/`0xFA`/`0xFB`), surfacing up to 6 conflict warnings (`DONGLE_LOCK_VOLUME`, `DONGLE_TRIGGER_REDUCE`, `DONGLE_FORCED_MIC`, `DONGLE_FORCED_SPEAKER`, `DONGLE_OUTDATED_FW`, `DONGLE_WEAK_RSSI`) alongside passive `BOOTSEL` detection and pinned SHA-256 for `ds5-bridge-v0.8.0.uf2`.
- **Win11 Per-Process Loopback (`include_tree` / `exclude_tree`), 3.5mm Headphone Routing & Gear-Safe A2T:** `audio/process_loopback.py` and `_process_follow.py` support process-tree inclusion (`include_tree`) and exclusion (`exclude_tree`), cache `E_ACCESSDENIED` (PPL/anti-cheat) PIDs to prevent retry storms, and automatically fall back to System Loopback (including `fallback_to_system_on_exit`); `live_stream.py` routes 3.5mm headset passthrough on USB 4-ch ch1–2 (`set_headphones_connected()`, zeroing ch1–2 for VCM-only when unplugged); **Audio-to-Triggers** adds gear protection (`release_safe_gate=True`, blocking trigger swaps during `r2 >= 16`/`l2 >= 16`) and `require_ads_l2`.
- **Feel Playground, 68×20 Sparklines, VCM/A2T Scopes, `theme_boot.js`, `<dialog>` & OBS `/overlay` v2:** Simple UI adds an interactive **Feel Playground** (`🔫 Курок`, `🏹 Лук`, `🏎️ ABS`, `🌧️ Дождь`, `⏹ Стоп`) and live 68×20 force-curve sparklines on every Feel tile; Pro Audio Lab adds live **VCM & A2T oscilloscopes**; synchronous `theme_boot.js` eliminates FOUC across `auto`/`dark`/`light` (WCAG 2.2 AA/AAA); destructive confirmations use native `<dialog id="dsb-confirm-dialog">` with a universal Escape stack and focus restoration; **OBS `/overlay` v2** supports `full`/`compact`/`minimal`/`bar`/`strip` layouts, `dark`/`light`/`glass`/`minimal`/`esports`/`chroma` themes, CSP-pure `opacity`/`scale`/`blur`/`hide_offline`/`lang` buckets, GPU-composited status pulse (`will-change: transform, opacity`), and OBS visibility idle pause.
- **Cold Standby Watchers, `Win32PowerEventsWatcher`, 4-Slot DSU, HiDPI Russian Tray & Expanded `ctl`:** hot-plug and conflict watchers stay active in Cold Standby; `core/_runtime/_power_events.py` registers zero-HWND `PowerRegisterSuspendResumeNotification` (debounced resume) + `WTSRegisterSessionNotification` (lock/unlock) + Dock Auto-Sleep; CemuHook/DSU expands to **4 slots** (`DSU_MAX_SLOTS = 4` with per-slot virtual MACs); `core/_runtime/_tray_icon.py` renders HiDPI icons (6 states, Windows 11 light/dark taskbar detection) with a rich Russian popup menu; `ds5-senselink ctl` auto-discovers the active loopback port (`_client_discovery.py`) and adds `pause`/`resume`/`toggle-pause`, `wait-ready`, `easy cycle`, `haptics toggle`, `overlay-url`, `doctor [--markdown]`, and `--soft-fail`.
- **Zero-PII System Doctor (14 Checks + 6 Safe Actions + Export), `SingleInstanceMutex` & Atomic Download-First Mod Updates:** 14 read-only checks (7 base + 7 conflict/readiness checks including `DS5_DONGLE_READINESS`, `SPECIAL_K_PADWAVE_CONFLICT`, and `DUALSENSE_MIC_ZERO_VOLUME`), 6 allowlisted safe actions (`open_windows_sound`, `open_windows_bluetooth`, `open_windows_startup`, `open_steam_game_properties`, `fix_dualsense_haptics_volume`, `fix_dualsense_mic_gain`), and JSON / GitHub Markdown export; Win32 `SingleInstanceMutex` (`CreateMutexW`); transactional download-first mod updates (`mods/_installer_update_tx.py`) download and verify SHA-256 before removing the previous version with crash recovery, bundle install, game rollback, and fail-closed NTFS junction/symlink guards.
- **`v0.6.3` / `v0.6.2` / `v0.6.1` Foundation:** zero-`cmd` Tray-Only `.exe` (`console=False`, Toolhelp32 `AttachConsole` with zero `OpenProcess`), visible **`Требует:`** dependency chips, stale `synced_mods.json` cache merge/pruning, **`❓ Помощь`** glossary, tailored **`Профиль: Вестерн (RDR2)`**, persistent `direct_hid_yield_games`, honest Standby, and Light Theme AAA (`>= 7.29:1`) contrast on Trigger Lab canvases.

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
  - **Expanded Catalogs (`v0.6.4` + `P8`):** **87 curated games** (`43` `native_usb_yield`, `21` auto-profiles, `13` racing telemetry sims — adding *Euro Truck Simulator 2*, *American Truck Simulator*, *DiRT Rally 2.0*, and *EA SPORTS WRC* in `v0.6.4`, `7` DSU emulators, `3` DSX UDP 6969, plus 2025–2026 titles: *SILENT HILL f*, *Lost Soul Aside*, *Until Dawn*, *Borderlands 4*, *Resident Evil Requiem*, *Indiana Jones and the Great Circle*, *Battlefield 6*, *ELDEN RING NIGHTREIGN*, *Marvel Rivals*, *Oblivion Remastered*, *Split Fiction*, *WUCHANG: Fallen Feathers*, *Dying Light: The Beast*, *Mafia: The Old Country*, *ARC Raiders*, *Crimson Desert*) and **27 verified Mod Hub entries** (`23` GitHub Releases + `4` NexusMods) plus passive `Special K` / `PadWave` advisories.

### 3. Couch Mode (`P10` + `P11`) — FORCED OFF BY DEFAULT

> [!IMPORTANT]
> **Both Couch Mode features (`P10` Mute-hold controller chords and `P11` gamepad UI navigation) are FORCED OFF by default (`chords_enabled = False`, `couchNavEnabled = False`)** so controller buttons can never accidentally trigger launcher actions during gameplay. They can **only be enabled via the interactive `🛋️ Управление с дивана` guide button**, which first opens a clear shortcut cheat-sheet with independent opt-in toggles:
> - **`P10` Mute-Hold / Edge Fn Chords (zero `SendInput`, disabled during `yield_active`):** `Mute + D-Pad ←/→` (cycle 5 Feel modes with 0.4s Lightbar/VCM confirmation), `Mute + D-Pad ↑/↓` (haptics/volume step), `Mute + Touchpad` (toggle Live Haptics), `Mute + Options 1.5s` (clean BT ACL disconnect), and `Edge Fn + D-Pad ←/→`.
> - **`P11` Gamepad UI Navigation (zero `SendInput`):** `D-Pad / Left Stick`, `✕` (activate), `○` (close panel), `L1 / R1` — strictly gated by **`!document.hasFocus()` / `document.hidden`** and disabled during `yield_active`, operating solely while the DS5SenseLink window is focused.

---

## Pro Engineering Stack (Feature Waves 1–5 & Core Platform)

### Feature Wave 1 — Hardware Mixer, Interactive Trigger Lab, A2T, Extended Sim Telemetry & OBS HUD
- **`F1` — 7-Register Hardware Mixer & Channel Test (`audio/channel_test.py`, `protocol/reports.py`, `mods/dsx_udp.py`):** direct HID control of `speaker_volume`, `headphone_volume`, `mic_volume`, `audio_control`, `audio_control2`, `led_brightness`, `motor_power_reduction`; isolated `VCM L / R / Both` & `USB Speaker L / R` bursts; live DSX `Type 10` audio haptics.
- **`F2` — Interactive 10-Zone Trigger Lab, A/B & `DSB1:` Recipes (`core/recipes.py`, `web/static/trigger_canvas.js`):** HiDPI `<canvas>` force-curve painter (pointer + keyboard `←/→/↑/↓/0–8`), L2 vs R2 A/B comparator, shareable `DSB1:` codes (`zlib` + `base64url` + CRC-32 + Trigger Opcode Firewall).
- **`A2T` — Opt-In Gear-Safe Audio-to-Trigger Recoil (`core/audio_trigger.py`):** OFF by default; official opcodes only (`0x21`/`0x25`/`0x26`) with gear protection (`release_safe_gate=True`, blocking trigger swaps when pulled `>= 16`), optional `require_ads_l2`, adaptive EMA noise floor, and BT `<= 10 Hz` rate guard.
- **`F8-Sim` — Extended Racing & Truck Sim Telemetry (`telemetry/parsers.py`, `telemetry/receivers.py`):** Forza `:5300` (FH5/FH6/FM2023), EA SPORTS F1 24/25/26 `:20777`, Assetto Corsa / ACC / AC EVO SHM, BeamNG `:4444`, Codemasters UDP `:20778` (DiRT Rally 2.0 / EA SPORTS WRC / GRID), and SCS SHM (ETS2 / ATS).
- **`T1` — Transparent OBS Browser Source HUD v2 (`/overlay`, `web/static/overlay.*`):** `http://127.0.0.1:8765/overlay` with CSP-pure parameters (`layout=full|compact|minimal|bar|strip`, `theme=dark|light|glass|minimal|esports|chroma`, `opacity`, `scale`, `blur`, `hide_offline`, `lang=ru|en`), GPU-composited status pulse, live Lightbar accent, L2/R2 curves + decoded `FEAT-04` trigger motor status, VCM RMS meters, gyro tilt radar, and OBS visibility pause.

### Feature Wave 2 — Hardware Control Deck & Edge, HiDPI Tray / Power Guardian, Health Lab & 4-Slot CemuHook/DSU
- **`F3` — Hardware Control Deck & Read-Only DualSense Edge (`core/hardware_deck.py`, `audio/endpoint_volume.py`, `protocol/edge.py`):** opt-in Windows master/mic volume & mute via pure-`ctypes` **Core Audio COM (`IAudioEndpointVolume`)** (zero `SendInput`) plus read-only **DualSense Edge (`PID 0x0DF2`)** decoder (`Fn-L/R`, rear paddles, profile slot 1–4, mechanical L2/R2 stops).
- **`F4` — HiDPI Win32 System Tray, Power Guardian, Sleep/Resume & Dynamic Lightbar (`core/win32_tray.py`, `core/_runtime/_tray_icon.py`, `core/_runtime/_power_events.py`, `core/power_guardian.py`, `core/led_effects.py`):** pure-`ctypes` HiDPI tray icon with 6 status states and rich Russian menu (`--tray`, `--minimized`), zero-HWND `Win32PowerEventsWatcher` (Sleep/Resume + Lock/Unlock + Dock Auto-Sleep), Idle Trigger Disarm, Auto Eco-Throttle, 5-LED Battery Fuel Bar, clean BT disconnect via `IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041000C`, never calls `BluetoothRemoveDevice`), and Dynamic Lightbar modes (`static`, `battery`, `charging_pulse`, `audio_reactive`).
- **`F5` — Controller Health Lab & Zero-PII Passport (`core/health_bench.py`, `web/static/health_lab.js`):** strictly read-only (**0 NVS/EEPROM writes**): `Polling Hz`, `p50/p95/p99`, drop %, 36-sector analog stick circularity radar & heatmap, drift/snapback, safe Actuator Bench, and Markdown/JSON Zero-PII Health Passport export.
- **`F6` — 4-Slot CemuHook / DSU v1001 & Fast HID Input Pump (`telemetry/dsu_server.py`, `protocol/calibration.py`, `core/_runtime/_hid_async.py`):** loopback `127.0.0.1:26760` supporting up to 4 slots (`DSU_MAX_SLOTS = 4`) with virtual slot MACs, read-only `Feature 0x05` factory IMU calibration, and decoupled `FastHidInputPump` (`>=125–250 Hz`).

### Feature Wave 3 — Win11 Per-Process Loopback (`include_tree`/`exclude_tree`), DSP T2, Wiretap, VCM Micro-Detents & Multi-Pad
- **`F7` — Win11 Per-Process WASAPI Loopback (`audio/process_loopback.py`):** per-game audio isolation (`ActivateAudioInterfaceAsync`, Win11 `Build >= 20348`) with `include_tree`/`exclude_tree` modes, `E_ACCESSDENIED` (PPL) deny-cache, automatic System Loopback fallback, and explicit fail-closed degradation on Win10.
- **`T2` — M/S Center-Duck + Transient Shaper (`audio/haptics.py`):** single-pass planar `transient_center_duck` DSP (voice-center ducking + 2/45 ms transient boost, `< 1 ms` per 480 frames) plus automatic 3.5mm headphone passthrough routing on USB 4-ch ch1–2.
- **`F8-Wiretap` — Read-Only Bridge Wiretap (`core/wiretap.py`):** opt-in 100-event ring buffer across `arbitration`, `hid_diff`, and PII-scrubbed `dsx_packet`.
- **`T4` — Trigger-Sync VCM Micro-Detents (`core/trigger_detents.py`):** opt-in Schmitt-hysteresis VCM click pulses along L2/R2 travel without touching trigger HID opcodes.
- **`T3` — Multi-Controller Hub (`core/multi_pad.py`):** up to 4 DualSense / Edge pads on slots P1–P4 (PS5 LED masks `0x04 / 0x0A / 0x15 / 0x1B`) with an honest BT `0x32` shared bandwidth advisory.

### Feature Wave 5 — Pre-Flight Conflict Auditor (14 Checks), F7 Game-Follow, Expanded `ctl`, Reactive ADS & Performance
- **`FEAT-01` — Pre-Flight Conflict Auditor & System Doctor (`doctor/checks.py`, `doctor/conflicts.py`, `doctor/actions.py`, `doctor/report_export.py`):** 14 read-only checks (including `AUDIO_DEFAULT_HIJACK`, `DUALSENSE_HAPTICS_ENDPOINT_HEALTH`, `STEAM_INPUT_CONFLICT`, `COMPETING_HID_APPS`, `DS5_DONGLE_READINESS`, `SPECIAL_K_PADWAVE_CONFLICT`, `DUALSENSE_MIC_ZERO_VOLUME`), 6 strictly allowlisted safe actions, and Zero-PII JSON/Markdown report export.
- **`FEAT-02` — Win11 `F7` Game-Follow Auto-Attach (`core/_runtime/_process_follow.py`):** foreground game auto-attach with `E_ACCESSDENIED` (PPL) deny-cache, `fallback_to_system_on_exit`, sticky Alt-Tab, and manual PID pin precedence.
- **`FEAT-03` — Expanded Headless Local CLI Remote (`web/client.py`, `web/_client_discovery.py`, `ds5-senselink ctl`):** 100% stdlib + Layer 0 local REST controller with automatic port discovery and `--soft-fail`: `status`, `battery`, **`easy preset <auto|fps|race|story|eco>`**, **`easy cycle`**, `profile list|select`, `trigger apply|disarm`, `recipe apply`, `haptics start|stop|toggle`, `yield on|off`, `dsu start|stop`, `bt-disconnect`, `slot select`, **`pause|resume|toggle-pause`**, **`wait-ready`**, **`overlay-url`**, and **`doctor [--markdown]`** (auto-CSRF, `csrf_token` stripping, Trigger Opcode Firewall, port `3240` hard-block, exit codes `0`/`2`/`3`).
- **`FEAT-04` — Decoded Trigger Feedback & Safe Release-Gated ADS `L2→R2` (`protocol/triggers.py`, `core/_runtime/_trigger_rules.py`):** live trigger motor feedback decoding across `/api/state`, Simple UI & `/overlay`, static 10-zone `returnal_dual_stage` preset, and opt-in release-gated (`r2 < 16`) `L2→R2` ADS coupling.
- **`FEAT-05` & `PERF-01..09`:** per-profile `haptics_dsp` override, opt-in `10%/5%` low-battery tactile heartbeat, planar 48 kHz DSP (`1.92–2.60×`), Win11 EcoQoS bypass + MMCSS `AVRT_PRIORITY_HIGH`, event-driven WASAPI `EVENTCALLBACK` (`-73.5%` latency), coalescing WS broadcaster (`131.5×`), and fast cold CLI (`2.7×`).

### HID Protocol & Security
- Byte-exact USB `0x01`/`0x02` (`64 B`/`48 B`) and BT `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) with TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`), pure Feature `0x20` `BDM-010..BDM-060` (`CFI-ZCT2W`) decoding, read-only `DS5Dongle` telemetry (`0xF7`/`0xF8`/`0xF9` gated via `HidP_GetValueCaps`, zero flash writes), audio-haptics preservation (`valid_flag0 = 0x01|0x02` + `valid_flag2 = 0x04`), **Trigger Opcode Firewall** (`0xFC–0xFE` & legacy blocked), and 6-layer arbitration `MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT`.
- Strict loopback binding (`127.0.0.1`), strict **CSP** (`default-src 'self'; script-src 'self'; style-src 'self'`), `X-Frame-Options: DENY`, `Permissions-Policy`, CSRF/CSWSH/DNS-rebinding defenses, duplicate-JSON-key rejection, `SingleInstanceMutex`, `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`), fail-closed `IO_REPARSE_TAG_NAME_SURROGATE` / NTFS junction checks, custom **Semgrep** invariants (`.semgrep/dualsense_invariants.yml`), hash-pinned **`requirements.lock`** (`pip-audit`), `0` runtime import cycles, and zero auto-execution of `.exe`/`.rar`/`.uf2`.

---

## Documentation

> [!TIP]
> The detailed reference guides under `docs/*.md` are currently written in **Russian**; [CONTRIBUTING.md](CONTRIBUTING.md) is in English. English translations of `docs/*.md` are welcome via PR!

- [docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md) *(Russian)* — **Windows 11 Migration & Setup Guide (`v0.6.4`)** (`23H2 / 24H2 / 26H2`, Simple/Pro UI, `BDM-010..060` & read-only `DS5Dongle` `0xF7`–`0xF9`, `include_tree`/`exclude_tree` + `E_ACCESSDENIED` deny-cache, 3.5mm routing, `Win32PowerEventsWatcher`, 14-check Doctor, `SingleInstanceMutex`, HiDPI tray, and `.exe` builds).
- [docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md) *(Russian)* — **DualSense Buyer's Guide** (`BDM-060` / `CFI-ZCT2W` `AK8CFIZCT2`, FCC ID revision table `BDM-010..060` & Edge, USB-C + `DS5Dongle` / Bluetooth plan, Intel CNVi warning).
- [docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md) *(Russian)* — verified survey of open-source DualSense projects, hardware dongles (`DS5Dongle` ~$7), honest comparison with Steam DSX, and Windows 10 / 11 scenarios.
- [docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md) *(Russian)* — byte-level USB/BT report layouts, CRC-32 seeds, trigger opcodes, audio-haptics format, and driver safety rules (including port `3240` isolation).
- [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md) *(Russian)* — `v0.6.4` layered architecture (`0` runtime import cycles, `16` flat JS modules, `_power_events.py`, `_tray_icon.py`, `_installer_update_tx.py`, `doctor/{actions,report_export}.py`, `.semgrep/dualsense_invariants.yml`, `requirements.lock`) and Phase 2 roadmap (`.NET 10` / `HIDMaestro.Core` / `usbip-win2`, port `3241+`).
- [CONTRIBUTING.md](CONTRIBUTING.md) *(English)* — development workflow, MIT license hygiene, Mod Hub security rules, and Trigger Opcode Firewall invariants.

---

## Troubleshooting (Windows 10 / 11)

- **`py` vs `python` & virtual environments (`.venv`):**
  ```powershell
  py -3.13 -m venv .venv
  .\.venv\Scripts\Activate.ps1
  python -m pip install -e .
  ```
- **`ds5-senselink` (or `dualsense-bridge`) command not found on `PATH`:** invoke via `py -m dualsense_bridge ...` or `py run.py ...` (`doctor` and `probe-hid` work on pure Python stdlib).
- **USB-after-Bluetooth silent audio/haptics bug:** if DualSense was paired over Bluetooth and then plugged in via USB-C, Sony firmware can fail to expose the 4-ch USB audio endpoint (`VID_054C`). In `v0.6.0`, the live Win11 watcher surfaces a quiet alert. **Fix:** hold the **PS button for 10 seconds** until powered off, reconnect USB-C, and verify via `py run.py doctor`.
- **Steam Input / DS4Windows / HidHide contention:** Simple Mode game cards flag Steam Input conflicts with a copyable `steam://nav/games/details/<AppID>` shortcut; disable Steam Input for PlayStation controllers, close DS4Windows, or allowlist DS5SenseLink in **HidHide**.
- **Windows Firewall prompts (UDP ports):** **DSX UDP (`6969`)**, **CemuHook/DSU (`26760`)**, and telemetry listeners (**Forza `5300`**, **F1 `20777`**, **Codemasters `20778`**, **BeamNG `4444`**) bind strictly to **`127.0.0.1` (loopback only)**, and `P3` opens only the active sim/emulator port. Port `3240` is strictly reserved and never used.

---

## External Companion Tools (Out of Scope for DS5SenseLink)

DS5SenseLink enforces a strict **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene** policy: we intentionally **refuse** to bundle controller NVS/EEPROM flashers, automated Pico flashing (`DS5Dongle.uf2` is copied manually with SHA-256 verification), kernel drivers (`ViGEmBus` / `HidHide`), `SendInput`, DX/VK hooks, or dangerous factory opcodes (`0xFC–0xFE`). For the built-in streamer HUD, open `http://127.0.0.1:8765/overlay`. For out-of-scope tasks:

- **Stick / TMR Hardware Calibration (NVS Flash):** [dualshock-tools.github.io](https://dualshock-tools.github.io/) (browser WebHID)
- **Official Firmware & DualSense Edge Profiles (EEPROM):** [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html)
- **Virtual X360 / DS4 Controller Emulation (Kernel Driver — check anti-cheat compatibility):** [DS4Windows (`schmaldeo`)](https://github.com/schmaldeo/DS4Windows) + [ViGEmBus](https://github.com/nefarius/ViGEmBus) / [HidHide](https://github.com/nefarius/HidHide)
- **AI Microphone Noise Suppression (on top of Click-Proof Mic DSP):** [NVIDIA Broadcast](https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/) / [Krisp](https://krisp.ai/) / [SteelSeries Sonar](https://steelseries.com/gg/sonar)

---

## Development & Tests

```powershell
py -m pip install -e ".[dev]"

# Full test suite (1,740+ unit/fuzz/concurrency/mutation/E2E & EXE-packaging tests, branch+statement coverage >= 95%)
py -m pytest -q --cov-branch --cov-fail-under=95

# Core suites (Audio/Doctor, HID/DS5Dongle, Mods/Scanner, Web API, Tray, WCAG/Overlay, Chaos, Hypothesis & Playwright E2E)
py -m pytest -q --no-cov tests/test_v064_audio_doctor.py tests/test_v064_synthetic_hid.py tests/test_v064_mods_scanner.py tests/test_v064_web_api.py tests/test_v064_win32_tray.py tests/test_v064_css_wcag_static.py tests/test_v064_playwright_deep.py

# Linter, strict type checking (213 Python files), JS syntax (16/16), Semgrep SAST + invariants, and pip-audit
py -m ruff check src tests run.py scripts dualsense_bridge.spec
py -m mypy --strict --explicit-package-bases src tests run.py scripts
Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
uvx semgrep --no-git-ignore --error --config p/security-audit --config p/secrets --config p/github-actions --config .semgrep/dualsense_invariants.yml src run.py scripts .github
uvx pip-audit --strict --require-hashes --disable-pip -r requirements.lock
```

All 16 checked JS modules under `src/dualsense_bridge/web/static/`: `app.js`, `catalog_ui.js`, `dualsense_svg.js`, `easy_games_ui.js`, `easy_ui.js`, `features_ui.js`, `health_lab.js`, `overlay.js`, `panels.js`, `power_deck_ui.js`, `pro_lab_ui.js`, `ru_errors.js`, `theme_boot.js`, `trigger_canvas.js`, `visual_fx.js`, `visual_widgets.js`.

---

## License

Released under the [MIT License](LICENSE).
