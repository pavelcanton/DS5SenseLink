# Changelog

All notable changes to **DS5SenseLink** are documented in this file.  
Download ready-to-run Windows builds from **[GitHub Releases](https://github.com/pavelcanton/DS5SenseLink/releases)**.

---

## [v0.8.3](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.3) — 2026-12-20

### Final Python Patch — Exploratory QA Fixes, Privacy & UI Polish
- **OBS Overlay Privacy Fix (P1):** Stopped leaking non-game desktop `foreground_exe` (e.g. browsers/messengers) into `/overlay` by default; displays catalog game title or `DS5SenseLink`, with explicit opt-in via `?show_exe=1`. Also scaled and vertically centered the opt-in mini-DualSense silhouette (`?show=...,pad`) beside `GYRO / TILT`.
- **Smart Running-Game Process Picker (P1):** Expanded system/Defender/helper exclusion filters and ranked visible titled top-level windows first using pure `user32.dll` (`EnumWindows` + `IsWindowVisible` + `GetWindowTextLengthW > 0`, strictly zero `OpenProcess` and zero window-title PII reading). Replaced hard 10/12 item caps with live search filtering and scrollable lists in both Simple and Pro pickers.
- **Toast Stack, Topbar & Narrow Viewport Layout (P2/P3):** Fixed toast stack overlap over `#banner-alert` (`#banner-alert:not(.hidden) ~ .dsb-toast-stack`), unified close buttons (`×`), fitted Pro RU header cleanly into 1 row (`54px`) at `1440×900` with formatted `Слой: Шутер` / `Source: FPS` pill, converted `<= 480px` `.tablist` to a single horizontal scrollable row, and aligned Health Lab's reset button into the actuator toolbar.
- **Complete RU/EN Localization & Controls Polish (P2/P3):** Eliminated remaining Cyrillic tokens in EN mode (`Idle: 6m 55s`, Force Curve legend, VCM scope, serial decoder verdicts, DSB1/DSB2 status, theme `aria-label`, live A2T language), wrapped `.zip` `<input type="file">` controls in localized `.dsb-file-wrap` pickers, prevented `<select>` multi-line wrapping & duplicate picker icons, added an explicit disabled-UDP hint on the DSX tab, unified the Profiles Clone button style, and wrapped `ResizeObserver` callbacks in coalesced `requestAnimationFrame` (`0` console errors).

### Verified
- `2,217` local tests (`96.23%` branch+statement coverage), `ruff=0`, `mypy --strict=0` (`277` files), `16/16` JS `node --check`, live Edge visual + E2E verification, and CPython `3.13.18` standalone `.exe` live smoke (`0` `_MEI*` leaks).

---

## [v0.8.2](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.2) — 2026-12-15

### Security, Reliability & Hardening (Full Audit Release)
- **CPython 3.13.18 + OpenSSL 3.5.9 Standalone Packaging:** Rebuilt standalone `DS5SenseLink.exe` on patched CPython `3.13.18` / `OpenSSL 3.5.9` (`pyexpat`/`xml` excluded), with complete bundled `LICENSE`, `NOTICE`, and `THIRD_PARTY_LICENSES.txt` (including `libmpdec` BSD-2-Clause, `libffi`, `propcache`/`yarl` Apache-2.0 NOTICE, OpenSSL, CPython, and PyInstaller attributions).
- **Zero-PII Doctor Scrubber Overhaul:** Modularized `doctor/_scrub_core` with comprehensive obfuscation, IPv6, URL-boundary, YAML/JSON container, bare-CR, and path-redaction hardening across `doctor` reports and exports.
- **Transactional Mod Installer & Storage Safety:** Atomic non-LIFO overlapping mod update/reinstall handoff and rollback, NTFS junction/symlink escape prevention, Win32 temp-dir owner verification supporting both standard `TokenUser` and elevated `TokenOwner` SIDs, and future `schema_version` preservation in Pro settings.
- **Concurrency, Audio & Runtime Stability:** Offloaded blocking HID I/O from DSX UDP callbacks, hardened cross-loop gates and tray startup cancellation cleanup, bounded Win32 DLL cache, and tightened WASAPI/DSU/telemetry bounds.
- **Web UI & OBS Overlay Polish:** Preserved gamepad `.gp-focus` across 25 Hz WebSocket updates in Simple mode, fixed OBS `/overlay` DOM cache invalidation on reconnect (`wsOpen`/`rawMode`), and unified Russian microcopy across Simple/Pro/SVG views.

### Verified
- `2,213` local tests (`2,167` CI tests, `96.23%` branch+statement coverage), `ruff=0`, `mypy --strict=0` (`276` files), `16/16` JS `node --check`, Semgrep SAST + `pip-audit` clean, and full `.exe` live smoke & zero `_MEI*` leak verification.

---

## [v0.8.1](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.1) — 2026-12-05

### Added
- **Standalone Desktop App Window Mode (Default):** Opens the local UI in a chromeless Edge / Chrome / Brave `--app=` window by default with graceful browser fallback, tray toggles (*Open in standalone window* / *Open in browser*), CLI `--app-window` / `--browser` flags, Pro Overview settings card (`GET/POST /api/desktop-prefs`), and dynamic `/manifest.webmanifest`.
- **Opt-In Configurable Win32 `RegisterHotKey` Global Hotkeys:** Disabled by default (`0` keyboard hooks, `0` `SendInput`), with user-customizable keybindings, Russian/non-Latin keyboard layout capture (`evt.code`), live conflict badges (`Active` / `Conflict` / `Off`), and protection against OS traps (`Alt+F4`, `Ctrl+C/V/X/A/Z`).
- **In-UI Keyboard Shortcuts:** `Shift+Esc` for instant panic reset (triggers `0x05` off + motors `0`) and `Alt+1..9` for quick Pro tab switching.
- **OBS Overlay Mini-DualSense Silhouette (`?show=...,pad`):** Opt-in live SVG silhouette (buttons, D-Pad, sticks, L2/R2 travel bars, Lightbar) plus a toggle in the OBS URL Builder while keeping bare `/overlay` unchanged.

### Verified
- `1,754` tests passed (`96.01%` branch+statement coverage), `ruff=0`, `mypy --strict=0`, `16/16` JS `node --check`, `11/11` `.exe` smoke tests, Semgrep SAST + `pip-audit` clean.

---

## [v0.8.0](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.0) — 2026-12-05

### Added
- **Bilingual RU / EN Web UI (`🌐 RU / EN`) & English README (`README.en.md`):** Instant zero-reload language switcher in Simple and Pro modes (`localStorage`, `?lang=en|ru`) with full English coverage and refreshed Zero-PII screenshots.
- **DS5SenseLink Branding & Live Hardware Validation:** Verified on physical Sony DualSense `CFI-ZCT2W` (`BDM-060M`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`), including 4-ch USB Audio-to-Haptics (MMCSS High), 4-slot DSU UDP `:26760`, `r2_deferred` trigger gear protection, reactive `ADS L2→R2`, and 800 Hz BT ACL quantization awareness in Health Lab.

---

## [v0.7.0](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.7.0) — 2026-12-04

### Added
- **DS5SenseLink v0.7.0 Standalone `.exe` & Full Wave-5 Feature Suite:**
  - Read-only `awalol/DS5Dongle` telemetry (`0xF7`/`0xF8`/`0xF9` gated via `HidP_GetValueCaps`, zero flash writes).
  - Windows 11 Per-Process WASAPI Loopback (`ActivateAudioInterfaceAsync`) + zero-`OpenProcess` COM session probe.
  - Multi-Pad (`P1–P4`), 4-slot CemuHook/DSU UDP server (`:26760`), racing telemetry receivers, DSX Legacy UDP `:6969` & Read-Only Wiretap.
  - Controller Health Lab (polling rate, stick drift, 36-sector circularity, snapback, Zero-PII Passport), Eco-Battery Guardian, Dynamic Lightbar, DualSense Edge read-only deck, OBS `/overlay` v2 (6 themes, 5 layouts, 1-click URL Builder), Zero-PII Config Backup/Import, and headless `ctl` CLI remote.

---

## [v0.5.0-beta](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.5.0-beta) — 2026-11-29

- Expanded game catalog (`87` games, `9` PC launchers), Mod Hub (`27` verified mods with SHA-256 + 1-click rollback), Bluetooth `0x32` 3 kHz TLV audio-to-haptics, and standalone PyInstaller `.exe` packaging.

## [v0.4.0-beta](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.4.0-beta) — 2026-11-28

- Interactive 10-zone Trigger Canvas, A/B trigger comparator, `DSB1:`/`DSB2:` shareable trigger recipes, Audio-to-Triggers (A2T), and System Doctor diagnostics.

## [v0.3.0-beta](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.3.0-beta) — 2026-11-28

- Initial Mod Hub, game auto-detection, USB/Bluetooth dual-connection yield policy, and racing telemetry integration.

## [v0.2.0-beta](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.2.0-beta) — 2026-11-27

- Initial MIT DualSense USB (`0x01`/`0x02`) & Bluetooth (`0x31`) HID protocol engine, Trigger Opcode Firewall (`0xFC–0xFE`), DSX UDP `:6969`, and local Web UI workbench.
