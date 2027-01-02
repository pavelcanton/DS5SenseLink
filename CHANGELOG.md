# Changelog

All notable changes to **DS5SenseLink** are documented in this file.  
Download ready-to-run Windows builds from **[GitHub Releases](https://github.com/pavelcanton/DS5SenseLink/releases)**.

---

## [v1.0.0-rc.2](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.2) — 2027-01-02 (Native Rust Pre-release)

### Feature Waves A+B+C, Rust CI & Crystal Clean Diff-Audit (`caa076c..ff7854b`, 9 Commits)
- **Zero-Unpair Bluetooth Power-Off & Auto-Off (`caa076c`, `1e52fdc`, `17dd5d9`):**
  - Added Feature `0x09` MAC address probing and real Win32 `IOCTL_BTH_DISCONNECT_DEVICE` ACL disconnect (`ds5-transport`) that disarms triggers, closes HID, and powers off the DualSense cleanly without unpairing from Windows.
  - Wired 1-click **Disconnect BT** into Pro Overview and the Windows System Tray, configurable idle **BT Auto-Off** (`bt_auto_off_minutes`) in `PowerGuardian`, and `ctl bt-disconnect` Named Pipe IPC command (clean semantic rejection outside Bluetooth mode).
- **4-Ch USB + BT `0x32` Channel Test & Real DSX Type 10 VCM Playback (`67cc9a0`, `1e52fdc`, `17dd5d9`):**
  - Implemented bounded, cancellable **4-channel USB WASAPI** and **Bluetooth `0x32` 3 kHz TLV** channel tests (`front-left`, `front-right`, `haptic-left`, `haptic-right`, `all`) exposed in Audio Studio and via `ctl channel-test`.
  - Wired real **DSX Type 10 WAV VCM playback** with 8-bit and 16-bit PCM WAV decoding mixed directly into `LiveHapticsWorker` and standalone USB/BT `0x32` VCM bursts.
- **Mod Hub Dependency Bundles & Pinned Catalog Refresh (`526982f`, `1e52fdc`, `87b401d`, `17dd5d9`):**
  - Added a cycle-safe topological dependency planner (`requires`) and transactional bundle installer with automatic reverse rollback on failure (`ctl mod plan <mod_id>`, `ctl mod install-bundle <mod_id> --game-id <id> --game-dir <dir>`).
  - Refreshed `2` SHA-256-pinned upstream mod releases (`InputNext v1.6.0` and `scripthookvdotnet-nightly v3.7.0-nightly.223`) in `ports/rust/assets/data/mods_catalog.json`.
  - Enhanced Mod Hub UI with the `detected_installs` launcher folder picker + scan button, `story_only` (`ТОЛЬКО СЮЖЕТ`) & `requires` badges, expandable topological dependency plan, and 1-click bundle install.
- **Studio Controls, Live Platform Hooks & UX/Accessibility Polish (`87b401d`, `17dd5d9`):**
  - Added **5-LED Battery Fuel Bar**, hardware **Haptic LPF** (`haptic_lpf`, Audio Studio + `ctl haptic-lpf on|off`), **5 VCM EQ Presets**, all 4 **Touchpad L/R + Edge `DeckOverrides`** in Trigger Lab, and **Save Current to Profile** (`SaveCurrentToProfile` + `ctl profile save-current <id>`).
  - Added zero-restart **`WM_RELOAD_HOTKEYS`** OS `RegisterHotKey` live reload with the Pro Overview editor & `ctl hotkeys status|set`, **Simple Mode Start with Windows** toggle (`ctl autostart status|on|off`), and **native Win32 `.json` backup Save/Open dialogs**.
  - Improved WCAG contrast for `0%` slider rails in `Ps5Dark`, removed the empty placeholder frame in Pro Overview when `DS5Dongle` is disconnected, expanded tooltips & human-friendly error copy, and completed RU/EN localization parity.
- **GitHub Rust CI & Dual Catalog Sync (`1dbc685`):**
  - Added `rust-verify` (`node --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, Zero-PII `build_release.ps1` runner-path scan), `rust-deny` (`cargo-deny 0.22.3`), and Semgrep Rust invariant rules (`ports/rust/.semgrep/dualsense_invariants.yml`) to `.github/workflows/ci.yml`.
  - Extended `.github/workflows/update-catalogs.yml` and `scripts/check_catalog_updates.py` to validate and keep both Python and Rust `mods_catalog.json` catalogs in sync across `main` and `rust-v1`.
- **Crystal Clean Diff-Audit Hardening (`968c0e3`, `ff7854b` — 5 P1 + 4 P2 Fixes):**
  - Resolved VCM burst pause race, made USB channel tests cancellable, synced `haptic_lpf` into config backups, fixed Edge/Touchpad deck preset fallback & `PowerGuardian` idle reset, rejected duplicate `--cycle`/`--pause` hotkeys (exit code `2`), hardened atomic backup `.json` writes, tightened BT disconnect state gating, and finished UI/Win32 polish.

### Verified (`ff7854b`)
- `305/305` Rust workspace tests PASS across 11 crates (`0` failed, `0` ignored), `cargo clippy --workspace --all-targets --locked -- -D warnings` (`0` warnings), `cargo deny --offline check licenses bans sources` (`ok`), `deslop-please: ok`, `0` files modified in legacy `src/`/`tests/`, Python catalog validator + `ruff` + `mypy --strict` + `overlay.js` `node --check` PASS, Zero-PII `DS5SenseLink.exe` (**`13.37 MiB`** / `14,022,144` bytes, SHA-256 `3d0cb347644e22e190b3c54a9980d442fd2fc0e24115069c09cd829f1edad389`, `0` PII hits), and live DX12 Studio + Named Pipe IPC end-to-end QA PASS.

---

## [v1.0.0-rc.1](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.1) — 2026-12-31 (Native Rust Pre-release)

### Pure Native Rust Rewrite (`ports/rust/`, 11 Crates) — 60 FPS `egui` Studio, 177 Audit Fixes & 10/10 Quick Wins
- **Standalone Portable Native Binary (`13.20 MiB`, Zero-PII):**
  - Rebuilt DS5SenseLink as a pure native Windows Rust application (`ports/rust/`, 11 workspace crates: `ds5-protocol`, `ds5-safety`, `ds5-transport`, `ds5-audio`, `ds5-telemetry`, `ds5-mods`, `ds5-core`, `ds5-doctor`, `ds5-overlay`, `ds5-gui`, `ds5-app`) powered by `egui`/`eframe 0.38.1`, `wgpu` (`DX12 → OpenGL → WARP`), and `accesskit 0.25.2`.
  - Zero Python runtime, zero embedded browser/WebView, zero kernel drivers, and **0 open TCP ports by default** (Named Pipe IPC protected by current-user SID DACL; opt-in `127.0.0.1` OBS `/overlay` server OFF at idle with port `3240` permanently blocked).
  - Reproducible Zero-PII release packaging via `ports/rust/build_release.ps1` (`--remap-path-prefix`, LTO, `strip = true`, MSVC `/GUARD:CF` & safe DLL search order).
- **60 FPS Event-Driven Responsiveness & Runtime Efficiency:**
  - Zero-`unsafe` event-driven repaint watcher (`ThreadUnparkWaker`) waking the Studio in `< 1 ms` on real input/state transitions while emitting `0` repaints at idle (`~1.2 s` launch, `~0.02%–0.10%` idle CPU, `137–147 MB` working set RAM).
  - Bounded `<= 64`-packet HID burst draining (`4 ms` active / `8 ms` connected-idle) for instantaneous live L2/R2 trigger travel, stick silhouette, and force-curve feedback, plus clean `ctl stop` GUI exit without forced PID kill.
- **Full 1:1 Studio Parity & 10/10 Quick Wins (`QW-UI-01..06`, `QW-FEAT-01..04`):**
  - Bilingual **RU / EN** Dark & Light PS5 Studio with Simple Mode + 9 Pro tabs, 1-row top bar at `1180 px`, WCAG 2.2 focus rings & modal trapping, `Shift+Esc`/`Alt+0` Panic Reset, `Alt+P` Simple Pause/Resume, `Alt+1..9` Pro tab hotkeys, gear-safety deferral banner, Win32 System Tray (`TaskbarCreated` recovery + `WM_NULL` fix) with Modern Standby S0/S3/Session-Lock disarm barriers, and transient notice cleanup on language switch.
  - **Audio & Haptics:** 4-channel USB WASAPI haptics + Win11 Per-Process Loopback + Bluetooth `0x32` 3 kHz TLV haptics, VCM oscilloscope, 16-band FFT, 3-band VCM Equalizer, 28 Hz Subsonic HPF (`QW-FEAT-01`), and Mic DSP.
  - **Telemetry, Gyro & Edge:** 6 racing sim adapters (*Forza, F1, AC/ACC/AC Evo, BeamNG, DiRT/WRC, ETS2/ATS*), 4-slot Cemuhook DSU UDP `:26760`, 2-second software-only Desk Stillness Gyro Tare (`QW-FEAT-03`), Edge paddle & touchpad-zone trigger shift, and DSX UDP `6969` + read-only `F8` wiretap.
  - **Games, Profiles & Mod Hub:** `87` curated games across `9` launchers + interactive Custom Scan Dirs editor + automatic migration of legacy `catalogs/user_scan_dirs.json`, per-game HID Yield toggle, Per-Game Auto-Chains editor, and v0.8.4-synced Mod Hub (`25` verified mods, `22/25` SHA-256 pinned, `0` floating `latest`, `Ultimate ASI Loader` & `LemonUI` unblocked, `3` NexusMods manual-download entries with clickable Open Mod Page button, 1-click drift-safe rollback).
  - **CLI & Automation (`QW-FEAT-02`):** `ctl --json --soft-fail` over Named Pipe IPC with deterministic `schema_version: 1` envelope and semantic exit codes (`0`/`1`/`2`/`3`), `serve --tray --minimized/--headless/--hotkeys`, `doctor --json/--markdown/--bundle`, `probe-hid`, `trigger-test`, `autostart on/off/status`, `sync-catalogs`, and offline `--licenses` + in-app Licenses modal.
- **Crystal Clean v7 Hardening (`177/177` Audit Defects Closed):**
  - Protocol & hardware safety: USB `0x02` 48-byte framing, BT `0x31` 78-byte / `0x32` 142-byte CRC-32, `BDM-010`–`BDM-060` (incl. `BDM-060M` FW `0x0630`) + `DualSense Edge` (`CFI-ZCP1`), strictly read-only `DS5Dongle v0.8.0` (`0xF7`/`0xF8`/`0xF9` allowed; `0xF0..0xF6, 0xFA, 0xFB` blocked), Trigger Opcode Firewall (`0xFC–0xFE`).
  - Security & privacy: structural nested-JSON/URL/path Zero-PII scrubber charged against `MAX_SCRUB_NODES` (`PERF-009`), reparse/symlink-safe transactional config & mod storage, DNS-pinned allowlisted `rustls` HTTPS fetcher (`Policy::none()`, `.no_proxy()`), zero `OpenProcess` anti-cheat probing, and OBS `/overlay` WCAG contrast + strict `Host`/`Origin`/CSP validation (`QW-UI-01`).
- **Legacy Python Reference:** `src/` and `tests/` (`v0.8.3` parity oracle snapshot; `v0.8.4` lives on `main`) remain untouched on this branch until final post-release cutover.

### Verified
- `257/257` Rust workspace tests PASS (`0` failed, `0` ignored), `cargo clippy --workspace --all-targets --locked -- -D warnings` (`0` warnings), `cargo deny --offline` (`ok`), `deslop-please: ok`, `177/177` CC7 audit defects + `10/10` Quick Wins closed, Zero-PII `DS5SenseLink.exe` (`13.20 MiB`, `0` PII hits), and live DX12 Studio verification (`~1.2 s` launch, `0.02%–0.10%` idle CPU, `137–147 MB` RAM, 60 FPS trigger UI, clean `ctl stop` exit).

---

## [v0.8.4](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.4) — 2026-12-22

### Final Clean Python Release — 91 Audit Defects Closed & Mod Update CI Fixed
- **P0 Concurrency & Runtime Crash Fixes:**
  - Hardened cross-loop async lock handoff (`_CrossLoopAsyncGate`) so dead/closed event loops never deadlock subsequent waiters (`CONCURRENCY-002`).
  - Guarded negative idle durations in Eco-Battery Guardian (`PowerGuardian`) so clock jumps never crash the engine poll loop (`CONCURRENCY-001`).
- **Concurrency, Atomicity & Win32 Reliability (P1/P2):**
  - Crash-safe journaled config backup/restore recovery (`_backup_journal.py`) preserving raw profile bytes and desktop prefs across mid-replace crashes (`BUG-006`, `BUG-007`, `BUG-030`, `CONCURRENCY-014`).
  - Synchronized `DsuMotionServer.stop()` with in-flight `start()` socket binds (`CONCURRENCY-009`), unified true cross-loop serialization across `TelemetryManager` and `DsuMotionServer` (`CONCURRENCY-024`), and offloaded blocking HID I/O, thread joins, tray/power teardown, and `open_transport()` off the `asyncio` event loop (`CONCURRENCY-010`, `CONCURRENCY-011`, `CONCURRENCY-020`).
  - Atomic HTTP config mutation + disk rollback across FW2, FW3, Live Audio/Haptics, Mic DSP, DSX, and Smart Mod Install (`CONCURRENCY-003..008`), atomic `POST /api/panic-reset` (`BUG-018`), Toolhelp32 PID liveness without `OpenProcess` (`BUG-016`, `CONCURRENCY-019`), and cross-thread COM `CoUninitialize()` lifecycle reclamation (`CONCURRENCY-021`).
- **Protocol, Audio DSP, Hardware & Performance (P1/P2):**
  - Accurate DualSense board revision LED layout mapping (`BDM-020..060` mirrored, `BDM-010`/Edge full), Bluetooth mic bit-flag routing, and DualSense Edge USB 64-byte output report sizing (`PROTO-003..005`).
  - Disconnected DSU primary/secondary slots cleanly on HID yield (`PROTO-001`), blocked unsupported DSX trigger thresholds (`PROTO-002`), added optional DSX RGB brightness (`PROTO-006`), guarded `auto_adapt=False` mid-pull L2/R2 transitions and BT rate-limiting (`HW-001`, `HW-002`).
  - Single-copy BT CRC-32 (`PERF-006`), faster haptics & Mic DSP hot loops (`PERF-003`), idle WebSocket snapshot coalescing to 1 Hz heartbeat + immediate dirty diffs (`PERF-001`), zero idle DSU secondary-slot flooding & `O(1)` per-IP DSU tracking (`PERF-002`, `PERF-007`), `-58%` CLI cold-start latency via stdlib-only top-level imports (`PERF-004`), single-capture Doctor scrubber (`PERF-005`), and single-`lstat` directory scan caching (`PERF-008`).
- **Mod Hub, Security, Legal & Supply-Chain Hardening (P1/P2):**
  - Pinned all 22 bundled `github_release` mod entries to immutable release tags + 64-hex SHA-256 digests (`SEC-002`), applied 3 upstream mod catalog updates, added mod install integrity verification & drift-safe rollback (`BUG-003`, `BUG-011`, `BUG-012`), blocked user-catalog shadowing (`SEC-001`) and user-profile dot-directory escapes (`SEC-005`, `SEC-006`), and hardened `decode_base64_audio` against non-WAVE RIFF / upsample DoS (`SEC-007`).
  - Fixed `Weekly Mod Catalog Update Check` CI permissions and runner configuration (`ubuntu-latest`, Python `3.13.18`, hash-verified `requirements-catalog-ci.lock`), plus hash-verified `requirements-dev.lock` & `requirements-sast.lock` across `ci.yml` (`SEC-004`).
  - Complete legal attribution bundle (`dualsense_bridge.legal`, `cli licenses` / `--licenses`, `GET /api/legal/notices`, Simple Mode Help drawer viewer, companion `LICENSE` / `NOTICE` / `THIRD_PARTY_LICENSES.txt` release files including unmodified `libffi` MIT, `libmpdec`, `mimalloc`, `HACL*`, OpenSSL, and `_pydantic_core` crates; `ucrtbase`/`api-ms-win-*` excluded) (`LEGAL-001..004`).
- **Web UI, i18n & OBS Overlay Fixes (P1/P2):**
  - Fixed alert/toast wrapping, complete EN/RU translation parity without overwriting dynamic updates (`BUG-023`, `UX-001`, `UX-002`, `UX-006`), `nexus:<game>/<id>` URL derivation (`UX-003`), canonical RU/EN overlay arbitration sources (`UX-005`), OBS URL Builder `show`/`show_exe` toggles (`BUG-031`), and narrow-viewport CSS polish (`UX-007`, `UX-008`).

### Verified
- `2,393` local tests (`95.34%` branch+statement coverage), `ruff=0`, `mypy --strict=0` (`291` files), `16/16` JS `node --check`, `11/11` CPython `3.13.18` standalone `.exe` packaging & live smoke tests (`0` `_MEI*` leaks).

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
