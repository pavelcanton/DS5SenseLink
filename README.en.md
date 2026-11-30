# DualSense Bridge

[🇷🇺 Русский](README.md) | **🇬🇧 English**

[![CI](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Status: v0.5.0-beta](https://img.shields.io/badge/Status-v0.5.0--beta-orange.svg)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.5.0-beta)

> [!NOTE]
> **`v0.5.0-beta` Release Status (Feature Waves 1–5 + Wave 6 QA Hardening, Windows 11 26H2 Verified):** The standalone **`DualSenseBridge.exe`** (`14.80 MiB`, built and verified on **Windows 11 26H2 Build `26300`**) ships the complete **Feature Waves 1–3** stack (`F1` 7-reg hardware mixer + channel tests, `F2` `<canvas>` Trigger Lab + `DSB1:` + A/B, `A2T`, `F8-Sim` Codemasters/SCS, OBS `/overlay`, `F3` Hardware Deck/Edge, `F4` Win32 Tray + Power Guardian + Dynamic Lightbar, `F5` Health Lab, `F6` CemuHook/DSU `:26760`, `F7` Win11 Per-Process WASAPI, `T2` DSP, `F8-Wiretap`, `T4` Micro-Detents, `T3` Multi-Pad P1–P4) plus **Wave 5 (`PERF-01..09` + `FEAT-01..05`)**: pre-flight `doctor` conflict auditor, Win11 `F7` Game-Follow auto-attach, headless CLI remote `ctl`, safe release-gated ADS `L2→R2` + `returnal_dual_stage`, per-profile `haptics_dsp`, and opt-in `10%/5%` low-battery tactile heartbeat.
>
> **Quality & Security (`v0.5.0-beta`):** **1,183 tests passed (0 failed, 0 skipped)** (**96.64%** combined branch+statement coverage across **24,217 statements / 7,526 branches**; **23 files at 100%**), including adversarial concurrency tests, **Hypothesis** property-based fuzzing, live headless **Edge Playwright E2E**, and `DualSenseBridge.exe` packaging; **0** `ruff` errors, **0** `mypy --strict` errors across all **138 files** (`src`, `tests`, `run.py`, `scripts`), **10/10** `node --check` JS files OK, **0** Semgrep findings across **158 rules / 226 files**, **WCAG 2.2 AA** (`forced-colors` 14.37:1–21.0:1) & strict **CSP** (`0` `.style.*` / `innerHTML`), and passive `doctor --json` exit `0` (**11 checks**, **0 PII**). Live physical hardware smoke testing on **`BDM-060` (`CFI-ZCT2W`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`)** is still pending — hardware test reports and PRs are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

<p align="center">
  <img src="docs/screenshots/overview.png" alt="DualSense Bridge — Local Web UI (Controller & Connection tab, Mock Simulator)" width="100%" />
  <br />
  <sub><em>DualSense Bridge local Web UI ("Controller &amp; Connection" tab). All screenshots in this README are captured locally from the built-in <code>Mock</code> simulator (<code>py run.py serve --mock</code>).</em></sub>
</p>

---

An open-source (MIT) modular software adapter and local 9-tab Web UI workbench for **Sony DualSense / DualSense Edge** controllers on **Windows 10 / 11** (wired **USB-C / `DS5Dongle`** and wireless **Bluetooth**):

- **Multi-Controller Hub (`T3`) & Dual Connection:** up to **4 simultaneous DualSense / Edge** pads (slots **P1–P4** with PS5 player LED masks `0x04 / 0x0A / 0x15 / 0x1B` and per-slot profiles), dual-connection `native_usb_yield` auto-yielding, **Hardware Mute & Edge Deck (`F3`)** via Core Audio COM (`IAudioEndpointVolume`, zero `SendInput`), **Win32 System Tray (`--tray`, `--minimized`)**, **Eco-Battery Power Guardian**, and **Dynamic Lightbar (`F4`)**;
- **Trigger Lab (`F2`) & VCM Micro-Detents (`T4`):** interactive 10-zone `<canvas>` force-curve painter, A/B split comparator (L2 vs R2), shareable **`DSB1:`** recipes (CRC-32 + `0xFC–0xFE` Opcode Firewall), session recorder, opt-in **Audio-to-Trigger Recoil (`A2T`)**, and opt-in **Trigger-Sync VCM Micro-Detents (`T4`)**;
- **Live Audio-to-Haptics Pro (`F1`, `F7`, `T2`):** pure-`ctypes` **WASAPI 4-ch (`0x0033`)** + thread-safe **Bluetooth `0x32` TLV**, **Win11 (`Build >= 20348`) Per-Process Loopback (`F7`)** with explicit fail-closed fallback on Win10, **M/S Center-Duck + Transient Shaper (`T2`)**, **7-register hardware mixer + channel test (`F1`)**, and **Click-Proof Mic DSP**;
- **Racing Telemetry (`F8-Sim`), DSU Motion (`F6`) & OBS HUD (`T1`):** Forza `:5300`, EA SPORTS F1 24/25/26 `:20777`, Assetto Corsa / ACC / AC EVO SHM, BeamNG `:4444`, **Codemasters UDP `:20778`** (Dirt Rally 2.0 / EA WRC / GRID), **SCS SHM** (ETS2 / ATS), **CemuHook/DSU v1001 UDP `:26760`** with `Feature 0x05` IMU calibration and decoupled `FastHidInputPump` (`>=125–250 Hz`), plus a transparent **OBS Browser Source HUD (`/overlay`)**;
- **57 Games, Mod Hub (25 Entries), DSX UDP 6969 + F8-Wiretap & Health Lab (`F5`):** **57-game catalog** with 1-click GitHub sync, custom game/mod CRUD, and read-only scanner (Steam / Epic / Rockstar); compliant **Mod Hub** (SHA-256, Zip-Slip/symlink defenses, local `.zip` import & 1-click rollback); **DSX Legacy UDP 6969 (v2 + v3.1+, including live `Type 10`)** + read-only **F8-Wiretap Inspector**; read-only **Controller Health Lab & Zero-PII Passport (`F5`)** and **System Doctor**.

Runs **out of the box** on Python 3.11+ (verified on **Python 3.13** via `py`) with zero third-party C/audio packages, zero kernel driver installations, zero NVS/EEPROM controller writes, zero Windows service modifications, and strict non-interference with existing local USB/IP services (such as `RuDesktop` `usbipd.exe` on TCP port `3240`).

---

## Quick Start

```powershell
# 0. Install dependencies (or editable install)
py -m pip install -e .

# 1. Read-only PC diagnostics (Windows 10/11 WASAPI loopback, port 3240, usbip2_ude, BT, HID, Audio)
py run.py doctor

# 2. Discover connected DualSense HID and audio endpoints
py run.py probe-hid

# 3. Test adaptive trigger packet generation with raw HID hex output
py run.py trigger-test --preset heavy_rifle --side right --mock

# 4. Launch the 9-tab Web UI (127.0.0.1:8765) + DSX UDP server (127.0.0.1:6969)
py run.py serve --mock

# 5. Extended launch: Windows system tray, minimized startup & CemuHook/DSU UDP :26760
py run.py serve --mock --tray --dsu-port 26760
py run.py serve --minimized --dsu-port 26760   # --minimized implies --tray and --no-browser
```

**Key `serve` CLI flags:** `--host 127.0.0.1` (loopback only), `--port 8765`, `--udp-port 6969` (`0` to disable), `--dsu-port 0` (disabled/opt-in by default; pass `26760` to enable CemuHook/DSU; port `3240` is forbidden for `--port`, `--udp-port`, and `--dsu-port`), `--mock`, `--wire-mode {usb,bluetooth}`, `--no-browser`, `--tray`, `--minimized`.

*(Also works via `$env:PYTHONPATH = "src"; py -m dualsense_bridge ...` or the `dualsense-bridge ...` CLI command after `py -m pip install -e .`. When a physical DualSense is connected over USB-C, `DS5Dongle`, or Bluetooth, omit `--mock` and the adapter will automatically open the native Win32 HID interface.)*

### Standalone Windows `.exe` (`DualSenseBridge.exe`)

A ready-to-run binary (no Python required) is attached to [GitHub Releases (`v0.5.0-beta`)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.5.0-beta) alongside `SHA256SUMS.txt` and includes all Feature Waves 1–3 additions.

- **Double-click `DualSenseBridge.exe`:** launches the local Web UI (`http://127.0.0.1:8765`) + DSX UDP `6969` server and opens your browser automatically (falling back to the `Mock` simulator if no physical controller is attached). User profiles, synced/custom catalogs, and Mod Hub staging/backups are stored under `%LOCALAPPDATA%\DualSenseBridge` (overrideable via `DUALSENSE_DATA_DIR`).
- **CLI usage from PowerShell / Terminal:**
  ```powershell
  .\DualSenseBridge.exe --version
  .\DualSenseBridge.exe doctor --json
  .\DualSenseBridge.exe probe-hid
  .\DualSenseBridge.exe sync-catalogs
  .\DualSenseBridge.exe serve --mock --port 8765 --no-browser
  .\DualSenseBridge.exe serve --tray --minimized --dsu-port 26760
  .\DualSenseBridge.exe ctl status --json
  .\DualSenseBridge.exe ctl trigger apply --side right --preset returnal_dual_stage
  ```
  *(Environment flags: `DUALSENSE_MOCK=1` enables mock transport; `DUALSENSE_NO_BROWSER=1` disables auto-opening a browser tab; `DUALSENSE_NO_PAUSE=1` skips the interactive console pause on fatal startup errors; `DUALSENSE_DATA_DIR` overrides the user data directory.)*
- **Build and live smoke-test from source:**
  ```powershell
  py -m pip install -e ".[build]"
  py scripts/build_exe.py        # builds dist/DualSenseBridge.exe and runs CLI/HTTP/CSRF/WS smoke tests
  py scripts/build_exe.py --onedir
  py scripts/build_exe.py --smoke-only
  ```

---

## UI Screenshots

> All screenshots are captured locally from the built-in **`Mock` simulator** (`py run.py serve --mock`): `1440px`-wide viewport and full-tab/section captures, an isolated Controller Health Lab card capture, and a compact `/overlay` OBS HUD capture. Click any image to view full resolution.

| Trigger Lab (`F2` 10-Zone `<canvas>`, A/B, `DSB1:`, Recorder) | Live Audio-to-Haptics (WASAPI / BT `0x32` + Mic DSP) |
| :---: | :---: |
| [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) | [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) |

| Hardware Deck & Edge (`F3`), Power Guardian (`F4`) & Multi-Pad (`T3`) | Pro Audio Lab (`F1` 7-Reg HW Mixer + Test, `A2T`, `F7` Win11, `T2` DSP, `T4` Detents) |
| :---: | :---: |
| [![Power Deck & Multi-Pad](docs/screenshots/power_deck_multipad.png)](docs/screenshots/power_deck_multipad.png) | [![Pro Audio Lab](docs/screenshots/pro_audio_lab.png)](docs/screenshots/pro_audio_lab.png) |

| Racing Telemetry (`F8-Sim` Codemasters/SCS) & CemuHook/DSU (`F6`) | Controller Health Lab & Zero-PII Passport (`F5`, Read-Only) |
| :---: | :---: |
| [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) | [![Controller Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) |

<details>
<summary><strong>More UI tabs &amp; modes: DSX UDP + F8-Wiretap, OBS Overlay HUD, Games &amp; Profiles, Mod Hub, Buyer's Guide</strong></summary>

<br />

| DSX Legacy UDP 6969 + F8-Wiretap Inspector (HID Diff / Arbitration) | Transparent OBS Browser Source HUD (`/overlay`, `T1`) |
| :---: | :---: |
| [![DSX UDP 6969 & Wiretap](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

| Games & Profiles (57-Game Catalog + Read-Only Scanner + GitHub Sync) | Mod Hub (25 Entries, SHA-256, Local `.zip`, Rollback) |
| :---: | :---: |
| [![Games & Profiles](docs/screenshots/games.png)](docs/screenshots/games.png) | [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) |

**DualSense Buyer's Guide (`BDM-060` / `AK8CFIZCT2`), Interactive Revision Checker & External Companion Tools:**

[![DualSense Buyer's Guide](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png)

<sub><em>Privacy note: the <strong>System Doctor</strong> tab (read-only local host diagnostics, also available via <code>py run.py doctor</code>) is intentionally excluded from the public gallery to avoid exposing host-specific system configuration. The <strong>Controller Health Lab</strong> capture shows strictly the Zero-PII controller diagnostic card with zero host metadata.</em></sub>

</details>

---

## Feature Overview

### Feature Wave 1 — Hardware Mixer, Interactive Trigger Lab, A2T, Extended Sim Telemetry & OBS HUD

- **`F1` — 7-Register DualSense Hardware Mixer & Channel Test (`audio/channel_test.py`, `protocol/reports.py`, `mods/dsx_udp.py`):**
  - Direct HID control of `speaker_volume` (0..255), `headphone_volume` (0..127), `mic_volume` (0..64), `audio_control` (`0x00` HP / `0x20` Spk+HP / `0x30` Spk), `audio_control2`, `led_brightness`, and `motor_power_reduction`.
  - Isolated channel test bursts (**VCM L / VCM R / VCM Both** over USB & BT and **USB Speaker L / R** over USB-C) plus live **DSX `Type 10`** Base64 audio-haptics playback.
- **`F2` — Interactive 10-Zone Trigger Lab, A/B Split Comparator & `DSB1:` Recipes (`core/recipes.py`, `web/static/trigger_canvas.js`):**
  - HiDPI `<canvas>` 10-zone force-curve painter (0..8) with pointer drag, full keyboard navigation (`←/→`, `↑/↓`, `0–8`), live L2/R2 travel needles, and trigger feedback status bytes.
  - **A/B Split Comparator** (instant side-by-side L2 vs R2 preset auditioning with 1-click `A↔B` swap) and deterministic shareable **`DSB1:`** recipes (`zlib` + `base64url` + IEEE CRC-32 + Trigger Opcode Firewall validation).
- **`A2T` — Opt-In Audio-to-Trigger Recoil (`core/audio_trigger.py`):**
  - Strictly **OFF by default (opt-in)**; drives transient recoil kicks using official trigger opcodes only (`0x21` Feedback / `0x25` Weapon / `0x26` Vibration) with an adaptive EMA noise floor, cooldown gating, and a **BT `<= 10 Hz`** rate guard.
- **`F8-Sim` — Extended Racing & Truck Sim Telemetry (`telemetry/parsers.py`, `telemetry/receivers.py`):**
  - Alongside **Forza** UDP `:5300` (`232/311/324/331 B` — FH5, FH6 Preload, FM2023), **EA SPORTS F1 24/25/26** UDP `:20777` (`60 B`/`59 B` + `MotionEx`), **Assetto Corsa / ACC** (`Local\acpmf_physics`, `800 B`), **Assetto Corsa EVO** (`Local\acevo_pmf_physics`), and **BeamNG.drive** OutGauge `:4444`, adds **Codemasters Extradata v3 UDP `:20778`** (Dirt Rally 2.0 / EA WRC / GRID) and **SCS Telemetry SDK SHM (`Local\SCSTelemetry`)** (Euro Truck Simulator 2 / American Truck Simulator).
- **`T1` — Transparent OBS Browser Source HUD (`/overlay`, `web/static/overlay.*`):**
  - Local transparent streamer HUD with zero external scripts (`http://127.0.0.1:8765/overlay`, supporting `?compact=1&show=triggers,haptics,gyro,battery`) rendering live lightbar accent, L2/R2 travel & 10-zone resistance curves, VCM RMS meters, and gyroscope tilt radar.

### Feature Wave 2 — Hardware Control Deck & Edge, Tray / Power Guardian, Health Lab & CemuHook/DSU

- **`F3` — Hardware Control Deck & Read-Only DualSense Edge (`core/hardware_deck.py`, `audio/endpoint_volume.py`, `protocol/edge.py`):**
  - Opt-in Windows master/mic mute and volume control built on pure-`ctypes` **Core Audio COM (`IAudioEndpointVolume`)** with **zero keyboard injection (no `SendInput`)** and live hardware Mute LED sync.
  - Supports standard **DualSense (`PID 0x0CE6`)** alongside a strictly read-only **DualSense Edge (`PID 0x0DF2`)** telemetry decoder exposing `Fn-L` / `Fn-R`, rear paddles (`Paddle-L` / `Paddle-R`), active onboard profile slot (1–4), mechanical trigger stop switches (`L2/R2 Stop`), and `Fn + D-Pad ↑/↓` volume stepping.
- **`F4` — Win32 System Tray, Eco-Battery Power Guardian & Dynamic Lightbar (`core/win32_tray.py`, `core/power_guardian.py`, `core/led_effects.py`):**
  - Pure-`ctypes` native Windows notification area icon (`--tray`, `--minimized`) with quick actions (Open Web UI, Live Haptics toggle, Eco toggle, clean BT ACL disconnect, Quit).
  - **Power Guardian:** automatic **Idle Trigger Disarm** (relaxes trigger coils when idle), **Auto Eco-Throttle** (Sony `motor_power_reduction` & `LedBrightness.LOW` on low BT battery), opt-in **5-LED Battery Fuel Bar**, and clean Bluetooth ACL disconnect via **`IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041000C`)** — never calling `BluetoothRemoveDevice` (zero unpairing).
  - **Dynamic Lightbar:** `static`, `battery`, `charging_pulse`, and `audio_reactive` modes with a **BT `<= 10 Hz`** bandwidth guard.
- **`F5` — Controller Health Lab & Zero-PII Passport (`core/health_bench.py`, `web/static/health_lab.js`):**
  - Strictly read-only diagnostics (**0 NVS/EEPROM writes**): HID `Polling Hz`, `p50 / p95 / p99` intervals, RF/USB drop %, OS scheduling jitter, **36-sector analog stick circularity radar**, center drift, snapback detection, safe official-only Actuator Bench (`0x05` / `0x21` + Rumble), and **Zero-PII Health Passport** export in Markdown & JSON (strips MACs, serials, usernames, and host paths).
- **`F6` — CemuHook / DSU v1001 Motion UDP Server & Fast HID Input Pump (`telemetry/dsu_server.py`, `protocol/calibration.py`, `core/_runtime/_hid_async.py`):**
  - Loopback-only **DSU v1001** UDP server on `127.0.0.1:26760` (`--dsu-port`; port `3240` forbidden) for **Dolphin / Cemu / Yuzu / Ryujinx / Steam**, exposing a virtual slot MAC (`00:00:00:00:00:01` — real MAC never leaked), read-only **Feature Report `0x05`** IMU factory calibration, and a decoupled `FastHidInputPump` (`>=125–250 Hz`).

### Feature Wave 3 — Win11 Per-Process Loopback, DSP T2, Wiretap, VCM Micro-Detents & Multi-Pad

- **`F7` — Win11 Per-Process WASAPI Loopback (`audio/process_loopback.py`):**
  - On **Windows 11 (`Build >= 20348`)**, captures audio from a single game (including its process tree) via `ActivateAudioInterfaceAsync` (`AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK`), isolating game haptics from Discord/browsers; process enumeration exposes only PID and sanitized `.exe` basename.
  - On **Windows 10 (`< Build 20348`, including 22H2 / 19045)**, enforces an explicit **fail-closed fallback** to system-wide WASAPI loopback and guides users to `T2` DSP.
- **`T2` — M/S Center-Duck + Transient Shaper Haptics DSP (`audio/haptics.py`):**
  - Single-stage `transient_center_duck` mode (mid/side center-channel voice ducking + 2 ms / 45 ms dual-envelope transient boost for impacts and gunshots, **`< 1 ms` per 480 frames**); `standard` mode stays bit-identical to the classic LPF crossover.
- **`F8-Wiretap` — Read-Only Bridge Wiretap Inspector (`core/wiretap.py`):**
  - Opt-in 100-event ring buffer with live channel filtering across **`arbitration`** (layer priority & yield transitions), **`hid_diff`** (byte-level outgoing HID report diffs tagged by protocol section), and **`dsx_packet`** (PII-scrubbed DSX UDP telemetry).
- **`T4` — Trigger-Synchronized VCM Micro-Detents (`core/trigger_detents.py`):**
  - Opt-in L2/R2 Schmitt-hysteresis tactile VCM click pulses (single/double/triple presets plus optional `Fire-on-Release`), mixed cleanly into USB 4-ch WASAPI and Bluetooth `0x32` TLV without altering adaptive trigger HID opcodes.
- **`T3` — Multi-Controller Hub (`core/multi_pad.py`):**
  - Supports up to **4 simultaneous DualSense / DualSense Edge** controllers across slots **P1–P4** with native PS5 player LED masks (`0x04`, `0x0A`, `0x15`, `0x1B`), active slot switching, per-slot profile assignment, and an honest Bluetooth radio bandwidth advisory when 2+ Bluetooth pads share `0x32` (3 kHz) audio haptics.

### Feature Wave 5 — Pre-Flight Conflict Auditor, F7 Auto-Follow, Headless `ctl`, Reactive ADS Triggers & Profile DSP

- **`FEAT-01` — Pre-Flight PC Conflict & Win11 Audio-Hijack Auditor (`doctor/conflicts.py`, `audio/wasapi_com.py`):**
  - Read-only checks for `AUDIO_DEFAULT_HIJACK` (Windows default render/capture/comms stolen by DualSense), `DUALSENSE_HAPTICS_ENDPOINT_HEALTH` (4-ch `0x0033` mix format, mute, volume >= 50%), `STEAM_INPUT_CONFLICT` (reparse-guarded Zero-PII VDF audit against bundled native-USB titles), and `COMPETING_HID_APPS` (exact lowercase allowlist: `ds4windows.exe`, `dsx.exe`, `dualsensex.exe`, `dualsensey.exe`, `rewasd.exe`). Surfaced automatically in `doctor`, `doctor --json`, and `GET /api/doctor`.
- **`FEAT-02` — Win11 Zero-Touch `F7` Game-Follow Auto-Attach (`core/_runtime/_process_follow.py`, `core/game_detector.py`):**
  - Opt-in automatic Win11 per-process WASAPI loopback attachment following the foreground game with anti-cheat PPL-safe Toolhelp32 fallback, focus debounce, sticky Alt-Tab, system-loopback exit fallback, and manual PID pin precedence (fail-closed on Windows 10 `< Build 20348`).
- **`FEAT-03` — Headless Local CLI Remote (`web/client.py`, `dualsense-bridge ctl`):**
  - 100% stdlib + Layer 0 local REST controller for hotkeys, Stream Deck, and Steam/Playnite launch scripts with zero `aiohttp`/`pydantic` cold-import overhead. Supports `status`, `battery`, `profile list|select`, `trigger apply|disarm`, `recipe apply`, `haptics start|stop`, `yield on|off`, `dsu start|stop`, `bt-disconnect`, and `slot select` with automatic CSRF handshake, `csrf_token` stripping, Trigger Opcode Firewall, port `3240` hard-block, and clean `0`/`2`/`3` exit codes.
- **`FEAT-04` — Decoded Trigger Feedback, Safe Release-Gated ADS `L2→R2` & Returnal 2-Stage Preset (`protocol/triggers.py`, `core/_runtime/_trigger_rules.py`):**
  - Decodes live controller trigger feedback status bytes into `/api/state` and OBS `/overlay`, adds the static 10-zone `returnal_dual_stage` (`0x21` Feedback) preset, and provides opt-in `L2→R2` ADS coupling (`/api/triggers/reactive`) with a strict R2 release gate (`r2 < 16` — zero mid-pull swaps), L2 hysteresis, and BT rate limiting.
- **`FEAT-05` — Per-Profile `haptics_dsp` Override & Low-Battery Tactile Heartbeat (`core/profiles.py`, `core/power_guardian.py`):**
  - Optional strict `haptics_dsp` block on profiles (`extra="forbid"`, existing `HapticsConfig` fields with automatic user baseline save/restore) plus an opt-in gentle one-shot double tactile heartbeat on **10%** and **5%** BT battery crossings (`preserve_audio_haptics=True`, zero extra audio-thread CPU).
- **Performance & Windows 11 Optimizations (`PERF-01..09`, zero new dependencies):**
  - **48 kHz Audio-to-Haptics E2E:** **1.92–2.60×** faster (`962 → 370 µs`) via planar DSP buffers with full `NaN`/`±Inf`/clamp safety (`audio/haptics.py`, `audio/wasapi_ctypes.py`); `trigger_detents` OFF **500×** / ACTIVE **5.90×**.
  - **Windows 11 Scheduler & WASAPI:** Win11 EcoQoS bypass (**15×** on `asyncio.sleep(1ms)`: `15.4 → 1.03 ms`) + MMCSS `AVRT_PRIORITY_HIGH`, event-driven WASAPI `EVENTCALLBACK` (**-73.5%** latency, `5.83 ms`), and UAF-safe HID input ring buffer reuse.
  - **Core, Web, Protocol & Packaging:** `engine.get_snapshot()` **5.35×**, `SnapshotBroadcaster` **131.5×**, `verify_bt_frame_crc32` **4.33×**, DSU 100B **3.20×**, telemetry decode **2.4–3.7×**, cold CLI (`--version`/`--help`) **2.7×** (`384 → 141.5 ms`), and `dualsense_bridge.spec` **-85%** unpacked files (`14.80 MiB`).

### Core Platform — Catalogs, Mod Hub, HID Protocol & Security

- **57-Game Catalog, Dual-Connection Auto-Yield & Read-Only Scanner (`core/`, `data/games_catalog.json`):**
  - **57 curated games** (`33` `native_usb_yield`, `9` racing telemetry sims, `3` DSX UDP 6969, `12` auto-profiles), including **The Last of Us Part I & II Remastered**, **Red Dead Redemption 2**, **GTA V Enhanced / Legacy**, a preloaded **Grand Theft Auto VI (Preload)** profile, Cyberpunk 2077, Kingdom Come: Deliverance II, DOOM: The Dark Ages, and more — plus **1-click GitHub catalog sync** and in-UI custom game CRUD.
  - **Dual-Connection Policy:** over **USB-C / `DS5Dongle`**, automatically enters `native_usb_yield`; over standard **Bluetooth**, applies the game profile with live BT `0x32` Audio-to-Haptics. Supports `Direct-HID Yield` (e.g., `OldKrab/rdr2-dualsense`) and a strictly read-only Steam / Epic / Rockstar scanner (`core/game_scanner.py`).
- **Compliant Mod Hub (`mods/`, `data/mods_catalog.json`):**
  - **25 curated entries** (`21` Tier 1 GitHub Releases, including `awalol/DS5Dongle v0.8.0 .uf2` firmware, RDR2/GTA V/Control/Dead Space/DOOM/SH2 mods, and ScriptHook/LemonUI/ASI Loader + `4` Tier 2 NexusMods) with batch checkbox staging and custom mod CRUD.
  - Strict **HTTPS allowlist**, **SHA-256 / `SHA256SUMS` / `.sha256` / GitHub `assets[].digest`** verification, **Zip-Slip**, POSIX symlink, NTFS case-collision & zip-bomb defenses, automatic backups, and **1-click Rollback**; `.exe`/`.rar`/`.uf2` files are never auto-executed. Policy-compliant **NexusMods** workflow (official links + local `.zip` upload or ephemeral session-only Premium API Key).
- **Byte-Exact HID Protocol, Trigger Opcode Firewall & Local Web UI (`protocol/`, `web/`):**
  - USB `0x01`/`0x02` (`64 B`/`48 B`), BT `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) with TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`), audio-haptics preservation (`valid_flag0 = 0x01|0x02` + `valid_flag2 = 0x04`), **Trigger Opcode Firewall** (`0xFC–0xFE` & legacy opcodes blocked), and deterministic 6-layer arbitration `MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT`.
  - Strict loopback-only binding (`127.0.0.1`), `CSP default-src 'self'` (0 inline styles or `innerHTML`), `X-Frame-Options: DENY`, CSRF/CSWSH & DNS rebinding protections, and **WCAG 2.2 AA** accessibility.

---

## Documentation

> [!TIP]
> The detailed reference guides under `docs/*.md` are currently written in **Russian**; [CONTRIBUTING.md](CONTRIBUTING.md) is in English. English translations of `docs/*.md` are welcome via PR!

- [docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md) *(Russian)* — **Windows 11 Migration & Setup Guide** (`23H2 / 24H2 / 26H2 Build 26300`, enabling `F7` Per-Process WASAPI + `FEAT-02` Game-Follow, 11-check `doctor`, 4-ch USB audio setup, and `.exe` builds).
- [docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md) *(Russian)* — **DualSense Buyer's Guide** (`BDM-060` / `CFI-ZCT2W` `AK8CFIZCT2`, complete FCC ID revision table `BDM-010..060` and Edge, dual-connection USB-C + `DS5Dongle` / Bluetooth PC setup plan, and Intel CNVi compatibility note for older chipsets).
- [docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md) *(Russian)* — verified survey of open-source DualSense projects, hardware dongles (`DS5Dongle` ~$7), honest comparison with Steam DSX, and Windows 10 / 11 scenarios.
- [docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md) *(Russian)* — byte-level USB/BT report layouts, CRC-32 seeds, trigger opcodes, audio-haptics format, and driver safety rules (including TCP port `3240` isolation).
- [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md) *(Russian)* — layered architecture and Phase 2 roadmap for `.NET 10` / `HIDMaestro.Core` / `usbip-win2` (port `3241+`).
- [CONTRIBUTING.md](CONTRIBUTING.md) *(English)* — development workflow, strict MIT license hygiene, Mod Hub security rules, and Trigger Opcode Firewall invariants.

---

## Troubleshooting (Windows 10 / 11)

- **`py` vs `python` & virtual environments (`.venv`):** On Windows, prefer the `py` launcher and a local `.venv`:
  ```powershell
  py -3.13 -m venv .venv
  .\.venv\Scripts\Activate.ps1
  python -m pip install -e .
  ```
- **`dualsense-bridge` command not found on `PATH`:** Invoke via `py -m dualsense_bridge ...` or `py run.py ...` instead (`py run.py doctor` and `py run.py probe-hid` run on pure Python stdlib with zero third-party packages required).
- **USB-after-Bluetooth silent audio/haptics bug:** If your DualSense was previously paired over Bluetooth and is then plugged in over USB-C, Sony firmware can fail to expose the 4-channel USB audio device (`VID_054C`). **Fix:** hold the **PS button for 10 seconds** until the controller powers off completely, then reconnect USB-C and verify the 4-ch WASAPI audio endpoint with `py run.py doctor` or `py run.py probe-hid`.
- **Steam Input / DS4Windows / HidHide contention:** If HID open fails (`Access Denied` / busy) or games see double inputs, disable Steam Input for PlayStation controllers, close DS4Windows, or allowlist Python / DualSense Bridge in **HidHide**.
- **Windows Firewall prompts (UDP ports):** The **DSX UDP (`6969`)**, **CemuHook/DSU (`26760`)**, and telemetry listeners for **Forza (`5300`)**, **F1 (`20777`)**, **Codemasters (`20778`)**, and **BeamNG (`4444`)** bind strictly to **`127.0.0.1` (loopback only)** and never expose ports to LAN or WAN. TCP/UDP port `3240` is strictly reserved for local USB/IP services and is never used.

---

## External Companion Tools (Out of Scope for DualSense Bridge)

DualSense Bridge enforces a strict **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene** policy: we intentionally **refuse** to bundle controller NVS/EEPROM flashers, kernel drivers (`ViGEmBus` / `HidHide`), dangerous factory opcodes (`0xFC–0xFE`), or heavy third-party audio suites. For the built-in streamer HUD, open the local OBS Browser Source at `http://127.0.0.1:8765/overlay` (`?compact=1&show=triggers,haptics,gyro,battery`). For out-of-scope tasks, use these dedicated tools:

- **Stick / TMR Hardware Calibration (NVS Flash):** [dualshock-tools.github.io](https://dualshock-tools.github.io/) (browser WebHID)
- **Official Firmware & DualSense Edge Profiles (EEPROM):** [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html)
- **Virtual X360 / DS4 Controller Emulation (Kernel Driver — check anti-cheat compatibility):** [DS4Windows (`schmaldeo`)](https://github.com/schmaldeo/DS4Windows) + [ViGEmBus](https://github.com/nefarius/ViGEmBus) / [HidHide](https://github.com/nefarius/HidHide)
- **AI Microphone Noise Suppression (on top of built-in Click-Proof Mic DSP):** [NVIDIA Broadcast](https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/) / [Krisp](https://krisp.ai/) / [SteelSeries Sonar](https://steelseries.com/gg/sonar)

---

## Development & Tests

```powershell
py -m pip install -e ".[dev]"

# Full test suite (1,183 tests, 0 skipped with EXE built, branch+statement coverage >= 95%, actual: 96.64%)
py -m pytest -q --cov-branch --cov-fail-under=95

# Native wall-clock microbenchmarks, Hypothesis property fuzzing, Wave 5 features & Wave 6 adversarial + Edge E2E
py -m pytest -q --no-cov tests/test_dsx_udp.py tests/test_fw3_f7_t2_audio.py tests/test_fuzz_properties.py tests/test_w5_perf_regressions.py tests/test_w5_features.py tests/test_w6_adversarial.py

# Linter, strict type checking (138 files), JS syntax (10/10), and Semgrep SAST (0/158 rules)
py -m ruff check src tests run.py scripts
py -m mypy --strict --explicit-package-bases src tests run.py scripts
Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
uvx semgrep --no-git-ignore --error --config p/security-audit --config p/secrets --config p/github-actions src run.py scripts .github
```

All 10 checked JS modules under `src/dualsense_bridge/web/static/`: `app.js`, `catalog_ui.js`, `features_ui.js`, `health_lab.js`, `overlay.js`, `panels.js`, `power_deck_ui.js`, `pro_lab_ui.js`, `trigger_canvas.js`, `visual_fx.js`.

---

## License

Released under the [MIT License](LICENSE).
