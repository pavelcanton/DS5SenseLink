# DualSense Bridge

[🇷🇺 Русский](README.md) | **🇬🇧 English**

[![CI](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Status: v0.4.0-beta](https://img.shields.io/badge/Status-v0.4.0--beta-orange.svg)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.4.0-beta)

> [!NOTE]
> **`v0.4.0-beta` Status:** Adds **1-click GitHub catalog sync** for games, mods, and Buyer's Guide (no `.exe` rebuild and zero background network calls), **in-UI custom game (`.exe`) & custom mod CRUD** with live hot-reload into `GameDetector` / `ModCatalog`, and a **weekly GitHub Actions auto-PR workflow** checking upstream mod releases. Verified by an independent hard-oracle suite (**318 tests: 312 core + 6 property-fuzz across 6,000+ inputs, 99.1% statement / 97.5% branch coverage [98.7% combined], 15/15 mutation kill score, 0 Semgrep / `ruff` / `mypy --strict` / `node --check` issues**), with a standalone **`DualSenseBridge.exe`** in [Releases](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.4.0-beta). Live hardware smoke testing on **`BDM-060` (`CFI-ZCT2W`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`)** is still pending — hardware test reports and PRs are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).

<p align="center">
  <img src="docs/screenshots/overview.png" alt="DualSense Bridge — Local Web UI (Controller & Connection tab, Mock Simulator)" width="100%" />
  <br />
  <sub><em>DualSense Bridge local Web UI ("Controller &amp; Connection" tab). All screenshots in this README are captured from the built-in <code>Mock</code> simulator (<code>py run.py serve --mock</code>).</em></sub>
</p>

---

An open-source (MIT) modular software adapter and local 9-tab Web UI workbench for **Sony DualSense / DualSense Edge** controllers on **Windows 10 / 11** (wired **USB-C / `DS5Dongle`** and wireless **Bluetooth**):

- **57-game catalog** with dual-connection `native_usb_yield` auto-yielding (TLOU Part I & II, RDR2, GTA V Enhanced, preloaded **GTA VI** profile, and recent releases) plus a **read-only installed-game scanner** (Steam / Epic / Rockstar);
- compliant **Mod Hub** (**25 entries**: 21 GitHub Releases + 4 NexusMods) with batch checkbox downloads, SHA-256 verification, Zip-Slip/symlink defenses, automatic backups & 1-click rollback, and a policy-compliant **NexusMods** workflow with zero auto-execution;
- **Live Audio-to-Haptics** engine built on pure-`ctypes` **WASAPI 4-ch (`0x0033`)** + thread-safe **Bluetooth `0x32` TLV** and **Click-Proof Mic DSP**;
- native **Racing Telemetry** (Forza, EA SPORTS F1 24/25/26, Assetto Corsa / ACC / AC EVO, BeamNG.drive);
- **Trigger Lab** with an Opcode Firewall (`0xFC–0xFE` blocked), **DSX Legacy UDP 6969 (v2 + v3.1+)** server, **9-tab Web UI**, **DualSense Buyer's Guide**, and read-only **System Doctor**.

Runs **out of the box** on Python 3.11+ (verified on **Python 3.13** via `py`) with zero third-party C/audio packages, zero driver installations, zero Windows service modifications, and strict non-interference with existing local USB/IP services (such as `RuDesktop` `usbipd.exe` on TCP port `3240`).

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
```

*(Also works via `$env:PYTHONPATH = "src"; py -m dualsense_bridge ...` or the `dualsense-bridge ...` CLI command after `py -m pip install -e .`. When a physical DualSense is connected over USB-C, `DS5Dongle`, or Bluetooth, omit `--mock` and the adapter will automatically open the native Win32 HID interface.)*

### Standalone Windows `.exe` (`DualSenseBridge.exe`)

A ready-to-run binary (no Python required) is attached to [GitHub Releases (`v0.4.0-beta`)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.4.0-beta) alongside `SHA256SUMS.txt`.

- **Double-click `DualSenseBridge.exe`:** launches the local Web UI (`http://127.0.0.1:8765`) + DSX UDP `6969` server and opens your browser automatically (falling back to the `Mock` simulator if no physical controller is attached). User profiles, synced/custom catalogs, and Mod Hub staging/backups are stored under `%LOCALAPPDATA%\DualSenseBridge` (overrideable via `DUALSENSE_DATA_DIR`).
- **CLI usage from PowerShell / Terminal:**
  ```powershell
  .\DualSenseBridge.exe --version
  .\DualSenseBridge.exe doctor --json
  .\DualSenseBridge.exe probe-hid
  .\DualSenseBridge.exe sync-catalogs
  .\DualSenseBridge.exe serve --mock --port 8765 --no-browser
  ```
  *(Environment flags: `DUALSENSE_NO_BROWSER=1` disables auto-opening a browser tab; `DUALSENSE_NO_PAUSE=1` skips the interactive console pause on fatal startup errors.)*
- **Build and live smoke-test from source:**
  ```powershell
  py -m pip install -e ".[build]"
  py scripts/build_exe.py        # builds dist/DualSenseBridge.exe and runs CLI/HTTP/CSRF/WS smoke tests
  py scripts/build_exe.py --onedir
  py scripts/build_exe.py --smoke-only
  ```

---

## UI Screenshots

> All screenshots (`1440×900`) are captured locally from the built-in **`Mock` simulator** (`py run.py serve --mock`). Click any image to view full resolution.

| Trigger Lab & 10-Zone Curve (`0xFC–0xFE` Blocked) | Live Audio-to-Haptics (WASAPI / BT `0x32` + Mic DSP) |
| :---: | :---: |
| [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) | [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) |

| Racing Telemetry (Forza / F1 / AC / AC EVO / BeamNG) | Mod Hub (25 Entries, SHA-256, Local `.zip`, Rollback) |
| :---: | :---: |
| [![Racing Telemetry](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) | [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) |

<details>
<summary><strong>More UI tabs: Games &amp; Profiles, DSX UDP 6969, Buyer's Guide</strong></summary>

<br />

| Games & Profiles (57-Game Catalog + Read-Only Scanner) | DSX Legacy UDP 6969 (v2 + v3.1+ & Opcode Firewall) |
| :---: | :---: |
| [![Games & Profiles](docs/screenshots/games.png)](docs/screenshots/games.png) | [![DSX UDP 6969](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) |

**DualSense Buyer's Guide & Interactive Revision Checker (`BDM-060` / `AK8CFIZCT2`):**

[![DualSense Buyer's Guide](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png)

<sub><em>Note: the <strong>System Doctor</strong> tab (read-only local host diagnostics, also available via <code>py run.py doctor</code>) is intentionally omitted from the public gallery to avoid exposing host-specific system configuration.</em></sub>

</details>

---

## Feature Overview

- **57-Game Catalog, Dual-Connection Auto-Yield & Read-Only Scanner (`core/`, `data/games_catalog.json`)**:
  - **57 curated games** (`33` `native_usb_yield`, `9` racing telemetry sims, `3` DSX UDP 6969, `12` auto-profiles), including **The Last of Us Part I & II Remastered**, **Red Dead Redemption 2**, **GTA V Enhanced / Legacy**, a preloaded **Grand Theft Auto VI (Preload)** profile, Cyberpunk 2077, Kingdom Come: Deliverance II, DOOM: The Dark Ages, and more.
  - **Dual-Connection Policy**: over **USB-C / `DS5Dongle`**, the bridge automatically enters `native_usb_yield` (yielding HID and 4-ch WASAPI to the game's native Sony PC SDK); over standard **Bluetooth**, it automatically applies the game profile alongside live BT `0x32` Audio-to-Haptics. Also supports `Direct-HID Yield` for direct-HID community mods (such as `OldKrab/rdr2-dualsense`).
  - **Read-Only Installed-Game Scanner (`core/game_scanner.py`)**: inspects Steam `libraryfolders.vdf` / `appmanifest_*.acf`, Epic `.item` manifests, and Rockstar registry keys strictly read-only — never touching game directories.
- **Compliant Mod Hub (`mods/`, `data/mods_catalog.json`)**:
  - **25 curated entries** (`21` Tier 1 GitHub Releases, including `awalol/DS5Dongle v0.8.0 .uf2` firmware, RDR2/GTA V/Control/Dead Space/DOOM/SH2 mods, and ScriptHook/LemonUI/ASI Loader + `4` Tier 2 NexusMods) with checkbox selection for batch staging.
  - Strict **HTTPS allowlist** (`github.com`, `api.github.com`, `objects/release-assets.githubusercontent.com`, `api.nexusmods.com`, `*.nexus-cdn.com`), **SHA-256 / `SHA256SUMS` / `.sha256` / GitHub native `assets[].digest`** integrity verification (CDN/transport integrity; `pinned_sha256` additionally protects against mutable tag overwrites), plus defenses against **Zip-Slip**, POSIX symlinks, NTFS case collisions, Windows reserved device names, and zip bombs.
  - Automatic **backup of overwritten files and 1-click Rollback**; `.exe` installers, `.rar` archives, and `.uf2` firmware are staged exclusively under `downloads/mods/` and **never auto-executed**.
  - **Compliant NexusMods workflow**: 1-click official page links + local `.zip` import directly in the Web UI, or an optional ephemeral session-only **Premium API Key** (never persisted to disk, manifests, or logs).
- **Live Audio-to-Haptics & Click-Proof Mic DSP (`audio/`)**:
  - **Pure-`ctypes` WASAPI (`audio/wasapi_ctypes.py`, `audio/wasapi_com.py`, `audio/live_stream.py`)**: system loopback capture (`0x88060000`, 10 ms silence guard, MMCSS `"Pro Audio"`) with zero external audio dependencies → native **4-channel USB render `0x0033`** (strict `VID_054C` filtering via `PKEY_Device_InstanceId`, no `AUTOCONVERTPCM`) or **thread-safe Bluetooth `0x32` TLV** (`3 kHz int8`, `10.67 ms` cadence, auto-paused during `native_usb_yield`).
  - 4-channel crossover, **Rumble-to-VCM 60/160 Hz** synthesis, 16:15 resampler (`512 → 480`), and **Click-Proof Mic DSP** (`DualPulse`: 100 Hz 2nd-order Butterworth HPF + 5 ms hop RMS gate, 20 ms open, 30 ms look-ahead, -30 dB floor + `+12 dB` tanh soft-clip).
  - Automatic Windows build detection: explicit fallback to system-wide WASAPI loopback on **Windows 10 (< Build 20348, including 22H2 / 19045)**, with per-process loopback supported on **Windows 11 / Build 20348+**.
- **Racing Telemetry (`telemetry/`)**:
  - Built-in listeners and binary parsers: **Forza** UDP `:5300` (`232/311/324/331 B` — FH5, FH6 Preload, FM2023), **EA SPORTS F1 24/25/26** UDP `:20777` (`60 B`/`59 B` + `MotionEx`), **Assetto Corsa / ACC** (`Local\acpmf_physics`, `800 B`), **Assetto Corsa EVO** (`Local\acevo_pmf_physics`), and **BeamNG.drive** OutGauge `:4444`.
  - Dynamic mapping of ABS, traction control, wheel slip, RPM, and handbrake onto L2/R2 adaptive triggers and Lightbar with automatic reset when `IsRaceOn=0`.
- **Byte-Exact HID Protocol & Trigger Opcode Firewall (`protocol/`)**:
  - USB `0x01`/`0x02` (`64 B`/`48 B`), BT `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) with TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`), and automatic audio-haptics protection (`valid_flag0 = 0x01|0x02` + `valid_flag2 = 0x04`).
  - All official (`0x05/0x21/0x25/0x26`) and extended (`0x22/0x23/0x27`) `Nielk1` opcodes behind a strict **Trigger Opcode Firewall** that blocks dangerous factory opcodes (`0xFC–0xFE`) and deprecated legacy opcodes.
- **DSX v2 + v3.1+ Legacy UDP 6969 (`mods/dsx_udp.py`) & Priority Arbitration (`core/`)**:
  - Full handling of packet Types `0..11` (triggers, RGB, LEDs, Rumble, Haptics, Base64 Audio, Status Reply) behind the opcode firewall, with deterministic arbitration `MOD_UDP > MANUAL_LAB > TELEMETRY > GAME_PROFILE > DEFAULT` plus Trigger Lab curve recording, export, and playback.
- **9-Tab Local Web UI (`web/`)**:
  - Tabs: **Controller & Connection** (interactive DualSense SVG + Dual-Connection Auto-Yield), **Trigger Lab & Recorder** (10-zone force curve + recorder), **Live Audio-Haptics** (WASAPI / BT `0x32` + Mic DSP), **Racing Telemetry** (live counters + simulator), **Games & Profiles** (scanner + 57 games), **Mod Hub** (batch checkboxes + local `.zip` import + rollback), **DSX UDP 6969**, **Buyer's Guide** (revision checker by model/FCC ID/serial), and **System Doctor**.
  - Strict loopback-only binding (`127.0.0.1`), `CSP default-src 'self'`, `X-Frame-Options: DENY`, CSRF/CSWSH protection, and DNS rebinding checks.

---

## Documentation

> [!TIP]
> The detailed reference guides under `docs/*.md` are currently written in **Russian**; [CONTRIBUTING.md](CONTRIBUTING.md) is in English. English translations of `docs/*.md` are welcome via PR!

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
- **Windows Firewall prompts (UDP `6969` / racing telemetry):** The DSX UDP server (`6969`) and Forza (`5300`), F1 (`20777`), and BeamNG (`4444`) listeners bind strictly to **`127.0.0.1` (loopback only)** and never expose ports to LAN or WAN.

---

## Development & Tests

```powershell
py -m pip install -e ".[dev]"
py -m pytest -q --cov-branch --cov-fail-under=95
py -m pytest -q --no-cov tests/test_fuzz_properties.py
py -m ruff check src tests run.py scripts
py -m mypy --strict --explicit-package-bases src tests run.py scripts
node --check src/dualsense_bridge/web/static/app.js
node --check src/dualsense_bridge/web/static/panels.js
node --check src/dualsense_bridge/web/static/catalog_ui.js
```

---

## License

Released under the [MIT License](LICENSE).
