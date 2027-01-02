<div align="center">

<img src="ports/rust/assets/overlay/favicon.svg" width="72" height="72" alt="DS5SenseLink Logo" />

# DS5SenseLink

[🇷🇺 Русский](README.md) · **🇬🇧 English**

*Adaptive triggers, live audio-to-haptics, automatic game profiles, racing telemetry, emulator gyro & Mod Hub for **Sony DualSense** and **DualSense Edge** on **Windows 10 / 11***

[![CI](https://img.shields.io/github/actions/workflow/status/pavelcanton/DS5SenseLink/ci.yml?style=flat-square&label=CI)](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/pavelcanton/DS5SenseLink?include_prereleases&style=flat-square&color=0070f3&label=Release)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.2)
[![Total Downloads](https://img.shields.io/github/downloads/pavelcanton/DS5SenseLink/total?style=flat-square&color=10b981&label=Downloads)](https://github.com/pavelcanton/DS5SenseLink/releases)
[![GitHub Stars](https://img.shields.io/github/stars/pavelcanton/DS5SenseLink?style=flat-square&color=f59e0b&label=Stars)](https://github.com/pavelcanton/DS5SenseLink/stargazers)
[![Windows 10/11 · Rust Native](https://img.shields.io/badge/Windows%2010%2F11-Rust%20Native-0078D6?style=flat-square)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.2)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=flat-square)](LICENSE)

[![Download DS5SenseLink.exe (v1.0.0-rc.2)](https://img.shields.io/badge/%E2%AC%87%EF%B8%8F%20Download%20DS5SenseLink.exe-v1.0.0--rc.2%20%C2%B7%20Rust%20Native-0070f3?style=for-the-badge)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.2)

</div>

> [!NOTE]
> This branch (`rust-v1`) tracks the pure-native Rust **[`v1.0.0-rc.2`](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.2)** pre-release. The legacy stable Python **[`v0.8.4`](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.4)** release remains preserved untouched on [`main`](https://github.com/pavelcanton/DS5SenseLink/tree/main).

<br />

The DualSense feels incredible on PS5 — yet on PC, most games leave its adaptive triggers limp and its haptics basic. **DS5SenseLink** brings that tactile life to almost any Windows game: plug in over **USB-C**, **DS5Dongle**, or **Bluetooth** to get responsive adaptive triggers, sound-driven HD haptics, automatic game profiles, racing telemetry, emulator gyro, and 1-click DualSense mod management.

**v1.0.0 is pure native Rust (`egui` / `wgpu` DX12):** a single portable **`DS5SenseLink.exe` (`~13.4 MiB`)** with zero Python runtime, zero browser/WebView, zero kernel drivers, and zero open network ports by default. It launches in ~1.2 seconds, renders live trigger and stick response at a crisp **60 FPS**, and sips just **`~0.02%–0.10%` CPU** at idle.

| ⚡ Simple Mode — Dark Theme | ☀️ Simple Mode — Light Theme |
| :---: | :---: |
| [![DS5SenseLink — Simple Mode (English Dark)](docs/screenshots/easy_mode_en_dark.png)](docs/screenshots/easy_mode_en_dark.png) | [![DS5SenseLink — Simple Mode (English Light)](docs/screenshots/easy_mode_en_light.png)](docs/screenshots/easy_mode_en_light.png) |

---

## Quick Start in 30 Seconds

1. **Download [`DS5SenseLink.exe`](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.2)** from [Release `v1.0.0-rc.2`](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.2) *(nothing to install — no Python, no drivers)*.
2. **Double-click to launch** — it opens straight into a clean native desktop window *(no black console window, no browser tabs)* and quietly minimizes to the Windows System Tray when closed.
3. **Connect your DualSense** and pick a feel mode (**Auto**, **FPS**, **Race**, **Story**, or **Eco**) — profiles switch automatically as you launch games.

> [!TIP]
> **Upgrading from `DS5SenseLink v0.8.x` or `DualSense Bridge`?** Your profiles, settings, installed mod manifests, and custom scan folders (`catalogs/user_scan_dirs.json`) in `%LOCALAPPDATA%\DualSenseBridge` are picked up and migrated automatically.  
> **Want to try the Studio without a controller plugged in?** Run `.\DS5SenseLink.exe --mock` to explore every tab with a built-in virtual DualSense.

---

## What DS5SenseLink Can Do

- **Native 60 FPS Studio: Simple Mode & Pro Workbench (`RU / EN`, Dark & Light Themes)**  
  Opens in a clean **Simple Mode** with 5 feel presets, 2 strength sliders, a live vector DualSense silhouette with smooth 60 FPS trigger/stick feedback, and a **Feel Playground**. Switch to **Pro Mode (9 tabs)** in 1 click for the 10-zone draggable Trigger Lab with A/B comparator and shareable `DSB1:`/`DSB2:` recipes, Audio Lab, Telemetry, Games, Mods, DSX, OBS, and Diagnostics. Handy in-window shortcuts: `Shift+Esc` / `Alt+0` for instant Panic Reset (triggers + motors off), `Alt+P` for Pause/Resume in Simple Mode, and `Alt+1..9` to jump across Pro tabs.

- **Automatic Per-Game Profiles & Smart Yield (`87` Games · `9` Launchers)**  
  Discovers installed games across **Steam, Epic Games, Xbox / Game Pass, GOG, EA App, Ubisoft Connect, Rockstar, Battle.net, Heroic**, plus your own custom scan folders *(editable right in the UI)*. When a game natively supports DualSense over USB, DS5SenseLink politely yields the controller so nothing conflicts — with a per-game Yield override toggle whenever you want full control. **Per-Game Auto-Chains** automatically trigger profiles, haptics, or DSU gyro when a game starts.

- **Live Audio-to-Haptics (USB-C, `DS5Dongle` & Bluetooth)**  
  Turns gunshots, footsteps, engines, and explosions into crisp tactile feedback over **4-channel USB WASAPI** (cable / `DS5Dongle`) and **Bluetooth `0x32` 3 kHz TLV**. On **Windows 11**, *Per-Process Loopback* isolates audio strictly from your active game — Discord voice chat and browser music won't rattle your hands. The Pro Audio Studio adds a 4-Ch USB + BT `0x32` Channel Test, Hardware Haptic LPF, live VCM oscilloscope, 16-band FFT spectrum, 3-band VCM Equalizer with 5 VCM EQ presets, 28 Hz Subsonic HPF, and built-in microphone DSP.

- **Racing Telemetry, Emulator Gyro & DSX UDP `6969`**  
  Reads live telemetry from **6 racing sim platforms** (*Forza Horizon / Motorsport, F1, Assetto Corsa / ACC / AC Evo, BeamNG.drive, DiRT Rally 2.0 / EA SPORTS WRC, Euro / American Truck Simulator*), runs a 4-slot **Cemuhook DSU** gyro server (`UDP :26760`) for emulators (*Cemu, Dolphin, Ryujinx, yuzu, RPCS3*) with 2-second software-only *Desk Stillness Gyro Tare*, and bridges **DSX UDP `6969`** game mods (including real Type 10 WAV VCM playback) with a passive packet wiretap.

- **Mod Hub — `25` Verified DualSense Mods with Dependency Bundles & 1-Click Rollback**  
  Curated DualSense mod catalog (adaptive triggers, haptics, PlayStation button prompts): **22 of 25** mods are pinned to immutable release tags with SHA-256 digests *(zero floating `latest`)*, while **3 NexusMods entries** include a direct Open Mod Page button and safe verified local `.zip` installation. A cycle-safe dependency planner (`requires`) installs mod bundles with automatic reverse rollback on failure, displays `story_only` badges, and lets you pick `detected_installs` game folders in 1 click; integrity checks catch game patches and roll back cleanly before going online.

- **Opt-In Transparent OBS Streamer HUD (`/overlay`)**  
  Completely OFF by default (`0` open ports). When enabled, starts a local `127.0.0.1` OBS Browser Source HUD with themes, layouts, a 1-click URL Builder, and an optional live mini-DualSense silhouette (`?show=...,pad`). Non-game desktop apps are never exposed on stream *(active game `.exe` display is strictly opt-in via `?show_exe=1`)*.

- **Read-Only PC Doctor & Controller Health Lab**  
  **PC Doctor (System Doctor)** spots common Windows snags (Steam Input conflicts, Windows hijacking audio to the controller speaker, muted haptics endpoint, `DS5Dongle` state) and exports Zero-PII diagnostic bundles. **Health Lab** measures polling rate, stick drift, circularity, and snapback without writing a single byte to controller memory.

---

## Supported Hardware

| Hardware / Connection | Capabilities |
| --- | --- |
| **Sony DualSense** (`BDM-010` – `BDM-060`, incl. `BDM-060M` / `CFI-ZCT2W`) | Adaptive triggers, HD haptics, Lightbar, player LEDs, gyro/accelerometer, 3.5 mm headset, microphone *(live-verified on `BDM-060M` FW `0x0630`)* |
| **DualSense Edge** (`CFI-ZCP1`) | Everything above + read-only rear paddles & `Fn` buttons + Edge paddle/touchpad-zone trigger shift *(onboard profile slots and mechanical trigger stops are not exposed by standard HID `0x01`/`0x31`)* |
| **USB-C Cable** | Full fidelity: 4-channel WASAPI HD haptics, native game yield, 3.5 mm headset & microphone |
| **`DS5Dongle` v0.8.0** *(Raspberry Pi Pico 2 W)* | Wireless USB-class experience + passive read-only status/version (`0xF7`/`0xF8`/`0xF9`; flash/config reports `0xF0..0xF6, 0xFA, 0xFB` hard-blocked; verified on `BDM-060M` + `DS5Dongle v0.8.0`) |
| **Bluetooth Classic** | Adaptive triggers (`0x31` + CRC-32), auto-profiles, gyro, and wireless audio-to-haptics (`0x32` 3 kHz TLV) |

---

## Honest Safety & Privacy Guarantees

- **Zero Kernel Drivers:** No ViGEmBus, HidHide, or WinUSB — pure user-space Windows HID / WASAPI access.
- **Anti-Cheat & Hardware Safe:** Zero `OpenProcess` calls on games, zero writes to controller NVS/EEPROM/firmware or `DS5Dongle` flash, a hard **Trigger Opcode Firewall** blocking dangerous factory opcodes (`0xFC–0xFE`), and mid-pull gear protection that defers mode switches until triggers are released.
- **Zero Open TCP Ports & Zero Telemetry by Default:** The `ctl` remote talks over a Windows Named Pipe locked to your current-user SID DACL. OBS `/overlay` is opt-in on `127.0.0.1` *(port `3240` is permanently blocked)*. Outbound HTTPS only happens when you explicitly click Sync Catalogs or download a SHA-256-pinned GitHub mod.
- **Zero-PII Built-In:** Release binaries strip developer paths, and `doctor` reports / config backups automatically scrub usernames, local paths, and tokens.

---

## Pro Studio & OBS Overlay Screenshots

<details>
<summary><strong>Show all 9 Pro Studio tabs and the transparent OBS Streamer HUD</strong></summary>

<br />

| Pro 1: Controller & Link (Overview) | Pro 2: Trigger Lab |
| :---: | :---: |
| [![Pro Overview](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) |

| Pro 3: Live Audio-to-Haptics, FFT, EQ & Mic DSP | Pro 4: Racing Telemetry & DSU Gyro |
| :---: | :---: |
| [![Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) | [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) |

| Pro 5: Games, Profiles (87 Games) & Auto-Chains | Pro 6: Mod Hub (25 Mods, SHA-256) |
| :---: | :---: |
| [![Games & Profiles](docs/screenshots/games.png)](docs/screenshots/games.png) | [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) |

| Pro 7: DSX UDP 6969 & Packet Wiretap | Pro 8: OBS Builder & Hardware Guide |
| :---: | :---: |
| [![DSX UDP 6969](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![OBS Builder & Buyer's Guide](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png) |

| Pro 9: PC Doctor & Health Lab | Transparent OBS Overlay (`/overlay`) |
| :---: | :---: |
| [![PC Doctor & Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

</details>

---

## FAQ

- **No USB HD haptics after switching from Bluetooth to USB-C?**  
  This is a known Sony DualSense firmware quirk. Hold the **PS button for 10 seconds** to power the controller fully off, then plug USB-C back in — the 4-channel audio endpoint comes right back.
- **Weird triggers or double inputs in Steam games?**  
  Open the game's Properties in Steam → **Controller** → select **Disable Steam Input**. Also close `DS4Windows` / `DualSenseX` while running DS5SenseLink.
- **How do I calibrate stick drift or update official Sony firmware?**  
  DS5SenseLink intentionally never writes to controller NVS/EEPROM. Use [dualshock-tools.github.io](https://dualshock-tools.github.io/) for WebHID stick calibration and [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html) for official firmware updates.
- **How do I enable Windows autostart, global hotkeys, Bluetooth power-off, or Stream Deck / Playnite control?**  
  Everything is built right into the native Studio UI: **Start with Windows** is right in **Simple Mode**; the **Global Hotkeys** live-reload editor, **Disconnect BT** *(Zero-Unpair)*, **BT Auto-Off**, and **5-LED Battery Fuel Bar** are right in **Pro Overview** *(plus 1-click Disconnect BT in the System Tray)*; **4-Ch USB + BT `0x32` Channel Test**, **Hardware Haptic LPF**, and **VCM EQ Presets** are in **Audio Studio**; **Touchpad L/R + Edge Deck Overrides** are in **Trigger Lab**; and **Save Current to Profile**, native `.json` backup dialogs, and **Mod Hub dependency bundles** (`requires`, `story_only`, `detected_installs` picker) are in **Games / Mods**. For Stream Deck, Playnite, and scripts, the built-in CLI (`ctl --json --soft-fail`) is ready too — expand the section below.
- **Where can I view open-source licenses offline?**  
  Click **Licenses** in the app's top bar or run `.\DS5SenseLink.exe --licenses | Out-String`.

---

## Stream Deck, Playnite, CLI & Building from Source

<details>
<summary><strong>CLI commands, automation scripts & building Native Rust from source</strong></summary>

<br />

`DS5SenseLink.exe ctl` communicates with the running app over a current-user SID-DACL Windows Named Pipe (zero open TCP ports). `--json` always emits a deterministic JSON envelope (`schema_version: 1`) with semantic exit codes: `0` = success *(or daemon stopped with `--soft-fail`)*, `1` = runtime error, `2` = invalid argument / forbidden port `3240`, `3` = daemon unreachable or timed out.

> [!NOTE]
> `DS5SenseLink.exe` is built as a Windows GUI-subsystem binary so double-clicking never flashes a console window. When running CLI commands interactively in PowerShell, pipe to `| Out-String` so stdout prints right in your terminal.

```powershell
# Explore without hardware / start quietly in the tray (add --hotkeys for opt-in RegisterHotKey):
.\DS5SenseLink.exe --mock
.\DS5SenseLink.exe serve --tray --minimized

# Stream Deck / Playnite one-liners (--soft-fail exits 0 even if Studio is closed):
.\DS5SenseLink.exe ctl --json --soft-fail status | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail easy preset fps | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail profile select fps_shooter | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail trigger apply --preset heavy_rifle --side right | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail toggle-pause | Out-String

# USB/BT 0x32 channel test, Zero-Unpair BT disconnect, live hotkeys & mod dependency planner:
.\DS5SenseLink.exe ctl channel-test all | Out-String
.\DS5SenseLink.exe ctl bt-disconnect | Out-String
.\DS5SenseLink.exe ctl hotkeys status | Out-String
.\DS5SenseLink.exe ctl mod plan oldkrab_rdr2_dualsense | Out-String

# Opt-in OBS overlay on 127.0.0.1 (port 3240 is always blocked):
.\DS5SenseLink.exe ctl overlay on --port 8765 | Out-String
.\DS5SenseLink.exe ctl overlay-url --layout strip --theme glass --lang en | Out-String

# Read-only PC Doctor (Zero-PII), Windows login autostart & offline licenses:
.\DS5SenseLink.exe doctor --markdown | Out-String    # also --json and --bundle
.\DS5SenseLink.exe autostart on                      # also off and status
.\DS5SenseLink.exe --licenses | Out-String
```

**Build Native Rust v1.0.0 from source** *(see [ports/rust/README.md](ports/rust/README.md) for details)* — requires Rust toolchain (edition 2024) on Windows 10/11:

```powershell
git clone -b rust-v1 https://github.com/pavelcanton/DS5SenseLink.git
cd DS5SenseLink\ports\rust
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
.\target\release\DS5SenseLink.exe --mock
```

*The final legacy Python release (`v0.8.4`) remains preserved on the `main` branch, while the `v0.8.3` parity oracle snapshot stays in `src/`/`tests/` on this branch until final cutover.*

</details>

---

## Documentation & Links

*(Most `docs/*.md` deep-dives are in Russian; `ports/rust/README.md`, `SECURITY.md`, and `CONTRIBUTING.md` are in English.)*

- **[ports/rust/README.md](ports/rust/README.md)** — Native Rust v1.0.0 overview, full CLI reference & build guide
- **[docs/TECHNICAL_AND_TESTING.md](docs/TECHNICAL_AND_TESTING.md)** — test matrix (`305/305` Rust tests, CI, SAST & security invariants)
- **[docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md)** — DualSense board revisions (`BDM-010..060`, Edge) & USB / Bluetooth / `DS5Dongle` guide
- **[docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md)** — Windows 11 setup guide
- **[docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md)** — byte-level USB / BT / `DS5Dongle` HID protocol reference
- **[docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md)** — 11-crate Rust architecture & roadmap
- **[docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md)** — DualSense PC ecosystem survey
- **[CHANGELOG.md](CHANGELOG.md)** — full release history (`v0.2.0-beta` → `v1.0.0`)
- **[SECURITY.md](SECURITY.md)** & **[ports/rust/SECURITY.md](ports/rust/SECURITY.md)** — security policy, Zero-Flash / anti-cheat guarantees & threat model
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — contributor workflow & MIT license hygiene

---

## License

Released under the **[MIT License](LICENSE)**.
