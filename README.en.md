<div align="center">

<img src="src/dualsense_bridge/web/static/favicon.svg" width="72" height="72" alt="DS5SenseLink Logo" />

# DS5SenseLink

[🇷🇺 Русский](README.md) · **🇬🇧 English**

*Adaptive triggers, live audio-to-haptics, automatic game profiles, racing telemetry, emulator gyro & Mod Hub for **Sony DualSense** and **DualSense Edge** on **Windows 10 / 11***

[![CI](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml)
[![Release v0.8.4](https://img.shields.io/badge/Release-v0.8.4-0070f3.svg)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.4)
[![Downloads](https://img.shields.io/github/downloads/pavelcanton/DS5SenseLink/total?color=10b981&label=Downloads)](https://github.com/pavelcanton/DS5SenseLink/releases)
[![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D6.svg)](https://github.com/pavelcanton/DS5SenseLink/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[![Download DS5SenseLink.exe](https://img.shields.io/badge/%E2%AC%87%EF%B8%8F%20Download%20DS5SenseLink.exe-v0.8.4%20(Windows)-0070f3?style=for-the-badge)](https://github.com/pavelcanton/DS5SenseLink/releases/latest)

</div>

<br />

Connect your controller over **USB-C**, **DS5Dongle**, or **Bluetooth** to get adaptive triggers, live audio-to-haptics, automatic per-game profiles, racing sim telemetry, emulator gyro support, and 1-click mod management. Runs with **zero kernel drivers**, **zero controller flash writes**, and **strict anti-cheat safety**.

| ⚡ Simple Mode — English (Dark) | ☀️ Simple Mode — Light Theme |
| :---: | :---: |
| [![DS5SenseLink — Simple Mode (English Dark)](docs/screenshots/easy_mode_en_dark.png)](docs/screenshots/easy_mode_en_dark.png) | [![DS5SenseLink — Simple Mode (Light Theme)](docs/screenshots/easy_mode_light.png)](docs/screenshots/easy_mode_light.png) |

---

## Quick Start (30 Seconds)

1. **Download [`DS5SenseLink.exe`](https://github.com/pavelcanton/DS5SenseLink/releases/latest)** from [GitHub Releases](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.4) *(no Python or drivers required)*.
2. **Double-click to launch** — it sits quietly in the Windows System Tray (no black console window) and opens as a **standalone desktop app window** (via Edge/Chrome `--app=`, with 1-click toggle to your default browser in tray or settings).
3. **Connect your DualSense** and pick a feel mode (**Auto**, **FPS**, **Race**, **Story**, or **Eco**) — everything else adapts automatically.

> [!TIP]
> **Upgrading from `DualSense Bridge`?** All your existing profiles, settings, and installed mods in `%LOCALAPPDATA%\DualSenseBridge` carry over automatically.

---

## Key Features

- **Simple Mode, Pro Workbench, App Window & Hotkeys (`🌐 RU / EN`)**  
  Opens in a clean **Simple Mode** inside a standalone desktop app window (no browser tabs/chrome; switchable back to regular browser tab anytime from tray or Overview settings). Includes 5 feel presets, 2 strength sliders, interactive controller view, **Feel Playground**, **Pro Workbench** (9 tabs + transparent OBS HUD with opt-in mini DualSense input silhouette `?show=...,pad`), instant **Russian ↔ English** switching, in-UI shortcuts (`Shift+Esc` panic stop, `Alt+1..9` tabs), and opt-in configurable Win32 `RegisterHotKey` global hotkeys *(off by default, zero keyboard hooks)*.

- **Automatic Per-Game Profiles & Smart Yield**  
  Automatically discovers installed games across **9 launchers** (Steam, Epic Games, Xbox / Game Pass, GOG, EA App, Ubisoft Connect, Rockstar, Battle.net, Heroic) plus your own folders. Includes **87 curated games**: when a game natively supports DualSense over USB, DS5SenseLink automatically yields the controller so nothing conflicts.

- **Live Audio-to-Haptics**  
  Turns gunshots, engines, and ambient audio into tactile HD vibration over **USB-C / DS5Dongle** and **Bluetooth**. On **Windows 11**, it can capture audio strictly from the active game so Discord voice chat and browser music never rumble your hands.

- **Racing Telemetry & Emulator Gyro**  
  Automatically hooks telemetry for popular sims (*Forza Horizon/Motorsport, F1, Assetto Corsa, BeamNG.drive, DiRT Rally 2.0, EA SPORTS WRC, Euro/American Truck Simulator*) and auto-starts local DSU gyro motion for emulators (*Cemu, Dolphin, Ryujinx, yuzu, RPCS3*, etc.).

- **Mod Hub with 1-Click Rollback**  
  Curated catalog of **25 verified DualSense mods** (adaptive triggers, haptics, PlayStation button prompts) with SHA-256 checksum verification, post-patch health checks, and 1-click rollback before jumping into online multiplayer.

- **Read-Only PC Diagnostics & Controller Health Lab**  
  **System Doctor** catches common setup pitfalls (Steam Input conflicts, Windows audio hijacks, muted haptics endpoint, `DS5Dongle` status), while **Controller Health Lab** measures polling rate, stick drift, circularity, and snapback with **zero NVS/EEPROM writes**.

- **Privacy & Anti-Cheat Safe by Design**  
  No kernel drivers, no controller firmware/NVS writes, no `OpenProcess` calls on anti-cheat games, and hard blocking of dangerous factory trigger opcodes. The bridge and Web UI run locally on `127.0.0.1` with **zero background telemetry**; outbound HTTPS requests happen only when explicitly triggered by the user against a strict host allowlist (`raw.githubusercontent.com` for Catalog Sync, GitHub Releases and optional `api.nexusmods.com` with a user-supplied API key for Mod Hub, plus external browser links such as the `DS5Dongle` web configurator `https://ds5-0.8.awalol.eu.org`). In the OBS overlay (`/overlay`), unrecognized foreground `.exe` names are hidden by default and only displayed when explicitly enabled via `?show_exe=1` *(keep disabled on public streams if you do not want non-game window executable names shown)*. See [SECURITY.md](SECURITY.md) for full details.

---

## Supported Hardware

| Hardware / Connection | Capabilities |
| --- | --- |
| **Sony DualSense** (`BDM-010` – `BDM-060`, incl. `CFI-ZCT2W`) | Adaptive triggers, HD haptics, Lightbar, gyro/accelerometer, 3.5 mm headset, microphone |
| **DualSense Edge** (`CFI-ZCP1`) | Everything above + read-only rear paddles and `Fn` buttons *(standard HID `0x01`/`0x31` telemetry; onboard profile slots and mechanical trigger stop positions are not exposed by standard HID frames)* |
| **USB-C Cable** | Full fidelity: 4-channel HD haptics, native game yield, 3.5 mm headset passthrough |
| **`DS5Dongle`** *(Raspberry Pi Pico 2 W, v0.8.0)* | Wireless USB-class experience + read-only dongle telemetry *(live-verified on `BDM-060M` + `DS5Dongle v0.8.0`)* |
| **Standard Bluetooth** | Adaptive triggers, auto-profiles, gyro, and wireless audio-to-haptics |

---

## More Screenshots (Pro Mode & OBS Overlay)

<details>
<summary><strong>Show all Pro Studio tabs and the transparent OBS Streamer HUD</strong></summary>

<br />

| Pro: Controller & Connection | Pro: Trigger Lab |
| :---: | :---: |
| [![Pro Overview](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) |

| Pro: Live Audio-to-Haptics | Pro: Power Deck, Edge & Multi-Pad |
| :---: | :---: |
| [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) | [![Power Deck & Multi-Pad](docs/screenshots/power_deck_multipad.png)](docs/screenshots/power_deck_multipad.png) |

| Pro: Audio Lab & Scopes | Racing Telemetry & DSU Gyro |
| :---: | :---: |
| [![Pro Audio Lab](docs/screenshots/pro_audio_lab.png)](docs/screenshots/pro_audio_lab.png) | [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) |

| Controller Health Lab | Transparent OBS Overlay (`/overlay`) |
| :---: | :---: |
| [![Controller Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

| DSX UDP 6969 & Wiretap | Games & Profiles (87 Games) |
| :---: | :---: |
| [![DSX UDP 6969 & Wiretap](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![Games & Profiles](docs/screenshots/games.png)](docs/screenshots/games.png) |

| Mod Hub (25 Mods) | Buyer's Guide & Hardware Setup |
| :---: | :---: |
| [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) | [![DualSense Buyer's Guide](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png) |

</details>

---

## FAQ

- **No USB HD haptics after switching from Bluetooth to USB-C?**  
  This is a known Sony DualSense firmware quirk. Hold the **PS button for 10 seconds** to fully power off the controller, then plug USB-C back in.
- **Weird triggers or double inputs in Steam games?**  
  Open the game's Properties in Steam → **Controller** → select **Disable Steam Input**. Also close `DS4Windows` / `DualSenseX` while using DS5SenseLink.
- **How do I calibrate stick drift or update Sony firmware?**  
  DS5SenseLink intentionally never writes to controller NVS/EEPROM. Use [dualshock-tools.github.io](https://dualshock-tools.github.io/) for WebHID stick calibration and [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html) for official firmware.
- **Can I control profiles from Stream Deck, Playnite, or scripts?**  
  Yes — expand the CLI section below.

<details>
<summary><strong>CLI remote (Stream Deck / Playnite) & running from source (Python)</strong></summary>

<br />

Control a running `DS5SenseLink.exe` from scripts or launchers:

```powershell
.\DS5SenseLink.exe ctl status
.\DS5SenseLink.exe ctl profile select fps_shooter
.\DS5SenseLink.exe ctl easy preset fps --triggers 85 --haptics 75
.\DS5SenseLink.exe ctl overlay-url --layout strip --theme glass
.\DS5SenseLink.exe doctor --markdown
```

Run from source on **Python 3.11+**:

```powershell
git clone https://github.com/pavelcanton/DS5SenseLink.git
cd DS5SenseLink
py -m pip install -e .
py run.py serve           # add --mock to explore without a physical controller
```

</details>

---

## Technical Reference & Documentation

Detailed engineering docs, testing suites, coverage metrics, and the full CLI reference live in separate documents *(most `docs/*.md` guides are in Russian; `CONTRIBUTING.md` is in English)*:

- **[docs/TECHNICAL_AND_TESTING.md](docs/TECHNICAL_AND_TESTING.md)** — **test suites, CI & coverage (`96%+`), full CLI reference, `.exe` build instructions & security invariants**
- **[docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md)** — DualSense board revisions (`BDM-010..060`, Edge) & USB/BT/`DS5Dongle` guide
- **[docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md)** — Windows 11 setup guide
- **[docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md)** — byte-level USB/BT HID protocol reference
- **[docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md)** — layered architecture & roadmap
- **[docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md)** — DualSense PC ecosystem survey
- **[CHANGELOG.md](CHANGELOG.md)** — full release history (`v0.2.0-beta` → `v0.8.4`)
- **[SECURITY.md](SECURITY.md)** — security policy, Zero-Flash / anti-cheat guarantees & private vulnerability reporting
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — contributor workflow & MIT license hygiene

---

## License

Released under the **[MIT License](LICENSE)**.
