# DS5SenseLink (Native Rust / `egui` v1.0.0)

Pure-native Windows DualSense & DualSense Edge Studio (`ports/rust/`) built across **11 Rust crates** into a single **`13.37 MiB`** Zero-PII portable executable (`DS5SenseLink.exe`) — with zero kernel drivers, zero Python runtime, and zero embedded browser.

## Key Capabilities
- **1:1 PS5 Studio UI (Dark & Light, RU / EN):** 60 FPS event-driven `egui 0.38.1` (`wgpu` DX12 → `glow` OpenGL → WARP software fallback) with Simple Mode (incl. **Start with Windows** toggle and high-contrast `0%` slider rails) + 9 Pro tabs: **Pro Overview** (live-reload **Global Hotkeys** editor, **Disconnect BT**, **BT Auto-Off**, **5-LED Battery Fuel Bar**), **Trigger Lab** (10-zone draggable force curve editor + all 4 **Touchpad L/R & Edge Deck Overrides**), **Audio Studio** (**4-Ch USB + BT `0x32` Channel Test**, **Hardware Haptic LPF**, VCM oscilloscope, 16-band FFT, 3-band VCM Equalizer with **5 VCM EQ Presets**, 28 Hz Subsonic HPF), **Games/Profiles** (**Save Current to Profile** + **native Win32 `.json` backup Save/Open dialogs**), **Mod Hub** (`detected_installs` picker, `story_only`/`requires` badges, expandable dependency plan), and 2-second software-only Desk Stillness Gyro Tare (`QW-FEAT-03`).
- **Low-Latency Hardware, Bluetooth Power-Off & Real VCM Playback:** Drains queued HID input bursts up to `<= 64` packets per tick (`MAX_HID_DRAIN_PER_TICK = 64`) on real hardware (live-verified on Sony DualSense **`BDM-060M`** / `CFI-ZCT2W`, `hw_rev_code = 0x11` + Raspberry Pi Pico 2 W **`awalol/DS5Dongle v0.8.0`**). Includes **real Bluetooth ACL disconnect (`IOCTL_BTH_DISCONNECT_DEVICE`, Zero-Unpair)** using Feature `0x09` MAC probing (triggered from Pro Overview, System Tray, `PowerGuardian` BT Auto-Off, or `ctl bt-disconnect` without ever unpairing from Windows), **cancellable 4-ch USB WASAPI + Bluetooth `0x32` Channel Test**, and **real DSX Type 10 WAV VCM playback** (8-bit & 16-bit PCM WAV mixed directly into `LiveHapticsWorker` and standalone USB/BT `0x32` VCM bursts).
- **Live Win32 Platform Integration:** Zero-restart **`WM_RELOAD_HOTKEYS`** OS `RegisterHotKey` live reload (validating distinct modifier-required combos), 1-click **Disconnect BT** in the Windows System Tray, current-executable HKCU Run login autostart toggle, and **native Win32 `.json` Save/Open backup dialogs** with atomic temp-file writes and symlink/reparse/device guards.
- **Zero-Driver Hardware Safety:** Direct Win32 HID/WASAPI/cfgmgr32 user-space access. Zero ViGEmBus/HidHide/WinUSB/NVS/EEPROM/DS5Dongle flash writes. Trigger Opcode Firewall unconditionally blocks dangerous `0xFC–0xFE` and deprecated opcodes (`0x01`, `0x02`, `0x06`, `0x11`, `0x12`), with gear-safe deferral when trigger travel `>= 16`.
- **Smart Game Library & Verified Mod Hub Bundles:** `87` bundled games across 9 read-only PC launchers plus `custom_scan_dirs` (up to 64 validated local folders, with automatic one-time migration from legacy Python `catalogs/user_scan_dirs.json`). `25` curated mods (`22/25` SHA-256 pinned for verified auto-download, incl. `InputNext v1.6.0` & `scripthookvdotnet-nightly v3.7.0-nightly.223`; `3` NexusMods entries manual-only) with a **cycle-safe topological dependency planner (`requires`)** and **transactional bundle installer with automatic reverse rollback on failure**, plus 1-click per-mod rollback.
- **Automated Rust CI & Dual Catalog Sync:**
  - `.github/workflows/ci.yml` runs `rust-verify` (`node --check ports/rust/assets/overlay/overlay.js`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, and Zero-PII `build_release.ps1` runner-path scan), `rust-deny` (pinned `cargo-deny 0.22.3` checking licenses/bans/sources), and `sast` (Semgrep Rust invariants via `ports/rust/.semgrep/dualsense_invariants.yml`).
  - `.github/workflows/update-catalogs.yml` runs weekly upstream GitHub release checks and validates/syncs both `src/dualsense_bridge/data/mods_catalog.json` and `ports/rust/assets/data/mods_catalog.json`, opening branch-specific PRs for `main` and `rust-v1`.
- **Local-First Operation & Opt-In Outbound HTTPS Disclosure (`LEGAL-004`):**
  - **Zero background telemetry or analytics.** By default, `DS5SenseLink.exe` opens **0 listening TCP sockets** (`ctl` uses a current-user SID-DACL Windows Named Pipe) and makes **0 outbound network requests**.
  - **User-initiated opt-in HTTPS requests only** (strictly allowlisted, DNS-pinned to globally routable public IPs, `Policy::none()` redirects, `.no_proxy()`, `rustls` TLS — allowlisted GitHub hosts: `github.com`, `api.github.com`, `raw.githubusercontent.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `codeload.github.com`):
    - `https://raw.githubusercontent.com/...` — Catalog Sync when explicitly triggered by the user (`sync-catalogs`).
    - `https://api.github.com/...`, `https://github.com/...`, `https://objects.githubusercontent.com/...`, `https://release-assets.githubusercontent.com/...`, `https://codeload.github.com/...` — Pinned SHA-256 Mod Hub release downloads (`22/25` pinned entries) when explicitly requested by the user.
    - NexusMods mods are **never** downloaded automatically (`nexus:<game>/<id>` URL validator only; users download archives manually in their own browser and install verified local `.zip` files via Mod Hub).
    - DS5Dongle is strictly read-only (`0xF7`, `0xF8`, `0xF9` probe only; `0xF0`, `0xF1`, `0xF2`, `0xF3`, `0xF4`, `0xF5`, `0xF6`, `0xFA`, `0xFB` flash/config writes blocked) and `steam://` URIs are never auto-launched.
- **Opt-In OBS Studio Overlay (`LEGAL-004` Streamer Privacy Caveat):**
  - The local loopback HTTP/WebSocket `/overlay` server (`127.0.0.1`) is **OFF by default** (0 open TCP sockets at idle) and port `3240` is hard-blocked.
  - Passing `?show_exe=1` (or `ctl overlay-url --show-exe`) intentionally displays the active foreground game executable name on the OBS browser source overlay. Streamers who do not want running `.exe` names shown on stream should omit `show_exe=1` (default OFF).
- **Offline License Access (`LEGAL-001/002/003`):** Run `DS5SenseLink.exe --licenses | Out-String`, click **Licenses** in the top bar, or open **PC Doctor & Health -> Licenses** inside the app to read the bundled `LICENSE`, `NOTICE`, and `THIRD_PARTY_LICENSES.txt` offline. Default `epaint_default_fonts` is built with `monochrome_emoji_fonts` disabled (Ubuntu/Hack + `egui-icons` MIT + Windows Segoe UI Cyrillic).

## Workspace Layout (11 Crates)
- **Layer 0/1 (Pure, `#![forbid(unsafe_code)]`):** `ds5-protocol` (USB `0x01`/`0x02` 64B/48B, BT `0x31`/`0x32`/`0x36`/`0x39`, Feature `0x05`/`0x20`, `DS5Dongle` `0xF7`–`0xF9`, Trigger Firewall), `ds5-safety` (Zero-PII scrubber, `zip_guard`, reparse/junction & loopback/port `3240` guards).
- **Layer 2 (Hardware, DSP & Mods):** `ds5-transport`, `ds5-audio`, `ds5-telemetry`, `ds5-mods`.
- **Layer 3 (Core Engine & Doctor):** `ds5-core` (acyclic engine split: `actor` / `device_link` / `services` / `core_state` / `platform`), `ds5-doctor`.
- **Layer 4 (UI, Overlay & App):** `ds5-overlay`, `ds5-gui` (15-file modular `egui` Studio), `ds5-app` (CLI, Named Pipe IPC, Tray/Power STA, Differential Oracle, MSVC `/GUARD:CF` + `/DEPENDENTLOADFLAG:0x800`).

## Build, Test & Run
```powershell
# Run workspace quality gates & all 305 tests from ports\rust (adjust CARGO_BUILD_JOBS / -j for your CPU):
Set-Location ports\rust
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo deny --offline check licenses bans sources
deslop-please
cargo test --workspace --locked -- --test-threads=2

# Portable Zero-PII release build (outputs 13.37 MiB target\release\DS5SenseLink.exe inside ports\rust):
powershell -ExecutionPolicy Bypass -File .\build_release.ps1

# Launch native Studio UI (real DualSense or --mock without hardware):
.\target\release\DS5SenseLink.exe
.\target\release\DS5SenseLink.exe --mock
```

> **PowerShell CLI Note (`windows_subsystem = "windows"`):** The release `DS5SenseLink.exe` uses the Windows GUI subsystem so double-clicking never opens a black console window. When running CLI subcommands (`--version`, `doctor`, `probe-hid`, `ctl`, `--licenses`) interactively from PowerShell, pipe output through `| Out-String` or `| ConvertFrom-Json` so PowerShell waits for stdout cleanly.

## CLI, Headless & Stream Deck / Playnite Automation (`QW-FEAT-02`)
`DS5SenseLink.exe ctl` talks to the running daemon over a current-user SID-DACL Windows Named Pipe (zero open TCP sockets). All `ctl --json` responses — both success and error — emit a single deterministic JSON envelope on `stdout` (`{"schema_version":1,"ok":...,"error_code":...,"message":...,"data":...}`) with semantic exit codes:
- `0` — Success (or `--soft-fail` when daemon is not running)
- `1` — Runtime / engine failure (or `doctor` with `fail_count > 0`)
- `2` — CLI parse error, invalid argument, or forbidden port `3240`
- `3` — Running daemon unreachable or IPC `--timeout-ms` expired

```powershell
# Headless tray/background daemon (real hardware or --mock):
DS5SenseLink.exe serve --tray --minimized
DS5SenseLink.exe serve --headless --mock

# Stream Deck / hotkey one-liners (use --soft-fail so closed daemon exits 0):
DS5SenseLink.exe ctl --json --soft-fail status | Out-String
DS5SenseLink.exe ctl --json --soft-fail easy preset fps | Out-String
DS5SenseLink.exe ctl --json --soft-fail trigger apply --preset heavy_rifle --side right | Out-String
DS5SenseLink.exe ctl --json --soft-fail trigger disarm | Out-String
DS5SenseLink.exe ctl --json --soft-fail toggle-pause | Out-String
DS5SenseLink.exe ctl --json --soft-fail haptics toggle | Out-String

# Playnite pre-launch / post-exit scripts (wait-ready + profile switch + snapshot + restore):
DS5SenseLink.exe ctl --timeout-ms 3000 --soft-fail wait-ready --timeout-s 5 | Out-String
DS5SenseLink.exe ctl --timeout-ms 3000 --soft-fail profile select fps_shooter | Out-String
DS5SenseLink.exe ctl --timeout-ms 3000 --soft-fail profile save-current my_custom_profile | Out-String
DS5SenseLink.exe ctl --timeout-ms 3000 --soft-fail profile select default | Out-String

# Channel Test (USB 4-ch + BT 0x32), Hardware Haptic LPF & Zero-Unpair Bluetooth Disconnect:
DS5SenseLink.exe ctl --json channel-test all | Out-String              # front-left | front-right | haptic-left | haptic-right | all
DS5SenseLink.exe ctl --json haptic-lpf on | Out-String                 # on | off
DS5SenseLink.exe ctl --json bt-disconnect | Out-String                 # IOCTL_BTH_DISCONNECT_DEVICE (BT mode only, never unpairs)

# Live-Reload Global Hotkeys (WM_RELOAD_HOTKEYS) & Daemon Autostart Control:
DS5SenseLink.exe ctl --json hotkeys status | Out-String
DS5SenseLink.exe ctl --json hotkeys set --enabled true --cycle Ctrl+Alt+F9 --pause Ctrl+Alt+F10 | Out-String
DS5SenseLink.exe ctl --json autostart status | Out-String              # status | on | off

# Mod Hub Cycle-Safe Dependency Planner & Transactional Bundle Installer:
DS5SenseLink.exe ctl --json mod plan oldkrab_rdr2_dualsense | Out-String
DS5SenseLink.exe ctl --json mod install-bundle oldkrab_rdr2_dualsense --game-id rdr2 --game-dir "C:\Games\Red Dead Redemption 2" | Out-String

# Opt-in OBS overlay / DSU / DSX (unified --port; port 3240 always blocked):
DS5SenseLink.exe ctl overlay on --port 8765 | Out-String
DS5SenseLink.exe ctl overlay-url --theme dark --layout bar --lang en | Out-String
DS5SenseLink.exe ctl dsu start --port 26760 | Out-String
DS5SenseLink.exe ctl dsx start --port 6969 | Out-String

# Zero-PII backups via file or stdin (bypasses Windows 32 KiB CLI limit):
DS5SenseLink.exe ctl backup export --file ds5_backup.json | Out-String
DS5SenseLink.exe ctl backup import --file ds5_backup.json --mode merge | Out-String

# Read-only System Doctor, HID probe, offline licenses & login autostart:
DS5SenseLink.exe doctor --json | Out-String
DS5SenseLink.exe probe-hid | Out-String
DS5SenseLink.exe --licenses | Out-String
DS5SenseLink.exe autostart on --overlay --port 8765 | Out-String
```

## Documentation
- [SECURITY.md](SECURITY.md) — Native Rust crate-level threat model & hardware safety invariants
- [../../docs/ARCHITECTURE_AND_ROADMAP.md](../../docs/ARCHITECTURE_AND_ROADMAP.md) — 11-crate architecture & roadmap
- [../../docs/TECHNICAL_AND_TESTING.md](../../docs/TECHNICAL_AND_TESTING.md) — Verification matrix (`305` Rust tests + `2,217` Python parity oracle)
- [../../docs/PROTOCOL_AND_DRIVERS.md](../../docs/PROTOCOL_AND_DRIVERS.md) — USB/BT HID & `DS5Dongle` protocol specification
- [../../HANDOFF.md](../../HANDOFF.md) — Current branch status & engineering handoff notes
