# DS5SenseLink (Native Rust / `egui` v1.0.0)

Pure-native Windows DualSense & DualSense Edge Studio (`ports/rust/`) with zero kernel drivers, zero Python runtime, and zero embedded browser.

## Key Capabilities
- **1:1 PS5 Studio UI (Dark & Light, RU / EN):** Simple Mode + 9 Pro tabs, curved Bezier DualSense vector silhouette, 10-zone draggable force curve editor, VCM oscilloscope + 16-band FFT + 3-band VCM Equalizer + 28 Hz Subsonic HPF (`QW-FEAT-01`), Edge paddle & touchpad-zone release-gated trigger shift (`QW-FEAT-02`), and 2-second software-only Desk Stillness Gyro Tare (`QW-FEAT-03`).
- **Zero-Driver Hardware Safety:** Direct Win32 HID/WASAPI/cfgmgr32 user-space access. Zero ViGEmBus/HidHide/WinUSB/NVS/EEPROM/DS5Dongle flash writes. Trigger Opcode Firewall unconditionally blocks dangerous `0xFC–0xFE` and deprecated opcodes.
- **Local-First Operation & Opt-In Outbound HTTPS Disclosure (`LEGAL-004`):**
  - **Zero background telemetry or analytics.** By default, `DS5SenseLink.exe` opens **0 listening TCP sockets** (`ctl` uses a current-user SID-DACL Windows Named Pipe) and makes **0 outbound network requests**.
  - **User-initiated opt-in HTTPS requests only** (strictly allowlisted, DNS-pinned to globally routable public IPs, `Policy::none()` redirects, `.no_proxy()`, `rustls` TLS — allowlisted GitHub hosts: `github.com`, `api.github.com`, `raw.githubusercontent.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `codeload.github.com`):
    - `https://raw.githubusercontent.com/...` — Catalog Sync when explicitly triggered by the user (`sync-catalogs`).
    - `https://api.github.com/...`, `https://github.com/...`, `https://objects.githubusercontent.com/...`, `https://release-assets.githubusercontent.com/...`, `https://codeload.github.com/...` — Pinned SHA-256 Mod Hub release downloads when explicitly requested by the user.
    - NexusMods mods are **never** downloaded automatically (`nexus:<game>/<id>` URL validator only; users download archives manually in their own browser and install verified local `.zip` files via Mod Hub).
    - DS5Dongle is strictly read-only (`0xF7`/`0xF8`/`0xF9` probe only; `0xF6`/`0xFA`/`0xFB` flash writes blocked) and `steam://` URIs are never auto-launched.
- **Opt-In OBS Studio Overlay (`LEGAL-004` Streamer Privacy Caveat):**
  - The local loopback HTTP/WebSocket `/overlay` server (`127.0.0.1`) is **OFF by default** (0 open TCP sockets at idle) and port `3240` is hard-blocked.
  - Passing `?show_exe=1` (or `ctl overlay-url --show-exe`) intentionally displays the active foreground game executable name on the OBS browser source overlay. Streamers who do not want running `.exe` names shown on stream should omit `show_exe=1` (default OFF).
- **Offline License Access (`LEGAL-001/002/003`):** Run `DS5SenseLink.exe --licenses`, click **Licenses** in the top bar, or open **PC Doctor & Health -> Licenses** inside the app to read the bundled `LICENSE`, `NOTICE`, and `THIRD_PARTY_LICENSES.txt` offline. Default `epaint_default_fonts` is built with `monochrome_emoji_fonts` disabled (Ubuntu/Hack + `egui-icons` MIT + Windows Segoe UI Cyrillic).

## Build, Test & Run
```powershell
# Run workspace checks & tests from ports\rust (adjust CARGO_BUILD_JOBS / -j for your CPU):
Set-Location ports\rust
cargo clippy --workspace --all-targets -- -D warnings
deslop-please
cargo test --workspace

# Portable Zero-PII release build (outputs target\release\DS5SenseLink.exe inside ports\rust):
powershell -ExecutionPolicy Bypass -File .\build_release.ps1

# Launch native UI (real DualSense or --mock without hardware):
.\target\release\DS5SenseLink.exe
.\target\release\DS5SenseLink.exe --mock
```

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
DS5SenseLink.exe ctl --json --soft-fail status
DS5SenseLink.exe ctl --json --soft-fail easy preset fps
DS5SenseLink.exe ctl --json --soft-fail trigger apply --preset heavy_rifle --side right
DS5SenseLink.exe ctl --json --soft-fail trigger disarm
DS5SenseLink.exe ctl --json --soft-fail toggle-pause
DS5SenseLink.exe ctl --json --soft-fail haptics toggle

# Playnite pre-launch / post-exit scripts (Wait-ready + profile switch + restore):
DS5SenseLink.exe ctl --timeout-ms 3000 --soft-fail profile select fps_shooter
DS5SenseLink.exe ctl --timeout-ms 3000 --soft-fail profile select default

# Opt-in OBS overlay / DSU / DSX (unified --port; port 3240 always blocked):
DS5SenseLink.exe ctl overlay on --port 8765
DS5SenseLink.exe ctl overlay-url --theme dark --layout bar --lang en
DS5SenseLink.exe ctl dsu start --port 26760
DS5SenseLink.exe ctl dsx start --port 6969

# Zero-PII backups via file or stdin (bypasses Windows 32 KiB CLI limit):
DS5SenseLink.exe ctl backup export --file ds5_backup.json
DS5SenseLink.exe ctl backup import --file ds5_backup.json --mode merge

# Read-only System Doctor & login autostart:
DS5SenseLink.exe doctor --json
DS5SenseLink.exe autostart on --overlay --port 8765
```
See `../../HANDOFF.md` for current development status, branch overview, and next steps.
