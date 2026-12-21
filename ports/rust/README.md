# DS5SenseLink (Native Rust / `egui` v1.0.0)

Pure-native Windows DualSense & DualSense Edge Studio (`ports/rust/`) with zero kernel drivers, zero Python runtime, and zero embedded browser.

## Key Capabilities
- **1:1 PS5 Studio UI (Dark & Light, RU / EN):** Simple Mode + 9 Pro tabs, curved Bezier DualSense vector silhouette, 10-zone draggable force curve editor, VCM oscilloscope + 16-band FFT + 3-band VCM Equalizer + 28 Hz Subsonic HPF (`QW-FEAT-01`), Edge paddle & touchpad-zone release-gated trigger shift (`QW-FEAT-02`), and 2-second software-only Desk Stillness Gyro Tare (`QW-FEAT-03`).
- **Zero-Driver Hardware Safety:** Direct Win32 HID/WASAPI/cfgmgr32 user-space access. Zero ViGEmBus/HidHide/WinUSB/NVS/EEPROM/DS5Dongle flash writes. Trigger Opcode Firewall unconditionally blocks dangerous `0xFC–0xFE` and deprecated opcodes.
- **Local-First Operation & Opt-In Outbound HTTPS Disclosure (`LEGAL-004`):**
  - **Zero background telemetry or analytics.** By default, `DS5SenseLink.exe` opens **0 listening TCP sockets** (`ctl` uses a current-user SID-DACL Windows Named Pipe) and makes **0 outbound network requests**.
  - **User-initiated opt-in HTTPS requests only** (strictly allowlisted, DNS-pinned to globally routable public IPs, `Policy::none()` redirects, `.no_proxy()`, `rustls` TLS):
    - `https://raw.githubusercontent.com/...` — Catalog Sync when explicitly triggered by the user.
    - `https://api.github.com/...` and `https://github.com/...` — Mod Hub release downloads when explicitly requested by the user (SHA-256 verified).
    - `https://api.nexusmods.com/...` — Optional NexusMods download lookup only when the user supplies their own API key.
    - External DS5Dongle configurator link opens only on explicit user click (never auto-launched; `steam://` URIs are never auto-launched).
- **Opt-In OBS Studio Overlay (`LEGAL-004` Streamer Privacy Caveat):**
  - The local loopback HTTP/WebSocket `/overlay` server (`127.0.0.1`) is **OFF by default** (0 open TCP sockets at idle) and port `3240` is hard-blocked.
  - Passing `?show_exe=1` (or `ctl overlay-url --show-exe`) intentionally displays the active foreground game executable name on the OBS browser source overlay. Streamers who do not want running `.exe` names shown on stream should omit `show_exe=1` (default OFF).
- **Offline License Access (`LEGAL-001/002/003`):** Run `DS5SenseLink.exe --licenses` or open **Doctor -> Licenses** inside the app to read the bundled `NOTICE` and `THIRD_PARTY_LICENSES.txt` offline.
