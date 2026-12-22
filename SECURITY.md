# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `v0.8.x` | :white_check_mark: Active |
| `<= v0.7.x` | :x: Upgrade to latest release |

---

## Core Security & Hardware Safety Guarantees

**DS5SenseLink** is designed to be **local-first (zero background telemetry), read-only toward hardware memory, and safe alongside anti-cheat systems**:

- **Zero kernel drivers:** Uses standard Windows user-mode HID, WASAPI, and Win32 APIs only.
- **Zero controller NVS/EEPROM or dongle flash writes:** Never writes to DualSense calibration memory or `DS5Dongle` flash (`0xF7`/`0xF8`/`0xF9` are strictly read-only; `0xF6`/`0xFA`/`0xFB` are never sent).
- **Trigger Opcode Firewall:** Dangerous factory/debug trigger opcodes (`0xFC`, `0xFD`, `0xFE`) and deprecated legacy opcodes are hard-blocked across every protocol, REST, DSX UDP, and profile path.
- **Anti-cheat safety:** Zero `WH_KEYBOARD_LL` keyboard hooks, zero `SendInput`, zero `OpenProcess` calls on game processes, and zero automatic execution of downloaded files in Mod Hub. Optional global hotkeys use native Win32 `RegisterHotKey` (`WM_HOTKEY`) and are **disabled by default**.
- **Loopback-only Web UI:** Binds strictly to `127.0.0.1` / `localhost` / `::1` with `Host`, `Origin`/`Sec-Fetch-Site`, `X-CSRF-Token`, strict `Content-Type`, and `Content-Security-Policy: default-src 'self'` (zero inline scripts/styles, zero `innerHTML`).
- **Opt-in Outbound HTTPS Only (Zero Background Telemetry):** DS5SenseLink performs **zero background telemetry, analytics, or automatic update checks**. Outbound HTTPS requests are sent **only** when explicitly initiated by the user against strict host allowlists (TLS verified, no proxy env bleed, manual redirect validation):
  - **Catalog Sync** (UI button or `sync-catalogs` CLI): `raw.githubusercontent.com` (`pavelcanton/DS5SenseLink` bundled JSON catalogs).
  - **Mod Hub downloads & updates** (user-clicked download/install): GitHub Releases (`api.github.com`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`) and optional NexusMods Premium API (`api.nexusmods.com`, `*.nexus-cdn.com`) using an ephemeral user-supplied API key that is never persisted or logged.
  - **External browser links** (opened in the user's browser only when clicked): `DS5Dongle` web configurator (`https://ds5-0.8.awalol.eu.org`), upstream firmware/mod release pages, and read-only calibration/firmware guides (`dualshock-tools.github.io`, Sony PlayStation Accessories).
- **OBS Overlay Streamer Privacy (`/overlay?show_exe=1`):** The transparent OBS HUD (`/overlay`) displays only recognized curated game titles by default and suppresses raw foreground executable names (`foreground_exe`). Passing the optional query parameter `?show_exe=1` (or `?show_exe=true`) explicitly opts into showing the raw active `.exe` basename for uncataloged apps; streamers should leave this disabled on public broadcasts to avoid exposing non-game application names.
- **Zero-PII Diagnostics:** Doctor exports, support bundles, and runtime files automatically scrub local paths, usernames, MAC addresses, serial numbers, and tokens.

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues.

1. Use **[GitHub Private Vulnerability Reporting](https://github.com/pavelcanton/DS5SenseLink/security/advisories/new)** to submit a private security advisory.
2. Include a clear description, affected version, reproduction steps, and potential impact.
3. Please redact any personal paths, tokens, MAC addresses, or serial numbers before submitting.

Reports are reviewed as quickly as possible and credited in release notes upon request once a fix is published.
