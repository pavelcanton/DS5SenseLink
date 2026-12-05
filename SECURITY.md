# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `v0.8.x` | :white_check_mark: Active |
| `<= v0.7.x` | :x: Upgrade to latest release |

---

## Core Security & Hardware Safety Guarantees

**DS5SenseLink** is designed to be **local-only, read-only toward hardware memory, and safe alongside anti-cheat systems**:

- **Zero kernel drivers:** Uses standard Windows user-mode HID, WASAPI, and Win32 APIs only.
- **Zero controller NVS/EEPROM or dongle flash writes:** Never writes to DualSense calibration memory or `DS5Dongle` flash (`0xF7`/`0xF8`/`0xF9` are strictly read-only; `0xF6`/`0xFA`/`0xFB` are never sent).
- **Trigger Opcode Firewall:** Dangerous factory/debug trigger opcodes (`0xFC`, `0xFD`, `0xFE`) and deprecated legacy opcodes are hard-blocked across every protocol, REST, DSX UDP, and profile path.
- **Anti-cheat safety:** Zero `WH_KEYBOARD_LL` keyboard hooks, zero `SendInput`, zero `OpenProcess` calls on game processes, and zero automatic execution of downloaded files in Mod Hub. Optional global hotkeys use native Win32 `RegisterHotKey` (`WM_HOTKEY`) and are **disabled by default**.
- **Loopback-only Web UI:** Binds strictly to `127.0.0.1` / `localhost` / `::1` with `Host`, `Origin`/`Sec-Fetch-Site`, `X-CSRF-Token`, strict `Content-Type`, and `Content-Security-Policy: default-src 'self'` (zero inline scripts/styles, zero `innerHTML`).
- **Zero-PII Diagnostics:** Doctor exports, support bundles, and runtime files automatically scrub local paths, usernames, MAC addresses, serial numbers, and tokens.

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues.

1. Use **[GitHub Private Vulnerability Reporting](https://github.com/pavelcanton/DS5SenseLink/security/advisories/new)** to submit a private security advisory.
2. Include a clear description, affected version, reproduction steps, and potential impact.
3. Please redact any personal paths, tokens, MAC addresses, or serial numbers before submitting.

Reports are reviewed as quickly as possible and credited in release notes upon request once a fix is published.
