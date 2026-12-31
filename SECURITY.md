# Security Policy

## Supported Versions

| Version | Edition | Supported |
| --- | --- | --- |
| `v1.0.x` | Native Rust Studio (`ports/rust/`) | :white_check_mark: Active (Primary) |
| `v0.8.4` | Legacy Python Reference (`src/`) | :white_check_mark: Parity Reference / Critical Fixes |
| `<= v0.8.3` | Legacy Python | :x: Upgrade to latest release |

For the full crate-level Native Rust threat model and static verification rules, see [`ports/rust/SECURITY.md`](ports/rust/SECURITY.md).

---

## Core Security & Hardware Safety Guarantees

**DS5SenseLink** is designed to be **local-first, read-only toward hardware flash memory, and safe alongside kernel anti-cheat systems**:

- **Zero kernel drivers & anti-cheat hygiene:** Uses standard Windows user-mode HID, WASAPI, `cfgmgr32`, and Win32 APIs only — zero ViGEmBus, HidHide, or WinUSB kernel drivers. First-party code makes zero `OpenProcess`, zero `SendInput`, zero `SetWindowsHookExA/W` (`WH_KEYBOARD_LL`), zero `GetWindowTextW`, and zero `BluetoothRemoveDevice` calls, and never auto-executes downloaded files in Mod Hub. Optional global hotkeys use native Win32 `RegisterHotKey` (`WM_HOTKEY`) and are **disabled by default**.
- **Zero controller NVS/EEPROM or `DS5Dongle` flash writes:** Never writes to DualSense calibration memory or `DS5Dongle` flash (`HidD_SetFeature` / `IOCTL_HID_SET_FEATURE` forbidden):
  - Read-only `DS5Dongle` feature reports only: **`0xF7`**, **`0xF8`**, and **`0xF9`** (gated by zero-transfer `HidP_GetValueCaps`).
  - Flash/config reports **`0xF0`, `0xF1`, `0xF2`, `0xF3`, `0xF4`, `0xF5`, `0xF6`, `0xFA`, `0xFB`** are unconditionally blocked.
  - Desk Stillness Gyro Tare (`v1.0.0`) is strictly software-only.
- **Trigger Opcode Firewall & gear safety:** Dangerous factory/debug trigger opcodes **`0xFC`, `0xFD`, `0xFE`** and deprecated legacy opcodes (`0x01`, `0x02`, `0x06`, `0x11`, `0x12`) are hard-blocked across every protocol, IPC/CLI, REST, DSX UDP, recipe (`DSB1:`/`DSB2:`), and profile path. Gear-safe deferral protects L2/R2 actuators whenever trigger depression `>= 16`.
- **Zero open TCP ports by default (`v1.0.0`) & SID-DACL Named Pipe IPC:** Native Rust `DS5SenseLink.exe` opens **0 listening TCP sockets at idle**; CLI remote control (`ctl`) uses a current-user SID protected-DACL Windows Named Pipe (`PIPE_REJECT_REMOTE_CLIENTS`). Opt-in loopback servers (`127.0.0.1` only) — OBS `/overlay` (strict `CSP default-src 'self'; script-src 'self'; style-src 'self'`, `Host`/`Origin` validation, `?show_exe=1` disabled by default), DSX UDP (`:6969`), DSU (`:26760`), and racing telemetry — are OFF by default, and **port `3240` is hard-blocked** everywhere to isolate local USB/IP services (such as `RuDesktop` `usbipd.exe`). *(Legacy Python `v0.8.4` Web UI also binds strictly to `127.0.0.1` with `X-CSRF-Token`, `Host`/`Origin`/`Sec-Fetch-Site`, and strict CSP.)*
- **PE binary & DLL search-order hardening (`v1.0.0`):** Compiled on MSVC with `/GUARD:CF`, `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`), `/HIGHENTROPYVA`, `/DYNAMICBASE`, and `/NXCOMPAT`, complemented at runtime by `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` and Zero-PII `--remap-path-prefix` release builds.
- **Opt-in outbound HTTPS & archive safety:** Zero background telemetry. User-initiated Catalog Sync and Mod Hub downloads use `rustls` TLS (zero OpenSSL), strict GitHub HTTPS allowlists, custom DNS global-IP pinning (SSRF defense), `redirect::Policy::none()`, `.no_proxy()`, `22/25` SHA-256 pinned checksums (NexusMods manual-only), custom Zip-Slip/zip-bomb/reserved-name guards (`ds5_safety::zip_guard`), fail-closed symlink/NTFS junction refusal, and sensitive dot-directory blocks (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.config`, `.gemini`, `.cargo`).
- **Zero-PII diagnostics:** Doctor exports, support bundles, backups, wiretap logs, and runtime error messages automatically scrub local paths, usernames, emails, MAC addresses, serial numbers, HWIDs, tokens, and non-loopback IPs (`ds5_safety::pii::scrub_pii` in Rust; `doctor/_scrub` in Python).

---

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues.

1. Use **[GitHub Private Vulnerability Reporting](https://github.com/pavelcanton/DS5SenseLink/security/advisories/new)** to submit a private security advisory.
2. Include a clear description, affected version (`v1.0.x` Rust or `v0.8.4` Python), reproduction steps, and potential impact.
3. Please redact any personal paths, tokens, MAC addresses, or serial numbers before submitting.

Reports are reviewed as quickly as possible and credited in release notes upon request once a fix is published.
