# Contributing to DualSense Bridge

Thank you for helping improve **DualSense Bridge**! Hardware test reports (especially for `BDM-060` / `CFI-ZCT2W`, `DualSense Edge`, Bluetooth `0x32` TLV haptics, and `Raspberry Pi Pico 2 W` + `awalol/DS5Dongle v0.8.0`), new game profiles, telemetry improvements, and security/protocol fixes are all welcome.

---

## 1. Local Development Setup

DualSense Bridge targets **Windows 10 / 11** with **Python 3.11+** (CI runs on Python 3.13 + Node 24):

```powershell
git clone https://github.com/pavelcanton/dualsense-bridge.git
cd dualsense-bridge
py -m pip install -e ".[dev]"
```

Run the workbench locally in mock mode (no physical DualSense required):

```powershell
py run.py doctor
py run.py serve --mock
```

---

## 2. Required Verification Checks

Run all checks locally before opening a pull request — the same suite runs in [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```powershell
py -m pytest -q --cov-branch --cov-fail-under=95
py -m pytest -q --no-cov tests/test_fuzz_properties.py
py -m ruff check src tests run.py
py -m mypy --strict --explicit-package-bases src tests run.py
node --check src/dualsense_bridge/web/static/app.js
node --check src/dualsense_bridge/web/static/panels.js
```

All tests must pass with zero warnings/regressions, `ruff` must report zero findings, `mypy --strict` must pass cleanly, and static JS files must pass `node --check`.

---

## 3. MIT License Hygiene (Strict Requirement)

DualSense Bridge is licensed under the **[MIT License](LICENSE)**.

- **Never copy, translate, or paste source code** from GPL, AGPL, LGPL, MPL, or non-commercial (`CC BY-NC-SA`) repositories (for example: `OpenDS`, `DualSenseClient`, `DS4Windows`, `DS5_Bridge`, `PadForge`, `HandheldCompanion`, `SAxense`).
- Implement protocol behavior cleanly from public hardware/protocol specifications, original research, or MIT/BSD/Public-Domain references with proper attribution.
- Do not commit proprietary binaries, closed-source SDK headers/DLLs, or private game assets.

---

## 4. Safety & Security Invariants

Pull requests must preserve these core safety guarantees:

### Trigger Opcode Firewall (`0xFC–0xFE`)
- Dangerous factory/debug trigger opcodes **`0xFC`, `0xFD`, `0xFE`** (which can lock up or require a physical pinhole reset of the DualSense trigger MCU) and deprecated legacy opcodes (`0x01`, `0x02`, `0x06`, `0x11`, `0x12`) **must remain strictly blocked** across every input path (protocol builders, REST API, DSX UDP `6969`, profiles, and Trigger Lab recorder).
- Preserve the rumble/audio-haptics compatibility guard (`valid_flag0 |= 0x01 | 0x02` and `valid_flag2 |= 0x04`) so classic rumble never silently disables VCM audio haptics.

### Mod Hub Safety Rules (No Auto-Exec)
- Every remote entry in `src/dualsense_bridge/data/mods_catalog.json` must use the strict **HTTPS allowlist** (official GitHub Releases or official NexusMods API — no scraping, no arbitrary third-party mirrors).
- **No auto-exec:** downloaded installers, binaries, scripts, archives, or firmware (`.exe`, `.msi`, `.bat`, `.cmd`, `.ps1`, `.lnk`, `.rar`, `.uf2`, etc.) must only be staged under `downloads/mods/` and **never executed automatically**.
- Keep SHA-256 verification, Zip-Slip / POSIX symlink / NTFS case-collision / Windows reserved-name / zip-bomb defenses, protected system/service path blocks (e.g., `C:\Windows`, `RuDesktop`, Startup, `.ssh`, Bridge source directory), and automatic backup + 1-click rollback intact.
- Keep NexusMods integration compliant: official page links + local `.zip` upload, or an optional session-only Premium API key that is **never written to disk, manifests, or logs** and **never echoed in error responses**.

### Local Host, Driver & Web Security
- `doctor` checks must stay **strictly read-only** — never stop or modify Windows services/drivers, never open active TCP connections to port `3240` (use passive `GetExtendedTcpTable`), and always recommend USB/IP port `3241+` so existing services like `RuDesktop` (`usbipd.exe`) stay untouched.
- Keep the Web UI and DSX UDP server bound strictly to loopback (`127.0.0.1`), with `X-CSRF-Token`, `Origin`/`Sec-Fetch-Site`, `Host` validation, strict `Content-Type`, and `CSP default-src 'self'`.
- Keep the layered DAG architecture (`docs/ARCHITECTURE_AND_ROADMAP.md`) free of circular imports.

---

## 5. Pull Request Checklist

Before submitting your PR, please verify:

- [ ] Tests added/updated for any new behavior, parser, game/mod catalog entry, or bug fix.
- [ ] `py -m pytest -q --cov-branch --cov-fail-under=95`, `py -m pytest -q --no-cov tests/test_fuzz_properties.py`, `py -m ruff check src tests run.py`, `py -m mypy --strict --explicit-package-bases src tests run.py`, and `node --check` on `app.js` / `panels.js` all pass locally.
- [ ] Zero GPL/AGPL/non-commercial code copied (MIT license hygiene verified).
- [ ] Trigger Opcode Firewall (`0xFC–0xFE`) and Mod Hub no-auto-exec / path-safety guards remain intact.
- [ ] No personal usernames, local machine paths, API keys, or secrets included in diffs or test fixtures.
- [ ] Documentation (`README.md` / `docs/*.md`) updated if user-facing behavior or catalog counts changed.
