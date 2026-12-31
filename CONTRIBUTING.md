# Contributing to DS5SenseLink

Thank you for helping improve **DS5SenseLink**! Hardware test reports (especially for `BDM-060R/M/X` / `CFI-ZCT2W`, `DualSense Edge`, Bluetooth `0x32` TLV haptics, and `Raspberry Pi Pico 2 W` + `awalol/DS5Dongle v0.8.0`), new game profiles, telemetry improvements, UI polish, and security/protocol fixes are all welcome.

DS5SenseLink maintains two codebases in this repository:
1. **Primary Application (`v1.0.0`, Native Rust):** [`ports/rust/`](ports/rust/README.md) — 11-crate pure-native Windows Studio (`egui 0.38.1`, `13.20 MiB` Zero-PII binary, `257` workspace tests).
2. **Legacy Parity Oracle (`v0.8.3` snapshot, Python):** `src/` and `tests/` (`2,217` tests, `96.23%` branch+statement coverage; final Python release `v0.8.4` with `2,393` tests is on `main`) — preserved intact on this branch as a behavioral and protocol reference alongside the 388-case differential oracle.

---

## 1. Local Development Setup

### A. Native Rust v1.0.0 (`ports/rust/` — Primary)

Requires **Windows 10 / 11**, the **Rust 2024 edition** toolchain (`x86_64-pc-windows-msvc`), and optionally `cargo-deny`, `deslop-please`, `semgrep`, and **Node.js 24** (used by the V8/Node OBS overlay DOM regression suite):

```powershell
git clone https://github.com/pavelcanton/DS5SenseLink.git
Set-Location DS5SenseLink\ports\rust
cargo test --workspace --locked
```

Run the native Studio in mock mode (no physical DualSense required):

```powershell
cargo run --locked -p ds5-app -- --mock
```

Build the portable Zero-PII release binary (`target\release\DS5SenseLink.exe`, `13.20 MiB`):

```powershell
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
```

### B. Legacy Python Parity Oracle (`v0.8.3` snapshot in `src/` & `tests/`; `v0.8.4` on `main`)

Requires **Python 3.11+** (CI runs on **Python 3.13 + Node 24**):

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps -e .
python -m pip install -e ".[dev]"
```

Run the Python parity reference locally in mock mode:

```powershell
py run.py doctor
py run.py serve --mock
```

---

## 2. Required Verification Checks

### A. Native Rust Verification (`ports/rust/`)

Run all checks from `ports\rust` before opening a pull request that touches Rust crates, assets, or docs contracts:

```powershell
Set-Location ports\rust
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --offline check
deslop-please
semgrep scan --metrics=off --error --config .semgrep/dualsense_invariants.yml .
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
```

Key Rust engineering rules enforced by workspace config and tests:
- `#![forbid(unsafe_code)]` on all pure crates (`ds5-protocol`, `ds5-safety` pure modules, `ds5-mods`, `ds5-core`, `ds5-doctor`, `ds5-overlay`, `ds5-gui`, `ds5-app/src/main.rs`); isolated Win32 FFI adapters require `// SAFETY:` comments and a signed waiver.
- Workspace Clippy denies `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, and `unsafe_op_in_unsafe_fn`.
- Bounded `tokio::sync::mpsc::channel(N)` channels only; zero compile/runtime cycles (`deslop-please`).
- Contract TDD suite (`crates/ds5-protocol/tests/cc7_l0_contracts_tdd.rs`) verifies `LEGAL-001/002/003`, `ARCH-003` (including `ports/rust/README.md` paths and `deny.toml` feature bans), `SEC-023` (`build_release.ps1` remap order), `HW-011` (`ports/rust/SECURITY.md` DS5Dongle report IDs), `BUG-032` (`22/25` SHA-256 mod catalog pins), and `PERF-007`.

### B. Legacy Python Parity Verification (Repo Root)

When modifying shared catalogs, protocol parity, or `src/` / `tests/`, run the full CI suite ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```powershell
py -m pytest -q --cov-branch --cov-fail-under=95
py -m pytest -q --no-cov tests/test_fuzz_properties.py
py -m ruff check src tests run.py scripts dualsense_bridge.spec
py -m mypy --strict --explicit-package-bases src tests run.py scripts
Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
```

All tests must pass with zero warnings/regressions, `ruff` must report zero findings, `mypy --strict` must pass cleanly, and static JS files must pass `node --check`.

---

## 3. MIT License Hygiene (Strict Requirement)

DS5SenseLink is licensed under the **[MIT License](LICENSE)**.

- **Never copy, translate, or paste source code** from GPL, AGPL, LGPL, MPL, or non-commercial (`CC BY-NC-SA`) repositories (for example: `OpenDS`, `DualSenseClient`, `DS4Windows`, `DS5_Bridge`, `PadForge`, `HandheldCompanion`, `SAxense`).
- Implement protocol behavior cleanly from public hardware/protocol specifications, original research, or MIT/BSD/Public-Domain references with proper attribution.
- Do not commit proprietary binaries, closed-source SDK headers/DLLs, or private game assets.
- When updating Rust dependencies, keep `ports/rust/NOTICE` and `ports/rust/THIRD_PARTY_LICENSES.txt` synchronized and passing `cargo deny --offline check` and `tdd_legal_001/002/003`.

---

## 4. Safety & Security Invariants

Pull requests must preserve these core safety guarantees across both Rust and Python:

### Trigger Opcode Firewall (`0xFC–0xFE`) & Gear Safety
- Dangerous factory/debug trigger opcodes **`0xFC`, `0xFD`, `0xFE`** (which can lock up or require a physical pinhole reset of the DualSense trigger MCU) and deprecated legacy opcodes (`0x01`, `0x02`, `0x06`, `0x11`, `0x12`) **must remain strictly blocked** across every input path (protocol builders, Named Pipe IPC / CLI, REST API, DSX UDP `6969`, profiles, recipes `DSB1:`/`DSB2:`, and Trigger Lab recorder).
- Preserve the rumble/audio-haptics compatibility guard (`valid_flag0 |= 0x01 | 0x02` and `valid_flag2 |= 0x04`) and gear-safe trigger deferral (`>= 16`) so classic rumble never silently disables VCM audio haptics and actuators are never switched under load.

### Zero-Flash, Read-Only `DS5Dongle` & Anti-Cheat Hygiene
- Never invoke `HidD_SetFeature`, `IOCTL_HID_SET_FEATURE`, or write to DualSense NVS/EEPROM or `DS5Dongle` flash. Only read-only `DS5Dongle` feature probes **`0xF7`**, **`0xF8`**, and **`0xF9`** (gated by zero-transfer `HidP_GetValueCaps`) are permitted; flash/config reports **`0xF0`, `0xF1`, `0xF2`, `0xF3`, `0xF4`, `0xF5`, `0xF6`, `0xFA`, `0xFB`** must remain unconditionally blocked.
- First-party runtime code must never call `OpenProcess`, `SendInput`, `SetWindowsHookExA/W`, `GetWindowTextW`, or `BluetoothRemoveDevice`.

### Mod Hub Safety Rules (No Auto-Exec & Pinning)
- Every remote entry in `ports/rust/assets/data/mods_catalog.json` (and Python `src/dualsense_bridge/data/mods_catalog.json`) must use the strict **HTTPS allowlist** (official GitHub Releases hosts only for auto-download; no floating `latest` version strings or `/releases/latest` URLs; `rustls` TLS with DNS global-IP pinning, `redirect::Policy::none()`, and `.no_proxy()`).
- **No auto-exec:** downloaded installers, binaries, scripts, archives, or firmware (`.exe`, `.msi`, `.bat`, `.cmd`, `.ps1`, `.lnk`, `.rar`, `.uf2`, etc.) must only be staged and **never executed automatically**.
- Keep SHA-256 verification (`22/25` pinned entries), `requires_manual_exec: true` (and `release_api_url: null` for NexusMods entries), custom Zip-Slip / POSIX symlink / NTFS junction (`IO_REPARSE_TAG_NAME_SURROGATE`) / Windows reserved-name / zip-bomb defenses (`ds5_safety::zip_guard`, `zip >= 9.10.0` without `legacy-zip` and without `ZipArchive::extract()`), protected system and dot-directory blocks (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.config`, `.gemini`, `.cargo`, `C:\Windows`, `RuDesktop`, Startup), and atomic transactional backup + 1-click rollback intact.

### Local Host, Binary & Network Security
- `doctor` checks must stay **strictly read-only** — never stop or modify Windows services/drivers, never open active TCP connections to port `3240` (use passive `GetExtendedTcpTable`), and keep **port `3240` hard-blocked** everywhere so existing USB/IP services (`RuDesktop` `usbipd.exe`) stay untouched.
- Native Rust `DS5SenseLink.exe` must keep **0 listening TCP sockets at idle** (SID-DACL Named Pipe IPC with `PIPE_REJECT_REMOTE_CLIENTS`). Opt-in OBS `/overlay`, DSX UDP (`:6969`), DSU (`:26760`), and racing telemetry must bind strictly to loopback (`127.0.0.1`) with strict `CSP default-src 'self'; script-src 'self'; style-src 'self'`, `Host`/`Origin` validation, and `?show_exe=1` disabled by default.
- Preserve MSVC PE hardening (`/GUARD:CF`, `/DEPENDENTLOADFLAG:0x800`, `/HIGHENTROPYVA`, `/DYNAMICBASE`, `/NXCOMPAT`), runtime `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, and Zero-PII `--remap-path-prefix` builds.
- Keep both the Rust 11-crate workspace and legacy Python layered DAG architecture ([`docs/ARCHITECTURE_AND_ROADMAP.md`](docs/ARCHITECTURE_AND_ROADMAP.md)) free of circular dependencies.

---

## 5. Pull Request Checklist

Before submitting your PR, please verify:

- [ ] Tests added/updated for any new behavior, protocol parser, catalog entry, UI widget, or bug fix.
- [ ] **Rust (`ports/rust/`):** `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo deny --offline check`, `deslop-please`, and Semgrep (`ports/rust/.semgrep/dualsense_invariants.yml`) pass cleanly.
- [ ] **Python parity (`src/`/`tests/`, when touched):** `py -m pytest -q --cov-branch --cov-fail-under=95`, `ruff`, `mypy --strict`, and `node --check` on all `web/static/*.js` modules pass locally.
- [ ] Zero GPL/AGPL/non-commercial code copied (MIT license hygiene + `THIRD_PARTY_LICENSES.txt` / `NOTICE` verified).
- [ ] Trigger Opcode Firewall (`0xFC–0xFE`), `DS5Dongle` read-only (`0xF7`/`0xF8`/`0xF9` vs blocked `0xF0–0xF6`, `0xFA`, `0xFB`), port `3240` isolation, and Mod Hub no-auto-exec / path-safety guards remain intact.
- [ ] Zero personal usernames, local machine paths, API keys, or secrets in diffs, build outputs, or test fixtures.
- [ ] Documentation (`ports/rust/README.md`, `ports/rust/SECURITY.md`, `SECURITY.md`, `docs/*.md`) updated without breaking `cc7_l0_contracts_tdd.rs` assertions (`ARCH-003`, `HW-011`).
