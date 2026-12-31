# Технический справочник, тесты и безопасность DS5SenseLink (`v1.0.0`)

Этот документ содержит инженерные подробности, полный справочник CLI, матрицу тестирования для **Native Rust `v1.0.0`** (`ports/rust/`) и эталонного **Python-снимка `v0.8.3`** в `src/` *(финальный Python-релиз **`v0.8.4`** находится на ветке `main`)*, а также описание архитектуры безопасности, вынесенные из главного [README.md](../README.md) и [ports/rust/README.md](../ports/rust/README.md).

---

## 1. Инженерные подсистемы (`v1.0.0` Native Rust + `v0.8.3` Parity Oracle / `v0.8.4` на `main`)

### Протокол HID и железо
- **USB и Bluetooth:** байтовая реализация отчётов USB `0x01` (**64 B** input) / `0x02` (**48 B** output) и Bluetooth `0x31`/`0x32`/`0x36`/`0x39` (`78 B` / `142 B` / `398 B` / `547 B`) с sized TLV (`0x10..0x16`), IEEE 802.3 CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`) и сохранением флагов аудио-хаптики (`valid_flag0 = 0x01|0x02`, `valid_flag2 = 0x04`).
- **Ревизии плат и DualSense Edge (`PROTO-003`):** декодирование ревизии (`BDM-010..BDM-060R/M/X`, `CFI-ZCT2W`, `DualSense Edge PID 0x0DF2`), полной 5-LED маски (`BDM-010` / Edge) и зеркальной раскладки Player LED (**`BDM-020..BDM-060R/M/X`**), а также советов по прошивке (`< 0x0224`) строго из read-only Feature `0x20`.
- **Read-only телеметрия `DS5Dongle` (`awalol/DS5Dongle v0.8.0`, `HW-011`):** чтение конфигурации (`0xF7`), версии (`0xF8`) и статуса RSSI/аудио (`0xF9`) с предварительной zero-transfer проверкой через `HidP_GetValueCaps` (**0 записей во flash** — отчёты `0xF0`, `0xF1`, `0xF2`, `0xF3`, `0xF4`, `0xF5`, `0xF6`, `0xFA`, `0xFB` жёстко заблокированы; закреплённый SHA-256 `ds5-bridge-v0.8.0.uf2`).
- **6-уровневый арбитраж триггеров и HID burst drain:** `MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT`, слив входящих HID-пакетов до **`<= 64` пакетов за тик** (`MAX_HID_DRAIN_PER_TICK = 64`), декодирование статус-байтов моторов триггеров и защита шестерён при полунажатом курке (`>= 16` → отложенное применение).
- **Проверено на реальном железе:** Sony DualSense `CFI-ZCT2W` (**`BDM-060M`**, `hw_rev_code = 0x11` / `17`, заводская калибровка `IMU 0x05`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`) — проверены 4-канальная USB Audio-to-Haptics (MMCSS High), 4-слотовый DSU UDP `:26760`, защита `r2_deferred`, реактивный `ADS L2→R2`, Edge/тачпад shift (`QW-FEAT-02`), программная 2-секундная тара гироскопа (`QW-FEAT-03`), учёт 800 Гц BT ACL-квантования в Health Lab и Hardware Deck (Core Audio).

### Аудио-хаптика, DSP и сенсоры Windows 11
- **Win11 Per-Process WASAPI Loopback (`ds5-audio` / `audio/process_loopback.py`):** изоляция звука конкретной игры (`ActivateAudioInterfaceAsync`, Windows 11 `Build >= 20348`), режимы `include_tree` / `exclude_tree`, кэширование `E_ACCESSDENIED` (PPL/античиты) с автоматическим откатом на System Loopback и возвратом при выходе из игры.
- **Поиск активного звука без `OpenProcess` (`ds5-audio/src/session_probe.rs`):** чистый COM (`IAudioSessionManager2` + `IAudioMeterInformation`), безопасный для EAC, Riot Vanguard и BattlEye.
- **DSP, 3-полосный VCM EQ и 3.5 мм наушники (`QW-FEAT-01`):** однопроходный планарный M/S Center-Duck + Transient Shaper (48 кГц), 3-полосный VCM Equalizer + 28 Гц Subsonic HPF + 16-полосный FFT (`rustfft`), автоматическая маршрутизация гарнитуры 3.5 мм на USB 4-ch ch1–2, обход Win11 EcoQoS + MMCSS `AVRT_PRIORITY_HIGH`, событийный `EVENTCALLBACK`.
- **Audio-to-Triggers (A2T) и Micro-Detents:** opt-in отдача только на официальных опкодах (`0x21`/`0x25`/`0x26`) с `release_safe_gate=True`, опцией `require_ads_l2`, лимитом BT `<= 10 Гц` и тактильными VCM-щелчками по ходу курка.

### Нативная студия `v1.0.0`, IPC и автоматика
- **Native Rust `egui 0.38.1` Studio (`ds5-gui`, 15 файлов, `13.20 MiB` `.exe`):** 60 FPS event-driven repaint watcher (`wgpu` DX12 → `glow` OpenGL → WARP software fallback), без браузера Edge/Chrome `--app=` и без Python runtime; Simple Mode + 9 Pro вкладок, мгновенный переключатель **RU / EN** и Dark/Light WCAG 2.2 AA/AAA, векторный силуэт DualSense на кривых Безье, 10-зонный редактор кривой силы, живые осциллографы VCM/FFT, горячие клавиши UI (`Shift+Esc`, `Alt+1..9`), опциональные Win32 `RegisterHotKey` (`WM_HOTKEY`, выключены по умолчанию).
- **Zero-Socket Idle + SID-DACL Named Pipe IPC:** по умолчанию открыто **0 прослушивающих TCP-портов**; CLI-пульт `ctl` работает через защищённый Windows Named Pipe с DACL текущего SID (`PIPE_REJECT_REMOTE_CLIENTS`). Опциональный OBS `/overlay` (`ds5-overlay`, `axum 0.8.9`, `127.0.0.1`, строгий CSP `default-src 'self'`, порт `3240` заблокирован, `?show_exe=1` выключен по умолчанию) включается только по запросу.
- **Событийные наблюдатели, Multi-Pad, DSU и телеметрия:** hot-plug через `cfgmgr32.dll!CM_Register_Notification`, сон/пробуждение и блокировка через `PowerRegisterSuspendResumeNotification` + `WTSRegisterSessionNotification`, мониторинг аудио через `IMMNotificationClient`; до 4 геймпадов (P1–P4), 4-слотовый loopback DSU (`127.0.0.1:26760`, 7 эмуляторов), однопортовые приёмники телеметрии (Forza `:5300`, F1 `:20777`, Codemasters `:20778`, BeamNG `:4444`, Assetto Corsa SHM, ETS2/ATS SCS SHM), DSX Legacy UDP `:6969` и Read-Only Wiretap.
- **System Doctor, Игры (`87`) и Mod Hub (`25`):** read-only диагностика с Zero-PII JSON/Markdown экспортом и `support_bundle.zip`; 9 read-only лаунчеров + `custom_scan_dirs` (до 64 локальных папок, с автоматической миграцией устаревшего `catalogs/user_scan_dirs.json`); **`22/25` SHA-256 закреплённых модов** + 3 ручных записи NexusMods (`requires_manual_exec: true`, `release_api_url: null`) с атомарным установщиком и откатом в 1 клик.
- **Режим «С дивана» (Couch Mode):** принудительно выключен по умолчанию, без `SendInput`, блокируется при `yield_active` и потере фокуса окна.

---

## 2. Полный справочник CLI и сборка из исходников

### 2.1 Основной бинарник Native Rust `v1.0.0` (`DS5SenseLink.exe`)

> **Примечание для PowerShell (`windows_subsystem = "windows"`):** релизный `DS5SenseLink.exe` собран с GUI-подсистемой Windows (чтобы при двойном клике не мелькало чёрное окно консоли). При вызове CLI-подкоманд (`--version`, `doctor`, `probe-hid`, `ctl`, `--licenses`) из PowerShell добавляйте `| Out-String` (или `| ConvertFrom-Json`), чтобы PowerShell дождался вывода в `stdout`.

```powershell
# Диагностика ПК, поиск HID/DS5Dongle и просмотр лицензий офлайн
.\DS5SenseLink.exe doctor --json | Out-String
.\DS5SenseLink.exe doctor --markdown | Out-String
.\DS5SenseLink.exe doctor --bundle | Out-String
.\DS5SenseLink.exe probe-hid | Out-String
.\DS5SenseLink.exe --licenses | Out-String

# Тест генерации пакета адаптивного курка (USB 48B 0x02 или BT 78B 0x31)
.\DS5SenseLink.exe trigger-test --preset heavy_rifle --side right --mock | Out-String

# Запуск нативной Studio UI или фонового демона
.\DS5SenseLink.exe                                 # Studio UI (реальное железо)
.\DS5SenseLink.exe --mock                          # Studio UI в mock-режиме
.\DS5SenseLink.exe serve --tray --minimized        # тихий запуск в системный трей
.\DS5SenseLink.exe serve --headless --mock         # фоновый демон + Named Pipe IPC

# Обновление каталогов с GitHub и автозапуск Windows (HKCU\...\Run)
.\DS5SenseLink.exe sync-catalogs | Out-String
.\DS5SenseLink.exe autostart on --overlay --port 8765 | Out-String
.\DS5SenseLink.exe autostart status | Out-String

# Headless CLI-пульт по SID-DACL Named Pipe (Stream Deck / Playnite / скрипты)
# Коды возврата: 0=OK (или --soft-fail), 1=runtime/doctor fail, 2=args/port 3240, 3=daemon unreachable
.\DS5SenseLink.exe ctl --json --soft-fail status | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail battery | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail profile list | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail profile select fps_shooter | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail easy preset fps | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail easy cycle | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail trigger apply --preset heavy_rifle --side right | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail trigger disarm | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail haptics toggle | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail toggle-pause | Out-String
.\DS5SenseLink.exe ctl --timeout-ms 3000 --soft-fail wait-ready --timeout-s 5 | Out-String
.\DS5SenseLink.exe ctl overlay on --port 8765 | Out-String
.\DS5SenseLink.exe ctl overlay-url --layout strip --theme glass --lang ru | Out-String
.\DS5SenseLink.exe ctl dsu start --port 26760 | Out-String
.\DS5SenseLink.exe ctl dsx start --port 6969 | Out-String
.\DS5SenseLink.exe ctl backup export --file ds5_backup.json | Out-String
.\DS5SenseLink.exe ctl backup import --file ds5_backup.json --mode merge | Out-String
```

**Переменные окружения:** `DUALSENSE_MOCK=1`, `DUALSENSE_DATA_DIR` (по умолчанию `%LOCALAPPDATA%\DualSenseBridge`), `CARGO_BUILD_JOBS` (по умолчанию `3` в `build_release.ps1`).

#### Сборка портативного Zero-PII `DS5SenseLink.exe` (Rust `v1.0.0`)

```powershell
Set-Location ports\rust
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
# Результат: .\target\release\DS5SenseLink.exe (13.20 MiB, Zero-PII, MSVC /GUARD:CF + /DEPENDENTLOADFLAG:0x800)
```

### 2.2 Эталонный Python CLI (`v0.8.3` в `src/` / `py run.py`; финальный релиз `v0.8.4` на `main`)

После `py -m pip install -e .` доступны команды `ds5-senselink` / `dualsense-bridge` и `py run.py`:

```powershell
py run.py doctor --json
py run.py probe-hid
py run.py serve --mock --host 127.0.0.1 --port 8765 --udp-port 6969
python scripts/build_exe.py --smoke-only
```

---

## 3. Матрица тестирования и верификации

### 3.1 Native Rust `v1.0.0` (`ports/rust/`)

| Проверка | Показатель (`v1.0.0`) | Команда (из `ports\rust`) |
| --- | --- | --- |
| **Workspace тесты (`cargo test`)** | **`257` тестов** (`0` failed): protocol/safety/audio/transport/telemetry/mods/core/doctor/overlay/gui/app | `cargo test --workspace --locked` |
| **GUI + AccessKit + `wgpu` (`egui_kittest`)** | Включены в workspace suite (`ds5-gui/tests/`: `ui_kittest_and_screenshots`, `i18n_contract`, `v1_responsiveness_and_parity`, `wave_d_l7_gui_hardening`) | `cargo test --locked -p ds5-gui` |
| **OBS Overlay DOM / WS / Canvas (`Node/V8`)** | Автотест CSP, CSS specificity, WS reconnect и Canvas (`ds5-overlay/tests/overlay_js_dom_suite.rs`) | `cargo test --locked -p ds5-overlay` |
| **388-кейсовый Differential Oracle** | 26 детерминированных операций (`DS5SenseLink.exe oracle`) со сверкой 1:1 с эталонным снимком Python `v0.8.3` в `src/` (`wave_d_oracle_and_math.rs`) | `cargo test --locked -p ds5-app --test wave_d_oracle_and_math` |
| **Контрактные TDD-тесты L0 (`cc7_l0_contracts_tdd`)** | `LEGAL-001..003`, `ARCH-003`, `SEC-023`, `HW-011`, `BUG-032` (`22/25` SHA-256), `PERF-007` | `cargo test --locked -p ds5-protocol --test cc7_l0_contracts_tdd` |
| **Clippy (`-D warnings`)** | **0 предупреждений** (`unwrap_used`/`expect_used`/`panic`/`todo` = `deny`) | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| **Supply-chain (`cargo deny`)** | **4/4 ok** (`advisories`, `bans`, `licenses`, `sources`; запрещены `legacy-zip` и `monochrome_emoji_fonts`) | `cargo deny --offline check` |
| **SAST (`Semgrep` Rust + JS + Generic)** | **0 находок** (`ports/rust/.semgrep/dualsense_invariants.yml`) | `semgrep scan --metrics=off --error --config .semgrep/dualsense_invariants.yml .` |
| **Архитектура (`deslop-please`)** | **ok** (`0` циклов, соблюдены лимиты модульности `ds5-core`/`ds5-gui`) | `deslop-please` |
| **Портативная Zero-PII сборка** | **`13.20 MiB`**, MSVC `/GUARD:CF` + `/DEPENDENTLOADFLAG:0x800`, `0` утечек PII | `powershell -ExecutionPolicy Bypass -File .\build_release.ps1` |

### 3.2 Эталонный Python `v0.8.3` Parity Oracle Suite (`src/` + `tests/` + [`.github/workflows/ci.yml`](../.github/workflows/ci.yml); `v0.8.4` на `main`)

| Проверка | Показатель (`v0.8.3` Parity Oracle в дереве) | Команда (из корня репозитория) |
| --- | --- | --- |
| **Полный `pytest` + ветвление** | **2 217 тестов** (`2 170+` в CI), **96.23%** branch+statement coverage (порог `>= 95%`; финальный релиз `v0.8.4` на `main`: **2 393 теста**, **95.34%**) | `python -m pytest -q --cov-branch --cov-fail-under=95` |
| **Фаззинг (`Hypothesis`)** | **7 205** проверок (stateful + экстремальные числа, пути, HID, JSON) | `python -m pytest -q --no-cov tests/test_fuzz_properties.py tests/test_v064_hypothesis_stateful.py` |
| **Многопоточный стресс & AST-мутации** | `0%` flake, **97.2%** mutation score (`35/36`) | `python -m pytest -q --no-cov tests/test_v064_concurrency_chaos.py tests/test_w5_r2_cov_and_mutants.py` |
| **Сборка и smoke-тест `.exe`** | **11/11** (`0` утечек Win32 / `_MEI*`) | `python -m pytest -v --no-cov tests/test_exe_packaging.py` |
| **Линтер `ruff`** | **0 ошибок** | `python -m ruff check src tests run.py scripts dualsense_bridge.spec` |
| **Строгая типизация `mypy --strict`** | **0 ошибок** (**277** файлов) | `python -m mypy --strict --explicit-package-bases src tests run.py scripts` |
| **Синтаксис JS (`Node 24`)** | **16/16** модулей OK | `Get-ChildItem src/dualsense_bridge/web/static/*.js \| ForEach-Object { node --check $_.FullName }` |
| **SAST (`Semgrep`) + инварианты** | **0 находок** (`.semgrep/dualsense_invariants.yml`) | `semgrep --error --config p/security-audit --config p/secrets --config p/github-actions --config .semgrep/dualsense_invariants.yml src run.py scripts dualsense_bridge.spec .github` |
| **Аудит зависимостей (`pip-audit`)** | **0 уязвимостей** (хэш-закреплённый `requirements.lock`) | `pip-audit --strict --require-hashes --disable-pip -r requirements.lock` |
| **Архитектура (`deslop-please`)** | **0** runtime-циклов импорта | `deslop-please` |

---

## 4. Гарантии безопасности (Security Invariants)

- **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene:** ноль драйверов ядра (`ViGEmBus` / `HidHide` / `WinUSB`), ноль `SendInput`, ноль `OpenProcess` по играм, ноль `SetWindowsHookExA/W`, ноль `GetWindowTextW`, ноль `BluetoothRemoveDevice`, ноль записи в NVS/EEPROM контроллера и ноль автоматической прошивки Pico (`DS5Dongle`: только read-only **`0xF7`, `0xF8`, `0xF9`** через `HidP_GetValueCaps`; flash/config отчёты **`0xF0`, `0xF1`, `0xF2`, `0xF3`, `0xF4`, `0xF5`, `0xF6`, `0xFA`, `0xFB`** жёстко заблокированы).
- **Trigger Opcode Firewall:** заводские/отладочные опкоды **`0xFC`, `0xFD`, `0xFE`** и устаревшие опкоды (`0x01`, `0x02`, `0x06`, `0x11`, `0x12`) заблокированы на всех входах (протокол, Named Pipe IPC, REST API, DSX UDP, профили, рецепты `DSB1:`/`DSB2:`), с защитой шестерён при ходе курка `>= 16`.
- **Zero Open TCP Ports & Сетевая изоляция:** нативный Rust `v1.0.0` открывает **0 TCP-сокетов по умолчанию** (`ctl` идёт по SID-DACL Windows Named Pipe с `PIPE_REJECT_REMOTE_CLIENTS`). Опциональные OBS `/overlay` (`8765`), DSX UDP (`6969`), DSU (`26760`) и телеметрия биндятся строго на **`127.0.0.1`**. Порт **`3240`** жёстко зарезервирован (не мешает локальным USB/IP-службам вроде `RuDesktop`).
- **PE / DLL & Веб-безопасность:** MSVC `/GUARD:CF`, `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`), `/HIGHENTROPYVA`, `/DYNAMICBASE`, `/NXCOMPAT` + runtime `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`. Для OBS `/overlay` (и legacy Web UI): проверка `Origin` / `Host`, строгий `CSP default-src 'self'; script-src 'self'; style-src 'self'`, `?show_exe=1` выключен по умолчанию (`LEGAL-004`).
- **Безопасность HTTPS, файлов и модов:** `rustls` TLS без OpenSSL, GitHub HTTPS allowlist + DNS-пиннинг глобальных IP + `redirect::Policy::none()` + `.no_proxy()`, `22/25` SHA-256 закреплённых модов (NexusMods только вручную), fail-closed проверка `IO_REPARSE_TAG_NAME_SURROGATE` (симлинки и NTFS junction), `ds5_safety::zip_guard` (защита от Zip-Slip / zip-bomb / Windows reserved names, без `legacy-zip` и без `ZipArchive::extract()`), блокировка системных путей и чувствительных dot-каталогов (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.config`, `.gemini`, `.cargo`), строгий запрет автозапуска `.exe`/`.msi`/`.bat`/`.ps1`/`.rar`/`.uf2`.
- **Zero-PII:** диагностика, Health Passport, экспорт конфигов, support bundles и логи очищают локальные пути, имена пользователей, emails, MAC-адреса, серийные номера, HWID, токены и не-loopback IP (`ds5_safety::pii::scrub_pii`).

Дополнительные документы:
- [ports/rust/README.md](../ports/rust/README.md) — обзор и сборка Native Rust `v1.0.0`
- [ports/rust/SECURITY.md](../ports/rust/SECURITY.md) — модель угроз и инварианты Rust-крейтов
- [SECURITY.md](../SECURITY.md) — общая политика безопасности и приватный репорт уязвимостей
- [docs/ARCHITECTURE_AND_ROADMAP.md](ARCHITECTURE_AND_ROADMAP.md) — 11-крейтовая архитектура и дорожная карта
- [docs/PROTOCOL_AND_DRIVERS.md](PROTOCOL_AND_DRIVERS.md) — байтовая спецификация HID-отчётов USB/BT и `DS5Dongle`
- [docs/WIN11_MIGRATION_AND_SETUP.md](WIN11_MIGRATION_AND_SETUP.md) — подробная настройка Windows 11
- [docs/BUYERS_GUIDE.md](BUYERS_GUIDE.md) — сравнение ревизий DualSense (`BDM-010..060`, Edge) и выбор адаптера
- [docs/ECOSYSTEM_RESEARCH.md](ECOSYSTEM_RESEARCH.md) — обзор экосистемы и сравнение решений
- [CONTRIBUTING.md](../CONTRIBUTING.md) — правила участия в разработке (Rust + Python) и MIT-гигиена
