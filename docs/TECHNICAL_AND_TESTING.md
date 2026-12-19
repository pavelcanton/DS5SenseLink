# Технический справочник, тесты и безопасность DS5SenseLink

Этот документ содержит инженерные подробности, полный справочник CLI, описание архитектуры безопасности и команды запуска тестового набора, вынесенные из главного [README.md](../README.md).

---

## 1. Инженерные подсистемы

### Протокол HID и железо
- **USB и Bluetooth:** байтовая реализация отчётов USB `0x01`/`0x02` (`64 B` / `48 B`) и Bluetooth `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) с TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`) и сохранением флагов аудио-хаптики (`valid_flag0 = 0x01|0x02`, `valid_flag2 = 0x04`).
- **Ревизии плат и DualSense Edge:** декодирование ревизии (`BDM-010..BDM-060R/M/X`, `CFI-ZCT2W`, `DualSense Edge PID 0x0DF2`), зеркальной раскладки Player LED (`BDM-040..060`) и советов по прошивке (`< 0x0224`) строго из read-only Feature `0x20`.
- **Read-only телеметрия `DS5Dongle` (`awalol/DS5Dongle v0.8.0`):** чтение конфигурации (`0xF7`), версии (`0xF8`) и статуса RSSI/аудио (`0xF9`) с предварительной zero-transfer проверкой через `HidP_GetValueCaps` (**0 записей во flash** `0xF6`/`0xFA`/`0xFB`, закреплённый SHA-256 `ds5-bridge-v0.8.0.uf2`).
- **6-уровневый арбитраж триггеров:** `MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT` + декодирование статус-байтов моторов триггеров и защита шестерён при полунажатом курке (`r2 >= 16` → отложенное применение `r2_deferred`).
- **Проверено на реальном железе (`v0.8.0`):** Sony DualSense `CFI-ZCT2W` (`BDM-060M`, `hw_rev_code=17`, заводская калибровка `IMU 0x05`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`) — проверены 4-канальная USB Audio-to-Haptics (MMCSS High), 4-слотовый DSU UDP `:26760`, защита `r2_deferred`, реактивный `ADS L2→R2`, учёт 800 Гц BT ACL-квантования в Health Lab и Hardware Deck (Core Audio).

### Аудио-хаптика, DSP и сенсоры Windows 11
- **Win11 Per-Process WASAPI Loopback (`audio/process_loopback.py`):** изоляция звука конкретной игры (`ActivateAudioInterfaceAsync`, Windows 11 `Build >= 20348`), режимы `include_tree` / `exclude_tree`, кэширование `E_ACCESSDENIED` (PPL/античиты) с автоматическим откатом на System Loopback и возвратом при выходе из игры.
- **Поиск активного звука без `OpenProcess` (`audio/_session_probe.py`):** чистый COM (`IAudioSessionManager2` + `IAudioMeterInformation`), безопасный для EAC, Riot Vanguard и BattlEye.
- **DSP и 3.5 мм наушники (`audio/haptics.py`, `audio/live_stream.py`):** однопроходный планарный M/S Center-Duck + Transient Shaper (48 кГц), автоматическая маршрутизация гарнитуры 3.5 мм на USB 4-ch ch1–2, обход Win11 EcoQoS + MMCSS `AVRT_PRIORITY_HIGH`, событийный `EVENTCALLBACK`.
- **Audio-to-Triggers (A2T) и Micro-Detents:** opt-in отдача только на официальных опкодах (`0x21`/`0x25`/`0x26`) с `release_safe_gate=True`, опцией `require_ads_l2`, лимитом BT `<= 10 Гц` и тактильными VCM-щелчками по ходу курка.

### Среда исполнения, Web UI и автоматика
- **Событийные наблюдатели без скрытых окон:** hot-plug через `cfgmgr32.dll!CM_Register_Notification`, сон/пробуждение и блокировка экрана через `Win32PowerEventsWatcher` (`PowerRegisterSuspendResumeNotification` + `WTSRegisterSessionNotification`), мониторинг дефолтного аудио через `IMMNotificationClient`.
- **Multi-Pad, 4-слотовый DSU и телеметрия гонок:** до 4 геймпадов (P1–P4), 4-слотовый loopback CemuHook/DSU (`127.0.0.1:26760`, 7 эмуляторов), однопортовые приёмники телеметрии (Forza `:5300`, F1 `:20777`, Codemasters `:20778`, BeamNG `:4444`, Assetto Corsa SHM, ETS2/ATS SCS SHM), DSX Legacy UDP `:6969` и Read-Only Wiretap.
- **Web UI (`RU / EN`), App Window (`--app=`) и OBS `/overlay` v2:** 16 плоских JS-модулей (`src/dualsense_bridge/web/static/`), динамический `/manifest.webmanifest`, запуск в отдельном десктопном окне Edge/Chrome `--app=` по умолчанию (`--app-window` / `--browser`, тумблер в трее и UI), опциональные настраиваемые глобальные хоткеи Win32 `RegisterHotKey` (`WM_HOTKEY`, выключены по умолчанию, `0` хуков `WH_KEYBOARD_LL`), горячие клавиши UI (`Shift+Esc`, `Alt+1..9`), строгий CSP (`default-src 'self'; script-src 'self'; style-src 'self'`, `0` `.style.*` и `innerHTML`), мгновенное переключение **Русский ↔ English**, WCAG 2.2 AA/AAA, опциональный мини-силуэт геймпада в OBS HUD (`?show=...,pad`) и Zero-PII бэкап настроек (`GET/POST /api/desktop-prefs`, `/api/config/export`, `/api/config/import`).
- **System Doctor и Mod Hub:** 14 read-only проверок, 6 allowlisted действий, экспорт отчёта в Zero-PII JSON/Markdown; 9 read-only лаунчеров + пользовательские папки (глубина `<= 3`), атомарные download-first обновления модов с проверкой SHA-256 и откатом в 1 клик.
- **Режим «С дивана» (Couch Mode):** принудительно выключен по умолчанию (`chords_enabled = False`, `couchNavEnabled = False`), без `SendInput`, блокируется при `yield_active` и потере фокуса окна.

---

## 2. Полный справочник CLI и сборка из исходников

После `py -m pip install -e .` доступны команды **`ds5-senselink`** и совместимый алиас **`dualsense-bridge`**, а также запуск без установки через `py run.py ...` или напрямую через `DS5SenseLink.exe ...`.

```powershell
# Диагностика ПК и поиск контроллеров (работают на чистом Python stdlib)
ds5-senselink doctor
ds5-senselink doctor --json
ds5-senselink doctor --markdown
ds5-senselink probe-hid

# Тест генерации пакета адаптивного курка с выводом HEX
ds5-senselink trigger-test --preset heavy_rifle --side right --mock

# Запуск сервера Web UI + DSX UDP :6969
ds5-senselink serve --host 127.0.0.1 --port 8765 --udp-port 6969
ds5-senselink serve --browser                      # открыть в обычной вкладке браузера вместо --app=
ds5-senselink serve --mock --tray --dsu-port 26760
ds5-senselink serve --minimized --dsu-port 26760   # включает --tray и --no-browser

# Обновление каталогов игр и модов с GitHub
ds5-senselink sync-catalogs

# Автозапуск Windows (HKCU\Software\Microsoft\Windows\CurrentVersion\Run)
ds5-senselink autostart status

# Headless CLI-пульт (Stream Deck / Playnite / Steam / скрипты, автопоиск порта)
DS5SenseLink.exe ctl status --json
DS5SenseLink.exe ctl battery
DS5SenseLink.exe ctl profile list
DS5SenseLink.exe ctl profile select fps_shooter
DS5SenseLink.exe ctl easy preset auto
DS5SenseLink.exe ctl easy preset fps --triggers 85 --haptics 75
DS5SenseLink.exe ctl easy cycle
DS5SenseLink.exe ctl trigger apply --side right --preset returnal_dual_stage
DS5SenseLink.exe ctl haptics toggle
DS5SenseLink.exe ctl pause
DS5SenseLink.exe ctl resume
DS5SenseLink.exe ctl wait-ready
DS5SenseLink.exe ctl overlay-url --layout strip --theme glass
DS5SenseLink.exe ctl doctor --markdown
```

**Переменные окружения:** `DUALSENSE_MOCK=1`, `DUALSENSE_NO_BROWSER=1`, `DUALSENSE_NO_PAUSE=1`, `DUALSENSE_DATA_DIR` (по умолчанию `%LOCALAPPDATA%\DualSenseBridge`).

### Сборка автономного `DS5SenseLink.exe`

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[build]"

# Сборка dist/DS5SenseLink.exe + автоматический живой smoke-тест (CLI, HTTP, CSRF, WS, двойной клик)
python scripts/build_exe.py
python scripts/build_exe.py --onedir
python scripts/build_exe.py --smoke-only
```

---

## 3. Тестирование и метрики качества

Проект проверяется локально и в [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) на **Windows (Python 3.13 + Node 24)** и **Ubuntu (Semgrep + pip-audit)**:

| Проверка | Показатель (`v0.8.3`) | Команда |
| --- | --- | --- |
| **Полный `pytest` + ветвление** | **2 217 тестов** (`2 170+` в CI), **96.23%** branch+statement coverage (порог `>= 95%`) | `python -m pytest -q --cov-branch --cov-fail-under=95` |
| **Фаззинг (`Hypothesis`)** | **7 205** проверок (stateful + экстремальные числа, пути, HID, JSON) | `python -m pytest -q --no-cov tests/test_fuzz_properties.py tests/test_v064_hypothesis_stateful.py` |
| **Многопоточный стресс & AST-мутации** | `0%` flake, **97.2%** mutation score (`35/36`) | `python -m pytest -q --no-cov tests/test_v064_concurrency_chaos.py tests/test_w5_r2_cov_and_mutants.py` |
| **Сборка и smoke-тест `.exe`** | **11/11** (`0` утечек Win32 / `_MEI*`) | `python -m pytest -v --no-cov tests/test_exe_packaging.py` |
| **Линтер `ruff`** | **0 ошибок** | `python -m ruff check src tests run.py scripts dualsense_bridge.spec` |
| **Строгая типизация `mypy --strict`** | **0 ошибок** (**277** файлов) | `python -m mypy --strict --explicit-package-bases src tests run.py scripts` |
| **Синтаксис JS (`Node 24`)** | **16/16** модулей OK | `Get-ChildItem src/dualsense_bridge/web/static/*.js \| ForEach-Object { node --check $_.FullName }` |
| **SAST (`Semgrep`) + инварианты** | **0 находок** (включая `.semgrep/dualsense_invariants.yml`) | `semgrep --error --config p/security-audit --config p/secrets --config p/github-actions --config .semgrep/dualsense_invariants.yml src run.py scripts dualsense_bridge.spec .github` |
| **Аудит зависимостей (`pip-audit`)** | **0 уязвимостей** (хэш-закреплённый `requirements.lock`) | `pip-audit --strict --require-hashes --disable-pip -r requirements.lock` |
| **Архитектура (`deslop-please`)** | **0** runtime-циклов импорта | — |

### Установка окружения для разработки

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps -e .
python -m pip install -e ".[dev]"
```

---

## 4. Гарантии безопасности (Security Invariants)

- **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene:** ноль драйверов ядра (`ViGEmBus` / `HidHide`), ноль `SendInput`, ноль `OpenProcess` по играм, ноль записи в NVS/EEPROM контроллера и ноль автоматической прошивки Pico.
- **Trigger Opcode Firewall:** заводские/отладочные опкоды **`0xFC`, `0xFD`, `0xFE`** и устаревшие опкоды заблокированы на всех входах (протокол, REST API, DSX UDP, профили, рецепты `DSB1:`/`DSB2:`).
- **Сетевая изоляция:** Web UI (`8765`), DSX UDP (`6969`), DSU (`26760`) и телеметрия биндятся строго на **`127.0.0.1`**. Порт **`3240`** жёстко зарезервирован (не мешает локальным USB/IP-службам вроде `RuDesktop`).
- **Веб-безопасность:** `X-CSRF-Token`, проверка `Origin` / `Sec-Fetch-Site` / `Host`, строгий `Content-Type`, защита от дубликатов JSON-ключей, `X-Frame-Options: DENY`, `CSP default-src 'self'; script-src 'self'; style-src 'self'`.
- **Безопасность файлов и модов:** `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`), fail-closed проверка `IO_REPARSE_TAG_NAME_SURROGATE` (симлинки и NTFS junction), защита от Zip-Slip / zip-bomb / Windows reserved names, строгий запрет автозапуска `.exe`/`.msi`/`.bat`/`.ps1`/`.rar`/`.uf2`.
- **Zero-PII:** диагностика, Health Passport, экспорт конфигов и логи очищают локальные пути, имена пользователей Windows, MAC-адреса, серийные номера и токены.

Дополнительные документы:
- [docs/ARCHITECTURE_AND_ROADMAP.md](ARCHITECTURE_AND_ROADMAP.md) — слоистая архитектура и дорожная карта
- [docs/PROTOCOL_AND_DRIVERS.md](PROTOCOL_AND_DRIVERS.md) — байтовая спецификация HID-отчётов USB/BT
- [docs/WIN11_MIGRATION_AND_SETUP.md](WIN11_MIGRATION_AND_SETUP.md) — подробная настройка Windows 11
- [docs/BUYERS_GUIDE.md](BUYERS_GUIDE.md) — сравнение ревизий DualSense (`BDM-010..060`, Edge) и выбор адаптера
- [docs/ECOSYSTEM_RESEARCH.md](ECOSYSTEM_RESEARCH.md) — обзор экосистемы и сравнение решений
- [CONTRIBUTING.md](../CONTRIBUTING.md) — правила участия в разработке и MIT-гигиена
