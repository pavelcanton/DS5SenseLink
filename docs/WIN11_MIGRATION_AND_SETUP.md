# Подготовка, настройка и переезд DS5SenseLink (`v1.0.0` Native Rust) на Windows 11

Практическое руководство для переноса данных со старой системы (Windows 10 или legacy `DualSense Bridge` / `DS5SenseLink v0.8.x`) на чистую **Windows 11 (`Build >= 20348`, 23H2 / 24H2 / 25H2 / 26H2)**, первичной настройки и проверки всех функций нативного **DS5SenseLink `v1.0.0`** (`DS5SenseLink.exe`, `13.20 MiB` — 11 крейтов Rust, `egui 0.38.1`, без Python и без браузера Edge/Chrome `--app=`).

> **Принципы безопасности DS5SenseLink (`v1.0.0`):**
> - **Zero-Driver** — никаких драйверов ядра (`ViGEmBus` / `HidHide` / `WinUSB`) по умолчанию.
> - **Zero-Flash (`HW-011`)** — ни одной записи в NVS/EEPROM контроллера и никакой автопрошивки `DS5Dongle`: read-only опросы **`0xF7`, `0xF8`, `0xF9`** выполняются только после zero-transfer `HidP_GetValueCaps`; flash/config отчёты **`0xF0`, `0xF1`, `0xF2`, `0xF3`, `0xF4`, `0xF5`, `0xF6`, `0xFA`, `0xFB`** жёстко заблокированы. Прошивка Pico 2 W `ds5-bridge-v0.8.0.uf2` копируется вручную после проверки закреплённого SHA-256 `f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441`.
> - **Anti-Cheat Hygiene** — ноль `SendInput`, ноль `SetWindowsHookExA/W`, ноль инъекций DX/VK и **ноль `OpenProcess`** на процессах с античитами (**EAC, Riot Vanguard, BattlEye**) благодаря чистым Win11 COM-сенсорам (`IAudioSessionManager2` + `IAudioMeterInformation`), а при `E_ACCESSDENIED` (PPL) включается deny-кэш с безопасным автооткатом на System Loopback.
> - **Zero Open TCP Ports at Idle & Zero-PII** — по умолчанию открыто **0 прослушивающих TCP-портов** (`ctl` идёт по SID-DACL Windows Named Pipe с `PIPE_REJECT_REMOTE_CLIENTS`; опциональный OBS `/overlay` строго на `127.0.0.1` с `?show_exe=1` выключенным по умолчанию; порт `3240` жёстко заблокирован для изоляции `RuDesktop` / `usbipd.exe`). Все пути, имена пользователя, MAC-адреса, серийники и токены очищаются через `ds5_safety::pii::scrub_pii`.
> - **PE & DLL Hardening (`SEC-022`)** — сборка на MSVC с `/GUARD:CF`, `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`), `/HIGHENTROPYVA`, `/DYNAMICBASE`, `/NXCOMPAT`, runtime-вызов `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` на старте и fail-closed проверки symlink/NTFS junction (`IO_REPARSE_TAG_NAME_SURROGATE`).

---

## 1. Что открывается на Windows 11 с DS5SenseLink `v1.0.0`

На Windows 10 (`Build < 20348`, например 22H2 `19045`) захват звука работает только в системном режиме (`System-Wide WASAPI Loopback`). На **Windows 11 (`Build >= 20348`, включая `26H2 Build 26300`)** с нативным **`DS5SenseLink.exe` (`v1.0.0`)** доступны:

1. **Чистая нативная студия `egui 0.38.1` (`60 FPS` event-driven, `0` браузеров и `0` `_MEI*`):**
   - Запуск за доли секунды напрямую как десктопное окно (`wgpu` DX12 → `glow` OpenGL → WARP software fallback) — больше не требуется Edge/Chrome `--app=` и локальный HTTP-сервер для UI.
   - Мгновенное переключение **`⚡ Простой | 🛠️ Pro`** (9 Pro-вкладок), **Русский ↔ English** и тем Dark/Light (WCAG 2.2 AA/AAA), векторный силуэт DualSense на кривых Безье, 10-зонный редактор силы, **Feel Playground**, 3-полосный **VCM Equalizer + 28 Гц Subsonic HPF + 16-полосный FFT (`QW-FEAT-01`)**, Edge/тачпад-сдвиг курков (`QW-FEAT-02`) и программная 2-секундная **Desk Stillness Gyro Tare (`QW-FEAT-03`)**.
   - Низколатентный опрос реального контроллера со сливом до `<= 64` HID-пакетов за тик (`MAX_HID_DRAIN_PER_TICK = 64`), проверенный вживую на **`BDM-060M` (`CFI-ZCT2W`, `hw_rev_code = 0x11`) + `awalol/DS5Dongle v0.8.0`**.
2. **Win11 Per-Process WASAPI Loopback (`include_tree` / `exclude_tree`), 3.5 мм наушники и авто-сервисы:**
   - Изоляция звука конкретной игры без Discord/браузера и без `OpenProcess` (чистый COM `IAudioSessionManager2` + `IAudioMeterInformation`), автоматический откат на System Loopback при `E_ACCESSDENIED`, passthrough 3.5 мм гарнитуры на USB 4-ch ch1–2, обход Win11 EcoQoS + MMCSS `AVRT_PRIORITY_HIGH` + событийный `EVENTCALLBACK`.
   - Однопортовая гоночная телеметрия (`0` лишних сокетов) и 4-слотовый CemuHook/DSU (`127.0.0.1:26760`) для **7 эмуляторов** (**Cemu, Dolphin, Ryujinx, yuzu, Eden, Citron, RPCS3**).
   - Событийные наблюдатели без скрытых окон: hot-plug (`CM_Register_Notification`), сон/пробуждение и блокировка сеанса (`PowerRegisterSuspendResumeNotification` + `WTSRegisterSessionNotification`), аудио-уведомления (`IMMNotificationClient`), HiDPI трей и `SingleInstanceMutex`.
3. **Умная библиотека игр (`87` игр / `25` модов), `custom_scan_dirs` и автомиграция `user_scan_dirs.json`:**
   - **9 read-only Zero-PII лаунчеров:** **Steam, Epic Games, Rockstar Games, Xbox / Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net** + пользовательские локальные папки **`custom_scan_dirs`** в `settings.json` (до 64 проверенных папок; при обновлении с Python `v0.8.x` устаревший файл `catalogs/user_scan_dirs.json` автоматически и безопасно импортируется при первом запуске).
   - **`22/25` SHA-256 закреплённых модов** в Mod Hub + 3 ручных записи NexusMods (`requires_manual_exec: true`, `release_api_url: null`, локальный `.zip` Dropzone) с атомарной установкой и откатом в 1 клик.
4. **Опциональный OBS `/overlay` и SID-DACL `ctl`:**
   - OBS Browser Source `/overlay` выключен по умолчанию (включается из UI или через `ctl overlay on --port 8765`, порт `3240` заблокирован, `?show_exe=1` выключен по умолчанию).
   - Режим «Управление с дивана» (Couch Mode) и глобальные Win32 `RegisterHotKey` принудительно выключены по умолчанию.

---

## 2. Шаг 1 — Подготовка и бэкап ДО переустановки ОС (на Windows 10 или с `v0.8.x`)

### 2.1. Где хранятся ваши данные (совместимо с `v0.8.x` → `v1.0.0`)
Пользовательские данные хранятся в той же папке `%LOCALAPPDATA%\DualSenseBridge` (или в каталоге `DUALSENSE_DATA_DIR`), поэтому обновление с legacy `DualSense Bridge` / `v0.8.x` на `v1.0.0` подхватывает всё автоматически:
- `settings.json` — все настройки, привязки, `direct_hid_yield_games` и `custom_scan_dirs` (при первом запуске `v1.0.0` автоматически перенесёт legacy `catalogs/user_scan_dirs.json` в `custom_scan_dirs`)
- `profiles/` — пользовательские профили триггеров и рецепты
- `auto_chains.json` — автоматические цепочки переключения
- `catalogs/` — ваши обученные игры (`user_games.json`), кэш каталогов и legacy `user_scan_dirs.json`
- `downloads/mods/` — скачанные архивы `.zip`/`.uf2` (переносить опционально)
- `downloads/backups/` — бэкапы файлов установленных модов (привязаны к путям игр на старом диске — при чистой переустановке игр переносить не нужно)

### 2.2. Экспорт настроек (PowerShell)
**Вариант A — Портативный Zero-PII JSON-бэкап (рекомендуется в `v1.0.0`):**
```powershell
.\DS5SenseLink.exe ctl backup export --file E:\Backup\ds5_backup.json | Out-String
```

**Вариант B — Полный архив каталога `%LOCALAPPDATA%\DualSenseBridge`:**
```powershell
$src = Join-Path $env:LOCALAPPDATA "DualSenseBridge"
$dst = "E:\Backup\DS5SenseLink_Data.zip"
if (Test-Path $src) {
    New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
    Compress-Archive -Path "$src\*" -DestinationPath $dst -Force
    Write-Host "Бэкап сохранён: $dst"
} else {
    Write-Host "Папка %LOCALAPPDATA%\DualSenseBridge не найдена."
}
```

> **Что НЕ нужно переносить:**
> - Ключи сопряжения Bluetooth из реестра — на новой Windows 11 выполните чистое сопряжение контроллера (`Create + PS` на 3 секунды).
> - Служебные файлы `runtime.pid`, `runtime.json`, `diag_tail.log`, `.venv/`, `target/`, `build/`, `dist/`.

### 2.3. Аппаратный донгл `Raspberry Pi Pico 2 W` (`awalol/DS5Dongle v0.8.0`)
Прошивка `ds5-bridge-v0.8.0.uf2` (`SHA-256: f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441`) хранится внутри самого Pico 2 W — перепрошивать его при смене Windows не требуется. Для первичной прошивки (строго вручную, **Zero-Flash**): зажмите `BOOTSEL` при подключении к USB до появления диска `RP2350` / `RPI-RP2`, сверьте SHA-256 и скопируйте `.uf2` на диск; для сопряжения DualSense зажмите **`PS + Create/Share`**, затем коротко нажмите **`BOOTSEL`** на Pico 2 W (веб-настройка: `https://ds5-0.8.awalol.eu.org`). См. также [BUYERS_GUIDE.md](BUYERS_GUIDE.md).

---

## 3. Шаг 2 — Установка и восстановление НА чистой Windows 11

### 3.1. Размещение и проверка целостности `DS5SenseLink.exe`
Поместите **`DS5SenseLink.exe`** (`13.20 MiB`) в постоянную пользовательскую папку (например, `C:\Tools\DS5SenseLink`), **не** в `System32` и не в `Program Files` (права администратора не требуются). При наличии `SHA256SUMS.txt` сверьте хэш:

```powershell
Set-Location "C:\Tools\DS5SenseLink"
(Get-FileHash .\DS5SenseLink.exe -Algorithm SHA256).Hash.ToLower()
Get-Content .\SHA256SUMS.txt
```

### 3.2. Восстановление пользовательских данных
Если делали полный архив:
```powershell
$target = Join-Path $env:LOCALAPPDATA "DualSenseBridge"
New-Item -ItemType Directory -Force $target | Out-Null
Expand-Archive -Path "E:\Backup\DS5SenseLink_Data.zip" -DestinationPath $target -Force
```
Или импортируйте Zero-PII JSON-бэкап в уже запущенный `DS5SenseLink.exe`:
```powershell
.\DS5SenseLink.exe ctl backup import --file E:\Backup\ds5_backup.json --mode merge | Out-String
```
*(Для портативного хранения данных рядом с `.exe` задайте `DUALSENSE_DATA_DIR=C:\Tools\DS5SenseLink\data` — путь не должен быть системным или содержать symlink/NTFS junction.)*

### 3.3. Первый запуск read-only диагностики (`System Doctor`)

> **Важно для PowerShell (`windows_subsystem = "windows"`):** так как релизный `DS5SenseLink.exe` — чистое Windows GUI-приложение (без вспышки консольного окна при двойном клике), при запуске CLI-команд из PowerShell добавляйте **`| Out-String`** (или `| ConvertFrom-Json`), чтобы PowerShell дождался завершения процесса и вывел весь `stdout`:

```powershell
.\DS5SenseLink.exe --version | Out-String
.\DS5SenseLink.exe doctor --json | Out-String
.\DS5SenseLink.exe probe-hid | Out-String
```

На что обратить внимание в выводе `doctor` на Windows 11:
- **OS Build (`os_build`):** `>= 20348` (`22631` 23H2, `26100` 24H2, **`26300` 26H2**) → статус `OK` для **Per-Process WASAPI Loopback**.
- **Port 3240 (`port_3240_isolation`):** строго пассивная проверка (`GetExtendedTcpTable`) — `RuDesktop` / `usbipd` на порту `3240` остаются нетронутыми; по умолчанию `DS5SenseLink` открывает **0 TCP-портов**.
- **USB 4-ch Audio (`VID_054C`), Микрофон, `DS5Dongle` и конфликты:** проверяются 4-канальный endpoint `0x0033`, громкость хаптики/микрофона, отсутствие перехвата аудио по умолчанию (`AUDIO_DEFAULT_HIJACK`), ревизия платы (`BDM-010..BDM-060R/M/X`), read-only телеметрия `DS5Dongle` (`0xF7`/`0xF8`/`0xF9`) и конкурирующие HID-утилиты (`DS4Windows`, `DSX`, `reWASD`, `Steam Input`) — строго в режиме Zero-PII, с экспортом в JSON/Markdown и `doctor --bundle`.

---

## 4. Шаг 3 — Обязательные настройки Windows 11 для DualSense

1. **4-канальный звук USB-C (для нативной VCM аудио-хаптики):**
   - Откройте **Параметры → Система → Звук → Дополнительные параметры звука** (`mmsys.cpl`) → вкладка **Воспроизведение** → `Динамики (Wireless Controller)`.
   - Убедитесь, что устройство **включено**, но **НЕ** выбрано как устройство вывода по умолчанию (иначе весь звук ПК пойдёт в геймпад — `IMMNotificationClient` и System Doctor сразу предупредят об этом).
   - Во вкладке **Дополнительно** оставьте **48 000 Гц** и при проблемах с WASAPI отключите «Улучшения звука / Audio Enhancements».
2. **Микрофон контроллера (для `Click-Proof Mic DSP`):**
   - Откройте **Параметры → Конфиденциальность и защита → Микрофон** → включите «Доступ к микрофону» и «Разрешить классическим приложениям доступ к микрофону».
3. **Баг прошивки Sony «USB после Bluetooth» (тихая аудио-хаптика по кабелю):**
   - Если контроллер работал по Bluetooth, а затем был подключён кабелем USB-C, прошивка Sony может не поднять 4-канальное USB-аудио.
   - **Решение:** зажмите кнопку **PS на 10 секунд** до полного выключения геймпада, затем снова подключите USB-C и повторите `.\DS5SenseLink.exe probe-hid | Out-String`.
4. **Исключение конфликтов HID (Steam Input / DS4Windows / DSX):**
   - В Steam отключите **Steam Input** для контроллеров PlayStation.
   - Оставьте включённой **«Автоподстройку под игры»**: по USB-C / `DS5Dongle` мост автоматически уступает HID и 4-ch WASAPI играм с нативным Sony PC SDK (`native_usb_yield`), а по Bluetooth включает профиль + BT `0x32` хаптику.
5. **Брандмауэр Windows:**
   - Никакие входящие правила не нужны: в простое открыто **0 TCP-портов** (SID-DACL Named Pipe), а опциональные OBS `/overlay`, DSX UDP (`6969`), DSU (`26760`) и гоночная телеметрия слушают строго **`127.0.0.1`**.
6. **Автозапуск в HiDPI системный трей Windows 11:**
   - В `v1.0.0` автозапуск включается через CLI (`DS5SenseLink.exe autostart on`, при желании с `--overlay --port 8765` — регистрирует `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` без прав администратора, с блокировкой порта `3240`; графический тумблер в GUI запланирован после `v1.0`):
     ```powershell
     .\DS5SenseLink.exe autostart on | Out-String
     # Или сразу с опциональным OBS overlay:
     .\DS5SenseLink.exe autostart on --overlay --port 8765 | Out-String
     ```
   - Двойной клик по `DS5SenseLink.exe` открывает нативное окно студии; при уже запущенном экземпляре `SingleInstanceMutex` фокусирует существующее окно.

---

## 5. Шаг 4 — Чек-лист первого теста на реальном железе (`BDM-060M` + `DS5Dongle v0.8.0`)

После запуска `DS5SenseLink.exe` (без `--mock`, с подключённым физическим геймпадом):

- [ ] **Режим `⚡ Простой` (открывается по умолчанию):**
  - Определилось подключение (`USB-C / DS5Dongle` или `Bluetooth`), ревизия платы (`BDM-010..BDM-060R/M/X`, например **`BDM-060M`** `hw_rev_code = 0x11`, или DualSense Edge из Feature `0x20`), заряд батареи, плавный 60 FPS векторный силуэт DualSense и ход курков L2/R2; при подключённом `DS5Dongle v0.8.0` отображается read-only телеметрия (`0xF7`/`0xF8`/`0xF9`).
  - Переключатель языка **`RU / EN`**, темы **Dark / Light** и режима **`⚡ Простой | 🛠️ Pro`** работают мгновенно.
  - Проверены 5 режимов ощущений (`Авто / Шутер / Гонки / Сюжет / Эко`), **Feel Playground**, 2 ползунка силы и CLI-команды `.\DS5SenseLink.exe ctl --json --soft-fail status | Out-String`, `ctl --json --soft-fail easy preset fps | Out-String`.
  - В блоке игр нашлись игры из 9 лаунчеров и мигрировали папки `custom_scan_dirs` (из `user_scan_dirs.json`, если были в `v0.8.x`).
- [ ] **Режим `🛠️ Pro` → Обзор, Trigger Lab и Audio Lab:**
  - Проверены `Multi-Pad (P1–P4)`, `Power Guardian`, 10-зонный редактор кривой силы, рецепты `DSB1:`/`DSB2:`, release-gated `ADS L2→R2` (`< 16`) и Edge/тачпад shift (`QW-FEAT-02`).
  - В **Pro Audio Haptics** проверена 4-канальная USB WASAPI аудио-хаптика (`Audio-to-Haptics`) на `Динамики (DualSense Wireless Controller)`, 3-полосный **VCM Equalizer + 28 Гц Subsonic HPF + 16-полосный FFT (`QW-FEAT-01`)**, маршрутизация 3.5 мм гарнитуры, gear-safe `A2T` и Win11 Per-Process Loopback (`include_tree` / `exclude_tree`).
- [ ] **Pro → Телеметрия / DSU, Игры / Mod Hub, OBS Overlay и Doctor / Health Lab:**
  - Проверены 4-слотовый DSU `:26760` для эмуляторов, гоночная телеметрия, `22/25` SHA-256 закреплённых модов + NexusMods `.zip` Dropzone, опциональный OBS `/overlay` (`ctl overlay on --port 8765`, `?show_exe=1` выключен по умолчанию).
  - В **Health Lab** проверены статус `IMU 0x05`, 2-секундная программная **Desk Stillness Gyro Tare (`QW-FEAT-03`)**, тест круговой ошибки стиков и экспорт Zero-PII паспорта / `doctor --bundle`.

---

## 6. Разработка и пересборка `DS5SenseLink.exe` из репозитория на Windows 11

### Основная сборка (Native Rust `v1.0.0`, `ports/rust/`)
1. Установите **Rust 2024 toolchain** (`x86_64-pc-windows-msvc` через `rustup`) и при желании `cargo-deny`, `deslop-please`, `semgrep`, **Node.js 24 LTS** (для Node/V8 DOM-тестов OBS overlay).
2. Из `ports\rust` выполните проверки и портативную Zero-PII сборку:
   ```powershell
   Set-Location ports\rust
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   cargo deny --offline check
   deslop-please
   powershell -ExecutionPolicy Bypass -File .\build_release.ps1
   ```
   Готовый портативный бинарник (`13.20 MiB`) появится в `ports\rust\target\release\DS5SenseLink.exe`.

### Эталонный Python parity suite (`v0.8.4`, опционально)
```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps -e .
python -m pip install -e ".[dev]"
python -m pytest -q --cov-branch --cov-fail-under=95
python -m ruff check src tests run.py scripts dualsense_bridge.spec
python -m mypy --strict --explicit-package-bases src tests run.py scripts
```
