# Подготовка и переезд DualSense Bridge (`v0.5.0`) на Windows 11

Практическое руководство для переноса данных со старой системы (Windows 10) на чистую **Windows 11 (`Build >= 20348`, 23H2 / 24H2 / 25H2 / 26H2 Build 26300)**, первичной настройки и проверки всех функций, включая эксклюзивные возможности Windows 11.

> **Принципы безопасности DualSense Bridge (Waves 1–3):**
> - **Zero-Driver** — никаких драйверов ядра (`ViGEmBus`/`HidHide`) по умолчанию.
> - **Zero-Flash** — ни одной записи в NVS/EEPROM контроллера.
> - **Zero-PII** — локальные пути, имена пользователя/хоста, BT MAC-адреса, серийные номера и сырые WASAPI/PnP ID редактируются во всех выводах CLI (`doctor`, `probe-hid`), REST/WS и логах.
> - **Win32 Hardening** — загрузка системных DLL строго из System32 (`LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800`), fail-closed проверки symlink/junction/reparse-точек (`IO_REPARSE_TAG_NAME_SURROGATE`), и строгая изоляция порта `3240` (не конфликтует с `RuDesktop` / сторонним `usbipd.exe`).

---

## 1. Что дополнительно открывается на Windows 11

На Windows 10 (`Build < 20348`, например 22H2 `19045`) захват звука работает только в системном режиме (`System-Wide WASAPI Loopback`). После переезда на **Windows 11 (`Build >= 20348`, включая `26H2 Build 26300`)** автоматически разблокируются:

1. **`F7` Per-Process WASAPI Loopback (`ActivateAudioInterfaceAsync`):**
   - Живая аудио-хаптика захватывает звук **только выбранного процесса игры** (с опцией `Include Process Tree` для дочерних процессов), полностью исключая голос из Discord / Telegram / браузера и системные уведомления.
   - Настраивается во вкладке **«Аудио-хаптика Live» → блок «Захват процесса (Win11) и режим DSP T2»** (обновите список процессов и выберите `.exe` игры).
2. **Полная связка Pro Audio DSP (`F7` + `T2` + `T4`):**
   - `F7` изоляция процесса игры + **`T2` M/S Center-Duck & Transient Shaper** (приглушает центральные диалоги внутри игры и подчёркивает удары/выстрелы, `< 1 мс` на 480 кадров) + **`T4` Trigger-Sync VCM Micro-Detents** (тактильные микро-щелчки на L2/R2 через VCM).
3. **Современный стек Bluetooth, Core Audio и модульное ядро `core/_runtime/`:**
   - Стабильная работа `F3` Hardware Control Deck через Core Audio COM (`IAudioEndpointVolume`, ноль `SendInput`), `F4` Win32 System Tray (`--tray` / `--minimized`) и чистого ACL-разрыва Bluetooth (`IOCTL_BTH_DISCONNECT_DEVICE` без удаления сопряжения `BluetoothRemoveDevice`), `F6` CemuHook/DSU v1001 UDP (`--dsu-port 26760`) с `FastHidInputPump` (`>= 125–250 Гц`), OBS `/overlay` и `T3` Multi-Controller Hub (до 4 слотов P1–P4).

---

## 2. Шаг 1 — Подготовка и бэкап ДО переустановки ОС (на Windows 10)

### 2.1. Где хранятся ваши данные
В автономной сборке `DualSenseBridge.exe` пользовательские данные хранятся в папке:
- `%LOCALAPPDATA%\DualSenseBridge` (или в каталоге, заданном переменной `DUALSENSE_DATA_DIR`)
  - `profiles/` — пользовательские профили триггеров и рецепты
  - `catalogs/` — ваши добавленные игры (`.exe`), свои моды и синхронизированный кэш каталогов
  - `downloads/mods/` — скачанные архивы `.zip`/`.rar`/прошивки `.uf2` (переносить опционально — можно перекачать из Mod Hub на новой системе)
  - `downloads/backups/` — бэкапы файлов установленных модов (привязаны к путям игр на старом диске — если игры переустанавливаются с нуля, старые бэкапы переносить не нужно)

### 2.2. Команда экспорта настроек (PowerShell)
Выполните на текущей системе **до форматирования диска**, чтобы сохранить профили и пользовательские каталоги на флешку или второй диск (например, `D:\Backup\DualSenseBridge_Data.zip`):

```powershell
$src = Join-Path $env:LOCALAPPDATA "DualSenseBridge"
$dst = "D:\Backup\DualSenseBridge_Data.zip"
if (Test-Path $src) {
    New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
    Compress-Archive -Path "$src\*" -DestinationPath $dst -Force
    Write-Host "Бэкап сохранён: $dst"
} else {
    Write-Host "Папка %LOCALAPPDATA%\DualSenseBridge не найдена (пользовательских данных пока нет)."
}
```

> **Что НЕ нужно переносить:**
> - Ключи сопряжения Bluetooth из реестра — на новой Windows 11 лучше выполнить чистое сопряжение контроллера (зажать `Create + PS` на 3 секунды до быстрого мигания).
> - Эфемерный NexusMods Premium API Key (приложение никогда не сохраняет его на диск).
> - Служебные папки `.venv/`, `build/`, `dist/`, `__pycache__/`.

### 2.3. Рекомендуемый список перед форматированием
- Сохраните дистрибутив/репозиторий `DualSenseBridge` (или собранный `DualSenseBridge.exe` вместе с `SHA256SUMS.txt`) на внешний носитель / второй накопитель.
- При наличии отдельного Bluetooth-адаптера или чипсета материнской платы заранее скачайте свежие драйверы Bluetooth и Audio для Windows 11 с сайта производителя (см. также [BUYERS_GUIDE.md](BUYERS_GUIDE.md)).
- Если используете аппаратный донгл **`Raspberry Pi Pico 2 W` (`awalol/DS5Dongle v0.8.0`)**, прошивка хранится внутри самого Pico 2 W — перепрошивать его при смене Windows не требуется.

---

## 3. Шаг 2 — Установка и восстановление НА чистой Windows 11

### 3.1. Размещение и проверка целостности `.exe`
Распакуйте сборку в постоянную пользовательскую папку (например, `C:\Tools\DualSenseBridge`), **не** в `System32` и не в `Program Files` (чтобы не требовались права администратора). Если рядом лежит файл контрольных сумм `SHA256SUMS.txt`, сверьте `SHA-256`:

```powershell
Set-Location "C:\Tools\DualSenseBridge"
(Get-FileHash .\DualSenseBridge.exe -Algorithm SHA256).Hash.ToLower()
Get-Content .\SHA256SUMS.txt
```

Хэши должны полностью совпадать.

### 3.2. Восстановление пользовательских данных (если делали бэкап)
```powershell
$target = Join-Path $env:LOCALAPPDATA "DualSenseBridge"
New-Item -ItemType Directory -Force $target | Out-Null
Expand-Archive -Path "D:\Backup\DualSenseBridge_Data.zip" -DestinationPath $target -Force
```
*(Для полностью портативного хранения данных рядом с `.exe` задайте переменную окружения `DUALSENSE_DATA_DIR=C:\Tools\DualSenseBridge\data` — путь не должен быть системным или содержать symlink/junction.)*

### 3.3. Первый запуск read-only диагностики (`System Doctor`)
Для автономного `.exe`:
```powershell
.\DualSenseBridge.exe --version
.\DualSenseBridge.exe doctor
.\DualSenseBridge.exe probe-hid
```
Или из исходников (zero-install stdlib):
```powershell
py run.py --version
py run.py doctor --json
py run.py probe-hid
```

На что обратить внимание в выводе `doctor` на Windows 11:
- **OS Build:** `>= 20348` (например, `22631` Win11 23H2, `26100` Win11 24H2 или **`26300` Win11 26H2**) → должно показать статус `OK` для **Per-Process WASAPI Loopback (`F7`)**.
- **Port 3240:** проверка строго пассивная (`iphlpapi.dll` из System32) — если установлен `RuDesktop` / `usbipd`, порт `3240` остаётся нетронутым, а DualSense Bridge использует только loopback-порты `8765` (Web UI), `6969` (DSX UDP) и опционально `26760` (CemuHook/DSU).
- **USB 4-ch Audio (`VID_054C`):** при подключении DualSense по USB-C или `DS5Dongle` должен обнаружиться 4-канальный аудио-endpoint `Wireless Controller` (в выводе `probe-hid` MAC-адрес и серийный номер автоматически замаскированы по правилам Zero-PII).

---

## 4. Шаг 3 — Обязательные настройки Windows 11 для DualSense

1. **4-канальный звук USB-C (для нативной VCM аудио-хаптики):**
   - Откройте **Параметры → Система → Звук → Дополнительные параметры звука** (`mmsys.cpl`) → вкладка **Воспроизведение** → `Динамики (Wireless Controller)`.
   - Убедитесь, что устройство **включено** (но **НЕ** выбирайте его как основное устройство вывода по умолчанию, если играете в наушниках/колонках — иначе весь звук ПК пойдёт в геймпад).
   - Во вкладке **Дополнительно** оставьте формат **48 000 Гц** и при проблемах с WASAPI снимите галочку «Улучшения звука / Audio Enhancements».
2. **Микрофон контроллера (для `Click-Proof Mic DSP`):**
   - Откройте **Параметры → Конфиденциальность и защита → Микрофон** → включите «Доступ к микрофону» и «Разрешить классическим приложениям доступ к микрофону».
3. **Баг прошивки Sony «USB после Bluetooth» (тихая аудио-хаптика по кабелю):**
   - Если контроллер был спарен по Bluetooth, а затем подключён кабелем USB-C, прошивка Sony может не поднять 4-канальное USB-аудио.
   - **Решение:** зажмите кнопку **PS на 10 секунд** до полного выключения геймпада, затем снова подключите кабель USB-C и повторите `probe-hid`.
4. **Исключение конфликтов HID (Steam Input / DS4Windows / HidHide):**
   - В Steam отключите **Steam Input** для контроллеров PlayStation (или точечно в свойствах игр с нативным DualSense SDK / Direct-HID модами), иначе возможны двойные нажатия или `Access Denied` при открытии HID.
   - Внутри DualSense Bridge оставьте включённым **Dual-Connection Auto-Yield (`native_usb_yield`)**: по USB-C / `DS5Dongle` мост автоматически уступает HID и 4-ch WASAPI играм с нативным Sony PC SDK, а по Bluetooth включает игровой профиль + живую BT `0x32` хаптику.
5. **Брандмауэр Windows:**
   - Web UI (`127.0.0.1:8765`), DSX UDP (`127.0.0.1:6969`), CemuHook/DSU (`127.0.0.1:26760`) и гоночная телеметрия (`5300`, `20777`, `20778`, `4444`) слушают **строго `127.0.0.1` (loopback)** и не открывают доступ в локальную сеть или интернет.
6. **Опциональный автозапуск в системный трей Windows 11:**
   - Нажмите `Win + R` → `shell:startup` → создайте ярлык на `DualSenseBridge.exe` со строкой запуска:
     ```text
     "C:\Tools\DualSenseBridge\DualSenseBridge.exe" serve --minimized
     ```
     *(Если нужен гироскоп CemuHook/DSU для эмуляторов Cemu / Ryujinx / Dolphin — добавьте `--dsu-port 26760`.)*

---

## 5. Шаг 4 — Чек-лист первого теста на реальном железе (`BDM-060` + `DS5Dongle`)

После запуска `DualSenseBridge.exe` (или `py run.py serve` без `--mock`, когда физический геймпад подключён):

- [ ] **Вкладка 1 («Контроллер и Связь»):** определился реальный режим `USB` или `Bluetooth`, заряд батареи, отклик стиков и кнопок, на `Multi-Controller Hub (P1–P4)` виден слот P1.
- [ ] **Вкладка 1 → Power Guardian & Mute Deck (`F3`/`F4`):** проверена кнопка Mute (управление громкостью/микрофоном через Core Audio COM), проверено отключение BT кнопкой **«Отключить Bluetooth (без отвязки)»** (разрывает ACL, сопряжение в Windows 11 сохраняется).
- [ ] **Вкладка 2 («Trigger Lab» `F2`):** проверены пресеты `heavy_rifle` / `bow` и 10-зонный `<canvas>` редактор (фаервол `0xFC–0xFE` активен).
- [ ] **Вкладка 3 («Аудио-хаптика Live» `F1`/`F7`/`T2`/`T4`):**
  - Тест каналов `VCM L`, `VCM R`, `VCM Both` (и `USB Speaker L/R` по проводу) ощущается физически.
  - В блоке **«Захват процесса (Win11)»** выбран процесс запущенной игры → хаптика реагирует на игру и **не** реагирует на звук браузера/Discord.
  - Проверен режим `T2: Транзиенты + Center-Duck` и opt-in `T4` микро-щелчки триггеров VCM.
- [ ] **Вкладка 9 → Controller Health Lab (`F5`):** статус `IMU 0x05: Активна`, снят 36-секторный тест круговой ошибки стиков и сохранён Zero-PII паспорт.
- [ ] **Вкладка 4 («Racing Telemetry» / `F6` DSU):** при использовании `--dsu-port 26760` эмулятор видит гироскоп на `127.0.0.1:26760`.
- [ ] **Вкладка 5 и 6 («Игры» / «Mod Hub»):** нажатие **«↻ Обновить с GitHub»** успешно синхронизирует каталоги, read-only сканер находит установленные игры.

---

## 6. Разработка и пересборка `.exe` из репозитория на Windows 11

Если захотите разрабатывать, гонять тесты или пересобирать `.exe` на Windows 11:

1. Установите **Python 3.13 (64-bit, с `py` launcher)** и **Node.js 24 LTS** (для `node --check`).
2. Откройте PowerShell в корне репозитория:
   ```powershell
   py -3.13 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install --upgrade pip
   python -m pip install -e ".[dev,build]"
   ```
3. Полная проверка качества (совпадает с CI):
   ```powershell
   python run.py --version
   python run.py doctor --json
   python run.py probe-hid
   python -m pytest -q --cov-branch --cov-fail-under=95
   python -m ruff check src tests run.py scripts
   python -m mypy --strict --explicit-package-bases src tests run.py scripts
   Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
   ```
4. Пересборка автономного `DualSenseBridge.exe` с автоматическим live smoke-тестом (включая `/overlay`, `/api/health-lab/summary`, `/api/controllers`, `/api/wiretap/events`):
   ```powershell
   python scripts/build_exe.py
   ```
   Готовый файл появится в `dist\DualSenseBridge.exe`.
