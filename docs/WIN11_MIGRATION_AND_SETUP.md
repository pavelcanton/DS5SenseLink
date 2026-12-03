# Подготовка и переезд DualSense Bridge (`v0.6.4`) на Windows 11

Практическое руководство для переноса данных со старой системы (Windows 10) на чистую **Windows 11 (`Build >= 20348`, 23H2 / 24H2 / 25H2 / 26H2)**, первичной настройки и проверки всех функций `v0.6.4`, включая **Tray-Only HiDPI GUI `.exe` с `SingleInstanceMutex`**, поддержку ревизий **`BDM-010..BDM-060` (`CFI-ZCT2W`)** и read-only телеметрии **`DS5Dongle` (`0xF7`/`0xF8`/`0xF9` через `HidP_GetValueCaps`)**, Win11 Per-Process Loopback (`include_tree`/`exclude_tree` + deny-кэш `E_ACCESSDENIED`), маршрутизацию 3.5 мм наушников, gear-safe `A2T`, **Feel Playground** + 68×20 sparklines + VCM/A2T scopes + `theme_boot.js` + `<dialog>` + **OBS `/overlay` v2**, Cold Standby & **`Win32PowerEventsWatcher`**, **4-слотовый DSU**, **14-проверочный System Doctor** с 6 безопасными действиями и атомарные download-first обновления модов.

> **Принципы безопасности DualSense Bridge (`v0.6.4`):**
> - **Zero-Driver** — никаких драйверов ядра (`ViGEmBus`/`HidHide`) по умолчанию.
> - **Zero-Flash** — ни одной записи в NVS/EEPROM контроллера и никакой автопрошивки `DS5Dongle` (`0xF7`/`0xF8`/`0xF9` строго read-only через `HidP_GetValueCaps`, `0xF6`/`0xFA`/`0xFB` никогда не отправляются; Pico 2 W `ds5-bridge-v0.8.0.uf2` копируется вручную после проверки закреплённого SHA-256 `f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441`).
> - **Anti-Cheat Hygiene** — ноль `SendInput`, ноль инъекций DX/VK и **ноль `OpenProcess`** на процессах с античитами (**EAC, Riot Vanguard, BattlEye**) благодаря чистым Win11 COM-сенсорам (`IAudioSessionManager2` + `IAudioMeterInformation`), а при `E_ACCESSDENIED` (PPL) включается deny-кэш с безопасным автооткатом на System Loopback.
> - **Zero-PII** — локальные пути (`install_dir`, `target_dir`), имена пользователя/хоста, BT MAC-адреса, серийники, `csrf_token` и сырые WASAPI/PnP ID редактируются во всех выводах CLI (`doctor`, `probe-hid`, `ctl`), экспорте отчётов JSON/Markdown, REST/WS и логах.
> - **Win32 & Supply-Chain Hardening** — системные DLL загружаются строго из System32 (`LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800`), fail-closed проверки symlink/NTFS junction/reparse-точек (`IO_REPARSE_TAG_NAME_SURROGATE`), строгий CSP (`style-src 'self'`), правила `.semgrep/dualsense_invariants.yml`, хэш-закреплённый `requirements.lock` и строгая изоляция порта `3240` (не конфликтует с `RuDesktop` / сторонним `usbipd.exe`).

---

## 1. Что дополнительно открывается на Windows 11 (`v0.6.4`)

На Windows 10 (`Build < 20348`, например 22H2 `19045`) захват звука работает только в системном режиме (`System-Wide WASAPI Loopback`). После переезда на **Windows 11 (`Build >= 20348`, включая `26H2`)** автоматически разблокируются:

1. **Единый режим `⚡ Простой` + Plug-and-Play автоматика (`P1–P9`) на сенсорах Windows 11:**
   - **Zero-Reload `⚡ Простой | 🛠️ Pro` + zero-FOUC `theme_boot.js`:** переключение режимов (`?mode=simple|pro`), темы **`auto` / `dark` / `light`** (PS5 Minimal Dark & Light, WCAG 2.2 AA `>= 4.5:1` + **AAA `>= 7.29:1`** для графиков Trigger Lab `#curve-canvas` / `.painter-canvas` + `forced-colors`), доступные `<dialog>` подтверждения, **Feel Playground** (`🔫 Курок`, `🏹 Лук`, `🏎️ ABS`, `🌧️ Дождь`, `⏹ Стоп`), 68×20 sparklines на карточках режимов, живые **VCM/A2T scopes**, **OBS `/overlay` v2** (`strip`/`glass`/`minimal`, GPU-композитный пульс) и честный Cold Standby.
   - **Cold Standby Watchers, Sleep/Resume и `BDM-010..BDM-060` + `DS5Dongle` (`v0.6.4`):** наблюдатели `DeviceArrivalWatcher`, `DefaultAudioHijackWatcher` и конфликт-аудитор работают уже в Cold Standby; zero-HWND **`Win32PowerEventsWatcher`** (`PowerRegisterSuspendResumeNotification` + `WTSRegisterSessionNotification`) чисто переживает сон/пробуждение и блокировку сеанса Windows (плюс Dock Auto-Sleep); Feature `0x20` декодирует ревизию `BDM-010..BDM-060R/M/X` / Edge, а read-only `DS5Dongle` (`0xF7`/`0xF8`/`0xF9` через `HidP_GetValueCaps`) показывает прошивку, RSSI и конфликты настроек адаптера без единой записи во flash.
   - **`P1` + `P2` + `F7` Per-Process WASAPI Loopback (`include_tree` / `exclude_tree`, `E_ACCESSDENIED` deny-кэш и 3.5 мм наушники):** при запуске не-нативной игры мост изолирует звук **конкретной игры** (режим `include_tree` или `exclude_tree` — отсекая Discord/браузер) **без `OpenProcess`** на античит-играх; процессы с `E_ACCESSDENIED` (PPL) попадают в deny-кэш с мгновенным автооткатом на System Loopback (и восстановлением при выходе из игры); при подключении 3.5 мм гарнитуры включается passthrough по ch1–2 USB 4-ch (без гарнитуры ch1–2 обнуляются для чистой VCM-хаптики); при выходе на рабочий стол или `native_usb_yield` захват ставится на паузу (`0%` CPU).
   - **`P3` Однопортовая телеметрия и 4-слотовый авто-DSU:** открывается только порт активного гоночного симулятора (`0` лишних сокетов, каталог расширен до 13 симуляторов — включая ETS2, ATS, DiRT Rally 2.0 и EA SPORTS WRC), а при запуске любого из **7 эмуляторов** (**Cemu, Dolphin, Ryujinx, yuzu, Eden, Citron, RPCS3**) автоматически стартует **4-слотовый** локальный CemuHook/DSU (`127.0.0.1:26760`, `DSU_MAX_SLOTS = 4`).
   - **`P4` HiDPI Русский трей, живой наблюдатель конфликтов (`IMMNotificationClient`) и автозапуск:** HiDPI-рендерер трея под Windows 11 (6 визуальных статусов, светлая/тёмная панель задач, русское меню), тихие шарики (`NIF_INFO | NIIF_RESPECT_QUIET_TIME`), компактный бейдж `ПК готов ✓` / `⚠ Внимание` и безопасный автозапуск `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (порт `3240` заблокирован).
2. **Умная библиотека игр (`87` игр / `27` модов), 9 лаунчеров, Свои папки и атомарные download-first обновления (`P5–P8`, `v0.6.4`):**
   - **9 read-only Zero-PII лаунчеров:** **Steam, Epic Games, Rockstar Games, Xbox / Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net** + **Standalone / Свои локальные папки игр** (`📁 Папки игр`, глубина `<= 3`, защита от системных каталогов, `AppData\LocalLow`, UNC, симлинков и NTFS junction) + **`+ Своя игра`**.
   - **Обучение неизвестных игр (`P6`)**, проактивные предложения DualSense-модов с кнопкой **«Не напоминать»**, видимые чипы зависимостей **`Требует:`**, проверка целостности файлов после патчей (`verify_installed_health()`), **атомарные download-first обновления (`mods/_installer_update_tx.py`)** с проверкой архива и SHA-256 *до* удаления старой версии, защитой от краша, пакетной установкой, откатом и fail-closed проверкой NTFS junction, сохранение **`direct_hid_yield_games`** в `easy_prefs.json` и **NexusMods Dropzone** (`*-<ID>-*.zip`).
3. **Оптимизации планировщика Windows 11 (`PERF-02`, `PERF-09`), Gear-Safe A2T, System Doctor (14 проверок) и Couch Mode (`P10–P11`):**
   - Автоматический обход **Windows 11 EcoQoS** (`15×` точнее таймеры `asyncio`) + приоритет **MMCSS `AVRT_PRIORITY_HIGH`** + событийный WASAPI render `EVENTCALLBACK` (`-73.5%` задержки) + планарный **`T2` M/S Center-Duck & Transient Shaper** + **`T4` Trigger-Sync VCM Micro-Detents** + **gear-safe `A2T`** (`release_safe_gate=True`, `require_ads_l2`) + **`FEAT-05` Per-Profile `haptics_dsp`**.
   - **Zero-PII System Doctor (14 проверок + 6 allowlisted действий + JSON/Markdown экспорт)** для быстрой проверки и диагностики окружения Windows 11 без утечки персональных данных.
   - **Режим «Управление с дивана» (`P10` Mute-hold аккорды + `P11` навигация UI геймпадом) принудительно ВЫКЛЮЧЕН по умолчанию** — включается исключительно вручную через интерактивную кнопку-справку `🛋️ Управление с дивана` (ноль `SendInput`, блокируется при `yield_active`, а `P11` дополнительно защищена `!document.hasFocus()`).

---

## 2. Шаг 1 — Подготовка и бэкап ДО переустановки ОС (на Windows 10)

### 2.1. Где хранятся ваши данные
В автономной сборке `DualSenseBridge.exe` пользовательские данные хранятся в папке:
- `%LOCALAPPDATA%\DualSenseBridge` (или в каталоге, заданном переменной `DUALSENSE_DATA_DIR`)
  - `profiles/` — пользовательские профили триггеров и рецепты
  - `catalogs/` — ваши добавленные/обученные игры (`user_games.json`), список пользовательских папок сканирования (`user_scan_dirs.json`), настройки скрытых уведомлений и сохранённый список `direct_hid_yield_games` (`easy_prefs.json`), свои моды и кэш каталогов (`synced_mods.json` автоматически вливает UX-поля и совпадающий `pinned_sha256` из встроенного каталога)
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
- Если используете аппаратный донгл **`Raspberry Pi Pico 2 W` (`awalol/DS5Dongle v0.8.0`)**, прошивка `ds5-bridge-v0.8.0.uf2` (`SHA-256: f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441`) хранится внутри самого Pico 2 W — перепрошивать его при смене Windows не требуется. Для первичной прошивки (строго вручную, **Zero-Flash**): зажмите кнопку `BOOTSEL` на Pico 2 W при подключении к USB до появления диска `RP2350` / `RPI-RP2`, сверьте SHA-256 файла `ds5-bridge-v0.8.0.uf2` и скопируйте его на диск; для сопряжения DualSense зажмите **`PS + Create/Share`**, затем коротко нажмите **`BOOTSEL`** на Pico 2 W (сканирование 30с; веб-настройка: `ds5-0.8.awalol.eu.org`).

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

На что обратить внимание в выводе `doctor` (**14 read-only проверок**) на Windows 11:
- **OS Build:** `>= 20348` (например, `22631` Win11 23H2, `26100` Win11 24H2 или **`26300` Win11 26H2**) → должно показать статус `OK` для **Per-Process WASAPI Loopback (`F7`, режимы `include_tree` / `exclude_tree`)**.
- **Port 3240:** проверка строго пассивная (`iphlpapi.dll` из System32) — если установлен `RuDesktop` / `usbipd`, порт `3240` остаётся нетронутым, а DualSense Bridge использует только loopback-порты `8765` (Web UI), `6969` (DSX UDP) и опционально `26760` (4-слотовый CemuHook/DSU).
- **USB 4-ch Audio (`VID_054C`), Микрофон, `DS5Dongle` и `FEAT-01` Conflict Auditor:** при подключении DualSense по USB-C или `DS5Dongle` проверяются 4-канальный endpoint `0x0033` (`DUALSENSE_HAPTICS_ENDPOINT_HEALTH`), уровень микрофона DualSense (`DUALSENSE_MIC_ZERO_VOLUME`), готовность и read-only телеметрия адаптера (`DS5_DONGLE_READINESS`), отсутствие перехвата звука по умолчанию (`AUDIO_DEFAULT_HIJACK`), конфликты Steam Input в локальных VDF (`STEAM_INPUT_CONFLICT`), конкурирующие HID-утилиты (`COMPETING_HID_APPS`) и `SPECIAL_K_PADWAVE_CONFLICT` — строго в режиме Zero-PII, с 6 безопасными действиями в UI и экспортом отчёта (`ctl doctor --markdown` / JSON).

---

## 4. Шаг 3 — Обязательные настройки Windows 11 для DualSense

1. **4-канальный звук USB-C (для нативной VCM аудио-хаптики):**
   - Откройте **Параметры → Система → Звук → Дополнительные параметры звука** (`mmsys.cpl`) → вкладка **Воспроизведение** → `Динамики (Wireless Controller)`.
   - Убедитесь, что устройство **включено**, но **НЕ** выбрано как устройство вывода по умолчанию (иначе весь звук ПК пойдёт в геймпад — в `v0.6.0` `IMMNotificationClient` предупредит об этом тихим уведомлением и кнопкой `ms-settings:sound`).
   - Во вкладке **Дополнительно** оставьте **48 000 Гц** и при проблемах с WASAPI отключите «Улучшения звука / Audio Enhancements».
2. **Микрофон контроллера (для `Click-Proof Mic DSP`):**
   - Откройте **Параметры → Конфиденциальность и защита → Микрофон** → включите «Доступ к микрофону» и «Разрешить классическим приложениям доступ к микрофону».
3. **Баг прошивки Sony «USB после Bluetooth» (тихая аудио-хаптика по кабелю):**
   - Если контроллер был спарен по Bluetooth, а затем подключён кабелем USB-C, прошивка Sony может не поднять 4-канальное USB-аудио.
   - **Решение:** зажмите кнопку **PS на 10 секунд** до полного выключения геймпада, затем снова подключите USB-C и повторите `probe-hid`.
4. **Исключение конфликтов HID (Steam Input / DS4Windows / HidHide):**
   - В Steam отключите **Steam Input** для контроллеров PlayStation (в Простом режиме на карточке проблемной игры доступна кнопка копирования `steam://nav/games/details/<AppID>`).
   - Оставьте включённой **«Автоподстройку под игры»**: по USB-C / `DS5Dongle` мост автоматически уступает HID и 4-ch WASAPI играм с нативным Sony PC SDK (`native_usb_yield`), а по Bluetooth включает профиль + BT `0x32` хаптику.
5. **Брандмауэр Windows:**
   - Web UI (`127.0.0.1:8765`), DSX UDP (`127.0.0.1:6969`), CemuHook/DSU (`127.0.0.1:26760`) и гоночная телеметрия (`5300`, `20777`, `20778`, `4444`) слушают **строго `127.0.0.1` (loopback)**, причём `P3` открывает сокет только на время запущенного симулятора или эмулятора.
6. **Автозапуск в HiDPI системный трей Windows 11 (`v0.6.4`, Tray-Only GUI + `SingleInstanceMutex`):**
   - **Рекомендуемый способ (в 1 клик):** включите чекбокс **«Запуск с Windows»** прямо в режиме **⚡ Простой** — DualSense Bridge безопасно зарегистрирует запуск в `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (без прав администратора, с блокировкой порта `3240`). Двойной клик по `DualSenseBridge.exe` тихо запускает мост в HiDPI трее без чёрного окна консоли, а повторный двойной клик перехватывается через `SingleInstanceMutex` и просто открывает панель `http://127.0.0.1:8765`.
   - **Альтернатива вручную (`Win + R` → `shell:startup`):** ярлык на `DualSenseBridge.exe`:
     ```text
     "C:\Tools\DualSenseBridge\DualSenseBridge.exe" serve --minimized
     ```
     *(Эмуляторы Cemu / Ryujinx / Dolphin / yuzu / Eden / Citron / RPCS3 подхватывают 4-слотовый DSU `:26760` автоматически через `P3`, либо можно явно добавить `--dsu-port 26760`.)*

---

## 5. Шаг 4 — Чек-лист первого теста на реальном железе (`BDM-010..BDM-060` + `DS5Dongle`)

После запуска `DualSenseBridge.exe` (или `py run.py serve` без `--mock`, когда физический геймпад подключён):

- [ ] **Режим `⚡ Простой` (открывается по умолчанию на `/`):**
  - В карточке «Ваш DualSense» отобразилось подключение (`USB-C / DS5Dongle` или `Bluetooth`), ревизия платы (`BDM-010..BDM-060` / Edge из Feature `0x20`), заряд батареи, живой адаптивный SVG, проценты хода L2/R2 и декодированные упоры `FEAT-04` (`S0..S9`), а карточка **DS5Dongle (Pico 2 W)** показала корректный статус и read-only телеметрию (`0xF7`/`0xF8`/`0xF9` при подключённом донгле).
  - Переключатель тем **`🌙 / ☀️`** (`theme_boot.js`, `auto`/`dark`/`light`) и переключатель **`⚡ Простой | 🛠️ Pro`** работают мгновенно без перезагрузки страницы, без FOUC и без разрыва WebSocket.
  - Проверены 5 режимов ощущений с 68×20 sparklines (`Авто / Шутер / Гонки / Сюжет / Эко`), **Feel Playground** (`🔫 Курок`, `🏹 Лук`, `🏎️ ABS`, `🌧️ Дождь`, `⏹ Стоп`), 2 слайдера силы, кнопка **`⚡ Тест в руках`** и CLI-команды `DualSenseBridge.exe ctl easy preset fps --triggers 85 --haptics 75`, `ctl overlay-url --layout strip --theme glass`, `ctl doctor --markdown`.
  - В блоке **«Мои игры и DualSense-моды»** найдены игры из установленных лаунчеров (или добавлена локальная папка через `📁 Папки игр`); кнопка **`🛋️ Управление с дивана`** по умолчанию находится в состоянии `(выкл)` и открывает шпаргалку комбинаций до включения `P10`/`P11`.
- [ ] **Режим `🛠️ Pro` (`/?mode=pro`) → Вкладка 1 («Контроллер и Связь»):** проверен `Multi-Controller Hub (P1–P4)`, `Power Guardian & Mute Deck (F3/F4)`, реакция на сон/пробуждение (`Win32PowerEventsWatcher`) и чистый ACL-разрыв Bluetooth (`IOCTL_BTH_DISCONNECT_DEVICE`, без удаления сопряжения).
- [ ] **Pro → Вкладка 2 («Trigger Lab» `F2` + `FEAT-04`):** проверены пресеты `heavy_rifle` / `returnal_dual_stage`, 10-зонный `<canvas>` (с undo/шаблонами), рецепты `DSB1:`, release-gated ADS `L2→R2` (`r2 < 16`) и **OBS `/overlay` v2** (`strip`/`glass`/`minimal`).
- [ ] **Pro → Вкладка 3 («Аудио-хаптика Live» `F1`/`F7`/`T2`/`T4`/`P1`/`P2`):** тест каналов `VCM L / R / Both` и `USB Speaker L / R` ощущается физически; проверены маршрутизация 3.5 мм наушников, живые осциллографы **VCM / A2T**, gear-safe `A2T` (`release_safe_gate=True`) и Win11 `F7` Per-Process Loopback (`include_tree` / `exclude_tree` с автооткатом при `E_ACCESSDENIED`).
- [ ] **Pro → Вкладка 9 → System Doctor (14 проверок) и Controller Health Lab (`F5`):** проверен Zero-PII экспорт отчёта Doctor (JSON/Markdown) и безопасные действия; в Health Lab статус `IMU 0x05: Активна`, снят 36-секторный тест круговой ошибки стиков и сохранён Zero-PII паспорт.
- [ ] **Pro → Вкладка 4 («Racing Telemetry» / 4-Slot `F6` DSU) и Вкладки 5–6 («Игры» / «Mod Hub»):** при запуске гоночного симулятора / эмулятора `P3` открывает нужный порт, а Mod Hub синхронизируется с GitHub, проверяет здоровье установленных модов после патчей, обновляет атомарно (download-first с защитой NTFS junction) и поддерживает NexusMods Dropzone `.zip`.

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
3. Полная проверка качества (совпадает с CI — **1 508 тестов**, `>= 95%` branch+stmt coverage, **184** Python-файла, **16/16** JS-модулей, **0** находок Semgrep + `.semgrep/dualsense_invariants.yml`, `pip-audit` по `requirements.lock` и **0** runtime-циклов импорта):
   ```powershell
   python run.py --version
   python run.py doctor --json
   python run.py probe-hid
   python -m pytest -q --cov-branch --cov-fail-under=95
   python -m ruff check src tests run.py scripts
   python -m mypy --strict --explicit-package-bases src tests run.py scripts
   Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
   ```
4. Пересборка автономного `DualSenseBridge.exe` с автоматическим live smoke-тестом (включая Simple/Pro UI, `/api/easy/status`, `/overlay`, `/api/health-lab/summary`, `/api/controllers`, `/api/wiretap/events`):
   ```powershell
   python scripts/build_exe.py
   ```
   Готовый файл появится в `dist\DualSenseBridge.exe`.
