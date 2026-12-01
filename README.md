# DualSense Bridge

**🇷🇺 Русский** | [🇬🇧 English](README.en.md)

[![CI](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Status: v0.6.3](https://img.shields.io/badge/Status-v0.6.3-0070f3.svg)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.6.3)

> [!NOTE]
> **Статус `v0.6.3` (Готовность к прибытию железа: Hot-Plug Watchers & Hardware Deck, Фикс Dead-PID Loopback, Pico 2 W `DS5Dongle v0.8.0` SHA-256, Атомарный Smart-Install & Persistent Yield, Честный Standby в Simple/Pro/Tray/`/overlay`, Light Theme AAA, Windows 11 26H2 Verified):**
> - **Новое в `v0.6.3`:**
>   - **Полная готовность к подключению физического DualSense (Hot-Plug & Audio):** при старте без геймпада в Standby и последующем подключении DualSense автоматически поднимаются Win32 hot-plug watchers (`DeviceArrivalWatcher`, `DefaultAudioHijackWatcher`), обновляется Core Audio пульт **Hardware Control Deck**, снимается заморозка проверки конфликтов, очищается устаревший статус подключения при извлечении USB во время `yield_active` и подключены тихие уведомления трея.
>   - **Фикс Win11 Per-Process Loopback (`F7` + `P2`) и охрана `r2 >= 16`:** устранён lock на завершённом (dead) PID процесса-игры и защищён ручной пин процесса; отключение `auto_adapt=False` теперь уважает защиту от рывка при нажатом курке `r2 >= 16`, а WASAPI/DSX UDP логи и ответы дополнительно очищены от хост-PII.
>   - **Pico 2 W `DS5Dongle v0.8.0` (`ds5-bridge-v0.8.0.uf2` + SHA-256 + инструкция сопряжения):** карточка адаптера отображает файл `ds5-bridge-v0.8.0.uf2`, закреплённый `SHA-256` (`f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441`, сохраняется даже поверх кэша `synced_mods.json` на том же релизе), состояния `Pico 2 W (не BOOTSEL)` / одновременного USB+BOOTSEL, прямую ссылку GitHub Releases `v0.8.0` и подсказку сопряжения (`PS + Create/Share`, затем клик `BOOTSEL` на Pico 2 W; веб-настройка `ds5-0.8.awalol.eu.org`).
>   - **Атомарный Smart-Install/Reinstall, Persistent `direct_hid_yield_games` и защита REST:** установка, восстановление и обновление модов проходят предварительную проверку архива и SHA-256 до записи на диск с откатом при сбое; список `direct_hid_yield_games` сохраняется в `easy_prefs.json` и автоматически очищается при откате мода; закрыты обходы коллизий регистра каталога и гонки стейджинга.
>   - **Честный Standby везде (Simple, Pro, Трей, `/overlay`), `+ Своя игра`, NexusMods Dropzone и Light AAA:** `/overlay` в Standby честно показывает `OFFLINE`, `BAT —` и `#334155`; **`⚡ Тест в руках`** возвращает честный русский тост `no_controller` вместо фейкового импульса; в Pro Standby убраны REST-мерцания в Multi-Pad и Health Lab, 6 кнопок **Actuator Bench** заблокированы с русским статусом ожидания, а Tab 3 Audio/Channel Test не утекает словом `"mock"`; **`+ Своя игра`** сразу отображается с бейджем `Вручную`, командой `DualSenseBridge.exe ctl easy preset` и кнопкой **`Удалить`**; **NexusMods Dropzone** заполняется из `/api/mods/catalog` даже при 0 найденных игр и допускает повторный выбор того же `.zip`; графики `#curve-canvas` и `.painter-canvas` в светлой теме имеют контраст **WCAG AAA (`>= 7.29:1`)**.
> - **Основа `v0.6.2` / `v0.6.1` / `v0.6.0`:** автономный **Tray-Only `.exe`** без чёрного окна `cmd` (`GUI Subsystem`, single-instance reopen), спокойный режим **«Простой»** по умолчанию (PS5 Minimal **Dark & Light**, бесшовное переключение **`⚡ Простой | 🛠️ Pro`** без перезагрузки, глоссарий **`❓ Помощь`** и подсказки Pro-вкладок, живой SVG DualSense, 5 режимов, 2 слайдера, Smart Game & Mod Hub с `⭐ Рекомендуем`, видимыми зависимостями **`Требует:`**, `Профиль: Вестерн (RDR2)`, отзывами и свёрнутой секцией **`🔧 Вспомогательные загрузчики`**, автоматика **`P1–P9`** и opt-in **Couch Mode `P10–P11`**) + полная 9-вкладочная студия **Pro** (Feature Waves 1–5: `F1`–`F8`, `T1`–`T4`, `A2T`, `PERF-01..09`, `FEAT-01..05`). Автономный **`DualSenseBridge.exe`** (`14.99 MiB`) собирается и проверяется на **Windows 11 26H2**.
>
> **Качество и безопасность (`v0.6.3`):** **1 317** unit/fuzz/concurrency/E2E и EXE-packaging тестов (`>= 95%` комбинированного покрытия строк и веток, включая **Hypothesis** fuzzing, многопоточный стресс конкурентности и живой headless **Edge Playwright E2E** по реальному `.exe`), **0** ошибок `ruff`, **0** ошибок `mypy --strict` (**154** файла), **12/12** `node --check` JS-модулей OK, **0** находок Semgrep, соответствие **WCAG 2.2 AA / AAA** (`>= 4.5:1` в тёмной и светлой темах + `forced-colors`) и строгому **CSP** (`0` `.style.*` / `innerHTML`), строгая политика **Zero-Driver / Zero-Flash / Zero-PII** и нулевой `OpenProcess` для античитов. Физическая проверка на реальном железе **`BDM-060` (`CFI-ZCT2W`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`)** ещё впереди — отчёты и Pull Request'ы приветствуются! См. [CONTRIBUTING.md](CONTRIBUTING.md).

| ⚡ Простой режим — PS5 Minimal Dark (по умолчанию) | ☀️ Простой режим — PS5 Minimal Light (WCAG 2.2 AA) |
| :---: | :---: |
| [![DualSense Bridge — Простой режим (Тёмная тема)](docs/screenshots/easy_mode_dark.png)](docs/screenshots/easy_mode_dark.png) | [![DualSense Bridge — Простой режим (Светлая тема)](docs/screenshots/easy_mode_light.png)](docs/screenshots/easy_mode_light.png) |

<p align="center">
  <sub><em>Единый интерфейс <code>v0.6.3</code> (снято с собранного <code>dist/DualSenseBridge.exe</code>): честный старт <strong>⚡ Простой</strong> без подключённого геймпада (чистый топбар без <code>WS: подключено</code> и <code>MOCK</code>, карточка <code>DS5Dongle v0.8.0</code> с <code>ds5-bridge-v0.8.0.uf2</code>, кнопкой <code>🔄 Проверить адаптер</code> и инструкцией сопряжения, 5 пресетов, 2 слайдера и раскрытая карточка RDR2 с кнопкой <code>Профиль: Вестерн (RDR2)</code>, <code>⭐ Рекомендуем</code>, видимыми зависимостями <code>Требует:</code>, отзывами игроков и свёрнутой секцией загрузчиков) и мгновенное переключение в <strong>🛠️ Pro</strong> без перезагрузки (<code>?mode=simple|pro</code>). Снято локально в режиме честного Standby (<code>explicit_mock=False</code>, 0 PII).</em></sub>
</p>

---

Открытый модульный софт-переходник (MIT) и локальная панель управления **Simple («Простой») + Pro** для **Sony DualSense / DualSense Edge** на **Windows 10 / 11** (провод **USB-C / `DS5Dongle`** и беспроводной **Bluetooth**):

- **Единый интерфейс `⚡ Простой | 🛠️ Pro` и темы `🌙 / ☀️`:** переключение режимов без перезагрузки и разрыва WebSocket (`?mode=simple|pro`), PS5 Minimal **Dark & Light** (WCAG 2.2 AA `>= 4.5:1` + `forced-colors`), умное ожидание геймпада + 3-состояния **`DS5Dongle` (Pico 2 W `VID_2E8A`)**, живой адаптивный SVG (Lightbar, ход L2/R2 `%` + `FEAT-04` упоры `S0..S9`), **5 атомарных режимов ощущений** (`Авто`, `Шутер`, `Гонки`, `Сюжет`, `Эко`), **2 слайдера силы** (`0–100%`), безопасный **`⚡ Тест в руках`** и рецепты **`DSB1:`** (`#recipe=DSB1:...`).
- **Полуавтоматика Plug-and-Play (`BUG-1..3`, `P1–P9`):** авто-старт/пауза Live-хаптики (`0%` CPU в простое), событийный Win11 hot-plug (`cfgmgr32.dll!CM_Register_Notification`, без HWND) + промоушен BT→USB/`DS5Dongle`, поиск активных аудио-сессий через чистый COM (`IAudioSessionManager2` + `IAudioMeterInformation` — **ноль `OpenProcess`** на играх с EAC/Vanguard/BattlEye!), Win11 `IMMNotificationClient` детектор перехвата звука, тихие системные уведомления (`NIF_INFO | NIIF_RESPECT_QUIET_TIME`), автозапуск `HKCU\...\Run`, однопортовая авто-телеметрия гонок и авто-DSU `:26760` для **7 эмуляторов**.
- **9 read-only Zero-PII лаунчеров + Свои локальные папки игр (`P5–P8`):** **Steam, Epic Games, Rockstar Games, Xbox / Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net** + **Standalone / пользовательские папки игр** (глубина `<= 3`, защита от системных папок, UNC, симлинков и NTFS junction), **83 игры** и **27 записей Mod Hub** (с бейджами `⭐ Рекомендуем`, подробным описанием фич, сводками отзывов и отдельной секцией вспомогательных загрузчиков), обучение неизвестных игр в 1 клик (`P6`), проактивные предложения DualSense-модов с кнопкой **«Не напоминать»**, проверка целостности модов после патчей игр, атомарные обновления с откатом и **NexusMods Drag-and-Drop Dropzone** (`*-<ID>-*.zip`).
- **Режим «С дивана» (`P10` аккорды Mute-hold + `P11` навигация геймпадом) — СТРОГО ВЫКЛ ПО УМОЛЧАНИЮ:** обе функции принудительно отключены из коробки и включаются **только через интерактивную кнопку-справку `🛋️ Управление с дивана`** (ноль `SendInput`, автоматическая блокировка при `yield_active` и строгий гард `!document.hasFocus()` для навигации UI).
- **Полная 9-вкладочная студия Pro (Waves 1–5):** 10-зонный `<canvas>` **Trigger Lab (`F2`)** + `A2T` + ADS `L2→R2` (`FEAT-04`), **Live Audio-to-Haptics Pro (`F1`, `F7` Win11 Per-Process, `T2` DSP, `T4` Micro-Detents)**, **Multi-Pad P1–P4 (`T3`)**, **Hardware Control Deck & Edge (`F3`)**, **Power Guardian (`F4`)**, **Health Lab & Zero-PII Passport (`F5`)**, **CemuHook/DSU (`F6`)**, **OBS HUD (`/overlay`, `T1`)**, **DSX UDP 6969 + Wiretap (`F8`)** и headless CLI-пульт **`ctl`** (включая `ctl easy preset`).

Запускается **сразу** на Python 3.11+ (проверено на **Python 3.13** через `py`) без сторонних C/аудио-библиотек, без установки драйверов ядра, без записи в NVS/EEPROM контроллера, без изменения системных служб и без конфликта с локальными USB/IP-службами (например, `RuDesktop` `usbipd.exe` на TCP-порту `3240`).

---

## Быстрый старт

```powershell
# 0. Установка зависимостей (или editable-установка)
py -m pip install -e .

# 1. Read-only диагностика ПК (Windows 10/11 WASAPI loopback, порт 3240, конфликт-аудитор, BT, HID, Audio)
py run.py doctor

# 2. Поиск подключённых DualSense HID и аудио-устройств
py run.py probe-hid

# 3. Тест генерации адаптивного триггера с выводом сырого HID HEX
py run.py trigger-test --preset heavy_rifle --side right --mock

# 4. Запуск Web-панели (по умолчанию ⚡ Простой режим на 127.0.0.1:8765; Pro: /?mode=pro) + DSX UDP :6969
py run.py serve --mock

# 5. Расширенный запуск: системный трей Windows, свёрнутый старт и CemuHook/DSU UDP :26760
py run.py serve --mock --tray --dsu-port 26760
py run.py serve --minimized --dsu-port 26760   # --minimized автоматически включает --tray и --no-browser

# 6. Headless CLI-пульт (Stream Deck / Steam / Playnite / хоткеи) — в т.ч. пресеты Простого режима
dualsense-bridge ctl easy preset auto
dualsense-bridge ctl easy preset fps --triggers 85 --haptics 75
dualsense-bridge ctl easy preset race
dualsense-bridge ctl easy preset story
dualsense-bridge ctl easy preset eco
```

**Основные флаги `serve`:** `--host 127.0.0.1` (только loopback), `--port 8765`, `--udp-port 6969` (`0` — выкл.), `--dsu-port 0` (включается вручную или автоматически при запуске эмулятора через `P3`; порт `3240` жёстко запрещён для `--port`, `--udp-port` и `--dsu-port`), `--mock`, `--wire-mode {usb,bluetooth}`, `--no-browser`, `--tray`, `--minimized`.

*(Также работает через `$env:PYTHONPATH = "src"; py -m dualsense_bridge ...` или командой `dualsense-bridge ...` после `py -m pip install -e .`. Когда физический DualSense подключён по USB-C, `DS5Dongle` или Bluetooth, уберите `--mock` — адаптер автоматически откроет нативный Win32 HID интерфейс.)*

### Автономный Windows `.exe` (`DualSenseBridge.exe`)

Готовый бинарник без установки Python публикуется в [GitHub Releases (`v0.6.3`)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.6.3) вместе с `SHA256SUMS.txt` и включает весь стек Simple/Pro UI, обновления `v0.6.3` (полная готовность к прибытию железа: hot-plug Win32 watchers & Hardware Control Deck, фикс dead-PID Process Loopback, `DS5Dongle v0.8.0` `ds5-bridge-v0.8.0.uf2` + SHA-256, атомарный smart-install/reinstall и persistent `direct_hid_yield_games`, честный Standby в Simple/Pro/Tray/`/overlay`, `+ Своя игра` & Nexus Dropzone, Light Theme AAA), Tray-Only GUI без `cmd`, Plug-and-Play `P1–P11` и Feature Waves 1–5.

- **Двойной клик по `DualSenseBridge.exe` (zero-`cmd`, только системный трей):** запускается как нативное GUI-приложение Windows (`IMAGE_SUBSYSTEM_WINDOWS_GUI`, без чёрного окна консоли!), помещает иконку в системный трей (`serve --tray`), поднимает локальную Web-панель (`http://127.0.0.1:8765` в спокойном режиме **⚡ Простой**) + DSX UDP `6969` и автоматически открывает браузер. **Повторный двойной клик** при уже работающем мосте обнаруживает живой локальный экземпляр, просто открывает панель в браузере и завершается без ошибки и дублей. При отсутствии физического контроллера оба режима (`Simple` и `Pro`) честно стартуют в ожидании с опциональным `Demo / Mock`. Данные сохраняются в `%LOCALAPPDATA%\DualSenseBridge` (или `DUALSENSE_DATA_DIR`).
- **Запуск из терминала с флагами** (автоматически подключает вывод к родительской консоли PowerShell/CMD без `OpenProcess`):
  ```powershell
  .\DualSenseBridge.exe --version
  .\DualSenseBridge.exe doctor --json
  .\DualSenseBridge.exe probe-hid
  .\DualSenseBridge.exe sync-catalogs
  .\DualSenseBridge.exe serve --mock --port 8765 --no-browser
  .\DualSenseBridge.exe serve --tray --minimized --dsu-port 26760
  .\DualSenseBridge.exe ctl status --json
  .\DualSenseBridge.exe ctl easy preset fps --triggers 85 --haptics 75
  .\DualSenseBridge.exe ctl trigger apply --side right --preset returnal_dual_stage
  ```
  *(Переменные окружения: `DUALSENSE_MOCK=1`, `DUALSENSE_NO_BROWSER=1`, `DUALSENSE_NO_PAUSE=1`, `DUALSENSE_DATA_DIR`.)*
- **Сборка и живой smoke-тест из исходников:**
  ```powershell
  py -m pip install -e ".[build]"
  py scripts/build_exe.py        # собирает dist/DualSenseBridge.exe и прогоняет CLI/HTTP/CSRF/WS smoke-тесты
  py scripts/build_exe.py --onedir
  py scripts/build_exe.py --smoke-only
  ```

---

## Скриншоты интерфейса (`Simple` и `Pro Lab`)

> Все 14 скриншотов сняты локально (`0` ошибок консоли/CSP, `0` PII): **Simple Mode (`v0.6.3`)** в тёмной и светлой темах выше снят на собранном `DualSenseBridge.exe` в честном режиме ожидания (`explicit_mock=False`), а **Pro-вкладки (`/?mode=pro`)** + прозрачный **OBS HUD (`/overlay`)** ниже — во встроенном `Mock`-симуляторе (`DualSenseBridge.exe serve --mock`). Нажмите на любое изображение для просмотра в полном размере.

| Pro: Контроллер и Связь (`/?mode=pro`, обновлённый Topbar) | Pro: Trigger Lab (`F2` 10-зонный `<canvas>`, A/B, `DSB1:`) |
| :---: | :---: |
| [![Pro Overview](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) |

| Pro: Live Audio-to-Haptics (WASAPI / BT `0x32` + Mic DSP) | Pro: Power Deck, Edge (`F3`), Guardian (`F4`) & Multi-Pad (`T3`) |
| :---: | :---: |
| [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) | [![Power Deck & Multi-Pad](docs/screenshots/power_deck_multipad.png)](docs/screenshots/power_deck_multipad.png) |

| Pro Audio Lab (`F1` микшер + Тест, `A2T`, `F7` Win11, `T2`, `T4`) | Racing Telemetry (`F8-Sim`) & CemuHook/DSU (`F6`) |
| :---: | :---: |
| [![Pro Audio Lab](docs/screenshots/pro_audio_lab.png)](docs/screenshots/pro_audio_lab.png) | [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) |

<details>
<summary><strong>Ещё вкладки Pro и режимы: Controller Health Lab, DSX UDP + F8-Wiretap, OBS HUD, Игры и Профили, Mod Hub, Гайд покупки</strong></summary>

<br />

| Controller Health Lab & Zero-PII Passport (`F5`, Read-Only) | Прозрачный OBS Browser Source HUD (`/overlay`, `T1` + `FEAT-04`) |
| :---: | :---: |
| [![Controller Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

| DSX Legacy UDP 6969 + F8-Wiretap Inspector (HID Diff / Арбитраж) | Игры и Профили (83 игры + 9 лаунчеров + Свои папки + GitHub Sync) |
| :---: | :---: |
| [![DSX UDP 6969 & Wiretap](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![Игры и Профили](docs/screenshots/games.png)](docs/screenshots/games.png) |

| Mod Hub (27 записей, SHA-256, проверка после патча, откат) | Гайд покупки DualSense (`BDM-060` / `AK8CFIZCT2`) |
| :---: | :---: |
| [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) | [![Гайд покупки DualSense](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png) |

<sub><em>Примечание о приватности: вкладка <strong>System Doctor</strong> (read-only диагностика локального ПК, также доступна через <code>py run.py doctor</code>) намеренно исключена из галереи, чтобы не публиковать локальную конфигурацию хоста. На скриншоте <strong>Controller Health Lab</strong> показана исключительно Zero-PII карточка диагностики контроллера без данных хоста.</em></sub>

</details>

---

## Что нового в `v0.6.3`, `v0.6.2` и `v0.6.0` — Готовность к железу, Simple («Простой») UI и Plug-and-Play

### 0. Готовность к прибытию железа, `DS5Dongle v0.8.0`, Честный Standby и Light AAA (`v0.6.3` + `v0.6.2`)
- **Hot-Plug Win32 Watchers, Hardware Deck и Dead-PID Loopback (`v0.6.3`):** при горячем подключении DualSense после старта в Standby автоматически поднимаются `DeviceArrivalWatcher` и `DefaultAudioHijackWatcher`, обновляется Core Audio пульт **Hardware Control Deck**, снимается заморозка проверки конфликтов, очищается устаревший флаг `is_connected=True` при отключении USB во время `yield_active`, а уведомления трея подключены через `set_tray_notifier()`. В `P2` + Win11 `F7` исправлен dead-PID lock и приоритет ручного пина процесса; отключение `auto_adapt=False` соблюдает защиту `r2 >= 16`.
- **Pico 2 W `DS5Dongle v0.8.0` (`ds5-bridge-v0.8.0.uf2`) + SHA-256 + инструкция сопряжения (`v0.6.3` + `v0.6.2`):** пассивный детектор (строго **Zero-Flash**) распознаёт `RPI-RP2` / `RP2350` (`VID_2E8A`), различает `Pico 2 W (не BOOTSEL)` и одновременный USB+BOOTSEL, отображает имя `ds5-bridge-v0.8.0.uf2`, закреплённый `SHA-256` (`f28bce8b8e900641bd648113cbe2058474d00844849623a2e607d542b7420441` — наследуется и при локальном кэше `synced_mods.json` на том же релизе), ссылку на GitHub Releases `v0.8.0` и пошаговое сопряжение (`PS + Create/Share` → клик `BOOTSEL` → `ds5-0.8.awalol.eu.org`).
- **Атомарный Smart-Install/Reinstall, Persistent `direct_hid_yield_games` и защита REST (`v0.6.3`):** все операции установки, восстановления и обновления модов валидируют архив и SHA-256 до записи на диск и откатываются атомарно при сбое; список `direct_hid_yield_games` сохраняется в `easy_prefs.json` и очищается автоматически при откате мода; усилены проверки регистра каталога и per-mod блокировки стейджинга.
- **Честный Standby (Simple / Pro / Трей / `/overlay`), `+ Своя игра`, Nexus Dropzone и Light AAA (`v0.6.3` + `v0.6.2`):** `/overlay` в Standby показывает `OFFLINE` / `BAT —` / `#334155`; `⚡ Тест в руках` честно сообщает `no_controller`; в Pro Standby исключены REST-мерцания Multi-Pad и Health Lab, 6 кнопок Actuator Bench отключены с русским статусом ожидания, а Tab 3 Audio/Channel Test не утекает `"mock"`; добавленная вручную `+ Своя игра` сразу видна с бейджем `Вручную`, `DualSenseBridge.exe ctl easy preset` и кнопкой `Удалить`; NexusMods Dropzone заполняется из `/api/mods/catalog` даже при 0 найденных игр и поддерживает повторный выбор того же `.zip`; `#curve-canvas` и `.painter-canvas` в светлой теме обеспечивают контраст **WCAG AAA (`>= 7.29:1`)**.
- **Tray-Only Windows `.exe` без окна `cmd` + Single-Instance Reopen (`v0.6.2`):** сборка PyInstaller переведена в оконную подсистему (`console=False`, `Subsystem == 2`), двойной клик запускает `serve --tray` прямо в системном трее без чёрного окна консоли, а повторный двойной клик при работающем экземпляре безопасно проверяет локальный `127.0.0.1:<port>/api/state`, переоткрывает Web-панель в браузере и выходит с кодом `0`. При запуске из терминала с флагами (`--version`, `doctor`, `probe-hid`, `ctl`) автоматически выполняется `AttachConsole` к родительской консоли (включая родительский процесс-предок для `--onefile`, без `OpenProcess`), а ошибки запуска в оконном режиме выводятся через Zero-PII диалог Win32 `MessageBoxW`.
- **Видимые зависимости модов, защита от устаревшего кэша каталога, глоссарий `❓ Помощь` и адресный профиль RDR2 (`v0.6.2` + `v0.6.1`):**
  - В карточках модов блок **`Требует:`** (цветные чипы статуса установленных `✓` / недостающих загрузчиков + заметки `prerequisites_ru`) отображается **сразу на виду, до открытия `<details>`**; сохранены бейджи **`⭐ Рекомендуем`**, раскрываемый блок **«Что добавляет и отзывы игроков»**, отдельная сворачиваемая секция **`🔧 Вспомогательные загрузчики`** (`ScriptHook`, `LemonUI`, `Ultimate ASI Loader`) и кнопка **`Профиль: Вестерн (RDR2)`**; в топбаре доступен глоссарий **`❓ Помощь`** и подсказки всех 9 Pro-вкладок.
  - `CatalogManager` при загрузке локального кэша `%LOCALAPPDATA%\DualSenseBridge\catalogs\synced_mods.json` вливает свежие UX-поля и совпадающий `pinned_sha256` из встроенного каталога и удаляет устаревшие записи (в т.ч. нецелевой Cyberpunk #11463 → **27** проверенных записей Mod Hub: `23` GitHub Releases + `4` NexusMods).

### 1. Единый интерфейс `⚡ Простой | 🛠️ Pro` и темы PS5 Minimal (`web/static/easy_*.js`, `easy_theme.css`)
- **Переключение без перезагрузки (`?mode=simple|pro`):** верхняя панель переключает режим мгновенно (с сохранением в `localStorage` и активного WebSocket), сохраняя все 9 инженерных вкладок Pro без потерь.
- **Тёмная и светлая темы (`🌙 / ☀️`, `data-theme="dark|light"`):** контрастность **WCAG 2.2 AA** (`>= 4.5:1` для текста, `>= 3.0:1` для контролов) во всех карточках Simple и всех 9 Pro-вкладках + поддержка `forced-colors` и `prefers-reduced-motion` при нулевых `.style.*` и `innerHTML`.
- **Умное ожидание и 3-состояния `DS5Dongle` (Pico 2 W `VID_2E8A`):** когда контроллер не подключён, показывается спокойный экран подключения и опциональная кнопка `Demo / Mock`; пассивный детектор различает `Pico 2 W BOOTSEL` (показывает SHA-256 прошивки `DS5Dongle.uf2` — **Zero-Flash**, автопрошивка отключена), `USB-C / DS5Dongle ✓` и `Bluetooth · BT 0x32`.
- **Адаптивный живой SVG DualSense:** реальное свечение Lightbar, ход курков L2/R2 в `%` + декодированные упоры моторов **`FEAT-04`** (`S0..S9` и статус мотора), подсветка нажатых кнопок и стиков.
- **5 атомарных режимов ощущений + 2 слайдера + `⚡ Тест в руках` + `DSB1:`:** режимы **`auto` (Авто), `fps` (Шутер), `race` (Гонки), `story` (Сюжет), `eco` (Эко)** и слайдеры **«Сила курков»** / **«Сила хаптики»** (`0–100%`) масштабируют только официальные опкоды триггеров (`allow_unofficial=False`) с защитой `yield_active` и отложенным применением при нажатом `r2 >= 16`. Кнопка **`⚡ Тест в руках`** посылает короткий безопасный VCM-импульс (cooldown `1.0s`, блокируется во время `yield` и нажатия R2). Поддерживается копирование/вставка **`DSB1:`** и импорт из адресной строки `#recipe=DSB1:...`.

### 2. Полуавтоматика Plug-and-Play и Win11-сенсоры (`BUG-1..3`, `P1–P9`)
- **`BUG-1..3`:** устранён PnP-гонка WASAPI при переходе BT→USB/`DS5Dongle` (`audio/live_stream.py`), исправлены устаревшие ID профилей (`catalog_ui.js`), вычищены локальные пути из REST-ответов Mod Hub (`routes_mods.py`), а на встроенных профилях (`BUILTIN_PROFILES`) преднастроены параметры `haptics_dsp`.
- **`P1` — Авто-жизненный цикл Live-хаптики:** автоматически запускает Live Audio-to-Haptics + Win11 `F7` при старте не-нативной игры и ставит на паузу с освобождением захвата (`0%` CPU в простое) при выходе на рабочий стол, простое контроллера или активном `native_usb_yield` (ручной Старт/Стоп пользователя всегда имеет приоритет).
- **`P2` — Win11 COM / SetupAPI сенсоры (ноль `OpenProcess` для античитов):**
  - Событийный hot-plug через `cfgmgr32.dll!CM_Register_Notification` (без скрытого HWND), автоматическое переключение BT→USB/`DS5Dongle` при подключении кабеля и фоновый скан слотов P2–P4 (`T3`).
  - Поиск активного процесса-источника звука через чистый COM **`IAudioSessionManager2` + `IAudioMeterInformation`** (`audio/_session_probe.py`) — **без вызова `OpenProcess`** на процессах с античитами (**EAC, Riot Vanguard, BattlEye**), благодаря чему Win11 `F7` привязывается даже к неизвестным играм.
- **`P3` — Однопортовая телеметрия и авто-DSU для 7 эмуляторов:** при запуске гоночного симулятора открывается **ровно один** нужный слушатель телеметрии (`0` лишних сокетов), а при запуске любого из **7 эмуляторов** (**Cemu, Dolphin, Ryujinx, yuzu, Eden, Citron, RPCS3**) автоматически стартует локальный CemuHook/DSU `127.0.0.1:26760` и останавливается при выходе.
- **`P4` — Тихие уведомления Win11 и автозапуск:** фоновый `IMMNotificationClient` ловит перехват звука по умолчанию и баг «USB после Bluetooth», показывая тихие системные шарики (`NIF_INFO | NIIF_RESPECT_QUIET_TIME`) и компактный бейдж `ПК готов ✓` / `⚠ Внимание` в топбаре; переключатель автозапуска пишет безопасную запись `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (порт `3240` заблокирован).
- **`P5–P9` — Умная библиотека игр, 9 лаунчеров, Свои папки, обучение игр и здоровье модов:**
  - **9 read-only Zero-PII лаунчеров (`core/game_scanner.py`):** **Steam, Epic Games, Rockstar Games, Xbox / Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net** (никогда не читают базы с токенами/PII вроде `galaxy-2.0.db` или `product.db`).
  - **Standalone / Свои локальные папки игр (`user_scan_dirs`):** поддержка DRM-free, портативных и автономных установок вне лаунчеров — строго read-only обход глубиной **`<= 3`** с fail-closed блокировкой системных папок Windows, `AppData\LocalLow`, UNC-путей (`\\server\share`), симлинков и NTFS junction + ручное добавление `+ Своя игра`.
  - **Обучение неизвестных игр в 1 клик (`P6`):** если нераспознанный `.exe` активен `> 5с`, появляется спокойный баннер выбора типа (`Шутер / Гонки / Сюжет / Натив USB / Не игра`) с сохранением в `user_games.json` и мгновенным перечитыванием `GameDetector`.
  - **Проактивные предложения DualSense-модов (`P5`):** при запуске игры с доступным модом сразу активируется профиль ощущений + `F7` и показывается одноразовый тихий тост / баннер с списком фич мода и кнопкой **«Не напоминать»** (сохраняется на игру).
  - **Контроль здоровья после патчей, атомарное обновление и NexusMods Dropzone:** `verify_installed_health()` обнаруживает файлы модов, стёртые патчами Steam/лаунчера, и предлагает восстановление в 1 клик; обновления выполняются атомарно с бэкапом и откатом в 1 клик; зона **NexusMods Drag-and-Drop** автоматически сопоставляет локальные архивы `*-<ID>-*.zip` с каталогом модов, проверяет SHA-256 и отклоняет `.exe`/`.rar`.
  - **Обновлённые каталоги (`P8` + `v0.6.1`):** **83 игры** (`43` `native_usb_yield`, `21` автопрофиль, `9` гоночных симуляторов, `7` DSU-эмуляторов, `3` DSX UDP 6969 — включая новинки 2025–2026: *SILENT HILL f*, *Lost Soul Aside*, *Until Dawn*, *Borderlands 4*, *Resident Evil Requiem*, *Indiana Jones and the Great Circle*, *Battlefield 6*, *ELDEN RING NIGHTREIGN*, *Marvel Rivals*, *Oblivion Remastered*, *Split Fiction*, *WUCHANG: Fallen Feathers*, *Dying Light: The Beast*, *Mafia: The Old Country*, *ARC Raiders*, *Crimson Desert*) и **27 проверенных записей Mod Hub** (`23` GitHub Releases + `4` NexusMods, без нецелевой записи Cyberpunk #11463) + пассивные предупреждения о `Special K` / `PadWave`.

### 3. Режим «Управление с дивана» (`P10` + `P11`) — СТРОГО ВЫКЛ ПО УМОЛЧАНИЮ

> [!IMPORTANT]
> **Обе функции Couch Mode (`P10` аккорды контроллера и `P11` навигация UI геймпадом) принудительно ВЫКЛЮЧЕНЫ по умолчанию (`chords_enabled = False`, `couchNavEnabled = False`)**, чтобы кнопки DualSense никогда не срабатывали случайно во время игры. Включить их можно **только вручную через кнопку `🛋️ Управление с дивана`**, которая сначала открывает интерактивную шпаргалку со всеми комбинациями и раздельными тумблерами:
> - **`P10` Аккорды Mute-hold / Edge Fn (ноль `SendInput`, авто-блокировка при `yield_active`):** `Mute + D-Pad ←/→` (переключение 5 режимов с 0.4с подтверждением Lightbar/VCM), `Mute + D-Pad ↑/↓` (сила хаптики/громкость), `Mute + Touchpad` (пауза/старт Live-хаптики), `Mute + Options 1.5с` (чистый ACL-разрыв BT), `Edge Fn + D-Pad ←/→`.
> - **`P11` Навигация UI геймпадом (ноль `SendInput`):** `D-Pad / Левый стик`, `✕` (нажать), `○` (закрыть панель), `L1 / R1` — жёстко защищена проверкой **`!document.hasFocus()` / `document.hidden`** и отключена при `yield_active`, поэтому работает исключительно когда окно DualSense Bridge находится в фокусе.

---

## Инженерный стек Pro (Feature Waves 1–5 и Базовое ядро)

### Feature Wave 1 — Аппаратный микшер, Интерактивный Trigger Lab, A2T, Расширенная телеметрия и OBS HUD
- **`F1` — 7-регистровый аппаратный микшер и тест каналов (`audio/channel_test.py`, `protocol/reports.py`, `mods/dsx_udp.py`):** прямое управление `speaker_volume`, `headphone_volume`, `mic_volume`, `audio_control`, `audio_control2`, `led_brightness`, `motor_power_reduction`; изолированный тест `VCM L / R / Both` и `USB Speaker L / R`; живые аудио-пакеты DSX `Type 10`.
- **`F2` — Интерактивный 10-зонный Trigger Lab, A/B и рецепты `DSB1:` (`core/recipes.py`, `web/static/trigger_canvas.js`):** HiDPI `<canvas>` редактор (мышь + клавиатура `←/→/↑/↓/0–8`), A/B-компаратор L2 vs R2, компактный обмен `DSB1:` (`zlib` + `base64url` + CRC-32 + Trigger Opcode Firewall).
- **`A2T` — Opt-in Audio-to-Trigger Recoil (`core/audio_trigger.py`):** выключен по умолчанию; импульсы отдачи только на официальных опкодах (`0x21`/`0x25`/`0x26`) с адаптивным EMA-полом и лимитом BT `<= 10 Гц`.
- **`F8-Sim` — Гоночные и автосимуляторы (`telemetry/parsers.py`, `telemetry/receivers.py`):** Forza `:5300` (FH5/FH6/FM2023), EA SPORTS F1 24/25/26 `:20777`, Assetto Corsa / ACC / AC EVO SHM, BeamNG `:4444`, Codemasters UDP `:20778` (Dirt Rally 2.0 / EA WRC / GRID) и SCS Telemetry SHM (ETS2 / ATS).
- **`T1` — Прозрачный OBS Browser Source HUD (`/overlay`, `web/static/overlay.*`):** `http://127.0.0.1:8765/overlay` (`?compact=1&show=triggers,haptics,gyro,battery`) с живой полосой Lightbar, кривыми L2/R2 + декодированным статусом моторов `FEAT-04`, VCM RMS и радаром гироскопа.

### Feature Wave 2 — Аппаратный пульт & Edge, Трей / Power Guardian, Health Lab и CemuHook/DSU
- **`F3` — Hardware Control Deck и Read-Only DualSense Edge (`core/hardware_deck.py`, `audio/endpoint_volume.py`, `protocol/edge.py`):** opt-in управление громкостью и Mute через чистый `ctypes` **Core Audio COM (`IAudioEndpointVolume`)** (ноль `SendInput`) + read-only декодер **DualSense Edge (`PID 0x0DF2`)** (`Fn-L/R`, лепестки, слот 1–4, механические упоры L2/R2).
- **`F4` — Win32 System Tray, Power Guardian и Dynamic Lightbar (`core/win32_tray.py`, `core/power_guardian.py`, `core/led_effects.py`):** системный трей на чистом `ctypes` (`--tray`, `--minimized`), Idle Trigger Disarm, Auto Eco-Throttle, 5-LED Battery Fuel Bar, чистый разрыв BT через `IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041000C`, без `BluetoothRemoveDevice`) и режимы Lightbar (`static`, `battery`, `charging_pulse`, `audio_reactive`).
- **`F5` — Controller Health Lab и Zero-PII Passport (`core/health_bench.py`, `web/static/health_lab.js`):** строго read-only (**0 записей NVS/EEPROM**): `Polling Hz`, `p50/p95/p99`, потери, 36-секторная круговая диаграмма стиков, drift/snapback, стенд актуаторов и экспорт Zero-PII паспорта в Markdown/JSON.
- **`F6` — CemuHook / DSU v1001 и Fast HID Input Pump (`telemetry/dsu_server.py`, `protocol/calibration.py`, `core/_runtime/_hid_async.py`):** loopback `127.0.0.1:26760` с виртуальным MAC слота, заводской read-only калибровкой IMU `0x05` и потоком `FastHidInputPump` (`>=125–250 Гц`).

### Feature Wave 3 — Win11 Per-Process Loopback, DSP T2, Wiretap, VCM Micro-Detents и Multi-Pad
- **`F7` — Win11 Per-Process WASAPI Loopback (`audio/process_loopback.py`):** захват аудио конкретной игры (`ActivateAudioInterfaceAsync`, Win11 `Build >= 20348`) с явным fail-closed fallback на Win10.
- **`T2` — M/S Center-Duck + Transient Shaper (`audio/haptics.py`):** однопроходный планарный DSP `transient_center_duck` (подавление диалогов по центру + 2/45 мс транзиент-буст, `< 1 мс` на 480 фреймов).
- **`F8-Wiretap` — Read-Only Bridge Wiretap (`core/wiretap.py`):** opt-in буфер на 100 событий по каналам `arbitration`, `hid_diff` и PII-scrubbed `dsx_packet`.
- **`T4` — Trigger-Sync VCM Micro-Detents (`core/trigger_detents.py`):** opt-in тактильные VCM-щелчки по порогам хода L2/R2 с гистерезисом Шмитта без изменения HID-опкодов триггеров.
- **`T3` — Multi-Controller Hub (`core/multi_pad.py`):** до 4 DualSense / Edge на слотах P1–P4 (PS5 LED-маски `0x04 / 0x0A / 0x15 / 0x1B`) с предупреждением о разделяемой полосе BT `0x32`.

### Feature Wave 5 — Pre-Flight Conflict Auditor, F7 Game-Follow, Headless `ctl`, Reactive ADS & Performance
- **`FEAT-01` — Pre-Flight Conflict Auditor (`doctor/conflicts.py`, `audio/wasapi_com.py`):** read-only проверки `AUDIO_DEFAULT_HIJACK`, `DUALSENSE_HAPTICS_ENDPOINT_HEALTH`, `STEAM_INPUT_CONFLICT` (Zero-PII VDF) и `COMPETING_HID_APPS` (`ds4windows.exe`, `dsx.exe`, `dualsensex.exe`, `dualsensey.exe`, `rewasd.exe`) в `doctor` и в топбаре Simple Mode.
- **`FEAT-02` — Win11 `F7` Game-Follow Auto-Attach (`core/_runtime/_process_follow.py`):** автопривязка к активному окну игры с античит-совместимым PPL fallback, sticky Alt-Tab и приоритетом ручного пина.
- **`FEAT-03` — Headless Local CLI Remote (`web/client.py`, `dualsense-bridge ctl`):** 100% stdlib + Layer 0 пульт без `aiohttp`/`pydantic`: `status`, `battery`, **`easy preset <auto|fps|race|story|eco>`**, `profile list|select`, `trigger apply|disarm`, `recipe apply`, `haptics start|stop`, `yield on|off`, `dsu start|stop`, `bt-disconnect`, `slot select` (авто-CSRF, удаление `csrf_token`, Trigger Opcode Firewall, блокировка порта `3240`, коды возврата `0`/`2`/`3`).
- **`FEAT-04` — Decoded Trigger Feedback & Safe Release-Gated ADS `L2→R2` (`protocol/triggers.py`, `core/_runtime/_trigger_rules.py`):** декодирование статус-байтов моторов триггеров в `/api/state`, Simple UI и `/overlay`, 2-ступенчатый пресет `returnal_dual_stage` и opt-in связка `L2→R2` со строгим release-gate (`r2 < 16`).
- **`FEAT-05` & `PERF-01..09`:** per-profile `haptics_dsp` override, opt-in пульс разряда `10%/5%`, планарный 48 кГц DSP (`1.92–2.60×`), обход Win11 EcoQoS + MMCSS `AVRT_PRIORITY_HIGH`, событийный WASAPI `EVENTCALLBACK` (`-73.5%` задержки), coalescing WS-бродкастер (`131.5×`) и холодный CLI (`2.7×`).

### HID-протокол и Безопасность
- Побитовый USB `0x01`/`0x02` (`64 B`/`48 B`) и BT `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) с TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`), сохранение аудио-хаптики (`valid_flag0 = 0x01|0x02` + `valid_flag2 = 0x04`), **Trigger Opcode Firewall** (`0xFC–0xFE` и legacy заблокированы) и 6-уровневый арбитраж `MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT`.
- Строгий loopback (`127.0.0.1`), `CSP default-src 'self'`, `X-Frame-Options: DENY`, защита CSRF/CSWSH/DNS-rebinding, `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`), fail-closed проверки `IO_REPARSE_TAG_NAME_SURROGATE` и строгий запрет на автозапуск `.exe`/`.rar`/`.uf2`.

---

## Документация

- [docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md) — **Гид по переезду и настройке на Windows 11 (`v0.6.3`)** (`23H2 / 24H2 / 26H2`, Simple/Pro UI, Plug-and-Play `P1–P11`, COM-сенсоры без `OpenProcess`, `F7` + `FEAT-02`, `DS5Dongle v0.8.0` SHA-256 и сопряжение, Свои папки игр, 4-ch USB-аудио и пересборка `.exe`).
- [docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md) — **Гайд по покупке DualSense** (`BDM-060` / `CFI-ZCT2W` `AK8CFIZCT2`, таблица FCC ID `BDM-010..060` и Edge, план USB-C + `DS5Dongle` / Bluetooth, предупреждение про Intel CNVi).
- [docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md) — верифицированный обзор open-source проектов, аппаратных донглов (`DS5Dongle` ~$7), честное сравнение с DSX в Steam и сценарии для Windows 10 / 11.
- [docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md) — байтовая спецификация USB/BT отчётов, CRC-32 сидов, опкодов триггеров, аудио-хаптики и драйверной безопасности (включая изоляцию порта `3240`).
- [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md) — слоистая архитектура `v0.6.0` (включая `routes_easy.py`, `_easy_preset.py`, `_auto_chains.py`, `_session_probe.py`) и дорожная карта Фазы 2 (`.NET 10` / `HIDMaestro.Core` / `usbip-win2`, порт `3241+`).
- [CONTRIBUTING.md](CONTRIBUTING.md) — правила разработки (на английском), лицензионная гигиена MIT, требования безопасности Mod Hub и Trigger Opcode Firewall.

---

## Устранение неполадок (Windows 10 / 11)

- **`py` vs `python` и виртуальное окружение (`.venv`):**
  ```powershell
  py -3.13 -m venv .venv
  .\.venv\Scripts\Activate.ps1
  python -m pip install -e .
  ```
- **Команда `dualsense-bridge` не найдена в `PATH`:** запускайте через `py -m dualsense_bridge ...` или `py run.py ...` (`doctor` и `probe-hid` работают на чистом stdlib).
- **Баг «USB после Bluetooth» (тихая аудио-хаптика по кабелю):** если DualSense был подключён по Bluetooth, а затем кабелем USB-C, прошивка Sony может не поднять 4-канальное USB-аудио (`VID_054C`). В `v0.6.0` встроенный наблюдатель предупредит об этом тихим уведомлением. **Решение:** зажмите кнопку **PS на 10 секунд** до полного выключения геймпада, затем снова подключите USB-C и проверьте через `py run.py doctor`.
- **Конфликт HID со Steam Input / DS4Windows / HidHide:** в Simple Mode карточка игры подсветит конфликт Steam Input и даст кнопку копирования ссылки `steam://nav/games/details/<AppID>`; отключите Steam Input для контроллеров PlayStation, закройте DS4Windows или добавьте DualSense Bridge в исключения **HidHide**.
- **Запрос брандмауэра Windows (UDP-порты):** серверы **DSX UDP (`6969`)**, **CemuHook/DSU (`26760`)** и приёмники телеметрии (**Forza `5300`**, **F1 `20777`**, **Codemasters `20778`**, **BeamNG `4444`**) биндятся **только на `127.0.0.1` (loopback)**, причём `P3` открывает лишь порт активной гоночной игры/эмулятора. Порт `3240` жёстко зарезервирован и никогда не используется.

---

## Внешние сопутствующие инструменты (вне скоупа DualSense Bridge)

DualSense Bridge придерживается строгой политики **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene**: мы намеренно **не** включаем запись в NVS/EEPROM, прошивку Pico (`DS5Dongle.uf2` переносится вручную с проверкой SHA-256), драйверы ядра (`ViGEmBus` / `HidHide`), `SendInput`, инъекции DX/VK и опасные опкоды `0xFC–0xFE`. Для стримерского HUD откройте локальный OBS Browser Source: `http://127.0.0.1:8765/overlay`. Для задач вне скоупа:

- **Калибровка стиков / TMR (NVS Flash):** [dualshock-tools.github.io](https://dualshock-tools.github.io/) (браузерный WebHID)
- **Официальная прошивка и профили DualSense Edge (EEPROM):** [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html)
- **Эмуляция виртуального X360 / DS4 (драйвер ядра — учитывайте античиты):** [DS4Windows (`schmaldeo`)](https://github.com/schmaldeo/DS4Windows) + [ViGEmBus](https://github.com/nefarius/ViGEmBus) / [HidHide](https://github.com/nefarius/HidHide)
- **ИИ-шумоподавление микрофона (поверх Click-Proof Mic DSP):** [NVIDIA Broadcast](https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/) / [Krisp](https://krisp.ai/) / [SteelSeries Sonar](https://steelseries.com/gg/sonar)

---

## Разработка и тесты

```powershell
py -m pip install -e ".[dev]"

# Полный набор (1 317 unit/fuzz/concurrency/E2E и EXE-packaging тестов, branch+statement coverage >= 95%)
py -m pytest -q --cov-branch --cov-fail-under=95

# Тесты v0.6.3 / v0.6.2 Plug-and-Play, Hardware Runtime, REST Security, Live Edge E2E и adversarial fuzzing
py -m pytest -q --no-cov tests/test_v063_hw_runtime.py tests/test_v063_web_security.py tests/test_v063_frontend.py tests/test_v063_adversarial.py tests/test_v062_backend.py tests/test_v062_frontend.py

# Линтер, строгая типизация (154 файла), JS-синтаксис (12/12) и SAST Semgrep (0 находок)
py -m ruff check src tests run.py scripts
py -m mypy --strict --explicit-package-bases src tests run.py scripts
Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
uvx semgrep --no-git-ignore --error --config p/security-audit --config p/secrets --config p/github-actions src run.py scripts .github
```

Полный список проверяемых JS-модулей (12/12) в `src/dualsense_bridge/web/static/`: `app.js`, `catalog_ui.js`, `easy_games_ui.js`, `easy_ui.js`, `features_ui.js`, `health_lab.js`, `overlay.js`, `panels.js`, `power_deck_ui.js`, `pro_lab_ui.js`, `trigger_canvas.js`, `visual_fx.js`.

---

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
