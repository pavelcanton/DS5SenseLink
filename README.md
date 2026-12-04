# DS5SenseLink

**🇷🇺 Русский** | [🇬🇧 English](README.en.md)

[![CI](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Status: v0.7.0](https://img.shields.io/badge/Status-v0.7.0-0070f3.svg)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.7.0)

> [!NOTE]
> **Статус `v0.7.0` (Ребрендинг `DS5SenseLink`, аудит «Кристальная чистота», живая проверка на `BDM-060M` + `DS5Dongle v0.8.0`, Zero-PII бэкап настроек, рецепты `DSB2:` и харденинг ядра):**
> - **Новое в `v0.7.0`:**
>   - **Ребрендинг в `DS5SenseLink` с полной обратной совместимостью:** новый автономный Windows-бинарник **`DS5SenseLink.exe`** и CLI-команда **`ds5-senselink`** (алиас `dualsense-bridge`, каталог пользовательских данных `%LOCALAPPDATA%\DualSenseBridge` и сохранённые профили полностью сохраняются при обновлении).
>   - **Проверено на реальном железе `Sony DualSense CFI-ZCT2W` (`BDM-060M`, IMU `0x05`) + `Raspberry Pi Pico 2 W` (`awalol/DS5Dongle v0.8.0`):** исправлен ложный счётчик потерь `RF/USB Drops %` в Health Lab при 800 Гц BT ACL-квантовании через 500 Гц `DS5Dongle`, очищен баннер `DS5Dongle v0.8.0` в System Doctor (убраны `vv` и фиктивный `0 dBm`), локализованы советы Health Lab на русский; на реальном геймпаде подтверждены 4-канальная USB Audio-to-Haptics (MMCSS High), 4-слотовый DSU UDP `:26760`, защита шестерён при полунажатом R2 (`r2_deferred`) и реактивный `ADS L2→R2`.
>   - **Zero-PII резервное копирование настроек (`FEAT-003`), рецепты `DSB2:` и 6 P0-исправлений безопасности:** экспорт и dry-run восстановление конфигурации без утечек MAC/путей (`GET /api/config/export`, `POST /api/config/import`), расширенные рецепты `DSB2:`, усиленный аудит HID/аудио/веб-слоя и ускорение горячих API-эндпоинтов (`PERF-001..003`).
> - **Фундамент `v0.6.4`:**
>   - **Оборудование `BDM-010..BDM-060` (`CFI-ZCT2W`) и read-only телеметрия `DS5Dongle` (`0xF7`/`0xF8`/`0xF9`):** автоматическое декодирование ревизии платы (`BDM-010..BDM-060R/M/X` + DualSense Edge), зеркальной раскладки Player LED (`BDM-040..BDM-060`) и советов по прошивке (`< 0x0224`) из read-only Feature `0x20`; чтение конфигурации (`0xF7`), версии (`0xF8`) и живого RSSI/аудио-статуса (`0xF9`) `awalol/DS5Dongle v0.8.0` строго через zero-transfer проверку `HidP_GetValueCaps` (**ноль записей во flash** `0xF6`/`0xFA`/`0xFB`, 6 предупреждений о конфликтах + закреплённый SHA-256 `ds5-bridge-v0.8.0.uf2`).
>   - **Win11 Per-Process Loopback (`include_tree` / `exclude_tree`), 3.5 мм наушники и gear-safe A2T:** выбор режима дерева процессов (`include_tree` / `exclude_tree`), deny-кэш `E_ACCESSDENIED` (PPL/античиты) с автоматическим откатом на System Loopback и возвратом при выходе из игры; автоматическая маршрутизация 3.5 мм наушников на каналах 1–2 USB 4-ch (при отключённых наушниках ch1–2 обнуляются для чистой VCM-хаптики); защита шестерён **Audio-to-Triggers** (`release_safe_gate=True`, опция `require_ads_l2`, только официальные опкоды `0x21`/`0x25`/`0x26`, BT `<= 10 Гц`).
>   - **Feel Playground, 68×20 Sparklines, VCM/A2T Scopes, Zero-FOUC `theme_boot.js`, `<dialog>` и OBS `/overlay` v2:** интерактивный **Feel Playground** (`🔫 Курок`, `🏹 Лук`, `🏎️ ABS`, `🌧️ Дождь`, `⏹ Стоп`), живые 68×20 sparklines на 5 карточках ощущений, осциллографы **VCM / A2T** в Pro Audio Lab, синхронный `theme_boot.js` + Light & Dark WCAG 2.2 AA/AAA темы (`auto` / `dark` / `light`), нативные доступные подтверждения `<dialog>` со стеком `Escape`, а также **OBS `/overlay` v2** (раскладки `strip`/`bar`/`minimal`/`compact`/`full`, темы `glass`/`minimal`/`esports`/`chroma`/`light`/`dark`, GPU-композитный пульс статуса `will-change: transform, opacity`, пауза при скрытии и конструктор URL).
>   - **Cold Standby Watchers, Sleep/Resume `Win32PowerEventsWatcher`, 4-слотовый DSU, HiDPI Русский трей и расширенный `ctl`:** наблюдатели hot-plug и конфликтов работают уже в Cold Standby; zero-HWND **`Win32PowerEventsWatcher`** (`PowerRegisterSuspendResumeNotification` + `WTSRegisterSessionNotification`, Dock Auto-Sleep); **4-слотовый CemuHook/DSU** (`DSU_MAX_SLOTS = 4` с виртуальными MAC); HiDPI-рендерер иконок трея Windows 11 (6 статусов, учёт светлой/тёмной панели задач, русское меню); расширенный CLI-пульт **`ctl`** с автопоиском порта (`ctl status`, `ctl profile`, `ctl easy preset|cycle`, `ctl pause|resume|toggle-pause`, `ctl wait-ready`, `ctl overlay-url`, `ctl doctor --markdown`, `--soft-fail`).
>   - **Zero-PII System Doctor (14 проверок + 6 безопасных действий), `SingleInstanceMutex` и атомарные download-first обновления модов:** 14 read-only проверок, 6 строго allowlisted действий (`ms-settings:*`, гайд Steam без запуска `steam://`, Core Audio громкость/микрофон DualSense), экспорт отчёта в JSON/Markdown; Win32 `SingleInstanceMutex` (`CreateMutexW`); атомарные download-first обновления модов (`mods/_installer_update_tx.py`: проверка архива и SHA-256 до удаления предыдущей версии + пакетная установка и откат) с fail-closed защитой от NTFS junction и симлинков.
>   - **Каталоги (`87` игр / `27` модов) и харденинг архитектуры:** каталог расширен до **87 игр** (добавлены *Euro Truck Simulator 2*, *American Truck Simulator*, *DiRT Rally 2.0*, *EA SPORTS WRC*) и **27 проверенных модов**; строгий CSP (`style-src 'self'`), кастомные правила **Semgrep** (`.semgrep/dualsense_invariants.yml`), хэш-закреплённый **`requirements.lock`** (`pip-audit --strict --require-hashes`) и **`0` runtime-циклов импорта** (`deslop-please`).
> - **Основа `v0.6.3` / `v0.6.2` / `v0.6.0`:** автономный **Tray-Only `.exe`** без чёрного окна `cmd` (`GUI Subsystem`, single-instance reopen), единый режим **`⚡ Простой | 🛠️ Pro`** без перезагрузки (`?mode=simple|pro`), глоссарий **`❓ Помощь`** и подсказки Pro-вкладок, живой SVG DualSense, 5 режимов, 2 слайдера, Smart Game & Mod Hub (`9` лаунчеров + Свои папки + `+ Своя игра` + `⭐ Рекомендуем` + видимые **`Требует:`** + NexusMods Dropzone), автоматика **`P1–P9`**, opt-in **Couch Mode `P10–P11`** и 9-вкладочная студия **Pro** (Feature Waves 1–5). Автономный **`DS5SenseLink.exe`** собирается и проверяется на **Windows 11**.
>
> **Качество и безопасность (`v0.7.0`):** **1 740+** unit/fuzz/concurrency/mutation/E2E и EXE-packaging тестов (`>= 95%` комбинированного покрытия строк и веток, **97.2%** AST-мутационного покрытия, **7 205** Hypothesis fuzz-проверок, `0.00%` flake, `0` утечек Win32/`_MEI*` и живой **Playwright E2E**), **0** ошибок `ruff`, **0** ошибок `mypy --strict` (**213** Python-файлов), **16/16** `node --check` JS-модулей OK, **0** находок Semgrep (включая `.semgrep/dualsense_invariants.yml`), хэш-закреплённый `requirements.lock` (`pip-audit`), **0** runtime-циклов импорта (`deslop-please`), соответствие **WCAG 2.2 AA / AAA** (`>= 4.5:1` в тёмной и светлой темах + `forced-colors`) и строгому **CSP** (`style-src 'self'`, `0` `.style.*` / `innerHTML`), строгая политика **Zero-Driver / Zero-Flash / Zero-PII** и нулевой `OpenProcess` для античитов. Отчёты о тестировании на реальном железе **`BDM-010..BDM-060` (`CFI-ZCT2W`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`)** и Pull Request'ы приветствуются! См. [CONTRIBUTING.md](CONTRIBUTING.md).

| ⚡ Простой режим — PS5 Minimal Dark (по умолчанию) | ☀️ Простой режим — PS5 Minimal Light (WCAG 2.2 AA) |
| :---: | :---: |
| [![DS5SenseLink — Простой режим (Тёмная тема)](docs/screenshots/easy_mode_dark.png)](docs/screenshots/easy_mode_dark.png) | [![DS5SenseLink — Простой режим (Светлая тема)](docs/screenshots/easy_mode_light.png)](docs/screenshots/easy_mode_light.png) |

<p align="center">
  <sub><em>Единый интерфейс <code>v0.6.4</code> (снято локально с живого сервера <code>v0.6.4</code> в режиме симулятора <code>--mock</code>, 0 ошибок консоли/CSP, 0 PII): режим <strong>⚡ Простой</strong> в тёмной и светлой темах WCAG 2.2 AA с синхронным <code>theme_boot.js</code>, адаптивным SVG DualSense, 5 карточками режимов с живыми 68×20 sparklines, интерактивным <strong>Feel Playground</strong>, 2 слайдерами силы, секцией игр/модов и мгновенным переключением в <strong>🛠️ Pro</strong> без перезагрузки (<code>?mode=simple|pro</code>).</em></sub>
</p>

---

Открытый модульный софт-переходник (MIT) и локальная панель управления **Simple («Простой») + Pro** для **Sony DualSense (`BDM-010..BDM-060`, включая `CFI-ZCT2W`) / DualSense Edge** на **Windows 10 / 11** (провод **USB-C / `DS5Dongle`** и беспроводной **Bluetooth**):

- **Единый интерфейс `⚡ Простой | 🛠️ Pro`, `theme_boot.js` и темы `🌙 / ☀️`:** переключение режимов без перезагрузки и разрыва WebSocket (`?mode=simple|pro`), zero-FOUC загрузка темы (`auto` / `dark` / `light`), PS5 Minimal **Dark & Light** (WCAG 2.2 AA/AAA + `forced-colors`), доступные `<dialog>` подтверждения, живой адаптивный SVG (Lightbar, ход L2/R2 `%` + `FEAT-04` упоры `S0..S9`), **5 атомарных режимов с 68×20 sparklines** (`Авто`, `Шутер`, `Гонки`, `Сюжет`, `Эко`), **Feel Playground** (`🔫 Курок`, `🏹 Лук`, `🏎️ ABS`, `🌧️ Дождь`), **2 слайдера силы** (`0–100%`), безопасный **`⚡ Тест в руках`**, пассивная + read-only телеметрия **`DS5Dongle` (`0xF7`/`0xF8`/`0xF9` через `HidP_GetValueCaps`)** и рецепты **`DSB1:`** (`#recipe=DSB1:...`).
- **Полуавтоматика Plug-and-Play, Cold Standby и Sleep/Resume (`BUG-1..3`, `P1–P9`, `v0.6.4`):** авто-старт/пауза Live-хаптики (`0%` CPU в простое), Cold Standby watchers + событийный Win11 hot-plug (`cfgmgr32.dll!CM_Register_Notification`, без HWND) + zero-HWND **`Win32PowerEventsWatcher`** (Sleep/Resume + Lock/Unlock + Dock Auto-Sleep), поиск активных аудио-сессий через чистый COM (`IAudioSessionManager2` + `IAudioMeterInformation` — **ноль `OpenProcess`** на играх с EAC/Vanguard/BattlEye!), Win11 `F7` Per-Process Loopback (`include_tree`/`exclude_tree` + deny-кэш `E_ACCESSDENIED` с автооткатом), маршрутизация 3.5 мм наушников на USB 4-ch, HiDPI русский трей Windows 11, автозапуск `HKCU\...\Run`, однопортовая авто-телеметрия гонок и **4-слотовый** авто-DSU `:26760` для **7 эмуляторов**.
- **9 read-only Zero-PII лаунчеров + Свои локальные папки игр (`P5–P8`, `v0.6.4`):** **Steam, Epic Games, Rockstar Games, Xbox / Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net** + **Standalone / пользовательские папки игр** (глубина `<= 3`, fail-closed защита от системных папок, UNC, симлинков и NTFS junction), **87 игр** и **27 записей Mod Hub** (с бейджами `⭐ Рекомендуем`, видимыми зависимостями `Требует:`, сводками отзывов и секцией загрузчиков), обучение неизвестных игр в 1 клик (`P6`), проактивные предложения модов с **«Не напоминать»**, проверка целостности после патчей, **атомарные download-first обновления** с откатом и **NexusMods Dropzone** (`*-<ID>-*.zip`).
- **Режим «С дивана» (`P10` аккорды Mute-hold + `P11` навигация геймпадом) — СТРОГО ВЫКЛ ПО УМОЛЧАНИЮ:** обе функции принудительно отключены из коробки и включаются **только через интерактивную кнопку-справку `🛋️ Управление с дивана`** (ноль `SendInput`, автоматическая блокировка при `yield_active` и строгий гард `!document.hasFocus()` для навигации UI).
- **Полная 9-вкладочная студия Pro (Waves 1–5 + `v0.6.4`):** 10-зонный `<canvas>` **Trigger Lab (`F2`)** с undo/шаблонами + gear-safe `A2T` + ADS `L2→R2` (`FEAT-04`), **Live Audio-to-Haptics Pro (`F1`, `F7` Win11 `include_tree`/`exclude_tree`, `T2` DSP, `T4` Micro-Detents, VCM/A2T Scopes)**, **Multi-Pad P1–P4 (`T3`)**, **Hardware Control Deck & Edge (`F3`)**, **Power Guardian (`F4`)**, **Health Lab & Zero-PII Passport (`F5`)**, **4-слотовый CemuHook/DSU (`F6`)**, **OBS HUD v2 (`/overlay`, `strip`/`glass`/`minimal`, `T1`)**, **DSX UDP 6969 + Wiretap (`F8`)**, **System Doctor (14 проверок + 6 действий + JSON/MD экспорт)** и расширенный CLI-пульт **`ctl`**.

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

# 6. Headless CLI-пульт (Stream Deck / Steam / Playnite / хоткеи) — автопоиск порта, пресеты, OBS URL, Doctor
ds5-senselink ctl status
ds5-senselink ctl profile list
ds5-senselink ctl easy preset auto
ds5-senselink ctl easy preset fps --triggers 85 --haptics 75
ds5-senselink ctl easy cycle
ds5-senselink ctl overlay-url --layout strip --theme glass
ds5-senselink ctl doctor --markdown
```

**Основные флаги `serve`:** `--host 127.0.0.1` (только loopback), `--port 8765`, `--udp-port 6969` (`0` — выкл.), `--dsu-port 0` (включается вручную или автоматически при запуске эмулятора через `P3`; порт `3240` жёстко запрещён для `--port`, `--udp-port` и `--dsu-port`), `--mock`, `--wire-mode {usb,bluetooth}`, `--no-browser`, `--tray`, `--minimized`.

*(Также работает через `$env:PYTHONPATH = "src"; py -m dualsense_bridge ...` или командами `ds5-senselink ...` / `dualsense-bridge ...` после `py -m pip install -e .`. Когда физический DualSense подключён по USB-C, `DS5Dongle` или Bluetooth, уберите `--mock` — адаптер автоматически откроет нативный Win32 HID интерфейс.)*

### Автономный Windows `.exe` (`DS5SenseLink.exe`)

Готовый бинарник без установки Python публикуется в [GitHub Releases (`v0.7.0`)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.7.0) вместе с `SHA256SUMS.txt` и включает весь стек Simple/Pro UI, живую верификацию **`BDM-060M` + `DS5Dongle v0.8.0`**, Zero-PII бэкап настроек, рецепты `DSB2:`, Win11 `include_tree`/`exclude_tree` + `E_ACCESSDENIED` deny-кэш + 3.5 мм наушники + gear-safe A2T, Feel Playground + 68×20 sparklines + VCM/A2T scopes + `theme_boot.js` + `<dialog>` + OBS `/overlay` v2, Cold Standby & `Win32PowerEventsWatcher`, 4-слотовый DSU, HiDPI Русский трей, 14-проверочный Doctor с 6 безопасными действиями, `SingleInstanceMutex`, атомарные download-first обновления модов, Tray-Only GUI без `cmd`, Plug-and-Play `P1–P11` и Feature Waves 1–5.

- **Двойной клик по `DS5SenseLink.exe` (zero-`cmd`, HiDPI системный трей и `SingleInstanceMutex`):** запускается как нативное GUI-приложение Windows (`IMAGE_SUBSYSTEM_WINDOWS_GUI`, без чёрного окна консоли!), помещает HiDPI-иконку с русским меню в системный трей (`serve --tray`), поднимает локальную Web-панель (`http://127.0.0.1:8765` в спокойном режиме **⚡ Простой**) + DSX UDP `6969` и автоматически открывает браузер. **Повторный двойной клик** перехватывается через `SingleInstanceMutex` (`CreateMutexW`) и loopback-проверку, просто переоткрывает панель в браузере и завершается без ошибки и дублей. При отсутствии физического контроллера оба режима (`Simple` и `Pro`) честно стартуют в Cold Standby с живыми watchers и опциональным `Demo / Mock`. Данные сохраняются в `%LOCALAPPDATA%\DualSenseBridge` (или `DUALSENSE_DATA_DIR`, для полной совместимости с прежними версиями).
- **Запуск из терминала с флагами** (автоматически подключает вывод к родительской консоли PowerShell/CMD без `OpenProcess`):
  ```powershell
  .\DS5SenseLink.exe --version
  .\DS5SenseLink.exe doctor --json
  .\DS5SenseLink.exe probe-hid
  .\DS5SenseLink.exe sync-catalogs
  .\DS5SenseLink.exe serve --mock --port 8765 --no-browser
  .\DS5SenseLink.exe serve --tray --minimized --dsu-port 26760
  .\DS5SenseLink.exe ctl status --json
  .\DS5SenseLink.exe ctl profile select fps_shooter
  .\DS5SenseLink.exe ctl easy preset fps --triggers 85 --haptics 75
  .\DS5SenseLink.exe ctl overlay-url --layout strip --theme glass
  .\DS5SenseLink.exe ctl doctor --markdown
  .\DS5SenseLink.exe ctl trigger apply --side right --preset returnal_dual_stage
  ```
  *(Переменные окружения: `DUALSENSE_MOCK=1`, `DUALSENSE_NO_BROWSER=1`, `DUALSENSE_NO_PAUSE=1`, `DUALSENSE_DATA_DIR`.)*
- **Сборка и живой smoke-тест из исходников:**
  ```powershell
  py -m pip install -e ".[build]"
  py scripts/build_exe.py        # собирает dist/DS5SenseLink.exe и прогоняет CLI/HTTP/CSRF/WS smoke-тесты
  py scripts/build_exe.py --onedir
  py scripts/build_exe.py --smoke-only
  ```

---

## Скриншоты интерфейса (`Simple` и `Pro Lab`)

> Все 14 скриншотов сняты локально с живого сервера **`v0.6.4`** во встроенном `Mock`-симуляторе (`py run.py serve --mock`, `0` ошибок консоли/CSP, `0` PII): **Simple Mode (`v0.6.4`)** в тёмной и светлой темах выше (с живым SVG, 5 карточками с 68×20 sparklines, Feel Playground и секцией игр), а **Pro-вкладки (`/?mode=pro`)** + прозрачный **OBS HUD v2 (`/overlay`)** — ниже. Нажмите на любое изображение для просмотра в полном размере.

| Pro: Контроллер и Связь (`/?mode=pro`, `v0.6.4` Topbar) | Pro: Trigger Lab (`F2` 10-зонный `<canvas>`, Undo, `DSB1:`) |
| :---: | :---: |
| [![Pro Overview](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) |

| Pro: Live Audio-to-Haptics (WASAPI / BT `0x32` + Mic DSP) | Pro: Power Deck, Edge (`F3`), Guardian (`F4`) & Multi-Pad (`T3`) |
| :---: | :---: |
| [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) | [![Power Deck & Multi-Pad](docs/screenshots/power_deck_multipad.png)](docs/screenshots/power_deck_multipad.png) |

| Pro Audio Lab (`F1` микшер, `A2T` + Scopes, `F7` Win11, `T2`, `T4`) | Racing Telemetry (`F8-Sim`) & 4-Slot CemuHook/DSU (`F6`) |
| :---: | :---: |
| [![Pro Audio Lab](docs/screenshots/pro_audio_lab.png)](docs/screenshots/pro_audio_lab.png) | [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) |

<details>
<summary><strong>Ещё вкладки Pro и режимы: Controller Health Lab, DSX UDP + F8-Wiretap, OBS HUD v2, Игры и Профили, Mod Hub, Гайд покупки</strong></summary>

<br />

| Controller Health Lab & Zero-PII Passport (`F5`, Read-Only) | Прозрачный OBS Browser Source HUD v2 (`/overlay`, `T1` + `FEAT-04`) |
| :---: | :---: |
| [![Controller Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

| DSX Legacy UDP 6969 + F8-Wiretap Inspector (HID Diff / Арбитраж) | Игры и Профили (87 игр + 9 лаунчеров + Свои папки + GitHub Sync) |
| :---: | :---: |
| [![DSX UDP 6969 & Wiretap](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![Игры и Профили](docs/screenshots/games.png)](docs/screenshots/games.png) |

| Mod Hub (27 записей, SHA-256, проверка после патча, откат) | Гайд покупки DualSense (`BDM-010..060` / `AK8CFIZCT2`) и OBS Builder |
| :---: | :---: |
| [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) | [![Гайд покупки DualSense](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png) |

<sub><em>Примечание о приватности: вкладка <strong>System Doctor</strong> (14 read-only проверок локального ПК, также доступна через <code>py run.py doctor</code>) намеренно исключена из галереи, чтобы не публиковать локальную конфигурацию хоста. На скриншоте <strong>Controller Health Lab</strong> показана исключительно Zero-PII карточка диагностики контроллера без данных хоста.</em></sub>

</details>

---

## Что нового в `v0.6.4`, `v0.6.3` и `v0.6.0` — Железо `BDM-010..060`, Scopes & `/overlay` v2, Watchers и Безопасность

### 0. Новое в `v0.6.4` — Железо, Win11 Loopback, Feel Playground, Watchers, Doctor (14) и Hardening
- **Оборудование `BDM-010..BDM-060` (`CFI-ZCT2W`) и read-only `DS5Dongle` (`0xF7`/`0xF8`/`0xF9`):** декодер `decode_board_revision()` определяет ревизию платы (`BDM-010..BDM-060R/M/X` + DualSense Edge), зеркальную раскладку Player LED (`BDM-040..BDM-060`) и устаревшую прошивку (`< 0x0224`) из read-only Feature `0x20`. Телеметрия `awalol/DS5Dongle` (`0xF7` конфиг v5, `0xF8` версия, `0xF9` RSSI dBm + активность Mic/Speaker) строго гейтится zero-transfer вызовом `HidP_GetValueCaps` (**ноль записей во flash** `0xF6`/`0xFA`/`0xFB`), генерируя до 6 предупреждений (`DONGLE_LOCK_VOLUME`, `DONGLE_TRIGGER_REDUCE`, `DONGLE_FORCED_MIC`, `DONGLE_FORCED_SPEAKER`, `DONGLE_OUTDATED_FW`, `DONGLE_WEAK_RSSI`) поверх пассивного `BOOTSEL` детектора и SHA-256 `ds5-bridge-v0.8.0.uf2`.
- **Win11 Per-Process Loopback (`include_tree` / `exclude_tree`), 3.5 мм наушники и gear-safe A2T:** `audio/process_loopback.py` и `_process_follow.py` поддерживают захват с дочерними процессами (`include_tree`) или исключение дерева (`exclude_tree`), кэшируют `E_ACCESSDENIED` (PPL/античиты) без шторма ретраев и автоматически откатываются на System Loopback (в т.ч. при выходе процесса); `live_stream.py` маршрутизирует 3.5 мм гарнитуру в USB 4-ch ch1–2 (`set_headphones_connected()`, обнуляя ch1–2 при отключённых наушниках); **Audio-to-Triggers** получил защиту шестерён `release_safe_gate=True` (блокировка смены при `r2 >= 16`/`l2 >= 16`) и опцию `require_ads_l2`.
- **Feel Playground, 68×20 Sparklines, VCM/A2T Scopes, `theme_boot.js`, `<dialog>` и OBS `/overlay` v2:** Simple UI дополнен интерактивным **Feel Playground** (`🔫 Курок`, `🏹 Лук`, `🏎️ ABS`, `🌧️ Дождь`, `⏹ Стоп`) и живыми 68×20 sparklines на карточках режимов; в Pro Audio Lab добавлены живые осциллографы **VCM** и **A2T**; синхронный `theme_boot.js` устраняет вспышку темы (FOUC) в `auto`/`dark`/`light` (WCAG 2.2 AA/AAA); все опасные подтверждения переведены на нативный `<dialog id="dsb-confirm-dialog">` со стеком `Escape` и возвратом фокуса; **OBS `/overlay` v2** поддерживает раскладки `full`/`compact`/`minimal`/`bar`/`strip`, темы `dark`/`light`/`glass`/`minimal`/`esports`/`chroma`, CSP-чистые бакеты `opacity`/`scale`/`blur`/`hide_offline`/`lang`, GPU-композитный пульс (`will-change: transform, opacity`) и паузу при скрытии в OBS.
- **Cold Standby Watchers, `Win32PowerEventsWatcher`, 4-слотовый DSU, HiDPI Русский трей и расширенный `ctl`:** наблюдатели hot-plug и конфликтов работают в Cold Standby; `core/_runtime/_power_events.py` регистрирует zero-HWND `PowerRegisterSuspendResumeNotification` (дебаунс выхода из сна) + `WTSRegisterSessionNotification` (lock/unlock) + Dock Auto-Sleep; CemuHook/DSU расширен до **4 слотов** (`DSU_MAX_SLOTS = 4` с виртуальными MAC); `core/_runtime/_tray_icon.py` рисует HiDPI-иконки (6 статусов, светлая/тёмная панель задач Windows 11) с русским меню; `ds5-senselink ctl` автоматически находит порт (`_client_discovery.py`) и добавляет `pause`/`resume`/`toggle-pause`, `wait-ready`, `easy cycle`, `haptics toggle`, `overlay-url`, `doctor [--markdown]` и `--soft-fail`.
- **Zero-PII System Doctor (14 проверок + 6 действий + экспорт), `SingleInstanceMutex` и атомарные download-first обновления модов:** 14 read-only проверок (7 базовых + 7 конфликтных, включая `DS5_DONGLE_READINESS`, `SPECIAL_K_PADWAVE_CONFLICT` и `DUALSENSE_MIC_ZERO_VOLUME`), 6 allowlisted действий (`open_windows_sound`, `open_windows_bluetooth`, `open_windows_startup`, `open_steam_game_properties`, `fix_dualsense_haptics_volume`, `fix_dualsense_mic_gain`), экспорт в JSON и GitHub Markdown; Win32 `SingleInstanceMutex` (`CreateMutexW`); транзакционные download-first обновления модов (`mods/_installer_update_tx.py`) скачивают и проверяют SHA-256 до удаления прежней версии с защитой от краша, пакетной установкой, откатом по игре и fail-closed проверкой NTFS junction/симлинков.
- **Фундамент `v0.6.3` / `v0.6.2` / `v0.6.1`:** автономный Tray-Only `.exe` без окна `cmd` (`console=False`, `AttachConsole` через Toolhelp32 без `OpenProcess`), видимые чипы зависимостей **`Требует:`**, защита от устаревшего кэша `synced_mods.json`, глоссарий **`❓ Помощь`**, профиль **`Профиль: Вестерн (RDR2)`**, persistent `direct_hid_yield_games`, честный Standby и контраст Light Theme AAA (`>= 7.29:1`) на графиках Trigger Lab.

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
  - **Обновлённые каталоги (`v0.6.4` + `P8`):** **87 игр** (`43` `native_usb_yield`, `21` автопрофиль, `13` гоночных симуляторов — включая добавленные в `v0.6.4` *Euro Truck Simulator 2*, *American Truck Simulator*, *DiRT Rally 2.0*, *EA SPORTS WRC*, `7` DSU-эмуляторов, `3` DSX UDP 6969, а также новинки 2025–2026: *SILENT HILL f*, *Lost Soul Aside*, *Until Dawn*, *Borderlands 4*, *Resident Evil Requiem*, *Indiana Jones and the Great Circle*, *Battlefield 6*, *ELDEN RING NIGHTREIGN*, *Marvel Rivals*, *Oblivion Remastered*, *Split Fiction*, *WUCHANG: Fallen Feathers*, *Dying Light: The Beast*, *Mafia: The Old Country*, *ARC Raiders*, *Crimson Desert*) и **27 проверенных записей Mod Hub** (`23` GitHub Releases + `4` NexusMods) + пассивные предупреждения о `Special K` / `PadWave`.

### 3. Режим «Управление с дивана» (`P10` + `P11`) — СТРОГО ВЫКЛ ПО УМОЛЧАНИЮ

> [!IMPORTANT]
> **Обе функции Couch Mode (`P10` аккорды контроллера и `P11` навигация UI геймпадом) принудительно ВЫКЛЮЧЕНЫ по умолчанию (`chords_enabled = False`, `couchNavEnabled = False`)**, чтобы кнопки DualSense никогда не срабатывали случайно во время игры. Включить их можно **только вручную через кнопку `🛋️ Управление с дивана`**, которая сначала открывает интерактивную шпаргалку со всеми комбинациями и раздельными тумблерами:
> - **`P10` Аккорды Mute-hold / Edge Fn (ноль `SendInput`, авто-блокировка при `yield_active`):** `Mute + D-Pad ←/→` (переключение 5 режимов с 0.4с подтверждением Lightbar/VCM), `Mute + D-Pad ↑/↓` (сила хаптики/громкость), `Mute + Touchpad` (пауза/старт Live-хаптики), `Mute + Options 1.5с` (чистый ACL-разрыв BT), `Edge Fn + D-Pad ←/→`.
> - **`P11` Навигация UI геймпадом (ноль `SendInput`):** `D-Pad / Левый стик`, `✕` (нажать), `○` (закрыть панель), `L1 / R1` — жёстко защищена проверкой **`!document.hasFocus()` / `document.hidden`** и отключена при `yield_active`, поэтому работает исключительно когда окно DS5SenseLink находится в фокусе.

---

## Инженерный стек Pro (Feature Waves 1–5 и Базовое ядро)

### Feature Wave 1 — Аппаратный микшер, Интерактивный Trigger Lab, A2T, Расширенная телеметрия и OBS HUD
- **`F1` — 7-регистровый аппаратный микшер и тест каналов (`audio/channel_test.py`, `protocol/reports.py`, `mods/dsx_udp.py`):** прямое управление `speaker_volume`, `headphone_volume`, `mic_volume`, `audio_control`, `audio_control2`, `led_brightness`, `motor_power_reduction`; изолированный тест `VCM L / R / Both` и `USB Speaker L / R`; живые аудио-пакеты DSX `Type 10`.
- **`F2` — Интерактивный 10-зонный Trigger Lab, A/B и рецепты `DSB1:` (`core/recipes.py`, `web/static/trigger_canvas.js`):** HiDPI `<canvas>` редактор (мышь + клавиатура `←/→/↑/↓/0–8`), A/B-компаратор L2 vs R2, компактный обмен `DSB1:` (`zlib` + `base64url` + CRC-32 + Trigger Opcode Firewall).
- **`A2T` — Opt-in Gear-Safe Audio-to-Trigger Recoil (`core/audio_trigger.py`):** выключен по умолчанию; импульсы отдачи только на официальных опкодах (`0x21`/`0x25`/`0x26`) с защитой шестерён `release_safe_gate=True` (не меняет эффект при нажатом курке `>= 16`), опцией `require_ads_l2`, адаптивным EMA-полом и лимитом BT `<= 10 Гц`.
- **`F8-Sim` — Гоночные и автосимуляторы (`telemetry/parsers.py`, `telemetry/receivers.py`):** Forza `:5300` (FH5/FH6/FM2023), EA SPORTS F1 24/25/26 `:20777`, Assetto Corsa / ACC / AC EVO SHM, BeamNG `:4444`, Codemasters UDP `:20778` (DiRT Rally 2.0 / EA SPORTS WRC / GRID) и SCS Telemetry SHM (ETS2 / ATS).
- **`T1` — Прозрачный OBS Browser Source HUD v2 (`/overlay`, `web/static/overlay.*`):** `http://127.0.0.1:8765/overlay` с CSP-чистыми параметрами (`layout=full|compact|minimal|bar|strip`, `theme=dark|light|glass|minimal|esports|chroma`, `opacity`, `scale`, `blur`, `hide_offline`, `lang=ru|en`), GPU-композитным пульсом статуса, живой полосой Lightbar, кривыми L2/R2 + декодированным статусом моторов `FEAT-04`, VCM RMS, радаром гироскопа и паузой при скрытии в OBS.

### Feature Wave 2 — Аппаратный пульт & Edge, Трей / Power Guardian, Health Lab и 4-Slot CemuHook/DSU
- **`F3` — Hardware Control Deck и Read-Only DualSense Edge (`core/hardware_deck.py`, `audio/endpoint_volume.py`, `protocol/edge.py`):** opt-in управление громкостью и Mute через чистый `ctypes` **Core Audio COM (`IAudioEndpointVolume`)** (ноль `SendInput`) + read-only декодер **DualSense Edge (`PID 0x0DF2`)** (`Fn-L/R`, лепестки, слот 1–4, механические упоры L2/R2).
- **`F4` — HiDPI Win32 System Tray, Power Guardian, Sleep/Resume & Dynamic Lightbar (`core/win32_tray.py`, `core/_runtime/_tray_icon.py`, `core/_runtime/_power_events.py`, `core/power_guardian.py`, `core/led_effects.py`):** HiDPI системный трей на чистом `ctypes` с русским меню и 6 статусами (`--tray`, `--minimized`), zero-HWND `Win32PowerEventsWatcher` (Sleep/Resume + Lock/Unlock + Dock Auto-Sleep), Idle Trigger Disarm, Auto Eco-Throttle, 5-LED Battery Fuel Bar, чистый разрыв BT через `IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041000C`, без `BluetoothRemoveDevice`) и режимы Lightbar (`static`, `battery`, `charging_pulse`, `audio_reactive`).
- **`F5` — Controller Health Lab и Zero-PII Passport (`core/health_bench.py`, `web/static/health_lab.js`):** строго read-only (**0 записей NVS/EEPROM**): `Polling Hz`, `p50/p95/p99`, потери, 36-секторная круговая диаграмма стиков с теплокартой, drift/snapback, стенд актуаторов и экспорт Zero-PII паспорта в Markdown/JSON.
- **`F6` — 4-слотовый CemuHook / DSU v1001 и Fast HID Input Pump (`telemetry/dsu_server.py`, `protocol/calibration.py`, `core/_runtime/_hid_async.py`):** loopback `127.0.0.1:26760` до 4 слотов (`DSU_MAX_SLOTS = 4`) с виртуальными MAC слотов, заводской read-only калибровкой IMU `0x05` и потоком `FastHidInputPump` (`>=125–250 Гц`).

### Feature Wave 3 — Win11 Per-Process Loopback (`include_tree`/`exclude_tree`), DSP T2, Wiretap, VCM Micro-Detents и Multi-Pad
- **`F7` — Win11 Per-Process WASAPI Loopback (`audio/process_loopback.py`):** захват аудио конкретной игры (`ActivateAudioInterfaceAsync`, Win11 `Build >= 20348`) в режимах `include_tree` / `exclude_tree`, с deny-кэшем `E_ACCESSDENIED` (PPL/античиты), автооткатом на System Loopback и явной деградацией на Win10.
- **`T2` — M/S Center-Duck + Transient Shaper (`audio/haptics.py`):** однопроходный планарный DSP `transient_center_duck` (подавление диалогов по центру + 2/45 мс транзиент-буст, `< 1 мс` на 480 фреймов) + автоматическая маршрутизация 3.5 мм наушников на USB 4-ch ch1–2.
- **`F8-Wiretap` — Read-Only Bridge Wiretap (`core/wiretap.py`):** opt-in буфер на 100 событий по каналам `arbitration`, `hid_diff` и PII-scrubbed `dsx_packet`.
- **`T4` — Trigger-Sync VCM Micro-Detents (`core/trigger_detents.py`):** opt-in тактильные VCM-щелчки по порогам хода L2/R2 с гистерезисом Шмитта без изменения HID-опкодов триггеров.
- **`T3` — Multi-Controller Hub (`core/multi_pad.py`):** до 4 DualSense / Edge на слотах P1–P4 (PS5 LED-маски `0x04 / 0x0A / 0x15 / 0x1B`) с предупреждением о разделяемой полосе BT `0x32`.

### Feature Wave 5 — Pre-Flight Conflict Auditor (14 проверок), F7 Game-Follow, Расширенный `ctl`, Reactive ADS & Performance
- **`FEAT-01` — Pre-Flight Conflict Auditor и System Doctor (`doctor/checks.py`, `doctor/conflicts.py`, `doctor/actions.py`, `doctor/report_export.py`):** 14 read-only проверок (включая `AUDIO_DEFAULT_HIJACK`, `DUALSENSE_HAPTICS_ENDPOINT_HEALTH`, `STEAM_INPUT_CONFLICT`, `COMPETING_HID_APPS`, `DS5_DONGLE_READINESS`, `SPECIAL_K_PADWAVE_CONFLICT`, `DUALSENSE_MIC_ZERO_VOLUME`), 6 строго allowlisted безопасных действий и Zero-PII экспорт в JSON/Markdown.
- **`FEAT-02` — Win11 `F7` Game-Follow Auto-Attach (`core/_runtime/_process_follow.py`):** автопривязка к активному окну игры с deny-кэшем `E_ACCESSDENIED` (PPL), `fallback_to_system_on_exit`, sticky Alt-Tab и приоритетом ручного пина.
- **`FEAT-03` — Расширенный Headless CLI Remote (`web/client.py`, `web/_client_discovery.py`, `ds5-senselink ctl`):** 100% stdlib + Layer 0 пульт с автопоиском запущенного порта и `--soft-fail`: `status`, `battery`, **`easy preset <auto|fps|race|story|eco>`**, **`easy cycle`**, `profile list|select`, `trigger apply|disarm`, `recipe apply`, `haptics start|stop|toggle`, `yield on|off`, `dsu start|stop`, `bt-disconnect`, `slot select`, **`pause|resume|toggle-pause`**, **`wait-ready`**, **`overlay-url`**, **`doctor [--markdown]`** (авто-CSRF, удаление `csrf_token`, Trigger Opcode Firewall, блокировка порта `3240`, коды возврата `0`/`2`/`3`).
- **`FEAT-04` — Decoded Trigger Feedback & Safe Release-Gated ADS `L2→R2` (`protocol/triggers.py`, `core/_runtime/_trigger_rules.py`):** декодирование статус-байтов моторов триггеров в `/api/state`, Simple UI и `/overlay`, 2-ступенчатый пресет `returnal_dual_stage` и opt-in связка `L2→R2` со строгим release-gate (`r2 < 16`).
- **`FEAT-05` & `PERF-01..09`:** per-profile `haptics_dsp` override, opt-in пульс разряда `10%/5%`, планарный 48 кГц DSP (`1.92–2.60×`), обход Win11 EcoQoS + MMCSS `AVRT_PRIORITY_HIGH`, событийный WASAPI `EVENTCALLBACK` (`-73.5%` задержки), coalescing WS-бродкастер (`131.5×`) и холодный CLI (`2.7×`).

### HID-протокол и Безопасность
- Побитовый USB `0x01`/`0x02` (`64 B`/`48 B`) и BT `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) с TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`), декодирование `BDM-010..BDM-060` (`CFI-ZCT2W`) из Feature `0x20`, read-only телеметрия `DS5Dongle` (`0xF7`/`0xF8`/`0xF9` через `HidP_GetValueCaps`, ноль flash-записей), сохранение аудио-хаптики (`valid_flag0 = 0x01|0x02` + `valid_flag2 = 0x04`), **Trigger Opcode Firewall** (`0xFC–0xFE` и legacy заблокированы) и 6-уровневый арбитраж `MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT`.
- Строгий loopback (`127.0.0.1`), строгий **CSP** (`default-src 'self'; script-src 'self'; style-src 'self'`), `X-Frame-Options: DENY`, `Permissions-Policy`, защита CSRF/CSWSH/DNS-rebinding, защита от дубликатов JSON-ключей, `SingleInstanceMutex`, `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`), fail-closed проверки `IO_REPARSE_TAG_NAME_SURROGATE` / NTFS junction, кастомные правила **Semgrep** (`.semgrep/dualsense_invariants.yml`), хэш-закреплённый **`requirements.lock`** (`pip-audit`), `0` runtime-циклов импорта и строгий запрет на автозапуск `.exe`/`.rar`/`.uf2`.

---

## Документация

- [docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md) — **Гид по переезду и настройке на Windows 11 (`v0.6.4`)** (`23H2 / 24H2 / 26H2`, Simple/Pro UI, `BDM-010..060` & read-only `DS5Dongle` `0xF7`–`0xF9`, `include_tree`/`exclude_tree` + `E_ACCESSDENIED` deny-кэш, 3.5 мм наушники, `Win32PowerEventsWatcher`, 14-проверочный Doctor, `SingleInstanceMutex`, HiDPI трей и пересборка `.exe`).
- [docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md) — **Гайд по покупке DualSense** (`BDM-060` / `CFI-ZCT2W` `AK8CFIZCT2`, таблица FCC ID `BDM-010..060` и Edge, план USB-C + `DS5Dongle` / Bluetooth, предупреждение про Intel CNVi).
- [docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md) — верифицированный обзор open-source проектов, аппаратных донглов (`DS5Dongle` ~$7), честное сравнение с DSX в Steam и сценарии для Windows 10 / 11.
- [docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md) — байтовая спецификация USB/BT отчётов, CRC-32 сидов, опкодов триггеров, аудио-хаптики и драйверной безопасности (включая изоляцию порта `3240`).
- [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md) — слоистая архитектура `v0.6.4` (`0` runtime-циклов импорта, `16` плоских JS-модулей, `_power_events.py`, `_tray_icon.py`, `_installer_update_tx.py`, `doctor/{actions,report_export}.py`, `.semgrep/dualsense_invariants.yml`, `requirements.lock`) и дорожная карта Фазы 2 (`.NET 10` / `HIDMaestro.Core` / `usbip-win2`, порт `3241+`).
- [CONTRIBUTING.md](CONTRIBUTING.md) — правила разработки (на английском), лицензионная гигиена MIT, требования безопасности Mod Hub и Trigger Opcode Firewall.

---

## Устранение неполадок (Windows 10 / 11)

- **`py` vs `python` и виртуальное окружение (`.venv`):**
  ```powershell
  py -3.13 -m venv .venv
  .\.venv\Scripts\Activate.ps1
  python -m pip install -e .
  ```
- **Команда `ds5-senselink` (или `dualsense-bridge`) не найдена в `PATH`:** запускайте через `py -m dualsense_bridge ...` или `py run.py ...` (`doctor` и `probe-hid` работают на чистом stdlib).
- **Баг «USB после Bluetooth» (тихая аудио-хаптика по кабелю):** если DualSense был подключён по Bluetooth, а затем кабелем USB-C, прошивка Sony может не поднять 4-канальное USB-аудио (`VID_054C`). В `v0.6.0` встроенный наблюдатель предупредит об этом тихим уведомлением. **Решение:** зажмите кнопку **PS на 10 секунд** до полного выключения геймпада, затем снова подключите USB-C и проверьте через `py run.py doctor`.
- **Конфликт HID со Steam Input / DS4Windows / HidHide:** в Simple Mode карточка игры подсветит конфликт Steam Input и даст кнопку копирования ссылки `steam://nav/games/details/<AppID>`; отключите Steam Input для контроллеров PlayStation, закройте DS4Windows или добавьте DS5SenseLink в исключения **HidHide**.
- **Запрос брандмауэра Windows (UDP-порты):** серверы **DSX UDP (`6969`)**, **CemuHook/DSU (`26760`)** и приёмники телеметрии (**Forza `5300`**, **F1 `20777`**, **Codemasters `20778`**, **BeamNG `4444`**) биндятся **только на `127.0.0.1` (loopback)**, причём `P3` открывает лишь порт активной гоночной игры/эмулятора. Порт `3240` жёстко зарезервирован и никогда не используется.

---

## Внешние сопутствующие инструменты (вне скоупа DS5SenseLink)

DS5SenseLink придерживается строгой политики **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene**: мы намеренно **не** включаем запись в NVS/EEPROM, прошивку Pico (`DS5Dongle.uf2` переносится вручную с проверкой SHA-256), драйверы ядра (`ViGEmBus` / `HidHide`), `SendInput`, инъекции DX/VK и опасные опкоды `0xFC–0xFE`. Для стримерского HUD откройте локальный OBS Browser Source: `http://127.0.0.1:8765/overlay`. Для задач вне скоупа:

- **Калибровка стиков / TMR (NVS Flash):** [dualshock-tools.github.io](https://dualshock-tools.github.io/) (браузерный WebHID)
- **Официальная прошивка и профили DualSense Edge (EEPROM):** [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html)
- **Эмуляция виртуального X360 / DS4 (драйвер ядра — учитывайте античиты):** [DS4Windows (`schmaldeo`)](https://github.com/schmaldeo/DS4Windows) + [ViGEmBus](https://github.com/nefarius/ViGEmBus) / [HidHide](https://github.com/nefarius/HidHide)
- **ИИ-шумоподавление микрофона (поверх Click-Proof Mic DSP):** [NVIDIA Broadcast](https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/) / [Krisp](https://krisp.ai/) / [SteelSeries Sonar](https://steelseries.com/gg/sonar)

---

## Разработка и тесты

```powershell
py -m pip install -e ".[dev]"

# Полный набор (1 740+ unit/fuzz/concurrency/mutation/E2E и EXE-packaging тестов, branch+statement coverage >= 95%)
py -m pytest -q --cov-branch --cov-fail-under=95

# Ключевые наборы (Audio/Doctor, HID/DS5Dongle, Mods/Scanner, Web API, Tray, WCAG/Overlay, Chaos, Hypothesis & Playwright E2E)
py -m pytest -q --no-cov tests/test_v064_audio_doctor.py tests/test_v064_synthetic_hid.py tests/test_v064_mods_scanner.py tests/test_v064_web_api.py tests/test_v064_win32_tray.py tests/test_v064_css_wcag_static.py tests/test_v064_playwright_deep.py

# Линтер, строгая типизация (213 Python-файлов), JS-синтаксис (16/16), Semgrep SAST + инварианты и pip-audit
py -m ruff check src tests run.py scripts dualsense_bridge.spec
py -m mypy --strict --explicit-package-bases src tests run.py scripts
Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
uvx semgrep --no-git-ignore --error --config p/security-audit --config p/secrets --config p/github-actions --config .semgrep/dualsense_invariants.yml src run.py scripts .github
uvx pip-audit --strict --require-hashes --disable-pip -r requirements.lock
```

Полный список проверяемых JS-модулей (16/16) в `src/dualsense_bridge/web/static/`: `app.js`, `catalog_ui.js`, `dualsense_svg.js`, `easy_games_ui.js`, `easy_ui.js`, `features_ui.js`, `health_lab.js`, `overlay.js`, `panels.js`, `power_deck_ui.js`, `pro_lab_ui.js`, `ru_errors.js`, `theme_boot.js`, `trigger_canvas.js`, `visual_fx.js`, `visual_widgets.js`.

---

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
