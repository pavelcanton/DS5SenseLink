# DualSense Bridge

**🇷🇺 Русский** | [🇬🇧 English](README.en.md)

[![CI](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Status: v0.4.0-beta](https://img.shields.io/badge/Status-v0.4.0--beta-orange.svg)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.4.0-beta)

> [!NOTE]
> **Статус `v0.4.0-beta`:** Добавлена **динамическая синхронизация каталогов игр, модов и гайда с GitHub в 1 клик** (без пересборки `.exe` и без фоновых запросов), **добавление и удаление собственных игр (`.exe`) и модов прямо из Web UI** с живым hot-reload, а также **еженедельный GitHub Actions авто-PR** для обновлений релизов модов. Программный стек проверен независимыми хард-тестами (**318 тестов: 312 основных + 6 property-fuzz с 6000+ входов, покрытие 99.1% строк / 97.5% веток [98.7% общее], 15/15 мутантов, 0 находок Semgrep, 0 ошибок `ruff` / `mypy --strict` / `node --check`**), готовый **`DualSenseBridge.exe`** доступен в [Releases](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.4.0-beta). Физическая проверка на реальном железе **`BDM-060` (`CFI-ZCT2W`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`)** ещё впереди — отчёты и Pull Request'ы приветствуются! См. [CONTRIBUTING.md](CONTRIBUTING.md).

<p align="center">
  <img src="docs/screenshots/overview.png" alt="DualSense Bridge — локальная Web-панель (вкладка Контроллер и Связь, Mock-симулятор)" width="100%" />
  <br />
  <sub><em>Локальная Web-панель DualSense Bridge (вкладка «Контроллер и Связь»). Все скриншоты в README сняты во встроенном <code>Mock</code>-симуляторе (<code>py run.py serve --mock</code>).</em></sub>
</p>

---

Открытый модульный софт-переходник (MIT) и локальная 9-вкладочная панель управления для **Sony DualSense / DualSense Edge** на **Windows 10 / 11** (провод **USB-C / `DS5Dongle`** и беспроводной **Bluetooth**):

- каталог из **57 игр** с двойной политикой авто-уступки `native_usb_yield` (TLOU 1/2, RDR2, GTA V Enhanced, предзагруженный профиль **GTA VI** и свежие релизы) и **read-only сканером установленных игр** (Steam / Epic / Rockstar);
- комплаентный **Mod Hub** (**25 записей**: 21 GitHub Releases + 4 NexusMods) с пакетным выбором галочками, проверкой SHA-256, защитой от Zip-Slip/симлинков, автобэкапом и откатом в 1 клик + безопасным потоком для **NexusMods** без автозапуска;
- живой движок **Live Audio-to-Haptics** на чистом `ctypes` **WASAPI 4-ch (`0x0033`)** + потокобезопасный **Bluetooth `0x32` TLV** и **Click-Proof Mic DSP**;
- нативная **Racing Telemetry** (Forza, EA SPORTS F1 24/25/26, Assetto Corsa / ACC / AC EVO, BeamNG.drive);
- **Trigger Lab** с фаерволом опкодов (`0xFC–0xFE` заблокированы), сервер модов **DSX Legacy UDP 6969 (v2 + v3.1+)**, **9-вкладочный Web UI**, **Гайд покупки DualSense** и read-only **System Doctor**.

Запускается **сразу** на Python 3.11+ (проверено на **Python 3.13** через `py`) без сторонних C/аудио-библиотек, без установки драйверов, без изменения системных служб и без конфликта с существующими локальными USB/IP-службами (например, `RuDesktop` `usbipd.exe` на TCP-порту `3240`).

---

## Быстрый старт

```powershell
# 0. Установка зависимостей (или editable-установка)
py -m pip install -e .

# 1. Read-only диагностика ПК (Windows 10/11 WASAPI loopback, порт 3240, usbip2_ude, BT, HID, Audio)
py run.py doctor

# 2. Поиск подключённых DualSense HID и аудио-устройств
py run.py probe-hid

# 3. Тест генерации адаптивного триггера с выводом сырого HID HEX
py run.py trigger-test --preset heavy_rifle --side right --mock

# 4. Запуск 9-вкладочной Web-панели (127.0.0.1:8765) + DSX UDP сервера (127.0.0.1:6969)
py run.py serve --mock
```

*(Также работает через `$env:PYTHONPATH = "src"; py -m dualsense_bridge ...` или командой `dualsense-bridge ...` после `py -m pip install -e .`. Когда физический DualSense подключён по USB-C, `DS5Dongle` или Bluetooth, уберите `--mock` — адаптер автоматически откроет нативный Win32 HID интерфейс.)*

### Автономный Windows `.exe` (`DualSenseBridge.exe`)

Готовый бинарник без установки Python доступен в [GitHub Releases (`v0.4.0-beta`)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.4.0-beta) вместе с файлом контрольных сумм `SHA256SUMS.txt`.

- **Двойной клик по `DualSenseBridge.exe`:** запускает локальную Web-панель (`http://127.0.0.1:8765`) + DSX UDP `6969` и автоматически открывает браузер (при отсутствии физического контроллера включается `Mock`-симулятор). Профили, синхронизированные/пользовательские каталоги и кэш Mod Hub сохраняются в `%LOCALAPPDATA%\DualSenseBridge` (или в папку из переменной `DUALSENSE_DATA_DIR`).
- **Запуск из терминала с флагами:**
  ```powershell
  .\DualSenseBridge.exe --version
  .\DualSenseBridge.exe doctor --json
  .\DualSenseBridge.exe probe-hid
  .\DualSenseBridge.exe sync-catalogs
  .\DualSenseBridge.exe serve --mock --port 8765 --no-browser
  ```
  *(Дополнительные переменные окружения: `DUALSENSE_NO_BROWSER=1` отключает автооткрытие браузера, `DUALSENSE_NO_PAUSE=1` отключает паузу консоли при фатальной ошибке.)*
- **Сборка и живой smoke-тест из исходников:**
  ```powershell
  py -m pip install -e ".[build]"
  py scripts/build_exe.py        # собирает dist/DualSenseBridge.exe и прогоняет CLI/HTTP/CSRF/WS smoke-тесты
  py scripts/build_exe.py --onedir
  py scripts/build_exe.py --smoke-only
  ```

---

## Скриншоты интерфейса

> Все скриншоты (`1440×900`) сняты локально во встроенном **`Mock`-симуляторе** (`py run.py serve --mock`). Нажмите на любое изображение, чтобы открыть в полном размере.

| Trigger Lab & 10-зонная кривая (`0xFC–0xFE` заблокированы) | Живой поток Audio-to-Haptics (WASAPI / BT `0x32` + Mic DSP) |
| :---: | :---: |
| [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) | [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) |

| Racing Telemetry (Forza / F1 / AC / AC EVO / BeamNG) | Mod Hub (25 записей, SHA-256, локальный `.zip`, откат) |
| :---: | :---: |
| [![Racing Telemetry](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) | [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) |

<details>
<summary><strong>Ещё вкладки интерфейса: Игры и Профили, DSX UDP 6969, Гайд покупки</strong></summary>

<br />

| Игры и Профили (57 игр + Read-Only сканер) | DSX Legacy UDP 6969 (v2 + v3.1+ и фаервол опкодов) |
| :---: | :---: |
| [![Игры и Профили](docs/screenshots/games.png)](docs/screenshots/games.png) | [![DSX UDP 6969](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) |

**Гайд покупки DualSense и интерактивная проверка ревизии (`BDM-060` / `AK8CFIZCT2`):**

[![Гайд покупки DualSense](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png)

<sub><em>Примечание: вкладка <strong>System Doctor</strong> (read-only диагностика локального ПК, также доступна через <code>py run.py doctor</code>) намеренно опущена из галереи, чтобы не публиковать локальную конфигурацию хоста.</em></sub>

</details>

---

## Что внутри

- **Каталог из 57 игр, Dual-Connection Auto-Yield и Read-Only Сканер (`core/`, `data/games_catalog.json`)**:
  - **57 проверенных игр** (`33` с `native_usb_yield`, `9` гоночных симуляторов, `3` под DSX UDP 6969, `12` автопрофилей), включая **The Last of Us Part I & II Remastered**, **Red Dead Redemption 2**, **GTA V Enhanced / Legacy**, предзагруженный профиль **Grand Theft Auto VI (Preload)**, Cyberpunk 2077, Kingdom Come: Deliverance II, DOOM: The Dark Ages и новинки.
  - **Двойная политика подключения**: по **USB-C / `DS5Dongle`** мост автоматически переходит в `native_usb_yield` (уступает HID и 4-канальный WASAPI нативному Sony PC SDK игры); по обычному **Bluetooth** автоматически применяет игровой профиль и живой BT `0x32` Audio-to-Haptics. Отдельно поддерживается режим `Direct-HID Yield` для прямых HID-модов (например, `OldKrab/rdr2-dualsense`).
  - **Read-Only Сканер установленных игр (`core/game_scanner.py`)**: только чтение Steam `libraryfolders.vdf` / `appmanifest_*.acf`, манифестов Epic `.item` и реестра Rockstar — без каких-либо изменений в папках игр.
- **Комплаентный Mod Hub (`mods/`, `data/mods_catalog.json`)**:
  - **25 записей** (`21` Tier 1 GitHub Releases, включая прошивку `awalol/DS5Dongle v0.8.0 .uf2`, моды RDR2/GTA V/Control/Dead Space/DOOM/SH2 и загрузчики ScriptHook/LemonUI/ASI Loader + `4` Tier 2 NexusMods) с выбором **галочками** для пакетной загрузки.
  - Строгий **HTTPS-allowlist** (`github.com`, `api.github.com`, `objects/release-assets.githubusercontent.com`, `api.nexusmods.com`, `*.nexus-cdn.com`), проверка контрольных сумм **SHA-256 / `SHA256SUMS` / `.sha256` / нативного `assets[].digest` GitHub** (транспортная целостность CDN; при задании `pinned_sha256` также защищает от перезаписи изменяемых тегов), блокировка **Zip-Slip**, POSIX-симлинков, case-коллизий NTFS, зарезервированных имён Windows и zip-бомб.
  - Автоматический **бэкап перезаписываемых файлов и откат (Rollback) в 1 клик**; установщики `.exe`, архивы `.rar` и прошивки `.uf2` только сохраняются в `downloads/mods/` и **никогда не запускаются автоматически**.
  - **Комплаентный NexusMods-поток**: официальные ссылки в 1 клик + локальный импорт `.zip` в панель, либо опциональный эфемерный **Premium API Key** только на текущую сессию (никогда не записывается на диск и не попадает в манифесты/логи).
- **Live Audio-to-Haptics и Click-Proof Mic DSP (`audio/`)**:
  - **Чистый `ctypes` WASAPI (`audio/wasapi_ctypes.py`, `audio/wasapi_com.py`, `audio/live_stream.py`)**: системный loopback-захват (`0x88060000`, 10 мс silence guard, MMCSS `"Pro Audio"`) без сторонних аудиопакетов → нативный **4-канальный USB-рендер `0x0033`** (строгий отбор `VID_054C` по `PKEY_Device_InstanceId`, без `AUTOCONVERTPCM`) либо **потокобезопасный Bluetooth `0x32` TLV** (`3 кГц int8`, такт `10.67 мс`, авто-пауза при `native_usb_yield`).
  - 4-канальный кроссовер, синтез **Rumble-to-VCM 60/160 Гц**, ресемплер 16:15 (`512 → 480`) и **Click-Proof Mic DSP** (`DualPulse`: 100 Гц 2-й порядок Баттерворт HPF + 5 мс hop RMS gate, 20 мс open, 30 мс look-ahead, -30 дБ пол + `+12 дБ` tanh soft-clip).
  - Автоматическое распознавание сборки ОС: на **Windows 10 (< Build 20348, включая 22H2 / 19045)** включается явный fallback на system-wide WASAPI loopback, а на **Windows 11 / Build 20348+** поддерживается per-process loopback.
- **Racing Telemetry (`telemetry/`)**:
  - Встроенные приёмники и бинарные парсеры: **Forza** UDP `:5300` (`232/311/324/331 B` — FH5, FH6 Preload, FM2023), **EA SPORTS F1 24/25/26** UDP `:20777` (`60 B`/`59 B` + `MotionEx`), **Assetto Corsa / ACC** (`Local\acpmf_physics`, `800 B`), **Assetto Corsa EVO** (`Local\acevo_pmf_physics`) и **BeamNG.drive** OutGauge `:4444`.
  - Динамическая трансляция ABS, трекшн-контроля, пробуксовки, оборотов и ручника на адаптивные триггеры L2/R2 и Lightbar с автоматическим сбросом при `IsRaceOn=0`.
- **Побитовый HID-протокол и Trigger Opcode Firewall (`protocol/`)**:
  - USB `0x01`/`0x02` (`64 B`/`48 B`), BT `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) с TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`), автозащита от сброса аудио-хаптики (`valid_flag0 = 0x01|0x02` + `valid_flag2 = 0x04`).
  - Все официальные (`0x05/0x21/0x25/0x26`) и расширенные (`0x22/0x23/0x27`) опкоды `Nielk1` + строгий **Trigger Opcode Firewall**, блокирующий опасные `0xFC–0xFE` и устаревшие legacy-опкоды.
- **DSX v2 + v3.1+ Legacy UDP 6969 (`mods/dsx_udp.py`) и арбитраж приоритетов (`core/`)**:
  - Полная обработка пакетов Types `0..11` (триггеры, RGB, LEDs, Rumble, Haptics, Base64 Audio, Status Reply) с фаерволом опкодов и арбитражем `MOD_UDP > MANUAL_LAB > TELEMETRY > GAME_PROFILE > DEFAULT` + запись, экспорт и воспроизведение кривых Trigger Lab.
- **9-вкладочный Local Web UI (`web/`)**:
  - Вкладки: **Контроллер и Связь** (интерактивный SVG DualSense + Dual-Connection Auto-Yield), **Trigger Lab & Запись** (10-зонная кривая + рекордер), **Аудио-хаптика Live** (WASAPI / BT `0x32` + Mic DSP), **Racing Telemetry** (живые счётчики + симулятор), **Игры и Профили** (сканер + 57 игр), **Mod Hub** (галочки + локальный `.zip` + откат), **DSX UDP 6969**, **Гайд покупки** (с проверкой ревизии по модели/FCC ID/серийнику) и **System Doctor**.
  - Строгий биндинг на loopback (`127.0.0.1`), `CSP default-src 'self'`, `X-Frame-Options: DENY`, защита от CSRF/CSWSH и DNS rebinding.

---

## Документация

- [docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md) — **Гайд по покупке DualSense** (`BDM-060` / `CFI-ZCT2W` `AK8CFIZCT2`, точная таблица FCC ID `BDM-010..060` и Edge, план двойного подключения USB-C + `DS5Dongle` / Bluetooth для Windows PC, предупреждение о несовместимости Intel CNVi на старых чипсетах).
- [docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md) — верифицированный обзор open-source проектов, аппаратных донглов (`DS5Dongle` ~$7), честное сравнение с DSX в Steam и сценарии для Windows 10 / 11.
- [docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md) — байтовая спецификация USB/BT отчётов, CRC-32 сидов, опкодов триггеров, аудио-хаптики и драйверной безопасности (включая изоляцию порта `3240`).
- [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md) — слоистая архитектура и дорожная карта Фазы 2 на `.NET 10` / `HIDMaestro.Core` / `usbip-win2` (порт `3241+`).
- [CONTRIBUTING.md](CONTRIBUTING.md) — правила разработки (на английском), лицензионная гигиена MIT, требования безопасности Mod Hub и Trigger Opcode Firewall.

---

## Устранение неполадок (Windows 10 / 11)

- **`py` vs `python` и виртуальное окружение (`.venv`):** На Windows рекомендуется запускать через лаунчер `py` и изолировать зависимости:
  ```powershell
  py -3.13 -m venv .venv
  .\.venv\Scripts\Activate.ps1
  python -m pip install -e .
  ```
- **Команда `dualsense-bridge` не найдена в `PATH`:** Запускайте напрямую через `py -m dualsense_bridge ...` или `py run.py ...` (команды `py run.py doctor` и `py run.py probe-hid` работают полностью на стандартной библиотеке даже до `pip install`).
- **Баг «USB после Bluetooth» (тихая аудио-хаптика по кабелю):** Если DualSense ранее был подключён по Bluetooth, а затем воткнут по USB-C, прошивка Sony может не поднять 4-канальное USB-аудиоустройство. **Решение:** зажмите кнопку **PS на 10 секунд** до полного выключения геймпада, затем снова подключите кабель USB-C и проверьте `py run.py doctor` / `py run.py probe-hid`.
- **Конфликт HID со Steam Input / DS4Windows / HidHide:** Если физический HID-интерфейс не открывается (`Access Denied` / занят) или в играх двоятся нажатия, отключите Steam Input для контроллеров PlayStation для нужной игры, закройте DS4Windows или добавьте Python / DualSense Bridge в исключения **HidHide**.
- **Запрос брандмауэра Windows (UDP `6969` / гоночная телеметрия):** DSX UDP (`6969`) и приёмники Forza (`5300`), F1 (`20777`), BeamNG (`4444`) слушают **только `127.0.0.1` (loopback)** и не открывают порты в локальную сеть или интернет.

---

## Внешние сопутствующие инструменты (вне скоупа DualSense Bridge) / External Companion Tools

DualSense Bridge придерживается строгой политики **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene**: мы намеренно **не** включаем запись в NVS-память контроллера, драйверы ядра (`ViGEmBus` / `HidHide`), опасные заводские опкоды `0xFC–0xFE` и сторонние аудио-комбайны. Для встроенного стримерского HUD откройте локальный OBS Browser Source: `http://127.0.0.1:8765/overlay` (`?compact=1&show=triggers,haptics,gyro,battery`). Для задач вне скоупа используйте профильные инструменты:

- **Калибровка стиков / TMR (NVS Flash):** [dualshock-tools.github.io](https://dualshock-tools.github.io/) (браузерный WebHID)
- **Официальная прошивка и профили DualSense Edge (EEPROM):** [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html)
- **Эмуляция виртуального X360 / DS4 (драйвер ядра — учитывайте античиты):** [DS4Windows (`schmaldeo`)](https://github.com/schmaldeo/DS4Windows) + [ViGEmBus](https://github.com/nefarius/ViGEmBus) / [HidHide](https://github.com/nefarius/HidHide)
- **ИИ-шумоподавление микрофона (поверх встроенного Click-Proof Mic DSP):** [NVIDIA Broadcast](https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/) / [Krisp](https://krisp.ai/) / [SteelSeries Sonar](https://steelseries.com/gg/sonar)

---

## Разработка и тесты

```powershell
py -m pip install -e ".[dev]"
py -m pytest -q --cov-branch --cov-fail-under=95
py -m pytest -q --no-cov tests/test_fuzz_properties.py
py -m ruff check src tests run.py scripts
py -m mypy --strict --explicit-package-bases src tests run.py scripts
node --check src/dualsense_bridge/web/static/app.js
node --check src/dualsense_bridge/web/static/panels.js
node --check src/dualsense_bridge/web/static/catalog_ui.js
node --check src/dualsense_bridge/web/static/trigger_canvas.js
node --check src/dualsense_bridge/web/static/features_ui.js
node --check src/dualsense_bridge/web/static/overlay.js
```

---

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
