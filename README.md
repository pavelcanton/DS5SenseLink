# DualSense Bridge

**🇷🇺 Русский** | [🇬🇧 English](README.en.md)

[![CI](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/dualsense-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?logo=python&logoColor=white)](pyproject.toml)
[![Status: v0.5.0-beta](https://img.shields.io/badge/Status-v0.5.0--beta-orange.svg)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.5.0-beta)

> [!NOTE]
> **Статус `v0.5.0-beta` (Feature Waves 1–5 + Wave 6 QA Hardening, Windows 11 26H2 Verified):** Автономный **`DualSenseBridge.exe`** (`14.80 MiB`, собран и проверен на **Windows 11 26H2 Build `26300`**) включает весь стек **Feature Waves 1–3** (`F1` 7-рег. микшер + тест каналов, `F2` `<canvas>` Trigger Lab + `DSB1:` + A/B, `A2T`, `F8-Sim` Codemasters/SCS, OBS `/overlay`, `F3` Hardware Deck/Edge, `F4` Win32 Tray + Power Guardian + Dynamic Lightbar, `F5` Health Lab, `F6` CemuHook/DSU `:26760`, `F7` Win11 Per-Process WASAPI, `T2` DSP, `F8-Wiretap`, `T4` Micro-Detents, `T3` Multi-Pad P1–P4) плюс **Wave 5 (`PERF-01..09` + `FEAT-01..05`)**: pre-flight аудитор конфликтов `doctor`, Win11 `F7` Game-Follow автопривязку, headless CLI-пульт `ctl`, безопасную release-gated связку ADS `L2→R2` + `returnal_dual_stage`, per-profile `haptics_dsp` и opt-in тактильный пульс разряда `10%/5%`.
>
> **Качество и безопасность (`v0.5.0-beta`):** **1 183 теста пройдено (0 failed, 0 skipped)** (**96.64%** комбинированного покрытия строк и веток по **24 217 строкам / 7 526 веткам**; **23 файла на 100%**), включая adversarial concurrency-тесты, **Hypothesis** property-based fuzzing, живой headless **Edge Playwright E2E** и упаковку `DualSenseBridge.exe`; **0** ошибок `ruff`, **0** ошибок `mypy --strict` по всем **138 файлам** (`src`, `tests`, `run.py`, `scripts`), **10/10** `node --check` JS-файлов OK, **0** находок Semgrep по **158 правилам / 226 файлам**, соответствие **WCAG 2.2 AA** (`forced-colors` 14.37:1–21.0:1) и строгому **CSP** (`0` `.style.*` / `innerHTML`), пассивный `doctor --json` завершается с кодом `0` (**11 проверок**, **0 PII**). Физическая проверка на реальном железе **`BDM-060` (`CFI-ZCT2W`) + Raspberry Pi Pico 2 W (`awalol/DS5Dongle v0.8.0`)** ещё впереди — отчёты и Pull Request'ы приветствуются! См. [CONTRIBUTING.md](CONTRIBUTING.md).

<p align="center">
  <img src="docs/screenshots/overview.png" alt="DualSense Bridge — локальная Web-панель (вкладка Контроллер и Связь, Mock-симулятор)" width="100%" />
  <br />
  <sub><em>Локальная Web-панель DualSense Bridge (вкладка «Контроллер и Связь»). Все скриншоты в README сняты локально во встроенном <code>Mock</code>-симуляторе (<code>py run.py serve --mock</code>).</em></sub>
</p>

---

Открытый модульный софт-переходник (MIT) и локальная 9-вкладочная панель управления для **Sony DualSense / DualSense Edge** на **Windows 10 / 11** (провод **USB-C / `DS5Dongle`** и беспроводной **Bluetooth**):

- **Мульти-контроллеры (`T3`) и двойная связь:** до **4 одновременных DualSense / Edge** (слоты **P1–P4** с PS5 LED-масками `0x04 / 0x0A / 0x15 / 0x1B` и индивидуальными профилями), двойная политика авто-уступки `native_usb_yield`, **Hardware Mute & Edge Deck (`F3`)** через Core Audio COM (`IAudioEndpointVolume`, ноль `SendInput`), **Win32 System Tray (`--tray`, `--minimized`)**, **Eco-Battery Power Guardian** и **Dynamic Lightbar (`F4`)**;
- **Trigger Lab (`F2`) и VCM-детенты (`T4`):** интерактивный 10-зонный `<canvas>` редактор кривых, A/B-компаратор (L2 vs R2), переносимые рецепты **`DSB1:`** (CRC-32 + фаервол опкодов `0xFC–0xFE`), рекордер сессий, opt-in **Audio-to-Trigger Recoil (`A2T`)** и opt-in **Trigger-Sync VCM Micro-Detents (`T4`)**;
- **Live Audio-to-Haptics Pro (`F1`, `F7`, `T2`):** чистый `ctypes` **WASAPI 4-ch (`0x0033`)** + потокобезопасный **Bluetooth `0x32` TLV**, **Win11 (`Build >= 20348`) Per-Process Loopback (`F7`)** с явным fail-closed fallback на Win10, **M/S Center-Duck + Transient Shaper (`T2`)**, **7-регистровый аппаратный микшер + тест каналов (`F1`)** и **Click-Proof Mic DSP**;
- **Racing Telemetry (`F8-Sim`), DSU Motion (`F6`) и OBS HUD (`T1`):** Forza `:5300`, EA SPORTS F1 24/25/26 `:20777`, Assetto Corsa / ACC / AC EVO SHM, BeamNG `:4444`, **Codemasters UDP `:20778`** (Dirt Rally 2.0 / EA WRC / GRID), **SCS SHM** (ETS2 / ATS), **CemuHook/DSU v1001 UDP `:26760`** с калибровкой IMU `0x05` и отдельным `FastHidInputPump` (`>=125–250 Гц`), а также прозрачный **OBS Browser Source HUD (`/overlay`)**;
- **57 игр, Mod Hub (25 записей), DSX UDP 6969 + F8-Wiretap и Health Lab (`F5`):** каталог из **57 игр** с 1-клик синхронизацией с GitHub, CRUD своих игр/модов и read-only сканером (Steam / Epic / Rockstar); комплаентный **Mod Hub** (SHA-256, защита от Zip-Slip/симлинков, локальный `.zip` и откат в 1 клик); **DSX Legacy UDP 6969 (v2 + v3.1+, включая живой `Type 10`)** + read-only **F8-Wiretap Inspector**; read-only **Controller Health Lab & Zero-PII Passport (`F5`)** и **System Doctor**.

Запускается **сразу** на Python 3.11+ (проверено на **Python 3.13** через `py`) без сторонних C/аудио-библиотек, без установки драйверов ядра, без записи в NVS/EEPROM контроллера, без изменения системных служб и без конфликта с существующими локальными USB/IP-службами (например, `RuDesktop` `usbipd.exe` на TCP-порту `3240`).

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

# 5. Расширенный запуск: системный трей Windows, свёрнутый старт и CemuHook/DSU UDP :26760
py run.py serve --mock --tray --dsu-port 26760
py run.py serve --minimized --dsu-port 26760   # --minimized автоматически включает --tray и --no-browser
```

**Основные флаги `serve`:** `--host 127.0.0.1` (только loopback), `--port 8765`, `--udp-port 6969` (`0` — выкл.), `--dsu-port 0` (выкл. / opt-in по умолчанию; укажите `26760` для включения CemuHook/DSU; порт `3240` запрещён для `--port`, `--udp-port` и `--dsu-port`), `--mock`, `--wire-mode {usb,bluetooth}`, `--no-browser`, `--tray`, `--minimized`.

*(Также работает через `$env:PYTHONPATH = "src"; py -m dualsense_bridge ...` или командой `dualsense-bridge ...` после `py -m pip install -e .`. Когда физический DualSense подключён по USB-C, `DS5Dongle` или Bluetooth, уберите `--mock` — адаптер автоматически откроет нативный Win32 HID интерфейс.)*

### Автономный Windows `.exe` (`DualSenseBridge.exe`)

Готовый бинарник без установки Python доступен в [GitHub Releases (`v0.5.0-beta`)](https://github.com/pavelcanton/dualsense-bridge/releases/tag/v0.5.0-beta) вместе с файлом контрольных сумм `SHA256SUMS.txt` и включает все возможности Feature Waves 1–3.

- **Двойной клик по `DualSenseBridge.exe`:** запускает локальную Web-панель (`http://127.0.0.1:8765`) + DSX UDP `6969` и автоматически открывает браузер (при отсутствии физического контроллера включается `Mock`-симулятор). Профили, синхронизированные/пользовательские каталоги и кэш Mod Hub сохраняются в `%LOCALAPPDATA%\DualSenseBridge` (или в папку из переменной `DUALSENSE_DATA_DIR`).
- **Запуск из терминала с флагами:**
  ```powershell
  .\DualSenseBridge.exe --version
  .\DualSenseBridge.exe doctor --json
  .\DualSenseBridge.exe probe-hid
  .\DualSenseBridge.exe sync-catalogs
  .\DualSenseBridge.exe serve --mock --port 8765 --no-browser
  .\DualSenseBridge.exe serve --tray --minimized --dsu-port 26760
  .\DualSenseBridge.exe ctl status --json
  .\DualSenseBridge.exe ctl trigger apply --side right --preset returnal_dual_stage
  ```
  *(Дополнительные переменные окружения: `DUALSENSE_MOCK=1` включает mock-транспорт, `DUALSENSE_NO_BROWSER=1` отключает автооткрытие браузера, `DUALSENSE_NO_PAUSE=1` отключает паузу консоли при фатальной ошибке, `DUALSENSE_DATA_DIR` переопределяет каталог данных.)*
- **Сборка и живой smoke-тест из исходников:**
  ```powershell
  py -m pip install -e ".[build]"
  py scripts/build_exe.py        # собирает dist/DualSenseBridge.exe и прогоняет CLI/HTTP/CSRF/WS smoke-тесты
  py scripts/build_exe.py --onedir
  py scripts/build_exe.py --smoke-only
  ```

---

## Скриншоты интерфейса

> Все скриншоты сняты локально во встроенном **`Mock`-симуляторе** (`py run.py serve --mock`): десктопные `1440px` viewport- и полноразмерные снимки вкладок/секций, изолированная карточка Controller Health Lab и компактный OBS HUD (`/overlay`). Нажмите на любое изображение, чтобы открыть в полном размере.

| Trigger Lab (`F2` 10-зонный `<canvas>`, A/B, `DSB1:`, Рекордер) | Live Audio-to-Haptics (WASAPI / BT `0x32` + Mic DSP) |
| :---: | :---: |
| [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) | [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) |

| Hardware Deck & Edge (`F3`), Power Guardian (`F4`) & Multi-Pad (`T3`) | Pro Audio Lab (`F1` 7-рег. микшер + Тест, `A2T`, `F7` Win11, `T2` DSP, `T4` Детенты) |
| :---: | :---: |
| [![Power Deck & Multi-Pad](docs/screenshots/power_deck_multipad.png)](docs/screenshots/power_deck_multipad.png) | [![Pro Audio Lab](docs/screenshots/pro_audio_lab.png)](docs/screenshots/pro_audio_lab.png) |

| Racing Telemetry (`F8-Sim` Codemasters/SCS) & CemuHook/DSU (`F6`) | Controller Health Lab & Zero-PII Passport (`F5`, Read-Only) |
| :---: | :---: |
| [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) | [![Controller Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) |

<details>
<summary><strong>Ещё вкладки и режимы: DSX UDP + F8-Wiretap, OBS Overlay HUD, Игры и Профили, Mod Hub, Гайд покупки</strong></summary>

<br />

| DSX Legacy UDP 6969 + F8-Wiretap Inspector (HID Diff / Арбитраж) | Прозрачный OBS Browser Source HUD (`/overlay`, `T1`) |
| :---: | :---: |
| [![DSX UDP 6969 & Wiretap](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

| Игры и Профили (57 игр + Read-Only сканер + GitHub Sync) | Mod Hub (25 записей, SHA-256, локальный `.zip`, откат) |
| :---: | :---: |
| [![Игры и Профили](docs/screenshots/games.png)](docs/screenshots/games.png) | [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) |

**Гайд покупки DualSense (`BDM-060` / `AK8CFIZCT2`), проверка ревизии и внешние сопутствующие инструменты:**

[![Гайд покупки DualSense](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png)

<sub><em>Примечание о приватности: вкладка <strong>System Doctor</strong> (read-only диагностика локального ПК, также доступна через <code>py run.py doctor</code>) намеренно исключена из галереи, чтобы не публиковать локальную конфигурацию хоста. На скриншоте <strong>Controller Health Lab</strong> показана исключительно Zero-PII карточка диагностики контроллера без данных хоста.</em></sub>

</details>

---

## Что внутри

### Feature Wave 1 — Аппаратный микшер, Интерактивный Trigger Lab, A2T, Расширенная телеметрия и OBS HUD

- **`F1` — 7-регистровый аппаратный микшер DualSense и тест каналов (`audio/channel_test.py`, `protocol/reports.py`, `mods/dsx_udp.py`):**
  - Прямое управление регистрами `speaker_volume` (0..255), `headphone_volume` (0..127), `mic_volume` (0..64), `audio_control` (`0x00` HP / `0x20` Spk+HP / `0x30` Spk), `audio_control2`, `led_brightness` и `motor_power_reduction`.
  - Изолированный тест каналов (**VCM L / VCM R / VCM Both** на USB & BT и **USB Speaker L / R** на USB-C) и живая обработка аудио-пакетов **DSX `Type 10`** (Base64 audio haptics).
- **`F2` — Интерактивный 10-зонный Trigger Lab, A/B-компаратор и рецепты `DSB1:` (`core/recipes.py`, `web/static/trigger_canvas.js`):**
  - HiDPI `<canvas>` редактор кривых по 10 зонам хода (0..8) с перетаскиванием мышью, полной клавиатурной доступностью (`←/→`, `↑/↓`, `0–8`) и живыми курсорами хода L2/R2 + статус-байтами обратной связи.
  - **A/B Split Comparator** (мгновенное сравнение пресетов на L2 и R2 с кнопкой `A↔B`) и компактный формат обмена профилями **`DSB1:`** (`zlib` + `base64url` + IEEE CRC-32 + проверка Trigger Opcode Firewall).
- **`A2T` — Opt-in Audio-to-Trigger Recoil (`core/audio_trigger.py`):**
  - Выключено по умолчанию (**opt-in**); преобразует аудио-пики в короткие импульсы отдачи исключительно через официальные опкоды (`0x21` Feedback / `0x25` Weapon / `0x26` Vibration) с адаптивным EMA-полом шума, cooldown и жёстким ограничителем **BT `<= 10 Гц`**.
- **`F8-Sim` — Расширение гоночных и автосимуляторов (`telemetry/parsers.py`, `telemetry/receivers.py`):**
  - В дополнение к **Forza** UDP `:5300` (`232/311/324/331 B` — FH5, FH6 Preload, FM2023), **EA SPORTS F1 24/25/26** UDP `:20777` (`60 B`/`59 B` + `MotionEx`), **Assetto Corsa / ACC** (`Local\acpmf_physics`, `800 B`), **Assetto Corsa EVO** (`Local\acevo_pmf_physics`) и **BeamNG.drive** OutGauge `:4444` добавлены **Codemasters Extradata v3 UDP `:20778`** (Dirt Rally 2.0 / EA WRC / GRID) и **SCS Telemetry SDK SHM (`Local\SCSTelemetry`)** (Euro Truck Simulator 2 / American Truck Simulator).
- **`T1` — Прозрачный OBS Browser Source HUD (`/overlay`, `web/static/overlay.*`):**
  - Локальный прозрачный оверлей без сторонних скриптов (`http://127.0.0.1:8765/overlay`, поддерживает `?compact=1&show=triggers,haptics,gyro,battery`) с живой полосой Lightbar, ходом и 10-зонными кривыми L2/R2, VCM RMS и радаром гироскопа.

### Feature Wave 2 — Аппаратный пульт & Edge, Трей / Power Guardian, Health Lab и CemuHook/DSU

- **`F3` — Hardware Control Deck и Read-Only DualSense Edge (`core/hardware_deck.py`, `audio/endpoint_volume.py`, `protocol/edge.py`):**
  - Opt-in управление громкостью и Mute Windows через чистый `ctypes` **Core Audio COM (`IAudioEndpointVolume`)** с **нулевой инъекцией клавиш (zero `SendInput`)** и синхронизацией аппаратного Mute LED контроллера.
  - Поддержка стандартного **DualSense (`PID 0x0CE6`)** и строго read-only декодер **DualSense Edge (`PID 0x0DF2`)**: телеметрия кнопок `Fn-L` / `Fn-R`, задних лепестков `Paddle-L` / `Paddle-R`, активного слота профиля (1–4), механических ограничителей триггеров (`L2/R2 Stop`) и регулировки громкости `Fn + D-Pad ↑/↓`.
- **`F4` — Win32 System Tray, Eco-Battery Power Guardian и Dynamic Lightbar (`core/win32_tray.py`, `core/power_guardian.py`, `core/led_effects.py`):**
  - Нативная иконка в системном трее Windows на чистом `ctypes` (`--tray`, `--minimized`) с быстрым меню (открыть Web UI, вкл/выкл Live-хаптику, Eco-режим, чистый разрыв BT, выход).
  - **Power Guardian:** автоматический **Idle Trigger Disarm** (снятие нагрузки с катушек триггеров при простое), **Auto Eco-Throttle** (фирменные `motor_power_reduction` и `LedBrightness.LOW` при низком заряде по BT), opt-in **5-LED Battery Fuel Bar** и чистый разрыв ACL-канала через **`IOCTL_BTH_DISCONNECT_DEVICE` (`0x0041000C`)** без удаления сопряжения (`BluetoothRemoveDevice` никогда не вызывается).
  - **Dynamic Lightbar:** режимы `static`, `battery`, `charging_pulse`, `audio_reactive` с защитой радиоканала **BT `<= 10 Гц`**.
- **`F5` — Controller Health Lab и Zero-PII Passport (`core/health_bench.py`, `web/static/health_lab.js`):**
  - Строго read-only диагностика (**0 записей в NVS/EEPROM**): частота опроса HID (`Polling Hz`), перцентили `p50 / p95 / p99`, процент потерь RF/USB, OS scheduling jitter, **36-секторная круговая диаграмма стиков**, смещение центра (drift), детектор snapback, безопасный стенд актуаторов (только официальные `0x05` / `0x21` + Rumble) и экспорт **Zero-PII Health Passport** в Markdown/JSON (без MAC, серийника, имени пользователя и локальных путей).
- **`F6` — CemuHook / DSU v1001 Motion UDP Server и Fast HID Input Pump (`telemetry/dsu_server.py`, `protocol/calibration.py`, `core/_runtime/_hid_async.py`):**
  - Loopback-сервер **DSU v1001** на `127.0.0.1:26760` (`--dsu-port`; порт `3240` запрещён) для **Dolphin / Cemu / Yuzu / Ryujinx / Steam**, использующий виртуальный MAC слота (`00:00:00:00:00:01` — реальный MAC не раскрывается), заводскую read-only калибровку IMU **Feature Report `0x05`** и отдельный фоновый поток `FastHidInputPump` (`>=125–250 Гц`).

### Feature Wave 3 — Win11 Per-Process Loopback, DSP T2, Wiretap, VCM Micro-Detents и Multi-Pad

- **`F7` — Win11 Per-Process WASAPI Loopback (`audio/process_loopback.py`):**
  - На **Windows 11 (`Build >= 20348`)** захватывает аудио конкретной игры (включая дерево дочерних процессов) через `ActivateAudioInterfaceAsync` (`AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK`), отсекая Discord и браузер; список процессов содержит только PID и безопасное имя `.exe` без путей.
  - На **Windows 10 (`< Build 20348`, включая 22H2 / 19045)** срабатывает явный **fail-closed fallback** на system-wide WASAPI loopback с рекомендацией режима `T2`.
- **`T2` — M/S Center-Duck + Transient Shaper Haptics DSP (`audio/haptics.py`):**
  - Однопроходный DSP-режим `transient_center_duck` (подавление центрального канала с голосом/диалогами + быстрая/медленная огибающая 2 мс / 45 мс для акцента выстрелов и ударов, **`< 1 мс` на 480 фреймов**); режим `standard` остаётся побитово идентичным классическому LPF-кроссоверу.
- **`F8-Wiretap` — Read-Only Bridge Wiretap Inspector (`core/wiretap.py`):**
  - Opt-in кольцевой буфер на 100 событий с живым фильтром по каналам **`arbitration`** (смена приоритета слоёв и Yield), **`hid_diff`** (побайтовые изменения выходных HID-отчётов с именованными секциями) и **`dsx_packet`** (обезличенные пакеты DSX UDP с полным PII-scrubbing).
- **`T4` — Trigger-Synchronized VCM Micro-Detents (`core/trigger_detents.py`):**
  - Opt-in тактильные VCM-щелчки по порогам хода L2/R2 с гистерезисом Шмитта (одиночный/двойной/тройной пресет, опция `Fire-on-Release`), подмешиваемые в USB 4-ch WASAPI и Bluetooth `0x32` TLV без вмешательства в HID-опкоды адаптивных триггеров.
- **`T3` — Multi-Controller Hub (`core/multi_pad.py`):**
  - Поддержка до **4 одновременных DualSense / DualSense Edge** на слотах **P1–P4** с нативными PS5 LED-масками (`0x04`, `0x0A`, `0x15`, `0x1B`), переключением активного слота, раздельным назначением профилей и честным предупреждением о разделяемой полосе радиоканала Bluetooth `0x32` (3 кГц) при подключении 2+ геймпадов по BT.

### Feature Wave 5 — Pre-Flight Conflict Auditor, F7 Auto-Follow, Headless `ctl`, Reactive ADS Triggers & Profile DSP

- **`FEAT-01` — Pre-Flight PC Conflict & Win11 Audio-Hijack Auditor (`doctor/conflicts.py`, `audio/wasapi_com.py`):**
  - Read-only проверки `AUDIO_DEFAULT_HIJACK` (захват default render/capture/comms на DualSense), `DUALSENSE_HAPTICS_ENDPOINT_HEALTH` (4-ch mix format `0x0033`, mute, громкость >= 50%), `STEAM_INPUT_CONFLICT` (репарс-защищённый аудит Steam VDF против каталога нативных USB-игр со строгим Zero-PII) и `COMPETING_HID_APPS` (точный lowercase allowlist: `ds4windows.exe`, `dsx.exe`, `dualsensex.exe`, `dualsensey.exe`, `rewasd.exe`). Автоматически отображаются в `doctor`, `doctor --json` и `GET /api/doctor`.
- **`FEAT-02` — Win11 Zero-Touch `F7` Game-Follow Auto-Attach (`core/_runtime/_process_follow.py`, `core/game_detector.py`):**
  - Opt-in автопривязка Win11 per-process WASAPI loopback к активному окну игры с античит-совместимым Toolhelp32 PPL fallback, дебаунсом фокуса, sticky Alt-Tab, возвратом на system-wide loopback при выходе игры и приоритетом ручного пина PID. На Windows 10 (`< Build 20348`) действует fail-closed запрет.
- **`FEAT-03` — Headless Local CLI Remote (`web/client.py`, `dualsense-bridge ctl`):**
  - 100% stdlib + Layer 0 клиент для горячих клавиш, Stream Deck и Steam/Playnite скриптов без загрузки `aiohttp`/`pydantic`. Поддерживает `status`, `battery`, `profile list|select`, `trigger apply|disarm`, `recipe apply`, `haptics start|stop`, `yield on|off`, `dsu start|stop`, `bt-disconnect`, `slot select` с автоматическим CSRF-рукопожатием, удалением `csrf_token` из вывода, Trigger Opcode Firewall, блокировкой порта `3240` и кодами возврата `0`/`2`/`3`.
- **`FEAT-04` — Decoded Trigger Feedback, Safe Release-Gated ADS `L2→R2` & Returnal 2-Stage Preset (`protocol/triggers.py`, `core/_runtime/_trigger_rules.py`):**
  - Расшифровка статус-байтов обратной связи триггеров (`left/right_trigger_status`) в снимок `/api/state` и OBS `/overlay`, встроенный статический 2-ступенчатый пресет `returnal_dual_stage` (`0x21` Feedback, 10 зон) и opt-in связка `L2→R2` (`/api/triggers/reactive`) со строгим release-gate (`r2 < 16` — ноль переключений под нагрузкой), гистерезисом L2 и лимитом частоты для BT.
- **`FEAT-05` — Per-Profile `haptics_dsp` Override & Low-Battery Tactile Heartbeat (`core/profiles.py`, `core/power_guardian.py`):**
  - Опциональное поле `haptics_dsp` в профилях (`extra="forbid"`, параметры `HapticsConfig` с сохранением/восстановлением базовой конфигурации пользователя) и opt-in однократный двойной тактильный пульс при пересечении **10%** и **5%** заряда по BT (`preserve_audio_haptics=True`, без нагрузки на аудио-поток).
- **Оптимизации производительности и Windows 11 (`PERF-01..09`, 0 новых зависимостей):**
  - **48 кГц Audio-to-Haptics E2E:** ускорение **1.92–2.60×** (`962 → 370 µs`) на планарном буфере с `NaN`/`±Inf`/clamp защитой (`audio/haptics.py`, `audio/wasapi_ctypes.py`); `trigger_detents` OFF **500×** / ACTIVE **5.90×**.
  - **Windows 11 Scheduler & WASAPI:** отключение Win11 EcoQoS (`15×` на `asyncio.sleep(1ms)`: `15.4 → 1.03 мс`) + MMCSS `AVRT_PRIORITY_HIGH`, событийный WASAPI render `EVENTCALLBACK` (`-73.5%` задержки, `5.83 мс`) и UAF-безопасное переиспользование буферов HID.
  - **Ядро, Web, протокол и сборка:** `engine.get_snapshot()` **5.35×**, `SnapshotBroadcaster` **131.5×**, `verify_bt_frame_crc32` **4.33×**, DSU 100B **3.20×**, телеметрия **2.4–3.7×**, холодный CLI (`--version`/`--help`) **2.7×** (`384 → 141.5 мс`), `dualsense_bridge.spec` **-85%** распакованных файлов (`14.80 MiB`).

### Базовое ядро — Каталоги, Mod Hub, HID-протокол и Безопасность

- **Каталог из 57 игр, Dual-Connection Auto-Yield и Read-Only Сканер (`core/`, `data/games_catalog.json`):**
  - **57 проверенных игр** (`33` с `native_usb_yield`, `9` гоночных симуляторов, `3` под DSX UDP 6969, `12` автопрофилей), включая **The Last of Us Part I & II Remastered**, **Red Dead Redemption 2**, **GTA V Enhanced / Legacy**, предзагруженный профиль **Grand Theft Auto VI (Preload)**, Cyberpunk 2077, Kingdom Come: Deliverance II, DOOM: The Dark Ages и новинки + **1-клик синхронизация с GitHub** и CRUD своих игр в Web UI.
  - **Двойная политика подключения:** по **USB-C / `DS5Dongle`** мост автоматически переходит в `native_usb_yield`; по обычному **Bluetooth** включает игровой профиль и живой BT `0x32` Audio-to-Haptics. Поддерживается `Direct-HID Yield` (напр. `OldKrab/rdr2-dualsense`) и read-only сканер Steam / Epic / Rockstar (`core/game_scanner.py`).
- **Комплаентный Mod Hub (`mods/`, `data/mods_catalog.json`):**
  - **25 записей** (`21` Tier 1 GitHub Releases, включая прошивку `awalol/DS5Dongle v0.8.0 .uf2`, моды RDR2/GTA V/Control/Dead Space/DOOM/SH2 и ScriptHook/LemonUI/ASI Loader + `4` Tier 2 NexusMods) с пакетным выбором галочками и CRUD своих модов.
  - Строгий **HTTPS-allowlist**, проверка **SHA-256 / `SHA256SUMS` / `.sha256` / GitHub `assets[].digest`**, защита от **Zip-Slip**, POSIX-симлинков, NTFS case-коллизий и zip-бомб, автобэкап и **откат (Rollback) в 1 клик**; `.exe`/`.rar`/`.uf2` никогда не запускаются автоматически. Комплаентный поток **NexusMods** (официальные ссылки + локальный `.zip` или эфемерный сессионный Premium API Key).
- **Побитовый HID-протокол, Trigger Opcode Firewall и Local Web UI (`protocol/`, `web/`):**
  - USB `0x01`/`0x02` (`64 B`/`48 B`), BT `0x31`/`0x32`/`0x36`/`0x39` (`78 B..547 B`) с TLV (`0x10..0x16`), IEEE CRC-32 (`0xA1`/`0xA2`/`0xA3`/`0x53`), защита аудио-хаптики (`valid_flag0 = 0x01|0x02` + `valid_flag2 = 0x04`), **Trigger Opcode Firewall** (`0xFC–0xFE` и legacy-опкоды заблокированы) и 6-уровневый арбитраж `MOD_UDP > MANUAL_LAB > TELEMETRY > AUDIO_TRIGGER > GAME_PROFILE > DEFAULT`.
  - Строгий loopback-биндинг (`127.0.0.1`), `CSP default-src 'self'` (0 inline-стилей и `innerHTML`), `X-Frame-Options: DENY`, защита от CSRF/CSWSH и DNS rebinding, соответствие **WCAG 2.2 AA**.

---

## Документация

- [docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md) — **Гид по переезду и настройке на Windows 11** (`23H2 / 24H2 / 26H2 Build 26300`, активация `F7` Per-Process WASAPI + `FEAT-02` Game-Follow, 11 проверок `doctor`, настройка 4-ch USB-аудио и пересборка `.exe`).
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
- **Баг «USB после Bluetooth» (тихая аудио-хаптика по кабелю):** Если DualSense ранее был подключён по Bluetooth, а затем воткнут по USB-C, прошивка Sony может не поднять 4-канальное USB-аудиоустройство (`VID_054C`). **Решение:** зажмите кнопку **PS на 10 секунд** до полного выключения геймпада, затем снова подключите кабель USB-C и проверьте 4-канальный WASAPI аудио-выход через `py run.py doctor` или `py run.py probe-hid`.
- **Конфликт HID со Steam Input / DS4Windows / HidHide:** Если физический HID-интерфейс не открывается (`Access Denied` / занят) или в играх двоятся нажатия, отключите Steam Input для контроллеров PlayStation для нужной игры, закройте DS4Windows или добавьте Python / DualSense Bridge в исключения **HidHide**.
- **Запрос брандмауэра Windows (UDP-порты):** Серверы **DSX UDP (`6969`)**, **CemuHook/DSU (`26760`)** и приёмники телеметрии **Forza (`5300`)**, **F1 (`20777`)**, **Codemasters (`20778`)** и **BeamNG (`4444`)** слушают **только `127.0.0.1` (loopback)** и не открывают порты в локальную сеть или интернет. TCP/UDP-порт `3240` жёстко зарезервирован под локальные USB/IP-службы и никогда не используется.

---

## Внешние сопутствующие инструменты (вне скоупа DualSense Bridge)

DualSense Bridge придерживается строгой политики **Zero-Driver / Zero-Flash / Anti-Cheat Hygiene**: мы намеренно **не** включаем запись в NVS/EEPROM-память контроллера, драйверы ядра (`ViGEmBus` / `HidHide`), опасные заводские опкоды `0xFC–0xFE` и сторонние аудио-комбайны. Для встроенного стримерского HUD откройте локальный OBS Browser Source: `http://127.0.0.1:8765/overlay` (`?compact=1&show=triggers,haptics,gyro,battery`). Для задач вне скоупа используйте профильные инструменты:

- **Калибровка стиков / TMR (NVS Flash):** [dualshock-tools.github.io](https://dualshock-tools.github.io/) (браузерный WebHID)
- **Официальная прошивка и профили DualSense Edge (EEPROM):** [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html)
- **Эмуляция виртуального X360 / DS4 (драйвер ядра — учитывайте античиты):** [DS4Windows (`schmaldeo`)](https://github.com/schmaldeo/DS4Windows) + [ViGEmBus](https://github.com/nefarius/ViGEmBus) / [HidHide](https://github.com/nefarius/HidHide)
- **ИИ-шумоподавление микрофона (поверх встроенного Click-Proof Mic DSP):** [NVIDIA Broadcast](https://www.nvidia.com/en-us/geforce/broadcasting/broadcast-app/) / [Krisp](https://krisp.ai/) / [SteelSeries Sonar](https://steelseries.com/gg/sonar)

---

## Разработка и тесты

```powershell
py -m pip install -e ".[dev]"

# Полный набор (1 183 теста, 0 skipped при собранном EXE, branch+statement coverage >= 95%, факт: 96.64%)
py -m pytest -q --cov-branch --cov-fail-under=95

# Нативные wall-clock бенчмарки, Hypothesis property-fuzzing, Wave 5 фичи и Wave 6 adversarial + Edge E2E
py -m pytest -q --no-cov tests/test_dsx_udp.py tests/test_fw3_f7_t2_audio.py tests/test_fuzz_properties.py tests/test_w5_perf_regressions.py tests/test_w5_features.py tests/test_w6_adversarial.py

# Линтер, строгая типизация (138 файлов), JS-синтаксис (10/10) и SAST Semgrep (0/158 правил)
py -m ruff check src tests run.py scripts
py -m mypy --strict --explicit-package-bases src tests run.py scripts
Get-ChildItem src/dualsense_bridge/web/static/*.js | ForEach-Object { node --check $_.FullName }
uvx semgrep --no-git-ignore --error --config p/security-audit --config p/secrets --config p/github-actions src run.py scripts .github
```

Полный список проверяемых JS-модулей в `src/dualsense_bridge/web/static/`: `app.js`, `catalog_ui.js`, `features_ui.js`, `health_lab.js`, `overlay.js`, `panels.js`, `power_deck_ui.js`, `pro_lab_ui.js`, `trigger_canvas.js`, `visual_fx.js`.

---

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
