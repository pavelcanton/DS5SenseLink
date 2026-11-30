# Архитектура DualSense Bridge и дорожная карта (Фаза 1 → Фаза 2)

Проект спроектирован по принципам **deep modules, narrow interfaces** (*A Philosophy of Software Design*): чёткое разделение слоёв с узкими публичными фасадами, неизменяемые доменные модели (`frozen` dataclasses / Pydantic v2), fail-closed проверки файловой системы и Zero-PII / System32 / Anti-Cheat hardening (**v0.6.0** — Simple «Простой» vs Pro UI + Plug-and-Play Suite `BUG-1..3`, `P1–P11` + Feature Waves 1–5 под Windows 10 и **Windows 11 26H2 / Build 26300**).

---

## 1. Архитектурная схема слоёв и состав модулей (`src/dualsense_bridge/`)

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Presentation & CLI                                                  │
│   cli.py  ──▶  web/{client,server,http_utils,routes_live,routes_mods,        │
│                     routes_catalog,routes_features,routes_fw2,routes_fw3,    │
│                     routes_easy,_easy_models}.py                             │
│                web/static/{index.html,easy_ui.js,easy_games_ui.js,           │
│                            easy_theme.css,app.js,...,overlay.*} (flat 12 JS) │
│                (127.0.0.1 aiohttp REST + WS + stdlib ctl + Simple/Pro + HUD) │
└───────────────────────────────┬─────────────────────────────┬────────────────┘
                                │                             │
                                ▼                             ▼
┌──────────────────────────────────────────────┐  ┌────────────────────────────┐
│ Layer 3: Application Core & Mods             │  │ Layer 2b: System Doctor    │
│   core/engine.py (Facade Coordinator)        │  │   doctor/checks.py         │
│   core/_runtime/{_auto_chains,_easy_preset,  │  │   doctor/conflicts.py      │
│     _engine_audio,_fs_guard,_fw2_runtime,    │  │   doctor/_scrub.py         │
│     _fw3_runtime,_hid_async,_pii,            │  │   doctor/_win32_net.py     │
│     _process_follow,_snapshot,_subscribers,  │  │   (read-only OS/TCP/UDP/   │
│     _trigger_rules,_yield_policy}.py         │  │    IMMNotificationClient/  │
│   core/{profiles,recorder,game_detector,     │  │    Steam VDF/conflict/     │
│     game_scanner,catalog_sync,hardware_deck, │  │    Special K & PadWave)    │
│     health_bench,power_guardian,win32_tray,  │  └─────────────┬──────────────┘
│     audio_trigger,led_effects,multi_pad,     │                │
│     recipes,trigger_detents,wiretap}.py      │                │
│   mods/{dsx_udp,_dsx_codec,_dsx_transport,   │                │
│     catalog,downloader,installer,_fs_safe,   │                │
│     _http_safe,_installer_paths}.py          │                │
└─────────┬─────────────────┬──────────────────┘                │
          │                 │                                   │
          ▼                 ▼                                   ▼
┌────────────────────┐ ┌───────────────────────────┐ ┌─────────────────────────┐
│ Layer 1: Audio DSP │ │ Layer 2c: Telemetry & DSU │ │ Layer 2a: Transport     │
│  audio/dsp.py      │ │  telemetry/models.py      │ │  transport/base.py      │
│  audio/haptics.py  │ │  telemetry/parsers.py     │ │  transport/win32_hid.py │
│  audio/resampler   │ │  telemetry/receivers.py   │ │  transport/_win32_api   │
│  audio/playback.py │ │  telemetry/dsu_server.py  │ │  transport/_win32_enum  │
│  audio/channel_test│ │  (Forza/F1/AC/EVO/BeamNG  │ │    (CM_Register_Notif   │
│  audio/endpoint_vol│ │   Codemasters/SCS + auto  │ │     + passive VID_2E8A) │
│  audio/wasapi_*    │ │   CemuHook DSU 7 emus)    │ │  transport/_win32_sess. │
│  audio/process_lb  │ └─────────────┬─────────────┘ │  transport/mock.py      │
│  audio/_session_pr.│               │               └───────────┬─────────────┘
│  audio/live_stream │               │                           │
└─────────┬──────────┘               │                           │
          │                          ▼                           ▼
┌─────────┴────────────────────────────────────────────────────────────────────┐
│ Layer 0: Pure Protocol, Paths & Bundled Catalogs (Zero OS / Zero I/O)        │
│   paths.py (frozen-aware _MEIPASS & fail-closed user_data_dir)               │
│   protocol/{constants,crc32,_validation,calibration,edge,triggers,reports}   │
│   data/{games_catalog,mods_catalog,buyers_guide}.json (83 игр / 28 модов)    │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Ключевые инварианты архитектуры (`v0.6.0`)
- **Слоистая зависимость и отсутствие runtime-циклов:** слои `0`, `1`, `2a/2b/2c`, `3` и `4` строго однонаправлены сверху вниз (`Layer N → Layer < N`). Новые подсистемы `v0.6.0` изолированы без раздувания фасадов: Simple-контроллер и цепочки автоматизации живут в `core/_runtime/{_easy_preset,_auto_chains}.py`, COM-сенсор активных аудио-сессий — в `audio/_session_probe.py`, REST-маршруты и Zero-PII-модели — в `web/{routes_easy,_easy_models}.py`, а UI-слой — в плоских файлах `web/static/{easy_ui.js,easy_games_ui.js,easy_theme.css}` (требование PyInstaller `iterdir()`).
- **Zero-Reload `⚡ Простой | 🛠️ Pro` и Dark/Light WCAG 2.2 AA:** переключение режима и темы (`data-ui-mode="simple|pro"`, `data-theme="dark|light"`) происходит чисто на CSS-токенах и DOM-состоянии без перезагрузки страницы, без потери WebSocket и без `.style.*` / `innerHTML` (строгий `CSP default-src 'self'`, контраст `>= 4.5:1` + `forced-colors`).
- **No field-leaks и Immutability:** доменные модели (`EasyModeState`, `TriggerEffect`, `OutputCommand`, `InputState`, `TelemetryFrame`, `ProfileConfigModel`, `DiagnosticReport`, `DeviceInfo`, `InstalledGame`, `ModHealthStatus`) неизменяемы (`frozen`); управление состоянием идёт через высокоуровневые методы `DualSenseWorkbenchEngine`, `EasyPresetController` и `AutoAutomationChains`.
- **Priority Arbitration (6 уровней):**
  ```
  MOD_UDP (DSX 6969, с TTL)  >  MANUAL_LAB (Web UI / Easy / CLI)  >  TELEMETRY (Forza/F1/AC/BeamNG/Codemasters/SCS)  >  AUDIO_TRIGGER (A2T)  >  GAME_PROFILE (авто по процессу)  >  DEFAULT
  ```
  *(Реактивная связка `FEAT-04` ADS `L2→R2` и отложенное применение R2 в `EasyPresetController` соблюдают release-gate `r2 < 16` и `yield_active` — переключений под нагрузкой курка не происходит.)*
- **Plug-and-Play и Anti-Cheat Hygiene (`P1–P11`):**
  - `P1` — авто-старт/пауза Live-хаптики (`0%` CPU в простое, ручной override пользователя всегда приоритетнее).
  - `P2` — `cfgmgr32.dll!CM_Register_Notification` (ноль HWND) для hot-plug и BT→USB/`DS5Dongle` промоушена + чистый COM **`IAudioSessionManager2` + `IAudioMeterInformation`** (`audio/_session_probe.py`) с **нулевым `OpenProcess`** на процессах с античитами (**EAC, Vanguard, BattlEye**).
  - `P3` — однопортовая привязка только активного гоночного симулятора (`0` idle-сокетов) и авто-старт/стоп DSU `:26760` для **7 эмуляторов** (`Cemu`, `Dolphin`, `Ryujinx`, `yuzu`, `Eden`, `Citron`, `RPCS3`).
  - `P4` — живой `IMMNotificationClient`, тихие системные шарики (`NIF_INFO | NIIF_RESPECT_QUIET_TIME`) и автозапуск `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (порт `3240` заблокирован).
  - `P5–P8` — 9 read-only Zero-PII лаунчеров (**Steam, Epic, Rockstar, Xbox/Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net**) + **Standalone / Свои локальные папки игр** (`user_scan_dirs`, глубина `<= 3`, блокировка системных путей, `AppData\LocalLow`, UNC, симлинков и NTFS junction), `P6` 1-клик обучение неизвестных игр, `verify_installed_health()` после патчей, атомарное обновление модов с откатом, проактивные предложения с «Не напоминать» и NexusMods Dropzone (`*-<ID>-*.zip`).
  - `P10–P11` (**Couch Mode — СТРОГО ВЫКЛ по умолчанию**): `chords_enabled = False`, `couchNavEnabled = False`; включаются только вручную через `🛋️ Управление с дивана` (ноль `SendInput`, блокировка при `yield_active`, строгий гард `!document.hasFocus()` / `document.hidden` для `P11`).
- **Security by default:**
  - Все серверы (`Web UI`, `DSX UDP 6969`, `DSU 26760`, телеметрия) привязаны к `127.0.0.1` / loopback; порт `3240` жёстко заблокирован на всех входах, включая `ctl` и `HKCU\...\Run`.
  - **Trigger Opcode Firewall** (`allow_unofficial=False` во всех масштабированиях `EasyPresetController`, `0xFC–0xFE` и legacy заблокированы на REST/UDP/CLI/профилях).
  - **Zero-PII** на всех границах (включая `InstalledGame.to_public_dict()`, `public_scan_dir()`, `routes_mods.py`, `doctor/_scrub.py`, `client.py` с удалением `csrf_token`).
  - **Win32 DLL pinning & fail-closed FS guards:** `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`) и `IO_REPARSE_TAG_NAME_SURROGATE` (`0x20000000`) + `os.lstat`.

---

## 2. Матрица заимствованных лучших практик

| Источник | Что взято в `dualsense_bridge` | Где реализовано |
| --- | --- | --- |
| `Nielk1/TriggerEffectGenerator.cs` | Точная 10-зонная упаковка `0x05/0x21/0x25/0x26` и `0x22/0x23/0x27` + блокировка `0xFC–0xFE` | `protocol/triggers.py` |
| `DualPulse` (`elvisgraho`) | Click-proof Mic DSP: 100 Гц 2nd-order Butterworth HPF, 5 мс hop RMS gate, +12 дБ soft-clip boost | `audio/dsp.py` |
| `ZerkSense5` / `DualSenseY-v2` | Trigger Lab, Audio-to-Haptics crossover (4-ch `0x0033`), Rumble-to-VCM 60/160 Гц синтез, автопрофили игр | `audio/haptics.py`, `core/game_detector.py`, `web/static/` |
| `Paliverse/DSX` (open UDP docs) | Совместимость с модами DSX v2 + v3.1+ Legacy UDP `6969` (Types `0..11`) | `mods/dsx_udp.py` |
| `OpenDS` / `SAxense` / `dualsense-bt-haptics` | BT `0x31/0x32/0x36/0x39` TLV-субпакеты (`0x10..0x16`), 3 кГц int8 хаптика `0x12`, 16:15 ресемплер (`512 → 480`), CRC-32 сиды | `protocol/reports.py`, `protocol/crc32.py`, `audio/haptics.py` |
| `HapticImporveManager` | Мониторинг задержек WASAPI и явная деградация Windows 10 (< Build 20348) → system loopback | `audio/playback.py`, `doctor/checks.py` |
| `daidr/dualsense-tester` | Интерактивный SVG-визуализатор DualSense (Pro и адаптивный Simple SVG с `FEAT-04`) | `web/static/index.html`, `web/static/app.js`, `web/static/easy_ui.js` |

---

## 3. Дорожная карта Фазы 2: Нативный C# `.NET 10` Virtual USB Composite DualSense

Чтобы проект запускался немедленно на любом ПК с Windows 10 / 11 (включая **Windows 11 26H2, Build 26300**) и Python 3.11+ без установки `.NET`/C++/Rust тулчейнов и системных драйверов, развитие разделено на две фазы:
- **Фаза 1 (`v0.6.0`, завершена и усилена в Waves 1–6 + v0.6.0 Simple/Pro & Plug-and-Play на Python 3.11+ / 3.13 — `1 249` тестов / `96.70%` branch+stmt coverage, `0` ошибок `ruff`/`mypy --strict`/`Semgrep`, `12/12` JS OK):** немедленно запускаемый локальный адаптер, единый интерфейс **`⚡ Простой | 🛠️ Pro`** (PS5 Minimal Dark/Light, WCAG 2.2 AA), Plug-and-Play автоматика `P1–P11` (с принудительно отключённым по умолчанию Couch Mode), Win11 COM/SetupAPI сенсоры без `OpenProcess`, 9 read-only лаунчеров + Свои локальные папки игр, 83 игры и 28 записей Mod Hub с проверкой целостности после патчей и атомарными обновлениями, нативный USB/BT HID (`LOAD_LIBRARY_SEARCH_SYSTEM32` + Win11 EcoQoS/MMCSS), планарный Audio-to-Haptics + 4-ch `0x0033` `EVENTCALLBACK` + `F7` Per-Process WASAPI + `T2`/`T4`, DSX UDP `6969`, авто-DSU `:26760` для 7 эмуляторов, `F5` Health Lab, `F3`/`F4` Deck & Tray, `T3` Multi-Pad P1–P4, OBS `/overlay`, Trigger Lab + `FEAT-04` ADS `L2→R2` и headless CLI-пульт `ctl` (включая `ctl easy preset`).
- **Фаза 2 (когда потребуется программный мост BT → Virtual USB DualSense для игр без BT-поддержки):**

### План реализации Фазы 2 (`.NET 10` + `HIDMaestro.Core` + `usbip-win2`)

1. **Пререквизиты для сборки Фазы 2:**
   - Установить `.NET 10 SDK` с официальной страницы загрузки [dotnet.microsoft.com/download/dotnet/10.0](https://dotnet.microsoft.com/download/dotnet/10.0).
   - Подключить Bluetooth 5.0+ адаптер с низким jitter (например, non-CNVi PCIe Intel `AX200`/`AX210` или USB Realtek `RTL8761B/BU`) **либо** использовать аппаратный `DS5Dongle` на Pico 2 W (тогда программный драйверный мост Фазы 2 вообще не нужен!).
   - Если в системе уже используется служба с `usbip2_ude` (например, `RuDesktop`), предварительно проверить совместимость обновления [`usbip-win2 v.0.9.8.1`](https://github.com/vadimgrn/usbip-win2/releases/tag/v.0.9.8.1) и создать точку восстановления Windows.
2. **Архитектура составного USB-устройства** (по образцу MIT-проекта `hifihedgehog/HIDMaestro`):
   - **USB Configuration:** 4 интерфейса:
     * Interface 0: Audio Control (UAC 1.0)
     * Interface 1: Audio Streaming OUT — 4 канала, 48 кГц, 16-бит (`wChannelConfig = 0x0033`: Speaker L/R + VCM Haptics L/R)
     * Interface 2: Audio Streaming IN — 2 канала, 48 кГц (трансляция BT `0x31` mic `0x02` Opus → PCM через click-proof Mic DSP)
     * Interface 3: HID DualSense (`VID 0x054C`, `PID 0x0CE6` / `0x0DF2`)
   - **Транспорт USB/IP:**
     * Обязательно биндить локальный USB/IP сервер на **порт `3241` или динамический свободный порт** (строго избегая стандартного порта `3240`, который может быть занят службами вроде `RuDesktop`), либо использовать прямой VHCI IOCTL (`DualSenseClient` подход).
3. **Интеграция с текущим проектом:**
   - Протокол Web UI (`REST /api/*` включая `/api/easy/*` + WebSocket) и профили JSON (`profiles/`) полностью переносимы — Фаза 2 подключается как новый `VirtualUsbBridgeTransport` позади того же интерфейса, а все пресеты Simple/Pro, Mic DSP параметры, DSX UDP-моды и записи Trigger Lab сохраняют 100% совместимость.
   - Опциональное добавление открытого named-pipe протокола `PadWave` (`padwave-sdk`, MIT) рядом с DSX Legacy UDP `6969`.
