# Архитектура DS5SenseLink (`v1.0.0` Native Rust + эталон Python `v0.8.3` в дереве / `v0.8.4` на `main`) и дорожная карта

Проект спроектирован по принципам **deep modules, narrow interfaces** (*A Philosophy of Software Design*): строго ацикличный граф слоёв (`0` циклов зависимостей по `deslop-please`), неизменяемые доменные модели и снимки состояния, fail-closed проверки файловой системы и сети, а также Zero-Driver / Zero-Flash / Zero-PII / Anti-Cheat hardening.

В репозитории сосуществуют два поколения архитектуры:
- **Основное приложение — `v1.0.0` Native Rust (`ports/rust/`, 11 крейтов, `13.20 MiB` Zero-PII `DS5SenseLink.exe`, `257` тестов):** нативная Windows-студия на `egui 0.38.1` (`wgpu` DX12 → `glow` → WARP), 60 FPS event-driven отрисовка, `<= 64`-пакетный слив HID-бурстов, **0 открытых TCP-портов в простое** (SID-DACL Named Pipe IPC), opt-in OBS `/overlay`, 3-полосный VCM EQ + 28 Гц Subsonic HPF + 16-полосный FFT, Edge/тачпад shift, программная 2-секундная тара гироскопа, MSVC `/GUARD:CF` + `/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories`.
- **Поведенческий эталон (Parity Oracle) — снимок Legacy Python `v0.8.3` в дереве (`src/dualsense_bridge/`, `2 217` тестов, `96.23%` coverage):** сохранён на этой ветке нетронутым и используется для 388-кейсового дифференциального оракула (`DS5SenseLink.exe oracle`) и проверки протокольного паритета *(финальный Python-релиз `v0.8.4` с `2 393` тестами и `95.34%` coverage находится на ветке `main`)*.

---

## 1. Архитектура `v1.0.0` Native Rust Workspace (`ports/rust/`, 11 крейтов)

```
┌───────────────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Application Entrypoint, Native Studio UI & Opt-In Overlay                    │
│   ds5-app  (main.rs [windows_subsystem="windows", forbid(unsafe)], lib.rs, cli.rs,    │
│             ipc_pipe.rs [SID-DACL Named Pipe], tray_power.rs, single_instance.rs,     │
│             autostart.rs, win32_shell.rs [SetDefaultDllDirectories, WAIVER-006],      │
│             oracle.rs [26-op differential oracle], build.rs [/GUARD:CF, /DEP..0x800]) │
│   ds5-gui  (forbid(unsafe), 15-file split, egui/eframe 0.38.1 + accesskit 0.25.2:     │
│             lib.rs [60 FPS event-driven repaint], theme.rs, i18n.rs, human_error.rs,  │
│             simple_view.rs, pro_overview.rs, dualsense_view.rs, trigger_designer.rs,  │
│             audio_view.rs, telemetry_view.rs, games_mods.rs, mod_hub_view.rs,         │
│             services_view.rs, doctor_view.rs, health_lab.rs)                          │
│   ds5-overlay (forbid(unsafe), opt-in axum 0.8.9 127.0.0.1 HTTP+WS, OFF by default,   │
│                port 3240 hard-blocked, embedded assets/overlay/{html,css,js,svg})     │
└──────────────────────────────────┬──────────────────────────────┬─────────────────────┘
                                   │                              │
                                   ▼                              ▼
┌────────────────────────────────────────────────────────┐  ┌───────────────────────────┐
│ Layer 3: Core Actor Engine (`ds5-core`, forbid(unsafe))│  │ Layer 3b: System Doctor   │
│   engine/ (acyclic 5-part split + helpers):            │  │   ds5-doctor              │
│     actor.rs, device_link.rs (<=64-pkt HID drain),     │  │   (forbid(unsafe))        │
│     services.rs, core_state.rs, platform.rs,           │  │   checks.rs, conflicts.rs,│
│     backup_tx.rs, gyro_tare.rs, helpers.rs             │  │   actions.rs, diag_log.rs,│
│   automation/{auto_chains,game_detector,               │  │   report_export.rs,       │
│               power_guardian,yield_policy}.rs          │  │   win32_probe.rs, models  │
│   trigger_fx/{audio_trigger,detents,reactive,recorder} │  │   (read-only, Zero-PII,   │
│   device_fx/{led_effects,multi_pad}.rs                 │  │    support_bundle.zip)    │
│   arbiter.rs, config.rs (custom_scan_dirs + auto       │  └─────────────┬─────────────┘
│     user_scan_dirs.json migration), easy_preset.rs,    │                │
│     profiles.rs, pnp_runtime.rs, hardware_deck.rs,     │                │
│     health_bench.rs, snapshot.rs                       │                │
└───────────┬──────────────────┬──────────────────┬──────┘                │
            │                  │                  │                       │
            ▼                  ▼                  ▼                       ▼
┌────────────────────┐ ┌──────────────────┐ ┌───────────────────┐ ┌─────────────────────┐
│ Layer 2a: Audio    │ │ Layer 2b: Telem. │ │ Layer 2c: Mods    │ │ Layer 2d: Transport │
│   ds5-audio        │ │   ds5-telemetry  │ │   ds5-mods        │ │   ds5-transport     │
│  48 kHz 4-ch 0x0033│ │  4-slot DSU      │ │  (forbid(unsafe)) │ │  Win32 USB/BT HID,  │
│  WASAPI EVENTCB,   │ │  :26760 + 6 sim  │ │  DSX UDP :6969,   │ │  read-only DS5Dongle│
│  Win11 Per-Process │ │  parsers & SHM   │ │  9 launchers +    │ │  0xF7/0xF8/0xF9 via │
│  Loopback, COM     │ │  (Forza/F1/AC/   │ │  custom_scan_dirs,│ │  HidP_GetValueCaps, │
│  session probe,    │ │  BeamNG/CM/SCS), │ │  SafeRustlsFetcher│ │  MockTransport      │
│  Mic DSP, 3-band   │ │  IMU fusion      │ │  (22/25 SHA-256), │ │  (isolated FFI)     │
│  VCM EQ + 28Hz HPF,│ │                  │ │  atomic TX + rollb│ │                     │
│  16-band FFT       │ │                  │ │  87 games/25 mods │ │                     │
└─────────┬──────────┘ └────────┬─────────┘ └─────────┬─────────┘ └──────────┬──────────┘
          │                     │                     │                      │
          └─────────────────────┴──────────┬──────────┴──────────────────────┘
                                           ▼
┌───────────────────────────────────────────────────────────────────────────────────────┐
│ Layer 0/1: Pure Protocol & Safety Primitives (Zero OS I/O, forbid(unsafe) core)       │
│   ds5-protocol: USB 0x01 (64B) / 0x02 (48B), BT 0x31/0x32/0x36/0x39 + CRC-32,         │
│                 Feature 0x05/0x20 (BDM-010..060R/M/X), DS5Dongle 0xF7/0xF8/0xF9 RO,   │
│                 Trigger Opcode Firewall (0xFC–0xFE blocked), DSB1:/DSB2: recipes      │
│   ds5-safety:   Zero-PII scrub_pii (bounded MAX_SCRUB_NODES), zip_guard (zip>=9.10),  │
│                 reparse/NTFS junction refusal, Windows reserved-name & dot-dir guards,│
│                 loopback + port 3240 hard firewall                                    │
└───────────────────────────────────────────────────────────────────────────────────────┘
```

### Ключевые архитектурные инварианты `v1.0.0` (Native Rust)
- **Ацикличный `ds5-core` (`engine/` 5-модульное разбиение) и `ds5-gui` (15 файлов):** логика движка разнесена по чётким зонам ответственности (`actor.rs` — событийный цикл и диспетчеризация команд; `device_link.rs` — HID-транспорт и ограниченный `<= 64`-пакетный слив входящих бурстов `MAX_HID_DRAIN_PER_TICK = 64`; `services.rs` — аудио/DSU/DSX/телеметрия; `core_state.rs` — профили/слои/снапшоты; `platform.rs` — окна/питание/лаунчеры). Интерфейс `ds5-gui` (`#![forbid(unsafe_code)]`) разделён на 15 компактных файлов и использует 60 FPS event-driven repaint watcher (`REPAINT_MIN_INTERVAL = 16 ms`), потребляя `< 1%` CPU в простое.
- **Zero-Socket Idle + SID-DACL Named Pipe IPC:** нативная `egui`-студия не требует локального веб-сервера — при запуске по умолчанию открыто **0 прослушивающих TCP-сокетов**. Headless-пульт `DS5SenseLink.exe ctl` работает через защищённый Named Pipe с DACL текущего SID пользователя (`PIPE_REJECT_REMOTE_CLIENTS`). Loopback OBS `/overlay` (`axum 0.8.9`), DSX UDP (`:6969`), DSU (`:26760`) и телеметрия включаются строго по запросу, биндятся только на `127.0.0.1` и жёстко блокируют порт `3240`.
- **Безопасность памяти, PE-загрузчика и FFI:** `#![forbid(unsafe_code)]` во всех чистых крейтах; рабочие клиппи-линты запрещают `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`; изолированные Win32 FFI-адаптеры документированы `// SAFETY:` + `WAIVER-001..006`; все очереди `tokio::sync::mpsc::channel(N)` ограничены сверху. Релизный PE собирается на MSVC с `/GUARD:CF`, `/DEPENDENTLOADFLAG:0x800`, `/HIGHENTROPYVA`, `/DYNAMICBASE`, `/NXCOMPAT`, вызывает `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` на старте и очищает пути разработчика через `build_release.ps1` (`--remap-path-prefix`).
- **6-уровневый арбитраж триггеров и защита шестерён:**
  ```
  MOD_UDP (DSX 6969, с TTL)  >  MANUAL_LAB (Studio / Easy / CLI)  >  TELEMETRY (Forza/F1/AC/BeamNG/CM/SCS)  >  AUDIO_TRIGGER (A2T)  >  GAME_PROFILE (авто по процессу)  >  DEFAULT
  ```
  Реактивный ADS `L2→R2`, Edge/тачпад-сдвиг (`QW-FEAT-02`), gear-safe `A2T` и отложенное применение R2 соблюдают порог отпускания курка (`< 16`) и `yield_active`.
- **Совместимость миграции данных (`custom_scan_dirs`):** `settings.json` хранит пользовательские папки сканирования (`custom_scan_dirs`, до 64 проверенных локальных каталогов), автоматически и безопасно импортируя устаревший Python-файл `catalogs/user_scan_dirs.json` при первом запуске `v1.0.0`.

---

## 2. Историческая / эталонная архитектура Python (`v0.8.3` в `src/dualsense_bridge/`, релиз `v0.8.4` на `main`)

В дереве этой ветки (`src/dualsense_bridge/`) сохранён эталонный снимок Python **`v0.8.3`** как поведенческий и протокольный оракул (`2 217` тестов, `96.23%` coverage, `0` runtime-циклов импорта), а финальный Python-релиз **`v0.8.4`** (`2 393` теста, `95.34%` coverage) хранится на ветке `main`:

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Presentation & CLI (Python v0.8.3 Parity Oracle)                    │
│   cli.py, _cli_runtime.py (SingleInstanceMutex, AttachConsole, Tray wiring)  │
│   web/{client,_client_discovery,server,http_utils,routes_live,routes_mods,   │
│        routes_catalog,routes_features,routes_fw2,routes_fw3,routes_easy,     │
│        _easy_models}.py                                                      │
│   web/static/{index.html,overlay.html,theme_boot.js,ru_errors.js,            │
│               dualsense_svg.js,visual_widgets.js,easy_ui.js,easy_games_ui.js,│
│               app.js,...,overlay.js} (flat 16 JS / 5 CSS)                    │
│   (127.0.0.1 aiohttp REST+WS + Edge/Chrome --app= + stdlib ctl + OBS /overlay│
└───────────────────────────────┬─────────────────────────────┬────────────────┘
                                │                             │
                                ▼                             ▼
┌──────────────────────────────────────────────┐  ┌────────────────────────────┐
│ Layer 3: Application Core & Mods             │  │ Layer 2b: System Doctor    │
│   core/engine.py (Facade Coordinator)        │  │   doctor/{checks,conflicts,│
│   core/_runtime/{_auto_chains,_easy_prefs,   │  │     actions,report_export, │
│     _easy_preset,_engine_audio,_fs_guard,    │  │     models,_scrub,         │
│     _fw2_runtime,_fw3_runtime,_hid_async,    │  │     _scrub_core,_win32_net}│
│     _pii,_power_events,_process_follow,      │  │   (14 read-only checks,    │
│     _snapshot,_subscribers,_tray_icon,       │  │    Zero-PII JSON/MD export,│
│     _trigger_rules,_win32_clipboard,         │  │    allowlisted actions)    │
│     _yield_policy}.py                        │  └─────────────┬──────────────┘
│   core/{profiles,recorder,game_detector,     │                │
│     game_scanner,_launcher_scanners,         │                │
│     _scan_policy,catalog_sync,hardware_deck, │                │
│     health_bench,power_guardian,win32_tray,  │                │
│     audio_trigger,led_effects,multi_pad,     │                │
│     recipes,trigger_detents,wiretap}.py      │                │
│   mods/{dsx_udp,_dsx_codec,_dsx_transport,   │                │
│     catalog,downloader,installer,_fs_safe,   │                │
│     _http_safe,_installer_archive,           │                │
│     _installer_health,_installer_paths,      │                │
│     _installer_update_tx}.py                 │                │
└─────────┬─────────────────┬──────────────────┘                │
          │                 │                                   │
          ▼                 ▼                                   ▼
┌────────────────────┐ ┌───────────────────────────┐ ┌─────────────────────────┐
│ Layer 1: Audio DSP │ │ Layer 2c: Telemetry & DSU │ │ Layer 2a: Transport     │
│  audio/{dsp,haptics│ │  telemetry/{models,parsers│ │  transport/{base,       │
│  ,resampler,       │ │  ,receivers,dsu_server}.py│ │  win32_hid,_win32_api,  │
│  playback,wasapi_*,│ │  (Forza/F1/AC/EVO/BeamNG  │ │  _win32_enum,_win32_sess│
│  process_loopback, │ │   Codemasters/SCS + auto  │ │  ,mock}.py              │
│  _session_probe,   │ │   4-slot DSU for 7 emus)  │ │  (CM_Register_Notif +   │
│  live_stream}.py   │ └─────────────┬─────────────┘ │   read-only DS5Dongle)  │
└─────────┬──────────┘               │               └───────────┬─────────────┘
          │                          ▼                           ▼
┌─────────┴────────────────────────────────────────────────────────────────────┐
│ Layer 0: Pure Protocol, Paths & Bundled Catalogs (Zero OS / Zero I/O)        │
│   paths.py, protocol/{constants,crc32,_validation,calibration,edge,triggers, │
│                       reports}.py                                            │
│   data/{games_catalog,mods_catalog,buyers_guide}.json (87 игр / 25 модов)    │
└──────────────────────────────────────────────────────────────────────────────┘
```

Ключевые проектные принципы, заложенные в Python-поколении (`v0.6.4`–`v0.8.4`) и полностью перенесённые в Rust `v1.0.0`:
- Plug-and-Play автоматика `P1–P11` (авто-старт/пауза Live-хаптики, 3.5 мм passthrough, `CM_Register_Notification`, `Win32PowerEventsWatcher`, чистый COM `IAudioSessionManager2` + `IAudioMeterInformation` без `OpenProcess`, Win11 `include_tree`/`exclude_tree` с deny-кэшем `E_ACCESSDENIED`, однопортовая телеметрия и 4-слотовый DSU `:26760` для 7 эмуляторов, 9 read-only лаунчеров + пользовательские папки, транзакционные download-first обновления модов, строго выключенный по умолчанию Couch Mode).
- Единый двуязычный (`RU / EN`) интерфейс `⚡ Простой | 🛠️ Pro`, тёмная/светлая темы WCAG 2.2 AA/AAA, Feel Playground, прозрачный OBS `/overlay` (с opt-in `?show_exe=1` и `?show=...,pad`), Trigger Opcode Firewall (`0xFC–0xFE`), Zero-Flash `DS5Dongle` (`0xF7`/`0xF8`/`0xF9` RO) и строгая изоляция порта `3240`.

---

## 3. Матрица заимствованных лучших практик (MIT-гигиена)

| Источник | Что реализовано по открытым спецификациям | Rust `v1.0.0` (`ports/rust/crates/`) | Python эталон (`src/dualsense_bridge/`) |
| --- | --- | --- | --- |
| `Nielk1/TriggerEffectGenerator.cs` (MIT) | Точная 10-зонная упаковка `0x05/0x21/0x25/0x26` и `0x22/0x23/0x27` + блокировка `0xFC–0xFE` | `ds5-protocol/src/triggers.rs` | `protocol/triggers.py` |
| `DualPulse` (`elvisgraho`, MIT) | Click-proof Mic DSP: 100 Гц 2nd-order Butterworth HPF, 5 мс hop RMS gate, +12 дБ soft-clip boost | `ds5-audio/src/dsp_mic.rs` | `audio/dsp.py` |
| `ZerkSense5` / `DualSenseY-v2` (MIT) | Trigger Lab, Audio-to-Haptics crossover (4-ch `0x0033`), Rumble-to-VCM 60/160 Гц синтез, автопрофили игр | `ds5-audio`, `ds5-core/src/automation/`, `ds5-gui` | `audio/haptics.py`, `core/game_detector.py`, `web/static/` |
| `Paliverse/DSX` (open UDP docs) | Совместимость с модами DSX v2 + v3.1+ Legacy UDP `6969` (Types `0..11`) | `ds5-mods/src/dsx_udp.rs` | `mods/dsx_udp.py` |
| Public BT HID / `hid-playstation` / `dualsense-bt-haptics` (MIT) | BT `0x31/0x32/0x36/0x39` TLV-субпакеты (`0x10..0x16`), 3 кГц int8 хаптика `0x12`, 16:15 ресемплер (`512 → 480`), CRC-32 сиды | `ds5-protocol/src/{reports,crc32}.rs`, `ds5-audio` | `protocol/{reports,crc32}.py`, `audio/haptics.py` |
| `HapticImporveManager` (MIT) | Мониторинг задержек WASAPI и явная деградация Windows 10 (< Build 20348) → system loopback | `ds5-audio`, `ds5-doctor/src/checks.rs` | `audio/playback.py`, `doctor/checks.py` |
| `daidr/dualsense-tester` (MIT) | Интерактивный векторный визуализатор DualSense (кривые Безье в `egui` / SVG в Web UI) | `ds5-gui/src/dualsense_view.rs` | `web/static/{dualsense_svg,app,easy_ui}.js` |

---

## 4. Дорожная карта и статус вех

- [x] **Веха 1 — Python-поколение `v0.2.0` → `v0.8.4` (Завершена; финальный релиз `v0.8.4` на `main`, снимок `v0.8.3` в дереве как Parity Oracle):**
  - Полный стек USB/BT HID + read-only `DS5Dongle` (`0xF7`/`0xF8`/`0xF9`), Win11 Per-Process WASAPI Loopback без `OpenProcess`, 4-слотовый DSU `:26760`, 6 симуляторов телеметрии, DSX Legacy UDP `:6969`, двуязычный `RU / EN` Simple/Pro Web UI (`--app=`) + OBS `/overlay`, `87` игр / `25` модов, **`2 393` теста (`95.34%` coverage)** в финальном релизе `v0.8.4` на `main` (и **`2 217` тестов / `96.23%` coverage** в снимке `v0.8.3` в `src/`/`tests/` на этой ветке), живая проверка на `BDM-060M` + `DS5Dongle v0.8.0`.
- [x] **Веха 2 — `v1.0.0` Native Rust Studio (`ports/rust/`, Завершена):**
  - Полный 11-крейтовый порт на Rust (`edition 2024`) без Python и без браузера: `13.20 MiB` Zero-PII `DS5SenseLink.exe`, 60 FPS event-driven `egui 0.38.1` (`wgpu` DX12 → `glow` → WARP), 15-файловый `ds5-gui`, ацикличный 5-модульный `ds5-core/src/engine/`, `<= 64`-пакетный слив HID-бурстов, SID-DACL Named Pipe IPC (`0` открытых TCP-портов в простое), 3-полосный VCM EQ + 28 Гц Subsonic HPF + 16-полосный FFT (`QW-FEAT-01`), Edge/тачпад shift (`QW-FEAT-02`), программная 2-секундная Desk Stillness Gyro Tare (`QW-FEAT-03`), `22/25` SHA-256 закреплённых модов, автомиграция `user_scan_dirs.json` → `custom_scan_dirs`, MSVC `/GUARD:CF` + `/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories`, `257` workspace-тестов + 388-кейсовый дифференциальный оракул + Semgrep Rust + `cargo deny` + `deslop-please`.
- [ ] **Веха 3 (Опциональная Фаза 2) — Программный мост BT → Virtual USB Composite DualSense (`.NET 10` + `HIDMaestro.Core` + `usbip-win2`):**
  - Требуется **только** если нужен беспроводной режим «как по USB» для нативных Sony SDK игр **без** аппаратного адаптера `Raspberry Pi Pico 2 W + awalol/DS5Dongle v0.8.0` (с аппаратным `DS5Dongle` драйверный мост не нужен).

### Технический план опциональной Фазы 2 (`.NET 10` + `HIDMaestro.Core` + `usbip-win2`)

1. **Пререквизиты для сборки Фазы 2:**
   - Установить `.NET 10 SDK` с официальной страницы загрузки [dotnet.microsoft.com/download/dotnet/10.0](https://dotnet.microsoft.com/download/dotnet/10.0).
   - Подключить Bluetooth 5.0+ адаптер с низким jitter (например, non-CNVi PCIe Intel `AX200`/`AX210` или USB Realtek `RTL8761B/BU`) **либо** использовать аппаратный `DS5Dongle` на Pico 2 W (тогда программный драйверный мост Фазы 2 вообще не нужен).
   - Если в системе уже используется служба с `usbip2_ude` (например, `RuDesktop`), предварительно проверить совместимость обновления [`usbip-win2 v.0.9.8.1`](https://github.com/vadimgrn/usbip-win2/releases/tag/v.0.9.8.1) и создать точку восстановления Windows.
2. **Архитектура составного USB-устройства** (по образцу MIT-проекта `hifihedgehog/HIDMaestro`):
   - **USB Configuration:** 4 интерфейса:
     * Interface 0: Audio Control (UAC 1.0)
     * Interface 1: Audio Streaming OUT — 4 канала, 48 кГц, 16-бит (`wChannelConfig = 0x0033`: Speaker L/R + VCM Haptics L/R)
     * Interface 2: Audio Streaming IN — 2 канала, 48 кГц (трансляция BT `0x31` mic `0x02` Opus → PCM через click-proof Mic DSP)
     * Interface 3: HID DualSense (`VID 0x054C`, `PID 0x0CE6` / `0x0DF2`)
   - **Транспорт USB/IP:**
     * Обязательно биндить локальный USB/IP сервер на **порт `3241` или динамический свободный порт** (строго избегая стандартного порта `3240`, который может быть занят службами вроде `RuDesktop`), либо использовать прямой VHCI IOCTL.
3. **Интеграция с `v1.0.0`:**
   - Профили JSON (`profiles/`), `settings.json`, CLI/Named Pipe `ctl`, DSX UDP `6969`, DSU `26760` и рецепты Trigger Lab (`DSB1:`/`DSB2:`) полностью переносимы — Фаза 2 подключается как дополнительная реализация `ControllerTransport` позади того же фасада `ds5-core`.
   - Опциональное добавление открытого named-pipe протокола `PadWave` (`padwave-sdk`, MIT) рядом с DSX Legacy UDP `6969`.
