# Архитектура DualSense Bridge и дорожная карта (Фаза 1 → Фаза 2)

Проект спроектирован по принципам **deep modules, narrow interfaces** (*A Philosophy of Software Design*): чёткое разделение слоёв с узкими публичными фасадами, **`0` runtime-циклов импорта** (`deslop-please`), неизменяемые доменные модели (`frozen` dataclasses / Pydantic v2), fail-closed проверки файловой системы и Zero-PII / System32 / Anti-Cheat hardening (**`v0.6.4`** — `BDM-010..BDM-060` + read-only `DS5Dongle` `0xF7`/`0xF8`/`0xF9`, Win11 `include_tree`/`exclude_tree` + 3.5 мм routing + gear-safe `A2T`, Simple/Pro UI с Feel Playground, sparklines, scopes, `theme_boot.js`, `<dialog>` и OBS `/overlay` v2, Cold Standby & `Win32PowerEventsWatcher`, 4-слотовый DSU, HiDPI трей, 14-проверочный Doctor с 6 действиями, `SingleInstanceMutex` и атомарные download-first обновления модов под Windows 10 и **Windows 11**).

---

## 1. Архитектурная схема слоёв и состав модулей (`src/dualsense_bridge/`)

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Presentation & CLI                                                  │
│   cli.py, _cli_runtime.py (SingleInstanceMutex, AttachConsole, Tray wiring)  │
│   web/{client,_client_discovery,server,http_utils,routes_live,routes_mods,   │
│        routes_catalog,routes_features,routes_fw2,routes_fw3,routes_easy,     │
│        _easy_models}.py                                                      │
│   web/static/{index.html,overlay.html,theme_boot.js,ru_errors.js,            │
│               dualsense_svg.js,visual_widgets.js,easy_ui.js,easy_games_ui.js,│
│               app.js,...,overlay.js} (flat 16 JS / 5 CSS)                    │
│   (127.0.0.1 aiohttp REST+WS + stdlib ctl + Simple/Pro + OBS /overlay v2)    │
└───────────────────────────────┬─────────────────────────────┬────────────────┘
                                │                             │
                                ▼                             ▼
┌──────────────────────────────────────────────┐  ┌────────────────────────────┐
│ Layer 3: Application Core & Mods             │  │ Layer 2b: System Doctor    │
│   core/engine.py (Facade Coordinator)        │  │   doctor/checks.py         │
│   core/_runtime/{_auto_chains,_easy_prefs,   │  │   doctor/conflicts.py      │
│     _easy_preset,_engine_audio,_fs_guard,    │  │   doctor/actions.py (6)    │
│     _fw2_runtime,_fw3_runtime,_hid_async,    │  │   doctor/report_export.py  │
│     _pii,_power_events,_process_follow,      │  │   doctor/models.py         │
│     _snapshot,_subscribers,_tray_icon,       │  │   doctor/_scrub.py         │
│     _trigger_rules,_win32_clipboard,         │  │   doctor/_win32_net.py     │
│     _yield_policy}.py                        │  │   (14 read-only checks,    │
│   core/{profiles,recorder,game_detector,     │  │    Zero-PII JSON/MD export,│
│     game_scanner,_launcher_scanners,         │  │    allowlisted actions)    │
│     _scan_policy,catalog_sync,hardware_deck, │  └─────────────┬──────────────┘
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
│  audio/dsp.py      │ │  telemetry/models.py      │ │  transport/base.py      │
│  audio/haptics.py  │ │  telemetry/parsers.py     │ │  transport/win32_hid.py │
│  audio/resampler   │ │  telemetry/receivers.py   │ │    (read-only DS5Dongle │
│  audio/playback.py │ │  telemetry/dsu_server.py  │ │     0xF7/0xF8/0xF9 via  │
│  audio/channel_test│ │  (Forza/F1/AC/EVO/BeamNG  │ │     HidP_GetValueCaps)  │
│  audio/endpoint_vol│ │   Codemasters/SCS + auto  │ │  transport/_win32_api   │
│  audio/wasapi_*    │ │   4-slot DSU for 7 emus)  │ │  transport/_win32_enum  │
│  audio/_com_prim.  │ └─────────────┬─────────────┘ │    (CM_Register_Notif   │
│  audio/_wasapi_cap │               │               │     + passive VID_2E8A) │
│  audio/_win32_tmr  │               │               │  transport/_win32_sess. │
│  audio/process_lb  │               │               │  transport/mock.py      │
│  audio/_session_pr.│               │               └───────────┬─────────────┘
│  audio/live_stream │               │                           │
└─────────┬──────────┘               │                           │
          │                          ▼                           ▼
┌─────────┴────────────────────────────────────────────────────────────────────┐
│ Layer 0: Pure Protocol, Paths & Bundled Catalogs (Zero OS / Zero I/O)        │
│   paths.py (frozen-aware _MEIPASS & fail-closed user_data_dir)               │
│   protocol/{constants,crc32,_validation,calibration,edge,triggers,reports}   │
│     (BDM-010..060R/M/X Feature 0x20 decoder + DS5Dongle 0xF7..0xF9 parsers)  │
│   data/{games_catalog,mods_catalog,buyers_guide}.json (87 игр / 27 модов)    │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Ключевые инварианты архитектуры (`v0.6.4`)
- **Слоистая зависимость и `0` runtime-циклов импорта:** слои `0`, `1`, `2a/2b/2c`, `3` и `4` строго однонаправлены сверху вниз (`Layer N → Layer < N`), проверено через `deslop-please` и автотесты инвариантов (в `v0.6.4` устранён 5-модульный цикл импорта в пакете `web/`). Подсистемы `v0.6.4` разнесены по сфокусированным модулям: `_power_events.py`, `_tray_icon.py`, `_installer_update_tx.py`, `doctor/{actions,report_export}.py`, `web/_client_discovery.py` и плоский фронтенд `web/static/` (**16** JS-модулей + **5** CSS-файлов — требование PyInstaller `iterdir()`).
- **Zero-Reload `⚡ Простой | 🛠️ Pro`, Zero-FOUC `theme_boot.js`, `<dialog>` и Dark/Light WCAG 2.2 AA/AAA:** синхронный `theme_boot.js` задаёт `data-ui-mode` и `data-theme` (`auto`/`dark`/`light`) до первой отрисовки; переключение режима и темы происходит чисто на CSS-токенах (`@layer`) и DOM-состоянии без перезагрузки страницы, без потери WebSocket и без `.style.*` / `innerHTML` (строгий `CSP default-src 'self'; script-src 'self'; style-src 'self'`, контраст `>= 4.5:1` / AAA `>= 7.29:1` + `forced-colors`). Опасные подтверждения используют нативный `<dialog id="dsb-confirm-dialog">` со стеком `Escape` и возвратом фокуса.
- **No field-leaks и Immutability:** доменные модели (`BoardRevisionInfo`, `DS5DongleSnapshot`, `EasyModeState`, `TriggerEffect`, `OutputCommand`, `InputState`, `TelemetryFrame`, `ProfileConfigModel`, `DiagnosticReport`, `DeviceInfo`, `InstalledGame`, `ModHealthStatus`) неизменяемы (`frozen`); управление состоянием идёт через высокоуровневые методы фасадов.
- **Priority Arbitration (6 уровней):**
  ```
  MOD_UDP (DSX 6969, с TTL)  >  MANUAL_LAB (Web UI / Easy / CLI)  >  TELEMETRY (Forza/F1/AC/BeamNG/Codemasters/SCS)  >  AUDIO_TRIGGER (A2T)  >  GAME_PROFILE (авто по процессу)  >  DEFAULT
  ```
  *(Реактивная связка `FEAT-04` ADS `L2→R2`, gear-safe `A2T` (`release_safe_gate=True`) и отложенное применение R2 в `EasyPresetController` соблюдают release-gate `r2 < 16` / `l2 < 16` и `yield_active` — переключений под нагрузкой курка не происходит.)*
- **Plug-and-Play, Watchers и Anti-Cheat Hygiene (`P1–P11` + `v0.6.4`):**
  - `P1` — авто-старт/пауза Live-хаптики (`0%` CPU в простое, ручной override пользователя всегда приоритетнее) + автоматическая маршрутизация 3.5 мм гарнитуры на USB 4-ch ch1–2 (`set_headphones_connected()`).
  - `P2` — Cold Standby watchers + `cfgmgr32.dll!CM_Register_Notification` (ноль HWND) + `Win32PowerEventsWatcher` (Sleep/Resume + WTS Lock/Unlock + Dock Auto-Sleep) + чистый COM **`IAudioSessionManager2` + `IAudioMeterInformation`** (`audio/_session_probe.py`, **ноль `OpenProcess`** на процессах с античитами **EAC, Vanguard, BattlEye**) + Win11 `F7` режимы `include_tree`/`exclude_tree` и deny-кэш `E_ACCESSDENIED` с автооткатом на System Loopback.
  - `P3` — однопортовая привязка только активного гоночного симулятора (`0` idle-сокетов) и авто-старт/стоп **4-слотового** DSU `:26760` (`DSU_MAX_SLOTS = 4`) для **7 эмуляторов** (`Cemu`, `Dolphin`, `Ryujinx`, `yuzu`, `Eden`, `Citron`, `RPCS3`).
  - `P4` — живой `IMMNotificationClient`, HiDPI русский системный трей (`_tray_icon.py`), тихие системные шарики (`NIF_INFO | NIIF_RESPECT_QUIET_TIME`) и автозапуск `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (порт `3240` заблокирован).
  - `P5–P8` — 9 read-only Zero-PII лаунчеров (**Steam, Epic, Rockstar, Xbox/Game Pass, GOG Galaxy, Ubisoft Connect, EA App, Heroic, Battle.net**) + **Standalone / Свои локальные папки игр** (`user_scan_dirs`, глубина `<= 3`, блокировка системных путей, `AppData\LocalLow`, UNC, симлинков и NTFS junction), `P6` 1-клик обучение неизвестных игр, `verify_installed_health()` после патчей, **атомарные download-first обновления (`_installer_update_tx.py`)** с crash recovery и откатом, проактивные предложения с «Не напоминать» и NexusMods Dropzone (`*-<ID>-*.zip`).
  - `P10–P11` (**Couch Mode — СТРОГО ВЫКЛ по умолчанию**): `chords_enabled = False`, `couchNavEnabled = False`; включаются только вручную через `🛋️ Управление с дивана` (ноль `SendInput`, блокировка при `yield_active`, строгий гард `!document.hasFocus()` / `document.hidden` для `P11`).
- **Security by default & Supply-Chain Hardening (`v0.6.4`):**
  - Все серверы (`Web UI`, `DSX UDP 6969`, `DSU 26760`, телеметрия) привязаны к `127.0.0.1` / loopback; порт `3240` жёстко заблокирован на всех входах, включая `ctl` и `HKCU\...\Run`.
  - **Trigger Opcode Firewall** (`allow_unofficial=False` во всех масштабированиях `EasyPresetController`, `0xFC–0xFE` и legacy заблокированы на REST/UDP/CLI/профилях).
  - **Zero-Flash & Read-Only HID gating:** `DS5Dongle` Feature `0xF7`/`0xF8`/`0xF9` читаются только после zero-transfer проверки `HidP_GetValueCaps`; flash-запись (`0xF6`/`0xFA`/`0xFB`) запрещена.
  - **Zero-PII** на всех границах (включая `InstalledGame.to_public_dict()`, `public_scan_dir()`, `routes_mods.py`, `doctor/{_scrub,report_export}.py`, `client.py` с удалением `csrf_token`).
  - **Win32 & CI invariants:** `SingleInstanceMutex` (`CreateMutexW`), `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`), fail-closed `IO_REPARSE_TAG_NAME_SURROGATE` (`0x20000000`) + `os.path.isjunction` + `os.lstat`, 7 кастомных правил **Semgrep** (`.semgrep/dualsense_invariants.yml`) и хэш-закреплённый **`requirements.lock`** (874 SHA-256, `pip-audit --strict --require-hashes` в CI).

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
- **Фаза 1 (`v0.6.4`, завершена и усилена на Python 3.11+ / 3.13 — `1 508` тестов / `>= 95%` branch+stmt coverage, `0` ошибок `ruff`/`mypy --strict`/`Semgrep`, `184` Python-файла, `16/16` JS OK, `0` runtime-циклов импорта, хэш-закреплённый `requirements.lock`):** немедленно запускаемый локальный адаптер, единый интерфейс **`⚡ Простой | 🛠️ Pro`** (`theme_boot.js`, PS5 Minimal Dark/Light WCAG 2.2 AA/AAA, `<dialog>`, Feel Playground, 68×20 sparklines, VCM/A2T scopes), поддержка ревизий `BDM-010..BDM-060` (`CFI-ZCT2W`) + read-only телеметрия `DS5Dongle` (`0xF7`/`0xF8`/`0xF9` через `HidP_GetValueCaps`), Plug-and-Play автоматика `P1–P11` + Cold Standby watchers + `Win32PowerEventsWatcher` (Sleep/Resume + WTS Lock/Unlock), Win11 COM/SetupAPI сенсоры без `OpenProcess`, 9 read-only лаунчеров + Свои локальные папки игр, **87 игр** и **27 записей Mod Hub** с проверкой целостности после патчей и атомарными download-first обновлениями с защитой NTFS junction, нативный USB/BT HID (`LOAD_LIBRARY_SEARCH_SYSTEM32` + Win11 EcoQoS/MMCSS), планарный Audio-to-Haptics + 4-ch `0x0033` `EVENTCALLBACK` + 3.5 мм routing + `F7` Per-Process WASAPI (`include_tree`/`exclude_tree` + `E_ACCESSDENIED` deny-кэш) + `T2`/`T4` + gear-safe `A2T`, DSX UDP `6969`, **4-слотовый** авто-DSU `:26760` для 7 эмуляторов, `F5` Health Lab, `F3`/`F4` Deck & HiDPI Русский трей, `SingleInstanceMutex`, `T3` Multi-Pad P1–P4, **OBS `/overlay` v2** (`strip`/`glass`/`minimal`), 14-проверочный System Doctor с 6 безопасными действиями и JSON/MD экспортом, Trigger Lab + `FEAT-04` ADS `L2→R2` и расширенный CLI-пульт `ctl` (`ctl status`, `ctl profile`, `ctl easy`, `ctl overlay-url`, `ctl doctor`, и др.).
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
