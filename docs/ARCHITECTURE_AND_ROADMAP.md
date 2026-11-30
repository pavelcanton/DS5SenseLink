# Архитектура DualSense Bridge и дорожная карта (Фаза 1 → Фаза 2)

Проект спроектирован по принципам **deep modules, narrow interfaces** (*A Philosophy of Software Design*): чёткое разделение слоёв с узкими публичными фасадами, неизменяемые доменные модели (`frozen` dataclasses / Pydantic v2), fail-closed проверки файловой системы и Zero-PII/System32-hardening (**Waves 1–6**, **v0.5.0** под Windows 10 и **Windows 11 26H2 / Build 26300**).

---

## 1. Архитектурная схема слоёв и состав модулей (`src/dualsense_bridge/`)

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Presentation & CLI                                                  │
│   cli.py  ──▶  web/{client,server,http_utils,routes_live,routes_mods,        │
│                     routes_catalog,routes_features,routes_fw2,routes_fw3}.py │
│                (127.0.0.1 aiohttp REST + WS + stdlib ctl + 9-tab UI + HUD)   │
└───────────────────────────────┬─────────────────────────────┬────────────────┘
                                │                             │
                                ▼                             ▼
┌──────────────────────────────────────────────┐  ┌────────────────────────────┐
│ Layer 3: Application Core & Mods             │  │ Layer 2b: System Doctor    │
│   core/engine.py (Facade Coordinator)        │  │   doctor/checks.py         │
│   core/_runtime/{_engine_audio,_fs_guard,    │  │   doctor/conflicts.py      │
│     _fw2_runtime,_fw3_runtime,_hid_async,    │  │   doctor/_scrub.py         │
│     _pii,_process_follow,_snapshot,          │  │   doctor/_win32_net.py     │
│     _subscribers,_trigger_rules,             │  │   (read-only OS/TCP/UDP/   │
│     _yield_policy}.py                        │  │    driver/BT/HID/WASAPI/   │
│   core/{profiles,recorder,game_detector,     │  │    Steam VDF/conflict)     │
│     game_scanner,catalog_sync,hardware_deck, │  └─────────────┬──────────────┘
│     health_bench,power_guardian,win32_tray,  │                │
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
│  audio/channel_test│ │  (Forza/F1/AC/EVO/BeamNG  │ │  transport/_win32_sess. │
│  audio/endpoint_vol│ │   + CemuHook DSU v1001)   │ │  transport/mock.py      │
│  audio/wasapi_*    │ └─────────────┬─────────────┘ └───────────┬─────────────┘
│  audio/process_lb  │               │                           │
│  audio/live_stream │               │                           │
└─────────┬──────────┘               │                           │
          │                          ▼                           ▼
┌─────────┴────────────────────────────────────────────────────────────────────┐
│ Layer 0: Pure Protocol, Paths & Bundled Catalogs (Zero OS / Zero I/O)        │
│   paths.py (frozen-aware _MEIPASS & fail-closed user_data_dir)               │
│   protocol/{constants,crc32,_validation,calibration,edge,triggers,reports}   │
│   data/{games_catalog,mods_catalog,buyers_guide}.json (deep-copy cached)     │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Ключевые инварианты архитектуры
- **Слоистая зависимость и отсутствие runtime-циклов**: слои `0`, `1`, `2a/2b/2c`, `3` и `4` строго однонаправлены сверху вниз (`Layer N → Layer < N`). Бывший runtime-цикл `core ↔ mods` разорван через `TYPE_CHECKING`, из `mods/dsx_udp.py` (`492L < 520L`) вынесен leaf-модуль `mods/_dsx_transport.py`, а все модули `core/*` переведены на публичный фасад `dualsense_bridge.doctor.scrub_pii_text` (с сохранением холодного stdlib-импорта `cli.py` по `PERF-07`).
- **No field-leaks**: все команды к состоянию идут через высокоуровневые методы `DualSenseWorkbenchEngine` (`apply_trigger`, `apply_manual_command`, `apply_mod_command`, `select_profile`, `toggle_direct_hid_yield_game`, `get_snapshot`), а вспомогательная оркестрация вынесена в приватный пакет `core/_runtime/*` (`core/*.py == 17`).
- **Immutability**: доменные объекты (`TriggerEffect`, `OutputCommand`, `InputState`, `TelemetryFrame`, `ProfileConfigModel`, `DiagnosticReport`, `DeviceInfo`) неизменяемы; обновление состояния порождает новый снимок.
- **Priority Arbitration (6 уровней)**:
  ```
  MOD_UDP (DSX 6969, с TTL)  >  MANUAL_LAB (Web UI / CLI)  >  TELEMETRY (Forza/F1/AC/BeamNG/Codemasters/SCS)  >  AUDIO_TRIGGER (A2T)  >  GAME_PROFILE (авто по процессу)  >  DEFAULT
  ```
  *(Реактивная связка `FEAT-04` ADS `L2→R2` накладывается строго поверх `GAME_PROFILE`/`DEFAULT` при отпущенном `r2 < 16` и никогда не перезаписывает верхние слои.)*
- **Security by default (усилено в Waves 1–3)**:
  - Web UI, DSX UDP (`6969`), CemuHook/DSU (`26760`) и гоночная телеметрия привязаны строго к `127.0.0.1` / loopback.
  - WebSocket и mutating REST проверяют `Origin` / `Host` и `X-CSRF-Token` (защита от CSWSH/CSRF).
  - **Trigger Opcode Firewall** перехватывает `0xFC–0xFE` и устаревшие опкоды на всех входах (REST, UDP, профили, рекордер).
  - **Zero-PII** на границах CLI, `doctor`, REST/WS и логов: `DeviceInfo.to_public_dict()`, `protocol/_validation.py` (`mask_mac_address`, `strip_control_chars`) и `doctor/_scrub.py` скрывают локальные пути, учётные данные, серийники, BT MAC и WASAPI/PnP ID.
  - **Win32 DLL pinning & fail-closed FS guards**: все системные Win32 DLL загружаются с `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`); файловые операции в `paths.py`, `core/_runtime/_fs_guard.py`, `mods/_fs_safe.py` и скриптах сборки/обновления проверяют symlink/junction/reparse-точки fail-closed (битовая маска `IO_REPARSE_TAG_NAME_SURROGATE = 0x20000000` + `os.lstat`).

---

## 2. Матрица заимствованных лучших практик

| Источник | Что взято в `dualsense_bridge` | Где реализовано |
| --- | --- | --- |
| `Nielk1/TriggerEffectGenerator.cs` | Точная 10-зонная упаковка `0x05/0x21/0x25/0x26` и `0x22/0x23/0x27` + блокировка `0xFC–0xFE` | `protocol/triggers.py` |
| `DualPulse` (`elvisgraho`) | Click-proof Mic DSP: 100 Гц 2nd-order Butterworth HPF, 5 мс hop RMS gate (20 мс open, 30 мс look-ahead, -30 дБ closed floor), +12 дБ soft-clip boost | `audio/dsp.py` |
| `ZerkSense5` / `DualSenseY-v2` | Trigger Lab с визуализацией кривой сопротивления, Audio-to-Haptics crossover (4-ch `0x0033`), Rumble-to-VCM 60/160 Гц синтез, автопрофили игр | `audio/haptics.py`, `core/game_detector.py`, `web/static/` |
| `Paliverse/DSX` (open UDP docs) | Совместимость с модами DSX v2 + v3.1+ Legacy UDP `6969` (Types `0..11`) | `mods/dsx_udp.py` |
| `OpenDS` / `SAxense` / `dualsense-bt-haptics` | BT `0x31/0x32/0x36/0x39` TLV-субпакеты (`0x10..0x16`), 3 кГц int8 хаптика `0x12`, 16:15 ресемплер (`512 → 480`), точные CRC-32 сиды | `protocol/reports.py`, `protocol/crc32.py`, `audio/haptics.py` |
| `HapticImporveManager` | Мониторинг задержек WASAPI и явная деградация Windows 10 (< Build 20348) → system loopback | `audio/playback.py`, `doctor/checks.py` |
| `daidr/dualsense-tester` | Интерактивный SVG-визуализатор DualSense с телеметрией в реальном времени | `web/static/index.html`, `web/static/app.js` |

---

## 3. Дорожная карта Фазы 2: Нативный C# `.NET 10` Virtual USB Composite DualSense

Чтобы проект запускался немедленно на любом ПК с Windows 10 / 11 (включая **Windows 11 26H2, Build 26300**) и Python 3.11+ без установки `.NET`/C++/Rust тулчейнов и системных драйверов, развитие разделено на две фазы:
- **Фаза 1 (`v0.5.0`, реализована и усилена в Waves 1–6 на Python 3.11+ / 3.13, `1 183` теста / `96.64%` branch coverage, `DualSenseBridge.exe` `14.80 MiB`)**: немедленно запускаемый локальный адаптер, нативный USB/BT HID через Win32 API (`ctypes` + `LOAD_LIBRARY_SEARCH_SYSTEM32` + Win11 EcoQoS/MMCSS), планарный Audio-to-Haptics + 4-ch `0x0033` `EVENTCALLBACK` + `F7` Per-Process WASAPI Loopback (`26H2 Build 26300`) с `FEAT-02` Game-Follow и PPL fallback, `T2` M/S Center-Duck + Transient Shaper, `T4` Trigger-Sync VCM Micro-Detents, Click-proof Mic DSP, DSX UDP `6969` (`_dsx_transport.py`), `F6` CemuHook/DSU v1001, `F5` Controller Health Lab (`IMU 0x05`), `F3`/`F4` Hardware Control Deck + Win32 System Tray + opt-in `10%/5%` heartbeat, `T3` Multi-Controller Hub (P1–P4), OBS `/overlay`, Trigger Lab + `FEAT-04` ADS `L2→R2` & `returnal_dual_stage` + Recorder/Replayer, `FEAT-03` stdlib `ctl` CLI-пульт, `FEAT-01` 11-проверочный System Doctor (Zero-PII) и 9-вкладочный Web Dashboard с пер-клиентским coalescing WS-бродкастером.
- **Фаза 2 (когда потребуется программный мост BT → Virtual USB DualSense для игр без BT-поддержки)**:

### План реализации Фазы 2 (`.NET 10` + `HIDMaestro.Core` + `usbip-win2`)

1. **Пререквизиты для сборки Фазы 2**:
   - Установить `.NET 10 SDK` с официальной страницы загрузки [dotnet.microsoft.com/download/dotnet/10.0](https://dotnet.microsoft.com/download/dotnet/10.0).
   - Подключить Bluetooth 5.0+ адаптер с низким jitter (например, non-CNVi PCIe Intel `AX200`/`AX210` или USB Realtek `RTL8761B/BU`) **либо** использовать аппаратный `DS5Dongle` на Pico 2 W (тогда программный драйверный мост Фазы 2 вообще не нужен!).
   - Если в системе уже используется служба с `usbip2_ude` (например, `RuDesktop`), предварительно проверить совместимость обновления [`usbip-win2 v.0.9.8.1`](https://github.com/vadimgrn/usbip-win2/releases/tag/v.0.9.8.1) и создать точку восстановления Windows.
2. **Архитектура составного USB-устройства** (по образцу MIT-проекта `hifihedgehog/HIDMaestro`):
   - **USB Configuration**: 4 интерфейса:
     * Interface 0: Audio Control (UAC 1.0)
     * Interface 1: Audio Streaming OUT — 4 канала, 48 кГц, 16-бит (`wChannelConfig = 0x0033`: Speaker L/R + VCM Haptics L/R)
     * Interface 2: Audio Streaming IN — 2 канала, 48 кГц (трансляция BT `0x31` mic `0x02` Opus → PCM через click-proof Mic DSP)
     * Interface 3: HID DualSense (`VID 0x054C`, `PID 0x0CE6` / `0x0DF2`)
   - **Транспорт USB/IP**:
     * Обязательно биндить локальный USB/IP сервер на **порт `3241` или динамический свободный порт** (строго избегая стандартного порта `3240`, который может быть занят службами вроде `RuDesktop`), либо использовать прямой VHCI IOCTL (`DualSenseClient` подход).
3. **Интеграция с текущим проектом**:
   - Протокол Web UI (`REST /api/*` + WebSocket) и профили JSON (`profiles/`) полностью переносимы — Фаза 2 подключается как новый `VirtualUsbBridgeTransport` позади того же интерфейса, а все пресеты триггеров, Mic DSP параметры, DSX UDP-моды и записи Trigger Lab сохраняют 100% совместимость.
   - Опциональное добавление открытого named-pipe протокола `PadWave` (`padwave-sdk`, MIT) рядом с DSX Legacy UDP `6969`.
