# Архитектура DualSense Bridge и дорожная карта (Фаза 1 → Фаза 2)

Проект спроектирован по принципам **deep modules, narrow interfaces** (*A Philosophy of Software Design* / `deslop-please`): строгая направленная иерархия слоёв без циклических зависимостей, неизменяемые доменные модели (`frozen` dataclasses / Pydantic v2), узкие публичные фасады и 100% детерминируемая бизнес-логика, независимая от ОС.

---

## 1. Архитектурная схема слоёв (Strict DAG)

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ Layer 4: Presentation & CLI                                                 │
│   cli.py  ──▶  web/server.py + web/routes_live.py + web/routes_mods.py      │
│                (127.0.0.1 aiohttp REST + WebSocket + 9-tab Web UI)          │
└───────────────────────────────┬─────────────────────────────┬───────────────┘
                                │                             │
                                ▼                             ▼
┌─────────────────────────────────────────────┐   ┌───────────────────────────┐
│ Layer 3: Application Core & Mods            │   │ Layer 2b: System Doctor   │
│   mods/dsx_udp.py (UDP 6969 v2/v3.1+)       │   │   doctor/checks.py        │
│   mods/{catalog,downloader,installer}.py    │   │   (read-only Win10/11 /   │
│         │                                   │   │    TCP/driver/BT/audio)   │
│         ▼                                   │   └─────────────┬─────────────┘
│   core/engine.py (Facade Coordinator)       │                 │
│     ├── core/profiles.py  (5-Layer Arbiter) │                 │
│     ├── core/recorder.py  (Lab Replay)      │                 │
│     ├── core/game_detector.py (Win32)       │                 │
│     └── core/game_scanner.py (Steam/Epic)   │                 │
└─────────┬─────────────────┬─────────────────┘                 │
          │                 │                                   │
          ▼                 ▼                                   ▼
┌────────────────────┐ ┌───────────────────────────┐ ┌────────────────────────┐
│ Layer 1: Audio DSP │ │ Layer 2c: Racing Telemetry│ │ Layer 2a: Transport    │
│  audio/dsp.py      │ │  telemetry/models.py      │ │  transport/base.py     │
│  audio/haptics.py  │ │  telemetry/parsers.py     │ │  transport/win32_hid.py│
│  audio/playback.py │ │  telemetry/receivers.py   │ │  transport/mock.py     │
│  audio/wasapi_com  │ │  (Forza/F1/AC/EVO/BeamNG) │ └───────────┬────────────┘
│  audio/wasapi_ct.. │ └─────────────┬─────────────┘             │
│  audio/live_stream │               │                           │
└─────────┬──────────┘               │                           │
          │                          ▼                           ▼
┌─────────┴───────────────────────────────────────────────────────────────────┐
│ Layer 0: Pure DualSense Protocol & Bundled Catalogs (Zero OS / Zero I/O)    │
│   protocol/constants.py · protocol/crc32.py                                 │
│   protocol/triggers.py  (Nielk1 + Opcode Firewall)                          │
│   protocol/reports.py   (USB 0x01/0x02, BT 0x31..0x39, TLV, Guard)          │
│   data/{games_catalog,mods_catalog,buyers_guide}.json (deep-copy cached)    │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Ключевые инварианты архитектуры
- **Zero module cycles**: все импорты направлены строго сверху вниз (`Layer N → Layer < N`).
- **No field-leaks**: все команды к состоянию идут через высокоуровневые методы `DualSenseWorkbenchEngine` (`apply_trigger`, `apply_manual_command`, `apply_mod_command`, `select_profile`, `toggle_direct_hid_yield_game`, `get_snapshot`), а не через мутацию внутренних словарей.
- **Immutability**: доменные объекты (`TriggerEffect`, `OutputCommand`, `InputState`, `TelemetryFrame`, `ProfileConfigModel`, `DiagnosticReport`) неизменяемы; обновление состояния порождает новый снимок.
- **Priority Arbitration**:
  ```
  MOD_UDP (DSX 6969, с TTL)  >  MANUAL_LAB (Web UI / CLI)  >  TELEMETRY (Forza/F1/AC/BeamNG)  >  GAME_PROFILE (авто по процессу)  >  DEFAULT
  ```
- **Security by default**:
  - Web UI и DSX UDP привязаны строго к `127.0.0.1`.
  - WebSocket проверяет `Origin` / `Host` (защита от CSWSH).
  - Trigger Opcode Firewall перехватывает `0xFC–0xFE` и устаревшие опкоды на всех входах (REST, UDP, профили, рекордер).
  - Файлы профилей и записей проходят жёсткую санитизацию имён (защита от path traversal).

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

Чтобы проект запускался немедленно на любом ПК с Windows 10 / 11 и Python 3.11+ без установки `.NET`/C++/Rust тулчейнов и системных драйверов, развитие разделено на две фазы:
- **Фаза 1 (реализована сейчас на Python 3.11+ / 3.13)**: немедленно запускаемый локальный адаптер, нативный USB/BT HID через Win32 API (`ctypes`), Audio-to-Haptics + 4-ch `0x0033` вывод, Click-proof Mic DSP, DSX UDP `6969` сервер, Trigger Lab + Recorder/Replayer, детектор игр, системный Doctor и Web Dashboard.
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
