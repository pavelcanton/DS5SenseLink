<div align="center">

<img src="ports/rust/assets/overlay/favicon.svg" width="72" height="72" alt="DS5SenseLink Logo" />

# DS5SenseLink

**🇷🇺 Русский** · [🇬🇧 English](README.en.md)

*Адаптивные курки, HD-вибрация по звуку, автопрофили игр, телеметрия гонок, гироскоп и Mod Hub для **Sony DualSense** и **DualSense Edge** на **Windows 10 / 11***

[![CI](https://img.shields.io/github/actions/workflow/status/pavelcanton/DS5SenseLink/ci.yml?style=flat-square&label=CI)](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml)
[![Последний релиз](https://img.shields.io/github/v/release/pavelcanton/DS5SenseLink?include_prereleases&style=flat-square&color=0070f3&label=%D0%A0%D0%B5%D0%BB%D0%B8%D0%B7)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.1)
[![Всего скачиваний](https://img.shields.io/github/downloads/pavelcanton/DS5SenseLink/total?style=flat-square&color=10b981&label=%D0%A1%D0%BA%D0%B0%D1%87%D0%B8%D0%B2%D0%B0%D0%BD%D0%B8%D0%B9)](https://github.com/pavelcanton/DS5SenseLink/releases)
[![Звёзды на GitHub](https://img.shields.io/github/stars/pavelcanton/DS5SenseLink?style=flat-square&color=f59e0b&label=%D0%97%D0%B2%D1%91%D0%B7%D0%B4%D1%8B)](https://github.com/pavelcanton/DS5SenseLink/stargazers)
[![Windows 10/11 · Rust Native](https://img.shields.io/badge/Windows%2010%2F11-Rust%20Native-0078D6?style=flat-square)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.1)
[![Лицензия: MIT](https://img.shields.io/badge/%D0%9B%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F-MIT-6366f1?style=flat-square)](LICENSE)

[![Скачать DS5SenseLink.exe (v1.0.0-rc.1)](https://img.shields.io/badge/%E2%AC%87%EF%B8%8F%20%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C%20DS5SenseLink.exe-v1.0.0--rc.1%20%C2%B7%20Rust%20Native-0070f3?style=for-the-badge)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.1)

</div>

> [!NOTE]
> Эта ветка (`rust-v1`) содержит предварительный релиз нативной Rust-версии **[`v1.0.0-rc.1`](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.1)**. Стабильная Python-версия **[`v0.8.4`](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.4)** остаётся без изменений на ветке [`main`](https://github.com/pavelcanton/DS5SenseLink/tree/main).

<br />

На PS5 геймпад DualSense ощущается волшебно — но на ПК в большинстве игр курки остаются «пустыми», а вибрация сводится к обычному гулу. **DS5SenseLink** возвращает живую отдачу почти в любую игру на Windows: подключаешь геймпад по **USB-C**, адаптеру **DS5Dongle** или **Bluetooth** — и сразу получаешь упругие курки, HD-вибрацию по звуку игры, автоматическую смену профилей, телеметрию гонок, гироскоп и каталог модов в 1 клик.

**v1.0.0 — полностью нативный Rust (`egui` / `wgpu` DX12):** один портативный файл **`DS5SenseLink.exe` (`~13.4 МБ`)**, без Python, без браузера и WebView, без драйверов ядра и без открытых сетевых портов по умолчанию. Открывается за ~1.2 секунды, рисует живой отклик курков в честных **60 FPS** и потребляет всего **`~0.02%–0.10%` CPU** в фоне.

| ⚡ Простой режим — Тёмная тема | ☀️ Простой режим — Светлая тема |
| :---: | :---: |
| [![DS5SenseLink — Простой режим (Тёмная тема)](docs/screenshots/easy_mode_dark.png)](docs/screenshots/easy_mode_dark.png) | [![DS5SenseLink — Простой режим (Светлая тема)](docs/screenshots/easy_mode_light.png)](docs/screenshots/easy_mode_light.png) |

---

## Быстрый старт за 30 секунд

1. **Скачай [`DS5SenseLink.exe`](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.1)** со страницы [релиза `v1.0.0-rc.1`](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v1.0.0-rc.1) *(устанавливать ничего не нужно — ни Python, ни драйверов)*.
2. **Запусти двойным кликом** — сразу откроется лёгкое нативное окно студии *(без чёрного окна консоли и без браузерных вкладок)*, а при закрытии программа тихо останется работать в системном трее Windows.
3. **Подключи DualSense** и выбери режим ощущений (**Авто**, **Шутер**, **Гонки**, **Сюжет** или **Эко**) — дальше всё подстраивается под запущенные игры автоматически.

> [!TIP]
> **Переходишь с прежней версии `DS5SenseLink v0.8.x` или `DualSense Bridge`?** Профили, настройки, установленные моды и даже старый список своих папок (`catalogs/user_scan_dirs.json`) из `%LOCALAPPDATA%\DualSenseBridge` подхватятся и перенесутся автоматически.  
> **Хочешь сначала просто посмотреть интерфейс без геймпада?** Запусти `.\DS5SenseLink.exe --mock` — откроется полная студия со встроенным виртуальным DualSense.

---

## Что умеет DS5SenseLink

- **Нативная студия 60 FPS: Простой режим и Pro-студия (`RU / EN`, Тёмная и Светлая темы)**  
  По умолчанию открывается спокойный **Простой режим**: 5 готовых ощущений, 2 ползунка силы, живая векторная схема DualSense с мгновенным 60 FPS откликом курков и стиков и песочница **Feel Playground**. В 1 клик доступна **Pro-студия (9 вкладок)**: 10-зонный редактор кривой курков с A/B-сравнением и кодами рецептов `DSB1:`/`DSB2:`, аудио-лаборатория, телеметрия, игры, моды, DSX, OBS и диагностика. Внутри окна работают быстрые клавиши: `Shift+Esc` / `Alt+0` — мгновенный стоп-сброс курков и моторов, `Alt+P` — пауза/возобновление в Простом режиме, `Alt+1..9` — вкладки Pro.

- **Автоподстройка под твои игры и умная уступка (`87` игр · `9` лаунчеров)**  
  Сам находит игры из **Steam, Epic Games, Xbox / Game Pass, GOG, EA App, Ubisoft Connect, Rockstar, Battle.net, Heroic** и твоих собственных папок *(добавляются прямо в интерфейсе)*. Если игра нативно поддерживает DualSense по USB, программа вежливо уступает ей геймпад, чтобы не было конфликтов — а при желании уступку можно переключить вручную для любой игры. Для автоматизации доступны **Per-Game Auto-Chains** (автозапуск профиля, аудио-хаптики или DSU вместе с игрой).

- **Живая HD-вибрация по звуку игры (USB-C, `DS5Dongle` и Bluetooth)**  
  Превращает выстрелы, шаги, мотор и взрывы в точную тактильную отдачу через **4-канальный WASAPI** (по USB-C / `DS5Dongle`) и **Bluetooth `0x32` 3 kHz TLV**. На **Windows 11** режим *Per-Process Loopback* захватывает звук только самой игры — Discord и музыка в браузере не трясут геймпад. В Pro-вкладке доступны 4-канальный USB/BT `0x32` тест каналов, аппаратный ФНЧ хаптики (`Haptic LPF`), осциллограф VCM, 16-полосный FFT-спектр, 3-полосный эквалайзер с 5 пресетами VCM EQ, фильтр инфразвука 28 Гц и DSP для встроенного микрофона.

- **Телеметрия гонок, гироскоп DSU и DSX UDP `6969`**  
  Подключается к телеметрии **6 гоночных платформ** (*Forza Horizon / Motorsport, F1, Assetto Corsa / ACC / AC Evo, BeamNG.drive, DiRT Rally 2.0 / EA SPORTS WRC, Euro / American Truck Simulator*), поднимает 4-слотовый гироскоп **Cemuhook DSU** (`UDP :26760`) для эмуляторов (*Cemu, Dolphin, Ryujinx, yuzu, RPCS3*) с 2-секундной программной калибровкой покоя на столе (*Desk Stillness Gyro Tare*), а также поддерживает моды **DSX UDP `6969`** (включая воспроизведение WAV-эффектов Type 10 напрямую в VCM) с пассивным инспектором пакетов.

- **Mod Hub — `25` проверенных DualSense-модов с бандлами зависимостей и откатом в 1 клик**  
  Кураторский каталог модов (адаптивные курки, вибрация, иконки PlayStation): **22 из 25** жёстко закреплены по контрольным суммам SHA-256 к конкретным релизам *(ноль плавающих `latest`)*, а для **3 модов с NexusMods** есть кнопка перехода на страницу мода и безопасная установка скачанного `.zip`. Встроенный планировщик зависимостей (`requires`) устанавливает связки модов с автоматическим обратным откатом при ошибке, отображает бейджи `ТОЛЬКО СЮЖЕТ` и позволяет выбрать найденную папку игры в 1 клик; проверка целостности отслеживает патчи и откатывает файлы перед входом в онлайн.

- **Опциональный прозрачный HUD для OBS (`/overlay`)**  
  По умолчанию полностью выключен (`0` открытых портов). При включении поднимает локальный сервер строго на `127.0.0.1` для OBS Browser Source — с темами, раскладками, конструктором URL и опциональным мини-силуэтом DualSense (`?show=...,pad`). Имена обычных программ рабочего стола на стрим не попадают *(показ имени `.exe` активной игры включается только явно флагом `?show_exe=1`)*.

- **Диагностика ПК и Health Lab (строго только чтение)**  
  **Диагностика ПК (System Doctor)** ловит частые проблемы Windows (конфликт Steam Input, перехват системного звука на динамик геймпада, тихий канал хаптики, статус `DS5Dongle`) и собирает отчёт без личных данных (*Zero-PII*). **Health Lab** измеряет частоту опроса, дрейф, округлость стиков и отскок (*snapback*) без единой записи в память контроллера.

---

## Поддерживаемое оборудование

| Устройство / Подключение | Что работает |
| --- | --- |
| **Sony DualSense** (`BDM-010` – `BDM-060`, включая `BDM-060M` / `CFI-ZCT2W`) | Адаптивные курки, HD-вибрация, Lightbar, индикаторы игрока, гироскоп/акселерометр, 3.5 мм гарнитура, микрофон *(проверено вживую на `BDM-060M` FW `0x0630`)* |
| **DualSense Edge** (`CFI-ZCP1`) | Всё вышеперечисленное + чтение задних лепестков и кнопок `Fn` + сдвиг режима курков по лепесткам и зонам тачпада *(аппаратные слоты профилей и механические упоры курков стандартным HID `0x01`/`0x31` не отдаются)* |
| **Кабель USB-C** | Максимальное качество: 4-канальная HD-вибрация WASAPI, нативная уступка играм, 3.5 мм гарнитура и микрофон |
| **Адаптер `DS5Dongle` v0.8.0** *(Raspberry Pi Pico 2 W)* | Беспроводной режим класса USB-C + пассивное чтение статуса/версии (`0xF7`/`0xF8`/`0xF9`, команды прошивки и конфигурации `0xF0..0xF6, 0xFA, 0xFB` заблокированы; проверено на `BDM-060M` + `DS5Dongle v0.8.0`) |
| **Bluetooth Classic** | Адаптивные курки (`0x31` + CRC-32), автопрофили, гироскоп и беспроводная аудио-вибрация (`0x32` 3 kHz TLV) |

---

## Честная безопасность и приватность

- **Ноль драйверов ядра:** без ViGEmBus, HidHide и WinUSB — только стандартный пользовательский доступ Windows HID / WASAPI.
- **Безопасность для античитов и железа:** ноль вызовов `OpenProcess` к играм, ноль записи в память/прошивку геймпада (NVS/EEPROM) и `DS5Dongle`, встроенный **Trigger Opcode Firewall** жёстко блокирует опасные заводские коды `0xFC–0xFE` и откладывает переключение режима курков до отпускания, чтобы беречь шестерни.
- **Ноль открытых портов и фоновой телеметрии:** локальный пульт `ctl` работает через Windows Named Pipe с правами только текущего пользователя (SID DACL). OBS `/overlay` включается вручную на `127.0.0.1` *(порт `3240` заблокирован намертво)*. Выход в интернет возможен только по твоему действию (синхронизация каталогов или скачивание SHA-256-проверенного мода с GitHub).
- **Zero-PII:** релизный `.exe` собран без путей разработчика, а отчёты `doctor` и резервные копии настроек автоматически вычищают имена пользователей, локальные пути и токены.

---

## Скриншоты Pro-студии и OBS-оверлея

<details>
<summary><strong>Показать все 9 вкладок Pro-студии и прозрачный оверлей для стримов</strong></summary>

<br />

| Pro 1: Контроллер и связь (Overview) | Pro 2: Редактор курков (Trigger Lab) |
| :---: | :---: |
| [![Pro Overview](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) |

| Pro 3: Живая аудио-хаптика, FFT, EQ и Mic DSP | Pro 4: Телеметрия гонок и гироскоп DSU |
| :---: | :---: |
| [![Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) | [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) |

| Pro 5: Игры, профили (87 игр) и Auto-Chains | Pro 6: Mod Hub (25 модов, SHA-256) |
| :---: | :---: |
| [![Games & Profiles](docs/screenshots/games.png)](docs/screenshots/games.png) | [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) |

| Pro 7: DSX UDP 6969 и инспектор пакетов | Pro 8: Конструктор OBS и гайд по железу |
| :---: | :---: |
| [![DSX UDP 6969](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![OBS Builder & Buyer's Guide](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png) |

| Pro 9: Диагностика ПК и Health Lab | Прозрачный оверлей для OBS (`/overlay`) |
| :---: | :---: |
| [![PC Doctor & Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

</details>

---

## Частые вопросы

- **Подключил по кабелю после Bluetooth — пропала HD-вибрация по USB.**  
  Это известная особенность прошивки Sony DualSense. Зажми кнопку **PS на 10 секунд** до полного выключения геймпада и снова вставь USB-C — 4-канальный звук сразу вернётся.
- **В игре из Steam странно работают курки или двоятся нажатия.**  
  Открой свойства игры в Steam → **Контроллер** → выбери **«Отключить систему ввода Steam»** (Steam Input). Также закрывай `DS4Windows` / `DualSenseX` на время работы DS5SenseLink.
- **Где откалибровать дрейф стиков или обновить официальную прошивку Sony?**  
  DS5SenseLink принципиально не пишет во внутреннюю память контроллера. Для калибровки стиков используй [dualshock-tools.github.io](https://dualshock-tools.github.io/), для официальной прошивки — [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html).
- **Как настроить автозапуск с Windows, глобальные хоткеи, Bluetooth или интеграцию со Stream Deck / Playnite?**  
  Все настройки доступны прямо в графическом интерфейсе студии: **Запуск с Windows** — прямо в **Простом режиме**; редактор **глобальных хоткеев** с живой перезагрузкой, кнопка **Отключить BT** *(без удаления пары)*, **Автооткл. BT** и **5-LED шкала заряда** — в **Pro → Обзор** *(плюс отключение Bluetooth в 1 клик из системного трея)*; **4-канальный тест USB + BT `0x32`**, **аппаратный ФНЧ хаптики** и **пресеты VCM EQ** — в **Аудио-студии**; переключения курков для **тачпада Л/П и лепестков Edge** (`DeckOverrides`) — в **Trigger Lab**; **Сохранить текущее в профиль**, нативные диалоги резервного копирования `.json` и **бандлы зависимостей Mod Hub** (`requires`, бейдж `ТОЛЬКО СЮЖЕТ` / `story_only`, выбор найденной папки игры `detected_installs`) — в разделах **Игры** и **Моды**. Для Stream Deck, Playnite и скриптов дополнительно доступен встроенный CLI (`ctl --json --soft-fail`) — разверни блок ниже.
- **Как посмотреть лицензии открытых библиотек офлайн?**  
  Нажми кнопку **Лицензии** в верхней панели приложения или выполни `.\DS5SenseLink.exe --licenses | Out-String`.

---

## Stream Deck, Playnite, CLI и сборка из исходников

<details>
<summary><strong>Команды CLI, скрипты автоматизации и сборка нативного Rust из исходников</strong></summary>

<br />

Пульт `DS5SenseLink.exe ctl` общается с запущенной программой через защищённый Windows Named Pipe (ноль открытых TCP-портов). Флаг `--json` всегда выводит единый JSON-конверт (`schema_version: 1`) с понятными кодами возврата: `0` — успех *(или не запущен при `--soft-fail`)*, `1` — ошибка движка, `2` — неверный аргумент / запрещённый порт `3240`, `3` — программа не запущена или таймаут.

> [!NOTE]
> Чтобы двойной клик не открывал чёрное окно консоли, `DS5SenseLink.exe` собран как GUI-приложение Windows. При интерактивном вызове CLI из PowerShell добавляй `| Out-String`, чтобы сразу увидеть вывод в терминале.

```powershell
# Демо-режим без геймпада / тихий запуск в трее (добавь --hotkeys для опциональных RegisterHotKey):
.\DS5SenseLink.exe --mock
.\DS5SenseLink.exe serve --tray --minimized

# Однострочники для Stream Deck / Playnite (--soft-fail вернёт код 0, даже если студия закрыта):
.\DS5SenseLink.exe ctl --json --soft-fail status | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail easy preset fps | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail profile select fps_shooter | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail trigger apply --preset heavy_rifle --side right | Out-String
.\DS5SenseLink.exe ctl --json --soft-fail toggle-pause | Out-String

# Тест каналов USB/BT 0x32, отключение BT (без разрыва пары), хоткеи и план зависимостей мода:
.\DS5SenseLink.exe ctl channel-test all | Out-String
.\DS5SenseLink.exe ctl bt-disconnect | Out-String
.\DS5SenseLink.exe ctl hotkeys status | Out-String
.\DS5SenseLink.exe ctl mod plan oldkrab_rdr2_dualsense | Out-String

# Опциональный OBS-оверлей на 127.0.0.1 (порт 3240 всегда заблокирован):
.\DS5SenseLink.exe ctl overlay on --port 8765 | Out-String
.\DS5SenseLink.exe ctl overlay-url --layout strip --theme glass --lang ru | Out-String

# Диагностика ПК (Zero-PII), автозапуск Windows и офлайн-лицензии:
.\DS5SenseLink.exe doctor --markdown | Out-String    # также --json и --bundle
.\DS5SenseLink.exe autostart on                      # также off и status
.\DS5SenseLink.exe --licenses | Out-String
```

**Сборка нативного Rust v1.0.0 из исходников** *(подробнее в [ports/rust/README.md](ports/rust/README.md))* — требуется Rust toolchain (edition 2024) и Windows 10/11:

```powershell
git clone -b rust-v1 https://github.com/pavelcanton/DS5SenseLink.git
cd DS5SenseLink\ports\rust
powershell -ExecutionPolicy Bypass -File .\build_release.ps1
.\target\release\DS5SenseLink.exe --mock
```

*Финальный legacy-релиз на Python (`v0.8.4`) сохранён на ветке `main`, а эталонный снимок паритета (`v0.8.3`) остаётся в `src/`/`tests/` на этой ветке до финального перехода.*

</details>

---

## Документация и ссылки

- **[ports/rust/README.md](ports/rust/README.md)** — руководство по нативной Rust-студии v1.0.0, полный список CLI-команд и сборка
- **[docs/TECHNICAL_AND_TESTING.md](docs/TECHNICAL_AND_TESTING.md)** — архитектура тестирования (`305/305` Rust-тестов, CI, SAST, гарантии безопасности)
- **[docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md)** — сравнение ревизий DualSense (`BDM-010..060`, Edge) и выбор USB / Bluetooth / `DS5Dongle`
- **[docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md)** — подробная настройка на Windows 11
- **[docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md)** — байтовая спецификация HID-протокола USB / BT / `DS5Dongle`
- **[docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md)** — 11-крейтовая архитектура и планы развития
- **[docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md)** — обзор экосистемы DualSense на ПК
- **[CHANGELOG.md](CHANGELOG.md)** — полная история релизов (`v0.2.0-beta` → `v1.0.0`)
- **[SECURITY.md](SECURITY.md)** и **[ports/rust/SECURITY.md](ports/rust/SECURITY.md)** — политика безопасности, Zero-Flash / античит-гарантии и модель угроз
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — руководство для контрибьюторов *(на английском)*

---

## Лицензия

Проект распространяется под свободной лицензией **[MIT](LICENSE)**.
