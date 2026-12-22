<div align="center">

<img src="src/dualsense_bridge/web/static/favicon.svg" width="72" height="72" alt="DS5SenseLink Logo" />

# DS5SenseLink

**🇷🇺 Русский** · [🇬🇧 English](README.en.md)

*Адаптивные курки, HD-вибрация по звуку, автопрофили игр, телеметрия гонок, гироскоп и Mod Hub для **Sony DualSense** и **DualSense Edge** на **Windows 10 / 11***

[![CI](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml/badge.svg)](https://github.com/pavelcanton/DS5SenseLink/actions/workflows/ci.yml)
[![Release v0.8.4](https://img.shields.io/badge/Release-v0.8.4-0070f3.svg)](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.4)
[![Downloads](https://img.shields.io/github/downloads/pavelcanton/DS5SenseLink/total?color=10b981&label=Downloads)](https://github.com/pavelcanton/DS5SenseLink/releases)
[![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D6.svg)](https://github.com/pavelcanton/DS5SenseLink/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[![Скачать DS5SenseLink.exe](https://img.shields.io/badge/%E2%AC%87%EF%B8%8F%20%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C%20DS5SenseLink.exe-v0.8.4%20(Windows)-0070f3?style=for-the-badge)](https://github.com/pavelcanton/DS5SenseLink/releases/latest)

</div>

<br />

Подключаешь геймпад по **USB-C**, адаптеру **DS5Dongle** или **Bluetooth** — и сразу получаешь живые курки, HD-вибрацию по звуку игры, автоматическую подстройку под игры, телеметрию гонок и установку модов в 1 клик. Работает **без установки драйверов ядра**, ничего не прошивает в память геймпада и **безопасна для античитов**.

| ⚡ Простой режим — Тёмная тема | ☀️ Простой режим — Светлая тема |
| :---: | :---: |
| [![DS5SenseLink — Простой режим (Тёмная тема)](docs/screenshots/easy_mode_dark.png)](docs/screenshots/easy_mode_dark.png) | [![DS5SenseLink — Простой режим (Светлая тема)](docs/screenshots/easy_mode_light.png)](docs/screenshots/easy_mode_light.png) |

---

## Быстрый старт (за 30 секунд)

1. **Скачай [`DS5SenseLink.exe`](https://github.com/pavelcanton/DS5SenseLink/releases/latest)** со страницы [Releases](https://github.com/pavelcanton/DS5SenseLink/releases/tag/v0.8.4) *(Python и драйверы не нужны)*.
2. **Запусти двойным кликом** — программа тихо появится в системном трее Windows (без чёрного окна консоли) и откроется как **отдельное десктопное окно приложения** (через Edge/Chrome `--app=`, с переключением в обычный браузер в трее или настройках).
3. **Подключи DualSense** и выбери режим (**Авто**, **Шутер**, **Гонки**, **Сюжет** или **Эко**) — дальше всё работает автоматически.

> [!TIP]
> **Обновляешься со старого `DualSense Bridge`?** Все прежние профили, настройки и установленные моды из `%LOCALAPPDATA%\DualSenseBridge` подхватятся автоматически.

---

## Что умеет DS5SenseLink

- **Простой режим, Pro-студия, отдельное окно и хоткеи (`🌐 RU / EN`)**  
  По умолчанию открывается спокойный **Простой режим** в отдельном окне приложения (без лишних вкладок браузера; всегда можно переключить на обычный браузер через трей или вкладку «Контроллер и связь»). Доступны 5 готовых пресетов ощущений, 2 ползунка силы, живая схема геймпада, **Feel Playground**, **Pro-режим** (9 вкладок + прозрачный OBS-оверлей с опциональным мини-силуэтом DualSense `?show=...,pad`), мгновенный выбор языка **Русский ↔ English**, горячие клавиши в интерфейсе (`Shift+Esc` — мгновенный стоп, `Alt+1..9` — вкладки) и опциональные настраиваемые глобальные хоткеи Win32 `RegisterHotKey` *(выключены по умолчанию, 0 хуков клавиатуры)*.

- **Умная автоподстройка под твои игры**  
  Автоматически находит установленные игры из **9 лаунчеров** (Steam, Epic Games, Xbox / Game Pass, GOG, EA App, Ubisoft Connect, Rockstar, Battle.net, Heroic) и твоих локальных папок. В каталоге **87 игр**: если у игры есть собственная поддержка DualSense по USB, программа сама вежливо уступает ей геймпад, чтобы не было конфликтов.

- **HD-вибрация из звука игры**  
  Превращает выстрелы, мотор и окружение в живую тактильную отдачу по **USB-C / DS5Dongle** и **Bluetooth**. На **Windows 11** умеет захватывать звук только самой игры — голоса из Discord и музыка в браузере не будут трясти геймпад.

- **Гоночные симуляторы и эмуляторы**  
  Сам подключается к телеметрии популярных симуляторов (*Forza Horizon/Motorsport, F1, Assetto Corsa, BeamNG.drive, DiRT Rally 2.0, EA SPORTS WRC, Euro/American Truck Simulator*) и автоматически поднимает гироскоп для эмуляторов (*Cemu, Dolphin, Ryujinx, yuzu, RPCS3* и др.).

- **Mod Hub — проверенные DualSense-моды с откатом в 1 клик**  
  Каталог из **25 проверенных модов** (курки, вибрация, иконки PlayStation) с автоматической проверкой контрольных сумм SHA-256, контролем после обновлений игры и мгновенным откатом — удобно отключать перед входом в онлайн.

- **Диагностика ПК и тест геймпада (только чтение)**  
  Встроенный **System Doctor** находит типичные проблемы (конфликт Steam Input, перехват звука Windows, сбитая громкость хаптики, статус `DS5Dongle`), а **Controller Health Lab** измеряет частоту опроса, дрейф и точность стиков **без единой записи в память геймпада**.

- **Честная безопасность и приватность**  
  Ноль драйверов ядра, ноль записи в память контроллера, ноль перехвата процессов античитов, блокировка опасных заводских команд для моторчиков курков. Веб-интерфейс и мост работают локально на `127.0.0.1` с **нулевой фоновой телеметрией**; исходящие HTTPS-запросы выполняются только по явному действию пользователя к строгому списку доверенных хостов (`raw.githubusercontent.com` для синхронизации каталогов, GitHub Releases и опционально `api.nexusmods.com` с ключом пользователя для Mod Hub, а также внешние браузерные ссылки вроде веб-конфигуратора `DS5Dongle` `https://ds5-0.8.awalol.eu.org`). В OBS-оверлее `/overlay` имя `.exe` неизвестного окна скрыто по умолчанию и отображается только при явном параметре `?show_exe=1` *(не включай на стриме, если не хочешь показывать названия неигровых приложений)*. Подробности — в [SECURITY.md](SECURITY.md).

---

## Поддерживаемое оборудование

| Устройство / Подключение | Что работает |
| --- | --- |
| **Sony DualSense** (`BDM-010` – `BDM-060`, включая новый `CFI-ZCT2W`) | Адаптивные курки, HD-вибрация, Lightbar, гироскоп/акселерометр, 3.5 мм наушники, микрофон |
| **DualSense Edge** (`CFI-ZCP1`) | Всё вышеперечисленное + чтение задних лепестков и кнопок `Fn` *(по стандартному HID `0x01`/`0x31`; аппаратные слоты профилей и механические упоры курков стандартным HID не отдаются)* |
| **Кабель USB-C** | Максимальное качество: 4-канальная HD-вибрация, родная поддержка игр, 3.5 мм гарнитура |
| **Адаптер `DS5Dongle`** *(Raspberry Pi Pico 2 W, v0.8.0)* | Беспроводной режим как по USB-C + чтение статуса/версии донгла *(проверено на реальном `BDM-060M` + `DS5Dongle v0.8.0`)* |
| **Обычный Bluetooth** | Адаптивные курки, автопрофили, гироскоп и беспроводная аудио-вибрация |

---

## Ещё скриншоты (Pro-режим и OBS-оверлей)

<details>
<summary><strong>Показать все вкладки Pro-студии и прозрачный оверлей для стримов</strong></summary>

<br />

| Pro: Контроллер и связь | Pro: Редактор курков (Trigger Lab) |
| :---: | :---: |
| [![Pro Overview](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Trigger Lab](docs/screenshots/trigger_lab.png)](docs/screenshots/trigger_lab.png) |

| Pro: Живая аудио-хаптика | Pro: Питание, Edge и Multi-Pad |
| :---: | :---: |
| [![Live Audio-to-Haptics](docs/screenshots/audio_haptics.png)](docs/screenshots/audio_haptics.png) | [![Power Deck & Multi-Pad](docs/screenshots/power_deck_multipad.png)](docs/screenshots/power_deck_multipad.png) |

| Pro: Audio Lab и осциллографы | Телеметрия гонок и гироскоп DSU |
| :---: | :---: |
| [![Pro Audio Lab](docs/screenshots/pro_audio_lab.png)](docs/screenshots/pro_audio_lab.png) | [![Racing Telemetry & DSU](docs/screenshots/telemetry.png)](docs/screenshots/telemetry.png) |

| Тест геймпада (Health Lab) | Прозрачный оверлей для OBS (`/overlay`) |
| :---: | :---: |
| [![Controller Health Lab](docs/screenshots/health_lab.png)](docs/screenshots/health_lab.png) | [![OBS Streamer HUD Overlay](docs/screenshots/overlay.png)](docs/screenshots/overlay.png) |

| DSX UDP 6969 и инспектор | Игры и профили (87 игр) |
| :---: | :---: |
| [![DSX UDP 6969 & Wiretap](docs/screenshots/dsx_udp.png)](docs/screenshots/dsx_udp.png) | [![Игры и Профили](docs/screenshots/games.png)](docs/screenshots/games.png) |

| Mod Hub (25 модов) | Гайд по железу и выбору адаптера |
| :---: | :---: |
| [![Mod Hub](docs/screenshots/mod_hub.png)](docs/screenshots/mod_hub.png) | [![Гайд покупки DualSense](docs/screenshots/buyers_guide.png)](docs/screenshots/buyers_guide.png) |

</details>

---

## Частые вопросы

- **Подключил по кабелю после Bluetooth — пропала HD-вибрация по USB.**  
  Это известная особенность прошивки Sony DualSense. Зажми кнопку **PS на 10 секунд** до полного выключения геймпада и снова вставь USB-C — 4-канальный звук сразу вернётся.
- **В игре из Steam странно работают курки или двоятся нажатия.**  
  Открой свойства игры в Steam → **Контроллер** → выбери **«Отключить систему ввода Steam»** (Steam Input). Также закрывай `DS4Windows` / `DualSenseX` на время работы DS5SenseLink.
- **Где откалибровать дрейф стиков или обновить прошивку геймпада?**  
  DS5SenseLink принципиально не пишет во внутреннюю память контроллера. Для калибровки стиков используй [dualshock-tools.github.io](https://dualshock-tools.github.io/), для официальной прошивки — [Sony PlayStation Accessories](https://controller.dl.playstation.net/controller/lang/en/2100004.html).
- **Можно ли управлять режимами из Playnite, Stream Deck или скриптов?**  
  Да, через встроенный консольный пульт (разверни блок ниже).

<details>
<summary><strong>Запуск из терминала, Stream Deck / Playnite и запуск из исходников (Python)</strong></summary>

<br />

Управление запущенным `DS5SenseLink.exe` из скриптов или Playnite:

```powershell
.\DS5SenseLink.exe ctl status
.\DS5SenseLink.exe ctl profile select fps_shooter
.\DS5SenseLink.exe ctl easy preset fps --triggers 85 --haptics 75
.\DS5SenseLink.exe ctl overlay-url --layout strip --theme glass
.\DS5SenseLink.exe doctor --markdown
```

Запуск из исходников на **Python 3.11+**:

```powershell
git clone https://github.com/pavelcanton/DS5SenseLink.git
cd DS5SenseLink
py -m pip install -e .
py run.py serve           # добавь --mock для просмотра без физического геймпада
```

</details>

---

## Подробная документация и для разработчиков

Все технические детали, тесты, метрики покрытия и полный справочник CLI вынесены в отдельные документы:

- **[docs/TECHNICAL_AND_TESTING.md](docs/TECHNICAL_AND_TESTING.md)** — **тесты, метрики качества (`96%+` покрытия, CI, SAST), полный список CLI-команд, сборка `.exe` и гарантии безопасности**
- **[docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md)** — сравнение ревизий DualSense (`BDM-010..060`, Edge) и выбор USB/Bluetooth/`DS5Dongle`
- **[docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md)** — подробная настройка на Windows 11
- **[docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md)** — байтовая спецификация HID-протокола USB/BT
- **[docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md)** — архитектура проекта и планы развития
- **[docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md)** — обзор экосистемы и сравнение с альтернативами
- **[CHANGELOG.md](CHANGELOG.md)** — история изменений всех релизов (`v0.2.0-beta` → `v0.8.4`)
- **[SECURITY.md](SECURITY.md)** — политика безопасности, гарантии Zero-Flash / античитов и приватный репорт уязвимостей
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — руководство для контрибьюторов *(на английском)*

---

## Лицензия

Проект распространяется под свободной лицензией **[MIT](LICENSE)**.
