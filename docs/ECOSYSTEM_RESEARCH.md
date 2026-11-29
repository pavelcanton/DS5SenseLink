# Исследование экосистемы DualSense на ПК (Ноябрь 2026)

Полный верифицированный обзор существующих open-source и коммерческих решений для подключения Sony DualSense / DualSense Edge к Windows 10 / 11 (включая актуальную **Windows 11 26H2, Build 26300**) с адаптивными триггерами, аудио-хаптикой, встроенным динамиком, микрофоном и модами — с учётом ключевых системных нюансов Windows (различий WASAPI loopback между **Windows 10 < Build 20348** и **Windows 11 20348+ / 26H2 Build 26300**, изоляции USB/IP-порта `3240` при наличии служб вроде `RuDesktop` `usbipd.exe` и совместимости драйвера `usbip2_ude`).

---

## 1. Главная проблема DualSense на ПК

Нативные ПК-игры с поддержкой DualSense (Spider-Man, Returnal, Cyberpunk 2077, Ratchet & Clank, Horizon Forbidden West, Death Stranding и др.) используют официальный Sony PC SDK, который для **полноценной аудио-хаптики (4-канальный 48 кГц UAC-аудиоинтерфейс)** и часто для **адаптивных триггеров** требует, чтобы контроллер определялся системой как **USB-устройство** (`VID 0x054C`, `PID 0x0CE6` / `0x0DF2`).

По Bluetooth контроллер передаёт HID-отчёт `0x31`, а звук/хаптика идут по проприетарным BT TLV-субпакетам, а не через стандартный Windows USB Audio — поэтому большинство игр по обычному Bluetooth «теряют» хаптику и триггеры.

Существует **три подхода** к решению:
1. **Программный мост BT → Virtual USB DualSense** (через `usbip-win2` / VHCI): игра думает, что DualSense подключён по USB-кабелю, а мост прозрачно транслирует HID, триггеры, хаптику и микрофон по Bluetooth.
2. **Универсальные мапперы / моды / Audio-to-Haptics**: работают поверх USB или BT, добавляют профили, Trigger Lab, DSX UDP-моды, конвертацию игрового звука/вибрации в хаптику VCM и эмуляцию X360/DS4 для старых игр.
3. **Аппаратные донглы** (на базе Raspberry Pi Pico 2 W / ESP32 / BL618): эмулируют настоящий USB DualSense в железе, не требуют драйверов на ПК и полностью безопасны для античитов.

---

## 2. Программные мосты BT → Virtual USB DualSense

| Проект | Звёзды | Стек | Лицензия | Актуальный релиз | Порт USB/IP | Ключевые плюсы и особенности |
| --- | --- | --- | --- | --- | --- | --- |
| [Jac0b-Shi/OpenDS](https://github.com/Jac0b-Shi/OpenDS) | 110★ | Rust + VIIPER | GPL-3.0 | [`v0.4.3`](https://github.com/Jac0b-Shi/OpenDS/releases/tag/v0.4.3) | `3241` | Безопасный порт (не конфликтует с 3240), BT-микрофон, jitter-буфер, визуализация волн хаптики |
| [DualSenseClient/DualSenseClient](https://github.com/DualSenseClient/DualSenseClient) | 80★ | C# .NET 10 + Avalonia | GPL-3.0 | [`v1.0.0-22.bcdae12`](https://github.com/DualSenseClient/DualSenseClient/releases/tag/v1.0.0-22.bcdae12) | `3241` | Чистый C# USB/IP + прямой VHCI IOCTL, BT-микрофон, встроенный UI для аппаратного DS5Dongle (включая форк `DualSenseClient/DS5Dongle`) |
| [florinp93/ZerkSense5](https://github.com/florinp93/ZerkSense5) | 59★ | C# .NET 8 + WPF | **MIT** | [`v0.10.0-alpha.1`](https://github.com/florinp93/ZerkSense5/releases/tag/v0.10.0-alpha.1) *(2026-11-29)* | `3240` ⚠️ | **По умолчанию по-прежнему задаёт `UsbipPort = 3240` (возможен конфликт с существующими USB/IP-службами вроде RuDesktop — переназначьте на `3241+`)!** Низкая задержка моста (~37 µs), Virtual DualSense + Virtual X360 + режим DS4 через `usbip-win2` без ViGEmBus, ремаппинг кнопок и зоны тачпада, авто-сканер PCGamingWiki, Trigger Lab, DSX v2 UDP `6969`, гиро-прицел |
| [hurryman2212/vds](https://github.com/hurryman2212/vds) | 202★ | C++ | **MIT** | [`0.4.0-rc1`](https://github.com/hurryman2212/vds/releases/tag/0.4.0-rc1) | настраив. | Лёгкий CLI-демон, минимальный оверхед, удобен как референс C++ USB/IP + BT TLV |
| [elvisgraho/DualPulse](https://github.com/elvisgraho/DualPulse) | 3★ | C# .NET 10 + Avalonia | **MIT** | [`v0.4.4`](https://github.com/elvisgraho/DualPulse/releases/tag/v0.4.4) | настраив. | Чистый C# USB/IP, эталонный click-proof Mic DSP (100 Гц 2-й порядок Баттерворт HPF + 5 мс hop RMS gate, 20 мс open, 30 мс look-ahead, -30 дБ пол, +12 дБ soft-clip boost), DSX-моды; BT-микрофон пока не реализован |
| [ligun0510/PadWave](https://github.com/ligun0510/PadWave) + [padwave-sdk](https://github.com/ligun0510/padwave-sdk) | 1★ | C++ (SDK) | **MIT** (SDK) | [`v0.9.0`](https://github.com/ligun0510/PadWave/releases/tag/v0.9.0) | — | Открытый протокол и C++ SDK модов через именованный канал (альтернатива закрытому `DSX.Mod.v1`; само приложение PadWave распространяется бинарно/Steam) |

> **Важно про изоляцию USB/IP (TCP-порт `3240`):** если в Windows уже запущен системный USB/IP-сервис (например, `RuDesktop` `usbipd.exe` на TCP-порту `3240`), любое решение на базе USB/IP **должно** использовать порт `3241+` (или прямой VHCI IOCTL), а существующую службу и драйвер `usbip2_ude` нельзя останавливать или перезаписывать без отдельного решения пользователя.

---

## 3. Универсальные мапперы, аудио-хаптика, SDK и драйверы

| Проект | Звёзды | Стек | Лицензия | Релиз | Назначение и ключевые фичи |
| --- | --- | --- | --- | --- | --- |
| [hifihedgehog/HIDMaestro](https://github.com/hifihedgehog/HIDMaestro) | 148★ | C# .NET 10 NativeAOT | **MIT** | [`v2.4.1`](https://github.com/hifihedgehog/HIDMaestro/releases/tag/v2.4.1) *(2026-11-28)* | Полноценный 4-интерфейсный составной виртуальный USB DualSense / Edge + 4-кан. 48 кГц UAC-аудио + 2-кан. микрофон через встроенный USB/IP (избегает порта 3240). Лучшая MIT-база для Фазы 2. |
| [hifihedgehog/PadForge](https://github.com/hifihedgehog/PadForge) | 375★ | C# | CC BY-NC-SA 4.0 | [`v6.0.1`](https://github.com/hifihedgehog/PadForge/releases/tag/v6.0.1) | Мощный маппер/профайлер контроллеров (некоммерческая лицензия) |
| [Valkirie/HandheldCompanion](https://github.com/Valkirie/HandheldCompanion) | 1758★ | C# | CC BY-NC-SA 4.0 | [`1.4.0.2`](https://github.com/Valkirie/HandheldCompanion/releases/tag/1.4.0.2) | Зрелая экосистема виртуальных контроллеров, гироскопа и профилей игр |
| [WujekFoliarz/DualSenseY-v2](https://github.com/WujekFoliarz/DualSenseY-v2) + `duaLib` | 465★ | C++17 ImGui + miniaudio | **MIT** | [rel `59`](https://github.com/WujekFoliarz/DualSenseY-v2/releases/tag/59) | Быстрый нативный UI, Audio-to-Haptics, библиотека `duaLib` для работы с DualSense |
| [Paliverse/DSX](https://github.com/Paliverse/DSX) | Steam | C# (закрытый) | Коммерч. | v3 + DLC | Коммерческое приложение в Steam (подробный разбор ниже в §5) |
| [ZhuTTTT/HapticImporveManager](https://github.com/ZhuTTTT/HapticImporveManager) | 3★ | Python + Rust (DLL) | **MIT** *(DLL: Apache-2.0)* | [`v0.4.7`](https://github.com/ZhuTTTT/HapticImporveManager/releases/tag/v0.4.7) | Документирует и снижает задержку shared-mode WASAPI USB-хаптики (20–85 мс → ~10 мс через Python PySide6 UI + встроенную Rust-библиотеку [`Litttlefish/wasapi_relink`](https://github.com/Litttlefish/wasapi_relink)) |
| [ds4windowsapp/DS4Windows](https://github.com/ds4windowsapp/DS4Windows) | 254★ | C# | GPL-3.0 | [releases](https://github.com/ds4windowsapp/DS4Windows/releases) | Классический маппер DS4/DualSense → X360/DS4 поверх ViGEmBus (поддерживаемый форк Ryochan7) |
| [r57zone/DSAdvance](https://github.com/r57zone/DSAdvance) | 201★ | C++ | Public Domain | [`2.4`](https://github.com/r57zone/DSAdvance/releases/tag/2.4) | Компактный инструмент для адаптивных триггеров, подсветки и эмуляции X360 |
| [JibbSmart/JoyShockMapper](https://github.com/JibbSmart/JoyShockMapper) | 876★ | C++ | **MIT** | [`v3`](https://github.com/JibbSmart/JoyShockMapper/releases/tag/v3) | Золотой стандарт гиро-прицеливания (flick stick, калибровка в реальных градусах) |
| [Nielk1/TriggerEffectGenerator.cs](https://gist.github.com/Nielk1/6d54cc2c00d2201ccb8c2720ad7538db) | — | C# | **MIT** | референс | Канонический байтовый генератор всех официальных (`0x05/0x21/0x25/0x26`) и расширенных (`0x22/0x23/0x27`) опкодов триггеров |
| [egormanga/SAxense](https://github.com/egormanga/SAxense) | 202★ | C | MPL-2.0 | референс | Первый открытый POC для Bluetooth-хаптики DualSense (отчёт `0x32`, 3 кГц int8) |
| [awalol/dualsense-bt-haptics](https://github.com/awalol/dualsense-bt-haptics) | 20★ | C# | **MIT** | [`1.0.0_Debug`](https://github.com/awalol/dualsense-bt-haptics/releases/tag/1.0.0_Debug) | Windows-утилита (поверх наработок `SAxense`) для пересылки аудио-хаптики DualSense по Bluetooth, референс BT TLV-субпакетов (`0x12`) |
| [daidr/dualsense-tester](https://github.com/daidr/dualsense-tester) | 605★ | Vue / WebHID / TS | **MIT** | активный | Эталонный веб-тестер стиков, триггеров, гироскопа и LED |
| [vadimgrn/usbip-win2](https://github.com/vadimgrn/usbip-win2) | 1764★ | C++ (WDM/UDE) | BSD-2-Clause | [`v.0.9.8.1`](https://github.com/vadimgrn/usbip-win2/releases/tag/v.0.9.8.1) | WHQL-подписанный драйвер виртуального USB-контроллера для Windows |
| [nefarius/HidHide](https://github.com/nefarius/HidHide) | 1603★ | C++ | **MIT** | [`v1.5.230.0`](https://github.com/nefarius/HidHide/releases/tag/v1.5.230.0) | Скрытие физического HID-устройства от игр во избежание двойного ввода |
| [nefarius/ViGEmBus](https://github.com/nefarius/ViGEmBus) | 4220★ | C++ (KMDF) | BSD-3-Clause | [`v1.22.0`](https://github.com/nefarius/ViGEmBus/releases/tag/v1.22.0) | Виртуальная шина Xbox 360 / DualShock 4 (EOL, но стабильно работает) |

---

## 4. Аппаратные донглы (Zero Drivers, Zero Anti-Cheat Risk)

Если цель — **беспроводной DualSense, который видится Windows как нативный USB-геймпад в любых играх, включая игры с жёсткими kernel-античитами** (Vanguard, EAC, BattlEye, FACEIT), лучший путь в 2026 году — микроконтроллерный мост:

| Проект | Звёзды | Железо | Лицензия | Релиз | Цена | Особенности |
| --- | --- | --- | --- | --- | --- | --- |
| [awalol/DS5Dongle](https://github.com/awalol/DS5Dongle) | **3147★** | Raspberry Pi Pico 2 W (RP2350) | **MIT** | [`v0.8.0`](https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0) | ~$7 | Ноль драйверов на ПК, ноль риска для античита, полноценный USB Audio + триггеры + хаптика по BT; поддерживается напрямую в `DualSenseClient` (также развивается companion-форк [`DualSenseClient/DS5Dongle`](https://github.com/DualSenseClient/DS5Dongle)) |
| [SundayMoments/DS5_Bridge](https://github.com/SundayMoments/DS5_Bridge) | 443★ | Raspberry Pi Pico 2 W (RP2350) | AGPL-3.0 | [`v2.0.1`](https://github.com/SundayMoments/DS5_Bridge/releases/tag/v2.0.1) | ~$7 | Альтернативная аппаратная прошивка моста BT → USB для Pico 2 W с Windows companion app |
| [sqlCRT/ds5dongle-bl618-opensource](https://github.com/sqlCRT/ds5dongle-bl618-opensource) | 260★ | Bouffalo BL616 / BL618 | GPL-3.0 | [`v3.24`](https://github.com/sqlCRT/ds5dongle-bl618-opensource/releases/tag/v3.24) | ~$5 | Открытая прошивка для дешёвых плат на BL616/BL618 с USB High-Speed |

---

## 5. Сравнение: DSX в Steam vs Open-Source vs DualSense Bridge

Частый вопрос при настройке DualSense на Windows: стоит ли покупать коммерческий **DSX в Steam (+ DLC Virtual DualSense)**, использовать готовые open-source мосты или запускать **DualSense Bridge**.

| Критерий | DSX (Steam v3 + DLC Virtual DualSense) | Готовые Open-Source (`DualSenseClient`, `OpenDS`, `HIDMaestro`, `ZerkSense5`) | DualSense Bridge (`dualsense_bridge`, MIT) |
| --- | --- | --- | --- |
| **Цена** | Платная база + платное DLC за Virtual DualSense | Бесплатно | Бесплатно, полный контроль исходников |
| **Эмуляция Virtual DualSense (USB по BT)** | Да (через DLC) | Да (`OpenDS`, `DualSenseClient`, `HIDMaestro`, `ZerkSense5`) | Фаза 1: нативный USB/BT HID + аудио-хаптика + моды; Фаза 2: виртуальный USB через `HIDMaestro.Core` / `usbip-win2` на порту `3241+` |
| **Экосистема модов** | Legacy UDP `6969` (открытый) + закрытый `\\.\pipe\DSX.Mod.v1` | Частичная поддержка UDP `6969` (`ZerkSense5`, `DualPulse`) | Полный **DSX v2 + v3.1+ Legacy UDP `6969`** (Types `0..11`, включая Rumble + Base64 Audio + Status), с фаерволом опкодов триггеров |
| **Закрытые ограничения DSX** | Именованный канал `\\.\pipe\DSX.Mod.v1` жёстко проверяет Authenticode-отпечаток сертификата DSX (`0691743431BBA4BA653CFC51DB5AD257134B7FE3`) — моды под v3-pipe залочены на Steam-бинарник | Открытый код (`PadWave` делает открытый pipe SDK) | Полностью открытый MIT-код, локальный REST/WebSocket API + UDP `6969` |
| **Click-proof Mic DSP** | Базовые настройки микрофона | Лучшая реализация в `DualPulse` | Встроен прямо в `audio/dsp.py` (100 Гц HPF + look-ahead RMS gate + -30 дБ floor + +12 дБ soft-clip) |
| **Защита от прошивочных багов** | Закрытая логика | Зависит от проекта | Явный **Trigger Opcode Firewall** (блокирует `0xFC–0xFE` и устаревшие опкоды), авто-guard совместимости `valid_flag0/2`, детектор Windows 10 (< Build 20348) loopback и USB-after-BT |
| **Изоляция драйверов и порта 3240 (напр. RuDesktop)** | Может конфликтовать с драйверами/портами | `ZerkSense5` занимает 3240 по умолчанию; `OpenDS`/`DualSenseClient`/`HIDMaestro` безопасны | Встроенный `doctor` пассивно проверяет порт `3240`, `usbip2_ude`, сборку ОС и никогда не трогает существующие USB/IP-службы |

**Честный вывод:**
- Если хочется «купил, нажал Play и забыл» **и** нужны эксклюзивные моды на базе `DSX.Mod.v1` — **DSX в Steam (+ Virtual DualSense DLC)** вполне рабочий коммерческий вариант (хотя на Windows 10 < Build 20348 всё равно не будет per-process loopback, а для беспроблемного BT без драйверов лучше купить **Pico 2 W за ~$7 и прошить `DS5Dongle`**).
- Если хочется **бесплатно, прозрачно, без vendor lock-in и с лучшими фичами из всех проектов** (Trigger Lab + запись/воспроизведение кривых, DSX UDP `6969` сервер с фаерволом опкодов, Audio-to-Haptics + Rumble-to-VCM, click-proof Mic DSP, автопрофили по процессам, диагностика окружения и чистая модульная база для Фазы 2 на `.NET 10` / `HIDMaestro.Core`) — **DualSense Bridge (MIT) + связка с `DS5Dongle` или `HIDMaestro`/`OpenDS`** даёт максимальную гибкость и контроль.

---

## 6. Быстрые сценарии подключения (Windows 10 / 11)

### Сценарий A — Проводной USB (работает прямо сейчас, 0 драйверов)
1. Подключите DualSense по USB-C кабелю (**если ранее контроллер использовался по Bluetooth — полностью выключите его зажатием PS на 10 секунд перед подключением USB**, иначе прошивка DualSense оставит USB-аудио и хаптику без звука!).
2. В Windows в настройках звука убедитесь, что устройство **Wireless Controller (4-канальный 48 кГц)** включено (не обязательно делать его устройством по умолчанию, если игра использует Sony SDK).
3. Запустите диагностику и веб-панель:
   ```powershell
   py run.py doctor
   py run.py serve
   ```
   Если геймпад ещё не подключён — добавьте `--mock` для полноценной работы в режиме симуляции:
   ```powershell
   py run.py serve --mock
   ```
   *(Альтернативно, если хотите запускать модуль напрямую через `-m` без editable-установки `py -m pip install -e .`, укажите `$env:PYTHONPATH = "src"; py -m dualsense_bridge doctor` или `serve`.)*

### Сценарий B — Беспроводной BT → Virtual USB (с Bluetooth-адаптером)
1. **Проверьте порт `3240`:** если на ПК запущена служба `RuDesktop` (`usbipd.exe` на порту `3240`) или другой USB/IP-сервер — не останавливайте его и не перезаписывайте драйвер без проверки совместимости и точки восстановления!
2. При желании использовать программный виртуальный USB-мост установите или обновите драйвер [`usbip-win2 v.0.9.8.1`](https://github.com/vadimgrn/usbip-win2/releases/tag/v.0.9.8.1) (сделав точку восстановления Windows) и выбирайте строго порты **`3241+`**:
   - готовые клиенты: [**OpenDS `v0.4.3`**](https://github.com/Jac0b-Shi/OpenDS/releases/tag/v0.4.3) (порт `3241`), [**DualSenseClient `v1.0.0-22.bcdae12`**](https://github.com/DualSenseClient/DualSenseClient/releases/tag/v1.0.0-22.bcdae12) (порт `3241`), [**HIDMaestro `v2.4.1`**](https://github.com/hifihedgehog/HIDMaestro/releases/tag/v2.4.1) (избегает `3240`).
   - для [**ZerkSense5 `v0.10.0-alpha.1`**](https://github.com/florinp93/ZerkSense5/releases/tag/v0.10.0-alpha.1) обязательно переназначить `UsbipPort` с `3240` на `3241+`!
3. Для игр без нативного DualSense — либо используйте **HIDMaestro** / **ZerkSense5**, либо установите [`ViGEmBus v1.22.0`](https://github.com/nefarius/ViGEmBus/releases/tag/v1.22.0) + [`HidHide v1.5.230.0`](https://github.com/nefarius/HidHide/releases/tag/v1.5.230.0).

### Сценарий C — Идеальный беспроводной вариант без драйверов
- Купите плату **Raspberry Pi Pico 2 W (~$7)**, прошейте [**`awalol/DS5Dongle v0.8.0`**](https://github.com/awalol/DS5Dongle/releases/tag/v0.8.0), спарьте DualSense с донглом — Windows увидит нативный USB DualSense с полной аудио-хаптикой, триггерами и нулевым риском для античитов.
