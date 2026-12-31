# Спецификация протокола DualSense, аудио-хаптики и драйверов Windows

Технический справочник байтового уровня, по которому реализованы крейты Native Rust `v1.0.0` (`ds5-protocol`, `ds5-transport`, `ds5-audio` в `ports/rust/crates/`) и эталонный Python-пакет `v0.8.4` (`dualsense_bridge.protocol`, `dualsense_bridge.audio`).

---

## 1. USB / Bluetooth идентификаторы устройств

| Контроллер / адаптер | Vendor ID (VID) | Product ID (PID) |
| --- | --- | --- |
| Sony DualSense (`CFI-ZCT1W` / `CFI-ZCT2W`) | `0x054C` | `0x0CE6` |
| Sony DualSense Edge (`CFI-ZCP1`) | `0x054C` | `0x0DF2` |
| Raspberry Pi Pico 2 W (`awalol/DS5Dongle`, пассивная детекция) | `0x2E8A` *(HID USB-эмуляция `0x054C:0x0CE6`)* | — |

---

## 2. Входные отчёты (Input Reports) и Read-Only Feature Reports

### 2.1 USB Input Report `0x01` (64 байта)

> **Важно про размеры USB-отчётов:** `64 байта` — это длина **входного** отчёта USB **`0x01`** (`USB_INPUT_REPORT_SIZE = 64`). Выходной отчёт USB **`0x02`** в Windows HID имеет каноническую длину **48 байт** (`1B report_id + 47B common`, см. §3.1).

| Смещение | Размер | Поле | Описание |
| --- | --- | --- | --- |
| `0` | 1 | `report_id` | `0x01` |
| `1..4` | 4 | `lx, ly, rx, ry` | Аналоговые стики `0..255` (центр ≈ `128`) |
| `5..6` | 2 | `l2, r2` | Аналоговые курки `0..255` |
| `7` | 1 | `seq` | Счётчик пакетов `0..255` |
| `8` | 1 | `buttons_0` | Младший ниббл `0..7` = D-Pad (N, NE, E, SE, S, SW, W, NW; `8` = центр); биты `4..7`: Square (`0x10`), Cross (`0x20`), Circle (`0x40`), Triangle (`0x80`) |
| `9` | 1 | `buttons_1` | `0x01` L1, `0x02` R1, `0x04` L2 digital, `0x08` R2 digital, `0x10` Create, `0x20` Options, `0x40` L3, `0x80` R3 |
| `10` | 1 | `buttons_2` | `0x01` PS, `0x02` Touchpad Click, `0x04` Mute; DualSense Edge (`0x0DF2`): `0x10` FnL, `0x20` FnR, `0x40` BLP, `0x80` BRP *(авторитетные поля Edge; 3-позиционные задние ограничители курков Edge — чисто механические и не передаются в стандартных входных отчётах `0x01`/`0x31`)* |
| `16..21` | 6 | `gyro_x, y, z` | 3 × `int16` LE (угловая скорость; уже откалибрована по нулевому смещению в прошивке — см. §2.3) |
| `22..27` | 6 | `accel_x, y, z` | 3 × `int16` LE (акселерометр) |
| `28..31` | 4 | `sensor_ts` | `uint32` LE, тики по 0.33 мкс |
| `32` | 1 | `temperature` | `int8` |
| `33..40` | 8 | `touchpad` | Два касания по 4 байта: `[id_and_unpressed, x_lo, x_hi|y_lo, y_hi]` (12-бит X `0..1919`, 12-бит Y `0..1079`) |
| `42` | 1 | `r2_feedback` | Статус адаптивного триггера R2 (состояние/сила) |
| `43` | 1 | `l2_feedback` | Статус адаптивного триггера L2 |
| `53` | 1 | `battery` | Младший ниббл `0..10` = уровень заряда; старший ниббл: `0x0` разряд, `0x1` зарядка, `0x2` полный, `0xA/0xB/0xF` ошибка |
| `54` | 1 | `plug_status` | `0x01` наушники, `0x02` микрофон, `0x04` mute, `0x08` USB data, `0x10` USB power |

### 2.2 Bluetooth Input Report `0x31` (78 байт)

| Смещение | Размер | Поле | Описание |
| --- | --- | --- | --- |
| `0` | 1 | `report_id` | `0x31` |
| `1` | 1 | `flags` | `buf[1] & 0x0F == 0x02` — пакет BT-микрофона (активен только после vendor audio-init); `0x00`/`0x01` и прочие валидные флаги младшего ниббла трактуются как игровой отчёт (в соответствии с Linux `hid-playstation.c`, без отбрасывания CRC-валидных кадров) |
| `2..64` *(игровой отчёт)* | 63 | `gameplay_payload` | Зеркально повторяет USB `buf[1..63]` |
| `3..73` *(при `0x02`)* | 71 | `mic_opus_frame` | 71 байт mono Opus @ 48 кГц (кадр 10 мс = 480 сэмплов) |
| `74..77` | 4 | `crc32` | IEEE 802.3 CRC-32 LE с префиксом `0xA1` (pre-seed `0x73D37CF3`) по `buf[0..73]` |

### 2.3 Feature Report `0x05` (Калибровка IMU, 41 байт)

- Формула гироскопа соответствует mainline **Linux 6.3+ `drivers/hid/hid-playstation.c`**:
  - `sens_denom = abs(plus - raw_bias) + abs(minus - raw_bias)`, `scale = (speed_plus + speed_minus) / sens_denom`
  - **Смещение в рантайме `gyro_bias = 0.0`**, так как прошивка DualSense уже компенсирует заводской `raw_bias` в потоковых отсчётах гироскопа (`gyro = 0` в покое даёт `0.0 °/с`).
- Акселерометр: `range_2g = plus - minus`, `bias = (plus + minus) / 2.0`, `scale = 2.0 / range_2g`.
- Программная 2-секундная **Desk Stillness Gyro Tare (`QW-FEAT-03`)** в `v1.0.0` вычисляет дополнительную пользовательскую поправку исключительно в RAM / `settings.json` и **никогда** не пишет в NVS/EEPROM контроллера.

### 2.4 Feature Report `0x20` (Ревизии плат `BDM-010..BDM-060R/M/X`, Player LED и прошивка, 64 байта)

Декодируется строго в режиме чтения (`ds5-protocol/src/hardware.rs`, `PROTO-003`): `hw_rev_code = (hardware_info >> 8) & 0xFF`.

| `hw_rev_code` | Ревизия платы | Раскладка Player LED (`PROTO-003`) | Примечание |
| --- | --- | --- | --- |
| `0x03` | `BDM-010` | **Full** (полная 5-LED маска) | Первая ревизия `CFI-ZCT1W` |
| `0x04` | `BDM-020` | **Mirrored** (зеркальная раскладка) | Начиная с `BDM-020` |
| `0x05` | `BDM-030` | **Mirrored** | Усиленные триггеры |
| `0x06` | `BDM-040` | **Mirrored** | — |
| `0x07`, `0x08` | `BDM-050` | **Mirrored** | — |
| `0x09` | `BDM-060R` | **Mirrored** | Новое поколение `CFI-ZCT2W` |
| **`0x11`** *(17)* | **`BDM-060M`** | **Mirrored** | **Проверено вживую** на реальном `CFI-ZCT2W` + `awalol/DS5Dongle v0.8.0` |
| `0x13` | `BDM-060X` | **Mirrored** | Новое поколение `CFI-ZCT2W` |
| `PID 0x0DF2` | `DualSense Edge` | **Full** | Плюс чтение `FnL`/`FnR`/`BLP`/`BRP` из `buttons_2` |

- При `update_version < 0x0224` (для не-Edge) отображается рекомендация обновить прошивку через официальное приложение **Sony PlayStation Accessories** (улучшенный режим вибрации `supports_improved_rumble` активен с `>= 0x0224` и на Edge).

### 2.5 Read-Only Feature Reports `DS5Dongle` (`awalol/DS5Dongle v0.8.0`, `HW-011`)

Опрос `DS5Dongle` выполняется строго в режиме чтения **только после zero-transfer проверки поддерживаемых ID через `HidP_GetValueCaps`** (`ds5-transport`):

- **Разрешённые read-only отчёты (`IOCTL_HID_GET_FEATURE`):**
  - **`0xF7`** — конфигурация адаптера (`config_version`, `mic_select`, `speaker_select`, `trigger_reduce`, `lock_volume`)
  - **`0xF8`** — строка версии прошивки (`v0.8.0`)
  - **`0xF9`** — телеметрия радиоканала и аудио (`RSSI dBm`, активность микрофона/динамика)
- **Жёстко заблокированные flash/config отчёты (`HidD_SetFeature` и `IOCTL_HID_SET_FEATURE` запрещены):**
  - **`0xF0`, `0xF1`, `0xF2`, `0xF3`, `0xF4`, `0xF5`, `0xF6`, `0xFA`, `0xFB`** — никогда не формируются и не отправляются (проверяется тестом `tdd_hw_011` и правилом Semgrep `ds5-rust-no-dongle-or-nvs-flash-writes`).

---

## 3. Выходные отчёты (Output Reports) и BT CRC-32

### 3.1 Общий 47-байтный блок `common[0..46]` и USB `0x02` (48 байт)

В **USB `0x02`** (`USB_OUTPUT_REPORT_ID = 0x02`, `USB_OUTPUT_REPORT_SIZE = 48`) блок расположен по смещению `buf[1..47]`: дескриптор Windows HID использует ровно **48 байт** (`1B report_id + 47B common`), тогда как Linux `hid-playstation.c` описывает структуру с `reserved[15]` (**63 байта** всего). При `Caps.OutputReportByteLength > 48` (например `64` байта) Windows-транспорт (`ds5-transport` в Rust и `Win32HidTransport` в Python) дополняет буфер нулями до длины дескриптора.

В **Bluetooth `0x31` (78 байт)** `buf[0] = 0x31`, `buf[1] = (seq & 0x0F) << 4`, `buf[2] = 0x10` (TLV-тег состояния), `buf[3..49] = common[0..46]`, `buf[50..73] = 0`, `buf[74..77] = CRC-32 LE`.

| `common[i]` | USB `buf[i+1]` | Поле | Биты / значения |
| --- | --- | --- | --- |
| `0` | `1` | `valid_flag0` | `0x01` Compatible Vibration, `0x02` Haptics Select, `0x04` R2 Trigger, `0x08` L2 Trigger, `0x10` Headphone Vol, `0x20` Speaker Vol, `0x40` Mic Vol, `0x80` Audio Control |
| `1` | `2` | `valid_flag1` | `0x01` Mute LED, `0x02` Power Save Mute, `0x04` Lightbar RGB, `0x08` Release LEDs, `0x10` Player LEDs, `0x20` Haptic LPF (`HAPTIC_LPF`), `0x40` Motor Power Reduction, `0x80` Audio Control 2 |
| `2` | `3` | `motor_right` | Слабый / ВЧ мотор (`0..255`) |
| `3` | `4` | `motor_left` | Сильный / НЧ мотор (`0..255`) |
| `4` | `5` | `headphone_vol` | Громкость наушников (`0..127`) |
| `5` | `6` | `speaker_vol` | Громкость встроенного динамика (`0..255`, типовой диапазон Sony `0x3D..0x64`) |
| `6` | `7` | `mic_vol` | Громкость микрофона (`0..64`) |
| `7` | `8` | `audio_control` | Маршрутизация динамик / наушники / микрофон |
| `8` | `9` | `mute_led` | `0x00` Выкл, `0x01` Горит, `0x02` Пульсация |
| `9` | `10` | `power_save` | Биты отключения подсистем (аудио/хаптика/микрофон) |
| `10..20` | `11..21` | `r2_trigger[11]` | Блок эффекта правого триггера (опкод + 10 байт параметров) |
| `21..31` | `22..32` | `l2_trigger[11]` | Блок эффекта левого триггера (опкод + 10 байт параметров) |
| `36` | `37` | `motor_reduction` | Младший ниббл = ослабление rumble (`0..7`), старший = ослабление триггеров (`0..7`) |
| `37` | `38` | `audio_control2` | Усиление динамика / beamforming |
| `38` | `39` | `valid_flag2` | `0x01` LED Brightness Control (`LED_BRIGHTNESS_CONTROL`), `0x02` Lightbar Setup Control, `0x04` Compatible Vibration 2 |
| `41` | `42` | `lightbar_setup` | `0x01` Light On (fade-in анимация), `0x02` Light Out (одноразовое отключение BT-анимации старта per `hid-playstation.c`; не выставлять `0x01` при обычных RGB-обновлениях!) |
| `42` | `43` | `led_brightness` | `0x00` High, `0x01` Medium, `0x02` Low |
| `43` | `44` | `player_leds` | 5-битная маска `0x01..0x1F` + `0x20` мгновенное переключение без плавности |
| `44..46` | `45..47` | `rgb` | `R, G, B` (`0..255`) |

### 3.2 Критическая ловушка совместимости Rumble и Audio Haptics

> **ВАЖНО:** Установка `valid_flag0` бита 1 (`0x02`) **БЕЗ** бита 0 (`0x01`) переводит DualSense в режим, при котором **отключается воспроизведение аудио-хаптики (VCM)**!
>
> **Правильное поведение (обеспечивается автоматически в `ds5-protocol/src/reports.rs` и Python `reports.py`):**
> - Если требуется классический rumble без убийства хаптики: устанавливать `valid_flag0 |= (0x01 | 0x02)` **и** `valid_flag2 |= 0x04` (`COMPATIBLE_VIBRATION2`).
> - Для максимально чистой тактильности на USB/BT: синтезировать rumble как двухполосный аудиосигнал **60 Гц (тяжёлый мотор) + 160 Гц (лёгкий мотор)** напрямую в каналы VCM (`ds5-audio/src/dsp_haptics.rs` / `audio/haptics.py`).

### 3.3 Bluetooth Output Reports (`0x31`/`0x32`/`0x36`/`0x39`), TLV и CRC-32

| Report ID | Размер (байт) | Назначение |
| --- | --- | --- |
| `0x31` | `78` | Стандартный выходной отчёт (состояние `0x10`) + IEEE 802.3 CRC-32 LE |
| `0x32` | `142` | Расширенный пакет (состояние `0x90 0x3F` + хаптика `0x92 0x40`) + IEEE 802.3 CRC-32 LE |
| `0x36` | `398` | Состояние + хаптика + Opus-аудио (`0x13`) + CRC-32 LE |
| `0x39` | `547` | Полный аудио+хаптика+состояние мультиплекс + CRC-32 LE |

**TLV-субпакеты внутри BT-выходного отчёта:**
- В одиночном state-отчёте `0x31` используется неразмерный тег `0x10` (`buf[2] = 0x10`, `buf[3..49] = common[0..46]`).
- В мультипакетных аудио/хаптика отчётах (`0x32` / `0x36` / `0x39`) каждый субпакет кодируется как **sized TLV** с флагом старшего бита `0x80` (`tag | 0x80`) и **1-байтной длиной** сразу после тега:
  - `0x10` → **`0x90 0x3F`** — состояние контроллера (`63` байта = 47B `common` + 16B нулевого выравнивания)
  - `0x11` → **`0x91 0x07`** — синхронизация аудиопотока (`7` байт: `[0xFE, 0x40×5, packet_counter]`)
  - `0x12` → **`0x92 0x40`** — **BT-хаптика**: `64` байта = `32` стерео-сэмпла `int8` @ **3 кГц**
  - `0x13` → **`0x93 0xC8`** — **динамик**: `200` байт CBR Opus (с ресемплингом 16:15 `512 → 480` сэмплов на 10 мс кадр @ 48 кГц)
  - `0x16` → **`0x96 0xC8`** — **гарнитура** (`headset`, `200` байт CBR Opus)
  - *(Примечание Windows HID: `WriteFile` на BT HID требует буфер длиной не менее `Caps.OutputReportByteLength` — обычно `547` байт, с нулевым дополнением после `0x31`/`0x32` CRC; при `len(raw) > Caps.OutputReportByteLength` выполняется fail-fast ошибка. По контракту WDK `IOCTL_HID_WRITE_REPORT`, минидрайверы `hidbth.sys`/`hidusb.sys` могут возвращать в `GetOverlappedResult` фактическую длину переданного отчёта (`78`, `142` или `48`), а не размер дополненного буфера (`547`/`64`), поэтому успешной считается запись в диапазоне `len(raw) <= n_written <= len(tx_bytes)`. Загрузка системных DLL защищена флагом `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x00000800`), а в Native Rust `v1.0.0` дополнительно усилена на уровне PE-линковки `/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`.)*

**IEEE 802.3 CRC-32 префиксы (HIDP Transaction Header):**

| Направление / тип | HIDP-байт | Pre-seed `crc32(bytes([b]))` |
| --- | --- | --- |
| BT Input Report (`0x31` от геймпада) | `0xA1` | `0x73D37CF3` |
| BT Output Report (`0x31/0x32/0x36/0x39` к геймпаду) | `0xA2` | `0xEADA2D49` |
| BT Feature SET (`SET_REPORT` Feature к геймпаду) | `0x53` | `0x2060EFC3` |
| BT Feature GET (`DATA \| FEATURE` ответ от геймпада) | `0xA3` | `0x9DDD1DDF` |

---

## 4. Адаптивные триггеры (`Nielk1`) и фаервол опкодов

Каждый блок триггера состоит из 11 байт (`[opcode, p0..p9]`).

### 4.1 Разрешённые безопасные опкоды

| Опкод | Название | Категория | Описание |
| --- | --- | --- | --- |
| `0x05` | **Off** | Официальный | Полное снятие сопротивления (все параметры `0`) |
| `0x21` | **Feedback** (10-зонный) | Официальный | Сопротивление по 10 зонам хода `0..9` с 3-битной силой `1..8` |
| `0x25` | **Weapon** | Официальный | Чёткий «щелчок» курка между `start` (`2..7`) и `end` (`start+1..8`), сила `1..8` |
| `0x26` | **Vibration** (10-зонный) | Официальный | Вибрация по зонам с частотой `1..255` Гц и амплитудой `1..8` |
| `0x22` | **Bow** | Расширенный (неофиц.) | Натяжение тетивы с отщёлкиванием (`start`, `end`, `strength`, `snap_force`) |
| `0x23` | **Galloping** | Расширенный (неофиц.) | Ритмичный двойной импульс (`start`, `end`, `first_foot`, `second_foot`, `frequency`) |
| `0x27` | **Machine** | Расширенный (неофиц.) | Быстрое чередование двух амплитуд (`start`, `end`, `amp_a`, `amp_b`, `frequency`, `period`) |

### 4.2 Заблокированные опкоды (Trigger Opcode Firewall) и защита шестерён

- **Опасные отладочные опкоды `0xFC`, `0xFD`, `0xFE`**: способны повредить состояние микроконтроллера триггера вплоть до необходимости физического сброса скрепкой (pinhole reset). В `ds5-protocol` (Rust `v1.0.0`) и `dualsense_bridge.protocol` (Python `v0.8.4`) **жёстко запрещены** на уровне парсера, конструктора отчётов, CLI/IPC, рецептов `DSB1:`/`DSB2:` и DSX UDP-сервера.
- **Устаревшие legacy-опкоды `0x01`, `0x02`, `0x06`, `0x11`, `0x12`**: не генерируются и не пропускаются, заменены 10-зонными официальными аналогами (`0x21`/`0x25`/`0x26`).
- **Gear-Safe Deferral:** переключение профиля или реактивного эффекта откладывается, пока ход курка L2/R2 `>= 16`, предотвращая износ редуктора под нагрузкой.

---

## 5. Аудио-интерфейс, WASAPI, Windows 10 / 11 и баг USB-after-BT

1. **USB Audio DualSense**:
   - Выход: **4 канала, 48 кГц, 16-бит PCM**, `WAVEFORMATEXTENSIBLE` с `dwChannelMask = 0x0033` (Front Left + Front Right = динамик/наушники; Back Left + Back Right = левый/правый VCM-актуатор хаптики).
   - Вход: **2 канала, 48 кГц** встроенный микрофон.
2. **Задержка shared-mode WASAPI**: по замерам `HapticImporveManager`, Windows shared-mode WASAPI может добавлять `20–85 мс` к USB-хаптике; использование событийного `EVENTCALLBACK`, минимальных буферов (10 мс кадры) и MMCSS `AVRT_PRIORITY_HIGH` существенно улучшает отклик.
3. **Различия WASAPI Loopback в Windows 10 (< Build 20348) и Windows 11 (20348+)**:
   - API `AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK` (захват звука отдельного процесса игры без системного шума/Discord) появился только в **Windows 10 Build 20348 / Windows 11**.
   - На системах **Windows 10 с номером сборки ниже `20348`** (например, Windows 10 22H2 / Build `19045`) `DS5SenseLink` автоматически диагностирует сборку ОС, активирует режим **System Loopback Fallback** и отображает явное предупреждение в UI и `doctor`. На **Windows 11 / Build `20348+`** доступен per-process loopback (`include_tree` / `exclude_tree` + `E_ACCESSDENIED` deny-кэш).
4. **Баг прошивки USB-after-BT**:
   - Если DualSense работал по Bluetooth, а затем был подключён кабелем USB без полного выключения, прошивка контроллера часто оставляет USB-аудио и хаптику безмолвными.
   - **Решение**: зажать кнопку `PS` на 10 секунд (полное выключение питания), затем подключить USB-кабель.

---

## 6. Драйверная безопасность и изоляция USB/IP (порт 3240)

- На многих ПК с Windows порт TCP `3240` может быть занят существующими локальными USB/IP-службами — например, **`RuDesktop`** (`usbipd.exe server`).
- Встроенный модуль диагностики `doctor` (`ds5-doctor` в Rust и `doctor` в Python) пассивно проверяет таблицу TCP-слушателей Windows (`GetExtendedTcpTable`, без открытия сокетов к порту `3240`) и сравнивает установленный WHQL-драйвер `usbip2_ude.inf` с актуальным upstream [`vadimgrn/usbip-win2 v.0.9.8.1`](https://github.com/vadimgrn/usbip-win2/releases/tag/v.0.9.8.1).
- `DS5SenseLink` работает **строго в режиме чтения** при диагностике и **никогда** не останавливает `usbipd`, жёстко блокирует порт `3240` на всех входах (рекомендуя `3241+`) и не модифицирует системные драйверы.
