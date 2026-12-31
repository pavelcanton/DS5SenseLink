# DS5SenseLink — Handoff / Текущее состояние проекта

## 1. Текущее состояние ветки и релиза

- **Активная ветка:** `fix/rust-v1-cc7-hardening` (верифицированный кодовый коммит **`55fe40f`** + обновление документации и скриншотов v1.0.0).
- **Ветка `main` (`origin/main`):** содержит финальный Python-релиз **`v0.8.4`** (`f2fb1bf`). На ветке `fix/rust-v1-cc7-hardening` каталоги `src/` и `tests/` оставлены **100% нетронутыми** в роли эталонного parity-оракула до осознанного финального cutover. При будущем PR/слиянии в `main` учесть историю `v0.8.4` (раздел `[v0.8.4]` уже синхронизирован в [CHANGELOG.md](CHANGELOG.md)).
- **Архитектура v1.0.0 (Native Rust):** 11 крейтов в `ports/rust/` (`ds5-protocol`, `ds5-safety`, `ds5-transport`, `ds5-audio`, `ds5-telemetry`, `ds5-mods`, `ds5-core`, `ds5-doctor`, `ds5-overlay`, `ds5-gui`, `ds5-app`), `egui`/`eframe 0.38.1`, `wgpu` (`DX12 → OpenGL → WARP`), `accesskit 0.25.2`, Windows Named Pipe IPC с SID DACL текущего пользователя и opt-in `axum 0.8.9` OBS `/overlay` строго на `127.0.0.1` (`0` открытых TCP-портов по умолчанию, порт `3240` заблокирован).
- **Собранный портативный бинарник (`55fe40f`):**
  - Путь после сборки: `ports/rust/target/release/DS5SenseLink.exe`
  - Размер: **`13.20 MiB`** (`13,841,408` байт), Zero-PII (`0` совпадений персональных путей в UTF-8 и UTF-16LE)
  - SHA-256 (`55fe40f`): `9c35174bf061b94a3d3a65bb8f5660a517c328a8bd30355776d272e257a5802e`

---

## 2. Подтверждённые гейты и живые метрики (`55fe40f`)

- **Закрытый объём аудита Crystal Clean v7:** **`177/177`** дефектов + **`10/10`** Quick Wins (`QW-UI-01..06`, `QW-FEAT-01..04`).
- **Workspace-проверки (все зелёные):**
  - `cargo test --workspace --locked` — **`257/257` PASS** (`0` failed, `0` ignored).
  - `cargo clippy --workspace --all-targets --locked -- -D warnings` — **`0` предупреждений**.
  - `cargo deny --offline check licenses bans sources` — **`ok`**.
  - `deslop-please` — **`ok`**.
- **Живые метрики нативной DX12-студии:**
  - Холодный запуск: **`~1.2 s`**.
  - Фон / простой: **`0.02%–0.10%` CPU**, **`137–147 MB` RAM** Working Set, `0` открытых TCP-портов.
  - Отклик интерфейса: честные **60 FPS** через event-driven repaint watcher (`ThreadUnparkWaker`, ноль `unsafe`, `0` лишних перерисовок в простое) + `<= 64`-пакетный HID burst draining (`4 ms` в активном режиме / `8 ms` в connected-idle).
  - Завершение: `DS5SenseLink.exe ctl stop` корректно закрывает живое GUI-окно за `~1.0 s` без принудительного снятия процесса.
- **Паритет железа, каталогов и CLI:**
  - **Железо:** Sony DualSense `BDM-010`–`BDM-060` (вкл. `BDM-060M` FW `0x0630` + `DS5Dongle v0.8.0` строго read-only `0xF7`/`0xF8`/`0xF9`, flash/config `0xF0..0xF6, 0xFA, 0xFB` заблокированы), DualSense Edge (`CFI-ZCP1`), 4-канальный USB-C WASAPI + Win11 Per-Process Loopback, Bluetooth Classic `0x31` + `0x32` 3 kHz TLV.
  - **Каталоги:** `87` игр (`9` лаунчеров + GUI-редактор своих папок + автомиграция `catalogs/user_scan_dirs.json` + per-game Yield toggle + Per-Game Auto-Chains), `25` модов (`22/25` SHA-256 pinned, `0` плавающих `latest`, `3` NexusMods с кнопкой перехода на страницу мода), `6` гоночных платформ + DSU `:26760` + DSX UDP `:6969`.
  - **CLI:** `--mock`, `serve --tray --minimized/--headless/--hotkeys`, `ctl --json --soft-fail` (семантические коды возврата `0`/`1`/`2`/`3`), `doctor --json/--markdown/--bundle`, `probe-hid`, `trigger-test`, `autostart on/off/status`, `sync-catalogs`, `--licenses`.

---

## 3. Оставшиеся шаги перед публикацией `v1.0.0`

1. **Проверить ACL папки пользовательских данных на хосте (если профиль переносился с другой установки Windows):**
   - Убедиться, что у текущего пользователя есть полные права на `%LOCALAPPDATA%\DualSenseBridge` (если папка осталась заблокированной старым SID — выполнить в PowerShell от администратора `takeown` + `icacls`, либо временно запускать с `DUALSENSE_DATA_DIR`).
   - При наличии прежнего `catalogs\user_scan_dirs.json` в `%LOCALAPPDATA%\DualSenseBridge` список пользовательских папок игр переносится в `settings.json` автоматически.
2. **Финальная 5-минутная живая проверка на физическом DualSense / `DS5Dongle`:**
   - `.\ports\rust\target\release\DS5SenseLink.exe probe-hid | Out-String` — убедиться в детекте контроллера (`BDM-060M` / Edge) и отображении `DS5Dongle: v0.8.0`.
   - `.\ports\rust\target\release\DS5SenseLink.exe doctor --json | Out-String` — `0 Fail`.
   - Проверить вживую 60 FPS отклик L2/R2 и силуэта, пресеты курков (`heavy_rifle`, `bow_draw`) + `Shift+Esc` Panic Reset, 4-канальную WASAPI аудио-хаптику + Win11 Per-Process Loopback, 2-секундный Desk Stillness Gyro Tare, opt-in OBS `/overlay`, Bluetooth `0x31`/`0x32` и закрытие через `ctl stop`.
3. **Релиз и cutover:**
   - Если после проверки потребуются правки кода — пересобрать Zero-PII релиз через [ports/rust/build_release.ps1](ports/rust/build_release.ps1) *(для ускорения одиночной сборки можно задать `$env:CARGO_BUILD_JOBS="8"`)*.
   - Подготовить PR / слияние `fix/rust-v1-cc7-hardening` → `main` (с учётом коммитов `v0.8.4` на `main`) и опубликовать тег `v1.0.0` с портативным `DS5SenseLink.exe` и файлами лицензий (`LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES.txt`).
   - Удаление legacy Python (`src/`, `tests/`, `dualsense_bridge.spec`) — отдельным шагом только после подтверждения стабильности `v1.0.0`.

---

## 4. Post-v1.0 Backlog (не блокирует релиз)

- Проводка `run_channel_test` (интерактивная кнопка проверки 4 каналов USB-хаптики в GUI).
- Программное отключение Bluetooth-соединения через Win32 `IOCTL_BTH_DISCONNECT_DEVICE`.
- Прямая маршрутизация DSX Type 10 WAV-эффектов в реальный VCM-поток.
- Графические переключатели в GUI для автозапуска Windows (`autostart`) и глобальных хоткеев `RegisterHotKey` *(уже доступны через CLI `autostart on` и `serve --hotkeys`)*.
- Независимые профили Multi-Pad для слотов `P2–P4`.
- Расширенный CRUD пользовательских каталогов и multi-mod бандлов в Mod Hub.
- Мелкая визуальная косметика: убрать пустую тонкую рамку-плейсхолдер под `TX/L2/Слой/Игра` в Pro Overview при отключённом `DS5Dongle` и слегка повысить контраст пустой дорожки слайдера при `0%` в `Ps5Dark`.

---

## 5. Ключевые файлы и документация

- **Пользовательская и релизная документация:**
  - [README.md](README.md) и [README.en.md](README.en.md) — главная документация RU / EN.
  - [CHANGELOG.md](CHANGELOG.md) — история всех релизов (`v0.2.0-beta` → `v0.8.4` → `v1.0.0`).
  - [SECURITY.md](SECURITY.md) и [ports/rust/SECURITY.md](ports/rust/SECURITY.md) — политика безопасности, Zero-Flash / античит-инварианты и модель угроз.
  - [CONTRIBUTING.md](CONTRIBUTING.md) — правила разработки, тестов и лицензий.
- **Rust workspace и сборка:**
  - [ports/rust/README.md](ports/rust/README.md) — обзор Rust-версии, CLI-справочник и инструкции сборки.
  - [ports/rust/Cargo.toml](ports/rust/Cargo.toml) — 11 крейтов, версии зависимостей и строгие clippy-линты (`unwrap/expect/panic = deny`).
  - [ports/rust/build_release.ps1](ports/rust/build_release.ps1) — портативная Zero-PII сборка `DS5SenseLink.exe`.
- **Инженерные спецификации:**
  - [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md) — 11-крейтовая архитектура и дорожная карта.
  - [docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md) — HID USB / BT / `DS5Dongle` протокол.
  - [docs/TECHNICAL_AND_TESTING.md](docs/TECHNICAL_AND_TESTING.md) — матрица тестирования и инварианты качества.
  - [docs/BUYERS_GUIDE.md](docs/BUYERS_GUIDE.md) — ревизии DualSense и выбор подключения.
  - [docs/WIN11_MIGRATION_AND_SETUP.md](docs/WIN11_MIGRATION_AND_SETUP.md) — настройка Windows 11.
  - [docs/ECOSYSTEM_RESEARCH.md](docs/ECOSYSTEM_RESEARCH.md) — обзор экосистемы DualSense на ПК.
