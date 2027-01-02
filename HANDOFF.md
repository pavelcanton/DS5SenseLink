# DS5SenseLink — Handoff / Текущее состояние проекта

## 1. Текущее состояние ветки и релиза

- **Активная ветка:** `rust-v1` (локально опережает `origin/rust-v1` на 9 верифицированных кодовых коммитов `caa076c..ff7854b` + синхронизация документации; **НЕ запушено** в `origin/rust-v1` до решения о публикации `v1.0.0-rc.2` / `v1.0.0`).
- **Ветка `main` (`origin/main`):** содержит финальный Python-релиз **`v0.8.4`** (`f2fb1bf`). На ветке `rust-v1` каталоги `src/` и `tests/` оставлены **100% нетронутыми** (`0` изменённых файлов с `pre-audit-cc7_20261226_0255`) в роли эталонного parity-оракула до осознанного финального cutover. При будущем PR/слиянии в `main` учесть историю `v0.8.4` (раздел `[v0.8.4]` уже синхронизирован в [CHANGELOG.md](CHANGELOG.md)).
- **Архитектура v1.0.0 (Native Rust):** 11 крейтов в `ports/rust/` (`ds5-protocol`, `ds5-safety`, `ds5-transport`, `ds5-audio`, `ds5-telemetry`, `ds5-mods`, `ds5-core`, `ds5-doctor`, `ds5-overlay`, `ds5-gui`, `ds5-app`), `egui`/`eframe 0.38.1`, `wgpu` (`DX12 → OpenGL → WARP`), `accesskit 0.25.2`, Windows Named Pipe IPC с SID DACL текущего пользователя, opt-in `axum 0.8.9` OBS `/overlay` строго на `127.0.0.1` (`0` открытых TCP-портов по умолчанию, порт `3240` заблокирован), плюс GitHub Rust CI (`rust-verify`, `rust-deny`, Semgrep Rust) и двойной синк каталогов (`update-catalogs.yml`).
- **Собранный портативный бинарник (`ff7854b`):**
  - Путь после сборки: `ports/rust/target/release/DS5SenseLink.exe`
  - Размер: **`13.37 MiB`** (`14,022,144` байт), Zero-PII (`0` совпадений персональных путей в UTF-8/Latin-1 и UTF-16LE)
  - SHA-256 (`ff7854b`): `6045a54698e618d00f995e6184545e51bb1e3e1bb02dc5f228229709b13933fb`

---

## 2. Подтверждённые гейты и живые метрики (`ff7854b`)

- **Закрытый объём:** аудит Crystal Clean v7 (**`177/177`** дефектов + **`10/10`** Quick Wins) + проход **A+B+C Feature & Crystal Clean Diff-Audit** (`9` коммитов `caa076c..ff7854b`, закрыты `5` P1 + `4` P2 замечания).
- **Workspace-проверки (все зелёные):**
  - `cargo test --workspace --locked -- --test-threads=2` — **`305/305` PASS** (`0` failed, `0` ignored) по 11 крейтам (`ds5-app` 27, `ds5-audio` 27, `ds5-core` 52, `ds5-doctor` 7, `ds5-gui` 39, `ds5-mods` 33, `ds5-overlay` 7, `ds5-protocol` 37, `ds5-safety` 37, `ds5-telemetry` 16, `ds5-transport` 23).
  - `cargo clippy --workspace --all-targets --locked -- -D warnings` — **`0` предупреждений**.
  - `cargo deny --offline check licenses bans sources` — **`ok`**.
  - `deslop-please` — **`ok`**.
  - Python / JS / Legacy-гейты: `0` изменённых файлов в `src/` и `tests/`, `validate_all_bundled_catalogs()` (`CATALOG_OK`), `ruff` (`scripts/check_catalog_updates.py` — `0`), `mypy --strict` (`scripts/check_catalog_updates.py` — `0`), `node --check ports/rust/assets/overlay/overlay.js` (`ok`).
- **Живые метрики и Live DX12 / IPC QA:**
  - Холодный запуск: **`~1.2 s`**; фон/простой: **`0.02%–0.10%` CPU**, **`137–147 MB` RAM** Working Set, `0` открытых TCP-портов.
  - Отклик интерфейса: честные **60 FPS** через event-driven repaint watcher (`ThreadUnparkWaker`, ноль `unsafe`, `0` лишних перерисовок в простое) + `<= 64`-пакетный HID burst draining (`4 ms` в активном режиме / `8 ms` в connected-idle).
  - CLI smoke & завершение: `doctor --json` — 14 проверок (`ok=12, warn=0, fail=0`, `0` PII), `--licenses` (`258,496` символов), `ctl --json stop` корректно завершает живое DX12 GUI-окно с кодом возврата **`0`** за **`~147 ms`** без принудительного снятия процесса.
- **Паритет железа, каталогов, GUI и CLI:**
  - **Железо и аудио:** Sony DualSense `BDM-010`–`BDM-060` (вкл. `BDM-060M` FW `0x0630` + `DS5Dongle v0.8.0` строго read-only `0xF7`/`0xF8`/`0xF9`, flash/config `0xF0..0xF6, 0xFA, 0xFB` заблокированы), DualSense Edge (`CFI-ZCP1`, все 4 `DeckOverrides` тачпад Л/П + лепестки), 4-канальный USB-C WASAPI + Win11 Per-Process Loopback, Bluetooth Classic `0x31` + `0x32` 3 kHz TLV, реальный `IOCTL_BTH_DISCONNECT_DEVICE` (Feature `0x09` MAC, Zero-Unpair + Tray power-off + `bt_auto_off_minutes`), 4-канальный USB + BT `0x32` Channel Test, реальное воспроизведение DSX Type 10 WAV VCM (8/16-bit PCM), 5-LED шкала заряда, аппаратный `haptic_lpf`, 5 пресетов VCM EQ.
  - **Каталоги и студия:** `87` игр (`9` лаунчеров + GUI-редактор своих папок + автомиграция `catalogs/user_scan_dirs.json` + per-game Yield toggle + Per-Game Auto-Chains + `SaveCurrentToProfile` + нативные Win32 диалоги `.json`), `25` модов (`22/25` SHA-256 pinned, вкл. `InputNext v1.6.0` и `scripthookvdotnet-nightly v3.7.0-nightly.223`, `0` плавающих `latest`, `3` NexusMods, cycle-safe планировщик зависимостей `requires` + транзакционный установщик бандлов с обратным откатом + `detected_installs` picker + бейджи `story_only`/`requires`), Simple Mode тумблер автозапуска с Windows, Pro Overview редактор глобальных хоткеев с живой перезагрузкой `WM_RELOAD_HOTKEYS`, `6` гоночных платформ + DSU `:26760` + DSX UDP `:6969`.
  - **CLI:** `--mock`, `serve --tray --minimized/--headless/--hotkeys`, `ctl --json --soft-fail` (семантические коды возврата `0`/`1`/`2`/`3`; включая `channel-test`, `bt-disconnect`, `autostart status|on|off`, `hotkeys status|set`, `haptic-lpf on|off`, `profile save-current`, `mod plan`, `mod install-bundle`), `doctor --json/--markdown/--bundle`, `probe-hid`, `trigger-test`, `autostart on/off/status`, `sync-catalogs`, `--licenses`.

---

## 3. Оставшиеся шаги перед публикацией `v1.0.0-rc.2` / `v1.0.0`

1. **Проверить ACL папки пользовательских данных на хосте (если профиль переносился с другой установки Windows):**
   - Убедиться, что у текущего пользователя есть полные права на `%LOCALAPPDATA%\DualSenseBridge` (если папка осталась заблокированной старым SID — выполнить в PowerShell от администратора `takeown` + `icacls`, либо временно запускать с `DUALSENSE_DATA_DIR`).
   - При наличии прежнего `catalogs\user_scan_dirs.json` в `%LOCALAPPDATA%\DualSenseBridge` список пользовательских папок игр переносится в `settings.json` автоматически.
2. **Финальная 5-минутная живая проверка на физическом DualSense / `DS5Dongle`:**
   - `.\ports\rust\target\release\DS5SenseLink.exe probe-hid | Out-String` — убедиться в детекте контроллера (`BDM-060M` / Edge) и отображении `DS5Dongle: v0.8.0`.
   - `.\ports\rust\target\release\DS5SenseLink.exe doctor --json | Out-String` — `0 Fail`.
   - Проверить вживую 60 FPS отклик L2/R2 и силуэта, пресеты курков (`heavy_rifle`, `bow_draw`) + `Shift+Esc` Panic Reset, 4-канальную WASAPI аудио-хаптику + 4-канальный Channel Test + Win11 Per-Process Loopback, 2-секундный Desk Stillness Gyro Tare, opt-in OBS `/overlay`, Bluetooth `0x31`/`0x32` + Zero-Unpair `Disconnect BT` (`IOCTL_BTH_DISCONNECT_DEVICE`), живую перезагрузку глобальных хоткеев и закрытие через `ctl stop`.
3. **Публикация и cutover:**
   - Если после проверки потребуются правки кода — пересобрать Zero-PII релиз через [ports/rust/build_release.ps1](ports/rust/build_release.ps1) *(для ускорения одиночной сборки можно задать `$env:CARGO_BUILD_JOBS="8"`)*.
   - Запушить `rust-v1` в `origin/rust-v1` и при готовности опубликовать пре-релиз `v1.0.0-rc.2` (или подготовить PR / слияние `rust-v1` → `main` с учётом коммитов `v0.8.4` для тега `v1.0.0`) с портативным `DS5SenseLink.exe` и файлами лицензий (`LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES.txt`).
   - Удаление legacy Python (`src/`, `tests/`, `dualsense_bridge.spec`) — отдельным шагом только после подтверждения стабильности `v1.0.0`.

---

## 4. Post-v1.0 Backlog (не блокирует релиз)

- Независимые профили Multi-Pad для слотов `P2–P4`.
- Расширенный CRUD пользовательских каталогов (добавление, редактирование и удаление пользовательских записей игр и модов).
- Опциональная Фаза 2: мост **Bluetooth → Virtual USB** *(отдельная исследовательская задача; только при соблюдении политики Zero-Kernel-Driver / явного opt-in)*.
- Мелкое неблокирующее наблюдение телеметрии IPC: `ctl --json status` (`ports/rust/crates/ds5-app/src/ipc_pipe.rs`) сейчас не включает поле `"haptic_lpf"` в объект `data` *(при этом `ctl haptic-lpf on/off`, `ctl backup export` и `settings.json` уже отражают его корректно)*.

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
