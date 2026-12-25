# DS5SenseLink — Handoff / Продолжение работы

## 1. Текущее состояние

- **Активная ветка:** `cc7/rust-v1` (поверх `5c9595e` / `bd7ba6c`; ветки `cc7/rust-v1`, `audit/cc7_20261220_v083`, `rust-v1` локальные и ещё не пушились).
- **Релизная ветка `main` (`origin/main`):** опубликован финальный Python-релиз **`v0.8.4`** (`f2fb1bf`, тег `v0.8.4`, оба GitHub Actions — `CI` и `Weekly Mod Catalog Update Check` — зелёные). При будущем PR/слиянии `cc7/rust-v1` → `main` учесть 3 коммита `v0.8.4` на `main`.
- **Архитектура:** нативный Rust v1.0.0 (`ports/rust/`, 11 крейтов, `egui`/`eframe 0.38.1`, `wgpu` DX12 → GL → Software, `accesskit 0.25.2`, opt-in `axum 0.8.9` OBS `/overlay` по умолчанию выключен = `0` открытых TCP-сокетов).
- **Эталонный Python v0.8.3 (внутри ветки `cc7/rust-v1`):** `src/` и `tests/` (`2,217` тестов) сохранены **100% нетронутыми** рядом (ZERO-DESTRUCTIVE cutover ещё не выполнялся).
- **Собранный бинарник:** `ports/rust/target/release/DS5SenseLink.exe` (`12.314 MB`, Zero-PII, SHA-256 `777c386531ff23f19a018d261db9160b5035667d72e77c6e70912f81d1541400`).

---

## 2. Что уже сделано и подтверждено

- **Полный перенос в Rust (`99/99` Spec IDs + Quick Wins):** `91/91` дефектов из `SPEC.json` + `8/8` Quick Wins (`QW-UI-01..05`, `QW-FEAT-01..03`), `0` разрывов трассируемости.
- **Прогон Crystal Clean v7 (`cc7_20261220_v083`, 2 раунда ремедиации + слепой QA `W5` + Верховный Суд `W6`):**
  - Прошли `W5-4` (Code/Sec/CVE/Forensics: `0` P0/P1, `0` CVEs, `0` PII), `W5-5` (Legal/Proto/Math/HW-Safety: `0` находок, `56/56` оракул), `W5-7a/b` (саботаж `9/9 = 100%`, W0 golden-оракул `79/79` без необъяснённых расхождений).
  - Статус CC7 остановился на `BLOCKED_ESCALATION` (лимит `2/2` раундов исправлений) из-за 5 найденных на R2 P1-багов и недобора по порогам покрытия/мутаций Закона 7.
- **Все 5 R2 P1-блокеров + P2-бэклог + аудит `deslop-reviewer` закрыты в `8100ad9`:**
  - `W5-1-F01` (`Reset Bundled` удаляет синхронизированные `catalogs/*.json` с диска с проверкой reparse/symlink и сохранением `user_*.json`).
  - `W5-1-F02` + `W5-1-F03` (`AudioViewState`, `ServicesViewState`, `TriggerDesignerState` пересинхронизируются с `EngineSnapshot` без срыва активного drag слайдера; `snapshot_ui_changed` будит окно при смене настроек).
  - `W5-2-F01` (`apply_backup_profiles` пробрасывает ошибки `delete`, а `apply_config_backup_tx` хранит `backup_tx_journal.json` при WinError 32 на профилях).
  - `W5-3-F01` (`derive_unique_profile_slug` с транслитерацией кириллицы, FNV-1a и защитой от коллизий/зарезервированных имён Windows).
  - `W5-3-F02` (2-строчные переносимые карточки профилей/игр/Mod Hub без наезда на `[Activate]`/`[Delete]`).
  - `W5-3-F03/F04`, `W5-4-F01..03`, `COURT-R2-NIT-1/2`, единый `EngineActor::apply_settings_side_effects()`.
- **Фикс сборки из чистого клона (`bd7ba6c`):** `ports/rust/assets/ds5senselink.ico` добавлена в исключение `.gitignore` и закоммичена (`14/14` всех `include_str!`/`set_icon` в Git).
- **Свежие гейты на `8100ad9` / `bd7ba6c`:**
  - `cargo clippy --workspace --all-targets -- -D warnings` — `0` предупреждений.
  - `deslop-please` — `ok` (`actor.rs = 1,985 < 2,000` строк).
  - `cargo test --workspace` — **`83/83` passed, `0` failed**.
  - `cargo audit` & `cargo deny check` — `0` CVEs, `advisories/bans/licenses/sources ok`.
  - Live GUI idle CPU (R1 `W5-6`): `0.73%` (`<= 2%`), холодный старт `112 ms`, `0` открытых портов в idle.

---

## 3. Точный план следующих шагов

1. **Живой тест на реальном оборудовании (DualSense / DualSense Edge / DS5Dongle):**
   - Запустить `ports/rust/target/release/DS5SenseLink.exe` (или `--mock` без геймпада).
   - Проверить визуальный 1:1 паритет (Simple + 9 Pro вкладок, RU/EN, Dark/Light), адаптивные курки, 4-канальную WASAPI аудио-хаптику, профили (вкл. кириллические), автодетект игр, DSU/DSX, System Doctor и Health Lab.
   - Зафиксировать и добить найденные вживую UX/поведенческие мелочи.
2. **Опционально — довести до `RELEASE_APPROVED` по Crystal Clean v7:**
   - Вынести Win32 COM/WASAPI/HID/Tray/Shell-адаптеры за mock-трейты и поднять покрытие/мутации Закона 7 (`CORE >= 95%` с текущих `71.09%`, `ADAPTER >= 85%` с `46.59%`, `THIN_GUI >= 80%` с `76.53%`, `cargo-mutants >= 90% / 95%` с `42.31% / 60%`).
   - Прогнать чистый Stage 3 (вкл. `W5-6` SOLO при фоновом `CPU < 10%`).
3. **Релиз и ручной cutover:**
   - Пересобрать Zero-PII `DS5SenseLink.exe` через `ports/rust/build_release.ps1`.
   - Запушить ветку на GitHub (`git push -u origin cc7/rust-v1`), оформить PR/слияние в `main` и тег `v1.0.0` (удаление legacy Python — только после явного подтверждения).

---

## 4. Ключевые файлы и документация

- Rust workspace & сборка:
  - [ports/rust/README.md](ports/rust/README.md) — обзор Rust-версии, сетевые/приватные инварианты, команды сборки.
  - [ports/rust/Cargo.toml](ports/rust/Cargo.toml) — 11 крейтов, версии зависимостей, clippy-линты (`unwrap/expect/panic = deny`).
  - [ports/rust/build_release.ps1](ports/rust/build_release.ps1) — портативная Zero-PII сборка `DS5SenseLink.exe`.
  - [ports/rust/SECURITY.md](ports/rust/SECURITY.md) — политика безопасности и модель угроз Rust-версии.
- Протокол, архитектура и инварианты:
  - [docs/PROTOCOL_AND_DRIVERS.md](docs/PROTOCOL_AND_DRIVERS.md) — HID USB/BT протокол DualSense/Edge и DS5Dongle.
  - [docs/TECHNICAL_AND_TESTING.md](docs/TECHNICAL_AND_TESTING.md) — инварианты безопасности и матрица тестирования.
  - [docs/ARCHITECTURE_AND_ROADMAP.md](docs/ARCHITECTURE_AND_ROADMAP.md) — архитектура модулей.
  - [.semgrep/dualsense_invariants.yml](.semgrep/dualsense_invariants.yml) — жёсткие security/hardware правила (0 `OpenProcess`, 0 NVS/EEPROM/flash-записей, `0xFC–0xFE` firewall, Zero-PII).
- Итоги аудита Crystal Clean v7 (локально в `.audit_runs/`, gitignored):
  - `.audit_runs/cc7_20261220_v083/BLOCKERS.md` — разбор блокеров R2 (все 5 P1 из Группы B уже закрыты в `8100ad9`; осталась только Группа A по Закону 7 + SOLO `W5-6`).
  - `.audit_runs/cc7_20261220_v083/POST_RELEASE_BACKLOG.md` — список P2-улучшений (часть уже закрыта в `8100ad9`).
  - `.audit_runs/cc7_20261220_v083/DECISION_BRIEF.md` и `.audit_runs/cc7_20261220_v083/MIGRATION_ASSESSMENT.md` — принятое архитектурное решение `FULL_RUST` + `egui`.

---

## 5. Проверить после переезда на новый ПК

- **USB / Bluetooth / `DS5Dongle` и WASAPI-аудиоустройства:** подключить DualSense (для беспроводной работы заново спарить по Bluetooth с адаптером новой материнской платы), выполнить `.\ports\rust\target\release\DS5SenseLink.exe devices` и `doctor`; убедиться, что Windows не переключила устройство воспроизведения/микрофона по умолчанию на `Wireless Controller` и что 4-канальный WASAPI Speaker для USB-хаптики виден.
- **Пользовательские данные приложения (`%LOCALAPPDATA%\DualSenseBridge`):** уникальные файлы со старого `C:` (21 файл, ~5.0 МБ: `settings.json`, `auto_chains.json`, профили, `catalogs/*`, бэкапы/манифесты установленных модов RDR2 и скачанные `.zip`, без временных `runtime.json` и `logs/`) сохранены обычной папкой рядом с репозиторием в **`D:\AntigravityProjects\DualSense_UserData`**. Чтобы восстановить на новом ПК:
  ```powershell
  New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\DualSenseBridge" | Out-Null
  Copy-Item -Recurse -Force "D:\AntigravityProjects\DualSense_UserData\*" "$env:LOCALAPPDATA\DualSenseBridge\"
  ```
  (После проверки работоспособности папку `D:\AntigravityProjects\DualSense_UserData` можно удалить; альтернативно при первом запуске без копирования создастся чистая конфигурация.)
- **Git / GitHub авторизация (DPAPI-токены):** на новом `C:` токены Windows Credential Manager / `gh` не переносятся — перед `git push` проверить `gh auth status` или SSH (`ssh -T git@github.com`).
- **Лимит потоков сборки (`CARGO_BUILD_JOBS`):** в [ports/rust/build_release.ps1](ports/rust/build_release.ps1) по умолчанию стоит `CARGO_BUILD_JOBS="3"` (щадящий лимит для параллельных агентов). На **Ryzen 9 9950X3D (16C/32T)** для быстрой одиночной сборки можно задавать `$env:CARGO_BUILD_JOBS="8"` (или `"12"`).
- **Steam Input и автозапуск:** автозапуск в реестре (`HKCU\...\Run`) по умолчанию выключен; в Steam проверить настройки Steam Input для игр с нативной поддержкой DualSense. Сетевые правила Windows Firewall не требуются (`0` открытых сокетов по умолчанию, opt-in OBS `/overlay` строго на `127.0.0.1`).
- **Python `.venv` (только если нужны эталонные `tests/`):** существующий `.venv` на `D:` ссылается на путь установки Python на `C:` — проверить `.\.venv\Scripts\python.exe --version`; если путь к Python 3.13 изменился, пересоздать `python -m venv .venv` и `.\.venv\Scripts\python.exe -m pip install -e ".[dev]"`.
