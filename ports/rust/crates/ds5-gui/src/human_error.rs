//! Centralized human-readable localized error & status formatting, Zero-PII scrubbing (`SEC-011`),
//! severity-typed toast banners (`QW-UI-05`), and RAII-joined background workers (`CONCURRENCY-012`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ds5_core::{
    AppSettings, CoreError, EngineCommand, EngineHandle, EngineSnapshot, HealthGrade,
    PlaygroundOutcome, PrioritySource,
};
use ds5_doctor::{CheckStatus, DoctorActionId};
use ds5_mods::{ModOpErrorCode, ModsError};
use ds5_overlay::OverlayError;
use ds5_safety::pii::scrub_pii;
use ds5_transport::ConnectionMode;

use crate::i18n::Lang;

const MAX_UI_MESSAGE_CHARS: usize = 320;
const AUTO_DISMISS_DURATION: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastSeverity {
    Info,
    Success,
    Warn,
    Error,
}

#[derive(Debug, Clone)]
pub struct ToastBanner {
    pub severity: ToastSeverity,
    pub message: String,
    created_at: Instant,
}

impl ToastBanner {
    pub fn new(severity: ToastSeverity, raw_message: impl AsRef<str>) -> Self {
        Self {
            severity,
            message: sanitize_ui_message(raw_message.as_ref()),
            created_at: Instant::now(),
        }
    }

    pub fn info(msg: impl AsRef<str>) -> Self {
        Self::new(ToastSeverity::Info, msg)
    }

    pub fn success(msg: impl AsRef<str>) -> Self {
        Self::new(ToastSeverity::Success, msg)
    }

    pub fn warn(msg: impl AsRef<str>) -> Self {
        Self::new(ToastSeverity::Warn, msg)
    }

    pub fn error(msg: impl AsRef<str>) -> Self {
        Self::new(ToastSeverity::Error, msg)
    }

    /// Info & Success auto-dismiss after ~5s; Warn & Error remain sticky until dismissed (`QW-UI-05`).
    pub fn is_expired(&self, now: Instant) -> bool {
        match self.severity {
            ToastSeverity::Info | ToastSeverity::Success => {
                now.saturating_duration_since(self.created_at) >= AUTO_DISMISS_DURATION
            }
            ToastSeverity::Warn | ToastSeverity::Error => false,
        }
    }

    pub fn remaining_auto_dismiss(&self, now: Instant) -> Option<Duration> {
        match self.severity {
            ToastSeverity::Info | ToastSeverity::Success => {
                AUTO_DISMISS_DURATION.checked_sub(now.saturating_duration_since(self.created_at))
            }
            ToastSeverity::Warn | ToastSeverity::Error => None,
        }
    }
}

/// Scrubs PII (Windows user paths, private IPs, tokens), strips CR/LF control characters,
/// and bounds output length (`SEC-011`).
pub fn sanitize_ui_message(raw: &str) -> String {
    let scrubbed = scrub_pii(raw);
    let mut out = String::with_capacity(scrubbed.len().min(MAX_UI_MESSAGE_CHARS));
    for (idx, ch) in scrubbed
        .chars()
        .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
        .filter(|c| !c.is_control())
        .enumerate()
    {
        if idx >= MAX_UI_MESSAGE_CHARS {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

pub fn humanize_core_error(lang: Lang, err: &CoreError) -> String {
    match err {
        CoreError::EngineClosed => match lang {
            Lang::Ru => "Движок контроллера остановлен — команда не отправлена.".into(),
            Lang::En => "Controller engine is closed — command was not delivered.".into(),
        },
        CoreError::ProfileNotFound(id) => {
            let clean = sanitize_ui_message(id);
            match lang {
                Lang::Ru => format!("Профиль «{clean}» не найден или встроен в программу."),
                Lang::En => format!("Profile '{clean}' was not found or is a built-in preset."),
            }
        }
        CoreError::Mods(me) => humanize_mods_error(lang, me),
        CoreError::InvalidInput(msg) => {
            let clean = sanitize_ui_message(msg);
            match lang {
                Lang::Ru => format!("Проверьте параметры: {clean}"),
                Lang::En => format!("Invalid configuration value: {clean}"),
            }
        }
        CoreError::Protocol(pe) => {
            let clean = sanitize_ui_message(&pe.to_string());
            match lang {
                Lang::Ru => format!("Защита протокола DualSense отклонила команду: {clean}"),
                Lang::En => format!("DualSense protocol safety firewall rejected command: {clean}"),
            }
        }
        CoreError::Safety(se) => {
            let clean = sanitize_ui_message(&se.to_string());
            match lang {
                Lang::Ru => format!("Проверка безопасности отклонила операцию: {clean}"),
                Lang::En => format!("Safety guard rejected operation: {clean}"),
            }
        }
        CoreError::Transport(te) => {
            let clean = sanitize_ui_message(&te.to_string());
            match lang {
                Lang::Ru => format!("Ошибка связи с геймпадом: {clean}"),
                Lang::En => format!("Controller link error: {clean}"),
            }
        }
        CoreError::Audio(ae) => {
            let clean = sanitize_ui_message(&ae.to_string());
            match lang {
                Lang::Ru => format!("Аудио-хаптика недоступна: {clean}"),
                Lang::En => format!("Audio-haptics unavailable: {clean}"),
            }
        }
        CoreError::Telemetry(te) => {
            let clean = sanitize_ui_message(&te.to_string());
            match lang {
                Lang::Ru => format!("Ошибка UDP-телеметрии: {clean}"),
                Lang::En => format!("UDP telemetry error: {clean}"),
            }
        }
        CoreError::Storage(msg) => {
            let clean = sanitize_ui_message(msg);
            match lang {
                Lang::Ru => format!("Ошибка сохранения данных: {clean}"),
                Lang::En => format!("Storage operation failed: {clean}"),
            }
        }
    }
}

pub fn humanize_mods_error(lang: Lang, err: &ModsError) -> String {
    match err {
        ModsError::Typed { code, message, .. } => {
            let detail = sanitize_ui_message(message);
            match (code, lang) {
                (ModOpErrorCode::ModNotStaged, Lang::Ru) => {
                    format!("Архив мода не найден в кэше: {detail}")
                }
                (ModOpErrorCode::ModNotStaged, Lang::En) => {
                    format!("Staged mod archive missing: {detail}")
                }
                (ModOpErrorCode::GameNotFound, Lang::Ru) => {
                    "Указанная папка игры не существует или недоступна.".into()
                }
                (ModOpErrorCode::GameNotFound, Lang::En) => {
                    "Target game directory does not exist or is inaccessible.".into()
                }
                (ModOpErrorCode::BackupCorrupt, Lang::Ru) => {
                    format!("Резервная копия повреждена — откат заблокирован ({detail}).")
                }
                (ModOpErrorCode::BackupCorrupt, Lang::En) => {
                    format!("Backup integrity check failed — rollback blocked ({detail}).")
                }
                (ModOpErrorCode::RollbackDriftDetected, Lang::Ru) => {
                    "Файлы мода были изменены патчем игры. Используйте «Принудительный откат», если хотите перезаписать их резервной копией.".into()
                }
                (ModOpErrorCode::RollbackDriftDetected, Lang::En) => {
                    "Installed mod files drifted (e.g. game patch). Use 'Force Rollback' if you want to restore the vanilla backup anyway.".into()
                }
                (ModOpErrorCode::UnpinnedModDownload, Lang::Ru) => {
                    "Автозагрузка разрешена только для модов с закреплённым SHA-256.".into()
                }
                (ModOpErrorCode::UnpinnedModDownload, Lang::En) => {
                    "Automatic download is restricted to mods with a pinned SHA-256.".into()
                }
                (_, Lang::Ru) => format!("Операция Mod Hub отклонена: {detail}"),
                (_, Lang::En) => format!("Mod Hub operation rejected: {detail}"),
            }
        }
        other => {
            let clean = sanitize_ui_message(&other.to_string());
            match lang {
                Lang::Ru => format!("Ошибка Mod Hub: {clean}"),
                Lang::En => format!("Mod Hub error: {clean}"),
            }
        }
    }
}

pub fn humanize_overlay_error(lang: Lang, err: &OverlayError) -> String {
    let clean = sanitize_ui_message(&err.to_string());
    match lang {
        Lang::Ru => format!("Ошибка OBS-оверлея: {clean}"),
        Lang::En => format!("OBS overlay error: {clean}"),
    }
}

/// Distinguishes `outcome.reason == "stopped"` (`BUG-029`) and returns typed severity (`QW-UI-05`).
pub fn format_playground_outcome(lang: Lang, outcome: &PlaygroundOutcome) -> ToastBanner {
    if outcome.reason == "stopped" {
        return ToastBanner::info(match lang {
            Lang::Ru => "Полигон ощущений остановлен (слой очищен)",
            Lang::En => "Feel Playground stopped (preview layer cleared)",
        });
    }
    if outcome.applied {
        return ToastBanner::success(match lang {
            Lang::Ru => "Полигон ощущений активирован (6с, безопасные опкоды)",
            Lang::En => "Feel Playground active (6s safe official preview)",
        });
    }
    if outcome.l2_deferred || outcome.r2_deferred {
        let which = match (outcome.l2_deferred, outcome.r2_deferred) {
            (true, true) => "L2 & R2",
            (true, false) => "L2",
            (false, true) => "R2",
            (false, false) => "L2/R2",
        };
        return ToastBanner::warn(match lang {
            Lang::Ru => format!("Защита редуктора: отпустите {which}, чтобы включить тест"),
            Lang::En => format!("Gear-safety deferred: release {which} to preview"),
        });
    }
    let reason = match (outcome.reason.as_str(), lang) {
        ("disconnected", Lang::Ru) => "контроллер не подключён".to_string(),
        ("disconnected", Lang::En) => "controller disconnected".to_string(),
        ("yield_active", Lang::Ru) => "мост на паузе или в режиме авто-уступки игре".to_string(),
        ("yield_active", Lang::En) => "bridge paused or auto-yielding to game".to_string(),
        (other, _) => sanitize_ui_message(other),
    };
    ToastBanner::warn(match lang {
        Lang::Ru => format!("Полигон ощущений недоступен: {reason}"),
        Lang::En => format!("Feel Playground unavailable: {reason}"),
    })
}

pub fn format_panic_reset_result(
    lang: Lang,
    res: Result<(), CoreError>,
    via_shortcut: bool,
) -> ToastBanner {
    match res {
        Ok(()) => ToastBanner::info(match (lang, via_shortcut) {
            (Lang::Ru, true) => {
                "Стоп-сброс выполнен (Shift+Esc): курки 0x05 Off, моторы 0, хаптика остановлена"
                    .to_string()
            }
            (Lang::Ru, false) => {
                "Стоп-сброс: курки 0x05 Off, моторы 0, хаптика остановлена".to_string()
            }
            (Lang::En, true) => {
                "Panic Reset executed (Shift+Esc): L2/R2 disarmed (0x05 Off), motors 0, haptics stopped"
                    .to_string()
            }
            (Lang::En, false) => {
                "Panic Reset: L2/R2 disarmed (0x05 Off), motors 0, haptics stopped".to_string()
            }
        }),
        Err(err) => {
            let detail = humanize_core_error(lang, &err);
            ToastBanner::error(match lang {
                Lang::Ru => format!("ОШИБКА Стоп-сброса — курки НЕ удалось отключить: {detail}"),
                Lang::En => format!("Panic Reset FAILED — triggers could NOT be disarmed: {detail}"),
            })
        }
    }
}

pub fn lookup_steam_app_id_for_game(game: Option<&ds5_core::DetectedGame>) -> Option<u32> {
    let g = game?;
    let mgr = ds5_mods::CatalogManager::load_bundled(None).ok()?;
    mgr.games_snapshot()
        .into_iter()
        .find(|entry| {
            entry.id.eq_ignore_ascii_case(&g.id)
                || entry
                    .exe_names
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(&g.exe_name))
        })
        .and_then(|entry| entry.steam_app_id)
}

pub fn localize_connection_mode(lang: Lang, mode: ConnectionMode) -> &'static str {
    match (mode, lang) {
        (ConnectionMode::Mock, Lang::Ru) => "Демо",
        (ConnectionMode::Mock, Lang::En) => "Demo",
        (ConnectionMode::Usb, _) => "USB-C",
        (ConnectionMode::Bluetooth, _) => "Bluetooth",
    }
}

pub fn localize_priority_source(lang: Lang, src: PrioritySource) -> &'static str {
    match (src, lang) {
        (PrioritySource::Default, Lang::Ru) => "БАЗОВЫЙ",
        (PrioritySource::Default, Lang::En) => "DEFAULT",
        (PrioritySource::GameProfile, Lang::Ru) => "ИГРА/ПРЕСЕТ",
        (PrioritySource::GameProfile, Lang::En) => "GAME_PROFILE",
        (PrioritySource::AudioTrigger, Lang::Ru) => "АУДИО-КУРКИ",
        (PrioritySource::AudioTrigger, Lang::En) => "AUDIO_TRIGGER",
        (PrioritySource::Telemetry, Lang::Ru) => "ТЕЛЕМЕТРИЯ",
        (PrioritySource::Telemetry, Lang::En) => "TELEMETRY",
        (PrioritySource::ManualLab, Lang::Ru) => "РУЧНОЙ/ТЕСТ",
        (PrioritySource::ManualLab, Lang::En) => "MANUAL_LAB",
        (PrioritySource::ModUdp, Lang::Ru) => "МОД UDP",
        (PrioritySource::ModUdp, Lang::En) => "MOD_UDP",
    }
}

pub fn localize_health_grade(lang: Lang, grade: HealthGrade) -> &'static str {
    match (grade, lang) {
        (HealthGrade::InsufficientData, Lang::Ru) => "Мало данных (вращайте 360°)",
        (HealthGrade::InsufficientData, Lang::En) => "Rotate 360° to sample",
        (HealthGrade::Excellent, Lang::Ru) => "Отлично",
        (HealthGrade::Excellent, Lang::En) => "Excellent",
        (HealthGrade::Good, Lang::Ru) => "Хорошо",
        (HealthGrade::Good, Lang::En) => "Good",
        (HealthGrade::Warn, Lang::Ru) => "Внимание",
        (HealthGrade::Warn, Lang::En) => "Warning",
        (HealthGrade::Degraded, Lang::Ru) => "Износ / Дрейф",
        (HealthGrade::Degraded, Lang::En) => "Degraded",
    }
}

pub fn localize_check_status(lang: Lang, st: CheckStatus) -> &'static str {
    match (st, lang) {
        (CheckStatus::Ok, _) => "OK",
        (CheckStatus::Warn, Lang::Ru) => "ВНИМАНИЕ",
        (CheckStatus::Warn, Lang::En) => "WARN",
        (CheckStatus::Fail, Lang::Ru) => "ОШИБКА",
        (CheckStatus::Fail, Lang::En) => "FAIL",
        (CheckStatus::Info, Lang::Ru) => "ИНФО",
        (CheckStatus::Info, Lang::En) => "INFO",
    }
}

pub fn localize_doctor_action_label(lang: Lang, action: DoctorActionId) -> &'static str {
    match (action, lang) {
        (DoctorActionId::OpenWindowsSound, Lang::Ru) => "Открыть звук Windows",
        (DoctorActionId::OpenWindowsSound, Lang::En) => "Open Windows Sound",
        (DoctorActionId::OpenWindowsBluetooth, Lang::Ru) => "Открыть Bluetooth",
        (DoctorActionId::OpenWindowsBluetooth, Lang::En) => "Open Bluetooth Settings",
        (DoctorActionId::OpenWindowsStartup, Lang::Ru) => "Открыть автозагрузку",
        (DoctorActionId::OpenWindowsStartup, Lang::En) => "Open Startup Apps",
        (DoctorActionId::OpenSteamGameProperties, Lang::Ru) => "Инструкция Steam Input",
        (DoctorActionId::OpenSteamGameProperties, Lang::En) => "Steam Input Guide",
        (DoctorActionId::FixDualSenseHapticsVolume, Lang::Ru) => "Восстановить громкость VCM",
        (DoctorActionId::FixDualSenseHapticsVolume, Lang::En) => "Restore Haptics Volume",
        (DoctorActionId::FixDualSenseMicGain, Lang::Ru) => "Исправить уровень микрофона",
        (DoctorActionId::FixDualSenseMicGain, Lang::En) => "Restore Mic Gain",
    }
}

pub fn localize_dongle_warning(lang: Lang, code: &str) -> String {
    match (code, lang) {
        ("DONGLE_LOCK_VOLUME", Lang::Ru) => {
            "lock_volume активен: адаптер ограничивает громкость динамика и VCM-хаптики".into()
        }
        ("DONGLE_LOCK_VOLUME", Lang::En) => {
            "lock_volume active: dongle clamps speaker and VCM haptics volume".into()
        }
        ("DONGLE_TRIGGER_REDUCE", Lang::Ru) => {
            "trigger_reduce активен: адаптер ослабляет усилие адаптивных курков".into()
        }
        ("DONGLE_TRIGGER_REDUCE", Lang::En) => {
            "trigger_reduce active: dongle attenuates adaptive trigger force".into()
        }
        ("DONGLE_FORCED_MIC", Lang::Ru) => "На адаптере включено принудительное переопределение микрофона".into(),
        ("DONGLE_FORCED_MIC", Lang::En) => "Forced microphone override active on dongle".into(),
        ("DONGLE_FORCED_SPEAKER", Lang::Ru) => "На адаптере включено принудительное переопределение динамика".into(),
        ("DONGLE_FORCED_SPEAKER", Lang::En) => "Forced speaker override active on dongle".into(),
        ("DONGLE_OUTDATED_FW", Lang::Ru) => {
            "Прошивка DS5Dongle < v0.8.0 (рекомендуется обновление через официальный UF2 в режиме Pico 2 W BOOTSEL)".into()
        }
        ("DONGLE_OUTDATED_FW", Lang::En) => {
            "DS5Dongle firmware < v0.8.0 (update recommended via official UF2 in Pico 2 W BOOTSEL mode)".into()
        }
        ("DONGLE_WEAK_RSSI", Lang::Ru) => {
            "Слабый сигнал радиоканала (< -78 дБм): перенесите адаптер в передний порт подальше от помех USB 3.0".into()
        }
        ("DONGLE_WEAK_RSSI", Lang::En) => {
            "Weak RF RSSI (< -78 dBm): move dongle to a front port away from USB 3.0 interference".into()
        }
        (other, _) => sanitize_ui_message(other),
    }
}

/// Outcome returned when polling a `ManagedWorker<T>` (`CONCURRENCY-012`).
pub enum WorkerPoll<T> {
    Idle,
    Running,
    Ready(T),
    Failed(String),
}

/// RAII-managed single-flight background worker (`CONCURRENCY-012`):
/// - Never detaches threads past `Drop` (signals cooperative `cancel` flag and joins cleanly).
/// - Handles thread spawn errors and `TryRecvError::Disconnected` (worker panic) so UI buttons
///   NEVER lock permanently disabled!
pub struct ManagedWorker<T> {
    rx: Option<Receiver<T>>,
    join: Option<JoinHandle<()>>,
    cancel: Arc<AtomicBool>,
}

impl<T> Default for ManagedWorker<T> {
    fn default() -> Self {
        Self {
            rx: None,
            join: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl<T: Send + 'static> ManagedWorker<T> {
    pub fn is_busy(&self) -> bool {
        self.rx.is_some()
    }

    pub fn spawn(
        &mut self,
        ctx: &egui::Context,
        thread_name: &str,
        task: impl FnOnce(Arc<AtomicBool>) -> T + Send + 'static,
    ) -> Result<(), String> {
        self.finish_and_join();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let (tx, rx) = mpsc::sync_channel(1);
        let ctx_bg = ctx.clone();
        match thread::Builder::new()
            .name(thread_name.to_string())
            .spawn(move || {
                let out = task(cancel_bg);
                let _ = tx.send(out);
                ctx_bg.request_repaint();
            }) {
            Ok(jh) => {
                self.cancel = cancel;
                self.rx = Some(rx);
                self.join = Some(jh);
                Ok(())
            }
            Err(e) => Err(sanitize_ui_message(&format!(
                "background worker spawn failed: {e}"
            ))),
        }
    }

    pub fn poll(&mut self) -> WorkerPoll<T> {
        let Some(ref rx) = self.rx else {
            return WorkerPoll::Idle;
        };
        match rx.try_recv() {
            Ok(val) => {
                self.rx = None;
                if let Some(jh) = self.join.take() {
                    let _ = jh.join();
                }
                WorkerPoll::Ready(val)
            }
            Err(TryRecvError::Empty) => WorkerPoll::Running,
            Err(TryRecvError::Disconnected) => {
                self.rx = None;
                if let Some(jh) = self.join.take() {
                    let _ = jh.join();
                }
                WorkerPoll::Failed("background task terminated unexpectedly".into())
            }
        }
    }
}

impl<T> ManagedWorker<T> {
    fn finish_and_join(&mut self) {
        self.cancel.store(true, Ordering::Release);
        self.rx = None;
        if let Some(jh) = self.join.take() {
            let _ = jh.join();
        }
    }
}

impl<T> Drop for ManagedWorker<T> {
    fn drop(&mut self) {
        self.finish_and_join();
    }
}

/// BUG-027 / BUG-029 / HW-008: Dispatches `EngineCommand::UpdateSettings` while preserving
/// active `panic_reset` disarm state or `ManualLab` trigger curves in strict FIFO order on `cmd_tx`.
pub(crate) fn dispatch_settings_preserving_safety(
    engine: &EngineHandle,
    snap: &EngineSnapshot,
    settings: AppSettings,
) {
    let was_panic = snap.active_label == "panic_reset";
    let manual_restore = if !was_panic && snap.active_source == PrioritySource::ManualLab {
        let mut cmd = ds5_protocol::reports::OutputCommand::new();
        cmd.left_trigger = Some(snap.left_trigger.clone());
        cmd.right_trigger = Some(snap.right_trigger.clone());
        cmd.allow_unofficial_triggers =
            snap.left_trigger.mode.is_unofficial() || snap.right_trigger.mode.is_unofficial();
        Some((cmd, snap.active_label.clone()))
    } else {
        None
    };
    let _ = engine.send(EngineCommand::UpdateSettings {
        settings: Box::new(settings),
        reply: None,
    });
    if was_panic {
        let mut off = ds5_protocol::reports::OutputCommand::new();
        off.left_trigger = Some(ds5_protocol::triggers::TriggerEffect::off());
        off.right_trigger = Some(ds5_protocol::triggers::TriggerEffect::off());
        off.motor_left = 0;
        off.motor_right = 0;
        off.enable_rumble = false;
        let _ = engine.send(EngineCommand::ApplyManualCommand {
            source: PrioritySource::ManualLab,
            command: Box::new(off),
            label: "panic_reset".into(),
            ttl_s: None,
            restore_previous: false,
            reply: None,
        });
    } else if let Some((cmd, label)) = manual_restore {
        let _ = engine.send(EngineCommand::ApplyManualCommand {
            source: PrioritySource::ManualLab,
            command: Box::new(cmd),
            label,
            ttl_s: None,
            restore_previous: false,
            reply: None,
        });
    }
}
