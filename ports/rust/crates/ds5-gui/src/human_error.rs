//! Centralized human-readable localized error & status formatting, Zero-PII scrubbing (`SEC-011`),
//! severity-typed toast banners (`QW-UI-05`), and RAII-joined background workers (`CONCURRENCY-012`).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Component, Path};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ds5_audio::{HapticsConfig, HapticsMode};
use ds5_core::{
    AppSettings, CoreError, DynamicLightbarMode, EngineCommand, EngineHandle, EngineSnapshot,
    HealthGrade, PlaygroundOutcome, PrioritySource,
};
use ds5_doctor::{CheckStatus, DoctorActionId};
use ds5_mods::{ModCatalogEntry, ModOpErrorCode, ModsError, resolve_mod_page_url};
use ds5_overlay::OverlayError;
use ds5_protocol::recipes::DecodedRecipe;
use ds5_safety::paths::{is_windows_reserved_filename, rename_with_retry};
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::refuse_symlink_or_reparse;
use ds5_transport::ConnectionMode;
use serde_json::{Map, Value};

use crate::i18n::Lang;

const MAX_UI_MESSAGE_CHARS: usize = 320;
const MAX_BACKUP_JSON_FILE_BYTES: usize = 2 * 1024 * 1024;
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
/// normalizes non-font glyphs (`✕/○/□/△/⭐`) so egui never renders tofu, and bounds output length (`SEC-011`).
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
        match ch {
            '✕' | '✖' => out.push('×'),
            '○' => out.push('O'),
            '□' => out.push_str("[]"),
            '△' => out.push('^'),
            '⭐' | '★' => out.push('*'),
            other => out.push(other),
        }
    }
    out.trim().to_string()
}

fn is_clean_dotted_version(s: &str) -> bool {
    let body = s.strip_prefix(['v', 'V']).unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    let (numeric_part, suffix_opt) = match body.split_once('-') {
        Some((num, suf)) => (num, Some(suf)),
        None => (body, None),
    };
    let segs: Vec<&str> = numeric_part.split('.').collect();
    if !(2..=4).contains(&segs.len()) {
        return false;
    }
    if !segs
        .iter()
        .all(|seg| !seg.is_empty() && seg.len() <= 8 && seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some(suf) = suffix_opt
        && (suf.is_empty()
            || !suf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return false;
    }
    true
}

/// Sanitizes a catalog/manifest version string without letting IPv4 PII redaction mangle
/// 4-part dotted numeric versions like `"1.4.5.2"` into `"<ip>"` (`SEC-011`).
pub fn sanitize_version_label(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let trimmed = clean.trim();
    if is_clean_dotted_version(trimmed) {
        trimmed.to_string()
    } else {
        sanitize_ui_message(trimmed)
    }
}

/// Normalizes a DS5Dongle firmware version string to a single leading `"v"` (`"v0.8.0"`, never `"vv0.8.0"`).
pub fn format_dongle_firmware(raw_version: &str) -> String {
    let clean = sanitize_version_label(raw_version);
    let trimmed = clean.trim_start_matches(['v', 'V']).trim();
    if trimmed.is_empty() {
        "RO".to_string()
    } else {
        format!("v{trimmed}")
    }
}

/// Resolves and strictly validates an external HTTPS mod page URL (`github.com` / `nexusmods.com`)
/// before passing it to the OS browser launcher.
pub fn validated_mod_page_url(entry: &ModCatalogEntry) -> Option<String> {
    let url = resolve_mod_page_url(entry)?;
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || !trimmed.starts_with("https://")
        || trimmed.contains('\\')
        || !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return None;
    }
    let after_scheme = &trimmed["https://".len()..];
    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.contains('@') || authority.contains(':') {
        return None;
    }
    let host_lc = authority.to_ascii_lowercase();
    if matches!(
        host_lc.as_str(),
        "www.nexusmods.com" | "nexusmods.com" | "github.com"
    ) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Builds a full DSB1 / DSB2 `DecodedRecipe` from the live `EngineSnapshot` including active
/// profile LED/audio flags (`player_leds`, `mute_led`, `preserve_audio_haptics`, mixer extras)
/// and DSB2 `v2_overrides` (`lm`, `td`, `rt`, `hd`) whenever active.
pub fn build_full_recipe_from_snapshot(snap: &EngineSnapshot) -> DecodedRecipe {
    let active_prof = snap
        .profiles
        .iter()
        .find(|p| p.id == snap.selected_profile_id);

    let raw_name = active_prof
        .map(|p| p.name.as_str())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or(&snap.selected_profile_id);
    let clean_name: String = raw_name
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    let name = if clean_name.trim().is_empty() {
        "Shared Recipe".to_string()
    } else {
        clean_name
    };
    let description: String = active_prof
        .map(|p| p.description.as_str())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect();

    let mut extras = BTreeMap::new();
    let (player_leds, mute_led, preserve_audio_haptics) = if let Some(prof) = active_prof {
        if let Some(v) = prof.speaker_volume {
            extras.insert("speaker_volume".into(), i64::from(v));
        }
        if let Some(v) = prof.headphone_volume {
            extras.insert("headphone_volume".into(), i64::from(v.min(127)));
        }
        if let Some(v) = prof.mic_volume {
            extras.insert("mic_volume".into(), i64::from(v.min(64)));
        }
        if let Some(v) = prof.audio_control {
            extras.insert("audio_control".into(), i64::from(v));
        }
        if let Some(v) = prof.audio_control2 {
            extras.insert("audio_control2".into(), i64::from(v));
        }
        if let Some(v) = prof.led_brightness {
            extras.insert("led_brightness".into(), i64::from(v.min(2)));
        }
        if let Some(v) = prof.motor_power_reduction {
            extras.insert("motor_power_reduction".into(), i64::from(v));
        }
        (
            prof.player_leds.min(0x1F),
            prof.mute_led.min(2),
            prof.preserve_audio_haptics,
        )
    } else {
        (0x04, 0, true)
    };

    let mut v2_overrides = BTreeMap::new();

    if snap.led_mode != DynamicLightbarMode::Static {
        let lm = match snap.led_mode {
            DynamicLightbarMode::Static => "static",
            DynamicLightbarMode::Battery => "battery",
            DynamicLightbarMode::AudioPulse => "audio_pulse",
            DynamicLightbarMode::TriggerHeat => "trigger_heat",
            DynamicLightbarMode::Rainbow => "rainbow",
        };
        v2_overrides.insert("lm".into(), Value::String(lm.into()));
    }

    if snap.detents_config.enabled {
        let mut td = Map::new();
        td.insert("en".into(), Value::Bool(true));
        let mut valid_stops: Vec<u8> = Vec::new();
        for &stop in &snap.detents_config.stops {
            if (16..=245).contains(&stop)
                && valid_stops
                    .last()
                    .is_none_or(|&prev| stop >= prev.saturating_add(12))
            {
                valid_stops.push(stop);
                if valid_stops.len() >= 8 {
                    break;
                }
            }
        }
        if !valid_stops.is_empty() {
            td.insert(
                "dp".into(),
                Value::Array(valid_stops.into_iter().map(Value::from).collect()),
            );
        }
        if snap.detents_config.intensity.is_finite() {
            let st = f64::from(snap.detents_config.intensity).clamp(0.05, 1.0);
            td.insert("st".into(), Value::from(st));
        }
        v2_overrides.insert("td".into(), Value::Object(td));
    }

    if snap.reactive_config.enabled {
        let mut rt = Map::new();
        rt.insert("en".into(), Value::Bool(true));
        rt.insert(
            "lt".into(),
            Value::from(snap.reactive_config.ads_l2_threshold.clamp(20, 250)),
        );
        rt.insert(
            "dm".into(),
            Value::String(
                if snap.reactive_config.r2_hip_strength == 0 {
                    "off"
                } else {
                    "inherit"
                }
                .into(),
            ),
        );
        if snap.reactive_config.min_bt_interval_s.is_finite() {
            rt.insert(
                "iv".into(),
                Value::from(snap.reactive_config.min_bt_interval_s.clamp(0.10, 2.0)),
            );
        }
        v2_overrides.insert("rt".into(), Value::Object(rt));
    }

    let def_h = HapticsConfig::default();
    let cur_h = &snap.settings.haptics;
    let mut hd = Map::new();
    if cur_h.crossover_hz.is_finite() && (cur_h.crossover_hz - def_h.crossover_hz).abs() > 1e-3 {
        hd.insert("ch".into(), Value::from(cur_h.crossover_hz.clamp(40.0, 500.0)));
    }
    if cur_h.haptics_gain.is_finite() && (cur_h.haptics_gain - def_h.haptics_gain).abs() > 1e-3 {
        hd.insert("hg".into(), Value::from(cur_h.haptics_gain.clamp(0.0, 4.0)));
    }
    if cur_h.speaker_passthrough_gain.is_finite()
        && (cur_h.speaker_passthrough_gain - def_h.speaker_passthrough_gain).abs() > 1e-3
    {
        hd.insert(
            "sp".into(),
            Value::from(cur_h.speaker_passthrough_gain.clamp(0.0, 16.0)),
        );
    }
    if cur_h.rumble_vcm_gain.is_finite()
        && (cur_h.rumble_vcm_gain - def_h.rumble_vcm_gain).abs() > 1e-3
    {
        hd.insert(
            "rv".into(),
            Value::from(cur_h.rumble_vcm_gain.clamp(0.0, 16.0)),
        );
    }
    if cur_h.audio_to_haptics_enabled != def_h.audio_to_haptics_enabled {
        hd.insert("ae".into(), Value::Bool(cur_h.audio_to_haptics_enabled));
    }
    if cur_h.rumble_to_vcm_enabled != def_h.rumble_to_vcm_enabled {
        hd.insert("re".into(), Value::Bool(cur_h.rumble_to_vcm_enabled));
    }
    if cur_h.haptics_mode != def_h.haptics_mode {
        let hm = match cur_h.haptics_mode {
            HapticsMode::Standard => "standard",
            HapticsMode::TransientCenterDuck => "transient_center_duck",
        };
        hd.insert("hm".into(), Value::String(hm.into()));
    }
    if cur_h.center_duck_strength.is_finite()
        && (cur_h.center_duck_strength - def_h.center_duck_strength).abs() > 1e-3
    {
        hd.insert(
            "cd".into(),
            Value::from(cur_h.center_duck_strength.clamp(0.0, 1.0)),
        );
    }
    if cur_h.transient_boost.is_finite()
        && (cur_h.transient_boost - def_h.transient_boost).abs() > 1e-3
    {
        hd.insert(
            "tb".into(),
            Value::from(cur_h.transient_boost.clamp(0.0, 2.0)),
        );
    }
    if !hd.is_empty() {
        v2_overrides.insert("hd".into(), Value::Object(hd));
    }

    let schema_version = if v2_overrides.is_empty() { 1 } else { 2 };
    DecodedRecipe {
        name,
        description,
        left_trigger: snap.left_trigger.clone(),
        right_trigger: snap.right_trigger.clone(),
        lightbar_rgb: snap.lightbar_rgb,
        player_leds,
        mute_led,
        preserve_audio_haptics,
        extras,
        v2_overrides,
        schema_version,
    }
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
                (ModOpErrorCode::DependencyCycle, Lang::Ru) => {
                    format!("Обнаружен цикл зависимостей модов: {detail}")
                }
                (ModOpErrorCode::DependencyCycle, Lang::En) => {
                    format!("Mod dependency cycle detected: {detail}")
                }
                (ModOpErrorCode::BundleTooLarge, Lang::Ru) => {
                    format!("Пакет модов превышает лимит шагов: {detail}")
                }
                (ModOpErrorCode::BundleTooLarge, Lang::En) => {
                    format!("Mod bundle exceeds step limit: {detail}")
                }
                (ModOpErrorCode::ManualStepRequired, Lang::Ru) => {
                    format!("Требуется ручная загрузка шага (NexusMods / manual): {detail}")
                }
                (ModOpErrorCode::ManualStepRequired, Lang::En) => {
                    format!("Manual download step required (NexusMods / manual): {detail}")
                }
                (ModOpErrorCode::BundleInstallFailed, Lang::Ru) => {
                    format!("Установка пакета прервана (выполнен откат): {detail}")
                }
                (ModOpErrorCode::BundleInstallFailed, Lang::En) => {
                    format!("Bundle install failed (rollback attempted): {detail}")
                }
                (_, Lang::Ru) => format!("Операция Mod Hub отклонена: {detail}"),
                (_, Lang::En) => format!("Mod Hub operation rejected: {detail}"),
            }
        }
        ModsError::DependencyCycle(cycle) => {
            let joined = sanitize_ui_message(&cycle.join(" -> "));
            match lang {
                Lang::Ru => format!("Цикл зависимостей в каталоге модов: {joined}"),
                Lang::En => format!("Dependency cycle in mod catalog: {joined}"),
            }
        }
        ModsError::BundleInstallFailed(report) => {
            let clean_cause = sanitize_ui_message(&report.cause);
            let clean_mod = sanitize_ui_message(&report.failed_mod_id);
            match lang {
                Lang::Ru => format!(
                    "Ошибка шага {} («{clean_mod}»): {clean_cause} (откачено: {})",
                    report.step_index.saturating_add(1),
                    report.rolled_back_mod_ids.len()
                ),
                Lang::En => format!(
                    "Bundle step {} ('{clean_mod}') failed: {clean_cause} (rolled back: {})",
                    report.step_index.saturating_add(1),
                    report.rolled_back_mod_ids.len()
                ),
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

pub fn write_bounded_backup_json(path: &Path, json: &str, lang: Lang) -> Result<String, String> {
    static BACKUP_WRITE_NONCE: AtomicU64 = AtomicU64::new(1);

    if json.len() > MAX_BACKUP_JSON_FILE_BYTES {
        return Err(match lang {
            Lang::Ru => "Резервная копия JSON превышает лимит безопасности 2 МБ".to_string(),
            Lang::En => "Backup JSON exceeds 2 MiB safety limit".to_string(),
        });
    }
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.contains('\0')) {
        return Err(match lang {
            Lang::Ru => "Некорректный путь для сохранения резервной копии".to_string(),
            Lang::En => "Invalid backup destination path".to_string(),
        });
    }
    let Some(leaf_raw) = path.file_name().and_then(|s| s.to_str()) else {
        return Err(match lang {
            Lang::Ru => "Некорректное имя файла резервной копии".to_string(),
            Lang::En => "Invalid backup destination filename".to_string(),
        });
    };
    if is_windows_reserved_filename(leaf_raw)
        || path.components().any(|comp| {
            matches!(comp, Component::Normal(seg) if is_windows_reserved_filename(&seg.to_string_lossy()))
        })
    {
        return Err(match lang {
            Lang::Ru => "Зарезервированное имя устройства Windows запрещено".to_string(),
            Lang::En => "Refusing Windows reserved device filename for backup JSON".to_string(),
        });
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        refuse_symlink_or_reparse(parent).map_err(|e| sanitize_ui_message(&e.to_string()))?;
    }
    // Unconditional symlink/reparse check so dangling symlinks are always refused.
    refuse_symlink_or_reparse(path).map_err(|e| sanitize_ui_message(&e.to_string()))?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(match lang {
                    Lang::Ru => "Запись резервной копии по символьной ссылке запрещена".to_string(),
                    Lang::En => "Refusing to write backup JSON through a symlink".to_string(),
                });
            }
            if !meta.is_file() {
                return Err(match lang {
                    Lang::Ru => "Выбранный путь не является обычным файлом".to_string(),
                    Lang::En => "Selected backup destination is not a regular file".to_string(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(sanitize_ui_message(&e.to_string())),
    }

    let pid = std::process::id();
    let seq = BACKUP_WRITE_NONCE.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".ds5_backup.{pid}.{seq}.tmp"));
    refuse_symlink_or_reparse(&tmp_path).map_err(|e| sanitize_ui_message(&e.to_string()))?;

    let mut fh = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| sanitize_ui_message(&e.to_string()))?;
    if let Err(e) = fh.write_all(json.as_bytes()).and_then(|()| fh.sync_all()) {
        drop(fh);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(sanitize_ui_message(&e.to_string()));
    }
    drop(fh);

    if let Err(e) = refuse_symlink_or_reparse(path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(sanitize_ui_message(&e.to_string()));
    }
    if let Err(e) = rename_with_retry(&tmp_path, path, 6) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(sanitize_ui_message(&e.to_string()));
    }
    Ok(sanitize_ui_message(leaf_raw))
}

pub(crate) fn read_bounded_backup_json(path: &Path, lang: Lang) -> Result<(String, String), String> {
    refuse_symlink_or_reparse(path).map_err(|e| sanitize_ui_message(&e.to_string()))?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| sanitize_ui_message(&e.to_string()))?;
    if !meta.is_file() {
        return Err(match lang {
            Lang::Ru => "Выбранный путь не является файлом".to_string(),
            Lang::En => "Selected path is not a regular file".to_string(),
        });
    }
    if meta.len() > MAX_BACKUP_JSON_FILE_BYTES as u64 {
        return Err(match lang {
            Lang::Ru => "Файл резервной копии превышает лимит безопасности 2 МБ".to_string(),
            Lang::En => "Backup JSON file exceeds 2 MiB safety limit".to_string(),
        });
    }
    let file = std::fs::File::open(path).map_err(|e| sanitize_ui_message(&e.to_string()))?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take((MAX_BACKUP_JSON_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| sanitize_ui_message(&e.to_string()))?;
    if buf.len() > MAX_BACKUP_JSON_FILE_BYTES {
        return Err(match lang {
            Lang::Ru => "Файл резервной копии превышает лимит безопасности 2 МБ".to_string(),
            Lang::En => "Backup JSON file exceeds 2 MiB safety limit".to_string(),
        });
    }
    let text = String::from_utf8(buf).map_err(|_| match lang {
        Lang::Ru => "Файл .json содержит некорректную кодировку UTF-8".to_string(),
        Lang::En => "Backup .json file is not valid UTF-8".to_string(),
    })?;
    let leaf = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("backup.json");
    Ok((text, sanitize_ui_message(leaf)))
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
