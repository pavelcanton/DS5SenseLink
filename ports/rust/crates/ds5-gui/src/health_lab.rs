//! Pro Tab 9 (part 2) — Health, Jitter & Stick Circularity Lab (`BUG-028`, `BUG-030`,
//! `CONCURRENCY-012`, `QW-UI-04`):
//! - Dual 36-sector circularity polar charts with NaN/zero-radius/duplicate-point guards,
//!   color-coded visited sectors, live stick cursor, and localized grade badges
//! - Safe Actuator Bench (official `0x05`/`0x21` only)
//! - Non-blocking async 1-click Zero-PII Health Passport export (`ManagedWorker`).

use ds5_core::{
    ActuatorBenchStep, EngineCommand, EngineHandle, EngineSnapshot, HealthGrade,
    StickCircularityMetrics,
};
use egui::{Color32, CornerRadius, Pos2, RichText, Stroke, StrokeKind, Ui, Vec2};

use crate::human_error::{ManagedWorker, WorkerPoll, localize_health_grade, sanitize_ui_message};
use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, pill_badge, show_full_width_card};

#[derive(Default)]
pub(crate) struct HealthLabState {
    passport_worker: ManagedWorker<Result<String, String>>,
}

impl HealthLabState {
    pub(crate) fn draw(
        &mut self,
        ui: &mut Ui,
        palette: &Palette,
        lang: Lang,
        snap: &EngineSnapshot,
        engine: &EngineHandle,
        status_note: &mut Option<String>,
    ) {
        match self.passport_worker.poll() {
            WorkerPoll::Ready(Ok(md)) => {
                ui.ctx().copy_text(md);
                *status_note = Some(match lang {
                    Lang::Ru => "Zero-PII Паспорт здоровья скопирован в буфер обмена".into(),
                    Lang::En => "Zero-PII Health Passport copied to clipboard".into(),
                });
            }
            WorkerPoll::Ready(Err(err)) | WorkerPoll::Failed(err) => {
                *status_note = Some(sanitize_ui_message(&err));
            }
            WorkerPoll::Idle | WorkerPoll::Running => {}
        }

        let exporting = self.passport_worker.is_busy();
        show_full_width_card(ui, palette, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(Tr::HealthLabTitle.get(lang))
                        .size(14.5)
                        .strong(),
                );
                pill_badge(
                    ui,
                    palette.ok.gamma_multiply(0.18),
                    palette.ok,
                    match lang {
                        Lang::Ru => "Только чтение · 0 записей NVS · Zero-PII",
                        Lang::En => "Read-Only · 0 NVS Writes · Zero-PII",
                    },
                );
            });
            ui.add_space(4.0);

            let hz = if snap.jitter.polling_hz.is_finite() {
                snap.jitter.polling_hz
            } else {
                0.0
            };
            let bt_pct = if snap.jitter.bt_acl_quantized_pct.is_finite() {
                snap.jitter.bt_acl_quantized_pct
            } else {
                0.0
            };
            ui.label(
                RichText::new(match lang {
                    Lang::Ru => format!(
                        "Опрос: {hz:.1} Гц | p50: {} мкс | p95: {} мкс | p99: {} мкс | Макс. джиттер: {} мкс | BT ACL 800 Гц: {bt_pct:.0}%",
                        snap.jitter.p50_us,
                        snap.jitter.p95_us,
                        snap.jitter.p99_us,
                        snap.jitter.max_jitter_us,
                    ),
                    Lang::En => format!(
                        "Poll: {hz:.1} Hz | p50: {} us | p95: {} us | p99: {} us | Max Jitter: {} us | BT ACL 800Hz: {bt_pct:.0}%",
                        snap.jitter.p50_us,
                        snap.jitter.p95_us,
                        snap.jitter.p99_us,
                        snap.jitter.max_jitter_us,
                    ),
                })
                .monospace()
                .size(11.0),
            );
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                draw_circularity_polar(
                    ui,
                    palette,
                    lang,
                    Tr::LeftStickPolarTitle.get(lang),
                    &snap.health.left_stick,
                    (snap.input.lx, snap.input.ly),
                );
                ui.add_space(16.0);
                draw_circularity_polar(
                    ui,
                    palette,
                    lang,
                    Tr::RightStickPolarTitle.get(lang),
                    &snap.health.right_stick,
                    (snap.input.rx, snap.input.ry),
                );
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(Tr::SafeActuatorBenchLabel.get(lang));
                let steps: [(&str, ActuatorBenchStep); 6] = match lang {
                    Lang::Ru => [
                        ("Выкл", ActuatorBenchStep::Off),
                        ("L2 мягко", ActuatorBenchStep::L2Soft),
                        ("R2 мягко", ActuatorBenchStep::R2Soft),
                        ("Оба сред.", ActuatorBenchStep::BothMedium),
                        ("Вибро L", ActuatorBenchStep::RumbleLeft),
                        ("Вибро R", ActuatorBenchStep::RumbleRight),
                    ],
                    Lang::En => [
                        ("Off", ActuatorBenchStep::Off),
                        ("L2 Soft", ActuatorBenchStep::L2Soft),
                        ("R2 Soft", ActuatorBenchStep::R2Soft),
                        ("Both Med", ActuatorBenchStep::BothMedium),
                        ("Rumble L", ActuatorBenchStep::RumbleLeft),
                        ("Rumble R", ActuatorBenchStep::RumbleRight),
                    ],
                };
                for (lbl, step) in steps {
                    if ui.small_button(lbl).clicked() {
                        let _ = engine.send(EngineCommand::RunActuatorBench { step });
                        *status_note = Some(match lang {
                            Lang::Ru => format!("Тест приводов: {lbl}"),
                            Lang::En => format!("Actuator bench: {lbl}"),
                        });
                    }
                }
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(Tr::ResetCircularity.get(lang))
                    .on_hover_text(match lang {
                        Lang::Ru => "Обнуляет 36-секторные замеры круглости обоих стиков",
                        Lang::En => "Clears 36-sector circularity samples for both thumbsticks",
                    })
                    .clicked()
                {
                    let _ = engine.send(EngineCommand::ResetHealthBench);
                    *status_note = Some(match lang {
                        Lang::Ru => "Замеры круглости сброшены".into(),
                        Lang::En => "Circularity measurements reset".into(),
                    });
                }
                if ui
                    .add_enabled(
                        !exporting,
                        egui::Button::new(Tr::CopyPassport.get(lang)),
                    )
                    .on_hover_text(match lang {
                        Lang::Ru => "Копирует сводку состояния геймпада без персональных данных",
                        Lang::En => "Copies a scrubbed Zero-PII Markdown health summary",
                    })
                    .clicked()
                {
                    let eng = engine.clone();
                    let _ = self
                        .passport_worker
                        .spawn(ui.ctx(), "ds5-health-passport", move |_| {
                            eng.query(|reply| EngineCommand::ExportHealthPassport { reply })
                                .map(|p| p.to_scrubbed_markdown())
                                .map_err(|e| e.to_string())
                        });
                }
                if exporting {
                    ui.spinner();
                }
            });
        });
    }
}

fn grade_color(palette: &Palette, grade: HealthGrade) -> Color32 {
    match grade {
        HealthGrade::Excellent | HealthGrade::Good => palette.ok,
        HealthGrade::Warn => palette.warn,
        HealthGrade::Degraded => palette.danger,
        HealthGrade::InsufficientData => palette.accent_cyan,
    }
}

fn draw_circularity_polar(
    ui: &mut Ui,
    palette: &Palette,
    lang: Lang,
    title: &str,
    metrics: &StickCircularityMetrics,
    live_xy: (u8, u8),
) {
    let err_pct = if metrics.avg_circularity_error_pct.is_finite() {
        metrics.avg_circularity_error_pct
    } else {
        0.0
    };
    let drift = if metrics.max_rest_drift.is_finite() {
        metrics.max_rest_drift
    } else {
        0.0
    };
    let grade_txt = localize_health_grade(lang, metrics.grade);
    let grade_col = grade_color(palette, metrics.grade);

    ui.vertical(|ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(title).strong().size(12.0));
            pill_badge(ui, grade_col.gamma_multiply(0.18), grade_col, grade_txt);
        });
        let size = Vec2::splat(156.0);
        let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
        resp.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::Role::Image,
                true,
                format!(
                    "{title}: {grade_txt}, error {err_pct:.1}%, drift {drift:.3}, snapback {}, sectors {}/36",
                    metrics.snapback_events, metrics.sectors_hit
                ),
            )
        });
        let painter = ui.painter_at(rect);

        painter.rect_filled(rect, CornerRadius::same(10), palette.bg_input);
        painter.rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0, palette.border_control),
            StrokeKind::Inside,
        );

        let center = rect.center();
        let max_r = 58.0_f32;
        painter.circle_filled(center, max_r, palette.ok.gamma_multiply(0.08));
        painter.circle_stroke(
            center,
            max_r,
            Stroke::new(1.2, palette.ok.gamma_multiply(0.65)),
        );
        painter.circle_stroke(
            center,
            max_r * 0.5,
            Stroke::new(0.8, palette.border_control.gamma_multiply(0.55)),
        );
        painter.line_segment(
            [
                Pos2::new(center.x - max_r, center.y),
                Pos2::new(center.x + max_r, center.y),
            ],
            Stroke::new(0.7, palette.border_control.gamma_multiply(0.55)),
        );
        painter.line_segment(
            [
                Pos2::new(center.x, center.y - max_r),
                Pos2::new(center.x, center.y + max_r),
            ],
            Stroke::new(0.7, palette.border_control.gamma_multiply(0.55)),
        );

        // BUG-030 / QW-UI-04: filter NaN/zero-radius sectors and deduplicate vertices so
        // `egui::Shape::line` NEVER computes 0/0 NaN normals on untested (0-radius) sticks!
        if !metrics.sector_max_radius.is_empty() {
            let n = metrics.sector_max_radius.len() as f32;
            let mut visited_pts: Vec<Pos2> = Vec::with_capacity(metrics.sector_max_radius.len() + 1);
            for (idx, &raw_rad) in metrics.sector_max_radius.iter().enumerate() {
                if !raw_rad.is_finite() || raw_rad <= 0.02 {
                    continue;
                }
                let clamped = raw_rad.clamp(0.0, 1.15);
                let angle = (((idx as f32) + 0.5) * (360.0 / n)).to_radians();
                let r = clamped * max_r;
                let pt = Pos2::new(center.x + angle.cos() * r, center.y + angle.sin() * r);
                if !pt.x.is_finite() || !pt.y.is_finite() {
                    continue;
                }
                // Color-coded sector spoke & sample dot (QW-UI-04)
                let dev = (clamped - 1.0).abs();
                let sec_col = if dev <= 0.08 {
                    palette.ok
                } else if dev <= 0.16 {
                    palette.warn
                } else {
                    palette.danger
                };
                painter.line_segment(
                    [center, pt],
                    Stroke::new(1.0, sec_col.gamma_multiply(0.35)),
                );
                painter.circle_filled(pt, 2.0, sec_col);

                if visited_pts
                    .last()
                    .is_none_or(|prev| prev.distance_sq(pt) > 0.25)
                {
                    visited_pts.push(pt);
                }
            }
            if visited_pts.len() >= 3
                && let Some(&first) = visited_pts.first()
                && visited_pts
                    .last()
                    .is_some_and(|last| last.distance_sq(first) > 0.25)
            {
                visited_pts.push(first);
            }
            if visited_pts.len() >= 2 {
                painter.add(egui::Shape::line(
                    visited_pts,
                    Stroke::new(1.8, palette.accent_cyan),
                ));
            }
        }

        // QW-UI-04: Live stick cursor position inside polar circle
        let live_nx = ((f32::from(live_xy.0) - 128.0) / 128.0).clamp(-1.0, 1.0);
        let live_ny = ((f32::from(live_xy.1) - 128.0) / 128.0).clamp(-1.0, 1.0);
        let cursor = Pos2::new(center.x + live_nx * max_r, center.y + live_ny * max_r);
        painter.line_segment(
            [center, cursor],
            Stroke::new(1.2, palette.focus_ring.gamma_multiply(0.7)),
        );
        painter.circle(
            cursor,
            4.2,
            palette.focus_ring,
            Stroke::new(1.2, Color32::WHITE),
        );

        ui.label(
            RichText::new(match lang {
                Lang::Ru => format!(
                    "Ош: {err_pct:.1}% | Дрейф: {drift:.3} | Отскок: {} | {}/36",
                    metrics.snapback_events, metrics.sectors_hit
                ),
                Lang::En => format!(
                    "Err: {err_pct:.1}% | Drift: {drift:.3} | Snap: {} | {}/36",
                    metrics.snapback_events, metrics.sectors_hit
                ),
            })
            .size(10.5)
            .color(palette.text_muted),
        );
    });
}
