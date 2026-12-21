//! Pro Tab 9 (part 2) — Health, Jitter & Stick Circularity Lab matching `docs/screenshots/health_lab.png`:
//! Dual 36-sector circularity polar charts, Safe Actuator Bench (official 0x05/0x21 only),
//! and 1-click Zero-PII Health Passport export.

use ds5_core::{
    ActuatorBenchStep, EngineCommand, EngineHandle, EngineSnapshot, StickCircularityMetrics,
};
use egui::{CornerRadius, Pos2, RichText, Stroke, StrokeKind, Ui, Vec2};

use crate::i18n::{Lang, Tr};
use crate::theme::{Palette, card_frame, pill_badge};

pub(crate) fn draw_health_lab(
    ui: &mut Ui,
    palette: &Palette,
    lang: Lang,
    snap: &EngineSnapshot,
    engine: &EngineHandle,
    status_note: &mut String,
) {
    card_frame(palette).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(Tr::HealthLabTitle.get(lang))
                    .size(14.5)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                pill_badge(
                    ui,
                    palette.ok.gamma_multiply(0.18),
                    palette.ok,
                    "Read-Only · 0 NVS Writes · Zero-PII",
                );
            });
        });
        ui.add_space(4.0);

        ui.label(
            RichText::new(format!(
                "Poll: {:.1} Hz | p50: {} us | p95: {} us | p99: {} us | Max Jitter: {} us | BT ACL 800Hz: {:.0}%",
                snap.jitter.polling_hz,
                snap.jitter.p50_us,
                snap.jitter.p95_us,
                snap.jitter.p99_us,
                snap.jitter.max_jitter_us,
                snap.jitter.bt_acl_quantized_pct,
            ))
            .monospace()
            .size(11.0),
        );
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            draw_circularity_polar(
                ui,
                palette,
                "Left Stick (36-Sector)",
                &snap.health.left_stick,
            );
            ui.add_space(16.0);
            draw_circularity_polar(
                ui,
                palette,
                "Right Stick (36-Sector)",
                &snap.health.right_stick,
            );
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Safe Actuator Bench (0x05/0x21):");
            for (lbl, step) in [
                ("Off", ActuatorBenchStep::Off),
                ("L2 Soft", ActuatorBenchStep::L2Soft),
                ("R2 Soft", ActuatorBenchStep::R2Soft),
                ("Both Med", ActuatorBenchStep::BothMedium),
                ("Rumble L", ActuatorBenchStep::RumbleLeft),
                ("Rumble R", ActuatorBenchStep::RumbleRight),
            ] {
                if ui.small_button(lbl).clicked() {
                    let _ = engine.send(EngineCommand::RunActuatorBench { step });
                    *status_note = format!("Actuator bench: {lbl}");
                }
            }
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button(Tr::ResetCircularity.get(lang)).clicked() {
                let _ = engine.send(EngineCommand::ResetHealthBench);
                *status_note = "Circularity measurements reset".into();
            }
            if ui.button(Tr::CopyPassport.get(lang)).clicked()
                && let Ok(passport) =
                    engine.query(|reply| EngineCommand::ExportHealthPassport { reply })
            {
                ui.ctx().copy_text(passport.to_scrubbed_markdown());
                *status_note = "Zero-PII Health Passport copied to clipboard".into();
            }
        });
    });
}

fn draw_circularity_polar(
    ui: &mut Ui,
    palette: &Palette,
    title: &str,
    metrics: &StickCircularityMetrics,
) {
    ui.vertical(|ui| {
        ui.label(RichText::new(title).strong().size(12.0));
        let size = Vec2::splat(152.0);
        let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
        resp.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::Role::Image,
                true,
                format!(
                    "{title}: error {:.1}%, drift {:.3}, snapback {}",
                    metrics.avg_circularity_error_pct,
                    metrics.max_rest_drift,
                    metrics.snapback_events
                ),
            )
        });
        let painter = ui.painter_at(rect);

        painter.rect_filled(rect, CornerRadius::same(10), palette.bg_input);
        painter.rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0, palette.border),
            StrokeKind::Inside,
        );

        let center = rect.center();
        let max_r = 58.0_f32;
        painter.circle_filled(center, max_r, palette.ok.gamma_multiply(0.10));
        painter.circle_stroke(
            center,
            max_r,
            Stroke::new(1.2, palette.ok.gamma_multiply(0.6)),
        );
        painter.circle_stroke(center, max_r * 0.5, Stroke::new(0.8, palette.border));
        painter.line_segment(
            [
                Pos2::new(center.x - max_r, center.y),
                Pos2::new(center.x + max_r, center.y),
            ],
            Stroke::new(0.6, palette.border),
        );
        painter.line_segment(
            [
                Pos2::new(center.x, center.y - max_r),
                Pos2::new(center.x, center.y + max_r),
            ],
            Stroke::new(0.6, palette.border),
        );

        if !metrics.sector_max_radius.is_empty() {
            let mut pts = Vec::with_capacity(metrics.sector_max_radius.len() + 1);
            for (idx, &rad_norm) in metrics.sector_max_radius.iter().enumerate() {
                let angle = ((idx as f32) * 10.0 + 5.0).to_radians();
                let r = rad_norm.clamp(0.0, 1.15) * max_r;
                pts.push(Pos2::new(
                    center.x + angle.cos() * r,
                    center.y + angle.sin() * r,
                ));
            }
            if let Some(&first) = pts.first() {
                pts.push(first);
            }
            painter.add(egui::Shape::line(
                pts,
                Stroke::new(2.0, palette.accent_cyan),
            ));
        }
        painter.circle_filled(center, 3.5, palette.warn);

        ui.label(
            RichText::new(format!(
                "Err: {:.1}% | Drift: {:.3} | Snap: {} | {:?}",
                metrics.avg_circularity_error_pct,
                metrics.max_rest_drift,
                metrics.snapback_events,
                metrics.grade
            ))
            .size(10.5)
            .color(palette.text_muted),
        );
    });
}
