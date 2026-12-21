//! GPU-accelerated curved Bezier DualSense vector silhouette (matching docs/screenshots/*.png),
//! pixel-grid snapped strokes, WCAG 2.2 Light/Dark contrast fills (QW-UI-03), AccessKit UIA
//! annotations, 3D Mahony AHRS horizon, and miniature preset force-curve sparklines.

use ds5_protocol::reports::InputState;
use ds5_transport::JitterSnapshot;
use egui::epaint::{CubicBezierShape, PathShape};
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};

use crate::theme::Palette;

fn snap_px(v: f32, ppp: f32) -> f32 {
    (v * ppp).round() / ppp
}

fn snap_pos(p: Pos2, ppp: f32) -> Pos2 {
    Pos2::new(snap_px(p.x, ppp), snap_px(p.y, ppp))
}

/// Renders the smooth curved two-tone DualSense vector silhouette with live controls & AccessKit UIA.
pub(crate) fn draw_dualsense_widget(
    ui: &mut egui::Ui,
    palette: &Palette,
    input: &InputState,
    lightbar_rgb: [u8; 3],
    jitter: &JitterSnapshot,
    connected: bool,
    compact_height: f32,
) {
    let bat_txt = if connected {
        format!("{}%", input.battery_percent)
    } else {
        "—".to_string()
    };
    let desired = Vec2::new(ui.available_width().max(240.0), compact_height);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::hover());
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Image,
            true,
            format!(
                "DualSense controller live telemetry: L2 {}%, R2 {}%, Battery {}",
                (f32::from(input.l2) / 2.55).round() as u8,
                (f32::from(input.r2) / 2.55).round() as u8,
                bat_txt
            ),
        )
    });

    let p = ui.painter_at(rect);
    let ppp = ui.ctx().pixels_per_point().max(1.0);

    // Outer recessed showcase canvas (high-contrast Light frame vs white shell, QW-UI-03)
    p.rect(
        rect,
        CornerRadius::same(12),
        if palette.is_light {
            Color32::from_rgb(220, 228, 240)
        } else {
            Color32::from_rgb(8, 13, 24)
        },
        Stroke::new(
            1.2,
            if palette.is_light {
                Color32::from_rgb(71, 85, 105)
            } else {
                palette.border
            },
        ),
        StrokeKind::Inside,
    );

    let cx = rect.center().x;
    let cy = rect.center().y + 10.0;
    let scale = (rect.width() / 460.0).min(rect.height() / 240.0);
    let pt = |dx: f32, dy: f32| snap_pos(Pos2::new(cx + dx * scale, cy + dy * scale), ppp);
    let r = |val: f32| val * scale;

    // L2 (cyan/blue) & R2 (rose/crimson) shoulder trigger bars above shoulders (QW-UI-03 contrast)
    draw_shoulder_trigger(
        &p,
        palette,
        ShoulderBarSpec {
            center: pt(-114.0, -90.0),
            width: r(82.0),
            height: r(13.0),
            label: "L2",
            value: input.l2,
            fill_col: palette.ds_l2_fill,
        },
    );
    draw_shoulder_trigger(
        &p,
        palette,
        ShoulderBarSpec {
            center: pt(114.0, -90.0),
            width: r(82.0),
            height: r(13.0),
            label: "R2",
            value: input.r2,
            fill_col: palette.ds_r2_fill,
        },
    );

    // L1 / R1 sleek curved shoulder bumpers
    let l1 = (input.buttons_1 & 0x01) != 0;
    let r1 = (input.buttons_1 & 0x02) != 0;
    for (x_off, pressed, col) in [
        (-102.0, l1, palette.ds_l2_fill),
        (102.0, r1, palette.ds_r2_fill),
    ] {
        p.rect(
            Rect::from_center_size(pt(x_off, -73.0), Vec2::new(r(62.0), r(9.0))),
            CornerRadius::same(4),
            if pressed { col } else { palette.ds_shell_dark },
            Stroke::new(1.1, palette.border),
            StrokeKind::Inside,
        );
    }

    // Smooth curved DualSense outer shell polygon (ergonomic PS5 contour matching docs/screenshots)
    let shell_pts = [
        pt(-108.0, -64.0),
        pt(-52.0, -68.0),
        pt(52.0, -68.0),
        pt(108.0, -64.0),
        pt(138.0, -48.0),
        pt(154.0, -14.0),
        pt(164.0, 38.0),
        pt(162.0, 74.0),
        pt(146.0, 94.0),
        pt(122.0, 94.0),
        pt(102.0, 68.0),
        pt(82.0, 40.0),
        pt(48.0, 36.0),
        pt(-48.0, 36.0),
        pt(-82.0, 40.0),
        pt(-102.0, 68.0),
        pt(-122.0, 94.0),
        pt(-146.0, 94.0),
        pt(-162.0, 74.0),
        pt(-164.0, 38.0),
        pt(-154.0, -14.0),
        pt(-138.0, -48.0),
    ];
    p.add(PathShape::convex_polygon(
        shell_pts[0..4].to_vec(),
        palette.ds_shell_light,
        Stroke::NONE,
    ));
    // Closed organic outline + smooth Bezier grip flanks (WCAG 2.2 >= 3:1 shell border in Light & Dark)
    let shell_stroke = Stroke::new(
        1.8,
        if palette.is_light {
            Color32::from_rgb(71, 85, 105)
        } else {
            Color32::from_rgb(100, 116, 139) // #64748B (4.16:1 on #080D18 dark showcase canvas)
        },
    );
    // Left grip + body filled cleanly via 3 overlapping rounded sections
    p.add(PathShape::closed_line(shell_pts.to_vec(), Stroke::NONE));
    // Fill main upper body & lower curved grips without concave polygon triangulation artifacts
    p.rect_filled(
        Rect::from_min_max(pt(-132.0, -65.0), pt(132.0, 34.0)),
        CornerRadius::same(r(34.0).clamp(8.0, 44.0) as u8),
        palette.ds_shell_light,
    );
    for sign in [-1.0_f32, 1.0_f32] {
        let grip = vec![
            pt(sign * 96.0, -34.0),
            pt(sign * 144.0, -28.0),
            pt(sign * 162.0, 42.0),
            pt(sign * 150.0, 88.0),
            pt(sign * 124.0, 92.0),
            pt(sign * 92.0, 48.0),
        ];
        p.add(PathShape::convex_polygon(
            grip,
            palette.ds_shell_light,
            Stroke::NONE,
        ));
        p.circle_filled(pt(sign * 136.0, 76.0), r(20.0), palette.ds_shell_light);
        // Stroke inner & bottom rounded grip contour without an interior circle seam.
        p.line_segment(
            [pt(sign * 92.0, 48.0), pt(sign * 124.0, 92.0)],
            shell_stroke,
        );
        p.add(CubicBezierShape::from_points_stroke(
            [
                pt(sign * 124.0, 92.0),
                pt(sign * 134.0, 98.0),
                pt(sign * 144.0, 96.0),
                pt(sign * 148.0, 90.0),
            ],
            false,
            Color32::TRANSPARENT,
            shell_stroke,
        ));
    }

    // Two-tone black lower center faceplate (iconic PS5 DualSense styling!)
    let lower_trim = vec![
        pt(-86.0, 4.0),
        pt(86.0, 4.0),
        pt(96.0, 38.0),
        pt(66.0, 42.0),
        pt(-66.0, 42.0),
        pt(-96.0, 38.0),
    ];
    p.add(PathShape::convex_polygon(
        lower_trim,
        palette.ds_shell_dark,
        Stroke::new(1.0, palette.border),
    ));

    // Smooth Bezier outer contour lines for true PS5 curves
    let left_arc = CubicBezierShape::from_points_stroke(
        [
            pt(-108.0, -64.0),
            pt(-158.0, -56.0),
            pt(-172.0, 28.0),
            pt(-148.0, 90.0),
        ],
        false,
        Color32::TRANSPARENT,
        shell_stroke,
    );
    let right_arc = CubicBezierShape::from_points_stroke(
        [
            pt(108.0, -64.0),
            pt(158.0, -56.0),
            pt(172.0, 28.0),
            pt(148.0, 90.0),
        ],
        false,
        Color32::TRANSPARENT,
        shell_stroke,
    );
    p.add(left_arc);
    p.add(right_arc);
    p.line_segment([pt(-108.0, -64.0), pt(108.0, -64.0)], shell_stroke);

    // Trapezoidal Touchpad + Glowing PS5 Lightbar flanking strips
    let lb_color = Color32::from_rgb(lightbar_rgb[0], lightbar_rgb[1], lightbar_rgb[2]);
    let tp_pressed = (input.buttons_2 & 0x02) != 0;
    let tp_poly = vec![
        pt(-60.0, -62.0),
        pt(60.0, -62.0),
        pt(52.0, -8.0),
        pt(-52.0, -8.0),
    ];
    p.add(PathShape::convex_polygon(
        tp_poly,
        if tp_pressed {
            lb_color.gamma_multiply(0.35)
        } else if palette.is_light {
            Color32::from_rgb(248, 250, 252)
        } else {
            Color32::from_rgb(16, 24, 42)
        },
        Stroke::new(1.1, palette.border),
    ));
    // Glowing DualSense lightbar edge lines along touchpad flanks
    p.line_segment(
        [pt(-62.0, -60.0), pt(-54.0, -10.0)],
        Stroke::new(3.0, lb_color),
    );
    p.line_segment(
        [pt(62.0, -60.0), pt(54.0, -10.0)],
        Stroke::new(3.0, lb_color),
    );
    // Player LED dots along bottom of touchpad
    for i in 0..5 {
        let dx = -16.0 + (i as f32) * 8.0;
        let lit = i == 2;
        p.circle_filled(
            pt(dx, -13.0),
            r(1.8),
            if lit {
                lb_color
            } else {
                palette.text_muted.gamma_multiply(0.4)
            },
        );
    }

    // Live 2-finger touch contacts inside touchpad
    let tp_bounds = Rect::from_min_max(pt(-54.0, -60.0), pt(54.0, -12.0));
    for touch in [input.touch_0, input.touch_1] {
        if touch.active {
            let nx = (f32::from(touch.x) / 1920.0).clamp(0.0, 1.0);
            let ny = (f32::from(touch.y) / 1080.0).clamp(0.0, 1.0);
            let pos = Pos2::new(
                tp_bounds.left() + nx * tp_bounds.width(),
                tp_bounds.top() + ny * tp_bounds.height(),
            );
            p.circle_filled(pos, r(4.5), palette.accent_cyan);
        }
    }

    // D-Pad cross (high-contrast idle fill in Light theme, QW-UI-03)
    draw_dpad(&p, palette, pt(-104.0, -24.0), r(10.5), input.dpad);

    // PlayStation geometric Face Buttons (△ ○ × □)
    draw_face_buttons(
        &p,
        palette,
        pt(104.0, -24.0),
        r(20.0),
        r(9.5),
        input.buttons_0,
    );

    // Analog sticks inside lower two-tone section
    let l3 = (input.buttons_1 & 0x40) != 0;
    let r3 = (input.buttons_1 & 0x80) != 0;
    draw_stick(
        &p,
        palette,
        pt(-48.0, 22.0),
        r(22.0),
        input.lx,
        input.ly,
        l3,
    );
    draw_stick(&p, palette, pt(48.0, 22.0), r(22.0), input.rx, input.ry, r3);

    // PS button & Mute LED bar
    let ps_pressed = (input.buttons_2 & 0x01) != 0;
    let mute_pressed = (input.buttons_2 & 0x04) != 0;
    p.circle(
        pt(0.0, 16.0),
        r(6.5),
        if ps_pressed {
            palette.accent_blue
        } else {
            palette.bg_elevated
        },
        Stroke::new(1.1, palette.accent_cyan.gamma_multiply(0.7)),
    );
    p.rect(
        Rect::from_center_size(pt(0.0, 31.0), Vec2::new(r(16.0), r(4.5))),
        CornerRadius::same(2),
        if mute_pressed || input.mic_muted {
            palette.warn
        } else {
            palette.border
        },
        Stroke::NONE,
        StrokeKind::Inside,
    );

    // Compact bottom telemetry caption
    let telem = if jitter.sample_count > 0 {
        format!(
            "{:.0} Hz · p99 {} us · Bat {}",
            jitter.polling_hz, jitter.p99_us, bat_txt
        )
    } else {
        format!(
            "L2: {}% · R2: {}% · Bat: {}",
            (f32::from(input.l2) / 2.55).round() as u8,
            (f32::from(input.r2) / 2.55).round() as u8,
            bat_txt
        )
    };
    p.text(
        Pos2::new(rect.center().x, rect.bottom() - 10.0),
        Align2::CENTER_CENTER,
        telem,
        FontId::monospace(10.5),
        palette.text_muted,
    );
}

struct ShoulderBarSpec<'a> {
    center: Pos2,
    width: f32,
    height: f32,
    label: &'a str,
    value: u8,
    fill_col: Color32,
}

fn draw_shoulder_trigger(p: &egui::Painter, palette: &Palette, spec: ShoulderBarSpec<'_>) {
    let outer = Rect::from_center_size(spec.center, Vec2::new(spec.width, spec.height));
    p.rect(
        outer,
        CornerRadius::same(5),
        palette.bg_input,
        Stroke::new(1.0, palette.border),
        StrokeKind::Inside,
    );
    let frac = f32::from(spec.value) / 255.0;
    if frac > 0.01 {
        let fill_rect = Rect::from_min_size(
            outer.min,
            Vec2::new((outer.width() * frac).max(6.0), outer.height()),
        );
        p.rect_filled(fill_rect, CornerRadius::same(5), spec.fill_col);
    }
    p.text(
        Pos2::new(outer.center().x, outer.top() - 7.5),
        Align2::CENTER_CENTER,
        format!("{} {}%", spec.label, (frac * 100.0).round() as u8),
        FontId::monospace(9.5),
        palette.text_primary,
    );
}

fn draw_face_buttons(
    p: &egui::Painter,
    palette: &Palette,
    center: Pos2,
    step: f32,
    rad: f32,
    buttons_0: u8,
) {
    let defs = [
        (
            Vec2::new(0.0, -step),
            0u8,
            (buttons_0 & 0x80) != 0,
            Color32::from_rgb(52, 211, 153),
        ),
        (
            Vec2::new(step, 0.0),
            1u8,
            (buttons_0 & 0x40) != 0,
            Color32::from_rgb(248, 113, 113),
        ),
        (
            Vec2::new(0.0, step),
            2u8,
            (buttons_0 & 0x20) != 0,
            Color32::from_rgb(56, 189, 248),
        ),
        (
            Vec2::new(-step, 0.0),
            3u8,
            (buttons_0 & 0x10) != 0,
            Color32::from_rgb(244, 114, 182),
        ),
    ];
    for (off, shape_id, pressed, col) in defs {
        let pos = center + off;
        let bg = if pressed { col } else { palette.ds_shell_dark };
        let fg = if pressed { Color32::BLACK } else { col };
        p.circle(pos, rad, bg, Stroke::new(1.2, col));
        let s = rad * 0.48;
        let st = Stroke::new(1.4, fg);
        match shape_id {
            0 => {
                // Triangle △
                let pts = [
                    Pos2::new(pos.x, pos.y - s),
                    Pos2::new(pos.x + s, pos.y + s * 0.8),
                    Pos2::new(pos.x - s, pos.y + s * 0.8),
                ];
                p.add(PathShape::closed_line(pts.to_vec(), st));
            }
            1 => {
                // Circle ○
                p.circle_stroke(pos, s * 0.9, st);
            }
            2 => {
                // Cross ×
                p.line_segment([pos + Vec2::new(-s, -s), pos + Vec2::new(s, s)], st);
                p.line_segment([pos + Vec2::new(s, -s), pos + Vec2::new(-s, s)], st);
            }
            _ => {
                // Square □
                p.rect_stroke(
                    Rect::from_center_size(pos, Vec2::splat(s * 1.6)),
                    CornerRadius::ZERO,
                    st,
                    StrokeKind::Inside,
                );
            }
        }
    }
}

fn draw_stick(
    p: &egui::Painter,
    palette: &Palette,
    center: Pos2,
    radius: f32,
    x: u8,
    y: u8,
    pressed: bool,
) {
    p.circle(
        center,
        radius,
        Color32::from_rgb(18, 25, 40),
        Stroke::new(
            1.4,
            if pressed {
                palette.accent_cyan
            } else {
                palette.border
            },
        ),
    );
    let nx = (f32::from(x) - 128.0) / 128.0;
    let ny = (f32::from(y) - 128.0) / 128.0;
    let dot = Pos2::new(
        center.x + nx * (radius * 0.58),
        center.y + ny * (radius * 0.58),
    );
    p.circle_filled(
        dot,
        radius * 0.42,
        if pressed {
            palette.accent_cyan
        } else {
            palette.accent_blue
        },
    );
}

fn draw_dpad(p: &egui::Painter, palette: &Palette, center: Pos2, sz: f32, dpad: u8) {
    let dirs = [
        (Vec2::new(0.0, -sz * 1.25), matches!(dpad, 0 | 1 | 7)),
        (Vec2::new(sz * 1.25, 0.0), matches!(dpad, 1..=3)),
        (Vec2::new(0.0, sz * 1.25), matches!(dpad, 3..=5)),
        (Vec2::new(-sz * 1.25, 0.0), matches!(dpad, 5..=7)),
    ];
    for (off, active) in dirs {
        p.rect(
            Rect::from_center_size(center + off, Vec2::splat(sz * 1.05)),
            CornerRadius::same(3),
            if active {
                palette.ds_l2_fill
            } else {
                palette.ds_dpad_idle
            },
            Stroke::new(1.0, palette.border),
            StrokeKind::Inside,
        );
    }
}

/// Miniature 10-zone sparkline rendered inside Simple Mode preset cards matching `easy_mode_*.png`.
pub(crate) fn draw_preset_sparkline(
    ui: &mut egui::Ui,
    palette: &Palette,
    l2_curve: &[f32; 10],
    r2_curve: &[f32; 10],
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(96.0, 22.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let map_pts = |curve: &[f32; 10]| -> Vec<Pos2> {
        curve
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let x = rect.left() + (i as f32 / 9.0) * rect.width();
                let y = rect.bottom() - 2.0 - (v.clamp(0.0, 8.0) / 8.0) * (rect.height() - 4.0);
                Pos2::new(x, y)
            })
            .collect()
    };
    painter.add(egui::Shape::line(
        map_pts(l2_curve),
        Stroke::new(1.6, palette.ds_l2_fill),
    ));
    painter.add(egui::Shape::line(
        map_pts(r2_curve),
        Stroke::new(1.6, palette.ds_r2_fill),
    ));
}

/// Compact live 3D Gyro / Mahony AHRS artificial horizon gauge.
pub(crate) fn draw_gyro_tilt_horizon(ui: &mut egui::Ui, palette: &Palette, euler_deg: [f32; 3]) {
    let [roll, pitch, yaw] = euler_deg;
    let size = Vec2::new(148.0, 114.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter_at(rect);

    p.rect_filled(rect, CornerRadius::same(10), palette.bg_elevated);
    p.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, palette.border),
        StrokeKind::Inside,
    );

    let center = Pos2::new(rect.center().x, rect.top() + 46.0);
    let rad = 32.0_f32;
    p.circle_stroke(center, rad, Stroke::new(1.2, palette.border));

    let roll_r = roll.to_radians();
    let pitch_off = (pitch / 45.0).clamp(-1.0, 1.0) * (rad * 0.65);
    let dx = roll_r.cos() * (rad - 4.0);
    let dy = roll_r.sin() * (rad - 4.0);
    p.line_segment(
        [
            Pos2::new(center.x - dx, center.y - dy + pitch_off),
            Pos2::new(center.x + dx, center.y + dy + pitch_off),
        ],
        Stroke::new(2.0, palette.accent_cyan),
    );
    p.circle_filled(center, 3.0, palette.accent_blue);

    p.text(
        Pos2::new(rect.center().x, rect.bottom() - 13.0),
        Align2::CENTER_CENTER,
        format!("R:{roll:+.0} P:{pitch:+.0} Y:{yaw:+.0}"),
        FontId::monospace(9.5),
        palette.text_muted,
    );
}
