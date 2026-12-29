//! GPU-accelerated curved Bezier DualSense vector silhouette (matching docs/screenshots/*.png),
//! pixel-grid snapped strokes, WCAG 2.2 Light/Dark contrast fills (`BUG-028`, `QW-UI-01`),
//! non-color state cues (`QW-UI-03`), AccessKit UIA annotations, 3D Mahony AHRS horizon
//! (`MATH-022`, `QW-UI-04`), and miniature dashed-R2 preset force-curve sparklines.

use ds5_protocol::reports::InputState;
use ds5_transport::JitterSnapshot;
use egui::epaint::{CubicBezierShape, PathShape};
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};

use crate::i18n::Lang;
use crate::theme::Palette;

fn snap_px(v: f32, ppp: f32) -> f32 {
    let clean = if v.is_finite() { v } else { 0.0 };
    let scale = if ppp.is_finite() && ppp > 0.0 {
        ppp
    } else {
        1.0
    };
    (clean * scale).round() / scale
}

fn snap_pos(p: Pos2, ppp: f32) -> Pos2 {
    Pos2::new(snap_px(p.x, ppp), snap_px(p.y, ppp))
}

fn sanitize_deg(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(-360.0, 360.0)
    } else {
        0.0
    }
}

/// Renders a dashed polyline along `pts` so R2 curves remain distinguishable without color (`QW-UI-03`).
pub(crate) fn draw_dashed_polyline(
    painter: &egui::Painter,
    pts: &[Pos2],
    stroke: Stroke,
    dash_len: f32,
    gap_len: f32,
) {
    if pts.len() < 2 || !dash_len.is_finite() || !gap_len.is_finite() || dash_len <= 0.0 {
        return;
    }
    let step_cycle = dash_len + gap_len.max(0.0);
    let mut carry = 0.0_f32;
    let mut drawing = true;
    for pair in pts.windows(2) {
        let a = pair[0];
        let b = pair[1];
        if !a.x.is_finite() || !a.y.is_finite() || !b.x.is_finite() || !b.y.is_finite() {
            continue;
        }
        let seg = b - a;
        let seg_len = seg.length();
        if seg_len <= 1e-4 {
            continue;
        }
        let dir = seg / seg_len;
        let mut cursor = 0.0_f32;
        while cursor < seg_len {
            let phase_limit = if drawing { dash_len } else { gap_len.max(1.0) };
            let remain_phase = (phase_limit - carry).max(0.5);
            let advance = remain_phase.min(seg_len - cursor);
            if drawing {
                let p0 = a + dir * cursor;
                let p1 = a + dir * (cursor + advance);
                painter.line_segment([p0, p1], stroke);
            }
            cursor += advance;
            carry += advance;
            if carry + 1e-4 >= phase_limit {
                carry = 0.0;
                if step_cycle > dash_len {
                    drawing = !drawing;
                }
            }
        }
    }
}

pub(crate) struct DualSenseWidgetSpec<'a> {
    pub(crate) lang: Lang,
    pub(crate) input: &'a InputState,
    pub(crate) lightbar_rgb: [u8; 3],
    pub(crate) jitter: &'a JitterSnapshot,
    pub(crate) connected: bool,
    pub(crate) compact_height: f32,
}

/// Renders the smooth curved two-tone DualSense vector silhouette with live controls & AccessKit UIA.
pub(crate) fn draw_dualsense_widget(
    ui: &mut egui::Ui,
    palette: &Palette,
    spec: DualSenseWidgetSpec<'_>,
) {
    let DualSenseWidgetSpec {
        lang,
        input,
        lightbar_rgb,
        jitter,
        connected,
        compact_height,
    } = spec;
    let bat_txt = if connected {
        format!("{}%", input.battery_percent)
    } else {
        "—".to_string()
    };
    let mute_active = (input.buttons_2 & 0x04) != 0 || input.mic_muted;
    let safe_h = if compact_height.is_finite() {
        compact_height.clamp(120.0, 480.0)
    } else {
        210.0
    };
    let desired = Vec2::new(ui.available_width().max(220.0), safe_h);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::hover());
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Image,
            true,
            format!(
                "DualSense controller live telemetry: L2 {}%, R2 {}%, Battery {}, Mic {}",
                (f32::from(input.l2) / 2.55).round() as u8,
                (f32::from(input.r2) / 2.55).round() as u8,
                bat_txt,
                if mute_active { "MUTED" } else { "LIVE" }
            ),
        )
    });

    let p = ui.painter_at(rect);
    let ppp = ui.ctx().pixels_per_point().max(1.0);

    // Outer recessed showcase canvas (high-contrast Light frame vs white shell, QW-UI-01)
    p.rect(
        rect,
        CornerRadius::same(12),
        if palette.is_light {
            Color32::from_rgb(220, 228, 240)
        } else {
            Color32::from_rgb(8, 13, 24)
        },
        Stroke::new(1.2, palette.border_control),
        StrokeKind::Inside,
    );

    let cx = rect.center().x;
    let cy = rect.center().y + 10.0;
    let scale = (rect.width() / 460.0).min(rect.height() / 240.0).max(0.25);
    let pt = |dx: f32, dy: f32| snap_pos(Pos2::new(cx + dx * scale, cy + dy * scale), ppp);
    let r = |val: f32| val * scale;

    // L2 (cyan/blue) & R2 (rose/crimson) shoulder trigger bars above shoulders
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
            striped: false,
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
            striped: true,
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
            Stroke::new(1.1, palette.border_control),
            StrokeKind::Inside,
        );
    }

    // Unified seam-free PS5 DualSense silhouette (MATH-022 / QW-UI-04: removed dead closed_line(Stroke::NONE))
    let shell_stroke = Stroke::new(1.8, palette.border_control);
    let upper_bridge = vec![
        pt(-108.0, -64.0),
        pt(-52.0, -68.0),
        pt(52.0, -68.0),
        pt(108.0, -64.0),
        pt(126.0, -40.0),
        pt(-126.0, -40.0),
    ];
    p.add(PathShape::convex_polygon(
        upper_bridge,
        palette.ds_shell_light,
        Stroke::NONE,
    ));
    p.rect_filled(
        Rect::from_min_max(pt(-132.0, -64.0), pt(132.0, 36.0)),
        CornerRadius::same(r(34.0).clamp(8.0, 44.0) as u8),
        palette.ds_shell_light,
    );
    for sign in [-1.0_f32, 1.0_f32] {
        let grip = vec![
            pt(sign * 92.0, -38.0),
            pt(sign * 144.0, -28.0),
            pt(sign * 162.0, 42.0),
            pt(sign * 150.0, 88.0),
            pt(sign * 124.0, 92.0),
            pt(sign * 90.0, 46.0),
        ];
        p.add(PathShape::convex_polygon(
            grip,
            palette.ds_shell_light,
            Stroke::NONE,
        ));
        p.circle_filled(pt(sign * 136.0, 76.0), r(20.0), palette.ds_shell_light);
        p.line_segment(
            [pt(sign * 90.0, 46.0), pt(sign * 124.0, 92.0)],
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

    // Two-tone black lower center faceplate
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
        Stroke::new(1.0, palette.border_control),
    ));

    // Smooth Bezier outer contour lines for true PS5 curves
    p.add(CubicBezierShape::from_points_stroke(
        [
            pt(-108.0, -64.0),
            pt(-158.0, -56.0),
            pt(-172.0, 28.0),
            pt(-148.0, 90.0),
        ],
        false,
        Color32::TRANSPARENT,
        shell_stroke,
    ));
    p.add(CubicBezierShape::from_points_stroke(
        [
            pt(108.0, -64.0),
            pt(158.0, -56.0),
            pt(172.0, 28.0),
            pt(148.0, 90.0),
        ],
        false,
        Color32::TRANSPARENT,
        shell_stroke,
    ));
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
            Color32::from_rgb(241, 245, 249)
        } else {
            Color32::from_rgb(16, 24, 42)
        },
        Stroke::new(1.2, palette.border_control),
    ));
    p.line_segment(
        [pt(-62.0, -60.0), pt(-54.0, -10.0)],
        Stroke::new(3.0, lb_color),
    );
    p.line_segment(
        [pt(62.0, -60.0), pt(54.0, -10.0)],
        Stroke::new(3.0, lb_color),
    );
    for i in 0..5 {
        let dx = -16.0 + (i as f32) * 8.0;
        let lit = i == 2;
        p.circle_filled(
            pt(dx, -13.0),
            r(1.8),
            if lit {
                lb_color
            } else {
                palette.border_control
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

    draw_dpad(&p, palette, pt(-104.0, -24.0), r(10.5), input.dpad);
    draw_face_buttons(
        &p,
        palette,
        pt(104.0, -24.0),
        r(20.0),
        r(9.5),
        input.buttons_0,
    );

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

    // PS button & WCAG >= 3.0:1 Mute LED bar + explicit non-color MUTE tag (BUG-028 / QW-UI-03)
    let ps_pressed = (input.buttons_2 & 0x01) != 0;
    p.circle(
        pt(0.0, 15.0),
        r(6.5),
        if ps_pressed {
            palette.accent_blue
        } else {
            palette.bg_elevated
        },
        Stroke::new(1.2, palette.border_control),
    );
    let mute_bar_rect = Rect::from_center_size(pt(0.0, 29.0), Vec2::new(r(18.0), r(5.0)));
    p.rect(
        mute_bar_rect,
        CornerRadius::same(2),
        if mute_active {
            Color32::from_rgb(245, 158, 11)
        } else {
            palette.ds_mute_idle
        },
        Stroke::new(0.8, Color32::WHITE.gamma_multiply(0.55)),
        StrokeKind::Inside,
    );
    if mute_active {
        p.text(
            pt(0.0, 38.0),
            Align2::CENTER_CENTER,
            "MUTE",
            FontId::monospace((8.5 * scale).clamp(7.5, 10.5)),
            Color32::from_rgb(253, 224, 71),
        );
    }

    // Compact bottom telemetry caption (fully localized RU/EN)
    let hz = if jitter.polling_hz.is_finite() {
        jitter.polling_hz
    } else {
        0.0
    };
    let telem = if jitter.sample_count > 0 {
        match lang {
            Lang::Ru => format!("{hz:.0} Гц · p99 {} мкс · Заряд {bat_txt}", jitter.p99_us),
            Lang::En => format!("{hz:.0} Hz · p99 {} us · Bat {bat_txt}", jitter.p99_us),
        }
    } else {
        let l2_p = (f32::from(input.l2) / 2.55).round() as u8;
        let r2_p = (f32::from(input.r2) / 2.55).round() as u8;
        match lang {
            Lang::Ru => format!("L2: {l2_p}% · R2: {r2_p}% · Заряд: {bat_txt}"),
            Lang::En => format!("L2: {l2_p}% · R2: {r2_p}% · Bat: {bat_txt}"),
        }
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
    striped: bool,
}

fn draw_shoulder_trigger(p: &egui::Painter, palette: &Palette, spec: ShoulderBarSpec<'_>) {
    let outer = Rect::from_center_size(spec.center, Vec2::new(spec.width, spec.height));
    p.rect(
        outer,
        CornerRadius::same(5),
        palette.bg_input,
        Stroke::new(1.0, palette.border_control),
        StrokeKind::Inside,
    );
    let frac = f32::from(spec.value) / 255.0;
    if frac > 0.01 {
        let fill_w = (outer.width() * frac).max(6.0);
        let fill_rect = Rect::from_min_size(outer.min, Vec2::new(fill_w, outer.height()));
        p.rect_filled(fill_rect, CornerRadius::same(5), spec.fill_col);
        if spec.striped {
            let mut sx = fill_rect.left() + 6.0;
            while sx < fill_rect.right() - 2.0 {
                p.line_segment(
                    [
                        Pos2::new(sx, fill_rect.top() + 1.0),
                        Pos2::new(sx, fill_rect.bottom() - 1.0),
                    ],
                    Stroke::new(1.0, Color32::WHITE.gamma_multiply(0.45)),
                );
                sx += 6.0;
            }
        }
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
                let pts = [
                    Pos2::new(pos.x, pos.y - s),
                    Pos2::new(pos.x + s, pos.y + s * 0.8),
                    Pos2::new(pos.x - s, pos.y + s * 0.8),
                ];
                p.add(PathShape::closed_line(pts.to_vec(), st));
            }
            1 => {
                p.circle_stroke(pos, s * 0.9, st);
            }
            2 => {
                p.line_segment([pos + Vec2::new(-s, -s), pos + Vec2::new(s, s)], st);
                p.line_segment([pos + Vec2::new(s, -s), pos + Vec2::new(-s, s)], st);
            }
            _ => {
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
        palette.ds_stick_base,
        Stroke::new(
            1.5,
            if pressed {
                palette.focus_ring
            } else {
                palette.border_control
            },
        ),
    );
    let nx = (f32::from(x) - 128.0) / 128.0;
    let ny = (f32::from(y) - 128.0) / 128.0;
    let dot = Pos2::new(
        center.x + nx * (radius * 0.58),
        center.y + ny * (radius * 0.58),
    );
    p.circle(
        dot,
        radius * 0.42,
        palette.ds_stick_thumb,
        Stroke::new(1.0, Color32::WHITE.gamma_multiply(0.7)),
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
            Stroke::new(1.0, palette.border_control),
            StrokeKind::Inside,
        );
    }
}

/// Miniature 10-zone sparkline with solid L2 & dashed R2 + non-color L2/R2 cues (`QW-UI-03`).
pub(crate) fn draw_preset_sparkline(
    ui: &mut egui::Ui,
    palette: &Palette,
    l2_curve: &[f32; 10],
    r2_curve: &[f32; 10],
) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(96.0, 22.0), Sense::hover());
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Image,
            true,
            "L2 solid and R2 dashed 10-zone trigger force curve preview",
        )
    });
    let painter = ui.painter_at(rect);
    let map_pts = |curve: &[f32; 10]| -> Vec<Pos2> {
        curve
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let clean = if v.is_finite() {
                    v.clamp(0.0, 8.0)
                } else {
                    0.0
                };
                let x = rect.left() + (i as f32 / 9.0) * rect.width();
                let y = rect.bottom() - 2.0 - (clean / 8.0) * (rect.height() - 4.0);
                Pos2::new(x, y)
            })
            .collect()
    };
    let l2_pts = map_pts(l2_curve);
    let r2_pts = map_pts(r2_curve);
    painter.add(egui::Shape::line(
        l2_pts,
        Stroke::new(1.6, palette.ds_l2_fill),
    ));
    draw_dashed_polyline(
        &painter,
        &r2_pts,
        Stroke::new(1.7, palette.ds_r2_fill),
        4.5,
        2.5,
    );
}

/// Compact live 3D Gyro / Mahony AHRS artificial horizon gauge with finite guards (`MATH-022`),
/// strict circle-chord clamping (`QW-UI-04`), and AccessKit `Role::Image` summary (`QW-UI-03`).
pub(crate) fn draw_gyro_tilt_horizon(ui: &mut egui::Ui, palette: &Palette, euler_deg: [f32; 3]) {
    let roll = sanitize_deg(euler_deg[0]);
    let pitch = sanitize_deg(euler_deg[1]);
    let yaw = sanitize_deg(euler_deg[2]);

    let size = Vec2::new(152.0, 114.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    resp.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Image,
            true,
            format!("3D Gyro Horizon: Roll {roll:+.0} deg, Pitch {pitch:+.0} deg, Yaw {yaw:+.0} deg"),
        )
    });
    let p = ui.painter_at(rect);

    p.rect_filled(rect, CornerRadius::same(10), palette.bg_elevated);
    p.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, palette.border_control),
        StrokeKind::Inside,
    );

    let center = Pos2::new(rect.center().x, rect.top() + 46.0);
    let rad = 32.0_f32;
    p.circle_stroke(center, rad, Stroke::new(1.2, palette.border_control));

    // QW-UI-04 / MATH-022: solve exact circle intersection `(x - cx)^2 + (y - cy)^2 <= inner_r^2`
    // for line `n . (P - P0) = 0` where `P0 = (cx, cy + pitch_off)` and `d = (cos(roll), sin(roll))`
    // so the artificial horizon chord NEVER overflows outside the circle boundary at any roll/pitch!
    let inner_r = rad - 2.5;
    let pitch_off = (pitch / 45.0).clamp(-0.88, 0.88) * inner_r;
    let roll_r = roll.to_radians();
    let cos_r = roll_r.cos();
    let sin_r = roll_r.sin();
    // Solve `|(pitch_off * sin_r) + t|^2 + (pitch_off * cos_r)^2 = inner_r^2`
    let perp_dist = pitch_off * cos_r;
    let half_chord = (inner_r * inner_r - perp_dist * perp_dist).max(0.0).sqrt();
    let proj_shift = -pitch_off * sin_r;
    let t0 = proj_shift - half_chord;
    let t1 = proj_shift + half_chord;
    let p0 = Pos2::new(
        center.x + cos_r * t0,
        center.y + pitch_off + sin_r * t0,
    );
    let p1 = Pos2::new(
        center.x + cos_r * t1,
        center.y + pitch_off + sin_r * t1,
    );
    if p0.x.is_finite() && p0.y.is_finite() && p1.x.is_finite() && p1.y.is_finite() {
        p.line_segment([p0, p1], Stroke::new(2.0, palette.accent_cyan));
    }
    p.circle_filled(center, 3.0, palette.accent_blue);

    p.text(
        Pos2::new(rect.center().x, rect.bottom() - 13.0),
        Align2::CENTER_CENTER,
        format!("R:{roll:+.0}° P:{pitch:+.0}° Y:{yaw:+.0}°"),
        FontId::monospace(9.5),
        palette.text_muted,
    );
}
