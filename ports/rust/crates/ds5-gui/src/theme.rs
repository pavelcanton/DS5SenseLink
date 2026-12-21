//! PS5 Minimal Dark & Light design tokens (WCAG AA >=4.5:1 text & >=3:1 non-text),
//! card/pill chrome helpers, and Cyrillic font loader for DS5SenseLink v1.0.

use std::sync::Arc;

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Frame, Margin, RichText, Stroke,
    Style, Ui, Visuals,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StudioTheme {
    #[default]
    Ps5Dark,
    Ps5Light,
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub is_light: bool,
    pub bg_canvas: Color32,
    pub bg_card: Color32,
    pub bg_elevated: Color32,
    pub bg_input: Color32,
    pub border: Color32,
    pub accent_blue: Color32,
    pub accent_cyan: Color32,
    pub accent_rose: Color32,
    pub accent_violet: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub text_on_accent: Color32,
    pub ok: Color32,
    pub warn: Color32,
    /// Danger foreground color for text/badges on `bg_card` and tinted danger pills (WCAG AA >=4.5:1).
    pub danger: Color32,
    /// Solid destructive button fill paired with `text_on_accent` white text (WCAG AA >=4.5:1).
    pub danger_fill: Color32,
    /// High-contrast DualSense vector fills (QW-UI-03 WCAG 2.2 >= 3:1 in Light & Dark).
    pub ds_shell_light: Color32,
    pub ds_shell_dark: Color32,
    pub ds_l2_fill: Color32,
    pub ds_r2_fill: Color32,
    pub ds_dpad_idle: Color32,
}

impl StudioTheme {
    pub fn toggle(self) -> Self {
        match self {
            Self::Ps5Dark => Self::Ps5Light,
            Self::Ps5Light => Self::Ps5Dark,
        }
    }

    pub fn as_setting_str(self) -> &'static str {
        match self {
            Self::Ps5Dark => "dark",
            Self::Ps5Light => "light",
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            Self::Ps5Dark => Palette {
                is_light: false,
                bg_canvas: Color32::from_rgb(11, 17, 32), // #0B1120
                bg_card: Color32::from_rgb(17, 26, 46),   // #111A2E
                bg_elevated: Color32::from_rgb(24, 35, 58), // #18233A
                bg_input: Color32::from_rgb(13, 21, 38),  // #0D1526
                border: Color32::from_rgb(43, 58, 86),    // #2B3A56
                accent_blue: Color32::from_rgb(0, 112, 243), // #0070F3
                accent_cyan: Color32::from_rgb(56, 189, 248), // #38BDF8
                accent_rose: Color32::from_rgb(244, 63, 94), // #F43F5E
                accent_violet: Color32::from_rgb(139, 92, 246),
                text_primary: Color32::from_rgb(241, 245, 249),
                text_muted: Color32::from_rgb(148, 163, 184),
                text_on_accent: Color32::WHITE,
                ok: Color32::from_rgb(16, 185, 129), // #10B981
                warn: Color32::from_rgb(245, 158, 11), // #F59E0B
                danger: Color32::from_rgb(252, 129, 129), // #FC8181 (WCAG AA >=5.4:1 on tinted pill & >=6.8:1 on bg_card)
                danger_fill: Color32::from_rgb(220, 38, 38), // #DC2626 (WCAG AA 4.83:1 with white text)
                ds_shell_light: Color32::from_rgb(30, 41, 64),
                ds_shell_dark: Color32::from_rgb(13, 20, 35),
                ds_l2_fill: Color32::from_rgb(56, 189, 248),
                ds_r2_fill: Color32::from_rgb(244, 63, 94),
                ds_dpad_idle: Color32::from_rgb(100, 116, 139), // #64748B (WCAG >= 3.24:1 on #1E2940 shell)
            },
            Self::Ps5Light => Palette {
                is_light: true,
                bg_canvas: Color32::from_rgb(244, 247, 251), // #F4F7FB
                bg_card: Color32::from_rgb(255, 255, 255),   // #FFFFFF
                bg_elevated: Color32::from_rgb(235, 240, 248), // #EBF0F8
                bg_input: Color32::from_rgb(248, 250, 252),
                border: Color32::from_rgb(198, 210, 224), // #C6D2E0
                accent_blue: Color32::from_rgb(0, 86, 200), // #0056C8 (WCAG >= 6.5:1 w/ white)
                accent_cyan: Color32::from_rgb(3, 92, 148), // #035C94 (WCAG >= 5.1:1 on light & tinted card)
                accent_rose: Color32::from_rgb(190, 18, 60), // #BE123C (WCAG 4.9:1+)
                accent_violet: Color32::from_rgb(109, 40, 217),
                text_primary: Color32::from_rgb(15, 23, 42), // #0F172A
                text_muted: Color32::from_rgb(71, 85, 105),  // #475569
                text_on_accent: Color32::WHITE,
                ok: Color32::from_rgb(6, 95, 70), // #065F46 (WCAG AA >=5.7:1 on tinted pill over white)
                warn: Color32::from_rgb(133, 56, 6), // #853806 (WCAG >= 5.5:1 on tinted warn banner)
                danger: Color32::from_rgb(185, 28, 28), // #B91C1C (WCAG AA >=4.68:1 on tinted pill)
                danger_fill: Color32::from_rgb(185, 28, 28), // #B91C1C (WCAG AA 6.47:1 with white text)
                ds_shell_light: Color32::from_rgb(255, 255, 255), // #FFFFFF shell with #475569 stroke (7.55:1)
                ds_shell_dark: Color32::from_rgb(22, 32, 50),
                ds_l2_fill: Color32::from_rgb(0, 86, 200), // #0056C8 (QW-UI-03, 6.63:1)
                ds_r2_fill: Color32::from_rgb(190, 18, 60), // #BE123C (QW-UI-03, 6.01:1)
                ds_dpad_idle: Color32::from_rgb(100, 116, 139), // #64748B (QW-UI-03, 4.67:1 on white shell)
            },
        }
    }

    pub fn apply(self, ctx: &egui::Context) {
        let p = self.palette();
        let mut visuals = match self {
            Self::Ps5Dark => Visuals::dark(),
            Self::Ps5Light => Visuals::light(),
        };
        visuals.panel_fill = p.bg_canvas;
        visuals.window_fill = p.bg_card;
        visuals.faint_bg_color = p.bg_elevated;
        visuals.extreme_bg_color = p.bg_input;
        visuals.selection.bg_fill = p.accent_blue;
        visuals.selection.stroke = Stroke::new(1.0_f32, p.text_on_accent);
        visuals.widgets.noninteractive.bg_fill = p.bg_card;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.inactive.bg_fill = p.bg_elevated;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
        visuals.widgets.hovered.bg_fill = p.accent_blue.gamma_multiply(0.18);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent_blue);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
        visuals.widgets.active.bg_fill = p.accent_blue.gamma_multiply(0.28);
        visuals.widgets.active.bg_stroke = Stroke::new(1.2_f32, p.accent_blue);
        // NOTE: egui's `Visuals::strong_text_color()` reads `widgets.active.fg_stroke.color`!
        // Keep this `text_primary` so `.strong()` headings stay WCAG AAA on BOTH Dark and Light themes!
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.active.corner_radius = CornerRadius::same(8);
        visuals.window_corner_radius = CornerRadius::same(12);
        visuals.window_stroke = Stroke::new(1.0_f32, p.border);

        let mut style = Style {
            visuals,
            // UX-007: zero color-transition lag so Light mode toggle buttons maintain >= 4.5:1 contrast.
            animation_time: 0.0,
            ..Style::default()
        };
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        let egui_theme = match self {
            Self::Ps5Dark => egui::Theme::Dark,
            Self::Ps5Light => egui::Theme::Light,
        };
        ctx.set_theme(egui_theme);
        ctx.set_style_of(egui_theme, style);
    }
}

/// Consistent PS5 card surface matching `docs/screenshots/*.png`.
pub(crate) fn card_frame(palette: &Palette) -> Frame {
    Frame::new()
        .fill(palette.bg_card)
        .stroke(Stroke::new(1.0, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(12, 10))
}

/// Elevated nested inner card (e.g. metric tiles, demo panel, playground box).
pub(crate) fn inner_frame(palette: &Palette) -> Frame {
    Frame::new()
        .fill(palette.bg_elevated)
        .stroke(Stroke::new(1.0, palette.border))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(10, 8))
}

/// Crisp status pill badge (WCAG AA foreground contrast).
pub(crate) fn pill_badge(ui: &mut Ui, bg: Color32, fg: Color32, text: &str) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).size(11.5).strong());
        });
}

/// Registers Windows system Segoe UI / Arial fonts so Russian Cyrillic renders crisply in egui.
pub fn configure_cyrillic_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "win_cyrillic".to_string(),
                Arc::new(FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "win_cyrillic".to_string());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push("Hack".to_string());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("win_cyrillic".to_string());
            ctx.set_fonts(fonts);
            return;
        }
    }
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .push("Hack".to_string());
    ctx.set_fonts(fonts);
}
