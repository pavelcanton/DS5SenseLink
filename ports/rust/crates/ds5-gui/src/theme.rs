//! PS5 Minimal Dark & Light design tokens (WCAG 2.2 AA >=4.5:1 text & SC 1.4.11 >=3:1 non-text),
//! card/pill/segment chrome helpers, severity-typed toast banners, and safe `%SystemRoot%`
//! Cyrillic font loader for DS5SenseLink v1.0 (`BUG-028`, `QW-UI-01`, `QW-UI-02`, `QW-UI-05`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ds5_safety::reparse::refuse_symlink_or_reparse;
use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Frame, Margin, RichText, Stroke,
    Style, Ui, Visuals,
};

const MAX_SYSTEM_FONT_BYTES: u64 = 32 * 1024 * 1024;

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
    /// Decorative container/divider border.
    pub border: Color32,
    /// Interactive control border (`#64748B`, WCAG 2.2 SC 1.4.11 >= 3.0:1 in both Dark and Light).
    pub border_control: Color32,
    /// High-contrast focus ring (`#38BDF8` Dark / `#0056C8` Light, >= 3.0:1 non-text & >= 4.5:1 Light).
    pub focus_ring: Color32,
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
    /// High-contrast DualSense vector fills (WCAG 2.2 >= 3:1 in Light & Dark).
    pub ds_shell_light: Color32,
    pub ds_shell_dark: Color32,
    pub ds_l2_fill: Color32,
    pub ds_r2_fill: Color32,
    pub ds_dpad_idle: Color32,
    pub ds_stick_base: Color32,
    pub ds_stick_thumb: Color32,
    pub ds_mute_idle: Color32,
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
                bg_canvas: Color32::from_rgb(11, 17, 32),      // #0B1120
                bg_card: Color32::from_rgb(17, 26, 46),        // #111A2E
                bg_elevated: Color32::from_rgb(24, 35, 58),    // #18233A
                bg_input: Color32::from_rgb(13, 21, 38),       // #0D1526
                border: Color32::from_rgb(43, 58, 86),         // #2B3A56
                border_control: Color32::from_rgb(100, 116, 139), // #64748B (3.64:1 on #111A2E, 3.85:1 on #0D1526)
                focus_ring: Color32::from_rgb(56, 189, 248),   // #38BDF8 (8.37:1 on #111A2E)
                accent_blue: Color32::from_rgb(0, 112, 243),   // #0070F3
                accent_cyan: Color32::from_rgb(56, 189, 248),  // #38BDF8
                accent_rose: Color32::from_rgb(244, 63, 94),   // #F43F5E
                accent_violet: Color32::from_rgb(139, 92, 246),
                text_primary: Color32::from_rgb(241, 245, 249),
                text_muted: Color32::from_rgb(148, 163, 184),
                text_on_accent: Color32::WHITE,
                ok: Color32::from_rgb(16, 185, 129),           // #10B981
                warn: Color32::from_rgb(245, 158, 11),         // #F59E0B
                danger: Color32::from_rgb(252, 129, 129),      // #FC8181
                danger_fill: Color32::from_rgb(220, 38, 38),   // #DC2626
                ds_shell_light: Color32::from_rgb(30, 41, 64),
                ds_shell_dark: Color32::from_rgb(13, 20, 35),
                ds_l2_fill: Color32::from_rgb(56, 189, 248),
                ds_r2_fill: Color32::from_rgb(244, 63, 94),
                ds_dpad_idle: Color32::from_rgb(100, 116, 139), // #64748B (>= 3.24:1)
                ds_stick_base: Color32::from_rgb(18, 25, 40),   // #121928
                ds_stick_thumb: Color32::from_rgb(56, 189, 248), // #38BDF8 (8.36:1 on #121928)
                ds_mute_idle: Color32::from_rgb(100, 116, 139), // #64748B (3.73:1 on #131E33)
            },
            Self::Ps5Light => Palette {
                is_light: true,
                bg_canvas: Color32::from_rgb(244, 247, 251),   // #F4F7FB
                bg_card: Color32::from_rgb(255, 255, 255),     // #FFFFFF
                bg_elevated: Color32::from_rgb(235, 240, 248), // #EBF0F8
                bg_input: Color32::from_rgb(248, 250, 252),    // #F8FAFC
                border: Color32::from_rgb(198, 210, 224),      // #C6D2E0
                border_control: Color32::from_rgb(100, 116, 139), // #64748B (4.76:1 on #FFFFFF, 4.54:1 on #F8FAFC)
                focus_ring: Color32::from_rgb(0, 86, 200),     // #0056C8 (6.63:1 on #FFFFFF, 6.32:1 on #F8FAFC)
                accent_blue: Color32::from_rgb(0, 86, 200),    // #0056C8
                accent_cyan: Color32::from_rgb(3, 92, 148),    // #035C94
                accent_rose: Color32::from_rgb(190, 18, 60),   // #BE123C
                accent_violet: Color32::from_rgb(109, 40, 217),
                text_primary: Color32::from_rgb(15, 23, 42),   // #0F172A
                text_muted: Color32::from_rgb(71, 85, 105),    // #475569
                text_on_accent: Color32::WHITE,
                ok: Color32::from_rgb(6, 95, 70),              // #065F46
                warn: Color32::from_rgb(133, 56, 6),           // #853806
                danger: Color32::from_rgb(185, 28, 28),        // #B91C1C
                danger_fill: Color32::from_rgb(185, 28, 28),   // #B91C1C
                ds_shell_light: Color32::from_rgb(255, 255, 255),
                ds_shell_dark: Color32::from_rgb(22, 32, 50),
                ds_l2_fill: Color32::from_rgb(0, 86, 200),     // #0056C8
                ds_r2_fill: Color32::from_rgb(190, 18, 60),    // #BE123C
                ds_dpad_idle: Color32::from_rgb(100, 116, 139), // #64748B (4.76:1 on white)
                ds_stick_base: Color32::from_rgb(226, 232, 240), // #E2E8F0
                ds_stick_thumb: Color32::from_rgb(0, 86, 200),  // #0056C8 (5.38:1 on #E2E8F0)
                ds_mute_idle: Color32::from_rgb(148, 163, 184), // #94A3B8 (6.36:1 on dark trim)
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
        // Improve ProgressBar empty track contrast vs cards/inner_frame while keeping TextEdit crisp.
        visuals.extreme_bg_color = if p.is_light {
            Color32::from_rgb(218, 226, 238) // #DAE2EE (3.62:1 vs border_control, 13.6:1 vs text_primary)
        } else {
            Color32::from_rgb(6, 10, 20) // #060A14 (4.10:1 vs border_control, deep recess vs bg_elevated)
        };
        visuals.slider_trailing_fill = true;

        // QW-UI-01 / BUG-028: `selection.stroke` drives BOTH focused TextEdit borders AND selected
        // text foreground over `selection.bg_fill`, so pair a >=2.0px `focus_ring` stroke with a
        // selection background that preserves >= 4.5:1 selected-text contrast in Dark and Light!
        if p.is_light {
            visuals.selection.bg_fill = Color32::from_rgb(219, 234, 254); // #DBEAFE (5.16:1 with #0056C8)
            visuals.selection.stroke = Stroke::new(2.0_f32, p.focus_ring);
        } else {
            visuals.selection.bg_fill = Color32::from_rgb(12, 36, 74); // #0C244A (7.49:1 with #38BDF8)
            visuals.selection.stroke = Stroke::new(2.0_f32, p.focus_ring);
        }

        let rad = CornerRadius::same(8);
        visuals.widgets.noninteractive.bg_fill = p.bg_card;
        visuals.widgets.noninteractive.weak_bg_fill = p.bg_card;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.noninteractive.corner_radius = rad;

        // egui `slider_core::paint_rail` draws 0% slider rails using `widgets.inactive.bg_fill`
        // with NO stroke, whereas `Button`/`ComboBox`/`DragValue` read `weak_bg_fill`.
        // Mid-slate `inactive.bg_fill` hits WCAG 2.2 SC 1.4.11 >= 3.0:1 vs BOTH `bg_card` and
        // `bg_elevated` (`inner_frame`) while preserving >= 4.5:1 `text_primary` readability:
        // - Ps5Dark `#617085`: 3.44:1 vs bg_card, 3.11:1 vs bg_elevated, 4.61:1 vs text_primary
        // - Ps5Light `#79879B`: 3.65:1 vs bg_card, 3.19:1 vs bg_elevated, 4.89:1 vs text_primary
        visuals.widgets.inactive.bg_fill = if p.is_light {
            Color32::from_rgb(121, 135, 155)
        } else {
            Color32::from_rgb(97, 112, 133)
        };
        visuals.widgets.inactive.weak_bg_fill = p.bg_elevated;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_control);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.inactive.corner_radius = rad;

        let hover_bg = if p.is_light {
            Color32::from_rgb(219, 234, 254)
        } else {
            Color32::from_rgb(23, 47, 89)
        };
        visuals.widgets.hovered.bg_fill = hover_bg;
        visuals.widgets.hovered.weak_bg_fill = hover_bg;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, p.focus_ring);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.hovered.corner_radius = rad;

        let active_bg = if p.is_light {
            Color32::from_rgb(191, 219, 254)
        } else {
            Color32::from_rgb(29, 63, 117)
        };
        visuals.widgets.active.bg_fill = active_bg;
        visuals.widgets.active.weak_bg_fill = active_bg;
        visuals.widgets.active.bg_stroke = Stroke::new(2.0_f32, p.focus_ring);
        // NOTE: egui's `Visuals::strong_text_color()` reads `widgets.active.fg_stroke.color`!
        // Keep this `text_primary` so `.strong()` headings stay WCAG AAA on BOTH Dark and Light themes!
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.active.corner_radius = rad;

        visuals.widgets.open.bg_fill = active_bg;
        visuals.widgets.open.weak_bg_fill = active_bg;
        visuals.widgets.open.bg_stroke = Stroke::new(1.5_f32, p.focus_ring);
        visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
        visuals.widgets.open.corner_radius = rad;

        visuals.window_corner_radius = CornerRadius::same(12);
        visuals.window_stroke = Stroke::new(1.0_f32, p.border_control);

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

/// Full-width PS5 card expanding cleanly to `ui.available_width()` (`QW-UI-02`).
pub(crate) fn show_full_width_card<R>(
    ui: &mut Ui,
    palette: &Palette,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    card_frame(palette)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Full-width elevated nested card (`QW-UI-02`).
pub(crate) fn show_full_width_inner<R>(
    ui: &mut Ui,
    palette: &Palette,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    inner_frame(palette)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Unified framed segment/chip button (`QW-UI-01`) with WCAG >= 3.0:1 border & >= 2.0px focus ring.
pub(crate) fn segment_btn(
    ui: &mut Ui,
    palette: &Palette,
    selected: bool,
    label: &str,
) -> egui::Response {
    let btn = if selected {
        egui::Button::new(
            RichText::new(label)
                .color(palette.text_on_accent)
                .strong()
                .size(12.0),
        )
        .fill(palette.accent_blue)
        .stroke(Stroke::new(1.5, palette.accent_blue))
        .corner_radius(CornerRadius::same(8))
        .min_size(egui::vec2(0.0, 26.0))
    } else {
        egui::Button::new(RichText::new(label).color(palette.text_primary).size(12.0))
            .fill(palette.bg_elevated)
            .stroke(Stroke::new(1.0, palette.border_control))
            .corner_radius(CornerRadius::same(8))
            .min_size(egui::vec2(0.0, 26.0))
    };
    let resp = ui.add(btn);
    paint_focus_ring_if_focused(ui, palette, &resp);
    resp
}

/// Draws a high-contrast >= 2.0px focus ring around custom-filled CTA/tab buttons (`QW-UI-01`).
pub(crate) fn paint_focus_ring_if_focused(
    ui: &Ui,
    palette: &Palette,
    resp: &egui::Response,
) {
    if resp.has_focus() {
        ui.painter().rect_stroke(
            resp.rect.expand(1.5),
            CornerRadius::same(9),
            Stroke::new(2.2, palette.focus_ring),
            egui::StrokeKind::Outside,
        );
    }
}

/// Crisp status pill badge (WCAG AA foreground contrast & SC 1.4.11 border).
pub(crate) fn pill_badge(ui: &mut Ui, bg: Color32, fg: Color32, text: &str) -> egui::Response {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg.gamma_multiply(0.65)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).size(11.5).strong());
        })
        .response
}

/// Framed `ProgressBar` wrapper so 0% empty tracks always keep a WCAG SC 1.4.11 >= 3.0:1 boundary.
pub(crate) fn framed_progress_bar(
    ui: &mut Ui,
    palette: &Palette,
    bar: egui::ProgressBar,
) -> egui::Response {
    Frame::new()
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0, palette.border_control))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::same(0))
        .show(ui, |ui| ui.add(bar))
        .inner
}

fn system_font_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for var in ["SystemRoot", "WINDIR"] {
        if let Ok(root) = std::env::var(var) {
            let trimmed = root.trim();
            if !trimmed.is_empty() && !trimmed.starts_with(r"\\") && !trimmed.starts_with("//") {
                let p = Path::new(trimmed).join("Fonts");
                if p.is_absolute() && !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
    }
    if dirs.is_empty() {
        dirs.push(PathBuf::from(r"C:\Windows\Fonts"));
    }
    dirs
}

fn read_safe_system_font(path: &Path) -> Option<Vec<u8>> {
    refuse_symlink_or_reparse(path).ok()?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_SYSTEM_FONT_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    if bytes.is_empty() || (bytes.len() as u64) > MAX_SYSTEM_FONT_BYTES {
        return None;
    }
    Some(bytes)
}

/// Resolves Windows system Segoe UI / Arial / Tahoma fonts via `%SystemRoot%` / `%WINDIR%`
/// with symlink/reparse rejection and 32 MiB bounded-size checks (`BUG-028`).
pub fn configure_cyrillic_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let names = ["segoeui.ttf", "arial.ttf", "tahoma.ttf"];
    for dir in system_font_dirs() {
        if refuse_symlink_or_reparse(&dir).is_err() {
            continue;
        }
        for name in names {
            let path = dir.join(name);
            if let Some(bytes) = read_safe_system_font(&path) {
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
    }
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .push("Hack".to_string());
    ctx.set_fonts(fonts);
}
