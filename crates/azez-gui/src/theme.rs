//! Google Stitch "Obsidian Sentinel" Design System for AzezDefender (`egui`).
//!
//! - Deep obsidian canvas (`#090B10`), elevated cards (`#11151E`), `1px #1E2534` hairlines
//! - Crimson `#EF4444` primary action/threat accent matching the sharp `A` emblem
//! - Emerald `#10B981` active kernel shields, Cyan `#38BDF8` telemetry, Amber `#F59E0B` warnings
//! - Native Windows 11 Segoe UI Variable / Segoe UI + Cascadia Mono typography
//! - Embedded high-resolution 256x256 `A` logo texture & viewport icon (replaces default `e`)

use egui::{
    Color32, ColorImage, CornerRadius, FontData, FontDefinitions, FontFamily, IconData, Margin,
    Stroke, Style, TextureHandle, TextureOptions, Visuals,
};
use std::sync::Arc;

// Stitch "Obsidian Sentinel" Color Tokens
pub const BG_CANVAS: Color32 = Color32::from_rgb(0x09, 0x0B, 0x10);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(0x0C, 0x0F, 0x16);
pub const BG_CARD: Color32 = Color32::from_rgb(0x11, 0x15, 0x1E);
pub const BG_CARD_HOVER: Color32 = Color32::from_rgb(0x16, 0x1B, 0x26);
pub const BG_INPUT: Color32 = Color32::from_rgb(0x09, 0x0B, 0x10);
pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(0x1E, 0x25, 0x34);
pub const BORDER_HOVER: Color32 = Color32::from_rgb(0x33, 0x41, 0x55);

pub const CRIMSON: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
pub const CRIMSON_TINT: Color32 = Color32::from_rgba_premultiplied(0x2A, 0x10, 0x14, 0xFF);
pub const EMERALD: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
pub const EMERALD_TINT: Color32 = Color32::from_rgba_premultiplied(0x0B, 0x24, 0x1D, 0xFF);
pub const CYAN: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8);
pub const CYAN_TINT: Color32 = Color32::from_rgba_premultiplied(0x0D, 0x22, 0x30, 0xFF);
pub const AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
pub const AMBER_TINT: Color32 = Color32::from_rgba_premultiplied(0x28, 0x1E, 0x0A, 0xFF);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF8, 0xFA, 0xFC);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(0x94, 0xA3, 0xB8);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x47, 0x55, 0x69);

const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");

/// Loads our high-resolution embedded `A` logo as `egui::IconData` (replaces the default `e` icon).
pub fn load_viewport_icon() -> Option<IconData> {
    let img = image::load_from_memory(EMBEDDED_LOGO_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

/// Uploads the embedded high-resolution `A` logo to the GPU as a crisp linear-filtered texture.
pub fn load_logo_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let img = image::load_from_memory(EMBEDDED_LOGO_PNG).ok()?.to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color_img = ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture("azez_logo", color_img, TextureOptions::LINEAR))
}

/// Installs native Windows 11 Segoe UI Variable / Segoe UI + Cascadia Mono fonts so typography
/// looks crisp and modern instead of egui's default blocky fallback font.
pub fn install_windows_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let proportional_candidates = [
        r"C:\Windows\Fonts\SegUIVar.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
    ];
    for path in proportional_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("segoe_ui".to_owned(), Arc::new(FontData::from_owned(bytes)));
            if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
                list.insert(0, "segoe_ui".to_owned());
            }
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
            if let Some(list) = fonts.families.get_mut(&FontFamily::Monospace) {
                list.insert(0, "win_mono".to_owned());
            }
            break;
        }
    }

    ctx.set_fonts(fonts);
}

/// Applies the Google Stitch "Obsidian Sentinel" visual tokens and spacing rhythm.
pub fn apply_obsidian_sentinel_theme(ctx: &egui::Context) {
    install_windows_fonts(ctx);

    let mut style: Style = (*ctx.style()).clone();
    let mut visuals = Visuals::dark();

    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_CARD;

    let ctrl_radius = CornerRadius::same(6);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
    visuals.widgets.noninteractive.corner_radius = ctrl_radius;

    visuals.widgets.inactive.bg_fill = BG_CARD;
    visuals.widgets.inactive.weak_bg_fill = BG_CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_HAIRLINE);
    visuals.widgets.inactive.corner_radius = ctrl_radius;

    visuals.widgets.hovered.bg_fill = BG_CARD_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_CARD_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_HOVER);
    visuals.widgets.hovered.corner_radius = ctrl_radius;

    visuals.widgets.active.bg_fill = CRIMSON_TINT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, CRIMSON);
    visuals.widgets.active.corner_radius = ctrl_radius;

    visuals.selection.bg_fill = CYAN_TINT;
    visuals.selection.stroke = Stroke::new(1.0, CYAN);

    style.visuals = visuals;
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::new(13.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::new(12.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        egui::FontId::new(11.5, FontFamily::Monospace),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::new(10.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::new(18.0, FontFamily::Proportional),
    );
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.interact_size = egui::vec2(36.0, 26.0);
    style.spacing.text_edit_width = 280.0;
    ctx.set_style(style);
}

/// Elevated `#11151E` card with `1px #1E2534` hairline, `8px` radius, and `18px` padding.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0, BORDER_HAIRLINE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(18))
}

/// Compact semantic status rectangle badge (small crisp tag that never stretches vertically).
pub fn status_pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    ui.allocate_ui_with_layout(
        egui::vec2(0.0, 20.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            egui::Frame::new()
                .fill(bg)
                .stroke(Stroke::new(1.0, fg.linear_multiply(0.5)))
                .corner_radius(CornerRadius::same(3))
                .inner_margin(Margin::symmetric(7, 2))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(text).size(10.5).strong().color(fg));
                });
        },
    );
}
