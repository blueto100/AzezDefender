//! Dynamic Theme System for AzezDefender (`egui`).
//!
//! Supports 3 selectable themes persisted in `%LOCALAPPDATA%\AzezDefender\ui_theme.txt`:
//! - **Obsidian Dark** (Default): Sleek deep-slate dark mode (`#090B10`) gentle on the eyes
//! - **Azezify Dark**: Warm espresso-charcoal dark mode matching the Azezify crimson palette
//! - **Azezify Light**: Exact match to `azezify.com` (`#FFF8F7` blush canvas, `#FFFFFF` cards, `#291715` ink, `#B90014` crimson)

use egui::{
    Color32, ColorImage, CornerRadius, FontData, FontDefinitions, FontFamily, IconData, Margin,
    Stroke, Style, TextureHandle, TextureOptions, Visuals,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UiTheme {
    ObsidianDark = 0,
    AzezifyDark = 1,
    AzezifyLight = 2,
}

impl UiTheme {
    pub const ALL: [UiTheme; 3] = [
        UiTheme::ObsidianDark,
        UiTheme::AzezifyDark,
        UiTheme::AzezifyLight,
    ];

    pub fn label(self) -> &'static str {
        match self {
            UiTheme::ObsidianDark => "Dark",
            UiTheme::AzezifyDark => "Azezify Dark",
            UiTheme::AzezifyLight => "Azezify Light",
        }
    }

    pub fn is_light(self) -> bool {
        matches!(self, UiTheme::AzezifyLight)
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => UiTheme::AzezifyDark,
            2 => UiTheme::AzezifyLight,
            _ => UiTheme::ObsidianDark,
        }
    }

    fn as_key(self) -> &'static str {
        match self {
            UiTheme::ObsidianDark => "obsidian_dark",
            UiTheme::AzezifyDark => "azezify_dark",
            UiTheme::AzezifyLight => "azezify_light",
        }
    }

    fn from_key(s: &str) -> Self {
        match s.trim() {
            "azezify_dark" => UiTheme::AzezifyDark,
            "azezify_light" => UiTheme::AzezifyLight,
            _ => UiTheme::ObsidianDark,
        }
    }
}

static ACTIVE_THEME: AtomicU8 = AtomicU8::new(UiTheme::ObsidianDark as u8);

pub fn active_theme() -> UiTheme {
    UiTheme::from_u8(ACTIVE_THEME.load(Ordering::Relaxed))
}

fn theme_pref_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("AzezDefender")
        .join("ui_theme.txt")
}

/// Loads the saved theme preference, defaulting to `UiTheme::ObsidianDark`.
pub fn load_saved_theme() -> UiTheme {
    std::fs::read_to_string(theme_pref_path())
        .map(|s| UiTheme::from_key(&s))
        .unwrap_or(UiTheme::ObsidianDark)
}

/// Persists the chosen theme preference for future launches.
pub fn save_theme(theme: UiTheme) {
    let path = theme_pref_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, theme.as_key());
}

// Dynamic Color Token Getters (switch live whenever `apply_theme` is called)
pub fn bg_canvas() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x09, 0x0B, 0x10),
        UiTheme::AzezifyDark => Color32::from_rgb(0x14, 0x10, 0x10),
        UiTheme::AzezifyLight => Color32::from_rgb(0xFF, 0xF8, 0xF7),
    }
}

pub fn bg_sidebar() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x0C, 0x0F, 0x16),
        UiTheme::AzezifyDark => Color32::from_rgb(0x1B, 0x15, 0x15),
        UiTheme::AzezifyLight => Color32::from_rgb(0xFF, 0xF0, 0xEE),
    }
}

pub fn bg_card() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x11, 0x15, 0x1E),
        UiTheme::AzezifyDark => Color32::from_rgb(0x21, 0x1A, 0x1A),
        UiTheme::AzezifyLight => Color32::from_rgb(0xFF, 0xFF, 0xFF),
    }
}

pub fn bg_card_hover() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x16, 0x1B, 0x26),
        UiTheme::AzezifyDark => Color32::from_rgb(0x2B, 0x21, 0x21),
        UiTheme::AzezifyLight => Color32::from_rgb(0xFF, 0xE9, 0xE6),
    }
}

pub fn bg_input() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x09, 0x0B, 0x10),
        UiTheme::AzezifyDark => Color32::from_rgb(0x14, 0x10, 0x10),
        UiTheme::AzezifyLight => Color32::from_rgb(0xFF, 0xFF, 0xFF),
    }
}

pub fn border_hairline() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x1E, 0x25, 0x34),
        UiTheme::AzezifyDark => Color32::from_rgb(0x3A, 0x2B, 0x2A),
        UiTheme::AzezifyLight => Color32::from_rgb(0xD8, 0xB8, 0xB4),
    }
}

pub fn border_hover() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x33, 0x41, 0x55),
        UiTheme::AzezifyDark => Color32::from_rgb(0x5E, 0x43, 0x41),
        UiTheme::AzezifyLight => Color32::from_rgb(0x29, 0x17, 0x15),
    }
}

pub fn crimson() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0xEF, 0x44, 0x44),
        UiTheme::AzezifyDark => Color32::from_rgb(0xE3, 0x1B, 0x23),
        UiTheme::AzezifyLight => Color32::from_rgb(0xB9, 0x00, 0x14),
    }
}

pub fn crimson_tint() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgba_premultiplied(0x2A, 0x10, 0x14, 0xFF),
        UiTheme::AzezifyDark => Color32::from_rgba_premultiplied(0x36, 0x14, 0x16, 0xFF),
        UiTheme::AzezifyLight => Color32::from_rgba_premultiplied(0xFF, 0xE2, 0xDE, 0xFF),
    }
}

pub fn emerald() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark | UiTheme::AzezifyDark => Color32::from_rgb(0x10, 0xB9, 0x81),
        UiTheme::AzezifyLight => Color32::from_rgb(0x04, 0x78, 0x57),
    }
}

pub fn emerald_tint() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark | UiTheme::AzezifyDark => {
            Color32::from_rgba_premultiplied(0x0B, 0x24, 0x1D, 0xFF)
        }
        UiTheme::AzezifyLight => Color32::from_rgba_premultiplied(0xD1, 0xFA, 0xE5, 0xFF),
    }
}

pub fn cyan() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark | UiTheme::AzezifyDark => Color32::from_rgb(0x38, 0xBD, 0xF8),
        UiTheme::AzezifyLight => Color32::from_rgb(0x03, 0x69, 0xA1),
    }
}

pub fn cyan_tint() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark | UiTheme::AzezifyDark => {
            Color32::from_rgba_premultiplied(0x0D, 0x22, 0x30, 0xFF)
        }
        UiTheme::AzezifyLight => Color32::from_rgba_premultiplied(0xE0, 0xF2, 0xFE, 0xFF),
    }
}

pub fn amber() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark | UiTheme::AzezifyDark => Color32::from_rgb(0xF5, 0x9E, 0x0B),
        UiTheme::AzezifyLight => Color32::from_rgb(0xB4, 0x53, 0x09),
    }
}

pub fn amber_tint() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark | UiTheme::AzezifyDark => {
            Color32::from_rgba_premultiplied(0x28, 0x1E, 0x0A, 0xFF)
        }
        UiTheme::AzezifyLight => Color32::from_rgba_premultiplied(0xFE, 0xF3, 0xC7, 0xFF),
    }
}

pub fn text_primary() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0xF8, 0xFA, 0xFC),
        UiTheme::AzezifyDark => Color32::from_rgb(0xFA, 0xF2, 0xF1),
        UiTheme::AzezifyLight => Color32::from_rgb(0x29, 0x17, 0x15),
    }
}

pub fn text_secondary() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x94, 0xA3, 0xB8),
        UiTheme::AzezifyDark => Color32::from_rgb(0xC2, 0xAD, 0xAB),
        UiTheme::AzezifyLight => Color32::from_rgb(0x5D, 0x5F, 0x5F),
    }
}

pub fn text_muted() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x47, 0x55, 0x69),
        UiTheme::AzezifyDark => Color32::from_rgb(0x78, 0x61, 0x5F),
        UiTheme::AzezifyLight => Color32::from_rgb(0x8C, 0x7A, 0x78),
    }
}

const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");

/// Loads our high-resolution embedded `A` logo as `egui::IconData`.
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

/// Installs native Windows 11 Segoe UI Variable / Segoe UI + Cascadia Mono fonts.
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

/// Applies the chosen `UiTheme` live across all `egui` widgets and panels.
pub fn apply_theme(ctx: &egui::Context, theme: UiTheme) {
    ACTIVE_THEME.store(theme as u8, Ordering::Relaxed);

    let mut style: Style = (*ctx.style()).clone();
    let mut visuals = if theme.is_light() {
        Visuals::light()
    } else {
        Visuals::dark()
    };

    visuals.override_text_color = Some(text_primary());
    visuals.panel_fill = bg_canvas();
    visuals.window_fill = bg_card();
    visuals.extreme_bg_color = bg_input();
    visuals.faint_bg_color = bg_card();

    let ctrl_radius = CornerRadius::same(6);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.menu_corner_radius = CornerRadius::same(8);

    visuals.widgets.noninteractive.bg_fill = bg_card();
    visuals.widgets.noninteractive.weak_bg_fill = bg_card();
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, border_hairline());
    visuals.widgets.noninteractive.corner_radius = ctrl_radius;

    visuals.widgets.inactive.bg_fill = bg_card();
    visuals.widgets.inactive.weak_bg_fill = bg_card();
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, border_hairline());
    visuals.widgets.inactive.corner_radius = ctrl_radius;

    visuals.widgets.hovered.bg_fill = bg_card_hover();
    visuals.widgets.hovered.weak_bg_fill = bg_card_hover();
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, border_hover());
    visuals.widgets.hovered.corner_radius = ctrl_radius;

    visuals.widgets.active.bg_fill = crimson_tint();
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, crimson());
    visuals.widgets.active.corner_radius = ctrl_radius;

    visuals.selection.bg_fill = if theme.is_light() {
        crimson_tint()
    } else {
        cyan_tint()
    };
    visuals.selection.stroke = Stroke::new(1.0, if theme.is_light() { crimson() } else { cyan() });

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

/// Elevated card frame adapting automatically to the active theme.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(bg_card())
        .stroke(Stroke::new(1.0, border_hairline()))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(18))
}

/// Compact semantic status rectangle badge.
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
