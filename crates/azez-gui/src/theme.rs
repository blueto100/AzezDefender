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
            UiTheme::ObsidianDark => "Studio Dark",
            UiTheme::AzezifyDark => "Obsidian",
            UiTheme::AzezifyLight => "Paper",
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

/// Loads the saved theme preference, defaulting to `UiTheme::ObsidianDark` (Studio Dark).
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

// Dynamic Color Token Getters (matched to Azezify Studio editorial palette)
pub fn bg_canvas() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x14, 0x13, 0x0E),
        UiTheme::AzezifyDark => Color32::from_rgb(0x09, 0x0B, 0x10),
        UiTheme::AzezifyLight => Color32::from_rgb(0xF3, 0xEF, 0xE4),
    }
}

pub fn bg_sidebar() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x1B, 0x19, 0x13),
        UiTheme::AzezifyDark => Color32::from_rgb(0x0C, 0x0F, 0x16),
        UiTheme::AzezifyLight => Color32::from_rgb(0xEA, 0xE4, 0xD4),
    }
}

pub fn bg_card() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x20, 0x1E, 0x17),
        UiTheme::AzezifyDark => Color32::from_rgb(0x11, 0x15, 0x1E),
        UiTheme::AzezifyLight => Color32::from_rgb(0xFB, 0xF8, 0xF0),
    }
}

pub fn bg_card_hover() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x2A, 0x27, 0x1E),
        UiTheme::AzezifyDark => Color32::from_rgb(0x16, 0x1B, 0x26),
        UiTheme::AzezifyLight => Color32::from_rgb(0xE0, 0xD8, 0xC3),
    }
}

pub fn bg_input() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x17, 0x16, 0x0F),
        UiTheme::AzezifyDark => Color32::from_rgb(0x09, 0x0B, 0x10),
        UiTheme::AzezifyLight => Color32::from_rgb(0xFF, 0xFD, 0xF7),
    }
}

pub fn border_hairline() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x34, 0x30, 0x25),
        UiTheme::AzezifyDark => Color32::from_rgb(0x1E, 0x25, 0x34),
        UiTheme::AzezifyLight => Color32::from_rgb(0xCE, 0xC6, 0xB2),
    }
}

pub fn border_hover() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x52, 0x4B, 0x3A),
        UiTheme::AzezifyDark => Color32::from_rgb(0x33, 0x41, 0x55),
        UiTheme::AzezifyLight => Color32::from_rgb(0x17, 0x16, 0x0F),
    }
}

pub fn crimson() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0xE0, 0x56, 0x3C),
        UiTheme::AzezifyDark => Color32::from_rgb(0xEF, 0x44, 0x44),
        UiTheme::AzezifyLight => Color32::from_rgb(0xB2, 0x30, 0x1A),
    }
}

pub fn crimson_tint() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgba_premultiplied(0x36, 0x1C, 0x16, 0xFF),
        UiTheme::AzezifyDark => Color32::from_rgba_premultiplied(0x2A, 0x10, 0x14, 0xFF),
        UiTheme::AzezifyLight => Color32::from_rgba_premultiplied(0xF6, 0xDC, 0xD5, 0xFF),
    }
}

pub fn emerald() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x46, 0xB9, 0x7A),
        UiTheme::AzezifyDark => Color32::from_rgb(0x10, 0xB9, 0x81),
        UiTheme::AzezifyLight => Color32::from_rgb(0x1C, 0x6B, 0x41),
    }
}

pub fn emerald_tint() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgba_premultiplied(0x16, 0x2B, 0x20, 0xFF),
        UiTheme::AzezifyDark => Color32::from_rgba_premultiplied(0x0B, 0x24, 0x1D, 0xFF),
        UiTheme::AzezifyLight => Color32::from_rgba_premultiplied(0xDA, 0xEE, 0xE1, 0xFF),
    }
}

pub fn cyan() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x6B, 0xA1, 0xFF),
        UiTheme::AzezifyDark => Color32::from_rgb(0x38, 0xBD, 0xF8),
        UiTheme::AzezifyLight => Color32::from_rgb(0x27, 0x5B, 0xBA),
    }
}

pub fn cyan_tint() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgba_premultiplied(0x18, 0x24, 0x38, 0xFF),
        UiTheme::AzezifyDark => Color32::from_rgba_premultiplied(0x0D, 0x22, 0x30, 0xFF),
        UiTheme::AzezifyLight => Color32::from_rgba_premultiplied(0xDC, 0xE7, 0xFA, 0xFF),
    }
}

pub fn amber() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0xE0, 0xA2, 0x3A),
        UiTheme::AzezifyDark => Color32::from_rgb(0xF5, 0x9E, 0x0B),
        UiTheme::AzezifyLight => Color32::from_rgb(0x9E, 0x67, 0x0E),
    }
}

pub fn amber_tint() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgba_premultiplied(0x32, 0x26, 0x12, 0xFF),
        UiTheme::AzezifyDark => Color32::from_rgba_premultiplied(0x28, 0x1E, 0x0A, 0xFF),
        UiTheme::AzezifyLight => Color32::from_rgba_premultiplied(0xF6, 0xE9, 0xCC, 0xFF),
    }
}

pub fn text_primary() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0xF3, 0xEF, 0xE4),
        UiTheme::AzezifyDark => Color32::from_rgb(0xF8, 0xFA, 0xFC),
        UiTheme::AzezifyLight => Color32::from_rgb(0x17, 0x16, 0x0F),
    }
}

pub fn text_secondary() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0xAB, 0xA4, 0x94),
        UiTheme::AzezifyDark => Color32::from_rgb(0x94, 0xA3, 0xB8),
        UiTheme::AzezifyLight => Color32::from_rgb(0x57, 0x53, 0x4A),
    }
}

pub fn text_muted() -> Color32 {
    match active_theme() {
        UiTheme::ObsidianDark => Color32::from_rgb(0x73, 0x6D, 0x5F),
        UiTheme::AzezifyDark => Color32::from_rgb(0x47, 0x55, 0x69),
        UiTheme::AzezifyLight => Color32::from_rgb(0x82, 0x7C, 0x70),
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

    let ctrl_radius = CornerRadius::same(10);
    visuals.window_corner_radius = CornerRadius::same(14);
    visuals.menu_corner_radius = CornerRadius::same(10);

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

/// Crisp warm-white foreground for text inside filled accent / ink / green pill buttons.
pub fn btn_on_accent() -> Color32 {
    Color32::from_rgb(0xFF, 0xF8, 0xF0)
}

/// Signature deep-ink surface (`#17160F`) matching `.lab` / `.plate-card` on `azezify.com`.
pub fn ink_surface() -> Color32 {
    Color32::from_rgb(0x17, 0x16, 0x0F)
}

/// Signature warm-paper ink text (`#F3EFE4`) for dark-ink studio lab cards.
pub fn paper_text() -> Color32 {
    Color32::from_rgb(0xF3, 0xEF, 0xE4)
}

/// Signature dark-ink studio lab card (`azezify-beta` `.lab`) that contrasts cleanly on warm paper.
pub fn dark_lab_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(ink_surface())
        .stroke(Stroke::new(1.0, Color32::from_rgb(0x34, 0x30, 0x25)))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::same(20))
}

/// Elevated studio card frame matching `azezify-beta` rounded editorial geometry.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(bg_card())
        .stroke(Stroke::new(1.0, border_hairline()))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::same(20))
}

/// Editorial section marker (`— LABEL`) matching `.marker` on `azezify-beta`.
pub fn studio_marker(ui: &mut egui::Ui, label: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(22.0, 12.0), egui::Sense::hover());
        let y = rect.center().y;
        ui.painter().line_segment(
            [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
            Stroke::new(1.5, crimson()),
        );
        ui.label(
            egui::RichText::new(label)
                .monospace()
                .size(10.5)
                .strong()
                .color(text_muted()),
        );
    });
}

/// Compact rounded studio status pill badge (`azezify-beta` `.tag` / `.pill-live`).
pub fn status_pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    ui.allocate_ui_with_layout(
        egui::vec2(0.0, 22.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            egui::Frame::new()
                .fill(bg)
                .stroke(Stroke::new(1.0, fg.linear_multiply(0.45)))
                .corner_radius(CornerRadius::same(11))
                .inner_margin(Margin::symmetric(9, 2))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(text).size(10.5).strong().color(fg));
                });
        },
    );
}

/// A single window tile rendered inside the miniature 16:9 desktop preview widget.
pub struct PreviewTile {
    pub label: String,
    pub color: Color32,
    pub rect: Option<(i32, i32, i32, i32)>,
}

/// Miniature 16:9 desktop layout preview widget matching `azezify-beta`'s `.screen` fleet tile map.
/// Always uses a sleek dark monitor bezel so it sits cleanly inside dark studio lab cards.
pub fn draw_desktop_tile_preview(ui: &mut egui::Ui, tiles: &[PreviewTile]) {
    let width = ui.available_width().clamp(160.0, 320.0);
    let height = (width * 9.0 / 16.0).clamp(90.0, 180.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let painter = ui.painter();

    // Sleek dark monitor bezel (blends cleanly inside the dark-ink Fleet Board card)
    painter.rect_filled(
        rect,
        CornerRadius::same(10),
        Color32::from_rgb(0x11, 0x10, 0x0B),
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, Color32::from_rgb(0x3B, 0x36, 0x2A)),
        egui::StrokeKind::Inside,
    );

    if tiles.is_empty() {
        return;
    }

    // Normalize coordinates against virtual desktop bounds (default 2560x1440 or max extents)
    let mut min_x = 0i32;
    let mut min_y = 0i32;
    let mut max_x = 1920i32;
    let mut max_y = 1080i32;
    for t in tiles {
        if let Some((x, y, w, h)) = t.rect {
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x + w.max(200));
            max_y = max_y.max(y + h.max(200));
        }
    }
    let span_x = (max_x - min_x).max(640) as f32;
    let span_y = (max_y - min_y).max(360) as f32;
    let inner = rect.shrink(6.0);

    let count = tiles.len();
    let cols = if count <= 4 { 2 } else { 3 };
    let rows = count.div_ceil(cols).max(1);

    for (idx, t) in tiles.iter().enumerate() {
        let tile_rect = if let Some((x, y, w, h)) = t.rect {
            let nx0 = ((x - min_x) as f32 / span_x).clamp(0.0, 0.92);
            let ny0 = ((y - min_y) as f32 / span_y).clamp(0.0, 0.90);
            let nx1 = (((x + w) - min_x) as f32 / span_x).clamp(nx0 + 0.08, 1.0);
            let ny1 = (((y + h) - min_y) as f32 / span_y).clamp(ny0 + 0.10, 1.0);
            egui::Rect::from_min_max(
                egui::pos2(
                    inner.left() + nx0 * inner.width(),
                    inner.top() + ny0 * inner.height(),
                ),
                egui::pos2(
                    inner.left() + nx1 * inner.width(),
                    inner.top() + ny1 * inner.height(),
                ),
            )
            .shrink(1.5)
        } else {
            let c = idx % cols;
            let r = idx / cols;
            let cw = inner.width() / cols as f32;
            let ch = inner.height() / rows as f32;
            egui::Rect::from_min_size(
                egui::pos2(inner.left() + c as f32 * cw, inner.top() + r as f32 * ch),
                egui::vec2(cw, ch),
            )
            .shrink(2.0)
        };

        painter.rect_filled(
            tile_rect,
            CornerRadius::same(5),
            t.color.linear_multiply(0.24),
        );
        painter.rect_stroke(
            tile_rect,
            CornerRadius::same(5),
            Stroke::new(1.5, t.color),
            egui::StrokeKind::Inside,
        );
        let short = if t.label.len() > 10 {
            &t.label[..10]
        } else {
            t.label.as_str()
        };
        painter.text(
            tile_rect.center(),
            egui::Align2::CENTER_CENTER,
            short,
            egui::FontId::monospace(9.5),
            paper_text(),
        );
    }
}

/// Dual-segment horizontal resource split bar matching `azezify-beta` `.res-bar`.
/// Explicitly respects `max_width` so it never overflows adjacent widgets.
pub fn draw_split_resource_bar(
    ui: &mut egui::Ui,
    label: &str,
    host_reserve_pct: u32,
    active_count: usize,
    bar_color: Color32,
    max_width: f32,
) {
    let host_clamped = host_reserve_pct.min(95);
    let pool = 100u32.saturating_sub(host_clamped);
    let each = if active_count > 0 {
        pool / active_count as u32
    } else {
        pool
    };
    let total_w = max_width.max(160.0);
    ui.allocate_ui_with_layout(
        egui::vec2(total_w, 18.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_max_width(total_w);
            ui.allocate_ui_with_layout(
                egui::vec2(32.0, 16.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.label(
                        egui::RichText::new(label)
                            .monospace()
                            .size(10.5)
                            .strong()
                            .color(Color32::from_rgb(0xA6, 0xA0, 0x92)),
                    );
                },
            );
            let bar_w = (total_w - 110.0).max(50.0);
            let (rect, _) = ui.allocate_exact_size(egui::vec2(bar_w, 7.0), egui::Sense::hover());
            let p = ui.painter();
            p.rect_filled(
                rect,
                CornerRadius::same(4),
                Color32::from_rgb(0x11, 0x10, 0x0B),
            );

            let pool_w = rect.width() * (pool as f32 / 100.0);
            let host_w = rect.width() - pool_w;

            if pool_w > 1.0 {
                let r_pool = egui::Rect::from_min_size(rect.min, egui::vec2(pool_w, rect.height()));
                p.rect_filled(r_pool, CornerRadius::same(4), bar_color);
            }
            if host_w > 1.0 {
                let r_host = egui::Rect::from_min_size(
                    egui::pos2(rect.left() + pool_w + 1.0, rect.top()),
                    egui::vec2((host_w - 1.0).max(0.0), rect.height()),
                );
                p.rect_filled(
                    r_host,
                    CornerRadius::same(4),
                    Color32::from_rgb(0x3B, 0x36, 0x2A),
                );
            }

            let summary = if active_count > 0 {
                format!("{each}% x {active_count}")
            } else {
                format!("{pool}% pool")
            };
            ui.label(
                egui::RichText::new(summary)
                    .monospace()
                    .size(10.5)
                    .strong()
                    .color(paper_text()),
            );
        },
    );
}
