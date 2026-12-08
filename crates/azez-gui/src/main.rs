//! `azez-ui` — Borderless, System-Tray-resident Obsidian Sentinel desktop GUI for AzezDefender.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod file_picker;
mod panic_hotkey;
mod theme;
mod tray;

use app::AzezApp;
use std::sync::Arc;

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("AzezDefender")
        .with_inner_size([1180.0, 740.0])
        .with_min_inner_size([840.0, 560.0])
        .with_resizable(true)
        .with_decorations(false) // Borderless — no native Windows titlebar or controls
        .with_visible(true)
        .with_active(true)
        .with_drag_and_drop(true);

    if let Some(icon) = theme::load_viewport_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "AzezDefender",
        native_options,
        Box::new(|cc| Ok(Box::new(AzezApp::new(cc)))),
    )
}
