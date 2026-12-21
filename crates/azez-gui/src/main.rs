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

    let cloner_only = std::env::args().any(|a| a == "--cloner-only" || a == "--mini-cloner");
    let (title, init_size, min_size) = if cloner_only {
        ("AzezDefender Cloner", [920.0, 680.0], [720.0, 500.0])
    } else {
        ("AzezDefender", [1180.0, 740.0], [840.0, 560.0])
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(init_size)
        .with_min_inner_size(min_size)
        .with_resizable(true)
        .with_decorations(false) // Borderless — no native Windows titlebar or controls
        .with_transparent(true) // Enables GPU-antialiased 14px rounded window corners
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
        title,
        native_options,
        Box::new(move |cc| Ok(Box::new(AzezApp::new(cc, cloner_only)))),
    )
}
