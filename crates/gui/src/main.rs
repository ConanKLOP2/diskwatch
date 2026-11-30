//! `diskwatch-gui`: Resource Monitor style window with one panel per disk.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai_panel;
mod alert_history;
mod alerts;
mod app;
mod bridge_panel;
mod elevate;
mod findings;
mod i18n;
mod model;
mod report_build;
mod source;

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    let demo = args.iter().any(|a| a == "--demo");
    // Panics and collector failures go to errors.jsonl (D35): a release build has no console.
    // Never in demo mode; `--no-error-log` turns it off.
    if !demo && !args.iter().any(|a| a == "--no-error-log") {
        diskwatch_core::error_log::init(diskwatch_core::error_log::default_path(), "gui");
    }
    // Starting arrangement (the user can rearrange everything afterwards).
    let preset = if args.iter().any(|a| a == "--monitor") {
        app::Preset::Monitor
    } else if args.iter().any(|a| a == "--tabs") {
        app::Preset::Tabs
    } else {
        app::Preset::SideBySide
    };
    // `--open-window N` opens disk N in its own window at start (repeatable).
    let open: Vec<u32> = args
        .windows(2)
        .filter(|w| w[0] == "--open-window")
        .filter_map(|w| w[1].parse().ok())
        .collect();
    // `--lang en|vi|zh|ja` (default English).
    let lang = args
        .windows(2)
        .find(|w| w[0] == "--lang")
        .and_then(|w| i18n::Lang::parse(&w[1]))
        .unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("diskwatch")
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([640.0, 400.0]),
        ..Default::default()
    };
    eframe::run_native(
        "diskwatch",
        options,
        Box::new(move |cc| {
            app::install_fonts(&cc.egui_ctx);
            Ok(Box::new(app::App::new(demo, preset, open.clone(), lang)))
        }),
    )
}
