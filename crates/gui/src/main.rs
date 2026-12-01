//! `diskwatch-gui`: Resource Monitor style window with one panel per disk.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use diskwatch_core::profile::ProfileChoice;

mod ai_panel;
mod alert_history;
mod alert_ux;
mod alerts;
mod app;
mod bridge_panel;
mod buildline;
mod clock;
mod elevate;
mod findings;
mod i18n;
mod layout;
mod model;
mod profile_ui;
mod report_build;
mod section_resize;
mod source;
mod states;

const USAGE: &str = "usage: diskwatch-gui [--demo] [--tabs|--monitor] [--open-window N] \
[--lang en|vi|zh|ja] [--profile auto|standard|nvme] [--no-error-log]";

/// The value of `--profile`: `Auto` when the flag is absent, `Err` when it is missing its value
/// or the value is not `auto`, `standard` or `nvme`.
fn parse_profile_arg(args: &[String]) -> Result<ProfileChoice, ()> {
    let Some(i) = args.iter().position(|a| a == "--profile") else {
        return Ok(ProfileChoice::Auto);
    };
    args.get(i + 1)
        .and_then(|v| ProfileChoice::parse(v))
        .ok_or(())
}

fn main() -> eframe::Result {
    diskwatch_core::buildinfo::init(env!("DW_GIT"));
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
    // `--profile auto|standard|nvme` (default auto): threshold profile of the findings and alerts.
    let profile = match parse_profile_arg(&args) {
        Ok(p) => p,
        Err(()) => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(format!(
                "diskwatch {} {}",
                env!("CARGO_PKG_VERSION"),
                env!("DW_GIT")
            ))
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([640.0, 400.0]),
        ..Default::default()
    };
    eframe::run_native(
        "diskwatch",
        options,
        Box::new(move |cc| {
            app::install_fonts(&cc.egui_ctx);
            Ok(Box::new(app::App::new(
                demo,
                preset,
                open.clone(),
                lang,
                profile,
            )))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::profile::Profile;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn profile_flag_defaults_to_auto_and_parses_each_value() {
        assert_eq!(
            parse_profile_arg(&args(&["gui", "--demo"])),
            Ok(ProfileChoice::Auto)
        );
        assert_eq!(
            parse_profile_arg(&args(&["gui", "--profile", "nvme"])),
            Ok(ProfileChoice::Fixed(Profile::Nvme))
        );
        assert_eq!(
            parse_profile_arg(&args(&["gui", "--profile", "STANDARD", "--demo"])),
            Ok(ProfileChoice::Fixed(Profile::Standard))
        );
        assert_eq!(
            parse_profile_arg(&args(&["gui", "--profile", "auto"])),
            Ok(ProfileChoice::Auto)
        );
    }

    #[test]
    fn an_invalid_or_missing_profile_value_is_an_error() {
        assert!(parse_profile_arg(&args(&["gui", "--profile", "ssd"])).is_err());
        assert!(parse_profile_arg(&args(&["gui", "--profile"])).is_err());
        assert!(parse_profile_arg(&args(&["gui", "--profile", ""])).is_err());
    }
}
