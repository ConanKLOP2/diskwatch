//! `diskwatch-gui`: Resource Monitor style window with one panel per disk.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use diskwatch_core::profile::ProfileChoice;

mod ai_panel;
mod alert_history;
mod alert_text;
mod alert_ux;
mod alerts;
mod app;
mod bridge_panel;
mod buildline;
mod clock;
mod column_resize;
mod cumulative;
mod elevate;
mod export_ui;
mod finding_text;
mod findings;
mod findings_keep;
mod fonts;
mod graph_zoom;
mod i18n;
mod layout;
mod level;
mod mcp_setup;
mod model;
mod profile_ui;
mod report_build;
mod row_select;
mod row_ui;
mod section_resize;
mod settings;
mod settings_ui;
mod source;
mod states;
mod theme;
mod units;
mod updater;
mod view_opts;
mod volume_tabs;
mod volumes;

const USAGE: &str = "usage: diskwatch-gui [--demo] [--tabs|--monitor] [--open-window N] \
[--lang en|vi|zh|ja] [--profile auto|standard|nvme] [--disk-io] [--connect-collector] \
[--no-error-log] [--no-name-rundown]";

/// The value of `--profile`: `None` when the flag is absent, `Err` when it is missing its value
/// or the value is not `auto`, `standard` or `nvme`.
fn parse_profile_arg(args: &[String]) -> Result<Option<ProfileChoice>, ()> {
    let Some(i) = args.iter().position(|a| a == "--profile") else {
        return Ok(None);
    };
    args.get(i + 1)
        .and_then(|v| ProfileChoice::parse(v))
        .map(Some)
        .ok_or(())
}

/// `--disk-io`: opt in to the disk events (D67, D112); absent means off.
fn parse_disk_io_arg(args: &[String]) -> bool {
    args.iter().any(|a| a == "--disk-io")
}

/// `--connect-collector` (D75): run without tracing here and get the data from the elevated
/// helper, started at once with the Windows prompt. It makes no sense with `--demo` (no real
/// data) or `--disk-io` (the helper has no disk events): that is an error.
fn parse_connect_arg(args: &[String]) -> Result<bool, ()> {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let connect = has("--connect-collector");
    if connect && (has("--demo") || has("--disk-io")) {
        return Err(());
    }
    Ok(connect)
}

/// The window and taskbar icon (D78). The embedded file is checked by a test; should it ever fail
/// to decode, the window opens with the default icon.
fn window_icon() -> eframe::egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/icon.png"))
        .unwrap_or_default()
}

/// What the plain flags of the command line choose (everything but `--profile` and the helper
/// flags, which have their own parsers).
#[derive(Debug, PartialEq)]
struct Startup {
    /// `--demo`: synthetic data.
    demo: bool,
    /// Whether panics and collector failures go to `errors.jsonl` (D35): never in demo mode,
    /// and `--no-error-log` turns it off.
    error_log: bool,
    /// The names of already open files are asked for by default (D81); `--no-name-rundown`.
    name_rundown: bool,
    /// `--monitor` or `--tabs`; `None` when the command line does not say.
    preset: Option<app::Preset>,
    /// `--open-window N` opens disk N in its own window at start (repeatable).
    open: Vec<u32>,
    /// `--lang en|vi|zh|ja`; `None` when absent or not a language.
    lang: Option<i18n::Lang>,
}

fn parse_startup(args: &[String]) -> Startup {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let demo = has("--demo");
    let preset = if has("--monitor") {
        Some(app::Preset::Monitor)
    } else if has("--tabs") {
        Some(app::Preset::Tabs)
    } else {
        None
    };
    Startup {
        demo,
        error_log: !demo && !has("--no-error-log"),
        name_rundown: !has("--no-name-rundown"),
        preset,
        open: args
            .windows(2)
            .filter(|w| w[0] == "--open-window")
            .filter_map(|w| w[1].parse().ok())
            .collect(),
        lang: args
            .windows(2)
            .find(|w| w[0] == "--lang")
            .and_then(|w| i18n::Lang::parse(&w[1])),
    }
}

/// The main window: title, sizes and icon.
fn window_options() -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_icon(window_icon())
            .with_title(format!(
                "diskwatch {} {}",
                env!("CARGO_PKG_VERSION"),
                env!("DW_GIT")
            ))
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([640.0, 400.0]),
        ..Default::default()
    }
}

fn main() -> eframe::Result {
    diskwatch_core::buildinfo::init(env!("DW_GIT"));
    let args: Vec<String> = std::env::args().collect();
    let Startup {
        demo,
        error_log,
        name_rundown,
        preset: preset_flag,
        open,
        lang: lang_flag,
    } = parse_startup(&args);
    // Panics and collector failures go to errors.jsonl (D35): a release build has no console.
    if error_log {
        diskwatch_core::error_log::init(diskwatch_core::error_log::default_path(), "gui");
    }
    diskwatch_etw::rundown::set_enabled(name_rundown);
    // Starting arrangement (the user can rearrange everything afterwards).
    let preset = preset_flag.unwrap_or(app::Preset::SideBySide);
    let lang = lang_flag.unwrap_or_default();
    // `--profile auto|standard|nvme` (default auto): threshold profile of the findings and alerts.
    let profile_flag = match parse_profile_arg(&args) {
        Ok(p) => p,
        Err(()) => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    let profile = profile_flag.unwrap_or(ProfileChoice::Auto);
    // What the command line chose wins over the settings file (D59).
    let given = app::Given {
        lang: lang_flag.is_some(),
        profile: profile_flag.is_some(),
        preset: preset_flag.is_some(),
    };
    // `--disk-io` (off by default): also trace the disk events, so the disk bytes of the
    // reconcile line are measured instead of sampled (Administrator only, D67).
    let Ok(connect) = parse_connect_arg(&args) else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    let source_options = source::SourceOptions {
        disk_io: parse_disk_io_arg(&args),
        physical_level: settings::level_at_start() == level::Level::Disk,
        helper_only: connect,
    };
    let options = window_options();
    eframe::run_native(
        "diskwatch",
        options,
        Box::new(move |cc| {
            app::install_fonts(&cc.egui_ctx);
            let mut app = app::App::new_with_options(
                demo,
                preset,
                open.clone(),
                lang,
                profile,
                source_options,
            )
            .with_settings(settings::Store::default_dir(), given)
            // The only place that can raise the helper's prompt.
            .with_helper(Box::new(diskwatch::live::HelperPlan::elevated));
            if !demo {
                app = app.remembering_by_default();
            }
            // after the settings file: it can choose the language
            app.preload_fonts(&cc.egui_ctx);
            if connect {
                app.start_helper(&cc.egui_ctx);
            }
            Ok(Box::new(app))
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
    fn the_embedded_window_icon_decodes() {
        let icon = window_icon();
        assert_eq!((icon.width, icon.height), (256, 256));
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
    }

    #[test]
    fn disk_io_is_off_unless_the_flag_is_given() {
        assert!(!parse_disk_io_arg(&args(&["gui"])));
        assert!(!parse_disk_io_arg(&args(&["gui", "--demo", "--disk"])));
        assert!(parse_disk_io_arg(&args(&["gui", "--disk-io"])));
        assert!(parse_disk_io_arg(&args(&[
            "gui",
            "--demo",
            "--disk-io",
            "--tabs"
        ])));
    }

    #[test]
    fn the_helper_flag_is_off_by_default_and_excludes_demo_and_disk_io() {
        assert_eq!(parse_connect_arg(&args(&["gui"])), Ok(false));
        assert_eq!(parse_connect_arg(&args(&["gui", "--demo"])), Ok(false));
        assert_eq!(parse_connect_arg(&args(&["gui", "--disk-io"])), Ok(false));
        assert_eq!(
            parse_connect_arg(&args(&["gui", "--connect-collector", "--tabs"])),
            Ok(true)
        );
        for other in ["--demo", "--disk-io"] {
            let a = args(&["gui", "--connect-collector", other]);
            assert_eq!(parse_connect_arg(&a), Err(()), "{other}");
        }
        assert!(USAGE.contains("--connect-collector"));
    }

    #[test]
    fn profile_flag_defaults_to_auto_and_parses_each_value() {
        assert_eq!(
            parse_profile_arg(&args(&["gui", "--demo"])),
            Ok(None),
            "no flag: the settings file (or Auto) decides"
        );
        assert_eq!(
            parse_profile_arg(&args(&["gui", "--profile", "nvme"])),
            Ok(Some(ProfileChoice::Fixed(Profile::Nvme)))
        );
        assert_eq!(
            parse_profile_arg(&args(&["gui", "--profile", "STANDARD", "--demo"])),
            Ok(Some(ProfileChoice::Fixed(Profile::Standard)))
        );
        assert_eq!(
            parse_profile_arg(&args(&["gui", "--profile", "auto"])),
            Ok(Some(ProfileChoice::Auto))
        );
    }

    #[test]
    fn an_invalid_or_missing_profile_value_is_an_error() {
        assert!(parse_profile_arg(&args(&["gui", "--profile", "ssd"])).is_err());
        assert!(parse_profile_arg(&args(&["gui", "--profile"])).is_err());
        assert!(parse_profile_arg(&args(&["gui", "--profile", ""])).is_err());
    }
}
