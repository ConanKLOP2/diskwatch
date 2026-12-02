//! `diskwatch` command line.

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use diskwatch::duration::parse_interval;
use diskwatch::export::{to_csv, to_json, ExportOptions};

use diskwatch::volume::parse_volume;
use diskwatch::watch_config::parse_profile_choice;
use diskwatch_core::profile::ProfileChoice;
use diskwatch_core::{Config, Filter, SortBy};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "diskwatch",
    about = "Per-disk Resource Monitor: which processes and files use which disk"
)]
struct Cli {
    /// Do not write panics and collector failures to the error log
    /// (%LOCALAPPDATA%\diskwatch\errors.jsonl; on by default)
    #[arg(long, global = true)]
    no_error_log: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum By {
    File,
    Process,
}

#[derive(Clone, Copy, ValueEnum)]
enum Sort {
    Bytes,
    Iops,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Csv,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum MinSeverity {
    Info,
    Warning,
    Critical,
}

impl MinSeverity {
    fn level(self) -> diskwatch_core::report::Severity {
        use diskwatch_core::report::Severity;
        match self {
            MinSeverity::Info => Severity::Info,
            MinSeverity::Warning => Severity::Warning,
            MinSeverity::Critical => Severity::Critical,
        }
    }
}

#[derive(clap::Args)]
struct Filters {
    /// Only processes whose name contains this text (case-insensitive)
    #[arg(long)]
    process: Option<String>,
    /// Only files whose path contains this text (case-insensitive)
    #[arg(long)]
    path: Option<String>,
}

#[derive(clap::Args)]
struct VolumeOpt {
    /// Only this drive letter, such as C or C: (default: whole disks; letters only, no paths)
    #[arg(long, value_name = "LETTER", value_parser = parse_volume)]
    volume: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Per-disk totals, with the drive letters on each disk and their own rates, from
    /// performance counters (no administrator rights needed)
    Disks,
    /// Live top processes or files per disk (needs an elevated terminal)
    Top {
        /// Only this disk number (default: every disk, one block each)
        #[arg(long)]
        disk: Option<u32>,
        #[command(flatten)]
        volume: VolumeOpt,
        #[arg(long, value_enum, default_value = "file")]
        by: By,
        #[arg(long, value_enum, default_value = "bytes")]
        sort: Sort,
        /// Refresh interval, e.g. 500ms, 1s, 2m
        #[arg(long, default_value = "1s", value_parser = parse_interval)]
        interval: Duration,
        /// Averaging window in seconds
        #[arg(long, default_value_t = 5)]
        window: u64,
        /// Rows per disk
        #[arg(long, default_value_t = 10)]
        count: usize,
        /// Stop after N refreshes (0 = until Ctrl+C)
        #[arg(long, default_value_t = 0)]
        iterations: u64,
        #[command(flatten)]
        filters: Filters,
    },
    /// MCP server on stdin/stdout so an AI agent can query the disks and the watchdog alerts
    /// (local only, no network)
    Mcp {
        /// Let the agent ask for full file paths (default: only drive and extension)
        #[arg(long)]
        allow_full_paths: bool,
        /// Replace process names by process-1, process-2...
        #[arg(long)]
        hide_process_names: bool,
        /// Do not look for a running diskwatch app; collect locally only
        #[arg(long)]
        no_bridge: bool,
        /// Threshold profile: auto (NVMe numbers only when every detected disk is NVMe),
        /// standard (rotating disks, SATA SSDs) or nvme
        #[arg(long, value_name = "PROFILE", default_value = "auto", value_parser = parse_profile_choice)]
        profile: ProfileChoice,
    },
    /// Long-term watchdog: print an alert when a process or service keeps reading or writing
    /// for minutes, or re-reads the same file (needs an elevated terminal; Ctrl+C to stop)
    Watch {
        /// Stop after this many seconds (0 = until Ctrl+C)
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Only print alerts of at least this severity
        #[arg(long, value_enum, default_value = "info")]
        min_severity: MinSeverity,
        /// Append every new alert to this JSON Lines file (default:
        /// %LOCALAPPDATA%\diskwatch\alerts.jsonl; on unless --no-log)
        #[arg(long, value_name = "FILE", conflicts_with = "no_log")]
        log: Option<std::path::PathBuf>,
        /// Do not write the alert log
        #[arg(long)]
        no_log: bool,
        /// Also record file paths in the alert log (default: no file names)
        #[arg(long, conflicts_with = "no_log")]
        log_paths: bool,
        /// Warning when a process averages at least this many MB/s over 5 minutes (default 2)
        #[arg(long, value_name = "MIB_S", allow_negative_numbers = true)]
        warn_mib_s: Option<f64>,
        /// Critical at this many MB/s (default 20; not below --warn-mib-s)
        #[arg(long, value_name = "MIB_S", allow_negative_numbers = true)]
        crit_mib_s: Option<f64>,
        /// Flag a repeated read once one process read this many MB of one file (default 256)
        #[arg(long, value_name = "MIB")]
        repeat_read_mib: Option<u64>,
        /// Threshold profile: auto (NVMe numbers only when every detected disk is NVMe),
        /// standard (rotating disks, SATA SSDs) or nvme
        #[arg(long, value_name = "PROFILE", default_value = "auto", value_parser = parse_profile_choice)]
        profile: ProfileChoice,
    },
    /// Interactive terminal UI with one tab per disk (needs an elevated terminal)
    Tui,
    /// Print the version, git commit and build time (same as --version)
    Version,
    /// Collect for a while, then print CSV or JSON (stdout unless --output is given)
    Export {
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        /// Collection time in seconds
        #[arg(long, default_value_t = 10)]
        seconds: u64,
        /// Rows per disk and kind
        #[arg(long, default_value_t = 20)]
        top: usize,
        #[arg(long, value_enum, default_value = "bytes")]
        sort: Sort,
        /// Write to this file instead of stdout (nothing is written to disk otherwise)
        #[arg(long)]
        output: Option<std::path::PathBuf>,
        /// Only this disk number (default: every disk)
        #[arg(long)]
        disk: Option<u32>,
        #[command(flatten)]
        volume: VolumeOpt,
        #[command(flatten)]
        filters: Filters,
    },
}

fn sort_by(s: Sort) -> SortBy {
    match s {
        Sort::Bytes => SortBy::Bytes,
        Sort::Iops => SortBy::Iops,
    }
}

fn filter(f: Filters) -> Filter {
    Filter {
        process: f.process,
        path: f.path,
    }
}

/// `0.2.0 (7f63581, built 2026-12-01 07:49)`: version, git commit and the executable's file time
/// in local time (D48).
fn version_line() -> String {
    let b = diskwatch_core::buildinfo::current();
    b.cli_line(b.built_text(diskwatch::localtime::offset_secs).as_deref())
}

fn main() {
    diskwatch_core::buildinfo::init(env!("DW_GIT"));
    // clap wants a 'static version string; the process runs this once and exits.
    let version: &'static str = Box::leak(version_line().into_boxed_str());
    let matches = Cli::command().version(version).get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    if matches!(cli.command, Cmd::Version) {
        println!("diskwatch {version}");
        std::process::exit(0);
    }
    if !cli.no_error_log {
        // Panics and collector failures go to errors.jsonl (see D35); `--no-error-log` skips it.
        diskwatch_core::error_log::init(diskwatch_core::error_log::default_path(), "cli");
    }
    let code = run(cli.command);
    std::process::exit(code);
}

/// Print a failure for the user and keep a record of it.
#[cfg(windows)]
fn report_error(e: &dyn std::fmt::Display) {
    eprintln!("{e}");
    diskwatch_core::error_log::log_error("cli", &e.to_string());
}

/// Like `report_error`, but "not elevated" is guidance for the user, not an application error.
#[cfg(windows)]
fn report_live_error(e: &diskwatch_etw::session::Error) {
    eprintln!("{e}");
    if !matches!(e, diskwatch_etw::session::Error::NotElevated) {
        diskwatch_core::error_log::log_error("cli", &e.to_string());
    }
}

#[cfg(not(windows))]
fn run(_: Cmd) -> i32 {
    eprintln!("diskwatch only runs on Windows");
    2
}

#[cfg(windows)]
fn run(cmd: Cmd) -> i32 {
    match cmd {
        Cmd::Disks => disks(),
        Cmd::Tui => tui(),
        Cmd::Version => 0,
        Cmd::Watch {
            duration,
            min_severity,
            log,
            no_log,
            log_paths,
            warn_mib_s,
            crit_mib_s,
            repeat_read_mib,
            profile: profile_choice,
        } => {
            // Detecting the disk type needs no administrator rights and starts no tracing.
            let profile = resolve_profile_live(profile_choice);
            eprintln!("profile: {} ({})", profile.name(), profile_choice.name());
            // Validate before anything starts tracing.
            let cfg = match diskwatch::watch_config::watch_config(
                profile,
                warn_mib_s,
                crit_mib_s,
                repeat_read_mib,
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return 2;
                }
            };
            watch(
                duration,
                min_severity.level(),
                alert_log(log, no_log, log_paths),
                cfg,
            )
        }
        Cmd::Mcp {
            allow_full_paths,
            hide_process_names,
            no_bridge,
            profile,
        } => mcp(allow_full_paths, hide_process_names, no_bridge, profile),
        Cmd::Top {
            disk,
            volume,
            by,
            sort,
            interval,
            window,
            count,
            iterations,
            filters,
        } => top(
            disk,
            volume.volume,
            by,
            sort_by(sort),
            interval,
            window.clamp(1, 3600),
            count,
            iterations,
            filter(filters),
        ),
        Cmd::Export {
            format,
            seconds,
            top,
            sort,
            output,
            disk,
            volume,
            filters,
        } => export(
            format,
            seconds.clamp(1, 86_400),
            top,
            sort_by(sort),
            output,
            disk,
            volume.volume,
            filter(filters),
        ),
    }
}

/// Resolve `--profile` once at start-up: `auto` looks at the physical disks the tool is about
/// to monitor (the PDH instances), a fixed choice skips detection.
#[cfg(windows)]
fn resolve_profile_live(choice: ProfileChoice) -> diskwatch_core::profile::Profile {
    diskwatch::watch_config::resolve_profile(choice, &monitored_disks(choice), |disks| {
        diskwatch_pdh::detect_nvme(disks)
    })
}

#[cfg(windows)]
fn monitored_disks(choice: ProfileChoice) -> Vec<u32> {
    if matches!(choice, ProfileChoice::Fixed(_)) {
        return Vec::new();
    }
    let mut disks: Vec<u32> = diskwatch::live::disk_labels().into_keys().collect();
    disks.sort_unstable();
    disks
}

#[cfg(windows)]
fn disks() -> i32 {
    let mut s = match diskwatch_pdh::Sampler::new() {
        Ok(s) => s,
        Err(e) => {
            report_error(&e);
            return 1;
        }
    };
    // Drive letters with their own rates. Without the LogicalDisk counters the disk rows are
    // still printed, with a note on stderr.
    let mut v = match diskwatch_pdh::VolumeSampler::new() {
        Ok(v) => Some(v),
        Err(e) => {
            eprintln!("per-volume counters unavailable: {e}");
            None
        }
    };
    // Rate counters need two collections: prime both, wait once, read both.
    let _ = s.sample();
    if let Some(v) = v.as_mut() {
        let _ = v.sample();
    }
    std::thread::sleep(Duration::from_secs(1));
    let rows = match s.sample() {
        Ok(r) => r,
        Err(e) => {
            report_error(&e);
            return 1;
        }
    };
    let volumes = v
        .as_mut()
        .map(|v| {
            v.sample().unwrap_or_else(|e| {
                eprintln!("per-volume counters unavailable: {e}");
                Vec::new()
            })
        })
        .unwrap_or_default();
    print!("{}", diskwatch::volume::disks_table(&rows, &volumes));
    0
}

#[cfg(windows)]
fn install_ctrlc() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let flag = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&flag);
    // On Ctrl+C the loops end normally, so the ETW session is stopped by `Drop`.
    let _ = ctrlc::set_handler(move || f.store(true, Ordering::SeqCst));
    flag
}

/// Sleep for `total` in short steps; returns `false` as soon as `stop` is set.
#[cfg(windows)]
fn sleep_unless_stopped(total: Duration, stop: &std::sync::atomic::AtomicBool) -> bool {
    use std::sync::atomic::Ordering;
    let end = std::time::Instant::now().checked_add(total);
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let left = match end {
            Some(e) => e.saturating_duration_since(std::time::Instant::now()),
            None => Duration::from_millis(100),
        };
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn top(
    disk: Option<u32>,
    volume: Option<String>,
    by: By,
    sort: SortBy,
    interval: Duration,
    window: u64,
    count: usize,
    iterations: u64,
    filter: Filter,
) -> i32 {
    use diskwatch::live::{disk_labels, Live};
    use std::sync::atomic::Ordering;
    let stop = install_ctrlc();
    let live = match Live::start(Config::default()) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            return 1;
        }
    };
    let labels = disk_labels();
    let mut n = 0u64;
    while !stop.load(Ordering::SeqCst) {
        if !sleep_unless_stopped(interval, &stop) {
            break;
        }
        let text = live
            .with(|agg, now| {
                diskwatch::volume::top_text(
                    agg,
                    now,
                    &diskwatch::volume::TopView {
                        disk,
                        volume: volume.as_deref(),
                        by_file: matches!(by, By::File),
                        sort,
                        window,
                        count,
                        filter: &filter,
                    },
                    &labels,
                )
            })
            .unwrap_or_default();
        let stats = live.stats();
        println!("{text}{}", stats_line(stats.as_ref()));
        n += 1;
        if iterations != 0 && n >= iterations {
            break;
        }
    }
    0
}

#[cfg(windows)]
fn stats_line(s: Option<&diskwatch_etw::session::CollectorStats>) -> String {
    match s {
        None => String::new(),
        Some(s) => format!(
            "[lost by ETW: {}  dropped (slow consumer): {}  unnamed: {}  unmapped: {}]\n",
            s.etw_lost.map_or("?".to_string(), |v| v.to_string()),
            s.backpressure_drops,
            s.decode.unnamed,
            s.decode.unmapped
        ),
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn export(
    format: Format,
    seconds: u64,
    top: usize,
    sort: SortBy,
    output: Option<std::path::PathBuf>,
    disk: Option<u32>,
    volume: Option<String>,
    filter: Filter,
) -> i32 {
    use diskwatch::live::Live;
    use std::sync::atomic::Ordering;
    let stop = install_ctrlc();
    let live = match Live::start(Config {
        history_secs: seconds.max(1),
        ..Config::default()
    }) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            return 1;
        }
    };
    let end = std::time::Instant::now() + Duration::from_secs(seconds);
    while std::time::Instant::now() < end && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let text = live
        .with(|agg, now| {
            let o = ExportOptions {
                now_ms: now,
                secs: seconds,
                top,
                by: sort,
                filter,
                disk,
                volume,
            };
            match format {
                Format::Csv => to_csv(agg, &o),
                Format::Json => to_json(agg, &o),
            }
        })
        .unwrap_or_default();
    if let Some(s) = live.stats() {
        eprint!("{}", stats_line(Some(&s)));
    }
    drop(live);
    match output {
        Some(p) => match std::fs::write(&p, text) {
            Ok(()) => {
                eprintln!("wrote {}", p.display());
                0
            }
            Err(e) => {
                eprintln!("cannot write {}: {e}", p.display());
                1
            }
        },
        None => {
            print!("{text}");
            0
        }
    }
}

/// Seconds between the "still watching" lines on stderr.
#[cfg(windows)]
const WATCH_STATUS_SECS: u64 = 60;

/// The alert log the user asked for: on by default at the standard path, off with `--no-log`.
#[cfg(windows)]
fn alert_log(
    path: Option<std::path::PathBuf>,
    no_log: bool,
    log_paths: bool,
) -> Option<diskwatch_core::alert_log::AlertLog> {
    if no_log {
        return None;
    }
    let path = path.or_else(diskwatch_core::alert_log::default_path)?;
    Some(diskwatch_core::alert_log::AlertLog::new(path, log_paths))
}

#[cfg(windows)]
fn watch(
    duration: u64,
    min_severity: diskwatch_core::report::Severity,
    log: Option<diskwatch_core::alert_log::AlertLog>,
    cfg: diskwatch_core::watch::WatchConfig,
) -> i32 {
    use diskwatch::live::{now_ms, Live};
    use diskwatch::monitor::{watch_tick, SizeCache};
    use diskwatch::render::{alert_text, clock_utc};
    use diskwatch_core::watch::Watchdog;
    use diskwatch_etw::services::ServiceLabeler;
    use std::io::Write;
    use std::sync::atomic::Ordering;
    use std::time::Instant;
    let stop = install_ctrlc();
    let live = match Live::start(Config::default()) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            return 1;
        }
    };
    let mut watchdog = Watchdog::new(cfg);
    let labeler = ServiceLabeler::new();
    let sizes = SizeCache::new();
    let start = Instant::now();
    let mut next_status = Duration::from_secs(WATCH_STATUS_SECS);
    match &log {
        Some(l) => eprintln!(
            "watching... (Ctrl+C to stop; alerts are logged to {})",
            l.path().display()
        ),
        None => eprintln!("watching... (Ctrl+C to stop)"),
    }
    let mut log_failed = false;
    while !stop.load(Ordering::SeqCst) {
        watch_tick(&live, &mut watchdog, &labeler, &sizes);
        let new = watchdog.take_new();
        if let Some(l) = &log {
            // The log keeps every new alert, whatever `--min-severity` shows on screen.
            if let Err(e) = l.record(&new) {
                if !log_failed {
                    eprintln!("cannot write the alert log {}: {e}", l.path().display());
                    diskwatch_core::error_log::log_error(
                        "cli",
                        &format!("cannot write the alert log: {e}"),
                    );
                    log_failed = true;
                }
            }
        }
        for a in new {
            if a.severity >= min_severity {
                let mut out = std::io::stdout().lock();
                let _ = write!(out, "{}", alert_text(&a, &clock_utc(now_ms())));
                let _ = out.flush();
            }
        }
        let elapsed = start.elapsed();
        if elapsed >= next_status {
            eprintln!("watching... {} active alerts", watchdog.alerts().len());
            next_status = next_status.saturating_add(Duration::from_secs(WATCH_STATUS_SECS));
        }
        if duration != 0 && elapsed >= Duration::from_secs(duration) {
            break;
        }
        // One tick per second, in short steps so Ctrl+C is noticed quickly.
        for _ in 0..10 {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    drop(live);
    0
}

#[cfg(windows)]
fn tui() -> i32 {
    use diskwatch::live::{disk_labels, Live};
    let live = match Live::start(Config::default()) {
        Ok(l) => l,
        Err(e) => {
            report_live_error(&e);
            return 1;
        }
    };
    let labels = disk_labels();
    // The TUI reads keys itself (raw mode), so Ctrl+C arrives as a key; `q` quits.
    let result = diskwatch::tui::run(&live, &labels);
    drop(live);
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("terminal error: {e}");
            1
        }
    }
}

#[cfg(windows)]
fn mcp(
    allow_full_paths: bool,
    hide_process_names: bool,
    no_bridge: bool,
    choice: ProfileChoice,
) -> i32 {
    use diskwatch::bridge_source::ChainSource;
    use diskwatch_mcp::{serve, ServerOptions};
    // stdout carries only protocol messages; anything human goes to stderr.
    let profile = resolve_profile_live(choice);
    eprintln!(
        "diskwatch mcp: profile: {} ({})",
        profile.name(),
        choice.name()
    );
    let source = ChainSource::new(!no_bridge, profile);
    eprintln!(
        "diskwatch mcp: {}",
        diskwatch_mcp::ReportSource::status(&source)
    );
    let options = ServerOptions {
        allow_full_paths,
        process_names: !hide_process_names,
        profile,
    };
    let stdin = std::io::stdin();
    let result = serve(&source, stdin.lock(), std::io::stdout().lock(), &options);
    drop(source); // stops the ETW session
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("diskwatch mcp: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::profile::Profile;

    fn profile_of(args: &[&str]) -> Result<ProfileChoice, clap::Error> {
        let cli = Cli::try_parse_from(args)?;
        match cli.command {
            Cmd::Watch { profile, .. } | Cmd::Mcp { profile, .. } => Ok(profile),
            _ => panic!("not a profile command"),
        }
    }

    #[test]
    fn profile_defaults_to_auto() {
        assert_eq!(
            profile_of(&["diskwatch", "watch"]).unwrap(),
            ProfileChoice::Auto
        );
        assert_eq!(
            profile_of(&["diskwatch", "mcp"]).unwrap(),
            ProfileChoice::Auto
        );
    }

    #[test]
    fn profile_flag_parses_every_name() {
        for cmd in ["watch", "mcp"] {
            assert_eq!(
                profile_of(&["diskwatch", cmd, "--profile", "nvme"]).unwrap(),
                ProfileChoice::Fixed(Profile::Nvme)
            );
            assert_eq!(
                profile_of(&["diskwatch", cmd, "--profile", "standard"]).unwrap(),
                ProfileChoice::Fixed(Profile::Standard)
            );
            assert_eq!(
                profile_of(&["diskwatch", cmd, "--profile=auto"]).unwrap(),
                ProfileChoice::Auto
            );
        }
    }

    #[test]
    fn invalid_profile_is_a_clap_error_with_exit_code_2() {
        let e = profile_of(&["diskwatch", "watch", "--profile", "bogus"]).unwrap_err();
        assert_eq!(e.exit_code(), 2);
        let e = profile_of(&["diskwatch", "mcp", "--profile"]).unwrap_err();
        assert_eq!(e.exit_code(), 2);
    }
}
